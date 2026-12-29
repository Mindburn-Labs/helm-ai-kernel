package evmwallet

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"math/big"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

// sign gives the transaction a nonce and a fee, signs it and writes it down. It
// answers with the signed bytes only when the row is committed. most is the
// highest price for one unit of gas that the act's fee limit allows.
//
// Signers of one account take turns on a lock, so two replicas never use one
// nonce. A nonce is free when no transaction holds it, or when the one that holds
// it is past its deadline: whichever of the two a block takes, the other is dead.
func (a *Adapter) sign(ctx context.Context, inv *adapters.Invocation, key *evm.Key, tx evm.Tx, price, most uint64, until time.Time) (raw []byte, hash evm.Word, err error) {
	sender := key.Address()
	// Read before the lock, which must not wait for a node: every nonce a block
	// took from this account since then has a row that still holds it.
	var used evm.Quantity
	for _, node := range a.nodes {
		var got evm.Quantity
		if err := node.Read(ctx, &got, "eth_getTransactionCount", sender.String(), "latest"); err != nil {
			return nil, hash, err
		}
		used = max(used, got)
	}
	if used > math.MaxInt64/2 {
		return nil, hash, errors.New("the node names no usable nonce")
	}
	err = a.inTenant(ctx, inv.TenantID, func(q *sql.Tx) error {
		if _, err := q.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('helm/chain-sends/' || $1::text || '/' || $2::text, 0))`,
			int64(tx.ChainID), sender.String()); err != nil { // #nosec G115 -- one of chains
			return err
		}
		nonce, replaced, err := a.freeNonce(ctx, q, inv.TenantID, sender, int64(used)) // #nosec G115 -- bounded above
		if err != nil {
			return err
		}
		// A node takes a second transaction with one nonce only for a clearly
		// higher fee.
		outbid := replaced + replaced/4
		tip := min(max(price, outbid), most)
		limit := min(max(2*price, outbid), most)
		tx.Nonce, tx.TipCap, tx.FeeCap = uint64(nonce), new(big.Int).SetUint64(tip), new(big.Int).SetUint64(limit) // #nosec G115 -- not negative
		raw, hash = tx.Sign(key)
		if _, err := q.ExecContext(ctx, `UPDATE authority_chain_sends SET superseded_at = now()
			WHERE tenant_id = $1 AND chain_id = $2 AND sender = $3 AND nonce = $4 AND superseded_at IS NULL`,
			inv.TenantID, int64(tx.ChainID), sender[:], nonce); err != nil { // #nosec G115 -- one of chains
			return err
		}
		// An attempt that has a transaction gets no second one: the row's key.
		_, err = q.ExecContext(ctx, `INSERT INTO authority_chain_sends (tenant_id, attempt_id, chain_id, sender, nonce, tx_hash, fee_cap_wei, deadline)
			VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8)`,
			inv.TenantID, inv.AttemptID, int64(tx.ChainID), sender[:], nonce, hash[:], int64(limit), until.Truncate(time.Second)) // #nosec G115 -- bounded by mostFeeGwei
		return err
	})
	if err != nil {
		return nil, hash, err
	}
	return raw, hash, nil
}

// freeNonce is the lowest nonce from used on that no live transaction holds.
// replaced is the fee of a dead one that held it.
func (a *Adapter) freeNonce(ctx context.Context, q *sql.Tx, tenant string, sender evm.Address, used int64) (nonce int64, replaced uint64, err error) {
	rows, err := q.QueryContext(ctx, `SELECT nonce, fee_cap_wei, deadline < $5 FROM authority_chain_sends
		WHERE tenant_id = $1 AND chain_id = $2 AND sender = $3 AND nonce >= $4 AND superseded_at IS NULL ORDER BY nonce`,
		tenant, int64(a.cfg.ChainID), sender[:], used, a.cfg.Now()) // #nosec G115 -- one of chains
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = rows.Close() }()
	nonce = used
	for rows.Next() {
		var held, fee int64
		var dead bool
		if err := rows.Scan(&held, &fee, &dead); err != nil {
			return 0, 0, err
		}
		if held > nonce {
			break
		}
		if dead {
			return nonce, uint64(fee), rows.Err() // #nosec G115 -- the table keeps it positive
		}
		nonce++
	}
	return nonce, 0, rows.Err()
}

// forget frees the nonce of a transaction that never left. If it fails, the nonce
// is free after the deadline.
func (a *Adapter) forget(ctx context.Context, inv *adapters.Invocation) {
	_ = a.inTenant(context.WithoutCancel(ctx), inv.TenantID, func(q *sql.Tx) error {
		_, err := q.ExecContext(ctx, `UPDATE authority_chain_sends SET superseded_at = now()
			WHERE tenant_id = $1 AND attempt_id = $2::uuid AND superseded_at IS NULL`, inv.TenantID, inv.AttemptID)
		return err
	})
}

// send is what was written down before the attempt's transaction went out.
type send struct {
	sender   evm.Address
	nonce    uint64
	hash     evm.Word
	deadline uint64
}

// sent returns the attempt's one transaction, or nil when none was ever signed.
func (a *Adapter) sent(ctx context.Context, inv *adapters.Invocation) (*send, error) {
	var s *send
	err := a.inTenant(ctx, inv.TenantID, func(q *sql.Tx) error {
		var sender, hash []byte
		var nonce int64
		var deadline time.Time
		err := q.QueryRowContext(ctx, `SELECT sender, nonce, tx_hash, deadline FROM authority_chain_sends
			WHERE tenant_id = $1 AND attempt_id = $2::uuid AND chain_id = $3`,
			inv.TenantID, inv.AttemptID, int64(a.cfg.ChainID)).Scan(&sender, &nonce, &hash, &deadline) // #nosec G115 -- one of chains
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		s = &send{sender: evm.Address(sender), nonce: uint64(nonce), hash: evm.Word(hash), deadline: uint64(deadline.Unix())} // #nosec G115 -- the table keeps both positive
		return nil
	})
	return s, err
}

func (a *Adapter) inTenant(ctx context.Context, tenant string, fn func(*sql.Tx) error) error {
	tx, err := a.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
