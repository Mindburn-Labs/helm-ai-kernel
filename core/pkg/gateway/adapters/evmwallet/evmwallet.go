// Package evmwallet is the gateway's hand on an on-chain agent wallet
// (contract/src/AgentWallet.sol): it pays an invoice from the wallet and ends the
// wallet's session, on BNB Smart Chain Testnet or a chain on this machine.
//
// The gateway decides; the contract holds the owner's limits a second time. The
// gateway's account can pay the owner's list up to the owner's total and nothing
// else, so that is also all a thief of the gateway gets.
//
// One permit sends one transaction. Dispatch signs it, writes its hash and nonce
// down (authority_chain_sends) and only then lets it out, and it never sends a
// second one. The payment carries a deadline the contract enforces and the
// invoice, which the contract pays once. So a lost answer ends: either the
// finalized chain shows the payment, or its deadline is over and it can never
// happen. Observe believes only what every configured node says alike.
package evmwallet

// quantum_posture: signs classical secp256k1 transactions, as the chain demands,
// and binds acts with SHA-256; no post-quantum claim is made.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

const (
	// sendWindow is how long after its dispatch a payment may still enter a
	// block, unless its permit ends before.
	sendWindow = 2 * time.Minute
	// mostGas bounds what a node may say a call needs. A payment takes about 120000.
	mostGas = 2_000_000
	// mostFeeGwei is one whole coin, the highest ceiling an operator can set.
	mostFeeGwei  = 1_000_000_000
	weiInGwei    = 1_000_000_000
	pollInterval = 500 * time.Millisecond
)

// Config is the chain an Adapter pays on.
type Config struct {
	// DB is the gateway's database.
	DB      *sql.DB
	ChainID uint64
	// Nodes are the URLs of the chain's nodes. A payment goes to all of them, and
	// an outcome needs all of them to agree: name nodes of different operators.
	Nodes []string
	// Tokens are the dollar tokens this gateway counts, by contract address.
	Tokens []evm.Address
	// MaxFeeGwei is the most an act may name as its fee limit.
	MaxFeeGwei uint64
	// Wait is how long Dispatch waits for the final block, so that the read-back
	// after it finds the outcome. Default 15 seconds.
	Wait time.Duration
	Now  func() time.Time
}

// Adapter performs the wallet effects.
type Adapter struct {
	cfg   Config
	nodes []*evm.Node
	known sync.Map // wallet address to its terms
}

var (
	_ adapters.Adapter  = (*Adapter)(nil)
	_ adapters.Assessor = (*Adapter)(nil)
)

// New returns the adapter. It asks no node anything.
func New(cfg Config) (*Adapter, error) {
	_, test := chains[cfg.ChainID]
	switch {
	case !test:
		return nil, fmt.Errorf("chain %d is not a test network; the agent wallet holds no real money", cfg.ChainID)
	case cfg.DB == nil || len(cfg.Nodes) == 0 || len(cfg.Tokens) == 0:
		return nil, errors.New("the agent wallet needs the gateway's database, a node and a dollar token")
	case cfg.MaxFeeGwei == 0 || cfg.MaxFeeGwei > mostFeeGwei:
		return nil, fmt.Errorf("the highest fee limit is 1 to %d gwei", mostFeeGwei)
	}
	if cfg.Wait == 0 {
		cfg.Wait = 15 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	a := &Adapter{cfg: cfg}
	for i, url := range cfg.Nodes {
		if slices.Contains(cfg.Nodes[:i], url) {
			return nil, fmt.Errorf("node %d is named twice, and it confirms nothing the second time", i+1)
		}
		node, err := evm.NewNode(url)
		if err != nil {
			return nil, fmt.Errorf("node %d: %w", i+1, err)
		}
		a.nodes = append(a.nodes, node)
	}
	return a, nil
}

var declarations = map[string]adapters.Declaration{
	Pay: {
		EffectType: Pay, RiskClass: adapters.RiskMedium, Idempotent: adapters.IdempotentYes, Observable: adapters.ObservableYes,
		Reversible: adapters.ReversibleNo, Mediation: adapters.MediationEnforced, Grantable: true,
		TargetForm:  "eip155:{chain}:{wallet}:{recipient}",
		Description: "Pays one invoice from the owner's on-chain agent wallet, in test dollars. A payment cannot be taken back.",
		Notes: "The wallet contract holds the owner's list, total, threshold and end time again. From the threshold on it also needs " +
			"the owner's own approval on the chain. Network fees are limited by fee_limit_gwei and are not counted as dollars.",
		ArgumentSchema: payArguments, ResultSchemaID: resultSchemaID, ResultSchema: resultShape,
	},
	Stop: {
		EffectType: Stop, RiskClass: adapters.RiskLow, Idempotent: adapters.IdempotentYes, Observable: adapters.ObservableYes,
		Reversible: adapters.ReversibleNo, Mediation: adapters.MediationEnforced, Grantable: true,
		TargetForm:     "eip155:{chain}:{wallet}",
		Description:    "Ends the wallet's session on the chain. Only the owner's account opens the next one.",
		Notes:          "The owner can do the same without this gateway: stop() from the owner's account.",
		ArgumentSchema: stopArguments, ResultSchemaID: resultSchemaID, ResultSchema: resultShape,
	},
}

// Declarations implements adapters.Adapter.
func (a *Adapter) Declarations() []adapters.Declaration {
	return []adapters.Declaration{declarations[Pay], declarations[Stop]}
}

// Assess implements adapters.Assessor: a payment spends its amount whatever the
// caller quoted, and a wallet pays an invoice once.
func (a *Adapter) Assess(e adapters.Effect) (adapters.Assessment, error) {
	x, r := a.read(e)
	if r != nil {
		return adapters.Assessment{}, r
	}
	spends := adapters.Assessment{Quote: []adapters.Amount{{Unit: Unit, Amount: int64(x.micros)}}} // #nosec G115 -- read bounds it
	if x.pay {
		spends.OnceKey = target(x.chainID, x.wallet) + ":" + x.invoice
	}
	return spends, nil
}

// Prepare implements adapters.Adapter: it has a node run the act without sending
// it, so what the contract refuses is refused before anything is stored. A
// missing approval of the owner on the chain is not refused here: the owner may
// be asked for both yeses at once.
func (a *Adapter) Prepare(ctx context.Context, creds adapters.TokenSource, e adapters.Effect) (*adapters.Preparation, error) {
	x, r := a.read(e)
	if r != nil {
		return nil, r
	}
	if _, r := a.terms(ctx, x.wallet); r != nil {
		return nil, r
	}
	key, r := agentKey(ctx, creds)
	if r != nil {
		return nil, r
	}
	session, r := a.session(ctx, x.wallet)
	if r != nil {
		return nil, r
	}
	call := x.call(session, evm.Word{}, a.now()+uint64(sendWindow/time.Second))
	_, err := a.nodes[0].Do(ctx, "eth_call", request(key.Address(), x.wallet, call), "latest")
	if refusal := refusalOf(err); refusal != nil && refusal.Reason != contracts.ReasonApprovalRequired {
		return nil, refusal
	} else if err != nil && refusal == nil {
		return nil, unreadable(ctx, "the node did not run the act", err)
	}
	return &adapters.Preparation{Declaration: declarations[e.EffectType], Target: e.Target}, nil
}

func request(from, to evm.Address, call []byte) map[string]string {
	return map[string]string{"from": from.String(), "to": to.String(), "data": evm.Hex(call)}
}

func (a *Adapter) now() uint64 { return uint64(a.cfg.Now().Unix()) } // #nosec G115 -- after 1970

// unreadable is the refusal for a node that gave no usable answer. What the node
// wrote goes to the log and never to the caller, who may be a model.
func unreadable(ctx context.Context, what string, err error) *adapters.Refusal {
	slog.WarnContext(ctx, "agent wallet: "+what, "error", err)
	return adapters.Refuse(contracts.ReasonProviderError, "%s", what)
}

func notSent(r *adapters.Refusal) adapters.DispatchResult {
	return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: r.Reason, Detail: r.Detail}
}

func indefinite(detail string) adapters.DispatchResult {
	return adapters.DispatchResult{Status: adapters.DispatchIndefinite, Reason: contracts.ReasonProviderError, Detail: detail}
}

// Dispatch implements adapters.Adapter.
func (a *Adapter) Dispatch(ctx context.Context, creds adapters.TokenSource, e adapters.Effect, permitArgumentDigest []byte) adapters.DispatchResult {
	if r := adapters.CheckPermitDigest(e.Arguments, permitArgumentDigest); r != nil {
		return notSent(r)
	}
	x, r := a.read(e)
	if r != nil {
		return notSent(r)
	}
	inv := e.Invocation
	if inv == nil || inv.TenantID == "" || inv.AttemptID == "" || inv.PermitID == "" || inv.ExpiresAt.IsZero() {
		return notSent(adapters.Refuse(contracts.ReasonPreconditionFailed, "the dispatch carries no invocation"))
	}
	out, mine := a.send(ctx, creds, x, inv)
	if out.Status == adapters.DispatchNotSent && !mine {
		// "Not sent" must hold for the attempt, not only for this call: another call
		// may have sent its transaction, and the contract refuses a second one.
		if sent, err := a.sent(context.WithoutCancel(ctx), inv); err != nil || sent != nil {
			return indefinite("a transaction may have been signed for this attempt before; no second one is")
		}
	}
	if out.Status == adapters.DispatchSent {
		a.settle(ctx, e)
	}
	return out
}

// send signs and sends the attempt's one transaction. mine is whether this call
// is the one that signed it.
func (a *Adapter) send(ctx context.Context, creds adapters.TokenSource, x act, inv *adapters.Invocation) (out adapters.DispatchResult, mine bool) {
	if _, r := a.terms(ctx, x.wallet); r != nil {
		return notSent(r), false
	}
	key, r := agentKey(ctx, creds)
	if r != nil {
		return notSent(r), false
	}
	until := a.cfg.Now().Add(sendWindow)
	if inv.ExpiresAt.Before(until) {
		until = inv.ExpiresAt
	}
	session, r := a.session(ctx, x.wallet)
	if r != nil {
		return notSent(r), false
	}
	tx, price, r := a.build(ctx, x, key.Address(), x.call(session, x.permitWord(inv), uint64(until.Unix()))) // #nosec G115 -- after 1970
	if r != nil {
		return notSent(r), false
	}
	raw, hash, err := a.sign(ctx, inv, key, tx, price, x.feeGwei*weiInGwei/tx.Gas, until)
	if err != nil {
		return notSent(unreadable(ctx, "the transaction could not be written down, so it was not sent", err)), false
	}
	// Everything before this line can take seconds. A stop that came meanwhile
	// still holds the signed transaction back.
	if _, r := agentKey(ctx, creds); r != nil {
		a.forget(ctx, inv)
		return notSent(r), true
	}
	if !a.broadcast(ctx, raw, hash) {
		return indefinite("no node said that it took the transaction"), true
	}
	return adapters.DispatchResult{Status: adapters.DispatchSent}, true
}

// build runs the call on a node to learn its gas, so a refusal of the contract
// comes back before anything is signed. price is what the network asks for one
// unit of gas, in wei.
func (a *Adapter) build(ctx context.Context, x act, from evm.Address, call []byte) (tx evm.Tx, price uint64, r *adapters.Refusal) {
	var chain, gas, ask evm.Quantity
	node := a.nodes[0]
	if err := node.Read(ctx, &chain, "eth_chainId"); err != nil || uint64(chain) != a.cfg.ChainID {
		return tx, 0, unreadable(ctx, "the node is not on this gateway's chain", err)
	}
	if err := node.Read(ctx, &gas, "eth_estimateGas", request(from, x.wallet, call)); err != nil {
		if refusal := refusalOf(err); refusal != nil {
			return tx, 0, refusal
		}
		return tx, 0, unreadable(ctx, "the network would not run the act", err)
	}
	if err := node.Read(ctx, &ask, "eth_gasPrice"); err != nil {
		return tx, 0, unreadable(ctx, "the network's fee could not be read", err)
	}
	if gas == 0 || gas > mostGas {
		return tx, 0, unreadable(ctx, "the node names no usable amount of gas", nil)
	}
	tx = evm.Tx{ChainID: a.cfg.ChainID, Gas: uint64(gas) * 5 / 4, To: &x.wallet, Data: call}
	price = max(uint64(ask), 1)
	if price > x.feeGwei*weiInGwei/tx.Gas {
		return tx, 0, adapters.Refuse(contracts.ReasonPreconditionFailed, "the network asks for a higher fee than fee_limit_gwei allows")
	}
	return tx, price, nil
}

// broadcast gives the same signed bytes to every node. That is one transaction,
// however many take it.
func (a *Adapter) broadcast(ctx context.Context, raw []byte, hash evm.Word) (taken bool) {
	for i, node := range a.nodes {
		var got evm.Word
		err := node.Read(ctx, &got, "eth_sendRawTransaction", evm.Hex(raw))
		if err != nil || got != hash {
			slog.WarnContext(ctx, "agent wallet: a node did not take a transaction", "node", i+1, "transaction", evm.Hex(hash[:]), "error", err)
			continue
		}
		taken = true
	}
	return taken
}

// settle waits until the outcome can be read, or for a while. The caller's
// read-back decides; this only lets it find an answer at once.
func (a *Adapter) settle(ctx context.Context, e adapters.Effect) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Wait)
	defer cancel()
	for a.Observe(ctx, nil, e).Outcome == adapters.OutcomeUnknown {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pollInterval):
		}
	}
}

func agentKey(ctx context.Context, creds adapters.TokenSource) (*evm.Key, *adapters.Refusal) {
	const none = "the gateway holds no wallet key for this tenant"
	if creds == nil {
		return nil, adapters.NoCredential(nil, none)
	}
	secret, err := creds.Token(ctx)
	if err != nil {
		return nil, adapters.NoCredential(err, none)
	}
	key, err := evm.ParseKey(secret)
	if err != nil {
		return nil, adapters.NoCredential(nil, none)
	}
	return key, nil
}
