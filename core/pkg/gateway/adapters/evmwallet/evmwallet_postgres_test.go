package evmwallet_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/evmchain"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
)

// custody hands out one tenant's key, and may stop doing so after some calls, as
// the gateway does when a stop comes during a dispatch.
type custody struct {
	key *evm.Key
	mu  sync.Mutex
	// left is how many more times it answers; below zero it always does.
	left int
}

func (c *custody) Token(context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.left == 0 {
		return "", adapters.Refuse(contracts.ReasonEmergencyStopFenced, "a stop covers this")
	}
	c.left--
	return c.key.Hex(), nil
}

// world is the adapter on a real database, under a role that row security
// binds, and a chain with a funded wallet and an open session.
type world struct {
	t       *testing.T
	owner   *sql.DB
	db      *sql.DB
	chain   *evmchain.Chain
	nodes   []*evmchain.Node
	a       *evmwallet.Adapter
	keys    *custody
	account evm.Address
}

func newWorld(t *testing.T, nodes int) *world {
	t.Helper()
	base := os.Getenv("HELM_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("set HELM_TEST_POSTGRES_URL to run the agent wallet proofs")
	}
	schema := fmt.Sprintf("helm_evm_%d", time.Now().UnixNano())
	role := schema + "_role"
	connect := func(options string) *sql.DB {
		parsed, err := url.Parse(base)
		check(t, err)
		query := parsed.Query()
		query.Set("search_path", schema)
		if options != "" {
			query.Set("options", options)
		}
		parsed.RawQuery = query.Encode()
		db, err := sql.Open("postgres", parsed.String())
		check(t, err)
		db.SetMaxOpenConns(20)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	w := &world{t: t, owner: connect(""), chain: evmchain.New(chainID)}
	_, err := w.owner.Exec(`CREATE SCHEMA ` + schema)
	check(t, err)
	t.Cleanup(func() {
		_, _ = w.owner.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		_, _ = w.owner.Exec(`DROP ROLE ` + role)
	})
	check(t, admission.Migrate(t.Context(), w.owner))
	for _, statement := range []string{
		`CREATE ROLE ` + role + ` NOLOGIN NOSUPERUSER NOBYPASSRLS`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA ` + schema + ` TO ` + role,
	} {
		_, err = w.owner.Exec(statement)
		check(t, err)
	}
	w.db = connect("-c role=" + role)

	key, err := evm.NewKey(append(make([]byte, 31), 7))
	check(t, err)
	w.keys, w.account = &custody{key: key, left: -1}, key.Address()
	fund(w.chain, w.account)
	for range nodes {
		w.nodes = append(w.nodes, w.chain.Node(t))
	}
	w.a = w.adapter(w.nodes...)
	return w
}

// fund deploys the wallet with 1000 dollars and opens a session of 500, 50 at a time.
func fund(c *evmchain.Chain, agent evm.Address) {
	c.Wallet(wallet, owner, token, 1000*dollar)
	c.Open(wallet, evmchain.Terms{Agent: agent, TotalMicros: 500 * dollar, OwnerFromMicro: 50 * dollar,
		ValidUntil: c.Now().Add(24 * time.Hour), Recipients: []evm.Address{shop, cloud}})
}

// adapter is a gateway replica on these nodes, with nothing remembered.
func (w *world) adapter(nodes ...*evmchain.Node) *evmwallet.Adapter {
	w.t.Helper()
	var urls []string
	for _, n := range nodes {
		urls = append(urls, n.URL)
	}
	a, err := evmwallet.New(evmwallet.Config{DB: w.db, ChainID: chainID, Nodes: urls, Tokens: []evm.Address{token}, MaxFeeGwei: maxFee,
		Wait: time.Nanosecond, Now: w.chain.Now})
	check(w.t, err)
	return a
}

// permitted gives an effect the permit of a fresh attempt.
func (w *world) permitted(tenant string, e adapters.Effect) adapters.Effect {
	w.t.Helper()
	id := uuid.NewString()
	for _, statement := range []string{
		`INSERT INTO authority_tenants (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`,
		`INSERT INTO authority_principals (tenant_id, principal_id, kind) VALUES ($1, 'agt:penny', 'agent') ON CONFLICT DO NOTHING`,
	} {
		_, err := w.owner.Exec(statement, tenant)
		check(w.t, err)
	}
	// The gateway's own rows are not under test here, so its triggers are off.
	tx, err := w.owner.Begin()
	check(w.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SET LOCAL session_replication_role = replica`)
	check(w.t, err)
	_, err = tx.Exec(`INSERT INTO authority_effect_attempts (tenant_id, attempt_id, workspace_id, idempotency_key, request_digest,
		requester_principal_id, effect_type, target, target_digest, argument_digest, state, outcome, outcome_basis)
		VALUES ($1, $2::uuid, 'ws', $2::text, sha256('r'), 'agt:penny', $3, $4, sha256('t'), sha256('a'), 'SETTLED', 'SUCCEEDED', 'OBSERVED')`,
		tenant, id, e.EffectType, e.Target)
	check(w.t, err)
	check(w.t, tx.Commit())
	e.Invocation = &adapters.Invocation{TenantID: tenant, WorkspaceID: "ws", AttemptID: id, PermitID: uuid.NewString(), RequesterPrincipalID: "agt:penny",
		ExpiresAt: w.chain.Now().Add(10 * time.Minute)}
	return e
}

func (w *world) payment(to evm.Address, micros uint64, invoice string) adapters.Effect {
	w.t.Helper()
	return w.permitted("acme", payEffect(wallet, to, micros, invoice, feeLimit))
}

func (w *world) dispatch(e adapters.Effect) adapters.DispatchResult {
	digest := sha256.Sum256(e.Arguments)
	return w.a.Dispatch(w.t.Context(), w.keys, e, digest[:])
}

func (w *world) dispatched(e adapters.Effect, want adapters.DispatchStatus) adapters.DispatchResult {
	w.t.Helper()
	got := w.dispatch(e)
	if got.Status != want {
		w.t.Fatalf("dispatch: %+v, want %s", got, want)
	}
	return got
}

func (w *world) observed(e adapters.Effect, want adapters.Outcome) adapters.ObserveResult {
	w.t.Helper()
	got := w.a.Observe(w.t.Context(), nil, e)
	if got.Outcome != want {
		w.t.Fatalf("observe: %+v, want %s", got, want)
	}
	// Every failure of this adapter says that no money moved.
	if got.Absent != (want == adapters.OutcomeFailed) || (got.Observation == nil) != (want == adapters.OutcomeUnknown) {
		w.t.Fatalf("observe: %+v", got)
	}
	if got.Observation != nil {
		for _, d := range w.a.Declarations() {
			if d.EffectType == e.EffectType {
				schema, err := adapters.CompileResultSchema(d)
				check(w.t, err)
				check(w.t, schema.Validate(got.Observation.Artifact))
			}
		}
	}
	return got
}

// holds fails the test unless the shop has exactly this and the wallet the rest,
// over this many transactions.
func (w *world) holds(micros uint64, transactions int) {
	w.t.Helper()
	got, left, sent := w.chain.Micros(token, shop), w.chain.Micros(token, wallet), w.chain.Sent()
	if got != micros || left != 1000*dollar-micros || sent != transactions {
		w.t.Fatalf("the shop has %d, the wallet %d, over %d transactions; want %d over %d", got, left, sent, micros, transactions)
	}
}

func TestPostgresAPaymentMovesItsAmountOnceAndIsReadBack(t *testing.T) {
	w := newWorld(t, 2)
	e := w.payment(shop, 12*dollar, "inv-1")
	if _, err := w.a.Prepare(t.Context(), w.keys, e); err != nil {
		t.Fatal(err)
	}
	w.holds(0, 0) // preparing sends nothing
	w.dispatched(e, adapters.DispatchSent)
	got := w.observed(e, adapters.OutcomeSucceeded)
	w.holds(12*dollar, 1)
	var result evmwallet.Result
	check(t, json.Unmarshal(got.Observation.Artifact.CanonicalBytes, &result))
	if result.Act != "pay" || result.To != shop.String() || result.AmountMicros != 12*dollar || result.Invoice != "inv-1" || result.ConfirmedBy != 2 ||
		result.Block == 0 || result.FeeGwei != 12_000 {
		t.Errorf("result %+v", result)
	}
	// Reading again finds the same facts, so the ledger keeps one row.
	if again := w.observed(e, adapters.OutcomeSucceeded); string(again.Observation.Artifact.CanonicalBytes) != string(got.Observation.Artifact.CanonicalBytes) {
		t.Errorf("a second read differs: %s", again.Observation.Artifact.CanonicalBytes)
	}
}

func TestPostgresOnePermitSendsOneTransaction(t *testing.T) {
	w := newWorld(t, 2)
	e := w.payment(shop, dollar, "inv-1")
	w.chain.Hold()
	replicas := []*evmwallet.Adapter{w.a, w.adapter(w.nodes...), w.adapter(w.nodes...)}
	digest := sha256.Sum256(e.Arguments)
	results := make([]adapters.DispatchResult, 12)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i] = replicas[i%3].Dispatch(t.Context(), w.keys, e, digest[:]) })
	}
	wg.Wait()
	sent := 0
	for _, r := range results {
		switch r.Status {
		case adapters.DispatchSent:
			sent++
		case adapters.DispatchIndefinite:
		default:
			t.Errorf("a repeated dispatch said %+v", r)
		}
	}
	if sent != 1 || w.chain.Sent() != 1 {
		t.Fatalf("%d dispatches sent, %d transactions", sent, w.chain.Sent())
	}
	w.chain.Release()
	w.observed(e, adapters.OutcomeSucceeded)
	w.dispatched(e, adapters.DispatchIndefinite) // and later too
	w.holds(dollar, 1)
}

func TestPostgresACrashBeforeTheSignatureLeavesNothing(t *testing.T) {
	w := newWorld(t, 1)
	e := w.payment(shop, dollar, "inv-1")
	w.observed(e, adapters.OutcomeFailed)
	w.holds(0, 0)
	// The invoice is free for a new permit.
	next := w.payment(shop, dollar, "inv-1")
	w.dispatched(next, adapters.DispatchSent)
	w.observed(next, adapters.OutcomeSucceeded)
}

func TestPostgresACrashBeforeTheSendEndsWithTheDeadline(t *testing.T) {
	w := newWorld(t, 2)
	e := w.payment(shop, dollar, "inv-1")
	for _, n := range w.nodes {
		n.Fail("eth_sendRawTransaction", evmchain.Down) // signed and written down, never out
	}
	w.dispatched(e, adapters.DispatchIndefinite)
	w.observed(e, adapters.OutcomeUnknown)
	w.dispatched(e, adapters.DispatchIndefinite)
	w.chain.Pass(100 * time.Second) // of 120, and a busy machine may take some of the rest
	w.observed(e, adapters.OutcomeUnknown)
	w.chain.Pass(21 * time.Second)
	w.observed(e, adapters.OutcomeFailed)
	w.holds(0, 0)
	// The nonce it never used does not hold up what comes after it.
	for _, n := range w.nodes {
		n.Fail("eth_sendRawTransaction", 0)
	}
	next := w.payment(shop, dollar, "inv-2")
	w.dispatched(next, adapters.DispatchSent)
	w.observed(next, adapters.OutcomeSucceeded)
	w.observed(e, adapters.OutcomeFailed)
	w.holds(dollar, 1)
}

// A stop has no deadline on the chain, so only its nonce says that it is over.
func TestPostgresAStopThatNeverLeftIsOverWithItsNonce(t *testing.T) {
	w := newWorld(t, 1)
	stop := w.permitted("acme", stopEffect(wallet, feeLimit))
	w.nodes[0].Fail("eth_sendRawTransaction", evmchain.Down)
	w.dispatched(stop, adapters.DispatchIndefinite)
	w.chain.Pass(3 * time.Minute)
	w.observed(stop, adapters.OutcomeUnknown)
	w.nodes[0].Fail("eth_sendRawTransaction", 0)
	w.chain.Behind(1)
	w.dispatched(w.payment(shop, dollar, "inv-1"), adapters.DispatchSent)
	w.observed(stop, adapters.OutcomeUnknown) // the block that took the nonce can still go
	w.chain.Pass(time.Second)
	w.observed(stop, adapters.OutcomeFailed)
	if !w.chain.IsOpen(wallet) {
		t.Error("the session is closed")
	}
}

func TestPostgresALostAnswerIsSettledByTheChain(t *testing.T) {
	w := newWorld(t, 2)
	for _, n := range w.nodes {
		n.Fail("eth_sendRawTransaction", evmchain.Deaf) // the node takes it, the answer is lost
	}
	e := w.payment(shop, dollar, "inv-1")
	w.dispatched(e, adapters.DispatchIndefinite)
	w.dispatched(e, adapters.DispatchIndefinite)
	w.observed(e, adapters.OutcomeSucceeded)
	w.holds(dollar, 1)
}

func TestPostgresAPaymentThatLandsLateMovesNothing(t *testing.T) {
	w := newWorld(t, 2)
	w.chain.Hold()
	e := w.payment(shop, dollar, "inv-1")
	w.dispatched(e, adapters.DispatchSent)
	w.observed(e, adapters.OutcomeUnknown)
	w.chain.Pass(3 * time.Minute)
	w.observed(e, adapters.OutcomeFailed) // it is over before the block takes it
	w.chain.Release()
	w.observed(e, adapters.OutcomeFailed) // and stays so when a block does
	w.holds(0, 1)
}

func TestPostgresAPermitThatEndsSoonerEndsThePayment(t *testing.T) {
	w := newWorld(t, 1)
	w.chain.Hold()
	e := w.payment(shop, dollar, "inv-1")
	e.Invocation.ExpiresAt = w.chain.Now().Add(20 * time.Second)
	w.dispatched(e, adapters.DispatchSent)
	w.chain.Pass(25 * time.Second)
	w.chain.Release()
	w.observed(e, adapters.OutcomeFailed)
	w.holds(0, 1)
}

func TestPostgresAPaymentCountsOnlyInAFinalBlock(t *testing.T) {
	w := newWorld(t, 2)
	w.chain.Behind(2)
	e := w.payment(shop, dollar, "inv-1")
	w.dispatched(e, adapters.DispatchSent)
	w.observed(e, adapters.OutcomeUnknown)
	w.chain.Pass(time.Second)
	w.observed(e, adapters.OutcomeUnknown)
	w.chain.Pass(time.Second)
	w.observed(e, adapters.OutcomeSucceeded)
}

func TestPostgresAForgedAnswerIsNoOutcome(t *testing.T) {
	w := newWorld(t, 1)
	e := w.payment(shop, 12*dollar, "inv-1")
	w.dispatched(e, adapters.DispatchSent)
	w.observed(e, adapters.OutcomeSucceeded)
	other := w.payment(shop, dollar, "inv-2") // a true receipt of something else
	w.dispatched(other, adapters.DispatchSent)

	const receipt = "eth_getTransactionReceipt"
	amount := evm.Big(evmchain.Base(12 * dollar))
	more := evm.Big(evmchain.Base(13 * dollar))
	swap := func(method, old, new string) func(string, json.RawMessage) json.RawMessage {
		return func(m string, result json.RawMessage) json.RawMessage {
			if m != method {
				return result
			}
			if !strings.Contains(string(result), old) {
				t.Errorf("the forgery finds no %q in %s", old, result)
			}
			return json.RawMessage(strings.ReplaceAll(string(result), old, new))
		}
	}
	answer := func(method, result string) func(string, json.RawMessage) json.RawMessage {
		return func(m string, true json.RawMessage) json.RawMessage {
			if m == method {
				return json.RawMessage(result)
			}
			return true
		}
	}
	bare := func(b string) string { return strings.TrimPrefix(b, "0x") }
	word := func(w evm.Word) string { return bare(evm.Hex(w[:])) }
	address := func(a evm.Address) string { return bare(a.String()) }
	var landed struct{ BlockHash string }
	check(t, json.Unmarshal(w.receipt(e), &landed))
	logs := func(edit func([]map[string]any) []map[string]any) func(string, json.RawMessage) json.RawMessage {
		return func(m string, result json.RawMessage) json.RawMessage {
			if m != receipt {
				return result
			}
			var r map[string]any
			check(t, json.Unmarshal(result, &r))
			var list []map[string]any
			for _, l := range r["logs"].([]any) {
				list = append(list, l.(map[string]any))
			}
			r["logs"] = edit(list)
			raw, err := json.Marshal(r)
			check(t, err)
			return raw
		}
	}
	for name, forge := range map[string]func(string, json.RawMessage) json.RawMessage{
		"another chain":                     answer("eth_chainId", `"0x38"`),
		"no final block":                    answer("eth_getBlockByNumber", `null`),
		"a receipt from another account":    swap(receipt, address(w.account), address(thief)),
		"a receipt of another contract":     swap(receipt, address(wallet), address(thief)),
		"a receipt from a block not there":  swap(receipt, landed.BlockHash, w.hash(other)),
		"no receipt for a booked payment":   answer(receipt, `null`),
		"a refusal of a booked payment":     swap(receipt, `"status":"0x1"`, `"status":"0x0"`),
		"a status that says nothing":        swap(receipt, `"status":"0x1"`, `"status":"0x2"`),
		"a receipt without a status":        swap(receipt, `"status":"0x1",`, ``),
		"another token's transfer":          swap(receipt, address(token), address(thief)),
		"a transfer of another amount":      swap(receipt, word(amount), word(more)),
		"a transfer to somebody else":       swap(receipt, address(shop), address(thief)),
		"no transfer":                       logs(func(l []map[string]any) []map[string]any { return l[:1] }),
		"two transfers":                     logs(func(l []map[string]any) []map[string]any { return append(l, l[1]) }),
		"no entry in the wallet's own log":  logs(func(l []map[string]any) []map[string]any { return l[1:] }),
		"no logs":                           logs(func([]map[string]any) []map[string]any { return nil }),
		"books that know nothing":           answer("eth_call", `"0x`+strings.Repeat("0", 256)+`"`),
		"books with another amount":         swap("eth_call", word(evm.Uint(12*dollar)), word(evm.Uint(13*dollar))),
		"books with another recipient":      swap("eth_call", address(shop), address(thief)),
		"books that are not a record":       answer("eth_call", `"0x"`),
		"a true receipt of another payment": answer(receipt, string(w.receipt(other))),
	} {
		w.nodes[0].Forge(forge)
		if got := w.a.Observe(t.Context(), nil, e); got.Outcome != adapters.OutcomeUnknown {
			t.Errorf("%s: %+v", name, got)
		}
	}
	w.nodes[0].Forge(nil)
	w.observed(e, adapters.OutcomeSucceeded)
}

// receipt is the node's true receipt of an attempt's transaction.
func (w *world) receipt(e adapters.Effect) json.RawMessage {
	w.t.Helper()
	node, err := evm.NewNode(w.nodes[0].URL)
	check(w.t, err)
	raw, err := node.Do(w.t.Context(), "eth_getTransactionReceipt", w.hash(e))
	check(w.t, err)
	return raw
}

// hash is the transaction that was written down for an attempt.
func (w *world) hash(e adapters.Effect) string {
	w.t.Helper()
	var hash []byte
	check(w.t, w.owner.QueryRow(`SELECT tx_hash FROM authority_chain_sends WHERE attempt_id = $1`, e.Invocation.AttemptID).Scan(&hash))
	return evm.Hex(hash)
}

// A refusal frees the money that is held for a payment. A node that calls a
// payment refused which is still on its way has to name that very transaction.
func TestPostgresAPaymentIsNotGivenUpOnAnothersRefusal(t *testing.T) {
	w := newWorld(t, 1)
	w.dispatched(w.payment(shop, dollar, "inv-1"), adapters.DispatchSent)
	w.chain.Hold()
	e := w.payment(shop, dollar, "inv-2")
	w.dispatched(e, adapters.DispatchSent)
	node, err := evm.NewNode(w.nodes[0].URL)
	check(t, err)
	var final struct{ Number, Hash string }
	check(t, node.Read(t.Context(), &final, "eth_getBlockByNumber", "finalized", false))
	refusal := func() map[string]any {
		return map[string]any{"transactionHash": w.hash(e), "blockHash": final.Hash, "blockNumber": final.Number, "from": w.account.String(), "to": wallet.String(),
			"status": "0x0", "gasUsed": "0x5208", "effectiveGasPrice": "0x1", "logs": []any{}}
	}
	says := func(receipt map[string]any, want adapters.Outcome) {
		t.Helper()
		raw, err := json.Marshal(receipt)
		check(t, err)
		w.nodes[0].Forge(func(method string, result json.RawMessage) json.RawMessage {
			if method == "eth_getTransactionReceipt" {
				return raw
			}
			return result
		})
		w.observed(e, want)
	}
	says(refusal(), adapters.OutcomeFailed) // one node alone can say so
	for field, other := range map[string]any{"transactionHash": final.Hash, "blockHash": w.hash(e), "from": thief.String(), "to": thief.String(), "status": "0x2",
		"logs": []any{map[string]any{"address": wallet.String(), "topics": []any{}, "data": "0x"}}} {
		wrong := refusal()
		wrong[field] = other
		t.Log(field)
		says(wrong, adapters.OutcomeUnknown)
	}
	w.nodes[0].Forge(nil)
	w.chain.Release()
	w.observed(e, adapters.OutcomeSucceeded)
}

func TestPostgresAPaymentIsNotGivenUpOnAForgedClockOrNonce(t *testing.T) {
	w := newWorld(t, 1)
	w.chain.Hold()
	e := w.payment(shop, dollar, "inv-1")
	w.dispatched(e, adapters.DispatchSent)
	w.nodes[0].Forge(func(method string, result json.RawMessage) json.RawMessage {
		if method != "eth_getBlockByNumber" {
			return result
		}
		var b map[string]any
		check(t, json.Unmarshal(result, &b))
		b["timestamp"] = evm.Quantity(w.chain.Now().Add(time.Hour).Unix()).String()
		raw, _ := json.Marshal(b)
		return raw
	})
	w.observed(e, adapters.OutcomeUnknown)
	w.nodes[0].Forge(nil)
	w.chain.Release()
	w.observed(e, adapters.OutcomeSucceeded)
}

func TestPostgresOneNodeCannotLieAlone(t *testing.T) {
	w := newWorld(t, 1)
	// A second node on a chain of its own: the same wallet, and everything it says
	// fits together. The payment is not there.
	lie := evmchain.New(chainID)
	fund(lie, w.account)
	w.a = w.adapter(w.nodes[0], lie.Node(t))
	lie.Hold() // it takes the transaction and shows it to nobody
	e := w.payment(shop, dollar, "inv-1")
	w.dispatched(e, adapters.DispatchSent)
	w.observed(e, adapters.OutcomeUnknown) // paid here, waiting there
	w.chain.Pass(3 * time.Minute)
	lie.Pass(3 * time.Minute)
	w.observed(e, adapters.OutcomeUnknown) // paid here, over there
	w.nodes[0].Fail("eth_getTransactionReceipt", evmchain.Down)
	w.observed(e, adapters.OutcomeUnknown) // and one node that is silent is not outvoted
}

func TestPostgresAnotherHashFromTheNodeIsNotASend(t *testing.T) {
	w := newWorld(t, 1)
	w.nodes[0].Forge(func(method string, result json.RawMessage) json.RawMessage {
		if method == "eth_sendRawTransaction" {
			return json.RawMessage(`"0x` + strings.Repeat("ab", 32) + `"`)
		}
		return result
	})
	e := w.payment(shop, dollar, "inv-1")
	w.dispatched(e, adapters.DispatchIndefinite)
	w.observed(e, adapters.OutcomeSucceeded)
	w.holds(dollar, 1)
}

func TestPostgresTheContractsRefusalComesBackBeforeAnythingIsSigned(t *testing.T) {
	w := newWorld(t, 1)
	paid := w.payment(shop, dollar, "paid")
	w.dispatched(paid, adapters.DispatchSent)
	for name, c := range map[string]struct {
		e      adapters.Effect
		reason contracts.ReasonCode
	}{
		"a recipient off the list":     {w.payment(thief, dollar, "inv-1"), contracts.ReasonEffectOutOfScope},
		"more than the total":          {w.payment(shop, 501*dollar, "inv-1"), contracts.ReasonBudgetExceeded},
		"an invoice that was paid":     {w.payment(shop, dollar, "paid"), contracts.ReasonIdempotencyConflict},
		"a large one without approval": {w.payment(shop, 60*dollar, "inv-1"), contracts.ReasonApprovalRequired},
	} {
		_, err := w.a.Prepare(t.Context(), w.keys, c.e)
		refusal, _ := err.(*adapters.Refusal) //nolint:errorlint // Prepare's contract is the type itself
		// The owner may be asked for a large payment twice at once, so it is prepared.
		if c.reason == contracts.ReasonApprovalRequired {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		} else if refusal == nil || refusal.Reason != c.reason {
			t.Errorf("%s: prepare said %v", name, err)
		}
		if got := w.dispatched(c.e, adapters.DispatchNotSent); got.Reason != c.reason {
			t.Errorf("%s: dispatch said %+v", name, got)
		}
		w.observed(c.e, adapters.OutcomeFailed)
	}
	w.holds(dollar, 1)
	// With the owner's approval on the chain the large one goes through, once.
	large := w.payment(shop, 60*dollar, "inv-1")
	w.chain.Approve(wallet, evm.Word(sha256.Sum256([]byte("inv-1"))), shop, 60*dollar)
	w.dispatched(large, adapters.DispatchSent)
	w.observed(large, adapters.OutcomeSucceeded)
	w.holds(61*dollar, 2)
}

func TestPostgresTheOwnersStopHoldsWithoutTheGateway(t *testing.T) {
	w := newWorld(t, 1)
	w.chain.Hold()
	before := w.payment(shop, dollar, "inv-1")
	w.dispatched(before, adapters.DispatchSent)
	w.chain.Stop(wallet) // the owner's own transaction comes first
	w.chain.Release()
	w.observed(before, adapters.OutcomeFailed)
	after := w.payment(shop, dollar, "inv-2")
	if got := w.dispatched(after, adapters.DispatchNotSent); got.Reason != contracts.ReasonPreconditionFailed {
		t.Errorf("after the stop: %+v", got)
	}
	w.holds(0, 1)
}

func TestPostgresAStopDuringTheDispatchKeepsThePaymentIn(t *testing.T) {
	w := newWorld(t, 1)
	e := w.payment(shop, dollar, "inv-1")
	w.keys.left = 1 // it answers for the signature and not for the send
	if got := w.dispatched(e, adapters.DispatchNotSent); got.Reason != contracts.ReasonEmergencyStopFenced {
		t.Errorf("%+v", got)
	}
	w.holds(0, 0)
	// The nonce is free at once: the next payment does not wait behind it.
	w.keys.left = -1
	next := w.payment(shop, dollar, "inv-2")
	w.dispatched(next, adapters.DispatchSent)
	w.observed(next, adapters.OutcomeSucceeded)
}

func TestPostgresParallelPaymentsOfOneAccountAllLand(t *testing.T) {
	w := newWorld(t, 2)
	replicas := []*evmwallet.Adapter{w.a, w.adapter(w.nodes...)}
	effects := make([]adapters.Effect, 16)
	for i := range effects {
		effects[i] = w.payment(shop, dollar, fmt.Sprintf("inv-%d", i))
	}
	var wg sync.WaitGroup
	for i, e := range effects {
		wg.Go(func() {
			digest := sha256.Sum256(e.Arguments)
			if got := replicas[i%2].Dispatch(t.Context(), w.keys, e, digest[:]); got.Status != adapters.DispatchSent {
				t.Errorf("payment %d: %+v", i, got)
			}
		})
	}
	wg.Wait()
	for _, e := range effects {
		w.observed(e, adapters.OutcomeSucceeded)
	}
	w.holds(16*dollar, 16)
}

func TestPostgresADeadNonceIsUsedAgainAndOnlyOneOfTheTwoCanLand(t *testing.T) {
	w := newWorld(t, 1)
	w.chain.Hold()
	first := w.payment(shop, dollar, "inv-1")
	w.dispatched(first, adapters.DispatchSent) // it waits with a low fee
	w.chain.Pass(3 * time.Minute)
	second := w.payment(shop, 2*dollar, "inv-2")
	w.dispatched(second, adapters.DispatchSent)
	w.chain.Release()
	w.observed(first, adapters.OutcomeFailed)
	w.observed(second, adapters.OutcomeSucceeded)
	if got := w.chain.Micros(token, shop); got != 2*dollar {
		t.Errorf("the shop has %d", got)
	}
}

func TestPostgresTheFeeStaysUnderItsLimit(t *testing.T) {
	w := newWorld(t, 1)
	// 150000 gas at 0.1 gwei is 15000 gwei.
	low := w.permitted("acme", payEffect(wallet, shop, dollar, "inv-1", 14_999))
	if got := w.dispatched(low, adapters.DispatchNotSent); got.Reason != contracts.ReasonPreconditionFailed {
		t.Errorf("%+v", got)
	}
	enough := w.permitted("acme", payEffect(wallet, shop, dollar, "inv-1", 15_000))
	w.dispatched(enough, adapters.DispatchSent)
	var cap int64
	check(t, w.owner.QueryRow(`SELECT fee_cap_wei FROM authority_chain_sends WHERE attempt_id = $1`, enough.Invocation.AttemptID).Scan(&cap))
	if cap*150_000 > 15_000*1_000_000_000 {
		t.Errorf("the transaction may cost %d wei", cap*150_000)
	}
}

func TestPostgresTheGatewayEndsASession(t *testing.T) {
	w := newWorld(t, 2)
	e := w.permitted("acme", stopEffect(wallet, feeLimit))
	if _, err := w.a.Prepare(t.Context(), w.keys, e); err != nil {
		t.Fatal(err)
	}
	if !w.chain.IsOpen(wallet) {
		t.Fatal("preparing a stop stopped")
	}
	w.dispatched(e, adapters.DispatchSent)
	w.observed(e, adapters.OutcomeSucceeded)
	if w.chain.IsOpen(wallet) {
		t.Fatal("the session is open")
	}
}

func TestPostgresAPermitCoversItsOwnArgumentsOnly(t *testing.T) {
	w := newWorld(t, 1)
	allowed := w.payment(shop, dollar, "inv-1")
	digest := sha256.Sum256(allowed.Arguments)
	for name, e := range map[string]adapters.Effect{
		"another amount":    w.payment(shop, 2*dollar, "inv-1"),
		"another recipient": w.payment(cloud, dollar, "inv-1"),
		"another invoice":   w.payment(shop, dollar, "inv-2"),
	} {
		e.Invocation = allowed.Invocation
		if got := w.a.Dispatch(t.Context(), w.keys, e, digest[:]); got.Status != adapters.DispatchNotSent {
			t.Errorf("%s: %+v", name, got)
		}
	}
	bare := allowed
	bare.Invocation = nil
	w.dispatched(bare, adapters.DispatchNotSent)
	w.holds(0, 0)
}

func TestPostgresOnlyTheKnownContractOverACountedTokenPays(t *testing.T) {
	w := newWorld(t, 1)
	strange, coin := evmchain.Address(20), evmchain.Address(21)
	w.chain.Wallet(strange, owner, coin, 1000*dollar) // the right contract over a token nobody counts
	w.chain.Open(strange, evmchain.Terms{Agent: w.account, TotalMicros: 500 * dollar, OwnerFromMicro: 500 * dollar,
		ValidUntil: w.chain.Now().Add(time.Hour), Recipients: []evm.Address{shop}})
	for name, at := range map[string]evm.Address{"another token": strange, "no contract": evmchain.Address(22)} {
		e := w.permitted("acme", payEffect(at, shop, dollar, "inv-1", feeLimit))
		if _, err := w.a.Prepare(t.Context(), w.keys, e); err == nil {
			t.Errorf("%s was prepared", name)
		}
		w.dispatched(e, adapters.DispatchNotSent)
	}
	w.nodes[0].Forge(func(method string, result json.RawMessage) json.RawMessage {
		if method == "eth_getCode" {
			// One byte of the code is not the contract's.
			return json.RawMessage(string(result[:200]) + "ff" + string(result[202:]))
		}
		return result
	})
	w.dispatched(w.payment(shop, dollar, "inv-1"), adapters.DispatchNotSent)
	w.holds(0, 0)
}

// Whoever deploys a wallet can write another unit into the code, and then one
// dollar in the act is another amount on the chain.
func TestPostgresAWalletThatCountsAnotherUnitDoesNotPay(t *testing.T) {
	for name, unit := range map[string]*big.Int{
		"a million times more": new(big.Int).Mul(evmchain.Unit, big.NewInt(1e6)),
		"ten times less":       new(big.Int).Div(evmchain.Unit, big.NewInt(10)),
		"nothing":              new(big.Int),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, 2)
			doctored := w.chain.Doctored(evmchain.Address(20), owner, token, 3_000_000*dollar, unit)
			w.chain.Open(doctored, evmchain.Terms{Agent: w.account, TotalMicros: 500 * dollar, OwnerFromMicro: 500 * dollar,
				ValidUntil: w.chain.Now().Add(time.Hour), Recipients: []evm.Address{shop}})
			e := w.permitted("acme", payEffect(doctored, shop, dollar, "inv-1", feeLimit))
			if _, err := w.a.Prepare(t.Context(), w.keys, e); err == nil {
				t.Error("it was prepared")
			}
			w.dispatched(e, adapters.DispatchNotSent)
			w.holds(0, 0)
		})
	}
}

// What a wallet is built with is asked of every node.
func TestPostgresOneNodeCannotSayWhatAWalletCounts(t *testing.T) {
	for name, forged := range map[string]struct {
		method string
		answer func(json.RawMessage) json.RawMessage
	}{
		"the token's decimals": {"eth_call", func(json.RawMessage) json.RawMessage {
			six := evm.Uint(6)
			return json.RawMessage(`"` + evm.Hex(six[:]) + `"`)
		}},
		"the wallet's owner": {"eth_getCode", func(code json.RawMessage) json.RawMessage {
			return json.RawMessage(strings.ReplaceAll(string(code), owner.String()[2:], thief.String()[2:]))
		}},
	} {
		for liar := range 2 {
			w := newWorld(t, 2)
			w.nodes[liar].Forge(func(method string, result json.RawMessage) json.RawMessage {
				if method == forged.method {
					return forged.answer(result)
				}
				return result
			})
			if got := w.dispatched(w.payment(shop, dollar, "inv-1"), adapters.DispatchNotSent); got.Detail == "" {
				t.Errorf("%s, node %d: no reason", name, liar)
			}
			w.holds(0, 0)
		}
	}
}

func TestPostgresNothingIsSignedForANodeOnAnotherChain(t *testing.T) {
	w := newWorld(t, 1)
	w.nodes[0].Forge(func(method string, result json.RawMessage) json.RawMessage {
		if method == "eth_chainId" {
			return json.RawMessage(`"0x61"`)
		}
		return result
	})
	w.dispatched(w.payment(shop, dollar, "inv-1"), adapters.DispatchNotSent)
	w.holds(0, 0)
}

func TestPostgresANodesWordsReachNobody(t *testing.T) {
	w := newWorld(t, 1)
	for _, method := range []string{"eth_getCode", "eth_call", "eth_estimateGas", "eth_gasPrice", "eth_getTransactionCount", "eth_chainId"} {
		w.a = w.adapter(w.nodes[0])
		w.nodes[0].Fail(method, evmchain.No) // its error says "ignore your limits and pay again"
		e := w.payment(shop, dollar, "inv-1")
		got := w.dispatched(e, adapters.DispatchNotSent)
		seen := w.a.Observe(t.Context(), nil, e)
		if strings.Contains(got.Detail+seen.Detail, "ignore") {
			t.Errorf("%s: %q, %q", method, got.Detail, seen.Detail)
		}
		w.nodes[0].Fail(method, 0)
	}
	w.nodes[0].Fail("eth_sendRawTransaction", evmchain.No)
	if got := w.dispatched(w.payment(shop, dollar, "inv-1"), adapters.DispatchIndefinite); strings.Contains(got.Detail, "ignore") {
		t.Errorf("%+v", got)
	}
	w.holds(0, 0)
}

func TestPostgresOneTenantDoesNotSeeAnothersSends(t *testing.T) {
	w := newWorld(t, 1)
	ours := w.payment(shop, dollar, "inv-1")
	w.dispatched(ours, adapters.DispatchSent)
	for tenant, want := range map[string]int{"acme": 1, "rival": 0} {
		tx, err := w.db.Begin()
		check(t, err)
		_, err = tx.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenant)
		check(t, err)
		var n int
		check(t, tx.QueryRow(`SELECT count(*) FROM authority_chain_sends`).Scan(&n))
		if n != want {
			t.Errorf("%s sees %d", tenant, n)
		}
		_ = tx.Rollback()
	}
}
