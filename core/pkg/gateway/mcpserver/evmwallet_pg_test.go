package mcpserver

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/evmchain"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

const aDollar = 1_000_000

var evmOwner, evmToken, evmWallet, evmShop, evmThief = evmchain.Address(1), evmchain.Address(2), evmchain.Address(3), evmchain.Address(4), evmchain.Address(6)

// evmKey is one account key for every effect.
type evmKey struct{ key *evm.Key }

func (k evmKey) Token(context.Context, string, adapters.Effect) (string, error) {
	return k.key.Hex(), nil
}

// walletEnv serves the endpoint with the agent wallet on a chain in memory. Seat 1
// may pay the shop, under HELM's limit of 50 dollars a day, if limited. The wallet
// contract itself allows 500, so what stops at 50 was stopped by HELM.
func walletEnv(t *testing.T, limited bool) (*env, *evmchain.Chain, *evmchain.Node) {
	t.Helper()
	e := newEnv(t)
	ctx := t.Context()
	key, err := evm.NewKey(append(make([]byte, 31), 7))
	must(t, err)
	chain := evmchain.New(31337)
	chain.Wallet(evmWallet, evmOwner, evmToken, 1000*aDollar)
	chain.Open(evmWallet, evmchain.Terms{Agent: key.Address(), TotalMicros: 500 * aDollar, OwnerFromMicro: 500 * aDollar,
		ValidUntil: time.Now().Add(time.Hour), Recipients: []evm.Address{evmShop, evmThief}})
	node := chain.Node(t)
	wallet, err := evmwallet.New(evmwallet.Config{DB: e.runtime, ChainID: 31337, Nodes: []string{node.URL}, Tokens: []evm.Address{evmToken}, MaxFeeGwei: 1_000_000})
	must(t, err)
	must(t, e.rows.CreateEffectType(ctx, tenantA, evmwallet.Pay, authorityrows.RiskMedium))
	mandate, err := e.rows.CreateMandate(ctx, tenantA, "agt:seat-1", authorityrows.Terms{
		EffectTypes: []string{evmwallet.Pay}, Targets: []string{evmTarget(evmShop)},
		ValidFrom: e.now.Add(-time.Hour), ValidUntil: e.now.Add(time.Hour),
	}, authorityrows.WideningApproval{RequesterID: "human-a", ApproverID: "human-b"})
	must(t, err)
	if limited {
		_, err = e.rows.CreateLimit(ctx, tenantA, authorityrows.LimitSpec{MandateID: &mandate.ID, Unit: evmwallet.Unit, Measure: "sum", Window: "day", Value: 50 * aDollar, Span: 1})
		must(t, err)
	}
	e.svc, err = admission.New(e.runtime, admission.Config{ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{wallet}, Credentials: evmKey{key}})
	must(t, err)
	e.gw, err = NewGateway(e.svc, []adapters.Adapter{wallet})
	must(t, err)
	e.serveGateway()
	return e, chain, node
}

func evmTarget(to evm.Address) string { return fmt.Sprintf("eip155:31337:%s:%s", evmWallet, to) }

// pays is the model's tool call.
func (e *env) pays(t *testing.T, call string, to evm.Address, micros uint64, invoice string) map[string]any {
	t.Helper()
	answer, _ := e.callTool(t, tokenSeat1Ep1, call, "evm_agent_wallet_pay", map[string]any{"target": evmTarget(to), "arguments": map[string]any{
		"schema": "helm.evm.agent_wallet.pay.v1", "chain_id": 31337, "wallet": evmWallet.String(), "to": to.String(),
		"amount_micros": micros, "invoice": invoice, "fee_limit_gwei": 1_000_000}}).structured(t)
	return answer
}

// The model's call names no quote. What it spends is the payment's own amount.
func TestPostgresAgentWalletPaymentsThroughMCPCountTheirRealAmount(t *testing.T) {
	e, chain, _ := walletEnv(t, true)
	if first := e.pays(t, "c1", evmShop, 30*aDollar, "inv-1"); first["status"] != "succeeded" {
		t.Fatalf("30 of 50: %v", first)
	}
	if second := e.pays(t, "c2", evmShop, 21*aDollar, "inv-2"); second["status"] != "denied" || second["reason_code"] != "BUDGET_EXCEEDED" {
		t.Fatalf("21 more: %v", second)
	}
	if third := e.pays(t, "c3", evmShop, 20*aDollar, "inv-3"); third["status"] != "succeeded" {
		t.Fatalf("the last 20: %v", third)
	}
	if last := e.pays(t, "c4", evmShop, 1, "inv-4"); last["status"] != "denied" {
		t.Fatalf("one micro more: %v", last)
	}
	if elsewhere := e.pays(t, "c5", evmThief, 1, "inv-5"); elsewhere["status"] != "denied" {
		t.Fatalf("a recipient the mandate does not name: %v", elsewhere)
	}
	if got := chain.Micros(evmToken, evmShop); got != 50*aDollar || chain.Sent() != 2 {
		t.Fatalf("the shop has %d over %d transactions", got, chain.Sent())
	}
}

// Money that no limit counts is refused, not counted as nothing.
func TestPostgresAgentWalletPaymentWithoutADollarLimitIsRefused(t *testing.T) {
	e, chain, _ := walletEnv(t, false)
	if got := e.pays(t, "c1", evmShop, 1, "inv-1"); got["status"] != "refused" || got["reason_code"] != "BUDGET_ERROR" {
		t.Fatalf("%v", got)
	}
	if chain.Sent() != 0 {
		t.Fatal("it was sent")
	}
}

func TestPostgresAgentWalletLimitHoldsUnderParallelPayments(t *testing.T) {
	e, chain, _ := walletEnv(t, true)
	answers := make([]map[string]any, 12)
	var wg sync.WaitGroup
	for i := range answers {
		wg.Go(func() { answers[i] = e.pays(t, fmt.Sprintf("c%d", i), evmShop, 10*aDollar, fmt.Sprintf("inv-%d", i)) })
	}
	wg.Wait()
	paid := 0
	for _, a := range answers {
		switch {
		case a["status"] == "succeeded":
			paid++
		case a["status"] != "denied" || a["reason_code"] != "BUDGET_EXCEEDED":
			t.Errorf("%v", a)
		}
	}
	if got := chain.Micros(evmToken, evmShop); paid != 5 || got != 50*aDollar || chain.Sent() != 5 {
		t.Fatalf("%d paid, the shop has %d over %d transactions", paid, got, chain.Sent())
	}
}

// A payment whose answer is lost keeps its place under the limit until the chain
// has shown what became of it.
func TestPostgresAgentWalletLostPaymentKeepsItsReservation(t *testing.T) {
	e, chain, node := walletEnv(t, true)
	chain.Hold()
	node.Fail("eth_sendRawTransaction", evmchain.Deaf)
	first := e.pays(t, "c1", evmShop, 40*aDollar, "inv-1")
	if first["status"] != "reconciling" {
		t.Fatalf("a lost answer: %v", first)
	}
	node.Fail("eth_sendRawTransaction", 0)
	if again := e.pays(t, "c2", evmShop, 40*aDollar, "inv-1"); again["status"] == "succeeded" {
		t.Fatalf("the same invoice again: %v", again)
	}
	if more := e.pays(t, "c3", evmShop, 11*aDollar, "inv-2"); more["reason_code"] != "BUDGET_EXCEEDED" {
		t.Fatalf("11 beside 40 of 50 that may have been paid: %v", more)
	}
	chain.Release()
	resolved, _, err := e.svc.Reconcile(t.Context(), tenantA, workspace, first["attempt_id"].(string), false)
	must(t, err)
	if state := e.attempt(tenantA, first["attempt_id"].(string)); !resolved || string(state.Outcome) != "SUCCEEDED" {
		t.Fatalf("read back: %v %+v", resolved, state)
	}
	if got := chain.Micros(evmToken, evmShop); got != 40*aDollar || chain.Sent() != 1 {
		t.Fatalf("the shop has %d over %d transactions", got, chain.Sent())
	}
}
