package mcpserver

import (
	"context"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/money"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// moneyEnv serves the endpoint with the test money hand. Seat 1 may refund
// without asking, up to 50.00 a day.
func moneyEnv(t *testing.T) (*env, *money.Hand) {
	t.Helper()
	e := newEnv(t)
	ctx := context.Background()
	hand := money.New(map[string]int64{"pay_1": 10_000, "pay_2": 10_000})
	must(t, e.rows.CreateEffectType(ctx, tenantA, money.Refund, authorityrows.RiskMedium))
	mandate, err := e.rows.CreateMandate(ctx, tenantA, "agt:seat-1", authorityrows.Terms{
		EffectTypes: []string{money.Refund}, Targets: []string{"money/acme"},
		ValidFrom: e.now.Add(-time.Hour), ValidUntil: e.now.Add(time.Hour),
	}, authorityrows.WideningApproval{RequesterID: "human-a", ApproverID: "human-b"})
	must(t, err)
	_, err = e.rows.CreateLimit(ctx, tenantA, authorityrows.LimitSpec{
		MandateID: &mandate.ID, Unit: money.Unit, Measure: "sum", Window: "day", Value: 5000, Span: 1,
	})
	must(t, err)
	e.svc, err = admission.New(e.runtime, admission.Config{ReceiptSigner: testReceiptSigner,
		Adapters: []adapters.Adapter{hand}, Credentials: fakeCredentials{}})
	must(t, err)
	e.gw, err = NewGateway(e.svc, []adapters.Adapter{hand})
	must(t, err)
	e.serveGateway()
	return e, hand
}

// refund is a worker's tool call to give back part of a payment.
func (e *env) refund(t *testing.T, token, payment string, cents int) map[string]any {
	t.Helper()
	answer, _ := e.callTool(t, token, payment, "test_money_refund", map[string]any{
		"target":    "money/acme",
		"arguments": map[string]any{"payment": payment, "amount_cents": cents, "refunded_before_cents": 0},
	}).structured(t)
	return answer
}

const refundAttempts = `SELECT count(*) FROM authority_effect_attempts WHERE effect_type = 'test.money.refund'`

func TestPostgresMoneyHandLimitBitesAWorkersRefunds(t *testing.T) {
	e, hand := moneyEnv(t)
	first := e.refund(t, tokenSeat1Ep1, "pay_1", 3000)
	if first["status"] != "succeeded" {
		t.Fatalf("30.00 under a limit of 50.00: %v", first)
	}
	second := e.refund(t, tokenSeat1Ep1, "pay_2", 3000)
	if second["status"] != "denied" || second["reason_code"] != "BUDGET_EXCEEDED" {
		t.Fatalf("another 30.00: %v", second)
	}
	if hand.Refunded("pay_1") != 3000 || hand.Refunded("pay_2") != 0 {
		t.Fatalf("given back %d and %d", hand.Refunded("pay_1"), hand.Refunded("pay_2"))
	}
}

func TestPostgresMoneyHandRefundFromTwoWorkItemsIsOneAttempt(t *testing.T) {
	e, hand := moneyEnv(t)
	// The answer is lost and the refund has not landed: the provider still shows
	// nothing given back, so only the once-key stands between two refunds.
	hand.Answer(adapters.DispatchIndefinite)
	first := e.refund(t, tokenSeat1Ep1, "pay_1", 1000)
	if first["status"] != "reconciling" {
		t.Fatalf("a lost answer: %v", first)
	}
	second := e.refund(t, tokenSeat1Ep2, "pay_1", 1000)
	if second["status"] != "conflict" || second["reason_code"] != "IDEMPOTENCY_CONFLICT" {
		t.Fatalf("the same refund from another work item: %v", second)
	}
	if n := e.count(tenantA, refundAttempts); n != 1 {
		t.Fatalf("%d attempts of one refund", n)
	}
}

func TestPostgresMoneyHandRefundThatMetTooFastSucceedsNextTime(t *testing.T) {
	e, hand := moneyEnv(t)
	hand.Answer(adapters.DispatchNotSent)
	first := e.refund(t, tokenSeat1Ep1, "pay_1", 1000)
	if first["status"] != "failed" || hand.Refunded("pay_1") != 0 {
		t.Fatalf("too fast: %v", first)
	}
	second := e.refund(t, tokenSeat1Ep1, "pay_1", 1000)
	if second["status"] != "succeeded" || second["attempt_id"] == first["attempt_id"] {
		t.Fatalf("the second call: %v", second)
	}
	if hand.Refunded("pay_1") != 1000 {
		t.Fatalf("given back %d", hand.Refunded("pay_1"))
	}
}
