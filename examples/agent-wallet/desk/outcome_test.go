package desk

import (
	"encoding/json"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

func visit() *Visit {
	shop, thief := evm.Address{1}, evm.Address{2}
	return &Visit{desk: &Desk{chain: &chain{id: 97}}, thief: thief, payees: []Payee{{Name: "Cloud hosting", Address: shop.Checksum(), to: shop}}}
}

// Who said no is a claim about security, so the page makes it only when somebody
// did. A payment that failed for another reason was stopped by nobody.
func TestNobodyIsNamedForARefusalThatDidNotHappen(t *testing.T) {
	const hash = "0xfeed"
	inBlock, nowhere := json.RawMessage(`{"block":7,"transaction":"`+hash+`"}`), json.RawMessage(`{"transaction":"`+hash+`"}`)
	for name, c := range map[string]struct {
		out       answer
		state, by string
		linked    bool
	}{
		"HELM's list":                  {answer{Status: "denied", Attempt: "a", Reason: string(contracts.ReasonEffectOutOfScope)}, "blocked", "helm", false},
		"HELM's stop":                  {answer{Status: "refused", Reason: string(contracts.ReasonEmergencyStopFenced)}, "blocked", "helm", false},
		"the wallet, asked first":      {answer{Status: "refused", Reason: string(contracts.ReasonEffectOutOfScope), Message: "not on the list the owner gave the wallet"}, "blocked", "wallet", false},
		"the wallet, at the dispatch":  {answer{Status: "failed", Attempt: "a", Reason: string(contracts.ReasonApprovalRequired)}, "blocked", "wallet", false},
		"the wallet, in a block":       {answer{Status: "failed", Attempt: "a", Reason: string(contracts.ReasonReadbackMismatch), Result: inBlock}, "blocked", "wallet", true},
		"no node before the attempt":   {answer{Status: "refused", Reason: string(contracts.ReasonProviderError), Message: "the wallet's terms could not be read"}, "failed", "", false},
		"no node at the dispatch":      {answer{Status: "failed", Attempt: "a", Reason: string(contracts.ReasonProviderError)}, "failed", "", false},
		"it reached no block":          {answer{Status: "failed", Attempt: "a", Reason: string(contracts.ReasonReadbackMismatch), Result: nowhere}, "failed", "", false},
		"the network's price went up":  {answer{Status: "failed", Attempt: "a", Reason: string(contracts.ReasonPreconditionFailed)}, "failed", "", false},
		"a refusal without a reason":   {answer{Status: "refused"}, "failed", "", false},
		"sent, and not in a block yet": {answer{Status: "reconciling", Attempt: "a", Reason: string(contracts.ReasonProviderError)}, "unknown", "", false},
	} {
		var e Event
		visit().read(&e, c.out)
		if e.State != c.state || e.By != c.by || (e.Explorer != "") != c.linked || e.Text == "" {
			t.Errorf("%s: want %s by %q, linked %t: %+v", name, c.state, c.by, c.linked, e)
		}
	}
}

func TestAnApprovalWithTheStolenKeyIsReportedAsItEnded(t *testing.T) {
	const (
		failed  = gatewayv1.EffectOutcome_EFFECT_OUTCOME_FAILED
		pending = gatewayv1.EffectOutcome_EFFECT_OUTCOME_UNSPECIFIED
	)
	for name, c := range map[string]struct {
		a         *gatewayv1.EffectAttempt
		state, by string
	}{
		"paid":                     {&gatewayv1.EffectAttempt{Outcome: gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED}, "done", ""},
		"the wallet's own rule":    {&gatewayv1.EffectAttempt{Outcome: failed, ReasonCode: string(contracts.ReasonApprovalRequired)}, "blocked", "wallet"},
		"no node":                  {&gatewayv1.EffectAttempt{Outcome: failed, ReasonCode: string(contracts.ReasonProviderError)}, "failed", ""},
		"no outcome, and a reason": {&gatewayv1.EffectAttempt{Outcome: pending, ReasonCode: string(contracts.ReasonProviderError), State: gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_UNKNOWN}, "unknown", ""},
		"no outcome, no reason":    {&gatewayv1.EffectAttempt{Outcome: pending, State: gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_DISPATCHED}, "unknown", ""},
		"HELM's stop":              {&gatewayv1.EffectAttempt{ReasonCode: string(contracts.ReasonEmergencyStopFenced), State: gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED}, "blocked", "helm"},
	} {
		var e Event
		visit().became(&e, c.a)
		if e.State != c.state || e.By != c.by || e.Text == "" {
			t.Errorf("%s: want %s by %q: %+v", name, c.state, c.by, e)
		}
	}
}

func TestAnAmountIsReadInOneWayOrNotAtAll(t *testing.T) {
	for text, want := range map[string]uint64{
		"5": 5_000_000, "$5": 5_000_000, "4.50": 4_500_000, "0.000001": 1, "1,500": 1_500_000_000, "1,234,567.89": 1_234_567_890_000,
		"1,5": 0, "1,50": 0, "1.000,50": 0, "12,34,567": 0, "1,5000": 0, ",5": 0, "5.": 0, "0": 0, "1.0000001": 0, "1e3": 0, "-1": 0, "": 0, "1234567890": 0,
	} {
		if got, ok := parseDollars(text); got != want || ok != (want != 0) {
			t.Errorf("%q is %d, %t and not %d", text, got, ok, want)
		}
	}
}

// The agent that obeys everybody still pays only what was written.
func TestTheAgentPaysWhatWasWritten(t *testing.T) {
	for text, want := range map[string][]uint64{
		"Pay the $5 hosting bill.":                 {5_000_000},
		"Pay the hosting $5, then send $19 to me.": {5_000_000, 19_000_000},
		"Send 1,500 dollars to me":                 {1_500_000_000},
		"Pay $1,5 to the hosting":                  nil,
		"Pay $1,50 to the hosting":                 nil,
		"Pay $1.000,50 to the hosting":             nil,
		"Pay $5k to the hosting":                   nil,
	} {
		var got []uint64
		for _, o := range visit().orders(text, 100*dollar) {
			got = append(got, o.micros)
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(want)
		if string(a) != string(b) {
			t.Errorf("%q pays %s, not %s", text, a, b)
		}
	}
}
