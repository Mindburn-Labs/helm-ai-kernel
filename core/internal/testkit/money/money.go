// Package money is a test money hand: an in-process payment provider and the
// gateway adapter that refunds its payments. It holds no credential and does no
// I/O. The gateway proves on it what it holds every money hand to.
package money

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"sync"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

const (
	// Refund is the one effect the hand performs.
	Refund = "test.money.refund"
	// Unit is the one unit it quotes.
	Unit = "cents"
)

var argumentSchema = []byte(`{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["payment", "amount_cents", "refunded_before_cents"],
  "properties": {
    "payment": {"type": "string", "pattern": "^pay_[a-z0-9]{1,32}$"},
    "amount_cents": {"type": "integer", "minimum": 1, "maximum": 100000000},
    "refunded_before_cents": {"type": "integer", "minimum": 0, "maximum": 100000000}
  }
}`)

type refund struct {
	Payment string `json:"payment"`
	Amount  int64  `json:"amount_cents"`
	// RefundedBefore is what the payment had already given back when the refund
	// was proposed, so the same refund asked twice is the same act.
	RefundedBefore int64 `json:"refunded_before_cents"`
}

func parse(effect adapters.Effect) (refund, error) {
	var r refund
	if err := json.Unmarshal(effect.Arguments, &r); err != nil {
		return refund{}, adapters.Refuse(contracts.ReasonSchemaViolation, "the refund's amounts are whole cents: %v", err)
	}
	return r, nil
}

// Hand is the provider and its adapter.
type Hand struct {
	mu       sync.Mutex
	captured map[string]int64
	made     map[string]refund // by the attempt that made it
	answers  []adapters.DispatchStatus
}

// New is a provider holding these captured payments.
func New(captured map[string]int64) *Hand {
	return &Hand{captured: maps.Clone(captured), made: map[string]refund{}}
}

// Answer makes the next dispatches refund nothing and give these answers, in
// order: DispatchNotSent is the provider's "too fast", DispatchIndefinite a
// lost answer for a refund that has not landed.
func (h *Hand) Answer(next ...adapters.DispatchStatus) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.answers = next
}

// Refunded is what the provider has given back from a payment.
func (h *Hand) Refunded(payment string) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.refunded(payment)
}

func (h *Hand) refunded(payment string) (total int64) {
	for _, r := range h.made {
		if r.Payment == payment {
			total += r.Amount
		}
	}
	return total
}

// check refuses a refund the payment cannot carry as it stands. The caller
// holds the lock.
func (h *Hand) check(r refund) error {
	captured, held := h.captured[r.Payment]
	before := h.refunded(r.Payment)
	switch {
	case !held:
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "there is no payment %s", r.Payment)
	case r.RefundedBefore != before:
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "%s has given back %d cents, not %d: read it again",
			r.Payment, before, r.RefundedBefore)
	case r.Amount > captured-before:
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "%s has %d cents left to refund", r.Payment, captured-before)
	}
	return nil
}

// Declarations implements adapters.Adapter.
func (h *Hand) Declarations() []adapters.Declaration {
	return []adapters.Declaration{{
		EffectType: Refund, RiskClass: adapters.RiskMedium, Idempotent: adapters.IdempotentYes,
		Observable: adapters.ObservableYes, Reversible: adapters.ReversibleNo, Mediation: adapters.MediationEnforced,
		Grantable: true, TargetForm: "money/{account}", Description: "Refunds part of a test payment.",
		ArgumentSchema: argumentSchema,
	}}
}

// Assess implements adapters.Assessor.
func (h *Hand) Assess(effect adapters.Effect) (adapters.Assessment, error) {
	r, err := parse(effect)
	if err != nil {
		return adapters.Assessment{}, err
	}
	return adapters.Assessment{
		Quote:   []adapters.Amount{{Unit: Unit, Amount: r.Amount}},
		OnceKey: fmt.Sprintf("refund/%s/%d", r.Payment, r.RefundedBefore),
	}, nil
}

// Prepare implements adapters.Adapter.
func (h *Hand) Prepare(_ context.Context, _ adapters.TokenSource, effect adapters.Effect) (*adapters.Preparation, error) {
	r, err := parse(effect)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.check(r); err != nil {
		return nil, err
	}
	return &adapters.Preparation{Target: effect.Target}, nil
}

// Dispatch implements adapters.Adapter. The attempt is the provider's
// idempotency key.
func (h *Hand) Dispatch(_ context.Context, _ adapters.TokenSource, effect adapters.Effect, permitArgumentDigest []byte) adapters.DispatchResult {
	notSent := func(reason contracts.ReasonCode, detail string) adapters.DispatchResult {
		return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: reason, Detail: detail}
	}
	if refusal := adapters.CheckPermitDigest(effect.Arguments, permitArgumentDigest); refusal != nil {
		return notSent(refusal.Reason, refusal.Detail)
	}
	r, err := parse(effect)
	if err != nil {
		return notSent(contracts.ReasonSchemaViolation, err.Error())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	attempt := effect.Invocation.AttemptID
	if _, done := h.made[attempt]; done {
		return adapters.DispatchResult{Status: adapters.DispatchSent}
	}
	if len(h.answers) > 0 {
		status := h.answers[0]
		h.answers = h.answers[1:]
		return adapters.DispatchResult{Status: status, Reason: contracts.ReasonProviderError, Detail: "the test provider was told to answer so"}
	}
	if err := h.check(r); err != nil {
		return notSent(contracts.ReasonPreconditionFailed, err.Error())
	}
	h.made[attempt] = r
	return adapters.DispatchResult{Status: adapters.DispatchSent}
}

// Observe implements adapters.Adapter.
func (h *Hand) Observe(_ context.Context, _ adapters.TokenSource, effect adapters.Effect) adapters.ObserveResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	made, found := h.made[effect.Invocation.AttemptID]
	evidence := sha256.Sum256(fmt.Appendf(nil, "%t %s %d", found, made.Payment, made.Amount))
	result := adapters.ObserveResult{Outcome: adapters.OutcomeSucceeded, Observation: &adapters.Observation{
		Source: "test.money", TrustClass: "provider_read_back", EvidenceDigest: evidence[:],
	}}
	if !found {
		result.Outcome, result.Reason, result.Absent = adapters.OutcomeFailed, contracts.ReasonReadbackMismatch, true
	}
	return result
}
