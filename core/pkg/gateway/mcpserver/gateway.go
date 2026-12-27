package mcpserver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/server"
)

// Ledger is the effect gateway's admission as the tools use it:
// *admission.Service. Every tool call goes through it, so it is bound by the
// same mandates, limits, stops, approvals and idempotency as any other effect.
type Ledger interface {
	PrincipalEffects(ctx context.Context, caller admission.Caller) (admission.PrincipalEffects, error)
	// ModelGrants reads what the caller's mandates allow for one effect type; it
	// is named for its first user and reads any.
	ModelGrants(ctx context.Context, caller admission.Caller, effectType string) (admission.Grants, error)
	ProposeWorkEffect(ctx context.Context, caller admission.Caller, in admission.ProposeInput) (admission.Attempt, bool, error)
	FindRetainedWorkEffect(ctx context.Context, caller admission.Caller, in admission.ProposeInput) (admission.Attempt, bool, error)
	GetReassignment(ctx context.Context, caller admission.Caller, attemptID string) (admission.Attempt, error)
	Dispatch(ctx context.Context, caller admission.Caller, attemptID string) (admission.Attempt, bool, error)
	Observe(ctx context.Context, caller admission.Caller, attemptID string) (admission.Attempt, bool, error)
	Get(ctx context.Context, caller admission.Caller, attemptID string) (admission.Attempt, error)
}

var _ Ledger = (*admission.Service)(nil)

// Gateway is the Backend of one gateway process: the gateway's effect types as
// the tools of a worker's episode.
type Gateway struct {
	ledger   Ledger
	byName   map[string]effectTool
	byEffect map[string]effectTool
}

var _ Backend = (*Gateway)(nil)

// NewGateway offers the effect types the adapters declare, as MCP tools.
func NewGateway(ledger Ledger, all []adapters.Adapter) (*Gateway, error) {
	byName, err := effectTools(all)
	if err != nil {
		return nil, err
	}
	g := &Gateway{ledger: ledger, byName: byName, byEffect: map[string]effectTool{}}
	for _, t := range byName {
		g.byEffect[t.effectType] = t
	}
	return g, nil
}

// Tools lists the tools of the caller's mandates: the effect types of its
// active mandates that the gateway performs, and helm_attempt_get. It reflects
// authority, it never grants it: every call is admitted afresh.
func (g *Gateway) Tools(ctx context.Context, c Caller) ([]Tool, error) {
	if c.Episode == nil {
		return nil, ErrForbidden
	}
	pe, err := g.ledger.PrincipalEffects(ctx, c.Caller)
	if err != nil {
		return nil, refusedOr(err)
	}
	if pe.Kind != "agent" {
		return nil, ErrForbidden
	}
	out := []Tool{attemptGetTool()}
	for _, effectType := range pe.EffectTypes {
		if t, ok := g.byEffect[effectType]; ok {
			out = append(out, t.Tool)
		}
	}
	return out, nil
}

// Call runs one tool. An effect tool is proposed under a key derived from the
// verified work item and canonical effect intent. When first admitted it is dispatched and
// observed in the same call, by the worker's own verified identity. The worker's
// token never carries helm.gateway.execute: the permit is claimed here, inside
// the gateway, by the principal the attempt was proposed through.
func (g *Gateway) Call(ctx context.Context, c Caller, call Call) (Result, error) {
	if c.Episode == nil {
		return Result{}, ErrForbidden
	}
	if call.Name == AttemptGetTool {
		return g.attemptGet(ctx, c, call)
	}
	t, ok := g.byName[call.Name]
	if !ok {
		return Result{}, ErrUnknownTool
	}
	return g.effect(ctx, c, t, call)
}

// effect proposes an effect tool's call and drives it as far as it goes.
func (g *Gateway) effect(ctx context.Context, c Caller, t effectTool, call Call) (Result, error) {
	if c.Scope != server.ScopePropose {
		return failed("denied", contracts.ReasonInsufficientPrivilege, "this token covers reads only, and an effect is proposed with helm.gateway.propose"), nil
	}
	var in struct {
		Target    string          `json:"target"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if strictJSON(call.Arguments, &in) != nil || in.Target == "" || len(in.Arguments) == 0 || in.Arguments[0] != '{' {
		return failed("invalid", contracts.ReasonSchemaViolation, `the arguments must be {"target": ..., "arguments": {...}}`), nil
	}
	if c.Caller.Reassignment != nil {
		retained, found, err := g.ledger.FindRetainedWorkEffect(ctx, c.Caller, admission.ProposeInput{
			EffectType: t.effectType, Target: in.Target, Arguments: []byte(in.Arguments),
		})
		if err != nil {
			return g.refusal(err, "")
		}
		if found {
			return resultFor(retained), nil
		}
	}
	grants, err := g.ledger.ModelGrants(ctx, c.Caller, t.effectType)
	if err != nil {
		return Result{}, refusedOr(err)
	}
	if grants.PrincipalKind != "agent" {
		return Result{}, ErrForbidden
	}
	propose := admission.ProposeInput{
		EffectType: t.effectType, Target: in.Target, Arguments: []byte(in.Arguments), Quote: quoteFor(grants, t.quote),
	}
	attempt, _, err := g.ledger.ProposeWorkEffect(ctx, c.Caller, propose)
	var refusal *admission.Error
	if errors.As(err, &refusal) && refusal.Code == admission.CodeInvalidArgument && strings.Contains(refusal.Message, "quote carries no amount") {
		// A sum limit was added to the chain since the grants were read: price
		// the call again, once.
		if grants, err = g.ledger.ModelGrants(ctx, c.Caller, t.effectType); err != nil {
			return Result{}, refusedOr(err)
		}
		propose.Quote = quoteFor(grants, t.quote)
		attempt, _, err = g.ledger.ProposeWorkEffect(ctx, c.Caller, propose)
	}
	if err != nil {
		return g.refusal(err, "")
	}
	// An escalation stays on the CP's resume path even after approval. Its
	// retained approval digest distinguishes it from a same-call admission;
	// a worker retry must neither claim its permit nor reconcile its dispatch.
	// A result retained from an earlier episode or another seat likewise stays
	// on CP reconciliation under its ORIGINAL binding; replay never widens it.
	if len(attempt.ApprovalDigest) != 0 || attempt.Episode == nil ||
		attempt.Episode.EpisodeID != c.Episode.EpisodeID || attempt.RequesterPrincipalID != c.PrincipalID {
		return resultFor(attempt), nil
	}
	// A replayed, directly admitted call finds the same attempt: one admitted
	// and never dispatched is dispatched, one in flight is read back.
	id := attempt.ID
	if attempt.State == "ADMITTED" {
		if attempt, _, err = g.ledger.Dispatch(ctx, c.Caller, id); err != nil {
			return g.refusal(err, id)
		}
	}
	switch attempt.State {
	case "DISPATCHING", "DISPATCHED", "UNKNOWN":
		if attempt, _, err = g.ledger.Observe(ctx, c.Caller, id); err != nil {
			return g.refusal(err, id)
		}
	}
	return resultFor(attempt), nil
}

// attemptGet reads an attempt of the caller's own episode, or an exact
// predecessor listed in its signed continuation grant. An unlisted attempt,
// another tenant's attempt, and one that does not exist are the same answer.
func (g *Gateway) attemptGet(ctx context.Context, c Caller, call Call) (Result, error) {
	var in struct {
		AttemptID string `json:"attempt_id"`
	}
	if strictJSON(call.Arguments, &in) != nil || in.AttemptID == "" {
		return failed("invalid", contracts.ReasonSchemaViolation, `the arguments must be {"attempt_id": ...}`), nil
	}
	pe, err := g.ledger.PrincipalEffects(ctx, c.Caller)
	if err != nil {
		return Result{}, refusedOr(err)
	}
	if pe.Kind != "agent" {
		return Result{}, ErrForbidden
	}
	attempt, err := g.ledger.Get(ctx, c.Caller, in.AttemptID)
	if err != nil && c.Caller.Continuation != nil {
		var refusal *admission.Error
		if errors.As(err, &refusal) && refusal.Code == admission.CodeNotFound {
			if reader, ok := g.ledger.(interface {
				GetContinuation(context.Context, admission.Caller, string) (admission.Attempt, error)
			}); ok {
				attempt, err = reader.GetContinuation(ctx, c.Caller, in.AttemptID)
			}
		}
	}
	if err != nil && c.Caller.Reassignment != nil {
		var refusal *admission.Error
		if errors.As(err, &refusal) && refusal.Code == admission.CodeNotFound {
			attempt, err = g.ledger.GetReassignment(ctx, c.Caller, in.AttemptID)
		}
	}
	if err != nil {
		return g.refusal(err, "")
	}
	return resultFor(attempt), nil
}

// refusal is the result of an error admission returned for a call: a refusal
// is an answer the model can act on, anything else is the gateway's own
// failure.
func (g *Gateway) refusal(err error, attemptID string) (Result, error) {
	var refusal *admission.Error
	if !errors.As(err, &refusal) {
		return Result{}, err
	}
	status := map[admission.Code]string{
		admission.CodeInvalidArgument:    "invalid",
		admission.CodePermissionDenied:   "denied",
		admission.CodeNotFound:           "not_found",
		admission.CodeAlreadyExists:      "conflict",
		admission.CodeFailedPrecondition: "refused",
	}[refusal.Code]
	if status == "" {
		return Result{}, err
	}
	r := failed(status, refusal.Reason, refusal.Message)
	if attemptID != "" {
		r.StructuredContent["attempt_id"] = attemptID
	}
	return r, nil
}

// refusedOr turns a refusal of the caller's own identity into a forbidden
// endpoint, and passes anything else on.
func refusedOr(err error) error {
	var refusal *admission.Error
	if errors.As(err, &refusal) && refusal.Code == admission.CodePermissionDenied {
		return ErrForbidden
	}
	return err
}

// quoteFor includes every summed unit, using the adapter's fixed cost where
// declared. A replay produces the same quote without reading provider state.
// Admission replaces the units an adapter assesses from the arguments.
func quoteFor(g admission.Grants, fixed []adapters.Amount) []admission.Amount {
	amounts := make(map[string]int64, len(g.SumUnits)+len(fixed))
	for _, unit := range g.SumUnits {
		amounts[unit] = 0
	}
	for _, amount := range fixed {
		amounts[amount.Unit] = amount.Amount
	}
	units := make([]string, 0, len(amounts))
	for unit := range amounts {
		units = append(units, unit)
	}
	sort.Strings(units)
	quote := make([]admission.Amount, 0, len(units))
	for _, unit := range units {
		quote = append(quote, admission.Amount{Unit: unit, Amount: amounts[unit]})
	}
	return quote
}

// failed is a tool error: the call did not happen, or did not succeed, and the
// reason says why.
func failed(status string, reason contracts.ReasonCode, message string) Result {
	out := map[string]any{"status": status, "message": message}
	if reason != "" {
		out["reason_code"] = string(reason)
	}
	return Result{StructuredContent: out, IsError: true}
}

// resultFor is what a call reports of its attempt, whatever state the attempt is
// in:
//
//	OBSERVED, RECONCILED (SUCCEEDED)  succeeded, with the typed result
//	OBSERVED, RECONCILED (FAILED)     an error: failed, with what was observed
//	ESCALATED                         not an error: escalated, a human decides
//	DENIED, REJECTED, EXPIRED,
//	CANCELLED                         an error, with the reason code
//	anything in flight                not an error: reconciling
func resultFor(a admission.Attempt) Result {
	out := map[string]any{"attempt_id": a.ID, "effect_type": a.EffectType, "target": a.Target, "state": a.State}
	if a.ReasonCode != "" {
		out["reason_code"] = a.ReasonCode
	}
	status, isError := "reconciling", false
	switch a.State {
	case "ESCALATED":
		status = "escalated"
	case "DENIED":
		status, isError = "denied", true
	case "REJECTED":
		status, isError = "rejected", true
	case "EXPIRED":
		status, isError = "expired", true
	case "CANCELLED":
		status, isError = "cancelled", true
	case "OBSERVED", "RECONCILED", "SETTLED", "COMPENSATED":
		out["outcome"] = a.Outcome
		addResult(out, a.LatestObservation)
		if a.Outcome == "SUCCEEDED" {
			status = "succeeded"
		} else {
			status, isError = "failed", true
		}
	}
	out["status"] = status
	if message := reasonText(contracts.ReasonCode(a.ReasonCode)); isError && message != "" {
		out["message"] = message
	}
	return Result{StructuredContent: out, IsError: isError}
}

// addResult adds the typed result of an observation, the one its effect type
// defines.
func addResult(out map[string]any, o *admission.Observation) {
	switch {
	case o == nil:
	case o.GitHubPullRequest != nil:
		out["result_kind"], out["result"] = "github_pull_request", o.GitHubPullRequest
	case o.GitHubBranch != nil:
		out["result_kind"], out["result"] = "github_branch", o.GitHubBranch
	case o.GitHubRepository != nil:
		out["result_kind"], out["result"] = "github_repository", o.GitHubRepository
	case o.Artifact != nil:
		out["result_kind"], out["result"] = "artifact", json.RawMessage(o.Artifact.CanonicalBytes)
		out["result_schema_id"], out["result_digest"] = o.Artifact.SchemaID, o.Artifact.Digest
	}
	if o != nil {
		out["observation"] = map[string]any{"source": o.Source, "trust_class": o.TrustClass,
			"evidence_digest": hex.EncodeToString(o.EvidenceDigest), "observed_at": o.ObservedAt,
			"result_ref": o.ResultRef}
	}
}

// reasonText says what a registry reason code means to a worker that was
// refused, in a sentence it can act on.
func reasonText(reason contracts.ReasonCode) string {
	return map[contracts.ReasonCode]string{
		contracts.ReasonBudgetExceeded:           "a budget of this seat, team or organization does not cover the call",
		contracts.ReasonPerCallLimit:             "the call is above the mandate's per-call limit",
		contracts.ReasonEffectOutOfScope:         "the seat's mandates do not cover this effect type or target",
		contracts.ReasonEmergencyStopFenced:      "a stop is in force",
		contracts.ReasonPrincipalInactive:        "the seat's principal is not active",
		contracts.ReasonMandateInactive:          "the seat has no active mandate for this effect type",
		contracts.ReasonMandateOutsideValidity:   "the mandate is outside its validity window",
		contracts.ReasonDelegationScopeViolation: "the mandate chain no longer narrows",
		contracts.ReasonAuthorityChanged:         "authority changed while the call was being made: call again",
		contracts.ReasonPermitExpired:            "the permit expired before the call was sent: call again",
		contracts.ReasonApprovalRejected:         "an approver rejected the call",
		contracts.ReasonApprovalTimeout:          "no approver decided in time",
		contracts.ReasonPreconditionFailed:       "a precondition of the effect does not hold",
	}[reason]
}
