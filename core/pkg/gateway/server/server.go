// Package server serves the gateway effect API (helm.gateway.v1,
// EffectGatewayService) over Connect, gRPC and gRPC-Web on one handler.
//
// Every RPC first verifies the bearer token and its scope; tenant, workspace
// and principal come only from the token. Decisions are attempt states in a
// successful response; an error means the call could not be evaluated, and
// carries one helm.errors.v1.ErrorDetail.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"connectrpc.com/connect"
	errorsv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/errors/v1"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// Server implements EffectGatewayServiceHandler.
type Server struct {
	gatewayv1.UnimplementedEffectGatewayServiceHandler

	Admission *admission.Service
	Auth      *Authenticator
}

// Handler returns the mount path and the HTTP handler of the service.
//
// A request message is capped at MaxMessageBytes after decompression, and the
// request body at MaxBodyBytes on the wire, both before the message reaches a
// handler, so an unauthenticated caller cannot make the gateway buffer or
// inflate more than that. Propose has the larger caps of
// MaxProposeMessageBytes and MaxProposeBodyBytes, because it alone carries an
// authority plan. Recovery RPCs have separate bounded caps for 4096 version IDs.
func (s *Server) Handler() (string, http.Handler) {
	path, handler := gatewayv1.NewEffectGatewayServiceHandler(s, connect.WithReadMaxBytes(MaxMessageBytes))
	_, propose := gatewayv1.NewEffectGatewayServiceHandler(s, connect.WithReadMaxBytes(MaxProposeMessageBytes))
	_, recovery := gatewayv1.NewEffectGatewayServiceHandler(s, connect.WithReadMaxBytes(MaxRecoveryMessageBytes))
	handler = http.MaxBytesHandler(withTLSState(handler), MaxBodyBytes)
	propose = http.MaxBytesHandler(withTLSState(propose), MaxProposeBodyBytes)
	recovery = http.MaxBytesHandler(withTLSState(recovery), MaxRecoveryBodyBytes)
	return path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == gatewayv1.EffectGatewayServiceProposeProcedure {
			propose.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case gatewayv1.EffectGatewayServiceFenceRecoveryProcedure,
			gatewayv1.EffectGatewayServiceGetRecoveryFenceProcedure,
			gatewayv1.EffectGatewayServiceListRecoveryAttemptsProcedure,
			gatewayv1.EffectGatewayServiceBindRecoveryCheckpointProcedure:
			recovery.ServeHTTP(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

// MaxMessageBytes caps one decoded request message: twice the 64 KiB argument
// cap leaves room for the rest of a ProposeRequest.
const MaxMessageBytes = 128 << 10

// MaxBodyBytes caps a request body as sent, envelope and compression
// included.
const MaxBodyBytes = MaxMessageBytes + 4<<10

// MaxProposeMessageBytes caps a decoded ProposeRequest. The largest argument
// is an authority plan (effectargs.MaxPlanBytes; every other effect is held to
// 64 KiB), which a JSON client sends base64-encoded; 64 KiB beside it cover the
// rest of the request.
const MaxProposeMessageBytes = (effectargs.MaxPlanBytes+2)/3*4 + 64<<10

// MaxProposeBodyBytes caps a Propose body as sent.
const MaxProposeBodyBytes = MaxProposeMessageBytes + 4<<10

// Recovery IDs have a restricted ASCII alphabet and at most 128 bytes. JSON
// quotes/separators plus 4 KiB for the other exact binding fields bound a full
// 4096-member set without raising any unrelated RPC's body limit.
const MaxRecoveryMessageBytes = 4096*(128+3) + 4<<10
const MaxRecoveryBodyBytes = MaxRecoveryMessageBytes + 4<<10

// Propose admits one effect (token scope helm.gateway.propose).
func (s *Server) Propose(ctx context.Context, req *connect.Request[gatewayv1.ProposeRequest]) (*connect.Response[gatewayv1.ProposeResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopePropose)
	if err != nil {
		return nil, err
	}
	in, err := proposeInput(req.Msg)
	if err != nil {
		return nil, err
	}
	attempt, existing, err := s.Admission.Propose(ctx, id.Caller, in)
	if err != nil {
		return nil, toRPCError(ctx, "Propose", err)
	}
	return connect.NewResponse(&gatewayv1.ProposeResponse{Attempt: attemptProto(attempt), Existing: existing}), nil
}

// Approve approves an ESCALATED attempt and re-runs admission (token scope
// helm.gateway.decide, single-use, bound to the attempt and "approve"). An
// effect that needs step-up is approved only with a valid step_up_proof.
func (s *Server) Approve(ctx context.Context, req *connect.Request[gatewayv1.ApproveRequest]) (*connect.Response[gatewayv1.ApproveResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeDecide)
	if err != nil {
		return nil, err
	}
	if err := checkDecisionBinding(id.AuthorizationDetails, req.Msg.GetAttemptId(), "approve"); err != nil {
		return nil, err
	}
	attempt, existing, err := s.Admission.Approve(ctx, id.Caller, id.token(), admission.DecideInput{
		AttemptID: req.Msg.GetAttemptId(), ApprovalDigest: req.Msg.GetApprovalDigest(), Reason: req.Msg.GetReason(),
		StepUp:         s.Auth.stepUp(ctx, id, req.Msg.GetAttemptId(), req.Msg.GetApprovalDigest(), req.Msg.GetStepUpProof()),
		OwnerAssertion: ownerAssertion(req.Msg.GetOwnerAssertion()),
	})
	if err != nil {
		return nil, toRPCError(ctx, "Approve", err)
	}
	return connect.NewResponse(&gatewayv1.ApproveResponse{Attempt: attemptProto(attempt), Existing: existing}), nil
}

// ownerAssertion is the wire assertion as admission verifies it; nil when the
// request carries none. Admission checks its shape and verifies it.
func ownerAssertion(m *gatewayv1.OwnerAssertion) *admission.OwnerAssertion {
	if m == nil {
		return nil
	}
	return &admission.OwnerAssertion{CredentialID: m.GetCredentialId(), AuthenticatorData: m.GetAuthenticatorData(),
		ClientDataJSON: m.GetClientDataJson(), Signature: m.GetSignature()}
}

// Reject rejects an ESCALATED attempt (token scope helm.gateway.decide,
// single-use, bound to the attempt and "reject").
func (s *Server) Reject(ctx context.Context, req *connect.Request[gatewayv1.RejectRequest]) (*connect.Response[gatewayv1.RejectResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeDecide)
	if err != nil {
		return nil, err
	}
	if err := checkDecisionBinding(id.AuthorizationDetails, req.Msg.GetAttemptId(), "reject"); err != nil {
		return nil, err
	}
	attempt, existing, err := s.Admission.Reject(ctx, id.Caller, id.token(), admission.DecideInput{
		AttemptID: req.Msg.GetAttemptId(), ApprovalDigest: req.Msg.GetApprovalDigest(), Reason: req.Msg.GetReason(),
	})
	if err != nil {
		return nil, toRPCError(ctx, "Reject", err)
	}
	return connect.NewResponse(&gatewayv1.RejectResponse{Attempt: attemptProto(attempt), Existing: existing}), nil
}

// Cancel withdraws an ESCALATED or ADMITTED attempt: the requester with
// helm.gateway.propose, or an operator with helm.gateway.stop (single-use).
func (s *Server) Cancel(ctx context.Context, req *connect.Request[gatewayv1.CancelRequest]) (*connect.Response[gatewayv1.CancelResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopePropose, ScopeStop)
	if err != nil {
		return nil, err
	}
	// An operator's single-use stop token names the attempt it cancels.
	if id.Scope == ScopeStop {
		if err := checkBinding(id.AuthorizationDetails, "helm_effect_cancel", map[string]string{"attempt_id": req.Msg.GetAttemptId()}); err != nil {
			return nil, err
		}
	}
	attempt, existing, err := s.Admission.Cancel(ctx, id.Caller, id.token(), req.Msg.GetAttemptId())
	if err != nil {
		return nil, toRPCError(ctx, "Cancel", err)
	}
	return connect.NewResponse(&gatewayv1.CancelResponse{Attempt: attemptProto(attempt), Existing: existing}), nil
}

// Dispatch claims an ADMITTED attempt's permit and sends the effect through
// its adapter (token scope helm.gateway.execute, workload principals only).
// A refused claim, a NOT_SENT and an UNKNOWN are attempt states, not errors.
func (s *Server) Dispatch(ctx context.Context, req *connect.Request[gatewayv1.DispatchRequest]) (*connect.Response[gatewayv1.DispatchResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeExecute)
	if err != nil {
		return nil, err
	}
	attempt, existing, err := s.Admission.Dispatch(ctx, id.Caller, req.Msg.GetAttemptId())
	if err != nil {
		return nil, toRPCError(ctx, "Dispatch", err)
	}
	return connect.NewResponse(&gatewayv1.DispatchResponse{Attempt: attemptProto(attempt), Existing: existing}), nil
}

// Observe reads a dispatched effect back and records the observation (token
// scope helm.gateway.execute, workload principals only). It never
// dispatches.
func (s *Server) Observe(ctx context.Context, req *connect.Request[gatewayv1.ObserveRequest]) (*connect.Response[gatewayv1.ObserveResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeExecute)
	if err != nil {
		return nil, err
	}
	attempt, existing, err := s.Admission.Observe(ctx, id.Caller, req.Msg.GetAttemptId())
	if err != nil {
		return nil, toRPCError(ctx, "Observe", err)
	}
	return connect.NewResponse(&gatewayv1.ObserveResponse{Attempt: attemptProto(attempt), Existing: existing}), nil
}

// Stop stops new effects in one scope (token scope helm.gateway.stop,
// single-use, human operators only). Idempotent by key.
func (s *Server) Stop(ctx context.Context, req *connect.Request[gatewayv1.StopRequest]) (*connect.Response[gatewayv1.StopResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeStop)
	if err != nil {
		return nil, err
	}
	kind, ok := stopKinds[req.Msg.GetScopeKind()]
	if !ok {
		return nil, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New("scope_kind is required"))
	}
	// The single-use stop token names the stop it was minted for, so a token
	// issued to cancel or lift cannot be spent on a tenant-wide stop.
	if err := checkBinding(id.AuthorizationDetails, "helm_stop", map[string]string{
		"idempotency_key": req.Msg.GetIdempotencyKey(), "scope_kind": kind, "scope_key": req.Msg.GetScopeKey(),
	}); err != nil {
		return nil, err
	}
	in := admission.StopInput{IdempotencyKey: req.Msg.GetIdempotencyKey(), ScopeKind: kind, ScopeKey: req.Msg.GetScopeKey(),
		Reason: req.Msg.GetReason()}
	if ts := req.Msg.GetExpiresAt(); ts != nil {
		if err := ts.CheckValid(); err != nil {
			return nil, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New("expires_at is not a valid timestamp"))
		}
		t := ts.AsTime().UTC()
		in.ExpiresAt = &t
	}
	stop, existing, err := s.Admission.Stop(ctx, id.Caller, id.token(), in)
	if err != nil {
		return nil, toRPCError(ctx, "Stop", err)
	}
	return connect.NewResponse(&gatewayv1.StopResponse{Stop: stopProto(stop), Existing: existing}), nil
}

// GetStopOutcome reads one workspace's current principal Stop outcome
// (token scope helm.gateway.read). No Stop is created or lifted by this read.
func (s *Server) GetStopOutcome(ctx context.Context, req *connect.Request[gatewayv1.GetStopOutcomeRequest]) (*connect.Response[gatewayv1.GetStopOutcomeResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeRead)
	if err != nil {
		return nil, err
	}
	outcome, err := s.Admission.StopOutcome(ctx, id.Caller, req.Msg.GetStopId())
	if err != nil {
		return nil, toRPCError(ctx, "GetStopOutcome", err)
	}
	return connect.NewResponse(&gatewayv1.GetStopOutcomeResponse{
		Stop: stopProto(outcome.Stop), Active: outcome.Active,
		BlockedAdmissionAttemptIds: outcome.BlockedAdmissionAttemptIDs,
		AwaitingClaimAttemptIds:    outcome.AwaitingClaimAttemptIDs,
		VoidedAtClaimAttemptIds:    outcome.VoidedAtClaimAttemptIDs,
		CheckingAttemptIds:         outcome.CheckingAttemptIDs,
		HumanReviewAttemptIds:      outcome.HumanReviewAttemptIDs,
	}), nil
}

// Lift proposes lifting a stop: a helm.authority.lift attempt, normally
// ESCALATED. An operator asks with a helm.gateway.stop token, single-use and
// bound to the stop by its helm_stop_lift authorization_details entry. A service
// asks as it does for a plan, with helm.gateway.propose.
func (s *Server) Lift(ctx context.Context, req *connect.Request[gatewayv1.LiftRequest]) (*connect.Response[gatewayv1.LiftResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeStop, ScopePropose)
	if err != nil {
		return nil, err
	}
	if id.Scope == ScopeStop {
		if err := checkBinding(id.AuthorizationDetails, "helm_stop_lift", map[string]string{"stop_id": req.Msg.GetStopId()}); err != nil {
			return nil, err
		}
	}
	attempt, existing, err := s.Admission.Lift(ctx, id.Caller, id.token(), admission.LiftInput{
		IdempotencyKey: req.Msg.GetIdempotencyKey(), StopID: req.Msg.GetStopId(), MandateID: req.Msg.GetMandateId(), AsService: id.Scope != ScopeStop,
	})
	if err != nil {
		return nil, toRPCError(ctx, "Lift", err)
	}
	return connect.NewResponse(&gatewayv1.LiftResponse{Attempt: attemptProto(attempt), Existing: existing}), nil
}

// EndEpisode ends the authority of the tokens of one episode. A tenant has other
// services, so the token must be the Control Plane's own workload's, the one that
// it dispatches with.
func (s *Server) EndEpisode(ctx context.Context, req *connect.Request[gatewayv1.EndEpisodeRequest]) (*connect.Response[gatewayv1.EndEpisodeResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeExecute)
	if err != nil {
		return nil, err
	}
	if s.Auth.Actor == "" || id.Caller.PrincipalID != s.Auth.Actor {
		return nil, permissionDenied("only the Control Plane's own workload ends an episode")
	}
	ended, err := s.Admission.EndEpisode(ctx, id.Caller, req.Msg.GetEpisodeId())
	if err != nil {
		return nil, toRPCError(ctx, "EndEpisode", err)
	}
	return connect.NewResponse(&gatewayv1.EndEpisodeResponse{EndedAt: timestamppb.New(ended)}), nil
}

var stopKinds = map[gatewayv1.StopScopeKind]string{
	gatewayv1.StopScopeKind_STOP_SCOPE_KIND_TENANT:      "tenant",
	gatewayv1.StopScopeKind_STOP_SCOPE_KIND_PRINCIPAL:   "principal",
	gatewayv1.StopScopeKind_STOP_SCOPE_KIND_MANDATE:     "mandate",
	gatewayv1.StopScopeKind_STOP_SCOPE_KIND_EFFECT_TYPE: "effect_type",
}

// GetAttempt returns one attempt (token scope helm.gateway.read).
func (s *Server) GetAttempt(ctx context.Context, req *connect.Request[gatewayv1.GetAttemptRequest]) (*connect.Response[gatewayv1.GetAttemptResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeRead)
	if err != nil {
		return nil, err
	}
	attempt, err := s.Admission.Get(ctx, id.Caller, req.Msg.GetAttemptId())
	if canTryContinuationRead(err, id.Caller) {
		attempt, err = s.Admission.GetContinuation(ctx, id.Caller, req.Msg.GetAttemptId())
	}
	if canTryReassignmentRead(err, id.Caller) {
		attempt, err = s.Admission.GetReassignment(ctx, id.Caller, req.Msg.GetAttemptId())
	}
	if err != nil {
		return nil, toRPCError(ctx, "GetAttempt", err)
	}
	return connect.NewResponse(&gatewayv1.GetAttemptResponse{Attempt: attemptProto(attempt)}), nil
}

// GetAttemptContent returns an attempt's argument bytes (token scope
// helm.gateway.read).
func (s *Server) GetAttemptContent(ctx context.Context, req *connect.Request[gatewayv1.GetAttemptContentRequest]) (*connect.Response[gatewayv1.GetAttemptContentResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeRead)
	if err != nil {
		return nil, err
	}
	content, err := s.Admission.GetContent(ctx, id.Caller, req.Msg.GetAttemptId())
	if canTryContinuationRead(err, id.Caller) {
		content, err = s.Admission.GetContentContinuation(ctx, id.Caller, req.Msg.GetAttemptId())
	}
	if err != nil {
		return nil, toRPCError(ctx, "GetAttemptContent", err)
	}
	return connect.NewResponse(&gatewayv1.GetAttemptContentResponse{AttemptId: req.Msg.GetAttemptId(), Arguments: content}), nil
}

func canTryContinuationRead(err error, caller admission.Caller) bool {
	if caller.Continuation == nil {
		return false
	}
	var refusal *admission.Error
	return errors.As(err, &refusal) && refusal.Code == admission.CodeNotFound
}

func canTryReassignmentRead(err error, caller admission.Caller) bool {
	if caller.Reassignment == nil {
		return false
	}
	var refusal *admission.Error
	return errors.As(err, &refusal) && refusal.Code == admission.CodeNotFound
}

// ListAttempts lists the attempts of the token's tenant and workspace that
// match the request's filters, oldest change first (token scope
// helm.gateway.read).
func (s *Server) ListAttempts(ctx context.Context, req *connect.Request[gatewayv1.ListAttemptsRequest]) (*connect.Response[gatewayv1.ListAttemptsResponse], error) {
	id, err := s.Auth.Authenticate(ctx, req.Header(), ScopeRead)
	if err != nil {
		return nil, err
	}
	in, err := listInput(req.Msg)
	if err != nil {
		return nil, err
	}
	page, err := s.Admission.List(ctx, id.Caller, in)
	if err != nil {
		return nil, toRPCError(ctx, "ListAttempts", err)
	}
	out := &gatewayv1.ListAttemptsResponse{NextPageToken: page.NextPageToken, SettledBefore: timestamppb.New(page.SettledBefore)}
	for _, attempt := range page.Attempts {
		out.Attempts = append(out.Attempts, attemptProto(attempt))
	}
	return connect.NewResponse(out), nil
}

// listInput carries a ListAttemptsRequest into admission. What the wire types
// can say and admission cannot see is refused here: a state that is not one of
// the enum's, and a work reference set to "".
func listInput(msg *gatewayv1.ListAttemptsRequest) (admission.ListInput, error) {
	bad := func(what string) error {
		return rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New(what))
	}
	in := admission.ListInput{
		RequesterPrincipalID: msg.GetRequesterPrincipalId(),
		EffectType:           msg.GetEffectType(),
		EpisodeID:            msg.GetEpisodeId(),
		PageSize:             int(msg.GetPageSize()),
		PageToken:            msg.GetPageToken(),
	}
	for _, state := range msg.GetStates() {
		name, ok := stateName(state)
		if !ok {
			return in, bad("states holds an unknown or unspecified state")
		}
		in.States = append(in.States, name)
	}
	// A oneof member set to "" is still a choice: it is a malformed
	// reference, not a listing of every attempt.
	switch ref := msg.GetWorkRef().(type) {
	case *gatewayv1.ListAttemptsRequest_CommitmentId:
		if ref.CommitmentId == "" {
			return in, bad("commitment_id is empty")
		}
		in.CommitmentID = ref.CommitmentId
	case *gatewayv1.ListAttemptsRequest_CaseId:
		if ref.CaseId == "" {
			return in, bad("case_id is empty")
		}
		in.CaseID = ref.CaseId
	}
	if ts := msg.GetUpdatedAfter(); ts != nil {
		if err := ts.CheckValid(); err != nil {
			return in, bad("updated_after is not a valid timestamp")
		}
		t := ts.AsTime().UTC()
		in.UpdatedAfter = &t
	}
	return in, nil
}

func proposeInput(msg *gatewayv1.ProposeRequest) (admission.ProposeInput, error) {
	if msg.GetEffect() == nil {
		return admission.ProposeInput{}, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New("effect is required"))
	}
	in := admission.ProposeInput{
		IdempotencyKey: msg.GetIdempotencyKey(),
		MandateID:      msg.GetMandateId(),
		CommitmentID:   msg.GetCommitmentId(),
		CaseID:         msg.GetCaseId(),
		EffectType:     msg.GetEffect().GetEffectType(),
		Target:         msg.GetEffect().GetTarget(),
		Arguments:      msg.GetEffect().GetArguments(),
	}
	// A oneof member set to "" is still a choice the digest must see; treat
	// it as a malformed reference.
	switch ref := msg.GetWorkRef().(type) {
	case *gatewayv1.ProposeRequest_CommitmentId:
		if ref.CommitmentId == "" {
			return in, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New("commitment_id is empty"))
		}
	case *gatewayv1.ProposeRequest_CaseId:
		if ref.CaseId == "" {
			return in, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New("case_id is empty"))
		}
	}
	for _, q := range msg.GetQuote() {
		in.Quote = append(in.Quote, admission.Amount{Unit: q.GetUnit(), Amount: q.GetAmount()})
	}
	for _, d := range msg.GetDistinctValues() {
		in.Distinct = append(in.Distinct, admission.DistinctValue{Unit: d.GetUnit(), Digest: d.GetValueDigest()})
	}
	if ts := msg.GetApprovalExpiresAt(); ts != nil {
		if err := ts.CheckValid(); err != nil {
			return in, rpcError(connect.CodeInvalidArgument, contracts.ReasonSchemaViolation, false, errors.New("approval_expires_at is not a valid timestamp"))
		}
		t := ts.AsTime().UTC().Truncate(time.Second)
		in.ApprovalExpiresAt = &t
	}
	return in, nil
}

// toRPCError maps an admission refusal onto the contract's Connect codes.
// Anything else is a transient gateway failure: logged, and unavailable with
// retryable set, so the caller repeats the same request.
func toRPCError(ctx context.Context, rpc string, err error) error {
	var refusal *admission.Error
	if errors.As(err, &refusal) {
		code := map[admission.Code]connect.Code{
			admission.CodeInvalidArgument:    connect.CodeInvalidArgument,
			admission.CodePermissionDenied:   connect.CodePermissionDenied,
			admission.CodeNotFound:           connect.CodeNotFound,
			admission.CodeAlreadyExists:      connect.CodeAlreadyExists,
			admission.CodeFailedPrecondition: connect.CodeFailedPrecondition,
		}[refusal.Code]
		if code == 0 {
			code = connect.CodeInternal
		}
		return rpcError(code, refusal.Reason, false, errors.New(refusal.Message))
	}
	if errors.Is(err, context.Canceled) {
		return connect.NewError(connect.CodeCanceled, err)
	}
	slog.ErrorContext(ctx, "gateway call failed", "rpc", rpc, "error", err)
	return rpcError(connect.CodeUnavailable, "", true, errors.New("the gateway could not evaluate the request"))
}

// rpcError builds a Connect error with its one ErrorDetail.
func rpcError(code connect.Code, reason contracts.ReasonCode, retryable bool, err error) error {
	out := connect.NewError(code, err)
	if detail, derr := connect.NewErrorDetail(&errorsv1.ErrorDetail{ReasonCode: string(reason), Retryable: retryable}); derr == nil {
		out.AddDetail(detail)
	}
	return out
}
