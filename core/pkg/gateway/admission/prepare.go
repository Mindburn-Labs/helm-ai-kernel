package admission

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// errUnprepared aborts an admission transaction that would create an attempt to
// run, or one to ask the owner about, before the effect's adapter has read the
// provider.
var errUnprepared = errors.New("admission: the effect is not prepared")

// proposing runs fn, a transaction that proposes *in. Where admit aborts it
// with errUnprepared, the adapter's Prepare reads the provider outside any
// transaction and fn runs again. A denial, and a key that already names an
// attempt, never reach Prepare: a worker reads nothing it holds no mandate for,
// and asking again for a done effect returns it.
//
// A refusal stores no attempt, so there is nothing to approve or dispatch.
func (s *Service) proposing(ctx context.Context, caller Caller, in *ProposeInput, fn func(*sql.Tx) error) error {
	err := s.inTenant(ctx, caller.TenantID, fn)
	if !errors.Is(err, errUnprepared) {
		return err
	}
	var refusal *adapters.Refusal
	switch err := s.prepare(ctx, caller, *in); {
	case errors.As(err, &refusal):
		// The key may have got its attempt while Prepare ran, and then the
		// answer is that attempt.
		if err := s.inTenant(ctx, caller.TenantID, fn); !errors.Is(err, errUnprepared) {
			return err
		}
		return refusalError(refusal)
	case err != nil:
		return err
	}
	in.prepared = true
	return s.inTenant(ctx, caller.TenantID, fn)
}

// prepare has the effect's adapter read the provider state the effect depends
// on. The invocation names who asks: there is no attempt, permit or claim yet.
func (s *Service) prepare(ctx context.Context, caller Caller, in ProposeInput) error {
	effect := adapters.Effect{EffectType: in.EffectType, Target: in.Target, Arguments: in.Arguments,
		Invocation: &adapters.Invocation{TenantID: caller.TenantID, WorkspaceID: caller.WorkspaceID, RequesterPrincipalID: caller.PrincipalID}}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.DispatchTimeout)
	defer cancel()
	_, err := s.adapters[in.EffectType].Prepare(ctx, s.tokens(caller.TenantID, effect), effect)
	return err
}

// refusalError is an adapter's refusal as Propose answers it.
func refusalError(r *adapters.Refusal) error {
	code := CodeFailedPrecondition
	if r.Reason == contracts.ReasonInsufficientPrivilege {
		code = CodePermissionDenied
	}
	return refuse(code, r.Reason, "%s", r.Detail)
}
