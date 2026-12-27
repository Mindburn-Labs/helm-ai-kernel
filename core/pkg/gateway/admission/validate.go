package admission

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

var (
	effectTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,127}$`)
	unitPattern       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
)

const (
	maxTargetBytes  = 512
	maxWorkRefBytes = 255
)

// validateArgumentSchema runs before any admission transaction. It validates
// original bytes, not the potentially reduced built-in condition input.
func (s *Service) validateArgumentSchema(in ProposeInput) error {
	if schema := s.argumentSchemas[in.EffectType]; schema != nil {
		if err := schema.Validate(in.Arguments); err != nil {
			return refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation, "effect.arguments: %v", err)
		}
	}
	return nil
}

// validateProposal refuses a malformed request before anything is written,
// and returns the parsed arguments.
func validateProposal(in ProposeInput) (map[string]any, error) {
	bad := func(format string, args ...any) error {
		return refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation, format, args...)
	}
	if n := len(in.IdempotencyKey); n < 1 || n > 255 || !utf8.ValidString(in.IdempotencyKey) {
		return nil, bad("idempotency_key must be 1 to 255 bytes of UTF-8")
	}
	// The gateway makes these keys from the work. A caller who took one would keep
	// that work from being done.
	if !in.workEffect && strings.HasPrefix(in.IdempotencyKey, workKeyPrefix) {
		return nil, bad("idempotency_key must not start with %q", workKeyPrefix)
	}
	if in.MandateID != "" {
		if _, err := uuid.Parse(in.MandateID); err != nil || strings.ToLower(in.MandateID) != in.MandateID {
			return nil, bad("mandate_id must be a lowercase UUID")
		}
	}
	if !effectTypePattern.MatchString(in.EffectType) {
		return nil, bad("effect.effect_type %q is not an effect type", in.EffectType)
	}
	if reason, detail, refused := effectargs.TONActonRefusal(in.EffectType); refused {
		return nil, refuse(CodePermissionDenied, reason, "%s", detail)
	}
	if in.Target == "" || len(in.Target) > maxTargetBytes || !utf8.ValidString(in.Target) ||
		strings.IndexFunc(in.Target, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return nil, bad("effect.target must be 1 to %d bytes of UTF-8 without control characters", maxTargetBytes)
	}
	authorityChange := strings.HasPrefix(in.EffectType, "helm.authority.")
	switch {
	case in.CommitmentID != "" && in.CaseID != "":
		return nil, bad("set one of commitment_id and case_id")
	case in.CommitmentID == "" && in.CaseID == "" && !authorityChange:
		return nil, bad("commitment_id or case_id is required")
	case len(in.CommitmentID) > maxWorkRefBytes || len(in.CaseID) > maxWorkRefBytes:
		return nil, bad("commitment_id and case_id are at most %d bytes", maxWorkRefBytes)
	}
	if err := validateQuote(in.Quote); err != nil {
		return nil, err
	}
	distinct := map[string]struct{}{}
	for _, d := range in.Distinct {
		if !unitPattern.MatchString(d.Unit) {
			return nil, bad("distinct value unit %q is not a unit", d.Unit)
		}
		if _, dup := distinct[d.Unit]; dup {
			return nil, bad("distinct value unit %q repeats", d.Unit)
		}
		distinct[d.Unit] = struct{}{}
		if len(d.Digest) != 32 {
			return nil, bad("distinct value for %q must be a 32-byte SHA-256 digest", d.Unit)
		}
	}
	args, err := validateArguments(in.EffectType, in.Target, in.Arguments)
	if err != nil {
		var refusal *adapters.Refusal
		if errors.As(err, &refusal) {
			return nil, refuse(CodeInvalidArgument, refusal.Reason, "effect.arguments: %s", refusal.Detail)
		}
		return nil, bad("effect.arguments: %v", err)
	}
	return args, nil
}

// validateQuote holds a quote to one non-negative amount per unit, whether the
// caller sent it or the effect's adapter assessed it.
func validateQuote(quote []Amount) error {
	bad := func(format string, args ...any) error {
		return refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation, format, args...)
	}
	units := map[string]struct{}{}
	for _, q := range quote {
		if !unitPattern.MatchString(q.Unit) {
			return bad("quote unit %q is not a unit", q.Unit)
		}
		if _, dup := units[q.Unit]; dup {
			return bad("quote unit %q repeats", q.Unit)
		}
		units[q.Unit] = struct{}{}
		if q.Amount < 0 {
			return bad("quote amount for %q is negative", q.Unit)
		}
	}
	return nil
}

// validateArguments checks an effect's arguments against its closed schema and
// returns the parsed object. The two authority plans are also compiled against
// the store's rules (provision.Check), so a plan that cannot apply whatever the
// database holds is refused before an approver is asked. Every error wraps
// effectargs.ErrInvalid.
func validateArguments(effectType, target string, raw []byte) (map[string]any, error) {
	if !effectargs.IsAuthorityPlan(effectType) {
		return effectargs.Validate(effectType, target, raw)
	}
	c, err := provision.Check(effectType, raw)
	if err != nil {
		detail := err.Error()
		var refusal *adapters.Refusal
		if errors.As(err, &refusal) {
			detail = refusal.Detail
		}
		if refusal != nil {
			return nil, fmt.Errorf("%w: %w", effectargs.ErrInvalid, refusal)
		}
		return nil, fmt.Errorf("%w: %s", effectargs.ErrInvalid, detail)
	}
	if target != c.Plan.OrgRef {
		return nil, fmt.Errorf("%w: target must be the plan's org_ref %q", effectargs.ErrInvalid, c.Plan.OrgRef)
	}
	return map[string]any{"schema": c.Plan.Schema, "org_ref": c.Plan.OrgRef}, nil
}
