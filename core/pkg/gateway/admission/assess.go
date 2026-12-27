package admission

import (
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// assess sets what the effect spends and the act it must not repeat, as its
// adapter reads them from the signed bytes. An assessed amount is the effect's
// own: it replaces what the caller quoted for the unit, so a worker that quotes
// zero for every unit is counted. A unit the adapter does not name keeps the
// caller's number; uncounted closes the gap that leaves.
func (s *Service) assess(in ProposeInput) (ProposeInput, error) {
	hand, ok := s.adapters[in.EffectType].(adapters.Assessor)
	if !ok {
		return in, nil
	}
	got, err := hand.Assess(adapters.Effect{EffectType: in.EffectType, Target: in.Target, Arguments: in.Arguments})
	var refusal *adapters.Refusal
	switch {
	case errors.As(err, &refusal):
		return in, refusalError(refusal)
	case err != nil:
		return in, err
	}
	quote := slices.DeleteFunc(slices.Clone(in.Quote), func(q Amount) bool {
		return slices.ContainsFunc(got.Quote, func(a adapters.Amount) bool { return a.Unit == q.Unit })
	})
	for _, a := range got.Quote {
		quote = append(quote, Amount(a))
	}
	in.Quote, in.assessed = quote, got.Quote
	in.Distinct = slices.DeleteFunc(slices.Clone(in.Distinct), func(d DistinctValue) bool {
		return slices.ContainsFunc(got.Distinct, func(a adapters.Distinct) bool { return a.Unit == d.Unit })
	})
	for _, a := range got.Distinct {
		digest := sha256.Sum256([]byte(a.Value))
		in.Distinct = append(in.Distinct, DistinctValue{Unit: a.Unit, Digest: digest[:]})
	}
	if got.OnceKey != "" {
		digest := sha256.Sum256([]byte("helm/once-key/v1\x00" + got.OnceKey))
		in.onceDigest = digest[:]
	}
	return in, validateQuote(in.Quote)
}

// uncounted returns the unit of an assessed amount that no sum limit of the
// mandates counts. Without this check a refund in euros passes a mandate that
// limits dollars. A limit of the tenant is the operator's ceiling and gives the
// agent nothing.
func uncounted(assessed []adapters.Amount, limits []limitRow) (unit string, found bool) {
	for _, a := range assessed {
		if a.Amount > 0 && !slices.ContainsFunc(limits, func(l limitRow) bool { return l.measure == "sum" && l.unit == a.Unit && !l.ofTenant }) {
			return a.Unit, true
		}
	}
	return "", false
}
