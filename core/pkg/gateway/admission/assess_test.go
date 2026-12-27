package admission

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// refunds assesses every effect the same way; Assess is all it is asked for.
type refunds struct{ adapters.Adapter }

func (refunds) Assess(adapters.Effect) (adapters.Assessment, error) {
	return adapters.Assessment{Quote: []adapters.Amount{{Unit: "eur_minor", Amount: 500}},
		Distinct: []adapters.Distinct{{Unit: "recipient", Value: "payee-1"}}, OnceKey: "refund:ch_1:500"}, nil
}

func TestUncountedNamesAnAmountNoSumLimitCounts(t *testing.T) {
	limits := []limitRow{{unit: "usd", measure: "sum"}, {unit: "eur", measure: "count"}, {unit: "chf", measure: "sum", ofTenant: true}}
	for unit, want := range map[string]bool{"usd": false, "eur": true, "gbp": true, "chf": true} {
		if got, found := uncounted([]adapters.Amount{{Unit: unit, Amount: 1}}, limits); found != want || (found && got != unit) {
			t.Errorf("1 %s: uncounted = %q %v, want %v", unit, got, found, want)
		}
	}
	if unit, found := uncounted([]adapters.Amount{{Unit: "gbp"}}, limits); found {
		t.Errorf("an act that spends nothing is uncounted in %q", unit)
	}
}

func TestAssessPutsTheSignedBytesOverTheCallersQuote(t *testing.T) {
	s := &Service{adapters: map[string]adapters.Adapter{"money.refund": refunds{}}}
	got, err := s.assess(ProposeInput{EffectType: "money.refund", Quote: []Amount{{Unit: "eur_minor"}, {Unit: "calls", Amount: 1}},
		Distinct: []DistinctValue{{Unit: "recipient", Digest: make([]byte, 32)}}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []Amount{{Unit: "calls", Amount: 1}, {Unit: "eur_minor", Amount: 500}}; !slices.Equal(got.Quote, want) {
		t.Errorf("quote %v, want %v", got.Quote, want)
	}
	recipient := sha256.Sum256([]byte("payee-1"))
	if len(got.Distinct) != 1 || got.Distinct[0].Unit != "recipient" || !bytes.Equal(got.Distinct[0].Digest, recipient[:]) {
		t.Errorf("distinct values %v, want the recipient the bytes name", got.Distinct)
	}
	if len(got.onceDigest) != 32 {
		t.Errorf("once digest %x, want the digest of the once-key", got.onceDigest)
	}
}
