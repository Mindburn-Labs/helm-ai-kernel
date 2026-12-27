package runtime

import (
	"reflect"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

func TestTenantLimitsAreWholeDollarsOrARefusalToStart(t *testing.T) {
	read := func(lifetime, monthly string) ([]authorityrows.LimitSpec, error) {
		return tenantLimitsFromEnv(func(name string) string {
			return map[string]string{envTenantLifetimeUSD: lifetime, envTenantMonthlyUSD: monthly}[name]
		})
	}
	spec := func(window string, micros int64) authorityrows.LimitSpec {
		return authorityrows.LimitSpec{Unit: "usd_micros", Measure: "sum", Window: window, Span: 1, Value: micros}
	}
	for _, c := range []struct {
		lifetime, monthly string
		want              []authorityrows.LimitSpec
	}{
		{"", "", nil},
		{"150", "", []authorityrows.LimitSpec{spec("none", 150_000_000)}},
		{"", " 60 ", []authorityrows.LimitSpec{spec("month", 60_000_000)}},
		{"0", "60", []authorityrows.LimitSpec{spec("none", 0), spec("month", 60_000_000)}},
	} {
		got, err := read(c.lifetime, c.monthly)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("limits(%q, %q) = %+v, %v; want %+v", c.lifetime, c.monthly, got, err, c.want)
		}
		for _, limit := range got {
			if err := limit.Validate(); err != nil {
				t.Error(err)
			}
		}
	}
	for _, bad := range []string{"-1", "1.5", "150usd", "$150", "1e3", "99999999999"} {
		if _, err := read(bad, ""); err == nil {
			t.Errorf("a lifetime limit of %q is accepted", bad)
		}
		if _, err := read("", bad); err == nil {
			t.Errorf("a monthly limit of %q is accepted", bad)
		}
	}
}
