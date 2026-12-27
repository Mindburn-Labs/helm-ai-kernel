package effectargs

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

func TestParseAuthorityLiftIsClosed(t *testing.T) {
	const a, b, target = "01a2a42e-0000-7000-8000-000000000001", "01a2a42e-0000-7000-8000-000000000002", "stop:01a2a42e-0000-7000-8000-000000000002"
	raw, err := NewAuthorityLift("principal", "org:one", []string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseAuthorityLift(raw, target); err != nil || got.ScopeKey != "org:one" || len(got.StopIDs) != 2 {
		t.Fatalf("ParseAuthorityLift(%s) = %+v, %v", raw, got, err)
	}
	var many []string
	for i := range authorityrows.MaxLiftedStops + 1 {
		many = append(many, fmt.Sprintf("%q", fmt.Sprintf("01a2a42e-0000-7000-8000-%012x", i)))
	}
	valid := string(raw)
	for name, bad := range map[string]string{
		"the first version":      `{"schema":"helm.authority.lift.v1","stop_id":"` + b + `"}`,
		"another schema":         strings.Replace(valid, "lift.v2", "lift.v3", 1),
		"another scope kind":     strings.Replace(valid, `"principal"`, `"organization"`, 1),
		"no scope key":           strings.Replace(valid, "org:one", "", 1),
		"an unknown field":       strings.Replace(valid, `{`, `{"reason":"x",`, 1),
		"a missing field":        strings.Replace(valid, `"scope_kind":"principal",`, "", 1),
		"a repeated field":       strings.Replace(valid, `{`, `{"scope_key":"org:two",`, 1),
		"no stops":               strings.Replace(valid, `"`+a+`","`+b+`"`, "", 1),
		"stops out of order":     strings.Replace(valid, `"`+a+`","`+b+`"`, `"`+b+`","`+a+`"`, 1),
		"a stop twice":           strings.Replace(valid, a, b, 1),
		"a stop that is no UUID": strings.Replace(valid, a, "00", 1),
		"too many stops":         strings.Replace(valid, `"`+a+`","`+b+`"`, strings.Join(many, ","), 1),
		"the target left out":    strings.Replace(valid, `,"`+b+`"`, "", 1),
	} {
		if bad == valid {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if _, err := ParseAuthorityLift([]byte(bad), target); err == nil {
			t.Errorf("%s: accepted %s", name, bad)
		}
	}
	if _, err := ParseAuthorityLift(raw, "stop:"+strings.Repeat("0", 36)); err == nil {
		t.Error("a target that is not one of the stops is accepted")
	}
}
