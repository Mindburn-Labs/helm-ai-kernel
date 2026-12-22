package admission

import (
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

func TestDisclosureRestrictionsNarrowAuthority(t *testing.T) {
	rules, err := compileDisclosureRules([]DisclosureRule{
		{Source: DisclosureEndpoint{TargetPrefix: "vault"}, AllowedDestinations: []DisclosureEndpoint{{TargetPrefix: "private"}}},
		{Source: DisclosureEndpoint{Target: "vault/accounts"}, AllowedDestinations: []DisclosureEndpoint{{Target: "private/summary"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{disclosureRules: rules}
	restrictions := svc.sourceRestrictions("vault/accounts", "source-id")
	if len(restrictions) != 2 {
		t.Fatalf("matched %d rules, want both", len(restrictions))
	}
	for target, allowed := range map[string]bool{"private/summary": true, "private/other": false, "private-neighbor/summary": false, "public/summary": false} {
		in := decideBase(t)
		in.Target = target
		in.DisclosureDenied = !allowsDisclosure(restrictions, target)
		got := Decide(in)
		if allowed && got.Verdict != Allow || !allowed && (got.Verdict != Deny || got.Reason != contracts.ReasonInformationFlowDenied) {
			t.Errorf("target %q: decision %+v, allowed %t", target, got, allowed)
		}
	}
	prefix := DisclosureEndpoint{TargetPrefix: "private/reports"}
	for _, target := range []string{"private/reports-copy", "private/reports/../public", "private/reports/%2E%2E/out", "private/reports//out", "private/reports/x?next", "private/reports/x\\y"} {
		if prefix.matches(target) {
			t.Errorf("resource tree matched %q", target)
		}
	}
	if !prefix.matches("private/reports/march") || !prefix.matches("private/reports") {
		t.Fatal("resource tree omitted itself or its child")
	}
	base := decideBase(t)
	base.MandateFree = true
	base.PrincipalKind = "service"
	base.Approval = &ApprovalState{Approved: true, StepUpVerified: true}
	base.DisclosureDenied = true
	if got := Decide(base); got.Reason != contracts.ReasonInformationFlowDenied {
		t.Fatalf("approved authority plan: %+v", got)
	}
}

func TestDisclosureRuleRejectsAmbiguousScopes(t *testing.T) {
	for _, e := range []DisclosureEndpoint{{}, {Target: "r", TargetPrefix: "r"}, {TargetPrefix: "a/.."}, {Target: " "}, {TargetPrefix: "a/"}, {Target: "*"}} {
		if _, err := compileDisclosureRules([]DisclosureRule{{Source: e}}); err == nil {
			t.Errorf("accepted %+v", e)
		}
	}
	s := DisclosureEndpoint{Target: "a"}
	if _, err := compileDisclosureRules([]DisclosureRule{{Source: s}, {Source: s}}); err == nil {
		t.Fatal("accepted duplicate source")
	}
	rules, err := compileDisclosureRules([]DisclosureRule{{Source: s}})
	if err != nil || allowsDisclosure(rules, "any") {
		t.Fatalf("empty allowlist permitted disclosure: %v", err)
	}
}
