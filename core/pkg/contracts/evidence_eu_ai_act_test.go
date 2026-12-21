package contracts

import (
	"encoding/json"
	"testing"
	"time"
)

func TestEvidencePackEUAIActProfileIsOptionalAndRoundTrips(t *testing.T) {
	var legacy EvidencePack
	if err := json.Unmarshal([]byte(`{"pack_id":"ep-legacy","format_version":"1.0","created_at":"2026-05-31T00:00:00Z"}`), &legacy); err != nil {
		t.Fatalf("legacy unmarshal error = %v", err)
	}
	if legacy.EUAIActProfile != nil {
		t.Fatalf("legacy pack profile = %#v, want nil", legacy.EUAIActProfile)
	}

	pack := EvidencePack{
		PackID:        "ep-ai-act",
		FormatVersion: "1.0",
		CreatedAt:     time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC),
		EUAIActProfile: &EUAIActEvidenceProfile{
			ProfileID:                "eu-ai-act:hr:1",
			RiskCategory:             "high-risk Annex III employment",
			RelevantArticles:         []string{"Article 9", "Article 14", "Article 26", "Article 27"},
			ProviderOrDeployerRole:   "deployer",
			FRIARefs:                 []string{"fria:1"},
			HumanOversightRefs:       []string{"oversight:head-hr"},
			AffectedPersonNoticeRefs: []string{"notice:candidate"},
			RedactionProfile:         "employment_minimized",
			TimelineStatus:           "FINAL",
		},
	}
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatalf("marshal error = %v", err)
	}
	var decoded EvidencePack
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal error = %v", err)
	}
	if decoded.EUAIActProfile == nil || decoded.EUAIActProfile.FRIARefs[0] != "fria:1" {
		t.Fatalf("decoded profile = %#v, want FRIA ref", decoded.EUAIActProfile)
	}
}

func TestValidateEUAIActEvidenceProfile(t *testing.T) {
	if issues := ValidateEUAIActEvidenceProfile(nil); len(issues) != 0 {
		t.Fatalf("nil profile issues = %v, want none", issues)
	}

	profile := completeEUAIActProfile()
	if issues := ValidateEUAIActEvidenceProfile(profile); len(issues) != 0 {
		t.Fatalf("complete profile issues = %v, want none", issues)
	}

	profile.HumanOversightRefs = nil
	profile.RedactionMetadata = map[string]string{"api_key": "redacted"}
	issues := ValidateEUAIActEvidenceProfile(profile)
	assertIssue(t, issues, "eu_ai_act_profile.human_oversight_refs is required for high-risk profiles")
	assertIssue(t, issues, "eu_ai_act_profile.redaction_metadata must not include raw secret-bearing keys")
}

func completeEUAIActProfile() *EUAIActEvidenceProfile {
	return &EUAIActEvidenceProfile{
		ProfileID:                           "eu-ai-act:hr:1",
		RoleMap:                             EUAIActRoleMap{Deployer: "Mindburn Labs"},
		RiskCategory:                        "high-risk Annex III employment",
		RelevantArticles:                    []string{"Article 9", "Article 10", "Article 12", "Article 14", "Article 26", "Article 27"},
		HighRiskReasons:                     []string{"employment and worker management"},
		ProviderOrDeployerRole:              "deployer",
		RiskManagementRefs:                  []string{"risk:1"},
		DataGovernanceRefs:                  []string{"data:1"},
		LogRecordRefs:                       []string{"logs:1"},
		TransparencyNoticeRefs:              []string{"instructions:1"},
		HumanOversightRefs:                  []string{"oversight:head-hr"},
		AccuracyRobustnessCybersecurityRefs: []string{"security:1"},
		FRIARefs:                            []string{"fria:1"},
		AffectedPersonNoticeRefs:            []string{"notice:1"},
		RegistrationRefs:                    []string{"registration:1"},
		RedactionProfile:                    "employment_minimized",
		RetentionProfile:                    "enterprise_hr_legal_hold",
		TimelineStatus:                      "FINAL",
		RedactionMetadata:                   map[string]string{"profile": "employment_minimized"},
	}
}

func TestValidateEUAIActEvidenceProfileArticle12And26Guardrails(t *testing.T) {
	t.Run("complete article 12 record keeping and article 26 guardrails pass", func(t *testing.T) {
		profile := completeEUAIActProfileWithGuardrails()
		if issues := ValidateEUAIActEvidenceProfile(profile); len(issues) != 0 {
			t.Fatalf("complete guardrail profile issues = %v, want none", issues)
		}

		raw, err := json.Marshal(profile)
		if err != nil {
			t.Fatalf("marshal profile: %v", err)
		}
		var decoded EUAIActEvidenceProfile
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal profile: %v", err)
		}
		if decoded.RecordKeeping == nil || decoded.RecordKeeping.TamperEvidentChainRef != "audit-chain:sha256:abc123" {
			t.Fatalf("decoded record_keeping = %#v, want tamper-evident chain ref", decoded.RecordKeeping)
		}
		if decoded.DeployerGuardrails == nil || decoded.DeployerGuardrails.SpendCapCents != 50000 || decoded.DeployerGuardrails.TokenBudgetLimit != 250000 {
			t.Fatalf("decoded deployer_guardrails = %#v, want spend and token caps", decoded.DeployerGuardrails)
		}
	})

	t.Run("article 12 record keeping fails closed when incomplete", func(t *testing.T) {
		profile := completeEUAIActProfile()
		profile.RecordKeeping = &EUAIActRecordKeepingEvidence{
			AutomaticLoggingEnabled: false,
		}
		issues := ValidateEUAIActEvidenceProfile(profile)
		assertIssue(t, issues, "eu_ai_act_profile.record_keeping.automatic_logging_enabled must be true")
		assertIssue(t, issues, "eu_ai_act_profile.record_keeping.tamper_evident_chain_ref is required")
		assertIssue(t, issues, "eu_ai_act_profile.record_keeping.retention_period is required")
		assertIssue(t, issues, "eu_ai_act_profile.record_keeping.event_coverage is required")
	})

	t.Run("article 26 high-risk deployer guardrails fail closed when disabled or unbacked", func(t *testing.T) {
		profile := completeEUAIActProfile()
		profile.DeployerGuardrails = &EUAIActDeployerGuardrails{
			ObservationBoundChecks:         false,
			DestructiveCommandGuardEnabled: false,
			SpendCapCents:                  0,
			TokenBudgetLimit:               0,
		}
		issues := ValidateEUAIActEvidenceProfile(profile)
		assertIssue(t, issues, "eu_ai_act_profile.deployer_guardrails.observation_bound_checks must be enabled for high-risk deployers")
		assertIssue(t, issues, "eu_ai_act_profile.deployer_guardrails.destructive_command_guard_enabled must be enabled for high-risk deployers")
		assertIssue(t, issues, "eu_ai_act_profile.deployer_guardrails must define a positive spend_cap_cents or token_budget_limit for high-risk deployers")
	})

	t.Run("article 26 enabled guardrails require policy refs and reject negative caps", func(t *testing.T) {
		profile := completeEUAIActProfile()
		profile.DeployerGuardrails = &EUAIActDeployerGuardrails{
			ObservationBoundChecks:         true,
			DestructiveCommandGuardEnabled: true,
			SpendCapCents:                  -100,
			TokenBudgetLimit:               1000,
		}
		issues := ValidateEUAIActEvidenceProfile(profile)
		assertIssue(t, issues, "eu_ai_act_profile.deployer_guardrails.observation_binding_refs is required when observation_bound_checks is enabled")
		assertIssue(t, issues, "eu_ai_act_profile.deployer_guardrails.destructive_command_policy_refs is required when destructive_command_guard_enabled is enabled")
		assertIssue(t, issues, "eu_ai_act_profile.deployer_guardrails.spend_cap_cents must not be negative")
		assertIssue(t, issues, "eu_ai_act_profile.deployer_guardrails.budget_policy_refs is required when budget caps are configured")
	})
}

func completeEUAIActProfileWithGuardrails() *EUAIActEvidenceProfile {
	profile := completeEUAIActProfile()
	profile.RecordKeeping = &EUAIActRecordKeepingEvidence{
		AutomaticLoggingEnabled: true,
		TamperEvidentChainRef:   "audit-chain:sha256:abc123",
		RetentionPeriod:         "P6M",
		EventCoverage:           []string{"decision", "receipt", "override", "suspension"},
	}
	profile.DeployerGuardrails = &EUAIActDeployerGuardrails{
		ObservationBoundChecks:         true,
		ObservationBindingRefs:         []string{"noca:observation-gate:v1"},
		DestructiveCommandGuardEnabled: true,
		DestructiveCommandPolicyRefs:   []string{"guard:destructive-commands:v1"},
		SpendCapCents:                  50000,
		TokenBudgetLimit:               250000,
		BudgetPolicyRefs:               []string{"budget:session-cap:v1"},
	}
	return profile
}

func assertIssue(t *testing.T, issues []string, want string) {
	t.Helper()
	for _, issue := range issues {
		if issue == want {
			return
		}
	}
	t.Fatalf("issues = %v, want %q", issues, want)
}
