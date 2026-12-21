package verifier

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

func highRiskDeployerProfileWithGuardrails() contracts.EUAIActEvidenceProfile {
	return contracts.EUAIActEvidenceProfile{
		ProfileID:                           "eu-ai-act:deployer:art12-26",
		RoleMap:                             contracts.EUAIActRoleMap{Deployer: "Mindburn Labs"},
		RiskCategory:                        "high-risk Annex III employment",
		RelevantArticles:                    []string{"Article 9", "Article 12", "Article 14", "Article 26", "Article 27"},
		HighRiskReasons:                     []string{"employment and worker management"},
		ProviderOrDeployerRole:              "deployer",
		RiskManagementRefs:                  []string{"risk:1"},
		DataGovernanceRefs:                  []string{"data:1"},
		LogRecordRefs:                       []string{"logs:tamper-evident:1"},
		TransparencyNoticeRefs:              []string{"instructions:1"},
		HumanOversightRefs:                  []string{"oversight:head-hr"},
		AccuracyRobustnessCybersecurityRefs: []string{"security:1"},
		FRIARefs:                            []string{"fria:1"},
		AffectedPersonNoticeRefs:            []string{"notice:1"},
		RegistrationRefs:                    []string{"registration:1"},
		RedactionProfile:                    "employment_minimized",
		RetentionProfile:                    "enterprise_hr_legal_hold",
		TimelineStatus:                      "FINAL",
		RecordKeeping: &contracts.EUAIActRecordKeepingEvidence{
			AutomaticLoggingEnabled: true,
			TamperEvidentChainRef:   "audit-chain:sha256:9f8e7d",
			RetentionPeriod:         "P6M",
			EventCoverage:           []string{"decision", "receipt", "human_override"},
		},
		DeployerGuardrails: &contracts.EUAIActDeployerGuardrails{
			ObservationBoundChecks:         true,
			ObservationBindingRefs:         []string{"noca:observation-binding:v1"},
			DestructiveCommandGuardEnabled: true,
			DestructiveCommandPolicyRefs:   []string{"gstack:destructive-command-guard:v1"},
			SpendCapCents:                  25000,
			TokenBudgetLimit:               150000,
			BudgetPolicyRefs:               []string{"token-economizer:budget-cap:v1"},
		},
	}
}

func TestEUAIActProfile_Article12And26Guardrails(t *testing.T) {
	writeProfile := func(t *testing.T, p contracts.EUAIActEvidenceProfile) string {
		t.Helper()
		dir := t.TempDir()
		raw, err := json.Marshal(map[string]any{"eu_ai_act_profile": p})
		if err != nil {
			t.Fatalf("marshal profile wrapper: %v", err)
		}
		writeRaw(t, dir, "12_REPORTS/profile.json", raw)
		return dir
	}

	t.Run("valid article 12 and 26 guardrails verify", func(t *testing.T) {
		dir := writeProfile(t, highRiskDeployerProfileWithGuardrails())
		result := checkEUAIActEvidenceProfile(dir).normalized()
		if result.Status != CheckVerified {
			t.Fatalf("status = %s (%s%s), want VERIFIED", result.Status, result.Detail, result.Reason)
		}
	})

	t.Run("article 12 missing tamper-evident chain fails closed", func(t *testing.T) {
		p := highRiskDeployerProfileWithGuardrails()
		p.RecordKeeping.TamperEvidentChainRef = ""
		p.RecordKeeping.AutomaticLoggingEnabled = false
		dir := writeProfile(t, p)
		result := checkEUAIActEvidenceProfile(dir).normalized()
		if result.Status != CheckFailed {
			t.Fatalf("status = %s, want FAILED", result.Status)
		}
		for _, want := range []string{
			"record_keeping.automatic_logging_enabled must be true",
			"record_keeping.tamper_evident_chain_ref is required",
		} {
			if !strings.Contains(result.Reason, want) {
				t.Errorf("reason %q does not contain %q", result.Reason, want)
			}
		}
	})

	t.Run("article 26 disabled observation-bound, destructive-command, or budget guardrails fail closed", func(t *testing.T) {
		p := highRiskDeployerProfileWithGuardrails()
		p.DeployerGuardrails.ObservationBoundChecks = false
		p.DeployerGuardrails.DestructiveCommandGuardEnabled = false
		p.DeployerGuardrails.SpendCapCents = 0
		p.DeployerGuardrails.TokenBudgetLimit = 0
		dir := writeProfile(t, p)
		result := checkEUAIActEvidenceProfile(dir).normalized()
		if result.Status != CheckFailed {
			t.Fatalf("status = %s, want FAILED", result.Status)
		}
		for _, want := range []string{
			"observation_bound_checks must be enabled for high-risk deployers",
			"destructive_command_guard_enabled must be enabled for high-risk deployers",
			"positive spend_cap_cents or token_budget_limit",
		} {
			if !strings.Contains(result.Reason, want) {
				t.Errorf("reason %q does not contain %q", result.Reason, want)
			}
		}
	})
}
