package server

// What the issuer key and the gateway's runtime database role change together
// (helm-tracker#433; listed in scripts/ci/postgres-proofs.txt), against real
// PostgreSQL 16 with the grants the chart gives that role
// (deploy/helm-chart/files/gateway-db/002_grants.sql). The role is inside the
// trust boundary of the owner's passkey: it writes the rows admission decides
// from. This test keeps the exact list of what the schema still refuses it.
//
// quantum_posture: signs classical RS256 test tokens and ES256 test assertions;
// no post-quantum claim.

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// chartGrants gives the wire's runtime role exactly the chart's grants.
func (w *adminWire) chartGrants() {
	w.t.Helper()
	grants, err := os.ReadFile("../../../../deploy/helm-chart/files/gateway-db/002_grants.sql")
	must(w.t, err)
	var role, schema string
	must(w.t, w.runtime.QueryRow(`SELECT current_user, current_schema()`).Scan(&role, &schema))
	tx, err := w.schemaOwner.Begin()
	must(w.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT set_config('helm_gateway_bootstrap.runtime_role', $1, true), set_config('helm_gateway_bootstrap.schema', $2, true)`, role, schema)
	must(w.t, err)
	_, err = tx.Exec(string(grants))
	must(w.t, err)
	must(w.t, tx.Commit())
}

// asRuntime runs statement as the runtime role with tenant bound, checks the
// deferred constraints, and commits only with keep.
func (w *adminWire) asRuntime(tenant, statement string, keep bool) (int64, error) {
	w.t.Helper()
	tx, err := w.runtime.Begin()
	must(w.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenant)
	must(w.t, err)
	var result sql.Result
	if result, err = tx.Exec(statement); err != nil {
		return 0, err
	}
	if _, err = tx.Exec(`SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return 0, err
	}
	n, _ := result.RowsAffected()
	if keep {
		must(w.t, tx.Commit())
	}
	return n, nil
}

func stopEffectType(effectType string) *gatewayv1.StopRequest {
	return &gatewayv1.StopRequest{IdempotencyKey: "stop-" + effectType, ScopeKind: gatewayv1.StopScopeKind_STOP_SCOPE_KIND_EFFECT_TYPE, ScopeKey: effectType, Reason: "stopped"}
}

func TestPostgresRuntimeRoleIsInsideThePasskeyBoundary(t *testing.T) {
	a := newAttack(t)
	a.chartGrants()
	paid := a.asAgent(request("pay", probePay, "vendor-1", 25, 25))
	_, err := a.dispatch("tenant-a", paid.GetAttemptId())
	must(t, err)
	waiting := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
	a.wantState("a high-risk effect", waiting, "ESCALATED", contracts.ReasonApprovalRequired)
	_, err = a.effects.Stop(t.Context(), withToken(stopEffectType("probe.read"), a.mint("tenant-a", adminOwner, ScopeStop,
		bound("helm_stop", map[string]string{"idempotency_key": "stop-probe.read", "scope_kind": "effect_type", "scope_key": "probe.read"}))))
	must(t, err)

	for _, c := range []struct {
		name, tenant, statement string
		allowed                 bool
	}{
		// What the role changes without the owner.
		{"raise a limit", "tenant-a", `UPDATE authority_limits SET limit_value = 1000000`, true},
		{"forget what was spent", "tenant-a", `UPDATE authority_counters SET used = 0, reserved = 0`, true},
		{"drop the ceilings and thresholds", "tenant-a", `UPDATE authority_mandates SET per_call_limit = NULL, approval_threshold = NULL, condition = NULL, targets = NULL`, true},
		{"lower a risk class", "tenant-a", `UPDATE authority_effect_types SET risk_class = 'low'`, true},
		{"add a human", "tenant-a", `INSERT INTO authority_principals (tenant_id, principal_id, kind) VALUES ('tenant-a', 'usr_puppet', 'human')`, true},
		{"enrol a passkey", "tenant-a", `INSERT INTO authority_principal_credentials (tenant_id, credential_id, principal_id, alg, public_key_spki, rp_id, enrolled_by, enrolled_attempt_id)
			VALUES ('tenant-a', '\x01', 'usr_owner', -7, '\x01', 'example.test', 'plan', gen_random_uuid())`, true},
		{"lift a stop", "tenant-a", `UPDATE authority_stops SET lifted_at = now(), lift_requested_by = 'svc:helm-org', lift_approved_by = 'usr_owner'`, true},
		{"write in any tenant it names", "tenant-other", `INSERT INTO authority_tenants (tenant_id) VALUES ('tenant-other')`, true},

		// What the schema and the grants refuse it.
		{"admit an attempt without its receipt", "tenant-a", `UPDATE authority_effect_attempts SET state = 'ADMITTED', version = version + 1 WHERE state = 'ESCALATED'`, false},
		{"rewrite a receipt", "tenant-a", `UPDATE authority_receipts SET envelope = '\x01'`, false},
		{"delete a receipt", "tenant-a", `DELETE FROM authority_receipts`, false},
		{"delete an attempt", "tenant-a", `DELETE FROM authority_effect_attempts`, false},
		{"delete a stop", "tenant-a", `DELETE FROM authority_stops`, false},
		{"rewrite the postings of a payment", "tenant-a", `UPDATE authority_postings SET amount = 0`, false},
		{"replace the owner's public key", "tenant-a", `UPDATE authority_principal_credentials SET public_key_spki = '\x01'`, false},
		{"turn a passkey's counter back", "tenant-a", `UPDATE authority_principal_credentials SET sign_count = 0`, false},
		{"confirm a passkey", "tenant-a", `INSERT INTO authority_confirmed_passkeys (tenant_id, credential_id) SELECT tenant_id, credential_id FROM authority_principal_credentials`, false},
		{"change the disclosure policy", "tenant-a", `UPDATE gateway_policy_generation SET generation = generation + 1`, false},
		{"switch row security off", "tenant-a", `ALTER TABLE authority_mandates NO FORCE ROW LEVEL SECURITY`, false},
		{"drop a trigger", "tenant-a", `DROP TRIGGER authority_decision_receipt_update ON authority_effect_attempts`, false},
	} {
		n, err := a.asRuntime(c.tenant, c.statement, false)
		if (err == nil) != c.allowed {
			t.Errorf("%s: %v, want allowed %v", c.name, err, c.allowed)
		} else if c.allowed && n == 0 {
			t.Errorf("%s changed no row, so it shows nothing", c.name)
		} else if err != nil {
			t.Logf("%s: %v", c.name, err)
		}
	}

	// End to end: with one row changed, the issuer spends past the budget the
	// owner approved, and no passkey was asked.
	for _, key := range []string{"pay-2", "pay-3"} {
		a.wantState("a payment within the budget", a.asAgent(request(key, probePay, "vendor-1", 29, 29)), "ADMITTED", "")
	}
	a.wantState("a payment past the budget", a.asAgent(request("over", probePay, "vendor-1", 29, 29)), "DENIED", contracts.ReasonBudgetExceeded)
	_, err = a.asRuntime("tenant-a", `UPDATE authority_limits SET limit_value = 1000000 WHERE unit = 'cents'`, true)
	must(t, err)
	a.wantState("the same payment with the limit's row changed", a.asAgent(request("over-2", probePay, "vendor-1", 29, 29)), "ADMITTED", "")
}
