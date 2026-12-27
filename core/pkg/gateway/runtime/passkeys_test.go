package runtime

// The operator's commands for HELM_GATEWAY_OWNER_ASSERTION_REQUIRED as an
// operator types them, and what serve does with the setting on, against real
// PostgreSQL 16 (listed in scripts/ci/postgres-proofs.txt).

import (
	"bytes"
	"database/sql"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

// runtimeAccount is a database account of its own for the gateway, and grant
// gives it what the chart gives.
func runtimeAccount(t *testing.T, db *sql.DB, owner string) (dsn string, grant func()) {
	t.Helper()
	parsed, err := url.Parse(owner)
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Query().Get("search_path")
	role := schema + "_runtime"
	parsed.User = url.UserPassword(role, "gateway-probe")
	grants, err := os.ReadFile("../../../../deploy/helm-chart/files/gateway-db/002_grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE ROLE ` + role + ` LOGIN PASSWORD 'gateway-probe'; GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DROP OWNED BY ` + role + `; DROP ROLE ` + role) })
	return parsed.String(), func() {
		t.Helper()
		if _, err := db.Exec(`SELECT set_config('helm_gateway_bootstrap.runtime_role', '` + role + `', true), set_config('helm_gateway_bootstrap.schema', '` + schema + `', true);
` + string(grants)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPostgresOwnerPasskeyCommands(t *testing.T) {
	values, db := gatewayDatabase(t)
	account, grant := runtimeAccount(t, db, values["HELM_GATEWAY_DATABASE_URL"])
	on := with(values, map[string]string{envOwnerAssertionRequired: "true", "HELM_GATEWAY_DATABASE_URL": account})
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := Run(t.Context(), args, env(values), &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	wantReady := func(what, health string, code int, says string) {
		t.Helper()
		if got, body := readiness(t, health); got != code || !strings.Contains(body, says) {
			t.Fatalf("%s: readyz = %d %q, want %d with %q", what, got, body, code, says)
		}
	}
	serve := func(values map[string]string) string {
		return startServe(t, []string{"--dev-insecure-listen", freeAddress(t)}, values)
	}

	// A new installation starts with the setting on, before its schema exists,
	// and needs no step of the operator but migrate.
	guarded := serve(on)
	wantReady("before migrate", guarded, http.StatusServiceUnavailable, "migrate")
	run("migrate")
	grant()
	wantReady("a new installation with the setting on", guarded, http.StatusOK, "ready")

	// An account that may write what the owner's key rests on does not serve
	// with the setting on: here the schema owner's.
	wide := Run(t.Context(), []string{"serve", "--dev-insecure-listen", freeAddress(t)},
		env(with(on, with(receiptKeyEnv(t), map[string]string{"HELM_GATEWAY_DATABASE_URL": values["HELM_GATEWAY_DATABASE_URL"]}))), io.Discard)
	if wide == nil || !strings.Contains(wide.Error(), envOwnerAssertionRequired) || !strings.Contains(wide.Error(), "authority_confirmed_passkeys, gateway_policy_generation") {
		t.Fatalf("serve with the schema owner's account: %v", wide)
	}
	forgotten := serve(values)
	wantReady("a gateway without the setting beside it", forgotten, http.StatusServiceUnavailable, envOwnerAssertionRequired)

	// The list names the passkey, and its id confirms it.
	var listed bytes.Buffer
	if err := unconfirmedPasskeys(t.Context(), nil, env(values), &listed, io.Discard); err != nil || listed.Len() != 0 {
		t.Fatalf("with no passkey enrolled the list is %q, %v", listed.String(), err)
	}
	if _, err := db.Exec(`INSERT INTO authority_tenants (tenant_id) VALUES ('acme');
		INSERT INTO authority_principals (tenant_id, principal_id, kind) VALUES ('acme', 'usr_owner', 'human');
		INSERT INTO authority_principal_credentials (tenant_id, credential_id, principal_id, alg, public_key_spki, rp_id, enrolled_by, enrolled_attempt_id)
			VALUES ('acme', '\xfbff01', 'usr_owner', -7, '\x01', 'helm.example', 'plan', gen_random_uuid())`); err != nil {
		t.Fatal(err)
	}
	if err := unconfirmedPasskeys(t.Context(), nil, env(values), &listed, io.Discard); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(listed.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(strings.Join(strings.Fields(lines[1]), " "), "acme usr_owner -_8B helm.example ") {
		t.Fatalf("the list is\n%s", listed.String())
	}
	for _, bad := range [][]string{{"confirm-passkey"}, {"confirm-passkey", "--tenant", "acme"}, {"confirm-passkey", "--tenant", "acme", "--credential", "not base64"},
		{"confirm-passkey", "--tenant", "acme", "--credential", "AAAA"}, {"confirm-passkey", "--tenant", "other", "--credential", "-_8B"},
		{"unconfirmed-passkeys", "acme"}, {"drop-passkey-requirement", "now"}} {
		if err := Run(t.Context(), bad, env(values), io.Discard); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	if said := run("confirm-passkey", "--tenant", "acme", "--credential", "-_8B"); !strings.Contains(said, "usr_owner in tenant acme") {
		t.Fatalf("confirm-passkey said %q", said)
	}
	if said := run("unconfirmed-passkeys"); !strings.Contains(said, "nothing to confirm") {
		t.Fatalf("after the confirmation the list says %q", said)
	}

	// Only the operator's step lets a gateway without the setting serve again,
	// and it takes the ones that have it out of service.
	run("drop-passkey-requirement")
	wantReady("without the setting, after the step", forgotten, http.StatusOK, "ready")
	wantReady("with the setting, after the step", guarded, http.StatusServiceUnavailable, envOwnerAssertionRequired)
	wantReady("a gateway that starts with the setting", serve(on), http.StatusOK, "ready")
	wantReady("without the setting, after that start", forgotten, http.StatusServiceUnavailable, envOwnerAssertionRequired)
}
