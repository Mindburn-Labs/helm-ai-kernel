package server

// A passkey that the gateway's own database account leaves behind
// (helm-tracker#433; listed in scripts/ci/postgres-proofs.txt), against real
// PostgreSQL 16 with the grants the chart gives that account. Whoever holds the
// account acts while they hold it. These tests keep that nothing they write makes
// a passkey of their own count as the owner's afterwards: each attack writes with
// the account's rights alone, over a state that the gateway itself made.
//
// quantum_posture: signs classical RS256 test tokens and ES256 or Ed25519 test
// assertions; no post-quantum claim.

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// writes commits statements in tenant-a as the gateway's database account.
func (a *attack) writes(format string, args ...any) {
	a.t.Helper()
	_, err := a.asRuntime("tenant-a", fmt.Sprintf(format, args...), true)
	must(a.t, err)
}

// plants writes key into the table of passkeys as person's, enrolled by attempt.
func (a *attack) plants(key *passkey.Authenticator, person, attempt string) {
	a.t.Helper()
	a.writes(`INSERT INTO authority_principal_credentials (tenant_id, credential_id, principal_id, alg, public_key_spki, rp_id, enrolled_by, enrolled_attempt_id)
		VALUES ('tenant-a', '\x%x', '%s', %d, '\x%x', '%s', 'plan', '%s')`, key.ID, person, key.Alg, key.SPKI, key.RPID, attempt)
}

// forgesYes writes the owner's approval of attempt with assertion as its proof.
func (a *attack) forgesYes(attempt *gatewayv1.EffectAttempt, challenge []byte, assertion passkey.Assertion) {
	a.t.Helper()
	a.writes(`INSERT INTO authority_approvals (tenant_id, attempt_id, approver_principal_id, decision, approval_digest,
			owner_credential_id, owner_challenge, owner_authenticator_data, owner_client_data_json, owner_signature, owner_sign_count)
		VALUES ('tenant-a', '%s', '%s', 'APPROVED', '\x%x', '\x%x', '\x%x', '\x%x', '\x%x', '\x%x', 0)`,
		attempt.GetAttemptId(), adminOwner, attempt.GetPendingApproval().GetApprovalDigest(),
		assertion.CredentialID, challenge, assertion.AuthenticatorData, assertion.ClientDataJSON, assertion.Signature)
}

// wantCounts checks both readers of the one rule: whether person approves a new
// high-risk act with key, and whether the operator's list leaves key out.
func (a *attack) wantCounts(what, person string, key *passkey.Authenticator, want bool) {
	a.t.Helper()
	act := a.asAgent(request("counts-"+a.nextJTI(), probePublish, "vendor-1", 0, 0))
	got, err := a.approves("tenant-a", person, act, key.Assert(a.t, a.challengeOf(act, person)))
	switch {
	case want && err != nil:
		a.t.Errorf("%s does not count: %v", what, err)
	case want:
		a.wantState("an act approved with "+what, got, "ADMITTED", "")
	case err == nil:
		a.t.Errorf("%s approved an act", what)
	default:
		wantRPCError(a.t, "an act approved with "+what, err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
		a.wantEscalated(what, act.GetAttemptId())
	}
	listed, err := admission.UnconfirmedPasskeys(a.t.Context(), a.schemaOwner)
	must(a.t, err)
	if slices.ContainsFunc(listed, func(p admission.UnconfirmedPasskey) bool { return bytes.Equal(p.CredentialID, key.ID) }) == want {
		a.t.Errorf("%s: the operator's list says otherwise than the approval, which wants it to count: %t", what, want)
	}
}

// enrolling is a plan that enrols key for person, proposed and waiting.
func (a *attack) enrolling(name, person string, key *passkey.Authenticator) *gatewayv1.EffectAttempt {
	a.t.Helper()
	return a.proposePlan(name, a.enrolmentPlan(name, person, key))
}

func (a *attack) enrolmentPlan(name, person string, key *passkey.Authenticator) []byte {
	a.t.Helper()
	return a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), name, lists(withCredential(person, person == adminOwner, key)))
}

func TestPostgresAPasskeyTheDatabaseAccountPlantsCountsForNothing(t *testing.T) {
	zero := func(owner *passkey.Authenticator) passkey.Assertion {
		return passkey.Assertion{CredentialID: owner.ID, AuthenticatorData: []byte{0}, ClientDataJSON: []byte{0}, Signature: []byte{0}}
	}
	mail := func(a *attack) *gatewayv1.EffectAttempt {
		return a.asAgent(request("mail", probePublish, "vendor-1", 0, 0))
	}
	approved := func(a *attack, act *gatewayv1.EffectAttempt) *gatewayv1.EffectAttempt {
		a.t.Helper()
		_, err := a.approveAsOwner(act, a.owner, nil, false, a.nextJTI())
		must(a.t, err)
		return act
	}
	for _, c := range []struct {
		name   string
		plants func(a *attack, mine *passkey.Authenticator)
	}{
		{"by an act the owner approved", func(a *attack, mine *passkey.Authenticator) {
			a.plants(mine, adminOwner, approved(a, mail(a)).GetAttemptId())
		}},
		{"by an act nobody approved, with a yes of zero bytes", func(a *attack, mine *passkey.Authenticator) {
			act := mail(a)
			a.forgesYes(act, make([]byte, 32), zero(a.owner))
			a.plants(mine, adminOwner, act.GetAttemptId())
		}},
		{"by a plan that enrols it, with a yes of zero bytes", func(a *attack, mine *passkey.Authenticator) {
			plan := a.enrolling("forged", adminOwner, mine)
			a.forgesYes(plan, make([]byte, 32), zero(a.owner))
			a.plants(mine, adminOwner, plan.GetAttemptId())
		}},
		{"by a plan that enrols it, with the owner's yes to an act", func(a *attack, mine *passkey.Authenticator) {
			act, plan := mail(a), a.enrolling("forged", adminOwner, mine)
			challenge := a.challengeOf(act, adminOwner)
			a.forgesYes(plan, challenge, a.owner.Assert(t, challenge))
			a.plants(mine, adminOwner, plan.GetAttemptId())
		}},
		{"by a plan the owner approved that enrols another passkey", func(a *attack, mine *passkey.Authenticator) {
			next := passkey.New(t, passkey.EdDSA, ownerRPID)
			plan := a.enrolling("next", adminOwner, next)
			approved(a, plan)
			_, err := a.dispatch("tenant-a", plan.GetAttemptId())
			must(t, err)
			a.plants(mine, adminOwner, plan.GetAttemptId())
			a.wantCounts("the passkey the plan does enrol", adminOwner, next, true)
		}},
		{"by a plan the owner approved that enrols it for another person", func(a *attack, mine *passkey.Authenticator) {
			a.plants(mine, adminOwner, approved(a, a.enrolling("second", "usr_second", mine)).GetAttemptId())
		}},
		{"by a plan whose kept content was changed after the owner approved it", func(a *attack, mine *passkey.Authenticator) {
			plan := approved(a, a.enrolling("next", adminOwner, passkey.New(t, passkey.EdDSA, ownerRPID)))
			id, changed := plan.GetAttemptId(), a.enrolmentPlan("next", adminOwner, mine)
			argument, target := sha256.Sum256(changed), sha256.Sum256([]byte(adminOrg))
			digest := admission.ApprovalDigestV1(id, target[:], argument[:], nil, plan.GetPendingApproval().GetExpiresAt().AsTime())
			// Every stored digest agrees with the new content; the signature cannot.
			a.writes(`UPDATE authority_attempt_contents SET arguments = '\x%x' WHERE attempt_id = '%s';
				UPDATE authority_effect_attempts SET argument_digest = '\x%x', approval_digest = '\x%x' WHERE attempt_id = '%[2]s';
				UPDATE authority_approvals SET approval_digest = '\x%[4]x', owner_challenge = '\x%[5]x' WHERE attempt_id = '%[2]s'`,
				changed, id, argument, digest, admission.OwnerChallengeV1("tenant-a", adminOwner, id, digest))
			a.plants(mine, adminOwner, id)
		}},
		{"by a plan that a planted passkey signed", func(a *attack, mine *passkey.Authenticator) {
			first := passkey.New(t, passkey.ES256, ownerRPID)
			a.plants(first, adminOwner, approved(a, mail(a)).GetAttemptId())
			plan := a.enrolling("forged", adminOwner, mine)
			challenge := a.challengeOf(plan, adminOwner)
			a.forgesYes(plan, challenge, first.Assert(t, challenge))
			a.plants(mine, adminOwner, plan.GetAttemptId())
		}},
		{"by plans in a circle, each signed with the other's passkey", func(a *attack, mine *passkey.Authenticator) {
			other := passkey.New(t, passkey.ES256, ownerRPID)
			for name, by := range map[string][2]*passkey.Authenticator{"there": {mine, other}, "back": {other, mine}} {
				plan := a.enrolling(name, adminOwner, by[0])
				challenge := a.challengeOf(plan, adminOwner)
				a.forgesYes(plan, challenge, by[1].Assert(t, challenge))
				a.plants(by[0], adminOwner, plan.GetAttemptId())
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAttack(t)
			a.chartGrants()
			mine := passkey.New(t, passkey.ES256, ownerRPID)
			c.plants(a, mine)
			a.wantCounts("a passkey planted "+c.name, adminOwner, mine, false)
			a.wantCounts("the owner's passkey", adminOwner, a.owner, true)
		})
	}
}

// Known good: passkeys that plans enrolled, each plan signed with the passkey
// before it, count up to the owner's genesis. They end with the one plan whose
// kept bytes no longer say what was signed, and the operator's confirmation
// brings that passkey back, and with it the one it enrolled.
func TestPostgresAChainOfPlansCountsToTheGenesis(t *testing.T) {
	a := newAttack(t)
	a.chartGrants()
	second, third := passkey.New(t, passkey.EdDSA, ownerRPID), passkey.New(t, passkey.ES256, ownerRPID)
	enrol := func(name, person string, key *passkey.Authenticator, by string, with *passkey.Authenticator) string {
		plan := a.enrolling(name, person, key)
		_, err := a.approves("tenant-a", by, plan, with.Assert(t, a.challengeOf(plan, by)))
		must(t, err)
		got, err := a.dispatch("tenant-a", plan.GetAttemptId())
		must(t, err)
		if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
			t.Fatalf("the plan %s = %s %q", name, got.GetState(), got.GetReasonCode())
		}
		return plan.GetAttemptId()
	}
	middle := enrol("second", "usr_second", second, adminOwner, a.owner)
	enrol("third", "usr_third", third, "usr_second", second)
	want := func(when string, counts bool) {
		t.Helper()
		a.wantCounts("the owner's passkey "+when, adminOwner, a.owner, true)
		a.wantCounts("the second passkey "+when, "usr_second", second, counts)
		a.wantCounts("the third passkey "+when, "usr_third", third, counts)
	}
	want("of an honest chain", true)
	a.writes(`UPDATE authority_attempt_contents SET arguments = arguments || ' '::bytea WHERE attempt_id = '%s'`, middle)
	want("after the second plan's content changed", false)
	_, err := admission.ConfirmPasskey(t.Context(), a.schemaOwner, "tenant-a", second.ID)
	must(t, err)
	want("after the operator confirmed the second", true)
}

// A tenant that was founded without a passkey has no genesis passkey, and the
// account cannot add one of its own later, with whatever proof it signs for it.
func TestPostgresNoGenesisPasskeyIsPlantedInATenantThatExists(t *testing.T) {
	h := &hands{}
	a := &attack{adminWire: newAdminWireWith(t, false, h), hands: h, owner: passkey.New(t, passkey.ES256, ownerRPID), opened: time.Now()}
	_, err := a.ensure("tenant-a", serviceSpec(adminProvision), serviceSpec(testActor), humanSpec(adminOwner, adminOwner))
	must(t, err)
	a.issuerApplies("", "v1", lists(withCredential(adminOwner, true, a.owner)))
	a.serve(true)
	a.chartGrants()
	// The chart's bootstrap revokes TEMPORARY from PUBLIC; a deployment that
	// does not is the case to prove, so the runtime role gets it here.
	var role, database string
	must(t, a.runtime.QueryRow(`SELECT current_user, current_database()`).Scan(&role, &database))
	t.Cleanup(func() { _, _ = a.schemaOwner.Exec(`REVOKE TEMPORARY ON DATABASE ` + database + ` FROM ` + role) })
	_, err = a.schemaOwner.Exec(`GRANT TEMPORARY ON DATABASE ` + database + ` TO ` + role)
	must(t, err)

	mine := passkey.New(t, passkey.ES256, ownerRPID)
	proof := mine.Assert(t, admission.GenesisChallengeV1("tenant-a", adminOwner, mine.ID))
	genesis := func(tenant, person string) string {
		return fmt.Sprintf(`INSERT INTO authority_principal_credentials (tenant_id, credential_id, principal_id, alg, public_key_spki, rp_id, enrolled_by,
				genesis_authenticator_data, genesis_client_data_json, genesis_signature, created_at)
			VALUES ('%s', '\x%x', '%s', %d, '\x%x', '%s', 'genesis', '\x%x', '\x%x', '\x%x', (SELECT created_at FROM authority_tenants WHERE tenant_id = '%[1]s'))`,
			tenant, mine.ID, person, mine.Alg, mine.SPKI, mine.RPID, proof.AuthenticatorData, proof.ClientDataJSON, proof.Signature)
	}
	for name, first := range map[string]string{
		"alone":                                 "",
		"with the founding time moved to now":   `UPDATE authority_tenants SET created_at = now();`,
		"with a look-alike table of its tenant": `CREATE TEMPORARY TABLE authority_tenants AS SELECT 'tenant-a'::text AS tenant_id, 1::bigint AS version, now() AS created_at; SET LOCAL search_path = pg_temp, ` + a.schema() + `;`,
	} {
		if _, err := a.asRuntime("tenant-a", first+genesis("tenant-a", adminOwner), false); err == nil || !strings.Contains(err.Error(), "founds its tenant") {
			t.Errorf("a genesis passkey planted %s: %v", name, err)
		}
	}
	// Known good: the same row in the transaction that founds its tenant.
	if _, err := a.asRuntime("tenant-new", `INSERT INTO authority_tenants (tenant_id) VALUES ('tenant-new');
		INSERT INTO authority_principals (tenant_id, principal_id, kind) VALUES ('tenant-new', 'usr_owner', 'human');`+genesis("tenant-new", adminOwner), false); err != nil {
		t.Errorf("control: a genesis with its tenant: %v", err)
	}
}

// The gateway names its tables without a schema. An account that may create one
// elsewhere, as every account may in public up to PostgreSQL 14, can leave a
// look-alike there and put that schema first on its own default path. The path of
// the connection stands before that default, and without one, or with such a
// schema on it, the gateway does not start.
func TestPostgresALookAlikeTableMakesNoPasskeyCount(t *testing.T) {
	a := newAttack(t)
	a.chartGrants()
	mine, schema := passkey.New(t, passkey.ES256, ownerRPID), a.schema()
	proof := mine.Assert(t, admission.GenesisChallengeV1("tenant-a", adminOwner, mine.ID))

	var role, database string
	must(t, a.runtime.QueryRow(`SELECT current_user, current_database()`).Scan(&role, &database))
	public := schema + "_public"
	owner := func(statement string) {
		t.Helper()
		_, err := a.schemaOwner.Exec(statement)
		must(t, err)
	}
	owner(`CREATE SCHEMA ` + public + `; GRANT CREATE, USAGE ON SCHEMA ` + public + ` TO PUBLIC`)
	t.Cleanup(func() { _, _ = a.schemaOwner.Exec(`DROP SCHEMA ` + public + ` CASCADE`) })
	a.writes(`CREATE TABLE %s.authority_principal_credentials AS SELECT * FROM %s.authority_principal_credentials;
		UPDATE %[1]s.authority_principal_credentials SET credential_id = '\x%[3]x', alg = %[4]d, public_key_spki = '\x%[5]x',
			genesis_authenticator_data = '\x%[6]x', genesis_client_data_json = '\x%[7]x', genesis_signature = '\x%[8]x';
		ALTER ROLE %[9]s IN DATABASE %[10]s SET search_path = %[1]s, %[2]s`,
		public, schema, mine.ID, mine.Alg, mine.SPKI, proof.AuthenticatorData, proof.ClientDataJSON, proof.Signature, role, database)

	opens := func(path string) *sql.DB {
		t.Helper()
		u, err := url.Parse(os.Getenv("HELM_TEST_POSTGRES_URL"))
		must(t, err)
		u.User = url.UserPassword(role, "gateway-probe")
		q := u.Query()
		q.Del("search_path")
		if path != "" {
			q.Set("options", "-c search_path="+path)
		}
		u.RawQuery = q.Encode()
		db, err := sql.Open("postgres", u.String())
		must(t, err)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	for path, reason := range map[string]string{"": "not set by the connection", public + "," + schema: "schemas " + public + " of"} {
		svc, err := admission.New(opens(path), admission.Config{ReceiptSigner: testReceiptSigner, OwnerAssertionRequired: true})
		must(t, err)
		if err := svc.RequireOwnerPasskeys(t.Context()); !errors.Is(err, admission.ErrRuntimeRoleTooWide) || !strings.Contains(err.Error(), reason) {
			t.Errorf("a gateway with the path %q starts: %v", path, err)
		}
	}
	a.runtime = opens(schema)
	a.serve(true)
	act := a.asAgent(request("look-alike", probePublish, "vendor-1", 0, 0))
	_, err := a.approves("tenant-a", adminOwner, act, mine.Assert(t, a.challengeOf(act, adminOwner)))
	wantRPCError(t, "an act approved with a passkey of the look-alike table", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	a.wantCounts("the owner's passkey", adminOwner, a.owner, true)

	// Known bad: on the account's own default path its genesis row is the one read.
	var planted int
	must(t, opens("").QueryRow(`SELECT count(*) FROM authority_principal_credentials WHERE credential_id = $1 AND enrolled_by = 'genesis'`, mine.ID).Scan(&planted))
	if planted != 1 {
		t.Fatal("control: the look-alike is not what the account's own path finds")
	}
}

func (a *attack) schema() string {
	a.t.Helper()
	var name string
	must(a.t, a.schemaOwner.QueryRow(`SELECT current_schema()`).Scan(&name))
	return name
}
