package provision_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// enrols adds a person with a passkey of their own to a plan.
func enrols(t *testing.T, person string) planEdit {
	key, b64 := passkey.New(t, passkey.ES256, "helm.example"), base64.RawURLEncoding.EncodeToString
	return func(plan map[string]any) {
		plan["principals"] = append(plan["principals"].([]any), map[string]any{"id": person, "kind": "human",
			"external_subject": map[string]any{"system": "helm-control-plane", "id": person},
			"credentials":      []any{map[string]any{"credential_id": b64(key.ID), "alg": key.Alg, "public_key_spki": b64(key.SPKI), "rp_id": key.RPID}}})
	}
}

// Both plans were approved without a passkey while nobody had one, and both were
// claimed. The first to be applied enrols the tenant's first passkeys; from then
// on only a passkey enrols another.
func TestPostgresOnlyOnePlanEnrolsTheFirstPasskeys(t *testing.T) {
	f := newProvisionFixture(t)
	one := f.effect(edited(t, f.plan(effectargs.AuthorityProvision, f.original.Digest, "v2", 100), enrols(t, "usr_a"), enrols(t, "usr_b")))
	elsewhere := bytes.ReplaceAll(f.plan(effectargs.AuthorityProvision, "", "v1", 100), []byte("atomic-recovery"), []byte("elsewhere"))
	two := f.effect(edited(t, elsewhere, enrols(t, "usr_c")))

	// Both wait at their first row, and go on at the same moment.
	hold, pid := f.begin()
	_, err := hold.ExecContext(f.ctx, `SELECT 1 FROM authority_tenants WHERE tenant_id = $1 FOR UPDATE`, provisionTenant)
	provisionMust(t, err)
	results := []<-chan adapters.DispatchResult{f.async(one), f.async(two)}
	f.waitBlocked(pid, "authority_tenants", nil)
	provisionMust(t, hold.Commit())
	first, second := <-results[0], <-results[1]
	enrolled := int64(2)
	if first.Status == adapters.DispatchNotSent {
		first, second, enrolled = second, first, 1
	}
	f.wantSent(first)
	f.wantRefused(second, contracts.ReasonOwnerAssertionRequired)
	if n := f.scalar(`SELECT count(*) FROM authority_principal_credentials`); n != enrolled {
		t.Fatalf("%d passkeys are enrolled, want %d", n, enrolled)
	}
}
