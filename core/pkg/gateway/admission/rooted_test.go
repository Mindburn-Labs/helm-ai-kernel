package admission

// Whose passkeys count, as a pure function over what a tenant keeps
// (helm-tracker#433). The proofs against PostgreSQL, with the rows written by the
// gateway's own database account, are in package server
// (runtime_role_passkey_postgres_test.go).
//
// quantum_posture: verifies classical ES256 and Ed25519 assertions; no
// post-quantum claim.

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// releasedChain is what release 0.14.0 kept of three passkeys, byte for byte: the
// owner's at genesis, a second one in a plan signed with the owner's, and a third
// in a plan signed with the second. That release's own server and its PostgreSQL
// rows made testdata/kept_enrolments_v0.14.0.json.
//
// The file is never made again from newer code. A change that breaks this test,
// in the approval digest, a challenge, the reading of a plan or of an assertion,
// takes the passkeys of owners who enrolled them honestly out of power: keep the
// old form readable, or every such owner needs helm-gateway confirm-passkey.
func releasedChain(t *testing.T) (ids [3]string, way map[string]enrolment) {
	t.Helper()
	raw, err := os.ReadFile("testdata/kept_enrolments_v0.14.0.json")
	must(t, err)
	var kept []struct {
		CredentialID      []byte    `json:"credential_id"`
		PrincipalID       string    `json:"principal_id"`
		Alg               int       `json:"alg"`
		PublicKeySPKI     []byte    `json:"public_key_spki"`
		RPID              string    `json:"rp_id"`
		Genesis           bool      `json:"genesis"`
		SignedBy          []byte    `json:"signed_by"`
		AuthenticatorData []byte    `json:"device_data"`
		ClientDataJSON    []byte    `json:"client_data_json"`
		Signature         []byte    `json:"signature"`
		AttemptID         string    `json:"attempt_id"`
		Content           string    `json:"content"`
		Quote             string    `json:"quote"`
		ApprovalExpiresAt time.Time `json:"approval_expires_at"`
	}
	must(t, json.Unmarshal(raw, &kept))
	if len(kept) != len(ids) {
		t.Fatalf("%d kept passkeys", len(kept))
	}
	way = map[string]enrolment{}
	for i, k := range kept {
		ids[i] = string(k.CredentialID)
		way[ids[i]] = enrolment{
			passkey: provision.EnrolledCredential{PrincipalID: k.PrincipalID, Genesis: k.Genesis,
				Credential: effectargs.Credential{ID: k.CredentialID, Alg: k.Alg, PublicKeySPKI: k.PublicKeySPKI, RPID: k.RPID}},
			signed:    OwnerAssertion{CredentialID: k.SignedBy, AuthenticatorData: k.AuthenticatorData, ClientDataJSON: k.ClientDataJSON, Signature: k.Signature},
			attemptID: k.AttemptID, content: []byte(k.Content), quote: []byte(k.Quote), expiresAt: k.ApprovalExpiresAt,
		}
	}
	return ids, way
}

func TestRootedCountsWhatTheReleaseBeforeKept(t *testing.T) {
	for i, what := range []string{"the owner's genesis passkey", "a passkey the owner enrolled", "a passkey that one enrolled"} {
		ids, way := releasedChain(t)
		if !rooted("tenant-a", []byte(ids[i]), way) {
			t.Errorf("%s of release 0.14.0 does not count", what)
		}
	}
}

// Every part of the way is what was signed, or the passkeys after it do not
// count. The third passkey is asked for, so a change behind it is found too.
func TestRootedRefusesAWayThatWasNotSigned(t *testing.T) {
	other := credentialOf(passkey.New(t, passkey.ES256, testRPID))
	flipped := func(b []byte) []byte {
		b = bytes.Clone(b)
		b[len(b)-1] ^= 1
		return b
	}
	const owner, second, third = 0, 1, 2
	for name, c := range map[string]struct {
		at   int
		edit func(e *enrolment)
	}{
		"a genesis signature that was changed":  {owner, func(e *enrolment) { e.signed.Signature = flipped(e.signed.Signature) }},
		"a genesis without a proof":             {owner, func(e *enrolment) { e.signed = OwnerAssertion{CredentialID: e.passkey.ID} }},
		"a genesis of another person":           {owner, func(e *enrolment) { e.passkey.PrincipalID = "usr_other" }},
		"a plan's signature that was changed":   {second, func(e *enrolment) { e.signed.Signature = flipped(e.signed.Signature) }},
		"a plan nobody signed":                  {second, func(e *enrolment) { e.signed = OwnerAssertion{CredentialID: e.passkey.ID} }},
		"content that was changed":              {second, func(e *enrolment) { e.content = append(bytes.Clone(e.content), ' ') }},
		"content that is gone":                  {second, func(e *enrolment) { e.content = nil }},
		"another attempt":                       {second, func(e *enrolment) { e.attemptID = "00000000-0000-7000-8000-000000000001" }},
		"another quote":                         {second, func(e *enrolment) { e.quote = []byte(`[{"unit":"cents","amount":1}]`) }},
		"a quote that does not parse":           {second, func(e *enrolment) { e.quote = []byte(`[1]`) }},
		"another expiry":                        {second, func(e *enrolment) { e.expiresAt = e.expiresAt.Add(time.Second) }},
		"a passkey the plan does not enrol":     {third, func(e *enrolment) { e.passkey.ID = other.ID }},
		"another key under the enrolled id":     {third, func(e *enrolment) { e.passkey.PublicKeySPKI = other.PublicKeySPKI }},
		"another algorithm":                     {third, func(e *enrolment) { e.passkey.Alg = effectargs.AlgEdDSA }},
		"another site":                          {third, func(e *enrolment) { e.passkey.RPID = "evil.example" }},
		"a passkey the plan enrols for another": {third, func(e *enrolment) { e.passkey.PrincipalID = "usr_second" }},
	} {
		ids, way := releasedChain(t)
		e := way[ids[c.at]]
		c.edit(&e)
		way[ids[c.at]] = e
		if rooted("tenant-a", []byte(ids[third]), way) {
			t.Errorf("%s: the third passkey counts", name)
		}
	}
	ids, way := releasedChain(t)
	if rooted("tenant-b", []byte(ids[third]), way) {
		t.Error("the way of another tenant counts")
	}
	ids, way = releasedChain(t)
	delete(way, ids[second])
	if rooted("tenant-a", []byte(ids[third]), way) {
		t.Error("a passkey counts whose signer is not enrolled")
	}
	// A circle: the first of the way is enrolled by the plan of the last.
	ids, way = releasedChain(t)
	first, last := way[ids[owner]], way[ids[second]]
	first.passkey.Genesis, first.signed = false, last.signed
	first.signed.CredentialID = []byte(ids[second])
	way[ids[owner]] = first
	if rooted("tenant-a", []byte(ids[third]), way) {
		t.Error("a circle counts")
	}
}

// The operator's confirmation ends the way where it stands: what lies behind that
// passkey is not asked for, and what it signed counts.
func TestRootedEndsAtAConfirmedPasskey(t *testing.T) {
	for at, counts := range []bool{false, true, true} {
		ids, way := releasedChain(t)
		genesis := way[ids[0]]
		genesis.signed.Signature = nil
		way[ids[0]] = genesis
		e := way[ids[at]]
		e.confirmed = at > 0
		way[ids[at]] = e
		if got := rooted("tenant-a", []byte(ids[2]), way); got != counts {
			t.Errorf("passkey %d confirmed: the third counts = %t, want %t", at, got, counts)
		}
	}
}

// A kept assertion is judged by what stays true of it. The operator's origins and
// the stored counter have moved on since, and neither takes an enrolment back.
func TestVerifySignedJudgesNoOriginAndNoCounter(t *testing.T) {
	k := passkey.New(t, passkey.ES256, testRPID)
	challenge := GenesisChallengeV1("tenant-a", "usr_owner", k.ID)
	a := assertionOf(k.AssertWith(t, challenge, func(p *passkey.Parts) { p.ClientData["origin"] = "https://console.helm.example" }))
	if _, err := VerifyAssertion(credentialOf(k), 0, a, challenge); err == nil {
		t.Fatal("control: an origin outside the allowlist was accepted at the act")
	}
	origin, counter, err := verifySigned(credentialOf(k), a, challenge)
	if err != nil || origin != "https://console.helm.example" || counter != 1 {
		t.Fatalf("a kept assertion: origin %q, counter %d, %v", origin, counter, err)
	}
	for name, edit := range map[string]func(*passkey.Parts){
		"no user verification": func(p *passkey.Parts) { p.Flags = 0x01 },
		"no user presence":     func(p *passkey.Parts) { p.Flags = 0x04 },
		"another site":         func(p *passkey.Parts) { p.RPID = "evil.example" },
		"a registration":       func(p *passkey.Parts) { p.ClientData["type"] = "webauthn.create" },
	} {
		if _, _, err := verifySigned(credentialOf(k), assertionOf(k.AssertWith(t, challenge, edit)), challenge); err == nil {
			t.Errorf("a kept assertion with %s was accepted", name)
		}
	}
}
