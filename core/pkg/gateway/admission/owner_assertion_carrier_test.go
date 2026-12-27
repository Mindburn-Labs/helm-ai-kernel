package admission

// Assertions that a hostile carrier or a lookalike page would produce, against
// VerifyAssertion (helm-tracker#433), written by an independent reviewer. Every case is signed
// with the owner's real key, so only the check it names can refuse it.
//
// quantum_posture: ES256 and Ed25519 test assertions; no post-quantum claim.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

func TestVerifyAssertionRefusesWhatAHostileCarrierMakes(t *testing.T) {
	const rp = "app.helm.example"
	owner := passkey.New(t, passkey.ES256, rp)
	cred := effectargs.Credential{ID: owner.ID, Alg: owner.Alg, PublicKeySPKI: owner.SPKI, RPID: rp}
	challenge := OwnerChallengeV1("tenant-a", "usr_owner", "attempt", bytes.Repeat([]byte{7}, 32))
	b64 := base64.RawURLEncoding.EncodeToString(challenge)
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	good := fmt.Sprintf(`{"type":"webauthn.get","challenge":%q,"origin":"https://%s"}`, b64, rp)
	raw := func(s string) func(*passkey.Parts) {
		return func(p *passkey.Parts) { p.ClientDataJSON = []byte(s) }
	}
	origin := func(o string) func(*passkey.Parts) {
		return func(p *passkey.Parts) { p.ClientData["origin"] = o }
	}
	flags := func(f byte) func(*passkey.Parts) { return func(p *passkey.Parts) { p.Flags = f } }
	for _, c := range []struct {
		name string
		edit func(*passkey.Parts)
		want string // part of the refusal; "" is known good
	}{
		{"known good", nil, ""},
		{"known good, without crossOrigin", raw(good), ""},
		{"known good, with the backup flags", flags(0x01 | 0x04 | 0x08 | 0x10), ""},
		{"present, not verified", flags(0x01), "UP and UV"},
		{"verified, not present", flags(0x04), "UP and UV"},
		{"another relying party's data", func(p *passkey.Parts) { p.RPID = "helm.example" }, "relying party"},
		{"a longer host", origin("https://" + rp + ".evil.example"), "origin"},
		{"a port", origin("https://" + rp + ":8443"), "origin"},
		{"plain HTTP", origin("http://" + rp), "origin"},
		{"a trailing slash", origin("https://" + rp + "/"), "origin"},
		{"upper case", origin("https://APP.helm.example"), "origin"},
		{"the parent domain", origin("https://helm.example"), "origin"},
		{"an opaque origin", origin("null"), "origin"},
		{"a registration", func(p *passkey.Parts) { p.ClientData["type"] = "webauthn.create" }, "type"},
		{"a payment", func(p *passkey.Parts) { p.ClientData["type"] = "payment.get" }, "type"},
		{"a cross-origin frame", func(p *passkey.Parts) { p.ClientData["crossOrigin"] = true }, "cross-origin"},
		{"crossOrigin as text", func(p *passkey.Parts) { p.ClientData["crossOrigin"] = "false" }, "cross-origin"},
		{"crossOrigin null", raw(strings.Replace(good, `{`, `{"crossOrigin":null,`, 1)), "cross-origin"},
		{"two challenges", raw(strings.Replace(good, `{`, `{"challenge":"`+other+`",`, 1)), "duplicate"},
		{"two challenges, one escaped", raw(strings.Replace(good, `{`, `{"\u0063hallenge":"`+other+`",`, 1)), "duplicate"},
		{"only a challenge in another case", raw(strings.Replace(good, `"challenge"`, `"Challenge"`, 1)), "no challenge"},
		{"a padded challenge", raw(strings.Replace(good, b64, b64+"=", 1)), "challenge"},
		// Go's decoder skips a line break. The challenge is the same 32 bytes and
		// the owner's key signed the text, so nothing is gained by it.
		{"known good, a challenge with a line break", raw(strings.Replace(good, b64, b64[:10]+`\n`+b64[10:], 1)), ""},
		{"a second document", raw(good + good), "duplicate"},
		{"an array around it", raw("[" + good + "]"), "JSON object"},
	} {
		_, err := VerifyAssertion(cred, 0, assertionOf(owner.AssertWith(t, challenge, c.edit)), challenge)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want a refusal naming %q", c.name, err, c.want)
		}
	}

	// The algorithm is the stored one: a key of another kind or curve, or the
	// other algorithm's label, verifies nothing.
	signed := assertionOf(owner.Assert(t, challenge))
	for _, alg := range []int{effectargs.AlgEdDSA, -257, 0} {
		swapped := cred
		swapped.Alg = alg
		if _, err := VerifyAssertion(swapped, 0, signed, challenge); err == nil {
			t.Errorf("an ES256 assertion verified as algorithm %d", alg)
		}
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(p384.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := effectargs.CheckCredential(effectargs.Credential{ID: owner.ID, Alg: passkey.ES256, PublicKeySPKI: spki, RPID: rp}); err == nil {
		t.Error("a P-384 key enrols as ES256")
	}

	// The client data hash is signed, so the same bytes are the same assertion
	// whatever else changes: the counter that goes back or stays is refused.
	for _, stored := range []uint32{owner.Counter, owner.Counter + 1} {
		if _, err := VerifyAssertion(cred, stored, signed, challenge); err == nil {
			t.Errorf("counter %d accepted over a stored %d", owner.Counter, stored)
		}
	}
	silent := passkey.New(t, passkey.EdDSA, rp)
	silent.Counting = false
	zero := assertionOf(silent.Assert(t, challenge))
	if _, err := VerifyAssertion(effectargs.Credential{ID: silent.ID, Alg: silent.Alg, PublicKeySPKI: silent.SPKI, RPID: rp}, 5, zero, challenge); err == nil {
		t.Error("a counter of zero accepted over a stored 5")
	}
}

// The approval digest frames every part, so moving bytes between the parts of
// a quote or between the digests changes it.
func TestApprovalDigestHasOneReading(t *testing.T) {
	target, args := sha256.Sum256([]byte("t")), sha256.Sum256([]byte("a"))
	expires := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	digest := func(id string, tgt, arg []byte, q ...Amount) string {
		return string(ApprovalDigestV1(id, tgt, arg, q, expires))
	}
	base := digest("id", target[:], args[:], Amount{"cents", 1}, Amount{"usd", 2})
	if base != digest("id", target[:], args[:], Amount{"usd", 2}, Amount{"cents", 1}) {
		t.Fatal("known good: the order of a quote changes nothing")
	}
	for name, d := range map[string]string{
		"the digests swapped":    digest("id", args[:], target[:], Amount{"cents", 1}, Amount{"usd", 2}),
		"the amounts swapped":    digest("id", target[:], args[:], Amount{"cents", 2}, Amount{"usd", 1}),
		"a unit dropped":         digest("id", target[:], args[:], Amount{"cents", 1}),
		"a zero unit added":      digest("id", target[:], args[:], Amount{"cents", 1}, Amount{"usd", 2}, Amount{"x", 0}),
		"two units joined":       digest("id", target[:], args[:], Amount{"centsusd", 1}),
		"another attempt":        digest("id2", target[:], args[:], Amount{"cents", 1}, Amount{"usd", 2}),
		"bytes moved to the id":  digest("id"+string(target[:1]), target[1:], args[:], Amount{"cents", 1}, Amount{"usd", 2}),
		"nothing quoted":         digest("id", target[:], args[:]),
		"the largest amount":     digest("id", target[:], args[:], Amount{"cents", 1<<63 - 1}, Amount{"usd", 2}),
		"a unit in another case": digest("id", target[:], args[:], Amount{"Cents", 1}, Amount{"usd", 2}),
	} {
		if d == base {
			t.Errorf("%s: the same approval digest", name)
		}
	}
}
