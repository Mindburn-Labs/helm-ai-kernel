package server

// What the owner's passkey signs at a tenant's founding, against what the
// founding stores. The lists of fields come from the code that acts: the
// request the gateway reads, and requestedPrincipal, which it hands to
// UpsertPrincipal and EnrollGenesisCredential. The wire proofs for an approval
// and a connect link are in digest_cover_postgres_test.go.
//
// quantum_posture: signs classical ES256 test assertions; no post-quantum
// claim.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/fieldwalk"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// Why a field of a founding is not signed.
const (
	noAuthority = "a service or agent beside the owner holds no authority, and any later EnsurePrincipals registers one with no signature"
	ownersName  = "the owner's name in the Control Plane; the gateway decides nothing from it, and it is compared only when the owner is presented again"
)

// The owner signs the tenant, their own principal id and the credential id. The
// public key, its algorithm and its relying party are held by the verification
// instead: a key that did not sign is refused. (One key that did not sign still
// passes: TestAFoundingPassesWithAnotherKeyThatFitsTheSignature.)
func TestFoundingSignsWhatItStores(t *testing.T) {
	owner, other := passkey.New(t, passkey.ES256, ownerRPID), passkey.New(t, passkey.ES256, ownerRPID)
	assertion := genesisAssertion(t, owner, admission.GenesisChallengeV1("tenant-a", adminOwner, owner.ID))
	accepts := func(tenant string, principals []requestedPrincipal, assertion *admission.OwnerAssertion) bool {
		_, err := ownerGenesis(tenant, true, true, principals, assertion)
		return err == nil
	}

	t.Run("by what is stored", func(t *testing.T) {
		sample := func() []requestedPrincipal {
			human := requested(adminOwner, authorityrows.PrincipalHuman, owner)
			human.spec.External = &authorityrows.ExternalSubject{System: "helm-control-plane", ID: "owner"}
			// The walk changes bytes in place.
			human.credentials[0].ID, human.credentials[0].PublicKeySPKI = slices.Clone(owner.ID), slices.Clone(owner.SPKI)
			return []requestedPrincipal{human}
		}
		if !accepts("tenant-a", sample(), assertion) || accepts("tenant-b", sample(), assertion) {
			t.Fatal("known good and bad: the founding of the tenant that was signed, and of another")
		}
		noticed := map[string]bool{}
		for path, principals := range fieldwalk.Struct(t, sample) {
			noticed[path] = !accepts("tenant-a", principals, assertion)
		}
		fieldwalk.Decided(t, "a founding, by what is stored", noticed, map[string]string{
			"[0].spec.External.System": ownersName, "[0].spec.External.ID": ownersName,
		})
	})

	t.Run("by the request", func(t *testing.T) {
		request := &gatewayv1.EnsurePrincipalsRequest{Principals: []*gatewayv1.PrincipalSpec{ownerSpec(adminOwner, owner)},
			GenesisAssertion: &gatewayv1.OwnerAssertion{CredentialId: assertion.CredentialID, AuthenticatorData: assertion.AuthenticatorData,
				ClientDataJson: assertion.ClientDataJSON, Signature: assertion.Signature}}
		founds := func(m *gatewayv1.EnsurePrincipalsRequest) bool {
			principals, err := principalSpecs(m.GetPrincipals())
			return err == nil && accepts("tenant-a", principals, ownerAssertion(m.GetGenesisAssertion()))
		}
		if !founds(request) {
			t.Fatal("known good: the request as it was signed")
		}
		noticed := map[string]bool{}
		// Another key and another host that are good in themselves, so that only
		// the signature can refuse them.
		for path, changed := range fieldwalk.Message(t, request, map[string]any{
			"principals[0].credentials[0].public_key_spki": other.SPKI,
			"principals[0].credentials[0].rp_id":           "other.helm.example",
			"principals[0].credentials[0].alg":             int32(passkey.EdDSA),
		}) {
			noticed[path] = !founds(changed)
		}
		fieldwalk.Decided(t, "a founding, by the request", noticed, map[string]string{
			"principals[0].external_subject.system": ownersName, "principals[0].external_subject.id": ownersName,
		})

		// Whoever else the request registers is not signed either.
		request.Principals = append(request.Principals, serviceSpec(adminProvision), serviceSpec("svc:another"))
		if !founds(request) {
			t.Errorf("the founding refuses principals the owner did not sign: they are signed now, so correct this test (%s)", noAuthority)
		}
	})
}

// The founding signs the credential's id and not its key. From an ECDSA
// signature anyone computes a second public key it verifies with, so whoever
// carries the founding can enrol that key under the owner's id. No one holds its
// private half: the tenant then has an owner who can approve nothing. It gives
// the carrier no authority. Signing the key with the id would close it.
func TestAFoundingPassesWithAnotherKeyThatFitsTheSignature(t *testing.T) {
	owner := passkey.New(t, passkey.ES256, ownerRPID)
	challenge := admission.GenesisChallengeV1("tenant-a", adminOwner, owner.ID)
	assertion := genesisAssertion(t, owner, challenge)
	twin := otherKeyFor(t, owner.SPKI, assertion)
	if slices.Equal(twin, owner.SPKI) {
		t.Fatal("the second key is the owner's own")
	}
	principals := []requestedPrincipal{requested(adminOwner, authorityrows.PrincipalHuman, owner)}
	principals[0].credentials[0].PublicKeySPKI = twin
	if err := effectargs.CheckCredential(principals[0].credentials[0]); err != nil {
		t.Fatalf("the second key is not one the gateway enrols: %v", err)
	}
	enrolled, err := ownerGenesis("tenant-a", true, true, principals, assertion)
	if err != nil {
		t.Fatalf("the founding now refuses a key the owner does not hold: turn this test around (%v)", err)
	}
	// The owner's next assertion does not verify with the enrolled key.
	next := genesisAssertion(t, owner, challenge)
	if _, err := admission.VerifyAssertion(enrolled.credential, 0, *next, challenge); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("the owner's own passkey against the enrolled key: %v", err)
	}
}

// otherKeyFor computes, from an ES256 assertion alone, the public key other than
// spki with which its signature verifies: Q = (sR - zG)/r for the two points R
// whose x is r.
func otherKeyFor(t *testing.T, spki []byte, a *admission.OwnerAssertion) []byte {
	t.Helper()
	parsed, err := x509.ParsePKIXPublicKey(spki)
	must(t, err)
	own := parsed.(*ecdsa.PublicKey)
	var signature struct{ R, S *big.Int }
	_, err = asn1.Unmarshal(a.Signature, &signature)
	must(t, err)
	clientData := sha256.Sum256(a.ClientDataJSON)
	hash := sha256.Sum256(append(slices.Clone(a.AuthenticatorData), clientData[:]...))

	curve := elliptic.P256()
	n, p := curve.Params().N, curve.Params().P
	// y² = x³ - 3x + b
	x := signature.R
	y2 := new(big.Int).Exp(x, big.NewInt(3), p)
	y2.Sub(y2, new(big.Int).Lsh(x, 1)).Sub(y2, x).Add(y2, curve.Params().B).Mod(y2, p)
	y := new(big.Int).ModSqrt(y2, p)
	inverse := new(big.Int).ModInverse(signature.R, n)
	scale := func(k *big.Int) []byte { return k.Mod(k.Mul(k, inverse), n).FillBytes(make([]byte, 32)) }
	zx, zy := curve.ScalarBaseMult(scale(new(big.Int).Neg(new(big.Int).SetBytes(hash[:])))) //nolint:staticcheck // point arithmetic crypto/ecdh does not offer
	for _, ry := range []*big.Int{y, new(big.Int).Sub(p, y)} {
		sx, sy := curve.ScalarMult(x, ry, scale(new(big.Int).Set(signature.S))) //nolint:staticcheck // as above
		qx, qy := curve.Add(sx, sy, zx, zy)                                     //nolint:staticcheck // as above
		if qx.Cmp(own.X) == 0 && qy.Cmp(own.Y) == 0 {                           //nolint:staticcheck // compares coordinates only
			continue
		}
		out, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: curve, X: qx, Y: qy}) //nolint:staticcheck // as above
		must(t, err)
		return out
	}
	t.Fatal("no second key fits the signature")
	return nil
}
