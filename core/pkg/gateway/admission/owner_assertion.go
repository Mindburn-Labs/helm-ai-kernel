package admission

// quantum_posture: verifies classical ECDSA P-256 (ES256) and Ed25519 WebAuthn
// assertions with the standard library and binds them with SHA-256
// challenges; no hybrid or post-quantum protection is provided or claimed.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// OwnerAssertion is a WebAuthn authentication assertion
// (navigator.credentials.get), exactly as the authenticator and the browser
// produced it (helm-tracker#334). The gateway verifies it itself against the
// passkey the approver registered: the Control Plane's issuer is not in the
// path.
type OwnerAssertion struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
}

// Bounds of an assertion the gateway reads and keeps.
const (
	minAuthenticatorDataBytes = 37
	maxAuthenticatorDataBytes = 4096
	MaxClientDataJSONBytes    = 4096
	maxSignatureBytes         = 256
)

// WebAuthn authenticator data flags (W3C WebAuthn Level 2 §6.1).
const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
)

// The domain tags of the three challenges an owner's passkey signs.
const (
	ownerAssertionTag = "helm.gateway.v1.owner-assertion.v1"
	genesisTag        = "helm.gateway.v1.genesis.v1"
	connectLinkTag    = "helm.gateway.v1.connect-link.v1"
)

// OwnerChallengeV1 is the challenge an approver's passkey signs to approve an
// attempt: SHA-256 over the domain tag "helm.gateway.v1.owner-assertion.v1",
// the tenant, the approver's principal id, the attempt id and the approval
// digest, each prefixed with its length as a big-endian uint64. It binds the
// assertion to one approver, one attempt and the exact digest shown.
func OwnerChallengeV1(tenantID, approverID, attemptID string, approvalDigest []byte) []byte {
	var m bytes.Buffer
	field(&m, []byte(ownerAssertionTag))
	field(&m, []byte(tenantID))
	field(&m, []byte(approverID))
	field(&m, []byte(attemptID))
	field(&m, approvalDigest)
	sum := sha256.Sum256(m.Bytes())
	return sum[:]
}

// GenesisChallengeV1 is the challenge the owner's passkey signs to enrol itself
// at the tenant's genesis: SHA-256 over the domain tag
// "helm.gateway.v1.genesis.v1", the tenant, the owner's principal id and the
// credential id, framed as OwnerChallengeV1 frames its inputs.
func GenesisChallengeV1(tenantID, principalID string, credentialID []byte) []byte {
	var m bytes.Buffer
	field(&m, []byte(genesisTag))
	field(&m, []byte(tenantID))
	field(&m, []byte(principalID))
	field(&m, credentialID)
	sum := sha256.Sum256(m.Bytes())
	return sum[:]
}

// ConnectTerms are what a person's passkey signs to connect an account: where
// it goes, who connects it, at which provider, in which browser, and until when
// the signature is good.
type ConnectTerms struct {
	TenantID, WorkspaceID, PrincipalID string
	Provider, ReturnURL                string
	BrowserBinding                     []byte
	ExpiresAt                          time.Time
}

// ConnectChallengeV1 is the challenge a person's passkey signs for one connect
// link: SHA-256 over the domain tag "helm.gateway.v1.connect-link.v1" and the
// terms in the order of ConnectTerms, framed as OwnerChallengeV1 frames its
// inputs. The time is its RFC 3339 UTC text in whole seconds, as in the approval
// digest.
func ConnectChallengeV1(c ConnectTerms) []byte {
	var m bytes.Buffer
	field(&m, []byte(connectLinkTag))
	field(&m, []byte(c.TenantID))
	field(&m, []byte(c.WorkspaceID))
	field(&m, []byte(c.PrincipalID))
	field(&m, []byte(c.Provider))
	field(&m, []byte(c.ReturnURL))
	field(&m, c.BrowserBinding)
	field(&m, []byte(c.ExpiresAt.UTC().Format(time.RFC3339)))
	sum := sha256.Sum256(m.Bytes())
	return sum[:]
}

// CheckAssertionShape refuses an assertion that cannot be one before anything
// is read: an id, authenticator data and client data within their bounds, and
// a signature.
func CheckAssertionShape(a OwnerAssertion) error {
	switch {
	case len(a.CredentialID) == 0 || len(a.CredentialID) > effectargs.MaxCredentialIDBytes:
		return fmt.Errorf("the credential id is 1 to %d bytes", effectargs.MaxCredentialIDBytes)
	case len(a.AuthenticatorData) < minAuthenticatorDataBytes || len(a.AuthenticatorData) > maxAuthenticatorDataBytes:
		return fmt.Errorf("authenticator data is %d to %d bytes", minAuthenticatorDataBytes, maxAuthenticatorDataBytes)
	case len(a.ClientDataJSON) == 0 || len(a.ClientDataJSON) > MaxClientDataJSONBytes:
		return fmt.Errorf("clientDataJSON is 1 to %d bytes", MaxClientDataJSONBytes)
	case len(a.Signature) == 0 || len(a.Signature) > maxSignatureBytes:
		return fmt.Errorf("the signature is 1 to %d bytes", maxSignatureBytes)
	}
	return nil
}

// VerifyAssertion verifies a WebAuthn assertion that is presented now, by cred,
// whose stored signature counter is signCount, over challenge, and returns the
// counter the assertion carries. It is pure: the caller reads the credential and
// records the counter in its own transaction. It checks what verifySigned
// checks, and then what holds only at the moment of the act:
//
//   - the signed origin exactly matches the operator allowlist, or
//     https://<credential rp_id> when no origins are configured;
//   - the counter never goes backwards: when either it or the stored one is
//     not zero, it is greater than the stored one (WebAuthn §6.1.1).
func VerifyAssertion(cred effectargs.Credential, signCount uint32, a OwnerAssertion, challenge []byte, origins ...string) (uint32, error) {
	if len(origins) == 0 {
		origins = []string{"https://" + cred.RPID}
	}
	if err := CheckOwnerOrigins(origins); err != nil {
		return 0, err
	}
	origin, counter, err := verifySigned(cred, a, challenge)
	if err != nil {
		return 0, err
	}
	if !slices.Contains(origins, origin) {
		return 0, errors.New("clientDataJSON's origin is not an expected owner origin")
	}
	if (counter != 0 || signCount != 0) && counter <= signCount {
		return 0, fmt.Errorf("the signature counter %d is not above the stored %d: a replayed assertion or a cloned authenticator", counter, signCount)
	}
	return counter, nil
}

// verifySigned verifies what stays true of an assertion however long it is kept:
// that the person behind cred was there and signed challenge. It returns the
// origin the client data names (empty when it names none) and the counter, which
// it does not judge: the operator's origins and the stored counter have moved on
// since a kept assertion was made. It checks, in order:
//
//   - the assertion is by this credential, and of a shape the gateway keeps;
//   - authenticator data: rpIdHash is SHA-256 of the credential's rp_id, and
//     the user-present and user-verified flags are set;
//   - clientDataJSON: one JSON object with no duplicate key, whose "type" is
//     "webauthn.get", whose "challenge" is the unpadded base64url of challenge,
//     and whose "crossOrigin" is absent or false;
//   - the signature over authenticatorData || SHA-256(clientDataJSON) by the
//     credential's key: ASN.1 DER ECDSA P-256 with SHA-256 for ES256, Ed25519
//     for EdDSA.
func verifySigned(cred effectargs.Credential, a OwnerAssertion, challenge []byte) (origin string, counter uint32, err error) {
	if err := CheckAssertionShape(a); err != nil {
		return "", 0, err
	}
	if !bytes.Equal(a.CredentialID, cred.ID) {
		return "", 0, errors.New("the assertion is by another credential")
	}
	auth := a.AuthenticatorData
	rpIDHash := sha256.Sum256([]byte(cred.RPID))
	if !bytes.Equal(auth[:32], rpIDHash[:]) {
		return "", 0, errors.New("the authenticator data is for another relying party than the credential's rp_id")
	}
	if auth[32]&flagUserPresent == 0 || auth[32]&flagUserVerified == 0 {
		return "", 0, errors.New("the authenticator did not verify a present user (UP and UV must both be set)")
	}
	if origin, err = checkClientData(a.ClientDataJSON, challenge); err != nil {
		return "", 0, err
	}
	digest := sha256.Sum256(a.ClientDataJSON)
	signed := make([]byte, 0, len(auth)+len(digest))
	signed = append(append(signed, auth...), digest[:]...)
	key, err := x509.ParsePKIXPublicKey(cred.PublicKeySPKI)
	if err != nil {
		return "", 0, errors.New("the credential's public key does not parse")
	}
	switch cred.Alg {
	case effectargs.AlgES256:
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return "", 0, errors.New("the credential's key is not an ECDSA key")
		}
		hash := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(pub, hash[:], a.Signature) {
			return "", 0, errors.New("the signature does not verify with the credential's key")
		}
	case effectargs.AlgEdDSA:
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return "", 0, errors.New("the credential's key is not an Ed25519 key")
		}
		if !ed25519.Verify(pub, signed, a.Signature) {
			return "", 0, errors.New("the signature does not verify with the credential's key")
		}
	default:
		return "", 0, fmt.Errorf("the credential's algorithm %d is not ES256 or EdDSA", cred.Alg)
	}
	return origin, binary.BigEndian.Uint32(auth[33:37]), nil
}

// checkClientData reads clientDataJSON by exact key: encoding/json folds case,
// so a "Type" or "CHALLENGE" member must not stand in for the real one. It
// returns the origin, empty when there is none.
func checkClientData(raw, challenge []byte) (origin string, err error) {
	if err := effectargs.CheckNoDuplicateKeys(raw); err != nil {
		return "", errors.New("clientDataJSON is not one JSON object without duplicate keys")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return "", errors.New("clientDataJSON is not a JSON object")
	}
	text := func(key string) (string, bool) {
		v, ok := members[key]
		var s string
		if !ok || len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
			return "", false
		}
		return s, true
	}
	if typ, ok := text("type"); !ok || typ != "webauthn.get" {
		return "", errors.New(`clientDataJSON's type is not "webauthn.get"`)
	}
	encoded, ok := text("challenge")
	if !ok {
		return "", errors.New("clientDataJSON carries no challenge")
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || !bytes.Equal(got, challenge) {
		return "", errors.New("clientDataJSON's challenge is not the gateway's challenge for this act")
	}
	if v, ok := members["crossOrigin"]; ok && string(bytes.TrimSpace(v)) != "false" {
		return "", errors.New("the assertion was made in a cross-origin frame")
	}
	origin, _ = text("origin")
	return origin, nil
}

// signedPayloadDigest names an assertion for replay: SHA-256 of what the
// credential signed. A second presentation of the same signed bytes is the
// same assertion, however its signature is encoded.
func signedPayloadDigest(a OwnerAssertion) []byte {
	digest := sha256.Sum256(a.ClientDataJSON)
	sum := sha256.Sum256(append(append([]byte(nil), a.AuthenticatorData...), digest[:]...))
	return sum[:]
}
