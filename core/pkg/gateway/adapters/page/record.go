package page

// quantum_posture: classical Ed25519 over DSSE's pre-authentication encoding
// for the two records the page edge trusts, and SHA-256 for the key id. No
// post-quantum assurance.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
)

// The payload types of the two records. The edge reads the same names
// (app-helm-console, edge/README.md).
const (
	liveType = "helm.live.v1"
	hostType = "helm.host.v1"
)

// live is what a site serves now. An empty release serves nothing: that is how a
// page is closed, so a close is one conditional write like any other and leaves
// a signed trace.
type live struct {
	Site    string `json:"site"`
	Release string `json:"release"`
	Attempt string `json:"attempt"`
}

// host is which site answers a host name. An empty site frees the name. Release,
// when set, is the one release this host shows in place of the site's live one.
type host struct {
	Host    string `json:"host"`
	Site    string `json:"site"`
	Name    string `json:"name"`
	Release string `json:"release,omitempty"`
	Attempt string `json:"attempt"`
}

// Keys signs records and knows which signatures to believe.
type Keys struct {
	signer  crypto.Signer
	keyID   string
	trusted []ed25519.PublicKey
}

// NewKeys takes the signing seed and the public keys the edge trusts. The list
// is longer than one while a key is being replaced. It must hold the seed's own
// key: a page signed with any other is one the edge never shows.
func NewKeys(seed []byte, trusted []ed25519.PublicKey) (*Keys, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("the page signing key must be a 32-byte Ed25519 seed")
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	if !slices.ContainsFunc(trusted, func(key ed25519.PublicKey) bool { return key.Equal(public) }) {
		return nil, errors.New("the page signing key is not one of the public keys the edge trusts")
	}
	sum := sha256.Sum256(public)
	return &Keys{signer: private, keyID: hex.EncodeToString(sum[:8]), trusted: trusted}, nil
}

// seal signs a record and returns the envelope and the exact payload bytes.
func (k *Keys) seal(payloadType string, record any) (envelope, payload []byte, err error) {
	if payload, err = canonicalize.JCS(record); err != nil {
		return nil, nil, err
	}
	signature, err := k.signer.Sign(nil, dsse.PAE(payloadType, payload), crypto.Hash(0))
	if err != nil {
		return nil, nil, err
	}
	envelope, err = json.Marshal(dsse.Envelope{
		PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsse.Signature{{KeyID: k.keyID, Sig: base64.StdEncoding.EncodeToString(signature)}},
	})
	return envelope, payload, err
}

// open reads a record of this type that a trusted key signed. Whatever else lies
// there counts as nothing, as it does at the edge.
func open[T live | host](k *Keys, payloadType string, raw []byte) (record T, ok bool) {
	var envelope dsse.Envelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.PayloadType != payloadType {
		return record, false
	}
	payload, err := envelope.DecodeB64Payload()
	if err != nil {
		return record, false
	}
	signed := dsse.PAE(payloadType, payload)
	for _, signature := range envelope.Signatures {
		sig, err := base64.StdEncoding.DecodeString(signature.Sig)
		if err != nil || !slices.ContainsFunc(k.trusted, func(key ed25519.PublicKey) bool { return ed25519.Verify(key, signed, sig) }) {
			continue
		}
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		return record, decoder.Decode(&record) == nil
	}
	return record, false
}
