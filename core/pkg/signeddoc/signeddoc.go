// quantum_posture: documents are signed with the classical Ed25519 workstation
// seed over DSSE's pre-authentication encoding; no post-quantum or hybrid
// protection is provided or claimed.

// Package signeddoc seals and opens the signed documents of a workstation: the
// rule set, the question, the answer and the record of a call. Each is a DSSE
// envelope over the exact bytes of one closed JSON document. The payload names
// its schema and version, and the payload type says the same, so that no
// document can stand in for one of another kind.
package signeddoc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
)

// MaxBytes bounds an envelope, so that the hook reads it in no time.
const MaxBytes = 1 << 20

// PayloadType is the DSSE payload type of the documents of this version, such as
// helm.workstation.rule-set.v1. Reading takes this one name and no other.
func PayloadType(version string) string { return "application/vnd." + version + "+json" }

// Seal signs the canonical bytes of a document of this version. digest is that
// of the payload.
func Seal(seed []byte, version string, document any) (envelope []byte, digest string, err error) {
	if len(seed) != ed25519.SeedSize {
		return nil, "", fmt.Errorf("signing seed must be %d bytes", ed25519.SeedSize)
	}
	payload, err := canonicalize.InteroperableJCS(document)
	if err != nil {
		return nil, "", err
	}
	key := ed25519.NewKeyFromSeed(seed)
	payloadType := PayloadType(version)
	envelope = write(payloadType, payload, keyID(key.Public().(ed25519.PublicKey)), ed25519.Sign(key, dsse.PAE(payloadType, payload)))
	if len(envelope) > MaxBytes {
		return nil, "", fmt.Errorf("the document takes %d bytes signed, at most %d", len(envelope), MaxBytes)
	}
	return envelope, canonicalize.ComputeArtifactHash(payload), nil
}

// write is the one way an envelope is written. None of its parts needs an
// escape in JSON.
func write(payloadType string, payload []byte, keyID string, signature []byte) []byte {
	return fmt.Appendf(nil, `{"payloadType":"%s","payload":"%s","signatures":[{"keyid":"%s","sig":"%s"}]}`,
		payloadType, base64.StdEncoding.EncodeToString(payload), keyID, base64.StdEncoding.EncodeToString(signature))
}

// Envelope is an envelope that was read. Nothing in it is believed before
// SignedBy has said who signed it.
type Envelope struct {
	// Payload holds the bytes that the signature is over.
	Payload     []byte
	payloadType string
	signatures  []dsse.Signature
}

// Read takes the envelope of a document of this version apart and checks no
// signature.
func Read(version string, raw []byte) (Envelope, error) {
	if len(raw) > MaxBytes {
		return Envelope{}, fmt.Errorf("the file is larger than %d bytes", MaxBytes)
	}
	var envelope dsse.Envelope
	if err := DecodeClosed(raw, &envelope); err != nil {
		return Envelope{}, fmt.Errorf("not a signed document: %w", err)
	}
	payloadType := PayloadType(version)
	if envelope.PayloadType != payloadType {
		return Envelope{}, fmt.Errorf("the payload type is %q, not %s", envelope.PayloadType, payloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("payload: %w", err)
	}
	return Envelope{payload, payloadType, envelope.Signatures}, nil
}

// ReadExact is Read for an envelope that must stand there byte for byte as Seal
// writes it: with one signature, and with nothing that the signature does not
// cover and a reader could take for signed.
func ReadExact(version string, raw []byte) (Envelope, error) {
	e, err := Read(version, raw)
	if err != nil {
		return Envelope{}, err
	}
	if len(e.signatures) != 1 {
		return Envelope{}, fmt.Errorf("it has %d signatures, not one", len(e.signatures))
	}
	signature, err := base64.StdEncoding.DecodeString(e.signatures[0].Sig)
	if err != nil || !bytes.Equal(raw, write(e.payloadType, e.Payload, e.signatures[0].KeyID, signature)) {
		return Envelope{}, errors.New("it says more than its signature covers, or says it in another form")
	}
	return e, nil
}

// SignedBy checks the signature over the bytes of the payload.
func (e Envelope) SignedBy(trusted ed25519.PublicKey) error {
	if len(trusted) != ed25519.PublicKeySize || !slices.ContainsFunc(e.signatures, func(s dsse.Signature) bool {
		signature, err := base64.StdEncoding.DecodeString(s.Sig)
		return err == nil && s.KeyID == keyID(trusted) && ed25519.Verify(trusted, dsse.PAE(e.payloadType, e.Payload), signature)
	}) {
		return errors.New("it is not signed with this workstation's key")
	}
	return nil
}

// Document reads the payload, which must be the canonical bytes of a document
// with the members of into and no other. That is seen from the bytes that were
// signed: into is never written out again to compare the two.
func (e Envelope) Document(into any) error {
	if err := DecodeClosed(e.Payload, into); err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	var said any
	decoder := json.NewDecoder(bytes.NewReader(e.Payload))
	decoder.UseNumber()
	if err := decoder.Decode(&said); err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	canonical, err := canonicalize.InteroperableJCS(said)
	if err != nil || !bytes.Equal(canonical, e.Payload) || !complete(said, reflect.TypeOf(into).Elem()) {
		return fmt.Errorf("the payload is not a complete canonical document of the type %s", e.payloadType)
	}
	return nil
}

// complete reports whether value has every member of t, each in its exact
// letters, and no null.
func complete(value any, t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct:
		members, isObject := value.(map[string]any)
		if !isObject || len(members) != t.NumField() {
			return false
		}
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if member, there := members[name]; !there || !complete(member, t.Field(i).Type) {
				return false
			}
		}
	case reflect.Slice:
		list, isList := value.([]any)
		return isList && !slices.ContainsFunc(list, func(item any) bool { return !complete(item, t.Elem()) })
	}
	return value != nil
}

// Open reads a document that trusted signed. It checks who signed the envelope
// before it reads the payload. digest is that of the payload.
func Open(trusted ed25519.PublicKey, version string, raw []byte, into any) (digest string, err error) {
	envelope, err := Read(version, raw)
	if err != nil {
		return "", err
	}
	if err := envelope.SignedBy(trusted); err != nil {
		return "", err
	}
	if err := envelope.Document(into); err != nil {
		return "", err
	}
	return canonicalize.ComputeArtifactHash(envelope.Payload), nil
}

// DecodeClosed reads one JSON value that has no member that into lacks and
// nothing after it.
func DecodeClosed(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the document")
	}
	return nil
}

func keyID(key ed25519.PublicKey) string { return "ed25519:" + hex.EncodeToString(key) }
