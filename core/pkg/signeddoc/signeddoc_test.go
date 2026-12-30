// quantum_posture: these tests exercise classical Ed25519 signatures over DSSE;
// no post-quantum primitive is involved.

package signeddoc

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
)

type testDocument struct {
	Says string `json:"says"`
}

const testVersion = "helm.workstation.test.v1"

var testSeed = bytes.Repeat([]byte{7}, ed25519.SeedSize)

func sealedForTest(t *testing.T) (raw string, key ed25519.PublicKey) {
	t.Helper()
	sealed, _, err := Seal(testSeed, testVersion, testDocument{"yes"})
	if err != nil {
		t.Fatal(err)
	}
	key = ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)
	var into testDocument
	if _, err := Open(key, testVersion, sealed, &into); err != nil || into.Says != "yes" {
		t.Fatalf("the document reads as %+v, %v", into, err)
	}
	return string(sealed), key
}

// An envelope says whose signature it carries. One that names another key, or
// none, does not count, although the signature itself holds: the keyid is what a
// reader without the key goes by.
func TestSignedByRefusesAnotherKeyID(t *testing.T) {
	raw, key := sealedForTest(t)
	was := keyID(key)
	if strings.Count(raw, was) != 1 {
		t.Fatalf("%s does not name %s once", raw, was)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, name := range []string{keyID(other), "", strings.TrimPrefix(was, "ed25519:"), strings.ToUpper(was)} {
		envelope, err := Read(testVersion, []byte(strings.Replace(raw, was, name, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if envelope.SignedBy(key) == nil {
			t.Errorf("a signature under the keyid %q is taken for one of %s", name, was)
		}
	}
}

// Read refuses another payload type by itself and names it. The caller learns
// that this is another kind of document, not that a signature failed.
func TestReadRefusesAnotherPayloadType(t *testing.T) {
	raw, _ := sealedForTest(t)
	was := PayloadType(testVersion)
	for _, name := range []string{"", testVersion, "application/json", strings.ToUpper(was), PayloadType("helm.workstation.test.v2")} {
		changed := []byte(strings.Replace(raw, was, name, 1))
		for what, read := range map[string]func(string, []byte) (Envelope, error){"Read": Read, "ReadExact": ReadExact} {
			if _, err := read(testVersion, changed); err == nil || !strings.Contains(err.Error(), "payload type") {
				t.Errorf("%s of a document of the type %q: %v, want an error about the payload type", what, name, err)
			}
		}
	}
}
