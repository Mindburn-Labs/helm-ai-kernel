package anchor

// quantum_posture: the fixture carries a classical ECDSA timestamp from Sigstore.

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"strings"

	"encoding/base64"
	"encoding/hex"
	"github.com/github/smimesign/ietf-cms/oid"
	"github.com/github/smimesign/ietf-cms/protocol"
	"os"
	"testing"
	"time"
)

const sigstoreTSA = "https://timestamp.sigstore.dev/api/v1/timestamp"

func TestRFC3161SigstoreTimestamp(t *testing.T) {
	// The production TSA signed SHA256(0x42 repeated 32 times). The CA
	// comes separately from sigstore/root-signing's trusted_root.json.
	response, err := os.ReadFile("testdata/sigstore-rfc3161.tsr")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile("testdata/sigstore-root.crt")
	if err != nil {
		t.Fatal(err)
	}
	roots, err := ParseTSARootsPEM(ca)
	if err != nil {
		t.Fatal(err)
	}
	backend := NewRFC3161Backend(sigstoreTSA, WithTSARoots(roots))
	receipt := &AnchorReceipt{Backend: "rfc3161", LogID: sigstoreTSA,
		Request: AnchorRequest{MerkleRoot: hexRoot()}, Signature: base64.StdEncoding.EncodeToString(response),
		IntegratedTime: time.Unix(1796746804, 0).UTC(),
	}
	if err := backend.Verify(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	t.Run("withheld-trust", func(t *testing.T) {
		if err := NewRFC3161Backend(sigstoreTSA).Verify(context.Background(), receipt); err == nil {
			t.Fatal("missing root accepted")
		}
		if err := NewRFC3161Backend(sigstoreTSA, WithTSARoots(x509.NewCertPool())).Verify(context.Background(), receipt); err == nil {
			t.Fatal("untrusted signer accepted")
		}
	})
	t.Run("issuance", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(response) }))
		defer srv.Close()
		source := NewRFC3161Backend(srv.URL, WithTSARoots(roots))
		got, err := source.Anchor(context.Background(), receipt.Request)
		if err != nil {
			t.Fatal(err)
		}
		if !got.IntegratedTime.Equal(receipt.IntegratedTime) || got.Signature != receipt.Signature {
			t.Fatalf("issued time or retained token changed")
		}
		if err := source.Verify(context.Background(), got); err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct {
		name, reason string
		mutate       func(*protocol.SignedData)
	}{
		{"tampered-signature", "invalid CMS signature", func(sd *protocol.SignedData) { sd.SignerInfos[0].Signature[8] ^= 1 }},
		{"unsigned", "exactly one", func(sd *protocol.SignedData) { sd.SignerInfos = nil }},
		{"unidentified-signer", "identify CMS signer", func(sd *protocol.SignedData) { sd.Certificates = nil }},
		{"substituted-content", "digest does not match", func(sd *protocol.SignedData) {
			// Change the signed serial while preserving both imprint and genTime.
			content, err := sd.EncapContentInfo.EContentValue()
			if err != nil {
				t.Fatal(err)
			}
			token, err := parseTimestamp(response, hexRoot())
			if err != nil {
				t.Fatal(err)
			}
			serial := token.info.SerialNumber.Bytes()
			pos := bytes.Index(content, serial)
			if pos < 0 {
				t.Fatal("serial missing")
			}
			content[pos+len(serial)-1] ^= 1
			sd.EncapContentInfo, err = protocol.NewEncapsulatedContentInfo(oid.ContentTypeTSTInfo, content)
			if err != nil {
				t.Fatal(err)
			}
		}},
		{"missing-content-type", "signed TSTInfo content type", func(sd *protocol.SignedData) {
			attrs := sd.SignerInfos[0].SignedAttrs
			for i, attr := range attrs {
				if attr.Type.Equal(oid.AttributeContentType) {
					sd.SignerInfos[0].SignedAttrs = append(attrs[:i], attrs[i+1:]...)
					return
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := parseTimestamp(response, hexRoot())
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(token.cms)
			bare, err := token.cms.ContentInfoDER()
			if err != nil {
				t.Fatal(err)
			}
			changed := *receipt
			changed.Signature = base64.StdEncoding.EncodeToString(bare)
			if err := backend.Verify(context.Background(), &changed); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want %s", err, tc.reason)
			}
		})
	}
	for name, mutate := range map[string]func(*AnchorReceipt){
		"wrong-root":     func(r *AnchorReceipt) { r.Request.MerkleRoot = strings.Repeat("12", 32) },
		"wrong-time":     func(r *AnchorReceipt) { r.IntegratedTime = r.IntegratedTime.Add(time.Second) },
		"wrong-endpoint": func(r *AnchorReceipt) { r.LogID = "https://other.invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := *receipt
			mutate(&changed)
			if err := backend.Verify(context.Background(), &changed); err == nil {
				t.Fatal("substituted receipt accepted")
			}
		})
	}

}

func TestRFC3161TimestampCertificate(t *testing.T) {
	response, err := os.ReadFile("testdata/sigstore-rfc3161.tsr")
	if err != nil {
		t.Fatal(err)
	}
	token, err := parseTimestamp(response, hexRoot())
	if err != nil {
		t.Fatal(err)
	}
	signer := token.cms.SignerInfos[0]
	certs, err := token.cms.X509Certificates()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := signer.FindCertificate(certs)
	if err != nil {
		t.Fatal(err)
	}
	if !timestampSigningLeaf(leaf) {
		t.Fatal("valid signer rejected")
	}
	for name, mutate := range map[string]func(*x509.Certificate){
		"wrong-usage": func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"mixed-usage": func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageServerAuth}
		},
		"unknown-usage": func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}} },
		"ca-as-signer":  func(c *x509.Certificate) { c.IsCA = true },
		"cannot-sign":   func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment },
		"noncritical": func(c *x509.Certificate) {
			c.Extensions = append([]pkix.Extension(nil), c.Extensions...)
			for i := range c.Extensions {
				c.Extensions[i].Critical = false
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := *leaf
			mutate(&c)
			if timestampSigningLeaf(&c) {
				t.Fatal("invalid signer accepted")
			}
		})
	}
	replacement := *leaf
	replacement.Raw = append([]byte("other certificate"), leaf.Raw...)
	if err := verifyTimestampSignerID(signer.SignedAttrs, &replacement); err == nil {
		t.Fatal("mismatched ESS certificate hash accepted")
	}
	if err := verifyTimestampSignerID(nil, leaf); err == nil {
		t.Fatal("absent certificate identifier accepted")
	}
	t.Run("ESSCertIDv1-only", func(t *testing.T) {
		v1 := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
		// Independently obtained with openssl x509 -fingerprint -sha1.
		fingerprint, err := hex.DecodeString("bb5e0d2d5bef59592ff216eb5bb6e669d3a9011f")
		if err != nil {
			t.Fatal(err)
		}
		value := struct{ Certs []struct{ Hash []byte } }{[]struct{ Hash []byte }{{fingerprint}}}
		attr, err := protocol.NewAttribute(v1, value)
		if err != nil {
			t.Fatal(err)
		}
		err = verifyTimestampSignerID(protocol.Attributes{attr}, leaf)
		if err == nil || !strings.Contains(err.Error(), "ESSCertIDv2") {
			t.Fatalf("v1-only certificate identifier: %v", err)
		}
	})
}
