package evidence

// quantum_posture: signed RFC 3161 fixture and operator-owned TSA trust config.

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	proofanchor "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/proofgraph/anchor"
)

func TestRFC3161VerifiedExternalEvidence(t *testing.T) {
	const endpoint = "https://timestamp.sigstore.dev/api/v1/timestamp"
	fixture := "../proofgraph/anchor/testdata"
	ca, err := os.ReadFile(filepath.Join(fixture, "sigstore-root.crt"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := os.ReadFile(filepath.Join(fixture, "sigstore-rfc3161.tsr"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := EvidencePackTrustConfig{
		Anchor:   EvidencePackSealAnchor{Type: "rfc3161", URI: endpoint},
		TSACAPEM: string(ca),
	}
	root := strings.Repeat("42", 32)
	seal := EvidencePackSeal{MerkleRoot: root, AnchorReceipts: []proofanchor.AnchorReceipt{{
		Backend: "rfc3161", LogID: endpoint, Request: proofanchor.AnchorRequest{MerkleRoot: root},
		IntegratedTime: time.Unix(1796746804, 0).UTC(), Signature: base64.StdEncoding.EncodeToString(response),
	}}}
	for _, format := range []string{"json", "yaml"} {
		t.Run(format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "trust."+format)
			if _, err := SaveEvidencePackTrustConfigWithPath(path, "", cfg); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadEvidencePackTrustConfigWithPath(path, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, profile := range []EvidenceTrustProfile{EvidenceTrustProfileCustomer, EvidenceTrustProfileHighAssurance} {
				status, errs := verifyEvidenceAnchorReceipts(context.Background(), seal, loaded, profile)
				if status != "verified-externally" || len(errs) > 0 {
					t.Fatalf("%s: %s %v", profile, status, errs)
				}
			}
			loaded.TSACAPEM = ""
			status, errs := verifyEvidenceAnchorReceipts(context.Background(), seal, loaded, EvidenceTrustProfileCustomer)
			if status != externalProofUnverifiable || len(errs) == 0 {
				t.Fatalf("unconfigured verifier: %s %v", status, errs)
			}
		})
	}
}
