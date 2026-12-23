package verifier

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	evidencepkg "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/evidence"
)

// quantum_posture: verifier fixtures use classical Ed25519 signatures to
// exercise trust wiring; these tests do not claim post-quantum resistance.
// createValidBundleFixture creates a minimal valid evidence bundle directory
// with all required structural elements for the hardened verifier:
// manifest.json, 00_INDEX.json, proofgraph.json, receipts/ with a receipt.
func createValidBundleFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	// manifest.json
	writeJSON(t, filepath.Join(dir, "manifest.json"), map[string]any{
		"session_id":  "test-session-001",
		"version":     "1.0.0",
		"exported_at": "2026-01-01T00:00:00Z",
		"file_hashes": map[string]string{},
	})

	// 00_INDEX.json
	writeJSON(t, filepath.Join(dir, "00_INDEX.json"), map[string]any{
		"version": "1.0.0",
		"gates":   []string{"G0", "G1"},
	})

	// proofgraph.json (required for chain_integrity)
	writeJSON(t, filepath.Join(dir, "proofgraph.json"), map[string]any{
		"version": "1.0.0",
		"nodes":   []any{},
		"edges":   []any{},
	})

	// receipts/ directory with a receipt containing decision_hash
	receiptsDir := filepath.Join(dir, "receipts")
	if err := os.MkdirAll(receiptsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(receiptsDir, "receipt-001.json"), map[string]any{
		"receipt_id":    "rcpt-001",
		"decision_id":   "dec-001",
		"decision_hash": "sha256:abc123",
		"status":        "APPLIED",
		"lamport_clock": 1,
	})

	sealVerifierFixture(t, dir, "test-session-001")
	return dir
}

func createValidCanonicalBundleFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	writeJSON(t, filepath.Join(dir, "00_INDEX.json"), map[string]any{
		"version": "1.0.0",
		"entries": []any{},
		"gates":   []string{"G0", "G1"},
	})
	writeJSON(t, filepath.Join(dir, "01_SCORE.json"), map[string]any{
		"pass": true,
	})
	for _, subdir := range []string{
		"02_PROOFGRAPH",
		"03_TELEMETRY",
		"04_EXPORTS",
		"05_DIFFS",
		"06_LOGS",
		"07_ATTESTATIONS",
		"08_TAPES",
		"09_SCHEMAS",
		"12_REPORTS",
	} {
		if err := os.MkdirAll(filepath.Join(dir, subdir), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	receiptsDir := filepath.Join(dir, "02_PROOFGRAPH", "receipts")
	if err := os.MkdirAll(receiptsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(receiptsDir, "receipt-001.json"), map[string]any{
		"receipt_id":    "rcpt-001",
		"decision_id":   "dec-001",
		"decision_hash": "sha256:abc123",
		"status":        "APPLIED",
		"lamport_clock": 1,
	})

	sealVerifierFixture(t, dir, "canonical-test")
	return dir
}

func sealVerifierFixture(t *testing.T, dir, packID string) {
	t.Helper()
	// These fixtures are sealed with a "file-dev" signer, so the seal carries
	// its own verification key. That is self-attestation and is refused by
	// default (F-02). These tests exercise the verifier's *other* checks —
	// structure, index integrity, merkle roots, replay determinism — so they
	// opt in explicitly rather than silently relying on the old default.
	// TestVerifyBundle_RejectsSelfAttestedSealByDefault covers the refusal.
	t.Setenv("HELM_ALLOW_SELF_ATTESTED_EVIDENCE", "1")
	writeSealFixtureIndex(t, dir)
	if _, err := evidencepkg.SealEvidencePack(context.Background(), dir, evidencepkg.SealEvidencePackOptions{
		PackID:  packID,
		DataDir: t.TempDir(),
	}); err != nil {
		t.Fatalf("seal fixture: %v", err)
	}
}

func writeSealFixtureIndex(t *testing.T, dir string) {
	t.Helper()
	type entry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	entries := []entry{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch rel {
		case "00_INDEX.json", evidencepkg.EvidencePackSealPath:
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		entries = append(entries, entry{Path: rel, SHA256: sha256Hex(data)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	index := map[string]any{
		"version": "1.0.0",
		"entries": entries,
	}
	indexPath := filepath.Join(dir, "00_INDEX.json")
	if data, err := os.ReadFile(indexPath); err == nil {
		var existing map[string]any
		if json.Unmarshal(data, &existing) == nil {
			for key, value := range existing {
				if key == "entries" {
					continue
				}
				index[key] = value
			}
		}
	}
	writeJSON(t, indexPath, index)
}

func setBundleGates(t *testing.T, dir string, gates ...string) {
	t.Helper()
	indexPath := filepath.Join(dir, "00_INDEX.json")
	data, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	var index map[string]any
	if err := json.Unmarshal(data, &index); err != nil {
		t.Fatal(err)
	}
	index["gates"] = gates
	writeJSON(t, indexPath, index)
}

// TestVerifyBundle_RejectsSelfAttestedSealByDefault is the F-02 regression.
//
// dev-local is the default trust profile for `helm-ai-kernel verify`, and it
// used to accept seal.signer.public_key — a key read out of the pack being
// verified — as the trust root. Anyone could mint a keypair, sign their own
// evidence pack, embed the matching public key, and get "PASS: n/n checks
// passed". Accepting a self-attested seal must now be an explicit choice.
func TestVerifyBundle_RejectsSelfAttestedSealByDefault(t *testing.T) {
	dir := createValidBundleFixture(t)

	// createValidBundleFixture opts in via sealVerifierFixture; withdraw that so
	// this test observes the default posture an operator actually gets.
	t.Setenv("HELM_ALLOW_SELF_ATTESTED_EVIDENCE", "")

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Verified {
		t.Fatal("a self-attested evidence pack verified under the default profile: " +
			"its signature proves internal consistency only, so reporting PASS overstates provenance")
	}

	var sealCheck *CheckResult
	for i := range report.Checks {
		if report.Checks[i].Name == "evidence_pack_seal" {
			sealCheck = &report.Checks[i]
			break
		}
	}
	if sealCheck == nil {
		t.Fatal("no evidence_pack_seal check present in report")
	}
	if sealCheck.Pass {
		t.Fatal("evidence_pack_seal passed on a self-attested seal")
	}
	if !strings.Contains(sealCheck.Reason, "self-attested") {
		t.Fatalf("seal failure should name self-attestation, got: %s", sealCheck.Reason)
	}
}

func TestVerifyBundle_Valid(t *testing.T) {
	dir := createValidBundleFixture(t)

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.Verified {
		t.Errorf("expected PASS, got FAIL: %s", report.Summary)
		for _, c := range report.Checks {
			if !c.Pass {
				t.Logf("  FAIL: %s — %s", c.Name, c.Reason)
			}
		}
	}
	if report.VerifierVer != VerifierVersion {
		t.Errorf("expected version %s, got %s", VerifierVersion, report.VerifierVer)
	}
}

func TestVerifyBundle_CanonicalProofGraphReceipts(t *testing.T) {
	dir := createValidCanonicalBundleFixture(t)

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.Verified {
		t.Errorf("expected PASS, got FAIL: %s", report.Summary)
		for _, c := range report.Checks {
			if !c.Pass {
				t.Logf("  FAIL: %s — %s", c.Name, c.Reason)
			}
		}
	}
}

func TestVerifyBundle_RequiresEvidencePackSeal(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "00_INDEX.json"), map[string]any{
		"version": "1.0.0",
		"entries": []any{},
	})
	writeJSON(t, filepath.Join(dir, "01_SCORE.json"), map[string]any{"pass": true})
	for _, subdir := range []string{"02_PROOFGRAPH", "03_TELEMETRY", "04_EXPORTS", "05_DIFFS", "06_LOGS", "07_ATTESTATIONS", "08_TAPES", "09_SCHEMAS", "12_REPORTS"} {
		if err := os.MkdirAll(filepath.Join(dir, subdir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "02_PROOFGRAPH", "receipts"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "02_PROOFGRAPH", "receipts", "receipt-001.json"), map[string]any{
		"receipt_id":    "rcpt-001",
		"decision_id":   "dec-001",
		"decision_hash": "sha256:abc123",
		"lamport_clock": 1,
	})

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verified {
		t.Fatal("unsealed native EvidencePack must fail verification")
	}
	found := false
	for _, c := range report.Checks {
		if c.Name == "evidence_pack_seal" && !c.Pass {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing evidence_pack_seal failure: %+v", report.Checks)
	}
}

func TestVerifyBundleRejectsUntrustedEmbeddedSignatures(t *testing.T) {
	dir := createValidBundleFixture(t)
	writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), map[string]any{
		"receipt_id":    "rcpt-001",
		"decision_id":   "dec-001",
		"decision_hash": "sha256:abc123",
		"status":        "APPLIED",
		"lamport_clock": 1,
		"signature":     "attacker-controlled",
	})
	sealVerifierFixture(t, dir, "test-session-001")

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verified {
		t.Fatal("bundle with untrusted embedded receipt signature must fail verification")
	}
	var found bool
	for _, check := range report.Checks {
		if check.Name == "embedded_signature_trust" && !check.Pass {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing embedded signature trust failure: %+v", report.Checks)
	}
	if report.SignatureValidCount >= report.SignatureTotalCount {
		t.Fatalf("unverified embedded signature was counted as valid: valid=%d total=%d", report.SignatureValidCount, report.SignatureTotalCount)
	}
}

func TestVerifyBundleAcceptsTrustedManagedAgentReceiptSignature(t *testing.T) {
	dir := createValidBundleFixture(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	decisionHash := "sha256:abc123"
	writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), map[string]any{
		"receipt_version":        "managed_agent_live_scenario_receipt.v1",
		"receipt_id":             "rcpt-001",
		"decision_id":            "dec-001",
		"decision_hash":          decisionHash,
		"status":                 "APPLIED",
		"lamport_clock":          1,
		"scenario_id":            "allowed-bash",
		"signature_algorithm":    "ed25519",
		"signature_payload":      "decision_hash",
		"signer_key_id":          "test-managed-agent-signer",
		"signing_public_key_hex": hex.EncodeToString(pub),
		"signature":              hex.EncodeToString(ed25519.Sign(priv, []byte(decisionHash))),
	})
	sealVerifierFixture(t, dir, "test-session-001")

	report, err := VerifyBundleWithOptions(dir, VerifyOptions{ManagedAgentReceiptPublicKeyHex: hex.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Verified {
		t.Fatalf("trusted managed-agent receipt signature should verify: %s", report.Summary)
	}
	var found bool
	for _, check := range report.Checks {
		if check.Name == "embedded_signature_trust" && check.Pass {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing passing embedded signature trust check: %+v", report.Checks)
	}
}

func TestVerifyBundleMCPPolicyDecisionReceiptTrust(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)
	// Mirrors crypto.CanonicalizeReceipt field order.
	payload := "rcpt-001:dec-001:mcp.tools.call/proof.read:DENY:sha256:out::1:sha256:args"
	signature := hex.EncodeToString(ed25519.Sign(priv, []byte(payload)))
	receipt := func(sig, pubKeyHex string) map[string]any {
		meta := map[string]any{
			"signature_key_type": "ed25519",
			"signature_key_ref":  "ed25519:" + keyHex[:16],
		}
		if pubKeyHex != "" {
			meta["signing_public_key_hex"] = pubKeyHex
		}
		return map[string]any{
			"type":          "mcp_policy_decision",
			"receipt_id":    "rcpt-001",
			"decision_id":   "dec-001",
			"effect_id":     "mcp.tools.call/proof.read",
			"status":        "DENY",
			"output_hash":   "sha256:out",
			"prev_hash":     "",
			"lamport_clock": 1,
			"args_hash":     "sha256:args",
			"signature":     sig,
			"metadata":      meta,
		}
	}

	t.Run("dev-local trusts seal-anchored key disclosure", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(signature, keyHex))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range report.Checks {
			if check.Name == "embedded_signature_trust" && !check.Pass {
				t.Fatalf("dev-local MCP proof receipt signature should verify: %+v", check)
			}
		}
	})

	t.Run("tampered signature fails closed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		forged := hex.EncodeToString(ed25519.Sign(priv, []byte(payload+"-tampered")))
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(forged, keyHex))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("missing key disclosure fails closed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(signature, ""))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("non-dev-local profile refuses disclosure trust", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(signature, keyHex))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := VerifyBundleWithOptions(dir, VerifyOptions{Profile: evidencepkg.EvidenceTrustProfileTeam, AllowLegacyV4Receipts: true})
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("declared nonclassical profile refuses legacy key fallback", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		doc := receipt(signature, keyHex)
		doc["signature_profile"] = "hybrid"
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), doc)
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("declared non-ed25519 algorithm refuses legacy key fallback", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		doc := receipt(signature, keyHex)
		doc["signature_algorithm"] = "ml-dsa-65"
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), doc)
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})
}

func TestVerifyEd25519CanonicalReceiptV5UsesStructuredPayload(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	document := map[string]any{
		"receipt_id":        "rcpt-001",
		"decision_id":       "dec-001",
		"effect_id":         "mcp.tools.call/proof.read",
		"status":            "DENY",
		"output_hash":       "sha256:out",
		"prev_hash":         "",
		"lamport_clock":     json.Number("1"),
		"args_hash":         "sha256:args",
		"signature_version": "receipt.v5",
		"verdict":           "DENY",
		"reason_code":       "POLICY:VIOLATION",
		"policy_hash":       "sha256:policy",
		"session_id":        "session-1",
	}
	sign := func(lamport uint64) string {
		payload, err := canonicalize.JCS(receiptV5DocumentEnvelope{
			SignatureVersion: "receipt.v5", ReceiptID: "rcpt-001", DecisionID: "dec-001",
			EffectID: "mcp.tools.call/proof.read", Status: "DENY", OutputHash: "sha256:out", PrevHash: "",
			LamportClock: lamport, ArgsHash: "sha256:args", Verdict: "DENY", ReasonCode: "POLICY:VIOLATION",
			PolicyHash: "sha256:policy", SessionID: "session-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(ed25519.Sign(priv, payload))
	}
	document["signature"] = sign(1)

	if !verifyEd25519CanonicalReceipt(document, document["signature"].(string), hex.EncodeToString(pub)) {
		t.Fatal("structured V5 receipt must verify")
	}
	for _, tc := range []struct {
		name      string
		profile   string
		algorithm string
		wantValid bool
	}{
		{name: "legacy_blank", wantValid: true},
		{name: "profile_only_is_partial", profile: "classical"},
		{name: "algorithm_only_is_partial", algorithm: "ed25519"},
		{name: "both", profile: "classical", algorithm: "ed25519", wantValid: true},
		{name: "profile_only_contradiction", profile: "hybrid"},
		{name: "algorithm_only_contradiction", algorithm: "ml-dsa-65"},
		{name: "both_contradict", profile: "hybrid", algorithm: "ml-dsa-65"},
	} {
		t.Run("signature_metadata_"+tc.name, func(t *testing.T) {
			delete(document, "signature_profile")
			delete(document, "signature_algorithm")
			if tc.profile != "" {
				document["signature_profile"] = tc.profile
			}
			if tc.algorithm != "" {
				document["signature_algorithm"] = tc.algorithm
			}
			got := verifyEd25519CanonicalReceipt(document, document["signature"].(string), hex.EncodeToString(pub))
			if got != tc.wantValid {
				t.Fatalf("verification = %v, want %v", got, tc.wantValid)
			}
		})
	}
	delete(document, "signature_profile")
	delete(document, "signature_algorithm")
	for _, tc := range []struct {
		name          string
		wireValue     json.Number
		signedLamport uint64
	}{
		{name: "fractional", wireValue: json.Number("1.5"), signedLamport: 1},
		{name: "fractional_literal", wireValue: json.Number("1.0"), signedLamport: 1},
		{name: "above_max_safe_integer", wireValue: json.Number("9007199254740992"), signedLamport: canonicalize.MaxSafeInteger + 1},
	} {
		t.Run(tc.name+"_lamport_clock", func(t *testing.T) {
			document["lamport_clock"] = tc.wireValue
			if verifyEd25519CanonicalReceipt(document, sign(tc.signedLamport), hex.EncodeToString(pub)) {
				t.Fatalf("receipt.v5 verifier accepted lamport_clock %v", tc.wireValue)
			}
		})
	}
	document["lamport_clock"] = json.Number("1")
	signedDocument, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal signed V5 receipt: %v", err)
	}
	for _, signedField := range []string{
		"signature_version", "receipt_id", "decision_id", "effect_id", "status", "output_hash", "prev_hash",
		"lamport_clock", "args_hash", "verdict", "reason_code", "policy_hash", "session_id",
	} {
		t.Run("missing_"+signedField, func(t *testing.T) {
			var tampered map[string]any
			if err := json.Unmarshal(signedDocument, &tampered); err != nil {
				t.Fatalf("decode tampered V5 receipt: %v", err)
			}
			delete(tampered, signedField)
			tamperedDocument, err := json.Marshal(tampered)
			if err != nil {
				t.Fatalf("marshal tampered V5 receipt: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(tamperedDocument, &decoded); err != nil {
				t.Fatalf("decode tampered V5 JSON: %v", err)
			}
			if verifyEd25519CanonicalReceipt(decoded, decoded["signature"].(string), hex.EncodeToString(pub)) {
				t.Fatalf("V5 receipt with omitted signed field %q verified", signedField)
			}
		})
	}
	document["policy_hash"] = "sha256:tampered"
	if verifyEd25519CanonicalReceipt(document, document["signature"].(string), hex.EncodeToString(pub)) {
		t.Fatal("tampered V5 governance field must not verify")
	}
}

func TestVerifyEd25519CanonicalReceiptV5AcceptsEmptySignedFieldsOnDisk(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt := contracts.Receipt{
		ReceiptID:        "rcpt-empty-v5",
		DecisionID:       "dec-empty-v5",
		EffectID:         "effect-empty-v5",
		Status:           "DENY",
		PrevHash:         "",
		LamportClock:     1,
		SignatureVersion: contracts.ReceiptSignatureV5,
	}
	payload, err := canonicalize.JCS(receiptV5DocumentEnvelope{
		SignatureVersion: receipt.SignatureVersion,
		ReceiptID:        receipt.ReceiptID,
		DecisionID:       receipt.DecisionID,
		EffectID:         receipt.EffectID,
		Status:           receipt.Status,
		OutputHash:       receipt.OutputHash,
		PrevHash:         receipt.PrevHash,
		LamportClock:     receipt.LamportClock,
		ArgsHash:         receipt.ArgsHash,
		Verdict:          receipt.Verdict,
		ReasonCode:       receipt.ReasonCode,
		PolicyHash:       receipt.PolicyHash,
		SessionID:        receipt.SessionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt.Signature = hex.EncodeToString(ed25519.Sign(priv, payload))
	data, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal V5 receipt: %v", err)
	}
	var document map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	if err := decoder.Decode(&document); err != nil {
		t.Fatalf("decode V5 receipt: %v", err)
	}
	if !verifyEd25519CanonicalReceipt(document, receipt.Signature, hex.EncodeToString(pub)) {
		t.Fatalf("V5 receipt with structurally present empty signed fields did not verify: %s", data)
	}
}

func TestVerifyBundleMCPGovernedEffectReceiptTrust(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)
	// Mirrors crypto.CanonicalizeReceipt field order.
	sign := func(effectID string) string {
		payload := "exec-001:dec-001:" + effectID + ":APPLIED:sha256:out::1:sha256:args"
		return hex.EncodeToString(ed25519.Sign(priv, []byte(payload)))
	}
	receipt := func(effectID, sig, pubKeyHex string) map[string]any {
		keySet := map[string]any{}
		if pubKeyHex != "" {
			keySet["ed25519"] = pubKeyHex
		}
		return map[string]any{
			"receipt_id":          "exec-001",
			"decision_id":         "dec-001",
			"effect_id":           effectID,
			"status":              "APPLIED",
			"output_hash":         "sha256:out",
			"prev_hash":           "",
			"lamport_clock":       1,
			"args_hash":           "sha256:args",
			"signature":           sig,
			"signature_profile":   "classical",
			"signature_algorithm": "ed25519",
			"public_key_set":      keySet,
		}
	}
	const signedEffectID = "mcp_governed_effect_execution/proof.local_write"

	t.Run("signed effect_id class dispatches without unsigned type", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(signedEffectID, sign(signedEffectID), keyHex))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range report.Checks {
			if check.Name == "embedded_signature_trust" && !check.Pass {
				t.Fatalf("dev-local governed-effect receipt signature should verify: %+v", check)
			}
		}
	})

	t.Run("legacy type dispatch still verifies", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		const legacyEffectID = "mcp.effect/proof.local_write"
		doc := receipt(legacyEffectID, sign(legacyEffectID), keyHex)
		doc["type"] = "mcp_governed_effect_execution"
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), doc)
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range report.Checks {
			if check.Name == "embedded_signature_trust" && !check.Pass {
				t.Fatalf("legacy governed-effect receipt signature should verify: %+v", check)
			}
		}
	})

	t.Run("tampered signature fails closed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		forged := hex.EncodeToString(ed25519.Sign(priv, []byte("exec-001:dec-001:"+signedEffectID+":APPLIED:sha256:out::1:sha256:args-tampered")))
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(signedEffectID, forged, keyHex))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("missing key disclosure fails closed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(signedEffectID, sign(signedEffectID), ""))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("non-dev-local profile refuses disclosure trust", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(signedEffectID, sign(signedEffectID), keyHex))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := VerifyBundleWithOptions(dir, VerifyOptions{Profile: evidencepkg.EvidenceTrustProfileTeam, AllowLegacyV4Receipts: true})
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("declared nonclassical profile fails closed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		doc := receipt(signedEffectID, sign(signedEffectID), keyHex)
		doc["signature_profile"] = "hybrid"
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), doc)
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})
}

func TestVerifyBundleReceiptV5RejectsAmbiguousRawJSON(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const effectID = "mcp_policy_decision/proof.read"
	document := map[string]any{
		"signature_version":   "receipt.v5",
		"receipt_id":          "rcpt-raw-v5",
		"decision_id":         "dec-raw-v5",
		"effect_id":           effectID,
		"status":              "DENY",
		"output_hash":         "sha256:out",
		"prev_hash":           "",
		"lamport_clock":       1,
		"args_hash":           "sha256:args",
		"verdict":             "DENY",
		"reason_code":         "POLICY:VIOLATION",
		"policy_hash":         "sha256:policy",
		"session_id":          "session-raw-v5",
		"signature_profile":   "classical",
		"signature_algorithm": "ed25519",
		"public_key_set":      map[string]any{"ed25519": hex.EncodeToString(pub)},
	}
	signV5 := func(lamport uint64) string {
		payload, err := canonicalize.InteroperableJCS(receiptV5DocumentEnvelope{
			SignatureVersion: "receipt.v5", ReceiptID: "rcpt-raw-v5", DecisionID: "dec-raw-v5",
			EffectID: effectID, Status: "DENY", OutputHash: "sha256:out", PrevHash: "",
			LamportClock: lamport, ArgsHash: "sha256:args", Verdict: "DENY", ReasonCode: "POLICY:VIOLATION",
			PolicyHash: "sha256:policy", SessionID: "session-raw-v5",
		})
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(ed25519.Sign(priv, payload))
	}
	signLegacy := func() string {
		payload := "rcpt-raw-v5:dec-raw-v5:" + effectID + ":DENY:sha256:out::1:sha256:args"
		return hex.EncodeToString(ed25519.Sign(priv, []byte(payload)))
	}
	encode := func(signature string) []byte {
		document["signature"] = signature
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	replace := func(raw []byte, old, replacement string) []byte {
		updated := strings.Replace(string(raw), old, replacement, 1)
		if updated == string(raw) {
			t.Fatalf("encoded receipt does not contain %q", old)
		}
		return []byte(updated)
	}
	verifyRaw := func(t *testing.T, raw []byte) (*VerifyReport, int, int) {
		t.Helper()
		dir := createValidBundleFixture(t)
		if err := os.WriteFile(filepath.Join(dir, "receipts", "receipt-001.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		sealVerifierFixture(t, dir, "raw-v5")
		report, err := VerifyBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		return report, report.SignatureValidCount - 1, report.SignatureTotalCount - 1 // without the seal
	}

	baselineSignature := signV5(1)
	baseline := encode(baselineSignature)
	baselineReport, baselineValid, baselineTotal := verifyRaw(t, baseline)
	if baselineValid != 1 || baselineTotal != 1 {
		t.Fatalf("baseline embedded signature count = %d/%d, want 1/1", baselineValid, baselineTotal)
	}
	assertCheck(t, baselineReport, "embedded_signature_trust", true)
	signatureMember := `"signature":"` + baselineSignature + `"`

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{name: "null_string", raw: replace(baseline, `"policy_hash":"sha256:policy"`, `"policy_hash":null`)},
		{name: "duplicate_signed_member", raw: replace(baseline, `"policy_hash":"sha256:policy"`, `"policy_hash":"sha256:policy","policy_hash":"sha256:policy"`)},
		{name: "null_lamport_signed_zero", raw: replace(encode(signV5(0)), `"lamport_clock":1`, `"lamport_clock":null`)},
		{name: "present_null_signature_version", raw: replace(encode(signLegacy()), `"signature_version":"receipt.v5"`, `"signature_version":null`)},
		{name: "null_signature", raw: replace(baseline, signatureMember, `"signature":null`)},
		{name: "duplicate_signature_last_null", raw: replace(baseline, signatureMember, signatureMember+`,"signature":null`)},
		{name: "receipt_v5_missing_signature", raw: replace(baseline, signatureMember+`,`, "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, valid, total := verifyRaw(t, tc.raw)
			if valid != 0 || total != 1 {
				t.Fatalf("malformed embedded signature count = %d/%d, want 0/1", valid, total)
			}
			assertEmbeddedSignatureTrustFails(t, report)
		})
	}
}

func TestVerifyBundleReceiptClassBindingMismatch(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)
	receipt := func(effectID, receiptType string) map[string]any {
		// Valid signature over the canonical payload: the receipt would verify
		// under either class path if dispatch trusted the unsigned type.
		payload := "exec-001:dec-001:" + effectID + ":APPLIED:sha256:out::1:sha256:args"
		return map[string]any{
			"type":                receiptType,
			"receipt_id":          "exec-001",
			"decision_id":         "dec-001",
			"effect_id":           effectID,
			"status":              "APPLIED",
			"output_hash":         "sha256:out",
			"prev_hash":           "",
			"lamport_clock":       1,
			"args_hash":           "sha256:args",
			"signature":           hex.EncodeToString(ed25519.Sign(priv, []byte(payload))),
			"signature_profile":   "classical",
			"signature_algorithm": "ed25519",
			"public_key_set":      map[string]any{"ed25519": keyHex},
		}
	}

	t.Run("unsigned type contradicting signed policy class is rejected", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"),
			receipt("mcp_policy_decision/proof.read", "mcp_governed_effect_execution"))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("unsigned type contradicting signed effect class is rejected", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"),
			receipt("mcp_governed_effect_execution/proof.local_write", "mcp_policy_decision"))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	t.Run("signed policy class with key set verifies without unsigned type", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		doc := receipt("mcp_policy_decision/proof.read", "")
		delete(doc, "type")
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), doc)
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := verifyLegacyDevLocalBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range report.Checks {
			if check.Name == "embedded_signature_trust" && !check.Pass {
				t.Fatalf("signed-class policy receipt should verify: %+v", check)
			}
		}
	})
}

func TestCheckPolicyDecisionHashesSignedBinding(t *testing.T) {
	writePolicyReceipt := func(t *testing.T, dir string, doc map[string]any) {
		t.Helper()
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), doc)
	}

	t.Run("signed binding passes", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writePolicyReceipt(t, dir, map[string]any{
			"receipt_id":    "rcpt-001",
			"decision_id":   "dec-001",
			"effect_id":     "mcp_policy_decision/proof.read",
			"status":        "DENY",
			"output_hash":   "sha256:out",
			"args_hash":     "sha256:args",
			"signature":     "abc123",
			"lamport_clock": 1,
		})
		result := checkPolicyDecisionHashes(dir)
		if !result.Pass {
			t.Fatalf("MCP policy receipt with signed binding should pass: %+v", result)
		}
	})

	t.Run("missing binding fields fail closed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writePolicyReceipt(t, dir, map[string]any{
			"receipt_id":    "rcpt-001",
			"decision_id":   "dec-001",
			"effect_id":     "mcp_policy_decision/proof.read",
			"status":        "DENY",
			"output_hash":   "sha256:out",
			"signature":     "abc123",
			"lamport_clock": 1,
		})
		result := checkPolicyDecisionHashes(dir)
		if result.Pass {
			t.Fatalf("MCP policy receipt without args_hash must fail: %+v", result)
		}
	})
}

func TestVerifyBundleWitnessSignatureTrust(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	receiptHash := sha256.Sum256([]byte("receipt-payload"))
	receiptHashHex := hex.EncodeToString(receiptHash[:])
	witnessSig := hex.EncodeToString(ed25519.Sign(priv, receiptHash[:]))
	receipt := func(sig string) map[string]any {
		return map[string]any{
			"receipt_id":    "rcpt-001",
			"decision_id":   "dec-001",
			"decision_hash": "sha256:abc123",
			"receipt_hash":  receiptHashHex,
			"status":        "APPLIED",
			"lamport_clock": 1,
			"witness_signatures": []any{
				map[string]any{"witness_id": "w1", "signature": sig},
			},
		}
	}

	t.Run("unconfigured witness keys are skipped, never auto-failed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(witnessSig))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := VerifyBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !report.Verified {
			t.Fatalf("unconfigured witness signatures must not fail the pack: %s", report.Summary)
		}
		for _, check := range report.Checks {
			if check.Name != "embedded_signature_trust" {
				continue
			}
			// Skipped is not verified: with no configured key nothing was
			// checked, so the check did not run and is not counted as passed.
			if check.Pass || check.Status != CheckNotRun {
				t.Fatalf("a skipped witness signature must be NOT_RUN, neither failed nor passed: %+v", check)
			}
		}
	})

	t.Run("configured witness key verifies valid signature", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(witnessSig))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := VerifyBundleWithOptions(dir, VerifyOptions{
			WitnessPublicKeysHex: map[string]string{"w1": hex.EncodeToString(pub)},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range report.Checks {
			if check.Name == "embedded_signature_trust" && !check.Pass {
				t.Fatalf("valid witness signature should verify against configured key: %+v", check)
			}
		}
	})

	t.Run("configured witness key fails tampered signature closed", func(t *testing.T) {
		dir := createValidBundleFixture(t)
		forged := hex.EncodeToString(ed25519.Sign(priv, []byte("tampered")))
		writeJSON(t, filepath.Join(dir, "receipts", "receipt-001.json"), receipt(forged))
		sealVerifierFixture(t, dir, "test-session-001")
		report, err := VerifyBundleWithOptions(dir, VerifyOptions{
			WitnessPublicKeysHex: map[string]string{"w1": hex.EncodeToString(pub)},
		})
		if err != nil {
			t.Fatal(err)
		}
		assertEmbeddedSignatureTrustFails(t, report)
	})

	baseline, err := json.Marshal(receipt(witnessSig))
	if err != nil {
		t.Fatal(err)
	}
	witnesses, err := json.Marshal(receipt(witnessSig)["witness_signatures"])
	if err != nil {
		t.Fatal(err)
	}
	signatureMember := `"signature":"` + witnessSig + `"`
	witnessesMember := `"witness_signatures":` + string(witnesses)
	for _, tc := range []struct {
		name string
		from string
		to   string
	}{
		{name: "configured null witness signature fails closed", from: signatureMember, to: `"signature":null`},
		{name: "configured duplicate witness signature fails closed", from: signatureMember, to: signatureMember + `,"signature":null`},
		{name: "duplicate witness collection fails closed", from: witnessesMember, to: witnessesMember + `,"witness_signatures":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(string(baseline), tc.from, tc.to, 1)
			if raw == string(baseline) {
				t.Fatalf("baseline receipt does not contain %q", tc.from)
			}
			dir := createValidBundleFixture(t)
			if err := os.WriteFile(filepath.Join(dir, "receipts", "receipt-001.json"), []byte(raw), 0o644); err != nil {
				t.Fatal(err)
			}
			sealVerifierFixture(t, dir, "test-session-001")
			opts := VerifyOptions{WitnessPublicKeysHex: map[string]string{"w1": hex.EncodeToString(pub)}}
			report, err := VerifyBundleWithOptions(dir, opts)
			if err != nil {
				t.Fatal(err)
			}
			if valid, total := report.SignatureValidCount, report.SignatureTotalCount; valid != 1 || total != 2 {
				t.Fatalf("signature count with the seal = %d/%d, want 1/2", valid, total)
			}
			assertEmbeddedSignatureTrustFails(t, report)
		})
	}
}

func assertEmbeddedSignatureTrustFails(t *testing.T, report *VerifyReport) {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == "embedded_signature_trust" {
			if check.Pass {
				t.Fatalf("embedded_signature_trust must fail closed: %+v", check)
			}
			return
		}
	}
	t.Fatal("embedded_signature_trust check missing from report")
}

func TestVerifyBundle_MissingManifest(t *testing.T) {
	dir := t.TempDir()

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Verified {
		t.Error("expected FAIL for missing manifest")
	}

	// Should fail on structure check
	found := false
	for _, c := range report.Checks {
		if c.Name == "structure" && !c.Pass {
			found = true
		}
	}
	if !found {
		t.Error("expected structure check to fail")
	}
}

func TestVerifyBundle_HashMismatch(t *testing.T) {
	dir := createValidBundleFixture(t)

	// Write a file
	os.WriteFile(filepath.Join(dir, "receipt.json"), []byte(`{"id":"r1"}`), 0o644)

	// Overwrite manifest with wrong hash
	manifest := map[string]any{
		"session_id":  "test-session-002",
		"version":     "1.0.0",
		"exported_at": "2026-01-01T00:00:00Z",
		"file_hashes": map[string]string{
			"receipt.json": "0000000000000000000000000000000000000000000000000000000000000000",
		},
	}
	writeJSON(t, filepath.Join(dir, "manifest.json"), manifest)

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Verified {
		t.Error("expected FAIL for hash mismatch")
	}

	hashFailed := false
	for _, c := range report.Checks {
		if c.Name == "hash:receipt.json" && !c.Pass {
			hashFailed = true
		}
	}
	if !hashFailed {
		t.Error("expected hash check to fail for receipt.json")
	}
}

func TestVerifyBundle_IndexHashMismatch(t *testing.T) {
	dir := createValidCanonicalBundleFixture(t)
	writeJSON(t, filepath.Join(dir, "00_INDEX.json"), map[string]any{
		"version": "1.0.0",
		"entries": []any{
			map[string]any{
				"path":   "01_SCORE.json",
				"sha256": "0000000000000000000000000000000000000000000000000000000000000000",
			},
		},
	})

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Verified {
		t.Fatal("expected FAIL for indexed hash mismatch")
	}
	found := false
	for _, c := range report.Checks {
		if c.Name == "index_integrity" && !c.Pass {
			found = true
		}
	}
	if !found {
		t.Fatal("expected index_integrity check to fail")
	}
}

func TestVerifyBundle_EUAIActProfileValidatesWhenPresent(t *testing.T) {
	dir := createValidCanonicalBundleFixture(t)
	writeJSON(t, filepath.Join(dir, "04_EXPORTS", "ai_act_profile.json"), map[string]any{
		"eu_ai_act_profile": map[string]any{
			"profile_id":                             "eu-ai-act:hr:1",
			"role_map":                               map[string]any{"deployer": "customer"},
			"risk_category":                          "high-risk Annex III employment",
			"relevant_articles":                      []string{"Article 9", "Article 14", "Article 26", "Article 27", "Article 49"},
			"high_risk_reasons":                      []string{"employment and worker management"},
			"provider_or_deployer_role":              "deployer",
			"risk_management_refs":                   []string{"risk:1"},
			"data_governance_refs":                   []string{"data:1"},
			"log_record_refs":                        []string{"logs:1"},
			"transparency_notice_refs":               []string{"instructions:1"},
			"human_oversight_refs":                   []string{"oversight:1"},
			"accuracy_robustness_cybersecurity_refs": []string{"security:1"},
			"fria_refs":                              []string{"fria:1"},
			"affected_person_notice_refs":            []string{"notice:1"},
			"registration_refs":                      []string{"registration:1"},
			"redaction_profile":                      "employment_minimized",
			"timeline_status":                        "FINAL",
			"redaction_metadata":                     map[string]string{"profile": "employment_minimized"},
		},
	})
	sealVerifierFixture(t, dir, "canonical-test")

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.Verified {
		t.Fatalf("expected PASS, got %s", report.Summary)
	}
	assertCheck(t, report, "eu_ai_act_profile", true)
}

func TestVerifyBundle_EUAIActProfileRejectsMissingRequiredRefs(t *testing.T) {
	dir := createValidCanonicalBundleFixture(t)
	writeJSON(t, filepath.Join(dir, "04_EXPORTS", "ai_act_profile.json"), map[string]any{
		"eu_ai_act_profile": map[string]any{
			"profile_id":                "eu-ai-act:hr:1",
			"role_map":                  map[string]any{"deployer": "customer"},
			"risk_category":             "high-risk Annex III employment",
			"relevant_articles":         []string{"Article 14"},
			"provider_or_deployer_role": "deployer",
			"redaction_profile":         "employment_minimized",
			"timeline_status":           "FINAL",
		},
	})
	sealVerifierFixture(t, dir, "canonical-test")

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Verified {
		t.Fatal("expected EU AI Act profile failure")
	}
	assertCheck(t, report, "eu_ai_act_profile", false)
}

func TestVerifyBundle_ValidWithHashes(t *testing.T) {
	dir := createValidBundleFixture(t)

	// Write a file and compute correct hash
	content := []byte(`{"id":"r1","type":"receipt"}`)
	os.WriteFile(filepath.Join(dir, "receipt.json"), content, 0o644)
	hash := sha256Hex(content)

	// Overwrite manifest with correct hash
	manifest := map[string]any{
		"session_id":  "test-session-003",
		"version":     "1.0.0",
		"exported_at": "2026-01-01T00:00:00Z",
		"file_hashes": map[string]string{
			"receipt.json": hash,
		},
	}
	writeJSON(t, filepath.Join(dir, "manifest.json"), manifest)
	sealVerifierFixture(t, dir, "test-session-001")

	report, err := VerifyBundle(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.Verified {
		t.Errorf("expected PASS, got FAIL: %s", report.Summary)
		for _, c := range report.Checks {
			if !c.Pass {
				t.Logf("  FAIL: %s — %s", c.Name, c.Reason)
			}
		}
	}
}

func TestVerifyBundle_MissingProofGraph(t *testing.T) {
	dir := t.TempDir()

	// Create manifest + index but no proofgraph
	writeJSON(t, filepath.Join(dir, "manifest.json"), map[string]any{"session_id": "s1", "version": "1.0.0"})
	writeJSON(t, filepath.Join(dir, "00_INDEX.json"), map[string]any{"version": "1.0.0"})

	// Create receipts so only proofgraph is missing
	receiptsDir := filepath.Join(dir, "receipts")
	os.MkdirAll(receiptsDir, 0o755)
	writeJSON(t, filepath.Join(receiptsDir, "r1.json"), map[string]any{"decision_hash": "sha256:abc"})

	report, _ := VerifyBundle(dir)
	if report.Verified {
		t.Error("expected FAIL for missing proof graph")
	}

	chainFailed := false
	for _, c := range report.Checks {
		if c.Name == "chain_integrity" && !c.Pass {
			chainFailed = true
		}
	}
	if !chainFailed {
		t.Error("expected chain_integrity check to fail")
	}
}

func TestVerifyBundle_MissingReceipts(t *testing.T) {
	dir := t.TempDir()

	// Create manifest + index + proofgraph but no receipts
	writeJSON(t, filepath.Join(dir, "manifest.json"), map[string]any{"session_id": "s1", "version": "1.0.0"})
	writeJSON(t, filepath.Join(dir, "00_INDEX.json"), map[string]any{"version": "1.0.0"})
	writeJSON(t, filepath.Join(dir, "proofgraph.json"), map[string]any{"nodes": []any{}})

	report, _ := VerifyBundle(dir)
	if report.Verified {
		t.Error("expected FAIL for missing receipts")
	}

	lamportFailed := false
	for _, c := range report.Checks {
		if c.Name == "lamport_monotonicity" && !c.Pass {
			lamportFailed = true
		}
	}
	if !lamportFailed {
		t.Error("expected lamport_monotonicity check to fail")
	}
}

func TestVerifyBundle_JSONOutput(t *testing.T) {
	dir := createValidBundleFixture(t)

	report, _ := VerifyBundle(dir)

	// Ensure the report serializes cleanly
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("cannot marshal report: %v", err)
	}
	if len(data) == 0 {
		t.Error("empty JSON output")
	}

	// Roundtrip
	var rt VerifyReport
	if err := json.Unmarshal(data, &rt); err != nil {
		t.Fatalf("cannot unmarshal report: %v", err)
	}
	if rt.Bundle != dir {
		t.Errorf("bundle mismatch after roundtrip")
	}
}

func TestVerifyBundle_GoldenFixtureRoots(t *testing.T) {
	fixtureDir := filepath.Join("..", "..", "..", "fixtures", "minimal")
	expectedPath := filepath.Join(fixtureDir, "EXPECTED.json")

	var expected struct {
		BundleRoot string `json:"bundle_root"`
		MerkleRoot string `json:"merkle_root"`
	}
	expectedData, err := os.ReadFile(expectedPath)
	if err != nil {
		t.Fatalf("read expected roots: %v", err)
	}
	if err := json.Unmarshal(expectedData, &expected); err != nil {
		t.Fatalf("parse expected roots: %v", err)
	}

	report, err := VerifyBundle(fixtureDir)
	if err != nil {
		t.Fatalf("verify bundle: %v", err)
	}
	if report.Roots.ManifestRootHash != expected.BundleRoot {
		t.Fatalf("manifest root mismatch: expected %s, got %s", expected.BundleRoot, report.Roots.ManifestRootHash)
	}
	if report.Roots.MerkleRoot != expected.MerkleRoot {
		t.Fatalf("merkle root mismatch: expected %s, got %s", expected.MerkleRoot, report.Roots.MerkleRoot)
	}
	if report.Roots.EntryCount != 2 {
		t.Fatalf("entry count mismatch: expected 2, got %d", report.Roots.EntryCount)
	}
}

func TestCheckConnectorEvidenceAcceptsTinyFishProofRecord(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "connector_evidence.json"), map[string]any{
		"records": []map[string]any{
			{
				"connector_id":            "tinyfish-web-v1",
				"connector_contract_hash": "sha256:contract",
				"policy_hash":             "sha256:policy",
				"request_hash":            "sha256:request",
				"response_hash":           "sha256:response",
				"source_url_hashes":       []string{"sha256:url-1", "sha256:url-2"},
				"receipt_ref":             "receipt://tinyfish/rcpt-1",
				"evidence_pack_ref":       "evidencepack://pack-1",
				"sample_only":             false,
				"production":              true,
			},
		},
	})

	check := checkConnectorEvidence(dir)
	if !check.Pass {
		t.Fatalf("expected connector evidence to pass, got %s", check.Reason)
	}
}

func TestCheckConnectorEvidenceRejectsSampleOnlyProductionPromotion(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "connector_evidence.json"), map[string]any{
		"connector_id":            "tinyfish-web-v1",
		"connector_contract_hash": "sha256:contract",
		"policy_hash":             "sha256:policy",
		"request_hash":            "sha256:request",
		"error_hash":              "sha256:error",
		"source_url_hashes":       []string{"sha256:url-1"},
		"receipt_ref":             "receipt://tinyfish/rcpt-1",
		"evidence_pack_ref":       "evidencepack://pack-1",
		"fixture_id":              "tinyfish-search-sample",
		"sample_only":             true,
		"production":              true,
	})

	check := checkConnectorEvidence(dir)
	if check.Pass {
		t.Fatal("expected sample_only production connector evidence to fail")
	}
	if !strings.Contains(check.Reason, "sample_only_production_exclusion") {
		t.Fatalf("expected sample_only rejection, got %s", check.Reason)
	}
}

func TestCheckConnectorEvidenceRejectsMissingSourceHashes(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "connector_evidence.json"), map[string]any{
		"connector_contract_hash": "sha256:contract",
		"policy_hash":             "sha256:policy",
		"request_hash":            "sha256:request",
		"response_hash":           "sha256:response",
		"receipt_ref":             "receipt://tinyfish/rcpt-1",
		"evidence_pack_ref":       "evidencepack://pack-1",
	})

	check := checkConnectorEvidence(dir)
	if check.Pass {
		t.Fatal("expected missing source_url_hashes to fail")
	}
	if !strings.Contains(check.Reason, "source_url_hashes") {
		t.Fatalf("expected source hash failure, got %s", check.Reason)
	}
}

func assertCheck(t *testing.T, report *VerifyReport, name string, pass bool) {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == name {
			if check.Pass != pass {
				t.Fatalf("check %s pass = %v, want %v; reason=%s", name, check.Pass, pass, check.Reason)
			}
			return
		}
	}
	t.Fatalf("check %s not found in %#v", name, report.Checks)
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
