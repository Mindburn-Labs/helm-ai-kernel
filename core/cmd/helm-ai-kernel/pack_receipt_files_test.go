package main

// quantum_posture: these tests sign receipts and seals with classical Ed25519
// only.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	helmcrypto "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/crypto"
	evidencepkg "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/evidence"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/verifier"
)

func writePackFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// receiptFilePlaces are the places a pack can hold a receipt beside
// receipts/a.json.
var receiptFilePlaces = []string{"receipts/b.json", "receipts/b.JSON", "receipts/b.txt", "receipts/b", "receipts/sub/b.json", "02_PROOFGRAPH/receipts/b.json"}

// TestRequireTEEReadsEveryReceiptOfThePack: --require-tee checks every receipt
// file. When it cannot list them, that is the one failure it reports.
func TestRequireTEEReadsEveryReceiptOfThePack(t *testing.T) {
	const attested = `{"receipt_id":"a","tee_attestation":{"platform":"tdx"}}`
	failures := func(files map[string]string) (reasons []string) {
		for _, result := range checkTEEAttestations(writePackFiles(t, files), "any") {
			if !result.Pass {
				reasons = append(reasons, result.Reason)
			}
		}
		return reasons
	}
	for _, file := range receiptFilePlaces {
		if got := failures(map[string]string{"receipts/a.json": attested, file: attested}); len(got) != 0 {
			t.Errorf("%s: attested receipts were refused: %v", file, got)
		}
		for _, data := range []string{`{"receipt_id":"b"}`, `[{"receipt_id":"b"}]`} {
			got := failures(map[string]string{"receipts/a.json": attested, file: data})
			if len(got) != 1 || !strings.Contains(got[0], file) {
				t.Errorf("%s holding %s: want one failure that names it, got %v", file, data, got)
			}
		}
	}
	if got := failures(map[string]string{"receipts/note.txt": "none"}); len(got) != 1 || !strings.Contains(got[0], "no receipts found") {
		t.Errorf("a pack without a receipt: want one failure that says so, got %v", got)
	}
	unreadable := writePackFiles(t, map[string]string{"receipts/a.json": attested})
	if err := os.Chmod(filepath.Join(unreadable, "receipts", "a.json"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(unreadable, "receipts", "a.json")); err != nil {
		if got := checkTEEAttestations(unreadable, "any"); len(got) != 1 || !strings.Contains(got[0].Reason, "cannot read receipts/a.json") {
			t.Errorf("one receipt that cannot be read: want one failure that says so, got %+v", got)
		}
	}
	tooLarge := map[string]string{"receipts/a.json": "[" + strings.Repeat("1,", verifier.MaxSignedFileValues) + "1]"}
	if got := failures(tooLarge); len(got) != 1 || !strings.Contains(got[0], "the limit is 1000000; export a narrower session") {
		t.Errorf("past the size limit: want one failure that names the limit and the next step, got %v", got)
	}
}

// TestCorrelateHostReadsEveryReceiptOfThePack: correlate-host reads every
// receipt file, and names one it refuses and the reason.
func TestCorrelateHostReadsEveryReceiptOfThePack(t *testing.T) {
	for _, file := range receiptFilePlaces {
		receipts, err := loadHELMReceipts(writePackFiles(t, map[string]string{"receipts/a.json": `{"receipt_id":"a"}`, file: `{"receipt_id":"b"}`}))
		if err != nil {
			t.Fatal(err)
		}
		if len(receipts) != 2 {
			t.Errorf("%s: read %d receipts, want 2", file, len(receipts))
		}
	}
	for data, reason := range map[string]string{
		`[{"receipt_id":"b"}]`:                                 "",
		`{"receipt_id":7}`:                                     "",
		`{"receipt_id":"b","verdict":5}`:                       "",
		`{"receipts":[{"receipt_id":"b"}]}`:                    "holds a receipt inside another object",
		`{"receipt":{"receipt_id":"b"}}`:                       "has no receipt_id",
		`{"signature_version":"receipt.v5","verdict":"ALLOW"}`: "has no receipt_id",
	} {
		receipts, err := loadHELMReceipts(writePackFiles(t, map[string]string{"receipts/a.json": `{"receipt_id":"a"}`, "receipts/b.json": data}))
		if err == nil || !strings.Contains(err.Error(), "receipts/b.json") || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: read as %d receipts with error %v, want an error that names the file and says %q", data, len(receipts), err, reason)
		}
	}
	if receipts, err := loadHELMReceipts(writePackFiles(t, map[string]string{"manifest.json": "{}"})); err != nil || len(receipts) != 0 {
		t.Errorf("a pack without receipts: %d receipts, %v", len(receipts), err)
	}
}

// TestEvidenceRouteAndVerifyAgreeOnTheReceiptsOfAPack sends the same receipt and
// attestation files to POST /api/v1/evidence/verify and to `helm-ai-kernel
// verify`, each sealed the way it expects and with one key trusted. Both give
// the same verdict.
func TestEvidenceRouteAndVerifyAgreeOnTheReceiptsOfAPack(t *testing.T) {
	signer, err := helmcrypto.NewEd25519SignerFromSeed(bytes.Repeat([]byte{0x62}, ed25519.SeedSize), "runtime-signer")
	if err != nil {
		t.Fatal(err)
	}
	svc := &Services{ReceiptSigner: signer}
	mux := http.NewServeMux()
	registerContractRoutes(mux, svc)
	t.Setenv("HELM_EVIDENCE_TRUSTED_PUBLIC_KEY_HEX", signer.PublicKey())
	t.Setenv("HELM_ALLOW_SELF_ATTESTED_EVIDENCE", "")

	denial := newEvidenceVerifyTestReceipt("deny-1", "sess-a", 1, "")
	denial.Status, denial.Verdict, denial.ReasonCode = "DENIED", "DENY", "MANDATE_LIMIT_EXCEEDED"
	denial.DecisionHash = "sha256:decision" // policy_decision_hashes of verify wants one
	if err := signer.SignReceipt(denial); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(denial)
	if err != nil {
		t.Fatal(err)
	}
	genuine := string(data)
	forged := strings.Replace(genuine, `"verdict":"DENY"`, `"verdict":"ALLOW"`, 1)
	with := func(member string) string { return strings.Replace(genuine, "{", "{"+member+",", 1) }
	if forged == genuine {
		t.Fatal("the receipt has no verdict to forge; the cases prove nothing")
	}

	const receipts, attestations = "02_PROOFGRAPH/receipts/", "07_ATTESTATIONS/"
	for name, tc := range map[string]struct {
		file, data string
		verified   bool
	}{
		"a genuine receipt":                                    {receipts + "a.json", genuine, true},
		"a genuine receipt inside it":                          {receipts + "a.json", with(`"copy":` + genuine), true},
		"an organization attestation in it":                    {receipts + "a.json", with(`"organization_runtime_decision_attestation":{"receipt_id":"deny-1","signature":"another kind"}`), true},
		"a genuine receipt as an attestation":                  {attestations + "b.json", genuine, true},
		"genuine receipts in an attestation":                   {attestations + "b.json", `{"receipts":[` + genuine + `,` + genuine + `]}`, true},
		"an attestation with no signature":                     {attestations + "b.json", `{"commit":"c"}`, true},
		"an attestation with witnesses only":                   {attestations + "b.json", `{"receipt_id":"w","witness_signatures":[]}`, true},
		"a text file":                                          {attestations + "b.txt", "not JSON", true},
		"a forged receipt":                                     {receipts + "a.json", forged, false},
		"a forged receipt inside a genuine one":                {receipts + "a.json", with(`"receipt":` + forged), false},
		"a forged receipt in the metadata of a genuine one":    {receipts + "a.json", with(`"metadata":{"receipts":[` + forged + `]}`), false},
		"a forged receipt for the attestation":                 {receipts + "a.json", with(`"organization_runtime_decision_attestation":` + forged), false},
		"a verdict in another letter case":                     {receipts + "a.json", with(`"Verdict":"ALLOW"`), false},
		"a bundle":                                             {receipts + "a.json", `{"receipts":[` + forged + `]}`, false},
		"a forged receipt under another name":                  {receipts + "b.txt", forged, false},
		"a bad signature on the one line of a .jsonl file":     {receipts + "b.jsonl", `{"verdict":"ALLOW","signature":"00"}` + "\n", false},
		"a forged attestation":                                 {attestations + "b.json", forged, false},
		"a forged receipt in an attestation":                   {attestations + "b.JSON", `[{"receipt":` + forged + `}]`, false},
		"a forged receipt on a line of an attestation":         {attestations + "b.jsonl", genuine + "\n" + forged + "\n", false},
		"a genuine receipt and just under a million values":    {attestations + "b.json", "[" + strings.Repeat("1,", verifier.MaxSignedFileValues-1000) + "1]", true},
		"a genuine receipt and a million values":               {attestations + "b.json", "[" + strings.Repeat("1,", verifier.MaxSignedFileValues) + "1]", false},
		"a signature profile that is not a string":             {attestations + "b.json", strings.Replace(genuine, `"signature_profile":"classical"`, `"signature_profile":["x"]`, 1), false},
		"a signature in another letter case":                   {attestations + "b.json", strings.ReplaceAll(forged, `"signature`, `"Signature`), false},
		"an attestation that is not JSON":                      {attestations + "b.json", "\x00" + forged, false},
		"an attestation with an empty signature":               {attestations + "b.json", `{"receipt_id":"x","verdict":"ALLOW","signature":""}`, false},
		"a receipt with a null signature inside a genuine one": {receipts + "a.json", with(`"receipt":{"receipt_id":"x","verdict":"ALLOW","signature":null}`), false},
		"a witnessed attestation of another profile":           {attestations + "b.json", `{"receipt_id":"w","signature_profile":"hybrid","witness_signatures":[]}`, false},
		"an attestation with a signature of another kind":      {attestations + "b.json", `{"keyid":"k","signature":"s"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string][]byte{receipts + "a.json": []byte(genuine)}
			files[tc.file] = []byte(tc.data)

			answer := postEvidenceVerification(t, mux, "/api/v1/evidence/verify", sealedEvidenceBundleOfFiles(t, svc, "sess-a", files, []*contracts.Receipt{denial}))
			var stdout, stderr bytes.Buffer
			code := runVerifyCmd([]string{"--bundle", sealedPackOfFiles(t, svc, files), "--profile", "dev-local"}, &stdout, &stderr)

			if route := answer["outcome"] == "VERIFIED"; route != tc.verified {
				t.Errorf("the route answers %v, want verified = %v: %+v", answer["outcome"], tc.verified, answer)
			}
			if strings.HasSuffix(name, "and a million values") {
				// Both say how much there is and what the limit is.
				const want = "JSON values, and the limit is 1000000"
				if route, _ := json.Marshal(answer["errors"]); !strings.Contains(string(route), want) || !strings.Contains(stdout.String(), want) {
					t.Errorf("the refusals are %s and %s, want both to say %q", route, stdout.String(), want)
				}
			}
			if command := code == 0; command != tc.verified {
				t.Errorf("verify exits %d, want verified = %v: %s%s", code, tc.verified, stdout.String(), stderr.String())
			}
		})
	}
}

// TestEvidenceRouteBoundsTheReceiptsInsideABundle: the route is public, and a
// bundle of a few KB can hold a million signed objects, or one receipt inside
// another 60 times.
func TestEvidenceRouteBoundsTheReceiptsInsideABundle(t *testing.T) {
	signer, err := helmcrypto.NewEd25519SignerFromSeed(bytes.Repeat([]byte{0x63}, ed25519.SeedSize), "runtime-signer")
	if err != nil {
		t.Fatal(err)
	}
	svc := &Services{ReceiptSigner: signer}
	receipt := newEvidenceVerifyTestReceipt("r1", "sess-a", 1, "")
	if err := signer.SignReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	genuine, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	check := func(files map[string][]byte) evidenceVerification {
		result := evidenceVerification{}
		bundle := &evidenceBundle{Files: files}
		checkEvidenceReceiptSignatures(&result, bundle, []*contracts.Receipt{receipt}, svc)
		return result
	}
	copies := func(n int, object string) map[string][]byte {
		return map[string][]byte{"07_ATTESTATIONS/b.json": []byte("[" + strings.Repeat(object+",", n-1) + object + "]")}
	}
	const unsigned = `{"receipt_id":"x","signature":""}`

	if got := check(copies(maxEmbeddedEvidenceReceipts+1, unsigned)); got.ChecksRun[0].Status != "FAILED" || len(got.Errors) != 1 ||
		!strings.Contains(got.ChecksRun[0].Detail, "too many signed objects to check") || !strings.Contains(got.Errors[0], "holds 10001 signed objects") {
		t.Errorf("past the limit the check answers %+v with errors %q, want FAILED with one that says there are too many", got.ChecksRun, got.Errors)
	}
	if got := check(copies(maxListedEvidenceErrors+5, unsigned)); got.ChecksRun[0].Status != "FAILED" || len(got.Errors) != maxListedEvidenceErrors+1 ||
		got.Errors[maxListedEvidenceErrors] != "5 more receipts are not listed" {
		t.Errorf("%d failures are listed as %d errors, the last %q", maxListedEvidenceErrors+5, len(got.Errors), got.Errors[len(got.Errors)-1])
	}
	if got := check(map[string][]byte{"receipts/r1.jsonl": append(genuine, '\n')}); got.ChecksRun[0].Status != "VERIFIED" ||
		!strings.HasPrefix(got.ChecksRun[0].Detail, "all 1 receipt ") {
		t.Errorf("a receipt in a .jsonl file is counted as %+v", got.ChecksRun)
	}

	parsed, err := receiptOfDocument(map[string]any{
		"receipt_id": "outer", "metadata": map[string]any{"receipt": "inner"},
		"public_key_set": map[string]any{"ed25519": "00"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Metadata != nil || parsed.PublicKeySet["ed25519"] != "00" {
		t.Errorf("parsing a receipt writes what is inside it again, or loses its keys: %+v", parsed)
	}
	for name, document := range map[string]map[string]any{
		"a key set with an object in it":     {"receipt_id": "x", "public_key_set": map[string]any{"ed25519": map[string]any{}}},
		"an object in another letter case":   {"receipt_id": "x", "Metadata": map[string]any{}},
		"an array in place of the signature": {"receipt_id": "x", "signature_version": []any{}},
	} {
		if _, err := receiptOfDocument(document); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

// sealedPackOfFiles writes a pack in the layout `verify` expects around files,
// sealed by the runtime key.
func sealedPackOfFiles(t *testing.T, svc *Services, files map[string][]byte) string {
	t.Helper()
	all := map[string]string{"01_SCORE.json": `{"pass":true}`}
	for name, data := range files {
		all[name] = string(data)
	}
	entries := []map[string]string{}
	for name, data := range all {
		sum := sha256.Sum256([]byte(data))
		entries = append(entries, map[string]string{"path": name, "sha256": hex.EncodeToString(sum[:])})
	}
	index, err := json.Marshal(map[string]any{"version": "1.0.0", "entries": entries})
	if err != nil {
		t.Fatal(err)
	}
	all["00_INDEX.json"] = string(index)
	dir := writePackFiles(t, all)
	for _, name := range []string{"02_PROOFGRAPH", "03_TELEMETRY", "04_EXPORTS", "05_DIFFS", "06_LOGS", "07_ATTESTATIONS", "08_TAPES", "09_SCHEMAS", "12_REPORTS"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	sealSigner, _, err := trustedEvidenceBundleSealSigner(svc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidencepkg.SealEvidencePack(context.Background(), dir, evidencepkg.SealEvidencePackOptions{
		PackID: "pack", Profile: evidencepkg.EvidenceTrustProfileDevLocal, Signer: sealSigner,
	}); err != nil {
		t.Fatal(err)
	}
	return dir
}
