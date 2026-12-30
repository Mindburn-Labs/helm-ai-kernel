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
	"runtime"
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

	// A record of a call of a coding agent, as the hook signed it, and changed.
	journal, err := os.ReadFile(filepath.Join("..", "..", "pkg", "workstation", "testdata", "call_records.v1.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	line, _, _ := strings.Cut(string(journal), "\n")
	call := `{"payload":"e30=",` + strings.TrimPrefix(line, "{")
	call = strings.Replace(call, line[strings.Index(line, `"payload":`):strings.Index(line, `"signatures":`)], "", 1)
	if !json.Valid([]byte(call)) || strings.Count(call, `"payload":`) != 1 {
		t.Fatalf("the record was not changed as meant: %s", call)
	}

	var indented bytes.Buffer
	if err := json.Indent(&indented, []byte(line), "", "  "); err != nil {
		t.Fatal(err)
	}
	record := indented.String()

	const receipts, attestations = "02_PROOFGRAPH/receipts/", "07_ATTESTATIONS/"
	const inToto = `{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"","sig":"AA=="}]}`
	slsa := strings.Replace(inToto, "vnd.in-toto+json", "vnd.slsa.provenance+json", 1)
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
		"a changed record of a call":                           {attestations + "calls.ndjson", call, false},
		"a changed record of a call in an array":               {attestations + "calls.json", "[" + call + "]", false},
		"a changed record of a call inside a genuine receipt":  {receipts + "a.json", with(`"call":` + call), false},
		"a payload type beside a genuine receipt's members":    {receipts + "a.json", with(`"PayloadType":"x"`), false},
		"a record of calls as the hook wrote it":               {attestations + "calls.ndjson", string(journal), false},
		"a record of a call without an extension":              {attestations + "calls", line, false},
		"a record of calls without an extension":               {attestations + "calls", string(journal), false},
		"a record of a call as .dsse":                          {attestations + "calls.dsse", call, false},
		"a record of a call as .txt":                           {attestations + "calls.txt", call, false},
		"a record of a call as provenance.dsse":                {attestations + "provenance.dsse", line, false},
		"a record of a call as provenance.json.bak":            {attestations + "provenance.json.bak", line, false},
		"an indented record of a call after a note":            {attestations + "a.txt", "a note\n" + record, false},
		"an indented record of a call in Markdown":             {attestations + "a.md", "# Call\n\n```json\n" + record + "\n```\n", false},
		"an indented record of a call in YAML":                 {attestations + "a.yaml", "---\n" + record, false},
		"an indented record of a call after a comment":         {attestations + "a.jsonc", "// one call\n" + record, false},
		"a record of a call after a time":                      {attestations + "a.log", "2026-12-30T00:00:00Z " + line + "\n", false},
		"a record of a call as an event":                       {attestations + "a.txt", "data: " + line + "\n\n", false},
		"a record of a call after JSON and text":               {attestations + "a.txt", `{"a":1} x ` + line, false},
		"a record of a call between CR line ends":              {attestations + "a", "a note\r" + line + "\r", false},
		"a record of a call after two byte order marks":        {attestations + "a", "\xef\xbb\xbf\xef\xbb\xbf" + line, false},
		"a record of a call after a note and a mark":           {attestations + "a", "a note\n\xef\xbb\xbf" + line, false},
		"a record of a call after a NUL":                       {attestations + "a", "\x00" + line, false},
		"a record of a call after a record separator":          {attestations + "a", "\x1e" + line + "\n", false},
		"a record of a call with a comma at its end":           {attestations + "a.json5", strings.TrimSuffix(line, "}") + ",}", false},
		"a text that quotes both members":                      {attestations + "b.txt", `An envelope has "payloadType": and "signatures": members.`, false},
		"a text that quotes one member":                        {attestations + "b.txt", `An envelope has a "payloadType": and signatures.`, true},
		"a table with a path in it":                            {attestations + "scan.csv", `C:\users,ci` + "\n" + strings.Repeat("a,b,c,d,e\n", 280_000), true},
		"a coloured log with paths in it":                      {attestations + "build.log", strings.Repeat("[12:00:00] \x1b[32mok\x1b[0m built C:\\users\\ci\n", 100), true},
		"a log line that writes a member twice":                {attestations + "app.log", `{"level":"info","msg":"caf\u00e9","level":"info"}` + "\n", true},
		"a log line in Latin-1":                                {attestations + "app.log", "{\"msg\":\"caf\xe9 \\u00e9\"}\n", true},
		"a provenance.intoto that is not JSON":                 {attestations + "provenance.intoto", "none", true},
		"JSON of another kind in a text file":                  {attestations + "b.txt", `{"commit":"c","commit":"d"}`, true},
		"build provenance":                                     {attestations + "provenance.json", inToto, true},
		"build provenance of the SLSA type":                    {attestations + "provenance.json", slsa, true},
		"build provenance on lines":                            {attestations + "provenance.jsonl", inToto + "\n" + slsa + "\n", true},
		"build provenance in a bundle":                         {attestations + "provenance.json", `{"dsseEnvelope":` + inToto + `}`, true},
		"build provenance as .intoto":                          {attestations + "provenance.intoto", inToto, true},
		"a record of a call named as provenance":               {attestations + "provenance.json", line, false},
		"a record of a call named as .intoto":                  {attestations + "provenance.intoto", line, false},
		"a record of a call beside provenance":                 {attestations + "provenance.jsonl", inToto + "\n" + line + "\n", false},
		"a record of a call in a bundle":                       {attestations + "provenance.json", `{"dsseEnvelope":` + line + `}`, false},
		"provenance under another name":                        {attestations + "build.json", inToto, false},
		"provenance in another letter case":                    {attestations + "Provenance.json", inToto, false},
		"provenance among the receipts":                        {receipts + "provenance.json", inToto, false},
		"provenance of a type that is no string":               {attestations + "provenance.json", strings.Replace(inToto, `"application/vnd.in-toto+json"`, "1", 1), false},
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
			if strings.Contains(name, "record of ") {
				// Both name the file and the command that checks such a record.
				route, _ := json.Marshal(answer["errors"])
				for _, want := range []string{tc.file, "workstation verify-calls"} {
					if !strings.Contains(string(route), want) || !strings.Contains(stdout.String(), want) {
						t.Errorf("the refusals are %s and %s, want both to say %q", route, stdout.String(), want)
					}
				}
			}
			if strings.HasPrefix(name, "build provenance") {
				// Both name the file and say that nobody checked its signature.
				route, _ := json.Marshal(answer["checks_run"])
				if !strings.Contains(string(route), "is not checked by this route: "+tc.file) || !strings.Contains(stdout.String(), "not checked by `verify`: "+tc.file) {
					t.Errorf("the answers are %s and %s, want both to name %s as not checked", route, stdout.String(), tc.file)
				}
			}
			if command := code == 0; command != tc.verified {
				t.Errorf("verify exits %d, want verified = %v: %s%s", code, tc.verified, stdout.String(), stderr.String())
			}
		})
	}
}

// TestAttestationsAreSearchedInLittleMemory: the route is public, and a request of
// a few KB can hold 31 MiB of an attestation. Neither the route nor `verify` spends
// more on one without an envelope than reading the bundle takes.
func TestAttestationsAreSearchedInLittleMemory(t *testing.T) {
	signer, err := helmcrypto.NewEd25519SignerFromSeed(bytes.Repeat([]byte{0x64}, ed25519.SeedSize), "runtime-signer")
	if err != nil {
		t.Fatal(err)
	}
	svc := &Services{ReceiptSigner: signer}
	mux := http.NewServeMux()
	registerContractRoutes(mux, svc)
	t.Setenv("HELM_EVIDENCE_TRUSTED_PUBLIC_KEY_HEX", signer.PublicKey())
	receipt := newEvidenceVerifyTestReceipt("deny-1", "sess-a", 1, "")
	receipt.Status, receipt.Verdict, receipt.DecisionHash = "DENIED", "DENY", "sha256:decision"
	if err := signer.SignReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	genuine, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}

	const size, limit = 31 << 20, 200 << 20
	// The race detector makes the same work allocate more.
	over := func(got uint64) bool { return !raceEnabled && got > limit }
	allocated := func(run func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		run()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	for name, data := range map[string]string{
		"empty lines":                 `\u` + strings.Repeat("\n", size),
		"nearly a million lines of [": `\u` + strings.Repeat("\n[", 999_990),
		"one long string":             `{"\u0061":"` + strings.Repeat("x", size) + `"}`,
		"a member and white space":    `"payloadType"` + strings.Repeat(" ", size),
		"quotes":                      strings.Repeat(`"`, size),
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string][]byte{"02_PROOFGRAPH/receipts/a.json": genuine, "07_ATTESTATIONS/a.txt": []byte(data)}
			bundle := sealedEvidenceBundleOfFiles(t, svc, "sess-a", files, []*contracts.Receipt{receipt})
			pack := sealedPackOfFiles(t, svc, files)

			var answer map[string]any
			if got := allocated(func() { answer = postEvidenceVerification(t, mux, "/api/v1/evidence/verify", bundle) }); over(got) {
				t.Errorf("the route allocates %d MiB for a request of %d KiB, want at most %d", got>>20, len(bundle)>>10, limit>>20)
			}
			if answer["outcome"] != "VERIFIED" {
				t.Errorf("the route answers %+v, want VERIFIED", answer)
			}
			var code int
			var stdout bytes.Buffer
			if got := allocated(func() { code = runVerifyCmd([]string{"--bundle", pack, "--profile", "dev-local"}, &stdout, &stdout) }); over(got) {
				t.Errorf("verify allocates %d MiB, want at most %d", got>>20, limit>>20)
			}
			if code != 0 {
				t.Errorf("verify exits %d: %s", code, stdout.String())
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
