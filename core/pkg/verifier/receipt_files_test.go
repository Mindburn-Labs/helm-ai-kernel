package verifier

// quantum_posture: these tests sign receipts with classical Ed25519 only.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/verifier/packfs"
)

// receiptFilesFixture is a genuine two-receipt chain, and a receipt whose
// verdict was edited after it was signed.
type receiptFilesFixture struct{ first, second, forged []byte }

func newReceiptFilesFixture(t *testing.T) receiptFilesFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)
	t.Setenv("HELM_EVIDENCE_TRUSTED_PUBLIC_KEY_HEX", keyHex)
	first := teamPackReceipt(t, priv, keyHex, "r1", 1, "", "DENY")
	forged := bytes.Replace(teamPackReceipt(t, priv, keyHex, "r9", 1, "", "DENY"), []byte(`"verdict":"DENY"`), []byte(`"verdict":"ALLOW"`), 1)
	return receiptFilesFixture{first, teamPackReceipt(t, priv, keyHex, "r2", 2, teamPackChainHash(t, first), "ALLOW"), forged}
}

// withMember returns a JSON object with a member added in front.
func withMember(object []byte, member string) []byte {
	return []byte(strings.Replace(string(object), "{", "{"+member+",", 1))
}

// otherCase spells the members that declare a signature in another letter case.
func otherCase(receipt []byte) []byte {
	return []byte(strings.NewReplacer(`"signature"`, `"Signature"`, `"signature_version"`, `"Signature_version"`).Replace(string(receipt)))
}

// withoutID drops the receipt_id of the fixture's forged receipt.
func withoutID(receipt []byte) []byte {
	return []byte(strings.Replace(string(receipt), `"receipt_id":"r9",`, "", 1))
}

func utf16LE(text []byte) []byte {
	out := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(string(text))) {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

// TestForgedReceiptIsFoundWhereverThePackHoldsIt: a forged receipt fails its
// pack in every place and shape a pack can hold one.
func TestForgedReceiptIsFoundWhereverThePackHoldsIt(t *testing.T) {
	fx := newReceiptFilesFixture(t)
	if report := verifyTeamPackFiles(t, map[string][]byte{"receipts/r1.json": fx.first}); !report.Verified {
		t.Fatalf("the genuine pack does not verify; the cases prove nothing: %+v", report.Checks)
	}
	list := func(items ...[]byte) []byte { return []byte("[" + string(bytes.Join(items, []byte(","))) + "]") }
	for name, tc := range map[string]struct {
		file string
		data []byte
	}{
		"beside the genuine receipt":                                         {"receipts/r9.json", fx.forged},
		"in the other receipts directory":                                    {"02_PROOFGRAPH/receipts/r9.json", fx.forged},
		"in a subdirectory":                                                  {"receipts/sub/r9.json", fx.forged},
		"in a subdirectory of the other":                                     {"02_PROOFGRAPH/receipts/a/b/r9.json", fx.forged},
		"upper-case extension":                                               {"receipts/r9.JSON", fx.forged},
		"mixed-case extension in the other":                                  {"02_PROOFGRAPH/receipts/r9.Json", fx.forged},
		"directory in another letter case":                                   {"02_proofgraph/Receipts/r9.json", fx.forged},
		"in a bundle":                                                        {"receipts/r9.json", []byte(`{"receipts":` + string(list(fx.forged)) + `}`)},
		"attestation":                                                        {"07_ATTESTATIONS/r9.json", fx.forged},
		"attestation, upper-case extension":                                  {"07_ATTESTATIONS/r9.JSON", fx.forged},
		"attestation, directory in another case":                             {"07_Attestations/r9.json", fx.forged},
		"attestation, array":                                                 {"07_ATTESTATIONS/r9.json", list(fx.first, fx.forged)},
		"attestation, array after a scalar":                                  {"07_ATTESTATIONS/r9.json", list([]byte(`"note"`), fx.forged)},
		"attestation, bundle":                                                {"07_ATTESTATIONS/r9.json", []byte(`{"comment":"c","receipts":` + string(list(fx.forged)) + `}`)},
		"attestation, bundle, other letter case":                             {"07_ATTESTATIONS/r9.json", []byte(`{"Receipts":` + string(list(fx.forged)) + `}`)},
		"attestation, bundle in an array":                                    {"07_ATTESTATIONS/r9.json", []byte(`[{"receipts":` + string(list(fx.forged)) + `}]`)},
		"attestation, hidden by a second member":                             {"07_ATTESTATIONS/r9.json", []byte(`{"receipts":` + string(list(fx.forged)) + `,"receipts":[]}`)},
		"attestation, byte order mark":                                       {"07_ATTESTATIONS/r9.json", append([]byte("\xef\xbb\xbf"), fx.forged...)},
		"attestation, UTF-16":                                                {"07_ATTESTATIONS/r9.json", utf16LE(fx.forged)},
		"attestation, a stray byte before it":                                {"07_ATTESTATIONS/r9.json", append([]byte("\x00"), fx.forged...)},
		"attestation, a value before it":                                     {"07_ATTESTATIONS/r9.json", append([]byte("{} "), fx.forged...)},
		"attestation, no-break space before it":                              {"07_ATTESTATIONS/r9.json", append([]byte("\u00a0"), fx.forged...)},
		"JSON lines, second line":                                            {"receipts/r9.jsonl", append(append(bytes.Clone(fx.first), '\n'), fx.forged...)},
		"JSON lines, one line, only a signature":                             {"receipts/r9.jsonl", []byte(`{"verdict":"ALLOW","signature":"00"}` + "\n\n")},
		"attestation, JSON lines, one line, only a signature":                {"07_ATTESTATIONS/r9.ndjson", []byte(`{"verdict":"ALLOW","signature":"00"}`)},
		"attestation, JSON lines, second line":                               {"07_ATTESTATIONS/r9.ndjson", append(append(bytes.Clone(fx.first), '\n'), fx.forged...)},
		"attestation, members in another case":                               {"07_ATTESTATIONS/r9.json", otherCase(fx.forged)},
		"attestation, other case and a member twice":                         {"07_ATTESTATIONS/r9.json", []byte(`{"Signature":"00","a":1,"a":2}`)},
		"another extension":                                                  {"receipts/r9.txt", fx.forged},
		"no extension":                                                       {"receipts/r9", fx.forged},
		"under a member":                                                     {"receipts/r9.json", []byte(`{"receipt":` + string(fx.forged) + `}`)},
		"deep under members":                                                 {"receipts/r9.json", []byte(`{"a":[{"items":[` + string(fx.forged) + `]}]}`)},
		"beside a genuine receipt's members":                                 {"receipts/r9.json", withMember(fx.first, `"receipts":[`+string(fx.forged)+`]`)},
		"verdict shadowed in another letter case":                            {"receipts/r9.json", withMember(fx.first, `"Verdict":"ALLOW"`)},
		"attestation, under a member":                                        {"07_ATTESTATIONS/r9.json", []byte(`{"receipt":` + string(fx.forged) + `}`)},
		"attestation, verdict shadowed":                                      {"07_ATTESTATIONS/r9.json", withMember(fx.first, `"Verdict":"ALLOW"`)},
		"attestation, other case and no witnesses":                           {"07_ATTESTATIONS/r9.json", withMember(otherCase(fx.forged), `"witness_signatures":[]`)},
		"other case and no witnesses":                                        {"receipts/r9.json", withMember(otherCase(fx.forged), `"witness_signatures":null`)},
		"attestation, under a member beside witnesses":                       {"07_ATTESTATIONS/r9.json", []byte(`{"witness_signatures":[],"receipt":` + string(fx.forged) + `}`)},
		"inside a genuine receipt":                                           {"receipts/r9.json", withMember(fx.first, `"receipt":`+string(fx.forged))},
		"listed inside a genuine receipt":                                    {"receipts/r9.json", withMember(fx.first, `"items":[`+string(fx.forged)+`]`)},
		"attestation, in the metadata of a genuine receipt":                  {"07_ATTESTATIONS/r9.json", withMember(fx.first, `"metadata":{"receipts":[`+string(fx.forged)+`]}`)},
		"in the place of the organization attestation":                       {"receipts/r9.json", withMember(fx.first, `"organization_runtime_decision_attestation":`+string(fx.forged))},
		"inside an organization attestation of an organization attestation":  {"receipts/r9.json", withMember(fx.first, `"organization_runtime_decision_attestation":{"receipt_id":"r1","organization_runtime_decision_attestation":{"receipt_id":"r9","verdict":"ALLOW","signature":"00"}}`)},
		"managed-agent receipt in the place of the organization attestation": {"receipts/r9.json", withMember(fx.first, `"organization_runtime_decision_attestation":{"receipt_version":"managed_agent_execution_receipt.v1","receipt_id":"r9","signature":"00"}`)},
		"inside the organization attestation":                                {"receipts/r9.json", withMember(fx.first, `"organization_runtime_decision_attestation":{"receipt":`+string(fx.forged)+`}`)},
		"organization attestation of no receipt":                             {"07_ATTESTATIONS/r9.json", []byte(`{"organization_runtime_decision_attestation":{"receipt_id":"r9","signature":"00"}}`)},
		"another extension, a member twice":                                  {"receipts/r9.txt", withMember(fx.forged, `"x":1,"x":2`)},
		"another extension, an array and a member twice":                     {"receipts/r9.txt", list(withMember(fx.forged, `"x":1,"x":2`))},
		"another extension, on the second line":                              {"receipts/r9.log", append(append(bytes.Clone(fx.first), '\n'), fx.forged...)},
		"attestation, array, no receipt_id":                                  {"07_ATTESTATIONS/r9.json", list(withoutID(fx.forged))},
		"attestation, JSON lines, no receipt_id":                             {"07_ATTESTATIONS/r9.jsonl", withoutID(fx.forged)},
		"attestation, cut off after the receipt":                             {"07_ATTESTATIONS/r9.json", append([]byte("["), fx.forged...)},
	} {
		t.Run(name, func(t *testing.T) {
			report := verifyTeamPackFiles(t, map[string][]byte{"receipts/r1.json": fx.first, tc.file: tc.data})
			check := packCheck(t, report, "embedded_signature_trust")
			if report.Verified || check.Pass || report.SignatureValidCount >= report.SignatureTotalCount {
				t.Fatalf("the pack verified with a forged receipt at %s: %s%s", tc.file, check.Detail, check.Reason)
			}
		})
	}
}

// TestGenuineReceiptsAreCountedWhereverThePackHoldsThem: the same places hold
// genuine receipts too, and a pack that spreads one chain over them verifies.
func TestGenuineReceiptsAreCountedWhereverThePackHoldsThem(t *testing.T) {
	fx := newReceiptFilesFixture(t)
	note := []byte(`"not a receipt"`)
	for name, tc := range map[string]struct {
		files map[string][]byte
		count string
	}{
		"one directory":                    {map[string][]byte{"receipts/r1.json": fx.first, "receipts/r2.json": fx.second}, "2 embedded"},
		"two directories":                  {map[string][]byte{"receipts/r1.json": fx.first, "02_PROOFGRAPH/receipts/r2.json": fx.second}, "2 embedded"},
		"one file name in two directories": {map[string][]byte{"receipts/r.json": fx.first, "02_PROOFGRAPH/receipts/r.json": fx.second}, "2 embedded"},
		"a subdirectory":                   {map[string][]byte{"02_PROOFGRAPH/receipts/r1.json": fx.first, "02_PROOFGRAPH/receipts/session/r2.JSON": fx.second}, "2 embedded"},
		"attestations in every shape": {map[string][]byte{
			"receipts/r1.json": fx.first, "receipts/r2.json": fx.second,
			"07_ATTESTATIONS/one.json":    fx.first,
			"07_ATTESTATIONS/array.json":  []byte("[" + string(fx.first) + "," + string(note) + "," + string(fx.second) + "]"),
			"07_ATTESTATIONS/bundle.JSON": []byte(`{"receipts":[` + string(fx.second) + `]}`),
			"07_ATTESTATIONS/lines.jsonl": append(append(bytes.Clone(fx.first), "\n\n"...), fx.second...),
		}, "8 embedded"},
		"an organization attestation in a receipt": {map[string][]byte{
			"receipts/r1.json": withMember(fx.first, `"organization_runtime_decision_attestation":{"receipt_id":"r1","signature":"another kind"}`),
		}, "1 embedded"},
		"a signed decision in an attestation": {map[string][]byte{
			"receipts/r1.json":         fx.first,
			"07_ATTESTATIONS/dec.json": []byte(`{"decision":{"signature_version":"decision.v2","signature":"another kind"}}`),
		}, "1 embedded"},
		"attestations that declare no signature": {map[string][]byte{
			"receipts/r1.json":           fx.first,
			"07_ATTESTATIONS/note.json":  note,
			"07_ATTESTATIONS/null.json":  []byte("null\n"),
			"07_ATTESTATIONS/refs.json":  []byte(`["a","b"]`),
			"07_ATTESTATIONS/build.json": []byte(`{"commit":"c","receipts":3}`),
			"07_ATTESTATIONS/readme.txt": []byte("not JSON"),
			"07_ATTESTATIONS/empty.json": nil,
			"07_ATTESTATIONS/sbom.json":  append([]byte("\xef\xbb\xbf"), `{"components":[{"signature":"another kind"}]}`...),
			"07_ATTESTATIONS/dsse.jsonl": []byte("{\"keyid\":\"k\",\"signature\":\"s\"}\n{\"keyid\":\"k\",\"signature\":\"s\"}\n"),
			"receipts/README":            []byte("not JSON"),
			"receipts/shot.png":          []byte("\x89PNG\r\n" + strings.Repeat("[{", 100)),
		}, "1 embedded"},
	} {
		t.Run(name, func(t *testing.T) {
			report := verifyTeamPackFiles(t, tc.files)
			check := packCheck(t, report, "embedded_signature_trust")
			if !report.Verified || !strings.HasPrefix(check.Detail, tc.count) {
				t.Fatalf("want a verified pack with %q signatures, got %s%s\n%+v", tc.count, check.Detail, check.Reason, report.Checks)
			}
		})
	}
}

// TestReceiptChecksReadEveryReceiptFile: the checks that read receipts must
// not disagree about which files those are. An unsigned receipt is no concern
// of the signature check, so these are what sees it.
func TestReceiptChecksReadEveryReceiptFile(t *testing.T) {
	fx := newReceiptFilesFixture(t)
	orphan := []byte(`{"receipt_id":"orphan","signature_version":"receipt.v5","session_id":"session","prev_hash":"sha256:gone","lamport_clock":7,"decision_hash":"d"}`)
	if !json.Valid(orphan) {
		t.Fatal("the planted receipt is not JSON; the case proves nothing")
	}
	for _, file := range []string{"receipts/r9.json", "receipts/sub/r9.json", "receipts/r9.JSON", "receipts/r9.txt", "02_PROOFGRAPH/receipts/r9.json"} {
		report := verifyTeamPackFiles(t, map[string][]byte{"receipts/r1.json": fx.first, "receipts/r2.json": fx.second, file: orphan})
		for _, name := range []string{"chain_integrity", "lamport_monotonicity"} {
			if check := packCheck(t, report, name); check.Pass || !strings.Contains(check.Reason, "orphan") {
				t.Errorf("%s: %s must fail and name the receipt whose predecessor is missing, got %s%s", file, name, check.Detail, check.Reason)
			}
		}
		if check := packCheck(t, report, "policy_decision_hashes"); !strings.HasPrefix(check.Detail, "3 of 3 receipts") {
			t.Errorf("%s: policy_decision_hashes must count every receipt, got %s%s", file, check.Detail, check.Reason)
		}
	}
	policy := `{"receipt_id":"m","effect_id":"mcp_policy_decision/x","verdict":"ALLOW"}`
	for what, data := range map[string]string{
		"no hashes":                             policy,
		"no receipt_id either":                  strings.Replace(policy, `"receipt_id":"m",`, "", 1),
		"a member twice":                        strings.Replace(policy, "{", `{"x":1,"x":2,`, 1),
		"a byte that is not text":               strings.Replace(policy, "{", "{\"x\":\"\xff\",", 1),
		"nesting past what encoding/json reads": strings.Replace(policy, "{", `{"x":`+strings.Repeat("[", 20000)+strings.Repeat("]", 20000)+`,`, 1),
		"nesting past the limit":                strings.Replace(policy, "{", `{"x":`+strings.Repeat("[", 70)+strings.Repeat("]", 70)+`,`, 1),
	} {
		if report := verifyTeamPackFiles(t, map[string][]byte{"receipts/r1.json": fx.first, "receipts/m.txt": []byte(data)}); report.Verified {
			t.Errorf("a pack verified with an MCP policy receipt in receipts/m.txt with %s", what)
		}
	}
	for what, data := range map[string]string{
		"a bundle, whose receipts no chain check links":               `{"receipts":[{"receipt_id":"inner"}]}`,
		"a receipt that says ALLOW to one reader and DENY to another": `{"receipt_id":"r2","verdict":"DENY","Verdict":"ALLOW"}`,
	} {
		report := verifyTeamPackFiles(t, map[string][]byte{"receipts/r1.json": fx.first, "receipts/r2.json": []byte(data)})
		if check := packCheck(t, report, "chain_integrity"); report.Verified || check.Status != CheckFailed || !strings.Contains(check.Reason, "r2.json") {
			t.Errorf("chain_integrity must fail a pack for %s, got %s %s%s", what, check.Status, check.Detail, check.Reason)
		}
	}
}

// TestSignatureCheckSkipsNoFileItCannotRead: a receipt or attestation file that
// the signature check cannot list or read fails it, and the reason names the
// file.
func TestSignatureCheckSkipsNoFileItCannotRead(t *testing.T) {
	fx := newReceiptFilesFixture(t)
	for name, tc := range map[string]struct {
		plant func(t *testing.T, pack, outside string)
		named string
	}{
		"file over the size limit": {func(t *testing.T, pack, _ string) {
			writeRaw(t, pack, "07_ATTESTATIONS/r9.json", fx.forged)
			if err := os.Truncate(filepath.Join(pack, "07_ATTESTATIONS", "r9.json"), packfs.MaxFileBytes+1); err != nil {
				t.Fatal(err)
			}
		}, "07_ATTESTATIONS/r9.json"},
		"link out of the pack": {func(t *testing.T, pack, outside string) {
			linkOut(t, pack, outside, "07_ATTESTATIONS/r9.json", fx.forged)
		}, "07_ATTESTATIONS/r9.json"},
		"directory link inside the pack": {func(t *testing.T, pack, _ string) {
			writeRaw(t, pack, "elsewhere/r9.json", fx.forged)
			writeRaw(t, pack, "receipts/r1.json", fx.first)
			if err := os.Symlink(filepath.Join("..", "elsewhere"), filepath.Join(pack, "receipts", "more")); err != nil {
				t.Fatal(err)
			}
		}, "receipts/more"},
		"attestations directory link inside the pack": {func(t *testing.T, pack, _ string) {
			writeRaw(t, pack, "elsewhere/r9.json", fx.forged)
			writeRaw(t, pack, "07_ATTESTATIONS/a.json", []byte("{}"))
			if err := os.Symlink(filepath.Join("..", "elsewhere"), filepath.Join(pack, "07_ATTESTATIONS", "more")); err != nil {
				t.Fatal(err)
			}
		}, "07_ATTESTATIONS/more"},
	} {
		t.Run(name, func(t *testing.T) {
			pack, outside := outsideFixture(t)
			tc.plant(t, pack, outside)
			result := checkEmbeddedSignatureTrust(&checkRun{bundlePath: pack}).normalized()
			if result.Status != CheckFailed || !strings.Contains(result.Reason, tc.named) {
				t.Fatalf("status = %s (%s%s), want FAILED naming %s", result.Status, result.Detail, result.Reason, tc.named)
			}
		})
	}
}

// TestSignedFilesPastTheLimitAreNotChecked: reading JSON costs by the value, and
// a small compressed pack can hold a list of millions of them.
func TestSignedFilesPastTheLimitAreNotChecked(t *testing.T) {
	values := func(n int) string { return "[" + strings.Repeat("1,", n-1) + "1]" }
	wide := "[" + strings.Repeat(" ", MaxSignedFileBytes/2) + "]"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"one file at the limit": {map[string]string{"receipts/a.txt": values(MaxSignedFileValues - 1)}, ""},
		"files elsewhere":       {map[string]string{"12_REPORTS/a.json": values(MaxSignedFileValues + 1), "07_ATTESTATIONS/a.txt": values(MaxSignedFileValues)}, ""},
		"one file past the limit": {map[string]string{"receipts/a.txt": values(MaxSignedFileValues)},
			"hold up to 1000001 JSON values, and the limit is 1000000"},
		"two files past the limit together": {map[string]string{"receipts/a.json": values(MaxSignedFileValues / 2), "07_ATTESTATIONS/b.json": values(MaxSignedFileValues / 2)},
			"hold up to 1000002 JSON values, and the limit is 1000000"},
		"lines past the limit": {map[string]string{"07_ATTESTATIONS/a.JSONL": strings.Repeat("0\n", MaxSignedFileValues)},
			"hold up to 1000001 JSON values, and the limit is 1000000"},
		"blank lines in a .json file": {map[string]string{"receipts/a.json": "[" + strings.Repeat("\n", MaxSignedFileValues) + "]"}, ""},
		"too many bytes": {map[string]string{"02_PROOFGRAPH/receipts/a.json": wide, "07_ATTESTATIONS/b.jsonl": wide},
			"hold 33554436 bytes, and the limit is 33554432 (32 MiB); export a narrower session"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, data := range tc.files {
				path := filepath.Join(dir, filepath.FromSlash(file))
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			run := &checkRun{bundlePath: dir, report: &VerifyReport{}}
			for _, check := range checkRegistry {
				switch check.name {
				case "chain_integrity", "lamport_monotonicity", "policy_decision_hashes", "embedded_signature_trust":
				default:
					continue
				}
				result := check.results(run)[0]
				refused := strings.HasPrefix(result.Reason, "the receipt and attestation files hold ")
				if refused != (tc.want != "") || !strings.Contains(result.Reason, tc.want) || refused && result.Status != CheckFailed {
					t.Errorf("%s: %s %q, want a refusal with %q", check.name, result.Status, result.Reason, tc.want)
				}
			}
			// Files that were not checked count as one signature not verified.
			enrichReportMetadata(dir, run.report, run.signatures)
			if total := run.report.SignatureTotalCount; (total == 1) != (tc.want != "") {
				t.Errorf("the report counts %d signatures, want one not verified = %v", total, tc.want != "")
			}
			pack, err := packfs.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer pack.Close()
			if _, _, err := ReceiptFiles(pack); (err != nil) != (tc.want != "") {
				t.Errorf("ReceiptFiles: %v, want an error = %v", err, tc.want != "")
			}
		})
	}
}
