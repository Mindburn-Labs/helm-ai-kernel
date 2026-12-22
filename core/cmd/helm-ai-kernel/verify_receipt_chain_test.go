// quantum_posture: these tests exercise classical Ed25519 receipt.v5
// verify-receipt checks only; they add no post-quantum assurance.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	helmcrypto "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/crypto"
)

// frozenChain is the receipts bundle the public sample is cut from. Its
// receipts carry no public_key_set, as a receipt that reaches a counterparty
// need not: the key travels apart from the file.
type frozenChain struct {
	Receipts     []map[string]any `json:"receipts"`
	PublicKeyHex string           `json:"public_key_hex"`
	KeyID        string           `json:"key_id"`
}

func loadFrozenChain(t *testing.T) frozenChain {
	t.Helper()
	isolateVerifyReceiptTest(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "pkg", "receiptverify", "testdata", "frozen-chain-2026.json"))
	if err != nil {
		t.Fatal(err)
	}
	var chain frozenChain
	if err := json.Unmarshal(raw, &chain); err != nil {
		t.Fatal(err)
	}
	if len(chain.Receipts) != 3 || chain.PublicKeyHex == "" {
		t.Fatalf("frozen chain fixture changed shape: %d receipts, key %q", len(chain.Receipts), chain.PublicKeyHex)
	}
	for i, receipt := range chain.Receipts {
		if _, present := receipt["public_key_set"]; present {
			t.Fatalf("frozen receipt[%d] carries a public_key_set; the keyless cases prove nothing", i)
		}
	}
	return chain
}

type verifyReceiptRun struct {
	code           int
	text           string
	stderr         string
	report         map[string]any
	checks         map[string]string
	jsonCode       int
	jsonDiagnostic string
}

// verifyReceiptDocument runs the command on document in both output forms and
// requires them to agree on the exit code.
func verifyReceiptDocument(t *testing.T, document any, keyHex string) verifyReceiptRun {
	t.Helper()
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return verifyReceiptBytes(t, raw, keyHex)
}

func verifyReceiptBytes(t *testing.T, raw []byte, keyHex string) verifyReceiptRun {
	t.Helper()
	dir := t.TempDir()
	receiptPath, keyPath := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "key.pub")
	if err := os.WriteFile(receiptPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"helm-ai-kernel", "verify", "receipt", "--receipt", receiptPath, "--trusted-public-key-file", keyPath}
	var stdout, stderr bytes.Buffer
	run := verifyReceiptRun{checks: map[string]string{}}
	run.code = Run(args, &stdout, &stderr)
	run.text, run.stderr = stdout.String(), stderr.String()

	stdout.Reset()
	stderr.Reset()
	run.jsonCode = Run(append(args, "--json"), &stdout, &stderr)
	run.jsonDiagnostic = stderr.String()
	if run.code != run.jsonCode {
		t.Fatalf("text exits %d and --json exits %d on one file", run.code, run.jsonCode)
	}
	if stdout.Len() == 0 {
		return run
	}
	if err := json.Unmarshal(stdout.Bytes(), &run.report); err != nil {
		t.Fatalf("json report: %v\n%s", err, stdout.String())
	}
	checks, _ := run.report["checks"].([]any)
	for _, item := range checks {
		check, _ := item.(map[string]any)
		name, _ := check["name"].(string)
		run.checks[name], _ = check["status"].(string)
	}
	return run
}

func (run verifyReceiptRun) requireOutcome(t *testing.T, code int, outcome string) {
	t.Helper()
	headline, _, _ := strings.Cut(run.text, "\n")
	if run.code != code || !strings.Contains(headline, strings.ReplaceAll(outcome, "_", " ")+" — ") {
		t.Fatalf("exit %d, headline %q; want exit %d and %s\nstdout=%s\nstderr=%s", run.code, headline, code, outcome, run.text, run.stderr)
	}
	if run.report["outcome"] != outcome {
		t.Fatalf("json outcome = %v, want %s", run.report["outcome"], outcome)
	}
}

func cloneReceipt(t *testing.T, receipt map[string]any, changes map[string]any) map[string]any {
	t.Helper()
	out := make(map[string]any, len(receipt)+len(changes))
	for name, value := range receipt {
		out[name] = value
	}
	for name, value := range changes {
		out[name] = value
	}
	return out
}

// otherEd25519Key is a well-formed public key that signed nothing here: the one
// of the all-zero seed.
var otherEd25519Key = hex.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey))

// A receipt with no public_key_set printed TAMPERED and exited 1 with
// trusted: true beside it: "the file carries no key" was reported as "the
// signature does not match".
func TestVerifyReceiptCLIAdmitsAReceiptWithoutItsOwnKey(t *testing.T) {
	chain := loadFrozenChain(t)
	run := verifyReceiptDocument(t, chain.Receipts[0], chain.PublicKeyHex)
	run.requireOutcome(t, 0, "ADMISSIBLE")
	if strings.Contains(run.text, "TAMPERED") || strings.Contains(run.text, "integrity: false") || strings.Contains(run.text, "unverified") {
		t.Fatalf("a receipt that verifies under the supplied key is reported as altered:\n%s", run.text)
	}
	if !strings.Contains(run.text, "integrity: not checked") || !strings.Contains(run.text, "trusted:   true") {
		t.Fatalf("the report must say which key was tried:\n%s", run.text)
	}
	// integrity_valid keeps its meaning (the signature under the file's own
	// key), so it stays false; integrity_status says it was not checked.
	if run.report["integrity_valid"] != false || run.report["integrity_status"] != "not_checked" || run.report["signer_trusted"] != true {
		t.Fatalf("json report = %#v", run.report)
	}
}

// With no key in the file, nothing shows whether the file changed or another
// key signed it. Both are UNVERIFIED and exit 1.
func TestVerifyReceiptCLIDoesNotCallAKeylessReceiptTampered(t *testing.T) {
	chain := loadFrozenChain(t)
	altered := cloneReceipt(t, chain.Receipts[0], map[string]any{"verdict": "REWRITTEN"})
	unsigned := cloneReceipt(t, chain.Receipts[0], map[string]any{"signature": ""})
	for name, tc := range map[string]struct {
		receipt map[string]any
		key     string
	}{
		"another key supplied": {chain.Receipts[0], otherEd25519Key},
		"signed member edited": {altered, chain.PublicKeyHex},
		"signature removed":    {unsigned, chain.PublicKeyHex},
		"blank key in file":    {cloneReceipt(t, altered, map[string]any{"public_key_set": map[string]any{"ed25519": " "}}), chain.PublicKeyHex},
		"no ed25519 in file":   {cloneReceipt(t, altered, map[string]any{"public_key_set": map[string]any{"ml-dsa-65": "00"}}), chain.PublicKeyHex},
	} {
		t.Run(name, func(t *testing.T) {
			run := verifyReceiptDocument(t, tc.receipt, tc.key)
			run.requireOutcome(t, 1, "UNVERIFIED")
			if strings.Contains(run.text, "TAMPERED") || strings.Contains(run.text, "intact") {
				t.Fatalf("nothing in this file shows it is altered or intact:\n%s", run.text)
			}
			if !strings.Contains(run.text, "(unverified") {
				t.Fatalf("the verdict of an unproven receipt is printed as a fact:\n%s", run.text)
			}
			if run.report["integrity_valid"] != false || run.report["integrity_status"] != "not_checked" || run.report["signer_trusted"] != false {
				t.Fatalf("json report = %#v", run.report)
			}
		})
	}
}

// A file whose own key does not match its signature is TAMPERED, whatever the
// supplied key says about the signature.
func TestVerifyReceiptCLIOwnKeyMismatchIsTampered(t *testing.T) {
	chain := loadFrozenChain(t)
	ownKey := func(key string, changes map[string]any) map[string]any {
		receipt := cloneReceipt(t, chain.Receipts[0], changes)
		receipt["public_key_set"] = map[string]any{"ed25519": key}
		return receipt
	}
	verifyReceiptDocument(t, ownKey(chain.PublicKeyHex, nil), chain.PublicKeyHex).requireOutcome(t, 0, "ADMISSIBLE")

	edited := verifyReceiptDocument(t, ownKey(chain.PublicKeyHex, map[string]any{"verdict": "REWRITTEN"}), chain.PublicKeyHex)
	edited.requireOutcome(t, 1, "TAMPERED")
	if edited.report["integrity_valid"] != false || edited.report["integrity_status"] != "invalid" || edited.report["signer_trusted"] != false {
		t.Fatalf("json report = %#v", edited.report)
	}

	for name, key := range map[string]string{"another key": otherEd25519Key, "not a key": "zz"} {
		t.Run(name, func(t *testing.T) {
			replaced := verifyReceiptDocument(t, ownKey(key, nil), chain.PublicKeyHex)
			replaced.requireOutcome(t, 1, "TAMPERED")
			if replaced.report["integrity_status"] != "invalid" || replaced.report["signer_trusted"] != true {
				t.Fatalf("json report = %#v", replaced.report)
			}
			if !strings.Contains(replaced.text, "does verify under the supplied key") || strings.Contains(replaced.text, "does not match its own signature") || strings.Contains(replaced.text, "(unverified") {
				t.Fatalf("the report must say the key in the file is the part that is wrong:\n%s", replaced.text)
			}
		})
	}
}

// requireUnsignedNote holds the end of the report to the list of unsigned
// members and one note that is true of all of them. In a chain the list includes
// the last receipt's members and the ones beside the receipts, which no
// prev_hash pins, so the report must not say that the next receipt covers them.
func requireUnsignedNote(t *testing.T, text string) {
	t.Helper()
	lists := strings.Split(text, "\n  unsigned:  ")
	_, note, _ := strings.Cut(lists[len(lists)-1], "\n")
	if len(lists) < 2 || note != "             the receipt.v5 signature does not cover these members\n" {
		t.Fatalf("want the lists of unsigned members, then the note and nothing after it:\n%s", text)
	}
	if strings.Contains(text, "next receipt") {
		t.Fatalf("the report claims that something else covers unsigned members:\n%s", text)
	}
}

// The command takes every shape receiptverify.ParseBundle takes and reports
// closure for the sequence.
func TestVerifyReceiptCLIAcceptsAChain(t *testing.T) {
	chain := loadFrozenChain(t)
	for name, tc := range map[string]struct {
		document        any
		integrityStatus string
		integrityValid  bool
	}{
		"bundle with its key": {chain, "valid", true},
		"bundle without key":  {map[string]any{"receipts": chain.Receipts}, "not_checked", false},
		"array":               {chain.Receipts, "not_checked", false},
	} {
		t.Run(name, func(t *testing.T) {
			run := verifyReceiptDocument(t, tc.document, chain.PublicKeyHex)
			run.requireOutcome(t, 0, "ADMISSIBLE")
			if run.checks["closure"] != "pass" || run.checks["identity"] != "pass" {
				t.Fatalf("checks = %v", run.checks)
			}
			// A bundle's own members beside its receipts are the writer's claims.
			outer, _ := run.report["unsigned_members"].([]any)
			if _, isBundle := tc.document.(frozenChain); isBundle != (len(outer) == 2) || isBundle != strings.Contains(run.text, "beside the receipts: key_id, public_key_hex") {
				t.Fatalf("unsigned_members beside the receipts = %v\n%s", outer, run.text)
			}
			if run.report["integrity_status"] != tc.integrityStatus || run.report["integrity_valid"] != tc.integrityValid || run.report["signer_trusted"] != true {
				t.Fatalf("json report = %#v", run.report)
			}
			receipts, _ := run.report["receipts"].([]any)
			if len(receipts) != 3 || run.report["receipt_count"] != float64(3) {
				t.Fatalf("the report must list the 3 receipts: %#v", run.report)
			}
			for i, item := range receipts {
				entry, _ := item.(map[string]any)
				if entry["receipt_id"] != chain.Receipts[i]["receipt_id"] || entry["verdict"] != chain.Receipts[i]["verdict"] {
					t.Fatalf("receipts[%d] = %#v", i, entry)
				}
				if unsigned, _ := entry["unsigned_members"].([]any); len(unsigned) == 0 {
					t.Fatalf("receipts[%d] does not name its unsigned members: %#v", i, entry)
				}
				id, _ := chain.Receipts[i]["receipt_id"].(string)
				if !strings.Contains(run.text, id) {
					t.Fatalf("the text report does not name receipt %q:\n%s", id, run.text)
				}
			}
			// One verdict for three receipts would be true of some of them only.
			for _, single := range []string{"verdict", "receipt_id", "decision_id", "reason_code"} {
				if _, present := run.report[single]; present {
					t.Fatalf("a chain report carries a single-receipt %q", single)
				}
			}
			if !strings.Contains(run.text, "chain:     unbroken") || strings.Contains(run.text, "does not establish") {
				t.Fatalf("the text report does not state closure:\n%s", run.text)
			}
			requireUnsignedNote(t, run.text)
		})
	}

	t.Run("one receipt in an array", func(t *testing.T) {
		run := verifyReceiptDocument(t, chain.Receipts[:1], chain.PublicKeyHex)
		run.requireOutcome(t, 0, "ADMISSIBLE")
		if run.checks["closure"] != "not_applicable" || !strings.Contains(run.text, "chain:     not checked") || strings.Contains(run.text, "unbroken\x1b") {
			t.Fatalf("closure of one receipt was reported as checked: %v\n%s", run.checks, run.text)
		}
	})
}

// Every signature in these files is genuine and verifies under the supplied
// key. Only closure shows that the sequence is not the one that was signed.
func TestVerifyReceiptCLIRefusesABrokenChain(t *testing.T) {
	chain := loadFrozenChain(t)
	r := chain.Receipts
	for name, receipts := range map[string][]map[string]any{
		"receipt removed":              {r[0], r[2]},
		"receipts reordered":           {r[1], r[0], r[2]},
		"receipt repeated":             {r[0], r[0], r[1]},
		"unsigned member of a earlier": {cloneReceipt(t, r[0], map[string]any{"timestamp": "2031-01-01T00:00:00Z"}), r[1], r[2]},
	} {
		for shape, document := range map[string]any{
			"array":  receipts,
			"bundle": frozenChain{Receipts: receipts, PublicKeyHex: chain.PublicKeyHex, KeyID: chain.KeyID},
		} {
			t.Run(name+"/"+shape, func(t *testing.T) {
				run := verifyReceiptDocument(t, document, chain.PublicKeyHex)
				run.requireOutcome(t, 1, "BROKEN_CHAIN")
				if run.checks["closure"] != "fail" || run.checks["identity"] != "pass" || run.report["signer_trusted"] != true {
					t.Fatalf("checks = %v, signer_trusted = %v", run.checks, run.report["signer_trusted"])
				}
				if !strings.Contains(run.text, "chain:     broken") || strings.Contains(run.text, "ADMISSIBLE") {
					t.Fatalf("the text report does not state the break:\n%s", run.text)
				}
			})
		}
	}
}

func TestVerifyReceiptCLITamperedChain(t *testing.T) {
	chain := loadFrozenChain(t)
	edited := []map[string]any{chain.Receipts[0], cloneReceipt(t, chain.Receipts[1], map[string]any{"verdict": "REWRITTEN"}), chain.Receipts[2]}

	// The bundle names its own key and the signature does not match under it.
	bundle := frozenChain{Receipts: edited, PublicKeyHex: chain.PublicKeyHex, KeyID: chain.KeyID}
	run := verifyReceiptDocument(t, bundle, chain.PublicKeyHex)
	run.requireOutcome(t, 1, "TAMPERED")
	receipts, _ := run.report["receipts"].([]any)
	for i, want := range []string{"valid", "invalid", "valid"} {
		entry, _ := receipts[i].(map[string]any)
		if entry["integrity_status"] != want {
			t.Fatalf("receipts[%d] integrity_status = %v, want %s", i, entry["integrity_status"], want)
		}
	}
	id, _ := chain.Receipts[1]["receipt_id"].(string)
	if !strings.Contains(run.text, "receipt[1]") || !strings.Contains(run.text, id) {
		t.Fatalf("the report must name the receipt that does not match:\n%s", run.text)
	}

	// The same edit in a file with no key, and a genuine chain under another
	// key, show no change.
	verifyReceiptDocument(t, edited, chain.PublicKeyHex).requireOutcome(t, 1, "UNVERIFIED")
	verifyReceiptDocument(t, chain.Receipts, otherEd25519Key).requireOutcome(t, 1, "UNVERIFIED")
	foreign := verifyReceiptDocument(t, chain, otherEd25519Key)
	foreign.requireOutcome(t, 1, "UNVERIFIED")
	// A forger's own receipts link to each other just as well.
	if !strings.Contains(foreign.text, "the supplied key does not establish every receipt") {
		t.Fatalf("an unbroken chain of unproven receipts is reported without that qualifier:\n%s", foreign.text)
	}

	// A receipt's own key is read before the key of the bundle around it.
	own := []map[string]any{cloneReceipt(t, chain.Receipts[0], map[string]any{"public_key_set": map[string]any{"ed25519": otherEd25519Key}})}
	verifyReceiptDocument(t, frozenChain{Receipts: own, PublicKeyHex: chain.PublicKeyHex}, chain.PublicKeyHex).requireOutcome(t, 1, "TAMPERED")
}

// A check beside the receipts that fails keeps the file from being admissible,
// and its reason reaches the reader.
func TestVerifyReceiptCLIReportsAFailedBundleCheck(t *testing.T) {
	chain := loadFrozenChain(t)
	first, _ := chain.Receipts[0]["receipt_id"].(string)
	for name, tc := range map[string]struct {
		member string
		value  any
		want   string
	}{
		"unsigned permit": {"permits", []any{map[string]any{"permit_id": "permit-1"}}, "permit-1"},
		"null permit":     {"permits", []any{nil}, "permit[0] is nil"},
		"wrong binding":   {"gateway_bindings", map[string]any{first: "e30="}, first},
	} {
		t.Run(name, func(t *testing.T) {
			run := verifyReceiptDocument(t, map[string]any{"receipts": chain.Receipts, tc.member: tc.value}, chain.PublicKeyHex)
			run.requireOutcome(t, 1, "UNVERIFIED")
			_, failed, found := strings.Cut(run.text, "failed:")
			if !found || !strings.Contains(failed, tc.want) {
				t.Fatalf("the report does not say what failed (want %q):\n%s", tc.want, run.text)
			}
			if strings.Contains(run.text, "signer is not the supplied trust anchor") {
				t.Fatalf("the report blames the signer for a failed %s check:\n%s", tc.member, run.text)
			}
		})
	}
}

// Input no check can run on produces no report.
func TestVerifyReceiptCLIRefusesAChainItCannotCheck(t *testing.T) {
	chain := loadFrozenChain(t)
	legacy := cloneReceipt(t, chain.Receipts[1], nil)
	delete(legacy, "signature_version")
	for name, tc := range map[string]struct {
		document any
		want     string
	}{
		"empty array":          {[]any{}, "holds no receipts"},
		"empty bundle":         {map[string]any{"receipts": []any{}}, "holds no receipts"},
		"null receipt":         {[]any{chain.Receipts[0], nil}, "receipt[1]"},
		"legacy receipt":       {[]any{chain.Receipts[0], legacy}, "receipt[1]"},
		"receipt beside chain": {map[string]any{"receipts": chain.Receipts, "verdict": "ALLOW"}, "receipts bundle"},
		"letter case":          {[]any{cloneReceipt(t, chain.Receipts[0], map[string]any{"Verdict": "ALLOW"})}, "letter case"},
	} {
		t.Run(name, func(t *testing.T) {
			run := verifyReceiptDocument(t, tc.document, chain.PublicKeyHex)
			if run.code == 0 || run.text != "" || run.report != nil {
				t.Fatalf("exit %d with a report on a file no check ran on: %s", run.code, run.text)
			}
			if !strings.Contains(run.stderr, tc.want) || !strings.Contains(run.jsonDiagnostic, "receipt") {
				t.Fatalf("the refusal must say why (want %q): %s", tc.want, run.stderr)
			}
		})
	}
}

// The report may state only what the checks established about this file.
func TestVerifyReceiptCLIReportIsTrueOfMixedFiles(t *testing.T) {
	chain := loadFrozenChain(t)
	own := cloneReceipt(t, chain.Receipts[0], map[string]any{"public_key_set": map[string]any{"ed25519": chain.PublicKeyHex}})

	// One receipt carries its key and one does not.
	mixed := verifyReceiptDocument(t, []any{own, chain.Receipts[1]}, otherEd25519Key)
	mixed.requireOutcome(t, 1, "UNVERIFIED")
	if mixed.report["integrity_status"] != "not_checked" || mixed.report["integrity_valid"] != false {
		t.Fatalf("json report = %#v", mixed.report)
	}
	for _, want := range []string{"1 of 2 receipt(s)", "integrity: 1 valid, 0 invalid, 1 not checked"} {
		if !strings.Contains(mixed.text, want) {
			t.Fatalf("the report must count the receipts it speaks of (missing %q):\n%s", want, mixed.text)
		}
	}

	// The signature is not what failed here: the permit is.
	broken := verifyReceiptDocument(t, map[string]any{
		"receipts": []any{chain.Receipts[0], chain.Receipts[2]},
		"permits":  []any{map[string]any{"permit_id": "permit-1"}},
	}, chain.PublicKeyHex)
	broken.requireOutcome(t, 1, "BROKEN_CHAIN")
	if !strings.Contains(broken.text, "every receipt signature verifies") || !strings.Contains(broken.text, "failed:    permit") {
		t.Fatalf("the headline must speak of receipt signatures only and the failed permit must be listed:\n%s", broken.text)
	}

	// No check runs on a bundle with a null permit.
	unchecked := verifyReceiptDocument(t, map[string]any{"receipts": chain.Receipts, "permits": []any{nil}}, chain.PublicKeyHex)
	unchecked.requireOutcome(t, 1, "UNVERIFIED")
	if checks, isList := unchecked.report["checks"].([]any); !isList || len(checks) != 0 || unchecked.report["signer_trusted"] != false {
		t.Fatalf("json report = %#v", unchecked.report)
	}
	if !strings.Contains(unchecked.text, "no check ran") || strings.Contains(unchecked.text, "takes two receipts") {
		t.Fatalf("the report must say no check ran:\n%s", unchecked.text)
	}
}

// A gateway receipt's own facts are in its binding document. The report counts
// the ones it checked, also when it was given none.
func TestVerifyReceiptCLICountsGatewayBindings(t *testing.T) {
	isolateVerifyReceiptTest(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "pkg", "receiptverify", "testdata", "frozen-gateway-chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var export struct {
		frozenChain
		Bindings map[string]string `json:"gateway_bindings"`
	}
	if err := json.Unmarshal(raw, &export); err != nil {
		t.Fatal(err)
	}
	receipts, bindings := len(export.Receipts), len(export.Bindings)
	if receipts == 0 || bindings == 0 {
		t.Fatalf("gateway fixture holds %d receipts and %d bindings", receipts, bindings)
	}
	all := verifyReceiptBytes(t, raw, export.PublicKeyHex)
	all.requireOutcome(t, 0, "ADMISSIBLE")
	if want := fmt.Sprintf("gateway:   %d gateway receipt(s), %d binding document(s) verified", receipts, bindings); !strings.Contains(all.text, want) {
		t.Fatalf("missing %q:\n%s", want, all.text)
	}
	forged := verifyReceiptBytes(t, raw, otherEd25519Key)
	forged.requireOutcome(t, 1, "UNVERIFIED")
	if want := fmt.Sprintf("%d binding document(s) verified; the supplied key does not establish every receipt", bindings); !strings.Contains(forged.text, want) {
		t.Fatalf("missing %q:\n%s", want, forged.text)
	}
	one := verifyReceiptDocument(t, export.Receipts[0], export.PublicKeyHex)
	one.requireOutcome(t, 0, "ADMISSIBLE")
	if !strings.Contains(one.text, "gateway:   1 gateway receipt(s), 0 binding document(s) verified") {
		t.Fatalf("the report must say the gateway facts went unchecked:\n%s", one.text)
	}
}

// --json prints the receipt's own members too, and encoding/json escapes only
// the control characters below U+0020. What does not print is written as a JSON
// escape, on the report and in the error envelope, and a reader gets the same
// value.
func TestVerifyReceiptCLIJSONCannotWriteTheTerminal(t *testing.T) {
	chain := loadFrozenChain(t)
	const claimed = "k\x7f\u009b2J\u202e\u2066\ufeff\U000e0041 ключ"
	dir := t.TempDir()
	receiptPath, keyPath := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "key.pub")
	raw, err := json.Marshal(cloneReceipt(t, chain.Receipts[0], map[string]any{"receipt_id": claimed, "verdict": claimed, "key_id": claimed}))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(keyPath, []byte(chain.PublicKeyHex+"\n"), 0o600), os.WriteFile(receiptPath, raw, 0o600)); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"report": receiptPath, "refusal": filepath.Join(dir, claimed)} {
		var stdout, stderr bytes.Buffer
		code := Run([]string{"helm-ai-kernel", "verify", "receipt", "--receipt", path, "--trusted-public-key-file", keyPath, "--json"}, &stdout, &stderr)
		output := stdout.Bytes()
		if name == "refusal" {
			output = stderr.Bytes()
		}
		if code == 0 || stdout.Len()+stderr.Len() != len(output) {
			t.Fatalf("%s: exit %d\nstdout: %q\nstderr: %q", name, code, stdout.String(), stderr.String())
		}
		for _, r := range stdout.String() + stderr.String() {
			if r != '\n' && !strconv.IsPrint(r) {
				t.Fatalf("%s: --json prints %q from the file raw\nstdout: %q\nstderr: %q", name, r, stdout.String(), stderr.String())
			}
		}
		var decoded any
		if err := json.Unmarshal(output, &decoded); err != nil {
			t.Fatalf("%s: %v: %q", name, err, output)
		}
		if !holdsString(decoded, claimed) {
			t.Errorf("%s: a JSON reader must get the text unchanged: %q", name, output)
		}
	}
}

// holdsString reports whether a decoded JSON value holds text in a string.
func holdsString(value any, text string) bool {
	switch value := value.(type) {
	case string:
		return strings.Contains(value, text)
	case []any:
		return slices.ContainsFunc(value, func(item any) bool { return holdsString(item, text) })
	case map[string]any:
		for _, item := range value {
			if holdsString(item, text) {
				return true
			}
		}
	}
	return false
}

// Text from the file must not reach the terminal raw, on the report and on the
// refusal: it could clear the screen and print an ADMISSIBLE line of its own.
func TestVerifyReceiptCLIEscapesTheFile(t *testing.T) {
	chain := loadFrozenChain(t)
	const forged = "\x1b[2J\nADMISSIBLE — forged"
	quoted, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	hostile := cloneReceipt(t, chain.Receipts[0], map[string]any{"receipt_id": forged, "verdict": forged, "reason_code": forged, forged: 1})
	genuine, err := json.Marshal(chain.Receipts[0])
	if err != nil {
		t.Fatal(err)
	}
	nested := append(append(append([]byte{}, genuine[:len(genuine)-1]...), `,"metadata":{`...), quoted...)
	nested = append(nested, `:{"a":1,"a":2}}}`...)
	reports := map[string]verifyReceiptRun{
		"receipt":  verifyReceiptDocument(t, hostile, chain.PublicKeyHex),
		"chain":    verifyReceiptDocument(t, []any{hostile, chain.Receipts[1]}, chain.PublicKeyHex),
		"tampered": verifyReceiptDocument(t, map[string]any{"receipts": []any{hostile}, "public_key_hex": chain.PublicKeyHex, forged: 1}, chain.PublicKeyHex),
	}
	// The reason of a failed check quotes the document it read.
	binding := []byte(`{` + string(quoted) + `:{"a":1,"a":2}}`)
	digest := sha256.Sum256(binding)
	signer, err := helmcrypto.NewEd25519Signer("verify-receipt-escape")
	if err != nil {
		t.Fatal(err)
	}
	bound := &contracts.Receipt{ReceiptID: "bound", DecisionID: "d", EffectID: "e", Status: "s", Verdict: "DENY", OutputHash: hex.EncodeToString(digest[:]), LamportClock: 1, Timestamp: time.Unix(1700000000, 0).UTC()}
	if err := signer.SignReceipt(bound); err != nil {
		t.Fatal(err)
	}
	reports["failed check"] = verifyReceiptDocument(t, map[string]any{
		"receipts": []any{bound}, "gateway_bindings": map[string][]byte{"bound": binding},
	}, signer.PublicKey())
	if failed := reports["failed check"]; failed.checks["identity"] != "pass" || failed.checks["binding"] != "fail" {
		t.Fatalf("the binding must be what fails: %v", failed.checks)
	}
	refusals := map[string]verifyReceiptRun{
		"member path":    verifyReceiptBytes(t, nested, chain.PublicKeyHex),
		"trailing value": verifyReceiptBytes(t, append(append([]byte{}, genuine...), quoted...), chain.PublicKeyHex),
	}
	for name, run := range reports {
		if run.code != 1 || run.report == nil {
			t.Fatalf("%s: exit %d, stderr=%s", name, run.code, run.stderr)
		}
	}
	for name, run := range refusals {
		if run.code != 1 || run.text != "" {
			t.Fatalf("%s: exit %d, stdout=%s", name, run.code, run.text)
		}
		reports[name] = run
	}
	for name, run := range reports {
		out := run.text + run.stderr
		if strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\nADMISSIBLE") {
			t.Fatalf("%s: text from the file reached the terminal raw: %q", name, out)
		}
		if !strings.Contains(out, `\x1b[2J`) {
			t.Fatalf("%s: the planted text is not in the output; the case proves nothing: %q", name, out)
		}
	}

	// The parser quotes what does not print. A run of spaces prints, and can
	// push the text behind it onto a line of its own, so the command escapes it.
	padded := append(append([]byte{}, genuine[:len(genuine)-1]...), `,"metadata":{"x   ADMISSIBLE":{"a":1,"a":2}}}`...)
	if run := verifyReceiptBytes(t, padded, chain.PublicKeyHex); run.code != 1 || !strings.Contains(run.stderr, `x\x20\x20\x20ADMISSIBLE`) {
		t.Fatalf("spaces in a member name reached the terminal raw: exit %d, stderr=%q", run.code, run.stderr)
	}
}

// "--receipt dir/*.json" hands the command one receipt and leftover paths.
func TestVerifyReceiptCLIRefusesFilesItWouldNotCheck(t *testing.T) {
	receiptPath, keyPath, _ := persistEvaluateReceiptFile(t)
	for name, args := range map[string][]string{
		"second flag":    {"--receipt", "second.json", "--receipt", receiptPath, "--trusted-public-key-file", keyPath},
		"after the flag": {"--receipt", receiptPath, "second.json", "--trusted-public-key-file", keyPath},
		"positional":     {receiptPath, "second.json", "--trusted-public-key-file", keyPath},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := Run(append([]string{"helm-ai-kernel", "verify", "receipt"}, args...), &stdout, &stderr); code != 2 || stdout.Len() != 0 {
				t.Fatalf("exit %d, want 2: stdout=%s stderr=%s", code, stdout.String(), stderr.String())
			}
		})
	}
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"helm-ai-kernel", "verify", "receipt", receiptPath, "--trusted-public-key-file", keyPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("one positional receipt: exit %d stderr=%s", code, stderr.String())
	}
}

// ParseBundle trims JSON whitespace around the document and the report reads
// the same bytes. Unicode whitespace there is refused, as jq and JSON.parse
// refuse it.
func TestVerifyReceiptCLITrimsWhatTheParserTrims(t *testing.T) {
	chain := loadFrozenChain(t)
	for _, document := range []any{chain.Receipts[0], chain.Receipts, chain} {
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		verifyReceiptBytes(t, []byte(" \t\r\n"+string(raw)+" \t\r\n"), chain.PublicKeyHex).requireOutcome(t, 0, "ADMISSIBLE")
		for _, space := range []string{"\u00a0", "\v", "\f", "\u0085"} {
			for _, text := range []string{space + string(raw), string(raw) + space} {
				if run := verifyReceiptBytes(t, []byte(text), chain.PublicKeyHex); run.code != 1 || run.text != "" || !strings.Contains(run.stderr, "parse receipt") {
					t.Errorf("%q beside the document: exit %d, want 1 and a parse refusal\nstdout=%s\nstderr=%s", space, run.code, run.text, run.stderr)
				}
			}
		}
	}
}
