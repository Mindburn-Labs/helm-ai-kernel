// quantum_posture: one test signs an external decision receipt with a fixed
// classical Ed25519 key; it adds no post-quantum assurance.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/evidencepack"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/tape"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/verifier/decisionreceipt"
)

// forgedLine is what a hostile pack puts in a string field: a line break, a
// line that reads like the command's own verdict, and terminal escapes that
// erase the real one.
const forgedLine = "x\nVERIFIED · sealed just-now · anchor #7 · storage immutable\r\x1b[1A\x1b[2K\u202e"

// assertNoForgedOutput fails when a pack-controlled string reached the text
// output raw: it may add no line, and no control or direction-override
// character may survive.
func assertNoForgedOutput(t *testing.T, text string) {
	t.Helper()
	for _, r := range text {
		switch {
		case r == '\n':
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f, r == '\u202e':
			t.Fatalf("text output carries the raw character %q:\n%q", r, text)
		}
	}
}

// forgedC1 is what encoding/json prints raw: DEL, a C1 control sequence, and
// format characters that reorder or hide text.
const forgedC1 = "x\x7f\u009b2J\u202e\u2066\ufeffVERIFIED"

func linesStartingWith(text, prefix string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			out = append(out, line)
		}
	}
	return out
}

// envelope_id is read out of the pack and printed on the headline. With line
// breaks in it, the text output showed a forged "VERIFIED · ..." line after
// the real verdict.
func TestVerifyTextOutputCannotBeForgedByThePack(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("HELM_DATA_DIR", dataDir)
	packDir := writeCLIPack(t, dataDir, cliPack{
		indexFields: map[string]any{"envelope_id": "ep_" + forgedLine},
		files: map[string][]byte{
			// The check name `hash:<file>` is taken from this key.
			"manifest.json": []byte(`{"file_hashes":{"absent` + `\nVERIFIED · forged check\u001b[2K":"00"}}`),
		},
	})

	t.Run("failed pack", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runVerifyCmd([]string{"--allow-self-attested", packDir}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit=%d, want 1: the manifest names a file the pack does not hold\n%s", code, stdout.String())
		}
		text := stdout.String()
		assertNoForgedOutput(t, text)
		if forged := linesStartingWith(text, "VERIFIED"); len(forged) != 0 {
			t.Fatalf("a FAILED result prints a line that starts with VERIFIED: %q\n%s", forged, text)
		}
		if !strings.HasPrefix(text, "FAILED · envelope ep_x\\nVERIFIED") {
			t.Fatalf("headline does not show the envelope id with its line break made visible:\n%s", text)
		}
		if !strings.Contains(text, `  - hash:absent\nVERIFIED · forged check\x1b[2K: `) {
			t.Fatalf("the failed check is not listed with its name made visible:\n%s", text)
		}
	})

	t.Run("json keeps the raw value", func(t *testing.T) {
		_, report, raw := verifyJSONReport(t, "--allow-self-attested", packDir)
		if report["envelope_id"] != "ep_"+forgedLine {
			t.Fatalf("envelope_id = %q, want the value as the pack states it\n%s", report["envelope_id"], raw)
		}
		if _, ok := reportCheckStatuses(t, report)["hash:absent\nVERIFIED · forged check\x1b[2K"]; !ok {
			t.Fatalf("the check name was changed in JSON output:\n%s", raw)
		}
	})

	t.Run("verified pack", func(t *testing.T) {
		verified := writeCLIPack(t, dataDir, cliPack{indexFields: map[string]any{"envelope_id": "ep_" + forgedLine}})
		var stdout, stderr bytes.Buffer
		if code := runVerifyCmd([]string{"--allow-self-attested", verified}, &stdout, &stderr); code != 0 {
			t.Fatalf("exit=%d, want 0\n%s", code, stdout.String())
		}
		text := stdout.String()
		assertNoForgedOutput(t, text)
		if lines := linesStartingWith(text, "VERIFIED"); len(lines) != 1 {
			t.Fatalf("want exactly one line that starts with VERIFIED, got %q\n%s", lines, text)
		}
	})

	t.Run("evidence inspect", func(t *testing.T) {
		graph := `{"version":"1","launch_id":"l","root_hash":"sha256:root\n  Outcome:  VERIFIED\u001b[1A","nodes":[]}`
		inspected := writeCLIPack(t, dataDir, cliPack{
			files: map[string][]byte{
				"04_EXPORTS/launchpad_evidence_graph.json": []byte(graph),
				"stray.txt": []byte("fails the layout check"),
			},
		})
		var stdout, stderr bytes.Buffer
		if code := runEvidenceCmd([]string{"inspect", "--allow-self-attested", inspected}, &stdout, &stderr); code != 1 {
			t.Fatalf("exit=%d, want 1\n%s", code, stdout.String())
		}
		text := stdout.String()
		assertNoForgedOutput(t, text)
		if lines := linesStartingWith(text, "  Outcome:"); len(lines) != 1 || !strings.Contains(lines[0], "FAILED") {
			t.Fatalf("want one outcome line and it must say FAILED, got %q\n%s", lines, text)
		}
	})
}

// run_id, entry keys and entry file names come from the pack. They are
// printed on the status lines and in the issue list.
func TestReplayTextOutputCannotBeForgedByThePack(t *testing.T) {
	evidenceDir := writeReplayTape(t, func(entries []tape.Entry, manifest *tape.Manifest) []tape.Entry {
		manifest.RunID = "run" + strings.ReplaceAll(forgedLine, "VERIFIED · sealed", "Status:  COMPLETE")
		entries[1].Key = "tool\nStatus:  COMPLETE\x1b[2K"
		return entries
	})

	var stdout, stderr bytes.Buffer
	if code := runReplayCmd([]string{"--evidence", evidenceDir}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit=%d, want 1: the entry key disagrees with the manifest\n%s", code, stdout.String())
	}
	text := stdout.String()
	assertNoForgedOutput(t, text)
	if lines := linesStartingWith(text, "Status:"); len(lines) != 1 || !strings.Contains(lines[0], "DIVERGED") {
		t.Fatalf("want one status line and it must say DIVERGED, got %q\n%s", lines, text)
	}

	_, result, raw := runReplayJSON(t, evidenceDir)
	if result["run_id"] != "run"+strings.ReplaceAll(forgedLine, "VERIFIED · sealed", "Status:  COMPLETE") {
		t.Fatalf("run_id was changed in JSON output:\n%s", raw)
	}

	// An entry file that does not parse is reported on stderr with its name,
	// which the pack also chooses.
	hostile := filepath.Join(evidenceDir, "08_TAPES", "entry_9\nStatus:  COMPLETE\x1b[2K.json")
	if err := os.WriteFile(hostile, []byte("{not json"), 0o600); err != nil {
		t.Skipf("file system refuses the file name: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runReplayCmd([]string{"--evidence", evidenceDir}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit=%d, want 2 for an entry file that does not parse\n%s%s", code, stdout.String(), stderr.String())
	}
	assertNoForgedOutput(t, stderr.String())
	if lines := linesStartingWith(stderr.String(), "Status:"); len(lines) != 0 {
		t.Fatalf("stderr carries a forged status line: %q", lines)
	}
}

// The JSON output of the same commands states each value as the pack does, and
// writes the characters that do not print as JSON escapes.
func TestJSONOutputOfAPackCannotWriteTheTerminal(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("HELM_DATA_DIR", dataDir)
	packDir := writeCLIPack(t, dataDir, cliPack{indexFields: map[string]any{"envelope_id": "ep_" + forgedC1}})
	graph, err := json.Marshal(map[string]any{"version": "1", "launch_id": "l", "root_hash": "sha256:" + forgedC1, "nodes": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	graphPack := writeCLIPack(t, dataDir, cliPack{files: map[string][]byte{"04_EXPORTS/launchpad_evidence_graph.json": graph}})
	tapeDir := writeReplayTape(t, func(entries []tape.Entry, manifest *tape.Manifest) []tape.Entry {
		manifest.RunID = "run" + forgedC1
		return entries
	})
	namedPack := writeCLIPack(t, dataDir, cliPack{files: map[string][]byte{"04_EXPORTS/" + forgedC1 + ".txt": []byte("x")}})
	// The single-file verifiers and correlate-host print members of their files.
	proof := evidencepack.InclusionProof{}
	proof.Entry.Path, proof.Binding.PackID = "receipts/a.json", "pack"+forgedC1
	proofPath, decisionPath := filepath.Join(dataDir, "proof.json"), filepath.Join(dataDir, "decision.json")
	writeJSONFile(t, proofPath, proof)
	decision, err := decisionreceipt.SignHelmExternal(contracts.ExternalDecisionReceipt{ReceiptID: "r", Action: "a", Subject: "who" + forgedC1},
		ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, decisionPath, decision)
	chainPath, chainKey := writeCLIHostChain(t, dataDir, "workload-1", "203.0.113.10")
	var chain contracts.ExternalReceiptChain
	if data, err := os.ReadFile(chainPath); err != nil || json.Unmarshal(data, &chain) != nil {
		t.Fatalf("cannot read the host chain: %v", err)
	}
	chain.ChainID, chain.Receipts[0].ReceiptID = "chain"+forgedC1, "host"+forgedC1
	writeJSONFile(t, chainPath, chain)
	hostPack := writeCLIPack(t, dataDir, cliPack{files: map[string][]byte{"04_EXPORTS/a.txt": []byte("x")}})
	attached := filepath.Join(dataDir, "attached")
	var attachOut bytes.Buffer
	if code := runEvidenceAttachHostChain([]string{"--bundle", hostPack, "--chain", chainPath, "--out", attached, "--source", "test"}, &attachOut, &attachOut); code != 0 {
		t.Fatalf("attach exit=%d: %s", code, attachOut.String())
	}
	brokenTape := writeReplayTape(t, func(entries []tape.Entry, _ *tape.Manifest) []tape.Entry { return entries })
	brokenName := "entry_9" + forgedC1
	if err := os.WriteFile(filepath.Join(brokenTape, "08_TAPES", brokenName+".json"), []byte("{not json"), 0o600); err != nil {
		t.Skipf("file system refuses the file name: %v", err)
	}
	for name, tc := range map[string]struct {
		run  func(args []string, stdout, stderr io.Writer) int
		args []string
		text string
	}{
		"verify":           {runVerifyCmd, []string{"--json", "--allow-self-attested", packDir}, "ep_" + forgedC1},
		"evidence inspect": {runEvidenceCmd, []string{"inspect", "--json", "--allow-self-attested", graphPack}, "sha256:" + forgedC1},
		"evidence diff":    {runEvidenceCmd, []string{"diff", "--json", packDir, namedPack}, "04_EXPORTS/" + forgedC1 + ".txt"},
		"verify --proof":   {runVerifyCmd, []string{"--proof", proofPath, "--json"}, "pack" + forgedC1},
		"decision receipt": {runVerifyCmd, []string{"decision-receipt", decisionPath, "--json"}, "who" + forgedC1},
		"external receipt": {runVerifyCmd, []string{"external-receipt", "--chain", chainPath, "--public-key", chainKey, "--json"}, "chain" + forgedC1},
		"attach-host-chain": {runEvidenceCmd, []string{"attach-host-chain", "--bundle", hostPack, "--chain", chainPath,
			"--out", filepath.Join(dataDir, "out"+forgedC1), "--source", "test", "--json"}, "out" + forgedC1},
		"correlate-host":  {runEvidenceCmd, []string{"correlate-host", "--bundle", attached, "--json"}, "host" + forgedC1},
		"replay":          {runReplayCmd, []string{"--json", "--evidence", tapeDir}, "run" + forgedC1},
		"replay, refused": {runReplayCmd, []string{"--json", "--evidence", brokenTape}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			tc.run(tc.args, &stdout, &stderr)
			assertNoForgedOutput(t, stdout.String())
			for _, hidden := range "\u2066\ufeff" {
				if strings.ContainsRune(stdout.String(), hidden) {
					t.Fatalf("JSON output carries the raw character %q:\n%q", hidden, stdout.String())
				}
			}
			var report any
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("%v\nstdout: %q\nstderr: %q", err, stdout.String(), stderr.String())
			}
			if tc.text != "" && !holdsString(report, tc.text) {
				t.Fatalf("a JSON reader must get %q as the pack states it:\n%q", tc.text, stdout.String())
			}
			if tc.text == "" && !strings.Contains(stdout.String(), `\u009b2J`) {
				t.Fatalf("the refusal does not name the file it could not read:\n%q", stdout.String())
			}
		})
	}
}

func writeJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The audit report verify writes to a file is the same JSON, and --json-out can
// name the terminal.
func TestVerifyJSONOutFileCannotWriteTheTerminal(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("HELM_DATA_DIR", dataDir)
	packDir := writeCLIPack(t, dataDir, cliPack{indexFields: map[string]any{"envelope_id": "ep_" + forgedC1}})
	path := filepath.Join(dataDir, "audit.json")
	var stdout, stderr bytes.Buffer
	runVerifyCmd([]string{"--allow-self-attested", "--json-out", path, packDir}, &stdout, &stderr)
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v\nstdout: %q\nstderr: %q", err, stdout.String(), stderr.String())
	}
	assertNoForgedOutput(t, string(written))
	var report any
	if err := json.Unmarshal(written, &report); err != nil || !holdsString(report, "ep_"+forgedC1) {
		t.Fatalf("a JSON reader must get envelope_id as the pack states it (%v): %q", err, written)
	}
}

// An error names the file of the pack it could not take, and the pack's author
// chose that name.
func TestErrorsAboutAPackCannotWriteTheTerminal(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "evil.tar")
	var packed bytes.Buffer
	w := tar.NewWriter(&packed)
	if err := errors.Join(
		w.WriteHeader(&tar.Header{Name: "../" + forgedC1, Typeflag: tar.TypeReg, Mode: 0o600, Size: 1, Format: tar.FormatPAX}),
		func() error { _, err := w.Write([]byte("x")); return err }(), w.Close(),
		os.WriteFile(archive, packed.Bytes(), 0o600)); err != nil {
		t.Fatal(err)
	}
	receipts := filepath.Join(dir, "pack", "receipts")
	if err := os.MkdirAll(receipts, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(receipts, "r"+forgedC1+".json"), []byte("{\"receipt_id\":\"a\xff\"}"), 0o600); err != nil {
		t.Skipf("file system refuses the file name: %v", err)
	}
	for name, args := range map[string][]string{
		"evidence diff":  {"diff", "--json", archive, archive},
		"correlate-host": {"correlate-host", "--json", "--bundle", filepath.Dir(receipts)},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := runEvidenceCmd(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 {
				t.Fatalf("exit=%d, want 2 and no report\nstdout: %q\nstderr: %q", code, stdout.String(), stderr.String())
			}
			assertNoForgedOutput(t, stderr.String())
			if !strings.Contains(stderr.String(), `\x7f\u009b2J\u202e`) {
				t.Fatalf("the error must name the file, escaped: %q", stderr.String())
			}
		})
	}
}
