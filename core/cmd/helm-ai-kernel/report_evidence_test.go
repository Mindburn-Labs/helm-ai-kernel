// quantum_posture: report tests check classical Ed25519 receipt signatures only;
// no post-quantum cryptographic control is implemented or claimed.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	helmcrypto "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/crypto"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/store"
)

// reportDB writes a receipt database with fill and returns its path.
func reportDB(t *testing.T, fill func(*store.SQLiteReceiptStore)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "helm.db")
	db, err := openLiteSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	receipts, err := store.NewSQLiteReceiptStore(db)
	if err != nil {
		t.Fatal(err)
	}
	fill(receipts)
	return path
}

func trustedKeyFile(t *testing.T, signer *helmcrypto.Ed25519Signer) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.pub")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(signer.PublicKeyBytes())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// assertNoConclusion holds that a report draws no conclusion that belongs to
// the evidence verifier or to an auditor.
func assertNoConclusion(t *testing.T, output string) {
	t.Helper()
	for _, word := range []string{"VERIFIED", "MET", "PARTIAL"} {
		for field := range strings.FieldsFuncSeq(output, func(r rune) bool { return !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ_", r) }) {
			if field == word || field == "NOT_"+word {
				t.Fatalf("report says %s:\n%s", field, output)
			}
		}
	}
}

func reportJSON(t *testing.T, args ...string) (int, map[string]any) {
	t.Helper()
	code, stdout, stderr := runCLI(t, "report", append(args, "--json")...)
	var report map[string]any
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("report JSON: %v\nstdout=%q stderr=%q", err, stdout, stderr)
	}
	return code, report
}

func TestReportWithoutReceiptsHasNothingToReport(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "helm.db")
	for name, path := range map[string]string{
		"no database":    missing,
		"empty database": reportDB(t, func(*store.SQLiteReceiptStore) {}),
	} {
		t.Run(name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "report.txt")
			code, stdout, stderr := runCLI(t, "report", "--standard", "dora", "--db", path, "--output", output)
			if code != 1 || !strings.Contains(stderr, "nothing to report") || !strings.Contains(stderr, path) {
				t.Fatalf("exit=%d stderr=%q, want 1 and \"nothing to report\" with the database", code, stderr)
			}
			assertCleanStdout(t, stdout)
			if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a report about nothing was written (%v)", err)
			}

			code, report := reportJSON(t, "--standard", "dora", "--db", path)
			chain, _ := report["chain_integrity"].(map[string]any)
			if code != 1 || chain["verified"] != false {
				t.Fatalf("exit=%d chain_integrity=%v, want 1 and verified=false", code, chain)
			}
			for _, row := range report["requirements"].([]any) {
				if status := row.(map[string]any)["status"]; status != "NO_EVIDENCE" {
					t.Errorf("requirement %v, want NO_EVIDENCE", row)
				}
			}
		})
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a report created the database it could not find (%v)", err)
	}
}

// TestReportSaysWhatItChecked covers two sessions, each with its own chain and
// its own clock from 1.
func TestReportSaysWhatItChecked(t *testing.T) {
	signer, stranger := newLiteBackupSigner(t), newLiteBackupSigner(t)
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, signer, "session-a", 3)
		appendSignedLiteReceipts(t, receipts, signer, "session-b", 2)
	})

	t.Run("without a key", func(t *testing.T) {
		code, stdout, stderr := runCLI(t, "report", "--db", path, "--standard", "dora")
		if code != 0 {
			t.Fatalf("exit = %d, want 0; stdout=%s stderr=%s", code, stdout, stderr)
		}
		assertNoConclusion(t, stdout)
		for _, want := range []string{"3 links recomputed", "5 receipts in 2 chains", "not checked", "--trusted-public-key-file"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("report does not say %q:\n%s", want, stdout)
			}
		}
		code, report := reportJSON(t, "--db", path)
		chain := report["chain_integrity"].(map[string]any)
		if code != 0 || chain["verified"] != true || chain["hash_links"] != "ok" || chain["signatures"] != "not_checked" {
			t.Fatalf("exit=%d chain_integrity=%v, want intact links and unchecked signatures", code, chain)
		}
	})
	t.Run("under the key", func(t *testing.T) {
		code, report := reportJSON(t, "--db", path, "--trusted-public-key-file", trustedKeyFile(t, signer))
		chain := report["chain_integrity"].(map[string]any)
		if code != 0 || chain["verified"] != true || chain["signatures"] != "ok" {
			t.Fatalf("exit=%d chain_integrity=%v, want signatures ok", code, chain)
		}
	})
	t.Run("under another key", func(t *testing.T) {
		code, stdout, _ := runCLI(t, "report", "--db", path, "--trusted-public-key-file", trustedKeyFile(t, stranger))
		if code != 1 || !strings.Contains(stdout, "FAILED") {
			t.Fatalf("exit=%d, want 1 and FAILED:\n%s", code, stdout)
		}
		code, report := reportJSON(t, "--db", path, "--trusted-public-key-file", trustedKeyFile(t, stranger))
		if chain := report["chain_integrity"].(map[string]any); code != 1 || chain["verified"] != false || chain["signatures"] != "failed" {
			t.Fatalf("exit=%d chain_integrity=%v, want failed signatures", code, chain)
		}
	})
	t.Run("without the key file", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "report.txt")
		if code, _, _ := runCLI(t, "report", "--db", path, "--output", output, "--trusted-public-key-file", path+".missing"); code != 2 {
			t.Fatalf("exit = %d, want 2", code)
		}
		if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a refused report was written (%v)", err)
		}
	})
}

// TestReportFindsABrokenLink covers receipts whose clock advances and whose
// hashes do not link. The clock was the only thing checked.
func TestReportFindsABrokenLink(t *testing.T) {
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		for i, id := range []string{"receipt-a", "receipt-b"} {
			if err := receipts.Store(t.Context(), &contracts.Receipt{
				ReceiptID: id, DecisionID: "decision-" + id, EffectID: "effect-" + id, Status: "ALLOW",
				LamportClock: uint64(i + 1), PrevHash: strings.Repeat("0", 64), Timestamp: time.Unix(int64(i+1), 0).UTC(),
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
	code, stdout, _ := runCLI(t, "report", "--db", path)
	if code != 1 || !strings.Contains(stdout, "FAILED") || !strings.Contains(stdout, "receipt-b") {
		t.Fatalf("exit=%d, want 1 and the receipt whose link is broken:\n%s", code, stdout)
	}
}

// changeReportDB runs one statement on a report database.
func changeReportDB(t *testing.T, path, statement string) {
	t.Helper()
	db, err := openLiteSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), statement); err != nil {
		t.Fatal(err)
	}
}

func TestReportFindsAMissingFirstReceipt(t *testing.T) {
	signer := newLiteBackupSigner(t)
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, signer, "session-a", 3)
	})
	changeReportDB(t, path, `DELETE FROM receipts WHERE lamport_clock = 1`)
	code, report := reportJSON(t, "--db", path, "--trusted-public-key-file", trustedKeyFile(t, signer))
	if chain := report["chain_integrity"].(map[string]any); code != 1 || chain["verified"] != false || chain["hash_links"] != "failed" {
		t.Fatalf("exit=%d chain_integrity=%v, want 1 and a failed link", code, chain)
	}
}

// TestReportFindsAMissingReceiptBesideAnEmptyEnvelope holds that a receipt of
// this version does not pass for one of a version that stored less.
func TestReportFindsAMissingReceiptBesideAnEmptyEnvelope(t *testing.T) {
	signer := newLiteBackupSigner(t)
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, signer, "session-a", 3)
	})
	changeReportDB(t, path, `DELETE FROM receipts WHERE lamport_clock = 2`)
	changeReportDB(t, path, `UPDATE receipts SET receipt_envelope = NULL WHERE lamport_clock = 3`)
	code, report := reportJSON(t, "--db", path, "--trusted-public-key-file", trustedKeyFile(t, signer))
	if chain := report["chain_integrity"].(map[string]any); code != 1 || chain["verified"] != false || chain["hash_links"] != "failed" {
		t.Fatalf("exit=%d chain_integrity=%v, want 1 and a failed link", code, chain)
	}
}

// TestReportDoesNotFailReceiptsItCannotHash covers rows of a version that did
// not store the whole receipt.
func TestReportDoesNotFailReceiptsItCannotHash(t *testing.T) {
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, newLiteBackupSigner(t), "session-a", 3)
	})
	changeReportDB(t, path, `UPDATE receipts SET receipt_envelope = NULL, chain_hash = '', signature_version = ''`)
	code, report := reportJSON(t, "--db", path)
	if chain := report["chain_integrity"].(map[string]any); code != 0 || chain["verified"] != false || chain["hash_links"] != "not_checked" || chain["links_not_checked"] != 2.0 {
		t.Fatalf("exit=%d chain_integrity=%v, want 0 and two links not checked", code, chain)
	}
}

func TestReportRefusesMoreReceiptsThanItReads(t *testing.T) {
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, newLiteBackupSigner(t), "session-a", 3)
	})
	limit := reportReceiptLimit
	t.Cleanup(func() { reportReceiptLimit = limit })
	reportReceiptLimit = 2
	if code, stdout, stderr := runCLI(t, "report", "--db", path); code != 2 || stdout != "" || !strings.Contains(stderr, "holds 3 receipts") {
		t.Fatalf("exit=%d stdout=%q stderr=%q, want 2 and the number of receipts", code, stdout, stderr)
	}
}

// TestReportOfOneReceiptDoesNotCallItAChain holds that a chain of one has no
// link to check.
func TestReportOfOneReceiptDoesNotCallItAChain(t *testing.T) {
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, newLiteBackupSigner(t), "session-a", 1)
	})
	code, report := reportJSON(t, "--db", path)
	if chain := report["chain_integrity"].(map[string]any); code != 0 || chain["verified"] != false || chain["hash_links"] != "not_applicable" {
		t.Fatalf("exit=%d chain_integrity=%v, want 0 and no link checked", code, chain)
	}
}

// TestReportNamesEvidenceAndNoVerdict covers every standard the flag lists.
func TestReportNamesEvidenceAndNoVerdict(t *testing.T) {
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, newLiteBackupSigner(t), "session-a", 2)
	})
	for _, standard := range reportStandards {
		t.Run(standard, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, "report", "--db", path, "--standard", standard)
			if code != 0 {
				t.Fatalf("exit = %d, stderr=%q", code, stderr)
			}
			assertNoConclusion(t, stdout)
			if !strings.Contains(stdout, "does not decide whether a requirement is met") {
				t.Errorf("report does not state its limit:\n%s", stdout)
			}
			switch standard {
			case "dora":
				if !strings.Contains(stdout, "DORA Art 24") || strings.Contains(stdout, "DORA Art 15") {
					t.Errorf("resilience testing is Art 24, not Art 15:\n%s", stdout)
				}
			case "sec":
				if strings.Contains(stdout, "AI Oversight") {
					t.Errorf("report cites a rule that does not exist:\n%s", stdout)
				}
			case "fca", "mica", "hipaa", "soc2":
				if !strings.Contains(stdout, "no list of requirements for "+standard) {
					t.Errorf("report does not say that it has no list for %s:\n%s", standard, stdout)
				}
			}
		})
	}

	_, report := reportJSON(t, "--db", path, "--standard", "dora")
	statuses := map[any]bool{}
	for _, row := range report["requirements"].([]any) {
		statuses[row.(map[string]any)["status"]] = true
	}
	delete(statuses, "NO_EVIDENCE")
	if len(statuses) != 1 || !statuses["EVIDENCE_PRESENT"] {
		t.Errorf("statuses = %v, want EVIDENCE_PRESENT and no conclusion", statuses)
	}
}

func TestReportCountsOnlyDenialsAsDenied(t *testing.T) {
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		for i, verdict := range []string{"ALLOW", "DENY", "ESCALATE"} {
			if err := receipts.Store(t.Context(), &contracts.Receipt{
				ReceiptID: verdict, DecisionID: verdict, EffectID: verdict, Status: verdict, SessionID: verdict,
				LamportClock: uint64(i + 1), Timestamp: time.Unix(int64(i+1), 0).UTC(),
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
	_, report := reportJSON(t, "--db", path)
	summary := report["summary"].(map[string]any)
	if summary["allowed_actions"] != 1.0 || summary["denied_actions"] != 1.0 || summary["other_actions"] != 1.0 {
		t.Fatalf("summary = %v, want one allowed, one denied and one other", summary)
	}
}

func TestReportRefusesAFilterItCannotRead(t *testing.T) {
	path := reportDB(t, func(receipts *store.SQLiteReceiptStore) {
		appendSignedLiteReceipts(t, receipts, newLiteBackupSigner(t), "session-a", 2)
	})
	for _, args := range [][]string{{"--since", "yesterday"}, {"--until", "tomorrow"}, {"--period", "decade"}, {"--standard", "nist"}, {"stray"}} {
		if code, stdout, stderr := runCLI(t, "report", append([]string{"--db", path}, args...)...); code != 2 || stdout != "" || !strings.Contains(stderr, args[len(args)-1]) {
			t.Errorf("report %q: exit=%d stdout=%q stderr=%q, want 2 and the value", args, code, stdout, stderr)
		}
	}

	code, _, stderr := runCLI(t, "report", "--db", path, "--until", "2001-01-01T00:00:00Z")
	if code != 1 || !strings.Contains(stderr, "no receipts of this period") {
		t.Errorf("exit=%d stderr=%q, want 1 and the reason", code, stderr)
	}
}
