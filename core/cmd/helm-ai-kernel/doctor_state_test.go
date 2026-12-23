// quantum_posture: doctor tests exercise classical Ed25519 key files only; no
// post-quantum cryptographic control is implemented or claimed.
package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// doctorHome gives doctor an empty home and returns its data folder, which is
// not created.
func doctorHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("HELM_DATA_DIR", "")
	t.Setenv("HELM_CONFIG_PATH", "")
	t.Setenv("HELM_PRODUCTION", "")
	t.Setenv("DATABASE_URL", "")
	t.Chdir(t.TempDir())
	return filepath.Join(home, ".helm-ai-kernel")
}

func doctorJSON(t *testing.T) (int, doctorReport) {
	t.Helper()
	code, stdout, stderr := runCLI(t, "doctor", "--json")
	var report doctorReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("doctor --json: %v\nstdout=%q stderr=%q", err, stdout, stderr)
	}
	return code, report
}

// TestDoctorOnAFreshMachine holds that nothing is broken before setup: no
// check fails, the machine is not called healthy, and each warning names a
// command that changes something.
func TestDoctorOnAFreshMachine(t *testing.T) {
	doctorHome(t)
	code, report := doctorJSON(t)
	if code != 1 || report.Summary.Fail != 0 {
		t.Fatalf("exit=%d summary=%+v, want 1 and no failure", code, report.Summary)
	}
	if report.Healthy {
		t.Fatal("a machine without a data folder and a key is reported healthy")
	}
	for _, check := range report.Checks {
		switch check.Name {
		case "crypto_keys", "data_directory", "setup_lifecycle":
			if check.Status != statusWarn || !strings.Contains(check.Suggestion, "helm-ai-kernel setup <client>") {
				t.Errorf("%+v, want a warning that names setup <client>", check)
			}
		case "configuration", "database", "policy_bundles", "evidence_store":
			if check.Status != statusWarn || !strings.Contains(check.Suggestion, "helm-ai-kernel quickstart") {
				t.Errorf("%+v, want a warning that names quickstart", check)
			}
		}
	}
	if code, _, _ := runCLI(t, "doctor"); code != 1 {
		t.Fatalf("text exit = %d, want 1 like JSON", code)
	}
}

// TestDoctorAcceptsTheKeyThatSetupWrites covers the key file of setup, which
// ends in .seed.
func TestDoctorAcceptsTheKeyThatSetupWrites(t *testing.T) {
	dataDir := doctorHome(t)
	if _, err := ensureLocalWorkstationSigningSeed(dataDir); err != nil {
		t.Fatal(err)
	}
	if result := checkCryptoKeys(false); result.Status != statusPass || result.Detail != "key at "+workstationSigningSeedPath(dataDir) {
		t.Fatalf("crypto result = %+v, want pass for the workstation key", result)
	}
	if code, report := doctorJSON(t); code != 1 || report.Summary.Fail != 0 || !report.Healthy {
		t.Fatalf("exit=%d healthy=%t summary=%+v, want 1, healthy and no failure", code, report.Healthy, report.Summary)
	}
}

// TestDoctorReadsQuickstartState covers the folder that quickstart, the fix
// doctor names, writes to.
func TestDoctorReadsQuickstartState(t *testing.T) {
	dataDir := doctorHome(t)
	writeTree(t, filepath.Join(dataDir, "quickstart"), map[string]string{
		"root.key":                            strings.Repeat("0f", 32),
		"root.pub":                            strings.Repeat("ab", 32),
		"helm.db":                             "",
		"evidence/README":                     "",
		"quickstart/oss_local_first_run.toml": "name = \"oss_local_first_run\"\n",
	})
	for _, check := range []checkFunc{checkCryptoKeys, checkDataDirectory, checkConfig, checkDatabase, checkPolicyBundles, checkEvidenceStore} {
		if result := check(false); result.Status != statusPass {
			t.Errorf("%+v, want pass", result)
		}
	}
}

// TestDoctorStillFails holds the states that are broken rather than new.
func TestDoctorStillFails(t *testing.T) {
	for name, tc := range map[string]struct {
		check checkFunc
		setup func(t *testing.T, dataDir string)
	}{
		"public key without its key": {checkCryptoKeys, func(t *testing.T, dataDir string) {
			writeTree(t, dataDir, map[string]string{"keys/workstation-ed25519.pub": strings.Repeat("ab", 32)})
		}},
		"key that does not match its public key": {checkCryptoKeys, func(t *testing.T, dataDir string) {
			if _, err := ensureLocalWorkstationSigningSeed(dataDir); err != nil {
				t.Fatal(err)
			}
			writeTree(t, dataDir, map[string]string{"keys/workstation-ed25519.pub": strings.Repeat("ab", 32)})
		}},
		"receipts without their key": {checkCryptoKeys, func(t *testing.T, dataDir string) {
			writeTree(t, dataDir, map[string]string{"root.pub": "ab"})
			if _, err := ensureLocalWorkstationSigningSeed(dataDir); err != nil {
				t.Fatal(err)
			}
		}},
		"HELM_DATA_DIR that does not exist": {checkDataDirectory, func(t *testing.T, dataDir string) {
			t.Setenv("HELM_DATA_DIR", filepath.Join(dataDir, "missing"))
		}},
		"data path that is a file": {checkDataDirectory, func(t *testing.T, dataDir string) {
			writeTree(t, filepath.Dir(dataDir), map[string]string{filepath.Base(dataDir): "x"})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.setup(t, doctorHome(t))
			if result := tc.check(false); result.Status != statusFail {
				t.Fatalf("%+v, want fail", result)
			}
			if code, report := doctorJSON(t); code != 2 || report.Healthy {
				t.Fatalf("exit=%d healthy=%t, want 2 and not healthy", code, report.Healthy)
			}
		})
	}
}

// TestDoctorCountsOnlyWhatItNames holds two files that were counted as
// something they are not.
func TestDoctorCountsOnlyWhatItNames(t *testing.T) {
	dataDir := doctorHome(t)
	writeTree(t, dataDir, map[string]string{
		"admin.key":                           "not a signing key",
		"quickstart/.helm-local-session.json": "{}",
	})
	if result := checkCryptoKeys(false); result.Status == statusPass {
		t.Errorf("an admin key passes for a signing key: %+v", result)
	}
	if result := checkPolicyBundles(false); result.Status == statusPass {
		t.Errorf("a session file passes for a policy bundle: %+v", result)
	}
}

func TestDoctorQuickstartSuggestionFollowsTheDataFolder(t *testing.T) {
	doctorHome(t)
	dir := filepath.Join(t.TempDir(), "helm data")
	t.Setenv("HELM_DATA_DIR", dir)
	if got, want := checkDatabase(false).Suggestion, "Run: helm-ai-kernel quickstart --data-dir "+shellQuote(dir); got != want {
		t.Fatalf("suggestion = %q, want %q", got, want)
	}
}
