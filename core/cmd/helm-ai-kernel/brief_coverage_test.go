package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readBrief returns the brief that was saved for the day, if one was.
func readBrief(t *testing.T) (map[string]any, bool) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("data", "briefs", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		return nil, false
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var brief map[string]any
	if err := json.Unmarshal(data, &brief); err != nil {
		t.Fatal(err)
	}
	return brief, true
}

func TestBriefInAnEmptyFolderMeasuresNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	code, stdout, stderr := runCLI(t, "brief", "daily")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "HEALTHY") || !strings.Contains(stdout, "NOT MEASURED") {
		t.Fatalf("stdout = %q, want NOT MEASURED", stdout)
	}
	// A count of zero would say that something was counted.
	if strings.Contains(stdout, "Incidents:") || strings.Contains(stdout, "Events:") {
		t.Fatalf("stdout = %q, want no counts", stdout)
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Fatalf("a brief about nothing wrote %v (%v)", entries, err)
	}
}

// TestBriefWithoutIncidentsDoesNotJudgeHealth holds that other records do not
// stand in for the incident records that health is read from.
func TestBriefWithoutIncidentsDoesNotJudgeHealth(t *testing.T) {
	t.Chdir(t.TempDir())
	events := filepath.Join("data", "events", "evolution.jsonl")
	if err := os.MkdirAll(filepath.Dir(events), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(events, []byte("{}\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "brief", "daily")
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%q", code, stderr)
	}
	for _, want := range []string{"NOT MEASURED", "Evolution Events:  2"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want %q", stdout, want)
		}
	}
	brief, saved := readBrief(t)
	if !saved || brief["system_health"] != "not_measured" {
		t.Fatalf("saved brief = %v, want system_health not_measured", brief)
	}
}

// TestBriefSaysWhatHealthIsReadFrom keeps the three measured values and names
// their source.
func TestBriefSaysWhatHealthIsReadFrom(t *testing.T) {
	for name, tc := range map[string]struct {
		severity, status, text, json string
	}{
		"resolved": {"high", "resolved", "HEALTHY", "healthy"},
		"critical": {"critical", "open", "CRITICAL", "critical"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeIncident(t, "incident-1", tc.severity, tc.status)
			code, stdout, stderr := runCLI(t, "brief", "daily")
			if code != 0 {
				t.Fatalf("exit = %d, stderr=%q", code, stderr)
			}
			if !strings.Contains(stdout, tc.text) || !strings.Contains(stdout, "from 1 incident record") {
				t.Fatalf("stdout = %q, want %s and its source", stdout, tc.text)
			}
			if brief, _ := readBrief(t); brief["system_health"] != tc.json {
				t.Fatalf("system_health = %v, want %s", brief["system_health"], tc.json)
			}
		})
	}
}

func writeIncident(t *testing.T, id, severity, status string) {
	t.Helper()
	if err := os.MkdirAll(incidentsDir(), 0o750); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(Incident{ID: id, Severity: severity, Status: status, Title: id})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incidentsDir(), id+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestCoverageDoesNotClaimAMeasurement holds that a command that measures
// nothing says so and does not exit 0.
func TestCoverageDoesNotClaimAMeasurement(t *testing.T) {
	code, stdout, stderr := runCLI(t, "coverage")
	if code != 1 || strings.Contains(stdout+stderr, "ready") {
		t.Fatalf("exit=%d stdout=%q stderr=%q, want 1 and no \"ready\"", code, stdout, stderr)
	}
	assertCleanStdout(t, stdout)
	if !strings.Contains(stderr, "measures nothing") {
		t.Fatalf("stderr = %q, want it to say nothing was measured", stderr)
	}
}
