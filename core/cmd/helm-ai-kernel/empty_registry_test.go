package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	mcppkg "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/mcp"
)

// freshRegistry points the CLI at a data directory nothing has written to.
func freshRegistry(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("HELM_DATA_DIR", t.TempDir())
	t.Setenv("HELM_BOUNDARY_REGISTRY_PATH", "")
}

// TestFreshRegistryListsNothing holds that a machine where no call was decided
// shows no decision, no server and no approval, and is told what to run next.
func TestFreshRegistryListsNothing(t *testing.T) {
	for _, tc := range []struct {
		args []string
		next string
	}{
		{[]string{"mcp", "receipts"}, "helm-ai-kernel mcp authorize-call"},
		{[]string{"mcp", "pending"}, "helm-ai-kernel mcp authorize-call"},
		{[]string{"mcp", "list"}, "helm-ai-kernel mcp authorize-call"},
		{[]string{"approvals", "list"}, "helm-ai-kernel approvals create"},
		{[]string{"boundary", "records"}, "helm-ai-kernel mcp authorize-call"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			freshRegistry(t)
			code, stdout, stderr := runCLI(t, tc.args[0], tc.args[1:]...)
			if code != 0 {
				t.Fatalf("exit = %d, want 0; stderr=%q", code, stderr)
			}
			// The rows are the data stream: a script that counts them must see none.
			assertCleanStdout(t, stdout)
			if !strings.HasPrefix(stderr, "No ") || !strings.Contains(stderr, tc.next) {
				t.Fatalf("stderr = %q, want an empty state that names %q", stderr, tc.next)
			}

			code, stdout, stderr = runCLI(t, tc.args[0], append(tc.args[1:], "--json")...)
			if code != 0 || strings.TrimSpace(stdout) != "[]" || stderr != "" {
				t.Fatalf("--json: exit=%d stdout=%q stderr=%q, want 0, [] and no stderr", code, stdout, stderr)
			}
		})
	}
}

// TestFilteredBoundaryRecordsDoNotClaimAnEmptyRegistry separates "no record"
// from "no record matches".
func TestFilteredBoundaryRecordsDoNotClaimAnEmptyRegistry(t *testing.T) {
	freshRegistry(t)
	if code, _, stderr := runCLI(t, "mcp", "authorize-call", "--server-id", "srv", "--tool-name", "file_read"); code != 1 {
		t.Fatalf("authorize-call exit = %d, want 1; stderr=%q", code, stderr)
	}
	code, stdout, stderr := runCLI(t, "boundary", "records", "--verdict", "ALLOW")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "match") {
		t.Fatalf("exit=%d stdout=%q stderr=%q, want 0, no rows and \"match\"", code, stdout, stderr)
	}
}

func TestVerifyOfAnUnknownRecordFailsAndSaysWhy(t *testing.T) {
	freshRegistry(t)
	code, stdout, _ := runCLI(t, "boundary", "verify", "boundary-record-bootstrap")
	if code != 1 || strings.Contains(stdout, "PASS") || !strings.Contains(stdout, "boundary record not found") {
		t.Fatalf("exit=%d stdout=%q, want 1 and \"boundary record not found\"", code, stdout)
	}
}

// TestVerifyNamesEachCheck holds that a PASS says which checks it stands for.
func TestVerifyNamesEachCheck(t *testing.T) {
	freshRegistry(t)
	_, stdout, _ := runCLI(t, "mcp", "authorize-call", "--server-id", "srv", "--tool-name", "file_read", "--json")
	var record contracts.ExecutionBoundaryRecord
	if err := json.Unmarshal([]byte(stdout), &record); err != nil {
		t.Fatalf("authorize-call JSON: %v\n%s", err, stdout)
	}
	code, stdout, stderr := runCLI(t, "boundary", "verify", record.RecordID)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%q", code, stderr)
	}
	for _, want := range []string{"record_hash: PASS", "receipt_binding: WARN"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout = %q, want %q", stdout, want)
		}
	}
}

// TestAuthorizeCallQuarantinesAServerItHasNotSeen holds that the server a
// denied call names is the server mcp pending then shows.
func TestAuthorizeCallQuarantinesAServerItHasNotSeen(t *testing.T) {
	freshRegistry(t)
	for range 2 {
		if code, _, stderr := runCLI(t, "mcp", "authorize-call", "--server-id", "srv", "--tool-name", "file_read"); code != 1 {
			t.Fatalf("authorize-call exit = %d, want 1; stderr=%q", code, stderr)
		}
	}
	code, stdout, stderr := runCLI(t, "mcp", "pending", "--json")
	if code != 0 {
		t.Fatalf("mcp pending exit = %d, stderr=%q", code, stderr)
	}
	var pending []mcppkg.ServerQuarantineRecord
	if err := json.Unmarshal([]byte(stdout), &pending); err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].ServerID != "srv" || pending[0].State != mcppkg.QuarantineQuarantined || pending[0].Reason == "" {
		t.Fatalf("pending = %+v, want srv alone, quarantined, with a reason", pending)
	}

	// A revocation outlives later calls.
	if code, _, stderr := runCLI(t, "mcp", "revoke", "--server-id", "srv"); code != 0 {
		t.Fatalf("mcp revoke exit = %d, stderr=%q", code, stderr)
	}
	if code, _, _ := runCLI(t, "mcp", "authorize-call", "--server-id", "srv", "--tool-name", "file_read"); code != 1 {
		t.Fatalf("authorize-call after revoke exit = %d, want 1", code)
	}
	_, stdout, _ = runCLI(t, "mcp", "get", "--server-id", "srv")
	if !strings.Contains(stdout, "state=revoked") {
		t.Fatalf("mcp get = %q, want state=revoked", stdout)
	}
}

// TestBoundaryStatusCountsQuarantinedServers replaces the constant 1.
func TestBoundaryStatusCountsQuarantinedServers(t *testing.T) {
	freshRegistry(t)
	quarantined := func() int {
		t.Helper()
		code, stdout, stderr := runCLI(t, "boundary", "status", "--json")
		if code != 0 {
			t.Fatalf("boundary status exit = %d, stderr=%q", code, stderr)
		}
		var status contracts.BoundaryStatus
		if err := json.Unmarshal([]byte(stdout), &status); err != nil {
			t.Fatal(err)
		}
		return status.QuarantinedMCPCount
	}
	if got := quarantined(); got != 0 {
		t.Fatalf("fresh registry counts %d quarantined servers, want 0", got)
	}
	runCLI(t, "mcp", "authorize-call", "--server-id", "srv", "--tool-name", "file_read")
	if got := quarantined(); got != 1 {
		t.Fatalf("quarantined servers = %d, want 1", got)
	}
}

// TestUnreadableRegistryIsNotAnEmptyOne holds that a list that could not be
// read is an error, not a list with no entry, and that nothing is reported as
// revoked in it.
func TestUnreadableRegistryIsNotAnEmptyOne(t *testing.T) {
	for _, args := range [][]string{
		{"mcp", "receipts"},
		{"mcp", "pending"},
		{"mcp", "list"},
		{"mcp", "get", "--server-id", "srv"},
		{"mcp", "revoke", "--server-id", "srv"},
		{"mcp", "authorize-call", "--server-id", "srv", "--tool-name", "file_read"},
		{"approvals", "list"},
		{"boundary", "records"},
		{"boundary", "verify", "record"},
		{"mcp", "auth-profile", "put", "--profile-id", "p"},
		{"budget", "list"},
		{"evidence", "envelope", "list"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			freshRegistry(t)
			writeTree(t, os.Getenv("HELM_DATA_DIR"), map[string]string{"boundary/surfaces.json": "{not json"})
			code, stdout, stderr := runCLI(t, args[0], args[1:]...)
			if code != 1 || !strings.Contains(stderr, "surfaces.json") {
				t.Fatalf("exit=%d stderr=%q, want 1 and the file that cannot be read", code, stderr)
			}
			assertCleanStdout(t, stdout)
		})
	}
}

func TestApprovalChallengeNeedsAnApprovalID(t *testing.T) {
	freshRegistry(t)
	code, stdout, stderr := runCLI(t, "approvals", "challenge")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "--approval-id is required") {
		t.Fatalf("exit=%d stdout=%q stderr=%q, want 2 and a request for --approval-id", code, stdout, stderr)
	}
}
