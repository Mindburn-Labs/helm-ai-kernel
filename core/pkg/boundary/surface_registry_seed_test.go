package boundary

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	mcppkg "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/mcp"
)

// putPendingApproval adds the pending ceremony the approval tests act on.
func putPendingApproval(t *testing.T, registry *SurfaceRegistry) {
	t.Helper()
	now := registry.now().UTC()
	if _, err := registry.PutApproval(contracts.ApprovalCeremony{
		ApprovalID:  "approval-pending",
		Subject:     "mcp:reviewed-server",
		Action:      "mcp.approve",
		State:       contracts.ApprovalCeremonyPending,
		RequestedBy: "agent:test",
		Quorum:      1,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}
}

// TestFreshRegistryHoldsNoEvents holds that a new registry records no
// decision, no MCP server and no approval, because none happened.
func TestFreshRegistryHoldsNoEvents(t *testing.T) {
	registry := NewSurfaceRegistry(boundaryTestNow)
	if got := registry.ListRecords(contracts.BoundarySearchRequest{}); len(got) != 0 {
		t.Errorf("records = %+v, want none", got)
	}
	if got := registry.ListMCPServers(); len(got) != 0 {
		t.Errorf("MCP servers = %+v, want none", got)
	}
	if got := registry.ListApprovals(); len(got) != 0 {
		t.Errorf("approvals = %+v, want none", got)
	}
	if got := registry.Status("test", true, true, 0).OpenApprovalCount; got != 0 {
		t.Errorf("open approvals = %d, want 0", got)
	}
	if got := registry.ListCheckpoints(); len(got) != 1 || got[0].RecordCount != 0 || len(got[0].RecordHashes) != 0 {
		t.Errorf("checkpoints = %+v, want one over no record", got)
	}
	if got := registry.VerifyRecord("boundary-record-bootstrap"); got.Verified || got.Verdict != "FAIL" {
		t.Errorf("verification of an absent record = %+v, want FAIL", got)
	}
}

// v0140Snapshot returns the registry file that v0.14.0 wrote on first use.
func v0140Snapshot(t *testing.T, now time.Time) surfaceRegistrySnapshot {
	t.Helper()
	record, err := contracts.ExecutionBoundaryRecord{
		RecordID:    "boundary-record-bootstrap",
		Verdict:     contracts.VerdictDeny,
		ReasonCode:  contracts.ReasonApprovalRequired,
		ToolName:    "mcp.unknown",
		ArgsHash:    "sha256:bootstrap",
		PolicyEpoch: "bootstrap",
		MCPServerID: "mcp-unapproved",
		CreatedAt:   now,
	}.Seal()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := contracts.ApprovalCeremony{
		ApprovalID:       "approval-bootstrap",
		Subject:          "mcp:mcp-unapproved",
		Action:           "mcp.approve",
		State:            contracts.ApprovalCeremonyPending,
		RequestedBy:      "system",
		Quorum:           1,
		Reason:           "unknown MCP servers are quarantined until reviewed",
		BoundaryRecordID: record.RecordID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}.Seal()
	if err != nil {
		t.Fatal(err)
	}
	return surfaceRegistrySnapshot{
		Records:   map[string]contracts.ExecutionBoundaryRecord{record.RecordID: record},
		Approvals: map[string]contracts.ApprovalCeremony{approval.ApprovalID: approval},
		MCPServers: map[string]mcppkg.ServerQuarantineRecord{"mcp-unapproved": {
			ServerID:     "mcp-unapproved",
			Name:         "Unapproved MCP server",
			Risk:         mcppkg.ServerRiskHigh,
			State:        mcppkg.QuarantineQuarantined,
			DiscoveredAt: now,
			Reason:       "unknown MCP servers are quarantined until reviewed",
		}},
	}
}

func openSnapshot(t *testing.T, snapshot surfaceRegistrySnapshot) *SurfaceRegistry {
	t.Helper()
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "surfaces.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := NewFileBackedSurfaceRegistry(path, boundaryTestNow)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

// TestSavedRegistryDropsPlaceholders holds that a machine that ran v0.14.0
// stops showing the three entries that release invented.
func TestSavedRegistryDropsPlaceholders(t *testing.T) {
	now := boundaryTestNow()
	snapshot := v0140Snapshot(t, now)
	snapshot.MCPServers["real"] = mcppkg.ServerQuarantineRecord{ServerID: "real", State: mcppkg.QuarantineQuarantined, DiscoveredAt: now}
	registry := openSnapshot(t, snapshot)

	if got := registry.ListRecords(contracts.BoundarySearchRequest{}); len(got) != 0 {
		t.Errorf("records = %+v, want none", got)
	}
	if got := registry.ListApprovals(); len(got) != 0 {
		t.Errorf("approvals = %+v, want none", got)
	}
	if got := registry.ListMCPServers(); len(got) != 1 || got[0].ServerID != "real" {
		t.Errorf("MCP servers = %+v, want the real one alone", got)
	}
}

// TestSavedRegistryKeepsPlaceholdersSomebodyActedOn holds that an action a
// person took is history, whatever it was taken on.
func TestSavedRegistryKeepsPlaceholdersSomebodyActedOn(t *testing.T) {
	now := boundaryTestNow()
	for name, act := range map[string]func(*SurfaceRegistry) error{
		"denied": func(r *SurfaceRegistry) error {
			_, err := r.TransitionApproval("approval-bootstrap", contracts.ApprovalCeremonyDenied, "user:alice", "rcpt", "not ours")
			return err
		},
		"challenged": func(r *SurfaceRegistry) error {
			_, err := r.CreateApprovalChallenge("approval-bootstrap", "passkey", time.Minute)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			snapshot := v0140Snapshot(t, now)
			// Act on the entries as v0.14.0 did, before this version reads the file.
			old := NewSurfaceRegistry(boundaryTestNow)
			old.records, old.approvals, old.mcpServers = snapshot.Records, snapshot.Approvals, snapshot.MCPServers
			if err := act(old); err != nil {
				t.Fatal(err)
			}
			snapshot.Challenges = old.challenges
			registry := openSnapshot(t, snapshot)
			if got := registry.ListApprovals(); len(got) != 1 {
				t.Fatalf("approvals = %+v, want the one somebody acted on", got)
			}
			// The approval names this record.
			if _, ok := registry.GetRecord("boundary-record-bootstrap"); !ok {
				t.Error("the record the kept approval names is gone")
			}
		})
	}

	t.Run("revoked", func(t *testing.T) {
		snapshot := v0140Snapshot(t, now)
		server := snapshot.MCPServers["mcp-unapproved"]
		server.State, server.RevokedAt, server.Reason = mcppkg.QuarantineRevoked, now, "not ours"
		snapshot.MCPServers["mcp-unapproved"] = server
		registry := openSnapshot(t, snapshot)
		if got := registry.ListMCPServers(); len(got) != 1 || got[0].State != mcppkg.QuarantineRevoked {
			t.Fatalf("MCP servers = %+v, want the revoked one", got)
		}
	})
}
