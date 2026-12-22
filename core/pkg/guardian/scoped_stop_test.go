package guardian

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel"

	_ "modernc.org/sqlite"
)

type scopedStopReaderStub struct {
	state  kernel.FenceState
	fenced bool
	err    error
	calls  int
}

func (s *scopedStopReaderStub) IsFenced(_ context.Context, _ kernel.StopScope) (kernel.FenceState, bool, error) {
	s.calls++
	return s.state, s.fenced, s.err
}

func TestScopedStopFenceDeniesExplicitlyScopedDispatch(t *testing.T) {
	reader := &scopedStopReaderStub{
		fenced: true,
		state: kernel.FenceState{
			StopScope:   kernel.StopScope{TenantID: "tenant-a", WorkspaceID: "workspace-a"},
			CommandID:   "stop-command-7",
			Epoch:       7,
			ReceiptHash: "sha256:ack-7",
		},
	}
	g := newMinimalGuardian(WithScopedStopReader(reader))
	decision, err := g.EvaluateDecision(context.Background(), DecisionRequest{
		Principal: "agent-a",
		Action:    "EXECUTE_TOOL",
		Resource:  "tool:dispatch",
		Context: map[string]interface{}{
			"tenant_id":    "tenant-a",
			"workspace_id": "workspace-a",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Verdict != string(contracts.VerdictDeny) || decision.ReasonCode != string(contracts.ReasonEmergencyStopFenced) {
		t.Fatalf("decision = %+v, want EMERGENCY_STOP_FENCED deny", decision)
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls = %d, want 1", reader.calls)
	}
	if decision.EffectDigest == "" {
		t.Fatal("fenced denial must bind emergency-stop provenance into its signed effect digest")
	}
	if decision.InputContext["emergency_stop_command_id"] != "stop-command-7" || decision.InputContext["emergency_stop_epoch"] != uint64(7) || decision.InputContext["emergency_stop_receipt_hash"] != "sha256:ack-7" {
		t.Fatalf("fenced denial missing acknowledgement provenance: %+v", decision.InputContext)
	}
}

func TestScopedStopReaderFailureFailsClosedForScopedDispatch(t *testing.T) {
	reader := &scopedStopReaderStub{err: errors.New("store unavailable")}
	g := newMinimalGuardian(WithScopedStopReader(reader))
	decision, err := g.EvaluateDecision(context.Background(), DecisionRequest{
		Principal: "agent-a",
		Action:    "EXECUTE_TOOL",
		Resource:  "tool:dispatch",
		Context: map[string]interface{}{
			"tenant_id":    "tenant-a",
			"workspace_id": "workspace-a",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Verdict != string(contracts.VerdictDeny) || decision.ReasonCode != string(contracts.ReasonEmergencyStopUnverified) {
		t.Fatalf("decision = %+v, want EMERGENCY_STOP_UNVERIFIED deny", decision)
	}
}

// TestScopedStopLockedStoreDeniesByTheCallerDeadline reads the fence from a
// real store whose database another connection holds EXCLUSIVE, with a
// busy_timeout far longer than the caller's deadline. The Guardian must return
// its signed EMERGENCY_STOP_UNVERIFIED denial by the deadline.
func TestScopedStopLockedStoreDeniesByTheCallerDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helm.db")
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	stops := kernel.NewScopedStopStore(db, time.Now)
	if err := stops.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	holder, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	lock, err := holder.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	if _, err := lock.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = lock.ExecContext(context.Background(), "ROLLBACK") })

	g := newMinimalGuardian(WithScopedStopReader(stops))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	decision, err := g.EvaluateDecision(ctx, DecisionRequest{
		Principal: "agent-a",
		Action:    "EXECUTE_TOOL",
		Resource:  "tool:dispatch",
		Context: map[string]interface{}{
			"tenant_id":    "tenant-a",
			"workspace_id": "workspace-a",
		},
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Verdict != string(contracts.VerdictDeny) || decision.ReasonCode != string(contracts.ReasonEmergencyStopUnverified) {
		t.Fatalf("decision = %+v, want EMERGENCY_STOP_UNVERIFIED deny", decision)
	}
	if decision.Signature == "" {
		t.Fatal("locked-store denial must be signed")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("denial came after %s, want the 200ms caller deadline, not the 5s busy timeout", elapsed)
	}
}

func TestScopedStopReaderDeniesUnscopedEvaluationToPreventFenceBypass(t *testing.T) {
	reader := &scopedStopReaderStub{fenced: true, state: kernel.FenceState{Epoch: 1, FencedAt: time.Now().UTC()}}
	g := newMinimalGuardian(WithScopedStopReader(reader))
	decision, err := g.EvaluateDecision(context.Background(), DecisionRequest{Principal: "agent-a", Action: "EXECUTE_TOOL", Resource: "tool:dispatch"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Verdict != string(contracts.VerdictDeny) || decision.ReasonCode != string(contracts.ReasonEmergencyStopScopeRequired) {
		t.Fatalf("decision = %+v, want EMERGENCY_STOP_SCOPE_REQUIRED deny", decision)
	}
	if reader.calls != 0 {
		t.Fatalf("reader calls = %d, want 0 without a complete scope", reader.calls)
	}
}
