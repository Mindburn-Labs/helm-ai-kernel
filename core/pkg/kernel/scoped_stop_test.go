package kernel

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func newScopedStopStoreForTest(t *testing.T, now time.Time) (*sql.DB, *ScopedStopStore) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:scoped-stop?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })

	store := NewScopedStopStore(db, func() time.Time { return now })
	if err := store.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db, store
}

func testAcknowledgementIdentity() AcknowledgementIdentity {
	return AcknowledgementIdentity{
		KeyID:         "kernel-stop-test",
		SignerProfile: EmergencyStopSignerClassical,
		PublicKey:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
}

func TestScopedStopStoreFencesScopeDurablyAndReplaysByCommandID(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	db, store := newScopedStopStoreForTest(t, now)
	command := FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion,
		Audience:        "kernel-test",
		KeyID:           "cp-stop-test",
		CommandID:       "stop-command-1",
		TenantID:        "tenant-a",
		WorkspaceID:     "workspace-a",
		Epoch:           1,
		ActorID:         "operator-a",
		Reason:          "containment",
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(5 * time.Minute),
	}

	state, replayed, err := store.Fence(context.Background(), command, testAcknowledgementIdentity())
	if err != nil {
		t.Fatal(err)
	}
	if replayed || state.ReceiptHash == "" {
		t.Fatalf("first fence = replayed=%t state=%+v", replayed, state)
	}

	reloaded := NewScopedStopStore(db, nowFunc(now.Add(time.Second)))
	if err := reloaded.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, fenced, err := reloaded.IsFenced(context.Background(), StopScope{TenantID: "tenant-a", WorkspaceID: "workspace-a"})
	if err != nil {
		t.Fatal(err)
	}
	if !fenced || got.CommandID != command.CommandID || got.CommandHash != state.CommandHash || got.ReceiptHash != state.ReceiptHash || got.AcknowledgementIdentity != testAcknowledgementIdentity() || !got.ExpiresAt.Equal(command.ExpiresAt) {
		t.Fatalf("durable fence = fenced=%t state=%+v", fenced, got)
	}

	replay, replayed, err := reloaded.Fence(context.Background(), command, testAcknowledgementIdentity())
	if err != nil {
		t.Fatal(err)
	}
	if !replayed || replay.ReceiptHash != state.ReceiptHash {
		t.Fatalf("replay = replayed=%t state=%+v", replayed, replay)
	}
}

func TestScopedStopStoreRejectsStaleEpochAndDoesNotCrossScopes(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	_, _, err := store.Fence(context.Background(), FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion, Audience: "kernel-test", KeyID: "cp-stop-test",
		CommandID: "stop-command-2", TenantID: "tenant-a", WorkspaceID: "workspace-a",
		Epoch: 2, ActorID: "operator-a", Reason: "containment", IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}, testAcknowledgementIdentity())
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = store.Fence(context.Background(), FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion, Audience: "kernel-test", KeyID: "cp-stop-test",
		CommandID: "stop-command-stale", TenantID: "tenant-a", WorkspaceID: "workspace-a",
		Epoch: 1, ActorID: "operator-a", Reason: "stale", IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}, testAcknowledgementIdentity())
	if !errors.Is(err, ErrScopedStopStaleEpoch) {
		t.Fatalf("stale fence error = %v, want ErrScopedStopStaleEpoch", err)
	}

	_, fenced, err := store.IsFenced(context.Background(), StopScope{TenantID: "tenant-a", WorkspaceID: "workspace-b"})
	if err != nil {
		t.Fatal(err)
	}
	if fenced {
		t.Fatal("fence leaked across workspaces")
	}
}

func TestScopedStopStoreRejectsEpochOutsideJCSSafeIntegerRange(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	_, _, err := store.Fence(context.Background(), FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion,
		Audience:        "kernel-test",
		KeyID:           "cp-stop-test",
		CommandID:       "stop-command-unsafe-epoch",
		TenantID:        "tenant-a",
		WorkspaceID:     "workspace-a",
		Epoch:           EmergencyStopMaxEpoch + 1,
		ActorID:         "operator-a",
		Reason:          "containment",
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Minute),
	}, testAcknowledgementIdentity())
	if !errors.Is(err, ErrScopedStopInvalid) {
		t.Fatalf("unsafe epoch error = %v, want ErrScopedStopInvalid", err)
	}
}

func TestScopedStopStoreRejectsOuterWhitespaceBeforeCanonicalization(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	command := FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion,
		Audience:        " kernel-test ",
		KeyID:           "cp-stop-test",
		CommandID:       "stop-command-whitespace",
		TenantID:        "tenant-a",
		WorkspaceID:     "workspace-a",
		Epoch:           1,
		ActorID:         "operator-a",
		Reason:          "containment",
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Minute),
	}
	if _, _, err := store.Fence(context.Background(), command, testAcknowledgementIdentity()); !errors.Is(err, ErrScopedStopInvalid) {
		t.Fatalf("outer-whitespace command error = %v, want ErrScopedStopInvalid", err)
	}
}

func TestScopedStopStoreRejectsMutatedCommandIDReplay(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	command := FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion,
		Audience:        "kernel-test",
		KeyID:           "cp-stop-test",
		CommandID:       "stop-command-replay",
		TenantID:        "tenant-a",
		WorkspaceID:     "workspace-a",
		Epoch:           1,
		ActorID:         "operator-a",
		Reason:          "containment",
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Minute),
	}
	state, replayed, err := store.Fence(context.Background(), command, testAcknowledgementIdentity())
	if err != nil || replayed {
		t.Fatalf("first fence = state=%+v replayed=%t err=%v", state, replayed, err)
	}

	mutated := command
	mutated.Reason = "different reason"
	mutated.ExpiresAt = mutated.ExpiresAt.Add(time.Second)
	if _, _, err := store.Fence(context.Background(), mutated, testAcknowledgementIdentity()); !errors.Is(err, ErrScopedStopConflict) {
		t.Fatalf("mutated replay error = %v, want ErrScopedStopConflict", err)
	}

	got, fenced, err := store.IsFenced(context.Background(), command.Scope())
	if err != nil || !fenced {
		t.Fatalf("active fence = state=%+v fenced=%t err=%v", got, fenced, err)
	}
	if got.CommandHash != state.CommandHash || got.Reason != command.Reason || !got.ExpiresAt.Equal(command.ExpiresAt) {
		t.Fatalf("mutated replay changed active fence: got=%+v want=%+v", got, state)
	}
}

func TestScopedStopStoreRejectsReplayUnderDifferentAcknowledgementIdentity(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	command := FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion,
		Audience:        "kernel-test",
		KeyID:           "cp-stop-test",
		CommandID:       "stop-command-ack-identity",
		TenantID:        "tenant-a",
		WorkspaceID:     "workspace-a",
		Epoch:           1,
		ActorID:         "operator-a",
		Reason:          "containment",
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Minute),
	}
	identity := testAcknowledgementIdentity()
	state, replayed, err := store.Fence(context.Background(), command, identity)
	if err != nil || replayed {
		t.Fatalf("initial fence = state=%+v replayed=%t err=%v", state, replayed, err)
	}

	rotated := identity
	rotated.PublicKey = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, _, err := store.Fence(context.Background(), command, rotated); !errors.Is(err, ErrScopedStopConflict) {
		t.Fatalf("rotated acknowledgement identity replay error = %v, want ErrScopedStopConflict", err)
	}
	got, fenced, err := store.IsFenced(context.Background(), command.Scope())
	if err != nil || !fenced {
		t.Fatalf("active fence = state=%+v fenced=%t err=%v", got, fenced, err)
	}
	if got.AcknowledgementIdentity != identity || got.ReceiptHash != state.ReceiptHash {
		t.Fatalf("acknowledgement identity changed on rejected replay: got=%+v want=%+v", got.AcknowledgementIdentity, identity)
	}
}

func TestScopedStopStoreConcurrentExactReplayHasOneInitialWrite(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	command := FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion,
		Audience:        "kernel-test",
		KeyID:           "cp-stop-test",
		CommandID:       "stop-command-concurrent",
		TenantID:        "tenant-a",
		WorkspaceID:     "workspace-a",
		Epoch:           1,
		ActorID:         "operator-a",
		Reason:          "containment",
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Minute),
	}

	const callers = 8
	results := make(chan bool, callers)
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, replayed, err := store.Fence(context.Background(), command, testAcknowledgementIdentity())
			if err != nil {
				errs <- err
				return
			}
			results <- replayed
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent fence error: %v", err)
	}
	initialWrites := 0
	for replayed := range results {
		if !replayed {
			initialWrites++
		}
	}
	if initialWrites != 1 {
		t.Fatalf("initial writes = %d, want 1", initialWrites)
	}
}

func nowFunc(now time.Time) func() time.Time {
	return func() time.Time { return now }
}

// holdSQLiteWriteLock takes the database write lock on its own connection, as
// a migration in another process would, and returns the function that
// releases it.
func holdSQLiteWriteLock(t *testing.T, path string) (release func()) {
	t.Helper()
	holder, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	conn, err := holder.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
				t.Errorf("release write lock: %v", err)
			}
			_ = conn.Close()
		})
	}
	t.Cleanup(release)
	return release
}

func TestScopedStopStoreReportsLockedFenceWriteAsUnavailable(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "helm.db")
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(100)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := NewScopedStopStore(db, nowFunc(now))
	if err := store.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	command := FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion, Audience: "kernel-test", KeyID: "cp-stop-test",
		CommandID: "stop-command-locked", TenantID: "tenant-a", WorkspaceID: "workspace-a",
		Epoch: 1, ActorID: "operator-a", Reason: "containment", IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}

	release := holdSQLiteWriteLock(t, path)
	_, _, err = store.Fence(context.Background(), command, testAcknowledgementIdentity())
	if !errors.Is(err, ErrScopedStopUnavailable) || errors.Is(err, ErrScopedStopConflict) {
		t.Fatalf("locked fence write error = %v, want ErrScopedStopUnavailable and not ErrScopedStopConflict", err)
	}
	if _, fenced, err := store.IsFenced(context.Background(), command.Scope()); err != nil || fenced {
		t.Fatalf("locked write left fenced=%t err=%v, want no fence", fenced, err)
	}

	release()
	state, replayed, err := store.Fence(context.Background(), command, testAcknowledgementIdentity())
	if err != nil || replayed {
		t.Fatalf("retry after the lock is released: replayed=%t err=%v", replayed, err)
	}
	got, fenced, err := store.IsFenced(context.Background(), command.Scope())
	if err != nil || !fenced || got.ReceiptHash != state.ReceiptHash {
		t.Fatalf("retried fence fenced=%t state=%+v err=%v", fenced, got, err)
	}
}

func TestScopedStopStoreKeepsCommandIDReusedAcrossScopesAConflict(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	command := FenceCommand{
		ContractVersion: EmergencyStopFenceContractVersion, Audience: "kernel-test", KeyID: "cp-stop-test",
		CommandID: "stop-command-shared", TenantID: "tenant-a", WorkspaceID: "workspace-a",
		Epoch: 1, ActorID: "operator-a", Reason: "containment", IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	if _, _, err := store.Fence(context.Background(), command, testAcknowledgementIdentity()); err != nil {
		t.Fatal(err)
	}
	otherScope := command
	otherScope.WorkspaceID = "workspace-b"
	_, _, err := store.Fence(context.Background(), otherScope, testAcknowledgementIdentity())
	if !errors.Is(err, ErrScopedStopConflict) || errors.Is(err, ErrScopedStopUnavailable) {
		t.Fatalf("command_id reused for another scope error = %v, want ErrScopedStopConflict only", err)
	}
	if _, fenced, err := store.IsFenced(context.Background(), otherScope.Scope()); err != nil || fenced {
		t.Fatalf("conflicting command fenced=%t err=%v, want no fence", fenced, err)
	}
}

type postgresStateErrorForTest string

func (e postgresStateErrorForTest) Error() string    { return "postgres error " + string(e) }
func (e postgresStateErrorForTest) SQLState() string { return string(e) }

func TestClassifyScopedStopWriteErrorSeparatesTransientFromConflict(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		unavailable bool
		unique      bool
	}{
		{name: "postgres transaction resolution unknown", err: postgresStateErrorForTest("08007"), unavailable: true},
		{name: "postgres lock_timeout", err: postgresStateErrorForTest("55P03"), unavailable: true},
		{name: "postgres statement_timeout", err: postgresStateErrorForTest("57014"), unavailable: true},
		{name: "postgres serialization_failure", err: postgresStateErrorForTest("40001"), unavailable: true},
		{name: "postgres deadlock_detected", err: postgresStateErrorForTest("40P01"), unavailable: true},
		{name: "postgres connection_failure", err: postgresStateErrorForTest("08006"), unavailable: true},
		{name: "postgres unique_violation", err: postgresStateErrorForTest("23505"), unique: true},
		{name: "postgres undefined_table", err: postgresStateErrorForTest("42P01")},
		{name: "deadline", err: fmt.Errorf("persist: %w", context.DeadlineExceeded), unavailable: true},
		{name: "bad connection", err: fmt.Errorf("persist: %w", driver.ErrBadConn), unavailable: true},
		{name: "unclassified", err: errors.New("disk I/O error")},
		{name: "conflict keeps its meaning", err: fmt.Errorf("%w: %w", ErrScopedStopConflict, context.DeadlineExceeded)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			classified := classifyScopedStopWriteError(tc.err)
			if got := errors.Is(classified, ErrScopedStopUnavailable); got != tc.unavailable {
				t.Fatalf("ErrScopedStopUnavailable = %t, want %t (err %v)", got, tc.unavailable, classified)
			}
			if !errors.Is(classified, tc.err) {
				t.Fatalf("classification dropped the cause: %v", classified)
			}
			if got := isScopedStopUniqueViolation(tc.err); got != tc.unique {
				t.Fatalf("unique violation = %t, want %t", got, tc.unique)
			}
		})
	}
}

// TestScopedStopStoreIsFencedHonoursContextDeadline holds an EXCLUSIVE lock on
// a rollback-journal database, which blocks readers, while the fence read has
// a busy_timeout far longer than the caller's deadline. The read must return
// an error at the deadline instead of waiting out the busy timeout.
func TestScopedStopStoreIsFencedHonoursContextDeadline(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "helm.db")
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := NewScopedStopStore(db, nowFunc(now))
	if err := store.Init(context.Background()); err != nil {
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

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, fenced, err := store.IsFenced(ctx, StopScope{TenantID: "tenant-a", WorkspaceID: "workspace-a"})
	elapsed := time.Since(start)
	if err == nil || fenced {
		t.Fatalf("locked fence read fenced=%t err=%v, want an error", fenced, err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("locked fence read error = %v, want the context deadline", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("locked fence read returned after %s, want the 200ms deadline, not the 5s busy timeout", elapsed)
	}
}

func TestScopedStopStoreIsFencedRefusesAnEndedContext(t *testing.T) {
	now := time.Date(2026, 7, 11, 20, 0, 0, 0, time.UTC)
	_, store := newScopedStopStoreForTest(t, now)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, fenced, err := store.IsFenced(ctx, StopScope{TenantID: "tenant-a", WorkspaceID: "workspace-a"}); !errors.Is(err, context.Canceled) || fenced {
		t.Fatalf("ended context read fenced=%t err=%v, want context.Canceled", fenced, err)
	}
}
