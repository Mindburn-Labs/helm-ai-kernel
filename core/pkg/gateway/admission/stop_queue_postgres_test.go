package admission

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// pour has callers propose notes without a pause until one of them is refused
// or ctx ends, and returns when they are at it. ends gives each caller's last
// error, nil after a stop's refusal.
func pour(ctx context.Context, t *testing.T, svc *Service, callers int) (admitted *atomic.Int64, ends <-chan error) {
	t.Helper()
	admitted = new(atomic.Int64)
	last := make(chan error, callers)
	for c := range callers {
		go func() {
			for n := 0; ; n++ {
				a, _, err := svc.Propose(ctx, human, note(fmt.Sprintf("pour-%d-%d", c, n)))
				if err != nil || a.ReasonCode == string(contracts.ReasonEmergencyStopFenced) {
					last <- err
					return
				}
				admitted.Add(1)
			}
		}()
	}
	for admitted.Load() < int64(3*callers) {
		if ctx.Err() != nil {
			t.Fatal("the acts did not start")
		}
		time.Sleep(time.Millisecond)
	}
	return admitted, last
}

func TestPostgresAStopIsServedFirstUnderLoad(t *testing.T) {
	const callers = 16
	for scope, in := range map[string]StopInput{
		"tenant":      tenantStop("load"),
		"principal":   {IdempotencyKey: "load", ScopeKind: "principal", ScopeKey: human.PrincipalID, Reason: "incident"},
		"effect type": {IdempotencyKey: "load", ScopeKind: "effect_type", ScopeKey: "ops.note", Reason: "incident"},
	} {
		t.Run(scope, func(t *testing.T) {
			f := newFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			admitted, ends := pour(ctx, t, f.svc, callers)
			before, pressed := admitted.Load(), time.Now()
			_, _, err := f.svc.Stop(ctx, operator, stopToken(), in)
			t.Logf("the stop took %v, %d acts were admitted meanwhile", time.Since(pressed), admitted.Load()-before)
			must(t, err)
			for range callers {
				must(t, <-ends)
			}
		})
	}
}

func TestPostgresARecoveryFenceIsServedFirstUnderLoad(t *testing.T) {
	f, svc, _, in := recoveryFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pour(ctx, t, f.svc, 16)
	pressed := time.Now()
	fence, _, err := svc.FenceRecovery(ctx, operator, stopToken(), in)
	must(t, err)
	t.Logf("the fence took %v", time.Since(pressed))
	_, err = svc.BindRecoveryCheckpoint(ctx, operator, stopToken(), fence.RecoveryBinding, strings.Repeat("a", 64), fence.InventoryWatermark)
	must(t, err)
}

// Acts that hold every connection leave a stop its own.
func TestPostgresAStopHasItsOwnConnections(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Fences: f.anotherRuntime()})
	must(t, err)
	f.runtime.SetMaxOpenConns(1)
	busy, err := f.runtime.Conn(ctx)
	must(t, err)
	defer func() { _ = busy.Close() }()
	_, _, err = svc.Stop(ctx, operator, stopToken(), tenantStop("busy"))
	must(t, err)
}

// slowAct is an act of tenantA under way until the test ends it.
func (f *fixture) slowAct() *sql.Tx {
	f.t.Helper()
	return f.slowActOf(tenantA)
}

func (f *fixture) slowActOf(tenant string) *sql.Tx {
	f.t.Helper()
	act, err := f.owner.BeginTx(f.t.Context(), nil)
	must(f.t, err)
	f.t.Cleanup(func() { _ = act.Rollback() })
	must(f.t, mandates.SharePlace(f.t.Context(), act, tenant))
	return act
}

// A stop waits for the acts before it, and later acts wait behind it. When it
// gives up it gives its place back, and they go on.
func TestPostgresAStopThatGivesUpHoldsNobodyOff(t *testing.T) {
	f := newFixture(t)
	slow := f.slowAct()
	patience, giveUp := context.WithCancel(t.Context())
	defer giveUp()
	stopped, acted := make(chan error, 1), make(chan error, 1)
	go func() {
		_, _, err := f.svc.Stop(patience, operator, stopToken(), tenantStop("impatient"))
		stopped <- err
	}()
	f.waitForLock("pg_advisory_xact_lock(")
	go func() {
		a, _, err := f.svc.Propose(t.Context(), human, note("behind"))
		if err == nil && a.State != "ADMITTED" {
			err = fmt.Errorf("%s %s", a.State, a.ReasonCode)
		}
		acted <- err
	}()
	f.waitForLock("pg_advisory_xact_lock_shared(")
	if len(stopped) > 0 {
		t.Fatalf("the stop did not wait for the act before it: %v", <-stopped)
	}
	giveUp()
	if err := <-stopped; err == nil {
		t.Fatal("a stop that gave up was recorded")
	}
	must(t, <-acted)
	must(t, slow.Commit())
	_, _, err := f.svc.Stop(t.Context(), operator, stopToken(), tenantStop("again"))
	must(t, err)
}

// Nobody holds acts off but an operator who stops: a repeated stop, a principal
// who may not stop and a used token are answered while an act is under way. And
// an act whose client is gone does not keep its place for ever.
func TestPostgresOnlyAStopWaitsInTheQueue(t *testing.T) {
	f := newFixture(t)
	used := stopToken()
	first, _, err := f.svc.Stop(t.Context(), operator, used, StopInput{IdempotencyKey: "first", ScopeKind: "effect_type", ScopeKey: "ops.note", Reason: "incident"})
	must(t, err)
	slow := f.slowAct()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	again, existing, err := f.svc.Stop(ctx, operator, used, StopInput{IdempotencyKey: "first", ScopeKind: "effect_type", ScopeKey: "ops.note", Reason: "incident"})
	must(t, err)
	if !existing || again.ID != first.ID {
		t.Fatalf("the repeated stop is %+v, existing %t", again, existing)
	}
	agent := operator
	agent.PrincipalID = "agent-a"
	_, _, err = f.svc.Stop(ctx, agent, stopToken(), tenantStop("agent"))
	wantRefusal(t, "an agent's stop", err, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	_, _, err = f.svc.Stop(ctx, operator, used, tenantStop("used token"))
	wantRefusal(t, "a stop with a used token", err, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	var silence string
	must(t, slow.QueryRowContext(ctx, `SHOW idle_in_transaction_session_timeout`).Scan(&silence))
	if silence != "2min" {
		t.Fatalf("PostgreSQL ends a silent act after %q", silence)
	}
}

// A fence answers its repeat and refuses a used token beside an act under way.
func TestPostgresOnlyANewFenceWaitsInTheQueue(t *testing.T) {
	f, svc, _, in := recoveryFixture(t)
	used := stopToken()
	first, _, err := svc.FenceRecovery(t.Context(), operator, used, in)
	must(t, err)
	f.slowAct()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	again, existing, err := svc.FenceRecovery(ctx, operator, used, in)
	must(t, err)
	if !existing || again.Generation != first.Generation {
		t.Fatalf("the repeated fence is %+v, existing %t", again, existing)
	}
	next := in
	next.OperationID, next.Generation = uuid.NewString(), first.Generation
	_, _, err = svc.FenceRecovery(ctx, operator, used, next)
	wantRefusal(t, "a fence with a used token", err, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
}

// The queue decides again: an operator disabled while the stop waits stops
// nothing.
func TestPostgresAnOperatorDisabledInTheQueueStopsNothing(t *testing.T) {
	f := newFixture(t)
	slow := f.slowAct()
	stopped := make(chan error, 1)
	go func() {
		_, _, err := f.svc.Stop(t.Context(), operator, stopToken(), tenantStop("disabled"))
		stopped <- err
	}()
	f.waitForLock("pg_advisory_xact_lock(")
	_, err := f.owner.ExecContext(t.Context(), `UPDATE authority_principals SET status = 'disabled'
		WHERE tenant_id = $1 AND principal_id = $2`, tenantA, operator.PrincipalID)
	must(t, err)
	must(t, slow.Commit())
	wantRefusal(t, "the stop of a disabled operator", <-stopped, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
}

// Two tenants whose acts and stops wait leave the other tenants connections.
func TestPostgresWaitingTenantsHoldUpNoOther(t *testing.T) {
	f := newFixture(t)
	const tenantC = "tenant-c"
	terms := skeletonTerms(f.now)
	must(t, f.rows.CreateTenant(t.Context(), tenantC))
	for id, kind := range map[string]authorityrows.PrincipalKind{"human-a": "human", "human-b": "human", "human-c": "human", "agent-a": "agent", actor: "service"} {
		must(t, f.rows.CreatePrincipal(t.Context(), tenantC, id, kind))
	}
	for _, effect := range terms.EffectTypes {
		must(t, f.rows.CreateEffectType(t.Context(), tenantC, effect, authorityrows.RiskLow))
	}
	f.rootMandate(tenantB, "human-a", terms)
	f.rootMandate(tenantC, "human-a", terms)
	fences := f.anotherRuntime()
	svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Fences: fences})
	must(t, err)
	f.runtime.SetMaxOpenConns(36)
	fences.SetMaxOpenConns(8)
	as := func(tenantID string) (act, stop Caller) {
		act, stop = human, operator
		act.TenantID, stop.TenantID = tenantID, tenantID
		return act, stop
	}
	const stops, acts = 10, 50
	ends := make(chan error, 2*(stops+acts))
	var slow []*sql.Tx
	for _, tenant := range []string{tenantA, tenantB} {
		slow = append(slow, f.slowActOf(tenant))
		who, op := as(tenant)
		for n := range stops {
			go func() {
				_, _, err := svc.Stop(t.Context(), op, stopToken(), tenantStop(fmt.Sprintf("stop-%d", n)))
				ends <- err
			}()
		}
		for waiting := 0; waiting == 0; time.Sleep(5 * time.Millisecond) {
			must(t, f.owner.QueryRow(`SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype = 'advisory' AND mode = 'ExclusiveLock'
				AND (classid::bigint << 32 | objid::bigint) = hashtextextended($1, 754141)`, tenant).Scan(&waiting))
		}
		for n := range acts {
			go func() {
				_, _, err := svc.Propose(t.Context(), who, note(fmt.Sprintf("act-%d", n)))
				ends <- err
			}()
		}
	}
	for f.runtime.Stats().InUse < 2*16 {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // a larger share takes the rest meanwhile
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	who, op := as(tenantC)
	a, _, err := svc.Propose(ctx, who, note("elsewhere"))
	must(t, err)
	wantState(t, "a third tenant's act", a, "ADMITTED", "")
	_, _, err = svc.Stop(ctx, op, stopToken(), tenantStop("elsewhere"))
	must(t, err)
	if len(ends) > 0 {
		t.Fatalf("a transaction of a waiting tenant ended first: %v", <-ends)
	}
	for _, tx := range slow {
		must(t, tx.Commit())
	}
	for range cap(ends) {
		must(t, <-ends)
	}
}

// The end of a session waits in the same queue, and the session's own calls do
// not hold it off.
func TestPostgresTheEndOfASessionGetsInWhileItsActsPour(t *testing.T) {
	const calls = 16
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	worker := episodeWorker("ep-1", "ver-1")
	var admitted atomic.Int64
	ends := make(chan error, calls)
	for c := range calls {
		go func() {
			for n := 0; ; n++ {
				if _, _, err := f.svc.Propose(ctx, worker, workerNote(fmt.Sprintf("pour-%d-%d", c, n))); err != nil {
					ends <- err
					return
				}
				admitted.Add(1)
			}
		}()
	}
	for admitted.Load() < 3*calls && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if _, err := f.svc.EndEpisode(ctx, controlPlane, "ep-1"); err != nil {
		t.Fatalf("the end did not get in: %v", err)
	}
	after := f.count(tenantA, `SELECT count(*) FROM authority_effect_attempts WHERE episode_id = 'ep-1'`)
	for range calls {
		wantRefusal(t, "a call of the ended session", <-ends, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	}
	if n := f.count(tenantA, `SELECT count(*) FROM authority_effect_attempts WHERE episode_id = 'ep-1'`); n != after {
		t.Fatalf("%d acts were stored after the end", n-after)
	}
}

// anotherRuntime is a second pool of connections with the runtime's role.
func (f *fixture) anotherRuntime() *sql.DB {
	f.t.Helper()
	db, err := sql.Open("postgres", withSearchPath(f.t, os.Getenv("HELM_TEST_POSTGRES_URL"), strings.TrimSuffix(f.role, "_role"), f.role))
	must(f.t, err)
	f.t.Cleanup(func() { _ = db.Close() })
	return db
}
