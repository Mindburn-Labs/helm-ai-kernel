package admission

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// An already-connected legacy gateway sets the tenant GUC and writes these
// permit columns. It never supplies the policy writer identity.
func TestPostgresPolicyFenceUpgradeFrom17(t *testing.T) {
	testPostgresPolicyFenceUpgrade(t, 17)
}

func TestPostgresPolicyFenceUpgradeFrom18(t *testing.T) {
	testPostgresPolicyFenceUpgrade(t, 18)
}

func testPostgresPolicyFenceUpgrade(t *testing.T, version int) {
	t.Helper()
	f := newFixtureAtVersion(t, version)
	ctx := context.Background()
	const attempt = "0190a5b4-0000-7000-8000-000000000018"
	const permit = "0190a5b4-0000-7000-8000-000000000118"
	const mint = `INSERT INTO authority_permits (tenant_id, permit_id, attempt_id, argument_digest, authority_versions, expires_at)
		VALUES ($1,$2,$3,decode(repeat('00',32),'hex'),'[]',now()+interval '10 minutes')`
	const consume = `UPDATE authority_permits SET consumed_at=now(), claim_id=$2, claimed_by_principal_id=$3 WHERE permit_id=$1`
	legacy, err := f.runtime.Conn(ctx)
	must(t, err)
	defer legacy.Close()
	_, err = legacy.ExecContext(ctx, `SELECT set_config('app.current_tenant',$1,false)`, tenantA)
	must(t, err)
	_, err = legacy.ExecContext(ctx, `INSERT INTO authority_effect_attempts
		(tenant_id,attempt_id,workspace_id,idempotency_key,request_digest,requester_principal_id,effect_type,target,target_digest,argument_digest,state)
		VALUES ($1,$2,$3,'legacy', $4,'human-a',$5,'ops',$4,$4,'PROPOSED')`, tenantA, attempt, workspace, sum256("legacy"), noteType)
	must(t, err)
	_, err = legacy.ExecContext(ctx, mint, tenantA, permit, attempt)
	must(t, err)
	prior, err := legacy.BeginTx(ctx, nil)
	must(t, err)
	_, err = prior.ExecContext(ctx, consume, permit, attempt, actor)
	must(t, err)
	must(t, prior.Rollback())

	must(t, Migrate(ctx, f.owner))
	requireFence := func(err error, message string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), message) {
			t.Fatalf("want database fence %q, got %v", message, err)
		}
	}
	_, err = legacy.ExecContext(ctx, consume, permit, attempt, actor)
	requireFence(err, "permit_policy_writer_fenced")
	_, err = legacy.ExecContext(ctx, mint, tenantA, permit, attempt)
	requireFence(err, "permit_policy_writer_fenced")
	// The protocol is part of the binding even with the active rules and generation.
	_, err = legacy.ExecContext(ctx, `SELECT set_config('helm_gateway.policy_binding',$1,false)`,
		"1:"+strings.SplitN(f.svc.policyBinding, ":", 2)[1])
	must(t, err)
	_, err = legacy.ExecContext(ctx, consume, permit, attempt, actor)
	requireFence(err, "permit_policy_writer_fenced")
	// The new writer cannot consume or rebind a legacy permit.
	err = f.svc.inTenant(ctx, tenantA, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, consume, permit, attempt, actor)
		return err
	})
	requireFence(err, "permit_policy_generation_changed")
	_, err = legacy.ExecContext(ctx, `UPDATE authority_permits SET policy_binding=$1 WHERE permit_id=$2`, f.svc.policyBinding, permit)
	requireFence(err, "immutable_permit_policy_binding")
	// Remove only the new trigger on this disposable table. The same legacy
	// consume now succeeds. Roll back both the claim and the DDL together.
	control, err := f.owner.BeginTx(ctx, nil)
	must(t, err)
	defer control.Rollback()
	_, err = control.ExecContext(ctx, `ALTER TABLE authority_permits DISABLE TRIGGER authority_fence_permit_policy`)
	must(t, err)
	_, err = control.ExecContext(ctx, "SET LOCAL ROLE "+f.role)
	must(t, err)
	_, err = control.ExecContext(ctx, `SELECT set_config('app.current_tenant',$1,true)`, tenantA)
	must(t, err)
	result, err := control.ExecContext(ctx, consume, permit, attempt, actor)
	must(t, err)
	changed, err := result.RowsAffected()
	must(t, err)
	if changed != 1 {
		t.Fatalf("removing the database fence allowed %d legacy claims, want one", changed)
	}
	must(t, control.Rollback())
	if f.count(tenantA, `SELECT count(*) FROM authority_permits WHERE consumed_at IS NULL AND policy_binding IS NULL`) != 1 {
		t.Fatal("legacy permit changed")
	}
}

func TestPostgresPolicyFenceUpgradeFrom22(t *testing.T) {
	f := newFixtureAtVersion(t, 22)
	ctx := context.Background()
	fake := &scripted{}
	old := f.withAdapter(fake)
	must(t, f.owner.QueryRowContext(ctx, `SELECT gateway_lock_policy_binding()`).Scan(&old.policyBinding))
	if !strings.HasPrefix(old.policyBinding, "1:1:") {
		t.Fatalf("unexpected installed schema-22 identity %q", old.policyBinding)
	}
	f.svc = old
	pending := f.propose(human, note("before-protocol-upgrade"))
	must(t, Migrate(ctx, f.owner))
	active := f.withAdapter(fake)
	must(t, active.CheckPolicy(ctx))
	wantRefusal(t, "previous protocol", old.CheckPolicy(ctx), CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
	_, _, err := old.Dispatch(ctx, workload, pending.ID)
	wantRefusal(t, "previous writer", err, CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
	cancelled, _, err := active.Dispatch(ctx, workload, pending.ID)
	must(t, err)
	wantState(t, "old protocol permit", cancelled, "CANCELLED", contracts.ReasonAuthorityChanged)
	if cancelled.Permit.ConsumedAt != nil || fake.dispatched.Load() != 0 {
		t.Fatal("prior protocol reached a provider")
	}
	_, err = f.owner.ExecContext(ctx, `UPDATE gateway_policy_generation SET writer_protocol=1 WHERE singleton`)
	if err == nil || !strings.Contains(err.Error(), "gateway_policy_min_protocol") {
		t.Fatalf("previous installer could lower the writer floor: %v", err)
	}
}

func TestPostgresPolicyFenceActivationAndRollback(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	fake := &scripted{}
	old := f.withAdapter(fake)
	limit := f.notesLimit(5)
	oldPermit := f.propose(human, quotaNote("old"))
	rules := []DisclosureRule{{Source: DisclosureEndpoint{Target: "private/data"}}}
	_, err := ActivatePolicy(ctx, f.runtime, 1, rules)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("runtime attempted to install its policy: %v", err)
	}
	generation, err := ActivatePolicy(ctx, f.owner, 1, rules)
	must(t, err)
	if _, err := ActivatePolicy(ctx, f.owner, 1, nil); err == nil {
		t.Fatal("concurrent stale installer replaced the policy")
	}
	build := func(generation int64, rules []DisclosureRule) *Service {
		svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, PolicyGeneration: generation,
			DisclosureRules: rules, Adapters: []adapters.Adapter{fake}, Credentials: fakeCredentials{}})
		must(t, err)
		return svc
	}
	current := build(generation, rules)
	must(t, current.CheckPolicy(ctx))
	for _, stale := range []*Service{old, build(generation, nil), build(1, rules)} {
		wantRefusal(t, "readiness", stale.CheckPolicy(ctx), CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
		_, _, err := stale.Propose(ctx, human, quotaNote("stale"))
		wantRefusal(t, "admit", err, CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
		_, _, err = stale.Dispatch(ctx, workload, oldPermit.ID)
		wantRefusal(t, "dispatch", err, CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
		_, err = stale.Get(ctx, human, oldPermit.ID)
		wantRefusal(t, "retained read", err, CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
	}
	got, _, err := current.Dispatch(ctx, workload, oldPermit.ID)
	must(t, err)
	wantState(t, "outstanding prior-generation permit", got, "CANCELLED", contracts.ReasonAuthorityChanged)
	f.svc = current
	pending := f.propose(human, quotaNote("pending-rollback"))
	rollback, err := ActivatePolicy(ctx, f.owner, generation, nil)
	must(t, err)
	f.svc = build(rollback, nil)
	wantRefusal(t, "original replica with the same rules", old.CheckPolicy(ctx), CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
	got, _, err = f.svc.Dispatch(ctx, workload, pending.ID)
	must(t, err)
	wantState(t, "rolled-back policy", got, "CANCELLED", contracts.ReasonAuthorityChanged)
	if got.Permit.ConsumedAt != nil || fake.dispatched.Load() != 0 {
		t.Fatal("fenced permit reached the provider")
	}
	if used, reserved := f.counter(limit.ID.String()); used != 0 || reserved != 0 {
		t.Fatalf("cancelled generations retained exposure: used %d reserved %d", used, reserved)
	}
	fresh := f.propose(human, quotaNote("new"))
	got, _, err = f.svc.Dispatch(ctx, workload, fresh.ID)
	must(t, err)
	wantOutcome(t, "new generation", got, "OBSERVED", "SUCCEEDED", "")
	if fake.dispatched.Load() != 1 {
		t.Fatal("expected exactly one provider call under the active generation")
	}
}

func TestPostgresPolicyActivationWaitsForClaimCommit(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	f.svc = f.withAdapter(&scripted{})
	first := f.propose(human, note("claim"))
	second := f.propose(human, note("wait"))
	tx, err := f.runtime.BeginTx(ctx, nil)
	must(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `SELECT set_config('app.current_tenant',$1,true),set_config('helm_gateway.policy_binding',$2,true)`, tenantA, f.svc.policyBinding)
	must(t, err)
	attempt, err := lockAttempt(ctx, tx, workload, first.ID)
	must(t, err)
	claim, err := f.svc.claim(ctx, tx, attempt, workload)
	must(t, err)
	if claim == nil {
		t.Fatal("expected a pending claim")
	}

	activation := make(chan error, 1)
	go func() {
		_, err := ActivatePolicy(ctx, f.owner, 1, nil)
		activation <- err
	}()
	waitForPolicyLock(t, ctx, f.owner, tx)
	must(t, tx.Commit())
	must(t, <-activation)
	_, _, err = f.svc.Dispatch(ctx, workload, second.ID)
	wantRefusal(t, "claim after activation", err, CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
	if f.count(tenantA, `SELECT count(*) FROM authority_permits WHERE consumed_at IS NOT NULL`) != 1 {
		t.Fatal("only the claim ordered before activation may commit")
	}
}

// Once activation has the row lock, the old claimant must see the newly
// committed row even when its statement started under the previous policy.
func TestPostgresPolicyClaimWaitsForActivation(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fake := &scripted{}
	f.svc = f.withAdapter(fake)
	pending := f.propose(human, note("pending-activation"))
	activation, err := f.owner.BeginTx(ctx, nil)
	must(t, err)
	defer activation.Rollback()
	_, err = activation.ExecContext(ctx, `UPDATE gateway_policy_generation SET generation=generation+1 WHERE singleton AND generation=1`)
	must(t, err)
	claimed := make(chan error, 1)
	go func() {
		_, _, err := f.svc.Dispatch(ctx, workload, pending.ID)
		claimed <- err
	}()
	waitForPolicyLock(t, ctx, f.owner, activation)
	must(t, activation.Commit())
	wantRefusal(t, "claim ordered after activation", <-claimed, CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
	if fake.dispatched.Load() != 0 || f.count(tenantA, `SELECT count(*) FROM authority_permits WHERE consumed_at IS NOT NULL`) != 0 {
		t.Fatal("waiting replica consumed its stale permit")
	}
}

func waitForPolicyLock(t *testing.T, ctx context.Context, db *sql.DB, holder *sql.Tx) {
	t.Helper()
	var pid int
	must(t, holder.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked)
		must(t, err)
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
}
