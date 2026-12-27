package modelgw

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// Age the one live hold in this test's private schema. Move its counter,
// exposure and posting together so the accounting still balances. Both the
// admission that created it and all later decisions use the normal HTTP path.
func ageModelHold(t *testing.T, e *env, attemptID string) {
	t.Helper()
	tx, err := e.owner.Begin()
	must(t, err)
	defer tx.Rollback()
	for _, query := range []string{
		`INSERT INTO authority_counters (tenant_id,limit_id,bucket_start,used,reserved)
		   SELECT c.tenant_id,c.limit_id,c.bucket_start - interval '2 days',c.used,c.reserved
		   FROM authority_counters c JOIN authority_exposures e USING (tenant_id,limit_id,bucket_start)
		   WHERE e.tenant_id=$1 AND e.attempt_id=$2 AND e.kind='held'`,
		`INSERT INTO authority_exposures (tenant_id,attempt_id,limit_id,bucket_start,kind,amount)
		   SELECT tenant_id,attempt_id,limit_id,bucket_start - interval '2 days',kind,amount
		   FROM authority_exposures WHERE tenant_id=$1 AND attempt_id=$2 AND kind='held'`,
		`UPDATE authority_postings SET bucket_start=bucket_start - interval '2 days'
		   WHERE tenant_id=$1 AND attempt_id=$2`,
		`DELETE FROM authority_exposures WHERE tenant_id=$1 AND attempt_id=$2
		   AND bucket_start=(SELECT max(bucket_start) FROM authority_exposures WHERE tenant_id=$1 AND attempt_id=$2)`,
		`UPDATE authority_counters c SET reserved=0 FROM authority_exposures e
		   WHERE e.tenant_id=$1 AND e.attempt_id=$2 AND c.tenant_id=e.tenant_id AND c.limit_id=e.limit_id
		   AND c.bucket_start=e.bucket_start + interval '2 days'`,
	} {
		result, err := tx.Exec(query, tenantA, attemptID)
		must(t, err)
		n, err := result.RowsAffected()
		must(t, err)
		if n != 1 {
			t.Fatalf("aging the single fixture hold changed %d rows", n)
		}
	}
	must(t, tx.Commit())
	e.ledgerBalances()
}

func TestPostgresTwoWorkItemsKeepUnresolvedExposureAcrossWindows(t *testing.T) {
	const capMicros int64 = 12000
	e := newEnvWindow(t, capMicros, "day")
	observer := &capturedModelClaim{Ledger: e.svc, claims: make(chan *admission.ModelCallClaim, 8)}
	gateway := *e.gw
	gateway.Ledger = observer
	url := servedHandler(t, &gateway, e)
	received, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	e.anthropic.on(func(w http.ResponseWriter, r *http.Request) {
		if e.anthropic.calls.Load() == 1 {
			close(received)
			<-release
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("discard provider acknowledgement: %v", err)
				return
			}
			_ = conn.Close()
			return
		}
		jsonHandler(budgetUsage(500))(w, r)
	})
	finished := make(chan error, 1)
	go func() {
		resp, err := requestOnce(url+"/v1/messages", workerHeaders(tokenAgent), budgetMessage("first work", 500))
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			// Its hold stays, so it is not the 502 of a call that never left.
			if resp.StatusCode != http.StatusGatewayTimeout || !strings.Contains(string(body), "no answer came back") {
				err = fmt.Errorf("lost acknowledgement returned HTTP %d: %s", resp.StatusCode, body)
			}
		}
		finished <- err
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("provider did not receive the first work item's request")
	}
	claim := <-observer.claims
	ageModelHold(t, e, claim.AttemptID)
	second := admission.Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "agt:seat-1", ActorID: cpActor,
		Episode: &admission.Episode{EpisodeID: "ep-2", WorkItemID: "work-ep-2", OrganizationVersionID: "ver-1"}}
	checkRemaining := func(want int64) {
		t.Helper()
		grants, err := e.svc.ModelGrantsWithBudget(context.Background(), second, effectargs.ModelInference)
		must(t, err)
		if len(grants.Leaves) != 1 || grants.Leaves[0].RemainingUSDMicros == nil {
			t.Fatal("second work item has no budget quote")
		}
		if got := *grants.Leaves[0].RemainingUSDMicros; got != want {
			t.Fatalf("second work item had %d remaining, want %d", got, want)
		}
	}
	blocked := func(prompt string) {
		t.Helper()
		got := post(t, url, "/v1/messages", workerHeaders(tokenAgentEp2), budgetMessage(prompt, 500))
		attempt, err := e.svc.Get(context.Background(), second, got.Header.Get("X-Helm-Attempt-Id"))
		must(t, err)
		if attempt.State != "DENIED" || attempt.Permit != nil || attempt.CaseID != "work-ep-2" || len(attempt.Receipts) != 1 {
			t.Fatalf("second work item lacks a signed denial without a permit: %+v", attempt)
		}
		if got.Status != http.StatusForbidden || got.Header.Get("X-Helm-Reason-Code") != string(contracts.ReasonBudgetExceeded) || e.anthropic.calls.Load() != 1 {
			t.Fatalf("second work item got %s; provider received %d calls", got, e.anthropic.calls.Load())
		}
	}
	checkRemaining(capMicros - claim.HeldMicros)
	blocked("second work while the first is running")
	unblock()
	must(t, <-finished)
	checkRemaining(capMicros - claim.HeldMicros)
	blocked("second work after lost acknowledgement")
	for range 2 {
		settled, err := e.svc.SettleModelCall(context.Background(), claim, admission.ModelCallOutcome{
			Result: admission.ModelCallConfirmed, ConfirmedMicros: 7503,
		})
		must(t, err)
		if settled.State != "SETTLED" || settled.ModelCall.State != admission.SettlementConfirmed {
			t.Fatalf("late original settlement: %+v", settled)
		}
	}
	checkRemaining(capMicros)
	retry := post(t, url, "/v1/messages", workerHeaders(tokenAgentEp2), budgetMessage("second work after original settlement", 500))
	if retry.Status != http.StatusOK || e.anthropic.calls.Load() != 2 {
		t.Fatalf("settled historical exposure blocked current work: %s (%d calls)", retry, e.anthropic.calls.Load())
	}
	if used, reserved := e.counters(); used != 2*7503 || reserved != 0 {
		t.Fatalf("final ledger used/reserved %d/%d", used, reserved)
	}
	e.ledgerBalances()
}
