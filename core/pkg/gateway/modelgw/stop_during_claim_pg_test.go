package modelgw

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/server"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// overtaken is a ledger on which something queues behind each claim, before the
// claim is committed.
type overtaken struct {
	Ledger
	e       *env
	queue   func()
	settled atomic.Int32
}

func (l *overtaken) ClaimModelCall(ctx context.Context, c admission.Caller, id string, fence time.Duration) (*admission.ModelCallClaim, admission.Attempt, error) {
	// The claim takes its place in the tenant's queue and then waits for its row.
	row, err := l.e.owner.Begin()
	must(l.e.t, err)
	_, err = row.Exec(`SELECT 1 FROM authority_effect_attempts WHERE attempt_id = $1 FOR UPDATE`, id)
	must(l.e.t, err)
	go func() {
		defer func() { _ = row.Rollback() }()
		if l.e.blocked("FOR UPDATE") != 0 {
			go l.queue()
			l.e.blocked("pg_advisory_xact_lock(")
		}
	}()
	return l.Ledger.ClaimModelCall(ctx, c, id, fence)
}

func (l *overtaken) SettleModelCall(ctx context.Context, claim *admission.ModelCallClaim, out admission.ModelCallOutcome) (admission.Attempt, error) {
	a, err := l.Ledger.SettleModelCall(ctx, claim, out)
	if err == nil {
		l.settled.Add(1)
	}
	return a, err
}

// blocked waits until a statement with fragment waits for a lock, and returns its
// backend, or 0 when none does.
func (e *env) blocked(fragment string) int {
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var pid int
		if err := e.owner.QueryRow(`SELECT COALESCE(max(pid), 0) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND position($1 in query) > 0 AND pid <> pg_backend_pid()`, fragment).Scan(&pid); err != nil {
			e.t.Error(err)
			return 0
		}
		if pid > 0 {
			return pid
		}
	}
	e.t.Errorf("no statement with %q waits for a lock", fragment)
	return 0
}

// received returns what comes on from, and fails the test when nothing comes in time.
func received[T any](t *testing.T, what string, from <-chan T) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(time.Minute):
		t.Fatalf("%s did not come within a minute", what)
		panic("unreachable")
	}
}

// neverSent fails unless the one call of the test ended as not sent for reason,
// reached no provider and gave its hold back once.
func (l *overtaken) neverSent(reason contracts.ReasonCode) {
	e := l.e
	e.t.Helper()
	waitFor(e.t, "the settlement", func() bool { return e.onlyAttempt().State != "DISPATCHING" })
	if a := e.onlyAttempt(); a.State != "OBSERVED" || a.Outcome != "FAILED" || a.ReasonCode != string(reason) {
		e.t.Fatalf("the call = %s %q %q, want OBSERVED FAILED %q", a.State, a.Outcome, a.ReasonCode, reason)
	}
	if n := e.anthropic.calls.Load(); n != 0 {
		e.t.Fatalf("%d calls reached the provider", n)
	}
	if used, held := e.counters(); used != 0 || held != 0 {
		e.t.Fatalf("used %d, held %d after a call that was not sent", used, held)
	}
	if n := l.settled.Load(); n != 1 {
		e.t.Fatalf("settled %d times", n)
	}
	e.ledgerBalances()
}

// A stop, or the end of the session, is asked for while a model call is claimed.
// It waits for the claim and then answers. The call does not leave after that.
func TestPostgresAStopThatWaitedForTheClaimHoldsTheModelCallBack(t *testing.T) {
	caller := func(principal string) admission.Caller {
		return admission.Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: principal, ActorID: cpActor}
	}
	for name, c := range map[string]struct {
		end    func(*env) error
		reason contracts.ReasonCode
	}{
		"a stop": {func(e *env) error {
			_, _, err := e.svc.Stop(context.Background(), caller("human-a"),
				admission.Token{Issuer: "test", ID: "stop-1", Scope: server.ScopeStop, ExpiresAt: time.Now().Add(time.Minute)},
				admission.StopInput{IdempotencyKey: "stop", ScopeKind: "tenant", Reason: "halt"})
			return err
		}, contracts.ReasonEmergencyStopFenced},
		"the end of the session": {func(e *env) error {
			_, err := e.svc.EndEpisode(context.Background(), caller("svc:helm-org-compiler"), "ep-1")
			return err
		}, contracts.ReasonInsufficientPrivilege},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 1_000_000)
			e.anthropic.on(sseHandler(anthropicStream))
			answered := make(chan error, 1)
			ledger := &overtaken{Ledger: e.svc, e: e, queue: func() { answered <- c.end(e) }}
			e.gw.Ledger = ledger
			r := post(t, e.worker.URL, "/v1/messages", workerHeaders(tokenAgent), messagesRequest)
			must(t, received(t, "the answer to "+name, answered))
			if r.Status != http.StatusForbidden || r.Header.Get("X-Helm-Reason-Code") != string(c.reason) {
				t.Fatalf("the call: %s %v", r, r.Header)
			}
			ledger.neverSent(c.reason)
		})
	}
}

// The stops cannot be read after the claim, or the client leaves while the read
// waits. The call is not sent, and its hold does not stay. A client that leaves does
// not end the read: the gateway finds it gone when it comes to send.
func TestPostgresAModelCallWhoseStopsCannotBeReadIsNotSent(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		reason contracts.ReasonCode
	}{
		"the read fails":    {http.StatusServiceUnavailable, contracts.ReasonEmergencyStopUnverified},
		"the client leaves": {0, contracts.ReasonProviderError},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 1_000_000)
			e.anthropic.on(sseHandler(anthropicStream))
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			ahead, err := e.owner.Begin()
			must(t, err)
			placed := make(chan error, 1)
			ledger := &overtaken{Ledger: e.svc, e: e, queue: func() {
				placed <- mandates.TakePlace(t.Context(), ahead, tenantA)
			}}
			e.gw.Ledger = ledger
			served, requests := e.gw.Handler(Listener{Name: "worker", Auth: e.authenticator(true), Worker: true}), make(chan context.Context, 1)
			url := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r.Context()
				served.ServeHTTP(w, r)
			}))
			// After a failure too: the next case waits in the same queue.
			t.Cleanup(func() { _ = ahead.Rollback() })
			got := make(chan int, 1)
			go func() {
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/v1/messages", strings.NewReader(messagesRequest))
				if err != nil {
					t.Error(err)
				}
				req.Header.Set("Content-Type", "application/json")
				for k, v := range workerHeaders(tokenAgent) {
					req.Header.Set(k, v)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					got <- 0
					return
				}
				_ = resp.Body.Close()
				got <- resp.StatusCode
			}()
			must(t, received(t, "the place in the queue", placed))
			read := e.blocked("pg_advisory_xact_lock_shared(")
			request := received(t, "the request", requests)
			if c.status == 0 {
				leave()
				received(t, "the end of the request", request.Done())
			} else {
				var began time.Time
				var cancelled bool
				must(t, e.owner.QueryRow(`SELECT query_start, pg_cancel_backend(pid) FROM pg_stat_activity WHERE pid = $1`, read).Scan(&began, &cancelled))
				if !cancelled {
					t.Fatal("the read was not cancelled")
				}
				waitFor(t, "the end of the read", func() bool {
					var runs bool
					must(t, e.owner.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity
						WHERE pid = $1 AND query_start = $2 AND state = 'active')`, read, began).Scan(&runs))
					return !runs
				})
			}
			must(t, ahead.Commit())
			if s := received(t, "the answer", got); s != c.status {
				t.Fatalf("answered %d, want %d", s, c.status)
			}
			ledger.neverSent(c.reason)
		})
	}
}
