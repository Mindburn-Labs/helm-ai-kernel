package github

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// stoppable is the gateway's token source while an act runs: it gives nothing
// once a stop has answered.
type stoppable struct {
	token   string
	stopped atomic.Bool
}

func (s *stoppable) Token(context.Context) (string, error) {
	if s.stopped.Load() {
		return "", adapters.Refuse(contracts.ReasonEmergencyStopFenced, "stopped")
	}
	return s.token, nil
}

// stopAt lets the first request that at matches through, and stops the act then.
type stopAt struct {
	base  http.RoundTripper
	at    func(*http.Request) bool
	creds *stoppable
}

func (s stopAt) RoundTrip(r *http.Request) (*http.Response, error) {
	if s.at(r) {
		s.creds.stopped.Store(true)
	}
	return s.base.RoundTrip(r)
}

func reads(r *http.Request) bool { return r.Method == http.MethodGet }

// Every effect type that writes reads first. A stop that answers meanwhile holds
// back its write, and the act is a certain failure, not an unknown one.
func TestAStopDuringTheReadsHoldsBackEveryWrite(t *testing.T) {
	_, push, pushed := pushFixture(t)
	_, merge, merged, _ := mergeFixture(t)
	head := push.head("stopped")
	_, ready := push.createBranch(t, head, skeletonFiles...)
	for name, c := range map[string]struct {
		env    *qualEnv
		effect adapters.Effect
	}{
		EffectBranchCreateFromChanges: {push, push.branchEffect(push.head("new"), push.baseSHA, skeletonFiles...)},
		EffectGitPush:                 {push, pushed},
		EffectPullRequestCreateDraft:  {push, push.pullRequestEffect(head, ready.CommitSHA, "stopped")},
		EffectPullRequestMerge:        {merge, merged},
	} {
		t.Run(name, func(t *testing.T) {
			creds := &stoppable{token: c.env.token}
			a, sent := c.env.adapter(func(rt http.RoundTripper) http.RoundTripper { return stopAt{rt, reads, creds} })
			wantDispatch(t, a.Dispatch(t.Context(), creds, c.effect, permit(c.effect)), adapters.DispatchNotSent, contracts.ReasonEmergencyStopFenced)
			if n := sent.nonRead.Load(); n != 0 {
				t.Fatalf("%d writes left after the stop", n)
			}
		})
	}
}

// The objects a branch is made of are seen by nobody until its ref is written.
// The stop that comes between them holds the ref back.
func TestAStopBeforeTheRefLeavesNoBranch(t *testing.T) {
	fake, env, _ := pushFixture(t)
	head := env.head("half-way")
	effect := env.branchEffect(head, env.baseSHA, skeletonFiles...)
	creds := &stoppable{token: env.token}
	a, _ := env.adapter(func(rt http.RoundTripper) http.RoundTripper {
		return stopAt{rt, func(r *http.Request) bool {
			return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits")
		}, creds}
	})
	wantDispatch(t, a.Dispatch(t.Context(), creds, effect, permit(effect)), adapters.DispatchNotSent, contracts.ReasonEmergencyStopFenced)
	if got := fake.Head(head); got != "" {
		t.Fatalf("the branch exists at %s", got)
	}
}
