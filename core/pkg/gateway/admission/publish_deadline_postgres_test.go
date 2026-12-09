package admission

import (
	"context"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

type publishDeadlines struct {
	scripted
	dispatchUntil time.Time
	observeUntil  time.Time
}

func (p *publishDeadlines) Dispatch(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect, digest []byte) adapters.DispatchResult {
	p.dispatchUntil, _ = ctx.Deadline()
	return p.scripted.Dispatch(ctx, creds, effect, digest)
}

func (p *publishDeadlines) Observe(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect) adapters.ObserveResult {
	p.observeUntil, _ = ctx.Deadline()
	return p.scripted.Observe(ctx, creds, effect)
}

func TestPostgresPublisherSharesDeadlineWithAutomaticObservation(t *testing.T) {
	f := newFixture(t)
	for _, mode := range []string{"default", "windowed"} {
		t.Run(mode, func(t *testing.T) {
			provider := &publishDeadlines{}
			svc := f.withAdapter(provider)
			svc.cfg.BoundGitHubPublishReadback = mode == "windowed"
			attempt := f.escalated(mode)
			approved, _, err := f.svc.Approve(t.Context(), approverB, decideToken("helm.gateway.decide"), approval(attempt, mode))
			must(t, err)
			result, _, err := svc.Dispatch(t.Context(), workload, approved.ID)
			must(t, err)
			if result.State != "OBSERVED" || provider.dispatchUntil.IsZero() || provider.observeUntil.IsZero() {
				t.Fatalf("missing dispatch or observation: %s", result.State)
			}
			if (mode == "windowed") != provider.dispatchUntil.Equal(provider.observeUntil) {
				t.Fatalf("unexpected deadlines: dispatch %s, observation %s", provider.dispatchUntil, provider.observeUntil)
			}
		})
	}
}
