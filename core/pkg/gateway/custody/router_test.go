package custody

import (
	"context"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

func TestRouterGivesEachFamilyOnlyItsOwnCredential(t *testing.T) {
	r := Router{"github": stubSource("gh-token"), "sandbox": stubSource("sandbox-key"), "ton": stubSource("ton-secret")}
	ctx := context.Background()
	for effectType, want := range map[string]string{
		"github.git.push":           "gh-token",
		"github.pull_request.merge": "gh-token",
		"sandbox.exec":              "sandbox-key",
		"ton.acton.script.testnet":  "ton-secret",
	} {
		if got, err := r.Token(ctx, "t", adapters.Effect{EffectType: effectType}); err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", effectType, got, err, want)
		}
		// Without its own family an effect has no credential: none is borrowed.
		if got, err := (Router{}).Token(ctx, "t", adapters.Effect{EffectType: effectType}); err == nil {
			t.Errorf("%s was given %q by an empty router", effectType, got)
		}
	}
	if got, err := r.Token(ctx, "t", adapters.Effect{EffectType: "githubx.push"}); err == nil {
		t.Errorf("another family was given %q", got)
	}
}
