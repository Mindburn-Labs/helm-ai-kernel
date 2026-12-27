package server

import (
	"testing"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// The Control Plane ends a session over the wire with its own workload's token,
// the one it dispatches with. No other service of the tenant does, a person does
// not, and no token of another kind (listed in scripts/ci/postgres-proofs.txt).
func TestPostgresTheControlPlaneEndsASessionOverTheWire(t *testing.T) {
	w := newAdminWireWith(t, false, newFakeGitHub())
	_, err := w.ensure("tenant-a", serviceSpec(testActor), serviceSpec(adminTeam), humanSpec(adminOwner, "owner"))
	must(t, err)
	end := func(token string) (*connect.Response[gatewayv1.EndEpisodeResponse], error) {
		return w.effects.EndEpisode(t.Context(), withToken(&gatewayv1.EndEpisodeRequest{EpisodeId: "ep-1"}, token))
	}
	for _, scope := range []string{ScopeRead, ScopePropose} {
		_, err = end(w.token("tenant-a", testActor, scope))
		wantRPCError(t, "the workload with "+scope, err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	}
	for _, other := range []string{adminTeam, adminOwner} {
		_, err = end(w.token("tenant-a", other, ScopeExecute))
		wantRPCError(t, other, err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	}
	first, err := end(w.token("tenant-a", testActor, ScopeExecute))
	must(t, err)
	again, err := end(w.token("tenant-a", testActor, ScopeExecute))
	must(t, err)
	if at := first.Msg.GetEndedAt(); !at.IsValid() || at.AsTime().IsZero() || !at.AsTime().Equal(again.Msg.GetEndedAt().AsTime()) {
		t.Fatalf("ended at %v, and then at %v", at, again.Msg.GetEndedAt())
	}
}
