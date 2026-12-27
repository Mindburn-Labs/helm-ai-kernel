package provision_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

const (
	stopSeat  = "seat:1"
	stopAgent = "agt:1"
	stopFront = "svc:front"
)

// withSeat puts a seat under the plan's team, and registers who could take a
// stopped holder's place.
func withSeat(plan map[string]any) {
	plan["principals"] = append(plan["principals"].([]any), map[string]any{"id": stopAgent, "kind": "service"}, map[string]any{"id": stopFront, "kind": "service"})
	plan["mandates"] = append(plan["mandates"].([]any), map[string]any{"node": stopSeat, "holder": stopAgent, "parent": provisionChild,
		"terms": map[string]any{"effect_types": []string{effectargs.ModelInference}, "targets": []string{budgetRoute}}})
}

func onNode(node string, changes map[string]any) planEdit {
	return func(plan map[string]any) {
		for _, raw := range plan["mandates"].([]any) {
			if m := raw.(map[string]any); m["node"] == node {
				for key, value := range changes {
					m[key] = value
				}
				return
			}
		}
		panic("the plan has no node " + node)
	}
}

func withoutTeam(plan map[string]any) {
	withoutChildLimits(plan)
	plan["mandates"] = slices.DeleteFunc(plan["mandates"].([]any), func(m any) bool { return m.(map[string]any)["node"] == provisionChild })
}

// A stop names a principal or a mandate, and a plan can give the same work to
// another holder or put the holder elsewhere. The stop would stand and stop
// nothing, so such a plan waits until the stop is lifted.
func TestPostgresAPlanDoesNotLeaveAStopBehind(t *testing.T) {
	const none = ""
	for name, c := range map[string]struct {
		principal, node string // what is stopped: a principal, or the mandate of a node
		edits           []planEdit
		held            bool
	}{
		"another holder of the stopped organization": {provisionOrg, none, []planEdit{onNode(provisionOrg, map[string]any{"holder": stopFront})}, true},
		"another holder of a stopped seat":           {stopAgent, none, []planEdit{onNode(stopSeat, map[string]any{"holder": stopFront})}, true},
		"a seat leaves its stopped team":             {provisionChild, none, []planEdit{onNode(stopSeat, map[string]any{"parent": provisionOrg})}, true},
		"a seat leaves its stopped team by another name": {provisionChild, none, []planEdit{
			onNode(stopSeat, map[string]any{"parent": provisionOrg, "node": "seat:2"}), withoutTeam}, true},
		"another holder leaves the stopped mandate of the team": {none, provisionChild, []planEdit{
			onNode(stopSeat, map[string]any{"parent": provisionOrg, "holder": stopFront})}, true},
		// The owner's way on while the stop stands: new work for somebody else.
		"a new seat for another holder": {stopAgent, none, []planEdit{
			onNode(stopSeat, map[string]any{"node": "seat:2", "holder": stopFront})}, false},
		"a stop elsewhere": {stopAgent, none, []planEdit{onNode(provisionChild, map[string]any{"holder": stopFront}), func(plan map[string]any) {
			plan["mandates"] = slices.DeleteFunc(plan["mandates"].([]any), func(m any) bool { return m.(map[string]any)["node"] == stopSeat })
		}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, plan := budgetPlans(t, withSeat)
			scope := authorityrows.Scope{Kind: authorityrows.ScopePrincipal, Key: c.principal}
			if c.node != none {
				scope = authorityrows.Scope{Kind: authorityrows.ScopeMandate, Key: provisionNodeID(t, f.original, c.node).String()}
			}
			stop, err := f.rows.Stop(f.ctx, provisionTenant, authorityrows.StopSpec{Scope: scope, Reason: "incident", IssuedBy: provisionOwner})
			provisionMust(t, err)
			next := plan("v2", 200, c.edits...)
			if !c.held {
				f.wantSent(f.dispatch(next))
				return
			}
			f.wantRefused(f.dispatch(next), contracts.ReasonEmergencyStopFenced)
			if after := f.applied(); after.Digest != f.original.Digest || after.Revision != 1 {
				t.Fatalf("the plan was applied: %+v", after)
			}
			provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
				return tx.Lift(f.ctx, scope, []uuid.UUID{stop.ID}, authorityrows.WideningApproval{RequesterID: provisioner, ApproverID: provisionOwner})
			}))
			f.wantSent(f.dispatch(next))
		})
	}
}

// A plan may drop a stopped node. The plan that names it again makes the old one
// anew, whoever holds it, so the stop still holds it back.
func TestPostgresAStoppedNodeThatWasDroppedStaysStopped(t *testing.T) {
	for _, kind := range []authorityrows.ScopeKind{authorityrows.ScopePrincipal, authorityrows.ScopeMandate} {
		t.Run(string(kind), func(t *testing.T) {
			f, _, plan := budgetPlans(t, withSeat)
			scope := authorityrows.Scope{Kind: kind, Key: stopAgent}
			if kind == authorityrows.ScopeMandate {
				scope.Key = provisionNodeID(t, f.original, stopSeat).String()
			}
			stop, err := f.rows.Stop(f.ctx, provisionTenant, authorityrows.StopSpec{Scope: scope, Reason: "incident", IssuedBy: provisionOwner})
			provisionMust(t, err)
			f.wantSent(f.dispatch(plan("v2", 200, func(plan map[string]any) {
				plan["mandates"] = slices.DeleteFunc(plan["mandates"].([]any), func(m any) bool { return m.(map[string]any)["node"] == stopSeat })
			})))
			// One plan more, which has nothing to do with the node.
			f.wantSent(f.dispatch(plan("v3", 210, onNode(stopSeat, map[string]any{"node": "seat:2", "holder": stopFront}))))
			back := plan("v4", 210, onNode(stopSeat, map[string]any{"holder": stopFront}))
			f.wantRefused(f.dispatch(back), contracts.ReasonEmergencyStopFenced)
			provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
				return tx.Lift(f.ctx, scope, []uuid.UUID{stop.ID}, authorityrows.WideningApproval{RequesterID: provisioner, ApproverID: provisionOwner})
			}))
			f.wantSent(f.dispatch(back))
		})
	}
}
