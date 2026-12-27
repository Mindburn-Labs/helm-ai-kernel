package provision

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

type applyInput struct {
	compiled  *Compiled
	requester string
	// approver is the human who approved the attempt. Empty for a plan that
	// needed no approval.
	approver  string
	attemptID string
}

// what applying does to one mandate node.
type action int

const (
	// keep: the node is what the applied plan has. Its mandate keeps its id.
	keep action = iota
	// narrowInPlace: the change only narrows. The mandate keeps its id and its
	// version is bumped.
	narrowInPlace
	// create: a node the applied plan does not have, or whose recorded mandate
	// is missing.
	create
	// recreate: a change that widens. The mandate is revoked and a new one made,
	// and so is every mandate below it.
	recreate
)

// nodeState is what classifying a node found.
type nodeState struct {
	act action
	// old is the node's recorded mandate under the applied plan, including a
	// revoked mandate whose stops and consumed budgets still cover the node.
	old       *authorityrows.Mandate
	oldLimits []authorityrows.Limit
	// termsDiffer is set for narrowInPlace: its terms are not the old ones.
	termsDiffer bool
	// limits are the limits to set on a kept or narrowed mandate: those added
	// or lowered.
	limits []authorityrows.LimitSpec
}

// apply applies a plan in tx, a transaction bound to the plan's tenant, so that
// it applies whole or not at all (docs/architecture/gateway-provisioning-api.md
// "What applying does"). An error that is a *adapters.Refusal, or that maps to
// one (toRefusal), is a definite refusal: nothing was applied. Any other error
// is a failure of the database.
//
// The plan has its place in the tenant's queue (its Dispatch). Locks here begin with the tenant control row, before the
// organization advisory lock and applied-plan row. Authority locks then follow
// ADR-0001 §1, as admission takes them: principals and mandates (lockChanged),
// changing effect-type rows, then the calls and counters of the limits that
// end (succeed). Two plans for one organization are serialized by the advisory
// lock, and a plan that meets a concurrent admission waits for it.
func (a *Adapter) apply(ctx context.Context, tx *authorityrows.Tx, in applyInput) error {
	c := in.compiled
	plan := c.Plan
	narrow := plan.Schema == effectargs.AuthorityNarrow
	sqlTx := tx.SQL()
	// Admission/dispatch and recovery use this same control row. Taking it
	// before the org locks prevents an applied-plan writer from holding the
	// provision row while waiting for a recovery fence's tenant lock.
	if err := sqlTx.QueryRowContext(ctx, `SELECT 1 FROM authority_tenants WHERE tenant_id=$1 FOR SHARE`, tx.TenantID()).Scan(new(int)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: tenant %q", authorityrows.ErrNotFound, tx.TenantID())
		}
		return err
	}

	enrolls := slices.ContainsFunc(plan.Principals, func(p effectargs.PlanPrincipal) bool { return len(p.Credentials) > 0 })
	if enrolls {
		if err := lockEnrolment(ctx, sqlTx, tx.TenantID()); err != nil {
			return err
		}
	}
	if _, err := sqlTx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"authority_provisions:"+tx.TenantID()+":"+plan.OrgRef); err != nil {
		return err
	}
	applied, err := LoadApplied(ctx, sqlTx, tx.TenantID(), plan.OrgRef, true)
	if err != nil {
		return err
	}
	if r := Precheck(c, applied, in.requester); r != nil {
		return r
	}
	if applied != nil && applied.Digest == plan.Digest {
		return nil // applied already: a lost response is safe to retry
	}
	// The stage ceiling, on the declarations admission holds: a plan admitted
	// by a gateway that did not check it applies nothing.
	if r := CheckStage(plan, a.boundCatalog()); r != nil {
		return r
	}

	if err := lockChanged(ctx, sqlTx, tx.TenantID(), in, applied); err != nil {
		return err
	}
	if err := adapters.StillAllowed(ctx, sqlTx, tx.TenantID(), in.attemptID, plan.Schema); err != nil {
		return err
	}

	// 1. Principals, then the ones the plan disables. A passkey the plan
	// enrolls for a human is recorded with it: after the owner's genesis
	// passkey, an approved provision plan is the only way one is enrolled.
	for _, p := range plan.Principals {
		if err := ensurePrincipal(ctx, tx, p, narrow); err != nil {
			return err
		}
		for _, c := range p.Credentials {
			if narrow {
				return adapters.Refuse(contracts.ReasonPreconditionFailed, "a narrowing plan enrolls no passkey")
			}
			if err := enrollPlanCredential(ctx, sqlTx, tx.TenantID(), p.ID, in.attemptID, c); err != nil {
				return err
			}
		}
	}
	if enrolls {
		if err := mayEnrol(ctx, sqlTx, tx.TenantID(), in.attemptID); err != nil {
			return err
		}
	}
	for _, id := range plan.Disable {
		if _, err := tx.DisablePrincipal(ctx, id); err != nil {
			return err
		}
	}

	// 2. Effect types: register what is missing (a mandate may name only a
	// registered type) and remember the classes to raise, which lock a row that
	// admission locks after the mandates.
	var raise []effectargs.PlanEffectType
	for _, e := range plan.EffectTypes {
		current, err := tx.EffectType(ctx, e.EffectType)
		switch {
		case errors.Is(err, authorityrows.ErrNotFound):
			if narrow {
				return adapters.Refuse(contracts.ReasonPreconditionFailed,
					"effect type %q is not registered: a narrowing plan registers none", e.EffectType)
			}
			if _, err := tx.EnsureEffectType(ctx, e.EffectType, mandates.RiskClass(e.RiskClass)); err != nil {
				return err
			}
		case err != nil:
			return err
		case mandates.HigherRisk(current.Risk, mandates.RiskClass(e.RiskClass)) != current.Risk:
			// The plan's class is higher than the registered one. A class is
			// only ever raised; a lower or equal one leaves it.
			if narrow {
				return adapters.Refuse(contracts.ReasonPreconditionFailed,
					"effect type %q is registered as %s: a narrowing plan does not raise it to %s", e.EffectType, current.Risk, e.RiskClass)
			}
			raise = append(raise, e)
		}
	}

	// 3. Mandates, parents first, and the limits of each.
	final, err := a.applyMandates(ctx, tx, in, applied)
	if err != nil {
		return err
	}

	// 4. Effect-type classes that rise.
	for _, e := range raise {
		if _, err := tx.EnsureEffectType(ctx, e.EffectType, mandates.RiskClass(e.RiskClass)); err != nil {
			return err
		}
	}

	// 5. The record, by compare-and-set on the digest the plan was built on.
	return writeProvision(ctx, sqlTx, tx.TenantID(), in, applied, final)
}

// lockChanged locks the rows a plan may change and admission shares, in
// admission's order: principals by id, then mandates from the root down. The
// steps after it reach the same rows in the plan's order, and one that waited
// there could close a circle with a proposal, a claim or another organization's
// plan. The key of a principal stays free, because a stop needs its issuer's. The
// requester and the approver are locked with them, for StillAllowed.
func lockChanged(ctx context.Context, tx *sql.Tx, tenantID string, in applyInput, applied *Applied) error {
	plan := in.compiled.Plan
	principals := append([]string{in.requester, in.approver}, plan.Disable...)
	for _, p := range plan.Principals {
		principals = append(principals, p.ID)
	}
	for _, m := range plan.Mandates {
		principals = append(principals, m.Holder)
	}
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM authority_principals WHERE tenant_id = $1 AND principal_id = ANY($2)
		ORDER BY principal_id FOR NO KEY UPDATE`, tenantID, pq.Array(principals)); err != nil {
		return err
	}
	if applied == nil {
		return nil
	}
	ids := make([]string, len(applied.Nodes))
	for i, n := range applied.Nodes {
		ids[i] = n.MandateID
	}
	_, err := tx.ExecContext(ctx, `SELECT 1 FROM authority_mandates WHERE tenant_id = $1 AND mandate_id = ANY($2::uuid[])
		ORDER BY depth, mandate_id FOR NO KEY UPDATE`, tenantID, pq.Array(ids))
	return err
}

func ensurePrincipal(ctx context.Context, tx *authorityrows.Tx, p effectargs.PlanPrincipal, narrow bool) error {
	spec := authorityrows.PrincipalSpec{ID: p.ID, Kind: authorityrows.PrincipalKind(p.Kind)}
	if p.External != nil {
		spec.External = &authorityrows.ExternalSubject{System: p.External.System, ID: p.External.ID}
	}
	if !narrow && !p.EnsureOnly {
		_, err := tx.UpsertPrincipal(ctx, spec)
		return err
	}
	// A principal that must exist, or that the plan may create only when it is
	// missing, is read and never changed.
	current, err := tx.Principal(ctx, p.ID)
	switch {
	case errors.Is(err, authorityrows.ErrNotFound):
		if narrow || (spec.Kind == authorityrows.PrincipalHuman && spec.External == nil) {
			return adapters.Refuse(contracts.ReasonPreconditionFailed, "principal %q is not registered", p.ID)
		}
		_, err = tx.UpsertPrincipal(ctx, spec)
		return err
	case err != nil:
		return err
	case current.Kind != spec.Kind:
		return fmt.Errorf("%w: principal %q is a %s, and a kind never changes", authorityrows.ErrIdentityConflict, p.ID, current.Kind)
	case !current.Active:
		return fmt.Errorf("%w: %q is disabled", authorityrows.ErrPrincipalInactive, p.ID)
	case spec.External != nil && current.External != nil && *spec.External != *current.External:
		return fmt.Errorf("%w: principal %q has another external subject", authorityrows.ErrIdentityConflict, p.ID)
	}
	return nil
}

// final is the mandate each plan node ended as.
type final map[string]finalNode

type finalNode struct {
	id     uuid.UUID
	holder string
}

func (a *Adapter) applyMandates(ctx context.Context, tx *authorityrows.Tx, in applyInput, applied *Applied) (final, error) {
	c := in.compiled
	narrow := c.Plan.Schema == effectargs.AuthorityNarrow
	out := make(final, len(c.Nodes))
	continues := continued{}

	// Parents before children, so that a child's parent has its final id.
	order := make([]int, len(c.Nodes))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(x, y int) bool { return c.Nodes[order[x]].Depth < c.Nodes[order[y]].Depth })

	inPlan := make([]string, len(c.Nodes))
	for i, n := range c.Nodes {
		inPlan[i] = n.Name
	}
	// Nodes the applied plan had and this one drops: revoked, shallowest first.
	if applied != nil {
		var removed []authorityrows.Mandate
		for _, old := range applied.Nodes {
			if slices.Contains(inPlan, old.Node) {
				continue
			}
			id, err := uuid.Parse(old.MandateID)
			if err != nil {
				return nil, err
			}
			m, err := tx.Mandate(ctx, id)
			if errors.Is(err, authorityrows.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if m.Active {
				removed = append(removed, m)
			}
		}
		sort.SliceStable(removed, func(x, y int) bool { return removed[x].Depth < removed[y].Depth })
		for _, m := range removed {
			if err := tx.Revoke(ctx, m.ID); err != nil {
				return nil, err
			}
		}
	}

	// A new limit goes on from the budget before it: a plan that widens a limit,
	// or drops it and adds it back, does not open a second one.
	dropped, err := droppedNodes(ctx, tx.SQL(), tx.TenantID(), c.Plan.OrgRef)
	if err != nil {
		return nil, err
	}
	former := func(n Node, spec authorityrows.LimitSpec, replaced []authorityrows.Limit) ([]uuid.UUID, error) {
		return formerLimits(ctx, tx.SQL(), tx.TenantID(), c.Plan.OrgRef, n, spec, heldNodes(c.Nodes, n.Holder), replaced)
	}
	for _, i := range order {
		n := c.Nodes[i]
		var parent *finalNode
		if n.Parent != "" {
			p := out[n.Parent]
			parent = &p
		}
		st, err := a.classify(ctx, tx, applied, n, parent)
		if err != nil {
			return nil, err
		}
		if narrow && (st.act == create || st.act == recreate) {
			return nil, adapters.Refuse(contracts.ReasonDelegationScopeViolation,
				"mandate %q would be created or re-created: a narrowing plan only narrows", n.Name)
		}
		switch st.act {
		case keep:
			out[n.Name] = finalNode{id: st.old.ID, holder: n.Holder}
		case narrowInPlace:
			if st.termsDiffer {
				if _, err := tx.Narrow(ctx, st.old.ID, n.Terms); err != nil {
					return nil, err
				}
			}
			for _, spec := range st.limits {
				if narrow && spec.Measure == "sum" {
					counted, err := unitCounted(ctx, tx, st.old.ID, spec.Unit)
					if err != nil {
						return nil, err
					}
					if !counted {
						return nil, adapters.Refuse(contracts.ReasonDelegationScopeViolation,
							"mandate %q has no limit in %s, so only the owner's own approval spends in it: a narrowing plan does not open it", n.Name, spec.Unit)
					}
				}
				spec.MandateID = &st.old.ID
				limit, err := tx.SetLimit(ctx, spec)
				if err != nil {
					return nil, err
				}
				if slices.ContainsFunc(st.oldLimits, func(old authorityrows.Limit) bool { return old.ID == limit.ID }) {
					continue // lowered in place: it keeps its counters
				}
				if continues[limit.ID], err = former(n, spec, nil); err != nil {
					return nil, err
				}
			}
			out[n.Name] = finalNode{id: st.old.ID, holder: n.Holder}
		case create, recreate:
			// A stop ends by a Lift, never by making a new mandate.
			// The node's own mandate is the one it has, or had when a plan dropped it.
			before := dropped[n.Name]
			if st.old != nil {
				before = st.old.ID.String()
			}
			stopped, err := formerStopped(ctx, tx.SQL(), tx.TenantID(), before, n.Holder, n.Terms.EffectTypes)
			if err != nil {
				return nil, err
			}
			if stopped {
				return nil, adapters.Refuse(contracts.ReasonEmergencyStopFenced,
					"a stop covers the mandate that node %q has or had, or one that %s had for these effects: a stop ends by a lift, not by a new mandate", n.Name, n.Holder)
			}
			if st.old != nil && st.old.Active {
				if err := tx.Revoke(ctx, st.old.ID); err != nil {
					return nil, err
				}
			}
			m, err := createMandate(ctx, tx, in, n, parent)
			if err != nil {
				return nil, err
			}
			for _, spec := range n.Limits {
				spec.MandateID = &m.ID
				limit, err := tx.CreateLimit(ctx, spec)
				if err != nil {
					return nil, err
				}
				if continues[limit.ID], err = former(n, spec, st.oldLimits); err != nil {
					return nil, err
				}
			}
			out[n.Name] = finalNode{id: m.ID, holder: n.Holder}
		}
		if err := rememberLimits(ctx, tx, in, applied, n.Name, out[n.Name].id, continues); err != nil {
			return nil, err
		}
	}
	if err := succeed(ctx, tx.SQL(), tx.TenantID(), continues); err != nil {
		return nil, err
	}
	return out, nil
}

// rememberLimits records actual applied limit IDs, not balances. A node may
// have several limits with the same key, and a later plan may remove and then
// re-add it. Keeping all memberships preserves the old attempts in both cases
// without guessing a single predecessor or counting copied counters twice.
func rememberLimits(ctx context.Context, tx *authorityrows.Tx, in applyInput, applied *Applied, node string, mandate uuid.UUID, continues continued) error {
	limits, err := tx.MandateLimits(ctx, mandate)
	if err != nil {
		return err
	}
	revision := int64(1)
	if applied != nil {
		revision = applied.Revision + 1
	}
	for _, limit := range limits {
		// The time is taken after the plan got its locks, not at the start of its
		// transaction: until then a call is counted by the old limits alone.
		if _, err := tx.SQL().ExecContext(ctx, `INSERT INTO authority_provision_limits
			(tenant_id, limit_id, org_ref, node, mandate_id, first_plan_digest, first_revision, attempt_id, continues, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE($9::uuid[], '{}'), clock_timestamp()) ON CONFLICT (tenant_id, limit_id) DO NOTHING`,
			tx.TenantID(), limit.ID, in.compiled.Plan.OrgRef, node, mandate, in.compiled.Plan.Digest, revision, in.attemptID,
			pq.Array(continues[limit.ID])); err != nil {
			return err
		}
		// A replay keeps the acquisition metadata. It cannot relabel an
		// existing limit owned by another organization or plan node.
		var matches bool
		if err := tx.SQL().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_provision_limits
			WHERE tenant_id = $1 AND limit_id = $2 AND org_ref = $3 AND node = $4 AND mandate_id = $5)`,
			tx.TenantID(), limit.ID, in.compiled.Plan.OrgRef, node, mandate).Scan(&matches); err != nil {
			return err
		}
		if !matches {
			return adapters.Refuse(contracts.ReasonPreconditionFailed, "limit %s has another provision binding", limit.ID)
		}
	}
	return nil
}

// unitCounted reports whether a sum limit counts unit for a mandate: one of its
// own or of a mandate above it. Admission refuses an assessed amount that none of
// these counts, so the first limit in a unit permits spending in it. A limit of the
// tenant permits nothing.
func unitCounted(ctx context.Context, tx *authorityrows.Tx, mandate uuid.UUID, unit string) (bool, error) {
	chain, err := mandates.ChainInTx(ctx, tx.SQL(), tx.TenantID(), mandate, false)
	if err != nil {
		return false, err
	}
	ids := make([]string, len(chain))
	for i, m := range chain {
		ids[i] = m.ID.String()
	}
	var counted bool
	err = tx.SQL().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_limits
		WHERE tenant_id = $1 AND measure = 'sum' AND unit = $2 AND mandate_id = ANY ($3::uuid[]))`,
		tx.TenantID(), unit, pq.Array(ids)).Scan(&counted)
	return counted, err
}

func createMandate(ctx context.Context, tx *authorityrows.Tx, in applyInput, n Node, parent *finalNode) (authorityrows.Mandate, error) {
	if parent == nil {
		return tx.CreateMandate(ctx, n.Holder, n.Terms, authorityrows.WideningApproval{RequesterID: in.requester, ApproverID: in.approver})
	}
	return tx.Delegate(ctx, parent.id, parent.holder, n.Holder, n.Terms)
}

// classify decides what applying does to a node, from the mandate the applied
// plan made for it and the plan's terms and limits.
func (a *Adapter) classify(ctx context.Context, tx *authorityrows.Tx, applied *Applied, n Node, parent *finalNode) (nodeState, error) {
	if applied == nil {
		return nodeState{act: create}, nil
	}
	old, ok := applied.node(n.Name)
	if !ok {
		return nodeState{act: create}, nil
	}
	id, err := uuid.Parse(old.MandateID)
	if err != nil {
		return nodeState{}, err
	}
	// Hold the old control row before classifying or reading its stops. A
	// concurrent Stop that wins the lock must be seen before recreation; one
	// that loses cannot attach unnoticed while this transaction replaces it.
	m, err := tx.MandateForUpdate(ctx, id)
	if errors.Is(err, authorityrows.ErrNotFound) {
		return nodeState{act: create}, nil
	}
	if err != nil {
		return nodeState{}, err
	}
	limits, err := tx.MandateLimits(ctx, id)
	if err != nil {
		return nodeState{}, err
	}
	st := nodeState{act: recreate, old: &m, oldLimits: limits}
	if !m.Active {
		return st, nil
	}
	if m.HolderID != n.Holder || !sameParent(m.ParentID, parent) {
		return st, nil
	}
	equal := termsEqual(m.Terms, n.Terms)
	if !equal && !narrows(n.Terms, m.Terms) {
		return st, nil
	}
	// Limits: added or lowered ones narrow; one dropped or raised widens.
	oldByKey := make(map[limitID]int64, len(limits))
	for _, l := range limits {
		k := limitKey(l.Spec)
		if v, seen := oldByKey[k]; !seen || l.Spec.Value < v {
			oldByKey[k] = l.Spec.Value
		}
	}
	newByKey := make(map[limitID]int64, len(n.Limits))
	for _, spec := range n.Limits {
		newByKey[limitKey(spec)] = spec.Value
		switch was, had := oldByKey[limitKey(spec)]; {
		case !had:
			st.limits = append(st.limits, spec)
		case spec.Value > was:
			return st, nil // raised: widens
		case spec.Value < was:
			st.limits = append(st.limits, spec)
		}
	}
	for k := range oldByKey {
		if _, kept := newByKey[k]; !kept {
			return st, nil // dropped: widens
		}
	}
	st.termsDiffer = !equal
	st.act = narrowInPlace
	if equal && len(st.limits) == 0 {
		st.act = keep
	}
	return st, nil
}

// narrows: next grants nothing prior does not, and its condition is prior's or
// is added to a mandate that had none (a replaced condition could admit what the
// old one refused).
func narrows(next, prior authorityrows.Terms) bool {
	return next.Within(prior) == nil && (prior.Condition == "" || next.Condition == prior.Condition)
}

func sameParent(have *uuid.UUID, want *finalNode) bool {
	if have == nil || want == nil {
		return have == nil && want == nil
	}
	return *have == want.id
}

func termsEqual(a, b authorityrows.Terms) bool {
	return slices.Equal(sortedCopy(a.EffectTypes), sortedCopy(b.EffectTypes)) &&
		amountEqual(a.PerCallLimit, b.PerCallLimit) && amountEqual(a.ApprovalThreshold, b.ApprovalThreshold) &&
		a.ValidFrom.Equal(b.ValidFrom) && a.ValidUntil.Equal(b.ValidUntil) &&
		(a.Targets == nil) == (b.Targets == nil) && slices.Equal(sortedCopy(a.Targets), sortedCopy(b.Targets)) &&
		a.Condition == b.Condition &&
		slices.Equal(sortedCopy(a.ApprovalRequired), sortedCopy(b.ApprovalRequired)) &&
		maps.Equal(a.RiskClasses, b.RiskClasses)
}

func amountEqual(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sortedCopy(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	return out
}

// writeProvision records the applied plan, replacing the applied one only if it
// is still the plan this one was built on.
func writeProvision(ctx context.Context, tx *sql.Tx, tenantID string, in applyInput, applied *Applied, fin final) error {
	plan := in.compiled.Plan
	nodes := make([]AppliedNode, 0, len(in.compiled.Nodes))
	for _, n := range in.compiled.Nodes {
		f := fin[n.Name]
		nodes = append(nodes, AppliedNode{Node: n.Name, MandateID: f.id.String(), HolderID: f.holder, ParentNode: n.Parent})
	}
	principals := make([]AppliedPrincipal, 0, len(plan.Principals))
	for _, p := range plan.Principals {
		principals = append(principals, AppliedPrincipal{ID: p.ID, Kind: p.Kind})
	}
	nodesJSON, err := json.Marshal(nodes)
	if err != nil {
		return err
	}
	principalsJSON, err := json.Marshal(principals)
	if err != nil {
		return err
	}
	// A plan that needs no approval never changes the provisioner: it is
	// accepted only from it.
	if applied == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO authority_provisions
				(tenant_id, org_ref, plan_digest, version_ref, stage, nodes, principals, requested_by, attempt_id, revision, budget_lineage_complete)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, true)`,
			tenantID, plan.OrgRef, plan.Digest, plan.VersionRef, plan.Stage, nodesJSON, principalsJSON, in.requester, in.attemptID)
		return provisionWritten(err, 1)
	}
	dropped := map[string]string{}
	for _, old := range applied.Nodes {
		if _, kept := fin[old.Node]; !kept {
			dropped[old.Node] = old.MandateID
		}
	}
	droppedJSON, err := json.Marshal(dropped)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE authority_provisions
		SET plan_digest = $4, version_ref = $5, stage = $6, nodes = $7, principals = $8, requested_by = $9, attempt_id = $10,
		    revision = revision + 1, applied_at = now(), dropped_nodes = dropped_nodes || $11::jsonb
		WHERE tenant_id = $1 AND org_ref = $2 AND plan_digest = $3`,
		tenantID, plan.OrgRef, applied.Digest, plan.Digest, plan.VersionRef, plan.Stage, nodesJSON, principalsJSON, in.requester, in.attemptID, droppedJSON)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	return provisionWritten(nil, n)
}

func provisionWritten(err error, rows int64) error {
	if err != nil {
		return err
	}
	if rows != 1 {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "the organization's applied plan changed while this plan was applied")
	}
	return nil
}

// toRefusal turns an error of applying into the definite refusal it is. An
// error that is not one is a failure of the database, whose outcome the
// caller cannot tell.
func toRefusal(err error) (*adapters.Refusal, bool) {
	if r, ok := refusalOf(err); ok {
		return r, true
	}
	reason := contracts.ReasonCode("")
	switch {
	case errors.Is(err, authorityrows.ErrIdentityConflict):
		reason = contracts.ReasonIdentityIsolationViolation
	case errors.Is(err, authorityrows.ErrPrincipalInactive):
		reason = contracts.ReasonPrincipalInactive
	case errors.Is(err, authorityrows.ErrStopped):
		reason = contracts.ReasonEmergencyStopFenced
	case errors.Is(err, authorityrows.ErrWidens):
		reason = contracts.ReasonDelegationScopeViolation
	case errors.Is(err, authorityrows.ErrNotDelegator):
		reason = contracts.ReasonDelegationPrincipalMismatch
	case errors.Is(err, authorityrows.ErrApproverNotDistinct):
		reason = contracts.ReasonApproverNotDistinct
	case errors.Is(err, authorityrows.ErrApproverNotEligible), errors.Is(err, authorityrows.ErrApprovalRequired):
		reason = contracts.ReasonInsufficientPrivilege
	case errors.Is(err, authorityrows.ErrNotFound), errors.Is(err, authorityrows.ErrInactive), errors.Is(err, authorityrows.ErrExists):
		reason = contracts.ReasonPreconditionFailed
	case errors.Is(err, authorityrows.ErrInvalid):
		reason = contracts.ReasonSchemaViolation
	default:
		return nil, false
	}
	return adapters.Refuse(reason, "%v", err), true
}
