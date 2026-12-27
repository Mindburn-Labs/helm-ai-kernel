package admission

// quantum_posture: content addresses identify the exact descriptor and input.
// Authority comes from the existing verified owner assertion on its provision.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/disclosure"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

const projectionPrefix = "projection-v1:"
const projectionPrincipal = "svc:release-scheduler"

var projectionHex = regexp.MustCompile(`^[a-f0-9]{64}$`)
var datasetID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

type projectionManifest struct {
	exact        []byte                     // retained with the originating owner approval and effect attempt
	Schema       string                     `json:"schema"`
	Tenant       string                     `json:"tenant"`
	Workspace    string                     `json:"workspace"`
	Actor        string                     `json:"actor"`
	Organization string                     `json:"organization"`
	Dataset      string                     `json:"dataset"`
	Snapshot     string                     `json:"snapshot_sha256"`
	Catalog      string                     `json:"catalog"`
	Task         string                     `json:"task"`
	Computation  string                     `json:"computation"`
	Threshold    int64                      `json:"threshold"`
	Case         string                     `json:"case"`
	Effect       string                     `json:"effect"`
	Target       string                     `json:"target"`
	Field        string                     `json:"field"`
	Arguments    map[string]json.RawMessage `json:"public_arguments"`
	Quote        []Amount                   `json:"quote"`
}

func projectionRefusal() error {
	return refuse(CodePermissionDenied, contracts.ReasonInformationFlowDenied, "no authorized projection for this invocation")
}

// The root is a private, read-only operator mount. Length and name checks
// bound every read. A snapshot path is never taken from the proposal.
func projectionFile(root *os.Root, name string, max int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return nil, projectionRefusal()
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, projectionRefusal()
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, projectionRefusal()
	}
	return b, nil
}

func loadProjection(dir, digest string, caller Caller, in ProposeInput) (*projectionManifest, error) {
	if dir == "" || !projectionHex.MatchString(digest) || caller.PrincipalID != projectionPrincipal ||
		caller.Episode != nil || caller.Reassignment != nil || caller.Continuation != nil ||
		!bytes.Equal(in.Arguments, []byte("{}")) || in.MandateID != "" || in.CommitmentID != "" ||
		in.CaseID != "" || len(in.Distinct) != 0 || len(in.Quote) != 0 || in.ApprovalExpiresAt != nil {
		return nil, projectionRefusal()
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, projectionRefusal()
	}
	defer func() { _ = root.Close() }()
	b, err := projectionFile(root, "plans/"+digest+".json", 65536)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	var p projectionManifest
	if hex.EncodeToString(sum[:]) != digest || json.Unmarshal(b, &p) != nil {
		return nil, projectionRefusal()
	}
	canonical, err := canonicalize.JCS(p)
	if err != nil || !bytes.Equal(b, canonical) || p.Schema != "helm.projection.v1" ||
		p.Tenant != caller.TenantID || p.Workspace != caller.WorkspaceID || p.Actor != caller.ActorID ||
		!effectargs.ValidOrgRef(p.Organization) || !datasetID.MatchString(p.Dataset) || !projectionHex.MatchString(p.Snapshot) ||
		p.Effect != in.EffectType || p.Target != in.Target || strings.HasPrefix(p.Effect, "helm.authority.") ||
		!datasetID.MatchString(p.Field) || p.Arguments == nil || p.Case == "" {
		return nil, projectionRefusal()
	}
	if _, supplied := p.Arguments[p.Field]; supplied {
		return nil, projectionRefusal()
	}
	p.exact = b
	return &p, nil
}

// Lock the applied plan before using its node. An issuer-only step-up, a
// narrowed plan with an unsigned replacement, and an ordinary worker all fail.
//
// The gateway's own database account writes every row that the query reads, so
// they only name the plan. Whether the tenant's genesis owner granted exactly this
// computation is read from the plan that the owner's kept signature covers.
func (p *projectionManifest) authorize(ctx context.Context, tx *sql.Tx, digest string) (string, string, error) {
	var mandate, provisionID, owner string
	node, condition := projectionPrefix+digest, "input.projection == '"+digest+"'"
	err := tx.QueryRowContext(ctx, `SELECT m.mandate_id, p.attempt_id, a.approver_principal_id FROM authority_provisions p
		JOIN authority_approvals a USING (tenant_id, attempt_id)
		JOIN authority_effect_attempts e USING (tenant_id, attempt_id)
		CROSS JOIN LATERAL jsonb_array_elements(p.nodes) node
		JOIN authority_mandates m ON m.tenant_id=$1 AND m.mandate_id=(node->>'mandate_id')::uuid
		JOIN authority_principals h ON h.tenant_id=$1 AND h.principal_id=m.holder_id
		WHERE p.tenant_id=$1 AND p.org_ref=$2 AND node->>'node'=$3
		AND m.holder_id=$4 AND h.kind='service' AND m.status='active'
		AND m.condition=$5 AND a.decision='APPROVED' AND a.owner_signature IS NOT NULL
		AND EXISTS (SELECT 1 FROM authority_principal_credentials owner
			WHERE owner.tenant_id=p.tenant_id AND owner.enrolled_by='genesis'
			AND owner.principal_id=a.approver_principal_id)
		AND e.effect_type='helm.authority.provision.v1'
		FOR SHARE OF p`, p.Tenant, p.Organization, node, projectionPrincipal, condition).Scan(&mandate, &provisionID, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", projectionRefusal()
	}
	if err != nil {
		return "", "", err
	}
	plan, err := planSignedBy(ctx, tx, p.Tenant, provisionID, owner)
	if errors.Is(err, errPlanUnsigned) {
		return "", "", projectionRefusal()
	}
	if err != nil {
		return "", "", err
	}
	if plan.OrgRef != p.Organization || !slices.ContainsFunc(plan.Mandates, func(m effectargs.PlanMandate) bool {
		return m.Node == node && m.Holder == projectionPrincipal && m.Terms.Condition == condition
	}) {
		return "", "", projectionRefusal()
	}
	return mandate, provisionID, nil
}

func (p *projectionManifest) materialize(dir string) ([]byte, error) {
	plan, err := disclosure.Select(p.Catalog, p.Task, p.Threshold)
	if err != nil || p.Computation != plan.ComputationID() {
		return nil, projectionRefusal()
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, projectionRefusal()
	}
	defer func() { _ = root.Close() }()
	raw, err := projectionFile(root, "datasets/"+p.Dataset+"/"+p.Snapshot+".tsv", 16*1024)
	if err != nil {
		return nil, err
	}
	body, err := plan.Evaluate(p.Snapshot, raw)
	if err != nil {
		return nil, projectionRefusal()
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	args := make(map[string]json.RawMessage, len(p.Arguments)+1)
	for k, v := range p.Arguments {
		args[k] = v
	}
	args[p.Field] = encoded
	return canonicalize.JCS(args)
}

func projectionDestination(declared, field string) bool {
	return declared != "" && declared == field
}

func (s *Service) proposeProjection(ctx context.Context, caller Caller, in ProposeInput) (Attempt, bool, error) {
	digest := strings.TrimPrefix(in.IdempotencyKey, projectionPrefix)
	p, err := loadProjection(s.cfg.ProjectionDirectory, digest, caller, in)
	if err != nil {
		return Attempt{}, false, err
	}
	if !projectionDestination(s.catalog[p.Effect].ProjectionTextField, p.Field) {
		return Attempt{}, false, projectionRefusal()
	}
	var id string
	var existing bool
	err = s.proposing(ctx, caller, &in, func(tx *sql.Tx) error {
		mandate, provisionID, err := p.authorize(ctx, tx, digest)
		if err != nil {
			return err
		}
		// Commit the one public question atomically with ordinary admission.
		// Conflicts survive changed recipients, work IDs, snapshots and principals.
		_, err = tx.ExecContext(ctx, `INSERT INTO authority_projection_scopes
			(tenant_id,dataset,snapshot_digest,descriptor_digest) VALUES ($1,$2,$3,$4)
			ON CONFLICT DO NOTHING`, p.Tenant, p.Dataset, p.Snapshot, digest)
		if err != nil {
			return err
		}
		var bound bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authority_projection_scopes
			WHERE tenant_id=$1 AND dataset=$2 AND snapshot_digest=$3 AND descriptor_digest=$4)`,
			p.Tenant, p.Dataset, p.Snapshot, digest).Scan(&bound); err != nil {
			return err
		}
		if !bound {
			return projectionRefusal()
		}
		in.Arguments, err = p.materialize(s.cfg.ProjectionDirectory)
		if err != nil {
			return err
		}
		in.projection = digest
		in.MandateID, in.CaseID, in.Quote = mandate, p.Case, p.Quote
		args, err := validateProposal(in)
		if err != nil {
			return err
		}
		if err = s.validateArgumentSchema(in); err != nil {
			return err
		}
		if in, err = s.assess(in); err != nil {
			return err
		}
		if err = s.requireFixedQuote(in); err != nil {
			return err
		}
		id, existing, err = s.proposeTx(ctx, tx, caller, in, args)
		if err != nil {
			return err
		}
		// An old schema-20 attempt has no independently retained descriptor.
		// A later replay must never attribute its origin to a newer approval.
		if existing {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO authority_projection_bindings
			(tenant_id,attempt_id,provision_attempt_id,descriptor_digest,descriptor_payload)
			VALUES ($1,$2,$3,$4,$5)`, p.Tenant, id, provisionID, digest, p.exact)
		return err
	})
	if err != nil {
		return Attempt{}, false, err
	}
	a, err := s.Get(ctx, caller, id)
	return a, existing, err
}
