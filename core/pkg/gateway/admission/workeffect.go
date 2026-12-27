package admission

// quantum_posture: SHA-256 identifies a governed work effect; no signing,
// signature verification or post-quantum claim is made here.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// workKeyPrefix begins the idempotency key of every work effect, and of nothing
// else.
const workKeyPrefix = "work:"

// ProposeWorkEffect admits a worker tool's intent using the verified work item,
// effect type, canonical target and intent digest as its identity (D8). A new
// transport request, session, episode, seat or framework does not authorize a
// second execution. The original attempt and its authority binding stay intact.
// Two kinds of call have the episode in their identity as well, because they do
// nothing twice: a read, and an internal write declared PerEpisode.
// Ordinary Propose and read-by-id retain their existing isolation contracts.
func (s *Service) ProposeWorkEffect(ctx context.Context, caller Caller, in ProposeInput) (Attempt, bool, error) {
	in, err := s.prepareWork(caller, in)
	if err != nil {
		return Attempt{}, false, err
	}
	return s.Propose(ctx, caller, in)
}

// prepareWork is prepareWorkEffect with the effect's declaration: whether its
// identity holds the episode is the adapter's word, never the caller's.
func (s *Service) prepareWork(caller Caller, in ProposeInput) (ProposeInput, error) {
	in.identityEpisode = ""
	if caller.Episode != nil && s.catalog[in.EffectType].OwnToEpisode() {
		in.identityEpisode = caller.Episode.EpisodeID
	}
	return prepareWorkEffect(caller, in)
}

func prepareWorkEffect(caller Caller, in ProposeInput) (ProposeInput, error) {
	if err := checkCaller(caller); err != nil {
		return ProposeInput{}, err
	}
	if caller.Episode == nil {
		return ProposeInput{}, refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "a work effect requires a verified episode claim")
	}
	if in.MandateID != "" || in.CommitmentID != "" || len(in.Distinct) != 0 || in.ApprovalExpiresAt != nil {
		return ProposeInput{}, refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation,
			"a work effect accepts only target, arguments, effect type, and quote")
	}
	var err error
	in, err = bindEpisode(caller.Episode, in)
	if err != nil {
		return ProposeInput{}, err
	}
	// Validate the original bytes before canonicalization: duplicate keys must
	// not disappear, and the closed effect schema and size bounds still apply.
	in.workEffect = true
	in.IdempotencyKey = workKeyPrefix + "pending"
	if _, err := validateProposal(in); err != nil {
		return ProposeInput{}, err
	}
	in.Arguments, err = canonicalize.JCS(json.RawMessage(in.Arguments))
	if err != nil {
		return ProposeInput{}, refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation, "effect.arguments: %v", err)
	}
	in.IdempotencyKey = workKeyPrefix + hex.EncodeToString(workEffectDigest(caller, in))
	return in, nil
}

func workEffectDigest(caller Caller, in ProposeInput) []byte {
	target := workEffectTarget(in.EffectType, in.Target)
	intent := sha256.Sum256(in.Arguments)
	var m bytes.Buffer
	domain := "helm.gateway.v1.work-effect.v1"
	if in.identityEpisode != "" {
		domain = "helm.gateway.v1.work-effect-of-episode.v1"
	}
	for _, part := range []string{domain, caller.TenantID, caller.WorkspaceID,
		caller.Episode.WorkItemID, in.EffectType, target} {
		field(&m, []byte(part))
	}
	if in.identityEpisode != "" {
		field(&m, []byte(in.identityEpisode))
	}
	field(&m, intent[:])
	sum := sha256.Sum256(m.Bytes())
	return sum[:]
}

func workEffectTarget(effectType, target string) string {
	switch effectType {
	case effectargs.GitHubRepositoryGet, effectargs.GitHubBranchCreateFromChanges, effectargs.GitHubGitPush, effectargs.GitHubPullRequestCreateDraft, effectargs.GitHubPullRequestCreate, effectargs.GitHubPullRequestMerge:
		// GitHub owner/repository names are case-insensitive. Do not change
		// the stored target or the target against which mandates are evaluated.
		target = strings.ToLower(target)
	}
	return target
}

// bindListedRead gives a successor the read that its signed grant names, for
// example one that a person approved meanwhile, instead of a new one: the
// call's identity becomes the one it has in the source episode.
func bindListedRead(ctx context.Context, tx *sql.Tx, caller Caller, in *ProposeInput) error {
	if in.identityEpisode == "" || caller.Continuation == nil || !validContinuationCaller(caller) {
		return nil
	}
	for _, source := range caller.Continuation.Sources {
		listed := *in
		listed.identityEpisode = source.EpisodeID
		digest := workEffectDigest(caller, listed)
		var found bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_effect_attempts
			WHERE tenant_id = $1 AND request_digest = $2 AND episode_id = $3 AND attempt_id::text = ANY($4)
			  AND NOT certainly_failed AND state <> 'DENIED')`,
			caller.TenantID, digest, source.EpisodeID, source.AttemptIDs).Scan(&found); err != nil {
			return err
		}
		if found {
			in.identityEpisode = source.EpisodeID
			in.IdempotencyKey = workKeyPrefix + hex.EncodeToString(digest)
			return nil
		}
	}
	return nil
}

// earlierTries reads what the other tries of an attempt's work item asked for
// of the same kind and may have done.
const earlierTries = `SELECT e.attempt_id::text, e.workspace_id, e.case_id, e.episode_id, COALESCE(e.organization_version_id, ''),
		e.requester_principal_id, e.requester_actor_id, e.state, e.target, e.outcome IS NOT NULL
	FROM authority_effect_attempts a JOIN authority_effect_attempts e
	  ON e.tenant_id = a.tenant_id AND e.workspace_id = a.workspace_id AND e.case_id = a.case_id
	 AND e.effect_type = a.effect_type AND e.attempt_id <> a.attempt_id
	 AND e.episode_id IS NOT NULL AND e.episode_id <> a.episode_id
	WHERE a.tenant_id = $1 AND a.attempt_id = $2
	  AND NOT e.certainly_failed AND e.state NOT IN ('DENIED', 'EXPIRED')`

// earlierTryActed reports whether another try of the attempt's work item asked
// for an act of the same kind on the same target: acted, unless that act was
// denied, expired or certainly did not happen, and open, while nobody knows
// whether it happens. One that waits for a person, that a person refused or
// that was cancelled is not open: a person judges the new one beside it. So is
// one that is approved and not sent yet, for the successor whose signed grant
// names it: the Control Plane that signed knows of both.
//
// It holds for a session's own Propose as for its tools: the key that a caller
// chooses says nothing about the work. It covers writes that leave the gateway's own Control Plane; the Control
// Plane bounds its own rows itself. The work item's lock, held since
// lockWork, orders two tries that ask at once.
func (s *Service) earlierTryActed(ctx context.Context, tx *sql.Tx, caller Caller, attemptID, effectType, target string) (acted, open bool, err error) {
	if d := s.catalog[effectType]; d.Internal || d.OwnToEpisode() || effectType == effectargs.ModelInference {
		return false, false, nil
	}
	rows, err := tx.QueryContext(ctx, earlierTries, caller.TenantID, attemptID)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		earlier := Attempt{Episode: &Episode{}}
		var settled bool
		if err := rows.Scan(&earlier.ID, &earlier.WorkspaceID, &earlier.CaseID, &earlier.Episode.EpisodeID, &earlier.Episode.OrganizationVersionID,
			&earlier.RequesterPrincipalID, &earlier.RequesterActorID, &earlier.State, &earlier.Target, &settled); err != nil {
			return false, false, err
		}
		if workEffectTarget(effectType, earlier.Target) != workEffectTarget(effectType, target) {
			continue
		}
		acted = true
		switch {
		case settled, slices.Contains([]string{"ESCALATED", "REJECTED", "CANCELLED"}, earlier.State):
		case earlier.State == "ADMITTED" && continuationAllows(caller, earlier):
		default:
			open = true
		}
	}
	return acted, open, rows.Err()
}

// fenceWorkEffect covers both a new INSERT and an idempotency-key conflict.
// The table trigger covers direct inserts, but a duplicate never fires that
// trigger; without this check the old seat could replay its own old attempt
// after a new generation became current. Grant installation and revocation
// take the same advisory lock before changing the work row.
func fenceWorkEffect(ctx context.Context, tx *sql.Tx, caller Caller) error {
	e := caller.Episode
	if e == nil {
		return errNotFound
	}
	if err := lockWork(ctx, tx, caller); err != nil {
		return err
	}
	var generation int64
	var grantID, episodeID, principalID, actorID, profile, client, digest string
	err := tx.QueryRowContext(ctx, `SELECT w.generation, g.grant_id::text, g.recipient_episode_id,
		g.recipient_principal_id, g.recipient_actor_id, g.recipient_profile, g.recipient_client,
		encode(g.manifest_digest,'hex')
		FROM authority_reassignment_work w JOIN authority_reassignment_grants g
		ON g.tenant_id = w.tenant_id AND g.grant_id = w.grant_id
		WHERE w.tenant_id = $1 AND w.workspace_id = $2 AND w.work_item_id = $3
		AND g.revoked_at IS NULL AND g.expires_at > now()`,
		caller.TenantID, caller.WorkspaceID, e.WorkItemID).
		Scan(&generation, &grantID, &episodeID, &principalID, &actorID, &profile, &client, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		if caller.Reassignment != nil {
			return errNotFound
		}
		// No installed work generation: the ordinary original episode path.
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authority_reassignment_work
			WHERE tenant_id = $1 AND workspace_id = $2 AND work_item_id = $3)`,
			caller.TenantID, caller.WorkspaceID, e.WorkItemID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errNotFound // installed but revoked or expired
		}
		return nil
	}
	if err != nil {
		return err
	}
	g := caller.Reassignment
	if g == nil || g.GrantID != grantID || g.Generation != generation ||
		g.ManifestDigest != "sha256:"+digest || g.WorkItemID != e.WorkItemID ||
		g.RecipientEpisodeID != episodeID || g.RecipientPrincipalID != principalID ||
		g.RecipientActorID != actorID || g.RecipientProfile != profile || g.RecipientClient != client ||
		e.EpisodeID != episodeID || caller.PrincipalID != principalID || caller.ActorID != actorID ||
		e.Profile != profile {
		return errNotFound
	}
	return nil
}

// lockWork orders the acts that the tries of one work item ask for.
func lockWork(ctx context.Context, tx *sql.Tx, caller Caller) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(
		hashtextextended(json_build_array($1::text,$2::text,$3::text)::text,754133))`,
		caller.TenantID, caller.WorkspaceID, caller.Episode.WorkItemID)
	return err
}
