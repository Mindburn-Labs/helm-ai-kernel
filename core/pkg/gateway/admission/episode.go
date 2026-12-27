package admission

// Worker episodes on attempts (HELM-752 K7, HELM-751 N1; docs/architecture/
// gateway-effect-api.md "Episode attempts"). A token minted for one bounded
// worker run carries it as a helm_episode claim, and the claim is the token's
// scope of work, never a request's:
//
//   - Propose records the claim's episode on the attempt, and takes the work
//     reference from the claim's work item (the attempt's case_id);
//   - reads by such a token see only the attempts of its own episode, whoever
//     else in the tenant made the rest.
//
// "Its own" means the episode and the principal the token names: an episode
// belongs to one seat, so an attempt of the same episode id proposed by another
// principal is not its own. A caller with no episode claim, the Control Plane's
// service principal among them, is held to neither: it reads every attempt of
// its tenant and workspace.

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

// claimIDPattern is what the token validator holds an id of the claim to
// (jwks claimID), and what the attempt row's CHECK holds it to.
var claimIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// validEpisode reports whether e is a claim the token layer can have produced.
func validEpisode(e *Episode) bool {
	return claimIDPattern.MatchString(e.EpisodeID) && claimIDPattern.MatchString(e.WorkItemID) &&
		(e.Profile == "" || e.Profile == "worker" || e.Profile == "executor") &&
		(e.OrganizationVersionID == "" || claimIDPattern.MatchString(e.OrganizationVersionID))
}

// bindEpisode is a proposal under the caller's episode claim: the work
// reference is the claim's work item. A request that names a commitment, or a
// different case, is refused rather than corrected: the claim is the token's
// scope of work, and a caller that strays outside it is told so.
func bindEpisode(e *Episode, in ProposeInput) (ProposeInput, error) {
	if e == nil {
		return in, nil
	}
	switch {
	case in.CommitmentID != "":
		return in, refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation,
			"a token with an episode claim proposes under its work item, which a commitment does not replace")
	case in.CaseID != "" && in.CaseID != e.WorkItemID:
		return in, refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege,
			"a token with an episode claim proposes under its own work item only")
	}
	in.CaseID = e.WorkItemID
	return in, nil
}

// episodeScope is the episode a read is held to: the caller's own, or "" for a
// caller with no episode claim, which no episode restricts. The statements that
// read an attempt for a caller hold it to the attempts of that episode proposed
// by the caller's own principal:
//
//	AND ($4 = '' OR (episode_id = $4 AND requester_principal_id = $5))
//
// with $4 the episodeScope and $5 the caller's principal.
func episodeScope(c Caller) string {
	if c.Episode == nil {
		return ""
	}
	return c.Episode.EpisodeID
}

// EndEpisode records that the session of an episode is over and returns when.
// Once it has returned, no token of that episode admits, dispatches or cancels
// anything, though the token itself is still valid. A call already sent runs to
// its end, and what the episode proposed stays with the approver and the Control
// Plane. It ends for good: ending it again returns the same time.
//
// The gateway need not know the episode, because a session can end before its
// first call. A session ends none, and of the services only the Control Plane's
// own workload does, which the API server checks on the token.
func (s *Service) EndEpisode(ctx context.Context, caller Caller, episodeID string) (time.Time, error) {
	if err := checkCaller(caller); err != nil {
		return time.Time{}, err
	}
	if caller.Episode != nil {
		return time.Time{}, refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "a token with an episode claim ends no episode")
	}
	if !claimIDPattern.MatchString(episodeID) {
		return time.Time{}, refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation, "episode_id is not an episode's id")
	}
	var ended time.Time
	// over reads when the episode ended, if it did.
	over := func(tx *sql.Tx) (bool, error) {
		err := tx.QueryRowContext(ctx, `SELECT ended_at FROM authority_ended_episodes
			WHERE tenant_id = $1 AND workspace_id = $2 AND episode_id = $3`, caller.TenantID, caller.WorkspaceID, episodeID).Scan(&ended)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return err == nil, err
	}
	allowed := func(tx *sql.Tx) error {
		return requireActiveService(ctx, tx, caller, "an episode is ended by an active service of the tenant")
	}
	check := func(tx *sql.Tx) (bool, error) {
		if err := allowed(tx); err != nil {
			return false, err
		}
		return over(tx)
	}
	err := s.fencingTenant(ctx, caller.TenantID, check, func(tx *sql.Tx) error {
		if err := allowed(tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_ended_episodes (tenant_id, workspace_id, episode_id, ended_by)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, caller.TenantID, caller.WorkspaceID, episodeID, caller.PrincipalID); err != nil {
			return err
		}
		_, err := over(tx)
		return err
	})
	return ended.UTC(), err
}

// requireOpenEpisode refuses a caller whose token names an episode that has
// ended. An end that answered is seen here: it took its place in the tenant's
// queue alone, and this transaction came after it or before it (fencingTenant).
func requireOpenEpisode(ctx context.Context, tx *sql.Tx, c Caller) error {
	if c.Episode == nil {
		return nil
	}
	var ended bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_ended_episodes
		WHERE tenant_id = $1 AND workspace_id = $2 AND episode_id = $3)`, c.TenantID, c.WorkspaceID, c.Episode.EpisodeID).Scan(&ended); err != nil {
		return err
	}
	if ended {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the session of this token has ended")
	}
	return nil
}
