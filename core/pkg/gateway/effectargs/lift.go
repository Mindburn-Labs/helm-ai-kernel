package effectargs

import (
	"slices"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

const liftSchema = "helm.authority.lift.v2"

// AuthorityLiftArgs is helm.authority.lift v2: the scope that starts again and
// every stop that is active on it, or authorityrows.MaxLiftedStops of them. The gateway writes it from its own ledger, so
// the approver signs what the stops really cover.
type AuthorityLiftArgs struct {
	Schema    string   `json:"schema"`
	ScopeKind string   `json:"scope_kind"`
	ScopeKey  string   `json:"scope_key"`
	StopIDs   []string `json:"stop_ids"`
}

// NewAuthorityLift is the canonical argument object of a lift.
func NewAuthorityLift(scopeKind, scopeKey string, stopIDs []string) ([]byte, error) {
	return canonicalize.JCS(AuthorityLiftArgs{Schema: liftSchema, ScopeKind: scopeKind, ScopeKey: scopeKey, StopIDs: stopIDs})
}

// ParseAuthorityLift reads the arguments of a lift with this target.
func ParseAuthorityLift(raw []byte, target string) (*AuthorityLiftArgs, error) {
	if err := CheckNoDuplicateKeys(raw); err != nil {
		return nil, err
	}
	if err := requireExactKeys(raw, "schema", "scope_kind", "scope_key", "stop_ids"); err != nil {
		return nil, err
	}
	var args AuthorityLiftArgs
	if err := strictDecode(raw, &args); err != nil {
		return nil, err
	}
	if args.Schema != liftSchema {
		return nil, invalid("schema must be %q", liftSchema)
	}
	if !slices.Contains([]string{"tenant", "principal", "mandate", "effect_type"}, args.ScopeKind) || args.ScopeKey == "" || len(args.ScopeKey) > 512 {
		return nil, invalid("a lift names one scope")
	}
	if n := len(args.StopIDs); n == 0 || n > authorityrows.MaxLiftedStops {
		return nil, invalid("stop_ids holds 1 to %d stops", authorityrows.MaxLiftedStops)
	}
	for i, id := range args.StopIDs {
		if !uuidPattern.MatchString(id) || i > 0 && args.StopIDs[i-1] >= id {
			return nil, invalid("stop_ids holds lowercase UUIDs in ascending order, each once")
		}
	}
	if len(target) < 5 || target[:5] != "stop:" || !slices.Contains(args.StopIDs, target[5:]) {
		return nil, invalid("target must be stop:<stop_id> of a stop in stop_ids")
	}
	return &args, nil
}
