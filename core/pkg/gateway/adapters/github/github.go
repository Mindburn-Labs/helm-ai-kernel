// Package github is the GitHub effect adapter v2 (HELM-753): the effects of
// the HELM-789 walking skeleton, github.branch.create_from_changes and
// github.pull_request.create_draft, and the read github.repository.get, over
// the GitHub REST API.
//
// The wire contract is docs/architecture/gateway-effect-api.md, section
// "Typed observation results and the GitHub effects", with the argument
// schemas in protocols/json-schemas/effects/github. It replaces nothing yet:
// core/pkg/connectors/github is the legacy connector, whose audit findings
// this adapter answers:
//
//   - 09-01: Dispatch compares the permit's argument digest with the exact
//     argument bytes before any provider call;
//   - 09-02: the repository comes only from the validated target, and the
//     arguments are a closed schema that cannot name one;
//   - 09-04: every GitHub answer is read through a size limit.
//
// The qualification suite (§9.3) is qualification_test.go, run against a
// fake GitHub and, when configured, a real sandbox repository.
package github

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// AdapterVersion is the version qualification records name.
const AdapterVersion = "2.2.0"

// The effect types this adapter performs.
const (
	EffectBranchCreateFromChanges = "github.branch.create_from_changes"
	EffectGitPush                 = "github.git.push"
	EffectPullRequestCreateDraft  = "github.pull_request.create_draft"
	EffectPullRequestCreate       = "github.pull_request.create"
	EffectPullRequestMerge        = "github.pull_request.merge"
	EffectRepositoryGet           = "github.repository.get"
)

const (
	defaultBaseURL = "https://api.github.com"
	apiVersion     = "2022-11-28"
	// DefaultMaxResponseBytes bounds every answer except a comparison.
	DefaultMaxResponseBytes = 1 << 20
	// DefaultMaxCompareBytes bounds a comparison, which carries a patch for
	// each of up to 50 files of up to 48 KiB.
	DefaultMaxCompareBytes = 8 << 20
	// Observation.source and trust_class for this adapter's read-backs.
	observationSource = "github.rest.readback"
	trustClass        = "provider_readback"
)

// Adapter is the GitHub effect adapter. It holds no credential.
type Adapter struct {
	baseURL          string
	httpClient       *http.Client
	maxResponseBytes int64
	maxCompareBytes  int64
	now              func() time.Time
	publisherLog     *slog.Logger
}

// Option configures an Adapter.
type Option func(*Adapter)

// WithBaseURL points the adapter at another API root, such as a test server.
func WithBaseURL(u string) Option { return func(a *Adapter) { a.baseURL = u } }

// quantum_posture: TLS peer verification and key agreement use the configured Go transport.

// WindowedTransport preserves the configured proxy, dialer and trust roots.
// Cloning a transport can initialize and copy its HTTP/2 ALPN advertisement
// even when the new transport is configured to speak HTTP/1.1 only.
func WindowedTransport(base *http.Transport) *http.Transport {
	t := base.Clone()
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = nil
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	return t
}

// WithWindowedPublisher uses a dedicated connection pool shared with custody.
// The observer closes its idle connections before returning the final result.
func WithWindowedPublisher(transport *http.Transport, diagnostics *slog.Logger) Option {
	return func(a *Adapter) {
		a.httpClient = &http.Client{Timeout: 30 * time.Second, Transport: transport}
		a.publisherLog = diagnostics
	}
}

// New builds an adapter.
func New(opts ...Option) *Adapter {
	a := &Adapter{
		baseURL:          defaultBaseURL,
		httpClient:       &http.Client{Timeout: 30 * time.Second},
		maxResponseBytes: DefaultMaxResponseBytes,
		maxCompareBytes:  DefaultMaxCompareBytes,
		now:              time.Now,
	}
	for _, opt := range opts {
		opt(a)
	}
	client := *a.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	a.httpClient = &client
	return a
}

var _ adapters.Adapter = (*Adapter)(nil)

// schemaOf is the published argument schema of one of this adapter's effect
// types.
func schemaOf(effectType string) []byte {
	body, _ := effectargs.ArgumentSchema(effectType)
	return body
}

// targetForm is the form of every GitHub effect's target.
const targetForm = "github.com/{owner}/{repo}"

var declarations = []adapters.Declaration{
	{
		EffectType:    EffectBranchCreateFromChanges,
		RiskClass:     adapters.RiskMedium,
		Idempotent:    adapters.IdempotentConditional,
		Observable:    adapters.ObservableYes,
		Reversible:    adapters.ReversibleYes,
		Mediation:     adapters.MediationEnforced,
		ActivityTrail: false,
		Notes: "The ref is created only if it does not exist and is never overwritten. The read-back checks the ref, " +
			"the commit's parents, the compared paths and the blob SHA-1s. Deleting the branch reverses it; v1 has no compensation.",
		TargetForm:     targetForm,
		Description:    "Creates a branch from a base commit with one commit that adds or changes files.",
		ArgumentSchema: schemaOf(EffectBranchCreateFromChanges),
		Grantable:      true,
		Quote:          []adapters.Amount{{Unit: "count", Amount: 1}},
	},
	{
		EffectType: EffectGitPush,
		RiskClass:  adapters.RiskMedium, Idempotent: adapters.IdempotentConditional,
		Observable: adapters.ObservableYes, Reversible: adapters.ReversibleYes,
		Mediation: adapters.MediationEnforced, Grantable: true,
		Quote:      []adapters.Amount{{Unit: "count", Amount: 1}},
		TargetForm: targetForm, ArgumentSchema: schemaOf(EffectGitPush),
		Description: "Advances an existing feature branch by one non-force commit at its exact expected head SHA.",
		Notes:       "Dispatch refuses the default branch and uses updateRefs beforeOid plus force=false to reject stale heads. Readback checks the new parent, paths and blobs.",
	},
	{
		EffectType:          EffectPullRequestCreateDraft,
		ProjectionTextField: "body",
		// Medium: mandate policy escalates it for approval; the effect type
		// itself is not high risk.
		RiskClass:     adapters.RiskMedium,
		Idempotent:    adapters.IdempotentConditional,
		Observable:    adapters.ObservableYes,
		Reversible:    adapters.ReversibleYes,
		Mediation:     adapters.MediationEnforced,
		ActivityTrail: false,
		Notes: "One open pull request per (head, base). The read-back finds it by head and base and checks draft, " +
			"head SHA, base and title. Closing it reverses it; v1 has no compensation.",
		TargetForm:     targetForm,
		Description:    "Opens a draft pull request from an existing branch.",
		ArgumentSchema: schemaOf(EffectPullRequestCreateDraft),
		Grantable:      true,
		Quote:          []adapters.Amount{{Unit: "count", Amount: 1}},
	},
	{
		EffectType: EffectPullRequestCreate,
		RiskClass:  adapters.RiskMedium, Idempotent: adapters.IdempotentConditional,
		Observable: adapters.ObservableYes, Reversible: adapters.ReversibleYes,
		Mediation: adapters.MediationEnforced, Grantable: true,
		Quote:      []adapters.Amount{{Unit: "count", Amount: 1}},
		TargetForm: targetForm, ArgumentSchema: schemaOf(EffectPullRequestCreate),
		Description: "Opens a ready pull request from a successfully observed governed branch.",
		Notes:       "Exact head SHA and branch attempt; one open pull request per head/base. Observe verifies a non-draft result.",
	},
	{
		EffectType: EffectPullRequestMerge,
		RiskClass:  adapters.RiskHigh, Idempotent: adapters.IdempotentConditional,
		Observable: adapters.ObservableYes, Reversible: adapters.ReversibleNo,
		Mediation: adapters.MediationEnforced, Grantable: true,
		Quote:      []adapters.Amount{{Unit: "count", Amount: 1}},
		TargetForm: targetForm, ArgumentSchema: schemaOf(EffectPullRequestMerge),
		Description: "Merges one owner-approved pull request at its exact approved head SHA.",
		Notes:       "Always high risk with WebAuthn step-up. Uses the repository merge queue/rules without bypass; queued is UNKNOWN until authoritative merged readback.",
	},
	{
		EffectType:     EffectRepositoryGet,
		RiskClass:      adapters.RiskLow,
		Idempotent:     adapters.IdempotentYes,
		Observable:     adapters.ObservableYes,
		Reversible:     adapters.ReversibleNotApplicable,
		Mediation:      adapters.MediationEnforced,
		ActivityTrail:  false,
		Notes:          "A read: it writes nothing. Observe reads the default branch and, when asked, one branch.",
		TargetForm:     targetForm,
		Description:    "Reads a repository's default branch and head commit, and one named branch's head.",
		ArgumentSchema: schemaOf(EffectRepositoryGet),
		Grantable:      true,
	},
}

// Declarations implements adapters.Adapter.
func (a *Adapter) Declarations() []adapters.Declaration {
	return append([]adapters.Declaration(nil), declarations...)
}

func declaration(effectType string) (adapters.Declaration, bool) {
	for _, d := range declarations {
		if d.EffectType == effectType {
			return d, true
		}
	}
	return adapters.Declaration{}, false
}

// Prepare implements adapters.Adapter. It refuses what Dispatch could not do:
// for a branch, a head that is the default branch or holds other content, and a
// base_sha the repository does not have; for a push, a head that moved from
// base_sha to anything but this push; for a pull request, a head that is not
// at head_sha.
func (a *Adapter) Prepare(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect) (*adapters.Preparation, error) {
	decl, ok := declaration(effect.EffectType)
	if !ok {
		return nil, schemaViolation("effect type %q is not a GitHub adapter effect", effect.EffectType)
	}
	repo, err := parseTarget(effect.Target)
	if err != nil {
		return nil, err
	}
	var check func(context.Context, *client, repoInfo) error
	switch effect.EffectType {
	case EffectBranchCreateFromChanges:
		args, err := parseBranchArgs(effect.Arguments)
		if err != nil {
			return nil, err
		}
		check = func(ctx context.Context, c *client, info repoInfo) error { return c.prepareBranch(ctx, info, args) }
	case EffectGitPush:
		args, err := parseBranchArgsFor(effect.EffectType, effect.Arguments)
		if err != nil {
			return nil, err
		}
		check = func(ctx context.Context, c *client, info repoInfo) error { return c.preparePush(ctx, info, args) }
	case EffectPullRequestCreateDraft, EffectPullRequestCreate:
		args, err := parsePullRequestArgsFor(effect.EffectType, effect.Arguments)
		if err != nil {
			return nil, err
		}
		check = func(ctx context.Context, c *client, _ repoInfo) error {
			return c.checkHeadAt(ctx, args.Head, args.HeadSHA)
		}
	case EffectPullRequestMerge:
		args, err := parseMergeArgs(effect.Target, effect.Arguments)
		if err != nil {
			return nil, err
		}
		check = func(ctx context.Context, c *client, _ repoInfo) error {
			_, err := c.checkMerge(ctx, args)
			return err
		}
	default:
		if _, err := parseRepositoryArgs(effect.Arguments); err != nil {
			return nil, err
		}
		check = func(context.Context, *client, repoInfo) error { return nil }
	}
	c, err := a.newClient(ctx, creds, repo)
	if err != nil {
		return nil, refusal(err)
	}
	info, err := c.getRepo(ctx)
	if err != nil {
		return nil, refusal(err)
	}
	if err := check(ctx, c, info); err != nil {
		return nil, refusal(err)
	}
	return &adapters.Preparation{
		Declaration: decl,
		Target:      effect.Target,
		Quote:       append([]adapters.Amount(nil), decl.Quote...),
		Resolved:    map[string]string{"default_branch": info.DefaultBranch},
	}, nil
}

// Dispatch implements adapters.Adapter.
func (a *Adapter) Dispatch(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect, permitArgumentDigest []byte) adapters.DispatchResult {
	if r := adapters.CheckPermitDigest(effect.Arguments, permitArgumentDigest); r != nil {
		return notSent(r)
	}
	repo, err := parseTarget(effect.Target)
	if err != nil {
		return notSent(err)
	}
	switch effect.EffectType {
	case EffectBranchCreateFromChanges:
		args, err := parseBranchArgs(effect.Arguments)
		if err != nil {
			return notSent(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return notSent(err)
		}
		return c.dispatchBranch(ctx, args)
	case EffectGitPush:
		args, err := parseBranchArgsFor(effect.EffectType, effect.Arguments)
		if err != nil {
			return notSent(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return notSent(err)
		}
		return c.dispatchPush(ctx, args)
	case EffectPullRequestCreateDraft, EffectPullRequestCreate:
		args, err := parsePullRequestArgsFor(effect.EffectType, effect.Arguments)
		if err != nil {
			return notSent(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return notSent(err)
		}
		return c.dispatchPullRequest(ctx, args)
	case EffectPullRequestMerge:
		args, err := parseMergeArgs(effect.Target, effect.Arguments)
		if err != nil {
			return notSent(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return notSent(err)
		}
		return c.dispatchMerge(ctx, args)
	case EffectRepositoryGet:
		args, err := parseRepositoryArgs(effect.Arguments)
		if err != nil {
			return notSent(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return notSent(err)
		}
		return c.dispatchRepository(ctx, args)
	default:
		return notSent(schemaViolation("effect type %q is not a GitHub adapter effect", effect.EffectType))
	}
}

// Observe implements adapters.Adapter.
func (a *Adapter) Observe(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect) adapters.ObserveResult {
	repo, err := parseTarget(effect.Target)
	if err != nil {
		return unknown(err)
	}
	switch effect.EffectType {
	case EffectBranchCreateFromChanges:
		args, err := parseBranchArgs(effect.Arguments)
		if err != nil {
			return unknown(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return unknown(err)
		}
		return c.observeBranch(ctx, args)
	case EffectGitPush:
		args, err := parseBranchArgsFor(effect.EffectType, effect.Arguments)
		if err != nil {
			return unknown(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return unknown(err)
		}
		return c.observePush(ctx, args)
	case EffectPullRequestCreateDraft, EffectPullRequestCreate:
		args, err := parsePullRequestArgsFor(effect.EffectType, effect.Arguments)
		if err != nil {
			return unknown(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return unknown(err)
		}
		return c.observePullRequest(ctx, args)
	case EffectPullRequestMerge:
		args, err := parseMergeArgs(effect.Target, effect.Arguments)
		if err != nil {
			return unknown(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return unknown(err)
		}
		return c.observeMerge(ctx, args)
	case EffectRepositoryGet:
		args, err := parseRepositoryArgs(effect.Arguments)
		if err != nil {
			return unknown(err)
		}
		c, err := a.newClient(ctx, creds, repo)
		if err != nil {
			return unknown(err)
		}
		return c.observeRepository(ctx, args)
	default:
		return unknown(schemaViolation("effect type %q is not a GitHub adapter effect", effect.EffectType))
	}
}

// heldByThis is nil when a read-back finds this very effect at the provider,
// and a refusal otherwise: the read's own when it established nothing.
func heldByThis(r adapters.ObserveResult, format string, args ...any) error {
	switch r.Outcome {
	case adapters.OutcomeSucceeded:
		return nil
	case adapters.OutcomeUnknown:
		return adapters.Refuse(r.Reason, "%s", r.Detail)
	}
	return adapters.Refuse(contracts.ReasonPreconditionFailed, format, args...)
}

// refusal turns any error into a *adapters.Refusal.
func refusal(err error) *adapters.Refusal {
	if r, ok := err.(*adapters.Refusal); ok {
		return r
	}
	pe := asProviderError(err)
	return &adapters.Refusal{Reason: pe.Reason, Detail: pe.Detail}
}

func notSent(err error) adapters.DispatchResult {
	r := refusal(err)
	return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: r.Reason, Detail: r.Detail}
}

func indefinite(err error) adapters.DispatchResult {
	r := refusal(err)
	return adapters.DispatchResult{Status: adapters.DispatchIndefinite, Reason: r.Reason, Detail: r.Detail}
}

// writeResult classifies the answer to the effect's one write: a definite
// refusal means it did not happen, a 422 may mean it already had (Observe
// reconciles), and anything else is indefinite.
func writeResult(err error) adapters.DispatchResult {
	if err == nil {
		return adapters.DispatchResult{Status: adapters.DispatchSent}
	}
	pe := asProviderError(err)
	if pe.Refused && pe.Status != http.StatusUnprocessableEntity {
		return notSent(pe)
	}
	return indefinite(pe)
}

func unknown(err error) adapters.ObserveResult {
	r := refusal(err)
	return adapters.ObserveResult{Outcome: adapters.OutcomeUnknown, Reason: r.Reason, Detail: r.Detail}
}

func (c *client) observation() *adapters.Observation {
	return &adapters.Observation{
		Source:         observationSource,
		TrustClass:     trustClass,
		EvidenceDigest: evidenceDigest(c.evidence),
		ObservedAt:     c.a.now().UTC(),
	}
}

// settle turns a read-back into its result: SUCCEEDED when mismatch is empty,
// otherwise FAILED with READBACK_MISMATCH. Both carry the observation.
func settle(obs *adapters.Observation, mismatch string) adapters.ObserveResult {
	if mismatch == "" {
		return adapters.ObserveResult{Outcome: adapters.OutcomeSucceeded, Observation: obs}
	}
	return adapters.ObserveResult{Outcome: adapters.OutcomeFailed, Reason: contracts.ReasonReadbackMismatch, Detail: mismatch, Observation: obs}
}
