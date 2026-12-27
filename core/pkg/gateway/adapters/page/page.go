// Package page is the gateway's hand for public pages: it publishes and closes a
// site's page and says which site answers a host name.
//
// The control plane writes releases into one bucket. The gateway alone writes
// two records into another: site/{site}/live.json names the release a site
// serves, and hosts/{host}.json names the site a host serves. The edge believes
// them only by the gateway's signature. Every effect here replaces
// one of those records in one conditional write, so of two writers one wins and
// a repeat changes nothing. The record that is replaced is kept first, under
// history/, which is how a later read can tell an effect that was overtaken from
// one that never happened, and how an operator can put an earlier page back.
package page

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// The effect types.
const (
	Publish = "page.release.publish"
	Close   = "page.site.close"
	Attach  = "domain.host.attach"
	Detach  = "domain.host.detach"
)

// The site id is the organization's id, in the form both the gateway's
// organization reference and the edge accept.
var (
	targetForm = regexp.MustCompile(`^page/([A-Za-z0-9][A-Za-z0-9_-]{0,127})$`)
	labelForm  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	hostForm   = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`)
)

// Config is what the operator sets.
type Config struct {
	DB   *sql.DB
	Keys *Keys
	// Endpoint is the S3-compatible store with the two buckets the page edge
	// reads: Releases, which the gateway only reads, and Records, which nobody
	// else may write.
	Endpoint, Releases, Records string
	// Domain is where every site has an address without a domain of its own:
	// {name}.{Domain}.
	Domain string
	// LookupTXT reads DNS. A host outside Domain is attached only when its owner
	// has written a record there.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	HTTP      *http.Client
}

// Adapter performs the page effects.
type Adapter struct{ cfg Config }

// New refuses a configuration that could not publish.
func New(cfg Config) (*Adapter, error) {
	if cfg.DB == nil || cfg.Keys == nil || cfg.Releases == "" || cfg.Records == "" || !hostForm.MatchString(cfg.Domain) {
		return nil, errors.New("page adapter: the database, the signing keys, both buckets and the pages' domain are required")
	}
	if cfg.Releases == cfg.Records {
		return nil, errors.New("page adapter: the signed records need a bucket of their own, or whoever writes releases could remove them")
	}
	if !strings.HasPrefix(cfg.Endpoint, "https://") && !strings.HasPrefix(cfg.Endpoint, "http://127.0.0.1:") {
		return nil, errors.New("page adapter: the buckets' endpoint must be an https address")
	}
	if cfg.LookupTXT == nil {
		cfg.LookupTXT = net.DefaultResolver.LookupTXT
	}
	if cfg.HTTP == nil {
		// A redirect would take the signed request to another host.
		cfg.HTTP = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &Adapter{cfg: cfg}, nil
}

// change is one effect as the record it writes.
type change struct {
	effect  adapters.Effect
	site    string
	host    string // set for the host effects
	name    string // Attach: the site's label under Domain
	release string // the release this puts up; empty when it puts up none
	prior   string // Publish and Close: the release that must be live
	holds   bool   // the tenant holds the site's name (checkSite)
}

func parse(effect adapters.Effect) (*change, error) {
	target := targetForm.FindStringSubmatch(effect.Target)
	if target == nil {
		return nil, adapters.Refuse(contracts.ReasonSchemaViolation, "the target is not page/{site}")
	}
	var args struct {
		Schema   string `json:"schema"`
		Release  string `json:"release"`
		Expected string `json:"expected_release"`
		Host     string `json:"host"`
		Name     string `json:"name"`
	}
	decoder := json.NewDecoder(bytes.NewReader(effect.Arguments))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&args); err != nil {
		return nil, adapters.Refuse(contracts.ReasonSchemaViolation, "the arguments are not those of %s", effect.EffectType)
	}
	c := &change{effect: effect, site: target[1], host: args.Host, name: args.Name, release: args.Release, prior: args.Expected}
	digest, optional := digestForm.MatchString, func(value string) bool { return value == "" || digestForm.MatchString(value) }
	var ok bool
	switch effect.EffectType {
	case Publish:
		ok = digest(c.release) && optional(c.prior) && c.host == "" && c.name == ""
	case Close:
		ok = digest(c.prior) && c.release == "" && c.host == "" && c.name == ""
	case Attach:
		ok = validHost(c.host) && labelForm.MatchString(c.name) && optional(c.release) && c.prior == ""
	case Detach:
		ok = validHost(c.host) && c.release == "" && c.prior == "" && c.name == ""
	}
	if !ok || args.Schema != argumentSchema(effect.EffectType) {
		return nil, adapters.Refuse(contracts.ReasonSchemaViolation, "the arguments are not those of %s", effect.EffectType)
	}
	return c, nil
}

func validHost(name string) bool { return len(name) <= 253 && hostForm.MatchString(name) }

// key is the record this effect writes.
func (c *change) key() string {
	if c.host != "" {
		return "hosts/" + c.host + ".json"
	}
	return "site/" + c.site + "/live.json"
}

// history is where the record of an attempt goes when a later one replaces it.
func (c *change) history(attempt string) string {
	if c.host != "" {
		return "hosts/history/" + c.host + "/" + attempt + ".json"
	}
	return "site/" + c.site + "/history/" + attempt + ".json"
}

// record is the payload this effect signs, and its type.
func (c *change) record(attempt string) (payloadType string, record any) {
	switch c.effect.EffectType {
	case Attach:
		return hostType, host{Host: c.host, Site: c.site, Name: c.name, Release: c.release, Attempt: attempt}
	case Detach:
		return hostType, host{Host: c.host, Attempt: attempt}
	default:
		return liveType, live{Site: c.site, Release: c.release, Attempt: attempt}
	}
}

// found is a record as the bucket holds it.
type found struct {
	raw     []byte
	version string // "" when there is no object
	signed  bool   // false for a missing object and for one the gateway did not sign
	attempt string
	live    live
	host    host
}

func (a *Adapter) read(ctx context.Context, b *bucket, c *change, key string) (found, error) {
	raw, version, err := b.get(ctx, b.records, key, maxRecord)
	if errors.Is(err, errAbsent) {
		return found{}, nil
	}
	if err != nil {
		return found{}, err
	}
	f := found{raw: raw, version: version}
	if c.host != "" {
		f.host, f.signed = open[host](a.cfg.Keys, hostType, raw)
		f.signed = f.signed && f.host.Host == c.host
		f.attempt = f.host.Attempt
	} else {
		f.live, f.signed = open[live](a.cfg.Keys, liveType, raw)
		f.signed = f.signed && f.live.Site == c.site
		f.attempt = f.live.Attempt
	}
	return f, nil
}

// check refuses an effect whose preconditions do not hold, and returns the
// record it would replace. Prepare and Dispatch both ask, because an approval can
// lie between them, and another gateway of the tenant, one that does not read
// pages, may have admitted the act. So nothing is signed that this one did not read.
func (a *Adapter) check(ctx context.Context, b *bucket, tenant string, c *change) (found, error) {
	if err := a.checkSite(ctx, tenant, c); err != nil {
		return found{}, err
	}
	if c.release != "" {
		if err := checkVerdict(ctx, b, c.release); err != nil {
			return found{}, err
		}
	}
	current, err := a.read(ctx, b, c, c.key())
	if err != nil {
		return found{}, err
	}
	switch c.effect.EffectType {
	case Publish, Close:
		if current.signed && !c.holds {
			return found{}, adapters.Refuse(contracts.ReasonInsufficientPrivilege, "page/%s belongs to someone else", c.site)
		}
		// A record the gateway did not sign serves nothing, so it counts as none.
		serves := ""
		if current.signed {
			serves = current.live.Release
		}
		if serves != c.prior {
			return found{}, adapters.Refuse(contracts.ReasonPreconditionFailed, "the page changed meanwhile: it now shows %s", orNothing(serves))
		}
	case Attach, Detach:
		if current.signed && current.host.Site != "" && current.host.Site != c.site {
			return found{}, adapters.Refuse(contracts.ReasonPreconditionFailed, "%s belongs to another site", c.host)
		}
		if c.effect.EffectType == Attach {
			if err := a.checkControl(ctx, b, c); err != nil {
				return found{}, err
			}
		}
	}
	if c.release != "" {
		if err := checkRelease(ctx, b, c.site, c.release); err != nil {
			return found{}, err
		}
	}
	return current, nil
}

func orNothing(release string) string {
	if release == "" {
		return "nothing"
	}
	return "release " + release
}

// checkControl refuses a host the site may not have. Under our own domain a site
// has the one address its name gives. Anywhere else the owner of the domain must
// have written the site's id into DNS, or a stranger could wait on the address
// of someone who is about to point it here.
func (a *Adapter) checkControl(ctx context.Context, b *bucket, c *change) error {
	home := c.name + "." + a.cfg.Domain
	if c.host == home {
		if strings.HasPrefix(c.name, "preview-") {
			return adapters.Refuse(contracts.ReasonPreconditionFailed, "names that start with preview- show pages that are not published yet")
		}
		return nil
	}
	if strings.HasSuffix("."+c.host, "."+a.cfg.Domain) {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "the site's own address is %s", home)
	}
	own, err := a.read(ctx, b, &change{host: home}, "hosts/"+home+".json")
	if err != nil {
		return err
	}
	if !own.signed || own.host.Site != c.site {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "%s is not this site's address, so its name is not %q", home, c.name)
	}
	records, err := a.cfg.LookupTXT(ctx, "_helm."+c.host)
	if missing, ok := errors.AsType[*net.DNSError](err); err != nil && !(ok && missing.IsNotFound) {
		return err
	}
	if !slices.Contains(records, "helm-site="+c.site) {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "DNS does not show that %s is yours: add a TXT record _helm.%s with helm-site=%s", c.host, c.host, c.site)
	}
	return nil
}

// Prepare implements adapters.Adapter.
func (a *Adapter) Prepare(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect) (*adapters.Preparation, error) {
	c, err := parse(effect)
	if err != nil {
		return nil, err
	}
	if effect.Invocation == nil {
		return nil, errors.New("page adapter: the effect names no tenant")
	}
	b, err := a.bucket(ctx, creds)
	if err != nil {
		return nil, err
	}
	if _, err := a.check(ctx, b, effect.Invocation.TenantID, c); err != nil {
		return nil, err
	}
	d := declarationOf(effect.EffectType)
	return &adapters.Preparation{Declaration: d, Target: effect.Target, Quote: d.Quote}, nil
}

// Dispatch implements adapters.Adapter.
func (a *Adapter) Dispatch(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect, permitArgumentDigest []byte) adapters.DispatchResult {
	if refusal := adapters.CheckPermitDigest(effect.Arguments, permitArgumentDigest); refusal != nil {
		return notSent(refusal)
	}
	c, err := parse(effect)
	if err != nil {
		return notSent(err)
	}
	inv := effect.Invocation
	if inv == nil || inv.TenantID == "" || inv.AttemptID == "" {
		return notSent(adapters.Refuse(contracts.ReasonContextMismatch, "the effect names no attempt"))
	}
	b, err := a.bucket(ctx, creds)
	if err != nil {
		return notSent(err)
	}
	current, err := a.check(ctx, b, inv.TenantID, c)
	if err != nil {
		return notSent(err)
	}
	envelope, _, err := a.cfg.Keys.seal(c.record(inv.AttemptID))
	if err != nil {
		return notSent(err)
	}
	if err := a.hold(ctx, inv, c); err != nil {
		return notSent(err)
	}
	if current.signed {
		if err := b.put(ctx, c.history(current.attempt), current.raw, ""); err != nil && !errors.Is(err, errChanged) {
			return notSent(err)
		}
	}
	switch err := b.put(ctx, c.key(), envelope, current.version); {
	case err == nil:
		return adapters.DispatchResult{Status: adapters.DispatchSent}
	case errors.Is(err, errChanged):
		return notSent(adapters.Refuse(contracts.ReasonPreconditionFailed, "the page changed while this was being written"))
	case errors.Is(err, errRefused):
		return notSent(err)
	default:
		return adapters.DispatchResult{Status: adapters.DispatchIndefinite, Reason: contracts.ReasonProviderError, Detail: err.Error()}
	}
}

// notSent answers for everything before the write that counts: nothing a visitor
// sees has changed.
func notSent(err error) adapters.DispatchResult {
	if refusal, ok := errors.AsType[*adapters.Refusal](err); ok {
		return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: refusal.Reason, Detail: refusal.Detail}
	}
	return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: contracts.ReasonProviderError, Detail: err.Error()}
}

// Observe implements adapters.Adapter. The effect happened if its own record is
// the current one, or lies in the history because a later one replaced it.
// Otherwise the write may still arrive, so its absence is all this can say. A
// detached host is free for others only once this has seen that it is detached.
func (a *Adapter) Observe(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect) adapters.ObserveResult {
	c, err := parse(effect)
	if err != nil || effect.Invocation == nil || effect.Invocation.AttemptID == "" {
		return adapters.ObserveResult{Outcome: adapters.OutcomeUnknown, Reason: contracts.ReasonContextMismatch, Detail: "the effect names no record to read back"}
	}
	attempt := effect.Invocation.AttemptID
	unknown := func(err error) adapters.ObserveResult {
		return adapters.ObserveResult{Outcome: adapters.OutcomeUnknown, Reason: contracts.ReasonProviderError, Detail: err.Error()}
	}
	b, err := a.bucket(ctx, creds)
	if err != nil {
		return unknown(err)
	}
	payloadType, want := c.record(attempt)
	payload, err := canonicalize.JCS(want)
	if err != nil {
		return unknown(err)
	}
	// In this order: a record goes into the history before it is replaced.
	var evidence []byte
	for _, key := range []string{c.key(), c.history(attempt)} {
		f, err := a.read(ctx, b, c, key)
		if err != nil {
			return unknown(err)
		}
		evidence = append(evidence, f.raw...)
		if happened := f.signed && (want == any(f.live) || want == any(f.host)); !happened {
			continue
		}
		if effect.EffectType == Detach {
			if err := a.release(ctx, effect.Invocation, c.host); err != nil {
				return unknown(err)
			}
		}
		result, err := adapters.NewJSONResult(payloadType, payload)
		if err != nil {
			return unknown(err)
		}
		return adapters.ObserveResult{Outcome: adapters.OutcomeSucceeded, Observation: observation(f.raw, result)}
	}
	return adapters.ObserveResult{Outcome: adapters.OutcomeFailed, Reason: contracts.ReasonReadbackMismatch, Absent: true,
		Detail: "the record of this attempt is not there", Observation: observation(evidence, nil)}
}
