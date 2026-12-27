package page

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
)

const (
	ourSite   = "0192f0c4-7a1e-7c3b-9d2a-5b8e4f1a2c3d"
	theirSite = "0192f0c4-7a1e-7c3b-9d2a-000000000002"
)

// world is the adapter on a real database, under a role that row security
// binds, and a bucket that judges conditions as R2 does.
type world struct {
	t     *testing.T
	a     *Adapter
	s     *store
	owner *sql.DB
	dns   map[string][]string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	base := os.Getenv("HELM_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("set HELM_TEST_POSTGRES_URL to run the page proofs")
	}
	schema := fmt.Sprintf("helm_page_%d", time.Now().UnixNano())
	role := schema + "_role"
	connect := func(options string) *sql.DB {
		parsed, err := url.Parse(base)
		check(t, err)
		query := parsed.Query()
		query.Set("search_path", schema)
		if options != "" {
			query.Set("options", options)
		}
		parsed.RawQuery = query.Encode()
		db, err := sql.Open("postgres", parsed.String())
		check(t, err)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	owner := connect("")
	_, err := owner.Exec(`CREATE SCHEMA ` + schema)
	check(t, err)
	t.Cleanup(func() {
		_, _ = owner.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		_, _ = owner.Exec(`DROP ROLE ` + role)
	})
	check(t, admission.Migrate(t.Context(), owner))
	for _, statement := range []string{
		`CREATE ROLE ` + role + ` NOLOGIN NOSUPERUSER NOBYPASSRLS`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA ` + schema + ` TO ` + role,
	} {
		_, err = owner.Exec(statement)
		check(t, err)
	}
	w := &world{t: t, s: newStore(t), owner: owner, dns: map[string][]string{}}
	w.a, err = New(Config{DB: connect("-c role=" + role), Keys: testKeys(t), Endpoint: w.s.URL, Releases: "releases", Records: "records", Domain: "sites.example",
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if records, ok := w.dns[name]; ok {
				return records, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}})
	check(t, err)
	w.organization("ours", ourSite)
	w.organization("theirs", theirSite)
	return w
}

// organization records what applying an authority plan records.
func (w *world) organization(tenant, site string) {
	w.t.Helper()
	attempt := w.attempt(tenant, "helm.authority.provision.v1", "org:"+site)
	_, err := w.owner.Exec(`INSERT INTO authority_provisions
		(tenant_id, org_ref, plan_digest, version_ref, stage, nodes, principals, requested_by, attempt_id, revision)
		VALUES ($1, $2, repeat('a', 64), 'v1', 'constrained-live', '[]', '[]', 'svc:helm-org', $3, 1)`, tenant, "org:"+site, attempt)
	check(w.t, err)
}

// attempt is one that succeeded, as the ledger keeps it.
func (w *world) attempt(tenant, effectType, target string) string {
	w.t.Helper()
	id := uuid.NewString()
	for _, statement := range []string{
		`INSERT INTO authority_tenants (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`,
		`INSERT INTO authority_principals (tenant_id, principal_id, kind) VALUES ($1, 'svc:helm-org', 'service') ON CONFLICT DO NOTHING`,
	} {
		_, err := w.owner.Exec(statement, tenant)
		check(w.t, err)
	}
	// The ledger takes an outcome only with its receipt. These rows stand for
	// history, so the triggers are off while they go in.
	tx, err := w.owner.Begin()
	check(w.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SET LOCAL session_replication_role = replica`)
	check(w.t, err)
	_, err = tx.Exec(`INSERT INTO authority_effect_attempts (tenant_id, attempt_id, workspace_id, idempotency_key, request_digest,
		requester_principal_id, effect_type, target, target_digest, argument_digest, state, outcome, outcome_basis)
		VALUES ($1, $2::uuid, 'ws', $2::text, sha256('r'), 'svc:helm-org', $3, $4, sha256('t'), sha256('a'), 'SETTLED', 'SUCCEEDED', 'OBSERVED')`,
		tenant, id, effectType, target)
	check(w.t, err)
	check(w.t, tx.Commit())
	return id
}

// effect is the act with these arguments and its own name among them.
func (w *world) effect(tenant, site, effectType, args string) adapters.Effect {
	args = strings.Replace(`{"schema":"helm.`+effectType+`.v1",`+args[1:], ",}", "}", 1)
	return adapters.Effect{EffectType: effectType, Target: "page/" + site, Arguments: []byte(args),
		Invocation: &adapters.Invocation{TenantID: tenant, WorkspaceID: "ws", AttemptID: uuid.NewString()}}
}

const token = credential("id:secret")

func (w *world) dispatch(e adapters.Effect) adapters.DispatchResult {
	digest := sha256.Sum256(e.Arguments)
	return w.a.Dispatch(w.t.Context(), token, e, digest[:])
}

// done performs an effect as the gateway does and fails the test unless it
// happened.
func (w *world) done(e adapters.Effect) adapters.Effect {
	w.t.Helper()
	if _, err := w.a.Prepare(w.t.Context(), token, e); err != nil {
		w.t.Fatalf("prepare %s: %v", e.EffectType, err)
	}
	if result := w.dispatch(e); result.Status != adapters.DispatchSent {
		w.t.Fatalf("dispatch %s: %+v", e.EffectType, result)
	}
	w.succeeded(e)
	return e
}

func (w *world) succeeded(e adapters.Effect) {
	w.t.Helper()
	result := w.a.Observe(w.t.Context(), token, e)
	if result.Outcome != adapters.OutcomeSucceeded {
		w.t.Fatalf("observe %s: %+v", e.EffectType, result)
	}
	schema, err := adapters.CompileResultSchema(declarationOf(e.EffectType))
	check(w.t, err)
	check(w.t, schema.Validate(result.Observation.Artifact))
}

// refused fails the test unless both Prepare and Dispatch refuse for this
// reason and the bucket stays as it was.
func (w *world) refused(e adapters.Effect, reason contracts.ReasonCode, words string) {
	w.t.Helper()
	before := w.s.all()
	_, err := w.a.Prepare(w.t.Context(), token, e)
	refusal, ok := err.(*adapters.Refusal) //nolint:errorlint // Prepare's contract is the type itself
	if !ok || refusal.Reason != reason || !strings.Contains(refusal.Detail, words) {
		w.t.Fatalf("prepare %s: got %v, want %s with %q", e.EffectType, err, reason, words)
	}
	w.notSent(e, reason, words)
	if after := w.s.all(); fmt.Sprint(after) != fmt.Sprint(before) {
		w.t.Fatal("a refused effect changed the bucket")
	}
}

func (w *world) notSent(e adapters.Effect, reason contracts.ReasonCode, words string) {
	w.t.Helper()
	if result := w.dispatch(e); result.Status != adapters.DispatchNotSent || result.Reason != reason || !strings.Contains(result.Detail, words) {
		w.t.Fatalf("dispatch %s: got %+v, want %s with %q", e.EffectType, result, reason, words)
	}
}

// serves is the release the edge would show for a site.
func (w *world) serves(site string) string {
	record, ok := open[live](w.a.cfg.Keys, liveType, w.s.at("site/"+site+"/live.json"))
	if !ok || record.Site != site {
		return ""
	}
	return record.Release
}

func (w *world) shows(name string) host {
	record, _ := open[host](w.a.cfg.Keys, hostType, w.s.at("hosts/"+name+".json"))
	return record
}

func publish(release, expected string) string {
	return fmt.Sprintf(`{"release":%q,"expected_release":%q}`, release, expected)
}

func TestPostgresPublishChangeUndoAndClose(t *testing.T) {
	w := newWorld(t)
	first := w.s.release(t, ourSite, goodPage, nil)
	second := w.s.release(t, ourSite, strings.Replace(goodPage, "Friday", "Saturday", 1), nil)
	var past []adapters.Effect
	for _, step := range []struct{ effect, args, serves string }{
		{Publish, publish(first, ""), first},
		{Publish, publish(second, first), second},
		{Publish, publish(first, second), first},
		{Close, fmt.Sprintf(`{"expected_release":%q}`, first), ""},
		{Publish, publish(second, ""), second},
	} {
		past = append(past, w.done(w.effect("ours", ourSite, step.effect, step.args)))
		if got := w.serves(ourSite); got != step.serves {
			t.Fatalf("after %s %s the site serves %q", step.effect, step.args, got)
		}
	}
	// Each of them happened, and a late read still says so.
	for _, e := range past {
		w.succeeded(e)
	}
	// An operator puts an earlier page back by copying its signed record.
	w.s.set("site/"+ourSite+"/live.json", w.s.at("site/"+ourSite+"/history/"+past[0].Invocation.AttemptID+".json"))
	if got := w.serves(ourSite); got != first {
		t.Fatalf("the copied record serves %q", got)
	}
}

func TestPostgresOfTwoPublishersOneWins(t *testing.T) {
	w := newWorld(t)
	releases := []string{w.s.release(t, ourSite, goodPage, nil), w.s.release(t, ourSite, strings.Replace(goodPage, "Friday", "Saturday", 1), nil)}
	results := make(chan adapters.DispatchResult)
	for _, release := range releases {
		go func() { results <- w.dispatch(w.effect("ours", ourSite, Publish, publish(release, ""))) }()
	}
	one, two := <-results, <-results
	if one.Status == adapters.DispatchNotSent {
		one, two = two, one
	}
	if one.Status != adapters.DispatchSent || two.Status != adapters.DispatchNotSent || two.Reason != contracts.ReasonPreconditionFailed {
		t.Fatalf("got %+v and %+v", one, two)
	}
}

// The store wrote, or did not, and the answer was lost: only the read-back says
// which, also when a later publish has replaced the record by then.
func TestPostgresALostAnswerIsReadBack(t *testing.T) {
	w := newWorld(t)
	first := w.s.release(t, ourSite, goodPage, nil)
	second := w.s.release(t, ourSite, strings.Replace(goodPage, "Friday", "Saturday", 1), nil)
	lose := func(key string, before bool) {
		w.s.mu.Lock()
		defer w.s.mu.Unlock()
		w.s.loseKey, w.s.loseBefore = key, before
	}

	lose("site/"+ourSite+"/live.json", true)
	never := w.effect("ours", ourSite, Publish, publish(first, ""))
	if result := w.dispatch(never); result.Status != adapters.DispatchIndefinite {
		t.Fatalf("a write without an answer: %+v", result)
	}
	if result := w.a.Observe(t.Context(), token, never); result.Outcome != adapters.OutcomeFailed || !result.Absent {
		t.Fatalf("a write that never happened: %+v", result)
	}

	lose("site/"+ourSite+"/live.json", false)
	unheard := w.effect("ours", ourSite, Publish, publish(first, ""))
	if result := w.dispatch(unheard); result.Status != adapters.DispatchIndefinite {
		t.Fatalf("a write without an answer: %+v", result)
	}
	w.succeeded(unheard)
	lose("", false)
	w.done(w.effect("ours", ourSite, Publish, publish(second, first)))
	w.succeeded(unheard)
}

// What the store says of a write decides whether it can have happened.
func TestPostgresTheStoresAnswerToAWrite(t *testing.T) {
	w := newWorld(t)
	good := w.s.release(t, ourSite, goodPage, nil)
	key := "site/" + ourSite + "/live.json"
	for status, c := range map[int]struct {
		written bool
		want    adapters.DispatchStatus
	}{
		http.StatusInternalServerError: {true, adapters.DispatchIndefinite}, http.StatusServiceUnavailable: {false, adapters.DispatchIndefinite},
		http.StatusRequestTimeout: {true, adapters.DispatchIndefinite}, http.StatusFound: {false, adapters.DispatchIndefinite},
		http.StatusTooManyRequests: {false, adapters.DispatchNotSent}, http.StatusForbidden: {false, adapters.DispatchNotSent},
	} {
		w.s.set(key, nil)
		w.s.mu.Lock()
		w.s.loseKey, w.s.loseStatus, w.s.loseBefore = key, status, !c.written
		w.s.mu.Unlock()
		e := w.effect("ours", ourSite, Publish, publish(good, ""))
		if result := w.dispatch(e); result.Status != c.want {
			t.Errorf("%d: %+v", status, result)
		}
		if got := w.a.Observe(t.Context(), token, e).Outcome == adapters.OutcomeSucceeded; got != c.written {
			t.Errorf("%d: the read-back says written: %v", status, got)
		}
	}
}

// A page is published again as it is: that signs its record with a new key.
func TestPostgresTheSamePageIsSignedAgain(t *testing.T) {
	w := newWorld(t)
	good := w.s.release(t, ourSite, goodPage, nil)
	w.done(w.effect("ours", ourSite, Publish, publish(good, "")))
	before := w.s.at("site/" + ourSite + "/live.json")
	w.done(w.effect("ours", ourSite, Publish, publish(good, good)))
	if after := w.s.at("site/" + ourSite + "/live.json"); bytes.Equal(before, after) {
		t.Fatal("the record was not written again")
	}
}

func TestPostgresPublishRefuses(t *testing.T) {
	w := newWorld(t)
	good := w.s.release(t, ourSite, goodPage, nil)
	w.done(w.effect("ours", ourSite, Publish, publish(good, "")))
	made := func(edit func(*Manifest)) string { return w.s.release(t, ourSite, goodPage, edit) }
	verdict := func(body string) string {
		digest := made(func(m *Manifest) { m.Files[2].Type = "image/x-" + sum([]byte(body))[:8] })
		if body == "" {
			w.s.set("release/"+digest+"/verdict.json", nil)
		} else {
			w.s.set("release/"+digest+"/verdict.json", []byte(strings.ReplaceAll(body, "THIS", digest)))
		}
		return digest
	}
	changed := made(func(m *Manifest) { m.Files[2].Type = "image/x-b" })
	w.s.set("release/"+changed+"/manifest.json", append(w.s.at("release/"+changed+"/manifest.json"), '\n'))
	// spelled is a good release whose manifest is written in another way, under
	// the digest of those bytes.
	spelled := func(change func(string) string) string {
		raw := []byte(change(string(w.s.at("release/" + good + "/manifest.json"))))
		digest := sum(raw)
		for key, body := range w.s.all() {
			if rest, ok := strings.CutPrefix(key, "release/"+good+"/"); ok {
				w.s.set("release/"+digest+"/"+rest, body)
			}
		}
		w.s.set("release/"+digest+"/manifest.json", raw)
		w.s.set("release/"+digest+"/verdict.json", []byte(`{"release":"`+digest+`","verdict":"pass"}`))
		return digest
	}
	for name, c := range map[string]struct {
		release, expected string
		words             string
	}{
		"a stale page":                      {made(func(m *Manifest) { m.Files[2].Type = "image/x-a" }), "", "the page changed meanwhile"},
		"a release nobody screened":         {verdict(""), good, "has not been screened"},
		"a release screening refused":       {verdict(`{"release":"THIS","verdict":"refuse"}`), good, "did not pass"},
		"a verdict on another release":      {verdict(`{"release":"` + good + `","verdict":"pass"}`), good, "did not pass"},
		"a release of another site":         {w.s.release(t, theirSite, goodPage, nil), good, "made for another site"},
		"a changed manifest":                {changed, good, "another digest"},
		"a manifest in other bytes":         {spelled(func(raw string) string { return raw + "\n" }), good, "not canonical"},
		"a second list of files":            {spelled(func(raw string) string { return strings.Replace(raw, `"kind"`, `"Files":[],"kind"`, 1) }), good, "not canonical"},
		"a type the edge reads another way": {made(func(m *Manifest) { m.Files[2].Type = "\ufefftext/html" }), good, "would not serve"},
		"a file shorter than it says":       {made(func(m *Manifest) { m.Files[2].Bytes++ }), good, "loaf.png is missing"},
		"more than 100 MiB": {made(func(m *Manifest) {
			for i := range 5 {
				m.Files = append(m.Files, File{Path: fmt.Sprintf("film%d.mp4", i), SHA256: sum(nil), Bytes: maxFile, Type: "video/mp4"})
			}
		}), good, "over 100 MiB"},
		"a file that is not there": {made(func(m *Manifest) {
			m.Files = append(m.Files, File{Path: "gone.png", SHA256: sum(nil), Type: "image/png"})
		}), good, "gone.png is missing"},
		"a file with another digest":       {made(func(m *Manifest) { m.Files[2].SHA256 = sum([]byte("x")) }), good, "loaf.png is missing"},
		"a file longer than it says":       {made(func(m *Manifest) { m.Files[2].Bytes-- }), good, "loaf.png is missing"},
		"a path the edge keeps for itself": {made(func(m *Manifest) { m.Files[2].Path = "~h/act" }), good, "would not serve"},
		"a path that climbs out":           {made(func(m *Manifest) { m.Files[2].Path = "../x" }), good, "would not serve"},
		"no front page":                    {made(func(m *Manifest) { m.Files = m.Files[1:] }), good, "no index.html"},
		"a page with a script":             {w.s.release(t, ourSite, strings.Replace(goodPage, "</body>", "<script>x()</script></body>", 1), nil), good, "cannot hold a script"},
	} {
		t.Run(name, func(t *testing.T) {
			w := *w
			w.t = t
			e := w.effect("ours", ourSite, Publish, publish(c.release, c.expected))
			w.refused(e, contracts.ReasonPreconditionFailed, c.words)
		})
	}
	if w.serves(ourSite) != good {
		t.Fatal("the page changed")
	}
}

// stopping gives its credential a number of times, then a stop covers the act.
type stopping struct{ left int }

func (s *stopping) Token(ctx context.Context) (string, error) {
	if s.left--; s.left < 0 {
		return "", adapters.Refuse(contracts.ReasonEmergencyStopFenced, "the owner stopped the organization")
	}
	return token.Token(ctx)
}

// The owner presses Stop while the gateway reads and checks the release. Neither
// of the two writes happens after that.
func TestPostgresAStopReachesAPageThatIsAboutToBeWritten(t *testing.T) {
	w := newWorld(t)
	first := w.s.release(t, ourSite, goodPage, nil)
	w.done(w.effect("ours", ourSite, Publish, publish(first, "")))
	second := w.s.release(t, ourSite, strings.Replace(goodPage, "Buy a loaf", "Buy this loaf", 1), nil)
	if second == first {
		t.Fatal("both releases are the same page")
	}
	before := len(w.s.all())
	// One answer opens the bucket, the next lets the old record into the history.
	for asked, records := range []int{0, 1} {
		e := w.effect("ours", ourSite, Publish, publish(second, first))
		digest := sha256.Sum256(e.Arguments)
		result := w.a.Dispatch(t.Context(), &stopping{left: asked + 1}, e, digest[:])
		if result.Status != adapters.DispatchNotSent || result.Reason != contracts.ReasonEmergencyStopFenced {
			t.Errorf("stopped after %d answers: %+v", asked+1, result)
		}
		if w.serves(ourSite) != first || len(w.s.all()) != before+records {
			t.Errorf("stopped after %d answers, and the site shows %s with %d records", asked+1, w.serves(ourSite), len(w.s.all())-before)
		}
	}
	w.done(w.effect("ours", ourSite, Publish, publish(second, first)))
}

// Screening can change its mind while the owner's approval waits.
func TestPostgresAWithdrawnPassStopsAnApprovedPublish(t *testing.T) {
	w := newWorld(t)
	digest := w.s.release(t, ourSite, goodPage, nil)
	e := w.effect("ours", ourSite, Publish, publish(digest, ""))
	_, err := w.a.Prepare(t.Context(), token, e)
	check(t, err)
	w.s.set("release/"+digest+"/verdict.json", fmt.Appendf(nil, `{"release":%q,"verdict":"refuse"}`, digest))
	w.notSent(e, contracts.ReasonPreconditionFailed, "did not pass")
}

// The control plane writes the same bucket. It can break a page, not put one up,
// and a site it hands to a second tenant stays with the first.
func TestPostgresNothingPublishesPastTheGateway(t *testing.T) {
	w := newWorld(t)
	good := w.s.release(t, ourSite, goodPage, nil)
	w.refused(w.effect("theirs", ourSite, Publish, publish(good, "")), contracts.ReasonInsufficientPrivilege, "no organization of this tenant")

	w.done(w.effect("ours", ourSite, Publish, publish(good, "")))
	record := w.s.at("site/" + ourSite + "/live.json")
	for name, forged := range map[string][]byte{
		"unsigned":        []byte(`{"site":"` + ourSite + `","release":"` + good + `"}`),
		"a changed one":   []byte(strings.Replace(string(record), `"payload":"`, `"payload":"e30`, 1)),
		"another type":    []byte(strings.Replace(string(record), liveType, hostType, 1)),
		"nothing at all":  nil,
		"another's own":   mustSeal(t, w, liveType, live{Site: theirSite, Release: good, Attempt: "x"}),
		"another payload": mustSeal(t, w, "helm.live.v2", live{Site: ourSite, Release: good, Attempt: "x"}),
	} {
		w.s.set("site/"+ourSite+"/live.json", forged)
		if got := w.serves(ourSite); got != "" {
			t.Errorf("%s: serves %q", name, got)
		}
		// The gateway counts it as nothing too, or it could never be repaired.
		if _, err := w.a.Prepare(t.Context(), token, w.effect("ours", ourSite, Publish, publish(good, ""))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A second tenant with a plan for the same organization, and the first
	// one's record gone.
	w.organization("theirs", ourSite)
	w.notSent(w.effect("theirs", ourSite, Publish, publish(good, "")), contracts.ReasonInsufficientPrivilege, "belongs to someone else")
	// The next publish of the first repairs the page.
	w.done(w.effect("ours", ourSite, Publish, publish(good, "")))
	// The second does not learn from its refusal what the first one shows.
	for effectType, args := range map[string]string{Publish: publish(good, ""), Close: fmt.Sprintf(`{"expected_release":%q}`, sum(nil))} {
		e := w.effect("theirs", ourSite, effectType, args)
		w.refused(e, contracts.ReasonInsufficientPrivilege, "belongs to someone else")
		if _, err := w.a.Prepare(t.Context(), token, e); strings.Contains(err.Error(), good) {
			t.Errorf("%s tells another tenant the release: %v", effectType, err)
		}
	}
}

func mustSeal(t *testing.T, w *world, payloadType string, record any) []byte {
	t.Helper()
	envelope, _, err := w.a.cfg.Keys.seal(payloadType, record)
	check(t, err)
	return envelope
}

func TestPostgresHosts(t *testing.T) {
	w := newWorld(t)
	attach := func(tenant, site, name, hostName string) adapters.Effect {
		return w.effect(tenant, site, Attach, fmt.Sprintf(`{"host":%q,"name":%q}`, hostName, name))
	}
	detach := func(tenant, site, hostName string) adapters.Effect {
		return w.effect(tenant, site, Detach, fmt.Sprintf(`{"host":%q}`, hostName))
	}
	precondition := contracts.ReasonPreconditionFailed

	w.refused(attach("ours", ourSite, "mara", "www.mara.example"), precondition, "is not this site's address")
	// The page edge serves previews on these names and never looks them up here.
	w.refused(attach("ours", ourSite, "preview-mara", "preview-mara.sites.example"), precondition, "start with preview-")
	w.done(attach("ours", ourSite, "mara", "mara.sites.example"))
	w.refused(attach("ours", ourSite, "mara", "shop.sites.example"), precondition, "own address is mara.sites.example")
	w.refused(attach("ours", ourSite, "mara", "sites.example"), precondition, "own address is mara.sites.example")
	w.refused(attach("theirs", theirSite, "mara", "mara.sites.example"), precondition, "belongs to another site")

	// A domain of one's own needs its DNS to say so.
	w.refused(attach("ours", ourSite, "mara", "www.mara.example"), precondition, "DNS does not show")
	w.dns["_helm.www.mara.example"] = []string{"helm-site=" + theirSite}
	w.refused(attach("ours", ourSite, "mara", "www.mara.example"), precondition, "DNS does not show")
	w.dns["_helm.www.mara.example"] = []string{"v=spf1 -all", "helm-site=" + ourSite}
	w.done(attach("ours", ourSite, "mara", "www.mara.example"))
	if got := w.shows("www.mara.example"); got.Site != ourSite || got.Name != "mara" {
		t.Fatalf("the host shows %+v", got)
	}

	// The name stays with its holder when its record is deleted, and is free
	// once the holder lets it go.
	record := w.s.at("hosts/mara.sites.example.json")
	w.s.set("hosts/mara.sites.example.json", nil)
	w.notSent(attach("theirs", theirSite, "mara", "mara.sites.example"), contracts.ReasonInsufficientPrivilege, "belongs to someone else")
	w.s.set("hosts/mara.sites.example.json", record)
	w.refused(detach("theirs", theirSite, "mara.sites.example"), precondition, "is not attached to this site")
	w.done(detach("ours", ourSite, "mara.sites.example"))
	w.refused(detach("ours", ourSite, "mara.sites.example"), precondition, "is not attached to this site")
	w.done(attach("theirs", theirSite, "mara", "mara.sites.example"))

	// A record says only something of the host it was signed for.
	w.s.set("hosts/ann.sites.example.json", w.s.at("hosts/www.mara.example.json"))
	w.done(attach("theirs", theirSite, "ann", "ann.sites.example"))
}

// An organization's reference is unique only inside a tenant, so another tenant
// can hold a plan that names this site. It still cannot touch the site's hosts.
func TestPostgresAPlanForAnothersSiteTouchesNoHost(t *testing.T) {
	w := newWorld(t)
	w.done(w.effect("ours", ourSite, Attach, `{"host":"mara.sites.example","name":"mara"}`))
	w.organization("theirs", ourSite)
	e := w.effect("theirs", ourSite, Detach, `{"host":"mara.sites.example"}`)
	w.refused(e, contracts.ReasonPreconditionFailed, "is not attached to this site")
	w.notSent(w.effect("theirs", ourSite, Attach, `{"host":"mara.sites.example","name":"mara"}`), contracts.ReasonInsufficientPrivilege, "belongs to someone else")
	if got := w.shows("mara.sites.example"); got.Site != ourSite {
		t.Fatalf("the host shows %+v", got)
	}
}

// A host is free for others only when the gateway has seen that it shows nothing.
func TestPostgresADetachThatFailedFreesNothing(t *testing.T) {
	w := newWorld(t)
	const hostKey = "hosts/mara.sites.example.json"
	attach := func(tenant, site string) adapters.Effect {
		return w.effect(tenant, site, Attach, `{"host":"mara.sites.example","name":"mara"}`)
	}
	detach := func() adapters.Effect { return w.effect("ours", ourSite, Detach, `{"host":"mara.sites.example"}`) }
	taken := func(when string) {
		t.Helper()
		record := w.s.at(hostKey)
		w.s.set(hostKey, nil)
		w.notSent(attach("theirs", theirSite), contracts.ReasonInsufficientPrivilege, "belongs to someone else")
		w.s.set(hostKey, record)
		if t.Failed() {
			t.Fatal(when)
		}
	}
	first := attach("ours", ourSite)
	w.done(first)

	for name, key := range map[string]string{"the history was not written": "hosts/history/mara.sites.example/" + first.Invocation.AttemptID + ".json", "the record was not written": hostKey} {
		w.s.mu.Lock()
		w.s.loseKey, w.s.loseStatus, w.s.loseBefore = key, http.StatusTooManyRequests, true
		w.s.mu.Unlock()
		failed := detach()
		if result := w.dispatch(failed); result.Status != adapters.DispatchNotSent {
			t.Fatalf("%s: %+v", name, result)
		}
		if result := w.a.Observe(t.Context(), token, failed); result.Outcome != adapters.OutcomeFailed {
			t.Fatalf("%s: %+v", name, result)
		}
		taken(name)
	}
	w.s.mu.Lock()
	w.s.loseKey = ""
	w.s.mu.Unlock()

	// Detached and attached again before the first is read back: it stays held.
	gone := detach()
	if result := w.dispatch(gone); result.Status != adapters.DispatchSent {
		t.Fatalf("%+v", result)
	}
	taken("before the detach was read back")
	w.done(attach("ours", ourSite))
	w.succeeded(gone)
	taken("a late read-back of an old detach")

	// A name whose record is gone, or was never written, can still be let go.
	w.s.set(hostKey, nil)
	w.done(detach())
	w.done(attach("theirs", theirSite))
}

// Two domains of one site, each with its own release.
func TestPostgresAReadBackSeesARecordThatIsReplacedMeanwhile(t *testing.T) {
	w := newWorld(t)
	first := w.done(w.effect("ours", ourSite, Publish, publish(w.s.release(t, ourSite, goodPage, nil), "")))
	const site = "site/" + ourSite
	record := w.s.at(site + "/live.json")
	w.s.afterRead = func(objects map[string][]byte) {
		objects[site+"/history/"+first.Invocation.AttemptID+".json"] = record
		objects[site+"/live.json"] = mustSeal(t, w, liveType, live{Site: ourSite, Attempt: "later"})
	}
	w.succeeded(first)
	w.succeeded(first)
}

func TestPostgresADetachIsSettledOnlyWithItsName(t *testing.T) {
	w := newWorld(t)
	w.done(w.effect("ours", ourSite, Attach, `{"host":"mara.sites.example","name":"mara"}`))
	detach := w.effect("ours", ourSite, Detach, `{"host":"mara.sites.example"}`)
	if sent := w.dispatch(detach); sent.Status != adapters.DispatchSent {
		t.Fatalf("detach: %+v", sent)
	}
	_, err := w.owner.Exec(`ALTER TABLE authority_page_names RENAME TO away`)
	check(t, err)
	if got := w.a.Observe(t.Context(), credential("id:secret"), detach); got.Outcome != adapters.OutcomeUnknown {
		t.Fatalf("the name could not be freed and the detach is %+v", got)
	}
	_, err = w.owner.Exec(`ALTER TABLE away RENAME TO authority_page_names`)
	check(t, err)
	w.succeeded(detach)
	w.done(w.effect("theirs", theirSite, Attach, `{"host":"mara.sites.example","name":"mara"}`))
}

func TestPostgresAHostCanShowOneRelease(t *testing.T) {
	w := newWorld(t)
	releases := []string{w.s.release(t, ourSite, goodPage, nil), w.s.release(t, ourSite, strings.Replace(goodPage, "Friday", "Saturday", 1), nil)}
	w.done(w.effect("ours", ourSite, Attach, `{"host":"mara.sites.example","name":"mara"}`))
	for i, name := range []string{"one.example", "two.example"} {
		w.dns["_helm."+name] = []string{"helm-site=" + ourSite}
		w.done(w.effect("ours", ourSite, Attach, fmt.Sprintf(`{"host":%q,"name":"mara","release":%q}`, name, releases[i])))
		if got := w.shows(name).Release; got != releases[i] {
			t.Fatalf("%s shows %q", name, got)
		}
	}
	unscreened := w.s.release(t, ourSite, strings.Replace(goodPage, "Friday", "Sunday", 1), nil)
	w.s.set("release/"+unscreened+"/verdict.json", nil)
	w.refused(w.effect("ours", ourSite, Attach, fmt.Sprintf(`{"host":"one.example","name":"mara","release":%q}`, unscreened)), contracts.ReasonPreconditionFailed, "has not been screened")
}

func TestPostgresASiteIsPublishedThirtyTimesAnHour(t *testing.T) {
	w := newWorld(t)
	good := w.s.release(t, ourSite, goodPage, nil)
	for range mostPublishes - 1 {
		w.attempt("ours", Publish, "page/"+ourSite)
	}
	w.attempt("ours", Publish, "page/another")
	// What counts is when it was published. An approval can lie for hours before that.
	old := w.attempt("ours", Publish, "page/"+ourSite)
	age := func(columns string) {
		tx, err := w.owner.Begin()
		check(t, err)
		_, err = tx.Exec(`SET LOCAL session_replication_role = replica`)
		check(t, err)
		_, err = tx.Exec(`UPDATE authority_effect_attempts SET `+columns+` WHERE attempt_id = $1::uuid`, old)
		check(t, err)
		check(t, tx.Commit())
	}
	age(`created_at = now() - interval '3 hours', updated_at = now() - interval '2 hours'`)
	e := w.effect("ours", ourSite, Publish, publish(good, ""))
	_, err := w.a.Prepare(t.Context(), token, e)
	check(t, err)
	age(`updated_at = now()`)
	w.refused(e, contracts.ReasonPreconditionFailed, "30 times within an hour")

	// One that is on its way counts, and one whose outcome nobody knows: the other
	// of two that are sent at once has no outcome yet.
	for _, state := range []string{"DISPATCHING", "DISPATCHED", "UNKNOWN"} {
		age(`outcome = NULL, outcome_basis = NULL, state = '` + state + `'`)
		w.refused(e, contracts.ReasonPreconditionFailed, "30 times within an hour")
	}
	itself := e
	itself.Invocation = &adapters.Invocation{TenantID: "ours", WorkspaceID: "ws", AttemptID: old}
	_, err = w.a.Prepare(t.Context(), token, itself)
	check(t, err)
	age(`state = 'CANCELLED'`)
	w.done(e)
}

func TestPostgresOnlyThePermittedArgumentsAreWritten(t *testing.T) {
	w := newWorld(t)
	good := w.s.release(t, ourSite, goodPage, nil)
	e := w.effect("ours", ourSite, Publish, publish(good, ""))
	other := sha256.Sum256([]byte("other"))
	if result := w.a.Dispatch(t.Context(), token, e, other[:]); result.Reason != contracts.ReasonPermitArgumentMismatch || w.serves(ourSite) != "" {
		t.Fatalf("got %+v", result)
	}
	for effectType, bad := range map[string][]string{
		Publish: {`{}`, publish("x", ""), `{"release":"` + good + `","expected_release":"","host":"a.example"}`, `{"release":"` + good + `","expected_release":"","more":1}`},
		Close:   {`{}`, `{"expected_release":""}`, publish(good, good)},
		Attach:  {`{"host":"a.example"}`, `{"host":"A.example","name":"a"}`, `{"host":"a.example/../b","name":"a"}`, `{"host":"example","name":"a"}`, `{"host":"a.example","name":"-a"}`},
		Detach:  {`{}`, `{"host":"a.example","name":"a"}`},
	} {
		for _, args := range bad {
			if _, err := w.a.Prepare(t.Context(), token, w.effect("ours", ourSite, effectType, args)); err == nil || !strings.Contains(err.Error(), string(contracts.ReasonSchemaViolation)) {
				t.Errorf("%s %s: got %v", effectType, args, err)
			}
		}
	}
	// The arguments of one act are not those of another: the approver signed the name.
	renamed := w.effect("ours", ourSite, Close, `{"expected_release":"`+good+`"}`)
	for _, schema := range []string{"helm.page.release.publish.v1", "helm.page.site.close.v2", ""} {
		e := renamed
		e.Arguments = bytes.Replace(renamed.Arguments, []byte("helm.page.site.close.v1"), []byte(schema), 1)
		if _, err := w.a.Prepare(t.Context(), token, e); err == nil || !strings.Contains(err.Error(), string(contracts.ReasonSchemaViolation)) {
			t.Errorf("%s: got %v", e.Arguments, err)
		}
	}
	if !json.Valid(w.s.at("release/" + good + "/manifest.json")) {
		t.Fatal("the store lost the release")
	}
}
