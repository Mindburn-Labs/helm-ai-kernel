package server

// The issuer key against connected accounts (helm-tracker#433; listed in
// scripts/ci/postgres-proofs.txt): an account joins a tenant only by the press
// of a person's own passkey, over exactly the link that is asked for, and one
// press makes one link. What the issuer still does with that press is in
// TestPostgresWhatTheIssuerStillDoes.
//
// quantum_posture: signs classical RS256 test tokens and ES256 or Ed25519 test
// assertions; no post-quantum claim.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kms"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

const (
	connectOrigin = "https://" + ownerRPID
	// connectCookie is in the browser that asks. The Control Plane sets it, so
	// the attacker knows it.
	connectCookie = "the browser the Control Plane named"
	secondHuman   = "usr_second"
)

// presses counts what pressed has signed.
var presses atomic.Int64

// accounts is a provider in memory: whoever comes back with a code connects the
// account that the code names.
type accounts struct{}

func (accounts) Families() []string { return []string{"social"} }

func (accounts) AuthorizeURL(state, _, _ string) string {
	return "https://provider.example/authorize?state=" + url.QueryEscape(state)
}

func (accounts) Exchange(_ context.Context, query url.Values, _, _ string) (custody.Grant, error) {
	return custody.Grant{Account: query.Get("code"), AccountName: query.Get("code"), AccessToken: "a token"}, nil
}

func (accounts) Refresh(_ context.Context, grant custody.Grant) (custody.Grant, error) {
	return grant, nil
}
func (accounts) Revoke(context.Context, string, custody.Grant) error { return nil }

// slowAccounts answers an exchange when it is told to.
type slowAccounts struct {
	accounts
	asked, answer chan struct{}
}

func (s *slowAccounts) Exchange(ctx context.Context, query url.Values, verifier, callback string) (custody.Grant, error) {
	s.asked <- struct{}{}
	<-s.answer
	return s.accounts.Exchange(ctx, query, verifier, callback)
}

// offerAccounts lets the gateway connect accounts at two providers.
func (w *adminWire) offerAccounts() { w.offerAccountsAt(accounts{}) }

func (w *adminWire) offerAccountsAt(social custody.Provider) {
	w.t.Helper()
	keys, err := kms.NewLocalKMS(filepath.Join(w.t.TempDir(), "keys.json"))
	must(w.t, err)
	must(w.t, w.connections.Offer(connectOrigin+custody.CallbackPath, keys, map[string]custody.Provider{"social": social, "mail": accounts{}}))
}

// linkRequest asks for a link in the browser that holds connectCookie.
func linkRequest() *gatewayv1.CreateConnectLinkRequest {
	browser := sha256.Sum256([]byte(connectCookie))
	return &gatewayv1.CreateConnectLinkRequest{Provider: "social", ReturnUrl: connectOrigin + "/connections", BrowserBinding: browser[:]}
}

// pressed is linkRequest with the press of key by person, for that link in
// tenant-a and ws-a. edit, when given, changes what the person signs and not
// what is asked for. No two presses sign the same time: a synced passkey, which
// sends no counter, would sign the same bytes, and they count as one press.
func pressed(t *testing.T, key *passkey.Authenticator, person string, edit func(*admission.ConnectTerms)) *gatewayv1.CreateConnectLinkRequest {
	t.Helper()
	req := linkRequest()
	terms := admission.ConnectTerms{TenantID: "tenant-a", WorkspaceID: "ws-a", PrincipalID: person, Provider: req.GetProvider(),
		ReturnURL: req.GetReturnUrl(), BrowserBinding: req.GetBrowserBinding(), ExpiresAt: time.Now().Add(5*time.Minute + time.Duration(presses.Add(1)%200)*time.Second)}
	if edit != nil {
		edit(&terms)
	}
	req.OwnerAssertion = wireAssertion(key.Assert(t, admission.ConnectChallengeV1(terms)))
	req.OwnerAssertionExpiresAt = timestamppb.New(terms.ExpiresAt)
	return req
}

// askLink asks for a link with the service token of the Control Plane.
func (w *adminWire) askLink(req *gatewayv1.CreateConnectLinkRequest, edit ...func(*tokenClaims)) (*gatewayv1.CreateConnectLinkResponse, error) {
	resp, err := w.client.CreateConnectLink(w.t.Context(), withToken(req,
		w.iss.token(w.t, testAudience, "tenant-a", adminProvision, ScopeProvision, append([]func(*tokenClaims){workload}, edit...)...)))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// links counts a tenant's connections and open links in state.
func (w *adminWire) links(tenant, state string) int {
	w.t.Helper()
	var n int
	must(w.t, w.schemaOwner.QueryRow(`SELECT count(*) FROM authority_connections WHERE tenant_id = $1 AND state = $2`, tenant, state).Scan(&n))
	return n
}

// complete comes back from the provider with account, in the browser that holds
// connectCookie.
func (w *adminWire) complete(link *gatewayv1.CreateConnectLinkResponse, account string) (string, error) {
	w.t.Helper()
	u, err := url.Parse(link.GetUrl())
	must(w.t, err)
	_, id, err := w.connections.Complete(w.t.Context(), url.Values{"state": {u.Query().Get("state")}, "code": {account}}, connectCookie)
	return id, err
}

// addSecond enrols a second human's passkey through a plan the owner approves.
// It is a synced one, which sends no counter, so nothing but the gateway's own
// record tells a repeat apart.
func (a *attack) addSecond() *passkey.Authenticator {
	a.t.Helper()
	key := passkey.New(a.t, passkey.EdDSA, ownerRPID)
	key.Counting = false
	a.ownerApplies("second-human", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "second-human", func(doc object) {
		doc["principals"] = append(doc["principals"].([]object), withCredential(secondHuman, false, key))
	}))
	return key
}

func (a *attack) stopsPrincipal(id string) {
	a.t.Helper()
	_, err := a.effects.Stop(a.t.Context(), withToken(&gatewayv1.StopRequest{IdempotencyKey: "stop-" + id,
		ScopeKind: gatewayv1.StopScopeKind_STOP_SCOPE_KIND_PRINCIPAL, ScopeKey: id, Reason: "the owner stops"},
		a.mint("tenant-a", adminOwner, ScopeStop, bound("helm_stop", map[string]string{"idempotency_key": "stop-" + id, "scope_kind": "principal", "scope_key": id}))))
	must(a.t, err)
}

// waitsBehind returns once a request waits for a lock that tx holds. done has the
// request's answer, which must not come before.
func (a *attack) waitsBehind(tx *sql.Tx, done <-chan error) {
	a.t.Helper()
	var pid, waiting int
	must(a.t, tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid))
	for ; waiting == 0; time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			a.t.Fatalf("the request did not wait: %v", err)
		default:
		}
		must(a.t, a.schemaOwner.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting))
	}
}

// Connecting an account is a person's act. The issuer mints a service token for
// any principal and workspace, and carries every assertion it has seen: none of
// that makes a link, and a refused request uses nothing up.
func TestPostgresIssuerConnectsNoAccountAlone(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	second := a.addSecond()
	// The same person owns tenant-b, under the same name and with the same
	// passkey: only what is signed tells the two tenants apart.
	_, err := a.genesis("tenant-b", a.owner, nil, serviceSpec(adminProvision), ownerSpec(adminOwner, a.owner))
	must(t, err)
	waiting := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
	twin := passkey.New(t, passkey.ES256, ownerRPID)
	twin.ID = bytes.Clone(a.owner.ID)

	owners := func(edit func(*admission.ConnectTerms)) *gatewayv1.CreateConnectLinkRequest {
		return pressed(t, a.owner, adminOwner, edit)
	}
	signs := func(challenge []byte) *gatewayv1.CreateConnectLinkRequest {
		req := owners(nil)
		req.OwnerAssertion = wireAssertion(a.owner.Assert(t, challenge))
		return req
	}
	longer := owners(nil)
	longer.OwnerAssertionExpiresAt = timestamppb.New(longer.GetOwnerAssertionExpiresAt().AsTime().Add(time.Minute))
	for name, req := range map[string]*gatewayv1.CreateConnectLinkRequest{
		"no assertion":                  linkRequest(),
		"signed for the other tenant":   owners(func(c *admission.ConnectTerms) { c.TenantID = "tenant-b" }),
		"signed for another workspace":  owners(func(c *admission.ConnectTerms) { c.WorkspaceID = "ws-b" }),
		"signed for another person":     owners(func(c *admission.ConnectTerms) { c.PrincipalID = secondHuman }),
		"signed for another provider":   owners(func(c *admission.ConnectTerms) { c.Provider = "mail" }),
		"signed for another return URL": owners(func(c *admission.ConnectTerms) { c.ReturnURL += "?next=elsewhere" }),
		"signed for another browser":    owners(func(c *admission.ConnectTerms) { c.BrowserBinding = make([]byte, 32) }),
		"signed until a while ago":      owners(func(c *admission.ConnectTerms) { c.ExpiresAt = time.Now().Add(-time.Second) }),
		"signed for later than allowed": owners(func(c *admission.ConnectTerms) {
			c.ExpiresAt = time.Now().Add(admission.MaxConnectConsent + time.Minute)
		}),
		"presented as good for longer":   longer,
		"the owner's approval":           signs(a.challengeOf(waiting, adminOwner)),
		"the owner's genesis":            signs(admission.GenesisChallengeV1("tenant-a", adminOwner, a.owner.ID)),
		"the second human for the owner": pressed(t, second, adminOwner, nil),
		"a passkey nobody enrolled":      pressed(t, passkey.New(t, passkey.ES256, ownerRPID), adminOwner, nil),
		"another key, the owner's id":    pressed(t, twin, adminOwner, nil),
		"an assertion that is not one":   {Provider: "social", ReturnUrl: connectOrigin, BrowserBinding: make([]byte, 32), OwnerAssertion: &gatewayv1.OwnerAssertion{}, OwnerAssertionExpiresAt: timestamppb.Now()},
	} {
		_, err := a.askLink(req)
		wantRPCError(t, name, err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	}
	for _, principal := range []string{adminProvision, testActor} {
		_, err := a.client.CreateConnectLink(t.Context(), withToken(linkRequest(), a.mint("tenant-a", principal, ScopeProvision, workload, inWorkspace("ws-b"))))
		wantRPCError(t, "no assertion, as "+principal, err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	}
	var spent int
	must(t, a.schemaOwner.QueryRow(`SELECT count(*) FROM authority_connections`).Scan(&spent))
	if spent != 0 {
		t.Fatalf("%d links were made", spent)
	}

	// Known good: the owner's press, which first came for another workspace and
	// was refused there, and the second human's.
	press := owners(nil)
	_, err = a.askLink(press, inWorkspace("ws-b"))
	wantRPCError(t, "a press carried into another workspace", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	link, err := a.askLink(press)
	must(t, err)
	id, err := a.complete(link, "acme")
	must(t, err)
	_, err = a.askLink(pressed(t, second, secondHuman, nil))
	must(t, err)

	// Taking an account away only narrows: it needs no press.
	revoked, err := a.client.RevokeConnection(t.Context(), withToken(&gatewayv1.RevokeConnectionRequest{ConnectionId: id},
		a.mint("tenant-a", adminProvision, ScopeProvision, workload)))
	must(t, err)
	if !revoked.Msg.GetConnection().GetRevokedAtProvider() {
		t.Fatalf("disconnected = %+v", revoked.Msg)
	}
}

// Who may consent to an account is who may approve: an active human whom no stop
// covers, through a service whom none covers either. The service token stays
// necessary beside the press.
func TestPostgresWhoMayConnectAnAccount(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	second := a.addSecond()
	press := pressed(t, second, secondHuman, nil)
	for name, token := range map[string]string{
		"a read token":       a.mint("tenant-a", adminProvision, ScopeRead, workload),
		"the person's token": a.mint("tenant-a", secondHuman, ScopeProvision, workload),
		"an agent's token":   a.mint("tenant-a", attackAgent, ScopeProvision, workload),
		"an unknown service": a.mint("tenant-a", "svc:unknown", ScopeProvision, workload),
	} {
		_, err := a.client.CreateConnectLink(t.Context(), withToken(press, token))
		wantRPCError(t, name+" with a good press", err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	}
	_, err := a.askLink(press)
	must(t, err)

	// One reason at a time: the person, then the service, then the other person.
	a.ownerApplies("without-second", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "without-second", func(doc object) {
		doc["disable_principals"] = []string{secondHuman}
	}))
	_, err = a.askLink(pressed(t, second, secondHuman, nil))
	wantRPCError(t, "a disabled person", err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	a.stopsPrincipal(adminProvision)
	owners := pressed(t, a.owner, adminOwner, nil)
	_, err = a.askLink(owners)
	wantRPCError(t, "through a stopped service", err, connect.CodePermissionDenied, contracts.ReasonEmergencyStopFenced)
	another := func(c *tokenClaims) { c.Subject = testActor }
	_, err = a.askLink(owners, another)
	must(t, err)
	a.stopsPrincipal(adminOwner)
	_, err = a.askLink(pressed(t, a.owner, adminOwner, nil), another)
	wantRPCError(t, "a stopped person", err, connect.CodePermissionDenied, contracts.ReasonEmergencyStopFenced)
}

// One press makes one link, however many requests carry it at once and
// afterwards, and it is used up only with the link.
func TestPostgresOnePressMakesOneConnectLink(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	second := a.addSecond()
	press := pressed(t, second, secondHuman, nil)

	// The database refuses the link after the press was accepted.
	_, err := a.schemaOwner.Exec(`CREATE FUNCTION no_links() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$;
		CREATE TRIGGER no_links BEFORE INSERT ON authority_connections FOR EACH ROW EXECUTE FUNCTION no_links()`)
	must(t, err)
	_, err = a.askLink(press)
	wantRPCError(t, "a link the database refused", err, connect.CodeUnavailable, "")
	_, err = a.schemaOwner.Exec(`DROP TRIGGER no_links ON authority_connections`)
	must(t, err)

	var made, refused atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := a.askLink(press)
			var refusal *connect.Error
			switch {
			case err == nil:
				made.Add(1)
			case errors.As(err, &refusal) && refusal.Code() == connect.CodePermissionDenied:
				refused.Add(1)
			default:
				t.Errorf("a racing request: %v", err)
			}
		})
	}
	wg.Wait()
	if made.Load() != 1 || refused.Load() != 7 {
		t.Fatalf("one press made %d links, and %d requests were refused", made.Load(), refused.Load())
	}
	_, err = a.askLink(press)
	wantRPCError(t, "the press again", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	// Known good: another press of the same passkey.
	_, err = a.askLink(pressed(t, second, secondHuman, nil))
	must(t, err)
}

// An approval clears the expired rows of the single-use record before it locks
// the approver's passkey. A link that the same person signs at that moment
// takes the two in the same order, so neither is lost to a deadlock.
func TestPostgresAConnectLinkWaitsForAnApprovalAndDoesNotDeadlock(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	ctx := t.Context()
	_, err := a.schemaOwner.Exec(`INSERT INTO authority_token_replay (tenant_id, issuer, jti, scope, expires_at) VALUES ('tenant-a', 'i', 'old', 's', now() - interval '1 hour')`)
	must(t, err)
	approval, err := a.schemaOwner.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = approval.Rollback() }()
	_, err = approval.Exec(`DELETE FROM authority_token_replay WHERE tenant_id = 'tenant-a' AND jti = 'old'`)
	must(t, err)
	done := make(chan error, 1)
	press := pressed(t, a.owner, adminOwner, nil)
	go func() { _, err := a.askLink(press); done <- err }()
	a.waitsBehind(approval, done)
	_, err = approval.Exec(`SELECT 1 FROM authority_principal_credentials WHERE tenant_id = 'tenant-a' AND credential_id = $1 FOR UPDATE`, a.owner.ID)
	must(t, err)
	must(t, approval.Commit())
	must(t, <-done)
}

// A press is kept as used until its time is over. A request that waits longer
// than that, here behind a stop, makes no link: the record of an earlier use may
// be gone by then.
func TestPostgresAPressThatWaitedPastItsTimeMakesNoLink(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	stop, err := a.schemaOwner.BeginTx(t.Context(), nil)
	must(t, err)
	defer func() { _ = stop.Rollback() }()
	must(t, mandates.TakePlace(t.Context(), stop, "tenant-a"))
	expires := time.Now().Add(3 * time.Second)
	press := pressed(t, a.owner, adminOwner, func(c *admission.ConnectTerms) { c.ExpiresAt = expires })
	done := make(chan error, 1)
	go func() { _, err := a.askLink(press); done <- err }()
	a.waitsBehind(stop, done)
	if !time.Now().Before(expires.Truncate(time.Second)) {
		t.Fatal("the request came too late to begin in time")
	}
	time.Sleep(time.Until(expires))
	must(t, stop.Rollback())
	wantRPCError(t, "a press whose time ended in the queue", <-done, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
}

// With the setting off a link needs no person, as before. One who is named all
// the same is checked.
func TestPostgresConnectLinkWithTheOwnersKeyOptional(t *testing.T) {
	w := newAdminWireWith(t, false)
	w.offerAccounts()
	owner := passkey.New(t, passkey.ES256, ownerRPID)
	_, err := w.genesis("tenant-a", owner, nil, serviceSpec(adminProvision), ownerSpec(adminOwner, owner))
	must(t, err)
	_, err = w.askLink(linkRequest())
	must(t, err)
	_, err = w.askLink(pressed(t, owner, adminOwner, nil))
	must(t, err)
	_, err = w.askLink(pressed(t, owner, adminOwner, func(c *admission.ConnectTerms) { c.Provider = "mail" }))
	wantRPCError(t, "a press for another provider", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	undated := pressed(t, owner, adminOwner, nil)
	undated.OwnerAssertionExpiresAt = nil
	_, err = w.askLink(undated)
	wantRPCError(t, "a press with no time", err, connect.CodeInvalidArgument, contracts.ReasonSchemaViolation)
}
