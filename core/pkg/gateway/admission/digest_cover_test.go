package admission

// What a person's passkey signs, against what the gateway then does. The lists
// of fields come from the code that acts (adapters.Effect, which an adapter is
// handed, and lockedAttempt, which the claim and the re-admission read), not
// from the code that computes the digest: a field both forgot would stay
// forgotten. The same question on the wire, and for a founding and a connect
// link, is in server/digest_cover_test.go; for a plan, in
// adapters/provision/digest_cover_test.go.
//
// quantum_posture: SHA-256 digests only; nothing here signs or verifies.

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/rand/v2"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/fieldwalk"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

const coverApprover = "usr_owner"

// signedFor is what the approver's passkey signs for the effect an adapter is
// handed: the owner challenge over the approval digest, from the values that
// act. TestPostgresTheAdapterGetsWhatTheOwnerSigned (package server) shows that
// the gateway stores this same challenge with the approval.
func signedFor(e adapters.Effect, approvalExpires time.Time) []byte {
	target, arguments := sha256.Sum256([]byte(e.Target)), sha256.Sum256(e.Arguments)
	quote := make([]Amount, len(e.Invocation.Quote))
	for i, q := range e.Invocation.Quote {
		quote[i] = Amount{Unit: q.Unit, Amount: q.Amount}
	}
	digest := ApprovalDigestV1(e.Invocation.AttemptID, target[:], arguments[:], quote, approvalExpires)
	return OwnerChallengeV1(e.Invocation.TenantID, coverApprover, e.Invocation.AttemptID, digest)
}

func TestApprovalSignsWhatAnAdapterActsOn(t *testing.T) {
	expires := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	sample := func() adapters.Effect {
		return adapters.Effect{EffectType: "github.pull_request.merge", Target: "github.com/acme/app", Arguments: []byte(`{"schema":"s"}`),
			Invocation: &adapters.Invocation{TenantID: "tenant-a", WorkspaceID: "ws-a", AttemptID: "attempt-1", PermitID: "permit-1", ClaimID: "claim-1",
				RequesterPrincipalID: "agt:engineer", ExpiresAt: expires.Add(time.Hour), Quote: []adapters.Amount{{Unit: "cents", Amount: 25}}}}
	}
	base := signedFor(sample(), expires)
	noticed := map[string]bool{}
	for path, effect := range fieldwalk.Struct(t, sample) {
		noticed[path] = !bytes.Equal(base, signedFor(effect, expires))
	}
	const row = "a column of the attempt's row, which the signed attempt id names and no code rewrites"
	fieldwalk.Decided(t, "an approval, by what an adapter is handed", noticed, map[string]string{
		"EffectType": row + "; the arguments of every effect type in this repository name it too " +
			"(TestEveryEffectTypeIsNamedInItsSignedArguments)",
		"Invocation.WorkspaceID":          row,
		"Invocation.RequesterPrincipalID": row,
		"Invocation.PermitID":             "made after the approval, for this attempt",
		"Invocation.ClaimID":              "made after the approval, for this attempt",
		"Invocation.ExpiresAt":            "how long the permit lasts, set after the approval",
	})
}

// The claim and the re-admission read an attempt through lockedAttempt and
// nothing else, so a column that starts to matter appears here.
func TestApprovalSignsWhatTheClaimReads(t *testing.T) {
	at := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	arguments := []byte(`{"schema":"s"}`)
	sample := func() lockedAttempt {
		return lockedAttempt{tenantID: "tenant-a", id: "attempt-1", workspaceID: "ws-a", requester: "agt:engineer", requesterActor: "svc:runner",
			state: "ESCALATED", risk: "high", effectType: "github.pull_request.merge", target: "github.com/acme/app", mandateID: "mandate-1",
			workItemID: "work-1", organizationVersion: "v1", approvalDigest: []byte{1}, approvalExpiresAt: at, now: at,
			dispatchDeadline: sql.NullTime{Time: at, Valid: true}, argumentDigest: []byte{2}, targetDigest: []byte{3},
			quote: []Amount{{Unit: "cents", Amount: 25}}, distinct: []DistinctValue{{Unit: "recipient", Digest: []byte{4}}}, fence: time.Second}
	}
	signs := func(a lockedAttempt) []byte {
		return signedFor(adapters.Effect{EffectType: a.effectType, Target: a.target, Arguments: arguments,
			Invocation: invocationFor(a, "permit-1", "claim-1", at)}, a.approvalExpiresAt)
	}
	base := signs(sample())
	noticed := map[string]bool{}
	for path, a := range fieldwalk.Struct(t, sample) {
		noticed[path] = !bytes.Equal(base, signs(a))
	}
	const (
		row      = "a column of the attempt's row, which the signed attempt id names and no code rewrites"
		whether  = "decides whether the act may go ahead, not what it is"
		derived  = "kept beside the value it is a digest of; the act uses the value"
		counting = "what a distinct-value limit counts: " + whether
	)
	fieldwalk.Decided(t, "an approval, by what the claim reads", noticed, map[string]string{
		"workspaceID": row, "requester": row, "requesterActor": row, "effectType": row,
		"mandateID":  row + ": it says whose authority and which budget the act uses",
		"workItemID": row, "organizationVersion": row,
		"state": whether, "risk": whether, "now": whether, "dispatchDeadline.Time": whether, "dispatchDeadline.Valid": whether, "fence": whether,
		"distinct[0].Unit": counting, "distinct[0].Digest": counting,
		"approvalDigest": "the digest itself", "argumentDigest": derived, "targetDigest": derived,
	})
}

// meaning is one input of a signed digest: what it says, in a form two inputs
// share only if they say the same, and the digest the gateway computes for it.
type meaning struct {
	kind, says string
	digest     []byte
}

// says writes values so that no two lists of values read the same.
func says(values ...string) string { return fmt.Sprintf("%q", values) }

// generator makes inputs that are as alike as two requests can be.
type generator struct{ *rand.Rand }

// pieces run together, repeat, are empty, look like a length prefix or a domain
// tag, and spell one letter in two normal forms.
var pieces = []string{"", "", "a", "b", "ab", "ba", "aa", "\x00", "\x00\x00\x00\x00\x00\x00\x00\x01a", "\u00e9", "e\u0301", genesisTag, "Z"}

func (g generator) text() string {
	s := pieces[g.IntN(len(pieces))]
	if g.IntN(3) == 0 {
		s += pieces[g.IntN(len(pieces))]
	}
	return s
}

// when is a time in one of three seconds, and that same second written in
// another zone and with a fraction.
func (g generator) when() (time.Time, string) {
	second := time.Date(2026, 9, 26, 12, 0, g.IntN(3), 0, time.UTC)
	written := second.In(time.FixedZone("", 3600*(g.IntN(27)-12))).Add(time.Duration(g.IntN(2)*g.IntN(1e9)) * time.Nanosecond)
	return written, second.Format(time.DateTime)
}

// quote is one amount per unit, as validateQuote admits it, in any order.
func (g generator) quote() ([]Amount, string) {
	units := []string{"a", "ab", "b", "usd"}
	var quote []Amount
	var said []string
	for _, unit := range units {
		if g.IntN(4) == 0 {
			amount := []int64{0, 1, 2, 1<<63 - 1}[g.IntN(4)]
			quote = append(quote, Amount{Unit: unit, Amount: amount})
			said = append(said, unit, strconv.FormatInt(amount, 10))
		}
	}
	g.Shuffle(len(quote), func(i, j int) { quote[i], quote[j] = quote[j], quote[i] })
	return quote, says(said...)
}

// inputs is one input of every kind of act, over the same few values.
func (g generator) inputs() []meaning {
	tenant, person, third, fourth, fifth := g.text(), g.text(), g.text(), g.text(), g.text()
	at, second := g.when()
	quote, quoted := g.quote()
	target, arguments := sha256.Sum256([]byte(fourth)), sha256.Sum256([]byte(fifth))
	terms := ConnectTerms{TenantID: tenant, WorkspaceID: person, PrincipalID: third, Provider: fourth, ReturnURL: fifth, BrowserBinding: []byte(tenant), ExpiresAt: at}
	// The same approval and link once more: another order of the quote, another
	// zone, and a fraction of the second.
	turned, again := slices.Clone(quote), terms
	slices.Reverse(turned)
	again.ExpiresAt = at.In(time.FixedZone("elsewhere", 5*3600+1800)).Truncate(time.Second).Add(7 * time.Millisecond)
	return []meaning{
		{"approval digest", says(third, fourth, fifth, quoted, second), ApprovalDigestV1(third, target[:], arguments[:], quote, at)},
		{"approval digest", says(third, fourth, fifth, quoted, second), ApprovalDigestV1(third, target[:], arguments[:], turned, again.ExpiresAt)},
		{"approval", says(tenant, person, third, fourth), OwnerChallengeV1(tenant, person, third, []byte(fourth))},
		{"founding", says(tenant, person, third), GenesisChallengeV1(tenant, person, []byte(third))},
		{"connect link", says(tenant, person, third, fourth, fifth, tenant, second), ConnectChallengeV1(terms)},
		{"connect link", says(tenant, person, third, fourth, fifth, tenant, second), ConnectChallengeV1(again)},
	}
}

// Two inputs give the same digest exactly when they are the same kind of act
// and say the same: another order of a quote, another zone or a fraction of a
// second says the same, and everything else, another normal form of a letter
// included, does not. The gateway compares ids and targets byte for byte, so
// two normal forms name two principals and two targets.
func TestSignedDigestsTellEveryActApart(t *testing.T) {
	g := generator{rand.New(rand.NewPCG(334, 433))}
	byDigest, bySaying := map[string]meaning{}, map[string]meaning{}
	repeated := 0
	for range 10_000 {
		for _, m := range g.inputs() {
			saying := m.kind + m.says
			if first, ok := byDigest[string(m.digest)]; ok && first.kind+first.says != saying {
				t.Fatalf("one digest for two acts:\n%s %s\n%s %s", first.kind, first.says, m.kind, m.says)
			}
			if first, ok := bySaying[saying]; ok {
				repeated++
				if !bytes.Equal(first.digest, m.digest) {
					t.Fatalf("two digests for one act: %s %s", m.kind, m.says)
				}
			}
			byDigest[string(m.digest)], bySaying[saying] = m, m
		}
	}
	// The comparison says something only if both cases came up often.
	if len(bySaying) < 10_000 || repeated < 10_000 {
		t.Fatalf("%d acts and %d repeats: the generator no longer makes both", len(bySaying), repeated)
	}
}

// A quote that names a unit twice has no one order to sort it into, so it would
// have two digests. It is refused before a digest is computed.
func TestAQuoteWithAUnitTwiceHasNoDigest(t *testing.T) {
	if err := validateQuote([]Amount{{Unit: "usd", Amount: 1}, {Unit: "usd", Amount: 2}}); err == nil {
		t.Fatal("a quote names one unit twice")
	}
	if err := validateQuote([]Amount{{Unit: "usd", Amount: 1}, {Unit: "eur", Amount: 2}}); err != nil {
		t.Fatalf("known good: %v", err)
	}
}

// Every digest of the gateway starts with a domain tag of its own. The tag is
// what keeps a signature for one kind of act from meaning another, so it is
// written once, and no other digest takes it.
func TestEveryDigestHasItsOwnTag(t *testing.T) {
	tag := regexp.MustCompile(`^helm\.gateway\.v1\.[a-z-]+\.v[0-9]+$`)
	written := map[string][]string{}
	eachLiteral(t, func(text, place string) {
		if tag.MatchString(text) {
			written[text] = append(written[text], place)
		}
	})
	for text, places := range written {
		if len(places) != 1 {
			t.Errorf("the tag %s is written at %s: two digests must not share it", text, strings.Join(places, " and "))
		}
	}
	signed := []string{ownerAssertionTag, genesisTag, connectLinkTag, "helm.gateway.v1.approval-digest.v1"}
	for _, text := range signed {
		if len(written[text]) == 0 {
			t.Errorf("no code writes the tag %s", text)
		}
	}
	if slices.Sort(signed); len(slices.Compact(signed)) != 4 {
		t.Error("two kinds of act have one tag")
	}
}

// The signed attempt id stands for the columns the digest does not repeat (the
// effect type, the workspace, the requester and the rest), so it covers them
// only while no statement of the gateway changes them. The mandate is written
// again at the re-admission, which resolves the stored one
// (TestPostgresTheAdapterGetsWhatTheOwnerSigned compares it).
func TestNoStatementRewritesWhatAnAttemptIDStandsFor(t *testing.T) {
	assigned := regexp.MustCompile(`(?:\bSET|,)\s+([a-z_]+) = `)
	may := []string{"state", "reason_code", "mandate_id", "risk_class", "approval_digest", "approval_expires_at", "once_digest", "version", "updated_at",
		"dispatch_deadline", "outcome", "outcome_basis", "certainly_failed"}
	statements := 0
	eachLiteral(t, func(text, place string) {
		if strings.Contains(text, "UPDATE authority_attempt_contents") {
			t.Errorf("%s changes the arguments of an attempt", place)
		}
		if _, set, ok := strings.Cut(text, "UPDATE authority_effect_attempts"); ok {
			statements++
			set, _, _ = strings.Cut(set, "WHERE tenant_id")
			columns := assigned.FindAllStringSubmatch(set, -1)
			if len(columns) == 0 {
				t.Errorf("%s: no column found in %q", place, set)
			}
			for _, column := range columns {
				if !slices.Contains(may, column[1]) {
					t.Errorf("%s changes %s, which a person's signature reaches only through the attempt id", place, column[1])
				}
			}
		}
	})
	if statements == 0 {
		t.Fatal("no statement that updates an attempt was found")
	}
}

// eachLiteral visits every string literal of the gateway's own source.
func eachLiteral(t *testing.T, visit func(text, place string)) {
	t.Helper()
	files := token.NewFileSet()
	must(t, filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return err
		}
		parsed, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if literal, ok := n.(*ast.BasicLit); ok && literal.Kind == token.STRING {
				if text, err := strconv.Unquote(literal.Value); err == nil {
					visit(text, files.Position(literal.Pos()).String())
				}
			}
			return true
		})
		return nil
	}))
}
