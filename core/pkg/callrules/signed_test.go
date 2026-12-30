// quantum_posture: these tests exercise classical Ed25519 signatures over DSSE;
// no post-quantum primitive is involved.

package callrules

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

var (
	testSeed  = bytes.Repeat([]byte{7}, ed25519.SeedSize)
	testKey   = ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)
	otherSeed = bytes.Repeat([]byte{8}, ed25519.SeedSize)
)

func testSet() RuleSet {
	return RuleSet{Seq: 2, PreviousSHA256: "sha256:" + strings.Repeat("a", 64), ChangedAt: "2030-01-02T03:04:05Z", Rules: []Rule{
		testRule(Never, 1, Match{Program: "git", ArgsAll: []string{"push", "main"}}),
		testRule(Allow, 2, Match{Hosts: []string{"*.example.com"}, Workspaces: []string{"/repo"}}),
	}}
}

func testApproval() Approval {
	digest := "sha256:" + strings.Repeat("b", 64)
	return Approval{
		ApprovalID: "approval_" + strings.Repeat("0", 32), Answer: AnswerYes, CallIDs: []string{"hookcall_" + strings.Repeat("1", 32), "hookcall_" + strings.Repeat("2", 32)},
		Request:    Request{Client: "claude-code", SessionID: "s", Workspace: "/repo", Tool: "Bash", InputSHA256: digest, RuleSetSHA256: digest, AskRules: "rule_" + strings.Repeat("3", 16) + ",rule_" + strings.Repeat("4", 16), FilesSHA256: digest},
		AnsweredAt: "2030-01-02T03:04:05Z", ExpiresAt: "2030-01-02T03:19:05Z",
	}
}

func testQuestion() Question {
	approval := testApproval()
	return Question{QuestionID: "question_" + strings.Repeat("0", 32), CallIDs: approval.CallIDs, Request: approval.Request, Possible: true, FilesOpen: true, AskedAt: "2030-01-02T03:04:05Z"}
}

func payloadOf(t *testing.T, envelope []byte) []byte {
	t.Helper()
	var e dsse.Envelope
	if err := json.Unmarshal(envelope, &e); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// signedAs signs any payload bytes as a document of this version, as a program
// that holds the seed could.
func signedAs(t *testing.T, seed []byte, version string, payload []byte) []byte {
	t.Helper()
	return signedUnder(t, seed, "application/vnd."+version+"+json", payload)
}

func signedUnder(t *testing.T, seed []byte, payloadType string, payload []byte) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(seed)
	envelope, err := json.Marshal(dsse.Envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(payload), Signatures: []dsse.Signature{{
		KeyID: "ed25519:" + hex.EncodeToString(key.Public().(ed25519.PublicKey)), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, dsse.PAE(payloadType, payload))),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

// What is signed is what the public schema describes, and its digest is that of
// the bytes in the file.
func TestSignedDocumentsMatchTheirSchemas(t *testing.T) {
	set, digest, err := SealRuleSet(testSeed, testSet())
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(payloadOf(t, set)); digest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("the digest %s is not that of the payload", digest)
	}
	empty, _, err := SealRuleSet(testSeed, RuleSet{Seq: 1, ChangedAt: "2030-01-02T03:04:05Z"})
	if err != nil {
		t.Fatal(err)
	}
	approval, err := SealApproval(testSeed, testApproval())
	if err != nil {
		t.Fatal(err)
	}
	question, err := SealQuestion(testSeed, testQuestion())
	if err != nil {
		t.Fatal(err)
	}
	for name, envelopes := range map[string][][]byte{"rule_set": {set, empty}, "call_question": {question}, "call_approval": {approval}} {
		schema, err := jsonschema.Compile(filepath.Join("..", "..", "..", "protocols", "json-schemas", "workstation", name+".v1.schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, envelope := range envelopes {
			var document map[string]any
			if err := json.Unmarshal(payloadOf(t, envelope), &document); err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(document); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			document["more"] = true
			if schema.Validate(document) == nil {
				t.Errorf("%s: the schema is open", name)
			}
		}
	}
	opened, again, err := OpenRuleSet(testKey, set)
	if err != nil || again != digest || len(opened.Rules) != 2 || opened.Rules[0].Sentence() != testSet().Rules[0].Sentence() {
		t.Errorf("reading it back gives %+v, %s, %v", opened, again, err)
	}
	if back, err := OpenApproval(testKey, approval); err != nil || back.Request != testApproval().Request {
		t.Errorf("reading the approval back gives %+v, %v", back, err)
	}
}

// A question is taken only as the hook has signed it: an agent that can write
// the file cannot change what the person is asked.
func TestAQuestionIsWhatTheHookSigned(t *testing.T) {
	good, err := SealQuestion(testSeed, testQuestion())
	if err != nil {
		t.Fatal(err)
	}
	if back, err := OpenQuestion(testKey, good); err != nil || back.Request != testQuestion().Request || !back.Possible || !back.FilesOpen {
		t.Fatalf("reading it back gives %+v, %v", back, err)
	}
	other, err := SealQuestion(otherSeed, testQuestion())
	if err != nil {
		t.Fatal(err)
	}
	approval, err := SealApproval(testSeed, testApproval())
	if err != nil {
		t.Fatal(err)
	}
	payload := payloadOf(t, good)
	with := func(old, now string) []byte {
		changed := bytes.Replace(payload, []byte(old), []byte(now), 1)
		if bytes.Equal(changed, payload) {
			t.Fatalf("the payload has no %s", old)
		}
		return changed
	}
	swapped := bytes.Replace(good, []byte(base64.StdEncoding.EncodeToString(payload)), []byte(base64.StdEncoding.EncodeToString(with(`"possible":true`, `"possible":false`))), 1)
	for name, raw := range map[string][]byte{
		"nothing": nil, "the bare payload": payload, "another key": other, "an answer": approval, "a changed member": swapped,
		"no such rule":     signedAs(t, testSeed, QuestionVersion, with("rule_3333333333333333", "rule_three")),
		"no question id":   signedAs(t, testSeed, QuestionVersion, with("question_0", "question_x")),
		"no call":          signedAs(t, testSeed, QuestionVersion, with("hookcall_1", "hookcall_x")),
		"no time":          signedAs(t, testSeed, QuestionVersion, with("2030-01-02T03:04:05Z", "yesterday")),
		"a member more":    signedAs(t, testSeed, QuestionVersion, with(`{"asked_at"`, `{"added":1,"asked_at"`)),
		"a repeated one":   signedAs(t, testSeed, QuestionVersion, with(`{"asked_at"`, `{"possible":false,"asked_at"`)),
		"another document": signedAs(t, testSeed, QuestionVersion, with("call-question.v1", "call-question.v2")),
	} {
		if _, err := OpenQuestion(testKey, raw); err == nil {
			t.Errorf("%s opens", name)
		}
	}
}

func TestOpenRefuses(t *testing.T) {
	good, _, err := SealRuleSet(testSeed, testSet())
	if err != nil {
		t.Fatal(err)
	}
	approval, err := SealApproval(testSeed, testApproval())
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := SealRuleSet(otherSeed, testSet())
	if err != nil {
		t.Fatal(err)
	}
	payload := payloadOf(t, good)
	changed := bytes.Replace(good, []byte(base64.StdEncoding.EncodeToString(payload)), []byte(base64.StdEncoding.EncodeToString(bytes.Replace(payload, []byte("main"), []byte("mein"), 1))), 1)
	var unsigned dsse.Envelope
	if err := json.Unmarshal(good, &unsigned); err != nil {
		t.Fatal(err)
	}
	unsigned.Signatures = nil
	bare, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"nothing":            nil,
		"half of it":         good[:len(good)/2],
		"more after it":      append(bytes.Clone(good), "{}"...),
		"the bare payload":   payload,
		"no signature":       bare,
		"another key":        other,
		"a changed rule":     changed,
		"another document":   approval,
		"a member more":      signedAs(t, testSeed, RuleSetVersion, bytes.Replace(payload, []byte(`{"changed_at"`), []byte(`{"added":1,"changed_at"`), 1)),
		"a repeated member":  signedAs(t, testSeed, RuleSetVersion, bytes.Replace(payload, []byte(`{"changed_at"`), []byte(`{"seq":9,"changed_at"`), 1)),
		"another spelling":   signedAs(t, testSeed, RuleSetVersion, append([]byte(" "), payload...)),
		"an absent list":     signedAs(t, testSeed, RuleSetVersion, bytes.Replace(payload, []byte(`"hosts":[]`), []byte(`"hosts":null`), 1)),
		"an invalid rule":    signedAs(t, testSeed, RuleSetVersion, bytes.Replace(payload, []byte(`"kind":"never"`), []byte(`"kind":"maybe"`), 1)),
		"another version":    signedAs(t, testSeed, RuleSetVersion, bytes.Replace(payload, []byte("rule-set.v1"), []byte("rule-set.v2"), 1)),
		"larger than it may": append(bytes.Clone(good), bytes.Repeat([]byte(" "), MaxSignedBytes)...),
	} {
		if bytes.Equal(raw, good) {
			t.Fatalf("%s is the good document", name)
		}
		if _, _, err := OpenRuleSet(testKey, raw); err == nil {
			t.Errorf("%s opens", name)
		}
	}
}

// Each kind is read under its one payload type, whatever the payload says and
// whoever signed it. The names stand here in full: after a release they are fixed.
func TestEachKindHasOnePayloadType(t *testing.T) {
	set, _, setErr := SealRuleSet(testSeed, testSet())
	question, questionErr := SealQuestion(testSeed, testQuestion())
	approval, approvalErr := SealApproval(testSeed, testApproval())
	if err := errors.Join(setErr, questionErr, approvalErr); err != nil {
		t.Fatal(err)
	}
	kinds := []struct {
		payloadType string
		sealed      []byte
		open        func(raw []byte) error
	}{
		{"application/vnd.helm.workstation.rule-set.v1+json", set, func(raw []byte) error { _, _, err := OpenRuleSet(testKey, raw); return err }},
		{"application/vnd.helm.workstation.call-question.v1+json", question, func(raw []byte) error { _, err := OpenQuestion(testKey, raw); return err }},
		{"application/vnd.helm.workstation.call-approval.v1+json", approval, func(raw []byte) error { _, err := OpenApproval(testKey, raw); return err }},
	}
	for _, kind := range kinds {
		payload := payloadOf(t, kind.sealed)
		if again := signedUnder(t, testSeed, kind.payloadType, payload); !bytes.Equal(again, kind.sealed) {
			t.Errorf("%s is sealed as\n%s\nwant\n%s", kind.payloadType, kind.sealed, again)
		}
		if err := kind.open(kind.sealed); err != nil {
			t.Errorf("%s: %v", kind.payloadType, err)
		}
		bare := strings.TrimSuffix(strings.TrimPrefix(kind.payloadType, "application/vnd."), "+json")
		others := []string{
			"", "application/json", bare, "application/vnd." + bare, bare + "+json", strings.ToUpper(kind.payloadType), kind.payloadType + ";charset=utf-8",
			strings.Replace(kind.payloadType, ".v1", ".v2", 1), "application/vnd.helm.workstation.call-binding.v1+json",
		}
		for _, other := range kinds {
			if other.payloadType != kind.payloadType {
				others = append(others, other.payloadType)
			}
		}
		for _, name := range others {
			if kind.open(signedUnder(t, testSeed, name, payload)) == nil {
				t.Errorf("%s opens under the type %q", kind.payloadType, name)
			}
		}
	}
}

// The files in testdata were signed without the code of this package. What a
// release has written stays readable, and the same document is written in the
// same bytes: the next rule set and every record of a call name these by digest.
func TestFrozenDocumentsStayReadable(t *testing.T) {
	set := testSet()
	set.Rules[0].Words = "never push to “main”, даже ночью"
	question := testQuestion()
	question.HeldUntil = "2030-01-02T03:05:05.5Z"
	for _, tc := range []struct {
		file, digest string
		seal         func() ([]byte, error)
		open         func(raw []byte) (document any, err error)
		want         any
	}{
		{"rule_set.v1.json", "c709069b56adf8858e04d875812d0e87d7abd5bc5b148f02c910fbb925fe7ca3",
			func() ([]byte, error) { raw, _, err := SealRuleSet(testSeed, set); return raw, err },
			func(raw []byte) (any, error) { got, _, err := OpenRuleSet(testKey, raw); return got, err },
			func() RuleSet {
				whole := set
				whole.RuleSetVersion, whole.Rules = "helm.workstation.rule-set.v1", completed(set.Rules)
				return whole
			}()},
		{"call_question.v1.json", "526ce42c18bce51a3ac639563fb844fcf4bee6ff52b0447121f27064ed487dc9",
			func() ([]byte, error) { return SealQuestion(testSeed, question) },
			func(raw []byte) (any, error) { return OpenQuestion(testKey, raw) },
			func() Question {
				whole := question
				whole.QuestionVersion = "helm.workstation.call-question.v1"
				return whole
			}()},
		{"call_approval.v1.json", "f142b30cd811300c734a21d2042e1a085d8b035c10d378f5d529587e0b13aed3",
			func() ([]byte, error) { return SealApproval(testSeed, testApproval()) },
			func(raw []byte) (any, error) { return OpenApproval(testKey, raw) },
			func() Approval {
				whole := testApproval()
				whole.ApprovalVersion = "helm.workstation.call-approval.v1"
				return whole
			}()},
	} {
		frozen, err := os.ReadFile(filepath.Join("testdata", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := tc.open(frozen); err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s reads as\n%+v, %v\nwant\n%+v", tc.file, got, err, tc.want)
		}
		if again, err := tc.seal(); err != nil || !bytes.Equal(again, frozen) {
			t.Errorf("%s is written in another way now, %v:\n%s", tc.file, err, again)
		}
		if sum := sha256.Sum256(payloadOf(t, frozen)); hex.EncodeToString(sum[:]) != tc.digest {
			t.Errorf("the payload of %s has the digest %x, want %s", tc.file, sum, tc.digest)
		}
	}
}

func TestApprovalAnswersOneCallForItsTime(t *testing.T) {
	approval := testApproval()
	answered := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, tc := range map[string]struct {
		change func(*Request)
		at     time.Duration
		want   bool
	}{
		"the call":         {func(*Request) {}, time.Minute, true},
		"at the last":      {func(*Request) {}, 15*time.Minute - 1, true},
		"expired":          {func(*Request) {}, 15 * time.Minute, false},
		"before the yes":   {func(*Request) {}, -1, false},
		"another client":   {func(r *Request) { r.Client = "codex" }, 0, false},
		"another session":  {func(r *Request) { r.SessionID = "t" }, 0, false},
		"another place":    {func(r *Request) { r.Workspace = "/other" }, 0, false},
		"another tool":     {func(r *Request) { r.Tool = "Write" }, 0, false},
		"another input":    {func(r *Request) { r.InputSHA256 = "sha256:" + strings.Repeat("c", 64) }, 0, false},
		"another rule set": {func(r *Request) { r.RuleSetSHA256 = "sha256:" + strings.Repeat("c", 64) }, 0, false},
		"another script":   {func(r *Request) { r.FilesSHA256 = "sha256:" + strings.Repeat("c", 64) }, 0, false},
		"no script":        {func(r *Request) { r.FilesSHA256 = "" }, 0, false},
		"one rule more":    {func(r *Request) { r.AskRules += ",rule_" + strings.Repeat("5", 16) }, 0, false},
	} {
		request := approval.Request
		tc.change(&request)
		if got := approval.Answers(request, answered.Add(tc.at)); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
		if same := request == approval.Request; (request.Key() == approval.Key()) != same {
			t.Errorf("%s: the key does not tell the calls apart", name)
		}
	}
}

// A clock that was set back does not take a no away, and nothing makes it hold
// for longer than its time.
func TestANoHoldsBeforeItsMoment(t *testing.T) {
	no := testApproval()
	no.Answer = AnswerNo
	answered := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for at, want := range map[time.Duration]bool{-time.Hour: true, 0: true, 15*time.Minute - 1: true, 15 * time.Minute: false} {
		if got := no.Answers(no.Request, answered.Add(at)); got != want {
			t.Errorf("a no %s after its moment: %v, want %v", at, got, want)
		}
	}
}

func TestParseRule(t *testing.T) {
	rule, err := ParseRule([]byte(`{"kind":"never","words":"never push","any":[{"program":"git","args_all":["push"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseRule([]byte(`{"any":[{"args_all":["push"],"program":"git","hosts":[]}],"kind":"never","words":"other words"}`))
	if err != nil || again.ID != rule.ID || !strings.HasPrefix(rule.ID, "rule_") {
		t.Errorf("the id %s and %s, %v: the same rule in other words is another one", rule.ID, again.ID, err)
	}
	for _, raw := range []string{``, `[]`, `{"kind":"never","any":[{"program":"git","argz":["push"]}]}`, `{"kind":"never","any":[]}`, `{"kind":"never","any":[{"program":"git"}]} {}`} {
		if _, err := ParseRule([]byte(raw)); err == nil {
			t.Errorf("%s is read as a rule", raw)
		}
	}
}
