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
	"path/filepath"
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

// signedAs signs any payload bytes, as a program that holds the seed could.
func signedAs(t *testing.T, seed []byte, payloadType string, payload []byte) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(seed)
	envelope, err := json.Marshal(dsse.Envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(payload), Signatures: []dsse.Signature{{
		KeyID: keyID(key.Public().(ed25519.PublicKey)), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, dsse.PAE(payloadType, payload))),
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
