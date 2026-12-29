// quantum_posture: rule sets and approvals are signed with the classical
// Ed25519 workstation seed over DSSE's pre-authentication encoding and linked
// with SHA-256; no post-quantum or hybrid protection is provided or claimed.

package callrules

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
)

// The signed documents of this package. Each name is the DSSE payload type and
// stands in the payload too. Their schemas are rule_set.v1.schema.json,
// call_question.v1.schema.json and call_approval.v1.schema.json in
// protocols/json-schemas/workstation. A new member is a new version.
const (
	RuleSetVersion  = "helm.workstation.rule-set.v1"
	QuestionVersion = "helm.workstation.call-question.v1"
	ApprovalVersion = "helm.workstation.call-approval.v1"
)

// MaxSignedBytes bounds a signed document, so that the hook reads it in no
// time.
const MaxSignedBytes = 1 << 20

// RuleSet is every rule that is on. A change makes a new set that names the one
// before it. An empty set says that a person turned everything off.
type RuleSet struct {
	RuleSetVersion string `json:"rule_set_version"`
	Seq            uint64 `json:"seq"`
	// PreviousSHA256 is the digest of the set before, empty for the first.
	PreviousSHA256 string `json:"previous_sha256"`
	ChangedAt      string `json:"changed_at"`
	Rules          []Rule `json:"rules"`
}

// The answers of an approval.
const (
	AnswerYes = "yes"
	AnswerNo  = "no"
)

// Question is a call that an ask rule holds back, as the hook puts it to the
// person. It gives no right. It is signed so that the answer, which repeats its
// request, says nothing that the hook did not find itself.
type Question struct {
	QuestionVersion string `json:"question_version"`
	// QuestionID stays the same as long as the question does. A change of the
	// rules keeps it only when the very same rules ask, and a no ends it: a yes
	// after that answers another question.
	QuestionID string `json:"question_id"`
	// CallIDs name the records of the call, oldest first. There are more than one
	// when the agent has repeated it before the person answered.
	CallIDs []string `json:"call_ids"`
	Request Request  `json:"request"`
	// Possible is true when the rules only may be about the call, because a part
	// of it is computed at run time.
	Possible bool `json:"possible"`
	// FilesOpen is true when the call can use a file that Request.FilesSHA256
	// does not cover, so that an answer is not bound to all its files.
	FilesOpen bool   `json:"files_open"`
	AskedAt   string `json:"asked_at"`
	// HeldUntil is empty when the hook did not hold the call for an answer.
	HeldUntil string `json:"held_until"`
	// SaidYes is true when the person has said yes. The question then only stays
	// to go along with a change of the rules.
	SaidYes bool `json:"said_yes"`
}

// Approval is a person's answer to one call that an ask rule holds back. A yes
// lets exactly that call run once. It answers the ask rules only: whatever else
// refuses the call still does.
type Approval struct {
	ApprovalVersion string `json:"approval_version"`
	ApprovalID      string `json:"approval_id"`
	Answer          string `json:"answer"`
	// CallIDs name the records of the call: the one that asked, and the later
	// ones of an agent that repeated it before the person answered. They help to
	// find the answer. What it is an answer to, Request says.
	CallIDs    []string `json:"call_ids"`
	Request    `json:"request"`
	AnsweredAt string `json:"answered_at"`
	ExpiresAt  string `json:"expires_at"`
}

// MaxCallIDs is how many records a question or an approval can name.
const MaxCallIDs = 32

// Request is the call an approval is for, as the hook sees it. A later call
// that differs in any of it is another call.
type Request struct {
	Client        string `json:"client"`
	SessionID     string `json:"session_id"`
	Workspace     string `json:"workspace"`
	Tool          string `json:"tool"`
	InputSHA256   string `json:"input_sha256"`
	RuleSetSHA256 string `json:"rule_set_sha256"`
	// AskRules are the ids of the rules that ask, sorted and joined by commas.
	AskRules string `json:"ask_rules"`
	// FilesSHA256 is the digest of the scripts and other files that the hook read
	// to judge the call, empty when it read none.
	FilesSHA256 string `json:"files_sha256"`
}

// AskedBy is the form Request.AskRules has.
func AskedBy(rules []string) string {
	return strings.Join(slices.Compact(slices.Sorted(slices.Values(rules))), ",")
}

// Call is the request without what a yes is bound to besides the call itself:
// the rules, and the files that the call was judged with. A no is about that.
func (r Request) Call() Request {
	r.RuleSetSHA256, r.AskRules, r.FilesSHA256 = "", "", ""
	return r
}

// Asking are the ids of the rules that ask, sorted.
func (r Request) Asking() []string { return strings.Split(r.AskRules, ",") }

// SameCall reports whether both are the same call of the agent, whatever its
// scripts hold and whichever rules are on.
func (r Request) SameCall(other Request) bool { return r.Call() == other.Call() }

// Key is the digest of the request, 64 hex digits: calls with one key are the
// same call.
func (r Request) Key() string {
	raw, err := canonicalize.JCS(r)
	if err != nil {
		panic(err) // Strings always have a canonical form.
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// SealRuleSet signs a rule set. It returns the DSSE envelope and the digest of
// the exact payload bytes, by which the next set and the call records name it.
func SealRuleSet(seed []byte, set RuleSet) (envelope []byte, digest string, err error) {
	set.RuleSetVersion = RuleSetVersion
	set.Rules = completed(set.Rules)
	if err := set.validate(); err != nil {
		return nil, "", err
	}
	// A set the engine does not take would make the hook refuse every call.
	if _, err := Compile(set.Rules); err != nil {
		return nil, "", err
	}
	return seal(seed, RuleSetVersion, set)
}

// OpenRuleSet reads a rule set that trusted signed.
func OpenRuleSet(trusted ed25519.PublicKey, envelope []byte) (set RuleSet, digest string, err error) {
	if digest, err = open(trusted, RuleSetVersion, envelope, &set); err != nil {
		return RuleSet{}, "", err
	}
	return set, digest, set.validate()
}

func (s RuleSet) validate() error {
	// DeepEqual tells an absent list from an empty one.
	if s.RuleSetVersion != RuleSetVersion || s.Seq == 0 || s.Rules == nil || !reflect.DeepEqual(s.Rules, completed(s.Rules)) {
		return fmt.Errorf("not a complete %s document", RuleSetVersion)
	}
	if s.PreviousSHA256 != "" && !isDigest(s.PreviousSHA256) {
		return errors.New("previous_sha256 is no digest")
	}
	if _, err := time.Parse(time.RFC3339Nano, s.ChangedAt); err != nil {
		return fmt.Errorf("changed_at: %w", err)
	}
	return checkRules(s.Rules)
}

// SealQuestion signs a call that waits.
func SealQuestion(seed []byte, question Question) ([]byte, error) {
	question.QuestionVersion = QuestionVersion
	if err := question.validate(); err != nil {
		return nil, err
	}
	envelope, _, err := seal(seed, QuestionVersion, question)
	return envelope, err
}

// OpenQuestion reads a call that waits and that trusted signed.
func OpenQuestion(trusted ed25519.PublicKey, envelope []byte) (question Question, err error) {
	if _, err := open(trusted, QuestionVersion, envelope, &question); err != nil {
		return Question{}, err
	}
	return question, question.validate()
}

func (q Question) validate() error {
	if id, isID := strings.CutPrefix(q.QuestionID, "question_"); q.QuestionVersion != QuestionVersion || !isID || !isHex(id, 32) {
		return fmt.Errorf("not a complete %s document", QuestionVersion)
	}
	if _, err := time.Parse(time.RFC3339Nano, q.AskedAt); err != nil {
		return fmt.Errorf("asked_at: %w", err)
	}
	if _, err := time.Parse(time.RFC3339Nano, q.HeldUntil); q.HeldUntil != "" && err != nil {
		return fmt.Errorf("held_until: %w", err)
	}
	return cmp.Or(checkCallIDs(q.CallIDs), q.Request.validate())
}

// SealApproval signs a person's answer.
func SealApproval(seed []byte, approval Approval) ([]byte, error) {
	approval.ApprovalVersion = ApprovalVersion
	if err := approval.validate(); err != nil {
		return nil, err
	}
	envelope, _, err := seal(seed, ApprovalVersion, approval)
	return envelope, err
}

// OpenApproval reads an answer that trusted signed.
func OpenApproval(trusted ed25519.PublicKey, envelope []byte) (approval Approval, err error) {
	if _, err := open(trusted, ApprovalVersion, envelope, &approval); err != nil {
		return Approval{}, err
	}
	return approval, approval.validate()
}

func (a Approval) validate() error {
	id, isID := strings.CutPrefix(a.ApprovalID, "approval_")
	if a.ApprovalVersion != ApprovalVersion || !isID || !isHex(id, 32) {
		return fmt.Errorf("not a complete %s document", ApprovalVersion)
	}
	if a.Answer != AnswerYes && a.Answer != AnswerNo {
		return fmt.Errorf("%q is no answer", a.Answer)
	}
	_, _, err := a.times()
	return cmp.Or(checkCallIDs(a.CallIDs), a.Request.validate(), err)
}

func checkCallIDs(ids []string) error {
	if len(ids) == 0 || len(ids) > MaxCallIDs {
		return fmt.Errorf("a call has 1 to %d records", MaxCallIDs)
	}
	for i, id := range ids {
		number, isID := strings.CutPrefix(id, "hookcall_")
		if !isID || !isHex(number, 32) || slices.Contains(ids[:i], id) {
			return fmt.Errorf("%q names no record of its own", id)
		}
	}
	return nil
}

func (r Request) validate() error {
	if !isDigest(r.InputSHA256) || !isDigest(r.RuleSetSHA256) || r.FilesSHA256 != "" && !isDigest(r.FilesSHA256) {
		return errors.New("a request names the input, the files and the rule set by their digests")
	}
	rules := r.Asking()
	if r.AskRules != AskedBy(rules) || slices.ContainsFunc(rules, func(id string) bool { return !ruleIDPattern.MatchString(id) }) {
		return errors.New("a request names the rules that ask, sorted")
	}
	return nil
}

func (a Approval) times() (answered, expires time.Time, err error) {
	if answered, err = time.Parse(time.RFC3339Nano, a.AnsweredAt); err == nil {
		expires, err = time.Parse(time.RFC3339Nano, a.ExpiresAt)
	}
	return answered, expires, err
}

// Answers reports whether the approval is an answer to this request at now. A
// yes counts from the moment it was given. A no counts before that too: when the
// clock was set back, the person has still said no.
func (a Approval) Answers(request Request, now time.Time) bool {
	answered, _, err := a.times()
	return err == nil && a.Request == request && !a.Ended(now) && (a.Answer == AnswerNo || !now.Before(answered))
}

// Ended reports that the time of the approval is over.
func (a Approval) Ended(now time.Time) bool {
	_, expires, err := a.times()
	return err != nil || !now.Before(expires)
}

func seal(seed []byte, payloadType string, document any) (envelope []byte, digest string, err error) {
	if len(seed) != ed25519.SeedSize {
		return nil, "", fmt.Errorf("signing seed must be %d bytes", ed25519.SeedSize)
	}
	payload, err := canonicalize.InteroperableJCS(document)
	if err != nil {
		return nil, "", err
	}
	key := ed25519.NewKeyFromSeed(seed)
	envelope, err = json.Marshal(dsse.Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsse.Signature{{
			KeyID: keyID(key.Public().(ed25519.PublicKey)),
			Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(key, dsse.PAE(payloadType, payload))),
		}},
	})
	if err == nil && len(envelope) > MaxSignedBytes {
		err = fmt.Errorf("the document takes %d bytes signed, at most %d", len(envelope), MaxSignedBytes)
	}
	return envelope, canonicalize.ComputeArtifactHash(payload), err
}

// open checks who signed the envelope before it reads the payload. The payload
// must be the canonical bytes of a document with these members and no other.
func open(trusted ed25519.PublicKey, payloadType string, raw []byte, document any) (digest string, err error) {
	if len(raw) > MaxSignedBytes {
		return "", fmt.Errorf("the file is larger than %d bytes", MaxSignedBytes)
	}
	var envelope dsse.Envelope
	if err := decodeClosed(raw, &envelope); err != nil {
		return "", fmt.Errorf("not a signed document: %w", err)
	}
	if envelope.PayloadType != payloadType {
		return "", fmt.Errorf("the payload type is %q, not %s", envelope.PayloadType, payloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return "", fmt.Errorf("payload: %w", err)
	}
	if len(trusted) != ed25519.PublicKeySize || !slices.ContainsFunc(envelope.Signatures, func(s dsse.Signature) bool {
		signature, err := base64.StdEncoding.DecodeString(s.Sig)
		return err == nil && s.KeyID == keyID(trusted) && ed25519.Verify(trusted, dsse.PAE(payloadType, payload), signature)
	}) {
		return "", errors.New("it is not signed with this workstation's key")
	}
	if err := decodeClosed(payload, document); err != nil {
		return "", fmt.Errorf("payload: %w", err)
	}
	canonical, err := canonicalize.InteroperableJCS(document)
	if err != nil || !bytes.Equal(canonical, payload) {
		return "", fmt.Errorf("the payload is not a complete canonical %s document", payloadType)
	}
	return canonicalize.ComputeArtifactHash(payload), nil
}

func decodeClosed(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the document")
	}
	return nil
}

func keyID(key ed25519.PublicKey) string { return "ed25519:" + hex.EncodeToString(key) }

func isDigest(text string) bool {
	digits, ok := strings.CutPrefix(text, "sha256:")
	return ok && isHex(digits, 64)
}

func isHex(text string, digits int) bool {
	return len(text) == digits && strings.Trim(text, "0123456789abcdef") == ""
}

// ParseRule reads a rule that a person or a model wrote. Members may be left
// out; an unknown one is an error, because it would say something the rule does
// not do. A rule without an id gets one from what it says.
func ParseRule(raw []byte) (Rule, error) {
	var rule Rule
	if err := decodeClosed(raw, &rule); err != nil {
		return Rule{}, fmt.Errorf("not a rule: %w", err)
	}
	rule = rule.complete()
	return rule, rule.Validate()
}

// complete gives a rule the one form it is signed in: an id and no absent list.
func (r Rule) complete() Rule {
	r.Any = slices.Clone(r.Any)
	if r.Any == nil {
		r.Any = []Match{}
	}
	for i := range r.Any {
		m := &r.Any[i]
		for _, list := range []*[]string{&m.Workspaces, &m.ArgsAll, &m.ArgsAny, &m.Hosts, &m.Paths} {
			if *list == nil {
				*list = []string{}
			}
		}
	}
	r.Except = slices.Clone(r.Except)
	if r.Except == nil {
		r.Except = []Except{}
	}
	for i := range r.Except {
		if r.Except[i].Args == nil {
			r.Except[i].Args = []string{}
		}
	}
	if r.ID == "" {
		raw, err := canonicalize.JCS(map[string]any{"kind": r.Kind, "any": r.Any, "except": r.Except})
		if err == nil {
			sum := sha256.Sum256(raw)
			r.ID = "rule_" + hex.EncodeToString(sum[:8])
		}
	}
	return r
}

func completed(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, rule.complete())
	}
	return out
}
