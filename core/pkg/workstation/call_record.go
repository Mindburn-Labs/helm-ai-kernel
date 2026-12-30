// quantum_posture: call records are signed with classical Ed25519 over DSSE's
// pre-authentication encoding and chained with SHA-256; no hybrid or
// post-quantum protection is provided or claimed.

package workstation

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/signeddoc"
)

// A call record says that the pre-tool hook was asked about one call and what
// it answered. Decision receipts exist only for a call with an effect the hook
// decides on; a call record exists for every call.
//
// It is one line of a journal: a DSSE envelope over the exact bytes of a closed
// document. All that a record says stands in that document, also its number and
// the digest of the line before it. Beside the payload the line holds only the
// payload type, the key ID and the signature.

// CallBindingVersion names that document. It stands in the payload, and
// signeddoc.PayloadType makes the DSSE payload type of it. The schema is
// protocols/json-schemas/workstation/call_binding.v1.schema.json. A new member
// is a new version, and records of this one stay readable.
const CallBindingVersion = "helm.workstation.call-binding.v1"

// The outcomes of a call record.
const (
	// CallAllowed: every effect of the call was decided and allowed, and a
	// person said yes where a rule asks for it.
	CallAllowed = "ALLOWED"
	// CallDenied: at least one effect of the call was denied, or a person's rule
	// or answer refused the call.
	CallDenied = "DENIED"
	// CallNoRule: the hook found nothing in the call that it decides on, and
	// let it through. No decision was made.
	CallNoRule = "NO_RULE"
	// CallWaiting: a person's rule asks for a yes to this call, so it did not
	// run.
	CallWaiting = "WAITING"
	// CallRefused: the hook could not decide the call, so it did not run.
	CallRefused = "REFUSED"
)

// CallBinding is helm.workstation.call-binding.v1. Every member is always
// present: an empty string is a signed value.
type CallBinding struct {
	BindingVersion string `json:"binding_version"`
	ChainID        string `json:"chain_id"`
	Seq            uint64 `json:"seq"`
	// PreviousSHA256 is the digest of the line before, without its newline. It is
	// empty for the first record.
	PreviousSHA256      string `json:"previous_sha256"`
	CallID              string `json:"call_id"`
	Client              string `json:"client"`
	ClientCallID        string `json:"client_call_id"`
	SessionID           string `json:"session_id"`
	Workspace           string `json:"workspace"`
	Tool                string `json:"tool"`
	Outcome             string `json:"outcome"`
	Verdict             string `json:"verdict"`
	ReasonCode          string `json:"reason_code"`
	InputBinding        string `json:"input_binding"`
	InputSHA256         string `json:"input_sha256"`
	InputBytesRead      int    `json:"input_bytes_read"`
	PolicyProfileSHA256 string `json:"policy_profile_sha256"`
	// RuleSetSHA256 is the digest of the person's rules in force. A record of a
	// call that ended before they were read repeats the one before it, so the
	// last record always says which rules must still be there.
	RuleSetSHA256 string `json:"rule_set_sha256"`
	// Rules are the ids of the rules that decided.
	Rules []string `json:"rules"`
	// ApprovalID is the person's answer that decided, a yes spent or a no.
	ApprovalID string         `json:"approval_id"`
	Decisions  []CallDecision `json:"decisions"`
	RecordedAt string         `json:"recorded_at"`
}

// CallDecision names one decision receipt of the call by its own hash.
type CallDecision struct {
	DecisionID  string `json:"decision_id"`
	ReceiptHash string `json:"receipt_hash"`
	EffectType  string `json:"effect_type"`
	Verdict     string `json:"verdict"`
}

// CallHead is where a chain of call records stands: the number of its last
// record and the digest the next one links to. The zero value starts a chain.
// RuleSetSHA256 is the rule set that record names.
type CallHead struct {
	Seq           uint64
	Digest        string
	RuleSetSHA256 string
}

// CallRecord is one parsed line of a call journal.
type CallRecord struct {
	// Binding is what the signed bytes say.
	Binding  CallBinding
	envelope signeddoc.Envelope
	digest   string // of the line
}

// Payload holds the exact bytes that the signature is over.
func (r *CallRecord) Payload() []byte { return r.envelope.Payload }

// CallChainID names the one chain that a workstation signing key writes.
func CallChainID(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return "helm-workstation-calls:" + hex.EncodeToString(sum[:8])
}

// callTextLimit bounds the text a client supplies for a record. A longer value
// is kept as its digest, so no payload can grow a record without bound.
const callTextLimit = 4096

// BoundedCallText is client text in the form a call record keeps it in.
func BoundedCallText(text string) string {
	if len(text) <= callTextLimit {
		return text
	}
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func callVerdict(outcome string) (string, error) {
	switch outcome {
	case CallAllowed:
		return contracts.WorkstationVerdictAllow, nil
	case CallDenied, CallRefused, CallWaiting:
		return contracts.WorkstationVerdictDeny, nil
	case CallNoRule:
		return "", nil
	}
	return "", fmt.Errorf("%q is not an outcome of a call", outcome)
}

// SealCallRecord signs the record of one call as the successor of head and
// returns its journal line, newline included. The caller fills in what
// happened; the chain, the verdict and the time are set here.
func SealCallRecord(seed []byte, head CallHead, binding CallBinding, now time.Time) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing seed must be %d bytes", ed25519.SeedSize)
	}
	if (head.Seq == 0) != (head.Digest == "") {
		return nil, fmt.Errorf("record %d of a call chain cannot follow %q", head.Seq+1, head.Digest)
	}
	verdict, err := callVerdict(binding.Outcome)
	if err != nil {
		return nil, err
	}
	binding.BindingVersion = CallBindingVersion
	binding.ChainID = CallChainID(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	binding.Seq, binding.PreviousSHA256 = head.Seq+1, head.Digest
	binding.Verdict = verdict
	binding.RecordedAt = now.UTC().Format(time.RFC3339Nano)
	if binding.Decisions == nil {
		binding.Decisions = []CallDecision{}
	}
	if binding.Rules == nil {
		binding.Rules = []string{}
	}
	binding.RuleSetSHA256 = cmp.Or(binding.RuleSetSHA256, head.RuleSetSHA256)
	for _, text := range []*string{&binding.Client, &binding.ClientCallID, &binding.SessionID, &binding.Workspace, &binding.Tool} {
		*text = BoundedCallText(*text)
	}
	if err := binding.validate(); err != nil {
		return nil, err
	}
	line, _, err := signeddoc.Seal(seed, CallBindingVersion, binding)
	if err != nil {
		return nil, fmt.Errorf("sign call record: %w", err)
	}
	return append(line, '\n'), nil
}

// validate checks what the members say of each other.
func (b CallBinding) validate() error {
	verdict, err := callVerdict(b.Outcome)
	if err != nil {
		return err
	}
	if b.Verdict != verdict {
		return fmt.Errorf("%q is not the verdict of a call that is %s", b.Verdict, b.Outcome)
	}
	if b.BindingVersion != CallBindingVersion || b.CallID == "" || b.Seq == 0 || (b.Seq == 1) != (b.PreviousSHA256 == "") {
		return fmt.Errorf("not a complete %s document", CallBindingVersion)
	}
	if at, err := time.Parse(time.RFC3339Nano, b.RecordedAt); err != nil || at.UTC().Format(time.RFC3339Nano) != b.RecordedAt {
		return fmt.Errorf("recorded_at: %q is not a time in UTC", b.RecordedAt)
	}
	return nil
}

// ParseCallRecord reads one journal line, which must be the one its signer
// wrote, byte for byte. VerifySignature and Follows check who signed it and its
// place in the chain.
func ParseCallRecord(line []byte) (*CallRecord, error) {
	line = bytes.TrimSuffix(line, []byte("\n"))
	envelope, err := signeddoc.ReadExact(CallBindingVersion, line)
	if err != nil {
		return nil, fmt.Errorf("not a call record: %w", err)
	}
	record := &CallRecord{envelope: envelope, digest: canonicalize.ComputeArtifactHash(line)}
	if err := envelope.Document(&record.Binding); err != nil {
		return nil, fmt.Errorf("call record: %w", err)
	}
	if err := record.Binding.validate(); err != nil {
		return nil, fmt.Errorf("call record: %w", err)
	}
	return record, nil
}

// GlanceCallRecord reads the words of a record and checks nothing, neither its
// form nor its signature. It serves to find a line or to show it early; whoever
// acts on a record parses and verifies it.
func GlanceCallRecord(line []byte) (binding CallBinding, ok bool) {
	envelope, err := signeddoc.Read(CallBindingVersion, line)
	if err != nil || json.Unmarshal(envelope.Payload, &binding) != nil {
		return CallBinding{}, false
	}
	return binding, binding.BindingVersion == CallBindingVersion
}

// Head is the chain position the next record has to link to.
func (r *CallRecord) Head() CallHead {
	return CallHead{Seq: r.Binding.Seq, Digest: r.digest, RuleSetSHA256: r.Binding.RuleSetSHA256}
}

// VerifySignature checks the record against the caller's trusted key.
func (r *CallRecord) VerifySignature(trusted ed25519.PublicKey) error {
	if len(trusted) != ed25519.PublicKeySize {
		return fmt.Errorf("trusted signer key must be %d bytes", ed25519.PublicKeySize)
	}
	if r.Binding.ChainID != CallChainID(trusted) {
		return errors.New("the record is not signed by the trusted key")
	}
	if r.envelope.SignedBy(trusted) != nil {
		return errors.New("the signature does not match the record")
	}
	return nil
}

// Follows checks that the record links to head: nothing between them is
// missing and the record before is unchanged. It cannot show that nothing was
// cut off after the last record of a chain.
func (r *CallRecord) Follows(head CallHead) error {
	if r.Binding.Seq != head.Seq+1 {
		return fmt.Errorf("record %d follows record %d", r.Binding.Seq, head.Seq)
	}
	if r.Binding.PreviousSHA256 != head.Digest {
		return fmt.Errorf("record %d does not link to the record before it", r.Binding.Seq)
	}
	// Turning every rule off makes a set of its own, so a chain that has named
	// one never stops naming one.
	if head.RuleSetSHA256 != "" && r.Binding.RuleSetSHA256 == "" {
		return fmt.Errorf("record %d names no rule set and the record before it does", r.Binding.Seq)
	}
	return nil
}
