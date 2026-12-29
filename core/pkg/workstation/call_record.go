// quantum_posture: call records are signed with classical Ed25519 under the
// receipt.v5 preimage and chained with SHA-256 (contracts.ReceiptChainHash);
// no hybrid or post-quantum protection is provided or claimed.

package workstation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/crypto"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/receiptverify"
)

// A call record says that the pre-tool hook was asked about one call and what
// it answered. Decision receipts exist only for a call with an effect the hook
// decides on; a call record exists for every call.
//
// It is a contracts.Receipt under receipt.v5, linked to the record before it
// by prev_hash and lamport_clock, as the gateway's receipts are. What the
// shared receipt has no signed member for stands in a closed binding document
// whose SHA-256 the receipt signs as output_hash.

// CallBindingVersion names the closed document a call record signs. Its schema
// is protocols/json-schemas/workstation/call_binding.v1.schema.json. A new
// member is a new version.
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
	BindingVersion      string `json:"binding_version"`
	ChainID             string `json:"chain_id"`
	Seq                 uint64 `json:"seq"`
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

// CallRecord is one parsed line of a call journal. Binding is what the exact
// bytes RawBinding say.
type CallRecord struct {
	Receipt    *contracts.Receipt
	Binding    CallBinding
	RawBinding []byte
}

type callRecordLine struct {
	Receipt json.RawMessage `json:"receipt"`
	Binding json.RawMessage `json:"binding"`
}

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
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)

	binding.BindingVersion = CallBindingVersion
	binding.ChainID = CallChainID(public)
	binding.Seq = head.Seq + 1
	binding.Verdict = verdict
	binding.RecordedAt = now.UTC().Format(time.RFC3339Nano)
	if binding.Decisions == nil {
		binding.Decisions = []CallDecision{}
	}
	if binding.Rules == nil {
		binding.Rules = []string{}
	}
	if binding.RuleSetSHA256 == "" {
		binding.RuleSetSHA256 = head.RuleSetSHA256
	}
	for _, text := range []*string{&binding.Client, &binding.ClientCallID, &binding.SessionID, &binding.Workspace, &binding.Tool} {
		*text = BoundedCallText(*text)
	}
	rawBinding, err := canonicalize.InteroperableJCS(binding)
	if err != nil {
		return nil, fmt.Errorf("call binding: %w", err)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	receipt := callReceipt(id.String(), head.Digest, now.UTC(), binding, rawBinding)
	if err := crypto.NewEd25519SignerFromKey(private, ed25519SignerKeyID(public)).SignReceipt(receipt); err != nil {
		return nil, fmt.Errorf("sign call record: %w", err)
	}
	line, err := callLine(receipt, rawBinding)
	return append(line, '\n'), err
}

// callReceipt is the receipt of a call record before it is signed. All it says
// comes from the binding, or is signed beside it.
func callReceipt(id, previous string, at time.Time, binding CallBinding, rawBinding []byte) *contracts.Receipt {
	return &contracts.Receipt{
		ReceiptID:    id,
		DecisionID:   binding.CallID,
		EffectID:     binding.CallID,
		Status:       binding.Outcome,
		OutputHash:   hexSHA256(rawBinding),
		Timestamp:    at,
		PrevHash:     previous,
		LamportClock: binding.Seq,
		ArgsHash:     binding.InputSHA256,
		Verdict:      binding.Verdict,
		ReasonCode:   binding.ReasonCode,
		PolicyHash:   binding.PolicyProfileSHA256,
		SessionID:    binding.ChainID,
	}
}

// callLine writes a record without its newline. The binding goes in byte for
// byte: its digest is what is signed.
func callLine(receipt *contracts.Receipt, rawBinding []byte) ([]byte, error) {
	rawReceipt, err := json.Marshal(receipt)
	if err != nil {
		return nil, err
	}
	return slices.Concat([]byte(`{"receipt":`), rawReceipt, []byte(`,"binding":`), rawBinding, []byte("}")), nil
}

// saysNothingElse checks that the line is the one its signer wrote. Anything
// beside that, such as a second receipt or a member that the signature does not
// cover, would be read as if it were signed.
func saysNothingElse(line []byte, r *contracts.Receipt, binding CallBinding, rawBinding []byte) error {
	want := callReceipt(r.ReceiptID, r.PrevHash, r.Timestamp, binding, rawBinding)
	want.SignatureVersion, want.Signature, want.KeyID = contracts.ReceiptSignatureV5, r.Signature, r.KeyID
	want.SignatureProfile, want.SignatureAlgorithm = crypto.ReceiptProfileClassical, crypto.SigPrefixEd25519
	want.PublicKeySet = map[string]string{crypto.SigPrefixEd25519: strings.TrimPrefix(r.KeyID, "ed25519:")}
	written, err := callLine(want, rawBinding)
	if err != nil {
		return err
	}
	if !bytes.Equal(written, bytes.TrimSuffix(line, []byte("\n"))) {
		return errors.New("the line says more than its signature covers, or says it in another form")
	}
	return nil
}

// ParseCallRecord reads one journal line. It checks the form of the record and
// that its two halves belong together. VerifySignature and Follows check who
// signed it and its place in the chain.
func ParseCallRecord(line []byte) (*CallRecord, error) {
	var parts callRecordLine
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&parts); err != nil {
		return nil, fmt.Errorf("not a call record: %w", err)
	}
	if len(parts.Receipt) == 0 || len(parts.Binding) == 0 {
		return nil, errors.New("not a call record: receipt or binding is missing")
	}
	receipt, err := receiptverify.ParseReceipt(parts.Receipt)
	if err != nil {
		return nil, fmt.Errorf("call record: %w", err)
	}
	var binding CallBinding
	decoder = json.NewDecoder(bytes.NewReader(parts.Binding))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&binding); err != nil {
		return nil, fmt.Errorf("call binding: %w", err)
	}
	// Signed are the canonical bytes, so another spelling of the same values, a
	// missing member or a repeated one is another document.
	canonical, err := canonicalize.InteroperableJCS(binding)
	if err != nil {
		return nil, fmt.Errorf("call binding: %w", err)
	}
	if binding.BindingVersion != CallBindingVersion || binding.Decisions == nil || binding.Rules == nil || !bytes.Equal(canonical, parts.Binding) {
		return nil, fmt.Errorf("the binding is not a complete canonical %s document", CallBindingVersion)
	}
	if err := bindingMatchesReceipt(receipt, binding, parts.Binding); err != nil {
		return nil, err
	}
	if receipt.Signature != strings.ToLower(receipt.Signature) {
		return nil, errors.New("call record: the signature is not written as the signer writes it")
	}
	if err := saysNothingElse(line, receipt, binding, parts.Binding); err != nil {
		return nil, err
	}
	return &CallRecord{Receipt: receipt, Binding: binding, RawBinding: parts.Binding}, nil
}

// bindingMatchesReceipt compares every member that both halves state, so a
// reader may take a value from either.
func bindingMatchesReceipt(r *contracts.Receipt, b CallBinding, raw []byte) error {
	verdict, err := callVerdict(b.Outcome)
	if err != nil {
		return err
	}
	for _, row := range []struct{ member, receipt, binding string }{
		{"output_hash", r.OutputHash, hexSHA256(raw)},
		{"session_id", r.SessionID, b.ChainID},
		{"lamport_clock", fmt.Sprint(r.LamportClock), fmt.Sprint(b.Seq)},
		{"decision_id", r.DecisionID, b.CallID},
		{"effect_id", r.EffectID, b.CallID},
		{"status", r.Status, b.Outcome},
		{"verdict", r.Verdict, b.Verdict},
		{"verdict of the outcome", verdict, b.Verdict},
		{"reason_code", r.ReasonCode, b.ReasonCode},
		{"args_hash", r.ArgsHash, b.InputSHA256},
		{"policy_hash", r.PolicyHash, b.PolicyProfileSHA256},
		{"timestamp", r.Timestamp.UTC().Format(time.RFC3339Nano), b.RecordedAt},
	} {
		if row.receipt != row.binding {
			return fmt.Errorf("the binding is not the one this receipt signs: %s differs", row.member)
		}
	}
	return nil
}

// Head is the chain position the next record has to link to.
func (r *CallRecord) Head() (CallHead, error) {
	digest, err := contracts.ReceiptChainHash(r.Receipt)
	if err != nil {
		return CallHead{}, err
	}
	return CallHead{Seq: r.Receipt.LamportClock, Digest: digest, RuleSetSHA256: r.Binding.RuleSetSHA256}, nil
}

// VerifySignature checks the record against the caller's trusted key.
func (r *CallRecord) VerifySignature(trusted ed25519.PublicKey) error {
	if len(trusted) != ed25519.PublicKeySize {
		return fmt.Errorf("trusted signer key must be %d bytes", ed25519.PublicKeySize)
	}
	keyID := ed25519SignerKeyID(trusted)
	if r.Receipt.KeyID != keyID || r.Binding.ChainID != CallChainID(trusted) {
		return errors.New("the record is not signed by the trusted key")
	}
	result := receiptverify.Verify([]*contracts.Receipt{r.Receipt}, receiptverify.TrustRoot{Keys: map[string]string{keyID: strings.TrimPrefix(keyID, "ed25519:")}})
	if !result.Valid {
		return errors.New("the signature does not match the record")
	}
	return nil
}

// Follows checks that the record links to head: nothing between them is
// missing and the record before is unchanged. It cannot show that nothing was
// cut off after the last record of a chain.
func (r *CallRecord) Follows(head CallHead) error {
	if r.Receipt.LamportClock != head.Seq+1 {
		return fmt.Errorf("record %d follows record %d", r.Receipt.LamportClock, head.Seq)
	}
	if r.Receipt.PrevHash != head.Digest {
		return fmt.Errorf("record %d does not link to the record before it", r.Receipt.LamportClock)
	}
	// Turning every rule off makes a set of its own, so a chain that has named
	// one never stops naming one.
	if head.RuleSetSHA256 != "" && r.Binding.RuleSetSHA256 == "" {
		return fmt.Errorf("record %d names no rule set and the record before it does", r.Receipt.LamportClock)
	}
	return nil
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
