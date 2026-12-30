// quantum_posture: this check verifies classical Ed25519 signatures only.

package localconsole

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// The answers a check can have. A check that could not be made says so.
const (
	checkHolds   = "holds"
	checkFails   = "fails"
	checkUnknown = "unknown"
)

// Check is one thing that was tried on a record when the page was opened, from
// the files as they are now.
type Check struct {
	Name  string `json:"name"`  // signature, link, words or decisions
	State string `json:"state"` // holds, fails or unknown
	Text  string `json:"text,omitzero"`
}

// Decision is one decision receipt of the call.
type Decision struct {
	Effect  string          `json:"effect"`
	Verdict string          `json:"verdict"`
	Code    string          `json:"code,omitzero"`
	Reason  string          `json:"reason,omitzero"`
	Problem string          `json:"problem,omitzero"`
	Receipt json.RawMessage `json:"receipt,omitzero"`
}

// Proof is what stands behind one line of the page.
type Proof struct {
	Act
	Checks    []Check        `json:"checks"`
	Input     map[string]any `json:"input,omitzero"`
	Full      string         `json:"full,omitzero"` // the input as text: a browser would round a large number
	Decisions []Decision     `json:"decisions"`
	Decided   []ShownRule    `json:"decided,omitzero"` // the person's rules that the record names
	// Computed says that HELM cannot tell whether these rules are about the call,
	// for a part of it is computed when it runs.
	Computed bool            `json:"computed,omitzero"`
	Record   json.RawMessage `json:"record,omitzero"` // the line of the journal, a DSSE envelope
	Says     json.RawMessage `json:"says,omitzero"`   // its payload: what the signature is over
	Raw      string          `json:"raw,omitzero"`    // a line that is no record, as it stands
	Journal  string          `json:"journal"`
}

// proofRawLimit bounds how much of an unreadable line the page gets.
const proofRawLimit = 4 << 10

// prove reads the record of an act again and checks it.
func (f *feed) prove(epoch int64, id int) (Proof, bool) {
	f.mu.Lock()
	if epoch != f.epoch || id < 1 || id > len(f.acts) {
		f.mu.Unlock()
		return Proof{}, false
	}
	found, path, key := *f.acts[id-1], f.path, f.key
	var before *entry
	for i := id - 2; i >= 0 && before == nil; i-- {
		if f.acts[i].record != nil {
			copied := *f.acts[i]
			before = &copied
		}
	}
	f.mu.Unlock()

	proof := Proof{Act: found.Act, Checks: []Check{}, Decisions: []Decision{}, Journal: path}
	if found.past != nil {
		proof.Input, _ = found.past.fullInput()
		proof.Full = fullText(proof.Input)
	}
	if found.size == 0 {
		return proof, true // Nothing was recorded, so there is nothing to check.
	}
	line, err := readAt(path, found.offset, found.size)
	if err != nil {
		proof.Checks = append(proof.Checks, Check{"signature", checkFails, "The record is gone from the journal."})
		return proof, true
	}
	record, err := workstation.ParseCallRecord(line)
	if err != nil {
		proof.Raw = strings.ToValidUTF8(string(line[:min(len(line), proofRawLimit)]), "\uFFFD")
		proof.Checks = append(proof.Checks, Check{"signature", checkFails, err.Error()})
		return proof, true
	}
	proof.Record, proof.Says = bytes.TrimSpace(line), record.Payload()
	signed := verdictOf("signature", record.VerifySignature(key))
	proof.Checks = append(proof.Checks, signed, f.linkCheck(path, record, before))
	words := Check{"words", checkUnknown, ""}
	switch found.Words {
	case wordsProven:
		words.State = checkHolds
		if proof.Input != nil && digestOf(proof.Input) != record.Binding.InputSHA256 {
			words.State = checkFails
		}
	case wordsClaimed:
		words.State = checkFails
	}
	proof.Checks = append(proof.Checks, words)
	// Which files a record names is believed only when it is signed.
	if len(record.Binding.Decisions) > 0 && signed.State == checkHolds {
		decisions := Check{"decisions", checkHolds, ""}
		for _, named := range record.Binding.Decisions {
			decision := readDecision(filepath.Join(filepath.Dir(filepath.Dir(path)), "hooks"), named, key)
			if decision.Problem != "" {
				decisions.State, decisions.Text = checkFails, decision.Problem
			}
			proof.Decisions = append(proof.Decisions, decision)
		}
		proof.Checks = append(proof.Checks, decisions)
	}
	return proof, true
}

// fullText is the input of a call as it was sent, or "" when there is none.
func fullText(input map[string]any) string {
	if len(input) == 0 {
		return ""
	}
	var text strings.Builder
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if encoder.Encode(input) != nil {
		return ""
	}
	return strings.TrimSuffix(text.String(), "\n")
}

func verdictOf(name string, err error) Check {
	if err != nil {
		return Check{name, checkFails, err.Error()}
	}
	return Check{name, checkHolds, ""}
}

// linkCheck compares the record with the one that stands before it now.
func (f *feed) linkCheck(path string, record *workstation.CallRecord, before *entry) Check {
	head := workstation.CallHead{}
	if before != nil {
		line, err := readAt(path, before.offset, before.size)
		if err != nil {
			return verdictOf("link", err)
		}
		previous, err := workstation.ParseCallRecord(line)
		if err != nil {
			return verdictOf("link", err)
		}
		head = previous.Head()
	}
	return verdictOf("link", record.Follows(head))
}

func readAt(path string, offset, size int64) ([]byte, error) {
	if size > historyLineLimit {
		return nil, errors.New("the line is too long to be a record")
	}
	file, err := os.Open(path) //nolint:gosec // G304: the hook's own journal.
	if err != nil {
		return nil, err
	}
	defer file.Close()
	line := make([]byte, size)
	_, err = io.ReadFull(io.NewSectionReader(file, offset, size), line)
	return line, err
}

const decisionLimit = 4 << 20 // bytes of one receipt

var decisionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// readDecision reads the receipt a call record names and compares the two.
func readDecision(dir string, named workstation.CallDecision, key ed25519.PublicKey) Decision {
	decision := Decision{Effect: named.EffectType, Verdict: named.Verdict}
	if !decisionIDPattern.MatchString(named.DecisionID) {
		decision.Problem = "The record names a receipt that cannot exist."
		return decision
	}
	path := filepath.Join(dir, named.DecisionID+".json")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > decisionLimit {
		decision.Problem = "A receipt this record names is missing or unreadable."
		return decision
	}
	receipt, err := workstation.LoadDecisionReceipt(path)
	if err != nil {
		decision.Problem = "A receipt this record names is missing or unreadable."
		return decision
	}
	decision.Code, decision.Reason = receipt.ReasonCode, receipt.Reason
	decision.Receipt, _ = json.Marshal(receipt)
	if problem := decisionProblem(receipt, named, key); problem != "" {
		decision.Problem = problem
	}
	return decision
}

func decisionProblem(receipt *contracts.WorkstationPolicyDecisionReceipt, named workstation.CallDecision, key ed25519.PublicKey) string {
	if receipt.DecisionID != named.DecisionID || receipt.ReceiptHash != named.ReceiptHash || receipt.Verdict != named.Verdict {
		return "A receipt was changed after this record was written."
	}
	if ok, err := workstation.VerifyDecisionReceiptWithTrustedKey(receipt, key); err != nil || !ok {
		return "The signature of a receipt does not match it."
	}
	return ""
}
