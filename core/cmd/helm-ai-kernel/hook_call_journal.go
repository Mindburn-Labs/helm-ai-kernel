// quantum_posture: call records are signed with the classical Ed25519
// workstation seed; no post-quantum or hybrid primitives are used in this file.

package main

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/actioninbox"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// Reason codes of a REFUSED call record that no decision receipt carries.
const (
	hookReasonDeadline          = "HOOK_DEADLINE"
	hookReasonPayloadUnreadable = "HOOK_PAYLOAD_UNREADABLE"
)

// hookCallJournalWait bounds the wait for another hook that is writing its
// record. One write takes about a millisecond.
var hookCallJournalWait = 5 * time.Second

// hookCallJournalTail is how much of the end of a journal is read to find its
// last record. It is larger than any record: SealCallRecord bounds the text a
// client supplies, and the classifier bounds the decisions of one call.
const hookCallJournalTail = 1 << 20

var errHookCallSigner = errors.New("load workstation signing key")

// hookCallJournalPath is the journal that a signing key writes. Each key has a
// chain of its own, so each has a file of its own.
func hookCallJournalPath(dataDir string, key ed25519.PublicKey) string {
	_, name, _ := strings.Cut(workstation.CallChainID(key), ":")
	return filepath.Join(dataDir, "receipts", "calls", name+".ndjson")
}

// hookCall is what the hook knows of the call it is answering for.
type hookCall struct {
	opts          hookOptions
	payload       preToolPayload
	binding       hookCallBinding
	profileDigest string
	judged        judgement
}

func (r *hookReceipts) begin(opts hookOptions) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.call = &hookCall{opts: opts}
}

func (r *hookReceipts) name(payload preToolPayload) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.call.payload = payload
}

// bind notes what the records of the call say about it, and returns the binding
// they use. The hook answers for one call, however often it judges it, so the
// identifier of the first binding stays; the rest is what was bound last.
func (r *hookReceipts) bind(binding hookCallBinding, profileDigest string) hookCallBinding {
	r.mu.Lock()
	defer r.mu.Unlock()
	binding.id = cmp.Or(r.call.binding.id, binding.id)
	r.call.binding, r.call.profileDigest = binding, profileDigest
	return binding
}

// record appends the record of the call. After the hook has refused the call
// at its deadline, only that refusal can still be recorded.
func (r *hookReceipts) record(outcome, reasonCode string, receipts []*contracts.WorkstationPolicyDecisionReceipt) error {
	r.mu.Lock()
	if r.call == nil {
		r.mu.Unlock()
		return nil // The hook was started wrongly and knows no data directory.
	}
	call := *r.call
	r.mu.Unlock()
	if call.binding.id == "" {
		id, err := newHookRandomID("hookcall_")
		if err != nil {
			return fmt.Errorf("generate hook call ID: %w", err)
		}
		call.binding.id = id
	}
	binding := workstation.CallBinding{
		CallID:              call.binding.id,
		Client:              call.opts.Client,
		ClientCallID:        call.payload.ToolUseID,
		SessionID:           call.payload.SessionID,
		Workspace:           call.payload.CWD,
		Tool:                call.payload.ToolName,
		Outcome:             outcome,
		ReasonCode:          reasonCode,
		InputBinding:        call.binding.inputBinding,
		InputSHA256:         call.binding.inputSHA,
		InputBytesRead:      call.binding.inputBytes,
		PolicyProfileSHA256: call.profileDigest,
	}
	for _, receipt := range receipts {
		binding.Decisions = append(binding.Decisions, workstation.CallDecision{
			DecisionID: receipt.DecisionID, ReceiptHash: receipt.ReceiptHash,
			EffectType: receipt.Request.EffectType, Verdict: receipt.Verdict,
		})
	}
	call.bindRules(&binding)
	return appendHookCallRecord(call.opts, binding, func(write func() error) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.refused && outcome != workstation.CallRefused {
			return errHookRefused
		}
		return call.commit(outcome, write)
	})
}

// recordRefusal records a call that is refused whatever happens here, so a
// record that cannot be written is reported and changes nothing else.
func (r *hookReceipts) recordRefusal(reasonCode string, stderr io.Writer) {
	if err := r.record(workstation.CallRefused, reasonCode, nil); err != nil && !errors.Is(err, errHookRefused) {
		fmt.Fprintf(stderr, "hook pre-tool: this refusal is not recorded: %v\n", err)
	}
}

// appendHookCallRecord links one record to the last one of the journal. commit
// makes the write, or refuses it, once the record is ready.
func appendHookCallRecord(opts hookOptions, binding workstation.CallBinding, commit func(write func() error) error) error {
	store, seed, err := openRuleStore(opts)
	if err != nil {
		return err
	}
	unlock, err := store.lockJournal()
	if err != nil {
		return err
	}
	defer unlock()

	file, err := os.OpenFile(store.journal, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	end, err := readJournalEnd(file, store.key)
	if err != nil {
		return err
	}
	if err := store.endProblem(end); err != nil {
		return err
	}
	if end.torn() {
		if err := setTornAside(file, end); err != nil {
			return err
		}
	}
	var head workstation.CallHead
	if end.record != nil {
		head = end.record.Head()
	}
	line, err := workstation.SealCallRecord(seed, head, binding, hookNow())
	if err != nil {
		return err
	}
	if end.unfinished {
		line = append([]byte("\n"), line...)
	}
	return commit(func() error {
		before, err := file.Stat()
		if err != nil {
			return err
		}
		if _, err = file.Write(line); err != nil {
			_ = file.Truncate(before.Size()) // no half line of a full disk stays
		}
		return err
	})
}

// lockJournal is the first lock of all: whoever takes the lock of the rules or
// of the approvals as well takes it after this one.
func (s ruleStore) lockJournal() (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(s.journal), 0o700); err != nil {
		return nil, err
	}
	unlock, held, err := hookDoomLoopFlock(s.journal+".lock", time.Now().Add(hookCallJournalWait))
	if err != nil {
		return nil, fmt.Errorf("lock the call journal: %w", err)
	}
	if !held {
		return nil, fmt.Errorf("the call journal %s stayed locked for %s", s.journal, hookCallJournalWait)
	}
	return unlock, nil
}

// journalEnd is how a journal ends. A program that is killed, or a computer that
// loses power, can leave the last line written in part.
type journalEnd struct {
	record *workstation.CallRecord // the last one that this key signed, or nil
	// unfinished says that only the end of the line is missing after record.
	unfinished bool
	// The bytes from whole to size are a part of a record. What it said, and
	// which rules it named, nobody can tell.
	whole, size int64
	// bad says why the last whole line is no record of this key. It can have been
	// the one that named the newest rules.
	bad error
}

func (e journalEnd) torn() bool { return e.whole < e.size }

// readJournalEnd reads how a journal ends. What the next record repeats from the
// last one is signed again, so the key must have signed that one.
func readJournalEnd(file *os.File, key ed25519.PublicKey) (end journalEnd, err error) {
	info, err := file.Stat()
	if err != nil {
		return end, err
	}
	end.size = info.Size()
	start := max(0, end.size-hookCallJournalTail)
	tail := make([]byte, end.size-start)
	if _, err := file.ReadAt(tail, start); err != nil {
		return end, err
	}
	signed := func(line []byte) (*workstation.CallRecord, error) {
		record, err := workstation.ParseCallRecord(line)
		if err == nil {
			err = record.VerifySignature(key)
		}
		if err != nil {
			return nil, err
		}
		return record, nil
	}
	cut := bytes.LastIndexByte(tail, '\n') + 1
	end.whole = end.size
	if rest := tail[cut:]; len(rest) > 0 {
		if end.record, err = signed(rest); err == nil {
			end.unfinished = true
			return end, nil
		}
		end.whole = start + int64(cut)
	}
	if cut == 0 && start == 0 {
		return end, nil
	}
	lines := bytes.TrimSuffix(tail[:cut], []byte("\n"))
	end.record, end.bad = signed(lines[bytes.LastIndexByte(lines, '\n')+1:])
	return end, nil
}

// journalLines are the lines at the end of a journal, the newest first.
func journalLines(path string) [][]byte {
	file, err := os.Open(path) //nolint:gosec // G304: the hook's own journal.
	if err != nil {
		return nil
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil
	}
	start := max(0, info.Size()-hookCallJournalTail)
	tail := make([]byte, info.Size()-start)
	if _, err := file.ReadAt(tail, start); err != nil {
		return nil
	}
	lines := slices.Collect(bytes.Lines(tail))
	slices.Reverse(lines)
	return lines
}

// tornName is the file beside a journal that keeps the parts of records that
// were never finished, and setAsideName is a journal whose end is no record.
func tornName(journal string) string { return journal + ".torn" }

func setAsideName(journal string, number int) string {
	return fmt.Sprintf("%s.set-aside-%d", journal, number)
}

// setTornAside moves the part of a record at the end of a journal into the file
// beside it, so that nothing is lost and the chain goes on after the last whole
// record. The caller holds the lock of the journal.
func setTornAside(file *os.File, end journalEnd) error {
	part := make([]byte, end.size-end.whole)
	if _, err := file.ReadAt(part, end.whole); err != nil {
		return err
	}
	//nolint:gosec // G304: the name is that of the journal.
	beside, err := os.OpenFile(tornName(file.Name()), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = beside.Write(append(part, '\n'))
	if err := errors.Join(err, beside.Sync(), beside.Close()); err != nil {
		return err
	}
	return file.Truncate(end.whole)
}

// passCallWithoutRule lets a call through that the hook decides nothing about,
// once that is on record. The outcome is NO_RULE, or ALLOWED when a person said
// yes to it.
func passCallWithoutRule(opts hookOptions, payload preToolPayload, store *hookReceipts, stdout, stderr io.Writer) int {
	binding, err := newHookCallBinding(payload, nil)
	if err == nil {
		store.bind(binding, "")
		err = store.record(store.passing(), "", nil)
	}
	if err == nil {
		return opts.allowed()
	}
	return denyUnrecordedCall(opts, payload, hookClassification{ToolID: payload.ToolName, Action: "record the call"}, store, err, stdout, stderr)
}

// denyUnrecordedCall refuses a call whose record could not be written: what the
// hook lets through is on record, or it does not run.
func denyUnrecordedCall(opts hookOptions, payload preToolPayload, decision hookClassification, store *hookReceipts, err error, stdout, stderr io.Writer) int {
	if errors.Is(err, errHookRefused) {
		return 2 // The hook has answered, and nobody reads this.
	}
	if code, handled := refuseAfterJudging(opts, payload, store, err, stdout, stderr); handled {
		return code
	}
	fmt.Fprintf(stderr, "hook pre-tool: record the call: %v\n", err)
	tripped, run := recordHookDoomLoopOutcome(opts, payload, decision, true, stderr)
	text := hookReceiptStorageDenial()
	if errors.Is(err, errHookCallSigner) {
		text = hookSignerDenial()
	}
	return emitHookDenyOrFail(stdout, stderr, opts, withDoomLoopSteering(tripped, decision, run, text))
}

func hookReceiptStorageDenial() string {
	return failClosedSteeringText(
		"HELM denied operation: receipt persistence is unavailable",
		actioninbox.ReasonReceiptPersistence,
		"The Kernel cannot persist the signed decision receipt, so the operation fails closed.",
		"Do not retry until receipt storage is fixed; check the data directory is writable.",
		"Escalate to the human operator; storage repair is an operator action, not an agent action.",
	)
}

func hookSignerDenial() string {
	return failClosedSteeringText(
		"HELM denied operation: local receipt signer is unavailable",
		actioninbox.ReasonSignerUnavailable,
		"The Kernel cannot sign a local decision receipt, so the operation fails closed.",
		"Do not retry until the signer is fixed. Run helm-ai-kernel doctor or helm-ai-kernel setup, or pass --signing-seed-file.",
		"Escalate to the human operator; signer repair is an operator action, not an agent action.",
	)
}
