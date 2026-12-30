// quantum_posture: answers are signed with the classical Ed25519 workstation
// seed; no post-quantum or hybrid primitives are used in this file.

package main

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// Calls that wait for a person stand in <data-dir>/approvals:
//
//	waiting/<key>.json  a call as it was asked: the signed question, and the
//	                    input that it names by its digest. It gives no right.
//	answers/<key>.json  the person's signed answer.
//	spent/<id>.json     a yes that has let its call through, kept as signed.
//	past/<id>.json      an answer that ended without that, kept as signed.
//
// key is the digest of the request that a question or a yes is about: the call,
// the rules and the files that it was judged with. A call that differs in one
// byte finds no yes. The key of a no is that of the call alone, so a no stays
// when the rules or the files change.
const approvalsDirectory = "approvals"

const (
	yesHolds     = 15 * time.Minute
	noHolds      = 24 * time.Hour
	waitingHolds = 24 * time.Hour
	// maxWaiting bounds the calls that wait at one time. The oldest makes room,
	// and asks again when the agent repeats it.
	maxWaiting = 64
)

var errApprovalSpent = errors.New("another call has used this yes")

// WaitingCall is a call that an ask rule holds back.
type WaitingCall struct {
	// QuestionID names the question that the person reads. An answer names it
	// too, so that it is for that call, those files and those rules.
	QuestionID string `json:"question_id"`
	// CallIDs name its records, oldest first. There are more than one when the
	// agent has repeated the call before the person answered.
	CallIDs []string          `json:"call_ids"`
	Request callrules.Request `json:"request"`
	// Input is what the agent wants to run, as it sent it.
	Input map[string]any `json:"input"`
	// Rules are the ask rules that hold the call back. Possible is true when
	// they only may be about it, because a part of it is computed at run time.
	Rules    []string `json:"rules"`
	Possible bool     `json:"possible"`
	// FilesOpen is true when the call can use a file that an answer to it is not
	// bound to: one whose name shows only when it runs, or a database or a log.
	FilesOpen bool      `json:"files_open"`
	AskedAt   time.Time `json:"asked_at"`
	// SaidNo is true when the person has answered no. A yes can still take the
	// place of that answer.
	SaidNo bool `json:"said_no"`
	// SaidYes is true when the person has answered yes. The call is then in no
	// list and stays in its file for a change of the rules, see carry.
	SaidYes bool `json:"said_yes,omitzero"`
	// HeldUntil is set while the hook holds the call: until then an answer
	// reaches the agent without a repeat.
	HeldUntil time.Time `json:"held_until,omitzero"`
}

// waitingFile is a WaitingCall as it is kept.
type waitingFile struct {
	Question json.RawMessage `json:"question"` // the DSSE envelope of a callrules.Question
	Input    map[string]any  `json:"input"`
}

// How a call that an ask rule held back stands.
const (
	WaitOpen = "open" // the person can answer
	WaitYes  = "yes"  // it runs when the agent repeats it, once, until WaitState.Until
	WaitNo   = "no"
	WaitUsed = "used" // it has run with the person's yes
	WaitLate = "late" // it has not: the yes ended before the agent repeated it
)

// WaitState is how one call stands. Until is zero but for a yes and a no that
// hold.
type WaitState struct {
	Wait  string
	Until time.Time
	At    time.Time // when the person answered, of an answer that still holds
	Held  time.Time // the hook holds the call until then
	// Question, Rules and FilesOpen are those of the WaitingCall, while the person can answer.
	Question  string
	Rules     []string
	FilesOpen bool
}

type approvalStore struct {
	dir     string
	key     ed25519.PublicKey
	journal string
}

func (s ruleStore) approvals() approvalStore {
	return approvalStore{dir: filepath.Join(filepath.Dir(s.dir), approvalsDirectory), key: s.key, journal: s.journal}
}

func (s approvalStore) path(kind, name string) string {
	return filepath.Join(s.dir, kind, name+".json")
}

func (s approvalStore) files(kind string) (paths []string, err error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, kind))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".json" {
			paths = append(paths, filepath.Join(s.dir, kind, entry.Name()))
		}
	}
	return paths, nil
}

func (s approvalStore) lock() (unlock func(), err error) {
	for _, dir := range []string{s.dir, filepath.Join(s.dir, "waiting"), filepath.Join(s.dir, "answers"), filepath.Join(s.dir, "spent"), filepath.Join(s.dir, "past")} {
		if err := ensurePrivateDirectory(dir); err != nil {
			return nil, err
		}
	}
	unlock, held, err := hookDoomLoopFlock(filepath.Join(s.dir, ".lock"), time.Now().Add(hookCallJournalWait))
	if err == nil && !held {
		err = fmt.Errorf("the approvals in %s stayed locked for %s", s.dir, hookCallJournalWait)
	}
	return unlock, err
}

// watchedFor is how long one look at the console counts. The page asks for news
// more often than that.
const watchedFor = 40 * time.Second

func (s approvalStore) watchedPath() string { return filepath.Join(s.dir, ".watched") }

// watch says that a person has the console open. It gives no right: while it
// holds, the hook waits for an answer before it refuses the call.
func (s approvalStore) watch(now time.Time) error {
	if err := ensurePrivateDirectory(s.dir); err != nil {
		return err
	}
	err := os.Chtimes(s.watchedPath(), now, now)
	if errors.Is(err, fs.ErrNotExist) {
		if err = replacePrivateFile(s.watchedPath(), nil); err == nil {
			err = os.Chtimes(s.watchedPath(), now, now)
		}
	}
	return err
}

func (s approvalStore) watched(now time.Time) bool {
	info, err := os.Lstat(s.watchedPath())
	return err == nil && info.Mode().IsRegular() && now.Sub(info.ModTime()) < watchedFor
}

// answer is what a person has said to this call, or nil. A no holds for the call
// whatever has become of the rules and the files, and as long as it stands there
// is no yes. A yes is for the call with the rules and the files it had then.
// client is the client's own name for the call, see usedBy.
func (s approvalStore) answer(request callrules.Request, client string, now time.Time) *callrules.Approval {
	if no := s.no(request, now); no != nil {
		return no
	}
	if yes, err := s.open(s.path("answers", request.Key())); err == nil && yes.Answer == callrules.AnswerYes && yes.Answers(request, now) && !s.isSpent(yes) {
		return &yes
	}
	return s.usedBy(request, client, now)
}

// settledAnswer is answer, once no other hook is using the yes. Between the file
// that spends a yes and the record of the call it would look like a yes that
// another call has used.
func (s approvalStore) settledAnswer(request callrules.Request, client string, now time.Time) *callrules.Approval {
	if answer := s.answer(request, client, now); answer != nil || client == "" {
		return answer
	}
	unlock, err := s.lock()
	if err != nil {
		return nil
	}
	defer unlock()
	return s.answer(request, client, now)
}

// no is the person's no to this call, if one stands.
func (s approvalStore) no(request callrules.Request, now time.Time) *callrules.Approval {
	no, err := s.open(s.path("answers", request.Call().Key()))
	if err != nil || no.Answer != callrules.AnswerNo || !no.SameCall(request) || !no.Answers(no.Request, now) {
		return nil
	}
	return &no
}

// isSpent reports a yes that was used. It is no answer any more, also when its
// file was put back.
func (s approvalStore) isSpent(yes callrules.Approval) bool {
	_, err := os.Lstat(s.path("spent", yes.ApprovalID))
	return !errors.Is(err, fs.ErrNotExist)
}

// answerKey is the name of the file of an answer.
func answerKey(approval callrules.Approval) string {
	if approval.Answer == callrules.AnswerNo {
		return approval.Call().Key()
	}
	return approval.Request.Key()
}

// usedBy is the yes that this very call has used already, or nil. A client that
// has two hooks, one of the user and one of the project, asks both about one
// call and runs it when both agree. Both name the call as the client does, so
// one yes serves both, and no other call. What the yes was used for the signed
// journal says.
func (s approvalStore) usedBy(request callrules.Request, client string, now time.Time) *callrules.Approval {
	if client == "" || !keptAsSent(client) {
		return nil
	}
	used := func(b workstation.CallBinding) bool {
		made := callrules.Request{Client: b.Client, SessionID: b.SessionID, Workspace: b.Workspace, Tool: b.Tool, InputSHA256: b.InputSHA256}
		return b.Outcome == workstation.CallAllowed && b.ApprovalID != "" && b.ClientCallID == client && made == request.Call()
	}
	for _, line := range journalLines(s.journal) {
		// A glance finds the line. Only what the signed record says counts.
		if seen, ok := workstation.GlanceCallRecord(line); !ok || !used(seen) {
			continue
		}
		record, err := workstation.ParseCallRecord(line)
		if err != nil || record.VerifySignature(s.key) != nil || !used(record.Binding) {
			continue
		}
		approval := record.Binding.ApprovalID
		yes, err := s.open(s.path("spent", approval))
		if err == nil && yes.ApprovalID == approval && yes.Answer == callrules.AnswerYes && yes.Answers(request, now) {
			return &yes
		}
	}
	return nil
}

// keptAsSent says that a record holds the client's name for a call letter by
// letter. One with a quote, a backslash or a control character, or one so long
// that only its digest is kept, serves no second hook: that one asks again.
func keptAsSent(client string) bool {
	written, err := canonicalize.JCS(client)
	return err == nil && string(written) == `"`+client+`"` && workstation.BoundedCallText(client) == client
}

// spend uses a yes for the one call it is for. write puts the call on record;
// when it fails the call does not run, and the yes stays unspent. Of two hooks
// that spend one yes, the file system lets one make the file; the other one goes
// on only when it was asked about the same call. A hook can wait for the lock
// until the yes is too old, so the clock is read after it.
func (s approvalStore) spend(approval callrules.Approval, client string, now func() time.Time, write func() error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if held := s.answer(approval.Request, client, now()); held == nil || held.ApprovalID != approval.ApprovalID {
		return errApprovalSpent
	}
	if s.isSpent(approval) {
		return write() // The other hook of this call has used it.
	}
	raw, err := readSignedFile(s.path("answers", answerKey(approval)))
	if err != nil {
		return err
	}
	spent := s.path("spent", approval.ApprovalID)
	if err := writeNewFile(spent, raw, 0o600); errors.Is(err, fs.ErrExist) {
		return errApprovalSpent
	} else if err != nil {
		return err
	}
	if err := write(); err != nil {
		_ = os.Remove(spent)
		return err
	}
	_ = os.Remove(s.path("answers", answerKey(approval)))
	_ = os.Remove(s.path("waiting", approval.Request.Key()))
	return nil
}

// wait shows a call to the person. A call that waits already keeps its place
// and is known by the new record too. One that waits with other scripts makes
// room: it is not what the agent asks for now. unchanged says that the call was
// judged with the rules that are on; those of an older set clear nothing away.
// The clock is read behind the lock, here and wherever answers are cleared away:
// a person can have answered another call while this one stood at the lock.
func (s approvalStore) wait(seed []byte, call WaitingCall, now func() time.Time, unchanged func() bool) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	waiting, err := s.list(now(), call.Request.RuleSetSHA256, unchanged())
	if err != nil {
		return err
	}
	waiting = slices.DeleteFunc(waiting, func(w WaitingCall) bool {
		other := w.Request != call.Request && w.Request.SameCall(call.Request) && !w.SaidNo
		if other {
			_ = os.Remove(s.path("waiting", w.Request.Key()))
		}
		return other
	})
	if i := slices.IndexFunc(waiting, func(w WaitingCall) bool { return w.Request == call.Request }); i >= 0 {
		held, ids := call.HeldUntil, call.CallIDs
		waiting[i].FilesOpen = waiting[i].FilesOpen || call.FilesOpen
		call = waiting[i]
		call.HeldUntil, call.CallIDs = held, lastCallIDs(call.CallIDs, ids)
		return s.keep(seed, call)
	}
	// A no can be taken back as long as it holds, so its question makes no room.
	open := slices.DeleteFunc(waiting, func(w WaitingCall) bool { return w.SaidNo })
	for ; len(open) >= maxWaiting; open = open[1:] {
		_ = os.Remove(s.path("waiting", open[0].Request.Key()))
	}
	if call.QuestionID, err = newHookRandomID("question_"); err != nil {
		return err
	}
	return s.keep(seed, call)
}

func lastCallIDs(ids, more []string) []string {
	for _, id := range more {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids[max(0, len(ids)-callrules.MaxCallIDs):]
}

// keep signs the question of a call that waits and writes it down.
func (s approvalStore) keep(seed []byte, call WaitingCall) error {
	question := callrules.Question{
		QuestionID: call.QuestionID, CallIDs: call.CallIDs, Request: call.Request, Possible: call.Possible, FilesOpen: call.FilesOpen,
		AskedAt: call.AskedAt.Format(time.RFC3339Nano), SaidYes: call.SaidYes,
	}
	if !call.HeldUntil.IsZero() {
		question.HeldUntil = call.HeldUntil.Format(time.RFC3339Nano)
	}
	signed, err := callrules.SealQuestion(seed, question)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(waitingFile{Question: signed, Input: call.Input})
	if err != nil {
		return err
	}
	return replacePrivateFile(s.path("waiting", call.Request.Key()), raw)
}

// list gives the calls that wait under this rule set, oldest first, and those
// that the person has said no to. prune removes what can no longer be answered.
func (s approvalStore) list(now time.Time, ruleSet string, prune bool) ([]WaitingCall, error) {
	var waiting []WaitingCall
	paths, err := s.files("waiting")
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		call, err := s.readWaitingCall(path)
		held, waits := s.stands(call, now)
		call.SaidNo = held != nil && held.Answer == callrules.AnswerNo
		if err == nil && waits && (call.Request.RuleSetSHA256 == ruleSet || call.SaidNo) {
			if !call.SaidYes || call.SaidNo {
				waiting = append(waiting, call)
			}
		} else if prune {
			_ = os.Remove(path)
		}
	}
	if prune {
		s.pruneAnswers(now, ruleSet)
	}
	slices.SortFunc(waiting, func(a, b WaitingCall) int {
		return cmp.Or(a.AskedAt.Compare(b.AskedAt), strings.Compare(a.QuestionID, b.QuestionID))
	})
	return waiting, nil
}

// stands gives the answer that holds for a call, if there is one, and says
// whether the call is still there to be answered: for a day, and as long as its
// answer holds. A no from late in the day can so be taken back until it ends.
func (s approvalStore) stands(call WaitingCall, now time.Time) (held *callrules.Approval, waits bool) {
	held = s.answer(call.Request, "", now)
	return held, held != nil || now.Sub(call.AskedAt) < waitingHolds
}

// carry takes the calls that wait along when the rules change from one set to
// the next, so that turning a rule on or off loses no question and no answer.
// still gives the new rules that hold a call back too, if any, and says whether
// they are the same as before. A yes goes on only then, with the end that it
// had. A no needs nothing: it is about the call alone. Its question goes along,
// so that the person can take it back, also when no rule asks any more.
func (s approvalStore) carry(seed []byte, from, to string, clock func() time.Time, still func(WaitingCall) (rules []string, alike bool)) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	now := clock()
	paths, err := s.files("waiting")
	if err != nil {
		return err
	}
	for _, path := range paths {
		call, err := s.readWaitingCall(path)
		answer, waits := s.stands(call, now)
		if err != nil || call.Request.RuleSetSHA256 != from || !waits {
			continue // The next call that waits clears it away.
		}
		saidNo := answer != nil && answer.Answer == callrules.AnswerNo
		rules, alike := still(call)
		if len(rules) == 0 && saidNo {
			rules = call.Rules
		}
		if len(rules) == 0 {
			_ = os.Remove(path)
			continue
		}
		if answer == nil && call.SaidYes {
			continue // The yes has ended, and with it the question.
		}
		call.Request.RuleSetSHA256, call.Request.AskRules, call.Rules, call.SaidYes = to, callrules.AskedBy(rules), rules, false
		if !alike {
			if call.QuestionID, err = newHookRandomID("question_"); err != nil {
				return err
			}
		}
		if answer != nil && !saidNo && alike {
			moved := *answer
			moved.Request = call.Request
			if err := s.keepAnswer(seed, moved); err != nil {
				return err
			}
			_ = os.Remove(s.path("answers", answerKey(*answer)))
			call.SaidYes = true
		}
		// An agent that asked again meanwhile has its own file by now.
		if again, err := s.readWaitingCall(s.path("waiting", call.Request.Key())); err == nil {
			call.CallIDs = lastCallIDs(call.CallIDs, again.CallIDs)
		}
		if err := s.keep(seed, call); err != nil {
			return err
		}
		_ = os.Remove(path)
	}
	s.pruneAnswers(clock(), to)
	return nil
}

func (s approvalStore) keepAnswer(seed []byte, approval callrules.Approval) error {
	raw, err := callrules.SealApproval(seed, approval)
	if err != nil {
		return err
	}
	return replacePrivateFile(s.path("answers", answerKey(approval)), raw)
}

// states says how each call stands that waits under this rule set or was
// answered, by the ids of its records. ended holds what the answers that do not
// change any more say, by file, so that each is read once.
func (s approvalStore) states(now time.Time, ruleSet string, ended map[string]endedAnswer) (map[string]WaitState, error) {
	states, said := map[string]WaitState{}, map[string]string{}
	// A call can have several answers that ended. A yes that was used counts, or
	// else the last one.
	over := func(ids []string, wait, at string) {
		for _, id := range ids {
			if states[id].Wait != WaitUsed && (wait == WaitUsed || at >= said[id]) {
				states[id], said[id] = WaitState{Wait: wait}, at
			}
		}
	}
	for _, kind := range []string{"past", "spent"} {
		paths, err := s.files(kind)
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			end, known := ended[path]
			if !known {
				if approval, err := s.open(path); err == nil {
					end = endedAnswer{approval.CallIDs, WaitUsed, sortable(approval.AnsweredAt)}
					if kind == "past" {
						end.wait = endOf(approval)
					}
				}
				ended[path] = end
			}
			over(end.ids, end.wait, end.at)
		}
	}
	paths, err := s.files("answers")
	if err != nil {
		return nil, err
	}
	var held []callrules.Approval
	for _, path := range paths {
		approval, err := s.open(path)
		if err != nil {
			continue
		}
		if now := s.answer(approval.Request, "", now); now != nil && now.ApprovalID == approval.ApprovalID && (approval.RuleSetSHA256 == ruleSet || approval.Answer == callrules.AnswerNo) {
			held = append(held, approval)
			continue
		}
		over(approval.CallIDs, endOf(approval), sortable(approval.AnsweredAt))
	}
	waiting, err := s.list(now, ruleSet, false)
	if err != nil {
		return nil, err
	}
	asks := map[string]callrules.Request{}
	for _, call := range waiting {
		for _, id := range call.CallIDs {
			asks[id] = call.Request
			states[id] = WaitState{Wait: WaitOpen, Held: call.HeldUntil, Question: call.QuestionID, Rules: call.Rules, FilesOpen: call.FilesOpen}
		}
	}
	// Of two answers that still hold the later one is shown.
	slices.SortStableFunc(held, func(a, b callrules.Approval) int {
		return strings.Compare(sortable(a.AnsweredAt), sortable(b.AnsweredAt))
	})
	for _, approval := range held {
		until, _ := time.Parse(time.RFC3339Nano, approval.ExpiresAt)
		at, _ := time.Parse(time.RFC3339Nano, approval.AnsweredAt)
		for _, id := range approval.CallIDs {
			state := states[id]
			// The hook asks a second time in the name of the same call when its
			// files have changed since the person saw it. A yes to the first
			// question says nothing about the second, nor about how that ended.
			if approval.Answer == callrules.AnswerYes && (state.Wait == WaitUsed || state.Wait == WaitOpen && asks[id] != approval.Request) {
				continue
			}
			state.Wait, state.Until, state.At, state.Held = approval.Answer, until, at, time.Time{}
			states[id] = state
		}
	}
	return states, nil
}

// sortable is a signed time in a form that sorts as the times do.
func sortable(at string) string {
	parsed, _ := time.Parse(time.RFC3339Nano, at)
	return parsed.UTC().Format("2006-01-02T15:04:05.000000000")
}

// endedAnswer is what an answer that ended says about the records it names.
type endedAnswer struct {
	ids      []string
	wait, at string
}

func endOf(approval callrules.Approval) string {
	if approval.Answer == callrules.AnswerNo {
		return WaitNo
	}
	return WaitLate
}

func (s approvalStore) open(path string) (callrules.Approval, error) {
	raw, err := readSignedFile(path)
	if err != nil {
		return callrules.Approval{}, err
	}
	return callrules.OpenApproval(s.key, raw)
}

// pruneAnswers puts the answers that ended away. What the person said stays
// readable; one that was used is there already. An answer from after now, when
// the clock was set back, has not ended.
func (s approvalStore) pruneAnswers(now time.Time, ruleSet string) {
	paths, _ := s.files("answers")
	for _, path := range paths {
		approval, err := s.open(path)
		if err == nil && (approval.RuleSetSHA256 == ruleSet || approval.Answer == callrules.AnswerNo) && !approval.Ended(now) {
			continue
		}
		if err == nil && !s.isSpent(approval) {
			s.end(path, approval)
			continue
		}
		_ = os.Remove(path)
	}
}

// end puts an answer away that does not count any more.
func (s approvalStore) end(path string, approval callrules.Approval) {
	_ = os.Rename(path, s.path("past", approval.ApprovalID))
}

// readWaitingCall reads a call that waits. What the person will read must be
// what the answer is for: the hook has signed the question, the input has the
// digest that it names, and the file is called by its request.
func (s approvalStore) readWaitingCall(path string) (WaitingCall, error) {
	raw, err := readRegularFile(path, "waiting call")
	if err != nil {
		return WaitingCall{}, err
	}
	var file waitingFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&file); err != nil {
		return WaitingCall{}, err
	}
	question, err := callrules.OpenQuestion(s.key, file.Question)
	if err != nil {
		return WaitingCall{}, err
	}
	digest, err := toolInputDigest(file.Input)
	if err != nil {
		return WaitingCall{}, err
	}
	if digest != question.Request.InputSHA256 || question.Request.Key()+".json" != filepath.Base(path) {
		return WaitingCall{}, errors.New("the call that waits is not the call it names")
	}
	call := WaitingCall{
		QuestionID: question.QuestionID, CallIDs: question.CallIDs, Request: question.Request, Input: file.Input,
		Rules: question.Request.Asking(), Possible: question.Possible, FilesOpen: question.FilesOpen, SaidYes: question.SaidYes,
	}
	call.AskedAt, _ = time.Parse(time.RFC3339Nano, question.AskedAt)
	call.HeldUntil, _ = time.Parse(time.RFC3339Nano, question.HeldUntil)
	return call, nil
}

func toolInputDigest(input map[string]any) (string, error) {
	canonical, err := canonicalize.JCS(input)
	if err != nil {
		return "", fmt.Errorf("canonicalize tool input: %w", err)
	}
	return canonicalize.ComputeArtifactHash(canonical), nil
}

// respond signs a person's answer to the question that they have read. A no can
// be turned into a yes while it holds; a yes cannot be given twice, because the
// first may have been used by then. After a no the call has another question, so
// a yes from a page that does not know of the no yet finds none. next is the
// question that is left.
func (s approvalStore) respond(seed []byte, callID, question, answer, ruleSet string, clock func() time.Time, unchanged func() bool) (approval callrules.Approval, next string, err error) {
	unlock, err := s.lock()
	if err != nil {
		return approval, "", err
	}
	defer unlock()
	now := clock()
	waiting, err := s.list(now, ruleSet, unchanged())
	if err != nil {
		return approval, "", err
	}
	i := slices.IndexFunc(waiting, func(w WaitingCall) bool { return slices.Contains(w.CallIDs, callID) })
	if i < 0 {
		return approval, "", fmt.Errorf("no call %s is waiting for an answer", callID)
	}
	call := waiting[i]
	if call.QuestionID != question {
		return approval, "", errQuestionChanged
	}
	if held := s.answer(call.Request, "", now); held != nil && held.Answer == callrules.AnswerYes {
		return approval, "", fmt.Errorf("the call %s has a yes that is not used yet", callID)
	}
	id, err := newHookRandomID("approval_")
	if err != nil {
		return approval, "", err
	}
	holds := yesHolds
	if answer == callrules.AnswerNo {
		holds = noHolds
		if call.QuestionID, err = newHookRandomID("question_"); err != nil {
			return approval, "", err
		}
		if err := s.keep(seed, call); err != nil {
			return approval, "", err
		}
	}
	approval = callrules.Approval{
		ApprovalVersion: callrules.ApprovalVersion, ApprovalID: id, Answer: answer, CallIDs: call.CallIDs, Request: call.Request,
		AnsweredAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(holds).Format(time.RFC3339Nano),
	}
	if answer == callrules.AnswerNo {
		if err := s.keepAnswer(seed, approval); err != nil {
			return approval, "", err
		}
		s.endOthers(approval)
		return approval, call.QuestionID, nil
	}
	call.SaidYes = true
	if err := s.keep(seed, call); err != nil {
		return approval, "", err
	}
	if err := s.keepAnswer(seed, approval); err != nil {
		return approval, "", err
	}
	// The no goes last: while it is there the yes does not count.
	if no := s.no(call.Request, now); no != nil {
		return approval, call.QuestionID, os.Rename(s.path("answers", answerKey(*no)), s.path("past", no.ApprovalID))
	}
	return approval, call.QuestionID, nil
}

var errQuestionChanged = errors.New("the question has changed since you read it. Look at it again")

// endOthers ends every yes to the call that the person has just said no to: one
// can be left from before a script of it changed.
func (s approvalStore) endOthers(no callrules.Approval) {
	paths, _ := s.files("answers")
	for _, path := range paths {
		if yes, err := s.open(path); err == nil && yes.Answer == callrules.AnswerYes && yes.SameCall(no.Request) {
			s.end(path, yes)
		}
	}
}
