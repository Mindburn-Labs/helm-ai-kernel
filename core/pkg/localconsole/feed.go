// quantum_posture: call records are checked with the classical Ed25519
// workstation key; no post-quantum or hybrid primitives are used in this file.

package localconsole

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// What the page shows besides the outcomes a call record can have.
const (
	outcomeMissing    = "MISSING"    // records that should stand here and do not
	outcomeUnreadable = "UNREADABLE" // a line of the journal that is no record
	outcomeUnrecorded = "UNRECORDED" // a call the client lists and the Kernel has no record of

	outcomeWaiting = workstation.CallWaiting
)

// How the page knows the words of a call.
const (
	wordsProven  = "proven"  // the digest of what the client's history holds is the recorded one
	wordsClaimed = "claimed" // the client's history names the call and its input is another
)

// Act is one line of the page.
type Act struct {
	ID        int      `json:"id"`
	Rev       uint64   `json:"rev"`
	At        int64    `json:"at"` // milliseconds
	Outcome   string   `json:"outcome"`
	Seq       uint64   `json:"seq,omitzero"`
	Client    string   `json:"client,omitzero"`
	Session   string   `json:"session,omitzero"`
	Workspace string   `json:"workspace,omitzero"`
	Tool      string   `json:"tool,omitzero"`
	Verb      string   `json:"verb,omitzero"`
	Object    string   `json:"object,omitzero"`
	Whole     bool     `json:"whole,omitzero"` // object is all that the call does, so one line shows it
	Words     string   `json:"words,omitzero"`
	Asked     string   `json:"asked,omitzero"`
	Helper    bool     `json:"helper,omitzero"`
	Reason    string   `json:"reason,omitzero"`
	Effects   []string `json:"effects,omitzero"`
	Missing   uint64   `json:"missing,omitzero"`
	Problem   string   `json:"problem,omitzero"`
	Replaced  bool     `json:"replaced,omitzero"`   // a later record is the answer of this call
	Rules     []string `json:"rules,omitzero"`      // the person's rules that decided
	Yes       bool     `json:"yes,omitzero"`        // it was let go on the person's yes
	Wait      string   `json:"wait,omitzero"`       // how a call that waits for the person stands
	Question  string   `json:"question,omitzero"`   // the one an answer is for
	FilesOpen bool     `json:"files_open,omitzero"` // the answer is not bound to every file of the call
	Until     int64    `json:"until,omitzero"`      // how long a yes holds, in milliseconds
	Answered  int64    `json:"answered,omitzero"`   // when the person answered, in milliseconds
	Held      int64    `json:"held,omitzero"`       // until when the hook holds the call for an answer, in milliseconds
	Seeking   bool     `json:"seeking,omitzero"`    // its words can still come: the client writes them a moment later
	Odd       string   `json:"odd,omitzero"`        // what is out of the ordinary in it
	Files     bool     `json:"files,omitzero"`      // it deletes files, which HELM stops by default
	Refused   int      `json:"refused,omitzero"`    // the act of the same call that the person said no to: their no stopped this one
	Before    *Before  `json:"before,omitzero"`     // the person's answers to calls like this one, while it waits
	Empties   *Emptied `json:"empties,omitzero"`    // whose database it would have emptied
}

type entry struct {
	Act
	offset, size int64 // of the line in the journal
	record       *workstation.CallBinding
	past         *pastCall
	checked      bool // the signature and the place in the chain were looked at
	replaces     *entry
}

// Journal says how the record as a whole stands.
type Journal struct {
	Records    int    `json:"records"`
	Missing    uint64 `json:"missing"`
	Unreadable int    `json:"unreadable"`
	Unsound    int    `json:"unsound"`
	Unrecorded int    `json:"unrecorded"`
	Read       int64  `json:"read"`                // bytes checked so far
	Total      int64  `json:"total"`               // bytes there are
	Ready      bool   `json:"ready"`               // every act there was when the console started is here, checked or not
	Checked    bool   `json:"checked"`             // every line there is was checked
	Compared   bool   `json:"compared"`            // and the histories hold no call that the record lacks, or it is told
	Unfinished bool   `json:"unfinished,omitzero"` // the last line has no end
	Error      string `json:"error,omitzero"`
}

// feed follows the journal of the hook and joins each record with the client's
// own history.
type feed struct {
	locate  Locate
	history *history
	routed  func(client, tool string) bool
	waiting func() (map[string]WaitState, error) // nil without rules
	habits  *habits                              // nil without rules
	now     func() time.Time
	batch   int // acts in one answer to the page

	mu      sync.Mutex
	epoch   int64 // counts the journals: one that was replaced starts the page anew
	rev     uint64
	acts    []*entry
	byCall  map[string]*entry
	journal Journal
	changed chan struct{}

	// Only run writes these, path and key under mu.
	path       string
	key        ed25519.PublicKey
	looked     time.Time // when locate was last asked
	file       os.FileInfo
	check      *workstation.CallChainCheck
	offset     int64
	unchecked  []*entry                  // acts of the journal that were read and not checked yet, in its order
	stuck      int64                     // the size of a journal whose last line has no end
	answers    int                       // how many answers came from the page
	strict     bool                      // the check found another record than the first look: show only what is checked
	wordless   map[*entry]time.Time      // records whose words are not found yet, and until when to look
	sessions   map[string]*sessionFollow // sessions with a record
	unlogged   map[*pastCall]bool
	lastSweep  time.Time
	compareTo  time.Time // calls logged until then are compared with the record before it counts as compared
	lastWait   time.Time
	lastHabits uint64 // the revision that compareWaiting has seen
}

type sessionFollow struct {
	client, id string
	log        *sessionLog
	seen       int       // calls of the log looked at for a missing record
	told       int       // refusals of the log looked at
	since      time.Time // the first record of the session
}

// Locate names the journal of the hook and the key that signs it. On a new
// computer there is neither yet: ok is false.
type Locate func() (path string, key ed25519.PublicKey, ok bool, err error)

func newFeed(locate Locate, history *history, routed func(client, tool string) bool, now func() time.Time) *feed {
	f := &feed{locate: locate, history: history, routed: routed, now: now, batch: batchLimit, changed: make(chan struct{}), epoch: now().UnixMilli()}
	f.reset()
	return f
}

func (f *feed) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.epoch++
	f.acts, f.byCall, f.journal = nil, map[string]*entry{}, Journal{}
	f.offset, f.stuck, f.check, f.unchecked = 0, 0, workstation.NewCallChainCheck(f.key), nil
	f.wordless, f.sessions, f.unlogged = map[*entry]time.Time{}, map[string]*sessionFollow{}, map[*pastCall]bool{}
	f.history.sessions = map[string]*sessionLog{}
	f.announce()
	f.compareTo = time.Time{}
}

// announce tells every waiting page that something is new. The caller holds mu.
func (f *feed) announce() {
	close(f.changed)
	f.changed = make(chan struct{})
}

const (
	feedPoll     = 150 * time.Millisecond
	feedBatch    = 500
	wordsWait    = 30 * time.Second // a client writes its history a moment after it asks the hook
	recordWait   = 10 * time.Second // the hook writes its record a moment after the client's history
	sessionSweep = time.Second
	locateEvery  = time.Second
	batchLimit   = 2000
	settleWait   = 30 * time.Second // a request that needs the checked record waits so long for it
)

// run follows the journal until ctx ends.
func (f *feed) run(ctx context.Context) {
	ticker := time.NewTicker(feedPoll)
	defer ticker.Stop()
	for {
		f.step(ctx)
		f.followWaiting()
		f.compareWaiting()
		f.ready()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// look finds the journal: it appears with the first call and changes with the key.
func (f *feed) look() bool {
	if now := f.now(); f.path == "" || now.Sub(f.looked) >= locateEvery {
		f.looked = now
		path, key, ok, err := f.locate()
		if err != nil {
			f.fail(err)
			return false
		}
		if ok && (path != f.path || !key.Equal(f.key)) {
			f.mu.Lock()
			f.path, f.key = path, key
			f.mu.Unlock()
			f.file = nil
			f.reset()
		}
	}
	return f.path != ""
}

func (f *feed) step(ctx context.Context) {
	if !f.look() {
		return
	}
	info, err := os.Stat(f.path)
	if os.IsNotExist(err) {
		if f.file != nil {
			f.file = nil
			f.reset()
		}
		return
	}
	if err != nil {
		f.fail(err)
		return
	}
	// A journal only grows. One that was changed in its place is read anew.
	if f.file != nil && (!os.SameFile(f.file, info) || info.Size() < f.offset || info.Size() == f.file.Size() && !info.ModTime().Equal(f.file.ModTime())) {
		f.reset()
	}
	f.file = info
	if f.offset == 0 && !f.strict && info.Size() > 0 {
		f.firstLook(ctx, info.Size())
	}
	if info.Size() > f.offset && info.Size() != f.stuck {
		f.readJournal(ctx, info.Size())
	}
	f.sweep()
}

// ready says that the page can take what it has for all there is.
func (f *feed) ready() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.journal.Ready {
		f.journal.Ready = true
		f.announce()
	}
}

func (f *feed) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.journal.Error != err.Error() {
		f.journal.Error = err.Error()
		f.announce()
	}
}

func (f *feed) readJournal(ctx context.Context, total int64) {
	file, err := os.Open(f.path)
	if err == nil {
		defer file.Close()
		_, err = file.Seek(f.offset, io.SeekStart)
	}
	if err != nil {
		f.fail(err)
		return
	}
	reader := bufio.NewReaderSize(file, 256<<10)
	for ctx.Err() == nil {
		var batch []*entry
		read := 0 // lines whose acts the page has
		for len(batch) < feedBatch {
			line, size, err := readLine(reader, historyLineLimit)
			if err != nil {
				break // The end, or a line that is still being written.
			}
			start := f.offset
			f.offset += size
			if len(bytes.TrimSpace(line)) == 0 && line != nil {
				continue
			}
			found := f.check.Line(line)
			if len(f.unchecked) == 0 {
				batch = append(batch, f.entriesOf(found, start, size)...)
			} else if read++; !f.confirm(found, start) {
				f.strict = true
				f.reset()
				return // The next step starts anew.
			}
			if read == feedBatch {
				break
			}
		}
		f.mu.Lock()
		for _, e := range batch {
			f.put(e)
		}
		moved := f.journal.Read != f.offset || f.journal.Total != max(total, f.offset)
		f.journal.Read, f.journal.Total, f.journal.Error = f.offset, max(total, f.offset), ""
		if moved {
			f.announce()
		}
		f.mu.Unlock()
		if len(batch) < feedBatch && read < feedBatch {
			f.settle(ctx, total)
			return
		}
		f.followWaiting()
	}
}

// settle says that all there is was checked. An act of the first look that the
// check did not come to is not in the journal any more.
func (f *feed) settle(ctx context.Context, total int64) {
	if ctx.Err() != nil {
		return
	}
	if len(f.unchecked) > 0 {
		f.strict = true
		f.reset()
		return
	}
	unfinished := f.offset < total
	if f.stuck = 0; unfinished {
		f.stuck = total
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.journal.Checked || f.journal.Unfinished != unfinished {
		f.rev++ // What is drawn from checked records can be drawn now.
		f.journal.Checked, f.journal.Unfinished = true, unfinished
		f.announce()
	}
}

// settled waits until the journal was checked, but not for long.
func (f *feed) settled(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, settleWait)
	defer cancel()
	for {
		f.mu.Lock()
		done, changed := f.journal.Checked || f.journal.Total == 0 || f.journal.Error != "", f.changed
		f.mu.Unlock()
		if done {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return
		}
	}
}

// entriesOf reads one line of the journal: a record, and before it what is
// missing.
func (f *feed) entriesOf(found workstation.CallLine, start, size int64) []*entry {
	if found.Record == nil {
		return []*entry{{Act: Act{Outcome: outcomeUnreadable, Problem: found.Problem}, offset: start, size: size, checked: true}}
	}
	binding := found.Record.Binding
	at, err := time.Parse(time.RFC3339Nano, binding.RecordedAt)
	if err != nil {
		at = f.now() // Only before the check: it takes no such record.
	}
	var entries []*entry
	if found.Missing > 0 {
		entries = append(entries, &entry{Act: Act{Outcome: outcomeMissing, At: at.UnixMilli(), Missing: found.Missing, Client: binding.Client, Session: binding.SessionID}, offset: start, checked: true})
	}
	e := &entry{
		Act: Act{
			At: at.UnixMilli(), Outcome: binding.Outcome, Seq: binding.Seq, Rules: binding.Rules, Client: binding.Client, Session: binding.SessionID,
			Workspace: binding.Workspace, Tool: binding.Tool, Reason: binding.ReasonCode, Problem: found.Problem,
			Yes: binding.Outcome == workstation.CallAllowed && binding.ApprovalID != "",
		},
		offset: start, size: size, record: &binding, checked: true,
	}
	for _, decision := range binding.Decisions {
		e.Effects = append(e.Effects, decision.EffectType)
	}
	follow := f.sessions[binding.Client+"\x00"+binding.SessionID]
	if follow == nil {
		follow = &sessionFollow{client: binding.Client, id: binding.SessionID, since: at}
		follow.log = f.history.read(binding.Client, binding.SessionID)
		f.sessions[binding.Client+"\x00"+binding.SessionID] = follow
	}
	if !f.words(e, follow.log) {
		f.wordless[e] = f.now().Add(wordsWait)
		e.Seeking = f.now().Sub(at) < wordsWait
	}
	return append(entries, e)
}

// Emptied says whose database a call that was stopped would have emptied, as the
// hook told the agent.
type Emptied struct {
	Server string `json:"server"`
	Place  string `json:"place,omitzero"` // in the code
}

// explain takes the reason over that the hook gave the agent. The record names
// the decision and the words come from the client's history, so they count only
// when they are about that decision.
func (e *entry) explain() bool {
	if e.record == nil || e.past == nil || e.Empties != nil ||
		!slices.ContainsFunc(e.record.Decisions, func(d workstation.CallDecision) bool { return d.DecisionID == e.past.told.decision }) {
		return false
	}
	server, place := shellscan.Emptied(e.past.told.reason)
	if server == "" {
		return false
	}
	e.Empties = &Emptied{Server: server, Place: place}
	return true
}

// words joins a record with the client's history.
func (f *feed) words(e *entry, log *sessionLog) bool {
	past := log.lookup(e.record.ClientCallID, e.record.InputSHA256, time.UnixMilli(e.At))
	if past == nil {
		return false
	}
	past.used = true
	e.past = past
	e.Verb, e.Object, e.Whole, e.Asked, e.Helper = past.verb, past.object, past.whole, past.asked, past.helper
	e.Words = wordsClaimed
	if past.sha == e.record.InputSHA256 {
		e.Words = wordsProven
	}
	e.explain()
	return true
}

func (f *feed) empty() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.acts) == 0
}

// put adds an entry. The caller holds mu.
func (f *feed) put(e *entry) {
	f.rev++
	e.ID, e.Rev = len(f.acts)+1, f.rev
	f.acts = append(f.acts, e)
	switch e.Outcome {
	case outcomeMissing:
		f.journal.Missing += e.Missing
		return
	case outcomeUnreadable:
		f.journal.Unreadable++
		return
	case outcomeUnrecorded:
		f.journal.Unrecorded++
		return
	}
	f.journal.Records++
	if e.Problem != "" {
		f.journal.Unsound++
	}
	if e.Problem != "" {
		return // It takes the place of nothing.
	}
	if before := f.byCall[e.record.CallID]; before != nil {
		f.rev++
		before.Replaced, before.Rev, e.replaces = true, f.rev, before
	}
	f.byCall[e.record.CallID] = e
}

// How a call that waits stands. A call with none of these was not answered in
// time, or a change of the rules ended the question.
const (
	WaitOpen = "open" // the person can answer
	WaitYes  = "yes"  // it runs when the agent asks again, once
	WaitNo   = "no"
	WaitUsed = "used" // the agent has used the yes
	WaitLate = "late" // the yes ended before the agent asked again
)

// WaitState is how one call that waits stands. Until is set for a yes, and
// Input, when it is kept, is what the agent wants to run.
type WaitState struct {
	Wait  string
	Until time.Time
	At    time.Time // when the person answered, of an answer that still holds
	Held  time.Time // the hook holds the call until then, so an answer needs no repeat
	Input map[string]any
	// Question and Rules are what the person answers, while they can.
	Question string
	Rules    []string
	// FilesOpen says that the call can use a file that the answer is not bound to.
	FilesOpen bool
}

const waitSweep = 500 * time.Millisecond

// followWaiting keeps what waits for the person up to date, also when they
// answer in the terminal.
func (f *feed) followWaiting() {
	now := f.now()
	if f.waiting == nil || now.Sub(f.lastWait) < waitSweep {
		return
	}
	f.lastWait = now
	f.mu.Lock()
	answers := f.answers
	f.mu.Unlock()
	states, err := f.waiting()
	if err != nil {
		return // The journal says what is wrong with the files.
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answers != answers {
		return // The person answered meanwhile, so what was read is old.
	}
	changed := false
	said := map[callrules.Request]int{} // the last act of a call that the person answered
	for _, e := range f.acts {
		if e.record != nil && e.Outcome == workstation.CallDenied && e.record.ApprovalID != "" {
			if refused := said[sameCall(e)]; refused != e.Refused {
				f.rev++
				e.Refused, e.Rev, changed = refused, f.rev, true
			}
		}
		if e.Outcome != outcomeWaiting || e.record == nil {
			continue
		}
		state, until, held := states[e.record.CallID], int64(0), int64(0)
		if !state.Until.IsZero() {
			until = state.Until.UnixMilli()
		}
		if !state.Held.IsZero() {
			held = state.Held.UnixMilli()
		}
		// A client can write its history after the call, or not at all. What
		// waits is on this computer, and the record says whether it is this call.
		shown := e.Words == "" && state.Input != nil && digestOf(state.Input) == e.record.InputSHA256
		if shown {
			e.past = &pastCall{tool: e.Tool, sha: e.record.InputSHA256, held: state.Input}
			e.Words, e.Seeking = wordsProven, false
			e.Verb, e.Object, e.Whole = summary(e.Tool, e.Workspace, state.Input)
		}
		if !state.At.IsZero() {
			e.Answered = state.At.UnixMilli()
		}
		// Which rules ask can have changed since the call was recorded.
		rules := e.Rules
		if len(state.Rules) > 0 {
			rules = state.Rules
		}
		if shown || state.Wait != e.Wait || until != e.Until || held != e.Held || state.Question != e.Question || state.FilesOpen != e.FilesOpen || !slices.Equal(rules, e.Rules) {
			f.rev++
			e.Question, e.Rules, e.FilesOpen = state.Question, rules, state.FilesOpen
			e.Wait, e.Until, e.Held, e.Rev = state.Wait, until, held, f.rev
			changed = true
		}
		if e.Wait != "" && e.Wait != WaitOpen {
			said[sameCall(e)] = e.ID
		}
	}
	if changed {
		f.announce()
	}
}

// sameCall is all that makes a call this call, but for the rules in force.
func sameCall(e *entry) callrules.Request {
	r := e.record
	return callrules.Request{Client: r.Client, SessionID: r.SessionID, Workspace: r.Workspace, Tool: r.Tool, InputSHA256: r.InputSHA256}
}

// answered shows the person's answer at once. followWaiting reads it later from
// the signed file. A yes takes the place of a no.
func (f *feed) answered(epoch int64, id int, yes bool, question string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers++
	if epoch != f.epoch || id < 1 || id > len(f.acts) || f.acts[id-1].Wait != WaitOpen && (!yes || f.acts[id-1].Wait != WaitNo) {
		return
	}
	f.rev++
	e := f.acts[id-1]
	e.Wait, e.Until, e.Answered, e.Question, e.Rev = WaitNo, 0, f.now().UnixMilli(), question, f.rev
	if yes {
		e.Wait = WaitYes
	}
	f.announce()
}

// sweep looks for words that came later and for calls that have no record.
func (f *feed) sweep() {
	now := f.now()
	if now.Sub(f.lastSweep) < sessionSweep && len(f.wordless) == 0 {
		return
	}
	f.lastSweep = now
	var changed, added []*entry
	reread := map[*sessionFollow]bool{}
	for e, until := range f.wordless {
		follow := f.sessions[e.Client+"\x00"+e.Session]
		if !reread[follow] {
			reread[follow] = true
			f.history.read(follow.client, follow.id)
		}
		f.mu.Lock()
		found := f.words(e, follow.log)
		ended := found || now.After(until)
		if ended && (found || e.Seeking) {
			e.Seeking = false
			changed = append(changed, e)
		}
		f.mu.Unlock()
		if ended {
			delete(f.wordless, e)
		}
	}
	for _, follow := range f.sessions {
		if !reread[follow] {
			f.history.read(follow.client, follow.id)
		}
		if told := follow.log.told[follow.told:]; len(told) > 0 { // The client writes the answer after the call.
			follow.told = len(follow.log.told)
			stopped := map[*pastCall]bool{}
			for _, call := range told {
				stopped[call] = true
			}
			f.mu.Lock()
			for _, e := range f.acts {
				if stopped[e.past] && e.explain() {
					changed = append(changed, e)
				}
			}
			f.mu.Unlock()
		}
		for ; follow.seen < len(follow.log.calls); follow.seen++ {
			call := follow.log.calls[follow.seen]
			if !call.used && !call.at.Before(follow.since) && f.routed(follow.client, call.tool) {
				f.unlogged[call] = true
			}
		}
	}
	for call := range f.unlogged {
		if call.used {
			delete(f.unlogged, call)
			continue
		}
		if now.Sub(call.logged) < recordWait || now.Sub(call.at) < recordWait {
			continue
		}
		delete(f.unlogged, call)
		added = append(added, &entry{
			Act:  Act{Outcome: outcomeUnrecorded, At: call.at.UnixMilli(), Client: call.client, Session: sessionOf(call), Tool: call.tool, Verb: call.verb, Object: call.object, Asked: call.asked, Helper: call.helper, Words: wordsClaimed},
			past: call,
		})
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	compared := f.compare(now)
	if len(changed)+len(added) == 0 && !compared {
		return
	}
	for _, e := range changed {
		f.rev++
		e.Rev = f.rev
	}
	for _, e := range added {
		f.put(e)
	}
	f.announce()
}

// compare reports that the record has now been held against every history there
// was when its last line was checked.
func (f *feed) compare(now time.Time) bool {
	if f.journal.Compared || !f.journal.Checked {
		return false
	}
	if f.compareTo.IsZero() {
		f.compareTo = now
	}
	for call := range f.unlogged {
		if !call.logged.After(f.compareTo) {
			return false
		}
	}
	f.journal.Compared = true
	f.rev++
	return true
}

func sessionOf(call *pastCall) string {
	dir, name := filepath.Split(call.path)
	if call.helper {
		return filepath.Base(filepath.Dir(filepath.Clean(dir)))
	}
	return sessionOfFile(call.client, name)
}

// sound says that the record was checked and holds, and that its words are those
// that HELM judged. Only such a call may shape a rule or an answer.
func (e *entry) sound() bool {
	return e.record != nil && e.checked && e.Problem == "" && e.past != nil && e.Words == wordsProven
}

// entry gives a copy of one act.
func (f *feed) entry(epoch int64, id int) (entry, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if epoch != f.epoch || id < 1 || id > len(f.acts) {
		return entry{}, false
	}
	return *f.acts[id-1], true
}

// Batch is what the page gets: what is new since a revision.
type Batch struct {
	Epoch   int64   `json:"epoch"`
	Rev     uint64  `json:"rev"`
	Acts    []Act   `json:"acts"`
	Journal Journal `json:"journal"`
}

// since returns what changed after rev, and a channel that closes at the next
// change.
func (f *feed) since(epoch int64, rev uint64) (Batch, <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if epoch != f.epoch {
		rev = 0
	}
	batch := Batch{Epoch: f.epoch, Rev: f.rev, Acts: []Act{}, Journal: f.journal}
	if rev < f.rev {
		for _, e := range f.acts {
			if e.Rev > rev {
				batch.Acts = append(batch.Acts, e.Act)
			}
		}
	}
	if len(batch.Acts) > f.batch {
		slices.SortFunc(batch.Acts, func(a, b Act) int { return cmp.Compare(a.Rev, b.Rev) })
		batch.Acts = batch.Acts[:f.batch]
		batch.Rev = batch.Acts[f.batch-1].Rev
	}
	return batch, f.changed
}
