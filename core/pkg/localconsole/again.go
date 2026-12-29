package localconsole

import (
	"cmp"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// A person who is asked the same twenty times stops reading. So a call that
// waits says how often they said yes to the same before, or that it is the
// first of its kind, and after a few yes the console offers an exception to the
// rule that asks. The signed records say what the person answered.

// Before is what the person answered to calls like this one.
type Before struct {
	Yes   int      `json:"yes"`             // how often they said yes to the same, and it ran
	Last  int64    `json:"last,omitzero"`   // when they last said so, in milliseconds
	No    bool     `json:"no,omitzero"`     // they once said no to a call like it
	NoToo bool     `json:"no_too,omitzero"` // they once said no to another call of the same program under this rule
	First bool     `json:"first"`           // they answered this rule before, and never for such a call
	New   []string `json:"new,omitzero"`    // the words of it that no such call had
	Offer bool     `json:"offer,omitzero"`  // often enough to stop asking
	Kind  string   `json:"kind,omitzero"`   // the command that this call and those yes have in common
}

// enoughYes is how many yes to the same, the present one included, make the
// console offer to stop asking.
const enoughYes = 3

// pastYes bounds how many answers are looked at, newest first.
const pastYes = 500

// habits knows of each call that an ask rule was about which exception to the
// rule would have let it through.
type habits struct {
	rules Rules

	mu    sync.Mutex
	epoch int64
	made  map[int]habit
}

type habit struct {
	rule   callrules.Rule
	except callrules.Except
	ok     bool
}

// asked reports whether an ask rule alone decided on the call: it waits, or it
// ran with a yes.
func asked(e *entry) bool {
	return e.sound() && len(e.record.Rules) == 1 &&
		(e.Outcome == outcomeWaiting || e.Outcome == workstation.CallAllowed && e.record.ApprovalID != "")
}

func ranWithYes(e *entry) bool { return asked(e) && e.Outcome == workstation.CallAllowed }

// saidYes also counts a yes that the agent did not use yet.
func saidYes(e *entry) bool { return ranWithYes(e) || e.Wait == WaitYes && asked(e) }

// saidNo reports whether the person refused the call that a rule asked about.
func saidNo(e *entry) bool {
	return e.sound() && len(e.record.Rules) == 1 && (e.Wait == WaitNo || e.Outcome == workstation.CallDenied && e.record.ApprovalID != "")
}

// of gives the habits of these calls. A call that can have no exception has
// none that is ok.
func (h *habits) of(epoch int64, calls []entry) []habit {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.made == nil || h.epoch != epoch {
		h.epoch, h.made = epoch, map[int]habit{}
	}
	var judge func(Call) (Judgement, error)
	found := make([]habit, len(calls))
	for i := range calls {
		e := &calls[i]
		made, known := h.made[e.ID]
		if !known {
			if judge == nil {
				var err error
				if judge, err = h.rules.Judge(nil); err != nil {
					return found
				}
			}
			call := callOf(e)
			input, whole := e.past.fullInput()
			call.Input = input
			if named := h.rules.Named(e.record.Rules); whole && len(named) == 1 {
				if judged, err := judge(call); err == nil && judged.Facts != nil {
					made.rule = named[0]
					made.except, made.ok = callrules.ExceptionOf(named[0], judged.Facts)
				}
			}
			h.made[e.ID] = made
		}
		found[i] = made
	}
	return found
}

// compare says what the person answered before to calls like e, and joins the
// exceptions of those calls with its own. past is newest first.
func compare(e *entry, own habit, past []entry, made []habit) (Before, callrules.Except) {
	before, except := Before{}, own.except
	others, counted := 0, map[string]bool{}
	var refused []callrules.Except
	words := map[string]bool{}
	for i := range past {
		other := &past[i]
		answer := cmp.Or(other.record.ApprovalID, other.record.CallID)
		if other.ID == e.ID || other.record.Rules[0] != e.record.Rules[0] || counted[answer] {
			continue
		}
		counted[answer] = true
		if saidNo(other) {
			if made[i].ok {
				refused = append(refused, made[i].except)
			}
			continue
		}
		if !made[i].ok {
			others++
			continue
		}
		if own.ok {
			if joined, ok := except.Join(made[i].except); ok {
				except = joined
				before.Yes++
				before.Last = max(before.Last, cmp.Or(other.Answered, other.At))
				continue
			}
		}
		others++
		words[made[i].except.Program] = true
		for _, arg := range made[i].except.Args {
			words[arg] = true
		}
	}
	if before.Yes > 0 {
		before.Kind = strings.Join(append([]string{except.Workspace, except.Program}, except.Args...), " ")
	}
	// What the person once refused is never let through with the rest.
	before.No = slices.ContainsFunc(refused, func(no callrules.Except) bool {
		joined, ok := except.Join(no)
		return ok && reflect.DeepEqual(joined, except)
	})
	before.NoToo = own.ok && slices.ContainsFunc(refused, func(no callrules.Except) bool { return no.Program == own.except.Program })
	before.First = before.Yes == 0 && others > 0
	if before.First && own.ok {
		for _, word := range slices.Concat([]string{own.except.Program}, own.except.Args) {
			if !words[word] && !slices.Contains(before.New, word) {
				before.New = append(before.New, word)
			}
		}
	}
	return before, except
}

// answersSoFar are copies of the calls that the person answered, newest first.
// The caller holds mu.
func (f *feed) answersSoFar() []entry {
	var past []entry
	for _, e := range slices.Backward(f.acts) {
		if len(past) == pastYes {
			break
		}
		if saidYes(e) || saidNo(e) {
			past = append(past, *e)
		}
	}
	return past
}

// before looks at one act: what the person answered to such calls, and the rule
// that would no longer ask about them.
func (s *Server) before(epoch int64, id int) (Before, callrules.Rule, bool) {
	found, ok := s.feed.entry(epoch, id)
	if !ok || s.feed.habits == nil || !asked(&found) {
		return Before{}, callrules.Rule{}, false
	}
	s.feed.mu.Lock()
	past := s.feed.answersSoFar()
	s.feed.mu.Unlock()
	own := s.feed.habits.of(epoch, []entry{found})[0]
	before, except := compare(&found, own, past, s.feed.habits.of(epoch, past))
	if !own.ok {
		return before, callrules.Rule{}, true
	}
	rule := own.offer(&found, &before, except)
	return before, rule, true
}

// offer says whether the person said yes often enough to stop asking, and gives
// the rule that would no longer ask.
func (h habit) offer(e *entry, before *Before, except callrules.Except) callrules.Rule {
	yes := before.Yes
	if saidYes(e) {
		yes++
	}
	if yes < enoughYes || before.No {
		return callrules.Rule{}
	}
	rule := h.rule
	rule.Except = append(slices.Clone(rule.Except), except)
	rule, err := named(rule)
	before.Offer = err == nil
	return rule
}

// compareWaiting brings what the page shows of the open calls up to date.
func (f *feed) compareWaiting() {
	f.mu.Lock()
	if f.habits == nil || f.rev == f.lastHabits {
		f.mu.Unlock()
		return
	}
	epoch := f.epoch
	var open []entry
	for _, e := range f.acts {
		if e.Wait == WaitOpen && asked(e) {
			open = append(open, *e)
		}
	}
	var past []entry
	if len(open) > 0 {
		past = f.answersSoFar()
	}
	f.lastHabits = f.rev
	f.mu.Unlock()
	if len(open) == 0 {
		return
	}
	made, own := f.habits.of(epoch, past), f.habits.of(epoch, open)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.epoch != epoch {
		return
	}
	changed := false
	for i := range open {
		before, except := compare(&open[i], own[i], past, made)
		if own[i].ok {
			own[i].offer(&open[i], &before, except)
		}
		act := f.acts[open[i].ID-1]
		if had := act.Before; had != nil && had.Yes == before.Yes && had.First == before.First && had.Offer == before.Offer && had.No == before.No && had.NoToo == before.NoToo && had.Kind == before.Kind {
			continue
		}
		f.rev++
		act.Before, act.Rev, changed = &before, f.rev, true
	}
	if changed {
		f.lastHabits = f.rev
		f.announce()
	}
}

// handleStopAsking drafts the rule of an act anew with an exception for calls
// like it. Turning it on is another step, as for every rule.
func (s *Server) handleStopAsking(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Epoch int64 `json:"epoch"`
		Act   int   `json:"act"`
	}
	if !readBody(w, r, &body) {
		return
	}
	before, rule, ok := s.before(body.Epoch, body.Act)
	if !ok || !before.Offer {
		refuse(w, http.StatusConflict, "no_offer", "There is nothing here that the Kernel can stop asking about.")
		return
	}
	found, _ := s.feed.entry(body.Epoch, body.Act)
	instead := found.record.Rules[0]
	on, _, err := s.opts.Rules.On()
	if err != nil || !slices.ContainsFunc(on, func(r callrules.Rule) bool { return r.ID == instead }) {
		refuse(w, http.StatusConflict, "not_on", "The rule that asked is not on any more.")
		return
	}
	judged := s.judge(rule, instead, s.tried(r.Context()))
	judged.KindGiven = true
	reply(w, judged)
}
