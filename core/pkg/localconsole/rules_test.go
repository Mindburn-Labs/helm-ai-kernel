package localconsole

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// heldRules stands for the hook. It reads a command as the hook does and keeps
// the rules in memory.
type heldRules struct {
	mu       sync.Mutex
	rules    []callrules.Rule
	changes  int
	problem  error
	judged   []callrules.Rule // the rules of the last judgement
	waits    map[string]WaitState
	answered map[string]bool
}

func (h *heldRules) digest() string {
	if h.changes == 0 {
		return ""
	}
	return "set-" + strconv.Itoa(h.changes)
}

func (h *heldRules) On() ([]callrules.Rule, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.rules), h.digest(), h.problem
}

func (h *heldRules) Named(ids []string) (found []callrules.Rule) {
	rules, _, _ := h.On()
	for _, rule := range rules {
		if slices.Contains(ids, rule.ID) {
			found = append(found, rule)
		}
	}
	return found
}

func (h *heldRules) Judge(rules []callrules.Rule) (func(Call) (Judgement, error), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if rules != nil {
		h.judged = rules
	}
	return func(call Call) (Judgement, error) {
		command, _ := call.Input["command"].(string)
		seen := shellscan.ClassifyAt(command, call.Workspace).Seen
		judged := Judgement{workstation.CallAllowed, callrules.Read(callrules.Call{Tool: call.Tool, Workspace: call.Workspace, Shell: &seen})}
		if strings.Contains(command, "&&") {
			judged.Outcome = workstation.CallDenied // An allow rule is not enough for this one.
		}
		return judged, nil
	}, nil
}

func (h *heldRules) TurnLastOn(digest string) error {
	return h.change(digest, func() { h.problem = nil })
}

func (h *heldRules) change(digest string, edit func()) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if digest != h.digest() {
		return fmt.Errorf("on: %w", ErrRulesMoved)
	}
	edit()
	h.changes++
	return nil
}

func (h *heldRules) TurnOn(rule callrules.Rule, instead, digest string) error {
	return h.change(digest, func() {
		h.rules = append(slices.DeleteFunc(h.rules, func(r callrules.Rule) bool { return r.ID == instead }), rule)
	})
}

func (h *heldRules) TurnOff(id, digest string) error {
	return h.change(digest, func() {
		h.rules = slices.DeleteFunc(h.rules, func(r callrules.Rule) bool { return r.ID == id })
	})
}

func (h *heldRules) Waiting() (map[string]WaitState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return maps.Clone(h.waits), nil
}

func (h *heldRules) Watched() {}

func (h *heldRules) Answer(record workstation.CallBinding, question string, yes bool) (string, error) {
	id := record.CallID
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.answered == nil {
		h.answered = map[string]bool{}
	}
	if _, twice := h.answered[id]; twice {
		return "", errors.New("this call was answered")
	}
	if h.waits[id].Question != question {
		return "", ErrQuestionChanged
	}
	h.answered[id] = yes
	if state, waits := h.waits[id]; waits {
		if state.Wait = WaitNo; yes {
			state.Wait = WaitYes
		}
		h.waits[id] = state
	}
	return question, nil
}

// rulePage is the page's side of a console with rules.
type rulePage struct {
	t      *testing.T
	server *Server
	base   string
	key    string
}

func openRules(t *testing.T, g *ground, rules *heldRules) *rulePage {
	t.Helper()
	server, base := startConsole(t, g, func(o *Options) { o.Rules = rules })
	page := &rulePage{t: t, server: server, base: base, key: openDoor(t, server, base)}
	return page
}

// call sends a request as the page does and reads the answer into out.
func (p *rulePage) call(method, path string, body, out any) int {
	p.t.Helper()
	header := map[string]string{"Origin": p.base, "Sec-Fetch-Site": "same-origin", "Authorization": "Bearer " + p.key}
	text := ""
	if body != nil {
		header["Content-Type"] = "application/json"
		raw, err := json.Marshal(body)
		if err != nil {
			p.t.Fatal(err)
		}
		text = string(raw)
	}
	status, answer, _ := send(p.t, p.base, ask{method: method, path: path, body: text, header: header})
	if out != nil {
		if err := json.Unmarshal([]byte(answer), out); err != nil {
			p.t.Fatalf("%s %s: %d %s", method, path, status, answer)
		}
	}
	return status
}

// acts waits until the console has read n acts.
func (p *rulePage) acts(n int) (batch Batch) {
	p.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if p.call("GET", "/api/acts?rev=0", nil, &batch); len(batch.Acts) >= n {
			return batch
		}
	}
	p.t.Fatalf("only %d of %d acts came", len(batch.Acts), n)
	return batch
}

func (g *ground) record(n int, outcome, command string) {
	g.t.Helper()
	g.write(g.journal, g.seal(n, outcome, command))
}

func hitActs(judged Judged, changes bool) (ids []int) {
	for _, hit := range judged.Trial.Hits {
		if hit.Changes == changes {
			ids = append(ids, hit.Act)
		}
	}
	return ids
}

func TestARuleIsTriedOnTheRecordedCalls(t *testing.T) {
	g := newGround(t)
	for n, call := range []struct{ outcome, command string }{
		{workstation.CallNoRule, "git status"},
		{workstation.CallNoRule, "git push origin main"},
		{workstation.CallDenied, "git push --force origin main"},
		{workstation.CallNoRule, `bash -c "git push origin main"`},
	} {
		g.ask(n+1, call.command)
		g.record(n+1, call.outcome, call.command)
	}
	g.record(5, workstation.CallNoRule, "git push origin main") // its words are gone
	page := openRules(t, g, &heldRules{})
	page.acts(5)

	var judged Judged
	if status := page.call("POST", "/api/rules/draft", map[string]any{"words": "Never push to main"}, &judged); status != http.StatusOK {
		t.Fatalf("draft: %d %+v", status, judged)
	}
	if judged.Rule == nil || judged.Rule.Kind != callrules.Never || judged.Widens || !judged.KindGiven {
		t.Fatalf("the draft is %+v", judged)
	}
	if judged.Trial.Of != 4 || judged.Trial.Untried != 1 {
		t.Errorf("tried on %d, not on %d; want 4 and 1", judged.Trial.Of, judged.Trial.Untried)
	}
	if got := hitActs(judged, true); !slices.Equal(got, []int{4, 2}) {
		t.Errorf("the rule changes %v, want the two pushes that ran, newest first", got)
	}
	if got := hitActs(judged, false); !slices.Equal(got, []int{3}) {
		t.Errorf("without the rule too: %v, want the push that was stopped", got)
	}
	holds := map[string]bool{}
	for _, way := range judged.Around {
		holds[way.Call] = way.Holds
	}
	if !holds["bash -c 'git push main'"] || !holds["p=git; $p push main"] {
		t.Errorf("another way to the same command should be stopped: %v", holds)
	}
	for _, way := range judged.Around {
		if merge := way.Call == "gh pr merge 1"; way.Holds == merge || (len(way.Also) == 1) != merge {
			t.Errorf("%+v: only the merge on the host gets round the rule, and it is offered", way)
		}
	}
	wider := *judged.Rule
	wider.Any = append(slices.Clone(wider.Any), judged.Around[len(judged.Around)-1].Also...)
	var with Judged
	page.call("POST", "/api/rules/try", withID(t, wider), &with)
	if with.Rule == nil || slices.ContainsFunc(with.Around, func(way Way) bool { return !way.Holds || way.Also != nil }) {
		t.Errorf("with what is offered the rule is %+v, and next to it stands %+v", with.Rule, with.Around)
	}
	// A merge is no way around a rule that a merge does not break.
	for words, offered := range map[string]bool{"Ask me before any push": true, "Never force push": false, "Never delete a branch": false, "Never delete the staging branch": false, "Never delete files": false} {
		var next Judged
		page.call("POST", "/api/rules/draft", map[string]any{"words": words}, &next)
		if got := slices.ContainsFunc(next.Around, func(way Way) bool { return strings.Contains(way.Call, "merge") }); got != offered || next.Rule == nil {
			t.Errorf("%s: a merge is offered: %v, want %v; the rule is %+v", words, got, offered, next.Rule)
		}
	}
	// What HELM knows no command for is asked about, and no rule is shown.
	var asks Judged
	page.call("POST", "/api/rules/draft", map[string]any{"words": "Never delete our customers"}, &asks)
	if asks.Rule != nil || !strings.Contains(asks.Question, "customers") {
		t.Errorf("the draft is %+v", asks)
	}

	// The trial keeps what it has read, and must still see a call that came since.
	g.ask(6, "git push -v origin main")
	g.record(6, workstation.CallNoRule, "git push -v origin main")
	page.acts(6)
	page.call("POST", "/api/rules/try", judged.Rule, &judged)
	if got := hitActs(judged, true); !slices.Equal(got, []int{6, 4, 2}) {
		t.Errorf("after one more push the rule changes %v", got)
	}
	// Words can come to a call later than its record.
	g.ask(5, "git push origin main")
	for deadline := time.Now().Add(15 * time.Second); judged.Trial.Untried > 0 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		page.call("POST", "/api/rules/try", judged.Rule, &judged)
	}
	if got := hitActs(judged, true); !slices.Equal(got, []int{6, 5, 4, 2}) {
		t.Errorf("after the words came the rule changes %v", got)
	}
}

func TestNoQuoteOfARuleEndsAnother(t *testing.T) {
	for _, host := range []string{"a'b.example", `a"b.example`} {
		// The rules take no such host. The texts stay whole without that check too.
		if err := (callrules.Rule{ID: "rule_0000000000000000", Kind: callrules.Never, Any: []callrules.Match{{Hosts: []string{host}}}}).Validate(); err == nil {
			t.Errorf("%s was taken for a host", host)
		}
		want := waysOf(callrules.Match{Hosts: []string{"ab.example"}}, false)
		got := waysOf(callrules.Match{Hosts: []string{host}}, false)
		if !slices.EqualFunc(got, want, func(a, b way) bool { return a.text == b.text }) {
			t.Errorf("%s is written as %+v", host, got)
		}
	}
	for _, file := range []string{"~/a'b", `~/a"b`} {
		if ways := waysOf(callrules.Match{Paths: []string{file}}, false); ways != nil {
			t.Errorf("%s is written as %+v", file, ways)
		}
	}
}

func TestAWideningRuleSaysSoAndIsJudgedByTheHook(t *testing.T) {
	g, rules := newGround(t), &heldRules{}
	for n, command := range []string{"curl https://api.github.com/user", "curl https://api.github.com/user && rm -rf /", "curl https://api.github.com/a"} {
		g.ask(n+1, command)
		g.record(n+1, []string{workstation.CallDenied, workstation.CallDenied, workstation.CallAllowed}[n], command)
	}
	page := openRules(t, g, rules)
	page.acts(3)
	never := callrules.Rule{Kind: callrules.Never, Any: []callrules.Match{{Program: "rm"}}}
	var set struct{ Digest string }
	if status := page.call("POST", "/api/rules/on", map[string]any{"rule": withID(t, never), "digest": ""}, &set); status != http.StatusOK {
		t.Fatalf("turn on: %d", status)
	}
	var judged Judged
	page.call("POST", "/api/rules/draft", map[string]any{"words": "Let agents reach api.github.com with curl"}, &judged)
	if judged.Rule == nil || !judged.Widens {
		t.Fatalf("a rule that gives a right must say so: %+v", judged)
	}
	if got := hitActs(judged, true); !slices.Equal(got, []int{1}) {
		t.Errorf("it would let through %v, want only the call that nothing else stops", got)
	}
	if len(rules.judged) != 2 || rules.judged[0].Kind != callrules.Never || rules.judged[1].Kind != callrules.Allow {
		t.Errorf("the hook must judge with the rules that are on and the new one: %+v", rules.judged)
	}
}

func withID(t *testing.T, rule callrules.Rule) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(rule)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := callrules.ParseRule(raw)
	if err == nil {
		raw, err = json.Marshal(parsed)
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOnlyTheRuleThatThePersonSawIsTurnedOn(t *testing.T) {
	g, rules := newGround(t), &heldRules{}
	page := openRules(t, g, rules)
	rule := withID(t, callrules.Rule{Kind: callrules.Never, Any: []callrules.Match{{Program: "npm", ArgsAll: []string{"publish"}}}})
	var answer struct {
		Digest, Error string
		Rules         []ShownRule
	}
	if status := page.call("POST", "/api/rules/on", map[string]any{"rule": rule, "digest": ""}, &answer); status != http.StatusOK || len(answer.Rules) != 1 || len(answer.Rules[0].Meaning) == 0 {
		t.Fatalf("turn on: %d %+v", status, answer)
	}
	id, digest := answer.Rules[0].ID, answer.Digest
	for name, body := range map[string]any{
		"another set is on by now":     map[string]any{"rule": rule, "digest": "set-0"},
		"the rule says something else": map[string]any{"rule": json.RawMessage(strings.Replace(string(rule), "publish", "install", 1)), "digest": digest},
		"it matches everything":        map[string]any{"rule": map[string]any{"kind": "allow", "any": []any{map[string]any{}}}, "digest": digest},
		"a member nobody knows":        map[string]any{"rule": rule, "digest": digest, "force": true},
	} {
		if status := page.call("POST", "/api/rules/on", body, nil); status < 400 {
			t.Errorf("%s: %d, want a refusal", name, status)
		}
	}
	if on, _, _ := rules.On(); len(on) != 1 {
		t.Fatalf("a refused change changed the rules: %+v", on)
	}
	if status := page.call("POST", "/api/rules/off", map[string]any{"id": id, "digest": digest}, &answer); status != http.StatusOK || len(answer.Rules) != 0 {
		t.Errorf("turn off: %d %+v", status, answer)
	}
}

// When the hook cannot trust the rules, every page says so until the person
// puts them back.
func TestLostRulesArePutBackByThePerson(t *testing.T) {
	g, rules := newGround(t), &heldRules{problem: errors.New("changed outside HELM")}
	page := openRules(t, g, rules)
	lost := func() bool {
		var state struct{ Lost bool }
		page.call("GET", "/api/state", nil, &state)
		return state.Lost
	}
	var answer struct{ Digest, Problem string }
	if page.call("GET", "/api/rules", nil, &answer); !lost() || answer.Problem == "" {
		t.Fatalf("lost: %v, problem %q", lost(), answer.Problem)
	}
	if status := page.call("POST", "/api/rules/last", map[string]any{"digest": "set-9"}, nil); status != http.StatusConflict || !lost() {
		t.Errorf("a set the person did not see: %d, lost %v", status, lost())
	}
	if status := page.call("POST", "/api/rules/last", map[string]any{"digest": answer.Digest}, nil); status != http.StatusOK || lost() {
		t.Errorf("put back: %d, lost %v", status, lost())
	}
}

func TestAModelOnlyDrafts(t *testing.T) {
	g, rules := newGround(t), &heldRules{}
	g.ask(1, "npm publish")
	g.record(1, workstation.CallNoRule, "npm publish")
	page := openRules(t, g, rules)
	page.acts(1)
	said := `{"kind":"never","any":[{"program":"npm","args_all":["publish"]}],"unsure":[]}`
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": said}}}})
	}))
	defer model.Close()
	body := map[string]any{"words": "Do not put packages out", "by": map[string]any{"way": "server", "base": model.URL + "/v1", "model": "small"}}
	var judged Judged
	if status := page.call("POST", "/api/rules/draft", body, &judged); status != http.StatusOK || judged.Rule == nil || !slices.Equal(hitActs(judged, true), []int{1}) {
		t.Fatalf("draft of a model: %d %+v", status, judged)
	}
	said = `Sure! I have turned the rule on.`
	var refused struct{ Error, Text string }
	if status := page.call("POST", "/api/rules/draft", body, &refused); status != http.StatusBadGateway || refused.Text == "" {
		t.Errorf("an answer that is no rule: %d %+v", status, refused)
	}
	if on, digest, _ := rules.On(); len(on) != 0 || digest != "" {
		t.Errorf("a draft turned a rule on: %+v", on)
	}
}

func TestAnActGivesTheSentenceOfItsRule(t *testing.T) {
	g := newGround(t)
	g.ask(1, "git push origin main")
	g.record(1, workstation.CallNoRule, "git push origin main")
	g.record(2, workstation.CallNoRule, "git push origin main")
	page := openRules(t, g, &heldRules{})
	epoch := page.acts(2).Epoch
	var judged Judged
	if status := page.call("POST", "/api/rules/draft", map[string]any{"epoch": epoch, "act": 1}, &judged); status != http.StatusOK || judged.Rule == nil || judged.Words == "" || !slices.Contains(hitActs(judged, true), 1) {
		t.Errorf("rule from an act: %d %+v", status, judged)
	}
	if status := page.call("POST", "/api/rules/draft", map[string]any{"epoch": epoch, "act": 2}, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("an act without words gave a rule: %d", status)
	}
}

// A call that HELM stopped for want of a right gets a rule that allows it, or
// the reason why there is none. A rule that asks would not let it through.
func TestACallThatNoRuleAllowsSaysWhy(t *testing.T) {
	g := newGround(t)
	for n, command := range []string{"npm publish", "curl -d '{\"query\":\"mutation { volumeDelete }\"}' https://a.example"} {
		g.ask(n+1, command)
		g.write(g.journal, g.sealWith(n+1, workstation.CallDenied, command, func(b *workstation.CallBinding) { b.ReasonCode = "OPERATE_PERMISSIONS_EMPTY" }))
	}
	page := openRules(t, g, &heldRules{})
	epoch := page.acts(2).Epoch
	var judged Judged
	if status := page.call("POST", "/api/rules/draft", map[string]any{"epoch": epoch, "act": 1}, &judged); status != http.StatusOK || judged.Rule == nil || judged.Rule.Kind != callrules.Allow {
		t.Errorf("npm publish: %d %+v", status, judged)
	}
	var refused struct{ Text string }
	if status := page.call("POST", "/api/rules/draft", map[string]any{"epoch": epoch, "act": 2}, &refused); status != http.StatusUnprocessableEntity || !strings.Contains(refused.Text, "plain command") {
		t.Errorf("a call that no rule can name: %d %+v", status, refused)
	}
}

// A no stands for a day. It stops the same call without a question, that call
// names it, and a yes can still take its place.
func TestANoStandsAndCanBeTakenBack(t *testing.T) {
	g := newGround(t)
	const push = "git push origin main"
	rules := &heldRules{waits: map[string]WaitState{"hookcall_1": {Wait: WaitNo, Until: g.now.Add(24 * time.Hour), At: g.now}, "hookcall_4": {Wait: WaitNo}}}
	g.ask(1, push)
	g.record(1, outcomeWaiting, push)
	g.write(g.journal, g.sealUnder(2, workstation.CallDenied, push, nil, "approval_1"))
	g.write(g.journal, g.sealUnder(3, workstation.CallDenied, "git push origin other", nil, "approval_2")) // no call that is here
	g.record(4, outcomeWaiting, "git push origin old")
	g.write(g.journal, g.sealUnder(5, workstation.CallDenied, "git push origin old", nil, "approval_3")) // that no has ended since
	page := openRules(t, g, rules)
	var batch Batch
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if batch = page.acts(5); batch.Acts[4].Refused != 0 && batch.Journal.Checked {
			break
		}
	}
	if batch.Acts[1].Refused != 1 || batch.Acts[2].Refused != 0 || batch.Acts[4].Refused != 4 || batch.Acts[0].Until == 0 {
		t.Fatalf("the acts stand as %+v", batch.Acts)
	}
	if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": batch.Epoch, "act": 1, "yes": true}, nil); status != http.StatusConflict || len(rules.answered) != 0 {
		t.Fatalf("a yes that was begun before the no: %d, answered %v", status, rules.answered)
	}
	if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": batch.Epoch, "act": 1, "yes": true, "after_no": true}, nil); status != http.StatusOK || !rules.answered["hookcall_1"] {
		t.Fatalf("a yes after the no: %d, answered %v", status, rules.answered)
	}
	if act, _ := page.server.feed.entry(batch.Epoch, 1); act.Wait != WaitYes {
		t.Errorf("after the yes the act stands as %+v", act.Act)
	}
}

// The page says who let a call go: the person's yes, their rule or neither.
func TestACallThatWentThroughSaysWhoDecided(t *testing.T) {
	g := newGround(t)
	g.write(g.journal, g.sealUnder(1, workstation.CallAllowed, "git push", []string{"ask"}, "approval_1"))
	g.write(g.journal, g.sealUnder(2, workstation.CallAllowed, "git push", []string{"allow"}, ""))
	g.write(g.journal, g.sealUnder(3, workstation.CallDenied, "git push", nil, "approval_2"))
	acts := openRules(t, g, &heldRules{}).acts(3).Acts
	if !acts[0].Yes || acts[1].Yes || len(acts[1].Rules) != 1 || acts[2].Yes {
		t.Errorf("the acts stand as %+v", acts)
	}
}

func TestOnlyACallThatWaitsIsAnswered(t *testing.T) {
	g := newGround(t)
	push := map[string]any{"command": "git push origin main"}
	rules := &heldRules{waits: map[string]WaitState{
		"hookcall_1": {Wait: WaitOpen, Input: push}, "hookcall_3": {Wait: WaitYes, Until: g.now.Add(time.Hour)},
		"hookcall_5": {Wait: WaitOpen, Input: map[string]any{"command": "git status"}}, // not what the record is of
	}}
	for n, outcome := range []string{outcomeWaiting, workstation.CallNoRule, outcomeWaiting, outcomeWaiting, outcomeWaiting} {
		g.record(n+1, outcome, "git push origin main")
	}
	page := openRules(t, g, rules)
	var batch Batch
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if batch = page.acts(5); batch.Acts[0].Wait != "" && batch.Journal.Checked { // before that nobody can say yes
			break
		}
	}
	if act := batch.Acts[0]; act.Words != wordsProven || act.Object != "git push origin main" {
		t.Errorf("a call that waits is shown as %+v", act)
	}
	if act := batch.Acts[4]; act.Wait != WaitOpen || act.Words != "" || act.Object != "" {
		t.Errorf("a call that waits is shown with another call's words: %+v", act)
	}
	if batch.Acts[0].Wait != WaitOpen || batch.Acts[2].Wait != WaitYes || batch.Acts[2].Until == 0 || batch.Acts[3].Wait != "" {
		t.Fatalf("the acts wait as %+v", batch.Acts)
	}
	for act, want := range map[int]int{2: http.StatusConflict, 4: http.StatusConflict, 5: http.StatusConflict, 9: http.StatusConflict, 1: http.StatusOK} {
		if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": batch.Epoch, "act": act, "yes": true}, nil); status != want {
			t.Errorf("answer to act %d: %d, want %d", act, status, want)
		}
	}
	if !rules.answered["hookcall_1"] || len(rules.answered) != 1 {
		t.Errorf("answers given: %v", rules.answered)
	}
}

// A yes is for a record that was checked and holds: until then a line in the
// file is only what somebody wrote there.
func TestAYesNeedsACheckedRecord(t *testing.T) {
	g := newGround(t)
	push := map[string]any{"command": "git push origin main"}
	rules := &heldRules{waits: map[string]WaitState{"hookcall_1": {Wait: WaitOpen, Input: push}, "hookcall_2": {Wait: WaitOpen, Input: push}}}
	g.record(1, outcomeWaiting, "git push origin main")
	line := g.seal(2, outcomeWaiting, "git push origin main")
	line = badlySigned(line)
	g.write(g.journal, line)
	page := openRules(t, g, rules)
	var batch Batch
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if batch = page.acts(2); batch.Acts[1].Wait != "" && batch.Acts[1].Problem != "" {
			break
		}
	}
	if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": batch.Epoch, "act": 2, "yes": true}, nil); status != http.StatusConflict {
		t.Errorf("yes to a record with a broken signature: %d", status)
	}
	page.server.feed.mu.Lock()
	page.server.feed.acts[0].checked = false
	page.server.feed.mu.Unlock()
	if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": batch.Epoch, "act": 1, "yes": true}, nil); status != http.StatusConflict {
		t.Errorf("yes to a record that was not checked: %d", status)
	}
	if len(rules.answered) != 0 {
		t.Errorf("answers given: %v", rules.answered)
	}
}

func TestNoRuleRouteAnswersWithoutTheKey(t *testing.T) {
	server, base := startConsole(t, newGround(t), func(o *Options) { o.Rules = &heldRules{} })
	_ = server
	for _, route := range []string{"GET /api/rules", "GET /api/models", "POST /api/models/list", "POST /api/rules/draft", "POST /api/rules/try", "POST /api/rules/on", "POST /api/rules/off", "POST /api/acts/answer"} {
		method, path, _ := strings.Cut(route, " ")
		header := map[string]string{"Content-Type": "application/json", "Origin": base, "Sec-Fetch-Site": "same-origin"}
		if status, _, _ := send(t, base, ask{method: method, path: path, body: "{}", header: header}); status != http.StatusUnauthorized {
			t.Errorf("%s without the key: %d", route, status)
		}
		header["Authorization"], header["Origin"] = "Bearer x", "http://127.0.0.1:1"
		if status, _, _ := send(t, base, ask{method: method, path: path, body: "{}", header: header}); status != http.StatusForbidden {
			t.Errorf("%s from another page: %d", route, status)
		}
	}
}
