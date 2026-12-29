// quantum_posture: these tests exercise rules signed with the classical Ed25519
// workstation seed; no post-quantum primitive is involved.

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// A person changes the rules they have read, or none.
func TestRulesChangeOnlyFromWhatWasSeen(t *testing.T) {
	env := newRulesEnv(t, "")
	never, ask := env.rule(t, neverPushMain), env.rule(t, askDeploy)
	first, err := env.desk.TurnOn(never, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() (RuleState, error){
		"on":      func() (RuleState, error) { return env.desk.TurnOn(ask, "", "") },
		"off":     func() (RuleState, error) { return env.desk.TurnOff(never.ID, "sha256:other") },
		"all off": func() (RuleState, error) { return env.desk.TurnAllOff("") },
		"last on": func() (RuleState, error) { return env.desk.TurnLastOn("") },
	} {
		if _, err := change(); !errors.Is(err, errRulesMoved) {
			t.Errorf("%s from rules nobody has seen: %v", name, err)
		}
	}
	if state, err := env.desk.Rules(); err != nil || state.RuleSetSHA256 != first.RuleSetSHA256 || state.Seq != 1 {
		t.Fatalf("the rules changed: %+v, %v", state, err)
	}

	// Of two changes from the same rules one is made.
	failures := make([]error, 6)
	var done sync.WaitGroup
	for i := range failures {
		done.Go(func() { _, failures[i] = env.desk.TurnOn(ask, "", first.RuleSetSHA256) })
	}
	done.Wait()
	made := 0
	for _, err := range failures {
		if err == nil {
			made++
		} else if !errors.Is(err, errRulesMoved) {
			t.Error(err)
		}
	}
	state, err := env.desk.Rules()
	if made != 1 || err != nil || state.Seq != 2 || len(state.Rules) != 2 {
		t.Fatalf("%d of the changes were made, now %+v, %v", made, state, err)
	}

	// A rule takes the place of one that is on, and of no other.
	wider := ask
	wider.ID, wider.Except = "rule_00000000000000aa", []callrules.Except{{Workspace: "/repo", Program: "vercel", Args: []string{"--prod"}}}
	if _, err := env.desk.TurnOn(wider, "rule_00000000000000bb", state.RuleSetSHA256); err == nil {
		t.Error("a rule took the place of one that is not on")
	}
	if state, err = env.desk.TurnOn(wider, ask.ID, state.RuleSetSHA256); err != nil || len(state.Rules) != 2 || state.Rules[0].ID != never.ID || state.Rules[1].ID != wider.ID {
		t.Errorf("after the change: %+v, %v", state, err)
	}
}

func TestNamedFindsRulesThatAreOff(t *testing.T) {
	env := newRulesEnv(t, "")
	if rules, err := env.desk.Named([]string{"rule_0"}); err != nil || len(rules) != 0 {
		t.Fatalf("before any rule: %+v, %v", rules, err)
	}
	never, ask := env.on(t, neverPushMain), env.on(t, askDeploy)
	if _, err := env.desk.TurnOff(never, env.seen(t)); err != nil {
		t.Fatal(err)
	}
	// A set that another key signed is no source of a rule.
	foreign := env.rule(t, allowNodeProf)
	envelope, _, err := callrules.SealRuleSet(bytes.Repeat([]byte{7}, ed25519.SeedSize), callrules.RuleSet{Seq: 9, ChangedAt: "2030-01-02T03:04:05Z", Rules: []callrules.Rule{foreign}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.dataDir, "rules", "set-9.json"), envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := env.desk.Named([]string{ask, foreign.ID, never})
	if err != nil || len(rules) != 2 || rules[0].ID != ask || rules[1].ID != never || rules[1].Sentence() != env.rule(t, neverPushMain).Sentence() {
		t.Fatalf("found %+v, %v", rules, err)
	}
}

// The judge for the console has the rules it was given and no others.
func TestJudgeHasOnlyTheRulesItIsGiven(t *testing.T) {
	env := newRulesEnv(t, "")
	env.on(t, neverPushMain)
	call := AskedCall{Client: "claude-code", Session: "s-1", Workspace: "/repo", Tool: "Bash", Input: map[string]any{"command": "git push origin main && deploy production"}}
	outcome := func(rules ...callrules.Rule) CallJudgement {
		t.Helper()
		judge, err := env.desk.Judge(rules)
		if err != nil {
			t.Fatal(err)
		}
		first, err := judge(call)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := judge(call); err != nil || again.Outcome != first.Outcome || !slices.Equal(again.Rules, first.Rules) {
			t.Fatalf("the second judgement is %+v, %v; the first %+v", again, err, first)
		}
		return first
	}
	never, ask := env.rule(t, neverPushMain), env.rule(t, askDeploy)
	if got := outcome(); got.Outcome != workstation.CallNoRule || len(got.Rules) != 0 {
		t.Errorf("without a rule: %+v", got)
	}
	if got := outcome(ask); got.Outcome != workstation.CallWaiting || got.ReasonCode != "RULE_ASK" || got.Possible || !slices.Equal(got.Rules, []string{ask.ID}) {
		t.Errorf("with the ask rule: %+v", got)
	}
	got := outcome(ask, never)
	if got.Outcome != workstation.CallDenied || got.ReasonCode != "RULE_NEVER" || got.Possible || !slices.Equal(got.Rules, []string{never.ID}) {
		t.Errorf("with both: %+v", got)
	}
	engine, err := callrules.Compile([]callrules.Rule{ask, never})
	if err != nil {
		t.Fatal(err)
	}
	if hits, err := engine.Evaluate(got.Facts); err != nil || len(hits.Never) != 1 || len(hits.Ask) != 1 {
		t.Errorf("the facts of the call give %+v, %v", hits, err)
	}
	call.Input = map[string]any{"command": `git push origin "$B"`}
	if got := outcome(never); got.ReasonCode != "RULE_NEVER" || !got.Possible {
		t.Errorf("a branch that is computed: %+v", got)
	}
	// A call that no rule can change has facts too.
	call.Input = map[string]any{"command": "cat " + filepath.Join(env.dataDir, "rules", "current.json")}
	if got := outcome(never); got.Outcome != workstation.CallDenied || got.Facts == nil || len(got.Rules) != 0 {
		t.Errorf("a call to the rules themselves: %+v", got)
	}
	if _, err := env.desk.Judge([]callrules.Rule{{ID: "rule_x", Kind: "sometimes"}}); err == nil {
		t.Error("a judge was made of a rule that is none")
	}
}

// The console asks about thousands of calls in one request.
func TestJudgeIsFast(t *testing.T) {
	if testing.Short() {
		t.Skip("judges thousands of calls")
	}
	env := newRulesEnv(t, "")
	judge, err := env.desk.Judge([]callrules.Rule{env.rule(t, neverPushMain), env.rule(t, askDeploy)})
	if err != nil {
		t.Fatal(err)
	}
	var calls []AskedCall
	for raw := range trialCalls(manyCalls) {
		var payload preToolPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, AskedCall{"claude-code", payload.SessionID, payload.CWD, payload.ToolName, payload.ToolInput})
	}
	start, stopped := time.Now(), 0
	for _, call := range calls {
		got, err := judge(call)
		if err != nil {
			t.Fatal(err)
		}
		if got.ReasonCode == "RULE_NEVER" {
			stopped++
		}
	}
	if took := time.Since(start); stopped != manyCalls/5 || took > manyCallsTake {
		t.Fatalf("%d of %d calls stopped, in %s", stopped, manyCalls, took)
	}
}

// The console shows how every record of a call that waited stands.
func TestWatchWaitingFollowsEveryRecordOfACall(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	ask := env.on(t, askDeploy)
	call := func(command string) string {
		t.Helper()
		got, _ := env.shell(t, command)
		return got.CallID
	}
	answer := func(command, callID string, yes bool) {
		t.Helper()
		waiting, err := env.desk.Waiting()
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(waiting, func(w WaitingCall) bool { return w.Input["command"] == command })
		if i < 0 {
			t.Fatalf("%s does not wait: %+v", command, waiting)
		}
		if _, _, err := env.desk.Answer(callID, waiting[i].QuestionID, yes); err != nil {
			t.Fatal(err)
		}
	}
	watch := env.desk.WatchWaiting()
	expect := func(step string, want map[string]WaitState) {
		t.Helper()
		// One that has just been made reads the same from the files.
		for name, look := range map[string]func() (map[string]WaitState, error){"following": watch, "new": env.desk.WatchWaiting()} {
			got, err := look()
			if err != nil || len(got) != len(want) {
				t.Fatalf("%s, %s: %+v, %v; want %+v", step, name, got, err, want)
			}
			for id, state := range want {
				if got[id].Wait != state.Wait || !got[id].Until.Equal(state.Until) {
					t.Errorf("%s, %s: %s is %+v, want %+v", step, name, id, got[id], state)
				}
			}
		}
	}
	open, used, late := WaitState{Wait: WaitOpen}, WaitState{Wait: WaitUsed}, WaitState{Wait: WaitLate}
	expect("nothing asked", nil)

	first, second := call("deploy production"), call("deploy production")
	other := call("deploy production --now")
	expect("asked twice", map[string]WaitState{first: open, second: open, other: open})

	answer("deploy production", first, true) // from the older record
	answer("deploy production --now", other, false)
	yes, no := WaitState{Wait: WaitYes, Until: hookNow().Add(15 * time.Minute)}, WaitState{Wait: WaitNo, Until: hookNow().Add(24 * time.Hour)}
	expect("answered", map[string]WaitState{first: yes, second: yes, other: no})

	if got, _ := env.shell(t, "deploy production"); got.Outcome != workstation.CallAllowed {
		t.Fatalf("recorded %+v", got)
	}
	expect("used", map[string]WaitState{first: used, second: used, other: no})

	third := call("deploy production")
	expect("asked again", map[string]WaitState{first: used, second: used, other: no, third: open})
	answer("deploy production", third, true)
	hookNow = func() time.Time { return time.Unix(15*60, 0).UTC() }
	expect("the yes has ended", map[string]WaitState{first: used, second: used, other: no, third: late})

	answer("deploy production --now", other, true)
	expect("a yes after the no", map[string]WaitState{first: used, second: used, other: {Wait: WaitYes, Until: hookNow().Add(15 * time.Minute)}, third: late})
	if _, err := env.desk.TurnOff(ask, env.seen(t)); err != nil {
		t.Fatal(err)
	}
	expect("the rule that asked is off", map[string]WaitState{first: used, second: used, other: late, third: late})
}

// A no that a person gives late in the day still holds for a day, and as long as
// it holds they can take it back, also when the question is older than that.
func TestANoCanBeTakenBackAsLongAsItHolds(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy"}]}`)
	at := func(after time.Duration) { hookNow = func() time.Time { return time.Unix(0, 0).UTC().Add(after) } }
	waits := func() map[string]WaitingCall {
		t.Helper()
		list, err := env.desk.Waiting()
		if err != nil {
			t.Fatal(err)
		}
		calls := map[string]WaitingCall{}
		for _, w := range list {
			calls[w.CallIDs[0]] = w
		}
		return calls
	}
	at(0)
	said, _ := env.shell(t, "deploy one")
	silent, _ := env.shell(t, "deploy two")
	at(20 * time.Hour)
	if _, _, err := env.desk.Answer(said.CallID, waits()[said.CallID].QuestionID, false); err != nil {
		t.Fatal(err)
	}
	at(43 * time.Hour)
	env.shell(t, "deploy three") // a new question clears old ones away
	calls := waits()
	if _, open := calls[silent.CallID]; open || !calls[said.CallID].SaidNo {
		t.Fatalf("23 hours after the no these wait: %+v", calls)
	}
	env.on(t, neverPushMain) // and the no goes along with a change of the rules
	if _, _, err := env.desk.Answer(said.CallID, waits()[said.CallID].QuestionID, true); err != nil {
		t.Fatalf("a yes while the no holds: %v", err)
	}
	if got, _ := env.shell(t, "deploy one"); got.Outcome != workstation.CallAllowed {
		t.Fatalf("after the yes: %+v", got)
	}

	at(44 * time.Hour)
	late, _ := env.shell(t, "deploy four")
	if _, _, err := env.desk.Answer(late.CallID, waits()[late.CallID].QuestionID, false); err != nil {
		t.Fatal(err)
	}
	at(69 * time.Hour)
	if _, waits := waits()[late.CallID]; waits {
		t.Error("the no has ended, and the call still waits")
	}
}

// Turning a rule on or off loses no question and no answer to the calls that it
// is not about.
func TestAChangeOfRulesKeepsWhatWaits(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy"}]}`)
	call := func(command string) string {
		t.Helper()
		got, _ := env.shell(t, command)
		return got.CallID
	}
	answer := func(callID string, yes bool) {
		t.Helper()
		waiting, err := env.desk.Waiting()
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range waiting {
			if slices.Contains(w.CallIDs, callID) {
				if _, _, err := env.desk.Answer(callID, w.QuestionID, yes); err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatalf("%s does not wait: %+v", callID, waiting)
	}
	watch := env.desk.WatchWaiting()
	expect := func(step string, want map[string]string) {
		t.Helper()
		states, err := watch()
		got := map[string]string{}
		for id, state := range states {
			got[id] = state.Wait
		}
		if err != nil || !maps.Equal(got, want) {
			t.Fatalf("%s: %v, %v; want %v", step, got, err, want)
		}
	}
	yes, no, open, stopped := call("deploy one"), call("deploy two"), call("deploy three"), call("deploy four")
	answer(yes, true)
	answer(no, false)
	expect("before", map[string]string{yes: WaitYes, no: WaitNo, open: WaitOpen, stopped: WaitOpen})

	env.on(t, neverPushMain)
	expect("a rule about other calls", map[string]string{yes: WaitYes, no: WaitNo, open: WaitOpen, stopped: WaitOpen})
	if got, _ := env.shell(t, "deploy two"); got.Outcome != workstation.CallDenied || got.ReasonCode != "RULE_ASK" {
		t.Errorf("the no is forgotten: %+v", got)
	}

	never := env.on(t, `{"kind":"never","words":"","any":[{"program":"deploy","args_any":["four","two"]}]}`)
	expect("a rule that forbids two of them", map[string]string{yes: WaitYes, no: WaitNo, open: WaitOpen})
	if _, err := env.desk.TurnOff(never, env.seen(t)); err != nil {
		t.Fatal(err)
	}
	expect("and off again", map[string]string{yes: WaitYes, no: WaitNo, open: WaitOpen})

	answer(open, true)
	for _, command := range []string{"deploy one", "deploy three"} {
		if got, _ := env.shell(t, command); got.Outcome != workstation.CallAllowed {
			t.Errorf("%s: the yes is forgotten: %+v", command, got)
		}
	}
	expect("used", map[string]string{yes: WaitUsed, no: WaitNo, open: WaitUsed})
	hookNow = func() time.Time { return time.Unix(3*24*60*60, 0).UTC() }
	expect("days later", map[string]string{yes: WaitUsed, no: WaitNo, open: WaitUsed})
	if err := verifyCallsWhole(t, env); err != nil {
		t.Error(err)
	}
}
