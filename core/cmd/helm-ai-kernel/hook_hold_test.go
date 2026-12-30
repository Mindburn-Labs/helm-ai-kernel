package main

// quantum_posture: these tests sign approvals with classical Ed25519 only.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// With the console open the hook holds a waiting call, so that the person's
// answer reaches the agent without a repeat.
func TestHookHoldsACallForThePerson(t *testing.T) {
	const command = "deploy production"
	setup := func(t *testing.T) (rulesEnv, string) {
		env := newRulesEnv(t, "")
		ask := env.on(t, askDeploy)
		if err := env.desk.Watched(); err != nil {
			t.Fatal(err)
		}
		return env, ask
	}
	// during runs once the call waits.
	during := func(t *testing.T, env rulesEnv, act func(WaitingCall)) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 400 {
				if waiting, err := env.desk.Waiting(); err == nil && len(waiting) == 1 {
					act(waiting[0])
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Error("the call never waited")
		}()
		t.Cleanup(func() { <-done })
	}
	answer := func(t *testing.T, env rulesEnv, yes bool) {
		during(t, env, func(call WaitingCall) {
			if call.HeldUntil.IsZero() {
				t.Error("the call does not say that the hook holds it")
			}
			if _, _, err := env.desk.Answer(call.CallIDs[0], call.QuestionID, yes); err != nil {
				t.Error(err)
			}
		})
	}
	outcomes := func(t *testing.T, env rulesEnv) (all []string) {
		for _, record := range callRecords(t, env.hookBypassEnv) {
			all = append(all, record.Binding.Outcome)
		}
		return all
	}

	// oneCall checks that everything the journal says of the held call stands
	// under one identifier, and that the journal's own summary counts one call
	// with its final outcome.
	oneCall := func(t *testing.T, env rulesEnv, final string) string {
		records := callRecords(t, env.hookBypassEnv)
		if len(records) != 2 || records[0].Binding.CallID != records[1].Binding.CallID {
			t.Errorf("one held call is recorded as %s", callsOf(records))
		}
		var stdout, stderr bytes.Buffer
		code := runWorkstationCmd([]string{"verify-calls", "--json", "--data-dir", env.dataDir}, &stdout, &stderr)
		var answer struct {
			Summary workstation.CallChainSummary `json:"summary"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil || code != 0 {
			t.Fatalf("verify-calls: code %d, %v: %s%s", code, err, stdout.String(), stderr.String())
		}
		if got := answer.Summary; got.Calls != 1 || len(got.Outcomes) != 1 || got.Outcomes[final] != 1 {
			t.Errorf("verify-calls counts %d calls %v, want one %s", got.Calls, got.Outcomes, final)
		}
		return records[len(records)-1].Binding.CallID
	}

	t.Run("a yes lets it run", func(t *testing.T) {
		env, ask := setup(t)
		answer(t, env, true)
		got, _ := env.shell(t, command)
		want(t, got, workstation.CallAllowed, "", ask)
		if all := outcomes(t, env); strings.Join(all, " ") != "WAITING ALLOWED" || got.ApprovalID == "" {
			t.Fatalf("recorded %v, the last one as %+v", all, got)
		}
		id := oneCall(t, env, workstation.CallAllowed)
		// The yes was for this one call.
		if err := os.Remove(ruleStoreOf(t, env).approvals().watchedPath()); err != nil {
			t.Fatal(err)
		}
		if got, _ = env.shell(t, command); got.Outcome != workstation.CallWaiting {
			t.Fatalf("the yes was used twice: %+v", got)
		}
		if got.CallID == id {
			t.Errorf("the next call took the identifier %s of the one before", id)
		}
	})
	t.Run("a no stops it", func(t *testing.T) {
		env, ask := setup(t)
		answer(t, env, false)
		got, told := env.shell(t, command)
		want(t, got, workstation.CallDenied, "RULE_ASK", ask)
		if !strings.Contains(told, "said no") {
			t.Fatalf("the agent was told %q", told)
		}
		oneCall(t, env, workstation.CallDenied)
	})
	// The policy decides this one after the yes, so it writes receipts too.
	t.Run("the receipts of an answered call name it as its records do", func(t *testing.T) {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		ask := env.on(t, `{"kind":"ask","words":"ask me before curl","any":[{"program":"curl"}]}`)
		if err := env.desk.Watched(); err != nil {
			t.Fatal(err)
		}
		answer(t, env, true)
		got, _ := env.shell(t, "curl https://api.github.com/zen")
		want(t, got, workstation.CallAllowed, "", ask)
		id := oneCall(t, env, workstation.CallAllowed)
		paths := globReceipts(t, env.dataDir)
		if len(paths) == 0 || len(paths) != len(got.Decisions) {
			t.Fatalf("%d receipts on disk, %d in the record", len(paths), len(got.Decisions))
		}
		for _, path := range paths {
			receipt, err := workstation.LoadDecisionReceipt(path)
			if err != nil {
				t.Fatal(err)
			}
			if metadata := receipt.Request.Metadata; metadata["call_id"] != id || metadata["tool_input_sha256"] != got.InputSHA256 {
				t.Errorf("a receipt of call %s with input %s carries %v", id, got.InputSHA256, metadata)
			}
		}
	})
	// A yes is for the script as the person saw it. When that has changed, the
	// hook asks a second time in the name of the same call, and that question is
	// what the person sees, not the yes to the first one.
	t.Run("a script that changed is asked about again", func(t *testing.T) {
		env := newRulesEnv(t, "")
		env.on(t, `{"kind":"ask","words":"ask me before sh","any":[{"program":"sh"}]}`)
		if err := env.desk.Watched(); err != nil {
			t.Fatal(err)
		}
		work := t.TempDir()
		script := filepath.Join(work, "deploy.sh")
		putFile(t, script, "echo a\n")
		states := env.desk.WatchWaiting()
		state := func(id string) WaitState {
			all, err := states()
			if err != nil {
				t.Error(err)
			}
			return all[id]
		}
		during(t, env, func(first WaitingCall) {
			id := first.CallIDs[0]
			putFile(t, script, "echo b\n")
			if _, _, err := env.desk.Answer(id, first.QuestionID, true); err != nil {
				t.Error(err)
			}
			for range 400 {
				waiting, err := env.desk.Waiting()
				if err != nil || len(waiting) != 1 || waiting[0].QuestionID == first.QuestionID {
					time.Sleep(5 * time.Millisecond)
					continue
				}
				second := waiting[0]
				if second.CallIDs[0] != id {
					t.Errorf("the second question is about %s, the first about %s", second.CallIDs[0], id)
				}
				if got := state(id); got.Wait != WaitOpen || got.Question != second.QuestionID || got.Held.IsZero() || !got.Until.IsZero() {
					t.Errorf("the second question stands as %+v, want it open", got)
				}
				if _, _, err := env.desk.Answer(id, second.QuestionID, true); err != nil {
					t.Error(err)
				}
				return
			}
			t.Error("the hook did not ask again")
		})
		payload := strings.Replace(hookCallJSON(t, "Bash", map[string]any{"command": "sh deploy.sh"}), "/repo", work, 1)
		got, told := env.call(t, payload)
		if got.Outcome != workstation.CallAllowed {
			t.Fatalf("recorded %+v: %s", got, told)
		}
		// The yes to the first question still holds and is for nothing any more.
		if got := state(got.CallID); got.Wait != WaitUsed {
			t.Errorf("the call that ran stands as %+v, want %s", got, WaitUsed)
		}
	})
	t.Run("a rule that forbids it is obeyed", func(t *testing.T) {
		env, _ := setup(t)
		during(t, env, func(WaitingCall) {
			env.on(t, `{"kind":"never","words":"never deploy","any":[{"program":"deploy"}]}`)
		})
		if got, _ := env.shell(t, command); got.Outcome != workstation.CallDenied || got.ReasonCode != "RULE_NEVER" {
			t.Fatalf("recorded %+v", got)
		}
	})
	t.Run("without an answer the agent goes on", func(t *testing.T) {
		held := hookHold
		hookHold = 500 * time.Millisecond
		defer func() { hookHold = held }()
		env, _ := setup(t)
		start := time.Now()
		got, _ := env.shell(t, command)
		if took := time.Since(start); got.Outcome != workstation.CallWaiting || took < 300*time.Millisecond {
			t.Fatalf("recorded %+v after %s", got, took)
		}
		if all := outcomes(t, env); len(all) != 1 {
			t.Fatalf("recorded %v", all)
		}
	})
	t.Run("without the console it is not held", func(t *testing.T) {
		env := newRulesEnv(t, "")
		env.on(t, askDeploy)
		if got, _ := env.shell(t, command); got.Outcome != workstation.CallWaiting {
			t.Fatalf("recorded %+v", got)
		}
		waiting, err := env.desk.Waiting()
		if err != nil || len(waiting) != 1 || !waiting[0].HeldUntil.IsZero() {
			t.Fatalf("waiting %+v, %v", waiting, err)
		}
		// One look at the console counts for a short time only.
		approvals := ruleStoreOf(t, env).approvals()
		if err := approvals.watch(time.Now().Add(-watchedFor)); err != nil {
			t.Fatal(err)
		}
		if approvals.watched(time.Now()) {
			t.Fatal("an old look at the console still holds calls")
		}
	})
}

// The installed hook may hold a call longer than the hook's own deadline, never
// longer than the client waits for it.
func TestHookHoldFitsTheClientsTimeout(t *testing.T) {
	if whole := setupHookHold + hookDeadline + hookReceiptGrace; whole >= setupHookTimeout {
		t.Errorf("a held call can take %s, and the client stops waiting after %s", whole, setupHookTimeout)
	}
	if hookHold >= hookDeadline {
		t.Errorf("without --hold a call is held for %s, and the hook refuses it after %s", hookHold, hookDeadline)
	}
	hold, deadline := hookHold, hookDeadline
	hookHold, hookDeadline = 100*time.Millisecond, 600*time.Millisecond
	defer func() { hookHold, hookDeadline = hold, deadline }()
	env := newRulesEnv(t, "")
	env.on(t, askDeploy)
	if err := env.desk.Watched(); err != nil {
		t.Fatal(err)
	}
	payload := hookCallJSON(t, "Bash", map[string]any{"command": "deploy production"})
	start := time.Now()
	code, _, told := hookCallRaw(t, env.hookBypassEnv, payload, "--explicit-allow", "--hold", "1200ms")
	if took := time.Since(start); code != 2 || took < time.Second || !strings.Contains(told, "waits for a person") {
		t.Fatalf("the hook answered %d after %s: %s", code, took, told)
	}
}

func ruleStoreOf(t *testing.T, env rulesEnv) ruleStore {
	t.Helper()
	store, _, err := openRuleStore(env.desk.hookOptions())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// callsOf names each record by its outcome and the call it says it is of.
func callsOf(records []*workstation.CallRecord) string {
	var all []string
	for _, record := range records {
		all = append(all, record.Binding.Outcome+" "+record.Binding.CallID)
	}
	return strings.Join(all, ", ")
}

// TestTheLaterOfTwoAnswersToACallIsShown: a call that was asked about twice can
// have two answers that both hold. The later one is shown, whichever file of the
// two is read first.
func TestTheLaterOfTwoAnswersToACallIsShown(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	key := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	const id = "hookcall_11111111111111111111111111111111"
	digest := func(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }
	now := time.Now().UTC()
	for _, files := range [][]string{{"a", "b"}, {"b", "a"}} {
		store := approvalStore{dir: filepath.Join(t.TempDir(), "approvals"), key: key}
		unlock, err := store.lock()
		if err != nil {
			t.Fatal(err)
		}
		unlock()
		var last time.Time
		for i, content := range files {
			last = now.Add(time.Duration(i-5) * time.Minute)
			if err := store.keepAnswer(seed, callrules.Approval{
				ApprovalVersion: callrules.ApprovalVersion, ApprovalID: fmt.Sprintf("approval_%032x", i+1), Answer: callrules.AnswerYes, CallIDs: []string{id},
				Request: callrules.Request{Client: "claude-code", SessionID: "s", Workspace: "/w", Tool: "Bash", InputSHA256: digest("1"),
					RuleSetSHA256: digest("2"), AskRules: "rule_3333333333333333", FilesSHA256: digest(content)},
				AnsweredAt: last.Format(time.RFC3339Nano), ExpiresAt: last.Add(yesHolds).Format(time.RFC3339Nano),
			}); err != nil {
				t.Fatal(err)
			}
		}
		states, err := store.states(now, digest("2"), map[string]endedAnswer{})
		if err != nil {
			t.Fatal(err)
		}
		if got := states[id]; got.Wait != callrules.AnswerYes || !got.At.Equal(last) || !got.Until.Equal(last.Add(yesHolds)) {
			t.Errorf("answered with the files %v the call stands as %+v, want the answer of %s", files, got, last)
		}
	}
}
