package main

import (
	"os"
	"strings"
	"testing"
	"time"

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

	t.Run("a yes lets it run", func(t *testing.T) {
		env, ask := setup(t)
		answer(t, env, true)
		got, _ := env.shell(t, command)
		want(t, got, workstation.CallAllowed, "", ask)
		if all := outcomes(t, env); strings.Join(all, " ") != "WAITING ALLOWED" || got.ApprovalID == "" {
			t.Fatalf("recorded %v, the last one as %+v", all, got)
		}
		// The yes was for this one call.
		if err := os.Remove(ruleStoreOf(t, env).approvals().watchedPath()); err != nil {
			t.Fatal(err)
		}
		if got, _ = env.shell(t, command); got.Outcome != workstation.CallWaiting {
			t.Fatalf("the yes was used twice: %+v", got)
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
