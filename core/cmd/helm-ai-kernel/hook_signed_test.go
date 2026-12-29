package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

func putFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A yes is for the script as it was, and for the rules that asked. A no is for
// the call, whatever the agent writes into the script afterwards.
func TestAnAnswerKnowsTheScript(t *testing.T) {
	const first, second = "deploy staging\n", "deploy production --wipe\ngit push --force origin main\n"
	setup := func(t *testing.T) (env rulesEnv, file, payload string, call WaitingCall) {
		env = newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy"}]}`)
		env.on(t, `{"kind":"ask","words":"","any":[{"program":"git","args_all":["push"]}]}`)
		file = scriptFile(t, first)
		payload = hookCallJSON(t, "Bash", map[string]any{"command": "sh " + file})
		return env, file, payload, env.waitOne(t, payload)
	}
	answer := func(t *testing.T, env rulesEnv, call WaitingCall, yes bool) {
		t.Helper()
		if _, _, err := env.desk.Answer(call.name(), call.QuestionID, yes); err != nil {
			t.Fatal(err)
		}
	}
	outcome := func(t *testing.T, env rulesEnv, payload, want string) workstation.CallBinding {
		t.Helper()
		got, told := env.call(t, payload)
		if got.Outcome != want {
			t.Fatalf("recorded %+v, want %s: %s", got, want, told)
		}
		return got
	}
	t.Run("a yes ends when the script changes", func(t *testing.T) {
		env, file, payload, call := setup(t)
		answer(t, env, call, true)
		putFile(t, file, second)
		if got := outcome(t, env, payload, workstation.CallWaiting); len(got.Rules) != 2 {
			t.Errorf("the new question names the rules %v, want both", got.Rules)
		}
		answer(t, env, env.waitOne(t, payload), true)
		if got := outcome(t, env, payload, workstation.CallAllowed); len(got.Rules) != 2 {
			t.Errorf("the record names the rules %v, want both", got.Rules)
		}
	})
	t.Run("a script that stays the same runs", func(t *testing.T) {
		env, _, payload, call := setup(t)
		answer(t, env, call, true)
		outcome(t, env, payload, workstation.CallAllowed)
	})
	t.Run("the old question makes room for the new one", func(t *testing.T) {
		env, file, payload, call := setup(t)
		putFile(t, file, second)
		env.waitOne(t, payload)
		waiting, err := env.desk.Waiting()
		if err != nil || len(waiting) != 1 || len(waiting[0].Rules) != 2 {
			t.Fatalf("waiting: %+v, %v", waiting, err)
		}
		if _, _, err := env.desk.Answer(call.name(), call.QuestionID, true); err == nil {
			t.Error("the question about the old script can still be answered")
		}
	})
	t.Run("a no outlives a change of the script", func(t *testing.T) {
		env, file, payload, call := setup(t)
		answer(t, env, call, false)
		putFile(t, file, second)
		outcome(t, env, payload, workstation.CallDenied)
		putFile(t, file, first+"\n") // as scriptFile wrote it
		outcome(t, env, payload, workstation.CallDenied)
		waiting, err := env.desk.Waiting()
		if err != nil || len(waiting) != 1 {
			t.Fatalf("the no is not listed: %+v, %v", waiting, err)
		}
		answer(t, env, waiting[0], true) // the person takes it back
		outcome(t, env, payload, workstation.CallAllowed)
	})
	t.Run("an answer goes along when another rule comes", func(t *testing.T) {
		env, file, payload, call := setup(t)
		answer(t, env, call, true)
		env.on(t, `{"kind":"never","words":"","any":[{"program":"shutdown"}]}`)
		putFile(t, file, second)
		outcome(t, env, payload, workstation.CallWaiting)
		putFile(t, file, first+"\n") // as scriptFile wrote it
		outcome(t, env, payload, workstation.CallAllowed)
	})
}

// Two numbers that a float64 cannot tell apart are two calls: a yes to one does
// not let the other run, and the person reads the number the agent sent.
func TestAYesKnowsLargeNumbersApart(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, askDeploy)
	call := func(number string) string {
		return `{"session_id":"s","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"deploy production","account":` + number + `}}`
	}
	const asked = "9007199254740993"
	waiting := env.waitOne(t, call(asked))
	if raw, err := json.Marshal(waiting.Input); err != nil || !bytes.Contains(raw, []byte(asked)) {
		t.Errorf("the person reads %s, %v", raw, err)
	}
	if _, _, err := env.desk.Answer(waiting.name(), waiting.QuestionID, true); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"9007199254740992", "9007199254740994", "9007199254740993.0", "9.007199254740993e15"} {
		if got, told := env.call(t, call(other)); got.Outcome != workstation.CallWaiting {
			t.Errorf("the yes to %s also covered %s: %+v %s", asked, other, got, told)
		}
	}
	if got, told := env.call(t, call(asked)); got.Outcome != workstation.CallAllowed {
		t.Errorf("the call itself: %+v %s", got, told)
	}
}

// Rules that were on stay on when somebody without the key writes into the
// journal and puts older rules back: nothing unsigned is taken over into the
// next record, and calls are refused until a person has looked.
func TestTheHookSignsNothingItCannotTrust(t *testing.T) {
	const push = "git push origin main"
	type ground struct {
		env     rulesEnv
		one     string // the digest of the first set
		journal string
	}
	setup := func(t *testing.T) (g ground) {
		g.env = newRulesEnv(t, "observe_draft.v1.allow.json")
		g.env.on(t, askDeploy)
		g.one = g.env.seen(t)
		g.env.on(t, neverPushMain)
		g.env.shell(t, push)
		key, _, _, err := resolveTrustedWorkstationPublicKey(g.env.dataDir, "")
		if err != nil {
			t.Fatal(err)
		}
		g.journal = hookCallJournalPath(g.env.dataDir, key)
		return g
	}
	read := func(t *testing.T, path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	// forge changes the rule set that the last record names and keeps its
	// signature, which no longer fits.
	forge := func(t *testing.T, g ground, ruleSet string) {
		t.Helper()
		raw := read(t, g.journal)
		lines := bytes.Split(bytes.TrimSpace([]byte(raw)), []byte("\n"))
		last, err := workstation.ParseCallRecord(lines[len(lines)-1])
		if err != nil {
			t.Fatal(err)
		}
		last.Binding.RuleSetSHA256 = ruleSet
		binding, err := canonicalize.InteroperableJCS(last.Binding)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(binding)
		last.Receipt.OutputHash = hex.EncodeToString(sum[:])
		receipt, err := json.Marshal(last.Receipt)
		if err != nil {
			t.Fatal(err)
		}
		line := `{"receipt":` + string(receipt) + `,"binding":` + string(binding) + "}\n"
		if _, err := workstation.ParseCallRecord([]byte(line)); err != nil {
			t.Fatalf("the forged record is not even read: %v", err)
		}
		putFile(t, g.journal, raw+line)
	}
	rollBack := func(t *testing.T, g ground) {
		t.Helper()
		rules := filepath.Join(g.env.dataDir, "rules")
		putFile(t, filepath.Join(rules, "current.json"), read(t, filepath.Join(rules, "set-1.json")))
		if err := os.Remove(filepath.Join(rules, "set-2.json")); err != nil {
			t.Fatal(err)
		}
	}
	for name, tamper := range map[string]func(*testing.T, ground){
		"older rules put back": rollBack,
		"and an unsigned record that names them": func(t *testing.T, g ground) {
			forge(t, g, g.one)
			rollBack(t, g)
		},
		"rules removed and an unsigned record that names none": func(t *testing.T, g ground) {
			forge(t, g, "")
			if err := os.RemoveAll(filepath.Join(g.env.dataDir, "rules")); err != nil {
				t.Fatal(err)
			}
		},
		"older rules put back and the last record garbled": func(t *testing.T, g ground) {
			raw := []byte(read(t, g.journal))
			raw[bytes.LastIndexByte(bytes.TrimSpace(raw), '\n')+1] = 'x'
			putFile(t, g.journal, string(raw))
			rollBack(t, g)
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := setup(t)
			tamper(t, g)
			for i := range 3 {
				if code, _, _ := hookCallRaw(t, g.env.hookBypassEnv, hookCallJSON(t, "Bash", map[string]any{"command": push}), "--explicit-allow"); code != 2 {
					t.Fatalf("call %d ran: the hook answered %d", i+1, code)
				}
			}
			if state, err := g.env.desk.Rules(); err == nil && state.Problem == "" {
				t.Error("the person sees no problem")
			}
		})
	}
}
