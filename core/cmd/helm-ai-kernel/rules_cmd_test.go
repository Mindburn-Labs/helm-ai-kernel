// quantum_posture: these tests exercise rules signed with the classical Ed25519
// workstation seed; no post-quantum primitive is involved.

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/cli/ui"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// atTerminal answers the confirmations of the rules command. Without a terminal
// the command sees what a pipe gives.
func atTerminal(t *testing.T, terminal bool, typed string) {
	t.Helper()
	old := setupTerminalSession
	setupTerminalSession = func(io.Writer) (io.Reader, ui.Capabilities) {
		return strings.NewReader(typed), ui.CapabilitiesFor(terminal, terminal, ui.TerminalOptions{Term: "xterm", NoColor: true, Width: 200})
	}
	t.Cleanup(func() { setupTerminalSession = old })
}

func runRules(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, err bytes.Buffer
	code = runRulesCmd(args, &out, &err)
	return code, out.String(), err.String()
}

func writeFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRulesCommand(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	data := "--data-dir=" + env.dataDir
	never, ask := writeFile(t, "never.json", neverPushMain), writeFile(t, "ask.json", askDeploy)

	atTerminal(t, false, "APPROVE\n")
	for _, args := range [][]string{{"on", "--rule", never}, {"off", "--all"}, {"on", "--rule", never, "--json"}} {
		if code, stdout, stderr := runRules(t, append(args, data)...); code != 2 || stdout != "" || !strings.Contains(stderr, "only a person at a terminal") {
			t.Fatalf("%v without a terminal: code %d, %s%s", args, code, stdout, stderr)
		}
	}
	atTerminal(t, true, "yes\n")
	if code, _, stderr := runRules(t, "on", "--rule", never, data); code != 2 || !strings.Contains(stderr, "nothing was changed") {
		t.Fatalf("any word confirms: code %d, %s", code, stderr)
	}
	if code, stdout, _ := runRules(t, "list", data); code != 0 || !strings.Contains(stdout, "No rule is on.") {
		t.Fatalf("list: code %d, %s", code, stdout)
	}

	atTerminal(t, true, "APPROVE\n")
	code, stdout, stderr := runRules(t, "on", "--rule", never, "--json", data)
	var state RuleState
	if err := json.Unmarshal([]byte(stdout), &state); code != 0 || err != nil || len(state.Rules) != 1 || state.Seq != 1 || state.RuleSetSHA256 == "" {
		t.Fatalf("on: code %d, %v, %s%s", code, err, stdout, stderr)
	}
	if !strings.Contains(stderr, "Never run `git` with `push` and with `main`.") {
		t.Fatalf("the person confirmed without the meaning of the rule: %s", stderr)
	}
	if info, err := os.Stat(filepath.Join(env.dataDir, "rules", "current.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("current.json: %v, %v", info, err)
	}
	atTerminal(t, true, askDeploy+"\nAPPROVE\n")
	if code, _, _ := runRules(t, "on", "--rule", "-", data); code == 0 {
		t.Fatal("the answer was read from the same input as the rule")
	}
	atTerminal(t, true, "APPROVE\n")
	if code, _, stderr := runRules(t, "on", "--rule", ask, data); code != 0 {
		t.Fatalf("on: %s", stderr)
	}

	call := env.waitOne(t, hookCallJSON(t, "Bash", map[string]any{"command": "deploy production # \x1b[2K\u202e"}))
	code, stdout, _ = runRules(t, "waiting", data)
	if code != 0 || !strings.Contains(stdout, call.name()) || !strings.Contains(stdout, `deploy production # \x1b[2K\u202e`) || !strings.Contains(stdout, "Ask before running `deploy` with `production`.") {
		t.Fatalf("waiting: code %d, %q", code, stdout)
	}
	if code, _, stderr := runRules(t, "yes", "--call", "hookcall_none", data); code != 1 || !strings.Contains(stderr, "no call hookcall_none waits") {
		t.Fatalf("yes: code %d, %s", code, stderr)
	}
	code, stdout, stderr = runRules(t, "yes", "--call", call.name(), "--json", data)
	var approval callrules.Approval
	if err := json.Unmarshal([]byte(stdout), &approval); code != 0 || err != nil || !slices.Equal(approval.CallIDs, call.CallIDs) || !strings.Contains(stderr, `deploy production # \x1b[2K`) {
		t.Fatalf("yes: code %d, %v, %s%s", code, err, stdout, stderr)
	}
	if got, _ := env.call(t, hookCallJSON(t, "Bash", map[string]any{"command": "deploy production # \x1b[2K\u202e"})); got.ApprovalID != approval.ApprovalID || got.Outcome != workstation.CallAllowed {
		t.Fatalf("recorded %+v", got)
	}
	call = env.waitOne(t, hookCallJSON(t, "Bash", map[string]any{"command": "deploy production"}))
	if code, _, _ := runRules(t, "no", "--call", call.name(), data); code != 2 {
		t.Fatalf("APPROVE confirmed a no: code %d", code)
	}
	atTerminal(t, true, "DENY\n")
	if code, stdout, stderr := runRules(t, "no", "--call", call.name(), data); code != 0 || !strings.Contains(stdout, "stays refused") {
		t.Fatalf("no: code %d, %s%s", code, stdout, stderr)
	}

	atTerminal(t, true, "APPROVE\n")
	if code, _, stderr := runRules(t, "off", "--id", state.Rules[0].ID, data); code != 0 {
		t.Fatalf("off: %s", stderr)
	}
	if code, _, stderr := runRules(t, "off", "--id", state.Rules[0].ID, data); code != 1 || !strings.Contains(stderr, "no rule") {
		t.Fatalf("off twice: code %d, %s", code, stderr)
	}
	if err := os.Remove(filepath.Join(env.dataDir, "rules", "current.json")); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = runRules(t, "list", data)
	if code != 1 || !strings.Contains(stdout, "The hook refuses every call.") || !strings.Contains(stdout, "rules on --last") || !strings.Contains(stdout, "Ask before running `deploy`") {
		t.Fatalf("list: code %d, %s", code, stdout)
	}
	if code, _, stderr := runRules(t, "on", "--last", data); code != 0 {
		t.Fatalf("on --last: %s", stderr)
	}
	if code, _, stderr := runRules(t, "off", "--all", data); code != 0 {
		t.Fatalf("off --all: %s", stderr)
	}
	if code, stdout, _ := runRules(t, "list", data); code != 0 || !strings.Contains(stdout, "No rule is on.") {
		t.Fatalf("list: code %d, %s", code, stdout)
	}
	for _, args := range [][]string{{}, {"onn"}, {"on"}, {"on", "--rule", ask, "--last"}, {"off"}, {"yes"}, {"try", "--rule", ask}, {"list", "extra"}, {"list", "--rule", ask}} {
		if code, _, _ := runRules(t, args...); code != 2 {
			t.Errorf("rules %v: code %d, want 2", args, code)
		}
	}
	if code, stdout, _ := runRules(t, "check", "--rule", writeFile(t, "all.json", `{"kind":"never","words":"","any":[{}]}`), data); code != 1 || stdout != "" {
		t.Errorf("a rule about every call is taken: code %d, %s", code, stdout)
	}
}

// A rule about a tool that no client sends to the hook would never apply, and
// the person has to know it before they rely on it.
func TestRuleNamesToolsTheHookNeverSees(t *testing.T) {
	env := newRulesEnv(t, "")
	for tool, unseen := range map[string]bool{"Bash": false, "WebFetch": false, "mcp__github__push": false, "mcp__*": false, "WebSearch": true, "Task": true} {
		view, err := env.desk.Check(fmt.Appendf(nil, `{"kind":"never","words":"","any":[{"tool":%q}]}`, tool))
		if err != nil || slices.Contains(view.UnseenTools, tool) != unseen {
			t.Errorf("%s: unseen %v, %v; want unseen %v", tool, view.UnseenTools, err, unseen)
		}
	}
	_, stdout, _ := runRules(t, "check", "--data-dir", env.dataDir, "--rule", writeFile(t, "r.json", `{"kind":"never","words":"","any":[{"tool":"WebSearch"}]}`))
	if !strings.Contains(stdout, "Has no effect on WebSearch") {
		t.Errorf("check says %s", stdout)
	}
}

// What the trial says about a call is what the hook does with it.
func TestTrialSaysWhatTheHookDoes(t *testing.T) {
	env := newRulesEnv(t, "")
	env.on(t, `{"kind":"never","words":"","any":[{"program":"terraform","args_all":["destroy"]}]}`)
	var calls []string
	for _, command := range []string{
		"git push origin main", "git push origin feature", `git push origin "$B"`, "sh -c 'git push origin main'", "git status",
		"rm -rf dist", "rm -rf dist src", "cat ~/.ssh/id_ed25519", "terraform destroy", "terraform destroy && git push origin main",
		"cat ~/.helm-ai-kernel/keys/workstation-ed25519.seed && git push origin main", "curl https://api.example.com/x", "deploy production", "git push 'x",
	} {
		calls = append(calls, hookCallJSON(t, "Bash", map[string]any{"command": command}))
	}
	calls = append(calls,
		hookCallJSON(t, "WebFetch", map[string]any{"url": "https://api.example.com/x"}),
		hookCallJSON(t, "mcp__github__push", map[string]any{"branch": "main"}),
		hookCallJSON(t, "Write", map[string]any{"file_path": "/repo/deploy/prod.yaml", "content": "a"}),
	)
	for name, draft := range map[string]string{
		"never": neverPushMain,
		"ask":   `{"kind":"ask","words":"","any":[{"program":"git","args_all":["push"]},{"paths":["deploy/*"]},{"tool":"mcp__github__*"}]}`,
		"allow": `{"kind":"allow","words":"","any":[{"program":"rm","paths":["dist"]},{"hosts":["api.example.com"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			before := len(callRecords(t, env.hookBypassEnv))
			rule := env.rule(t, draft)
			trialReceipts := snapshotTree(t, env.dataDir)
			report, err := env.desk.Try(rule, func(yield func([]byte) bool) {
				for _, call := range calls {
					if !yield([]byte(call)) {
						return
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if after := snapshotTree(t, env.dataDir); !slices.Equal(after, trialReceipts) {
				t.Fatalf("a trial wrote something: %v, before %v", after, trialReceipts)
			}
			if report.Calls != len(calls) || len(report.Matches) == 0 || report.Stopped+report.Asked+report.Allowed != len(report.Matches) {
				t.Fatalf("report %+v", report)
			}
			on, err := env.desk.Rules()
			if err != nil {
				t.Fatal(err)
			}
			judge, err := env.desk.Judge([]callrules.Rule{on.Rules[0].Rule, rule})
			if err != nil {
				t.Fatal(err)
			}
			env.on(t, draft)
			defer func() { _, _ = env.desk.TurnOff(rule.ID, env.seen(t)) }()
			for i, call := range calls {
				got, _ := env.call(t, call)
				payload, err := decodePreToolPayload(strings.NewReader(call))
				if err != nil {
					t.Fatal(err)
				}
				judged, err := judge(AskedCall{"claude-code", payload.SessionID, payload.CWD, payload.ToolName, payload.ToolInput})
				if err != nil || judged.Outcome != got.Outcome || judged.ReasonCode != got.ReasonCode || len(judged.Rules)+len(got.Rules) > 0 && !slices.Equal(judged.Rules, got.Rules) {
					t.Errorf("%s: the hook recorded %s %s %v, the judge says %+v, %v", call, got.Outcome, got.ReasonCode, got.Rules, judged, err)
				}
				at := slices.IndexFunc(report.Matches, func(m TrialCall) bool { return m.Entry == i+1 })
				if decided := slices.Contains(got.Rules, rule.ID); decided != (at >= 0) {
					t.Errorf("%s: the hook recorded %s %s %v, the trial has it %v", call, got.Outcome, got.ReasonCode, got.Rules, at >= 0)
				} else if decided && (report.Matches[at].Outcome != got.Outcome || report.Matches[at].ReasonCode != got.ReasonCode || !slices.Equal(report.Matches[at].Rules, got.Rules)) {
					t.Errorf("%s: the hook recorded %s %s %v, the trial says %+v", call, got.Outcome, got.ReasonCode, got.Rules, report.Matches[at])
				}
			}
			if before == len(callRecords(t, env.hookBypassEnv)) {
				t.Fatal("no call was compared")
			}
		})
	}
}

func snapshotTree(t *testing.T, root string) (files []string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		files = append(files, fmt.Sprint(path, info.Size(), info.ModTime()))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// A person writes a rule in the terminal in their own words, sees what it would
// have done, and the hook obeys it.
func TestRulesFromASentence(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	claude := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", claude)
	t.Setenv("CODEX_HOME", t.TempDir())
	const session, push, sentence = "11111111-2222-4333-8444-555555555555", "git push origin main", "Never push to main"
	data := "--data-dir=" + env.dataDir

	if code, stdout, stderr := runRules(t, "draft", sentence, data); code != 0 || !strings.Contains(stdout, "Tried: nothing is recorded yet") {
		t.Fatalf("draft without a record: code %d, %s%s", code, stdout, stderr)
	}
	said, err := json.Marshal(map[string]any{"type": "assistant", "timestamp": time.Now(), "cwd": "/repo", "sessionId": session, "message": map[string]any{
		"content": []any{map[string]any{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": map[string]any{"command": push}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(claude, "projects", "-repo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claude, "projects", "-repo", session+".jsonl"), append(said, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := strings.Replace(hookCallJSON(t, "Bash", map[string]any{"command": push}), `"s-1"`, `"`+session+`"`, 1)
	if got, _ := env.call(t, payload); got.Outcome != workstation.CallAllowed && got.Outcome != workstation.CallNoRule {
		t.Fatalf("without a rule the call is %s", got.Outcome)
	}

	for _, args := range [][]string{{"draft", sentence, data}, {"draft", data, sentence}, {"draft", "Never", "push", "to", "main", data}} {
		code, stdout, stderr := runRules(t, args...)
		for _, part := range []string{"Never run `git` with `push` and `main`.", "You wrote: " + sentence, "Tried: on 1 recorded call: 1 about this, it would have stopped 1 that ran", `Still open: gh pr merge changes the branch as well. A second rule covers it: "never run gh pr merge"`, "Turn it on: helm-ai-kernel rules on 'Never push to main'"} {
			if code != 0 || !strings.Contains(stdout, part) {
				t.Errorf("%v: code %d, no %q in %s%s", args, code, part, stdout, stderr)
			}
		}
	}
	if state, err := env.desk.Rules(); err != nil || len(state.Rules) != 0 {
		t.Fatalf("a draft is on: %+v, %v", state.Rules, err)
	}
	for words, part := range map[string]string{"": "say it in a sentence", "Never do anything stupid": "no program, address or file found", "Never delete our customers": "“customers” can be in a database, at a service like Stripe, or in files."} {
		if code, stdout, stderr := runRules(t, "draft", words, data); code == 0 || stdout != "" || !strings.Contains(stderr, part) {
			t.Errorf("%q: code %d, %s%s", words, code, stdout, stderr)
		}
	}

	atTerminal(t, false, "APPROVE\n")
	if code, _, _ := runRules(t, "on", sentence, data); code != 2 {
		t.Fatalf("a rule was turned on without a person: code %d", code)
	}
	atTerminal(t, true, "APPROVE\n")
	code, _, stderr := runRules(t, "on", "Never push to main or tell anyone", data)
	for _, part := range []string{"Never run `git` with `push` and `main`.", "it would have stopped 1 that ran", "tell"} {
		if code != 0 || !strings.Contains(stderr, part) {
			t.Fatalf("on: code %d, the person confirmed without %q: %s", code, part, stderr)
		}
	}
	if got, _ := env.shell(t, push); got.Outcome != workstation.CallDenied {
		t.Fatalf("under the rule the call is %s", got.Outcome)
	}
	if code, _, _ := runRules(t, "on", sentence, "--last", data); code != 2 {
		t.Errorf("a sentence and --last together: code %d, want 2", code)
	}
}

// A file without a single recorded call must not look like a rule that stops
// nothing.
func TestRulesTryNeedsCalls(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	rule := writeFile(t, "rule.json", neverPushMain)
	for name, content := range map[string]string{"empty": "", "receipts": `{"binding":{"tool":"Bash"},"signature":"00"}` + "\n"} {
		code, stdout, stderr := runRules(t, "try", "--rule", rule, "--calls", writeFile(t, name, content), "--data-dir", env.dataDir)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "holds no call") || !strings.Contains(stderr, "rules draft") {
			t.Errorf("%s: code %d, %s%s", name, code, stdout, stderr)
		}
	}
}

func TestRulesTryCommand(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	calls := writeFile(t, "calls.ndjson", strings.Join([]string{
		hookCallJSON(t, "Bash", map[string]any{"command": "git push origin main"}),
		"", "not json", `{"tool_input":{}}`,
		hookCallJSON(t, "Bash", map[string]any{"command": "git push origin $B"}),
		hookCallJSON(t, "Bash", map[string]any{"command": "git status"}),
	}, "\n"))
	args := []string{"try", "--rule", writeFile(t, "rule.json", neverPushMain), "--calls", calls, "--policy-profile", env.policy, "--data-dir", env.dataDir}
	code, stdout, stderr := runRules(t, args...)
	for _, part := range []string{"It would have stopped 2 of 3 calls.", "In 1 of them a part is computed at run time", "2 lines are no recorded call", "line 1: Bash", "line 5: Bash"} {
		if !strings.Contains(stdout, part) {
			t.Errorf("code %d, no %q in %s%s", code, part, stdout, stderr)
		}
	}
	code, stdout, _ = runRules(t, append(args, "--json")...)
	var report TrialReport
	if err := json.Unmarshal([]byte(stdout), &report); code != 0 || err != nil || report.Stopped != 2 || report.Possible != 1 || report.Unreadable != 2 || report.Calls != 3 {
		t.Fatalf("code %d, %v, %s", code, err, stdout)
	}
}

// A person looks at the result of a trial, so 10,000 calls take a few seconds
// (BenchmarkTrialCall measures one). The limits here leave room for a busy
// machine with the race detector on, where a call takes fifty times as long.
const (
	manyCalls     = 2_000
	manyCallsTake = time.Minute
)

func TestTrialIsFast(t *testing.T) {
	if testing.Short() {
		t.Skip("judges thousands of calls")
	}
	env := newRulesEnv(t, "")
	env.on(t, askDeploy)
	env.on(t, allowNodeProf)
	start := time.Now()
	report, err := env.desk.Try(env.rule(t, neverPushMain), trialCalls(manyCalls))
	took := time.Since(start)
	if err != nil || report.Calls != manyCalls || report.Stopped != manyCalls/5 {
		t.Fatalf("%d calls, %d stopped, %v", report.Calls, report.Stopped, err)
	}
	if took > manyCallsTake {
		t.Fatalf("%d calls took %s", manyCalls, took)
	}
}

func trialCalls(n int) func(func([]byte) bool) {
	kinds := []struct{ tool, member, format string }{
		{"Bash", "command", "cd /repo && git add -A && git commit -m 'change %d' && git push origin main"},
		{"Bash", "command", "rg -n 'needle%d' src | head -20"},
		{"Read", "file_path", "/repo/src/file%d.go"},
		{"Bash", "command", "node --prof test/%d.test.js"},
		{"WebFetch", "url", "https://docs.example.com/%d"},
	}
	return func(yield func([]byte) bool) {
		for i := range n {
			kind := kinds[i%len(kinds)]
			raw, _ := json.Marshal(map[string]any{"tool_name": kind.tool, "tool_input": map[string]any{kind.member: fmt.Sprintf(kind.format, i)}, "session_id": "s-1", "cwd": "/repo"})
			if !yield(raw) {
				return
			}
		}
	}
}

func BenchmarkTrialCall(b *testing.B) {
	home := b.TempDir()
	b.Setenv("HOME", home)
	desk := RuleDesk{DataDir: filepath.Join(home, ".helm-ai-kernel")}
	rule, err := callrules.ParseRule([]byte(neverPushMain))
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	if _, err := desk.Try(rule, trialCalls(b.N)); err != nil {
		b.Fatal(err)
	}
}
