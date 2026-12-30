package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/localconsole"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// openedConsole is the page of a running console.
type openedConsole struct {
	t    *testing.T
	base string
	key  string
}

var consoleLink = regexp.MustCompile(`(http://127\.0\.0\.1:\d+)/#(\S+)`)

func startTestConsole(t *testing.T, dataDir string) *openedConsole {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	out, in := io.Pipe()
	stopped := make(chan error, 1)
	go func() {
		stopped <- serveConsole(ctx, consoleOptions{dataDir: dataDir, noOpen: true}, nil, in)
		_ = in.Close()
	}()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Errorf("the console ended with %v", err)
		}
	})
	said := make([]byte, 4096)
	n, err := out.Read(said)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, out) }()
	link := consoleLink.FindStringSubmatch(string(said[:n]))
	if link == nil {
		t.Fatalf("no link in %q", said[:n])
	}
	page := &openedConsole{t: t, base: link[1]}
	var opened struct {
		Key string `json:"key"`
	}
	if status := page.call("POST", "/api/open", map[string]string{"code": link[2]}, &opened); status != http.StatusOK {
		t.Fatalf("open: %d", status)
	}
	page.key = opened.Key
	return page
}

func (p *openedConsole) call(method, path string, body, into any) int {
	p.t.Helper()
	var sent io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			p.t.Fatal(err)
		}
		sent = bytes.NewReader(raw)
	}
	request, err := http.NewRequest(method, p.base+path, sent)
	if err != nil {
		p.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+p.key)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", p.base)
	answer, err := http.DefaultClient.Do(request)
	if err != nil {
		p.t.Fatal(err)
	}
	defer answer.Body.Close()
	raw, err := io.ReadAll(answer.Body)
	if err != nil {
		p.t.Fatal(err)
	}
	if into != nil && answer.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, into); err != nil {
			p.t.Fatalf("%s %s: %v in %s", method, path, err, raw)
		}
	} else if answer.StatusCode >= 500 {
		p.t.Logf("%s %s: %s", method, path, raw)
	}
	return answer.StatusCode
}

// last waits until the newest act is one that done takes.
func (p *openedConsole) last(what string, done func(localconsole.Act) bool) (localconsole.Act, int64) {
	p.t.Helper()
	var batch localconsole.Batch
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		p.call("GET", "/api/acts?epoch=0&rev=0", nil, &batch)
		if n := len(batch.Acts); n > 0 && done(batch.Acts[n-1]) {
			return batch.Acts[n-1], batch.Epoch
		}
	}
	p.t.Fatalf("the page never showed %s: %+v", what, batch.Acts)
	return localconsole.Act{}, 0
}

// A person writes a rule on the page and the hook obeys it: the way from the
// first word to the call that runs.
func TestConsoleRuleHoldsForTheNextCall(t *testing.T) {
	env := newRulesEnv(t, "")
	outcome := func(command string) string {
		record, _ := env.shell(t, command)
		return record.Outcome
	}
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	t.Setenv("CODEX_HOME", t.TempDir())
	const push = "git push origin main"
	if got := outcome(push); got == workstation.CallWaiting {
		t.Fatalf("without a rule the call is %s", got)
	}
	page := startTestConsole(t, env.dataDir)
	page.last("the first call", func(localconsole.Act) bool { return true })

	var draft localconsole.Judged
	if status := page.call("POST", "/api/rules/draft", map[string]any{"words": "Ask me before git push"}, &draft); status != http.StatusOK || draft.Rule == nil {
		t.Fatalf("draft: %d %+v", status, draft)
	}
	if got := outcome(push); got == workstation.CallWaiting {
		t.Fatal("a draft holds a call back before the person turned it on")
	}
	var rules struct {
		Digest string `json:"digest"`
	}
	if status := page.call("POST", "/api/rules/on", map[string]any{"rule": draft.Rule, "digest": ""}, &rules); status != http.StatusOK || rules.Digest == "" {
		t.Fatalf("turn on: %d %+v", status, rules)
	}
	if status := page.call("POST", "/api/rules/on", map[string]any{"rule": draft.Rule, "digest": ""}, nil); status != http.StatusConflict {
		t.Errorf("rules that are not on any more were changed: %d", status)
	}

	if got := outcome(push); got != workstation.CallWaiting {
		t.Fatalf("under the rule the call is %s", got)
	}
	act, epoch := page.last("the call that waits", func(act localconsole.Act) bool { return act.Wait == localconsole.WaitOpen })
	if act.Object != push {
		t.Errorf("the page asks for a yes to %q", act.Object)
	}
	// Another rule, turned on while the call waits, does not end the question.
	var other localconsole.Judged
	if status := page.call("POST", "/api/rules/draft", map[string]any{"words": "Never run scp"}, &other); status != http.StatusOK || other.Rule == nil {
		t.Fatalf("draft: %d %+v", status, other)
	}
	if status := page.call("POST", "/api/rules/on", map[string]any{"rule": other.Rule, "digest": rules.Digest}, &rules); status != http.StatusOK {
		t.Fatalf("turn on: %d", status)
	}
	act, epoch = page.last("the call that still waits", func(act localconsole.Act) bool { return act.Wait == localconsole.WaitOpen })
	for question, want := range map[string]int{"": http.StatusConflict, "question_" + strings.Repeat("0", 32): http.StatusConflict} {
		if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": epoch, "act": act.ID, "yes": true, "question": question}, nil); status != want {
			t.Errorf("an answer to the question %q: %d", question, status)
		}
	}
	if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": epoch, "act": act.ID, "yes": true, "question": act.Question}, nil); status != http.StatusOK {
		t.Fatalf("answer: %d", status)
	}
	if got := outcome("git push origin other"); got != workstation.CallWaiting {
		t.Errorf("the yes let another call through: %s", got)
	}
	if got := outcome(push); got != workstation.CallAllowed {
		t.Errorf("after the yes the call is %s", got)
	}
	if got := outcome(push); got != workstation.CallWaiting {
		t.Errorf("one yes let the call run twice: %s", got)
	}
	if status := page.call("POST", "/api/rules/off", map[string]any{"id": draft.Rule.ID, "digest": rules.Digest}, nil); status != http.StatusOK {
		t.Fatalf("turn off: %d", status)
	}
	if got := outcome(push); got == workstation.CallWaiting {
		t.Error("the rule holds after it was turned off")
	}
}

// What HELM stops by default a person can let through from the page, for these
// files and no others.
func TestConsoleAllowsAStoppedCallAndNoMore(t *testing.T) {
	env := newRulesEnv(t, "")
	claude := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", claude)
	t.Setenv("CODEX_HOME", t.TempDir())
	const remove, session = "rm -rf node_modules", "11111111-2222-4333-8444-555555555555"
	// The page takes the words of a call from the agent's own history.
	line, err := json.Marshal(map[string]any{
		"type": "assistant", "timestamp": time.Now().UTC(), "cwd": "/repo", "sessionId": session,
		"message": map[string]any{"content": []any{map[string]any{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": map[string]any{"command": remove}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	history := filepath.Join(claude, "projects", "-repo", session+".jsonl")
	if err := os.MkdirAll(filepath.Dir(history), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(history, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	got, told := env.call(t, strings.Replace(hookCallJSON(t, "Bash", map[string]any{"command": remove}), "s-1", session, 1))
	want(t, got, workstation.CallDenied, "OPERATE_PERMISSIONS_EMPTY")
	if !strings.Contains(told, "The Kernel blocks this by default") || !strings.Contains(told, "helm-ai-kernel console") || strings.Contains(told, "needle") {
		t.Errorf("the agent was told %q", told)
	}
	page := startTestConsole(t, env.dataDir)
	act, epoch := page.last("the stopped call", func(act localconsole.Act) bool { return act.Object != "" })
	var draft localconsole.Judged
	if status := page.call("POST", "/api/rules/draft", map[string]any{"epoch": epoch, "act": act.ID}, &draft); status != http.StatusOK || draft.Rule == nil {
		t.Fatalf("draft: %d %+v", status, draft)
	}
	if hits := draft.Trial.Hits; draft.Rule.Kind != callrules.Allow || len(hits) != 1 || !hits[0].Changes || len(draft.Widths) != 2 {
		t.Fatalf("the rule %+v changes %+v, widths %q", draft.Rule, hits, draft.Widths)
	}
	if status := page.call("POST", "/api/rules/on", map[string]any{"rule": draft.Rule, "digest": ""}, nil); status != http.StatusOK {
		t.Fatalf("turn on: %d", status)
	}
	for command, outcome := range map[string]string{
		remove: workstation.CallAllowed, "rm -rf node_modules /etc": workstation.CallDenied, "rm -rf src": workstation.CallDenied, "sudo " + remove: workstation.CallDenied,
	} {
		if got, _ := env.shell(t, command); got.Outcome != outcome {
			t.Errorf("%s is %s, want %s", command, got.Outcome, outcome)
		}
	}
}

func TestConsoleCommandRefusesWhatItCannotUse(t *testing.T) {
	for _, args := range [][]string{{"now"}, {"--port", "70000"}, {"--port", "-1"}, {"--open"}} {
		var stdout, stderr bytes.Buffer
		if code := runConsoleCmd(args, &stdout, &stderr); code != 2 || stderr.Len() == 0 {
			t.Errorf("console %v: exit %d, %q", args, code, stderr.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if code := runConsoleCmd([]string{"--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stderr.String(), "127.0.0.1 only") || !strings.Contains(stderr.String(), "that model gets the sentence") {
		t.Errorf("console --help: exit %d\n%s%s", code, stdout.String(), stderr.String())
	}
}

// The console reads. Opening it on a computer without HELM leaves no trace.
func TestConsoleWritesNothingByItself(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "helm")
	page := startTestConsole(t, dataDir)
	page.call("GET", "/api/rules", nil, nil)
	page.call("GET", "/api/acts?epoch=0&rev=0", nil, nil)
	if found, _ := filepath.Glob(dataDir + "*"); len(found) > 0 {
		t.Errorf("the console made %v", found)
	}
}

// The console works with the folder, the policy and the key of one installed
// hook. Rules signed with any other key would make that hook refuse every call.
func TestConsoleTakesThePlaceOfTheInstalledHook(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	hook := setupOptions{Target: "claude-code", Scope: "user", DataDir: filepath.Join(home, "work state"), SigningSeedFile: filepath.Join(home, "own.seed"), PolicyProfile: filepath.Join(home, "policy.json"), PolicyProfileSHA256: strings.Repeat("a", 64)}
	settings, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{
		map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": "/usr/local/bin/other --data-dir /elsewhere"}}},
		map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": setupHookCommand(hook, "/usr/local/bin/helm-ai-kernel")}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	path := setupHookConfigPath(hook)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, settings, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		given, want consoleOptions
	}{
		{"nothing named", consoleOptions{}, consoleOptions{dataDir: hook.DataDir, policyProfile: hook.PolicyProfile, signingSeedFile: hook.SigningSeedFile}},
		{"the folder of the hook", consoleOptions{dataDir: hook.DataDir}, consoleOptions{dataDir: hook.DataDir, policyProfile: hook.PolicyProfile, signingSeedFile: hook.SigningSeedFile}},
		{"another folder", consoleOptions{dataDir: filepath.Join(home, "other")}, consoleOptions{dataDir: filepath.Join(home, "other")}},
		{"another policy", consoleOptions{policyProfile: "/p.json"}, consoleOptions{dataDir: hook.DataDir, policyProfile: "/p.json", signingSeedFile: hook.SigningSeedFile}},
	} {
		if err := test.given.settle(); err != nil || test.given != test.want {
			t.Errorf("%s: %+v, %v", test.name, test.given, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	alone := consoleOptions{}
	if err := alone.settle(); err != nil || alone != (consoleOptions{dataDir: defaultSetupDataDir()}) {
		t.Errorf("without a hook: %+v, %v", alone, err)
	}
}

// With a key of its own the hook keeps its record under that key, and a rule
// from the page is signed with it.
func TestConsoleRuleHoldsForAHookWithItsOwnKey(t *testing.T) {
	env := newRulesEnv(t, "")
	seed := filepath.Join(t.TempDir(), "own.seed")
	if err := os.WriteFile(seed, []byte(strings.Repeat("5a", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := hookCallJSON(t, "Bash", map[string]any{"command": "git status"})
	hook := func() string {
		_, stdout, stderr := hookCallRaw(t, env.hookBypassEnv, payload, "--signing-seed-file", seed)
		return stdout + stderr
	}
	if told := hook(); strings.Contains(told, "deny") {
		t.Fatalf("without a rule: %s", told)
	}
	rules := newConsoleRules(consoleOptions{dataDir: env.dataDir, signingSeedFile: seed})
	if err := rules.TurnOn(env.rule(t, `{"kind":"never","any":[{"program":"git","args_all":["status"]}]}`), "", ""); err != nil {
		t.Fatal(err)
	}
	if on, _, err := rules.On(); err != nil || len(on) != 1 {
		t.Fatalf("on: %v, %v", on, err)
	}
	if told := hook(); !strings.Contains(told, "RULE_NEVER") {
		t.Errorf("under the rule: %s", told)
	}
}

// The first page of a new installation names the agent that is there and not
// connected, and looking for it starts no agent.
func TestConsoleFindsAnAgentBeforeAndAfterItIsConnected(t *testing.T) {
	stub := stubSetupSideEffects(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CODEX_HOME", t.TempDir())
	claude := func() localconsole.Client { return consoleClients()[0] }
	if client := claude(); !client.Found || client.Hooked {
		t.Errorf("before setup: %+v", client)
	}
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"helm-ai-kernel", "setup", "claude-code", "--scope", "user", "--yes"}, &stdout, &stderr); code != 0 {
		t.Fatalf("setup: %d %s", code, stderr.String())
	}
	stub.probeCalls = 0
	if client := claude(); !client.Found || !client.Hooked || client.Repair != "" {
		t.Errorf("after setup: %+v", client)
	}
	if stub.probeCalls != 0 {
		t.Errorf("the console started the agent %d times", stub.probeCalls)
	}
	setupFindClient = func(string) (string, error) { return "", os.ErrNotExist }
	if client := claude(); client.Found {
		t.Errorf("without the agent: %+v", client)
	}
}
