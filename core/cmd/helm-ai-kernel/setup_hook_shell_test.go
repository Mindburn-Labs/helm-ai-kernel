package main

import (
	"bytes"
	"cmp"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
	shellwords "mvdan.cc/sh/v3/shell"
)

// clientHookShells are the ways the clients run a hook command on macOS and
// Linux: DeepSeek with `bash -c`, Codex and Claude Code with a shell, which for
// Codex is the user's, as a login shell when it did not detect one. Hermes
// splits the words itself, which nil stands for.
var clientHookShells = map[string][][]string{
	"claude-code": {{"sh", "-c"}, {"bash", "-c"}, {"zsh", "-c"}},
	"codex":       {{"sh", "-c"}, {"bash", "-c"}, {"bash", "-lc"}, {"zsh", "-c"}, {"zsh", "-lc"}, {"dash", "-c"}, {"tcsh", "-c"}, {"fish", "-c"}},
	"deepseek":    {{"bash", "-c"}},
	"hermes":      {nil},
}

// The command setup writes lets the action through only when the program says
// so. Exit code 0 is no yes: an empty file, a program that ends quietly and one
// that prints something else all give it. Nothing the program prints on stdout
// reaches the client, which could read an "allow" or an "ask" in it.
func TestInstalledHookCommandAllowsOnlyOnAnExplicitYes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX shells")
	}
	const (
		reason    = "HELM blocked this action: denied by policy"
		refused   = "The HELM hook did not allow this action.\n"
		noAnswer  = "The HELM hook gave no valid answer, so this action is blocked.\n"
		allowJSON = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`
	)
	// A working program: it answers only when it is asked the way setup asks.
	const ask = `for last; do :; done; [ "$last" = --explicit-allow ] || exit 1; [ "$1 $2" = "hook pre-tool" ] || exit 1; [ "$(cat)" = payload ] || exit 1; `
	script := func(body string) string { return "#!/bin/sh\n" + body + "\n" }
	for name, tc := range map[string]struct {
		content string
		missing bool
		mode    os.FileMode
		stderr  string // empty: the call is allowed
		first   string // what must stand before it
	}{
		"allows":                 {content: script(ask + "exit 90")},
		"allows with output":     {content: script(ask + "echo '" + strings.Replace(allowJSON, "allow", "ask", 1) + "'; exit 90")},
		"refuses":                {content: script(ask + "echo '" + reason + "' >&2; exit 2"), stderr: refused, first: reason + "\n"},
		"refuses without reason": {content: script("exit 2"), stderr: refused},
		"refuses, prints allow":  {content: script("echo '" + allowJSON + "'; exit 2"), stderr: refused},
		"silent":                 {content: script("cat >/dev/null"), stderr: noAnswer},
		"empty file":             {stderr: noAnswer},
		"nonsense":               {content: script("echo hello there"), stderr: noAnswer},
		"plain text file":        {content: "hello there\n", stderr: noAnswer},
		"half JSON":              {content: script(`echo '{"hookSpecificOutput":{"permissionDecision":"de'`), stderr: noAnswer},
		"JSON of another shape":  {content: script(`echo '{"status":"ok"}'`), stderr: noAnswer},
		"unknown decision":       {content: script(`echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"perhaps"}}'`), stderr: noAnswer},
		"JSON allow, exit 0":     {content: script("echo '" + allowJSON + "'"), stderr: noAnswer},
		"older program":          {content: script("echo 'flag provided but not defined: -explicit-allow' >&2; exit 2"), stderr: refused},
		"missing":                {missing: true, stderr: noAnswer},
		"not executable":         {content: script("exit 90"), mode: 0o600, stderr: noAnswer},
		"fails":                  {content: script("exit 1"), stderr: noAnswer},
		"crashed":                {content: script("kill -SEGV $$"), stderr: noAnswer},
		"killed":                 {content: script("kill -KILL $$"), stderr: noAnswer},
	} {
		for target, shells := range clientHookShells {
			for _, shell := range shells {
				t.Run(name+"/"+target+"/"+strings.Join(shell, " "), func(t *testing.T) {
					dir := t.TempDir()
					bin := filepath.Join(dir, `it's "here" $HOME`, "helm-ai-kernel")
					if err := os.Mkdir(filepath.Dir(bin), 0o700); err != nil {
						t.Fatal(err)
					}
					if !tc.missing {
						if err := os.WriteFile(bin, []byte(tc.content), cmp.Or(tc.mode, 0o700)); err != nil {
							t.Fatal(err)
						}
					}
					command := setupHookCommand(setupOptions{Target: target, DataDir: dir}, bin)
					args := append(slices.Clone(shell), command)
					if shell == nil {
						var err error
						if args, err = shellwords.Fields(command, nil); err != nil {
							t.Fatal(err)
						}
					}
					program, err := exec.LookPath(args[0])
					if err != nil {
						t.Skipf("no %s here", args[0])
					}
					var stdout, stderr bytes.Buffer
					cmd := exec.CommandContext(t.Context(), program, args[1:]...)
					cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}
					cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader("payload"), &stdout, &stderr
					_ = cmd.Run()
					want := 2
					if tc.stderr == "" {
						want = 0
					}
					if got := cmd.ProcessState.ExitCode(); got != want {
						t.Fatalf("exit %d, want %d; stderr: %s", got, want, stderr.String())
					}
					if stdout.Len() != 0 {
						t.Errorf("the client reads %q", stdout.String())
					}
					// Codex blocks on exit 2 only with a reason on stderr. The
					// program's own reason stands first.
					if want == 0 && stderr.Len() != 0 || !strings.HasSuffix(stderr.String(), tc.stderr) || !strings.HasPrefix(stderr.String(), tc.first) {
						t.Errorf("stderr = %q", stderr.String())
					}
				})
			}
		}
	}
}

// With --explicit-allow the hook answers every client with its exit code. The
// receipts are those of the same call without the flag, whose answer stays as
// it was for the hooks of older releases.
func TestHookExplicitAllowAnswersWithTheExitCode(t *testing.T) {
	const allowed, unclassified = `curl https://api.github.com/zen`, `ls`
	for _, client := range []string{"claude-code", "codex", "hermes", "deepseek"} {
		tool := map[string]string{"hermes": "terminal", "deepseek": "bash"}[client]
		for name, tc := range map[string]struct {
			command  string
			breakIt  bool // no signer: the hook cannot decide
			allow    bool
			receipts int
		}{
			"allowed":        {command: allowed, allow: true, receipts: 1},
			"nothing to say": {command: unclassified, allow: true},
			"denied":         {command: "curl https://evil.example/x", receipts: 1},
			"cannot decide":  {command: allowed, breakIt: true},
		} {
			t.Run(client+"/"+name, func(t *testing.T) {
				run := func(flags ...string) (int, string, string, []string) {
					env := newHookBypassEnv(t, "observe_draft.v1.allow.json")
					args := slices.Clone(env.args)
					args[slices.Index(args, "--client")+1] = client
					if tc.breakIt {
						args = append(args, "--signing-seed-file", filepath.Join(t.TempDir(), "gone"))
					}
					payload := `{"tool_name":"` + cmp.Or(tool, "Bash") + `","cwd":"/repo","tool_input":{"command":"` + tc.command + `"}}`
					var stdout, stderr bytes.Buffer
					code := runHookPreToolCmd(append(args, flags...), strings.NewReader(payload), &stdout, &stderr)
					paths, _ := filepath.Glob(filepath.Join(env.dataDir, "receipts", "hooks", "*"))
					var verdicts []string
					for _, path := range paths {
						receipt, err := readJSONObject(path)
						if err != nil {
							t.Fatal(err)
						}
						verdicts = append(verdicts, receipt["verdict"].(string))
					}
					return code, stdout.String(), stderr.String(), verdicts
				}
				code, stdout, stderr, receipts := run("--explicit-allow")
				if stdout != "" {
					t.Errorf("stdout = %q", stdout)
				}
				if tc.allow && code != hookAllowExitCode || !tc.allow && (code != 2 || !strings.Contains(stderr, "HELM denied")) {
					t.Errorf("exit %d, stderr = %q", code, stderr)
				}
				oldCode, oldStdout, _, oldReceipts := run()
				if !slices.Equal(receipts, oldReceipts) || len(receipts) != tc.receipts {
					t.Errorf("receipts = %q, without the flag %q, want %d", receipts, oldReceipts, tc.receipts)
				}
				wantOld := 0
				if !tc.allow && (client == "hermes" || client == "deepseek") {
					wantOld = 2
				}
				if oldCode != wantOld || (oldStdout == "") != tc.allow {
					t.Errorf("without the flag: exit %d, stdout = %q", oldCode, oldStdout)
				}
			})
		}
	}
}

func TestSetupHookChecksTheAnswerWhereThereIsAShell(t *testing.T) {
	for _, tc := range []struct {
		target, goos string
		want         bool
	}{
		{"deepseek", "darwin", true},
		{"deepseek", "windows", true},
		{"codex", "linux", true},
		{"codex", "windows", false},
		{"hermes", "linux", true},
		{"hermes", "windows", false},
		{"claude-code", "darwin", true},
		{"claude-code", "windows", false},
	} {
		if got := setupHookChecksAnswer(tc.target, tc.goos); got != tc.want {
			t.Errorf("%s on %s: %v, want %v", tc.target, tc.goos, got, tc.want)
		}
	}
}

// Setup reads the three forms of its own command as one hook, and nothing else.
func TestSetupReadsEachFormOfItsHookCommand(t *testing.T) {
	const base = "'/opt/helm-ai-kernel' hook pre-tool --client codex --data-dir '/d'"
	plain, err := staticSetupHookWords(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{base + hookBlockSuffix, hookAnswerCheck + base} {
		words, err := staticSetupHookWords(command)
		if err != nil || !slices.Equal(words, plain) {
			t.Fatalf("words = %q, %v, want %q", words, err, plain)
		}
		if hookCommandKey(command) != hookCommandKey(base) {
			t.Errorf("another identity: %q", command)
		}
		if hookCommandConfigKey(command) == hookCommandConfigKey(base) {
			t.Errorf("status cannot tell this form from the bare one: %q", command)
		}
	}
	for _, command := range []string{
		base + " --policy-profile $(id)" + hookBlockSuffix,
		hookAnswerCheck + base + " --policy-profile $(id)",
	} {
		if words, err := staticSetupHookWords(command); err == nil {
			t.Errorf("accepted a computed argument as %q", words)
		}
	}
	const wrapper = "/usr/local/bin/my-wrapper hook pre-tool --client codex --data-dir '/d'"
	for _, command := range []string{
		base + " || exit 0",
		base + " || exit 2",
		base + hookBlockSuffix + " || true",
		base + hookBlockSuffix + "; true",
		base + hookBlockSuffix + hookBlockSuffix,
		base + " && exit 2",
		base + "; true" + hookBlockSuffix,
		base + " | tee /tmp/x" + hookBlockSuffix,
		wrapper + hookBlockSuffix,
		strings.Replace(base, "codex", "claude-code", 1) + hookBlockSuffix,
		hookAnswerCheck + base + " || true",
		hookAnswerCheck + base + "; true",
		hookAnswerCheck + base + hookBlockSuffix,
		"true; " + hookAnswerCheck + base,
	} {
		if words, err := staticSetupHookWords(command); err == nil {
			t.Errorf("accepted %q as %q", command, words)
		}
		if hookCommandKey(command) == hookCommandKey(base) {
			t.Errorf("%q has the identity of the HELM hook", command)
		}
	}
	// These are plain commands, but not HELM's.
	for _, command := range []string{
		hookAnswerCheck + wrapper,
		hookAnswerCheck + hookAnswerCheck + base,
		strings.Replace(hookAnswerCheck, "exit 2'", "exit 0'", 1) + base,
		hookAnswerCheck + "/usr/bin/true",
	} {
		if hookCommandKey(command) == hookCommandKey(base) || bareHookCommand(command) != command {
			t.Errorf("%q has the identity of the HELM hook", command)
		}
	}
}

// oldHookForms are the hook commands that setup of earlier builds wrote for a
// client, made from the current one.
func oldHookForms(target, command string) map[string]string {
	forms := map[string]string{"bare": bareHookCommand(command)}
	if target == "codex" || target == "deepseek" {
		forms["suffix"] = bareHookCommand(command) + hookBlockSuffix
	}
	return forms
}

// writeHookCommands makes commands the pre-tool hooks of the client, beside a
// hook of the user's.
func (m matcherTestSetup) writeHookCommands(t *testing.T, commands ...string) {
	t.Helper()
	commands = append(slices.Clone(commands), "/usr/bin/true")
	var entries []any
	for _, command := range commands {
		if m.opts.Target == "hermes" {
			entries = append(entries, map[string]any{"matcher": setupHookMatcher("hermes"), "command": command, "fail_closed": true, "timeout": 30})
			continue
		}
		hook := map[string]any{"type": "command", "command": command, "timeout": 30}
		if m.opts.Target != "deepseek" {
			hook["onFailure"] = "block"
		}
		entries = append(entries, map[string]any{"matcher": setupHookMatcher(m.opts.Target), "hooks": []any{hook}})
	}
	if m.opts.Target == "hermes" {
		if err := writeYAMLObject(m.hookPath, map[string]any{"hooks": map[string]any{hermesHookEvent: entries}}, setupPrivateFileRoot(m.opts)); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := writeJSONObject(m.hookPath, map[string]any{"hooks": map[string]any{"PreToolUse": entries}}, setupPrivateFileRoot(m.opts)); err != nil {
		t.Fatal(err)
	}
}

// Status reports an install with an older form of the command, or with an older
// one beside the current, which a downgrade leaves. The printed repair leaves
// one hook of the current form with its policy and seed, and remove clears every
// form. The user's own hook stays.
func TestSetupBringsAnOldHookCommandUpToDate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("only DeepSeek changes its form on Windows")
	}
	for _, target := range []string{"claude-code", "codex", "hermes", "deepseek"} {
		install := func(t *testing.T, form string) (matcherTestSetup, string) {
			t.Helper()
			m := newMatcherTestSetup(t, target)
			if target == "codex" {
				markCodexProjectTrusted(t, os.Getenv("HOME"), m.opts.Workspace)
			}
			seed, policy := customSeedAndPolicy(t)
			opts := m.opts
			if target == "claude-code" || target == "codex" {
				opts = m.installOld(t, m.summary.BinaryPath, seed, policy)
			} else {
				opts.SigningSeedFile, opts.PolicyProfile = seed, policy
				if err := populateSetupPolicyProfileDigest(&opts); err != nil {
					t.Fatal(err)
				}
				if err := installSetupHook(opts, m.summary.BinaryPath); err != nil {
					t.Fatal(err)
				}
			}
			command := setupHookCommand(opts, m.summary.BinaryPath)
			name, beside := strings.CutSuffix(form, " beside current")
			old := cmp.Or(oldHookForms(target, command)[name], command)
			if beside {
				m.writeHookCommands(t, old, command)
			} else {
				m.writeHookCommands(t, old)
			}
			return m, command
		}
		usersHook := func(t *testing.T, m matcherTestSetup) {
			t.Helper()
			if raw, err := os.ReadFile(m.hookPath); err != nil || !strings.Contains(string(raw), "/usr/bin/true") {
				t.Errorf("the user's own hook is gone (%v):\n%s", err, raw)
			}
		}
		forms := []string{"current"}
		for form := range oldHookForms(target, "") {
			forms = append(forms, form, form+" beside current")
		}
		for _, form := range forms {
			t.Run(target+"/remove "+form, func(t *testing.T) {
				m, _ := install(t, form)
				if got := m.installedCommands(t); len(got) == 0 {
					t.Fatal("no hook before remove")
				}
				if code, out := m.run(t, "remove"); code != 0 {
					t.Fatalf("remove = exit %d:\n%s", code, out)
				}
				if got := m.installedCommands(t); len(got) != 0 {
					t.Errorf("remove left %q", got)
				}
				usersHook(t, m)
			})
			if form == "current" {
				continue
			}
			t.Run(target+"/repair "+form, func(t *testing.T) {
				m, want := install(t, form)
				code, out, summary := m.status(t, true)
				if code == 0 || summary["client_state"] != "degraded" || summary["hook_fails_open"] != true {
					t.Fatalf("status of the old form = exit %d:\n%s", code, out)
				}
				_, text, _ := m.status(t, false)
				if code, out := runPrintedRepair(t, text); code != 0 {
					t.Fatalf("printed repair = exit %d:\n%s", code, out)
				}
				if got := m.installedCommands(t); len(got) != 1 || got[0] != want || !strings.HasPrefix(want, hookAnswerCheck) {
					t.Fatalf("hooks after the repair:\n got %q\nwant %q", got, want)
				}
				if _, out, summary := m.status(t, true); summary["hook_installed"] != true || summary["client_state"] == "degraded" || summary["hook_fails_open"] != nil {
					t.Errorf("status after the repair:\n%s", out)
				}
				usersHook(t, m)
			})
		}
	}
}

// A hook that hangs, here on input that never comes, refuses the call before
// the client's own limit, which would let it through. The time in each bubble is
// not real, so the hook has its whole deadline. The bubble ends only when all
// that the hook started has ended: nothing of it runs on into another test.
func TestHookThatHangsRefusesTheCall(t *testing.T) {
	const limit = 25 * time.Second
	if hookDeadline <= hookClassificationDeadline || hookDeadline > limit {
		t.Fatalf("hook deadline %s, want one between the classification deadline and the 30 s timeout setup installs", hookDeadline)
	}
	originalStdin := hookStdin
	t.Cleanup(func() { hookStdin = originalStdin })
	for _, client := range []string{"claude-code", "codex", "hermes", "deepseek"} {
		t.Run(client, func(t *testing.T) {
			dataDir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				reader, writer := io.Pipe()
				t.Cleanup(func() { writer.Close() })
				hookStdin = reader
				var stdout, stderr bytes.Buffer
				done := make(chan int, 1)
				go func() {
					done <- runHookCmd([]string{"pre-tool", "--client", client, "--data-dir", dataDir}, &stdout, &stderr)
				}()
				select {
				case code := <-done:
					if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "did not answer") {
						t.Errorf("exit %d stdout=%q stderr=%q, want exit 2 with the reason", code, stdout.String(), stderr.String())
					}
				case <-time.After(limit):
					t.Fatalf("the hook still hangs after %s", limit)
				}
			})
		})
	}
}

// A call refused at the deadline did not run, so no ALLOW receipt of it stays:
// not one already written, and not one whose writer finishes later, before or
// after the hook has answered. The refusal is the call's one record.
func TestHookRefusedAtItsDeadlineLeavesNoAllowReceipt(t *testing.T) {
	for name, tc := range map[string]struct {
		grace time.Duration
		late  bool // the writer finishes only after the hook has answered
	}{
		"writer finishes within the grace": {grace: 10 * time.Second},
		"writer finishes after the answer": {grace: 20 * time.Millisecond, late: true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newHookBypassEnv(t, "observe_draft.v1.allow.json")
			// The refusal can outlive the answer. Once its record is there, taking
			// this lock says that it has read the clock, which is put back at the end.
			var reading sync.Mutex
			clock := hookNow
			hookNow = func() time.Time {
				reading.Lock()
				defer reading.Unlock()
				return clock()
			}
			originalDeadline, originalGrace, originalWrite := hookDeadline, hookReceiptGrace, hookWriteReceipt
			release, finished := make(chan struct{}), make(chan struct{})
			hookDeadline, hookReceiptGrace = time.Second, tc.grace
			writes := 0
			hookWriteReceipt = func(path, dir string, receipt *contracts.WorkstationPolicyDecisionReceipt) (string, error) {
				writes++
				if writes == 2 {
					defer close(finished)
					<-release
				}
				return originalWrite(path, dir, receipt)
			}
			t.Cleanup(func() {
				hookDeadline, hookReceiptGrace, hookWriteReceipt = originalDeadline, originalGrace, originalWrite
			})
			if !tc.late {
				time.AfterFunc(1500*time.Millisecond, func() { close(release) })
			}
			payload := `{"tool_name":"Bash","cwd":"/repo","tool_input":{"command":"curl https://api.github.com/zen && cat /home/agent/.ssh/id_rsa"}}`
			var stdout, stderr bytes.Buffer
			if code := runHookPreToolCmd(env.args, strings.NewReader(payload), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "did not answer") {
				t.Fatalf("exit %d stderr=%s, want the refusal at the deadline", code, stderr.String())
			}
			// The process ends with the answer, so nothing after it can be counted on.
			if left, _ := filepath.Glob(filepath.Join(env.dataDir, "receipts", "hooks", "*.json")); len(left) != 0 {
				t.Errorf("receipts of a refused call when the hook answers: %q", left)
			}
			if tc.late {
				close(release)
			}
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatal("the second receipt was never written, so the test shows nothing")
			}
			var left []string
			recorded := false
			for range 500 {
				left, _ = filepath.Glob(filepath.Join(env.dataDir, "receipts", "hooks", "*"))
				journals, _ := filepath.Glob(filepath.Join(env.dataDir, "receipts", "calls", "*.ndjson"))
				if len(journals) == 1 {
					lines, _ := os.ReadFile(journals[0])
					recorded = bytes.HasSuffix(lines, []byte("\n"))
				}
				if recorded && len(left) == 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			reading.Lock()
			defer reading.Unlock()
			if len(left) != 0 {
				t.Errorf("receipts of a refused call: %q", left)
			}
			if records := callRecords(t, env); len(records) != 1 || records[0].Binding.Outcome != workstation.CallRefused || records[0].Binding.ReasonCode != hookReasonDeadline {
				t.Errorf("records = %+v, want one refusal at the deadline", records)
			}
		})
	}
}

// Setup, repair and status of a Codex hook name the approval that Codex wants
// before it runs the hook, and claim nothing about it.
func TestSetupCodexNamesTheApprovalOfTheHook(t *testing.T) {
	for _, operation := range []string{"install", "repair", "status"} {
		for _, format := range []string{"text", "json"} {
			t.Run(operation+" "+format, func(t *testing.T) {
				tmp := t.TempDir()
				t.Setenv("HOME", filepath.Join(tmp, "home"))
				stubSetupSideEffects(t)
				opts := setupOptions{Target: "codex", Scope: "user", DataDir: filepath.Join(tmp, "helm")}
				summary, err := buildSetupSummary(opts)
				if err != nil {
					t.Fatal(err)
				}
				args := []string{"helm-ai-kernel", "setup", "codex", "--scope", "user", "--yes", "--no-quickstart", "--data-dir", opts.DataDir}
				if operation != "install" {
					writeSetupMCPTestConfig(t, "codex", summary.ClientConfigPath, summary.BinaryPath, opts.DataDir)
					bin := summary.BinaryPath
					if operation == "repair" {
						bin = "/gone/helm-ai-kernel"
					}
					if err := installSetupHook(opts, bin); err != nil {
						t.Fatal(err)
					}
					args = []string{"helm-ai-kernel", "setup", operation, "codex", "--scope", "user", "--data-dir", opts.DataDir}
					if operation == "repair" {
						args = append(args, "--yes")
					}
				}
				if format == "json" {
					args = append(args, "--json")
				}
				var stdout, stderr bytes.Buffer
				if code := Run(args, &stdout, &stderr); code != 0 && operation != "status" {
					t.Fatalf("exit %d:\n%s%s", code, stdout.String(), stderr.String())
				}
				want := []string{"The Kernel cannot see whether you have approved"}
				if format == "text" {
					want = append(want, "open /hooks and approve the Kernel hook")
				}
				said := stdout.String()
				if operation == "install" && format == "text" { // on the card, in lines
					said = strings.Join(strings.Fields(strings.ReplaceAll(stderr.String(), "|", " ")), " ")
				}
				for _, text := range want {
					if !strings.Contains(said, text) {
						t.Errorf("no %q in:\n%s", text, said)
					}
				}
				out := stdout.String() + stderr.String()
				for _, claim := range []string{"lifecycle=active", `"lifecycle":"active"`, `"native_loaded":true`, "native_loaded=true", "to activate governance"} {
					if strings.Contains(out, claim) {
						t.Errorf("claims %q:\n%s", claim, out)
					}
				}
			})
		}
	}
}

// v0.14.1's setup does not know the new command and adds its own hook beside
// it. Status reports that, and repair leaves one hook.
func TestSetupDeepSeekLeavesOneHook(t *testing.T) {
	for name, hooks := range map[string]func(command string) []string{
		"new and old":   func(c string) []string { return []string{c, bareHookCommand(c)} },
		"old and new":   func(c string) []string { return []string{bareHookCommand(c), c} },
		"two identical": func(c string) []string { return []string{c, c} },
	} {
		for _, shared := range []bool{false, true} {
			t.Run(name+map[bool]string{true: " in one entry"}[shared], func(t *testing.T) {
				m := newMatcherTestSetup(t, "deepseek")
				if err := installSetupHook(m.opts, m.summary.BinaryPath); err != nil {
					t.Fatal(err)
				}
				items := []any{map[string]any{"type": "command", "command": "/usr/bin/true"}}
				var entries []any
				for _, command := range hooks(m.command) {
					hook := map[string]any{"type": "command", "command": command, "timeout": 30}
					items = append(items, hook)
					entries = append(entries, map[string]any{"matcher": setupHookMatcher("deepseek"), "hooks": []any{hook}})
				}
				if shared {
					entries = []any{map[string]any{"matcher": setupHookMatcher("deepseek"), "hooks": items}}
				}
				if err := writeJSONObject(m.hookPath, map[string]any{"hooks": map[string]any{"PreToolUse": entries}}, setupPrivateFileRoot(m.opts)); err != nil {
					t.Fatal(err)
				}
				if _, out, summary := m.status(t, true); summary["client_state"] != "degraded" || summary["warnings"] == nil {
					t.Errorf("status says nothing about two hooks:\n%s", out)
				}
				if code, out := m.run(t, "repair"); code != 0 {
					t.Fatalf("repair = exit %d:\n%s", code, out)
				}
				if got := m.installedCommands(t); len(got) != 1 || got[0] != m.command {
					t.Errorf("hooks after the repair: %q", got)
				}
				raw, err := os.ReadFile(m.hookPath)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), "/usr/bin/true") != shared {
					t.Errorf("the user's own hook changed:\n%s", raw)
				}
				if _, out, summary := m.status(t, true); summary["client_state"] == "degraded" {
					t.Errorf("status after the repair:\n%s", out)
				}
			})
		}
	}
}

// No page calls a client's hook fail-closed: what blocks differs by client, and
// each client's page says what does.
func TestDocsDoNotCallAClientHookFailClosed(t *testing.T) {
	claim := regexp.MustCompile("(?i)fail-closed\\s+(`pre_tool_call`|shell hook|Kernel (hook|`PreToolUse`))")
	for _, page := range []string{
		"docs/QUICKSTART.md", "docs/quickstart/workstation-governance.md", "docs/reference/cli.md",
		"docs/INTEGRATIONS/agent-clients.md", "docs/INTEGRATIONS/hermes.md", "docs/INTEGRATIONS/deepseek.md",
	} {
		raw, err := os.ReadFile(filepath.Join(kernelRepoRoot(t), filepath.FromSlash(page)))
		if err != nil {
			t.Fatal(err)
		}
		if found := claim.Find(raw); found != nil {
			t.Errorf("%s says %q", page, found)
		}
	}
}
