package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

// clientHookShells are the ways the clients run a hook command on macOS and
// Linux: DeepSeek with `bash -c`, Codex with the user's shell, as a login shell
// when it did not detect one.
var clientHookShells = map[string][][]string{
	"deepseek": {{"bash", "-c"}},
	"codex":    {{"sh", "-c"}, {"bash", "-c"}, {"bash", "-lc"}, {"zsh", "-c"}, {"zsh", "-lc"}, {"dash", "-c"}, {"tcsh", "-c"}},
}

// Codex and DeepSeek block on exit code 2 and run the action on any other
// failure. The command setup writes blocks when the program is missing,
// crashes or is killed, and passes an answer of the program on.
func TestInstalledHookCommandBlocksWhenTheProgramFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX shells")
	}
	const reason = "HELM blocked this action: denied by policy"
	for name, tc := range map[string]struct {
		script       string // empty: no such program
		mode         os.FileMode
		code         int
		stdout, errs string // what the program answered
	}{
		"allowed":        {script: "exit 0", mode: 0o700},
		"denied, exit 0": {script: "echo '{\"deny\":true}'", mode: 0o700, stdout: "{\"deny\":true}\n"},
		"denied, exit 2": {script: "echo '" + reason + "' >&2; exit 2", mode: 0o700, code: 2, errs: reason + "\n"},
		"missing":        {code: 2},
		"not executable": {script: "exit 0", mode: 0o600, code: 2},
		"fails":          {script: "exit 1", mode: 0o700, code: 2},
		"crashed":        {script: "kill -SEGV $$", mode: 0o700, code: 2},
		"killed":         {script: "kill -KILL $$", mode: 0o700, code: 2},
	} {
		for target, shells := range clientHookShells {
			for _, shell := range shells {
				t.Run(name+"/"+target+"/"+strings.Join(shell, " "), func(t *testing.T) {
					program, err := exec.LookPath(shell[0])
					if err != nil {
						t.Skipf("no %s here", shell[0])
					}
					dir := t.TempDir()
					bin := filepath.Join(dir, "it's here", "helm-ai-kernel")
					if err := os.Mkdir(filepath.Dir(bin), 0o700); err != nil {
						t.Fatal(err)
					}
					if tc.script != "" {
						if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+tc.script+"\n"), tc.mode); err != nil {
							t.Fatal(err)
						}
					}
					var stdout, stderr bytes.Buffer
					cmd := exec.CommandContext(t.Context(), program, shell[1], setupHookCommand(setupOptions{Target: target, DataDir: dir}, bin))
					cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}
					cmd.Stdout, cmd.Stderr = &stdout, &stderr
					_ = cmd.Run()
					if got := cmd.ProcessState.ExitCode(); got != tc.code {
						t.Fatalf("exit %d, want %d; stderr: %s", got, tc.code, stderr.String())
					}
					if stdout.String() != tc.stdout {
						t.Errorf("stdout = %q, want %q", stdout.String(), tc.stdout)
					}
					// Codex blocks on exit 2 only with a reason on stderr. The
					// program's own reason stands first.
					const last = "The HELM hook did not allow this action.\n"
					if tc.code == 0 && stderr.Len() != 0 || tc.code == 2 && !strings.HasSuffix(stderr.String(), last) {
						t.Errorf("stderr = %q", stderr.String())
					}
					if tc.errs != "" && stderr.String() != tc.errs+last {
						t.Errorf("stderr = %q, want %q first", stderr.String(), tc.errs)
					}
				})
			}
		}
	}
}

func TestSetupHookBlockSuffixOnlyWhereAShellReadsIt(t *testing.T) {
	for _, tc := range []struct{ target, goos, want string }{
		{"deepseek", "darwin", hookBlockSuffix},
		{"deepseek", "windows", hookBlockSuffix},
		{"codex", "linux", hookBlockSuffix},
		{"codex", "windows", ""},
		{"hermes", "linux", ""},
		{"claude-code", "linux", ""},
	} {
		if got := setupHookBlockSuffix(tc.target, tc.goos); got != tc.want {
			t.Errorf("%s on %s: suffix %q, want %q", tc.target, tc.goos, got, tc.want)
		}
	}
}

// Setup reads the one operator it writes, at the end of its own command.
func TestStaticSetupHookWordsAcceptsOnlyTheBlockSuffix(t *testing.T) {
	const base = "'/opt/helm-ai-kernel' hook pre-tool --client codex --data-dir '/d'"
	plain, err := staticSetupHookWords(base)
	if err != nil {
		t.Fatal(err)
	}
	words, err := staticSetupHookWords(base + hookBlockSuffix)
	if err != nil || strings.Join(words, "\n") != strings.Join(plain, "\n") {
		t.Fatalf("words = %q, %v, want %q", words, err, plain)
	}
	if hookCommandKey(base+hookBlockSuffix) != hookCommandKey(base) {
		t.Error("the suffix changes the identity of the hook")
	}
	if hookCommandConfigKey(base+hookBlockSuffix) == hookCommandConfigKey(base) {
		t.Error("status cannot tell the old form from the new one")
	}
	if words, err := staticSetupHookWords(base + " --policy-profile $(id)" + hookBlockSuffix); err == nil {
		t.Errorf("accepted a computed argument as %q", words)
	}
	for _, command := range []string{
		base + " || exit 0",
		base + " || exit 2",
		base + hookBlockSuffix + " || true",
		base + hookBlockSuffix + "; true",
		base + hookBlockSuffix + hookBlockSuffix,
		base + " && exit 2",
		base + "; true" + hookBlockSuffix,
		base + " | tee /tmp/x" + hookBlockSuffix,
		"/usr/local/bin/my-wrapper hook pre-tool --client codex --data-dir '/d'" + hookBlockSuffix,
		strings.Replace(base, "codex", "claude-code", 1) + hookBlockSuffix,
	} {
		if words, err := staticSetupHookWords(command); err == nil {
			t.Errorf("accepted %q as %q", command, words)
		}
		if hookCommandKey(command) == hookCommandKey(base) {
			t.Errorf("%q has the identity of the HELM hook", command)
		}
	}
}

// An install of an earlier release has the command without the suffix. Status
// reports it, the printed repair brings it up to date and keeps the policy and
// the seed, and remove clears either form.
func TestSetupBringsAnOldHookCommandUpToDate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Codex keeps the old form on Windows")
	}
	for _, target := range []string{"codex", "deepseek"} {
		install := func(t *testing.T, old bool) (matcherTestSetup, setupOptions) {
			t.Helper()
			m := newMatcherTestSetup(t, target)
			seed, policy := customSeedAndPolicy(t)
			var opts setupOptions
			if target == "codex" {
				markCodexProjectTrusted(t, os.Getenv("HOME"), m.opts.Workspace)
				opts = m.installOld(t, m.summary.BinaryPath, seed, policy)
			} else {
				opts = m.opts
				opts.SigningSeedFile, opts.PolicyProfile = seed, policy
				if err := populateSetupPolicyProfileDigest(&opts); err != nil {
					t.Fatal(err)
				}
				if err := installSetupHook(opts, m.summary.BinaryPath); err != nil {
					t.Fatal(err)
				}
			}
			if old {
				root, err := readJSONObject(m.hookPath)
				if err != nil {
					t.Fatal(err)
				}
				hook := arrayValue(objectValue(root, "hooks"), "PreToolUse")[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
				hook["command"] = strings.TrimSuffix(hook["command"].(string), hookBlockSuffix)
				delete(hook, "onFailure")
				if target == "deepseek" {
					hook["fail_closed"] = true
				}
				if err := writeJSONObject(m.hookPath, root, setupPrivateFileRoot(m.opts)); err != nil {
					t.Fatal(err)
				}
			}
			return m, opts
		}
		t.Run(target+"/repair", func(t *testing.T) {
			m, opts := install(t, true)
			code, _, summary := m.status(t, true)
			if code == 0 || summary["client_state"] != "degraded" || (summary["hook_fails_open"] == true) != (target == "codex") {
				t.Fatalf("status of the old form = exit %d, %v", code, summary)
			}
			_, text, _ := m.status(t, false)
			if code, out := runPrintedRepair(t, text); code != 0 {
				t.Fatalf("printed repair = exit %d:\n%s", code, out)
			}
			got, want := m.installedCommands(t), setupHookCommand(opts, m.summary.BinaryPath)
			if len(got) != 1 || got[0] != want || !strings.HasSuffix(want, hookBlockSuffix) {
				t.Fatalf("hook after the repair:\n got %q\nwant %q", got, want)
			}
			raw, err := os.ReadFile(m.hookPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "fail_closed") || strings.Contains(string(raw), `"onFailure": "block"`) != (target == "codex") {
				t.Errorf("fields after the repair:\n%s", raw)
			}
			if _, out, summary := m.status(t, true); summary["hook_installed"] != true || summary["client_state"] == "degraded" {
				t.Errorf("status after the repair:\n%s", out)
			}
		})
		for form, old := range map[string]bool{"old": true, "new": false} {
			t.Run(target+"/remove "+form, func(t *testing.T) {
				m, _ := install(t, old)
				if got := m.installedCommands(t); len(got) != 1 {
					t.Fatalf("hooks before remove: %q", got)
				}
				if code, out := m.run(t, "remove"); code != 0 {
					t.Fatalf("remove = exit %d:\n%s", code, out)
				}
				if got := m.installedCommands(t); len(got) != 0 {
					t.Errorf("remove left %q", got)
				}
			})
		}
	}
}

// A hook that hangs, here on input that never comes, refuses the call before
// the client's own limit, which would let it through.
func TestHookThatHangsRefusesTheCall(t *testing.T) {
	if hookDeadline <= hookClassificationDeadline || hookDeadline > 25*time.Second {
		t.Fatalf("hook deadline %s, want one between the classification deadline and the 30 s timeout setup installs", hookDeadline)
	}
	reader, writer := io.Pipe()
	originalDeadline, originalStdin := hookDeadline, hookStdin
	hookDeadline, hookStdin = 50*time.Millisecond, reader
	t.Cleanup(func() {
		writer.Close()
		hookDeadline, hookStdin = originalDeadline, originalStdin
	})
	for _, client := range []string{"claude-code", "codex", "hermes", "deepseek"} {
		var stdout, stderr bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- runHookCmd([]string{"pre-tool", "--client", client, "--data-dir", t.TempDir()}, &stdout, &stderr)
		}()
		select {
		case code := <-done:
			if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "did not answer") {
				t.Errorf("%s: exit %d stdout=%q stderr=%q, want exit 2 with the reason", client, code, stdout.String(), stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the hook still hangs", client)
		}
	}
}

// A call refused at the deadline did not run, so no ALLOW receipt of it stays:
// not one already written, and not one whose writer finishes later, before or
// after the hook has answered.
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
			for range 200 {
				left, _ = filepath.Glob(filepath.Join(env.dataDir, "receipts", "hooks", "*"))
				if len(left) == 0 {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Errorf("receipts of a refused call: %q", left)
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
				want := []string{"HELM cannot see whether you have approved"}
				if format == "text" {
					want = append(want, "open /hooks and approve the HELM hook")
				}
				for _, text := range want {
					if !strings.Contains(stdout.String(), text) {
						t.Errorf("no %q in:\n%s", text, stdout.String())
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
		"new and old":   func(c string) []string { return []string{c, strings.TrimSuffix(c, hookBlockSuffix)} },
		"old and new":   func(c string) []string { return []string{strings.TrimSuffix(c, hookBlockSuffix), c} },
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
