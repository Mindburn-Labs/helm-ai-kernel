package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// clientHookShells are the ways the clients run a hook command on macOS and
// Linux: DeepSeek with `bash -c`, Codex with the user's shell, as a login shell
// when it did not detect one.
var clientHookShells = map[string][][]string{
	"deepseek": {{"bash", "-c"}},
	"codex":    {{"sh", "-c"}, {"bash", "-c"}, {"bash", "-lc"}, {"zsh", "-c"}, {"zsh", "-lc"}},
}

// Codex and DeepSeek block on exit code 2 and run the action on any other
// failure. The command setup writes blocks when the program is missing,
// crashes or is killed, and passes an answer of the program on unchanged.
func TestInstalledHookCommandBlocksWhenTheProgramFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX shells")
	}
	const reason = "HELM blocked this action: denied by policy"
	for name, tc := range map[string]struct {
		script       string // empty: no such program
		mode         os.FileMode
		code         int
		stdout, errs string // exact, when the program answered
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
					if (tc.code == 0 || tc.errs != "") && stderr.String() != tc.errs {
						t.Errorf("stderr = %q, want %q", stderr.String(), tc.errs)
					}
				})
			}
		}
	}
}

func TestSetupHookBlockSuffixOnlyWhereAShellReadsIt(t *testing.T) {
	for _, tc := range []struct{ target, goos, want string }{
		{"deepseek", "darwin", " || exit 2"},
		{"deepseek", "windows", " || exit 2"},
		{"codex", "linux", " || exit 2"},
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
	words, err := staticSetupHookWords(base + " || exit 2")
	if err != nil || strings.Join(words, "\n") != strings.Join(plain, "\n") {
		t.Fatalf("words = %q, %v, want %q", words, err, plain)
	}
	if hookCommandKey(base+" || exit 2") != hookCommandKey(base) {
		t.Error("the suffix changes the identity of the hook")
	}
	if hookCommandConfigKey(base+" || exit 2") == hookCommandConfigKey(base) {
		t.Error("status cannot tell the old form from the new one")
	}
	if words, err := staticSetupHookWords(base + " --policy-profile $(id) || exit 2"); err == nil {
		t.Errorf("accepted a computed argument as %q", words)
	}
	for _, command := range []string{
		base + " || exit 0",
		base + " || exit 2 || true",
		base + " || exit 2; true",
		base + " || exit 2 || exit 2",
		base + " && exit 2",
		base + "; true || exit 2",
		base + " | tee /tmp/x || exit 2",
		"/usr/local/bin/my-wrapper hook pre-tool --client codex --data-dir '/d' || exit 2",
		strings.Replace(base, "codex", "claude-code", 1) + " || exit 2",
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
				hook["command"] = strings.TrimSuffix(hook["command"].(string), " || exit 2")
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
			if len(got) != 1 || got[0] != want || !strings.HasSuffix(want, " || exit 2") {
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

// brokenWriter is a client that closed the hook's standard output.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestHookRefusesTheCallWhenItsAnswerCannotBeWritten(t *testing.T) {
	env := newHookBypassEnv(t, "observe_draft.v1.allow.json")
	payload := `{"tool_name":"Bash","cwd":"/repo","tool_input":{"command":"curl https://other.example/x"}}`
	var stderr bytes.Buffer
	if code := runHookBeforeDeadline(env.args, strings.NewReader(payload), brokenWriter{}, &stderr); code != 2 {
		t.Fatalf("exit %d stderr=%s, want 2", code, stderr.String())
	}
}
