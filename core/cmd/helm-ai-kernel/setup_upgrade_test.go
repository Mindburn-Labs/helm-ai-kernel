package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// After an upgrade `setup repair` without a scope brings each install that is
// there up to date, and adds none. A hook of 0.15.0 runs 30 s and does not wait
// for a person, so status asks for the repair and is healthy after it.
func TestSetupRepairFindsTheHookOfAnEarlierRelease(t *testing.T) {
	holds := regexp.MustCompile(` --hold \S+`)
	for _, target := range []string{"claude-code", "codex"} {
		for _, scopes := range [][]string{{"project"}, {"user"}, {"project", "user"}, nil} {
			t.Run(target+" "+strings.Join(scopes, "+"), func(t *testing.T) {
				m := newMatcherTestSetup(t, target)
				if err := os.MkdirAll(os.Getenv("HOME"), 0o750); err != nil {
					t.Fatal(err)
				}
				t.Chdir(m.opts.Workspace)
				installs := map[string]matcherTestSetup{}
				for _, scope := range []string{"project", "user"} {
					other := m
					other.opts.Scope = scope
					other.hookPath = setupHookConfigPath(other.opts)
					installs[scope] = other
				}
				for _, scope := range scopes {
					install := installs[scope]
					if target == "claude-code" {
						claudeMCPClient(t, setupClientConfigPath(install.opts))
						writeSetupMCPTestConfig(t, target, setupClientConfigPath(install.opts), m.summary.BinaryPath, m.opts.DataDir)
					}
					if err := installSetupHook(install.opts, m.summary.BinaryPath); err != nil {
						t.Fatal(err)
					}
					root, err := readJSONObject(install.hookPath)
					if err != nil {
						t.Fatal(err)
					}
					hook := arrayValue(objectValue(root, "hooks"), "PreToolUse")[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
					hook["command"], hook["timeout"] = holds.ReplaceAllString(hookCommandFromAny(hook), ""), 30
					if err := writeJSONObject(install.hookPath, root, setupPrivateFileRoot(install.opts)); err != nil {
						t.Fatal(err)
					}
				}
				run := func(args ...string) (int, string, string) {
					var out, errOut bytes.Buffer
					code := Run(append([]string{"helm-ai-kernel", "setup"}, append(args, "--data-dir", m.opts.DataDir)...), &out, &errOut)
					return code, out.String(), errOut.String()
				}
				status := func(scope string) map[string]any {
					_, out, errOut := run("status", target, "--scope", scope, "--json")
					var summary map[string]any
					if err := json.Unmarshal([]byte(out), &summary); err != nil {
						t.Fatalf("%v: %s%s", err, out, errOut)
					}
					return summary
				}
				for _, scope := range scopes {
					if s := status(scope); s["hook_cannot_wait"] != true || s["lifecycle"] != "degraded" || !strings.Contains(jsonText(t, s["warnings"]), "setup repair "+target+" --scope "+scope) {
						t.Fatalf("status %s does not ask for the repair: %v", scope, s)
					}
				}
				code, out, errOut := run("repair", target, "--yes", "--json")
				if scopes == nil {
					// Nothing is installed: a hook for every project of the
					// user is not what a repair is asked for.
					if code == 0 || !strings.Contains(errOut, "nothing was changed") || !strings.Contains(errOut, "helm-ai-kernel setup "+target+" --yes") {
						t.Errorf("repair = %d: %s%s", code, out, errOut)
					}
					for _, install := range installs {
						if _, err := os.Lstat(install.hookPath); !os.IsNotExist(err) {
							t.Errorf("the repair wrote %s: %v", install.hookPath, err)
						}
					}
					return
				}
				if code != 0 {
					t.Fatalf("repair = %d: %s%s", code, out, errOut)
				}
				if !json.Valid([]byte(out)) {
					t.Fatalf("not one JSON value: %s", out)
				}
				for scope, install := range installs {
					commands := install.installedCommands(t)
					if !slices.Contains(scopes, scope) {
						if len(commands) != 0 {
							t.Errorf("the repair added a hook to %s", install.hookPath)
						}
						continue
					}
					if len(commands) != 1 || !holds.MatchString(commands[0]) {
						t.Errorf("%s: %q", scope, commands)
					}
					raw, err := os.ReadFile(filepath.Clean(install.hookPath))
					if err != nil || !regexp.MustCompile(`"timeout": *150\b`).Match(raw) {
						t.Errorf("%s keeps the old time: %s %v", scope, raw, err)
					}
					if s := status(scope); s["hook_cannot_wait"] != nil {
						t.Errorf("status %s after the repair: %v", scope, s)
					}
				}
			})
		}
	}
}

func jsonText(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
