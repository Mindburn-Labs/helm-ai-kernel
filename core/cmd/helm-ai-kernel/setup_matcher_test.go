package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// matcherTestSetup is one client install in a scratch home and workspace.
type matcherTestSetup struct {
	opts     setupOptions
	summary  setupSummary
	hookPath string
	command  string
}

func newMatcherTestSetup(t *testing.T, target string) matcherTestSetup {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	workspace := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(workspace, 0o750); err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(workspace); err == nil {
		workspace = resolved
	}
	stubSetupSideEffects(t)
	opts := setupOptions{Target: target, Scope: "project", Workspace: workspace, DataDir: filepath.Join(tmp, "helm")}
	summary, err := buildSetupSummary(opts)
	if err != nil {
		t.Fatal(err)
	}
	return matcherTestSetup{opts: opts, summary: summary, hookPath: summary.HookConfigPath, command: setupHookCommand(opts, summary.BinaryPath)}
}

func (m matcherTestSetup) writeClaudeHookEntry(t *testing.T, matcher string, hooks ...map[string]any) {
	t.Helper()
	items := []any{}
	for _, hook := range hooks {
		items = append(items, hook)
	}
	raw, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{map[string]any{"matcher": matcher, "hooks": items}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(m.hookPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.hookPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (m matcherTestSetup) installedMatchers(t *testing.T) []string {
	t.Helper()
	root, err := readJSONObject(m.hookPath)
	if err != nil {
		t.Fatal(err)
	}
	var matchers []string
	for _, item := range arrayValue(objectValue(root, "hooks"), "PreToolUse") {
		if obj, ok := item.(map[string]any); ok {
			matcher, _ := obj["matcher"].(string)
			matchers = append(matchers, matcher)
		}
	}
	return matchers
}

func (m matcherTestSetup) install(t *testing.T) (stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run([]string{"helm-ai-kernel", "setup", m.opts.Target, "--scope", "project", "--workspace", m.opts.Workspace, "--yes", "--no-quickstart", "--json", "--data-dir", m.opts.DataDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("setup exit = %d stdout = %s stderr = %s", code, out.String(), errOut.String())
	}
	return out.String(), errOut.String()
}

// The matcher an earlier release installed: before the read and fetch tools.
const olderClaudeMatcher = "^(Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*)$"

// An entry that holds only the HELM hook is HELM's, so a re-install gives it
// the matcher of this release and with it the tools this release classifies.
func TestSetupUpgradesTheMatcherOfItsOwnHookEntry(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	m.writeClaudeHookEntry(t, olderClaudeMatcher, map[string]any{"type": "command", "command": m.command, "timeout": 30, "onFailure": "block"})
	m.install(t)
	if got := m.installedMatchers(t); len(got) != 1 || got[0] != setupHookMatcher("claude-code") {
		t.Fatalf("matchers after a re-install = %q, want only %q", got, setupHookMatcher("claude-code"))
	}
}

// An entry that also holds another hook is the user's: setup leaves its
// matcher alone and says so, naming the file and the matcher it kept.
func TestSetupWarnsAboutASharedHookEntryItWillNotRewrite(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	m.writeClaudeHookEntry(t, olderClaudeMatcher,
		map[string]any{"type": "command", "command": m.command, "timeout": 30, "onFailure": "block"},
		map[string]any{"type": "command", "command": "other-hook"})
	stdout, stderr := m.install(t)
	if got := m.installedMatchers(t); len(got) != 1 || got[0] != olderClaudeMatcher {
		t.Fatalf("matchers after a re-install = %q, want the shared entry left as %q", got, olderClaudeMatcher)
	}
	for _, text := range []string{m.hookPath, olderClaudeMatcher, setupHookMatcher("claude-code")} {
		if !strings.Contains(stderr, text) {
			t.Errorf("setup did not warn with %q:\n%s", text, stderr)
		}
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil {
		t.Fatalf("summary JSON: %v\n%s", err, stdout)
	}
	if warnings, _ := summary["warnings"].([]any); len(warnings) != 1 {
		t.Fatalf("summary warnings = %v, want the one shared entry", summary["warnings"])
	}
}

// setup status compares the installed matcher with the one this release
// installs, so an install that routes fewer tools is reported, not healthy.
func TestSetupStatusReportsAnOutdatedHookMatcher(t *testing.T) {
	for _, tc := range []struct {
		target, older string
	}{
		{"claude-code", olderClaudeMatcher},
		{"hermes", "^(terminal|write_file|patch|mcp_.*)$"},
	} {
		t.Run(tc.target, func(t *testing.T) {
			m := newMatcherTestSetup(t, tc.target)
			writeSetupMCPTestConfig(t, tc.target, m.summary.ClientConfigPath, m.summary.BinaryPath, m.opts.DataDir)
			install := func(matcher string) {
				t.Helper()
				var err error
				if tc.target == "hermes" {
					err = upsertHermesHookConfig(m.hookPath, matcher, m.command, setupPrivateFileRoot(m.opts))
				} else {
					_ = os.Remove(m.hookPath)
					err = upsertHookConfig(tc.target, m.hookPath, matcher, m.command, setupPrivateFileRoot(m.opts))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			status := func(jsonOut bool) (int, string) {
				t.Helper()
				args := []string{"helm-ai-kernel", "setup", "status", tc.target, "--scope", "project", "--workspace", m.opts.Workspace, "--data-dir", m.opts.DataDir}
				if jsonOut {
					args = append(args, "--json")
				}
				var stdout, stderr bytes.Buffer
				code := Run(args, &stdout, &stderr)
				return code, stdout.String()
			}

			install(tc.older)
			code, out := status(true)
			var summary map[string]any
			if err := json.Unmarshal([]byte(out), &summary); err != nil {
				t.Fatalf("status JSON: %v\n%s", err, out)
			}
			if summary["hook_matcher"] != tc.older || summary["hook_matcher_expected"] != setupHookMatcher(tc.target) || summary["hook_matcher_outdated"] != true {
				t.Fatalf("status does not report the outdated matcher: %v", summary)
			}
			if code == 0 {
				t.Fatalf("status exit = 0 with an outdated matcher")
			}
			if _, text := status(false); !strings.Contains(text, "outdated") || !strings.Contains(text, tc.older) {
				t.Fatalf("status text does not report the outdated matcher:\n%s", text)
			}

			install(setupHookMatcher(tc.target))
			_, out = status(true)
			summary = map[string]any{}
			if err := json.Unmarshal([]byte(out), &summary); err != nil {
				t.Fatalf("status JSON: %v\n%s", err, out)
			}
			if summary["hook_matcher"] != setupHookMatcher(tc.target) || summary["hook_matcher_outdated"] == true {
				t.Fatalf("status reports a current matcher as outdated: %v", summary)
			}
		})
	}
}

// Tools that run code, load a URL or read an MCP resource reach the hook.
func TestSetupHookMatcherRoutesCodeBrowserAndResourceTools(t *testing.T) {
	for target, tools := range map[string][]string{
		"claude-code": {"ReadMcpResourceTool", "ListMcpResourcesTool"},
		"hermes":      {"execute_code", "browser_navigate", "vision_analyze"},
	} {
		for _, tool := range tools {
			if !regexpMatches(t, setupHookMatcher(target), tool) {
				t.Errorf("%s matcher %q does not route %s", target, setupHookMatcher(target), tool)
			}
		}
	}
}

// Running setup again changes nothing once the hook is current.
func TestSetupHookInstallIsIdempotent(t *testing.T) {
	for _, target := range []string{"claude-code", "hermes"} {
		t.Run(target, func(t *testing.T) {
			m := newMatcherTestSetup(t, target)
			m.install(t)
			first, err := os.ReadFile(m.hookPath)
			if err != nil {
				t.Fatal(err)
			}
			_, stderr := m.install(t)
			second, err := os.ReadFile(m.hookPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first, second) {
				t.Fatalf("a second setup changed %s:\n%s\n---\n%s", m.hookPath, first, second)
			}
			if strings.Contains(stderr, "matcher") {
				t.Fatalf("a current install warned about its matcher:\n%s", stderr)
			}
		})
	}
}

// statusJSON runs setup status for the test install and decodes its summary.
func (m matcherTestSetup) status(t *testing.T, jsonOut bool) (int, string, map[string]any) {
	t.Helper()
	args := []string{"helm-ai-kernel", "setup", "status", m.opts.Target, "--scope", "project", "--workspace", m.opts.Workspace, "--data-dir", m.opts.DataDir}
	if jsonOut {
		args = append(args, "--json")
	}
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	if !jsonOut {
		return code, stdout.String(), nil
	}
	var summary map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("status JSON: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	return code, stdout.String(), summary
}

// The upgrade hint is a command that upgrades this install: for a project
// install it names the scope, the workspace and the data directory, so it
// does not configure another one.
func TestSetupOutdatedMatcherHintUpgradesThisInstall(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	writeSetupMCPTestConfig(t, "claude-code", m.summary.ClientConfigPath, m.summary.BinaryPath, m.opts.DataDir)
	if err := upsertHookConfig("claude-code", m.hookPath, olderClaudeMatcher, m.command, setupPrivateFileRoot(m.opts)); err != nil {
		t.Fatal(err)
	}
	want := "helm-ai-kernel setup repair claude-code --scope project --workspace " + shellQuote(m.opts.Workspace) + " --yes --data-dir " + shellQuote(m.opts.DataDir)
	_, text, _ := m.status(t, false)
	if !strings.Contains(text, want) {
		t.Fatalf("status text does not give the upgrade command %q:\n%s", want, text)
	}
	if _, _, summary := m.status(t, true); summary["hook_matcher_upgrade_command"] != want {
		t.Fatalf("status JSON hook_matcher_upgrade_command = %v, want %q", summary["hook_matcher_upgrade_command"], want)
	}
}

// writeClaudeHookEntries writes one PreToolUse entry per matcher, each holding
// only the HELM hook.
func (m matcherTestSetup) writeClaudeHookEntries(t *testing.T, matchers ...string) {
	t.Helper()
	entries := []any{}
	for _, matcher := range matchers {
		entries = append(entries, map[string]any{"matcher": matcher, "hooks": []any{map[string]any{"type": "command", "command": m.command, "timeout": 30, "onFailure": "block"}}})
	}
	raw, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": entries}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(m.hookPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.hookPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A tool reaches the hook when any entry that holds the HELM hook routes it,
// so status reads every such entry, not the first.
func TestSetupStatusReadsEveryHelmHookEntry(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	writeSetupMCPTestConfig(t, "claude-code", m.summary.ClientConfigPath, m.summary.BinaryPath, m.opts.DataDir)
	readers := "^(PowerShell|Monitor|Read|Grep|Glob|WebFetch|ReadMcpResourceTool|ListMcpResourcesTool)$"
	m.writeClaudeHookEntries(t, olderClaudeMatcher, readers)
	_, out, summary := m.status(t, true)
	if summary["hook_matcher_outdated"] == true {
		t.Fatalf("two entries that together route every tool were reported outdated:\n%s", out)
	}
	if matchers, _ := summary["hook_matchers"].([]any); len(matchers) != 2 || matchers[0] != olderClaudeMatcher || matchers[1] != readers {
		t.Fatalf("hook_matchers = %v, want both entries", summary["hook_matchers"])
	}

	m.writeClaudeHookEntries(t, olderClaudeMatcher, "^(Read)$")
	_, out, summary = m.status(t, true)
	missing, _ := summary["hook_matcher_missing_tools"].([]any)
	var names []string
	for _, tool := range missing {
		names = append(names, tool.(string))
	}
	if summary["hook_matcher_outdated"] != true || strings.Join(names, ",") != "PowerShell,Monitor,Grep,Glob,WebFetch,ReadMcpResourceTool,ListMcpResourcesTool" {
		t.Fatalf("missing tools = %v (outdated %v), want the tools neither entry routes:\n%s", names, summary["hook_matcher_outdated"], out)
	}
}

// Claude Code reads a matcher of plain names as exact tool names and any other
// matcher as a regular expression that may match anywhere in the name. setup
// reads it the same way, so "Edit" does not count as routing MultiEdit.
func TestSetupReadsAClaudeCodeMatcherAsClaudeCodeDoes(t *testing.T) {
	for _, tc := range []struct {
		matcher string
		missing string
	}{
		{"Bash|Edit|Write|Read|Grep|Glob|WebFetch|ReadMcpResourceTool|ListMcpResourcesTool", "PowerShell,Monitor,MultiEdit,NotebookEdit,mcp__.*"},
		{"Edit", "Bash,PowerShell,Monitor,Write,MultiEdit,NotebookEdit,Read,Grep,Glob,WebFetch,ReadMcpResourceTool,ListMcpResourcesTool,mcp__.*"},
		{"Bash|PowerShell|Monitor|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|WebFetch|ReadMcpResourceTool|ListMcpResourcesTool|mcp__github__create_issue", "mcp__.*"},
		{"Bash|PowerShell|Monitor|.*Edit|Write|Read|Grep|Glob|WebFetch|.*McpResource.*|mcp__.*", ""},
		{"Edit|Write|Bash|PowerShell|Monitor|Read|Gr.p|Glob|WebFetch|Mcp|mcp__", ""},
		{"*", ""},
		{"", ""},
		{setupHookMatcher("claude-code"), ""},
	} {
		if got := strings.Join(setupHookMatcherMissing("claude-code", tc.matcher), ","); got != tc.missing {
			t.Errorf("matcher %q misses %q, want %q", tc.matcher, got, tc.missing)
		}
	}
}

// setup does not rewrite an entry it shares with other hooks, so status does
// not offer setup as the fix for one: it says to edit the entry instead.
func TestSetupStatusOffersNoUpgradeForASharedHookEntry(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	writeSetupMCPTestConfig(t, "claude-code", m.summary.ClientConfigPath, m.summary.BinaryPath, m.opts.DataDir)
	m.writeClaudeHookEntry(t, olderClaudeMatcher,
		map[string]any{"type": "command", "command": m.command, "timeout": setupHookTimeout.Seconds(), "onFailure": "block"},
		map[string]any{"type": "command", "command": "other-hook"})
	_, out, summary := m.status(t, true)
	if summary["hook_matcher_outdated"] != true {
		t.Fatalf("a shared entry with an old matcher was not reported outdated:\n%s", out)
	}
	if command, present := summary["hook_matcher_upgrade_command"]; present {
		t.Fatalf("status offers %v for an entry setup will not rewrite", command)
	}
	warnings, _ := summary["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), m.hookPath) || !strings.Contains(warnings[0].(string), olderClaudeMatcher) {
		t.Fatalf("warnings = %v, want one that names the file and the matcher", summary["warnings"])
	}
	_, text, _ := m.status(t, false)
	if strings.Contains(text, "to upgrade it") || !strings.Contains(text, "also holds other hooks") {
		t.Fatalf("status text offers setup for a shared entry or does not say why it cannot:\n%s", text)
	}
}

// A shared entry with an old matcher beside an entry of HELM's own that
// routes every tool leaves nothing unrouted, so setup has nothing to warn
// about.
func TestSetupDoesNotWarnWhenAnotherEntryRoutesEveryTool(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	shared := map[string]any{"matcher": olderClaudeMatcher, "hooks": []any{
		map[string]any{"type": "command", "command": m.command, "timeout": 30, "onFailure": "block"},
		map[string]any{"type": "command", "command": "other-hook"},
	}}
	own := map[string]any{"matcher": setupHookMatcher("claude-code"), "hooks": []any{map[string]any{"type": "command", "command": m.command, "timeout": 30, "onFailure": "block"}}}
	raw, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{shared, own}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(m.hookPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.hookPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := m.install(t)
	if strings.Contains(stderr, "warning") {
		t.Fatalf("setup warned although every tool is routed:\n%s", stderr)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil {
		t.Fatalf("summary JSON: %v\n%s", err, stdout)
	}
	if warnings, present := summary["warnings"]; present {
		t.Fatalf("summary warnings = %v, want none", warnings)
	}
}

// The upgrade hint keeps the install's policy profile, so running it does not
// fall back to the built-in profile.
func TestSetupOutdatedMatcherHintKeepsThePolicyProfile(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	writeSetupMCPTestConfig(t, "claude-code", m.summary.ClientConfigPath, m.summary.BinaryPath, m.opts.DataDir)
	raw, err := os.ReadFile(filepath.Join(kernelRepoRoot(t), "fixtures", "workstation", "policies", "observe_draft.v1.allow.json"))
	if err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(profile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := m.opts
	opts.PolicyProfile = profile
	if err := populateSetupPolicyProfileDigest(&opts); err != nil {
		t.Fatal(err)
	}
	if err := upsertHookConfig("claude-code", m.hookPath, olderClaudeMatcher, setupHookCommand(opts, m.summary.BinaryPath), setupPrivateFileRoot(m.opts)); err != nil {
		t.Fatal(err)
	}
	_, out, summary := m.status(t, true)
	command, _ := summary["hook_matcher_upgrade_command"].(string)
	if !strings.Contains(command, " --policy-profile "+shellQuote(profile)) {
		t.Fatalf("upgrade command %q does not keep the policy profile %s:\n%s", command, profile, out)
	}
	args, err := staticSetupHookWords(command)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("the upgrade command failed with exit %d:\n%s", code, stderr.String())
	}
	if got := m.installedMatchers(t); !reflect.DeepEqual(got, []string{setupHookMatcher("claude-code")}) || !strings.Contains(m.installedCommands(t)[0], shellQuote(profile)) {
		t.Fatalf("after the upgrade command: matchers %v, hooks %q", got, m.installedCommands(t))
	}
}

func TestSetupDoesNotInferMCPFamilyCoverageFromExamples(t *testing.T) {
	for _, target := range []string{"claude-code", "codex", "hermes", "deepseek"} {
		pattern, example := "mcp__.*", "mcp__server__tool"
		if target == "hermes" || target == "deepseek" {
			pattern, example = "mcp_.*", "mcp_server_tool"
		}
		for _, replacement := range []string{example, example + "|" + example + "_other", "mcp_.*_tool"} {
			matcher := strings.Replace(setupHookMatcher(target), pattern, replacement, 1)
			if missing := setupHookMatchersMissing(target, []string{matcher}); len(missing) == 0 {
				t.Errorf("%s %q claims MCP family coverage", target, matcher)
			}
		}
		if missing := setupHookMatchersMissing(target, []string{setupHookMatcher(target)}); len(missing) != 0 {
			t.Errorf("%s shipped matcher misses %v", target, missing)
		}
	}
	m := newMatcherTestSetup(t, "claude-code")
	writeSetupMCPTestConfig(t, "claude-code", m.summary.ClientConfigPath, m.summary.BinaryPath, m.opts.DataDir)
	narrow := strings.Replace(setupHookMatcher("claude-code"), "mcp__.*", "mcp__server__tool", 1)
	m.writeClaudeHookEntry(t, narrow, map[string]any{"type": "command", "command": m.command, "timeout": 30, "onFailure": "block"}, map[string]any{"type": "command", "command": "other-hook"})
	_, out, summary := m.status(t, true)
	if summary["hook_matcher_outdated"] != true || summary["client_state"] != "degraded" {
		t.Errorf("narrow matcher not degraded: %s", out)
	}
	warnings, _ := summary["warnings"].([]any)
	if len(warnings) == 0 {
		t.Error("shared narrow MCP matcher emitted no warning")
	}
	m.writeClaudeHookEntry(t, setupHookMatcher("claude-code"), map[string]any{"type": "command", "command": m.command, "timeout": 30, "onFailure": "block"}, map[string]any{"type": "command", "command": "other-hook"})
	_, out, summary = m.status(t, true)
	if summary["hook_matcher_outdated"] == true {
		t.Errorf("complete shared matcher degraded: %s", out)
	}
}

// claudeMCPClient stands in for `claude mcp`: add refuses a name that the
// scope already holds, as Claude Code 2.1.294 does.
func claudeMCPClient(t *testing.T, configPath string) {
	t.Helper()
	setupInstallMCP = installSetupMCP
	setupExecCommand = func(_, name string, args ...string) error {
		root, err := readJSONObject(configPath)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		servers := objectValue(root, "mcpServers")
		_, exists := servers[setupMCPServerName]
		switch args[1] {
		case "add":
			if exists {
				return errors.New("MCP server already exists")
			}
			command := args[slices.Index(args, "--")+1:]
			servers[setupMCPServerName] = map[string]any{"type": "stdio", "command": command[0], "args": command[1:]}
		case "remove":
			if !exists {
				return errors.New("no MCP server found")
			}
			delete(servers, setupMCPServerName)
		default:
			return fmt.Errorf("unexpected command %s %v", name, args)
		}
		return writeJSONObject(configPath, map[string]any{"mcpServers": servers}, "")
	}
}

// Claude Code runs the action when a hook crashes, times out or cannot start,
// unless the hook says "onFailure": "block". Status reports an install that
// lets the action through or starts a program that is gone, and the command it
// prints repairs it: every HELM hook then blocks, the user's own hook, policy
// and signing seed stay.
func TestSetupRepairsAClaudeCodeHookThatFailsOpen(t *testing.T) {
	seed, policy := customSeedAndPolicy(t)
	helm := func(command string, onFailure any) map[string]any {
		hook := map[string]any{"type": "command", "command": command, "timeout": 30}
		if onFailure != nil {
			hook["onFailure"] = onFailure
		}
		return hook
	}
	moved := func(m matcherTestSetup) string { return setupHookCommand(m.opts, "/gone/helm-ai-kernel") }
	for name, tc := range map[string]struct {
		hooks     func(matcherTestSetup) []map[string]any
		mcpBinary string
		failsOpen bool
		wantSeed  bool
		policy    string
	}{
		"v0.14.0":         {hooks: func(m matcherTestSetup) []map[string]any { return []map[string]any{helm(m.command, nil)} }, failsOpen: true},
		"set to continue": {hooks: func(m matcherTestSetup) []map[string]any { return []map[string]any{helm(m.command, "continue")} }, failsOpen: true},
		"one of two blocks": {hooks: func(m matcherTestSetup) []map[string]any {
			return []map[string]any{helm(m.command, "block"), helm(m.command, nil)}
		}, failsOpen: true},
		"other of two blocks": {hooks: func(m matcherTestSetup) []map[string]any {
			return []map[string]any{helm(m.command, nil), helm(m.command, "block")}
		}, failsOpen: true},
		"custom policy and signing seed": {hooks: func(m matcherTestSetup) []map[string]any {
			opts := m.opts
			opts.SigningSeedFile, opts.PolicyProfile = seed, policy
			if err := populateSetupPolicyProfileDigest(&opts); err != nil {
				t.Fatal(err)
			}
			return []map[string]any{helm(setupHookCommand(opts, m.summary.BinaryPath), nil)}
		}, failsOpen: true, wantSeed: true, policy: policy},
		"moved program": {hooks: func(m matcherTestSetup) []map[string]any { return []map[string]any{helm(moved(m), "block")} }, mcpBinary: "/gone/helm-ai-kernel"},
		"moved beside current": {hooks: func(m matcherTestSetup) []map[string]any {
			return []map[string]any{helm(moved(m), "block"), helm(m.command, "block")}
		}},
		"signing seed": {hooks: func(m matcherTestSetup) []map[string]any {
			return []map[string]any{helm(m.command+" --signing-seed-file "+shellQuote(seed), nil)}
		}, failsOpen: true, wantSeed: true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMatcherTestSetup(t, "claude-code")
			claudeMCPClient(t, m.summary.ClientConfigPath)
			writeSetupMCPTestConfig(t, "claude-code", m.summary.ClientConfigPath, cmp.Or(tc.mcpBinary, m.summary.BinaryPath), m.opts.DataDir)
			own := map[string]any{"type": "command", "command": "/usr/bin/true"}
			m.writeClaudeHookEntry(t, setupHookMatcher("claude-code"), append(tc.hooks(m), own)...)

			code, _, summary := m.status(t, true)
			if got := summary["hook_fails_open"] == true; code == 0 || got != tc.failsOpen {
				t.Fatalf("status before the repair = exit %d, hook_fails_open %v, want a failure and %v", code, got, tc.failsOpen)
			}
			opts := m.opts
			opts.PolicyProfile = tc.policy
			repair := setupRecoveryCommand(opts)
			if _, text, _ := m.status(t, false); !strings.Contains(text, repair) || strings.Contains(text, seed) {
				t.Fatalf("status must print %q and not the path of the seed:\n%s", repair, text)
			}
			args, err := staticSetupHookWords(repair)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if code := Run(args, &stdout, &stderr); code != 0 {
				t.Fatalf("the printed command failed with exit %d:\n%s", code, stderr.String())
			}

			if code, out, summary := m.status(t, true); code != 0 || summary["hook_fails_open"] != nil {
				t.Fatalf("status after the repair = exit %d:\n%s", code, out)
			}
			root, err := readJSONObject(m.hookPath)
			if err != nil {
				t.Fatal(err)
			}
			hooks := arrayValue(objectValue(root, "hooks"), "PreToolUse")[0].(map[string]any)["hooks"].([]any)
			for _, hook := range hooks[:len(hooks)-1] {
				hook := hook.(map[string]any)
				command := hook["command"].(string)
				if hook["onFailure"] != "block" || !strings.HasPrefix(bareHookCommand(command), shellQuote(m.summary.BinaryPath)) || strings.Contains(command, seed) != tc.wantSeed || strings.Contains(command, policy) != (tc.policy != "") {
					t.Errorf("HELM hook after the repair: %v", hook)
				}
			}
			if got := hooks[len(hooks)-1]; !reflect.DeepEqual(got, own) {
				t.Errorf("the user's own hook changed: %v", got)
			}
		})
	}
}

func failHookWrite(t *testing.T) {
	t.Helper()
	original := setupInstallHook
	t.Cleanup(func() { setupInstallHook = original })
	setupInstallHook = func(setupOptions, string) error { return errors.New("disk full") }
}

// customSeedAndPolicy writes a signing seed and a policy profile of the user's.
func customSeedAndPolicy(t *testing.T) (seed, policy string) {
	t.Helper()
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(kernelRepoRoot(t), "fixtures", "workstation", "policies", "observe_draft.v1.allow.json"))
	if err != nil {
		t.Fatal(err)
	}
	seed, policy = filepath.Join(dir, "seed.hex"), filepath.Join(dir, "policy.json")
	for path, content := range map[string][]byte{seed: []byte(strings.Repeat("5a", 32)), policy: raw} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return seed, policy
}

// installOld writes the hook and the MCP server of a complete install that
// starts bin, and returns the options the hook was written with.
func (m matcherTestSetup) installOld(t *testing.T, bin, seed, policy string) setupOptions {
	t.Helper()
	opts := m.opts
	opts.SigningSeedFile, opts.PolicyProfile = seed, policy
	if err := populateSetupPolicyProfileDigest(&opts); err != nil {
		t.Fatal(err)
	}
	writeSetupMCPTestConfig(t, opts.Target, m.summary.ClientConfigPath, bin, opts.DataDir)
	if err := installSetupHook(opts, bin); err != nil {
		t.Fatal(err)
	}
	return opts
}

func (m matcherTestSetup) run(t *testing.T, command string) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run([]string{"helm-ai-kernel", "setup", command, m.opts.Target, "--scope", "project", "--workspace", m.opts.Workspace, "--yes", "--data-dir", m.opts.DataDir}, &stdout, &stderr)
	return code, stdout.String() + stderr.String()
}

func (m matcherTestSetup) installedCommands(t *testing.T) []string {
	t.Helper()
	commands, err := setupInstalledHookCommands(m.opts, m.hookPath, m.summary.BinaryPath)
	if err != nil {
		t.Fatal(err)
	}
	return commands
}

// `setup` run again over a complete install, or after the program moved, does
// not stop at the MCP server that is already there. It keeps the policy and
// the signing seed of the install, and leaves one hook.
func TestSetupRunsAgainOverAnInstall(t *testing.T) {
	for name, binary := range map[string]string{"same program": "", "moved program": "/gone/helm-ai-kernel"} {
		t.Run(name, func(t *testing.T) {
			m := newMatcherTestSetup(t, "claude-code")
			claudeMCPClient(t, m.summary.ClientConfigPath)
			seed, policy := customSeedAndPolicy(t)
			opts := m.installOld(t, cmp.Or(binary, m.summary.BinaryPath), seed, policy)
			m.install(t)
			if code, out, _ := m.status(t, true); code != 0 {
				t.Fatalf("status after setup ran again = exit %d:\n%s", code, out)
			}
			if got, want := m.installedCommands(t), setupHookCommand(opts, m.summary.BinaryPath); len(got) != 1 || got[0] != want {
				t.Fatalf("hooks after setup ran again:\n got %q\nwant %q", got, want)
			}
			var stdout, stderr bytes.Buffer
			if code := Run([]string{"helm-ai-kernel", "setup", "claude-code", "--scope", "project", "--workspace", m.opts.Workspace, "--yes", "--no-quickstart", "--data-dir", m.opts.DataDir, "--policy-profile", ""}, &stdout, &stderr); code != 0 {
				t.Fatalf("setup with the built-in policy = exit %d:\n%s", code, stderr.String())
			}
			if got := m.installedCommands(t); len(got) != 1 || strings.Contains(got[0], "--policy-profile") || !strings.Contains(got[0], seed) {
				t.Fatalf("hooks after setup with the built-in policy: %q", got)
			}
		})
	}
}

// v0.14.0 stopped at the MCP server when setup ran again and left a recovery
// marker that names neither the policy nor the seed of the install.
func TestSetupRepairKeepsWhatAnOldMarkerDoesNotName(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	claudeMCPClient(t, m.summary.ClientConfigPath)
	seed, policy := customSeedAndPolicy(t)
	opts := m.installOld(t, m.summary.BinaryPath, seed, policy)
	if err := os.MkdirAll(m.opts.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := beginSetupRecovery(m.opts); err != nil {
		t.Fatal(err)
	}
	code, text, _ := m.status(t, false)
	if code == 0 || !strings.Contains(text, "--policy-profile "+shellQuote(policy)) {
		t.Fatalf("status = exit %d, want a recovery command with the policy:\n%s", code, text)
	}
	if code, out := runPrintedRepair(t, text); code != 0 {
		t.Fatalf("printed repair = exit %d:\n%s", code, out)
	}
	if got, want := m.installedCommands(t), setupHookCommand(opts, m.summary.BinaryPath); len(got) != 1 || got[0] != want {
		t.Fatalf("hook after the repair:\n got %q\nwant %q", got, want)
	}
}

// After the program moved, Claude Code cannot start the hook and blocks each
// call. The overview must not call that absent, and remove must clear it.
func TestSetupSeesAndRemovesTheHookOfAMovedProgram(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	claudeMCPClient(t, m.summary.ClientConfigPath)
	m.installOld(t, "/gone/helm-ai-kernel", "", "")

	var stdout, stderr bytes.Buffer
	code := Run([]string{"helm-ai-kernel", "setup", "status", "--workspace", m.opts.Workspace, "--data-dir", m.opts.DataDir}, &stdout, &stderr)
	if code == 0 || !strings.Contains(stdout.String(), "Warning: "+m.hookPath) || !strings.Contains(stdout.String(), setupRecoveryCommand(m.opts)) {
		t.Fatalf("overview = exit %d, want a warning with the repair command:\n%s", code, stdout.String())
	}
	m.writeClaudeHookEntry(t, setupHookMatcher("claude-code"), map[string]any{"type": "command", "command": setupHookCommand(m.opts, "/gone/helm-ai-kernel")})
	if _, _, summary := m.status(t, true); summary["hook_fails_open"] != true {
		t.Errorf("status of a moved v0.14.0 install: hook_fails_open = %v", summary["hook_fails_open"])
	}
	if code, out := m.run(t, "remove"); code != 0 {
		t.Fatalf("remove = exit %d:\n%s", code, out)
	}
	if got := m.installedCommands(t); len(got) != 0 {
		t.Errorf("remove left the hook: %q", got)
	}
	if server, named := setupMCPEntry(m.opts, m.summary.ClientConfigPath); named {
		t.Errorf("remove left the MCP server: %+v", server)
	}
}

// A hook that another install wrote, such as one a colleague committed, stays as
// it is. Setup, status and doctor name it, and say when it cannot work here.
func TestSetupNamesTheHookOfAnotherInstall(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "helm-ai-kernel")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	here, elsewhere := filepath.Join(t.TempDir(), ".helm-ai-kernel"), filepath.Join(bin, "colleague", ".helm-ai-kernel")
	for dir, want := range map[string]int{filepath.Join(t.TempDir(), "data"): hookAllowExitCode, elsewhere: 2} {
		call := strings.NewReader(`{"session_id":"s","tool_name":"Write","tool_input":{"file_path":"AGENTS.md","content":"x"}}`)
		if code := runHookPreToolCmd([]string{"--client", "claude-code", "--data-dir", dir, "--explicit-allow"}, call, io.Discard, io.Discard); code != want {
			t.Fatalf("a write that needs a receipt, with the data folder %s = exit %d, want %d", dir, code, want)
		}
	}
	for _, tc := range []struct {
		program, dataDir string
		blocks           bool
	}{
		{"/Users/colleague/bin/helm-ai-kernel", here, true},
		{bin, elsewhere, true},
		{bin, here, false},
	} {
		m := newMatcherTestSetup(t, "claude-code")
		claudeMCPClient(t, m.summary.ClientConfigPath)
		foreign := shellQuote(tc.program) + " hook pre-tool --client claude-code --data-dir " + shellQuote(tc.dataDir)
		m.writeClaudeHookEntry(t, setupHookMatcher("claude-code"), map[string]any{"type": "command", "command": foreign, "timeout": 30, "onFailure": "block"})
		_, stderr := m.install(t)
		if got, err := setupHookCommands(m.opts, m.hookPath); err != nil || !slices.Equal(got, []string{foreign, m.command}) {
			t.Fatalf("hooks after setup = %q, %v, want the one of the colleague as it was and ours", got, err)
		}
		t.Chdir(m.opts.Workspace)
		code, status, _ := m.status(t, false)
		doctor := checkSetupLifecycle(false)
		for name, text := range map[string]string{"setup": stderr, "status": status} {
			if !strings.Contains(text, shellQuote(tc.program)) || !strings.Contains(text, "delete the hook entry") || strings.Contains(text, "is not on this machine") != tc.blocks {
				t.Errorf("%s with the foreign hook %+v says\n%s", name, tc, text)
			}
		}
		if tc.blocks && (code == 0 || doctor.Status != statusFail || !strings.Contains(doctor.Suggestion, shellQuote(tc.program))) {
			t.Errorf("foreign hook %+v: status = exit %d, doctor = %+v", tc, code, doctor)
		}
	}
}

// Claude Code runs no hook where a settings file turns them off. Setup, status
// and doctor name the file, and the nearest file that has a value counts.
func TestSetupNamesTheFileThatTurnsHooksOff(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		user, project, local *bool
		off                  string
	}{
		{nil, &yes, nil, "settings.json"},
		{nil, nil, &yes, "settings.local.json"},
		{&yes, nil, nil, "settings.json"},
		{nil, &yes, &no, ""},
		{&yes, &no, nil, ""},
		{nil, nil, nil, ""},
	} {
		m := newMatcherTestSetup(t, "claude-code")
		claudeMCPClient(t, m.summary.ClientConfigPath)
		m.install(t)
		before, _, _ := m.status(t, false)
		for file, value := range map[string]*bool{
			setupUserPath(".claude", "settings.json"):                         tc.user,
			filepath.Join(m.opts.Workspace, ".claude", "settings.json"):       tc.project,
			filepath.Join(m.opts.Workspace, ".claude", "settings.local.json"): tc.local,
		} {
			if value == nil {
				continue
			}
			root, err := readJSONObject(file)
			if err != nil {
				t.Fatal(err)
			}
			root["disableAllHooks"] = *value
			raw, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		t.Chdir(m.opts.Workspace)
		code, status, _ := m.status(t, false)
		doctor := checkSetupLifecycle(false)
		_, stderr := m.install(t)
		for name, text := range map[string]string{"setup": stderr, "status": status} {
			if strings.Contains(text, "disableAllHooks") != (tc.off != "") || !strings.Contains(text, tc.off) {
				t.Errorf("%s with %q off says\n%s", name, tc.off, text)
			}
		}
		if tc.off == "" && code != before {
			t.Errorf("no file turns hooks off: status = exit %d, want %d as before", code, before)
		}
		if tc.off != "" && (code == 0 || doctor.Status != statusFail || !strings.Contains(doctor.Suggestion, "disableAllHooks")) {
			t.Errorf("%q off: status = exit %d, doctor = %+v", tc.off, code, doctor)
		}
	}
}

// runPrintedRepair runs the repair command that a status text gives the user.
func runPrintedRepair(t *testing.T, text string) (int, string) {
	t.Helper()
	command := regexp.MustCompile(`helm-ai-kernel setup repair [^\n]*--data-dir(?: (?:'[^']*'|--[a-z-]+))+`).FindString(text)
	words, err := staticSetupHookWords(command)
	if err != nil || len(words) == 0 {
		t.Fatalf("no repair command in:\n%s", text)
	}
	var stdout, stderr bytes.Buffer
	code := Run(words, &stdout, &stderr)
	return code, stdout.String() + stderr.String()
}

// A recovery marker that names a policy or a seed still refuses another one.
func TestSetupRecoveryMarkerKeepsWhatItNames(t *testing.T) {
	marker := setupRecoveryMarker{Target: "claude-code", Scope: "user", SigningSeedFile: "/seed", PolicyProfile: "/policy"}
	for _, opts := range []setupOptions{
		{Target: "claude-code", Scope: "user", SigningSeedFile: "/other"},
		{Target: "claude-code", Scope: "user", PolicyProfile: "/other", PolicyProfileSet: true},
	} {
		if _, err := applySetupRecoveryMarker(opts, marker); err == nil {
			t.Errorf("marker accepted %+v", opts)
		}
	}
	builtin := setupRecoveryMarker{Target: "claude-code", Scope: "user", PolicyProfileSet: true}
	if _, err := applySetupRecoveryMarker(setupOptions{Target: "claude-code", Scope: "user", PolicyProfile: "/other", PolicyProfileSet: true}, builtin); err == nil {
		t.Error("marker with the built-in policy accepted a custom one")
	}
	silent := setupRecoveryMarker{Target: "claude-code", Scope: "user"}
	kept, err := applySetupRecoveryMarker(setupOptions{Target: "claude-code", Scope: "user", SigningSeedFile: "/seed", PolicyProfile: "/policy", PolicyProfileSet: true}, silent)
	if err != nil || kept.SigningSeedFile != "/seed" || kept.PolicyProfile != "/policy" {
		t.Errorf("marker that names nothing: %+v, %v", kept, err)
	}
}

// The user gave HELM's MCP server a policy, an environment or another setting.
// Repair fixes the hook and leaves the server as it is.
func TestSetupLeavesAServerWithTheUsersSettings(t *testing.T) {
	for name, change := range map[string]func(server map[string]any){
		"policy": func(server map[string]any) {
			server["args"] = append(server["args"].([]any), "--policy", "/my/policy.json")
		},
		"environment": func(server map[string]any) {
			server["env"] = map[string]any{"DATABASE_URL": "postgres://localhost/helm"}
		},
		"timeout": func(server map[string]any) { server["timeout"] = float64(9000) },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMatcherTestSetup(t, "claude-code")
			claudeMCPClient(t, m.summary.ClientConfigPath)
			m.installOld(t, "/gone/helm-ai-kernel", "", "")
			root, err := readJSONObject(m.summary.ClientConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			server := objectValue(objectValue(root, "mcpServers"), setupMCPServerName)
			change(server)
			raw, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(m.summary.ClientConfigPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if code, out := m.run(t, "repair"); code != 0 {
				t.Fatalf("repair = exit %d:\n%s", code, out)
			}
			after, err := readJSONObject(m.summary.ClientConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(after, root) {
				t.Errorf("repair changed the user's server:\n got %v\nwant %v", after, root)
			}
			if got := m.installedCommands(t); len(got) != 1 || !strings.HasPrefix(bareHookCommand(got[0]), shellQuote(m.summary.BinaryPath)) {
				t.Errorf("hook after the repair: %q", got)
			}
		})
	}
}

// Without --data-dir, each command works on the data folder of the install.
func TestSetupUsesTheDataDirOfTheInstall(t *testing.T) {
	setup := func(args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := Run(append([]string{"helm-ai-kernel", "setup"}, args...), &stdout, &stderr)
		return code, stdout.String() + stderr.String()
	}
	for _, command := range []string{"printed repair", "setup"} {
		t.Run(command, func(t *testing.T) {
			m := newMatcherTestSetup(t, "claude-code")
			claudeMCPClient(t, m.summary.ClientConfigPath)
			seed, policy := customSeedAndPolicy(t)
			opts := m.installOld(t, m.summary.BinaryPath, seed, policy)
			// v0.14.0 wrote the hook without onFailure.
			m.writeClaudeHookEntry(t, setupHookMatcher("claude-code"), map[string]any{"type": "command", "command": setupHookCommand(opts, m.summary.BinaryPath)})
			if err := os.MkdirAll(m.opts.DataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			scope := []string{"--scope", "project", "--workspace", m.opts.Workspace}

			if code, text := setup("status", "--workspace", m.opts.Workspace); code == 0 || !strings.Contains(text, shellQuote(m.opts.DataDir)) {
				t.Fatalf("overview = exit %d, want a repair of the install:\n%s", code, text)
			}
			t.Chdir(m.opts.Workspace)
			if check := checkSetupLifecycle(false); check.Status != statusFail {
				t.Fatalf("doctor = %+v, want a failure", check)
			}
			_, text := setup(append([]string{"status", "claude-code"}, scope...)...)
			var code int
			if command == "setup" {
				code, text = setup(append([]string{"claude-code", "--yes", "--no-quickstart"}, scope...)...)
			} else {
				code, text = runPrintedRepair(t, text)
			}
			if code != 0 {
				t.Fatalf("%s = exit %d:\n%s", command, code, text)
			}
			if got, want := m.installedCommands(t), setupHookCommand(opts, m.summary.BinaryPath); len(got) != 1 || got[0] != want {
				t.Errorf("hook:\n got %q\nwant %q", got, want)
			}
			if command == "setup" && !strings.Contains(text, "keeps the policy "+policy) {
				t.Errorf("setup does not name the policy it keeps:\n%s", text)
			}
			if entries := setupInstalledHookEntries(m.opts, m.hookPath, m.summary.BinaryPath); len(entries) != 1 || entries[0].failsOpen {
				t.Errorf("hook still fails open: %+v", entries)
			}
			if server, _ := setupMCPEntry(m.opts, m.summary.ClientConfigPath); !slices.Contains(server.Args, m.opts.DataDir) {
				t.Errorf("MCP server moved to another data folder: %+v", server)
			}
			if code, text := setup(append([]string{"remove", "claude-code", "--yes"}, scope...)...); code != 0 || len(m.installedCommands(t)) != 0 {
				t.Errorf("remove = exit %d, hooks %q:\n%s", code, m.installedCommands(t), text)
			}
		})
	}
	t.Run("two folders", func(t *testing.T) {
		m := newMatcherTestSetup(t, "claude-code")
		other := m.opts
		other.DataDir += "-other"
		for _, dir := range []string{m.opts.DataDir, other.DataDir} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		m.writeClaudeHookEntry(t, "Bash",
			map[string]any{"type": "command", "command": m.command},
			map[string]any{"type": "command", "command": setupHookCommand(other, m.summary.BinaryPath)})
		before := m.installedCommands(t)
		for _, args := range [][]string{{"claude-code", "--yes"}, {"repair", "claude-code", "--yes"}, {"status", "claude-code"}} {
			code, text := setup(append(args, "--scope", "project", "--workspace", m.opts.Workspace)...)
			if code != 2 || !strings.Contains(text, "--data-dir") || !strings.Contains(text, other.DataDir) {
				t.Errorf("setup %v = exit %d, want both folders named:\n%s", args, code, text)
			}
		}
		t.Chdir(m.opts.Workspace)
		if check := checkSetupLifecycle(false); check.Status != statusFail {
			t.Errorf("doctor = %+v, want a failure", check)
		}
		if got := m.installedCommands(t); !slices.Equal(got, before) {
			t.Errorf("hooks changed: %q", got)
		}
	})
}

// The project's settings may come from a shared repository. A data folder that
// is not one of this machine's leaves setup on its own folder and policy.
func TestSetupIgnoresADataDirThatIsNotHere(t *testing.T) {
	for name, dir := range map[string]string{"relative": "./.cache", "tilde": "~/.helm-ai-kernel", "missing": "/nobody/here/.helm-ai-kernel"} {
		t.Run(name, func(t *testing.T) {
			m := newMatcherTestSetup(t, "claude-code")
			claudeMCPClient(t, m.summary.ClientConfigPath)
			_, policy := customSeedAndPolicy(t)
			shared := m.opts
			shared.DataDir, shared.PolicyProfile = dir, policy
			if err := populateSetupPolicyProfileDigest(&shared); err != nil {
				t.Fatal(err)
			}
			theirs := setupHookCommand(shared, "/their/helm-ai-kernel")
			m.writeClaudeHookEntry(t, setupHookMatcher("claude-code"), map[string]any{"type": "command", "command": theirs})
			if err := os.Mkdir(filepath.Join(m.opts.Workspace, ".cache"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Chdir(m.opts.Workspace)

			var stdout, stderr bytes.Buffer
			if code := Run([]string{"helm-ai-kernel", "setup", "claude-code", "--yes", "--no-quickstart"}, &stdout, &stderr); code != 0 {
				t.Fatalf("setup = exit %d:\n%s", code, stderr.String())
			}
			own := m.opts
			own.DataDir = defaultSetupDataDir()
			m.opts = own
			if got, want := m.installedCommands(t), setupHookCommand(own, m.summary.BinaryPath); len(got) != 1 || got[0] != want {
				t.Errorf("own hook:\n got %q\nwant %q", got, want)
			}
		})
	}
}

// TestSetupRemoveNamesTheHookOfTheOtherScope: setup installs for the project,
// remove looks at the user's settings. A hook that stays behind blocks every
// matched call once the program is gone.
func TestSetupRemoveNamesTheHookOfTheOtherScope(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	m.install(t)
	t.Chdir(m.opts.Workspace)
	remove := func(args ...string) string {
		var out, errOut bytes.Buffer
		if code := Run(append([]string{"helm-ai-kernel", "setup", "remove", "claude-code", "--yes"}, args...), &out, &errOut); code != 0 {
			t.Fatalf("remove %v = exit %d:\n%s", args, code, errOut.String())
		}
		return errOut.String()
	}
	const other = "setup remove claude-code --scope project --workspace "
	if stderr := remove(); !strings.Contains(stderr, other) || !strings.Contains(stderr, m.hookPath) {
		t.Fatalf("remove in the user scope does not name the project hook:\n%s", stderr)
	}
	if stderr := remove("--data-dir", m.opts.DataDir); !strings.Contains(stderr, " --data-dir ") {
		t.Fatalf("the command for the other scope loses --data-dir:\n%s", stderr)
	}
	if stderr := remove("--scope", "project"); strings.Contains(stderr, "still installed") {
		t.Fatalf("remove names a hook that is gone:\n%s", stderr)
	}
	if stderr := remove(); strings.Contains(stderr, "still installed") {
		t.Fatalf("remove names a hook that is gone:\n%s", stderr)
	}
}

// Remove must not report an install as removed when it cannot read the hooks.
func TestSetupRemoveStopsAtSettingsItCannotRead(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	claudeMCPClient(t, m.summary.ClientConfigPath)
	m.installOld(t, m.summary.BinaryPath, "", "")
	raw, err := os.ReadFile(m.hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.hookPath, append([]byte("// mine\n"), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := m.run(t, "remove"); code != 2 || !strings.Contains(out, "read hook config") {
		t.Errorf("remove = exit %d:\n%s", code, out)
	}
	if _, named := setupMCPEntry(m.opts, m.summary.ClientConfigPath); !named {
		t.Error("remove took the MCP server and left the hook")
	}
}

// `connect` keeps its bridge under the same server name. Setup and repair
// change the hook and leave the bridge, also when the hook cannot be written.
func TestSetupLeavesTheServerThatConnectWrote(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	claudeMCPClient(t, m.summary.ClientConfigPath)
	m.installOld(t, "/gone/helm-ai-kernel", "", "")
	if err := writeBridgeMCPConfig(m.opts, m.summary.BinaryPath, "https://helm.example.test/mcp"); err != nil {
		t.Fatal(err)
	}
	bridge, _ := setupMCPEntry(m.opts, m.summary.ClientConfigPath)
	unchanged := func(after string) {
		t.Helper()
		if got, _ := setupMCPEntry(m.opts, m.summary.ClientConfigPath); !reflect.DeepEqual(got, bridge) || len(bridge.Args) == 0 {
			t.Fatalf("server after %s: %+v, want %+v", after, got, bridge)
		}
	}
	if code, out := m.run(t, "repair"); code != 0 {
		t.Fatalf("repair = exit %d:\n%s", code, out)
	}
	unchanged("repair")
	if got := m.installedCommands(t); len(got) != 1 || got[0] != m.command {
		t.Fatalf("hook after the repair: %q", got)
	}
	failHookWrite(t)
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"helm-ai-kernel", "setup", "claude-code", "--scope", "project", "--workspace", m.opts.Workspace, "--yes", "--no-quickstart", "--data-dir", m.opts.DataDir}, &stdout, &stderr); code == 0 {
		t.Fatalf("setup must fail when the hook cannot be written:\n%s", stdout.String())
	}
	unchanged("a failed setup")
}

// A failed hook step takes back the MCP server of this run, not one that was
// there before.
func TestSetupRollsBackOnlyItsOwnServer(t *testing.T) {
	for name, installed := range map[string]bool{"new install": false, "over an install": true} {
		t.Run(name, func(t *testing.T) {
			m := newMatcherTestSetup(t, "claude-code")
			claudeMCPClient(t, m.summary.ClientConfigPath)
			if installed {
				m.installOld(t, m.summary.BinaryPath, "", "")
			}
			failHookWrite(t)
			var stdout, stderr bytes.Buffer
			if code := Run([]string{"helm-ai-kernel", "setup", "claude-code", "--scope", "project", "--workspace", m.opts.Workspace, "--yes", "--no-quickstart", "--data-dir", m.opts.DataDir}, &stdout, &stderr); code == 0 {
				t.Fatal("setup must fail when the hook cannot be written")
			}
			if _, named := setupMCPEntry(m.opts, m.summary.ClientConfigPath); named != installed {
				t.Fatalf("MCP server present = %v, want %v", named, installed)
			}
		})
	}
}

// A wrapper of the user's around HELM is not HELM's hook.
func TestSetupLeavesAUsersWrapperAlone(t *testing.T) {
	m := newMatcherTestSetup(t, "claude-code")
	wrapper := strings.Replace(m.command, shellQuote(m.summary.BinaryPath), "/usr/local/bin/my-audit-wrapper", 1)
	m.writeClaudeHookEntry(t, "Bash", map[string]any{"type": "command", "command": wrapper})
	if err := installSetupHook(m.opts, m.summary.BinaryPath); err != nil {
		t.Fatal(err)
	}
	if err := removeSetupHook(m.opts, m.summary.BinaryPath); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(m.hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.installedMatchers(t); !reflect.DeepEqual(got, []string{"Bash"}) || !strings.Contains(string(raw), "my-audit-wrapper") {
		t.Fatalf("the wrapper changed:\n%s", raw)
	}
}

// Two entries of the same hook would sign two receipts for one call.
func TestSetupRepairLeavesOneHook(t *testing.T) {
	for _, target := range []string{"claude-code", "codex"} {
		m := newMatcherTestSetup(t, target)
		entry := func(bin string) map[string]any {
			return map[string]any{"matcher": setupHookMatcher(target), "hooks": []any{map[string]any{"type": "command", "command": setupHookCommand(m.opts, bin)}}}
		}
		if err := writeJSONObject(m.hookPath, map[string]any{"hooks": map[string]any{"PreToolUse": []any{entry("/gone/helm-ai-kernel"), entry(m.summary.BinaryPath)}}}, setupPrivateFileRoot(m.opts)); err != nil {
			t.Fatal(err)
		}
		if err := installSetupHook(m.opts, m.summary.BinaryPath); err != nil {
			t.Fatal(err)
		}
		if got := m.installedCommands(t); len(got) != 1 || got[0] != m.command {
			t.Errorf("%s hooks: %q", target, got)
		}
	}
}

func TestStableBinaryPathSurvivesAHomebrewUpgrade(t *testing.T) {
	prefix := t.TempDir()
	cellar := filepath.Join(prefix, "Cellar", "helm-ai-kernel", "0.14.1", "bin", "helm-ai-kernel")
	for _, dir := range []string{filepath.Dir(cellar), filepath.Join(prefix, "bin")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cellar, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := stableBinaryPath(cellar); got != cellar {
		t.Fatalf("without a link: %q", got)
	}
	linked := filepath.Join(prefix, "bin", "helm-ai-kernel")
	if err := os.Symlink(cellar, linked); err != nil {
		t.Fatal(err)
	}
	setupExecutable = func() (string, error) { return cellar, nil }
	t.Cleanup(func() { setupExecutable = os.Executable })
	if got, err := setupProgramPath(); err != nil || got != linked {
		t.Fatalf("setupProgramPath = %q, %v, want %q", got, err, linked)
	}
	// Another version is linked: the running one is not reached through it.
	if err := os.Remove(linked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(linked, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := stableBinaryPath(cellar); got != cellar {
		t.Fatalf("with another program at the link: %q", got)
	}
}

func TestSetupAsksTheClientToBlockWhenTheHookFails(t *testing.T) {
	if setupHookOnFailure("codex", "windows") || setupHookOnFailure("deepseek", "linux") {
		t.Fatal("onFailure is written for a client that cannot use it")
	}
	for target, want := range map[string]any{"claude-code": "block", "codex": "block"} {
		m := newMatcherTestSetup(t, target)
		if err := installSetupHook(m.opts, m.summary.BinaryPath); err != nil {
			t.Fatal(err)
		}
		root, err := readJSONObject(m.hookPath)
		if err != nil {
			t.Fatal(err)
		}
		hook := arrayValue(objectValue(root, "hooks"), "PreToolUse")[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
		if hook["onFailure"] != want {
			t.Errorf("%s: onFailure = %v, want %v", target, hook["onFailure"], want)
		}
	}
}
