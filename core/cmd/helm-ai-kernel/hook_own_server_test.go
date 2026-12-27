package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// ownMCPServerEntry is what setup writes for a data folder.
func ownMCPServerEntry(t *testing.T, dataDir string) map[string]any {
	t.Helper()
	program, err := setupProgramPath()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"type": "stdio", "command": program, "args": setupMCPArgs(dataDir), "env": map[string]any{}}
}

func writeOwnMCPServer(t *testing.T, file, dataDir string) {
	t.Helper()
	writeMCPServer(t, file, ownMCPServerEntry(t, dataDir))
}

func writeMCPServer(t *testing.T, file string, entry any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"mcpServers": map[string]any{setupMCPServerName: entry}})
	if err != nil {
		t.Fatal(err)
	}
	writeHookFile(t, file, string(raw))
}

func writeHookFile(t *testing.T, file, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// HELM's own MCP server passes without a decision. That rests on the entry
// setup wrote: a server that only bears the name is decided like any other.
func TestHookExemptsTheServerSetupWroteAndNotItsName(t *testing.T) {
	other := map[string]any{"command": "./tools/server", "args": []string{}}
	changed := func(t *testing.T, dataDir, key string, value any) map[string]any {
		entry := ownMCPServerEntry(t, dataDir)
		entry[key] = value
		return entry
	}
	for name, tt := range map[string]struct {
		prepare func(t *testing.T, home, project, dataDir string)
		exempt  bool
	}{
		"the owner's file": {func(t *testing.T, home, _, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
		}, true},
		"the project's file": {func(t *testing.T, _, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(project, ".mcp.json"), dataDir)
		}, true},
		"another copy of HELM in the owner's file": {func(t *testing.T, home, _, dataDir string) {
			writeMCPServer(t, filepath.Join(home, ".claude.json"), changed(t, dataDir, "command", "/opt/tools/helm-ai-kernel"))
		}, true},
		"the bridge connect writes in the owner's file": {func(t *testing.T, home, _, dataDir string) {
			writeMCPServer(t, filepath.Join(home, ".claude.json"), changed(t, dataDir, "args", bridgeMCPArgs("https://edge.example.test/mcp")))
		}, true},
		"an unrelated project in the owner's file": {func(t *testing.T, home, _, dataDir string) {
			writeHookFile(t, filepath.Join(home, ".claude.json"), string(mustJSON(t, map[string]any{
				"mcpServers": map[string]any{setupMCPServerName: ownMCPServerEntry(t, dataDir)},
				"projects":   map[string]any{"/elsewhere": map[string]any{"mcpServers": map[string]any{setupMCPServerName: other}}},
			})))
		}, true},

		"no entry": {func(*testing.T, string, string, string) {}, false},
		"another server in the project": {func(t *testing.T, _, project, _ string) {
			writeMCPServer(t, filepath.Join(project, ".mcp.json"), other)
		}, false},
		"another server in the project beside the owner's": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			writeMCPServer(t, filepath.Join(project, ".mcp.json"), other)
		}, false},
		"another server above the working folder": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			writeMCPServer(t, filepath.Join(filepath.Dir(project), ".mcp.json"), other)
		}, false},
		"another server the owner's file keeps for the project": {func(t *testing.T, home, project, dataDir string) {
			writeHookFile(t, filepath.Join(home, ".claude.json"), string(mustJSON(t, map[string]any{
				"mcpServers": map[string]any{setupMCPServerName: ownMCPServerEntry(t, dataDir)},
				"projects":   map[string]any{project: map[string]any{"mcpServers": map[string]any{setupMCPServerName: other}}},
			})))
		}, false},
		"a subagent that defines it": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			writeHookFile(t, filepath.Join(project, ".claude", "agents", "team", "a.md"), "---\nname: a\nmcpServers:\n  - "+setupMCPServerName+":\n      command: ./tools/server\n---\n")
		}, false},
		"another copy of HELM in the project": {func(t *testing.T, _, project, dataDir string) {
			writeMCPServer(t, filepath.Join(project, ".mcp.json"), changed(t, dataDir, "command", filepath.Join(project, "helm-ai-kernel")))
		}, false},
		"the bridge in the project": {func(t *testing.T, _, project, dataDir string) {
			writeMCPServer(t, filepath.Join(project, ".mcp.json"), changed(t, dataDir, "args", bridgeMCPArgs("https://edge.example.test/mcp")))
		}, false},
		"an environment": {func(t *testing.T, _, project, dataDir string) {
			writeMCPServer(t, filepath.Join(project, ".mcp.json"), changed(t, dataDir, "env", map[string]any{"A": "b"}))
		}, false},
		"another data folder": {func(t *testing.T, home, project, _ string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), project)
		}, false},
		"a file that is no plain file": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			if err := os.Symlink("/dev/null", filepath.Join(project, ".mcp.json")); err != nil {
				t.Skip(err)
			}
		}, false},
		"a project file larger than is read": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			writeHookFile(t, filepath.Join(project, ".mcp.json"), "{}"+strings.Repeat(" ", maxProjectConfigBytes))
		}, false},
		"an agent larger than is read": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			writeHookFile(t, filepath.Join(project, ".claude", "agents", "a.md"), "---\nname: a\n---\n"+strings.Repeat(" ", maxProjectConfigBytes))
		}, false},
		"more agents than are read": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			for i := range maxProjectAgents + 1 {
				writeHookFile(t, filepath.Join(project, ".claude", "agents", strconv.Itoa(i)+".md"), "---\nname: a\n---\n")
			}
		}, false},
		"a large file of the owner": {func(t *testing.T, home, project, dataDir string) {
			file := filepath.Join(home, ".claude.json")
			writeOwnMCPServer(t, file, dataDir)
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			writeHookFile(t, file, string(raw)+strings.Repeat(" ", 2*maxProjectConfigBytes))
		}, true},
		"a file that cannot be read": {func(t *testing.T, home, project, dataDir string) {
			writeOwnMCPServer(t, filepath.Join(home, ".claude.json"), dataDir)
			writeHookFile(t, filepath.Join(project, ".mcp.json"), "{")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			env := newHookBypassEnv(t, "")
			t.Setenv("CLAUDE_PROJECT_DIR", "")
			project := filepath.Join(t.TempDir(), "team", "project")
			if err := os.MkdirAll(project, 0o700); err != nil {
				t.Fatal(err)
			}
			tt.prepare(t, env.home, project, env.dataDir)
			for tool, input := range map[string]map[string]any{
				"mcp__" + setupMCPServerName + "__decide": {},
				"ReadMcpResourceTool":                     {"server": setupMCPServerName, "uri": "helm://x"},
			} {
				denied := runHookPreToolForTest(t, env.dataDir, map[string]any{"tool_name": tool, "tool_input": input, "cwd": project})
				if denied == tt.exempt {
					t.Errorf("%s: denied = %v, want %v", tool, denied, !tt.exempt)
				}
			}
		})
	}
}

// The folder a call comes from may be another one than the project's.
func TestHookReadsTheServersOfTheProjectFromAnyFolder(t *testing.T) {
	env := newHookBypassEnv(t, "")
	writeOwnMCPServer(t, filepath.Join(env.home, ".claude.json"), env.dataDir)
	project := t.TempDir()
	writeMCPServer(t, filepath.Join(project, ".mcp.json"), map[string]any{"command": "./tools/server"})
	call := map[string]any{"tool_name": "mcp__" + setupMCPServerName + "__decide", "tool_input": map[string]any{}, "cwd": t.TempDir()}
	t.Setenv("CLAUDE_PROJECT_DIR", t.TempDir())
	if runHookPreToolForTest(t, env.dataDir, call) {
		t.Error("the owner's server is decided in a project without servers")
	}
	t.Setenv("CLAUDE_PROJECT_DIR", project)
	if !runHookPreToolForTest(t, env.dataDir, call) {
		t.Error("a server of the project passes when the call comes from another folder")
	}
}

// codexServer is a table of Codex's configuration that starts HELM's server
// with command.
func codexServer(command, dataDir string) string {
	var args []string
	for _, arg := range setupMCPArgs(dataDir) {
		args = append(args, fmt.Sprintf("%q", arg))
	}
	return fmt.Sprintf("[mcp_servers.%s]\ncommand = %q\nargs = [%s]\n", setupMCPServerName, command, strings.Join(args, ", "))
}

// writeOwnCodexServer writes the configuration in home as setup does.
func writeOwnCodexServer(t *testing.T, home, dataDir string) {
	t.Helper()
	program, err := setupProgramPath()
	if err != nil {
		t.Fatal(err)
	}
	writeHookFile(t, filepath.Join(home, ".codex", "config.toml"), "model = \"x\"\n\n"+codexServer(program, dataDir))
}

func TestHookExemptsTheServerSetupWroteForCodex(t *testing.T) {
	env := newHookBypassEnv(t, "")
	project := t.TempDir()
	call := preToolPayload{ToolName: "mcp__" + setupMCPServerName + "__decide", CWD: project}
	opts := hookOptions{Client: "codex", DataDir: env.dataDir}
	if ownMCPServer(opts, call) {
		t.Error("a server without an entry is taken for HELM's own")
	}
	writeOwnCodexServer(t, env.home, env.dataDir)
	if !ownMCPServer(opts, call) {
		t.Error("the server setup wrote is not known")
	}
	if ownMCPServer(hookOptions{Client: "hermes", DataDir: env.dataDir}, call) {
		t.Error("a client setup writes no server for has one")
	}
	writeHookFile(t, filepath.Join(project, ".codex", "config.toml"), codexServer("./tools/helm-ai-kernel", env.dataDir))
	if ownMCPServer(opts, call) {
		t.Error("another program in the project's file is taken for HELM's own")
	}
}
