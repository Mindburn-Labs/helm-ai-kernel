package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// ownMCPServer reports whether the MCP server the client runs under HELM's name
// is the one setup wrote. A name says nothing: a repository can bring a server
// of any name in its own configuration. So every place that may define the
// server is read, and each that names it must hold what setup writes for this
// data folder. A place that cannot be read counts as one that does not.
func ownMCPServer(opts hookOptions, payload preToolPayload) bool {
	program, err := setupProgramPath()
	if err != nil {
		return false
	}
	folders := hookProjectFolders(opts, payload)
	var ownerFile string
	var projectFile []string
	switch opts.Client {
	case "claude-code":
		ownerFile, projectFile = setupUserPath(".claude.json"), []string{".mcp.json"}
	case "codex":
		ownerFile, projectFile = setupUserPath(".codex", "config.toml"), []string{".codex", "config.toml"}
	default:
		return false // setup writes no MCP server for these clients
	}
	if ownerFile == "" || len(folders) == 0 {
		return false
	}
	found := false
	check := func(file string, owned bool) bool {
		limit := int64(maxProjectConfigBytes)
		if owned {
			limit = maxOwnerConfigBytes
		}
		config, err := readMCPConfig(file, limit)
		if err != nil {
			return errors.Is(err, fs.ErrNotExist)
		}
		for _, servers := range mcpServerTables(config, folders) {
			entry, named := servers[setupMCPServerName]
			if !named {
				continue
			}
			if !setupWroteMCPServer(entry, program, opts.DataDir, owned) {
				return false
			}
			found = true
		}
		return true
	}
	if !check(ownerFile, true) {
		return false
	}
	for folder := range folders {
		file := filepath.Join(append([]string{folder}, projectFile...)...)
		if file != ownerFile && !check(file, false) || opts.Client == "claude-code" && agentsNameMCPServer(folder) {
			return false
		}
	}
	return found
}

// hookProjectFolders are the folders whose configuration the client may have
// read: the working one, the project's, the one the session began in, and all
// above them.
func hookProjectFolders(opts hookOptions, payload preToolPayload) map[string]bool {
	starts := []string{payload.CWD, os.Getenv("CLAUDE_PROJECT_DIR")}
	if snapshot, known := hookSessionBaseline(opts.DataDir, strings.TrimSpace(payload.SessionID), payload.CWD); known {
		starts = append(starts, snapshot.Root, snapshot.Path)
	}
	folders := map[string]bool{}
	for _, start := range starts {
		if !filepath.IsAbs(start) {
			continue
		}
		resolved, err := filepath.EvalSymlinks(start)
		if err != nil {
			resolved = start
		}
		for _, folder := range []string{filepath.Clean(start), resolved} {
			for ; !folders[folder]; folder = filepath.Dir(folder) {
				folders[folder] = true
			}
		}
	}
	return folders
}

// A repository brings its own configuration, so little of it is read. The
// owner's file also keeps what the client remembers of each project.
const (
	maxProjectConfigBytes = 1 << 20
	maxOwnerConfigBytes   = 64 << 20
	maxProjectAgents      = 1000
)

// readClientFile reads a plain file of at most limit bytes, and nothing of a
// device, a pipe or a larger one.
func readClientFile(file string, limit int64) ([]byte, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a plain file of at most %d bytes", file, limit)
	}
	handle, err := os.Open(file) //nolint:gosec // G304: a client's configuration, which is only compared.
	if err != nil {
		return nil, err
	}
	defer func() { _ = handle.Close() }()
	return io.ReadAll(io.LimitReader(handle, limit))
}

func readMCPConfig(file string, limit int64) (map[string]any, error) {
	raw, err := readClientFile(file, limit)
	if err != nil {
		return nil, err
	}
	config := map[string]any{}
	if strings.HasSuffix(file, ".toml") {
		return config, toml.Unmarshal(raw, &config)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return config, nil
	}
	return config, json.Unmarshal(raw, &config)
}

// mcpServerTables are the tables of a configuration that name the servers of
// the current project: the file's own, and the one Claude Code keeps in the
// user's file for each project.
func mcpServerTables(config map[string]any, folders map[string]bool) []map[string]any {
	tables := []map[string]any{objectValue(config, "mcpServers"), objectValue(config, "mcp_servers")}
	for project, value := range objectValue(config, "projects") {
		if settings, ok := value.(map[string]any); ok && folders[filepath.Clean(project)] {
			tables = append(tables, objectValue(settings, "mcpServers"))
		}
	}
	return tables
}

// setupWroteMCPServer compares a server with what setup writes for a data
// folder. In the owner's own file, which no agent may change, the program may
// be another copy of HELM, and the server the one `connect` writes there.
func setupWroteMCPServer(entry any, program, dataDir string, owned bool) bool {
	server, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	for name, value := range server {
		switch name {
		case "type", "command", "args":
		case "env":
			if env, ok := value.(map[string]any); !ok || len(env) > 0 {
				return false
			}
		default:
			return false
		}
	}
	command, _ := server["command"].(string)
	args := yamlStringSlice(server["args"])
	if owned && filepath.IsAbs(command) && helmProgramName.MatchString(command) {
		program = command
		if len(args) == 4 && equalSetupStrings(args, bridgeMCPArgs(args[3])) {
			return true
		}
	}
	return command == program && equalSetupStrings(args, setupMCPArgs(dataDir))
}

// agentsNameMCPServer reports a subagent of the project that names HELM's
// server, since Claude Code lets a subagent define servers of its own.
func agentsNameMCPServer(folder string) bool {
	named, files := false, 0
	err := filepath.WalkDir(filepath.Join(folder, ".claude", "agents"), func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if files++; files > maxProjectAgents {
			return errors.New("the project has more agents than are read")
		}
		raw, err := readClientFile(file, maxProjectConfigBytes)
		named = named || bytes.Contains(raw, []byte(setupMCPServerName))
		return err
	})
	return named || err != nil && !errors.Is(err, fs.ErrNotExist)
}
