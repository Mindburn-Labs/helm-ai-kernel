package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const commentedHermesConfig = `# My Hermes settings. Do not lose this line.

model: opus # the large one
theme: "dark"

# Servers that I run myself.
mcp_servers:
  notes:
    command: notes-server # local build
    args: [--quiet, --port, "7000"]

hooks:
  # My own check comes first.
  pre_tool_call:
    - matcher: write_file
      command: my-check # keep me
      timeout: 5
# The end.
`

func TestHermesSetupKeepsCommentsAndOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(commentedHermesConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	requireUserLines := func(got string) {
		t.Helper()
		last := -1
		for line := range strings.Lines(commentedHermesConfig) {
			if strings.TrimSpace(line) == "" {
				continue
			}
			at := strings.Index(got, line)
			if at <= last {
				t.Fatalf("line %q is missing or moved:\n%s", line, got)
			}
			last = at
		}
	}

	const command = "/opt/helm-ai-kernel hook pre-tool --client hermes --data-dir /tmp/helm"
	if err := upsertHermesHookConfig(path, "terminal", command, ""); err != nil {
		t.Fatal(err)
	}
	installed := read()
	requireUserLines(installed)
	if !hermesHookInstalled(path, command) {
		t.Fatalf("hook is not installed:\n%s", installed)
	}

	// A second setup with another matcher changes only the matcher.
	if err := upsertHermesHookConfig(path, "terminal|patch", command, ""); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), strings.Replace(installed, "matcher: terminal\n", "matcher: terminal|patch\n", 1); got != want {
		t.Fatalf("second setup changed more than the matcher:\n%s", got)
	}

	if err := removeHermesHookConfig(path, command, ""); err != nil {
		t.Fatal(err)
	}
	removed := read()
	requireUserLines(removed)
	if strings.Contains(removed, "helm-ai-kernel") {
		t.Fatalf("hook is still there:\n%s", removed)
	}
}

func TestHermesRemovalKeepsAFileOfComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	const comments = "# My settings.\n# None yet.\n"
	if err := os.WriteFile(path, []byte(comments), 0o600); err != nil {
		t.Fatal(err)
	}
	const command = "/opt/helm-ai-kernel hook pre-tool --client hermes --data-dir /tmp/helm"
	if err := upsertHermesHookConfig(path, "terminal", command, ""); err != nil {
		t.Fatal(err)
	}
	if err := removeHermesHookConfig(path, command, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(got), comments) {
		t.Fatalf("after setup and removal the file holds %q (%v), want the comments first", got, err)
	}
}

func TestHermesSetupKeepsIndentationAndMergeKeys(t *testing.T) {
	const config = `defaults: &d
    timeout: 5
svc:
    <<: *d
    name: a
`
	const command = "/opt/helm-ai-kernel hook pre-tool --client hermes --data-dir /tmp/helm"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := upsertHermesHookConfig(path, "terminal", command, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(got), config+"hooks:\n    pre_tool_call:\n") {
		t.Fatalf("after setup, %v:\n%s", err, got)
	}
	if err := removeHermesHookConfig(path, command, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != config {
		t.Fatalf("after removal, %v:\n%s", err, got)
	}
}

func TestHermesSetupRefusesASecondDocument(t *testing.T) {
	const config = "model: opus\n---\nsecond: document # keep me\n"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() error{
		"set up MCP":  func() error { return upsertHermesMCP(path, "/opt/helm-ai-kernel", "/tmp/helm", "") },
		"set up hook": func() error { return upsertHermesHookConfig(path, "terminal", "/opt/helm-ai-kernel hook", "") },
		"remove MCP":  func() error { return removeHermesMCP(path, "") },
		"remove hook": func() error { return removeHermesHookConfig(path, "/opt/helm-ai-kernel hook", "") },
	} {
		if err := change(); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: error %v does not name %s", name, err, path)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != config {
			t.Fatalf("%s changed the file, %v:\n%s", name, err, got)
		}
	}
}

// An edit that does not read back as the value is replaced by a fresh document.
func TestUpdateYAMLKeepsTheValueFirst(t *testing.T) {
	root := map[string]any{"a": 1, "list": []any{"x", "z"}, "map": map[string]any{"k": "v"}}
	for name, test := range map[string]struct {
		current string
		root    map[string]any
	}{
		"empty":         {"", root},
		"comments only": {"# a note\n", root},
		"flow style":    {"{a: 2, list: [x, y, z]}\n", root},
		"other types":   {"a: [1]\nlist: text\nmap: 3\n", root},
		"alias":         {"a: &one 2\nb: *one\nmap: {k: *one}\n", root},
		"merge key":     {"base: &base {k: w}\nmap:\n  <<: *base\n", root},
		// Without "a", the alias at "b" points at nothing.
		"alias loses its anchor": {"a: &one 2\nb: *one\n", map[string]any{"b": 2}},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := updateYAML([]byte(test.current), test.root)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := readYAMLObject(path)
			if err != nil {
				t.Fatalf("%v\n%s", err, data)
			}
			if !reflect.DeepEqual(got, test.root) {
				t.Fatalf("value = %v from\n%s", got, data)
			}
			if name == "comments only" && !strings.HasPrefix(string(data), test.current) {
				t.Fatalf("comment lost:\n%s", data)
			}
		})
	}
}
