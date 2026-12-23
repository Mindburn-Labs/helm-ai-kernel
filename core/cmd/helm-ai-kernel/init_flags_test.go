package main

import (
	"os"
	"strings"
	"testing"
)

// TestInitRefusesUnknownFlags covers the arguments init used to take for a
// directory name: a mistyped flag created a folder with that name and exited 0.
func TestInitRefusesUnknownFlags(t *testing.T) {
	for name, args := range map[string][]string{
		"alone":                {"--typo"},
		"single dash":          {"-typo"},
		"with a value":         {"--typo=claude"},
		"after a profile":      {"claude", "--typo"},
		"after a directory":    {"project", "--typo"},
		"before a known flag":  {"--typo", "--dir", "project"},
		"misspelled --profile": {"--profil", "claude"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			code, stdout, stderr := runCLI(t, "init", args...)
			if code != 2 {
				t.Fatalf("init %q exit = %d, want 2; stdout=%q", args, code, stdout)
			}
			assertCleanStdout(t, stdout)
			if !strings.Contains(stderr, "unknown flag -") || !strings.Contains(stderr, "Usage: helm-ai-kernel init") {
				t.Fatalf("stderr does not name the flag and the usage: %q", stderr)
			}
			entries, err := os.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("a refused init wrote %v", entries)
			}
		})
	}
}

// TestInitKeepsItsArgumentForms holds the forms that worked before unknown
// flags were refused.
func TestInitKeepsItsArgumentForms(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		dir  string
	}{
		"nothing":              {nil, "."},
		"profile":              {[]string{"claude"}, "."},
		"directory":            {[]string{"project"}, "project"},
		"profile, directory":   {[]string{"claude", "project"}, "project"},
		"directory, --profile": {[]string{"project", "--profile", "claude"}, "project"},
		"-dir":                 {[]string{"-dir", "project"}, "project"},
		"--dir=":               {[]string{"--dir=project"}, "project"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			code, stdout, stderr := runCLI(t, "init", tc.args...)
			if code != 0 {
				t.Fatalf("init %q exit = %d, stderr=%q", tc.args, code, stderr)
			}
			if !strings.Contains(stdout, "Initialized HELM project in "+tc.dir+" ") {
				t.Fatalf("stdout = %q, want directory %q", stdout, tc.dir)
			}
			if _, err := os.Stat(tc.dir + "/helm.yaml"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
