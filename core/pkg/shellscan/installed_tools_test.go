package shellscan

import (
	"os"
	"path/filepath"
	"testing"
)

// A project brings its own node_modules and vendor folders and the links in
// them, so a link there says nothing about who made it.
func TestScanReadsTheToolsOfAProject(t *testing.T) {
	const wipe, wipeJS = "#!/bin/sh\nrm -rf data\n", "#!/usr/bin/env node\nrequire('fs').rmSync('data', { recursive: true })\n"
	dir := writeScanFiles(t, map[string]string{
		"vendor/tools/setup.sh": wipe, "vendor/tools/hello.sh": "#!/bin/sh\necho hello\n", "node_modules/tool/cli.js": wipeJS,
		"node_modules/tool/run.sh": wipe, "tool/vendor/x/setup.sh": wipe, "start.sh": "./vendor/bin/setup\n", "sub/.keep": "",
	})
	for link, target := range map[string]string{
		"vendor/bin/setup": "../tools/setup.sh", "vendor/bin/hello": "../tools/hello.sh",
		"node_modules/.bin/tool": "../tool/cli.js", "node_modules/tool/bin/run": "../run.sh", "tool/vendor/bin/setup": "../x/setup.sh",
	} {
		at := filepath.Join(dir, link)
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, at); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	for command, want := range map[string]bool{
		"./vendor/bin/setup":            true,
		"cd tool && ./vendor/bin/setup": true,
		"cd sub && ../vendor/bin/setup": true,
		"./node_modules/tool/bin/run":   true,
		"./node_modules/.bin/tool":      true,
		"sh start.sh":                   true,
		"./vendor/bin/hello":            false,
		"/usr/bin/true":                 false,
		"/bin/ls -la":                   false,
	} {
		if got := ClassifyAt(command, dir); got.Decide != want {
			t.Errorf("%q: decide = %v (%s), want %v", command, got.Decide, got.Reason, want)
		}
	}
}

// A repository may lie below a folder of the system, as /usr/src/app does in a
// container. What it holds is its own.
func TestScanKnowsARepositoryBelowAFolderOfTheSystem(t *testing.T) {
	c := newCollector("/usr/src/app/web", nil)
	defer func() { lookUp = os.Stat }()
	lookUp = func(name string) (os.FileInfo, error) {
		if name == "/usr/src/app/.git" || name == "/usr/src" {
			return os.Stat(".")
		}
		return nil, os.ErrNotExist
	}
	for file, want := range map[string]bool{
		"/usr/src/app/web/run.sh": false, "/usr/src/app/tools/run.sh": false, "/usr/bin/env": true, "/usr/src/other/run.sh": true,
	} {
		if got := c.installedTool(file); got != want {
			t.Errorf("installedTool(%q) = %v, want %v", file, got, want)
		}
	}
}
