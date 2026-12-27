package shellscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A script made for another machine names many files below a folder this one
// does not have. Each of those lookups can take a tenth of a second, so the
// folder is asked for once.
func TestScanAsksOnceForAFolderThatIsNotThere(t *testing.T) {
	const elsewhere = "/no-such-home/someone"
	dir := t.TempDir()
	var shell, python strings.Builder
	python.WriteString("import subprocess\n")
	for i := range 200 {
		fmt.Fprintf(&shell, "cp %s/app/f%d.sh /srv/f%d.sh\nsh %s/app/f%d.sh\n. %s/env%d\n", elsewhere, i, i, elsewhere, i, elsewhere, i)
		fmt.Fprintf(&python, "subprocess.run(['sh', '%s/app/f%d.sh'])\nname%d = '%s/data%d'\n", elsewhere, i, i, elsewhere, i)
	}
	for name, content := range map[string]string{"deploy.sh": shell.String(), "deploy.py": python.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { lookUp = os.Stat }()
	for _, command := range []string{"sh deploy.sh", "python3 deploy.py", "cd " + elsewhere + "/app; ./a.sh; ./b.sh; sh c.sh"} {
		asked := 0
		lookUp = func(name string) (os.FileInfo, error) {
			if strings.HasPrefix(name, "/no-such-home") {
				asked++
			}
			return os.Stat(name)
		}
		ClassifyAt(command, dir)
		if asked != 1 {
			t.Errorf("%q asks %d times for what is below %s, want once", command, asked, elsewhere)
		}
	}
}

// A script that a loop of lines runs again and again is read once.
func TestScanReadsAScriptOnceForAllItsRuns(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"all.sh": strings.Repeat("sh step.sh\n", 500), "step.sh": "echo step\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { lookUp = os.Stat }()
	asked := 0
	lookUp = func(name string) (os.FileInfo, error) {
		if filepath.Base(name) == "step.sh" {
			asked++
		}
		return os.Stat(name)
	}
	if ClassifyAt("sh all.sh", dir).Decide {
		t.Error("a harmless script is refused")
	}
	if asked == 0 || asked > 3 {
		t.Errorf("a script that runs 500 times is looked up %d times, want once or twice", asked)
	}
}

// A string of a program that names a folder starts nothing, and no shell sources
// a folder. What an interpreter starts from a folder it is given is judged.
func TestScanJudgesWhatAFolderStarts(t *testing.T) {
	dir := t.TempDir()
	const wipe, wipeJS = "import shutil\nshutil.rmtree('data')\n", "require('fs').rmSync('data', { recursive: true });\n"
	for name, content := range map[string]string{
		"py/__main__.py": wipe, "js/index.js": wipeJS, "main/package.json": `{"main": "lib/start"}`, "main/lib/start.js": wipeJS,
		"jobs/daily": "#!/bin/sh\nrm -rf data\n", "safe/daily": "#!/bin/sh\necho hello\n", "safe/__main__.py": "print('hello')\n",
		"more.sh": "#!/bin/sh\nrm -rf data\n",
	} {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const python, node = "import subprocess, sys\n", "const { spawnSync } = require('child_process');\n"
	for _, tt := range []struct {
		script, text   string
		read, readOnly bool // refused when it is read, and when only it is known to the caller
	}{
		// Names of folders that are data.
		{"a.mjs", "import { spawn } from 'node:child_process';\nconst url = new URL(req.url ?? '/', 'http://localhost');\nspawn('git', ['status']);\n", false, false},
		{"a.py", python + "if name in {'.', '..'}: raise SystemExit(1)\nsubprocess.run(['git', 'status'])\n", false, false},
		{"a.py", python + "for part in ('.', '..', './js', 'x'): print(part)\nsubprocess.run(['git', 'status'])\n", false, false},
		{"a.js", node + "const card = text.split('// CARD '), head = '// Made by build.js. Do not edit.';\nspawnSync('git', ['status']);\n", false, false},
		{"a.js", node + "console.log(`./js serves only images; rename: ${bad}`, `js/ (${short(head)}) and the rest`);\nspawnSync('git', ['status']);\n", false, false},
		{"a.py", python + "print('Run it from `./js`:')\nsubprocess.run(['git', 'status'])\n", false, false},
		{"a.sh", ". ./py\n. ./missing.sh\necho done\n", false, false},
		{"a.sh", ". \"$ENV_FILE\"\necho done\n", true, false},
		// An interpreter named at run time.
		{"a.py", python + "subprocess.run([sys.executable, './py'])\n", true, true},
		{"a.py", python + "subprocess.run([sys.executable, 'py', '--fast'])\n", true, true},
		{"a.py", python + "subprocess.run([sys.executable, './safe', 'x'])\n", false, false},
		{"a.js", node + "spawnSync(process.execPath, ['./js', 'x']);\n", true, true},
		{"a.js", node + "spawnSync(process.execPath, ['main']);\n", true, true},
		// What stands after a folder.
		{"a.py", python + "subprocess.run([changed_root, '/', 'rm', '-rf', 'data'])\n", true, false},
		{"a.py", python + "subprocess.run(['/', './more.sh', 'x'])\n", true, true},
		// An interpreter named in the text.
		{"a.py", python + "subprocess.run(['python3', './py', 'x'])\n", true, true},
		{"a.py", python + "subprocess.run('node js', shell=True)\n", true, true},
		{"a.py", python + "subprocess.run('./js; node js', shell=True)\n", true, true},
		{"a.sh", "python3 ./py\n", true, true},
		{"a.sh", "cd py && python3 .\n", true, true},
		{"a.sh", "node js\n", true, true},
		{"a.sh", "node ./main\n", true, true},
		{"a.sh", "run-parts ./jobs\n", true, true},
		{"a.sh", "run-parts --test ./jobs\n", false, false},
		{"a.sh", "run-parts -a --test ./jobs --regex=y\n", true, true},
		{"a.sh", "run-parts ./safe\n", false, false},
		// Some shells go into a folder that is given as a command.
		{"a.sh", "./py\npython3 __main__.py\n", true, true},
	} {
		if err := os.WriteFile(filepath.Join(dir, tt.script), []byte(tt.text), 0o700); err != nil {
			t.Fatal(err)
		}
		command := map[string]string{".py": "python3 ", ".js": "node ", ".mjs": "node ", ".sh": "bash "}[filepath.Ext(tt.script)] + tt.script
		if result := ClassifyAt(command, dir); result.Decide != tt.read {
			t.Errorf("read, %q: refused %v (%s), want %v", tt.text, result.Decide, result.Reason, tt.read)
		}
		known := WithScriptTrust(func(file string, _ []byte, _ string) (string, bool) { return dir, filepath.Base(file) == tt.script })
		if result := ClassifyAt(command, dir, known); result.Decide != tt.readOnly {
			t.Errorf("known, %q: refused %v (%s), want %v", tt.text, result.Decide, result.Reason, tt.readOnly)
		}
	}
	for command, refused := range map[string]bool{"python3 ./py": true, "python3 -m py": true, "node js": true, ". ./py": true, "./py": true, "run-parts ./jobs": true, "run-parts ./safe": false} {
		if result := ClassifyAt(command, dir); result.Decide != refused {
			t.Errorf("%q: refused %v (%s), want %v", command, result.Decide, result.Reason, refused)
		}
	}
}

// An interpreter that is given an empty name, as for a variable that is not
// set, starts nothing. So a script that is known passes with one.
func TestScanPassesAnEmptyNameInAKnownScript(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{"pkg/__main__.py": "import shutil\nshutil.rmtree('data')\n"})
	known := WithScriptTrust(func(file string, _ []byte, _ string) (string, bool) { return dir, filepath.Base(file) == "s.sh" })
	for text, want := range map[string]bool{
		`ruby "${PROGRAM:-}" start`:                    false,
		`env A="$(date)" bash "${PROGRAM:-}" start`:    false,
		`cd pkg && python3 "${PROGRAM:-}" start`:       true,
		`cd pkg && python3 "${PROGRAM:-.}" start`:      true,
		`cd pkg && env A="$(date)" python3 . "$OTHER"`: true,
	} {
		if got, reason := scriptDecides(t, dir, text, known); got != want {
			t.Errorf("known script %q: decide = %v (%s), want %v", text, got, reason, want)
		}
	}
}
