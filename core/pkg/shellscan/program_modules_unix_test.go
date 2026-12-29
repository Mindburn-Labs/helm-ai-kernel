//go:build unix

package shellscan

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

const (
	loadsJS, deletesJS         = `require("./m.js")` + "\n", `require("fs").rmSync("data", { recursive: true })` + "\n"
	loadsPython, deletesPython = "import m\n", `import shutil; shutil.rmtree("data")` + "\n"
)

// moduleFolder writes files, and at place what put leaves there.
func moduleFolder(t *testing.T, files map[string]string, place string, put func(file string) error) string {
	t.Helper()
	dir := writeScanFiles(t, files)
	if put != nil {
		if err := put(filepath.Join(dir, place)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func linkTo(target string) func(string) error {
	return func(file string) error { return os.Symlink(target, file) }
}

func fileOf(content string) func(string) error {
	return func(file string) error { return os.WriteFile(file, []byte(content), 0o600) }
}

func pipe(file string) error { return syscall.Mkfifo(file, 0o600) }

// A module that is there and is no text that can be read is refused, as the
// program itself is: nobody knows what it runs.
func TestScanRefusesAModuleThatIsNoReadableText(t *testing.T) {
	for name, tt := range map[string]struct {
		put    func(string) error
		refuse bool
	}{
		"a plain file":                   {fileOf("\n"), false},
		"a pipe":                         {pipe, true},
		"a device":                       {linkTo("/dev/null"), true},
		"standard input":                 {linkTo("/dev/stdin"), true},
		"a file the caller opened":       {linkTo("/dev/fd/63"), true},
		"a link to such a link":          {linkTo("link"), true},
		"a link to one by another way":   {linkTo("devices/../fd/63"), true},
		"text with a NUL byte":           {nil, true},
		"a link to a file that is plain": {linkTo("plain"), false},
		"a link to a file that is gone":  {linkTo("gone"), false},
	} {
		for command, module := range map[string][3]string{
			"node u.js":    {"m.js", loadsJS, "/*\x00*/ " + deletesJS},
			"python3 u.py": {"m.py", loadsPython, "#\x00\n" + deletesPython},
		} {
			put := tt.put
			if put == nil {
				put = fileOf(module[2])
			}
			dir := moduleFolder(t, map[string]string{"u" + filepath.Ext(module[0]): module[1], "plain": "\n"}, module[0], put)
			for link, target := range map[string]string{"link": "/dev/fd/63", "devices": "/dev/fd"} {
				if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
					t.Fatal(err)
				}
			}
			got := ClassifyAt(command, dir)
			if got.Decide != tt.refuse {
				t.Errorf("%s, a module that is %s: decide = %v (%s), want %v", command, name, got.Decide, got.Reason, tt.refuse)
			}
			// The owner can let a file run as it is, and not what a pipe will give.
			asked := slices.ContainsFunc(got.RefusedScripts, func(script ScriptFile) bool {
				return script.Path == filepath.Join(dir, module[0]) && string(script.Content) == module[2]
			})
			if asked != (tt.put == nil) || len(got.RefusedScripts) > 1 && !asked {
				t.Errorf("%s, a module that is %s: the owner is asked for %d files, the module among them: %v", command, name, len(got.RefusedScripts), asked)
			}
		}
	}
	dir := moduleFolder(t, map[string]string{"u.js": `require("./m")` + "\n"}, "m", pipe)
	if got := ClassifyAt("node u.js", dir); !got.Decide {
		t.Error("a module that is a pipe and has no ending passes")
	}
}

// A compiled addon runs like another compiled program, and a data file is no
// program: neither is text, and neither is refused for it.
func TestScanPassesTheCompiledAndTheDataFilesOfAProgram(t *testing.T) {
	const compiled = "\xcf\xfa\xed\xfe\x00\x00\x00\x01"
	for name, tt := range map[string]struct{ command, program, file string }{
		"an addon of Node":             {"node p.js", `const a = require("./build/addon.node"); a.run()`, "build/addon.node"},
		"an addon without its ending":  {"node p.js", `const a = require("./build/addon"); a.run()`, "build/addon.node"},
		"an extension of Python":       {"python3 p.py", "import fast\nfast.run()", "fast.so"},
		"one for a version of Python":  {"python3 p.py", "import fast\nfast.run()", "fast.cpython-312-darwin.so"},
		"an extension on Windows":      {"python3 p.py", "import fast\nfast.run()", "fast.pyd"},
		"a library loaded by its path": {"python3 p.py", `import ctypes; ctypes.CDLL("./fast.so").run()`, "fast.so"},
		"WebAssembly that is imported": {"node p.mjs", `import { run } from "./m.wasm"; run()`, "m.wasm"},
		"WebAssembly that is read":     {"node p.js", `WebAssembly.instantiate(require("fs").readFileSync("./m.wasm"))`, "m.wasm"},
		"an image that is imported":    {"node p.mjs", `import logo from "./logo.png"; console.log(logo)`, "logo.png"},
		"data that Node reads":         {"node p.js", `console.log(require("fs").readFileSync("./data.bin").length)`, "data.bin"},
		"data that Python reads":       {"python3 p.py", `print(len(open("data.bin", "rb").read()))`, "data.bin"},
		"a package that is a folder":   {"python3 p.py", "import fast\nfast.run()", "fast/core.so"},
	} {
		start := map[string]string{"node p.js": "p.js", "node p.mjs": "p.mjs", "python3 p.py": "p.py"}[tt.command]
		dir := writeScanFiles(t, map[string]string{start: tt.program + "\n", tt.file: compiled})
		if got := ClassifyAt(tt.command, dir); got.Decide {
			t.Errorf("%s: refused (%s)", name, got.Reason)
		}
	}
}

// What a known program loads must be known too, text or not.
func TestScanKnowsTheModulesOfAKnownProgram(t *testing.T) {
	const packed = "/*\x00*/ module.exports = 1\n"
	for name, tt := range map[string]struct {
		put    func(string) error
		refuse bool
	}{
		"unchanged, with a NUL byte": {fileOf(packed), false},
		"changed, with a NUL byte":   {fileOf(packed + deletesJS), true},
		"a pipe":                     {pipe, true},
		"standard input":             {linkTo("/dev/stdin"), true},
	} {
		dir := moduleFolder(t, map[string]string{"u.js": loadsJS}, "m.js", tt.put)
		known := WithScriptTrust(func(file string, content []byte, _ string) (string, bool) {
			return dir, filepath.Base(file) == "u.js" || bytes.Equal(content, []byte(packed))
		})
		if got := ClassifyAt("node u.js", dir, known); got.Decide != tt.refuse {
			t.Errorf("a known program, its module %s: decide = %v (%s), want %v", name, got.Decide, got.Reason, tt.refuse)
		}
	}
}

// What a named pipe gives shows only when the call runs.
func TestSeenDoesNotKnowWhatAPipeGives(t *testing.T) {
	dir := t.TempDir()
	if err := pipe(filepath.Join(dir, "pipe")); err != nil {
		t.Fatal(err)
	}
	if _, every := ClassifyAt("cat pipe | sh", dir).Seen.FilesSHA256(); every {
		t.Error("the pipe is said to be known")
	}
}
