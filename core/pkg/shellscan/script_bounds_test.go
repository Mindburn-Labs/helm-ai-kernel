package shellscan

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Text made to exhaust the reader is refused, and does not end the process:
// a hook that crashes or runs out of time decides nothing.
func TestClassifyRefusesTextMadeToExhaustIt(t *testing.T) {
	const size = 1_000_000
	// Each takes at most a few seconds of one processor. The bound allows for a
	// busy machine and the race detector: work that is not limited takes longer.
	const bound = 2 * time.Minute
	repeat := func(part string) string { return strings.Repeat(part, size/len(part)) }
	numbered := func(format string, count int) string {
		var text strings.Builder
		for i := 1; i <= count; i++ {
			text.WriteString(strings.NewReplacer("%before", fmt.Sprint(i-1), "%", fmt.Sprint(i)).Replace(format))
		}
		return text.String()
	}
	shell := map[string]string{
		"subshells":             repeat("("),
		"groups":                repeat("{ "),
		"substitutions":         repeat("$("),
		"quoted substitutions":  repeat(`"$(`),
		"process substitutions": repeat("<("),
		"defaults":              repeat("${x:-"),
		"indexes":               repeat("a["),
		"conditions":            repeat("if a;then "),
		"joined commands":       "a" + repeat("&&a"),
		"a long pipeline":       "a" + repeat("|a"),
		"arithmetic":            "a=$((1" + repeat("+1") + "))",
	}
	scripts := map[string]string{
		"many variables of one value": "big=" + strings.Repeat("x", 60_000) + "\n" + numbered("w%=$big\n", 30_000),
		"variables that double":       "a=xxxxxxxx\n" + repeat("b=\"$a$a\"; a=\"$b$b\"\n"),
		"functions that call twice":   "f0() { :; }\n" + numbered("f%() { f%before \"$@\" x; f%before y \"$@\"; }\n", 40) + "f40 a\n",
		"a long chain of functions":   "f0() { :; }\n" + numbered("f%() { f%before; f%before; }\n", 5_000) + "f5000\n",
		"many branches":               numbered("if a; then z%=1; else z%=2; fi\n", 8_000),
		"one script many times":       numbered("sh y.sh %\n", 60_000),
	}
	check := func(name, command, dir string) {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			result := ClassifyAt(command, dir)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			if !result.Decide {
				t.Error("passed, want refused")
			}
			if elapsed > bound {
				t.Errorf("took %s, want under %s", elapsed, bound)
			}
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 2<<30 {
				t.Errorf("allocated %d MiB, want at most 2048", allocated>>20)
			}
		})
	}
	write := func(dir, name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range shell {
		dir := t.TempDir()
		write(dir, "x.sh", text)
		check(name+" in a script", "bash x.sh", dir)
		check(name+" typed", text, dir)
	}
	for name, text := range scripts {
		dir := t.TempDir()
		write(dir, "x.sh", text)
		write(dir, "y.sh", strings.Repeat("echo a\n", 20))
		check(name, "bash x.sh", dir)
	}
}

// Following the names of a program stops where its share of the work ends, and
// the call is refused. The share is small here: reading these to the end would
// take minutes.
func TestReadingAProgramStopsAtItsBudget(t *testing.T) {
	const head = "const fs = require('fs')\nconst all = fs.readdirSync('.')\nfs.unlinkSync('x')\nconst t = fs.mkdtempSync('x')\n"
	line := make([]string, 6_000)
	for i := range line {
		line[i] = fmt.Sprintf("a%d=b%d", i, i)
	}
	for name, program := range map[string]string{
		"nested calls":  head + strings.Repeat("a(b=>", 10_000),
		"a long chain":  head + "all" + strings.Repeat(".map(x=>x)", 6_000),
		"one long line": head + strings.Join(line, ","),
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "x.js"), []byte(program), 0o600); err != nil {
			t.Fatal(err)
		}
		c := newCollector(dir, nil)
		c.work.left = 8 << 20
		c.classifyString("node x.js", "", 0)
		if !c.work.spent() || !c.result().Decide {
			t.Errorf("%s: read within its budget, want the budget spent and the call refused", name)
		}
	}
}

// A long script that nests nothing is read as usual.
func TestClassifyReadsALongPlainScript(t *testing.T) {
	dir := t.TempDir()
	text := strings.Repeat("name=\"$(basename \"$1\")\"\n[ -n \"$name\" ] && echo \"${name%.txt}\" | sort > /dev/null\n", 1_500)
	for file, last := range map[string]string{"plain.sh": "echo done\n", "deletes.sh": "rm -r data\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text+last), 0o600); err != nil {
			t.Fatal(err)
		}
		if result := ClassifyAt("bash "+file, dir); result.Decide != (file == "deletes.sh") {
			t.Errorf("%s: Decide = %t (%s)", file, result.Decide, result.Reason)
		}
	}
}

// A file that many programs load is read once, from whichever folder they do.
func TestScanReadsASharedFileOnce(t *testing.T) {
	files, all := map[string]string{"lib.mjs": strings.Repeat("// a line of text\n", 50_000)}, ""
	for i := range 40 {
		name := fmt.Sprintf("t%d/x.mjs", i)
		files[name] = "import '../lib.mjs'\n"
		all += "node " + name + "\n"
	}
	if refused, reason := scriptDecides(t, writeScanFiles(t, files), all); refused {
		t.Errorf("refused: %s", reason)
	}
}
