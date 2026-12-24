package main

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeTree writes files, named by their slash path, under dir.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func digestOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// indexOf is a 00_INDEX.json that lists files with their SHA-256.
func indexOf(t *testing.T, files map[string]string) string {
	t.Helper()
	type entry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	entries := []entry{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		entries = append(entries, entry{Path: name, SHA256: digestOf(files[name])})
	}
	data, err := json.Marshal(map[string]any{"entries": entries})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// packSource is a small evidence pack.
func packSource(t *testing.T) string {
	t.Helper()
	files := map[string]string{
		"01_SCORE.json":                   `{"pass":true}`,
		"02_PROOFGRAPH/receipts/one.json": `{"receipt_id":"one","signature":"ef"}`,
		"06_LOGS/run.log":                 "ok",
	}
	dir := filepath.Join(t.TempDir(), "pack")
	writeTree(t, dir, files)
	writeTree(t, dir, map[string]string{"00_INDEX.json": indexOf(t, files)})
	return dir
}

// packCommands are the commands that copy, seal or archive an evidence pack.
var packCommands = map[string]func(t *testing.T, src, out string) []string{
	"receipts export": func(_ *testing.T, src, out string) []string {
		return []string{"receipts", "export", "--evidence", src, "--out", out}
	},
	"export": func(_ *testing.T, src, out string) []string {
		return []string{"export", "--tar", "--evidence", src, "--out", out}
	},
	"evidence seal": func(_ *testing.T, src, _ string) []string {
		return []string{"evidence", "seal", "--bundle", src}
	},
	"evidence attach-host-chain": func(t *testing.T, src, out string) []string {
		chain, _ := writeCLIHostChain(t, t.TempDir(), "workload-1", "203.0.113.10")
		return []string{"evidence", "attach-host-chain", "--bundle", src, "--chain", chain, "--out", out}
	},
}

// assertRefused holds that the command exits 2, names the reason and leaves
// neither an output nor a change in the source folder.
func assertRefused(t *testing.T, args []string, src, out, reason string) {
	t.Helper()
	before := treeNames(t, src)
	code, stdout, stderr := runCLI(t, args[0], args[1:]...)
	if code != 2 {
		t.Fatalf("%q exit = %d, want 2; stdout=%q stderr=%q", args, code, stdout, stderr)
	}
	assertCleanStdout(t, stdout)
	if !strings.Contains(stderr, reason) {
		t.Fatalf("stderr = %q, want %q", stderr, reason)
	}
	for _, path := range []string{out, out + ".tar", src + ".sealed.tar"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a refused command wrote %s (%v)", path, err)
		}
	}
	if after := treeNames(t, src); after != before {
		t.Fatalf("a refused command changed its source:\nbefore %s\nafter  %s", before, after)
	}
}

func treeNames(t *testing.T, dir string) string {
	t.Helper()
	var names []string
	if err := filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		names = append(names, path)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(names, " ")
}

// TestPackCommandsRefuseAFolderThatIsNotAPack runs every command against each
// folder, and holds that a refusal leaves no output.
func TestPackCommandsRefuseAFolderThatIsNotAPack(t *testing.T) {
	folder := func(files map[string]string) func(t *testing.T) string {
		return func(t *testing.T) string {
			dir := t.TempDir()
			writeTree(t, dir, files)
			return dir
		}
	}
	withFile := func(name string) func(t *testing.T) string {
		return func(t *testing.T) string {
			dir := packSource(t)
			writeTree(t, dir, map[string]string{name: "more"})
			return dir
		}
	}
	for name, tc := range map[string]struct {
		source func(t *testing.T) string
		reason string
	}{
		"empty":                {folder(nil), "it has no 00_INDEX.json or manifest.json"},
		"no index":             {folder(map[string]string{"notes.txt": "notes"}), "it has no 00_INDEX.json or manifest.json"},
		"unrelated manifest":   {folder(map[string]string{"manifest.json": `{"name":"app"}`, "app.js": "x"}), "app.js is not listed"},
		"unreadable index":     {folder(map[string]string{"00_INDEX.json": "not json"}), "00_INDEX.json: invalid"},
		"unlisted file":        {withFile("notes.txt"), "notes.txt is not listed"},
		"unlisted nested file": {withFile("02_PROOFGRAPH/receipts/two.json"), "02_PROOFGRAPH/receipts/two.json is not listed"},
		"link": {func(t *testing.T) string {
			dir := packSource(t)
			if err := os.Symlink("../01_SCORE.json", filepath.Join(dir, "06_LOGS", "link.json")); err != nil {
				t.Skip(err)
			}
			return dir
		}, "06_LOGS/link.json is a link"},
	} {
		for command, args := range packCommands {
			t.Run(name+"/"+command, func(t *testing.T) {
				t.Setenv("HELM_DATA_DIR", t.TempDir())
				src, out := tc.source(t), filepath.Join(t.TempDir(), "out")
				assertRefused(t, args(t, src, out), src, out, "not an evidence pack: "+tc.reason)
			})
		}
	}
}

// TestExportTakesEachListForm covers the ways in which the kernel lists the
// files of a pack.
func TestExportTakesEachListForm(t *testing.T) {
	score := `{"pass":true}`
	for name, files := range map[string]map[string]string{
		"a manifest with file hashes": {
			"manifest.json": `{"file_hashes":{"receipt.json":"` + digestOf("{}") + `"}}`,
			"receipt.json":  "{}",
		},
		"a manifest with entries": {
			"manifest.json": `{"entries":[{"path":"receipt.json","content_hash":"sha256:` + digestOf("{}") + `"}]}`,
			"receipt.json":  "{}",
		},
		"an index with files": {
			"00_INDEX.json":              `{"files":{"02_PROOFGRAPH/receipt.json":"sha256:` + digestOf("{}") + `"}}`,
			"02_PROOFGRAPH/receipt.json": "{}\n",
			"01_SCORE.json":              score,
		},
	} {
		t.Run(name, func(t *testing.T) {
			src, out := filepath.Join(t.TempDir(), "pack"), filepath.Join(t.TempDir(), "out.tar")
			writeTree(t, src, files)
			if code, _, stderr := runCLI(t, "export", "--evidence", src, "--out", out); code != 0 {
				t.Fatalf("exit = %d, stderr=%q", code, stderr)
			}
			if names := tarNames(t, out); !strings.Contains(names, "receipt.json") {
				t.Fatalf("archive holds %s, want receipt.json", names)
			}
		})
	}
}

// TestExportTakesWhatTheKernelWrites holds the check to the packs that the
// kernel's own producers write.
func TestExportTakesWhatTheKernelWrites(t *testing.T) {
	repo, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	t.Setenv("HELM_DATA_DIR", t.TempDir())
	sources := map[string]string{
		"a savings pack":     filepath.Join(repo, "reference_packs", "spend-savings", "savingspack-h618-infnet-20260818"),
		"a workstation pack": filepath.Join(repo, "fixtures", "workstation", "sample-evidencepack"),
	}
	for name, args := range map[string][]string{
		"a demo pack":    {"demo", "organization", "--out", "demo"},
		"a finance pack": {"demo", "finance", "--out", "finance"},
		"a proof pack":   {"mcp", "proof", "--out", "proof", "--run-id", "run"},
	} {
		if code, _, stderr := runCLI(t, args[0], args[1:]...); code != 0 {
			t.Fatalf("%q exit = %d, stderr=%q", args, code, stderr)
		}
		sources[name] = args[3]
	}
	sources["a proof pack"] = filepath.Join("proof", "run", "evidencepacks", "run")
	for name, src := range sources {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out.tar")
			if code, _, stderr := runCLI(t, "export", "--evidence", src, "--out", out); code != 0 {
				t.Fatalf("exit = %d, stderr=%q", code, stderr)
			}
		})
	}
}

// TestSealWritesItsArchiveBesideThePack covers the names of a folder that put
// the archive inside it, after which the folder no longer exported.
func TestSealWritesItsArchiveBesideThePack(t *testing.T) {
	for name, bundle := range map[string]func(t *testing.T, src string) string{
		"with a trailing slash": func(_ *testing.T, src string) string { return src + string(filepath.Separator) },
		"as the working folder": func(t *testing.T, src string) string { t.Chdir(src); return "." },
		"through a link": func(t *testing.T, src string) string {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(src, link); err != nil {
				t.Skip(err)
			}
			return link
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HELM_DATA_DIR", t.TempDir())
			src := packSource(t)
			if code, _, stderr := runCLI(t, "evidence", "seal", "--bundle", bundle(t, src)); code != 0 {
				t.Fatalf("seal exit = %d, stderr=%q", code, stderr)
			}
			if names := tarNames(t, src+".sealed.tar"); !strings.Contains(names, "00_INDEX.json") {
				t.Fatalf("the archive beside the pack holds %q", names)
			}
			if code, _, stderr := runCLI(t, "export", "--evidence", src, "--out", filepath.Join(t.TempDir(), "out.tar")); code != 0 {
				t.Fatalf("export exit = %d, stderr=%q", code, stderr)
			}
		})
	}
}

// TestExportArchiveHoldsOnlyTheExport covers --tar with a folder name that
// already holds other files.
func TestExportArchiveHoldsOnlyTheExport(t *testing.T) {
	src, out := packSource(t), filepath.Join(t.TempDir(), "out")
	writeTree(t, out, map[string]string{"older.txt": "older"})
	if code, _, stderr := runCLI(t, "export", "--tar", "--evidence", src, "--out", out); code != 0 {
		t.Fatalf("exit = %d, stderr=%q", code, stderr)
	}
	if names := tarNames(t, out+".tar"); strings.Contains(names, "older.txt") || !strings.Contains(names, "01_SCORE.json") {
		t.Fatalf("archive holds %s, want the export alone", names)
	}
	if _, err := os.Stat(filepath.Join(out, "01_SCORE.json")); err != nil {
		t.Fatalf("the folder was not written: %v", err)
	}
}

// TestExportArchiveMakesItsParentFolder covers --out below a folder that does
// not exist yet, for a folder name and for an archive name.
func TestExportArchiveMakesItsParentFolder(t *testing.T) {
	src, root := packSource(t), t.TempDir()
	for name, archive := range map[string]string{"a/b/pack": "a/b/pack.tar", "c/d/pack.tar": "c/d/pack.tar"} {
		if code, _, stderr := runCLI(t, "export", "--tar", "--evidence", src, "--out", filepath.Join(root, name)); code != 0 {
			t.Fatalf("--out %s: exit = %d, stderr=%q", name, code, stderr)
		}
		if names := tarNames(t, filepath.Join(root, archive)); !strings.Contains(names, "01_SCORE.json") {
			t.Fatalf("--out %s: archive holds %s", name, names)
		}
	}
}

func TestPackCreateTakesReceiptsAndNothingElse(t *testing.T) {
	run := func(t *testing.T, name, content string) (code int, out string) {
		t.Chdir(t.TempDir())
		src, out := t.TempDir(), filepath.Join(t.TempDir(), "out.tar")
		writeTree(t, src, map[string]string{"one.json": `{"receipt_id":"one"}`, name: content})
		code, _, _ = runCLI(t, "pack", "create", "--session", "s", "--receipts", src, "--out", out, "--data-dir", t.TempDir())
		return code, out
	}
	for name, content := range map[string]string{
		"bundle.json":     `{"receipts":[{"receipt_id":"two"}]}`,
		"receipts.jsonl":  `{"receipt_id":"two"}` + "\n" + `{"receipt_id":"three"}` + "\n",
		"hook.json":       `{"receipt_version":"agent_run_receipt.v1","receipt_hash":"ab"}`,
		"proofgraph.json": `{"nodes":[]}`,
		"one.sig":         "cd",
		"one.sha256":      "ab  one.json",
		"root.pub":        "ab",
		"artifacts/" + digestOf("an artifact") + ".blob": "an artifact",
		"evidence-pack.tar":    "an archive",
		"spend-receipts.jsonl": `{"route":"a"}` + "\n" + `{"route":"b"}` + "\n",
		"trusted_keys.json":    `{"keys":{}}`,
		"nested/.gitkeep":      "",
	} {
		t.Run("takes "+name, func(t *testing.T) {
			code, out := run(t, name, content)
			if code != 0 {
				t.Fatalf("exit = %d, want 0", code)
			}
			manifest, err := VerifyPack(out)
			if err != nil {
				t.Fatal(err)
			}
			if manifest.FileHashes[name] == "" {
				t.Fatalf("the pack does not hold %s: %v", name, manifest.FileHashes)
			}
		})
	}
	for name, content := range map[string]string{
		"notes.txt":     "notes",
		"helm.db":       "SQLite format 3\x00",
		"settings.json": `{"theme":"dark"}`,
		"chat.jsonl":    `{"type":"user"}` + "\n" + `{"text":"hello"}` + "\n",
		"mixed.jsonl":   `{"receipt_id":"two"}` + "\n" + `{"text":"hello"}` + "\n",
		"more.json":     `{"receipt_id":"two"}` + "\nnotes\n",
		"twice.json":    `{"token":"one","token":"two"}`,
		"home.tar.gz":   "an archive",
		"backup.tar":    "an archive",
		"a.blob":        "not named by its hash",
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			code, out := run(t, name, content)
			if _, err := os.Lstat(out); code != 2 || !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("exit = %d and output %v, want 2 and no output", code, err)
			}
		})
	}
}

func TestReceiptStreamTakesReceiptsAndNothingElse(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"one.json": `{"receipt_id":"one"}`, "proofgraph.json": `{"nodes":[]}`})
	code, stdout, stderr := runCLI(t, "receipts", "export", "--ndjson", "--dir", dir)
	if code != 0 || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("exit = %d, stdout=%q, stderr=%q, want one receipt", code, stdout, stderr)
	}
	writeTree(t, dir, map[string]string{"settings.json": `{"theme":"dark"}`})
	for _, args := range [][]string{{"--dir", dir}, {"--file", filepath.Join(dir, "settings.json")}} {
		code, stdout, stderr := runCLI(t, "receipts", append([]string{"export", "--ndjson"}, args...)...)
		if code == 0 || stdout != "" || !strings.Contains(stderr, "settings.json is not a receipt") {
			t.Fatalf("%q exit = %d, stdout=%q, stderr=%q, want a refusal", args, code, stdout, stderr)
		}
	}
}

func tarNames(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var names []string
	for reader := tar.NewReader(file); ; {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return strings.Join(names, " ")
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, header.Name)
	}
}
