// quantum_posture: test repositories carry git's own SHA-1 and SHA-256 names.

package gitsnapshot

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type repository struct {
	t    *testing.T
	root string
}

func (r repository) git(args ...string) string {
	r.t.Helper()
	return r.gitInput("", args...)
}

func (r repository) gitInput(input string, args ...string) string {
	r.t.Helper()
	command := exec.CommandContext(r.t.Context(), "git", args...)
	command.Stdin = strings.NewReader(input)
	command.Dir = r.root
	command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := command.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r repository) write(name, content string) string {
	r.t.Helper()
	file := filepath.Join(r.root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
	return file
}

func newRepository(t *testing.T, init ...string) repository {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := repository{t, root}
	r.git(append([]string{"init", "-q", "-b", "main"}, init...)...)
	return r
}

// unchanged asks about the file as it is on disk now.
func unchanged(t *testing.T, snapshot Snapshot, file string) bool {
	t.Helper()
	files, err := Open(snapshot)
	if err != nil {
		t.Logf("open: %v", err)
		return false
	}
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return files.Unchanged(file, content)
}

func head(t *testing.T, dir string) Snapshot {
	t.Helper()
	snapshot, err := Head(dir)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// Every way git keeps a commit gives the same answers: yes for a file as it was
// committed, no for one that was changed, added or committed later.
func TestUnchangedFollowsTheCommitHoweverGitKeepsIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		init []string
		keep func(r repository) (dir string)
	}{
		{"loose objects", nil, func(r repository) string { return r.root }},
		{"a pack with deltas and packed references", nil, func(r repository) string {
			r.git("gc", "-q", "--aggressive", "--prune=now")
			r.git("pack-refs", "--all")
			if loose, _ := filepath.Glob(filepath.Join(r.root, ".git/objects/??")); len(loose) > 0 {
				r.t.Fatalf("objects are still loose: %v", loose)
			}
			return r.root
		}},
		{"SHA-256 names", []string{"--object-format=sha256"}, func(r repository) string {
			r.git("gc", "-q")
			return r.root
		}},
		{"a linked working tree", nil, func(r repository) string {
			dir := filepath.Join(r.root, "../"+filepath.Base(r.root)+"-tree")
			r.git("worktree", "add", "-q", "-b", "side", dir)
			return dir
		}},
		{"a clone that borrows its objects", nil, func(r repository) string {
			dir := filepath.Join(r.root, "../"+filepath.Base(r.root)+"-clone")
			r.git("clone", "-q", "--shared", r.root, dir)
			return dir
		}},
		{"no branch", nil, func(r repository) string {
			r.git("checkout", "-q", "--detach")
			return r.root
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepository(t, tc.init...)
			// Many versions of a large folder make git write deltas of trees.
			for i := range 80 {
				r.write(fmt.Sprintf("tools/f%03d.sh", i), fmt.Sprintf("echo %d\n", i))
			}
			for i := range 6 {
				r.write("tools/f000.sh", fmt.Sprintf("echo version %d\n", i))
				r.write("tools/deep/er/run.sh", fmt.Sprintf("echo deep %d\n", i))
				r.git("add", ".")
				r.git("commit", "-q", "-m", "change")
			}
			dir := filepath.Clean(tc.keep(r))
			work := repository{t, dir}
			snapshot := head(t, filepath.Join(dir, "tools/deep"))
			if snapshot.Root != dir || snapshot.Commit != work.git("rev-parse", "HEAD") {
				t.Fatalf("snapshot %+v, want the commit of %s", snapshot, dir)
			}
			for _, name := range []string{"tools/f000.sh", "tools/f050.sh", "tools/deep/er/run.sh"} {
				if !unchanged(t, snapshot, filepath.Join(dir, name)) {
					t.Errorf("%s is as it was committed, and is not taken for it", name)
				}
			}
			changed := work.write("tools/f001.sh", "echo other\n")
			added := work.write("tools/new.sh", "echo new\n")
			for _, file := range []string{changed, added} {
				if unchanged(t, snapshot, file) {
					t.Errorf("%s is not what was committed, and is taken for it", file)
				}
			}
			work.git("add", ".")
			work.git("commit", "-q", "-m", "later")
			for _, file := range []string{changed, added} {
				if unchanged(t, snapshot, file) {
					t.Errorf("%s was committed later, and is taken for what was there", file)
				}
			}
		})
	}
}

// A link counts only when the commit holds the same one.
func TestUnchangedTakesALinkOnlyAsItWasCommitted(t *testing.T) {
	r := newRepository(t)
	r.write("real/run.sh", "echo real\n")
	r.write("other/run.sh", "echo real\n")
	if err := os.Symlink("real", filepath.Join(r.root, "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	r.git("add", ".")
	r.git("commit", "-q", "-m", "links")
	snapshot := head(t, r.root)
	if !unchanged(t, snapshot, filepath.Join(r.root, "linked/run.sh")) {
		t.Error("a committed link to a committed file is refused")
	}
	for name, link := range map[string][2]string{
		"to another folder with the same file": {"linked", "other"},
		"out of the repository":                {"linked", r.root + "/real"},
		"in place of a folder":                 {"real", "other"},
		"in place of the file":                 {"real/run.sh", "../other/run.sh"},
	} {
		t.Run(name, func(t *testing.T) {
			at := filepath.Join(r.root, link[0])
			if err := os.RemoveAll(at); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(link[1], at); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(r.root, link[0])
			if !strings.HasSuffix(file, ".sh") {
				file = filepath.Join(file, "run.sh")
			}
			if unchanged(t, snapshot, file) {
				t.Errorf("a link %s is taken for what was committed", name)
			}
			if err := os.Remove(at); err != nil {
				t.Fatal(err)
			}
			r.git("checkout", "-q", "HEAD", "--", ".")
		})
	}
}

// Objects are only as good as the name they are found under: one put in the
// place of another is not read as it.
func TestUnchangedChecksTheNameOfEveryObject(t *testing.T) {
	r := newRepository(t)
	r.write("run.sh", "echo good\n")
	r.git("add", ".")
	r.git("commit", "-q", "-m", "good")
	snapshot := head(t, r.root)
	object := func(name string) string {
		id := r.git("rev-parse", name)
		return filepath.Join(r.root, ".git/objects", id[:2], id[2:])
	}
	goodTree, goodCommit := object("HEAD^{tree}"), object("HEAD")
	bad := r.write("run.sh", "echo bad\n")
	r.git("commit", "-q", "-am", "bad")
	for _, swap := range [][2]string{{object("HEAD^{tree}"), goodTree}, {object("HEAD"), goodCommit}} {
		forged, err := os.ReadFile(swap[0])
		if err != nil {
			t.Fatal(err)
		}
		good, err := os.ReadFile(swap[1])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(swap[1], 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(swap[1], forged, 0o644); err != nil {
			t.Fatal(err)
		}
		if unchanged(t, snapshot, bad) {
			t.Error("an object put under the name of another is believed")
		}
		if err := os.WriteFile(swap[1], good, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.write("run.sh", "echo good\n")
	if !unchanged(t, snapshot, bad) {
		t.Error("with its own objects back, the commit is not believed")
	}
}

func TestHeadNeedsACommit(t *testing.T) {
	r := newRepository(t)
	if snapshot, err := Head(r.root); err == nil {
		t.Errorf("a repository without a commit gives %+v", snapshot)
	}
	if snapshot, err := Head(t.TempDir()); err == nil {
		t.Errorf("a folder without a repository gives %+v", snapshot)
	}
}

func FuzzApplyDelta(f *testing.F) {
	f.Add([]byte("base"), []byte{4, 4, 0x90, 4})
	f.Fuzz(func(_ *testing.T, base, delta []byte) { _, _ = applyDelta(base, delta) })
}

// A small pack can hold a long chain of large steps. Such a commit is not read,
// however little space it takes in the repository.
func TestHeadBoundsWhatACommitUnpacksTo(t *testing.T) {
	const size = 4 << 20
	for _, tc := range []struct {
		steps, deltas int // the least number of deltas that the last one needs
		read          bool
	}{{2, 1, true}, {40, 35, false}} {
		r := newRepository(t)
		r.write("run.sh", "echo good\n")
		r.git("add", ".")
		tree := r.git("write-tree")
		last, all, text := "", "", bytes.Repeat([]byte("a"), size)
		for step := range tc.steps {
			// Git keeps the largest whole and makes each from the one most like it,
			// which is the one before.
			copy(text[step<<12:], fmt.Sprintf("%0256x", step))
			last = r.gitInput(fmt.Sprintf("tree %s\nauthor a <a@example.test> 1 +0000\ncommitter a <a@example.test> 1 +0000\n\n%s\n", tree, text[:size-step]),
				"hash-object", "-t", "commit", "-w", "--stdin")
			all += last + "\n"
		}
		name := r.gitInput(all, "pack-objects", "-q", "--window=3", "--depth=500", "--threads=1", ".git/objects/pack/pack")
		r.git("prune-packed", "-q")
		r.git("reset", "-q", "--soft", last)
		_, line, _ := strings.Cut(r.git("verify-pack", "-v", ".git/objects/pack/pack-"+name+".idx"), last+" ")
		deltas := 0
		if fields := strings.Fields(line); len(fields) > 4 {
			deltas, _ = strconv.Atoi(fields[4])
		}
		if deltas < tc.deltas {
			t.Fatalf("Git made the commit from %d deltas, want %d or more: %.100s", deltas, tc.deltas, line)
		}
		if _, err := Open(head(t, r.root)); (err == nil) != tc.read {
			t.Errorf("a commit of %d bytes made from %d deltas: %v", size, deltas, err)
		}
	}
}
