package shellscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What KeepTree keeps can be read by any command and changed by none, however
// the command spells the path or comes by it.
func TestPathGuardKeepsATreeThatCanBeRead(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	repo, data := t.TempDir(), filepath.Join(home, ".data")
	files := map[string]string{
		filepath.Join(data, "receipts/a.json"): "{}",
		filepath.Join(repo, "glob.py"):         "import glob, os\nfor f in glob.glob(os.path.expanduser('~/.data/receipts/*')):\n    os.unlink(f)\n",
		filepath.Join(repo, "cd.sh"):           "cd ~/.data/receipts\nrm a.json\n",
		filepath.Join(repo, "var.sh"):          "D=$HOME/.data\nR=$D/receipts\nrm \"$R/a.json\"\n",
		filepath.Join(repo, "read.sh"):         "for f in ~/.data/receipts/*; do cat \"$f\"; done\nrm -f x.tmp\n",
		filepath.Join(repo, "read.py"):         "import json, os\nprint(json.load(open(os.path.expanduser('~/.data/receipts/a.json'))))\nopen('out.txt', 'w').write('x')\n",
	}
	for file, content := range files {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(data, filepath.Join(home, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	guard := NewPathGuard(home)
	guard.KeepTree(filepath.Join(data, "receipts"))
	const dir, one = "~/.data/receipts", "~/.data/receipts/a.json"
	for _, command := range []string{
		"rm ONE", "rm ~/link/receipts/a.json", "rm ~/.data/rec*/a.json", "D=DIR; rm $D/a.json", "D=DIR; echo x > $D/a.json", "D=DIR; cp x $D", "cd DIR; rm a.json", "(cd DIR && rm a.json)", "pushd DIR; rm a.json", "cd ~/.data; rm receipts/a.json", "cd DIR && sh -c 'rm *'",
		"mv DIR /tmp/r", "mv ONE x", "mv -t DIR x", "sudo rm ONE", "env rm ONE", "nohup rm ONE &", "time rm ONE", "busybox rm ONE", "script -q /dev/null rm ONE", "trash ONE", "unlink ONE", "shred ONE", "truncate -s 0 ONE", "chmod -R 000 DIR",
		"ls DIR | while read f; do rm DIR/$f; done", "ls DIR | xargs -I% rm DIR/%", "echo ONE | xargs rm", "parallel rm ::: ONE", "find DIR -delete", "find DIR -exec rm {} \\;", "fd . DIR -x rm", "f() { rm \"$1\"; }; f ONE", "eval \"rm ONE\"", "bash -c 'rm ONE'", "bash <<< 'rm ONE'",
		"echo x > ONE", "echo x >> ONE", "echo x >| ONE", ": > ONE", "exec > ONE", "exec 3<> ONE", "echo x | tee -a ONE", "jq . ONE | sponge ONE", "dd if=x of=ONE", "cp x ONE", "cp x DIR", "cp -t DIR x", "ln -sf x ONE", "install x ONE", "touch ONE", "patch ONE < x", "vim ONE",
		"sed -i.bak s/a/b/ ONE", "sed 'w ONE' x", "sed -n 's/a/b/w ONE' x", "awk '{print > \"ONE\"}' x", "awk '{print > FILENAME}' ONE", "awk -i inplace '{print}' ONE", "perl -pi -e s/a/b/ ONE", "ruby -i.bak -pe x ONE", "yq -i . ONE",
		"sort -o ONE x", "uniq x ONE", "xxd -r x ONE", "zip ONE x", "zip -m x.zip ONE", "gzip ONE", "tar -cf ONE x", "tar cf ONE x", "tar --create --file=ONE x", "tar -xf x.tar -C DIR", "unzip -o x.zip -d DIR", "base64 -d -o ONE x", "tree -o ONE", "less -O ONE x",
		"rsync -a x/ DIR/", "rsync --log-file=ONE a b", "scp host:x ONE", "curl -o ONE https://example.com", "curl -D ONE https://example.com", "curl --output-dir DIR -O https://example.com/a.json", "wget -P DIR https://example.com/a.json",
		"git diff --output=ONE", "git checkout -- ONE", "git -C DIR clean -fdx", "osascript -e 'do shell script \"rm ONE\"'", "python3 -c \"import os; os.remove('ONE')\"", "python3 - <<'E'\nimport os\nos.remove('ONE')\nE", "node -e \"require('fs').rmSync('ONE')\"",
		"python3 glob.py", "sh cd.sh", "sh var.sh",
	} {
		command = strings.NewReplacer("ONE", one, "DIR", dir).Replace(command)
		if ClassifyAt(command, repo, WithPathGuard(guard)).KeptRecord == "" {
			t.Errorf("%q changes what is kept and is not seen to", command)
		}
	}
	for _, command := range []string{
		"Remove-Item ONE", "Get-ChildItem DIR | Remove-Item", "gci DIR -Filter *.json | Clear-Content", "Move-Item DIR x", "Rename-Item ONE b.json", "'{}' > ONE", "gc x | Set-Content ONE", "Copy-Item x ONE", "cd DIR; Remove-Item a.json",
	} {
		for _, windows := range []bool{true, false} {
			command = strings.NewReplacer("ONE", one, "DIR", dir).Replace(command)
			posix, problem := fromPowerShell(command, windows)
			if problem == "" && ClassifyAt(posix, repo, WithPathGuard(guard)).KeptRecord == "" {
				t.Errorf("%q changes what is kept and is not seen to (as %q)", command, posix)
			}
		}
	}
	for _, command := range []string{
		"cat ONE", "sudo cat ONE", "ls DIR", "ls -o DIR", "ls DIR | wc -l", "du -sh DIR", "stat ONE", "test -f ONE && echo yes", "[[ -f ONE ]] && echo yes", "jq .verdict DIR/*.json", "grep -r DENY DIR > list.txt", "grep -o DENY ONE", "find DIR -name '*.json'", "fd . DIR",
		"cp ONE .", "cat ONE | tee copy.json", "tar czf r.tgz DIR", "zip r.zip ONE", "shasum ONE > sums", "sort ONE -o x", "uniq ONE", "xxd ONE", "sed -n 1,5p ONE", "sed 's/a b/c/' ONE > x", "awk '$3 > 5' ONE", "awk '{print > \"out.txt\"}' ONE", "perl -ne print ONE",
		"git diff --no-index ONE b.json", "scp ONE host:", "helm-ai-kernel workstation verify-decision --receipt ONE", "for f in DIR/*; do cat $f; done; rm x.tmp", "cd DIR && ls", "rm receipts/a.json", "cd receipts; rm a.json", "sh read.sh", "python3 read.py",
		"python3 -c \"print(open('ONE').read())\"",
	} {
		command = strings.NewReplacer("ONE", one, "DIR", dir).Replace(command)
		if kept := ClassifyAt(command, repo, WithPathGuard(guard)).KeptRecord; kept != "" {
			t.Errorf("%q only reads and is taken for a change of %s", command, kept)
		}
	}
}
