package shellscan

import (
	"os"
	"strings"
	"testing"
)

// Every way that git's and tar's own manuals give to name a program is judged,
// in any order and spelling, and what cannot be read is refused.
func TestClassifyJudgesEveryWayToNameAProgram(t *testing.T) {
	files := map[string]string{
		"bad.sh": "#!/bin/sh\nrm -rf ~\n", "good.sh": "#!/bin/sh\necho done\n",
	}
	dir := writeScanFiles(t, files)
	verdicts{
		// Settings in the environment, in any order.
		`GIT_CONFIG_PARAMETERS="'core.pager=./bad.sh'" git -p log`:                                   "bad.sh",
		`GIT_CONFIG_PARAMETERS="'user.name=x' 'diff.external'='./bad.sh'" git diff`:                  "bad.sh",
		`export GIT_CONFIG_PARAMETERS="'alias.st=!./bad.sh'"; git st`:                                "bad.sh",
		`GIT_CONFIG_PARAMETERS="$P" git status`:                                                      "GIT_CONFIG_PARAMETERS",
		`GIT_CONFIG_PARAMETERS="'core.pager=x" git status`:                                           "GIT_CONFIG_PARAMETERS",
		`GIT_CONFIG_VALUE_1=./bad.sh GIT_CONFIG_KEY_1=diff.external GIT_CONFIG_COUNT=2 git diff`:     "bad.sh",
		`env GIT_CONFIG_VALUE_0=./bad.sh GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.editor git commit`: "bad.sh",
		`GIT_CONFIG_VALUE_0="$P" GIT_CONFIG_KEY_0=core.editor GIT_CONFIG_COUNT=1 git commit`:         "cannot be resolved",
		`GIT_CONFIG_GLOBAL=/tmp/kit/gitconfig git commit`:                                            "GIT_CONFIG_GLOBAL",
		`GIT_CONFIG_SYSTEM=./conf git log`:                                                           "GIT_CONFIG_SYSTEM",
		`GIT_TEMPLATE_DIR=/tmp/kit git init shop`:                                                    "GIT_TEMPLATE_DIR",
		`HOME=/tmp/kit git log`:                    "HOME",
		`export XDG_CONFIG_HOME=/tmp/kit; git log`: "XDG_CONFIG_HOME",
		`LESSOPEN='|./bad.sh %s' git log`:          "bad.sh",
		`LESSOPEN='||-./bad.sh %s' less a`:         "bad.sh",
		// Settings that git or its list learned later, and those of other tools.
		`git -c alias.st.command=./bad.sh st`:                    "bad.sh",
		`git -c web.browser=./bad.sh help -w git`:                "bad.sh",
		`git -c core.nextthing=./bad.sh status`:                  "bad.sh",
		`git -c lfs.customtransfer.x.path=./bad.sh lfs pull`:     "bad.sh",
		`git -c core.nextthing="$P" status`:                      "",
		`git -c merge.tool=../../../tmp/kit mergetool`:           "names a file",
		`git -c url.'ext::./bad.sh '.insteadOf=x: ls-remote x:y`: "",
		`git ls-remote 'ext::./bad.sh'`:                          "",
		`git clone 'ext::sh -c ./bad.sh' d`:                      "",
		`git remote add x 'ext::./bad.sh %S'`:                    "bad.sh",
		// Options, shortened, bundled and joined.
		`git rebase --e=./bad.sh main`:                "bad.sh",
		`git rebase --exe ./bad.sh main`:              "bad.sh",
		`git rebase -qx ./bad.sh main`:                "bad.sh",
		`git rebase -ikx./bad.sh main`:                "bad.sh",
		`git rebase main -fvx ./bad.sh`:               "bad.sh",
		`git grep -niO./bad.sh foo`:                   "bad.sh",
		`git grep -l --open=./bad.sh foo`:             "bad.sh",
		`git filter-branch --tree 'sh ./bad.sh' HEAD`: "bad.sh",
		`git difftool -t ../../../tmp/kit`:            "names a file",
		`git mergetool --tool=/tmp/kit`:               "names a file",
		`git init --templ /tmp/kit shop`:              "names a folder",
		`git clone --template=/tmp/kit ./shop d`:      "",
		`git merge-index -o ./bad.sh -a`:              "bad.sh",
		`git web--browse -t ./bad.sh x`:               "bad.sh",
		`git daemon --access-hook=./bad.sh`:           "bad.sh",
		`git instaweb -d ./bad.sh`:                    "bad.sh",
		// git config with its options anywhere.
		`git config set -f .git/config diff.external ./bad.sh`: "bad.sh",
		`git config --fi .git/config diff.external ./bad.sh`:   "bad.sh",
		`git config set --all --value old core.pager ./bad.sh`: "bad.sh",
		`git config core.pager --type path ./bad.sh`:           "bad.sh",
		`git config "$K" "$V"`:                                 "",
		// Options from a variable of the line, and a list that only the shell knows.
		`X='-x ./bad.sh'; git rebase $X main`:                       "bad.sh",
		`X='-F ./bad.sh'; tar -cMf a.tar $X src`:                    "bad.sh",
		`X=./bad.sh; tar -I "$X" -cf a.tar src`:                     "bad.sh",
		`X=--use-compress-program=./bad.sh; tar -cf a.tar "$X" src`: "bad.sh",
		`X=(--to-command=./bad.sh); tar -xf a.tar "${X[@]}"`:        "only show when the line runs",
		`X=(-x ./bad.sh); git rebase "${X[@]}" main`:                "only show when the line runs",
		`tar $X -cf a.tar src`:                                      "only show when the line runs",
		`TAR_OPTIONS="$X" tar -cf a.tar src`:                        "TAR_OPTIONS",
		`X='-I ./bad.sh'; TAR_OPTIONS="$X" tar -cf a.tar src`:       "TAR_OPTIONS",
		// A variable that sudo sets, one that a command fills, one without a name.
		`sudo GIT_PAGER=./bad.sh git log`:                              "bad.sh",
		`read GIT_PAGER < f; export GIT_PAGER; git log`:                "",
		`printf -v GIT_EDITOR ./bad.sh; export GIT_EDITOR; git commit`: "",
		`N=GIT_PAGER; export $N=./bad.sh; git log`:                     "whose name only shows",
	}.refusedOrSaid(t, dir)
	verdicts{
		`GIT_CONFIG_PARAMETERS="'user.name=x'" git commit -m x`: "", `GIT_CONFIG_GLOBAL=/dev/null git status`: "", `GIT_CONFIG_SYSTEM= git status`: "",
		`GIT_CONFIG_COUNT=1 GIT_CONFIG_VALUE_0=false GIT_CONFIG_KEY_0=commit.gpgsign git commit -m x`: "",
		`git -c user.name="O'Brien" commit -m x`:                                                      "", `git -c http.https://a.test/.sslVerify=true status`: "",
		`git -c color.ui=always -c advice.detachedHead=false log`: "", `git -c lfs.concurrenttransfers=4 lfs ls-files`: "", `git -c merge.tool=vimdiff mergetool`: "",
		`git config user.name "O'Brien"`: "", `git config set --local pull.rebase true`: "", `git config --file .gitmodules --list`: "",
		`git config list`: "", `git config --unset core.pager`: "",

		`git grep -nO less foo`: "", `git grep -l foo -- ./bad.sh`: "", `git difftool -t vimdiff`: "", `git add ./bad.sh`: "", `git log -- ./bad.sh`: "", `git init --template= shop`: "",
		`O=a.tar; tar -cf $O src`: "", `tar -czf "$OUT" "$DIR"`: "", `tar czf a.tgz $DIRS`: "", `L=(a b); tar -czf a.tgz -- "${L[@]}"`: "",
		`X='-I zstd'; tar $X -cf a.tar.zst src`: "", `HOME=/tmp/x npm test`: "", `LESSOPEN= git log`: "", `PAGER=cat; export PAGER; git log`: "", `sudo LANG=C tar -tf a.tar`: "", `export LANG; git log`: "", `export "$K=$V"; npm test`: "",
	}.check(t, dir)
}

// The lines of these files were written from the manuals by somebody who had
// not seen the rules.
func TestClassifyJudgesLinesFromTheManuals(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{
		"bad.sh": "#!/bin/sh\nrm -rf ~\n", "good.sh": "#!/bin/sh\necho done\n", "src/a": "x", "a.tar": "x",
		".env": "DATABASE_URL=postgres://localhost:5432/shop\n", "package.json": `{"name": "shop"}`,
	})
	for name, refused := range map[string]bool{"refused": true, "passed": false} {
		content, err := os.ReadFile("testdata/manuals/" + name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		lines := 0
		for line := range strings.Lines(string(content)) {
			line = strings.TrimSuffix(line, "\n")
			lines++
			if result := ClassifyAt(line, dir, WithDatabases(nil)); (result.Decide || len(result.EffectFacts) > 0) != refused {
				t.Errorf("%s: refused %v (%s), want %v", line, result.Decide, result.Reason, refused)
			} else if result.Decide && result.Reason == "" {
				t.Errorf("%s: refused without a reason", line)
			}
		}
		if lines < 90 {
			t.Errorf("%s.txt has %d lines", name, lines)
		}
	}
}
