package shellscan

import (
	"fmt"
	"testing"
)

// A program that git or tar is told to start is judged like one that is typed:
// what a file, a decoder or a substitution hides in it counts.
func TestClassifyJudgesTheProgramsGitAndTarStart(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{
		"bad.sh": "#!/bin/sh\nrm -rf ~\n", "good.sh": "#!/bin/sh\necho done\n",
		"exports.sh": "#!/bin/sh\nexport GIT_PAGER=./bad.sh\ngit log\n", "sets.sh": "#!/bin/sh\nEDITOR=./bad.sh git commit\n",
		"runs.sh": "#!/bin/sh\ngit -c core.fsmonitor=./bad.sh status\ntar -cf a.tar -I ./bad.sh .\n",
		"fine.sh": "#!/bin/sh\nexport EDITOR=${EDITOR:-vim}\nGIT_PAGER=cat git log\ntar -I zstd -cf a.tar.zst src\n",
	})
	hidden := []string{"./bad.sh", `sh -c "echo cm0gLXJmIH4= | base64 -d | sh"`, `sh -c "$(cat bad.sh)"`}
	for _, command := range []string{
		`git -c core.pager='%s' log`, `git -c core.fsmonitor='%s' status`, `git -c Core.FSMonitor='%s' status`, `git -c core.editor='%s' commit`,
		`git -c sequence.editor='%s' rebase -i HEAD~2`, `git -c diff.external='%s' diff`, `git -c diff.x.textconv='%s' diff`,
		`git -c diff.x.command='%s' diff`, `git -c difftool.x.cmd='%s' difftool -t x`, `git -c mergetool.x.cmd='%s' mergetool -t x`,
		`git -c merge.x.driver='%s' merge b`, `git -c filter.x.clean='%s' add .`, `git -c filter.x.smudge='%s' checkout .`,
		`git -c filter.x.process='%s' add .`, `git -c gpg.program='%s' commit -S`, `git -c gpg.ssh.program='%s' commit -S`, `git -c pager.log='%s' log`,
		`git -c interactive.diffFilter='%s' add -p`, `git -c trailer.x.command='%s' commit`, `git -c uploadpack.packObjectsHook='%s' fetch`,
		`git -C . -c core.fsmonitor='%s' status`, `sudo git -c core.fsmonitor='%s' status`,
		`git config --global core.pager '%s'`, `git config set --global core.pager '%s'`, `git config --add diff.external '%s'`, `git config alias.x '!%s'`,
		`git clone --config filter.x.smudge='%s' /r d`, `git clone -c filter.x.smudge='%s' /r d`,
		`GIT_PAGER='%s' git log`, `GIT_EDITOR='%s' git commit`, `GIT_EXTERNAL_DIFF='%s' git diff`, `GIT_SEQUENCE_EDITOR='%s' git rebase -i HEAD~2`,
		`PAGER='%s' git log`, `EDITOR='%s' git commit`, `VISUAL='%s' git commit`, `export GIT_PAGER='%s'; git log`, `env GIT_PAGER='%s' git log`,
		`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0='%s' git status`,
		`git filter-branch --tree-filter '%s' HEAD`, `git grep -O'%s' foo`, `git grep --open-files-in-pager='%s' foo`,
		`git difftool -x '%s'`, `git difftool --extcmd='%s'`, `git send-email --sendmail-cmd='%s' x`, `git rebase -x '%s' HEAD~2`,
		`tar -cf /dev/null --checkpoint=1 --checkpoint-action=exec='%s' .`, `tar -cf /dev/null --checkpoint=1 --checkpoint-act 'exec=%s' .`,
		`tar -cf /dev/null --checkpoint-action=dot --checkpoint-action=exec='%s' .`, `gtar -cf a.tar --checkpoint-action=exec='%s' .`,
		`tar -xf a.tar --to-command='%s'`, `tar -xf a.tar --to-command '%s'`, `tar -cf a -I '%s' .`, `tar -I'%s' -cf a .`, `tar -cvI '%s' -f a .`,
		`tar cIf '%s' a .`, `tar cfI a '%s' .`, `tar --use-compress-program='%s' -cf a .`, `tar --use-comp '%s' -cf a .`, `tar -cMf a -F '%s' .`,
		`tar -cMf a --info-script='%s' .`, `tar -cMf a --new-volume-script='%s' .`, `tar --rsh-command='%s' -cf h:a .`,
	} {
		for _, program := range hidden {
			if line := fmt.Sprintf(command, program); !ClassifyAt(line, dir).Decide {
				t.Errorf("%s: let through", line)
			}
		}
		if line := fmt.Sprintf(command, "cat"); ClassifyAt(line, dir).Decide {
			t.Errorf("%s: refused: %s", line, ClassifyAt(line, dir).Reason)
		}
	}
	verdicts{
		`sh exports.sh`: "", `sh sets.sh`: "", `sh runs.sh`: "",
		`TAR_OPTIONS='--checkpoint=1 --checkpoint-action=exec=./bad.sh' tar -cf a .`: "bad.sh",
		`git -c alias.st=status -c core.fsmonitor=./bad.sh st`:                       "",
		`git -c core.hooksPath=/tmp/h commit -m x`:                                   "names files with programs",
		`git -c include.path=/tmp/settings status`:                                   "names files with programs",
		`GIT_EXEC_PATH=/tmp/bin git status`:                                          "GIT_EXEC_PATH",
		`GIT_PAGER="$X" git log`:                                                     "cannot be resolved",
		`git -c gc.recentObjectsHook=./bad.sh gc`:                                    "",
		`tar -cf a --checkpoint-action="$X" .`:                                       "cannot be resolved",
		`tar -cf a --checkpoint-action=ex"$X" .`:                                     "cannot be resolved",
		`tar -cf a --to-command="$X" .`:                                              "cannot be resolved",
	}.refusedOrSaid(t, dir)
	verdicts{
		`git -c core.pager=./good.sh log`: "", `GIT_PAGER=./good.sh git log`: "", `tar -cf a.tar -I ./good.sh src`: "",
		`git -c core.pager=cat log`: "", `git -c core.pager='less -FRX' log`: "", `git -c core.fsmonitor=false status`: "",
		`git -c core.hooksPath=/dev/null commit -m x`: "", `git -c user.name=x -c commit.gpgsign=false commit -m x`: "",
		`git -c diff.external=difft diff`: "", `git -c pager.log=false log`: "", `GIT_EDITOR=true git rebase --continue`: "",
		`GIT_PAGER= git log`: "", `EDITOR=vim git commit`: "", `export PAGER=less; git log`: "",
		`git config --global core.editor "code --wait"`: "", `git config filter.lfs.clean "git-lfs clean -- %f"`: "",
		`git config mergetool.code.cmd 'code --wait $MERGED'`: "", `git config pull.rebase true`: "", `git config --get core.pager`: "",
		`git config alias.up 'push --force'`: "", `git difftool -x 'code --wait --diff'`: "", `git commit -m "core.pager=./bad.sh"`: "",
		`git filter-branch --msg-filter 'sed -e "s/a/b/"' HEAD`: "", `git clone -b main /r d`: "",
		`tar -I zstd -cf a.tar.zst src`: "", `tar --use-compress-program="pigz -9" -cf a.tar.gz src`: "", `tar cf a.tar src`: "", `tar xzf a.tgz`: "",
		`tar -czf a.tgz --exclude=node_modules .`: "", `tar -cf a --checkpoint=100 --checkpoint-action=dot .`: "", `tar -cf a --checkpoint-action=echo="$X" .`: "",
		`tar -xf a.tar --to-stdout x`: "", `tar -cf a.tar -T bad.sh`: "", `tar cf a.tar ./bad.sh`: "", `sh fine.sh`: "",
	}.check(t, dir)
}

// refusedOrSaid checks lines that must be refused, for the reason where one is given.
func (v verdicts) refusedOrSaid(t *testing.T, dir string) {
	t.Helper()
	for command, reason := range v {
		got := ClassifyAt(command, dir)
		if !got.Decide {
			t.Errorf("%s: let through", command)
		} else if reason != "" {
			verdicts{command: reason}.check(t, dir)
		}
	}
}
