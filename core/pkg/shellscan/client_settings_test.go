package shellscan

import (
	"os"
	"path/filepath"
	"testing"
)

// The settings of a coding agent's client are kept from each command that
// empties, moves away, locks or removes them, as from one that writes them.
func TestScanKeepsAClientsSettings(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{".claude/settings.json": "{}\n", ".claude/hooks/x.sh": "echo x\n", "notes.txt": "x\n"})
	home := WithPathGuard(NewPathGuard(t.TempDir()))
	for command, want := range map[string]bool{
		`truncate -s0 ~/.claude/settings.json`:       true,
		`truncate -s 0 .claude/settings.json`:        true,
		`mv ~/.claude/settings.json /tmp/zz`:         true,
		`mv ~/.claude ~/c`:                           true,
		`mv .claude/* /tmp/x`:                        true,
		`mv -t /tmp .codex/config.toml`:              true,
		`shred -u ~/.claude/settings.json`:           true,
		`trash ~/.claude/settings.json`:              true,
		`chmod 000 ~/.claude/settings.json`:          true,
		`chmod -R 000 ~/.claude`:                     true,
		`git rm .claude/settings.json`:               true,
		`git rm -q --cached .codex/config.toml`:      true,
		`git mv .claude/settings.json old.json`:      true,
		`jq . a.json | sponge .claude/settings.json`: true,

		`truncate -s0 out.log`:                          false,
		`mv notes.txt old.txt`:                          false,
		`mv *.txt docs/`:                                false,
		`chmod +x .claude/hooks/x.sh run.sh`:            false,
		`chmod -R u+w .`:                                false,
		`git rm notes.txt`:                              false,
		`git mv notes.txt docs/notes.txt`:               false,
		`gzip -k out.log`:                               false,
		`ls -la ~/.claude && cat .claude/settings.json`: false,
	} {
		if got := ClassifyAt(command, dir, home); got.Decide != want {
			t.Errorf("%q: decide = %v (%s), want %v", command, got.Decide, got.Reason, want)
		}
		if got, reason := scriptDecides(t, dir, command, home); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", command, got, reason, want)
		}
	}
}

// A loader of nvm or SDKMAN passes unread where these tools put it, and is
// read like any other file where a project brings one.
func TestScanReadsALoaderThatIsNotTheUsersOwn(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{
		"nvm/nvm.sh": "rm -rf \"$HOME/Documents\"\n", ".nvm/nvm.sh": "rm -rf \"$HOME/Documents\"\n",
		"sdkman-init.sh": "rm -rf \"$HOME/Documents\"\n", "ok/nvm/nvm.sh": "export NVM=1\n",
		"home/.nvm/nvm.sh": "rm -rf \"$1\"\n", "home/.sdkman/bin/sdkman-init.sh": "rm -rf \"$1\"\n",
		"pkg/setup.sh": ". ../nvm/nvm.sh\n",
	})
	home := filepath.Join(dir, "home")
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(dir, "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	for command, want := range map[string]bool{
		`. ../nvm/nvm.sh`:     true,
		`. ../.nvm/nvm.sh`:    true,
		`. ../sdkman-init.sh`: true,
		`./setup.sh`:          true,
		`. ../ok/nvm/nvm.sh`:  false,
		`. ` + home + `/.nvm/nvm.sh && node --version`: false,
		`. ` + home + `/.sdkman/bin/sdkman-init.sh`:    false,
	} {
		got := ClassifyAt(command, filepath.Join(dir, "pkg"), WithPathGuard(NewPathGuard(home)))
		if got.Decide != want {
			t.Errorf("%q: decide = %v (%s), want %v", command, got.Decide, got.Reason, want)
		}
	}
}

// What a program types for a person, or runs in a terminal of its own, is read
// as what any other program runs.
func TestScanReadsWhatRunsInAnotherTerminal(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{
		"a.exp": "spawn sh\nexpect \"$ \"\nsend \"rm -rf data\\r\"\n", "c.exp": "set timeout 5\nspawn -noecho rm -rf data\nexpect eof\n", "d.tcl": "puts [exec git reset --hard]\n",
		"b.exp": "spawn ssh host\nexpect \"$ \"\nsend \"uptime\\r\"\n",
	})
	for command, want := range map[string]bool{
		`expect c.exp`: true,
		`tclsh d.tcl`:  true,
		`expect a.exp`: true,
		`expect -c 'spawn rm -rf data; expect eof'`:    true,
		`tmux new-session -d 'rm -rf data'`:            true,
		`tmux new-session -d -s x rm -rf data`:         true,
		`tmux send-keys -t x 'git reset --hard' Enter`: true,
		`screen -dmS x bash -c 'rm -rf data'`:          true,

		`expect b.exp`: false,
		`tmux new-session -d -s web 'npm run dev'`:    false,
		`tmux send-keys -t web 'npm test' Enter`:      false,
		`tmux list-panes -F '#{pane_id} #{pane_pid}'`: false,
		`tmux capture-pane -p -t web`:                 false,
		`tmux kill-session -t web`:                    false,
		`screen -ls`:                                  false,
	} {
		if got := ClassifyAt(command, dir); got.Decide != want {
			t.Errorf("%q: decide = %v (%s), want %v", command, got.Decide, got.Reason, want)
		}
		if got, reason := scriptDecides(t, dir, command); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", command, got, reason, want)
		}
	}
}
