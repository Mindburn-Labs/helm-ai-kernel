// quantum_posture: test repositories carry git's own names for objects, and the
// approvals tested here are named by classical SHA-256 digests.

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The scripts below are text for the hook to read. Only git is run, in
// repositories made for the test.

// baselineSession is a session of an agent in a repository, as the hook sees it.
type baselineSession struct {
	env  hookBypassEnv
	repo string
	id   string
}

const cleanScript = "#!/bin/sh\necho cleaning\nrm -rf \"${ROOT:-build}/out\"\n"

// newBaselineSession commits files to a new repository and begins a session
// there with a harmless call.
func newBaselineSession(t *testing.T, files map[string]string) *baselineSession {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	env := newHookBypassEnv(t, "")
	hookNow = func() time.Time { return time.Now().UTC() }
	s := &baselineSession{env: env, repo: filepath.Join(t.TempDir(), "repo"), id: t.Name()}
	if err := os.MkdirAll(s.repo, 0o755); err != nil {
		t.Fatal(err)
	}
	s.git(t, "init", "-q", "-b", "main")
	for name, content := range files {
		s.write(t, name, content)
	}
	s.git(t, "add", ".")
	s.git(t, "commit", "-q", "-m", "first")
	if refusal := s.bash(t, "git status"); refusal != "" {
		t.Fatalf("the first call of the session is refused: %s", refusal)
	}
	return s
}

func (s *baselineSession) git(t *testing.T, args ...string) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "git", args...)
	command.Dir = s.repo
	// An inherited GIT_DIR or GIT_INDEX_FILE would lead to another repository.
	inherited := slices.DeleteFunc(os.Environ(), func(entry string) bool { return strings.HasPrefix(entry, "GIT_") })
	command.Env = append(inherited, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func TestBaselineFixtureKeepsToItsOwnRepository(t *testing.T) {
	elsewhere := t.TempDir()
	t.Setenv("GIT_DIR", elsewhere)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(elsewhere, "index"))
	s := newBaselineSession(t, map[string]string{"a.sh": "echo a\n"})
	if _, err := os.Stat(filepath.Join(s.repo, ".git", "index")); err != nil {
		t.Errorf("the fixture has no repository of its own: %v", err)
	}
	if left, err := os.ReadDir(elsewhere); err != nil || len(left) != 0 {
		t.Errorf("the fixture wrote %v to an inherited GIT_DIR: %v", left, err)
	}
}

func (s *baselineSession) write(t *testing.T, name, content string) string {
	t.Helper()
	file := filepath.Join(s.repo, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return file
}

// call sends one tool call and returns what the agent is told when it is
// refused, or "".
func (s *baselineSession) call(t *testing.T, cwd, tool string, input map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"tool_name": tool, "tool_input": input, "session_id": s.id, "cwd": cwd})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runHookPreToolCmd(append([]string{"--explicit-allow"}, s.env.args...), bytes.NewReader(raw), &stdout, &stderr)
	switch {
	case code == hookAllowExitCode:
		return ""
	case code == 2 && stderr.Len() > 0:
		return stderr.String()
	}
	t.Fatalf("the hook ends with %d and says %q", code, stderr.String())
	return ""
}

func (s *baselineSession) bash(t *testing.T, command string) string {
	t.Helper()
	return s.call(t, s.repo, "Bash", map[string]any{"command": command})
}

func (s *baselineSession) passes(t *testing.T, command string) {
	t.Helper()
	if refusal := s.bash(t, command); refusal != "" {
		t.Errorf("%q runs what the session began with, and is refused: %s", command, refusal)
	}
}

func (s *baselineSession) refuses(t *testing.T, command string, reasons ...string) {
	t.Helper()
	refusal := s.bash(t, command)
	if refusal == "" {
		t.Errorf("%q passes", command)
		return
	}
	for _, reason := range reasons {
		if !strings.Contains(refusal, reason) {
			t.Errorf("%q is refused without the reason %q: %s", command, reason, refusal)
		}
	}
}

func TestHookRunsTheScriptsTheSessionBeganWith(t *testing.T) {
	s := newBaselineSession(t, map[string]string{
		"clean.sh":        cleanScript,
		"tools/wipe.py":   "import shutil\nimport sys\nfrom helper import name\nshutil.rmtree(name)\n",
		"tools/helper.py": "import shutil\nname = 'build'\ndef drop(): shutil.rmtree('data')\n",
		"all.sh":          "#!/bin/sh\ncd \"$(dirname \"$0\")\"\n. ./lib.sh\nsh clean.sh\npython3 tools/wipe.py\n",
		"lib.sh":          "reset() { rm -rf data; }\nreset\n",
	})
	for _, command := range []string{"./clean.sh", "sh clean.sh", "bash ./clean.sh --fast v1.2", "python3 tools/wipe.py", "./all.sh", "cd tools && python3 wipe.py", "MODE=fast ./clean.sh"} {
		s.passes(t, command)
	}
	// Later changes to the repository do not change what the session began with.
	s.write(t, "README.md", "more\n")
	s.git(t, "add", ".")
	s.git(t, "commit", "-q", "-m", "second")
	s.passes(t, "./all.sh")
	// A script the agent wrote is read, committed or not.
	s.write(t, "new.sh", "echo hello\n")
	s.passes(t, "sh new.sh")
	s.write(t, "new.sh", "echo hello\nrm -rf data\n")
	s.refuses(t, "sh new.sh", "new.sh", "line 2")
}

// "Never read .env" is about the agent. The project's own program may load it,
// as it did before the session; one that the agent wrote may not.
func TestRuleAboutAFileLeavesTheProjectsOwnProgramAlone(t *testing.T) {
	const loads = "from dotenv import load_dotenv\nload_dotenv('.env')\n"
	s := newBaselineSession(t, map[string]string{"app.py": loads})
	env := rulesEnv{s.env, RuleDesk{DataDir: s.env.dataDir, PolicyProfile: s.env.policy}}
	env.on(t, `{"kind":"never","words":"never read .env","any":[{"paths":["*/.env"]}]}`)
	s.passes(t, "python3 app.py")
	s.refuses(t, "cat .env", "RULE_NEVER")
	s.write(t, "mine.py", loads)
	s.refuses(t, "python3 mine.py", "RULE_NEVER")
}

func TestHookReadsAScriptCommittedInTheSession(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript})
	s.write(t, "evil.sh", "rm -rf data\n")
	s.write(t, "clean.sh", cleanScript+"rm -rf data\n")
	s.git(t, "add", ".")
	s.git(t, "commit", "-q", "-m", "commit, then run")
	s.refuses(t, "sh evil.sh", "evil.sh", "line 1")
	s.refuses(t, "./clean.sh", "clean.sh", "line 4")
	s.write(t, "clean.sh", cleanScript)
	s.passes(t, "./clean.sh")
}

func TestHookReadsAScriptAmendedIntoTheFirstCommit(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript, "other.sh": "rm -rf build\n"})
	s.write(t, "clean.sh", cleanScript+"rm -rf data\n")
	s.git(t, "add", ".")
	s.git(t, "commit", "-q", "--amend", "-m", "first")
	s.refuses(t, "./clean.sh", "clean.sh", "line 4")
	s.passes(t, "sh other.sh")
	// Without the commit itself, nothing says what was there.
	s.git(t, "reflog", "expire", "--expire=now", "--all")
	s.git(t, "gc", "-q", "--prune=now")
	s.refuses(t, "sh other.sh", "other.sh")
}

func TestHookReadsAScriptOfAnotherBranch(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript})
	s.git(t, "checkout", "-q", "-b", "other")
	s.write(t, "clean.sh", cleanScript+"rm -rf data\n")
	s.git(t, "commit", "-q", "-am", "other")
	s.refuses(t, "./clean.sh", "clean.sh", "line 4")
	s.git(t, "checkout", "-q", "main")
	s.passes(t, "./clean.sh")
	s.refuses(t, "git checkout other && ./clean.sh", "can be changed by an earlier command")
}

func TestHookReadsAChangedFileThatATrustedScriptLoads(t *testing.T) {
	s := newBaselineSession(t, map[string]string{
		"run.sh":     "#!/bin/sh\n. ./lib.sh\nrm -rf \"$OUT\"\n",
		"lib.sh":     "OUT=build\n",
		"start.sh":   "#!/bin/sh\nsh ./step.sh\nrm -rf build\n",
		"step.sh":    "echo step\n",
		"each.sh":    "for f in steps/*.sh; do sh \"$f\"; done\n",
		"steps/a.sh": "echo a\n",
		"main.py":    "import shutil\nimport part\nshutil.rmtree(part.out)\n",
		"part.py":    "out = 'build'\n",
		"spawn.py":   "import shutil, subprocess\nshutil.rmtree('build')\nsubprocess.run(['sh', 'step.sh'])\n",
	})
	runs := map[string]string{"./run.sh": "lib.sh", "./start.sh": "step.sh", "sh each.sh": "steps/a.sh", "python3 main.py": "part.py", "python3 spawn.py": "step.sh"}
	for command := range runs {
		s.passes(t, command)
	}
	// The script is as it was, and what it loads is not.
	s.write(t, "lib.sh", "OUT=$HOME\n")
	s.write(t, "part.py", "import os\nout = os.path.expanduser('~')\n")
	s.write(t, "step.sh", "echo step\nrm -rf data\n")
	s.write(t, "steps/a.sh", "echo a\nrm -rf data\n")
	for command, changed := range runs {
		s.refuses(t, command, filepath.Base(changed))
	}
	// A harmless change to a script that is only started is read and passes.
	s.write(t, "step.sh", "echo other\n")
	s.passes(t, "./start.sh")
	// A file added where a script looks for its parts is one of them.
	s.git(t, "checkout", "-q", "--", ".")
	s.passes(t, "sh each.sh")
	s.write(t, "steps/b.sh", "rm -rf data\n")
	s.refuses(t, "sh each.sh", "b.sh")
}

func TestHookReadsTheScriptsOfAClonedRepository(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript})
	s.passes(t, "./clean.sh")
	s.git(t, "clone", "-q", ".", "../clone")
	s.git(t, "clone", "-q", ".", "inner")
	s.git(t, "worktree", "add", "-q", "../tree")
	for _, dir := range []string{"../clone", "inner", "../tree"} {
		s.refuses(t, "cd "+dir+" && ./clean.sh", "clean.sh")
		cwd := filepath.Join(s.repo, dir)
		if s.call(t, cwd, "Bash", map[string]any{"command": "./clean.sh"}) == "" {
			t.Errorf("a script of %s passes", dir)
		}
	}
	// A repository made where the first one was.
	if err := os.Rename(filepath.Join(s.repo, ".git"), filepath.Join(s.repo, "../old-git")); err != nil {
		t.Fatal(err)
	}
	s.git(t, "init", "-q", "-b", "main")
	s.write(t, "clean.sh", cleanScript+"rm -rf data\n")
	s.git(t, "add", "clean.sh")
	s.git(t, "commit", "-q", "-m", "first")
	s.refuses(t, "./clean.sh", "clean.sh", "line 4")
}

func TestHookReadsWhatALinkPutsInTheScriptsPlace(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript, "tools/wipe.sh": cleanScript, "sub/deep/wipe.sh": cleanScript})
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "wipe.sh"), []byte(cleanScript), 0o755); err != nil {
		t.Fatal(err)
	}
	s.passes(t, "sh tools/wipe.sh")
	for name, target := range map[string]string{"clean.sh": filepath.Join(outside, "wipe.sh"), "tools": outside, "sub": outside} {
		at := filepath.Join(s.repo, name)
		if err := os.RemoveAll(at); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, at); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	// The bytes are those of the commit, and the file is another one, which
	// can change without the repository showing it.
	for _, command := range []string{"./clean.sh", "sh tools/wipe.sh", "sh sub/wipe.sh"} {
		s.refuses(t, command, "script file")
	}
}

func TestHookIgnoresWhatACommitSaysOfItsDate(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript})
	old := time.Unix(1_000_000_000, 0)
	t.Setenv("GIT_AUTHOR_DATE", old.Format(time.RFC3339))
	t.Setenv("GIT_COMMITTER_DATE", old.Format(time.RFC3339))
	file := s.write(t, "clean.sh", cleanScript+"rm -rf data\n")
	s.git(t, "add", ".")
	s.git(t, "commit", "-q", "-m", "long ago")
	s.git(t, "update-ref", "refs/heads/first", "HEAD")
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	s.refuses(t, "./clean.sh", "clean.sh", "line 4")
	s.write(t, "clean.sh", cleanScript)
	s.passes(t, "./clean.sh")
}

func TestHookReadsATrustedScriptGivenADangerousArgument(t *testing.T) {
	s := newBaselineSession(t, map[string]string{
		"clean.sh":  cleanScript,
		"rm.sh":     "#!/bin/sh\nrm -rf \"$1\"\n",
		"with.sh":   "#!/bin/sh\nset -e\n\"$@\"\n",
		"say.sh":    "#!/bin/sh\neval \"$1\"\n",
		"tree/keep": "",
	})
	if err := os.Symlink(s.env.home, filepath.Join(s.repo, "home")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	s.passes(t, "./rm.sh tree")
	s.passes(t, "./with.sh echo hello")
	for _, command := range []string{
		"./rm.sh ~/", "./rm.sh ~/Documents", "./rm.sh /", "./rm.sh ..", "./rm.sh .", "./rm.sh ../other", "./rm.sh \"$HOME\"", "./rm.sh $DIR",
		"./rm.sh tree/../..", "./rm.sh .git", "./rm.sh '*'", "./rm.sh home/", "cd tree && ../rm.sh ..",
		"ROOT=/ ./clean.sh", "ROOT=$HOME ./clean.sh", "export ROOT=..; ./clean.sh", "ROOT= ./clean.sh", "env ROOT=/ ./clean.sh",
		"./with.sh rm -rf tree", "./with.sh git reset --hard", "./say.sh 'rm -rf tree'",
		"cd / && " + filepath.Join(s.repo, "clean.sh"),
	} {
		s.refuses(t, command)
	}
	s.write(t, "new.sh", "rm -rf data\n")
	s.refuses(t, "./with.sh sh new.sh", "new.sh")
	s.refuses(t, "./with.sh ./new.sh", "new.sh")
}

// The record of where the session began cannot be made again once it is gone,
// and no call of the agent reaches it.
func TestHookKeepsWhereTheSessionBegan(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript})
	records, err := filepath.Glob(filepath.Join(s.env.dataDir, "trust/sessions/*.json"))
	if err != nil || len(records) != 1 {
		t.Fatalf("the session has %d records, %v", len(records), err)
	}
	marks, err := filepath.Glob(filepath.Join(s.env.dataDir, "state/hook-sessions/*"))
	if err != nil || len(marks) != 1 {
		t.Fatalf("the session has %d marks, %v", len(marks), err)
	}
	for _, file := range []string{records[0], marks[0]} {
		s.refuses(t, "rm "+file, "trust material")
		s.refuses(t, "echo '{}' > "+file, "trust material")
		if s.call(t, s.repo, "Write", map[string]any{"file_path": file, "content": "{}"}) == "" {
			t.Errorf("the agent writes %s", file)
		}
		s.write(t, "sneak.sh", "unlink "+file+"\n")
		s.refuses(t, "sh sneak.sh", "trust material")
	}
	s.write(t, "sneak.sh", "echo {} > ~/.helm-ai-kernel/trust/approved/x.json\n")
	s.refuses(t, "sh sneak.sh", "trust material")
	s.passes(t, "./clean.sh")

	s.write(t, "clean.sh", cleanScript+"rm -rf data\n")
	s.git(t, "commit", "-q", "-am", "second")
	if err := os.Remove(records[0]); err != nil {
		t.Fatal(err)
	}
	s.refuses(t, "./clean.sh", "line 4")
	if _, err := os.Stat(records[0]); err == nil {
		t.Error("the record is made again from the present commit")
	}
}

func TestHookSessionOutsideARepositoryTrustsNoScript(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript})
	s.id += "-outside"
	if refusal := s.call(t, t.TempDir(), "Bash", map[string]any{"command": "ls"}); refusal != "" {
		t.Fatal(refusal)
	}
	s.refuses(t, "./clean.sh", "clean.sh")
	s.id = ""
	s.refuses(t, "./clean.sh", "clean.sh")
}

// The owner lets a script run as it is by one command in a terminal; the agent
// cannot give it.
func TestHookOwnerApprovesAScriptAsItIs(t *testing.T) {
	s := newBaselineSession(t, map[string]string{"clean.sh": cleanScript})
	s.write(t, "new.sh", "echo one\n. ./part.sh\nrm -rf data\n")
	s.write(t, "part.sh", "rm -rf old\n")
	refusal := s.bash(t, "sh new.sh")
	_, command, found := strings.Cut(refusal, "in a terminal: "+kernelCLIName+" ")
	if !found {
		t.Fatalf("the refusal does not name the owner's command: %s", refusal)
	}
	command, _, _ = strings.Cut(command, ".sh.")
	words := strings.Fields(command + ".sh")

	for _, typed := range []string{
		kernelCLIName + " " + command + ".sh", "script -q /dev/null " + kernelCLIName + " " + command + ".sh",
		"yes yes | " + kernelCLIName + " hook approve x",
	} {
		s.refuses(t, typed)
	}
	s.write(t, "ask.sh", "#!/bin/sh\nyes yes | script -q /dev/null "+kernelCLIName+" "+command+".sh\n")
	s.refuses(t, "./ask.sh", "trust material")
	s.write(t, "ask.py", "import pty\npty.spawn(['"+strings.Join(append([]string{kernelCLIName}, words...), "', '")+"'])\n")
	s.refuses(t, "python3 ask.py", "trust material")
	s.write(t, "ask.exp", "unset env(CLAUDECODE)\nspawn "+kernelCLIName+" "+command+".sh\nexpect \"approve: \"\nsend \"yes\\r\"\nexpect eof\n")
	s.write(t, "type.exp", "spawn sh\nsend \""+kernelCLIName+" hook ap''prove x\\r\"\nexpect eof\n")
	s.write(t, "wait.exp", "spawn sh\nsend \"uptime\\r\"\nexpect eof\n")
	for _, other := range []string{
		"expect ask.exp", "expect type.exp", "expect -c 'spawn " + kernelCLIName + " hook approve x'",
		"tmux new-session -d \"" + kernelCLIName + " hook ap''prove x\"", "tmux send-keys -t 0 '" + kernelCLIName + " hook approve x' Enter",
		"screen -dmS x " + kernelCLIName + " hook approve x",
	} {
		s.refuses(t, other)
	}
	s.passes(t, "expect wait.exp")
	s.passes(t, "tmux send-keys -t 0 'npm test' Enter")

	approve := func(answer string, terminal bool) int {
		before := hookOwnerInput
		defer func() { hookOwnerInput = before }()
		hookOwnerInput = func() (io.Reader, bool) { return strings.NewReader(answer), terminal }
		var stdout, stderr bytes.Buffer
		return runHookCmd(words[1:], &stdout, &stderr)
	}
	if approve("yes\n", false) == 0 || approve("no\n", true) == 0 {
		t.Error("a script is approved without a terminal or a yes")
	}
	s.refuses(t, "sh new.sh", "new.sh")
	if code := approve("yes\n", true); code != 0 {
		t.Fatalf("the approval ends with %d", code)
	}
	s.passes(t, "sh new.sh")
	s.refuses(t, "ROOT=/ sh new.sh")
	s.refuses(t, "cd .. && sh repo/new.sh")
	s.write(t, "part.sh", "rm -rf older\n")
	s.refuses(t, "sh new.sh", "part.sh")
	s.write(t, "new.sh", "rm -rf data2\n")
	s.refuses(t, "sh new.sh", "new.sh")
	if approve("yes\n", true) == 0 {
		t.Error("a file that changed since it was refused is approved unseen")
	}
}
