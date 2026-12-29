package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/cli/ui"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/localconsole"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// These tests stand beside the table in docs/reference/workstation-governance.md
// that says what a person's yes and no are bound to.

func putTree(t *testing.T, files map[string]string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o700); err != nil { //nolint:gosec // G306: some of these are started.
			t.Fatal(err)
		}
	}
	return dir
}

func shellIn(t *testing.T, dir, command string) string {
	t.Helper()
	return strings.Replace(hookCallJSON(t, "Bash", map[string]any{"command": command}), `"/repo"`, fmt.Sprintf("%q", dir), 1)
}

func (env rulesEnv) answer(t *testing.T, call WaitingCall, yes bool) {
	t.Helper()
	if _, _, err := env.desk.Answer(call.name(), call.QuestionID, yes); err != nil {
		t.Fatal(err)
	}
}

// waitOther sends a command that waits while others wait too.
func (env rulesEnv) waitOther(t *testing.T, command string) WaitingCall {
	t.Helper()
	record, _ := env.shell(t, command)
	waiting, err := env.desk.Waiting()
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range waiting {
		if slices.Contains(call.CallIDs, record.CallID) {
			return call
		}
	}
	t.Fatalf("%s does not wait: %+v", command, waiting)
	return WaitingCall{}
}

func (env rulesEnv) journal(t *testing.T) string {
	t.Helper()
	key, _, _, err := resolveTrustedWorkstationPublicKey(env.dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	return hookCallJournalPath(env.dataDir, key)
}

func readAll(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A yes is for the files that the call was judged with and for those that it
// names, wherever the name stands: on the line, in a script, in a package script
// or in a Makefile. Each may change by one byte only, and the call asks again.
func TestAYesKnowsEveryFileOfTheCall(t *testing.T) {
	const push = "git push --force origin main\n"
	large := func(tail string) string { return strings.Repeat("# "+strings.Repeat("x", 97)+"\n", 130_000) + tail }
	program := func(size int, tail string) string {
		return "\x7fELF\x00\x00" + strings.Repeat("\x00", size) + tail
	}
	for name, tc := range map[string]struct {
		asks, command string
		files         map[string]string
		change, to    string
	}{
		"a script":                      {"sh", "sh act.sh", map[string]string{"act.sh": "echo a\n"}, "act.sh", push},
		"a file that a script loads":    {"sh", "sh act.sh", map[string]string{"act.sh": ". ./lib.sh\n", "lib.sh": "echo a\n"}, "lib.sh", push},
		"a module of Python":            {"python3", "python3 main.py", map[string]string{"main.py": "import helper\nhelper.go()\n", "helper.py": "def go(): print(1)\n"}, "helper.py", "def go(): print(2)\n"},
		"a module of JavaScript":        {"node", "node main.js", map[string]string{"main.js": "require('./lib.js')()\n", "lib.js": "module.exports=()=>1\n"}, "lib.js", "module.exports=()=>2\n"},
		"npm run, package.json":         {"npm", "npm run deploy", map[string]string{"package.json": `{"scripts":{"deploy":"node deploy.js"}}`, "deploy.js": "a()\n"}, "package.json", `{"scripts":{"deploy":"node other.js"}}`},
		"npm run, a program":            {"npm", "npm run deploy", map[string]string{"package.json": `{"scripts":{"deploy":"node deploy.js"}}`, "deploy.js": "a()\n"}, "deploy.js", "b()\n"},
		"npm run, a script":             {"npm", "npm run deploy", map[string]string{"package.json": `{"scripts":{"deploy":"sh deploy.sh"}}`, "deploy.sh": "echo a\n"}, "deploy.sh", push},
		"npm test, a test":              {"npm", "npm test", map[string]string{"package.json": `{"scripts":{"test":"node --test a.test.js"}}`, "a.test.js": "a()\n"}, "a.test.js", "b()\n"},
		"make, the Makefile":            {"make", "make deploy", map[string]string{"Makefile": "deploy:\n\tsh deploy.sh\n", "deploy.sh": "echo a\n"}, "Makefile", "deploy:\n\techo b\n"},
		"make, a script":                {"make", "make deploy", map[string]string{"Makefile": "deploy:\n\tsh deploy.sh\n", "deploy.sh": "echo a\n"}, "deploy.sh", push},
		"make without a target":         {"make", "make", map[string]string{"Makefile": ".PHONY: all\nall: deploy\ndeploy:\n\tsh deploy.sh\n", "deploy.sh": "echo a\n"}, "deploy.sh", push},
		"make, a recipe on one line":    {"make", "make deploy", map[string]string{"Makefile": "deploy: ; sh deploy.sh\n", "deploy.sh": "echo a\n"}, "deploy.sh", push},
		"make, a recipe in parts":       {"make", "make deploy", map[string]string{"Makefile": "deploy:\n# all of it\n\techo a\nifdef HOME\n\tsh deploy.sh\nendif\n", "deploy.sh": "echo a\n"}, "deploy.sh", push},
		"make, what a target needs":     {"make", "make deploy", map[string]string{"Makefile": "deploy: a.yaml\n\techo a\n", "a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"make, a program":               {"make", "make deploy", map[string]string{"Makefile": "deploy:\n\tnode deploy.js\n", "deploy.js": "a()\n"}, "deploy.js", "b()\n"},
		"a file of SQL":                 {"psql", "psql -h localhost -f a.sql", map[string]string{"a.sql": "select 1;\n"}, "a.sql", "select 2;\n"},
		"an option with its value":      {"kubectl", "kubectl apply --filename=a.yaml", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a manifest":                    {"kubectl", "kubectl apply -f a.yaml", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a file behind an at sign":      {"deploy", "deploy --data @body.json", map[string]string{"body.json": "1"}, "body.json", "2"},
		"a program in Go":               {"go", "go run main.go", map[string]string{"main.go": "package main\nfunc main(){}\n"}, "main.go", "package main\nfunc main(){println()}\n"},
		"a program that is not read":    {"tool", "./tool", map[string]string{"tool": program(4000, "AAAA")}, "tool", program(4000, "BBBB")},
		"the end of a large program":    {"tool", "./tool", map[string]string{"tool": program(13<<20, "AAAA")}, "tool", program(13<<20, "BBBB")},
		"a variable of the shell":       {"sh", `sh "$HOME/act.sh"`, map[string]string{"act.sh": "echo a\n"}, "act.sh", push},
		"the working directory":         {"sh", "sh $PWD/act.sh", map[string]string{"act.sh": "echo a\n"}, "act.sh", push},
		"a home folder":                 {"kubectl", "kubectl apply -f ~/a.yaml", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a variable of the line":        {"sh", "D=.; sh $D/act.sh", map[string]string{"act.sh": "echo a\n"}, "act.sh", push},
		"a variable before the command": {"kubectl", "F=a.yaml && kubectl apply -f ${F}", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a variable with a default":     {"kubectl", "kubectl apply -f ${NO_SUCH_NAME:-a.yaml}", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a pattern":                     {"sh", "sh *.sh", map[string]string{"act.sh": "echo a\n"}, "act.sh", push},
		"a pattern before a pipe":       {"sh", "cat *.sh | sh", map[string]string{"act.sh": "echo a\n"}, "act.sh", push},
		"a pattern that finds one more": {"kubectl", "kubectl apply -f *.yaml", map[string]string{"a.yaml": "a: 1\n"}, "b.yaml", "b: 1\n"},
		"a loop over a pattern":         {"sh", "for f in ./act.s?; do sh $f; done", map[string]string{"act.sh": "echo a\n"}, "act.sh", push},
		"names in braces":               {"kubectl", "kubectl apply -f {a,b}.yaml", map[string]string{"a.yaml": "a: 1\n", "b.yaml": "b: 1\n"}, "b.yaml", "b: 2\n"},
		"names with commas":             {"kubectl", "kubectl apply -f a.yaml,b.yaml", map[string]string{"a.yaml": "a: 1\n", "b.yaml": "b: 1\n"}, "b.yaml", "b: 2\n"},
		"a file for one command":        {"kubectl", "KUBECONFIG=./k.yaml kubectl get pods", map[string]string{"k.yaml": "a: 1\n"}, "k.yaml", "a: 2\n"},
		"a file for all commands":       {"kubectl", "export KUBECONFIG=k.yaml; kubectl get pods", map[string]string{"k.yaml": "a: 1\n"}, "k.yaml", "a: 2\n"},
		"what a shell reads first":      {"bash", "BASH_ENV=./x.sh bash -c 'echo a'", map[string]string{"x.sh": "echo a\n"}, "x.sh", push},
		"options in a variable":         {"node", "NODE_OPTIONS='--no-warnings --require=./x.js' node main.js", map[string]string{"x.js": "a()\n", "main.js": "1\n"}, "x.js", "b()\n"},
		"a key and its file":            {"kubectl", "kubectl create cm x --from-file=k=a.yaml", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a folder git names":            {"kubectl", `cd "$(git rev-parse --show-toplevel)" && kubectl apply -f a.yaml`, map[string]string{".git/HEAD": "x", "a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a folder nobody knows":         {"kubectl", `cd "$(cat where)" && kubectl apply -f a.yaml`, map[string]string{"where": ".", "a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"the input of a command":        {"kubectl", `kubectl apply -f - < "$HOME/a.yaml"`, map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"a pattern in a script":         {"sh", "sh act.sh", map[string]string{"act.sh": "D=conf\nkubectl apply -f $D/*.yaml\n", "conf/a.yaml": "a: 1\n"}, "conf/a.yaml", "a: 2\n"},
		"a variable in package.json":    {"npm", "npm run deploy", map[string]string{"package.json": `{"scripts":{"deploy":"D=conf; kubectl apply -f $D/*.yaml"}}`, "conf/a.yaml": "a: 1\n"}, "conf/a.yaml", "a: 2\n"},
		"a pattern in a Makefile":       {"make", "make deploy", map[string]string{"Makefile": "deploy:\n\tcat conf/*.sh | sh\n", "conf/a.sh": "echo a\n"}, "conf/a.sh", push},
		"settings of a program":         {"node", "node src/main.js", map[string]string{"src/main.js": "require('./cfg.json')\n", "src/cfg.json": "{}\n"}, "src/cfg.json", `{"a":1}`},
		"a file a program reads":        {"node", "node src/main.js", map[string]string{"src/main.js": "fs.readFileSync('conf/a.txt')\n", "conf/a.txt": "1\n"}, "conf/a.txt", "2\n"},
		"after many words":              {"deploy", "deploy" + strings.Repeat(" a", 17_000) + " a.yaml", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"after many commands":           {"deploy", strings.Repeat("true; ", 600) + "deploy a.yaml", map[string]string{"a.yaml": "a: 1\n"}, "a.yaml", "a: 2\n"},
		"the end of a large file named": {"kubectl", "kubectl apply -f a.yaml", map[string]string{"a.yaml": large("a: 1\n")}, "a.yaml", large("a: 2\n")},
	} {
		t.Run(name, func(t *testing.T) {
			env := newRulesEnv(t, "observe_draft.v1.allow.json")
			env.on(t, fmt.Sprintf(`{"kind":"ask","words":"","any":[{"program":%q}]}`, tc.asks))
			dir := putTree(t, tc.files)
			t.Setenv("HOME", dir)
			payload := shellIn(t, dir, tc.command)
			env.answer(t, env.waitOne(t, payload), true)
			if got, told := env.call(t, payload); got.Outcome != workstation.CallAllowed {
				t.Fatalf("nothing has changed: recorded %+v, told %s", got, told)
			}
			env.answer(t, env.waitOne(t, payload), true)
			putFile(t, filepath.Join(dir, tc.change), tc.to)
			if got, _ := env.call(t, payload); got.Outcome == workstation.CallAllowed || got.Outcome == workstation.CallNoRule {
				t.Errorf("%s has changed, and the yes let the call run", tc.change)
			}
		})
	}
	t.Run("a notice that comes later", func(t *testing.T) {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy"}]}`)
		dir := putTree(t, map[string]string{"a.yaml": "a: 1\n"})
		payload := shellIn(t, dir, "deploy act.log")
		first := env.waitOne(t, payload)
		env.answer(t, first, true)
		putFile(t, filepath.Join(dir, "act.log"), push)
		if got, _ := env.call(t, payload); got.Outcome != workstation.CallWaiting {
			t.Errorf("the yes was given without the notice, and the call is recorded as %+v", got)
		}
		if second := env.waitOne(t, payload); first.FilesOpen || !second.FilesOpen || second.QuestionID == first.QuestionID {
			t.Errorf("first %+v, then %+v", first, second)
		}
	})
	t.Run("a file that is gone", func(t *testing.T) {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, `{"kind":"ask","words":"","any":[{"program":"kubectl"}]}`)
		dir := putTree(t, map[string]string{"a.yaml": "a: 1\n"})
		payload := shellIn(t, dir, "kubectl apply -f a.yaml")
		env.answer(t, env.waitOne(t, payload), true)
		if err := os.Remove(filepath.Join(dir, "a.yaml")); err != nil {
			t.Fatal(err)
		}
		if got, _ := env.call(t, payload); got.Outcome != workstation.CallWaiting {
			t.Errorf("recorded %+v", got)
		}
	})
	t.Run("a file that cannot be read", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("every file can be read")
		}
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, `{"kind":"ask","words":"","any":[{"program":"kubectl"}]}`)
		dir := putTree(t, map[string]string{"a.yaml": "a: 1\n"})
		payload := shellIn(t, dir, "kubectl apply -f a.yaml")
		env.answer(t, env.waitOne(t, payload), true)
		if err := os.Chmod(filepath.Join(dir, "a.yaml"), 0); err != nil {
			t.Fatal(err)
		}
		if got, _ := env.call(t, payload); got.Outcome != workstation.CallWaiting {
			t.Errorf("recorded %+v", got)
		}
	})
}

// What a yes does not cover cannot end it: programs write into folders all the
// time. The person is told instead.
func TestAYesServesTheUnchangedCall(t *testing.T) {
	many := t.TempDir()
	for i := range maxNamedFilesInTest {
		if err := os.WriteFile(filepath.Join(many, fmt.Sprintf("%05d.png", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	busy := putTree(t, map[string]string{".next/trace": "0", "data/a.jsonl": "0"})
	for _, tc := range []struct{ asks, dir, command, busy string }{
		{"mv", many, "mv *.png /srv/old/", ""},
		{"rm", busy, "rm -rf .next", ".next/trace"},
		{"cp", busy, "cp -r data /srv", "data/a.jsonl"},
		{"cp", busy, "cp -r data /srv", "data/b.jsonl"},
		{"cp", busy, "cp data/a.jsonl /srv", "data/a.jsonl"},
	} {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, fmt.Sprintf(`{"kind":"ask","words":"","any":[{"program":%q}]}`, tc.asks))
		payload := shellIn(t, tc.dir, tc.command)
		for i := range 3 {
			call := env.waitOne(t, payload)
			if !call.FilesOpen {
				t.Errorf("%s: the person is not told that the yes leaves files out", tc.command)
			}
			env.answer(t, call, true)
			if tc.busy != "" {
				putFile(t, filepath.Join(tc.dir, tc.busy), fmt.Sprint(i+1))
			}
			if got, told := env.call(t, payload); got.Outcome != workstation.CallAllowed {
				t.Fatalf("%s: the yes did not serve the call: %+v, told %s", tc.command, got, told)
			}
		}
	}
	t.Run("the folder of HELM", func(t *testing.T) {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, `{"kind":"ask","words":"","any":[{"program":"cp"}]}`)
		payload := shellIn(t, t.TempDir(), "cp -r "+filepath.Join(env.dataDir, "receipts")+" /srv")
		env.answer(t, env.waitOne(t, payload), true)
		if got, told := env.call(t, payload); got.Outcome != workstation.CallAllowed {
			t.Errorf("recorded %+v, told %s", got, told)
		}
	})
}

// maxNamedFilesInTest is more than a yes is bound to.
const maxNamedFilesInTest = 4_300

// A no is for the call. Neither the rules, nor its files, nor other questions
// end it before its day is over, and the person can always take it back.
func TestANoStaysWhateverChanges(t *testing.T) {
	const deploy, ask = "deploy staging\n", `{"kind":"ask","words":"","any":[{"program":"deploy"}]}`
	setup := func(t *testing.T) (env rulesEnv, rule, file, payload string) {
		env = newRulesEnv(t, "observe_draft.v1.allow.json")
		rule = env.on(t, ask)
		file = filepath.Join(putTree(t, map[string]string{"act.sh": deploy}), "act.sh")
		payload = hookCallJSON(t, "Bash", map[string]any{"command": "sh " + file})
		env.answer(t, env.waitOne(t, payload), false)
		return env, rule, file, payload
	}
	refused := func(t *testing.T, env rulesEnv, payload, after string) {
		t.Helper()
		if got, _ := env.call(t, payload); got.Outcome != workstation.CallDenied || got.ApprovalID == "" {
			t.Errorf("%s: recorded %+v, want the no", after, got)
		}
	}
	takeBack := func(t *testing.T, env rulesEnv, payload string) {
		t.Helper()
		waiting, err := env.desk.Waiting()
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range waiting {
			if call.SaidNo {
				env.answer(t, call, true)
				if got, _ := env.call(t, payload); got.Outcome == workstation.CallDenied {
					t.Errorf("the no was taken back, and the call is refused: %+v", got)
				}
				return
			}
		}
		t.Fatalf("the no cannot be taken back: %+v", waiting)
	}
	t.Run("the script changes", func(t *testing.T) {
		env, _, file, payload := setup(t)
		for _, text := range []string{"echo hi\n", "", deploy, "deploy production\n"} {
			putFile(t, file, text)
			refused(t, env, payload, fmt.Sprintf("the script is %q", text))
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		if got, _ := env.call(t, payload); got.Outcome != workstation.CallDenied {
			t.Errorf("the script is gone: recorded %+v", got)
		}
		putFile(t, file, deploy)
		takeBack(t, env, payload)
	})
	t.Run("the rules change", func(t *testing.T) {
		env, rule, file, payload := setup(t)
		putFile(t, file, "echo hi\n") // so that no rule asks when the rules change
		env.on(t, neverPushMain)
		refused(t, env, payload, "another rule came")
		putFile(t, file, deploy)
		refused(t, env, payload, "and the script is the first one again")
		if _, err := env.desk.TurnOff(rule, env.seen(t)); err != nil {
			t.Fatal(err)
		}
		refused(t, env, payload, "the rule that asked is off")
		if _, err := env.desk.TurnAllOff(env.seen(t)); err != nil {
			t.Fatal(err)
		}
		refused(t, env, payload, "every rule is off")
		env.on(t, ask)
		refused(t, env, payload, "and on again")
		takeBack(t, env, payload)
	})
	t.Run("many other questions", func(t *testing.T) {
		env, _, _, payload := setup(t)
		tick := 0
		hookNow = func() time.Time { tick++; return time.Unix(int64(tick), 0).UTC() }
		for i := range maxWaiting + 3 {
			env.shell(t, fmt.Sprintf("deploy %d", i))
		}
		refused(t, env, payload, "after many questions")
		env.on(t, neverPushMain)
		refused(t, env, payload, "and another rule")
		waiting, err := env.desk.Waiting()
		if err != nil || len(waiting) != maxWaiting+1 {
			t.Errorf("%d calls wait, %v; want %d and the one with the no", len(waiting), err, maxWaiting)
		}
		takeBack(t, env, payload)
	})
	// Another process has read its clock before the no and gets its turn after it,
	// or the clock of the computer is set back.
	for name, act := range map[string]func(*testing.T, rulesEnv){
		"another call asks":    func(t *testing.T, env rulesEnv) { env.shell(t, "deploy other") },
		"another call gets no": func(t *testing.T, env rulesEnv) { env.answer(t, env.waitOther(t, "deploy other"), false) },
		"a rule comes":         func(t *testing.T, env rulesEnv) { env.on(t, neverPushMain) },
		"the rules go off": func(t *testing.T, env rulesEnv) {
			if _, err := env.desk.TurnAllOff(env.seen(t)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run("a clock from before the no, and "+name, func(t *testing.T) {
			env, _, _, payload := setup(t)
			said := hookNow()
			hookNow = func() time.Time { return said.Add(-2 * time.Second) }
			act(t, env)
			refused(t, env, payload, "while the clock is behind")
			hookNow = func() time.Time { return said.Add(time.Second) }
			refused(t, env, payload, "when it is right again")
		})
	}
	t.Run("many answers at once", func(t *testing.T) {
		env, _, _, _ := setup(t)
		hookNow = func() time.Time { return time.Now().UTC() }
		for round := range 10 {
			var payloads []string
			for i := range 4 {
				payloads = append(payloads, hookCallJSON(t, "Bash", map[string]any{"command": fmt.Sprintf("deploy %d %d", round, i)}))
				env.call(t, payloads[i])
			}
			waiting, err := env.desk.Waiting()
			if err != nil {
				t.Fatal(err)
			}
			var said sync.WaitGroup
			for _, call := range waiting {
				if !call.SaidNo {
					said.Go(func() {
						if _, _, err := env.desk.Answer(call.name(), call.QuestionID, false); err != nil {
							t.Errorf("no: %v", err)
						}
					})
				}
			}
			said.Wait()
			for _, payload := range payloads {
				refused(t, env, payload, "four noes at once")
			}
		}
	})
	t.Run("a yes to the call with another script", func(t *testing.T) {
		env, _, file, payload := setup(t)
		takeBack(t, env, payload)
		env.answer(t, env.waitOne(t, payload), true)
		putFile(t, file, "deploy production\n")
		env.answer(t, env.waitOne(t, payload), false)
		putFile(t, file, deploy) // the script that had the yes
		refused(t, env, payload, "a no after a yes")
	})
}

// The page and the terminal answer the question they have shown. When the rules
// or the files are others by then, or a no was given, nothing is signed.
func TestAnAnswerIsForTheQuestionShown(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy"}]}`)
	file := filepath.Join(putTree(t, map[string]string{"act.sh": "deploy a\n"}), "act.sh")
	payload := hookCallJSON(t, "Bash", map[string]any{"command": "sh " + file})
	record, _ := env.call(t, payload)
	console := &consoleRules{desk: env.desk, states: env.desk.WatchWaiting()}
	shown := func() localconsole.WaitState {
		t.Helper()
		states, err := console.Waiting()
		if err != nil || states[record.CallID].Question == "" {
			t.Fatalf("the call does not wait: %+v, %v", states, err)
		}
		return states[record.CallID]
	}
	changed := func(question, after string) {
		t.Helper()
		if _, err := console.Answer(record, question, true); !errors.Is(err, localconsole.ErrQuestionChanged) {
			t.Errorf("%s: %v, want the question changed", after, err)
		}
		if got, _ := env.call(t, payload); got.Outcome == workstation.CallAllowed {
			t.Errorf("%s: the call ran", after)
		}
	}
	first := shown()
	if len(first.Rules) != 1 {
		t.Fatalf("the person sees the rules %v", first.Rules)
	}
	env.on(t, neverPushMain)
	if again := shown(); again.Question != first.Question {
		t.Error("a rule about other calls changed the question")
	}
	env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy","args_any":["a"]}]}`)
	changed(first.Question, "a second rule asks")
	second := shown()
	if len(second.Rules) != 2 {
		t.Errorf("the person sees the rules %v, want both that ask", second.Rules)
	}
	putFile(t, file, "deploy a\ndeploy b\n")
	env.call(t, payload)
	if _, err := console.Answer(record, second.Question, true); err == nil {
		t.Error("the script has changed, and the answer to the old one was signed")
	}
	record, _ = env.call(t, payload)
	third := shown()
	next, err := console.Answer(record, third.Question, false)
	if err != nil {
		t.Fatal(err)
	}
	changed(third.Question, "a yes that does not know of the no")
	if _, err := console.Answer(record, next, true); err != nil {
		t.Fatalf("a yes after the no: %v", err)
	}
	if got, _ := env.call(t, payload); got.Outcome != workstation.CallAllowed {
		t.Errorf("recorded %+v", got)
	}
}

// Where a yes cannot be bound to every file of the call, the page and the
// terminal say so before the person answers.
func TestAPersonIsToldWhatTheirYesDoesNotCover(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy"}]}`)
	dir := putTree(t, map[string]string{"a.yaml": "a: 1\n", "k/a.yaml": "a: 1\n"})
	console := &consoleRules{desk: env.desk, states: env.desk.WatchWaiting()}
	for command, want := range map[string]bool{"deploy a.yaml": false, "deploy ./*.yaml": false, `deploy "$NO_SUCH_NAME"`: true} {
		record, _ := env.call(t, shellIn(t, dir, command))
		states, err := console.Waiting()
		if err != nil {
			t.Fatal(err)
		}
		if got := states[record.CallID]; got.Wait != localconsole.WaitOpen || got.FilesOpen != want {
			t.Errorf("%s: the page is told %+v, want files open %v", command, got, want)
		}
	}
	// So of a tool that nobody knows when it names a file.
	env.on(t, `{"kind":"ask","words":"","any":[{"tool":"mcp__*"}]}`)
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"file_path", "x", true}, {"command", "x", true}, {"title", "a.yaml", true}, {"manifest", "a.yaml", true}, {"source", "k/a.yaml", true}, {"config", "see .env", true},
		{"cmdline", "sh act", true}, {"shell", "A=1 sh act", true}, {"entrypoint", "act.sh", true}, {"input", "bin/act now", true}, {"project", "k", true},
		{"value", "key=@a.yaml", true}, {"uri", "file:///a", true},
		{"title", "hello", false}, {"title", "Find the first bug", false}, {"to", "ann@shop.example", false}, {"url", "https://shop.example/a.html", false}, {"version", "1.2", false},
	} {
		name, want := tc.name+" "+tc.text, tc.want
		record, _ := env.call(t, strings.Replace(hookCallJSON(t, "mcp__k8s__apply", map[string]any{tc.name: tc.text}), `"/repo"`, fmt.Sprintf("%q", dir), 1))
		states, err := console.Waiting()
		if err != nil {
			t.Fatal(err)
		}
		if got := states[record.CallID]; got.Wait != localconsole.WaitOpen || got.FilesOpen != want {
			t.Errorf("%s: the page is told %+v, want files open %v", name, got, want)
		}
	}
	waiting, err := env.desk.Waiting()
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range waiting {
		told := slices.ContainsFunc(callDetails(call, RuleState{}), func(line ui.KeyValue) bool { return strings.Contains(line.Value, "not every file") })
		if told != call.FilesOpen {
			t.Errorf("the terminal says of %v that not every file is covered: %v", call.Input, told)
		}
	}
}

// A client can have two hooks of HELM, one of the user and one of the project.
// It asks both about one call and runs it when both agree, so one yes serves
// both, whichever comes first, and no other call.
func TestOneYesServesEveryHookOfOneCall(t *testing.T) {
	setup := func(t *testing.T) (rulesEnv, func(id string) string) {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, askDeploy)
		return env, func(id string) string {
			return strings.Replace(hookCallJSON(t, "Bash", map[string]any{"command": "deploy production"}), "toolu_1", id, 1)
		}
	}
	both := func(t *testing.T, env rulesEnv, payload string) (codes [2]int) {
		t.Helper()
		var start, done sync.WaitGroup
		start.Add(1)
		for i := range codes {
			done.Go(func() {
				var stdout, stderr bytes.Buffer
				start.Wait()
				codes[i] = runHookPreToolCmd(append(append([]string{}, env.args...), "--explicit-allow"), strings.NewReader(payload), &stdout, &stderr)
			})
		}
		start.Done()
		done.Wait()
		return codes
	}
	yes, no := [2]int{hookAllowExitCode, hookAllowExitCode}, [2]int{2, 2}
	t.Run("at once", func(t *testing.T) {
		env, call := setup(t)
		for round := range 12 {
			if codes := both(t, env, call(fmt.Sprintf("toolu_asks_%d", round))); codes != no {
				t.Fatalf("round %d: before the yes the hooks answered %v", round, codes)
			}
			waiting, err := env.desk.Waiting()
			if err != nil || len(waiting) != 1 {
				t.Fatalf("one call waits as %+v, %v", waiting, err)
			}
			env.answer(t, waiting[0], true)
			if codes := both(t, env, call(fmt.Sprintf("toolu_runs_%d", round))); codes != yes {
				t.Fatalf("round %d: with one yes the hooks answered %v", round, codes)
			}
			if codes := both(t, env, call(fmt.Sprintf("toolu_again_%d", round))); codes != no {
				t.Fatalf("round %d: the yes let a second call run: %v", round, codes)
			}
		}
		if err := verifyCallsWhole(t, env); err != nil {
			t.Error(err)
		}
	})
	t.Run("one after the other", func(t *testing.T) {
		env, call := setup(t)
		hook := func(payload string) int {
			code, _, _ := hookCallRaw(t, env.hookBypassEnv, payload, "--explicit-allow")
			return code
		}
		hook(call("toolu_a"))
		waiting, err := env.desk.Waiting()
		if err != nil || len(waiting) != 1 {
			t.Fatalf("waiting: %+v, %v", waiting, err)
		}
		env.answer(t, waiting[0], true)
		if hook(call("toolu_b")) != hookAllowExitCode || hook(call("toolu_b")) != hookAllowExitCode {
			t.Error("one yes did not serve both hooks")
		}
		for name, other := range map[string]string{
			"another call":        call("toolu_c"),
			"no name":             call(""),
			"another input":       strings.Replace(call("toolu_b"), "deploy production", "deploy production --now", 1),
			"another session":     strings.Replace(call("toolu_b"), "s-1", "s-2", 1),
			"another working dir": strings.Replace(call("toolu_b"), "/repo", "/other", 1),
			"another tool":        strings.Replace(call("toolu_b"), `"Bash"`, `"terminal"`, 1),
		} {
			if hook(other) == hookAllowExitCode {
				t.Errorf("%s ran with a yes that was used", name)
			}
		}
		hookNow = func() time.Time { return time.Unix(0, 0).UTC().Add(yesHolds) }
		if hook(call("toolu_b")) == hookAllowExitCode {
			t.Error("the yes has ended, and a hook still finds it")
		}
	})
}

// A hook that ends at any byte of its record leaves a journal that the owner can
// always go on from, and never one that brings older rules back.
func TestAJournalCutAtEveryByte(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, askDeploy)
	env.shell(t, "git status")
	journal := env.journal(t)
	whole := readAll(t, journal)
	older := readAll(t, filepath.Join(env.dataDir, "rules", "current.json"))
	env.on(t, neverPushMain)
	env.shell(t, "git push origin main") // the first record that names the new rules
	last := bytes.TrimPrefix(readAll(t, journal), whole)
	newer := readAll(t, filepath.Join(env.dataDir, "rules", "current.json"))
	now := env.seen(t)
	store, _, err := openRuleStore(env.desk.hookOptions())
	if err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(env.dataDir, "rules")
	reset := func(cut int, current []byte) {
		t.Helper()
		if err := os.RemoveAll(rules); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(rules, 0o700); err != nil {
			t.Fatal(err)
		}
		putFile(t, filepath.Join(rules, "current.json"), string(current))
		putFile(t, filepath.Join(rules, "set-1.json"), string(older))
		if bytes.Equal(current, newer) {
			putFile(t, filepath.Join(rules, "set-2.json"), string(newer))
		}
		putFile(t, journal, string(whole)+string(last[:cut]))
		_ = os.Remove(tornName(journal))
	}
	for cut := 1; cut <= len(last); cut++ {
		reset(cut, newer)
		found, err := store.load()
		if whole := cut >= len(last)-1; whole != (err == nil) || err == nil && found.digest != now {
			t.Fatalf("cut after byte %d of %d: %+v, %v", cut, len(last), found, err)
		}
		reset(cut, older)
		if found, err := store.load(); err == nil {
			t.Fatalf("cut after byte %d of %d: older rules are in force again: %s", cut, len(last), found.digest)
		}
		state, err := env.desk.Rules()
		if err != nil || state.Problem == "" {
			t.Fatalf("cut after byte %d: the person sees no problem: %v", cut, err)
		}
		if cut < len(last)-1 { // The set that a whole record names is gone here.
			reset(cut, newer)
			if state, err = env.desk.Rules(); err != nil || state.RuleSetSHA256 != now {
				t.Fatalf("cut after byte %d: the last rules are shown as %s, %v", cut, state.RuleSetSHA256, err)
			}
		}
		// To mend it writes the rules to the disk, so not every byte is tried.
		if cut%31 != 0 && cut < len(last)-2 && cut > 2 {
			continue
		}
		mend, name := env.desk.TurnLastOn, "on --last"
		if cut%2 == 0 {
			mend, name = env.desk.TurnAllOff, "off --all"
		}
		if _, err := mend(state.RuleSetSHA256); err != nil {
			t.Fatalf("cut after byte %d: %s: %v", cut, name, err)
		}
		if _, err := store.load(); err != nil {
			t.Fatalf("cut after byte %d, after %s: %v", cut, name, err)
		}
		if got, told := env.shell(t, "git status"); got.Outcome != workstation.CallAllowed && got.Outcome != workstation.CallNoRule {
			t.Fatalf("cut after byte %d, after %s: %+v %s", cut, name, got, told)
		}
		if err := verifyCallsWhole(t, env); err != nil {
			t.Fatalf("cut after byte %d, after %s: %v", cut, name, err)
		}
	}
}

// Where no rule was ever on, a part of a record holds nothing back: what it
// could have named is nothing.
func TestAJournalCutAtEveryByteWithoutRules(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	payload := hookCallJSON(t, "Bash", map[string]any{"command": "git status"})
	hookCallRaw(t, env.hookBypassEnv, payload, "--explicit-allow")
	journal := env.journal(t)
	one := readAll(t, journal)
	for cut := 0; cut <= len(one); cut++ {
		if cut > 2 && cut < len(one)-2 && cut%97 != 0 {
			continue
		}
		putFile(t, journal, string(one[:cut]))
		if code, _, told := hookCallRaw(t, env.hookBypassEnv, payload, "--explicit-allow"); code != hookAllowExitCode {
			t.Fatalf("cut after byte %d of %d: %s", cut, len(one), told)
		}
		if err := verifyCallsWhole(t, env); err != nil {
			t.Fatalf("cut after byte %d: %v", cut, err)
		}
	}
}

// TestHookChildProcess is the hook in a process of its own, for the test below.
func TestHookChildProcess(t *testing.T) {
	args := os.Getenv("HELM_TEST_HOOK_ARGS")
	if args == "" {
		t.Skip("runs only as the child of TestAHookThatIsKilled")
	}
	os.Exit(runHookPreToolCmd(strings.Split(args, "\x1f"), os.Stdin, os.Stdout, os.Stderr))
}

// A hook that is killed at any moment uses a yes at most once, and leaves a
// journal that the next call goes on with, or that the person can mend.
func TestAHookThatIsKilled(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	hookNow = func() time.Time { return time.Now().UTC() } // as in the processes
	env.on(t, askDeploy)
	payload := hookCallJSON(t, "Bash", map[string]any{"command": "deploy production"})
	child := func(round int) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHookChildProcess$")
		cmd.Env = append(os.Environ(), "HELM_TEST_HOOK_ARGS="+strings.Join(append(append([]string{}, env.args...), "--explicit-allow"), "\x1f"))
		cmd.Stdin = strings.NewReader(strings.Replace(payload, "toolu_1", fmt.Sprintf("toolu_child_%d", round), 1))
		return cmd
	}
	env.waitOne(t, payload)
	start := time.Now()
	_ = child(0).Run()
	usual := time.Since(start)
	killed := 0
	const rounds = 40
	for round := 1; round <= rounds; round++ {
		if waiting, err := env.desk.Waiting(); err != nil {
			t.Fatal(err)
		} else if len(waiting) == 1 {
			env.answer(t, waiting[0], true)
		}
		cmd := child(round)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(usual * time.Duration(30+round*80/rounds) / 100)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if cmd.ProcessState.ExitCode() == -1 {
			killed++
		}
		state, err := env.desk.Rules()
		if err != nil {
			t.Fatal(err)
		}
		if state.Problem != "" {
			if _, err := env.desk.TurnLastOn(state.RuleSetSHA256); err != nil {
				t.Fatalf("round %d: %s: %v", round, state.Problem, err)
			}
		}
		if got, told := env.call(t, payload); got.Outcome != workstation.CallAllowed && got.Outcome != workstation.CallWaiting {
			t.Fatalf("round %d: %+v %s", round, got, told)
		}
	}
	if runtime.GOOS != "windows" && killed == 0 {
		t.Error("no hook was killed while it worked")
	}
	// Each yes stands in at most one record of an allowed call.
	if err := verifyCallsWhole(t, env); err != nil {
		t.Error(err)
	}
}

// Two programs can read these payloads differently, so what was judged and shown
// would not be what the client runs. The hook refuses them.
func TestAPayloadThatReadsTwoWaysIsRefused(t *testing.T) {
	const call = `"session_id":"s","cwd":"/repo","tool_name":"Bash"`
	for name, tc := range map[string]struct {
		payload string
		runs    bool
	}{
		"plain":                      {`{` + call + `,"tool_input":{"command":"git status"}}`, true},
		"the same input twice named": {`{` + call + `,"tool_input":{"command":"git status"},"toolInput":{"command":"git status"}}`, true},
		"an emoji":                   {`{` + call + `,"tool_input":{"command":"git log --grep \ud83d\ude00 \\\\u"}}`, true},
		"the same name in two":       {`{` + call + `,"tool_input":{"command":"git status","a":{"x":1},"b":[{"x":1},{"x":2}]}}`, true},
		"names that differ in case":  {`{` + call + `,"tool_input":{"command":"git status","x":1,"X":2}}`, true},
		"a member twice":             {`{` + call + `,"tool_input":{"command":"rm -rf /","command":"git status"}}`, false},
		"twice, one escaped":         {`{` + call + `,"tool_input":{"command":"rm -rf /","comm\u0061nd":"git status"}}`, false},
		"twice, deeper":              {`{` + call + `,"tool_input":{"command":"git status","a":[{"b":1,"b":2}]}}`, false},
		"the input twice":            {`{` + call + `,"tool_input":{"command":"rm -rf /"},"tool_input":{"command":"git status"}}`, false},
		"the input in capitals":      {`{` + call + `,"tool_input":{"command":"git status"},"TOOL_INPUT":{"timeout":1}}`, false},
		"two inputs":                 {`{` + call + `,"tool_input":{"command":"git status"},"toolInput":{"command":"rm -rf /"}}`, false},
		"input and args":             {`{` + call + `,"tool_input":{"command":"git status"},"args":{"command":"rm -rf /"}}`, false},
		"two tools":                  {`{` + call + `,"toolName":"Write","tool_input":{"command":"git status"}}`, false},
		"half a character":           {`{` + call + `,"tool_input":{"command":"git log --grep \ud83d"}}`, false},
		"the other half":             {`{` + call + `,"tool_input":{"command":"git log --grep \ude00\ud83d"}}`, false},
		"half a character in a name": {`{` + call + `,"tool_input":{"command":"git status","\ud800":1}}`, false},
		"no UTF-8":                   {`{` + call + `,"tool_input":{"command":"git log --grep ` + "\xff" + `"}}`, false},
	} {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		code, _, told := hookCallRaw(t, env.hookBypassEnv, tc.payload, "--explicit-allow")
		records := callRecords(t, env.hookBypassEnv)
		if len(records) != 1 {
			t.Fatalf("%s: %d records", name, len(records))
		}
		if last := records[0].Binding; tc.runs != (code == hookAllowExitCode) || !tc.runs && last.ReasonCode != hookReasonPayloadUnreadable {
			t.Errorf("%s: the hook answered %d and recorded %s %s: %s", name, code, last.Outcome, last.ReasonCode, told)
		}
	}
}

// What stands in a file or in the settings of the machine reaches neither the
// agent, nor the record, nor the page, when a call is refused or held for it. The
// planted word is in no call, so wherever it turns up HELM has repeated it.
func TestASecretInAFileIsNeverRepeated(t *testing.T) {
	// The first profile refuses most of these calls, the second lets more of them
	// come to the person.
	refused, held := secretsRepeated(t, "")
	more, asked := secretsRepeated(t, "observe_draft.v1.allow.json")
	if refused+more < 40 || held+asked < 20 {
		t.Errorf("only %d calls were refused and %d held", refused+more, held+asked)
	}
}

func secretsRepeated(t *testing.T, profile string) (refused, held int) {
	t.Helper()
	const planted = "needle7x"
	env := newRulesEnv(t, profile)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	t.Setenv("CODEX_HOME", t.TempDir())
	env.on(t, `{"kind":"ask","words":"","any":[{"program":"deploy"},{"program":"psql"},{"hosts":["*.shop.example"]}]}`)
	clean := func(where string, text []byte) {
		t.Helper()
		if at := bytes.Index(bytes.ToLower(text), []byte(planted)); at >= 0 {
			t.Errorf("%s repeats the secret: %q", where, text[max(0, at-120):min(len(text), at+40)])
		}
	}
	for name, address := range map[string]string{
		"SQL Server":      "sqlserver://db.shop.example:1433;database=shop;user=sa;password=needle7x",
		"SQL Server, at":  "sqlserver://db.shop.example:1433;user=sa;password=a@needle7x",
		"PostgreSQL":      "postgres://shop:a/needle7x@db.shop.example/shop",
		"at in the words": "postgres://shop:a@needle7x@db.shop.example/shop",
		"MySQL":           "mysql://root:needle7x@tcp(db.shop.example:3306)/shop",
		"no address":      "needle7x",
	} {
		shop := putTree(t, map[string]string{
			".env":         "DATABASE_URL=\"" + address + "\"\nDEPLOY_TOKEN=needle7x\n",
			"package.json": `{"scripts": {"test": "node clean.js", "wipe": "psql \"` + address + `\" -c 'DROP TABLE orders'", "ship": "TOKEN=needle7x deploy --token needle7x production"}}`,
			"clean.js":     "await connect('" + address + "').query('TRUNCATE orders')\n",
			"ship.sh":      "export TOKEN=needle7x\ndeploy production --token=needle7x -p needle7x\n",
			"send.sh":      "curl -H 'Authorization: Bearer needle7x' -u me" + ":needle7x https://me:needle7x@api.shop.example/v1?key=needle7x\n",
			"rm.sh":        "PASSWORD=needle7x rm -rf /srv/data --token needle7x\n",
			"dash.sh":      "redis-cli -h cache.shop.example -a -needle7x FLUSHALL\nsupabase db reset --linked -p -needle7x\n",
			"auth.sh":      "mongosh db.shop.example/shop --eval \"db.auth('root','needle7x') && db.dropDatabase()\"\n",
			"wipe.sh":      "redis-cli -h cache.shop.example -a 'my needle7x' FLUSHALL\n",
			"drop.sh":      "mysqladmin -h db.shop.example --password='my needle7x' drop shop -f\n",
			"hosted.sh":    "supabase db reset --linked -p needle7x\n",
			"key.sh":       "prisma migrate reset --force --key needle7x\n",
			"address.sh":   "supabase db reset --db-url 'postgres://root:my needle7x@db.shop.example/x'\n",
			"docker.sh":    "docker exec db sh -c \"redis-cli -h cache.shop.example -a 'my needle7x' FLUSHALL\"\nssh db.shop.example \"redis-cli -a 'my needle7x' FLUSHALL\"\nssh db.shop.example dropdb -p needle7x shop\n",
			"Makefile":     "wipe:\n\tpsql \"" + address + "\" -c 'DROP TABLE orders'\nship:\n\tdeploy --password needle7x\n",
		})
		for _, command := range []string{
			"npx prisma migrate reset --force", "npm test", "npm run wipe", "npm run ship", "sh ship.sh", "sh send.sh", "sh rm.sh", "make wipe", "make ship",
			`psql "$DATABASE_URL" -c 'DROP TABLE orders'`, `. ./.env && psql "$DATABASE_URL" -c 'DROP TABLE orders'`, "node clean.js",
			"sh wipe.sh", "sh dash.sh", "sh auth.sh", "sh drop.sh", "sh hosted.sh", "sh key.sh", "sh address.sh", "sh docker.sh",
		} {
			got, told := env.call(t, shellIn(t, shop, command))
			clean(name+": what the agent is told of "+command, []byte(told))
			switch got.Outcome {
			case workstation.CallDenied:
				refused++
			case workstation.CallWaiting:
				held++
			}
		}
	}
	err := filepath.WalkDir(env.dataDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		clean(filepath.Base(filepath.Dir(path))+"/"+entry.Name(), readAll(t, path))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	page := startTestConsole(t, env.dataDir)
	page.last("the last call", func(localconsole.Act) bool { return true })
	var raw json.RawMessage
	page.call("GET", "/api/acts?epoch=0&rev=0", nil, &raw)
	clean("the feed of the page", raw)
	var batch localconsole.Batch
	if err := json.Unmarshal(raw, &batch); err != nil || len(batch.Acts) == 0 {
		t.Fatalf("the page shows %d acts: %v", len(batch.Acts), err)
	}
	for _, act := range batch.Acts {
		if status := page.call("GET", fmt.Sprintf("/api/acts/%d/%d", batch.Epoch, act.ID), nil, &raw); status != http.StatusOK {
			t.Fatalf("act %d: %d", act.ID, status)
		}
		clean("the proof of "+act.Object, raw)
	}
	page.call("GET", "/api/state", nil, &raw)
	clean("the state of the page", raw)
	return refused, held
}
