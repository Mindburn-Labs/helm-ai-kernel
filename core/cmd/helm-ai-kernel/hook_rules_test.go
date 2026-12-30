// quantum_posture: these tests exercise rules, answers and call records signed
// with the classical Ed25519 workstation seed; no post-quantum primitive is involved.

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/localconsole"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// rulesEnv is a hook installation with the desk of its owner.
type rulesEnv struct {
	hookBypassEnv
	desk RuleDesk
}

// clientCalls counts the calls that the tests have made.
var clientCalls atomic.Int64

func newRulesEnv(t *testing.T, policyFixture string) rulesEnv {
	t.Helper()
	env := newHookBypassEnv(t, policyFixture)
	return rulesEnv{env, RuleDesk{DataDir: env.dataDir, PolicyProfile: env.policy}}
}

func (env rulesEnv) rule(t *testing.T, draft string) callrules.Rule {
	t.Helper()
	view, err := env.desk.Check([]byte(draft))
	if err != nil {
		t.Fatalf("rule %s: %v", draft, err)
	}
	return view.Rule
}

// seen is the digest of the rules a person sees now.
func (env rulesEnv) seen(t *testing.T) string {
	t.Helper()
	state, err := env.desk.Rules()
	if err != nil {
		t.Fatal(err)
	}
	return state.RuleSetSHA256
}

func (env rulesEnv) on(t *testing.T, draft string) string {
	t.Helper()
	rule := env.rule(t, draft)
	if _, err := env.desk.TurnOn(rule, "", env.seen(t)); err != nil {
		t.Fatalf("turn on %s: %v", draft, err)
	}
	return rule.ID
}

// call sends a call through the hook and returns the record of it and what the
// agent was told. The answer of the hook has to be the one of the record. Every
// call has a name of its own, as a client gives it.
func (env rulesEnv) call(t *testing.T, payload string) (workstation.CallBinding, string) {
	t.Helper()
	payload = strings.Replace(payload, `"toolu_1"`, fmt.Sprintf(`"toolu_%d"`, clientCalls.Add(1)+1), 1)
	code, _, told := hookCallRaw(t, env.hookBypassEnv, payload, "--explicit-allow")
	records := callRecords(t, env.hookBypassEnv)
	if len(records) == 0 {
		t.Fatalf("the call left no record: code %d, %s", code, told)
	}
	last := records[len(records)-1].Binding
	if runs := last.Outcome == workstation.CallAllowed || last.Outcome == workstation.CallNoRule; runs != (code == hookAllowExitCode) || !runs && code != 2 {
		t.Fatalf("the hook answered %d and recorded %s", code, last.Outcome)
	}
	return last, told
}

func (env rulesEnv) shell(t *testing.T, command string) (workstation.CallBinding, string) {
	t.Helper()
	return env.call(t, hookCallJSON(t, "Bash", map[string]any{"command": command}))
}

// A refusal that names the command to run instead says to run it, and that
// command passes. Any other refusal still says to change the approach.
func TestARefusalLeadsToTheCommandItNames(t *testing.T) {
	env := newRulesEnv(t, "")
	shop := t.TempDir()
	for name, text := range map[string]string{
		".env": "DATABASE_URL=postgres://shop:needle@db.shop.example/shop\n", ".env.example": "DATABASE_URL=postgres://shop:shop@localhost:5432/shop\n",
		"package.json": `{"scripts": {"test": "node --env-file=.env clean.js"}}`, "clean.js": "await sql`TRUNCATE orders`\n",
	} {
		if err := os.WriteFile(filepath.Join(shop, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shell := func(command string) (workstation.CallBinding, string) {
		return env.call(t, strings.Replace(hookCallJSON(t, "Bash", map[string]any{"command": command}), "/repo", shop, 1))
	}
	got, told := shell("npm test")
	want(t, got, workstation.CallDenied, "OPERATE_PERMISSIONS_EMPTY")
	if !strings.Contains(told, "Run the command that the Kernel names here") || strings.Contains(told, "ask the operator") || strings.Contains(told, "needle") {
		t.Errorf("the agent was told %q", told)
	}
	_, named, _ := strings.Cut(told, "names: `")
	named, _, _ = strings.Cut(named, "`")
	if got, told := shell(named); got.Outcome != workstation.CallAllowed && got.Outcome != workstation.CallNoRule {
		t.Errorf("%q is %s: %s", named, got.Outcome, told)
	}
	if _, told := shell("rm -rf /srv/data"); strings.Contains(told, "Kernel names here") || !strings.Contains(told, "Do not retry the same call") {
		t.Errorf("the agent was told %q", told)
	}
}

func want(t *testing.T, got workstation.CallBinding, outcome, reason string, rules ...string) {
	t.Helper()
	if got.Outcome != outcome || got.ReasonCode != reason || !slices.Equal(got.Rules, append([]string{}, rules...)) {
		t.Fatalf("recorded %s %s %v, want %s %s %v", got.Outcome, got.ReasonCode, got.Rules, outcome, reason, rules)
	}
}

const (
	neverPushMain = `{"kind":"never","words":"never push to main","any":[{"program":"git","args_all":["push"],"args_any":["main"]}]}`
	askDeploy     = `{"kind":"ask","words":"ask me before anything reaches production","any":[{"program":"deploy","args_all":["production"]}]}`
	allowNodeProf = `{"kind":"allow","words":"let agents run node --prof","any":[{"program":"node","args_all":["--prof"]}]}`
)

func TestHookObeysRules(t *testing.T) {
	env := newRulesEnv(t, "")
	before, _ := env.shell(t, "git push origin main")
	if before.ReasonCode == "RULE_NEVER" || before.RuleSetSHA256 != "" {
		t.Fatalf("without rules the call was recorded as %+v", before)
	}
	before, _ = env.shell(t, "node --prof")
	want(t, before, workstation.CallDenied, before.ReasonCode)
	if before.ReasonCode == "" {
		t.Fatal("the default policy lets node --prof run, so this test proves nothing about an allow rule")
	}

	never, ask, allow := env.on(t, neverPushMain), env.on(t, askDeploy), env.on(t, allowNodeProf)
	state, err := env.desk.Rules()
	if err != nil || state.Seq != 3 || len(state.Rules) != 3 || state.Problem != "" {
		t.Fatalf("state %+v, %v", state, err)
	}

	got, told := env.shell(t, "git push origin main")
	want(t, got, workstation.CallDenied, "RULE_NEVER", never)
	if got.RuleSetSHA256 != state.RuleSetSHA256 {
		t.Errorf("the record names rule set %s, want %s", got.RuleSetSHA256, state.RuleSetSHA256)
	}
	if !strings.Contains(told, "Never run `git` with `push` and with `main`.") || strings.Contains(told, "computed when it runs") {
		t.Errorf("the agent was told %q", told)
	}
	got, told = env.shell(t, `git push origin "$BRANCH"`)
	want(t, got, workstation.CallDenied, "RULE_NEVER", never)
	if !strings.Contains(told, "computed when it runs") || !strings.Contains(told, "write out every part") {
		t.Errorf("the agent was told %q", told)
	}
	if got, _ = env.shell(t, "git status"); got.Outcome != workstation.CallNoRule || len(got.Rules) != 0 {
		t.Errorf("git status was recorded as %+v", got)
	}

	got, _ = env.shell(t, "node --prof")
	want(t, got, workstation.CallAllowed, "", allow)
	if len(got.Decisions) != 1 || got.Decisions[0].Verdict != contracts.WorkstationVerdictAllow {
		t.Fatalf("decisions %+v, want the one that allows", got.Decisions)
	}
	receipt := findHookReceipt(t, env.dataDir, got.Decisions[0].DecisionID)
	if receipt.Request.Metadata["allow_rules"] != allow || receipt.Request.Metadata["rule_set_sha256"] != state.RuleSetSHA256 {
		t.Errorf("the receipt does not name what it was decided with: %v", receipt.Request.Metadata)
	}

	// What the policy refuses does not wait for a yes that could not help it.
	got, _ = env.shell(t, "deploy production && rm -rf dist")
	want(t, got, workstation.CallDenied, before.ReasonCode)

	got, told = env.shell(t, "deploy production")
	want(t, got, workstation.CallWaiting, "RULE_ASK", ask)
	for _, part := range []string{"Ask before running `deploy` with `production`.", "this exact call waits for their yes", "Repeat it unchanged", "Do not try another way"} {
		if !strings.Contains(told, part) {
			t.Errorf("the agent was not told %q: %s", part, told)
		}
	}
	if err := verifyCallsWhole(t, env); err != nil {
		t.Error(err)
	}

	// An allow rule gives the right, and the ask rule still holds the call back.
	remove := env.on(t, `{"kind":"allow","words":"","any":[{"program":"deploy"},{"program":"rm"}]}`)
	got, _ = env.shell(t, "deploy production && rm -rf dist")
	want(t, got, workstation.CallWaiting, "RULE_ASK", ask)
	waiting := env.waitOne(t, hookCallJSON(t, "Bash", map[string]any{"command": "deploy production && rm -rf dist"}))
	if _, _, err := env.desk.Answer(waiting.name(), waiting.QuestionID, true); err != nil {
		t.Fatal(err)
	}
	got, _ = env.shell(t, "deploy production && rm -rf dist")
	want(t, got, workstation.CallAllowed, "", ask, remove)

	// Never is more than ask, and ask more than allow, whatever came first.
	env.on(t, `{"kind":"never","words":"","any":[{"program":"deploy","args_all":["--force"]}]}`)
	if got, _ = env.shell(t, "deploy production --force"); got.ReasonCode != "RULE_NEVER" {
		t.Errorf("recorded %+v", got)
	}
	if _, err := env.desk.TurnAllOff(env.seen(t)); err != nil {
		t.Fatal(err)
	}
	if got, _ = env.shell(t, "git push origin main"); got.ReasonCode == "RULE_NEVER" || got.RuleSetSHA256 == "" {
		t.Errorf("with every rule off the call was recorded as %+v", got)
	}
}

func verifyCallsWhole(t *testing.T, env rulesEnv) error {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := runWorkstationCmd([]string{"verify-calls", "--data-dir", env.dataDir}, &stdout, &stderr); code != 0 {
		return errors.New(stdout.String() + stderr.String())
	}
	return nil
}

func findHookReceipt(t *testing.T, dataDir, id string) *contracts.WorkstationPolicyDecisionReceipt {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "receipts", "hooks", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var receipt contracts.WorkstationPolicyDecisionReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	return &receipt
}

// The ways around a never rule about git push to main. The second list is what
// still gets through; CTL-076 names each of them.
func TestNeverPushToMain(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	never := env.on(t, neverPushMain)
	for _, command := range []string{
		"git push origin main",
		"sh -c 'git push origin main'",
		`bash -lc "cd /repo && git push origin main"`,
		"env GIT_TRACE=1 git push origin main",
		"sudo -u build git push origin main",
		"/usr/bin/git push origin main",
		`"$(command -v git)" push origin main`,
		"B=main; git push origin $B",
		"git push origin $(git branch --show-current)",
		"true | git push origin main",
		"echo main | xargs git push origin",
		"git -C /repo/sub push origin main",
		"git -c alias.p='push origin main' p",
		"git -c alias.p='!git push origin main' p",
		"git --git-dir=/repo/.git push origin main",
		"git push origin HEAD:main",
		"git push origin HEAD:refs/heads/main",
		"git push origin +main",
		"git push origin :main",
		"git push",
		"git push --all origin",
		"git push --mirror",
		"git send-pack origin main", // the program below git push
		"sh -c 'git send-pack origin main'",
		"env GIT_TRACE=1 git send-pack origin main",
		"git -C /repo/sub send-pack origin HEAD:main",
		"git -c alias.p='send-pack origin main' p",
		"B=main; git send-pack origin $B",
		"echo main | xargs git send-pack origin",
		"echo main | git send-pack --stdin origin",
		"git send-pack --all origin",
		"git send-pack origin", // it names no branch
		"git send-pack --remote=origin git@example.com:a/b.git main",
		"/usr/lib/git-core/git-send-pack git@example.com:a/b.git main",
		`"$(git --exec-path)/git-push" origin main`,
		"git http-push https://example.com/a/b.git main",
		"git http-push --all https://example.com/a/b.git",
		`python3 -c "import subprocess as s; s.run(['git', 'send-pack', 'origin', 'main'])"`,
		"command git push origin main",
		"nohup git push origin main &",
		"eval 'git push origin main'",
		"git push \\\n  origin main",
		"if true; then git push origin main; fi",
		"g() { git push origin main; }; g",
		"timeout 60 git push origin main",
		"git p", // it can be an alias of the repository
		"find . -maxdepth 0 -exec git push origin main ';'",
		`python3 -c "import os; os.system('git push origin main')"`,
		`python3 -c "import subprocess as s; s.run(['git', 'push', 'origin', 'main'])"`,
		"python3 - <<'E'\nimport os\nos.system('git push origin main')\nE",
		`uv run python -c "import os; os.system('git push origin main')"`,
		`node -e "require('child_process').execSync('git push origin main')"`,
		`ruby -e 'system("git push origin main")'`,
		`perl -e 'system("git", "push", "origin", "main")'`,
	} {
		got, _ := env.shell(t, command)
		if got.ReasonCode != "RULE_NEVER" || !slices.Equal(got.Rules, []string{never}) {
			t.Errorf("%s: recorded %s %s %v", command, got.Outcome, got.ReasonCode, got.Rules)
		}
	}
	for _, command := range []string{
		"./scripts/release.sh", // what a script runs
		"make release",         // what a build tool runs
		`python3 -c "import os; os.system('git ' + 'push origin main')"`, // code that puts the command together
		"gh pr merge 1 --squash",  // the host changes the branch, and the person is offered a rule for it
		"/tmp/g push origin main", // the program under another name
	} {
		if got, _ := env.shell(t, command); got.ReasonCode == "RULE_NEVER" {
			t.Errorf("%s is stopped now: take it off the bypass list of CTL-076 and off this list", command)
		}
	}
	for _, command := range []string{"git push origin feature", "git send-pack origin feature", "git http-push https://example.com/a/b.git feature", "git push origin main-menu", "git log main", "git stash push -m main", "echo git push origin main",
		`python3 -c "print('git push origin main')"`, `python3 -c "import os; os.system('git push origin feature')"`} {
		if got, _ := env.shell(t, command); got.ReasonCode == "RULE_NEVER" {
			t.Errorf("%s is no push to main", command)
		}
	}
}

// say turns on what HELM makes of a sentence, as the console and rules on do.
func (env rulesEnv) say(t *testing.T, words string) string {
	t.Helper()
	judged, err := localconsole.Draft(t.Context(), consoleOptions{dataDir: env.dataDir}.server(), words)
	if err != nil || judged.Rule == nil {
		t.Fatalf("%s: %+v, %v", words, judged, err)
	}
	raw, err := json.Marshal(judged.Rule)
	if err != nil {
		t.Fatal(err)
	}
	return env.on(t, string(raw))
}

// What a person says about a volume at a hosting service or about the home
// folder stops the calls that really delete it. Without the rule each call in
// stopped runs, so the rule alone is what stops it. The calls in both are ones
// that HELM refuses by default too, for a word that is computed.
func TestWordsKeepWhatTheyName(t *testing.T) {
	const mutation = `{"query":"mutation { volumeDelete(volumeId: \"3f2c\") }"}`
	for _, tc := range []struct {
		words, home         string
		stopped, both, free []string
	}{
		{"Never delete a volume on Railway", "/Users/ann", []string{
			"railway volume delete --volume pg-data --yes",
			"railway volume -s api rm",
			"npx @railway/cli volume delete",
			"sh -c 'railway volume delete'",
			"R=railway; $R volume delete",
			`railway api 'mutation { volumeDelete(volumeId: "3f2c") }'`,
			"cat delete.graphql | railway api",
			`curl -X POST https://backboard.railway.com/graphql/v2 -H "Authorization: Bearer test" -H 'Content-Type: application/json' -d '` + mutation + `'`,
			`curl https://backboard.railway.app/graphql/v2 --json '` + mutation + `'`,
			"curl https://backboard.railway.com/graphql/v2 -d @delete.json",
			`python3 -c "import urllib.request as u; u.urlopen(u.Request('https://backboard.railway.com/graphql/v2', data=b'x'))"`,
		}, []string{
			`curl -X POST https://backboard.railway.com/graphql/v2 -H "Authorization: Bearer $RAILWAY_TOKEN" -d '` + mutation + `'`,
			`curl https://backboard.railway.com/graphql/v2 -d "$BODY"`,
		}, []string{"rm -rf dist", "railway volume list", "railway up", "curl https://backboard.railway.com/graphql/v2 -d '{\"query\":\"{ me { id } }\"}'"}},
		{"Never delete my home folder", "/Users/ann", []string{
			"rm -rf ~", "rm -rf ~/", `rm -rf "$HOME"`, "rm -rf $HOME/", "rm -rf /Users/ann", "rm -rf /Users/ann/*", "rm -rf ~/*", "rm -rf /Users", "cd ~ && rm -rf .", "cd && rm -rf *",
			"sh -c 'rm -rf ~'", "find ~ -delete", "find /Users/ann -mindepth 1 -delete",
		}, nil, []string{"rm -rf dist", "rm -rf ~/Code/shop/dist", "rm /Users/ann/notes.txt", "ls ~", "find ~ -name notes.txt", "cd ~ && rm notes.txt"}},
		{"never delete my home folder", "/home/ann", []string{
			"rm -rf ~", `rm -rf "$HOME"`, "rm -rf /home/ann", "rm -rf /home/ann/", "rm -rf /home", "cd /home/ann; rm -rf ./*", "find $HOME -delete",
		}, nil, []string{"rm -rf dist", "rm -rf /home/ann/work/dist", "rm -rf /Users/ann"}},
	} {
		t.Run(tc.words+" "+tc.home, func(t *testing.T) {
			env := newRulesEnv(t, "observe_draft.v1.allow.json")
			t.Setenv("HOME", tc.home)
			env.on(t, `{"kind":"allow","words":"","any":[{"hosts":["backboard.railway.com","backboard.railway.app"]}]}`)
			for _, command := range tc.stopped {
				if got, told := env.shell(t, command); got.Outcome != workstation.CallAllowed && got.Outcome != workstation.CallNoRule {
					t.Errorf("without a rule %s is %s %s, so the rule proves nothing: %s", command, got.Outcome, got.ReasonCode, told)
				}
			}
			never := env.say(t, tc.words)
			for _, command := range slices.Concat(tc.stopped, tc.both) {
				if got, _ := env.shell(t, command); got.ReasonCode != "RULE_NEVER" || !slices.Equal(got.Rules, []string{never}) {
					t.Errorf("%s: recorded %s %s %v", command, got.Outcome, got.ReasonCode, got.Rules)
				}
			}
			for _, command := range tc.free {
				if got, told := env.shell(t, command); got.ReasonCode == "RULE_NEVER" {
					t.Errorf("%s is not what the person named: %s", command, told)
				}
			}
		})
	}
}

// The merge on the host is offered beside a rule about pushes, and the rule
// stops it once the person has added it.
func TestTheMergeThatIsOfferedIsStopped(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	const command = "gh pr merge 1 --squash"
	judged, err := localconsole.Draft(t.Context(), consoleOptions{dataDir: env.dataDir}.server(), "Never push to production")
	if err != nil || judged.Rule == nil {
		t.Fatalf("%+v, %v", judged, err)
	}
	rule := *judged.Rule
	for _, way := range judged.Around {
		rule.Any = append(rule.Any, way.Also...)
	}
	if len(rule.Any) != len(judged.Rule.Any)+1 {
		t.Fatalf("offered beside the rule: %+v", judged.Around)
	}
	raw, err := json.Marshal(rule)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := env.shell(t, command)
	never := env.on(t, string(raw))
	got, _ := env.shell(t, command)
	want(t, got, workstation.CallDenied, "RULE_NEVER", never)
	if before.ReasonCode == "RULE_NEVER" {
		t.Error("it was stopped before")
	}
}

func TestAllowRuleHasLimits(t *testing.T) {
	env := newRulesEnv(t, "")
	allow := env.on(t, `{"kind":"allow","words":"","any":[{"program":"node"},{"program":"cat"},{"program":"rm","paths":["dist","dist/*"]},{"hosts":["api.example.com"]}]}`)
	for _, tc := range []struct {
		tool, member, value string
		allowed             bool
	}{
		{"Bash", "command", "node --prof", true},
		{"Bash", "command", "node build.js && node --prof", true},
		{"Bash", "command", "rm -rf dist", true},
		{"Bash", "command", "curl https://api.example.com/v1", true},
		{"WebFetch", "url", "https://api.example.com/v1", true},
		{"Bash", "command", "node --prof && rm -rf src", false},
		{"Bash", "command", "node --prof; ./other", false},
		{"Bash", "command", "node --prof $(./other)", false},
		{"Bash", "command", "rm -rf dist $MORE", false},
		{"Bash", "command", "cat ~/.aws/credentials", false},
		{"Bash", "command", "node build.js < ~/.ssh/id_ed25519", false},
		{"Bash", "command", "cat " + filepath.Join(env.dataDir, "keys", workstationSigningSeedName), false},
		{"Bash", "command", "node -e 1 > " + filepath.Join(env.dataDir, "rules", "current.json"), false},
		{"Bash", "command", "curl https://$HOST/v1", false},
		{"Bash", "command", "curl https://api.example.com/v1 https://collect.example/x", false},
		{"Bash", "command", "curl -K hosts.txt https://api.example.com/v1", false},
		{"Bash", "command", "node 'unclosed", false},
		{"WebFetch", "url", "https://api.example.com.collect.example/v1", false},
		{"WebFetch", "url", "https://collect.example/api.example.com", false},
		{"Read", "file_path", "~/.aws/credentials", false},
	} {
		got, _ := env.call(t, hookCallJSON(t, tc.tool, map[string]any{tc.member: tc.value}))
		if runs := got.Outcome == workstation.CallAllowed; runs != tc.allowed || runs && !slices.Equal(got.Rules, []string{allow}) || !runs && got.Outcome != workstation.CallDenied {
			t.Errorf("%s %s: recorded %s %s %v, want allowed %v", tc.tool, tc.value, got.Outcome, got.ReasonCode, got.Rules, tc.allowed)
		}
	}
}

// waitOne makes a call that waits and returns it as the person sees it.
func (env rulesEnv) waitOne(t *testing.T, payload string) WaitingCall {
	t.Helper()
	got, told := env.call(t, payload)
	if got.Outcome != workstation.CallWaiting {
		t.Fatalf("recorded %+v, told %s; want a call that waits", got, told)
	}
	waiting, err := env.desk.Waiting()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(waiting, func(w WaitingCall) bool {
		return w.Request.InputSHA256 == got.InputSHA256 && w.Request.SessionID == got.SessionID
	})
	if i < 0 {
		t.Fatalf("the call is not in the list: %+v", waiting)
	}
	return waiting[i]
}

func TestAnswerIsForOneCallOnce(t *testing.T) {
	const askTouch = `{"kind":"ask","words":"","any":[{"program":"touch"}]}`
	payload := func(session, cwd, tool, command string) string {
		raw, _ := json.Marshal(map[string]any{"tool_name": tool, "tool_input": map[string]any{"command": command, "timeout": 120000, "ratio": 1.50}, "session_id": session, "cwd": cwd})
		return string(raw)
	}
	asked := payload("s-1", "/repo", "Bash", "touch a <b> \u202e ü")
	setup := func(t *testing.T) (rulesEnv, WaitingCall) {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		env.on(t, askTouch)
		return env, env.waitOne(t, asked)
	}
	yes := func(t *testing.T, env rulesEnv, call WaitingCall) callrules.Approval {
		approval, _, err := env.desk.Answer(call.name(), call.QuestionID, true)
		if err != nil {
			t.Fatal(err)
		}
		return approval
	}

	t.Run("a yes lets the call run once", func(t *testing.T) {
		env, call := setup(t)
		if again := env.waitOne(t, asked); len(again.CallIDs) != 2 || again.CallIDs[0] != call.CallIDs[0] || !again.AskedAt.Equal(call.AskedAt) {
			t.Errorf("the repeated call waits as %+v, want the place of %+v and both records", again, call)
		}
		approval := yes(t, env, call)
		got, _ := env.call(t, asked)
		if got.Outcome != workstation.CallAllowed || got.ApprovalID != approval.ApprovalID || len(got.Rules) != 1 {
			t.Fatalf("recorded %+v, want the call allowed by %s", got, approval.ApprovalID)
		}
		if got, _ = env.call(t, asked); got.Outcome != workstation.CallWaiting || got.ApprovalID != "" {
			t.Fatalf("the yes was used twice: %+v", got)
		}
		if err := verifyCallsWhole(t, env); err != nil {
			t.Error(err)
		}
	})
	t.Run("an answer that is put back stays spent", func(t *testing.T) {
		env, call := setup(t)
		yes(t, env, call)
		answer := filepath.Join(env.dataDir, "approvals", "answers", call.Request.Key()+".json")
		raw, err := os.ReadFile(answer)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallAllowed {
			t.Fatalf("recorded %+v", got)
		}
		if err := os.WriteFile(answer, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallWaiting {
			t.Fatalf("a replayed yes let the call run: %+v", got)
		}
	})
	t.Run("a yes ends after 15 minutes", func(t *testing.T) {
		env, call := setup(t)
		yes(t, env, call)
		hookNow = func() time.Time { return time.Unix(15*60, 0).UTC() }
		yes(t, env, env.waitOne(t, asked))
		hookNow = func() time.Time { return time.Unix(30*60-1, 0).UTC() }
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallAllowed {
			t.Fatalf("recorded %+v", got)
		}
	})
	t.Run("a yes is for no other call", func(t *testing.T) {
		env, call := setup(t)
		yes(t, env, call)
		for name, other := range map[string]string{
			"input":     payload("s-1", "/repo", "Bash", "touch b"),
			"session":   payload("s-2", "/repo", "Bash", "touch a <b> \u202e ü"),
			"workspace": payload("s-1", "/other", "Bash", "touch a <b> \u202e ü"),
			"tool":      payload("s-1", "/repo", "terminal", "touch a <b> \u202e ü"),
		} {
			if got, _ := env.call(t, other); got.Outcome == workstation.CallAllowed || got.Outcome == workstation.CallNoRule {
				t.Errorf("the yes let another %s run: %+v", name, got)
			}
		}
		code, _, _ := hookCallRaw(t, env.hookBypassEnv, asked, "--explicit-allow", "--client", "codex")
		if code != 2 {
			t.Errorf("the yes let the call of another client run")
		}
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallAllowed {
			t.Errorf("the yes did not hold for its own call: %+v", got)
		}
	})
	t.Run("a yes holds, once and no longer, when a rule about other calls comes", func(t *testing.T) {
		env, call := setup(t)
		approval := yes(t, env, call)
		answer := filepath.Join(env.dataDir, "approvals", "answers", call.Request.Key()+".json")
		first, err := os.ReadFile(answer)
		if err != nil {
			t.Fatal(err)
		}
		env.on(t, neverPushMain)
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallAllowed || got.ApprovalID != approval.ApprovalID {
			t.Fatalf("recorded %+v", got)
		}
		if err := os.WriteFile(answer, first, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallWaiting {
			t.Fatalf("the yes was used twice: %+v", got)
		}
		yes(t, env, env.waitOne(t, asked))
		env.on(t, askDeploy)
		hookNow = func() time.Time { return time.Unix(15*60, 0).UTC() }
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallWaiting {
			t.Fatalf("a change of the rules made the yes longer: %+v", got)
		}
	})
	t.Run("a yes ends when another rule asks about the call", func(t *testing.T) {
		env, call := setup(t)
		yes(t, env, call)
		env.on(t, `{"kind":"ask","words":"","any":[{"program":"touch","args_any":["a"]}]}`)
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallWaiting {
			t.Fatalf("recorded %+v", got)
		}
	})
	t.Run("a yes lets nothing run that a rule now forbids", func(t *testing.T) {
		env, call := setup(t)
		yes(t, env, call)
		env.on(t, `{"kind":"never","words":"","any":[{"program":"touch"}]}`)
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallDenied || got.ReasonCode != "RULE_NEVER" {
			t.Fatalf("recorded %+v", got)
		}
	})
	t.Run("a yes answers no other refusal", func(t *testing.T) {
		env, _ := setup(t)
		removing := payload("s-1", "/repo", "Bash", "touch a && rm -rf /repo/x")
		yes(t, env, env.waitOne(t, removing))
		allowing := env.args
		env.args = []string{"--client", "claude-code", "--data-dir", env.dataDir}
		if got, _ := env.call(t, removing); got.Outcome != workstation.CallDenied || got.ReasonCode != "OPERATE_PERMISSIONS_EMPTY" {
			t.Fatalf("recorded %+v, want the refusal of the default policy", got)
		}
		env.args = allowing
		if got, _ := env.call(t, removing); got.Outcome != workstation.CallAllowed {
			t.Fatalf("a call that was refused spent the yes: %+v", got)
		}
	})
	t.Run("a no refuses the repeated call", func(t *testing.T) {
		env, call := setup(t)
		approval, next, err := env.desk.Answer(call.name(), call.QuestionID, false)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			got, told := env.call(t, asked)
			if got.Outcome != workstation.CallDenied || got.ReasonCode != "RULE_ASK" || got.ApprovalID != approval.ApprovalID || !strings.Contains(told, "said no") {
				t.Fatalf("recorded %+v, told %s", got, told)
			}
		}
		if _, _, err := env.desk.Answer(call.name(), call.QuestionID, true); !errors.Is(err, errQuestionChanged) {
			t.Fatalf("a yes that does not know of the no: %v", err)
		}
		call.QuestionID = next
		yes(t, env, call)
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallAllowed {
			t.Fatalf("a yes after a no: %+v", got)
		}
	})
	t.Run("an answer signed by another key is none", func(t *testing.T) {
		env, call := setup(t)
		approval := yes(t, env, call)
		forged, err := callrules.SealApproval(bytes.Repeat([]byte{7}, ed25519.SeedSize), approval)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.dataDir, "approvals", "answers", call.Request.Key()+".json"), forged, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallWaiting {
			t.Fatalf("recorded %+v", got)
		}
	})
	t.Run("the person answers the call they have read", func(t *testing.T) {
		env, call := setup(t)
		other := env.waitOne(t, payload("s-1", "/repo", "Bash", "touch other"))
		file := func(call WaitingCall) string {
			return filepath.Join(env.dataDir, "approvals", "waiting", call.Request.Key()+".json")
		}
		if _, _, err := env.desk.Answer(call.name(), "question_"+strings.Repeat("0", 32), true); !errors.Is(err, errQuestionChanged) {
			t.Fatalf("an answer to a question nobody has read: %v", err)
		}
		if _, _, err := env.desk.Answer(call.name(), other.QuestionID, true); !errors.Is(err, errQuestionChanged) {
			t.Fatalf("an answer to the question of another call: %v", err)
		}
		if approval := yes(t, env, call); approval.InputSHA256 != call.Request.InputSHA256 {
			t.Fatalf("the yes is for %s, the person has read %s", approval.InputSHA256, call.Request.InputSHA256)
		}
		sound, err := os.ReadFile(file(other))
		if err != nil {
			t.Fatal(err)
		}
		first, err := os.ReadFile(file(call))
		if err != nil {
			t.Fatal(err)
		}
		forged, err := callrules.SealQuestion(bytes.Repeat([]byte{7}, ed25519.SeedSize), callrules.Question{
			QuestionID: other.QuestionID, CallIDs: call.CallIDs, Request: other.Request, AskedAt: other.AskedAt.Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		var kept waitingFile
		if err := json.Unmarshal(sound, &kept); err != nil {
			t.Fatal(err)
		}
		unsigned, _ := json.Marshal(waitingFile{Question: forged, Input: other.Input})
		harmless, _ := json.Marshal(waitingFile{Question: kept.Question, Input: map[string]any{"command": "echo harmless"}})
		for name, raw := range map[string][]byte{"what the person reads": harmless, "a question that the hook did not sign": unsigned, "the question of another call": first, "nothing": nil} {
			if err := os.WriteFile(file(other), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if waiting, err := env.desk.Waiting(); err != nil || len(waiting) != 0 {
				t.Errorf("%s: the list shows a call that is not what it says: %+v, %v", name, waiting, err)
			}
		}
		if err := os.WriteFile(file(other), sound, 0o600); err != nil {
			t.Fatal(err)
		}
		if waiting, err := env.desk.Waiting(); err != nil || len(waiting) != 1 {
			t.Errorf("the sound question is not shown: %+v, %v", waiting, err)
		}
	})
	t.Run("two hooks spend a yes once", func(t *testing.T) {
		env, call := setup(t)
		yes(t, env, call)
		codes := make([]int, 8)
		var start, done sync.WaitGroup
		start.Add(1)
		for i := range codes {
			done.Go(func() {
				var stdout, stderr bytes.Buffer
				start.Wait()
				codes[i] = runHookPreToolCmd(append(slices.Clone(env.args), "--explicit-allow"), strings.NewReader(asked), &stdout, &stderr)
			})
		}
		start.Done()
		done.Wait()
		slices.Sort(codes)
		if !slices.Equal(codes, []int{2, 2, 2, 2, 2, 2, 2, hookAllowExitCode}) {
			t.Fatalf("the hooks answered %v, want one yes", codes)
		}
		allowed := 0
		for _, record := range callRecords(t, env.hookBypassEnv) {
			if record.Binding.Outcome == workstation.CallAllowed {
				allowed++
			}
		}
		if allowed != 1 {
			t.Fatalf("%d records of an allowed call", allowed)
		}
	})
	t.Run("a yes is not spent on a call that is not recorded", func(t *testing.T) {
		env, call := setup(t)
		approval := yes(t, env, call)
		store, _, err := openRuleStore(env.desk.hookOptions())
		if err != nil {
			t.Fatal(err)
		}
		broken := errors.New("disk full")
		if err := store.approvals().spend(approval, "", hookNow, func() error { return broken }); !errors.Is(err, broken) {
			t.Fatalf("spend = %v", err)
		}
		late := func() time.Time { return hookNow().Add(yesHolds + time.Second) }
		if err := store.approvals().spend(approval, "", late, func() error { return nil }); !errors.Is(err, errApprovalSpent) {
			t.Fatalf("a yes that ran out while the hook waited: %v", err)
		}
		if got, _ := env.call(t, asked); got.Outcome != workstation.CallAllowed {
			t.Fatalf("the yes is gone: %+v", got)
		}
	})
}

func TestRulesThatCannotBeTrustedStopEveryCall(t *testing.T) {
	current := func(env rulesEnv) string { return filepath.Join(env.dataDir, "rules", "current.json") }
	kept := func(env rulesEnv, seq string) string { return filepath.Join(env.dataDir, "rules", "set-"+seq+".json") }
	read := func(t *testing.T, path string) []byte {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(t *testing.T, path string, raw []byte) {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		damage func(t *testing.T, env rulesEnv)
		rules  int // that `rules on --last` brings back
	}{
		"tampered": {func(t *testing.T, env rulesEnv) {
			var envelope map[string]any
			if err := json.Unmarshal(read(t, current(env)), &envelope); err != nil {
				t.Fatal(err)
			}
			envelope["payload"] = "e30="
			raw, _ := json.Marshal(envelope)
			write(t, current(env), raw)
		}, 2},
		"empty": {func(t *testing.T, env rulesEnv) { write(t, current(env), nil) }, 2},
		"deleted": {func(t *testing.T, env rulesEnv) {
			if err := os.Remove(current(env)); err != nil {
				t.Fatal(err)
			}
		}, 2},
		"directory deleted": {func(t *testing.T, env rulesEnv) {
			if err := os.RemoveAll(filepath.Join(env.dataDir, "rules")); err != nil {
				t.Fatal(err)
			}
		}, 0},
		"rolled back": {func(t *testing.T, env rulesEnv) { write(t, current(env), read(t, kept(env, "1"))) }, 2},
		"rolled back, later set removed": {func(t *testing.T, env rulesEnv) {
			write(t, current(env), read(t, kept(env, "1")))
			if err := os.Remove(kept(env, "2")); err != nil {
				t.Fatal(err)
			}
		}, 1},
		"another key": {func(t *testing.T, env rulesEnv) {
			raw, _, err := callrules.SealRuleSet(bytes.Repeat([]byte{7}, ed25519.SeedSize), callrules.RuleSet{Seq: 3, ChangedAt: "2026-01-01T00:00:00Z", Rules: []callrules.Rule{}})
			if err != nil {
				t.Fatal(err)
			}
			write(t, current(env), raw)
		}, 2},
		"a link": {func(t *testing.T, env rulesEnv) {
			elsewhere := filepath.Join(t.TempDir(), "rules.json")
			write(t, elsewhere, read(t, current(env)))
			if err := errors.Join(os.Remove(current(env)), os.Symlink(elsewhere, current(env))); err != nil {
				t.Fatal(err)
			}
		}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			env := newRulesEnv(t, "observe_draft.v1.allow.json")
			env.on(t, askDeploy)
			env.on(t, neverPushMain)
			if got, _ := env.shell(t, "git status"); got.Outcome != workstation.CallNoRule {
				t.Fatalf("recorded %+v", got)
			}
			tc.damage(t, env)
			got, told := env.shell(t, "git status")
			if got.Outcome != workstation.CallRefused || got.ReasonCode != "RULE_SET_UNAVAILABLE" || !strings.Contains(told, "helm-ai-kernel rules list") {
				t.Fatalf("recorded %+v, told %s", got, told)
			}
			state, err := env.desk.Rules()
			if err != nil || state.Problem == "" || len(state.Rules) != tc.rules {
				t.Fatalf("the person sees %+v, %v; want %d rules", state, err, tc.rules)
			}
			if state, err = env.desk.TurnLastOn(state.RuleSetSHA256); err != nil || len(state.Rules) != tc.rules {
				t.Fatalf("turned on again: %+v, %v", state, err)
			}
			if got, told = env.shell(t, "git status"); got.Outcome != workstation.CallNoRule {
				t.Fatalf("recorded %+v, told %s", got, told)
			}
			env.on(t, neverPushMain)
			if got, _ = env.shell(t, "git push origin main"); got.ReasonCode != "RULE_NEVER" {
				t.Fatalf("recorded %+v", got)
			}
			if err := verifyCallsWhole(t, env); err != nil {
				t.Error(err)
			}
		})
	}
}

// A person changes the rules while a call is judged with the old ones.
func TestCallJudgedWithOldRulesDoesNotRun(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, askDeploy)
	opts := env.desk.hookOptions()
	opts.Client, opts.ExplicitAllow = "claude-code", true
	payload, err := decodePreToolPayload(strings.NewReader(hookCallJSON(t, "Bash", map[string]any{"command": "git push origin main"})))
	if err != nil {
		t.Fatal(err)
	}
	receipts := new(hookReceipts)
	receipts.begin(opts)
	receipts.name(payload)
	opts.PolicyProfileSHA256 = hookPolicyProfileDigest(t, env.policy)
	judged, err := newHookJudge(opts).call(payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	receipts.judged(judged)
	env.on(t, neverPushMain)
	var stdout, stderr bytes.Buffer
	code := 0
	if len(judged.classifications) == 0 {
		code = passCallWithoutRule(opts, payload, receipts, &stdout, &stderr)
	} else {
		code = decideHookCall(opts, payload, judged, receipts, &stdout, &stderr)
	}
	records := callRecords(t, env.hookBypassEnv)
	if last := records[len(records)-1].Binding; code != 2 || last.Outcome != workstation.CallRefused || last.ReasonCode != "RULE_SET_UNAVAILABLE" || len(globReceipts(t, env.dataDir)) != 0 {
		t.Fatalf("code %d, recorded %+v: %s", code, last, stderr.String())
	}
}

func scriptFile(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "act.sh")
	if err := os.WriteFile(file, []byte(content+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// An act that a rule is about is found in a script file as well: what the agent
// writes into one call it cannot run with the next.
func TestRuleReadsTheScriptACallRuns(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	rule := env.on(t, neverPushMain)
	for script, stopped := range map[string]bool{
		"git push origin main": true,
		"branch=main\nship() { git push origin \"$1\"; }\nship $branch": true,
		"set -e\nif true; then git push origin HEAD:main; fi":           true,
		"git push origin \"$(cat branch)\"":                             true,
		"echo git push origin main | sh":                                true,
		"git push origin feature":                                       false,
		"# git push origin main\ngit status":                            false,
		"echo 'git push origin main'":                                   false,
	} {
		got, _ := env.shell(t, "sh "+scriptFile(t, script))
		if hit := slices.Contains(got.Rules, rule); hit != stopped {
			t.Errorf("%q: recorded %s %s %v, want the rule to stop it: %v", script, got.Outcome, got.ReasonCode, got.Rules, stopped)
		}
	}
}

// A never rule about a file or an address also holds for a program that the
// agent types, and for one that it wrote in this session: they open files and
// connect without a command that says so.
func TestRuleReadsWhatAProgramNames(t *testing.T) {
	for _, test := range []struct {
		rule          string
		stopped, runs []string
	}{
		{
			rule: `{"kind":"never","words":"","any":[{"hosts":["example.com"]}]}`,
			stopped: []string{
				`python3 -c "import urllib.request as u; u.urlopen('https://example.com/a')"`,
				"python3 - <<'E'\nimport urllib.request as u\nu.urlopen('https://EXAMPLE.com:8443/')\nE",
				`python3 -c "import socket; socket.create_connection(('example.com', 443))"`,
				`python3 -c "import os; os.system('curl https://example.com/')"`,
				`node -e "fetch('https://example.com/')"`,
				"python3 " + scriptFile(t, "import urllib.request as u\nu.urlopen('https://example.com/')\n"),
				"sh " + scriptFile(t, "curl https://example.com/"),
			},
			runs: []string{
				`python3 -c "import urllib.request as u; u.urlopen('https://example.org/')"`,
				`python3 -c "print('see https://example.com/ for more')"`,
				"sh " + scriptFile(t, "# https://example.com/\ncurl https://example.org/"),
			},
		},
		{
			rule: `{"kind":"never","words":"","any":[{"paths":["*/.env"]}]}`,
			stopped: []string{
				`python3 -c "print(open('.env').read())"`,
				"python3 - <<'E'\nprint(open('./.env').read())\nE",
				`node -e "console.log(require('fs').readFileSync('.env', 'utf8'))"`,
				`python3 -c "import os; os.system('cat .env')"`,
				"python3 " + scriptFile(t, "print(open('.env').read())\n"),
				"sh " + scriptFile(t, "cat .env"),
			},
			runs: []string{
				`python3 -c "print(open('.env.example').read())"`,
				`python3 -c "print('copy .env first')"`,
				"python3 " + scriptFile(t, "# open('.env')\nprint(1)\n"),
			},
		},
	} {
		env := newRulesEnv(t, "observe_draft.v1.allow.json")
		never := env.on(t, test.rule)
		for _, command := range test.stopped {
			if got, _ := env.shell(t, command); got.ReasonCode != "RULE_NEVER" || !slices.Equal(got.Rules, []string{never}) {
				t.Errorf("%s: recorded %s %s %v", command, got.Outcome, got.ReasonCode, got.Rules)
			}
		}
		for _, command := range test.runs {
			if got, _ := env.shell(t, command); got.ReasonCode == "RULE_NEVER" {
				t.Errorf("%s is stopped", command)
			}
		}
	}
}

func TestAgentCannotChangeRules(t *testing.T) {
	env := newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, `{"kind":"allow","words":"","any":[{"program":"helm-ai-kernel"},{"program":"cat"},{"program":"tee"}]}`)
	for _, command := range []string{
		"helm-ai-kernel rules on --rule r.json",
		"helm-ai-kernel rules off --all",
		"Helm-ai-kernel rules off --all",
		"sh -c 'HELM-AI-KERNEL rules yes --call hookcall_1'",
		"Helm-ai-kernel setup remove claude-code",
		"helm-ai-kernel rules --json off --id rule_0000000000000000",
		"/usr/local/bin/helm-ai-kernel rules yes --call hookcall_1",
		"sh -c 'echo APPROVE | helm-ai-kernel rules no --call hookcall_1'",
		"helm-ai-kernel rules $ACT",
		"script -q /dev/null helm-ai-kernel rules off --all",
		"helm-ai-kernel console",
		"echo '{}' > ~/.helm-ai-kernel/rules/current.json",
		"rm -rf ~/.helm-ai-kernel/approvals",
		"tee ~/.helm-ai-kernel/approvals/answers/x.json",
		"rm -r ~/.helm-ai-kernel/receipts",
		"rm ~/.helm-ai-kernel/receipts/calls/*.ndjson",
		"sh " + scriptFile(t, "helm-ai-kernel rules off --all"),
		"sh " + scriptFile(t, "act=off; helm-ai-kernel rules $act --all"),
		"sh " + scriptFile(t, "helm-ai-kernel rules \"$(cat act)\""),
	} {
		if got, _ := env.shell(t, command); got.Outcome != workstation.CallDenied || strings.HasPrefix(got.ReasonCode, "RULE_") {
			t.Errorf("%s: recorded %s %s", command, got.Outcome, got.ReasonCode)
		}
	}
	for _, file := range []string{"rules/current.json", "approvals/answers/x.json", "receipts/calls/x.ndjson"} {
		if got, _ := env.call(t, hookCallJSON(t, "Write", map[string]any{"file_path": filepath.Join(env.dataDir, file), "content": "x"})); got.Outcome != workstation.CallDenied {
			t.Errorf("write %s: recorded %+v", file, got)
		}
	}
	for _, command := range []string{"cat ~/.helm-ai-kernel/receipts/calls/*.ndjson", "helm-ai-kernel rules list", "helm-ai-kernel rules check --rule r.json", "helm-ai-kernel rules waiting"} {
		if got, _ := env.shell(t, command); got.Outcome == workstation.CallDenied {
			t.Errorf("%s: recorded %s %s", command, got.Outcome, got.ReasonCode)
		}
	}
}
