// quantum_posture: these tests exercise call records signed with the classical
// Ed25519 workstation seed; no post-quantum primitive is involved.

package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// usedYes sets up a call that has run on its yes. call is the payload of the
// same call under another name of the client.
func usedYes(t *testing.T, name string) (env rulesEnv, call func(name string) string) {
	t.Helper()
	env = newRulesEnv(t, "observe_draft.v1.allow.json")
	env.on(t, askDeploy)
	call = func(name string) string {
		return strings.Replace(hookCallJSON(t, "Bash", map[string]any{"command": "deploy production"}), `"toolu_1"`, jsonText(t, name), 1)
	}
	env.hook(t, call("toolu_asks"))
	waiting, err := env.desk.Waiting()
	if err != nil || len(waiting) != 1 {
		t.Fatalf("waiting: %+v, %v", waiting, err)
	}
	env.answer(t, waiting[0], true)
	if code := env.hook(t, call(name)); code != hookAllowExitCode {
		t.Fatalf("the call did not run on its yes: %d", code)
	}
	return env, call
}

func (env rulesEnv) hook(t *testing.T, payload string) int {
	t.Helper()
	code, _, _ := hookCallRaw(t, env.hookBypassEnv, payload, "--explicit-allow")
	return code
}

// follow writes n records of other calls behind the last one.
func (env rulesEnv) follow(t *testing.T, n int) {
	t.Helper()
	store, seed, err := openRuleStore(hookOptions{Client: "claude-code", DataDir: env.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	end, err := store.journalEnd()
	if err != nil || end.record == nil {
		t.Fatalf("the journal ends with %+v, %v", end, err)
	}
	head := end.record.Head()
	var more bytes.Buffer
	for i := range n {
		line, err := workstation.SealCallRecord(seed, head, workstation.CallBinding{
			CallID: fmt.Sprintf("hookcall_%032x", i), Client: "claude-code", ClientCallID: fmt.Sprintf("toolu_01%022d", i), SessionID: "3f0c6b1e-6a0e-4b57-9f0e-0d3c4a1b2c3d",
			Workspace: "/Users/someone/work/shop", Tool: "Bash", Outcome: workstation.CallNoRule,
			InputBinding: "jcs-sha256", InputSHA256: "sha256:" + strings.Repeat("a", 64), InputBytesRead: 120,
		}, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		record, err := workstation.ParseCallRecord(line)
		if err != nil {
			t.Fatal(err)
		}
		head = record.Head()
		more.Write(line)
	}
	file, err := os.OpenFile(store.journal, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(more.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d bytes a record", more.Len()/n)
}

// What the second hook of one call is answered. The names and their answers are
// those of the form before this one: a name that a record does not hold letter
// by letter serves no second hook.
func TestASecondHookFindsTheYesOfItsCall(t *testing.T) {
	const runs, asks = hookAllowExitCode, 2
	for _, tc := range []struct {
		about, name string
		want        int
	}{
		{"as Claude Code names it", "toolu_01A09q90qw90lq917835lq9", runs},
		{"as Codex names it", "call_7Zz-0_x", runs},
		{"signs and letters", "toolu_<é>&\u2028\u007f", runs},
		{"as long as it may be", strings.Repeat("x", 4096), runs},
		{"longer", strings.Repeat("x", 4097), asks},
		{"a quote", `a"b`, asks},
		{"a backslash", `a\b`, asks},
		{"a line break", "a\nb", asks},
	} {
		t.Run(tc.about, func(t *testing.T) {
			env, call := usedYes(t, tc.name)
			if got := env.hook(t, call(tc.name)); got != tc.want {
				t.Errorf("the second hook answered %d, want %d", got, tc.want)
			}
			if got := env.hook(t, call(tc.name+"c")); got == hookAllowExitCode {
				t.Error("the yes let another call run")
			}
			if err := verifyCallsWhole(t, env); err != nil {
				t.Error(err)
			}
		})
	}
}

// Other agents work in between, and the end of the journal that is searched is
// full. The second hook still finds the yes, no other call does, and the look
// takes no time that a person would notice.
func TestTheYesOfACallIsFoundInALongJournal(t *testing.T) {
	env, call := usedYes(t, "toolu_b")
	env.follow(t, 500)
	if got := env.hook(t, call("toolu_b")); got != hookAllowExitCode {
		t.Errorf("500 records later the second hook answered %d", got)
	}
	env.follow(t, 2000)
	if got := env.hook(t, call("toolu_c")); got != 2 {
		t.Errorf("another call was answered with %d", got)
	}
	store := ruleStoreOf(t, env)
	if info, err := os.Stat(store.journal); err != nil || info.Size() < 2*hookCallJournalTail {
		t.Fatalf("the journal is not long: %+v, %v", info, err)
	}
	const looks = 20
	start := time.Now()
	for range looks {
		if yes := store.approvals().usedBy(callrules.Request{Client: "claude-code"}, "toolu_none", hookNow()); yes != nil {
			t.Fatalf("a call that never was has the yes %+v", yes)
		}
	}
	took := time.Since(start) / looks
	t.Logf("a look takes %s", took)
	if took > 500*time.Millisecond {
		t.Errorf("a look takes %s", took)
	}
}

// A used yes serves the call that the signed record names. A line that says
// another name under the same signature, or under that of another key, does not
// count, also when sound records stand behind it.
func TestAChangedRecordGivesNoUsedYes(t *testing.T) {
	for name, forge := range map[string]func(t *testing.T, line []byte, record *workstation.CallRecord) []byte{
		"another name under the old signature": func(t *testing.T, line []byte, record *workstation.CallRecord) []byte {
			payload := bytes.Replace(record.Payload(), []byte(`"toolu_b"`), []byte(`"toolu_c"`), 1)
			encode := base64.StdEncoding.EncodeToString
			return bytes.Replace(line, []byte(encode(record.Payload())), []byte(encode(payload)), 1)
		},
		"another key": func(t *testing.T, _ []byte, record *workstation.CallRecord) []byte {
			binding := record.Binding
			binding.ClientCallID = "toolu_c"
			head := workstation.CallHead{Seq: binding.Seq - 1, Digest: binding.PreviousSHA256}
			line, err := workstation.SealCallRecord(bytes.Repeat([]byte{7}, 32), head, binding, time.Unix(0, 0))
			if err != nil {
				t.Fatal(err)
			}
			return line
		},
	} {
		t.Run(name, func(t *testing.T) {
			env, call := usedYes(t, "toolu_b")
			journal := env.journal(t)
			lines := bytes.SplitAfter(bytes.TrimSpace(readAll(t, journal)), []byte("\n"))
			line := lines[len(lines)-1]
			record, err := workstation.ParseCallRecord(line)
			if err != nil {
				t.Fatal(err)
			}
			env.follow(t, 1)
			forged := forge(t, line, record)
			whole := readAll(t, journal)
			changed := bytes.Replace(whole, line, bytes.TrimSpace(forged), 1)
			if seen, ok := workstation.GlanceCallRecord(forged); !ok || seen.ClientCallID != "toolu_c" || seen.ApprovalID == "" || bytes.Equal(changed, whole) {
				t.Fatalf("the forged line says %+v", seen)
			}
			putFile(t, journal, string(changed))
			if got := env.hook(t, call("toolu_c")); got != 2 {
				t.Errorf("a forged record let another call run: %d", got)
			}
		})
	}
}
