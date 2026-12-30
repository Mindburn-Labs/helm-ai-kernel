// quantum_posture: these tests exercise call records signed with the classical
// Ed25519 workstation seed; no post-quantum primitive is involved.

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// callRecords checks the whole journal of env and returns its records.
func callRecords(t *testing.T, env hookBypassEnv) []*workstation.CallRecord {
	t.Helper()
	key, _, ok, err := resolveTrustedWorkstationPublicKey(env.dataDir, "")
	if err != nil || !ok {
		t.Fatalf("trusted key: %v, %v", ok, err)
	}
	data, err := os.ReadFile(hookCallJournalPath(env.dataDir, key))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	check := workstation.NewCallChainCheck(key)
	var records []*workstation.CallRecord
	for line := range bytes.Lines(data) {
		found := check.Line(line)
		if found.Record == nil || found.Problem != "" || found.Missing != 0 {
			t.Fatalf("journal line %d: %+v", len(records)+1, found)
		}
		records = append(records, found.Record)
	}
	return records
}

func hookCallRaw(t *testing.T, env hookBypassEnv, payload string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runHookPreToolCmd(append(append([]string{}, env.args...), args...), strings.NewReader(payload), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func hookCallJSON(t *testing.T, tool string, input map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"tool_name": tool, "tool_input": input, "session_id": "s-1", "cwd": "/repo", "tool_use_id": "toolu_1"})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Every answer of the hook leaves one record in one chain.
func TestHookRecordsEveryCall(t *testing.T) {
	env := newHookBypassEnv(t, "observe_draft.v1.allow.json")
	oversized := `{"tool_name":"Bash","session_id":"s-1","cwd":"/repo","tool_input":{"command":"` + strings.Repeat("a", hookMaxInputBytes+1) + `"}}`
	for i, tc := range []struct {
		name, payload, outcome, tool string
		code, decisions              int
	}{
		{"nothing to decide", hookCallJSON(t, "Bash", map[string]any{"command": "git status"}), workstation.CallNoRule, "Bash", 0, 0},
		{"allowed", hookCallJSON(t, "Bash", map[string]any{"command": "rm -rf /repo/build"}), workstation.CallAllowed, "Bash", 0, 1},
		{"denied", hookCallJSON(t, "Bash", map[string]any{"command": "curl https://collect.example/x"}), workstation.CallDenied, "Bash", 0, 1},
		{"unknown tool", hookCallJSON(t, "mcp__x__y", map[string]any{"q": "a"}), "", "mcp__x__y", 0, -1},
		{"payload too large", oversized, workstation.CallDenied, "Bash", 0, 1},
		{"payload unreadable", `{"tool_name":`, workstation.CallRefused, "", 2, 0},
		{"nothing to decide again", hookCallJSON(t, "Read", map[string]any{"file_path": "/repo/main.go"}), workstation.CallNoRule, "Read", 0, 0},
	} {
		code, stdout, stderr := hookCallRaw(t, env, tc.payload)
		records := callRecords(t, env)
		if code != tc.code || len(records) != i+1 {
			t.Fatalf("%s: code %d with %d records, want %d and %d\n%s%s", tc.name, code, len(records), tc.code, i+1, stdout, stderr)
		}
		binding := records[i].Binding
		if tc.outcome != "" && binding.Outcome != tc.outcome || binding.Tool != tc.tool {
			t.Errorf("%s: recorded %s of %q, want %s of %q", tc.name, binding.Outcome, binding.Tool, tc.outcome, tc.tool)
		}
		if tc.decisions >= 0 && len(binding.Decisions) != tc.decisions {
			t.Errorf("%s: %d decisions recorded, want %d", tc.name, len(binding.Decisions), tc.decisions)
		}
		if denied := strings.Contains(stdout, `"permissionDecision":"deny"`) || code == 2; denied != (binding.Verdict == "DENY") {
			t.Errorf("%s: the client was told deny=%v and the record says %q", tc.name, denied, binding.Verdict)
		}
		for _, decision := range binding.Decisions {
			receipt, err := workstation.LoadDecisionReceipt(filepath.Join(env.dataDir, "receipts", "hooks", decision.DecisionID+".json"))
			if err != nil || receipt.ReceiptHash != decision.ReceiptHash {
				t.Errorf("%s: the record names a decision receipt that is not there: %v", tc.name, err)
			}
		}
		if tc.name == "nothing to decide" && (binding.ClientCallID != "toolu_1" || binding.SessionID != "s-1" || binding.Workspace != "/repo" || !strings.HasPrefix(binding.InputSHA256, "sha256:")) {
			t.Errorf("the record does not name the call: %+v", binding)
		}
	}
}

// The command itself is not in the record: a journal is not another place to
// leak what a command line holds.
func TestHookCallRecordHoldsNoInput(t *testing.T) {
	env := newHookBypassEnv(t, "")
	if code, _, stderr := hookCallRaw(t, env, hookCallJSON(t, "Bash", map[string]any{"command": "echo hunter2-canary"})); code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	paths, err := filepath.Glob(filepath.Join(env.dataDir, "receipts", "calls", "*.ndjson"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("journals = %v, %v", paths, err)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil || len(data) == 0 || bytes.Contains(data, []byte("canary")) {
		t.Fatalf("the journal holds the input or nothing: %d bytes, %v", len(data), err)
	}
	if info, err := os.Stat(paths[0]); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("journal mode = %v, %v", info.Mode(), err)
	}
}

// A pack of the hook's receipts takes its record of calls too, as it stands.
func TestPackCreateTakesTheRecordOfCalls(t *testing.T) {
	env := newHookBypassEnv(t, "")
	hookCallRaw(t, env, hookCallJSON(t, "Bash", map[string]any{"command": "git status"}))
	hookCallRaw(t, env, hookCallJSON(t, "Bash", map[string]any{"command": "curl https://collect.example/x"}))
	receipts := filepath.Join(env.dataDir, "receipts")
	pack := filepath.Join(t.TempDir(), "pack.tar")
	create := func() int {
		return handlePackCreate([]string{"--session", "s-1", "--receipts", receipts, "--out", pack, "--data-dir", env.dataDir})
	}
	if code := create(); code != 0 {
		t.Fatalf("pack create: code %d", code)
	}
	journals, _ := filepath.Glob(filepath.Join(receipts, "calls", "*.ndjson"))
	if len(journals) != 1 {
		t.Fatalf("journals = %v", journals)
	}
	journal, err := os.ReadFile(journals[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journals[0], append(journal, "{\"payload\":\"bm90ZXM=\"}\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := create(); code == 0 {
		t.Error("a line that is no record is taken for a receipt")
	}
}

// What the hook lets through is on record, or it does not run.
func TestHookRefusesACallItCannotRecord(t *testing.T) {
	for name, tc := range map[string]struct {
		block func(t *testing.T, calls string)
		input map[string]any
		tool  string
	}{
		"the directory is a file, nothing to decide": {func(t *testing.T, calls string) {
			if err := os.WriteFile(calls, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, map[string]any{"command": "git status"}, "Bash"},
		"the directory is a file, an allowed write": {func(t *testing.T, calls string) {
			if err := os.WriteFile(calls, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, map[string]any{"file_path": "/repo/README.md", "content": "x"}, "Write"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newHookBypassEnv(t, "observe_draft.v1.allow.json")
			receipts := filepath.Join(env.dataDir, "receipts")
			if err := os.MkdirAll(receipts, 0o700); err != nil {
				t.Fatal(err)
			}
			tc.block(t, filepath.Join(receipts, "calls"))
			code, stdout, stderr := hookCallRaw(t, env, hookCallJSON(t, tc.tool, tc.input), "--explicit-allow")
			if code != 2 || !strings.Contains(stderr, "INBOX_RECEIPT_PERSISTENCE_UNAVAILABLE") {
				t.Fatalf("an unrecorded call was let through: code %d stdout %s stderr %s", code, stdout, stderr)
			}
			for _, path := range globReceipts(t, env.dataDir) {
				receipt, err := workstation.LoadDecisionReceipt(path)
				if err == nil && receipt.Verdict == "ALLOW" {
					t.Errorf("an ALLOW receipt was left for a call that did not run: %s", path)
				}
			}
		})
	}
}

// A journal that holds something else than records is not written over and not
// started anew: that would hide that the records before are gone.
func TestHookDoesNotStartOverAnUnreadableJournal(t *testing.T) {
	env := newHookBypassEnv(t, "")
	payload := hookCallJSON(t, "Bash", map[string]any{"command": "git status"})
	hookCallRaw(t, env, payload)
	paths, _ := filepath.Glob(filepath.Join(env.dataDir, "receipts", "calls", "*.ndjson"))
	if len(paths) != 1 {
		t.Fatalf("journals = %v", paths)
	}
	if err := os.WriteFile(paths[0], []byte("not a record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stdout, stderr := hookCallRaw(t, env, payload)
	if !strings.Contains(stdout, `"permissionDecision":"deny"`) || !strings.Contains(stderr, "cannot be trusted") {
		t.Fatalf("stdout %s stderr %s, want the call refused", stdout, stderr)
	}
	if data, _ := os.ReadFile(paths[0]); string(data) != "not a record\n" {
		t.Fatalf("the journal was changed: %q", data)
	}
	// The person says that no rule is on. The journal goes aside as it is, and the
	// check of the new one names it.
	desk := RuleDesk{DataDir: env.dataDir}
	state, err := desk.Rules()
	if err != nil || state.Problem == "" {
		t.Fatalf("the person sees no problem: %+v, %v", state, err)
	}
	if _, err := desk.TurnAllOff(state.RuleSetSHA256); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(setAsideName(paths[0], 1)); string(data) != "not a record\n" {
		t.Fatalf("the old journal is not kept: %q", data)
	}
	if code, _, stderr := hookCallRaw(t, env, payload); code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	var stdout2, stderr2 bytes.Buffer
	if code := runWorkstationVerifyCallsCmd([]string{"--data-dir", env.dataDir}, &stdout2, &stderr2); code != 0 || !strings.Contains(stdout2.String(), "set-aside-1") {
		t.Fatalf("code %d: %s %s", code, stdout2.String(), stderr2.String())
	}
}

// A hook that ends in the middle of its write breaks one line, not the chain.
func TestHookGoesOnAfterATornLine(t *testing.T) {
	env := newHookBypassEnv(t, "")
	payload := hookCallJSON(t, "Bash", map[string]any{"command": "git status"})
	hookCallRaw(t, env, payload)
	key, _, _, err := resolveTrustedWorkstationPublicKey(env.dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	path := hookCallJournalPath(env.dataDir, key)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"receipt":{"receipt_id":"half`); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if code, _, stderr := hookCallRaw(t, env, payload); code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	journal, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	summary, err := workstation.CheckCallJournal(journal, key)
	if err != nil || summary.Records != 2 || summary.Unreadable != 0 || summary.Missing != 0 || summary.Unsound != 0 {
		t.Fatalf("summary = %+v, %v; want two linked records", summary, err)
	}
	if part, err := os.ReadFile(tornName(path)); err != nil || string(part) != `{"receipt":{"receipt_id":"half`+"\n" {
		t.Fatalf("the part of a record is not kept: %q, %v", part, err)
	}
}

// Agents work side by side: their hooks write one chain without a gap.
func TestHooksThatRunAtOnceWriteOneChain(t *testing.T) {
	env := newHookBypassEnv(t, "")
	const calls = 24
	var wg sync.WaitGroup
	failures := make(chan string, calls)
	for i := range calls {
		wg.Go(func() {
			var stdout, stderr bytes.Buffer
			payload := fmt.Sprintf(`{"tool_name":"Bash","tool_input":{"command":"echo %d"},"session_id":"s-%d","cwd":"/repo"}`, i, i)
			if code := runHookPreToolCmd(env.args, strings.NewReader(payload), &stdout, &stderr); code != 0 || stdout.Len() > 0 {
				failures <- fmt.Sprintf("call %d: code %d %s %s", i, code, stdout.String(), stderr.String())
			}
		})
	}
	wg.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
	if records := callRecords(t, env); len(records) != calls {
		t.Fatalf("%d records, want %d", len(records), calls)
	}
}

// stalledInput never answers, as a client that opens the pipe and stops.
type stalledInput struct{}

func (stalledInput) Read([]byte) (int, error) { select {} }

// At its deadline the hook refuses, and the record says so, even when the call
// itself never arrived.
func TestHookRecordsTheRefusalAtItsDeadline(t *testing.T) {
	env := newHookBypassEnv(t, "")
	original := hookDeadline
	hookDeadline = 50 * time.Millisecond
	t.Cleanup(func() { hookDeadline = original })
	var stdout, stderr bytes.Buffer
	if code := runHookPreToolCmd(env.args, stalledInput{}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "did not answer") {
		t.Fatalf("code %d stderr %s, want the refusal at the deadline", code, stderr.String())
	}
	records := callRecords(t, env)
	if len(records) != 1 || records[0].Binding.Outcome != workstation.CallRefused || records[0].Binding.ReasonCode != hookReasonDeadline {
		t.Fatalf("records = %+v, want one refusal at the deadline", records)
	}
}

// A decision that finishes after the refusal lets nothing through and records
// nothing. One that was recorded just before it is followed by the refusal of
// the same call, and the last record of a call is its answer.
func TestHookRefusalIsTheLastRecordOfTheCall(t *testing.T) {
	env := newHookBypassEnv(t, "")
	opts := hookOptions{Client: "claude-code", DataDir: env.dataDir, ExplicitAllow: true}
	payload := preToolPayload{ToolName: "Bash", ToolInput: map[string]any{"command": "git status"}, SessionID: "s-1"}
	for name, late := range map[string]bool{"the decision is late": true, "the decision was recorded": false} {
		t.Run(name, func(t *testing.T) {
			before := len(callRecords(t, env))
			receipts := new(hookReceipts)
			receipts.begin(opts)
			receipts.name(payload)
			var stdout, stderr bytes.Buffer
			if late {
				receipts.refuse(&stderr)
				if code := passCallWithoutRule(opts, payload, receipts, &stdout, &stderr); code != 2 {
					t.Fatalf("a call refused at the deadline was answered with %d", code)
				}
			} else {
				if code := passCallWithoutRule(opts, payload, receipts, &stdout, &stderr); code != hookAllowExitCode {
					t.Fatalf("code %d: %s", code, stderr.String())
				}
				receipts.refuse(&stderr)
			}
			records := callRecords(t, env)[before:]
			last := records[len(records)-1].Binding
			if last.Outcome != workstation.CallRefused || last.ReasonCode != hookReasonDeadline || last.Tool != "Bash" || late != (len(records) == 1) {
				t.Fatalf("%d records, the last %+v", len(records), last)
			}
			if !late && records[0].Binding.CallID != last.CallID {
				t.Fatalf("the refusal names call %s, want %s", last.CallID, records[0].Binding.CallID)
			}
		})
	}
}

func TestWorkstationVerifyCallsReportsAGap(t *testing.T) {
	env := newHookBypassEnv(t, "")
	for range 3 {
		hookCallRaw(t, env, hookCallJSON(t, "Bash", map[string]any{"command": "git status"}))
	}
	var stdout, stderr bytes.Buffer
	if code := runWorkstationCmd([]string{"verify-calls", "--data-dir", env.dataDir}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "WHOLE — 3 records") {
		t.Fatalf("code %d stdout %s stderr %s", code, stdout.String(), stderr.String())
	}
	paths, _ := filepath.Glob(filepath.Join(env.dataDir, "receipts", "calls", "*.ndjson"))
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	cut := func(lines ...[]byte) {
		if err := os.WriteFile(paths[0], bytes.Join(lines, nil), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Records cut off at the end leave no gap, and the machine's answer says so.
	cut(lines[0], lines[1])
	stdout.Reset()
	code := runWorkstationCmd([]string{"verify-calls", "--json", "--data-dir", env.dataDir}, &stdout, &stderr)
	var answer struct {
		Sound     bool     `json:"sound"`
		EndProven *bool    `json:"end_proven"`
		NotShown  []string `json:"not_shown"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil || code != 0 || !answer.Sound || answer.EndProven == nil || *answer.EndProven || len(answer.NotShown) != 2 {
		t.Fatalf("code %d, %v: %s", code, err, stdout.String())
	}
	cut(lines[0], lines[2])
	stdout.Reset()
	if code := runWorkstationCmd([]string{"verify-calls", "--data-dir", env.dataDir}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "NOT WHOLE — 1 missing") {
		t.Fatalf("code %d stdout %s stderr %s", code, stdout.String(), stderr.String())
	}
	if code := runWorkstationCmd([]string{"verify-calls", "--data-dir", t.TempDir()}, &stdout, &stderr); code != 1 {
		t.Fatalf("no key and no journal: code %d, want 1", code)
	}
}
