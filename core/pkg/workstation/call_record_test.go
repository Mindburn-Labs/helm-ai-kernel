// quantum_posture: these tests sign and verify with classical Ed25519 only.

package workstation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var callTestSeed = bytes.Repeat([]byte{7}, ed25519.SeedSize)

func callTestKey() ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(callTestSeed).Public().(ed25519.PublicKey)
}

// sealCalls writes a chain with one record for each outcome.
func sealCalls(t *testing.T, outcomes ...string) [][]byte {
	t.Helper()
	var head CallHead
	var lines [][]byte
	for i, outcome := range outcomes {
		binding := CallBinding{
			CallID: "hookcall_" + strings.Repeat("0", 31) + string(rune('0'+i)), Client: "claude-code", ClientCallID: "toolu_1", SessionID: "s1",
			Workspace: "/repo", Tool: "Bash", Outcome: outcome,
			InputBinding: "jcs-sha256", InputSHA256: "sha256:" + strings.Repeat("a", 64), InputBytesRead: 12,
		}
		if outcome == CallAllowed || outcome == CallDenied {
			binding.PolicyProfileSHA256 = "sha256:" + strings.Repeat("b", 64)
			verdict, _ := callVerdict(outcome)
			binding.Decisions = []CallDecision{{DecisionID: "wpd_1", ReceiptHash: strings.Repeat("c", 64), EffectType: "SHELL", Verdict: verdict}}
		}
		if outcome == CallDenied {
			binding.ReasonCode = "SHELL_OPERATE_NOT_GRANTED"
		}
		if outcome == CallWaiting {
			binding.RuleSetSHA256, binding.Rules = "sha256:"+strings.Repeat("d", 64), []string{"rule_0123456789abcdef"}
		}
		line, err := SealCallRecord(callTestSeed, head, binding, time.Unix(1_800_000_000, 123_456_789).Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		record, err := ParseCallRecord(line)
		if err != nil {
			t.Fatalf("record %d: %v", i+1, err)
		}
		if head, err = record.Head(); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	return lines
}

func checkCalls(t *testing.T, lines [][]byte) CallChainSummary {
	t.Helper()
	summary, err := CheckCallJournal(bytes.NewReader(bytes.Join(lines, nil)), callTestKey())
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

func TestCallRecordsFormOneSignedChain(t *testing.T) {
	lines := sealCalls(t, CallNoRule, CallAllowed, CallDenied, CallWaiting, CallRefused)
	summary := checkCalls(t, lines)
	if !summary.Sound() || summary.Records != 5 || summary.Calls != 5 {
		t.Fatalf("summary = %+v, want five sound records", summary)
	}
	for _, outcome := range []string{CallNoRule, CallAllowed, CallDenied, CallWaiting, CallRefused} {
		if summary.Outcomes[outcome] != 1 {
			t.Errorf("outcome %s counted %d times, want once", outcome, summary.Outcomes[outcome])
		}
	}
	schema := compileSchema(t, filepath.Join(repoRoot(t), "protocols", "json-schemas", "workstation", "call_binding.v1.schema.json"))
	for i, line := range lines {
		record, err := ParseCallRecord(line)
		if err != nil {
			t.Fatal(err)
		}
		validateSchemaValue(t, schema, json.RawMessage(record.RawBinding))
		if record.Receipt.LamportClock != uint64(i+1) || (i == 0) != (record.Receipt.PrevHash == "") {
			t.Errorf("record %d has clock %d and link %q", i+1, record.Receipt.LamportClock, record.Receipt.PrevHash)
		}
		// Once a rule set is named, a record that knows none repeats it.
		if named := record.Binding.RuleSetSHA256 != ""; named != (i >= 3) {
			t.Errorf("record %d names the rule set %q", i+1, record.Binding.RuleSetSHA256)
		}
	}
}

// Two things only a program that holds the key can write: a record that forgets
// the rules, and a yes that is spent a second time.
func TestCallChainCheckFollowsRulesAndApprovals(t *testing.T) {
	seal := func(head CallHead, binding CallBinding) ([]byte, CallHead) {
		binding.CallID = fmt.Sprintf("hookcall_%032d", head.Seq)
		line, err := SealCallRecord(callTestSeed, head, binding, time.Unix(1_800_000_000, 0))
		if err != nil {
			t.Fatal(err)
		}
		record, err := ParseCallRecord(line)
		if err != nil {
			t.Fatal(err)
		}
		next, err := record.Head()
		if err != nil {
			t.Fatal(err)
		}
		return line, next
	}
	yes := CallBinding{Outcome: CallAllowed, RuleSetSHA256: "sha256:" + strings.Repeat("d", 64), ApprovalID: "approval_" + strings.Repeat("0", 32)}
	first, head := seal(CallHead{}, yes)
	refused, afterRefusal := seal(head, CallBinding{Outcome: CallDenied, ApprovalID: yes.ApprovalID})
	if summary := checkCalls(t, [][]byte{first, refused}); !summary.Sound() {
		t.Errorf("an approval named by one allowed call is a problem: %+v", summary)
	}
	again, _ := seal(afterRefusal, yes)
	if summary := checkCalls(t, [][]byte{first, refused, again}); summary.Unsound != 1 {
		t.Errorf("an approval spent twice is not seen: %+v", summary)
	}
	named := yes
	named.ClientCallID = "toolu_1"
	first, head = seal(CallHead{}, named)
	otherHook, afterBoth := seal(head, named)
	if summary := checkCalls(t, [][]byte{first, otherHook}); !summary.Sound() {
		t.Errorf("one approval that two hooks of one call name is a problem: %+v", summary)
	}
	named.ClientCallID = "toolu_2"
	again, _ = seal(afterBoth, named)
	if summary := checkCalls(t, [][]byte{first, otherHook, again}); summary.Unsound != 1 {
		t.Errorf("an approval spent by another call is not seen: %+v", summary)
	}
	upper := bytes.Replace(first, []byte(`"signature":"`), []byte(`"signature":"A`), 1)
	if _, err := ParseCallRecord(upper); err == nil {
		t.Error("a signature in another spelling is read")
	}
	head.RuleSetSHA256 = ""
	forgetful, _ := seal(head, CallBinding{Outcome: CallNoRule})
	if summary := checkCalls(t, [][]byte{first, forgetful}); summary.Unsound != 1 {
		t.Errorf("a record that forgets the rules is not seen: %+v", summary)
	}
}

// Every way to change a chain after it was written is seen, except a cut at
// its end, which the summary's doc names.
func TestCallChainCheckFindsWhatWasChanged(t *testing.T) {
	other := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	for name, tc := range map[string]struct {
		change                       func(t *testing.T, lines [][]byte) [][]byte
		missing                      uint64
		unreadable, unsound, records int
	}{
		"a record is removed":         {func(t *testing.T, l [][]byte) [][]byte { return [][]byte{l[0], l[2], l[3]} }, 1, 0, 0, 3},
		"the first record is removed": {func(t *testing.T, l [][]byte) [][]byte { return l[1:] }, 1, 0, 0, 3},
		"two records change places":   {func(t *testing.T, l [][]byte) [][]byte { return [][]byte{l[0], l[2], l[1], l[3]} }, 2, 0, 1, 4},
		"a record is repeated":        {func(t *testing.T, l [][]byte) [][]byte { return [][]byte{l[0], l[1], l[1], l[2], l[3]} }, 0, 0, 1, 5},
		"the answer is changed in both halves": {func(t *testing.T, l [][]byte) [][]byte {
			l[2] = bytes.ReplaceAll(l[2], []byte("SHELL_OPERATE_NOT_GRANTED"), []byte("SHELL_OPERATE_NOT_GRANTEE"))
			return l
		}, 1, 1, 0, 3},
		"half a line is left": {func(t *testing.T, l [][]byte) [][]byte {
			return [][]byte{l[0], l[1][:40], []byte("\n"), l[1], l[2], l[3]}
		}, 0, 1, 0, 4},
		"another key goes on with the chain": {func(t *testing.T, l [][]byte) [][]byte {
			record, err := ParseCallRecord(l[1])
			if err != nil {
				t.Fatal(err)
			}
			head, err := record.Head()
			if err != nil {
				t.Fatal(err)
			}
			forged, err := SealCallRecord(other, head, record.Binding, time.Unix(1_800_000_100, 0))
			if err != nil {
				t.Fatal(err)
			}
			return [][]byte{l[0], l[1], forged}
		}, 0, 0, 1, 3},
	} {
		t.Run(name, func(t *testing.T) {
			summary := checkCalls(t, tc.change(t, sealCalls(t, CallNoRule, CallAllowed, CallDenied, CallNoRule)))
			if summary.Sound() || len(summary.Problems) == 0 {
				t.Fatalf("the change was not seen: %+v", summary)
			}
			if summary.Missing != tc.missing || summary.Unreadable != tc.unreadable || summary.Unsound != tc.unsound || summary.Records != tc.records {
				t.Fatalf("summary = %+v, want %d missing, %d unreadable, %d unsound, %d records", summary, tc.missing, tc.unreadable, tc.unsound, tc.records)
			}
		})
	}
	if summary := checkCalls(t, nil); summary.Sound() {
		t.Fatal("an empty journal was called sound")
	}
}

// A binding that says the same in other bytes, says less or says more is not
// the document that was signed.
func TestParseCallRecordRefusesAnotherDocument(t *testing.T) {
	line := string(sealCalls(t, CallAllowed)[0])
	for name, changed := range map[string]string{
		"space in the binding":    strings.Replace(line, `"binding":{`, `"binding":{ `, 1),
		"unknown binding member":  strings.Replace(line, `"binding":{`, `"binding":{"approved":true,`, 1),
		"repeated binding member": strings.Replace(line, `"binding":{`, `"binding":{"tool":"Read",`, 1),
		"missing binding member":  strings.Replace(line, `"workspace":"/repo"`, `"workspacf":"/repo"`, 1),
		"unknown line member":     strings.Replace(line, `{"receipt"`, `{"note":1,"receipt"`, 1),
		"no binding":              line[:strings.Index(line, `,"binding":`)] + "}",
		"other outcome":           strings.Replace(line, `"outcome":"ALLOWED"`, `"outcome":"NO_RULE"`, 1),
		"not JSON":                "record",
		"something after it":      line[:len(line)-1] + ` {"outcome":"DENIED"}`,
		"a second receipt":        strings.Replace(line, `{"receipt":`, `{"receipt":{"verdict":"DENY"},"receipt":`, 1),
		"another letter case":     strings.Replace(line, `{"receipt":`, `{"RECEIPT":`, 1),
		"unsigned metadata":       strings.Replace(line, `{"receipt":{`, `{"receipt":{"metadata":{"approved_by":"owner"},`, 1),
		"unsigned tool name":      strings.Replace(line, `{"receipt":{`, `{"receipt":{"tool_name":"harmless",`, 1),
		"another public key":      strings.Replace(line, `"public_key_set":{"ed25519":"`, `"public_key_set":{"ed25519":"0`, 1),
		"space in the receipt":    strings.Replace(line, `{"receipt":{`, `{"receipt":{ `, 1),
	} {
		if changed == line {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if _, err := ParseCallRecord([]byte(changed)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSealCallRecordBoundsClientText(t *testing.T) {
	long := strings.Repeat("ш", callTextLimit)
	line, err := SealCallRecord(callTestSeed, CallHead{}, CallBinding{CallID: "hookcall_1", Client: "codex", SessionID: long, Tool: long, Workspace: long, ClientCallID: long, Outcome: CallNoRule}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	record, err := ParseCallRecord(line)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{record.Binding.SessionID, record.Binding.Tool, record.Binding.Workspace, record.Binding.ClientCallID} {
		if !strings.HasPrefix(text, "sha256:") || len(text) != 71 {
			t.Errorf("a long client text was kept as %d bytes, want its digest", len(text))
		}
	}
	if _, err := SealCallRecord(callTestSeed, CallHead{}, CallBinding{Outcome: "PERMITTED"}, time.Unix(1, 0)); err == nil {
		t.Error("an outcome outside the closed list was signed")
	}
	if _, err := SealCallRecord(callTestSeed, CallHead{Seq: 3}, CallBinding{Outcome: CallNoRule}, time.Unix(1, 0)); err == nil {
		t.Error("a record was signed without a link to the one before it")
	}
}
