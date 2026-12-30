// quantum_posture: these tests sign and verify with classical Ed25519 only.

package workstation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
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
		head = record.Head()
		lines = append(lines, line)
	}
	return lines
}

// callPayloadType stands here in full: after a release it is fixed.
const callPayloadType = "application/vnd.helm.workstation.call-binding.v1+json"

// envelopeOf is a line taken apart without the code that is tested.
type envelopeOf struct {
	PayloadType string `json:"payloadType"`
	Payload     []byte `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   []byte `json:"sig"`
	} `json:"signatures"`
}

func takeApart(t *testing.T, line []byte) (e envelopeOf) {
	t.Helper()
	if err := json.Unmarshal(line, &e); err != nil || len(e.Signatures) != 1 {
		t.Fatalf("%s: %v", line, err)
	}
	return e
}

// preAuth is DSSE's pre-authentication encoding, written out by hand.
func preAuth(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

// signLine signs any payload, as a program that holds the seed could.
func signLine(seed []byte, payloadType string, payload []byte) []byte {
	key := ed25519.NewKeyFromSeed(seed)
	return fmt.Appendf(nil, `{"payloadType":"%s","payload":"%s","signatures":[{"keyid":"ed25519:%x","sig":"%s"}]}`+"\n", payloadType,
		base64.StdEncoding.EncodeToString(payload), key.Public(), base64.StdEncoding.EncodeToString(ed25519.Sign(key, preAuth(payloadType, payload))))
}

// swapPayload puts another payload under the signature of a line.
func swapPayload(t *testing.T, line, payload []byte) []byte {
	t.Helper()
	was := base64.StdEncoding.EncodeToString(takeApart(t, line).Payload)
	return bytes.Replace(line, []byte(was), []byte(base64.StdEncoding.EncodeToString(payload)), 1)
}

// changePayload is the same for one that differs in a word.
func changePayload(t *testing.T, line []byte, old, now string) []byte {
	t.Helper()
	payload := takeApart(t, line).Payload
	if bytes.Count(payload, []byte(old)) != 1 {
		t.Fatalf("the payload does not say %s once", old)
	}
	return swapPayload(t, line, bytes.Replace(payload, []byte(old), []byte(now), 1))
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
		validateSchemaValue(t, schema, json.RawMessage(record.Payload()))
		link := ""
		if i > 0 {
			sum := sha256.Sum256(bytes.TrimSpace(lines[i-1]))
			link = "sha256:" + hex.EncodeToString(sum[:])
		}
		if record.Binding.Seq != uint64(i+1) || record.Binding.PreviousSHA256 != link {
			t.Errorf("record %d has number %d and link %q, want %q", i+1, record.Binding.Seq, record.Binding.PreviousSHA256, link)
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
		return line, record.Head()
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
		"a word is changed": {func(t *testing.T, l [][]byte) [][]byte {
			l[2] = changePayload(t, l[2], "SHELL_OPERATE_NOT_GRANTED", "SHELL_OPERATE_NOT_GRANTEE")
			return l
		}, 0, 0, 2, 4},
		"a denial is made an allowance": {func(t *testing.T, l [][]byte) [][]byte {
			payload := takeApart(t, l[2]).Payload
			payload = bytes.ReplaceAll(payload, []byte(`"DENIED"`), []byte(`"ALLOWED"`))
			l[2] = swapPayload(t, l[2], bytes.ReplaceAll(payload, []byte(`"DENY"`), []byte(`"ALLOW"`)))
			return l
		}, 0, 0, 2, 4},
		"the last record is changed": {func(t *testing.T, l [][]byte) [][]byte {
			l[3] = changePayload(t, l[3], `"tool":"Bash"`, `"tool":"Read"`)
			return l
		}, 0, 0, 1, 4},
		"one bit of a signature is changed": {func(t *testing.T, l [][]byte) [][]byte {
			at := bytes.Index(l[1], []byte(`"sig":"`)) + len(`"sig":"`)
			l[1][at] = map[bool]byte{true: 'B', false: 'A'}[l[1][at] == 'A']
			return l
		}, 0, 0, 2, 4},
		"two records change signatures": {func(t *testing.T, l [][]byte) [][]byte {
			one, two := takeApart(t, l[1]).Payload, takeApart(t, l[2]).Payload
			l[1], l[2] = swapPayload(t, l[1], two), swapPayload(t, l[2], one)
			return [][]byte{l[0], l[2], l[1], l[3]}
		}, 0, 0, 3, 4},
		"half a line is left": {func(t *testing.T, l [][]byte) [][]byte {
			return [][]byte{l[0], l[1][:40], []byte("\n"), l[1], l[2], l[3]}
		}, 0, 1, 0, 4},
		"another key goes on with the chain": {func(t *testing.T, l [][]byte) [][]byte {
			record, err := ParseCallRecord(l[1])
			if err != nil {
				t.Fatal(err)
			}
			forged, err := SealCallRecord(other, record.Head(), record.Binding, time.Unix(1_800_000_100, 0))
			if err != nil {
				t.Fatal(err)
			}
			return [][]byte{l[0], l[1], forged}
		}, 0, 0, 1, 3},
		"another key signs in the name of this one": {func(t *testing.T, l [][]byte) [][]byte {
			forged := signLine(other, callPayloadType, takeApart(t, l[3]).Payload)
			stranger := ed25519.NewKeyFromSeed(other).Public().(ed25519.PublicKey)
			l[3] = bytes.Replace(forged, []byte(hex.EncodeToString(stranger)), []byte(hex.EncodeToString(callTestKey())), 1)
			return l
		}, 0, 0, 1, 4},
		"a record of another chain stands in the place of one": {func(t *testing.T, l [][]byte) [][]byte {
			foreign := changePayload(t, l[3], CallChainID(callTestKey()), CallChainID(ed25519.NewKeyFromSeed(other).Public().(ed25519.PublicKey)))
			l[3] = signLine(other, callPayloadType, takeApart(t, foreign).Payload)
			return l
		}, 0, 0, 1, 4},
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

// A line that says the same in other bytes, says less or says more is not the
// one that was written, and a payload that is not the closed document is none
// even under a good signature.
func TestParseCallRecordRefusesAnotherDocument(t *testing.T) {
	line := string(sealCalls(t, CallAllowed)[0])
	whole := takeApart(t, []byte(line))
	payload, signature := string(whole.Payload), line[strings.Index(line, `{"keyid"`):strings.Index(line, `]}`)]
	if again := signLine(callTestSeed, callPayloadType, whole.Payload); string(again) != line {
		t.Fatalf("the test signs another line:\n%s%s", again, line)
	}
	in := func(text, old, now string) string {
		t.Helper()
		changed := strings.Replace(text, old, now, 1)
		if changed == text {
			t.Fatalf("there is no %s in %s", old, text)
		}
		return changed
	}
	signed := func(old, now string) string {
		t.Helper()
		return string(signLine(callTestSeed, callPayloadType, []byte(in(payload, old, now))))
	}
	for name, changed := range map[string]string{
		"not JSON":                 "record",
		"nothing":                  "",
		"the bare payload":         payload,
		"a receipt beside it":      `{"receipt":{},"binding":` + payload + "}",
		"something after it":       in(line, "\n", `{"outcome":"DENIED"}`),
		"a space after it":         in(line, "\n", " \n"),
		"a space before it":        " " + line,
		"a space in it":            in(line, `{"payloadType"`, `{ "payloadType"`),
		"an unknown member":        in(line, `{"payloadType"`, `{"note":"approved","payloadType"`),
		"a second payload":         in(line, `"payload":`, `"payload":"e30=","payload":`),
		"another payload after it": in(line, `"signatures":`, `"Payload":"`+base64.StdEncoding.EncodeToString(whole.Payload)+`","signatures":`),
		"another letter case":      in(line, `"payload":`, `"Payload":`),
		"another order":            in(in(line, `"payloadType":"`+callPayloadType+`",`, ""), `"signatures"`, `"payloadType":"`+callPayloadType+`","signatures"`),
		"another spelling":         in(line, "helm.workstation.call-binding.v1", `helm.workstation.call\u002dbinding.v1`),
		"a line break in base64":   in(line, `"payload":"`, `"payload":"\n`),
		"two signatures":           in(line, `]}`, ","+signature+`]}`),
		"no signature":             in(line, signature, ""),
		"a member of a signature":  in(line, `{"keyid"`, `{"by":"owner","keyid"`),
		"another payload type":     string(signLine(callTestSeed, "application/vnd.helm.workstation.call-approval.v1+json", whole.Payload)),
		"the bare name as type":    string(signLine(callTestSeed, CallBindingVersion, whole.Payload)),
		"a type of version 2":      string(signLine(callTestSeed, "application/vnd.helm.workstation.call-binding.v2+json", whole.Payload)),
		"no payload type":          string(signLine(callTestSeed, "", whole.Payload)),

		"signed: a space":                 signed(`{"approval_id"`, `{ "approval_id"`),
		"signed: something after it":      signed(`"workspace":"/repo"}`, `"workspace":"/repo"}{}`),
		"signed: an unknown member":       signed(`"approval_id":"",`, `"approval_id":"","approved":true,`),
		"signed: an unknown member below": signed(`"effect_type":"SHELL",`, `"effect_type":"SHELL","ok":true,`),
		"signed: a repeated member":       signed(`"tool":"Bash"`, `"tool":"Read","tool":"Bash"`),
		"signed: a missing member":        signed(`"approval_id":"",`, ``),
		"signed: a missing member below":  signed(`"effect_type":"SHELL",`, ``),
		"signed: another letter case":     signed(`"tool":"Bash"`, `"Tool":"Bash"`),
		"signed: another order":           signed(`"tool":"Bash","verdict":"ALLOW"`, `"verdict":"ALLOW","tool":"Bash"`),
		"signed: an absent list":          signed(`"rules":[]`, `"rules":null`),
		"signed: an absent text":          signed(`"approval_id":""`, `"approval_id":null`),
		"signed: a number as text":        signed(`"seq":1`, `"seq":"1"`),
		"signed: another number form":     signed(`"input_bytes_read":12`, `"input_bytes_read":1.2e1`),
		"signed: another version":         signed("call-binding.v1", "call-binding.v2"),
		"signed: another outcome":         signed(`"outcome":"ALLOWED"`, `"outcome":"DENIED"`),
		"signed: no such outcome":         signed(`"outcome":"ALLOWED"`, `"outcome":"PERMITTED"`),
		"signed: number 0":                signed(`"seq":1`, `"seq":0`),
		"signed: number 2 without a link": signed(`"seq":1`, `"seq":2`),
		"signed: number 1 with a link":    signed(`"previous_sha256":""`, `"previous_sha256":"sha256:`+strings.Repeat("a", 64)+`"`),
		"signed: a time of another zone":  signed(`.123456789Z"`, `.123456789+00:00"`),
		"signed: a call without a name":   signed(whole.name(t), ""),
	} {
		if _, err := ParseCallRecord([]byte(changed)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func (e envelopeOf) name(t *testing.T) string {
	t.Helper()
	var says struct {
		CallID string `json:"call_id"`
	}
	if err := json.Unmarshal(e.Payload, &says); err != nil || says.CallID == "" {
		t.Fatalf("%s: %v", e.Payload, err)
	}
	return says.CallID
}

// These two lines were written once and stay as they are. Whatever becomes of
// the Go types, records of this version must be read and verified as they stand,
// and the writer of this version writes them so. A change that turns this test
// red needs a new version of the document, not a new file.
func TestFrozenCallRecordsStayReadable(t *testing.T) {
	journal, err := os.ReadFile(filepath.Join("testdata", "call_records.v1.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	summary, err := CheckCallJournal(bytes.NewReader(journal), callTestKey())
	if err != nil || !summary.Sound() || summary.Records != 2 || summary.Outcomes[CallAllowed] != 1 || summary.Outcomes[CallWaiting] != 1 {
		t.Fatalf("summary = %+v, %v; want the two records", summary, err)
	}
	if again := bytes.Join(sealCalls(t, CallAllowed, CallWaiting), nil); !bytes.Equal(again, journal) {
		t.Errorf("the same calls are written in another way now:\n%s", again)
	}
	// The same without a line of the code above: the form is DSSE's.
	previous := ""
	for line := range bytes.Lines(journal) {
		e := takeApart(t, line)
		if e.PayloadType != callPayloadType || !ed25519.Verify(callTestKey(), preAuth(e.PayloadType, e.Payload), e.Signatures[0].Sig) {
			t.Errorf("the signature does not hold: %s", line)
		}
		var says map[string]any
		if err := json.Unmarshal(e.Payload, &says); err != nil || says["previous_sha256"] != previous {
			t.Errorf("linked to %v, want %q: %v", says["previous_sha256"], previous, err)
		}
		sum := sha256.Sum256(bytes.TrimSuffix(line, []byte("\n")))
		previous = "sha256:" + hex.EncodeToString(sum[:])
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
