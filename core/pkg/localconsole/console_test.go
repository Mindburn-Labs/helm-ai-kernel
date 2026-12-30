// quantum_posture: these tests exercise call records signed with the classical
// Ed25519 workstation seed; no post-quantum primitive is involved.

package localconsole

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

const testSession = "0b5b7a52-6a1f-4c1e-9a54-6cf1d3a2f001"

// ground is a computer with one agent, its history and the hook's journal.
type ground struct {
	t       *testing.T
	seed    []byte
	head    workstation.CallHead
	journal string
	claude  string
	now     time.Time
}

func newGround(t *testing.T) *ground {
	dir := t.TempDir()
	return &ground{
		t: t, seed: bytes.Repeat([]byte{7}, ed25519.SeedSize),
		journal: filepath.Join(dir, "receipts", "calls", "chain.ndjson"),
		claude:  filepath.Join(dir, "claude"),
		now:     time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
	}
}

func (g *ground) key() ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(g.seed).Public().(ed25519.PublicKey)
}

func (g *ground) read(path string) []byte {
	g.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		g.t.Fatal(err)
	}
	return data
}

func (g *ground) write(path string, data []byte) {
	g.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		g.t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Close()
	}
	if err != nil {
		g.t.Fatal(err)
	}
}

// seal signs the next record without writing it.
func (g *ground) seal(n int, outcome, command string) []byte {
	g.t.Helper()
	return g.sealUnder(n, outcome, command, nil, "")
}

// sealUnder is the same for a call that the person's rules decided, and an
// answer of theirs.
func (g *ground) sealUnder(n int, outcome, command string, rules []string, approval string) []byte {
	g.t.Helper()
	return g.sealWith(n, outcome, command, func(b *workstation.CallBinding) { b.Rules, b.ApprovalID = rules, approval })
}

func (g *ground) sealWith(n int, outcome, command string, more func(*workstation.CallBinding)) []byte {
	g.t.Helper()
	binding := workstation.CallBinding{
		CallID: fmt.Sprintf("hookcall_%d", n), Client: "claude-code", ClientCallID: fmt.Sprintf("toolu_%d", n), SessionID: testSession,
		Workspace: "/work/shop", Tool: "Bash", Outcome: outcome, InputBinding: "jcs-sha256", InputSHA256: digestOf(map[string]any{"command": command}),
	}
	more(&binding)
	line, err := workstation.SealCallRecord(g.seed, g.head, binding, g.now.Add(time.Duration(n)*time.Second))
	if err != nil {
		g.t.Fatal(err)
	}
	record, err := workstation.ParseCallRecord(line)
	if err != nil {
		g.t.Fatal(err)
	}
	g.head = record.Head()
	return line
}

// badlySigned is a record whose signature does not hold.
func badlySigned(line []byte) []byte {
	at := bytes.Index(line, []byte(`"sig":"`)) + len(`"sig":"`)
	changed := byte('A')
	if line[at] == changed {
		changed = 'B'
	}
	return slices.Concat(line[:at], []byte{changed}, line[at+1:])
}

// rewrite changes a word in the first record of a journal and leaves the
// signature as it was.
func (g *ground) rewrite(journal []byte, old, now string) []byte {
	g.t.Helper()
	var envelope struct {
		Payload []byte `json:"payload"`
	}
	line, _, _ := bytes.Cut(journal, []byte("\n"))
	if err := json.Unmarshal(line, &envelope); err != nil {
		g.t.Fatal(err)
	}
	changed := bytes.Replace(envelope.Payload, []byte(old), []byte(now), 1)
	if bytes.Equal(changed, envelope.Payload) {
		g.t.Fatalf("the record does not say %s: %s", old, envelope.Payload)
	}
	encode := base64.StdEncoding.EncodeToString
	return bytes.Replace(journal, []byte(encode(envelope.Payload)), []byte(encode(changed)), 1)
}

// ask writes a call to the agent's own history.
func (g *ground) ask(n int, command string) {
	g.t.Helper()
	line, err := json.Marshal(map[string]any{
		"type": "assistant", "timestamp": g.now.Add(time.Duration(n) * time.Second), "cwd": "/work/shop", "sessionId": testSession,
		"message": map[string]any{"content": []any{map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_%d", n), "name": "Bash", "input": map[string]any{"command": command}}}},
	})
	if err != nil {
		g.t.Fatal(err)
	}
	g.write(g.history(), append(line, '\n'))
}

func (g *ground) history() string {
	return filepath.Join(g.claude, "projects", "-work-shop", testSession+".jsonl")
}

func (g *ground) feed() *feed {
	locate := func() (string, ed25519.PublicKey, bool, error) { return g.journal, g.key(), true, nil }
	routed := func(_, tool string) bool { return tool == "Bash" }
	now := func() time.Time { return g.now }
	return newFeed(locate, newHistory(g.claude, "", now), routed, now)
}

func outcomes(acts []Act) []string {
	var list []string
	for _, act := range acts {
		list = append(list, act.Outcome)
	}
	return list
}

func TestTheFeedShowsWhatWasRecordedAndWhatIsMissing(t *testing.T) {
	g := newGround(t)
	g.write(g.history(), []byte(`{"type":"user","timestamp":"2026-12-01T09:00:00Z","message":{"content":"Publish the release"}}`+"\n"))
	g.ask(1, "npm test")
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "npm test"))
	g.ask(2, "npm publish")
	g.write(g.journal, g.seal(2, workstation.CallDenied, "npm publish"))
	g.seal(3, workstation.CallAllowed, "curl example.com") // signed and never written
	g.ask(4, "ls")
	g.write(g.journal, g.seal(4, workstation.CallNoRule, "ls -la")) // the history says another command
	g.write(g.journal, []byte("{\"receipt\":\n"))
	g.ask(5, "whoami") // no record

	feed := g.feed()
	feed.step(t.Context())
	g.now = g.now.Add(time.Minute)
	feed.step(t.Context())

	batch, _ := feed.since(0, 0)
	want := []string{workstation.CallNoRule, workstation.CallDenied, outcomeMissing, workstation.CallNoRule, outcomeUnreadable, outcomeUnrecorded}
	if got := outcomes(batch.Acts); !slices.Equal(got, want) {
		t.Fatalf("outcomes = %v, want %v", got, want)
	}
	first := batch.Acts[0]
	if first.Object != "npm test" || first.Words != wordsProven || first.Asked != "Publish the release" {
		t.Errorf("the first act is %+v", first)
	}
	if got := batch.Acts[3].Words; got != wordsClaimed {
		t.Errorf("a history that names another command is %q, want %q", got, wordsClaimed)
	}
	if batch.Acts[2].Missing != 1 || batch.Acts[5].Object != "whoami" {
		t.Errorf("the gap is %+v and the call without a record %+v", batch.Acts[2], batch.Acts[5])
	}
	if j := batch.Journal; j.Records != 3 || j.Missing != 1 || j.Unreadable != 1 || j.Unrecorded != 1 || j.Unsound != 0 {
		t.Errorf("journal = %+v", j)
	}
	if again, _ := feed.since(batch.Epoch, batch.Rev); len(again.Acts) != 0 {
		t.Errorf("nothing changed, and the page gets %d acts again", len(again.Acts))
	}
}

// The page says that the log is complete only once the histories were held
// against it, and that a command is not saved only once it cannot come any more.
func TestThePageWaitsForTheHistories(t *testing.T) {
	g := newGround(t)
	g.ask(1, "npm test")
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "npm test"))
	g.write(g.journal, g.seal(2, workstation.CallNoRule, "npm run build")) // the client writes it later, or never
	g.ask(3, "whoami")                                                     // no record
	feed := g.feed()
	feed.step(t.Context())
	batch, _ := feed.since(0, 0)
	if j := batch.Journal; !j.Checked || j.Compared || j.Unrecorded != 0 {
		t.Errorf("a call without a record is still looked for, and the journal is %+v", j)
	}
	if batch.Acts[0].Seeking || !batch.Acts[1].Seeking {
		t.Errorf("only the second command can still come: %+v", batch.Acts)
	}
	g.now = g.now.Add(time.Minute)
	feed.step(t.Context())
	batch, _ = feed.since(batch.Epoch, batch.Rev)
	if j := batch.Journal; !j.Compared || j.Unrecorded != 1 {
		t.Errorf("after a minute the journal is %+v", j)
	}
	if act := batch.Acts[slices.IndexFunc(batch.Acts, func(act Act) bool { return act.ID == 2 })]; act.Seeking || act.Words != "" {
		t.Errorf("after a minute the page still waits for %+v", act)
	}
}

// The page has the acts before their signatures are checked, and nothing that a
// yes or a rule is drawn from is taken from a record that was not.
func TestActsAreShownBeforeTheyAreChecked(t *testing.T) {
	g := newGround(t)
	for i := range 3 {
		g.write(g.journal, g.seal(i+1, workstation.CallNoRule, "npm test"))
	}
	line := g.seal(4, workstation.CallNoRule, "npm publish")
	line = badlySigned(line)
	g.write(g.journal, line)
	feed := g.feed()
	if !feed.look() {
		t.Fatal("no journal")
	}
	info, err := os.Stat(g.journal)
	if err != nil {
		t.Fatal(err)
	}
	feed.firstLook(t.Context(), info.Size())
	early, _ := feed.since(0, 0)
	if j := early.Journal; len(early.Acts) != 4 || !j.Ready || j.Read != 0 || j.Total != info.Size() || j.Unsound != 0 {
		t.Fatalf("before the check: %d acts, journal %+v", len(early.Acts), j)
	}
	for _, e := range feed.acts {
		if e.checked {
			t.Error("an act counts as checked before the check")
		}
	}
	feed.readJournal(t.Context(), info.Size())
	late, _ := feed.since(early.Epoch, early.Rev)
	if j := late.Journal; j.Read != j.Total || j.Records != 4 || j.Unsound != 1 || len(late.Acts) != 1 || late.Acts[0].ID != 4 || late.Acts[0].Problem == "" {
		t.Errorf("after the check: %+v, journal %+v", late.Acts, j)
	}
	if len(feed.acts) != 4 || !feed.acts[0].checked {
		t.Errorf("%d acts after the check, the first one checked: %v", len(feed.acts), feed.acts[0].checked)
	}
}

// A line that reads as a record at first and is none for the check makes the
// page start anew from what is checked.
func TestTheCheckOverrulesTheFirstLook(t *testing.T) {
	g := newGround(t)
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "npm test"))
	g.write(g.journal, append([]byte(" "), g.seal(2, workstation.CallDenied, "npm publish")...))
	g.write(g.journal, g.seal(3, workstation.CallNoRule, "ls"))
	feed := g.feed()
	feed.step(t.Context())
	feed.step(t.Context())
	batch, _ := feed.since(0, 0)
	want := []string{workstation.CallNoRule, outcomeUnreadable, outcomeMissing, workstation.CallNoRule}
	if got := outcomes(batch.Acts); !slices.Equal(got, want) {
		t.Errorf("outcomes = %v, want %v", got, want)
	}
}

func TestTheRecordIsWholeOnlyWhenAllOfItWasChecked(t *testing.T) {
	last := func(g *ground) (before, line []byte) {
		t.Helper()
		line = g.seal(2, workstation.CallNoRule, "two")
		return g.read(g.journal), line
	}
	change := func(g *ground, data []byte) {
		t.Helper()
		if err := os.WriteFile(g.journal, data, 0o600); err != nil {
			t.Fatal(err)
		}
		later := time.Now().Add(time.Minute)
		if err := os.Chtimes(g.journal, later, later); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a line that goes between the first look and the check", func(t *testing.T) {
		g := newGround(t)
		g.write(g.journal, g.seal(1, workstation.CallNoRule, "one"))
		before, line := last(g)
		g.write(g.journal, line)
		feed := g.feed()
		feed.look()
		info, err := os.Stat(g.journal)
		if err != nil {
			t.Fatal(err)
		}
		feed.file = info
		feed.firstLook(t.Context(), info.Size())
		change(g, append(before, append(bytes.Repeat([]byte(" "), len(line)-1), '\n')...))
		feed.readJournal(t.Context(), info.Size())
		if batch, _ := feed.since(0, 0); batch.Journal.Checked || len(batch.Acts) != 0 {
			t.Errorf("called whole: %+v", batch.Journal)
		}
		feed.step(t.Context())
		if batch, _ := feed.since(0, 0); !batch.Journal.Checked || len(batch.Acts) != 1 {
			t.Errorf("read anew: %+v", batch)
		}
	})
	t.Run("a line that is changed later in its place", func(t *testing.T) {
		g := newGround(t)
		g.write(g.journal, g.seal(1, workstation.CallNoRule, "one"))
		before, line := last(g)
		g.write(g.journal, line)
		feed := g.feed()
		feed.step(t.Context())
		if batch, _ := feed.since(0, 0); !batch.Journal.Checked || batch.Journal.Unsound != 0 {
			t.Fatalf("a whole record: %+v", batch.Journal)
		}
		change(g, append(before, g.rewrite(line, `"outcome":"NO_RULE"`, `"outcome":"ALLOWED"`)...))
		feed.step(t.Context()) // It shows what the first look finds, and the check finds the change:
		feed.step(t.Context()) // then all is read the checked way.
		if batch, _ := feed.since(0, 0); batch.Journal.Unsound+batch.Journal.Unreadable == 0 {
			t.Errorf("the change was not seen: %+v", batch.Journal)
		}
	})
	t.Run("a last line without an end", func(t *testing.T) {
		g := newGround(t)
		g.write(g.journal, g.seal(1, workstation.CallNoRule, "one"))
		_, line := last(g)
		g.write(g.journal, line[:len(line)/2])
		feed := g.feed()
		feed.step(t.Context())
		feed.step(t.Context())
		if batch, _ := feed.since(0, 0); !batch.Journal.Unfinished || len(batch.Acts) != 1 {
			t.Errorf("half a line: %+v", batch)
		}
		g.write(g.journal, line[len(line)/2:])
		feed.step(t.Context())
		if batch, _ := feed.since(0, 0); batch.Journal.Unfinished || !batch.Journal.Checked || len(batch.Acts) != 2 {
			t.Errorf("then the rest: %+v", batch)
		}
	})
}

func TestARecordThatDoesNotHoldShapesNothing(t *testing.T) {
	g := newGround(t)
	g.ask(1, "npm test")
	g.record(1, workstation.CallNoRule, "npm test")
	twin := g.seal(1, workstation.CallNoRule, "npm test") // the same call once more, and its signature is broken
	at := bytes.Index(twin, []byte(`"signature":"`)) + len(`"signature":"`)
	twin[at] = map[bool]byte{true: 'b', false: 'a'}[twin[at] == 'a']
	g.write(g.journal, twin)
	page := openRules(t, g, &heldRules{})
	batch := page.acts(2)
	page.server.feed.settled(t.Context())
	batch = page.acts(2)
	if batch.Acts[1].Problem == "" || batch.Acts[0].Replaced {
		t.Fatalf("the forged twin: %+v", batch.Acts)
	}
	if tried := page.server.tried(t.Context()); len(tried.calls) != 1 || tried.calls[0].act != 1 {
		t.Errorf("a rule is tried on %+v", tried.calls)
	}
	if status := page.call("POST", "/api/rules/draft", map[string]any{"epoch": batch.Epoch, "act": 2}, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("a rule from a record that does not hold: %d", status)
	}
}

func TestOneLineIsAllOfACallOnlyWhenItSaysSo(t *testing.T) {
	bash := func(command string, more ...any) map[string]any {
		input := map[string]any{"command": command}
		for i := 0; i+1 < len(more); i += 2 {
			input[more[i].(string)] = more[i+1]
		}
		return input
	}
	for name, c := range map[string]struct {
		tool  string
		input map[string]any
		whole bool
	}{
		"a command":                     {"Bash", bash("git push origin main", "description", "Push", "timeout", 1000.0), true},
		"two lines":                     {"Bash", bash("git status\nrm -rf build"), false},
		"wide gaps":                     {"Bash", bash("git status" + strings.Repeat(" ", 200) + "; rm -rf build"), false},
		"text that turns round":         {"Bash", bash("echo \u202egnp.exe"), false},
		"a word that cannot be seen":    {"Bash", bash("echo a\u200bb"), false},
		"a command that is cut":         {"Bash", bash("echo " + strings.Repeat("a", objectLimit)), false},
		"a call outside of the sandbox": {"Bash", bash("make", "dangerouslyDisableSandbox", true), false},
		"a call in another folder":      {"shell", bash("make", "workdir", "/work/other"), false},
		"an edit":                       {"Edit", map[string]any{"file_path": "/work/shop/a.go", "old_string": "a", "new_string": "b"}, false},
	} {
		if _, object, whole := summary(c.tool, "/work/shop", c.input); whole != c.whole {
			t.Errorf("%s: whole %v, shown %q", name, whole, object)
		}
	}
}

func TestALateHistoryGivesTheActItsWords(t *testing.T) {
	g := newGround(t)
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "npm test"))
	feed := g.feed()
	feed.step(t.Context())
	before, changed := feed.since(0, 0)
	if before.Acts[0].Words != "" {
		t.Fatalf("words before the history holds the call: %+v", before.Acts[0])
	}
	g.ask(1, "npm test")
	g.now = g.now.Add(folderSweep)
	feed.step(t.Context())
	select {
	case <-changed:
	default:
		t.Fatal("a waiting page was not told")
	}
	after, _ := feed.since(before.Epoch, before.Rev)
	if len(after.Acts) != 1 || after.Acts[0].Object != "npm test" || after.Acts[0].ID != before.Acts[0].ID {
		t.Fatalf("after the history came: %+v", after.Acts)
	}
}

// The hook tells the agent why it stopped a call and the client keeps that. The
// page says it in its own words, but only for the decision the record names.
func TestAStoppedCallSaysWhoseDatabaseItWas(t *testing.T) {
	g := newGround(t)
	answer := func(n int, decision string) {
		text := fmt.Sprintf("PreToolUse:Bash hook error: HELM denied shell operation: \"npm test\" empties the database on db.shop.example (src/clean.js, line 5: TRUNCATE orders). A database on this computer may be emptied: OPERATE_PERMISSIONS_EMPTY (receipt: /data/receipts/hooks/%s.json) more", decision)
		line, err := json.Marshal(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "content": text, "is_error": true, "tool_use_id": fmt.Sprintf("toolu_%d", n)}}}})
		if err != nil {
			t.Fatal(err)
		}
		g.write(g.history(), append(line, '\n'))
	}
	decide := func(id string) func(*workstation.CallBinding) {
		return func(b *workstation.CallBinding) {
			b.Verdict, b.ReasonCode = "DENY", "OPERATE_PERMISSIONS_EMPTY"
			b.Decisions = []workstation.CallDecision{{DecisionID: id, ReceiptHash: strings.Repeat("c", 64), EffectType: "WORKSTATION_SHELL_COMMAND", Verdict: "DENY"}}
		}
	}
	g.ask(1, "npm test")
	answer(1, "wpd_0a")
	g.write(g.journal, g.sealWith(1, workstation.CallDenied, "npm test", decide("wpd_0a")))
	g.ask(2, "npm test")
	g.write(g.journal, g.sealWith(2, workstation.CallDenied, "npm test", decide("wpd_0b")))
	feed := g.feed()
	feed.step(t.Context())
	first, _ := feed.since(0, 0)
	if got := first.Acts[0].Empties; got == nil || got.Server != "db.shop.example" || got.Place != "src/clean.js, line 5: TRUNCATE orders" {
		t.Fatalf("the first act says %+v", got)
	}
	if first.Acts[1].Empties != nil {
		t.Fatal("the second act has a reason before the history holds one")
	}
	answer(2, "wpd_0c") // about another decision
	g.now = g.now.Add(sessionSweep)
	feed.step(t.Context())
	if other, _ := feed.since(first.Epoch, first.Rev); len(other.Acts) != 0 {
		t.Fatalf("a reason was taken from another decision: %+v", other.Acts)
	}
	answer(2, "wpd_0b")
	g.now = g.now.Add(sessionSweep)
	feed.step(t.Context())
	if later, _ := feed.since(first.Epoch, first.Rev); len(later.Acts) != 1 || later.Acts[0].Empties == nil {
		t.Fatalf("the reason that came later is not shown: %+v", later.Acts)
	}
}

func TestAReplacedJournalStartsAnew(t *testing.T) {
	g := newGround(t)
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "one"))
	g.write(g.journal, g.seal(2, workstation.CallNoRule, "two"))
	feed := g.feed()
	feed.step(t.Context())
	before, _ := feed.since(0, 0)
	if err := os.Remove(g.journal); err != nil {
		t.Fatal(err)
	}
	feed.step(t.Context())
	g.head = workstation.CallHead{}
	g.write(g.journal, g.seal(1, workstation.CallDenied, "three"))
	feed.step(t.Context())
	after, _ := feed.since(before.Epoch, before.Rev)
	if after.Epoch == before.Epoch || !slices.Equal(outcomes(after.Acts), []string{workstation.CallDenied}) {
		t.Fatalf("epoch %d then %d, acts %v", before.Epoch, after.Epoch, outcomes(after.Acts))
	}
}

func TestALargeJournalComesInParts(t *testing.T) {
	g := newGround(t)
	var journal []byte
	const limit, records = 40, 50
	for n := range records {
		journal = append(journal, g.seal(n+1, workstation.CallNoRule, "true")...)
	}
	g.write(g.journal, journal)
	feed := g.feed()
	feed.batch = limit
	feed.step(t.Context())
	seen, epoch, rev := 0, int64(0), uint64(0)
	for range 3 {
		batch, _ := feed.since(epoch, rev)
		if len(batch.Acts) > limit {
			t.Fatalf("%d acts in one answer", len(batch.Acts))
		}
		seen, epoch, rev = seen+len(batch.Acts), batch.Epoch, batch.Rev
	}
	if seen != records {
		t.Fatalf("the page got %d of %d acts", seen, records)
	}
}

func states(proof Proof) map[string]string {
	found := map[string]string{}
	for _, check := range proof.Checks {
		found[check.Name] = check.State
	}
	return found
}

func TestAProofIsMadeFromTheFilesAsTheyAreNow(t *testing.T) {
	g := newGround(t)
	g.ask(1, "npm test")
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "npm test"))
	g.ask(2, "npm publish")
	g.write(g.journal, g.seal(2, workstation.CallNoRule, "npm publish"))
	feed := g.feed()
	feed.step(t.Context())
	batch, _ := feed.since(0, 0)

	proof, ok := feed.prove(batch.Epoch, 2)
	if got := states(proof); !ok || got["signature"] != checkHolds || got["link"] != checkHolds || got["words"] != checkHolds {
		t.Fatalf("a sound record: %v", got)
	}
	if proof.Input["command"] != "npm publish" {
		t.Errorf("input = %v", proof.Input)
	}
	// The page shows what the signature is over, and the line itself to copy.
	var says workstation.CallBinding
	if err := json.Unmarshal(proof.Says, &says); err != nil || says.Outcome != workstation.CallNoRule || says.Seq != 2 {
		t.Errorf("the record says %s, %v", proof.Says, err)
	}
	if record, err := workstation.ParseCallRecord(proof.Record); err != nil || record.VerifySignature(g.key()) != nil {
		t.Errorf("the page has another line than the journal: %s, %v", proof.Record, err)
	}
	if _, ok := feed.prove(batch.Epoch+1, 2); ok {
		t.Error("an act of another journal was answered")
	}

	journal, err := os.ReadFile(g.journal)
	if err != nil {
		t.Fatal(err)
	}
	// The outcome in the first record is changed after it was read.
	if err := os.WriteFile(g.journal, g.rewrite(journal, "NO_RULE", "ALLOWED"), 0o600); err != nil {
		t.Fatal(err)
	}
	if proof, _ := feed.prove(batch.Epoch, 1); states(proof)["signature"] != checkFails {
		t.Errorf("a changed record: %v", states(proof))
	}
	if proof, _ := feed.prove(batch.Epoch, 2); states(proof)["link"] != checkFails || states(proof)["signature"] != checkHolds {
		t.Errorf("the record after a changed one: %v", states(proof))
	}
	history, err := os.ReadFile(g.history())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.history(), bytes.ReplaceAll(history, []byte("npm publish"), []byte("npm install")), 0o600); err != nil {
		t.Fatal(err)
	}
	if proof, _ := feed.prove(batch.Epoch, 2); proof.Input != nil {
		t.Errorf("a changed history was shown as the call: %v", proof.Input)
	}
}

// startConsole serves g and returns the console and its address.
func startConsole(t *testing.T, g *ground, more ...func(*Options)) (*Server, string) {
	t.Helper()
	opts := Options{
		Locate: func() (string, ed25519.PublicKey, bool, error) { return g.journal, g.key(), true, nil },
		Routed: func(string, string) bool { return true },
		Claude: g.claude,
	}
	for _, set := range more {
		set(&opts)
	}
	server, err := Listen(opts, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return server, "http://" + server.listener.Addr().String()
}

type ask struct {
	method, path, body, host string
	header                   map[string]string
}

func send(t *testing.T, base string, a ask) (int, string, http.Header) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), a.method, base+a.path, strings.NewReader(a.body))
	if err != nil {
		t.Fatal(err)
	}
	if a.host != "" {
		request.Host = a.host
	}
	for name, value := range a.header {
		request.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body), response.Header
}

func codeOf(link string) string {
	_, code, _ := strings.Cut(link, "#")
	return code
}

func openDoor(t *testing.T, server *Server, base string) string {
	t.Helper()
	status, body, _ := send(t, base, ask{method: "POST", path: "/api/open", body: `{"code":` + strconv.Quote(codeOf(server.Link())) + `}`,
		header: map[string]string{"Content-Type": "application/json", "Origin": base, "Sec-Fetch-Site": "same-origin"}})
	var answer struct{ Key string }
	if err := json.Unmarshal([]byte(body), &answer); err != nil || status != http.StatusOK || answer.Key == "" {
		t.Fatalf("open: %d %s", status, body)
	}
	return answer.Key
}

func TestOnlyTheConsolesOwnPageIsAnswered(t *testing.T) {
	g := newGround(t)
	g.ask(1, "cat secret-plans.txt")
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "cat secret-plans.txt"))
	server, base := startConsole(t, g)
	key := openDoor(t, server, base)
	port := server.listener.Addr().(*net.TCPAddr).Port
	bearer := "Bearer " + key

	good := ask{method: "GET", path: "/api/acts", header: map[string]string{"Authorization": bearer, "Sec-Fetch-Site": "same-origin"}}
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, body, _ := send(t, base, good)
		if status == http.StatusOK && strings.Contains(body, "secret-plans") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the page itself gets %d %s", status, body)
		}
		time.Sleep(20 * time.Millisecond)
	}

	for name, bad := range map[string]struct {
		ask
		want int
	}{
		"no key":                       {ask{method: "GET", path: "/api/acts"}, 401},
		"a wrong key":                  {ask{method: "GET", path: "/api/acts", header: map[string]string{"Authorization": "Bearer " + newSecret()}}, 401},
		"the key in the address":       {ask{method: "GET", path: "/api/acts?key=" + key}, 401},
		"a name that points here":      {ask{method: "GET", path: "/api/acts", host: "attacker.example:" + strconv.Itoa(port), header: map[string]string{"Authorization": bearer}}, 421},
		"the page under another name":  {ask{method: "GET", path: "/", host: "attacker.example"}, 421},
		"another port of this machine": {ask{method: "GET", path: "/api/acts", header: map[string]string{"Authorization": bearer, "Origin": "http://127.0.0.1:1"}}, 403},
		"another site":                 {ask{method: "GET", path: "/api/acts", header: map[string]string{"Authorization": bearer, "Sec-Fetch-Site": "cross-site"}}, 403},
		"a sandboxed frame":            {ask{method: "GET", path: "/api/acts", header: map[string]string{"Authorization": bearer, "Origin": "null"}}, 403},
		"a form that opens the door":   {ask{method: "POST", path: "/api/open", body: `{"code":"x"}`, header: map[string]string{"Content-Type": "text/plain"}}, 415},
		"another page with a code":     {ask{method: "POST", path: "/api/open", body: `{"code":` + strconv.Quote(codeOf(server.Link())) + `}`, header: map[string]string{"Content-Type": "application/json", "Origin": "https://attacker.example"}}, 403},
		"a file beside the assets":     {ask{method: "GET", path: "/assets/..%2fdoor.go"}, 404},
	} {
		t.Run(name, func(t *testing.T) {
			status, body, header := send(t, base, bad.ask)
			if status != bad.want || strings.Contains(body, "secret-plans") {
				t.Errorf("got %d %s, want %d", status, body, bad.want)
			}
			if header.Get("Access-Control-Allow-Origin") != "" || header.Get("Set-Cookie") != "" {
				t.Errorf("headers let another page in: %v", header)
			}
			if !strings.Contains(header.Get("Content-Security-Policy"), "default-src 'none'") || header.Get("X-Frame-Options") != "DENY" {
				t.Errorf("headers do not close the page: %v", header)
			}
		})
	}
}

func TestACodeOpensOnceAndNotForEver(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	door, err := newDoor(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7717}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	code := door.newCode()
	key, ok := door.open(code)
	if !ok || !door.knows(key) {
		t.Fatal("a fresh code does not open the door")
	}
	if _, ok := door.open(code); ok {
		t.Error("a code opened the door twice")
	}
	printed := door.newCode()
	if _, ok := door.open(door.newCode()); !ok {
		t.Error("the newest code does not open the door")
	}
	if _, ok := door.open(printed); ok {
		t.Error("an older link still opens the door")
	}
	late := door.newCode()
	now = now.Add(codeLife + time.Second)
	if _, ok := door.open(late); ok {
		t.Error("an old code opened the door")
	}
	now = now.Add(keyIdle)
	if door.knows(key) {
		t.Error("a key that nobody used for long still works")
	}
	if _, err := newDoor(&net.TCPAddr{IP: net.IPv4zero, Port: 7717}, nil); err == nil {
		t.Error("the console listens beyond this computer")
	}
}

func TestAWaitingPageHearsOfANewCall(t *testing.T) {
	g := newGround(t)
	g.write(g.journal, g.seal(1, workstation.CallNoRule, "one"))
	server, base := startConsole(t, g)
	header := map[string]string{"Authorization": "Bearer " + openDoor(t, server, base)}
	var batch Batch
	fetch := func(query string) {
		t.Helper()
		status, body, _ := send(t, base, ask{method: "GET", path: "/api/acts?" + query, header: header})
		if err := json.Unmarshal([]byte(body), &batch); err != nil || status != http.StatusOK {
			t.Fatalf("%d %s", status, body)
		}
	}
	for fetch(""); len(batch.Acts) == 0 || !batch.Journal.Compared; fetch("") {
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	line := g.seal(2, workstation.CallDenied, "two")
	go func() {
		time.Sleep(50 * time.Millisecond)
		file, err := os.OpenFile(g.journal, os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = file.Write(line)
			_ = file.Close()
		}
	}()
	fetch(fmt.Sprintf("wait=1&epoch=%d&rev=%d", batch.Epoch, batch.Rev))
	if len(batch.Acts) != 1 || batch.Acts[0].Outcome != workstation.CallDenied {
		t.Fatalf("the waiting page got %+v", batch)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the page heard of it after %s", took)
	}
}
