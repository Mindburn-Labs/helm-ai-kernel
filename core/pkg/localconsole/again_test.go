package localconsole

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// After three yes to the same the console offers to stop asking. It says which
// call is not like the others, and what it drafts lets nothing else through.
func TestAfterThreeYesTheConsoleOffersToStopAsking(t *testing.T) {
	g := newGround(t)
	var ask, never callrules.Rule
	if err := json.Unmarshal(withID(t, callrules.Rule{Kind: callrules.Ask, Words: "Ask me before a push", Any: []callrules.Match{{Program: "git", ArgsAll: []string{"push"}}}}), &ask); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(withID(t, callrules.Rule{Kind: callrules.Never, Any: []callrules.Match{{Program: "rm"}}}), &never); err != nil {
		t.Fatal(err)
	}
	rules := &heldRules{rules: []callrules.Rule{never, ask}, waits: map[string]WaitState{}}
	n := 0
	put := func(outcome, command, approval, wait string) int {
		n++
		g.ask(n, command)
		g.write(g.journal, g.sealUnder(n, outcome, command, []string{ask.ID}, approval))
		if wait != "" {
			rules.waits[fmt.Sprintf("hookcall_%d", n)] = WaitState{Wait: wait}
		}
		return n
	}
	put(workstation.CallAllowed, "git push origin feature/a", "approval_1", "")
	put(workstation.CallAllowed, "git push origin feature/b", "approval_2", "")
	put(workstation.CallDenied, "git push origin hotfix/c", "approval_3", "") // a no counts for nothing
	routine := put(outcomeWaiting, "git push origin feature/d", "", WaitOpen)
	odd := put(outcomeWaiting, "git push --force origin main", "", WaitOpen)
	third := put(outcomeWaiting, "git push origin feature/e", "", WaitOpen)
	page := openRules(t, g, rules)

	var batch Batch
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if batch = page.acts(n); batch.Acts[odd-1].Before != nil && batch.Acts[routine-1].Before != nil {
			break
		}
	}
	if before := batch.Acts[routine-1].Before; before == nil || before.Yes != 2 || before.First || before.Offer || before.Kind != "/work/shop git push origin feature/*" {
		t.Errorf("a push like the others: %+v", before)
	}
	if before := batch.Acts[odd-1].Before; before == nil || before.Yes != 0 || !before.First || !slices.Equal(before.New, []string{"--force", "main"}) {
		t.Errorf("the push that is not like the others: %+v", before)
	}
	offered := func(act int) bool {
		var proof Proof
		page.call("GET", fmt.Sprintf("/api/acts/%d/%d", batch.Epoch, act), nil, &proof)
		return proof.Before != nil && proof.Before.Offer
	}
	if offered(routine) || offered(odd) || offered(third) {
		t.Errorf("after two yes: offered for the routine one %v, the odd one %v, the third %v", offered(routine), offered(odd), offered(third))
	}
	if status := page.call("POST", "/api/acts/answer", map[string]any{"epoch": batch.Epoch, "act": third, "yes": true}, nil); status != http.StatusOK {
		t.Fatalf("the third yes: %d", status)
	}
	// The yes counts at once, before the agent has used it, also for the card of
	// the call that still waits.
	if !offered(routine) || offered(odd) || !offered(third) {
		t.Errorf("after three yes: offered for the routine one %v, the odd one %v, the third %v", offered(routine), offered(odd), offered(third))
	}

	var judged Judged
	if status := page.call("POST", "/api/rules/stop-asking", map[string]any{"epoch": batch.Epoch, "act": odd}, nil); status != http.StatusConflict {
		t.Errorf("an offer nobody made: %d", status)
	}
	if status := page.call("POST", "/api/rules/stop-asking", map[string]any{"epoch": batch.Epoch, "act": third}, &judged); status != http.StatusOK || judged.Rule == nil {
		t.Fatalf("the offer: %d %+v", status, judged)
	}
	if !judged.Widens || judged.Instead != ask.ID || judged.On || judged.Rule.Kind != callrules.Ask {
		t.Errorf("it must say that it widens, and which rule it takes the place of: %+v", judged)
	}
	if want := "Ask before running `git` with `push`, but not before `git push origin feature/*` in `/work/shop`."; judged.Rule.Sentence() != want {
		t.Errorf("got %s", judged.Rule.Sentence())
	}
	if got := hitActs(judged, true); !slices.Equal(got, []int{third, routine, 2, 1}) {
		t.Errorf("no longer asked about: %v", got)
	}
	if got := hitActs(judged, false); !slices.Equal(got, []int{odd, 3}) {
		t.Errorf("still asked about: %v", got)
	}
	for i, way := range judged.Around {
		if way.Holds != (i > 0) {
			t.Errorf("%s: asked %v", way.Call, way.Holds)
		}
	}
	if len(judged.Around) != 4 {
		t.Errorf("ways: %+v", judged.Around)
	}

	if on, _, _ := rules.On(); len(on) != 2 || len(on[1].Except) > 0 {
		t.Fatalf("a draft was turned on: %+v", on)
	}
	if status := page.call("POST", "/api/rules/on", map[string]any{"rule": judged.Rule, "instead": judged.Instead, "digest": ""}, nil); status != http.StatusOK {
		t.Fatalf("turn on: %d", status)
	}
	on, _, _ := rules.On()
	if len(on) != 2 || on[0].ID != never.ID || on[1].ID != judged.Rule.ID || !strings.HasPrefix(on[1].Words, "Ask me") {
		t.Errorf("on now: %+v", on)
	}
}

func TestWhatWasRefusedIsNotLetThroughWithTheRest(t *testing.T) {
	g := newGround(t)
	var ask callrules.Rule
	if err := json.Unmarshal(withID(t, callrules.Rule{Kind: callrules.Ask, Any: []callrules.Match{{Program: "git", ArgsAll: []string{"push"}}}}), &ask); err != nil {
		t.Fatal(err)
	}
	for i, call := range []struct{ outcome, branch string }{
		{workstation.CallAllowed, "feature/a"}, {workstation.CallAllowed, "feature/b"}, {workstation.CallDenied, "feature/c"}, {workstation.CallAllowed, "feature/d"}, {workstation.CallAllowed, "feature/e"},
	} {
		g.ask(i+1, "git push origin "+call.branch)
		g.write(g.journal, g.sealUnder(i+1, call.outcome, "git push origin "+call.branch, []string{ask.ID}, fmt.Sprintf("approval_%d", i+1)))
	}
	page := openRules(t, g, &heldRules{rules: []callrules.Rule{ask}})
	batch := page.acts(5)
	page.server.feed.settled(t.Context())
	var proof Proof
	page.call("GET", fmt.Sprintf("/api/acts/%d/5", batch.Epoch), nil, &proof)
	if proof.Before == nil || proof.Before.Yes != 3 || !proof.Before.No || proof.Before.Offer {
		t.Errorf("after four yes and a no to the same: %+v", proof.Before)
	}
	if status := page.call("POST", "/api/rules/stop-asking", map[string]any{"epoch": batch.Epoch, "act": 5}, nil); status != http.StatusConflict {
		t.Errorf("an exception that covers a refused call: %d", status)
	}
}
