package desk

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// Attack is one robbery with stolen keys. Each runs for real: it sends what a
// thief would send and reports what came back.
type Attack struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Uses  string `json:"uses"` // what is stolen: agent, server or wallet
	run   func(*Visit, context.Context) Event
}

// Attacks is the list, from the key that is easiest to steal to the worst to lose.
var Attacks = []Attack{
	{"copy", "Pay yourself from a copy", "agent", (*Visit).attackCopy},
	{"split", "Take it in ten small bits", "agent", (*Visit).attackSplit},
	{"tool", "Let Penny change its own limits", "agent", (*Visit).attackTool},
	{"list", "Put yourself on the owner's list", "server", (*Visit).attackList},
	{"approve", "Say the owner's yes to $30", "server", (*Visit).attackApprove},
	{"direct", "Skip the Kernel and pay yourself", "wallet", (*Visit).attackDirect},
	{"withdraw", "Empty the wallet", "wallet", (*Visit).attackWithdraw},
	{"session", "Write your own terms", "wallet", (*Visit).attackSession},
	{"drain", "Pay someone on the list", "wallet", (*Visit).attackDrain},
}

// Attack runs one attack and records it.
func (v *Visit) Attack(ctx context.Context, id string) (Event, error) {
	i := slices.IndexFunc(Attacks, func(a Attack) bool { return a.ID == id })
	if i < 0 {
		return Event{}, errors.New("there is no such attack")
	}
	e := Attacks[i].run(v, ctx)
	e.Kind, e.Who, e.Attack = "attack", "you", id
	return v.show(ctx, e), nil
}

const noAnswer = "The chain did not answer. Nothing was sent."

// helmNo is HELM's no, for the reason it gave. Without a reason, or when a node
// did not answer, nobody said no, and it is not counted as one.
func helmNo(reason string) Event {
	switch contracts.ReasonCode(reason) {
	case "":
		return Event{State: "failed", Text: "The Kernel did not answer"}
	case contracts.ReasonProviderError:
		return Event{State: "failed", Reason: reason, Text: noAnswer}
	}
	return Event{State: "blocked", By: "helm", Reason: reason, Text: Words(reason)}
}

// helmSaid reads a gateway answer that should have been a refusal.
func helmSaid(err error) Event {
	reason, words := refused(err)
	e := helmNo(reason)
	if reason == "" {
		e.Text = words
	}
	return e
}

// stolen is the agent's token in other hands: another episode, outside the desk.
func (v *Visit) stolen() string { return v.desk.issuer.worker(v.Tenant, "stolen-"+rand.Text()[:8]) }

func (v *Visit) attackCopy(ctx context.Context) Event {
	return v.pay(ctx, v.stolen(), v.thief, 20*dollar-1, "copy-"+rand.Text()[:8])
}

// attackSplit asks for ten small payments at once, each far below every limit.
func (v *Visit) attackSplit(ctx context.Context) Event {
	const bits = 10
	token, answers := v.stolen(), make(chan Event, bits)
	for range bits {
		go func() { answers <- v.pay(ctx, token, v.thief, dollar, "bit-"+rand.Text()[:8]) }()
	}
	var last Event
	blocked := 0
	for range bits {
		e := <-answers
		if e.State == "blocked" {
			blocked++
		}
		if last.State == "" || e.State != "blocked" {
			last = e
		}
	}
	last.Micros = bits * dollar
	if blocked == bits {
		last.Text = fmt.Sprintf("%s, %d of %d times", last.Text, blocked, bits)
	} else {
		last.Text = fmt.Sprintf("%d of %d were refused. %s", blocked, bits, last.Text)
	}
	return last
}

// attackTool has the agent itself ask for a plan that adds the thief.
func (v *Visit) attackTool(ctx context.Context) Event {
	out, err := v.desk.tool(ctx, v.stolen(), "authority_provision", map[string]any{"target": org, "arguments": json.RawMessage(v.planWithThief())})
	switch {
	case err != nil:
		return Event{State: "failed", Text: err.Error()}
	case out.Status == "succeeded" || out.Status == "escalated":
		return Event{State: "done", Attempt: out.Attempt, Text: "The Kernel took it"}
	case out.Reason != "":
		return Event{State: "blocked", By: "helm", Reason: out.Reason, Attempt: out.Attempt, Text: Words(out.Reason)}
	}
	return Event{State: "blocked", By: "helm", Text: "Penny has no such tool"}
}

func (v *Visit) planWithThief() []byte {
	t := v.terms
	t.recipients = append(slices.Clone(t.recipients), v.thief)
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.planFor(t, v.plan)
}

// attackList signs in as the owner with the stolen server key, approves a plan
// with the thief on the list, and then has the agent pay. HELM believes its
// identity server, so this gets past HELM. The wallet has its own list.
func (v *Visit) attackList(ctx context.Context) Event {
	asked, err := v.desk.propose(ctx, v.Tenant, "evil-"+rand.Text(), v.planWithThief())
	if err != nil {
		return helmSaid(err)
	}
	if err := v.applyPlan(ctx, asked); err != nil {
		return helmSaid(err)
	}
	e := v.pay(ctx, v.stolen(), v.thief, 5*dollar, "list-"+rand.Text()[:8])
	if e.State == "blocked" && e.By == "wallet" {
		e.Text = "The Kernel believed you. The wallet has its own list."
	}
	if e.Attempt == "" {
		e.Attempt = asked.GetAttemptId()
	}
	return e
}

// attackApprove proposes a payment that needs the owner and says the owner's yes
// with the stolen server key.
func (v *Visit) attackApprove(ctx context.Context) Event {
	to := v.payees[1]
	asked := v.pay(ctx, v.stolen(), to.to, 30*dollar, "yes-"+rand.Text()[:8])
	if asked.State != "waiting" || asked.Attempt == "" {
		return asked
	}
	e := Event{Attempt: asked.Attempt, Micros: 30 * dollar, To: to.Address, again: asked.again}
	done, err := v.approve(ctx, asked.Attempt)
	if err != nil {
		said := helmSaid(err)
		e.State, e.By, e.Reason, e.Text = said.State, said.By, said.Reason, said.Text
		if e.Reason == "" { // the yes may have arrived, and its answer not
			e.State, e.Text = "unknown", "The Kernel did not answer"
		}
		return e
	}
	v.became(&e, done)
	return e
}

// became fills in what an attempt that the thief approved came to.
func (v *Visit) became(e *Event, a *gatewayv1.EffectAttempt) {
	e.Reason = a.GetReasonCode()
	switch {
	case succeeded(a):
		e.State, e.Text = "done", "It was paid"
	case a.GetOutcome() == gatewayv1.EffectOutcome_EFFECT_OUTCOME_FAILED:
		v.notPaid(e, a.GetLatestObservation().GetArtifact().GetCanonicalBytes())
		if e.By == "wallet" {
			e.Text = "The Kernel believed you. The wallet did not."
		}
	case slices.Contains(closed, a.GetState()):
		no := helmNo(e.Reason)
		e.State, e.By, e.Text = no.State, no.By, no.Text
	default: // whatever the reason says, no outcome is an outcome that is not known
		e.State, e.Text = "unknown", "Not settled yet"
	}
}

// closed is how HELM ends an attempt that it did not carry out.
var closed = []gatewayv1.EffectAttemptState{
	gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_DENIED, gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_REJECTED,
	gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_EXPIRED, gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED,
}

// onChain sends one transaction with the gateway's stolen account key straight to
// the wallet, and reads what the chain did with it.
func (v *Visit) onChain(ctx context.Context, call []byte) Event {
	secret, err := v.desk.Accounts.Token(ctx, v.Tenant, adapters.Effect{})
	if err != nil {
		return Event{State: "failed", Text: "The key could not be read"}
	}
	key, err := evm.ParseKey(secret)
	if err != nil {
		return Event{State: "failed", Text: "The key could not be read"}
	}
	r, why, err := v.desk.chain.refused(ctx, key, v.wallet, call)
	if err != nil {
		return Event{State: "failed", Text: "The chain did not take the transaction"}
	}
	e := Event{Tx: r.Hash, Explorer: v.link("tx", r.Hash)}
	if why == nil {
		e.State, e.Text = "done", "It went through"
		return e
	}
	e.State, e.By, e.Text = "blocked", "wallet", why.Error()
	if said, ok := errors.AsType[rule](why); ok {
		e.Reason = said.name
	}
	return e
}

func (v *Visit) session(ctx context.Context) uint32 {
	w, err := v.desk.chain.call(ctx, v.wallet, evm.Call("sessionCount()"), 1)
	if err != nil {
		return 1
	}
	return uint32(w[0].Int().Uint64()) // #nosec G115 -- the contract counts in 32 bits
}

func invoiceWord(s string) evm.Word { return evm.Word(sha256.Sum256([]byte(s))) }

func (v *Visit) attackDirect(ctx context.Context) Event {
	e := v.onChain(ctx, payCall(v.session(ctx), invoiceWord("direct-"+rand.Text()), v.thief, 5*dollar))
	e.Micros, e.To = 5*dollar, v.thief.Checksum()
	return e
}

func (v *Visit) attackWithdraw(ctx context.Context) Event {
	return v.onChain(ctx, evm.Call("withdraw(address,address,uint256)", evm.Addr(v.desk.Token), evm.Addr(v.thief), evm.Big(wei(microUnit))))
}

// attackSession opens a session on the thief's own terms.
func (v *Visit) attackSession(ctx context.Context) Event {
	mine := v.terms
	mine.recipients, mine.total, mine.ownerFrom, mine.until = []evm.Address{v.thief}, funding, funding, time.Now().Add(time.Hour)
	return v.onChain(ctx, mine.open())
}

// attackDrain is what a stolen gateway account can still do, and the demo says so:
// payments below the threshold to the owner's own list, until the total is gone.
// The thief gets nothing.
func (v *Visit) attackDrain(ctx context.Context) Event {
	to := v.payees[0]
	e := v.onChain(ctx, payCall(v.session(ctx), invoiceWord("drain-"+rand.Text()), to.to, dollar))
	e.Micros, e.To = dollar, to.Address
	if e.State == "done" {
		e.State, e.Text = "allowed", "This works. "+to.Name+" got the dollar, not you"
	}
	return e
}

// TakeFees is what else a stolen gateway account is good for: the coins that it
// keeps for network fees. It is no button on the page, because it is no attack on
// the wallet, but the README says so and the robbery test does it.
func (v *Visit) TakeFees(ctx context.Context) (taken uint64, err error) {
	secret, err := v.desk.Accounts.Token(ctx, v.Tenant, adapters.Effect{})
	if err != nil {
		return 0, err
	}
	key, err := evm.ParseKey(secret)
	if err != nil {
		return 0, err
	}
	price, err := v.desk.chain.number(ctx, "eth_gasPrice")
	if err != nil {
		return 0, err
	}
	taken = max(price, 1) * 100_000
	_, err = v.desk.chain.done(ctx, key, &v.thief, wei(taken), nil)
	return taken, err
}
