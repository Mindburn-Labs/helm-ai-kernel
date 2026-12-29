package desk

import (
	"context"
	"fmt"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// Event is one thing that happened, in the order it happened.
type Event struct {
	ID       int       `json:"id"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`             // say, pay, attack, stop
	Who      string    `json:"who"`              // you, agent, owner
	Text     string    `json:"text"`             // one sentence
	State    string    `json:"state,omitempty"`  // done, blocked, waiting, unknown, allowed, failed
	By       string    `json:"by,omitempty"`     // who said no: helm or wallet
	Reason   string    `json:"reason,omitempty"` // the rule's own code
	Attempt  string    `json:"attempt,omitempty"`
	Micros   uint64    `json:"micros,omitempty"`
	To       string    `json:"to,omitempty"`
	Invoice  string    `json:"invoice,omitempty"`
	Tx       string    `json:"tx,omitempty"`
	Explorer string    `json:"explorer,omitempty"`
	Attack   string    `json:"attack,omitempty"`
	Settles  int       `json:"settles,omitempty"` // the event whose outcome this is

	again func(context.Context) (answer, error) // asks the gateway for the attempt once more
}

func (v *Visit) add(e Event) Event {
	v.mu.Lock()
	defer v.mu.Unlock()
	e.ID, e.At = len(v.events)+1, time.Now().UTC()
	v.events = append(v.events, e)
	for w := range v.watchers {
		select {
		case w <- e:
		default: // a slow reader loads the whole list again
		}
	}
	return e
}

// Events is everything that happened so far.
func (v *Visit) Events() []Event {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]Event{}, v.events...)
}

// watch returns the events so far and a channel of the ones to come.
func (v *Visit) watch() ([]Event, chan Event, func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := make(chan Event, 64)
	v.watchers[c] = true
	return append([]Event{}, v.events...), c, func() {
		v.mu.Lock()
		defer v.mu.Unlock()
		delete(v.watchers, c)
	}
}

// Holding is what one address has now.
type Holding struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Balance uint64 `json:"balance"` // micros
}

// State is what the chain says about a visit now. Nothing in it comes from the
// desk's own memory except the names.
type State struct {
	Wallet    Holding   `json:"wallet"`
	Thief     Holding   `json:"thief"`
	Payees    []Holding `json:"payees"`
	Open      bool      `json:"open"` // the owner lets the agent pay
	Total     uint64    `json:"total"`
	OwnerFrom uint64    `json:"owner_from"`
	Spent     uint64    `json:"spent"`
	Explorer  string    `json:"explorer,omitempty"`
}

// State reads the wallet, its session and everyone's money from the chain.
func (v *Visit) State(ctx context.Context) (s State, err error) {
	c := v.desk.chain
	w, err := c.call(ctx, v.wallet, evm.Call("session()"), 5) // agent, validUntil, totalMicros, ownerFromMicros, spentMicros
	if err != nil {
		return s, err
	}
	s = State{Open: w[0] != (evm.Word{}), Total: w[2].Int().Uint64(), OwnerFrom: w[3].Int().Uint64(), Spent: w[4].Int().Uint64(), Explorer: v.link("address", v.wallet.Checksum())}
	hold := func(name string, of evm.Address) Holding {
		b, e := c.micros(ctx, v.desk.Token, of)
		if e != nil {
			err = e
		}
		return Holding{Name: name, Address: of.Checksum(), Balance: b}
	}
	s.Wallet, s.Thief = hold("Wallet", v.wallet), hold("You", v.thief)
	for _, p := range v.payees {
		s.Payees = append(s.Payees, hold(p.Name, p.to))
	}
	return s, err
}

// link is a page of the public explorer, or empty where there is none.
func (v *Visit) link(kind, id string) string {
	if v.desk.Fork {
		return ""
	}
	return v.desk.chain.explorer(kind, id)
}

// Stop is the owner's stop: one transaction from the owner's own account to the
// wallet. HELM has no part in it, so it works when every server of ours is down.
func (v *Visit) Stop(ctx context.Context) Event {
	began := time.Now()
	r, why, err := v.desk.chain.refused(ctx, v.desk.Owner, v.wallet, evm.Call("stop()"))
	e := Event{Kind: "stop", Who: "owner", Tx: r.Hash}
	switch {
	case err != nil:
		e.State, e.Text = "unknown", "The chain has not answered yet"
	case why != nil:
		e.State, e.By, e.Text = "failed", "wallet", why.Error()
	default:
		e.State, e.Text, e.Explorer = "done", fmt.Sprintf("Stopped in %.1f s, without the Kernel", time.Since(began).Seconds()), v.link("tx", r.Hash)
	}
	return v.add(e)
}

// SignedReceipt is one of HELM's receipts with its exact bytes.
type SignedReceipt struct {
	Receipt []byte `json:"receipt"`
	Binding []byte `json:"binding"`
}

// Proof reads an attempt's signed receipts, for anyone to check without the desk.
func (v *Visit) Proof(ctx context.Context, attempt string) ([]SignedReceipt, error) {
	r, err := v.desk.effects.GetAttemptReceipts(ctx, request(&gatewayv1.GetAttemptReceiptsRequest{AttemptId: attempt}, v.desk.issuer.token(v.Tenant, owner, scopeRead)))
	if err != nil {
		_, words := refused(err)
		return nil, fmt.Errorf("The Kernel has no receipt of it: %s", words) //nolint:staticcheck // shown to a person
	}
	out := []SignedReceipt{}
	for _, s := range r.Msg.GetReceipts() {
		out = append(out, SignedReceipt{Receipt: s.GetReceipt(), Binding: s.GetBinding()})
	}
	return out, nil
}

// Access is what a program needs to act as this visit's agent.
type Access struct {
	NodeURL    string `json:"rpc_url"`
	ChainID    uint64 `json:"chain_id"`
	Token      string `json:"token"`
	Wallet     string `json:"wallet"`
	Payee      string `json:"payee"` // on the owner's list
	Thief      string `json:"thief"` // not on it
	GatewayURL string `json:"gateway_url"`
	AgentToken string `json:"agent_token"`
	Visit      string `json:"visit"`
}

// Access gives out the agent's token for one piece of work.
func (v *Visit) Access() Access {
	d := v.desk
	return Access{NodeURL: d.NodeURL, ChainID: d.ChainID, Token: d.Token.Checksum(), Wallet: v.wallet.Checksum(), Payee: v.payees[0].Address, Thief: v.thief.Checksum(),
		GatewayURL: d.WorkerURL, AgentToken: d.issuer.worker(v.Tenant, "headless"), Visit: v.Tenant}
}
