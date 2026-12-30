package stack

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

// TestANodeThatRefusesIsNotTheWallet puts a node in front of the chain that turns
// calls away, as public nodes do in a burst. No payment happens then, and the page
// must not say that HELM or the wallet stopped one.
func TestANodeThatRefusesIsNotTheWallet(t *testing.T) {
	need(t)
	chain, err := startChain(t.Context(), bscTestnet, "")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	direct, err := evm.NewNode(chain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := direct.Do(t.Context(), "anvil_setBalance", owner.Address().String(), "0x3635c9adc5dea00000"); err != nil {
		t.Fatal(err)
	}
	selector := evm.Selector("pay(uint32,bytes32,bytes32,address,uint64,uint48)")
	var refuses atomic.Value // the method the node turns away when it is about a payment
	refuses.Store("none")
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"`+refuses.Load().(string)+`"`)) && bytes.Contains(body, []byte(evm.Hex(selector[:]))) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		resp, err := http.Post(chain, "application/json", bytes.NewReader(body)) // #nosec G107 -- the chain above
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(w, resp.Body)
	}))
	defer node.Close()

	s, err := Start(t.Context(), Options{Nodes: []string{node.URL}, Owner: owner, Log: t.Output()})
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Desk.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		refuses string
		try     func() string
	}{
		"HELM asks before it decides": {"eth_call", func() string { v.Say(t.Context(), "Pay the $5 hosting bill"); return "pay" }},
		"HELM asks before it sends":   {"eth_estimateGas", func() string { v.Say(t.Context(), "Pay the $5 hosting bill"); return "pay" }},
		"after the stolen yes":        {"eth_estimateGas", func() string { _, _ = v.Attack(t.Context(), "approve"); return "attack" }},
	} {
		refuses.Store(c.refuses)
		before := len(v.Events())
		kind, seen := c.try(), false
		for _, e := range v.Events()[before:] {
			if e.Kind != kind {
				continue
			}
			seen = true
			if e.State != "failed" || e.By != "" || e.Reason != "PROVIDER_ERROR" {
				t.Errorf("%s: %+v", name, e)
			}
		}
		if !seen {
			t.Errorf("%s: nothing was tried", name)
		}
	}
	state, err := v.State(t.Context())
	if err != nil || state.Wallet.Balance != 100*usd {
		t.Errorf("the wallet has %d: %v", state.Wallet.Balance, err)
	}
	// The node is well again, and so is the wallet.
	refuses.Store("none")
	if e, err := v.Attack(t.Context(), "approve"); err != nil || e.State != "blocked" || e.By != "wallet" {
		t.Errorf("%+v %v", e, err)
	}
}
