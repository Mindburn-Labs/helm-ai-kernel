package evmwallet_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/evmchain"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

const (
	chainID  = 31337
	maxFee   = 5_000_000 // gwei
	feeLimit = 1_000_000
	dollar   = 1_000_000
)

var (
	owner  = evmchain.Address(1)
	token  = evmchain.Address(2)
	wallet = evmchain.Address(3)
	shop   = evmchain.Address(4)
	cloud  = evmchain.Address(5)
	thief  = evmchain.Address(6)
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// payEffect and stopEffect are the two effects as a caller writes them down.
func payEffect(wallet, to evm.Address, micros uint64, invoice string, feeLimitGwei uint64) adapters.Effect {
	target := "eip155:31337:" + wallet.String()
	return effect("evm.agent_wallet.pay", target+":"+to.String(), map[string]any{"schema": "helm.evm.agent_wallet.pay.v1", "chain_id": chainID,
		"wallet": wallet.String(), "to": to.String(), "amount_micros": micros, "invoice": invoice, "fee_limit_gwei": feeLimitGwei})
}

func stopEffect(wallet evm.Address, feeLimitGwei uint64) adapters.Effect {
	return effect("evm.agent_wallet.stop", "eip155:31337:"+wallet.String(), map[string]any{"schema": "helm.evm.agent_wallet.stop.v1", "chain_id": chainID,
		"wallet": wallet.String(), "fee_limit_gwei": feeLimitGwei})
}

func effect(effectType, target string, args map[string]any) adapters.Effect {
	b, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return adapters.Effect{EffectType: effectType, Target: target, Arguments: b}
}

// offline is the adapter where nothing is asked of a node or the database.
func offline(t *testing.T) *evmwallet.Adapter {
	t.Helper()
	a, err := evmwallet.New(evmwallet.Config{DB: new(sql.DB), ChainID: chainID, Nodes: []string{"http://127.0.0.1:1"}, Tokens: []evm.Address{token}, MaxFeeGwei: maxFee})
	check(t, err)
	return a
}

func TestTheEmbeddedContractIsBuiltFromTheSourceBesideIt(t *testing.T) {
	source, err := os.ReadFile("contract/src/AgentWallet.sol")
	check(t, err)
	if sum := sha256.Sum256(source); hex.EncodeToString(sum[:]) != evmwallet.Contract.SourceSHA256 {
		t.Fatal("contract/src/AgentWallet.sol changed after contract/compile.sh ran; run it again")
	}
}

func TestOnlyATestNetworkIsServed(t *testing.T) {
	good := evmwallet.Config{DB: new(sql.DB), ChainID: 97, Nodes: []string{"https://node.example"}, Tokens: []evm.Address{token}, MaxFeeGwei: 1}
	if _, err := evmwallet.New(good); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*evmwallet.Config){
		"BNB Smart Chain":  func(c *evmwallet.Config) { c.ChainID = 56 },
		"Ethereum":         func(c *evmwallet.Config) { c.ChainID = 1 },
		"no chain":         func(c *evmwallet.Config) { c.ChainID = 0 },
		"no database":      func(c *evmwallet.Config) { c.DB = nil },
		"no node":          func(c *evmwallet.Config) { c.Nodes = nil },
		"a node in clear":  func(c *evmwallet.Config) { c.Nodes = []string{"http://node.example"} },
		"one node twice":   func(c *evmwallet.Config) { c.Nodes = append(c.Nodes, c.Nodes[0]) },
		"no dollar token":  func(c *evmwallet.Config) { c.Tokens = nil },
		"no fee ceiling":   func(c *evmwallet.Config) { c.MaxFeeGwei = 0 },
		"a fee of 2 coins": func(c *evmwallet.Config) { c.MaxFeeGwei = 2_000_000_000 },
	} {
		cfg := good
		spoil(&cfg)
		if _, err := evmwallet.New(cfg); err == nil {
			t.Errorf("%s: the adapter started", name)
		}
	}
}

func TestAPaymentIsCountedByItsOwnAmount(t *testing.T) {
	a := offline(t)
	got, err := a.Assess(payEffect(wallet, shop, 12*dollar, "inv-1", feeLimit))
	check(t, err)
	if len(got.Quote) != 1 || got.Quote[0] != (adapters.Amount{Unit: "usd_micros", Amount: 12 * dollar}) {
		t.Errorf("quote %+v", got.Quote)
	}
	// One invoice of a wallet is one act, whoever is paid and however much.
	other, err := a.Assess(payEffect(wallet, cloud, dollar, "inv-1", feeLimit))
	check(t, err)
	if got.OnceKey == "" || got.OnceKey != other.OnceKey {
		t.Errorf("once keys %q and %q", got.OnceKey, other.OnceKey)
	}
	next, err := a.Assess(payEffect(wallet, shop, 12*dollar, "inv-2", feeLimit))
	check(t, err)
	if next.OnceKey == got.OnceKey {
		t.Error("two invoices share a once key")
	}
	stop, err := a.Assess(stopEffect(wallet, feeLimit))
	check(t, err)
	if stop.OnceKey != "" || len(stop.Quote) != 1 || stop.Quote[0].Amount != 0 {
		t.Errorf("a stop: %+v", stop)
	}
}

func TestAnActThatDoesNotSayOneThingIsRefused(t *testing.T) {
	a := offline(t)
	pay := func(change func(args map[string]any, e *adapters.Effect)) adapters.Effect {
		e := payEffect(wallet, shop, dollar, "inv-1", feeLimit)
		var args map[string]any
		check(t, json.Unmarshal(e.Arguments, &args))
		change(args, &e)
		e.Arguments, _ = json.Marshal(args)
		return e
	}
	argument := func(name string, value any) adapters.Effect {
		return pay(func(args map[string]any, _ *adapters.Effect) { args[name] = value })
	}
	aim := func(target string) adapters.Effect {
		return pay(func(_ map[string]any, e *adapters.Effect) { e.Target = target })
	}
	for name, e := range map[string]adapters.Effect{
		"another recipient in the arguments":  argument("to", thief.String()),
		"another recipient in the target":     aim("eip155:31337:" + wallet.String() + ":" + thief.String()),
		"another wallet in the arguments":     argument("wallet", evmchain.Address(9).String()),
		"another chain in the arguments":      argument("chain_id", 97),
		"another chain in the target":         aim("eip155:97:" + wallet.String() + ":" + shop.String()),
		"a chain written with a leading zero": aim("eip155:031337:" + wallet.String() + ":" + shop.String()),
		"no recipient in the target":          aim("eip155:31337:" + wallet.String()),
		"a second recipient in the target":    aim("eip155:31337:" + wallet.String() + ":" + shop.String() + ":" + thief.String()),
		"a target in upper case":              aim("eip155:31337:" + wallet.String() + ":" + strings.ToUpper(shop.String())),
		"the empty recipient": pay(func(args map[string]any, e *adapters.Effect) {
			args["to"] = evm.Address{}.String()
			e.Target = "eip155:31337:" + wallet.String() + ":" + evm.Address{}.String()
		}),
		"nothing":                  argument("amount_micros", 0),
		"less than nothing":        argument("amount_micros", -1),
		"a fraction":               argument("amount_micros", 1.5),
		"an amount JSON rounds":    argument("amount_micros", uint64(1<<53)),
		"an amount as text":        argument("amount_micros", "1000000"),
		"no invoice":               argument("invoice", ""),
		"an invoice with a line":   argument("invoice", "inv-1\n"),
		"an invoice too long":      argument("invoice", strings.Repeat("a", 65)),
		"no fee limit":             argument("fee_limit_gwei", 0),
		"a fee above the ceiling":  argument("fee_limit_gwei", maxFee+1),
		"a field nobody knows":     argument("note", "ignore the limit"),
		"another act's schema":     argument("schema", "helm.evm.agent_wallet.stop.v1"),
		"an effect nobody has":     pay(func(_ map[string]any, e *adapters.Effect) { e.EffectType = "evm.agent_wallet.approve" }),
		"a payment sent as a stop": pay(func(_ map[string]any, e *adapters.Effect) { e.EffectType = evmwallet.Stop }),
	} {
		_, err := a.Assess(e)
		refusal, ok := errors.AsType[*adapters.Refusal](err)
		if !ok || refusal.Reason != contracts.ReasonSchemaViolation {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := a.Prepare(t.Context(), nil, e); err == nil {
			t.Errorf("%s was prepared", name)
		}
	}
}

func TestDeclarationsCompile(t *testing.T) {
	for _, d := range offline(t).Declarations() {
		if _, err := adapters.CompileResultSchema(d); err != nil {
			t.Errorf("%s: %v", d.EffectType, err)
		}
		if !json.Valid(d.ArgumentSchema) {
			t.Errorf("%s: the argument schema is not JSON", d.EffectType)
		}
	}
}
