package desk

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

// testDollar is contract/src/TestDollar.sol of the wallet adapter, as its
// compile.sh built it: a token without value that anybody can mint.
//
//go:embed testdollar.hex
var testDollarHex string

var testDollar = func() (d evm.Data) {
	if err := d.UnmarshalText([]byte(testDollarHex)); err != nil {
		panic("desk: the test dollar's code is unreadable")
	}
	return d
}()

const (
	microUnit = 1_000_000_000_000 // the test dollar has 18 decimals
	// fixedGas is for a transaction the contract is expected to refuse: a node
	// would not estimate it. It leaves room for any single call of the wallet.
	fixedGas = 300_000
	// A visit's agent gets gas coins for this much gas, about twenty payments.
	agentGas = 3_000_000
)

// chain is the test network the wallets are on.
type chain struct {
	id    uint64
	node  *evm.Node
	turns sync.Map // an account's address to its *turn
}

// turn is one account's place in the chain's order.
type turn struct {
	sync.Mutex
	next uint64
}

// receipt is what became of a transaction, in a final block.
type receipt struct {
	Hash     string       `json:"transactionHash"`
	Status   evm.Quantity `json:"status"`
	Block    evm.Quantity `json:"blockNumber"`
	Gas      evm.Quantity `json:"gasUsed"`
	Contract *evm.Address `json:"contractAddress"`
}

func (c *chain) number(ctx context.Context, method string, params ...any) (uint64, error) {
	var q evm.Quantity
	err := c.node.Read(ctx, &q, method, params...)
	return uint64(q), err
}

func message(from evm.Address, to *evm.Address, value *big.Int, data []byte) map[string]string {
	m := map[string]string{"from": from.String(), "data": evm.Hex(data)}
	if to != nil {
		m["to"] = to.String()
	}
	if value != nil {
		m["value"] = "0x" + value.Text(16)
	}
	return m
}

// send signs a transaction and gives it to the node. gas of zero asks the node,
// which refuses what the contract would refuse. It does not wait for a block.
func (c *chain) send(ctx context.Context, from *evm.Key, to *evm.Address, value *big.Int, data []byte, gas uint64) (evm.Word, error) {
	var hash evm.Word
	if gas == 0 {
		need, err := c.number(ctx, "eth_estimateGas", message(from.Address(), to, value, data))
		if err != nil {
			return hash, refusal(err)
		}
		gas = need * 5 / 4
	}
	price, err := c.number(ctx, "eth_gasPrice")
	if err != nil {
		return hash, err
	}
	held, _ := c.turns.LoadOrStore(from.Address(), new(turn))
	t := held.(*turn) //nolint:errcheck // the map holds nothing else
	t.Lock()
	defer t.Unlock()
	nonce, err := c.number(ctx, "eth_getTransactionCount", from.Address().String(), "pending")
	if err != nil {
		return hash, err
	}
	nonce = max(nonce, t.next)
	raw, hash := evm.Tx{ChainID: c.id, Nonce: nonce, Gas: gas, TipCap: wei(max(price, 1)), FeeCap: wei(max(price, 1) * 2), To: to, Value: value, Data: data}.Sign(from)
	if _, err := c.node.Do(ctx, "eth_sendRawTransaction", evm.Hex(raw)); err != nil {
		t.next = 0 // ask the node again: it may or may not have taken this one
		return hash, err
	}
	t.next = nonce + 1
	return hash, nil
}

// settle waits until a transaction stands in a block that no longer changes.
func (c *chain) settle(ctx context.Context, hash evm.Word) (receipt, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, time.Minute, errors.New("the chain did not settle the transaction in a minute"))
	defer cancel()
	for {
		var r receipt
		var final struct{ Number evm.Quantity }
		if c.node.Read(ctx, &final, "eth_getBlockByNumber", "finalized", false) == nil &&
			c.node.Read(ctx, &r, "eth_getTransactionReceipt", evm.Hex(hash[:])) == nil && r.Block <= final.Number {
			return r, nil
		}
		select {
		case <-ctx.Done():
			return r, context.Cause(ctx)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// done sends a transaction that has to go through and waits for it.
func (c *chain) done(ctx context.Context, from *evm.Key, to *evm.Address, value *big.Int, data []byte) (receipt, error) {
	hash, err := c.send(ctx, from, to, value, data, 0)
	if err != nil {
		return receipt{}, err
	}
	r, err := c.settle(ctx, hash)
	if err == nil && r.Status != 1 {
		err = errors.New("the chain refused the transaction")
	}
	return r, err
}

func (c *chain) call(ctx context.Context, to evm.Address, data []byte, words int) ([]evm.Word, error) {
	var out evm.Data
	if err := c.node.Read(ctx, &out, "eth_call", message(evm.Address{}, &to, nil, data), "latest"); err != nil {
		return nil, err
	}
	w, ok := evm.Words(out, words)
	if !ok {
		return nil, errors.New("the contract gave another answer than it should")
	}
	return w, nil
}

// micros is how many millionths of a test dollar an address has.
func (c *chain) micros(ctx context.Context, token, of evm.Address) (uint64, error) {
	w, err := c.call(ctx, token, evm.Call("balanceOf(address)", evm.Addr(of)), 1)
	if err != nil {
		return 0, err
	}
	return new(big.Int).Div(w[0].Int(), big.NewInt(microUnit)).Uint64(), nil
}

func (c *chain) explorer(kind, id string) string {
	if c.id != 97 {
		return ""
	}
	return "https://testnet.bscscan.com/" + kind + "/" + id
}

func wei(v uint64) *big.Int { return new(big.Int).SetUint64(v) }

// The wallet contract's calls that the gateway never makes.

func deployWallet(owner, token evm.Address) []byte {
	o, t := evm.Addr(owner), evm.Addr(token)
	return append(append(append([]byte{}, evmwallet.Contract.Creation...), o[:]...), t[:]...)
}

func mint(to evm.Address, micros uint64) []byte {
	return evm.Call("mint(address,uint256)", evm.Addr(to), evm.Big(new(big.Int).Mul(wei(micros), big.NewInt(microUnit))))
}

// terms are what the owner lets the agent do. HELM and the contract get the same.
type terms struct {
	agent      evm.Address
	total      uint64 // micros, all payments together
	ownerFrom  uint64 // micros, from here on the owner is asked
	until      time.Time
	recipients []evm.Address
}

func (t terms) open() []byte {
	args := []evm.Word{evm.Uint(0x20), evm.Addr(t.agent), evm.Uint(t.total), evm.Uint(t.ownerFrom), evm.Uint(unix(t.until)), evm.Uint(5 * 32), evm.Uint(uint64(len(t.recipients)))}
	for _, r := range t.recipients {
		args = append(args, evm.Addr(r))
	}
	return evm.Call("open((address,uint64,uint64,uint48,address[]))", args...)
}

func payCall(session uint32, invoice evm.Word, to evm.Address, micros uint64) []byte {
	return evm.Call("pay(uint32,bytes32,bytes32,address,uint64,uint48)", evm.Uint(uint64(session)), invoice, evm.Word{}, evm.Addr(to), evm.Uint(micros), evm.Uint(unix(time.Now().Add(5*time.Minute))))
}

func unix(t time.Time) uint64 { return uint64(max(t.Unix(), 0)) } // #nosec G115 -- not negative

// rule is the contract's own refusal.
type rule struct{ name, words string }

func (r rule) Error() string { return r.words }

var rules = func() map[[4]byte]rule {
	out := map[[4]byte]rule{}
	for signature, words := range map[string]string{
		"NotOwner()": "Only the owner's account can do this", "NotAgent()": "The owner has closed the wallet", "Expired()": "The allowance has expired",
		"OtherSession(uint32)": "The owner has changed the terms", "AlreadyPaid(bytes32)": "This invoice is paid already",
		"RecipientNotAllowed(address)": "Not on the owner's list", "OverTotal(uint64,uint64)": "Over the owner's total",
		"OwnerRequired(uint64,uint64)": "This much needs the owner's own account", "BadTerms()": "The wallet does not take these terms",
		"TransferFailed()": "The wallet holds too little",
	} {
		name, _, _ := strings.Cut(signature, "(")
		out[evm.Selector(signature)] = rule{name, words}
	}
	return out
}()

// refusal is the contract's rule behind a node's error, or the error itself.
func refusal(err error) error {
	if answer, ok := errors.AsType[*evm.AnswerError](err); ok {
		if data := answer.Revert(); len(data) >= 4 {
			if r, ok := rules[[4]byte(data)]; ok {
				return r
			}
		}
	}
	return err
}

// refused sends a transaction that the contract may refuse, without asking a node
// first, as a thief would. The answer is what the chain did with it.
func (c *chain) refused(ctx context.Context, from *evm.Key, to evm.Address, data []byte) (r receipt, why error, err error) { //nolint:staticcheck // why is the contract's answer, not a failure
	_, why = c.node.Do(ctx, "eth_call", message(from.Address(), &to, nil, data), "latest")
	hash, err := c.send(ctx, from, &to, nil, data, fixedGas)
	if err != nil {
		return r, nil, err
	}
	if r, err = c.settle(ctx, hash); err != nil {
		return r, nil, err
	}
	if r.Status == 1 {
		return r, nil, nil
	}
	if why == nil {
		why = errors.New("The chain refused it") //nolint:staticcheck // shown to a person
	}
	return r, refusal(why), nil
}

// result is the gateway's typed read-back of a payment.
func result(raw []byte) (r evmwallet.Result) {
	_ = json.Unmarshal(raw, &r)
	return r
}

func short(a evm.Address) string {
	s := a.Checksum()
	return fmt.Sprintf("%s…%s", s[:6], s[len(s)-4:])
}
