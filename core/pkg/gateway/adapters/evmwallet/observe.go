package evmwallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

// fate is what a node's final blocks say of a transaction.
type fate int

const (
	open    fate = iota // it may still happen
	done                // it happened
	refused             // a block took it and the contract undid it
	never               // it did not happen and no longer can
)

// sight is one node's account of an act. Two honest nodes give equal ones.
type sight struct {
	fate    fate
	block   uint64
	hash    evm.Word // of the block
	feeGwei uint64
}

// Observe implements adapters.Adapter. It reads the attempt's own transaction in
// the chain's final blocks, at every node. Anything the nodes do not show alike,
// or that does not add up, stays unknown.
func (a *Adapter) Observe(ctx context.Context, _ adapters.TokenSource, e adapters.Effect) adapters.ObserveResult {
	x, r := a.read(e)
	if r != nil {
		return unknown(r.Reason, r.Detail)
	}
	inv := e.Invocation
	if inv == nil || inv.TenantID == "" || inv.AttemptID == "" || inv.PermitID == "" {
		return unknown(contracts.ReasonPreconditionFailed, "the read-back carries no invocation")
	}
	built, r := a.terms(ctx, x.wallet)
	if r != nil {
		return unknown(r.Reason, r.Detail)
	}
	sent, err := a.sent(ctx, inv)
	if err != nil {
		return unknown(contracts.ReasonProviderError, "the record of what was sent could not be read")
	}
	sights, evidence, err := a.look(ctx, x, built, x.permitWord(inv), sent)
	if err != nil {
		r := unreadable(ctx, "a node's answer does not settle it", err)
		return unknown(r.Reason, r.Detail)
	}
	for _, s := range sights[1:] {
		if s != sights[0] {
			return unknown(contracts.ReasonProviderError, "the nodes do not say the same")
		}
	}

	res := Result{Schema: resultSchemaID, Act: "stop", ChainID: x.chainID, Wallet: x.wallet.String(), Block: sights[0].block,
		FeeGwei: sights[0].feeGwei, ConfirmedBy: len(sights)}
	if x.pay {
		res.Act, res.To, res.AmountMicros, res.Invoice = "pay", x.to.String(), x.micros, x.invoice
	}
	if sent != nil {
		res.Transaction = evm.Hex(sent.hash[:])
		if site := chains[x.chainID]; site != "" && res.Block != 0 {
			res.Explorer = site + "/tx/" + res.Transaction
		}
	}
	switch sights[0].fate {
	case done:
		return a.observed(adapters.OutcomeSucceeded, res, evidence, "")
	case refused:
		return a.observed(adapters.OutcomeFailed, res, evidence, "the wallet contract refused the transaction and nothing moved")
	case never:
		detail := "the transaction reached no block in time and never can"
		if sent == nil {
			detail = "no transaction was ever signed for this attempt"
		}
		return a.observed(adapters.OutcomeFailed, res, evidence, detail)
	}
	return unknown(contracts.ReasonProviderError, "the chain's final blocks do not show the transaction yet")
}

func unknown(reason contracts.ReasonCode, detail string) adapters.ObserveResult {
	return adapters.ObserveResult{Outcome: adapters.OutcomeUnknown, Reason: reason, Detail: detail}
}

// observed is an established outcome. Every failure here is an absence: no money
// moved and none will, so what was reserved for the act is free again.
func (a *Adapter) observed(outcome adapters.Outcome, res Result, evidence []byte, detail string) adapters.ObserveResult {
	canonical, err := canonicalize.JCS(res)
	if err != nil {
		return unknown(contracts.ReasonPreconditionFailed, "the result cannot be built")
	}
	artifact, err := adapters.NewJSONResult(resultSchemaID, canonical)
	if err != nil {
		return unknown(contracts.ReasonPreconditionFailed, "the result cannot be built")
	}
	digest := sha256.Sum256(evidence)
	out := adapters.ObserveResult{Outcome: outcome, Detail: detail, Observation: &adapters.Observation{Source: "evm.chain.final",
		TrustClass: "provider_readback", EvidenceDigest: digest[:], ObservedAt: a.cfg.Now().UTC(), Artifact: artifact}}
	if outcome == adapters.OutcomeFailed {
		out.Reason, out.Absent = contracts.ReasonReadbackMismatch, true
	}
	return out
}

// look asks every node at once. evidence is what they answered, in their order.
func (a *Adapter) look(ctx context.Context, x act, built terms, permit evm.Word, sent *send) (sights []sight, evidence []byte, err error) {
	sights = make([]sight, len(a.nodes))
	answers, errs := make([][]byte, len(a.nodes)), make([]error, len(a.nodes))
	var wg sync.WaitGroup
	for i, node := range a.nodes {
		wg.Go(func() {
			l := looker{node: node, x: x, built: built, permit: permit, now: a.now()}
			sights[i], errs[i] = l.look(ctx, a.cfg.ChainID, sent)
			answers[i] = l.seen
		})
	}
	wg.Wait()
	for _, b := range answers {
		evidence = append(evidence, b...)
	}
	return sights, evidence, errors.Join(errs...)
}

// looker reads one act at one node and keeps what the node answered.
type looker struct {
	node   *evm.Node
	x      act
	built  terms
	permit evm.Word
	now    uint64
	seen   []byte
}

func (l *looker) ask(ctx context.Context, out any, method string, params ...any) error {
	raw, err := l.node.Do(ctx, method, params...)
	if err != nil {
		return err
	}
	l.seen = append(append(l.seen, raw...), '\n')
	return json.Unmarshal(raw, out)
}

type block struct {
	Number    evm.Quantity `json:"number"`
	Hash      evm.Word     `json:"hash"`
	Timestamp evm.Quantity `json:"timestamp"`
}

type receipt struct {
	TransactionHash   evm.Word     `json:"transactionHash"`
	BlockHash         evm.Word     `json:"blockHash"`
	BlockNumber       evm.Quantity `json:"blockNumber"`
	From              evm.Address  `json:"from"`
	To                evm.Address  `json:"to"`
	Status            evm.Quantity `json:"status"`
	GasUsed           evm.Quantity `json:"gasUsed"`
	EffectiveGasPrice evm.Quantity `json:"effectiveGasPrice"`
	Logs              []entry      `json:"logs"`
}

type entry struct {
	Address evm.Address `json:"address"`
	Topics  []evm.Word  `json:"topics"`
	Data    evm.Data    `json:"data"`
}

func (l *looker) look(ctx context.Context, chainID uint64, sent *send) (sight, error) {
	var chain evm.Quantity
	if err := l.ask(ctx, &chain, "eth_chainId"); err != nil || uint64(chain) != chainID {
		return sight{}, errors.Join(errors.New("the node is on another chain"), err)
	}
	var final *block
	if err := l.ask(ctx, &final, "eth_getBlockByNumber", "finalized", false); err != nil || final == nil {
		return sight{}, errors.Join(errors.New("the node names no final block"), err)
	}
	// A payment is given up by the chain's clock, so a node may not set it ahead.
	if uint64(final.Timestamp) > l.now+uint64(sendWindow/time.Second)/2 {
		return sight{}, errors.New("the node's final block is in the future")
	}
	paid, err := l.paid(ctx, final)
	if err != nil {
		return sight{}, err
	}
	if sent == nil {
		if paid {
			return sight{}, errors.New("the wallet shows a payment for a permit that nothing was signed for")
		}
		return sight{fate: never}, nil
	}
	var got *receipt
	if err := l.ask(ctx, &got, "eth_getTransactionReceipt", evm.Hex(sent.hash[:])); err != nil {
		return sight{}, err
	}
	if got != nil && got.BlockNumber <= final.Number {
		return l.landed(ctx, sent, got, paid)
	}
	if paid {
		return sight{}, errors.New("the wallet shows the payment and the node has no final receipt for it")
	}
	if got != nil {
		return sight{fate: open}, nil
	}
	// The transaction is in no block. It never will be once its deadline is over,
	// or once a final block took another one with its nonce.
	var used evm.Quantity
	if err := l.ask(ctx, &used, "eth_getTransactionCount", sent.sender.String(), final.Number.String()); err != nil {
		return sight{}, err
	}
	if uint64(used) > sent.nonce || l.x.pay && uint64(final.Timestamp) > sent.deadline {
		return sight{fate: never}, nil
	}
	return sight{fate: open}, nil
}

// paid is whether the wallet's own books, at the final block, show this permit's
// payment. A stop leaves nothing there.
func (l *looker) paid(ctx context.Context, final *block) (bool, error) {
	if !l.x.pay {
		return false, nil
	}
	var out evm.Data
	if err := l.ask(ctx, &out, "eth_call", request(evm.Address{}, l.x.wallet, evm.Call("payments(bytes32)", l.x.invoiceWord())), final.Number.String()); err != nil {
		return false, err
	}
	words, ok := evm.Words(out, 4)
	if !ok {
		return false, errors.New("the wallet's record of the invoice is unreadable")
	}
	if words[0] != l.permit {
		return false, nil // unpaid, or paid by another permit
	}
	if words[1] != evm.Addr(l.x.to) || words[2] != evm.Uint(l.x.micros) {
		return false, errors.New("the wallet shows another payment for this permit")
	}
	return true, nil
}

var (
	paidTopic     = evm.Topic("Paid(bytes32,bytes32,address,uint64)")
	stoppedTopic  = evm.Topic("Stopped(uint32,address)")
	transferTopic = evm.Topic("Transfer(address,address,uint256)")
)

// landed judges a receipt in a final block. It must be this transaction, in the
// block the chain has at that height, and its logs must show the act: the
// contract's code is known, so anything else is a wrong answer and no outcome.
func (l *looker) landed(ctx context.Context, sent *send, got *receipt, paid bool) (sight, error) {
	var at *block
	if err := l.ask(ctx, &at, "eth_getBlockByNumber", got.BlockNumber.String(), false); err != nil || at == nil {
		return sight{}, errors.Join(errors.New("the node has a receipt and not its block"), err)
	}
	if got.TransactionHash != sent.hash || got.From != sent.sender || got.To != l.x.wallet || at.Hash != got.BlockHash || at.Number != got.BlockNumber {
		return sight{}, errors.New("the receipt is not of this transaction in this chain")
	}
	s := sight{fate: done, block: uint64(got.BlockNumber), hash: at.Hash, feeGwei: feeGwei(got)}
	if got.Status != 1 {
		if got.Status != 0 || paid || len(got.Logs) != 0 {
			return sight{}, errors.New("the receipt refuses a payment that the wallet shows")
		}
		s.fate = refused
		return s, nil
	}
	if !l.x.pay {
		if !slices.ContainsFunc(got.Logs, func(e entry) bool {
			return e.Address == l.x.wallet && len(e.Topics) == 3 && e.Topics[0] == stoppedTopic && e.Topics[2] == evm.Addr(sent.sender)
		}) {
			return sight{}, errors.New("the receipt shows no stop")
		}
		return s, nil
	}
	amount := new(big.Int).Mul(new(big.Int).SetUint64(l.x.micros), l.built.unit)
	moved := count(got.Logs, l.built.token, transferTopic, evm.Addr(l.x.wallet), evm.Addr(l.x.to), evm.Big(amount))
	booked := count(got.Logs, l.x.wallet, paidTopic, l.x.invoiceWord(), l.permit, evm.Addr(l.x.to), evm.Uint(l.x.micros))
	if !paid || moved != 1 || booked != 1 {
		return sight{}, fmt.Errorf("the receipt does not show the payment: %d transfers, %d entries, in the wallet's books %t", moved, booked, paid)
	}
	return s, nil
}

// count is how often a contract wrote exactly these words, the indexed ones first.
func count(logs []entry, from evm.Address, words ...evm.Word) (n int) {
	want := join(words)
	for _, e := range logs {
		if e.Address == from && bytes.Equal(append(join(e.Topics), e.Data...), want) {
			n++
		}
	}
	return n
}

func join(words []evm.Word) (out []byte) {
	for _, w := range words {
		out = append(out, w[:]...)
	}
	return out
}

// feeGwei is what the transaction cost, rounded up.
func feeGwei(r *receipt) uint64 {
	wei := new(big.Int).Mul(new(big.Int).SetUint64(uint64(r.GasUsed)), new(big.Int).SetUint64(uint64(r.EffectiveGasPrice)))
	gwei := wei.Add(wei, big.NewInt(weiInGwei-1)).Div(wei, big.NewInt(weiInGwei))
	if !gwei.IsUint64() || gwei.Uint64() > maxSafe {
		return maxSafe
	}
	return gwei.Uint64()
}
