package evmwallet

import (
	"context"
	_ "embed"
	"encoding/json"
	"math/big"
	"slices"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

// compiled is contract/src/AgentWallet.sol as contract/compile.sh built it.
//
//go:embed contract/AgentWallet.json
var compiled []byte

// Code is the wallet contract this gateway knows. The constructor's values stand
// in the deployed code at the listed places.
type Code struct {
	SourceSHA256 string   `json:"source_sha256"`
	Creation     evm.Data `json:"creation"`
	Runtime      evm.Data `json:"runtime"`
	Owner        []int    `json:"owner"`
	Token        []int    `json:"token"`
	Unit         []int    `json:"unit"`
}

// Contract is the one wallet contract the gateway pays from.
var Contract = func() (c Code) {
	if err := json.Unmarshal(compiled, &c); err != nil {
		panic("evmwallet: the embedded contract is unreadable: " + err.Error())
	}
	return c
}()

// terms are what a deployed wallet was built with, for good.
type terms struct {
	owner, token evm.Address
	unit         *big.Int // token base units in one micro
}

// match reads a wallet's terms from its code, and says whether the rest of the
// code is the contract's own.
func (c Code) match(code []byte) (terms, bool) {
	if len(code) != len(c.Runtime) {
		return terms{}, false
	}
	plain := slices.Clone(code)
	value := func(places []int) (w evm.Word, same bool) {
		w = evm.Word(code[places[0]:])
		same = true
		for _, at := range places {
			same = same && evm.Word(code[at:]) == w
			clear(plain[at : at+len(w)])
		}
		return w, same
	}
	owner, ok1 := value(c.Owner)
	token, ok2 := value(c.Token)
	unit, ok3 := value(c.Unit)
	t := terms{unit: unit.Int()}
	var ok4, ok5 bool
	t.owner, ok4 = owner.Address()
	t.token, ok5 = token.Address()
	return t, ok1 && ok2 && ok3 && ok4 && ok5 && slices.Equal(plain, c.Runtime)
}

func (t terms) equal(o terms) bool {
	return t.owner == o.owner && t.token == o.token && t.unit.Cmp(o.unit) == 0
}

// unitOf is how many base units of a token with these decimals make one micro, as
// the contract's constructor works it out.
func unitOf(decimals *big.Int) (*big.Int, bool) {
	if !decimals.IsInt64() || decimals.Int64() < 6 || decimals.Int64() > 18 {
		return nil, false
	}
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(decimals.Int64()-6), nil), true
}

// terms reads what a wallet was built with. Only the reviewed contract over a
// dollar token this gateway counts will do: with another token or other code, the
// amount in the act would not be the money that moves. Whoever deploys a wallet
// can skip its constructor and write any unit into the code, so the unit has to be
// the one the token's own decimals give. Code never changes, so one good answer
// from every node is kept.
func (a *Adapter) terms(ctx context.Context, wallet evm.Address) (terms, *adapters.Refusal) {
	if t, ok := a.known.Load(wallet); ok {
		return t.(terms), nil
	}
	var t terms
	for i, node := range a.nodes {
		var code evm.Data
		if err := node.Read(ctx, &code, "eth_getCode", wallet.String(), "latest"); err != nil {
			return terms{}, unreadable(ctx, "the wallet's code could not be read", err)
		}
		got, ok := Contract.match(code)
		if !ok {
			return terms{}, adapters.Refuse(contracts.ReasonPreconditionFailed, "%s is not the agent wallet contract this gateway knows", wallet)
		}
		if i > 0 && !got.equal(t) {
			return terms{}, unreadable(ctx, "the nodes show different code for the wallet", nil)
		}
		t = got
		if !slices.Contains(a.cfg.Tokens, t.token) {
			return terms{}, adapters.Refuse(contracts.ReasonPreconditionFailed, "the wallet holds token %s, which this gateway does not count as dollars", t.token)
		}
		var out evm.Data
		err := node.Read(ctx, &out, "eth_call", request(evm.Address{}, t.token, evm.Call("decimals()")), "latest")
		words, ok := evm.Words(out, 1)
		if err != nil || !ok {
			return terms{}, unreadable(ctx, "the decimals of the wallet's token could not be read", err)
		}
		if unit, ok := unitOf(words[0].Int()); !ok || unit.Cmp(t.unit) != 0 {
			return terms{}, adapters.Refuse(contracts.ReasonPreconditionFailed, "%s counts its token in another unit than the token does, so another amount than the one in the act would move", wallet)
		}
	}
	a.known.Store(wallet, t)
	return t, nil
}

// session is the number of the wallet's newest session.
func (a *Adapter) session(ctx context.Context, wallet evm.Address) (uint64, *adapters.Refusal) {
	var out evm.Data
	err := a.nodes[0].Read(ctx, &out, "eth_call", request(evm.Address{}, wallet, evm.Call("sessionCount()")), "latest")
	words, ok := evm.Words(out, 1)
	if err != nil || !ok || !words[0].Int().IsUint64() {
		return 0, unreadable(ctx, "the wallet's session could not be read", err)
	}
	return words[0].Int().Uint64(), nil
}

// refusals are the contract's own answers, in the gateway's words.
var refusals = map[[4]byte]*adapters.Refusal{
	evm.Selector("NotAgent()"):                   adapters.Refuse(contracts.ReasonPreconditionFailed, "the wallet has no open session for this gateway's account"),
	evm.Selector("NotOwner()"):                   adapters.Refuse(contracts.ReasonPreconditionFailed, "the wallet has no open session for this gateway's account"),
	evm.Selector("OtherSession(uint32)"):         adapters.Refuse(contracts.ReasonPreconditionFailed, "the owner opened another session meanwhile; ask again"),
	evm.Selector("Expired()"):                    adapters.Refuse(contracts.ReasonPreconditionFailed, "the wallet's session is over"),
	evm.Selector("AlreadyPaid(bytes32)"):         adapters.Refuse(contracts.ReasonIdempotencyConflict, "the wallet has paid this invoice"),
	evm.Selector("RecipientNotAllowed(address)"): adapters.Refuse(contracts.ReasonEffectOutOfScope, "the recipient is not on the list the owner gave the wallet"),
	evm.Selector("OverTotal(uint64,uint64)"):     adapters.Refuse(contracts.ReasonBudgetExceeded, "the payment is over what is left of the total the owner gave the wallet"),
	evm.Selector("OwnerRequired(uint64,uint64)"): adapters.Refuse(contracts.ReasonApprovalRequired, "the owner has not approved this payment in the wallet itself: approve(session, invoice, to, micros, validUntil) from the owner's account"),
	evm.Selector("TransferFailed()"):             adapters.Refuse(contracts.ReasonPreconditionFailed, "the wallet's token did not move the exact amount; the wallet may hold too little"),
	evm.Selector("BadTerms()"):                   adapters.Refuse(contracts.ReasonPreconditionFailed, "the wallet does not take this payment"),
}

// refusalOf is why the contract refused, or nil when the error is something else.
func refusalOf(err error) *adapters.Refusal {
	answer, ok := err.(*evm.AnswerError) //nolint:errorlint // Node.Do returns it bare
	if !ok {
		return nil
	}
	data := answer.Revert()
	if len(data) < 4 {
		return nil
	}
	return refusals[[4]byte(data)]
}
