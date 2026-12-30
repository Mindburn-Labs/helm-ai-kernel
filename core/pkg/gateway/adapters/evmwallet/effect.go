package evmwallet

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

const (
	// Pay spends the owner's money; Stop ends the wallet's session, so it only
	// takes power away.
	Pay  = "evm.agent_wallet.pay"
	Stop = "evm.agent_wallet.stop"

	// Unit is what a payment is counted in, the unit of model calls too: one
	// limit can cover both.
	Unit = "usd_micros"

	paySchema      = "helm.evm.agent_wallet.pay.v1"
	stopSchema     = "helm.evm.agent_wallet.stop.v1"
	resultSchemaID = "helm.evm.agent_wallet.result.v1"

	// maxSafe is the largest whole number every JSON reader keeps exact.
	maxSafe = 1<<53 - 1
)

// chains are the networks a wallet may be on, with their block explorers: test
// networks only. A mainnet is refused whatever the configuration says.
var chains = map[uint64]string{
	97:    "https://testnet.bscscan.com",
	31337: "", // a chain on this machine
}

const (
	addressSchema = `{"type":"string","pattern":"^0x[0-9a-f]{40}$","maxLength":42}`
	commonSchema  = `"chain_id":{"type":"integer","minimum":1,"maximum":9007199254740991},"wallet":` + addressSchema +
		`,"fee_limit_gwei":{"type":"integer","minimum":1,"maximum":9007199254740991,"description":"The most the transaction may cost in network fees, in billionths of the chain's coin."}`
)

func closed(required, properties string) []byte {
	return []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"required":[` +
		required + `],"properties":{` + properties + `}}`)
}

var (
	payArguments = closed(`"schema","chain_id","wallet","to","amount_micros","invoice","fee_limit_gwei"`,
		`"schema":{"const":"`+paySchema+`"},`+commonSchema+`,"to":`+addressSchema+
			`,"amount_micros":{"type":"integer","minimum":1,"maximum":9007199254740991,"description":"Dollars times 1000000."},`+
			`"invoice":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$","maxLength":64,"description":"What is paid. A wallet pays one invoice once."}`)
	stopArguments = closed(`"schema","chain_id","wallet","fee_limit_gwei"`, `"schema":{"const":"`+stopSchema+`"},`+commonSchema)
	resultShape   = closed(`"schema","act","chain_id","wallet","confirmed_by"`,
		`"schema":{"const":"`+resultSchemaID+`"},"act":{"enum":["pay","stop"]},"chain_id":{"type":"integer"},"wallet":`+addressSchema+`,"to":`+addressSchema+
			`,"amount_micros":{"type":"integer"},"invoice":{"type":"string","maxLength":64},"transaction":{"type":"string","pattern":"^0x[0-9a-f]{64}$","maxLength":66},`+
			`"block":{"type":"integer"},"fee_gwei":{"type":"integer"},"explorer":{"type":"string","maxLength":200},"confirmed_by":{"type":"integer","minimum":1}`)

	invoicePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Result is what the chain shows of an act, as every configured node reported it.
type Result struct {
	Schema       string `json:"schema"`
	Act          string `json:"act"`
	ChainID      uint64 `json:"chain_id"`
	Wallet       string `json:"wallet"`
	To           string `json:"to,omitempty"`
	AmountMicros uint64 `json:"amount_micros,omitzero"`
	Invoice      string `json:"invoice,omitempty"`
	Transaction  string `json:"transaction,omitempty"`
	Block        uint64 `json:"block,omitzero"`
	FeeGwei      uint64 `json:"fee_gwei,omitzero"`
	Explorer     string `json:"explorer,omitempty"`
	ConfirmedBy  int    `json:"confirmed_by"`
}

// Arguments are the arguments of both acts. They repeat the target on purpose:
// the permit's digest covers the arguments alone, so this is how it covers the
// chain, the wallet and the recipient. The target still decides.
type Arguments struct {
	Schema       string `json:"schema"`
	ChainID      uint64 `json:"chain_id"`
	Wallet       string `json:"wallet"`
	To           string `json:"to,omitempty"`
	AmountMicros uint64 `json:"amount_micros,omitzero"`
	Invoice      string `json:"invoice,omitempty"`
	FeeLimitGwei uint64 `json:"fee_limit_gwei"`
}

// target names the recipient for a payment, so a mandate's list of targets is
// the list of who may be paid.
func target(chainID uint64, wallet evm.Address) string {
	return fmt.Sprintf("eip155:%d:%s", chainID, wallet)
}

// act is an effect read from its own bytes.
type act struct {
	pay        bool
	chainID    uint64
	wallet, to evm.Address
	micros     uint64
	invoice    string
	feeGwei    uint64
	effect     adapters.Effect
}

func malformed(format string, args ...any) *adapters.Refusal {
	return adapters.Refuse(contracts.ReasonSchemaViolation, format, args...)
}

// read checks an effect against its own bytes and the one chain this gateway
// serves, and reads nothing else.
func (a *Adapter) read(e adapters.Effect) (act, *adapters.Refusal) {
	x := act{pay: e.EffectType == Pay, chainID: a.cfg.ChainID, effect: e}
	want, parts := paySchema, 4
	if !x.pay {
		if e.EffectType != Stop {
			return x, malformed("%q is not an agent wallet effect", e.EffectType)
		}
		want, parts = stopSchema, 3
	}
	names := strings.Split(e.Target, ":")
	if len(names) != parts || names[0] != "eip155" || names[1] != fmt.Sprint(a.cfg.ChainID) {
		return x, malformed("the target is eip155:%d:{wallet}, and :{recipient} for a payment", a.cfg.ChainID)
	}
	for i, into := range []*evm.Address{&x.wallet, &x.to}[:parts-2] {
		address, err := evm.ParseAddress(names[2+i])
		if err != nil || names[2+i] != address.String() || address == (evm.Address{}) {
			return x, malformed("the target's addresses are written in lower case")
		}
		*into = address
	}
	var args Arguments
	decoder := json.NewDecoder(bytes.NewReader(e.Arguments))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&args); err != nil || args.Schema != want || decoder.More() {
		return x, malformed("the arguments are not a %s object", want)
	}
	same := args.ChainID == x.chainID && args.Wallet == x.wallet.String()
	if x.pay {
		same = same && args.To == x.to.String()
	} else {
		same = same && args.To == "" && args.AmountMicros == 0 && args.Invoice == ""
	}
	switch {
	case !same:
		return x, malformed("the arguments and the target do not name the same act")
	case x.pay && (args.AmountMicros == 0 || args.AmountMicros > maxSafe || !invoicePattern.MatchString(args.Invoice)):
		return x, malformed("a payment names amount_micros and an invoice")
	case args.FeeLimitGwei == 0 || args.FeeLimitGwei > a.cfg.MaxFeeGwei:
		return x, malformed("fee_limit_gwei is 1 to %d on this gateway", a.cfg.MaxFeeGwei)
	}
	x.micros, x.invoice, x.feeGwei = args.AmountMicros, args.Invoice, args.FeeLimitGwei
	return x, nil
}

// invoiceWord is the invoice as the contract keeps it.
func (x act) invoiceWord() evm.Word { return evm.Word(sha256.Sum256([]byte(x.invoice))) }

// permitWord ties the payment on the chain to one permit and to the exact act it
// allows. A reader who has the receipt can compute it.
func (x act) permitWord(inv *adapters.Invocation) evm.Word {
	arguments := sha256.Sum256(x.effect.Arguments)
	return evm.Word(sha256.Sum256(fmt.Appendf(nil, "helm/evm-permit/v1\x00%s\x00%s\x00%s\x00%x", inv.PermitID, inv.AttemptID, x.effect.Target, arguments)))
}

const payCall = "pay(uint32,bytes32,bytes32,address,uint64,uint48)"

// call is the contract call of the act, in the wallet's session number session.
func (x act) call(session uint64, permit evm.Word, deadline uint64) []byte {
	if !x.pay {
		return evm.Call("stop()")
	}
	return evm.Call(payCall, evm.Uint(session), x.invoiceWord(), permit, evm.Addr(x.to), evm.Uint(x.micros), evm.Uint(deadline))
}
