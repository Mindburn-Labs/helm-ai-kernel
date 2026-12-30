package evm

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The expected bytes come from foundry's cast v1.11.0:
//
//	cast mktx --private-key <key> --chain 97 --nonce <n> --gas-limit 150000 \
//	  --gas-price 2000000000 --priority-gas-price 1000000000 <to> <data>
//
// The key is the example of EIP-155: the byte 0x46, 32 times.
var exampleKey = "0x" + strings.Repeat("46", 32)

const exampleAccount = "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"

func TestATransactionIsSignedAsCastSignsIt(t *testing.T) {
	key, err := ParseKey(exampleKey)
	if err != nil || key.Address().Checksum() != exampleAccount {
		t.Fatalf("account %v, %v", key.Address().Checksum(), err)
	}
	for _, v := range []struct {
		nonce     uint64
		to        string
		data      []byte
		raw, hash string
	}{
		{7, "0x00000000000000000000000000000000000000aa", []byte{0xde, 0xad, 0xbe, 0xef},
			"0x02f86f6107843b9aca008477359400830249f09400000000000000000000000000000000000000aa8084deadbeefc001a0ef39a0ca1a2d1ed600ed8f8c67b00bba5d638791f40dd5105834c8513dc1eccda0596eccc5369d2890bb8847cf413bb6bb40072cec4d798594d3b4d4bea069fbee",
			"0xbb8b5ff53c87df4b6fe0cd3094e46e02cab69d8304acb6bf15d24c99de6f5305"},
		// The first nonce, and data and a body that need a long length.
		{0, "0x5FbDB2315678afecb367f032d93F642f64180aa3", []byte(strings.Repeat("\x11", 196)),
			"0x02f901306180843b9aca008477359400830249f0945fbdb2315678afecb367f032d93f642f64180aa380b8c4" + strings.Repeat("11", 196) +
				"c001a0d362b28b7ab2bb5380a441876624fce927c38f2cfc561951e824fbd8f89c3d93a01204533e7e1240d3b58823252b7d5050bf31674fe38939ea6297ed19c43a62f0",
			"0x6016d60c3e44f2385697c8ae5885a862111258783945caa6a822104f683533df"},
	} {
		to, err := ParseAddress(v.to)
		if err != nil {
			t.Fatal(err)
		}
		raw, hash := Tx{ChainID: 97, Nonce: v.nonce, Gas: 150_000, TipCap: big.NewInt(1e9), FeeCap: big.NewInt(2e9), To: &to, Data: v.data}.Sign(key)
		if Hex(raw) != v.raw || Hex(hash[:]) != v.hash {
			t.Errorf("nonce %d:\n got %s %s\nwant %s %s", v.nonce, Hex(raw), Hex(hash[:]), v.raw, v.hash)
		}
	}
}

func TestSelectorsAndHashesAreTheChains(t *testing.T) {
	// cast keccak helm; cast sig "pay(...)"
	if got := Hex(Keccak([]byte("helm"))); got != "0x92246c8fbcbd5655006e825279c70f01cedd1261ffa6873684cb02fa5276a049" {
		t.Error(got)
	}
	selector := Selector("pay(uint32,bytes32,bytes32,address,uint64,uint48)")
	if got := Hex(selector[:]); got != "0xcfb3a309" {
		t.Error(got)
	}
}

func TestAMistypedAddressIsRefused(t *testing.T) {
	for _, bad := range []string{
		"", "0x", "5FbDB2315678afecb367f032d93F642f64180aa3", "0x5FbDB2315678afecb367f032d93F642f64180aa",
		"0x5FbDB2315678afecb367f032d93F642f64180aA3", // one letter in the wrong case
		"0x5fbdb2315678afecb367f032d93f642f64180aag",
	} {
		if a, err := ParseAddress(bad); err == nil {
			t.Errorf("%q was read as %s", bad, a)
		}
	}
	for _, good := range []string{"0x5FbDB2315678afecb367f032d93F642f64180aa3", "0x5fbdb2315678afecb367f032d93f642f64180aa3", "0x5FBDB2315678AFECB367F032D93F642F64180AA3"} {
		if a, err := ParseAddress(good); err != nil || a.String() != "0x5fbdb2315678afecb367f032d93f642f64180aa3" {
			t.Errorf("%q: %s, %v", good, a, err)
		}
	}
}

func TestAKeyOutOfRangeIsRefused(t *testing.T) {
	order := "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
	for _, bad := range []string{"", "0x00", strings.Repeat("0", 64), order, strings.Repeat("f", 64), strings.Repeat("1", 66)} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("%q was taken as a key", bad)
		}
	}
}

func TestANodeIsReachedOnlyOverHTTPSOrOnThisMachine(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://node.example/key": true, "http://127.0.0.1:8545": true, "http://localhost:8545": true, "http://[::1]:8545": true,
		"http://node.example": false, "http://127.0.0.1.node.example": false, "ftp://127.0.0.1": false, "node.example": false, "": false,
	} {
		if _, err := NewNode(url); (err == nil) != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
}

func TestANodesAnswerIsReadWithCare(t *testing.T) {
	var answer string
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	node, err := NewNode(srv.URL + "/secret-key")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{``, `null`, `{}`, `{"result":null}`, `{"result":"12"}`, `{"result":"0x"}`, `{"result":"0x1ffffffffffffffff"}`, `{"result":7}`,
		`{"result":"0x1","error":{"message":"no"}}`, `{"result":"` + strings.Repeat("0", maxAnswer) + `"}`} {
		answer = bad
		var q Quantity
		if err := node.Read(t.Context(), &q, "eth_chainId"); err == nil {
			t.Errorf("%.40q was read as %d", bad, q)
		} else if strings.Contains(err.Error(), "secret-key") {
			t.Errorf("the error names the node's URL: %v", err)
		}
	}
	if calls != 10 {
		t.Errorf("%d calls for 10 questions", calls)
	}
	srv.Close()
	if err := node.Read(t.Context(), new(Quantity), "eth_chainId"); err == nil || strings.Contains(err.Error(), "secret-key") {
		t.Errorf("a dead node: %v", err)
	}
}

func TestARevertIsFoundWhereverTheNodePutsIt(t *testing.T) {
	for _, data := range []string{`"0x08c379a0"`, `{"data":"0x08c379a0"}`} {
		if got := Hex((&AnswerError{Data: json.RawMessage(data)}).Revert()); got != "0x08c379a0" {
			t.Errorf("%s: %s", data, got)
		}
	}
	if got := (&AnswerError{}).Revert(); len(got) != 0 {
		t.Errorf("an error without data: %x", got)
	}
}
