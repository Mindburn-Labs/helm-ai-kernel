// Package evm is the little of an EVM client the agent wallet needs: accounts,
// contract calls of static words, EIP-1559 transactions signed here, and
// JSON-RPC to one node.
package evm

// quantum_posture: signs classical secp256k1 transactions and hashes with
// Keccak-256, as the chain demands; no post-quantum claim is made.

import (
	"encoding/hex"
	"errors"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// Address is an account or a contract.
type Address [20]byte

// ParseAddress reads 0x and 40 hexadecimal characters. A mixed-case address
// must carry the right EIP-55 checksum, so a mistyped one is refused.
func ParseAddress(s string) (Address, error) {
	digits, ok := strings.CutPrefix(s, "0x")
	b, err := hex.DecodeString(digits)
	if !ok || err != nil || len(b) != len(Address{}) {
		return Address{}, errors.New("an address is 0x and 40 hexadecimal characters")
	}
	a := Address(b)
	if digits != strings.ToLower(digits) && digits != strings.ToUpper(digits) && s != a.Checksum() {
		return Address{}, errors.New("the address does not match its checksum")
	}
	return a, nil
}

// String is the address in lower case, the form targets and digests use.
func (a Address) String() string { return Hex(a[:]) }

// Checksum is the address as wallet apps show it (EIP-55).
func (a Address) Checksum() string {
	digits := []byte(hex.EncodeToString(a[:]))
	hash := Keccak(digits)
	for i, c := range digits {
		if c >= 'a' && hash[i/2]>>(4*(1-i%2))&15 >= 8 {
			digits[i] = c - 'a' + 'A'
		}
	}
	return "0x" + string(digits)
}

// Hex is b as 0x and hexadecimal.
func Hex(b []byte) string { return "0x" + hex.EncodeToString(b) }

// Keccak is Ethereum's Keccak-256.
func Keccak(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// Word is one 32-byte ABI word.
type Word [32]byte

// Uint is a uintN word.
func Uint(v uint64) Word { return Big(new(big.Int).SetUint64(v)) }

// Big is a uint256 word. v is not negative and fits.
func Big(v *big.Int) (w Word) {
	v.FillBytes(w[:])
	return w
}

// Addr is an address word.
func Addr(a Address) (w Word) {
	copy(w[12:], a[:])
	return w
}

// Int is the word as a number.
func (w Word) Int() *big.Int { return new(big.Int).SetBytes(w[:]) }

// Address is the word's address, and whether it is one.
func (w Word) Address() (Address, bool) { return Address(w[12:]), [12]byte(w[:12]) == [12]byte{} }

// Words cuts data into n words, and says whether it holds that many and nothing else.
func Words(data []byte, n int) ([]Word, bool) {
	if len(data) != 32*n {
		return nil, false
	}
	out := make([]Word, n)
	for i := range out {
		out[i] = Word(data[32*i:])
	}
	return out, true
}

// Topic is the topic of an event with this canonical signature.
func Topic(signature string) Word { return Word(Keccak([]byte(signature))) }

// Selector is the first four bytes a call or an error of this canonical
// signature starts with.
func Selector(signature string) [4]byte { return [4]byte(Keccak([]byte(signature))) }

// Call encodes a contract call whose arguments are all static.
func Call(signature string, args ...Word) []byte {
	selector := Selector(signature)
	out := selector[:]
	for _, a := range args {
		out = append(out, a[:]...)
	}
	return out
}

// Key is an account's private key.
type Key struct{ priv *secp256k1.PrivateKey }

// ParseKey reads 32 bytes in hexadecimal, with or without 0x.
func ParseKey(s string) (*Key, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if err != nil {
		return nil, errors.New("an account key is 32 bytes in hexadecimal")
	}
	return NewKey(b)
}

// NewKey is the key with these 32 bytes, unless they are out of the curve's range.
func NewKey(b []byte) (*Key, error) {
	var scalar secp256k1.ModNScalar
	if len(b) != 32 || scalar.SetByteSlice(b) || scalar.IsZero() {
		return nil, errors.New("the account key is not 32 bytes in range")
	}
	return &Key{secp256k1.NewPrivateKey(&scalar)}, nil
}

// Hex is the key itself, for the custody that hands it on.
func (k *Key) Hex() string { return Hex(k.priv.Serialize()) }

// Address is the key's account.
func (k *Key) Address() Address { return addressOf(k.priv.PubKey()) }

func addressOf(p *secp256k1.PublicKey) Address {
	return Address(Keccak(p.SerializeUncompressed()[1:])[12:])
}

// Tx is an EIP-1559 transaction. A nil To creates a contract. A nil Value sends no
// coins, as the gateway never does.
type Tx struct {
	ChainID, Nonce, Gas uint64
	TipCap, FeeCap      *big.Int // wei for each gas
	To                  *Address
	Value               *big.Int // wei
	Data                []byte
}

const txType = 2

// Sign returns the raw transaction and its hash.
func (t Tx) Sign(k *Key) (raw []byte, hash Word) {
	var to []byte
	if t.To != nil {
		to = t.To[:]
	}
	value := t.Value
	if value == nil {
		value = new(big.Int)
	}
	fields := [][]byte{rlpUint(t.ChainID), rlpUint(t.Nonce), rlpBig(t.TipCap), rlpBig(t.FeeCap), rlpUint(t.Gas),
		rlpBytes(to), rlpBig(value), rlpBytes(t.Data), rlpList(nil)}
	sig := ecdsa.SignCompact(k.priv, Keccak([]byte{txType}, rlpList(fields)), false)
	fields = append(fields, rlpUint(uint64(sig[0]-27)), rlpBig(new(big.Int).SetBytes(sig[1:33])), rlpBig(new(big.Int).SetBytes(sig[33:])))
	raw = append([]byte{txType}, rlpList(fields)...)
	return raw, Word(Keccak(raw))
}

func rlpUint(v uint64) []byte  { return rlpBig(new(big.Int).SetUint64(v)) }
func rlpBig(v *big.Int) []byte { return rlpBytes(v.Bytes()) }

func rlpList(fields [][]byte) []byte {
	var body []byte
	for _, f := range fields {
		body = append(body, f...)
	}
	return rlpHead(0xc0, body)
}

func rlpBytes(b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return b
	}
	return rlpHead(0x80, b)
}

func rlpHead(base byte, b []byte) []byte {
	if len(b) < 56 {
		return append([]byte{base + byte(len(b))}, b...) // #nosec G115 -- shorter than 56
	}
	size := new(big.Int).SetInt64(int64(len(b))).Bytes()
	return append(append([]byte{base + 55 + byte(len(size))}, size...), b...) // #nosec G115 -- 8 bytes at most
}
