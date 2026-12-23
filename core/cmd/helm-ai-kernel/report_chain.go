package main

// quantum_posture: the report checks classical Ed25519 receipt signatures with
// receiptverify; it adds no cryptographic control and makes no post-quantum
// assurance claim.

import (
	"cmp"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/receiptverify"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/store"
)

// Outcomes of the checks in ChainIntegrityReport. They are not VERIFIED or
// FAILED in JSON, because those belong to the evidence verifier.
const (
	reportCheckOK            = "ok"
	reportCheckFailed        = "failed"
	reportCheckNotApplicable = "not_applicable"
	reportCheckNotChecked    = "not_checked"
)

// ChainIntegrityReport says which properties of the receipt chains were checked
// and what came out.
type ChainIntegrityReport struct {
	// Verified is true when at least one hash link or signature was checked, no
	// check failed and no link was left out. HashLinks and Signatures say which
	// ones ran.
	Verified         bool   `json:"verified"`
	LamportMonotonic bool   `json:"lamport_monotonic"`
	ChainLength      int    `json:"chain_length"`
	Gaps             int    `json:"gaps"`
	MerkleRoot       string `json:"merkle_root,omitempty"`

	// Chains counts the hash chains, one for each session of each tenant.
	Chains int `json:"chains"`
	// HashLinks is the result of recomputing every prev_hash: ok, failed,
	// not_checked, or not_applicable when every chain holds one receipt.
	HashLinks    string `json:"hash_links"`
	LinksChecked int    `json:"links_checked"`
	// LinksNotChecked counts the links in chains with a receipt whose hash
	// cannot be computed again.
	LinksNotChecked int `json:"links_not_checked,omitzero"`
	// Signatures is ok, failed, or not_checked without a caller-supplied key.
	Signatures string   `json:"signatures"`
	Errors     []string `json:"errors,omitempty"`
}

// groupReceiptChains splits receipts into the hash chains they were appended
// to, each in causal order. Each session has its own chain and its own clock,
// so receipts of two sessions do not follow from one another.
func groupReceiptChains(receipts []*contracts.Receipt, rows map[string]store.ReceiptChainRow) [][]*contracts.Receipt {
	chains := make(map[string][]*contracts.Receipt)
	for _, r := range receipts {
		key := cmp.Or(rows[r.ReceiptID].Session, r.SessionID)
		chains[key] = append(chains[key], r)
	}
	out := make([][]*contracts.Receipt, 0, len(chains))
	for _, key := range slices.Sorted(maps.Keys(chains)) {
		chain := chains[key]
		sortReceiptsCausally(chain)
		out = append(out, chain)
	}
	return out
}

func sortReceiptsCausally(receipts []*contracts.Receipt) {
	slices.SortFunc(receipts, func(a, b *contracts.Receipt) int {
		return cmp.Or(cmp.Compare(a.LamportClock, b.LamportClock), strings.Compare(a.ReceiptID, b.ReceiptID))
	})
}

// failed reports whether a check that ran did not hold.
func (r ChainIntegrityReport) failed() bool { return len(r.Errors) > 0 }

// checkReceiptChains recomputes every hash link and, under a key the caller
// supplied, every signature. Without a key it says that signatures were not
// checked: a key that travels with the receipts is not a trust root.
func checkReceiptChains(chains [][]*contracts.Receipt, rows map[string]store.ReceiptChainRow, trustedKey ed25519.PublicKey) ChainIntegrityReport {
	result := ChainIntegrityReport{
		LamportMonotonic: true,
		Chains:           len(chains),
		HashLinks:        reportCheckNotApplicable,
		Signatures:       reportCheckNotChecked,
	}
	for _, chain := range chains {
		result.ChainLength += len(chain)
		for i := 1; i < len(chain); i++ {
			if chain[i].LamportClock <= chain[i-1].LamportClock {
				result.LamportMonotonic = false
				result.Gaps++
				result.Errors = append(result.Errors, fmt.Sprintf("clock order: receipt %s is not after receipt %s", chain[i].ReceiptID, chain[i-1].ReceiptID))
			}
		}

		if first := chain[0]; !isGenesisPrevHash(first.PrevHash) {
			result.HashLinks = reportCheckFailed
			result.Errors = append(result.Errors, fmt.Sprintf("hash link: receipt %s follows a receipt that the database does not hold", first.ReceiptID))
		}

		// The legacy opt-in only lets the hash links of old receipts be read;
		// their signatures are refused below.
		links := receiptverify.VerifyBundleWith(receiptverify.Bundle{Receipts: chain},
			receiptverify.TrustRoot{AllowSelfAttested: true}, receiptverify.Options{AllowLegacyV4: true})
		for _, check := range links.Checks {
			if check.Name != receiptverify.CheckClosure || check.Status == receiptverify.StatusNotApplicable {
				continue
			}
			if slices.ContainsFunc(chain, func(r *contracts.Receipt) bool { return rows[r.ReceiptID].Unhashed }) {
				result.LinksNotChecked += len(chain) - 1
				continue
			}
			result.LinksChecked += len(chain) - 1
			if check.Status == receiptverify.StatusFail {
				result.HashLinks = reportCheckFailed
				result.Errors = append(result.Errors, "hash link: "+check.Detail)
			} else if result.HashLinks != reportCheckFailed {
				result.HashLinks = reportCheckOK
			}
		}

		if trustedKey == nil {
			continue
		}
		signed := receiptverify.VerifyBundle(receiptverify.Bundle{Receipts: chain},
			receiptverify.TrustRoot{Keys: map[string]string{"caller": hex.EncodeToString(trustedKey)}})
		if reason := signatureFailure(signed); reason != "" {
			result.Signatures = reportCheckFailed
			result.Errors = append(result.Errors, "signature check: "+reason)
		} else if result.Signatures != reportCheckFailed {
			result.Signatures = reportCheckOK
		}
	}

	if result.HashLinks == reportCheckNotApplicable && result.LinksNotChecked > 0 {
		result.HashLinks = reportCheckNotChecked
	}
	checked := result.HashLinks == reportCheckOK || result.Signatures == reportCheckOK
	result.Verified = checked && !result.failed() && result.LinksNotChecked == 0
	return result
}

// signatureFailure returns why the signatures of a chain do not hold under the
// caller's key, or "". Hash links are reported on their own.
func signatureFailure(result receiptverify.Result) string {
	if len(result.Errors) > 0 {
		return result.Errors[0]
	}
	signatures := false
	for _, check := range result.Checks {
		if check.Name == receiptverify.CheckClosure {
			continue
		}
		if check.Status == receiptverify.StatusFail {
			return fmt.Sprintf("%s: %s", check.Name, check.Detail)
		}
		signatures = signatures || check.Name == receiptverify.CheckIdentity && check.Status == receiptverify.StatusPass
	}
	if !signatures {
		return "no signature was checked"
	}
	return ""
}
