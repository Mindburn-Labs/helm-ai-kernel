// quantum_posture: this report describes classical Ed25519 receipt.v5 checks
// only; it adds no post-quantum assurance.
package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	helmcrypto "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/crypto"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/receiptverify"
)

// receiptIntegrity is the signature checked under the key the file carries. It
// says nothing about who signed.
type receiptIntegrity string

const (
	receiptIntegrityValid   receiptIntegrity = "valid"
	receiptIntegrityInvalid receiptIntegrity = "invalid"
	// receiptIntegrityNotChecked means the file carries no Ed25519 key for the
	// receipt. That is not a mismatch: nothing was compared with the signature.
	receiptIntegrityNotChecked receiptIntegrity = "not_checked"
)

// receiptOutcome is the answer of verify receipt. Only receiptAdmissible exits 0.
type receiptOutcome string

const (
	receiptAdmissible  receiptOutcome = "ADMISSIBLE"
	receiptUnverified  receiptOutcome = "UNVERIFIED"
	receiptTampered    receiptOutcome = "TAMPERED"
	receiptBrokenChain receiptOutcome = "BROKEN_CHAIN"
)

// verifyReceiptIntegrityScope travels with integrity_valid in the JSON report,
// because "integrity" alone reads as "the file is as it was signed".
const verifyReceiptIntegrityScope = "integrity_valid is the receipt.v5 signature checked over signed_members under the key the file carries for the receipt: " +
	"its public_key_set.ed25519, or else the public_key_hex of the bundle. " +
	"It is also false when the file has neither: integrity_status is then not_checked, which shows no change to the file; " +
	"signer_trusted is the same signature under the caller's key, and false when no check ran. Neither covers unsigned_members, which can be rewritten without changing either, " +
	"except the key integrity_valid is checked under"

// embeddedReceiptIntegrity checks a receipt's signature under the Ed25519 key
// the file carries for it: the receipt's own public_key_set, or else the
// public_key_hex of the bundle around it. The receipt's own key comes first
// because a bundle can hold receipts of several signers and names one key.
func embeddedReceiptIntegrity(receipt *contracts.Receipt, bundleKeyHex string) receiptIntegrity {
	key := strings.TrimSpace(receipt.PublicKeySet[helmcrypto.SigPrefixEd25519])
	if key == "" {
		key = strings.TrimSpace(bundleKeyHex)
	}
	if key == "" {
		return receiptIntegrityNotChecked
	}
	if ok, _, err := helmcrypto.VerifyReceiptSignature(key, receipt); err != nil || !ok {
		return receiptIntegrityInvalid
	}
	return receiptIntegrityValid
}

// decideReceiptOutcome turns the checks into one answer.
//
// TAMPERED needs evidence in the file itself: a signature that does not match
// the key the file carries. Without such a key a failed signature is
// UNVERIFIED, because an altered file and a file signed by someone else look
// the same. BROKEN_CHAIN means every signature verifies under the caller's key
// and the receipts are still not the sequence that was signed. Every other
// failed check, and a verification that ran none, is UNVERIFIED.
func decideReceiptOutcome(integrity receiptIntegrity, signerTrusted bool, verification receiptverify.Result) receiptOutcome {
	switch {
	case integrity == receiptIntegrityInvalid:
		return receiptTampered
	case !signerTrusted:
		return receiptUnverified
	case receiptCheckStatus(verification, receiptverify.CheckClosure) == receiptverify.StatusFail:
		return receiptBrokenChain
	case !verification.Valid:
		return receiptUnverified
	}
	return receiptAdmissible
}

// receiptCheckStatus is the status of a named check, or "" when it did not run.
func receiptCheckStatus(verification receiptverify.Result, name receiptverify.CheckName) receiptverify.Status {
	for _, check := range verification.Checks {
		if check.Name == name {
			return check.Status
		}
	}
	return ""
}

// receiptReport is what verify receipt prints, in either output form.
type receiptReport struct {
	path, anchor string
	receipts     []*contracts.Receipt
	file         receiptFileMembers
	verification receiptverify.Result
	// integrities holds one entry per receipt; integrity is the worst of them.
	integrities   []receiptIntegrity
	integrity     receiptIntegrity
	signerTrusted bool
	outcome       receiptOutcome
}

func newReceiptReport(path, anchor string, bundle receiptverify.Bundle, file receiptFileMembers, verification receiptverify.Result) receiptReport {
	report := receiptReport{
		path: path, anchor: anchor, receipts: bundle.Receipts, file: file, verification: verification,
		integrity: receiptIntegrityValid,
		// The signature under the caller's key, for every receipt. A receipt that
		// cannot be canonically hashed is not trusted either.
		signerTrusted: receiptCheckStatus(verification, receiptverify.CheckIdentity) == receiptverify.StatusPass &&
			receiptCheckStatus(verification, receiptverify.CheckIntegrity) != receiptverify.StatusFail,
	}
	for _, receipt := range bundle.Receipts {
		integrity := embeddedReceiptIntegrity(receipt, bundle.PublicKeyHex)
		report.integrities = append(report.integrities, integrity)
		if integrity == receiptIntegrityInvalid || report.integrity == receiptIntegrityValid {
			report.integrity = integrity
		}
	}
	report.outcome = decideReceiptOutcome(report.integrity, report.signerTrusted, verification)
	return report
}

// failures says why the verification is not valid, one line per failed check.
func (r receiptReport) failures() []string {
	failed := append([]string{}, r.verification.Errors...)
	for _, check := range r.verification.Checks {
		if check.Status == receiptverify.StatusFail {
			failed = append(failed, string(check.Name)+": "+check.Detail)
		}
	}
	return failed
}

// document is the JSON report. One receipt keeps its members at the top level.
// A chain has no single verdict, so its receipts are listed under "receipts".
func (r receiptReport) document() map[string]any {
	checks := r.verification.Checks
	if checks == nil {
		checks = []receiptverify.Check{}
	}
	document := map[string]any{
		"receipt":           r.path,
		"receipt_count":     len(r.receipts),
		"outcome":           r.outcome,
		"signature_version": contracts.ReceiptSignatureV5,
		"integrity_valid":   r.integrity == receiptIntegrityValid,
		"integrity_status":  r.integrity,
		"integrity_scope":   verifyReceiptIntegrityScope,
		"signed_members":    receiptverify.ReceiptV5SignedMembers(),
		"signer_trusted":    r.signerTrusted,
		"trust_anchor":      r.anchor,
		"checks":            checks,
	}
	if len(r.verification.Errors) > 0 {
		document["errors"] = r.verification.Errors
	}
	entries := make([]map[string]any, 0, len(r.receipts))
	for i, receipt := range r.receipts {
		entries = append(entries, map[string]any{
			"receipt_id":       receipt.ReceiptID,
			"decision_id":      receipt.DecisionID,
			"verdict":          receipt.Verdict,
			"reason_code":      receipt.ReasonCode,
			"integrity_valid":  r.integrities[i] == receiptIntegrityValid,
			"integrity_status": r.integrities[i],
			"unsigned_members": r.file.unsigned[i],
		})
	}
	if r.file.chain {
		document["receipts"] = entries
		document["unsigned_members"] = r.file.unsignedOuter
		return document
	}
	for name, value := range entries[0] {
		document[name] = value
	}
	return document
}

func (r receiptReport) writeText(w io.Writer) {
	r.writeHeadline(w)
	for _, failure := range r.failures() {
		writeText(w, "  failed:    %s\n", failure)
	}
	_, _ = fmt.Fprintf(w, "%sKernel receipt.v5 offline verification%s\n", ColorBold, ColorReset)
	writeText(w, "  receipt:   %s\n", r.path)
	// A signature under the caller's key establishes the signed members. A wrong
	// key in the file and a broken chain do not change that.
	claimed := ""
	if !r.signerTrusted {
		claimed = " (unverified — claimed by the receipt, not established)"
	}
	if r.file.chain {
		writeText(w, "  receipts:  %d\n", len(r.receipts))
		for i, receipt := range r.receipts {
			writeText(w, "  [%d] id:    %s\n", i, receipt.ReceiptID)
			writeText(w, "      verdict: %s%s\n", receipt.Verdict, claimed)
			writeText(w, "      reason:  %s\n", receipt.ReasonCode)
		}
	} else {
		writeText(w, "  id:        %s\n", r.receipts[0].ReceiptID)
		writeText(w, "  verdict:   %s%s\n", r.receipts[0].Verdict, claimed)
		writeText(w, "  reason:    %s\n", r.receipts[0].ReasonCode)
	}
	writeText(w, "  version:   %s\n", contracts.ReceiptSignatureV5)
	signed := receiptverify.ReceiptV5SignedMembers()
	r.writeIntegrity(w, len(signed))
	writeText(w, "  trusted:   %v\n", r.signerTrusted)
	writeText(w, "  anchor:    %s\n", r.anchor)
	if r.verification.GatewayReceipts > 0 {
		writeText(w, "  gateway:   %d gateway receipt(s), %d binding document(s) verified%s\n", r.verification.GatewayReceipts, r.verification.BindingsChecked, r.unestablished())
	}
	if r.file.chain {
		r.writeChain(w)
	}
	writeText(w, "  signed:    %s\n", strings.Join(signed, ", "))
	r.writeUnsigned(w)
}

// countIntegrity is the number of receipts in one integrity state.
func (r receiptReport) countIntegrity(state receiptIntegrity) int {
	count := 0
	for _, integrity := range r.integrities {
		if integrity == state {
			count++
		}
	}
	return count
}

func (r receiptReport) writeIntegrity(w io.Writer, signed int) {
	valid, invalid, notChecked := r.countIntegrity(receiptIntegrityValid), r.countIntegrity(receiptIntegrityInvalid), r.countIntegrity(receiptIntegrityNotChecked)
	switch {
	case notChecked == len(r.receipts):
		writeText(w, "  integrity: not checked (the file has no key under public_key_set.ed25519 or a bundle public_key_hex to check the signature against)\n")
	case notChecked > 0:
		writeText(w, "  integrity: %d valid, %d invalid, %d not checked (the signature over the %d signed members, under the key the file carries for each receipt, where it carries one)\n", valid, invalid, notChecked, signed)
	default:
		writeText(w, "  integrity: %v (the signature over the %d signed members, under the key the file carries for each receipt)\n", invalid == 0, signed)
	}
}

// writeHeadline prints the outcome and what it does and does not establish.
// Each line has to be true of every file that reaches it: the exact reason of
// a failed check is on the "failed:" line, in the words of the check.
func (r receiptReport) writeHeadline(w io.Writer) {
	headline := func(color, text string) { _, _ = fmt.Fprintf(w, "%s%s%s\n", color, text, ColorReset) }
	switch r.outcome {
	case receiptAdmissible:
		if len(r.receipts) > 1 {
			headline(ColorGreen, fmt.Sprintf("ADMISSIBLE — all %d receipt.v5 signatures verify under the caller-supplied key and the chain is unbroken", len(r.receipts)))
			return
		}
		headline(ColorGreen, "ADMISSIBLE — receipt.v5 signature verifies under the caller-supplied key")
	case receiptTampered:
		if r.signerTrusted {
			headline(ColorRed, "TAMPERED — the key this file carries does not match its signature")
			_, _ = fmt.Fprintf(w, "  The signature does verify under the supplied key, so the key the file carries is the part that is wrong. Do not use that key.\n")
		} else {
			headline(ColorRed, "TAMPERED — this receipt.v5 file does not match its own signature")
			_, _ = fmt.Fprintf(w, "  The signed members, the signature and the key in the file do not belong together. Do not act on anything below.\n")
		}
		for i, integrity := range r.integrities {
			if r.file.chain && integrity == receiptIntegrityInvalid {
				writeText(w, "  receipt[%d] %s does not match the key the file carries for it.\n", i, r.receipts[i].ReceiptID)
			}
		}
	case receiptBrokenChain:
		headline(ColorRed, "BROKEN CHAIN — every receipt signature verifies under the supplied key, but the receipts are not an unbroken sequence")
		_, _ = fmt.Fprintf(w, "  A receipt is missing, repeated, out of order or altered outside its signed members, its clock does not advance, or these receipts were never one chain.\n  Do not read the file as one complete record.\n")
	default:
		r.writeUnverifiedHeadline(w, headline)
	}
}

func (r receiptReport) writeUnverifiedHeadline(w io.Writer, headline func(color, text string)) {
	switch receiptCheckStatus(r.verification, receiptverify.CheckIdentity) {
	case receiptverify.StatusPass:
		headline(ColorRed, "UNVERIFIED — every receipt signature verifies under the supplied key, but another check on this file failed")
	case receiptverify.StatusFail:
		headline(ColorRed, "UNVERIFIED — the supplied key does not establish this file")
		if keyless := r.countIntegrity(receiptIntegrityNotChecked); keyless > 0 {
			writeText(w, "  The file has no key under public_key_set.ed25519 or a bundle public_key_hex for %d of %d receipt(s), so it cannot show whether they were altered.\n", keyless, len(r.receipts))
		} else {
			writeText(w, "  Each signature matches the key the file carries, but a key that arrives inside the file is not a trust root.\n")
		}
	default:
		headline(ColorRed, "UNVERIFIED — no check ran under the supplied key")
	}
}

// unestablished qualifies a check that passed over receipts the supplied key
// did not vouch for: a forger's own chain links and binds just as well.
func (r receiptReport) unestablished() string {
	if r.signerTrusted {
		return ""
	}
	return " (among these receipts only, which the supplied key does not establish)"
}

// writeChain states closure and every other check. "Unbroken" is a statement
// about the receipts in the file, not about the ones that may be missing from
// either end of it.
func (r receiptReport) writeChain(w io.Writer) {
	switch receiptCheckStatus(r.verification, receiptverify.CheckClosure) {
	case receiptverify.StatusPass:
		writeText(w, "  chain:     unbroken from the first receipt in the file to the last; receipts before or after them are not visible here%s\n", r.unestablished())
	case receiptverify.StatusFail:
		writeText(w, "  chain:     broken\n")
	case receiptverify.StatusNotApplicable:
		writeText(w, "  chain:     not checked (it takes two receipts to check a link)\n")
	default:
		writeText(w, "  chain:     not checked\n")
	}
	for _, check := range r.verification.Checks {
		writeText(w, "  check:     %s %s — %s\n", string(check.Name), string(check.Status), check.Detail)
	}
}

func (r receiptReport) writeUnsigned(w io.Writer) {
	if !r.file.chain {
		if len(r.file.unsigned[0]) > 0 {
			writeText(w, "  unsigned:  %s\n", strings.Join(r.file.unsigned[0], ", "))
			writeText(w, "             no signature covers these members of the file; they are its writer's claims, not checked here\n")
		}
		return
	}
	listed := false
	for i, unsigned := range r.file.unsigned {
		if len(unsigned) > 0 {
			listed = true
			writeText(w, "  unsigned:  receipt[%d]: %s\n", i, strings.Join(unsigned, ", "))
		}
	}
	if len(r.file.unsignedOuter) > 0 {
		listed = true
		writeText(w, "  unsigned:  beside the receipts: %s\n", strings.Join(r.file.unsignedOuter, ", "))
	}
	if !listed {
		return
	}
	writeText(w, "             no signature on the same receipt covers these members. In an unbroken chain the next receipt pins what this verifier\n")
	writeText(w, "             reads from the ones the receipt format defines, except transparency, log_id and leaf_index. It reads free-form members\n")
	writeText(w, "             such as metadata whole. Nothing pins any other undefined name, the last receipt's or the ones beside the receipts\n")
}
