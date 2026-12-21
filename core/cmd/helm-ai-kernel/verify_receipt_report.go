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
	// receiptIntegrityNotChecked means the file carries no Ed25519 key. That is
	// not a mismatch: nothing in the file was compared with its signature.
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
const verifyReceiptIntegrityScope = "integrity_valid is the receipt.v5 signature checked over signed_members under the key the file carries. " +
	"It is also false when the file carries no key: integrity_status is then not_checked, which shows no change to the file; " +
	"signer_trusted is the same signature under the caller's key. Neither covers unsigned_members, which can be rewritten without changing either"

// embeddedReceiptIntegrity checks a receipt's signature under the Ed25519 key
// the file carries for it: the receipt's own public_key_set, or else the
// public_key_hex of the bundle around it.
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
		"checks":            r.verification.Checks,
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
	// The signed members are established by a signature under the caller's key
	// that the file does not contradict. Closure is about the sequence.
	claimed := ""
	if !r.signerTrusted || r.integrity == receiptIntegrityInvalid {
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
	if r.integrity == receiptIntegrityNotChecked {
		writeText(w, "  integrity: not checked (the file carries no key of its own; the signature over the %d signed members was tried under the supplied key only)\n", len(signed))
	} else {
		writeText(w, "  integrity: %v (the signature over the %d signed members, under the key the file carries)\n", r.integrity == receiptIntegrityValid, len(signed))
	}
	writeText(w, "  trusted:   %v\n", r.signerTrusted)
	writeText(w, "  anchor:    %s\n", r.anchor)
	if r.file.chain {
		r.writeChain(w)
	}
	writeText(w, "  signed:    %s\n", strings.Join(signed, ", "))
	r.writeUnsigned(w)
}

func (r receiptReport) writeHeadline(w io.Writer) {
	headline := func(color, text string) { _, _ = fmt.Fprintf(w, "%s%s%s\n", color, text, ColorReset) }
	switch {
	case r.outcome == receiptAdmissible && len(r.receipts) > 1:
		headline(ColorGreen, fmt.Sprintf("ADMISSIBLE — all %d receipt.v5 signatures verify under the caller-supplied key and the chain is unbroken", len(r.receipts)))
	case r.outcome == receiptAdmissible:
		headline(ColorGreen, "ADMISSIBLE — receipt.v5 signature verifies under the caller-supplied key")
	case r.outcome == receiptTampered:
		headline(ColorRed, "TAMPERED — this receipt.v5 file does not match its own signature")
		for i, integrity := range r.integrities {
			if r.file.chain && integrity == receiptIntegrityInvalid {
				writeText(w, "  receipt[%d] %s does not match the key the file carries.\n", i, r.receipts[i].ReceiptID)
			}
		}
		if r.signerTrusted {
			_, _ = fmt.Fprintf(w, "  The signature does verify under the supplied key, so the key the file carries is the part that is wrong. Do not use that key.\n")
		} else {
			_, _ = fmt.Fprintf(w, "  A signed member, the signature or the key in the file was altered after signing. Do not act on anything below.\n")
		}
	case r.outcome == receiptBrokenChain:
		headline(ColorRed, "BROKEN CHAIN — every signature verifies under the supplied key, but the receipts are not an unbroken sequence")
		_, _ = fmt.Fprintf(w, "  A receipt is missing, repeated, out of order or altered outside its signed members. Do not read the file as the whole record.\n")
	case r.signerTrusted:
		headline(ColorRed, "UNVERIFIED — every receipt signature verifies under the supplied key, but another check on this file failed")
	case receiptCheckStatus(r.verification, receiptverify.CheckIdentity) != receiptverify.StatusFail:
		headline(ColorRed, "UNVERIFIED — this file could not be checked")
	case r.integrity == receiptIntegrityValid:
		headline(ColorRed, "UNVERIFIED — signature is intact but the signer is not the supplied trust anchor")
		_, _ = fmt.Fprintf(w, "  A key that arrives inside the receipt is not a trust root. Pass --trusted-public-key-file.\n")
	default:
		headline(ColorRed, "UNVERIFIED — the signature does not verify under the supplied key, and the file carries no key of its own to check it against")
		_, _ = fmt.Fprintf(w, "  Either another key signed it or a signed member was altered: this file cannot show which. Do not act on anything below.\n")
	}
}

// writeChain states closure and every other check. "Unbroken" is a statement
// about the receipts in the file, not about the ones that may be missing from
// either end of it.
func (r receiptReport) writeChain(w io.Writer) {
	switch receiptCheckStatus(r.verification, receiptverify.CheckClosure) {
	case receiptverify.StatusPass:
		writeText(w, "  chain:     unbroken from the first receipt in the file to the last; receipts before or after them are not visible here\n")
	case receiptverify.StatusFail:
		writeText(w, "  chain:     broken\n")
	default:
		writeText(w, "  chain:     not checked (it takes two receipts to check a link)\n")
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
	for i, unsigned := range r.file.unsigned {
		if len(unsigned) > 0 {
			writeText(w, "  unsigned:  receipt[%d]: %s\n", i, strings.Join(unsigned, ", "))
		}
	}
	if len(r.file.unsignedOuter) > 0 {
		writeText(w, "  unsigned:  beside the receipts: %s\n", strings.Join(r.file.unsignedOuter, ", "))
	}
	writeText(w, "             no signature on the same receipt covers these members; the integrity check above says what the next receipt pins\n")
}
