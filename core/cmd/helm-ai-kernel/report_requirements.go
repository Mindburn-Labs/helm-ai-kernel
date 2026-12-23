package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

// reportStandards are the values of report --standard.
var reportStandards = []string{"general", "dora", "gdpr", "sox", "fca", "mica", "sec", "hipaa", "soc2"}

// Statuses of a RequirementMapping. A requirement is met or not met in the
// judgement of an auditor; receipts only hold evidence for it or do not.
const (
	evidencePresent = "EVIDENCE_PRESENT"
	evidenceNone    = "NO_EVIDENCE"
)

// reportDisclaimer ends every report.
const reportDisclaimer = "This report lists the evidence in a receipt database. It does not decide whether a requirement is met."

// RequirementMapping names the evidence that the receipts hold for a
// requirement.
type RequirementMapping struct {
	Requirement string `json:"requirement"`
	Description string `json:"description"`
	Status      string `json:"status"` // EVIDENCE_PRESENT, NO_EVIDENCE
	Evidence    string `json:"evidence"`
}

// mapRequirements lists the evidence for each requirement of a standard. A
// standard without a list gets the general rows and a note that says so.
func mapRequirements(standard string, report *ComplianceReport, signed int) (rows []RequirementMapping, note string) {
	total, denied := report.Summary.TotalActions, report.Summary.DeniedActions
	row := func(requirement, description string, present bool, evidence string) RequirementMapping {
		status := evidenceNone
		if present && total > 0 {
			status = evidencePresent
		}
		if total == 0 {
			evidence = "no receipts"
		}
		return RequirementMapping{Requirement: requirement, Description: description, Status: status, Evidence: evidence}
	}
	decisions := fmt.Sprintf("%d recorded decisions, %d of them denials", total, denied)

	switch standard {
	case "dora":
		return []RequirementMapping{
			row("DORA Art 5(1)", "ICT risk management governance", true, decisions),
			row("DORA Art 17", "ICT-related incident management process", denied > 0, fmt.Sprintf("%d denied actions; a denial is a blocked action, not an incident record", denied)),
			row("DORA Art 24", "Digital operational resilience testing", false, "receipts record decisions, not tests"),
		}, ""
	case "gdpr":
		return []RequirementMapping{
			row("GDPR Art 5(2)", "Accountability principle", true, decisions),
			row("GDPR Art 30", "Records of processing activities", true, fmt.Sprintf("%d receipts with the time of each action; not the purposes, data categories or recipients that the article lists", total)),
		}, ""
	case "sox":
		return []RequirementMapping{
			row("SOX §302", "Corporate responsibility for financial reports", false, "receipts hold no certification by an officer"),
			row("SOX §404", "Management assessment of internal controls", true, decisions+"; this shows a control in operation, not its assessment"),
		}, ""
	case "sec":
		return []RequirementMapping{
			row("SEC 17a-4", "Preservation of records by broker-dealers", true, fmt.Sprintf("%d receipts; how long and on what storage they are kept is not in them", total)),
		}, ""
	}

	if standard != "general" {
		note = "HELM has no list of requirements for " + standard + ". These rows are the general ones."
	}
	chain := report.ChainIntegrity
	links := "each chain holds one receipt, so there is no hash link to check"
	if chain.HashLinks != reportCheckNotApplicable {
		links = fmt.Sprintf("%s recomputed: %s", countOf(chain.LinksChecked, "link"), chain.HashLinks)
	}
	signatures := fmt.Sprintf("%d of %d receipts carry a signature; ", signed, total)
	if chain.Signatures == reportCheckNotChecked {
		signatures += "not checked, pass --trusted-public-key-file"
	} else {
		signatures += "checked under the supplied key: " + chain.Signatures
	}
	return []RequirementMapping{
		row("Audit Trail", "Record of agent actions", true, decisions),
		row("Chain Integrity", "Hash links between receipts", chain.HashLinks == reportCheckOK, links),
		row("Cryptographic Proof", "Signatures on receipts", signed > 0 && chain.Signatures != reportCheckFailed, signatures),
	}, note
}

func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// reportVerdict sorts a receipt into allowed, denied or other. An escalation is
// neither: the action waits for a person.
func reportVerdict(r *contracts.Receipt) string {
	switch strings.ToLower(r.Status) {
	case "allow", "allowed", "executed", "success", "ok":
		return "allowed"
	case "deny", "denied":
		return "denied"
	}
	return "other"
}

func validateReportStandard(standard string) error {
	if !slices.Contains(reportStandards, standard) {
		return fmt.Errorf("unknown standard %q; supported standards: %s", standard, strings.Join(reportStandards, ", "))
	}
	return nil
}
