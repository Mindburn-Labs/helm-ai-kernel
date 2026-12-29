// quantum_posture: this check verifies classical Ed25519 signatures only.

package workstation

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
)

// CallLine is what the check found in one journal line. Record is nil when the
// line cannot be read as a call record.
type CallLine struct {
	Record *CallRecord
	// Missing counts the records that should stand before this one and do not.
	Missing uint64
	// Problem says what is wrong with the line or its link to the one before;
	// it is empty for a sound record.
	Problem string
}

// CallChainCheck reads a journal line by line, in order. After a problem it
// goes on from the line that has it, so one bad record does not hide the rest.
//
// It cannot see records that were cut off after the last line: a chain does
// not prove its own end.
type CallChainCheck struct {
	trusted ed25519.PublicKey
	head    CallHead
	spent   map[string]CallBinding // the call that each approval let through
}

// NewCallChainCheck starts at the first record of a chain that trusted signs.
func NewCallChainCheck(trusted ed25519.PublicKey) *CallChainCheck {
	return &CallChainCheck{trusted: trusted, spent: map[string]CallBinding{}}
}

// Line checks the next line.
func (c *CallChainCheck) Line(line []byte) CallLine {
	record, err := ParseCallRecord(line)
	if err != nil {
		return CallLine{Problem: err.Error()}
	}
	found := CallLine{Record: record}
	if err := record.VerifySignature(c.trusted); err != nil {
		found.Problem = err.Error()
	}
	switch err := record.Follows(c.head); {
	case err == nil:
	case record.Receipt.LamportClock > c.head.Seq+1:
		found.Missing = record.Receipt.LamportClock - c.head.Seq - 1
	case found.Problem == "":
		found.Problem = err.Error()
	}
	if binding := record.Binding; binding.Outcome == CallAllowed && binding.ApprovalID != "" {
		first, again := c.spent[binding.ApprovalID]
		if again && found.Problem == "" && !sameClientCall(first, binding) {
			found.Problem = fmt.Sprintf("record %d spends the approval that %s has spent", binding.Seq, first.CallID)
		}
		if !again {
			c.spent[binding.ApprovalID] = binding
		}
	}
	// A hook that ended while it wrote leaves half a line that the chain does
	// not count. A record that was changed beyond reading does count, so the
	// next one shows it as missing.
	if head, err := record.Head(); err != nil {
		found.Problem = err.Error()
	} else {
		c.head = head
	}
	return found
}

// sameClientCall says that two records are of one call: a client with two hooks
// asks both about it, and gives both its own name for the call.
func sameClientCall(a, b CallBinding) bool {
	return a.ClientCallID != "" && a.ClientCallID == b.ClientCallID && a.Client == b.Client && a.SessionID == b.SessionID &&
		a.Workspace == b.Workspace && a.Tool == b.Tool && a.InputSHA256 == b.InputSHA256
}

// CallChainSummary counts what a journal holds.
type CallChainSummary struct {
	Records    int            `json:"records"`
	Calls      int            `json:"calls"`
	Outcomes   map[string]int `json:"outcomes"`
	Missing    uint64         `json:"missing"`
	Unreadable int            `json:"unreadable"`
	Unsound    int            `json:"unsound"`
	Problems   []string       `json:"problems"`
	Last       string         `json:"last_recorded_at"`
}

// Sound says that every line is a record signed by the trusted key and that
// each links to the one before it.
func (s CallChainSummary) Sound() bool {
	return s.Records > 0 && s.Missing == 0 && s.Unreadable == 0 && s.Unsound == 0
}

// callProblemLimit bounds how many problems a summary names one by one.
const callProblemLimit = 20

// CheckCallJournal reads a whole journal.
func CheckCallJournal(journal io.Reader, trusted ed25519.PublicKey) (CallChainSummary, error) {
	summary := CallChainSummary{Outcomes: map[string]int{}, Problems: []string{}}
	check := NewCallChainCheck(trusted)
	outcomes := map[string]string{}
	reader := bufio.NewReader(journal)
	for number := 1; ; number++ {
		line, err := reader.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return summary, err
		}
		if len(bytes.TrimSpace(line)) > 0 {
			found := check.Line(line)
			problem := found.Problem
			switch {
			case found.Record == nil:
				summary.Unreadable++
			case problem != "":
				summary.Unsound++
			}
			if found.Record != nil {
				summary.Records++
				summary.Last = found.Record.Binding.RecordedAt
				// The last record of a call is its answer: a call refused at the
				// hook's deadline can have an earlier one.
				outcomes[found.Record.Binding.CallID] = found.Record.Binding.Outcome
			}
			if found.Missing > 0 {
				summary.Missing += found.Missing
				problem = fmt.Sprintf("%d missing before it. %s", found.Missing, problem)
			}
			if problem != "" && len(summary.Problems) < callProblemLimit {
				summary.Problems = append(summary.Problems, fmt.Sprintf("line %d: %s", number, problem))
			}
		}
		if err != nil {
			break
		}
	}
	summary.Calls = len(outcomes)
	for _, outcome := range outcomes {
		summary.Outcomes[outcome]++
	}
	return summary, nil
}
