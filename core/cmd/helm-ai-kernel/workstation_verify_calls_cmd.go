package main

// quantum_posture: this command checks classical Ed25519 signatures.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// callsNotShown is what no check of the journal alone can see.
var callsNotShown = []string{"records cut off after the last one", "calls the client never sent to the hook"}

// runWorkstationVerifyCallsCmd checks the record of every call the pre-tool
// hook was asked about: signatures, links and gaps.
func runWorkstationVerifyCallsCmd(args []string, stdout, stderr io.Writer) int {
	cmd := flag.NewFlagSet("workstation verify-calls", flag.ContinueOnError)
	cmd.SetOutput(stderr)
	var journalPath, dataDir, trustedPublicKeyFile string
	var jsonOut bool
	cmd.StringVar(&journalPath, "journal", "", "Call journal to check (default: the one the trusted key writes in --data-dir)")
	cmd.StringVar(&dataDir, "data-dir", defaultSetupDataDir(), "Directory for HELM local state")
	cmd.StringVar(&trustedPublicKeyFile, "trusted-public-key-file", "", "Path to caller-owned Ed25519 public key file")
	cmd.BoolVar(&jsonOut, "json", false, "Print JSON")
	if err := cmd.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if cmd.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "Error: unexpected argument: %s\n", cmd.Arg(0))
		return 2
	}
	trustedKey, trustAnchor, available, err := resolveTrustedWorkstationPublicKey(dataDir, trustedPublicKeyFile)
	if err == nil && !available {
		err = errors.New("none found; pass --trusted-public-key-file")
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: load trusted public key: %v\n", err)
		return 1
	}
	if journalPath == "" {
		journalPath = hookCallJournalPath(dataDir, trustedKey)
	}
	journal, err := os.Open(journalPath) //nolint:gosec // G304: the person names the journal, or it is the hook's own.
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: open call journal: %v\n", err)
		return 1
	}
	defer journal.Close()
	summary, err := workstation.CheckCallJournal(journal, trustedKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: read call journal: %v\n", err)
		return 1
	}
	notShown := slices.Concat(callsNotShown, setAside(journalPath))
	if jsonOut {
		data, _ := json.MarshalIndent(map[string]any{
			"journal": journalPath, "trust_anchor": trustAnchor, "sound": summary.Sound(), "summary": summary,
			"end_proven": false, "not_shown": notShown,
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(data))
	} else {
		printCallChainSummary(stdout, journalPath, trustAnchor, summary, notShown)
	}
	if !summary.Sound() {
		return 1
	}
	return 0
}

// setAside names what was put away from a journal, see mendJournal.
func setAside(journal string) (put []string) {
	if _, err := os.Lstat(tornName(journal)); err == nil {
		put = append(put, "parts of records that were never finished, in "+tornName(journal))
	}
	for number := 1; ; number++ {
		aside := setAsideName(journal, number)
		if _, err := os.Lstat(aside); err != nil {
			return put
		}
		put = append(put, "the records before this journal, in "+aside)
	}
}

func printCallChainSummary(w io.Writer, journal, anchor string, s workstation.CallChainSummary, notShown []string) {
	if s.Sound() {
		_, _ = fmt.Fprintln(w, colored(w, ColorGreen, fmt.Sprintf("WHOLE — %d records, each signed and linked to the one before it", s.Records)))
	} else {
		_, _ = fmt.Fprintln(w, colored(w, ColorRed, fmt.Sprintf("NOT WHOLE — %d missing, %d unreadable, %d changed or out of place", s.Missing, s.Unreadable, s.Unsound)))
	}
	_, _ = fmt.Fprintf(w, "  calls:     %d (%d allowed, %d denied, %d waiting for a person, %d no rule applied, %d refused undecided)\n", s.Calls,
		s.Outcomes[workstation.CallAllowed], s.Outcomes[workstation.CallDenied], s.Outcomes[workstation.CallWaiting], s.Outcomes[workstation.CallNoRule], s.Outcomes[workstation.CallRefused])
	_, _ = fmt.Fprintf(w, "  last:      %s\n", s.Last)
	_, _ = fmt.Fprintf(w, "  journal:   %s\n", journal)
	_, _ = fmt.Fprintf(w, "  anchor:    %s\n", anchor)
	for _, problem := range s.Problems {
		_, _ = fmt.Fprintf(w, "  %s\n", problem)
	}
	_, _ = fmt.Fprintf(w, "  Not shown by this check: %s.\n", strings.Join(notShown, ", and "))
}
