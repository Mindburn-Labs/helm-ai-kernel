// quantum_posture: verify receipt checks classical Ed25519 receipt.v5
// signatures only; it adds no post-quantum assurance.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	cliui "github.com/Mindburn-Labs/helm-ai-kernel/core/internal/cli/ui"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/receiptverify"
)

// runVerifyReceiptCmd verifies a Kernel receipt.v5 JSON file offline: one
// receipt, an array of receipts in causal order, or a {"receipts": [...]}
// bundle.
//
// Exit 0 only when every signature verifies under the caller-supplied Ed25519
// public key, no signature contradicts the key the file carries for that
// receipt, and no other check fails: for two or more receipts that includes
// closure, the signed prev_hash links between them. A key carried inside the
// file is not a trust root, and a file that carries none is not altered for
// that reason; see decideReceiptOutcome.
//
// The signature covers 13 members, not the file. The report echoes only
// members inside that envelope, lists them as signed_members, and lists the
// file's other members as unsigned_members: rewriting those leaves
// integrity_valid true, so the report must not read as if they were checked.
// The file is read by the parser receipt_verify uses (receiptverify.ParseBundle).
//
// Usage: helm-ai-kernel verify receipt --receipt <file> --trusted-public-key-file <expected-ed25519.pub>
func runVerifyReceiptCmd(args []string, stdout, stderr io.Writer) int {
	cmd := flag.NewFlagSet("verify receipt", flag.ContinueOnError)
	var (
		receiptPath          string
		trustedPublicKeyFile string
		jsonOutput           bool
	)
	// A second --receipt would replace the first, and a pass would then read as
	// a pass for both files.
	cmd.Func("receipt", "Kernel receipt.v5 JSON file: one receipt, an array of receipts, or a {\"receipts\": [...]} bundle", func(path string) error {
		if receiptPath != "" {
			return errors.New("--receipt takes one file and was given more than once")
		}
		receiptPath = path
		return nil
	})
	cmd.StringVar(&trustedPublicKeyFile, "trusted-public-key-file", "", "Caller-owned Ed25519 public key file")
	cmd.BoolVar(&jsonOutput, "json", false, "Print JSON (alias for --format=json)")
	formatFlag := cliui.RegisterFormat(cmd, cliui.FormatText)
	if code, ok := cliui.ParseFlags(cmd, reorderFlagsFirst(args, cliui.ValueFlagNames(cmd)), stderr, "verify receipt", cliui.FormatText); !ok {
		return code
	}
	jsonOutput = jsonOutput || formatFlag.IsJSON()
	errFormat := cliui.FormatText
	if jsonOutput {
		errFormat = cliui.FormatJSON
	}
	extra := cmd.Args()
	if receiptPath == "" && len(extra) == 1 {
		receiptPath, extra = extra[0], nil
	}
	if strings.TrimSpace(receiptPath) == "" || strings.TrimSpace(trustedPublicKeyFile) == "" {
		return cliui.WriteErrorFormat(stderr, cliui.UsageErrorf("verify receipt", "--receipt and --trusted-public-key-file are required").
			WithHint("this is Foundation/offline receipt.v5 verify, not EvidencePack and not workstation verify-decision"), errFormat)
	}

	// "--receipt dir/*.json" expands to one receipt file and leftover paths.
	// Checking the first and ignoring the others would read as a pass for all.
	if len(extra) > 0 {
		return cliui.WriteErrorFormat(stderr, cliui.UsageErrorf("verify receipt", "unexpected argument %q", extra[0]).
			WithHint("--receipt takes one file; put several receipts in one JSON array, in causal order"), errFormat)
	}

	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		return cliui.WriteErrorFormat(stderr, cliui.Wrapf(err, cliui.ExitFailure, "verify receipt", "read %s", receiptPath), errFormat)
	}
	// One parser decides what a receipt document is. ParseReceiptDocument
	// alone looks members up by exact name while encoding/json folds letter
	// case, so a file whose only version member was "Signature_Version"
	// skipped the receipt.v5 member checks and was still decoded as receipt.v5.
	bundle, err := receiptverify.ParseBundle(raw)
	if err != nil {
		return refuseReceiptFile(stderr, err, errFormat)
	}
	file, err := readReceiptFileMembers(raw, len(bundle.Receipts))
	if err != nil {
		return refuseReceiptFile(stderr, err, errFormat)
	}
	for i, receipt := range bundle.Receipts {
		if receipt.SignatureVersion == contracts.ReceiptSignatureV5 {
			continue
		}
		if file.chain {
			return cliui.WriteErrorFormat(stderr, cliui.Failf("verify receipt", "receipt[%d]: signature_version %q is not receipt.v5", i, receipt.SignatureVersion), errFormat)
		}
		return cliui.WriteErrorFormat(stderr, cliui.Failf("verify receipt", "signature_version %q is not receipt.v5", receipt.SignatureVersion), errFormat)
	}

	trustedKey, err := loadTrustedPublicKeyFile(trustedPublicKeyFile)
	if err != nil {
		return cliui.WriteErrorFormat(stderr, cliui.Wrapf(err, cliui.ExitFailure, "verify receipt", "load trusted public key"), errFormat)
	}
	verification := receiptverify.VerifyBundle(bundle, receiptverify.TrustRoot{
		Keys: map[string]string{"caller": hex.EncodeToString(trustedKey)},
	})
	report := newReceiptReport(receiptPath, trustedPublicKeyFile, bundle, file, verification)

	if jsonOutput {
		if err := cliui.WriteJSON(stdout, report.document()); err != nil {
			return cliui.WriteErrorFormat(stderr, cliui.Wrapf(err, cliui.ExitFailure, "verify receipt", "encode report"), errFormat)
		}
	} else {
		report.writeText(stdout)
	}
	if report.outcome != receiptAdmissible {
		return 1
	}
	return 0
}

// refuseReceiptFile reports a file that did not parse. The parser's reason
// quotes the file, member names included. The parser escapes what does not
// print; textSafe also escapes runs of spaces and characters that print blank,
// which could push the file's text onto a line of its own. A backslash the
// parser wrote is doubled by it.
func refuseReceiptFile(stderr io.Writer, err error, format cliui.Format) int {
	if !format.IsJSON() {
		err = errors.New(textSafe(err.Error()))
	}
	return cliui.WriteErrorFormat(stderr, cliui.Wrapf(err, cliui.ExitFailure, "verify receipt", "parse receipt"), format)
}

// receiptFileMembers names the members of a receipt file that no signature
// covers, beside the shape of the file.
type receiptFileMembers struct {
	// chain is true for the array and bundle shapes, also when they hold one
	// receipt.
	chain bool
	// unsigned lists, for each receipt, its members outside the signed envelope.
	unsigned [][]string
	// unsignedOuter lists the members of a bundle that nothing signs: every one
	// but the receipts, permits and gateway bindings. public_key_hex is among
	// them; it is compared with keyless receipts and never trusted.
	unsignedOuter []string
}

// readReceiptFileMembers reads member names from a file ParseBundle has
// accepted, by the shape rule ParseBundle uses: an array, an object with an
// exactly named "receipts", or one receipt. want is the number of receipts
// ParseBundle returned; a different number here means the report would describe
// other receipts than the ones checked.
func readReceiptFileMembers(raw []byte, want int) (receiptFileMembers, error) {
	file := receiptFileMembers{chain: true, unsignedOuter: []string{}}
	// ParseBundle refuses a file with anything but JSON whitespace around the
	// document, so this trims what it trimmed.
	raw = bytes.TrimSpace(raw)
	var documents []json.RawMessage
	if bytes.HasPrefix(raw, []byte("[")) {
		if err := json.Unmarshal(raw, &documents); err != nil {
			return receiptFileMembers{}, err
		}
	} else {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return receiptFileMembers{}, err
		}
		if receipts, isBundle := object["receipts"]; !isBundle {
			file.chain = false
			documents = []json.RawMessage{raw}
		} else {
			if err := json.Unmarshal(receipts, &documents); err != nil {
				return receiptFileMembers{}, err
			}
			file.unsignedOuter = membersOutside(object, []string{"receipts", "permits", "gateway_bindings"})
		}
	}
	if want == 0 {
		return receiptFileMembers{}, errors.New("the file holds no receipts")
	}
	if len(documents) != want {
		return receiptFileMembers{}, fmt.Errorf("the file holds %d receipts and %d were parsed", len(documents), want)
	}
	for _, document := range documents {
		unsigned, err := unsignedReceiptMembers(document, receiptverify.ReceiptV5SignedMembers())
		if err != nil {
			return receiptFileMembers{}, err
		}
		file.unsigned = append(file.unsigned, unsigned)
	}
	return file, nil
}

// unsignedReceiptMembers returns, in name order, the members of a receipt that
// are outside the signed envelope. The signature member is left out: it is
// what covers the others, not a claim.
func unsignedReceiptMembers(raw []byte, signed []string) ([]string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	covered := append([]string{"signature"}, signed...)
	return membersOutside(members, covered), nil
}

// membersOutside returns, in name order, the member names not in known.
func membersOutside(members map[string]json.RawMessage, known []string) []string {
	covered := make(map[string]bool, len(known))
	for _, name := range known {
		covered[name] = true
	}
	outside := make([]string, 0, len(members))
	for name := range members {
		if !covered[name] {
			outside = append(outside, name)
		}
	}
	sort.Strings(outside)
	return outside
}
