// quantum_posture: the hook accepts a classical Ed25519 seed path and a
// SHA-256 profile digest; signing is handled in hook_decision.go.

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

var (
	hookStdin            = io.Reader(os.Stdin)
	hookWriteReceipt     = writeDecisionReceipt
	hookNow              = func() time.Time { return time.Now().UTC() }
	errHookPolicyProfile = errors.New("hook policy profile unavailable")
	errHookInputTooLarge = errors.New("hook payload exceeds the input limit")
)

type hookOptions struct {
	Client              string
	DataDir             string
	PolicyProfile       string
	PolicyProfileSHA256 string
	SigningSeedFile     string
	JSON                bool
	ExplicitAllow       bool
}

// hookAllowExitCode is the yes of `hook pre-tool --explicit-allow`. A program
// that ends quietly gives exit code 0, so with the flag 0 means nothing. Every
// refusal then ends with exit code 2 and its reason on stderr.
const hookAllowExitCode = 90

// allowed is the exit code that lets the call through.
func (o hookOptions) allowed() int {
	if o.ExplicitAllow {
		return hookAllowExitCode
	}
	return 0
}

func init() {
	Register(Subcommand{
		Name:  "hook",
		Usage: "Handle local agent client hooks",
		RunFn: runHookCmd,
	})
}

func runHookCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHookUsage(stderr)
		return 2
	}
	switch args[0] {
	case "pre-tool":
		return runHookPreToolCmd(args[1:], hookStdin, stdout, stderr)
	case "approve":
		return runHookApproveCmd(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		printHookUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "hook: unknown subcommand %q\n", args[0])
		printHookUsage(stderr)
		return 2
	}
}

// hookDeadline bounds the whole hook, whatever it waits for: standard input, a
// lock or a disk. It leaves time under the 30 s timeout setup installs, because
// a client may run a call whose hook outlives its timeout.
// hookReceiptGrace is how much longer a refusal waits for a receipt that is
// being written, so that it can be taken back.
var (
	hookDeadline     = 20 * time.Second
	hookReceiptGrace = 5 * time.Second
)

// runHookPreToolCmd answers for the hook, or refuses the call when the hook
// has not answered in time. The answer is held back until it is complete, so a
// late one cannot mix with the refusal.
func runHookPreToolCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var out, errOut bytes.Buffer
	done, receipts := make(chan int, 1), new(hookReceipts)
	go func() { done <- answerPreToolCall(args, stdin, &out, &errOut, receipts) }()
	select {
	case code := <-done:
		_, _ = errOut.WriteTo(stderr)
		if _, err := out.WriteTo(stdout); err != nil {
			fmt.Fprintf(stderr, "hook pre-tool: emit denial: %v\n", err)
			return 2
		}
		return code
	case <-time.After(hookDeadline):
		receipts.refuse()
		fmt.Fprintf(stderr, "HELM blocked this action: its hook did not answer within %s. The time ran out; nothing was found against the call. Run it again when the machine is less busy.\n", hookDeadline)
		return 2
	}
}

func answerPreToolCall(args []string, stdin io.Reader, stdout, stderr io.Writer, receipts *hookReceipts) int {
	opts := hookOptions{DataDir: defaultSetupDataDir()}
	fs := flag.NewFlagSet("hook pre-tool", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.Client, "client", "", "Client name: claude-code, codex, hermes, or deepseek")
	fs.StringVar(&opts.DataDir, "data-dir", opts.DataDir, "Directory for HELM local state")
	fs.StringVar(&opts.PolicyProfile, "policy-profile", "", "Policy profile JSON path")
	fs.StringVar(&opts.PolicyProfileSHA256, "policy-profile-sha256", "", "Approved SHA-256 digest for the policy profile")
	fs.StringVar(&opts.SigningSeedFile, "signing-seed-file", "", "Path to 0600 file containing a 32-byte Ed25519 seed as hex")
	fs.BoolVar(&opts.ExplicitAllow, "explicit-allow", false, "Answer with the exit code alone: 90 allows, 2 refuses with the reason on stderr")
	fs.BoolVar(&opts.JSON, "json", false, "Reserved for structured diagnostics")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client, err := normalizeSetupTarget(opts.Client)
	if err != nil {
		fmt.Fprintf(stderr, "hook pre-tool: %v\n", err)
		return 2
	}
	opts.Client = client
	if strings.TrimSpace(opts.DataDir) != "" {
		if abs, err := filepath.Abs(opts.DataDir); err == nil {
			opts.DataDir = abs
		}
	}
	payload, err := decodePreToolPayload(stdin)
	var classifications []hookClassification
	var oversized *hookOversizedPayload
	switch {
	case errors.As(err, &oversized):
		payload = preToolPayload{ToolName: oversized.tool, ToolInput: map[string]any{}}
		classifications = []hookClassification{oversizedToolCallClassification(oversized)}
	case err != nil:
		fmt.Fprintf(stderr, "hook pre-tool: %v\n", err)
		return 2
	default:
		payload.scripts = newHookScriptTrust(opts.DataDir, payload)
		payload.ownServer = func() bool { return ownMCPServer(opts, payload) }
		classifications = classifyBeforeDeadline(payload, workstationPathGuard(opts.DataDir, opts.SigningSeedFile, opts.PolicyProfile))
	}
	if len(classifications) == 0 {
		// An unclassified call is successful progress, so it breaks any
		// consecutive-denial run without changing the fail-closed policy path.
		recordHookDoomLoopOutcome(opts, payload, hookClassification{}, false, stderr)
		return opts.allowed()
	}
	return decideHookCall(opts, payload, classifications, receipts, stdout, stderr)
}

// hookClassificationDeadline bounds how long the hook classifies one call,
// well under the 30 s timeout setup installs: a client may run a call whose
// hook outlives its timeout. hookClassify is the classifier, replaced in
// tests.
var (
	hookClassificationDeadline = 10 * time.Second
	hookClassify               = classifyPreToolPayloads
)

// classifyBeforeDeadline classifies a call, or refuses it as reaching trust
// material when classifying takes longer than the deadline: what the hook
// could not finish reading must not pass under any profile. At the deadline
// the guard is stopped, which ends the classifier's work on the call. A
// classifier that panics is refused the same way, so the hook still decides
// the call and signs a receipt for it.
func classifyBeforeDeadline(payload preToolPayload, guard *shellscan.PathGuard) []hookClassification {
	done, classify := make(chan []hookClassification, 1), hookClassify
	go func() {
		defer func() {
			if failure := recover(); failure != nil {
				done <- trustMaterialClassification(strings.TrimSpace(payload.ToolName), "classification panic", fmt.Sprintf("a call the hook could not classify (the classifier panicked: %v), taken as reaching HELM signing or trust material", failure), nil)
			}
		}()
		done <- classify(payload, guard)
	}()
	timer := time.NewTimer(hookClassificationDeadline)
	defer timer.Stop()
	select {
	case classifications := <-done:
		return classifications
	case <-timer.C:
		guard.Stop()
		late := trustMaterialClassification(strings.TrimSpace(payload.ToolName), "classification deadline", fmt.Sprintf("a call the hook did not finish reading within %s, so it is refused unread", hookClassificationDeadline), nil)
		late[0].OutOfTime = true
		return late
	}
}

func printHookUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: helm-ai-kernel hook pre-tool --client <claude-code|codex|hermes|deepseek> [--data-dir DIR] [--policy-profile PATH --policy-profile-sha256 SHA256] [--signing-seed-file PATH] [--explicit-allow]")
	fmt.Fprintln(w, "       helm-ai-kernel hook approve --in DIR [--data-dir DIR] SHA256:PATH...   (the owner, in a terminal)")
}
