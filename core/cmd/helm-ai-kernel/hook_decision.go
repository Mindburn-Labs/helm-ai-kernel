// quantum_posture: hook decision receipts are signed with the classical
// Ed25519 workstation seed resolved via workstation_signing.go; no
// post-quantum or hybrid primitives are used in this file.

package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/actioninbox"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// decideHookCall decides every effect of one call before it writes any
// receipt. A call with a denied effect leaves only its denials on disk, so no
// ALLOW receipt stands for a call that never ran. Every receipt of the call
// carries, in its signed bytes, the call's identifier, how many receipts the
// call wrote, the call's verdict and a digest of the tool input.
func decideHookCall(opts hookOptions, payload preToolPayload, judged judgement, store *hookReceipts, stdout, stderr io.Writer) int {
	classifications, decider := judged.classifications, judged.decider
	call, err := newHookCallBinding(payload, classifications)
	if err != nil {
		return failHookDecision(opts, payload, classifications[0], store, err, stdout, stderr)
	}
	call = store.bind(call, decider.profileDigest)
	// The verdict of each effect is settled first (callJudge.decide); the
	// receipts that are kept are then signed with the outcome of the whole call
	// in them.
	verdicts, callVerdict := judged.verdicts, contracts.WorkstationVerdictAllow
	if judged.outcome == workstation.CallDenied {
		callVerdict = contracts.WorkstationVerdictDeny
	}
	var kept []int
	for i := range classifications {
		if callVerdict == contracts.WorkstationVerdictAllow || verdicts[i] == contracts.WorkstationVerdictDeny {
			kept = append(kept, i)
		}
	}
	binding := call.metadata(len(kept), callVerdict)
	receipts := make([]*contracts.WorkstationPolicyDecisionReceipt, 0, len(kept))
	for _, i := range kept {
		receipt, err := decider.decide(payload, classifications[i], binding)
		if err == nil && receipt.Verdict != verdicts[i] {
			err = fmt.Errorf("decision for %s changed between evaluations", classifications[i].Action)
		}
		if err != nil {
			return failHookDecision(opts, payload, classifications[i], store, err, stdout, stderr)
		}
		receipts = append(receipts, receipt)
	}
	written := make([]string, 0, len(receipts))
	for k, receipt := range receipts {
		receiptPath, err := store.write(filepath.Join(opts.DataDir, "receipts", "hooks"), receipt)
		if errors.Is(err, errHookRefused) {
			return 2 // The hook has answered, and nobody reads this.
		}
		if err != nil {
			// The call is refused. An ALLOW receipt already written for it
			// would stand for a call that never ran, so it is removed, as far
			// as removal works. A denial already written records a refusal
			// that did happen and stays. Either way call_receipts tells a
			// reader the set is incomplete.
			for i, path := range written {
				if receipts[i].Verdict == contracts.WorkstationVerdictAllow {
					_ = os.Remove(path)
				}
			}
			fmt.Fprintf(stderr, "hook pre-tool: write receipt: %v\n", err)
			store.recordRefusal(actioninbox.ReasonReceiptPersistence, stderr)
			tripped, run := recordHookDoomLoopOutcome(opts, payload, classifications[kept[k]], true, stderr)
			return emitHookDenyOrFail(stdout, stderr, opts, withDoomLoopSteering(tripped, classifications[kept[k]], run, hookReceiptStorageDenial()))
		}
		written = append(written, receiptPath)
	}
	if callVerdict == contracts.WorkstationVerdictDeny {
		// The receipts have already been persisted. The breaker only enriches
		// the denial text after repeated identical failures; it never
		// decides the effect or bypasses receipt generation.
		decision, receipt := classifications[kept[0]], receipts[0]
		if err := store.record(workstation.CallDenied, receipt.ReasonCode, receipts); err != nil && !errors.Is(err, errHookRefused) {
			fmt.Fprintf(stderr, "hook pre-tool: this denial has its receipts and no call record: %v\n", err)
		}
		tripped, run := recordHookDoomLoopOutcome(opts, payload, decision, true, stderr)
		feedback := actioninbox.DenyFeedbackFor(receipt.ReasonCode, receipt.CreatedAt)
		if decision.OutOfTime {
			feedback.Explanation = "The time for reading the call ran out. Nothing was found against the call or its files."
			feedback.Remediation = "Run the same call again. If the time runs out again, wait until the machine is less busy or split the call."
			feedback.Escalation = "Tell the human operator if it keeps running out of time."
		} else if liftable(decision) {
			feedback.Explanation = "The Kernel blocks this by default: the policy profile gives agents no right to it."
			feedback.Escalation = "Tell the person what you wanted to run. They can allow it in the console: `" + kernelCLIName + " console`."
			if shellscan.Offers(decision.Reason) {
				feedback.Remediation = "Run the command that the Kernel names here. It is the Kernel's own answer and no way around this refusal: the same work, on the database of this computer. The Kernel decides it like any other call."
				feedback.Escalation = "Tell the person which command ran, and that the other one would have emptied that database."
			}
		}
		// The owner's command is for whoever reads the refusal. It holds a path
		// as it is, so no receipt gets it.
		hint := ""
		for _, i := range kept {
			hint = cmp.Or(hint, hookApprovalHint(opts, classifications[i].RefusedScripts))
		}
		return emitHookDenyOrFail(stdout, stderr, opts, withDoomLoopSteering(tripped, decision, run,
			fmt.Sprintf("HELM denied %s: %s (receipt: %s)%s %s",
				decision.Reason, receipt.ReasonCode, written[0], hint, actioninbox.RenderSteeringText(feedback))))
	}
	if err := store.record(workstation.CallAllowed, "", receipts); err != nil {
		for _, path := range written {
			_ = os.Remove(path)
		}
		return denyUnrecordedCall(opts, payload, classifications[kept[0]], store, err, stdout, stderr)
	}
	// A fully allowed multi-effect call is successful progress only after
	// every classification has produced a signed, persisted receipt.
	recordHookDoomLoopOutcome(opts, payload, hookClassification{}, false, stderr)
	return opts.allowed()
}

var errHookRefused = errors.New("the call was refused at the hook's deadline")

// hookReceipts writes the receipts of one call. When the hook refuses the call
// at its deadline, no ALLOW receipt of the call stays: those on disk are
// removed, and a later one is not written.
type hookReceipts struct {
	writing sync.Mutex // held while a receipt is written, however slow the disk is
	mu      sync.Mutex // guards the fields below
	refused bool
	allowed []string
	call    *hookCall // what the call's record says; nil before the hook knows its options

	started time.Time
	holding chan time.Duration // takes how long the hook will hold the call for the person
}

func (r *hookReceipts) write(dir string, receipt *contracts.WorkstationPolicyDecisionReceipt) (string, error) {
	r.writing.Lock()
	defer r.writing.Unlock()
	if receipt.Verdict == contracts.WorkstationVerdictDeny {
		return hookWriteReceipt("", dir, receipt)
	}
	// The receipt gets its name last: if the process ends while the disk is
	// slow, what is left is not a receipt.
	path := filepath.Join(dir, receipt.DecisionID+".json")
	pending := path + ".pending"
	_, err := hookWriteReceipt(pending, "", receipt)
	if err == nil {
		err = r.keep(pending, path)
	}
	if err != nil {
		_ = os.Remove(pending)
		return "", err
	}
	return path, nil
}

// keep names a written ALLOW receipt, unless the call was refused meanwhile.
func (r *hookReceipts) keep(pending, path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refused {
		return errHookRefused
	}
	if err := os.Rename(pending, path); err != nil {
		return err
	}
	r.allowed = append(r.allowed, path)
	return nil
}

// refuse takes back the ALLOW receipts of the call at once and records the
// refusal. Then it lets a receipt that is being written clean up after itself.
// The whole takes no longer than hookReceiptGrace.
func (r *hookReceipts) refuse(stderr io.Writer) {
	var report bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.takeBack()
		r.recordRefusal(hookReasonDeadline, &report)
		r.writing.Lock()
		defer r.writing.Unlock()
	}()
	select {
	case <-done:
		_, _ = report.WriteTo(stderr)
	case <-time.After(hookReceiptGrace):
	}
}

func (r *hookReceipts) takeBack() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refused = true
	for _, path := range r.allowed {
		_ = os.Remove(path)
	}
}

// failHookDecision refuses a call whose decision could not be made: the
// policy profile or the signer is unavailable. No decision receipt is written;
// the refusal is recorded as far as the signer allows.
func failHookDecision(opts hookOptions, payload preToolPayload, decision hookClassification, store *hookReceipts, err error, stdout, stderr io.Writer) int {
	fmt.Fprintf(stderr, "hook pre-tool: %v\n", err)
	tripped, run := recordHookDoomLoopOutcome(opts, payload, decision, true, stderr)
	if errors.Is(err, errHookPolicyProfile) {
		store.recordRefusal(actioninbox.ReasonPolicyProfileUnavailable, stderr)
		return emitHookDenyOrFail(stdout, stderr, opts, withDoomLoopSteering(tripped, decision, run, failClosedSteeringText(
			"HELM denied operation: policy profile is unavailable",
			actioninbox.ReasonPolicyProfileUnavailable,
			"The Kernel cannot load or verify the selected workstation policy profile, so the operation fails closed.",
			"Do not retry until the policy profile and its approved digest are restored.",
			"Escalate to the human operator; policy profile repair is an operator action.",
		)))
	}
	store.recordRefusal(actioninbox.ReasonSignerUnavailable, stderr)
	return emitHookDenyOrFail(stdout, stderr, opts, withDoomLoopSteering(tripped, decision, run, hookSignerDenial()))
}

// hookCallBinding is what every receipt of one call records about the call:
// an identifier shared by its receipts and a digest of its input.
type hookCallBinding struct {
	id string
	// inputBinding names what inputSHA is the digest of: the canonical tool
	// input (jcs-sha256) or, for a payload over the input limit, the bytes
	// the hook read of it (payload-prefix-sha256), inputBytes of them.
	inputBinding string
	inputSHA     string
	inputBytes   int
}

// Input bindings of a hook receipt.
const (
	hookInputBindingJCS           = "jcs-sha256"
	hookInputBindingPayloadPrefix = "payload-prefix-sha256"
)

func newHookCallBinding(payload preToolPayload, classifications []hookClassification) (hookCallBinding, error) {
	id, err := newHookRandomID("hookcall_")
	if err != nil {
		return hookCallBinding{}, fmt.Errorf("generate hook call ID: %w", err)
	}
	call := hookCallBinding{id: id}
	for _, classification := range classifications {
		if classification.InputTooLarge {
			// The tool input was not read in full; what was read is bound.
			if read := classification.InputRead; read != nil {
				call.inputBinding, call.inputSHA, call.inputBytes = hookInputBindingPayloadPrefix, read.sha256, read.bytes
			}
			return call, nil
		}
	}
	canonicalInput, err := canonicalize.JCS(payload.ToolInput)
	if err != nil {
		return hookCallBinding{}, fmt.Errorf("canonicalize tool input: %w", err)
	}
	call.inputBinding, call.inputSHA = hookInputBindingJCS, canonicalize.ComputeArtifactHash(canonicalInput)
	return call, nil
}

// metadata is the call binding as receipt metadata, for a call that writes
// receipts receipts and whose overall verdict is verdict.
func (c hookCallBinding) metadata(receipts int, verdict string) map[string]string {
	metadata := map[string]string{
		"call_id":       c.id,
		"call_receipts": strconv.Itoa(receipts),
		"call_verdict":  verdict,
	}
	if c.inputBinding != "" {
		metadata["tool_input_binding"] = c.inputBinding
		metadata["tool_input_sha256"] = c.inputSHA
	}
	if c.inputBinding == hookInputBindingPayloadPrefix {
		metadata["tool_input_bytes_read"] = strconv.Itoa(c.inputBytes)
	}
	return metadata
}

// hookDecider holds what every decision of one call is made with: the policy
// profile, its digest and the signing seed, each loaded once per call.
type hookDecider struct {
	opts          hookOptions
	profile       contracts.WorkstationPolicyProfile
	profileDigest string
	seed          []byte
}

func newHookDecider(opts hookOptions) (*hookDecider, error) {
	profile, profileDigest, err := workstation.LoadPolicyProfileFileWithDigest(opts.PolicyProfile)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHookPolicyProfile, err)
	}
	if strings.TrimSpace(opts.PolicyProfile) != "" {
		approvedDigest := strings.TrimSpace(opts.PolicyProfileSHA256)
		if approvedDigest == "" {
			return nil, fmt.Errorf("%w: custom policy profile has no approved digest", errHookPolicyProfile)
		}
		if approvedDigest != profileDigest {
			return nil, fmt.Errorf("%w: custom policy profile digest does not match installed configuration", errHookPolicyProfile)
		}
	}
	seed, err := resolveWorkstationSigningSeed(opts.DataDir, "", opts.SigningSeedFile)
	if err != nil {
		return nil, fmt.Errorf("load workstation signing key: %w", err)
	}
	return &hookDecider{opts: opts, profile: profile, profileDigest: profileDigest, seed: seed}, nil
}

// Target bindings name what request.target is the SHA-256 of. A network
// receipt's target is the destination, scheme://host[:port]; receipts written
// before this release hashed the whole URL under hookTargetBindingText, so the
// destination has a binding of its own.
const (
	hookTargetBindingText        = "sha256:utf-8"
	hookTargetBindingDestination = "sha256:utf-8:network-destination"
)

// decide signs one decision. callMetadata, when given, binds the receipt to
// its call and is part of the signed bytes.
func (d *hookDecider) decide(payload preToolPayload, classification hookClassification, callMetadata map[string]string) (*contracts.WorkstationPolicyDecisionReceipt, error) {
	effectType, effectMode, defaultAction, defaultTool := workstation.EffectDefaults(classification.Class)
	action := firstNonEmptyString(classification.Action, defaultAction)
	toolID := firstNonEmptyString(classification.ToolID, payload.ToolName, defaultTool)
	targetFingerprint := fingerprintHookTarget(classification.Target)
	requestID, err := newHookRandomID("hook_")
	if err != nil {
		return nil, fmt.Errorf("generate hook request ID: %w", err)
	}
	req := contracts.WorkstationDecisionRequest{
		RequestID:    requestID,
		RunID:        firstNonEmptyString(payload.SessionID, "hook-pre-tool"),
		ActorID:      "agent.local",
		WorkspaceID:  firstNonEmptyString(payload.CWD, "local-workstation"),
		AgentSurface: d.opts.Client,
		ToolID:       toolID,
		Action:       action,
		EffectType:   effectType,
		EffectMode:   effectMode,
		Target:       d.policyTarget(payload, classification),
		OccurredAt:   hookNow(),
		Metadata: map[string]string{
			"client": d.opts.Client,
			"tool":   payload.ToolName,
		},
	}
	for key, value := range classification.Metadata {
		req.Metadata[key] = value
	}
	persistedMetadata := map[string]string{
		"target_binding": hookTargetBindingText,
	}
	if effectType == contracts.EffectTypeWorkstationNetworkEgress {
		persistedMetadata["target_binding"] = hookTargetBindingDestination
	}
	if d.profileDigest != "" {
		persistedMetadata["policy_profile_sha256"] = d.profileDigest
	}
	if effectType == contracts.EffectTypeWorkstationMCPToolCall && !classification.InputTooLarge {
		canonicalInput, err := canonicalize.JCS(payload.ToolInput)
		if err != nil {
			return nil, fmt.Errorf("canonicalize MCP tool input: %w", err)
		}
		persistedMetadata["mcp_input_binding"] = "jcs-sha256"
		persistedMetadata["mcp_input_sha256"] = canonicalize.ComputeArtifactHash(canonicalInput)
	}
	for key, value := range callMetadata {
		persistedMetadata[key] = value
	}
	return workstation.Decide(d.profileFor(classification), req, workstation.DecisionOptions{
		SigningSeed:       d.seed,
		PersistedTarget:   targetFingerprint,
		PersistedMetadata: persistedMetadata,
		TrustMaterial:     classification.TrustMaterial,
		InputTooLarge:     classification.InputTooLarge,
	})
}

// policyTarget is what the profile judges a target by. A profile names the
// folders an agent may draft in either from the root of the file system or
// from the working directory, where "." is no folder in particular. An
// instruction file is named the same way: many are outside the working
// directory, as the user's own and the agent's memory are.
func (d *hookDecider) policyTarget(payload preToolPayload, classification hookClassification) string {
	if !classification.Instructions || slices.ContainsFunc(d.profile.Draft.WorkspaceRoots, filepath.IsAbs) {
		return classification.Target
	}
	if inside, err := filepath.Rel(payload.CWD, classification.Target); err == nil && filepath.IsLocal(inside) {
		return inside
	}
	return strings.TrimLeft(filepath.ToSlash(classification.Target), "/")
}

// newHookRandomID returns prefix followed by 16 random bytes in hex.
func newHookRandomID(prefix string) (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(value[:]), nil
}

func fingerprintHookTarget(target string) string {
	sum := sha256.Sum256([]byte(target))
	return "sha256:" + hex.EncodeToString(sum[:])
}
