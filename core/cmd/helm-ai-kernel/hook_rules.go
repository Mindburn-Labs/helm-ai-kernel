// quantum_posture: this file binds a rule set and a tool input by classical
// SHA-256 digests; signing is handled in the files it calls.

package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/actioninbox"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/netdest"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// callJudge says what happens to a call. The hook and the trial of a rule use
// the same one, and it writes nothing: the hook then puts the judgement on
// record and answers with it, the trial counts it.
type callJudge struct {
	opts    hookOptions
	guard   func() *shellscan.PathGuard
	rules   func() (*rulesInForce, error)
	decider func() (*hookDecider, error)
	// answer is what the person has said to a call, see approvalStore.answer, and
	// no is only their no. A trial has neither.
	answer func(request callrules.Request, client string) *callrules.Approval
	no     func(request callrules.Request) *callrules.Approval
}

// judgement is the outcome of one call and what it was decided with.
type judgement struct {
	outcome    string // of a call record
	reasonCode string
	rules      []string // the ids of the rules that decided
	possible   bool     // a never or ask rule only may be about the call
	filesOpen  bool     // request.FilesSHA256 does not cover every file of the call
	approval   *callrules.Approval

	facts           *callrules.Facts
	ruled           *rulesInForce // nil when the call was refused before the rules
	classifications []hookClassification
	verdicts        []string // of the classifications
	decider         *hookDecider
	request         callrules.Request // of a call that an ask rule is about
}

// hookScan carries what the shell scanner read from the classifier to the
// rules, so that no command line is read twice.
type hookScan struct{ seen *shellscan.Seen }

func (p preToolPayload) keepScan(scan *shellscan.Result) {
	if p.scan != nil {
		p.scan.seen = &scan.Seen
	}
}

// newHookJudge judges the call that the hook was started for.
func newHookJudge(opts hookOptions) *callJudge {
	j := &callJudge{opts: opts}
	j.guard = func() *shellscan.PathGuard {
		return workstationPathGuard(opts.DataDir, opts.SigningSeedFile, opts.PolicyProfile)
	}
	j.decider = func() (*hookDecider, error) { return newHookDecider(opts) }
	var store ruleStore
	j.rules = func() (rules *rulesInForce, err error) {
		if store, _, err = openRuleStore(opts); err != nil {
			return nil, err
		}
		rules, err = store.load()
		if _, isProblem := errors.AsType[*rulesProblem](err); err != nil && !isProblem {
			err = fmt.Errorf("%w: %w", errHookCallJournal, err)
		}
		return rules, err
	}
	j.answer = func(request callrules.Request, client string) *callrules.Approval {
		return store.approvals().settledAnswer(request, client, hookNow())
	}
	j.no = func(request callrules.Request) *callrules.Approval {
		return store.approvals().no(request, hookNow())
	}
	return j
}

// call judges one call. The judgement names what the classifier found also when
// there is an error; the call is then refused.
func (j *callJudge) call(payload preToolPayload, oversized *hookOversizedPayload) (judgement, error) {
	var out judgement
	if oversized != nil {
		out.classifications = []hookClassification{oversizedToolCallClassification(oversized)}
	} else {
		payload.scan = new(hookScan)
		out.classifications = classifyBeforeDeadline(payload, j.guard())
	}
	// Some calls no rule can change: one that reaches the signer's own files,
	// and one that was not read in full.
	closed := slices.ContainsFunc(out.classifications, func(c hookClassification) bool { return c.TrustMaterial || c.InputTooLarge })
	out.facts = callFacts(payload, out.classifications)
	var found callrules.Result
	if !closed {
		var err error
		if out.ruled, err = j.rules(); err != nil {
			return out, err
		}
		if found, err = out.ruled.engine.Evaluate(out.facts); err != nil {
			return out, rulesProblemf("the rules gave no answer for this call: %v", err)
		}
		if len(found.Never) > 0 {
			out.outcome, out.reasonCode = workstation.CallDenied, actioninbox.ReasonRuleNever
			out.rules, out.possible = hitRules(found.Never)
			return out, nil
		}
	}
	lifted, err := j.decide(payload, &out, found)
	if err != nil || out.outcome == workstation.CallDenied {
		return out, err
	}
	if closed {
		return out, nil
	}
	if j.no == nil { // A trial: nobody has answered anything.
		if out.rules = lifted; len(found.Ask) > 0 {
			out.outcome, out.reasonCode = workstation.CallWaiting, actioninbox.ReasonRuleAsk
			out.rules, out.possible = hitRules(found.Ask)
		}
		return out, nil
	}
	if err := j.bindCall(payload, &out); err != nil {
		return out, err
	}
	// The person's no stands whichever rules ask now.
	if out.approval = j.no(out.request); out.approval != nil {
		out.outcome, out.reasonCode = workstation.CallDenied, actioninbox.ReasonRuleAsk
		if out.rules, out.possible = hitRules(found.Ask); len(out.rules) == 0 {
			out.rules, out.possible = out.approval.Asking(), false
		}
		return out, nil
	}
	if len(found.Ask) == 0 {
		out.rules = lifted
		return out, nil
	}
	j.ask(payload, &out, found, lifted)
	return out, nil
}

// decide takes the policy's verdict on every effect of the call. A right that
// the profile does not give can come from an allow rule; the decision is then
// made again with that right in the profile.
func (j *callJudge) decide(payload preToolPayload, out *judgement, found callrules.Result) (lifted []string, err error) {
	out.outcome = workstation.CallNoRule
	if len(out.classifications) == 0 {
		return nil, nil
	}
	out.outcome = workstation.CallAllowed
	if out.decider, err = j.decider(); err != nil {
		return nil, err
	}
	for i := range out.classifications {
		classification := &out.classifications[i]
		receipt, err := out.decider.decide(payload, *classification, nil)
		if err != nil {
			return nil, err
		}
		if rules := liftingRules(*classification, found); receipt.Verdict == contracts.WorkstationVerdictDeny && len(rules) > 0 {
			widened := *classification
			widened.AllowedBy = rules
			widened.Metadata = maps.Clone(widened.Metadata)
			if widened.Metadata == nil {
				widened.Metadata = map[string]string{}
			}
			widened.Metadata["allow_rules"] = strings.Join(rules, ",")
			widened.Metadata["rule_set_sha256"] = out.ruled.digest
			if receipt, err = out.decider.decide(payload, widened, nil); err != nil {
				return nil, err
			}
			if receipt.Verdict == contracts.WorkstationVerdictAllow {
				*classification = widened
				lifted = append(lifted, rules...)
			}
		}
		out.verdicts = append(out.verdicts, receipt.Verdict)
		if receipt.Verdict == contracts.WorkstationVerdictDeny && out.outcome != workstation.CallDenied {
			out.outcome, out.reasonCode = workstation.CallDenied, receipt.ReasonCode
		}
	}
	slices.Sort(lifted)
	return slices.Compact(lifted), nil
}

// bindCall says which call this is, as an answer names it.
func (j *callJudge) bindCall(payload preToolPayload, out *judgement) error {
	input, err := toolInputDigest(payload.ToolInput)
	if err != nil {
		return err
	}
	out.request = callrules.Request{
		Client:        j.opts.Client,
		SessionID:     workstation.BoundedCallText(payload.SessionID),
		Workspace:     workstation.BoundedCallText(payload.CWD),
		Tool:          workstation.BoundedCallText(payload.ToolName),
		InputSHA256:   input,
		RuleSetSHA256: out.ruled.digest,
	}
	return nil
}

// ask looks for the person's answer to a call that nothing else refuses.
func (j *callJudge) ask(payload preToolPayload, out *judgement, found callrules.Result, lifted []string) {
	out.rules, out.possible = hitRules(found.Ask)
	out.request.AskRules = callrules.AskedBy(out.rules)
	if payload.scan != nil && payload.scan.seen != nil {
		digest, every := payload.scan.seen.FilesSHA256()
		out.request.FilesSHA256, out.filesOpen = digest, !every
	} else {
		out.filesOpen = usesUnknownFiles(payload)
	}
	out.approval = j.answer(out.request, payload.ToolUseID)
	switch {
	case out.approval == nil:
		out.outcome, out.reasonCode = workstation.CallWaiting, actioninbox.ReasonRuleAsk
	case out.approval.Answer == callrules.AnswerYes:
		out.outcome, out.reasonCode = workstation.CallAllowed, ""
		out.rules = append(out.rules, lifted...)
	default:
		out.outcome, out.reasonCode = workstation.CallDenied, actioninbox.ReasonRuleAsk
	}
}

// usesUnknownFiles reports a call that was not read as a shell command and can
// open a file: that of a tool nobody knows which names one or gives a command, and
// a command that is missing or no string.
func usesUnknownFiles(payload preToolPayload) bool {
	switch kind := hookToolKindOf(strings.TrimSpace(payload.ToolName)); kind {
	case hookToolShell, hookToolPowerShell, hookToolCode:
		return true
	case hookToolMonitor:
		_, socket := payload.ToolInput["ws"]
		return !socket
	case hookToolMCP, hookToolUnknown:
		files, _ := inputPlaces(payload, kind, nil)
		names := len(files) > 0
		hookToolStrings(payload.ToolInput, "", func(key, text string) {
			names = names || slices.Contains([]string{"command", "cmd", "args", "argv", "script", "code"}, strings.ToLower(key)) || namesFileOrCommand(text, payload.CWD)
		})
		return names
	}
	return false
}

var (
	// webOrMail matches what looks like a file name and is none.
	webOrMail = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://\S+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+`)
	// fileName matches a name with an ending, or one that begins with a point.
	fileName = regexp.MustCompile(`(?:^|[\s"'=@:,;(<\[{/\\])(?:[\w~+-][\w.~+-]*\.[A-Za-z]\w{0,9}|\.[A-Za-z]\w+)(?:$|[\s"',;:)>\]}#?.!])`)
)

// namesFileOrCommand reports a text that a tool nobody knows can take for a file
// or a command, whatever the member that holds it is called.
func namesFileOrCommand(text, dir string) bool {
	if strings.Contains(strings.ToLower(text), "file://") || fileName.MatchString(webOrMail.ReplaceAllString(text, "")) {
		return true
	}
	if words := strings.Fields(text); len(words) > 1 {
		for len(words) > 1 && strings.Contains(words[0], "=") { // A=1 deploy
			words = words[1:]
		}
		if words[0] != strings.ToLower(words[0]) {
			return false // It begins like a sentence.
		}
		_, err := exec.LookPath(words[0])
		return err == nil || strings.Contains(words[0], "/")
	}
	if text == "" || len(text) > 1024 || strings.Contains(text, "://") {
		return false
	}
	if !filepath.IsAbs(text) {
		text = filepath.Join(dir, text)
	}
	_, err := os.Lstat(text)
	return err == nil || errors.Is(err, fs.ErrPermission)
}

func hitRules(hits []callrules.Hit) (ids []string, possible bool) {
	possible = true
	for _, hit := range hits {
		ids = append(ids, hit.Rule)
		possible = possible && !hit.Certain
	}
	return ids, possible
}

// liftingRules are the allow rules that give the right this one effect needs:
// to run shell commands that change things, or to reach one destination. No
// rule opens a secret, a sensitive file or a destination nobody can name.
func liftingRules(c hookClassification, found callrules.Result) []string {
	switch {
	case !liftable(c):
	case c.Class == "shell-operate":
		return found.Commands
	case c.Class == "network":
		if destination, err := netdest.Parse(strings.TrimSpace(c.Target)); err == nil {
			return found.Hosts[strings.ToLower(destination.Host)]
		}
	}
	return nil
}

// liftable reports whether an allow rule can give the right that this effect
// needs.
func liftable(c hookClassification) bool {
	switch {
	case c.TrustMaterial || c.InputTooLarge:
		return false
	case c.Class == "network":
		_, err := netdest.Parse(strings.TrimSpace(c.Target))
		return err == nil
	}
	return c.Class == "shell-operate"
}

// profileFor is the policy profile that an effect is decided with. An allow
// rule adds the one right that the effect needs, for this decision only.
func (d *hookDecider) profileFor(c hookClassification) contracts.WorkstationPolicyProfile {
	profile := d.profile
	if len(c.AllowedBy) == 0 {
		return profile
	}
	switch c.Class {
	case "shell-operate":
		profile.Operate.Permissions = append(slices.Clone(profile.Operate.Permissions), contracts.WorkstationPermissionShellOperate)
	case "network":
		if destination, err := netdest.Parse(strings.TrimSpace(c.Target)); err == nil {
			profile.Operate.Permissions = append(slices.Clone(profile.Operate.Permissions), contracts.WorkstationPermissionNetworkEgress)
			profile.Egress.Allowlist = append(slices.Clone(profile.Egress.Allowlist), contracts.WorkstationEgressDestination{Host: destination.Host, Protocol: destination.Scheme})
		}
	}
	return profile
}

// callFacts gives the rules what the classifier has read of a call.
func callFacts(payload preToolPayload, classifications []hookClassification) *callrules.Facts {
	call := callrules.Call{Tool: strings.TrimSpace(payload.ToolName), Workspace: payload.CWD, Home: homeDirOrEmpty()}
	for _, classification := range classifications {
		if classification.Class == "network" {
			call.Destinations = append(call.Destinations, classification.Target)
		}
		call.Unread = call.Unread || classification.InputTooLarge
	}
	switch kind := hookToolKindOf(call.Tool); kind {
	case hookToolShell, hookToolPowerShell, hookToolMonitor:
		if _, socket := payload.ToolInput["ws"]; socket && kind == hookToolMonitor {
			// It is decided by its address. With a command beside it, what the
			// client would run is not known.
			_, call.Unread = payload.ToolInput["command"]
			break
		}
		if payload.scan != nil && payload.scan.seen != nil {
			call.Shell = payload.scan.seen
		} else {
			call.Unread = true // The command is missing or no string.
		}
	case hookToolWrite, hookToolRead, hookToolImage, hookToolMCP, hookToolMCPResource, hookToolUnknown:
		call.Files, call.Destinations = inputPlaces(payload, kind, call.Destinations)
	}
	return callrules.Read(call)
}

// inputPlaces finds the files and the URLs that the input of a tool names. For
// a tool the hook knows it reads the members that hold them, and the files of a
// patch. For any other tool it goes by the member's name and by the look of the
// text.
func inputPlaces(payload preToolPayload, kind hookToolKind, destinations []string) (files, _ []string) {
	root := inputString(payload.ToolInput, "path")
	known := kind == hookToolWrite || kind == hookToolRead || kind == hookToolImage
	hookToolStrings(payload.ToolInput, "", func(key, text string) {
		if kind == hookToolWrite && writeContentKeys[key] {
			files = append(files, applyPatchTargets(text)...)
			return
		}
		switch searchGlobKind(payload, key) {
		case "path", "path-or-regex", "filter":
			if root != "" && !path.IsAbs(text) {
				text = root + "/" + text
			}
			files = append(files, text)
			return
		case "regex":
			return
		}
		local, isFileURL := strings.CutPrefix(text, "file://")
		switch {
		case isFileURL:
			files = append(files, local)
		case strings.Contains(text, "://"):
			if !known && !strings.ContainsAny(text, " \n") {
				destinations = append(destinations, text)
			}
		case namesAFile(key), localFileReference(text) && !strings.Contains(text, "\n"):
			files = append(files, text)
		}
	})
	return files, destinations
}

func namesAFile(key string) bool {
	key = strings.ToLower(key)
	for _, part := range []string{"path", "file", "dir", "folder"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

// ruleChangeActs are the acts of the rules command that only a person does.
var ruleChangeActs = []string{"on", "off", "yes", "no"}

// ruleChangeInvocation reports a command that runs this binary to turn a rule
// on or off, to answer for a person or to start the console. Only a person does
// that. Like signerInvocation it goes by the program's name, and it also looks
// at the words of another program that may run them.
func ruleChangeInvocation(seen shellscan.Seen) (string, bool) {
	for _, call := range seen.Calls {
		if target, ok := ruleChange(call, true); ok {
			return target, true
		}
	}
	for _, call := range seen.InScripts {
		if target, ok := ruleChange(call, false); ok {
			return target, true
		}
	}
	return "", false
}

// ruleChange reads one command. A computed word of a typed command can be any
// of the acts below. A script that hands its own arguments to this binary is
// refused only when it names the rules.
func ruleChange(call shellscan.Call, typed bool) (string, bool) {
	program, ok := call.Program.Literal()
	if !ok || !kernelProgramNames()[strings.ToLower(path.Base(strings.ReplaceAll(program, `\`, "/")))] {
		return "", false
	}
	var words []string
	computed := false
	for _, arg := range call.Args {
		text, ok := arg.Literal()
		computed = computed || !ok
		if ok && !strings.HasPrefix(text, "-") {
			words = append(words, text)
		}
	}
	switch {
	case computed && (typed || len(words) > 0 && words[0] == "rules"):
		return kernelCLIName, true
	case len(words) == 0:
		return "", false
	case words[0] == "console":
		return kernelCLIName + " console", true
	case words[0] != "rules":
		return "", false
	}
	for _, act := range words[1:] {
		if slices.Contains(ruleChangeActs, act) {
			return kernelCLIName + " rules " + act, true
		}
	}
	return "", false
}

var errHookCallJournal = errors.New("read the call journal")

// judged keeps what the record of the call says of the rules.
func (r *hookReceipts) judged(out judgement) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.call.judged = out
}

// passing is the outcome of a call in which the policy decides nothing.
func (r *hookReceipts) passing() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return cmp.Or(r.call.judged.outcome, workstation.CallNoRule)
}

// bindRules names the rules in the record of a call. A refused call was not
// decided, so its record names the rule set alone.
func (c hookCall) bindRules(binding *workstation.CallBinding) {
	if c.judged.ruled == nil {
		return
	}
	binding.RuleSetSHA256 = c.judged.ruled.digest
	if binding.Outcome == workstation.CallRefused {
		return
	}
	binding.Rules = c.judged.rules
	if c.judged.approval != nil && binding.Outcome != workstation.CallWaiting {
		binding.ApprovalID = c.judged.approval.ApprovalID
	}
}

// commit writes the record of a call. A call that will run is written only
// while the rules are still those it was judged with, and with a yes only when
// this call is the one that uses it.
func (c hookCall) commit(outcome string, write func() error) error {
	if c.judged.ruled == nil || outcome != workstation.CallAllowed && outcome != workstation.CallNoRule {
		return write()
	}
	store, _, err := openRuleStore(c.opts)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(store.dir); err == nil {
		// Nobody changes the rules between the look at them and the record.
		unlock, err := store.lock()
		if err != nil {
			return err
		}
		defer unlock()
	}
	if !store.unchanged(c.judged.ruled) {
		return errRulesMoved
	}
	if c.judged.approval == nil {
		return write()
	}
	return store.approvals().spend(*c.judged.approval, c.payload.ToolUseID, hookNow, write)
}

// refuseByRules answers a call that a person's rules hold back, and one for
// which nobody can tell what the rules are. handled is false when the policy
// decides the call.
func refuseByRules(opts hookOptions, payload preToolPayload, out judgement, failure error, store *hookReceipts, stdout, stderr io.Writer) (code int, handled bool) {
	about := hookClassification{ToolID: payload.ToolName, Action: "call"}
	if len(out.classifications) > 0 {
		about = out.classifications[0]
	}
	problem, isProblem := errors.AsType[*rulesProblem](failure)
	switch {
	case isProblem:
		return refuseWithoutRules(opts, payload, about, problem.what, store, stdout, stderr), true
	case errors.Is(failure, errHookCallJournal):
		return denyUnrecordedCall(opts, payload, about, store, failure, stdout, stderr), true
	case failure != nil:
		return failHookDecision(opts, payload, about, store, failure, stdout, stderr), true
	case out.outcome == workstation.CallWaiting:
		return waitForPerson(opts, payload, out, store, stdout, stderr), true
	case out.reasonCode != actioninbox.ReasonRuleNever && out.reasonCode != actioninbox.ReasonRuleAsk:
		return 0, false
	}
	if binding, err := newHookCallBinding(payload, nil); err == nil {
		store.bind(binding, "")
	}
	if err := store.record(workstation.CallDenied, out.reasonCode, nil); err != nil {
		if errors.Is(err, errHookRefused) {
			return 2, true
		}
		fmt.Fprintf(stderr, "hook pre-tool: this refusal is not recorded: %v\n", err)
	}
	tripped, run := recordHookDoomLoopOutcome(opts, payload, about, true, stderr)
	return emitHookDenyOrFail(stdout, stderr, opts, withDoomLoopSteering(tripped, about, run, ruleDenial(out))), true
}

// waitForPerson shows the call to the person and tells the agent to wait. It is
// no failed attempt, so the breaker does not count it.
func waitForPerson(opts hookOptions, payload preToolPayload, out judgement, store *hookReceipts, stdout, stderr io.Writer) int {
	binding, err := newHookCallBinding(payload, nil)
	if err == nil {
		binding = store.bind(binding, "")
		if err := store.record(workstation.CallWaiting, actioninbox.ReasonRuleAsk, nil); errors.Is(err, errHookRefused) {
			return 2
		} else if err != nil {
			return denyUnrecordedCall(opts, payload, hookClassification{ToolID: payload.ToolName, Action: "record the call"}, store, err, stdout, stderr)
		}
		var rules ruleStore
		var seed []byte
		if rules, seed, err = openRuleStore(opts); err == nil {
			hold := store.hold(opts, rules)
			waiting := WaitingCall{CallIDs: []string{binding.id}, Request: out.request, Input: payload.ToolInput, Rules: out.rules, Possible: out.possible, FilesOpen: out.filesOpen, AskedAt: hookNow()}
			if hold > 0 {
				waiting.HeldUntil = waiting.AskedAt.Add(hold)
			}
			if err = rules.approvals().wait(seed, waiting, hookNow, func() bool { return rules.unchanged(out.ruled) }); err == nil && holdForPerson(rules, out, payload.ToolUseID, hold) {
				return answerCall(opts, payload, nil, store, stdout, stderr)
			}
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "hook pre-tool: show the call to the person: %v\n", err)
		return emitHookDenyOrFail(stdout, stderr, opts, failClosedSteeringText(
			"The Kernel did not run this call", actioninbox.ReasonRuleAsk,
			"A person's rule asks for a yes to this call, and the Kernel cannot show the call to the person.",
			"Do not try another way. Go on with other work.",
			"Tell the person that the Kernel cannot write its approvals directory.",
		))
	}
	return emitHookDenyOrFail(stdout, stderr, opts, waitingText(opts, out))
}

// hold is how long the hook can hold a call for the person: not at all when
// nobody has the console open.
func (r *hookReceipts) hold(opts hookOptions, rules ruleStore) time.Duration {
	if r.started.IsZero() || !rules.approvals().watched(time.Now()) {
		return 0
	}
	hold := max(opts.Hold, hookHold) - time.Since(r.started)
	if hold > 0 && opts.Hold > hookHold && r.holding != nil {
		r.holding <- hold
	}
	return max(0, hold)
}

// holdForPerson waits for the person's answer, or for a change of the rules. It
// reports whether the call has to be judged again. The answer itself is not
// read here: the judge finds it as for a call that the agent repeats.
func holdForPerson(rules ruleStore, out judgement, client string, hold time.Duration) bool {
	for end := time.Now().Add(hold); hold > 0; time.Sleep(hookHoldPoll) {
		if rules.approvals().answer(out.request, client, hookNow()) != nil || !rules.unchanged(out.ruled) {
			return true
		}
		if time.Now().After(end) || !rules.approvals().watched(time.Now()) {
			return false
		}
	}
	return false
}

// refuseWithoutRules refuses a call because the rules in force are not known.
func refuseWithoutRules(opts hookOptions, payload preToolPayload, about hookClassification, what string, store *hookReceipts, stdout, stderr io.Writer) int {
	fmt.Fprintf(stderr, "hook pre-tool: %s\n", what)
	if binding, err := newHookCallBinding(payload, nil); err == nil {
		store.bind(binding, "")
	}
	store.recordRefusal(actioninbox.ReasonRuleSetUnavailable, stderr)
	tripped, run := recordHookDoomLoopOutcome(opts, payload, about, true, stderr)
	return emitHookDenyOrFail(stdout, stderr, opts, withDoomLoopSteering(tripped, about, run, failClosedSteeringText(
		"The Kernel refuses every call until a person looks at the rules", actioninbox.ReasonRuleSetUnavailable,
		"The Kernel cannot tell which rules the person has turned on: "+strings.TrimSuffix(what, ".")+".",
		"Do not retry and do not look for another way.",
		"Ask the person to run `"+personCommand(opts, "list")+"` in a terminal. It says what is wrong and how to go on.",
	)))
}

// personCommand is a rules command as a person types it.
func personCommand(opts hookOptions, act string) string {
	command := kernelCLIName + " rules " + act
	if opts.DataDir != "" && opts.DataDir != defaultSetupDataDir() {
		command += " --data-dir " + shellQuote(opts.DataDir)
	}
	return command
}

func ruleDenial(out judgement) string {
	prefix := "HELM denied this call: a person's rule forbids it."
	explanation := out.meaning() + out.doubt()
	remediation := "Do not try another way to do the same thing. Go on without it."
	if out.possible {
		remediation = "If the call is not what the rule is about, write out every part of it and try again. Otherwise go on without it."
	}
	escalation := "Tell the person if the task cannot be done without it. Only a person changes the rules."
	if out.approval != nil {
		prefix = "HELM denied this call: the person was asked and said no."
		remediation = "Do not repeat the call and do not try another way to do the same thing. Go on without it."
		escalation = "Ask the person what to do instead."
	}
	return failClosedSteeringText(prefix, out.reasonCode, explanation, remediation, escalation)
}

func waitingText(opts hookOptions, out judgement) string {
	return failClosedSteeringText(
		"The Kernel did not run this call: it waits for a person's yes.", actioninbox.ReasonRuleAsk,
		out.meaning()+out.doubt(),
		"Tell the person that this exact call waits for their yes in the Kernel console. Repeat it unchanged after they said yes. Do not try another way in the meantime.",
		"Without the console the person finds it with `"+personCommand(opts, "waiting")+"` in a terminal.",
	)
}

// meaning is what the rules that decided say, made from the rules themselves.
func (j judgement) meaning() string {
	var sentences []string
	for _, rule := range j.ruled.set.Rules {
		if slices.Contains(j.rules, rule.ID) && rule.Kind != callrules.Allow {
			sentences = append(sentences, "The rule: "+rule.Sentence())
		}
	}
	return strings.Join(sentences, " ")
}

func (j judgement) doubt() string {
	if !j.possible {
		return ""
	}
	return " Part of the call is computed when it runs, so the Kernel cannot rule out that the rule is about it."
}

// refuseAfterJudging answers a call that was judged to run and then could not
// be put on record as such, because the rules moved or another call used the
// yes.
func refuseAfterJudging(opts hookOptions, payload preToolPayload, store *hookReceipts, failure error, stdout, stderr io.Writer) (code int, handled bool) {
	store.mu.Lock()
	out := store.call.judged
	store.mu.Unlock()
	switch {
	case errors.Is(failure, errRulesMoved):
		store.recordRefusal(actioninbox.ReasonRuleSetUnavailable, stderr)
		return emitHookDenyOrFail(stdout, stderr, opts, failClosedSteeringText(
			"The Kernel did not run this call", actioninbox.ReasonRuleSetUnavailable,
			"The person changed the rules while the Kernel judged the call.",
			"Repeat the call.", "None is needed.")), true
	case errors.Is(failure, errApprovalSpent):
		out.outcome, out.reasonCode, out.approval = workstation.CallWaiting, actioninbox.ReasonRuleAsk, nil
		store.judged(out)
		return waitForPerson(opts, payload, out, store, stdout, stderr), true
	}
	return 0, false
}
