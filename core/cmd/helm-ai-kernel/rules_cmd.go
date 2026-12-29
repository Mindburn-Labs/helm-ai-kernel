// quantum_posture: rules and answers are signed with the classical Ed25519
// workstation seed; no post-quantum or hybrid primitives are used in this file.

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/cli/ui"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/localconsole"
)

func init() {
	Register(Subcommand{
		Name:   "rules",
		Usage:  "Write rules for coding agents and answer the calls that wait",
		RunFn:  runRulesCmd,
		HelpFn: printRulesUsage,
	})
}

const rulesUsage = `Usage: helm-ai-kernel rules <act> [flags]

  draft "SENTENCE"              make a rule of your words and try it on what your
                                agents did; nothing is turned on
  on "SENTENCE"                 turn that rule on
  list                          the rules that are on
  check --rule FILE|-           say what a rule means; nothing is turned on
  try --rule FILE|- --calls FILE
                                what a rule would have done to recorded calls,
                                one hook payload in JSON on each line
  on --rule FILE|-              turn a rule on; one with the same id is replaced
  on --last                     turn the last sound rules on again
  off --id ID                   turn a rule off
  off --all                     turn every rule off
  waiting                       the calls that wait for your answer
  yes --call ID                 let a call that waits run once, within 15 minutes
  no --call ID                  refuse a call that waits

For example:
  helm-ai-kernel rules draft "Never push to main"
  helm-ai-kernel rules on "Ask me before you publish anything to npm"

The console does the same with a page: helm-ai-kernel console.

Every act takes --json, --data-dir DIR and --signing-seed-file PATH; draft and
try also take --policy-profile PATH. Without them the installed hook says which
to use. on, off, yes and no ask you to confirm in a terminal.

The hook and the agent run as the same user of this computer. The hook refuses
an agent's call that runs these acts or touches the files behind them, but a
program with your rights can still imitate you.
`

func printRulesUsage(w io.Writer) { _, _ = io.WriteString(w, rulesUsage) }

type rulesCommand struct {
	desk           RuleDesk
	words          string // the rule as a sentence
	rule           string
	calls          string
	id             string
	call           string
	last, all      bool
	json           bool
	stdout, stderr io.Writer
	input          io.Reader
	caps           ui.Capabilities
	place          consoleOptions
}

// errRulesUsage ends the command with exit code 2: it was called wrongly, or
// the person did not confirm.
var errRulesUsage = errors.New("nothing was changed")

func runRulesCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelpRequest(args) {
		if len(args) == 0 {
			printRulesUsage(stderr)
			return 2
		}
		printRulesUsage(stdout)
		return 0
	}
	c := &rulesCommand{stdout: stdout, stderr: stderr}
	input, caps := setupTerminalSession(stderr)
	c.input, c.caps = bufio.NewReader(input), caps
	acts := map[string]struct {
		run   func() error
		flags string // the act's own flags
	}{
		"draft":   {c.draft, "policy-profile"},
		"list":    {c.list, ""},
		"check":   {c.check, "rule"},
		"try":     {c.try, "rule calls policy-profile"},
		"on":      {c.on, "rule last"},
		"off":     {c.off, "id all"},
		"waiting": {c.waiting, ""},
		"yes":     {c.answer(true), "call"},
		"no":      {c.answer(false), "call"},
	}
	act, ok := acts[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "rules: %q is no act\n", args[0])
		printRulesUsage(stderr)
		return 2
	}
	fs := flag.NewFlagSet("rules "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.desk.DataDir, "data-dir", "", "Directory for Kernel local state")
	fs.StringVar(&c.desk.SigningSeedFile, "signing-seed-file", "", "Path to 0600 file containing a 32-byte Ed25519 seed as hex")
	fs.BoolVar(&c.json, "json", false, "Print JSON")
	for name := range strings.FieldsSeq(act.flags) {
		switch name {
		case "rule":
			fs.StringVar(&c.rule, name, "", "The rule as a JSON file, or - for standard input")
		case "calls":
			fs.StringVar(&c.calls, name, "", "Recorded calls: one hook payload in JSON on each line")
		case "policy-profile":
			fs.StringVar(&c.desk.PolicyProfile, name, "", "The policy profile that the hook is installed with")
		case "last":
			fs.BoolVar(&c.last, name, false, "Turn the last sound rules on again")
		case "id":
			fs.StringVar(&c.id, name, "", "The id of the rule")
		case "all":
			fs.BoolVar(&c.all, name, false, "Turn every rule off")
		case "call":
			fs.StringVar(&c.call, name, "", "The id of the call that waits")
		}
	}
	rest := args[1:]
	if args[0] == "draft" || args[0] == "on" {
		// The sentence may stand before the flags, with quotes or without.
		words := 0
		for words < len(rest) && !strings.HasPrefix(rest[words], "-") {
			words++
		}
		c.words, rest = strings.Join(rest[:words], " "), rest[words:]
	}
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if c.words == "" && fs.NArg() == 1 && (args[0] == "draft" || args[0] == "on") {
		c.words = fs.Arg(0)
	} else if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "rules %s: unexpected argument %q: %v\n", args[0], fs.Arg(0), errRulesUsage)
		return 2
	}
	// The rules belong to the hook that is installed, wherever it keeps them.
	c.place = consoleOptions{dataDir: c.desk.DataDir, policyProfile: c.desk.PolicyProfile, signingSeedFile: c.desk.SigningSeedFile}
	err := c.place.settle()
	if err == nil {
		c.desk = RuleDesk{DataDir: c.place.dataDir, PolicyProfile: c.place.policyProfile, SigningSeedFile: c.place.signingSeedFile}
		err = act.run()
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errRulesUsage):
		fmt.Fprintf(stderr, "rules %s: %v\n", args[0], err)
		return 2
	case errors.Is(err, errRulesProblemShown):
		return 1
	}
	fmt.Fprintf(stderr, "rules %s: %v\n", args[0], err)
	return 1
}

var errRulesProblemShown = errors.New("the rules cannot be trusted")

func (c *rulesCommand) list() error {
	state, err := c.desk.Rules()
	if err != nil {
		return err
	}
	c.show(state, func(w io.Writer) { c.writeState(w, state) })
	if state.Problem != "" {
		return errRulesProblemShown
	}
	return nil
}

// draft says what a sentence means as a rule and what it would have done.
func (c *rulesCommand) draft() error {
	judged, err := c.understood()
	if err != nil {
		return err
	}
	c.show(judged, func(w io.Writer) {
		writeRule(w, newRuleView(*judged.Rule))
		for _, detail := range draftDetails(judged) {
			fmt.Fprintf(w, "  %s: %s\n", detail.Key, detail.Value)
		}
		fmt.Fprintf(w, "\nTurn it on: %s\n", personCommand(c.desk.hookOptions(), "on "+shellQuote(judged.Words)))
	})
	return nil
}

func (c *rulesCommand) understood() (localconsole.Judged, error) {
	if c.words == "" {
		return localconsole.Judged{}, fmt.Errorf(`say it in a sentence, like "Never push to main": %w`, errRulesUsage)
	}
	judged, err := localconsole.Draft(context.Background(), c.place.server(), c.words)
	switch {
	case err != nil:
		return judged, err
	case judged.Problem != "":
		return judged, errors.New(judged.Problem)
	case judged.Question != "":
		return judged, errors.New(judged.Question)
	case judged.Rule == nil:
		return judged, fmt.Errorf("no program, address or file found in this sentence. Name one, like `git push`, or let a model read it in `%s console`", kernelCLIName)
	}
	return judged, nil
}

// draftDetails says what the sentence left open and what the rule would have
// done to the recorded calls.
func draftDetails(judged localconsole.Judged) (details []ui.KeyValue) {
	add := func(key, value string) { details = append(details, ui.KeyValue{Key: key, Value: value}) }
	if !judged.KindGiven {
		add("Note", "You did not say whether to stop it, so the Kernel asks you.")
	}
	if len(judged.Unsure) > 0 {
		add("Not in the rule", strings.Join(judged.Unsure, ", "))
	}
	for _, note := range judged.Notes {
		add("Note", note)
	}
	for _, way := range judged.Around {
		for _, also := range way.Also {
			verb := map[string]string{callrules.Never: "never run", callrules.Ask: "ask me before"}[judged.Rule.Kind]
			said := strings.Join(append([]string{also.Program}, also.ArgsAll...), " ")
			add("Still open", fmt.Sprintf("%s changes the branch as well. A second rule covers it: %q", said, verb+" "+said))
		}
	}
	did := map[string]string{
		callrules.Never: "it would have stopped %d that ran",
		callrules.Ask:   "it would have held back %d that ran",
		callrules.Allow: "it would have let through %d that were stopped",
	}[judged.Rule.Kind]
	calls := func(n int) string {
		if n == 1 {
			return "1 recorded call"
		}
		return fmt.Sprintf("%d recorded calls", n)
	}
	changes := 0
	for _, hit := range judged.Trial.Hits {
		if hit.Changes {
			changes++
		}
	}
	switch trial := judged.Trial; {
	case trial.Of == 0:
		add("Tried", "nothing is recorded yet")
	case len(trial.Hits) == 0:
		add("Tried", fmt.Sprintf("on %s: none is about this", calls(trial.Of)))
	default:
		add("Tried", fmt.Sprintf("on %s: %d about this, "+did, calls(trial.Of), len(trial.Hits), changes))
	}
	if judged.Trial.Untried > 0 {
		add("Not tried", calls(judged.Trial.Untried)+", because the words are not on this computer any more")
	}
	return details
}

func (c *rulesCommand) check() error {
	view, err := c.readRule()
	if err != nil {
		return err
	}
	c.show(view, func(w io.Writer) { writeRule(w, view) })
	return nil
}

func (c *rulesCommand) try() error {
	if c.calls == "" {
		return fmt.Errorf("--calls is required: %w", errRulesUsage)
	}
	view, err := c.readRule()
	if err != nil {
		return err
	}
	file, err := os.Open(c.calls)
	if err != nil {
		return err
	}
	defer file.Close()
	lines, readErr := jsonLines(file)
	report, err := c.desk.Try(view.Rule, lines)
	if err := cmp.Or(err, *readErr); err != nil {
		return err
	}
	if report.Calls == 0 {
		return fmt.Errorf("%s holds no call: each line has to be one hook payload in JSON. To try a rule on what your agents did, give its sentence to `%s rules draft`", showText(c.calls), kernelCLIName)
	}
	c.show(report, func(w io.Writer) { writeTrial(w, report) })
	return nil
}

func (c *rulesCommand) on() error {
	if given := []bool{c.last, c.rule != "", c.words != ""}; len(slices.DeleteFunc(given, func(is bool) bool { return !is })) != 1 {
		return fmt.Errorf("give a sentence, --rule or --last: %w", errRulesUsage)
	}
	if c.last {
		state, err := c.desk.Rules()
		if err != nil {
			return err
		}
		if state.Problem == "" {
			return fmt.Errorf("the rules are sound and on; there is nothing to turn on again: %w", errRulesUsage)
		}
		return c.change(ui.DecisionContext{Subject: "rules", Summary: "Turn the last sound rules on again.", Details: ruleDetails(state.Rules)}, func() (RuleState, error) { return c.desk.TurnLastOn(state.RuleSetSHA256) })
	}
	var view RuleView
	var details []ui.KeyValue
	if c.words != "" {
		judged, err := c.understood()
		if err != nil {
			return err
		}
		view, details = newRuleView(*judged.Rule), draftDetails(judged)
	} else {
		var err error
		if view, err = c.readRule(); err != nil {
			return err
		}
	}
	state, err := c.desk.Rules()
	if err != nil {
		return err
	}
	return c.change(
		ui.DecisionContext{Subject: view.ID, Summary: "Turn this rule on.", Details: append(ruleDetails([]RuleView{view}), details...)},
		func() (RuleState, error) { return c.desk.TurnOn(view.Rule, "", state.RuleSetSHA256) },
	)
}

func (c *rulesCommand) off() error {
	if c.all == (c.id != "") {
		return fmt.Errorf("give one of --id and --all: %w", errRulesUsage)
	}
	state, err := c.desk.Rules()
	if err != nil {
		return err
	}
	if c.all {
		return c.change(ui.DecisionContext{Subject: "rules", Summary: "Turn every rule off.", Details: ruleDetails(state.Rules)}, func() (RuleState, error) { return c.desk.TurnAllOff(state.RuleSetSHA256) })
	}
	i := slices.IndexFunc(state.Rules, func(r RuleView) bool { return r.ID == c.id })
	if i < 0 {
		return fmt.Errorf("no rule %s is on", showText(c.id))
	}
	return c.change(
		ui.DecisionContext{Subject: c.id, Summary: "Turn this rule off.", Details: ruleDetails(state.Rules[i : i+1])},
		func() (RuleState, error) { return c.desk.TurnOff(c.id, state.RuleSetSHA256) },
	)
}

func (c *rulesCommand) change(what ui.DecisionContext, apply func() (RuleState, error)) error {
	what.Action = ui.DecisionApprove
	var state RuleState
	if err := c.confirm(what, func() (err error) {
		state, err = apply()
		return err
	}); err != nil {
		return err
	}
	c.show(state, func(w io.Writer) { c.writeState(w, state) })
	return nil
}

func (c *rulesCommand) waiting() error {
	calls, err := c.desk.Waiting()
	if err != nil {
		return err
	}
	state, err := c.desk.Rules()
	if err != nil {
		return err
	}
	c.show(map[string]any{"waiting": calls}, func(w io.Writer) {
		if len(calls) == 0 {
			fmt.Fprintln(w, "No call waits for you.")
		}
		for _, call := range calls {
			fmt.Fprintf(w, "%s\n", showText(call.name()))
			for _, detail := range callDetails(call, state) {
				fmt.Fprintf(w, "  %s: %s\n", detail.Key, detail.Value)
			}
		}
	})
	return nil
}

// answer shows a call that waits and signs the answer to exactly the call it
// has shown.
func (c *rulesCommand) answer(yes bool) func() error {
	return func() error {
		if c.call == "" {
			return fmt.Errorf("--call is required: %w", errRulesUsage)
		}
		calls, err := c.desk.Waiting()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(calls, func(w WaitingCall) bool { return slices.Contains(w.CallIDs, c.call) })
		if i < 0 {
			return fmt.Errorf("no call %s waits for an answer", showText(c.call))
		}
		state, err := c.desk.Rules()
		if err != nil {
			return err
		}
		what := ui.DecisionContext{Action: ui.DecisionApprove, Subject: c.call, Summary: "Let this call run once, within 15 minutes.", Details: callDetails(calls[i], state)}
		if !yes {
			what.Action, what.Summary = ui.DecisionDeny, "Refuse this call."
		}
		var approval callrules.Approval
		if err := c.confirm(what, func() (err error) {
			approval, _, err = c.desk.Answer(c.call, calls[i].QuestionID, yes)
			return err
		}); err != nil {
			return err
		}
		c.show(approval, func(w io.Writer) {
			if yes {
				fmt.Fprintf(w, "The agent can run this call once until %s. It has to repeat the call unchanged.\n", approval.ExpiresAt)
			} else {
				fmt.Fprintln(w, "The call stays refused.")
			}
		})
		return nil
	}
}

func (c *rulesCommand) confirm(what ui.DecisionContext, apply func() error) error {
	err := ui.NewRenderer(c.stderr, c.caps).ConfirmDecision(c.input, what, apply)
	switch {
	case errors.Is(err, ui.ErrNonInteractive):
		return fmt.Errorf("only a person at a terminal can confirm this: %w", errRulesUsage)
	case errors.Is(err, ui.ErrConfirmationRequired):
		return errRulesUsage
	}
	return err
}

func (c *rulesCommand) readRule() (RuleView, error) {
	var raw []byte
	var err error
	switch c.rule {
	case "":
		return RuleView{}, fmt.Errorf("--rule is required: %w", errRulesUsage)
	case "-":
		raw, err = io.ReadAll(io.LimitReader(c.input, callrules.MaxSignedBytes))
	default:
		raw, err = os.ReadFile(c.rule)
	}
	if err != nil {
		return RuleView{}, err
	}
	return c.desk.Check(raw)
}

func (c *rulesCommand) show(value any, write func(io.Writer)) {
	if !c.json {
		write(c.stdout)
		return
	}
	encoder := json.NewEncoder(c.stdout)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func (c *rulesCommand) writeState(w io.Writer, state RuleState) {
	opts := c.desk.hookOptions()
	if state.Problem != "" {
		fmt.Fprintf(w, "The hook refuses every call. %s.\n\n", showText(strings.TrimSuffix(state.Problem, ".")))
		fmt.Fprintf(w, "Look at what changed the file, because an agent may have. Then go on in one of two ways:\n")
		fmt.Fprintf(w, "  %s   the rules below\n", personCommand(opts, "on --last"))
		fmt.Fprintf(w, "  %s   no rules\n\n", personCommand(opts, "off --all"))
	}
	switch len(state.Rules) {
	case 0:
		fmt.Fprintln(w, "No rule is on.")
	case 1:
		fmt.Fprintf(w, "1 rule, set %d, changed %s.\n", state.Seq, state.ChangedAt)
	default:
		fmt.Fprintf(w, "%d rules, set %d, changed %s.\n", len(state.Rules), state.Seq, state.ChangedAt)
	}
	for _, view := range state.Rules {
		fmt.Fprintln(w)
		writeRule(w, view)
	}
}

func writeRule(w io.Writer, view RuleView) {
	fmt.Fprintf(w, "%s\n  %s\n", view.ID, view.Sentence())
	if view.Words != "" {
		fmt.Fprintf(w, "  You wrote: %s\n", view.Words)
	}
	for _, tool := range view.UnseenTools {
		fmt.Fprintf(w, "  Has no effect on %s: no client asks the Kernel about it.\n", tool)
	}
}

// ruleDetails shows rules for a confirmation: the meaning first, because that
// is what is agreed to.
func ruleDetails(rules []RuleView) (details []ui.KeyValue) {
	for _, view := range rules {
		details = append(details, ui.KeyValue{Key: "Rule", Value: view.Sentence()})
		if view.Words != "" {
			details = append(details, ui.KeyValue{Key: "You wrote", Value: view.Words})
		}
		for _, tool := range view.UnseenTools {
			details = append(details, ui.KeyValue{Key: "No effect on", Value: tool + ": no client asks the Kernel about it"})
		}
	}
	return details
}

// name is the call_id a person types: that of the newest record, which stays one
// of its names when the agent repeats the call.
func (w WaitingCall) name() string {
	if len(w.CallIDs) == 0 {
		return ""
	}
	return w.CallIDs[len(w.CallIDs)-1]
}

// callDetails shows a call that waits. An agent chose the text, so what a
// terminal would not show as itself is shown escaped.
func callDetails(call WaitingCall, state RuleState) []ui.KeyValue {
	details := []ui.KeyValue{
		{Key: "Agent", Value: showText(call.Request.Client) + " in " + showText(call.Request.Workspace)},
		{Key: "Tool", Value: showText(call.Request.Tool)},
	}
	for _, name := range slices.Sorted(maps.Keys(call.Input)) {
		value, isText := call.Input[name].(string)
		if !isText {
			raw, _ := json.Marshal(call.Input[name])
			value = string(raw)
		}
		details = append(details, ui.KeyValue{Key: "Input " + showText(name), Value: showText(value)})
	}
	for _, view := range state.Rules {
		if slices.Contains(call.Rules, view.ID) {
			details = append(details, ui.KeyValue{Key: "Rule", Value: view.Sentence()})
		}
	}
	if call.Possible {
		details = append(details, ui.KeyValue{Key: "Note", Value: "Part of the call is computed when it runs, so the rule may or may not be about it."})
	}
	if call.FilesOpen {
		details = append(details, ui.KeyValue{Key: "Note", Value: "Your yes covers the command, not every file it uses."})
	}
	if call.SaidNo {
		details = append(details, ui.KeyValue{Key: "Answer", Value: "You said no. A yes can still take its place."})
	}
	return append(details, ui.KeyValue{Key: "Asked", Value: call.AskedAt.Format(time.RFC3339)})
}

// showText keeps text as it is, except for what a terminal acts on or hides.
func showText(text string) string {
	var shown strings.Builder
	for _, r := range text {
		if r == ' ' || strconv.IsPrint(r) {
			shown.WriteRune(r)
		} else {
			shown.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
	}
	return shown.String()
}

func writeTrial(w io.Writer, report TrialReport) {
	writeRule(w, report.Rule)
	verb, count := "stopped", report.Stopped
	switch report.Rule.Kind {
	case callrules.Ask:
		verb, count = "asked you about", report.Asked
	case callrules.Allow:
		verb, count = "allowed", report.Allowed
	}
	fmt.Fprintf(w, "\nIt would have %s %d of %d calls.\n", verb, count, report.Calls)
	if report.Possible > 0 {
		fmt.Fprintf(w, "In %d of them a part is computed at run time, so the rule only may be about them.\n", report.Possible)
	}
	if report.Unreadable > 0 {
		fmt.Fprintf(w, "%d lines are no recorded call and were left out.\n", report.Unreadable)
	}
	for _, match := range report.Matches {
		fmt.Fprintf(w, "  line %d: %s\n", match.Entry, showText(match.Tool))
	}
}

// jsonLines gives the lines of a file that hold something, and where reading
// ended with an error.
func jsonLines(file io.Reader) (iter.Seq[[]byte], *error) {
	failure := new(error)
	return func(yield func([]byte) bool) {
		reader := bufio.NewReader(file)
		for {
			line, err := reader.ReadBytes('\n')
			if line = bytes.TrimSpace(line); (len(line) > 0 || err == nil) && !yield(line) {
				return
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					*failure = err
				}
				return
			}
		}
	}, failure
}
