// quantum_posture: rule sets and answers are signed with the classical Ed25519
// workstation seed in the files this one calls.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/actioninbox"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// RuleDesk is everything a person does with rules: read them, try one on calls
// that were made, turn them on and off, and answer the calls that wait. The
// rules command and the console both work through it.
//
// Turning rules on and off and answering change what agents may do. A caller
// asks the person first; the desk itself does not.
type RuleDesk struct {
	DataDir         string // empty: the default data directory
	SigningSeedFile string // empty: the key in the data directory
	PolicyProfile   string // for Try, the profile the hook is installed with; empty: the default
}

// RuleView is a rule with its meaning in plain words. The meaning is made from
// the rule and is what a person agrees to.
type RuleView struct {
	callrules.Rule
	Meaning []callrules.Part `json:"meaning"`
	// UnseenTools are the tools it names whose calls no client sends to the hook
	// as setup installs it, so that part of the rule never applies.
	UnseenTools []string `json:"unseen_tools"`
}

// RuleState is what is on.
type RuleState struct {
	Seq           uint64     `json:"seq"`             // 0: no rule was ever turned on
	RuleSetSHA256 string     `json:"rule_set_sha256"` // empty with Seq 0
	ChangedAt     string     `json:"changed_at"`
	Rules         []RuleView `json:"rules"`
	// Problem says why the hook refuses every call. The rules are then the last
	// ones that can be trusted, and TurnLastOn or TurnAllOff ends it.
	Problem string `json:"problem"`
}

// TrialReport says what a rule would have done to calls that were made. A call
// counts when the rule is one of those that decide it.
type TrialReport struct {
	Rule       RuleView    `json:"rule"`
	Calls      int         `json:"calls"`      // the calls that were judged
	Stopped    int         `json:"stopped"`    // refused by this never rule
	Asked      int         `json:"asked"`      // held back for a yes by this ask rule
	Allowed    int         `json:"allowed"`    // allowed by this rule where the policy refuses
	Possible   int         `json:"possible"`   // of those stopped or asked: the rule only may be about the call
	Unreadable int         `json:"unreadable"` // entries that are no hook payload
	Matches    []TrialCall `json:"matches"`    // each call that counts, in order
}

// TrialCall is one call that the tried rule decides.
type TrialCall struct {
	Entry      int      `json:"entry"` // its place in the input, from 1
	Tool       string   `json:"tool"`
	Outcome    string   `json:"outcome"` // DENIED, WAITING or ALLOWED, as in a call record
	ReasonCode string   `json:"reason_code"`
	Rules      []string `json:"rules"` // every rule that decides the call
	Possible   bool     `json:"possible"`
}

func (d RuleDesk) hookOptions() hookOptions {
	opts := hookOptions{DataDir: d.DataDir, SigningSeedFile: d.SigningSeedFile, PolicyProfile: d.PolicyProfile}
	if strings.TrimSpace(opts.DataDir) == "" {
		opts.DataDir = defaultSetupDataDir()
	}
	return opts
}

// Rules reads what is on.
func (d RuleDesk) Rules() (RuleState, error) {
	store, _, err := openRuleStore(d.hookOptions())
	if err != nil {
		return RuleState{}, err
	}
	rules, err := store.load()
	if problem, ok := errors.AsType[*rulesProblem](err); ok {
		state := RuleState{Rules: []RuleView{}}
		if rules, err := store.base(); err == nil {
			state = newRuleState(rules)
		}
		state.Problem = problem.what
		return state, nil
	}
	if err != nil {
		return RuleState{}, err
	}
	return newRuleState(rules), nil
}

func newRuleState(rules *rulesInForce) RuleState {
	state := RuleState{Seq: rules.set.Seq, RuleSetSHA256: rules.digest, ChangedAt: rules.set.ChangedAt, Rules: []RuleView{}}
	for _, rule := range rules.set.Rules {
		state.Rules = append(state.Rules, newRuleView(rule))
	}
	return state
}

func newRuleView(rule callrules.Rule) RuleView {
	view := RuleView{Rule: rule, Meaning: rule.Meaning(), UnseenTools: []string{}}
	for _, match := range rule.Any {
		if match.Tool != "" && !strings.Contains(match.Tool, "*") && !slices.ContainsFunc(hookClients, func(client string) bool {
			return setupMatcherRoutes(client, setupHookMatcher(client), match.Tool)
		}) {
			view.UnseenTools = append(view.UnseenTools, match.Tool)
		}
	}
	return view
}

var hookClients = []string{"claude-code", "codex", "hermes", "deepseek"}

// Check reads a draft of a rule, as JSON, and says what it means. A draft that
// is not complete, closed and small enough to compile is an error.
func (d RuleDesk) Check(draft []byte) (RuleView, error) {
	rule, err := callrules.ParseRule(draft)
	if err != nil {
		return RuleView{}, err
	}
	if _, err := callrules.Compile([]callrules.Rule{rule}); err != nil {
		return RuleView{}, err
	}
	return newRuleView(rule), nil
}

// Named finds the rules with these ids among all that were ever on, in the order
// of the ids. A rule that no signed set holds any more is left out.
func (d RuleDesk) Named(ids []string) ([]callrules.Rule, error) {
	store, _, err := openRuleStore(d.hookOptions())
	if err != nil {
		return nil, err
	}
	return store.named(ids)
}

// Each change names the rules that the person has seen by the RuleSetSHA256 of
// their RuleState. When others are on by now it changes nothing and returns
// errRulesMoved.

// TurnOn puts a rule in force from the next call on. A rule with the id of one
// that is on takes its place, and so does any rule that names it as instead.
func (d RuleDesk) TurnOn(rule callrules.Rule, instead, seen string) (RuleState, error) {
	return d.change(seen, func(rules []callrules.Rule) ([]callrules.Rule, error) {
		if instead == "" || instead == rule.ID {
			return withRule(rules, rule), nil
		}
		kept := slices.DeleteFunc(slices.Clone(rules), func(r callrules.Rule) bool { return r.ID == instead })
		if len(kept) == len(rules) {
			return nil, fmt.Errorf("no rule %s is on", instead)
		}
		return withRule(kept, rule), nil
	})
}

func withRule(rules []callrules.Rule, rule callrules.Rule) []callrules.Rule {
	rules = slices.Clone(rules)
	if i := slices.IndexFunc(rules, func(r callrules.Rule) bool { return r.ID == rule.ID }); i >= 0 {
		rules[i] = rule
		return rules
	}
	return append(rules, rule)
}

// TurnOff takes one rule out of force.
func (d RuleDesk) TurnOff(id, seen string) (RuleState, error) {
	return d.change(seen, func(rules []callrules.Rule) ([]callrules.Rule, error) {
		kept := slices.DeleteFunc(slices.Clone(rules), func(r callrules.Rule) bool { return r.ID == id })
		if len(kept) == len(rules) {
			return nil, fmt.Errorf("no rule %s is on", id)
		}
		return kept, nil
	})
}

// TurnAllOff puts an empty rule set in force. It also ends a Problem.
func (d RuleDesk) TurnAllOff(seen string) (RuleState, error) {
	return d.change(seen, func([]callrules.Rule) ([]callrules.Rule, error) { return []callrules.Rule{}, nil })
}

// TurnLastOn ends a Problem: it puts the last rules that can be trusted, those
// that Rules shows, in force again.
func (d RuleDesk) TurnLastOn(seen string) (RuleState, error) {
	return d.change(seen, func(rules []callrules.Rule) ([]callrules.Rule, error) { return rules, nil })
}

func (d RuleDesk) change(seen string, edit func([]callrules.Rule) ([]callrules.Rule, error)) (RuleState, error) {
	store, seed, err := openRuleStore(d.hookOptions())
	if err != nil {
		return RuleState{}, err
	}
	var before []callrules.Rule
	rules, err := store.change(seed, seen, func(rules []callrules.Rule) ([]callrules.Rule, error) {
		before = rules
		return edit(rules)
	})
	if err != nil {
		return RuleState{}, err
	}
	// The rules are on. A call that is not carried over is not answered, and
	// waits again when the agent repeats it.
	_ = d.carry(store, seed, seen, before, rules)
	return newRuleState(rules), nil
}

// carry takes the calls that wait, and the answers to them, over to the rules
// that are on now.
func (d RuleDesk) carry(store ruleStore, seed []byte, seen string, before []callrules.Rule, now *rulesInForce) error {
	judgeBefore, err := d.Judge(before)
	if err != nil {
		return err
	}
	judgeNow, err := d.Judge(now.set.Rules)
	if err != nil {
		return err
	}
	deciding := func(judge func(AskedCall) (CallJudgement, error), rules []callrules.Rule, call WaitingCall) (asks []callrules.Rule) {
		judged, err := judge(AskedCall{Client: call.Request.Client, Session: call.Request.SessionID, Workspace: call.Request.Workspace, Tool: call.Request.Tool, Input: call.Input})
		if err != nil || judged.Outcome != workstation.CallWaiting {
			return nil
		}
		for _, rule := range rules {
			if slices.Contains(judged.Rules, rule.ID) {
				asks = append(asks, rule)
			}
		}
		return asks
	}
	return store.approvals().carry(seed, seen, now.digest, hookNow, func(call WaitingCall) (rules []string, alike bool) {
		asks := deciding(judgeNow, now.set.Rules, call)
		for _, rule := range asks {
			rules = append(rules, rule.ID)
		}
		return rules, reflect.DeepEqual(asks, deciding(judgeBefore, before, call))
	})
}

// Waiting lists the calls that wait for a person's answer, oldest first, and
// those with a no that a yes can still take the place of.
func (d RuleDesk) Waiting() ([]WaitingCall, error) {
	store, _, err := openRuleStore(d.hookOptions())
	if err != nil {
		return nil, err
	}
	rules, err := store.find()
	if err != nil {
		return nil, err
	}
	waiting, err := store.approvals().list(hookNow(), rules.digest, false)
	if waiting == nil {
		waiting = []WaitingCall{}
	}
	return waiting, err
}

// Watched says that a person is there to answer. For the next moments the hook
// holds a call that waits, instead of sending the agent away.
func (d RuleDesk) Watched() error {
	store, _, err := openRuleStore(d.hookOptions())
	if err != nil {
		return err
	}
	return store.approvals().watch(time.Now())
}

// WatchWaiting returns a function that says how each call stands that waits or
// was answered, by the call_id of each of its records. A call that is not there
// was not answered in time, or a change of the rules ended the question. The
// function remembers the answers that ended, so that asking twice a second costs
// little; it is for one caller at a time.
func (d RuleDesk) WatchWaiting() func() (map[string]WaitState, error) {
	ended := map[string]endedAnswer{}
	return func() (map[string]WaitState, error) {
		store, _, err := openRuleStore(d.hookOptions())
		if err != nil {
			return nil, err
		}
		rules, err := store.find()
		if err != nil {
			return nil, err
		}
		return store.approvals().states(hookNow(), rules.digest, ended)
	}
}

// Answer signs a person's answer to one call that waits. callID is that of any
// of its records, question the QuestionID of the WaitingCall that the person has
// read; when that has changed, nothing is signed. A yes lets that call run once,
// within 15 minutes. It ends before that when a change of the rules changes which
// rules ask about the call, or when a file changes that the call was judged with.
// A no refuses the call when it is repeated, for a day, whatever becomes of the
// rules and the files; until then a yes can still take its place. next is the
// question that is left for that.
func (d RuleDesk) Answer(callID, question string, yes bool) (approval callrules.Approval, next string, err error) {
	store, seed, err := openRuleStore(d.hookOptions())
	if err != nil {
		return approval, "", err
	}
	rules, err := store.find()
	if err != nil {
		return approval, "", err
	}
	answer := callrules.AnswerNo
	if yes {
		answer = callrules.AnswerYes
	}
	return store.approvals().respond(seed, callID, question, answer, rules.digest, hookNow, func() bool { return store.unchanged(rules) })
}

// Try judges calls that were made as the hook would if this rule were on too,
// and writes nothing. Each call is a payload as a client sends it to the hook.
func (d RuleDesk) Try(rule callrules.Rule, calls iter.Seq[[]byte]) (TrialReport, error) {
	report := TrialReport{Rule: newRuleView(rule), Matches: []TrialCall{}}
	store, _, err := openRuleStore(d.hookOptions())
	if err != nil {
		return report, err
	}
	now, err := store.find()
	if err != nil {
		return report, err
	}
	judge, err := d.trialJudge(withRule(now.set.Rules, rule))
	if err != nil {
		return report, err
	}
	entry := 0
	for raw := range calls {
		entry++
		if len(raw) == 0 {
			continue
		}
		payload, err := decodePreToolPayload(bytes.NewReader(raw))
		oversized, isOversized := errors.AsType[*hookOversizedPayload](err)
		if err != nil && !isOversized || !isOversized && strings.TrimSpace(payload.ToolName) == "" {
			report.Unreadable++
			continue
		}
		judged, err := judge.call(payload, oversized)
		if err != nil {
			return report, fmt.Errorf("call %d: %w", entry, err)
		}
		report.Calls++
		if !slices.Contains(judged.rules, rule.ID) {
			continue
		}
		switch judged.reasonCode {
		case actioninbox.ReasonRuleNever:
			report.Stopped++
		case actioninbox.ReasonRuleAsk:
			report.Asked++
		default:
			report.Allowed++
		}
		if judged.possible {
			report.Possible++
		}
		report.Matches = append(report.Matches, TrialCall{Entry: entry, Tool: payload.ToolName, Outcome: judged.outcome, ReasonCode: judged.reasonCode, Rules: judged.rules, Possible: judged.possible})
	}
	return report, nil
}

// AskedCall is one call as its client made it.
type AskedCall struct {
	Client, Session, Workspace, Tool string
	Input                            map[string]any
}

// CallJudgement is what the hook would do with a call.
type CallJudgement struct {
	Outcome    string   // of a call record: ALLOWED, DENIED, NO_RULE or WAITING
	ReasonCode string   // empty when the call runs
	Rules      []string // the ids of the rules that decide
	Possible   bool     // they only may be about the call
	Facts      *callrules.Facts
}

// Judge returns the hook's own judge with these rules in force and no others.
// Nobody has answered the calls it judges, so an ask rule always waits, and it
// writes nothing. Making it compiles the rules; a call then takes a fraction of
// a millisecond. It is for one caller at a time.
func (d RuleDesk) Judge(rules []callrules.Rule) (func(AskedCall) (CallJudgement, error), error) {
	judge, err := d.trialJudge(rules)
	if err != nil {
		return nil, err
	}
	scripts := map[string]shellscan.ScriptTrust{}
	return func(call AskedCall) (CallJudgement, error) {
		judge.opts.Client = call.Client
		if _, known := scripts[call.Session]; !known {
			scripts[call.Session] = keptHookScriptTrust(d.DataDir, call.Session)
		}
		payload := preToolPayload{ToolName: call.Tool, ToolInput: call.Input, SessionID: call.Session, CWD: call.Workspace, scripts: scripts[call.Session]}
		judged, err := judge.call(payload, nil)
		return CallJudgement{Outcome: judged.outcome, ReasonCode: judged.reasonCode, Rules: judged.rules, Possible: judged.possible, Facts: judged.facts}, err
	}, nil
}

func (d RuleDesk) trialJudge(rules []callrules.Rule) (*callJudge, error) {
	opts := d.hookOptions()
	engine, err := callrules.Compile(rules)
	if err != nil {
		return nil, err
	}
	tried := &rulesInForce{set: callrules.RuleSet{Rules: rules}, engine: engine}
	if opts.PolicyProfile != "" {
		if _, opts.PolicyProfileSHA256, err = workstation.LoadPolicyProfileFileWithDigest(opts.PolicyProfile); err != nil {
			return nil, fmt.Errorf("%w: %v", errHookPolicyProfile, err)
		}
	}
	decider, err := newHookDecider(opts)
	if err != nil {
		return nil, err
	}
	var guard *shellscan.PathGuard
	return &callJudge{
		opts: opts,
		guard: func() *shellscan.PathGuard {
			if guard == nil || guard.Stopped() {
				guard = workstationPathGuard(opts.DataDir, opts.SigningSeedFile, opts.PolicyProfile)
			}
			return guard
		},
		rules:   func() (*rulesInForce, error) { return tried, nil },
		decider: func() (*hookDecider, error) { return decider, nil },
	}, nil
}
