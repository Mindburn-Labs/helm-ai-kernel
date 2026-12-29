package main

import (
	"errors"
	"fmt"
	"slices"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/localconsole"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// consoleRules lets the console work through the desk that the rules command
// uses. It decides nothing itself.
type consoleRules struct {
	opts   consoleOptions
	desk   RuleDesk
	states func() (map[string]WaitState, error)
}

func newConsoleRules(opts consoleOptions) *consoleRules {
	desk := RuleDesk{DataDir: opts.dataDir, SigningSeedFile: opts.signingSeedFile, PolicyProfile: opts.policyProfile}
	return &consoleRules{opts: opts, desk: desk, states: desk.WatchWaiting()}
}

// unused says that no key signs here yet, so no rule was ever on. The desk
// would make the key, and looking at a page must not.
func (c *consoleRules) unused() bool {
	_, found, err := c.opts.signer()
	return err == nil && !found
}

func (c *consoleRules) On() ([]callrules.Rule, string, error) {
	if c.unused() {
		return nil, "", nil
	}
	state, err := c.desk.Rules()
	if err == nil && state.Problem != "" {
		err = errors.New(state.Problem)
	}
	rules := make([]callrules.Rule, 0, len(state.Rules))
	for _, view := range state.Rules {
		rules = append(rules, view.Rule)
	}
	return rules, state.RuleSetSHA256, err
}

func (c *consoleRules) Named(ids []string) []callrules.Rule {
	rules, _ := c.desk.Named(ids) // The page then names no rule.
	return rules
}

func (c *consoleRules) Judge(rules []callrules.Rule) (func(localconsole.Call) (localconsole.Judgement, error), error) {
	judge, err := c.desk.Judge(rules)
	if err != nil {
		return nil, err
	}
	return func(call localconsole.Call) (localconsole.Judgement, error) {
		judged, err := judge(AskedCall(call))
		return localconsole.Judgement{Outcome: judged.Outcome, Facts: judged.Facts}, err
	}, nil
}

func (c *consoleRules) TurnOn(rule callrules.Rule, instead, digest string) error {
	_, err := c.desk.TurnOn(rule, instead, digest)
	return consoleRulesError(err)
}

func (c *consoleRules) TurnOff(id, digest string) error {
	_, err := c.desk.TurnOff(id, digest)
	return consoleRulesError(err)
}

func (c *consoleRules) TurnLastOn(digest string) error {
	_, err := c.desk.TurnLastOn(digest)
	return consoleRulesError(err)
}

func consoleRulesError(err error) error {
	if errors.Is(err, errRulesMoved) {
		return fmt.Errorf("%w: %w", localconsole.ErrRulesMoved, err)
	}
	return err
}

func (c *consoleRules) Waiting() (map[string]localconsole.WaitState, error) {
	if c.unused() {
		return nil, nil
	}
	states, err := c.states()
	if err != nil {
		return nil, err
	}
	waiting := make(map[string]localconsole.WaitState, len(states))
	open := false
	for id, state := range states {
		waiting[id] = localconsole.WaitState{Wait: state.Wait, Until: state.Until, At: state.At, Held: state.Held, Question: state.Question, Rules: state.Rules, FilesOpen: state.FilesOpen}
		open = open || state.Wait == WaitOpen
	}
	if !open {
		return waiting, nil
	}
	calls, err := c.desk.Waiting()
	if err != nil {
		return nil, err
	}
	for _, call := range calls {
		for _, id := range call.CallIDs {
			if state, ok := waiting[id]; ok {
				state.Input = call.Input
				waiting[id] = state
			}
		}
	}
	return waiting, nil
}

// Watched tells the hook that a person has the page open.
func (c *consoleRules) Watched() {
	if !c.unused() {
		_ = c.desk.Watched() // The hook then refuses a waiting call at once.
	}
}

// Answer answers the call that the signed record describes, and no other that
// waits under the record's id.
func (c *consoleRules) Answer(record workstation.CallBinding, question string, yes bool) (next string, err error) {
	waiting, err := c.desk.Waiting()
	if err != nil {
		return "", err
	}
	made := callrules.Request{Client: record.Client, SessionID: record.SessionID, Workspace: record.Workspace, Tool: record.Tool, InputSHA256: record.InputSHA256}
	for _, call := range waiting {
		if made.SameCall(call.Request) && slices.Contains(call.CallIDs, record.CallID) {
			_, next, err = c.desk.Answer(record.CallID, question, yes)
			if errors.Is(err, errQuestionChanged) {
				err = fmt.Errorf("%w: %w", localconsole.ErrQuestionChanged, err)
			}
			return next, err
		}
	}
	return "", fmt.Errorf("no call %s is waiting for an answer", record.CallID)
}
