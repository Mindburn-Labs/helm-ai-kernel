package callrules

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// Except is a command that an ask rule does not ask about: what a person said
// yes to often enough. It is closed on every side. The command has exactly
// these arguments in this order, each written out, runs in the workspace and
// stands in no wrapper such as sudo. In an argument * stands for any run of
// characters without "..". What a git push updates besides its words has to fit
// one of them too, so feature/a:main is no feature/*.
//
// It compares the words of one command. What stands beside the command in the
// same call, such as the text that a pipe gives it, is for the other rules, and
// so is what an earlier call has changed, such as the address behind origin.
type Except struct {
	Workspace string   `json:"workspace"` // this directory, or below it
	Program   string   `json:"program"`
	Args      []string `json:"args"`
}

const maxExceptArgs = 32

func (e Except) validate() error {
	if !path.IsAbs(slashed(e.Workspace)) || strings.Contains(e.Workspace, "*") {
		return errors.New("an exception names the one directory it holds in")
	}
	if err := checkText("workspace", e.Workspace, maxText); err != nil {
		return err
	}
	if !programPattern.MatchString(e.Program) {
		return fmt.Errorf("%q is not a program name", e.Program)
	}
	if len(e.Args) > maxExceptArgs {
		return fmt.Errorf("an exception holds %d arguments, at most %d", len(e.Args), maxExceptArgs)
	}
	if shellscan.RunsCode(e.Program, e.Args) {
		return fmt.Errorf("%s runs what it is given, so its words do not say what it does", e.Program)
	}
	for _, arg := range e.Args {
		if err := checkText("args", arg, maxText); err != nil {
			return err
		}
		if strings.HasPrefix(arg, "*") {
			return fmt.Errorf("args: %q can stand for an option", arg)
		}
	}
	return nil
}

// condition is the CEL condition under which c is this command.
func (e Except) condition() string {
	var c conjunction
	c.list("call.stays_within", []string{e.Workspace})
	c.list("c.is_only", append([]string{e.Program}, e.Args...))
	return c.String()
}

func (e Except) meaning() []Part {
	words := e.Program
	for _, arg := range e.Args {
		if arg == "" || strings.ContainsAny(arg, " \t\"'") {
			arg = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
		}
		words += " " + arg
	}
	return []Part{{Text: words, Code: true}, {Text: " in "}, {Text: e.Workspace, Code: true}}
}

// isOnly answers whether the command is this program with these arguments and
// nothing else.
func (c *command) isOnly(words []string) bool {
	if !c.alone() || c.program.Text != words[0] {
		return false
	}
	fits := func(word, text string) bool {
		return word == text || !strings.Contains(text, "..") && fits(word, text)
	}
	words = words[1:]
	at := 0
	for _, arg := range c.args {
		text, _ := arg.word.Literal()
		if arg.derived {
			if !slices.ContainsFunc(words, func(word string) bool { return fits(word, text) }) {
				return false
			}
			continue
		}
		if at == len(words) || !fits(words[at], text) {
			return false
		}
		at++
	}
	return at == len(words)
}

// alone says that nothing about the command is left open.
func (c *command) alone() bool {
	return c.direct && c.plain && !c.maybe && !c.unread && !slices.ContainsFunc(c.args, func(arg argument) bool { return !written(arg.word) })
}

// ExceptionOf gives the exception that would have kept an ask rule from asking
// about this call. There is none when the rule is about more than one command
// of the call, or when a part of that command is computed at run time.
func ExceptionOf(rule Rule, f *Facts) (Except, bool) {
	if rule.Kind != Ask || f.workspace == "" {
		return Except{}, false
	}
	rule.Except = nil
	engine, err := Compile([]Rule{rule.complete()})
	if err != nil {
		return Except{}, false
	}
	var found *command
	for i := range f.commands {
		one := *f
		one.commands = f.commands[i : i+1]
		result, err := engine.Evaluate(&one)
		if err != nil || len(result.Ask) == 0 {
			continue
		}
		if found != nil && !f.commands[i].maybe {
			return Except{}, false
		}
		if found == nil {
			found = &f.commands[i]
		}
	}
	if found == nil || !found.alone() {
		return Except{}, false
	}
	except := Except{Workspace: f.workspace, Program: found.program.Text, Args: []string{}}
	for _, arg := range found.args {
		if strings.Contains(arg.word.Text, "*") {
			return Except{}, false // In an exception it would stand for more.
		}
		if !arg.derived {
			except.Args = append(except.Args, arg.word.Text)
		}
	}
	rule.Except = []Except{except}
	if engine, err = Compile([]Rule{rule.complete()}); err != nil {
		return Except{}, false
	}
	if result, err := engine.Evaluate(f); err != nil || len(result.Ask) > 0 {
		return Except{}, false
	}
	return except, true
}

// Join gives one exception for two commands. They are the same one, or both
// push a git branch and the branches differ only in the last part of a name with
// a slash: feature/a and feature/b join as feature/*.
func (e Except) Join(other Except) (Except, bool) {
	if e.Workspace != other.Workspace || e.Program != other.Program || len(e.Args) != len(other.Args) {
		return Except{}, false
	}
	push := e.Program == "git" && len(e.Args) > 0 && e.Args[0] == "push"
	joined := e
	joined.Args = slices.Clone(e.Args)
	for i, arg := range e.Args {
		if arg == other.Args[i] || fits(arg, other.Args[i]) {
			continue
		}
		folder, _ := path.Split(arg)
		if !push || folder == "" || strings.HasPrefix(folder, "/") || strings.HasPrefix(folder, "-") || strings.ContainsAny(folder, ":.~*") || !strings.HasPrefix(other.Args[i], folder) {
			return Except{}, false
		}
		joined.Args[i] = folder + "*"
	}
	return joined, true
}
