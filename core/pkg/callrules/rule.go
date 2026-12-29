// Package callrules holds a person's own rules about what a coding agent may
// call, as the pre-tool hook reads them.
//
// A rule is data, not code: which calls it is about, and what happens to them.
// A model or a person may draft one; what it means is what Meaning says of the
// checked structure, never what the draft says of itself. The structure
// compiles to CEL, the one policy language of the Kernel.
package callrules

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The kinds of a rule. When several rules are about one call, never wins over
// ask, and ask over allow.
const (
	// Never: the call does not run.
	Never = "never"
	// Ask: the call does not run until a person says yes to this exact call.
	Ask = "ask"
	// Allow: what the policy profile refuses for want of permission runs. It
	// widens rights. It opens no secret and none of the Kernel's own files, and
	// it lifts nothing that the hook could not read in full.
	Allow = "allow"
)

// Rule is one rule of a person.
type Rule struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Words is what the person wrote. It is kept for the person and decides
	// nothing.
	Words string `json:"words"`
	// Any holds the calls the rule is about: one matching entry is enough.
	Any []Match `json:"any"`
	// Except holds the commands that an ask rule does not ask about.
	Except []Except `json:"except"`
}

// Match describes calls. Every condition that is given must hold; an empty one
// says nothing. Program, ArgsAll and ArgsAny are about one and the same command
// of the call, also when it stands inside sh -c, env, sudo or a pipeline.
//
// Patterns are exact text in which * stands for any run of characters. A
// subcommand of git is compared with what git does, so that git stash push is
// no push; the branches a push updates count as arguments of it, and so does
// an option under its other name. A file without a leading / or ~ is meant
// wherever it stands. A path covers what stands below it; one that ends in /.
// is the folder as a whole, so ~/. is about rm -rf ~ and not about a file in it.
//
// A never or ask rule also covers a call in which a part that decides is
// computed at run time, such as git push origin $BRANCH for a rule about main.
//
// An allow rule covers only what is written out, letter by letter. It covers a
// command when the program is written without a directory, hosts and paths then
// name everything the call reaches and touches, not one of it, and a file
// without a leading / or ~ is one in the workspace. The call has the right when
// each of its commands is covered. Further arguments do not keep a rule from
// covering a command.
type Match struct {
	Tool       string   `json:"tool"`       // the client's tool name: Bash, WebFetch, mcp__github__*
	Workspaces []string `json:"workspaces"` // one of these directories, or below it
	Program    string   `json:"program"`    // the command's name without its directory: git
	ArgsAll    []string `json:"args_all"`   // each is an argument of the command
	ArgsAny    []string `json:"args_any"`   // at least one is an argument of the command
	Hosts      []string `json:"hosts"`      // one of these is a destination: example.com, *.example.com
	Paths      []string `json:"paths"`      // one of these is a file the call reads or writes
}

// Limits keep a rule readable for the person who turns it on.
const (
	MaxRules    = 200
	MaxMatches  = 24
	maxExcepts  = 16
	maxPatterns = 16
	maxText     = 256
	maxWords    = 600
)

var (
	ruleIDPattern   = regexp.MustCompile(`^rule_[0-9a-f]{16}$`)
	programPattern  = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)
	hostPattern     = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$|^\[?[0-9a-f:.]+\]?$`)
	toolNamePattern = regexp.MustCompile(`^[A-Za-z0-9_*.-]{1,128}$`)
)

// Validate refuses a rule that is not complete and closed, and one that is
// about every call.
func (r Rule) Validate() error {
	if !ruleIDPattern.MatchString(r.ID) {
		return errors.New("a rule needs an id of the form rule_ and 16 hex digits")
	}
	if !slices.Contains([]string{Never, Ask, Allow}, r.Kind) {
		return fmt.Errorf("%q is not a kind of rule: never, ask or allow", r.Kind)
	}
	if err := checkText("words", r.Words, maxWords); err != nil {
		return err
	}
	if len(r.Any) == 0 || len(r.Any) > MaxMatches {
		return fmt.Errorf("a rule is about 1 to %d kinds of call, not %d", MaxMatches, len(r.Any))
	}
	for i, match := range r.Any {
		if err := match.validate(r.Kind); err != nil {
			return fmt.Errorf("part %d: %w", i+1, err)
		}
	}
	if len(r.Except) > maxExcepts || len(r.Except) > 0 && r.Kind != Ask {
		return fmt.Errorf("an ask rule has at most %d exceptions, another rule has none", maxExcepts)
	}
	for i, except := range r.Except {
		if err := except.validate(); err != nil {
			return fmt.Errorf("exception %d: %w", i+1, err)
		}
	}
	return nil
}

func (m Match) validate(kind string) error {
	if m.Tool != "" && !toolNamePattern.MatchString(m.Tool) {
		return fmt.Errorf("%q is not a tool name", m.Tool)
	}
	if m.Program != "" && !programPattern.MatchString(m.Program) {
		return fmt.Errorf("%q is not a program name", m.Program)
	}
	if m.Program == "" && len(m.ArgsAll)+len(m.ArgsAny) > 0 {
		return errors.New("arguments need the program they belong to")
	}
	for _, host := range m.Hosts {
		if !hostPattern.MatchString(host) {
			return fmt.Errorf("%q is not a host name", host)
		}
	}
	for name, list := range map[string][]string{"workspaces": m.Workspaces, "args_all": m.ArgsAll, "args_any": m.ArgsAny, "hosts": m.Hosts, "paths": m.Paths} {
		if len(list) > maxPatterns {
			return fmt.Errorf("%s holds %d entries, at most %d", name, len(list), maxPatterns)
		}
		for _, text := range list {
			if text == "" {
				return fmt.Errorf("%s holds an empty entry", name)
			}
			if err := checkText(name, text, maxText); err != nil {
				return err
			}
			if strings.Trim(text, "*./") == "" && name != "workspaces" {
				return fmt.Errorf("%s: %q matches everything", name, text)
			}
		}
	}
	if (m.Tool == "" || strings.Trim(m.Tool, "*") == "") && m.Program == "" && len(m.Hosts) == 0 && len(m.Paths) == 0 {
		return errors.New("it is about every call; name a tool, a program, a host or a file")
	}
	if kind == Allow && slices.ContainsFunc(m.Paths, isWhole) {
		return errors.New("an allow rule names the files, not a folder as a whole")
	}
	if kind == Allow && m.Program == "" && len(m.Hosts) == 0 {
		return errors.New("an allow rule names a program or a host")
	}
	return nil
}

// checkText refuses text that a page or a terminal would show as something
// else than it is.
func checkText(name, text string, limit int) error {
	if len(text) > limit {
		return fmt.Errorf("%s is longer than %d bytes", name, limit)
	}
	if !utf8.ValidString(text) {
		return fmt.Errorf("%s is not valid UTF-8", name)
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && r != '\u200d' {
			return fmt.Errorf("%s holds a hidden character (%U)", name, r)
		}
	}
	return nil
}

// Part is a piece of a rule's meaning. Code marks text taken from the rule as
// it stands.
type Part struct {
	Text string `json:"text"`
	Code bool   `json:"code"`
}

// Meaning says in plain English what the rule does. It is made from the
// structure alone, so it is what the person agrees to.
func (r Rule) Meaning() []Part {
	parts := []Part{{Text: map[string]string{Never: "Never ", Ask: "Ask before ", Allow: "Let agents "}[r.Kind]}}
	groups, last := alike(r.Any), ""
	for i, group := range groups {
		if i > 0 {
			word := " or "
			if r.Kind == Allow {
				word = " and "
			}
			if i < len(groups)-1 && group.verb() == groups[i-1].verb() {
				word = " "
			}
			mark := ","
			if len(groups) > 2 {
				mark = ";" // The groups have commas of their own.
			}
			parts = append(parts, Part{Text: mark + word})
		}
		verb := group.verb()
		parts = append(parts, group.meaning(r.Kind, verb != last)...)
		last = verb
	}
	for i, except := range r.Except {
		word := ", but not before "
		if i > 0 {
			word = " or "
		}
		parts = append(append(parts, Part{Text: word}), except.meaning()...)
	}
	return append(parts, Part{Text: "."})
}

// sameWay is a match with the names of all programs, or tools, that the rule
// says the same about.
type sameWay struct {
	Match
	names []string
}

// alike puts such matches together, in their order. The rule means the same.
func alike(matches []Match) []sameWay {
	var groups []sameWay
	for _, m := range matches {
		name, rest := m.Program, m
		if rest.Program = ""; name == "" {
			name, rest.Tool = m.Tool, ""
		}
		way := sameWay{Match: m, names: []string{name}}
		i := slices.IndexFunc(groups, func(g sameWay) bool {
			other := g.Match
			if other.Program = ""; m.Program == "" {
				other.Tool = ""
			}
			return name != "" && g.verb() == way.verb() && other.equal(rest)
		})
		if i < 0 {
			groups = append(groups, way)
		} else if !slices.Contains(groups[i].names, name) {
			groups[i].names = append(groups[i].names, name)
		}
	}
	return groups
}

func (m Match) equal(other Match) bool {
	return m.Tool == other.Tool && m.Program == other.Program && slices.Equal(m.Workspaces, other.Workspaces) && slices.Equal(m.ArgsAll, other.ArgsAll) &&
		slices.Equal(m.ArgsAny, other.ArgsAny) && slices.Equal(m.Hosts, other.Hosts) && slices.Equal(m.Paths, other.Paths)
}

func (m Match) verb() string {
	switch {
	case m.Program != "":
		return "run"
	case m.Tool != "":
		return "use"
	case len(m.Hosts) > 0:
		return "reach"
	}
	return "touch"
}

// Sentence is Meaning as one line of text, with what is taken from the rule in
// backquotes.
func (r Rule) Sentence() string {
	var text strings.Builder
	for _, part := range r.Meaning() {
		if part.Code {
			text.WriteString("`" + part.Text + "`")
		} else {
			text.WriteString(part.Text)
		}
	}
	return text.String()
}

func (m sameWay) meaning(kind string, withVerb bool) []Part {
	only := ""
	if kind == Allow {
		only = "only "
	}
	var parts []Part
	say := func(text string) { parts = append(parts, Part{Text: text}) }
	list := func(items []string, word string) {
		for i, item := range items {
			switch {
			case i == 0:
			case i == len(items)-1:
				say(" " + word + " ")
			default:
				say(", ")
			}
			parts = append(parts, Part{Text: item, Code: true})
		}
	}
	listPaths := func() {
		var below []string
		for _, name := range m.Paths {
			if !isWhole(name) {
				below = append(below, name)
			}
		}
		list(below, "or")
		more := len(below) > 0
		for _, name := range m.Paths {
			if folder, ok := strings.CutSuffix(name, "/."); ok {
				if more {
					say(" or ")
				}
				more = true
				parts = append(parts, Part{Text: folder, Code: true}, Part{Text: " as a whole"})
			}
		}
	}
	verb := m.verb()
	if withVerb {
		if kind == Ask {
			say(map[string]string{"run": "running ", "use": "using ", "reach": "reaching ", "touch": "touching "}[verb])
		} else {
			say(verb + " ")
		}
	}
	switch verb {
	case "run":
		list(m.names, "or")
		if len(m.ArgsAll) > 0 {
			say(" with ")
			list(m.ArgsAll, "and")
		}
		if len(m.ArgsAny) > 0 {
			if len(m.ArgsAll) > 0 {
				say(" and with ")
			} else {
				say(" with ")
			}
			list(m.ArgsAny, "or")
		}
	case "use":
		list(m.names, "or")
	case "reach":
		list(m.Hosts, "or")
	default:
		listPaths()
	}
	if len(m.Hosts) > 0 && (m.Program != "" || m.Tool != "") {
		say(" to reach " + only)
		list(m.Hosts, "or")
	}
	if len(m.Paths) > 0 && (m.Program != "" || m.Tool != "" || len(m.Hosts) > 0) {
		say(" on " + only)
		listPaths()
	}
	if m.Program != "" && m.Tool != "" {
		say(" through ")
		list([]string{m.Tool}, "or")
	}
	if len(m.Workspaces) > 0 {
		say(" in " + only)
		list(m.Workspaces, "or")
	}
	return parts
}
