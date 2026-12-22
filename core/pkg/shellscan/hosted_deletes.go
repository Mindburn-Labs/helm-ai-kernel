package shellscan

import (
	"slices"
	"strconv"
	"strings"
)

// This file decides the commands that delete data no local file shows: what
// GitHub hosts and the named volumes of a container engine. Options are read
// with the option tables of egress.go, so a value that spells a command
// (--title "gh repo delete") is never taken for one.

// computedWord stands for text computed at run time in a token list. No
// argument can hold a NUL byte, so it cannot be confused with a literal.
const computedWord = "\x00"

// commandLine is one command's arguments as its option table reads them.
type commandLine struct {
	operands []string          // subcommands and arguments, in order
	options  map[string]string // the last value given for each option
	// unresolved is true when a word computed at run time may be an option, or
	// is the value of a switch.
	unresolved bool
}

func readCommandLine(spec cliSpec, args []wordTok) commandLine {
	tokens := make([]string, 0, len(args))
	for _, tok := range args {
		switch {
		case tok.mayBeOption():
			tokens = append(tokens, computedWord)
		case tok.dynamic || tok.glob:
			tokens = append(tokens, tok.text+computedWord)
		default:
			tokens = append(tokens, tok.text)
		}
	}
	line := commandLine{options: map[string]string{}}
	walkCLI(spec, tokens, cliVisitor{
		option: func(name string, _ optRole, value string) {
			line.options[name] = value
			if _, isSwitch := spec.optional[name]; isSwitch && isComputed(value) {
				line.unresolved = true
			}
		},
		operand: func(token string) {
			line.operands = append(line.operands, token)
			line.unresolved = line.unresolved || token == computedWord
		},
		invalid: func(string) {}, // The command refuses an option it does not know.
	})
	return line
}

func isComputed(token string) bool {
	return strings.Contains(token, computedWord)
}

// word returns the operand at index, or "" when there is none.
func (l commandLine) word(index int) string {
	if index >= len(l.operands) {
		return ""
	}
	return l.operands[index]
}

// switchedOn reports a switch that is given alone or with a true value.
func (l commandLine) switchedOn(name string) bool {
	value, given := l.options[name]
	on, err := strconv.ParseBool(value)
	return given && (value == "" || err == nil && on)
}

// inert reports a command line that certainly deletes nothing: it asks for
// help or for a dry run, and no computed word can take that back.
func (l commandLine) inert() bool {
	return !l.unresolved && (l.switchedOn("help") || l.switchedOn("dry-run"))
}

// ghSpec holds the value options of "gh api" and of the gh delete commands.
// gh reads an option before a subcommand as it does after it.
var ghSpec = cliSpec{
	short: map[byte]string{
		'R': "repo", 'a': "app", 'c': "codespace", 'e': "env", 'o': "org", 'r': "ref", 'u': "user",
		'F': "field", 'H': "header", 'X': "method", 'f': "raw-field", 'p': "preview", 'q': "jq", 't': "template",
		'h': "help", 'i': "include",
	},
	value: names(`
		repo app codespace days env format id org owner ref repo-owner user
		cache field header hostname input jq method preview raw-field template`),
	optional: names("help"),
	equals:   true,
}

// ghDeleteGroups are the gh commands with a delete command for data or access
// that GitHub hosts. "gh alias delete" and "gh extension remove" are local.
var ghDeleteGroups = names(`
	cache codespace cs gist gpg-key issue label project release repo run
	secret ssh-key variable`)

var ghDeleteActions = names("delete delete-asset field-delete item-delete remove")

func (c *collector) matchGH(args []wordTok) {
	line := readCommandLine(ghSpec, args)
	group, action := line.word(0), line.word(1)
	if isComputed(group) {
		c.decide("gh with a dynamic subcommand (fail-closed)")
		return
	}
	if line.inert() {
		return
	}
	if group == "api" {
		// -X=DELETE is DELETE, and gh sends the method in upper case.
		method := strings.ToUpper(strings.TrimPrefix(line.options["method"], "="))
		switch {
		case method == "DELETE":
			c.recordDestructiveEffect()
			c.decide("gh api with method DELETE")
		case line.unresolved || isComputed(method):
			c.decide("gh api with a method that cannot be resolved statically (fail-closed)")
		}
		return
	}
	if _, deletes := ghDeleteGroups[group]; !deletes {
		return
	}
	if isComputed(action) {
		c.decide("gh " + group + " with a dynamic subcommand (fail-closed)")
		return
	}
	if _, deletes := ghDeleteActions[action]; deletes {
		c.recordDestructiveEffect()
		c.decide("gh " + group + " " + action)
	}
}

// composeSpec holds the options of docker compose, before the subcommand and
// of its down command, and those of the older docker-compose program.
var composeSpec = cliSpec{
	short: map[byte]string{
		'H': "host", 'c': "context", 'f': "file", 'p': "project-name", 't': "timeout",
		'h': "help", 'v': "volumes",
	},
	value: names(`
		ansi context env-file file host log-level parallel profile progress
		project-directory project-name rmi timeout tlscacert tlscert tlskey`),
	optional: names("dry-run help volumes"),
	equals:   true,
}

// matchCompose decides "down --volumes", which deletes the named volumes of
// the project. Without it, down removes only containers and networks.
func (c *collector) matchCompose(name string, args []wordTok) {
	line := readCommandLine(composeSpec, args)
	switch command := line.word(0); {
	case isComputed(command):
		c.decide(name + " with a dynamic subcommand (fail-closed)")
	case command != "down" || line.inert():
	case line.switchedOn("volumes"):
		c.recordDestructiveEffect()
		c.decide(name + " down --volumes")
	case line.unresolved:
		c.decide(name + " down with unresolvable flags (fail-closed)")
	}
}

// engineSpec holds the options of the volume and system commands of docker
// and podman.
var engineSpec = cliSpec{
	short:    map[byte]string{'a': "all", 'f': "force", 'h': "help"},
	value:    names("filter"),
	optional: names("all force help volumes"),
	equals:   true,
}

// matchEngineVolumes decides the "volume" and "system" commands that delete
// volumes. "system prune" keeps them unless --volumes is given.
func (c *collector) matchEngineVolumes(name, group string, args []wordTok) {
	line := readCommandLine(engineSpec, args)
	command := line.word(0)
	name += " " + group
	deletes := group == "volume" && slices.Contains([]string{"rm", "remove", "prune"}, command) ||
		group == "system" && command == "reset"
	switch {
	case isComputed(command):
		c.decide(name + " with a dynamic subcommand (fail-closed)")
	case line.inert():
	case deletes:
		c.recordDestructiveEffect()
		c.decide(name + " " + command)
	case group != "system" || command != "prune":
	case line.switchedOn("volumes"):
		c.recordDestructiveEffect()
		c.decide(name + " prune --volumes")
	case line.unresolved:
		c.decide(name + " prune with unresolvable flags (fail-closed)")
	}
}
