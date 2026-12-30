package shellscan

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file decides the commands that delete data no local file shows: what
// GitHub hosts and the named volumes of a container engine. Options are read
// with the option tables of egress.go, so a value that spells a command
// (--title "gh repo delete") is never taken for one. An option missing from a
// table never hides a delete: of its possible readings, the one that deletes
// is chosen.

// computedWord stands for text computed at run time in a token list. No
// argument can hold a NUL byte, so it cannot be confused with a literal.
const computedWord = "\x00"

func isComputed(token string) bool {
	return strings.Contains(token, computedWord)
}

// commandTokens renders arguments for an option table. A word computed at run
// time keeps the text before its first computed part, so one that is computed
// from its first character on is computedWord alone and may be an option. A
// word that starts with other text cannot be one, unless the shell splits an
// unquoted value: that case is not seen.
func commandTokens(args []wordTok) []string {
	tokens := make([]string, 0, len(args))
	for _, tok := range args {
		switch {
		case tok.dynamic:
			tokens = append(tokens, tok.text[:tok.known]+computedWord)
		case tok.glob:
			tokens = append(tokens, tok.text+computedWord)
		default:
			tokens = append(tokens, tok.text)
		}
	}
	return tokens
}

// commandLine is one command's arguments as its option table reads them.
type commandLine struct {
	operands []string          // subcommands and arguments, in order
	options  map[string]string // the last value given for each option
	// commands are the words that may be the subcommand: the first operand,
	// and more when an option the table does not know may take it as its value.
	commands []string
	// unknownFirst is true when such an option comes before the subcommand.
	unknownFirst bool
	// unresolved is true when a word computed at run time may be an option, or
	// is the value of a switch.
	unresolved bool
}

func readCommandLine(spec cliSpec, tokens []string) commandLine {
	line := commandLine{options: map[string]string{}}
	current := ""    // the token being read
	unknown := false // the option just read is not in the table and may take the next word
	settled := false // no later operand can be the subcommand
	walkCLI(spec, tokens, cliVisitor{
		token: func(token string) { current = token },
		option: func(name string, _ optRole, value string) {
			if _, isSwitch := spec.optional[name]; isSwitch && isComputed(value) {
				line.unresolved = true
			}
			if unknown && spec.pflag && (name == "help" || name == "dry-run") {
				value = "false" // it may be the unknown option's value
			}
			line.options[name] = value
			unknown = false
		},
		operand: func(token string) {
			line.operands = append(line.operands, token)
			line.unresolved = line.unresolved || token == computedWord
			if !settled {
				line.commands = append(line.commands, token)
			}
			settled = settled || !unknown
			unknown = false
		},
		invalid: func(reason string) { // the reason names the option
			if isComputed(reason) {
				line.unresolved = true
				if !settled {
					line.commands = append(line.commands, computedWord)
				}
			}
			line.unknownFirst = line.unknownFirst || !settled
			unknown = !strings.Contains(current, "=")
		},
	})
	if spec.pflag && line.unknownFirst {
		// The unknown option may take another option as its value, and that
		// one's value is then a word of its own: any word may be the subcommand.
		line.commands = append(line.commands, tokens...)
	}
	return line
}

// command returns the subcommand. Of several candidates, one that deletes is
// chosen, then one computed at run time.
func (l commandLine) command(deletes func(word string) bool) string {
	computed := func(word string) bool { return isComputed(word) && !strings.HasPrefix(word, "-") }
	for _, chosen := range []func(string) bool{deletes, computed} {
		if index := slices.IndexFunc(l.commands, chosen); index >= 0 {
			return l.commands[index]
		}
	}
	if len(l.commands) == 0 {
		return ""
	}
	return l.commands[0]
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

// ghSpec holds the options of "gh api" and of the gh delete commands.
var ghSpec = cliSpec{
	short: map[byte]string{
		'R': "repo", 'a': "app", 'c': "codespace", 'e': "env", 'o': "org", 'r': "ref", 'u': "user",
		'F': "field", 'H': "header", 'X': "method", 'f': "raw-field", 'p': "preview", 'q': "jq", 't': "template",
		'h': "help", 'i': "include", 'y': "yes",
	},
	value: names(`
		repo app codespace days env format id org owner ref repo-owner user
		cache field header hostname input jq method preview raw-field template`),
	optional: names(`
		help yes all force cleanup-tag succeed-on-no-caches
		accept-cascading-deletion-of-private-forks
		allow-escape-sequences include paginate silent slurp verbose`),
	equals: true,
	pflag:  true,
}

// ghDeleteGroups are the gh commands that hold a delete command for data or
// access on GitHub, and the ones on the way to them. "gh alias delete" and
// "gh extension remove" change this machine only.
var ghDeleteGroups = map[string]bool{
	"cache": true, "codespace": true, "cs": true, "gist": true, "gpg-key": true, "label": true,
	"project": true, "release": true, "run": true, "secret": true, "ssh-key": true, "variable": true,
	"repo": true, "repo autolink": true, "repo deploy-key": true,
	"issue": true, "issue artifact": true,
	"event": true, "event subscription": true,
}

var ghDeleteActions = names("delete delete-asset field-delete item-delete remove")

// ghCommandWords returns the positions of the first command words, as gh
// finds them: before a subcommand is known, every option but help and version
// takes the next word unless its value is attached, a switch too. In
// "gh --yes octo/app repo delete" the command words are "repo" and "delete".
func ghCommandWords(tokens []string) []int {
	var words []int
	for i := 0; i < len(tokens) && len(words) < 3; i++ {
		token := tokens[i]
		switch {
		case token == "--":
			return words
		case token == "": // gh skips an empty word
		case !strings.HasPrefix(token, "-"):
			words = append(words, i)
		case strings.Contains(token, "="), token == "--help", token == "--version",
			len(token) > 2 && !strings.HasPrefix(token, "--"):
		case isComputed(token):
			words = append(words, i)
		default:
			i++
		}
	}
	return words
}

func (c *collector) matchGH(args []wordTok) {
	tokens := commandTokens(args)
	words := ghCommandWords(tokens)
	path := ""
	for depth, index := range words {
		word := tokens[index]
		if isComputed(word) {
			c.decide(strings.TrimSpace("gh "+path) + " with a dynamic subcommand (fail-closed)")
			return
		}
		_, deletes := ghDeleteActions[word]
		syncs := path == "repo" && word == "sync"
		if deletes = deletes && depth > 0; deletes || syncs || depth == 0 && word == "api" {
			rest := slices.Clone(args)
			for _, used := range slices.Backward(words[:depth+1]) {
				rest = slices.Delete(rest, used, used+1)
			}
			line := readCommandLine(ghSpec, commandTokens(rest))
			switch {
			case line.inert():
			case deletes:
				c.destroy("gh " + path + " " + word)
			case syncs:
				if line.switchedOn("force") {
					c.destroy("gh repo sync with --force overwrites a branch")
				}
			default:
				c.matchGHAPI(line, rest)
			}
			return
		}
		path = strings.TrimSpace(path + " " + word)
		if !ghDeleteGroups[path] {
			return
		}
	}
}

// forcedRef is the field of an update of a branch that forces it.
var forcedRef = regexp.MustCompile(`^(?:-[Ff]=?|--(?:raw-)?field=)?force=true$`)

func (c *collector) matchGHAPI(line commandLine, args []wordTok) {
	// -X=DELETE is DELETE, and gh sends the method in upper case.
	method := strings.ToUpper(strings.TrimPrefix(line.options["method"], "="))
	switch {
	case method == "DELETE":
		c.destroy("gh api with method DELETE")
	case method == "PATCH" && slices.ContainsFunc(line.operands, func(word string) bool { return strings.Contains(word, "/git/refs/") }) &&
		slices.ContainsFunc(commandTokens(args), func(word string) bool { return forcedRef.MatchString(word) }):
		c.destroy("gh api moves a branch with force=true, which is a forced push")
	case isComputed(method):
		c.decide("gh api with a method that cannot be resolved statically (fail-closed)")
	case line.unresolved && !onlyEndpointComputed(args):
		c.decide(ghComputedArgument)
	case line.unresolved:
		c.quotedEndpoint = true
	}
}

const ghComputedArgument = "gh api with an argument that cannot be resolved statically and may be -X DELETE (fail-closed)"

// recordNameReference notes a "declare -n", which can make "$name" stand for a
// whole list. An option computed at run time may be one.
func (c *collector) recordNameReference(args []wordTok) {
	c.nameReference = c.nameReference || slices.ContainsFunc(args, func(tok wordTok) bool {
		return tok.dynamic || strings.HasPrefix(tok.text, "-") && strings.Contains(tok.text, "n")
	})
}

// onlyEndpointComputed reports that the arguments of "gh api" hold one operand
// and that it is a quoted word. Such a word is the endpoint: if it held an
// option, gh would refuse the command for want of an endpoint.
func onlyEndpointComputed(args []wordTok) bool {
	args = slices.Clone(args)
	for i, arg := range args {
		if arg.dynamic && arg.single && arg.known == 0 {
			args[i] = wordTok{text: "endpoint"}
		}
	}
	line := readCommandLine(ghSpec, commandTokens(args))
	return len(line.operands) == 1 && !line.unresolved
}

// volumeDeletes lists, for a command of a container engine, the subcommands
// that delete named volumes, with the switch that makes them do so. An empty
// switch means always. Without its switch, "compose down" removes only
// containers and networks, and "system prune" keeps the volumes.
var volumeDeletes = map[string]map[string]string{
	"compose": {"down": "volumes"},
	"volume":  {"rm": "", "remove": "", "prune": ""},
	"system":  {"prune": "volumes", "reset": ""},
	"machine": {"rm": "", "reset": ""}, // podman: the virtual machine holds the volumes
	"kube":    {"down": "force"},       // podman
}

// composeSpec holds the options of docker compose and its down command, and of
// the docker-compose program.
var composeSpec = cliSpec{
	short: map[byte]string{
		'D': "debug", 'H': "host", 'c': "context", 'f': "file", 'l': "log-level", 'p': "project-name",
		't': "timeout", 'h': "help", 'v': "volumes",
	},
	value: names(`
		ansi config context env-file file host insecure-registry log-level
		parallel profile progress project-directory project-name rmi timeout
		tlscacert tlscert tlskey workdir`),
	optional: names(`
		all-resources compatibility debug dry-run help no-ansi remove-orphans
		skip-hostname-check tls tlsverify verbose version volumes`),
	equals: true,
	pflag:  true,
}

// podmanComposeSpec is composeSpec as podman-compose reads it. Its parser never
// takes an option for the value of another, accepts any unambiguous start of an
// option's name, and lets --rmi stand alone, which Compose refuses.
var podmanComposeSpec = func() cliSpec {
	spec := composeSpec
	spec.value, spec.optional = maps.Clone(spec.value), withRoles(names("rmi"), spec.optional)
	delete(spec.value, "rmi")
	spec.words = map[string]string{
		"--v": "volumes", "--vo": "volumes", "--vol": "volumes",
		"--volu": "volumes", "--volum": "volumes", "--volume": "volumes",
	}
	spec.pflag = false
	return spec
}()

// engineSpec holds the options of the other commands in volumeDeletes.
var engineSpec = cliSpec{
	short:    map[byte]string{'a': "all", 'f': "force", 'h': "help", 't': "time"},
	value:    names("filter time"),
	optional: names("all build dry-run external force help volumes"),
	equals:   true,
	pflag:    true,
}

// matchVolumes decides the subcommands of group that delete named volumes.
func (c *collector) matchVolumes(name, group string, args []wordTok) {
	spec := engineSpec
	switch {
	case name == "podman-compose":
		spec = podmanComposeSpec
	case name == "podman compose":
		// Podman runs podman-compose or docker-compose: read for either.
		spec = podmanComposeSpec
		spec.pflag = true
	case group == "compose":
		spec = composeSpec
	}
	line := readCommandLine(spec, commandTokens(args))
	command := line.command(func(word string) bool {
		_, deletes := volumeDeletes[group][word]
		return deletes
	})
	needed, deletes := volumeDeletes[group][command]
	switch {
	case isComputed(command):
		c.decide(name + " with a dynamic subcommand (fail-closed)")
	case !deletes || line.inert():
	case needed == "":
		c.destroy(name + " " + command)
	case line.switchedOn(needed):
		c.destroy(name + " " + command + " --" + needed)
	case line.unresolved:
		c.decide(name + " " + command + " with unresolvable flags (fail-closed)")
	}
}

// podmanSpec holds podman's global options, hidden ones included.
var podmanSpec = cliSpec{
	short: map[byte]string{'D': "debug", 'H': "host", 'c': "connection", 'h': "help", 'r': "remote", 'v': "version"},
	value: names(`
		cdi-spec-dir cgroup-manager config connection conmon context cpu-profile
		default-mounts-file events-backend hooks-dir host identity imagestore
		log-level max-workers memory-profile module namespace network-backend
		network-cmd-path network-config-dir out pull-option registries-conf root
		runroot runtime runtime-flag ssh storage-driver storage-opt tls-ca
		tls-cert tls-details tls-key tmpdir url volumepath`),
	optional:    names("debug help noout remote syslog trace transient-store version"),
	equals:      true,
	pflag:       true,
	operandsEnd: 1,
}

// podmanSubcommand is firstSubcommand for podman. The value of a global
// option may be computed: it cannot change which word is the subcommand.
func podmanSubcommand(args []wordTok) (sub string, index int, dynamic, found bool) {
	line := readCommandLine(podmanSpec, commandTokens(args))
	if line.unknownFirst || len(line.operands) > 0 && isComputed(line.operands[0]) {
		return "", -1, true, false
	}
	if len(line.operands) == 0 {
		return "", -1, false, false
	}
	// Reading stops at the subcommand, so each word from there on is one operand.
	return line.operands[0], len(args) - len(line.operands), false, true
}
