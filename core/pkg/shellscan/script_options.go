package shellscan

import (
	"path"
	"slices"
	"strings"
)

// This file reads the commands of a script past what is not known of them. A
// typed command goes to a decision at the first word that cannot be resolved. A
// script would then be refused for nearly every variable, so there the known
// words are read on, and the reading that deletes is the one that counts.

// rereadable names the commands whose rules stop at a word they cannot resolve
// and judge no other command of their own.
var rereadable = names("aws dd docker git kubectl mysql podman psql terraform tofu")

// matchDestructive looks for a delete in a command, and in a script also in the
// other readings of one whose words or options are not all known.
func (c *collector) matchDestructive(cmd Command, args []wordTok, via string, depth int) {
	if _, again := rereadable[cmd.Name]; !again || c.script == nil || c.trusted {
		c.matchDelete(cmd, args, via, depth)
		return
	}
	decided, seen := c.decideFlag, len(c.seen)
	c.decideFlag = false
	c.matchDelete(cmd, args, via, depth)
	if c.decideFlag {
		for _, reading := range readings(args) {
			if len(c.seen) > seen {
				break
			}
			c.matchDelete(cmd, reading, via, depth)
		}
	}
	c.decideFlag = c.decideFlag || decided
}

// readings are the ways to read a command line with words that are not known:
// each such word taken as text, and the command beginning at each word that may
// be the value of the option before it or the first word that is none.
func readings(args []wordTok) [][]wordTok {
	known := make([]wordTok, len(args))
	for i, tok := range args {
		known[i] = tok
		if tok.dynamic || tok.glob {
			known[i] = wordTok{text: tok.markedText()}
		}
	}
	found := [][]wordTok{known}
	option := func(i int) bool {
		return strings.HasPrefix(known[i].text, "-") || args[i].dynamic && !args[i].single && args[i].known == 0
	}
	for i := 1; i < len(args) && len(found) < maxAlternatives; i++ {
		if option(i) {
			continue
		}
		if i == 1 {
			break
		}
		found = append(found, slices.Concat(known[:1], known[i:]))
		if !option(i - 1) {
			break
		}
	}
	return found
}

// judgeBehindFlag judges, in a script, the command behind an option of a
// wrapper that is not known: the first word that is no option, or the one after
// it when that is the option's value.
func (c *collector) judgeBehindFlag(rest []wordTok, via string, depth int) {
	if c.script == nil {
		return
	}
	first := slices.IndexFunc(rest, func(tok wordTok) bool { return !strings.HasPrefix(tok.text, "-") })
	if first < 0 {
		return
	}
	c.classifyTokens(rest[first:], via, depth+1)
	if next := first + 1; next+1 < len(rest) && !strings.HasPrefix(rest[next].text, "-") {
		c.classifyTokens(rest[next:], via, depth+1)
	}
}

// databaseOptions says for each client which short option gives a statement and
// which take a value, so that joined ones (psql -tAc) can be told apart.
var databaseOptions = map[string]struct {
	statement byte
	values    string
}{
	"psql":  {'c', "dfhLopPRTUvF"},
	"mysql": {'e', "DhPSup"},
}

// databaseStatement is the statement joined short options give a client, or
// that stands after them.
func databaseStatement(name string, args []wordTok, i int) (string, bool) {
	options := databaseOptions[name]
	cluster, short := strings.CutPrefix(args[i].text, "-")
	if !short || strings.HasPrefix(cluster, "-") {
		return "", false
	}
	for j := 0; j < len(cluster); j++ {
		switch {
		case cluster[j] == options.statement && j+1 < len(cluster):
			return cluster[j+1:], true
		case cluster[j] == options.statement:
			if i+1 < len(args) {
				return args[i+1].markedText(), true
			}
			return "", false
		case strings.IndexByte(options.values, cluster[j]) >= 0:
			return "", false
		}
	}
	return "", false
}

// judgeQueryInput reads the statements a script gives a database client on
// standard input: text of the script, or a file that is there.
func (c *collector) judgeQueryInput(client string) {
	text := ""
	switch s := c.script; {
	case s.fed != nil:
		text = *s.fed
	case s.input != "" && (path.IsAbs(s.input) || !c.cwdUnknown):
		content, _ := c.work.readScript(c.normalizedPath(s.input), maxScriptBytes)
		text = string(content)
	}
	if sqlStatementDeletes.MatchString(text) {
		c.destroy(client + " runs statements that drop or delete data")
	}
}

// judgeGitCommand judges the command that git runs itself in the subcommand
// sub: for each submodule, for each commit or for each step of a search.
func (c *collector) judgeGitCommand(sub string, args []wordTok, depth int) {
	run := func(words []wordTok) {
		if len(words) == 0 {
			return
		}
		via := "git " + sub
		if len(words) > 1 {
			c.scoped(func() { c.classifyTokens(words, via, depth+1) })
			return
		}
		if c.script != nil {
			c.scoped(func() { c.classifyRunText(via, words[0].markedText(), via, depth) })
			return
		}
		if words[0].dynamic {
			c.decide(via + " with a command that cannot be resolved statically (fail-closed)")
			return
		}
		c.scoped(func() { c.classifyString(words[0].text, via, depth+1) })
	}
	switch sub {
	case "submodule":
		at := slices.IndexFunc(args, func(tok wordTok) bool { return tok.text == "foreach" })
		if at < 0 {
			return
		}
		rest := args[at+1:]
		for len(rest) > 0 && !rest[0].dynamic && strings.HasPrefix(rest[0].text, "-") {
			rest = rest[1:]
		}
		run(rest)
	case "bisect":
		if len(args) > 1 && args[0].text == "run" {
			run(args[1:])
		}
	case "rebase":
		for i, tok := range args {
			value, joined := strings.CutPrefix(tok.markedText(), "--exec=")
			if !joined {
				value, joined = strings.CutPrefix(tok.markedText(), "-x")
			}
			switch {
			case (tok.text == "--exec" || tok.text == "-x") && i+1 < len(args):
				run(args[i+1 : i+2])
			case joined && value != "":
				run([]wordTok{tokenOf(value)})
			}
		}
	}
}

// inputFile is the file a statement of a script reads as standard input, when
// its name is known.
func inputFile(tok wordTok) string {
	if tok.dynamic || tok.glob || tok.text == "" {
		return ""
	}
	return path.Clean(tok.text)
}
