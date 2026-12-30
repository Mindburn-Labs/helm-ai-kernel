package shellscan

import (
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// This file holds what is known inside a shell script being read: the values
// its variables may hold, and what the words of a command become with them.
// The shell library expands the words, so quoting, splitting and "${x%.sh}"
// mean here what they mean to a shell.

// A value is text. Where part of it is not known, a mark stands in its place
// and goes wherever the value goes. The marks are private-use characters,
// which are taken out of every text read.
const (
	markUnknown = "\uE000" // set at run time
	markUnread  = "\uE001" // out of a file, the network, a decoder or the input
	markSeveral = "\uE002" // one of many names: a listing, a pattern, lines of input
	// ownTemp stands for the folder mktemp makes its files in: what is below
	// it was made for the run, and a script may delete it as its own.
	ownTemp = "/\uE003/\uE003"
)

var withoutMarks = strings.NewReplacer(markUnknown, "", markUnread, "", markSeveral, "")

// readable takes the marks and the name of ownTemp out of text from outside.
var readable = strings.NewReplacer(markUnknown, "?", markUnread, "?", markSeveral, "?", "\uE003", "?")

const (
	// maxValueBytes bounds one value: values built out of each other double
	// with every line.
	maxValueBytes = 64 << 10
	// maxAlternatives bounds the values one variable may hold at one point.
	maxAlternatives = 64
	maxElements     = 1000
)

// shellValue is one value a variable may hold.
type shellValue struct {
	words []string // one word, or the elements of a list
	list  bool
	// absent says that no line read sets the variable, or that a list may hold
	// more than its words: the environment or the caller decides.
	absent bool
}

func oneWord(text string) []shellValue { return []shellValue{{words: []string{text}}} }

func (v shellValue) equal(other shellValue) bool {
	return v.list == other.list && v.absent == other.absent && slices.Equal(v.words, other.words)
}

// variables is what the variables may hold at one point of a script. A saved
// one is shared and is copied before the next change.
type variables struct {
	values map[string][]shellValue
	shared bool
}

// shellState is where a script stands at one point: its variables and folder.
type shellState struct {
	vars       *variables
	cwd        string
	cwdUnknown bool
	elsewhere  []string
}

func (c *collector) save() shellState {
	state := shellState{cwd: c.cwd, cwdUnknown: c.cwdUnknown, elsewhere: c.elsewhere}
	if c.script != nil {
		c.script.vars.shared = true
		state.vars = c.script.vars
	}
	return state
}

// folders are the folders a relative path may start from here.
func (c *collector) folders() []string {
	return append([]string{c.cwd}, c.elsewhere...)
}

func (c *collector) restore(state shellState) {
	c.cwd, c.cwdUnknown, c.elsewhere = state.cwd, state.cwdUnknown, state.elsewhere
	if c.script != nil {
		c.script.vars = state.vars
	}
}

// merge leaves the script in any of the states: after a condition, what either
// side leaves behind may hold.
func (c *collector) merge(states ...shellState) { c.restore(c.join(states...)) }

// copyWork is what copying one variable costs. The copies are short-lived: a
// script is in a few states at a time.
const copyWork = 8

// join is the state in which any of the states may hold.
func (c *collector) join(states ...shellState) shellState {
	joined := states[len(states)-1]
	var kept []*variables
	for _, state := range states {
		joined.cwdUnknown = joined.cwdUnknown || state.cwdUnknown
		for _, dir := range append([]string{state.cwd}, state.elsewhere...) {
			if dir != joined.cwd && !slices.Contains(joined.elsewhere, dir) && len(joined.elsewhere) < maxAlternatives {
				joined.elsewhere = append(slices.Clip(joined.elsewhere), dir)
			}
		}
		if !slices.Contains(kept, state.vars) {
			kept = append(kept, state.vars)
		}
	}
	if len(kept) == 1 {
		return joined
	}
	merged := &variables{values: map[string][]shellValue{}}
	for _, vars := range kept {
		if !c.work.spend(copyWork * len(vars.values)) {
			return joined
		}
		for name := range vars.values {
			if _, done := merged.values[name]; done {
				continue
			}
			var values []shellValue
			for _, from := range kept {
				held, assigned := from.values[name]
				if !assigned {
					held = []shellValue{{absent: true}}
				}
				if len(values) == len(held) && len(held) > 0 && &values[0] == &held[0] {
					continue
				}
				if values == nil {
					values = held
					continue
				}
				values = joinValues(values, held)
			}
			merged.values[name] = values
		}
	}
	joined.vars = merged
	return joined
}

// joinValues adds the values of more that values does not hold. Past the
// bound, one unknown value stands for the rest.
func joinValues(values, more []shellValue) []shellValue {
	values = slices.Clip(values)
	for _, value := range more {
		if slices.ContainsFunc(values, value.equal) {
			continue
		}
		if len(values) >= maxAlternatives {
			return append(values[:maxAlternatives-1:maxAlternatives-1], shellValue{words: []string{markUnknown + markSeveral}})
		}
		values = append(values, value)
	}
	return values
}

// set gives a variable the values it may hold from here on.
func (c *collector) set(name string, values []shellValue) {
	size := 64
	if len(values) == 0 {
		values = oneWord(markUnknown)
	}
	for i, value := range values {
		length := 0
		for _, word := range value.words {
			length += len(word) + 16
		}
		if length > maxValueBytes || len(value.words) > maxElements {
			values[i], length = shellValue{words: []string{markUnknown}}, 0
		}
		size += length
	}
	s := c.script
	if s.vars.shared {
		size += copyWork * len(s.vars.values)
	}
	if !c.work.spend(size) {
		return
	}
	if s.vars.shared {
		s.vars = &variables{values: maps.Clone(s.vars.values)}
	}
	s.vars.values[name] = values
	delete(s.choice, name)
	if values[0].absent && len(values) == 1 && len(values[0].words) == 0 {
		delete(s.vars.values, name)
	}
}

// alternatives lists what a name may stand for now.
func (c *collector) alternatives(name string) []shellValue {
	s := c.script
	if values, ok := s.vars.values[name]; ok {
		return values
	}
	switch name {
	case "0":
		return oneWord(s.path)
	case "BASH_SOURCE":
		return []shellValue{{words: []string{s.source, s.path}, list: true}}
	case "HOME":
		if c.home != "" {
			return oneWord(c.home)
		}
	case "PWD":
		if c.cwd != "" && !c.cwdUnknown {
			return oneWord(c.cwd)
		}
	case "IFS":
		return []shellValue{{absent: true}}
	}
	if value, set := c.work.environ[name]; set {
		// The shell of the agent can have another value than the hook.
		return []shellValue{{absent: true}, {words: []string{readable.Replace(value)}}}
	}
	return []shellValue{{absent: true}}
}

// isPosition reports a positional parameter: $1, $@, $* or $#.
func isPosition(name string) bool {
	return name == "@" || name == "*" || name == "#" || name != "0" && name != "" && strings.Trim(name, "0123456789") == ""
}

// scriptEnviron answers the shell library with the values chosen now.
type scriptEnviron struct{ c *collector }

func (e scriptEnviron) Each(func(string, expand.Variable) bool) {}

// Set keeps what "${x:=word}" gives a variable.
func (e scriptEnviron) Set(name string, value expand.Variable) error {
	e.c.set(name, oneWord(value.Str))
	return nil
}

func (e scriptEnviron) Get(name string) expand.Variable {
	s := e.c.script
	text := func(value string) expand.Variable { return expand.Variable{Set: true, Kind: expand.String, Str: value} }
	chosen := func(name string) shellValue {
		values := e.c.alternatives(name)
		return values[min(s.choice[name], len(values)-1)]
	}
	missing := func() expand.Variable {
		if world, asked := s.choice[name+"?"]; name == "IFS" || asked && world == 0 {
			return expand.Variable{}
		}
		if s.temporary[name] { // set by mktemp on another path, or nowhere yet
			return text(ownTemp + name)
		}
		return text(markUnknown)
	}
	if isPosition(name) {
		args := chosen("@")
		switch index, err := strconv.Atoi(name); {
		case name == "#":
			return text(strconv.Itoa(len(args.words)))
		case err != nil:
			return expand.Variable{Set: true, Kind: expand.Indexed, List: args.words}
		case index <= len(args.words):
			return text(args.words[index-1])
		case args.absent:
			return missing()
		}
		return expand.Variable{}
	}
	if strings.Contains(name, " ") { // "HOME user", the folder of another user
		return text(markUnknown)
	}
	switch value := chosen(name); {
	case value.absent && len(value.words) == 0:
		return missing()
	case value.list:
		return expand.Variable{Set: true, Kind: expand.Indexed, List: value.words}
	default:
		return text(value.words[0])
	}
}

// eachWorld runs read once for every combination of the values the variables
// in node may hold, up to a bound that still visits every value once.
func (c *collector) eachWorld(node syntax.Node, read func()) {
	s := c.script
	var names []string
	counts := map[string]int{}
	syntax.Walk(node, func(inner syntax.Node) bool {
		param, ok := inner.(*syntax.ParamExp)
		if !ok || param.Param == nil {
			return true
		}
		name := param.Param.Value
		if isPosition(name) {
			name = "@"
		}
		values := c.alternatives(name)
		absent := slices.ContainsFunc(values, func(value shellValue) bool { return value.absent })
		// Nothing sets x here, so "${x:-word}" is the word. "${x:+word}" is
		// looked at both ways: the script holds what it would do with x.
		if key := param.Param.Value + "?"; absent && param.Exp != nil && counts[key] == 0 {
			switch param.Exp.Op {
			case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
				names, counts[key] = append(names, key), 1
			case syntax.AlternateUnset, syntax.AlternateUnsetOrNull:
				names, counts[key] = append(names, key), 2
			}
		}
		if _, chosen := s.choice[name]; !chosen && counts[name] == 0 && len(values) > 1 {
			names, counts[name] = append(names, name), len(values)
		}
		return true
	})
	worlds, widest := 1, 1
	for _, name := range names {
		worlds, widest = min(worlds*counts[name], maxAlternatives+1), max(widest, counts[name])
	}
	if len(names) == 0 {
		read()
		return
	}
	every := worlds <= maxAlternatives
	c.work.loose = c.work.loose || !every
	if !every {
		worlds = widest
	}
	before := c.save()
	var ends []shellState
	for world := range worlds {
		if c.work.spent() {
			break
		}
		c.restore(before)
		rest := world
		for _, name := range names {
			s.choice[name] = rest % counts[name]
			if every {
				rest /= counts[name]
			}
		}
		read()
		ends = append(ends, c.save())
	}
	for _, name := range names {
		delete(s.choice, name)
	}
	if len(ends) > 0 {
		c.merge(ends...)
	}
}

// shellConfig sets the library up to expand with the script's values. globbed
// is set when a field held an unquoted pattern, which is kept as written.
func (c *collector) shellConfig() (config *expand.Config, globbed *bool) {
	globbed = new(bool)
	return &expand.Config{
		Env: scriptEnviron{c},
		CmdSubst: func(w io.Writer, s *syntax.CmdSubst) error {
			_, err := io.WriteString(w, c.outputOf(s.Stmts))
			return err
		},
		ProcSubst: func(s *syntax.ProcSubst) (string, error) {
			// The word names a pipe, whose text is what the commands print.
			if strings.Contains(c.outputOf(s.Stmts), markUnread) {
				return markUnread, nil
			}
			return markUnknown, nil
		},
		ReadDir2: func(dir string) ([]fs.DirEntry, error) {
			if c.work.naming && c.work.spend(statementWork) {
				return os.ReadDir(dir)
			}
			*globbed = true
			return nil, nil
		},
		ExtGlob: true,
	}, globbed
}

// expandWord lists the arguments a word becomes.
func (c *collector) expandWord(word *syntax.Word) (args []wordTok) {
	written := resolveWord(word)
	unknown := wordTok{text: written.text, raw: written.text + markUnknown, dynamic: true, known: 0, glob: written.glob}
	defer func() {
		// The library panics on syntax it does not support.
		if recover() != nil {
			args = []wordTok{unknown}
		}
	}()
	if len(word.Parts) == 1 {
		if process, ok := word.Parts[0].(*syntax.ProcSubst); ok {
			unknown.pipe = c.outputOf(process.Stmts)
			unknown.unread = strings.Contains(unknown.pipe, markUnread)
			return []wordTok{unknown}
		}
	}
	c.work.loose = c.work.loose || c.work.naming && written.glob && strings.Contains(written.text, "**")
	config, globbed := c.shellConfig()
	for field, err := range expand.FieldsSeq(config, &syntax.Word{Parts: c.expandable(word.Parts)}) {
		if err != nil || len(field) > maxValueBytes || !c.work.spend(len(field)+64) {
			return []wordTok{unknown}
		}
		tok := tokenOf(field)
		tok.glob, tok.single = *globbed, written.single
		*globbed = false
		args = append(args, tok)
	}
	return args
}

// expandText is what a word becomes where the shell does not split it.
func (c *collector) expandText(word *syntax.Word, document bool) (text string) {
	defer func() {
		if recover() != nil {
			text = markUnknown
		}
	}()
	config, _ := c.shellConfig()
	expanded, read := "", expand.Literal
	if document {
		read = expand.Document
	}
	expanded, err := read(config, &syntax.Word{Parts: c.expandable(word.Parts)})
	if err != nil || len(expanded) > maxValueBytes && !document || !c.work.spend(len(expanded)+64) {
		return markUnknown
	}
	return expanded
}

// tokenOf reads a field that may hold marks.
func tokenOf(field string) wordTok {
	if !strings.ContainsAny(field, markUnknown+markUnread+markSeveral) {
		return wordTok{text: field}
	}
	tok := wordTok{text: withoutMarks.Replace(field), raw: field,
		several: strings.Contains(field, markSeveral), unread: strings.Contains(field, markUnread)}
	if first := strings.IndexAny(field, markUnknown+markUnread); first >= 0 {
		tok.dynamic, tok.known = true, len(withoutMarks.Replace(field[:first]))
	}
	return tok
}

// markedText is the text of a token with marks where it is not known, and
// where it is a pattern that stands for many names.
func (t wordTok) markedText() string {
	text := t.text
	switch {
	case t.raw != "":
		text = t.raw
	case t.dynamic:
		text = t.text[:t.known] + markUnknown + t.text[t.known:]
	}
	if t.glob && !t.several {
		text += markSeveral
	}
	return text
}

// expandable replaces the parts of a word whose value is not worked out.
func (c *collector) expandable(parts []syntax.WordPart) []syntax.WordPart {
	changed := slices.Clone(parts)
	for i, part := range parts {
		switch p := part.(type) {
		case *syntax.DblQuoted:
			changed[i] = &syntax.DblQuoted{Left: p.Left, Right: p.Right, Parts: c.expandable(p.Parts)}
		case *syntax.ParamExp:
			if marks := c.unexpanded(p); marks != "" {
				changed[i] = &syntax.SglQuoted{Value: marks}
			}
		}
	}
	return changed
}

// unexpanded returns the marks for an expansion that is not worked out: a
// length, or an element or slice of something not known.
func (c *collector) unexpanded(p *syntax.ParamExp) string {
	if p.Param == nil || p.Width || p.IsSet || p.Flags != nil || p.NestedParam != nil || len(p.Modifiers) > 0 || p.Names != 0 {
		return markUnknown
	}
	held := scriptEnviron{c}.Get(p.Param.Value)
	text := held.Str + strings.Join(held.List, "")
	marks := markUnknown
	for _, mark := range []string{markUnread, markSeveral} {
		if strings.Contains(text, mark) {
			marks += mark
		}
	}
	known := marks == markUnknown && !strings.Contains(text, markUnknown)
	whole := p.Param.Value == "@" || p.Param.Value == "*"
	if p.Index != nil {
		index, _ := p.Index.(*syntax.Word)
		if index == nil || index.Lit() == "" {
			return marks
		}
		whole = index.Lit() == "@" || index.Lit() == "*"
		if !whole && !isNumber(index.Lit()) {
			return marks
		}
	}
	switch {
	case p.Length, p.Excl && !known:
		return marks
	case p.Slice != nil: // a list is cut between its elements, known or not
		if !known && !whole || !c.isNumeric(p.Slice.Offset) || !c.isNumeric(p.Slice.Length) {
			return marks
		}
	}
	return ""
}

func isNumber(text string) bool { return text != "" && strings.Trim(text, "0123456789") == "" }

// isNumeric reports an arithmetic expression made of numbers and of variables
// that hold one.
func (c *collector) isNumeric(expr syntax.ArithmExpr) bool {
	numeric := true
	if expr == nil {
		return true
	}
	syntax.Walk(expr, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.ParamExp:
			numeric = numeric && n.Param != nil && n.Exp == nil && isNumber(scriptEnviron{c}.Get(n.Param.Value).Str)
			return false
		case *syntax.Lit:
			numeric = numeric && (isNumber(n.Value) || isNumber(scriptEnviron{c}.Get(n.Value).Str))
		case *syntax.CmdSubst:
			numeric = false
		}
		return true
	})
	return numeric
}

// assign keeps what a script sets a variable to.
func (c *collector) assign(n *syntax.Assign, local bool) {
	if n.Name == nil {
		return
	}
	s, name := c.script, n.Name.Value
	if local && len(s.locals) > 0 {
		if _, kept := s.locals[len(s.locals)-1][name]; !kept {
			s.locals[len(s.locals)-1][name] = c.alternatives(name)
		}
	}
	if n.Naked {
		if local {
			c.set(name, oneWord(""))
		}
		return
	}
	var values []shellValue
	keep := func(value shellValue) { values = joinValues(values, []shellValue{value}) }
	c.eachWorld(n, func() {
		held := c.alternatives(name)
		for _, before := range held {
			fresh := before.absent && len(before.words) == 0
			if fresh {
				before.words = []string{markUnknown}
			}
			switch {
			case n.Index != nil:
				// One element: the list as it was, with the element in it.
				value, at := markUnknown, len(before.words)
				if n.Value != nil {
					value = c.expandText(n.Value, false)
				}
				if word, ok := n.Index.(*syntax.Word); ok {
					if index, err := strconv.Atoi(word.Lit()); err == nil && index >= 0 && index < maxElements {
						at = index
					}
				}
				words := slices.Clone(before.words)
				if fresh {
					words, at = nil, min(at, maxElements)
				}
				for len(words) <= at {
					words = append(words, "")
				}
				words[at] = value
				keep(shellValue{words: words, list: true})
			case n.Array != nil:
				var words []string
				if n.Append {
					words = slices.Clone(before.words)
				}
				for _, element := range n.Array.Elems {
					if element.Value == nil {
						continue
					}
					for _, tok := range c.expandWord(element.Value) {
						words = append(words, tok.markedText())
					}
				}
				keep(shellValue{words: words, list: true})
			case n.Value != nil && n.Append:
				words := slices.Clone(before.words)
				if len(words) == 0 {
					words = []string{""}
				}
				words[0] += c.expandText(n.Value, false)
				keep(shellValue{words: words, list: before.list})
			case n.Value != nil:
				keep(shellValue{words: []string{c.expandText(n.Value, false)}})
			default:
				keep(shellValue{words: []string{""}})
			}
			if !n.Append && n.Index == nil {
				break
			}
		}
	})
	c.set(name, values)
}

// loopValues lists what a loop variable is set to: each word in turn, and for
// a pattern each file it matches now.
func (c *collector) loopValues(items []*syntax.Word) []shellValue {
	var values []shellValue
	for _, item := range items {
		c.eachWorld(item, func() {
			for _, tok := range c.expandWord(item) {
				text := tok.markedText()
				switch {
				case tok.glob:
					for _, name := range c.matchingFiles(item, text) {
						values = joinValues(values, oneWord(name+markSeveral))
					}
				case tok.dynamic && !tok.single && !strings.HasPrefix(text, ownTemp):
					values = joinValues(values, oneWord(text+markSeveral)) // a list the shell splits
				default:
					values = joinValues(values, oneWord(text))
				}
			}
		})
	}
	return values
}

// matchingFiles lists the files a pattern matches, or a name that is not
// known. A pattern that matches nothing stays as it is written.
func (c *collector) matchingFiles(item *syntax.Word, pattern string) []string {
	unknown := []string{strings.TrimRight(pattern[:strings.IndexAny(pattern+"*", "*?[")], markUnknown) + markUnknown}
	if c.cwd == "" || c.cwdUnknown || c.remote || strings.Contains(pattern, markUnknown) || strings.Contains(pattern, markUnread) || strings.HasPrefix(pattern, ownTemp) {
		return unknown
	}
	config, _ := c.shellConfig()
	config.ReadDir2 = func(dir string) ([]fs.DirEntry, error) {
		entries, err := os.ReadDir(dir)
		if !c.work.spend(64 * len(entries)) {
			return nil, fs.ErrInvalid
		}
		return entries, err
	}
	var files []string
	for field, err := range expand.FieldsSeq(config, &syntax.Word{Parts: c.expandable(item.Parts)}) {
		if err != nil || len(files) >= maxAlternatives {
			return unknown
		}
		files = append(files, field)
	}
	return files
}

var identifier = regexp.MustCompile(`[A-Za-z_]\w*`)

// outputOf is what the commands of a substitution print: the text when it can
// be worked out, else marks that say where it comes from.
func (c *collector) outputOf(stmts []*syntax.Stmt) string {
	if text, ok := c.knownOutput(stmts); ok {
		return text
	}
	unread, several, single := false, false, false
	entered := map[string]bool{}
	var read func(syntax.Node) bool
	read = func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Redirect:
			if n.Op == syntax.RdrIn && !strings.HasPrefix(resolveWord(n.Word).text, "/dev/") {
				unread = true
			}
		case *syntax.ParamExp:
			if n.Param != nil && !isPosition(n.Param.Value) {
				held := scriptEnviron{c}.Get(n.Param.Value)
				unread = unread || strings.Contains(held.Str+strings.Join(held.List, ""), markUnread)
				several = several || strings.Contains(held.Str, markSeveral)
			}
		case *syntax.CallExpr:
			var args []string
			for _, word := range n.Args {
				tok := resolveWord(word)
				args = append(args, tok.markedText())
			}
			for len(args) > 1 && slices.Contains([]string{"sudo", "command", "env", "builtin", "exec", "xargs"}, args[0]) {
				args = args[1:]
			}
			if len(args) == 0 {
				return true
			}
			name := path.Base(args[0])
			if called, ok := c.script.funcs[name]; ok && !entered[name] {
				entered[name] = true
				syntax.Walk(called.body, read)
			}
			unread = unread || printsUnreadText(name, args[1:]) || name == "cat" && len(args) == 1 && len(stmts) == 1 && stmts[0].Cmd == n && len(stmts[0].Redirs) == 0
			several = several || printsNames(name, args[1:])
			single = single || printsOneLine(name, args[1:])
		}
		return true
	}
	for _, stmt := range stmts {
		syntax.Walk(stmt, read)
	}
	marks := markUnknown
	if unread {
		marks = markUnread
	}
	if several && !single {
		marks += markSeveral
	}
	return marks
}

// textTools print the text of the files given to them. first is how many
// operands come before the files: the program of sed, the pattern of grep.
// values lists the options that take the next word.
var textTools = func() map[string]struct {
	first  int
	values string
} {
	tools := map[string]struct {
		first  int
		values string
	}{
		"cut": {0, "-d -f -c -b"}, "sort": {0, "-k -t -o -S -T"}, "paste": {0, "-d"},
		"awk": {1, "-F -v"}, "gawk": {1, "-F -v"}, "mawk": {1, "-F -v"}, "nawk": {1, "-F -v"},
		"jq": {1, "--indent"}, "yq": {1, "-o -p"}, "sed": {1, "-l"}, "perl": {1, ""},
		"grep": {1, "-m -A -B -C"}, "egrep": {1, "-m -A -B -C"}, "fgrep": {1, "-m -A -B -C"}, "rg": {1, "-m -A -B -C -g -t"},
	}
	for _, name := range strings.Fields("cat tac head tail uniq rev nl fold strings zcat bzcat xzcat gunzip gzip less more gpg") {
		tools[name] = struct {
			first  int
			values string
		}{}
	}
	return tools
}()

// printsUnreadText reports a command that prints what a file or the network
// holds, or what it decodes.
func printsUnreadText(name string, args []string) bool {
	starts := func(prefixes ...string) bool {
		return slices.ContainsFunc(args, func(arg string) bool {
			return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(arg, prefix) })
		})
	}
	switch name {
	case "curl", "wget", "nc", "ncat", "http", "https", "fetch", "aria2c":
		return true
	case "base64", "xxd", "openssl":
		toks := make([]wordTok, len(args))
		for i, arg := range args {
			toks[i] = wordTok{text: arg}
		}
		return isDecoderCall(name, toks)
	case "dd":
		return starts("if=")
	case "tar":
		return starts("-O", "-xO", "-xzO", "--to-stdout")
	case "unzip":
		return starts("-p")
	case "git":
		return len(args) > 1 && (args[0] == "show" || args[0] == "cat-file") && slices.ContainsFunc(args[1:], func(arg string) bool { return strings.Contains(arg, ":") })
	}
	tool, ok := textTools[name]
	if !ok {
		return false
	}
	files := -tool.first
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case slices.Contains(strings.Fields(tool.values), arg):
			i++
		case arg == "--arg" || arg == "--argjson":
			i += 2
		case tool.first > 0 && name != "jq" && name != "yq" && (arg == "-e" || arg == "-f"):
			files, i = max(files, 0), i+1 // the program is the value of the option
		case strings.HasPrefix(arg, "--regexp=") || strings.HasPrefix(arg, "--expression="):
			files = max(files, 0)
		case strings.HasPrefix(arg, "-"), isNumber(arg), strings.HasPrefix(arg, "/dev/"):
		default:
			files++
		}
	}
	return files > 0
}

// printsNames reports a command that lists files.
func printsNames(name string, args []string) bool {
	switch name {
	case "ls", "find", "fd", "fdfind", "locate", "compgen":
		return true
	case "git":
		return len(args) > 0 && (args[0] == "ls-files" || slices.Contains(args, "--name-only"))
	case "grep", "rg", "egrep":
		return slices.ContainsFunc(args, func(arg string) bool {
			return arg == "--files" || arg == "--files-with-matches" || strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "l")
		})
	}
	return false
}

// printsOneLine reports a filter that leaves one line of a list.
func printsOneLine(name string, args []string) bool {
	return (name == "head" || name == "tail") &&
		(slices.Contains(args, "-1") || slices.Contains(args, "-n1") || slices.Contains(args, "-n") && slices.Contains(args, "1"))
}

// knownOutput works out the substitutions scripts use to find their folder or
// a program: dirname, basename, pwd, "cd X && pwd", readlink, "command -v X",
// mktemp, and an echo of text.
func (c *collector) knownOutput(stmts []*syntax.Stmt) (string, bool) {
	if len(stmts) != 1 {
		return "", false
	}
	call, isCall := stmts[0].Cmd.(*syntax.CallExpr)
	if chain, ok := stmts[0].Cmd.(*syntax.BinaryCmd); ok && chain.Op == syntax.AndStmt {
		x, moves := chain.X.Cmd.(*syntax.CallExpr)
		y, prints := chain.Y.Cmd.(*syntax.CallExpr)
		if !moves || !prints {
			return "", false
		}
		from, to := c.fields(x), c.fields(y)
		if len(from) < 2 || from[0] != "cd" || len(to) == 0 || to[0] != "pwd" {
			return "", false
		}
		return c.normalizedPath(from[len(from)-1]), true
	}
	if !isCall {
		return "", false
	}
	words := c.fields(call)
	if len(words) == 0 {
		return "", false
	}
	if words[0] == "cat" && len(words) == 1 && len(stmts[0].Redirs) == 1 {
		switch input := stmts[0].Redirs[0]; input.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			return c.expandText(input.Hdoc, true), true
		case syntax.WordHdoc:
			return c.expandText(input.Word, false), true
		}
	}
	operand := ""
	for _, word := range words[1:] {
		if !strings.HasPrefix(word, "-") {
			operand = word
			break
		}
	}
	switch words[0] {
	case "mktemp":
		return ownTemp + strconv.Itoa(int(call.Pos().Offset())), true
	case "dirname":
		if strings.Contains(operand, markUnknown) || strings.Contains(operand, markUnread) {
			return markUnknown, true
		}
		return path.Dir(operand), operand != ""
	case "basename":
		suffix := ""
		if len(words) == 3 {
			suffix = words[2]
		}
		return strings.TrimSuffix(path.Base(operand), suffix), operand != ""
	case "pwd":
		return c.cwd, c.cwd != "" && !c.cwdUnknown
	case "realpath", "readlink":
		return c.normalizedPath(operand), operand != "" && (words[0] == "realpath" || slices.Contains(words, "-f"))
	case "which":
		return operand, operand != ""
	case "command", "type":
		if len(words) == 3 && (words[1] == "-v" || words[1] == "-p" || words[1] == "-P") {
			return words[2], true
		}
	case "git":
		if strings.Join(words[1:], " ") == "rev-parse --show-toplevel" {
			root := c.repositoryRoot()
			return root, root != ""
		}
	case "echo":
		if len(words) > 1 && (words[1] == "-n" || words[1] == "-e") {
			words = words[1:]
		}
		return strings.Join(words[1:], " "), true
	case "printf":
		if len(words) > 1 && words[1] != "-v" {
			text, _, err := expand.Format(nil, words[1], append([]string{}, words[2:]...))
			return text, err == nil
		}
	}
	return "", false
}

// fields expands the words of a call to text with marks.
func (c *collector) fields(call *syntax.CallExpr) []string {
	var fields []string
	for _, word := range call.Args {
		for _, tok := range c.expandWord(word) {
			fields = append(fields, tok.markedText())
		}
	}
	return fields
}

// repositoryRoot is the nearest directory at or above the working one that
// holds ".git".
func (c *collector) repositoryRoot() string {
	if c.cwd == "" || c.cwdUnknown || !path.IsAbs(c.cwd) {
		return ""
	}
	for dir := c.cwd; ; dir = path.Dir(dir) {
		if _, err := c.work.stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		if dir == path.Dir(dir) {
			return ""
		}
	}
}
