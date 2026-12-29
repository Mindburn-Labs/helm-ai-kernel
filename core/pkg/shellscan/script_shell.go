package shellscan

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// This file reads a shell script the way a shell would run it, as far as the
// text says: line by line, both sides of a condition, a loop once, and a
// function each time it is called, with the arguments it is given. Every
// command met is judged by the rules of a typed command.

type scriptContext struct {
	path   string // $0
	source string // the file being read, which "source" changes
	vars   *variables
	// choice is the value looked at now of each variable that may hold several.
	choice map[string]int
	// locals keeps, for each function being read, what its local variables
	// held before.
	locals []map[string][]shellValue

	funcs    map[string]shellFunction
	declared []string // the names of funcs, in order
	called   map[string]bool
	running  []functionCall
	aliases  map[string]string
	traps    []string // what a trap runs, read last
	// temporary names the variables that only mktemp gives a value.
	temporary map[string]bool
	// exported names the variables the scripts it runs are given.
	exported map[string]bool
	looping  int // how many loop conditions are being read
	// fed is the text on standard input of what is being read, when it stands
	// in the script itself.
	fed *string
	// input is the file that is there instead, when its name is known.
	input string
	// kept names the folders of ownTemp something else was moved into.
	kept     map[string]bool
	sourcing []string
	dirs     []shellState // pushd
	before   shellState   // the folder "cd -" goes back to
	unparsed bool
	// line is where in the file being read the statement being read stands, and
	// nested counts the texts inside that file it is in, whose own lines are
	// not the file's.
	line, nested int
	// changed names the file whose loading ended the trust in the script.
	changed string
}

type shellFunction struct {
	body   *syntax.Stmt
	source string
}

type functionCall struct {
	name string
	args []string
}

// maxSameFunction bounds a function that calls itself with other arguments;
// past it, the arguments are not known.
const maxSameFunction = 4

// otherShellExpansions are the parameter expansions only zsh, "${(%):-%x}",
// and ksh, "${.sh.file}", read. Activation scripts written for several shells
// hold both, and each stands for a value, so a plain variable replaces it.
var otherShellExpansions = regexp.MustCompile(`\$\{\([^)\n]*\)[^{}\n]*\}|\$\{\.[\w.]+\}`)

// parseScript reads a script as bash, then as zsh.
func parseScript(content string) (*syntax.File, error) {
	file, err := syntax.NewParser().Parse(strings.NewReader(content), "")
	if err == nil {
		return file, nil
	}
	for _, variant := range []syntax.LangVariant{syntax.LangBash, syntax.LangZsh} {
		read := content
		if variant == syntax.LangBash {
			read = otherShellExpansions.ReplaceAllLiteralString(content, "${_}")
		}
		if other, otherErr := syntax.NewParser(syntax.Variant(variant)).Parse(strings.NewReader(read), ""); otherErr == nil {
			return other, nil
		}
	}
	return nil, err
}

func newScriptContext(file string, args []wordTok, given map[string][]shellValue) *scriptContext {
	s := &scriptContext{
		path: file, source: file, vars: &variables{values: map[string][]shellValue{}}, choice: map[string]int{},
		funcs: map[string]shellFunction{}, called: map[string]bool{}, aliases: map[string]string{},
		temporary: map[string]bool{}, exported: map[string]bool{}, kept: map[string]bool{},
	}
	maps.Copy(s.vars.values, given)
	for name := range given {
		s.exported[name] = true // the shell hands on what it was given
	}
	s.vars.values["@"] = []shellValue{{words: markedTexts(args), list: true}}
	return s
}

func markedTexts(args []wordTok) []string {
	texts := make([]string, len(args))
	for i, arg := range args {
		texts[i] = arg.markedText()
	}
	return texts
}

// readShell reads the text of a script into c, which has a scriptContext.
func (c *collector) readShell(content, via string, depth int) {
	if nestsTooDeep(content) {
		c.work.loose = true
		c.note(tooDeep)
		return
	}
	// "**" goes down through folders in zsh, and in bash with this option.
	c.work.loose = c.work.loose || c.work.naming && strings.Contains(content, "globstar")
	c.work.exportsAll = c.work.exportsAll || c.work.naming && exportsLater.MatchString(content)
	file, err := parseScript(content)
	if err != nil {
		c.script.unparsed = true
		return
	}
	c.noteTemporaries(file)
	c.classifyStatements(file.Stmts, via, depth)
}

// noteTemporaries finds the variables that only mktemp gives a value.
func (c *collector) noteTemporaries(file *syntax.File) {
	other := map[string]bool{}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			switch {
			case n.Name == nil || n.Naked || n.Value == nil && n.Array == nil:
			case n.Value != nil && isMktemp(n.Value) && !n.Append:
				c.script.temporary[n.Name.Value] = true
			case n.Value == nil || len(n.Value.Parts) > 0:
				other[n.Name.Value] = true
			}
		case *syntax.WordIter:
			other[n.Name.Value] = true
		case *syntax.CallExpr:
			if len(n.Args) > 1 {
				switch resolveCommandWord(n.Args[0]).text {
				case "eval", "read", "mapfile", "readarray", "printf", "getopts":
					for _, arg := range n.Args[1:] {
						for _, name := range identifier.FindAllString(resolveWord(arg).text, -1) {
							other[name] = true
						}
					}
				}
			}
		}
		return true
	})
	for name := range other {
		delete(c.script.temporary, name)
	}
}

// isMktemp reports a value that is exactly "$(mktemp ...)".
func isMktemp(value *syntax.Word) bool {
	call := onlySubstitution(value)
	return call != nil && len(call.Args) > 0 && resolveCommandWord(call.Args[0]).text == "mktemp"
}

// onlySubstitution returns the one command of a word that is one command
// substitution.
func onlySubstitution(word *syntax.Word) *syntax.CallExpr {
	if len(word.Parts) != 1 {
		return nil
	}
	part := word.Parts[0]
	if quoted, ok := part.(*syntax.DblQuoted); ok && len(quoted.Parts) == 1 {
		part = quoted.Parts[0]
	}
	substitution, ok := part.(*syntax.CmdSubst)
	if !ok || len(substitution.Stmts) != 1 {
		return nil
	}
	call, _ := substitution.Stmts[0].Cmd.(*syntax.CallExpr)
	return call
}

// isRepositoryRootCall reports "$(git rev-parse --show-toplevel)".
func isRepositoryRootCall(word *syntax.Word) bool {
	call := onlySubstitution(word)
	if call == nil {
		return false
	}
	words := make([]string, len(call.Args))
	for i, arg := range call.Args {
		words[i] = resolveWord(arg).text
	}
	return strings.Join(words, " ") == "git rev-parse --show-toplevel"
}

// finishShell reads what runs after the last line, or may run at any time:
// the functions no line calls, with arguments that are not known, and traps.
func (c *collector) finishShell(via string, depth int) {
	s := c.script
	loose := c.work.loose
	for i := 0; i < len(s.declared); i++ {
		if name := s.declared[i]; !s.called[name] {
			c.enterFunction(name, []shellValue{{words: []string{markUnknown}, list: true, absent: true}}, via, depth)
		}
	}
	c.work.loose = loose // Nothing calls these functions.
	for i := 0; i < len(s.traps); i++ {
		c.classifyString(s.traps[i], joinVia(via, "trap"), depth+1)
	}
}

// visitScript reads the parts of a script that decide what runs with which
// values. It reports whether it has read all of node.
func (c *collector) visitScript(node syntax.Node, walk func(syntax.Node), via string, depth int) bool {
	all := func(stmts []*syntax.Stmt) {
		for _, stmt := range stmts {
			walk(stmt)
		}
	}
	either := func(stmts []*syntax.Stmt) { // they run, or they do not
		before := c.save()
		all(stmts)
		c.merge(before, c.save())
	}
	if c.work.spent() {
		return true
	}
	switch n := node.(type) {
	case *syntax.BinaryCmd:
		switch n.Op {
		case syntax.AndStmt:
			stopped := c.save()
			c.walkAnd(n, walk, &stopped, new(bool))
			c.merge(stopped, c.save())
			return true
		case syntax.OrStmt:
			walk(n.X)
			either([]*syntax.Stmt{n.Y})
			return true
		}
	case *syntax.IfClause:
		all(n.Cond)
		before := c.save()
		all(n.Then)
		then := c.save()
		c.restore(before)
		if n.Else != nil {
			if len(n.Else.Cond) > 0 {
				walk(n.Else)
			} else {
				all(n.Else.Then)
			}
		}
		c.merge(then, c.save())
		return true
	case *syntax.CaseClause:
		walk(n.Word)
		before := c.save()
		end := before
		for _, item := range n.Items {
			c.restore(before)
			all(item.Stmts)
			end = c.join(end, c.save())
		}
		c.restore(end)
		return true
	case *syntax.ForClause:
		if words, ok := n.Loop.(*syntax.WordIter); ok {
			for _, item := range words.Items {
				walk(item)
			}
			values := []shellValue{}
			if words.InPos.IsValid() {
				values = c.loopValues(words.Items)
			} else {
				for _, arg := range c.alternatives("@")[0].words {
					values = joinValues(values, oneWord(arg))
				}
			}
			c.set(words.Name.Value, values)
		} else if n.Loop != nil {
			walk(n.Loop)
		}
		either(n.Do)
		return true
	case *syntax.WhileClause:
		// What a loop reads is one line of many. Its arguments are read again
		// for each it may drop.
		passes := 1 + min(len(c.alternatives("@")[0].words), 8)
		for range passes {
			args := c.alternatives("@")
			c.script.looping++
			all(n.Cond)
			c.script.looping--
			either(n.Do)
			if len(c.alternatives("@")) == len(args) {
				break
			}
		}
		return true
	case *syntax.FuncDecl:
		if n.Body == nil {
			return true
		}
		names := n.Names
		if n.Name != nil {
			names = []*syntax.Lit{n.Name}
		}
		if len(names) == 0 { // zsh runs a function without a name at once
			walk(n.Body)
		}
		for _, name := range names {
			if _, known := c.script.funcs[name.Value]; !known {
				c.script.declared = append(c.script.declared, name.Value)
			}
			c.script.funcs[name.Value] = shellFunction{body: n.Body, source: c.script.source}
			c.script.called[name.Value] = false
		}
		return true
	case *syntax.DeclClause:
		local := n.Variant.Value != "export" && n.Variant.Value != "readonly"
		gives := givesVariables(n)
		for _, arg := range n.Args {
			c.nameAssigned(arg, gives)
			if gives && arg.Naked && arg.Name != nil {
				c.nameExported(arg.Name.Value)
			}
			c.assign(arg, local)
			c.walkValues(arg, walk)
			if !local && arg.Name != nil {
				c.script.exported[arg.Name.Value] = true
				c.judgeExported(arg.Name.Value, via, depth)
			}
		}
		return true
	case *syntax.CallExpr:
		if len(n.Args) == 0 {
			return false
		}
		c.classifyScriptCall(n, via, depth)
		for _, assign := range n.Assigns {
			c.walkValues(assign, walk)
		}
		for _, arg := range n.Args {
			walk(arg)
		}
		return true
	}
	return false
}

// walkValues reads the substitutions in the value of an assignment.
func (c *collector) walkValues(n *syntax.Assign, walk func(syntax.Node)) {
	if n.Value != nil {
		walk(n.Value)
	}
	if n.Array != nil {
		walk(n.Array)
	}
}

// walkAnd reads "a && b && c". Each command runs where the one before it left
// the script; stopped becomes the state it may be in when one of them fails.
func (c *collector) walkAnd(n *syntax.BinaryCmd, walk func(syntax.Node), stopped *shellState, begun *bool) {
	for _, side := range []*syntax.Stmt{n.X, n.Y} {
		if side == n.Y {
			if *begun {
				*stopped = c.join(*stopped, c.save())
			} else {
				*stopped, *begun = c.save(), true
			}
		}
		if inner, ok := side.Cmd.(*syntax.BinaryCmd); ok && inner.Op == syntax.AndStmt && len(side.Redirs) == 0 && !side.Negated && !side.Background {
			c.walkAnd(inner, walk, stopped, begun)
		} else {
			walk(side)
		}
	}
}

// classifyScriptCall is classifyCall inside a script file.
func (c *collector) classifyScriptCall(call *syntax.CallExpr, via string, depth int) {
	c.eachWorld(call, func() {
		var args []wordTok
		for _, word := range call.Args {
			words := c.expandWord(word)
			if len(words) == 1 && words[0].dynamic {
				words[0].written = writtenWord(word, c.scriptValue)
			}
			args = append(args, words...)
		}
		// "X=1 command" sets X for the command alone.
		before := map[string][]shellValue{}
		for _, assign := range call.Assigns {
			if assign.Name != nil {
				before[assign.Name.Value] = c.alternatives(assign.Name.Value)
				c.nameAssigned(assign, len(args) > 0)
				c.assign(assign, false)
				c.script.exported[assign.Name.Value] = true
				c.judgeExported(assign.Name.Value, via, depth)
			}
		}
		if len(args) > 0 {
			c.classifyTokens(args, via, depth)
		}
		for name, values := range before {
			c.set(name, values)
			delete(c.script.exported, name)
		}
	})
}

// callFunction reads the body of a function or alias the script calls.
func (c *collector) callFunction(args []wordTok, via string, depth int) bool {
	s, name := c.script, args[0].text
	if args[0].dynamic {
		return false
	}
	if value, ok := s.aliases[name]; ok && !strings.Contains(via, "alias "+name) {
		c.classifyString(value+" "+strings.Join(markedTexts(args[1:]), " "), joinVia(via, "alias "+name), depth+1)
		return true
	}
	if _, ok := s.funcs[name]; !ok {
		return false
	}
	if len(via) < maxViaBytes { // of a long chain of calls the beginning is enough
		via = joinVia(via, name)
	}
	c.enterFunction(name, []shellValue{{words: markedTexts(args[1:]), list: true}}, via, depth)
	return true
}

func (c *collector) enterFunction(name string, args []shellValue, via string, depth int) {
	s := c.script
	called, call := s.funcs[name], functionCall{name: name, args: args[0].words}
	s.called[name] = true
	same := 0
	for _, running := range s.running {
		if running.name != name {
			continue
		}
		if slices.Equal(running.args, call.args) {
			return // it calls itself as it was called
		}
		same++
	}
	if same >= maxSameFunction {
		args = []shellValue{{words: []string{markUnknown}, list: true, absent: true}}
		if call.args = args[0].words; same > maxSameFunction {
			return
		}
	}
	before, source, line := c.alternatives("@"), s.source, s.line
	s.source, s.running = called.source, append(s.running, call)
	s.locals = append(s.locals, map[string][]shellValue{})
	c.set("@", args)
	c.classifyStatements([]*syntax.Stmt{called.body}, via, depth)
	c.set("@", before)
	for name, values := range s.locals[len(s.locals)-1] {
		c.set(name, values)
	}
	s.source, s.line, s.running, s.locals = source, line, s.running[:len(s.running)-1], s.locals[:len(s.locals)-1]
}

// withArguments reads text as the shell run by "sh -c text name args" does.
func (c *collector) withArguments(args []wordTok, read func()) {
	before := c.alternatives("@")
	c.set("@", []shellValue{{words: markedTexts(args[min(1, len(args)):]), list: true}})
	read()
	c.set("@", before)
}

// runsUnread reports text to be run in which a command comes out of a file,
// the network, a decoder or the input. starts lists what a command may follow.
func runsUnread(text, starts string) bool {
	commandStart := true
	for _, r := range text {
		switch {
		case string(r) == markUnread && commandStart:
			return true
		case strings.ContainsRune(starts, r):
			commandStart = true
		case r != ' ' && r != '\t':
			commandStart = false
		}
	}
	return false
}

// classifyRunText reads text that a command of a script runs as a shell.
func (c *collector) classifyRunText(name, text, via string, depth int) {
	if runsUnread(text, "\n;&|({") {
		c.runsUnreadText(name + " runs text it reads from a file, the network or its input")
		return
	}
	c.classifyString(text, via, depth+1)
}

// readsArray matches the options with which read fills an array.
var readsArray = regexp.MustCompile(`^-[a-zA-Z]*[aA]$`)

// classifyBuiltin follows the builtins that change what a script knows.
func (c *collector) classifyBuiltin(name string, args []wordTok) {
	s := c.script
	unread := markUnread
	if s.looping > 0 {
		unread += markSeveral
	}
	forget := func(tok wordTok, text string) {
		if !tok.dynamic && !strings.HasPrefix(tok.text, "-") && tok.text != "" {
			c.set(tok.text, oneWord(text))
		}
	}
	switch name {
	case "set": // "set -- a b" replaces the arguments
		if at := slices.IndexFunc(args, func(tok wordTok) bool { return tok.text == "--" && !tok.dynamic }); at > 0 {
			c.set("@", []shellValue{{words: markedTexts(args[at+1:]), list: true}})
		}
	case "shift":
		count, known := 1, true
		if len(args) > 1 {
			parsed, err := strconv.Atoi(args[1].text)
			count, known = parsed, err == nil && !args[1].dynamic
		}
		var left []shellValue
		for _, held := range c.alternatives("@") {
			switch {
			case held.absent:
				left = joinValues(left, []shellValue{held})
			case known && count >= 0 && count <= len(held.words):
				left = joinValues(left, []shellValue{{words: held.words[count:], list: true}})
			case known:
				left = joinValues(left, []shellValue{held}) // too few: nothing is dropped
			default:
				for i := range held.words {
					left = joinValues(left, []shellValue{{words: held.words[i:], list: true}})
				}
			}
		}
		if len(left) > 0 {
			c.set("@", left)
		}
	case "unset":
		for _, tok := range args[1:] {
			forget(tok, "")
			if len(args) > 2 && args[1].text == "-f" {
				delete(s.funcs, tok.text)
			}
		}
	case "read", "mapfile", "readarray":
		// These give a list of names, as "read -a" does.
		if s.looping == 0 && (name != "read" || slices.ContainsFunc(args[1:], func(tok wordTok) bool { return readsArray.MatchString(tok.text) })) {
			unread += markSeveral
		}
		for _, tok := range args[1:] {
			forget(tok, unread)
		}
		if name == "read" {
			c.set("REPLY", oneWord(unread))
		}
	case "getopts":
		if len(args) > 2 {
			forget(args[2], markUnknown)
		}
	case "printf":
		if len(args) > 3 && args[1].text == "-v" {
			text, _, err := expand.Format(nil, args[3].markedText(), markedTexts(args[4:]))
			if err != nil {
				text = markUnknown
			}
			forget(args[2], text)
		}
	case "alias":
		for _, tok := range args[1:] {
			if alias, value, ok := strings.Cut(tok.markedText(), "="); ok {
				s.aliases[alias] = value
			}
		}
	}
}

// changeScriptDirectory follows cd inside a script. A folder that is not
// there leaves the shell where it was, so both are kept in mind.
func (c *collector) changeScriptDirectory(name string, args []wordTok) {
	s, here := c.script, shellState{cwd: c.cwd, cwdUnknown: c.cwdUnknown, elsewhere: c.elsewhere}
	back := s.before
	s.before = here
	switch {
	case name == "popd" && len(s.dirs) > 0:
		back = s.dirs[len(s.dirs)-1]
		s.dirs = s.dirs[:len(s.dirs)-1]
		c.cwd, c.cwdUnknown, c.elsewhere = back.cwd, back.cwdUnknown, back.elsewhere
		return
	case name == "popd":
		c.cwdUnknown = true
		return
	case name == "cd" && len(args) == 1 && args[0].text == "-" && !args[0].dynamic && back.cwd != "":
		c.cwd, c.cwdUnknown, c.elsewhere = back.cwd, back.cwdUnknown, back.elsewhere
		return
	case name == "pushd":
		s.dirs = append(s.dirs, here)
	}
	c.changeDirectory(args)
	c.elsewhere = nil
	if c.cwdUnknown || here.cwdUnknown || len(args) == 0 {
		return
	}
	isDir := func(dir string) bool {
		info, err := c.work.stat(dir)
		return err == nil && info.IsDir()
	}
	if target := args[len(args)-1].text; !path.IsAbs(target) {
		for _, dir := range here.elsewhere {
			if dir = path.Join(dir, target); isDir(dir) {
				c.elsewhere = append(c.elsewhere, dir)
			}
		}
	}
	if !inOwnTemp(c.cwd) && !isDir(c.cwd) {
		c.elsewhere = append(append(c.elsewhere, here.cwd), here.elsewhere...)
	}
}

// removesOwnTemp reports an rm of nothing but what mktemp made for the script.
func (c *collector) removesOwnTemp(name string, args []wordTok) bool {
	if name == "mv" || name == "ln" {
		// What is moved or linked into a temporary folder is not the script's own.
		target := c.normalizedPath(args[len(args)-1].markedText())
		if len(args) > 2 && args[1].text == "-t" {
			target = c.normalizedPath(args[2].markedText())
		}
		for _, tok := range args[1:] {
			if inOwnTemp(target) && !strings.HasPrefix(tok.text, "-") && !inOwnTemp(c.normalizedPath(tok.markedText())) {
				c.script.kept[ownFolder(target)] = true
			}
		}
	}
	if name != "rm" {
		return false
	}
	operands := 0
	for _, tok := range args[1:] {
		text := tok.markedText()
		if strings.HasPrefix(text, "-") {
			continue
		}
		operands++
		target := c.normalizedPath(text)
		if text != "" && (!inOwnTemp(target) || c.script.kept[ownFolder(target)] || len(c.elsewhere) > 0 && !path.IsAbs(text) ||
			strings.ContainsAny(strings.ReplaceAll(text, markUnknown+markSeveral, ""), markUnknown+markUnread)) {
			return false
		}
	}
	return operands > 0
}

func inOwnTemp(file string) bool { return strings.HasPrefix(file, ownTemp) && file != ownTemp }

// ownFolder is the part of a path mktemp made.
func ownFolder(file string) string {
	name, _, _ := strings.Cut(strings.TrimPrefix(file, ownTemp), "/")
	return name
}

// classifyUnknownCommand judges a command whose program is not known from its
// arguments.
func (c *collector) classifyUnknownCommand(args []wordTok, via string, depth int) {
	if head := args[0]; head.text == "" && head.unread && !head.single {
		c.note("runs text it reads from a file, the network or its input")
		return
	}
	if destructiveArguments(args[1:]) {
		c.note("a command computed at run time is given a delete")
		return
	}
	// "$SUDO rm -r x": an unquoted word may be empty or a wrapper.
	for len(args) > 0 && args[0].dynamic && !args[0].single {
		args = args[1:]
	}
	if len(args) > 0 && !args[0].dynamic && !args[0].glob && !strings.Contains(args[0].text, "/") {
		c.classifyTokens(args, joinVia(via, "a computed word"), depth+1)
	}
}

// destructiveArguments reports arguments that ask a program nobody can name to
// delete: "-rf", "destroy", "purge" and the like.
func destructiveArguments(args []wordTok) bool {
	words := names("destroy delete purge uninstall rb --recursive")
	return slices.ContainsFunc(args, func(tok wordTok) bool {
		if _, ok := words[tok.text]; ok {
			return true
		}
		flags, short := strings.CutPrefix(tok.text, "-")
		return short && !strings.HasPrefix(flags, "-") && len(flags) <= 4 && strings.ContainsAny(flags, "rR") && strings.Contains(flags, "f")
	})
}

// matchInScript adds what only a script file is read for: commands sent over
// ssh or into a container, and deletes made with an HTTP client.
func (c *collector) matchInScript(name string, args []wordTok, via string, depth int) {
	switch {
	case name == "ssh":
		var operands []string
		walkCLI(sshSpec, commandTokens(args[1:]), cliVisitor{
			option:  func(string, optRole, string) {},
			operand: func(token string) { operands = append(operands, token) },
			invalid: func(string) {},
		})
		if len(operands) > 1 {
			// The files it names are on the other machine.
			remote := c.remote
			c.remote = true
			command := strings.ReplaceAll(strings.Join(operands[1:], " "), computedWord, markUnknown)
			c.scoped(func() { c.classifyRunText("ssh", command, joinVia(via, "ssh"), depth) })
			c.remote = remote
		} else if fed := c.script.fed; len(operands) == 1 && fed != nil {
			remote := c.remote
			c.remote = true
			c.scoped(func() { c.classifyRunText("ssh", *fed, joinVia(via, "ssh"), depth) })
			c.remote = remote
		}
	case name != "echo" && name != "printf" && name != "grep" && name != "egrep" && name != "rg" && name != "rm" && carriesDelete(args):
		// A program that runs what follows it, such as "docker exec" or "bq".
		c.note(name + " is given a recursive rm")
	case name == "curl" || name == "wget":
		spec := curlSpec
		if name == "wget" {
			spec = wgetSpec
		}
		spec.pflag, spec.equals = true, true // a letter that is not known hides none after it
		walkCLI(spec, commandTokens(args[1:]), cliVisitor{
			option: func(option string, _ optRole, value string) {
				if (option == "request" || option == "method") && strings.EqualFold(value, "DELETE") {
					c.destroy(name + " with method DELETE")
				}
			},
			operand: func(string) {},
			invalid: func(string) {},
		})
	}
}

// carriesDelete reports "rm" followed by a recursive flag as words of their
// own, so that text which only mentions them is not one.
func carriesDelete(args []wordTok) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i].text == "rm" {
			switch args[i+1].text {
			case "-r", "-rf", "-fr", "-R", "-Rf":
				return true
			}
		}
	}
	return false
}

// inputOf is what a statement finds on standard input: a heredoc or
// here-string of the script, nothing known of a file, or what its caller has.
func (c *collector) inputOf(stmt *syntax.Stmt) (*string, string) {
	fed, input := c.script.fed, c.script.input
	for _, redirect := range stmt.Redirs {
		switch redirect.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			text := c.expandText(redirect.Hdoc, true)
			fed, input = &text, ""
		case syntax.WordHdoc:
			text := c.expandText(redirect.Word, false)
			fed, input = &text, ""
		case syntax.RdrIn, syntax.DplIn:
			fed, input = nil, ""
			if words := c.expandWord(redirect.Word); redirect.Op == syntax.RdrIn && len(words) == 1 {
				input = inputFile(words[0])
			}
		}
	}
	return fed, input
}

// readInput hands read the program a shell or interpreter of a script gets on
// standard input, and refuses one that is not in the script.
func (c *collector) readInput(name string, read func(text string)) {
	if c.script.fed == nil {
		c.runsUnreadText(name + " runs a program read from its input")
		return
	}
	read(*c.script.fed)
}

// asksVersion reports an interpreter asked only for its version or help.
func asksVersion(args []wordTok) bool {
	return len(args) == 1 && slices.Contains([]string{"--version", "--help", "-V", "-v", "-h", "-version"}, args[0].text)
}
