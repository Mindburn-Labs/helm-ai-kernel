package shellscan

import (
	"fmt"
	"path"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const tooDeep = "it holds more nested commands than are read (fail-closed)"

// nestsTooDeep reports text with more brackets, joined commands, keywords or
// operators than the shell parser may be given: it calls itself for each that
// stands inside another, and a stack that runs out ends the process, where it
// has to refuse. All are counted, since which are nested is what a parser finds.
func nestsTooDeep(src string) bool {
	const maxNested, maxOperators = 20_000, 200_000
	if len(src) < maxNested {
		return false
	}
	nested, operators := 0, 0
	for i := range len(src) {
		switch src[i] {
		case '(', '{', '`', '|', '&', '!':
			nested++
		case '[': // an index, as in a[b[0]], and not a pattern
			if i > 0 && (src[i-1] == '_' || src[i-1] == '$' || src[i-1] >= '0' && src[i-1] <= '9' || src[i-1]|0x20 >= 'a' && src[i-1]|0x20 <= 'z') {
				nested++
			}
		case '+', '-', '*', '/', '%', '<', '>', '=', '?', ':', ',', '^', '~':
			operators++
		}
	}
	for _, keyword := range []string{"if", "for", "while", "until", "case", "select", "function", "time", "coproc"} {
		nested += strings.Count(src, keyword)
	}
	return nested > maxNested || operators > maxOperators
}

// classifyString parses a shell snippet and walks every command node,
// including those inside pipelines, substitutions and subshells.
func (c *collector) classifyString(src, via string, depth int) {
	if depth > maxWrapperDepth {
		c.decideOrRefuseScript("wrapper nesting too deep to classify statically")
		return
	}
	if !c.work.spend(len(src)) {
		return
	}
	if nestsTooDeep(src) {
		c.note(tooDeep)
		return
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(src), "")
	if err != nil && c.script != nil {
		file, err = parseScript(src)
	}
	if err != nil {
		c.signal(SignalParseError)
		c.parseOK = false
		c.decide("unparseable shell command (fail-closed)")
		return
	}
	if c.script != nil {
		c.script.nested++
		defer func() { c.script.nested-- }()
	}
	c.classifyStatements(file.Stmts, via, depth)
}

func (c *collector) classifyStatements(stmts []*syntax.Stmt, via string, depth int) {
	if len(stmts) > 1 {
		c.signal(SignalChaining)
	}
	var visit func(syntax.Node) bool
	var pipeline *syntax.BinaryCmd // the inner part of the one being read
	walk := func(node syntax.Node) { syntax.Walk(node, visit) }
	visit = func(node syntax.Node) bool {
		if c.script != nil && node != nil && c.visitScript(node, walk, via, depth) {
			return false
		}
		switch n := node.(type) {
		case *syntax.Subshell:
			c.scoped(func() {
				for _, stmt := range n.Stmts {
					walk(stmt)
				}
			})
			return false
		case *syntax.BinaryCmd:
			switch n.Op {
			case syntax.Pipe:
				c.signal(SignalChaining)
				// The first look at "a | b | c" covers "a | b" inside it.
				if n != pipeline && encodedPipeline(n) {
					c.signal(SignalEncodedWrapper)
					c.note("encoded payload decoded into a shell or eval")
				}
				pipeline, _ = n.X.Cmd.(*syntax.BinaryCmd)
				c.scoped(func() { walk(n.X) })
				if c.script != nil { // what comes through the pipe is not known
					fed, input := c.script.fed, c.script.input
					c.script.fed, c.script.input = nil, ""
					defer func() { c.script.fed, c.script.input = fed, input }()
				}
				// zsh and ksh run the last part in the shell itself, bash and sh
				// in one of its own: what follows starts in either folder.
				before := c.save()
				walk(n.Y)
				c.merge(before, c.save())
				return false
			case syntax.AndStmt, syntax.OrStmt:
				c.signal(SignalChaining)
				walk(n.X)
				if n.Op == syntax.OrStmt && c.conditionalCD {
					c.cwdUnknown = true
				}
				cwd, unknown := c.cwd, c.cwdUnknown
				walk(n.Y)
				if c.moved(cwd, unknown) {
					if n.Op == syntax.OrStmt {
						c.cwdUnknown = true
					} else {
						c.conditionalCD = true
					}
				}
				return false
			}
		case *syntax.CmdSubst:
			c.classifySubstitution(n.Stmts)
			c.scoped(func() {
				for _, stmt := range n.Stmts {
					walk(stmt)
				}
			})
			return false
		case *syntax.ProcSubst:
			c.classifySubstitution(n.Stmts)
			c.scoped(func() {
				for _, stmt := range n.Stmts {
					walk(stmt)
				}
			})
			return false
		case *syntax.Assign:
			c.markLiteralWord(n.Value)
			c.recordAssignment(n)
			if c.script != nil {
				c.assign(n, false)
			} else {
				c.giveVariable(n)
			}
		case *syntax.Stmt:
			descend := func() {
				if n.Cmd != nil {
					walk(n.Cmd)
				}
				for _, redirect := range n.Redirs {
					walk(redirect)
				}
			}
			if c.script != nil {
				if c.script.nested == 0 {
					c.script.line = int(n.Pos().Line())
				}
				fed, input := c.script.fed, c.script.input
				c.script.fed, c.script.input = c.inputOf(n)
				if n.Background {
					c.scoped(descend)
				} else {
					descend()
				}
				c.script.fed, c.script.input = fed, input
				return false
			}
			c.classifyShellInput(n, via, depth)
			switch n.Cmd.(type) {
			case *syntax.IfClause, *syntax.WhileClause, *syntax.ForClause, *syntax.CaseClause:
				cwd, unknown := c.cwd, c.cwdUnknown
				descend()
				if c.moved(cwd, unknown) {
					c.cwdUnknown = true
				}
				return false
			}
			if n.Background {
				c.scoped(descend)
				return false
			}
		case *syntax.SglQuoted:
			if n.Dollar {
				c.signal(SignalANSICQuoting)
				c.decide("ANSI-C quoting cannot be evaluated statically (fail-closed)")
			}
		case *syntax.DblQuoted:
			if n.Dollar {
				c.signal(SignalANSICQuoting)
				c.decide("locale quoting cannot be evaluated statically (fail-closed)")
			}
		case *syntax.Word:
			c.guardWord(n)
			if !c.literalWords[n] && hasBraceExpansion(n) {
				c.signal(SignalBraceExpansion)
				c.decide("brace expansion cannot be evaluated statically (fail-closed)")
			}
		case *syntax.FuncDecl:
			c.hasIndirection = true
			if n.Body == nil {
				break
			}
			// The body runs when called: its "cd" moves the caller then.
			cwd, unknown := c.cwd, c.cwdUnknown
			c.scoped(func() {
				walk(n.Body)
				if n.Name != nil && c.moved(cwd, unknown) {
					if c.cdFuncs == nil {
						c.cdFuncs = map[string]bool{}
					}
					c.cdFuncs[n.Name.Value] = true
				}
			})
			return false
		case *syntax.DeclClause:
			if n.Variant.Value == "export" || n.Variant.Value == "readonly" {
				break // these cannot create a name reference
			}
			for _, arg := range n.Args {
				if arg.Name == nil && arg.Value != nil { // an option
					c.recordNameReference([]wordTok{resolveWord(arg.Value)})
				}
			}
		case *syntax.Redirect:
			c.markLiteralWord(n.Hdoc)
			c.classifyRedirect(n)
		case *syntax.CallExpr:
			if c.script == nil && len(n.Args) > 0 {
				for _, assign := range n.Assigns { // before the command it is set for
					c.giveVariable(assign)
				}
			}
			c.classifyCall(n, via, depth)
		}
		return true
	}
	for _, stmt := range stmts {
		if !c.work.spend(statementWork) {
			return
		}
		walk(stmt)
		// A "cd" that ran only if something succeeded is not known afterwards.
		if c.conditionalCD {
			c.conditionalCD, c.cwdUnknown = false, true
		}
	}
}

// scoped runs walk and then returns to the directory it started in, as the
// shell does after a subshell, a substitution or a pipeline part that is not
// the last.
func (c *collector) scoped(walk func()) {
	state, conditional := c.save(), c.conditionalCD
	walk()
	c.restore(state)
	c.conditionalCD = conditional
}

// moved reports a directory change since cwd and unknown were read.
func (c *collector) moved(cwd string, unknown bool) bool {
	return c.cwd != cwd || c.cwdUnknown != unknown
}

func (c *collector) markLiteralWord(w *syntax.Word) {
	if w == nil {
		return
	}
	if c.literalWords == nil {
		c.literalWords = map[*syntax.Word]bool{}
	}
	c.literalWords[w] = true
}

// recordAssignment keeps an assignment to a variable that network clients
// read. Scope is not modelled: a prefix assignment, an export and a plain
// assignment all count for every network command in the text.
func (c *collector) recordAssignment(assign *syntax.Assign) {
	if assign.Name == nil && assign.Naked && assign.Value != nil {
		// export "NAME=value" and declare -x 'NAME=value' reach the parser as
		// one quoted word, not as a name and a value; the shell still assigns.
		word := resolveWord(assign.Value)
		name, value, isAssignment := strings.Cut(word.text, "=")
		switch {
		case strings.HasPrefix(word.text, "-"):
			// an option of the builtin
		case word.dynamic && (!isAssignment || !assignmentWord(word.text)):
			c.env = append(c.env, envOverride{dynamic: true})
		case isAssignment && tracksVariable(name):
			c.env = append(c.env, envOverride{name: name, value: value, dynamic: word.dynamic})
		}
		return
	}
	if assign.Name == nil || !tracksVariable(assign.Name.Value) {
		return
	}
	override := envOverride{name: assign.Name.Value, dynamic: assign.Append || assign.Array != nil || assign.Index != nil}
	if assign.Value != nil {
		value := resolveWord(assign.Value)
		override.value, override.dynamic = value.text, override.dynamic || value.dynamic
	}
	c.env = append(c.env, override)
}

// classifyShellInput classifies a heredoc or here-string that feeds a shell
// its commands. The shell invocation itself still fails closed as reading
// standard input; this adds what the visible script would do.
func (c *collector) classifyShellInput(stmt *syntax.Stmt, via string, depth int) {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return
	}
	name := resolveCommandWord(call.Args[0])
	if name.dynamic {
		return
	}
	if !shellNames[path.Base(name.text)] {
		return
	}
	for _, redirect := range stmt.Redirs {
		var body *syntax.Word
		switch redirect.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			body = redirect.Hdoc
		case syntax.WordHdoc:
			body = redirect.Word
		}
		if body == nil {
			continue
		}
		if script := resolveWord(body); !script.dynamic {
			c.classifyString(script.text, joinVia(via, path.Base(name.text)+" stdin"), depth+1)
		}
	}
}

// classifySubstitution decides whether a command or process substitution
// needs a decision of its own. Its inner commands are classified by the
// surrounding walk either way. A substitution whose every inner command is on
// the read-only allowlist with literal input yields opaque text, and the word
// holding it stays dynamic: command position, eval, sh -c, source,
// interpreters, redirect targets and destructive operands still fail closed
// on that word. Anything else requires a decision.
func (c *collector) classifySubstitution(stmts []*syntax.Stmt) {
	c.signal(SignalCommandSubstitution)
	c.hasIndirection = true
	if !readOnlySubstitution(stmts) {
		c.decide("command substitution runs a command outside the read-only allowlist (fail-closed)")
	}
}

// readOnlySubstitution reports whether every statement is one allowlisted
// read-only command with literal words and at most heredoc or here-string
// input: no pipelines, lists, assignments, other redirects or nested
// expansion.
func readOnlySubstitution(stmts []*syntax.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	for _, stmt := range stmts {
		if stmt.Negated || stmt.Background || stmt.Coprocess {
			return false
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Assigns) > 0 || len(call.Args) == 0 {
			return false
		}
		args := make([]string, 0, len(call.Args))
		for _, word := range call.Args {
			tok := resolveWord(word)
			if tok.dynamic || tok.glob || hasBraceExpansion(word) {
				return false
			}
			args = append(args, tok.text)
		}
		literalInput := false
		for _, redirect := range stmt.Redirs {
			switch redirect.Op {
			case syntax.Hdoc, syntax.DashHdoc:
				literalInput = true
			case syntax.WordHdoc:
				if resolveWord(redirect.Word).dynamic {
					return false
				}
				literalInput = true
			default:
				return false
			}
		}
		if !readOnlySubstitutionCommand(args, literalInput) {
			return false
		}
	}
	return true
}

// readOnlySubstitutionCommand is the deliberately small allowlist of commands
// whose output may be captured without a decision.
func readOnlySubstitutionCommand(args []string, literalInput bool) bool {
	rest := args[1:]
	switch args[0] {
	case "cat":
		// Only the heredoc or here-string itself, never a file.
		return literalInput && len(rest) == 0
	case "echo", "printf", "basename", "dirname":
		return true
	case "pwd":
		for _, arg := range rest {
			if arg != "-L" && arg != "-P" {
				return false
			}
		}
		return true
	case "date":
		// Display formats only; an operand or -s/--set would set the clock.
		for _, arg := range rest {
			switch {
			case strings.HasPrefix(arg, "+"), arg == "-u", arg == "--utc", arg == "--universal",
				arg == "-R", arg == "--rfc-email", strings.HasPrefix(arg, "-I"),
				strings.HasPrefix(arg, "--iso-8601"), strings.HasPrefix(arg, "--rfc-3339="):
			default:
				return false
			}
		}
		return true
	case "git":
		// The subcommand must come first: global options such as -c can run
		// configured programs.
		if len(rest) == 0 {
			return false
		}
		switch rest[0] {
		case "rev-parse":
			return true
		case "log":
			for _, arg := range rest[1:] {
				if strings.HasPrefix(arg, "--output") {
					return false
				}
			}
			return true
		}
	}
	return false
}

func encodedPipeline(node *syntax.BinaryCmd) bool {
	decoded := false
	for _, call := range pipelineCalls(node) {
		if len(call.Args) == 0 {
			continue
		}
		args := make([]wordTok, 0, len(call.Args))
		for _, word := range call.Args {
			args = append(args, resolveWord(word))
		}
		if args[0].dynamic {
			continue
		}
		name := path.Base(path.Clean(args[0].text))
		if decoded && (name == "eval" || shellNames[name]) {
			return true
		}
		if isDecoderCall(name, args[1:]) {
			decoded = true
		}
	}
	return false
}

func pipelineCalls(node *syntax.BinaryCmd) []*syntax.CallExpr {
	var calls []*syntax.CallExpr
	var walkStmt func(*syntax.Stmt)
	walkStmt = func(stmt *syntax.Stmt) {
		if stmt == nil {
			return
		}
		if binary, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && binary.Op == syntax.Pipe {
			walkStmt(binary.X)
			walkStmt(binary.Y)
			return
		}
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
			calls = append(calls, call)
		}
	}
	walkStmt(node.X)
	walkStmt(node.Y)
	return calls
}

func isDecoderCall(name string, args []wordTok) bool {
	switch name {
	case "base64":
		for _, arg := range args {
			if !arg.dynamic && (arg.text == "-d" || arg.text == "--decode" || arg.text == "-D") {
				return true
			}
		}
	case "xxd":
		for _, arg := range args {
			if !arg.dynamic && strings.HasPrefix(arg.text, "-r") {
				return true
			}
		}
	case "openssl":
		hasDecode, hasBase64 := false, false
		for _, arg := range args {
			if arg.dynamic {
				continue
			}
			hasDecode = hasDecode || arg.text == "-d"
			hasBase64 = hasBase64 || arg.text == "-base64" || arg.text == "-a" || arg.text == "-A"
		}
		return hasDecode && hasBase64
	}
	return false
}

func (c *collector) classifyRedirect(r *syntax.Redirect) {
	c.signal(SignalRedirect)
	if r.Word == nil {
		return
	}
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll:
		// write-capable redirect
	case syntax.DplOut:
		// ">&word" duplicates a descriptor when word is a number or "-", and
		// writes stdout and stderr to the file word otherwise.
		if word := resolveWord(r.Word); !word.dynamic && (word.text == "-" || fileDescriptor(word.text)) {
			return
		}
	case syntax.RdrIn:
		target := resolveWord(r.Word)
		if scan, ok := deviceSocketEgress(target); ok {
			c.facts = append(c.facts, scan.facts("a shell socket redirect")...)
		} else if !target.dynamic && isLocalSecretPath(target.text) {
			c.facts = append(c.facts, EffectFact{
				Class:  "secret",
				Action: "secret_read",
				Target: target.text,
				Reason: "secret read via input redirect",
			})
		}
		return
	default:
		return
	}
	target := resolveWord(r.Word)
	if c.script != nil {
		c.eachWorld(r.Word, func() {
			for _, tok := range c.expandWord(r.Word) {
				if !inOwnTemp(tok.text) {
					c.recordWriteTarget(tok, "write redirect")
				} else if !tok.dynamic {
					c.wrote(tok)
				}
			}
		})
		return
	}
	if scan, ok := deviceSocketEgress(target); ok {
		// Bash opens a socket for this path; no file is written.
		c.facts = append(c.facts, scan.facts("a shell socket redirect")...)
		return
	}
	c.recordWriteTarget(target, "write redirect")
}

// fileDescriptor reports whether a redirect word names a descriptor ("2",
// "10", or "3-" for a move) rather than a file.
func fileDescriptor(word string) bool {
	word = strings.TrimSuffix(word, "-")
	if word == "" {
		return false
	}
	for i := 0; i < len(word); i++ {
		if word[i] < '0' || word[i] > '9' {
			return false
		}
	}
	return true
}

func (c *collector) recordWriteTarget(tok wordTok, source string) {
	c.guardRecordWrite(tok)
	if tok.dynamic || tok.glob {
		c.recordDynamicSensitiveTarget(tok, source)
		c.decide(source + " with an unresolvable target (fail-closed)")
		return
	}
	target := strings.ToLower(tok.text)
	// fd duplication targets ("&1", "&2") are not file writes.
	if strings.HasPrefix(target, "&") {
		return
	}
	c.markWritten(tok.text)
	c.recordInstructionWrite(tok.text)
	c.recordSensitiveTarget(tok, "write redirect", SignalSensitiveRedirect)
	if c.cwdUnknown && !path.IsAbs(nativePath(tok.text)) {
		c.decide(source + " relative to an unresolved directory change (fail-closed)")
	}
}

// recordDynamicSensitiveTarget matches the static fragment of an opaque
// target (for example the decoded text of $'...' or the literal tail of
// "$HOME/.bashrc") so a recognizable protected file keeps its file class.
func (c *collector) recordDynamicSensitiveTarget(tok wordTok, operation string) {
	if rule, ok := SensitiveWriteTarget(tok.text, ""); ok {
		c.markSensitiveTarget(rule, operation, SignalSensitiveTarget)
	}
}

func (c *collector) recordSensitiveTarget(tok wordTok, operation, signal string) {
	for _, dir := range c.folders() {
		if _, ok := SensitiveWriteTarget(tok.text, dir); ok {
			c.markSensitiveTarget(tok.text, operation, signal)
			return
		}
	}
}

func (c *collector) markSensitiveTarget(target, operation, signal string) {
	if c.sensitiveTarget == "" {
		c.sensitiveTarget = target
	}
	c.signal(signal)
	c.recordCompoundEffect()
	c.decide(fmt.Sprintf("%s to sensitive target %q", operation, target))
}

// changeDirectory follows cd/pushd inside the command so later relative write
// targets resolve against the new directory. A directory the classifier
// cannot resolve (dynamic, globbed, "-", $HOME, a stack entry) makes later
// relative write targets opaque instead.
func (c *collector) changeDirectory(args []wordTok) {
	endOptions := false
	for _, tok := range args {
		if tok.dynamic || tok.glob {
			c.cwdUnknown = true
			return
		}
		if !endOptions && tok.text == "--" {
			endOptions = true
			continue
		}
		if !endOptions && strings.HasPrefix(tok.text, "-") && tok.text != "-" {
			continue // -L, -P, -e, -@
		}
		if tok.text == "-" || strings.HasPrefix(tok.text, "+") {
			c.cwdUnknown = true
			return
		}
		target := nativePath(tok.text)
		if c.home != "" && (target == "~" || strings.HasPrefix(target, "~/")) {
			target = c.home + target[1:]
		}
		if path.IsAbs(target) {
			c.cwdUnknown = false
		}
		c.cwd = c.normalizedPath(target)
		return
	}
	// No operand: cd changes to $HOME.
	if c.home == "" {
		c.cwdUnknown = true
		return
	}
	c.cwd, c.cwdUnknown = c.home, false
}

// recordDestructiveEffect marks a statically identified effect that needs a
// shell-operate permission when it is combined with a protected file target.
// It deliberately excludes opaque or merely suspicious commands: callers use
// it only after matching a concrete destructive operation.
func (c *collector) recordDestructiveEffect() {
	c.destructiveEffect = true
	c.recordCompoundEffect()
}

func (c *collector) recordCompoundEffect() {
	if !c.destructiveEffect || c.sensitiveTarget == "" {
		return
	}
	c.requiresShellPermission = true
	c.signal(SignalSensitiveDestructive)
}

func (c *collector) recordTeeWrites(args []wordTok) {
	endOptions := false
	targets := make([]wordTok, 0, len(args)-1)
	for _, tok := range args[1:] {
		if tok.dynamic {
			targets = append(targets, tok)
			continue
		}
		if !endOptions && tok.text == "--" {
			endOptions = true
			continue
		}
		if !endOptions && strings.HasPrefix(tok.text, "-") && tok.text != "-" {
			switch {
			case !strings.HasPrefix(tok.text, "--") && strings.Trim(tok.text[1:], "aip") == "",
				tok.text == "--append", tok.text == "--ignore-interrupts",
				tok.text == "--output-error", strings.HasPrefix(tok.text, "--output-error="):
				continue
			case tok.text == "--help", tok.text == "--version":
				return
			default:
				c.decide("tee with unrecognized flag " + tok.text + " (fail-closed)")
				continue
			}
		}
		if tok.text != "-" {
			targets = append(targets, tok)
		}
	}
	for _, target := range targets {
		c.recordWriteTarget(target, "tee write")
	}
}

// classifyCall resolves one command call's words and classifies it,
// unwrapping sudo/env/eval/sh -c/xargs wrappers recursively.
func (c *collector) classifyCall(call *syntax.CallExpr, via string, depth int) {
	if c.script != nil {
		c.classifyScriptCall(call, via, depth)
		return
	}
	args := make([]wordTok, 0, len(call.Args))
	for i, w := range call.Args {
		tok := resolveWord(w)
		if i == 0 && !tok.dynamic {
			tok = resolveCommandWord(w)
		}
		args = append(args, tok)
	}
	// "cd $(git rev-parse --show-toplevel)" goes to a directory that is known.
	if len(args) == 2 && args[0].text == "cd" && isRepositoryRootCall(call.Args[1]) {
		if root := c.repositoryRoot(); root != "" {
			args[1] = wordTok{text: root}
		}
	}
	c.classifyTokens(args, via, depth)
}

type wordTok struct {
	text    string
	dynamic bool
	// glob is true when an unquoted part holds a pathname-expansion pattern,
	// so the word names whatever files match at run time.
	glob bool
	// several is true when the word is one of many names, such as a line find
	// prints, and unread when its text comes out of a file or the network.
	several, unread bool
	// raw is the text with marks where it is not known, when a mark is in it.
	raw string
	// known is how much of a dynamic word's text comes before its first
	// computed part.
	known int
	// single is true when the word is one argument whatever its computed parts
	// hold: each is quoted, and none is a list such as "$@".
	single bool
	// pipe is what the commands of a word such as <(date) print, with marks.
	pipe string
}

// hasGlobPattern reports whether an unquoted literal holds an unescaped "*",
// "?" or bracket expression. A lone "[" (the test builtin) is not a pattern.
func hasGlobPattern(lit string) bool {
	// A "[" is glob syntax when a "]" follows it anywhere; the last "]" is
	// found once, so a word of many "[" costs one pass, not one per "[".
	lastClose := strings.LastIndexByte(lit, ']')
	for i := 0; i < len(lit); i++ {
		switch lit[i] {
		case '\\':
			i++
		case '*', '?':
			return true
		case '[':
			if lastClose > i {
				return true
			}
		}
	}
	return false
}

// hasBraceExpansion reports whether bash would brace-expand the word. It
// splits a copy so the parsed word stays intact for the other resolvers.
func hasBraceExpansion(w *syntax.Word) bool {
	split := *w
	if !syntax.SplitBraces(&split) {
		return false
	}
	for _, part := range split.Parts {
		if _, ok := part.(*syntax.BraceExp); ok {
			return true
		}
	}
	return false
}

// decodeANSIC decodes the escapes of a $'...' body. The result is only used
// to recognize a protected target; the word itself stays opaque.
func decodeANSIC(value string) string {
	decoded, _, err := expand.Format(nil, value, nil)
	if err != nil {
		return value
	}
	return decoded
}

func unescapeLit(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Inside shell double quotes, only these escapes lose their backslash.
// A quoted curl form can itself contain quotes; preserve the argv curl sees.
func unescapeDoubleQuoted(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\n':
				i++
				continue
			case '$', '`', '"', '\\':
				i++
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func resolveCommandWord(w *syntax.Word) wordTok {
	var b strings.Builder
	glob := false
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			glob = glob || hasGlobPattern(p.Value)
			b.WriteString(unescapeLit(p.Value))
		case *syntax.SglQuoted:
			if p.Dollar {
				return wordTok{dynamic: true}
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return wordTok{dynamic: true}
			}
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return wordTok{dynamic: true}
				}
				b.WriteString(unescapeDoubleQuoted(lit.Value))
			}
		default:
			return wordTok{dynamic: true}
		}
	}
	return wordTok{text: b.String(), glob: glob}
}

func resolveWord(w *syntax.Word) wordTok {
	var b strings.Builder
	dynamic, glob, known, single := false, false, 0, true
	computed := func() {
		if !dynamic {
			dynamic, known = true, b.Len()
		}
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			glob = glob || hasGlobPattern(p.Value)
			b.WriteString(unescapeLit(p.Value))
		case *syntax.SglQuoted:
			if p.Dollar {
				computed()
				b.WriteString(decodeANSIC(p.Value))
				continue
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			// $"..." is locale-translated at run time.
			if p.Dollar {
				computed()
			}
			for _, inner := range p.Parts {
				if lit, ok := inner.(*syntax.Lit); ok {
					b.WriteString(unescapeDoubleQuoted(lit.Value))
				} else {
					computed()
					single = single && !mayBeList(inner)
				}
			}
		default:
			// ParamExp, CmdSubst, ArithmExp, ProcSubst, ExtGlob, ...
			computed()
			single = false
		}
	}
	text := b.String()
	// zsh reads "$list[@]" as a list; the parser sees a name and literal text.
	single = single && !glob && !strings.Contains(text, "[")
	return wordTok{text: text, dynamic: dynamic, glob: glob, known: known, single: single}
}

// mayBeList reports whether an expansion inside double quotes can still give
// several words: "$@", "${list[@]}", "${!name}" and the zsh forms that split.
func mayBeList(part syntax.WordPart) bool {
	list := false
	syntax.Walk(part, func(node syntax.Node) bool {
		if p, ok := node.(*syntax.ParamExp); ok {
			list = list || p.Param == nil || p.Param.Value == "@" || p.Index != nil || p.Excl ||
				p.Flags != nil || p.NestedParam != nil || p.Split != 0
		}
		_, command := node.(*syntax.CmdSubst) // its quoted output is one word
		return !command
	})
	return list
}
