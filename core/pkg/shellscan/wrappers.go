package shellscan

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// dropWrapperFlags removes leading flag tokens (and their values) from args.
// It returns nil when the flag sequence cannot be resolved statically —
// dynamic words or unrecognized long flags in flag position are ambiguous
// because they may hide the wrapped command or its flags.
//
// Inside a script, a word that is not known may be an operand when it is
// quoted, and nothing or a few options when it is not.
func dropWrapperFlags(cmd string, args []wordTok, script bool) []wordTok {
	vals := valueFlags[cmd]
	novals := noValueLongFlags[cmd]
	shortNovals := noValueShortFlags[cmd]
	i := 0
	for i < len(args) {
		tok := args[i]
		if tok.text == "--" {
			i++
			break
		}
		if tok.dynamic && !script {
			return nil
		}
		if tok.dynamic && !tok.single && tok.text == "" && !tok.unread {
			i++
			continue
		}
		if !strings.HasPrefix(tok.text, "-") || tok.text == "-" {
			break
		}
		if strings.HasPrefix(tok.text, "--") {
			name := tok.text
			attached := false
			if idx := strings.Index(name, "="); idx >= 0 {
				name, attached = name[:idx], true
			}
			if vals[name] {
				if attached {
					i++
				} else {
					i += 2
				}
				continue
			}
			if novals[name] {
				i++
				continue
			}
			return nil // unknown long flag may consume the next token
		}
		// Short-flag cluster: a value-taking flag consumes the rest of the
		// cluster or, when last, the next token. Unknown short flags are NOT
		// assumed valueless (WRAPPER_SHORT_VALUE_BYPASS): they are ambiguous.
		cluster := tok.text[1:]
		for j := 0; j < len(cluster); j++ {
			key := "-" + string(cluster[j])
			if vals[key] {
				if j+1 == len(cluster) {
					i++
				}
				break // value consumes the rest of the cluster
			}
			if shortNovals[key] {
				continue
			}
			return nil
		}
		i++
	}
	if i > len(args) {
		return nil
	}
	return args[i:]
}

// interpreterSpec describes a common language interpreter whose code source
// can be supplied directly on the command line or through standard input.
// We intentionally do not parse these languages: an opaque interpreter source
// is routed to the signed decision path instead.
type interpreterSpec struct {
	codeShort    string
	codeLong     []string
	valueShort   string
	valueLong    []string
	joinedShort  string // options whose value is joined to them, in a script
	noValueShort string
	noValueLong  []string
	noValueAlone []string // read as a word of their own only
}

// interpreterSpecFor resolves common versioned interpreter names without
// treating arbitrary commands that merely share a prefix as interpreters.
func interpreterSpecFor(name string) (interpreterSpec, bool) {
	if spec, ok := interpreterSpecs[name]; ok {
		return spec, true
	}
	if strings.HasPrefix(name, "python") && isInterpreterVersion(strings.TrimPrefix(name, "python")) {
		return interpreterSpecs["python"], true
	}
	if strings.HasPrefix(name, "pypy") && isInterpreterVersion(strings.TrimPrefix(name, "pypy")) {
		return interpreterSpecs["python"], true
	}
	if name == "nodejs" {
		return interpreterSpecs["node"], true
	}
	return interpreterSpec{}, false
}

func isInterpreterVersion(s string) bool {
	if s == "" {
		return true
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

// recordInlineInterpreterSensitiveWrite recognizes literal Python
// open(path, mode) calls without trying to interpret arbitrary source.
func (c *collector) recordInlineInterpreterSensitiveWrite(name string, source wordTok) {
	if source.dynamic || !strings.HasPrefix(name, "python") {
		return
	}
	compact := strings.NewReplacer("'", "", `"`, "", " ", "", "\t", "", "\r", "", "\n", "", "+", "").Replace(source.text)
	for {
		start := strings.Index(compact, "open(")
		if start < 0 {
			return
		}
		if start > 0 && (pythonIdentByte(compact[start-1]) || compact[start-1] == '.') {
			compact = compact[start+4:]
			continue
		}
		compact = compact[start+len("open("):]
		comma := strings.IndexByte(compact, ',')
		if comma < 0 {
			return
		}
		target, mode := compact[:comma], strings.TrimPrefix(compact[comma+1:], "mode=")
		if pythonOpenWriteMode(mode) {
			c.recordSensitiveTarget(wordTok{text: target}, "inline interpreter write", SignalSensitiveTarget)
			return
		}
	}
}

func pythonOpenWriteMode(mode string) bool {
	return strings.HasPrefix(mode, "w") || strings.HasPrefix(mode, "a") || strings.HasPrefix(mode, "x") ||
		strings.HasPrefix(mode, "r+") || strings.HasPrefix(mode, "rb+")
}

func pythonIdentByte(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// editsInPlace matches perl -pi -e and ruby -i.bak -pe.
var editsInPlace = regexp.MustCompile(`^-[lnpwa0]*i`)

func (c *collector) classifyInterpreter(name string, args []wordTok, via string, depth int, spec interpreterSpec) {
	c.signal(SignalInterpreterInvocation)
	if (name == "perl" || name == "ruby") && slices.ContainsFunc(args, func(tok wordTok) bool { return editsInPlace.MatchString(tok.text) }) {
		for _, tok := range args { // the files it is given are written
			c.recordAgentFile(tok)
		}
	}
	fromInput := func() {
		if c.script != nil && !asksVersion(args) {
			c.readInput(name, func(text string) { c.judgeInline(name, tokenOf(text)) })
		} else if c.script == nil {
			if c.work.recordNamed != "" {
				c.guardTyped(name, c.work.typed)
			}
			c.seeTyped(name, c.work.typed) // the line holds what it feeds in
		}
		c.decide(name + " reads interpreter source from standard input (fail-closed)")
	}
	if len(args) == 0 {
		fromInput()
		return
	}

	terminalInfo := false
	// In a script an option that is not known is passed over. The word at
	// unsure is its value or the program, and likely is such a word that names
	// a file, or -1 once a program was read.
	passed, unsure, likely := false, 0, 0
	pass := func(reason string, next int) bool {
		c.decide(reason)
		passed, unsure = true, next
		return c.script != nil && !checksOnly(spec, args)
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if i > 0 && i == unsure && !strings.HasPrefix(tok.text, "-") {
			switch info, err := c.work.stat(c.normalizedPath(tok.text)); {
			case tok.dynamic:
			case extensionLanguages[strings.ToLower(path.Ext(tok.text))] != "":
				c.classifyInterpreterScript(name, args, i, via, depth)
				unsure, likely = i+1, -1 // it may be a module that is loaded first
			case likely == 0 && (err == nil && info.Mode().IsRegular() || c.isWrittenPath(tok.text)):
				likely = i
			}
			continue
		}
		if likely < 0 && !strings.HasPrefix(tok.text, "-") {
			return // the arguments of the program that was read
		}
		if tok.dynamic {
			if c.script == nil || !runsNodeTests(name, args[:i]) { // a script may pass on which tests to run
				c.decideOrRefuseScript(name + " interpreter invocation with a dynamic argument (fail-closed)")
			}
			return
		}
		if tok.text == "-" {
			fromInput()
			return
		}
		if tok.text == "--" {
			if i+1 >= len(args) {
				fromInput()
				return
			}
			c.classifyInterpreterScript(name, args, i+1, via, depth)
			return
		}
		if strings.HasPrefix(tok.text, "--") {
			flag := tok.text
			attached := false
			if idx := strings.IndexByte(flag, '='); idx >= 0 {
				flag, attached = flag[:idx], true
			}
			if containsString(spec.codeLong, flag) {
				source := wordTok{dynamic: true}
				if attached {
					source = wordTok{text: strings.TrimPrefix(tok.text, flag+"=")}
				} else if i+1 < len(args) {
					source = args[i+1]
				}
				c.recordInlineInterpreterSensitiveWrite(name, source)
				c.judgeInline(name, source)
				c.decide(name + " executes interpreter source via " + flag + " (fail-closed)")
				return
			}
			if containsString(spec.noValueLong, flag) && !attached {
				if flag == "--help" || flag == "--version" {
					terminalInfo = true
				}
				continue
			}
			if containsString(spec.valueLong, flag) {
				value := wordTok{}
				if attached {
					if len(tok.text) == len(flag)+1 {
						c.decide(name + " " + flag + " with an empty value (fail-closed)")
						return
					}
					value = wordTok{text: strings.TrimPrefix(tok.text, flag+"=")}
				} else {
					if i+1 >= len(args) || args[i+1].dynamic {
						if !pass(name+" "+flag+" with an unresolvable value (fail-closed)", 0) {
							return
						}
						i++
						continue
					}
					value = args[i+1]
					i++
				}
				if isNodePreloadFlag(name, flag) && c.isWrittenPath(value.text) {
					c.note(name + " executes a preload generated earlier in the command")
					return
				}
				if isNodePreloadFlag(name, flag) {
					c.judgePreload(value, via, depth)
				}
				continue
			}
			next := i + 1
			if attached {
				next = 0
			}
			if !pass(name+" with an unrecognized flag "+tok.text+" (fail-closed)", next) {
				return
			}
			continue
		}
		if containsString(spec.noValueAlone, tok.text) {
			continue
		}
		if strings.HasPrefix(tok.text, "-") {
			cluster := tok.text[1:]
			for j := 0; j < len(cluster); j++ {
				flag := cluster[j]
				if strings.IndexByte(spec.codeShort, flag) >= 0 {
					source := wordTok{dynamic: true}
					if j+1 < len(cluster) {
						source = wordTok{text: cluster[j+1:]}
					} else if i+1 < len(args) {
						source = args[i+1]
					}
					c.recordInlineInterpreterSensitiveWrite(name, source)
					c.judgeInline(name, source)
					c.decide(name + " executes interpreter source via -" + string(flag) + " (fail-closed)")
					return
				}
				if strings.IndexByte(spec.noValueShort, flag) >= 0 {
					continue
				}
				if strings.IndexByte(spec.valueShort, flag) >= 0 {
					value := wordTok{}
					if j+1 == len(cluster) {
						if i+1 >= len(args) || args[i+1].dynamic {
							if !pass(name+" -"+string(flag)+" with an unresolvable value (fail-closed)", 0) {
								return
							}
							i++
							break
						}
						value = args[i+1]
						i++
					} else {
						value = wordTok{text: cluster[j+1:]}
					}
					if isNodePreloadShortFlag(name, flag) && c.isWrittenPath(value.text) {
						c.note(name + " executes a preload generated earlier in the command")
						return
					}
					if isNodePreloadShortFlag(name, flag) {
						c.judgePreload(value, via, depth)
					}
					break
				}
				if module := cluster[j+1:]; flag == 'm' && module != "" {
					c.judgeModule(wordTok{text: module}, args[i+1:], via, depth)
				} else if flag == 'm' && i+1 < len(args) {
					c.judgeModule(args[i+1], args[i+2:], via, depth)
				}
				if !pass(name+" with an unrecognized flag -"+string(flag)+" (fail-closed)", i+1) || flag == 'm' && name != "perl" {
					return
				}
				if strings.IndexByte(spec.joinedShort, flag) >= 0 {
					if j+1 < len(cluster) {
						unsure = 0
					}
					break
				}
			}
			continue
		}

		c.classifyInterpreterScript(name, args, i, via, depth)
		return
	}

	if terminalInfo {
		tokens := make([]string, 0, len(args)+1)
		tokens = append(tokens, name)
		tokens = append(tokens, staticTokens(args)...)
		c.record(Command{Name: name, Tokens: tokens, Prefix: Prefix(tokens), Via: via})
		return
	}
	switch {
	case !passed || likely == 0 && c.script.fed != nil:
		if runsNodeTests(name, args) {
			return // it looks for the tests of the project itself
		}
		fromInput()
	case likely > 0:
		c.classifyInterpreterScript(name, args, likely, via, depth)
	}
}

// checksOnly reports an interpreter whose options have it check the program
// and not run it.
func checksOnly(spec interpreterSpec, args []wordTok) bool {
	if strings.Contains(spec.codeShort, "c") {
		return false // there -c gives the program
	}
	for _, tok := range args {
		switch tok.text {
		case "--check", "-c", "-wc", "-cw":
			return true
		}
		if !strings.HasPrefix(tok.text, "-") {
			break
		}
	}
	return false
}

func (c *collector) classifyInterpreterScript(name string, args []wordTok, scriptIndex int, via string, depth int) {
	script := args[scriptIndex]
	testsRun := runsNodeTests(name, args[:scriptIndex])
	if script.glob && !script.dynamic && testsRun {
		// The tests a pattern names are files of the project like any other.
		files, _ := filepath.Glob(c.normalizedPath(script.text))
		for _, file := range files {
			c.judgeScript(wordTok{text: file}, "js", nil, scriptNamed, via, depth)
		}
		if len(files) > 0 {
			return
		}
	}
	if script.dynamic {
		c.decide(name + " interpreter invocation with a dynamic argument (fail-closed)")
		return
	}
	if c.isWrittenPath(script.text) {
		c.note(name + " executes a script generated earlier in the command")
		return
	}
	lang := languageOf(name)
	if lang == "" {
		lang = "python" // a versioned name interpreterSpecFor accepts
	}
	c.judgeScript(script, lang, args[scriptIndex+1:], scriptNamed, via, depth)
	c.noteHandled(name, args[scriptIndex:])
	tokens := make([]string, 0, len(args)+1)
	tokens = append(tokens, name)
	tokens = append(tokens, staticTokens(args)...)
	c.record(Command{Name: name, Tokens: tokens, Prefix: Prefix(tokens), Via: via})
}

// runsNodeTests reports "node --test", which finds the tests by itself.
func runsNodeTests(name string, args []wordTok) bool {
	return languageOf(name) == "js" && slices.ContainsFunc(args, func(tok wordTok) bool { return tok.text == "--test" })
}

func isNodePreloadFlag(name, flag string) bool {
	return (name == "node" || name == "nodejs") && (flag == "--require" || flag == "--import" || flag == "--loader" || flag == "--experimental-loader")
}

func isNodePreloadShortFlag(name string, flag byte) bool {
	return (name == "node" || name == "nodejs") && flag == 'r'
}

// judgePreload reads a local module node loads before the program.
func (c *collector) judgePreload(value wordTok, via string, depth int) {
	if strings.HasPrefix(value.text, ".") || strings.HasPrefix(value.text, "/") {
		c.judgeScript(value, "js", nil, scriptNamed, via, depth)
	}
}

// judgeInline reads the program a script passes on an interpreter's command
// line, which the script is refused for only when it is seen to delete or run.
func (c *collector) judgeInline(name string, source wordTok) {
	if c.script == nil {
		c.guardTyped(name, source.text)
		c.seeTyped(name, source.text)
		return
	}
	program := source.markedText()
	if runsUnread(program, "\n;") {
		c.note(name + " runs a program it reads from a file, the network or its input")
		return
	}
	lang := languageOf(name)
	if lang == "" {
		lang = "python"
	}
	code := []byte(program)
	if found := c.judgeTyped(lang, code); found != "" {
		c.note("inline " + name + " code " + found)
	}
}

// guardTyped looks at what a program typed on the command line does to the
// files the caller keeps and to an agent's own. The call itself is decided as
// one that runs text HELM does not judge.
func (c *collector) guardTyped(name, program string) {
	lang := languageOf(name)
	if lang == "" {
		lang = "python"
	}
	if lang != "sh" && c.work.spend(searchWork*len(program)) {
		c.guardProgram(lang, []byte(program), nil, false)
	}
}

// seeTyped keeps what such a program is seen to run and to name, for a reader of
// Seen. It decides nothing.
func (c *collector) seeTyped(name, program string) {
	lang := languageOf(name)
	if lang == "" {
		lang = "python"
	}
	if lang != "sh" && c.work.spend(searchWork*len(program)) {
		c.seeStrings(lang, "", []byte(program))
		_, _ = c.programCommands(lang, "", []byte(program), false)
	}
}

// splitEnvPayload splits an env -S/--split-string payload into words using
// the shell parser (env's splitting is shell-like: quotes are honored).
// The payload must reduce to a single simple command line.
func splitEnvPayload(payload string) ([]wordTok, bool) {
	if strings.TrimSpace(payload) == "" {
		return nil, true
	}
	if nestsTooDeep(payload) {
		return nil, false
	}
	parser := syntax.NewParser()
	file, err := parser.Parse(strings.NewReader(payload), "")
	if err != nil || len(file.Stmts) != 1 || file.Stmts[0].Negated || file.Stmts[0].Background {
		return nil, false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 {
		return nil, false
	}
	out := make([]wordTok, 0, len(call.Args))
	for _, w := range call.Args {
		out = append(out, resolveWord(w))
	}
	return out, true
}

// executorSpec describes a process-executor wrapper whose leading positional
// operands configure the execution instead of naming the command.
type executorSpec struct {
	valueShort     string   // letters of value-taking short flags
	valueLong      []string // long flags taking a value
	noValueShort   string   // letters of no-value short flags
	noValueLong    []string // long flags taking no value
	commandShort   string   // short flags whose values are command strings
	commandLong    []string // long flags whose values are command strings
	pidFlag        byte     // short flag meaning "operate on a pid; no command executes" (0 = none)
	skip           int      // leading positionals before the command (duration, mask, lockfile, jail dir)
	decideBare     bool     // invocation with operands but no command is opaque (chroot runs a shell)
	requireCommand bool     // no command-string flag means an opaque shell (su)
}

// hasSudoShellFlag reports whether sudo/doas arguments contain -s/-i (or
// --shell/--login), honoring value-taking flags so their values are not
// misread as flags (e.g. -ui is -u with value "i", not the -i shell flag).
func hasSudoShellFlag(args []wordTok) bool {
	vals := valueFlags["sudo"]
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok.dynamic || tok.text == "--" || !strings.HasPrefix(tok.text, "-") || tok.text == "-" {
			return false
		}
		if strings.HasPrefix(tok.text, "--") {
			name := tok.text
			if idx := strings.Index(name, "="); idx >= 0 {
				name = name[:idx]
			}
			if name == "--shell" || name == "--login" {
				return true
			}
			if vals[name] && !strings.Contains(tok.text, "=") {
				i++ // skip the value token
			}
			continue
		}
		cluster := tok.text[1:]
		for j := 0; j < len(cluster); j++ {
			key := "-" + string(cluster[j])
			if vals[key] {
				if j+1 == len(cluster) {
					i++ // value is the next token
				}
				break // value consumes the rest of the cluster
			}
			if cluster[j] == 's' || cluster[j] == 'i' {
				return true
			}
		}
	}
	return false
}

// filledTemplate is the command "xargs -I{}" runs, with the marks of a line it
// reads where the name stands.
func filledTemplate(args []wordTok) []wordTok {
	name, start := "{}", 0
	for start < len(args) && !args[start].dynamic && strings.HasPrefix(args[start].text, "-") {
		option := args[start].text
		start++
		if value, ok := strings.CutPrefix(option, "--replace="); ok {
			name = value
			continue
		}
		if strings.HasPrefix(option, "--") {
			continue
		}
		if _, value, ok := strings.Cut(option, "I"); ok && value != "" {
			name = value
		} else if ok && start < len(args) {
			name = args[start].text
			start++
		} else if valueFlags["xargs"][option] {
			start++
		}
	}
	template := slices.Clone(args[min(start, len(args)):])
	for i, tok := range template {
		if name != "" && strings.Contains(tok.text, name) {
			template[i] = tokenOf(strings.ReplaceAll(tok.markedText(), name, markUnread+markSeveral))
			template[i].single = true
		}
	}
	return template
}

// xargsUsesReplace reports whether xargs arguments use -I/--replace
// (including the deprecated -i alias), which makes the command template
// data-driven and unclassifiable.
func xargsUsesReplace(args []wordTok) bool {
	vals := valueFlags["xargs"]
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok.dynamic || tok.text == "--" || !strings.HasPrefix(tok.text, "-") || tok.text == "-" {
			return false
		}
		if strings.HasPrefix(tok.text, "--") {
			name := tok.text
			if idx := strings.Index(name, "="); idx >= 0 {
				name = name[:idx]
			}
			if name == "--replace" {
				return true
			}
			if vals[name] && !strings.Contains(tok.text, "=") {
				i++ // skip the value token
			}
			continue
		}
		cluster := tok.text[1:]
		for j := 0; j < len(cluster); j++ {
			key := "-" + string(cluster[j])
			if vals[key] {
				if cluster[j] == 'I' || cluster[j] == 'i' {
					return true
				}
				if j+1 == len(cluster) {
					i++ // value is the next token
				}
				break // value consumes the rest of the cluster
			}
		}
	}
	return false
}

// isExecutorWrapper reports whether name is a registered process-executor
// wrapper.
func isExecutorWrapper(name string) bool {
	_, ok := executorWrappers[name]
	return ok
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// shellStart is what a shell invocation's arguments say it runs.
type shellStart struct {
	script     wordTok // the command of -c, when found
	positional wordTok // the script file, when the arguments name one
	attached   string  // what stands after the c, unless it can be options only
	found      bool
	stdin      bool // commands come from standard input: there is no other source
	ambiguous  bool // a word could not be resolved
}

// scanShellScriptFlag analyzes a shell invocation's arguments. It locates
// the script operand of a -c flag, honoring combined short-flag clusters
// (-lc), value-taking flags (-o option, bash -O shopt, long flags with
// values), "--" end-of-options, and -s/stdin mode. What stands after the c is
// more options, and the script is the first word that is none: bash -ce CMD,
// bash -c -e CMD.
func scanShellScriptFlag(shell string, rest []wordTok) (start shellStart) {
	run, input, attached := false, false, "" // -c and -s were given
	defer func() {
		if input && !run {
			start = shellStart{stdin: true}
		}
	}()
	for i := 0; i < len(rest); i++ {
		tok := rest[i]
		if run && (tok.dynamic || tok.text == "--" || tok.text == "-" || !strings.HasPrefix(tok.text, "-") && !strings.HasPrefix(tok.text, "+")) {
			if tok.text == "--" || tok.text == "-" {
				if i++; i == len(rest) {
					break
				}
			}
			return shellStart{script: rest[i], found: true, attached: attached}
		}
		if tok.dynamic {
			// bash -n "$file" reads the file and runs nothing.
			check := tok.single && i == len(rest)-1 && syntaxCheckOnly(rest[:i])
			return shellStart{ambiguous: !check}
		}
		if tok.text == "--" {
			if i+1 < len(rest) {
				return shellStart{positional: rest[i+1]} // positional after --
			}
			return shellStart{stdin: true}
		}
		if tok.text == "--help" || tok.text == "--version" {
			// Prints and exits; treat like a benign positional.
			return shellStart{positional: tok}
		}
		if strings.HasPrefix(tok.text, "--") {
			flag := tok.text
			joined := false
			if idx := strings.IndexByte(flag, '='); idx >= 0 {
				flag, joined = flag[:idx], true
			}
			if shellLongValueFlags[shell][flag] {
				if joined {
					if len(tok.text) == len(flag)+1 {
						return shellStart{ambiguous: true}
					}
				} else {
					if i+1 >= len(rest) || rest[i+1].dynamic {
						return shellStart{ambiguous: true}
					}
					i++
				}
				continue
			}
			return shellStart{ambiguous: true}
		}
		if tok.text == "-" {
			return shellStart{stdin: true}
		}
		if strings.HasPrefix(tok.text, "+") && len(tok.text) > 1 && !strictFlagShells[shell] {
			if strings.HasSuffix(tok.text, "o") || strings.HasSuffix(tok.text, "O") {
				i++ // the name of the option it turns off
			}
			continue
		}
		if !strings.HasPrefix(tok.text, "-") {
			return shellStart{positional: tok} // script file positional
		}
		cluster := tok.text[1:]
		for j := 0; j < len(cluster); j++ {
			switch cluster[j] {
			case 'c':
				run = true
				if strictFlagShells[shell] {
					if j+1 < len(cluster) {
						return shellStart{script: wordTok{text: cluster[j+1:]}, found: true}
					}
					if i+1 < len(rest) {
						return shellStart{script: rest[i+1], found: true}
					}
					return shellStart{stdin: true}
				}
				if !shellOptionLetters(cluster[j+1:]) {
					attached = cluster[j+1:]
					j = len(cluster)
				}
			case 's':
				// -s reads commands from standard input, unless -c names some.
				input = true
			case 'o', 'O':
				// -o option-name / bash -O shopt_option: value is attached
				// or the next token.
				if j+1 == len(cluster) {
					i++
				} else if run {
					return shellStart{ambiguous: true, attached: attached} // bash and zsh differ here
				}
				j = len(cluster) // value consumes the rest of the cluster
			default:
				// POSIX single-letter shell options are valueless, so
				// letters are safe to skip for POSIX shells. For strict
				// shells (fish/pwsh/nu/...) letter options may take values,
				// so any unrecognized option is ambiguous. Non-letter
				// characters (digits, punctuation) are never standard
				// options and are always ambiguous. Both fail closed.
				if strictFlagShells[shell] {
					return shellStart{ambiguous: true}
				}
				if !((cluster[j] >= 'a' && cluster[j] <= 'z') || (cluster[j] >= 'A' && cluster[j] <= 'Z')) {
					return shellStart{ambiguous: true}
				}
			}
		}
	}
	if attached != "" {
		return shellStart{script: wordTok{text: attached}, found: true}
	}
	return shellStart{stdin: true} // no script source: stdin
}

// shellOptionLetters reports a cluster that a shell can read as options only.
func shellOptionLetters(cluster string) bool {
	return !strings.ContainsFunc(cluster, func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') })
}
