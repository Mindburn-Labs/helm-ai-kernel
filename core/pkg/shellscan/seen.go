package shellscan

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Seen is what a command line says it starts, command by command, whatever
// the classifier thinks of it. The classifier keeps a Command for what it
// decides on; Seen also holds the wrappers, the commands it stopped at and the
// words that are computed at run time, for a reader that asks what a call may
// do.
type Seen struct {
	Calls []Call
	// InScripts are the commands that the script files the text starts are seen
	// to hold, and the strings that are read as commands in a program, which is
	// a file or typed on the command line. Maybe is true for each: a script does
	// not run all it holds. A command whose program is computed at run time is
	// not among them.
	InScripts []Call
	// Named are the strings of one word in a program that is typed on the command
	// line, or whose file is not known from before the session: the files and the
	// addresses that it opens by itself are among them.
	Named []Place
	// Files are the operands of redirects.
	Files []Place
	// Sets is true when the text assigns a variable, defines a function or an
	// alias, or changes the environment of a command: a later command can then
	// be another one than its words say.
	Sets bool
	// Unread is true when a part of the text is in none of the calls: it does
	// not parse, nests too deep, or is larger than what is kept.
	Unread bool

	files func() (string, bool) // see FilesSHA256
}

// Call is one command as it is written, wrappers such as sudo included.
type Call struct {
	Program Word
	Args    []Word
	Via     string // the wrappers it stands in, outermost first
	// Dir is the working directory as far as the text changes it, and DirKnown
	// is false when it does so in a way that could not be followed.
	Dir      string
	DirKnown bool
	// Unread is true for a wrapper or a shell that starts something which could
	// not be read: that command is in none of the calls.
	Unread bool
	// Maybe is true for words that stand as arguments of another program, which
	// may run them as a command or not.
	Maybe bool

	words []wordTok
}

// Place is a file word and the directory it is relative to.
type Place struct {
	Word     Word
	Dir      string
	DirKnown bool
}

// Word is one word as far as it can be read. Written out in full it is Text.
// Otherwise Parts are its literal pieces, and any text can stand between two.
type Word struct {
	Text  string
	Parts []string
	// Open is true when the word can also give further words, as an unquoted
	// expansion does.
	Open bool
	// Glob is true when every gap is a filename pattern, so that none holds a
	// slash: *.html names files of one directory.
	Glob bool
}

// Literal returns a word that is written out in full.
func (w Word) Literal() (string, bool) { return w.Text, w.Parts == nil }

// unknownWord stands for any number of words with any text.
func unknownWord() Word { return Word{Parts: []string{"", ""}, Open: true} }

func (t wordTok) word() Word {
	switch {
	case t.shape != nil && len(t.shape.Parts) == 1 && !t.shape.Open:
		return Word{Text: t.shape.Parts[0]}
	case t.shape != nil:
		return *t.shape
	case t.dynamic || t.glob:
		return markedWord(t)
	}
	return Word{Text: t.text}
}

// markedWord is a word of a script file: its text is worked out as far as the
// script says it, with a mark for each part that is not.
func markedWord(t wordTok) Word {
	parts := strings.Split(strings.NewReplacer(markUnread, markUnknown, markSeveral, markUnknown).Replace(t.markedText()), markUnknown)
	if len(parts) < 2 || strings.Join(parts, "") == "" {
		return unknownWord()
	}
	return Word{Parts: parts, Open: !t.single}
}

// Bounds on what is kept of one command line. Past them the rest is unread.
const (
	maxSeenCalls = 512
	maxSeenWords = 16384

	maxScriptCalls = 2048
	maxScriptWords = 65536
)

// see keeps a command before it is classified and returns its place in the
// list, or -1 when it did not fit.
func (c *collector) see(args []wordTok, via string) int {
	if c.work.naming {
		c.nameWords(args)
	}
	if c.script != nil {
		c.work.seeInScript(c.callOf(args, via))
		return -1
	}
	c.viewWords += len(args)
	if len(c.view.Calls) >= maxSeenCalls || c.viewWords > maxSeenWords {
		c.view.Unread = true
		return -1
	}
	c.view.Calls = append(c.view.Calls, c.callOf(args, via))
	return len(c.view.Calls) - 1
}

func (c *collector) callOf(args []wordTok, via string) Call {
	call := Call{Program: args[0].word(), Via: via, Dir: c.cwd, DirKnown: !c.cwdUnknown, words: args}
	call.Args = make([]Word, len(args)-1)
	for i, arg := range args[1:] {
		call.Args[i] = arg.word()
	}
	return call
}

// seeInScript keeps a command of a script file once.
func (b *workBudget) seeInScript(call Call) {
	if _, ok := call.Program.Literal(); !ok || b.scriptWords > maxScriptWords {
		return
	}
	key := fmt.Sprint(call.Dir, call.DirKnown, call.Program, call.Args)
	if b.scriptKeys[key] || !b.spend(len(key)) {
		return
	}
	if b.scriptKeys == nil {
		b.scriptKeys = map[string]bool{}
	}
	b.scriptKeys[key] = true
	call.Maybe, call.words = true, nil
	b.scriptCalls = append(b.scriptCalls, call)
	if b.scriptWords += len(call.Args) + 1; len(b.scriptKeys) > maxScriptCalls || b.scriptWords > maxScriptWords {
		b.scriptWords = maxScriptWords + 1 // the rest is not kept
		b.unreadInScript()
	}
}

// seeStrings keeps what a program names. It opens files from the working
// directory, and loads others from its own folder, when it is a file.
func (c *collector) seeStrings(lang, folder string, code []byte) {
	text := uncommented(programLanguages[lang].comment, code)
	for _, span := range stringLiteral.FindAllIndex(text, maxProgramCommands) {
		word := strings.Trim(unescaped(lang, text[:span[0]], string(text[span[0]+1:span[1]-1]), text[span[0]]), "\"'")
		if word == "" || len(word) > 4096 || strings.ContainsAny(word, " \t\r\n") {
			continue
		}
		if c.work.naming {
			c.nameString(word, folder)
		}
		place := Place{Word: Word{Text: word}, Dir: c.cwd, DirKnown: !c.cwdUnknown}
		if len(c.work.named) < maxProgramCommands && !c.work.namedKeys[word+"\x00"+c.cwd] {
			if c.work.namedKeys == nil {
				c.work.namedKeys = map[string]bool{}
			}
			c.work.namedKeys[word+"\x00"+c.cwd] = true
			c.work.named = append(c.work.named, place)
		}
	}
}

// unreadInScript keeps that a script runs something which was not read: it may
// be any command.
func (b *workBudget) unreadInScript() {
	b.loose = true
	if !b.scriptUnread {
		b.scriptUnread = true
		b.scriptCalls = append(b.scriptCalls, Call{Program: unknownWord(), Maybe: true, Unread: true})
	}
}

// runsUnreadText says that a script gives a shell text which was not read. What
// the owner's own script gives is left to the owner.
func (c *collector) runsUnreadText(reason string) {
	c.note(reason)
	if !c.trusted {
		c.work.unreadInScript()
	}
}

// seeEnd looks at the last command one classifyTokens call saw. When it starts
// another one, the classifier made a decision about it and no later command
// was seen, what it starts was not read.
func (c *collector) seeEnd(last, decided int) {
	input := c.inputRead // its commands came in on standard input and were read
	c.inputRead = false
	switch {
	case c.decisions == decided:
	case last < 0:
		c.view.Unread = true
	case last == len(c.view.Calls)-1:
		call := &c.view.Calls[last]
		if input && !slices.ContainsFunc(call.Args, func(w Word) bool { return w.Parts != nil }) {
			return
		}
		if name, ok := call.Program.Literal(); ok && (startsCommand(path.Base(path.Clean(name))) || c.isWrittenPath(name)) {
			call.Unread = true
		}
	}
}

// startsCommand reports a program whose arguments name a command that it runs.
func startsCommand(name string) bool {
	switch name {
	case "sudo", "doas", "env", "nice", "nohup", "time", "command", "builtin", "stdbuf", "setsid", "exec",
		"xargs", "busybox", "eval", "trap", ".", "source":
		return true
	}
	return isExecutorWrapper(name) || shellNames[name]
}

func (c *collector) seeRedirect(r *syntax.Redirect) {
	switch r.Op {
	case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc, syntax.DplIn:
		return // text or a descriptor
	}
	if r.Word == nil {
		return
	}
	if c.work.naming && c.script != nil && (r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut) {
		c.eachWorld(r.Word, func() {
			for _, tok := range c.expandWord(r.Word) {
				c.nameWord(tok, false, false)
			}
		})
	}
	tok := shaped(r.Word, resolveWord(r.Word))
	if r.Op == syntax.DplOut && !tok.dynamic && (tok.text == "-" || fileDescriptor(tok.text)) {
		return
	}
	c.view.Files = append(c.view.Files, Place{Word: tok.word(), Dir: c.cwd, DirKnown: !c.cwdUnknown})
}

// shaped adds to a word that is not written out in full what is known of it.
func shaped(w *syntax.Word, tok wordTok) wordTok {
	switch {
	case mayBrace(w) && hasBraceExpansion(w):
		word := unknownWord()
		tok.shape = &word
	case tok.dynamic || tok.glob:
		word := wordShape(w)
		tok.shape = &word
	}
	return tok
}

func mayBrace(w *syntax.Word) bool {
	return slices.ContainsFunc(w.Parts, func(part syntax.WordPart) bool {
		lit, ok := part.(*syntax.Lit)
		return ok && strings.Contains(lit.Value, "{")
	})
}

// wordShape splits a word at what the shell computes: expansions,
// substitutions, filename patterns and the quotes that decode or translate.
func wordShape(w *syntax.Word) Word {
	var parts []string
	open, globs := false, 0
	var piece strings.Builder
	gap := func() {
		parts = append(parts, piece.String())
		piece.Reset()
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			lastClose := strings.LastIndexByte(p.Value, ']')
			for i := 0; i < len(p.Value); i++ {
				switch b := p.Value[i]; {
				case b == '\\' && i+1 < len(p.Value):
					i++
					piece.WriteByte(p.Value[i])
				case b == '*' || b == '?':
					gap()
					if !strings.HasPrefix(p.Value[i:], "**") { // which can go down through directories
						globs++
					}
				case b == '[' && lastClose > i:
					gap()
					if !strings.Contains(p.Value[i:lastClose], "/") {
						globs++
					}
					i = lastClose
				default:
					piece.WriteByte(b)
				}
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				gap()
				continue
			}
			piece.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				gap()
				continue
			}
			for _, inner := range p.Parts {
				if lit, ok := inner.(*syntax.Lit); ok {
					piece.WriteString(unescapeDoubleQuoted(lit.Value))
				} else if text, ok := quotedHeredoc(inner); ok {
					piece.WriteString(text)
				} else {
					gap()
					open = open || mayBeList(inner)
				}
			}
		case *syntax.ArithmExp, *syntax.ProcSubst, *syntax.ExtGlob:
			gap()
		default:
			gap()
			open = true
		}
	}
	if parts != nil && strings.Contains(piece.String(), "[") {
		open = true // zsh reads "$list[@]" as a list; the parser sees a name and text.
	}
	return Word{Parts: append(parts, piece.String()), Open: open, Glob: globs > 0 && globs == len(parts)}
}

// quotedHeredoc reads "$(cat <<'EOF' ... EOF)", which is how agents write a
// text of several lines. It says what it holds; nothing is computed.
func quotedHeredoc(part syntax.WordPart) (string, bool) {
	subst, ok := part.(*syntax.CmdSubst)
	if !ok || len(subst.Stmts) != 1 || len(subst.Stmts[0].Redirs) != 1 {
		return "", false
	}
	stmt := subst.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 1 || call.Args[0].Lit() != "cat" {
		return "", false
	}
	redirect := stmt.Redirs[0]
	if redirect.Op != syntax.Hdoc || redirect.Hdoc == nil || redirect.N != nil {
		return "", false
	}
	quoted := len(redirect.Word.Parts) == 1
	if quoted {
		_, plain := redirect.Word.Parts[0].(*syntax.Lit)
		quoted = !plain
	}
	var text strings.Builder
	for _, part := range redirect.Hdoc.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok || !quoted && strings.Contains(lit.Value, `\`) {
			return "", false
		}
		text.WriteString(lit.Value)
	}
	return strings.TrimRight(text.String(), "\n"), true
}

// maxSeenNesting bounds how deep a command is looked for in the arguments of
// programs the scanner has no entry for.
const maxSeenNesting = 3

// whatIsSeen completes what the walk has kept: the commands that may stand in
// the arguments of other programs, and what an alias hides.
func (c *collector) whatIsSeen(nesting int) Seen {
	seen := &c.view
	seen.InScripts, seen.Named = c.work.scriptCalls, c.work.named
	seen.Unread = seen.Unread || !c.parseOK
	seen.files = func() (string, bool) { return c.filesOf(seen) }
	aliases := map[string]bool{}
	for i := range len(seen.Calls) {
		call := seen.Calls[i]
		full, ok := call.Program.Literal()
		if !ok {
			continue
		}
		name := path.Base(path.Clean(full))
		switch lower := strings.ToLower(name); {
		case lower != name && startsCommand(lower) && nesting < maxSeenNesting:
			// A file system that ignores case starts sudo for SUDO.
			c.seeMaybe(append([]wordTok{{text: lower}}, call.words[1:]...), call, nesting)
		case startsCommand(name):
			if name == "env" || name == "sudo" || name == "doas" {
				seen.Sets = seen.Sets || slices.ContainsFunc(call.words[1:], func(tok wordTok) bool { return strings.Contains(tok.text, "=") })
			}
		case name == "alias":
			for _, tok := range call.words[1:] {
				word, _, isAlias := strings.Cut(tok.text, "=")
				seen.Sets = seen.Sets || isAlias || tok.dynamic
				if isAlias {
					aliases[word] = true
				}
			}
		default:
			c.seeArguments(name, call, nesting)
		}
	}
	for i := range seen.Calls {
		if name, ok := seen.Calls[i].Program.Literal(); ok && aliases[name] {
			seen.Calls[i].Program = unknownWord()
		}
	}
	return *seen
}

// seeArguments keeps the commands that may stand in the arguments of a
// program. A computed word is taken as a command only where one has to stand.
func (c *collector) seeArguments(name string, call Call, nesting int) {
	from, always := commandArguments(name, call.words[1:])
	if from < 0 || nesting >= maxSeenNesting {
		return
	}
	for i := from; i < len(call.Args); i++ {
		tok, rest := call.words[1+i], call.words[1+i:]
		switch base := strings.ToLower(path.Base(path.Clean(tok.text))); {
		case tok.dynamic || tok.glob:
			if always || from > 0 && i == from {
				c.keepMaybe(Call{Program: tok.word(), Args: call.Args[i+1:], words: rest}, call)
			}
		case strings.HasPrefix(tok.text, "-") || tok.text == "":
		case strings.ContainsAny(tok.text, " \t\n"):
			sub := c.apart(call)
			sub.classifyString(tok.text, "", 0)
			if sub.parseOK {
				c.keepSeen(sub, call, nesting)
			}
		case startsCommand(base):
			c.seeMaybe(append([]wordTok{{text: base}}, rest[1:]...), call, nesting)
			return
		default:
			c.keepMaybe(Call{Program: tok.word(), Args: call.Args[i+1:], words: rest}, call)
		}
	}
}

// seeMaybe reads words that may be a command of their own, apart from the
// classification of the call.
func (c *collector) seeMaybe(words []wordTok, from Call, nesting int) {
	sub := c.apart(from)
	sub.classifyTokens(words, "", 0)
	c.keepSeen(sub, from, nesting)
}

// apart is a collector for words that are only looked at: it opens no file, and
// what it decides is not the decision of the call.
func (c *collector) apart(from Call) *collector {
	work := newWorkBudget()
	work.closed = true
	return &collector{parseOK: true, cwd: from.Dir, cwdUnknown: !from.DirKnown, home: c.home, writtenPaths: c.writtenPaths, work: work}
}

func (c *collector) keepSeen(sub *collector, from Call, nesting int) {
	seen := sub.whatIsSeen(nesting + 1)
	c.view.Unread = c.view.Unread || seen.Unread
	c.view.Files = append(c.view.Files, seen.Files...)
	for _, call := range seen.Calls {
		c.keepMaybe(call, Call{Program: from.Program, Via: from.Via, Dir: call.Dir, DirKnown: call.DirKnown})
	}
}

func (c *collector) keepMaybe(call, from Call) {
	c.viewWords++
	if len(c.view.Calls) >= maxSeenCalls || c.viewWords > maxSeenWords {
		c.view.Unread = true
		return
	}
	via := joinVia(from.Via, path.Base(from.Program.Text))
	if call.Via != "" {
		via = joinVia(via, call.Via)
	}
	call.Via = via
	call.Dir, call.DirKnown, call.Maybe = from.Dir, from.DirKnown, true
	c.view.Calls = append(c.view.Calls, call)
}

// ordinaryPrograms do not run their arguments. A program that is missing here
// is taken as one that may.
var ordinaryPrograms = func() map[string]bool {
	names := map[string]bool{}
	for name := range strings.FieldsSeq(`
		: [ alias apk apt apt-get awk base64 basename bat bc break brew bun-install bzip2 cal cargo cat cd chflags chgrp
		chmod chown cksum cmp comm composer continue cp cut date dd defaults df diff dig dirname dnf dpkg du echo egrep
		exit export expr false fgrep file fold gcloud aws az gem gh glab go gofmt gradle grep gunzip gzip hash head
		hexdump host hostname id ifconfig install ip jar java javac jobs join jq kill killall less let ln local ls lsof
		make man md5 md5sum mdfind mkdir mktemp more mv mvn netstat nl nslookup open openssl pacman paste patch pbcopy
		pbpaste pgrep php ping pip pip3 pkill popd printenv printf ps psql pushd pwd read readlink readonly realpath
		return rg rm rmdir rsync rustc rustup scp sed seq set sftp sha1sum sha256sum shasum shift sleep sort split sqlite3
		stat strings sum swift sync tail tar tee terraform test touch tr trap tree true tsc tty type typeset umask unalias
		uname uniq unlink unset unzip vercel vim vi nano wait wc wget curl whereis which who whoami xxd yq yum zcat zip`) {
		names[name] = true
	}
	return names
}()

// commandRunners exist to run the command in their arguments.
var commandRunners = func() map[string]bool {
	names := map[string]bool{}
	for name := range strings.FieldsSeq(`
		watch caffeinate parallel npx bunx pnpx uvx hyperfine strace ltrace valgrind unbuffer script ssh sshpass entr
		faketime firejail bwrap sandbox-exec systemd-run runuser gosu su-exec tini dumb-init arch xcrun concurrently
		cross-env env-cmd dotenv dotenvx doppler infisical aws-vault chamber direnv tmux screen nodemon timelimit`) {
		names[name] = true
	}
	return names
}()

// runningWords name the argument after which a program that otherwise does not
// run its arguments does.
var runningWords = map[string][]string{
	"docker": {"run", "exec"}, "podman": {"run", "exec"}, "nerdctl": {"run", "exec"},
	"kubectl": {"exec", "run", "debug"}, "oc": {"exec", "run", "debug", "rsh"},
	"npm": {"exec", "x"}, "pnpm": {"exec", "dlx"}, "yarn": {"exec", "dlx"}, "bun": {"x"},
	"uv": {"run"}, "poetry": {"run"}, "pipenv": {"run"}, "pipx": {"run"}, "bundle": {"exec"},
	"mise": {"exec", "x"}, "asdf": {"exec"}, "op": {"run"}, "nix": {"run", "develop", "shell"},
	"git":  {"run", "foreach", "--exec", "-x", "for-each-repo", "filter-branch"},
	"find": {"-exec", "-execdir", "-ok", "-okdir"}, "gfind": {"-exec", "-execdir", "-ok", "-okdir"}, "bfs": {"-exec", "-execdir", "-ok", "-okdir"},
	"fd": {"-x", "-X", "--exec", "--exec-batch"}, "fdfind": {"-x", "-X", "--exec", "--exec-batch"},
}

// RunsCode reports whether a command runs a program or a file that its
// arguments name, so that its words alone do not say what it does.
func RunsCode(name string, args []string) bool {
	name = strings.ToLower(name)
	_, interpreter := interpreterSpecFor(name)
	_, other := scriptRunners[name]
	_, starts := startsProgram[name]
	if interpreter || other || starts || shellNames[name] || commandRunners[name] || projectRunners[name] || isExecutorWrapper(name) {
		return true
	}
	word, runs := runnerCommands[name]
	return slices.ContainsFunc(args, func(arg string) bool {
		return runs && arg == word || slices.Contains(runningWords[name], arg) || packageManagers[name] && (arg == "run" || arg == "run-script" || arg == "start" || arg == "test")
	})
}

// projectRunners run what a file of the project says, and packageManagers do
// it after some words.
var (
	projectRunners  = map[string]bool{"make": true, "gmake": true, "just": true, "task": true, "rake": true, "gradle": true, "gradlew": true, "mvn": true, "mvnw": true, "ant": true, "ninja": true, "bazel": true, "eval": true, "source": true, ".": true}
	packageManagers = map[string]bool{"npm": true, "pnpm": true, "yarn": true, "bun": true, "composer": true, "cargo": true, "go": true}
)

// commandArguments says from which argument on a program may run what it is
// given, or -1. always is true for a program that exists to do so.
func commandArguments(name string, args []wordTok) (from int, always bool) {
	name = strings.ToLower(name)
	if words, ok := runningWords[name]; ok {
		at := slices.IndexFunc(args, func(tok wordTok) bool { return slices.Contains(words, tok.text) })
		if at < 0 {
			return -1, false
		}
		return at + 1, false
	}
	if _, interpreter := interpreterSpecFor(name); interpreter || ordinaryPrograms[name] {
		return -1, false
	}
	return 0, commandRunners[name]
}
