package shellscan

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// This file judges a script file that a command runs. The file is read and
// refused when it is seen to delete data or to run text nobody read, or when it
// cannot be read. It is a search for plain deletes, not the rules of a typed
// command: under those nearly every ordinary build script would be refused. So
// a word computed at run time is not guessed at, and the file is judged as it is
// when the call is decided.

const (
	maxScriptBytes  = 1 << 20 // one script
	maxScriptsBytes = 4 << 20 // all the scripts of one classification
	maxScripts      = 64
	maxModuleBytes  = maxWork / searchWork // the local files a program loads: 12 MiB
	maxModules      = 10000                // files looked for, there or not
	maxViaBytes     = 512                  // the functions named on the way to a command
)

// workBudget bounds one classification as a whole: what it reads, builds and
// walks, counted in bytes. When it is used up, the reading stops and the call
// is refused. Every collector of a classification shares one.
type workBudget struct {
	left int
	// judged holds what each script run was found to do, by file, folder,
	// arguments and variables given.
	judged    map[string][]string
	files     map[string]bool
	fileBytes int
	modules   map[string]*programModule
	flow      *programFlow // the last program read
	refused   []ScriptFile // whose own text refuses the call
	// protected is what a script file that was read holds of the material the
	// caller's PathGuard protects.
	protected string
	scripted  []Command              // what the script files that were judged run
	contents  map[string]readContent // see readScript
	kept      int                    // bytes of them
	readings  map[string][sha256.Size]byte
	mentioned map[string]bool // see Seen.FilesSHA256
	// loose is true when the call can name a file that mentioned does not hold,
	// digested counts the bytes read of those, and start is where the call runs.
	loose    bool
	digested int64
	start    string
	// naming is true while readAgain reads the call. lines are what nameText has
	// read, and environ is that of the agent.
	naming bool
	// exportsAll is true when the text gives its commands every variable.
	exportsAll bool
	lines      map[string]bool
	environ    map[string]string
	absent     map[string]error // folders near the root, and how looking for one failed
	// record is what the call changes of what the caller keeps, and recordNamed
	// what its text names of it. instructions are the agent's own that it writes.
	record, recordNamed string
	typed               string // the command line
	closed              bool   // no file is looked up or read
	scriptCalls         []Call // Seen.InScripts
	scriptKeys          map[string]bool
	scriptWords         int
	scriptUnread        bool
	named               []Place // Seen.Named
	namedKeys           map[string]bool
	instructions        []string
	databases           *databaseLook
}

const (
	// maxWork is about 1.5 seconds, and enough for a check script that runs all
	// the tests of a large repository.
	maxWork = 192 << 20
	// statementWork is what one command costs besides its text.
	statementWork = 512
	// searchWork is what searching one byte of a program for all its patterns
	// costs, and flowWork what following its names costs besides.
	searchWork, flowWork = 16, 24
)

func newWorkBudget() *workBudget {
	return &workBudget{left: maxWork, judged: map[string][]string{}, files: map[string]bool{}, modules: map[string]*programModule{}}
}

// spend takes work out of the budget and reports whether any was left.
func (b *workBudget) spend(work int) bool {
	if b.left < work {
		b.left = -1
		return false
	}
	b.left -= work
	return true
}

func (b *workBudget) spent() bool { return b.left < 0 }

// lookUp is os.Stat, counted in tests.
var lookUp = os.Stat

// stat looks a file up. Whether the folder near the root that it is in exists
// is asked once: a script made for another machine names many files below
// /home, and macOS asks its automounter for each of them, which takes up to a
// fifth of a second.
func (b *workBudget) stat(file string) (os.FileInfo, error) {
	if b.closed {
		return nil, fs.ErrNotExist
	}
	near := file
	if names := strings.SplitN(file, "/", 4); len(names) == 4 && names[0] == "" {
		near = strings.Join(names[:3], "/")
	}
	failed, asked := b.absent[near]
	if !asked && near != file {
		if _, err := lookUp(near); errors.Is(err, fs.ErrNotExist) {
			failed = err
		}
		if b.absent == nil {
			b.absent = map[string]error{}
		}
		b.absent[near] = failed
	}
	if failed != nil {
		return nil, failed
	}
	return lookUp(file)
}

// opensDevice reports a file that gives what is sent to it, such as a pipe, or a
// link to one. What a process has open, as /dev/stdin and /dev/fd/3 name it, is
// another file for the hook than for the program, and may not be there at all.
func (b *workBudget) opensDevice(file string, info os.FileInfo) bool {
	if info != nil && !info.Mode().IsRegular() && !info.IsDir() {
		return true
	}
	if _, err := b.stat(path.Dir(file)); err != nil {
		return false
	}
	for range 40 {
		target, err := os.Readlink(file)
		if err != nil {
			return false
		}
		if !path.IsAbs(target) {
			target = path.Dir(file) + "/" + target
		}
		folder, name := path.Split(target)
		if folder, err = filepath.EvalSymlinks(folder); err != nil {
			return false
		}
		if file = path.Join(folder, name); underDir(file, "/dev") || underDir(file, "/proc") {
			return true
		}
	}
	return true
}

// scriptHow says how a command runs a file.
type scriptHow int

const (
	scriptNamed    scriptHow = iota // given to an interpreter
	scriptSourced                   // read into the calling shell
	scriptExecuted                  // run by its own name
)

// judgeScript reads the file name runs as a program of language lang, or as
// its first line says when lang is empty.
func (c *collector) judgeScript(name wordTok, lang string, args []wordTok, how scriptHow, via string, depth int) {
	// Seen holds the command that starts the script in full, whatever is found
	// in the file.
	decisions := c.decisions
	defer func() { c.decisions = decisions }()
	base := path.Base(slashPath(name.text))
	file := nativePath(name.text)
	if c.home != "" && strings.HasPrefix(file, "~/") {
		file = c.home + file[1:]
	}
	switch {
	case name.dynamic || name.glob:
		c.refuseScript(base, "is named at run time")
		return
	case !path.IsAbs(file) && (c.cwd == "" || c.cwdUnknown):
		c.refuseScript(base, "cannot be located")
		return
	case c.remote: // named in a command another machine runs
		return
	case path.IsAbs(file) || len(c.elsewhere) == 0:
		c.judgeFile(c.normalizedPath(file), lang, args, how, via, depth)
		return
	}
	// The script may stand in any of several folders: each that holds the file
	// is looked at.
	here := c.save()
	var ends []shellState
	for _, dir := range c.folders() {
		target := path.Join(dir, file)
		if _, err := c.work.stat(target); err != nil && !c.overwritten(target) {
			continue
		}
		c.restore(here)
		c.cwd, c.elsewhere = dir, nil
		c.judgeFile(target, lang, args, how, via, depth)
		ends = append(ends, c.save())
	}
	c.restore(here)
	switch {
	case len(ends) == 0:
		c.judgeFile(c.normalizedPath(file), lang, args, how, via, depth)
	case how == scriptSourced:
		c.merge(ends...)
	}
}

func (c *collector) isFolder(file string) bool {
	info, err := c.work.stat(file)
	return err == nil && info.IsDir()
}

// folderPrograms are the files an interpreter of language lang starts when it
// is given the folder that holds them.
func (c *collector) folderPrograms(folder, lang string) (files []string) {
	var names []string
	switch lang {
	case "python":
		names = []string{"__main__.py"}
	case "js":
		names = []string{"index.js", "index.cjs", "index.mjs"}
		var manifest struct{ Main string }
		if raw, problem := c.work.readScript(path.Join(folder, "package.json"), maxScriptBytes); problem == "" && json.Unmarshal(raw, &manifest) == nil && manifest.Main != "" {
			names = append(names, manifest.Main, manifest.Main+".js", path.Join(manifest.Main, "index.js"))
		}
	}
	for _, name := range names {
		if info, err := c.work.stat(path.Join(folder, name)); err == nil && info.Mode().IsRegular() {
			files = append(files, path.Join(folder, name))
		}
	}
	return files
}

func (c *collector) refuseScript(base, why string) {
	c.decideOrRefuseScript(fmt.Sprintf("script file %.80q %s (fail-closed)", base, why))
}

func (c *collector) judgeFile(file, lang string, args []wordTok, how scriptHow, via string, depth int) {
	base := path.Base(file)
	refuse := func(why string) { c.refuseScript(base, why) }
	before := c.origin()
	if c.trusted {
		// What the script did itself is in the text that is trusted. A file it
		// runs is still one the caller vouches for, or is judged.
		refuse = func(why string) { c.report(fmt.Sprintf("script file %.80q %s", base, why)) }
	}
	// A file this line writes is read as nothing, wherever it is.
	written := before.overwritten(file) || before.handled[file]
	changed, built := c.handled[file]
	switch {
	case how == scriptExecuted && built && !changed: // a compiled program
		return
	case !written && how == scriptExecuted && c.installedTool(file):
		return
	case !written && how == scriptSourced && c.ownEnvironment(file):
		c.doubtTemporaries()
		return
	case written || c.mayRewrite && c.script == nil:
		c.work.loose = true // What runs is not what is there now.
		if c.script != nil {
			refuse("is written, fetched or given to a program by an earlier command, so what runs is not what is read now")
			return
		}
		refuse("can be changed by an earlier command on this line, so run it on its own line")
		return
	}
	limit := int64(maxScriptBytes)
	if c.trust != nil {
		limit = maxModuleBytes
	}
	content, problem := c.work.readScript(file, limit)
	if how == scriptNamed && problem != "" && c.isFolder(file) {
		if starts := c.folderPrograms(file, lang); len(starts) > 0 {
			for _, start := range starts {
				c.judgeFile(start, lang, args, how, via, depth)
			}
			return
		}
	}
	given := c.givenVariables()
	trusted, vouched := false, false
	if problem == "" {
		trusted, vouched = c.trusts(file, content, args, given)
		if len(content) > maxScriptBytes && !trusted && !isBinary(content) {
			problem = "is too large to read"
		}
	}
	mayAppear := c.mayRewrite && underDir(file, c.cwd)
	if how == scriptExecuted && c.fromStrings {
		// A program's list of file names is data, unless the file can be run. A
		// sentence that begins with a folder is data too: sh, which runs the text
		// of a program, does not go into a folder that is given as a command.
		info, err := c.work.stat(file)
		if err != nil || info.IsDir() && depth <= 1 || info.Mode()&0o111 == 0 && !bytes.HasPrefix(content, []byte("#!")) {
			return
		}
	}
	if (how == scriptSourced || how == scriptNamed && c.trusted && lang != "python") && problem != "" && c.isFolder(file) {
		// No shell sources a folder, and one that holds no program starts none.
		// An empty name, for a variable that is not set, is the present folder.
		problem = scriptMissing
	}
	switch {
	case problem == "" && isBinary(content) && !bytes.HasPrefix(content, []byte("#!")):
		if how != scriptExecuted && !trusted {
			refuse("is not a text file")
		}
		return
	case problem == scriptMissing && how == scriptExecuted && c.builtEarlier():
		return // the program an earlier command builds
	case problem == scriptMissing && (how == scriptSourced || c.trusted || c.script != nil && !mayAppear):
		// An optional file a script reads if it is there does nothing when not.
		// A script also names many files that are elsewhere: in a container, on
		// a server, or built by another step. Running a missing file does nothing.
		if how == scriptSourced {
			c.doubtTemporaries()
		}
		c.decide(fmt.Sprintf("script file %.80q %s (fail-closed)", base, problem))
		return
	case problem != "":
		refuse(problem)
		return
	}
	c.guardFile(content)
	if lang == "" {
		found := false
		if lang, found = shebangLanguage(content); !found {
			lang = "sh"
		} else if lang == "" {
			if !trusted {
				c.refuseFile(file, content)
				refuse("names an interpreter that is not read")
			}
			return
		}
	}
	c.work.files[file] = true
	if !trusted {
		c.work.fileBytes += len(content)
	}
	if len(c.work.files) > maxScripts || c.work.fileBytes > maxScriptsBytes || depth >= maxWrapperDepth {
		refuse("is one more script than a call may run")
		return
	}
	if how == scriptSourced && c.script != nil {
		if c.trusted && !trusted {
			c.endTrust(file, content)
		}
		before := len(c.seen)
		c.sourceShell(file, string(content), args, joinVia(via, "script "+base), depth)
		if len(c.seen) > before && !vouched {
			c.refuseFile(file, content)
		}
		return
	}

	key := strings.Join([]string{file, lang, c.cwd, fmt.Sprint(markedTexts(args)), fmt.Sprint(given), fmt.Sprint(c.remote, trusted, len(c.writtenPaths), len(c.handled))}, "\x00")
	c.work.spend(len(key))
	findings, judged := c.work.judged[key]
	if !judged {
		c.work.judged[key] = nil // a script that runs itself is not read again
		switch {
		case lang == "sh":
			findings = c.judgeShell(file, string(content), args, given, joinVia(via, "script "+base), depth, trusted)
		case trusted:
			findings = c.followProgram(lang, file, args, content)
		default:
			findings = c.judgeProgram(lang, file, args, content)
		}
		c.work.judged[key] = findings
	}
	if len(findings) == 0 {
		return
	}
	if !vouched {
		c.refuseFile(file, content)
	}
	reason := fmt.Sprintf("script file %.80q: %s", base, strings.Join(findings[:min(len(findings), 3)], ", "))
	if vouched && !trusted {
		reason += " (it did not change since the session began, but it is given something outside its repository, or a delete)"
	}
	if c.script == nil {
		reason += scriptAdvice(findings)
	}
	c.report(reason)
}

// scriptAdvice says what whoever wrote the script can do instead, so that it
// passes. What only the owner can decide is left to the owner.
func scriptAdvice(findings []string) string {
	var advice []string
	for _, way := range scriptWays {
		if way.finding.MatchString(strings.Join(findings, "\n")) {
			advice = append(advice, way.instead)
		}
	}
	if len(advice) == 0 {
		return "; if it is intended, ask the owner"
	}
	return "; " + strings.Join(advice, "; ") + "; if it is intended as it is, ask the owner"
}

var scriptWays = []struct {
	finding *regexp.Regexp
	instead string
}{
	{regexp.MustCompile(`recursive rm|rm of many|uses (?:rmtree|rmSync|rm\b)|walking directories`),
		"for a folder of its own, let the script make it with mktemp -d (Python: tempfile.mkdtemp) and remove that one: this passes"},
	{regexp.MustCompile(`uses (?:exec|eval|new Function)\b`),
		"instead of running the text of a file, import the file or run it as a command of its own: it is then read"},
	{regexp.MustCompile(`cannot be located|cannot be resolved|dynamic|computed`),
		"write out the paths of the scripts it runs, without variables from outside: they are then read"},
}

// doubtTemporaries stops taking a variable for a folder mktemp made, after a
// sourced file that was not read may have set it.
func (c *collector) doubtTemporaries() {
	if c.script == nil {
		return
	}
	for name, values := range c.script.vars.values {
		if slices.ContainsFunc(values, func(value shellValue) bool { return strings.Contains(strings.Join(value.words, " "), ownTemp) }) {
			c.set(name, joinValues(values, oneWord(markUnknown)))
		}
	}
	clear(c.script.temporary)
}

// decideOrRefuseScript decides a call on the command line, and inside a script
// also refuses the script: what cannot be read there would run unread.
func (c *collector) decideOrRefuseScript(reason string) {
	if c.script != nil {
		c.runsUnreadText(reason)
		return
	}
	c.decide(reason)
}

// judgeQueryFile reads the statements a database client is told to run.
func (c *collector) judgeQueryFile(client string, name wordTok) {
	if strings.ContainsAny(name.text, markUnknown+markUnread+markSeveral) {
		return // read again with the words that are not known taken as text
	}
	if name.dynamic || c.cwdUnknown {
		c.note(client + " runs a file that cannot be read")
		return
	}
	content, problem := c.work.readScript(c.normalizedPath(name.text), maxScriptBytes)
	switch {
	case problem != "":
		c.note(client + " runs a file that " + problem)
	case sqlStatementDeletes.Match(content):
		c.destroy(client + " runs a file that drops or deletes data")
	}
}

// judgeShell reads a shell script and returns what in it is seen to delete
// data or to run text nobody read.
func (c *collector) judgeShell(file, content string, args []wordTok, given map[string][]shellValue, via string, depth int, trusted bool) []string {
	child := c.scriptChild(file, args, given)
	child.trusted, child.began = trusted, c.origin()
	content = readable.Replace(content)
	child.dotGlob = child.dotGlob || strings.Contains(content, "dotglob") || strings.Contains(strings.ToLower(content), "globdots")
	child.readShell(content, via, depth+1)
	child.finishShell(via, depth+1)
	if child.script.unparsed && !child.trusted {
		child.seen = append(child.seen, "it cannot be read as a shell script")
	}
	c.work.protected = cmp.Or(c.work.protected, child.protectedPath)
	if child.sensitiveTarget != "" && !child.trusted {
		c.markSensitiveTarget(child.sensitiveTarget, "script write", SignalSensitiveTarget)
		child.seen = append(child.seen, "writes a protected file")
	}
	c.takeWrites(child)
	if child.script.changed != "" && len(child.seen) > 0 {
		return append([]string{loadsChanged(child.script.changed)}, child.seen...)
	}
	return child.seen
}

// sourceShell reads a script into the one that sources it: its functions,
// variables and folder are the caller's from there on.
func (c *collector) sourceShell(file, content string, args []wordTok, via string, depth int) {
	s := c.script
	if slices.Contains(s.sourcing, file) || !c.work.spend(len(content)) {
		return
	}
	seen, source, before := len(c.seen), s.source, c.alternatives("@")
	line, nested := s.line, s.nested
	s.sourcing, s.source, s.nested = append(s.sourcing, file), file, 0
	if len(args) > 0 {
		c.set("@", []shellValue{{words: markedTexts(args), list: true}})
	}
	c.readShell(readable.Replace(content), via, depth+1)
	if len(args) > 0 {
		c.set("@", before)
	}
	s.sourcing, s.source, s.line, s.nested = s.sourcing[:len(s.sourcing)-1], source, 0, nested
	if s.unparsed {
		s.unparsed = false
		c.note("it cannot be read as a shell script")
	}
	s.line = line
	for i := seen; i < len(c.seen); i++ {
		c.seen[i] = fmt.Sprintf("script file %.80q: %s", path.Base(file), c.seen[i])
	}
}

// scriptChild is a collector that reads the text of a script or program file,
// starting from what is known where it is run.
func (c *collector) scriptChild(file string, args []wordTok, given map[string][]shellValue) *collector {
	c.work.spend(64 * (len(c.writtenPaths) + len(c.handled) + len(c.env)))
	return &collector{
		parseOK: true, cwd: c.cwd, cwdUnknown: c.cwdUnknown,
		guard: c.guard, home: c.home, work: c.work,
		env: slices.Clone(c.env), writtenPaths: maps.Clone(c.writtenPaths), handled: maps.Clone(c.handled),
		dotGlob: c.dotGlob, script: newScriptContext(file, args, given), trust: c.trust,
	}
}

// givenVariables are the variables a script run now finds set.
func (c *collector) givenVariables() map[string][]shellValue {
	if c.script == nil {
		return c.given
	}
	given := map[string][]shellValue{}
	for name := range c.script.exported {
		if values, set := c.script.vars.values[name]; set {
			given[name] = values
		}
	}
	return given
}

// giveVariable keeps a variable a typed command sets, for the scripts it runs.
func (c *collector) giveVariable(n *syntax.Assign) {
	if n.Name == nil || n.Naked {
		return
	}
	value := wordTok{dynamic: true}
	if n.Value != nil && !n.Append {
		value = resolveWord(n.Value)
	}
	c.give(n.Name.Value, value)
}

// give keeps a variable for the scripts a typed command runs.
func (c *collector) give(name string, value wordTok) {
	if c.given == nil {
		c.given = map[string][]shellValue{}
	}
	c.given[name] = oneWord(readable.Replace(value.text))
	if value.dynamic {
		c.given[name] = oneWord(markUnknown)
	}
}

const (
	scriptMissing    = "is not there"
	scriptUnreadable = "cannot be read"
)

// unopened says why a file was not opened. One that is there but closed to this
// user may still run, by sudo.
func unopened(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return scriptUnreadable
	}
	return scriptMissing
}

// maxKeptBytes bounds what one classification keeps of the files it read.
const maxKeptBytes = 16 << 20

// readScript reads a file once for all the commands of a call that run it.
func (b *workBudget) readScript(file string, limit int64) ([]byte, string) {
	key := fmt.Sprintf("%d %s", limit, file)
	if kept, ok := b.contents[key]; ok {
		return kept.content, kept.problem
	}
	content, problem := b.readFile(file, limit)
	if size := len(content) + len(key); size <= maxKeptBytes-b.kept {
		if b.contents == nil {
			b.contents = map[string]readContent{}
		}
		b.contents[key] = readContent{content, problem}
		b.kept += size
	}
	return content, problem
}

type readContent struct {
	content []byte
	problem string
}

// readFile reads a regular file of at most limit bytes. A pipe or device is
// not opened: reading it could block or consume what the call would read. What
// was read, or why it was not, goes into Seen.FilesSHA256, for the call was
// judged with it.
func (b *workBudget) readFile(file string, limit int64) (content []byte, problem string) {
	defer func() {
		if b.readings == nil {
			b.readings = map[string][sha256.Size]byte{}
		}
		b.readings[fmt.Sprintf("%d %s", limit, file)] = sha256.Sum256(append([]byte(problem+"\x00"), content...))
	}()
	info, err := b.stat(file)
	if err != nil {
		b.loose = b.loose || !noSuchFile(err)
		return nil, unopened(err)
	}
	if !info.Mode().IsRegular() {
		return nil, "is not a regular file"
	}
	//nolint:gosec // G304: reading the script the caller is about to run is the purpose; the content is only searched.
	handle, err := os.Open(file)
	if err != nil {
		b.loose = b.loose || !noSuchFile(err)
		return nil, unopened(err)
	}
	defer func() { _ = handle.Close() }()
	content, err = io.ReadAll(io.LimitReader(handle, limit+1))
	if err != nil {
		b.loose = true
		return nil, scriptUnreadable
	}
	if int64(len(content)) > limit {
		b.name(file, "", true, false)
		if isBinary(content) {
			return content, ""
		}
		b.loose = true // What it names is not known.
		return nil, "is too large to read"
	}
	return content, ""
}

func isBinary(content []byte) bool {
	return bytes.IndexByte(content[:min(len(content), 8000)], 0) >= 0
}

// shebangLanguage reads the first line of a script. found is false without one;
// lang is empty for an interpreter whose language is not read.
func shebangLanguage(content []byte) (lang string, found bool) {
	line, _, _ := bytes.Cut(content, []byte("\n"))
	rest, found := bytes.CutPrefix(line, []byte("#!"))
	if !found {
		return "", false
	}
	fields := strings.Fields(string(rest))
	if len(fields) == 0 {
		return "", false
	}
	name := path.Base(fields[0])
	if name == "env" {
		name = ""
		for _, field := range fields[1:] {
			if !strings.HasPrefix(field, "-") && !strings.Contains(field, "=") {
				name = path.Base(field)
				break
			}
		}
	}
	return languageOf(name), true
}

// languageOf names the language of an interpreter.
func languageOf(interpreter string) string {
	name := strings.TrimRight(interpreter, "0123456789.")
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "yash":
		return "sh"
	case "python", "pypy":
		return "python"
	case "node", "nodejs", "deno", "bun", "tsx", "ts-node":
		return "js"
	case "ruby", "perl", "php", "lua", "tclsh":
		return name
	case "Rscript":
		return "r"
	case "osascript":
		return "applescript"
	case "awk", "gawk", "mawk", "nawk":
		return "awk"
	}
	return ""
}

var extensionLanguages = map[string]string{
	".py": "python", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js", ".jsx": "js",
	".rb": "ruby", ".pl": "perl", ".php": "php", ".lua": "lua", ".r": "r", ".sh": "sh", ".bash": "sh",
	".zsh": "sh", ".go": "go", ".tcl": "tclsh", ".exp": "tclsh", ".scpt": "applescript", ".applescript": "applescript",
}

// underDir reports a clean path at or below dir.
func underDir(file, dir string) bool {
	dir = strings.TrimSuffix(dir, "/")
	return dir != "" && (file == dir || strings.HasPrefix(file, dir+"/"))
}

// installedTool reports a program that a system or package manager put in a
// folder of the system. Running one by its path is running the tool, which its
// name decides. A plain file in a directory the user can write was put there by
// someone, and is read. So is what lies in the project, which can bring its own
// node_modules and vendor folders and the links in them.
func (c *collector) installedTool(file string) bool {
	if underDir(file, c.cwd) || underDir(file, c.repositoryRoot()) {
		return false
	}
	for _, dir := range []string{"/usr/local", "/opt", "/Applications", "/Library"} {
		if underDir(file, dir) {
			info, err := os.Lstat(file)
			return err == nil && info.Mode()&os.ModeSymlink != 0
		}
	}
	for _, dir := range []string{"/usr", "/bin", "/sbin", "/nix", "/System", "/snap"} {
		if underDir(file, dir) {
			return true
		}
	}
	return false
}

// ownEnvironment reports a file that sets up the user's own shell and that the
// hook refuses to let a call write: a startup file, a system one, or the nvm or
// SDKMAN loader, which are too large and general to judge.
func (c *collector) ownEnvironment(file string) bool {
	if (underDir(file, "/etc") || underDir(file, "/usr") && !underDir(file, "/usr/local")) && !underDir(file, c.cwd) {
		return true
	}
	if c.home != "" {
		for _, name := range []string{".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin"} {
			if file == path.Join(c.home, name) {
				return true
			}
		}
	}
	if name, below := strings.CutPrefix(file, c.home+"/"); below && c.home != "" {
		return slices.Contains([]string{".nvm/nvm.sh", ".config/nvm/nvm.sh", ".sdkman/bin/sdkman-init.sh"}, name)
	}
	return slices.Contains(systemLoaders, file)
}

// systemLoaders are the places where nvm and SDKMAN are for all users.
var systemLoaders = []string{
	"/opt/homebrew/opt/nvm/nvm.sh", "/usr/local/opt/nvm/nvm.sh", "/home/linuxbrew/.linuxbrew/opt/nvm/nvm.sh",
	"/usr/local/nvm/nvm.sh", "/usr/local/share/nvm/nvm.sh", "/opt/nvm/nvm.sh", "/usr/local/sdkman/bin/sdkman-init.sh",
}
