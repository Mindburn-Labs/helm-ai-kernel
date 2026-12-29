package shellscan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"mvdan.cc/sh/v3/syntax"
)

const (
	// maxNamedFiles bounds the files that one call can name.
	maxNamedFiles = 4096
	// maxNamedBytes is how much of a named file is read. Of a larger one its
	// size and the time of its last change stand for the rest.
	maxNamedBytes = 64 << 20
)

// changingFiles are what a running program writes to all the time. A yes that
// ended with each of their changes could never be used.
var changingFiles = names(".db .sqlite .sqlite3 .db-wal .db-shm .sqlite-wal .sqlite-shm .log .jsonl .ndjson .pid .lock .sock")

// maxNamedTotal is how much of all the named files together is read.
const maxNamedTotal = 512 << 20

// FilesSHA256 is one digest of the files that the call was judged with and of
// those that its words name, each with its name and content, or "" when there
// are none. It covers the scripts that the text starts, what they load, what a
// package script or a Makefile names, and any other file whose name is a word, a
// part of one, an operand of a redirect, the value of a variable or a string in
// a program that is read, but for databases and logs. A name
// that is not written out, such as "$HOME/a.sh" or *.sh, is worked out as far
// as it can be. Files that a program finds by itself are not among them.
//
// every is false when the words of the call can name a file that is not
// covered: a part of them shows only when the call runs, they name a folder, a
// database, a log or a pipe, or more than is read here. What is in a folder is
// not covered on purpose: programs write there all the time, so a yes that ended
// with each change could never be used. The digest says too whether every file is
// covered, so an answer to a question that did not say so is none to one that does.
//
// The named files are read when this is called, so only a caller that needs the
// digest pays for it.
func (s Seen) FilesSHA256() (digest string, every bool) {
	if s.files == nil {
		return "", true
	}
	return s.files()
}

// name keeps a word that can hold the names of files, in the folder they are
// relative to. written is false for a word that is not written out, and folder
// is true for one that can name a folder for the files in it.
func (b *workBudget) name(word, dir string, written, folder bool) {
	if !written || word == "" {
		return
	}
	if len(word) > 4096 { // It can still be a list of names.
		b.loose = b.loose || b.naming && !strings.ContainsAny(word, " \t\n")
		return
	}
	names := []string{word}
	if strings.Contains(word, "://") && strings.Contains(word, ",") { // a=file://x,b=file://y
		names = append(names, strings.Split(word, ",")...)
	}
	if len(word) > 2 && word[0] == '-' && word[1] != '-' {
		names = append(names, word[2:]) // -fx
	}
	for _, part := range slices.Clone(names) {
		for rest, ok := part, true; ok; { // --file=x and --from-file=key=x
			if _, rest, ok = strings.Cut(rest, "="); ok {
				names = append(names, rest)
			}
		}
	}
	for _, name := range slices.Clone(names) { // -f a,b and -v a:b
		if strings.ContainsAny(name, ",:") && !strings.Contains(name, "://") {
			names = append(names, strings.FieldsFunc(name, func(r rune) bool { return r == ',' || r == ':' })...)
		}
	}
	for _, name := range slices.Clone(names) { // gh release create v1 x#label and curl -F a=@x;type=text/plain
		if at := strings.IndexAny(name, "#;"); at > 0 {
			names = append(names, name[:at], name[:strings.LastIndexAny(name, "#;")])
		}
	}
	for _, name := range names {
		name = strings.TrimLeft(name, "@<")                      // curl -d @x
		for _, scheme := range []string{"file://", "fileb://"} { // aws --zip-file fileb://x
			name = strings.TrimPrefix(name, scheme)
		}
		if !path.IsAbs(name) {
			if name == "" || dir == "" {
				continue
			}
			name = path.Join(dir, name)
		}
		name = path.Clean(name)
		if b.naming && !b.loose && !contains(openDevices, name) {
			if info, err := b.stat(name); err == nil && !info.Mode().IsRegular() {
				b.loose = folder || !info.IsDir()
			}
		}
		b.mention(name)
	}
}

// openDevices hold nothing, or what the call itself sends there.
var openDevices = names("/dev/null /dev/zero /dev/stdin /dev/stdout /dev/stderr /dev/tty /dev/random /dev/urandom")

func (b *workBudget) mention(file string) {
	switch {
	case b.mentioned[file]:
	case contains(changingFiles, strings.ToLower(path.Ext(file))):
		if info, err := b.stat(file); err == nil && info.Mode().IsRegular() {
			b.loose = true
		}
	case len(b.mentioned) >= maxNamedFiles:
		b.loose = true
	default:
		if b.mentioned == nil {
			b.mentioned = map[string]bool{}
		}
		b.mentioned[file] = true
	}
}

// quietPrograms open no file that their words name.
var quietPrograms = names("echo printf test [ [[ : true false exit return sleep kill wait export local readonly declare typeset read shift set unset cd pushd popd mkdir date")

// readAgain reads the text of the call once more, as the shell reads a script:
// variables, patterns and lists become the words that they stand for now. Only
// the files that it names are kept of it. The judgement of the call takes such a
// word for one that can be anything, and stays so.
func (c *collector) readAgain() *workBudget {
	work := newWorkBudget()
	work.naming, work.start, work.left = true, c.work.start, maxWork/2
	if c.work.databases != nil {
		work.environ = c.work.databases.environ
	}
	if strings.TrimSpace(c.work.typed) == "" {
		return work
	}
	again := &collector{parseOK: true, cwd: work.start, home: cmp.Or(c.home, work.environ["HOME"]), work: work, script: newScriptContext("sh", nil, nil)}
	text := readable.Replace(c.work.typed)
	again.dotGlob = strings.Contains(text, "dotglob") || strings.Contains(strings.ToLower(text), "globdots")
	again.readShell(text, "", 0)
	again.finishShell("", 0)
	work.loose = work.loose || again.script.unparsed || !again.parseOK || work.spent()
	return work
}

// nameWords keeps the files that the words of a command name, while the call is
// read again.
func (c *collector) nameWords(args []wordTok) {
	quiet := !args[0].dynamic && contains(quietPrograms, path.Base(slashPath(args[0].text)))
	for i, arg := range args {
		c.nameWord(arg, quiet, i > 0 && !quiet && !c.fromStrings && !namesATask(args, i))
	}
}

// taskRunners are given the name of a task, which is often that of a folder too:
// "npm test", "make docs". Bun is none of them: "bun src" starts what is in src.
var taskRunners = names("npm pnpm yarn make gmake just task")

// namesATask reports a word that names a task or a branch and no folder.
func namesATask(args []wordTok, i int) bool {
	before := args[i-1].text
	if strings.ContainsAny(args[i].text, "/=") || strings.HasPrefix(args[i].text, "-") {
		return false
	}
	switch program := path.Base(args[0].text); {
	case program == "git":
		return i > 1 && args[1].text == "push" && !strings.HasPrefix(before, "-")
	case program == "make" || program == "gmake":
		return !strings.HasPrefix(before, "-")
	case program == "just" || program == "task":
		return i == 1 // The words behind it are given to the task.
	default:
		return contains(taskRunners, program) && (i == 1 || before == "run" || before == "run-script")
	}
}

// nameAssigned keeps the files that the value of a variable names. Where a
// command gets the variable, given is true: it may open them, and look into a
// folder.
func (c *collector) nameAssigned(n *syntax.Assign, given bool) {
	if !c.work.naming || n.Name == nil || n.Value == nil {
		return
	}
	if !given {
		_, given = c.work.environ[n.Name.Value]
		given = given || c.work.exportsAll || c.script.exported[n.Name.Value]
	}
	c.eachWorld(n, func() { c.nameValue(c.expandText(n.Value, false), given) })
}

// nameExported does so for a variable that was set before "export NAME".
func (c *collector) nameExported(name string) {
	if !c.work.naming {
		return
	}
	for _, value := range c.script.vars.values[name] {
		for _, text := range value.words {
			c.nameValue(text, true)
		}
	}
}

func (c *collector) nameValue(text string, given bool) {
	words := []string{text}
	if fields := strings.Fields(text); len(fields) > 1 { // NODE_OPTIONS="--require ./x.js"
		words = append(words, fields...)
	}
	for _, word := range words {
		c.nameWord(tokenOf(word), !given, given)
	}
}

// exportsLater matches the option of a shell that gives commands every variable.
var exportsLater = regexp.MustCompile(`\bset\s+-[a-zA-Z]*a|\ballexport\b`)

// givesVariables reports "export" and "declare -x".
func givesVariables(n *syntax.DeclClause) bool {
	return n.Variant.Value == "export" || slices.ContainsFunc(n.Args, func(arg *syntax.Assign) bool {
		if arg.Name != nil || arg.Value == nil {
			return false
		}
		option := arg.Value.Lit()
		return strings.HasPrefix(option, "-") && strings.Contains(option, "x")
	})
}

// nameWord keeps one of them. A program that is quiet opens no file, and only an
// argument, for which folder is true, names a folder for the files in it.
func (c *collector) nameWord(tok wordTok, quiet, folder bool) {
	b, text := c.work, tok.text
	switch {
	case strings.HasPrefix(cmp.Or(tok.raw, text), ownTemp):
		return // The call makes this file itself.
	case tok.dynamic, tok.several, tok.unread, tok.glob:
		// What a program puts together is not among the words of the call.
		b.loose = b.loose || !quiet && !c.fromStrings
		return
	}
	text = nativePath(text)
	if c.home != "" && strings.HasPrefix(text, "~/") {
		text = c.home + text[1:]
	}
	folders := c.folders()
	if c.cwdUnknown {
		b.loose = b.loose || !quiet && !c.fromStrings
		folders = append(folders, b.start)
	}
	for _, dir := range folders {
		b.name(text, dir, true, folder)
	}
}

func (c *collector) below(dir, name string) string {
	switch {
	case name == "" || len(name) > 4096:
		return ""
	case path.IsAbs(name):
		return path.Clean(name)
	case dir == "":
		return ""
	}
	return path.Join(dir, name)
}

// nameString keeps a string of a program that is the name of a file, from the
// folder of the program or from the one that it runs in.
func (c *collector) nameString(word, folder string) {
	if !strings.ContainsAny(word, "./") || strings.Contains(word, "://") {
		return
	}
	for _, dir := range append(c.folders(), folder) {
		file := c.below(dir, word)
		if file == "" || !c.work.spend(statementWork) {
			continue
		}
		if info, err := c.work.stat(file); err == nil && info.Mode().IsRegular() {
			c.work.mention(file)
		}
	}
}

// nameText reads a line that a package manager or make gives a shell.
func (d *databaseCall) nameText(text string) {
	b := d.c.work
	key := fmt.Sprintf("%s\x00%s\x00%v", d.dir, text, d.given)
	if !b.naming || b.lines[key] {
		return
	}
	if b.lines == nil {
		b.lines = map[string]bool{}
	}
	b.lines[key] = true
	given := map[string][]shellValue{}
	for name, value := range d.given {
		if given[name] = oneWord(readable.Replace(value)); value == atRunTime {
			given[name] = oneWord(markUnknown)
		}
	}
	child := d.c.scriptChild("sh", nil, given)
	child.cwd, child.cwdUnknown = d.dir, d.dir == ""
	child.readShell(readable.Replace(text), "", 0)
	child.finishShell("", 0)
	b.loose = b.loose || child.script.unparsed
}

func (c *collector) filesOf(seen *Seen) (string, bool) {
	named := func(word Word, dir string, known bool) {
		text, written := word.Literal()
		if !known {
			dir = ""
		}
		text = nativePath(text)
		if c.home != "" && strings.HasPrefix(text, "~/") {
			text = c.home + text[1:]
		}
		c.work.name(text, dir, written, false)
	}
	for _, call := range slices.Concat(seen.Calls, seen.InScripts) {
		named(call.Program, call.Dir, call.DirKnown)
		for _, arg := range call.Args {
			named(arg, call.Dir, call.DirKnown)
		}
	}
	loose := c.work.loose
	for _, file := range seen.Files {
		named(file.Word, file.Dir, file.DirKnown)
	}
	c.work.loose = loose // A log that the call writes is no input of it.
	again := c.readAgain()
	for _, file := range slices.Sorted(maps.Keys(again.mentioned)) { // Which ones fit is the same each time.
		c.work.mention(file)
	}
	c.work.loose = c.work.loose || again.loose
	all, files := sha256.New(), 0
	add := func(name string, content [sha256.Size]byte) {
		digest := sha256.Sum256([]byte(name))
		all.Write(digest[:])
		all.Write(content[:])
		files++
	}
	for _, readings := range []map[string][sha256.Size]byte{c.work.readings, again.readings} {
		for _, key := range slices.Sorted(maps.Keys(readings)) {
			add(key, readings[key])
		}
	}
	for _, file := range slices.Sorted(maps.Keys(c.work.mentioned)) {
		if content, ok := c.work.digestFile(file); ok {
			add("named "+file, content)
		}
	}
	if c.work.loose {
		add("not every file", [sha256.Size]byte{})
	}
	if files == 0 {
		return "", true
	}
	return "sha256:" + hex.EncodeToString(all.Sum(nil)), !c.work.loose
}

// digestFile is the digest of a regular file. ok is false when there is none.
func (b *workBudget) digestFile(file string) (digest [sha256.Size]byte, ok bool) {
	info, err := b.stat(file)
	if err != nil {
		b.loose = b.loose || !noSuchFile(err)
		return digest, false
	}
	if !info.Mode().IsRegular() {
		return digest, false
	}
	content := sha256.New()
	//nolint:gosec // G304: the call names the file, and only its digest is kept.
	handle, err := os.Open(file)
	if err != nil {
		b.loose = true
		fmt.Fprintf(content, "%s %d %d", unopened(err), info.Size(), info.ModTime().UnixNano())
		return [sha256.Size]byte(content.Sum(nil)), true
	}
	defer func() { _ = handle.Close() }()
	limit := min(maxNamedBytes, maxNamedTotal-b.digested)
	read, err := io.Copy(content, io.LimitReader(handle, limit))
	b.digested += read
	if err != nil || info.Size() > limit {
		b.loose = true
		fmt.Fprintf(content, "\x00%v %d %d", err != nil, info.Size(), info.ModTime().UnixNano())
	}
	return [sha256.Size]byte(content.Sum(nil)), true
}

// noSuchFile tells a file that is not there from one that nobody can look at.
func noSuchFile(err error) bool {
	if runtime.GOOS == "windows" { // It has many answers to a word that can be no name.
		return !errors.Is(err, fs.ErrPermission)
	}
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENAMETOOLONG)
}

var (
	// makesMore matches what a Makefile can take recipes, or names, from that are
	// not read here, and what gives its commands every variable.
	makesMore = regexp.MustCompile(`(?m)^ *(?:[-s]?include|export|load|define|vpath|VPATH)\b|^\.(?:RECIPEPREFIX|DEFAULT|ONESHELL|EXPORT_ALL_VARIABLES)|\$[({](?:shell|eval|file|guile)\b|^[^\t\n#:]*!=`)
	// makeShell matches the program that runs the recipes, and usualShell one
	// that is no file of the project.
	makeShell  = regexp.MustCompile(`(?m)^[^\t\n#]*\bSHELL\s*[:+?]*=[ \t]*([^\n#]*)`)
	usualShell = regexp.MustCompile(`^(?:/(?:usr/)?bin/env +(?:-S +)?)?(?:/(?:usr/|opt/homebrew/|usr/local/)?bin/)?(?:ba|z|da|k)?sh(?:\.exe)?(?: +-[\w-]+| +pipefail)*\s*$`)
	// makeNames matches the variables that make sets for one recipe, but for $@
	// and $<, which are filled in here.
	makeNames = regexp.MustCompile(`\$(?:[\^*?+%|]|[({][@<^*?+%|][DF]?[)}])`)
	// makePattern matches a rule for many names.
	makePattern = regexp.MustCompile(`(?m)^[^\t#=]*%[^=]*:`)
	// makeCondition matches the lines that can stand between those of a recipe.
	makeCondition = regexp.MustCompile(`^\s*(?:#|(?:ifdef|ifndef|ifeq|ifneq|else|endif)\b)`)
	// makeOption matches the options that change nothing in what make reads.
	makeOption = regexp.MustCompile(`^(?:-[sknBiwbmdjl0-9]+|--(?:silent|quiet|keep-going|always-make|no-print-directory|jobs(?:=\d+)?))$`)
)

// nameMade keeps the files that the recipes of "make name" name, or of the first
// target when none is given. What it cannot follow makes the call loose.
func (d *databaseCall) nameMade(words, targets []string, depth int) bool {
	work := d.c.work
	for _, word := range words[1:] {
		if strings.HasPrefix(word, "-") && word != "-C" && !makeOption.MatchString(word) || isComputed(word) {
			work.loose = true
		}
	}
	targets = slices.DeleteFunc(slices.Clone(targets), func(word string) bool { return strings.Trim(word, "0123456789") == "" }) // -j 8
	for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
		raw, problem := work.readScript(path.Join(d.dir, name), maxScriptBytes)
		if problem != "" {
			work.loose = work.loose || problem != scriptMissing
			continue
		}
		work.loose = work.loose || makesMore.Match(raw) || slices.ContainsFunc(makeShell.FindAllSubmatch(raw, -1), func(set [][]byte) bool { return !usualShell.Match(set[1]) })
		lines := strings.Split(strings.ReplaceAll(string(raw), "\\\n", " "), "\n")
		if len(targets) == 0 {
			targets = firstTarget(lines)
			work.loose = work.loose || len(targets) == 0
		}
		done := map[string]bool{}
		for len(targets) > 0 {
			target := targets[0]
			if targets = targets[1:]; done[target] {
				continue
			}
			if done[target] = true; len(done) > 50 || !work.spend(len(raw)) {
				work.loose = true
				break
			}
			needs, ruled, made := d.nameRecipe(lines, target, depth)
			if targets = append(targets, needs...); !ruled { // It has to be a file that is there.
				_, err := work.stat(d.below(target))
				work.loose = work.loose || err != nil
				work.name(target, d.dir, true, false)
			}
			work.loose = work.loose || !made && makePattern.Match(raw)
		}
		return true
	}
	return false
}

// nameRecipe follows the lines of one target and lists what it needs. ruled says
// that a rule names it, and made that one has a recipe.
func (d *databaseCall) nameRecipe(lines []string, target string, depth int) (needs []string, ruled, made bool) {
	within, first := false, ""
	read := func(recipe string) {
		recipe = strings.ReplaceAll(strings.TrimLeft(recipe, "@-+ "), "$$", "\x00")
		recipe = strings.ReplaceAll(recipe, "$@", target)
		if first != "" {
			recipe = strings.ReplaceAll(recipe, "$<", first)
		}
		d.c.work.loose = d.c.work.loose || makeNames.MatchString(recipe) || strings.Contains(recipe, "$<")
		d.shellText(strings.ReplaceAll(recipe, "\x00", "$"), depth+1)
	}
	for _, line := range lines {
		recipe, indented := strings.CutPrefix(line, "\t")
		switch {
		case indented && within:
			made = true
			read(recipe)
		case indented, strings.TrimSpace(line) == "", makeCondition.MatchString(line):
		default:
			var names, more []string
			names, more, recipe = makeRule(line)
			if within = slices.Contains(names, target); within {
				ruled, made = true, made || strings.TrimSpace(recipe) != ""
				if needs = append(needs, more...); first == "" && len(needs) > 0 {
					first = needs[0]
				}
				read(recipe)
			}
		}
	}
	return needs, ruled, made
}

// makeRule reads "names: needs ; recipe". A line that sets a variable has no
// names.
func makeRule(line string) (names, needs []string, recipe string) {
	before, after, rule := strings.Cut(line, ":")
	if !rule || strings.Contains(before, "=") || strings.HasPrefix(strings.TrimLeft(after, ":"), "=") {
		return nil, nil, ""
	}
	after, recipe, _ = strings.Cut(strings.TrimPrefix(after, ":"), ";")
	after, _, _ = strings.Cut(after, " #")
	needs = slices.DeleteFunc(strings.Fields(after), func(word string) bool { return word == "|" })
	return strings.Fields(before), needs, recipe
}

// firstTarget is what make alone makes.
func firstTarget(lines []string) []string {
	for _, line := range lines {
		if strings.HasPrefix(line, "\t") || makeCondition.MatchString(line) {
			continue
		}
		if names, _, _ := makeRule(line); len(names) > 0 && !strings.HasPrefix(names[0], ".") && !strings.Contains(names[0], "%") {
			return names[:1]
		}
	}
	return nil
}
