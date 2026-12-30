package shellscan

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file reads a program in a language the classifier does not parse for
// the plain ways of deleting data, running another program or running code
// built at run time. It is a search of the text, not an analysis of what the
// program does.

type programRules struct {
	// comment starts a line that is not read.
	comment string
	// code finds what deletes, or runs code built at run time, wherever it is
	// written.
	code *regexp.Regexp
	// data finds calls on a client that delete: often ordinary code in a
	// module of an application, so only the run file is read for them.
	data *regexp.Regexp
	// walk and unlink together find a program that empties a tree one file at
	// a time. Deleting a single file passes, as a typed "rm file" does.
	walk, unlink *regexp.Regexp
	// spawn finds that a program runs other programs. What it is then seen to
	// run, in its strings and argument lists, is judged as a command.
	spawn *regexp.Regexp
	// imports finds the local files a program loads; its groups name them.
	imports *regexp.Regexp
}

const sqlDeletes = `(?i:\b(?:drop\s+(?:table|database|schema)(?:\s+if\s+exists)?|truncate(?:\s+table)?|delete\s+from)` +
	`\s+["'` + "`" + `\[]?[\w.{}$]+["'` + "`" + `\]]?(?:\s*,\s*["` + "`" + `]?[\w.{}$]+["` + "`" + `]?)*\s*(?:;|$|["'` + "`" + `)]|\bwhere\b|\bcascade\b|\brestart\b))`

// databaseDelete matches what programMatches says of a delete in a database.
var databaseDelete = regexp.MustCompile(`(?i)^line \d+: uses (?:drop (?:table|database|schema)|truncate|delete from|deleteMany|dropDatabase|drop_(?:all|database|collection|table)|flush(?:all|db)|destroy_all|delete_all)\b`)

var sqlStatementDeletes = regexp.MustCompile(`(?m)` + sqlDeletes)

var programLanguages = map[string]programRules{
	"python": {
		comment: "#",
		code: regexp.MustCompile(`\b(?:rmtree|removedirs|send2trash|__import__|__builtins__|__getattribute__|__subclasses__)\b` +
			`|\bgetattr\s*\(\s*(?:os|shutil|builtins)\b|\bos\s*\.\s*__dict__|\bglobals\(\)\s*\[|\bimport\s+builtins\b` +
			`|(?:^|[^.\w])(?:eval|exec|compile)\s*\(|\bmap\s*\(\s*os\.(?:remove|unlink|rmdir)\b|(?:^|[^.\w])sh\.rm\s*\(`),
		data: regexp.MustCompile(`\.(?:delete_\w+|begin_delete\w*|terminate_\w+|drop_database|drop_collection|drop_all|flushall|flushdb)\s*\(|\.drop\(\s*\)|\b(?:delete_bucket|delete_object|delete_objects|terminate_instances)\b` +
			`|\.(?:all|filter|exclude)\([^\n]*\)\.delete\s*\(|\.(?:[bB]ucket|[tT]able)\([^\n()]*\)\.delete\s*\(|\b(?:requests|httpx|session|client)\.delete\s*\(` +
			`|\bmethod\s*=\s*["'](?i:DELETE)["']|\brequest\(\s*["'](?i:DELETE)["']|` + sqlDeletes),
		walk:   regexp.MustCompile(`\bos\s*\.\s*(?:walk|scandir|listdir)\b|\b(?:glob|iglob|rglob|iterdir)\s*\(|\.walk\s*\(|(?:^|[^.\w])(?:walk|listdir|scandir)\s*\(`),
		unlink: regexp.MustCompile(`\bos\s*\.\s*(?:remove|unlink|rmdir)\b|\.(?:unlink|rmdir)\b|(?:^|[^.\w])(?:remove|unlink|rmdir)\s*\(`),
		spawn: regexp.MustCompile(`\b(?:subprocess|create_subprocess\w*|pexpect|plumbum|runpy)\b|\bos\s*\.\s*(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*)\b` +
			`|\bfrom\s+os\s+import\b[^\n#]*(?:\b(?:system|popen|exec\w*|spawn\w*)\b|\*)|\bimport\s+(?:os\s+as|pty|sh|invoke|fabric|paramiko)\b|\bfrom\s+(?:sh|invoke|fabric|paramiko)\b`),
		imports: regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+\(?[ \t]*([\w, \t]*)|import[ \t]+([\w. \t,]+))`),
	},
	"js": {
		comment: "//",
		code: regexp.MustCompile(`\b(?:rm|rmSync|rmdir|rmdirSync|remove)\s*\([^;]{0,200}?\brecursive\b|\brimraf\b` +
			`|\b(?:removeSync|emptyDirSync|emptyDir)\s*\(|\bfs(?:e|Extra)\s*\.\s*remove\s*\(|\bshell\s*\.\s*rm\s*\(` +
			`|(?:^|[^.\w])(?:eval|deleteSync|deleteAsync)\s*\(|\bnew\s+Function\b|\bfs(?:\.promises)?\s*\[|\bprocess\s*\.\s*binding\b|\bglobalThis\s*\[`),
		data: regexp.MustCompile(`\bDelete\w*Command\b|\bTerminateInstances\w*|\.(?:deleteObject|deleteObjects|deleteBucket|deleteMany|deleteTable|dropDatabase|terminateInstances)\s*\(` +
			`|\.(?:flushall|flushdb|flushAll|flushDb)\s*\(|\.drop\(\s*\)|\.from\(\s*["'][^"'\n]*["']\s*\)\s*\.delete\s*\(` +
			`|\baxios\s*\.\s*delete\s*\(|\bmethod\s*:\s*["'` + "`" + `](?i:DELETE)\b|` + sqlDeletes),
		walk:    regexp.MustCompile(`\b(?:readdir|readdirSync|opendir|opendirSync|glob|globSync|globby)\b`),
		unlink:  regexp.MustCompile(`\b(?:rm|rmSync|rmdir|rmdirSync|unlink|unlinkSync)\s*\(|\bDeno\s*\.\s*remove\b`),
		spawn:   regexp.MustCompile(`\b(?:child_process|execSync|execFile|execFileSync|execa|shelljs)\b|["']zx(?:/[\w]+)?["']|\b(?:from\s+|require\s*\(\s*)["'](?:bun|cross-spawn)["']|\bBun\s*\.\s*(?:spawn\w*|\$)|\bDeno\s*\.\s*(?:run|Command)\b|\b(?:spawn|spawnSync)\s*\(`),
		imports: regexp.MustCompile(`(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)["'](\.{1,2}(?:/[^"']*)?|/[^"']*)["']`),
	},
	"ruby": {
		comment: "#",
		code: regexp.MustCompile(`\b(?:rm_rf|rm_r|rmtree|remove_entry\w*|remove_dir|instance_eval|class_eval|__send__)\b` +
			`|(?:^|[^.\w])eval\s*[\( "']`),
		data:    regexp.MustCompile(`\.(?:destroy_all|delete_all|delete_bucket|delete_object|terminate_instances|drop_table)\b|` + sqlDeletes),
		walk:    regexp.MustCompile(`\bDir\s*(?:\[|\.\s*(?:glob|each|each_child|entries|children|foreach)\b)|\bFind\s*\.\s*find\b`),
		unlink:  regexp.MustCompile(`\b(?:File|Dir)\s*\.\s*(?:delete|unlink|rmdir)\b|\.(?:unlink|delete)\b|\bFileUtils\s*\.\s*(?:rm\w*|remove\w*)`),
		spawn:   regexp.MustCompile(`(?:^|[^.\w])(?:system|exec|spawn)\s*[\( "']|\bOpen3\b|\bIO\s*\.\s*popen\b|%x[\(\[{]|` + "`"),
		imports: regexp.MustCompile(`\b(?:require_relative\s*\(?\s*["']([^"']+)["']|(?:require|load)\s*\(?\s*["'](\.{1,2}/[^"']+)["'])`),
	},
	"perl": {
		comment: "#",
		code:    regexp.MustCompile(`\b(?:rmtree|remove_tree)\b|\beval\b\s*[^\s{]`),
		data:    regexp.MustCompile(sqlDeletes),
		walk:    regexp.MustCompile(`\b(?:glob|opendir|readdir|File::Find|finddepth)\b`),
		unlink:  regexp.MustCompile(`\b(?:unlink|rmdir)\b`),
		spawn:   regexp.MustCompile(`\b(?:system|exec|qx)\b|\bopen\s*\([^\n]*\||` + "`"),
		imports: regexp.MustCompile(`\b(?:require|do)\s*\(?\s*["']([^"']+\.p[lm])["']`),
	},
	"php": {
		comment: "//",
		code:    regexp.MustCompile(`\beval\s*\(|\barray_map\s*\(\s*["'](?:unlink|rmdir)["']`),
		data:    regexp.MustCompile(`->(?:delete|deleteObject|deleteBucket|forceDelete|dropIfExists)\s*\(|` + sqlDeletes),
		walk:    regexp.MustCompile(`\b(?:scandir|glob|opendir|readdir|RecursiveDirectoryIterator|DirectoryIterator)\b`),
		unlink:  regexp.MustCompile(`\b(?:unlink|rmdir)\s*\(|["'](?:unlink|rmdir)["']`),
		spawn:   regexp.MustCompile(`\b(?:exec|shell_exec|system|passthru|proc_open|popen)\s*\(|` + "`"),
		imports: regexp.MustCompile(`\b(?:include|require)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*)?["']/?([^"']+\.php)["']`),
	},
	"lua": {
		comment: "--", code: regexp.MustCompile(`\b(?:load|loadstring|dofile)\s*\(`),
		walk: regexp.MustCompile(`\blfs\s*\.\s*dir\b`), unlink: regexp.MustCompile(`\bos\s*\.\s*remove\b|\blfs\s*\.\s*rmdir\b`),
		spawn: regexp.MustCompile(`\bos\s*\.\s*execute|\bio\s*\.\s*popen`),
	},
	"r": {
		comment: "#", code: regexp.MustCompile(`\bunlink\s*\([^\n]*recursive|\beval\s*\(`), data: regexp.MustCompile(sqlDeletes),
		walk: regexp.MustCompile(`\b(?:list\.files|list\.dirs|dir)\s*\(`), unlink: regexp.MustCompile(`\b(?:unlink|file\.remove)\s*\(`),
		spawn: regexp.MustCompile(`\b(?:system|system2|shell)\s*\(`),
	},
	"applescript": {comment: "--", code: regexp.MustCompile(`(?i)\bdelete\b|\brun\s+script\b`), spawn: regexp.MustCompile(`(?i)\bdo\s+shell\s+script\b`)},
	"tclsh":       {comment: "#", code: regexp.MustCompile(`\beval\b|\bfile\s+delete\s+-force\b`), spawn: regexp.MustCompile(`\b(?:exec|spawn)\b`)},
	"awk":         {comment: "#", spawn: regexp.MustCompile(`\bsystem\s*\(|\|\s*getline|\bprint[^\n]*\|`)},
	"go": {
		comment: "//",
		code:    regexp.MustCompile(`\bos\s*\.\s*RemoveAll\b|\bsyscall\.(?:Rmdir|Exec)\b`),
		data:    regexp.MustCompile(`\.(?:DeleteBucket|DeleteObject|TerminateInstances)\s*\(|` + sqlDeletes),
		walk:    regexp.MustCompile(`\bfilepath\.Walk(?:Dir)?\b|\bos\.ReadDir\b|\bfs\.WalkDir\b`),
		unlink:  regexp.MustCompile(`\bos\.Remove\b|\bsyscall\.Unlink\b`),
		spawn:   regexp.MustCompile(`"os/exec"|\bexec\s*\.\s*Command`),
	},
}

var (
	stringLiteral = regexp.MustCompile(`(?s:""".*?"""|'''.*?''')|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`]*`")
	// wordList is a list of words written without quotes: %w[rm -r] and qw().
	wordList = regexp.MustCompile(`(?:%[wW]|\bqw)\s*[\[({<]([^\])}>]*)[\])}>]`)
	// commandText is a command written as a literal of its own: %x(), qx() and a heredoc.
	commandText = regexp.MustCompile(`(?:%x|\bqx)\s*[\[({<]([^\n]*)[\])}>]|(?s:<<[~-]?["']?SH["']?\)?\n(.*?)\n\s*SH\b)`)
	// tclCommand is one that Tcl or expect starts: exec rm -r data.
	tclCommand = regexp.MustCompile(`(?m)(?:^|[;{\["'])\s*(?:exec|spawn)\s+(?:-(?:noecho|ignore\w*|keepnewline|-)\s+)*([^\n;\]]*)`)
	// argumentSeparator is what may stand between two strings of one argument
	// list: ["rm", "-rf"] or execFile('rm', ['-rf']).
	argumentSeparator = regexp.MustCompile(`^[\s,\[\]\(]*$`)
)

// argumentValue is what stands in an argument list between two strings, or
// after the last one, when it is not a string.
var argumentValue = regexp.MustCompile(`^\s*\]?(?:\s*,[\s\[]*(?:\*|\.\.\.)?[A-Za-z_$][\w.$]*(?:\[[^\[\]\n]*\])?(?:\([^()\n]*\))?)+(?:\s*,[\s\[]*$|(\s*[\])]))`)

// commandPrograms do what the word after them says, so a program may keep their
// name in one place and give the rest in others.
var commandPrograms = names("git docker podman gh aws kubectl terraform helm gcloud az")

// maxProgramCommands bounds the strings of one program judged as commands.
const maxProgramCommands = 2000

// uncommented empties the lines of a program that are only a comment.
func uncommented(comment string, content []byte) []byte {
	var text bytes.Buffer
	for line := range bytes.Lines(content) {
		if comment == "" || !bytes.HasPrefix(bytes.TrimSpace(line), []byte(comment)) {
			text.Write(line)
		} else {
			text.WriteByte('\n')
		}
	}
	return text.Bytes()
}

// lineOf is the number of the line that holds a place in a text.
func lineOf(text []byte, at int) int { return 1 + bytes.Count(text[:at], []byte("\n")) }

// programMatches lists what a program's text is seen to delete or build at run
// time. run says the text is the file or command being run, not a module it
// loads.
func programMatches(lang string, content []byte, run bool, work *workBudget) []string {
	rules, ok := programLanguages[lang]
	if !ok {
		return []string{"its language is not read"}
	}
	text := uncommented(rules.comment, content)
	var found []string
	if lang == "js" && optionsRemoval.Match(text) && recursiveOption.Match(text) {
		found = append(found, "removes a tree with options set apart")
	}
	walks := rules.walk != nil && rules.walk.Match(text) && (rules.unlink.Match(text) || spawnedRemoval.Match(text))
	if walks || madeFolder.Match(text) {
		flow := readFlow(lang, rules, text, work)
		if walks {
			if at := flow.deletesListed(rules.unlink); at >= 0 {
				found = append(found, fmt.Sprintf("line %d: deletes files while walking directories", lineOf(text, at)))
			}
		}
		text = flow.withoutOwnRemovals()
	}
	if work.spent() {
		return nil // the call is refused as a whole
	}
	for _, pattern := range []*regexp.Regexp{rules.code, rules.data} {
		if pattern == nil || pattern == rules.data && !run {
			continue
		}
		for _, span := range pattern.FindAllIndex(text, 3) {
			// The pattern may begin with the character before the word.
			match := text[span[0]:span[1]]
			at := lineOf(text, span[1]-len(bytes.TrimLeft(match, " \t\n=;:,([{!&|+-\"'")))
			word := strings.TrimLeft(strings.Join(strings.Fields(string(match)), " "), " =;:,([{!&|+-\"'")
			if cut := strings.IndexAny(word, "(\"'`\n"); cut >= 0 {
				word = word[:cut]
			}
			if word = strings.TrimRight(word, " ;."); word == "" {
				continue
			}
			word = word[:min(len(word), 40)]
			if !slices.ContainsFunc(found, func(known string) bool { return strings.HasSuffix(known, ": uses "+word) }) {
				found = append(found, fmt.Sprintf("line %d: uses %s", at, word))
			}
		}
	}
	return found
}

var (
	optionsRemoval  = regexp.MustCompile(`\brm(?:Sync|dirSync|dir)?\s*\(\s*[^;{)\n]+,\s*[A-Za-z_$][\w$]*\s*\)`)
	recursiveOption = regexp.MustCompile(`=\s*\{[^}]*\brecursive\s*:\s*true`)
	madeFolder      = regexp.MustCompile(`\b(?:mkdtemp|mkdtempSync|TemporaryDirectory)\s*\(`)
)

// programCommands judges the commands a program that runs other programs is
// seen to hold: each string as a command line, and each list of strings as an
// argument list. dir is the
// folder of the program's file, and empty for a program typed in place. spawns
// says that the program runs other programs at all. Of a trusted program only
// the scripts it starts are looked at.
func (c *collector) programCommands(lang, dir string, content []byte, trusted bool) (found []string, spawns bool) {
	rules := programLanguages[lang]
	text := uncommented(rules.comment, content)
	if rules.spawn == nil || !rules.spawn.Match(text) {
		return nil, false
	}
	judge := c.scriptChild("", nil, nil)
	judge.fromStrings, judge.remote = true, c.remote
	if trusted {
		judge.trusted, judge.began = true, c.origin()
	}
	folders := c.programFolders(dir, text)
	loads := loadedFiles(rules, text)
	var flow *programFlow
	starts := func(at int) bool {
		if flow == nil {
			flow = readFlow(lang, rules, text, c.work)
		}
		return flow.reaches(spawnCall, at)
	}
	read := 0
	var group []string
	// Strings are not in the order they run, so what one writes says nothing
	// about the next.
	apart := func() { judge.mayRewrite, judge.writtenPaths, judge.handled = false, nil, nil }
	words := func(list []string, at int) {
		apart()
		judge.script.line, judge.script.nested = lineOf(text, at), 1
		// A folder is not a program. One that stands first is what a program
		// named at run time is given, and what follows it may be run.
		for len(list) > 0 {
			for i, folder := range folders {
				named := under(folder, list[0])
				if !slices.Contains(folders, named) && (i > 0 || !judge.isFolder(named)) {
					continue
				}
				for _, language := range []string{"python", "js"} {
					for _, file := range judge.folderPrograms(named, language) {
						if starts(at) {
							judge.judgeScript(wordTok{text: file}, language, nil, scriptNamed, "program", 1)
						}
					}
				}
			}
			byPath := list[0] == "." || list[0] == ".." || strings.Contains(list[0], "/")
			if !byPath || judge.cwdUnknown || !judge.isFolder(judge.normalizedPath(list[0])) {
				break
			}
			list = list[1:]
		}
		args := make([]wordTok, len(list))
		for i, word := range list {
			args[i] = tokenOf(word)
		}
		if len(args) > 1 {
			judge.classifyTokens(args, "program", 1)
		}
	}
	line := func(command string, at int) {
		apart()
		judge.script.line, judge.script.nested = lineOf(text, at), 1
		// A script a program names is read as one it runs.
		if extension := extensionLanguages[strings.ToLower(path.Ext(command))]; !strings.ContainsAny(command, " \t\n") {
			if extension != "" || strings.HasPrefix(command, "./") {
				judge.judgeNamed(command, extension, folders, func() bool { return starts(at) })
			}
			return
		}
		judge.classifyString(command, "program", 1)
	}
	// joined is the list with a word that is not known where a value stands, as
	// in ["git", "-C", folder, "reset"]. named are the programs that a list
	// gives such a value only, as ["git", *arguments] does, and lists may be it.
	end := 0
	var joined, named []string
	type wordsAt struct {
		words []string
		at    int
	}
	var lists []wordsAt
	closed := func(after []byte) {
		if len(group) == 0 {
			return
		}
		words(group, end)
		lists = append(lists, wordsAt{group, end})
		group = nil
		value := argumentValue.FindSubmatch(after)
		if value != nil {
			joined = append(joined, markUnknown)
			if len(value[1]) == 0 {
				return
			}
		}
		if _, takes := commandPrograms[joined[0]]; takes && len(joined) == 2 && value != nil && !trusted && !slices.Contains(named, joined[0]) {
			named = append(named, joined[0])
		}
		if slices.Contains(joined, markUnknown) {
			words(joined, end)
		}
		joined = nil
	}
	for _, span := range stringLiteral.FindAllIndex(text, maxProgramCommands+1) {
		if read++; read > maxProgramCommands {
			if trusted {
				break
			}
			return []string{"it holds more strings than are read"}, true
		}
		if between := text[end:span[0]]; !argumentSeparator.Match(between) {
			closed(between)
		}
		end = span[1]
		quotes := 1
		if literal := text[span[0]:span[1]]; len(literal) >= 6 && (bytes.HasPrefix(literal, []byte(`"""`)) || bytes.HasPrefix(literal, []byte(`'''`))) {
			quotes = 3
		}
		word := unescaped(lang, text[:span[0]], string(text[span[0]+quotes:span[1]-quotes]), text[span[0]])
		group, joined = append(group, word), append(joined, word)
		if !loads[span[1]] {
			line(withoutInserted(lang, text, span[0], word), span[0])
		}
	}
	closed(append(slices.Clip(text[end:min(len(text), end+200)]), '\n'))
	for _, program := range named {
		if !judge.work.spend(searchWork * len(lists)) {
			break
		}
		for _, rest := range lists {
			words(append([]string{program}, rest.words...), rest.at)
		}
	}
	for _, match := range wordList.FindAllSubmatchIndex(text, maxProgramCommands) {
		words(strings.Fields(string(text[match[2]:match[3]])), match[0])
	}
	unquoted := commandText
	if lang == "tclsh" {
		unquoted = tclCommand
	}
	for _, match := range unquoted.FindAllSubmatchIndex(text, maxProgramCommands) {
		group := match[2:4]
		if group[0] < 0 {
			group = match[4:6]
		}
		apart()
		judge.script.line, judge.script.nested = lineOf(text, match[0]), 1
		judge.classifyString(string(text[group[0]:group[1]]), "program", 1)
	}
	if len(judge.deleted) == 0 {
		if trusted || judge.work.spent() {
			return nil, true // when spent, the call is refused as a whole
		}
		if tool, word := namedDelete(text); tool != "" {
			return []string{"names " + tool + " and " + word + " and runs other programs"}, true
		}
		return nil, true
	}
	at, reason, placed := strings.Cut(judge.deleted[0], ": ")
	if !placed {
		return []string{"runs " + at}, true
	}
	return []string{at + ": runs " + reason}, true
}

// rawString ends the text before a string whose backslashes stand for
// themselves: r"..." in Python and String.raw`...` in JavaScript.
var rawString = regexp.MustCompile(`(?:(?:^|[^\w])(?:[rR][bBfFtT]?|[bBfFtT][rR])|\bString\.raw)$`)

// unescaped is what a string holds when the program runs: the end of a line, a
// tab or a quote where it is written with a backslash.
func unescaped(lang string, before []byte, word string, quote byte) string {
	if !strings.Contains(word, `\`) || lang == "go" && quote == '`' || rawString.Match(before[max(0, len(before)-12):]) {
		return word
	}
	var out strings.Builder
	for word != "" {
		if word[0] != '\\' || len(word) < 2 {
			out.WriteByte(word[0])
			word = word[1:]
			continue
		}
		if quote == '\'' && lang != "python" && lang != "js" && word[1] != '\\' && word[1] != '\'' {
			out.WriteByte('\\') // in the other languages these quotes keep it
			word = word[1:]
			continue
		}
		switch r, _, rest, err := strconv.UnquoteChar(word, 0); {
		case strings.IndexByte("\"'`$", word[1]) >= 0:
			out.WriteByte(word[1])
			word = word[2:]
		case word[1] == '\n':
			word = word[2:]
		case err == nil:
			out.WriteRune(r)
			word = rest
		default:
			out.WriteString(word[:2])
			word = word[2:]
		}
	}
	return out.String()
}

// insertedValue finds what a string puts into itself, where a shell would read
// something else.
var insertedValue = map[string]*regexp.Regexp{
	"js": regexp.MustCompile(`\$\{[^{}]*[^\w{}][^{}]*\}`), "ruby": regexp.MustCompile(`#\{[^{}]*\}`),
}

// withoutInserted is the text of the string at a place as a shell command, with
// a variable where the program puts in a value.
func withoutInserted(lang string, text []byte, at int, word string) string {
	pattern := insertedValue[lang]
	if pattern == nil || lang == "js" && text[at] != '`' {
		return word
	}
	return pattern.ReplaceAllLiteralString(word, "${_}")
}

// loadedFiles finds where the names of the files a program loads end. They are
// read as its modules, not as programs it starts or writes.
func loadedFiles(rules programRules, text []byte) map[int]bool {
	loads := map[int]bool{}
	if rules.imports != nil {
		for _, m := range rules.imports.FindAllIndex(text, -1) {
			loads[m[1]] = true
		}
	}
	return loads
}

// maxProgramFolders bounds where the scripts a program names are looked for.
const maxProgramFolders = 64

// programFolders lists the folders a program may start its scripts from: the
// working one, its own and those above it in the repository, and the folders
// its strings name.
func (c *collector) programFolders(dir string, text []byte) []string {
	var folders []string
	add := func(folder string) {
		if folder != "" && len(folders) < maxProgramFolders && !slices.Contains(folders, folder) {
			folders = append(folders, folder)
		}
	}
	if !c.cwdUnknown {
		add(c.cwd)
	}
	for up := dir; up != "" && up != path.Dir(up); up = path.Dir(up) {
		if !path.IsAbs(up) {
			break
		}
		add(up)
		if _, err := c.work.stat(path.Join(up, ".git")); err == nil || len(folders) > 8 {
			break
		}
	}
	bases := len(folders)
	for i, literal := range stringLiteral.FindAll(text, maxProgramCommands) {
		name := strings.Trim(string(literal), "\"'`")
		if i > 500 || name == "" || len(name) > 200 || strings.ContainsAny(name, " \t\n:*?") || strings.Contains(name, "node_modules") || path.Ext(name) != "" {
			continue
		}
		for _, base := range folders[:bases] {
			if info, err := c.work.stat(path.Join(base, name)); err == nil && info.IsDir() && !path.IsAbs(name) {
				add(path.Join(base, name))
			}
		}
	}
	return folders
}

func under(folder, name string) string {
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join(folder, name)
}

// judgeNamed reads each script that a name a program holds may stand for. One
// that is not in the working directory is read when the program starts it.
func (c *collector) judgeNamed(name, lang string, folders []string, starts func() bool) {
	how := scriptNamed
	if lang == "" {
		how = scriptExecuted
	}
	if path.IsAbs(name) {
		folders = []string{"/"}
	}
	for _, folder := range folders {
		file := path.Join(folder, name)
		if info, err := c.work.stat(file); err == nil && info.Mode().IsRegular() && (folder == c.cwd || starts()) {
			c.judgeScript(wordTok{text: file}, lang, nil, how, "program", 1)
		}
	}
}

// namedDelete reports a program whose strings hold both a program that deletes
// and the word that asks it to, as a command put together from parts does:
// run([tool, "-rf", path]) with tool = "rm".
func namedDelete(text []byte) (tool, word string) {
	tools := names("kubectl terraform")
	for name := range deleteTools {
		tools[name] = rolePlain
	}
	flags, verbs := names("-rf -fr -Rf -r --recursive"), names("destroy delete purge uninstall")
	var remover, flag, verb string
	for _, literal := range stringLiteral.FindAll(text, maxProgramCommands) {
		value := string(literal[1 : len(literal)-1])
		switch _, known := tools[path.Base(value)]; {
		case path.Base(value) == "rm" && remover == "":
			remover = "rm"
		case known && tool == "":
			tool = path.Base(value)
		}
		for field := range strings.FieldsSeq(value) {
			if _, ok := flags[field]; ok && flag == "" {
				flag = field
			}
			if _, ok := verbs[field]; ok && verb == "" {
				verb = field
			}
		}
	}
	switch {
	case remover != "" && flag != "":
		return remover, flag
	case tool != "" && verb != "":
		return tool, verb
	}
	return "", ""
}

// judgeTyped reads a program given on a command line or as input, and returns
// the first thing it is seen to delete or run.
func (c *collector) judgeTyped(lang string, code []byte) string {
	if !c.work.spend(searchWork * len(code)) {
		return ""
	}
	c.seeStrings(lang, "", code)
	commands, _ := c.programCommands(lang, "", code, false)
	found := append(programMatches(lang, code, true, c.work), commands...)
	if rules := programLanguages[lang]; len(found) == 0 && rules.imports != nil && c.cwd != "" && !c.cwdUnknown {
		found, _ = c.judgeImports(lang, path.Join(c.cwd, "-"), code, false)
	}
	c.noteProgramWrites(lang, "", code)
	c.guardProgram(lang, code, nil, false)
	if len(found) == 0 {
		return ""
	}
	return found[0]
}

// judgeProgram reads a program and the local files it loads.
func (c *collector) judgeProgram(lang, file string, args []wordTok, content []byte) []string {
	if !c.work.spend(searchWork * len(content)) {
		return nil
	}
	c.seeStrings(lang, path.Dir(file), content)
	commands, spawns := c.programCommands(lang, path.Dir(file), content, false)
	matches := programMatches(lang, content, true, c.work)
	if slices.ContainsFunc(matches, databaseDelete.MatchString) && c.emptiesOwnDatabase(file) {
		matches = slices.DeleteFunc(matches, databaseDelete.MatchString)
	}
	found := append(matches, commands...)
	rules := programLanguages[lang]
	if len(found) == 0 && rules.imports != nil {
		found, spawns = c.judgeImports(lang, file, content, spawns)
	}
	if len(found) == 0 && spawns && destructiveArguments(args) {
		return []string{"is given a delete and runs other programs"}
	}
	c.noteProgramWrites(lang, path.Dir(file), content)
	c.guardProgram(lang, content, args, false)
	return found
}

// programModule is what is known of a local file a program loads.
type programModule struct {
	skipped bool     // it is not there, or is a folder or an asset and no code
	changed bool     // the caller does not vouch for it
	content []byte   // what it holds, when the call is refused for it
	found   []string // what it is seen to delete, or why it was not read
	spawns  bool     // it runs other programs
	loads   []string // what it may load in turn
}

// judgeImports reads the local files a program loads.
func (c *collector) judgeImports(lang, file string, content []byte, spawns bool) ([]string, bool) {
	rules := programLanguages[lang]
	root := path.Dir(file)
	queue, seen := importedFiles(lang, rules.imports, root, file, content), map[string]bool{file: true}
	for len(queue) > 0 {
		loaded := queue[0]
		queue = queue[1:]
		if seen[loaded] {
			continue
		}
		seen[loaded] = true
		module := c.readModule(lang, root, loaded, false)
		if module.skipped {
			continue
		}
		if c.mayRewrite && c.script == nil || c.overwritten(loaded) || c.handled[loaded] {
			return []string{"an earlier command can change a file it loads"}, spawns
		}
		if len(module.found) > 0 {
			if module.content != nil && !c.vouched(loaded, module.content) {
				c.refuseFile(loaded, module.content)
			}
			return module.found, spawns
		}
		spawns = spawns || module.spawns
		queue = append(queue, module.loads...)
	}
	return nil, spawns
}

// readModule reads a file a program loads, once for all the programs that do.
// Of one that a trusted program loads, only the scripts it starts are looked at.
func (c *collector) readModule(lang, root, file string, trusted bool) *programModule {
	if lang != "python" {
		root = "" // only there it says where an import is looked for
	}
	key := strings.Join([]string{lang, root, file, c.cwd, fmt.Sprint(trusted)}, "\x00")
	if module, done := c.work.modules[key]; done {
		return module
	}
	module := &programModule{skipped: true}
	c.work.modules[key] = module
	info, err := c.work.stat(file)
	opened := c.work.opensDevice(file, info)
	switch {
	case opened:
	case err != nil && unopened(err) == scriptMissing, err == nil && info.IsDir():
		return module
	case lang == "js" && extensionLanguages[path.Ext(file)] != "js":
		return module // data, styles and compiled addons
	}
	var content []byte
	problem := "is not a regular file"
	if !opened {
		content, problem = c.work.readScript(file, maxModuleBytes)
	}
	if problem == "" && isBinary(content) {
		if trusted && c.vouched(file, content) {
			return module
		}
		problem, module.content = "is not a text file", content
	}
	module.skipped = false
	if problem != "" {
		module.found = []string{"it loads a file that " + problem}
		return module
	}
	if !c.work.spend(searchWork*len(content)) || len(c.work.modules) > maxModules {
		module.found = []string{"it loads more than is read"}
		return module
	}
	c.guardFile(content)
	if module.changed = trusted && !c.vouched(file, content); module.changed {
		c.refuseFile(file, content)
		return module
	}
	rules := programLanguages[lang]
	commands, spawns := c.programCommands(lang, path.Dir(file), content, trusted)
	if !trusted {
		commands = append(programMatches(lang, content, false, c.work), commands...)
	}
	if len(commands) > 0 {
		module.found, module.content = []string{path.Base(file) + " " + commands[0]}, content
	}
	module.spawns = spawns
	module.loads = importedFiles(lang, rules.imports, root, file, content)
	return module
}

// importedFiles names the files beside the run program that file may load.
func importedFiles(lang string, pattern *regexp.Regexp, root, file string, content []byte) []string {
	var files []string
	beside := path.Dir(file)
	for _, match := range pattern.FindAllStringSubmatch(string(content), -1) {
		switch lang {
		case "python":
			module, members, plain := match[1], match[2], match[3]
			var modules []string
			dir := root
			if strings.HasPrefix(module, ".") {
				dir = beside
				dots := len(module) - len(strings.TrimLeft(module, "."))
				for range dots - 1 {
					dir = path.Dir(dir)
				}
				module = module[dots:]
			}
			if plain != "" {
				for _, name := range strings.Split(plain, ",") {
					if fields := strings.Fields(name); len(fields) > 0 {
						modules = append(modules, fields[0])
					}
				}
			} else {
				if module != "" {
					modules = append(modules, module)
				}
				for _, name := range strings.Split(members, ",") {
					if fields := strings.Fields(name); len(fields) > 0 {
						modules = append(modules, strings.TrimPrefix(module+"."+fields[0], "."))
					}
				}
			}
			for _, name := range modules {
				parts := strings.Split(name, ".")
				for i := range parts {
					stem := path.Join(dir, path.Join(parts[:i+1]...))
					files = append(files, stem+".py", stem+"/__init__.py")
				}
			}
		case "js":
			stem := match[1]
			if !path.IsAbs(stem) {
				stem = path.Join(beside, stem)
			}
			for _, suffix := range []string{"", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", "/index.js", "/index.ts", "/index.mjs"} {
				if suffix == ".json" {
					continue
				}
				files = append(files, stem+suffix)
			}
		default:
			for _, name := range match[1:] {
				if name == "" {
					continue
				}
				stem := name
				if !path.IsAbs(stem) {
					stem = path.Join(beside, stem)
				}
				files = append(files, stem)
				if path.Ext(stem) == "" {
					files = append(files, stem+".rb")
				}
			}
		}
	}
	return files
}
