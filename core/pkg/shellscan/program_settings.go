package shellscan

import (
	"cmp"
	_ "embed"
	"regexp"
	"slices"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// This file says which lines make git or tar start another program, read off
// "git help git", "git help config", the page of each subcommand and
// "tar --help" (git 2.56.1, GNU tar 1.35, bsdtar 3.5.3). The rule:
//
//   - A program can be named by a setting (-c, --config-env, git config, clone
//     -c, GIT_CONFIG_*), by a variable (GIT_EDITOR, TAR_OPTIONS), by an option
//     (rebase -x, tar -I) or by an address that starts with ext::. Whichever it
//     is, the program is judged as if it were typed.
//   - A setting that git does not list (git_settings.txt) may be one of a newer
//     git or of another tool. Its value is judged as a program too.
//   - A setting, a variable or an option that names a file or a folder with
//     settings, hooks or tools is refused: nobody sees what they start.
//   - A list of words that only the shell knows, as in tar "${A[@]}", is refused
//     where options can stand. A single computed word is taken for the name it
//     mostly is, as in git rebase $BASE.
//
// What a repository keeps in its own .git is not looked at: a command in it is
// one that its owner trusts, wherever it lies.
var (
	// gitRuns matches a setting whose value is a program that git starts.
	gitRuns = regexp.MustCompile(`^(?:core\.(?:pager|editor|fsmonitor|sshcommand|askpass|gitproxy|alternaterefscommand)|sequence\.editor` +
		`|diff\.external|diff\..+\.(?:textconv|command)|(?:difftool|mergetool|guitool|browser|man)\..+\.(?:cmd|path)|merge\..+\.driver` +
		`|filter\..+\.(?:clean|smudge|process)|credential\.(?:.+\.)?helper|gpg\.(?:.+\.)?program|gpg\.ssh\.defaultkeycommand|pager\..+` +
		`|interactive\.difffilter|trailer\..+\.(?:command|cmd)|uploadpack\.packobjectshook|sendemail\.(?:.+\.)?(?:sendmailcmd|tocmd|cccmd|headercmd|smtpserver)` +
		`|hook\..+\.command|gc\.recentobjectshook|instaweb\.(?:browser|httpd)|(?:web|help)\.browser|man\.viewer|alias\..+\.command` +
		`|tar\..+\.command|imap\.tunnel|remote\..+\.(?:uploadpack|receivepack)|submodule\..+\.update)$`)
	// gitReads matches one that names a file or a folder with more of them.
	gitReads = regexp.MustCompile(`^(?:core\.hookspath|init\.templatedir|include\.path|includeif\..+\.path|instaweb\.modulepath|gitcvs\.dbdriver)$`)
	// gitTools matches one that chooses among the tools git brings: a path
	// leads out of them.
	gitTools = regexp.MustCompile(`^(?:diff|merge)\.(?:gui)?tool$`)
	// gitGivenValue matches the variable that holds the value of a setting.
	gitGivenValue = regexp.MustCompile(`^GIT_CONFIG_VALUE_(\d+)$`)
)

//go:embed git_settings.txt
var gitSettingsList string

// plainGitSettings are the settings of git that start nothing, by section and
// by "section.*" for its parts.
var plainGitSettings = sync.OnceValue(func() map[string]map[string]optRole {
	settings := map[string]map[string]optRole{}
	for line := range strings.Lines(gitSettingsList) {
		if section, list, ok := strings.Cut(line, ": "); ok && !strings.HasPrefix(line, "#") {
			settings[section] = names(list)
		}
	}
	return settings
})

// startsNothing reports a setting that git lists among those without a program.
func startsNothing(key string) bool {
	section, rest, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}
	places := []string{section}
	if at := strings.LastIndexByte(rest, '.'); at >= 0 {
		places = append(places, section+".*", section+"."+rest[:at])
		rest = rest[at+1:]
	}
	return slices.ContainsFunc(places, func(place string) bool {
		list := plainGitSettings()[place]
		return contains(list, rest) || contains(list, "*")
	})
}

// programVariables hold a program that git, a pager's caller or an editor's
// caller starts, and settingsVariables a file or a folder with settings of git.
var (
	programVariables = names(`
	GIT_PAGER GIT_EDITOR GIT_SEQUENCE_EDITOR GIT_EXTERNAL_DIFF GIT_SSH GIT_SSH_COMMAND GIT_ASKPASS GIT_PROXY_COMMAND GIT_MAN_VIEWER
	GIT_DIFFTOOL_EXTCMD PAGER MANPAGER EDITOR VISUAL SSH_ASKPASS LESSOPEN LESSCLOSE`)
	settingsVariables = names(`GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM GIT_TEMPLATE_DIR`)
	homeVariables     = []string{"HOME", "XDG_CONFIG_HOME"}
)

// judgeStarted judges a command that another program is told to start: one
// text for a shell, or the words of a command.
func (c *collector) judgeStarted(words []wordTok, via string, depth int) {
	switch {
	case len(words) == 0:
	case len(words) > 1:
		c.scoped(func() { c.classifyTokens(words, via, depth+1) })
	case c.script != nil:
		c.scoped(func() { c.classifyRunText(via, words[0].markedText(), via, depth) })
	case words[0].dynamic:
		c.decide(via + " with a command that cannot be resolved statically (fail-closed)")
	default:
		c.scoped(func() { c.classifyString(words[0].text, via, depth+1) })
	}
}

// judgeGitSetting judges what git starts because of a setting. An alias is
// judged where it is used, unless it is a shell command; whole says that git
// reads the setting for this command alone.
func (c *collector) judgeGitSetting(name string, value wordTok, whole bool, depth int) {
	key := strings.ToLower(strings.TrimSpace(name))
	text, shell := strings.CutPrefix(value.markedText(), "!")
	c.judgeTransport(tokenOf(text), depth)
	if base, ok := strings.CutPrefix(key, "url."); ok {
		c.judgeTransport(wordTok{text: strings.TrimSpace(name)[len("url."):][:max(strings.LastIndexByte(base, '.'), 0)]}, depth)
	}
	switch {
	case gitRuns.MatchString(key), shell && strings.HasPrefix(key, "alias."):
		c.judgeStarted([]wordTok{tokenOf(text)}, "git "+key, depth)
	case gitReads.MatchString(key):
		if whole && text != "" && text != "/dev/null" {
			c.decide("git " + key + " names files with programs that git starts")
		}
	case gitTools.MatchString(key):
		c.judgeTool("git "+key, tokenOf(text))
	case strings.HasPrefix(key, "alias."), startsNothing(key):
	case value.dynamic || key == "":
		c.decide("git " + cmp.Or(c.short(key), "with a setting that only shows when the line runs") + ": git does not list this setting among those that start no program, and its value cannot be read here (fail-closed)")
	default:
		c.judgeStarted([]wordTok{tokenOf(text)}, "git "+c.short(key), depth)
	}
}

// judgeTool judges the name of a tool that git brings with it.
func (c *collector) judgeTool(via string, tool wordTok) {
	if strings.Contains(tool.text, "/") {
		c.decide(via + " names a file that git runs")
	}
}

// judgeTransport judges an address that is a command: "ext::sh -c ...".
func (c *collector) judgeTransport(address wordTok, depth int) {
	if program, ok := strings.CutPrefix(address.markedText(), "ext::"); ok {
		c.judgeStarted([]wordTok{tokenOf(program)}, "git ext::", depth)
	}
}

// programOptions are the options of a subcommand of git that take a program.
// long are read as optionValues reads them, joined those that take one only
// after "=" or in the same word, folders those that name a folder with hooks,
// and tools those that name a tool.
type programOptions struct {
	valued, letters, joined string
	long, joinedLong        []string
	folders                 []string
	toolLetters             string
	tools                   []string
}

var gitProgramOptions = map[string]programOptions{
	"clone":         {valued: "bcjo", letters: "u", long: []string{"--u[pload-pack"}, folders: []string{"--te[mplate"}},
	"init":          {folders: []string{"--te[mplate"}},
	"init-db":       {folders: []string{"--te[mplate"}},
	"fetch":         {long: []string{"--u[pload-pack"}},
	"pull":          {long: []string{"--u[pload-pack"}},
	"ls-remote":     {long: []string{"--u[pload-pack", "--e[xec"}},
	"fetch-pack":    {long: []string{"--u[pload-pack", "--e[xec"}},
	"push":          {long: []string{"--r[eceive-pack", "--e[xec"}},
	"send-pack":     {long: []string{"--r[eceive-pack", "--e[xec"}},
	"archive":       {long: []string{"--e[xec"}},
	"rebase":        {valued: "XsCSr", letters: "x", long: []string{"--e[xec"}},
	"difftool":      {valued: "tSGO", letters: "x", long: []string{"--ex[tcmd"}, toolLetters: "t", tools: []string{"--to[ol"}},
	"mergetool":     {toolLetters: "t", tools: []string{"--to[ol"}},
	"grep":          {valued: "ABCefm", joined: "O", joinedLong: []string{"--op[en-files-in-pager"}},
	"filter-branch": {long: []string{"--set[up", "--e[nv-filter", "--t[ree-filter", "--i[ndex-filter", "--p[arent-filter", "--m[sg-filter", "--c[ommit-filter", "--tag[-name-filter"}},
	"send-email":    {long: []string{"--sendmail-c[md", "--to-c[md", "--cc-c[md", "--header-c[md", "--smtp-server["}},
	"svn":           {long: []string{"--authors-p[rog"}, folders: []string{"--te[mplate"}},
	"daemon":        {long: []string{"--access-hook["}},
	"instaweb":      {letters: "db", long: []string{"--h[ttpd", "--b[rowser"}},
	"web--browse":   {letters: "bt", long: []string{"--b[rowser", "--t[ool"}},
}

// judgeGitPrograms judges the programs that the arguments of a subcommand name.
func (c *collector) judgeGitPrograms(sub string, args []wordTok, depth int) {
	for _, tok := range args {
		c.judgeTransport(tok, depth)
	}
	switch sub {
	case "config":
		c.judgeGitConfig(args, depth)
		return
	case "merge-index": // git merge-index [-o] [-q] <program> ...
		if at := slices.IndexFunc(args, func(tok wordTok) bool { return !strings.HasPrefix(tok.text, "-") }); at >= 0 {
			c.judgeStarted(args[at:at+1], "git "+sub, depth)
		}
		return
	case "remote-ext":
		if len(args) > 1 {
			c.judgeStarted(args[1:2], "git "+sub, depth)
		}
		return
	case "clone":
		for _, setting := range optionValues(args, "bjou", "c", "--c[onfig") {
			key, value, _ := strings.Cut(setting.markedText(), "=")
			c.judgeGitSetting(key, tokenOf(value), true, depth)
		}
	}
	options, ok := gitProgramOptions[sub]
	if !ok {
		return
	}
	args = c.shownWords("git "+sub, args)
	programs := optionValues(args, options.valued, options.letters, options.long...)
	if options.joined != "" {
		programs = append(programs, joinedValues(args, options.valued, options.joined, options.joinedLong...)...)
	}
	for _, program := range programs {
		c.judgeStarted([]wordTok{program}, "git "+sub, depth)
	}
	for _, folder := range optionValues(args, "", "", options.folders...) {
		if folder.dynamic || folder.text != "" && folder.text != "/dev/null" {
			c.decide("git " + sub + " --template names a folder with programs that git starts")
		}
	}
	for _, tool := range optionValues(args, "", options.toolLetters, options.tools...) {
		c.judgeTool("git "+sub+" --tool", tool)
	}
}

// joinedValues are the values of options that take one in the same word only.
func joinedValues(args []wordTok, valued, letters string, long ...string) []wordTok {
	var values []wordTok
	for _, tok := range args {
		if text := tok.markedText(); text == "--" {
			break
		} else if !strings.HasPrefix(text, "--") || strings.Contains(text, "=") {
			values = append(values, optionValues([]wordTok{tok}, valued, letters, long...)...)
		}
	}
	return values
}

// shownWords puts the variables that the line itself sets into the words of a
// call. A list that stands where options can is refused, because only the shell
// knows its words; what follows "--" are names.
func (c *collector) shownWords(via string, args []wordTok) []wordTok {
	if c.script != nil {
		return args
	}
	var shown []wordTok
	for i, tok := range args {
		if tok.text == "--" && !tok.dynamic {
			return append(shown, args[i:]...)
		}
		text, known := c.knownText(tok)
		switch {
		case known && tok.single:
			shown = append(shown, wordTok{text: text})
		case known:
			for word := range strings.FieldsSeq(text) {
				shown = append(shown, wordTok{text: word})
			}
		case tok.list || via == "tar" && i == 0 && tok.dynamic && !tok.single && tok.known == 0:
			c.decide(via + " with options that only show when the line runs, and one of them may start a program: write them out, or put \"--\" before names (fail-closed)")
			return append(shown, args[i:]...)
		default:
			shown = append(shown, tok)
		}
	}
	return shown
}

// knownText is a computed word with the variables that the line sets.
func (c *collector) knownText(tok wordTok) (string, bool) {
	if !tok.dynamic || tok.written == "" {
		return "", false
	}
	known := true
	text := variablePart.ReplaceAllStringFunc(tok.written, func(part string) string {
		values := c.given[variablePart.FindStringSubmatch(part)[1]]
		if len(values) != 1 || values[0].absent || databaseText(values[0]) == atRunTime {
			known = false
			return ""
		}
		return values[0].words[0]
	})
	return text, known
}

// judgeGitHome refuses a git that is given another folder with its settings.
func (c *collector) judgeGitHome() {
	c.judgeNameless("git")
	for _, name := range homeVariables {
		if values, set := c.given[name]; c.script == nil && set && len(values) == 1 && !values[0].absent {
			c.decide(name + " names another folder with settings of git, and some of them start programs")
			return
		}
	}
}

// judgeNameless refuses a program that takes other programs from variables after
// the line has set one whose name only shows when it runs.
func (c *collector) judgeNameless(tool string) {
	if c.namelessVariable {
		c.decide("a variable whose name only shows when the line runs may name a program that " + tool + " starts (fail-closed)")
	}
}

// gitConfigReads are the words of git config that keep no value.
var gitConfigReads = names("list get unset rename-section remove-section edit")

// judgeGitConfig judges the program that "git config" keeps in a setting. Its
// options may stand before and after "set".
func (c *collector) judgeGitConfig(args []wordTok, depth int) {
	args = c.shownWords("git config", args)
	var operands []wordTok
	valued := []string{"--file", "--blob", "--type", "--comment", "--value", "--default", "--url"}
	for i := 0; i < len(args); i++ {
		text := args[i].text
		switch {
		case !strings.HasPrefix(text, "-") || args[i].dynamic && args[i].known == 0 || text == "-":
			operands = append(operands, args[i])
		case strings.HasPrefix(text, "--get") || strings.HasPrefix(text, "--unset"):
			return
		case text == "-f" || len(text) > 3 && !strings.Contains(text, "=") && slices.ContainsFunc(valued, func(option string) bool { return strings.HasPrefix(option, text) }):
			i++
		}
	}
	if len(operands) > 0 && !operands[0].dynamic && !strings.Contains(operands[0].text, ".") {
		if contains(gitConfigReads, operands[0].text) {
			return
		}
		operands = operands[1:] // after "set"
	}
	if len(operands) > 1 {
		key := operands[0].text
		if operands[0].dynamic {
			key = ""
		}
		c.judgeGitSetting(key, operands[1], false, depth)
	}
}

// judgeVariable judges a variable that names a program, or options with one.
func (c *collector) judgeVariable(name string, value wordTok, via string, depth int) {
	number := gitGivenValue.FindStringSubmatch(name)
	switch {
	case strings.HasPrefix(name, "LESS") && contains(programVariables, name): // "|-program %s"
		c.judgeStarted([]wordTok{tokenOf(strings.TrimLeft(value.markedText(), "|-"))}, joinVia(via, name), depth)
	case contains(programVariables, name):
		c.judgeStarted([]wordTok{value}, joinVia(via, name), depth)
	case contains(settingsVariables, name):
		if text := value.markedText(); text != "" && text != "/dev/null" {
			c.decide(name + " names a file or a folder with settings of git, and some of them start programs")
		}
	case name == "GIT_CONFIG_PARAMETERS":
		words, ok := splitEnvPayload(value.markedText())
		if !ok || value.dynamic {
			c.decide("GIT_CONFIG_PARAMETERS holds settings of git that cannot be read (fail-closed)")
			return
		}
		for _, word := range words {
			key, given, _ := strings.Cut(word.markedText(), "=")
			c.judgeGitSetting(key, tokenOf(given), true, depth)
		}
	case strings.HasPrefix(name, "GIT_CONFIG_KEY_"):
		if c.gitKeys == nil {
			c.gitKeys = map[string]string{}
		}
		number := strings.TrimPrefix(name, "GIT_CONFIG_KEY_")
		c.gitKeys[number] = value.text
		if value.dynamic {
			c.gitKeys[number] = ""
		}
		if given, ok := c.gitValues[number]; ok {
			c.judgeGitSetting(c.gitKeys[number], given, true, depth)
		}
	case number != nil:
		if c.gitValues == nil {
			c.gitValues = map[string]wordTok{}
		}
		c.gitValues[number[1]] = value
		if key, ok := c.gitKeys[number[1]]; ok { // else its name may still come
			c.judgeGitSetting(key, value, true, depth)
		} else if !value.dynamic {
			c.judgeStarted([]wordTok{value}, joinVia(via, name), depth)
		}
	case name == "GIT_EXEC_PATH" && value.markedText() != "":
		c.decide("GIT_EXEC_PATH names a folder with programs that git starts")
	case name == "TAR_OPTIONS":
		if words, ok := splitEnvPayload(value.markedText()); ok && !value.dynamic {
			c.matchTar(append([]wordTok{{text: "tar"}}, words...), joinVia(via, name), depth)
		} else {
			c.decide("TAR_OPTIONS holds options of tar that cannot be read (fail-closed)")
		}
	}
}

// judgeExported judges what a script gives the programs it starts.
func (c *collector) judgeExported(name, via string, depth int) {
	for _, value := range c.alternatives(name) {
		if !value.absent {
			c.judgeVariable(name, tokenOf(strings.Join(value.words, " ")), via, depth)
		}
	}
}

// judgeAssigned judges an assignment of a typed command. "export GIT_PAGER"
// after "read GIT_PAGER" gives a value that nobody sees, and "export $N=vi" may
// set any variable.
func (c *collector) judgeAssigned(n *syntax.Assign, via string, depth int) {
	name, value := assigned(n)
	if name == "" && n.Naked && n.Name != nil && n.Value == nil {
		if _, set := c.given[n.Name.Value]; !set {
			name, value = n.Name.Value, wordTok{dynamic: true}
		}
	}
	switch {
	case name == "":
	case tokenOf(name).dynamic:
		c.namelessVariable = true
	default:
		c.judgeVariable(name, value, via, depth)
	}
}

// assigned is the variable that an assignment of a typed command sets, also in
// export "NAME=value".
func assigned(n *syntax.Assign) (string, wordTok) {
	if n.Value == nil {
		return "", wordTok{}
	}
	value := resolveWord(n.Value)
	switch {
	case n.Name != nil && !n.Naked:
		return n.Name.Value, value
	case n.Naked:
		if name, text, ok := strings.Cut(value.markedText(), "="); ok {
			return name, tokenOf(text)
		}
	}
	return "", wordTok{}
}

// tarValued are the letters of tar that take a value.
const tarValued = "bCfgHKLNTVX"

// matchTar judges the programs that tar starts.
func (c *collector) matchTar(args []wordTok, via string, depth int) {
	c.judgeNameless("tar")
	args = append(args[:1:1], c.shownWords("tar", args[1:])...)
	programs := optionValues(args[1:], tarValued, "IF", "--us[e-compress-program", "--to-c[ommand", "--inf[o-script", "--new-[volume-script",
		"--rs[h-command", "--rm[t-command")
	for _, action := range optionValues(args[1:], "", "", "--checkpoint-[action") {
		if program, ok := strings.CutPrefix(action.markedText(), "exec="); ok || action.dynamic && strings.HasPrefix("exec=", action.text[:action.known]) {
			programs = append(programs, tokenOf(program))
		}
	}
	// "tar cIf zstd a.tar" takes the values from the words after the letters.
	if len(args) > 1 && !args[1].dynamic && !strings.HasPrefix(args[1].text, "-") {
		next := 2
		for _, letter := range args[1].text {
			runs := strings.ContainsRune("IF", letter)
			if runs && next < len(args) {
				programs = append(programs, args[next])
			}
			if runs || strings.ContainsRune(tarValued, letter) {
				next++
			}
		}
	}
	for _, program := range programs {
		c.judgeStarted([]wordTok{program}, joinVia(via, "tar"), depth)
	}
}

// optionValues are the values that a command line gives to the options named by
// letters or by long. A long option may be cut anywhere after its "[". valued
// are the other letters that take a value.
func optionValues(args []wordTok, valued, letters string, long ...string) []wordTok {
	var values []wordTok
	for i := 0; i < len(args); i++ {
		text, value, found := args[i].markedText(), "", false
		if text == "--" {
			break
		}
		if strings.HasPrefix(text, "--") {
			name, joined, equals := strings.Cut(text, "=")
			value, found = joined, slices.ContainsFunc(long, func(option string) bool {
				least, rest, _ := strings.Cut(option, "[")
				return strings.HasPrefix(name, least) && strings.HasPrefix(least+rest, name)
			})
			if found && equals {
				values = append(values, tokenOf(value))
				continue
			}
		} else if strings.HasPrefix(text, "-") {
			if at := strings.IndexAny(text[1:], valued+letters); at >= 0 && strings.IndexByte(letters, text[1+at]) >= 0 {
				value, found = text[2+at:], true
				if value != "" {
					values = append(values, tokenOf(value))
					continue
				}
			}
		}
		if found && i+1 < len(args) {
			i++
			values = append(values, args[i])
		}
	}
	return values
}
