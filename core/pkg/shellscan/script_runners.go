package shellscan

import (
	"os"
	"path"
	"slices"
	"strings"
)

// This file follows the ways of running a script that are not a shell or an
// interpreter of interpreterSpecs: other interpreters, and programs that run
// what follows them.

// scriptRunners are interpreters that interpreterSpecs does not list. inline
// names the option that takes a program on the command line.
var scriptRunners = map[string]struct{ lang, inline string }{
	"php": {"php", "-r"}, "lua": {"lua", "-e"}, "Rscript": {"r", "-e"}, "osascript": {"applescript", "-e"},
	"tclsh": {"tclsh", ""}, "expect": {"tclsh", "-c"}, "deno": {"js", "eval"}, "bun": {"js", "-e"}, "tsx": {"js", "-e"}, "ts-node": {"js", "-e"},
}

// runnerCommands are programs that run the command given to them, with the
// word that introduces it.
var runnerCommands = map[string]string{
	"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run", "conda": "run",
	"pipx": "run", "railway": "run", "mise": "exec", "direnv": "exec", "pnpm": "exec", "yarn": "exec",
	"npx": "", "bunx": "", "watch": "", "chronic": "", "unbuffer": "", "parallel": "", "dotenv": "",
	"op": "run", "aws-vault": "exec", "caffeinate": "", "doppler": "run", "bundle": "exec", "npm": "exec", "bun": "x",
	"entr": "",
}

// runnerOptions are options of a runner that take no value. After any other
// option, the next word may be its value.
var runnerOptions = names("-y --yes --no --no-install -q --quiet --silent --bun -r --recursive -v --verbose --frozen --locked --isolated")

// startsProgram names programs that run the script file or command given to
// them, so a runner that starts one is followed further.
var startsProgram = names("dotenv cross-env env-cmd nodemon zx vite-node pytest mocha jest vitest coverage uvicorn node-dev ts-node-dev tsup-node babel-node")

// packageVerbs are the commands of a package manager that run no tool named
// after them.
var packageVerbs = names(`install i in ins add a ci ls list ll la view info show remove rm r un unlink uninstall update up upgrade
	outdated why explain audit link ln publish pack version config c set get cache init create search s docs home repo bugs dedupe ddp
	prune rebuild test t start stop restart fund login logout whoami owner team token access dist-tag star deprecate patch import
	fetch store env setup pkg query sbom help pm build plugin`)

// runsPackageDelete reports a package manager that runs rimraf by name. One
// that installs, lists or removes the package deletes nothing.
func runsPackageDelete(args []wordTok) bool {
	run := false
	for _, tok := range args[1:] {
		if tok.dynamic || strings.HasPrefix(tok.text, "-") {
			continue
		}
		if packageName(tok.text) == "rimraf" {
			return true
		}
		if _, manages := packageVerbs[tok.text]; manages || run {
			return false
		}
		run = tok.text == "run" || tok.text == "run-script" // the next word is the script
	}
	return false
}

// matchScripts follows a command that runs another by its name or a script.
func (c *collector) matchScripts(name string, args []wordTok, via string, depth int) {
	switch name {
	case "npm", "pnpm", "yarn", "bun":
		if runsPackageDelete(args) {
			c.destroy(name + " runs rimraf")
			return
		}
	}
	bunx := name == "bun" && len(args) > 1 && args[1].text == "x"
	if runner, ok := scriptRunners[name]; ok && !bunx {
		lang := runner.lang
		// osascript reads JavaScript too.
		if name == "osascript" && slices.ContainsFunc(args[1:], func(tok wordTok) bool { return tok.text == "JavaScript" }) {
			lang = "js"
		}
		c.matchRunner(name, lang, runner.inline, args[1:], via, depth)
		return
	}
	if name == "go" && len(args) > 2 && args[1].text == "run" {
		for _, tok := range args[2:] {
			if strings.HasSuffix(tok.text, ".go") {
				c.judgeScript(tok, "go", nil, scriptNamed, via, depth)
			}
		}
		return
	}
	if name == "run-parts" && len(args) > 1 {
		c.judgeFolderOfScripts(args[1:], via, depth)
		return
	}
	if name == "tmux" || name == "screen" {
		c.matchTerminal(name, args[1:], via, depth)
		return
	}
	introducer, ok := runnerCommands[name]
	if !ok {
		return
	}
	rest := args[1:]
	if introducer != "" {
		if len(rest) == 0 || rest[0].text != introducer && rest[0].text != "dlx" {
			return
		}
		rest = rest[1:]
	}
	c.matchLaunched(name, rest, via, depth)
}

// matchTerminal judges what tmux or screen runs in a terminal of its own or
// types there: a text, which a shell reads, or the words of a command.
func (c *collector) matchTerminal(name string, args []wordTok, via string, depth int) {
	for i, tok := range args {
		_, interpreter := interpreterSpecFor(path.Base(tok.text))
		_, deletes := deleteTools[path.Base(tok.text)]
		switch {
		case strings.ContainsAny(tok.text, " \t\n"):
			c.classifyRunText(name, tok.markedText(), joinVia(via, name), depth)
		case i > 0 && !tok.dynamic && (interpreter || deletes || shellNames[path.Base(tok.text)] ||
			slices.Contains([]string{"rm", "git", "kubectl", "terraform", "docker", "aws", "gh"}, path.Base(tok.text))):
			c.classifyTokens(args[i:], joinVia(via, name), depth+1)
			return
		}
	}
}

// judgeFolderOfScripts judges each script of the folder run-parts is given.
func (c *collector) judgeFolderOfScripts(args []wordTok, via string, depth int) {
	if args[0].text == "--test" || args[0].text == "--list" {
		return // names the scripts and runs none
	}
	for _, tok := range args {
		switch {
		case strings.HasPrefix(tok.text, "-"):
		case tok.dynamic || tok.glob || c.cwd == "" || c.cwdUnknown:
			c.judgeScript(tok, "", nil, scriptNamed, via, depth) // nobody knows what it is
		default:
			folder := c.normalizedPath(nativePath(tok.text))
			entries, _ := os.ReadDir(folder)
			for _, entry := range entries {
				if file := path.Join(folder, entry.Name()); !c.isFolder(file) {
					c.judgeScript(wordTok{text: file}, "", nil, scriptNamed, via, depth)
				}
			}
		}
	}
}

// matchLaunched judges the command a runner such as "npx" or "uv run" starts.
func (c *collector) matchLaunched(name string, rest []wordTok, via string, depth int) {
	takesValue := names("-p --python --with --directory --project --env-file -n --name --package --registry -C --dir --cwd --prefix")
	// What stands before the command is an option, its value, or the profile or
	// folder these two take first. After "--" there is only the command.
	leading := name == "aws-vault" || name == "direnv"
	for i := 0; i < len(rest); i++ {
		tok := rest[i]
		if _, value := takesValue[tok.text]; value {
			i++
			continue
		}
		if (tok.text == "-c" || tok.text == "--call") && (name == "npx" || name == "npm") && i+1 < len(rest) {
			c.classifyString(rest[i+1].markedText(), joinVia(via, name), depth+1)
			return
		}
		if tok.dynamic || strings.HasPrefix(tok.text, "-") {
			_, alone := runnerOptions[tok.text]
			leading = leading || !alone && tok.text != "--"
			continue
		}
		base := packageName(path.Base(slashPath(tok.text)))
		_, interpreter := interpreterSpecFor(base)
		_, other := scriptRunners[base]
		_, cloud := deleteTools[base]
		_, starts := startsProgram[base]
		switch {
		case interpreter || other || cloud || shellNames[base] ||
			slices.Contains([]string{"rm", "rimraf", "git", "kubectl", "terraform", "docker", "aws", "gh"}, base):
			command := slices.Clone(rest[i:])
			command[0].text = packageName(command[0].text)
			c.classifyTokens(command, joinVia(via, name), depth+1)
			return
		case extensionLanguages[strings.ToLower(path.Ext(base))] != "":
			c.judgeScript(tok, extensionLanguages[strings.ToLower(path.Ext(base))], rest[i+1:], scriptNamed, via, depth)
			c.noteHandled("", rest[i:])
			return
		case strings.HasPrefix(tok.text, "./"):
			c.judgeScript(tok, "", rest[i+1:], scriptExecuted, via, depth)
			return
		case starts || leading:
			leading = false
		default:
			// Another program: its arguments are its own, as in "npx eslint x.mjs".
			next := slices.IndexFunc(rest[i:], func(tok wordTok) bool { return tok.text == "--" })
			if next < 0 {
				return
			}
			i += next
		}
	}
}

// packageName drops the version a package runner is given: "rimraf@latest".
func packageName(word string) string {
	if at := strings.LastIndexByte(word, '@'); at > 0 {
		return word[:at]
	}
	return word
}

// matchRunner judges the program one of scriptRunners is given. Any operand
// that can be the script is read, since an option before it may take a value.
func (c *collector) matchRunner(name, lang, inline string, args []wordTok, via string, depth int) {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if inline != "" && (tok.text == inline || tok.text == "--eval" && inline == "-e") && i+1 < len(args) {
			code := []byte(args[i+1].markedText())
			if found := c.judgeTyped(lang, code); found != "" {
				c.destroy(name + " program " + found)
			}
			return
		}
		if strings.HasPrefix(tok.text, "-") || tok.text == "run" || tok.text == "watch" || strings.Contains(tok.text, "://") {
			continue
		}
		exists := false
		if c.cwd != "" {
			info, err := c.work.stat(c.normalizedPath(tok.text))
			exists = err == nil && info.Mode().IsRegular()
		}
		// php and lua also take a script without an extension, as "php artisan".
		script := extensionLanguages[strings.ToLower(path.Ext(tok.text))] != "" ||
			exists && (lang == "php" || lang == "lua" || strings.Contains(tok.text, "/"))
		if !script {
			continue
		}
		c.judgeScript(tok, lang, args[i+1:], scriptNamed, via, depth)
		c.noteHandled("", args[i:])
		if exists {
			return
		}
	}
}

// judgeModule reads, inside a script, the module of the working folder that
// "python -m" runs. Any other is one that was installed.
func (c *collector) judgeModule(module wordTok, args []wordTok, via string, depth int) {
	if c.script == nil || module.dynamic || c.cwd == "" || c.cwdUnknown {
		return
	}
	stem := path.Join(c.cwd, strings.ReplaceAll(module.text, ".", "/"))
	for _, file := range []string{stem + ".py", stem + "/__main__.py"} {
		if info, err := c.work.stat(file); err == nil && info.Mode().IsRegular() {
			c.judgeScript(wordTok{text: file}, "python", args, scriptNamed, via, depth)
			return
		}
	}
}
