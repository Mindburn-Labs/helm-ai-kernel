package shellscan

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// This file keeps which files the commands read so far may have changed, so
// that a script one of them wrote or fetched is not taken for what it holds now.

// overwritten reports a file an earlier part of the command writes, or one in a
// directory it writes.
func (c *collector) overwritten(file string) bool {
	c.work.spend(16 * len(c.writtenPaths))
	for written := range c.writtenPaths {
		if underDir(file, written) {
			return true
		}
	}
	return false
}

// wrote marks a file or directory as changed. Where that is the working
// directory or one that is not known, any file may have been.
func (c *collector) wrote(target wordTok) {
	c.recordAgentFile(target)
	file := c.normalizedPath(target.text)
	if target.dynamic || target.glob || target.text == "" || underDir(c.cwd, file) {
		c.mayRewrite = true
		return
	}
	c.markWritten(target.text)
}

// markWritten marks a file as changed, in each folder its name may start from.
func (c *collector) markWritten(name string) {
	if c.writtenPaths == nil {
		c.writtenPaths = map[string]bool{}
	}
	c.writtenPaths[c.normalizedPath(name)] = true
	if name = path.Clean(name); !path.IsAbs(name) {
		for _, dir := range c.elsewhere {
			c.writtenPaths[path.Join(dir, name)] = true
		}
	}
}

// handle marks a file by the name a command is given it under.
func (c *collector) handle(name string) {
	if name == "" || len(name) > 1024 {
		return
	}
	if c.handled == nil {
		c.handled = map[string]bool{}
	}
	c.handled[c.normalizedPath(name)] = true
}

// takeWrites adds what a script run now may have changed.
func (c *collector) takeWrites(from *collector) {
	for written := range from.writtenPaths {
		if c.writtenPaths == nil {
			c.writtenPaths = map[string]bool{}
		}
		c.writtenPaths[written] = true
	}
	for file, changed := range from.handled {
		c.handle(file)
		c.handled[c.normalizedPath(file)] = changed
	}
	c.mayRewrite = c.mayRewrite || from.mayRewrite
}

var builders = names("go cargo make cmake ninja gcc g++ cc clang rustc swift swiftc zig javac mvn gradle gradlew dotnet bazel just npm pnpm yarn")

// builtEarlier reports that an earlier command on the line builds programs, so
// one that is not there yet can be its product.
func (c *collector) builtEarlier() bool {
	for ; c.looked < len(c.commands) && !c.builds; c.looked++ {
		_, c.builds = builders[c.commands[c.looked].Name]
	}
	return c.builds
}

// readers are programs that do not change a file they are given by name, or
// whose changes noteRewriter reads from their options. Inside a script, any
// other program given a script's name may have written it.
var readers = names(`
	[ test chmod chown chgrp ls echo printf cat tac head tail grep egrep fgrep rg wc stat file basename dirname
	readlink realpath cd pushd popd export source . exec trap type command which hash true false mkdir touch rm
	rmdir unlink du find diff cmp md5sum md5 sha1sum sha256sum sha512sum shasum cksum b2sum shellcheck less more
	sed awk gawk mawk nawk sort uniq cut tr jq cp mv install tee curl wget tar zip docker podman ssh scp git gh
	set shift unset local declare typeset readonly eval return exit read mapfile readarray alias kill wait sleep
	logger open codesign xattr`)

// noteHandled marks the files a program in a script is given by name.
func (c *collector) noteHandled(name string, args []wordTok) {
	_, reads := readers[name]
	_, builds := builders[name]
	_, launches := runnerCommands[name] // what it runs is looked at by itself
	_, runs := scriptRunners[name]
	if reads || launches || runs || c.script == nil {
		return
	}
	if builds { // what it makes is a compiled program, which is not read
		for i := 1; i+1 < len(args); i++ {
			if args[i].text == "-o" && !args[i+1].dynamic {
				c.handle(args[i+1].text)
				c.handled[c.normalizedPath(args[i+1].text)] = false
			}
		}
		return
	}
	for _, tok := range args[1:] {
		if tok.dynamic || tok.glob {
			continue
		}
		c.handle(tok.text)
		if _, value, ok := strings.Cut(tok.text, "="); ok {
			c.handle(value) // of=file, --output=file
		}
	}
}

// programWrites finds a program that writes, copies or moves files.
var programWrites = regexp.MustCompile(`\b(?:open|fopen|openSync)\s*\([^\n)]*["'][rbt]*[wax+][rbt+]*["']|\b(?:write_text|write_bytes|writeFile\w*|appendFile\w*|createWriteStream|writeTextFile\w*|WriteFile|file_put_contents|copyfile|copytree|rename\w*|copyFile\w*|symlink\w*|urlretrieve)\b` +
	`|\bshutil\.(?:copy\w*|move)\b|\bos\.(?:replace|link)\b|\b(?:File|IO)\.(?:write|binwrite)\b|\bBun\.write\b|\bopen\b[^\n;]*["']\s*>`)

// noteProgramWrites marks the scripts a program may have written: those named
// in what it gives to a call that writes, beside it or in the working
// directory.
func (c *collector) noteProgramWrites(lang, dir string, code []byte) {
	rules := programLanguages[lang]
	code = uncommented(rules.comment, code)
	if !programWrites.Match(code) {
		return
	}
	c.mayRewrite = true
	if c.script == nil || c.fromStrings {
		return
	}
	loads := loadedFiles(rules, code)
	var flow *programFlow
	for _, literal := range stringLiteral.FindAllIndex(code, maxProgramCommands) {
		name := strings.TrimLeft(strings.Trim(string(code[literal[0]:literal[1]]), "\"'`"), "> ")
		if name == "" || loads[literal[1]] || strings.ContainsAny(name, " \t\n") || extensionLanguages[path.Ext(name)] == "" && !strings.Contains(name, "/") {
			continue
		}
		if flow == nil {
			flow = readFlow(lang, rules, code, c.work)
		}
		if !flow.reaches(programWrites, literal[0]) {
			continue
		}
		c.handle(name)
		if dir != "" && !path.IsAbs(name) {
			c.handle(path.Join(dir, name))
		}
	}
}

// extracts matches the options with which tar takes files out of an archive.
var extracts = regexp.MustCompile(`^[a-zA-Z]*x[a-zA-Z]*$`)

// noteRewriter marks a command that changes files, after which what a script
// holds now may not be what will run. Where the command names what it writes,
// only those files and directories are marked.
func (c *collector) noteRewriter(name string, args []wordTok) {
	has := func(match func(string) bool) bool {
		return slices.ContainsFunc(args[1:], func(tok wordTok) bool { return match(tok.text) })
	}
	short := func(text string, letters string) bool {
		return len(text) > 1 && text[0] == '-' && text[1] != '-' && strings.ContainsAny(text[1:], letters)
	}
	// into marks the directory an extraction is pointed at, or everything.
	into := func(options ...string) {
		for i := 1; i+1 < len(args); i++ {
			if slices.Contains(options, args[i].text) {
				c.wrote(args[i+1])
				return
			}
		}
		c.mayRewrite = true
	}
	// fetched marks what a command may bring here: each word that is not an
	// option, and the last part of an address. from says that the first path
	// is where it comes from.
	fetched := func(args []wordTok, from bool) {
		for _, tok := range args {
			if option, value, ok := strings.Cut(tok.text, "="); ok && strings.HasPrefix(option, "--") {
				tok = wordTok{text: value, dynamic: tok.dynamic}
			} else if strings.HasPrefix(tok.text, "-") {
				continue
			}
			c.mayRewrite = true
			source := strings.Contains(tok.text, ":") || from && strings.Contains(tok.text, "/")
			if source && !tok.dynamic {
				tok.text = strings.TrimSuffix(path.Base(tok.text), ".git")
			}
			from = from && !source && !tok.dynamic
			c.wrote(tok)
		}
	}
	last := args[len(args)-1]
	switch name {
	case "patch", "gunzip", "gzip", "xz", "unxz", "zstd", "unzstd", "bunzip2", "7z", "cpio", "dd", "truncate":
		c.mayRewrite = true
		for _, tok := range args[1:] {
			if packed := path.Ext(tok.text); c.script != nil && !tok.dynamic && slices.Contains([]string{".gz", ".xz", ".zst", ".bz2"}, packed) {
				c.handle(strings.TrimSuffix(tok.text, packed))
			}
		}
	case "gh":
		if clones := len(args) > 3 && args[1].text == "repo" && args[2].text == "clone"; clones || len(args) > 2 && args[2].text == "download" {
			c.mayRewrite = true
			fetched(args[3:], clones)
		}
	case "aws":
		verb := slices.IndexFunc(args, func(tok wordTok) bool { return tok.text == "cp" || tok.text == "sync" || tok.text == "mv" })
		from := slices.IndexFunc(args, func(tok wordTok) bool { return strings.HasPrefix(tok.text, "s3://") })
		// "aws s3 cp dist s3://bucket" sends a folder away.
		if verb > 0 && from > verb && (from == verb+1 || strings.HasPrefix(args[verb+1].text, "-")) {
			fetched(args[from:], true)
		}
	case "ln", "ditto", "rsync", "scp":
		c.mayRewrite = true
		if len(args) > 2 && !strings.Contains(last.text, ":") {
			c.wrote(last)
		}
	case "curl", "wget":
		files, writes := downloadedFiles(name, commandTokens(args[1:]))
		c.mayRewrite = c.mayRewrite || writes
		for _, file := range files {
			c.wrote(tokenOf(strings.ReplaceAll(file, computedWord, markUnknown)))
		}
	case "docker", "podman":
		if len(args) > 1 && args[1].text == "cp" {
			c.mayRewrite = true
			c.wrote(last)
		}
	case "git":
		sub, index, dynamic, _ := firstSubcommand(args[1:], gitValueFlags, gitBoolFlags)
		if dynamic {
			c.mayRewrite = true
			return
		}
		switch sub {
		case "checkout", "switch":
			rest := args[index+2:]
			created := len(rest) == 2 && slices.Contains([]string{"-b", "-B", "-c", "-C"}, rest[0].text)
			c.mayRewrite = c.mayRewrite || !created
		case "restore", "stash", "apply", "am", "pull", "merge", "reset", "rebase", "cherry-pick", "revert", "worktree", "bisect":
			c.mayRewrite = true
		case "clone":
			fetched(args[index+2:], true)
		default:
			return
		}
		for _, tok := range args[index+2:] {
			if c.script != nil && !tok.dynamic {
				c.handle(tok.text)
			}
		}
	case "unzip":
		into("-d")
	case "tar":
		if len(args) > 1 && (extracts.MatchString(strings.TrimPrefix(args[1].text, "-")) || has(func(t string) bool {
			return t == "--extract" || t == "--get" || strings.HasPrefix(t, "-") && extracts.MatchString(t[1:])
		})) {
			into("-C", "--directory")
			for _, tok := range args[2:] { // the files it takes out by name
				if c.script != nil && !tok.dynamic {
					c.handle(tok.text)
				}
			}
		}
	case "sed", "perl":
		if has(func(t string) bool { return short(t, "i") || strings.HasPrefix(t, "--in-place") }) {
			for _, tok := range args[1:] {
				if !strings.HasPrefix(tok.text, "-") {
					c.wrote(tok)
				}
			}
		}
	case "sort":
		for i := 1; i+1 < len(args); i++ {
			if args[i].text == "-o" {
				c.wrote(args[i+1])
			}
		}
	}
}

// downloadedFiles lists the files curl or wget saves, and reports whether it
// saves any.
func downloadedFiles(name string, args []string) (files []string, writes bool) {
	spec, implied := curlSpec, false
	if name == "wget" {
		spec, implied = wgetSpec, true
	}
	var urls, dirs []string
	walkCLI(spec, args, cliVisitor{
		option: func(option string, _ optRole, value string) {
			switch option {
			case "output", "output-document":
				files = append(files, value)
				implied = implied && name != "wget"
			case "remote-name", "remote-name-all":
				implied = true
			case "output-dir", "directory-prefix":
				dirs = append(dirs, value)
			case "url":
				urls = append(urls, value)
			}
		},
		operand: func(url string) { urls = append(urls, url) },
		invalid: func(string) {},
	})
	if implied {
		for _, url := range urls {
			files = append(files, downloadFileNames(name, url)...)
		}
	}
	writes = implied || len(files) > 0
	for _, file := range files {
		for _, dir := range dirs {
			files = append(files, strings.TrimRight(dir, "/")+"/"+file)
		}
	}
	return slices.DeleteFunc(files, func(file string) bool { return file == "-" || file == "/dev/null" }), writes
}
