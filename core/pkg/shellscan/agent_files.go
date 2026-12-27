package shellscan

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// This file knows the files that steer a coding agent, and keeps the records
// the caller names from being changed.

// agentConfigRules match, as sensitivePathRules do, what a coding agent's
// client runs or follows from its next start on: its settings and hooks, and
// its skills, subagents, commands and plugins.
var agentConfigRules = []string{
	".claude/settings.json",
	".claude/settings.local.json",
	".claude/hooks/",
	".claude/skills/",
	".claude/agents/",
	".claude/commands/",
	".claude/plugins/",
	".claude/output-styles/",
	".codex/hooks.json",
	".codex/config.toml",
	".codex/hooks/",
	".codex/rules/",
	".codex/skills/",
	".codex/agents/",
	".codex/prompts/",
	".agents/skills/",
	".hermes/config.yaml",
	".hermes/hooks/",
	".hermes/skills/",
	".hermes/plugins/",
	".dsh/hooks.json",
	".dsh/cordis.patch.yml",
	".cursor/hooks.json",
	".cursor/hooks/",
	".cursor/mcp.json",
	".vscode/tasks.json",
	".vscode/settings.json",
	".vscode/mcp.json",
	".gemini/settings.json",
}

// instructionFiles are what a coding agent reads as its instructions or its
// memory at the start of a session, by name and by folder.
var (
	instructionFiles   = names("claude.md claude.local.md agents.md agents.override.md gemini.md memory.md copilot-instructions.md .cursorrules")
	instructionFolders = regexp.MustCompile(`/(?:\.claude/(?:rules|agent-memory|agent-memory-local|projects/[^/]+/memory)|\.codex/memories|\.hermes/memories|\.cursor/rules)/`)
)

// InstructionWriteTarget reports whether target is a file a coding agent takes
// its instructions from, or keeps its memory in, and returns its path.
func InstructionWriteTarget(target, cwd string) (string, bool) {
	file := strings.TrimSpace(target)
	if file == "" {
		return "", false
	}
	file = path.Clean(slashPath(file))
	if cwd != "" && !path.IsAbs(file) && !strings.HasPrefix(file, "~") {
		file = path.Join(slashPath(cwd), file)
	}
	lower := strings.ToLower(file)
	if _, named := instructionFiles[path.Base(lower)]; named || instructionFolders.MatchString("/"+lower+"/") {
		return file, true
	}
	return "", false
}

// maxInstructionWrites bounds the instruction files named for one call.
const maxInstructionWrites = 16

func (c *collector) recordInstructionWrite(target string) {
	if len(c.work.instructions) >= maxInstructionWrites {
		return
	}
	for _, dir := range c.folders() {
		if file, ok := InstructionWriteTarget(target, dir); ok && !slices.Contains(c.work.instructions, file) {
			c.work.instructions = append(c.work.instructions, file)
		}
	}
}

// recordAgentFile looks at a file that a command changes in another way than
// by a redirect or a copy, such as sed -i or a download.
func (c *collector) recordAgentFile(target wordTok) {
	c.guardRecordWrite(target)
	if target.dynamic || target.text == "" {
		return
	}
	c.recordInstructionWrite(target.text)
	if slices.ContainsFunc(c.folders(), func(dir string) bool { return matchesRule(target.text, dir, agentConfigRules) }) {
		c.markSensitiveTarget(target.text, "write", SignalSensitiveTarget)
		if c.script != nil {
			c.note("writes a protected file")
		}
	}
}

// changesInPlace are programs that empty or replace the files they are given,
// and locks those that change who may use them.
var (
	changesInPlace = names("truncate shred trash sponge gzip xz bzip2 zstd")
	locks          = names("chmod chown chgrp chflags")
)

// recordTaken looks at files a command changes in place, moves away or locks.
func (c *collector) recordTaken(args []wordTok, locked bool) {
	for _, tok := range args {
		if tok.dynamic || strings.HasPrefix(tok.text, "-") {
			continue
		}
		if !locked {
			c.recordAgentFile(tok)
		}
		// The folder of a client's settings, and a pattern in it, stand for them.
		// The files in the folders below may be locked: they are scripts too.
		folder := path.Clean(slashPath(tok.text))
		if at := strings.IndexAny(folder, "*?["); tok.glob && at >= 0 {
			folder = path.Dir(folder[:at] + "x")
		}
		folder = strings.ToLower(path.Base(folder)) + "/"
		for _, rule := range agentConfigRules {
			if strings.HasPrefix(rule, folder) || locked && !strings.HasSuffix(rule, "/") && matchesRule(tok.text, c.cwd, []string{rule}) {
				c.recordAgentFile(wordTok{text: rule})
				break
			}
		}
	}
}

func matchesRule(target, cwd string, rules []string) bool {
	file := path.Clean(slashPath(strings.TrimSpace(target)))
	if cwd != "" && !path.IsAbs(file) {
		file = path.Join(slashPath(cwd), file)
	}
	wrapped := "/" + strings.ToLower(file) + "/"
	return slices.ContainsFunc(rules, func(rule string) bool { return strings.Contains(wrapped, rule) })
}

// KeepTree keeps what is in a directory from being changed or removed. Unlike
// what ProtectTree protects, it may be read.
func (g *PathGuard) KeepTree(dir string) {
	if g.kept == nil {
		g.kept = &PathGuard{home: g.home}
	}
	g.kept.ProtectTree(dir)
}

// MatchKept reports whether a path leads to what KeepTree keeps.
func (g *PathGuard) MatchKept(target, cwd string) (string, bool) {
	if g == nil || g.kept == nil {
		return "", false
	}
	return g.kept.Match(target, cwd)
}

// MatchKeptText reports whether free text names what KeepTree keeps.
func (g *PathGuard) MatchKeptText(text string) (string, bool) {
	if g == nil || g.kept == nil {
		return "", false
	}
	return g.kept.MatchText(text)
}

// recordReaders are programs that leave the files they are given as they are,
// or whose changes are looked at one by one: what they write by option, by
// redirect or as the last operand.
var recordReaders = names(`
	cat bat tac head tail less more grep egrep fgrep rg ag ls ll stat file wc du df tree find fd jq yq gron cut tr sort uniq nl
	column diff cmp comm sed gsed awk gawk mawk nawk date sha256sum shasum sha1sum sha512sum md5 md5sum cksum b2sum xxd hexdump od
	strings base64 echo printf test [ basename dirname realpath readlink cd pushd popd pwd export local declare typeset
	readonly read true false set sleep mkdir cp rsync scp tar zip curl wget open code helm-ai-kernel`)

// recordChangers are the programs that remove or replace the files they are
// given, when the names reach them in a way that is not followed.
var recordChangers = names("rm unlink rmdir shred truncate mv dd ln tee chmod chown touch install sponge gzip xz")

// guardRecords refuses a command that is given a kept record, unless it is
// known to read it only.
func (c *collector) guardRecords(cmd Command) {
	if c.guard == nil || c.guard.kept == nil || c.work.record != "" || len(cmd.Tokens) == 0 {
		return
	}
	_, reads := recordReaders[cmd.Name]
	if cmd.Name == "git" && len(cmd.Tokens) > 1 {
		reads = slices.Contains([]string{"diff", "grep", "hash-object"}, cmd.Tokens[1])
	}
	if reads && !rewritesByOption(cmd) {
		for _, target := range readerTargets(cmd) {
			c.guardRecordWrite(wordTok{text: target})
		}
		return
	}
	if _, interprets := interpreterSpecFor(cmd.Name); interprets || shellNames[cmd.Name] || strings.Contains(cmd.Tokens[0], "/") {
		return // what the program does is read, or it is a program of its own
	}
	cwd := c.cwd
	if c.cwdUnknown {
		cwd = ""
	}
	kept := func(value string) bool {
		rule, ok := c.guard.kept.Match(value, cwd)
		if !ok && strings.ContainsAny(value, "*?[") {
			rule, ok = c.guard.kept.matchPattern(value, -1, cwd, c.dotGlob)
		}
		if ok {
			c.work.record = rule
		}
		return ok
	}
	for _, token := range cmd.Tokens[1:] {
		if _, value, attached := strings.Cut(token, "="); kept(token) || attached && kept(value) {
			return
		}
	}
	if cwd != "" && kept(cwd) {
		return
	}
	_, changes := recordChangers[cmd.Name]
	if changes && c.work.recordNamed != "" && (cmd.Dynamic || strings.Contains(cmd.Via, "xargs") || strings.Contains(cmd.Via, "find")) {
		c.work.record = c.work.recordNamed
	}
}

// rewritesByOption reports a reader that is told to change what it reads, or to
// run a command on it.
func rewritesByOption(cmd Command) bool {
	return slices.ContainsFunc(cmd.Tokens[1:], func(token string) bool {
		short := len(token) > 1 && token[0] == '-' && token[1] != '-'
		switch cmd.Name {
		case "find":
			return token == "-delete" || strings.HasPrefix(token, "-fprint") || strings.HasPrefix(token, "-fls")
		case "fd":
			return short && strings.ContainsAny(token, "xX") || strings.HasPrefix(token, "--exec")
		case "sed", "gsed", "yq":
			return short && strings.Contains(token, "i") || strings.HasPrefix(token, "--in-place") || token == "--inplace"
		case "awk", "gawk", "mawk", "nawk":
			return awkWrites.MatchString(token) || token == "inplace" || token == "-iinplace"
		case "rsync":
			return strings.HasPrefix(token, "--remove-source-files")
		case "tar", "zip":
			return token == "--remove-files" || token == "-m" || token == "--move"
		}
		return false
	})
}

// awkWrites finds an awk program that prints to a file it computes the name of.
var awkWrites = regexp.MustCompile(`\bprintf?\b[^;}\n]*>\s*[^"\s>]`)

// curlOutputs are the options of curl that name a file it writes, besides -o.
var curlOutputs = names("-D --dump-header -c --cookie-jar --trace --trace-ascii --stderr --etag-save --hsts --alt-svc --libcurl")

// readerTargets are the files a reader writes: the value of its output option,
// the archive it makes, the last operand of those that take one, and what the
// program of sed or awk names.
func readerTargets(cmd Command) (targets []string) {
	var operands []string
	args := cmd.Tokens[1:]
	for i, token := range args {
		name, value, attached := strings.Cut(token, "=")
		if strings.HasPrefix(name, "--out") || name == "--log-file" || name == "--target-directory" || name == "-t" && cmd.Name == "cp" ||
			(name == "-o" || name == "-O") && (cmd.Name == "sort" || cmd.Name == "tree" || cmd.Name == "base64" || cmd.Name == "less" || cmd.Name == "helm-ai-kernel") {
			if !attached && i+1 < len(args) {
				value = args[i+1]
			}
			targets = append(targets, value)
		}
		if _, writes := curlOutputs[name]; writes && cmd.Name == "curl" && i+1 < len(args) {
			targets = append(targets, args[i+1])
		}
		switch {
		case (cmd.Name == "sed" || cmd.Name == "gsed" || strings.HasSuffix(cmd.Name, "awk")) && strings.ContainsAny(token, " \t>"):
			for _, word := range strings.FieldsFunc(token, func(r rune) bool { return strings.ContainsRune(" \t\n;{}>\"'", r) }) {
				targets = append(targets, word)
			}
		case !strings.HasPrefix(token, "-"):
			operands = append(operands, token)
		}
	}
	switch cmd.Name {
	case "zip":
		operands = operands[:min(1, len(operands))]
	case "tar":
		mode := strings.TrimLeft(args[0], "-")
		if len(args) < 2 || !strings.ContainsAny(mode, "cru") && !slices.Contains(args, "--create") {
			return targets
		}
		for i, token := range args {
			if value, long := strings.CutPrefix(token, "--file="); long {
				targets = append(targets, value)
			} else if (token == "--file" || (i == 0 || token[:min(1, len(token))] == "-") && strings.HasSuffix(token, "f")) && i+1 < len(args) {
				targets = append(targets, args[i+1])
			}
		}
		return targets
	case "uniq", "xxd":
		operands = operands[min(1, len(operands)):]
	default:
		return targets
	}
	return append(targets, operands...)
}

// guardRecordWrite refuses a write to a kept record. A target that is not
// known counts as one when the call names the records.
func (c *collector) guardRecordWrite(target wordTok) {
	if c.guard == nil || c.guard.kept == nil || c.work.record != "" {
		return
	}
	cwd := c.cwd
	if c.cwdUnknown {
		cwd = ""
	}
	if rule, ok := c.guard.kept.Match(target.text, cwd); ok {
		c.work.record = rule
	} else if target.dynamic && c.work.recordNamed != "" && (strings.Trim(target.text, "/"+markUnknown+markUnread+markSeveral) == "" || c.givesRecord()) {
		c.work.record = c.work.recordNamed
	}
}

// givesRecord reports whether a variable set on the command line holds a path
// of a kept record.
func (c *collector) givesRecord() bool {
	for _, values := range c.given {
		for _, value := range values {
			for _, word := range value.words {
				if _, ok := c.guard.MatchKept(word, c.cwd); ok && word != "" {
					return true
				}
			}
		}
	}
	return false
}

// programReplaces finds a program that renames, moves or shortens files.
var programReplaces = regexp.MustCompile(`\bos\.(?:rename|replace|truncate)\b|\bshutil\.move\b|\.(?:rename|replace|truncate)\s*\(\s*["'\w]|\b(?:renameSync|truncateSync|ftruncate)\b`)

// guardProgram looks at what a program does to the files the caller keeps and
// to the ones that steer an agent, as far as its text names them. A trusted
// program may write an agent's configuration.
func (c *collector) guardProgram(lang string, code []byte, args []wordTok, trusted bool) {
	rules := programLanguages[lang]
	text := uncommented(rules.comment, code)
	writes := programWrites.Match(text)
	var flow *programFlow
	written := func(at int) bool {
		if flow == nil {
			flow = readFlow(lang, rules, text, c.work)
		}
		return flow.reaches(programWrites, at)
	}
	if writes {
		for _, literal := range stringLiteral.FindAllIndex(text, maxProgramCommands) {
			name := strings.Trim(string(text[literal[0]:literal[1]]), "\"'`")
			if name == "" || len(name) > 1024 || strings.ContainsAny(name, "\n") {
				continue
			}
			_, instructs := InstructionWriteTarget(name, c.cwd)
			configures := !trusted && matchesRule(name, c.cwd, agentConfigRules)
			_, kept := c.guard.MatchKeptText(name)
			if !instructs && !configures && !kept || !written(literal[0]) {
				continue
			}
			if configures {
				c.recordAgentFile(wordTok{text: name})
				continue
			}
			c.guardRecordWrite(wordTok{text: name})
			c.recordInstructionWrite(name)
		}
	}
	if c.guard == nil || c.guard.kept == nil || c.work.record != "" {
		return
	}
	removes := rules.unlink != nil && rules.unlink.Match(text) || rules.code != nil && rules.code.Match(text) || programReplaces.Match(text)
	if !removes {
		return
	}
	if rule, ok := c.guard.kept.MatchText(string(text)); ok {
		c.work.record = rule
		return
	}
	for _, value := range append(markedTexts(args), c.cwd) {
		if rule, ok := c.guard.kept.Match(value, c.cwd); ok && value != "" {
			c.work.record = rule
			return
		}
	}
}
