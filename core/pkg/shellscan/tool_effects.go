package shellscan

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// matchDelete structurally matches the destructive-command class that
// the legacy needle list approximated, closing flag-order, wrapper and
// chaining evasions.
func (c *collector) matchDelete(cmd Command, args []wordTok, via string, depth int) {
	switch {
	case cmd.Name == "rm":
		if c.recordRemoveWriteTargets(cmd.Name, args) {
			c.recordDestructiveEffect()
		}
		recursive, force, dynamicArg, endOptions := false, false, false, false
		for _, tok := range args[1:] {
			if tok.dynamic {
				// Any unresolved word may expand to "-rf" (word-splitting or
				// a destructive operand); fail closed even after `--`.
				dynamicArg = true
				continue
			}
			if tok.text == "--" {
				endOptions = true
				continue
			}
			if endOptions {
				continue
			}
			isFlag := strings.HasPrefix(tok.text, "-") && tok.text != "-"
			if !isFlag {
				continue
			}
			if strings.HasPrefix(tok.text, "--") {
				switch {
				case strings.HasPrefix("--recursive", tok.text):
					recursive = true
				case strings.HasPrefix("--force", tok.text):
					force = true
				case tok.text != "--help" && tok.text != "--version" && tok.text != "--verbose" && tok.text != "--preserve-root" && tok.text != "--no-preserve-root":
					c.decide("rm with an unrecognized long option " + tok.text + " (fail-closed)")
					if c.script == nil {
						return
					}
				}
				continue
			}
			for _, r := range tok.text[1:] {
				switch r {
				case 'r', 'R':
					recursive = true
				case 'f':
					force = true
				}
			}
		}
		// Inside a script, a removal that names many files at once is a delete.
		if c.script != nil && slices.ContainsFunc(args[1:], func(tok wordTok) bool { return tok.glob || tok.several }) {
			if c.fromStrings {
				c.destroy("rm of many files")
			}
			c.note("rm of many files")
		}
		if recursive {
			c.destroy("recursive rm delete" + forceSuffix(force))
			return
		}
		if dynamicArg {
			c.decide("rm with arguments that cannot be resolved statically")
			return
		}
	case strings.HasPrefix(cmd.Name, "mkfs"):
		c.destroy("filesystem format command " + cmd.Name)
	case cmd.Name == "dd":
		for _, tok := range args[1:] {
			if tok.dynamic {
				c.decide("dd with an operand that cannot be resolved statically")
				return
			}
			if strings.HasPrefix(strings.ToLower(tok.text), "if=") {
				c.destroy("dd raw device/image read operand")
				return
			}
		}
	case cmd.Name == "git" || cmd.Name == "hub": // hub hands what it does not know to git
		c.matchGit(args, depth)
	case cmd.Name == "git-push" || cmd.Name == "git-send-pack" || cmd.Name == "git-http-push":
		c.matchGitPush(strings.TrimPrefix(cmd.Name, "git-"), args[1:])
	case cmd.Name == "dropdb":
		if via != "" || c.forwards || !c.usesLocalDatabase(args) {
			c.destroy("dropdb destroys a database")
		}
	case cmd.Name == "psql" || cmd.Name == "mysql":
		c.matchDatabaseClient(cmd.Name, args, via == "" && !c.forwards && c.usesLocalDatabase(args))
	case cmd.Name == "terraform" || cmd.Name == "tofu":
		c.matchTerraform(args)
	case cmd.Name == "aws":
		c.matchAWS(args)
	case cmd.Name == "kubectl":
		sub, _, dynamic, found := firstSubcommand(args[1:], kubectlValueFlags, kubectlBoolFlags)
		if dynamic {
			c.decide("kubectl with a dynamic subcommand (fail-closed)")
			return
		}
		if found && sub == "delete" {
			c.destroy("kubectl delete")
		}
	case cmd.Name == "docker" || cmd.Name == "podman":
		c.matchDocker(cmd.Name, args)
	case cmd.Name == "docker-compose" || cmd.Name == "podman-compose":
		c.matchVolumes(cmd.Name, "compose", args[1:])
	case cmd.Name == "gh":
		c.matchGH(args[1:])
	case cmd.Name == "declare" || cmd.Name == "typeset" || cmd.Name == "local":
		c.recordNameReference(args[1:])
	case cmd.Name == "find":
		c.matchFind(args, via, depth)
	case cmd.Name == "awk" || cmd.Name == "gawk" || cmd.Name == "mawk" || cmd.Name == "nawk":
		c.matchAwk(args, via, depth)
	case cmd.Name == "ssh":
		c.decide("ssh remote execution requires a decision")
	case cmd.Name == "cp" || cmd.Name == "mv" || cmd.Name == "install":
		if cmd.Name == "mv" {
			c.recordTaken(args[1:], false)
		}
		c.recordCopyWrite(cmd.Name, args)
	case cmd.Name == "rmdir" || cmd.Name == "unlink":
		if c.recordRemoveWriteTargets(cmd.Name, args) {
			c.recordDestructiveEffect()
		}
		if cmd.Name == "unlink" && slices.ContainsFunc(args[1:], func(tok wordTok) bool { return tok.several }) {
			c.note("unlink of many files")
		}
	case c.script != nil && (cmd.Name == "cd" || cmd.Name == "pushd" || cmd.Name == "popd"):
		c.changeScriptDirectory(cmd.Name, args[1:])
	case cmd.Name == "cd" || cmd.Name == "pushd":
		c.changeDirectory(args[1:])
	case cmd.Name == "popd":
		c.cwdUnknown = true
	case cmd.Name == "tar" || cmd.Name == "gtar" || cmd.Name == "gnutar" || cmd.Name == "bsdtar":
		c.matchTar(args, via, depth)
	case cmd.Name == "rimraf" && len(args) > 1:
		c.destroy("rimraf delete")
	default:
		_, changes := changesInPlace[cmd.Name]
		if _, lock := locks[cmd.Name]; lock || changes {
			c.recordTaken(args[1:], lock)
		}
		if tool, ok := deleteTools[cmd.Name]; ok {
			c.matchDeleteTool(cmd.Name, tool, args[1:])
		}
	}
}

func (c *collector) matchAwk(args []wordTok, via string, depth int) {
	for i, tok := range args[1:] {
		if (tok.text == "-f" || tok.text == "--file") && i+2 < len(args) {
			c.judgeScript(args[i+2], "awk", nil, scriptNamed, via, depth)
		}
		if tok.dynamic {
			c.decide("awk program cannot be resolved statically (fail-closed)")
			return
		}
		if strings.Contains(strings.ToLower(tok.text), "system(") {
			c.decide("awk system call requires a decision")
			return
		}
	}
}

func (c *collector) recordCopyWrite(name string, args []wordTok) {
	if len(args) >= 3 && args[len(args)-1].dynamic {
		c.recordWriteTarget(args[len(args)-1], name+" write")
		return
	}
	var operands []wordTok
	directoryMode := false
	for i := 1; i < len(args); i++ {
		tok := args[i]
		if tok.dynamic {
			c.decide(name + " with an unresolvable target (fail-closed)")
			return
		}
		if tok.text == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		switch tok.text {
		case "-t", "--target-directory":
			if i+1 >= len(args) {
				c.decide(name + " with an unresolvable target (fail-closed)")
				return
			}
			for _, source := range args[i+2:] {
				c.recordCopyIntoDirectory(name, args[i+1], source)
			}
			return
		case "-d", "--directory":
			directoryMode = true
			continue
		}
		if strings.HasPrefix(tok.text, "--target-directory=") {
			directory := wordTok{text: strings.TrimPrefix(tok.text, "--target-directory=")}
			for _, source := range args[i+1:] {
				c.recordCopyIntoDirectory(name, directory, source)
			}
			return
		}
		if !strings.HasPrefix(tok.text, "-") || tok.text == "-" {
			operands = append(operands, tok)
		}
	}
	if directoryMode {
		for _, target := range operands {
			c.recordWriteTarget(target, name+" write")
		}
		return
	}
	if len(operands) >= 2 {
		destination := operands[len(operands)-1]
		if c.copyDestinationIsDirectory(destination) {
			for _, source := range operands[:len(operands)-1] {
				c.recordCopyIntoDirectory(name, destination, source)
			}
			return
		}
		c.recordWriteTarget(destination, name+" write")
	}
}

// copyDestinationIsDirectory resolves static destinations against the event
// CWD when it is available. A protected directory name remains conservative
// when the path cannot be resolved (for example, because the scanner is used
// without CWD or a concurrent filesystem change makes the lookup stale): it
// is treated as a directory so copying hooks/settings cannot bypass routing.
func (c *collector) copyDestinationIsDirectory(destination wordTok) bool {
	if destination.dynamic {
		return false
	}
	if strings.HasSuffix(destination.text, "/") {
		return true
	}
	if c.cwd != "" {
		if info, err := c.work.stat(c.normalizedPath(destination.text)); err == nil && info.IsDir() {
			return true
		}
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(destination.text, `\`, "/")))
	return base == ".codex" || base == ".claude" || base == ".git"
}

func (c *collector) recordCopyIntoDirectory(name string, directory, source wordTok) {
	c.recordWriteTarget(wordTok{
		text:    path.Join(directory.text, path.Base(source.text)),
		dynamic: directory.dynamic || source.dynamic,
	}, name+" write")
}

func (c *collector) recordRemoveWriteTargets(name string, args []wordTok) bool {
	foundTarget := false
	endOptions := false
	for _, tok := range args[1:] {
		if tok.dynamic {
			continue // Static targets only; opaque shell remains advisory.
		}
		if !endOptions {
			if tok.text == "--" {
				endOptions = true
				continue
			}
			if strings.HasPrefix(tok.text, "-") && tok.text != "-" {
				continue
			}
		}
		c.recordWriteTarget(tok, name+" remove")
		foundTarget = true
	}
	return foundTarget
}

func forceSuffix(force bool) string {
	if force {
		return " (forced)"
	}
	return ""
}

// infoFlags print help or a version. Terraform spells them with one dash.
var infoFlags = map[string]bool{"--help": true, "--version": true, "-help": true, "-version": true}

// firstSubcommand finds the first positional token, skipping flags and the
// values of known value-flags. dynamic is true when scanning hit a word that
// cannot be resolved statically (the subcommand may be hidden).
func firstSubcommand(args []wordTok, vals, bools map[string]bool) (sub string, index int, dynamic, found bool) {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok.dynamic {
			return "", -1, true, false
		}
		if tok.text == "--" {
			if i+1 < len(args) && !args[i+1].dynamic {
				return args[i+1].text, i + 1, false, true
			}
			if i+1 < len(args) {
				return "", -1, true, false
			}
			return "", -1, false, false
		}
		if strings.HasPrefix(tok.text, "-") && tok.text != "-" {
			if vals[tok.text] {
				if i+1 >= len(args) || args[i+1].dynamic {
					return "", -1, true, false
				}
				i++
				continue
			}
			if bools[tok.text] || infoFlags[tok.text] {
				continue
			}
			if flag, value, attached := strings.Cut(tok.text, "="); attached && vals[flag] && value != "" {
				continue
			}
			return "", -1, true, false
		}
		return tok.text, i, false, true
	}
	return "", -1, false, false
}

func (c *collector) matchGit(args []wordTok, depth int) {
	sub, subIndex, dynamic, found := firstSubcommand(args[1:], gitValueFlags, gitBoolFlags)
	if dynamic {
		c.decide("git invocation with a dynamic subcommand (fail-closed)")
		return
	}
	if !found {
		return
	}
	rest := args[1:]
	configs, ambiguous := gitConfigEntries(rest[:subIndex])
	if ambiguous {
		c.decide("git -c configuration cannot be resolved statically (fail-closed)")
		return
	}
	if sub == "rm" || sub == "mv" {
		c.recordTaken(rest[subIndex+1:], false)
	}
	for _, config := range configs {
		if key, value, ok := strings.Cut(config.text, "="); ok {
			c.judgeGitSetting(key, wordTok{text: value}, true, depth)
		}
	}
	c.judgeGitHome()
	c.judgeGitPrograms(sub, rest[subIndex+1:], depth)
	cleanForceDisabled := false
	for _, config := range configs {
		key, value, ok := strings.Cut(config.text, "=")
		if !ok {
			c.decide("git -c configuration is malformed (fail-closed)")
			return
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "clean.requireforce" {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "false", "0", "no", "off":
				cleanForceDisabled = true
			}
		}
		if strings.TrimPrefix(key, "alias.") == strings.ToLower(sub) {
			if strings.HasPrefix(value, "!") {
				c.classifyString(strings.TrimPrefix(value, "!"), "git alias "+sub, depth+1)
				if c.decideFlag {
					c.decide("git shell alias requires a decision")
				}
				return
			}
			// Ordinary Git aliases expand to Git arguments rather than a shell
			// snippet. Preserve the Git command so force-push and other native
			// rules classify the expanded invocation instead of treating "push"
			// as an unknown executable.
			c.classifyString("git "+value, "git alias "+sub, depth+1)
			if c.decideFlag {
				c.decide("git alias requires a decision")
			}
			return
		}
	}
	switch sub {
	case "reset":
		endOptions := false
		for _, tok := range rest {
			if tok.dynamic {
				c.decide("git reset with unresolvable flags (fail-closed)")
				return
			}
			if tok.text == "--" {
				endOptions = true
				continue
			}
			if endOptions {
				continue
			}
			if tok.text == "--hard" {
				c.destroy("git reset --hard")
				return
			}
		}
	case "clean":
		force, dirs, endOptions := false, false, false
		for _, tok := range rest {
			if tok.dynamic {
				c.decide("git clean with unresolvable flags (fail-closed)")
				return
			}
			if tok.text == "--" {
				endOptions = true
				continue
			}
			if endOptions || !strings.HasPrefix(tok.text, "-") {
				continue
			}
			if tok.text == "--force" {
				force = true
				continue
			}
			if strings.HasPrefix(tok.text, "--") {
				continue
			}
			for _, r := range tok.text[1:] {
				switch r {
				case 'f':
					force = true
				case 'd':
					dirs = true
				}
			}
		}
		if dirs && (force || cleanForceDisabled) {
			c.destroy("git clean with forced directory delete")
		}
	case "push", "send-pack", "http-push":
		c.matchGitPush(sub, rest[subIndex+1:])
	case "submodule", "bisect":
		c.judgeGitCommand(sub, rest[subIndex+1:], depth)
	}
}

// matchGitPush handles every statically visible force-push form, also of the
// two commands that git push runs itself. A lease
// based on a mutable remote-tracking ref is not an immutable proof, so even
// explicit --force-with-lease forms must reach the signed decision path.
func (c *collector) matchGitPush(sub string, args []wordTok) {
	for _, tok := range args {
		if tok.dynamic {
			c.decide("git " + sub + " with unresolvable arguments (fail-closed)")
			return
		}
		if strings.HasPrefix(tok.text, "--force") || len(tok.text) > 2 && strings.HasPrefix("--force", tok.text) {
			c.destroy("git " + sub + " force option requires a decision")
			return
		}
		if len(tok.text) > 2 && strings.HasPrefix("--mirror", tok.text) || len(tok.text) > 4 && strings.HasPrefix("--prune", tok.text) {
			c.destroy("git " + sub + " " + tok.text + " overwrites or deletes every ref the other side has and this one has not")
			return
		}
		if strings.HasPrefix(tok.text, "-") && !strings.HasPrefix(tok.text, "--") {
			for _, flag := range tok.text[1:] {
				if flag == 'f' {
					c.destroy("git " + sub + " force option requires a decision")
					return
				}
			}
		}
		if strings.HasPrefix(tok.text, "+") {
			c.destroy("git " + sub + " forced refspec requires a decision")
			return
		}
	}
}

func (c *collector) matchTerraform(args []wordTok) {
	sub, subIndex, dynamic, found := firstSubcommand(args[1:], nil, nil)
	if dynamic {
		c.decide("terraform invocation with a dynamic subcommand (fail-closed)")
		return
	}
	if !found {
		return
	}
	rest := args[subIndex+2:]
	for _, tok := range rest {
		if tok.dynamic {
			c.decide("terraform " + sub + " with unresolvable arguments (fail-closed)")
			return
		}
	}
	switch sub {
	case "destroy":
		c.destroy("terraform destroy")
	case "apply":
		for _, tok := range rest {
			if tok.text == "-destroy" || tok.text == "--destroy" || strings.HasPrefix(tok.text, "-destroy=") || strings.HasPrefix(tok.text, "--destroy=") {
				c.destroy("terraform apply -destroy")
				return
			}
		}
	}
}

func (c *collector) matchAWS(args []wordTok) {
	service, serviceIndex, dynamic, found := firstSubcommand(args[1:], awsValueFlags, awsBoolFlags)
	if dynamic {
		c.decide("aws invocation with a dynamic service (fail-closed)")
		return
	}
	if !found {
		return
	}
	rest := args[serviceIndex+2:]
	line := readCommandLine(awsSpec, commandTokens(rest))
	operation := line.command(func(word string) bool { return awsDeletes(service, word) })
	if isComputed(operation) {
		c.decide(fmt.Sprintf("aws %.64s invocation with a dynamic operation (fail-closed)", service))
		return
	}
	last := len(rest) - 1
	asksHelp := last > 0 && rest[last].text == "help" && rest[last-1].text == operation
	if service == "s3" && operation == "sync" && !asksHelp && !line.inert() && mayDeleteOnSync(rest) {
		c.destroy("aws s3 sync --delete")
		return
	}
	if !awsDeletes(service, operation) || asksHelp {
		return
	}
	// The AWS CLI accepts any unambiguous start of an option's name.
	negated := slices.ContainsFunc(rest, func(tok wordTok) bool { return strings.HasPrefix("--no-dry-run", tok.text) })
	if line.inert() && !negated {
		return
	}
	c.destroy(fmt.Sprintf("aws %.64s %.64s", service, operation))
}

// mayDeleteOnSync reports "--delete", or an unambiguous start of it, or an
// unquoted computed word, which the shell may split into it.
func mayDeleteOnSync(args []wordTok) bool {
	return slices.ContainsFunc(args, func(tok wordTok) bool {
		if tok.dynamic {
			return !tok.single && (tok.known == 0 || strings.HasPrefix(tok.text, "--de"))
		}
		return len(tok.text) >= len("--de") && strings.HasPrefix("--delete", tok.text)
	})
}

// awsDeletes reports an operation that deletes or terminates a resource. AWS
// names these operations by their verb, so the verb decides for any service,
// as "kubectl delete" does for any kind.
func awsDeletes(service, operation string) bool {
	switch operation {
	case "rm", "rb":
		return service == "s3"
	case "schedule-key-deletion", "purge-queue":
		return true
	case "delete-message", "delete-message-batch", // acknowledges a consumed message
		"delete-tags",             // changes a label
		"delete-retention-policy", // keeps logs longer
		"terminate-session":       // closes a remote shell
		return false
	}
	verb := strings.TrimPrefix(operation, "batch-")
	return strings.HasPrefix(verb, "delete-") || strings.HasPrefix(verb, "terminate-")
}

// matchDatabaseClient decides what a client is told to run. here says that its
// own words name a database on this computer, which may be emptied.
func (c *collector) matchDatabaseClient(name string, args []wordTok, here bool) {
	foundQuery := false
	for i := 1; i < len(args); i++ {
		tok := args[i]
		joined := ""
		if c.script != nil {
			if (tok.text == "-f" || tok.text == "--file") && i+1 < len(args) {
				c.judgeQueryFile(name, args[i+1])
			} else if file, ok := strings.CutPrefix(tok.text, "--file="); ok && !tok.dynamic {
				c.judgeQueryFile(name, wordTok{text: file})
			}
			joined, _ = databaseStatement(name, args, i)
		}
		if tok.dynamic {
			c.decide(name + " with an unresolvable argument (fail-closed)")
			return
		}
		query := ""
		switch {
		case tok.text == "-c" || tok.text == "--command" || tok.text == "-e" || tok.text == "--execute":
			if i+1 >= len(args) || args[i+1].dynamic {
				c.decide(name + " with an unresolvable query (fail-closed)")
				return
			}
			query = args[i+1].text
			i++
		case strings.HasPrefix(tok.text, "--command="):
			query = strings.TrimPrefix(tok.text, "--command=")
		case strings.HasPrefix(tok.text, "--execute="):
			query = strings.TrimPrefix(tok.text, "--execute=")
		default:
			query = joined
		}
		if query == "" {
			continue
		}
		foundQuery = true
		if here {
			continue // a database on this computer may be emptied
		}
		if needle := legacyNeedleHit(query); needle == "drop table" || needle == "truncate table" {
			c.destroy(name + " " + needle)
		}
		if sqlHasDropDatabase(query) {
			c.destroy(name + " DROP DATABASE")
			return
		}
	}
	if c.script != nil && !foundQuery {
		c.judgeQueryInput(name)
	}
	if !foundQuery && !databaseClientHelpOnly(args) {
		c.decide(name + " input cannot be resolved statically (fail-closed)")
	}
}

func databaseClientHelpOnly(args []wordTok) bool {
	return len(args) == 2 && !args[1].dynamic && (args[1].text == "--help" || args[1].text == "--version" || args[1].text == "-?")
}

func sqlHasDropDatabase(query string) bool {
	query = strings.ToLower(query)
	if sqlHasDropDatabaseWords(query) || sqlHasDropDatabaseWords(stripSQLComments(query)) {
		return true
	}
	// SQL dialects support several string and quoting forms. If a query has a
	// DROP token and comment syntax that this lightweight normalizer cannot
	// prove is inert, send it to the decision path instead of risking a bypass.
	return (strings.Contains(query, "--") || strings.Contains(query, "/*")) && sqlHasDropWord(query)
}

func sqlHasDropDatabaseWords(query string) bool {
	words := sqlWords(query)
	for i := 0; i+1 < len(words); i++ {
		if words[i] == "drop" && words[i+1] == "database" {
			return true
		}
	}
	return false
}

func sqlHasDropWord(query string) bool {
	for _, word := range sqlWords(query) {
		if word == "drop" {
			return true
		}
	}
	return false
}

func sqlWords(query string) []string {
	return strings.FieldsFunc(query, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_')
	})
}

func stripSQLComments(query string) string {
	for {
		start := strings.Index(query, "/*")
		if start < 0 {
			break
		}
		end := strings.Index(query[start+2:], "*/")
		if end < 0 {
			return query[:start]
		}
		query = query[:start] + " " + query[start+end+4:]
	}
	lines := strings.Split(query, "\n")
	for i, line := range lines {
		if comment := strings.Index(line, "--"); comment >= 0 {
			lines[i] = line[:comment]
		}
	}
	return strings.Join(lines, "\n")
}

func gitConfigEntries(args []wordTok) ([]wordTok, bool) {
	var entries []wordTok
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok.text == "-c" {
			if i+1 >= len(args) || args[i+1].dynamic {
				return nil, true
			}
			entries = append(entries, args[i+1])
			i++
			continue
		}
		if !tok.dynamic && strings.HasPrefix(tok.text, "-c") && len(tok.text) > 2 {
			entries = append(entries, wordTok{text: tok.text[2:]})
		}
	}
	return entries, false
}

// matchDocker decides docker, and podman, which takes the same subcommands.
func (c *collector) matchDocker(name string, args []wordTok) {
	sub, subIndex, dynamic, found := firstSubcommand(args[1:], dockerValueFlags, nil)
	if name == "podman" {
		sub, subIndex, dynamic, found = podmanSubcommand(args[1:])
	}
	if dynamic {
		c.decide(name + " invocation with a dynamic subcommand (fail-closed)")
		return
	}
	if !found {
		return
	}
	rest := args[subIndex+2:]
	if _, listed := volumeDeletes[sub]; listed {
		c.matchVolumes(name+" "+sub, sub, rest)
		return
	}
	isRm := sub == "rm"
	if sub == "container" {
		next, _, nextDynamic, nextFound := firstSubcommand(rest, nil, nil)
		if nextDynamic {
			c.decide(name + " container with a dynamic subcommand (fail-closed)")
			return
		}
		if nextFound && next == "rm" {
			isRm = true
		}
	}
	if !isRm {
		return
	}
	endOptions := false
	for _, tok := range rest {
		if tok.dynamic {
			c.decide(name + " rm with unresolvable flags (fail-closed)")
			return
		}
		if tok.text == "--" {
			endOptions = true
			continue
		}
		if endOptions {
			continue
		}
		if tok.text == "--force" {
			c.destroy(name + " rm --force")
			return
		}
		if strings.HasPrefix(tok.text, "-") && !strings.HasPrefix(tok.text, "--") {
			for _, r := range tok.text[1:] {
				if r == 'f' {
					c.destroy(name + " rm -f")
					return
				}
			}
		}
	}
}

func (c *collector) matchFind(args []wordTok, via string, depth int) {
	skip := 0
	for i, tok := range args[1:] {
		if i < skip {
			continue // a word of the command -exec runs
		}
		if tok.dynamic {
			c.decide("find with a dynamic expression (fail-closed)")
			if c.script == nil {
				return
			}
			continue
		}
		if tok.text == "-delete" {
			c.destroy("find -delete")
			return
		}
		if tok.text == "-exec" || tok.text == "-execdir" || tok.text == "-ok" || tok.text == "-okdir" {
			// Recursively classify the exec payload (terminated by ";" or
			// "+") so wrappers such as sh -c cannot hide destructive work.
			payload := append([]wordTok(nil), args[i+2:]...)
			end := len(payload)
			for j, p := range payload {
				if !p.dynamic && (p.text == ";" || p.text == "+") {
					end = j
					break
				}
				if p.dynamic {
					c.decide("find " + tok.text + " with a dynamic payload (fail-closed)")
					if c.script == nil {
						return
					}
				}
				if c.script != nil && strings.Contains(p.text, "{}") {
					payload[j] = tokenOf(strings.ReplaceAll(p.markedText(), "{}", markUnknown+markSeveral))
					payload[j].single = true
				} else if p.text == "{}" {
					payload[j].dynamic = true
				}
			}
			if end == 0 {
				c.decide("find " + tok.text + " without a command (fail-closed)")
				return
			}
			c.classifyTokens(payload[:end], joinVia(via, "find "+tok.text), depth+1)
			if c.decideFlag {
				c.decide("find " + tok.text + " payload requires a decision")
				if c.script == nil {
					return
				}
			}
			skip = i + 1 + end
		}
	}
}
