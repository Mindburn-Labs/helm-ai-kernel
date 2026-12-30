package callrules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/netdest"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

func (f *Facts) command(seen shellscan.Call) command {
	c := command{of: f, unread: seen.Unread, maybe: seen.Maybe, direct: seen.Via == "", via: seen.Via, searched: searches.MatchString(seen.Via), dir: directory(seen.Dir, seen.DirKnown)}
	c.program, c.plain = programName(bounded(seen.Program))
	if name, ok := c.program.Literal(); ok {
		c.name = strings.ToLower(name)
	}
	c.args = make([]argument, 0, len(seen.Args)+2)
	for _, word := range seen.Args {
		c.args = append(c.args, argument{word: bounded(word)})
	}
	if seen.Program.Open {
		c.args = append(c.args, argument{word: anyWords()}) // $CMD can hold the arguments too
	}
	if sub, ok := strings.CutPrefix(c.name, "git-"); ok && gitCommands[sub] {
		// git keeps its subcommands as programs of their own too: git-push.
		c.alias("git")
		c.args = slices.Insert(c.args, 0, argument{word: shellscan.Word{Text: sub}})
	} else if program := packagePrograms[c.name]; program != "" {
		c.alias(program)
	} else if name := otherNames[c.name]; name != "" {
		c.alias(name)
	}
	switch c.name {
	case "git":
		c.readGit()
	case "gh", "glab":
		c.markText(0, "-t", "--title", "-b", "--body", "-n", "--notes", "-F", "--body-file", "--notes-file", "-d", "--description", "--subject", "-f", "--field", "--raw-field")
		c.settled = settled(c.name, c.args)
	case "railway":
		c.markText(0, "-s", "--service", "-e", "--environment", "--project", "--deployment")
		c.settled = settled(c.name, c.args)
	default:
		c.settled = settled(c.name, c.args)
	}
	if c.searched {
		c.names = f.names
	}
	c.files, c.named = f.filesOf(&c)
	c.takes = c.files
	if c.name == "find" || c.name == "fd" {
		f.found, f.names = f.search(&c)
		if c.names = f.names; c.names != nil {
			c.takes, c.named = nil, f.found
		} else {
			c.takes = f.found
		}
	}
	return c
}

// otherNames are programs that do what another one does, and take its words.
var otherNames = map[string]string{"hub": "git", "gfind": "find", "bfs": "find", "fdfind": "fd"}

// searches finds a program that searches among the ones that start a command,
// and appends finds fd, which writes what it finds behind the command.
var (
	searches = regexp.MustCompile(`(^| )(g?find|bfs|fd|fdfind)( |$)`)
	appends  = regexp.MustCompile(`(^| )fd(find)?$`)
)

// alias gives a command the name of the program that it is. A rule may use
// either name.
func (c *command) alias(program string) {
	c.own, c.ownPlain = c.program, c.plain
	c.name, c.program, c.plain = program, shellscan.Word{Text: program}, false
}

// programName takes the directory off a program. It follows a computed part
// only as far as the text behind it tells the name.
func programName(w shellscan.Word) (name shellscan.Word, plain bool) {
	if text, ok := w.Literal(); ok {
		base := path.Base(path.Clean(slashed(text)))
		if at := strings.LastIndexByte(base, '@'); at > 0 {
			base = base[:at] // npx vercel@latest, but not the folder postgresql@16
		}
		if scope, _, ok := strings.Cut(text, "/"); ok && strings.HasPrefix(scope, "@") && packagePrograms[scope+"/"+base] != "" {
			return shellscan.Word{Text: packagePrograms[scope+"/"+base]}, false
		}
		if len(base) > 4 && strings.EqualFold(base[len(base)-4:], ".exe") {
			base = base[:len(base)-4]
		}
		return shellscan.Word{Text: base}, base == w.Text
	}
	last := slashed(w.Parts[len(w.Parts)-1])
	if cut := strings.LastIndexByte(last, '/'); cut >= 0 && !w.Open {
		return shellscan.Word{Text: last[cut+1:]}, false
	}
	return shellscan.Word{Parts: []string{"", last}, Open: w.Open}, false
}

// packagePrograms are packages that carry a program of another name, as npx and
// its like start them.
var packagePrograms = map[string]string{"@railway/cli": "railway", "netlify-cli": "netlify", "firebase-tools": "firebase"}

// settled reports whether the words that select what a program does are all
// written out, as in "kubectl get" and "gh pr view". A word computed after
// them is then an operand and no other subcommand.
func settled(name string, args []argument) bool {
	const next = "\x00"
	words := []string{name}
	for _, arg := range args {
		text, ok := arg.word.Literal()
		if !ok || strings.HasPrefix(text, "-") || len(words) > 3 {
			break
		}
		words = append(words, text)
	}
	prefix := shellscan.Prefix(append(words, next))
	return strings.Contains(prefix, " ") && !strings.HasSuffix(prefix, next)
}

// selectingWords are subcommands of programs other than git. Elsewhere in a
// command such a word is an operand.
var selectingWords = wordSet(`
	add apply build clean create delete deploy destroy disable down edit enable exec import install kill link login
	logout merge migrate patch promote prune publish pull push purge release remove replace reset restart restore rm
	rollback run scale set start stop taint uninstall unpublish untaint up update upgrade`)

func wordSet(text string) map[string]bool {
	set := map[string]bool{}
	for word := range strings.FieldsSeq(text) {
		set[word] = true
	}
	return set
}

// gitCommands are the subcommands git has, and common ones that people add as
// programs. git runs its own before it looks for an alias, so any other word
// is an alias that can stand for anything.
var gitCommands = wordSet(`
	absorb add am annotate apply archive backfill bisect blame branch bugreport bundle cat-file check-attr check-ignore
	check-mailmap check-ref-format checkout checkout-index cherry cherry-pick citool clean clone column commit
	commit-graph commit-tree config count-objects credential credential-cache credential-store crypt cvsexportcommit
	cvsimport cvsserver daemon describe diagnose diff diff-files diff-index diff-pairs diff-tree difftool fast-export
	fast-import fetch fetch-pack filter-branch filter-repo flow fmt-merge-msg for-each-ref for-each-repo format-patch fsck
	gc get-tar-commit-id grep gui hash-object help hook http-backend http-fetch http-push imap-send index-pack init init-db instaweb
	interpret-trailers last-modified lfs log ls-files ls-remote ls-tree mailinfo mailsplit maintenance merge merge-base
	merge-file merge-index merge-one-file merge-tree mergetool mktag mktree multi-pack-index mv name-rev notes p4
	pack-objects pack-redundant pack-refs patch-id prune prune-packed pull push quiltimport range-diff read-tree rebase
	receive-pack reflog refs remote repack replace replay repo request-pull rerere reset restore rev-list rev-parse
	revert rm secret send-email send-pack shortlog show show-branch show-index show-ref sparse-checkout stage stash
	status stripspace submodule subtree svn switch symbolic-ref tag unpack-file unpack-objects update-index update-ref
	update-server-info upload-archive upload-pack var verify-commit verify-pack verify-tag version web--browse
	whatchanged worktree write-tree`)

// gitPushes are the subcommands that push. The last two are what git push runs
// itself. They name the branches as it does.
var gitPushes = wordSet("push send-pack http-push")

var gitGlobalValues = []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--attr-source"}

// readGit finds git's subcommand and what a push comes to.
func (c *command) readGit() {
	at := 0
	for at < len(c.args) {
		text, ok := c.args[at].word.Literal()
		if !ok {
			at = len(c.args)
			break
		}
		if !strings.HasPrefix(text, "-") {
			break
		}
		if slices.Contains(gitGlobalValues, text) {
			at++
		}
		at++
	}
	if at >= len(c.args) {
		// No subcommand, or a computed word that can be an alias.
		if slices.ContainsFunc(c.args, func(a argument) bool { return !written(a.word) }) {
			c.args = append(c.args, argument{word: anyWords()})
		}
		return
	}
	name := c.args[at].word.Text
	if !gitCommands[name] {
		c.args = append(c.args, argument{word: anyWords()})
		return
	}
	c.subcommand = name
	if gitPushes[name] {
		c.readPush(at + 1)
	}
	switch name {
	case "commit", "tag", "merge", "stash", "notes", "revert", "cherry-pick":
		c.markText(at+1, "-m", "--message", "-F", "--file", "--author", "--date", "--trailer", "--cleanup")
	}
}

// readPush adds the branches that a push updates, which its words name only
// in part: HEAD:main updates main, and a push that names no branch updates the
// one that is checked out or configured.
func (c *command) readPush(from int) {
	var operands []shellscan.Word
	tags, every := false, false
	derive := func(w shellscan.Word) { c.args = append(c.args, argument{word: w, derived: true}) }
	for i := from; i < len(c.args); i++ {
		word := c.args[i].word
		text, ok := word.Literal()
		switch {
		case !ok && strings.HasPrefix(word.Parts[0], "-"):
		case !ok || !strings.HasPrefix(text, "-"):
			operands = append(operands, word)
		case text == "-o" || text == "--push-option" || text == "--repo" || text == "--remote" || text == "--receive-pack" || text == "--exec":
			i++
		case text == "--all" || text == "--branches" || text == "--mirror" || text == "--stdin":
			every = true
		case text == "--tags":
			tags = true
		}
	}
	if every || len(operands) < 2 && !tags {
		derive(unknown())
	}
	if len(operands) < 2 {
		return
	}
	for _, refspec := range operands[1:] {
		text, ok := refspec.Literal()
		if !ok {
			last := len(refspec.Parts) - 1
			target := []string{"", refspec.Parts[last]}
			for i, piece := range refspec.Parts {
				if cut := strings.LastIndexByte(piece, ':'); cut >= 0 {
					target = append([]string{branchName(piece[cut+1:])}, refspec.Parts[i+1:]...)
				}
			}
			if len(target) == 1 {
				derive(shellscan.Word{Text: target[0]})
			} else {
				derive(shellscan.Word{Parts: target})
			}
			continue
		}
		if strings.HasPrefix(text, "+") {
			c.args = append(c.args, argument{word: shellscan.Word{Text: "--force"}})
			text = text[1:]
		}
		source, target, both := strings.Cut(text, ":")
		switch {
		case !both:
			target = source
		case source == "" && target != "":
			c.args = append(c.args, argument{word: shellscan.Word{Text: "--delete"}})
		}
		target = branchName(target)
		switch {
		case target == "" || target == "HEAD" || target == "@":
			derive(unknown())
		case strings.Contains(target, "*"):
			derive(shellscan.Word{Parts: strings.Split(target, "*")})
		default:
			derive(shellscan.Word{Text: target})
		}
	}
}

func branchName(ref string) string {
	return strings.TrimPrefix(strings.TrimPrefix(ref, "refs/"), "heads/")
}

func (c *command) markText(from int, options ...string) {
	for i := from; i+1 < len(c.args); i++ {
		if text, ok := c.args[i].word.Literal(); ok && slices.Contains(options, text) {
			i++
			c.args[i].text = true
		}
	}
}

// has compares a pattern with the arguments: as they are written, or, with may,
// as they can turn out.
func (c *command) has(pattern string, may bool) bool {
	if c.unread {
		return may
	}
	plain := !strings.Contains(pattern, "*")
	if plain && c.subcommand != "" && gitCommands[pattern] {
		// A git subcommand is what git does, not a word behind it: git stash
		// push is no push. Two of them have a push of their own, and so may one
		// that is a program: git-flow.
		if c.subcommand == pattern || pattern == "push" && gitPushes[c.subcommand] {
			return true
		}
		if c.subcommand != "subtree" && c.subcommand != "lfs" && c.own.Text == "" {
			return false
		}
	}
	option := strings.HasPrefix(pattern, "-")
	selects := plain && (selectingWords[pattern] || c.name == "railway" && pattern == "api")
	computedCounts := may && !(selects && c.settled)
	for _, arg := range c.args {
		if option && arg.derived || selects && arg.text {
			continue // a title that says "merge", or a service that is called api
		}
		if text, ok := arg.word.Literal(); ok {
			if fits(pattern, text) {
				return true
			}
			if name, _, attached := strings.Cut(text, "="); attached && strings.HasPrefix(pattern, "--") && fits(pattern, name) {
				return true
			}
			continue
		}
		if computedCounts && !(arg.text && !arg.word.Open) && wordMayBe(pattern, arg.word) {
			return true
		}
	}
	return option && plain && c.hasOption(pattern, may)
}

// sameOptions are two names of one option.
var sameOptions = map[string]map[byte]string{
	"git push":   {'f': "--force", 'd': "--delete", 'n': "--dry-run", 'u': "--set-upstream"},
	"git commit": {'n': "--no-verify", 'a': "--all", 'm': "--message", 's': "--signoff"},
	"git branch": {'d': "--delete", 'f': "--force", 'm': "--move"},
	"git clean":  {'f': "--force", 'n': "--dry-run"},
	"rm":         {'r': "--recursive", 'R': "--recursive", 'f': "--force"},
	"chmod":      {'R': "--recursive"},
	"chown":      {'R': "--recursive"},
}

// clusterPrograms read "-rf" as "-r -f".
var clusterPrograms = wordSet("rm git chmod chown cp mv ln ls docker podman npm gh kubectl curl tar rsync")

// hasOption finds an option under its other name, in a cluster of short
// options, or cut short, which git and the GNU tools accept.
func (c *command) hasOption(pattern string, may bool) bool {
	names := sameOptions[c.name]
	switch {
	case gitPushes[c.subcommand]:
		names = sameOptions["git push"]
	case c.subcommand != "":
		names = sameOptions[c.name+" "+c.subcommand]
	}
	letters, long := map[byte]bool{}, []string{}
	for _, arg := range c.args {
		text, ok := arg.word.Literal()
		if !ok || len(text) < 2 || text[0] != '-' || arg.derived || arg.text {
			continue
		}
		if text[1] == '-' {
			name, _, _ := strings.Cut(text, "=")
			long = append(long, name)
			continue
		}
		if len(text) <= 7 {
			for i := 1; i < len(text); i++ {
				letters[text[i]] = true
			}
		}
	}
	hasLetter := func(letter byte) bool {
		if letters[letter] {
			return true
		}
		name, ok := names[letter]
		if ok && slices.Contains(long, name) {
			return true
		}
		for other, same := range names {
			if ok && same == name && letters[other] {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(pattern, "--") {
		for letter, name := range names {
			if name == pattern && letters[letter] {
				return true
			}
		}
		return may && slices.ContainsFunc(long, func(name string) bool { return len(name) > 3 && strings.HasPrefix(pattern, name) })
	}
	if len(pattern) < 2 || len(pattern) > 4 || !may && !clusterPrograms[c.name] {
		return false
	}
	for i := 1; i < len(pattern); i++ {
		if !hasLetter(pattern[i]) {
			return false
		}
	}
	return true
}

// fileless programs do nothing to a file that an argument names.
var fileless = wordSet(`echo printf test [ : true false export local declare unset alias return exit sleep kill pkill
	killall date which type command hash uname whoami id hostname gh glab`)

// gitFileCommands take the names of files that they change.
var gitFileCommands = wordSet("add rm mv checkout restore apply clean")

// filesOf lists what the arguments name as a file. Any word can be one; a
// computed word counts where the command takes files. named are the ones that a
// search by name found.
func (f *Facts) filesOf(c *command) (files, named []shellscan.Word) {
	if fileless[c.name] {
		return nil, nil
	}
	add := func(w shellscan.Word) {
		if found, ok := f.places(w, c); ok && f.names != nil {
			named = append(named, found...)
		} else {
			files = append(files, found...)
		}
	}
	for _, arg := range c.args {
		if arg.derived || arg.text {
			continue
		}
		text, ok := arg.word.Literal()
		if !ok {
			if c.subcommand != "" && !gitFileCommands[c.subcommand] {
				continue
			}
			word := arg.word
			if strings.HasPrefix(word.Parts[0], "-") {
				_, value, attached := strings.Cut(word.Parts[0], "=")
				if !attached {
					continue
				}
				word = shellscan.Word{Parts: append([]string{value}, word.Parts[1:]...), Glob: word.Glob}
			}
			add(word)
			continue
		}
		if len(text) > 1024 || netdest.HasScheme(text) {
			continue
		}
		option := strings.HasPrefix(text, "-")
		if !option {
			add(arg.word)
		}
		if _, value, attached := strings.Cut(text, "="); attached && value != "" {
			add(shellscan.Word{Text: strings.TrimPrefix(value, "@")})
		} else if option && len(text) > 2 && text[1] != '-' && strings.Contains(text, "/") {
			add(shellscan.Word{Text: text[2:]})
		}
		if name, ok := strings.CutPrefix(text, "@"); ok && name != "" {
			add(shellscan.Word{Text: name})
		}
	}
	if c.takesPlace() {
		add(shellscan.Word{Text: "."})
	}
	if appends.MatchString(c.via) && !slices.ContainsFunc(c.args, func(a argument) bool { return strings.Contains(a.word.Text, "{") }) {
		add(shellscan.Word{Text: "{}"})
	}
	return files, named
}

// takesPlace says that a command works on the directory it runs in, because it
// names no other: find -delete, git clean -fdx.
func (c *command) takesPlace() bool {
	args := c.args
	switch {
	case c.name == "find":
		from, _ := findStarts(args)
		return len(from) == 0
	case c.subcommand == "clean":
		places, _ := c.cleaning()
		return !places
	}
	return false
}

// cleaning reads the words of git clean: whether they name places, and whether
// it only shows what it would delete.
func (c *command) cleaning() (places, shows bool) {
	at := slices.IndexFunc(c.args, func(a argument) bool { return a.word.Text == "clean" })
	for i := at + 1; i < len(c.args); i++ {
		text, ok := c.args[i].word.Literal()
		switch {
		case text == "--":
			return places || i+1 < len(c.args), shows
		case !ok || !strings.HasPrefix(text, "-"):
			places = true
		case text == "--exclude":
			i++
		case len(text) > 2 && strings.HasPrefix("--dry-run", text):
			shows = true
		case strings.HasPrefix(text, "--"):
			shows = shows && !strings.HasPrefix(text, "--no-d")
		default: // -fdxn, and -fdxe with what it leaves alone behind it
			letters, _, excludes := strings.Cut(text, "e")
			if shows = shows || strings.Contains(letters, "n"); excludes && strings.HasSuffix(text, "e") {
				i++
			}
		}
	}
	return places, shows
}

// treePrograms work on everything below a directory they are given.
var treePrograms = wordSet("rm rmdir mv cp chmod chown chgrp rsync tar zip scp shred trash rimraf")

func (c *command) takesTree() bool {
	if c.subcommand == "clean" {
		_, shows := c.cleaning()
		return !shows
	}
	return treePrograms[c.name] || c.searched && c.names == nil || c.name == "find" && slices.ContainsFunc(c.args, func(a argument) bool { return acts(a.word.Text) })
}
