package shellscan

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// This file decides which script files run without being judged by their text.
// The caller of the classifier knows them: files that are as they were before
// the work began, or that the owner has read. Their text is still followed, to
// find the files they run and load: one the caller does not know is judged as
// any other.

// ScriptTrust reports whether the caller vouches for the text of file, which
// holds content, when it runs in the folder cwd, and names the folder that such
// a script may work in.
type ScriptTrust func(file string, content []byte, cwd string) (root string, ok bool)

// WithScriptTrust lets the scripts trust vouches for run without judging what
// their text does. The vouching is for the text alone: with an argument, a
// variable or a working folder that leads out of the script's root, or that is
// itself a delete, the script is judged as any other.
func WithScriptTrust(trust ScriptTrust) Option {
	return func(c *collector) { c.trust = trust }
}

// ScriptFile is a script file the classifier read, and the folder it would run
// in.
type ScriptFile struct {
	Path    string
	Content []byte
	CWD     string
}

// maxRefusedScripts bounds the files named for one refusal.
const maxRefusedScripts = 8

// refuseFile keeps a file for whose text a script is refused.
func (c *collector) refuseFile(file string, content []byte) {
	refused := &c.work.refused
	if len(*refused) < maxRefusedScripts && !slices.ContainsFunc(*refused, func(known ScriptFile) bool { return known.Path == file }) {
		*refused = append(*refused, ScriptFile{Path: file, Content: content, CWD: c.cwd})
	}
}

// vouched reports whether the caller vouches for a file.
func (c *collector) vouched(file string, content []byte) bool {
	if c.trust == nil {
		return false
	}
	_, ok := c.trust(file, content, c.cwd)
	return ok
}

// trusts decides whether a script runs on trust. vouched says that the caller
// vouches for its text, even when what it is given makes it be judged.
func (c *collector) trusts(file string, content []byte, args []wordTok, given map[string][]shellValue) (trusted, vouched bool) {
	if c.trust == nil {
		return false, false
	}
	root, vouched := c.trust(file, content, c.cwd)
	if !vouched || c.trusted { // what a trusted script gives its own scripts is in its text
		return vouched, vouched
	}
	if c.remote || c.mayRewrite || c.cwdUnknown || len(c.elsewhere) > 0 || !underDir(c.cwd, root) {
		return false, true
	}
	for name, values := range given {
		if steersPrograms.MatchString(name) || len(values) != 1 || len(values[0].words) != 1 || values[0].absent || !c.staysInside(tokenOf(values[0].words[0]), root) {
			return false, true
		}
	}
	for _, arg := range args {
		if !c.staysInside(arg, root) {
			return false, true
		}
	}
	return !destructiveArguments(args) && !c.runsAsCommand(args), true
}

// steersPrograms matches the variables that change which program a name runs,
// or what a program loads before it starts.
var steersPrograms = regexp.MustCompile(`PATH$|^(?:BASH_.*|ENV|SHELL|SHELLOPTS|BASHOPTS|PS4|IFS|HOME|ZDOTDIR|TMPDIR|LD_.*|DYLD_.*|NODE_OPTIONS|PYTHON.*|PERL5.*|RUBY.*|GIT_.*)$`)

// staysInside reports a value that is known and, read as a path in any of the
// usual ways, names something below root other than the working folder and
// what holds it.
func (c *collector) staysInside(value wordTok, root string) bool {
	text := value.text
	if text == "" || value.dynamic || value.glob || value.several || value.unread || strings.ContainsAny(text, "*?[]{}$`\\\x00") {
		return false
	}
	inside := func(name string) bool {
		if name == "" {
			return true
		}
		if strings.HasPrefix(name, "~") {
			return false
		}
		file := c.normalizedPath(name)
		if !underDir(file, root) || underDir(c.cwd, file) {
			return false
		}
		if _, sensitive := SensitiveWriteTarget(name, c.cwd); sensitive {
			return false
		}
		// A link in the repository may lead out of it.
		if resolved, err := filepath.EvalSymlinks(file); err == nil {
			top, err := filepath.EvalSymlinks(root)
			return err == nil && underDir(resolved, top)
		}
		return true
	}
	if web := strings.HasPrefix(text, "https://") || strings.HasPrefix(text, "http://"); web {
		return true
	}
	if !inside(text) || len(text) > 2 && text[0] == '-' && text[1] != '-' && !inside(text[2:]) {
		return false
	}
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("=:,; \t\n", r) }) {
		if !inside(part) {
			return false
		}
	}
	return true
}

// runsAsCommand reports arguments that would need a decision if the script ran
// them as a command, as a wrapper does with "$@" or eval.
func (c *collector) runsAsCommand(args []wordTok) bool {
	if len(args) > maxScripts {
		return true
	}
	probe := func(read func(probe *collector)) bool {
		probe := c.scriptChild("", nil, nil)
		probe.script, probe.fromStrings = nil, true
		read(probe)
		return probe.decideFlag
	}
	for i, arg := range args {
		if strings.HasPrefix(arg.text, "-") {
			continue
		}
		if probe(func(p *collector) { p.classifyTokens(args[i:], "argument", 1) }) ||
			strings.ContainsAny(arg.text, " \t\n;&|") && probe(func(p *collector) { p.classifyString(arg.text, "argument", 1) }) {
			return true
		}
	}
	return false
}

// report records what refuses a script whether or not it runs on trust.
func (c *collector) report(reason string) {
	c.recordDestructiveEffect()
	reason = c.placed(reason)
	c.decide(reason)
	for _, list := range []*[]string{&c.seen, &c.deleted} {
		if len(*list) < maxReasons && !slices.Contains(*list, reason) {
			*list = append(*list, reason)
		}
	}
}

// placed puts the line of the script being read before a reason.
func (c *collector) placed(reason string) string {
	reason = c.withoutValues(reason)
	if c.script == nil || c.script.line == 0 {
		return reason
	}
	return fmt.Sprintf("line %d: %s", c.script.line, reason)
}

// origin is the collector that met the trusted script being followed, or c
// itself. What was written before then, the script did not write.
func (c *collector) origin() *collector {
	if c.trusted {
		return c.began
	}
	return c
}

// endTrust has the rest of a trusted script judged by its text, after it reads
// a file the caller does not vouch for into itself: that file may set any
// variable or replace any function.
func (c *collector) endTrust(file string, content []byte) {
	c.refuseFile(file, content)
	c.trusted, c.began = false, nil
	c.script.changed = path.Base(file)
}

// loadsChanged is the reason a script that was trusted is judged.
func loadsChanged(base string) string {
	return fmt.Sprintf("it loads %.80q, which changed since the session began", base)
}

// followProgram reads a trusted program for the files it loads and the scripts
// it starts. When it loads a file the caller does not vouch for, the whole
// program is judged by its text.
func (c *collector) followProgram(lang, file string, args []wordTok, content []byte) []string {
	rules, root := programLanguages[lang], path.Dir(file)
	found, _ := c.programCommands(lang, root, content, true)
	var queue []string
	if rules.imports != nil {
		queue = importedFiles(lang, rules.imports, root, file, content)
	}
	for seen := map[string]bool{file: true}; len(queue) > 0; {
		loaded := queue[0]
		queue = queue[1:]
		if seen[loaded] {
			continue
		}
		seen[loaded] = true
		module := c.readModule(lang, root, loaded, true)
		switch {
		case module.skipped:
			continue
		case module.changed:
			if found = c.judgeProgram(lang, file, args, content); len(found) > 0 {
				found = append([]string{loadsChanged(path.Base(loaded))}, found...)
			}
			return found
		case c.origin().overwritten(loaded) || c.origin().handled[loaded]:
			return []string{"an earlier command can change a file it loads"}
		}
		found = append(found, module.found...)
		queue = append(queue, module.loads...)
	}
	c.noteProgramWrites(lang, root, content)
	c.guardProgram(lang, content, args, true)
	return found
}
