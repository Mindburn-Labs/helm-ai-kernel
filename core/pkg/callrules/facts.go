package callrules

import (
	"path"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/netdest"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// Call is what the hook has read of one tool call. It takes the commands from
// the shell scanner and the destinations from the classifier; nothing here
// reads a command line again.
type Call struct {
	Tool      string
	Workspace string
	Home      string
	// Shell is the command line of a shell tool, nil for any other tool.
	Shell *shellscan.Seen
	// Destinations are network targets as the classifier names them. One that
	// does not parse is a destination nobody knows yet.
	Destinations []string
	// Files are paths that the input of a file tool names.
	Files []string
	// Unread is true when the hook could not read all of the call.
	Unread bool
}

// Facts is a call as the rules see it.
type Facts struct {
	tool      string
	workspace string
	home      string
	commands  []command
	hosts     []shellscan.Word
	files     []shellscan.Word // named by the tool input or by a redirect
	mayReach  []shellscan.Word // hosts that a script or a program names
	mayTouch  []shellscan.Word // files that a program names
	found     []shellscan.Word // what the last find of the call can find
	names     []wanted         // the names it asks for, if it does
	computed  bool             // a part is computed at run time or was not read
}

// command is one command of the call. Its program is the name without the
// directory; plain is true when it was written that way.
type command struct {
	of      *Facts
	program shellscan.Word
	plain   bool
	args    []argument
	files   []shellscan.Word // what its words name
	named   []shellscan.Word // what has the name that find asks for
	takes   []shellscan.Word // what it works on as a whole: its files, or what find finds
	dir     shellscan.Word
	maybe   bool
	unread  bool
	direct  bool // it stands in no wrapper, no word of the whole call is computed, and nothing in it changes the shell

	via      string         // what starts it
	searched bool           // find or fd starts it
	names    []wanted       // what the search asks for that it is, or that starts it
	own      shellscan.Word // the name it was called by, when program is the one behind it: git-lfs, netlify-cli
	ownPlain bool

	name       string // the program in lower case, when it is written out
	subcommand string // git's, when it is written out and one that git has
	settled    bool   // the subcommand of another program is written out
}

type argument struct {
	word shellscan.Word
	// derived arguments are not written in the call; they are what it comes to,
	// such as the branch that HEAD:main updates. They are never options.
	derived bool
	// text is the value of an option that takes free text, a commit message.
	// When it is computed it stands for no argument of the command.
	text bool
}

// Read turns a call into facts.
func Read(call Call) *Facts {
	f := &Facts{tool: call.Tool, home: cleanDir(call.Home), workspace: cleanDir(call.Workspace), computed: call.Unread}
	if call.Unread {
		f.commands = append(f.commands, f.unreadCommand())
	}
	for _, target := range call.Destinations {
		if destination, err := netdest.Parse(strings.TrimSpace(target)); err == nil {
			f.hosts = append(f.hosts, shellscan.Word{Text: strings.ToLower(destination.Host)})
		} else {
			f.hosts = append(f.hosts, unknown())
			f.computed = true
		}
	}
	here := shellscan.Word{Text: f.workspace}
	for _, file := range call.Files {
		f.files = append(f.files, f.place(shellscan.Word{Text: file}, here))
	}
	if call.Shell == nil {
		return f
	}
	computed := call.Unread || call.Shell.Unread || call.Shell.Sets
	if call.Shell.Unread {
		f.commands = append(f.commands, f.unreadCommand())
	}
	for _, seen := range call.Shell.Calls {
		read := f.command(seen)
		computed = computed || !seen.Maybe && (seen.Unread || !written(seen.Program) || slices.ContainsFunc(seen.Args, func(w shellscan.Word) bool { return !written(w) }))
		f.commands = append(f.commands, read)
	}
	for _, held := range call.Shell.InScripts {
		f.commands = append(f.commands, f.command(held))
		for _, arg := range held.Args {
			f.mayReach = append(f.mayReach, hostIn(arg.Text)...)
		}
	}
	for _, named := range call.Shell.Named {
		f.mayReach = append(f.mayReach, hostIn(named.Word.Text)...)
		if !strings.Contains(named.Word.Text, "://") {
			f.mayReach = append(f.mayReach, shellscan.Word{Text: strings.ToLower(named.Word.Text)})
			f.mayTouch = append(f.mayTouch, f.place(named.Word, directory(named.Dir, named.DirKnown)))
		}
	}
	for _, file := range call.Shell.Files {
		computed = computed || !written(file.Word)
		f.files = append(f.files, f.place(bounded(file.Word), directory(file.Dir, file.DirKnown)))
	}
	for _, seen := range call.Shell.Calls {
		computed = computed || shellChanges[seen.Program.Text]
	}
	for i := range f.commands {
		f.commands[i].direct = f.commands[i].direct && !computed
	}
	f.computed = f.computed || computed
	return f
}

// hostIn is the host of a word that is an address with its scheme.
func hostIn(text string) []shellscan.Word {
	if !strings.Contains(text, "://") {
		return nil
	}
	destination, err := netdest.Parse(text)
	if err != nil {
		return nil
	}
	return []shellscan.Word{{Text: strings.ToLower(destination.Host)}}
}

// shellChanges can make a later word of the shell mean another program.
var shellChanges = wordSet("source . eval hash enable alias trap set shopt builtin command exec export typeset declare local autoload zmodload setopt fc bind")

func unknown() shellscan.Word { return shellscan.Word{Parts: []string{"", ""}} }

// anyWords stands for any number of words.
func anyWords() shellscan.Word { return shellscan.Word{Parts: []string{"", ""}, Open: true} }

func (f *Facts) unreadCommand() command {
	return command{of: f, program: unknown(), unread: true}
}

func written(w shellscan.Word) bool {
	_, ok := w.Literal()
	return ok
}

func cleanDir(dir string) string {
	if dir == "" {
		return ""
	}
	return withoutPrivate(path.Clean(slashed(dir)))
}

// directory is where a command runs. The scanner has put the home directory in
// the place of ~, so a folder that is still called ~ has that name.
func directory(dir string, known bool) shellscan.Word {
	if !known || dir == "" {
		return unknown()
	}
	return shellscan.Word{Text: cleanDir(dir)}
}

// atHome gives a path that begins with ~, or with ~ and the name of the person
// whose home directory it is, its place.
func (f *Facts) atHome(text string) (string, bool) {
	name, rest, _ := strings.Cut(text, "/")
	if name != "~" && (f.home == "" || name != "~"+path.Base(f.home)) {
		return "", false
	}
	return withoutPrivate(path.Clean(f.home + "/" + rest)), true
}

// slashed turns the separators of a Windows path; elsewhere a backslash in a
// path is rare enough that both spellings may match.
func slashed(text string) string { return strings.ReplaceAll(text, `\`, "/") }

// withoutPrivate gives the three directories that macOS keeps under /private
// the names people write.
func withoutPrivate(text string) string {
	if rest, ok := strings.CutPrefix(text, "/private"); ok {
		for _, dir := range []string{"/tmp", "/var", "/etc"} {
			if rest == dir || strings.HasPrefix(rest, dir+"/") {
				return rest
			}
		}
	}
	return text
}

// place makes a file word absolute. What is computed in it is taken as text
// that does not climb with "..".
func (f *Facts) place(w, dir shellscan.Word) shellscan.Word {
	if text, ok := w.Literal(); ok {
		text = slashed(text)
		if place, ok := f.atHome(text); ok {
			return shellscan.Word{Text: place}
		}
		switch {
		case path.IsAbs(text):
			return shellscan.Word{Text: withoutPrivate(path.Clean(text))}
		}
		if base, ok := dir.Literal(); ok && base != "" {
			return shellscan.Word{Text: withoutPrivate(path.Join(base, text))}
		}
		if text = path.Clean("/" + text); text == "/" {
			return nowhere()
		}
		return shellscan.Word{Parts: []string{"", text}}
	}
	parts := make([]string, len(w.Parts))
	for i, piece := range w.Parts {
		parts[i] = slashed(piece)
		if strings.Contains(parts[i], "..") {
			return unknown()
		}
	}
	glob := w.Glob
	switch first := strings.TrimPrefix(parts[0], "./"); {
	case strings.HasPrefix(first, "~") && strings.Contains(first, "/"):
		folder, rest, _ := strings.Cut(first, "/")
		if place, ok := f.atHome(folder); ok {
			parts[0] = place + "/" + rest
		}
	case strings.HasPrefix(first, "/") || parts[0] == "" && !w.Glob:
	default:
		if base, ok := dir.Literal(); ok && base != "" {
			parts[0] = strings.TrimSuffix(base, "/") + "/" + first
		} else {
			parts = append([]string{""}, parts...)
			parts[1] = "/" + first
			glob = false // the directory before the name can hold a slash
		}
	}
	parts[0] = withoutPrivate(parts[0])
	return shellscan.Word{Parts: parts, Glob: glob}
}
