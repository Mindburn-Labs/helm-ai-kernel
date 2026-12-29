package callrules

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// find starts in folders and hands what it finds to a command, which writes {}
// for it: find ~ -name "*.log" -exec rm {} +. For a rule that command takes
// what the search can find. fd does the same: fd . ~ -x rm.

// nowhere is a folder that a command works in and nobody knows which it is.
func nowhere() shellscan.Word { return shellscan.Word{Parts: []string{"", "/."}} }

func isNowhere(w shellscan.Word) bool { return slices.Equal(w.Parts, nowhere().Parts) }

// A wanted name is what a search asks for: the pieces of a file's name, or of
// the whole path that find comes to.
type wanted struct {
	pieces []string
	path   bool
}

// search gives what the find command can find: the folders it starts in with
// all that is in them, or, when it asks for names before it does anything, what
// has these names.
func (f *Facts) search(c *command) (found []shellscan.Word, names []wanted) {
	var (
		from  []shellscan.Word
		tests []argument
	)
	if c.name == "find" {
		from, tests = findStarts(c.args)
	} else {
		from, names = fdAsks(c.args)
	}
	if len(from) == 0 {
		from = append(from, shellscan.Word{Text: "."})
	}
	var starts []shellscan.Word
	for _, word := range from {
		places, _ := f.places(word, c)
		starts = append(starts, places...)
	}
	if c.name == "find" {
		names = findAsks(tests, slices.Concat(from, starts))
	}
	if names == nil {
		return starts, nil
	}
	for _, name := range names {
		found = append(found, f.withName(name, starts, c)...)
	}
	return found, names
}

// asksFor says that a file of this name can be among what the search finds.
func (c *command) asksFor(name string) bool {
	return slices.ContainsFunc(c.names, func(want wanted) bool {
		return want.path || mayFit(strings.ToLower(name), changed(shellscan.Word{Parts: want.pieces}, strings.ToLower).Parts, false)
	})
}

// withName gives the paths that a name can stand for in a search.
func (f *Facts) withName(name wanted, starts []shellscan.Word, c *command) (found []shellscan.Word) {
	first, rest := name.pieces[0], name.pieces[1:]
	if name.path {
		if first == "" {
			return []shellscan.Word{{Parts: name.pieces}}
		}
		return []shellscan.Word{f.place(shellscan.Word{Parts: append(slices.Clone(name.pieces), "")}, c.dir)}
	}
	for _, start := range starts {
		text, literal := start.Literal()
		if c.name == "find" && literal && mayFit(strings.ToLower(path.Base(text)), changed(shellscan.Word{Parts: name.pieces}, strings.ToLower).Parts, false) {
			found = append(found, start)
		}
		if isNowhere(start) {
			start = unknown()
		}
		if in := strings.TrimSuffix(text, "/") + "/"; literal { // in the folder itself, or in one below it
			found = append(found, joinedWord([]string{in + first}, rest), joinedWord([]string{in, "/" + first}, rest))
		} else {
			found = append(found, joinedWord(append(slices.Clone(start.Parts), "/"+first), rest))
		}
	}
	return found
}

// findStarts cuts the words of find into the folders it starts in and what it
// asks for. BSD and GNU have options of their own before the folders.
func findStarts(args []argument) (from []shellscan.Word, tests []argument) {
	i := 0
options:
	for ; i < len(args); i++ {
		text := args[i].word.Text
		switch {
		case text == "--", strings.HasPrefix(text, "-O"), len(text) > 1 && text[0] == '-' && strings.Trim(text[1:], "EHLPXdsx") == "":
			continue
		case text == "-D":
			i++
			continue
		case text == "-f" && i+1 < len(args):
			i++
			from = append(from, args[i].word)
			continue
		}
		break options
	}
	for ; i < len(args); i++ {
		if text := args[i].word.Text; strings.HasPrefix(text, "-") || text == "(" || text == "!" {
			break
		}
		from = append(from, args[i].word)
	}
	return from, args[i:]
}

// fdAsks gives the folders that fd looks in and the names it asks for: a
// pattern, or endings. There are none when it takes all that it finds.
func fdAsks(args []argument) (from []shellscan.Word, names []wanted) {
	var (
		pattern  *shellscan.Word
		endings  []string
		glob     bool
		withPath bool
	)
words:
	for i := 0; i < len(args); i++ {
		text, literal := args[i].word.Literal()
		option := literal && len(text) > 1 && text[0] == '-'
		is := func(names ...string) bool { return option && slices.Contains(names, text) }
		// value cuts off what stands behind an option in the same word.
		value := func(short, long string) string {
			if after, ok := strings.CutPrefix(text, long+"="); ok && option {
				return after
			}
			if after, ok := strings.CutPrefix(text, short); ok && option && !strings.HasPrefix(text, "--") {
				return strings.TrimPrefix(after, "=")
			}
			return ""
		}
		switch folder, ending := cmp.Or(value("-C", "--base-directory"), value("--search-path", "--search-path")), value("-e", "--extension"); {
		case is("-x", "-X", "--exec", "--exec-batch"):
			break words
		case is("-C", "--base-directory", "--search-path") && i+1 < len(args):
			i++
			from = append(from, args[i].word)
		case is("-e", "--extension") && i+1 < len(args):
			i++
			ending, _ = args[i].word.Literal()
			endings = append(endings, ending)
		case is("-t", "--type", "-d", "--max-depth", "--min-depth", "--exact-depth", "-E", "--exclude", "-S", "--size", "-j", "--threads", "-c", "--color", "-o", "--owner", "--changed-within", "--changed-before"):
			i++
		case folder != "":
			from = append(from, shellscan.Word{Text: folder})
		case ending != "":
			endings = append(endings, ending)
		case option:
			glob = glob || is("-g", "--glob")
			withPath = withPath || is("-p", "--full-path")
		case pattern == nil:
			pattern = &args[i].word
		default:
			from = append(from, args[i].word)
		}
	}
	name := []string{"", ""} // any name there is
	if pattern == nil {
		name = nil
	} else if text, literal := pattern.Literal(); literal && slices.Contains([]string{"", ".", ".*", "*"}, text) {
		name = nil
	} else if literal && !withPath && glob {
		name = piecesOf(*pattern)
	} else if literal && !withPath && !someRegexp.MatchString(text) {
		name = strings.Split("*"+strings.NewReplacer(".", "*", "^", "*", "$", "*", "+", "*", `\`, "*").Replace(text)+"*", "*")
	}
	if len(endings) == 0 && name != nil {
		return from, []wanted{{pieces: name}}
	}
	for _, ending := range endings {
		if ending == "" {
			names = append(names, wanted{pieces: []string{"", ""}}) // computed
			continue
		}
		names = append(names, wanted{pieces: []string{"", "." + strings.TrimPrefix(ending, ".")}})
	}
	return from, names
}

// someRegexp finds in the pattern of fd what makes a letter of it optional or
// any other.
var someRegexp = regexp.MustCompile(`[|?*{(\[]|\\\w`)

func joinedWord(first, rest []string) shellscan.Word {
	if len(first)+len(rest) == 1 {
		return shellscan.Word{Text: first[0]}
	}
	return shellscan.Word{Parts: append(first, rest...)}
}

var nameTests = []string{"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"}

// acts says that a word of find does something with what was found.
func acts(word string) bool {
	return word == "-delete" || strings.HasPrefix(word, "-exec") || strings.HasPrefix(word, "-ok")
}

// findAsks gives the names that find asks for before it does something, one for
// each action. There are none when an action, or a word that nobody can read,
// takes all that it finds.
func findAsks(args []argument, from []shellscan.Word) (names []wanted) {
	var (
		name    *wanted
		done    bool
		choices bool
	)
	for i := 0; i < len(args); i++ {
		text, ok := args[i].word.Literal()
		switch {
		case !ok || text == "(":
			return nil
		case text == "!" || text == "-not":
			if i+2 < len(args) && slices.Contains(nameTests, args[i+1].word.Text) {
				i += 2 // it finds less than without this
			}
		case text == "-o" || text == "-or" || text == ",":
			name, choices = nil, true // what follows asks anew
		case acts(text):
			if name == nil {
				return nil
			}
			names, done = append(names, *name), true
			for text != "-delete" && i+1 < len(args) && args[i].word.Text != ";" && !(args[i].word.Text == "+" && args[i-1].word.Text == "{}") {
				i++ // the words of the command it starts
			}
		case i+1 < len(args) && slices.Contains(nameTests, text):
			i++
			word := args[i].word
			if word.Open && !word.Glob {
				return nil
			}
			pieces, path := piecesOf(word), !strings.HasSuffix(text, "-name") && !strings.HasSuffix(text, "-iname")
			if pieces != nil && !(path && fitsAllIn(from, pieces)) {
				name = &wanted{pieces, path}
			}
		}
	}
	if !done && !choices && name != nil {
		return []wanted{*name}
	}
	return names
}

// fitsAllIn says that a pattern for the whole path fits all that is in one of
// the folders: find ~ -path "$HOME/*".
func fitsAllIn(folders []shellscan.Word, pieces []string) bool {
	return strings.Trim(strings.Join(pieces[1:], ""), "/") == "" && (pieces[0] == "" || slices.ContainsFunc(folders, func(folder shellscan.Word) bool {
		return strings.HasPrefix(strings.ToLower(strings.TrimSuffix(folder.Text, "/")+"/"), strings.ToLower(pieces[0]))
	}))
}

// piecesOf cuts a filename pattern at what can be any text.
func piecesOf(w shellscan.Word) []string {
	text := w.Text
	if w.Parts != nil {
		text = strings.Join(w.Parts, "*")
	}
	if cut := strings.IndexAny(text, `[\`); cut >= 0 {
		text = text[:cut] + "*"
	}
	pieces := strings.Split(strings.ReplaceAll(text, "?", "*"), "*")
	if strings.Join(pieces, "") == "" {
		return nil
	}
	return pieces
}

// places is place for a word of a command. In one that find starts, {} stands
// for what was found, and found says that the word is just that.
func (f *Facts) places(w shellscan.Word, c *command) (places []shellscan.Word, found bool) {
	text := w.Text
	if w.Parts != nil {
		text = strings.Join(w.Parts, "")
	}
	before, after, holds := strings.Cut(text, "{}")
	switch {
	case !holds || !c.searched || len(f.found) == 0:
		return []shellscan.Word{f.place(w, c.dir)}, false
	case before != "":
		return []shellscan.Word{f.place(shellscan.Word{Parts: []string{before, after}}, c.dir)}, false
	case after == "":
		return f.found, true
	}
	for _, folder := range f.found {
		parts := slices.Clone(folder.Parts)
		if parts == nil {
			parts = []string{folder.Text}
		}
		places = append(places, shellscan.Word{Parts: append(parts, after)})
	}
	return places, false
}
