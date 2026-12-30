// Package ruledraft turns a person's sentence into a draft of a rule for the
// pre-tool hook. A draft decides nothing: the Kernel checks its structure, says
// what it means, tries it on the calls already recorded, and the person turns
// it on or does not.
//
// FromWords needs no model. FromModel asks one the person has chosen.
package ruledraft

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

// Draft is what was understood of a sentence.
type Draft struct {
	Kind string `json:"kind"`
	// KindGiven is false when the sentence does not say whether to stop the
	// calls, ask about them or let them pass. Kind is then callrules.Ask.
	KindGiven bool              `json:"kind_given"`
	Any       []callrules.Match `json:"any"`
	// Notes say where the draft reaches further than the sentence.
	Notes []string `json:"notes"`
	// Unsure holds the words of the sentence that nothing in the draft stands
	// for, so the person sees what was not understood.
	Unsure []string `json:"unsure"`
	// Foreign says that nothing was found in a sentence that is not English. A
	// model can read it.
	Foreign bool `json:"foreign"`
	// Question asks for what the sentence left open, when there is no draft
	// without it.
	Question string `json:"question"`

	lost string // what the question is about, when HELM knows no way it is deleted
}

// Seen is what the agents on this computer have used so far. It tells the name
// of a program from an ordinary word.
type Seen struct {
	Programs   map[string][]string // with the arguments each was given
	Tools      []string
	Hosts      []string
	Workspaces []string
}

type token struct {
	text   string // as it is written, without the punctuation around it
	word   string // in lower case
	quoted bool
	comma  bool // a comma stands after it
	used   bool
}

// sentence is a person's sentence, or one clause of it.
type sentence struct {
	tokens []*token
	start  int // where a clause begins in its sentence
	seen   Seen
	any    []callrules.Match
	whole  bool     // the act of the clause names its object: "delete files"
	into   bool     // it merges into a branch, and its commands do not name that
	named  []string // the branches it deletes: "the staging branch"
	notes  []string
	// question asks for what is to be kept, when HELM knows no way it goes.
	question string
	lost     string // what it asks about
}

var (
	quotedPattern  = regexp.MustCompile("`([^`]+)`|\"([^\"]+)\"|“([^”]+)”|'([^' ][^']*)'(?:\\s|$|[.,;!?])")
	addressPattern = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	writing        = regexp.MustCompile(`(?i)\b(edit|writ|chang|modif|overwrit|updat)`)
	reading        = regexp.MustCompile(`(?i)\b(read|open|look|see|touch)`)
	hostPattern    = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,})$`)
	filePattern    = regexp.MustCompile(`^[\w*.-]*\.[A-Za-z0-9*]{1,8}$`)
	flagPattern    = regexp.MustCompile(`^--?[A-Za-z][\w-]*`)
)

// FromWords reads a sentence in English, or in any language when it names
// programs, hosts and files as they are written in a command.
func FromWords(text string, seen Seen) Draft {
	draft := fromTokens(split(text), seen)
	paths := slices.ContainsFunc(draft.Any, func(m callrules.Match) bool { return len(m.Paths) > 0 && m.Program == "" })
	if paths && writing.MatchString(text) && !reading.MatchString(text) {
		draft.Notes = append(draft.Notes, "It covers reading these files as well.")
	}
	return draft
}

func fromTokens(tokens []*token, seen Seen) Draft {
	tokens, rest := oneRule(tokens, seen)
	draft := readOne(tokens, seen)
	if rest != "" {
		draft.Notes = slices.Insert(draft.Notes, 0, "Write a second rule for “"+rest+"”.")
	}
	return draft
}

// readOne is fromTokens for the words of one rule.
func readOne(tokens []*token, seen Seen) Draft {
	draft := Draft{Unsure: []string{}, Notes: []string{}}
	tokens, except := exception(tokens)
	if except != "" {
		draft.Unsure = append(draft.Unsure, except)
	}
	s := &sentence{tokens: tokens, seen: seen}
	draft.Kind, draft.KindGiven = s.kind()
	workspaces, unnamed := s.workspaces()
	if unnamed != "" {
		draft.Unsure = append(draft.Unsure, unnamed)
		if len(seen.Workspaces) > 0 {
			draft.Notes = append(draft.Notes, "It is about every project. Name the one you mean, as in “in "+projectName(seen.Workspaces[0])+"”.")
		}
	}
	matches := s.matches(draft.Kind == callrules.Allow)
	if draft.Kind == callrules.Allow && s.question != "" {
		matches = nil // what is left of the sentence would allow more than it says
	}
	draft.Notes = append(draft.Notes, s.notes...)
	for _, t := range tokens {
		if name := agentNames[t.word]; name != "" && len(matches) > 0 && !t.quoted {
			draft.Notes = append(draft.Notes, "It counts for every agent, not for "+name+" alone.")
			break
		}
	}
	for _, match := range matches {
		match.Workspaces = workspaces
		if !slices.ContainsFunc(draft.Any, func(other callrules.Match) bool { return equal(match, other) }) && !joined(draft.Any, match) {
			draft.Any = append(draft.Any, match)
		}
	}
	if len(draft.Any) > callrules.MaxMatches {
		draft.Any = draft.Any[:callrules.MaxMatches]
		draft.Notes = append(draft.Notes, "One rule holds no more than this. Write a second one for what is missing.")
	}
	for _, t := range s.tokens {
		onlyHere := t.word == "only" && draft.Kind != callrules.Allow // It speaks of all other calls.
		if !t.used && (!plainWords[t.word] || onlyHere) && (len(draft.Any) == 0 || !asideWords[t.word]) {
			if again := (&sentence{tokens: []*token{t}}).text(); draft.Kind == callrules.Never && never.MatchString(again) || draft.Kind == callrules.Ask && asking.MatchString(again) || draft.Kind == callrules.Allow && allow.MatchString(again) {
				continue // "never push and never publish"
			}
			draft.Unsure = append(draft.Unsure, t.text)
		}
	}
	switch {
	case len(draft.Any) == 0:
		draft.Question = s.question
	case s.question != "" && draft.Kind != callrules.Allow:
		draft.Notes = append(draft.Notes, s.question)
	}
	draft.lost = s.lost
	draft.Foreign = len(draft.Any) == 0 && draft.Question == "" && foreign(tokens)
	return draft
}

// foreign says that a sentence is not English, as far as its small words tell.
func foreign(tokens []*token) bool {
	for _, t := range tokens {
		if strings.ContainsFunc(t.word, func(r rune) bool { return r > unicode.MaxASCII && unicode.IsLetter(r) }) {
			return true
		}
	}
	return len(tokens) > 1 && !slices.ContainsFunc(tokens, func(t *token) bool { return plainWords[t.word] && !foreignWords[t.word] })
}

func written(tokens []*token) string {
	words := make([]string, len(tokens))
	for i, t := range tokens {
		words[i] = t.text
	}
	return strings.Join(words, " ")
}

// oneRule cuts off a part that wants something else for other calls: "ask me
// before you push but never publish" is two rules.
func oneRule(tokens []*token, seen Seen) (first []*token, rest string) {
	var starts []int
	for i := 1; i < len(tokens); i++ {
		if joins(tokens[i-1]) && turns.MatchString((&sentence{tokens: tokens[i:min(i+3, len(tokens))]}).text()) {
			starts = append(starts, i)
		}
	}
	for n, i := range starts {
		end := len(tokens)
		if n+1 < len(starts) {
			end = starts[n+1]
		}
		copied := func(part []*token) []*token {
			var out []*token
			for _, t := range part {
				one := *t
				out = append(out, &one)
			}
			return out
		}
		kind, given := (&sentence{tokens: copied(tokens[:i])}).kind()
		after := readOne(copied(tokens[i:end]), seen)
		if given && after.KindGiven && after.Kind != kind && len(after.Any) > 0 {
			return tokens[:i], written(tokens[i:])
		}
	}
	return tokens, ""
}

func joins(t *token) bool {
	return t.comma || !t.quoted && joinWords[t.word]
}

var joinWords = words("and or nor but then und oder et ou y o и или но а")

// exception cuts off what a rule cannot say: the calls that it is not about.
// Read as a condition it would turn the sentence around.
func exception(tokens []*token) (kept []*token, except string) {
	text := (&sentence{tokens: tokens}).text()
	at := excepting.FindStringIndex(text)
	if at == nil || asking.MatchString(text[at[0]:]) || freely.MatchString(text[at[0]:]) {
		return tokens, ""
	}
	n := strings.Count(text[:at[0]+1], " ") - 1
	return tokens[:n], written(tokens[n:])
}

// clause is what one part of a sentence says: an act, with or without the
// place it is about.
type clause struct {
	ways                   []callrules.Match
	branches, hosts, files []string
	whole, verb, into      bool
}

func (c *clause) places() bool { return len(c.branches)+len(c.hosts)+len(c.files) > 0 }

// matches reads the sentence clause by clause, so that "never delete files or
// read .env" does not become "never delete .env".
func (s *sentence) matches(exact bool) []callrules.Match {
	var clauses []*clause
	var at []serviceAt
	if !exact {
		at = s.services()
	}
	from, deletes := 0, false
	for i, t := range s.tokens {
		if i+1 < len(s.tokens) && (!joins(t) || s.listsBranches(from, i+1)) {
			continue
		}
		part := &sentence{tokens: s.tokens[from : i+1], start: from, seen: s.seen}
		from = i + 1
		said := deleting.FindStringIndex(part.text())
		verb, own := said != nil, part.begins()
		goesOn := deletes && !own
		if elsewhere := slices.ContainsFunc(at, func(v serviceAt) bool { return !hosted[strings.ToLower(v.name)] }); !elsewhere && (verb || goesOn) {
			behind := 0
			if verb {
				behind = strings.Count(part.text()[:said[1]-1], " ")
			}
			if part.deletesBranch(behind, exact) {
				for _, service := range at {
					ways, _ := service.ways(other)
					part.any = append(part.any, ways...)
					part.note("It covers every delete on " + service.name + ".")
				}
			}
		}
		part.phrasesWithProgram()
		again := part.deletions(at, goesOn, exact)
		part.commands(exact)
		part.phrases()
		part.deleted(goesOn && !verb && len(clauses) > 0 && !actsOnFiles(clauses[len(clauses)-1].ways))
		s.question, s.lost = cmp.Or(s.question, part.question), cmp.Or(s.lost, part.lost)
		c := &clause{ways: part.any, whole: part.whole, into: part.into}
		c.branches, c.hosts, c.files = part.branches(), part.hosts(exact), part.files(exact)
		for _, note := range part.notes {
			s.note(note)
		}
		c.verb = !verb && own
		deletes = verb || again || deletes && !c.verb && len(c.ways) == 0
		switch {
		case len(c.ways) == 0 && !c.places():
		case len(c.ways) == 0 && !c.verb && len(clauses) > 0:
			// "to example.com or example.org": more places for the same act.
			last := clauses[len(clauses)-1]
			last.branches, last.hosts, last.files = append(last.branches, c.branches...), append(last.hosts, c.hosts...), append(last.files, c.files...)
		default:
			clauses = append(clauses, c)
		}
	}
	// "push or merge to main": the place stands after the last act.
	for i := len(clauses) - 2; i >= 0; i-- {
		c, next := clauses[i], clauses[i+1]
		if !c.whole && !c.places() && len(c.ways) > 0 && next.places() && (len(next.ways) > 0 || actsOnFiles(c.ways)) {
			c.branches, c.hosts, c.files = next.branches, next.hosts, next.files
		}
	}
	var found []callrules.Match
	for _, c := range clauses {
		found = append(found, c.matches()...)
	}
	return found
}

// begins says that a clause has an act of its own, and does not go on with the
// one before: "delete a volume or read a.txt".
func (s *sentence) begins() bool {
	if slices.ContainsFunc(s.tokens, func(t *token) bool { return placeVerbs[t.word] }) {
		return true
	}
	if len(s.tokens) < 2 {
		return false
	}
	first, next := s.tokens[0], s.tokens[1]
	if startsAct[first.word] {
		return true
	}
	if first.used || first.quoted || plainWords[first.word] || descriptions[first.word] || fileThings[first.word] || (&sentence{tokens: s.tokens[:1]}).namesFile() {
		return false
	}
	// An unknown word is an act before what it is about: "print a.txt", but not
	// "temporary files".
	return determines[next.word] || (&sentence{tokens: s.tokens[1:]}).namesFile() && !fileThings[next.word]
}

func actsOnFiles(ways []callrules.Match) bool {
	return !slices.ContainsFunc(ways, func(m callrules.Match) bool {
		return !filePrograms[m.Program] && !(m.Program == "git" && slices.Contains(m.ArgsAll, "clean"))
	})
}

// takesBranch says that a command names the branch that it is about.
func (c *clause) takesBranch(m callrules.Match) bool {
	return m.Program == "git" && len(m.ArgsAll) > 0 && !slices.Contains(m.ArgsAll, "clean") && !(c.into && slices.Contains(m.ArgsAll, "merge"))
}

func (c *clause) matches() []callrules.Match {
	var found []callrules.Match
	for _, way := range c.ways {
		if len(c.branches) > 1 && len(way.ArgsAny) > 0 && c.takesBranch(way) {
			for _, branch := range c.branches {
				way.ArgsAll = append(slices.Clone(way.ArgsAll), branch)
				found = append(found, way)
				way.ArgsAll = way.ArgsAll[:len(way.ArgsAll)-1]
			}
			continue
		}
		found = append(found, way)
	}
	commands := len(found) > 0 && !slices.ContainsFunc(found, func(m callrules.Match) bool { return m.Program == "" })
	for i := range found {
		if c.takesBranch(found[i]) {
			if len(c.branches) == 1 {
				found[i].ArgsAll = append(slices.Clone(found[i].ArgsAll), c.branches[0])
			} else if len(c.branches) > 1 && len(found[i].ArgsAny) == 0 {
				found[i].ArgsAny = c.branches
			}
		}
		if commands {
			found[i].Hosts, found[i].Paths = c.hosts, c.files
		}
	}
	if !commands && len(c.hosts) > 0 {
		found = append(found, callrules.Match{Hosts: c.hosts})
	}
	if !commands && len(c.files) > 0 {
		found = append(found, callrules.Match{Paths: c.files})
	}
	return found
}

// joined puts a match into one that differs only in the words of which one has
// to be there.
func joined(matches []callrules.Match, match callrules.Match) bool {
	for i, other := range matches {
		words := other.ArgsAny
		if other.ArgsAny = match.ArgsAny; len(words) == 0 || len(match.ArgsAny) == 0 || !equal(other, match) {
			continue
		}
		words = slices.Clone(words)
		for _, word := range match.ArgsAny {
			if !slices.Contains(words, word) {
				words = append(words, word)
			}
		}
		if len(words) > 16 {
			return false
		}
		matches[i].ArgsAny = words
		return true
	}
	return false
}

func equal(a, b callrules.Match) bool {
	return a.Tool == b.Tool && a.Program == b.Program && slices.Equal(a.ArgsAll, b.ArgsAll) && slices.Equal(a.ArgsAny, b.ArgsAny) &&
		slices.Equal(a.Hosts, b.Hosts) && slices.Equal(a.Paths, b.Paths) && slices.Equal(a.Workspaces, b.Workspaces)
}

// split keeps what stands in quotes together: that is a command or a name.
func split(text string) []*token {
	var tokens []*token
	plain := func(part string) {
		for field := range strings.FieldsSeq(part) {
			comma := strings.HasSuffix(field, ",") || strings.HasSuffix(field, ";")
			field = strings.Trim(field, ",;:!?()[]«»\"'“”")
			if !strings.HasSuffix(field, "..") {
				field = strings.TrimSuffix(field, ".")
			}
			if field != "" {
				word := strings.ReplaceAll(strings.ToLower(field), "’", "'")
				if whole := shortened[word]; whole != "" {
					word = whole
				}
				tokens = append(tokens, &token{text: field, word: word, comma: comma})
			} else if comma && len(tokens) > 0 {
				tokens[len(tokens)-1].comma = true
			}
		}
	}
	rest := 0
	for _, at := range quotedPattern.FindAllStringSubmatchIndex(text, -1) {
		plain(text[rest:at[0]])
		for group := 1; group <= 4; group++ {
			if from, to := at[2*group], at[2*group+1]; from >= 0 {
				if inside := strings.TrimSpace(text[from:to]); inside != "" {
					tokens = append(tokens, &token{text: inside, word: strings.ToLower(inside), quoted: true})
				}
				rest = to + 1
			}
		}
	}
	plain(strings.TrimLeft(text[min(rest, len(text)):], "`\"”'"))
	return tokens
}

// text joins the words that are not used yet, so that a phrase can be found.
func (s *sentence) text() string {
	words := make([]string, len(s.tokens))
	for i, t := range s.tokens {
		words[i] = t.word
		if t.quoted || t.used {
			words[i] = "\x00"
		}
	}
	return " " + strings.Join(words, " ") + " "
}

// use marks the words of a phrase.
func (s *sentence) use(phrase string) {
	for word := range strings.FieldsSeq(phrase) {
		for _, t := range s.tokens {
			if !t.used && !t.quoted && t.word == word {
				t.used = true
				break
			}
		}
	}
}

func phrase(words string) *regexp.Regexp { return regexp.MustCompile(` (?:` + words + `)(?: |$)`) }

var (
	freely = phrase(`without (?:asking|a question|my (?:yes|ok|okay|approval|permission))|(?:do not|don't|don’t|never|no need to|stop) ask(?:ing)?(?: me)?|без (?:вопросов|спроса)|не спрашивай(?: меня)?`)
	asking = phrase(`keep an eye on|watch out for|warn me|tell me|let me know|ask(?: me)?(?: first)?|asks|asking|check with me|confirm(?: with me)?|approve|approval|permission|my (?:yes|ok|okay)|wait for me|only if i say(?: so)?|unless i (?:say|agree|approve|allow it)(?: so)?|let me decide|спроси(?:ть)?(?: меня)?|спрашивай(?: меня)?|с моего разрешения|frag(?:e|en)?(?: mich)?|demande(?:r)?(?:-moi)?|preg[uú]nta(?:me|r)?`)
	never  = phrase(`(?:do not|don't|don’t|never) (?:allow|let|permit)|never|do not|don't|don’t|must not|mustn't|can't|cannot|no|not|stop|block|forbid|deny|refuse|prevent|ban|disallow|keep (?:them |it |agents )?away from|никогда(?: не)?|нельзя|запрети(?:ть)?|не|nie|niemals|verbiete|jamais|interdire|nunca|jam[aá]s|prohibir`)
	// excepting begins the calls that a sentence leaves out.
	excepting = phrase(`except(?: for| to| from| in| on)?|excluding|apart from|other than|besides|unless|кроме|außer|sauf|excepto`)
	// turns begins a part of a sentence that wants something of its own.
	turns = regexp.MustCompile(`^ (?:never|do not|don't|don’t|always|allow|let|permit|block|stop|forbid|deny|ask me|никогда|спроси|разреши|можно|нельзя) `)
	allow = phrase(`allow|allowed to|let|permit|may|can|always|free to|ok to|okay to|fine to|разреши(?:ть)?|можно|erlaube|autoriser?|permitir|permite`)
)

// kind reads what is to happen to the calls. "Never push without asking" asks;
// "run the tests without asking" lets them pass.
func (s *sentence) kind() (string, bool) {
	text := s.text()
	take := func(pattern *regexp.Regexp) bool {
		found := pattern.FindString(text)
		s.use(found)
		return found != ""
	}
	free := take(freely)
	text = s.text()
	forbids := take(never)
	switch {
	case free && forbids:
		return callrules.Ask, true
	case free:
		take(allow)
		return callrules.Allow, true
	case take(asking):
		return callrules.Ask, true
	case forbids:
		return callrules.Never, true
	case take(allow):
		return callrules.Allow, true
	}
	return callrules.Ask, false
}

// workspaces finds the projects a sentence names: "in harbor-notes". "In this
// project" is the only one there is; among several it names none, and unnamed
// then holds these words.
func (s *sentence) workspaces() (found []string, unnamed string) {
	for i, t := range s.tokens {
		if i == 0 || t.used || !inside[s.tokens[i-1].word] {
			continue
		}
		last := i
		for _, workspace := range s.seen.Workspaces {
			if t.text == workspace || strings.EqualFold(projectName(workspace), t.text) {
				found = append(found, workspace)
				t.used = true
			}
		}
		if this := thisOne[t.word] && i+1 < len(s.tokens) && aProject[s.tokens[i+1].word]; this {
			last++
			if t.used, s.tokens[last].used = true, true; len(s.seen.Workspaces) == 1 {
				found = append(found, s.seen.Workspaces[0])
			} else {
				unnamed = written(s.tokens[i-1 : last+1])
			}
		}
		if t.used && last+1 < len(s.tokens) && s.tokens[last+1].word == "only" {
			s.tokens[last+1].used = true
		}
	}
	return found, unnamed
}

var inside, thisOne, aProject = words("in inside within"), words("this my our the"), words("project repo repository workspace codebase")

func projectName(workspace string) string { return baseName(strings.ReplaceAll(workspace, `\`, "/")) }

func baseName(name string) string { return path.Base(name) }

// commands finds programs that are named as such: in quotes, seen before with
// the words that follow, or known by a name that is no ordinary word. A rule
// that allows takes each word of the command, known or not: without one it
// would allow more than was said.
func (s *sentence) commands(exact bool) {
	for i, t := range s.tokens {
		if t.used {
			continue
		}
		if strings.HasPrefix(t.text, "mcp__") || slices.Contains(s.seen.Tools, t.text) {
			t.used = true
			s.any = append(s.any, callrules.Match{Tool: t.text})
			continue
		}
		if t.quoted {
			if fields := strings.Fields(t.text); len(fields) > 1 || knownPrograms[fields[0]] || s.isProgram(fields[0]) {
				t.used = true
				s.any = append(s.any, command(fields[0], fields[1:]))
				if len(fields) > 1 && !slices.Contains(s.seen.Programs[fields[0]], fields[1]) {
					if name, _ := subcommand(fields[0], fields[1]); name != "" && name != fields[1] {
						s.notes = append(s.notes, fields[0]+" has no command “"+fields[1]+"”. Did you mean “"+name+"”?")
					}
				}
			}
			continue
		}
		known, seen := knownPrograms[t.word], s.isProgram(t.word)
		if !known && !seen {
			continue
		}
		if i+1 < len(s.tokens) && folderWords[s.tokens[i+1].word] && !strings.HasPrefix(s.tokens[i+1].word, "file") {
			continue // "the supabase folder"
		}
		var args []string
		for _, next := range s.tokens[i+1:] {
			if next.used || next.quoted {
				break
			}
			before := slices.Contains(s.seen.Programs[t.word], next.text)
			if len(args) == 0 && subcommands[t.word] != nil && !flagPattern.MatchString(next.text) {
				name, sure := subcommand(t.word, next.word)
				if sure || name != "" && !before && !plainWords[next.word] {
					if !sure {
						s.notes = append(s.notes, "It reads “"+next.text+"” as “"+name+"”.")
					}
					args = append(args, name)
					next.used = true
					continue
				}
				if !before && !exact {
					break
				}
			}
			if len(args) == 1 && takesName[args[0]] && subcommands[t.word] != nil && (!plainWords[next.word] || endsCommand[next.word]) && !hostPattern.MatchString(next.word) {
				args = append(args, next.text)
				next.used = true
				continue
			}
			if plainWords[next.word] || hostPattern.MatchString(next.word) {
				break
			}
			literal := exact && !strings.Contains(next.text, "/") && !filePattern.MatchString(next.text) && !adverbs[next.word]
			if !flagPattern.MatchString(next.text) && !before && !(len(args) == 0 && known) && !deleteWords[next.word] && !literal {
				break
			}
			args = append(args, next.text)
			next.used = true
		}
		// "make", "go" and "find" are words too: they count with an argument, or
		// after "run".
		if ordinaryWords[t.word] && len(args) == 0 && (i == 0 || !slices.Contains([]string{"run", "running", "use", "using", "call"}, s.tokens[i-1].word)) {
			continue
		}
		t.used = true
		name := t.text
		if known {
			name = t.word
		}
		s.any = append(s.any, command(name, args))
	}
}

func (s *sentence) isProgram(name string) bool {
	_, ok := s.seen.Programs[name]
	return ok
}

// branches takes the branches that are named: "to main".
func (s *sentence) branches() []string {
	pushed := s.seen.Programs["git"]
	found := s.named
	for i, t := range s.tokens {
		if t.used || t.quoted {
			continue
		}
		after := i > 0 && slices.Contains([]string{"to", "on", "into", "onto", "the"}, s.tokens[i-1].word)
		if commonBranches[t.word] || after && slices.Contains(pushed, t.text) && !hostPattern.MatchString(t.word) {
			found = append(found, t.text)
			t.used = true
		}
	}
	return found
}

func (s *sentence) hosts(exact bool) []string {
	var found []string
	for _, t := range s.tokens {
		if t.used {
			continue
		}
		name := t.word
		_, rest, isURL := strings.Cut(name, "://")
		if isURL {
			name = rest
		}
		name, _, hasPath := strings.Cut(name, "/")
		name, _, _ = strings.Cut(name, ":")
		if addressPattern.MatchString(name) {
			t.used = true
			found = append(found, name)
			continue
		}
		parts := hostPattern.FindStringSubmatch(name)
		if parts == nil || !isURL && (hasPath || !slices.Contains(s.seen.Hosts, name) && !commonDomains[parts[4]]) {
			continue
		}
		t.used = true
		found = append(found, name)
		if !exact && !strings.HasPrefix(name, "*.") {
			found = append(found, "*."+name)
		}
	}
	return found
}

func (s *sentence) files(exact bool) []string {
	var found []string
	for i, t := range s.tokens {
		if name, n := s.home(i); n > 0 && !t.used {
			for _, word := range s.tokens[i : i+n] {
				word.used = true
			}
			// "Never delete my home folder" is about the folder. With /* the rule
			// would stop every rm in every project below it.
			before := i - 1
			for before >= 0 && slices.Contains([]string{"my", "the", "your", "our"}, s.tokens[before].word) {
				before--
			}
			acts := slices.ContainsFunc(s.any, func(m callrules.Match) bool { return actsOnFiles([]callrules.Match{m}) })
			if !acts || before >= 0 && slices.Contains([]string{"in", "inside", "within", "from", "under", "below", "of"}, s.tokens[before].word) {
				found = append(found, name+"/*")
				s.note("It is about everything in the home folder, the projects too.")
				continue
			}
			found = append(found, name+"/.")
			continue
		}
		if t.used || strings.Contains(t.text, "://") || strings.Contains(t.text, " ") || strings.Trim(t.text, "/*.~") == "" {
			continue
		}
		name := t.text
		folder := i+1 < len(s.tokens) && slices.Contains([]string{"folder", "directory", "dir"}, s.tokens[i+1].word)
		switch {
		case knownFolders[t.word] && !folder:
			name += "/*"
		case folder && !plainWords[t.word]:
			s.tokens[i+1].used = true
			name = strings.TrimSuffix(name, "/") + "/*"
		case strings.HasSuffix(name, "/") && len(name) > 1:
			name += "*"
		case strings.HasPrefix(name, "~/"), strings.HasPrefix(name, "/") && len(name) > 1, strings.Contains(name, "/"), filePattern.MatchString(name) && strings.Trim(name, "*.") != "":
		default:
			continue
		}
		t.used = true
		if !strings.HasPrefix(name, "~/") && !strings.HasPrefix(name, "/") && !strings.HasPrefix(name, "*") {
			// To stop, wherever a folder of that name is. To let pass, the one
			// of the project.
			if name = strings.TrimPrefix(name, "./"); !exact {
				name = "*/" + name
			}
		}
		found = append(found, name)
	}
	return found
}

func words(text string) map[string]bool {
	return maps.Collect(func(yield func(string, bool) bool) {
		for word := range strings.FieldsSeq(text) {
			if !yield(word, true) {
				return
			}
		}
	})
}
