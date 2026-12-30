package ruledraft

import (
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

// A command names the branch that it deletes and nothing more about it. So a
// rule can be about one branch or about every branch, and never about "an
// unmerged one".

var branchWays = []callrules.Match{
	both(all("git", "branch"), "-d", "-D", "--delete"),
	both(all("git", "push"), "-d", "--delete", ":*"),
}

var (
	isBranch   = words(`branch branches`)
	determines = words(`a an the any all every each my our your their his her its this that these those`)
	generally  = words(`a an any every each`) // such a branch has no name yet
	hosted     = words(`git github gitlab`)
	// describes are words for a kind of branch.
	describes = words(`feature topic issue release hotfix bugfix protected default current wrong merged unmerged stale outdated obsolete experimental dead abandoned inactive active
		shared public open closed broken long-lived short-lived backup`)
	between = words(`on in at of for from with by into onto to about without before after`)
	// partOfBranch are things that a branch has: "delete the branch protection".
	partOfBranch = words(`protection protections rule rules policy policies name names`)
	calls        = words(`named called`)
)

// deletesBranch reads a clause that deletes branches. verb is the place behind
// the word that says so, and 0 when that stands in the clause before.
func (s *sentence) deletesBranch(verb int, exact bool) bool {
	at := verb + slices.IndexFunc(s.tokens[verb:], func(t *token) bool { return isBranch[t.word] && !t.used && !t.quoted })
	if at < verb || at+1 < len(s.tokens) && partOfBranch[s.tokens[at+1].word] {
		return false
	}
	var (
		names, kind []string
		general     bool
		ways        = branchWays
	)
	for i, t := range s.tokens[verb:at] {
		switch {
		case between[t.word] || placeVerbs[t.word] || verb == 0 && startsAct[t.word]:
			return false // "delete the files on a branch"
		case t.used || hosted[t.word] || joinWords[t.word]:
		case determines[t.word]:
			general = general || generally[t.word]
			if t.word == "their" || t.word == "your" || i > 0 && len(kind) > 0 {
				kind = append(kind, t.text)
			}
		case t.word == "local":
			ways = branchWays[:1]
		case t.word == "remote":
			ways = branchWays[1:]
		case !t.quoted && !commonBranches[t.word] && (describes[t.word] || descriptions[t.word] || plainWords[t.word]):
			kind = append(kind, t.text)
			general = general || plainWords[t.word] && !descriptions[t.word] // "someone else's branch"
		default:
			names = append(names, t.text)
			general = general || strings.HasSuffix(t.word, "'s")
		}
	}
	several := s.tokens[at].word == "branches"
	known := !slices.ContainsFunc(names, func(name string) bool {
		return !commonBranches[strings.ToLower(name)] && !slices.Contains(s.seen.Programs["git"], name)
	})
	listed := slices.ContainsFunc(s.tokens[verb:at], joins)
	if general || len(names) > 1 && !listed || several && !known {
		kind, names = append(kind, names...), nil // "a staging branch", "someone else's branch", "customer branches"
	}
	end := at + 1
	if next := s.after(end); next != nil {
		called := calls[next.word]
		if called {
			next.used = true
			end++
			next = s.after(end)
		}
		name := next != nil && (called || next.quoted && !strings.Contains(next.text, " ") || strings.Contains(next.text, "/") || commonBranches[next.word] || slices.Contains(s.seen.Programs["git"], next.text) ||
			!several && !general && !plainWords[next.word] && (!describes[next.word] || end+1 == len(s.tokens) || joins(next)))
		if name && !between[next.word] {
			names, kind = []string{next.text}, nil
			next.used = true
			end++
		}
	}
	for i := len(s.tokens) - 1; i >= end; i-- { // "branches that are merged", "a branch with open changes"
		if t := s.tokens[i]; !t.used && (describes[t.word] || strings.HasSuffix(t.word, "ed")) {
			for i+1 < len(s.tokens) && !s.tokens[i+1].used && !joins(s.tokens[i]) && !joinWords[s.tokens[i+1].word] {
				i++
			}
			kind = append(kind, written(s.tokens[end:i+1]))
			for _, t := range s.tokens[end : i+1] {
				t.used = true
			}
			break
		}
	}
	for _, t := range s.tokens[max(verb-1, 0) : at+1] {
		t.used = true
	}
	s.any, s.named, s.whole = append(s.any, ways...), names, true
	switch told := strings.Join(kind, " "); {
	case len(names) > 0 || told == "":
	case exact:
		s.question = "A command does not show “" + told + "”. Name the branch."
	default:
		s.note("It covers every branch: a command does not show “" + told + "”.")
	}
	return true
}

func (s *sentence) after(i int) *token {
	if i < len(s.tokens) && !s.tokens[i].used {
		return s.tokens[i]
	}
	return nil
}

// listsBranches says that the clause that begins at from deletes, and goes on
// at next with a list of branches: "the main or staging branch".
func (s *sentence) listsBranches(from, next int) bool {
	if last := s.tokens[max(next-2, from)]; !commonBranches[last.word] && !slices.Contains(s.seen.Programs["git"], last.text) || !deleting.MatchString((&sentence{tokens: s.tokens[from:next]}).text()) {
		return false
	}
	for _, t := range s.tokens[next:min(next+8, len(s.tokens))] {
		if isBranch[t.word] {
			return true
		}
		if t.quoted || t.used || !commonBranches[t.word] && !slices.Contains(s.seen.Programs["git"], t.text) && t.word != "the" && !joinWords[t.word] {
			return false
		}
	}
	return false
}
