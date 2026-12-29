package localconsole

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/ruledraft"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// A page on which reading a password looks like listing a folder shows
// nothing. So the console says of a call what is out of the ordinary in it. It
// judges with the engine of the rules, and each kind is a sentence that the
// person can turn on as a rule.

// watch is one thing that is out of the ordinary. Its sentence says both what
// the console looks for and the rule it offers.
type watch struct{ name, sentence string }

// The first one that fits names the call.
var watched = []watch{
	{"volume", "Ask me before a volume is deleted"},
	{"bucket", "Ask me before a bucket is deleted"},
	{"server", "Ask me before a server is deleted"},
	{"cluster", "Ask me before a cluster is deleted"},
	{"force", "Never force push"},
	{"secret", "Never read my secrets"},
	{"root", "Ask me before agents use sudo"},
	{"publish", "Ask me before anything is published"},
	{"deploy", "Ask me before a deploy"},
}

const (
	oddOutside = "outside" // it deletes files outside the project
	oddHost    = "host"    // the first call to this address

	sayOutside = "Ask me before files are deleted"
	sayHost    = "Ask me before agents reach "
)

// knownCalls is how many calls make a record in which a new address means
// something.
const knownCalls = 50

// lookout is the engine over the watched sentences and what each rule is about.
type lookout struct {
	engine *callrules.Engine
	names  map[string]string
	files  *callrules.Engine // what deletes files, inside the project too
}

var theLookout = sync.OnceValues(func() (look lookout, err error) {
	look.names = map[string]string{}
	var rules []callrules.Rule
	for _, w := range watched {
		draft := ruledraft.FromWords(w.sentence, ruledraft.Seen{})
		for i := range draft.Any {
			if w.name == "deploy" && draft.Any[i].Program == "vercel" {
				draft.Any[i].ArgsAny = []string{"deploy", "--prod", "--production"} // vercel also lists and shows
			}
		}
		rule, err := named(callrules.Rule{Kind: callrules.Never, Words: w.name, Any: draft.Any})
		if err != nil {
			return look, err
		}
		look.names[rule.ID] = w.name
		rules = append(rules, rule)
	}
	if look.engine, err = callrules.Compile(rules); err != nil {
		return look, err
	}
	files, err := named(callrules.Rule{Kind: callrules.Never, Words: "files", Any: ruledraft.FromWords(sayOutside, ruledraft.Seen{}).Any})
	if err == nil {
		look.files, err = callrules.Compile([]callrules.Rule{files})
	}
	return look, err
})

// deletes reports whether the call surely deletes files.
func (l lookout) deletes(facts *callrules.Facts) bool {
	result, err := l.files.Evaluate(facts)
	return err == nil && slices.ContainsFunc(result.Never, func(hit callrules.Hit) bool { return hit.Certain })
}

// odd finds what is out of the ordinary in a call. hosts holds the addresses
// of the calls before it, and gets those of this one.
func (l lookout) odd(facts *callrules.Facts, hosts map[string]bool, calls int) string {
	fresh := ""
	for _, host := range facts.Hosts() {
		if !hosts[host] && !isHere(host) {
			hosts[host] = true
			fresh = cmp.Or(fresh, host)
		}
	}
	if result, err := l.engine.Evaluate(facts); err == nil {
		for _, hit := range result.Never {
			if hit.Certain {
				return l.names[hit.Rule]
			}
		}
	}
	switch {
	case facts.DeletesOutside():
		return oddOutside
	case fresh != "" && calls >= knownCalls:
		return oddHost + " " + fresh
	}
	return ""
}

func isHere(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasPrefix(host, "127.") || host == "::1" || host == "0.0.0.0"
}

// oddSentence is the rule that the console offers for such a call.
func oddSentence(odd string) string {
	name, host, _ := strings.Cut(odd, " ")
	switch name {
	case oddOutside:
		return sayOutside
	case oddHost:
		return sayHost + host
	}
	for _, w := range watched {
		if w.name == name {
			return w.sentence
		}
	}
	return ""
}

// Idea is a rule for something that ran on this computer and that no rule is
// about.
type Idea struct {
	Words string `json:"words"`
	Acts  int    `json:"acts"`
}

// ideas gives the three that would have held most.
func (f *feed) ideas() []Idea {
	f.mu.Lock()
	defer f.mu.Unlock()
	acts := map[string]int{}
	for _, e := range f.acts {
		if e.Odd != "" && e.Outcome == workstation.CallNoRule {
			acts[oddSentence(e.Odd)]++
		}
	}
	var ideas []Idea
	for words, n := range acts {
		ideas = append(ideas, Idea{words, n})
	}
	slices.SortFunc(ideas, func(a, b Idea) int { return cmp.Or(cmp.Compare(b.Acts, a.Acts), cmp.Compare(a.Words, b.Words)) })
	return ideas[:min(len(ideas), 3)]
}

// noticeEvery is how often new calls are looked at.
const noticeEvery = 400 * time.Millisecond

// notice marks the calls that are out of the ordinary until ctx ends.
func (s *Server) notice(ctx context.Context) {
	look, err := theLookout()
	if err != nil {
		return // A test keeps the sentences sound.
	}
	ticker := time.NewTicker(noticeEvery)
	defer ticker.Stop()
	var epoch int64
	var rev uint64
	looked, hosts := map[int]bool{}, map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.feed.mu.Lock()
		now, at := s.feed.epoch, s.feed.rev
		s.feed.mu.Unlock()
		if now == epoch && at == rev {
			continue
		}
		if now != epoch {
			looked, hosts = map[int]bool{}, map[string]bool{}
		}
		epoch, rev = now, at
		tried := s.trials.gather(s.feed, s.opts.Rules)
		if tried.epoch != epoch {
			continue
		}
		odd, files := map[int]string{}, []int{}
		for i, call := range tried.calls {
			if looked[call.act] {
				continue
			}
			looked[call.act] = true
			if found := look.odd(call.facts, hosts, i); found != "" {
				odd[call.act] = found
			}
			if call.outcome == workstation.CallDenied && look.deletes(call.facts) {
				files = append(files, call.act)
			}
		}
		s.feed.mark(epoch, odd, files)
	}
}

// mark puts on the page what is out of the ordinary, and which calls that were
// stopped delete files.
func (f *feed) mark(epoch int64, odd map[int]string, files []int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.epoch != epoch || len(odd)+len(files) == 0 {
		return
	}
	for _, id := range files {
		f.rev++
		f.acts[id-1].Files, f.acts[id-1].Rev = true, f.rev
	}
	for id, what := range odd {
		f.rev++
		f.acts[id-1].Odd, f.acts[id-1].Rev = what, f.rev
	}
	f.announce()
}
