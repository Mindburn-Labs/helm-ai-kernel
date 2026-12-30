package callrules

import (
	"iter"
	"slices"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// MaxWords is the longest sentence, in bytes, that a rule keeps beside it.
const MaxWords = maxWords

// Hosts are the destinations of the call that are written out.
func (f *Facts) Hosts() []string {
	var hosts []string
	for _, host := range f.hosts {
		if text, ok := host.Literal(); ok {
			hosts = append(hosts, text)
		}
	}
	return hosts
}

// Programs gives each program of the call with the arguments that are written
// out.
func (f *Facts) Programs() iter.Seq2[string, []string] {
	return func(yield func(string, []string) bool) {
		for _, c := range f.commands {
			if c.name == "" || c.maybe {
				continue
			}
			var args []string
			for _, arg := range c.args {
				if text, ok := arg.word.Literal(); ok && !arg.text {
					args = append(args, text)
				}
			}
			if !yield(c.name, args) {
				return
			}
		}
	}
}

// deleting programs take the files that they delete as arguments.
var deleting = wordSet("rm rmdir unlink shred trash srm")

// DeletesOutside reports whether a command that is written out deletes a file
// outside the workspace. The directories for temporary files do not count.
func (f *Facts) DeletesOutside() bool {
	places := []string{"/tmp", "/var/tmp", "/var/folders", "/dev/null"}
	if f.workspace == "" {
		return false
	}
	places = append(places, f.workspace)
	return slices.ContainsFunc(f.commands, func(c command) bool {
		return !c.maybe && deleting[c.name] && slices.ContainsFunc(c.allFiles(), func(file shellscan.Word) bool {
			return written(file) && !slices.ContainsFunc(places, func(place string) bool { return isBelow(place, file, false, false) })
		})
	})
}
