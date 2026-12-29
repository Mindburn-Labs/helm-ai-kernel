package callrules

import (
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// fits reports whether text is an instance of pattern, in which * stands for
// any run of characters.
func fits(pattern, text string) bool {
	star, mark := -1, 0
	p, t := 0, 0
	for t < len(text) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, t
			p++
		case p < len(pattern) && pattern[p] == text[t]:
			p++
			t++
		case star >= 0:
			mark++
			p, t = star+1, mark
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// mayFit reports whether some text that the pieces allow is an instance of
// pattern. Any text can stand between two pieces, or any without a slash when
// the gaps are filename patterns.
func mayFit(pattern string, pieces []string, glob bool) bool {
	if len(pieces) == 1 {
		return fits(pattern, pieces[0])
	}
	// Ends that are written out on both sides rule most words out at once.
	head, _, starred := strings.Cut(pattern, "*")
	if n := min(len(head), len(pieces[0])); head[:n] != pieces[0][:n] {
		return false
	}
	tail := pattern
	if starred {
		tail = pattern[strings.LastIndexByte(pattern, '*')+1:]
	}
	last := pieces[len(pieces)-1]
	if n := min(len(tail), len(last)); tail[len(tail)-n:] != last[len(last)-n:] {
		return false
	}
	// reach[i] says that the first i characters of the pattern can stand for
	// what has been read of the word.
	reach := make([]bool, len(pattern)+1)
	reach[0] = true
	skipStars := func() {
		for i := range len(pattern) {
			if reach[i] && pattern[i] == '*' {
				reach[i+1] = true
			}
		}
	}
	skipStars()
	next := make([]bool, len(pattern)+1)
	for n, piece := range pieces {
		if n > 0 {
			// The gap takes any part of the pattern.
			for i := range len(pattern) {
				reach[i+1] = reach[i+1] || reach[i] && !(glob && pattern[i] == '/')
			}
		}
		for i := range len(piece) {
			clear(next)
			for j := range len(pattern) {
				if !reach[j] {
					continue
				}
				if pattern[j] == '*' {
					next[j] = true
				} else if pattern[j] == piece[i] {
					next[j+1] = true
				}
			}
			reach, next = next, reach
			skipStars()
		}
	}
	return reach[len(pattern)]
}

// maxComparedWord is the longest word that is compared in full. Of a longer
// one, such as the text of a file in a here-document, the two ends are
// compared, and what stands between them is taken as unknown.
const maxComparedWord = 4096

func bounded(w shellscan.Word) shellscan.Word {
	if w.Parts == nil && len(w.Text) <= maxComparedWord {
		return w
	}
	size := len(w.Text)
	for _, piece := range w.Parts {
		size += len(piece)
	}
	if size <= maxComparedWord {
		return w
	}
	first, last := w.Text, w.Text
	if w.Parts != nil {
		first, last = w.Parts[0], w.Parts[len(w.Parts)-1]
	}
	return shellscan.Word{Parts: []string{first[:min(len(first), 256)], last[max(0, len(last)-256):]}, Open: w.Open}
}

// wordIs and wordMayBe compare a pattern with a word of a command: as it is
// written, and as it can turn out.
func wordIs(pattern string, w shellscan.Word) bool {
	text, literal := w.Literal()
	return literal && fits(pattern, text)
}

func wordMayBe(pattern string, w shellscan.Word) bool {
	if text, literal := w.Literal(); literal {
		return fits(pattern, text)
	}
	return w.Open || mayFit(pattern, w.Parts, false)
}

// pathMayBe is wordMayBe for a word that has its place among the files.
func pathMayBe(pattern string, w shellscan.Word) bool {
	if !w.Glob {
		return wordMayBe(pattern, w)
	}
	return mayFit(pattern, w.Parts, true)
}

// changed applies change to every literal piece of a word.
func changed(w shellscan.Word, change func(string) string) shellscan.Word {
	if w.Parts == nil {
		w.Text = change(w.Text)
		return w
	}
	parts := make([]string, len(w.Parts))
	for i, piece := range w.Parts {
		parts[i] = change(piece)
	}
	w.Parts = parts
	return w
}
