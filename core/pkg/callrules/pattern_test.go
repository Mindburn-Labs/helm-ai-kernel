package callrules

import (
	"regexp"
	"strings"
	"testing"
)

// The reference reads a pattern as a regular expression.
func referenceFits(pattern, text string) bool {
	pieces := strings.Split(pattern, "*")
	for i := range pieces {
		pieces[i] = regexp.QuoteMeta(pieces[i])
	}
	return regexp.MustCompile(`(?s)\A` + strings.Join(pieces, ".*") + `\z`).MatchString(text)
}

func FuzzFits(f *testing.F) {
	for _, seed := range [][2]string{{"main", "main"}, {"ma*", "main"}, {"*a*b*", "xxaxxb"}, {"*", ""}, {"", "a"}, {"a*a", "a"}, {"**x", "x"}, {"*.env", ".env.env"}} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, pattern, text string) {
		if !regexpText(pattern) || !regexpText(text) {
			t.Skip()
		}
		if got, want := fits(pattern, text), referenceFits(pattern, text); got != want {
			t.Fatalf("fits(%q, %q) = %v, want %v", pattern, text, got, want)
		}
	})
}

// regexpText keeps to what a regular expression reads byte for byte.
func regexpText(text string) bool {
	return strings.IndexFunc(text, func(r rune) bool { return r >= 0x80 }) < 0 && len(text) < 64
}

// The reference for a word with gaps fills each gap with every short text and
// compares what comes out. No gap of a filename pattern holds a slash.
func referenceMayFit(pattern string, pieces []string, glob bool) bool {
	if len(pieces) == 1 {
		return referenceFits(pattern, pieces[0])
	}
	for _, filling := range fillings {
		if glob && strings.Contains(filling, "/") {
			continue
		}
		if referenceMayFit(pattern, append([]string{pieces[0] + filling + pieces[1]}, pieces[2:]...), glob) {
			return true
		}
	}
	return false
}

// Patterns of up to four characters need no longer filling than that.
var fillings = func() []string {
	all, level := []string{""}, []string{""}
	for range 4 {
		var next []string
		for _, text := range level {
			next = append(next, text+"a", text+"/")
		}
		all, level = append(all, next...), next
	}
	return all
}()

func FuzzMayFit(f *testing.F) {
	for _, seed := range []string{"a/|a|/", "a*/|/|a", "*|a|", "/a|a|a|/", "a*|/|", "|a|", "a/a/|a/|a/", "a/a|a/|/a"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		fields := strings.Split(text, "|")
		if len(fields) < 2 || len(fields) > 4 || len(fields[0]) > 4 || strings.Trim(text, "a/*|") != "" {
			t.Skip()
		}
		for _, piece := range fields[1:] {
			if len(piece) > 4 || strings.Contains(piece, "*") {
				t.Skip()
			}
		}
		for _, glob := range []bool{false, true} {
			if got, want := mayFit(fields[0], fields[1:], glob), referenceMayFit(fields[0], fields[1:], glob); got != want {
				t.Fatalf("mayFit(%q, %q, %v) = %v, want %v", fields[0], fields[1:], glob, got, want)
			}
		}
	})
}

// Every pattern and every pair of pieces of up to three characters.
func TestMayFitAgainstEveryShortCase(t *testing.T) {
	texts := func(alphabet string) []string {
		all, level := []string{""}, []string{""}
		for range 3 {
			var next []string
			for _, text := range level {
				for _, letter := range alphabet {
					next = append(next, text+string(letter))
				}
			}
			all, level = append(all, next...), next
		}
		return all
	}
	count := 0
	for _, pattern := range texts("a/*") {
		for _, first := range texts("a/")[:7] {
			for _, last := range texts("a/")[:7] {
				pieces := []string{first, last}
				for _, glob := range []bool{false, true} {
					count++
					if got, want := mayFit(pattern, pieces, glob), referenceMayFit(pattern, pieces, glob); got != want {
						t.Fatalf("mayFit(%q, %q, %v) = %v, want %v", pattern, pieces, glob, got, want)
					}
				}
			}
		}
	}
	if count != 2*40*49 {
		t.Fatalf("%d cases, want %d", count, 2*40*49)
	}
}
