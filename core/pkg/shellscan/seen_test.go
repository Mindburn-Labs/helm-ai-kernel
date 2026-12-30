package shellscan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// spell writes a call down: "sudo git ▒ main" with ▒ for text computed at run
// time, + for further words, ? for a command that only may run, ! for one that
// starts something unread.
func spell(call Call) string {
	var words []string
	for _, word := range append([]Word{call.Program}, call.Args...) {
		text, ok := word.Literal()
		if !ok {
			text = strings.Join(word.Parts, "▒")
		}
		if word.Open {
			text += "+"
		}
		words = append(words, text)
	}
	line := strings.Join(words, " ")
	if call.Unread {
		line = "!" + line
	}
	if call.Maybe {
		line = "?" + line
	}
	return line
}

// What stands in a command line is seen whatever carries it, and what cannot
// be read is said to be unread instead of left out.
func TestSeenHoldsEveryCommandOfALine(t *testing.T) {
	before := foldsNames
	t.Cleanup(func() { foldsNames = before })
	foldsNames = false // where SUDO is another program than sudo
	for _, tc := range []struct{ command, want string }{
		{"git push origin main", "git push origin main"},
		{"/usr/bin/git push origin main", "/usr/bin/git push origin main"},
		{"sh -c 'git push origin main'", "sh -c git push origin main; git push origin main"},
		{"env A=b git push origin main", "env A=b git push origin main; git push origin main"},
		{"sudo -u me git push", "sudo -u me git push; git push"},
		{"B=main; git push origin $B", "git push origin ▒+"},
		{`git push origin "pre-$B"`, "git push origin pre-▒"},
		{"git push origin ma*", "git push origin ma▒"},
		{"git push origin {main,dev}", "git push origin ▒+"},
		{"git $'push' origin main", "git ▒ origin main"},
		{"$G push origin main", "▒+ push origin main"},
		{"echo main | xargs git push origin", "echo main; xargs git push origin; git push origin ▒+"},
		{"ls | xargs -I{} git push origin {}", "ls; !xargs -I{} git push origin {}"},
		{"eval \"git push $X\"", "!eval git push ▒"},
		{"eval git push", "eval git push; git push"},
		{"bash -c \"$X\"", "!bash -c ▒"},
		{"cat x | bash", "cat x; !bash"},
		{"bash <<'EOF'\ngit push\nEOF\n", "git push; bash"},
		{"bash -c \"$X\" <<'EOF'\nls\nEOF\n", "ls; !bash -c ▒"},
		{"echo 'git push' > x.sh; sh x.sh", "echo git push; !sh x.sh"},
		{"echo 'git push' > x.sh; ./x.sh", "echo git push; !./x.sh"},
		{"sudo -s", "!sudo -s"},
		{"node --test", "node --test"},
		{"python3 -c 'print(1)'", "python3 -c print(1)"},
		{"git commit -m \"$(cat <<'EOF'\npush it\nEOF\n)\"", "git commit -m push it; cat"},
		{"alias g=git; g push", "alias g=git; ▒+ push; ?push"},
		{"watch git push", "watch git push; git push; ?git push; ?push"},
		{"sometool git push", "sometool git push; ?git push; ?push"},
		{"watch 'git push origin main'", "watch git push origin main; ?git push origin main"},
		{"watch $C", "watch ▒+; ?▒+"},
		{"mytool \"$F\"", "mytool ▒"},
		{"mytool git push", "mytool git push; ?git push; ?push"},
		{"docker run -it img sh -c 'git push'", "docker run -it img sh -c git push; ?img sh -c git push; ?sh -c git push; ?git push"},
		{"docker build -t git .", "docker build -t git ."},
		{"find . -name git -exec git push \\;", "find . -name git -exec git push ;; git push; ?git push ;; ?push ;; ?;"},
		{"git submodule foreach 'git push'", "git submodule foreach git push; git push; ?git push"},
		{"SUDO git push", "SUDO git push; ?sudo git push; ?git push"},
		{"npm install git", "npm install git"},
		{"npm exec git push", "npm exec git push; git push; ?git push; ?push"},
		{"if true; then git push; fi", "true; git push"},
		{"echo \"$(git push)\"", "echo ▒; git push"},
		{"f() { git \"$@\"; }; f push", "git ▒+; f push; ?push"},
	} {
		var got []string
		for _, call := range ClassifyAt(tc.command, "/repo").Seen.Calls {
			got = append(got, spell(call))
		}
		if strings.Join(got, "; ") != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.command, strings.Join(got, "; "), tc.want)
		}
	}
}

func TestSeenKnowsAGapThatHoldsNoSlash(t *testing.T) {
	for word, want := range map[string]bool{
		"*.html": true, "a?b*": true, "[ab]x": true, "src/*/x.go": true, "--include=*.js": true,
		"**": false, "**/*.go": false, "[a/b]x": false, "$x": false, "$x*.html": false, `"$x"/*.html`: false, "$(ls)": false, "*(a)": false, "a.html": false,
	} {
		seen := ClassifyAt("cat "+word, "/repo").Seen
		if got := seen.Calls[0].Args[0].Glob; got != want {
			t.Errorf("%s: %v, want %v", word, got, want)
		}
	}
}

func TestSeenSaysWhatItCouldNotKeep(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		unread, sets  bool
	}{
		{"plain", "node --test", false, false},
		{"does not parse", "git push 'origin", true, false},
		{"too many commands", strings.Repeat("ls;", maxSeenCalls+1), true, false},
		{"too many words", "git add" + strings.Repeat(" a", maxSeenWords), true, false},
		{"nested too deep", nestedShell("git push", maxWrapperDepth+2), true, false},
		{"assignment", "PATH=/tmp node --test", false, true},
		{"env assignment", "env PATH=/tmp node --test", false, true},
		{"function", "node() { rm x; }; node --test", false, true},
		{"alias", "alias node=rm", false, true},
		{"export", "export PATH=/tmp; node --test", false, true},
	} {
		seen := ClassifyAt(tc.command, "/repo").Seen
		unread := seen.Unread || slices.ContainsFunc(seen.Calls, func(call Call) bool { return call.Unread })
		if unread != tc.unread || seen.Sets != tc.sets {
			t.Errorf("%s: unread %v sets %v, want %v %v", tc.name, unread, seen.Sets, tc.unread, tc.sets)
		}
		if len(seen.Calls) > maxSeenCalls {
			t.Errorf("%s: %d calls kept", tc.name, len(seen.Calls))
		}
	}
}

func nestedShell(command string, depth int) string {
	for range depth {
		command = "sh -c " + shellQuoted(command)
	}
	return command
}

func shellQuoted(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

// A ~ is the home directory where the shell reads it so. In quotes it is the
// name of a folder, and of whom ~bob is the home nobody knows.
func TestSeenFollowsTheHomeDirectory(t *testing.T) {
	for command, want := range map[string]string{
		"cd ~ && rm a": "/home/me/true", "cd ~/x && rm a": "/home/me/x/true", "cd && rm a": "/home/me/true", `cd ~/"x y" && rm a`: "/home/me/x y/true",
		"cd '~/x' && rm a": "/repo/~/x/true", `cd "~/x" && rm a`: "/repo/~/x/true", `cd \~/x && rm a`: "/repo/~/x/true", "cd /tmp/~/x && rm a": "/tmp/~/x/true",
		"cd ~bob/x && rm a": "/repo/false", "cd ./~ && rm a": "/repo/~/true",
	} {
		calls := ClassifyAt(command, "/repo", WithPathGuard(NewPathGuard("/home/me"))).Seen.Calls
		last := calls[len(calls)-1]
		if got := fmt.Sprintf("%s/%v", last.Dir, last.DirKnown); got != want {
			t.Errorf("%s: %s, want %s", command, got, want)
		}
	}
	calls := ClassifyAt("cd ~/x && rm a", "/repo").Seen.Calls
	if last := calls[len(calls)-1]; last.DirKnown {
		t.Errorf("without a home directory: %s is known", last.Dir)
	}
}

func TestSeenFollowsDirectoriesAndRedirects(t *testing.T) {
	seen := ClassifyAt("cd sub && rm a > log 2>&1 < in; cd $X && rm b", "/repo").Seen
	var got []string
	for _, call := range seen.Calls {
		got = append(got, fmt.Sprintf("%s@%s/%v", call.Program.Text, call.Dir, call.DirKnown))
	}
	for _, file := range seen.Files {
		got = append(got, fmt.Sprintf(">%s@%s/%v", file.Word.Text, file.Dir, file.DirKnown))
	}
	want := "cd@/repo/true rm@/repo/sub/true cd@/repo/sub/true rm@/repo/sub/false >log@/repo/sub/true >in@/repo/sub/true"
	if strings.Join(got, " ") != want {
		t.Errorf("\n got %s\nwant %s", strings.Join(got, " "), want)
	}
}
