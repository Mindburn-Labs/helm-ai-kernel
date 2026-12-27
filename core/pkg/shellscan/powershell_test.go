package shellscan

import "testing"

func TestFromPowerShellSaysTheSameInPOSIX(t *testing.T) {
	for _, tc := range []struct {
		command       string
		windows, unix string // empty: refused
	}{
		{"git reset --hard", "git reset --hard", "git reset --hard"},
		{"git commit -m \"it\u2019s \u2014 fine\"", "git commit -m 'it\u2019s \u2014 fine'", "git commit -m 'it\u2019s \u2014 fine'"},
		{"Remove-Item x -rec -fo", "rm -r -f x", "rm -r -f x"},
		{"Remove-Item x -Recurse -ErrorAction SilentlyContinue", "rm -r x", "rm -r x"},
		{"echo x>.env", "echo x > .env", "echo x > .env"},
		// What a pipe hands to a cmdlet that takes paths are its paths.
		{"Get-ChildItem *.tmp | Remove-Item", "ls *.tmp|xargs rm", "ls *.tmp|xargs rm"},
		{"gc x | Set-Content y", "cat x|tee y", "cat x|tee y"},
		// The short names are cmdlets on Windows and programs elsewhere.
		{"rm x -Recurse", "rm -r x", "rm x -Recurse"},
		{"rm -rf x", "", "rm -rf x"},
		{"ls -la", "", "ls -la"},
		// PowerShell takes typographic quotes and dashes for the plain ones.
		{"rm x \u2013Recurse", "", ""},
		{"echo \u2018; rm x; \u2019", "", ""},
		{"echo 'a\u2019; rm x; \u2018b'", "", ""},
		{"echo \"a\u201d; rm x; \u201cb\"", "", ""},
		{"echo a\u00a0b", "", ""},
		{"iex $x", "", ""},
		{"certutil -urlcache -f https://example.com/x x", "", ""},
		{"Remove-Item x -Unknown", "", ""},
		// A pipeline changes the folder of the session itself.
		{"Set-Location .claude | Out-Null; Set-Content settings.json '{}'", "", ""},
		{"Push-Location .git | Out-Null", "", ""},
		{"ls | cd", "", ""},
		{"Set-Location sub; Get-Content x | Out-Null", "cd sub\ncat x|cat", "cd sub\ncat x|cat"},
		// What is written to these is no file, and a later word may run it.
		{"Set-Content function:zap 'x'; zap", "", ""},
		{"Set-Content 'alias:gs' x", "", ""},
		{"Set-Content env:NAME x", "", ""},
		{"New-Item -Path function: -Name zap -Value x", "", ""},
		{"Copy-Item function:a function:b", "", ""},
		{"echo x > function:zap", "", ""},
		{"Set-Location function:", "", ""},
		{"Get-Content env:PATH", "cat env:PATH", "cat env:PATH"},
		{"Set-Content C:/x/a.txt y", "tee C:/x/a.txt", "tee C:/x/a.txt"},
	} {
		for windows, want := range map[bool]string{true: tc.windows, false: tc.unix} {
			posix, problem := fromPowerShell(tc.command, windows)
			if problem != "" {
				posix = ""
			} else if posix == "" {
				t.Errorf("%q (Windows %v) is taken for nothing", tc.command, windows)
			}
			if posix != want {
				t.Errorf("%q (Windows %v) is %q %s, want %q", tc.command, windows, posix, problem, want)
			}
		}
	}
}
