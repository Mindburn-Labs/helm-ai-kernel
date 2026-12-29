package callrules

import "testing"

const project = "/work/shop"

func askPush(except ...Except) Rule {
	return Rule{ID: "rule_0123456789abcdef", Kind: Ask, Any: []Match{{Program: "git", ArgsAll: []string{"push"}}}, Except: except}
}

func asks(t *testing.T, rule Rule, command string) bool {
	t.Helper()
	engine, err := Compile([]Rule{rule})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Evaluate(Read(shellCallIn(project, "/home/me", command)))
	if err != nil {
		t.Fatal(err)
	}
	return len(result.Ask) > 0
}

// An exception lets through what the person has seen, and no other way to write
// more into it.
func TestExceptionIsClosed(t *testing.T) {
	rule := askPush(Except{Workspace: project, Program: "git", Args: []string{"push", "origin", "feature/*"}})
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := "Ask before running `git` with `push`, but not before `git push origin feature/*` in `/work/shop`."; rule.Sentence() != want {
		t.Errorf("got %s", rule.Sentence())
	}
	for command, want := range map[string]bool{
		"git push origin feature/a":                         false,
		"git push origin feature/a 2>&1 | tail -5":          false,
		"cd web && git push origin feature/a":               false,
		"git push origin main":                              true,
		"git push origin feature/a main":                    true,
		"git push origin feature/a:main":                    true,
		"git push origin feature/a:refs/heads/main":         true,
		"git push origin +feature/a":                        true,
		"git push --force origin feature/a":                 true,
		"git push origin feature/a --force":                 true,
		"git push other feature/a":                          true,
		"git push":                                          true,
		"git push origin feature/$B":                        true,
		"git push origin \"feature/$(cat b)\"":              true,
		"X=1 git push origin feature/a":                     true,
		"GIT_SSH_COMMAND=./x git push origin feature/a":     true,
		"git -c core.sshCommand=./x push origin feature/a":  true,
		"alias git=./x; git push origin feature/a":          true,
		"./git push origin feature/a":                       true,
		"sometool git push origin feature/a":                true,
		"cd /etc && git push origin feature/a":              true,
		"cd ../other && git push origin feature/a":          true,
		"git push origin feature/a && git push origin main": true,
		"sudo git push origin feature/a":                    true,
		"chroot /x git push origin feature/a":               true,
		"source ./x; git push origin feature/a":             true,
		". ./x && git push origin feature/a":                true,
		"hash -p ./x git; git push origin feature/a":        true,
		"PATH=/x; git push origin feature/a":                true,
		"git push origin feature/a/../../main":              true,
		"ssh host git push origin feature/a":                true,
		"echo a | xargs git push origin feature/a":          true,
	} {
		if got := asks(t, rule, command); got != want {
			t.Errorf("%s: asks %v, want %v", command, got, want)
		}
	}
	for _, bad := range []Rule{
		{ID: rule.ID, Kind: Never, Any: rule.Any, Except: rule.Except},
		{ID: rule.ID, Kind: Allow, Any: rule.Any, Except: rule.Except},
		askPush(Except{Program: "git", Args: []string{"push"}}),
		askPush(Except{Workspace: "/work/*", Program: "git", Args: []string{"push"}}),
		askPush(Except{Workspace: project, Program: "g*", Args: []string{"push"}}),
		askPush(Except{Workspace: project, Program: "git", Args: []string{"*"}}),
		askPush(Except{Workspace: project, Program: "bash", Args: []string{"deploy.sh"}}),
		askPush(Except{Workspace: project, Program: "npm", Args: []string{"run", "deploy"}}),
		askPush(Except{Workspace: project, Program: "make", Args: []string{"deploy"}}),
		askPush(Except{Workspace: project, Program: "docker", Args: []string{"run", "x"}}),
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v is taken", bad)
		}
	}
}

func TestExceptionOfACall(t *testing.T) {
	of := func(command string) (Except, bool) {
		return ExceptionOf(askPush(), Read(shellCallIn(project, "/home/me", command)))
	}
	for _, command := range []string{
		"git status", "git push origin $B", "sh -c 'git push'; git push origin b", "sometool git push", "git push origin 'a*'", "echo x | xargs git push",
	} {
		if got, ok := of(command); ok {
			t.Errorf("%s: %+v", command, got)
		}
	}
	one, ok := of("cd web && git push origin feature/a | tail")
	if !ok || asks(t, askPush(one), "git push origin feature/a") {
		t.Fatalf("got %+v %v", one, ok)
	}
	other, _ := of("git push origin feature/b")
	both, ok := one.Join(other)
	if !ok || both.Args[2] != "feature/*" {
		t.Fatalf("joined: %+v %v", both, ok)
	}
	for _, command := range []string{"git push origin main", "git push origin feature/a --force", "git push --force origin feature/a", "git push other feature/a"} {
		if apart, ok := of(command); ok {
			if joined, ok := one.Join(apart); ok {
				t.Errorf("%s joins %+v", command, joined)
			}
		}
	}
}
