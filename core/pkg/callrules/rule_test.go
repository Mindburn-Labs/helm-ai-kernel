package callrules

import "testing"

// The person agrees to these sentences, so each names every condition.
func TestMeaningNamesEveryCondition(t *testing.T) {
	for _, tc := range []struct {
		kind string
		any  []Match
		want string
	}{
		{Never, []Match{{Program: "git", ArgsAll: []string{"push", "main"}}}, "Never run `git` with `push` and `main`."},
		{Ask, []Match{{Program: "vercel", ArgsAny: []string{"--prod", "deploy"}}, {Program: "kubectl", ArgsAll: []string{"apply"}, Tool: "Bash"}}, "Ask before running `vercel` with `--prod` or `deploy`, or `kubectl` with `apply` through `Bash`."},
		{Allow, []Match{{Program: "node", ArgsAll: []string{"--test"}, Workspaces: []string{"/repo"}}}, "Let agents run `node` with `--test` in only `/repo`."},
		{Allow, []Match{{Program: "curl", Hosts: []string{"a.example", "b.example"}, Paths: []string{"/tmp/*"}}}, "Let agents run `curl` to reach only `a.example` or `b.example` on only `/tmp/*`."},
		{Never, []Match{{Paths: []string{"*.env"}}}, "Never touch `*.env`."},
		{Never, []Match{{Program: "rm", Paths: []string{"~/.", "*/keys/*", "/srv/."}}}, "Never run `rm` on `*/keys/*` or `~` as a whole or `/srv` as a whole."},
		{Ask, []Match{{Paths: []string{"~/."}}}, "Ask before touching `~` as a whole."},
		{Never, []Match{{Tool: "mcp__mail__*"}}, "Never use `mcp__mail__*`."},
		{Never, []Match{{Program: "npm", ArgsAll: []string{"publish"}}, {Program: "yarn", ArgsAll: []string{"publish"}}, {Program: "gem", ArgsAll: []string{"push"}}, {Paths: []string{"*.pem"}}}, "Never run `npm` or `yarn` with `publish`; `gem` with `push`; or touch `*.pem`."},
		{Allow, []Match{{Hosts: []string{"a.example"}}}, "Let agents reach `a.example`."},
	} {
		rule := testRule(tc.kind, 1, tc.any...)
		if err := rule.Validate(); err != nil {
			t.Errorf("%s: %v", tc.want, err)
		}
		if got := rule.Sentence(); got != tc.want {
			t.Errorf("\n got %s\nwant %s", got, tc.want)
		}
	}
}
