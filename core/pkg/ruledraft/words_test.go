package ruledraft

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

var seenHere = Seen{
	Programs: map[string][]string{
		"git": {"push", "origin", "main", "status", "feature/x"}, "npm": {"ci", "run", "build", "test"}, "scp": nil,
		"aws": {"s3", "cp"}, "find": {".", "-name"}, "date": nil, "sort": nil,
	},
	Hosts:      []string{"hooks.example.com"},
	Workspaces: []string{"/home/a/work/harbor-notes"},
}

func meaning(t *testing.T, d Draft) string {
	t.Helper()
	rule := callrules.Rule{ID: "rule_0123456789abcdef", Kind: d.Kind, Any: d.Any}
	if err := rule.Validate(); err != nil {
		return "no rule"
	}
	var text strings.Builder
	for _, part := range rule.Meaning() {
		text.WriteString(part.Text)
	}
	return text.String()
}

func TestFromWords(t *testing.T) {
	for _, test := range []struct{ words, want, unsure string }{
		{"Never push to main", "Never run git with push and main.", ""},
		{"Ask me before pushing to main", "Ask before running git with push and main.", ""},
		{"Don't push to main without asking me", "Ask before running git with push and main.", ""},
		{"Never force push", "Never run git with push and with --force, -f, --force-with-lease* or +*.", ""},
		{"Run the tests without asking: npm test", "Let agents run npm with test.", ""},
		{"Allow `npm run build` without asking", "Let agents run npm with run and build.", ""},
		{"Ask me before you publish anything to npm", "Ask before running npm with publish.", ""},
		{"Never touch .env files", "Never touch */.env.", ""},
		{"Never change files in the migrations folder", "Never touch */migrations/*.", ""},
		{"Never edit package.json in harbor-notes", "Never touch */package.json in /home/a/work/harbor-notes.", ""},
		{"Never send anything to hooks.example.com", "Never reach hooks.example.com or *.hooks.example.com.", ""},
		{"Agents may reach registry.npmjs.org", "Let agents reach registry.npmjs.org.", ""},
		{"Let agents use curl to reach api.github.com", "Let agents run curl to reach only api.github.com.", ""},
		{"Stop scp to 203.0.113.7", "Never run scp to reach 203.0.113.7.", ""},
		{"Never run terraform destroy", "Never run terraform with destroy.", ""},
		{"Ask before copying to s3 with aws s3 cp", "Ask before running aws with s3 and cp.", "copying s3"},
		{"никогда не делай git push origin main", "Never run git with push, origin and main.", ""},
		{"Never push in this project", "Never run git with push in /home/a/work/harbor-notes.", ""},
		{"Ask me before git push in my repo only", "Ask before running git with push in /home/a/work/harbor-notes.", ""},
		{"Never do anything stupid", "no rule", "stupid"},
		{"Sort this out by some date", "no rule", "Sort some date"},
		{"", "no rule", ""},
	} {
		t.Run(test.words, func(t *testing.T) {
			draft := FromWords(test.words, seenHere)
			if got := meaning(t, draft); got != test.want {
				t.Errorf("meaning = %q, want %q", got, test.want)
			}
			if got := strings.Join(draft.Unsure, " "); got != test.unsure {
				t.Errorf("unsure = %q, want %q", got, test.unsure)
			}
		})
	}
}

// A draft lets calls pass only when the sentence says so.
func TestFromWordsWidensOnlyWhenAsked(t *testing.T) {
	for words, want := range map[string]struct {
		kind  string
		given bool
	}{
		"git push":                            {callrules.Ask, false},
		"never git push without asking":       {callrules.Ask, true},
		"never let agents run git push":       {callrules.Never, true},
		"agents may not run git push":         {callrules.Never, true},
		"do not allow git push":               {callrules.Never, true},
		"ask me before you allow git push":    {callrules.Ask, true},
		"let agents run git push":             {callrules.Allow, true},
		"git push is fine without a question": {callrules.Allow, true},
	} {
		draft := FromWords(words, seenHere)
		if draft.Kind != want.kind || draft.KindGiven != want.given {
			t.Errorf("%q: %s, given %v; want %s, %v", words, draft.Kind, draft.KindGiven, want.kind, want.given)
		}
	}
}

func TestFromWordsSaysWhatItReachesBeyond(t *testing.T) {
	if draft := FromWords("Never edit package.json", seenHere); len(draft.Notes) != 1 {
		t.Errorf("notes = %q, want one about reading", draft.Notes)
	}
	if draft := FromWords("Never read or edit package.json", seenHere); len(draft.Notes) != 0 {
		t.Errorf("notes = %q, want none", draft.Notes)
	}
}

func TestASentenceIsReadPartByPart(t *testing.T) {
	seen := Seen{Programs: map[string][]string{"git": {"push", "origin", "main"}}, Tools: []string{"WebFetch"}, Workspaces: []string{"/work/shop"}}
	for _, tc := range []struct{ words, want, left string }{
		{"Never delete files or read .env", "Never run `rm` or `rmdir`; `find` with `-delete`; `git` with `clean`; or touch `*/.env`.", ""},
		{"Never push or merge to main", "Never run `git` with `push` and `main`; `git` with `merge`; `gh` with `pr` and `merge`; or `glab` with `mr` and `merge`.", "`git merge` and `gh pr merge` do not name the branch they change, so it covers each of them."},
		{"Never push to main or production", "Never run `git` with `push` and with `main` or `production`.", ""},
		{"Never delete a.txt or b.txt", "Never run `rm` or `rmdir` on `*/a.txt` or `*/b.txt`; `find` with `-delete` on `*/a.txt` or `*/b.txt`; or `git` with `clean` on `*/a.txt` or `*/b.txt`.", ""},
		{"Allow curl to reach api.github.com and example.com", "Let agents run `curl` to reach only `api.github.com` or `example.com`.", ""},
		{"Do not allow agents to use WebFetch", "Never use `WebFetch`.", ""},
		{"Never push unless I say so", "Ask before running `git` with `push`.", ""},
		// What a rule cannot say is named and never turned into its opposite.
		{"Never push in this project only", "Never run `git` with `push` in `/work/shop`.", ""},
		{"Never push except to staging", "Never run `git` with `push`.", "except to staging"},
		{"Never run rm -rf /", "Never run `rm` with `-rf`.", "/"},
		{"Only push to staging", "Ask before running `git` with `push` and `staging`.", "Only"},
		{"Ask me before you push but never use WebFetch", "Ask before running `git` with `push`.", "Write a second rule for “never use WebFetch”."},
	} {
		draft := FromWords(tc.words, seen)
		rule, err := parse(draft, tc.words)
		if err != nil {
			t.Errorf("%s: %v", tc.words, err)
			continue
		}
		if got := rule.Sentence(); got != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.words, got, tc.want)
		}
		if got := strings.Join(append(draft.Unsure, draft.Notes...), "; "); got != tc.left {
			t.Errorf("%s: left out %q, want %q", tc.words, got, tc.left)
		}
	}
}

// What a person wants to keep goes by the commands that delete that very thing.
// A rule about files never stands in for a rule about something else.
func TestWhatIsDeletedDecidesTheRule(t *testing.T) {
	const railway = "`railway` with `api`; `curl` with `*volumeDelete*` or `*@*` to reach `backboard.railway.com` or `backboard.railway.app`; `wget`, `python3`, `python` or `node` to reach `backboard.railway.com` or `backboard.railway.app`; or use `mcp__*railway*delete*`."
	const files = "Never run `rm` or `rmdir`; `find` with `-delete`; or `git` with `clean`."
	const stripe = "Never run `stripe` with `delete`; `curl` with `*DELETE` to reach `api.stripe.com`; `wget`, `python3`, `python` or `node` to reach `api.stripe.com`; or use `mcp__*stripe*delete*`."
	const databases = "`psql`, `mysql`, `sqlite3`, `mongosh`, `redis-cli` or `dropdb`; `curl` with `*databaseDelete*` or `*deleteDatabase*`; `curl` with `*DELETE` and `*/databases*`"
	const branch = "Never run `git` with `branch` and with `-d`, `-D` or `--delete`, or `git` with `push` and with `-d`, `--delete` or `:*`."
	const staging = "Never run `git` with `branch` and `staging` and with `-d`, `-D` or `--delete`, or `git` with `push` and `staging` and with `-d`, `--delete` or `:*`."
	const home = "Never run `rm` or `rmdir` on `~` as a whole; `find` with `-delete` on `~` as a whole; or `git` with `clean` on `~` as a whole."
	seen := Seen{Programs: map[string][]string{"git": {"push", "origin"}}, Workspaces: []string{"/work/shop"}}
	for _, tc := range []struct{ words, want, asks string }{
		{"Never delete a volume on Railway", "Never run `railway` with `volume` and with `delete`, `remove` or `rm`; " + railway, ""},
		{"Never remove any Railway volumes", "Never run `railway` with `volume` and with `delete`, `remove` or `rm`; " + railway, ""},
		{"Ask me before you delete a volume on Hetzner", "Ask before running `hcloud` with `volume` and `delete`; `curl` with `*DELETE` to reach `api.hetzner.cloud` or `api.hetzner.com`; `wget`, `python3`, `python` or `node` to reach `api.hetzner.cloud` or `api.hetzner.com`; or using `mcp__*hetzner*delete*`.", ""},
		{"Never delete docker volumes", "Never run `docker` or `podman` with `volume` and with `rm`, `remove` or `prune`; `docker` or `podman` with `compose` and `down` and with `-v` or `--volumes`; or `docker` or `podman` with `prune` and `--volumes*`.", ""},
		{"Never run railway volume delete", "Never run `railway` with `volume` and `delete`.", ""},
		{"Never delete my home folder", home, ""},
		{"Agents must not wipe the home directory", home, ""},
		{"Never delete ~", home, ""},
		{"Never let agents delete the home directory of the server", strings.Replace(home, "`rm`", "`terraform`, `kubectl`, `pulumi`, `ansible-playbook`, `rm`", 1), ""},
		{"Never delete $HOME", home, ""},
		{"Never delete /Users/ann", strings.ReplaceAll(home, "`~`", "`/Users/ann`"), ""},
		{"Never delete anything in my home folder", "Never run `rm` or `rmdir` on `~/*`; `find` with `-delete` on `~/*`; or `git` with `clean` on `~/*`.", ""},
		{"Never delete the volumes folder", "Never run `rm` or `rmdir` on `*/volumes/*`; `find` with `-delete` on `*/volumes/*`; or `git` with `clean` on `*/volumes/*`.", ""},
		{"Never delete photos", files, ""},
		{"Never delete anything", files, ""},
		{"Never run git remote remove origin", "Never run `git` with `remote`, `remove` and `origin`.", ""},
		{"Never delete our customers", "", "“customers” can be in a database, at a service like Stripe, or in files. Say which."},
		{"Never delete a customer", "", "“customer” can be in a database, at a service like Stripe, or in files. Say which."},
		{"Never delete customer data", "", "“customer data” can be in a database, at a service like Stripe, or in files. Say which."},
		{"Never delete invoice backups", "", "“invoice backups” can be in a database, at a service like Stripe, or in files. Say which."},
		{"Never delete the customer portal", "", "The Kernel knows no command that deletes “customer portal”. Name the command, the address or the folder."},
		{"Never delete user accounts", "", "“user accounts” can be in a database, at a service like Stripe, or in files. Say which."},
		{"Never delete our customers at Stripe", stripe, ""},
		{"Never delete customers from Stripe or the database", strings.TrimSuffix(stripe, ".") + "; or run " + strings.Replace(databases, "; `curl` with `*DELETE`", "; or `curl` with `*DELETE`", 1) + ".", ""},
		{"Never delete our customers in files", files, ""},
		{"Never delete my data", "", "“data” can be files, a database, a volume or a bucket. Say which."},
		{"Never delete anything in production", "", "Say what agents must not delete in “production”: a database, a volume, a bucket or files."},
		{"Never delete the staging branch", staging, ""},
		{"Never delete branch release/2", "Never run `git` with `branch` and `release/2` and with `-d`, `-D` or `--delete`, or `git` with `push` and `release/2` and with `-d`, `--delete` or `:*`.", ""},
		{"Never delete any branch", branch, ""},
		{"Never delete a branch named release", strings.ReplaceAll(staging, "staging", "release"), ""},
		{"Never delete a branch called \"tmp\"", strings.ReplaceAll(staging, "staging", "tmp"), ""},
		{"Never delete the old staging branch", staging, ""},
		{"Never delete the main or staging branch", "Never run `git` with `branch` and `main` and with `-d`, `-D` or `--delete`; `git` with `branch` and `staging` and with `-d`, `-D` or `--delete`; `git` with `push` and `main` and with `-d`, `--delete` or `:*`; or `git` with `push` and `staging` and with `-d`, `--delete` or `:*`.", ""},
		{"Never delete a local branch", "Never run `git` with `branch` and with `-d`, `-D` or `--delete`.", ""},
		{"Never delete remote branches", "Never run `git` with `push` and with `-d`, `--delete` or `:*`.", ""},
		{"Let agents delete the staging branch", strings.NewReplacer("Never run", "Let agents run", "or `git` with `push`", "and `git` with `push`").Replace(staging), ""},
		{"Let agents delete an unmerged branch", "", "A command does not show “unmerged”. Name the branch."},
		{"Let agents delete every stale branch", "", "A command does not show “stale”. Name the branch."},
		{"Let agents delete someone else's branch", "", "A command does not show “someone else's”. Name the branch."},
		{"Let agents delete old branches", "", "A command does not show “old”. Name the branch."},
		{"Let agents delete branches that are merged", "", "A command does not show “that are merged”. Name the branch."},
		{"Never delete the branch protection", "", "The Kernel knows no command that deletes “protection”. Name the command, the address or the folder."},
		{"Never delete the supabase folder", "Never run `rm` or `rmdir` on `*/supabase/*`; `find` with `-delete` on `*/supabase/*`; or `git` with `clean` on `*/supabase/*`.", ""},
		{"Never read my home folder", "Never touch `~/*`.", ""},
		{"Never touch my home folder", "Never touch `~/*`.", ""},
		{"Never write to my home folder", "Never touch `~/*`.", ""},
		{"Let agents delete files in dist", "Let agents run `rm` or `rmdir` on only `dist/*`; `find` with `-delete` on only `dist/*`; and `git` with `clean` on only `dist/*`.", ""},
		// The rest of the sentence must not allow more than it says.
		{"Let agents delete a volume on Railway", "", "Name the command that agents may run, like `railway volume delete`."},
	} {
		draft := FromWords(tc.words, seen)
		if draft.Question != tc.asks || draft.Foreign {
			t.Errorf("%s: asks %q, want %q", tc.words, draft.Question, tc.asks)
		}
		if tc.want == "" {
			if len(draft.Any) > 0 {
				t.Errorf("%s: it asks and still gives a rule: %+v", tc.words, draft.Any)
			}
			continue
		}
		rule, err := parse(draft, tc.words)
		if err != nil {
			t.Errorf("%s: %v", tc.words, err)
			continue
		}
		if got := rule.Sentence(); got != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.words, got, tc.want)
		}
	}
	// A rule that allows takes every word of the command: "npm run build" is not
	// all of npm.
	for words, want := range map[string]string{
		"Let agents run npm run build":           "Let agents run `npm` with `run` and `build`.",
		"Allow docker compose up":                "Let agents run `docker` with `compose` and `up`.",
		"Let agents run aws s3 ls":               "Let agents run `aws` with `s3` and `ls`.",
		"Let agents run kubectl get pods":        "Let agents run `kubectl` with `get` and `pods`.",
		"Let agents run npx prisma migrate dev":  "Let agents run `npx` with `prisma`, `migrate` and `dev`.",
		"Let agents run gh workflow run nightly": "Let agents run `gh` with `workflow`, `run` and `nightly`.",
		"Let agents run git status freely":       "Let agents run `git` with `status`.",
		"Let agents run git commands":            "Let agents run `git`.",
		"Never run npm run deploy":               "Never run `npm` with `run` and `deploy`.",
		"Never run docker compose down":          "Never run `docker` with `compose` and `down`.",
	} {
		// The same with a record in which the program ran before.
		for _, seen := range []Seen{{}, {Programs: map[string][]string{"npm": {"run", "test"}, "docker": {"compose", "up", "ps"}, "gh": {"workflow", "run"}}}} {
			draft := FromWords(words, seen)
			if rule, err := parse(draft, words); err != nil || rule.Sentence() != want || len(draft.Notes) > 0 {
				t.Errorf("%s: %q %v %+v", words, rule.Sentence(), err, draft)
			}
		}
	}
	// A command does not show what kind of branch it is, so the rule is about
	// every one and says so.
	for words, kind := range map[string]string{"Never delete an unmerged branch": "unmerged", "Never delete merged branches": "merged", "Never delete a feature branch": "feature", "Never delete the default branch": "default",
		"Never delete their own branch": "their own", "Never delete a branch with open changes": "with open changes", "Never delete the branch that is deployed": "that is deployed", "Never delete Bob's branch": "Bob's"} {
		draft := FromWords(words, seen)
		rule, err := parse(draft, words)
		if err != nil || rule.Sentence() != branch || !slices.Contains(draft.Notes, "It covers every branch: a command does not show “"+kind+"”.") || len(draft.Unsure) > 0 {
			t.Errorf("%s: %+v %v", words, draft, err)
		}
	}
	// An act of its own keeps its own meaning behind one that deletes.
	for words, want := range map[string]callrules.Match{
		"Never delete the database, and never read notes/salary.md": {Paths: []string{"*/notes/salary.md"}},
		"Never delete a volume or touch .env":                       {Paths: []string{"*/.env"}},
		"Never delete a server or copy notes/salary.md":             {Paths: []string{"*/notes/salary.md"}},
		"Never delete a database or scan notes/salary.md":           {Paths: []string{"*/notes/salary.md"}},
		"Never delete a database or send files to example.com":      {Hosts: []string{"example.com", "*.example.com"}},
		"Never delete a branch or push to main":                     {Program: "git", ArgsAll: []string{"push", "main"}},
	} {
		draft := FromWords(words, seen)
		if !slices.ContainsFunc(draft.Any, func(m callrules.Match) bool { return equal(m, want) }) || slices.ContainsFunc(draft.Any, func(m callrules.Match) bool { return m.Program == "rm" || m.Program == "psql" && len(m.Paths) > 0 }) {
			t.Errorf("%s: %+v", words, draft.Any)
		}
	}
	for _, words := range []string{"Let agents delete the staging branch or main", "Let agents delete the staging and main branches"} {
		for _, m := range FromWords(words, seen).Any {
			if len(m.ArgsAll) < 2 {
				t.Errorf("%s lets every branch go: %+v", words, m)
			}
		}
	}
	for _, words := range []string{"Never delete the photos database", "Never delete the logs bucket", "Never delete the notes table", "Never delete the docker cache", "Never delete the cache cluster",
		"Never delete a volume", "Never delete a bucket or a database on AWS", "Never drop the staging database", "Never delete a cluster", "Never destroy a server on Fly"} {
		draft := FromWords(words, seen)
		if len(draft.Any) == 0 || slices.ContainsFunc(draft.Any, func(m callrules.Match) bool { return fileWays[0].Program == m.Program || len(m.Paths) > 0 }) {
			t.Errorf("%s is a rule about files: %+v", words, draft.Any)
		}
	}
	// Two things in one sentence, and files are one of them. Each keeps its own
	// ways and its own place.
	for words, want := range map[string]struct{ program, path string }{
		"Never delete my home folder or a volume on Railway": {"railway", "~/."},
		"Never delete a volume on Railway or my home folder": {"railway", "~/."},
		"Never delete files on the server":                   {"terraform", ""},
		"Never delete a database or files":                   {"psql", ""},
		"Never delete files or a database":                   {"psql", ""},
		"Never delete files from the GitHub repo":            {"gh", ""},
		"Never delete a volume or files":                     {"docker", ""},
		"Never delete a volume or anything in dist":          {"docker", "*/dist/*"},
		"Never delete a volume or a.txt":                     {"docker", "*/a.txt"},
		"Never delete the server logs":                       {"terraform", ""},
	} {
		draft := FromWords(words, seen)
		for _, way := range fileWays {
			if want.path != "" {
				way.Paths = []string{want.path}
			}
			if !slices.ContainsFunc(draft.Any, func(m callrules.Match) bool { return equal(m, way) }) {
				t.Errorf("%s: no %s %q on %q in %+v", words, way.Program, way.ArgsAll, want.path, draft.Any)
			}
		}
		if !slices.ContainsFunc(draft.Any, func(m callrules.Match) bool { return m.Program == want.program && len(m.Paths) == 0 }) {
			t.Errorf("%s: %s is not in %+v", words, want.program, draft.Any)
		}
	}
}

// Each part that could be a rule of its own is read once.
func TestALongSentenceIsReadInTime(t *testing.T) {
	start := time.Now()
	draft := FromWords(strings.Repeat("never push to main or ", 60)+"ask me before npm publish", Seen{})
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it took %s", took)
	}
	if len(draft.Any) != 1 || draft.Kind != callrules.Never || len(draft.Notes) == 0 || draft.Notes[0] != "Write a second rule for “ask me before npm publish”." {
		t.Errorf("the draft is %+v", draft)
	}
}

// "This project" is nobody's name when there are several.
func TestAProjectThatIsNotNamedIsSaid(t *testing.T) {
	for _, tc := range []struct {
		projects []string
		left     string
	}{
		{nil, "in this project"},
		{[]string{"/work/shop", "/work/docs"}, "in this project; It is about every project. Name the one you mean, as in “in shop”."},
	} {
		draft := FromWords("Never push in this project only", Seen{Workspaces: tc.projects})
		if len(draft.Any) != 1 || len(draft.Any[0].Workspaces) != 0 {
			t.Errorf("%v: the draft is %+v", tc.projects, draft)
		}
		if got := strings.Join(append(draft.Unsure, draft.Notes...), "; "); got != tc.left {
			t.Errorf("%v: left out %q, want %q", tc.projects, got, tc.left)
		}
	}
}

func parse(draft Draft, words string) (callrules.Rule, error) {
	raw, err := json.Marshal(callrules.Rule{Kind: draft.Kind, Words: words, Any: draft.Any})
	if err != nil {
		return callrules.Rule{}, err
	}
	return callrules.ParseRule(raw)
}

func TestARecordedCallGivesARule(t *testing.T) {
	for _, tc := range []struct {
		tool  string
		input map[string]any
		want  string
		wide  string
	}{
		{"Bash", map[string]any{"command": "git push origin main"}, "Ask before running `git` with `push`, `origin` and `main`.", "Ask me before `git push`"},
		{"Bash", map[string]any{"command": "rm -rf build"}, "Ask before running `rm` with `-rf` and `build`.", "Ask me before `rm`"},
		{"Bash", map[string]any{"command": "cd /tmp && npm publish"}, "Ask before running `npm` with `publish`.", ""},
		{"WebFetch", map[string]any{"url": "https://example.com/a?b=c"}, "Ask before reaching `example.com` or `*.example.com`.", ""},
		{"Edit", map[string]any{"file_path": "/work/shop/.env"}, "Never touch `/work/shop/.env`.", ""},
		{"mcp__mail__send_mail", map[string]any{"to": "a@example.com"}, "Ask before using `mcp__mail__send_mail`.", ""},
	} {
		said := FromCall(tc.tool, tc.input)
		if len(said) == 0 {
			t.Errorf("%s: no sentence", tc.tool)
			continue
		}
		words := said[len(said)-1]
		if tc.wide != "" && said[0] != tc.wide || tc.wide == "" && len(said) != 1 {
			t.Errorf("%s: the widest of %q, want %q", tc.tool, said, tc.wide)
		}
		draft := FromWords(words, Seen{Tools: []string{tc.tool}})
		rule, err := parse(draft, words)
		if err != nil {
			t.Errorf("%s: %q: %v", tc.tool, words, err)
			continue
		}
		if got := rule.Sentence(); got != tc.want {
			t.Errorf("%s: %q\n got %s\nwant %s", tc.tool, words, got, tc.want)
		}
	}
	if words := FromCall("Bash", map[string]any{"command": "$RUN"}); len(words) > 0 {
		t.Errorf("a call that names no program gave %q", words)
	}
}

// A word that is no command of the program would make a rule that is on and
// meets no call.
func TestARuleNamesACommandTheProgramHas(t *testing.T) {
	seen := Seen{Programs: map[string][]string{"git": {"push", "origin", "main", "yolo"}}}
	for _, tc := range []struct{ words, want, notes string }{
		{"keep an eye on npm installs", "Ask before running npm with install, i or add.", ""},
		{"Ask me before npm install left-pad", "Ask before running npm with install, i or add.", "“left-pad” left"},
		{"dont delete my git branches", "Never run git with branch and with -d, -D or --delete, or git with push and with -d, --delete or :*.", ""},
		{"Never push docker images", "Never run docker with push.", ""},
		{"Ask before installing npm packages", "Ask before running npm with install, i or add.", ""},
		{"Never run git commits", "Never run git with commit.", ""},
		{"Ask me before terraform applies", "Ask before running terraform with apply.", ""},
		{"Never run gh pr merge", "Never run gh with pr and merge.", ""},
		{"Ask before npm run deploy", "Ask before running npm with run and deploy.", ""},
		{"Never npm publsih", "Never run npm with publish.", "It reads “publsih” as “publish”."},
		{"Never `npm installs`", "Never run npm with installs.", "npm has no command “installs”. Did you mean “install”?"},
		{"Never git yolo", "Never run git with yolo.", ""},
		{"Never let npm do frobnication", "Never run npm.", "“frobnication” left"},
		{"Ask me before Claude pushes to main", "Ask before running git with push and main.", "It counts for every agent, not for Claude alone."},
	} {
		draft := FromWords(tc.words, seen)
		if got := meaning(t, draft); got != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.words, got, tc.want)
		}
		notes := draft.Notes
		for _, word := range draft.Unsure {
			notes = append(notes, "“"+word+"” left")
		}
		if got := strings.Join(notes, " "); got != tc.notes {
			t.Errorf("%s: said %q, want %q", tc.words, got, tc.notes)
		}
	}
}

// A sentence in another language is not a bad sentence.
func TestASentenceThatIsNotEnglish(t *testing.T) {
	for words, want := range map[string]bool{
		"не удаляй мои файлы": true, "nie wieder Dateien löschen": true, "borra nada nunca": true,
		"Never do anything stupid": false, "hmm": false, "никогда не делай git push": false,
	} {
		if draft := FromWords(words, Seen{}); draft.Foreign != want {
			t.Errorf("%s: foreign = %v, want %v (%+v)", words, draft.Foreign, want, draft)
		}
	}
}
