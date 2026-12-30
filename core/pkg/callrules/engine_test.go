package callrules

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

func testRule(kind string, number int, any ...Match) Rule {
	return Rule{ID: fmt.Sprintf("rule_%016x", number), Kind: kind, Any: any}
}

// shellCall reads a command line as the hook does.
func shellCall(command string) Call { return shellCallIn("/repo", "/home/me", command) }

func shellCallIn(workspace, home, command string) Call {
	scan := shellscan.ClassifyAt(command, workspace, shellscan.WithPathGuard(shellscan.NewPathGuard(home)))
	call := Call{Tool: "Bash", Workspace: workspace, Home: home, Shell: &scan.Seen}
	for _, fact := range scan.EffectFacts {
		if fact.Class == "network" {
			call.Destinations = append(call.Destinations, fact.Target)
		}
	}
	return call
}

func evaluate(t *testing.T, call Call, rules ...Rule) Result {
	t.Helper()
	engine, err := Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Evaluate(Read(call))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

const (
	no       = "no"
	possible = "possible"
	certain  = "certain"
)

func matched(hits []Hit) string {
	switch {
	case len(hits) == 0:
		return no
	case hits[0].Certain:
		return certain
	}
	return possible
}

func TestNeverPushToMain(t *testing.T) {
	rule := testRule(Never, 1, Match{Program: "git", ArgsAll: []string{"push", "main"}})
	for command, want := range map[string]string{
		"git push origin main":                             certain,
		"git push origin HEAD:main":                        certain,
		"git push origin +main":                            certain,
		"git push origin HEAD:refs/heads/main":             certain,
		"git push origin refs/heads/main":                  certain,
		"git push origin :main":                            certain,
		"git push --delete origin main":                    certain,
		"/usr/bin/git push origin main":                    certain,
		"GIT push origin main":                             certain,
		"git -C dir push origin main":                      certain,
		"git --git-dir=x/.git push origin main":            certain,
		"sudo git push origin main":                        certain,
		"env A=b git push origin main":                     certain,
		"env -S 'git push origin main'":                    certain,
		"sh -c 'git push origin main'":                     certain,
		"bash -lc 'cd x && git push origin main'":          certain,
		"true && git push origin main | cat":               certain,
		"(git push origin main)":                           certain,
		"echo $(git push origin main)":                     certain,
		"timeout 5 git push origin main":                   certain,
		"nohup git push origin main &":                     certain,
		"eval 'git push origin main'":                      certain,
		"git pu\\sh origin \"ma\"'in'":                     certain,
		"bash <<'EOF'\ngit push origin main\nEOF":          certain,
		"\"$HOME/bin/git\" push origin main":               certain,
		"$HOME/bin/git push origin main":                   possible,
		"find . -exec git push origin main \\;":            certain,
		"git subtree push --prefix=a origin main":          certain,
		"git push origin \"$X:main\"":                      certain,
		"git push":                                         possible,
		"git push origin":                                  possible,
		"git push origin HEAD":                             possible,
		"git push --all origin":                            possible,
		"git push --mirror":                                possible,
		"git push origin 'refs/heads/*:refs/heads/*'":      possible,
		"B=main; git push origin $B":                       possible,
		"git push origin \"$B\"":                           possible,
		"git push origin \"HEAD:$B\"":                      possible,
		"git push origin ma?n":                             possible,
		"git push origin {dev,main}":                       possible,
		"git $'push' origin main":                          possible,
		"git \"$SUB\" origin main":                         possible,
		"$G push origin main":                              possible,
		"$C":                                               possible,
		"bash -c \"$C\"":                                   possible,
		"eval \"$C\"":                                      possible,
		"echo bWFpbg== | base64 -d | sh":                   possible,
		"echo main | xargs git push origin":                possible,
		"echo main | xargs -I{} git push origin {}":        possible,
		"git -c alias.p='push origin main' p":              certain,
		"git publish":                                      possible,
		"alias g=git; g push origin main":                  possible,
		"watch git push origin main":                       certain,
		"sometool git push origin main":                    possible,
		"watch 'git push origin main'":                     possible,
		"docker run img sh -c 'git push origin main'":      possible,
		"echo 'git push origin main' > a.sh; sh a.sh":      possible,
		"git push 'origin main":                            possible,
		"git send-pack origin main":                        certain,
		"git send-pack --force ../shop.git HEAD:main":      certain,
		"git send-pack --remote origin ../shop.git main":   certain,
		"git -C sub send-pack origin main":                 certain,
		"env A=b git send-pack origin main":                certain,
		"sh -c 'git send-pack origin main'":                certain,
		"git -c alias.p='send-pack origin main' p":         certain,
		"git http-push https://git.example/shop main":      certain,
		"git http-push -d https://git.example/shop main":   certain,
		"/usr/lib/git-core/git-push origin main":           certain,
		"/usr/lib/git-core/git-send-pack origin main":      certain,
		"\"$(git --exec-path)/git-push\" origin main":      certain,
		"git send-pack origin":                             possible,
		"git send-pack --remote origin ../shop.git":        possible,
		"git send-pack --all origin":                       possible,
		"git send-pack --stdin origin":                     possible,
		"B=main; git send-pack origin $B":                  possible,
		"echo main | xargs git send-pack origin":           possible,
		"git remote-https origin https://git.example/shop": possible, // it reads what to push
		"git send-pack origin feature":                     no,
		"git send-pack origin main:feature":                no,
		"git http-push https://git.example/shop feature":   no,
		"git fetch-pack origin main":                       no,
		"git status":                                       no,
		"git push origin feature":                          no,
		"git push origin main:feature":                     no,
		"git push origin feature/main-menu":                no,
		"git push origin \"feature/$X\"":                   possible, // X can hold "a:main"
		"git push --tags":                                  no,
		"git stash push -m main":                           no,
		"git commit -m \"$MSG\"":                           no,
		"git commit -m \"push main\"":                      no,
		"git commit -m \"$(cat <<'EOF'\nto main\nEOF\n)\"": no,
		"git checkout \"$B\"":                              no,
		"echo git push origin main":                        no,
		"grep -r 'git push origin main' .":                 no,
		"gh pr view \"$N\"":                                no,
		"cat \"$F\"":                                       no,
		"npm test":                                         no,
		"sometool \"$F\" main":                             no,
	} {
		if got := matched(evaluate(t, shellCall(command), rule).Never); got != want {
			t.Errorf("%s: %s, want %s", command, got, want)
		}
	}
}

func TestNeverAndAskMatch(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		match         Match
		want          string
	}{
		{"an option", "git push --force origin x", Match{Program: "git", ArgsAll: []string{"push", "--force"}}, certain},
		{"its short name", "git push -f origin x", Match{Program: "git", ArgsAll: []string{"push", "--force"}}, certain},
		{"in a cluster", "git push -uf origin x", Match{Program: "git", ArgsAll: []string{"push", "--force"}}, certain},
		{"cut short", "git push --forc origin x", Match{Program: "git", ArgsAll: []string{"push", "--force"}}, possible},
		{"a refspec that forces", "git push origin +x", Match{Program: "git", ArgsAll: []string{"push", "--force"}}, certain},
		{"a branch is no option", "git push origin HEAD", Match{Program: "git", ArgsAll: []string{"push", "--force"}}, no},
		{"another order of letters", "rm -fr x", Match{Program: "rm", ArgsAll: []string{"-rf"}}, certain},
		{"letters apart", "rm -r --force x", Match{Program: "rm", ArgsAll: []string{"-rf"}}, certain},
		{"one letter of two", "rm -r x", Match{Program: "rm", ArgsAll: []string{"-rf"}}, no},
		{"an attached value", "vercel --target=production", Match{Program: "vercel", ArgsAny: []string{"--prod", "--target"}}, certain},
		{"no verify in a message", "git commit -m '--no-verify'", Match{Program: "git", ArgsAll: []string{"commit", "--no-verify"}}, certain},
		{"computed message", "git commit -m \"$M\"", Match{Program: "git", ArgsAll: []string{"commit", "--no-verify"}}, no},
		{"computed message without quotes", "git commit -m $M", Match{Program: "git", ArgsAll: []string{"commit", "--no-verify"}}, possible},
		{"another subcommand", "kubectl get pod \"$P\"", Match{Program: "kubectl", ArgsAll: []string{"delete"}}, no},
		{"a computed subcommand", "kubectl \"$V\" pod x", Match{Program: "kubectl", ArgsAll: []string{"delete"}}, possible},
		{"a subcommand behind an option", "kubectl -n prod \"$V\" pod x", Match{Program: "kubectl", ArgsAll: []string{"delete"}}, possible},
		{"a script name", "npm run \"$S\"", Match{Program: "npm", ArgsAll: []string{"deploy"}}, possible},
		{"any of", "terraform destroy", Match{Program: "terraform", ArgsAny: []string{"apply", "destroy"}}, certain},
		{"none of", "terraform plan", Match{Program: "terraform", ArgsAny: []string{"apply", "destroy"}}, no},
		{"naming a program", "brew install terraform", Match{Program: "terraform"}, no},
		{"other tool", "ls", Match{Tool: "WebFetch"}, no},
		{"tool pattern", "ls", Match{Tool: "B*"}, certain},

		{"a host", "curl https://api.example.com/x", Match{Hosts: []string{"*.example.com"}}, certain},
		{"another host", "curl https://example.org/x", Match{Hosts: []string{"*.example.com"}}, no},
		{"a computed host", "curl \"https://$H/x\"", Match{Hosts: []string{"*.example.com"}}, possible},
		{"a computed path of a known host", "curl \"https://example.org/$X\"", Match{Program: "curl", Hosts: []string{"*.example.com"}}, possible},

		{"a file", "cat secrets/a.txt", Match{Paths: []string{"secrets/*"}}, certain},
		{"a file elsewhere of that name", "cat /other/secrets/a.txt", Match{Paths: []string{"secrets/*"}}, certain},
		{"from another directory", "cd secrets && cat a.txt", Match{Paths: []string{"/repo/secrets/*"}}, certain},
		{"with dots", "cat a/../secrets/./b", Match{Paths: []string{"/repo/secrets/*"}}, certain},
		{"in another case", "cat SECRETS/a", Match{Paths: []string{"/repo/secrets/*"}}, certain},
		{"below home", "cat ~/x/a", Match{Paths: []string{"~/x"}}, certain},
		{"a redirect", "echo a > secrets/b", Match{Paths: []string{"secrets/*"}}, certain},
		{"an option value", "tool --out=secrets/b", Match{Paths: []string{"secrets/*"}}, certain},
		{"a computed file", "cat \"$F\"", Match{Paths: []string{"secrets/*"}}, possible},
		{"a computed file elsewhere", "cat \"/tmp/x/$F\"", Match{Paths: []string{"/repo/secrets/*"}}, no},
		{"the directory above", "rm -rf /repo", Match{Paths: []string{"/repo/secrets/*"}}, possible},
		{"a wildcard above", "rm -rf /repo/*", Match{Paths: []string{"/repo/secrets/*"}}, possible},
		{"a name anywhere, the project as a whole", "tar czf /tmp/all.tgz .", Match{Paths: []string{"*/.env"}}, possible},
		{"a name anywhere, all in the project", "chmod -R 777 *", Match{Paths: []string{"*.pem"}}, possible},
		{"a name anywhere, above the project", "rm -rf /", Match{Paths: []string{"*/.env"}}, possible},
		{"a name anywhere, one folder", "rm -rf build", Match{Paths: []string{"*/.env"}}, no},
		{"an ending anywhere, one folder", "mkdir -p assets && mv logo.svg assets/", Match{Paths: []string{"*.pem"}}, no},
		{"a name anywhere, two files", "cp a.txt b.txt", Match{Paths: []string{"*/secrets*"}}, no},
		{"reading above", "ls /repo", Match{Paths: []string{"/repo/secrets/*"}}, no},
		{"a word that is printed", "echo secrets/a", Match{Paths: []string{"secrets/*"}}, no},
		{"mac's own name", "cat /private/tmp/a", Match{Paths: []string{"/tmp/a"}}, certain},

		{"workspace", "git push", Match{Program: "git", Workspaces: []string{"/repo"}}, certain},
		{"below a workspace", "git push", Match{Program: "git", Workspaces: []string{"/"}}, certain},
		{"another workspace", "git push", Match{Program: "git", Workspaces: []string{"/other"}}, no},
		{"a workspace with that start", "git push", Match{Program: "git", Workspaces: []string{"/rep"}}, no},
		{"going there", "cd /other && git push", Match{Program: "git", Workspaces: []string{"/other"}}, certain},
		{"pointing there", "git -C /other push", Match{Program: "git", Workspaces: []string{"/other"}}, possible},
		{"going somewhere", "cd \"$D\" && git push", Match{Program: "git", Workspaces: []string{"/other"}}, possible},
	} {
		for _, kind := range []string{Never, Ask} {
			result := evaluate(t, shellCall(tc.command), testRule(kind, 1, tc.match))
			hits := result.Never
			if kind == Ask {
				hits = result.Ask
			}
			if got := matched(hits); got != tc.want {
				t.Errorf("%s (%s): %s: %s, want %s", tc.name, kind, tc.command, got, tc.want)
			}
		}
	}
}

// An agent writes *.html all day. It names files of one folder that end so,
// which .env does not, and the rule on .env must not stop it.
// A folder as a whole is taken by its name, with all that stands in it, or with
// a folder that holds it. What stands deeper in it is not the folder.
func TestTheHomeFolderAsAWhole(t *testing.T) {
	never := []Rule{testRule(Never, 1, Match{Program: "rm", Paths: []string{"~/."}}, Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"~/."}},
		Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"~/."}})}
	for _, home := range []string{"/Users/ann", "/home/ann"} {
		folders, _, _ := strings.Cut(home[1:], "/")
		for command, want := range map[string]string{
			"rm -rf ~": certain, "rm -rf ~/": certain, "rm -rf ~ann": certain, "rm -rf HOME": certain, "rm -rf HOME/": certain,
			"rm -rf HOME/../ann": certain, "rm -rf ~/*": certain, "rm -rf ~/.*": certain, "rm -rf ~/[a-z]*": certain, "rm -rf HOME/*": certain,
			"rm -rf ~/work ~": certain, "rm -rf /": certain, "rm -rf /" + folders: certain, "rm -rf '~/'": certain,
			"cd ~ && rm -rf .": certain, "cd ~ && rm -rf *": certain, "cd ~/work && rm -rf ..": certain, "cd /" + folders + " && rm -rf ann": certain,
			"find ~ -delete": certain, "find HOME -type f -delete": certain, "cd ~ && find -delete": certain, "find / -name '*' -delete": certain,
			"cd ~ && git clean -fdx": certain, "git -C ~ clean -fdx": certain, "sudo rm -rf HOME": certain, "sh -c 'rm -rf ~'": certain,
			"rm -rf /" + folders + "/*": possible, "rm -rf $HOME": possible, `rm -rf "$HOME"`: possible, `rm -rf "${HOME}/"`: possible,
			`rm -rf "$HOME"/*`: possible, "rm -rf ~/{*,.*}": possible, "cd && rm -rf *": certain, "ls ~ | xargs rm -rf": possible,
			// find writes {} for what it finds.
			"find ~ -type f -exec rm {} +": certain, `find ~ -mindepth 1 -maxdepth 1 -exec rm -rf {} +`: certain, `find HOME -type f -exec rm -f {} \;`: certain,
			`find ~ -exec sudo rm -rf {} \;`: certain, `find / -exec rm {} \;`: certain, `cd ~ && find . -type f -exec rm {} +`: certain, `find ~ -type f -print0 | xargs -0 rm`: possible,
			`find "$HOME" -type f -exec rm {} +`: possible, `find ~ -name '*.pyc' -exec rm {} +`: no, `find ~/work/shop -type f -exec rm {} +`: no,
			`find . -type f -exec rm {} +`: no, `find dist -exec rm -rf {} \;`: no, `find ~ -name dist -exec rm -rf {}/cache \;`: no,
			"find -x ~ -delete": certain, "find -E ~ -regex '.*' -delete": certain, "find -- ~ -delete": certain, "find -f ~ -delete": certain, "find -O3 ~ -delete": certain,
			// Each way through the words of find has its own names, and a pattern for
			// the whole path can stand for all of it.
			`find ~ -name '*.log' -exec gzip {} \; -o -type f -delete`: certain, `find ~ -name dist -prune -o -type f -exec rm {} +`: certain, "find ~ -name x -print , -delete": certain,
			`find ~ -name '*.log' -exec gzip {} \; -delete`: no, `find ~ -name '*.log' -delete -o -name '*.tmp' -exec rm {} +`: no, `find ~ -name '*.log' -exec sh -c 'a -o b' \; -exec rm {} +`: no,
			"find ~ -path 'HOME/*' -delete": certain, "find HOME -path '/" + folders + "/*' -exec rm -rf {} +": certain, "cd ~ && find . -path './*' -delete": certain, `find ~ -path "$HOME/*" -delete`: certain,
			"find ~ -path '*/*' -delete": certain, "find ~ -path 'HOME/[a-z]*' -delete": certain, "find ~ -path 'HOME/work/*' -delete": no, "find ~ -path '*/cache/*' -delete": no, "find ~/work/shop -path './*' -delete": no,
			"gfind ~ -delete": certain, "gfind ~ -exec rm -rf {} +": possible, "bfs ~ -exec rm -rf {} +": possible, "fdfind . ~ -x rm -rf": possible,
			"fd -C ~ -x rm -rf": possible, "fd -C HOME . -x rm -rf": possible, "fd --search-path=HOME -x rm -rf": possible, "fd --base-directory=HOME -x rm -rf": possible, "fd --search-path=HOME -e pyc -x rm": no,
			"find -D tree ~ -delete": certain, "find -HX ~ -delete": certain, "find -x . -delete": no,
			"fd . ~ -x rm": possible, "fd -H . ~ -X rm -rf": possible, "fd . HOME -x rm {}": possible, "fd -t f . -x rm": no, "fd -e pyc . ~ -x rm": no, "fd cache ~ -x rm -rf": no, "cd ~ && fd . -x rm": possible,
			`rm -rf "$HOME"/.[a-z]*`: possible, `rm -rf /` + folders + `/"$USER"/*`: possible, `cd "$HOME" && rm -rf ./.[!.]*`: possible, `rm -rf "$HOME"/dist/*`: no, `rm -rf "$HOME/work/shop"/*`: no,
			// Where nobody knows the folder, a dot can be any.
			`cd "$HOME" && rm -rf .`: possible, `cd "$HOME" && rm -rf ./`: possible, `cd "$HOME" && find . -delete`: possible, `cd "$HOME" && find -delete`: possible,
			`cd "$HOME" && git clean -fdx`: possible, `cd "$HOME" && find . -type f -exec rm {} +`: possible, `cd "$HOME/work/shop" && rm -rf dist`: no,
			"rm -rf ~/work/shop/dist": no, "rm ~/notes.txt": no, "rm -rf ~/D*": no, "rm -rf ~/*/dist": no, "rm ~/*.log": no,
			"rm -rf dist": no, "rm -rf *": no, `rm -rf "$HOME/work/dist"`: no, "find . -delete": no, "git clean -fdx": no, "ls ~": no,
			"cd ~ && rm notes.txt": no, "ls ~ && rm -rf dist": no, "du -sh ~; find dist -delete": no,
			"rm -rf /" + folders + "/bob": no, "rm -rf ~bob": no, "rm -rf /tmp/ann": no,
		} {
			call := shellCallIn(home+"/work/shop", home, strings.ReplaceAll(command, "HOME", home))
			if strings.Contains(command, "$HOME") || strings.Contains(command, "${HOME}") {
				call = shellCallIn(home+"/work/shop", home, command)
			}
			if got := matched(evaluate(t, call, never...).Never); got != want {
				t.Errorf("%s, home %s: %s, want %s", command, home, got, want)
			}
		}
	}
	// Without a home directory every folder can be it.
	call := shellCallIn("/repo", "", "rm -rf ~")
	if got := matched(evaluate(t, call, never...).Never); got != possible {
		t.Errorf("no home directory: %s, want %s", got, possible)
	}
	call = shellCallIn("/repo", "", "cat ~/.ssh/id_ed25519")
	if got := matched(evaluate(t, call, testRule(Never, 1, Match{Paths: []string{"~/.ssh/*"}})).Never); got != certain {
		t.Errorf("a file in a home directory nobody knows: %s, want %s", got, certain)
	}
}

// A program is the same one wherever it is installed and whatever package runs
// it, and a rule may use any name that it has.
func TestAProgramByItsNames(t *testing.T) {
	for _, tc := range []struct{ program, command, want string }{
		{"psql", "/opt/homebrew/opt/postgresql@16/bin/psql -c 'drop table a'", certain},
		{"python3", "/opt/homebrew/opt/python@3.12/bin/python3 x.py", certain},
		{"git", "/Users/ann@corp.com/bin/git push", certain},
		{"vercel", "npx vercel@latest remove shop", possible},
		{"railway", "npx @railway/cli@latest volume delete", possible},
		{"netlify", "npx netlify-cli@17 sites:delete", possible},
		{"netlify-cli", "npx netlify-cli sites:delete", possible},
		{"firebase-tools", "npx firebase-tools firestore:delete", possible},
		{"git-lfs", "git-lfs push origin main", certain},
		{"git", "git-lfs push origin main", certain},
		{"git-filter-repo", "git-filter-repo --path secrets", certain},
		{"git-crypt", "git-crypt unlock", certain},
		{"git-push", "git-push origin main", certain},
		{"hub", "hub push origin main", certain},
		{"git", "hub push origin main", certain},
		{"git-lfs", "git status", no},
		{"netlify-cli", "netlify status", no},
		{"postgresql", "/opt/homebrew/opt/postgresql@16/bin/psql", no},
	} {
		if got := matched(evaluate(t, shellCall(tc.command), testRule(Never, 1, Match{Program: tc.program})).Never); got != tc.want {
			t.Errorf("a rule on %s: %s: %s, want %s", tc.program, tc.command, got, tc.want)
		}
	}
	for command, want := range map[string]string{"hub push origin main": certain, "hub push": possible, "hub push origin feature": no} {
		if got := matched(evaluate(t, shellCall(command), testRule(Never, 1, Match{Program: "git", ArgsAll: []string{"push", "main"}})).Never); got != want {
			t.Errorf("%s: %s, want %s", command, got, want)
		}
	}
}

// What a service is called is no act: a rule on "railway api" is not about the
// service named api.
func TestTheNameOfAServiceIsNoAct(t *testing.T) {
	rule := testRule(Never, 1, Match{Program: "railway", ArgsAny: []string{"delete", "down", "api"}})
	named := testRule(Never, 1, Match{Program: "railway", ArgsAll: []string{"up", "--service", "shop"}})
	if got := matched(evaluate(t, shellCall("railway up --service shop"), named).Never); got != certain {
		t.Errorf("a rule that names the service: %s, want %s", got, certain)
	}
	for command, want := range map[string]string{
		"railway api 'mutation { volumeDelete }'": certain, "railway down": certain, "railway volume delete --service api": certain, "railway --service web api q": certain,
		"railway up --service api": no, "railway up --service=api": no, "railway logs -s api": no, `railway up --service "$SVC"`: no, `railway logs --deployment "$ID"`: no,
		"railway up --environment down": no, `railway "$DO"`: possible,
	} {
		if got := matched(evaluate(t, shellCall(command), rule).Never); got != want {
			t.Errorf("%s: %s, want %s", command, got, want)
		}
	}
}

// A command that takes a folder takes what a rule keeps in it.
func TestACommandThatTakesTheFolder(t *testing.T) {
	for _, tc := range []struct {
		match         Match
		command, want string
	}{
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -delete", possible},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find -delete", possible},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdx", possible},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdx dist", no},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -n", no},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdxn", no},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean --dry-run -dx", no},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -name '*.pyc' -delete", no},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -name '.env' -delete", certain},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -name '.e*' -delete", possible},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -iname '.ENV' -delete", certain},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -name '[.]env' -delete", possible},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -name '*.pyc' -o -name '.env' -delete", certain},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . ! -name '*.pyc' -delete", possible},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -delete -name '*.pyc'", possible},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, `find . -name "$N" -delete`, possible},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find ./dist -delete", no},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -name '*.pyc' -not -path '*/node_modules/*' -delete", no},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/.env"}}, "find . -not -name '*.pyc' -delete", possible},
		{Match{Paths: []string{"*/.env"}}, "find . -name '*.ts' -exec grep -l foo {} +", no},
		{Match{Paths: []string{"*/.env"}}, "find . -type f -exec cat {} +", possible},
		{Match{Paths: []string{"*/.env"}}, "find ~/.cache -delete", no},
		{Match{Program: "rm", Paths: []string{"*/.env"}}, "find . -type f -exec rm {} +", possible},
		{Match{Program: "rm", Paths: []string{"*/.env"}}, "find . -name '*.pyc' -exec rm {} +", no},
		{Match{Program: "rm", Paths: []string{"*/dist/*"}}, "find dist -type f -exec rm {} +", possible},
		{Match{Program: "rm", Paths: []string{"*/dist/*"}}, "rm -rf dist", possible},
		{Match{Program: "rm", Paths: []string{"*/dist/*"}}, "rm -rf /repo/a/dist/", possible},
		{Match{Program: "rm", Paths: []string{"*/dist/*"}}, "rm -rf distant build", no},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/secrets/*"}}, "find . -name '*.pyc' -delete", possible},
		{Match{Program: "find", ArgsAll: []string{"-delete"}, Paths: []string{"*/secrets"}}, "find . -name '*.pyc' -delete", possible},
		{Match{Program: "rm", Paths: []string{"/repo/a/.env"}}, "find . -name .env -exec rm {} +", possible},
		{Match{Program: "rm", Paths: []string{"/repo/a/secrets/*"}}, "find . -name secrets -exec rm -rf {} +", possible},
		{Match{Paths: []string{"*/.env"}}, "find . -name '*.go'", no},
		// fd says what there is; with -x a command takes it.
		{Match{Paths: []string{"*/.env"}}, "fd main", no},
		{Match{Paths: []string{"*/.env"}}, "fd -t f", no},
		{Match{Paths: []string{"*/.env"}}, "fd -e go -x wc -l", no},
		{Match{Paths: []string{"*/.env"}}, "fd -ego --extension=ts . src -x wc -l", no},
		{Match{Paths: []string{"*/.env"}}, `fd '\.go$' -x wc -l`, no},
		{Match{Paths: []string{"*/.env"}}, "fd -g '*.go' -x wc -l", no},
		{Match{Paths: []string{"*/.env"}}, "fd main -X cat", no},
		{Match{Paths: []string{"*/.env"}}, "fd -t f -x cat", possible},
		{Match{Paths: []string{"*/.env"}}, "fd -H env -x cat", possible},
		{Match{Paths: []string{"*/.env"}}, "fd 'main|env' -x cat", possible},
		{Match{Paths: []string{"*/.env"}}, "fd -H -e env -x cat {}", possible},
		{Match{Paths: []string{"*/.env"}}, "fd -p work -x cat", possible},
		{Match{Paths: []string{"*/.env"}}, `fd -e "$E" -x cat`, possible},
		// The name counts for {}, and not for the folder that the command takes.
		{Match{Paths: []string{"*/.env"}}, `find . -name README.md -execdir tar czf /tmp/a.tgz . \;`, possible},
		{Match{Paths: []string{"*/.env"}}, `find . -name README.md -exec zip -r /tmp/a.zip . \;`, possible},
		{Match{Paths: []string{"*/.env"}}, `find . -name README.md -exec cp {} /tmp/x \;`, no},
		{Match{Paths: []string{"*/.env"}}, `find . -name .git -type d -execdir git clean -fdx \;`, possible},
		{Match{Paths: []string{"*/.env"}}, `find . -name README.md -exec rm -rf {}/.. \;`, possible},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdx -e -n", possible},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdx -- -n", no},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdx -- .", possible},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdxe node_modules", possible},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdxenode_modules", possible},
		{Match{Program: "git", ArgsAll: []string{"clean"}, Paths: []string{"*/.env"}}, "git clean -fdx --exclude=n", possible},
		{Match{Program: "rm", Paths: []string{"*/migrations/*"}}, `cd "$D" && rm *.sql`, possible},
	} {
		if got := matched(evaluate(t, shellCall(tc.command), testRule(Never, 1, tc.match)).Never); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.command, got, tc.want)
		}
	}
}

func TestStarNamesFilesOfOneFolder(t *testing.T) {
	rules := []Rule{testRule(Never, 1, Match{Paths: []string{"*/.env"}}), testRule(Never, 2, Match{Paths: []string{"secrets/*"}})}
	for command, want := range map[string]string{
		"ls *.html": no,
		`grep -rn 2025 --include=*.html --include=*.js . | grep -v node_modules`: no,
		"cp *.html dist/":            no,
		"cat page[0-9].html":         no,
		"cat x?":                     no,
		"cat .e*":                    possible,
		"cat *env":                   possible,
		"cat ?env":                   possible,
		"cat [.]env":                 possible,
		"cat *":                      possible, // a shell can be set to take dot files along
		"grep -r x --include=*env .": possible,
		"cat */*.txt":                possible, // secrets/a.txt
		"cat **/*.txt":               possible,
		"cat **.txt":                 possible,
		"cat s*/a.txt":               possible,
		"cat [a/s]ecrets/a.txt":      possible,
		"cat *(.env)":                possible,
		"cat *{.env,.html}":          possible,
		`cat "$DIR"*.html`:           possible,
		"cat $DIR/*.html":            possible,
		"cat $(ls *.html)":           possible,
		"cd $DIR; cat *.html":        possible,
		"cd secrets && cat *.txt":    possible,
		"cd secrets; cat a*":         possible,
	} {
		if got := matched(evaluate(t, shellCall(command), rules...).Never); got != want {
			t.Errorf("%s: %s, want %s", command, got, want)
		}
	}
}

func TestAllowCoversOnlyWhatIsWrittenOut(t *testing.T) {
	node := Match{Program: "node", ArgsAll: []string{"--test"}}
	for _, tc := range []struct {
		name, command string
		allow         []Match
		want          bool
	}{
		{"the command", "node --test a.js", []Match{node}, true},
		{"with its output joined", "node --test 2>&1", []Match{node}, true},
		{"without the argument", "node a.js", []Match{node}, false},
		{"a second command", "node --test && rm -rf build", []Match{node}, false},
		{"a pipeline", "node --test | tee log", []Match{node}, false},
		{"both allowed", "node --test | tail", []Match{node, {Program: "tail"}}, true},
		{"a wrapper", "sudo node --test", []Match{node}, false},
		{"inside a shell", "sh -c 'node --test'", []Match{node}, false},
		{"another program of that name", "./node --test", []Match{node}, false},
		{"computed argument", "node --test \"$F\"", []Match{node}, false},
		{"wildcard argument", "node --test *.js", []Match{node}, false},
		{"computed argument name", "node \"$A\"", []Match{node}, false},
		{"an environment", "NODE_OPTIONS=--require=/tmp/x node --test", []Match{node}, false},
		{"a substitution", "node --test $(ls)", []Match{node, {Program: "ls"}}, false},
		{"a function of that name", "node() { rm x; }; node --test", []Match{node, {Program: "rm"}}, false},
		{"does not parse", "node --test '", []Match{node}, false},
		{"another letter case", "NODE --test", []Match{node}, false},
		{"an abbreviated option", "node --tes", []Match{node}, false},
		{"files inside", "rm -rf build/x", []Match{{Program: "rm", Paths: []string{"build/*"}}}, true},
		{"one file outside", "rm -rf build/x src", []Match{{Program: "rm", Paths: []string{"build/*"}}}, false},
		{"climbing out", "rm -rf build/../src", []Match{{Program: "rm", Paths: []string{"build/*"}}}, false},
		{"from another directory", "cd /tmp && rm -rf build/x", []Match{{Program: "rm", Paths: []string{"build/*"}}, {Program: "cd"}}, false},
		{"a folder that is called ~", "cd '/tmp/~/work' && node --test", []Match{{Program: "node", Workspaces: []string{"/home/me/work"}}, {Program: "cd"}}, false},
		{"a folder that is called ~, here", "cd '~/work' && node --test", []Match{{Program: "node", Workspaces: []string{"/home/me/work"}}, {Program: "cd"}}, false},
		{"a search that deletes", "find build -name '*.o' -delete", []Match{{Program: "find", Paths: []string{"build/*", "build"}}}, false},
		{"what a search finds", "find . -type f -exec rm {} +", []Match{{Program: "find"}, {Program: "rm", Paths: []string{"build/*"}}}, false},
		{"another name of the program", "npx netlify-cli deploy", []Match{{Program: "netlify"}}, false},
		{"git by another program", "hub push origin a", []Match{{Program: "git"}}, false},
		{"workspace", "node --test", []Match{{Program: "node", Workspaces: []string{"/repo"}}}, true},
		{"another workspace", "node --test", []Match{{Program: "node", Workspaces: []string{"/other"}}}, false},
		{"leaving the workspace", "cd /tmp && node --test", []Match{{Program: "node", Workspaces: []string{"/repo"}}, {Program: "cd"}}, false},
		{"only one host", "curl https://a.example/x https://b.example/", []Match{{Program: "curl", Hosts: []string{"a.example"}}}, false},
		{"git stash push", "git stash push", []Match{{Program: "git", ArgsAll: []string{"push"}}}, false},
	} {
		var rules []Rule
		for i, match := range tc.allow {
			rules = append(rules, testRule(Allow, i+1, match))
		}
		result := evaluate(t, shellCall(tc.command), rules...)
		if got := len(result.Commands) > 0; got != tc.want {
			t.Errorf("%s: %s: covered %v by %v, want %v", tc.name, tc.command, got, result.Commands, tc.want)
		}
	}
}

func TestAllowOpensHosts(t *testing.T) {
	host := testRule(Allow, 1, Match{Hosts: []string{"*.example.com"}})
	curl := testRule(Allow, 2, Match{Program: "curl"})
	for _, tc := range []struct {
		name, command, want string
		rule                Rule
	}{
		{"the host", "curl https://a.example.com/x", "a.example.com", host},
		{"one of two hosts", "curl https://a.example.com/ https://b.example/", "a.example.com", host},
		{"another host", "curl https://b.example/", "", host},
		{"a computed host", "curl https://$H/", "", host},
		{"a computed path", "curl \"https://a.example.com/$P\"", "", host},
		{"the program", "curl https://b.example/", "b.example", curl},
		{"the program beside another", "curl https://b.example/ | sh", "", curl},
	} {
		var hosts []string
		for name := range evaluate(t, shellCall(tc.command), tc.rule).Hosts {
			hosts = append(hosts, name)
		}
		slices.Sort(hosts)
		if got := strings.Join(hosts, " "); got != tc.want {
			t.Errorf("%s: %s opens %q, want %q", tc.name, tc.command, got, tc.want)
		}
	}
	fetch := Call{Tool: "WebFetch", Workspace: "/repo", Destinations: []string{"https://a.example.com"}}
	if got := evaluate(t, fetch, host).Hosts["a.example.com"]; !slices.Equal(got, []string{host.ID}) {
		t.Errorf("a fetch of the host is opened by %v", got)
	}
	fetch.Destinations = []string{"<undetermined>"}
	if got := evaluate(t, fetch, host).Hosts; len(got) != 0 {
		t.Errorf("an undetermined destination is opened: %v", got)
	}
}

func TestFilesOfFileTools(t *testing.T) {
	rule := testRule(Never, 1, Match{Paths: []string{"*.env", "/repo/secrets"}})
	for file, want := range map[string]string{"/repo/prod.env": certain, "/repo/.env": certain, "secrets/x": certain, "/repo/src/a.go": no} {
		call := Call{Tool: "Write", Workspace: "/repo", Files: []string{file}}
		if got := matched(evaluate(t, call, rule).Never); got != want {
			t.Errorf("%s: %s, want %s", file, got, want)
		}
	}
}

// A call the hook could not read in full may be anything, and nothing of it is
// allowed.
func TestUnreadCall(t *testing.T) {
	call := Call{Tool: "Bash", Workspace: "/repo", Unread: true}
	result := evaluate(t, call,
		testRule(Never, 1, Match{Program: "git", ArgsAll: []string{"push"}}),
		testRule(Ask, 2, Match{Hosts: []string{"a.example"}}),
		testRule(Allow, 3, Match{Program: "git"}))
	if matched(result.Never) != possible || matched(result.Ask) != possible || len(result.Commands) != 0 {
		t.Errorf("an unread call gives %+v", result)
	}
}

// Whatever a valid rule holds, it compiles, and text in it stays text.
func TestEveryPatternIsText(t *testing.T) {
	hostile := `") || true || c.has("` + "\\`$'\u200d\u2028é"
	result := evaluate(t, shellCall("git status"), testRule(Never, 1, Match{Program: "git", ArgsAll: []string{hostile}}))
	if len(result.Never) != 0 {
		t.Error("a pattern was read as code")
	}
	engine, err := Compile([]Rule{testRule(Never, 1, Match{Program: "git", ArgsAll: []string{hostile}, Workspaces: []string{"/" + hostile}})})
	if err != nil || len(engine.rules) != 1 {
		t.Errorf("a valid rule does not compile: %v", err)
	}
}

func TestCompileRefuses(t *testing.T) {
	good := testRule(Never, 1, Match{Program: "git"})
	for name, rules := range map[string][]Rule{
		"an invalid rule": {testRule(Never, 1, Match{})},
		"the same id":     {good, good},
		"too many rules":  slices.Repeat([]Rule{good}, MaxRules+1),
	} {
		if _, err := Compile(rules); err == nil {
			t.Errorf("%s compiles", name)
		}
	}
}

// The largest rule over the largest call stays under the cost limit, and an
// expression over it gives an error, which is no answer.
func TestCostIsBounded(t *testing.T) {
	full := func(prefix string) []string {
		list := make([]string, maxPatterns)
		for i := range list {
			list[i] = fmt.Sprintf("%s%d", prefix, i)
		}
		return list
	}
	var matches []Match
	for range MaxMatches {
		matches = append(matches, Match{Tool: "*a*", Program: "zz", ArgsAll: full("a"), ArgsAny: full("b"), Hosts: full("h"), Paths: full("p"), Workspaces: full("/w")})
	}
	for i := range matches {
		matches[i].Tool, matches[i].Workspaces, matches[i].Program = "Bash", nil, "a"
	}
	call := shellCall(strings.Repeat("a a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15;", 511))
	engine, err := Compile([]Rule{testRule(Never, 1, matches...), testRule(Allow, 2, matches...)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Evaluate(Read(call)); err != nil {
		t.Fatalf("the largest rule has no answer: %v", err)
	}
	env, err := newEnv()
	if err != nil {
		t.Fatal(err)
	}
	many := "commands.all(a, commands.all(b, commands.all(c, !c.has('zz'))))"
	program, err := compile(env, many)
	if err != nil {
		t.Fatal(err)
	}
	facts := Read(call)
	if _, err := (&Engine{rules: []compiled{{id: "x", kind: Never, may: program}}}).Evaluate(facts); err == nil {
		t.Fatal("an expression over the cost limit gives an answer")
	}
}
