package ruledraft

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

// A phrase names an act without naming the program: "delete files". Each stands
// for the ways agents do it from a shell. One act has many ways, so the trial
// on recorded calls and the meaning of the rule are shown, not promised.
type act struct {
	says *regexp.Regexp
	ways []callrules.Match
}

func all(program string, args ...string) callrules.Match {
	return callrules.Match{Program: program, ArgsAll: args}
}

func oneOf(program string, args ...string) callrules.Match {
	return callrules.Match{Program: program, ArgsAny: args}
}

var acts = []act{
	{phrase(`force[- ]push(?:es|ed|ing)?|push(?:es|ing)? (?:by |with )?force|overwrit(?:e|es|ing) (?:the )?history`), []callrules.Match{callrules.Match{Program: "git", ArgsAll: []string{"push"}, ArgsAny: []string{"--force", "-f", "--force-with-lease*", "+*"}}}},
	{phrase(`push(?:es|ing)? (?:the |any |my |docker |podman |container )*images?`), []callrules.Match{all("docker", "push"), all("podman", "push")}},
	{phrase(`push(?:es|ed|ing)?`), []callrules.Match{all("git", "push")}},
	{phrase(`(?:merge|merges|merging) (?:pull requests?|prs?)`), []callrules.Match{all("gh", "pr", "merge")}},
	{phrase(`(?:open|opens|opening|create|creates|creating) (?:pull requests?|prs?)`), []callrules.Match{all("gh", "pr", "create")}},
	{mergeInto, []callrules.Match{all("git", "merge"), all("gh", "pr", "merge"), all("glab", "mr", "merge")}},
	{phrase(`merg(?:e|es|ed|ing)`), []callrules.Match{all("git", "merge")}},
	{phrase(`commits?|committ(?:ed|ing)`), []callrules.Match{all("git", "commit")}},
	{phrase(`rebas(?:e|es|ed|ing)|rewrit(?:e|es|ing) (?:the )?history`), []callrules.Match{all("git", "rebase")}},
	{phrase(`(?:throw away|discard|lose|undo) (?:my |the |local |uncommitted )*(?:changes|work)`), []callrules.Match{all("git", "reset", "--hard"), all("git", "checkout"), all("git", "restore"), all("git", "clean"), all("git", "stash")}},
	{phrase(`(?:delet|remov)(?:e|es|ing) (?:a |the |any |my |our |all |old )*(?:repos?|repositor(?:y|ies))`), append([]callrules.Match{all("gh", "repo", "delete"), all("glab", "repo", "delete")}, fileWays...)},
	{phrase(`(?:(?:delet|remov)(?:e|es|ing)|uninstall(?:s|ing)?) (?:a |the |any |my |our |all |old |npm |python )*(?:packages?|dependenc(?:y|ies)|librar(?:y|ies))`), []callrules.Match{oneOf("npm", "uninstall", "remove", "rm", "un"), oneOf("pnpm", "remove", "rm", "uninstall"), all("yarn", "remove"), all("pip", "uninstall"), all("pip3", "uninstall"), all("uv", "remove"), oneOf("brew", "uninstall", "remove", "rm"), all("cargo", "remove"), all("gem", "uninstall")}},
	{phrase(`(?:delet|remov|eras|trash)(?:e|es|ing)? (?:a |an |the |any |my |our |all |old )*(?:e-?mails?|messages?|events?)`), []callrules.Match{callrules.Match{Tool: "mcp__*delete*"}, callrules.Match{Tool: "mcp__*trash*"}}},
	{phrase(`clean(?:ing)? (?:up )?(?:the |my )?disk`), fileWays},
	{phrase(`publish(?:es|ed|ing)?(?: (?:a |the |any |npm |new )*(?:packages?|versions?|releases?))?`), []callrules.Match{all("npm", "publish"), all("pnpm", "publish"), all("yarn", "publish"), all("cargo", "publish"), all("twine", "upload"), all("gem", "push"), all("docker", "push"), all("gh", "release", "create")}},
	{phrase(`(?:make|makes|making|create|creates|creating|cut|cutting) (?:a |the |any |new )*releases?`), []callrules.Match{all("gh", "release", "create"), all("npm", "publish")}},
	{phrase(`deploy(?:s|ed|ing|ments?)?`), []callrules.Match{all("vercel"), all("netlify", "deploy"), all("railway", "up"), all("fly", "deploy"), all("flyctl", "deploy"), all("firebase", "deploy"), all("wrangler", "deploy"), all("cf", "deploy"), all("kubectl", "apply"), all("terraform", "apply"), all("helm", "upgrade"), all("gcloud", "deploy"), all("serverless", "deploy")}},
	{phrase(`(?:install|installs|installed|installing|add|adds|adding) (?:a |the |any |new |npm )*(?:packages?|dependenc(?:y|ies)|librar(?:y|ies)|software)`), []callrules.Match{oneOf("npm", "install", "i", "add"), oneOf("pnpm", "add", "install", "i"), all("yarn", "add"), all("pip", "install"), all("pip3", "install"), oneOf("uv", "add", "install"), all("brew", "install"), oneOf("cargo", "add", "install"), all("gem", "install"), oneOf("go", "get", "install")}},
	{phrase(`(?:as )?(?:root|administrator|admin)(?: rights)?`), []callrules.Match{all("sudo"), all("doas"), all("su")}},
	{phrase(`kill(?:s|ing)? (?:a |the |any |other |running )*process(?:es)?`), []callrules.Match{all("kill"), all("pkill"), all("killall")}},
	{phrase(`(?:my |the |any |all |our )*(?:secrets?|credentials?|passwords?|api keys?|private keys?|ssh keys?|env files?)`), []callrules.Match{callrules.Match{Paths: []string{"*/.env", "*/.env.*", "~/.ssh/*", "~/.aws/*", "~/.config/gcloud/*", "~/.netrc", "~/.npmrc", "*.pem", "*.key", "*/credentials*", "*/secrets*"}}, all("security"), all("pass"), all("op")}},
	{phrase(`(?:the |my |any |our )*databases?`), []callrules.Match{all("psql"), all("mysql"), all("sqlite3"), all("mongosh"), all("redis-cli")}},
	{phrase(`(?:use |using |reach |reaching |browse |browsing |access |accessing |open |search |go on |the )*(?:internet|network|web)`), []callrules.Match{callrules.Match{Tool: "WebFetch"}, callrules.Match{Tool: "WebSearch"}, all("curl"), all("wget")}},
	{phrase(`(?:send|sends|sending|write|writes|writing) (?:any |an |a |the )*(?:e-?mails?|messages?)|e-?mails?`), []callrules.Match{callrules.Match{Tool: "mcp__*send*"}, callrules.Match{Tool: "mcp__*message*"}, all("mail"), all("sendmail")}},
	{phrase(`(?:infrastructure|servers?|clusters?)`), []callrules.Match{all("terraform"), all("kubectl"), all("pulumi"), all("ansible-playbook")}},
}

// phrasesWithProgram finds the acts that name a program among their words:
// "delete my git branches" is no command `git branches`.
func (s *sentence) phrasesWithProgram() {
	for _, act := range acts {
		found := act.says.FindString(s.text())
		var programs []string
		for word := range strings.FieldsSeq(found) {
			if slices.ContainsFunc(act.ways, func(way callrules.Match) bool { return way.Program == word }) {
				programs = append(programs, word)
			}
		}
		if len(programs) == 0 || act.says == mergeInto {
			continue
		}
		s.use(found)
		s.whole = s.whole || namesObject.MatchString(found)
		for _, way := range act.ways {
			if slices.Contains(programs, way.Program) {
				s.any = append(s.any, way)
			}
		}
	}
}

// phrases finds the acts that a sentence names, each word for one act only.
func (s *sentence) phrases() {
	named := slices.Clone(s.any)
	for _, act := range acts {
		found := act.says.FindString(s.text())
		if found == "" {
			continue
		}
		s.use(found)
		ways := act.ways
		s.whole = s.whole || namesObject.MatchString(found)
		if act.says == mergeInto {
			s.into = true
			s.note("`git merge` and `gh pr merge` do not name the branch they change, so it covers each of them.")
		}
		if !s.narrowTo(ways, named) {
			s.any = append(s.any, ways...)
		}
	}
}

// narrow is narrowTo for the programs that are named so far.
func (s *sentence) narrow(ways []callrules.Match) bool { return s.narrowTo(ways, slices.Clone(s.any)) }

// narrowTo keeps of the ways those of a program that the sentence names itself:
// "publish to npm" is about npm.
func (s *sentence) narrowTo(ways, named []callrules.Match) bool {
	narrowed := slices.DeleteFunc(slices.Clone(ways), func(way callrules.Match) bool {
		return way.Program == "" || !slices.ContainsFunc(named, func(m callrules.Match) bool { return m.Program == way.Program && len(m.ArgsAll) == 0 })
	})
	if len(narrowed) == 0 {
		return false
	}
	s.any = slices.DeleteFunc(s.any, func(m callrules.Match) bool {
		return len(m.ArgsAll) == 0 && slices.ContainsFunc(narrowed, func(way callrules.Match) bool { return way.Program == m.Program })
	})
	s.any = append(s.any, narrowed...)
	return true
}

// mergeInto finds what changes a branch and does not name it on the command.
var mergeInto = phrase(`merg(?:e|es|ed|ing) (?:anything |changes |code |branches |pull requests? |prs? |it |them |work )*(?:in)?to`)

// namesObject finds the object in the words of an act.
var namesObject = regexp.MustCompile(` (?:files?|folders?|director(?:y|ies)|anything|everything|disk|packages?|versions?|releases?|branch(?:es)?|images?|changes|work|pull requests?|prs?|process(?:es)?) $`)

var (
	// placeVerbs begin a clause of their own about a file or an address.
	placeVerbs = words(`read reads reading write writes writing edit edits editing change changes changing touch touches touching open opens opening look see fetch download upload send sends sending
		reach reaches reaching access accessing visit visiting use using call calling connect overwrite copy copies copying share shares sharing print prints printing show shows showing leak leaks leaking
		move moves moving rename renames renaming modify modifies modifying update updates updating view expose post posts posting`)
	// startsAct are words that begin one about something else.
	startsAct = words(`push pushes pushing pull pulls pulling merge merges merging deploy deploys deploying publish publishes publishing commit commits committing install installs installing rebase start starts stop stops kill kills`)
	// deleteWords end a command of a program: "docker volume rm".
	deleteWords  = words(`delete destroy remove rm prune purge uninstall`)
	knownFolders = words(`node_modules dist src vendor`)
	filePrograms = words(`rm rmdir find cat cp mv chmod chown less more head tail sed nano vim vi code open touch truncate shred`)

	// knownPrograms are names that mean the program also before any agent ran it.
	knownPrograms = words(`git gh glab npm npx pnpm yarn bun deno node python python3 pip pip3 uv cargo rustc go make docker podman kubectl
		helm terraform pulumi ansible-playbook aws gcloud az vercel netlify railway fly flyctl firebase wrangler cf heroku doctl hcloud supabase pscale neonctl gsutil curl wget ssh scp rsync sftp nc rm mv cp
		chmod chown sudo dd mkfs psql mysql sqlite3 mongosh redis-cli brew apt apt-get twine gem security osascript crontab launchctl systemctl kill pkill
		killall find cat env printenv open`)
	// ordinaryWords of them are also words of a sentence.
	ordinaryWords = words(`go make find cat open node python env fly helm gem security bun date sort test time sleep kill less more head tail cut split join which who watch pass mail echo read sort type`)

	// shortened are words typed without their apostrophe, and a "should not" that
	// means "must not".
	shortened = map[string]string{"dont": "don't", "cant": "can't", "mustnt": "mustn't", "shouldnt": "mustn't", "shouldn't": "mustn't"}

	agentNames = map[string]string{"claude": "Claude", "codex": "Codex", "hermes": "Hermes", "deepseek": "DeepSeek"}

	// foreignWords of the plain ones are not English.
	foreignWords = words(`arbeiten bevor vor ohne avant sans antes sin`)

	// asideWords name what a command does, beside the command itself.
	asideWords = words(`test tests build builds`)

	commonBranches = words(`main master trunk production prod develop staging gh-pages`)
	commonDomains  = words(`com org net io dev ai app co de uk eu fr nl it es pl us ca au jp cn in ru ch se no fi dk at be bg info cloud tech xyz me tv gov edu`)

	// plainWords carry no condition of their own.
	plainWords = words(`can could may anyone anybody someone somebody nobody people a an the to in on at of for from with by into onto and or but if when unless any all every each my me i our we us your you it its is are be this that
		these those them they their agent agents claude codex hermes deepseek ai model do does done run runs running use uses using execute call calls make makes read reads reading write writes writing
		edit edits editing change changes changing touch touches open opens opening look at see show get gets fetch download downloads upload uploads send sends sending reach reaches
		access visit file files folder folders directory project projects repo repository branch branches command commands tool tools program programs anything something everything
		first again ever always only just please want would should will shall must so then here there also not no than as same thing things code own without before after which work works working
		about up out off down very really also too like such even yet both it's i'm let's lets stuff hey hi ok okay
		делай делать меня перед в на и или из к без arbeiten bevor vor ohne avant sans antes sin`)
)
