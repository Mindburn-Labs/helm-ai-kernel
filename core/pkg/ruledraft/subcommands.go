package ruledraft

import (
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

// subcommands of the programs that agents run most. With them "npm installs"
// becomes a rule about `npm install`: a rule about `npm installs` would be on
// and meet no call.
var subcommands = map[string][]string{
	"git": strings.Fields(`add am apply archive bisect blame branch checkout cherry-pick clean clone commit config describe diff fetch filter-branch gc grep init log ls-files
		merge mv notes pull push rebase reflog remote reset restore revert rm show stash status submodule switch tag worktree`),
	"npm": strings.Fields(`access add audit cache ci config create dedupe deprecate dist-tag exec i init install link login logout ls outdated owner pack ping pkg prefix prune publish
		rebuild restart root run run-script start stop test token uninstall unpublish update version view whoami`),
	"pnpm":      strings.Fields(`add audit build create deploy dlx exec fetch i import init install link list outdated pack prune publish rebuild remove run start store test update why`),
	"yarn":      strings.Fields(`add audit build cache config create dlx exec global info init install link pack plugin publish remove run start test up upgrade version why workspace workspaces`),
	"docker":    strings.Fields(`attach build builder buildx commit compose container context cp create exec image images info inspect kill load login logout logs network pause ps pull push rename restart rm rmi run save start stop swarm system tag top unpause update volume wait`),
	"podman":    strings.Fields(`build commit compose container cp create exec image images inspect kill load login logout logs machine network pod ps pull push restart rm rmi run save start stop system tag volume`),
	"gh":        strings.Fields(`api auth browse cache codespace extension gist issue label org pr project release repo ruleset run search secret ssh-key status variable workflow`),
	"cargo":     strings.Fields(`add bench build check clean clippy doc fetch fix fmt install login new owner package publish remove run search test tree uninstall update yank`),
	"pip":       strings.Fields(`cache check config download freeze install list search show uninstall wheel`),
	"pip3":      strings.Fields(`cache check config download freeze install list search show uninstall wheel`),
	"brew":      strings.Fields(`bundle cask cleanup doctor info install link list outdated pin reinstall search services tap uninstall untap update upgrade`),
	"kubectl":   strings.Fields(`annotate apply attach autoscale config cordon cp create debug delete describe diff drain edit exec explain expose get label logs patch port-forward proxy replace rollout run scale set taint top uncordon wait`),
	"terraform": strings.Fields(`apply console destroy fmt force-unlock get graph import init login output plan providers refresh show state taint test untaint validate workspace`),
	"helm":      strings.Fields(`create dependency get history install lint list package plugin pull push repo rollback search show status template test uninstall upgrade verify`),
}

// takesName are the subcommands that are half a command without the next word:
// "npm run deploy", "gh pr merge".
var takesName = words(`run run-script exec compose pr issue release repo secret workflow stash remote`)

// endsCommand are ordinary words that a command can end with: "docker compose
// up".
var endsCommand = words(`up down run read edit open get show download upload`)

// adverbs say how a command may run and are no part of it.
var adverbs = words(`freely safely quickly automatically directly locally carefully silently daily weekly hourly only anytime today tomorrow`)

// subcommand finds what a word means for a program: as it is, as a form of it,
// or mistyped. sure is false for the last.
func subcommand(program, word string) (name string, sure bool) {
	known := subcommands[program]
	if slices.Contains(known, word) {
		return word, true
	}
	for _, form := range [][2]string{{"ies", "y"}, {"es", ""}, {"s", ""}, {"ing", ""}, {"ing", "e"}, {"ed", ""}, {"ed", "e"}} {
		if stem, ok := strings.CutSuffix(word, form[0]); ok && len(stem) > 1 && slices.Contains(known, stem+form[1]) {
			return stem + form[1], true
		}
	}
	if len(word) < 4 {
		return "", false
	}
	for _, other := range known {
		if len(other) > 3 && oneSlip(word, other) {
			return other, false
		}
	}
	return "", false
}

// oneSlip says that one letter is missing, too many, wrong or in the wrong
// place.
func oneSlip(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	if i == len(a) || a[i+1:] == b[i+1:] {
		return true
	}
	return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}

// command makes a condition of a command. npm and pnpm know one act by three
// names, and a rule about one of them is about all.
func command(program string, args []string) callrules.Match {
	if (program == "npm" || program == "pnpm") && len(args) > 0 {
		if names := []string{"install", "i", "add"}; slices.Contains(names, args[0]) {
			return callrules.Match{Program: program, ArgsAll: slices.Clip(args[1:]), ArgsAny: names}
		}
	}
	return callrules.Match{Program: baseName(program), ArgsAll: slices.Clip(args)}
}
