package shellscan

import (
	"slices"
	"strings"
)

// This file decides the delete commands of cloud, storage and cluster
// command lines. As in hosted_deletes.go, an option missing from a table never
// hides a delete: of the readings of a command line, the one that deletes is
// chosen.

// deleteTool says how one program names its deletes.
type deleteTool struct {
	// spec lists the options that take a value, so that a value is not read as
	// a command word, and the switches that keep the program from deleting.
	spec cliSpec
	// depth is how many leading command words can hold the delete.
	depth int
	// deletes reports that word, after the command words before it, deletes.
	deletes func(before []string, word string, line commandLine) bool
	// rest lists the command words after which the line is another command.
	rest string
}

func toolSpec(short map[byte]string, value, switches string) cliSpec {
	if short == nil {
		short = map[byte]string{}
	}
	return cliSpec{short: short, value: names(value), optional: names(switches), equals: true, pflag: true}
}

// verbs matches any of the listed words.
func verbs(list string) func([]string, string, commandLine) bool {
	set := names(list)
	return func(_ []string, word string, _ commandLine) bool {
		_, ok := set[word]
		return ok
	}
}

// verbsOrSwitched matches the listed words, and command when one of the listed
// switches is on.
func verbsOrSwitched(list, command, switches string) func([]string, string, commandLine) bool {
	plain := verbs(list)
	return func(before []string, word string, line commandLine) bool {
		if plain(before, word, line) {
			return true
		}
		return word == command && slices.ContainsFunc(strings.Fields(switches), line.switchedOn)
	}
}

var deleteTools = func() map[string]deleteTool {
	helm := deleteTool{
		spec: toolSpec(map[byte]string{'n': "namespace", 'h': "help"},
			"namespace kube-context kubeconfig kube-apiserver kube-token kube-as-user kube-as-group burst-limit qps registry-config repository-cache repository-config timeout cascade description",
			"help dry-run debug"),
		depth:   1,
		deletes: verbs("uninstall delete del un"),
	}
	rclone := deleteTool{
		spec: toolSpec(map[byte]string{'h': "help", 'n': "dry-run", 'v': "verbose"},
			"config transfers checkers bwlimit exclude include filter log-file log-level min-age max-age",
			"help dry-run verbose interactive"),
		depth:   1,
		deletes: verbs("purge delete deletefile rmdir rmdirs cleanup dedupe sync bisync"),
	}
	s3cmd := deleteTool{
		spec: toolSpec(map[byte]string{'h': "help", 'n': "dry-run", 'r': "recursive", 'f': "force", 'c': "config", 'v': "verbose"},
			"config access_key secret_key host host-bucket region exclude include",
			"help dry-run recursive force verbose delete-removed delete-after"),
		depth:   1,
		deletes: verbsOrSwitched("rb del rm", "sync", "delete-removed delete-after"),
	}
	mc := deleteTool{
		spec: toolSpec(map[byte]string{'h': "help", 'r': "recursive", 'C': "config-dir", 'q': "quiet"},
			"config-dir older-than newer-than exclude",
			"help dry-run recursive force quiet json remove dangerous insecure"),
		depth:   1,
		deletes: verbsOrSwitched("rb rm", "mirror", "remove"),
	}
	gsutil := deleteTool{
		spec: toolSpec(map[byte]string{'m': "parallel", 'q': "quiet", 'D': "debug", 'o': "option", 'h': "header", 'u': "project", 'd': "delete-unmatched", 'r': "recursive"},
			"option header project",
			"help parallel quiet debug delete-unmatched recursive"),
		depth:   1,
		deletes: verbsOrSwitched("rm rb", "rsync", "delete-unmatched"),
	}
	gcloud := deleteTool{
		spec: toolSpec(nil,
			"project account configuration format filter verbosity billing-project impersonate-service-account zone region location cluster",
			"help quiet recursive delete-unmatched-destination-objects"),
		depth: 6,
		deletes: func(before []string, word string, line commandLine) bool {
			switch word {
			case "delete":
				return true
			case "rm":
				return slices.Contains(before, "storage")
			case "rsync":
				return slices.Contains(before, "storage") && line.switchedOn("delete-unmatched-destination-objects")
			}
			return false
		},
	}
	az := deleteTool{
		spec: toolSpec(map[byte]string{'g': "resource-group", 'n': "name", 'o': "output", 'h': "help"},
			"resource-group name output subscription query account-name container-name vault-name",
			"help yes no-wait debug verbose"),
		depth:   6,
		deletes: verbs("delete delete-batch purge"),
	}
	heroku := deleteTool{
		spec:  toolSpec(map[byte]string{'a': "app", 'r': "remote", 'h': "help"}, "app remote confirm team", "help"),
		depth: 1,
		// heroku names a command "topic:action".
		deletes: func(_ []string, word string, _ commandLine) bool {
			action := word[strings.LastIndexByte(word, ':')+1:]
			return verbs("delete destroy reset purge flush flushall")(nil, action, commandLine{})
		},
	}
	railway := deleteTool{
		spec:    toolSpec(map[byte]string{'e': "environment", 's': "service", 'p': "project", 'h': "help"}, "environment service project", "help yes json"),
		depth:   3,
		deletes: verbs("delete destroy down remove rm"),
		rest:    "run shell ssh",
	}
	fly := deleteTool{
		spec: toolSpec(map[byte]string{'a': "app", 'c': "config", 't': "access-token", 'o': "org", 'h': "help", 'y': "yes"},
			"app config access-token org region", "help yes force json verbose"),
		depth:   3,
		deletes: verbs("destroy delete remove rm"),
		rest:    "ssh console",
	}
	doctl := deleteTool{
		spec: toolSpec(map[byte]string{'t': "access-token", 'o': "output", 'u': "api-url", 'c': "config", 'h': "help", 'f': "force", 'v': "verbose"},
			"access-token output api-url config context format", "help force verbose trace no-header"),
		depth: 4,
		// doctl's delete commands answer to "rm" and "d" as well.
		deletes: func(_ []string, word string, _ commandLine) bool {
			return strings.HasPrefix(word, "delete") || verbs("rm d ds destroy replace-node")(nil, word, commandLine{})
		},
	}
	eksctl := deleteTool{spec: toolSpec(map[byte]string{'r': "region", 'p': "profile", 'h': "help", 'n': "name"}, "region profile name cluster", "help"), depth: 2, deletes: verbs("delete")}
	pulumi := deleteTool{
		spec:  toolSpec(map[byte]string{'s': "stack", 'C': "cwd", 'h': "help", 'y': "yes"}, "stack cwd color", "help yes non-interactive preview-only"),
		depth: 2,
		deletes: func(before []string, word string, _ commandLine) bool {
			return word == "destroy" || word == "down" || word == "rm" && slices.Contains(before, "stack")
		},
	}
	return map[string]deleteTool{
		"helm": helm, "rclone": rclone, "s3cmd": s3cmd, "mc": mc, "mcli": mc,
		"gsutil": gsutil, "gcloud": gcloud, "az": az, "heroku": heroku,
		"railway": railway, "fly": fly, "flyctl": fly, "doctl": doctl,
		"eksctl": eksctl, "pulumi": pulumi, "helm3": helm,
		"s5cmd": {spec: toolSpec(map[byte]string{'h': "help"}, "endpoint-url profile", "help dry-run"), depth: 1, deletes: verbs("rm rb")},
		"bq":    {spec: toolSpec(map[byte]string{'h': "help", 'r': "recursive", 'f': "force", 'd': "dataset", 't': "table"}, "project_id location", "help dry_run recursive force dataset table"), depth: 1, deletes: verbs("rm")},
	}
}()

// readVerbs are command words after which a computed word names a resource,
// not the thing to do.
var readVerbs = names("list describe get show create update set ls cat cp logs read ssh deploy status info")

// matchDeleteTool decides the command of a program in deleteTools that deletes.
func (c *collector) matchDeleteTool(name string, tool deleteTool, args []wordTok) {
	line := readCommandLine(tool.spec, commandTokens(args))
	if line.switchedOn("preview-only") && !line.unresolved {
		return
	}
	words := line.operands
	if tool.depth == 1 {
		// Of the words that may be the subcommand, one that deletes is chosen.
		words = []string{line.command(func(word string) bool { return tool.deletes(nil, word, line) })}
	}
	for index, word := range words[:min(len(words), tool.depth)] {
		if isComputed(word) {
			reading := slices.ContainsFunc(words[:index], func(before string) bool { _, ok := readVerbs[before]; return ok })
			if index <= 2 && !reading {
				c.decide(name + " with a dynamic subcommand (fail-closed)")
				return
			}
			continue
		}
		if slices.Contains(strings.Fields(tool.rest), word) {
			return
		}
		if tool.deletes(words[:index], word, line) {
			if !line.inert() {
				c.destroy(name + " " + strings.Join(words[:index+1], " "))
			}
			return
		}
	}
}
