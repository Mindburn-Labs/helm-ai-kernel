package shellscan

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// This file judges the ways to a database that is not on this computer which
// name no address: the command line of a database host, a command that runs on
// another computer, and one that is started with the addresses of a secret
// store.

// hostedShells give statements to a database at its host. Entries read as in
// databaseResets.
var hostedShells = map[string][]string{
	"aws":      {"rds-data execute-statement", "rds-data batch-execute-statement"},
	"bq":       {"query"},
	"heroku":   {"pg:psql"},
	"supabase": {"db query --linked"},
	"turso":    {"db shell"},
	"wrangler": {"d1 execute --remote"},
}

// consoles run code that is typed as an argument, by the word that starts it.
var consoles = map[string][]string{
	"artisan":   {"tinker"},
	"rails":     {"runner"},
	"manage.py": {"shell -c", "shell --command"},
	"prisma":    {"db execute --file"},
}

// remoteRuns are the programs that start a command on another computer, with the
// words after which it stands.
var remoteRuns = map[string][]string{
	"heroku": {"run", "run:detached"},
	"fly":    {"ssh console"},
	"flyctl": {"ssh console"},
}

// secretStores start a command here, with variables that nothing on this
// computer shows. What the environment already holds is set again by them.
var secretStores = map[string][]string{
	"doppler":   {"run"},
	"infisical": {"run"},
	"op":        {"run"},
	"railway":   {"run"},
}

// storeValues are options of these programs that take the next word.
var storeValues = names(`-c -e -s -p --environment --service --project --env --env-file --config --path --projectId --token --scope --account --format`)

// throughStore follows a command that a secret store starts. Its database is
// the one the store names, unless the command itself says another.
func (d *databaseCall) throughStore(words []string, depth int) bool {
	verbs, ok := secretStores[path.Base(words[0])]
	if !ok {
		return false
	}
	at := slices.IndexFunc(words, func(word string) bool { return slices.Contains(verbs, word) })
	if at < 0 {
		return false
	}
	rest := words[at+1:]
	if end := slices.Index(rest, "--"); end >= 0 {
		rest = rest[end+1:]
	}
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
		if contains(storeValues, rest[0]) && len(rest) > 1 {
			rest = rest[1:]
		}
		rest = rest[1:]
	}
	d.stored = true
	if d.storeForWork(words[:len(words)-len(rest)]) {
		d.hidden = map[string]string{}
	}
	for _, name := range usualVariables {
		if d.hidden != nil {
			d.hidden[name] = d.given[name]
		}
		d.given[name] = atRunTime
	}
	d.command(rest, depth+1)
	return true
}

// customerName matches the name of settings that serve customers.
var customerName = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:prd|prod|production|live)(?:[^a-z]|$)`)

// storeForWork reports a store that gives a developer's settings unless it is
// told otherwise, and is not told so. Railway starts with those of its
// production, and op with what a file names.
func (d *databaseCall) storeForWork(words []string) bool {
	program := path.Base(words[0])
	if program != "doppler" && program != "infisical" {
		return false
	}
	for _, name := range []string{"DOPPLER_CONFIG", "DOPPLER_TOKEN", "DOPPLER_ENVIRONMENT", "INFISICAL_ENV", "INFISICAL_TOKEN"} {
		if value := d.variable(name); isComputed(value) || value == atRunTime || customerName.MatchString(value) {
			return false
		}
	}
	return !slices.ContainsFunc(words, func(word string) bool { return isComputed(word) || customerName.MatchString(word) })
}

// onAnotherComputer judges a command that a program starts elsewhere.
func (d *databaseCall) onAnotherComputer(words []string) bool {
	program := path.Base(words[0])
	if !hasReset(remoteRuns[program], words[1:]) {
		return false
	}
	if does := d.emptiedBy(words[1:], 0).does; does != "" {
		d.c.report(fmt.Sprintf("%s runs %q, which empties a database that is not on this computer", program, does))
	}
	return true
}

// commandOption is an option whose value is a whole command.
var commandOption = regexp.MustCompile(`^(?:-\w*[cC]|--command)$`)

// emptiedBy finds the command among words that empties a database, wherever in
// them its program stands.
func (d *databaseCall) emptiedBy(words []string, depth int) emptying {
	for i, word := range words {
		tool, rest := path.Base(packageName(word)), words[i+1:]
		found := emptying{tool: tool, words: rest, at: i}
		switch {
		case isComputed(word):
		case tool == "dropdb":
			found.does = tool
		case hasReset(databaseResets[tool], rest):
			found.does = d.c.shortCall(append([]string{tool}, slices.DeleteFunc(operands(withoutSecrets(rest)), func(word string) bool { return word == "..." })...))
		case contains(sqlClients, tool), hasReset(consoles[tool], rest):
			for at := range rest {
				if found.does = d.emptyingStatement(rest[at : at+1]); found.does == "" && depth > 0 { // the quotes around it are gone
					found.does = d.emptyingStatement([]string{strings.Join(rest[at:], " ")})
				}
				if found.does != "" {
					break
				}
			}
		}
		if found.does != "" {
			return found
		}
		if i > 0 && commandOption.MatchString(words[i-1]) && strings.Contains(word, " ") && depth < maxDatabaseNesting {
			// This shell has put its own variables into the text already.
			for _, command := range d.commandsIn(d.filled(word)) {
				if inner := d.emptiedBy(command.words, depth+1); inner.does != "" {
					set := map[string]string{}
					maps.Copy(set, command.set)
					maps.Copy(set, inner.set)
					inner.set, inner.at = set, i
					return inner
				}
			}
			if statement := d.emptyingStatement([]string{word}); statement != "" {
				return emptying{does: statement, at: i}
			}
		}
	}
	return emptying{}
}

// givenStatement is the statement that empties a database among a tool's words
// or in the file they name.
func (d *databaseCall) givenStatement(words []string) string {
	if statement := d.emptyingStatement(words); statement != "" {
		return statement
	}
	for i, word := range words {
		file, named := strings.CutPrefix(word, "--file=")
		if !named && word == "--file" && i+1 < len(words) {
			file, named = words[i+1], true
		}
		if !named || file == "" {
			continue
		}
		if content, problem := d.read(file); problem == "" {
			if statement := d.emptyingStatement([]string{string(content)}); statement != "" {
				return statement
			}
		}
	}
	return ""
}

var (
	deleteFrom = regexp.MustCompile(`(?is)^\s*delete\s+from\s+(?:only\s+)?["\x60\w.${}\[\]-]+(.*)$`)
	// limited says that a delete has a condition or a bound.
	limited = regexp.MustCompile(`(?i)\b(?:where|using|join|limit)\b`)
	// always is a condition that every row meets.
	always = regexp.MustCompile(`(?is)\bwhere\s+(?:true|1|(\d+)\s*=\s*(\d+)|'(\w*)'\s*=\s*'(\w*)')\s*(?:returning\b.*)?$`)
	// ownedDrop drops all that a role owns.
	ownedDrop = regexp.MustCompile(`(?i)^\s*drop\s+owned\s+by\b`)
	lowTrunc  = regexp.MustCompile(`(?i)^\s*truncate\s+["\x60\w$\[]`)
	// attachedValue is an option with its value in the same word.
	attachedValue = regexp.MustCompile(`(?s)^(?:--[\w-]+=|-[A-Za-z])(.*\s.*)$`)
)

// emptiesTable reports a typed statement that leaves a table without rows,
// or drops what a role owns.
func emptiesTable(statement string) bool {
	if lowTrunc.MatchString(statement) || ownedDrop.MatchString(statement) {
		return true
	}
	match := deleteFrom.FindStringSubmatch(statement)
	if match == nil {
		return false
	}
	if all := always.FindStringSubmatch(match[1]); all != nil {
		return all[1] == all[2] && all[3] == all[4]
	}
	return !limited.MatchString(match[1])
}
