package shellscan

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// This file decides the calls that empty or drop a database: a migration tool
// told to reset it, a client given such a statement, and a test run or script
// whose own code does it. What matters is whose database it is. One on this
// computer is there to be emptied and passes without a word. One elsewhere is
// refused, with its address and the place in the code. The address is looked up
// where the program will find it: on the command line, in the environment, then
// in the env files of the project.

// databaseResets lists, for each tool, the words that empty or drop a database.
// Words of one entry stand in that order, options anywhere after them.
var databaseResets = map[string][]string{
	"prisma":        {"migrate reset", "db push --force-reset", "db push --accept-data-loss"},
	"drizzle-kit":   {"push --force", "drop"},
	"artisan":       {"migrate:fresh", "migrate:refresh", "migrate:reset", "db:wipe"},
	"rails":         railsResets,
	"rake":          railsResets,
	"manage.py":     {"flush", "reset_db"},
	"django-admin":  {"flush", "reset_db"},
	"supabase":      {"db reset --db-url"},
	"atlas":         {"schema clean"},
	"dotnet":        {"ef database drop"},
	"flask":         {"db downgrade base"},
	"mikro-orm":     {"schema:drop", "schema:fresh", "migration:fresh"},
	"payload":       {"migrate:fresh", "migrate:reset"},
	"mysqladmin":    {"drop"},
	"pg_restore":    {"--clean -d", "--clean --dbname", "-c -d", "-c --dbname"},
	"mongorestore":  {"--drop"},
	"typeorm":       {"schema:drop"},
	"sequelize":     {"db:drop", "db:migrate:undo:all"},
	"sequelize-cli": {"db:drop", "db:migrate:undo:all"},
	"knex":          {"migrate:rollback --all"},
	"alembic":       {"downgrade base"},
	"dbmate":        {"drop"},
	"goose":         {"reset"},
	"migrate":       {"drop"},
	"sqlx":          {"database drop", "database reset"},
	"diesel":        {"database drop", "database reset"},
	"flyway":        {"clean"},
	"liquibase":     {"drop-all", "dropAll"},
	"mix":           {"ecto.drop", "ecto.reset"},
	"redis-cli":     {"flushall", "flushdb"},
	"valkey-cli":    {"flushall", "flushdb"},
}

var railsResets = []string{"db:drop", "db:drop:all", "db:reset", "db:purge", "db:purge:all", "db:truncate_all", "db:schema:load", "db:migrate:reset", "db:setup", "db:seed:replant"}

// hostedResets are deletes at a database host, which are never on this computer.
var hostedResets = map[string][]string{
	"heroku":   {"pg:reset"},
	"turso":    {"db destroy"},
	"pscale":   {"database delete", "branch delete"},
	"neon":     {"projects delete", "branches delete", "branches reset", "databases delete"},
	"neonctl":  {"projects delete", "branches delete", "branches reset", "databases delete"},
	"wrangler": {"d1 delete"},
	"railway":  {"volume delete"},
	"firebase": {"firestore:delete --all-collections", "firestore:delete --recursive", "firestore:delete -r", "database:remove"},
	"supabase": {"db reset --linked", "projects delete", "branches delete"},
}

// defaultsHere are the clients that connect to this computer when they are
// given no address, whatever the project's own settings say.
var defaultsHere = names("redis-cli valkey-cli mongosh mongo mongorestore mysql mysqladmin mariadb clickhouse clickhouse-client cockroach cqlsh pg_restore")

// databaseLaunchers start the command that follows them.
var databaseLaunchers = names(`npx pnpx bunx pnpm yarn npm bun bundle uv poetry pipenv pdm rye hatch dotenv dotenvx env-cmd cross-env
	php python python3 python2 ruby node exec run dlx x -- sudo env time nice`)

// environmentSetters take variables before the command they start.
var environmentSetters = names("env cross-env dotenv dotenvx env-cmd")

var scriptManagers = names("npm pnpm yarn bun composer make gmake")

// sqlClients take statements.
var sqlClients = names("psql mysql mariadb mongosh mongo clickhouse clickhouse-client cockroach cqlsh redis-cli valkey-cli sqlcmd pgcli mycli usql")

// testPrograms run the tests of the project when they are given no file.
var testPrograms = names("jest vitest mocha ava tap jasmine playwright cypress pytest tox nox rspec minitest phpunit pest nyc c8")

// emptied finds the code that empties or drops tables, whatever its language:
// SQL in capitals or with its object named, and the calls of the usual
// libraries. A delete with a condition is ordinary work, see emptiesAt.
var emptied = regexp.MustCompile(`\bTRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?["\x60\w$\[]` +
	`|(?i:\btruncate\s+table\s)` +
	`|(?i:\bdrop\s+(?:table|database|schema)\s+(?:if\s+exists\s+)?["\x60\w$\[])` +
	`|(?i:\bdelete\s+from\s+["\x60]?[\w.${}\[\]]+["\x60]?\s*(?:;|["'\x60)]|\n|$))` +
	`|\.deleteMany\(\s*(?:\{\s*\})?\s*\)` +
	`|\bsync\(\s*\{[^}]*\bforce\s*:\s*true` +
	`|\)\.truncate\(\s*\)|::truncate\(\s*\)|\)->truncate\(\s*\)|\b[A-Z]\w*\.(?:delete_all|destroy_all)\b` +
	`|\b(?:drop_all|drop_database|dropDatabase|dropSchema|flushall|flushAll|flushdb|flushDb)\s*\(` +
	`|\bawait\s+(?:db|tx)\.delete\(\s*\w+\s*\)\s*;` +
	`|\bDatabaseCleaner\b|\bRefreshDatabase\b|\bDatabaseMigrations\b` +
	`|\bmigrate[ "',]+reset\b|--force-reset\b|\bmigrate:fresh\b`)

// flushes says that what empties is a cache server and no SQL database.
var flushes = regexp.MustCompile(`(?i)^\W*flush`)

// condition is what makes a delete ordinary, on the same line or the next.
var condition = regexp.MustCompile(`^["'\x60+\s\\)]*(?i:where|using|join)\b`)

// emptyingWords are in every text that emptied matches. Looking for them first
// is many times faster.
var emptyingWords = strings.Fields("truncate drop delete force flush databasecleaner refreshdatabase databasemigrations destroy_all migrate")

// emptiesAt is where text first empties a table, or -1.
func emptiesAt(text []byte) int {
	if !containsAny(bytes.ToLower(text), emptyingWords...) {
		return -1
	}
	for _, span := range emptied.FindAllIndex(text, 200) {
		if !condition.Match(text[span[1]:min(len(text), span[1]+200)]) {
			return span[0]
		}
	}
	return -1
}

// databaseURL finds an address of a database written out.
var databaseURL = regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql2?|mariadb|mongodb|redis|rediss|cockroachdb|sqlserver|mssql)(?:\+\w+)?://(?:@(?:tcp[46]?|unix)\([^\s"'\x60<>()]*\)|[^\s"'\x60<>)])+`)

// hostVariable matches the variables that hold the name of a database server.
var hostVariable = regexp.MustCompile(`^(?:PGHOST|(?:\w+_)?(?:DB|DATABASE|POSTGRES|POSTGRESQL|MYSQL|MARIADB|MONGO|MONGODB|REDIS)_?HOST(?:NAME)?)$`)

// usualVariables are asked first when no code says which variable it reads.
var usualVariables = []string{"DATABASE_URL", "DIRECT_URL", "DB_URL", "POSTGRES_URL", "POSTGRES_PRISMA_URL", "PGHOST", "DB_HOST", "MYSQL_URL", "MONGODB_URI", "MONGO_URL", "REDIS_URL"}

// atRunTime stands for an address that is put together when the call runs.
const atRunTime = "an address computed at run time"

const (
	maxDatabaseFiles   = 400     // of code read for one call
	maxDatabaseBytes   = 8 << 20 // of them in all
	maxDatabaseEntries = 4000    // folder entries looked at for tests
	maxDatabaseNesting = 6       // package scripts that call one another
)

// databaseFile is what a file of code says of databases.
type databaseFile struct {
	found   string   // the line that empties one, or ""
	flushes bool     // it is a cache server
	names   []string // variables that may hold an address
	hosts   []string // of addresses written out
	envs    []string // env files it names
	loads   []string // other files of the project
}

// databaseLook is kept for all the commands of one call.
type databaseLook struct {
	environ map[string]string // of the agent, see WithDatabases
	files   map[string]*databaseFile
	bytes   int
	// neighbours are the services of the compose files, by the folder of a call.
	neighbours map[string]map[string]bool
}

// databaseCall is what one command is seen to do to a database.
type databaseCall struct {
	c       *collector
	dir     string            // where the project's code runs, or "" when that is not known
	given   map[string]string // variables set on the command line, innermost last
	files   []string          // env files named on the command line or in the code
	tests   bool              // it runs tests
	names   map[string]bool   // variables the code that was read mentions
	hosts   []string          // addresses written beside the first place that empties tables
	found   string            // the first place that empties tables
	flushes bool
	left    int
	called  []wordTok         // the command of the call
	leads   string            // the variable that leads to another computer
	hidden  map[string]string // what the variables were before a secret store took them; nil when it is asked for the live ones
	stored  bool              // a secret store sets the variables when the call runs
	// contained is set for a command in a container: it sees its own variables.
	contained bool
}

// matchDatabases judges the command args for what it does to a database. A
// script that is known passes on its text, but not with whichever database it is
// given: its address comes from outside of it.
func (c *collector) matchDatabases(args []wordTok) {
	if len(args) == 0 || c.fromStrings {
		return
	}
	d := c.databaseCall()
	d.called = args
	d.command(databaseWords(args), 0)
}

// typedAgain writes a command out for a shell. A pattern stays a pattern.
func typedAgain(args []wordTok) string {
	words := make([]string, len(args))
	for i, tok := range args {
		quoted, err := syntax.Quote(tok.text, syntax.LangBash)
		if tok.glob {
			quoted = tok.text
		}
		if err != nil || tok.dynamic || credentials.MatchString(tok.text) || tok.glob && strings.ContainsAny(tok.text, " '\"`$;&|<>()\\") {
			return ""
		}
		words[i] = quoted
	}
	return strings.Join(words, " ")
}

func (c *collector) databaseCall() *databaseCall {
	d := &databaseCall{c: c, dir: c.cwd, given: map[string]string{}, names: map[string]bool{}, left: maxDatabaseEntries}
	if c.cwdUnknown || c.remote {
		d.dir = ""
	}
	for name, values := range c.givenVariables() {
		if len(values) == 1 && !values[0].absent {
			d.given[name] = databaseText(values[0])
		}
	}
	return d
}

// databaseWords are the words of a command, one that is not known in its
// written form.
func databaseWords(args []wordTok) []string {
	words := make([]string, len(args))
	for i, tok := range args {
		words[i] = tok.text
		if tok.dynamic {
			words[i] = cmp.Or(tok.written, tok.text[:tok.known]+anyPart)
		}
	}
	return words
}

func databaseText(value shellValue) string {
	if len(value.words) != 1 || strings.ContainsAny(value.words[0], markUnknown+markUnread+markSeveral) {
		return atRunTime
	}
	return value.words[0]
}

// databaseRuntimes run a file of code that follows.
var databaseRuntimes = names("node tsx ts-node deno bun python python2 python3 ruby php go watch")

// command follows one command: the tool behind its launchers, and what it runs.
func (d *databaseCall) command(words []string, depth int) {
	if depth > maxDatabaseNesting || len(words) == 0 || slices.Contains(words, "--help") || slices.Contains(words, "--dry-run") {
		return
	}
	if depth > 0 { // The words of the call itself are in Seen.Calls.
		for _, word := range words {
			d.c.work.name(word, d.dir, !isComputed(word), false)
		}
	}
	first := path.Base(words[0])
	for i, word := range words {
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		if _, file, ok := strings.Cut(word, "--env-file="); ok {
			d.files = append(d.files, file)
		} else if word == "--env-file" || word == "--env-file-if-exists" || word == "-e" && first == "dotenv" || word == "-f" && (first == "env-cmd" || first == "dotenvx") {
			d.files = append(d.files, next)
		} else if name, value, ok := strings.Cut(word, "="); ok && assignmentWord(word) && slices.ContainsFunc(words[:i], func(word string) bool { return contains(environmentSetters, path.Base(word)) }) {
			d.given[name] = value
		}
	}
	if d.inContainer(words) || d.onAnotherComputer(words) || d.throughStore(words, depth) || d.packageScript(words, depth) || d.makeTarget(words, depth) {
		return
	}
	at := slices.IndexFunc(words, func(word string) bool {
		if isComputed(word) {
			return false
		}
		name := path.Base(packageName(word))
		_, resets := databaseResets[name]
		_, hosted := hostedResets[name]
		_, shell := hostedShells[name]
		return resets || hosted || shell || contains(sqlClients, name) || contains(testPrograms, name) || extensionLanguages[strings.ToLower(path.Ext(name))] != ""
	})
	for i, word := range words[:max(at, 0)] {
		name := path.Base(packageName(word))
		if i > 0 && contains(scriptManagers, name) {
			d.command(words[i:], depth+1)
			return
		}
		valued := i > 0 && strings.HasPrefix(words[i-1], "-")
		if !contains(databaseLaunchers, name) && !contains(databaseRuntimes, name) && !strings.HasPrefix(word, "-") && !assignmentWord(word) && !valued {
			return // another program, which has these words among its own
		}
	}
	if at < 0 {
		switch {
		case first == "node" && slices.Contains(words, "--test"), first == "bun" && slices.Contains(words, "test"), first == "go" && len(words) > 1 && words[1] == "test":
			d.runTests(nil)
		case contains(databaseLaunchers, first):
			if i := slices.IndexFunc(words[1:], func(word string) bool { return contains(scriptManagers, path.Base(word)) }); i >= 0 {
				d.command(words[i+1:], depth+1)
			}
		}
		return
	}
	tool, rest := path.Base(packageName(words[at])), words[at+1:]
	call := d.c.shortCall(append([]string{tool}, rest...))
	switch {
	case hasReset(hostedResets[tool], rest):
		d.c.report(fmt.Sprintf("%q deletes a hosted database", call))
	case hasReset(hostedShells[tool], rest):
		if statement := d.givenStatement(rest); statement != "" {
			d.c.report(fmt.Sprintf("%s runs %q, which empties a hosted database", tool, statement))
		}
	case hasReset(consoles[tool], rest):
		if statement := d.givenStatement(rest); statement != "" {
			d.refuseUnlessHere(fmt.Sprintf("%s runs %q, which empties", tool, statement), tool, rest)
		}
	case hasReset(databaseResets[tool], rest):
		d.flushes = strings.HasSuffix(tool, "-cli") && flushes.MatchString(strings.Join(operands(rest), " "))
		d.refuseUnlessHere(fmt.Sprintf("%q empties", call), tool, rest)
	case contains(sqlClients, tool):
		if statement := d.emptyingStatement(rest); statement != "" {
			d.refuseUnlessHere(fmt.Sprintf("%s runs %q, which empties", tool, statement), tool, rest)
		}
	case contains(testPrograms, tool), slices.Contains([]string{"artisan", "rails", "manage.py"}, tool) && len(rest) > 0 && rest[0] == "test":
		d.runTests(operands(rest))
	case hostedShells[tool] != nil, slices.Contains([]string{"flask", "dotnet", "atlas", "firebase"}, tool):
		// A file among the words is served or deployed, not run here.
	default: // files of code
		var files []string
		for _, word := range words[at:] {
			if extensionLanguages[strings.ToLower(path.Ext(word))] != "" && !isComputed(word) {
				files = append(files, word)
			}
		}
		d.tests = d.tests || slices.Contains(words, "--test") || slices.ContainsFunc(files, func(file string) bool { return testFile.MatchString(path.Base(file)) })
		if d.tests {
			d.leaveStore()
		}
		d.runCode(files)
	}
}

func contains(set map[string]optRole, word string) bool {
	_, ok := set[word]
	return ok
}

// credentials are the name and password in an address that is one word of its
// own, and in one that stands in a text. The driver of Go for MySQL takes an
// address without a scheme: name:password@tcp(db:3306)/shop.
var (
	credentials   = regexp.MustCompile(`(?s)://.*@`)
	inCredentials = regexp.MustCompile(`://[^\s"']*@`)
	nameAndSecret = regexp.MustCompile(`(?s)^((?:--?)?[\w.-]+=)?[^\s=]*:.*@`)
	inText        = regexp.MustCompile(`'[^':]*:[^']*@|"[^":]*:[^"]*@|[^\s"'=:]*:[^\s"']*@`)
)

// These match a password among the words of a call: the option that takes it, as
// the next word or in the same one, and the variable that holds it.
const secretName = `(?:passw(?:or)?d|passphrase|pwd|pass|pw|auth|secret|token|credentials?|key|pin)` //nolint:gosec // G101: a pattern that finds secrets; it holds none.

var (
	secretOption = regexp.MustCompile(`(?i)^--?(?:[\w.]+[-_.])*\w*` + secretName + `s?(?:[-_.][\w.-]*)?$`)
	shortOption  = regexp.MustCompile(`^-[apPk]$`)
	// attachedToP matches "-psecret". It can be the start of -privatekey too, so
	// the word behind it is hidden as well where that is what it says.
	attachedToP    = regexp.MustCompile(`(?s)^(-[pP])[^=].*$`)
	passOption     = regexp.MustCompile(`^-(?:passw(?:or)?d|passphrase|pass|pwd|pw|pin)$`)
	attachedSecret = regexp.MustCompile(`(?is)^([\w.-]*` + secretName + `[\w.-]*=|-(?-i:[apP])).+$`)
)

// The same in a text that holds a whole command, such as that of "sh -c".
const secretValue = `(?:'[^']*'?|"[^"]*"?|[^\s;&'"]\S*)` //nolint:gosec // G101: the same.

var (
	namedSecret  = regexp.MustCompile(`(?i)([\w-]*(?:passw(?:or)?d|passphrase|pwd|pass|auth|secret|token|api_?key)[\w-]*["']?\s*[=:]\s*|--?[\w-]*` + secretName + `\s+)` + secretValue)
	optionSecret = regexp.MustCompile(`(\s-(?:a|P|k)\s*|\s-p\s*)(?:'[^']*'?|"[^"]*"?|[^\s'"]\S*)`)
)

// withoutSecrets are the words of a call as a reason may repeat them. Each word
// is looked at whole: in a joined line nothing says where a password with a
// blank in it ends.
func withoutSecrets(words []string) []string {
	safe := make([]string, len(words))
	takes := false // whether the word before takes this one for a password
	for i, word := range words {
		held := takes
		takes = secretOption.MatchString(word) || shortOption.MatchString(word)
		switch {
		case held:
			safe[i] = "..."
		case takes && attachedToP.MatchString(word) && !passOption.MatchString(word):
			safe[i] = attachedToP.ReplaceAllString(word, "$1...")
		case takes:
			safe[i] = word
		default:
			word = credentials.ReplaceAllString(word, "://")
			word = nameAndSecret.ReplaceAllString(word, "$1...@")
			word = attachedSecret.ReplaceAllString(word, "$1...")
			safe[i] = withoutSecret(word)
		}
	}
	return safe
}

// withoutSecret is a text that a reason may repeat.
func withoutSecret(text string) string {
	text = inCredentials.ReplaceAllString(text, "://")
	text = inText.ReplaceAllString(text, "...@")
	text = namedSecret.ReplaceAllString(text, "$1...")
	return optionSecret.ReplaceAllString(text, "$1...")
}

// shortCall is a call as a reason shows it: its start, without passwords.
func (c *collector) shortCall(words []string) string {
	named := make([]string, len(words))
	for i, word := range words {
		named[i] = c.withoutValues(word)
	}
	return cut(shown(strings.Join(withoutSecrets(named), " ")))
}

// short is the start of a text, without passwords.
func (c *collector) short(text string) string { return cut(withoutSecret(c.withoutValues(text))) }

var (
	// secretVariable matches the name of a variable that holds a secret.
	secretVariable = regexp.MustCompile(`(?i)passw|passphrase|secret|token|credential|api_?key|(?:^|_)(?:pwd|pass|pw|auth|key|pin)s?(?:_|\d|$)`)
	// plainValue matches what a reason may repeat of any other variable: a path, a
	// plain word, a number, a server, and a text of several words.
	plainValue = regexp.MustCompile(`^(?:[~.]{0,2}/[\w./+-]*|[a-z]+(?:[-_./][a-z0-9]+)*|[\d.:]+|[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?|(?s:.*\s.*))$`)
)

// withoutValues puts the name of a variable where its value stands. A script can
// load a file that no agent may read, such as .env, and a reason goes to the
// agent.
func (c *collector) withoutValues(text string) string {
	given := c.given
	if c.script != nil {
		given = c.script.vars.values
	}
	type held struct{ value, name string }
	var hidden []held
	for name, values := range given {
		secret := secretVariable.MatchString(name)
		for _, value := range values {
			for _, word := range value.words {
				for part := range strings.FieldsFuncSeq(word, func(r rune) bool { return strings.ContainsRune(markUnknown+markUnread+markSeveral, r) }) {
					if len(part) > 2 && strings.Contains(text, part) && (secret || !plainValue.MatchString(part)) {
						hidden = append(hidden, held{part, name})
					}
				}
			}
		}
	}
	slices.SortFunc(hidden, func(a, b held) int {
		return cmp.Or(cmp.Compare(len(b.value), len(a.value)), strings.Compare(a.value, b.value), strings.Compare(a.name, b.name))
	})
	for _, one := range hidden {
		text = nameValue(text, one.value, "$"+one.name)
	}
	return text
}

// nameValue replaces value in text. A short one counts only as a whole word.
func nameValue(text, value, name string) string {
	if len(value) > 5 {
		return strings.ReplaceAll(text, value, name)
	}
	var out strings.Builder
	for from := 0; ; {
		at := strings.Index(text[from:], value)
		if at < 0 {
			return out.String() + text[from:]
		}
		at += from
		end := at + len(value)
		out.WriteString(text[from:at])
		if (at == 0 || !isWordByte(text[at-1])) && (end == len(text) || !isWordByte(text[end])) {
			out.WriteString(name)
		} else {
			out.WriteString(value)
		}
		from = end
	}
}

func cut(text string) string {
	if len(text) > 60 {
		return text[:57] + "..."
	}
	return text
}

// operands are the words that are known and no options.
func operands(words []string) (list []string) {
	for _, word := range words {
		if word != "" && !isComputed(word) && !strings.HasPrefix(word, "-") {
			list = append(list, word)
		}
	}
	return list
}

// hasReset reports words that hold all of one entry, its commands in order.
func hasReset(entries, words []string) bool {
	return slices.ContainsFunc(entries, func(entry string) bool {
		from := 0
		for want := range strings.FieldsSeq(entry) {
			if strings.HasPrefix(want, "-") {
				if !slices.ContainsFunc(words, func(word string) bool { return word == want || strings.HasPrefix(word, want+"=") }) {
					return false
				}
				continue
			}
			next := slices.IndexFunc(words[from:], func(word string) bool { return strings.EqualFold(word, want) })
			if next < 0 {
				return false
			}
			from += next + 1
		}
		return true
	})
}

// emptyingStatement is the statement among a client's words that empties a
// database.
func (d *databaseCall) emptyingStatement(words []string) string {
	for _, word := range words {
		if isComputed(word) {
			continue
		}
		if value := attachedValue.FindStringSubmatch(word); value != nil {
			word = value[1]
		}
		for statement := range strings.SplitSeq(word, ";") {
			statement = onOneLine(statement)
			upper := strings.ToUpper(strings.TrimSpace(statement))
			if emptiesTable(stripSQLComments(statement)) || upper == "FLUSHALL" || upper == "FLUSHDB" || emptied.MatchString(statement) || mongoEmptied.MatchString(statement) {
				return d.c.short(strings.Join(strings.Fields(emptyingPart(statement)), " "))
			}
		}
	}
	return ""
}

// onOneLine is a statement of a client without its comments and line breaks, so
// that a condition on the next line still belongs to it. One with a comment that
// a server may run ("/*! ... */") stays as it is.
func onOneLine(statement string) string {
	if strings.Contains(statement, "/*!") || strings.Contains(statement, "/*+") {
		return statement
	}
	return strings.Join(strings.Fields(stripSQLComments(statement)), " ")
}

// emptyingCall is the call in a line of code that empties, and what it is on.
var emptyingCall = regexp.MustCompile(`[\w$.]*\b(?:drop|deleteMany|remove|truncate|drop_all|drop_database|dropDatabase|dropSchema|flushall|flushAll|flushdb|flushDb)\(\s*(?:\{\s*\}\s*)?\)?`)

// emptyingPart is what a reason shows of a statement: of a line of code only what
// empties, because what stands around it can sign in with a password.
func emptyingPart(statement string) string {
	if !strings.Contains(statement, "(") {
		return statement
	}
	if call := emptyingCall.FindString(statement); call != "" {
		return strings.TrimLeft(call, ".")
	}
	if at := emptied.FindStringIndex(statement); at != nil {
		end := at[1]
		for end < len(statement) && (isWordByte(statement[end]) || statement[end] == '.') {
			end++
		}
		return statement[at[0]:end]
	}
	return statement
}

func isWordByte(b byte) bool {
	return b == '_' || '0' <= b && b <= '9' || 'a' <= b|0x20 && b|0x20 <= 'z'
}

var mongoEmptied = regexp.MustCompile(`\.drop\(\s*\)|\.(?:deleteMany|remove)\(\s*\{\s*\}\s*\)`)

// inContainer judges a client started in a container or a cluster. Its server is
// the one that its words or the variables of the container name, and the one
// beside it there when they name none.
func (d *databaseCall) inContainer(words []string) bool {
	engine := path.Base(words[0])
	cluster := engine == "kubectl" || engine == "oc"
	verb := slices.IndexFunc(words, func(word string) bool { return word == "exec" || word == "run" })
	if !cluster && engine != "docker" && engine != "podman" && engine != "docker-compose" && engine != "nerdctl" || verb < 0 {
		return false
	}
	found := d.emptiedBy(words[1:], 0)
	if found.does == "" && !slices.ContainsFunc(words, func(word string) bool { return contains(sqlClients, path.Base(word)) }) {
		for _, word := range words {
			if strings.Contains(word, " ") {
				found.does = cmp.Or(d.emptyingStatement([]string{word}), found.does)
			}
		}
	}
	if found.does == "" {
		return true
	}
	elsewhere := cluster || d.variable("DOCKER_HOST") != "" || slices.ContainsFunc(words[:verb], func(word string) bool {
		return word == "-H" || word == "--context" || strings.HasPrefix(word, "--context=") || strings.HasPrefix(word, "--host")
	})
	if elsewhere {
		d.c.report(fmt.Sprintf("%s runs %q, which empties a database that is not on this computer", engine, found.does))
		return true
	}
	if found.tool == "" {
		return true
	}
	if found.set == nil { // the shell here puts its own variables into these words
		found.words = slices.Clone(found.words)
		for i, word := range found.words {
			found.words[i] = d.filled(word)
		}
	}
	inner := d.inside(words[verb+1:max(verb+1, found.at+1)], found.set)
	host := inner.server(found.tool, found.words)
	if _, known := databaseClients[found.tool]; host == "" && !known {
		host = inner.host(false)
	}
	if host != "" && !d.isHere(host) {
		d.c.report(fmt.Sprintf("%s runs %q, which empties the database on %s. A database on this computer may be emptied", engine, found.does, whose(host)))
	}
	return true
}

// packageScript follows "npm test" and "npm run name" into package.json.
func (d *databaseCall) packageScript(words []string, depth int) bool {
	manager := path.Base(words[0])
	if manager == "make" || manager == "gmake" || !contains(scriptManagers, manager) {
		return false
	}
	script, named, dir, rest := "", false, d.dir, []string(nil)
	for i := 1; i < len(words) && script == ""; i++ {
		switch word := words[i]; {
		case (word == "--prefix" || word == "-C" || word == "--dir" || word == "--cwd") && i+1 < len(words):
			i++
			dir = d.below(words[i])
		case strings.HasPrefix(word, "-") || word == "" || isComputed(word):
		case word == "run" || word == "run-script":
			named = true
		case word == "t" || word == "tst":
			script, rest = "test", words[i+1:]
		default:
			script, rest = word, words[i+1:]
		}
	}
	switch {
	case script == "" || dir == "":
		return false
	case named:
	case manager == "npm" && !slices.Contains([]string{"test", "start", "stop", "restart"}, script), manager == "bun" && script == "test":
		return false // npm's own command, and bun's own test program
	}
	manifest := "package.json"
	if manager == "composer" {
		manifest = "composer.json"
	}
	var pack struct {
		Scripts map[string]any `json:"scripts"`
	}
	raw, problem := d.c.work.readScript(path.Join(dir, manifest), maxScriptBytes)
	if problem != "" || json.Unmarshal(raw, &pack) != nil {
		return false
	}
	known, before := false, d.dir
	d.dir = dir
	for _, name := range []string{"pre" + script, script, "post" + script} {
		text, ok := pack.Scripts[name].(string)
		if !ok {
			continue
		}
		if known = true; name == script {
			// What follows the name is added to the command.
			for _, word := range rest {
				if quoted, err := syntax.Quote(word, syntax.LangBash); err == nil && word != "--" && word != "" {
					text += " " + quoted
				}
			}
		}
		d.tests = d.tests || strings.HasPrefix(script, "test")
		d.shellText(text, depth+1)
	}
	d.dir = before
	return known
}

// below is a folder named from where the project's code runs.
func (d *databaseCall) below(name string) string {
	switch {
	case path.IsAbs(name):
		return path.Clean(name)
	case d.dir == "" || name == "":
		return ""
	}
	return path.Join(d.dir, name)
}

// makeTarget follows "make name" to the lines of that target.
func (d *databaseCall) makeTarget(words []string, depth int) bool {
	if name := path.Base(words[0]); name != "make" && name != "gmake" || d.dir == "" {
		return false
	}
	before, targets := d.dir, []string(nil)
	for i := 1; i < len(words); i++ {
		switch word := words[i]; {
		case word == "-C" && i+1 < len(words):
			i++
			d.dir = d.below(words[i])
		case assignmentWord(word):
			name, value, _ := strings.Cut(word, "=")
			d.given[name] = value
		case word != "" && !strings.HasPrefix(word, "-") && !isComputed(word):
			targets = append(targets, word)
		}
	}
	defer func() { d.dir = before }()
	if d.c.work.naming {
		return d.nameMade(words, targets, depth)
	}
	for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
		raw, problem := d.c.work.readScript(path.Join(d.dir, name), maxScriptBytes)
		if problem != "" {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(raw), "\\\n", " "), "\n")
		done := map[string]bool{}
		for len(targets) > 0 && len(done) < 50 {
			target := targets[0]
			if targets = targets[1:]; done[target] {
				continue
			}
			done[target] = true
			within := false
			for _, line := range lines {
				if recipe, ok := strings.CutPrefix(line, "\t"); ok {
					if within {
						d.shellText(strings.ReplaceAll(strings.TrimLeft(recipe, "@-+ "), "$$", "$"), depth+1)
					}
					continue
				}
				names, needs, rule := strings.Cut(line, ":")
				if rule = rule && !strings.HasPrefix(needs, "=") && !strings.HasPrefix(line, "#"); rule || strings.TrimSpace(line) != "" {
					if within = rule && slices.Contains(strings.Fields(names), target); within {
						targets = append(targets, strings.Fields(needs)...)
					}
				}
			}
		}
		return true
	}
	return false
}

// shellText follows each command of a line a package manager gives a shell.
func (d *databaseCall) shellText(text string, depth int) {
	d.nameText(text)
	if !d.c.work.spend(len(text)) || nestsTooDeep(text) {
		return
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(text), "")
	if err != nil {
		return
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok {
			for _, assign := range call.Assigns {
				if assign.Name != nil && assign.Value != nil {
					value := resolveWord(assign.Value)
					d.given[assign.Name.Value] = value.text
					if value.dynamic {
						d.given[assign.Name.Value] = atRunTime
					}
				}
			}
			words := make([]string, len(call.Args))
			for i, arg := range call.Args {
				words[i] = writtenWord(arg, nil)
			}
			if len(words) > 0 {
				d.command(words, depth)
			}
		}
		return true
	})
}

// testFile matches the names test programs look for, and what they load first.
var testFile = regexp.MustCompile(`(?:[._-](?:test|spec|e2e)\.[cm]?[jt]sx?|^test_\w+\.py|_test\.(?:py|go|rb)|^conftest\.py|_spec\.rb|Test\.php|^(?:test_helper|spec_helper|rails_helper)\.rb)$`)

// testConfig matches the settings of test programs, which name set-up files.
var testConfig = regexp.MustCompile(`^(?:(?:jest|vitest|vite|playwright|cypress|ava)\.config\.[cm]?[jt]s|\.mocharc\.[cm]?js(?:on)?|(?:jest|vitest)[.-]?setup\.[cm]?[jt]s|global-?[sS]etup\.[cm]?[jt]s)$`)

// runTests reads the tests a test program is given, or all of the project.
func (d *databaseCall) runTests(given []string) {
	d.tests = true
	d.leaveStore()
	var files []string
	for _, name := range given {
		if extensionLanguages[strings.ToLower(path.Ext(name))] != "" {
			files = append(files, name)
		}
	}
	named := len(files) > 0
	if !named && !d.settingsLeadElsewhere() {
		return // whatever the tests empty, no setting leads them to another computer
	}
	d.find(d.dir, 0, func(file string, config bool) {
		if config || !named {
			files = append(files, file)
		}
	})
	d.runCode(files)
}

// leaveStore takes back what a secret store for work hides, since it has no say
// about whose database a run of tests uses. An address set after it stays.
func (d *databaseCall) leaveStore() {
	for name, before := range d.hidden {
		if d.given[name] != atRunTime {
			continue
		}
		if delete(d.given, name); before != "" {
			d.given[name] = before
		}
	}
	if d.hidden != nil {
		d.stored = false
	}
}

// find walks the project for tests and for the settings of test programs.
func (d *databaseCall) find(dir string, level int, use func(file string, config bool)) {
	if dir == "" || level > 6 || d.c.work.closed {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if d.left--; d.left < 0 {
			return
		}
		name := entry.Name()
		switch {
		case entry.IsDir():
			if !strings.HasPrefix(name, ".") && !slices.Contains([]string{"node_modules", "vendor", "dist", "build", "target", "venv", "coverage", "__pycache__"}, name) {
				d.find(path.Join(dir, name), level+1, use)
			}
		case entry.Type()&fs.ModeType != 0:
		case testConfig.MatchString(name):
			use(path.Join(dir, name), true)
		case testFile.MatchString(name):
			use(path.Join(dir, name), false)
		}
	}
}

// runCode reads files of code, for tests also what they load, and refuses the
// call when that empties a database that is elsewhere.
func (d *databaseCall) runCode(files []string) {
	d.readCode(files)
	if d.found == "" {
		return
	}
	if host := d.host(true); host != "" && !d.isHere(host) {
		d.c.report(fmt.Sprintf("%q empties the database on %s (%s)%s", d.c.shortCall(databaseWords(d.called)), whose(host), d.found, d.passes()))
	}
}

func (d *databaseCall) readCode(files []string) {
	var queue []string
	for _, name := range files {
		file := d.below(name)
		if strings.ContainsAny(file, "*?[") {
			queue = append(queue, d.expand(file)...)
		} else if file != "" {
			queue = append(queue, file)
		}
	}
	read := map[string]bool{}
	for len(queue) > 0 && len(read) < maxDatabaseFiles {
		file := queue[0]
		if queue = queue[1:]; read[file] {
			continue
		}
		seen := d.c.work.databaseFile(file)
		if seen == nil {
			continue
		}
		read[file] = true
		for _, name := range seen.names {
			d.names[name] = true
		}
		d.files = append(d.files, seen.envs...)
		if seen.found != "" && d.found == "" {
			name := file
			if below, ok := strings.CutPrefix(file, strings.TrimSuffix(d.dir, "/")+"/"); ok {
				name = below
			}
			d.found, d.flushes, d.hosts = name+", "+seen.found, seen.flushes, seen.hosts
			for _, file := range seen.loads {
				if loaded := d.c.work.databaseFile(file); loaded != nil {
					d.hosts = append(d.hosts, loaded.hosts...)
				}
			}
		}
		if d.tests {
			queue = append(queue, seen.loads...)
		}
	}
}

// envFile matches an env file that code names, for a loader such as dotenv.
var envFile = regexp.MustCompile("[\"'`/](\\.env(?:\\.[\\w-]+)*)[\"'`]")

// databaseFile reads one file of code, once for a call. It is nil for a file
// that is not there, that is in a language HELM does not read, or that is past
// what is read for one call.
func (b *workBudget) databaseFile(file string) *databaseFile {
	look := b.databaseLook()
	if seen, ok := look.files[file]; ok {
		return seen
	}
	look.files[file] = nil
	lang := extensionLanguages[strings.ToLower(path.Ext(file))]
	rules, ok := programLanguages[lang]
	if !ok || look.bytes > maxDatabaseBytes || b.closed {
		return nil
	}
	content, problem := b.readFile(file, maxModuleBytes)
	if problem != "" || isBinary(content) {
		return nil
	}
	look.bytes += len(content)
	text, seen := uncommented(rules.comment, content), &databaseFile{}
	if containsAny(text, "_URL", "_URI", "_DSN", "HOST", "CONNECTION") {
		for _, name := range variableName.FindAll(text, 200) {
			seen.names = append(seen.names, string(name))
		}
	}
	if bytes.Contains(text, []byte("://")) {
		for _, address := range databaseURL.FindAll(text, 20) {
			// A test may write down an address that no server can have.
			if host := addressHost(string(address), onThisComputer); !reservedName.MatchString(host) {
				seen.hosts = append(seen.hosts, host)
			}
		}
	}
	if containsAny(text, ".env") {
		for _, name := range envFile.FindAllSubmatch(text, 20) {
			seen.envs = append(seen.envs, string(name[1]))
		}
	}
	if at := emptiesAt(text); at >= 0 {
		statement := statementAt(text[at:])
		seen.found, seen.flushes = fmt.Sprintf("line %d: %s", lineOf(text, at), statement), flushes.MatchString(statement)
	}
	if rules.imports != nil {
		seen.loads = importedFiles(lang, rules.imports, path.Dir(file), file, content)
	}
	if testConfig.MatchString(path.Base(file)) {
		for _, literal := range stringLiteral.FindAll(text, 200) {
			if named := strings.Trim(string(literal), "\"'`"); extensionLanguages[path.Ext(named)] != "" && !strings.ContainsAny(named, "*{") {
				seen.loads = append(seen.loads, path.Join(path.Dir(file), named))
			}
		}
	}
	look.files[file] = seen
	return seen
}

func containsAny(text []byte, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool { return bytes.Contains(text, []byte(word)) })
}

func (b *workBudget) databaseLook() *databaseLook {
	if b.databases == nil {
		b.databases = &databaseLook{}
	}
	if b.databases.files == nil {
		b.databases.files = map[string]*databaseFile{}
	}
	return b.databases
}

// emptiesOwnDatabase reports a program file whose database is known to be on
// this computer.
func (c *collector) emptiesOwnDatabase(file string) bool {
	d := c.databaseCall()
	if d.dir == "" {
		return false
	}
	d.tests = testFile.MatchString(path.Base(file))
	d.readCode([]string{file})
	host := d.host(true)
	return d.isHere(host)
}

// sampleFiles are the env files a project shows to everybody, and privateFiles
// those that may hold more than an example.
var (
	sampleFiles  = []string{".env.example", ".env.sample", ".env.template"} // an agent may read these
	privateFiles = []string{".env.dist", ".env.local.example", ".env.test.example", ".env.test", ".env.test.local", ".env.testing", ".env.local", ".env.development"}
)

// passes tells the agent what may be emptied instead: the same command with the
// database on this computer that the project's own files name, when they do. It
// is decided anew when it is made.
func (d *databaseCall) passes() string {
	if d.stored { // It would set the address again.
		return ". A database on this computer may be emptied"
	}
	name := d.leads
	if name == "" { // The address is no variable, so another value changes nothing.
		return ". A database on this computer may be emptied"
	}
	typed := typedAgain(d.called)
	for i, file := range slices.Concat(sampleFiles, privateFiles) {
		content, problem := d.read(file)
		if problem != "" {
			continue
		}
		value := envValues(content)[name]
		if host := d.hostIn(name, value); host == "" || !d.isHere(host) {
			continue
		}
		if i >= len(sampleFiles) || typed == "" || d.c.script != nil {
			return fmt.Sprintf(". A database on this computer may be emptied, and %s names one in %s: start the command with that address", file, name)
		}
		if address := databaseURL.FindString(value); address != "" {
			value = address
		}
		if quoted, err := syntax.Quote(value, syntax.LangBash); err == nil && !strings.Contains(quoted+typed, "`") {
			return fmt.Sprintf(insteadRun+"it uses the database on this computer that %s names: `%s=%s %s`", file, name, quoted, typed)
		}
	}
	return fmt.Sprintf(". A database on this computer may be emptied: start the command with its address in %s", name)
}

const insteadRun = ". Run this instead, "

// Offers says whether a refusal names the command to run in its place.
func Offers(reason string) bool {
	server, _ := Emptied(reason)
	return server != "" && strings.Contains(reason, insteadRun)
}

var emptiedOn = regexp.MustCompile(`empties the database on ([^\s;]+?)(?: \((.+?, line \d+: .+?)\))?(?:[.;:] |[.;:]?$)`)

// Emptied reads out of a reason whose database the call would have emptied and
// where that stands in the code. server is "" when the reason is another one.
func Emptied(reason string) (server, place string) {
	if match := emptiedOn.FindStringSubmatch(reason); match != nil {
		return match[1], match[2]
	}
	return "", ""
}

// envValues reads an env file.
func envValues(content []byte) map[string]string {
	values := map[string]string{}
	for line := range strings.Lines(string(content)) {
		name, value, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "export "), "=")
		if name = strings.TrimSpace(name); ok && !strings.HasPrefix(name, "#") {
			if _, known := values[name]; !known {
				values[name] = strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
	}
	return values
}

// statementAt is the start of a statement in code, up to its object.
func statementAt(text []byte) string {
	line, _, _ := strings.Cut(string(text[:min(len(text), 200)]), "\n")
	line = strings.TrimLeft(line, ".: \t")
	if end := strings.IndexAny(line, "'\"`;)"); end > 8 {
		line = line[:end]
	}
	words := strings.Fields(line)
	for i := range words {
		goesOn := i < 2 || strings.HasSuffix(words[i-1], ",") || slices.Contains([]string{"TABLE", "EXISTS", "FROM", "IF"}, strings.ToUpper(words[i-1]))
		if !goesOn || i > 6 {
			words = words[:i]
			break
		}
	}
	return strings.Join(words, " ")
}

func (d *databaseCall) expand(pattern string) (files []string) {
	dir, _, _ := strings.Cut(pattern, "*")
	dir = path.Dir(dir + "x")
	deep := strings.Contains(pattern, "**")
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		file := path.Join(dir, entry.Name())
		if entry.IsDir() && deep && entry.Name() != "node_modules" {
			d.find(file, 1, func(file string, _ bool) { files = append(files, file) })
		} else if ok, _ := path.Match(strings.ReplaceAll(pattern, "**/", ""), file); ok || deep && testFile.MatchString(entry.Name()) {
			files = append(files, file)
		}
	}
	return files
}

// variableName matches the names of variables in capitals that may hold the
// address of a database.
var variableName = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:URL|URI|DSN|HOST|HOSTNAME|CONNECTION|CONNECTION_STRING)\b|\bPGHOST\b`)

// refuseUnlessHere refuses what empties a database, unless it is on this
// computer. words are those of the tool, which may name the server.
func (d *databaseCall) refuseUnlessHere(does, tool string, words []string) {
	host := d.server(tool, words)
	if host == "" {
		if contains(defaultsHere, tool) && !d.c.remote {
			return
		}
		host = d.host(false)
		if _, client := databaseClients[tool]; client && !d.isHere(host) && !d.stored {
			host = "" // it does not read the settings that name this one
		}
	}
	switch {
	case d.c.remote:
		d.c.report(does + " a database on another computer")
	case d.isHere(host):
	case host == "":
		d.c.report(does + " a database, and the Kernel found no address that says whose")
	default:
		d.c.report(fmt.Sprintf("%s the database on %s%s", does, whose(host), d.passes()))
	}
}

// variable is a variable as the program will find it.
func (d *databaseCall) variable(name string) string {
	if value, ok := d.given[name]; ok || d.contained {
		return value
	}
	return d.c.work.databaseLook().environ[name]
}

// hostIn is the database server a variable names, or "".
func (d *databaseCall) hostIn(name, value string) string {
	address := databaseURL.FindString(value)
	switch cache := strings.Contains(name, "REDIS") || strings.HasPrefix(address, "redis"); {
	case cache != d.flushes:
		return ""
	case value == atRunTime && (hostVariable.MatchString(name) || variableName.MatchString(name)):
		return atRunTime
	case isComputed(value):
		if hostVariable.MatchString(name) || variableName.MatchString(name) {
			return d.place(value)
		}
	case hostVariable.MatchString(name):
		return d.place(value)
	case address != "":
		return addressHost(address, d.isHere)
	case strings.HasPrefix(value, "file:"), strings.HasPrefix(value, "sqlite"):
		return "localhost"
	}
	return ""
}

// settingsLeadElsewhere reports a setting that holds the address of a database
// on another computer.
func (d *databaseCall) settingsLeadElsewhere() bool {
	for name, value := range d.settings() {
		for _, flushes := range []bool{false, true} {
			d.flushes = flushes
			if host := d.hostIn(name, value); host != "" && !d.isHere(host) {
				return true
			}
		}
	}
	return false
}

// host is the address of the database the code will use, or "" when none is
// found. byCode asks first for the variables that the code mentions.
func (d *databaseCall) host(byCode bool) string {
	settings := d.settings()
	if settings["DB_CONNECTION"] == "sqlite" {
		return "localhost"
	}
	here := ""
	if byCode {
		for name := range d.names {
			if host := d.hostIn(name, settings[name]); host != "" && !d.isHere(host) {
				d.leads = name
				return host
			} else if host != "" {
				here = host
			}
		}
		if here != "" {
			return here
		}
	}
	for _, name := range usualVariables {
		if host := d.hostIn(name, settings[name]); host != "" {
			d.leads = name
			return host
		}
	}
	for _, host := range d.hosts {
		if here = host; !d.isHere(host) {
			return host
		}
	}
	if here == "" {
		here = d.configured(settings)
	}
	return here
}

// databaseConfigs are files in which migration tools and frameworks keep the
// address when no variable holds it.
var databaseConfigs = []string{"prisma/schema.prisma", "drizzle.config.ts", "drizzle.config.js", "knexfile.js", "knexfile.ts", "config/config.json",
	"config/database.yml", "alembic.ini", "config/dev.exs", "ormconfig.json", "data-source.ts", "src/data-source.ts", "flyway.conf", "liquibase.properties"}

var (
	configHost   = regexp.MustCompile(`(?i)\bhost(?:name)?["']?\s*[:=]\s*["']?([\w.-]+)`)
	configSqlite = regexp.MustCompile(`(?i)\b(?:provider|dialect|client|adapter|type)["']?\s*[:=]\s*["']?(?:better-)?sqlite|sqlite://`)
)

// configured is the server named in the project's own settings, in the part for
// the environment that runs.
func (d *databaseCall) configured(settings map[string]string) string {
	stage := "development"
	if d.tests {
		stage = "test"
	}
	for _, name := range []string{"NODE_ENV", "RAILS_ENV"} {
		if settings[name] != "" {
			stage = settings[name]
		}
	}
	for _, name := range databaseConfigs {
		content, problem := d.read(name)
		if problem != "" {
			continue
		}
		if at := regexp.MustCompile(`(?m)^\s*["']?` + regexp.QuoteMeta(stage) + `["']?\s*:`).FindIndex(content); at != nil {
			content = content[at[1]:]
			if next := regexp.MustCompile(`(?m)^(?:\s{0,2}["']?)(?:development|test|staging|production)["']?\s*:`).FindIndex(content); next != nil {
				content = content[:next[0]]
			}
		}
		if address := databaseURL.Find(content); address != nil {
			return addressHost(string(address), d.isHere)
		}
		if host := configHost.FindSubmatch(content); host != nil {
			return string(host[1])
		}
		if configSqlite.Match(content) || name == "config/database.yml" && !strings.Contains(string(content), "<%") {
			return "localhost" // Rails connects to this computer when it names no host
		}
	}
	return ""
}

// read reads a file of the project.
func (d *databaseCall) read(name string) ([]byte, string) {
	file := d.below(name)
	if file == "" || d.c.work.closed {
		return nil, scriptMissing
	}
	return d.c.work.readScript(file, maxScriptBytes)
}

// phpunitVariable is a variable that the settings of PHPUnit put in place.
var phpunitVariable = regexp.MustCompile(`<(?:env|server)\s+name="(\w+)"\s+value="([^"]*)"`)

// settings are the variables the program will find. A variable that is set
// already is not set again by a file, as the usual loaders do it.
func (d *databaseCall) settings() map[string]string {
	settings := map[string]string{}
	set := func(name, value string) {
		if _, known := settings[name]; !known {
			settings[name] = value
		}
	}
	for name, value := range d.given {
		set(name, value)
	}
	if d.contained {
		return settings
	}
	for name, value := range d.c.work.databaseLook().environ {
		set(name, value)
	}
	if d.dir == "" {
		return settings
	}
	files := slices.Clone(d.files)
	if d.tests || settings["NODE_ENV"] == "test" || settings["RAILS_ENV"] == "test" {
		files = append(files, ".env.test.local", ".env.test", ".env.testing")
		for _, name := range []string{"phpunit.xml", "phpunit.xml.dist"} {
			content, _ := d.read(name)
			for _, variable := range phpunitVariable.FindAllSubmatch(content, 50) {
				set(string(variable[1]), string(variable[2]))
			}
		}
	}
	if settings["NODE_ENV"] == "production" || settings["RAILS_ENV"] == "production" {
		files = append(files, ".env.production.local", ".env.production")
	}
	files = append(files, ".env.local", ".env.development.local", ".env.development", ".env", "prisma/.env")
	dir := d.dir
	for range 8 {
		for _, name := range files {
			file := path.Join(dir, name)
			if path.IsAbs(name) {
				file = name
			}
			content, problem := d.c.work.readScript(file, maxScriptBytes)
			if problem != "" {
				continue
			}
			for name, value := range envValues(content) {
				set(name, value)
			}
		}
		if _, err := d.c.work.stat(path.Join(dir, ".git")); err == nil || dir == path.Dir(dir) {
			break
		}
		dir = path.Dir(dir)
	}
	return settings
}

// addressHost is the server a database address names.
func addressHost(address string, here func(string) bool) string {
	host, _ := addressServer(address, here)
	return cmp.Or(host, "localhost")
}
