package shellscan

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// This file says which server a database program uses. Each program is read
// with its own options and looked up only through the variables it reads itself.
// The text of a statement names no server, whatever stands in it.

// Roles of a client's options, besides those of egress.go.
const (
	roleServer   = roleOpaque + 1 + iota // names the server, or is its address
	roleDatabase                         // a database, or a whole connection string
)

// databaseClient says where a client takes its server from. Its options are
// those that take a value, "h:host" for -h and --host.
type databaseClient struct {
	server, database, plain string
	// operand is the server in the operand at a position, or "".
	operand func(at int, word string) string
	reads   []string // the variables that name its server
	// libpq is set for the programs that connect as PostgreSQL's library does.
	libpq bool
	// secret is set where -p takes a password from the same word only.
	secret bool
}

const libpqOptions = "p:port U:username "

var mysqlClient = databaseClient{
	server: "h:host", secret: true, reads: []string{"MYSQL_HOST"},
	plain: "u:user P:port S:socket D:database e:execute protocol default-character-set init-command connect-timeout ssl-ca ssl-cert ssl-key ssl-mode",
}

var redisClient = databaseClient{
	server: "h:h u:u", operand: clusterOperand, plain: "p:p s:s a:a r:r i:i n:n d:d D:D user pass sni cacert cacertdir cert key rdb eval pattern",
}

var mongoClient = databaseClient{
	server: "host", operand: mongoOperand,
	plain: "u:username p:password f:file port eval authenticationDatabase authenticationMechanism tlsCAFile tlsCertificateKeyFile tlsCertificateKeyFilePassword apiVersion",
}

// databaseClients are the clients whose own words are read. Any other program
// is taken for a migration tool, see addressAmong.
var databaseClients = map[string]databaseClient{
	"psql": {libpq: true, server: "h:host", database: "d:dbname", operand: leadingOperand,
		plain: libpqOptions + "c:command f:file F:field-separator L:log-file o:output P:pset R:record-separator T:table-attr v:set variable"},
	"pgcli": {libpq: true, server: "h:host", database: "d:dbname", operand: leadingOperand, plain: libpqOptions + "u:user D:dsn prompt pgclirc"},
	"pg_restore": {libpq: true, server: "h:host", database: "d:dbname",
		plain: libpqOptions + "f:file F:format I:index j:jobs L:use-list n:schema N:exclude-schema P:function S:superuser t:table T:trigger role section"},
	"dropdb": {libpq: true, server: "h:host", database: "maintenance-db", plain: libpqOptions},
	"mysql":  mysqlClient, "mariadb": mysqlClient, "mysqladmin": mysqlClient, "mycli": mysqlClient,
	"redis-cli": redisClient, "valkey-cli": redisClient,
	"mongosh": mongoClient, "mongo": mongoClient,
	"mongorestore": {server: "h:host uri", plain: "u:username p:password d:db c:collection port dir nsInclude nsExclude nsFrom nsTo authenticationDatabase"},
	"sqlcmd": {server: "S:server", reads: []string{"SQLCMDSERVER"},
		plain: "U:user-name P:password d:database-name q:initial-query Q:query i:input-file o:output-file v:variables s:s w:w a:a c:c t:t l:l m:m y:y Y:Y h:h H:H K:K f:f V:V"},
	"cqlsh": {operand: leadingOperand, reads: []string{"CQLSH_HOST"},
		plain: "u:username p:password k:keyspace f:file e:execute t:tty encoding cqlversion protocol-version request-timeout connect-timeout execute-timeout"},
	"clickhouse":        clickhouseClient,
	"clickhouse-client": clickhouseClient,
	"cockroach":         {server: "host url", reads: []string{"COCKROACH_URL", "COCKROACH_HOST"}, plain: "e:execute f:file d:database u:user p:port certs-dir format set"},
	"usql":              {operand: urlOperand, plain: "c:command f:file o:out v:set P:pset F:field-separator R:record-separator T:table-attr"},
}

var clickhouseClient = databaseClient{
	server: "h:host", operand: urlOperand, reads: []string{"CLICKHOUSE_HOST"}, plain: "u:user d:database q:query f:format port password queries-file",
}

func leadingOperand(at int, word string) string {
	if at > 0 {
		return ""
	}
	return word
}

func urlOperand(_ int, word string) string {
	if !strings.Contains(word, "://") {
		return ""
	}
	return word
}

// clusterNode is the server in "redis-cli --cluster call host:port flushall".
var clusterNode = regexp.MustCompile(`^[\w.\[\]:-]+:\d+$`)

func clusterOperand(at int, word string) string {
	if at > 2 || !clusterNode.MatchString(word) {
		return ""
	}
	return word
}

// mongoOperand reads "host/name", "host:port" and an address. A word without a
// dot or a colon is the name of a database here, and one like wipe.js a script.
func mongoOperand(at int, word string) string {
	switch path.Ext(word) {
	case ".js", ".mjs", ".cjs", ".mongodb":
		return ""
	}
	if strings.Contains(word, "://") || at > 0 {
		return urlOperand(at, word)
	}
	server, _, named := strings.Cut(word, "/")
	if named || strings.ContainsAny(server, ".:") || strings.HasPrefix(word, computedWord) {
		return server
	}
	return ""
}

// clientLine is what the words of a client say of its server.
type clientLine struct {
	servers  []string // values of its server options
	database string   // the last value of its database option
	operands []string
}

func (cl databaseClient) read(words []string) (line clientLine) {
	spec := cliSpec{short: map[byte]string{}, value: map[string]optRole{}, equals: true, pflag: true}
	for role, list := range map[optRole]string{roleServer: cl.server, roleDatabase: cl.database, rolePlain: cl.plain} {
		for option := range strings.FieldsSeq(list) {
			letter, name, both := strings.Cut(option, ":")
			if both {
				spec.short[letter[0]] = name
			} else {
				name = letter
			}
			spec.value[name] = role
		}
	}
	tokens := make([]string, len(words))
	for i, word := range words {
		tokens[i] = cl.withoutSecret(spec, inFull(spec, word))
	}
	walkCLI(spec, tokens, cliVisitor{
		option: func(_ string, role optRole, value string) {
			switch role {
			case roleServer:
				line.servers = append(line.servers, value)
			case roleDatabase:
				line.database = value
			}
		},
		operand: func(token string) { line.operands = append(line.operands, token) },
		invalid: func(string) {}, // an option without a value of its own
	})
	return line
}

// inFull writes out a long option of which only the start is given, as the
// clients accept it when no other option starts so.
func inFull(spec cliSpec, word string) string {
	start, long := strings.CutPrefix(word, "--")
	name, value, attached := strings.Cut(start, "=")
	if _, known := spec.value[name]; !long || known || name == "" {
		return word
	}
	found := ""
	for option := range spec.value {
		if len(option) > 1 && strings.HasPrefix(option, name) {
			if found != "" {
				return word
			}
			found = option
		}
	}
	switch {
	case found == "":
		return word
	case attached:
		return "--" + found + "=" + value
	}
	return "--" + found
}

// withoutSecret takes the password out of "-psecret", whose letters are no
// options.
func (cl databaseClient) withoutSecret(spec cliSpec, word string) string {
	if !cl.secret || !strings.HasPrefix(word, "-") || strings.HasPrefix(word, "--") {
		return word
	}
	for i := 1; i < len(word); i++ {
		if word[i] == 'p' {
			return cmp.Or(strings.TrimSuffix(word[:i], "-"), "-p")
		}
		if _, takesRest := spec.short[word[i]]; takesRest {
			break
		}
	}
	return word
}

// server is the server that a program uses with these words, or "" when
// neither they nor a variable it reads name one.
func (d *databaseCall) server(tool string, words []string) string {
	d.leads = ""
	cl, known := databaseClients[tool]
	if !known {
		return d.addressAmong(tool, words)
	}
	line := cl.read(words)
	if cl.libpq {
		return d.libpqServer(cl, line)
	}
	named := line.servers
	for i, word := range line.operands {
		if word = d.filled(word); cl.operand != nil {
			named = append(named, cl.operand(i, word))
		}
	}
	for _, word := range words { // of an option that the table does not know
		if word = d.filled(word); wholeAddress.MatchString(word) && !d.isHere(d.place(word)) {
			named = append(named, word)
		}
	}
	here := ""
	for _, value := range named {
		host := d.place(value)
		if host != "" && !d.isHere(host) {
			return host
		}
		here = cmp.Or(here, host)
	}
	if here != "" {
		return here
	}
	for _, name := range cl.reads {
		if host := d.place(d.variable(name)); host != "" {
			d.leads = name
			return host
		}
	}
	if contains(sqlClients, tool) && slices.ContainsFunc(line.operands, func(word string) bool { return strings.HasPrefix(d.filled(word), computedWord) }) {
		return atRunTime // it may be an option
	}
	return ""
}

// libpqServer finds the server as libpq does: a connection string wins over the
// options, an address over a name, and both over the variables.
func (d *databaseCall) libpqServer(cl databaseClient, line clientLine) string {
	database := line.database
	if database == "" && cl.operand != nil && len(line.operands) > 0 {
		database = line.operands[0]
	}
	database = d.filled(database)
	said, option := d.connectionString(database), ""
	if len(line.servers) > 0 {
		option = line.servers[len(line.servers)-1]
	}
	if said["hostaddr"] != "" {
		return d.place(said["hostaddr"])
	}
	if said["service"] != "" || d.variable("PGSERVICE") != "" {
		return atRunTime // its settings are in a file or at a server, and may hold an address that wins
	}
	if host := d.place(d.variable("PGHOSTADDR")); host != "" {
		d.leads = "PGHOSTADDR"
		return host
	}
	if host := d.place(cmp.Or(said["host"], option)); host != "" {
		return host
	}
	if strings.HasPrefix(database, computedWord) {
		return atRunTime
	}
	if host := d.place(d.variable("PGHOST")); host != "" {
		d.leads = "PGHOST"
		return host
	}
	if _, address := said["host"]; address {
		return "localhost" // postgres:///shop
	}
	return ""
}

// connectionString reads what libpq takes for one in the name of a database: an
// address, or words such as "host=db dbname='my shop'". The last of a word
// counts.
func (d *databaseCall) connectionString(text string) map[string]string {
	if strings.HasPrefix(text, "postgres://") || strings.HasPrefix(text, "postgresql://") {
		host, query := addressServer(strings.ReplaceAll(text, anyPart, hiddenPart), d.isHere)
		return map[string]string{"host": host, "hostaddr": query.Get("hostaddr"), "service": query.Get("service")}
	}
	said := map[string]string{}
	for {
		name, rest, ok := strings.Cut(text, "=")
		if !ok {
			return said
		}
		rest = strings.TrimLeft(rest, " \t\r\n")
		quoted := strings.HasPrefix(rest, "'")
		if quoted {
			rest = rest[1:]
		}
		var value strings.Builder
		end := 0
		for ; end < len(rest); end++ {
			if rest[end] == '\\' && end+1 < len(rest) {
				end++
			} else if quoted && rest[end] == '\'' || !quoted && strings.IndexByte(" \t\r\n", rest[end]) >= 0 {
				break
			}
			value.WriteByte(rest[end])
		}
		said[strings.TrimSpace(name)] = value.String()
		text = rest[min(end+1, len(rest)):]
	}
}

// addressOption matches the options that give a migration tool its address.
var addressOption = regexp.MustCompile(`(?i)^--?(?:[\w-]*(?:url|uri|dsn|database|connection(?:-?string)?)|u|D)$`)

// wholeAddress is a word that is an address and nothing else.
var wholeAddress = regexp.MustCompile(`^(?:jdbc:)?` + databaseURL.String() + `$`)

// addressAmong is the server that the words of a migration tool name. An
// address inside other text, as in code, can only show that one is elsewhere.
func (d *databaseCall) addressAmong(tool string, words []string) string {
	here := ""
	for i, word := range words {
		option, value := "", word
		if strings.HasPrefix(word, "-") {
			option, value, _ = strings.Cut(word, "=")
		} else if i > 0 && strings.HasPrefix(words[i-1], "-") && !strings.Contains(words[i-1], "=") {
			option = words[i-1]
		}
		value = d.filled(value)
		host, given := "", addressOption.MatchString(option) || tool == "goose"
		switch address := databaseURL.FindString(value); {
		case address != "":
			host, given = d.place(address), given && wholeAddress.MatchString(value)
		case isComputed(value) && given:
			host = d.place(value)
		case option == "--host" || option == "-h":
			host, given = d.place(value), option == "--host"
		case tool == "goose":
			host = d.place(d.connectionString(value)["host"])
		}
		if host != "" && !d.isHere(host) {
			return host
		}
		if given {
			here = cmp.Or(here, host)
		}
	}
	return here
}

const (
	// anyPart stands for a part of a word that nobody can look up, and
	// hiddenPart for the same where an address is taken apart.
	anyPart    = computedWord + computedWord
	hiddenPart = "$computed"
)

// variablePart is a variable in the written form of a word, see wordTok.
var variablePart = regexp.MustCompile(`\x00([A-Za-z_]\w*)?(?:\x01([^\x00]*))?\x00`)

// filled puts what is known of its variables into a word, and anyPart for the
// others.
func (d *databaseCall) filled(word string) string {
	const maxParts = 64
	for range 3 { // a value may name a variable too
		if !isComputed(word) || word == anyPart {
			return word
		}
		if strings.Count(word, computedWord) > maxParts || len(word) > maxValueBytes {
			return anyPart
		}
		word = variablePart.ReplaceAllStringFunc(word, func(part string) string {
			match := variablePart.FindStringSubmatch(part)
			name, instead := match[1], match[2]
			if name == "" {
				return anyPart
			}
			value := d.variable(name)
			if value == "" && !d.contained {
				value = d.settings()[name]
			}
			switch {
			case value == atRunTime:
				return anyPart
			case value != "" || instead != "" || d.contained:
				return cmp.Or(value, instead)
			}
			return anyPart
		})
	}
	return variablePart.ReplaceAllLiteralString(word, anyPart)
}

// shown is a word as a reason shows it: a variable by its name.
func shown(word string) string {
	return variablePart.ReplaceAllStringFunc(word, func(part string) string {
		if name := variablePart.FindStringSubmatch(part)[1]; name != "" {
			return "$" + name
		}
		return "$(...)"
	})
}

// place is the server in an address or in the name of one, or atRunTime when
// that part of it is not known.
func (d *databaseCall) place(value string) string {
	value = d.filled(value)
	if value == "" || value == atRunTime {
		return value
	}
	if strings.HasPrefix(value, computedWord) {
		return atRunTime
	}
	value = strings.ReplaceAll(value, anyPart, hiddenPart)
	host := ""
	if strings.Contains(value, "://") {
		host = addressHost(value, d.isHere)
	} else {
		host = serverIn(value, d.isHere)
		if at := strings.LastIndexByte(value, '@'); at >= 0 && !strings.Contains(value[at:], host) && !d.isHere(host) {
			host = unreadServer // a part of what stands before the server
		}
	}
	if strings.Contains(host, hiddenPart) {
		return atRunTime
	}
	return host
}

var sqlServerPrefix = regexp.MustCompile(`^(?:tcp|np|lpc|admin):`)

// serverIn is the server in "db:5432", "rs0/a:27017,b:27017", "[::1]:5432" or
// "tcp:db,1433". Of several it is the first that is not on this computer.
func serverIn(value string, here func(string) bool) string {
	if strings.HasPrefix(value, "/") {
		return value
	}
	if plain := sqlServerPrefix.ReplaceAllString(value, ""); plain != value || strings.Contains(value, `\`) || value == "." || strings.HasPrefix(value, "(") {
		server, _, _ := strings.Cut(strings.TrimLeft(plain, `\`), `\`)
		if value, _, _ = strings.Cut(server, ","); value == "." || value == "(local)" || value == "(localdb)" {
			return "localhost"
		}
	}
	if _, members, ok := strings.Cut(value, "/"); ok { // of a replica set
		value = members
	}
	servers := strings.Split(value, ",")
	for i, server := range servers {
		if inner, bracketed := strings.CutPrefix(server, "["); bracketed {
			servers[i], _, _ = strings.Cut(inner, "]")
		} else if strings.Count(server, ":") == 1 {
			servers[i], _, _ = strings.Cut(server, ":")
		}
		if i > 0 && strings.Trim(servers[i], "0123456789") == "" { // "db,1433"
			servers[i] = servers[0]
		}
	}
	return firstElsewhere(servers, here)
}

// emptying is a command that empties a database, inside another.
type emptying struct {
	does  string // what it does, or "" when it empties nothing
	tool  string
	words []string          // of the tool
	set   map[string]string // variables set for it
	at    int               // where it stands among the words that were looked at
}

// innerCommand is one command of a text for a shell.
type innerCommand struct {
	words []string
	set   map[string]string
}

// commandsIn lists the commands in a text that a shell runs, each with the
// variables set before it. A text that no shell can read is cut at its spaces.
func (d *databaseCall) commandsIn(text string) (commands []innerCommand) {
	const kept = "\uE004" // the parser drops NUL bytes
	cut := []innerCommand{{words: strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n;&|()\"'", r) })}}
	if !d.c.work.spend(len(text)) || nestsTooDeep(text) {
		return cut
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(strings.ReplaceAll(text, anyPart, kept)), "")
	if err != nil {
		return cut
	}
	word := func(word *syntax.Word) string {
		return strings.ReplaceAll(writtenWord(word, nil), kept, anyPart)
	}
	set, prefixes := map[string]string{}, map[*syntax.Assign]bool{}
	give := func(into map[string]string, assign *syntax.Assign) {
		if assign.Name != nil && assign.Value != nil {
			into[assign.Name.Value] = word(assign.Value)
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			if !prefixes[n] {
				give(set, n)
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			if !d.c.work.spend(copyWork * len(set)) {
				return false
			}
			command := innerCommand{set: maps.Clone(set)}
			for _, assign := range n.Assigns {
				prefixes[assign] = true
				give(command.set, assign)
			}
			for _, arg := range n.Args {
				command.words = append(command.words, word(arg))
			}
			commands = append(commands, command)
		}
		return true
	})
	return commands
}

// containerVariable matches the option that gives a container a variable, with
// the value when it stands in the same word.
var containerVariable = regexp.MustCompile(`(?s)^(?:-[dit]*e=?|--env(?:=|$))(.*)$`)

// inside is the call as the container sees it that is started with options:
// with the variables they set, and nothing of this project.
func (d *databaseCall) inside(options []string, set map[string]string) *databaseCall {
	inner := &databaseCall{c: d.c, given: map[string]string{}, contained: true}
	for i, option := range options {
		match := containerVariable.FindStringSubmatch(option)
		if match == nil {
			continue
		}
		variable := match[1]
		if variable == "" && i+1 < len(options) {
			variable = options[i+1]
		}
		name, value, valued := strings.Cut(variable, "=")
		if !valued { // it is handed on from here
			value = d.variable(name)
		}
		inner.given[name] = d.filled(value)
	}
	maps.Copy(inner.given, set)
	return inner
}
