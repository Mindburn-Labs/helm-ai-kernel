package shellscan

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The text "drop table" or "truncate table" anywhere in a typed line asks for a
// decision, because a program that is not known may run it. Two plain uses of it
// run nothing that matters: a search for the words, and a client that is told on
// its own command line to use a database on this computer.

// statementNeedles are the needles that name a statement.
var statementNeedles = []string{"drop table", "truncate table"}

var (
	// textSearches print the lines that hold their pattern, and lineReaders what
	// they are given.
	textSearches = names("grep egrep fgrep rg")
	lineReaders  = names("grep egrep fgrep head tail wc uniq cut tr cat nl")
	// localClients take a statement and a server.
	localClients = names("psql mysql mariadb sqlite3")
	// forwarders can make a port of this computer lead to another one.
	forwarders = names("ssh autossh sshuttle kubectl oc fly flyctl cloud-sql-proxy cloud_sql_proxy gcloud aws az heroku railway socat ncat nc ngrok chisel tsh")
	// startsMore are options with which a search starts a program.
	startsMore = regexp.MustCompile(`^(?:--pre(?:$|=|-)|--hostname-bin|--open|-\w*O)`)
	// leavesServer are words with which a client goes to another server, starts a
	// program or reads statements that are not in the line.
	leavesServer = regexp.MustCompile(`(?i)\\|\b(?:connect|system|source)\b|(?m:^\s*\.)|^-\w*f|^--(?:file|init|cmd)|^-(?:init|cmd)|\b(?:edit|load_extension|writefile)\s*\(`)
)

// withoutPlainStatements is the typed text without the words of the searches and
// the local clients in it. It is raw when the line cannot be read.
func (c *collector) withoutPlainStatements(raw string) string {
	if nestsTooDeep(raw) {
		return raw
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(raw), "")
	if err != nil {
		return raw
	}
	if changesPrograms(file) {
		return raw
	}
	text := []byte(raw)
	var read func(stmt *syntax.Stmt, shown bool)
	read = func(stmt *syntax.Stmt, shown bool) {
		if stmt.Background || stmt.Coprocess || slices.ContainsFunc(stmt.Redirs, func(r *syntax.Redirect) bool { return !discards(r) }) {
			return
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			if cmd.Op == syntax.AndStmt || cmd.Op == syntax.OrStmt {
				read(cmd.X, shown)
				read(cmd.Y, shown)
			} else if cmd.Op == syntax.Pipe {
				read(cmd.X, shown && onlyReadsLines(cmd.Y))
				read(cmd.Y, shown)
			}
		case *syntax.CallExpr:
			args, plain := plainWordsOf(cmd)
			given := maps.Clone(c.given)
			defer func() { c.given = given }()
			for _, assign := range cmd.Assigns {
				c.giveVariable(assign)
			}
			if plain && (shown && len(cmd.Assigns) == 0 && searchesText(args) || !c.forwards && c.usesLocalDatabase(args)) {
				for _, word := range cmd.Args[1:] {
					for i := word.Pos().Offset(); i < word.End().Offset(); i++ {
						text[i] = ' '
					}
				}
			}
		}
	}
	for _, stmt := range file.Stmts {
		read(stmt, true)
	}
	return string(text)
}

// changesPrograms reports a line in which a name may stand for another program
// than the usual one, or what is printed may go elsewhere.
func changesPrograms(file *syntax.File) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.FuncDecl:
			found = true
		case *syntax.Assign:
			found = found || n.Name == nil || n.Name.Value == "PATH" || n.Name.Value == "RIPGREP_CONFIG_PATH"
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				name := resolveWord(n.Args[0])
				found = found || name.dynamic || slices.Contains([]string{"alias", "hash", "enable", "eval", "source", ".", "exec"}, name.text)
			}
		}
		return !found
	})
	return found
}

// discards reports a redirect that keeps nothing: to /dev/null, or of one output
// to the other.
func discards(r *syntax.Redirect) bool {
	if r.Op == syntax.DplOut { // ">&2", while ">&name" writes a file
		return slices.Contains([]string{"1", "2", "-"}, r.Word.Lit())
	}
	return (r.Op == syntax.RdrOut || r.Op == syntax.RdrAll) && r.Word.Lit() == "/dev/null"
}

// plainWordsOf gives the words of a call, when all of them are written out.
func plainWordsOf(call *syntax.CallExpr) (args []wordTok, plain bool) {
	for _, word := range call.Args {
		tok := resolveWord(word)
		if tok.dynamic {
			return nil, false
		}
		args = append(args, tok)
	}
	return args, len(args) > 0
}

// onlyReadsLines reports a side of a pipeline that shows what it is given and
// does nothing else with it.
func onlyReadsLines(stmt *syntax.Stmt) bool {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || slices.ContainsFunc(stmt.Redirs, func(r *syntax.Redirect) bool { return !discards(r) }) {
		return false
	}
	args, plain := plainWordsOf(call)
	if !plain || len(call.Assigns) > 0 {
		return false
	}
	switch name := args[0].text; {
	case name == "sort": // -o writes, and --compress-program starts a program
		return !slices.ContainsFunc(args[1:], func(tok wordTok) bool {
			return strings.HasPrefix(tok.text, "--") || strings.HasPrefix(tok.text, "-") && strings.ContainsAny(tok.text, "oST")
		})
	case name == "uniq": // its second operand is written
		return !slices.ContainsFunc(args[1:], func(tok wordTok) bool { return !strings.HasPrefix(tok.text, "-") })
	default:
		return contains(lineReaders, name)
	}
}

// searchesText reports a call that looks for text and starts no program.
func searchesText(args []wordTok) bool {
	if args[0].text == "git" {
		if len(args) < 2 || args[1].text != "grep" {
			return false
		}
		args = args[1:]
	} else if !contains(textSearches, args[0].text) {
		return false
	}
	return !slices.ContainsFunc(args[1:], func(tok wordTok) bool { return startsMore.MatchString(tok.text) })
}

// usesLocalDatabase reports a typed client whose own words or variables say that
// its database is on this computer. A server that only the project's settings
// name does not count, and neither does a client's habit to look here.
func (c *collector) usesLocalDatabase(args []wordTok) bool {
	if c.remote || c.script != nil || len(args) == 0 {
		return false
	}
	tool := args[0].text
	if tool != "dropdb" && !contains(localClients, tool) || slices.ContainsFunc(args[1:], func(tok wordTok) bool { return tok.dynamic || leavesServer.MatchString(tok.text) && tool != "dropdb" }) {
		return false
	}
	if tool == "sqlite3" { // its database is a file
		at := slices.IndexFunc(args[1:], func(tok wordTok) bool { return !strings.HasPrefix(tok.text, "-") })
		return at >= 0 && !strings.Contains(args[1+at].text, "://")
	}
	d := c.databaseCall()
	return d.isHere(d.server(tool, databaseWords(args[1:])))
}

// mayForward reports a line that may lead a port of this computer to another
// one: it starts something that goes on beside it, or names a program for it.
func mayForward(file *syntax.File) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			found = found || n.Background || n.Coprocess
		case *syntax.Word:
			for word := range strings.FieldsSeq(resolveWord(n).text) {
				found = found || contains(forwarders, path.Base(word))
			}
		}
		return !found
	})
	return found
}
