package shellscan

import (
	"fmt"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

// This file reads the plain part of PowerShell: programs and well-known
// cmdlets with arguments that are written out, in pipelines and one after the
// other. It writes them as the POSIX command line that touches the same files
// and addresses, which is then classified as any other. Everything else, a
// variable the text sets, a script block, a method call, a type, a computed
// command or a cmdlet it does not know, is a problem the caller refuses.

// FromPowerShell returns the POSIX command line for a PowerShell command, or
// the reason it cannot be read.
func FromPowerShell(command string) (posix, problem string) {
	return fromPowerShell(command, runtime.GOOS == "windows")
}

// fromPowerShell takes names such as rm for cmdlets on Windows only. PowerShell
// elsewhere leaves them to the programs of that name.
func fromPowerShell(command string, windows bool) (posix, problem string) {
	p := &psReader{text: strings.ReplaceAll(command, "\r\n", "\n"), windows: windows}
	for p.problem == "" && p.at < len(p.text) {
		p.statement()
	}
	if p.problem != "" {
		return "", p.problem
	}
	return strings.TrimSpace(p.out.String()), ""
}

type psReader struct {
	text    string
	at      int
	out     strings.Builder
	problem string
	windows bool
	piped   bool // the command gets what the one before it puts out
	feeds   bool // the next command gets what this one puts out
}

// psWord is one argument: literal text, and the environment variables in it.
type psWord struct {
	parts  []psPart
	quoted bool
	filter bool // the block of a Where-Object
}

type psPart struct {
	text     string
	variable bool
}

func (w psWord) literal() (string, bool) {
	var text strings.Builder
	for _, part := range w.parts {
		if part.variable {
			return "", false
		}
		text.WriteString(part.text)
	}
	return text.String(), true
}

func (p *psReader) fail(format string, args ...any) {
	if p.problem == "" {
		p.problem = fmt.Sprintf(format, args...)
	}
}

// statement reads one command and the separator after it.
func (p *psReader) statement() {
	var words []psWord
	var redirects strings.Builder
	called := false
	end := func(separator string) {
		if len(words) > 0 {
			p.feeds = separator == "|"
			p.command(words, called)
			p.out.WriteString(redirects.String())
		} else if redirects.Len() > 0 || called || separator == "|" || separator == "&&" || separator == "||" {
			p.fail("a command is missing")
		}
		if len(words) > 0 || separator == "\n" {
			p.out.WriteString(separator)
		}
		p.piped = separator == "|"
	}
	for p.problem == "" {
		rest := p.text[p.at:]
		switch {
		case rest == "":
			end("\n")
			return
		case rest[0] == ' ' || rest[0] == '\t':
			p.at++
		case strings.HasPrefix(rest, "`\n"):
			p.at += 2
		case rest[0] == '#':
			if line := strings.IndexByte(rest, '\n'); line >= 0 {
				p.at += line
			} else {
				p.at = len(p.text)
			}
		case rest[0] == '\n' || rest[0] == ';':
			p.at++
			end("\n")
			return
		case strings.HasPrefix(rest, "||") || strings.HasPrefix(rest, "&&"):
			p.at += 2
			end(" " + rest[:2] + " ")
			return
		case rest[0] == '|':
			p.at++
			end("|")
			return
		case rest[0] == '&' && len(words) == 0 && !called:
			p.at++
			called = true
		case rest[0] == '{' && len(words) == 1 && isPSFilter(words[0]):
			p.filterBlock()
			words = append(words, psWord{filter: true})
		default:
			if match := psRedirect.FindStringSubmatch(rest); match != nil {
				p.at += len(match[0])
				p.redirect(&redirects, match[1], match[2])
				continue
			}
			if word, ok := p.word(); ok {
				words = append(words, word)
			}
		}
	}
}

var psRedirect = regexp.MustCompile(`^([0-9*]?)(>{1,2}(?:&1)?)`)

func (p *psReader) redirect(out *strings.Builder, stream, operator string) {
	if strings.HasSuffix(operator, "&1") {
		out.WriteString(" 2>&1")
		return
	}
	p.at += len(p.text[p.at:]) - len(strings.TrimLeft(p.text[p.at:], " \t"))
	if strings.HasPrefix(strings.ToLower(p.text[p.at:]), "$null") {
		p.at += len("$null")
		out.WriteString(" 2>/dev/null")
		return
	}
	target, ok := p.word()
	if !ok {
		p.fail("a redirect names no file")
		return
	}
	if stream == "*" || stream == "1" {
		stream = ""
	}
	p.refuseDrive(target)
	out.WriteString(" " + stream + operator + " " + p.render(target, true))
}

// psDrive begins a path that is no file: a variable, a function or an alias of
// the session, which a later word may run, or a path that names its provider.
var psDrive = regexp.MustCompile(`^[A-Za-z][\w.\\-]+:`)

func (p *psReader) refuseDrive(target psWord) {
	name := ""
	for _, part := range target.parts {
		if part.variable {
			break
		}
		name += part.text
	}
	if drive := psDrive.FindString(name); drive != "" {
		p.fail("it changes %.40s, which is not a folder of files", drive)
	}
}

// psVariables are the variables that name the same thing everywhere.
var psVariables = map[string]string{
	"home": "HOME", "env:home": "HOME", "env:userprofile": "HOME", "pwd": "PWD", "psscriptroot": "PWD",
	"env:temp": "TMPDIR", "env:tmp": "TMPDIR",
}

var psVariable = regexp.MustCompile(`^\$(?:\{([\w:]+)\}|((?:[eE][nN][vV]:)?\w+))`)

// variable reads a reference to an environment variable.
func (p *psReader) variable(text string) (part psPart, length int, ok bool) {
	match := psVariable.FindStringSubmatch(text)
	if match == nil {
		p.fail("it computes a value")
		return part, 0, false
	}
	name := strings.ToLower(match[1] + match[2])
	if known, found := psVariables[name]; found {
		return psPart{known, true}, len(match[0]), true
	}
	if name == "true" || name == "false" {
		return psPart{name, false}, len(match[0]), true
	}
	if variable, found := strings.CutPrefix(name, "env:"); found {
		return psPart{strings.ToUpper(variable), true}, len(match[0]), true
	}
	p.fail("it uses the variable $%.40s", name)
	return part, 0, false
}

// word reads one argument. An array written with commas is one word for each
// of its values.
func (p *psReader) word() (word psWord, ok bool) {
	var literal strings.Builder
	flush := func() {
		if literal.Len() > 0 {
			word.parts = append(word.parts, psPart{literal.String(), false})
			literal.Reset()
		}
	}
	start := p.at
	for p.at < len(p.text) && p.problem == "" {
		switch ch := p.text[p.at]; ch {
		case ' ', '\t', '\n', ';', '|':
			flush()
			return word, true
		case ',':
			p.at++
			flush()
			return word, p.at > start+1
		case '\'':
			word.quoted = word.quoted || p.at == start
			literal.WriteString(p.single())
		case '"':
			word.quoted = word.quoted || p.at == start
			flush()
			word.parts = append(word.parts, p.double()...)
		case '$':
			flush()
			part, length, known := p.variable(p.text[p.at:])
			if !known {
				return word, false
			}
			if next := p.text[p.at+length:]; next != "" && (next[0] == '.' && len(next) > 1 && next[1] >= 'A' || next[0] == '[') {
				p.fail("it reads a property of a value")
			}
			word.parts = append(word.parts, part)
			p.at += length
		case '>':
			if flush(); p.at > start {
				return word, true
			}
			p.fail("it holds %q, which is not read", ch)
		case '`', '(', ')', '{', '}', '<', '&':
			p.fail("it holds %q, which is not read", ch)
		case '@', '[':
			if p.at == start {
				p.fail("it holds %q, which is not read", ch)
			}
			literal.WriteByte(ch)
			p.at++
		default:
			r, size := utf8.DecodeRuneInString(p.text[p.at:])
			if unicode.IsControl(r) || unicode.IsSpace(r) || r == utf8.RuneError || strings.ContainsRune(psSingleQuotes+psDoubleQuotes, r) || p.at == start && strings.ContainsRune(psDashes, r) {
				p.fail("it holds the character %q, which is not read", r)
			}
			literal.WriteString(p.text[p.at : p.at+size])
			p.at += size
		}
	}
	flush()
	return word, p.problem == "" && p.at > start
}

// PowerShell takes these for the plain quotes and the hyphen.
const (
	psSingleQuotes = "\u2018\u2019\u201a\u201b"
	psDoubleQuotes = "\u201c\u201d\u201e"
	psDashes       = "\u2013\u2014\u2015"
)

func (p *psReader) single() string {
	var text strings.Builder
	for p.at++; p.at < len(p.text); p.at++ {
		if p.text[p.at] != '\'' {
			text.WriteByte(p.text[p.at])
			continue
		}
		p.at++
		if p.at >= len(p.text) || p.text[p.at] != '\'' {
			if strings.ContainsAny(text.String(), psSingleQuotes) {
				p.fail("it holds a typographic quote, which is not read")
			}
			return text.String()
		}
		text.WriteByte('\'')
	}
	p.fail("a quote is not closed")
	return ""
}

func (p *psReader) double() []psPart {
	var parts []psPart
	var text strings.Builder
	for p.at++; p.at < len(p.text) && p.problem == ""; {
		switch ch := p.text[p.at]; {
		case ch == '"' && strings.HasPrefix(p.text[p.at:], `""`):
			text.WriteByte('"')
			p.at += 2
		case ch == '"':
			p.at++
			parts = append(parts, psPart{text.String(), false})
			for _, part := range parts {
				if strings.ContainsAny(part.text, psDoubleQuotes) {
					p.fail("it holds a typographic quote, which is not read")
				}
			}
			return parts
		case ch == '`':
			if p.at+1 >= len(p.text) || !strings.ContainsRune("nrt\"$'`", rune(p.text[p.at+1])) {
				p.fail("it holds an escape that is not read")
				return nil
			}
			text.WriteString(map[byte]string{'n': "\n", 'r': "\r", 't': "\t"}[p.text[p.at+1]])
			if strings.IndexByte("nrt", p.text[p.at+1]) < 0 {
				text.WriteByte(p.text[p.at+1])
			}
			p.at += 2
		case ch == '$' && p.at+1 < len(p.text) && strings.IndexByte("\" .,:/\\%)", p.text[p.at+1]) < 0:
			part, length, known := p.variable(p.text[p.at:])
			if !known {
				return nil
			}
			parts = append(parts, psPart{text.String(), false}, part)
			text.Reset()
			p.at += length
		default:
			text.WriteByte(ch)
			p.at++
		}
	}
	p.fail("a quote is not closed")
	return nil
}

func isPSFilter(word psWord) bool {
	name, _ := word.literal()
	name = strings.ToLower(name)
	return name == "where-object" || name == "where" || name == "?"
}

// psComparison is a part of a filter that compares the properties of what
// comes down the pipeline with values written out. A method call is none.
var psComparison = regexp.MustCompile(`^(?:\s+|\$_(?:\.\w+)*|\$(?i:true|false|null)\b|-\w+|'[^']*'|"[^"$` + "`" + `]*"|[\d.]+\w{0,2}|[()!])`)

func (p *psReader) filterBlock() {
	property := false
	for p.at++; p.at < len(p.text); {
		if p.text[p.at] == '}' {
			p.at++
			return
		}
		match := psComparison.FindString(p.text[p.at:])
		if match == "" || match == "(" && property {
			break
		}
		property = match[0] == '$' || match[0] == '\'' || match[0] == '"' || match == ")"
		p.at += len(match)
	}
	p.fail("it holds a script block that is not a plain comparison")
}

// render writes a word for a POSIX shell. A path is written with forward
// slashes and keeps its wildcards; both are how a cmdlet reads one.
func (p *psReader) render(word psWord, asPath bool) string {
	var out strings.Builder
	for i, part := range word.parts {
		if part.variable {
			out.WriteString(`"$` + part.text + `"`)
			continue
		}
		text := part.text
		if asPath && !strings.Contains(text, "://") {
			text = slashPath(text)
			if i == 0 && (text == "~" || strings.HasPrefix(text, "~/")) {
				out.WriteByte('~')
				text = text[1:]
			}
		}
		for text != "" {
			plain := text
			if at := strings.IndexAny(text, "*?["); asPath && at >= 0 {
				plain = text[:at]
			}
			if plain != "" {
				quoted, err := syntax.Quote(plain, syntax.LangBash)
				if err != nil {
					p.fail("it holds text that is not read")
					return ""
				}
				out.WriteString(quoted)
			}
			if text = text[len(plain):]; text != "" {
				out.WriteByte(text[0])
				text = text[1:]
			}
		}
	}
	if out.Len() == 0 {
		return "''"
	}
	return out.String()
}

// psCmdlet says how a cmdlet is written for a POSIX shell. Parameters are
// named with what is put before their value: nothing for a file or an address
// the command is given, an option, or psIgnored for one that names none.
type psCmdlet struct {
	command  string
	values   map[string]string
	switches map[string]string
	// operands are the parameters that arguments without a name are for, in
	// order; the last one takes what is left.
	operands []string
	loose    bool // it only shapes what comes down the pipeline
}

const psIgnored = "-"

func psParams(files, ignored string) map[string]string {
	params := map[string]string{}
	for name := range strings.FieldsSeq(files) {
		params[name] = ""
	}
	for name := range strings.FieldsSeq(ignored) {
		params[name] = psIgnored
	}
	return params
}

func psSwitches(ignored string, options ...string) map[string]string {
	switches := map[string]string{}
	for name := range strings.FieldsSeq(ignored) {
		switches[name] = ""
	}
	for i := 0; i+1 < len(options); i += 2 {
		switches[options[i]] = options[i+1]
	}
	return switches
}

// psCmdlets are the cmdlets that are read, by the first of their names.
var psCmdlets = func() map[string]*psCmdlet {
	cmdlets := map[string]*psCmdlet{}
	add := func(all string, cmdlet psCmdlet) {
		for name := range strings.FieldsSeq(all) {
			cmdlets[name] = &cmdlet
		}
	}
	path := []string{"path"}
	add("get-childitem gci dir ls", psCmdlet{command: "ls", operands: path,
		values:   psParams("path literalpath", "filter include exclude depth attributes"),
		switches: psSwitches("recurse force file directory name hidden system readonly followsymlink")})
	add("get-content gc cat type", psCmdlet{command: "cat", operands: path,
		values:   psParams("path literalpath", "totalcount head first tail last encoding readcount delimiter filter include exclude"),
		switches: psSwitches("raw wait force asbytestream")})
	grep := psParams("path literalpath", "include exclude context encoding")
	grep["pattern"] = "-e"
	add("select-string sls", psCmdlet{command: "grep", operands: []string{"pattern", "path"}, values: grep,
		switches: psSwitches("simplematch casesensitive quiet list allmatches notmatch noemphasis raw")})
	add("get-item gi test-path resolve-path rvpa convert-path cvpa split-path get-filehash get-acl get-itemproperty gp", psCmdlet{command: "stat", operands: path,
		values:   psParams("path literalpath", "pathtype algorithm name filter include exclude"),
		switches: psSwitches("force isvalid leaf leafbase extension parent noqualifier qualifier relative isabsolute audit")})
	add("join-path", psCmdlet{command: "echo", operands: []string{"path"}, values: psParams("path childpath", ""), switches: psSwitches("resolve")})
	add("get-location gl pwd", psCmdlet{command: "pwd"})
	add("set-location sl cd chdir push-location pushd", psCmdlet{command: "cd", operands: path, values: psParams("path literalpath", ""), switches: psSwitches("passthru")})
	add("pop-location popd", psCmdlet{command: "popd"})
	add("write-output echo write write-host", psCmdlet{command: "echo", operands: []string{"object"},
		values: psParams("object inputobject", "foregroundcolor backgroundcolor separator"), switches: psSwitches("nonewline noenumerate")})
	add("select-object select sort-object sort measure-object measure format-table ft format-list fl format-wide fw out-string oss "+
		"out-host oh out-null out-default convertfrom-json convertto-json convertfrom-csv convertto-csv group-object group get-unique gu "+
		"get-member gm where-object where ?", psCmdlet{command: "cat", loose: true})
	add("get-date get-process gps ps get-command gcm get-help help man get-host get-module gmo get-alias gal get-history get-psdrive "+
		"get-computerinfo get-service gsv get-culture get-verb start-sleep sleep clear-host cls clear", psCmdlet{command: "true", loose: true})
	add("set-content add-content ac out-file clear-content clc tee-object tee", psCmdlet{command: "tee", operands: []string{"path", "value"},
		values:   psParams("path literalpath filepath", "value encoding inputobject width variable delimiter"),
		switches: psSwitches("force nonewline append noclobber passthru asbytestream")})
	item := psParams("path", "value")
	item["name"], item["itemtype"], item["type"] = "", "", ""
	add("new-item ni", psCmdlet{command: "tee", operands: path, values: item, switches: psSwitches("force")})
	add("mkdir md", psCmdlet{command: "mkdir", operands: path, values: psParams("path", ""), switches: psSwitches("force p")})
	twoPaths := []string{"path", "destination"}
	add("copy-item copy cp cpi", psCmdlet{command: "cp", operands: twoPaths,
		values: psParams("path literalpath destination", "filter include exclude"), switches: psSwitches("force container passthru", "recurse", "-r")})
	add("move-item move mv mi", psCmdlet{command: "mv", operands: twoPaths,
		values: psParams("path literalpath destination", "filter include exclude"), switches: psSwitches("force passthru")})
	add("rename-item ren rni", psCmdlet{command: "mv", operands: []string{"path", "newname"},
		values: psParams("path literalpath newname", ""), switches: psSwitches("force passthru")})
	add("remove-item ri rm del erase rd rmdir", psCmdlet{command: "rm", operands: path,
		values: psParams("path literalpath", "filter include exclude"), switches: psSwitches("", "recurse", "-r", "force", "-f")})
	web := psParams("uri", "useragent timeoutsec maximumredirection contenttype")
	web["outfile"], web["method"], web["body"] = "-o", "-X", "-d"
	add("invoke-webrequest iwr invoke-restmethod irm", psCmdlet{command: "curl", operands: []string{"uri"}, values: web,
		switches: psSwitches("usebasicparsing skipcertificatecheck passthru")})
	return cmdlets
}()

var (
	// psUnread are words that are not programs, and programs that run what
	// they are given or change the system in ways that are not read here.
	psUnread = names(`if else elseif for foreach while do switch function filter param try catch finally trap return throw
		class enum using begin process end in until data workflow parallel sequence % . cmd wsl start saps iex icm sajb rcjb
		powershell pwsh cscript wscript mshta rundll32 regsvr32 msiexec reg regedit schtasks at sc net netsh format diskpart
		forfiles certutil bitsadmin conhost pcalua msbuild installutil regasm diskshadow esentutl wevtutil auditpol sdelete
		robocopy xcopy vssadmin wbadmin takeown icacls cacls attrib bcdedit cipher wmic fsutil runas`)
	// psUnixNames are aliases on Windows and programs elsewhere.
	psUnixNames   = names("cat clear cp ls man mount mv ps rm rmdir sleep sort tee mkdir echo pwd")
	psCmdletName  = regexp.MustCompile(`^[a-z]+-[a-z]+$`)
	psProgramName = regexp.MustCompile(`^[\w.+-]+$`)
	// psVerbs begin the names of cmdlets. A program such as docker-compose or
	// pre-commit has a hyphen too.
	psVerbs = names(`add clear close copy enter exit find format get hide join lock move new open optimize pop push redo remove rename reset resize search
		select set show skip split step switch undo unlock watch backup checkpoint compare compress convert convertfrom convertto dismount edit expand export
		group import initialize limit merge mount out publish restore save sync unpublish update debug measure ping repair resolve test trace connect
		disconnect read receive send write approve assert build complete confirm deny deploy disable enable install invoke register request restart
		resume start stop submit suspend uninstall unregister wait block grant protect revoke unblock unprotect use tee where sort foreach`)
)

// command writes one command.
func (p *psReader) command(words []psWord, called bool) {
	first, known := words[0].literal()
	switch {
	case !known:
		p.fail("the name of the command is computed")
		return
	case words[0].quoted && !called:
		if len(words) > 1 {
			p.fail("it computes a value")
			return
		}
		p.out.WriteString("echo " + p.render(words[0], false)) // a string by itself is printed
		return
	}
	name, args := strings.ToLower(first), words[1:]
	if spelled := slashPath(first); strings.Contains(spelled, "/") {
		switch extension := strings.ToLower(path.Ext(spelled)); extension {
		case ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".wsf":
			p.fail("it runs the script file %.80q, which is not read", path.Base(spelled))
			return
		case ".exe", ".com":
			name = strings.TrimSuffix(strings.ToLower(path.Base(spelled)), extension)
		default:
			p.native(p.render(words[0], true), args)
			return
		}
	} else {
		_, native := psUnixNames[name]
		if cmdlet, found := psCmdlets[name]; found && (p.windows || !native) {
			p.cmdlet(name, cmdlet, args)
			return
		}
		for _, extension := range []string{".exe", ".com", ".cmd", ".bat"} { // git.exe, npm.cmd
			name = strings.TrimSuffix(name, extension)
		}
	}
	verb, _, _ := strings.Cut(name, "-")
	_, unread := psUnread[name]
	_, isVerb := psVerbs[verb]
	switch {
	case unread, psCmdletName.MatchString(name) && isVerb:
		p.fail("it uses %.40s, which is not read", name)
	case !psProgramName.MatchString(name) || strings.HasSuffix(name, ".ps1"):
		p.fail("it starts with %.40q, which is not a program or a cmdlet that is read", first)
	case (name == "curl" || name == "wget") && slices.ContainsFunc(args, asksWebRequest):
		p.cmdlet(name, psCmdlets["iwr"], args)
	default:
		p.native(name, args)
	}
}

// asksWebRequest tells the alias of Invoke-WebRequest from the program of the
// same name.
func asksWebRequest(word psWord) bool {
	text, _ := word.literal()
	text = strings.ToLower(text)
	return text == "-uri" || text == "-outfile" || text == "-method" || strings.HasPrefix(text, "-useb")
}

func (p *psReader) native(name string, args []psWord) {
	p.out.WriteString(name)
	for _, arg := range args {
		if arg.filter {
			p.fail("it holds a script block")
			return
		}
		p.out.WriteString(" " + p.render(arg, false))
	}
}

// psCommon are the parameters every cmdlet takes.
var psCommon = &psCmdlet{
	values: psParams("", "erroraction ea warningaction wa informationaction infa progressaction proga errorvariable ev warningvariable wv "+
		"informationvariable iv outvariable ov outbuffer ob pipelinevariable pv"),
	switches: psSwitches("verbose vb debug db confirm cf whatif wi"),
}

// psChanges are the commands of cmdlets that change what they are given, or the
// folder that later names start from.
var psChanges = names("tee cp mv rm cd mkdir")

// parameter finds the one parameter a name, or the start of one, stands for.
func (d *psCmdlet) parameter(name string) (full string, takesValue, ok bool) {
	var found []string
	for _, params := range []map[string]string{d.values, d.switches} {
		if _, exact := params[name]; exact {
			_, takesValue = d.values[name]
			return name, takesValue, true
		}
		for param := range params {
			if strings.HasPrefix(param, name) {
				found = append(found, param)
			}
		}
	}
	if len(found) != 1 {
		return "", false, false
	}
	_, takesValue = d.values[found[0]]
	return found[0], takesValue, true
}

func (p *psReader) cmdlet(name string, cmdlet *psCmdlet, args []psWord) {
	given := map[string][]string{}
	var options []string
	// In PowerShell a pipeline changes the folder of the session, which it does
	// not in a POSIX shell.
	if (cmdlet.command == "cd" || cmdlet.command == "popd") && (p.piped || p.feeds) {
		p.fail("it changes the folder within a pipeline, so do that on a line of its own")
		return
	}
	take := func(param string, word psWord) {
		if cmdlet.values[param] != psIgnored {
			if _, changes := psChanges[cmdlet.command]; changes || param == "outfile" {
				p.refuseDrive(word)
			}
			given[param] = append(given[param], p.render(word, true))
		}
	}
	operand := 0
	for i := 0; i < len(args) && !cmdlet.loose; i++ {
		text, known := args[i].literal()
		if args[i].filter {
			p.fail("it holds a script block")
			return
		}
		if args[i].quoted || !known && !strings.HasPrefix(text, "-") || len(text) < 2 || text[0] != '-' {
			if operand >= len(cmdlet.operands) {
				p.fail("%s is given more than is read", name)
				return
			}
			take(cmdlet.operands[operand], args[i])
			if operand+1 < len(cmdlet.operands) {
				operand++
			}
			continue
		}
		spelled, value, attached := strings.Cut(strings.ToLower(text[1:]), ":")
		param, takesValue, ok := cmdlet.parameter(spelled)
		if !ok {
			if param, takesValue, ok = psCommon.parameter(spelled); ok && takesValue && !attached {
				i++
			}
			if ok {
				continue
			}
		}
		switch {
		case !ok:
			p.fail("it uses the parameter -%.40s of %s, which is not read", spelled, name)
			return
		case !takesValue:
			if option := cmdlet.switches[param]; option != "" && value != "false" && value != "$false" {
				options = append(options, option)
			}
		case attached && value != "":
			take(param, psWord{parts: []psPart{{text: text[len(spelled)+2:]}}})
		case i+1 < len(args):
			i++
			take(param, args[i])
		default:
			p.fail("the parameter -%.40s has no value", param)
			return
		}
	}
	command := cmdlet.command
	files := slices.Concat(given["path"], given["literalpath"], given["filepath"])
	switch {
	case given["itemtype"] != nil || given["type"] != nil || given["name"] != nil: // New-Item
		for _, kind := range slices.Concat(given["itemtype"], given["type"]) {
			switch strings.ToLower(kind) {
			case "file":
			case "directory":
				command = "mkdir"
			default:
				p.fail("it makes a %.40s, which is not read", kind)
				return
			}
		}
		for _, file := range given["name"] {
			if len(files) == 0 {
				files = []string{file}
			} else {
				files[0] += "/" + file
			}
		}
	case given["newname"] != nil && len(files) == 1:
		target := given["newname"][0]
		if at := strings.LastIndexByte(files[0], '/'); at >= 0 && !strings.Contains(target, "/") {
			target = files[0][:at+1] + target
		}
		files = append(files, target)
	}
	if p.piped && len(files) == 0 && slices.Contains(cmdlet.operands, "path") {
		if command != "tee" || strings.HasPrefix(name, "cl") { // Clear-Content
			command = "xargs " + command
		}
	}
	p.out.WriteString(command)
	for _, option := range options {
		p.out.WriteString(" " + option)
	}
	for _, param := range []string{"pattern", "outfile", "method", "body"} {
		for _, value := range given[param] {
			p.out.WriteString(" " + cmdlet.values[param] + " " + value)
		}
	}
	for _, value := range slices.Concat(files, given["childpath"], given["destination"], given["object"], given["inputobject"], given["uri"]) {
		p.out.WriteString(" " + value)
	}
}
