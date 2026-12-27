package shellscan

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

// This file follows names through a program that is not a shell script, to
// answer two questions about the calls that delete: is what they are given one
// of many files a directory listing found, and is it a folder the program made
// for itself? A name is followed through assignments, loops, callbacks, and
// the parameters and results of the program's own functions. It is a reading
// of the text by brackets, indentation and names, not a parser.

// listed says how a value comes from a directory listing.
type listed int

const (
	notListed listed = iota
	listing          // the many names
	listedOne        // one of them, whichever the loop is at
)

type span struct{ from, to int }

// flowScope is the body of a function, or the whole file.
type flowScope struct {
	span
	name     string
	params   []string
	parent   int
	declared map[string]bool
}

type nameKey struct {
	scope int
	name  string
}

// binding gives names the value of an expression, or one element of it.
type binding struct {
	scope   int
	names   []string
	value   span
	element bool // the names are what a loop or a callback takes out of value
}

type flowCall struct {
	function int
	args     []span
}

type programFlow struct {
	lang   string
	text   []byte // as written
	masked []byte // the same length, without the text of strings and comments
	walk   *regexp.Regexp
	scopes []flowScope
	binds  []binding
	calls  []flowCall
	named  map[string][]int // the functions of a name
	// results are what each function returns.
	results map[int][]span
	facts   map[nameKey]listed
	returns map[int]listed
	work    *workBudget
	// handed lists what is given to the calls a pattern finds, once asked for.
	handed map[*regexp.Regexp][]span
}

var (
	// flowName is a name being read: not a member of something else, except of
	// the object itself.
	flowName = regexp.MustCompile(`(?:\b(?:self|this)\s*\.\s*|@|\$)?[A-Za-z_][\w]*`)
	// interpolated finds the names a string puts into itself.
	interpolated = regexp.MustCompile(`[$#]?\{[^{}\n]*\}|\$\w+`)
	trailing     = map[string]*regexp.Regexp{
		"#":  regexp.MustCompile(`(?m)(?:^|\s)#(?:[^{\n][^\n]*)?$`),
		"//": regexp.MustCompile(`(?m)(?:^|\s)//[^\n]*$|(?s:/\*.*?\*/)`),
		"--": regexp.MustCompile(`(?m)(?:^|\s)--[^\n]*$`),
	}
	assignment = regexp.MustCompile(`(?:\b(const|let|var|my|our|local|auto)\s+)?([(\[{]?[ \t]*[@$%]?[A-Za-z_][\w.$]*(?:\s*,\s*[@$%]?[\w.$]+)*\s*[)\]}]?)[ \t]*(?::[ \t]*[\w\[\], .|<>]+)?[ \t]*(:=|\+=|<-|\|\|=|=)`)
	appended   = regexp.MustCompile(`([\w$@.]+)\s*(?:\.\s*(?:append|push|add|extend|unshift|insert|concat)\s*\(|<<)`)
	boundLater = regexp.MustCompile(`\bas\s+([A-Za-z_]\w*)`)
	loopHeader = regexp.MustCompile(`\bfor\s+(?:await\s*)?\(?\s*(?:const|let|var|my)?\s*([\w$, ()\[\]{}]+?)\s*(?:\s(?:in|of)\b|:?=\s*range\b)|\bfor(?:each)?\s+(?:my\s+)?(\$\w+)\s*|\bwhile\s*\(\s*(?:my\s+)?(\$\w+|\([^()]*\))\s*=|\bwhile\s*\(\s*\(?\s*(\$\w+)\s*=`)
	phpLoop    = regexp.MustCompile(`\bforeach\s*\(`)
	blockNames = regexp.MustCompile(`(?:\bdo|\{)\s*\|([^|\n]*)\|`)
	returned   = regexp.MustCompile(`\b(?:return|yield(?:\s+from)?)\b`)
	// onePick is a call that takes one value out of many, or asks about them.
	onePick  = regexp.MustCompile(`^(?:max|min|next|len|any|all|sum|bool|count|end|reset|current)\s*\(`)
	oneIndex = regexp.MustCompile(`^\s*(?:\[\s*-?\d+\s*\]|\.\s*(?:at|length|size|count|first|last|min|max|empty\?|any\?|some|every|includes|include\?|find)\b)`)

	indentFunction = regexp.MustCompile(`(?m)^([ \t]*)(?:async[ \t]+)?(?:def|function|local[ \t]+function)[ \t]+(?:self\.)?([\w.:]+[?!]?)[ \t]*(\(|$|[ \t]\w[^\n]*$)?`)
	braceFunction  = regexp.MustCompile(`\bfunction\s*\*?\s*&?(\w*)\s*\(|\bfunc\s+(?:\([^()\n]*\)\s*)?(\w*)\s*\(|\bfunc\s*(\()|\bsub\s+(\w+)\s*(?:\([^)\n]*\)\s*)?\{|=>`)
	methodHeader   = regexp.MustCompile(`(?m)^[ \t]*(?:(?:async|static|public|private|protected)\s+)*([A-Za-z_$][\w$]*)\s*\(`)
	perlParams     = regexp.MustCompile(`\bmy\s*(?:\(([^)]*)\)\s*=\s*@_|(\$\w+)\s*=\s*(?:shift\b|\$_\[\d\]))`)
	boundTo        = regexp.MustCompile(`([\w$.]+)\s*(?::[^=,(){}\n]*)?(?:=|:|<-)\s*(?:async\s*)?$`)
	lastName       = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*$`)
)

// notNames are words that name no value.
var notNames = names(`for in of if else elif while do end not and or is as with return yield await async new const let var my our local def
	function func fn lambda None null nil undefined True False true false self this print range then begin rescue ensure try catch except
	finally import from require typeof delete unlink remove void case switch when unless until next break continue pass raise throw`)

// readFlow finds the functions, values and calls of a program. The passes over
// one program ask for it in turn, so the last one read is kept. Once the budget
// is spent the rest is not looked for: the call is refused as a whole.
func readFlow(lang string, rules programRules, text []byte, work *workBudget) *programFlow {
	if last := work.flow; last != nil && last.lang == lang && bytes.Equal(last.text, text) {
		return last
	}
	f := &programFlow{
		work: work,
		lang: lang, text: text, masked: maskProgram(rules.comment, text), walk: rules.walk,
		handed: map[*regexp.Regexp][]span{}, named: map[string][]int{}, results: map[int][]span{}, facts: map[nameKey]listed{}, returns: map[int]listed{},
	}
	work.flow = f
	work.spend(flowWork * len(text))
	for _, find := range []func(){f.findScopes, f.findBindings, f.findCalls} {
		if !work.spent() {
			find()
		}
	}
	return f
}

// maskProgram blanks the text of strings, but not the names put into them, and
// comments.
func maskProgram(comment string, text []byte) []byte {
	masked := slices.Clone(text)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			if masked[i] != '\n' {
				masked[i] = ' '
			}
		}
	}
	for _, literal := range stringLiteral.FindAllIndex(text, -1) {
		last := literal[0] + 1
		for _, inner := range interpolated.FindAllIndex(text[literal[0]:literal[1]], -1) {
			blank(last, literal[0]+inner[0])
			last = literal[0] + inner[1]
			for i := literal[0] + inner[0]; i < last; i++ { // f"{a}": the brackets stay balanced
				if masked[i] == '#' {
					masked[i] = ' '
				}
			}
		}
		blank(last, literal[1]-1)
	}
	if pattern := trailing[comment]; pattern != nil {
		for _, found := range pattern.FindAllIndex(masked, -1) {
			blank(found[0], found[1])
		}
	}
	return masked
}

// closing returns the place of the bracket that closes the one at open.
func (f *programFlow) closing(open int) int {
	depth, end := 0, len(f.masked)
	if f.work.spent() {
		return end
	}
	for i := open; i < end; i++ {
		switch f.masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				end = i
			}
		}
	}
	f.work.spend(end - open)
	return end
}

// expression returns where the expression that starts at from ends. stop lists
// what ends it besides a new line, a semicolon and a closing bracket.
func (f *programFlow) expression(from int, stop string) (found span) {
	depth := 0
	if f.work.spent() {
		return span{from, from}
	}
	defer func() { f.work.spend(found.to - found.from) }()
	for i := from; i < len(f.masked); i++ {
		switch b := f.masked[i]; {
		case b == '(' || b == '[' || b == '{':
			depth++
		case b == ')' || b == ']' || b == '}':
			if depth--; depth < 0 {
				return span{from, i}
			}
		case depth == 0 && (b == ';' || strings.IndexByte(stop, b) >= 0):
			return span{from, i}
		case depth == 0 && b == '\n' && len(bytes.TrimSpace(f.masked[from:i])) > 0:
			// A chain goes on with a dot on the next line.
			if next := bytes.TrimSpace(f.masked[i:min(len(f.masked), i+200)]); !bytes.HasPrefix(next, []byte(".")) {
				return span{from, i}
			}
		}
	}
	return span{from, len(f.masked)}
}

// arguments splits what is between the brackets that open at open.
func (f *programFlow) arguments(open int) []span {
	end := f.closing(open)
	var args []span
	for from := open + 1; from < end; {
		arg := f.expression(from, ",")
		for arg.to < end && f.masked[arg.to] == '\n' { // new lines mean nothing in brackets
			arg.to = f.expression(arg.to+1, ",").to
		}
		args = append(args, span{from, min(arg.to, end)})
		from = arg.to + 1
	}
	return args
}

func (f *programFlow) addScope(name string, params []string, body span) {
	scope := flowScope{span: body, name: name, params: params, declared: map[string]bool{}}
	for _, param := range params {
		scope.declared[param] = true
	}
	f.scopes = append(f.scopes, scope)
}

// paramNames lists the names between the brackets that open at open.
func (f *programFlow) paramNames(open int) []string {
	var params []string
	for _, arg := range f.arguments(open) {
		params = append(params, normalName(string(flowName.Find(f.masked[arg.from:arg.to]))))
	}
	return params
}

func normalName(name string) string {
	return strings.TrimPrefix(strings.Join(strings.Fields(name), ""), "$")
}

func (f *programFlow) findScopes() {
	f.addScope("", nil, span{0, len(f.masked)})
	if f.lang == "python" || f.lang == "ruby" || f.lang == "lua" {
		for _, m := range indentFunction.FindAllSubmatchIndex(f.masked, -1) {
			indent := m[3] - m[2]
			var params []string
			from := m[1]
			if m[6] >= 0 && f.masked[m[6]] == '(' {
				params, from = f.paramNames(m[6]), f.closing(m[6])
			} else if m[6] >= 0 {
				params = identifier.FindAllString(string(f.masked[m[6]:m[7]]), -1)
			}
			to := len(f.masked)
			// The body ends at the next line that is indented no further.
			for at := from; at < len(f.masked); {
				next := bytes.IndexByte(f.masked[at:], '\n')
				if next < 0 {
					break
				}
				at += next + 1
				line, _, _ := bytes.Cut(f.masked[at:], []byte("\n"))
				if body := bytes.TrimLeft(line, " \t"); len(body) > 0 && len(line)-len(body) <= indent && at > from {
					to = at
					break
				}
			}
			if f.lang == "python" && len(params) > 0 && (params[0] == "self" || params[0] == "cls") {
				params = params[1:]
			}
			f.addScope(lastPart(string(f.masked[m[4]:m[5]])), params, span{from, to})
		}
	} else {
		f.findBraceScopes()
	}
	slices.SortStableFunc(f.scopes, func(a, b flowScope) int {
		if a.from != b.from {
			return a.from - b.from
		}
		return b.to - a.to
	})
	for i := 1; i < len(f.scopes); i++ {
		parent := i - 1
		for parent > 0 && f.scopes[parent].to < f.scopes[i].to {
			parent = f.scopes[parent].parent
		}
		f.scopes[i].parent = parent
	}
}

// lastPart is what a dotted name ends in.
func lastPart(name string) string { return name[strings.LastIndexAny(name, ".:")+1:] }

func (f *programFlow) findBraceScopes() {
	named := func(before int) string {
		if m := boundTo.FindSubmatch(f.masked[max(0, before-80):before]); m != nil {
			return lastPart(string(m[1]))
		}
		return ""
	}
	body := func(at int) (span, bool) {
		for at < len(f.masked) && f.masked[at] != '{' && f.masked[at] != ';' {
			at++
		}
		if at == len(f.masked) || f.masked[at] == ';' {
			return span{}, false
		}
		return span{at, f.closing(at)}, true
	}
	for _, m := range braceFunction.FindAllSubmatchIndex(f.masked, -1) {
		if m[8] >= 0 { // perl: the parameters are taken inside the body
			at, _ := body(m[8])
			var params []string
			for _, taken := range perlParams.FindAllSubmatch(f.masked[at.from:at.to], -1) {
				for _, name := range flowName.FindAllString(string(taken[1])+string(taken[2]), -1) {
					params = append(params, normalName(name))
				}
			}
			f.addScope(string(f.masked[m[8]:m[9]]), params, at)
			continue
		}
		if string(f.masked[m[0]:m[1]]) == "=>" {
			before := bytes.TrimRight(f.masked[:m[0]], " \t\n")
			var params []string
			from := len(before)
			if bytes.HasSuffix(before, []byte(")")) {
				depth := 0
				for from--; from >= 0; from-- {
					if before[from] == ')' {
						depth++
					} else if before[from] == '(' {
						if depth--; depth == 0 {
							break
						}
					}
				}
				if from < 0 {
					continue
				}
				params = f.paramNames(from)
			} else if name := lastName.FindSubmatchIndex(before[max(0, len(before)-80):]); name != nil {
				from = max(0, len(before)-80) + name[2]
				params = []string{string(before[from:])}
			}
			start := m[1] + len(f.masked[m[1]:]) - len(bytes.TrimLeft(f.masked[m[1]:], " \t\n"))
			inner := f.expression(start, ",")
			if start < len(f.masked) && f.masked[start] == '{' {
				inner = span{start, f.closing(start)}
			} else {
				f.results[-start-1] = []span{inner} // its value is what it returns
			}
			f.addScope(named(from), params, inner)
			continue
		}
		name, open := "", m[1]-1
		for _, group := range []int{2, 4} {
			if m[group] >= 0 {
				name = string(f.masked[m[group]:m[group+1]])
			}
		}
		if name == "" {
			name = named(m[0])
		}
		if inner, ok := body(f.closing(open)); ok {
			f.addScope(name, f.paramNames(open), inner)
		}
	}
	if f.lang != "js" {
		return
	}
	for _, m := range methodHeader.FindAllSubmatchIndex(f.masked, -1) {
		name, end := string(f.masked[m[2]:m[3]]), f.closing(m[1]-1)
		rest := bytes.TrimLeft(f.masked[min(end+1, len(f.masked)):], " \t")
		if slices.Contains([]string{"if", "for", "while", "switch", "catch", "function", "with"}, name) || !bytes.HasPrefix(rest, []byte("{")) {
			continue
		}
		if inner, ok := body(end); ok {
			f.addScope(name, f.paramNames(m[1]-1), inner)
		}
	}
}

// scopeAt is the innermost function that holds a place in the text.
func (f *programFlow) scopeAt(at int) int {
	last, _ := slices.BinarySearchFunc(f.scopes, at+1, func(scope flowScope, at int) int { return scope.from - at })
	for last--; last > 0 && f.scopes[last].to <= at; {
		last = f.scopes[last].parent
	}
	return max(last, 0)
}

// owner finds the scope a name read or set in scope belongs to.
func (f *programFlow) owner(scope int, name string) nameKey {
	for scope > 0 && !f.scopes[scope].declared[name] {
		scope = f.scopes[scope].parent
	}
	return nameKey{scope, name}
}

func (f *programFlow) bind(at int, names []string, value span, element bool) {
	for i, name := range names {
		names[i] = normalName(name)
	}
	f.binds = append(f.binds, binding{scope: f.scopeAt(at), names: names, value: value, element: element})
}

func (f *programFlow) findBindings() {
	assigned := func(target string) []string { return flowName.FindAllString(target, -1) }
	// In these a plain assignment makes the name local to the function.
	local := f.lang == "python" || f.lang == "ruby" || f.lang == "php" || f.lang == "r"
	for _, m := range assignment.FindAllSubmatchIndex(f.masked, -1) {
		if m[1] < len(f.masked) && strings.IndexByte("=>~", f.masked[m[1]]) >= 0 || m[0] > 0 && f.masked[m[0]-1] == '.' {
			continue // a comparison, an arrow, or a member of something else
		}
		target := bytes.TrimSpace(f.masked[m[4]:m[5]])
		names := assigned(string(target))
		// The last name alone is set in "call(a, key=value)".
		opened := bytes.IndexByte([]byte("([{"), target[0]) >= 0
		if before := bytes.TrimRight(f.masked[:m[4]], " \t"); opened && bytes.IndexByte([]byte(")]}"), target[len(target)-1]) < 0 || !opened && bytes.HasSuffix(before, []byte(",")) {
			names = names[len(names)-1:]
		}
		if (local || m[2] >= 0 || string(f.masked[m[6]:m[7]]) == ":=") && len(names) > 0 {
			scope := f.scopeAt(m[0])
			for _, name := range names {
				if name = normalName(name); !strings.HasPrefix(name, "@") && !strings.Contains(name, ".") {
					f.scopes[scope].declared[name] = true
				}
			}
		}
		f.bind(m[0], names, f.expression(m[1], ","), false)
		if len(names) > 1 { // "a, b = f(x), y" and "for a, b := range"
			f.binds[len(f.binds)-1].value = f.expression(m[1], "")
		}
	}
	for _, m := range appended.FindAllSubmatchIndex(f.masked, -1) {
		value := f.expression(m[1], "")
		f.bind(m[0], assigned(string(f.masked[m[2]:m[3]])), value, false)
	}
	for _, m := range loopHeader.FindAllSubmatchIndex(f.masked, -1) {
		var names []string
		for group := 2; group < len(m); group += 2 {
			if m[group] >= 0 {
				names = append(names, assigned(string(f.masked[m[group]:m[group+1]]))...)
			}
		}
		scope := f.scopeAt(m[0])
		for _, name := range names {
			f.scopes[scope].declared[normalName(name)] = true
		}
		value := f.expression(m[1], ":")
		if value.to < len(f.masked) && f.masked[value.to] == ':' && f.lang == "js" {
			value = f.expression(m[1], "")
		}
		if f.lang == "ruby" || f.lang == "perl" || f.lang == "php" || f.lang == "go" {
			if brace := bytes.IndexByte(f.masked[value.from:value.to], '{'); brace >= 0 {
				value.to = value.from + brace
			}
		}
		f.bind(m[0], names, value, true)
	}
	if f.lang == "php" {
		for _, m := range phpLoop.FindAllIndex(f.masked, -1) {
			whole := span{m[1], f.closing(m[1] - 1)}
			if as := bytes.LastIndex(f.masked[whole.from:whole.to], []byte(" as ")); as >= 0 {
				f.bind(m[0], assigned(string(f.masked[whole.from+as+4:whole.to])), span{whole.from, whole.from + as}, true)
			}
		}
	}
	if f.lang == "python" { // with os.scandir(d) as entries
		for _, m := range boundLater.FindAllSubmatchIndex(f.masked, -1) {
			line := bytes.LastIndexByte(f.masked[:m[0]], '\n') + 1
			if with := bytes.Index(f.masked[line:m[0]], []byte("with ")); with >= 0 {
				from := line + with + 5
				if comma := bytes.LastIndex(f.masked[from:m[0]], []byte(", ")); comma >= 0 && bytes.Contains(f.masked[from:from+comma], []byte(" as ")) {
					from += comma + 1
				}
				f.scopes[f.scopeAt(m[0])].declared[string(f.masked[m[2]:m[3]])] = true
				f.bind(m[0], []string{string(f.masked[m[2]:m[3]])}, span{from, m[0]}, false)
			}
		}
	}
	for _, m := range blockNames.FindAllSubmatchIndex(f.masked, -1) { // each do |file|
		f.bind(m[0], assigned(string(f.masked[m[2]:m[3]])), span{f.statement(m[0]), m[0]}, true)
	}
	for i, scope := range f.scopes[1:] {
		for _, m := range returned.FindAllIndex(f.masked[scope.from:scope.to], -1) {
			if at := scope.from + m[0]; f.scopeAt(at) == i+1 {
				f.results[i+1] = append(f.results[i+1], f.expression(scope.from+m[1], ""))
			}
		}
		if value, ok := f.results[-scope.from-1]; ok {
			f.results[i+1] = append(f.results[i+1], value...)
		}
	}
}

// statement returns where the statement or argument that holds at begins.
func (f *programFlow) statement(at int) (start int) {
	depth := 0
	if f.work.spent() {
		return at
	}
	defer func() { f.work.spend(at - start) }()
	for i := at - 1; i >= 0; i-- {
		switch b := f.masked[i]; {
		case b == ')' || b == ']' || b == '}':
			depth++
		case b == '(' || b == '[' || b == '{':
			depth-- // a callback may stand deep in a call: Promise.all(names.map(
		case b == ';' && depth <= 0:
			return i + 1
		case b == '\n' && depth <= 0:
			if next := bytes.TrimLeft(f.masked[i:at], " \t\n"); !bytes.HasPrefix(next, []byte(".")) {
				return i + 1
			}
		}
	}
	return 0
}

// findCalls finds the calls of the program's own functions, and binds the
// parameters of callbacks to what they are called for.
func (f *programFlow) findCalls() {
	for i, scope := range f.scopes {
		if scope.name != "" {
			f.named[scope.name] = append(f.named[scope.name], i)
		}
	}
	for _, m := range flowName.FindAllIndex(f.masked, -1) {
		name := lastPart(string(f.masked[m[0]:m[1]]))
		for _, function := range f.named[strings.TrimPrefix(name, "$")] {
			if !f.work.spend(64) {
				return
			}
			rest := bytes.TrimLeft(f.masked[m[1]:min(len(f.masked), m[1]+40)], " \t")
			open := m[1] + bytes.IndexByte(f.masked[m[1]:], '(')
			switch {
			case f.scopes[function].from > m[0] && f.scopes[function].from-m[1] < 400 && f.isHeader(m[0], function):
			case bytes.HasPrefix(rest, []byte("(")):
				f.calls = append(f.calls, flowCall{function: function, args: f.arguments(open)})
			case f.lang == "ruby" && len(rest) > 0 && rest[0] != '.' && rest[0] != '=' && rest[0] != '\n':
				line := f.expression(m[1], "")
				f.calls = append(f.calls, flowCall{function: function, args: []span{line}})
			default:
				// The function itself is handed on: names.forEach(drop).
				start := f.statement(m[0])
				f.calls = append(f.calls, flowCall{function: function, args: []span{{start, f.expression(m[1], "").to}}})
			}
		}
	}
	for i, scope := range f.scopes {
		if i == 0 || scope.name != "" || len(scope.params) == 0 {
			continue
		}
		// names.forEach((name) => ...), or readdir(dir, (err, names) => ...)
		start := f.statement(scope.from)
		value := span{start, scope.from}
		f.binds = append(f.binds, binding{scope: i, names: scope.params, value: value, element: true})
	}
}

// isHeader reports that the name at a place is the one a function is declared
// with.
func (f *programFlow) isHeader(at, function int) bool {
	between := f.masked[at:f.scopes[function].from]
	return !bytes.ContainsAny(between, ";") && bytes.Count(between, []byte("\n")) < 12 && f.scopeAt(at) != function &&
		(bytes.Contains(f.masked[max(0, at-12):at], []byte("def ")) || bytes.Contains(f.masked[max(0, at-12):at], []byte("func")) ||
			bytes.Contains(f.masked[max(0, at-12):at], []byte("sub ")) || bytes.Contains(between, []byte("=")) || f.lang == "js")
}

// value says how an expression comes from a listing.
func (f *programFlow) value(at span) listed {
	result := notListed
	for _, part := range f.outside(at) {
		result = max(result, f.partValue(part))
	}
	if result == listing {
		whole := bytes.TrimSpace(f.masked[at.from:at.to])
		if onePick.Match(whole) {
			return notListed
		}
		// sorted(names)[0]
		if bytes.HasSuffix(whole, []byte("]")) {
			if open := bytes.LastIndexByte(whole, '['); open > 0 && strings.IndexByte(")]", whole[open-1]) >= 0 && oneIndex.Match(whole[open:]) {
				return notListed
			}
		}
	}
	return result
}

func (f *programFlow) partValue(at span) listed {
	if at.from >= at.to || !f.work.spend(4*(at.to-at.from)) {
		return notListed
	}
	text := f.masked[at.from:at.to]
	if ownScratch.Match(f.text[at.from:min(at.to, at.from+400)]) {
		return notListed
	}
	scope, result := f.scopeAt(at.from), notListed
	picked := func(end int) bool { return oneIndex.Match(text[min(end, len(text)):]) }
	for _, m := range f.walk.FindAllIndex(text, 20) {
		end := m[1]
		if open := bytes.IndexByte(text[m[0]:min(m[1]+2, len(text))], '('); open >= 0 {
			end = f.closing(at.from+m[0]+open) + 1 - at.from
		}
		if !picked(end) {
			result = max(result, listing)
		}
	}
	for _, m := range flowName.FindAllIndex(text, -1) {
		if m[0] > 0 && (text[m[0]-1] == '.' && !bytes.HasSuffix(text[:m[0]], []byte("..."))) {
			continue
		}
		name := normalName(string(text[m[0]:m[1]]))
		if _, word := notNames[name]; word {
			continue
		}
		fact := f.facts[f.owner(scope, name)]
		if fact == notListed {
			functions := f.named[lastPart(name)]
			f.work.spend(8 * len(functions))
			for _, function := range functions {
				fact = max(fact, f.returns[function])
			}
		}
		if fact == listedOne || fact == listing && !picked(m[1]) {
			result = max(result, fact)
		}
	}
	return result
}

// follow carries the listings through the program until nothing changes.
func (f *programFlow) follow() {
	for range 8 {
		changed := false
		learn := func(key nameKey, fact listed) {
			if fact > f.facts[key] {
				f.facts[key], changed = fact, true
			}
		}
		for _, bound := range f.binds {
			fact := f.value(bound.value)
			if fact != notListed && bound.element {
				fact = listedOne
			}
			for _, name := range bound.names {
				learn(f.owner(bound.scope, name), fact)
			}
		}
		for _, call := range f.calls {
			for i, param := range f.scopes[call.function].params {
				if i < len(call.args) {
					learn(nameKey{call.function, param}, f.value(call.args[i]))
				}
			}
		}
		for function := 1; function < len(f.scopes); function++ { // in order: the work done is the same each time
			for _, value := range f.results[function] {
				if fact := f.value(value); fact > f.returns[function] {
					f.returns[function], changed = fact, true
				}
			}
		}
		if !changed {
			return
		}
	}
}

// spawnedRemoval is rm as a word of a command a program puts together.
var spawnedRemoval = regexp.MustCompile("[\\[({=]\\s*[a-z]?[\"'`](?:sudo )?rm[\\s\"'`]")

// ownScratch is a file a program makes for itself: one from tempfile, or a
// name with an ending such as ".tmp" put to it.
var ownScratch = regexp.MustCompile(`^[^,;]*\b(?:mkstemp|mkdtemp|mkdtempSync|NamedTemporaryFile|TemporaryDirectory)\s*\(|[})"'` + "`" + `\w]\s*(?:[+,.]\s*)?\(?["'` + "`" + `}][.~_-]+(?:[\w-]+[.-])?(?:tmp|temp|bak|backup|lock|part|partial|new|next|swp|scratch)\b(?:[^/\w]|$)`)

// deletesListed finds a delete of what a directory listing found: a tree
// emptied one file at a time. Without one it returns -1.
func (f *programFlow) deletesListed(unlink *regexp.Regexp) int {
	f.follow()
	for _, m := range unlink.FindAllIndex(f.masked, -1) {
		at := span{f.receiver(m[0]), m[1]}
		if open := bytes.IndexByte(f.masked[m[0]:min(m[1]+2, len(f.masked))], '('); open >= 0 {
			at.to = f.closing(m[0] + open)
		} else { // handed on, or called without brackets
			at = span{f.statement(m[0]), f.expression(m[1], "").to}
		}
		if f.value(at) != notListed {
			return m[0]
		}
	}
	for _, m := range spawnedRemoval.FindAllIndex(f.text, -1) {
		if f.value(f.expression(m[1], "")) != notListed {
			return m[0]
		}
	}
	return -1
}

// receiver returns where the value a method is called on begins: the start of
// "path" in "path.unlink(".
func (f *programFlow) receiver(at int) int {
	depth := 0
	for i := at - 1; i >= 0 && f.work.spend(1); i-- {
		switch b := f.masked[i]; {
		case b == ')' || b == ']':
			depth++
		case b == '(' || b == '[':
			if depth--; depth < 0 {
				return i + 1
			}
		case depth == 0 && b != '.' && b != '_' && b != '$' && b != '@' && (b < '0' || b > '9' && b < 'A' || b > 'Z' && b < 'a' || b > 'z'):
			return i + 1
		}
	}
	return 0
}

// spawnCall is a call that starts another program, in any language read here.
var spawnCall = regexp.MustCompile(`(?:\b(?:run|call|check_call|check_output|Popen|system2?|popen\w*|getoutput|exec\w*|spawn\w*|posix_spawn\w*|fork|execa|Command|Worker|shell_exec|passthru|proc_open|create_subprocess\w*|run_path)|\$)\s*\(`)

// reaches reports whether what stands at a place in the text gets to one of
// the calls: as its argument or receiver, by a name, or through the program's
// own functions.
func (f *programFlow) reaches(calls *regexp.Regexp, at int) bool {
	given, known := f.handed[calls]
	if !known {
		given = f.givenTo(calls)
		f.handed[calls] = given
	}
	return slices.ContainsFunc(given, func(given span) bool { return given.from <= at && at < given.to })
}

func (f *programFlow) givenTo(calls *regexp.Regexp) []span {
	var given []span
	add := func(at span) { given = append(given, f.outside(at)...) }
	for _, m := range calls.FindAllIndex(f.text, -1) {
		if f.masked[m[0]] != ' ' || f.text[m[0]] == ' ' { // not inside a string
			add(span{f.receiver(m[0]), f.expression(m[0], "").to})
		}
	}
	values, called := map[nameKey][]span{}, map[int][]span{}
	for _, bound := range f.binds {
		for _, name := range bound.names {
			key := f.owner(bound.scope, name)
			values[key] = append(values[key], bound.value)
		}
	}
	for _, call := range f.calls {
		called[call.function] = append(called[call.function], call.args...)
	}
	seen, read := map[int]bool{0: true}, map[nameKey]bool{}
	for done := 0; done < len(given); done++ {
		at := given[done]
		if !f.work.spend(4 * (at.to - at.from + 16)) {
			break
		}
		// What a function does with its arguments is done to each call's.
		for i := f.scopeAt(at.from); !seen[i]; i = f.scopes[i].parent {
			seen[i] = true
			for _, arg := range called[i] {
				add(arg)
			}
		}
		for _, m := range flowName.FindAllIndex(f.masked[at.from:at.to], -1) {
			name := normalName(string(f.masked[at.from+m[0] : at.from+m[1]]))
			key := f.owner(f.scopeAt(at.from+m[0]), name)
			if _, word := notNames[name]; word || read[key] {
				continue
			}
			read[key] = true
			for _, value := range values[key] {
				add(value)
			}
			for _, function := range f.named[lastPart(name)] {
				for _, value := range f.results[function] {
					add(value)
				}
			}
		}
	}
	return given
}

// outside returns the parts of an expression that are not inside a function
// written in it: those run when the function is called.
func (f *programFlow) outside(at span) []span {
	var parts []span
	next, _ := slices.BinarySearchFunc(f.scopes, at.from+1, func(scope flowScope, from int) int { return scope.from - from })
	for ; next < len(f.scopes) && f.scopes[next].from < at.to; next++ {
		if inner := f.scopes[next]; inner.from >= at.from {
			parts = append(parts, span{at.from, inner.from})
			at.from = min(inner.to, at.to)
		}
	}
	f.work.spend(16 * len(parts))
	return append(parts, at)
}

// movedInto finds what a program moves, and the name it moves it to.
var movedInto = regexp.MustCompile(`\b(?:move|rename|renameSync|replace)\s*\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*,\s*((?:(?:self|this)\.)?[A-Za-z_$][\w$]*)\s*\)`)

var (
	treeRemoval = regexp.MustCompile(`\b(?:rmtree|rm|rmSync)\s*([(,])\s*((?:(?:self|this)\.)?[A-Za-z_$][\w$]*)\s*[,)]`)
	madeForRun  = regexp.MustCompile(`^(?:await\s+)?[\w.]*\b(?:mkdtemp|mkdtempSync|TemporaryDirectory)\s*\(`)
	wrapped     = regexp.MustCompile(`^(?:await\s+)?(?:Path|pathlib\.Path|str|os\.path\.(?:realpath|abspath)|(?:fs\.)?realpathSync(?:\.native)?|(?:path\.)?resolve)\s*\(`)
	emptyValue  = regexp.MustCompile(`^(?:None|null|undefined|""|''|)$`)
	callOf      = regexp.MustCompile(`^(?:await\s+)?((?:(?:self|this)\.)?\w+)\s*\(`)
)

// withoutOwnRemovals blanks the removals of a folder the program made for
// itself: every value the name removed may hold comes from mkdtemp.
func (f *programFlow) withoutOwnRemovals() []byte {
	text := f.text
	// A folder something else was moved into is no longer the program's own.
	filled := map[nameKey]bool{}
	for _, m := range movedInto.FindAllSubmatchIndex(f.masked, -1) {
		filled[f.owner(f.scopeAt(m[0]), normalName(string(f.masked[m[2]:m[3]])))] = true
	}
	for _, m := range treeRemoval.FindAllSubmatchIndex(f.masked, -1) {
		name := normalName(string(f.masked[m[4]:m[5]]))
		key := f.owner(f.scopeAt(m[0]), name)
		if made, ok := f.ownFolder(key, map[nameKey]bool{}); !made || !ok || filled[key] {
			continue
		}
		if len(text) > 0 && &text[0] == &f.text[0] {
			text = slices.Clone(text)
		}
		end := m[1]
		if f.masked[m[2]] == '(' {
			end = f.closing(m[2]) + 1
		}
		for i := m[0]; i < min(end, len(text)); i++ {
			text[i] = ' '
		}
	}
	return text
}

// ownFolder looks at every value given to a name: whether one is a folder made
// for the run, and whether none is another folder.
func (f *programFlow) ownFolder(key nameKey, asked map[nameKey]bool) (made, ok bool) {
	if asked[key] {
		return false, true // decided by the other values
	}
	if !f.work.spend(16 * (len(f.binds) + len(f.calls))) {
		return false, false
	}
	asked[key] = true
	own := func(at span) bool {
		value, ok := f.ownValue(at, asked)
		made = made || value
		return ok
	}
	for _, bound := range f.binds {
		if !slices.ContainsFunc(bound.names, func(name string) bool { return f.owner(bound.scope, name) == key }) {
			continue
		}
		if bound.element || len(bound.names) != 1 || !own(bound.value) {
			return false, false
		}
	}
	if place := slices.Index(f.scopes[key.scope].params, key.name); place >= 0 {
		calls := 0
		for _, call := range f.calls {
			if call.function != key.scope {
				continue
			}
			if calls++; place >= len(call.args) || !own(call.args[place]) {
				return false, false
			}
		}
		if calls == 0 {
			return false, false
		}
	}
	return made, true
}

// ownValue is ownFolder for one value.
func (f *programFlow) ownValue(at span, asked map[nameKey]bool) (made, ok bool) {
	text := string(bytes.TrimSpace(f.text[at.from:at.to]))
	from := at.from + bytes.Index(f.text[at.from:at.to], []byte(text))
	whole := func(match string) bool { // the call is all there is, or is asked its name
		end := f.closing(from + len(match) - 1)
		rest := strings.TrimSpace(string(f.text[min(end+1, at.to):at.to]))
		return rest == "" || rest == ".name" || rest == ".resolve()"
	}
	if emptyValue.MatchString(text) {
		return false, true
	}
	if match := madeForRun.FindString(text); match != "" {
		return true, whole(match)
	}
	if match := wrapped.FindString(text); match != "" && whole(match) {
		if args := f.arguments(from + len(match) - 1); len(args) == 1 {
			return f.ownValue(args[0], asked)
		}
		return false, false
	}
	if name := flowName.FindString(text); name != "" && (name == text || name+".name" == text) {
		return f.ownFolder(f.owner(f.scopeAt(at.from), normalName(name)), asked)
	}
	if match := callOf.FindStringSubmatch(text); match != nil && whole(match[0]) {
		// Every function of the name has to return such a folder, and no other.
		for _, function := range f.named[lastPart(match[1])] {
			owned := false
			for _, value := range f.results[function] {
				one, own := f.ownValue(value, asked)
				if !own {
					return false, false
				}
				owned = owned || one
			}
			if made = owned; !made {
				return false, false
			}
		}
		return made, made
	}
	return false, false
}
