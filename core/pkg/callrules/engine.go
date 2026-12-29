package callrules

import (
	"errors"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/netdest"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// Each rule is compiled to CEL, and CEL is what decides. A call is an input of
// three types that are opaque to CEL: the expression asks them questions such
// as commands.exists(c, c.runs("git") && c.has("push")). A question with may_
// in its name is answered yes when a part that is computed at run time leaves
// it open. An allow rule has questions of its own, which only what is written
// out answers.
//
// The taint labels of policycel do not stand here: the hook knows none.

// costLimit bounds the evaluation of one expression. A rule with every list
// full, over the most commands that are kept of a call, stays under it.
const costLimit = 2_000_000

// Engine is a rule set ready to be compared with calls. It is safe for
// concurrent use.
type Engine struct{ rules []compiled }

type compiled struct {
	id, kind      string
	certain, may  cel.Program // never and ask
	command, host cel.Program // allow: covers this command, opens this host
}

// Hit is a rule that is about the call. Certain is false when it only may be:
// everything written out fits, and the rest is computed at run time.
type Hit struct {
	Rule    string
	Certain bool
}

// Result is what a rule set says of a call.
type Result struct {
	Never, Ask []Hit
	// Commands are the allow rules that together cover every command of the
	// call. It is empty when one command is not covered.
	Commands []string
	// Hosts names, for each destination an allow rule opens, those rules.
	Hosts map[string][]string
}

var (
	callType    = cel.OpaqueType("callrules.Call")
	commandType = cel.OpaqueType("callrules.Command")
	hostType    = cel.OpaqueType("callrules.Host")
)

// opaque carries a part of the facts through CEL.
type opaque struct {
	of  any
	typ *cel.Type
}

func (v opaque) ConvertToNative(reflect.Type) (any, error) {
	return nil, errors.New("a part of a call has no other form")
}
func (v opaque) ConvertToType(ref.Type) ref.Val {
	return types.NewErr("a part of a call has no other form")
}
func (v opaque) Equal(ref.Val) ref.Val { return types.NewErr("parts of a call are not compared") }
func (v opaque) Type() ref.Type        { return v.typ }
func (v opaque) Value() any            { return v.of }

// question is a CEL function that asks a part of the call about a pattern.
func question[T any](name string, of *cel.Type, answer func(part T, pattern string) bool) cel.EnvOption {
	return cel.Function(name, cel.MemberOverload(name, []*cel.Type{of, cel.StringType}, cel.BoolType,
		cel.BinaryBinding(func(part, pattern ref.Val) ref.Val {
			value, ok := part.Value().(T)
			text, isText := pattern.Value().(string)
			if !ok || !isText {
				return types.MaybeNoSuchOverloadErr(part)
			}
			return types.Bool(answer(value, text))
		})))
}

// questionOfList is the same with a list of patterns.
func questionOfList[T any](name string, of *cel.Type, answer func(part T, patterns []string) bool) cel.EnvOption {
	return cel.Function(name, cel.MemberOverload(name, []*cel.Type{of, cel.ListType(cel.StringType)}, cel.BoolType,
		cel.BinaryBinding(func(part, list ref.Val) ref.Val {
			value, ok := part.Value().(T)
			lister, isList := list.(traits.Lister)
			if !ok || !isList {
				return types.MaybeNoSuchOverloadErr(part)
			}
			var patterns []string
			for it := lister.Iterator(); it.HasNext() == types.True; {
				text, ok := it.Next().Value().(string)
				if !ok {
					return types.MaybeNoSuchOverloadErr(list)
				}
				patterns = append(patterns, text)
			}
			return types.Bool(answer(value, patterns))
		})))
}

func newEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("call", callType),
		cel.Variable("commands", cel.ListType(commandType)),
		cel.Variable("command", commandType),
		cel.Variable("host", hostType),

		question("uses", callType, (*Facts).uses),
		question("within", callType, func(f *Facts, p string) bool { return f.within(p, false) }),
		question("may_be_within", callType, func(f *Facts, p string) bool { return f.within(p, true) }),
		question("reaches", callType, func(f *Facts, p string) bool { return f.reaches(p, false) }),
		question("may_reach", callType, func(f *Facts, p string) bool { return f.reaches(p, true) }),
		question("touches", callType, func(f *Facts, p string) bool { return f.touches(p, false) }),
		question("may_touch", callType, func(f *Facts, p string) bool { return f.touches(p, true) }),
		question("runs", commandType, func(c *command, p string) bool { return c.runs(p, false) }),
		question("may_run", commandType, func(c *command, p string) bool { return c.runs(p, true) }),
		question("takes", commandType, func(c *command, p string) bool { return !c.maybe && c.of.commandTouches(c, c.of.about(p), false) }),
		question("may_take", commandType, func(c *command, p string) bool { return c.of.commandTouches(c, c.of.about(p), true) }),
		question("has", commandType, func(c *command, p string) bool { return !c.maybe && c.has(p, false) }),
		question("may_have", commandType, func(c *command, p string) bool { return c.has(p, true) }),

		questionOfList("is_only", commandType, (*command).isOnly),
		question("named", commandType, func(c *command, p string) bool {
			return !c.unread && (c.plain && wordIs(p, c.program) || c.ownPlain && wordIs(p, c.own))
		}),
		question("given", commandType, func(c *command, p string) bool { return c.given(p) }),
		question("is", hostType, hostIs),
		questionOfList("stays_within", callType, (*Facts).staysWithin),
		questionOfList("reaches_only", callType, (*Facts).reachesOnly),
		questionOfList("touches_only", callType, (*Facts).touchesOnly),
	)
}

// Compile makes an engine of rules. One rule that is not valid, or that CEL
// does not take, refuses the whole set.
func Compile(rules []Rule) (*Engine, error) {
	if err := checkRules(rules); err != nil {
		return nil, err
	}
	e := &Engine{rules: make([]compiled, 0, len(rules))}
	if len(rules) == 0 {
		return e, nil
	}
	env, err := newEnv()
	if err != nil {
		return nil, fmt.Errorf("rule engine: %w", err)
	}
	for _, rule := range rules {
		c := compiled{id: rule.ID, kind: rule.Kind}
		expressions := map[*cel.Program]string{}
		if rule.Kind == Allow {
			expressions[&c.command], expressions[&c.host] = rule.allows()
		} else {
			expressions[&c.certain], expressions[&c.may] = rule.about(false), rule.about(true)
		}
		for program, expression := range expressions {
			if *program, err = compile(env, expression); err != nil {
				return nil, fmt.Errorf("rule %s: %w", rule.ID, err)
			}
		}
		e.rules = append(e.rules, c)
	}
	return e, nil
}

func checkRules(rules []Rule) error {
	if len(rules) > MaxRules {
		return fmt.Errorf("%d rules, at most %d", len(rules), MaxRules)
	}
	seen := map[string]bool{}
	for _, rule := range rules {
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("rule %s: %w", rule.ID, err)
		}
		if seen[rule.ID] {
			return fmt.Errorf("rule %s stands twice", rule.ID)
		}
		seen[rule.ID] = true
	}
	return nil
}

func compile(env *cel.Env, expression string) (cel.Program, error) {
	if expression == "" {
		return nil, nil
	}
	ast, issues := env.Compile(expression)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("compile: %w", issues.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("the rule is a %s and no condition", ast.OutputType())
	}
	return env.Program(ast, cel.CostLimit(costLimit))
}

// about is the CEL condition of a never or an ask rule.
func (r Rule) about(may bool) string {
	ask := func(certain, possible string) string {
		if may {
			return possible
		}
		return certain
	}
	return r.condition(func(m Match) string {
		var c conjunction
		if m.Tool != "" {
			c.add("call.uses(%s)", m.Tool)
		}
		c.any(ask("call.within", "call.may_be_within"), m.Workspaces)
		if m.Program != "" {
			var one conjunction
			one.add(ask("c.runs(%s)", "c.may_run(%s)"), m.Program)
			for _, arg := range m.ArgsAll {
				one.add(ask("c.has(%s)", "c.may_have(%s)"), arg)
			}
			one.any(ask("c.has", "c.may_have"), m.ArgsAny)
			for _, except := range r.Except {
				one = append(one, "!("+except.condition()+")")
			}
			// "cd ~ && rm notes.txt" names the home folder and does not delete
			// it: a folder as a whole is what this very command takes. The other
			// paths are asked about once, not for each command.
			wholes := slices.DeleteFunc(slices.Clone(m.Paths), func(name string) bool { return !isWhole(name) })
			m.Paths = slices.DeleteFunc(slices.Clone(m.Paths), isWhole)
			var ways []string
			if len(m.Paths) > 0 || len(wholes) == 0 {
				var way conjunction
				way.any(ask("call.touches", "call.may_touch"), m.Paths)
				ways = append(ways, append(way, "commands.exists(c, "+one.String()+")").String())
			}
			if len(wholes) > 0 {
				one.any(ask("c.takes", "c.may_take"), wholes)
				ways = append(ways, "commands.exists(c, "+one.String()+")")
			}
			c = append(c, "("+strings.Join(ways, " || ")+")")
			m.Paths = nil
		}
		c.any(ask("call.reaches", "call.may_reach"), m.Hosts)
		c.any(ask("call.touches", "call.may_touch"), m.Paths)
		return c.String()
	})
}

// allows are the CEL conditions of an allow rule: the one under which it covers
// a command, and the one under which it opens a host by itself.
func (r Rule) allows() (forCommand, forHost string) {
	shared := func(m Match) (c conjunction) {
		if m.Tool != "" {
			c.add("call.uses(%s)", m.Tool)
		}
		c.list("call.stays_within", m.Workspaces)
		return c
	}
	forCommand = r.condition(func(m Match) string {
		if m.Program == "" {
			return ""
		}
		c := shared(m)
		c.add("command.named(%s)", m.Program)
		for _, arg := range m.ArgsAll {
			c.add("command.given(%s)", arg)
		}
		c.any("command.given", m.ArgsAny)
		c.list("call.reaches_only", m.Hosts)
		c.list("call.touches_only", m.Paths)
		return c.String()
	})
	forHost = r.condition(func(m Match) string {
		if m.Program != "" {
			return ""
		}
		c := shared(m)
		c.any("host.is", m.Hosts)
		c.list("call.touches_only", m.Paths)
		return c.String()
	})
	return forCommand, forHost
}

// condition joins what each part of the rule asks for.
func (r Rule) condition(of func(Match) string) string {
	var parts []string
	for _, match := range r.Any {
		if text := of(match); text != "" {
			parts = append(parts, "("+text+")")
		}
	}
	return strings.Join(parts, " || ")
}

type conjunction []string

func (c *conjunction) add(format, pattern string) {
	*c = append(*c, fmt.Sprintf(format, strconv.Quote(pattern)))
}

func (c *conjunction) any(question string, patterns []string) {
	var alternatives []string
	for _, pattern := range patterns {
		alternatives = append(alternatives, question+"("+strconv.Quote(pattern)+")")
	}
	if len(alternatives) > 0 {
		*c = append(*c, "("+strings.Join(alternatives, " || ")+")")
	}
}

func (c *conjunction) list(question string, patterns []string) {
	var quoted []string
	for _, pattern := range patterns {
		quoted = append(quoted, strconv.Quote(pattern))
	}
	if len(quoted) > 0 {
		*c = append(*c, question+"(["+strings.Join(quoted, ", ")+"])")
	}
}

func (c conjunction) String() string { return strings.Join(c, " && ") }

// Evaluate compares a call with the rules. It reads nothing but its arguments.
// An error means that the call has no answer, and the caller refuses it.
func (e *Engine) Evaluate(f *Facts) (Result, error) {
	var result Result
	if len(e.rules) == 0 {
		return result, nil
	}
	call := opaque{f, callType}
	commands := make([]ref.Val, len(f.commands))
	for i := range f.commands {
		commands[i] = opaque{&f.commands[i], commandType}
	}
	input := map[string]any{"call": call, "commands": types.NewRefValList(types.DefaultTypeAdapter, commands)}
	var allow []compiled
	for _, rule := range e.rules {
		if rule.kind == Allow {
			allow = append(allow, rule)
			continue
		}
		may, err := holds(rule.may, input)
		if err != nil {
			return Result{}, fmt.Errorf("rule %s: %w", rule.id, err)
		}
		if !may {
			continue
		}
		certain, err := holds(rule.certain, input)
		if err != nil {
			return Result{}, fmt.Errorf("rule %s: %w", rule.id, err)
		}
		hit := Hit{Rule: rule.id, Certain: certain}
		if rule.kind == Never {
			result.Never = append(result.Never, hit)
		} else {
			result.Ask = append(result.Ask, hit)
		}
	}
	if len(allow) == 0 || f.computed {
		return result, nil
	}
	for i := range f.commands {
		if f.commands[i].maybe {
			continue // an argument of a command that is covered or not
		}
		input["command"] = commands[i]
		rules, err := allowing(allow, input, func(rule compiled) cel.Program { return rule.command })
		if err != nil {
			return Result{}, err
		}
		if len(rules) == 0 {
			result.Commands = nil
			break
		}
		result.Commands = append(result.Commands, rules...)
	}
	slices.Sort(result.Commands)
	result.Commands = slices.Compact(result.Commands)
	for i, host := range f.hosts {
		input["host"] = opaque{&f.hosts[i], hostType}
		rules, err := allowing(allow, input, func(rule compiled) cel.Program { return rule.host })
		if err != nil {
			return Result{}, err
		}
		// A program that may run may also reach what it names.
		rules = append(rules, result.Commands...)
		if len(rules) > 0 {
			if result.Hosts == nil {
				result.Hosts = map[string][]string{}
			}
			slices.Sort(rules)
			result.Hosts[host.Text] = slices.Compact(rules)
		}
	}
	return result, nil
}

func allowing(rules []compiled, input map[string]any, program func(compiled) cel.Program) ([]string, error) {
	var ids []string
	for _, rule := range rules {
		ok, err := holds(program(rule), input)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", rule.id, err)
		}
		if ok {
			ids = append(ids, rule.id)
		}
	}
	return ids, nil
}

func holds(program cel.Program, input map[string]any) (bool, error) {
	if program == nil {
		return false, nil
	}
	value, _, err := program.Eval(input)
	if err != nil {
		return false, err
	}
	answer, ok := value.Value().(bool)
	if !ok {
		return false, fmt.Errorf("the rule gives %v and no answer", value)
	}
	return answer, nil
}

// The answers. Names of programs, tools, hosts and files are compared without
// case for never and ask, because the file system of a Mac or of Windows does
// so; an argument is compared as it is written.

func (f *Facts) uses(pattern string) bool {
	return fits(strings.ToLower(pattern), strings.ToLower(f.tool))
}

func (c *command) runs(pattern string, may bool) bool {
	if c.unread {
		// The wrapper itself is known; what it starts is not.
		return may || c.name != "" && fits(strings.ToLower(pattern), c.name)
	}
	pattern = strings.ToLower(pattern)
	if !may {
		return !c.maybe && c.name != "" && (fits(pattern, c.name) || c.own.Text != "" && fits(pattern, strings.ToLower(c.own.Text)))
	}
	return wordMayBe(pattern, changed(c.program, strings.ToLower)) || c.own.Text != "" && fits(pattern, strings.ToLower(c.own.Text))
}

func (c *command) given(pattern string) bool {
	if c.unread {
		return false
	}
	if c.subcommand != "" && gitCommands[pattern] {
		return c.subcommand == pattern
	}
	return slices.ContainsFunc(c.args, func(a argument) bool { return wordIs(pattern, a.word) })
}

func hostIs(host *shellscan.Word, pattern string) bool { return wordIs(hostPatternOf(pattern), *host) }

func hostPatternOf(pattern string) string {
	if canonical, err := netdest.CanonicalHost(pattern); err == nil {
		return strings.ToLower(canonical)
	}
	return strings.ToLower(pattern)
}

func (f *Facts) reaches(pattern string, may bool) bool {
	pattern = hostPatternOf(pattern)
	for _, host := range f.hosts {
		if wordIs(pattern, host) || may && wordMayBe(pattern, host) {
			return true
		}
	}
	return may && (f.unread() || slices.ContainsFunc(f.mayReach, func(host shellscan.Word) bool { return wordIs(pattern, host) }))
}

func (f *Facts) reachesOnly(patterns []string) bool {
	return !slices.ContainsFunc(f.hosts, func(host shellscan.Word) bool {
		return !slices.ContainsFunc(patterns, func(pattern string) bool { return wordIs(hostPatternOf(pattern), host) })
	})
}

// unread reports whether some command of the call is unknown altogether.
func (f *Facts) unread() bool {
	return slices.ContainsFunc(f.commands, func(c command) bool { return c.unread })
}

func (f *Facts) within(pattern string, may bool) bool {
	below := func(w shellscan.Word) bool { return isBelow(f.absolute(pattern), w, true, may) }
	if f.workspace != "" && below(shellscan.Word{Text: f.workspace}) {
		return true
	}
	if f.workspace == "" && may || may && f.unread() {
		return true
	}
	for i := range f.commands {
		if below(f.commands[i].dir) || may && slices.ContainsFunc(f.commands[i].allFiles(), below) {
			return true
		}
	}
	return false
}

func (f *Facts) staysWithin(patterns []string) bool {
	inside := func(w shellscan.Word) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool { return isBelow(f.absolute(pattern), w, false, false) })
	}
	if f.workspace == "" || !inside(shellscan.Word{Text: f.workspace}) {
		return false
	}
	return !slices.ContainsFunc(f.commands, func(c command) bool { return !inside(c.dir) })
}

// isFileName says that a path of a rule names a file by the look of its name.
func isFileName(pattern string) bool {
	name := path.Base(pattern)
	return !strings.Contains(name, "*") && (strings.HasPrefix(name, ".env") || strings.LastIndexByte(name, '.') > 0)
}

// isWhole says that a path names a folder as a whole and not what is in it.
func isWhole(pattern string) bool { return strings.HasSuffix(slashed(pattern), "/.") }

// place is a path of a rule in the project and on the computer of a call.
type place struct {
	pattern string
	holding string // what a folder has to hold for the path to go with it
	whole   bool
	unknown bool // it is the home directory, and nobody knows which that is
}

func (p place) fits(file shellscan.Word, may bool) bool {
	if p.whole {
		return p.unknown && may || !p.unknown && isAll(p.pattern, file, may)
	}
	return isBelow(p.pattern, file, true, may)
}

func (f *Facts) about(pattern string) place {
	anywhere, whole := strings.CutSuffix(slashed(pattern), "/.")
	switch rest, atHome := strings.CutPrefix(anywhere, "~/"); {
	case anywhere == "~" && f.home == "":
		return place{whole: whole, unknown: true, pattern: "*/~", holding: "/\x00"}
	case anywhere == "~":
		anywhere = f.home
	case atHome && f.home == "":
		anywhere = "*/" + rest
	case atHome || strings.HasPrefix(anywhere, "/"):
		anywhere = f.absolute(anywhere)
	default: // a name without a place is meant wherever it stands
		anywhere = "*/" + strings.TrimPrefix(anywhere, "./")
	}
	// A folder that a command takes as a whole can hold the file. A name without
	// a place could stand in every folder there is, so for one of those only the
	// project itself, or what holds it, counts: "tar czf all.tgz ." may take .env
	// along, and "rm -rf build" is not held back for it.
	holding := anywhere
	if strings.HasPrefix(anywhere, "*/") {
		holding = f.workspace + "/\x00/\x00" // stands for all that is in the project
	}
	return place{pattern: anywhere, holding: holding, whole: whole}
}

func (f *Facts) touches(pattern string, may bool) bool {
	at := f.about(pattern)
	fitting := func(file shellscan.Word) bool { return at.fits(file, may) }
	if slices.ContainsFunc(f.files, fitting) || may && (f.unread() || slices.ContainsFunc(f.mayTouch, fitting)) {
		return true
	}
	for i := range f.commands {
		if c := &f.commands[i]; (may || !c.maybe) && f.commandTouches(c, at, may) {
			return true
		}
	}
	return false
}

// commandTouches is touches for what one command names.
func (f *Facts) commandTouches(c *command, at place, may bool) bool {
	if c.unread && may {
		return true
	}
	files, named, tree := c.files, c.named, c.takesTree()
	switch {
	case at.whole:
		files = c.takes
	case c.name == "find" && tree:
		files = slices.Concat(files, c.takes)
	case c.name == "find" || c.name == "fd":
		named = nil // it only says what there is
	}
	if slices.ContainsFunc(files, func(file shellscan.Word) bool { return at.fits(file, may) }) || slices.ContainsFunc(named, func(file shellscan.Word) bool {
		if !at.whole && isFileName(at.pattern) {
			// Nothing stands below a file, and no star of a name holds a slash.
			return (may || written(file)) && c.asksFor(path.Base(at.pattern)) && pathMayBe(strings.ToLower(at.pattern), changed(file, strings.ToLower))
		}
		return at.fits(file, may)
	}) {
		return true
	}
	if !tree {
		return false
	}
	folder, in := strings.CutSuffix(at.pattern, "/*")
	isFolder := func(file shellscan.Word) bool { return isBelow(folder, file, true, false) }
	if in && may && (slices.ContainsFunc(c.takes, isFolder) || slices.ContainsFunc(c.named, isFolder)) {
		return true // the folder itself, with what the rule keeps in it
	}
	// Whether a folder holds the one that is meant is certain when both are
	// written out.
	certain := at.whole && at.holding == at.pattern
	holds := func(file shellscan.Word) bool {
		return (may || certain && written(file)) && holdsBelow(file, at.holding)
	}
	// What has a name is not the project, which could hold a file from anywhere.
	return slices.ContainsFunc(c.takes, holds) || at.holding == at.pattern && slices.ContainsFunc(c.named, holds)
}

// allFiles are the files that a command names and the ones that a search by
// name hands to it.
func (c *command) allFiles() []shellscan.Word {
	if c.searched {
		return slices.Concat(c.files, c.named)
	}
	return c.files
}

// touchesOnly is about every word that can name a file, so a word it does not
// know as a file outside the paths keeps the rule from covering the call.
func (f *Facts) touchesOnly(patterns []string) bool {
	inside := func(w shellscan.Word) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool {
			absolute := f.absolute(pattern)
			return strings.HasPrefix(absolute, "/") && isBelow(absolute, w, false, false)
		})
	}
	outside := func(w shellscan.Word) bool { return !inside(w) }
	if slices.ContainsFunc(f.files, outside) {
		return false
	}
	touched := len(f.files) > 0
	for i := range f.commands {
		c := &f.commands[i]
		if c.maybe {
			continue
		}
		for _, file := range c.allFiles() {
			if c.subcommand != "" && file.Text == path.Join(c.dir.Text, c.subcommand) {
				continue // the word that says what git does
			}
			touched = true
			if outside(file) {
				return false
			}
		}
	}
	return touched
}

// absolute gives a pattern for a file or a directory its place.
func (f *Facts) absolute(pattern string) string {
	pattern = slashed(pattern)
	switch {
	case pattern == "~" || strings.HasPrefix(pattern, "~/"):
		pattern = f.home + pattern[1:]
	case strings.HasPrefix(pattern, "/"):
	case f.workspace != "":
		pattern = f.workspace + "/" + strings.TrimPrefix(pattern, "./")
	default:
		return pattern
	}
	return withoutPrivate(path.Clean(pattern))
}

// isBelow reports whether a path is what the pattern names or stands below it.
func isBelow(pattern string, w shellscan.Word, fold, may bool) bool {
	if fold {
		pattern, w = strings.ToLower(pattern), changed(w, strings.ToLower)
	}
	compare := wordIs
	if may {
		compare = pathMayBe
	}
	return compare(pattern, w) || compare(strings.TrimSuffix(pattern, "/")+"/*", w)
}

// isAll reports whether a word is the folder itself, or a filename pattern for
// all that stands directly in it.
func isAll(folder string, w shellscan.Word, may bool) bool {
	folder, w = strings.ToLower(folder), changed(w, strings.ToLower)
	if wordIs(folder, w) || may && (isNowhere(w) || pathMayBe(folder, w)) {
		return true
	}
	if w.Glob {
		in, name := path.Split(w.Parts[0])
		if strings.Trim(name+strings.Join(w.Parts[1:], ""), "./") == "" && fits(folder, strings.TrimSuffix(in, "/")) {
			return true
		}
	}
	if !may {
		return false
	}
	// "$HOME"/.[a-z]*: the last slash stands in a later piece, and behind it is
	// nothing that names one file.
	for i, piece := range slices.Backward(w.Parts) {
		if cut := strings.LastIndexByte(piece, '/'); cut >= 0 {
			head := shellscan.Word{Parts: append(slices.Clone(w.Parts[:i]), piece[:cut])}
			return i > 0 && i < len(w.Parts)-1 && strings.Trim(piece[cut:]+strings.Join(w.Parts[i+1:], ""), "./") == "" && wordMayBe(folder, head)
		}
	}
	return false
}

// holdsBelow reports whether what the pattern names can stand below a path.
func holdsBelow(w shellscan.Word, pattern string) bool {
	if isNowhere(w) {
		return true
	}
	w = changed(w, strings.ToLower)
	parts := slices.Clone(w.Parts)
	if parts == nil {
		parts = []string{w.Text}
	}
	parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], "/") + "/"
	return mayFit(strings.ToLower(pattern), append(parts, ""), false)
}
