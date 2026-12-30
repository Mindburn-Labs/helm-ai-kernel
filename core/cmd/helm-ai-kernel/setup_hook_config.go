package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	resyntax "regexp/syntax"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
	"mvdan.cc/sh/v3/syntax"
)

// populateSetupPolicyProfileDigest validates a custom policy before setup
// writes a hook command, then records the exact raw-file digest that the hook
// must continue to see on every later decision. Re-running setup is the
// explicit operator approval path for a changed policy file.
func populateSetupPolicyProfileDigest(opts *setupOptions) error {
	opts.PolicyProfileSHA256 = ""
	if strings.TrimSpace(opts.PolicyProfile) == "" {
		return nil
	}
	_, digest, err := workstation.LoadPolicyProfileFileWithDigest(opts.PolicyProfile)
	if err != nil {
		return err
	}
	opts.PolicyProfileSHA256 = digest
	return nil
}

// inheritInstalledHookSettings keeps what the installed HELM hook names and
// the caller did not: a custom policy profile and the path of a signing seed.
// The later status comparison still uses the full current command, including
// the recomputed digest. The seed path goes into its own field, because status
// does not print it.
func inheritInstalledHookSettings(opts *setupOptions, path, bin string) error {
	needSeed := strings.TrimSpace(opts.SigningSeedFile) == ""
	if opts.PolicyProfileSet && !needSeed {
		return nil
	}
	commands, err := setupInstalledHookCommands(*opts, path, bin)
	if err != nil {
		return err
	}
	var profiles, seeds []string
	for _, command := range commands {
		profile, _, _, err := installedHookPolicyProfile(command)
		if err != nil {
			return fmt.Errorf("read the policy profile and signing seed of the installed hook (`setup remove` with the same --scope clears it): %w", err)
		}
		words, err := staticSetupHookWords(command)
		if err != nil {
			return fmt.Errorf("read the policy profile and signing seed of the installed hook (`setup remove` with the same --scope clears it): %w", err)
		}
		seed := ""
		if i := slices.Index(words, "--signing-seed-file"); i >= 0 && i+1 < len(words) {
			seed = words[i+1]
		}
		profiles, seeds = append(profiles, profile), append(seeds, seed)
	}
	if !opts.PolicyProfileSet && len(profiles) > 0 {
		if slices.ContainsFunc(profiles, func(p string) bool { return p != profiles[0] }) {
			return errors.New("ambiguous matching installed hook commands: they name different policy profiles; name one with --policy-profile")
		}
		opts.PolicyProfile = profiles[0]
	}
	if needSeed && len(seeds) > 0 {
		if slices.ContainsFunc(seeds, func(s string) bool { return s != seeds[0] }) {
			return errors.New("ambiguous matching installed hook commands: they name different signing seeds; name one with --signing-seed-file")
		}
		opts.installedSeedFile = seeds[0]
	}
	return nil
}

// installedHookDataDir is the data folder that Claude Code's installed HELM
// hook names, or "" when there is none to read. Setup run without --data-dir
// would otherwise add a second hook for the default folder and leave the first
// one as it was. A project's settings may come from a shared repository, so a
// folder counts only when it is absolute, as setup writes it, and exists here.
func installedHookDataDir(opts setupOptions) (string, error) {
	if opts.Target != "claude-code" {
		return "", nil
	}
	commands, err := setupHookCommands(opts, setupHookConfigPath(opts))
	if err != nil {
		// The command that reads the hook next reports why it cannot.
		return "", nil
	}
	dir := ""
	for _, command := range commands {
		if !strings.HasPrefix(hookCommandArguments(bareHookCommand(command)), "hook pre-tool --client claude-code ") {
			continue
		}
		named := hookCommandDataDir(command)
		if info, err := os.Stat(named); !filepath.IsAbs(named) || err != nil || !info.IsDir() {
			continue
		}
		if dir == "" {
			dir = named
		} else if named != dir {
			return "", fmt.Errorf("the installed Kernel hooks name different data folders, %q and %q; name one with --data-dir", dir, named)
		}
	}
	return dir, nil
}

// hookCommandDataDir is the data folder that a HELM hook command names, or "".
func hookCommandDataDir(command string) string {
	words, _ := staticSetupHookWords(command)
	if i := slices.Index(words, "--data-dir"); i >= 0 && i+1 < len(words) {
		return words[i+1]
	}
	return ""
}

// printKeptPolicy says which policy setup keeps from the installed hook, because
// the hook of a shared project may name one that the user has not seen.
func printKeptPolicy(stderr io.Writer, opts setupOptions, path string) {
	if opts.PolicyProfile != "" && !opts.PolicyProfileSet {
		fmt.Fprintf(stderr, "setup: keeps the policy %s that the hook in %s names; setup with --policy-profile \"\" goes back to the built-in one\n", opts.PolicyProfile, path)
	}
}

// setupInstalledHookCommands lists the commands of this install's HELM hook,
// also those that start another copy of the program.
func setupInstalledHookCommands(opts setupOptions, path, bin string) ([]string, error) {
	commands, err := setupHookCommands(opts, path)
	key := hookCommandKey(setupHookCommand(opts, bin))
	return slices.DeleteFunc(commands, func(command string) bool { return hookCommandKey(command) != key }), err
}

// setupHookCommands lists every pre-tool hook command of the client.
func setupHookCommands(opts setupOptions, path string) ([]string, error) {
	var commands []string
	switch opts.Target {
	case "hermes":
		commands = hermesInstalledHookCommands(path)
	case "deepseek":
		commands = deepseekInstalledHookCommands(path)
	default:
		root, err := readJSONObject(path)
		if os.IsNotExist(err) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read hook config: %w", err)
		}
		hooks, ok := root["hooks"].(map[string]any)
		if !ok {
			return nil, nil
		}
		for _, item := range arrayValue(hooks, "PreToolUse") {
			if obj, ok := item.(map[string]any); ok {
				for _, hook := range arrayValue(obj, "hooks") {
					commands = append(commands, hookCommandFromAny(hook))
				}
			}
		}
	}
	return commands, nil
}

// setupHookFound reports whether this install's HELM hook is there at all,
// whatever program path, policy or seed it names.
func setupHookFound(opts setupOptions, path, bin string) bool {
	commands, err := setupInstalledHookCommands(opts, path, bin)
	return err == nil && len(commands) > 0
}

func installedHookPolicyProfile(command string) (profile, digest string, custom bool, err error) {
	words, err := staticSetupHookWords(command)
	if err != nil {
		return "", "", false, err
	}
	seenProfile, seenDigest := false, false
	for i := 0; i < len(words); i++ {
		if words[i] != "--policy-profile" && words[i] != "--policy-profile-sha256" {
			continue
		}
		if i+1 == len(words) || words[i+1] == "--policy-profile" || words[i+1] == "--policy-profile-sha256" {
			return "", "", false, fmt.Errorf("%s requires one static argument", words[i])
		}
		i++
		if words[i-1] == "--policy-profile" {
			if seenProfile {
				return "", "", false, errors.New("duplicate --policy-profile")
			}
			profile, seenProfile = words[i], true
		} else {
			if seenDigest {
				return "", "", false, errors.New("duplicate --policy-profile-sha256")
			}
			digest, seenDigest = words[i], true
		}
	}
	if seenProfile != seenDigest || (seenProfile && (profile == "" || digest == "")) {
		return "", "", false, errors.New("matching installed hook has unpaired --policy-profile arguments")
	}
	return profile, digest, seenProfile, nil
}

// staticSetupHookWords splits a command of static words. The only shell code it
// accepts is what setup itself writes around the hook: see bareHookCommand.
func staticSetupHookWords(command string) ([]string, error) {
	file, err := syntax.NewParser().Parse(strings.NewReader(bareHookCommand(command)), "")
	if err != nil {
		return nil, err
	}
	if len(file.Stmts) != 1 {
		return nil, fmt.Errorf("must contain one command")
	}
	stmt := file.Stmts[0]
	if stmt.Negated || stmt.Background || stmt.Coprocess || len(stmt.Redirs) != 0 {
		return nil, fmt.Errorf("must be a direct command without shell operators")
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 {
		return nil, fmt.Errorf("must be a direct static command")
	}
	words := make([]string, 0, len(call.Args))
	for _, word := range call.Args {
		value, ok := staticSetupHookWord(word)
		if !ok {
			return nil, fmt.Errorf("contains a non-static argument")
		}
		words = append(words, value)
	}
	return words, nil
}

func staticSetupHookWord(word *syntax.Word) (string, bool) {
	var value strings.Builder
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			value.WriteString(unescapeSetupHookLiteral(part.Value))
		case *syntax.SglQuoted:
			if part.Dollar {
				return "", false
			}
			value.WriteString(part.Value)
		case *syntax.DblQuoted:
			if part.Dollar {
				return "", false
			}
			for _, inner := range part.Parts {
				literal, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				value.WriteString(literal.Value)
			}
		default:
			return "", false
		}
	}
	return value.String(), true
}

func unescapeSetupHookLiteral(value string) string {
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++
		}
		out.WriteByte(value[i])
	}
	return out.String()
}

func installSetupHook(opts setupOptions, bin string) error {
	if opts.Target == "hermes" {
		return upsertHermesHookConfig(setupHookConfigPath(opts), setupHookMatcher(opts.Target), setupHookCommand(opts, bin), setupPrivateFileRoot(opts))
	}
	if opts.Target == "deepseek" {
		hookPath := setupHookConfigPath(opts)
		if err := upsertDeepSeekHookConfig(hookPath, setupHookMatcher(opts.Target), setupHookCommand(opts, bin), setupPrivateFileRoot(opts)); err != nil {
			return err
		}
		return upsertDeepSeekProfile(setupClientConfigPath(opts), hookPath, setupPrivateFileRoot(opts))
	}
	return upsertHookConfig(opts.Target, setupHookConfigPath(opts), setupHookMatcher(opts.Target), setupHookCommand(opts, bin), setupPrivateFileRoot(opts))
}

func removeSetupHook(opts setupOptions, bin string) error {
	if opts.Target == "hermes" {
		return removeHermesHookConfig(setupHookConfigPath(opts), setupHookCommand(opts, bin), setupPrivateFileRoot(opts))
	}
	if opts.Target == "deepseek" {
		hookPath := setupHookConfigPath(opts)
		if err := removeDeepSeekHookConfig(hookPath, setupHookCommand(opts, bin), setupPrivateFileRoot(opts)); err != nil {
			return err
		}
		return removeDeepSeekProfile(setupClientConfigPath(opts), hookPath, setupPrivateFileRoot(opts))
	}
	return removeHookConfig(setupHookConfigPath(opts), setupHookCommand(opts, bin), setupPrivateFileRoot(opts))
}

func setupHookInstalled(opts setupOptions, path, bin string) bool {
	if filepath.Clean(path) != filepath.Clean(setupHookConfigPath(opts)) {
		return false
	}
	readPath := path
	if root := setupPrivateFileRoot(opts); root != "" {
		resolved, err := privateFileWritePath(path, root)
		if err != nil {
			return false
		}
		readPath = resolved
	}
	if opts.Target == "hermes" {
		return hermesHookInstalled(readPath, setupHookCommand(opts, bin))
	}
	if opts.Target == "deepseek" {
		command := setupHookCommand(opts, bin)
		if !deepseekHookInstalled(readPath, command) {
			return false
		}
		return deepseekProfileInstalled(setupClientConfigPath(opts), readPath)
	}
	config, err := readJSONObject(readPath)
	if err != nil {
		return false
	}
	hooks, ok := config["hooks"].(map[string]any)
	if !ok {
		return false
	}
	return hookCommandConfigPresent(arrayValue(hooks, "PreToolUse"), setupHookCommand(opts, bin))
}

func setupHookConfigPath(opts setupOptions) string {
	switch opts.Target {
	case "claude-code":
		if opts.Scope == "project" {
			return filepath.Join(opts.Workspace, ".claude", "settings.json")
		}
		return setupUserPath(".claude", "settings.json")
	case "codex":
		if opts.Scope == "project" {
			return filepath.Join(opts.Workspace, ".codex", "hooks.json")
		}
		return setupUserPath(".codex", "hooks.json")
	case "hermes":
		return hermesConfigPath(opts)
	case "deepseek":
		return deepseekHookPath(opts)
	default:
		return ""
	}
}

// setupHookMatcher lists the tools a client sends to the hook. A tool left out
// is never seen. The list holds the client's tools that run a command or
// code, write a file, read one, fetch a URL or call an MCP server, as far as
// the hook has a class for them. The tools left out are named in CTL-035
// bypass_assumptions and in docs/INTEGRATIONS/<client>.md:
//   - Claude Code: WebSearch (it names no URL, so the hook could only refuse
//     it), Task (a subagent, whose own tool calls reach the hook) and
//     TodoWrite (the client's own task list).
//   - Hermes: web_search, skill_manage, memory, cronjob_manage and
//     process_manage, which the hook has no class for.
func setupHookMatcher(target string) string {
	switch target {
	case "codex":
		return "^(Bash|apply_patch|mcp__.*)$"
	case "hermes":
		return "^(terminal|write_file|patch|read_file|search_files|web_extract|execute_code|browser_navigate|vision_analyze|mcp_.*)$"
	case "deepseek":
		return "^(bash|write|edit|read|grep|glob|webfetch|mcp_.*)$"
	default:
		return "^(Bash|PowerShell|Monitor|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|WebFetch|ReadMcpResourceTool|ListMcpResourcesTool|mcp__.*)$"
	}
}

// setupHookMatcherTools lists concrete tools and the MCP family pattern.
// A single example name cannot establish coverage of that family.
func setupHookMatcherTools(target string) []string {
	body := strings.TrimSuffix(strings.TrimPrefix(setupHookMatcher(target), "^("), ")$")
	return strings.Split(body, "|")
}

// setupHookMatcherMissing lists the tools this release routes to the hook
// that matcher does not route.
func setupHookMatcherMissing(target, matcher string) []string {
	return setupHookMatchersMissing(target, []string{matcher})
}

// setupHookMatchersMissing lists the tools this release routes to the hook
// that none of matchers routes: a tool reaches the hook when any entry that
// holds it routes the tool.
func setupHookMatchersMissing(target string, matchers []string) []string {
	var missing []string
	for _, tool := range setupHookMatcherTools(target) {
		routed := false
		for _, matcher := range matchers {
			if setupMatcherCoversTool(target, matcher, tool) {
				routed = true
				break
			}
		}
		if !routed {
			missing = append(missing, tool)
		}
	}
	return missing
}

// setupMatcherCoversTool proves family coverage only for simple unrestricted
// prefix branches. More complex custom expressions remain unverified; sampling
// any finite set of MCP names cannot prove that future names reach the hook.
func setupMatcherCoversTool(target, matcher, tool string) bool {
	if tool != "mcp__.*" && tool != "mcp_.*" {
		return setupMatcherRoutes(target, matcher, tool)
	}
	if matcher == "" || matcher == "*" {
		return true
	}
	if target == "claude-code" && claudePlainMatcher.MatchString(matcher) {
		return false
	}
	re, err := resyntax.Parse(matcher, resyntax.Perl)
	return err == nil && setupRegexCoversMCP(re, strings.TrimSuffix(tool, ".*"), false, false)
}

func setupRegexCoversMCP(re *resyntax.Regexp, prefix string, start, end bool) bool {
	switch re.Op {
	case resyntax.OpCapture:
		return setupRegexCoversMCP(re.Sub[0], prefix, start, end)
	case resyntax.OpAlternate:
		for _, branch := range re.Sub {
			if setupRegexCoversMCP(branch, prefix, start, end) {
				return true
			}
		}
	case resyntax.OpConcat:
		parts := re.Sub
		if parts[0].Op == resyntax.OpBeginText || parts[0].Op == resyntax.OpBeginLine {
			start, parts = true, parts[1:]
		}
		if len(parts) > 0 && (parts[len(parts)-1].Op == resyntax.OpEndText || parts[len(parts)-1].Op == resyntax.OpEndLine) {
			end, parts = true, parts[:len(parts)-1]
		}
		if len(parts) == 1 {
			return setupRegexCoversMCP(parts[0], prefix, start, end)
		}
		if len(parts) == 2 && parts[0].Op == resyntax.OpLiteral && parts[1].Op == resyntax.OpStar {
			wildcard := parts[1].Sub[0].Op
			return strings.HasPrefix(prefix, string(parts[0].Rune)) && (wildcard == resyntax.OpAnyChar || wildcard == resyntax.OpAnyCharNotNL)
		}
	case resyntax.OpLiteral:
		literal := string(re.Rune)
		return !end && ((!start && strings.Contains(prefix, literal)) || strings.HasPrefix(prefix, literal))
	case resyntax.OpStar:
		return re.Sub[0].Op == resyntax.OpAnyChar || re.Sub[0].Op == resyntax.OpAnyCharNotNL
	case resyntax.OpEmptyMatch:
		return !end
	}
	return false
}

// claudePlainMatcher is the matcher Claude Code reads as tool names rather
// than as a regular expression: letters, digits, "_" and "|" only.
var claudePlainMatcher = regexp.MustCompile(`^[A-Za-z0-9_|]+$`)

// setupMatcherRoutes reports whether a client sends tool to a hook entry with
// this matcher. An empty matcher or "*" routes every tool. Claude Code reads
// a matcher of plain names as a list of exact names separated by "|" and any
// other matcher as a regular expression that may match anywhere in the name,
// and setup reads a Claude Code matcher the same way. The matchers of the
// other clients are read as regular expressions that may match anywhere in
// the name; a client that anchors them, or reads a plain name exactly,
// routes no more than setup reports, and may route less. A matcher that does
// not compile routes no tool.
func setupMatcherRoutes(target, matcher, tool string) bool {
	if matcher == "" || matcher == "*" {
		return true
	}
	if target == "claude-code" && claudePlainMatcher.MatchString(matcher) {
		for _, name := range strings.Split(matcher, "|") {
			if name == tool {
				return true
			}
		}
		return false
	}
	compiled, err := regexp.Compile(matcher)
	return err == nil && compiled.MatchString(tool)
}

// setupHookEntry is one hook entry that holds the HELM hook: its matcher,
// whether it also holds other hooks, whether the HELM hook in it is too short
// for a person to answer, and whether a failure of the HELM hook in
// it lets the action through although setup can prevent that.
type setupHookEntry struct {
	matcher   string
	shared    bool
	failsOpen bool
	short     bool
}

// hookCannotWait reports whether an installed HELM hook ends before a person can
// answer, as one of a release before the console had buttons does.
func hookCannotWait(target, command string, timeout any) bool {
	seconds, _ := strconv.ParseFloat(fmt.Sprint(timeout), 64)
	return setupHookHolds(target) && (!strings.Contains(command, " --hold ") || seconds < setupHookTimeout.Seconds())
}

// hookAnswerUnchecked reports whether an installed HELM hook command lacks the
// hookAnswerCheck that setup writes for the client here.
func hookAnswerUnchecked(target, command string) bool {
	return setupHookChecksAnswer(target, runtime.GOOS) && !strings.HasPrefix(command, hookAnswerCheck)
}

// setupInstalledHookEntries reads the client's hook configuration for the
// entries that hold the HELM hook.
func setupInstalledHookEntries(opts setupOptions, path, bin string) []setupHookEntry {
	readPath := path
	if root := setupPrivateFileRoot(opts); root != "" {
		resolved, err := privateFileWritePath(path, root)
		if err != nil {
			return nil
		}
		readPath = resolved
	}
	key := hookCommandKey(setupHookCommand(opts, bin))
	var entries []setupHookEntry
	if opts.Target == "hermes" {
		root, err := readYAMLObject(readPath)
		if err != nil {
			return nil
		}
		for _, item := range hermesPreToolCallEntries(hermesHooksMap(root)) {
			obj, _ := item.(map[string]any)
			if command := yamlString(obj["command"]); hookCommandKey(command) == key {
				entries = append(entries, setupHookEntry{matcher: yamlString(obj["matcher"]), failsOpen: hookAnswerUnchecked(opts.Target, command)})
			}
		}
		return entries
	}
	root, err := readJSONObject(readPath)
	if err != nil {
		return nil
	}
	hooks, ok := root["hooks"].(map[string]any)
	if !ok {
		return nil
	}
	for _, item := range arrayValue(hooks, "PreToolUse") {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		hookItems, _ := obj["hooks"].([]any)
		matcher, _ := obj["matcher"].(string)
		entry := setupHookEntry{matcher: matcher, shared: len(hookItems) > 1}
		found := false
		for _, h := range hookItems {
			if hookCommandKey(hookCommandFromAny(h)) == key {
				found = true
				hookObj, _ := h.(map[string]any)
				entry.failsOpen = entry.failsOpen || hookAnswerUnchecked(opts.Target, hookCommandFromAny(h)) ||
					setupHookOnFailure(opts.Target, runtime.GOOS) && hookObj["onFailure"] != "block"
				entry.short = entry.short || hookCannotWait(opts.Target, hookCommandFromAny(h), hookObj["timeout"])
			}
		}
		if found {
			entries = append(entries, entry)
		}
	}
	return entries
}

// observeSetupHookMatcher reports the matcher of an installed hook and
// whether it routes every tool this release routes. An outdated matcher
// leaves calls the hook would decide unseen, so the install is degraded.
func observeSetupHookMatcher(opts setupOptions, summary *setupSummary) {
	if !summary.HookInstalled {
		if setupHookFound(opts, summary.HookConfigPath, summary.BinaryPath) {
			summary.HookFailsOpen = slices.ContainsFunc(
				setupInstalledHookEntries(opts, summary.HookConfigPath, summary.BinaryPath),
				func(e setupHookEntry) bool { return e.failsOpen })
			summary.ClientState = "degraded"
			summary.Lifecycle = ""
			risk := ""
			if summary.HookFailsOpen {
				risk = " Until then an action can run without a Kernel decision when the Kernel program fails."
			}
			summary.Warnings = append(summary.Warnings, fmt.Sprintf(
				"%s: the installed Kernel hook does not match this Kernel program and its settings, for example because an earlier release wrote it, the program moved or the policy file changed. Run %s to bring it up to date.%s",
				summary.HookConfigPath, setupRecoveryCommand(opts), risk))
		}
		return
	}
	entries := setupInstalledHookEntries(opts, summary.HookConfigPath, summary.BinaryPath)
	if len(entries) == 0 {
		return
	}
	matchers := setupHookEntryMatchers(entries)
	summary.HookMatcher = matchers[0]
	summary.HookMatchers = matchers
	summary.HookMatcherExpected = setupHookMatcher(opts.Target)
	summary.HookMatcherMissingTools = setupHookMatchersMissing(opts.Target, matchers)
	summary.HookMatcherOutdated = len(summary.HookMatcherMissingTools) > 0
	if slices.ContainsFunc(entries, func(e setupHookEntry) bool { return e.failsOpen }) {
		client, since := "Claude Code", "Claude Code 2.1.295"
		if opts.Target == "codex" {
			client, since = "Codex", "Codex 0.173.0"
		}
		summary.HookFailsOpen = true
		summary.ClientState = "degraded"
		summary.Lifecycle = ""
		summary.Warnings = append(summary.Warnings, fmt.Sprintf(
			"%s: %s can run the action when the Kernel hook crashes, times out or cannot start. Run %s, and %s or later blocks it instead.",
			summary.HookConfigPath, client, setupRecoveryCommand(opts), since))
	} else if slices.ContainsFunc(entries, func(e setupHookEntry) bool { return e.short }) {
		summary.HookCannotWait = true
		summary.ClientState = "degraded"
		summary.Lifecycle = ""
		summary.Warnings = append(summary.Warnings, fmt.Sprintf(
			"%s: an earlier release wrote this Kernel hook, and it ends before you can answer when an action waits for your yes. Run %s to bring it up to date.",
			summary.HookConfigPath, setupRecoveryCommand(opts)))
	}
	if !summary.HookMatcherOutdated {
		return
	}
	summary.ClientState = "degraded"
	summary.Lifecycle = ""
	// setup rewrites the matcher of an entry that holds only the HELM hook.
	// An entry it shares with other hooks is the user's own, so for one of
	// those the fix is an edit, which the warning names.
	for _, entry := range entries {
		if !entry.shared {
			summary.HookMatcherUpgradeCommand = setupRecoveryCommand(opts)
			return
		}
	}
	summary.Warnings = append(summary.Warnings, setupSharedHookEntryWarnings(opts, summary.HookConfigPath, summary.BinaryPath)...)
}

// observeForeignHooks names each HELM hook in the file that another install
// wrote, such as one that a colleague committed for their own machine. The
// client asks that one too, and an action it blocks stays blocked.
func observeForeignHooks(opts setupOptions, summary *setupSummary) {
	commands, _ := setupHookCommands(opts, summary.HookConfigPath)
	key := hookCommandKey(setupHookCommand(opts, summary.BinaryPath))
	for _, command := range commands {
		bare := bareHookCommand(command)
		program := hookProgramPattern.FindStringSubmatch(bare)
		if program == nil || hookCommandArguments(bare) == bare || hookCommandKey(command) == key {
			continue
		}
		effect := "It is asked about each action too, and an action it refuses stays refused."
		_, noProgram := exec.LookPath(strings.Trim(program[1], `'"`))
		_, noHome := os.Stat(filepath.Dir(hookCommandDataDir(command)))
		if noProgram != nil {
			effect = "Its program is not on this machine, so it can block every action of the agent."
		} else if noHome != nil {
			effect = "Its data folder is not on this machine, so it refuses every action that needs a receipt."
		}
		if noProgram != nil || noHome != nil {
			summary.ClientState, summary.Lifecycle = "degraded", ""
			summary.ForeignHookBlocks = true
		}
		summary.Warnings = append(summary.Warnings, fmt.Sprintf(
			"%s holds a Kernel hook of another install, which starts %s with the data folder %q. %s The Kernel leaves it as it is. To take it out, delete the hook entry with that data folder from the file.",
			summary.HookConfigPath, program[1], hookCommandDataDir(command), effect))
	}
}

// observeDisabledHooks names the settings file with which Claude Code turns all
// hooks off. A project can bring one. The nearest file that has a value counts.
func observeDisabledHooks(opts setupOptions, summary *setupSummary) {
	if opts.Target != "claude-code" {
		return
	}
	for _, file := range []string{
		filepath.Join(opts.Workspace, ".claude", "settings.local.json"),
		filepath.Join(opts.Workspace, ".claude", "settings.json"),
		setupUserPath(".claude", "settings.json"),
	} {
		var settings struct {
			DisableAllHooks *bool `json:"disableAllHooks"`
		}
		raw, err := readClientFile(file, maxOwnerConfigBytes)
		if err != nil || json.Unmarshal(raw, &settings) != nil || settings.DisableAllHooks == nil {
			continue
		}
		if *settings.DisableAllHooks {
			summary.ClientState, summary.Lifecycle = "degraded", ""
			summary.HooksDisabledIn = file
			summary.Warnings = append(summary.Warnings, fmt.Sprintf(
				"%s holds \"disableAllHooks\": true, with which Claude Code runs no hook there, so the Kernel decides nothing. Remove it from the file, or have an administrator install the hook in the managed settings.", file))
		}
		return
	}
}

func setupHookEntryMatchers(entries []setupHookEntry) []string {
	matchers := make([]string, 0, len(entries))
	for _, entry := range entries {
		matchers = append(matchers, entry.matcher)
	}
	return matchers
}

// setupSharedHookEntryWarnings names each hook entry that holds the HELM
// hook beside other hooks and does not route every tool this release routes.
// setup does not rewrite such an entry: its matcher also decides which calls
// reach the user's other hooks.
func setupSharedHookEntryWarnings(opts setupOptions, path, bin string) []string {
	entries := setupInstalledHookEntries(opts, path, bin)
	// A tool another entry routes to the hook reaches it anyway, so only the
	// tools no entry routes are named.
	missing := setupHookMatchersMissing(opts.Target, setupHookEntryMatchers(entries))
	if len(missing) == 0 {
		return nil
	}
	var warnings []string
	for _, entry := range entries {
		if !entry.shared || len(setupHookMatcherMissing(opts.Target, entry.matcher)) == 0 {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"%s: the hook entry with matcher %s also holds other hooks, so setup left its matcher alone; coverage of %s is missing or unverified. Set its matcher to %s, or move the Kernel hook into an entry of its own and run setup again.",
			path, entry.matcher, strings.Join(missing, ", "), setupHookMatcher(opts.Target)))
	}
	return warnings
}

// hookAnswerCheck starts the hook command that setup writes. It lets the action
// through only when the program says so with hookAllowExitCode, because exit
// code 0 is also what an empty file or a program that ends quietly gives. Any
// other end blocks with exit code 2, the one code every client blocks on. The
// message is there because Codex does not block on it without one. What the
// program prints on stdout is dropped: a client could read an "allow" in it.
//
// /bin/sh runs the check and gets the program and its arguments as words, so
// the user's shell, or a client that splits the words itself, need only read
// single quotes.
const hookAnswerCheck = `/bin/sh -c '"$@" --explicit-allow >/dev/null; case $? in 90) exit 0;; 2) echo "The HELM hook did not allow this action." >&2;; *) echo "The HELM hook gave no valid answer, so this action is blocked." >&2;; esac; exit 2' helm-hook `

// hookBlockSuffix ended the hook command of Codex and DeepSeek before
// hookAnswerCheck. It takes exit code 0 for a yes. Setup only reads it.
const hookBlockSuffix = ` || /bin/sh -c 'echo "The HELM hook did not allow this action." >&2; exit 2'`

// setupHookChecksAnswer reports whether setup writes the hookAnswerCheck. On
// Windows only DeepSeek has a /bin/sh for sure, since it runs the command with
// `bash -c`. Codex uses PowerShell or cmd.exe there, which do not read the
// quotes of the command either.
func setupHookChecksAnswer(target, goos string) bool {
	return target == "deepseek" || goos != "windows"
}

// setupHookOnFailure reports whether the client reads "onFailure": "block" in a
// hook. Codex on Windows is left out: it cannot run the command as setup quotes
// it, and would block every call.
func setupHookOnFailure(target, goos string) bool {
	return target == "claude-code" || target == "codex" && goos != "windows"
}

// setupHookHold is how long the hook holds a call for a person who has the
// console open. setupHookTimeout leaves the hook the 30 s beyond it that it has
// in every other client.
const (
	setupHookHold    = 2 * time.Minute
	setupHookTimeout = setupHookHold + 30*time.Second
)

// setupHookHolds reports whether the client takes a hook that runs so long.
func setupHookHolds(target string) bool { return target == "claude-code" || target == "codex" }

// bareHookCommand is a HELM hook command without what setup puts around it: the
// hookAnswerCheck, or the hookBlockSuffix of earlier builds. Any other command
// is returned whole.
func bareHookCommand(command string) string {
	if bare, ok := strings.CutPrefix(command, hookAnswerCheck); ok {
		if hookCommandArguments(bare) != bare {
			return bare
		}
		return command
	}
	arguments := hookCommandArguments(command)
	for _, client := range []string{"codex", "deepseek"} {
		if arguments != command && strings.HasPrefix(arguments, "hook pre-tool --client "+client+" ") {
			return strings.TrimSuffix(command, hookBlockSuffix)
		}
	}
	return command
}

func setupHookCommand(opts setupOptions, bin string) string {
	command := shellQuote(bin) + " hook pre-tool --client " + opts.Target + " --data-dir " + shellQuote(opts.DataDir)
	if strings.TrimSpace(opts.SigningSeedFile) != "" {
		command += " --signing-seed-file " + shellQuote(opts.SigningSeedFile)
	}
	if strings.TrimSpace(opts.PolicyProfile) != "" {
		command += " --policy-profile " + shellQuote(opts.PolicyProfile)
		if strings.TrimSpace(opts.PolicyProfileSHA256) != "" {
			command += " --policy-profile-sha256 " + shellQuote(opts.PolicyProfileSHA256)
		}
	}
	if setupHookHolds(opts.Target) {
		command += " --hold " + setupHookHold.String()
	}
	if setupHookChecksAnswer(opts.Target, runtime.GOOS) {
		return hookAnswerCheck + command
	}
	return command
}

// upsertHookConfig writes the HELM hook into the hooks file of Claude Code or
// Codex. By default both clients carry out the action when a hook crashes,
// times out or cannot start. Claude Code 2.1.295 and Codex 0.173.0 and later
// block it instead when the hook says so; older versions ignore the field.
func upsertHookConfig(target, path, matcher, command, allowedRoot string) error {
	if _, err := privateFileWritePath(path, allowedRoot); err != nil {
		return err
	}
	root, err := readJSONObject(path)
	if err != nil {
		return err
	}
	hooks := objectValue(root, "hooks")
	pre := arrayValue(hooks, "PreToolUse")
	if hookCommandPresent(pre, command) {
		// Same hook identity: rewrite the stored command in place so a
		// re-install with a new --signing-seed-file updates the config
		// instead of silently keeping the old seed path.
		//
		// Each entry keeps one HELM hook, and one entry holds it alone:
		// two would sign two receipts for one call.
		key := hookCommandKey(command)
		kept := make([]any, 0, len(pre))
		haveOwnEntry := false
		for _, item := range pre {
			obj, _ := item.(map[string]any)
			hookItems, _ := obj["hooks"].([]any)
			var helmHook map[string]any
			hookItems = slices.DeleteFunc(slices.Clone(hookItems), func(h any) bool {
				hookObj, ok := h.(map[string]any)
				if !ok || hookCommandKey(hookCommandFromAny(h)) != key {
					return false
				}
				if helmHook != nil {
					return true
				}
				helmHook = hookObj
				return false
			})
			if helmHook == nil {
				kept = append(kept, item)
				continue
			}
			helmHook["command"] = command
			helmHook["timeout"] = setupHookTimeout.Seconds()
			if setupHookOnFailure(target, runtime.GOOS) {
				helmHook["onFailure"] = "block"
			}
			obj["hooks"] = hookItems
			// An entry that holds only this hook takes the current matcher
			// too, so a re-install routes the tools a newer release
			// classifies. A shared entry is the user's own.
			if len(hookItems) == 1 {
				if haveOwnEntry {
					continue
				}
				haveOwnEntry = true
				obj["matcher"] = matcher
			}
			kept = append(kept, obj)
		}
		hooks["PreToolUse"] = kept
		root["hooks"] = hooks
		return writeJSONObject(path, root, allowedRoot)
	}
	hook := map[string]any{
		"type":          "command",
		"command":       command,
		"timeout":       setupHookTimeout.Seconds(),
		"statusMessage": "Checking HELM policy",
	}
	if setupHookOnFailure(target, runtime.GOOS) {
		hook["onFailure"] = "block"
	}
	entry := map[string]any{"matcher": matcher, "hooks": []any{hook}}
	hooks["PreToolUse"] = append(pre, entry)
	root["hooks"] = hooks
	return writeJSONObject(path, root, allowedRoot)
}

func removeHookConfig(path, command, allowedRoot string) error {
	if _, err := privateFileWritePath(path, allowedRoot); err != nil {
		return err
	}
	root, err := readJSONObject(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	hooks := objectValue(root, "hooks")
	pre := arrayValue(hooks, "PreToolUse")
	filtered := make([]any, 0, len(pre))
	for _, item := range pre {
		obj, ok := item.(map[string]any)
		if !ok {
			filtered = append(filtered, item)
			continue
		}
		hookItems, ok := obj["hooks"].([]any)
		if !ok {
			filtered = append(filtered, item)
			continue
		}
		keptHooks := make([]any, 0, len(hookItems))
		for _, h := range hookItems {
			if hookCommandKey(hookCommandFromAny(h)) != hookCommandKey(command) {
				keptHooks = append(keptHooks, h)
			}
		}
		if len(keptHooks) > 0 {
			obj["hooks"] = keptHooks
			filtered = append(filtered, obj)
		}
	}
	hooks["PreToolUse"] = filtered
	root["hooks"] = hooks
	return writeJSONObject(path, root, allowedRoot)
}

func objectValue(root map[string]any, key string) map[string]any {
	if obj, ok := root[key].(map[string]any); ok {
		return obj
	}
	obj := map[string]any{}
	root[key] = obj
	return obj
}

func arrayValue(root map[string]any, key string) []any {
	if arr, ok := root[key].([]any); ok {
		return arr
	}
	return []any{}
}

// hookManagedFileArgPattern matches optional managed arguments of an installed
// hook command, with their shell-quoted or bare arguments. The
// argument alternation mirrors shellQuote output: a sequence of
// single-quoted chunks, escaped quotes (the '\” idiom), and bare
// non-space characters.
var hookManagedFileArgPattern = regexp.MustCompile(` --(?:signing-seed-file|policy-profile|policy-profile-sha256|hold) (?:'[^']*'|\\'|[^\s'])+`)

// hookSignerFileArgPattern omits only the signer source. A user may omit a
// secret seed path when inspecting setup, but policy path and digest must stay
// part of the status comparison so a stale custom policy is never reported as
// active. A hook of an earlier release has no --hold: hookCannotWait reports it.
var hookSignerFileArgPattern = regexp.MustCompile(` --(?:signing-seed-file|hold) (?:'[^']*'|\\'|[^\s'])+`)

// hookProgramPattern matches the program at the start of a hook command that
// calls `hook pre-tool`, and helmProgramName the names HELM is released under.
var (
	hookProgramPattern = regexp.MustCompile(`^((?:'[^']*'|\\'|[^\s'])+) hook pre-tool --client `)
	helmProgramName    = regexp.MustCompile(`(?:^|[/\\])helm-ai-kernel(?:-(?:darwin|linux|windows)-[a-z0-9]+)?(?:\.exe|\.test)?$`)
)

// hookCommandKey reduces an installed hook command to its generic identity
// for reinstall/remove: the client and the data directory. Managed arguments
// are deployment details, so `setup remove` must match the hook whether or not
// (and with whichever path form) they were passed on its own invocation. So is
// the program's path: after the program moved, its old hook must be found and
// rewritten, because Claude Code blocks every call when it cannot start it. So
// is what setup puts around the command, which differs by release.
func hookCommandKey(command string) string {
	return hookManagedFileArgPattern.ReplaceAllString(hookCommandArguments(bareHookCommand(command)), "")
}

// hookCommandArguments is a hook command without the path of the HELM program
// it starts. A command that starts something else, such as the user's wrapper
// around HELM, is returned whole: it is not HELM's to rewrite or remove.
func hookCommandArguments(command string) string {
	program := hookProgramPattern.FindStringSubmatch(command)
	if program == nil || !helmProgramName.MatchString(strings.Trim(program[1], `'"`)) {
		return command
	}
	return command[len(program[1])+1:]
}

// hookCommandConfigKey preserves the approved policy path and digest for
// status checks while allowing the signer source to remain private.
func hookCommandConfigKey(command string) string {
	return hookSignerFileArgPattern.ReplaceAllString(command, "")
}

func hookCommandPresent(pre []any, command string) bool {
	key := hookCommandKey(command)
	for _, item := range pre {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		hooks, ok := obj["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range hooks {
			if hookCommandKey(hookCommandFromAny(h)) == key {
				return true
			}
		}
	}
	return false
}

// hookCommandConfigPresent reports whether the HELM hook is installed with the
// configuration of command. Every hook of the same identity must have it: one
// left by a program that moved blocks each call that Claude Code sends to it.
func hookCommandConfigPresent(pre []any, command string) bool {
	identity, config := hookCommandKey(command), hookCommandConfigKey(command)
	present := false
	for _, item := range pre {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		hooks, ok := obj["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range hooks {
			installed := hookCommandFromAny(h)
			if hookCommandKey(installed) != identity {
				continue
			}
			if hookCommandConfigKey(installed) != config {
				return false
			}
			present = true
		}
	}
	return present
}

func hookCommandFromAny(v any) string {
	obj, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	command, _ := obj["command"].(string)
	return command
}
