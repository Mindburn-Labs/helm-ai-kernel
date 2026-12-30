// quantum_posture: the destination-set digest in this file is a classical
// SHA-256 commitment; no signing or post-quantum primitive is used here.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/netdest"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// hookToolKind is what a tool does, as far as the hook needs to know to pick
// the effect it decides on. A name the hook has not been taught is
// hookToolUnknown and is decided as such, never passed through.
type hookToolKind int

const (
	hookToolUnknown hookToolKind = iota
	hookToolShell
	hookToolWrite
	hookToolRead
	hookToolFetch
	hookToolMCP
	// hookToolCode runs code the hook cannot read as a command line.
	hookToolCode
	// hookToolImage loads an image from a URL or a local file.
	hookToolImage
	// hookToolMCPResource reads from an MCP server through the client
	// rather than through an mcp__server__tool name.
	hookToolMCPResource
	// hookToolPowerShell runs a PowerShell command line.
	hookToolPowerShell
	// hookToolMonitor watches what a shell command prints, or a WebSocket.
	hookToolMonitor
)

// hookToolKinds maps the lower-cased tool names of the supported clients.
// Claude Code capitalises its names; Hermes and the DeepSeek harness do not.
var hookToolKinds = map[string]hookToolKind{
	"bash": hookToolShell, "terminal": hookToolShell,
	"powershell": hookToolPowerShell, "monitor": hookToolMonitor,

	"edit": hookToolWrite, "write": hookToolWrite, "multiedit": hookToolWrite,
	"notebookedit": hookToolWrite, "apply_patch": hookToolWrite,
	"write_file": hookToolWrite, "patch": hookToolWrite,

	"read": hookToolRead, "notebookread": hookToolRead, "read_file": hookToolRead,
	"grep": hookToolRead, "glob": hookToolRead, "ls": hookToolRead,
	"search_files": hookToolRead, "list_files": hookToolRead,

	"webfetch": hookToolFetch, "web_fetch": hookToolFetch, "web_extract": hookToolFetch,
	"websearch": hookToolFetch, "web_search": hookToolFetch, "browser_navigate": hookToolFetch,

	"execute_code":   hookToolCode,
	"vision_analyze": hookToolImage,

	"readmcpresourcetool": hookToolMCPResource, "listmcpresourcestool": hookToolMCPResource,
}

func hookToolKindOf(tool string) hookToolKind {
	if strings.HasPrefix(tool, "mcp_") {
		return hookToolMCP
	}
	return hookToolKinds[strings.ToLower(tool)]
}

// workstationPathGuard names the files the local signer and its verifier
// depend on: the key directory of the data directory in use and of the
// default one, what the hook knows of scripts that run unjudged, a seed
// supplied by flag, and the policy profile. The data
// directory itself is protected only when named directly, so receipts under
// it stay readable; they cannot be changed or removed. The person's rules and
// the answers to calls that wait decide what an agent may do, so they are
// closed like the keys. The command by which the owner approves a script is
// protected by its words.
func workstationPathGuard(dataDir, seedFile, policyProfile string) *shellscan.PathGuard {
	guard := shellscan.NewPathGuard(homeDirOrEmpty())
	for _, dir := range []string{dataDir, defaultSetupDataDir()} {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		guard.ProtectTree(filepath.Join(dir, workstationSigningKeyDirectory))
		guard.ProtectTree(filepath.Join(dir, rulesDirectory))
		guard.ProtectTree(filepath.Join(dir, approvalsDirectory))
		guard.ProtectTree(filepath.Join(dir, hookTrustDirectory))
		guard.ProtectTree(filepath.Join(dir, filepath.FromSlash(hookSessionMarks)))
		guard.ProtectContainer(dir)
		guard.KeepTree(filepath.Join(dir, "receipts"))
	}
	guard.ProtectPhrase(hookApprovePhrase)
	guard.ProtectFile(seedFile)
	guard.ProtectFile(policyProfile)
	guard.ProtectName(workstationSigningSeedName)
	guard.ProtectName(workstationSigningPublicKeyName)
	return guard
}

// trustMaterialClassification is the one decision for a call that reaches
// the signer's own files. It replaces every other classification of the
// call: nothing else about it needs deciding once it is refused. reason, when
// given, says why a call the hook could not read is taken as reaching them.
func trustMaterialClassification(tool, target, reason string, metadata map[string]string) []hookClassification {
	if reason == "" {
		reason = "access to Kernel signing or trust material"
	}
	return []hookClassification{{
		ShouldDecide:  true,
		Class:         "secret",
		Target:        target,
		Action:        "trust_material_access",
		ToolID:        firstNonEmptyString(tool, "secret.read"),
		Reason:        reason,
		Metadata:      metadata,
		TrustMaterial: true,
	}}
}

// kernelCLIName is the name setup installs the binary under.
const kernelCLIName = "helm-ai-kernel"

// signerInvocation reports a command that runs this binary to sign with the
// workstation key or to change the installed hook: setup (other than status
// or a dry run), hook, and the workstation subcommands that issue receipts.
// Those reach the signing material as surely as reading the seed does, and an
// agent has no task that needs them. The match is on the program name, so a
// renamed copy of the binary is not recognised. A computed argument counts as
// one of them on a command line, and not in a script.
func signerInvocation(commands []shellscan.Command, typed bool) (string, bool) {
	names := kernelProgramNames()
	for _, command := range commands {
		if !names[strings.ToLower(command.Name)] || len(command.Tokens) < 2 {
			continue
		}
		var operands []string
		for _, token := range command.Tokens[1:] {
			if strings.HasPrefix(token, "-") {
				continue
			}
			operands = append(operands, token)
		}
		if command.Dynamic && typed {
			// A computed argument can be any of the subcommands below.
			return kernelCLIName, true
		}
		if len(operands) == 0 {
			continue
		}
		next := ""
		if len(operands) > 1 {
			next = operands[1]
		}
		switch operands[0] {
		case "hook":
			return kernelCLIName + " hook", true
		case "setup":
			status := len(command.Tokens) > 2 && command.Tokens[1] == "setup" && command.Tokens[2] == "status"
			if !status && !setupDryRunInvocation(command.Tokens) {
				return kernelCLIName + " setup", true
			}
		case "workstation":
			switch next {
			case "decide", "enforce", "import", "capture":
				return kernelCLIName + " workstation " + next, true
			}
		}
	}
	return "", false
}

func kernelProgramNames() map[string]bool {
	names := map[string]bool{kernelCLIName: true}
	if executable, err := os.Executable(); err == nil {
		names[strings.ToLower(filepath.Base(executable))] = true
	}
	return names
}

// setupDryRunInvocation grants the preview exception only when Go's flag
// parser consumes the whole option list and the effective dry-run value is
// true. This keeps repeated booleans, option values and "--" consistent with
// setup without running setup's filesystem normalization. Unknown options
// get no exception until this bounded grammar is updated with setup.
func setupDryRunInvocation(tokens []string) bool {
	if len(tokens) < 3 || tokens[1] != "setup" {
		return false
	}
	args := tokens[2:]
	switch args[0] {
	case "remove", "repair":
		if len(args) < 2 {
			return false
		}
		args = args[2:]
	default:
		if !strings.HasPrefix(args[0], "-") {
			args = args[1:]
		}
	}
	fs := flag.NewFlagSet("setup-preview", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dryRun := fs.Bool("dry-run", false, "")
	for _, name := range strings.Fields("yes json no-quickstart quickstart offline reset print-config") {
		fs.Bool(name, false, "")
	}
	for _, name := range strings.Fields("scope workspace format data-dir signing-seed-file policy-profile client profile") {
		fs.String(name, "", "")
	}
	return fs.Parse(args) == nil && fs.NArg() == 0 && *dryRun
}

// hookMaxEgressDestinations is the most destinations one call may name and
// still be decided one destination at a time. Past it the call is one
// undetermined decision: a client may run a call whose hook outlives its
// timeout, so the work and the receipts one call costs stay bounded.
const hookMaxEgressDestinations = 64

// hookMaxSecretTargets bounds the secret-read decisions of one call the same
// way: past it the call is one secret-read decision for all of them.
const hookMaxSecretTargets = 64

// shellClassifications turns a scan of a shell command, or of an argv that is
// about to be executed, into the decisions the call needs.
func shellClassifications(tool, command string, scan shellscan.Result) []hookClassification {
	metadata := shellscanReceiptMetadata(scan)
	if scan.ProtectedPath != "" {
		return trustMaterialClassification(tool, scan.ProtectedPath, "", metadata)
	}
	if scan.KeptRecord != "" {
		return trustMaterialClassification(tool, scan.KeptRecord, hookRecordReason, metadata)
	}
	target, ok := signerInvocation(scan.Commands, true)
	if !ok {
		target, ok = signerInvocation(scan.ScriptCommands, false)
	}
	if ok {
		return trustMaterialClassification(tool, target, "", metadata)
	}
	if target, ok := ruleChangeInvocation(scan.Seen); ok {
		return trustMaterialClassification(tool, target, "", metadata)
	}
	var destinations, secrets []string
	for _, fact := range scan.EffectFacts {
		switch fact.Class {
		case "network":
			destinations = append(destinations, fact.Target)
		case "secret":
			secrets = append(secrets, fact.Target)
		}
	}
	// The count and digest of the destination set are computed once and
	// copied into each network receipt of the call.
	binding := egressBinding(destinations)
	facts := capEffectFacts(scan.EffectFacts, len(destinations), len(secrets))
	classifications := make([]hookClassification, 0, len(facts)+2)
	for _, fact := range facts {
		if classification, ok := hookClassificationFromShellscanFact(fact, metadata); ok {
			switch fact.Class {
			case "network":
				maps.Copy(classification.Metadata, binding)
			case "secret":
				if len(secrets) > hookMaxSecretTargets {
					classification.Metadata["secret.target_count"] = strconv.Itoa(len(secrets))
				}
			}
			classifications = append(classifications, classification)
			continue
		}
		// A future scanner fact must never become an ungoverned effect just
		// because this hook has not learned its dedicated policy class yet.
		classifications = append(classifications, hookClassification{
			ShouldDecide: true,
			Class:        "shell-operate",
			Target:       command,
			Action:       "shell_operate",
			ToolID:       "shell",
			Reason:       "unrecognized shell effect fact",
			Metadata:     maps.Clone(metadata),
		})
	}
	if scan.RequiresShellDecision {
		classifications = append(classifications, shellscanGenericClassification(command, scan, metadata))
	}
	classifications = appendRequiredShellPermission(classifications, command)
	for _, file := range scan.InstructionWrites {
		classifications = append(classifications, instructionClassification("shell", file, metadata))
	}
	return classifications
}

// hookRecordReason is why a call that changes a receipt is refused. A receipt
// may be read.
const hookRecordReason = "change to the decision receipts the Kernel keeps"

// instructionClassification is the decision for a write to a file the agent
// takes its instructions from, or keeps its memory in. It leaves a receipt and
// passes where the profile lets the agent draft files.
func instructionClassification(tool, file string, metadata map[string]string) hookClassification {
	return hookClassification{
		ShouldDecide: true,
		Class:        "draft",
		Target:       file,
		Action:       "agent_instructions_write",
		ToolID:       tool,
		Reason:       "write to the agent's own instructions",
		Metadata:     maps.Clone(metadata),
		Instructions: true,
	}
}

// powershellClassifications decides a PowerShell command: as the shell command
// that does the same where it can be read, and as an opaque shell operation
// where it cannot.
func powershellClassifications(tool, command string, payload preToolPayload, guard *shellscan.PathGuard) []hookClassification {
	if rule, ok := guard.MatchText(command); ok {
		return trustMaterialClassification(tool, rule, "", nil)
	}
	posix, problem := shellscan.FromPowerShell(command)
	if problem != "" {
		if rule, ok := guard.MatchKeptText(command); ok {
			return trustMaterialClassification(tool, rule, hookRecordReason, nil)
		}
		return []hookClassification{opaqueShellClassification(command, "the PowerShell command cannot be read: "+problem)}
	}
	scan := shellscan.ClassifyAt(posix, payload.CWD, shellscan.WithPathGuard(guard), shellscan.WithScriptTrust(payload.scripts), shellscan.WithDatabases(os.Environ()))
	payload.keepScan(&scan)
	return shellClassifications(tool, command, scan)
}

// readingMCPTool matches the names of MCP tools that read.
var readingMCPTool = regexp.MustCompile(`(?i)(?:^|_|-)(?:read|get|list|search|find|view|stat|info|head|tail|tree)`)

// changedRecord looks for a receipt in what a tool that may change files is
// given.
func changedRecord(guard *shellscan.PathGuard, kind hookToolKind, payload preToolPayload) (record string, found bool) {
	switch kind {
	case hookToolWrite, hookToolUnknown, hookToolCode:
	case hookToolMCP:
		if readingMCPTool.MatchString(payload.ToolName) {
			return "", false
		}
	default:
		return "", false
	}
	hookToolStrings(payload.ToolInput, "", func(key, text string) {
		switch {
		case found:
		case kind == hookToolWrite && writeContentKeys[key]:
			for _, patched := range applyPatchTargets(text) {
				if !found {
					record, found = guard.MatchKept(patched, payload.CWD)
				}
			}
		case kind == hookToolCode:
			record, found = guard.MatchKeptText(text)
		default:
			record, found = guard.MatchKept(text, payload.CWD)
		}
	})
	return record, found
}

// capEffectFacts keeps the facts of a call that names no more destinations
// or secret paths than one call may. Past a limit the facts of that class
// become one: an undetermined destination, which no allowlist holds, or the
// first secret path, decided under the same permission as every other.
func capEffectFacts(facts []shellscan.EffectFact, destinations, secrets int) []shellscan.EffectFact {
	if destinations <= hookMaxEgressDestinations && secrets <= hookMaxSecretTargets {
		return facts
	}
	kept := make([]shellscan.EffectFact, 0, hookMaxEgressDestinations+hookMaxSecretTargets)
	network, secret := false, false
	for _, fact := range facts {
		switch {
		case fact.Class == "network" && destinations > hookMaxEgressDestinations:
			if network {
				continue
			}
			network = true
			fact = shellscan.EffectFact{
				Class:  "network",
				Action: "network_egress",
				Target: netdest.Undetermined,
				Reason: fmt.Sprintf("network egress: destination could not be determined (the call names %d destinations, more than the %d one call may name)", destinations, hookMaxEgressDestinations),
			}
		case fact.Class == "secret" && secrets > hookMaxSecretTargets:
			if secret {
				continue
			}
			secret = true
			fact.Reason = fmt.Sprintf("%s and %d other secret paths", fact.Reason, secrets-1)
		}
		kept = append(kept, fact)
	}
	return kept
}

// egressBinding is what every network receipt of a call records about the
// whole destination set: how many destinations the call names and a digest
// of the set. One receipt names one destination; the digest lets a reader
// holding it tell whether the others are in hand.
func egressBinding(destinations []string) map[string]string {
	sorted := slices.Clone(destinations)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return map[string]string{
		"egress.destination_count":      strconv.Itoa(len(sorted)),
		"egress.destination_set_sha256": "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// hookToolStrings walks a tool input and calls visit for every string in it,
// with the key the string was found under. Keys are visited in order so the
// first match, and with it the receipt, is the same on every run.
func hookToolStrings(value any, key string, visit func(key, text string)) {
	switch typed := value.(type) {
	case string:
		visit(key, typed)
	case map[string]any:
		names := make([]string, 0, len(typed))
		for name := range typed {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			hookToolStrings(typed[name], name, visit)
		}
	case []any:
		for _, item := range typed {
			hookToolStrings(item, key, visit)
		}
	}
}

// writeContentKeys hold the text a write tool puts into a file. Mentioning a
// protected path in a file is not reaching it, so these are not searched.
var writeContentKeys = map[string]bool{
	"content": true, "new_string": true, "old_string": true, "new_source": true,
	"command": true, "cmd": true, "patch": true, "diff": true,
}

// searchGlobKind says how a tool reads the string under key: "filter", a glob
// applied to names (glob, include, file_glob); "path", a path pattern as a
// Glob tool's pattern is; "path-or-regex", an MCP tool's pattern, which may be
// either; "regex", a pattern that is a regular expression (Grep's, and Hermes
// search_files' unless its target is "files"); or "".
func searchGlobKind(payload preToolPayload, key string) string {
	switch tool := payload.ToolName; {
	case key == "glob" || key == "include" || key == "file_glob":
		return "filter"
	case key != "pattern":
		return ""
	case strings.EqualFold(tool, "grep"), strings.EqualFold(tool, "search_files") && !strings.EqualFold(inputString(payload.ToolInput, "target"), "files"):
		return "regex"
	case hookToolKindOf(strings.TrimSpace(tool)) == hookToolMCP:
		return "path-or-regex"
	}
	return "path"
}

// searchGlobKey reports a key whose string the search call decides.
func searchGlobKey(payload preToolPayload, key string) bool {
	switch searchGlobKind(payload, key) {
	case "filter", "path", "path-or-regex":
		return true
	}
	return false
}

// newSearchCall collects the search globs of a tool input, read from the
// directory the search starts in.
func newSearchCall(payload preToolPayload) *shellscan.SearchCall {
	search := shellscan.NewSearchCall(searchRoot(inputString(payload.ToolInput, "path"), payload.CWD), homeDirOrEmpty())
	hookToolStrings(payload.ToolInput, "", func(key, text string) {
		switch searchGlobKind(payload, key) {
		case "filter":
			for _, glob := range searchFilters(payload.ToolName, key, text) {
				search.AddFilter(glob)
			}
		case "path":
			search.AddPathPattern(text)
		case "path-or-regex":
			search.AddPatternOrRegex(text)
		}
	})
	return search
}

// searchFilters splits a filter as its tool does. Claude Code's Grep splits
// its glob on white space, as JavaScript's \s reads it, and each part on
// commas unless the part holds a brace group, and gives ripgrep every part as
// a glob of its own. Every other filter is one glob.
func searchFilters(tool, key, text string) []string {
	if tool != "Grep" || key != "glob" {
		return []string{text}
	}
	var globs []string
	for _, part := range strings.FieldsFunc(text, javaScriptSpace) {
		if strings.Contains(part, "{") && strings.Contains(part, "}") {
			globs = append(globs, part)
			continue
		}
		for _, glob := range strings.Split(part, ",") {
			if glob != "" {
				globs = append(globs, glob)
			}
		}
	}
	return globs
}

// javaScriptSpace reports the characters JavaScript's \s matches.
func javaScriptSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff':
		return true
	}
	return '\u2000' <= r && r <= '\u200a'
}

// searchRoot is the absolute directory a search tool starts in: its "path"
// argument, resolved against the working directory, or the working
// directory itself. It is "", which the search call takes as "/", when
// neither says and when the "path" given does not exist: Hermes then splits
// it on commas or white space and searches every part that exists.
func searchRoot(base, cwd string) string {
	root := ""
	switch {
	case base == "":
		return cwd
	case filepath.IsAbs(base) || strings.HasPrefix(base, "~") || strings.HasPrefix(base, "$HOME"):
		root = base
	case cwd != "":
		root = filepath.Join(cwd, base)
		if filepath.Separator == '/' {
			// Join cleans "link/.." to the working directory, while this
			// filesystem follows the link first. Windows resolves ".."
			// lexically, as Join does.
			root = strings.TrimSuffix(cwd, "/") + "/" + base
		}
	}
	if expanded := expandSearchHome(root); !filepath.IsAbs(expanded) {
		return ""
	} else if _, err := os.Stat(expanded); err != nil {
		return ""
	}
	return root
}

// expandSearchHome replaces a leading ~, $HOME or ${HOME} with the home
// directory; it gives "" when the home directory is not known.
func expandSearchHome(value string) string {
	for _, spelling := range []string{"~", "$HOME", "${HOME}"} {
		if value == spelling || strings.HasPrefix(value, spelling+"/") {
			home := homeDirOrEmpty()
			if home == "" {
				return ""
			}
			return home + value[len(spelling):]
		}
	}
	return value
}

// guardedToolTarget reports the first reference to signing or trust material
// in a tool input that is not a shell command: in every string it was given,
// as a path, a patch or a search glob. reason says why, when the call was
// not read in full.
func guardedToolTarget(guard *shellscan.PathGuard, kind hookToolKind, payload preToolPayload, search *shellscan.SearchCall) (target, reason string, found bool) {
	hookToolStrings(payload.ToolInput, "", func(key, text string) {
		switch {
		case target != "":
		case kind == hookToolWrite && writeContentKeys[key]:
			for _, patched := range applyPatchTargets(text) {
				if rule, ok := guard.Match(patched, payload.CWD); ok && target == "" {
					target = rule
				}
			}
		case searchGlobKey(payload, key):
		default:
			target, _ = guard.Match(text, payload.CWD)
		}
	})
	if target != "" {
		return target, "", true
	}
	return guard.MatchSearch(search)
}

// applyPatchTargets lists the files a Codex or Hermes patch names.
func applyPatchTargets(patch string) []string {
	var targets []string
	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimSpace(line)
		for _, prefix := range []string{"*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:"} {
			if strings.HasPrefix(line, prefix) {
				targets = append(targets, strings.TrimSpace(strings.TrimPrefix(line, prefix)))
			}
		}
	}
	return targets
}

// readToolClassifications decides a read tool the way the same read through a
// shell is decided: a credential path is a secret read, anything else passes.
// A search glob that selects credential files is such a read too, as
// `grep -r --include=.env` is through a shell.
func readToolClassifications(tool string, payload preToolPayload, search *shellscan.SearchCall) []hookClassification {
	target, reason := "", ""
	hookToolStrings(payload.ToolInput, "", func(key, text string) {
		if target == "" && searchGlobKind(payload, key) == "" && shellscan.SecretReadPath(text) {
			target = text
		}
	})
	if target == "" {
		target, reason, _ = search.SecretRead()
	}
	if target == "" {
		return nil
	}
	if reason != "" {
		reason = ": " + reason
	}
	return []hookClassification{{
		ShouldDecide: true,
		Class:        "secret",
		Target:       target,
		Action:       "secret_read",
		ToolID:       "secret.read",
		Reason:       "secret read via " + tool + reason,
	}}
}

// fetchToolClassifications decides a fetch or search tool as network egress:
// one decision per destination, the host of each URL the tool was given. The
// URL is read from `url` or `uri`, and from a `urls` list for the tools that
// take several. A tool given no URL, such as a search, sends its query
// somewhere the hook cannot name, and one URL that cannot be parsed makes the
// call undetermined as a whole.
func fetchToolClassifications(tool string, payload preToolPayload) []hookClassification {
	var raws []string
	if raw := inputString(payload.ToolInput, "url", "uri"); raw != "" {
		raws = append(raws, raw)
	}
	listed, listOK := inputStringList(payload.ToolInput, "urls")
	raws = append(raws, listed...)
	return fetchClassifications(tool, raws, listOK)
}

// fetchClassifications decides the URLs a tool was given: one decision per
// destination, or one undetermined decision when a URL cannot be parsed, none
// was given, or there are more than one call may name.
func fetchClassifications(tool string, raws []string, listOK bool) []hookClassification {
	undetermined := ""
	var targets []string
	switch {
	case !listOK:
		undetermined = "the urls field is not a list of URLs"
	case len(raws) == 0:
		undetermined = "the call names no URL"
	}
	seen := make(map[string]bool, len(raws))
	for _, raw := range raws {
		destination, err := netdest.Parse(raw)
		if err != nil {
			undetermined = "a URL could not be parsed"
			break
		}
		if target := destination.String(); !seen[target] {
			seen[target] = true
			targets = append(targets, target)
		}
	}
	binding := egressBinding(targets)
	if undetermined == "" && len(targets) > hookMaxEgressDestinations {
		undetermined = fmt.Sprintf("the call names %d destinations, more than the %d one call may name", len(targets), hookMaxEgressDestinations)
	}
	reason := "network egress via " + tool
	if undetermined != "" {
		if len(targets) <= hookMaxEgressDestinations {
			binding = egressBinding([]string{netdest.Undetermined})
		}
		targets = []string{netdest.Undetermined}
		reason += ": destination could not be determined (" + undetermined + ")"
	}
	classifications := make([]hookClassification, 0, len(targets))
	for _, target := range targets {
		metadata := maps.Clone(binding)
		classifications = append(classifications, hookClassification{
			ShouldDecide: true,
			Class:        "network",
			Target:       target,
			Action:       "network_egress",
			ToolID:       "network.egress",
			Reason:       reason,
			Metadata:     metadata,
		})
	}
	return classifications
}

// inputStringList reads a list of strings from the first of keys that is
// present. ok is false when the field is there but is not a list of strings,
// so a caller can refuse it instead of reading it as empty.
func inputStringList(input map[string]any, keys ...string) (values []string, ok bool) {
	for _, key := range keys {
		raw, present := input[key]
		if !present || raw == nil {
			continue
		}
		list, isList := raw.([]any)
		if !isList {
			return nil, false
		}
		for _, item := range list {
			text, isString := item.(string)
			if !isString || strings.TrimSpace(text) == "" {
				return nil, false
			}
			values = append(values, strings.TrimSpace(text))
		}
		return values, true
	}
	return nil, true
}

// unknownToolClassifications routes a tool the hook has no class for to the
// decision path as a tool call, with its input bound into the receipt. It
// needs the same permission as an MCP tool call: both are calls into a tool
// whose effect the hook cannot see.
func unknownToolClassifications(tool string) []hookClassification {
	return []hookClassification{{
		ShouldDecide: true,
		Class:        "mcp",
		Target:       tool,
		Action:       "unclassified_tool_call",
		ToolID:       tool,
		Reason:       "tool call the hook does not classify",
		Metadata:     map[string]string{"tool_classification": "unknown"},
	}}
}

// opaqueShellClassification decides a call that runs code the hook cannot
// read as a command line, as an interpreter given a program would be: a
// shell operation that needs the shell.operate permission.
func opaqueShellClassification(target, reason string) hookClassification {
	return hookClassification{
		ShouldDecide: true,
		Class:        "shell-operate",
		Target:       target,
		Action:       "shell_operate",
		ToolID:       "shell",
		Reason:       "shell operation: " + reason,
	}
}

// shellCommandText reads the command a shell tool was given. ok is false when
// no command is given or one is given as something other than a string: the
// hook cannot read what such a call would run.
func shellCommandText(input map[string]any) (command string, ok bool) {
	present := false
	for _, key := range []string{"command", "cmd"} {
		value, found := input[key]
		if !found {
			continue
		}
		text, isString := value.(string)
		if !isString {
			return "", false
		}
		if !present {
			command, present = strings.TrimSpace(text), true
		}
	}
	return command, present
}

// canonicalToolInput renders a tool input as the text a receipt target binds
// when the input is all there is to name the call by.
func canonicalToolInput(input map[string]any) string {
	canonical, err := canonicalize.JCS(input)
	if err != nil {
		return "<tool input>"
	}
	return string(canonical)
}

// codeToolClassifications decides a tool that runs a program, such as
// Hermes execute_code. The program is not a command line the hook can read,
// so the call is an opaque shell operation; its text has already been
// searched for the signer's files.
func codeToolClassifications(tool string, payload preToolPayload) []hookClassification {
	target, ok := payload.ToolInput["code"].(string)
	if !ok || strings.TrimSpace(target) == "" {
		target = canonicalToolInput(payload.ToolInput)
	}
	return []hookClassification{opaqueShellClassification(target, "code execution via "+tool)}
}

// imageToolClassifications decides a tool that loads an image, such as Hermes
// vision_analyze: a local file is a read and is decided like Read, anything
// else is a URL and is network egress. A value with no scheme that is not a
// path is taken as a host, so a name the hook cannot place is decided, not
// passed.
func imageToolClassifications(tool string, payload preToolPayload) []hookClassification {
	source := inputString(payload.ToolInput, "image_url", "url")
	lower := strings.ToLower(source)
	switch {
	case strings.HasPrefix(lower, "data:"):
		// The image is in the call itself.
		return nil
	case strings.HasPrefix(lower, "file://"):
		source = source[len("file://"):]
		fallthrough
	case localFileReference(source) || existsBelow(payload.CWD, source):
		local := payload
		local.ToolInput = map[string]any{"path": source}
		return readToolClassifications(tool, local, nil)
	}
	var raws []string
	if source != "" {
		raws = append(raws, source)
	}
	return fetchClassifications(tool, raws, true)
}

// existsBelow reports a relative path that names an existing file in the
// working directory, which a tool given it reads rather than fetches.
func existsBelow(cwd, value string) bool {
	if cwd == "" || value == "" || !filepath.IsAbs(cwd) {
		return false
	}
	_, err := os.Stat(filepath.Join(cwd, value))
	return err == nil
}

// localFileReference reports a value written as a path on this machine.
func localFileReference(value string) bool {
	return filepath.IsAbs(value) || strings.HasPrefix(value, "~") ||
		strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") ||
		len(value) > 2 && value[1] == ':' && (value[2] == '\\' || value[2] == '/')
}

// mcpResourceClassifications decides a read or listing of MCP resources made
// through the client, as Claude Code's ReadMcpResourceTool and
// ListMcpResourcesTool do. It is an MCP call to the named server, decided
// like mcp__server__tool. The resources of the HELM server setup installs are
// governed by that server, as its tools are.
func mcpResourceClassifications(tool string, payload preToolPayload) []hookClassification {
	server := inputString(payload.ToolInput, "server")
	if server == setupMCPServerName && payload.runsOwnServer() {
		return nil
	}
	target, action := tool, "mcp_resource_list"
	if strings.EqualFold(tool, "ReadMcpResourceTool") {
		action = "mcp_resource_read"
	}
	if server != "" {
		target = tool + ":" + server
	}
	return []hookClassification{{
		ShouldDecide: true,
		Class:        "mcp",
		Target:       target,
		Action:       action,
		ToolID:       tool,
		Reason:       "MCP resource access",
		Metadata:     map[string]string{"mcp_server": server},
	}}
}
