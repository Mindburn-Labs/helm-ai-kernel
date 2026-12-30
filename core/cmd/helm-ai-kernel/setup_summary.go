package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/cli/ui"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/hostedauth"
)

type setupSummary struct {
	Operation        string `json:"operation"`
	Target           string `json:"target"`
	Workspace        string `json:"workspace"`
	BinaryPath       string `json:"binary_path"`
	ClientBinaryPath string `json:"client_binary_path,omitempty"`
	ClientConfigPath string `json:"client_config_path"`
	HookConfigPath   string `json:"hook_config_path"`
	DataDir          string `json:"data_dir"`
	KernelURL        string `json:"kernel_url"`
	ScanGrade        string `json:"scan_grade"`
	DraftPolicyPath  string `json:"draft_policy_path"`
	UninstallCommand string `json:"uninstall_command"`
	RecoveryCommand  string `json:"recovery_command"`
	Scope            string `json:"scope,omitempty"`
	// MCPInstalled and HookInstalled mean HELM's exact configuration is
	// present on disk. They do not claim the client has loaded it.
	MCPInstalled   bool   `json:"mcp_installed,omitempty"`
	HookInstalled  bool   `json:"hook_installed,omitempty"`
	ClientDetected bool   `json:"client_detected"`
	NativeLoaded   bool   `json:"native_loaded"`
	ClientState    string `json:"client_state,omitempty"`
	// Lifecycle is the coarse operator model: absent|planned|configured|pending|active|degraded|repairable.
	// It is a projection of ClientState. native_loaded is the only active claim.
	Lifecycle string `json:"lifecycle,omitempty"`
	// CodexTrustPending is true when a project-scoped Codex config is written
	// but the workspace is not recorded as trusted in ~/.codex/config.toml.
	// Codex ignores project-scoped config until trust is granted, so the
	// integration is written-but-not-yet-loaded; reporting it as installed
	// without this flag would be a false positive.
	CodexTrustPending bool     `json:"codex_trust_pending,omitempty"`
	QuickstartStarted bool     `json:"quickstart_started"`
	PlannedActions    []string `json:"planned_actions"`
	RetainedData      bool     `json:"retained_data,omitempty"`
	RecoveryRequired  bool     `json:"recovery_required,omitempty"`
	// HookMatcher is the matcher of the installed hook entry, and
	// HookMatcherExpected the one this release installs. The matcher is
	// outdated when it does not route a tool this release routes to the
	// hook; HookMatcherMissingTools names them.
	// HookMatchers lists the matcher of every entry that holds the HELM
	// hook, HookMatcher being the first; a tool reaches the hook when any of
	// them routes it. HookMatcherUpgradeCommand is the setup command that
	// upgrades this install.
	HookMatcher               string   `json:"hook_matcher,omitempty"`
	HookMatchers              []string `json:"hook_matchers,omitempty"`
	HookMatcherExpected       string   `json:"hook_matcher_expected,omitempty"`
	HookMatcherOutdated       bool     `json:"hook_matcher_outdated,omitempty"`
	HookMatcherMissingTools   []string `json:"hook_matcher_missing_tools,omitempty"`
	HookMatcherUpgradeCommand string   `json:"hook_matcher_upgrade_command,omitempty"`
	// HookFailsOpen is set when an installed hook lets the action through when
	// it fails: it lacks "onFailure": "block" in Claude Code or Codex, or its
	// command is one of an earlier release, which does not check the answer.
	HookFailsOpen bool `json:"hook_fails_open,omitempty"`
	// HookCannotWait is set when the installed hook is one of an earlier
	// release, which ends before a person can answer a question.
	HookCannotWait bool `json:"hook_cannot_wait,omitempty"`
	// ForeignHookBlocks is set when the hook file also holds a HELM hook of
	// another install whose program or data folder is not on this machine.
	ForeignHookBlocks bool `json:"foreign_hook_blocks,omitempty"`
	// HooksDisabledIn is the Claude Code settings file that turns all hooks
	// off, the HELM hook with them.
	HooksDisabledIn string `json:"hooks_disabled_in,omitempty"`
	// Warnings are what setup could not do for the user, such as a shared
	// hook entry whose matcher it left alone.
	Warnings []string `json:"warnings,omitempty"`
}

// renderSetupOutcome writes the resolved timeline and a completion card to the
// chrome stream. It replaces the old `mcp=true hook=true` line with a step
// transcript that shows the resolved state of every action — the property the
// setup path borrowed the vocabulary of (a [WAIT] preview) without ever
// delivering.
func renderSetupOutcome(chrome io.Writer, caps ui.Capabilities, summary setupSummary, steps []ui.Step, applyErr error) {
	r := ui.NewRenderer(chrome, caps)
	for i := range steps {
		steps[i].Title = shortPlaces(steps[i].Title, summary.Workspace)
	}
	r.WriteTimeline("Kernel setup", steps)
	if applyErr != nil {
		r.WriteCompletion(ui.CompletionCard{
			Title:      "Setup did not complete",
			Fields:     []ui.KeyValue{{Key: "Failed at", Value: firstFailedStepTitle(steps)}, {Key: "Left in place", Value: describeSetupResidue(steps)}},
			NextAction: summary.RecoveryCommand,
		})
		return
	}
	r.WriteCompletion(ui.CompletionCard{
		Title:      "Setup complete",
		Fields:     setupOutcomeFields(summary),
		NextAction: setupNextAction(summary),
	})
}

func firstFailedStepTitle(steps []ui.Step) string {
	for _, s := range steps {
		if s.Status == ui.StatusFail {
			return s.Title
		}
	}
	return "unknown"
}

// describeSetupResidue names which surfaces were written before the failure, so
// the user is never left guessing what half-configured state remains — the
// exact gap the audit flagged (an MCP boundary present with the hook absent is
// the dangerous half of a fail-closed firewall).
func describeSetupResidue(steps []ui.Step) string {
	var written []string
	for _, s := range steps {
		if s.Status != ui.StatusPass {
			continue
		}
		switch {
		case strings.Contains(s.Title, "MCP server"):
			written = append(written, "MCP server config")
		case strings.Contains(s.Title, "hook"):
			written = append(written, "hook")
		case strings.Contains(s.Title, "signing key"):
			written = append(written, "local signing key and draft artifacts")
		}
	}
	if len(written) == 0 {
		return "nothing written"
	}
	return strings.Join(written, ", ") + " (governance is NOT fully active until repair completes)"
}

// setupProgramPath is the program that setup writes into a client's config.
func setupProgramPath() (string, error) {
	bin, err := setupExecutable()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}
	if abs, err := filepath.Abs(bin); err == nil {
		bin = abs
	}
	return stableBinaryPath(bin), nil
}

// stableBinaryPath gives the path that outlives a Homebrew upgrade. On Linux
// the program sees itself in the Cellar folder of its version, which the next
// upgrade deletes, and a hook that names it would then block every call.
func stableBinaryPath(bin string) string {
	prefix, rest, inCellar := strings.Cut(bin, "/Cellar/")
	if !inCellar {
		return bin
	}
	linked := filepath.Join(prefix, "bin", filepath.Base(rest))
	have, err := os.Stat(bin)
	if err != nil {
		return bin
	}
	if link, err := os.Stat(linked); err == nil && os.SameFile(have, link) {
		return linked
	}
	return bin
}

func buildSetupSummary(opts setupOptions) (setupSummary, error) {
	bin, err := setupProgramPath()
	if err != nil {
		return setupSummary{}, err
	}
	return setupSummary{
		Operation:         opts.Operation,
		Target:            opts.Target,
		Workspace:         opts.Workspace,
		BinaryPath:        bin,
		ClientConfigPath:  setupClientConfigPath(opts),
		HookConfigPath:    setupHookConfigPath(opts),
		DataDir:           opts.DataDir,
		KernelURL:         setupKernelURL(opts),
		ScanGrade:         "not_run",
		DraftPolicyPath:   filepath.Join(opts.DataDir, "autoconfigure", "policy.draft.json"),
		UninstallCommand:  setupUninstallCommand(opts),
		RecoveryCommand:   setupRecoveryCommand(opts),
		Scope:             opts.Scope,
		QuickstartStarted: false,
		PlannedActions:    setupPlannedActions(opts),
	}, nil
}

func setupPlannedActions(opts setupOptions) []string {
	switch opts.Operation {
	case "preview":
		return setupInstallActions(opts)
	default:
		return []string{}
	}
}

func setupHookInstallAction(target, path string) string {
	switch target {
	case "hermes":
		return "configure the Hermes pre_tool_call hook in " + path
	case "deepseek":
		return "configure the DeepSeek PreToolUse hook in " + path
	default:
		return "configure the Kernel PreToolUse hook in " + path
	}
}

func setupProfileInstallAction(target, path string) string {
	if target == "deepseek" {
		return "point the DSH profile configPath at the hook file in " + path
	}
	return ""
}

func setupProfileRemoveAction(target, path string) string {
	if target == "deepseek" {
		return "remove the DSH profile configPath from " + path
	}
	return ""
}

func setupConfirmationDetails(summary setupSummary) []ui.KeyValue {
	details := []ui.KeyValue{
		{Key: "Scope", Value: summary.Scope},
		{Key: "Workspace", Value: summary.Workspace},
	}
	if setupIncludesMCP(summary.Target) {
		details = append(details, ui.KeyValue{Key: "MCP config", Value: summary.ClientConfigPath})
	} else if summary.Target == "deepseek" {
		details = append(details, ui.KeyValue{Key: "DSH profile", Value: summary.ClientConfigPath})
	}
	details = append(details,
		ui.KeyValue{Key: "Hook config", Value: summary.HookConfigPath},
		ui.KeyValue{Key: "Data dir", Value: summary.DataDir},
		ui.KeyValue{Key: "Recovery", Value: summary.RecoveryCommand},
	)
	return details
}

func setupOutcomeFields(summary setupSummary) []ui.KeyValue {
	fields := []ui.KeyValue{
		{Key: "Agent", Value: consoleClientName(summary.Target)},
		{Key: "For", Value: "every project"},
		{Key: "Details", Value: kernelCLIName + " setup status " + summary.Target + " --scope " + summary.Scope},
	}
	if summary.Scope == "project" {
		fields[1].Value = "this project, " + shortPlaces(summary.Workspace, "")
	}
	return fields
}

// shortPlaces names the files of the project and of the home folder as a person
// does, so that a line of the terminal holds them.
func shortPlaces(text, workspace string) string {
	if workspace != "" {
		text = strings.ReplaceAll(text, workspace+string(filepath.Separator), "")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "/" && home != "" {
		text = strings.ReplaceAll(text, home+string(filepath.Separator), "~/")
	}
	return text
}

func setupNextAction(summary setupSummary) string {
	if summary.CodexTrustPending {
		return "trust this workspace in Codex, restart it, open /hooks and approve the Kernel hook. Until then Codex skips the hook and the Kernel checks nothing. Then see everything it does: " + kernelCLIName + " console"
	}
	if summary.Target == "codex" {
		return "restart Codex, open /hooks and approve the Kernel hook. Until then Codex skips the hook and the Kernel checks nothing. Then see everything it does: " + kernelCLIName + " console"
	}
	if summary.Target == "hermes" {
		return "restart Hermes and say yes when it asks about the Kernel hook. Non-TTY sessions need that yes from --accept-hooks, HERMES_ACCEPT_HOOKS or hooks_auto_accept. Then see it live: " + kernelCLIName + " console"
	}
	if summary.Target == "deepseek" {
		return "restart DeepSeek Harness and keep the stock dsh-hooks-claude-code configPath as it is: a missing configPath leaves the hook file dead. Then see it live: " + kernelCLIName + " console"
	}
	return "restart " + consoleClientName(summary.Target) + " if it is open, then ask it for something. See it live: " + kernelCLIName + " console"
}

// setupStateWords says in words what ClientState names; --json keeps the name.
func setupStateWords(summary setupSummary) string {
	client := consoleClientName(summary.Target)
	switch summary.ClientState {
	case "absent", "config_present_no_helm":
		return client + " is not connected to the Kernel"
	case "removed":
		return client + " is no longer connected to the Kernel"
	case "planned", "planned_removal":
		return "nothing is changed yet"
	case "native_loaded":
		return client + " is connected to the Kernel"
	case "configured", "configured_unverified", "config_present":
		return "The Kernel is in the settings of " + client
	case "configured_client_missing":
		return "The Kernel is in the settings of " + client + ", which is not on this computer"
	case "trust_pending":
		return client + " waits for you to trust this workspace"
	case "degraded":
		return "a part of the Kernel is missing in the settings of " + client
	}
	return strings.ReplaceAll(summary.ClientState, "_", " ")
}

// codexHookApprovalWarning goes with every installed Codex hook: Codex keeps the
// approval as a hash of its own, which HELM does not read.
const codexHookApprovalWarning = "Codex skips a new or changed hook until you approve it in /hooks. The Kernel cannot see whether you have approved this one. `codex exec` skips it without asking."

func printSetupPlan(w io.Writer, summary setupSummary) {
	actions := summary.PlannedActions
	if len(actions) == 0 {
		switch summary.Operation {
		case "install":
			actions = []string{
				"create or reuse local Kernel state under " + summary.DataDir,
			}
			if setupIncludesMCP(summary.Target) {
				actions = append(actions, "configure the Kernel MCP server in "+summary.ClientConfigPath)
			}
			actions = append(actions, setupHookInstallAction(summary.Target, summary.HookConfigPath))
			if action := setupProfileInstallAction(summary.Target, summary.ClientConfigPath); action != "" {
				actions = append(actions, action)
			}
		case "repair", "remove":
			actions = []string{"no Kernel-owned configuration changes are needed"}
		}
	}
	fmt.Fprintln(w, "Planned changes:")
	fmt.Fprintf(w, "  Client binary: %s\n", summary.ClientBinaryPath)
	for _, action := range actions {
		fmt.Fprintf(w, "  - %s\n", action)
	}
}

// setupPersistedKernelURL returns a persisted cloud endpoint from a `connect`
// machine credential or a `control-plane pair` pairing, or "" if none. It is a
// package var so tests can control it deterministically.
var setupPersistedKernelURL = loadPersistedKernelURL

func loadPersistedKernelURL() string {
	if mc, err := hostedauth.LoadMachineCredential(); err == nil && strings.TrimSpace(mc.APIURL) != "" {
		return strings.TrimRight(mc.APIURL, "/")
	}
	if p, err := hostedauth.LoadPairing(); err == nil && strings.TrimSpace(p.APIURL) != "" {
		return strings.TrimRight(p.APIURL, "/")
	}
	return ""
}

func setupKernelURL(opts setupOptions) string {
	if opts.NoQuickstart || (opts.Operation != "preview" && opts.Operation != "install") {
		return ""
	}
	if url := setupPersistedKernelURL(); url != "" {
		return url
	}
	return "http://127.0.0.1:7714"
}

func setupUninstallCommand(opts setupOptions) string {
	workspace := ""
	if opts.Scope == "project" {
		workspace = " --workspace " + shellQuote(opts.Workspace)
	}
	signingSeedFile := ""
	if strings.TrimSpace(opts.SigningSeedFile) != "" {
		signingSeedFile = " --signing-seed-file " + shellQuote(opts.SigningSeedFile)
	}
	policyProfile := ""
	if strings.TrimSpace(opts.PolicyProfile) != "" {
		policyProfile = " --policy-profile " + shellQuote(opts.PolicyProfile)
	}
	return fmt.Sprintf(
		"helm-ai-kernel setup remove %s --scope %s%s --yes --data-dir %s%s%s",
		opts.Target,
		opts.Scope,
		workspace,
		shellQuote(opts.DataDir),
		signingSeedFile,
		policyProfile,
	)
}

func setupRecoveryCommand(opts setupOptions) string {
	return setupRepairCommand(opts, "--yes")
}

func setupRepairCommand(opts setupOptions, confirmation string) string {
	workspace := ""
	if opts.Scope == "project" {
		workspace = " --workspace " + shellQuote(opts.Workspace)
	}
	signingSeedFile := ""
	if strings.TrimSpace(opts.SigningSeedFile) != "" {
		signingSeedFile = " --signing-seed-file " + shellQuote(opts.SigningSeedFile)
	}
	policyProfile := ""
	if strings.TrimSpace(opts.PolicyProfile) != "" {
		policyProfile = " --policy-profile " + shellQuote(opts.PolicyProfile)
	}
	return fmt.Sprintf(
		"helm-ai-kernel setup repair %s --scope %s%s %s --data-dir %s%s%s",
		opts.Target,
		opts.Scope,
		workspace,
		confirmation,
		shellQuote(opts.DataDir),
		signingSeedFile,
		policyProfile,
	)
}

// printSetupResult is the last word of an install. A person has read it on the
// card already, so only a program gets the rest.
func printSetupResult(stdout io.Writer, summary setupSummary, jsonOut bool) {
	if jsonOut {
		printSetupSummary(stdout, summary, true)
		return
	}
	if summary.KernelURL != "" {
		fmt.Fprintf(stdout, "Kernel: %s\n", summary.KernelURL)
	}
}

func printSetupSummary(stdout io.Writer, summary setupSummary, jsonOut bool) {
	assignSetupLifecycle(&summary)
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(summary)
		return
	}
	fmt.Fprintf(stdout, "Kernel setup for %s\n", summary.Target)
	fmt.Fprintf(stdout, "  Workspace:     %s\n", summary.Workspace)
	if setupIncludesMCP(summary.Target) {
		fmt.Fprintf(stdout, "  MCP config:    %s\n", summary.ClientConfigPath)
	} else if summary.Target == "deepseek" {
		fmt.Fprintf(stdout, "  DSH profile:   %s\n", summary.ClientConfigPath)
	} else {
		fmt.Fprintf(stdout, "  Hermes config: %s\n", summary.HookConfigPath)
	}
	fmt.Fprintf(stdout, "  Hook config:   %s\n", summary.HookConfigPath)
	fmt.Fprintf(stdout, "  Data dir:      %s\n", summary.DataDir)
	if summary.KernelURL != "" {
		fmt.Fprintf(stdout, "  Kernel:        %s\n", summary.KernelURL)
	}
	fmt.Fprintf(stdout, "  Scan grade:    %s\n", summary.ScanGrade)
	fmt.Fprintf(stdout, "  Draft policy:  %s\n", summary.DraftPolicyPath)
	fmt.Fprintf(stdout, "  Recovery:      %s\n", summary.RecoveryCommand)
	fmt.Fprintf(stdout, "  Uninstall:     %s\n", summary.UninstallCommand)
	if len(summary.PlannedActions) > 0 {
		fmt.Fprintln(stdout, "  Planned:")
		for _, action := range summary.PlannedActions {
			fmt.Fprintf(stdout, "    - %s\n", action)
		}
	}
	if summary.MCPInstalled || summary.HookInstalled {
		fmt.Fprintf(stdout, "  Configured:    mcp=%v hook=%v\n", summary.MCPInstalled, summary.HookInstalled)
	}
	if summary.ClientState != "" {
		fmt.Fprintf(stdout, "  Client state:  %s\n", setupStateWords(summary))
	}
	if summary.HookMatcherOutdated {
		fix := "Run " + summary.HookMatcherUpgradeCommand + " to upgrade it."
		if summary.HookMatcherUpgradeCommand == "" {
			fix = "setup does not rewrite an entry it shares with other hooks; edit it as the warning says."
		}
		fmt.Fprintf(stdout, "  Hook matcher:  outdated: %s does not route %s; this release installs %s. %s\n",
			strings.Join(summary.HookMatchers, " and "), strings.Join(summary.HookMatcherMissingTools, ", "), summary.HookMatcherExpected, fix)
	}
	for _, warning := range summary.Warnings {
		fmt.Fprintf(stdout, "  Warning:       %s\n", warning)
	}
	if summary.CodexTrustPending {
		fmt.Fprintf(stdout, "  Codex trust:   PENDING — Codex will ignore this project config until you trust the workspace (run `codex` in %s and approve it, or set trust_level=\"trusted\" in ~/.codex/config.toml). Governance is not active until then.\n", summary.Workspace)
	}
	if summary.RecoveryRequired {
		fmt.Fprintf(stdout, "  Next:          recovery required; run %s\n", summary.RecoveryCommand)
	} else if summary.MCPInstalled || summary.HookInstalled {
		// A healthy install's next step is to restart the client, not to run
		// repair. Printing the repair command after every success — including a
		// clean install and a removal preview — trained users to treat repair
		// as routine and gave the lifecycle no terminal "you're done" state.
		fmt.Fprintf(stdout, "  Next:          %s\n", setupNextAction(summary))
	}
	if summary.RetainedData {
		fmt.Fprintln(stdout, "  Local state:   retained (keys, evidence, and receipts were not removed)")
	}
}
