---
title: Claude Code Integration
last_reviewed: 2026-06-29
---

# Claude Code Integration

Use HELM with Claude Code when you want local PreToolUse decisions and signed
receipts for selected high-risk tool effects.

## Quick Setup

```bash
helm-ai-kernel setup claude-code --yes
```

Watch it work, answer the calls that wait and write rules in your own words:

```bash
helm-ai-kernel console
```

See [Kernel console](../reference/cli.md#kernel-console).

Check what was installed:

```bash
helm-ai-kernel setup status claude-code
```

Undo the local integration:

```bash
helm-ai-kernel setup remove claude-code --scope project --yes
```

## Inspect Before Writing

```bash
helm-ai-kernel setup claude-code --dry-run --json
```

The JSON summary includes the binary path, client config path, hook config path,
data dir, Kernel URL, draft policy path, and uninstall command.

## Verify a Hook Decision

The installed matcher routes `Bash`, `PowerShell`, `Monitor`, `Edit`, `Write`, `MultiEdit`,
`NotebookEdit`, `Read`, `Grep`, `Glob`, `WebFetch`, `ReadMcpResourceTool`,
`ListMcpResourcesTool` and `mcp__*` calls to the hook. An install made by an
earlier release keeps its narrower matcher until
`helm-ai-kernel setup repair claude-code --yes` is run (it repairs the install of
this project and the one of your user account); `setup status` reports
such a matcher as outdated (`hook_matcher_outdated`, with the tools no entry
that holds the HELM hook routes in `hook_matcher_missing_tools`), prints the
command that upgrades that install (`hook_matcher_upgrade_command`, with its
`--scope`, `--workspace` and `--data-dir`) and exits non-zero. It reads every
entry that holds the HELM hook (`hook_matchers`), and reads a matcher as
Claude Code does: one made only of letters, digits, `_` and `|` is a list of
exact tool names, so `Edit|Write` does not route `MultiEdit`; any other
matcher is a regular expression that may match anywhere in the name. When the
HELM hook shares a hook entry with another hook, setup leaves that entry's
matcher alone and prints a warning that names the file and the matcher; for
such an entry `setup status` prints that warning instead of an upgrade
command, since the repair would not change it.

`Grep` and `Glob` globs are decided in the grammar that
[workstation governance](../reference/workstation-governance.md) describes. A
glob outside it (a bracket class, a backslash, a leading `/`, `!`) is refused
when the search starts at, inside or above `~/.helm-ai-kernel`, and `*.pub` is
refused wherever the search runs because it names the hook's trusted public
key; search for a public key by its name instead.

No other tool of Claude Code is routed, and neither is a tool that a later
version adds. The hook never sees such a call: it does not decide it and signs
no receipt for it, so only Claude Code's own permissions apply. For example:

- `Artifact` publishes a page, `SendUserFile` delivers a file, and `SendMessage`
  writes to another agent or session.
- `RemoteTrigger` and `CronCreate` schedule work for later.
- `WebSearch` names no URL, so the hook could only refuse it.
- `Agent`, called `Task` in earlier versions, starts a subagent; the calls the
  subagent makes to the tools above reach the hook.
- `TodoWrite` edits the client's own task list.

Shell lines that a skill or a slash command holds are run by Claude Code itself
when it loads the text. They are no tool call and do not reach this hook.

A tool you add to the matcher yourself is decided as an unclassified tool
call, which the default profile denies. Every classified PreToolUse decision,
whether allowed or denied, writes a signed receipt under:

```text
~/.helm-ai-kernel/receipts/hooks/
```

Verify one:

```bash
helm-ai-kernel workstation verify-decision \
  --receipt ~/.helm-ai-kernel/receipts/hooks/<decision>.json
```

Every call the hook is asked about, also one that no rule applies to, leaves one
line in the signed record of calls under `~/.helm-ai-kernel/receipts/calls/`.
`helm-ai-kernel workstation verify-calls` checks it. The record holds the
SHA-256 of a call's input, not the input. A call that the hook would let through
and cannot record is refused.

You can write your own rules for the agent, such as "never push to `main`" or
"ask me before a deploy". See
[a person's rules](../reference/workstation-governance.md#a-persons-rules).

`verify-decision` proves signature **integrity** against the receipt's self-declared key.
Signer **trust** (`signer_trusted`) is evaluated against an expected
workstation public key — the local `--data-dir` key by default; pin the
signer's key out of band with `--trusted-public-key-file` when verifying
copied receipts — see
[local signer and trusted verification](../reference/workstation-governance.md#local-signer-and-trusted-verification).
Receipts signed with pre-v0.7.3 derivable seeds remain untrusted.

## Coverage

This hook is an **observed-only** integration: it classifies the calls the
client sends it, signs a receipt for each decision, and denies what it
recognizes or cannot evaluate statically. It is defense in depth, not an
enforced boundary. See
[the coverage label](../reference/workstation-governance.md#coverage-label-observed-only).

### When the hook itself fails

Setup starts the hook command with a check that `/bin/sh` runs. The action goes
through only when the HELM program ends with exit code 90, which setup asks for
with `--explicit-allow`. Any other end blocks with exit code 2 and a reason. That
covers a program that is missing, crashes, is killed or ends quietly, and an
empty file, which an interrupted upgrade can leave. What the program prints on
standard output never reaches Claude Code.

By default Claude Code also runs the action when a hook times out or its shell
cannot start. Setup writes `"onFailure": "block"` into the HELM hook, so Claude
Code 2.1.295 and later block it instead. Older versions ignore the field. A hook
that has not decided after 20 seconds refuses the call itself. A call that waits
for your yes in the open console is held for up to two minutes. Setup gives the
hook a timeout of 150 seconds, so both end before it.

On Windows setup does not write the check. There `onFailure` is the only guard,
and a HELM program that ends with exit code 0 and no valid answer lets the action
through.

An install made by an earlier release lacks the check or ends before you can
answer a call that waits, and one made by v0.14.0 or earlier also lacks
`onFailure`. To bring it up to date, run this in each project folder:

```bash
helm-ai-kernel setup status
```

```bash
helm-ai-kernel setup repair claude-code --yes
```

The first reports an old hook (`hook_fails_open`, `hook_cannot_wait`) and exits
non-zero. Leave the client name out there: `setup status claude-code` looks only
at the current project. The second repairs every install that has the hook, the one
of the project and the one of your user account. The repair also
replaces a `"continue"` that you set on the HELM hook; it leaves your other hooks
alone.

If you move or delete `helm-ai-kernel`, the hook blocks every matched call. Run
`setup repair` from the new place, or `setup remove` before you delete it.

A project can hold a HELM hook that a colleague committed for their own machine.
Setup adds yours beside it and leaves theirs as it is. When its program is not on
your machine, it blocks every matched call; when its data folder is not, it refuses
every call that needs a receipt. `setup`, `setup status` and `doctor` name such a
hook; delete its entry from the project's
`.claude/settings.json`.

Claude Code runs no hook where a settings file holds `"disableAllHooks": true`. A
project can bring such a file. `setup`, `setup status` and `doctor` look in the
project's `.claude/settings.local.json` and `.claude/settings.json` and in
`~/.claude/settings.json`, and name the file. Only hooks that an administrator
installs in Claude Code's managed settings run all the same.

An older HELM program does not know `--explicit-allow`, so this command blocks
every matched call with it, and an older `setup` does not recognise the command.
Before you go back to an older release, run `setup remove` with this one.

To try it, move the binary away and ask the agent to run `ls`: Claude Code
refuses the call and says that the HELM hook gave no valid answer.

## Deny Feedback Format

Every PreToolUse denial returns model-actionable steering text, not just
"denied". The hook that setup writes gives it on standard error with exit code 2.
On Windows, and in an install that an earlier release wrote, it is in
`hookSpecificOutput.permissionDecisionReason`:

```text
HELM denied <class>: <KERNEL_REASON_CODE> (receipt: <path>) [INBOX_KERNEL_POLICY_DENY] kernel=<CODE> <explanation> Remediation: <what to do instead> Escalation: <who can unblock>
```

- `[INBOX_*]` is the machine-readable steering code (namespaced so it cannot
  be confused with canonical Kernel verdict reason codes).
- `Remediation` tells the agent how to self-correct; `Escalation` names the
  human route. Agents should not retry an identical denied call.
- After 3 consecutive identical denied hook outcomes in one session, the
  doom-loop circuit breaker appends `[INBOX_DOOM_LOOP_DETECTED]` escalation
  guidance to the denial. The latch is per call signature: a changed
  approach is evaluated fresh. Policy denials and fail-closed infrastructure
  denials count; allowed calls never trip the breaker and reset the run.
  Breaker state lives under `<data-dir>/state/hook-doomloop.json` (bounded,
  lock-serialized); it is advisory
  steering on top of the authoritative policy path — the session ID is
  client-supplied and unauthenticated, so the breaker is not a security
  boundary. Payloads without a session ID are not tracked, so unrelated
  sessionless invocations can never false-trip each other.
- Fail-closed infrastructure denials carry their own codes:
  `[INBOX_SIGNER_UNAVAILABLE]`, `[INBOX_POLICY_PROFILE_UNAVAILABLE]`,
  `[INBOX_RECEIPT_PERSISTENCE_UNAVAILABLE]`.

## MCP Configuration

For lower-level MCP configuration, install the Claude Code MCP server:

```bash
helm-ai-kernel mcp install --client claude-code
```

Claude Desktop is a client of its own: see
[Agent clients](agent-clients.md#config-print).

## Implementation

- `core/cmd/helm-ai-kernel/setup_cmd.go`
- `core/cmd/helm-ai-kernel/hook_cmd.go`
- `core/cmd/helm-ai-kernel/hook_classify_call.go`
- `core/cmd/helm-ai-kernel/hook_decision.go`
- `core/cmd/helm-ai-kernel/hook_client_output.go`
- `core/cmd/helm-ai-kernel/mcp_cmd.go`
- `core/cmd/helm-ai-kernel/workstation_m3_cmd.go`
- `docs/QUICKSTART.md`
- `docs/reference/cli.md`
