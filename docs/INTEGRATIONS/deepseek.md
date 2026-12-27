---
title: DeepSeek
last_reviewed: 2026-08-19
---

# DeepSeek

Use HELM as a local pre-dispatch gate for DeepSeek Harness tool calls.
Grok, Hermes, Claude, and DeepSeek stay adapters on Kernel. The shipped
path is a Kernel-owned hook file plus a DSH profile `configPath` that
points the stock `dsh-hooks-claude-code` / `dsh-hooks-codex` bridge at
that file. It is not MCP, not a Cordis plugin, not a new harness, not a
new agent class, and not a HELM-native agent runtime or bot platform.

```text
DeepSeek tool proposal
-> ~/.dsh/cordis.patch.yml configPath
-> ~/.dsh/hooks.json PreToolUse
-> helm-ai-kernel hook pre-tool --client deepseek
-> ALLOW: tool runs
-> DENY: hook writes the reason on stderr and exits 2. DSH parseHookOutput
   blocks on exit 2 and reads the reason from stderr.
   Receipt lands under ~/.helm-ai-kernel/receipts/hooks/
```

Do not drop `--client claude-code` into the DeepSeek hook file. That dialect
writes `hookSpecificOutput.permissionDecision=deny` and exits 0. DSH does
not treat that as a block.

DeepSeek Harness has no HELM DENY screen in this path. Installing this
target writes the hook file and points the DSH profile `configPath` at it.
It does **not** mean `npx @deepseek-ai/dsh web` already sees DENY. A
stranger still must offline-verify a signed hook receipt.

## Quick Setup

DeepSeek Harness loads `$DSH_HOME` when that path is absolute, otherwise
`~/.dsh`. Use user scope:

```bash
helm-ai-kernel setup deepseek --scope user --yes
```

Inspect first:

```bash
helm-ai-kernel setup deepseek --scope user --dry-run --json
```

Check what was written:

```bash
helm-ai-kernel setup status deepseek --scope user
```

Remove the owned hook and profile `configPath`, leaving other DSH profile
rows in place:

```bash
helm-ai-kernel setup remove deepseek --scope user --yes
```

Setup writes two files:

1. `hooks.json` `hooks.PreToolUse` with:
   - matcher `^(bash|write|edit|read|grep|glob|webfetch|mcp_.*)$` (DeepSeek lowercase tool names)
   - command `helm-ai-kernel hook pre-tool --client deepseek ...`, started
     through a check that lets the action run only on an explicit yes
   - `timeout: 30`
2. `cordis.patch.yml` pointing the stock
   `@deepseek-ai/dsh-hooks-claude-code` bridge `configPath` at that
   absolute hook file. The hook file is Claude-shaped, so setup writes
   the Claude-code stock bridge, not a HELM plugin and not a rewrite of
   a user's Codex bridge. Without `configPath`, DSH registers no hooks
   and the hook file is dead.

It does not write MCP. Kernel is the hop. If a hop would require a
HELM-native agent runtime, stop instead of inventing one.

Without the hook entry, or without a profile `configPath` that points at
that file, Kernel never sees the tool call and the tool runs.

A read of an ordinary file and a write to an ordinary file pass without a
receipt. The classifier decides `bash`, `write`, `edit`, a `read`, `grep` or
`glob` call on a credential path, `webfetch` as network egress, and MCP names
that start with `mcp_`. A tool it has no class for is decided as an
unclassified tool call, which the default profile denies; the matcher above
does not route any. `setup status` reads the matcher as a regular expression
that may match anywhere in the tool name; if the harness anchors it, or reads
a plain name exactly, it routes no more tools than `setup status` reports and
may route fewer.

## Coverage

This hook is an **observed-only** integration: it classifies the calls the
client sends it, signs a receipt for each decision, and denies what it
recognizes or cannot evaluate statically. It is defense in depth, not an
enforced boundary. See
[the coverage label](../reference/workstation-governance.md#coverage-label-observed-only).

### When the hook itself fails

DSH blocks on exit code 2 only and runs the action on any other failure. It has
no setting that changes this: earlier HELM releases wrote `fail_closed: true`,
which DSH does not read.

Setup starts the hook command with a check that `/bin/sh` runs. The action goes
through only when the HELM program ends with exit code 90, which setup asks for
with `--explicit-allow`. Any other end blocks with exit code 2 and a reason. That
covers a program that is missing, crashes, is killed or ends quietly, and an
empty file, which an interrupted upgrade can leave. What the program prints on
standard output never reaches DSH.

| The HELM program | What happens |
| --- | --- |
| is missing, crashes or is killed | Blocked by the check. |
| ends quietly, is an empty file or prints something else | Blocked by the check. |
| does not answer | Blocked. It gives up after 20 seconds and exits 2, before the 30-second timeout. |
| is frozen until the timeout | **The action runs.** DSH stops the hook and gets no exit code. |
| is killed together with its shell, or `bash` is missing | **The action runs.** DSH gets no exit code. |

The command needs `bash`, which the stock `dsh-bash-local` executor uses on
every system. With a PowerShell executor the command does not start and the
action runs.

This was read in the DSH packages (`dsh-hook-protocol` 0.0.1-rc.1, 0.3.0-rc.5
and 0.4.0-alpha.1), and the command was run in `bash`. It was not tried in a
live DSH session.

An install made by v0.14.1 or earlier lacks the check. `setup status deepseek`
reports it and prints the `setup repair` command.

An older HELM program does not know `--explicit-allow`, so this command blocks
every matched call with it, and an older `setup` does not recognise the command.
Before you go back to an older release, run `setup remove` with this one.

## Verify a Hook Decision

Every classified DENY writes a signed receipt under:

```text
~/.helm-ai-kernel/receipts/hooks/
```

Verify one offline:

```bash
helm-ai-kernel workstation verify-decision \
  --receipt ~/.helm-ai-kernel/receipts/hooks/<decision>.json
```

This proves signature integrity against the receipt's self-declared key.
It does not claim a live DeepSeek Harness session already observed the
denial.

## Scope

This page covers the Kernel `setup deepseek` adapter hook only. It does
not claim a HELM-native agent runtime, a Cordis plugin, a new harness,
upstream endorsement, a hosted DeepSeek runtime, live/GA proof, or that
`npx @deepseek-ai/dsh web` sees DENY.
