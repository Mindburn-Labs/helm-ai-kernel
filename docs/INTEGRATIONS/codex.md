---
title: Codex Integration
last_reviewed: 2026-06-29
---

# Codex Integration

Use HELM with Codex when you want a local MCP and hook setup that records signed
policy decision receipts for selected high-risk effects.

## Quick Setup

```bash
helm-ai-kernel setup codex --yes
```

Project scope:

```bash
helm-ai-kernel setup codex --scope project --yes
```

Check status:

```bash
helm-ai-kernel setup status codex
```

Remove the integration:

```bash
helm-ai-kernel setup remove codex --scope project --yes
```

## Inspect Before Writing

```bash
helm-ai-kernel setup codex --dry-run --json
```

The dry run writes nothing and returns the target config paths, data dir, Kernel
URL, draft policy path, and uninstall command.

## Manual MCP Setup

Print Codex MCP configuration:

```bash
helm-ai-kernel mcp print-config --client codex
```

The CLI also prints a `codex mcp add ...` command for stdio transport where the
local Codex CLI supports it.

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
standard output never reaches Codex. The check does not
depend on the Codex version.

By default Codex also runs the action when a hook times out or its shell cannot
start. Setup writes `"onFailure": "block"` into the HELM hook, and Codex 0.173.0
and later then block it. Older versions ignore the field.

A hook that has not decided after 20 seconds refuses the call itself. A call that
waits for your yes in the open console is held for up to two minutes. Setup gives
the hook a timeout of 150 seconds, so both end before it. A frozen process cannot
do that. Codex 0.173.0 and later block at the timeout; older versions run the
action.

This was tried in Codex 0.174.0 on macOS with a stand-in model. The action ran
after a yes. It was blocked after a refusal, and when the HELM program was
missing, killed, failing, silent, an empty file or printed something else. A
second trial, with a real model, blocked the action also when the program was
frozen until the timeout. Tests run the command
in `sh`, `bash`, `zsh`, `dash` and `tcsh`.

On Windows neither guard is written. Codex runs hooks there with PowerShell or
`cmd.exe`, which cannot read the command as setup quotes it, so the hook does
not start and calls go through unchecked.

An older HELM program does not know `--explicit-allow`, so this command blocks
every matched call with it, and an older `setup` does not recognise the command.
Before you go back to an older release, run `setup remove` with this one.

An install made by v0.14.1 or earlier has neither guard, and one made by v0.15.0
ends before you can answer a call that waits. To bring it up to date, run this in
each project folder:

```bash
helm-ai-kernel setup status
```

```bash
helm-ai-kernel setup repair codex --yes
```

The first reports an old hook. Leave the client name out there: `setup status
codex` looks only at the current project. The second repairs every install that has
the hook, the one of the project and the one of your user account. Codex skips a user or project
hook that is new or changed until you approve it, so open `/hooks` in Codex
after a setup or repair and approve the HELM hook. Until then it checks nothing.
`codex exec` skips it without asking. HELM cannot see whether you have approved
it: `setup status codex` says so, never reports the hook as active and exits
non-zero.

## Verify A Denial

```bash
helm-ai-kernel workstation verify-decision \
  --receipt ~/.helm-ai-kernel/receipts/hooks/<decision>.json
```

Tampered receipts return a non-zero exit and fail signature verification.
That is the **integrity** check only: signer *trust* is a separate verdict
(`signer_trusted`), evaluated against an expected workstation public key —
the local `--data-dir` key by default, or an out-of-band pin via
`--trusted-public-key-file` for copied receipts — see
[local signer and trusted verification](../reference/workstation-governance.md#local-signer-and-trusted-verification).
Receipts signed with pre-v0.7.3 derivable seeds remain untrusted.

## Source Truth

- `core/cmd/helm-ai-kernel/setup_cmd.go`
- `core/cmd/helm-ai-kernel/setup_cmd_test.go`
- `core/cmd/helm-ai-kernel/hook_cmd.go`
- `core/cmd/helm-ai-kernel/hook_classify_call.go`
- `core/cmd/helm-ai-kernel/hook_decision.go`
- `core/cmd/helm-ai-kernel/hook_client_output.go`
- `core/cmd/helm-ai-kernel/mcp_cmd.go`
- `core/cmd/helm-ai-kernel/workstation_m3_cmd.go`
- `docs/QUICKSTART.md`
- `docs/reference/cli.md`
