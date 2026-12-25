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

By default Codex runs the action when a hook crashes, times out or cannot start.
Setup guards against that in two ways:

- It writes `"onFailure": "block"` into the HELM hook. Codex 0.173.0 and later
  then block the action when the hook is missing, crashes, is killed, times out
  or answers with malformed output. Older versions ignore the field.
- It ends the hook command with
  `|| /bin/sh -c 'echo "The HELM hook did not allow this action." >&2; exit 2'`.
  Every failure of the program then gives the exit code that blocks, with the
  reason on stderr that Codex asks for. In older versions too, this covers a
  program that is missing, crashes or is killed.

A hook that has not answered after 20 seconds refuses the call itself, before
the 30-second timeout. A frozen process cannot do that. Codex 0.173.0 and later
block at the timeout; older versions run the action.

What Codex does here was read in its source (0.180.0), and the command was run
in `sh`, `bash`, `zsh`, `dash` and `tcsh`. It was not tried in a live Codex session.

On Windows neither guard is written. Codex runs hooks there with PowerShell or
`cmd.exe`, which cannot read the command as setup quotes it, so the hook does
not start and calls go through unchecked.

An install made by v0.14.1 or earlier has neither guard. `setup status codex`
reports it and prints the `setup repair` command. Codex skips a user or project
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
