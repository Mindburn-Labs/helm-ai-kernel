---
title: CLI
last_reviewed: 2026-08-22
---

<!-- quantum_posture: this page documents CLI use of classical Ed25519 receipt checks and adds no post-quantum cryptographic control. -->

# CLI

Use `helm-ai-kernel` to run the local proof path, connect agent clients, and
inspect receipts.

## Operator Front Door

On an interactive TTY, bare `helm-ai-kernel` (or `tui` / `ui` / `dashboard`)
opens the full-screen operator TUI. Escape hatches keep the text catalog:

```bash
HELM_NO_TUI=1 helm-ai-kernel
TERM=dumb helm-ai-kernel
helm-ai-kernel help --all
helm-ai-kernel help --json
```

Press `?` inside the TUI for the keyboard map. The catalog ranks Doctor,
Watch, Policy, Freeze, and Threat before setup convenience. Ceremony
decisions require typing `APPROVE` or `DENY`; a click never decides. See
[CLI I/O Convention](../guides/cli-io-convention.md#operator-tui).

## First Proof

```bash
helm-ai-kernel mcp proof --json --out ~/.helm-ai-kernel/proofs
helm-ai-kernel verify --bundle ~/.helm-ai-kernel/proofs/<run-id>/evidencepacks/<run-id> --profile dev-local --allow-self-attested --json
```

The explicit opt-in accepts the locally generated seal as proof of internal
consistency, not provenance.

## Local Agent Setup

```bash
helm-ai-kernel
helm-ai-kernel setup status --format json
helm-ai-kernel setup status cursor --format json
helm-ai-kernel setup claude-code --dry-run --format json
helm-ai-kernel setup repair claude-code --dry-run
helm-ai-kernel setup remove claude-code --scope project --dry-run
helm-ai-kernel setup --client cursor --print-config
```

Inspect first. Apply, repair, and remove require `--dry-run` or explicit
`--yes` / typed APPROVE. Without `--scope`, `setup repair` looks at every
install that has the hook: the one of this project and the one of your user
account. Where neither is set up it changes nothing and prints the command that
sets one up. Cursor/VS Code status names the documented config
path and never claims the editor loaded HELM. Windsurf is print-config-only.

Setup JSON reports `client_state` and a projected `lifecycle`
(`absent` / `planned` / `pending` / `configured` / `active` / `degraded` /
`repairable`). Only `native_loaded` is an active claim; Cursor/Windsurf/VS Code
never report `native_loaded`. Neither does Codex: it skips the HELM hook until
you approve it in `/hooks`, and HELM cannot see the approval, so
`setup status codex` says that and exits non-zero.

Setup writes local client configuration and draft policy artifacts. It does not
approve tools. Hermes setup writes a `pre_tool_call` shell hook
only; it does not write MCP. DeepSeek setup writes a Kernel hook file and
points the stock DSH `dsh-hooks-claude-code` bridge `configPath` at it; it
does not add a HELM-native agent runtime and does not claim
`npx @deepseek-ai/dsh web` sees DENY.

## Rules for coding agents

| Command | Purpose |
| --- | --- |
| `helm-ai-kernel rules list` | The rules that are on. Exits 1 when the hook cannot trust them and refuses every call. |
| `helm-ai-kernel rules check --rule <file>` | Say in plain words what a rule means. |
| `helm-ai-kernel rules try --rule <file> --calls <calls.ndjson>` | Say what a rule would have done to recorded hook payloads. `--policy-profile` names the profile the hook is installed with. |
| `helm-ai-kernel rules on --rule <file>` | Turn a rule on. `--last` turns the last sound rules on again. |
| `helm-ai-kernel rules off --id <rule-id>` | Turn a rule off. `--all` turns every rule off. |
| `helm-ai-kernel rules waiting` | The calls that wait for your answer. |
| `helm-ai-kernel rules yes --call <call-id>` | Let a call that waits run once, within 15 minutes. |
| `helm-ai-kernel rules no --call <call-id>` | Refuse a call that waits. |

Every command takes `--json` and `--data-dir`; `--rule -` reads standard input.
`on`, `off`, `yes` and `no` need a terminal and a typed `APPROVE` or `DENY`.
[A person's rules](workstation-governance.md#a-persons-rules) describes a rule
and says what rules do not stop.

## Kernel console

```bash
helm-ai-kernel console
```

The command opens the Kernel console, a page on this computer. It needs no account
and no server of ours. It shows every call that your coding
agents asked for, what the hook answered and the receipt of each, live. There
you also write a rule in your own words, see which of the recorded calls it
would have stopped, turn it on, and answer the calls that wait for you.

A call that can do harm, such as a read of a secret, a delete outside the project
or a release, says so first. A call that was stopped because it would have emptied
a database names the server, the file and the line. While the page is open, a call that waits holds the
agent of Claude Code and Codex for up to two minutes: say yes, and it goes on by
itself. The call an agent stands at comes before those it went on without. A call
that HELM blocks by default can be allowed from the page, for that command alone.
The bell lets your browser notify you when something waits while the page is out
of sight; the notification names the agent and the project, not the command.

Calls of one kind that wait for the same rule stand on one card, and one yes covers the calls whose words you see there.
A call that one line cannot show whole has to be opened before a yes.
After three yes to one kind the page offers to stop asking about it. The page
shows a long record at once and checks its signatures while you read; until a
record is checked, nobody can say yes to its call.

| Flag | Meaning |
| --- | --- |
| `--data-dir` | The HELM state to show. Without it, the one that the installed hook names. |
| `--policy-profile`, `--signing-seed-file` | The profile and the key of the hook. Without them, those that the installed hook names. |
| `--port` | The port on `127.0.0.1`, 7717 by default; any free one when it is in use. |
| `--no-open` | Print the link and open no browser. |

It is off until you start it and stops with `Ctrl+C`. It listens on `127.0.0.1`
only and answers only the page that its one-time link opened. A new link ends the
one before it, and a page whose console has stopped gives its key up. The page
asks nothing from another host. When you choose a model to read your sentence, that
model gets the sentence and the names of the programs and tools that your agents
have used; without a model the sentence is read on this computer. A program that
runs with your rights can still act as you, as it can with the `rules` commands.

## MCP Authorization Commands

Use these commands to inspect the fail-closed MCP boundary:

| Command | Purpose |
| --- | --- |
| `helm-ai-kernel mcp authorize-call --server-id <id> --tool-name <tool>` | Evaluate one MCP tool call before dispatch, and quarantine a server seen for the first time. |
| `helm-ai-kernel mcp approve --server-id <id> --tools <csv> --ttl 15m --reason <text>` | Returns unavailable until credential verification is configured; it does not create approval authority. |
| `helm-ai-kernel mcp revoke --server-id <id> --reason <text>` | Revoke an existing local MCP registry record. |
| `helm-ai-kernel mcp pending --json` | List servers or tools awaiting credential-verified approval. |
| `helm-ai-kernel mcp receipts --json` | List local MCP boundary records. |
| `helm-ai-kernel mcp get --server-id <id> --json` | Inspect one MCP server record. |

These lists hold only what happened on this machine. An empty list names the
next step on stderr and exits 0; with `--json` it is `[]`.

No local command can turn an approver string or receipt-shaped value into an
executable MCP approval. Servers remain quarantined until a credential verifier
is wired to the governing approval authority.

## Boundary Inspection

```bash
helm-ai-kernel boundary status --json
helm-ai-kernel boundary records --verdict ESCALATE --json
helm-ai-kernel boundary verify --record-id <record-id> --json
```

`boundary verify` recomputes the hash of one record and prints each check.
`receipt_binding: WARN` means that the record names no receipt.

## Local incidents

Run `helm-ai-kernel run maintenance --max 5` to list the most severe open or
acknowledged incidents in `data/incidents/`. It exits 0 when none are pending,
1 when incidents need review or the registry cannot be read, and 2 for invalid
arguments. Use `helm-ai-kernel incident show <id>` to inspect one. The maintenance
report is read-only.

`brief daily` sums up `data/` in the working directory. System health comes from
the incident records; without any it is `NOT MEASURED`.

## Receipts

```bash
helm-ai-kernel receipts status --format json
helm-ai-kernel receipts list --format json
helm-ai-kernel receipts show <receipt-id> --format json
helm-ai-kernel receipts verify --receipt <receipt.v5.json> --trusted-public-key-file <expected-ed25519.pub>
helm-ai-kernel receipts export --evidence DIR --out DIR
helm-ai-kernel receipts tail --agent <session-id>
helm-ai-kernel workstation verify-decision --receipt <receipt.json>
helm-ai-kernel workstation verify-decision --receipt <receipt.json> --trusted-public-key-file <expected-ed25519-public-key>
helm-ai-kernel workstation verify-calls
helm-ai-kernel workstation verify-calls --journal <calls.ndjson> --trusted-public-key-file <expected-ed25519-public-key>
helm-ai-kernel verify receipt --receipt <receipt.v5.json> --trusted-public-key-file <expected-ed25519.pub>
```

`status`, `list`, `show`, `tail` and `export --ndjson` read a running `serve`.
Name it and its credential once:

```bash
export HELM_URL=http://127.0.0.1:7714
export HELM_ADMIN_API_KEY="$(cat <data-dir>/admin.key)"
export HELM_RUNTIME_TENANT_ID=default
export HELM_RUNTIME_PRINCIPAL_ID=system-admin
```

A server that was started without `HELM_RUNTIME_TENANT_ID` and
`HELM_RUNTIME_PRINCIPAL_ID` uses `default` and `system-admin`; otherwise give the
values that it was started with. If it was started with `HELM_ADMIN_API_KEY`,
use that key: it writes no `admin.key`. `--server`, `--api-key-file` (a private
file), `--tenant` and `--principal` do the same for one command. A `quickstart`
server writes no `admin.key`, so these commands need a `serve` server.

`tail` prints the receipts that one session already has, then waits for new ones
until Ctrl-C. `--agent` takes the `session_id` of the evaluation request.

`status`, `list`, and `show` are bounded inspect. `tail` streams SSE and is
refused as a listener inside the operator TUI. `verify` and `export` are
aliases of the existing routes. `export` refuses a folder that is not an
evidence pack.

`DENY` and `ESCALATE` records include a reason code; the reason code of an
`ALLOW` is empty. `DENY` and `ESCALATE` do not dispatch in enforce mode.

Workstation verification exits successfully only when receipt integrity and
the signer trust anchor both verify. A signature that validates against the
key embedded in a receipt is not, by itself, proof of an expected signer.

`verify receipt` is Foundation/offline verify for Kernel `receipt.v5` files.
`--receipt` takes one receipt, a JSON array of receipts in causal order, or a
`{"receipts": [...]}` bundle. It is not AI OS live, not helm-ai-kernel#859,
not `--allow-self-attested`, and not `workstation verify-decision`. Hop
fixtures are DENY / no permit.

The first line of the text output, and `outcome` with `--json`, is one of:

| Outcome | Exit | Meaning |
| --- | --- | --- |
| `ADMISSIBLE` | 0 | Every signature verifies under `--trusted-public-key-file` and no other check failed. For two or more receipts that includes closure: each signed `prev_hash` matches the receipt before it and `lamport_clock` advances. |
| `UNVERIFIED` | 1 | A receipt is not accepted under the supplied key, and no key in the file shows a change. A permit or gateway binding that fails its check is also reported here. |
| `TAMPERED` | 1 | A signature does not match the key the file itself carries for that receipt. |
| `BROKEN_CHAIN` | 1 | Every receipt signature verifies under the supplied key, but a receipt is missing between two others, repeated, out of order or altered outside its signed members, `lamport_clock` does not advance, or the receipts were never one chain. The text output prints `BROKEN CHAIN`. |

A file that cannot be read or parsed, that holds no receipts, or that holds a
receipt without `signature_version` exits 1 with an error and no report. Bad
or missing flags, a second `--receipt` and arguments after the one file exit 2.

The key the file carries for a receipt is its `public_key_set.ed25519`, or
else the `public_key_hex` of the bundle around it; a bundle key is not
compared with receipts that carry their own. Neither is a trust root. A file
that carries no key and fails under yours is `UNVERIFIED`, whether it was
altered or not. A file whose key does not match a signature that verifies
under yours is still `TAMPERED`, and the report says the key is the wrong part.

With `--json`, `integrity_valid` is the signature checked under the key the
file carries. It is also `false` when the file carries no key, so read
`integrity_status` with it: `valid`, `invalid` or `not_checked`.
`signer_trusted` is the same signature under your key, and `false` when no
check ran. `checks` lists every check with its status and detail, closure
included. A chain report lists its receipts under `receipts` and has no
`receipt_id`, `decision_id`, `verdict` or `reason_code` of its own.

Closure covers the receipts in the file. It does not show whether receipts
before the first or after the last were left out. For more than one trusted
key, binding documents in separate files or legacy receipts, use
[`receipt_verify`](../VERIFICATION.md#verify-a-receipt-chain-offline).

## EvidencePack Verification And Tape Replay

```bash
helm-ai-kernel verify <pack> --config <trust-config.yaml>
helm-ai-kernel verify <pack> --config <trust-config.yaml> --require-check chain_integrity
helm-ai-kernel verify <pack> --config <trust-config.yaml> --json
helm-ai-kernel replay --evidence <pack-dir>
```

`verify` reports every check as `VERIFIED`, `FAILED`, `UNVERIFIABLE` or
`NOT_RUN`, and prints the passed, failed and not-run counts separately. A
check the pack gives no input to is `NOT_RUN` and is never counted as passed.
Exit 0 means `VERIFIED`: no check failed and every required check ran and
held; checks that did not run are listed with the reason. Exit 1 means
`FAILED` or `UNVERIFIABLE`; exit 2 means no verdict. `--require-check` names
checks that must have run and fails the pack when one did not. Repeat the flag
or separate names with commas; every named check is required, and a name that
is not a check exits 2. Evidence that is present is validated whether or not
anything requires it. See
[Receipts](../VERIFICATION.md#what-the-result-covers) for each check and what
requires it.

`evidence inspect <pack>` reaches the same verdict through the same code and
exits the same way, in text and `--json` mode. Text output of these commands
shows control characters, line breaks and characters that print as blank
space from the pack as visible escapes, and a backslash as `\\`; `--json`
keeps the raw values. Every check except `roots` and `evidence_pack_seal`,
including `--require-eidas` and `--require-tee`, reads the pack through an
`os.Root` on its directory: a path or symbolic link that leaves the pack, an
absolute symbolic link and a file that is not a regular file fail the check
that wanted them. The layout check reads and lists through the same
`os.Root`. The seal code those two use reads by path under its own rules,
described in [Receipts](../VERIFICATION.md#what-the-result-covers) with the
reads that skip what they cannot read.

`replay` serves an EvidencePack's recorded tape (`08_TAPES`) back through the
tape replayer and reports `COMPLETE`, `DIVERGED` or `NOT_RUN`. Exit 0 only
for `COMPLETE`: the entry files are in the order of the number in their name
and in sequence order, every entry was served and matches its recorded hash,
every entry has a type the recorder writes, every manifest row carries `seq`,
`type`, `key`, `sha256` and `size_bytes`, and every field the tape manifest
carries for an entry equals that entry. It replays recorded inputs; it does
not re-execute the run, and it does not check the pack seal, so run `verify`
on the pack as well; `verify` replays the tape with the same code. A symbolic
link in place of the tape directory or a tape file, a tape file that does
not parse, or entry files past 256 MiB in all (sized before any is read),
exits 2; with `--json` the result is still printed, with `replay_status`
`NOT_RUN` and the reason in `error`. A tape with no entries is `NOT_RUN` and
exits 1; `verify` fails it in a pack that declares gate `G2`.

## Evidence Report

```bash
helm-ai-kernel report --db <helm.db> --standard dora
helm-ai-kernel report --db <helm.db> --trusted-public-key-file <expected-ed25519.pub> --json
```

`report` lists the evidence that a receipt database holds for a standard:
`general`, `dora`, `gdpr`, `sox` or `sec`. For `fca`, `mica`, `hipaa` and `soc2`
it prints the general rows. It does not decide whether a requirement is met.

It recomputes the hash links of every session's chain. It checks signatures only
under the key in `--trusted-public-key-file`. In JSON, `chain_integrity.verified`
is true when at least one link or signature was checked, none failed and no link
was left out.
Receipts that v0.7.5 or earlier wrote lack a hashed field, so their links count
as `links_not_checked`.

Without a key, anyone who can write the database can make the links fit. With a
key, `report` still cannot see that the last receipts of a session, or a whole
session, were deleted, or that the time or executor of a session's last receipt
changed.

| Exit | Meaning |
| --- | --- |
| 0 | No check failed |
| 1 | A check failed, or there are no receipts |
| 2 | Usage or runtime error |

## Doctor

```bash
helm-ai-kernel doctor --format json
helm-ai-kernel diag --format json   # alias
```

Doctor reports PASS / WARN / FAIL checks and a `healthy` boolean. What is not set
up yet is a WARN that names the command to run; suggestions do not recommend
`--yes`. `healthy` is true when nothing fails and both the data directory and a
signing key exist. Exit 0 means no WARN/FAIL; exit 1 means WARN only; exit 2
means one or more FAIL.

## OpenAI-Compatible Proxy

```bash
helm-ai-kernel proxy \
  --upstream https://api.openai.com/v1 \
  --port 9090 \
  --receipts-dir ./helm-receipts
```

Point an OpenAI-compatible client at `http://127.0.0.1:9090/v1`.

## Format Contract

Operator-data commands accept `--format text|json` (legacy `--json` stays as
an alias). Unknown formats exit 2. Collision verbs (`verify`, `import`,
`skills`) keep domain `--format` meanings. Listeners and `tui` are exempt from
emitting a JSON operator document. Details:
[CLI I/O Convention](../guides/cli-io-convention.md).

## Help

```bash
helm-ai-kernel help
helm-ai-kernel help --all
helm-ai-kernel mcp --help
helm-ai-kernel verify --help
```
