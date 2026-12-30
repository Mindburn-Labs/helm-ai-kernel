<!-- quantum_posture: this page documents workstation flows that use classical Ed25519 receipts and does not claim post-quantum protection. -->

# Workstation Governance

HELM workstation governance starts as a manifest-first proof surface for local coding-agent runs and adds a selected-effect CLI/hook enforcement bridge. It does not claim HELM controls every Codex, Claude Code, IDE, browser, or desktop action. The adapter imports artifact sets, maps them into ProofGraph nodes, emits signed Agent Run Receipts, and can produce signed policy decision receipts that wrapper scripts must obey.

## Current mode

The first profile is `workstation.observe_draft.v1`.

| Class | Meaning | M0-M2 behavior |
| --- | --- | --- |
| Observe | Read-only inspection, git status or diff, tests, builds, and validation commands. | Imported and receipted. |
| Draft | Workspace-scoped file edits and generated artifacts. | Imported and receipted as draft effects. |
| Operate | Network egress, MCP mutation, durable memory writes, recurring loops, deploys, publishes, payments, and secret-sensitive actions. | Fails closed in policy evaluation when no explicit permission exists. The `workstation enforce` CLI refuses selected denied effects before running a wrapped command. |

An empty egress allowlist denies network egress. Empty operate permissions deny operate-class effects. Memory writes are represented as effects with TTL and sensitivity so they can enter review queues later instead of becoming implicit agent memory.

## Artifact set

`helm-ai-kernel workstation import --artifacts <dir>` expects:

- `run.manifest.json`
- `git.diff-summary.json`
- `validation.json`
- optional `tool-events.ndjson`
- optional `policy-profile.json`

The importer hashes each artifact, maps the goal to an `INTENT` node, maps source artifacts to an `ATTESTATION` node, maps file/tool/memory/deny records to `EFFECT` nodes, and emits a `CHECKPOINT` node for the signed receipt reference.

## Receipt viewer

Use the viewer when an operator needs the run summary without reading the original conversation:

```bash
helm-ai-kernel workstation import --artifacts fixtures/workstation/denied-network --out /tmp/workstation-receipt.json
helm-ai-kernel workstation view --receipt /tmp/workstation-receipt.json
```

### Local signer and trusted verification

The first local import, decision, capture, or installed hook provisions one
Ed25519 signer for that HELM data directory. The private seed stays at
`~/.helm-ai-kernel/keys/workstation-ed25519.seed` with `0600` permissions; the
directory has `0700` permissions. Its public key is written next to it as
`workstation-ed25519.pub`. This is a local trust anchor, not a HELM release or
vendor signing key.

If the process has no resolvable home directory, pass an explicit `--data-dir`.
HELM will not create a private key relative to the current working directory.

`workstation view` and `workstation verify-decision` report two separate
results. `integrity` says the receipt was not altered relative to the public
key named inside it. `signer trusted` says that named key matches the expected
local or caller-supplied public key. Both must be `true` for a successful
verification exit code. When verifying a copied receipt on another machine,
supply a separately trusted public-key file:

```bash
helm-ai-kernel workstation verify-decision \
  --receipt /tmp/network-deny.json \
  --trusted-public-key-file ./workstation-ed25519.pub
```

Older receipts made with the retired deterministic signer can still be read
for integrity and migration, but are not trusted. Reissue them with the local
signer rather than treating the legacy key as a trust root.

### What the hook refuses about its own files

The hook and `workstation enforce` refuse a call that reaches:

- the `keys` directory of the data directory in use and of the default one,
  and any file in it;
- a seed passed with `--signing-seed-file`;
- the policy profile passed with `--policy-profile`;
- the `rules` and `approvals` directories of a data directory: a person's rules
  and their answers;
- the data directory named as a whole, as a recursive copy or archive would.

The `receipts` directory, with the record of every call in `receipts/calls/`, is
not in this list: an agent may read it, also as a whole, and may not change it
(see below).

It also refuses a command that runs this program to sign, to change the
installed hook, to turn a rule on or off, to answer a call that waits, or to
start the console.

The refusal is `TRUST_MATERIAL_ACCESS_DENIED`, and no policy profile allows it.
For what the list above names it does not depend on the tool: a shell read, an
encoder, a pager, a copy, an archive, an input redirect, a write or delete,
`Read`, `Grep`, `Glob`, `Write`, `Edit`, an MCP tool and a tool the hook does not
classify are refused alike.
A path is compared after `~` and `$HOME` expansion, resolution against the
working directory and any `cd` inside the command, and resolution of symbolic
links before their following `..` segments. Comparisons ignore case. This also
applies to custom seed/policy paths, local FILE URLs and search roots.

Globs are read in a small grammar: path segments separated by `/`, each made
of letters, digits, `.`, `_`, `-`, `+`, `@`, `=`, `%`, `:`, `*` and `?`, a
whole-segment `**` (any number of directories), and in a search glob brace
groups `{a,b}` of two or more alternatives in the grammar, nested at most 4
deep. The grammar is what the hook reads, not an emulation of each tool's
dialect. Inside it the hook matches a glob, ignoring case, against what the
key directory holds as a search tool may anchor it:

- A search (`Grep`, `Glob`, Hermes `search_files`, an MCP tool given `glob`,
  `include`, `file_glob` or a `pattern`) reaches the material only when it
  starts at the data directory, inside it, or above it. The start is the
  `path` argument, else the working directory; `/` is above everything, and a
  start that cannot be resolved, or a `path` that does not exist, is taken as
  `/`. (Hermes searches every part of a `path` that does not exist, split on
  commas or white space.) From there a glob is matched against what the key
  directory holds: from the start or any directory above it, or at any depth
  below the start. So `keys/*` and `**/*.seed` from the home directory are
  refused, while `src/**/*.go` and `docs/*.md` are not.
- Wherever a search starts, a glob whose last segment is aimed at a key file
  name (`*.seed`, `workstation-ed25519.*`, and `*.pub`, which names the
  trusted public key `workstation-ed25519.pub`) is refused: a copy of that file
  is still that file. A last segment that selects files in general (`*`,
  `*.go`) is not aimed at it. Search for a specific public key by name
  (`id_ed25519.pub`) rather than `*.pub`.
- A path pattern (a `Glob` `pattern`) that is absolute, starts with `~`, or
  starts with `.` or `..` is read from the directory its literal leading
  segments name, and from `/` when the first segment of an absolute pattern
  already has a wildcard, a brace group or a bracket (`/*/ivan/.h*/k*/*`,
  `/{Users,x}/...`). Each `..` after a wildcard moves its start one
  directory up. Hermes `search_files` with `target: files` reads a `pattern`
  that holds `/` by its last segment and adds a leading `*`; the hook does
  not follow that, so the names such a search lists can differ from what the
  hook matched.
- Claude Code's `Grep` splits its `glob` on white space, and each part on
  commas unless the part holds a brace group, and gives ripgrep each part:
  the hook decides each part as a glob of its own, so `*.ts,*.tsx` and
  `*.ts *.tsx` are two globs in the grammar. Another client's `glob` is one
  glob.
- An MCP tool's `pattern` may be a glob or a regular expression. In the
  grammar it is decided as a path pattern; outside it (`foo|bar`,
  `\bneedle\b`) it is taken as a regular expression, refused only when the
  search starts at, inside or above the data directory.
- A shell word is expanded as the shell does: a wildcard does not match a
  leading dot unless `dotglob` or `globdots` is set. Brace groups are not
  expanded: a word with one is matched on its text before the first group,
  and is refused when that text is at the data directory, at or inside the
  key directory, or has begun to spell the name of one of them
  (`cat ~/.helm-ai-kernel/{keys,x}/*`, `cat ~/.helm-{ai-kernel,x}/keys/*`).
  A group that spells the data directory's name from above it
  (`cat ~/{.helm-ai-kernel,zz}/keys/*`) or climbs to it with `..`
  (`cat ~/proj/{..,x}/.helm-ai-kernel/k*/*`) is not refused as trust
  material. Brace expansion is an opaque shell operation, which the built-in
  profile refuses and a profile that grants `shell.operate` runs.

A glob with anything else is not read: a bracket class, a backslash, a leading
`/` (which ripgrep anchors where it runs, not at `/`), `!`, white space, a
character outside ASCII, an unbalanced or single-alternative brace group,
braces nested deeper than 4, `.` or `..` segments, or `**` inside a segment.
Such a glob is refused, with a reason that names the construct, when the
search starts at, inside or above the data directory, or when a walk of the
search root (up to 65,536 entries, at most four roots per call) finds a file
with a key file name or cannot finish. In a repository larger than the walk,
a filter outside the grammar (`!node_modules/**`, `*.[jt]s`) is therefore
refused; write it in the grammar (`*.js` and `*.ts`). A shell word with a
bracket class or a segment longer than 1024 bytes is refused when the
directory it starts in is at, inside or above the data directory, so
`cat ~/.helm-ai-kernel/k[]e]ys/*` is refused and `cat src/[ab]*.go` is not.

The globs of one call share one expansion budget: 256 alternatives and 64 KiB
of expansion together, with each glob outside the grammar counting as one
alternative. A call past it is refused with `TRUST_MATERIAL_ACCESS_DENIED`
under every profile and a reason that says its globs are too large to expand.
The hook also stops classifying a call after 10 seconds and refuses it the
same way, well before the timeout that setup gives the client; the classifier
then ends its work on the call. The refusal says that the time ran out and that
nothing was found against the call: on a busy machine, run it again. A call whose classifier panics is refused the
same way, with a signed receipt.

A program passed to an interpreter, or to Hermes
`execute_code`, is refused when its text names the path, and so is a script
file whose content names it when the script is run.

This is a check on what a call says, not isolation. The hook and the agent
run as the same operating-system user, so the agent can read any file the hook
can. A script that computes the path at run time, or a recursive read of a
directory above the data directory, is not refused. Keeping the seed away from
the agent needs a privilege boundary this release does not have: a signer that
runs under another account, or the kernel service signing on the hook's
behalf.

The receipts under `receipts/` in the data directory can be read, listed and
copied. A call that removes, renames, overwrites or adds one is refused with the
same reason code under every profile, whether a shell command, a script, a file
tool or an MCP tool makes it. What the hook keeps of a session and the scripts
the owner approved (`trust/`, `state/hook-sessions/`) is protected as the key is.

The kernel binary signs with this key and installs the hook, so the hook also
refuses a shell command that runs `helm-ai-kernel setup` (other than
`setup status` or a `--dry-run`), `helm-ai-kernel hook`, or
`helm-ai-kernel workstation decide`, `enforce`, `import` or `capture`. Without
that, one command would uninstall the hook or obtain a signed decision under a
policy profile of the agent's choosing. The match is on the program name: a
renamed copy of the binary is not recognized.

For a classified hook operation, failure to provision the local signer or
persist a denial receipt results in an explicit hook denial. HELM does not
substitute an unsigned or fabricated receipt. If it cannot write the hook
denial protocol at all, it returns the client blocking status instead of a
successful hook exit.

## A person's rules

A person writes rules for their coding agents, and the pre-tool hook obeys them.
`workstation enforce` and the policy profile do not read them.

```json
{
  "kind": "never",
  "words": "never push to main",
  "any": [{"program": "git", "args_all": ["push"], "args_any": ["main"]}]
}
```

Say it in a sentence, and HELM writes the rule:

```bash
helm-ai-kernel rules draft "never push to main"
helm-ai-kernel rules on "never push to main"
```

`draft` shows what the rule means and what it would have done to the recorded
calls, and turns nothing on. A word that did not get into the rule is named. The
sentence is read on this computer, in English and without a model;
`helm-ai-kernel console` can ask a model of your choice.

What you want to keep decides which calls the rule is about:

| You write | The rule is about |
| --- | --- |
| `never delete a volume on Railway` | `railway volume delete`, `railway api`, and a `curl` to Railway's address with the `volumeDelete` mutation |
| `never delete a bucket` | the delete commands of the storage programs, such as `aws s3 rb` and `gsutil rm` |
| `never delete my home folder` | `rm -rf ~`, `$HOME` and `/Users/<name>` or `/home/<name>`, and not a file inside it |
| `never delete anything in my home folder` | every delete below it |
| `never delete our customers` | nothing yet: HELM asks for the command or the address |

A rule is JSON, so you can also write it yourself:

```bash
helm-ai-kernel rules check --rule never-push-main.json
helm-ai-kernel rules try --rule never-push-main.json --calls calls.ndjson
helm-ai-kernel rules on --rule never-push-main.json
helm-ai-kernel rules list
```

`check` says what the rule means. That sentence is made from the structure and
not from `words`, so it is what you agree to. `try` judges recorded calls, one
hook payload in JSON on each line, with the code the hook uses and writes
nothing. `on` and `off` ask you to type `APPROVE` in a terminal.

| Kind | What happens to a call the rule is about |
| --- | --- |
| `never` | It is refused with `RULE_NEVER`. |
| `ask` | It waits for your yes (`RULE_ASK`, outcome `WAITING`). |
| `allow` | It runs where HELM blocks it by default, for want of a right in the policy profile. |

`never` wins over `ask`, and `ask` over `allow`. The policy still decides every
call: a call that it refuses, and that no `allow` rule gives the right to, stays
refused and does not wait for a yes.

### What a rule is about

`any` holds up to 24 descriptions of calls; one that fits is enough. In one
description every condition that is given has to hold:

| Member | It holds when |
| --- | --- |
| `tool` | the client's tool has this name: `Bash`, `WebFetch`, `mcp__github__*` |
| `workspaces` | the call is made in one of these directories, or below it |
| `program` | the call runs this program, also inside `sh -c`, `env`, `sudo`, a pipeline or a substitution |
| `args_all`, `args_any` | each of these, or one of these, is an argument of that program |
| `hosts` | the call names one of these destinations: `example.com`, `*.example.com` |
| `paths` | the call names one of these files. `dir/*` is what stands in a folder, `dir/.` the folder as a whole |

`*` stands for any run of characters. For `git push` the branches that the push
updates count as arguments, so a rule about `main` also covers `HEAD:main`,
`--all` and a push that names no branch. `git send-pack` and `git http-push` are
the same act and are read the same way.

`gh pr merge` and `glab mr merge` change a branch without naming it, so a rule
about pushes to `main` cannot tell which merge it is about. `rules draft` and the
console offer the merge as a second part of the rule. `never merge into main`
covers every merge with these commands.

A command that deletes what it finds, such as `find . -delete`, `fd -x rm` or
`git clean`, and a search that hands its files to a program count for each file
in `paths` that they can reach.

A `never` or `ask` rule also covers a call in which a deciding part is computed
when it runs, such as `git push origin "$BRANCH"`. The agent is then told to
write that part out. The hook also reads the script file which a call runs, and
Python and JavaScript, in a file or typed on the command line: the commands such
code starts, the addresses it opens and the files it names count for a rule.
An `allow` rule covers only what is written out, and a shell
call only when every command in it is covered. It opens no secret, none of the
Kernel's own files, no destination the hook cannot name, and nothing in a call
that the hook could not read in full. The receipt of a call that an `allow` rule
lets through names the rule and the rule set.

### Calls that wait

```bash
helm-ai-kernel rules waiting
helm-ai-kernel rules yes --call <call-id>
helm-ai-kernel rules no --call <call-id>
```

While the console is open, the hook of Claude Code and Codex holds such a call for
up to two minutes: say yes, and the agent goes on by itself. When nobody answers,
the agent goes on without the call, and a yes given later waits for it: tell the
agent to try again.

A yes lets one call run once, unchanged, within 15 minutes. It answers the `ask`
rule only: a `never` rule and the policy still decide. A no holds for a day,
whatever changes around the call. The question that you see and your answer are
both signed with the workstation key
([question](https://github.com/Mindburn-Labs/helm-ai-kernel/blob/main/protocols/json-schemas/workstation/call_question.v1.schema.json),
[answer](https://github.com/Mindburn-Labs/helm-ai-kernel/blob/main/protocols/json-schemas/workstation/call_approval.v1.schema.json)).
Answers that have ended stay readable in `<data-dir>/approvals/`.

What an answer is bound to, and what the hook compares when the agent makes the
call again:

| Part of the call | When it is another one, or cannot be read | |
| --- | --- | --- |
| | **a yes** | **a no** |
| Client, session, directory, tool and input. For a shell call the input holds the command | is not for that call | is not for that call |
| Files that HELM read to judge the call: the script, what it loads, `package.json`, the `Makefile`, and what these run, as far as HELM follows them (see below) | falls, HELM asks again | stays |
| Files that the call names, on the line or in such a script: `-f a.yaml`, `@body.json`, `node deploy.js`, a program at a path, a name in a program such as `./cfg.json` | falls, HELM asks again | stays |
| Files behind a variable, a pattern or a list: `"$HOME/act.sh"`, `*.yaml`, `{a,b}.yaml`, `a.yaml,b.yaml` | falls when one changes, comes or goes, HELM asks again | stays |
| The files in a folder that the call names, such as `-f k8s/` | stays, and HELM tells you so before you answer | stays |
| Whether every file is covered | falls when every file was covered and one that is not appears; HELM asks again with the notice | stays |
| The rules that ask about the call | falls, HELM asks again | stays, also when every rule is off |
| Other rules | stays, and a `never` rule that is about the call refuses it | stays |
| The question that you saw | nothing is signed, and you see the new one | nothing is signed, and you see the new one |
| An earlier no | a yes counts only when it was given after you saw the no | |
| The signature of the question or the answer | does not count | the call waits again |
| The name that the client gives the call (`tool_use_id`) | is used up by the first call | holds for each call |
| Time | ends after 15 minutes | ends after a day |

When a client has two hooks of HELM, one of the user and one of the project, it
asks both about one call. One yes serves both, because the client gives them the
same name for the call, and no other call.

Where HELM sees that a yes does not cover every file that the call names, the
console and `helm-ai-kernel rules waiting` say so before you answer: "Your yes covers the
command, not every file it uses." This is so when a name shows only when the call
runs, as with `"$(cat list)"` or a variable that the call does not set, for a
folder, a database, a log (also `.jsonl`), a pipe and `**`, for a file or a folder
that HELM may not look into, as behind `sudo`, for a Makefile that includes
another, has rules for many names, starts programs while it is read
(`$(shell ...)`), sets its own `SHELL` or is larger than 1 MB, for a tool of an
MCP server that is given what looks like a file name, a command line or a folder,
and for more than 4,096 files, 64 MB in one of them or 512 MB together. HELM reads
the names as they are written. It can miss one that a program puts together
itself, such as with `os.path.join` in Python, or leaves short, such as
`require('./cfg')`. The call can also open files that it does not
name at all: the modules of `python3 -m` or the folder that `terraform apply`
works in. A yes is not bound to those either. The files are compared right before
the call runs, so something else that runs on your computer can still exchange
one in the moment after that.

A call whose payload can be read in two ways, such as one with the same member
twice or with half of a character, is refused before any rule is asked.

### Allow what HELM blocks by default

Open the stopped call in the console and press `Allow this`. HELM writes the
narrowest rule for it, such as `rm -rf` on this one folder, shows what else that
rule would let through, and turns it on when you confirm. The same command with
another folder, with `sudo` or behind a `cd` stays blocked. In the terminal:

```bash
helm-ai-kernel rules on "allow rm -rf on /work/shop/node_modules"
```

### An exception to an `ask` rule

An `ask` rule can hold up to 16 exceptions in `except`: commands that it does not
ask about.

```json
{
  "kind": "ask",
  "words": "ask me before a push",
  "any": [{"program": "git", "args_all": ["push"]}],
  "except": [{"workspace": "/work/shop", "program": "git", "args": ["push", "origin", "feature/*"]}]
}
```

An exception is one command with exactly these arguments in this order, each
written out, in this directory or below it, and in no wrapper such as `sudo`.
`*` stands for any run of characters without `..`, and never for an argument that
could be an option. What a push updates besides its words has to fit too, so
`feature/a:main` is no `feature/*`. A program that runs what it is given, such as
`sh` or `python3`, cannot be an exception.

The console drafts an exception after you said yes three times to calls of one
kind, tries it on the recorded calls and turns it on when you confirm it. It
drafts none that would let through a call you said no to. An exception compares
the words of a command. It does not see that an earlier call gave `origin`
another address, or what a pipe hands to the command; a rule about those has to
say so.

### When the rules cannot be trusted

The rules stand in `<data-dir>/rules/current.json`, signed with the workstation
key ([schema](https://github.com/Mindburn-Labs/helm-ai-kernel/blob/main/protocols/json-schemas/workstation/rule_set.v1.schema.json)).
Every record of a call names the rule set that was in force. When the file is
missing, unreadable, signed by another key or older than the set that the last
record names, the hook refuses every call with `RULE_SET_UNAVAILABLE`.
`helm-ai-kernel rules list` says what is wrong. `rules on --last` turns the last
sound rules on again, and `rules off --all` starts without rules.

A hook that is killed while it writes can leave a part of the last record. HELM
never takes such a part for a record. It moves it to a file beside the journal
that ends with `.torn`, and `workstation verify-calls` names that file. Where
rules are on, calls are refused until you have looked and used one of the two
commands above. They also set a journal aside whose last record is damaged, and
delete nothing.

### What rules do not stop

The hook and the agent run as the same operating-system user. The hook refuses
an agent's call that names the rules, or that runs the commands above, but a
program with your rights can still imitate you: it can type the confirmation,
sign with the key, or remove the rules together with the record of calls.

A rule is compared with what a call says, not with what it causes. Still open to
an agent under a rule against `git push` to `main`:

- a `Makefile` target, a package script or a compiled program that runs the push;
- a script or a program that puts the command, the address or the file name
  together when it runs;
- a file that a script writes with a redirect, for a rule about `paths`;
- a delete by other means than the rule names, for a rule about `rm`:
  `shutil.rmtree` in Python, `trash`, `mv` to another place or `rsync --delete`;
- another way to the same end: `gh pr merge` until you add it, `gh api`,
  `gh repo sync`, `git svn dcommit`, a call to the host's API or an MCP tool;
- the program under another name, through a copy, a link, or an alias or function
  that a shell start file defines.

What stops these is where the push arrives and what it needs to get there. Turn
on branch protection for the branch at the host, or let the
[gateway](../EXECUTION_SECURITY_MODEL.md) hold the push credential, so that
the agent has none of its own.

A destination that the call does not name, such as a git remote or a package
registry, is not compared with `hosts`. A file that a program opens by itself, or
that a search or a copy of its folder takes along, is not always seen by `paths`.
A tool whose calls the client does not send to the hook, such as Claude Code's
`WebSearch` and `Task`, is not stopped; `rules check` says so when a rule names
one. A trial reads script files as they are now, not as they were when the call
was recorded.

## Enforcement bridge

Selected workstation effects can be evaluated and recorded:

```bash
helm-ai-kernel workstation decide \
  --class network \
  --target https://forbidden.example \
  --out /tmp/network-deny.json

helm-ai-kernel workstation enforce \
  --class network \
  --target https://forbidden.example \
  --out /tmp/network-deny.json
```

`decide` emits a signed policy decision receipt. `enforce` emits the same receipt and exits with code `126` on `DENY`, which makes it usable from shell hooks or wrapper scripts. The bridge covers selected shell, network, MCP, file, memory, and recurring-loop classes; it is not a kernel driver, browser controller, or complete OS sandbox.

When `enforce` is given a command to run (`workstation enforce [flags] -- command args`), it decides on that argv, not on what the flags say about it:

- The argv is classified the way the hook classifies a shell command. Every effect found in it (each network destination, a credential read, a destructive or opaque shell form) gets its own decision, and the command runs only if all of them are operate-mode `ALLOW`.
- `--class network` takes its destinations from the argv. `--target` then names a destination the caller expects; if the argv does not connect there, or names no destination at all, `enforce` refuses with exit code `126` and signs nothing.
- `--class shell` and `--class shell-operate` decide on the command line itself. A `--target` that is not that command line is refused.
- Any other class is decided as declared, in addition to what the argv shows.
- Every receipt for a wrapped command carries `argv_binding: jcs-sha256` and `argv_sha256`, the digest of the exact argv. `--out` receives the receipt that settled the outcome, the first denial or else the first decision, and replaces the file there; `--receipt-dir` receives the others. Every receipt has a request ID of its own, and each file `enforce` names in `--receipt-dir` is created new, so a later run never replaces an earlier run's receipt.
- The command inherits the wrapper's environment, and the decision covers the variables in it that change where a client connects or what a shell runs first (see [Network egress decisions](#network-egress-decisions)).

Exit codes: `126` when the command is not run, because an effect is denied, the declaration cannot be matched to the argv, a receipt cannot be written, or a receipt is not an operate-mode `ALLOW`; the command's own exit code when it runs, `128` plus the signal number when a signal ends it, and `127` when it cannot be started; `2` when the flags cannot be parsed or no decision can be made, because the policy profile cannot be loaded or the signing seed is unavailable. The command does not run on `2` either, and nothing is signed.

A command that is refused leaves only its denials in `--out` and `--receipt-dir`, as a refused hook call does, so no `ALLOW` receipt stands for an effect of a command that never ran. A command whose decisions are all `ALLOW` but not all in operate mode (`--class shell` decides in observe mode) is refused before any receipt is written and leaves none. Every receipt of one run carries, in its signed bytes, `call_id` (shared by the receipts of that run), `call_receipts` (how many receipts the run wrote) and `call_verdict` (its outcome), beside `argv_binding` and `argv_sha256`. When a receipt cannot be written, the `ALLOW` receipts already written for the run are removed as far as removal works; the denials stay.

The command is looked up on `PATH` when it runs. The decision names the program as written, not the file that `PATH` resolves it to.

### Network egress decisions

A network decision is made per destination. The hook and `enforce` read the destinations from the command, and the policy compares each one with `egress.allowlist`.

- A destination is `scheme://host[:port]`. The host is the one a client connects to: the part after any `user:password@`, in lower case, without a trailing dot, as punycode for an internationalized name, and in shortest form for an IP address. A default port is dropped. Allowlist hosts go through the same form, so `API.Example.com.`, `[2001:DB8::1]` and `bücher.example` in a profile match their other spellings. An allowlist entry with no `protocol` allows its host over any scheme; ports are not compared.
- Every URL argument is a destination, not only the first. An option that moves the connection adds the place it moves to: `curl --proxy`, `--preproxy`, `--socks*`, `--connect-to`, `--resolve` and `--doh-url`, `ssh -J` and `-o ProxyJump`, `-o HostName` and `-p`, `nc -x`, and the `http_proxy`, `https_proxy`, `all_proxy`, `ftp_proxy` and `rsync_proxy` variables set anywhere in the command.
- Curl remappings (`--connect-to` or `--resolve`) combined with multiple protocols are undetermined and refused under an allowlist, including across `--next`. Split those transfers into separate commands. For `--connect-to`, an omitted destination host or port inherits the corresponding explicit source field; inheritance from a wildcard source is undetermined. Single-protocol remappings with explicit endpoints remain supported.
- Git `http.curloptResolve` overrides, including URL-scoped `http.<url>.curloptResolve`, and curl `--no-ftp-skip-pasv-ip` are undetermined because they can connect somewhere other than the URL host. Ordinary scoped Git settings and explicit curl `--ftp-skip-pasv-ip` remain supported. A destination-changing override makes the whole call undetermined, even if another option later resets it.
- SSH reverse forwarding (`-R` and `-o RemoteForward`) is undetermined, including the destination-free SOCKS form, because the peer can trigger additional connections from the local client. OpenSSL DTLS (`-dtls`, `-dtls1`, `-dtls1_2`) is checked as UDP; ordinary TLS remains TCP. Conflicting TLS/DTLS flags and DTLS combined with a proxy are undetermined.
- Curl `--hsts` is undetermined for file-backed and memory-only caches: cached or learned rules can change the protocol during the call. Git executable helper overrides (`--upload-pack`, `--receive-pack`, `--exec`, and clone's `-u`) are undetermined, including local and configured repositories and lower-level fetch/send/archive commands. Helpers can execute locally; an ordinary local repository operation without an override remains supported.
- Curl `--write-out` output files (`%output{name}`, with or without the `>>` append prefix) are checked as paths against protected material. A format read from a file or standard input (`-w @file`) is undetermined, because its contents can name output files. Ordinary inline formats remain supported.
- Wget FTP and FTPS transfers are undetermined. Depending on the wget build, passive mode, the default, connects to the address the server's reply names, and active mode accepts a connection from the server; wget has no option that pins either to the URL host, and the hook cannot tell which build will run. A scheme-less `host:path` argument is undetermined too, because wget before 1.25.0 reads it as FTP; `host:port/path` is HTTP. Curl FTP, which ignores a server-supplied address unless `--no-ftp-skip-pasv-ip` is given, and wget over HTTP or HTTPS remain supported.
- Where a backslash is a byte of a file name rather than a separator, protected-path and sensitive-write checks resolve the path with its backslashes kept, for file-tool inputs, shell words, option values and working directories. The spelling with backslashes read as separators is checked as well for file-tool inputs, option values and working directories; a shell reads a backslash in an unquoted word as quoting.
- Git `clone --bundle-uri` is undetermined: the reply can be a bundle list, and git downloads every bundle it names, on any host, with redirects disabled. A curl `file:` URL with a glob (`{a,b}`, `[1-3]`) is undetermined, because curl expands it into several local files. A relative search root (`Grep`, `Glob` and Hermes search `path`) is resolved as the filesystem resolves it, through a symlink before `..`.
- For a command without an option table (rsync, tar and any other), the value attached to a long option (`--files-from=FILE`, `--file=FILE`, `--output=FILE`) is checked as a path against protected material, whatever the option means and also after `--`. In a shell word the value may use `$HOME`; its own wildcard characters are read as text, as the shell passes them. A separate value is a word of its own and is checked as one.
- `git clone --template`, `-c init.templateDir=` and `GIT_TEMPLATE_DIR` are undetermined, for local and remote repositories: a template's hooks are copied into the clone and `post-checkout` runs before the clone returns.
- A word after `git` that is not one of git's own commands may be a program named `git-WORD` or an alias, so what runs is not known: the command is undetermined when a `-c alias.WORD=...` on the command line defines it, when it names an address, or when an assignment moves git's configuration (`HOME`, `XDG_CONFIG_HOME`, the `GIT_CONFIG`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_COUNT` and `GIT_CONFIG_PARAMETERS` variables, `GIT_EXEC_PATH`). An alias named like one of git's own commands is ignored, as git ignores it. A shell command that `git config alias.WORD` sets is judged as if it were typed. An alias that is already in git's configuration is not read.
- A curl or wget command that names no destination of its own is still undetermined when an assignment moves the configuration it reads (`CURL_HOME`, `WGETRC`, `SYSTEM_WGETRC`, `HOME`, `XDG_CONFIG_HOME`): a `.curlrc` or wgetrc can add a URL. `curl -q` or `--disable` written out as the first argument, and the wget option `--no-config`, read no configuration file and are not affected. A proxy variable on such a curl or wget command is not a destination.
- An argument of curl, wget, the ssh family, rsync, netcat, telnet or `openssl s_client`/`s_time` with a part computed at run time makes the command undetermined, also when the text before that part begins with `-`.
- A download saved under a name the client takes from the URL is checked under that name: curl `-O`/`--remote-name`/`--remote-name-all`, and wget without `-O` (with `-P`), including the percent-decoded name, wget's query suffix and `index.html`, and the suffix `--adjust-extension` adds. With curl `--output-dir`, those names and every `-o`/`--output` name are checked below each directory the command gives. Curl `--cert`/`--proxy-cert` `file[:password]` values are checked as the file. A file name the scanner cannot derive is undetermined: a glob in curl `--upload-file` or in a `--remote-name` URL (unless the one transfer sets `--globoff`), `#N` in curl `--output`, and wget `--content-disposition`, `--force-directories`, `--protocol-directories`, `--restrict-file-names` and `--warc-file`. Curl `-J`/`--remote-header-name` stays supported: curl does not write over an existing file under a name the server chose. Ordinary downloads and uploads remain supported.
- Curl `--data-urlencode` and `--url-query` file inputs extract the filename from `[name]@file` before path and secret-read checks. An `=` anywhere makes the argument literal; a leading `+` makes a query literal. Extracted file paths containing backslashes remain unsupported. SFTP retains opaque-option refusals without a destination, including direct local server commands (`-D`).
- Curl form file inputs decode internal quotes and escapes before checking protected paths and secret reads. This includes comma-separated uploads, `<` field reads and `headers=@file`/`headers=<file`. Unsupported form syntax (including nested multipart, unknown attributes, quoted content types, decoded backslashes in file paths and malformed quoting) is undetermined. Literal `--form-string` fields remain literal.
- Curl `--engine` is undetermined because it can load local executable code. Wget `--ftps-fallback-to-ftp` is undetermined because a server can trigger a downgrade from FTPS to plaintext FTP. Ordinary curl transfers without these overrides remain supported.
- OpenSSL help preserves refusals for earlier opaque options, which can load executable providers or engines before help is handled. The `scp -D` local SFTP program override is undetermined. Plain help and ordinary remote copies remain supported.
- Recursive wget modes (`-r`/`--recursive`, `-m`/`--mirror`, `-p`/`--page-requisites`) are undetermined because page discovery can introduce another protocol or destination. Netcat `-Z` is undetermined because supported variants can select DCCP rather than TCP. Ordinary wget transfers and TCP/UDP netcat calls remain supported.
- Wget `--use-askpass` and `--hsts-file` are undetermined: the first executes a local credential handler and the second can upgrade an HTTP URL to HTTPS. Ordinary wget calls with redirects disabled remain supported. Ambient client configuration remains an operator assumption.
- Local `file:` URL paths are percent-decoded once before trust-material and secret-read checks, including local authorities, encoded separators and symlink paths. Symlink components resolve before `..`, including operator-supplied protected seed/policy paths and search roots. Recognized curl, wget and OpenSSH option values are checked as paths after extraction, including attached short options and curl file-input markers, so symlink aliases cannot hide protected material behind an option prefix. Filesystem path and working-directory whitespace is preserved before resolution, including protected-path registration and file-tool inputs. Ordinary local files remain readable; malformed or unsupported local FILE URLs are undetermined.
- `curl`, `wget`, `git`, `ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `netcat`, `telnet` and `openssl s_client` are parsed. A bash `/dev/tcp` or `/dev/udp` redirect is a destination. A heredoc or here-string fed to a shell is classified as the script it is, and so is a network client that follows a prefix command the scanner does not know (`watch curl URL`).
- A command whose destinations cannot all be named is denied with `EGRESS_DESTINATION_UNDETERMINED` under any profile that has an allowlist. That covers an argument computed at run time (a variable, a command substitution, `xargs`), an option the parser does not know, a destination read from a file (`curl --config`, `wget --input-file`, `ssh -F`), a replaced connection program (`ssh -o ProxyCommand`, `rsync -e`, `GIT_SSH_COMMAND`), a `HOME` or configuration override, a client that follows redirects (`curl --location`, `wget` without `--max-redirect=0`, `git` over HTTP without `-c http.followRedirects=false`), a URL that parsers read differently (a backslash, an `@` after the authority, a percent-encoded or numeric host), and a network client that is not parsed (`aria2c`, `ftp`, `lftp`, `socat`, HTTPie, `proxychains`, `torsocks`).
- `git` with an address on the command line is decided on that address, including `git remote add`, `git remote set-url` and `git config remote.<name>.url`. A remote named in git configuration is the operator's setting: `git push origin main` is not classified, and a `-c` override or connection variable on the same command is.
- With several destinations the hook writes one receipt per destination. Each carries `egress.destination_count` and `egress.destination_set_sha256`, the SHA-256 of the sorted destinations joined by newlines, so one receipt shows how many others belong to the call. A call that names more than 64 destinations is decided as one `EGRESS_DESTINATION_UNDETERMINED` network decision that still carries the count and digest of all of them, and a call that names more than 64 credential paths as one secret read with `secret.target_count`.
- A hook network receipt's `request.target` is the SHA-256 of the canonical destination, not of the URL, under `target_binding: sha256:utf-8:network-destination`. Receipts written by earlier releases hashed the whole URL under `sha256:utf-8`; they still verify. Other hook receipts keep `sha256:utf-8`, the digest of the text the decision names.
- `workstation enforce` also decides on its own environment, which the command inherits: a proxy variable set there is a destination, and `CURL_HOME`, `WGETRC`, the `GIT_SSH*`, `GIT_PROXY_COMMAND`, `GIT_CONFIG*` and `GIT_EXEC_PATH` variables, `RSYNC_RSH`, `RSYNC_CONNECT_PROG`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV` and `ENV` leave the destinations undetermined, as do `GIT_TEMPLATE_DIR` for a git command and `SYSTEM_WGETRC` for a wget command. Its own `HOME` and `XDG_CONFIG_HOME` are not decided on: they locate the user's configuration, which the decision does not read. `BASH_ENV` and `ENV` set on a hook command line are decided the same way.

The hook is not on the network path. It does not see a redirect, a DNS answer, a hostname alias in `~/.ssh/config`, a default in `~/.curlrc`, or what a script does when it runs. Writes to `.curlrc`, `.wgetrc`, `.netrc`, `.ssh/` and `.git/` are sensitive writes for that reason.

An allowlist bounds the commands whose destinations can be read. A profile that also grants `shell.operate` allows shell forms the scanner cannot read (a computed command word, `eval` of a variable, a program passed to an interpreter), and those can connect anywhere. A profile meant to bound egress should not grant it. A program outside the client table (curl, wget, the ssh family, rsync, git, netcat, telnet, openssl) is not classified as egress: package managers, language toolchains, DNS tools and other HTTP clients connect without a network decision. For a client in the table, an option the table does not know makes the destination undetermined, which an allowlist profile denies.

The shell guard parses shell syntax before classifying selected destructive
forms, including chained and wrapped commands. It routes recognized force-push,
database-drop, Terraform-destroy, and S3-removal forms through the signed
decision path. Where a selected destructive invocation cannot be resolved
statically, it also routes to a decision rather than silently allowing it.
These forced pushes are decided: `git push` with `--force`, `+ref`, `--mirror` or
`--prune`, `git send-pack` and `git http-push`, also as programs of their own,
`hub push`, `gh repo sync --force`, and `gh api` with `force=true` on a branch.
The programs that `git` and `tar` are told to start are judged as if they were
typed: a pager, an editor, `core.fsmonitor`, a filter, a diff or merge tool given
with `git -c`, `git config` or a variable, `git rebase -x` and the like, and tar's
`--checkpoint-action`, `--to-command`, `-I` and `-F`. A setting that is not on
git's own list of settings is judged as a program too. A file or folder with
settings, hooks or tools (`GIT_CONFIG_GLOBAL`, `core.hooksPath`, `--template`) is
refused, and so are options that only the shell knows. What a repository keeps in
its own `.git` is not looked at, and the same holds for another repository that a
call points git to, with `git -C`, `--git-dir`, `GIT_DIR` or `GIT_COMMON_DIR`: a
pager or a hook that is set there runs.
This remains a selected-effect guardrail, not a complete OS sandbox or a claim
to recognize every destructive tool, alias, or `eval` payload.

Deletes of data that is not on this machine's file system are decided the same
way:

| Tool | Decided |
| --- | --- |
| `gh` | the delete commands of `repo` (also its `deploy-key` and `autolink`), `release`, `issue` (also its `artifact`), `label`, `gist`, `secret`, `variable`, `cache`, `run`, `codespace`, `project`, `event subscription`, `ssh-key` and `gpg-key`, and `gh api` with method `DELETE` |
| `aws` | `delete-*`, `batch-delete-*` and `terminate-*` operations of any service, `kms schedule-key-deletion`, `sqs purge-queue`, `s3 rm` and `s3 rb` |
| `docker`, `podman` | `compose down --volumes` (also `docker-compose` and `podman-compose`), `volume rm`, `volume prune` and `system prune --volumes` |
| `podman` | `rm --force`, as for `docker`, `system reset`, `machine rm`, `machine reset` and `kube down --force` |
| `aws s3 sync` | with `--delete` |
| `rclone` | `purge`, `delete`, `deletefile`, `rmdir`, `rmdirs`, `cleanup`, `dedupe`, `sync`, `bisync` |
| `s3cmd`, `mc`, `gsutil` | `rb`, `rm`, `del`; `s3cmd sync --delete-removed`, `mc mirror --remove`, `gsutil rsync -d` |
| `gcloud`, `az` | a `delete` command of any group, `gcloud storage rm`, `az ... delete-batch` and `purge` |
| `helm` | `uninstall`, `delete` |
| `heroku` | commands ending in `destroy`, `delete`, `reset`, `purge` or `flush` |
| `railway`, `fly`, `doctl`, `eksctl`, `pulumi` | their delete, destroy and remove commands, and `railway down` |
| `rimraf` | every call with a target |

An option the guard does not know never hides one of these: the reading of the
command line that deletes is chosen. A word computed at run time is decided
where it can hold the subcommand or an option, so `gh api $URL`,
`gh api "$@"`, `podman rm "$NAME"` and `docker compose down "$SERVICE"` are, and
`gh api "repos/$REPO/pulls"` and `docker compose -f "$FILE" up` are not. Nor is
`gh api "$URL"`: a quoted word that is the only argument has to be the endpoint.

Help and dry runs of these commands (`docker compose --dry-run`,
`aws ec2 ... --dry-run`, `aws ... --generate-cli-skeleton`) pass;
`aws s3 rm --dryrun` is decided. AWS operations that acknowledge a queue
message, remove tags or a log retention limit, or close a session pass.

Not decided: a GraphQL mutation sent with `gh api graphql`, an API call with
another method, `gh repo archive`, `aws s3 mv`, `rclone move`,
other AWS operations that lose data (`deregister-image`, `close-account`), the
anonymous volumes `docker rm -v` removes, `podman pod rm`,
`podman play kube --down --force` and `podman kube play --down --force`, the
programs `nerdctl` and `podman-remote`, a command started by a program the guard
does not know (`firejail`, `systemd-run`, `docker run`), and a variable that the
shell splits into further options.

### Whose database it is

When HELM sees that a call empties a database, it looks for the server the call
reaches. A database on this computer may be emptied: the call passes. One on
another computer is refused, and the refusal names the server and the place in
the code:

```text
"npm test" empties the database on db.shop.example
(src/testing/clean.js, line 5: TRUNCATE orders, customers)
```

When an example env file of the project names a database on this computer, the
refusal also gives the agent the command to run with it. That command is decided
like any other.

`DROP TABLE`, `TRUNCATE TABLE` and `DROP DATABASE` typed to `psql` or `mysql`, and
`dropdb`, pass when the command or the environment names this computer, as in
`psql -h localhost -c "DROP TABLE users"`. Without an address they are refused.
They are also refused when the same line starts something that can lead a port elsewhere,
such as `ssh -L` or `kubectl port-forward`. A search for the words
(`grep -rn "DROP TABLE" migrations/`) passes.

What is looked at:

| Call | What empties |
| --- | --- |
| Migration tools | `prisma migrate reset`, `prisma db push --force-reset` and `--accept-data-loss`, `drizzle-kit push --force` and `drop`, `artisan migrate:fresh`, `migrate:refresh`, `migrate:reset` and `db:wipe`, the `db:drop`, `db:reset`, `db:purge`, `db:truncate_all`, `db:schema:load`, `db:migrate:reset`, `db:setup` and `db:seed:replant` tasks of Rails, `manage.py flush` and `reset_db`, and the drop and reset commands of TypeORM, Sequelize, Knex, Alembic, dbmate, goose, migrate, sqlx, Diesel, Flyway, Liquibase, Ecto, Flask, MikroORM, Payload, Atlas and `dotnet ef`; `mysqladmin drop`, `pg_restore --clean`, `mongorestore --drop` |
| Clients | `TRUNCATE`, `DROP` and `DELETE` without a condition given to `psql`, `mysql`, `mongosh`, `clickhouse-client` and others, `dropDatabase()`, `FLUSHALL` and `FLUSHDB`; also through `docker exec` and `kubectl exec`. A condition that every row meets (`WHERE true`) is none |
| Database hosts | the same statements given to `wrangler d1 execute --remote`, `turso db shell`, `heroku pg:psql`, `supabase db query --linked`, `bq query` and `aws rds-data`, typed as an argument or in the file that `--file` names; `firebase firestore:delete` of whole collections and `firebase database:remove` |
| Commands that run elsewhere | any of these written out word by word after `heroku run`, `fly ssh console` or `kubectl exec` |
| Test runs | what the tests and the files of the project they load do: such SQL, and the calls of the usual libraries (`deleteMany()`, `drop_all()`, `sync({ force: true })`, `RefreshDatabase`, `DatabaseCleaner`) |
| Programs | the same in the text of the file that is run |

`npm test`, `npm run <name>` (also with `pnpm`, `yarn`, `bun` and `composer`) and
`make <target>` are followed to the commands in `package.json` and the
`Makefile`. Tests are read in JavaScript, TypeScript, Python, Ruby, PHP and Go.

The server is looked up in the command, in the
agent's environment, in the env files the command or the code names, for tests in
`.env.test.local` and `.env.test`, then in `.env.local`, `.env.development` and
`.env`, up to the root of the repository. After these come the settings of
Prisma, Drizzle, Knex, Sequelize, Rails, Alembic and Ecto. The first one that
holds the variable is used. HELM keeps and shows the name of the server, not the
address with its password.

On this computer are `localhost`, loopback addresses, sockets, names that end in
`.localhost`, `.test`, `.docker.internal` or `.orb.local`, and the services that a
compose file of the project names. Any other name without a dot can be a computer
in your network, so it counts as another one. `docker exec` is this computer,
`kubectl exec` is not. Deletes at a database host
(`supabase db reset --linked`, `heroku pg:reset`, `turso db destroy`, `pscale` and
`neon` deletes) are refused.

When no address is found, a command that says it empties a database is refused,
and a test run passes. An address that a call computes, such as
`DATABASE_URL=$(...)`, is refused. So is one that a secret store sets when the
call runs (`doppler run`, `infisical run`, `op run`, `railway run`), unless the
command behind it names a database on this computer. A test run behind
`doppler run` or `infisical run` is decided by the project's own env files, unless
the command asks for settings named `prd`, `prod`, `production` or `live`.
A port that was forwarded earlier is this computer to HELM, and so is
`host.docker.internal`, by which a container calls the computer that it runs on.
`npx prisma migrate reset --force` passes when the `.env` file names this
computer; HELM reads the name and does not look at what answers there. One call reads up to 400 files and 8 MiB of code
for this. Another build tool that starts the tests (`turbo`, `nx`, `just`) is not
followed.

### Script files

A script file that a command runs is looked at: one run by a shell
(`sh file.sh`, `./file.sh`, `source file.sh`), by `python`, `node`, `ruby`,
`perl`, `php`, `lua`, `deno`, `bun`, `tsx`, `Rscript`, `osascript`, `awk -f` or
`go run file.go`, and behind wrappers such as `uv run`, `poetry run`, `npx` and
`watch`.

A script passes without being judged on its text when it is known:

- It holds what it held in the commit that was checked out when the session made
  its first call. The hook keeps the repository and that commit in the data
  directory and does not change them later, so a script that is committed,
  amended or checked out during the session is not known by that. A repository
  that is cloned or made during the session is not known either.
- Or the owner approved its content for this repository. A refusal names the
  command: `helm-ai-kernel hook approve --in <repository> <sha256>:<path>`. It
  shows the file and its digest and asks for a yes in a terminal. The hook
  refuses a call that names this command, also one that types it into another
  terminal. The owner and the agent are the same user of the computer, so this is
  a guard and not a proof of who said yes. A changed file needs a new approval.

What a known script is given is still decided: arguments, variables and a working
directory that lead a delete to `/`, the home directory, the repository itself or
outside it refuse the call, as a command among the arguments does that would be
refused when typed. A file that a known script loads or runs is known itself or is
read.

Every other script is read:

- A shell script is refused when a command in it deletes (the rules above,
  recursive `rm`, `rm` of a pattern or of each file that a pattern or a
  directory listing gives, `git reset --hard`, a force push, `terraform
  destroy`), writes a protected file, sends an HTTP `DELETE` with `curl` or
  `wget`, or runs text nobody read: `curl ... | sh`, `eval "$(cat cmds.txt)"`.
  Scripts it runs are read too.
- Variables, arrays, positional arguments and functions are followed, so
  `run() { sudo "$@"; }` and `run rm -r data` is a delete, and so is a value that
  only one branch gives. An environment variable is taken as unset unless the
  command line sets it. A `cd` to a folder that is not there leaves the script
  where it was, as in the shell.
- A program in another language is refused when its text deletes a tree or
  empties one file by file, deletes through a client it knows, builds code at run
  time, or holds a delete command that it runs as a subprocess. The clients are
  the usual ones for HTTP, SQL, MongoDB and Redis, the AWS and Google Cloud
  libraries for Python and JavaScript, and Azure's for Python. A command is known
  by its words, written out in one string or one list. A script beside it that it
  starts, and the local files it imports, are read the same way. An imported file
  is read when its name ends as the files of the language do, such as `.py`, `.js`
  or `.ts`; when it is no readable text, the program is refused. A compiled addon
  and a data file are not read.
- A script that cannot be read is refused: it is not a regular text file, is
  larger than 1 MiB, or needs more than the limits below. On the command line, so
  is one that does not exist or that an earlier command on the same line can
  change (`git checkout x && sh build.sh`): run it on its own line.
- Inside a script the rule on earlier commands is narrower, since most scripts
  begin with one. A file is refused that the script itself fetched, wrote, copied
  over, checked out by name, unpacked, cloned, downloaded or gave to another
  program by name, and then runs. A
  script that runs `git pull` and then a file it does not name in it is read as
  that file is now. A file that is missing is passed over unless the script may
  create it, since such files are often elsewhere: in a container, on a server.

A removal of a directory the script or program made with `mktemp` or `mkdtemp`
is its own and passes, unless another value can reach the same name or something
was moved or linked into it. A program in a folder of the system (`/usr`, `/bin`
and the like, or a link in `/opt` or `/usr/local`) and a compiled program are
judged by their name. A tool the project brings along is read like its other
scripts, also when it is started through a link in `node_modules/.bin` or
`vendor/bin`. A shell startup file in the home directory, and the nvm and SDKMAN
loaders in the places where these tools install them, are sourced without being
read; the hook refuses a call that writes them.

One call may run 64 scripts of 4 MiB in all, and the local files its programs
load may hold about 12 MiB. The work of reading them is counted, and a call past
the limit is refused. So is shell text, typed or in a file, with more than
20,000 brackets, joined commands and shell keywords, or 200,000 operators.

An interpreter that is given a folder is judged by the file it starts there
(`__main__.py`, `index.js` or the `main` of `package.json`), and `run-parts` by
the scripts of its folder. `make` (also `make -C <folder>`), `npm run` (also
`npm --prefix <folder> run`) and `go run` with a folder or package are decided as
the commands they are: the Makefile and the package script are read only for
[what empties a database](#whose-database-it-is), and the Go package is not.
`node --test` without a file is decided like `npm test`.

A script is also refused for a delete it would not reach: in a function nobody
calls, after `exit`, or in a branch the arguments rule out.

A script and the files it loads are judged as they are when the call is decided.
A refusal names the line and what passes instead, such as a folder the script
makes with `mktemp -d`.

This is a search for deletes that a script shows, not an analysis of what a
program does. For what must not be lost, let HELM hold the credential.

### PowerShell

A call of Claude Code's `PowerShell` tool is read when it consists of programs
and well-known cmdlets, with arguments that are written out, in pipelines, after
each other or joined with `&&` and `||`. It is then decided as the POSIX command
that does the same: `Remove-Item -Recurse` as `rm -r`, `Get-Content` as `cat`,
`Set-Content` as a write, `Invoke-WebRequest` as a network call. Short names such
as `rm` and `ls` are cmdlets on Windows and programs elsewhere. Environment
variables and a `Where-Object` that compares properties are read too. Anything
else (variables the text sets, script blocks, method calls, types, computed
commands, other cmdlets, `cmd`, script files, a change through another drive than
the file system's) is an opaque shell operation.

### The agent's own instructions

A write to a file that a coding agent takes its instructions or its memory from
leaves a receipt with the action `agent_instructions_write`: `CLAUDE.md`,
`CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, `GEMINI.md`, `MEMORY.md`,
`.cursorrules`, `copilot-instructions.md` and the rules and memory folders of
Claude Code, Codex, Hermes and Cursor. It is decided as a draft: a profile that
names the folders an agent may draft in decides these files by the same folders.

What a client runs or follows from its next start on is a sensitive write, as its
settings are: hooks, skills, agents, commands, plugins, prompts and output styles
in `.claude/`, `.codex/`, `.agents/` and `.hermes/`, `.cursor/hooks.json`,
`.cursor/mcp.json`, `.gemini/settings.json`, and `tasks.json`, `settings.json`
and `mcp.json` in `.vscode/`. The hook decides a command that empties, moves away,
locks or removes such settings, or the folder that holds them, as one that writes
them.

### Credentials and tools that are not a shell

A credential path (`.env`, a private key, `.ssh/`, cloud and registry
credential files) given to any command is a secret read, whatever the command:
an encoder, a pager, an editor, an archiver, an interpreter given the path, or
an input redirect. Commands that only list, test, create, remove or
re-permission a file are the exception.

A public key (a name ending in `.pub`) and an example env file
(`.env.example`, `.env.sample`, `.env.template`) are not credentials: reading
one is a plain read, through a shell and through a read tool alike.

Tools that are not a shell are classified too. `Read`, `Grep` and the other
read tools are a secret read when given a credential path, or a search glob
that selects credential files (`.env`, `**/*.pem`), and pass otherwise. A
search glob in the grammar above is decided on what it can name; one outside
it (`.en[v]`, `.en\v`) is a secret read when a walk of the search root finds
a credential file or cannot finish, and the reason says so. A credential
file inside a directory (`.docker/config.json`, `.ssh/config`, `.kube/config`,
`.aws/credentials`, `.config/gcloud/`) is selected only by a glob that names
the directory or whose `**` can stand for it: `**/*.json`, `**/config`,
`*/credentials` and `.docker/*.json` are secret reads, while `*.json`, `*.db`,
`*config` and `credentials` are not, although ripgrep matches them at any
depth. A glob whose last segment matches ordinary file names (`*`, `*.*`)
selects files in general and is a secret read only when its text names a
credential path: `.ssh/*` is one, and `.docker/*`, `.kube/*` and `.aws/*` are
not, although ripgrep selects the credential file in that directory with
each of them. `Grep`'s
`pattern`, and Hermes `search_files` `pattern` unless `target` is `files`, is
a regular expression for a content search and is not read as a glob. Through
a shell, a credential path is read with a backslash taken as quoting the next
character, so `rg -g '.en\v'` and `grep --include='.en\v'` are secret reads.
A shell word whose wildcard or bracket would expand to a credential file
(`cat .en?`, `cat .e*`, `cat .en[v]`) is decided on its text, not on what it
expands to: under the built-in profile it is not a secret read.
`WebFetch`, Hermes `browser_navigate` and the other fetch tools are network
egress to the host of their URL; a search tool, which names no URL, has an
undetermined destination. Hermes `vision_analyze` is a read when its
`image_url` is a local file and network egress otherwise. Hermes
`execute_code` runs a program the hook cannot read as a command line, so it is
a shell operation that needs `shell.operate`, like a shell tool call whose
`command` is missing or is not a string. Claude Code `ReadMcpResourceTool` and
`ListMcpResourcesTool` are MCP calls to the server they name, except the HELM
server setup installs. A tool the hook has no class for is decided as a tool
call with its input digest in the receipt and needs the `mcp.mutate`
permission; under the default profile it is denied. The built-in default
profile is unchanged: it allows observe- and draft-class actions and denies
every operate-class one.

The hook decides on the first JSON value on standard input. It does not wait
for the end of the input, so a client that leaves standard input open still
gets its answer, and what follows the first value is not read. It reads at
most 4 MiB. A larger payload is not classified: it is denied with
`TOOL_INPUT_TOO_LARGE` and a receipt of effect type
`WORKSTATION_MCP_TOOL_CALL`, the type of a call into a tool the hook cannot
see into, that carries `tool_input_limit_bytes`. In place of the digest of
the canonical tool input it binds the bytes the hook read:
`tool_input_binding: payload-prefix-sha256`, `tool_input_sha256` (their
SHA-256) and `tool_input_bytes_read`. Its `tool_id` names the tool when the
payload names it (`tool_name`, or `toolName`) before the input that does not
fit, as the clients do, and is `unknown` otherwise.

Every effect of one call is decided before any receipt is written. When one is
denied, only the denials are written, so no `ALLOW` receipt stands for a call
that did not run. Every receipt of a call carries, in its signed bytes,
`call_id` (shared by the receipts of that call), `call_receipts` (how many
receipts the call wrote), `call_verdict` (the outcome of the whole call) and
`tool_input_binding: jcs-sha256` with `tool_input_sha256`, the digest of the
canonical tool input. If a receipt cannot be written the call is denied and
the `ALLOW` receipts already written for it are removed; one that cannot be
removed still shows, through `call_receipts`, that its set is incomplete. A
denial already written stays: it records a refusal that did happen.

Shell syntax whose meaning is only known after expansion also routes to a
decision rather than passing unclassified: ANSI-C or locale quoting (`$'...'`,
`$"..."`), brace expansion, a command or process substitution that runs
anything beyond a small read-only allowlist (`cat` of a heredoc or here-string,
`date`, `git rev-parse`, `git log`, `pwd`, `basename`, `dirname`, `printf`,
`echo`, all with literal words), a glob or variable in command position, a
globbed write target, and a relative write after a `cd` whose target cannot be
resolved. An allowlisted substitution is opaque text: it still fails closed as
a command name, an `eval`, `sh -c` or `source` payload, a redirect target, or a
destructive operand. Under the default profile these
commands are denied; a policy profile that grants the matching permission
allows them with a signed receipt. Sensitive write targets are compared after
path normalization (separators, case, `.`, `..` and repeated slashes, the
working directory, and `cd` inside the command), and the Write, Edit,
MultiEdit and NotebookEdit tools use the same rules as shell writes.

### Coverage label: observed-only

Local coding-agent hooks (`setup claude-code`, `codex`, `hermes`, `deepseek`)
are an **observed-only** integration, not an enforced boundary. The hook sees
only the tool calls the client chooses to send it and classifies command text,
which cannot be made sound against every shell construct. It records what the
agent attempted, signs a record of every call it is asked about, and denies the
cases it recognizes, including anything it cannot evaluate statically. Treat it
as defense in depth. Enforcement for these clients comes from HELM holding the
credential or the egress path, for example through HELM-served MCP tools, not
from the hook. This also holds for [a person's rules](#a-persons-rules).

A hook that crashes, times out or cannot start decides nothing.
[Claude Code](../INTEGRATIONS/claude-code.md#when-the-hook-itself-fails) and
[Codex](../INTEGRATIONS/codex.md#when-the-hook-itself-fails) then block the
action, because setup asks for it. On macOS and Linux a program that is missing,
crashes or ends quietly blocks in every version of both; a timeout blocks in
Claude Code 2.1.295 and later and in Codex 0.173.0 and later. In Codex 0.174.0 on
macOS the action was blocked when the program was missing, crashed, silent, an
empty file or frozen. On Windows, Codex is not covered.

Setup checks MCP family coverage, not just a sample tool name. The shipped
matchers, unrestricted wildcard matchers and simple unrestricted MCP-prefix
branches establish coverage. More complex custom family coverage is unverified
and leaves status degraded; shared entries receive a warning and are preserved.
An additional HELM entry with complete coverage satisfies the check.

## Operator workflow

The local operator read model answers the M4 questions from receipts:

```bash
helm-ai-kernel workstation list --input fixtures/workstation/reference/receipts
helm-ai-kernel workstation denied --input fixtures/workstation/reference/receipts
helm-ai-kernel workstation memory --input fixtures/workstation/reference/receipts
helm-ai-kernel workstation loops --input fixtures/workstation/reference/receipts
```

This renders run list, receipt detail references, denied action timeline, memory review queue, and recurring loop registry from receipts only.

These commands check each input receipt before using it. The signature is checked against the key the receipt names, and the signer against the local workstation public key or the one passed with `--trusted-public-key-file` (`--data-dir` selects the local key). Each run row carries a `signature_status`:

| Status | Meaning |
| --- | --- |
| `signed_by_trusted_key` | The signature matches and the signer is the trusted key. |
| `signed_by_untrusted_key` | The signature matches a key other than the trusted one. |
| `signed_by_retired_key` | The signature matches the retired built-in key, which anyone can reproduce. |
| `signer_not_checked` | The signature matches; no trusted key was available to compare the signer with. |
| `invalid_signature` | The content does not match the signature. |
| `unsigned` | There is no signature. |

A row is listed for every input. The denied timeline, memory queue and loop registry are built only from receipts whose signature matches their content; an `unsigned` or `invalid_signature` input is named in the output and left out of them. Each item in them carries the `signature_status` of the receipt it came from. A receipt signed by any key other than the trusted one shows what its signer claims, not what this workstation decided. An input file that repeats a receipt already read (the same receipt hash) is counted once and named under `duplicate_inputs`.

With `--json`, `operator` prints the whole view and `list`, `denied`, `memory` and `loops` print one section in the same envelope: an object with the section's items under the key the whole view uses (`runs`, `denied_timeline`, `memory_review_queue`, `recurring_loops`) and `verification`, which holds `trust_anchor`, `signature_statuses`, `not_counted` and `duplicate_inputs`. No JSON schema is published for this output.

Enterprise Console exposes the same read model as workspace-scoped API routes after a receipt or decision receipt is imported:

- `POST /api/v1/workspaces/{id}/workstation/receipts/import`
- `GET /api/v1/workspaces/{id}/workstation/runs`
- `GET /api/v1/workspaces/{id}/workstation/runs/{run_id}`
- `GET /api/v1/workspaces/{id}/workstation/denied`
- `GET /api/v1/workspaces/{id}/workstation/memory`
- `GET /api/v1/workspaces/{id}/workstation/loops`

The run detail route returns sanitized receipt fields and operator queues, not raw chat transcript bodies.

## Agent Scope Audit

Use `audit scope` when a B2B reviewer needs one report across high-impact agent boundaries instead of separate operator queues:

```bash
helm-ai-kernel audit scope \
  --input fixtures/workstation/reference/receipts \
  --out /tmp/helm-scope-audit \
  --evidence-pack
```

The command accepts `AgentRunReceipt` and `WorkstationPolicyDecisionReceipt` JSON files or directories. It writes `scope-audit.json`, `scope-audit.md`, `evidence-refs.json`, and, when `--evidence-pack` is set, `scope-audit-evidencepack/`. Add `--json` to print the canonical report JSON to stdout. The `--out` directory must be new or empty, as `workstation evidence` requires of its output directory: a used one is refused before anything is written. Every file is created new through the opened directory, so a file or directory linked to one elsewhere is not written through.

The report groups events into `mcp`, `filesystem`, `network`, `memory`, `secret`, `deploy`, `payment`, `loop`, and `shell`. It counts allowed, denied, tainted, and unknown actions; lists out-of-scope attempts; records missing controls; summarizes memory TTL/sensitivity/review state; and preserves source receipt hashes and signature presence. Secret, deploy, and payment details are metadata conventions in v1 (`secret_ref`, `lease_ref`, `redaction_ref`, `environment`, `artifact_digest`, `approval_ref`, `rollback_ref`, `verification_ref`, `amount`, `currency`, `counterparty_ref`, `spend_cap_ref`, `idempotency_key`, `ledger_ref`) so existing receipt compatibility is preserved.

`audit scope` checks signatures the same way as the operator commands and takes the same `--data-dir` and `--trusted-public-key-file` flags. An input that is unsigned or does not match its signature is left out of every count and named in `limitations`; the report also states there which key signer trust was checked against, or that it was not checked. When a trusted key is available, a receipt signed by any other key, the retired built-in key included, is counted apart in `summary.untrusted_signer_receipts` and `summary.untrusted_signer_actions` and in no other count. Without a trusted key every receipt whose signature holds is counted, as `limitations` says. A repeated receipt is counted once. With no input left the command fails instead of writing an empty report.

`audit scope` is an audit and evidence export over HELM-owned receipts, wrapper decisions, and imported artifacts. It does not imply OS-wide control, full browser control, hosted Console enforcement, or control of proprietary hosted agents unless the relevant action passed through HELM receipts, wrappers, or adapters.

## Conformance and proof

The fixture-grading `workstation certify` command was removed in HELM-756:
it certified adapters from checked-in fixtures, not from a running adapter.
Export evidence with `helm-ai-kernel workstation evidence` and verify it with
`helm-ai-kernel verify`. `workstation evidence` accepts a `receipt_id` made of
letters, digits, `_` and `-` only, and writes every file through the pack
directory, so a receipt cannot place a file outside it. The output directory
must be new or empty: one that holds files is refused with a non-zero exit, so
no file left from an earlier export sits in the pack unlisted and no link in
it is written through. Every pack file is created new, and two names that a
case-insensitive filesystem would store as one file are refused.

Reference receipts live under `fixtures/workstation/reference/receipts/`. A sample EvidencePack lives under `fixtures/workstation/sample-evidencepack/`.

## Boundaries

This feature is not full desktop enforcement. Public copy should say “manifest-first,” “selected-effect enforcement bridge,” and “receipted wrapper/hook path.” For proprietary hosted agents, HELM governs only artifacts and effects that pass through the adapter or wrapper.

Related market context:

- OpenAI describes Codex local, mobile, and remote environment workflows where files, credentials, permissions, and setup stay on the operating machine: <https://openai.com/index/work-with-codex-from-anywhere/>
- OpenAI describes the Codex App Server event model as JSON-RPC over stdio for client-facing agent events and approvals: <https://openai.com/index/unlocking-the-codex-harness/>
- OpenAI describes managed network policy, rules, and OTel audit logs for Codex safety posture: <https://openai.com/index/running-codex-safely/>
