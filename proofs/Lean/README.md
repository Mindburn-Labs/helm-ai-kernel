# HELM AI Kernel Lean proofs

Lean checks two kernel models. `EffectPermitSoundness.lean` proves that a P0
ceiling denial takes precedence over any P1 policy bundle. `LeastDisclosure.lean`
proves which answer the public threshold task requires and what its recipient
can distinguish. The TLA+ pipeline model is in `proofs/GuardianPipeline.tla`.

## Local validation

Requires the Lean 4 toolchain (`elan` + `lake`). Install elan:

```
curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh
```

Then build the proof:

```
cd proofs/Lean
lake build
```

The default build checks all three models with the toolchain pinned in
`lean-toolchain`. From the repository root, `scripts/ci/lean_proof_gate.sh` also
checks that a proof containing an unfinished theorem fails the build.

## Least disclosure for a public threshold

A public mandate fixes a threshold and asks whether the signed sum of units
reaches it. For each value of that predicate and each parity of the sum, the
finite catalog permits observing a constant, parity alone, the predicate
alone, or the pair. An observation `a` factors through `b` when two
inputs with the same `b` always give the same `a`. On this finite domain a
recipient of `b` can then recover `a` by table lookup.

`threshold_least` and `unique_least` show that the predicate is the unique
least sufficient observation among those four. A constant or parity alone
cannot distinguish all true answers from false ones. The pair distinguishes
even and odd sums that share the same answer. `threshold_and_parity_strict`
checks this strict distinction. For every integer threshold and sum,
`recover_answer` shows that the recipient can recover the predicate from the
sentence and `two_run` shows that equal answers yield equal sentences.

The gateway catalog applies the information ordering of Landauer and Redmond
and the two-run declassification criterion of Sabelfeld and Myers.
[A lattice of information](https://doi.org/10.1109/CSFW.1993.246638).
[A Model for Delimited Information Release](https://www.cs.cornell.edu/andru/papers/isss03.pdf).

The Go tests in `core/pkg/gateway/disclosure` check selection, the hash-bound
TSV parser and the two exact sentences. Each accepted threshold admits all
four predicate/parity combinations in the parser's domain. The proof covers
the published sentence for one authorized evaluation. Transport timing,
whether an effect occurs, disclosure through the mandate itself and the
composition of multiple independently authorized thresholds require separate
analysis. Lean does not verify the Go implementation, ledger or adapter.

`ScheduledDisclosure.lean` lifts the two-run result to an entire list of
publicly scheduled deliveries, errors and silent slots. Recipient, title,
logical time bin and event order remain identical at equal authorized answers.
A second theorem exhibits distinguishable traces when private code chooses
between delivery and silence. Both the schedule and provider response pattern
are shared inputs in this proof. Actual network timing is unmeasured.

## Ceiling precedence

Given the abstract model in `EffectPermitSoundness.lean`:

* `Verdict := allow | deny | escalate`
* `Ceiling := Request → Bool`
* `Bundle := Request → Verdict`
* `Decide c b r := if c r then b r else .deny`

The four theorems are:

| Theorem                          | Statement                                                                       |
|----------------------------------|---------------------------------------------------------------------------------|
| `ceiling_precedence`             | `Decide c b r = .allow → c r = true`                                            |
| `ceiling_deny_blocks_allow`      | `c r = false → Decide c b r ≠ .allow` (contrapositive of the above)             |
| `decide_passthrough_on_allow`    | `c r = true → b r = .allow → Decide c b r = .allow` (system is not a no-op)     |
| `decide_deny_on_ceiling_deny`    | `c r = false → Decide c b r = .deny`                                            |

The contrapositive form (`ceiling_deny_blocks_allow`) is the form the
prose claims in marketing material and procurement Q&A reference.

## Scope and limitations

This proof is intentionally minimal. It establishes the **abstract**
contract: the function-level composition of ceiling and bundle layers.
It does **not** verify the following:

1. **Go-level fidelity.** The Lean `Decide` is a Lean function; the
   running kernel is in Go. The Lean proof guarantees the contract holds
   when faithfully implemented; it does not detect implementation drift.
2. **The internal structure of `Request`.** The proof treats `Request`
   as opaque. A bug that mutates the request between the ceiling check
   and the bundle evaluation would not be caught here; the
   conformance suite under `tests/conformance/` covers that surface.
3. **Bundle authenticity.** Signature verification, TUF trust roots,
   and Sigstore anchoring (Workstream E + G) are out of scope. The
   theorem assumes the bundle is whatever bytes the kernel chose to
   load; integrity of that loading path is verified elsewhere.
4. **Concurrency / re-entrancy.** `Decide` is modeled as a pure
   function. The Go implementation's concurrent access patterns and
   ordering guarantees are not modeled here or in the TLA+ spec.
   `GuardianPipeline.tla` (model-checked by the `tla` workflow) is an
   abstract six-gate safety model; its only tie to the Go code is the
   gate-name mapping test `core/pkg/guardian/spec_roster_test.go`.
5. **The full P0 / P1 / P2 layering.** The model collapses to two
   layers (ceiling + bundle). P2 (per-request override / break-glass)
   is not modeled; that layer is required by construction to be
   either monotonic (cannot upgrade a `.deny` to `.allow`) or
   explicitly logged as a break-glass action — both are surface
   contracts, not part of the safety theorem.
6. **Obligations and advice.** The verdict carries no obligations
   here. Obligation-handling soundness (e.g. the kernel must apply
   every obligation a permitted decision carries) is a separate axis
   not yet modeled.

## Adding theorems

1. Add the theorem to `proofs/EffectPermitSoundness.lean` (or a new
   sibling file under `proofs/`, with a `roots` entry in
   `lakefile.lean`).
2. `lake build` must remain green.
3. Document the theorem and its scope in this file.
4. Update the Conformance Profile v1.1 axis in
   `tests/conformance/profile-v1/checklist.yaml` if the new theorem
   shifts the implementer-must-prove bar.

## External review

No merge gate requires an external review of this proof. The `lean` workflow
builds it on changes under `proofs/`, and that workflow is not part of the
required `ci / gate`. Before publishing the v1.1 profile axis
"formal soundness", an independent reviewer with Lean 4 experience
should re-derive the proof from the model definitions on a clean
checkout. The proof's brevity (under 50 lines of tactic prose) is
deliberate — it is meant to be re-read end-to-end in one sitting.
