# Release Evidence

<!-- quantum_posture: this page documents release signature assets but does not implement cryptographic controls. -->

The `release/` directory stores retained release evidence inputs and policy
files. It is not a complete copy of any GitHub release.

## Files

| Path | Purpose |
| --- | --- |
| `vex.openvex.json` | Baseline OpenVEX document kept in-tree for policy review. |
| `vex/policies.yaml` | Maintainer policy file consumed by `scripts/release/generate_vex.sh`. |
| `version-surfaces.yaml` | Version-surface contract consumed by `make prepare-version` and `check_version_drift.py`; every in-tree version claim (SDK manifests, docs, `mcp-bundle.json`) must be listed here. |

## Current Release Target

The current source release target is `v0.13.1`. Its expected visible release
assets are platform binaries for Darwin, Linux, and Windows,
`helm-ai-kernel.mcpb`, `helm-ai-kernel.rb`, `SHA256SUMS.txt`, `sbom.json`,
`v0.13.1.openvex.json`, `release-attestation.json`, `evidence-pack.tar`,
`release.high_risk.v3.toml`, `sample-policy-material.tar`,
`multiple.intoto.jsonl`, and matching
`*.cosign.bundle` files for every primary asset.

From the first release after `v0.11.3`, each release also carries the
standalone `receipt_verify-*` offline verifier for the same five platforms,
each with its `.cosign.bundle`. `v0.11.3` and earlier releases do not.

There is no public GitHub Release object for `v0.4.1`; the actual public
baseline for the `v0.5.0` delta is `v0.4.0`.

## v0.13.1 Asset Contract

`make release-assets` stages the `v0.13.1` asset set under
`dist/release-assets/`, and the release workflow must attach that set to the
GitHub release before publication is claimed:

- five CLI binaries
- `SHA256SUMS.txt`
- `sbom.json`
- `v0.13.1.openvex.json`
- `release-attestation.json`
- `evidence-pack.tar`
- `evidence-storage-receipt.json` and `evidence-verifier-trust.json`
- `release.high_risk.v3.toml`
- `sample-policy-material.tar`
- `helm-ai-kernel.mcpb`
- `helm-ai-kernel.rb`
- `multiple.intoto.jsonl`

The sample policy material archive contains `release.high_risk.v3.toml` and
`reference_packs/eu_ai_act_high_risk.v2.json`. The GitHub release workflow
attaches `*.cosign.bundle` files generated for each primary asset. The v2 JSON
is a compliance mapping, not executable policy: it contains no supported
top-level runtime actions, so the sample TOML compiles with zero allow-rules
and remains fail-closed until an explicit supported runtime policy is supplied.

Homebrew remains headless: it downloads only the Kernel binary, and its test
runs the coding-agent hook against a destructive command. Browser UI assets are
not Kernel release assets. Where a release declares the loopback Console
local-sidecar, it is a verified standalone native closure—not a Homebrew
resource or a hosted UI.

For a Console-enabled release, the signed aggregate manifest is source-pinned and its
SHA-256 is compiled into every standalone Kernel binary before release staging.
Each `helm-ai-kernel-<os>-<arch>-console.tar.gz` asset contains that binary
alongside the exact `console/` layout: both manifest bundles, all raw native
target assets, and the matching extracted closure. The local launcher must
match the compiled manifest digest and recheck the archive, checksum, inventory,
provenance, source, and target relations before it issues a session or executes
the bundled Node runtime. No host Cosign installation or network call is
required at runtime.

The source tuple and producer workflow ref are immutable. The Console producer
signature must name the pinned `refs/tags/...` ref, resolving to that exact
source commit; a `main` identity is rejected. A separate Kernel bundle binds that exact manifest to the
public Kernel tag, is generated once before staging, and remains in the
standalone layout, checksum set, and GitHub release. Verification derives that
exact tag from the Console manifest: `make verify-cosign COSIGN_ARTIFACT_DIR=./downloaded-release`.

## Validation

```bash
make quality-merge
make quality-release
make release-readiness
make release-assets
make verify-cosign COSIGN_ARTIFACT_DIR=./downloaded-release
make docs-coverage docs-truth
make version-drift-published
```

For tag-triggered release jobs, `make release-assets` uses the tag version,
requires the matching `release/vex/v<version>.openvex.json`, verifies the
staged `evidence-pack.tar`, and fails before checksum publication if any
indexed EvidencePack file is missing.

Cosign verification requires matching `*.cosign.bundle` files in the release
directory. OpenVEX consumption requires an OpenVEX file attached to that
release.

## Historical Release Qualification

The v0.8.5 Wayfinder [answer key](https://github.com/Mindburn-Labs/helm-ai-kernel/blob/45a27e0e170f77596cf2f0a3b38bb76d40118767/.wayfinder/helm-649-wayfinder-map-helm-ai-kernel-v085-publi-199bc201/answer-key.md) sets out 40 acceptance checks. Its [source manifest](https://github.com/Mindburn-Labs/helm-ai-kernel/blob/45a27e0e170f77596cf2f0a3b38bb76d40118767/.wayfinder/helm-649-wayfinder-map-helm-ai-kernel-v085-publi-199bc201/source-manifest.md) records the inputs and independent review of the checklist. The [complete packet](https://github.com/Mindburn-Labs/helm-ai-kernel/tree/45a27e0e170f77596cf2f0a3b38bb76d40118767/.wayfinder/helm-649-wayfinder-map-helm-ai-kernel-v085-publi-199bc201) also preserves the decision map, RLM handoff and traceability. Use the exact release tag and its receipts for publication, deployment and runtime results.
