# Release Process

<!-- quantum_posture: release process docs mention existing Cosign verification only; this page adds no post-quantum cryptographic control. -->

The retained release process is PR-first and tag-driven. `main` is protected;
prepare releases on a branch, merge only after gates pass, and tag the merged
commit.

## Execution Authority Boundary

For a code merge, follow the current `GOVERNANCE.md` contract: green required
deterministic checks on the pull request's current merge commit, with all
review threads resolved. The live `main protection` ruleset (`16024605`) is
the enforcement source; consult it rather than this release process for its
current configuration.

The distinct-provider exact-head machine interlock remains an R&D track and is
not current merge authority. A release is cut by pushing its `v<version>` tag;
the Release workflow then publishes without a manual approval step.

## Source target

`VERSION` identifies the source release target. It is not evidence that a tag,
GitHub Release, registry package, deployment, or public claim exists. Use
`version-status.json` and `make version-drift-published` only after the
release workflow has produced those external receipts.

## Prepare a release

1. Update `VERSION`, CLI fallback version, OpenAPI `info.version`, SDK
   manifests, generated SDK comments, chart metadata, release docs, and exact
   OpenVEX with the maintained release tooling:

```bash
make prepare-version PREPARE_VERSION=<version>
make vex
```

2. Update `CHANGELOG.md` with the user-visible delta and required client
   migration notes.
3. Run the maintained merge and release validation targets:

```bash
make quality-merge
make quality-release
make release-readiness
make release-assets
```

4. Confirm `dist/release-assets/` contains CLI binaries, the five standalone
   `receipt_verify-*` verifier binaries, `SHA256SUMS.txt`,
   `sbom.json`, `v<version>.openvex.json`, `release-attestation.json`,
   `evidence-pack.tar`, `evidence-storage-receipt.json`, `evidence-verifier-trust.json`,
   `release.high_risk.v3.toml`,
   `sample-policy-material.tar`, `helm-ai-kernel.mcpb`, and `helm-ai-kernel.rb`.
5. From the staged assets directory, confirm offline verification with the release profile:

```bash
helm-ai-kernel verify --profile customer --config evidence-verifier-trust.json \
  --storage-receipt evidence-storage-receipt.json evidence-pack.tar
```

## Publish

1. Merge the release-prep PR to `main`.
2. Create the annotated `v<version>` tag only after the release commit is on
   `main`.
3. Push the tag and monitor the Release workflow until GitHub Release, GHCR
   images, Cosign bundles, provenance, benchmark pinning, Go SDK subdirectory
   tag publication, Homebrew formula generation, and downstream fanout finish.
4. Download the published assets into a clean directory and rerun checksum,
   Cosign, SBOM, attestation, Homebrew formula, and offline EvidencePack
   verification.
5. Run or confirm:

```bash
make version-drift-published
```

6. Commit the post-publish docs update that changes “current public release”
   references to `v<version>` with the actual GitHub publish timestamp.

Package publication for npm, PyPI, crates.io, and Maven-compatible consumers
requires registry credentials. If required registry credentials are absent, the
tag workflow must fail rather than documenting a partial release as complete.
