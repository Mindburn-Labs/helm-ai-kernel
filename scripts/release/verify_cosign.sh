#!/usr/bin/env bash
# quantum_posture: verifies existing classical Sigstore/Cosign evidence only;
# it does not create or claim post-quantum cryptographic assurance.
# Verify cosign-keyless signatures on every helm-ai-kernel release artifact in a
# given directory tree. Used as a smoke check post-release and as the
# canonical verification recipe documented in docs/VERIFICATION.md.
#
# Usage: verify_cosign.sh [dir]   # default: ./dist
# Set KERNEL_RELEASE_TAG=vX.Y.Z to require the exact release identity
# `release.yml@refs/tags/vX.Y.Z`. Otherwise the default identity accepts only
# release.yml on a v* tag ref: no branch, no other workflow, no other
# repository. Releases from v0.8.3 to v0.13.1 also carry a Console bundle
# signed by another repository, which this script refuses: verify them with the
# script from their own tag.
#
# The run fails when it verifies zero bundles or finds a bundle without its
# artifact: a zero-bundle run is not signature evidence.
#
# Caller: Makefile target `verify-cosign`. Documented in docs/VERIFICATION.md.
set -euo pipefail

DIR="${1:-dist}"
RELEASE_WORKFLOW_IDENTITY="https://github.com/Mindburn-Labs/helm-ai-kernel/.github/workflows/release.yml"
RELEASE_TAG_REGEX='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
DEFAULT_IDENTITY_REGEX='^https://github\.com/Mindburn-Labs/helm-ai-kernel/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
IDENTITY_REGEX="${COSIGN_IDENTITY_REGEX:-$DEFAULT_IDENTITY_REGEX}"
ISSUER="${COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"
KERNEL_RELEASE_IDENTITY=""
REQUESTED_RELEASE_TAG="${KERNEL_RELEASE_TAG:-}"

if ! printf '%s' "$IDENTITY_REGEX" | grep -Eq '^\^https://github\\?\.com/Mindburn-Labs/helm-ai-kernel/\\?\.github/workflows/[A-Za-z0-9_.-]+\\?\.ya?ml@refs/'; then
    echo "::error::COSIGN_IDENTITY_REGEX must be anchored to a helm-ai-kernel GitHub Actions workflow identity and refs"
    exit 1
fi

if ! command -v cosign >/dev/null 2>&1; then
    echo "::error::cosign not installed; install via https://github.com/sigstore/cosign/releases"
    exit 1
fi

if [ ! -d "$DIR" ]; then
    echo "::error::artifact directory not found: $DIR"
    exit 1
fi

if [ -n "$REQUESTED_RELEASE_TAG" ]; then
    if ! printf '%s' "$REQUESTED_RELEASE_TAG" | grep -Eq "$RELEASE_TAG_REGEX"; then
        echo "::error::KERNEL_RELEASE_TAG must be a v<major>.<minor>.<patch>[-<prerelease>] release tag, got '$REQUESTED_RELEASE_TAG'"
        exit 1
    fi
    KERNEL_RELEASE_IDENTITY="${RELEASE_WORKFLOW_IDENTITY}@refs/tags/${REQUESTED_RELEASE_TAG}"
fi

ok=0
fail=0
while IFS= read -r bundle; do
    artifact="${bundle%.cosign.bundle}"
    if [ -n "$KERNEL_RELEASE_IDENTITY" ]; then
        identity_args=(--certificate-identity "$KERNEL_RELEASE_IDENTITY")
    else
        identity_args=(--certificate-identity-regexp "$IDENTITY_REGEX")
    fi
    if [ ! -f "$artifact" ]; then
        echo "::error::no artifact next to bundle $bundle"
        fail=$((fail + 1))
        continue
    fi
    echo "verifying $artifact"
    if cosign verify-blob --bundle "$bundle" "${identity_args[@]}" \
        --certificate-oidc-issuer "$ISSUER" "$artifact" >/dev/null 2>&1; then
        echo "  ok"
        ok=$((ok + 1))
    else
        echo "  FAIL"
        fail=$((fail + 1))
    fi
done < <(find "$DIR" -name "*.cosign.bundle" -type f)

echo "verified=$ok failed=$fail"
if [ "$ok" -eq 0 ] && [ "$fail" -eq 0 ]; then
    echo "::error::no *.cosign.bundle files under $DIR; a zero-bundle run is not signature evidence"
    exit 1
fi
exit $((fail > 0 ? 1 : 0))
