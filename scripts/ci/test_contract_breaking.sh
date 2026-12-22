#!/usr/bin/env bash
# Hermetic regression coverage for HELM-151 contract-breaking gate behavior.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/ci/git_fixture.sh
source "$root/scripts/ci/git_fixture.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() {
  printf 'contract-breaking self-test failed: %s\n' "$*" >&2
  exit 1
}

assert_status() {
  [ "$actual_status" -eq "$1" ] || fail "expected exit $1, got $actual_status for $case_name"
}

assert_contains() {
  grep -Fq "$1" "$case_output" || fail "expected $case_name output to contain: $1"
}

assert_not_contains() {
  if grep -Fq "$1" "$case_output"; then
    fail "expected $case_name output not to contain: $1"
  fi
}

assert_oasdiff_invocations() {
  actual_invocations="$(wc -l < "$oasdiff_log" | tr -d '[:space:]')"
  [ "$actual_invocations" = "$1" ] || fail "expected $1 oasdiff invocation(s), got $actual_invocations for $case_name"
}

assert_buf_invocations() {
  actual_invocations="$(wc -l < "$buf_log" | tr -d '[:space:]')"
  [ "$actual_invocations" = "$1" ] || fail "expected $1 buf invocation(s), got $actual_invocations for $case_name"
}

assert_buf_log_contains() {
  grep -Fq "$1" "$buf_log" || fail "expected $case_name buf invocation to contain: $1"
}

write_openapi() {
  mkdir -p "$(dirname "$1")"
  printf '%s\n' \
    'openapi: 3.0.3' \
    'info:' \
    '  title: contract gate fixture' \
    "  version: ${2:-1.0.0}" \
    'paths: {}' > "$1"
}

origin="$work/origin.git"
seed="$work/seed"
feature="$work/feature"
fake_bin="$work/fake-bin"
oasdiff_log="$work/oasdiff.log"
buf_log="$work/buf.log"

git init --bare "$origin" >/dev/null
git clone "$origin" "$seed" >/dev/null
(
  cd "$seed"
  python3 "$root/scripts/ci/git_fixture.py" "$work"
  git config user.name 'HELM contract gate test'
  git config user.email 'contract-gate-test@example.invalid'
  write_openapi api/openapi/helm.openapi.yaml
  write_openapi protocols/specs/effects/openapi.yaml
  mkdir -p protocols/policy-schema
  printf '%s\n' '1.0.0' > VERSION
  git add VERSION api/openapi/helm.openapi.yaml protocols/specs/effects/openapi.yaml protocols/policy-schema
  git commit -m 'test: seed contract base' >/dev/null
  git branch -M main
  git tag v1.0.0
  git push origin main >/dev/null
  git push origin v1.0.0 >/dev/null
)
git clone --branch main "$origin" "$feature" >/dev/null
(
  cd "$feature"
  git config user.name 'HELM contract gate test'
  git config user.email 'contract-gate-test@example.invalid'
  printf '%s\n' '1.0.1' > VERSION
  git add VERSION
  git commit -m 'test: release candidate' >/dev/null
)
release_base="$(git -C "$feature" rev-parse 'v1.0.0^{commit}')"

mkdir -p "$fake_bin"
# shellcheck disable=SC2016 # Intentional literal expansion in the generated fake executable.
printf '%s\n' \
  '#!/usr/bin/env bash' \
  'set -euo pipefail' \
  'printf "%s\n" "$*" >> "$OASDIFF_LOG"' \
  'if [ "${FAKE_OASDIFF_BREAKING:-0}" = 1 ]; then printf "%s\n" "[{\"level\":3}]"; else printf "%s\n" "${FAKE_OASDIFF_OUTPUT:-}"; fi' \
  'exit "${FAKE_OASDIFF_EXIT:-0}"' > "$fake_bin/oasdiff"
chmod 0755 "$fake_bin/oasdiff"
# shellcheck disable=SC2016 # Intentional literal expansion in the generated fake executable.
printf '%s\n' \
  '#!/usr/bin/env bash' \
  'set -euo pipefail' \
  'printf "%s\n" "$*" >> "$BUF_LOG"' \
  'exit "${FAKE_BUF_EXIT:-0}"' > "$fake_bin/buf"
chmod 0755 "$fake_bin/buf"

run_openapi() {
  case_name="$1"
  base_ref="$2"
  fake_exit="$3"
  baseline_mode="${4:-base}"
  fake_breaking="${5:-0}"
  case_output="$work/${case_name}.out"
  : > "$oasdiff_log"
  set +e
  (
    cd "$feature"
    PATH="$fake_bin:$PATH" \
      OASDIFF_LOG="$oasdiff_log" \
      FAKE_OASDIFF_EXIT="$fake_exit" \
      FAKE_OASDIFF_BREAKING="$fake_breaking" \
      GITHUB_BASE_REF="$base_ref" \
      CONTRACT_BREAKING_APPROVED=1 \
      bash "$root/scripts/ci/contract_breaking.sh" openapi "$baseline_mode"
  ) > "$case_output" 2>&1
  actual_status=$?
  set -e
}

run_proto() {
  case_name="$1"
  fake_exit="$2"
  baseline_mode="${3:-base}"
  base_ref="${4:-main}"
  case_output="$work/${case_name}.out"
  : > "$buf_log"
  set +e
  (
    cd "$feature"
    PATH="$fake_bin:$PATH" \
      BUF_LOG="$buf_log" \
      FAKE_BUF_EXIT="$fake_exit" \
      GITHUB_BASE_REF="$base_ref" \
      CONTRACT_BREAKING_APPROVED=1 \
      bash "$root/scripts/ci/contract_breaking.sh" proto "$baseline_mode"
  ) > "$case_output" 2>&1
  actual_status=$?
  set -e
}

run_openapi pass main 0
assert_status 0
assert_contains 'GATE 1 (openapi): pass'
assert_oasdiff_invocations 2

run_openapi compatibility_break main 1 base 1
assert_status 1
assert_contains 'backward-incompatible contract change without a major bump'
assert_not_contains 'overridden by the contract:breaking-approved label'
assert_oasdiff_invocations 2

run_openapi tool_error_exit_one main 1
assert_status 2
assert_contains 'oasdiff for openapi api/openapi/helm.openapi.yaml failed with exit 1'
assert_not_contains 'backward-incompatible contract change without a major bump'
assert_oasdiff_invocations 1

run_openapi tool_error main 2
assert_status 2
assert_contains 'oasdiff for openapi'
assert_not_contains 'backward-incompatible contract change without a major bump'
assert_oasdiff_invocations 1

run_openapi missing_base missing-base 0
assert_status 2
assert_contains 'unable to resolve contract-gate base ref origin/missing-base'
assert_oasdiff_invocations 0

run_proto buf_pass 0
assert_status 0
assert_contains 'GATE 1 (proto): pass'
assert_buf_invocations 2
assert_buf_log_contains 'subdir=protocols/policy-schema'
assert_buf_log_contains 'subdir=protocols/proto'

# A finding in one module must not stop the other module being diffed.
run_proto buf_finding 100
assert_status 1
assert_contains 'buf breaking for protocols/policy-schema reported a blocking contract finding'
assert_contains 'buf breaking for protocols/proto reported a blocking contract finding'
assert_not_contains 'refusing to treat a tool failure'
assert_buf_invocations 2

run_proto buf_tool_error 2
assert_status 2
assert_contains 'buf breaking for protocols/policy-schema failed with exit 2'
assert_not_contains 'reported a blocking contract finding'
assert_buf_invocations 1

run_openapi release_baseline missing-base 0 release
assert_status 0
assert_contains "contract release baseline: v1.0.0 ($release_base)"
assert_oasdiff_invocations 2

run_proto release_buf_finding 100 release missing-base
assert_status 1
assert_contains "contract release baseline: v1.0.0 ($release_base)"
assert_buf_invocations 2
assert_buf_log_contains "ref=$release_base,subdir=protocols/proto"

# Semver §4: while both versions are 0.y.z, a minor bump permits a break and a
# patch bump does not. A 1.x minor bump never does. Each case gets its own
# repository: a release baseline tag and a candidate that bumps VERSION and
# both OpenAPI info.version fields.
version_case() {
  local name="$1" base_version="$2" candidate_version="$3"
  local o="$work/${name}-origin.git" sd="$work/${name}-seed"
  git init --bare "$o" >/dev/null
  git clone "$o" "$sd" >/dev/null 2>&1
  (
    cd "$sd"
    git config user.name 'HELM contract gate test'
    git config user.email 'contract-gate-test@example.invalid'
    write_openapi api/openapi/helm.openapi.yaml "$base_version"
    write_openapi protocols/specs/effects/openapi.yaml "$base_version"
    mkdir -p protocols/policy-schema
    printf '%s\n' "$base_version" > VERSION
    git add VERSION api/openapi/helm.openapi.yaml protocols/specs/effects/openapi.yaml protocols/policy-schema
    git commit -m 'test: seed' >/dev/null
    git branch -M main
    git tag "v${base_version}"
    git push origin main "v${base_version}" >/dev/null 2>&1
    write_openapi api/openapi/helm.openapi.yaml "$candidate_version"
    write_openapi protocols/specs/effects/openapi.yaml "$candidate_version"
    printf '%s\n' "$candidate_version" > VERSION
    git commit -am 'test: candidate' >/dev/null
  )
  feature="$sd"
}

run_version_case() {
  local kind="$1"
  if [ "$kind" = openapi ]; then run_openapi "$case_name" missing-base 1 release 1; else run_proto "$case_name" 100 release missing-base; fi
}

for kind in openapi proto; do
  version_case "zero-minor-${kind}" 0.8.5 0.9.0
  case_name="zero_minor_${kind}"
  run_version_case "$kind"
  assert_status 0
  assert_contains '0.8.5 -> 0.9.0 — break allowed by version bump'

  version_case "zero-patch-${kind}" 0.8.5 0.8.6
  case_name="zero_patch_${kind}"
  run_version_case "$kind"
  assert_status 1
  assert_not_contains 'break allowed by version bump'

  version_case "one-minor-${kind}" 1.0.0 1.1.0
  case_name="one_minor_${kind}"
  run_version_case "$kind"
  assert_status 1
  assert_not_contains 'break allowed by version bump'
done

printf 'contract-breaking self-test passed\n'
