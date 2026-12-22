#!/usr/bin/env bash
# Run Maven, and run it again after a wait when it could not download something.
#
# Maven Central can refuse shared CI addresses for longer than Maven's own
# retries last (about 30 seconds). The release publishes to Maven Central after
# PyPI, so a refusal there leaves a partial release and costs the version
# number. Any other failure, such as a failed test, stops at once.
#
# Use it only for goals that upload nothing. Usage: maven_retry.sh <mvn arguments>
set -euo pipefail

read -r -a waits <<<"${MAVEN_RETRY_WAITS:-30 60 120 240}"
refused='could not (be resolved|resolve|transfer|find artifact)|failed to read artifact descriptor'

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

for wait in "${waits[@]}" last; do
  if mvn --batch-mode "$@" 2>&1 | tee "$log"; then
    exit 0
  fi
  if [[ "$wait" == last ]] || ! grep -qiE "$refused" "$log"; then
    exit 1
  fi
  echo "::warning::Maven could not download a dependency; next attempt in ${wait}s"
  sleep "$wait"
done
