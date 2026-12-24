#!/usr/bin/env bash
# Run Maven, and run it again after a wait when it could not download something.
#
# Maven Central can refuse shared CI addresses for longer than Maven's own
# retries last (about 30 seconds). The release publishes to Maven Central after
# PyPI, so a refusal there leaves a partial release and costs the version
# number. So every second attempt asks Google's mirror of Maven Central. Any
# other failure, such as a failed test, stops at once.
#
# What the mirror serves can end up in a signed package. Maven accepts a file
# from it only when its SHA-256 is in sdk/java/.mvn/checksums/checksums.sha256,
# which was recorded from Maven Central itself. The mirror fills a local
# repository of its own, and the usual one takes the files over only after the
# whole run passed. After a change of pom.xml, `make java-checksums` adds what the
# list lacks. The build plugins depend on the version of Maven, so run it with the
# version of the CI runner.
#
# Use it only for goals that upload nothing. Usage:
#   maven_retry.sh <mvn arguments>            run, with retries
#   maven_retry.sh --record <mvn arguments>   run once and add to the list
set -euo pipefail

# With -q, a refusal while Maven looks up a plugin prefix prints only the last form.
refused='could not (be resolved|resolve|transfer|find artifact)|failed to read artifact descriptor|no plugin found for prefix'

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
list="$(cd "$here/../.." && pwd)/sdk/java/.mvn/checksums"
checked=(
  -Daether.trustedChecksumsSource.summaryFile=true
  "-Daether.trustedChecksumsSource.summaryFile.basedir=$list"
  -Daether.trustedChecksumsSource.summaryFile.originAware=false
  -Daether.artifactResolver.postProcessor.trustedChecksums=true
  -Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256
)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ "${1:-}" == --record ]]; then
  shift
  mv "$list/checksums.sha256" "$work/before"
  mvn --batch-mode "-Dmaven.repo.local=$work/recorded" "${checked[@]}" \
    -Daether.artifactResolver.postProcessor.trustedChecksums.record=true "$@"
  LC_ALL=C sort -u -k2 -o "$list/checksums.sha256" "$work/before" "$list/checksums.sha256"
  exit 0
fi

from_mirror() {
  mvn --batch-mode -gs "$here/maven-mirror.xml" "-Dmaven.repo.local=$work/mirror" "${checked[@]}" \
    -Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=true "$@" &&
    mkdir -p "$HOME/.m2/repository" &&
    cp -R "$work/mirror/." "$HOME/.m2/repository/"
}

# -U forgets a refusal that Maven remembers.
from_central() {
  mvn --batch-mode -U "$@"
}

source=from_central
for wait in ${MAVEN_RETRY_WAITS:-30 60 120 240} last; do
  if "$source" "$@" 2>&1 | tee "$work/log"; then
    exit 0
  fi
  if [[ "$wait" == last ]] || ! grep -qiE "$refused" "$work/log"; then
    exit 1
  fi
  if [[ "$source" == from_central ]]; then
    source=from_mirror
    next="Google's mirror of it, held against sdk/java/.mvn/checksums"
  else
    source=from_central
    next="Maven Central"
  fi
  echo "::warning::Maven could not download a dependency; next attempt in ${wait}s, from $next"
  sleep "$wait"
done
