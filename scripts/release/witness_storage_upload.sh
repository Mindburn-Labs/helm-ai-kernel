#!/usr/bin/env bash
# Upload the archive with COMPLIANCE Object Lock, then ask the remote reader
# to observe the version returned by the object store. The SSH identity can
# request observations and has no access to the witness signing key.
set -euo pipefail
: "${HELM_RELEASE_EVIDENCE_ARCHIVE_PATH:?archive path is required}"
: "${HELM_STORAGE_WITNESS_SSH_HOST:?witness hostname is required}"
: "${HELM_STORAGE_WITNESS_SSH_HOST_KEY:?pinned witness SSH host key is required}"
: "${HELM_STORAGE_WITNESS_SSH_KEY_B64:?witness request credential is required}"
version="${HELM_VERSION:-${GITHUB_REF_NAME:-}}"
version="${version#v}"
if [[ ! "$version" =~ ^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$ ]]; then
    echo 'A stable release version is required to store the EvidencePack' >&2
    exit 1
fi
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s' "$HELM_STORAGE_WITNESS_SSH_KEY_B64" | base64 -d >"$tmp/request-key"
printf '%s %s\n' "$HELM_STORAGE_WITNESS_SSH_HOST" "$HELM_STORAGE_WITNESS_SSH_HOST_KEY" >"$tmp/known_hosts"
unset HELM_STORAGE_WITNESS_SSH_KEY_B64
hash=$(sha256sum <"$HELM_RELEASE_EVIDENCE_ARCHIVE_PATH")
key="helm-ai-kernel/v$version/${hash%% *}.tar"
retain_until=$(python3 -c 'from datetime import datetime, timedelta, timezone; print((datetime.now(timezone.utc) + timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
object_version=$(aws s3api put-object --endpoint-url https://evidence.mindburn.org \
    --region us-east-1 --bucket helm-release-evidence --key "$key" \
    --body "$HELM_RELEASE_EVIDENCE_ARCHIVE_PATH" --content-type application/x-tar \
    --object-lock-mode COMPLIANCE --object-lock-retain-until-date "$retain_until" \
    --query VersionId --output text)
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
if [[ ! "$object_version" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]; then
    echo 'MinIO did not return an immutable version ID' >&2
    exit 1
fi
ssh -F /dev/null -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
    -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile="$tmp/known_hosts" \
    -o ConnectTimeout=20 -o ServerAliveInterval=20 -o ServerAliveCountMax=3 \
    -i "$tmp/request-key" "helm-storage-witness@$HELM_STORAGE_WITNESS_SSH_HOST" "$key" "$object_version"
