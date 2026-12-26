#!/usr/bin/env bash
set -eu
umask 077
cd "$(dirname "$0")/../.."
mkdir -p "$DEMO_DATA"
for key in owner employee; do
  if [[ ! -s "$DEMO_DATA/$key" ]]; then
    python -c "import secrets;print(secrets.token_urlsafe(24))" >"$DEMO_DATA/$key"
  fi
done
export HELM_SAMPLE_REFUND_LIMIT="$DEMO_DATA/limit"
[[ -s "$HELM_SAMPLE_REFUND_LIMIT" ]] || echo 0 > "$HELM_SAMPLE_REFUND_LIMIT"
export DEMO_KERNEL="http://127.0.0.1:$KPORT"
HELM_HEALTH_PORT=$((KPORT+1)) bin/helm-ai-kernel serve --policy examples/launch/policies/agent_tool_call_boundary.toml --addr 127.0.0.1 --port "$KPORT" --data-dir "$DEMO_DATA/state" >"$DEMO_DATA/kernel.log" 2>&1 &
kernel=$!
trap 'kill "$kernel" 2>/dev/null || true' EXIT
for i in {1..50}; do curl -fs "$DEMO_KERNEL/api/health" >/dev/null && break; sleep .2; done
curl -fs "$DEMO_KERNEL/api/health" >/dev/null
python -m uvicorn app:app --app-dir examples/investor --host 127.0.0.1 --port "$PORT" --no-access-log
