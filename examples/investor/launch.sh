#!/usr/bin/env bash
# Run the refund demo with a systemd user service.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
export TMPDIR="${TMPDIR:-/tmp}"
[[ "$TMPDIR" == /* ]]
data="$PWD/.tmp/investor"
mkdir -p "$data"
export PATH="$data/env/bin:$PATH"
if [[ ! -x "$data/env/bin/python" ]]; then
  uv venv "$data/env"
fi
uv pip install --python "$data/env/bin/python" -r examples/investor/requirements.txt
[[ -x bin/helm-ai-kernel ]] || make build
port=18750
name=local
origin=http://localhost:$port
if [[ ${1:-local} == ngrok ]]; then
  if systemctl --user is-active --quiet helm-investor-live; then
    echo "The live demo is already running."
    exit 1
  fi
  port=18770
  name=live
  if ss -Hltn "sport = :$port" | grep -q .; then echo "Demo port in use."; exit 1; fi
  systemd-run --user --collect --unit=helm-investor-tunnel --setenv=TMPDIR="$TMPDIR" "$(command -v ngrok)" http "http://127.0.0.1:$port" --inspect=false --log=stdout
  trap 'systemctl --user stop helm-investor-tunnel || true' EXIT
  origin=""
  for i in {1..20}; do
    origin=$(curl -fs --max-time 2 http://127.0.0.1:4040/api/tunnels | jq -r --arg target "http://127.0.0.1:$port" '.tunnels[]|select(.config.addr==$target and .proto=="https")|.public_url' || true)
    [[ "$origin" == https://* ]] && break
    sleep 1
  done
  [[ "$origin" == https://* ]] || { echo "No HTTPS tunnel. Check ngrok authentication."; exit 1; }
fi
systemd-run --user --collect --unit="helm-investor-$name" --working-directory="$PWD" \
  --setenv=PATH="$PATH" --setenv=TMPDIR="$TMPDIR" --setenv=DEMO_DATA="$data/$name" \
  --setenv=DEMO_ORIGIN="$origin" --setenv=PORT="$port" --setenv=KPORT="$((port+1))" "$PWD/examples/investor/start.sh"
for i in {1..40}; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${origin#*//}" "http://127.0.0.1:$port/activity" || true)
  if [[ "$code" == 401 ]]; then
    echo "$origin" >"$data/$name/url"
    echo "Owner dashboard $origin"
    echo "Username owner. Password file $data/$name/owner"
    trap - EXIT
    exit 0
  fi
  sleep .5
done
systemctl --user stop "helm-investor-$name" || true
exit 1
