#!/bin/sh
# Proves the agent wallet against the real contract, a real chain and the real
# gateway. Everything else that is tested here uses a model of the contract in Go.
# Needs Foundry v1.11.0, jq, Docker and Go. The gate does not run it, because it
# downloads a compiler; the nightly job does.
set -eu
cd "$(dirname "$0")"
contract=../../core/pkg/gateway/adapters/evmwallet/contract
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "== the contract's own tests"
(cd "$contract" && forge test)

echo "== the code in the repository is what the source compiles to"
cp "$contract/AgentWallet.json" "$work/AgentWallet.json"
cp desk/testdollar.hex "$work/testdollar.hex"
"$contract/compile.sh"
cmp "$work/AgentWallet.json" "$contract/AgentWallet.json"
cmp "$work/testdollar.hex" desk/testdollar.hex

echo "== the robbery"
go test -count=1 -timeout 15m -v ./... > "$work/go.log" 2>&1 || { cat "$work/go.log"; exit 1; }
if grep -e '--- SKIP' "$work/go.log"; then
  echo "a skipped test proves nothing" >&2
  exit 1
fi
grep -e '^--- PASS' "$work/go.log"
