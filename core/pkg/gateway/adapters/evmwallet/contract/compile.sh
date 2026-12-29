#!/bin/sh
# Writes AgentWallet.json, the compiled wallet the gateway knows: the code to
# deploy, the code a deployed wallet must have, and where in it the constructor's
# values stand. Needs foundry v1.11.0 and jq. Run it after a change to the source.
# The demo in examples/agent-wallet also gets the test dollar's code.
set -eu
cd "$(dirname "$0")"
forge build --ast --force --quiet
jq --arg source "$(shasum -a 256 src/AgentWallet.sol | cut -d' ' -f1)" '
  def places(name): [.. | objects | select(.nodeType? == "VariableDeclaration" and .name == name and .mutability == "immutable") | .id][0] as $id
    | .deployedBytecode.immutableReferences[$id | tostring] | map(.start);
  {source_sha256: $source, solc: "0.8.30", creation: .bytecode.object, runtime: .deployedBytecode.object,
   owner: places("owner"), token: places("token"), unit: places("unit")}' \
  out/AgentWallet.sol/AgentWallet.json > AgentWallet.json
jq -j '.bytecode.object' out/TestDollar.sol/TestDollar.json > ../../../../../../examples/agent-wallet/desk/testdollar.hex
