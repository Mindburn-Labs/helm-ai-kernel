# shellcheck shell=bash
# The gateway's test wallet is off even when other adapters are configured.
for rendered in "$gateway_plain_rendered" "$gateway_rendered"; do
    assert_not_contains "$rendered" 'HELM_GATEWAY_EVM_'
    assert_not_contains "$rendered" 'evm-wallet'
done

wallet_args=(
    "${GATEWAY_ARGS[@]}"
    --set gateway.evmWallet.enabled=true
    --set gateway.evmWallet.chainId=31337
    --set gateway.evmWallet.maxFeeGwei=1000000
    --set-string 'gateway.evmWallet.tokens[0]=0x1111111111111111111111111111111111111111'
    --set-string 'gateway.evmWallet.tokens[1]=0x2222222222222222222222222222222222222222'
    --set gateway.evmWallet.existingSecret=gw-wallet
)
# Operators can turn the wallet off without deleting the settings first.
helm_runner template "$RELEASE" "$CHART" "${wallet_args[@]}" --set gateway.evmWallet.enabled=false >"$RENDER_DIR/wallet-disabled.yaml"
for item in HELM_GATEWAY_EVM_ evm-wallet gw-wallet; do
    assert_not_contains "$RENDER_DIR/wallet-disabled.yaml" "$item"
done
wallet_rendered="$RENDER_DIR/rendered-gateway-wallet.yaml"
helm_runner template "$RELEASE" "$CHART" --namespace "$NAMESPACE" "${wallet_args[@]}" >"$wallet_rendered"
python3 - "$wallet_rendered" "$GATEWAY_NAME" <<'PYWALLET'
import pathlib
import stat
import subprocess
import sys
import tempfile

import yaml

docs = list(yaml.safe_load_all(open(sys.argv[1], encoding="utf-8")))
deployment, = [d for d in docs if d and d["kind"] == "Deployment" and d["metadata"]["name"] == sys.argv[2]]
for doc in docs:
    if doc is not deployment:
        assert not any(x in str(doc) for x in ("gw-wallet", "HELM_GATEWAY_EVM_", "evm-wallet")), doc
pod = deployment["spec"]["template"]["spec"]
gateway, = pod["containers"]
init, = pod["initContainers"]
assert gateway["name"] == "helm-gateway"
env = {e["name"]: e for e in gateway["env"] if e["name"].startswith("HELM_GATEWAY_EVM_")}
key_dir = "/var/run/secrets/helm-gateway-evm-wallet"
assert env.pop("HELM_GATEWAY_EVM_RPC_URLS")["valueFrom"] == {"secretKeyRef": {"name": "gw-wallet", "key": "rpc-urls"}}
assert {k: v["value"] for k, v in env.items()} == {
    "HELM_GATEWAY_EVM_CHAIN_ID": "31337",
    "HELM_GATEWAY_EVM_MAX_FEE_GWEI": "1000000",
    "HELM_GATEWAY_EVM_TOKENS": "0x" + "1"*40 + ",0x" + "2"*40,
    "HELM_GATEWAY_EVM_KEY_FILE": key_dir + "/accounts-key",
}
volumes = {v["name"]: v for v in pod["volumes"]}
assert volumes["evm-wallet-source"]["secret"] == {
    "secretName": "gw-wallet", "defaultMode": 256, "items": [{"key": "accounts-key", "path": "accounts-key"}],
}
assert volumes["evm-wallet"]["emptyDir"]["medium"] == "Memory"
mounts = {m["name"]: m for m in gateway["volumeMounts"]}
assert "evm-wallet-source" not in mounts
assert mounts["evm-wallet"]["mountPath"] == key_dir and mounts["evm-wallet"]["readOnly"]
assert init["securityContext"] == gateway["securityContext"]
init_mounts = {m["name"]: m for m in init["volumeMounts"]}
source, dest = init_mounts["evm-wallet-source"], init_mounts["evm-wallet"]
assert source["readOnly"] and not dest.get("readOnly")
# Run the rendered init command as the test user. A projected Secret may
# acquire group read via fsGroup, which custody rejects on the final file.
with tempfile.TemporaryDirectory() as tmp:
    assert init["command"] == ["/bin/sh", "-ec"]
    script, = init["args"]
    for mount in (source, dest):
        folder = pathlib.Path(tmp, mount["name"])
        folder.mkdir()
        script = script.replace(mount["mountPath"], str(folder))
    original = pathlib.Path(tmp, source["name"], "accounts-key")
    target = pathlib.Path(tmp, dest["name"], "accounts-key")
    for value in (b"first", b"retry"):
        original.write_bytes(value)
        original.chmod(0o440)
        subprocess.run([*init["command"], script], check=True)
        assert target.read_bytes() == value and stat.S_IMODE(target.stat().st_mode) == 0o400
        original.chmod(0o600)
PYWALLET

helm_runner template "$RELEASE" "$CHART" "${wallet_args[@]}" --set gateway.evmWallet.chainId=97 >"$RENDER_DIR/wallet-testnet.yaml"
assert_contains "$RENDER_DIR/wallet-testnet.yaml" 'value: "97"'
expect_gateway_render_failure wallet-mainnet gateway.evmWallet.chainId "${wallet_args[@]}" --set gateway.evmWallet.chainId=56
expect_gateway_render_failure wallet-group 'requires podSecurityContext.fsGroup' "${wallet_args[@]}" --set podSecurityContext.fsGroup=null
expect_gateway_render_failure wallet-fee gateway.evmWallet.maxFeeGwei "${wallet_args[@]}" --set gateway.evmWallet.maxFeeGwei=1000000001
expect_gateway_render_failure wallet-address gateway.evmWallet.tokens "${wallet_args[@]}" --set-string 'gateway.evmWallet.tokens[0]=bad'
for field in existingSecret chainId maxFeeGwei tokens; do
    partial=()
    for ((i = 0; i < ${#wallet_args[@]}; i += 2)); do
        if [[ "${wallet_args[i+1]}" != "gateway.evmWallet.$field"* ]]; then
            partial+=("${wallet_args[i]}" "${wallet_args[i+1]}")
        fi
    done
    expect_gateway_render_failure "wallet-missing-$field" 'gateway.evmWallet needs' "${partial[@]}"
done
