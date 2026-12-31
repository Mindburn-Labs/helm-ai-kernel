# Refund approvals with a passkey

An employee requests a sample USD refund through MCP. HELM evaluates the request and signs the initial decision. The owner reviews requests that reach the limit. Use fictional data only. The demo never sends a payment.

## Run locally

Use Linux with a systemd user session, Go as specified in `core/go.mod`, Make, Bash, curl, uv and Python 3.14. Run these commands from the repository root.

```sh
make build
examples/investor/launch.sh
```

Open [the owner dashboard](http://localhost:18750) in a desktop browser on the same machine. Sign in as `owner` with the password in `.tmp/investor/local/owner`. Keep that file and the employee token private. The demo keeps local state between runs.

1. Choose **Add rule** and set the limit to $100. The default limit is zero, so every request starts with manual review.
2. Open **Owner → Security → Set up passkey**. Follow the browser prompt. Select **Confirm review decisions with passkey**. This option starts off.
3. Choose **Connect OpenCode** and follow the instructions in a separate demo folder. The employee uses the MCP endpoint at `http://localhost:18750/mcp`.
4. Ask the employee agent to request a $100 refund for a fictional order. Try a second order for $99.99. Only the second request qualifies for automatic approval.
5. On the first request, choose **Approve** or **Reject**. Cancel the prompt to leave the request pending. Retry and confirm to see the verification time and a short credential ID in the owner decision.

The original signed HELM receipt covers the initial decision. The demo stores the later owner decision and passkey evidence separately in SQLite. An owner who has signed in can disable confirmation or remove the passkey in **Security**. Removal leaves the credential in the device's passkey manager. This example demonstrates review confirmation, not account recovery or passwordless login.

Stop the local service with `systemctl --user stop helm-investor-local`. The launcher sets `HELM_SAMPLE_REFUND_LIMIT` to a file containing the limit in cents. Without this setting, the kernel keeps the sample refund action disabled.

## Test

The tests use disposable databases, loopback ports and Chromium's virtual authenticator. The Linux tests inspect process sockets through `/proc`. Run these commands from the repository root.

```sh
make build
(cd core && go test ./cmd/helm-ai-kernel -run '^TestDemo' -count=1)
uv venv --python 3.14 .tmp/investor/test-env
uv pip sync --python .tmp/investor/test-env/bin/python examples/investor/requirements.txt examples/investor/requirements-test.txt
. .tmp/investor/test-env/bin/activate
python -m playwright install --only-shell chromium
export DEMO_TEST_KERNEL_SHA256="$(sha256sum bin/helm-ai-kernel | cut -d' ' -f1)"
(cd examples/investor && python -B -m unittest discover -s tests -v)
```
