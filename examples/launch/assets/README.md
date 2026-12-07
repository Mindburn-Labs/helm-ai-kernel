# Launch Demo Assets

This directory holds sanitized transcripts for HELM AI Kernel launch and MCP
quarantine demos. These files are public proof aids, not execution authority.

- `local-demo.transcript.txt` records the local seven-action launch demo.
- `mcp-quarantine.transcript.txt` is the MCP recorder output. A [historical capture](https://github.com/Mindburn-Labs/helm-ai-kernel/blob/239d970d8ec2c4b61848f6c3ef7c10a252c672d9/examples/launch/assets/mcp-quarantine.transcript.txt) records a pinned call as ALLOW. In the [current demo](../../../scripts/launch/demo-mcp.sh), registry approval is unavailable and that call stays quarantined.

For the receipt-backed MCP proof EvidencePack path, use:

```bash
helm-ai-kernel mcp proof --scenario all --out /tmp/helm-mcp-proof --json
```
