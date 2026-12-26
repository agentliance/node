# @agentliance/node

Lightweight, zero-dependency remote node client for [Agentliance](https://github.com/agentliance/control) — a vendor-neutral control plane for coding agents — local, remote, or cloud.

Single self-contained ESM file using Node.js built-ins only (`node:*`), Node 20+. No native modules, no database, no third-party packages. Outbound-only: works behind NAT and firewalls with no open inbound ports.

## One-command pairing

Copy the pairing command from the Agentliance **Remote nodes** card and run it on the remote machine (Cloud VM, VPS, CI, or any machine with Node 20+):

```bash
ALN_REMOTE_NODE_TOKEN=<scoped-node-token> \
ALN_RELAY_KEY=<pairing-secret> \
npx -y @agentliance/node --relay https://relay.agentliance.com --node-id <node-id>
```

Traffic between the remote node and your Agentliance control plane is end-to-end encrypted (HKDF-SHA256 + AES-256-GCM) through the relay; the relay only sees opaque envelopes.

## Modes

- **Relay node (default):** registers the node outbound-only through the E2EE relay and keeps it connected to your control plane.
- **`--mcp`:** runs a stdio MCP bridge forwarding `tools/list` and `tools/call` to your control plane (with the depth-1 guard enforced locally).
- **`--worker`:** runs an outbound long-polling ACP worker that creates a git worktree per task, drives an ACP agent over stdio, forwards permission requests to your control plane, and uploads the handback.
- **`--once --json`:** registers and runs one pass, then exits (useful for smoke tests).

## Options

Run `npx -y @agentliance/node --help` for the full option list (`--relay`, `--room`, `--key-env`, `--node-id`, `--token-env`, `--url`, `--repo`, `--agent-cmd`, `--poll-ms`, `--heartbeat-ms`, `--data-dir`).

## License

Apache-2.0. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
