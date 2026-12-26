#!/usr/bin/env node
// Lightweight zero-dependency Node 20+ remote node client for Agentliance.
//
// Single self-contained ESM file: Node built-ins only (`node:*`), no SQLite
// module, no compiled dist dependency, no third-party packages, and no Node 24
// import.meta helpers. Runs as-is inside Codex Cloud, Claude Code Cloud,
// Antigravity Remote Agents, Devin VM, instabox, or a VPS.
//
// Modes:
//   --mcp     stdio MCP server forwarding tools/list and tools/call to
//             POST /control/remote-mcp (with the Depth-1 guard enforced locally)
//   --worker  outbound long-polling ACP worker: polls /control/nodes/poll,
//             creates a git worktree, drives the ACP agent over stdio ndJSON,
//             forwards session/request_permission to /control/nodes/permission,
//             and uploads the handback to /control/nodes/result.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import readline from 'node:readline';
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const DELEGATE_DEPTH_MESSAGE =
  'This agent was started by a delegation; delegating again is not allowed (depth limit 1).';

const CLIENT_VERSION = '5.0.0';
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const KNOWN_AGENTS = ['claude', 'codex', 'opencode', 'agy', 'cline', 'goose', 'qwen', 'aider', 'copilot', 'cursor'];
const STRIPPED_ENV_PREFIXES = ['ALN_OPENAI_SUB_'];
const STRIPPED_ENV_NAMES = [
  'ALN_REMOTE_NODE_TOKEN',
  'ALN_ENDPOINT_TOKEN',
  'ALN_DELEGATE_TOKEN',
  'ALN_REMOTE_CONTROL_URL',
];
const ALLOWED_ENV_NAMES = new Set([
  'SystemRoot',
  'windir',
  'ComSpec',
  'PATH',
  'Path',
  'PATHEXT',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'APPDATA',
  'LOCALAPPDATA',
  'TEMP',
  'TMP',
  'ProgramData',
  'ProgramFiles',
  'ProgramFiles(x86)',
  'ProgramW6432',
  'CommonProgramFiles',
  'PSModulePath',
  'USERNAME',
  'COMPUTERNAME',
  'OS',
  'PROCESSOR_ARCHITECTURE',
  'NUMBER_OF_PROCESSORS',
  'SystemDrive',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'XDG_CONFIG_HOME',
  'XDG_DATA_HOME',
  'XDG_CACHE_HOME',
  'LANG',
  'LC_ALL',
  'TMPDIR',
  'TERM',
  'NO_COLOR',
  'CI',
  'NODE_ENV',
  'GIT_AUTHOR_NAME',
  'GIT_AUTHOR_EMAIL',
  'GIT_COMMITTER_NAME',
  'GIT_COMMITTER_EMAIL',
]);
const SECRET_ENV_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i;
const SAFE_TASK_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SAFE_AGENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_SUMMARY_BYTES = 64 * 1024;

const USAGE = `Usage: npx -y @agentliance/node --relay URL [options]

Options:
  --url URL            Control plane base URL (or ALN_REMOTE_CONTROL_URL)
  --node-id ID         Stable node id (default: hostname)
  --token-env ENV      Environment variable holding the scoped node token (default: ALN_REMOTE_NODE_TOKEN)
  --mcp                Run the stdio MCP bridge (delegate_* and ask_model)
  --worker             Run the outbound long-polling ACP worker
  --repo DIR           Repository directory for --worker tasks (default: cwd)
  --agent-cmd CMD      ACP agent command for --worker (default: opencode)
  --agent-args ARGS    Comma-separated extra args for the ACP agent
  --pass-env NAMES     Comma-separated extra non-secret env var names to pass to the ACP agent
  --poll-ms MS         Long-poll hold time in ms (default: 25000)
  --heartbeat-ms MS    Heartbeat interval in ms (default: 30000)
  --relay URL          E2EE relay base URL (e.g. https://relay.agentliance.com)
  --room ID            Optional explicit relay room id (derived from pairing secret by default)
  --key-env ENV        Environment variable holding the E2EE pairing secret (default: ALN_RELAY_KEY)
  --data-dir DIR       Local scratch folder
  --once               Register and run one pass, then exit
  --json               Print JSON summary
  --help               Show this help
`;

function isLoopbackHostname(hostname) {
  return LOOPBACK_HOSTS.has(String(hostname || '').trim().toLowerCase());
}

/** Validate a control-plane URL: HTTPS everywhere, HTTP only on loopback, no credentials. */
export function validateControlPlaneUrl(rawUrl) {
  let url;
  try {
    url = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Control-plane URL must be a valid URL.');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('Control-plane URL must use https:// (or http:// on loopback).');
  }
  if (url.username || url.password) {
    throw new Error('Control-plane URL must not embed credentials.');
  }
  if (url.protocol === 'http:' && !isLoopbackHostname(url.hostname)) {
    throw new Error('Control-plane URL must use https:// for non-loopback hosts.');
  }
  url.hash = '';
  url.search = '';
  if (!url.pathname.endsWith('/')) url.pathname = `${url.pathname}/`;
  return url;
}

/** Parse CLI arguments for the remote node client. */
export function parseClientArgs(argv = []) {
  const options = {
    _: [],
    mcp: false,
    worker: false,
    once: false,
    json: false,
    help: false,
    url: '',
    relay: '',
    room: '',
    keyEnv: '',
    nodeId: os.hostname(),
    tokenEnv: 'ALN_REMOTE_NODE_TOKEN',
    dataDir: '',
    repo: process.cwd(),
    agentCmd: 'opencode',
    agentArgs: [],
    passEnv: [],
    pollMs: 25_000,
    heartbeatMs: 30_000,
  };
  const valueFlags = new Map([
    ['--url', 'url'],
    ['--relay', 'relay'],
    ['--room', 'room'],
    ['--key-env', 'keyEnv'],
    ['--node-id', 'nodeId'],
    ['--token-env', 'tokenEnv'],
    ['--data-dir', 'dataDir'],
    ['--repo', 'repo'],
    ['--agent-cmd', 'agentCmd'],
    ['--agent-args', 'agentArgs'],
    ['--pass-env', 'passEnv'],
    ['--poll-ms', 'pollMs'],
    ['--heartbeat-ms', 'heartbeatMs'],
  ]);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--mcp') options.mcp = true;
    else if (arg === '--worker') options.worker = true;
    else if (arg === '--once') options.once = true;
    else if (arg === '--json') options.json = true;
    else if (arg === '--help' || arg === '-h') options.help = true;
    else if (valueFlags.has(arg)) {
      const key = valueFlags.get(arg);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        throw new Error(`${arg} requires a value.`);
      }
      i += 1;
      if (key === 'agentArgs' || key === 'passEnv') {
        options[key] = next.split(',').map((entry) => entry.trim()).filter(Boolean);
      } else if (key === 'pollMs' || key === 'heartbeatMs') {
        const num = Number(next);
        if (!Number.isFinite(num) || num < 0) throw new Error(`${arg} must be a non-negative number.`);
        options[key] = Math.floor(num);
      } else options[key] = next;
    } else if (arg.startsWith('--')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      options._.push(arg);
    }
  }
  return options;
}

/** Pure-Node PATH scan for known local coding agents (no shell spawn). */
export function discoverLocalAgents(env = process.env) {
  const pathValue = env.PATH || env.Path || '';
  const dirs = String(pathValue)
    .split(path.delimiter)
    .map((entry) => entry.trim())
    .filter(Boolean);
  const extensions = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  const found = [];
  for (const agent of KNOWN_AGENTS) {
    let present = false;
    for (const dir of dirs) {
      for (const ext of extensions) {
        try {
          if (fs.existsSync(path.join(dir, `${agent}${ext}`))) {
            present = true;
            break;
          }
        } catch {
          /* unreadable PATH entry */
        }
      }
      if (present) break;
    }
    if (present) found.push(agent);
    if (found.length >= 32) break;
  }
  return found;
}

/** Minimal HTTP JSON transport with Bearer auth and bounded timeouts. */
export function createHttpTransport({ baseUrl, token, fetchImpl = fetch, timeoutMs = 15_000 }) {
  const base = validateControlPlaneUrl(baseUrl);
  if (typeof token !== 'string' || !token.trim()) {
    throw new Error('A scoped node token is required.');
  }
  const authToken = token.trim();
  return {
    baseUrl: base.origin + base.pathname.replace(/\/$/, ''),
    async post(pathname, body, extraTimeoutMs = 0) {
      const url = new URL(String(pathname).replace(/^\//, ''), base);
      const timeout = Math.max(1_000, Number(timeoutMs) + Math.max(0, Number(extraTimeoutMs) || 0));
      const response = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify(body ?? {}),
        signal: AbortSignal.timeout(timeout),
        redirect: 'error',
      });
      const text = await response.text().catch(() => '');
      let parsed = {};
      try {
        parsed = text ? JSON.parse(text) : {};
      } catch {
        parsed = {};
      }
      if (!response.ok) {
        const reason = typeof parsed?.error === 'string' && parsed.error ? parsed.error : `HTTP ${response.status}`;
        throw new Error(`Control plane refused ${pathname}: ${reason}`);
      }
      return parsed;
    },
  };
}

/**
 * Stdio MCP JSON-RPC 2.0 bridge for `--mcp` mode.
 * Keeps stdout strictly clean JSON-RPC; diagnostics go to stderr only.
 */
export function createStdioMcpBridge({
  transport,
  nodeId,
  stdin = process.stdin,
  stdout = process.stdout,
  env = process.env,
}) {
  const writeLine = (value) => {
    stdout.write(`${JSON.stringify(value)}\n`);
  };
  let pending = 0;
  let closed = false;
  let resolveDone;
  const done = new Promise((resolve) => {
    resolveDone = resolve;
  });
  const maybeFinish = () => {
    if (closed && pending === 0) resolveDone();
  };
  const rl = readline.createInterface({ input: stdin, crlfDelay: Infinity });

  const handleLine = async (rawLine) => {
    const line = String(rawLine || '').trim();
    if (!line) return;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      writeLine({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    if (!message || typeof message !== 'object' || Array.isArray(message)) return;
    // Notifications have no id; never answer them.
    if (message.id === undefined) return;
    const id = message.id;
    const method = typeof message.method === 'string' ? message.method : '';
    if (method === 'initialize') {
      writeLine({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: { name: 'aln-node-client', title: 'Agentliance remote node', version: CLIENT_VERSION },
        },
      });
      return;
    }
    if (method === 'tools/call' && message.params?.name === 'delegate_start') {
      const depth = Number(message.params?.arguments?.depth ?? 0);
      if ((env && env.ALN_DELEGATE_DEPTH !== undefined) || (Number.isFinite(depth) && depth >= 1)) {
        writeLine({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: DELEGATE_DEPTH_MESSAGE }], isError: true },
        });
        return;
      }
    }
    pending += 1;
    try {
      const response = await transport.post('/control/remote-mcp', {
        jsonrpc: '2.0',
        id,
        method,
        params: message.params,
        nodeId,
      });
      writeLine({ ...(response && typeof response === 'object' ? response : {}), jsonrpc: '2.0', id });
    } catch (error) {
      writeLine({
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: error instanceof Error ? error.message : String(error) },
      });
    } finally {
      pending -= 1;
      maybeFinish();
    }
  };

  rl.on('line', (line) => {
    void handleLine(line);
  });
  rl.on('close', () => {
    closed = true;
    maybeFinish();
  });

  return {
    done,
    close() {
      closed = true;
      rl.close();
      maybeFinish();
    },
  };
}

function git(cwd, args) {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

/** Create a git worktree on branch aln/delegate/<agent>-<taskId>. */
export function createGitWorktree(repoDir, taskId, agentId, baseRef) {
  const safeTaskId = String(taskId || '').trim();
  const safeAgentId = String(agentId || '').trim();
  if (!SAFE_TASK_ID_RE.test(safeTaskId) || safeTaskId.includes('..')) {
    throw new Error('Invalid taskId: must match [A-Za-z0-9][A-Za-z0-9._-]{0,127} with no "..".');
  }
  if (!SAFE_AGENT_ID_RE.test(safeAgentId) || safeAgentId.includes('..')) {
    throw new Error('Invalid agentId: must match [A-Za-z0-9][A-Za-z0-9._-]{0,63} with no "..".');
  }
  const ref = baseRef === undefined || baseRef === null || baseRef === '' ? 'HEAD' : String(baseRef).trim();
  if (!ref || ref.startsWith('-') || /[\s\u0000-\u001f\u007f]/.test(ref)) {
    throw new Error('Invalid baseRef.');
  }
  const repoRoot = git(repoDir, ['rev-parse', '--show-toplevel']);
  const baseCommit = git(repoRoot, ['rev-parse', '--verify', `${ref}^{commit}`]);
  const repoName = path.basename(repoRoot);
  const worktreesRoot = path.resolve(path.dirname(repoRoot), `${repoName}.aln-worktrees`);
  const worktree = path.resolve(worktreesRoot, `${safeAgentId}-${safeTaskId}`);
  const rel = path.relative(worktreesRoot, worktree);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error('Worktree path escapes the managed worktrees directory.');
  }
  const branch = `aln/delegate/${safeAgentId}-${safeTaskId}`;
  fs.mkdirSync(worktreesRoot, { recursive: true });
  git(repoRoot, ['worktree', 'add', '-b', branch, worktree, baseCommit]);
  return { repoRoot, worktree, branch, baseCommit };
}

/**
 * Build a minimal allow-listed environment for the ACP child process.
 * Never forwards ALN_RELAY_KEY*, node/endpoint/delegate tokens, custom
 * keyEnv/tokenEnv, or provider keys unless explicitly listed in `passEnv`
 * (and never for forbidden ALN_* / keyEnv / tokenEnv names).
 */
export function buildChildEnv(env, options = {}) {
  const keyEnv = typeof options.keyEnv === 'string' && options.keyEnv.trim() ? options.keyEnv.trim() : 'ALN_RELAY_KEY';
  const tokenEnv =
    typeof options.tokenEnv === 'string' && options.tokenEnv.trim() ? options.tokenEnv.trim() : 'ALN_REMOTE_NODE_TOKEN';
  const forbidden = new Set([
    ...STRIPPED_ENV_NAMES.map((name) => name.toUpperCase()),
    keyEnv.toUpperCase(),
    tokenEnv.toUpperCase(),
  ]);
  const passNames = new Set(
    (Array.isArray(options.passEnv) ? options.passEnv : [])
      .map((name) => String(name || '').trim())
      .filter((name) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(name))
      .map((name) => name.toUpperCase()),
  );
  const isForbidden = (name) => {
    const upper = name.toUpperCase();
    if (forbidden.has(upper)) return true;
    if (upper.startsWith('ALN_RELAY_KEY')) return true;
    if (STRIPPED_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix.toUpperCase()))) return true;
    if (upper.startsWith('ALN_') && SECRET_ENV_NAME.test(upper)) return true;
    return false;
  };
  const out = {};
  for (const [key, value] of Object.entries(env || {})) {
    if (value === undefined) continue;
    if (isForbidden(key)) continue;
    const upper = key.toUpperCase();
    if (ALLOWED_ENV_NAMES.has(key) || ALLOWED_ENV_NAMES.has(upper)) {
      if (!SECRET_ENV_NAME.test(key)) out[key] = value;
      continue;
    }
    if (passNames.has(upper)) {
      out[key] = value;
    }
  }
  out.ALN_DELEGATE_DEPTH = '1';
  return out;
}

function pickOption(options, preferredKinds) {
  const list = Array.isArray(options) ? options : [];
  for (const kind of preferredKinds) {
    const found = list.find((entry) => entry && entry.kind === kind && typeof entry.optionId === 'string');
    if (found) return found;
  }
  return null;
}

/**
 * Run one remote task in a fresh git worktree using a minimal ndJSON ACP client.
 * Never uses the third-party ACP SDK; Node built-ins only.
 */
export async function runAcpWorkerTask({
  task,
  repoDir,
  agentCommand,
  agentArgs = [],
  transport,
  nodeId,
  env = process.env,
  keyEnv,
  tokenEnv,
  passEnv = [],
}) {
  const taskId = String(task?.taskId || '');
  const agentId = String(task?.agentId || 'agent');
  const depth = Number(task?.depth ?? 0);

  // Cross-network Depth-1 guard: refuse before any worktree or child process exists.
  if (Number.isFinite(depth) && depth >= 1) {
    const denied = {
      nodeId,
      taskId,
      agentId,
      status: 'failed',
      summary: DELEGATE_DEPTH_MESSAGE,
      commits: [],
      changedFiles: [],
    };
    await transport.post('/control/nodes/result', denied);
    return denied;
  }

  const created = createGitWorktree(repoDir, taskId, agentId, task?.branch);
  const childEnv = buildChildEnv(env, { keyEnv, tokenEnv, passEnv });
  let child;
  try {
    child = spawn(agentCommand, agentArgs, {
      cwd: created.worktree,
      env: childEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
  } catch (error) {
    const failed = {
      nodeId,
      taskId,
      agentId,
      status: 'failed',
      summary: error instanceof Error ? error.message : String(error),
      commits: [],
      changedFiles: [],
      worktree: created.worktree,
      branch: created.branch,
    };
    await transport.post('/control/nodes/result', failed);
    return failed;
  }

  let nextId = 1;
  const pending = new Map();
  const summaryParts = [];
  let summaryBytes = 0;
  let stderrTail = '';
  let settled = false;
  let timedOut = false;
  const maxMinutesRaw = Number(task?.maxMinutes);
  const maxMinutes = Number.isFinite(maxMinutesRaw) && maxMinutesRaw > 0 ? Math.min(240, maxMinutesRaw) : 30;
  const timeoutTimer = setTimeout(() => {
    timedOut = true;
    rejectAll(new Error(`ACP agent timed out after ${maxMinutes} minute(s).`));
    try {
      if (child.exitCode === null) child.kill();
    } catch {
      /* already gone */
    }
  }, Math.max(1, Math.round(maxMinutes * 60_000)));
  timeoutTimer.unref?.();

  const send = (message) => {
    if (!child?.stdin || child.stdin.destroyed) return;
    try {
      child.stdin.write(`${JSON.stringify(message)}\n`);
    } catch {
      /* child already closed */
    }
  };
  const sendRequest = (method, params) => {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      send({ jsonrpc: '2.0', id, method, params });
    });
  };
  const rejectAll = (error) => {
    for (const { reject } of pending.values()) reject(error);
    pending.clear();
  };

  child.stderr?.setEncoding('utf8');
  child.stderr?.on('data', (chunk) => {
    stderrTail = (stderrTail + String(chunk)).slice(-2000);
  });
  child.once('error', (error) => rejectAll(error));
  child.once('close', (code, signal) => {
    if (!settled) rejectAll(new Error(`ACP agent exited early (${code ?? signal ?? 'unknown'}).`));
  });

  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let message;
    try {
      message = JSON.parse(trimmed);
    } catch {
      return;
    }
    if (!message || typeof message !== 'object') return;
    // Agent -> client request (has id and method).
    if (message.id !== undefined && typeof message.method === 'string') {
      if (message.method === 'session/request_permission') {
        void (async () => {
          try {
            const decision = await transport.post('/control/nodes/permission', {
              nodeId,
              taskId,
              agentId,
              toolCall: message.params?.toolCall,
              options: message.params?.options,
            });
            const allowed = decision?.allowed === true || decision?.decision === 'allow';
            const options = Array.isArray(message.params?.options) ? message.params.options : [];
            if (allowed) {
              const chosen = pickOption(options, ['allow_once']);
              if (chosen) {
                send({ jsonrpc: '2.0', id: message.id, result: { outcome: { outcome: 'selected', optionId: chosen.optionId } } });
              } else {
                send({ jsonrpc: '2.0', id: message.id, result: { outcome: { outcome: 'cancelled' } } });
              }
            } else {
              const chosen = pickOption(options, ['reject_once']);
              if (chosen) {
                send({ jsonrpc: '2.0', id: message.id, result: { outcome: { outcome: 'selected', optionId: chosen.optionId } } });
              } else {
                send({ jsonrpc: '2.0', id: message.id, result: { outcome: { outcome: 'cancelled' } } });
              }
            }
          } catch {
            send({ jsonrpc: '2.0', id: message.id, result: { outcome: { outcome: 'cancelled' } } });
          }
        })();
      } else {
        send({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } });
      }
      return;
    }
    // Client response to one of our requests.
    if (message.id !== undefined && message.method === undefined) {
      const waiter = pending.get(message.id);
      if (!waiter) return;
      pending.delete(message.id);
      if (message.error) waiter.reject(new Error(message.error.message || 'ACP error'));
      else waiter.resolve(message.result);
      return;
    }
    // Agent notification (no id).
    if (message.method === 'session/update') {
      const update = message.params?.update ?? {};
      if (
        update.sessionUpdate === 'agent_message_chunk' &&
        update.content?.type === 'text' &&
        typeof update.content.text === 'string'
      ) {
        const chunk = update.content.text;
        const chunkBytes = Buffer.byteLength(chunk, 'utf8');
        if (summaryBytes + chunkBytes <= MAX_SUMMARY_BYTES) {
          summaryParts.push(chunk);
          summaryBytes += chunkBytes;
        } else if (summaryBytes < MAX_SUMMARY_BYTES) {
          const remaining = MAX_SUMMARY_BYTES - summaryBytes;
          const truncated = Buffer.from(chunk, 'utf8').subarray(0, remaining).toString('utf8');
          summaryParts.push(truncated);
          summaryBytes += Buffer.byteLength(truncated, 'utf8');
        }
      }
    }
  });

  let status = 'completed';
  let summary = '';
  try {
    await sendRequest('initialize', {
      protocolVersion: 1,
      clientCapabilities: {},
      clientInfo: { name: 'agentliance', title: 'Agentliance', version: CLIENT_VERSION },
    });
    const session = await sendRequest('session/new', { cwd: created.worktree, mcpServers: [] });
    const sessionId = session?.sessionId;
    const prompt = await sendRequest('session/prompt', {
      sessionId,
      prompt: [{ type: 'text', text: String(task?.prompt ?? '') }],
    });
    if (prompt?.stopReason === 'cancelled') status = 'cancelled';
    else if (prompt?.stopReason === 'refusal') status = 'failed';
    summary = summaryParts.join('');
  } catch (error) {
    status = 'failed';
    summary = timedOut
      ? error instanceof Error
        ? error.message
        : String(error)
      : error instanceof Error
        ? error.message
        : String(error);
    if (!summary && stderrTail) summary = stderrTail.slice(-500);
  } finally {
    clearTimeout(timeoutTimer);
    settled = true;
    try {
      rl.close();
    } catch {
      /* already closed */
    }
    try {
      child.stdin?.end();
    } catch {
      /* already closed */
    }
    if (child.exitCode === null) {
      setTimeout(() => {
        try {
          if (child.exitCode === null) child.kill();
        } catch {
          /* already gone */
        }
      }, 1500).unref?.();
    }
  }

  let commits = [];
  let changedFiles = [];
  try {
    const dirty = git(created.worktree, ['status', '--porcelain']);
    if (dirty) {
      git(created.worktree, ['add', '-A']);
      git(created.worktree, ['commit', '-m', `chore(aln): remote task ${taskId}`]);
    }
    const log = git(created.worktree, ['log', '--format=%s', `${created.baseCommit}..HEAD`]);
    commits = log ? log.split(/\r?\n/).filter(Boolean) : [];
    const diff = git(created.worktree, ['diff', '--name-only', `${created.baseCommit}..HEAD`]);
    changedFiles = diff ? diff.split(/\r?\n/).filter(Boolean) : [];
  } catch (error) {
    if (status === 'completed') {
      status = 'failed';
      summary = summary || (error instanceof Error ? error.message : String(error));
    }
  }

  const result = {
    nodeId,
    taskId,
    agentId,
    status,
    summary,
    commits,
    changedFiles,
    worktree: created.worktree,
    branch: created.branch,
  };
  await transport.post('/control/nodes/result', result);
  return result;
}

/** Poll once and run every queued task for this node. */
export async function runWorkerOnce({
  transport,
  nodeId,
  repoDir,
  agentCommand,
  agentArgs = [],
  pollMs = 0,
  env = process.env,
  keyEnv,
  tokenEnv,
  passEnv = [],
}) {
  const response = await transport.post('/control/nodes/poll', { nodeId, waitMs: pollMs }, pollMs + 10_000);
  const tasks = Array.isArray(response?.tasks) ? response.tasks : [];
  const results = [];
  for (const task of tasks) {
    results.push(
      await runAcpWorkerTask({
        task,
        repoDir,
        agentCommand,
        agentArgs,
        transport,
        nodeId,
        env,
        keyEnv,
        tokenEnv,
        passEnv,
      }),
    );
  }
  return { polled: tasks.length, results };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const HKDF_SALT = Buffer.alloc(32, 0);
const INFO_ROOM_ID = Buffer.from('aln-relay-room-id-v1', 'utf8');
const INFO_ROOM_AUTH = Buffer.from('aln-relay-auth-v1', 'utf8');
const INFO_ENC_KEY = Buffer.from('aln-relay-e2ee-v1', 'utf8');
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const SESSION_ID_RE = /^[a-f0-9]{16}$/;

function decodeBase64UrlStrict(value) {
  if (typeof value !== 'string' || !value || !BASE64URL_RE.test(value)) return null;
  try {
    return Buffer.from(value, 'base64url');
  } catch {
    return null;
  }
}

/** Derive roomId, roomAuthToken and encKey from one pairing secret (HKDF-SHA256). */
export function deriveRelayKeys(pairingSecret) {
  const secretBuf = decodeBase64UrlStrict(String(pairingSecret || '').trim());
  if (!secretBuf || secretBuf.length < 16) {
    throw new Error('Pairing secret must be a valid base64url string of at least 16 bytes.');
  }
  const roomId = Buffer.from(hkdfSync('sha256', secretBuf, HKDF_SALT, INFO_ROOM_ID, 16)).toString('hex');
  const roomAuthToken = Buffer.from(hkdfSync('sha256', secretBuf, HKDF_SALT, INFO_ROOM_AUTH, 32)).toString('base64url');
  const encKey = Buffer.from(hkdfSync('sha256', secretBuf, HKDF_SALT, INFO_ENC_KEY, 32));
  return { roomId, roomAuthToken, encKey };
}

/** Encrypt one JSON payload into a v1 relay envelope (AES-256-GCM). */
export function encryptRelayPayload({ roomId, encKey, dir, sessionId, seq, payload }) {
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  if (plaintext.length > 92 * 1024) throw new Error('Relay payload exceeds 92 KiB.');
  const nonce = randomBytes(12);
  const aad = Buffer.from(`aln-relay-v1|${roomId}|${dir}|${sessionId}|${seq}`, 'utf8');
  const cipher = createCipheriv('aes-256-gcm', encKey, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    v: 1,
    dir,
    sessionId,
    seq,
    nonce: nonce.toString('base64url'),
    ciphertext: ciphertext.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'),
  };
}

/** Bounded LRU replay tracker: highest accepted seq per sessionId (O-085). */
export function createReplayTracker(maxSessions = 64) {
  const limit = Number.isInteger(maxSessions) && maxSessions > 0 ? maxSessions : 64;
  const map = new Map();
  return {
    checkAndRecord(sessionId, seq) {
      if (typeof sessionId !== 'string' || !SESSION_ID_RE.test(sessionId)) return false;
      if (!Number.isSafeInteger(seq) || seq < 1) return false;
      const highest = map.get(sessionId);
      if (highest !== undefined && seq <= highest) return false;
      if (highest !== undefined) map.delete(sessionId);
      map.set(sessionId, seq);
      while (map.size > limit) {
        const oldest = map.keys().next().value;
        if (oldest === undefined) break;
        map.delete(oldest);
      }
      return true;
    },
    highestFor(sessionId) {
      return map.get(sessionId) ?? 0;
    },
    size() {
      return map.size;
    },
  };
}

/** Decrypt and authenticate a v1 relay envelope. */
export function decryptRelayEnvelope({ roomId, encKey, expectedDir, envelope, replayTracker }) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new Error('Relay envelope must be an object.');
  }
  if (envelope.v !== 1) throw new Error('Unsupported relay envelope version.');
  if (envelope.dir !== expectedDir) throw new Error('Relay envelope direction mismatch.');
  if (typeof envelope.sessionId !== 'string' || !SESSION_ID_RE.test(envelope.sessionId)) {
    throw new Error('Invalid relay sessionId.');
  }
  const seq = envelope.seq;
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) throw new Error('Invalid relay seq.');
  const nonce = decodeBase64UrlStrict(envelope.nonce);
  if (!nonce || nonce.length !== 12) throw new Error('Invalid relay nonce.');
  const tag = decodeBase64UrlStrict(envelope.tag);
  if (!tag || tag.length !== 16) throw new Error('Invalid relay tag.');
  const ciphertext = decodeBase64UrlStrict(envelope.ciphertext);
  if (!ciphertext) throw new Error('Invalid relay ciphertext.');
  const aad = Buffer.from(`aln-relay-v1|${roomId}|${expectedDir}|${envelope.sessionId}|${seq}`, 'utf8');
  const decipher = createDecipheriv('aes-256-gcm', encKey, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  if (replayTracker && !replayTracker.checkAndRecord(envelope.sessionId, seq)) {
    throw new Error('Replayed relay envelope.');
  }
  return JSON.parse(plaintext.toString('utf8'));
}

/**
 * Outbound Zero-Knowledge E2EE relay transport for the remote node client.
 * Exposes the same `post(pathname, body)` surface as `createHttpTransport`.
 */
export function createRelayTransport({
  relayUrl,
  pairingSecret,
  token,
  nodeId,
  fetchImpl = fetch,
  timeoutMs = 25_000,
}) {
  const base = validateControlPlaneUrl(relayUrl);
  if (typeof pairingSecret !== 'string' || !pairingSecret.trim()) {
    throw new Error('A pairing secret is required for relay transport.');
  }
  if (typeof token !== 'string' || !token.trim()) {
    throw new Error('A scoped node token is required.');
  }
  const { roomId, roomAuthToken, encKey } = deriveRelayKeys(pairingSecret.trim());
  const sessionId = randomBytes(8).toString('hex');
  const replayTracker = createReplayTracker(64);
  let seq = 0;
  const roomUrl = (suffix) => new URL(`v1/rooms/${roomId}/${suffix}`, base);

  const sendEnvelope = async (envelope) => {
    const response = await fetchImpl(roomUrl('send'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${roomAuthToken}` },
      body: JSON.stringify(envelope),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'error',
    });
    if (!response.ok) throw new Error(`Relay refused send: HTTP ${response.status}`);
    return response.json().catch(() => ({}));
  };

  const pollEnvelopes = async (waitMs) => {
    const url = roomUrl('poll');
    url.searchParams.set('dir', 'cp->node');
    url.searchParams.set('waitMs', String(Math.max(0, Math.min(25_000, Math.floor(waitMs)))));
    url.searchParams.set('limit', '16');
    const response = await fetchImpl(url, {
      method: 'GET',
      headers: { Authorization: `Bearer ${roomAuthToken}` },
      signal: AbortSignal.timeout(Math.max(timeoutMs, waitMs + 15_000)),
      redirect: 'error',
    });
    if (response.status === 204) return [];
    if (!response.ok) throw new Error(`Relay refused poll: HTTP ${response.status}`);
    const parsed = await response.json().catch(() => ({}));
    return Array.isArray(parsed?.messages) ? parsed.messages : [];
  };

  const ack = async (msgIds) => {
    if (msgIds.length === 0) return;
    await fetchImpl(roomUrl('ack'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${roomAuthToken}` },
      body: JSON.stringify({ dir: 'cp->node', msgIds }),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'error',
    }).catch(() => {});
  };

  const pending = new Map();
  let pumping = false;

  const settlePending = (requestId, payload) => {
    const entry = pending.get(requestId);
    if (!entry) return;
    pending.delete(requestId);
    clearTimeout(entry.timer);
    if (typeof payload?.status === 'number' && (payload.status < 200 || payload.status >= 300)) {
      const reason = payload.body && typeof payload.body.error === 'string' ? payload.body.error : `HTTP ${payload.status}`;
      entry.reject(new Error(`Control plane refused ${entry.pathname}: ${reason}`));
    } else {
      entry.resolve(payload?.body ?? {});
    }
  };

  const pump = async () => {
    if (pumping) return;
    pumping = true;
    try {
      while (pending.size > 0) {
        const pollStarted = Date.now();
        let messages;
        try {
          messages = await pollEnvelopes(2_000);
        } catch {
          if (pending.size > 0) await sleep(250);
          continue;
        }
        const ackIds = [];
        let settledAny = false;
        for (const raw of messages) {
          if (!raw || typeof raw !== 'object' || typeof raw.msgId !== 'string') continue;
          ackIds.push(raw.msgId);
          try {
            const payload = decryptRelayEnvelope({
              roomId,
              encKey,
              expectedDir: 'cp->node',
              envelope: raw,
              replayTracker,
            });
            if (payload && typeof payload.requestId === 'string' && pending.has(payload.requestId)) {
              settlePending(payload.requestId, payload);
              settledAny = true;
            }
          } catch {
            /* drop invalid or replayed envelope */
          }
        }
        if (ackIds.length > 0) await ack(ackIds);
        // Yield to timers when a poll returned immediately without settling a request
        // (e.g. replayed envelope or instant 204) so timeouts and other tasks can run.
        if (!settledAny && Date.now() - pollStarted < 50) {
          await sleep(50);
        }
      }
    } finally {
      pumping = false;
    }
  };

  return {
    roomId,
    async post(pathname, body, extraTimeoutMs = 0) {
      const requestId = randomBytes(8).toString('hex');
      seq += 1;
      const envelope = encryptRelayPayload({
        roomId,
        encKey,
        dir: 'node->cp',
        sessionId,
        seq,
        payload: { requestId, pathname, body, token: token.trim(), nodeId },
      });
      const waitMs = Math.max(5_000, timeoutMs + Math.max(0, Number(extraTimeoutMs) || 0));
      const promise = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          if (!pending.has(requestId)) return;
          pending.delete(requestId);
          reject(new Error(`Relay request timed out waiting for ${pathname}.`));
        }, waitMs);
        pending.set(requestId, { pathname, resolve, reject, timer });
      });
      try {
        await sendEnvelope(envelope);
      } catch (error) {
        const entry = pending.get(requestId);
        if (entry) {
          pending.delete(requestId);
          clearTimeout(entry.timer);
        }
        throw error;
      }
      void pump();
      return promise;
    },
  };
}

/** CLI entry point for `--mcp` and/or `--worker`. */
export async function runNodeClient(argv = []) {
  const options = parseClientArgs(argv);
  if (options.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  const url = options.url || process.env.ALN_REMOTE_CONTROL_URL || '';
  if (!url && !options.relay) {
    process.stderr.write('aln-node-client: --url (or ALN_REMOTE_CONTROL_URL) is required.\n');
    return 2;
  }
  const token = process.env[options.tokenEnv];
  if (!token) {
    process.stderr.write(`aln-node-client: ${options.tokenEnv} is not set.\n`);
    return 2;
  }
  const transport = options.relay
    ? createRelayTransport({
        relayUrl: options.relay,
        pairingSecret: process.env[options.keyEnv || 'ALN_RELAY_KEY'] || '',
        token,
        nodeId: options.nodeId,
      })
    : createHttpTransport({ baseUrl: url, token });
  const targetLabel = options.relay ? options.relay : transport.baseUrl;
  const agents = discoverLocalAgents(process.env);
  await transport.post('/control/nodes/register', { nodeId: options.nodeId, agents });
  await transport.post('/control/nodes/heartbeat', { nodeId: options.nodeId });

  if (options.once) {
    let workerResult = null;
    if (options.worker) {
      workerResult = await runWorkerOnce({
        transport,
        nodeId: options.nodeId,
        repoDir: options.repo,
        agentCommand: options.agentCmd,
        agentArgs: options.agentArgs,
        pollMs: 0,
        env: process.env,
        keyEnv: options.keyEnv,
        tokenEnv: options.tokenEnv,
        passEnv: options.passEnv,
      });
    }
    const summary = { nodeId: options.nodeId, url: targetLabel, agents, worker: workerResult };
    if (options.json) process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    else process.stderr.write(`aln-node-client: ${options.nodeId} -> ${targetLabel} (registered)\n`);
    return 0;
  }

  let stopped = false;
  const stop = () => {
    stopped = true;
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);

  if (options.mcp) {
    const bridge = createStdioMcpBridge({ transport, nodeId: options.nodeId });
    await bridge.done;
    return 0;
  }

  if (options.worker) {
    let failures = 0;
    while (!stopped) {
      try {
        await runWorkerOnce({
          transport,
          nodeId: options.nodeId,
          repoDir: options.repo,
          agentCommand: options.agentCmd,
          agentArgs: options.agentArgs,
          pollMs: options.pollMs,
          env: process.env,
          keyEnv: options.keyEnv,
          tokenEnv: options.tokenEnv,
          passEnv: options.passEnv,
        });
        failures = 0;
        await transport.post('/control/nodes/heartbeat', { nodeId: options.nodeId });
      } catch (error) {
        failures += 1;
        process.stderr.write(`aln-node-client worker: ${error instanceof Error ? error.message : String(error)}\n`);
        const backoff = Math.min(60_000, 1000 * 2 ** Math.min(failures - 1, 6));
        await sleep(backoff);
      }
    }
    return 0;
  }

  process.stderr.write('aln-node-client: nothing to run; pass --mcp, --worker, or --once.\n');
  return 2;
}

/** True when this module is the CLI entry point, resolving symlinked bin shims (Linux/macOS). */
export function isInvokedDirectly(argv1 = process.argv[1], moduleUrl = import.meta.url) {
  if (!argv1) return false;
  try {
    return fs.realpathSync(argv1) === fs.realpathSync(fileURLToPath(moduleUrl));
  } catch {
    return pathToFileURL(path.resolve(argv1)).href === moduleUrl;
  }
}

if (isInvokedDirectly()) {
  runNodeClient(process.argv.slice(2)).then(
    (code) => {
      if (typeof code === 'number' && code !== 0) process.exitCode = code;
    },
    (error) => {
      process.stderr.write(`aln-node-client: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    },
  );
}
