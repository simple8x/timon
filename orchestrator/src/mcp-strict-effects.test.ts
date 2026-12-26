/** Actual auth, actual mission/Kanban handlers, and the stdio and remote MCP
 * entry points. No provider is launched and no live Timon home is involved. */
import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import type { AddressInfo } from 'node:net';
import readline from 'node:readline';
import express from 'express';
import { createTestAccount } from '../tests/helpers/accounts.js';

await import('../tests/helpers/paid-license.js');
await import('../tests/helpers/claude-provider.js');
process.env.TIMON_RESOURCE_GUARD_ENABLED = '0';
const { db, dbApi } = await import('./db.js');
const { hashPassword } = await import('./users/password.js');
const { agentConfig, agentDir } = await import('./paths.js');
const { issueMissionApiToken } = await import('./users/api-tokens.js');
const { createDaemonAuthMiddleware } = await import('./plugins-bundled/http/auth.js');
const { registerRoutes: registerMissions } = await import('./plugins-bundled/missions/routes.js');
const { registerRemoteMcpRoutes } = await import('./remote-mcp/routes.js');
const { issueRemoteMcpToken } = await import('./remote-mcp/tokens.js');
const { createStrictTimonEffectGate } = await import('./mcp-strict-effects.js');
await import('../tests/helpers/board.js');
const { registerRoutes: registerKanban } = await import('../../plugins/kanban/src/routes.js');

const DAEMON_TOKEN = 'd'.repeat(64);
const owner = createTestAccount(dbApi, {
  email: 'strict@example.com', name: 'Strict test', passwordHash: await hashPassword('strict-test-secret'), isSuperadmin: true,
});
const app = express();
app.use(createDaemonAuthMiddleware({ token: DAEMON_TOKEN, required: true }));
app.use(express.json());
app.use(createStrictTimonEffectGate());
registerMissions(app);
registerKanban(app);
registerRemoteMcpRoutes(app);
const server = app.listen(0, '127.0.0.1');
await once(server, 'listening');
const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
process.env.TIMON_ORCH_URL = base;
const { invalidateSettingsCache } = await import('./settings.js');
invalidateSettingsCache();
const { apiBaseUrl } = await import('./api-url.js');
assert.equal(apiBaseUrl(), base, 'remote tools must call only the isolated witness');
const previousFlag = process.env.TIMON_MCP_HARD_ALLOWLIST;
process.env.TIMON_MCP_HARD_ALLOWLIST = '1';
test.after(() => {
  if (previousFlag === undefined) delete process.env.TIMON_MCP_HARD_ALLOWLIST;
  else process.env.TIMON_MCP_HARD_ALLOWLIST = previousFlag;
  return new Promise<void>((resolve) => server.close(() => resolve()));
});

const POST_MESSAGE = { text: 'a harmless isolated test message' };
const FULL = { allowed_tools: ['mcp__timon__*'], disallowed_tools: [] };
const DENIED_CHAT = { ...FULL, disallowed_tools: ['mcp__timon__chat_post_message'] };
function setup(cfg: unknown) {
  const agent = `strict.${randomUUID()}`;
  mkdirSync(agentDir(agent), { recursive: true });
  const path = agentConfig(agent);
  writeFileSync(path, JSON.stringify(cfg));
  const id = randomUUID();
  dbApi.createMission(id, agent, 'isolated strict test', undefined, owner.id);
  return { id, agent, path, token: issueMissionApiToken(id) };
}

async function request(token: string | undefined, path: string, method = 'GET', body?: unknown) {
  const headers: Record<string, string> = token ? { authorization: `Bearer ${token}` } : {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`${base}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  const text = await res.text();
  try { return { status: res.status, body: JSON.parse(text) }; }
  catch { throw new Error(`${method} ${path}: unexpected ${res.status} response: ${text.slice(0, 1200)}`); }
}

async function shimCall(mission: ReturnType<typeof setup>, strict: string): Promise<{ result?: { isError?: boolean }; error?: unknown }> {
  const child = spawn(process.execPath, [fileURLToPath(new URL('../bin/timon-mcp.mjs', import.meta.url))], {
    env: { PATH: process.env.PATH ?? '', TIMON_HOME: process.env.TIMON_HOME, TIMON_ORCH_URL: base,
      TIMON_MISSION_ID: mission.id, TIMON_AGENT: mission.agent, TIMON_API_TOKEN: mission.token,
      TIMON_MCP_HARD_ALLOWLIST: strict },
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  const lines = readline.createInterface({ input: child.stdout });
  try {
    const answer = once(lines, 'line');
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'chat_post_message', arguments: POST_MESSAGE } })}\n`);
    const [line] = await answer;
    return JSON.parse(String(line));
  } finally {
    lines.close(); child.kill();
  }
}

function numberOfEvents(id: string) { return dbApi.listEvents(id).length; }
const postPath = (id: string) => `/api/missions/${id}/messages`;
const rulesPath = (id: string) => `/api/missions/${id}/tool-rules`;
const remoteRpc = (token: string, method: string, name?: string) => request(token, '/api/remote-mcp', 'POST', {
  jsonrpc: '2.0', id: 1, method, ...(name ? { params: { name, arguments: POST_MESSAGE } } : {}),
});

test('strict deny wins at the real REST effect, local MCP even with opt-out, and remote scoped MCP', async () => {
  const m = setup(DENIED_CHAT);
  const before = numberOfEvents(m.id);
  const rule = await request(m.token, rulesPath(m.id));
  assert.equal(rule.status, 200);
  assert.equal(rule.body.wildcard, true);
  assert.equal(rule.body.strict, true);
  assert.ok(rule.body.denied.includes('chat_post_message'));
  assert.equal((await request(m.token, postPath(m.id), 'POST', POST_MESSAGE)).status, 403);
  assert.equal((await request(m.token, `/API/MISSIONS/${m.id}/MESSAGES/`, 'POST', POST_MESSAGE)).status, 403);
  assert.equal((await shimCall(m, '1')).result?.isError, true, 'strict shim refuses');
  assert.equal((await shimCall(m, '0')).result?.isError, true, 'daemon refuses even if the local shim opted out');
  const remote = issueRemoteMcpToken({ missionId: m.id, scopes: ['chat_post_message'], issuedBy: owner.id });
  assert.deepEqual((await remoteRpc(remote.token, 'tools/list')).body.result.tools, []);
  assert.ok((await remoteRpc(remote.token, 'tools/call', 'chat_post_message')).body.error);
  assert.equal(numberOfEvents(m.id), before);

  writeFileSync(m.path, JSON.stringify(FULL));
  const allowed = await shimCall(m, '1');
  assert.equal(allowed.result?.isError, undefined, JSON.stringify(allowed));
  assert.equal(numberOfEvents(m.id), before + 1);
  assert.equal((await remoteRpc(remote.token, 'tools/list')).body.result.tools[0].name, 'chat_post_message');
  const remoteAllowed = (await remoteRpc(remote.token, 'tools/call', 'chat_post_message')).body;
  assert.equal(remoteAllowed.result.isError, undefined, JSON.stringify(remoteAllowed));
  assert.equal(numberOfEvents(m.id), before + 2);
  writeFileSync(m.path, JSON.stringify(DENIED_CHAT));
  assert.equal((await request(m.token, postPath(m.id), 'POST', POST_MESSAGE)).status, 403);
  assert.equal(numberOfEvents(m.id), before + 2, 'revocation is observed before the next effect');
});

test('invalid deny/grant shape, missing or unreadable config, and corrupt mission grants fail closed', async () => {
  const m = setup(FULL);
  const before = numberOfEvents(m.id);
  const remote = issueRemoteMcpToken({ missionId: m.id, scopes: ['chat_post_message'], issuedBy: owner.id });
  const assertBlocked = async () => {
    assert.equal((await request(m.token, rulesPath(m.id))).status, 500);
    assert.equal((await request(m.token, postPath(m.id), 'POST', POST_MESSAGE)).status, 503);
    assert.ok((await remoteRpc(remote.token, 'tools/list')).body.error);
    assert.ok((await remoteRpc(remote.token, 'tools/call', 'chat_post_message')).body.error);
    assert.equal(numberOfEvents(m.id), before);
  };
  for (const cfg of [{ ...FULL, disallowed_tools: 'mcp__timon__chat_post_message' }, { ...FULL, allowed_tools: [42] }, null]) {
    writeFileSync(m.path, JSON.stringify(cfg));
    await assertBlocked();
  }
  // A stored mission wildcard is not a reason to ignore absence of agent denies.
  db.prepare('UPDATE missions SET extra_allowed_tools = ? WHERE id = ?').run(JSON.stringify(['mcp__timon__*']), m.id);
  rmSync(m.path);
  await assertBlocked();
  mkdirSync(m.path); // a directory is not a readable JSON configuration
  await assertBlocked();
  rmSync(m.path, { recursive: true });
  writeFileSync(m.path, JSON.stringify(FULL));
  db.prepare('UPDATE missions SET extra_allowed_tools = ? WHERE id = ?').run(JSON.stringify('mcp__timon__*'), m.id);
  await assertBlocked();
});

test('direct task close and generic terminal edit require explicit matching grants before any real Kanban mutation', async () => {
  const m = setup({ allowed_tools: ['mcp__timon__kanban_update'] });
  const taskId = randomUUID();
  dbApi.createTask(taskId, 'strict test', m.agent, { ownerUserId: owner.id });
  const edit = `/api/tasks/${taskId}`;
  const close = { id: taskId, outcome: 'done', comment: 'isolated proof' };
  assert.equal((await request(m.token, '/api/tasks/close', 'POST', close)).status, 403);
  assert.equal((await request(m.token, edit, 'PUT', { status: 'DONE', done_comment: 'isolated proof' })).status, 403);
  assert.equal(dbApi.getTask(taskId)?.status, 'PENDING');
  assert.equal((await request(m.token, edit, 'PUT', { title: 'allowed title change' })).status, 200);
  assert.equal(dbApi.getTask(taskId)?.title, 'allowed title change');
  writeFileSync(m.path, JSON.stringify({ allowed_tools: ['mcp__timon__kanban_mark_as_done'] }));
  assert.equal((await request(m.token, '/api/tasks/close', 'POST', close)).status, 200);
  assert.equal(dbApi.getTask(taskId)?.status, 'DONE');
});

test('anonymous direct effects are refused and strict toolset saves cannot introduce an ungranted name', async () => {
  const m = setup({ allowed_tools: [] });
  assert.equal((await request(undefined, postPath(m.id), 'POST', POST_MESSAGE)).status, 401);
  assert.equal((await request(m.token, `/api/missions/${m.id}/mcp-toolset`, 'PUT', { names: ['chat_post_message'] })).status, 400);
  assert.equal(dbApi.getMissionMcpToolset(m.id), null);
});

test('unset strict flag preserves the legacy REST behavior', async () => {
  const m = setup({ allowed_tools: [] });
  delete process.env.TIMON_MCP_HARD_ALLOWLIST;
  try {
    assert.equal((await request(m.token, postPath(m.id), 'POST', POST_MESSAGE)).status, 201);
    assert.equal(numberOfEvents(m.id), 1);
  } finally { process.env.TIMON_MCP_HARD_ALLOWLIST = '1'; }
});
