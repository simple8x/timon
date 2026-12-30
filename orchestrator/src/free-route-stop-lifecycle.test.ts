/** Mission/task lifecycle of a stopped imposed free route (owner decision 2026-12-30: own reason,
 * task BLOCKED, no replay, no fallback, no cooldown; explicit quota and UNKNOWN told apart; no 429).
 * Real dispatcher and runner, strict off, a fake ACP `opencode` 1.19.5: no model is ever called. */
import './test-home.js';
import '../tests/helpers/paid-license.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { randomUUID } from 'node:crypto';

const linux = process.platform === 'linux';
const root = realpathSync(mkdtempSync(join(tmpdir(), 'timon-free-stop-')));
const bin = join(root, 'bin'), work = join(root, 'work');
for (const dir of [bin, work, join(root, 'home')]) mkdirSync(dir, { recursive: true });
// Mimics OpenCode 1.19.5 on its anonymous route. Mode by the prompt's last word:
//   quota   writes the provider's own ERROR line to its fresh log, then stays silent (VPS shape)
//   refuse  answers the prompt with a JSON-RPC error (a refusal with no proven cause)
//   die     exits mid-turn
//   slow    waits for a cancel, answers `cancelled`
//   other   answers ok
writeFileSync(join(bin, 'opencode'), `#!${process.execPath}
const fs = require('node:fs'), path = require('node:path');
if (process.argv[2] === '--version') { console.log('1.19.5'); process.exit(0); }
const send = (m) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\\n');
let pending = null;
require('node:readline').createInterface({ input: process.stdin }).on('line', (line) => {
  const m = JSON.parse(line);
  if (m.method === 'initialize') send({ id: m.id, result: { protocolVersion: 1, agentCapabilities: {}, authMethods: [] } });
  else if (m.method === 'session/new') {
    const model = JSON.parse(process.env.OPENCODE_CONFIG_CONTENT || '{}').model || 'anthropic/claude-sonnet';
    send({ id: m.id, result: { sessionId: 'ses-' + process.pid, configOptions: [{ id: 'model', category: 'model', currentValue: model, options: [{ value: model }] }] } });
  } else if (m.method === 'session/prompt') {
    const words = (m.params.prompt.filter((p) => p.type === 'text').pop() || { text: '' }).text.trim().split(/\\s+/);
    const mode = words[words.length - 1];
    if (mode === 'quota') {
      const dir = path.join(process.env.XDG_DATA_HOME, 'opencode', 'log');
      fs.mkdirSync(dir, { recursive: true });
      fs.appendFileSync(path.join(dir, '2026-12-30T005346.log'), 'ERROR 2026-12-30T00:53:46 +0ms service=session error=free usage limit reached\\n');
      pending = m.id;
    } else if (mode === 'refuse') send({ id: m.id, error: { code: -32603, message: 'Internal error' } });
    else if (mode === 'die') setTimeout(() => process.exit(1), 20);
    else if (mode === 'slow') pending = m.id;
    else {
      send({ method: 'session/update', params: { sessionId: m.params.sessionId, update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'ok' } } } });
      send({ id: m.id, result: { stopReason: 'end_turn' } });
      if (mode === 'die-after') setTimeout(() => process.kill(process.pid, 'SIGKILL'), 200);
    }
  } else if (m.method === 'session/cancel') {
    if (pending !== null) { send({ id: pending, result: { stopReason: 'cancelled' } }); pending = null; }
  } else if (m.id !== undefined && m.method) send({ id: m.id, result: {} });
});
`);
chmodSync(join(bin, 'opencode'), 0o755);
process.env.HOME = join(root, 'home');
process.env.PATH = `${bin}${delimiter}${process.env.PATH}`;
process.env.TIMON_STRICT_RETAINING_ROUTE_ROOTS = root;
process.env.TIMON_RESOURCE_GUARD_ENABLED = '0';
process.env.TIMON_LOAD_THRESHOLD = '1000';
delete process.env.TIMON_MCP_HARD_ALLOWLIST;
delete process.env.TIMON_STRICT_FREE_ONLY;

const { getHost } = await import('./host/index.js');
await import('../tests/helpers/claude-provider.js');
const agents = await import('./agent.js');
const { db, dbApi } = await import('./db.js');
const { startDispatcher, reconcileOrphanedTasks, requeueBackendBlockedTasks } = await import('./dispatcher.js');
const { isBackendCoolingDown } = await import('./backend-fallback.js');
const { requeueRecentSystemDeaths } = await import('./wake.js');

const launches: string[] = [];
const host = getHost(), realSpawn = host.spawn.bind(host);
host.spawn = ((cmd: string, args: readonly string[], opts: { env?: NodeJS.ProcessEnv }) => {
  if (args.includes('acp')) launches.push(JSON.parse(opts.env?.OPENCODE_CONFIG_CONTENT ?? '{}').model ?? 'paid');
  return realSpawn(cmd, args as string[], opts as never);
}) as typeof host.spawn;

const base = { cwd: work, permission_mode: 'acceptEdits' as const, skills: [], mcp_servers: [], memory_scope: 'NONE' as const };
agents.upsertAgent({ name: 'fs.free', system_prompt: 't', config: { backend: 'opencode', model: 'opencode/free-model', ...base } });
agents.upsertAgent({ name: 'fs.paid', system_prompt: 't', config: { backend: 'opencode', model: 'anthropic/claude-sonnet', ...base } });

const settle = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(done: () => boolean, ms = 15_000): Promise<void> {
  const end = Date.now() + ms;
  while (!done() && Date.now() < end) await settle(25);
  assert.ok(done(), 'timed out');
}
const missionsOf = (taskId: string) => (db.prepare(`SELECT id FROM missions WHERE json_extract(source_meta, '$.task_id') = ? ORDER BY started_at`).all(taskId) as { id: string }[]).map((r) => r.id);
const failedResults = (missionId: string) => (db.prepare(`SELECT payload FROM events WHERE mission_id = ? AND type = 'result'`).all(missionId) as { payload: string }[])
  .map((r) => JSON.parse(r.payload) as Record<string, unknown>).filter((p) => p.is_error === true);

async function runTask(agent: string, word: string) {
  const taskId = randomUUID();
  const before = launches.length;
  dbApi.createTask(taskId, `free route ${word}`, agent, { type: 'chore', description: `say ${word}` });
  const stop = startDispatcher(40);
  try {
    await until(() => missionsOf(taskId).length > 0 && dbApi.getMission(missionsOf(taskId)[0]!)?.status !== 'running');
    await until(() => dbApi.getTask(taskId)?.status !== 'IN_PROGRESS');
    await settle(600); // a requeue or a respawn would show here
  } finally { stop(); }
  const missions = missionsOf(taskId);
  return { task: dbApi.getTask(taskId)!, missions, mission: dbApi.getMission(missions[0]!)!, spawned: launches.length - before };
}

test('explicit quota in the provider\'s own log: free_route_quota, one failed result, task BLOCKED, no cooldown, replay, fallback or respawn', { skip: !linux }, async () => {
  const r = await runTask('fs.free', 'quota');
  assert.equal(r.mission.interrupted_reason, 'free_route_quota');
  assert.equal(r.task.status, 'BLOCKED');
  assert.equal(r.task.interrupted_reason, 'free_route_quota');
  assert.doesNotMatch(r.task.blocked_reason ?? '', /\b429\b/);
  assert.equal(r.missions.length, 1, 'no second mission (replay or fallback)');
  assert.equal(r.spawned, 1, 'exactly one provider process');
  assert.equal(failedResults(r.mission.id).length, 1, 'exactly one ERROR result');
  assert.equal(isBackendCoolingDown('opencode'), false, 'no invented cooldown');
  assert.equal(requeueRecentSystemDeaths(), 0, 'startup recovery does not replay it');
  assert.equal(dbApi.getTask(r.task.id)!.status, 'BLOCKED');
});

test('a refusal with no proven cause: free_route_unknown (never quota), task BLOCKED, nothing replayed', { skip: !linux }, async () => {
  const r = await runTask('fs.free', 'refuse');
  assert.equal(r.mission.interrupted_reason, 'free_route_unknown');
  assert.equal(r.task.status, 'BLOCKED');
  assert.equal(r.missions.length, 1);
  assert.equal(r.spawned, 1);
  assert.equal(failedResults(r.mission.id).length, 1);
  assert.equal(isBackendCoolingDown('opencode'), false);
  assert.equal(requeueRecentSystemDeaths(), 0);
});

test('an exit mid-turn with no quota line: free_route_unknown, task BLOCKED, nothing replayed', { skip: !linux }, async () => {
  const r = await runTask('fs.free', 'die');
  assert.equal(r.mission.interrupted_reason, 'free_route_unknown');
  assert.equal(r.task.status, 'BLOCKED');
  assert.equal(r.missions.length, 1);
  assert.equal(r.spawned, 1);
  assert.equal(failedResults(r.mission.id).length, 1);
});

test('a stop the user asks for stays the user\'s (not a free-route stop)', { skip: !linux }, async () => {
  const id = await agents.spawnAgent('fs.free', 'please wait slow');
  await until(() => agents.missionTurnActive(id));
  agents.killAgent(id, { source: 'test' } as never);
  await until(() => dbApi.getMission(id)?.status !== 'running');
  const reason = dbApi.getMission(id)!.interrupted_reason ?? '';
  assert.doesNotMatch(reason, /^free_route_/);
});

test('an ordinary (paid route) mission keeps its old lifecycle: a refused turn is no free-route stop', { skip: !linux }, async () => {
  const before = launches.length;
  const id = await agents.spawnAgent('fs.paid', 'please refuse');
  await until(() => failedResults(id).length > 0 && !agents.missionTurnActive(id));
  await settle(300);
  const row = dbApi.getMission(id)!;
  assert.doesNotMatch(row.interrupted_reason ?? '', /^free_route_/);
  assert.equal(row.status, 'running', 'the paid session is not ended by the free-route rule');
  assert.equal(launches.length - before, 1);
  agents.killAgent(id, { source: 'test' } as never);
  await until(() => dbApi.getMission(id)?.status !== 'running');
});


test('boot orphan: persisted free quota survives textual autopsy; no backend requeue', { skip: !linux }, async () => {
  const taskId = randomUUID(), missionId = randomUUID();
  dbApi.createTask(taskId, 'orphan', 'fs.free', { type: 'chore' });
  dbApi.createMission(missionId, 'fs.free', 'orphan', { channel: 'dispatcher', meta: { task_id: taskId } });
  dbApi.assignTaskMission(taskId, missionId);
  dbApi.setMissionInterrupted(missionId, 'free_route_quota');
  dbApi.insertEvent(missionId, 'result', { type: 'result', is_error: true, error: 'free usage limit reached' });
  assert.equal(dbApi.detectMissionDeathSignal(missionId)?.reason, 'rate_limit');
  assert.equal(dbApi.finishMission(missionId, 'failed', 1, 'crash'), 'free_route_quota');
  await reconcileOrphanedTasks();
  const row = dbApi.getTask(taskId)!;
  assert.equal(row.status, 'BLOCKED');
  assert.equal(row.interrupted_reason, 'free_route_quota');
  assert.equal(requeueRecentSystemDeaths(), 0);
  assert.equal(requeueBackendBlockedTasks(Date.now() + 86_400_000), 0);
  assert.equal(isBackendCoolingDown('opencode'), false);
});

test('boot orphan without diagnostic stays UNKNOWN and never respawns', { skip: !linux }, async () => {
  const taskId = randomUUID(), missionId = randomUUID();
  dbApi.createTask(taskId, 'crashed orphan', 'fs.free', { type: 'chore' });
  dbApi.createMission(missionId, 'fs.free', 'orphan', { channel: 'dispatcher', meta: { task_id: taskId } });
  dbApi.assignTaskMission(taskId, missionId);
  assert.equal(dbApi.finishMission(missionId, 'terminated', 1, 'crash'), 'free_route_unknown');
  await reconcileOrphanedTasks();
  assert.equal(dbApi.getTask(taskId)!.status, 'BLOCKED');
  assert.equal(dbApi.getTask(taskId)!.interrupted_reason, 'free_route_unknown');
  assert.equal(requeueRecentSystemDeaths(), 0);
});

test('free one-shot observes explicit quota and rejects without retry', { skip: !linux }, async () => {
  const { oneShotPrompt } = await import('./summary.js');
  const before = launches.length;
  await assert.rejects(oneShotPrompt('fs.free', { ...base, backend: 'opencode', model: 'opencode/free-model' }, 'say quota', 't', undefined, 8000), /free usage limit reached/i);
  assert.equal(launches.length - before, 1);
});

test('a user STOP on an unfinished free-only task between turns cannot requeue it', { skip: !linux }, async () => {
  const taskId = randomUUID();
  const before = launches.length;
  dbApi.createTask(taskId, 'free route user stop', 'fs.free', { type: 'chore', description: 'say okay' });
  const stop = startDispatcher(40);
  try {
    await until(() => missionsOf(taskId).length === 1 && !agents.missionTurnActive(missionsOf(taskId)[0]!)
      && db.prepare("SELECT id FROM events WHERE mission_id = ? AND type = 'result'").get(missionsOf(taskId)[0]!) != null);
    const id = missionsOf(taskId)[0]!;
    assert.equal(dbApi.getTask(taskId)!.status, 'IN_PROGRESS');
    assert.equal(agents.killAgent(id, { source: 'test user STOP' }), 'killed');
    await until(() => dbApi.getMission(id)!.status !== 'running');
    await until(() => dbApi.getTask(taskId)!.status !== 'IN_PROGRESS');
    assert.equal(dbApi.getMission(id)!.interrupted_reason, 'killed', 'manual STOP retains its existing mission diagnosis');
    assert.equal(dbApi.getTask(taskId)!.status, 'BLOCKED', 'STOP must not requeue an unfinished free-only task');
    assert.equal(requeueRecentSystemDeaths(), 0);
    assert.equal(requeueBackendBlockedTasks(Date.now() + 86_400_000), 0);
    assert.equal(launches.length - before, 1);
  } finally { stop(); }
});


test('unexpected process death after a successful turn does not requeue the unfinished free-only task', { skip: !linux }, async () => {
  const r = await runTask('fs.free', 'die-after');
  assert.equal(r.mission.interrupted_reason, 'free_route_unknown');
  assert.equal(r.task.status, 'BLOCKED');
  assert.equal(r.missions.length, 1);
  assert.equal(r.spawned, 1);
  assert.equal(failedResults(r.mission.id).length, 0, 'do not invent an error result for an already completed turn');
  assert.equal(requeueRecentSystemDeaths(), 0);
});
