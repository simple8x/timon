/** One free-only policy, from the task to every inference entry (owner audit of dd56ab26).
 * Each entry point gets a negative test: a free-only scope never reaches an unproven route. */
import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { freeOnlyFor, requireFreeOnlyInference, type PolicyReaders } from './free-only-policy.js';
import { applyOpencodeOneShotRoute } from './strict-route.js';

const FAMILIES: Record<string, 'codex-openai' | 'claude-anthropic' | 'opencode-anonymous-free' | 'codex-responses'> = {
  codex: 'codex-openai', claude: 'claude-anthropic', opencode: 'opencode-anonymous-free', 'or-free': 'codex-responses',
};
const PLAIN = {} as NodeJS.ProcessEnv;
let seq = 0;
const uid = (prefix: string) => `${prefix}-${process.pid}-${Date.now()}-${seq++}`;

function readers(over: Partial<PolicyReaders> = {}): PolicyReaders {
  return {
    agentRoute: () => ({ backend: 'codex', model: null }),
    familyOf: (backend) => FAMILIES[backend] ?? null,
    mission: () => null,
    task: () => null,
    ...over,
  };
}

async function withEnv<T>(vars: Record<string, string | undefined>, body: () => Promise<T> | T): Promise<T> {
  const saved = Object.fromEntries(Object.keys(vars).map((key) => [key, process.env[key]]));
  for (const [key, value] of Object.entries(vars)) value === undefined ? delete process.env[key] : process.env[key] = value;
  try { return await body(); } finally {
    for (const [key, value] of Object.entries(saved)) value === undefined ? delete process.env[key] : process.env[key] = value;
  }
}

test('freeOnlyFor: every source that asked for a free route keeps the scope free-only, strict or not; unknown means free-only', () => {
  assert.equal(freeOnlyFor({ agentName: 'a', missionId: uid('m') }, PLAIN, readers()), false, 'paid everywhere');
  assert.equal(freeOnlyFor({}, { TIMON_STRICT_FREE_ONLY: '1' }, readers()), true, 'operator switch');
  assert.equal(freeOnlyFor({ agentName: 'a' }, PLAIN, null), true, 'no readers');
  assert.equal(freeOnlyFor({ agentName: 'a' }, PLAIN, readers({ agentRoute: () => ({ backend: 'opencode', model: 'opencode/free-model' }) })), true, 'agent declared free');
  assert.equal(freeOnlyFor({ agentName: 'a' }, PLAIN, readers({ agentRoute: () => ({ backend: 'or-free', model: null }) })), true, 'claimed free counts as asked');
  assert.equal(freeOnlyFor({ taskId: 't' }, PLAIN, readers({ task: () => ({ backend_override: 'opencode', model_override: 'opencode/free-model' }) })), true, 'task override');
  assert.equal(freeOnlyFor({ taskId: 't' }, PLAIN, readers({ task: () => ({ free_only: 1, backend_override: 'codex' }) })), true, 'task record outlives a rewrite');
  assert.equal(freeOnlyFor({ missionId: 'm' }, PLAIN, readers({ mission: () => ({ free_only: 1 }) })), true, 'mission record');
  assert.equal(freeOnlyFor({ missionId: 'm' }, PLAIN, readers({ mission: () => ({ backend_override: 'opencode', model_override: 'opencode/free-model' }) })), true, 'mission override');
  assert.equal(freeOnlyFor({ missionId: 'm' }, PLAIN, readers({ mission: () => ({ task_id: 't' }), task: () => ({ free_only: 1 }) })), true, 'task named by the mission');
  assert.equal(freeOnlyFor({ agentName: 'a' }, PLAIN, readers({ agentRoute: () => { throw Error('db gone'); } })), true, 'unreadable');
  // Opencode on another provider's model, or its configured default, is an ordinary request.
  assert.equal(freeOnlyFor({ agentName: 'a' }, PLAIN, readers({ agentRoute: () => ({ backend: 'opencode', model: 'anthropic/claude' }) })), false, 'opencode, paid provider');
  assert.equal(freeOnlyFor({ agentName: 'a' }, PLAIN, readers({ agentRoute: () => ({ backend: 'opencode', model: null }) })), false, 'opencode default model');
  assert.equal(freeOnlyFor({ agentName: 'a', taskId: 't' }, PLAIN, readers({ task: () => ({ backend_override: 'opencode', model_override: null }), agentRoute: () => ({ backend: 'codex', model: 'opencode/free-model' }) })), true, 'task on opencode, model from its agent');
});

test('requireFreeOnlyInference: a free-only scope takes only a route proven free before any request', async () => {
  await withEnv({ TIMON_STRICT_FREE_ONLY: '1' }, () => {
    for (const family of [null, 'codex-openai', 'claude-anthropic', 'codex-responses'] as const) {
      assert.throws(() => requireFreeOnlyInference({}, family, 'probe'), /free-only probe.*nothing is sent/);
    }
    assert.equal(requireFreeOnlyInference({}, 'opencode-anonymous-free', 'probe'), true);
  });
});

/** The daemon's own hooks: real db writes, before any spawn, keep what was asked. */
test('db: task creation, task/series LLM changes, mission creation and mission overrides all record a free request', async () => {
  await import('../tests/helpers/claude-provider.js');
  const { upsertAgent } = await import('./agent.js');
  const { dbApi } = await import('./db.js');
  await withEnv({ TIMON_MCP_HARD_ALLOWLIST: undefined }, () => {
    const base = { cwd: tmpdir(), permission_mode: 'acceptEdits' as const, skills: [], mcp_servers: [], memory_scope: 'NONE' as const };
    upsertAgent({ name: 'fo-codex', system_prompt: 't', config: { backend: 'codex', ...base } });
    upsertAgent({ name: 'fo-opencode', system_prompt: 't', config: { backend: 'opencode', model: 'opencode/free-model', ...base } });

    const task = uid('fo-task');
    dbApi.createTask(task, 'x', 'fo-codex', { backendOverride: 'opencode', modelOverride: 'opencode/free-model' });
    dbApi.setTaskLlm(task, 'codex', null);
    assert.equal(freeOnlyFor({ taskId: task }), true, 'createTask → setTaskLlm');

    const rewritten = uid('fo-task');
    dbApi.createTask(rewritten, 'x', 'fo-codex', {});
    assert.equal(freeOnlyFor({ taskId: rewritten }), false, 'a paid task stays paid');
    dbApi.setTaskLlm(rewritten, 'opencode', 'opencode/free-model');
    dbApi.setTaskLlm(rewritten, 'claude', null);
    assert.equal(freeOnlyFor({ taskId: rewritten }), true, 'opencode then claude');

    const mission = uid('fo-mission');
    dbApi.createMission(mission, 'fo-codex', 'x');
    assert.equal(freeOnlyFor({ agentName: 'fo-codex', missionId: mission }), false);
    dbApi.setMissionLlmOverrides(mission, 'opencode', 'opencode/free-model');
    dbApi.setMissionLlmOverrides(mission, 'codex', null);
    assert.equal(freeOnlyFor({ agentName: 'fo-codex', missionId: mission }), true, 'mission override then a fallback');

    const born = uid('fo-mission');
    dbApi.createMission(born, 'fo-opencode', 'x');
    upsertAgent({ name: 'fo-opencode', system_prompt: 't', config: { backend: 'codex', ...base } });
    assert.equal(freeOnlyFor({ agentName: 'fo-opencode', missionId: born }), true, 'agent reconfigured after the mission was created');
  });
});

test('db: a series LLM switch records the free request of each task it rewrites', async () => {
  await import('../tests/helpers/claude-provider.js');
  const { dbApi } = await import('./db.js');
  const { upsertAgent } = await import('./agent.js');
  await withEnv({ TIMON_MCP_HARD_ALLOWLIST: undefined }, () => {
    upsertAgent({ name: 'fo-series', system_prompt: 't', config: { backend: 'codex', cwd: tmpdir(), permission_mode: 'acceptEdits', skills: [], mcp_servers: [], memory_scope: 'NONE' } });
    const series = uid('fo-series');
    const task = uid('fo-series-task');
    dbApi.createTask(task, 'x', 'fo-series', { type: 'code', seriesId: series });
    assert.equal(dbApi.setSeriesLlmOverride(series, 'code', 'opencode', 'opencode/free-model'), 1);
    assert.equal(dbApi.setSeriesLlmOverride(series, 'code', 'codex', null), 1);
    assert.equal(freeOnlyFor({ taskId: task }), true);
  });
});

test('one-shot: a mission-scoped daemon prompt (summary, memory) of a free-only mission is refused before any spawn', async () => {
  await import('../tests/helpers/claude-provider.js');
  await import('./agent.js');
  const { oneShotPrompt } = await import('./summary.js');
  const { getHost } = await import('./host/index.js');
  const host = getHost(), original = host.spawn;
  let spawned = 0;
  const { dbApi } = await import('./db.js');
  const mission = uid('fo-oneshot');
  dbApi.createMission(mission, 'fo-summary', 'x');
  dbApi.markMissionFreeOnly(mission);
  try {
    host.spawn = (() => { spawned++; throw Error('paid one-shot started'); }) as typeof host.spawn;
    await withEnv({ TIMON_MCP_HARD_ALLOWLIST: undefined }, async () => {
      await assert.rejects(oneShotPrompt('fo-summary', { backend: 'claude', model: 'sonnet', cwd: tmpdir() } as never, 'p', 's', undefined, undefined, { missionId: mission }), /free-only one-shot/);
    });
    assert.equal(spawned, 0);
  } finally { host.spawn = original; }
});

test('sub-agent: a free-only mission\'s sub-agent prompt is refused before any spawn', async () => {
  await import('../tests/helpers/claude-provider.js');
  await import('./agent.js');
  const { runMinimalPrompt } = await import('./plugins-bundled/missions/subagent-runner.js');
  const { getHost } = await import('./host/index.js');
  const host = getHost(), original = host.spawn;
  let spawned = 0;
  const { dbApi } = await import('./db.js');
  const mission = uid('fo-sub');
  dbApi.createMission(mission, 'fo-sub', 'x');
  dbApi.markMissionFreeOnly(mission);
  try {
    host.spawn = (() => { spawned++; throw Error('paid sub-agent started'); }) as typeof host.spawn;
    await withEnv({ TIMON_MCP_HARD_ALLOWLIST: undefined }, async () => {
      await assert.rejects(runMinimalPrompt({ backend: 'claude', model: 'sonnet', prompt: 'p', instructions: 's', missionId: mission } as never, new AbortController().signal), /free-only sub-agent/);
    });
    assert.equal(spawned, 0);
  } finally { host.spawn = original; }
});

test('native compaction: a free-only mission is never compacted through an unproven route', async () => {
  await import('../tests/helpers/claude-provider.js');
  await import('./agent.js');
  const { defaultCompactDeps } = await import('./mission-compact.js');
  const { dbApi } = await import('./db.js');
  const mission = uid('fo-compact');
  dbApi.createMission(mission, 'fo-compactor', 'x');
  dbApi.markMissionFreeOnly(mission);
  let ran = 0;
  await withEnv({ TIMON_MCP_HARD_ALLOWLIST: undefined }, async () => {
    await assert.rejects(Promise.resolve().then(() => defaultCompactDeps().runNativeCompact!(mission, 'claude', (() => { ran++; }) as never, 1_000, new AbortController().signal)), /free-only native compaction/);
  });
  assert.equal(ran, 0);
});

test('mission turn: under the operator switch a mission on a paid route is refused before any spawn (read-only and remote too)', async () => {
  process.env.TIMON_RESOURCE_GUARD_ENABLED = '0';
  await import('../tests/helpers/claude-provider.js');
  const { spawnAgent, upsertAgent } = await import('./agent.js');
  const { getHost } = await import('./host/index.js');
  const host = getHost(), original = host.spawn;
  let spawned = 0;
  try {
    host.spawn = (() => { spawned++; throw Error('paid mission started'); }) as typeof host.spawn;
    for (const permission_mode of ['acceptEdits', 'plan'] as const) {
      upsertAgent({ name: `fo-turn-${permission_mode}`, system_prompt: 't', config: { backend: 'claude', cwd: tmpdir(), permission_mode, skills: [], mcp_servers: [], memory_scope: 'NONE' } });
      await withEnv({ TIMON_STRICT_FREE_ONLY: '1', TIMON_MCP_HARD_ALLOWLIST: undefined }, async () => {
        await assert.rejects(spawnAgent(`fo-turn-${permission_mode}`, 'hello'), /free-only mission/);
      });
    }
    assert.equal(spawned, 0);
  } finally { host.spawn = original; }
});

test('one-shot opencode route: a fresh home per call, tools denied, home removed after', () => {
  const home = mkdtempSync(join(tmpdir(), 'fo-home-'));
  const env: NodeJS.ProcessEnv = {};
  const cleanup = applyOpencodeOneShotRoute(env, 'opencode/free-model', ['acp'], home, { home: () => home, platform: 'linux', retainingRoots: () => home });
  const content = JSON.parse(env.OPENCODE_CONFIG_CONTENT!);
  assert.deepEqual(content.permission, { '*': 'deny', invalid: 'allow' });
  assert.deepEqual(content.enabled_providers, ['opencode']);
  assert.equal(env.OPENCODE_AUTH_CONTENT, '{}');
  const scratch = String(env.XDG_CONFIG_HOME);
  assert.ok(existsSync(scratch));
  cleanup();
  assert.equal(existsSync(scratch), false);
  assert.throws(() => applyOpencodeOneShotRoute({}, 'openrouter/x:free', ['acp'], home, { home: () => home, platform: 'linux', retainingRoots: () => home }), /opencode|model/i);
  // The anonymous route may retain prompts: a project the operator did not list sends nothing.
  assert.throws(() => applyOpencodeOneShotRoute({}, 'opencode/free-model', ['acp'], home, { home: () => home, platform: 'linux', retainingRoots: () => '' }), /retain/);
});

test('db: the free-only record is never cleared, a policy that cannot answer records free-only, every writer is covered, a failed record fails the change', async () => {
  await import('../tests/helpers/claude-provider.js');
  const { upsertAgent } = await import('./agent.js');
  const { db, dbApi, setRoutePolicy } = await import('./db.js');
  const { backendAsksFree } = await import('./free-only-policy.js');
  const base = { cwd: tmpdir(), permission_mode: 'acceptEdits' as const, skills: [], mcp_servers: [], memory_scope: 'NONE' as const };
  upsertAgent({ name: 'fo-paid', system_prompt: 't', config: { backend: 'codex', ...base } });
  upsertAgent({ name: 'fo-free', system_prompt: 't', config: { backend: 'opencode', model: 'opencode/free-model', ...base } });
  const freeOnlyOf = (table: 'tasks' | 'missions', id: string) => (db.prepare(`SELECT free_only FROM ${table} WHERE id = ?`).get(id) as { free_only: number }).free_only;

  const task = uid('fo-sticky');
  dbApi.createTask(task, 'x', 'fo-free', {});
  assert.equal(freeOnlyOf('tasks', task), 1, 'agent on a free route at creation');
  assert.throws(() => db.prepare(`UPDATE tasks SET free_only = 0 WHERE id = ?`).run(task), /cannot be cleared/);

  const reassigned = uid('fo-reassign');
  dbApi.createTask(reassigned, 'x', 'fo-paid', {});
  assert.equal(freeOnlyOf('tasks', reassigned), 0);
  db.prepare(`UPDATE tasks SET agent_name = 'fo-free' WHERE id = ?`).run(reassigned);
  db.prepare(`UPDATE tasks SET agent_name = 'fo-paid' WHERE id = ?`).run(reassigned);
  assert.equal(freeOnlyOf('tasks', reassigned), 1, 'any writer of the agent column (kanban update) is recorded');

  const mission = uid('fo-mission-insert');
  dbApi.createMission(mission, 'fo-paid', 'x', { channel: 'dispatcher', meta: { task_id: task } });
  assert.equal(freeOnlyOf('missions', mission), 1, 'a mission inherits its task before its first spawn');
  const linked = uid('fo-mission-link');
  dbApi.createMission(linked, 'fo-paid', 'x');
  db.prepare(`UPDATE tasks SET mission_id = ? WHERE id = ?`).run(linked, task);
  assert.equal(freeOnlyOf('missions', linked), 1, 'a task linked to a mission hands its record over');

  const policyDown = uid('fo-down');
  dbApi.createTask(policyDown, 'x', 'fo-paid', {});
  setRoutePolicy({ backendFree: () => { throw Error('registry unreadable'); }, agentFree: () => { throw Error('registry unreadable'); } });
  try { dbApi.setTaskLlm(policyDown, 'codex', null); } finally {
    setRoutePolicy({ backendFree: (b, m) => backendAsksFree(b, m), agentFree: () => false });
  }
  assert.equal(freeOnlyOf('tasks', policyDown), 1, 'cannot tell: free-only');

  const fresh = uid('fo-atomic');
  dbApi.createTask(fresh, 'x', 'fo-paid', {});
  db.exec(`CREATE TEMP TRIGGER fo_fail_write BEFORE UPDATE OF free_only ON tasks BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`);
  try {
    assert.throws(() => dbApi.setTaskLlm(fresh, 'opencode', 'opencode/free-model'), /disk I\/O error/, 'the record cannot be written: the change fails');
  } finally { db.exec(`DROP TRIGGER fo_fail_write`); }
  assert.equal(dbApi.getTask(fresh)?.backend_override ?? null, null, 'nothing changed');
});
