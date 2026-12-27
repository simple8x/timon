/** One free-only policy, from the task to every inference entry (owner audit of dd56ab26).
 * Each entry point gets a negative test: a free-only scope never reaches an unproven route. */
import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { freeOnlyFor, isMarkedFreeOnly, markFreeOnly, noteRoute, requireFreeOnlyInference, type PolicyReaders } from './free-only-policy.js';
import { applyOpencodeOneShotRoute } from './strict-route.js';

const FAMILIES: Record<string, 'codex-openai' | 'claude-anthropic' | 'opencode-anonymous-free' | 'codex-responses'> = {
  codex: 'codex-openai', claude: 'claude-anthropic', opencode: 'opencode-anonymous-free', 'or-free': 'codex-responses',
};
const STRICT = { TIMON_MCP_HARD_ALLOWLIST: '1' } as NodeJS.ProcessEnv;
let seq = 0;
const uid = (prefix: string) => `${prefix}-${process.pid}-${Date.now()}-${seq++}`;

function readers(over: Partial<PolicyReaders> = {}): PolicyReaders {
  return {
    agentBackend: () => 'codex',
    familyOf: (backend) => FAMILIES[backend] ?? null,
    taskOfMission: () => null,
    task: () => null,
    missionBackend: () => null,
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

test('freeOnlyFor: every source that asked for a free route keeps the scope free-only; unknown means free-only', () => {
  assert.equal(freeOnlyFor({ agentName: 'a', missionId: uid('m') }, {}, readers()), false, 'legacy mode: no policy');
  assert.equal(freeOnlyFor({ agentName: 'a', missionId: uid('m') }, STRICT, readers()), false, 'paid everywhere');
  assert.equal(freeOnlyFor({}, { TIMON_STRICT_FREE_ONLY: '1' }, readers()), true, 'operator switch');
  assert.equal(freeOnlyFor({ agentName: 'a' }, STRICT, null), true, 'no readers');
  assert.equal(freeOnlyFor({ agentName: 'a' }, STRICT, readers({ agentBackend: () => 'opencode' })), true, 'agent declared free');
  assert.equal(freeOnlyFor({ agentName: 'a' }, STRICT, readers({ agentBackend: () => 'or-free' })), true, 'claimed free counts as asked');
  const task = uid('t');
  assert.equal(freeOnlyFor({ taskId: task }, STRICT, readers({ task: () => ({ id: task, backend_override: 'opencode' }) })), true, 'task override');
  const mission = uid('m');
  assert.equal(freeOnlyFor({ missionId: mission }, STRICT, readers({ taskOfMission: () => ({ id: task, backend_override: 'opencode' }) })), true, 'task of the mission');
  assert.equal(freeOnlyFor({ missionId: mission }, STRICT, readers({ missionBackend: () => 'opencode' })), true, 'mission override');
  markFreeOnly('task', task);
  assert.equal(freeOnlyFor({ missionId: mission }, STRICT, readers({ taskOfMission: () => ({ id: task, backend_override: 'codex' }) })), true, 'task mark outlives a rewrite');
  markFreeOnly('mission', mission);
  assert.equal(freeOnlyFor({ missionId: mission }, STRICT, readers()), true, 'mission mark');
  assert.equal(freeOnlyFor({ agentName: 'a' }, STRICT, readers({ agentBackend: () => { throw Error('db gone'); } })), true, 'unreadable');
  assert.equal(isMarkedFreeOnly('mission', '../escape'), true, 'an id that cannot be checked is free-only');
});

test('noteRoute marks a task or mission that was ever asked for a free route, and nothing else', async () => {
  await withEnv({ TIMON_MCP_HARD_ALLOWLIST: '1' }, () => {
    const paid = uid('t'), free = uid('t'), viaAgent = uid('m');
    noteRoute('task', paid, ['codex', null], 'a', readers());
    noteRoute('task', free, ['opencode', 'codex'], 'a', readers());
    noteRoute('mission', viaAgent, [], 'a', readers({ agentBackend: () => 'opencode' }));
    assert.equal(isMarkedFreeOnly('task', paid), false);
    assert.equal(isMarkedFreeOnly('task', free), true);
    assert.equal(isMarkedFreeOnly('mission', viaAgent), true);
  });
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
  await withEnv({ TIMON_MCP_HARD_ALLOWLIST: '1' }, () => {
    const base = { cwd: tmpdir(), permission_mode: 'acceptEdits' as const, skills: [], mcp_servers: [], memory_scope: 'NONE' as const };
    upsertAgent({ name: 'fo-codex', system_prompt: 't', config: { backend: 'codex', ...base } });
    upsertAgent({ name: 'fo-opencode', system_prompt: 't', config: { backend: 'opencode', ...base } });

    const task = uid('fo-task');
    dbApi.createTask(task, 'x', 'fo-codex', { backendOverride: 'opencode' });
    dbApi.setTaskLlm(task, 'codex', null);
    assert.equal(freeOnlyFor({ taskId: task }), true, 'createTask → setTaskLlm');

    const rewritten = uid('fo-task');
    dbApi.createTask(rewritten, 'x', 'fo-codex', {});
    assert.equal(freeOnlyFor({ taskId: rewritten }), false, 'a paid task stays paid');
    dbApi.setTaskLlm(rewritten, 'opencode', null);
    dbApi.setTaskLlm(rewritten, 'claude', null);
    assert.equal(freeOnlyFor({ taskId: rewritten }), true, 'opencode then claude');

    const mission = uid('fo-mission');
    dbApi.createMission(mission, 'fo-codex', 'x');
    assert.equal(freeOnlyFor({ agentName: 'fo-codex', missionId: mission }), false);
    dbApi.setMissionLlmOverrides(mission, 'opencode', null);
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
  await withEnv({ TIMON_MCP_HARD_ALLOWLIST: '1' }, () => {
    upsertAgent({ name: 'fo-series', system_prompt: 't', config: { backend: 'codex', cwd: tmpdir(), permission_mode: 'acceptEdits', skills: [], mcp_servers: [], memory_scope: 'NONE' } });
    const series = uid('fo-series');
    const task = uid('fo-series-task');
    dbApi.createTask(task, 'x', 'fo-series', { type: 'code', seriesId: series });
    assert.equal(dbApi.setSeriesLlmOverride(series, 'code', 'opencode', null), 1);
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
  const mission = uid('fo-oneshot');
  markFreeOnly('mission', mission);
  try {
    host.spawn = (() => { spawned++; throw Error('paid one-shot started'); }) as typeof host.spawn;
    await withEnv({ TIMON_MCP_HARD_ALLOWLIST: '1' }, async () => {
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
  const mission = uid('fo-sub');
  markFreeOnly('mission', mission);
  try {
    host.spawn = (() => { spawned++; throw Error('paid sub-agent started'); }) as typeof host.spawn;
    await withEnv({ TIMON_MCP_HARD_ALLOWLIST: '1' }, async () => {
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
  markFreeOnly('mission', mission);
  let ran = 0;
  await withEnv({ TIMON_MCP_HARD_ALLOWLIST: '1' }, async () => {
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
