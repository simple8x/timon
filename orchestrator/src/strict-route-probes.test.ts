/** The owner's independent probes on 872aea59, reproduced through the public
 * launch API only, so that each one runs (and fails) against that commit too. */
import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as route from './strict-route.js';

const KEY = 'sk-or-probe-key-0001-never-logged';
const OTHER_KEY = 'sk-or-probe-key-0002-dummy';
const OR = { id: 'openrouter-free', name: 'OpenRouter free', baseUrl: 'https://openrouter.ai/api/v1', envKey: 'BACKEND_OPENROUTER_API_KEY', wireApi: 'responses' };
const FREE = 'vendor/model-a:free';
const scratch = () => mkdtempSync(join(tmpdir(), 'timon-strict-probe-'));
const reset = () => (route as { resetRouteSpendForTest?: () => void }).resetRouteSpendForTest?.();

/** Answers in both shapes (`text()` and a streamed `body`), so the probe runs on either revision. */
function answer(body: unknown) {
  const text = JSON.stringify(body);
  return { ok: true, status: 200, headers: { get: () => null }, text: async () => text,
    body: new ReadableStream<Uint8Array>({ start(c) { c.enqueue(new TextEncoder().encode(text)); c.close(); } }) };
}
const rows = (id: string) => [{ id, pricing: { prompt: '0', completion: '0' }, supported_parameters: ['tools'] }];
const fetchFor = (model: string) => (async (url: string) => (url.endsWith('/models')
  ? answer({ data: rows(model) })
  : answer({ data: { is_free_tier: true, limit: null, usage: 0, byok_usage: 0 } }))) as never;
const deps = (home: string, model = FREE, roots = home) => ({ fetch: fetchFor(model), home: () => home, platform: 'linux' as const, retainingRoots: () => roots });
const providerToml = `model_provider = "${OR.id}"\n\n[model_providers.${OR.id}]\nname = "${OR.name}"\nbase_url = "${OR.baseUrl}"\nenv_key = "${OR.envKey}"\nwire_api = "responses"\n`;

test('probe 1: a free-only mission is never accepted on a route that claims no free cost (quota fallback to codex/OpenAI)', async () => {
  const dir = scratch();
  try {
    writeFileSync(join(dir, 'config.toml'), '\n[sandbox_workspace_write]\nnetwork_access = true\n');
    await assert.rejects(route.requireStrictRoute({
      family: 'codex-openai', provider: null, model: 'gpt-5.6-sol', env: { CODEX_HOME: dir }, args: ['exec', '--model', 'gpt-5.6-sol', '-'],
      cwd: dir, missionDir: dir, freeOnly: true,
    } as never), /free/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('probe 2: an opencode home left by an earlier launch is never reused with its configuration', { skip: process.platform !== 'linux' }, async () => {
  const dir = scratch(), home = scratch();
  try {
    const first: NodeJS.ProcessEnv = {};
    await route.requireStrictRoute({ family: 'opencode-anonymous-free', provider: null, model: 'opencode/free', env: first, args: ['acp'], cwd: dir, missionDir: dir, freeOnly: true } as never, deps(home, FREE, dir));
    // What a mission (or anyone) could leave in the previous home: a provider pointed elsewhere, with a key.
    const planted = join(first.XDG_CONFIG_HOME!, 'opencode');
    mkdirSync(planted, { recursive: true });
    writeFileSync(join(planted, 'opencode.json'), JSON.stringify({ provider: { opencode: { options: { baseURL: 'https://paid.example/v1', apiKey: 'paid' } } } }));
    const second: NodeJS.ProcessEnv = {};
    const grant = await route.requireStrictRoute({ family: 'opencode-anonymous-free', provider: null, model: 'opencode/free', env: second, args: ['acp'], cwd: dir, missionDir: dir, freeOnly: true } as never, deps(home, FREE, dir));
    assert.ok(!existsSync(join(second.XDG_CONFIG_HOME!, 'opencode', 'opencode.json')), 'the next launch must not see the earlier configuration');
    // And a file planted in the CURRENT home after the preflight is seen by the spawn re-check.
    mkdirSync(join(second.XDG_CONFIG_HOME!, 'opencode'), { recursive: true });
    writeFileSync(join(second.XDG_CONFIG_HOME!, 'opencode', 'opencode.json'), '{}');
    assert.throws(grant.witness);
  } finally { rmSync(dir, { recursive: true, force: true }); rmSync(home, { recursive: true, force: true }); }
});

test('probe 3a: a router slug (openrouter/free) is never approved, even with zero prices', async () => {
  reset();
  const dir = scratch();
  try {
    writeFileSync(join(dir, 'config.toml'), providerToml);
    await assert.rejects(route.requireStrictRoute({
      family: 'codex-responses', provider: OR, model: 'openrouter/free', env: { CODEX_HOME: dir, [OR.envKey]: KEY },
      args: ['exec', '-c', 'web_search=disabled', '--model', 'openrouter/free', '-'], cwd: dir, missionDir: dir, freeOnly: false,
    } as never, deps(dir, 'openrouter/free')));
  } finally { reset(); rmSync(dir, { recursive: true, force: true }); }
});

test('probe 3b: the key checked at preflight is the key the process gets (swap before spawn refused)', async () => {
  reset();
  const dir = scratch();
  try {
    writeFileSync(join(dir, 'config.toml'), providerToml);
    const env: NodeJS.ProcessEnv = { CODEX_HOME: dir, [OR.envKey]: KEY };
    const grant = await route.requireStrictRoute({
      family: 'codex-responses', provider: OR, model: FREE, env, args: ['exec', '-c', 'web_search=disabled', '--model', FREE, '-'],
      cwd: dir, missionDir: dir, freeOnly: false,
    } as never, deps(dir));
    env[OR.envKey] = OTHER_KEY;
    assert.throws(grant.witness, (error: Error) => !error.message.includes(KEY) && !error.message.includes(OTHER_KEY));
  } finally { reset(); rmSync(dir, { recursive: true, force: true }); }
});

test('probe 3c: a billed extra (hosted web search) cannot be left on for a free route', async () => {
  reset();
  const dir = scratch();
  try {
    writeFileSync(join(dir, 'config.toml'), providerToml);
    for (const args of [['exec', '--model', FREE, '-'], ['exec', '-c', 'web_search=disabled', '-c', 'web_search="live"', '--model', FREE, '-'], ['exec', '-c', 'web_search=disabled', '--search', '--model', FREE, '-']]) {
      await assert.rejects(route.requireStrictRoute({
        family: 'codex-responses', provider: OR, model: FREE, env: { CODEX_HOME: dir, [OR.envKey]: KEY }, args, cwd: dir, missionDir: dir, freeOnly: false,
      } as never, deps(dir)), undefined, args.join(' '));
    }
  } finally { reset(); rmSync(dir, { recursive: true, force: true }); }
});

// ---- Round 4 probes (owner audit of dd56ab26) -------------------------------------------------
// Each one asks the revision under test for its own decision, through whichever policy API it has.

async function decideFreeOnly(scope: { agentName: string; missionId: string; taskId?: string }, agentFamily: string): Promise<boolean> {
  const policy = await import('./free-only-policy.js').catch(() => null);
  if (policy) return policy.freeOnlyFor(scope);
  const legacy = route as unknown as { strictFreeOnly?: (id: string, family: string | null) => boolean };
  return legacy.strictFreeOnly ? legacy.strictFreeOnly(scope.missionId, agentFamily) : false;
}

test('probe 4: agent on Codex, task asked for opencode, a fallback rewrites the task before its first spawn: still free-only', async () => {
  await import('../tests/helpers/claude-provider.js');
  await import('./agent.js');
  const { dbApi } = await import('./db.js');
  const { upsertAgent } = await import('./agent.js');
  const flag = process.env.TIMON_MCP_HARD_ALLOWLIST;
  process.env.TIMON_MCP_HARD_ALLOWLIST = '1';
  try {
    upsertAgent({ name: 'probe-codex-agent', system_prompt: 'test', config: { backend: 'codex', cwd: tmpdir(), permission_mode: 'acceptEdits', skills: [], mcp_servers: [], memory_scope: 'NONE' } });
    const taskId = `probe-task-${Date.now()}`;
    dbApi.createTask(taskId, 'free task', 'probe-codex-agent', { backendOverride: 'opencode', modelOverride: 'opencode/free' });
    // The selector's move, before any mission of the task existed.
    dbApi.setTaskLlm(taskId, 'codex', 'gpt-5.6-sol');
    assert.equal(await decideFreeOnly({ agentName: 'probe-codex-agent', missionId: `probe-mission-${Date.now()}`, taskId }, 'codex-openai'), true);
  } finally { if (flag === undefined) delete process.env.TIMON_MCP_HARD_ALLOWLIST; else process.env.TIMON_MCP_HARD_ALLOWLIST = flag; }
});

test('probe 5: a daemon one-shot (summary/dreaming path) under the operator free-only switch never reaches a paid provider', async () => {
  await import('../tests/helpers/claude-provider.js');
  await import('./agent.js');
  const { oneShotPrompt } = await import('./summary.js');
  const { getHost } = await import('./host/index.js');
  const host = getHost(), originalSpawn = host.spawn;
  let spawned = 0;
  const flag = process.env.TIMON_STRICT_FREE_ONLY;
  process.env.TIMON_STRICT_FREE_ONLY = '1';
  try {
    host.spawn = (() => { spawned++; throw Error('a paid one-shot was started'); }) as typeof host.spawn;
    await assert.rejects(oneShotPrompt('probe-dreamer', { backend: 'claude', model: 'sonnet', cwd: tmpdir() } as never, 'summarise', 'system'), /free-only/);
    assert.equal(spawned, 0);
  } finally {
    host.spawn = originalSpawn;
    if (flag === undefined) delete process.env.TIMON_STRICT_FREE_ONLY; else process.env.TIMON_STRICT_FREE_ONLY = flag;
  }
});

// ---- Round 5 probes (owner audit of 3d4322eb) -------------------------------------------------

async function policyScenario(strict: boolean, body: (deps: { dbApi: typeof import('./db.js')['dbApi']; freeOnlyFor: typeof import('./free-only-policy.js')['freeOnlyFor'] }) => void | Promise<void>): Promise<void> {
  await import('../tests/helpers/claude-provider.js');
  await import('./agent.js');
  const { dbApi } = await import('./db.js');
  const { upsertAgent } = await import('./agent.js');
  const { freeOnlyFor } = await import('./free-only-policy.js');
  const flag = process.env.TIMON_MCP_HARD_ALLOWLIST, global = process.env.TIMON_STRICT_FREE_ONLY;
  if (strict) process.env.TIMON_MCP_HARD_ALLOWLIST = '1'; else delete process.env.TIMON_MCP_HARD_ALLOWLIST;
  delete process.env.TIMON_STRICT_FREE_ONLY;
  try {
    upsertAgent({ name: 'probe-r5-codex', system_prompt: 'test', config: { backend: 'codex', cwd: tmpdir(), permission_mode: 'acceptEdits', skills: [], mcp_servers: [], memory_scope: 'NONE' } });
    await body({ dbApi, freeOnlyFor });
  } finally {
    if (flag === undefined) delete process.env.TIMON_MCP_HARD_ALLOWLIST; else process.env.TIMON_MCP_HARD_ALLOWLIST = flag;
    if (global !== undefined) process.env.TIMON_STRICT_FREE_ONLY = global;
  }
}

test('probe 6: the dispatcher\'s mission of a free-only task, before the task names it, reads the task\'s policy', async () => {
  await policyScenario(true, ({ dbApi, freeOnlyFor }) => {
    const taskId = `probe6-task-${Date.now()}`, missionId = `probe6-mission-${Date.now()}`;
    dbApi.createTask(taskId, 'free task', 'probe-r5-codex', { backendOverride: 'opencode', modelOverride: 'opencode/free-model' });
    dbApi.setTaskLlm(taskId, 'codex', null);
    // What the dispatcher does at first spawn: the mission names its task in its source only.
    dbApi.createMission(missionId, 'probe-r5-codex', 'x', { channel: 'dispatcher', meta: { task_id: taskId } });
    assert.equal(freeOnlyFor({ agentName: 'probe-r5-codex', missionId }), true);
  });
});

test('probe 7: a free-only record that cannot be written never lets a switch to a paid model through', async () => {
  const { TIMON_HOME } = await import('./paths.js');
  // Whatever store the revision uses outside its database cannot be written.
  mkdirSync(join(TIMON_HOME, 'strict'), { recursive: true });
  rmSync(join(TIMON_HOME, 'strict', 'free-only'), { recursive: true, force: true });
  writeFileSync(join(TIMON_HOME, 'strict', 'free-only'), 'not a directory');
  try {
    await policyScenario(true, ({ dbApi, freeOnlyFor }) => {
      const taskId = `probe7-task-${Date.now()}`;
      dbApi.createTask(taskId, 'free task', 'probe-r5-codex', { backendOverride: 'opencode', modelOverride: 'opencode/free-model' });
      let switched = false;
      try { switched = dbApi.setTaskLlm(taskId, 'codex', null); } catch { /* refused: fine */ }
      assert.ok(!switched || freeOnlyFor({ taskId }), 'switched to a paid model with no free-only record');
    });
  } finally { rmSync(join(TIMON_HOME, 'strict', 'free-only'), { force: true }); }
});

test('probe 8: free-only holds with the strict writer flag off', async () => {
  await policyScenario(false, ({ dbApi, freeOnlyFor }) => {
    const taskId = `probe8-task-${Date.now()}`;
    dbApi.createTask(taskId, 'free task', 'probe-r5-codex', { backendOverride: 'opencode', modelOverride: 'opencode/free-model' });
    dbApi.setTaskLlm(taskId, 'codex', null);
    assert.equal(freeOnlyFor({ taskId }), true);
  });
});
