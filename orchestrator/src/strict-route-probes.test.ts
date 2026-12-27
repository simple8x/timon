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
      args: ['exec', '-c', 'web_search=disabled', '--model', 'openrouter/free', '-'], cwd: dir, missionDir: dir, freeOnly: true,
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
      cwd: dir, missionDir: dir, freeOnly: true,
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
        family: 'codex-responses', provider: OR, model: FREE, env: { CODEX_HOME: dir, [OR.envKey]: KEY }, args, cwd: dir, missionDir: dir, freeOnly: true,
      } as never, deps(dir)), undefined, args.join(' '));
    }
  } finally { reset(); rmSync(dir, { recursive: true, force: true }); }
});
