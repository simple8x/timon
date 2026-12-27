import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { inspectStrictHost, inspectStrictProvider, requireStrictFence, requireStrictHost, strictWriteRequired, type HostPreflight, type PreflightState } from './strict-host-preflight.js';
import { MissionPreflightRefusedError } from './resources.js';
import { getHost } from './host/index.js';
import { setSystemctlForTest, systemdPreflight } from './host/systemd.js';

test('every provider inspection rechecks the current binary, version and local credentials', async () => {
  let path = '/old/codex', stamp = 'old', version: string | null = '0.160.0', credentials: PreflightState = 'verified';
  let calls = 0;
  const probe = {
    identify: () => ({ expected: path, identity: { pattern: '^codex-cli' }, minimum: '0.159.0' }),
    stamp: (file: string) => file === path ? { path, identity: stamp } : null,
    version: async () => { calls++; return version; },
    credentials: async () => credentials,
  };
  const check = (program?: string) => inspectStrictProvider({ backend: 'codex', program, scope: 'launch', env: {} }, probe);
  assert.equal((await check()).evidence.state, 'verified');
  path = '/new/codex'; stamp = 'new';
  assert.equal((await check('/old/codex')).evidence.state, 'unknown');
  version = '0.158.0';
  assert.equal((await check()).evidence.state, 'unavailable');
  version = '0.161.0'; credentials = 'unknown';
  assert.equal((await check()).evidence.state, 'unknown');
  credentials = 'verified';
  assert.equal((await check()).evidence.state, 'verified');
  version = '0.172.0-alpha.1';
  assert.equal((await check()).evidence.state, 'unknown');
  version = null;
  assert.equal((await check()).evidence.state, 'unknown');
  assert.equal(calls, 6);
});

test('a missing declaration, a replaced file during probes or a failed probe cannot pass', async () => {
  let stamp = 'old';
  const env = { OPENAI_API_KEY: 'private-credential' };
  const input = { backend: 'codex', scope: 'launch' as const, env };
  const probe = {
    identify: () => ({ expected: '/codex', identity: { pattern: '^codex-cli' }, minimum: null }),
    stamp: (path: string) => ({ path, identity: stamp }),
    version: async () => '0.160.0',
    credentials: async (): Promise<PreflightState> => { stamp = 'new'; return 'verified'; },
  };
  assert.equal((await inspectStrictProvider(input, probe)).evidence.state, 'unknown');
  assert.equal((await inspectStrictProvider(input, { ...probe, identify: () => null })).evidence.state, 'unknown');
  const failed = await inspectStrictProvider(input, { ...probe, version: async () => { throw Error(env.OPENAI_API_KEY); } });
  assert.equal(failed.evidence.state, 'unknown');
  assert.ok(!JSON.stringify(failed).includes(env.OPENAI_API_KEY));
});

test('legacy, existing plain read-only authority and strict actual write prerequisites are distinct', () => {
  const host: HostPreflight = { platform: 'linux', arch: 'x64', kernel: 'test', adapterCapabilities: [], systemd: 'unknown', fence: 'unknown', mechanism: null, abi: null, reason: 'test host unavailable' };
  const input = { readOnlySource: false, remote: false, unguarded: false };
  assert.doesNotThrow(() => requireStrictHost(input, () => { throw Error('legacy must not probe'); }, false));
  assert.doesNotThrow(() => requireStrictHost({ ...input, readOnlySource: true }, () => { throw Error('plain read only must not probe'); }, true));
  assert.equal(strictWriteRequired('plan', true), true);
  assert.equal(strictWriteRequired({ scoped: true }, true), true);
  assert.throws(() => requireStrictHost(input, () => host, true), MissionPreflightRefusedError);
  assert.doesNotThrow(() => requireStrictHost(input, () => ({ ...host, fence: 'verified' }), true));
  assert.throws(() => requireStrictHost({ ...input, remote: true }, () => host, true), MissionPreflightRefusedError);
  assert.throws(() => requireStrictHost({ ...input, unguarded: true }, () => host, true), MissionPreflightRefusedError);
  assert.throws(() => requireStrictFence(null), MissionPreflightRefusedError);
  assert.equal(inspectStrictHost(getHost(), 'off').fence, 'unavailable');
});

test('systemd observations are fresh and never turn unknown output into PASS', () => {
  try {
    setSystemctlForTest(() => ({ ok: true, out: 'running' }));
    assert.equal(systemdPreflight('linux'), 'verified');
    setSystemctlForTest(() => ({ ok: false, out: 'Failed to connect to bus: No medium found' }));
    assert.equal(systemdPreflight('linux'), 'unavailable');
    setSystemctlForTest(() => ({ ok: false, out: 'not a recognized state' }));
    assert.equal(systemdPreflight('linux'), 'unknown');
    assert.equal(systemdPreflight('darwin'), 'unavailable');
  } finally { setSystemctlForTest(null); }
});

test('actual plan-mode mission is refused before spawn when strict host fence is off, legacy reaches spawn', async () => {
  process.env.TIMON_RESOURCE_GUARD_ENABLED = '0';
  await import('../tests/helpers/claude-provider.js');
  const { spawnAgent, upsertAgent } = await import('./agent.js');
  const { config, setConfig } = await import('./config/load.js');
  const original = config();
  const flag = process.env.TIMON_MCP_HARD_ALLOWLIST;
  const host = getHost(), originalSpawn = host.spawn;
  let launches = 0;
  try {
    setConfig({ ...original, host: { ...original.host, isolation: { ...original.host.isolation, filesystem: 'off' } } });
    upsertAgent({ name: 'preflight-plan', system_prompt: 'test', config: { backend: 'claude', cwd: tmpdir(), permission_mode: 'plan', skills: [], mcp_servers: [], memory_scope: 'NONE' } });
    host.spawn = (() => { launches++; throw Error('fake legacy provider spawn'); }) as typeof host.spawn;
    process.env.TIMON_MCP_HARD_ALLOWLIST = '1';
    await assert.rejects(spawnAgent('preflight-plan', 'test'), MissionPreflightRefusedError);
    assert.equal(launches, 0);
    delete process.env.TIMON_MCP_HARD_ALLOWLIST;
    await assert.rejects(spawnAgent('preflight-plan', 'test'), /fake legacy provider spawn/);
    assert.equal(launches, 1);
  } finally {
    host.spawn = originalSpawn;
    setConfig(original);
    if (flag === undefined) delete process.env.TIMON_MCP_HARD_ALLOWLIST; else process.env.TIMON_MCP_HARD_ALLOWLIST = flag;
  }
});

test('official provider declaration, current host pin and actual local credential callback agree', { skip: process.platform === 'win32' }, async () => {
  await import('../tests/helpers/claude-provider.js');
  const { config, setConfig } = await import('./config/load.js');
  const original = config();
  const dir = mkdtempSync(join(tmpdir(), 'timon-preflight-registry-'));
  const first = join(dir, 'claude'), second = join(dir, 'claude-new');
  const stub = (path: string, version: string) => {
    writeFileSync(path, '#!/bin/sh\necho "' + version + ' (Claude Code)"\n');
    chmodSync(path, 0o755);
  };
  const pin = (path: string) => setConfig({ ...original, host: { ...original.host, binaries: { ...original.host.binaries, claude: path } } });
  const env = { ANTHROPIC_API_KEY: 'test-local-only-presence' };
  try {
    stub(first, '2.1.288'); pin(first);
    const old = await inspectStrictProvider({ backend: 'claude', program: first, env, scope: 'launch' });
    assert.equal(old.evidence.state, 'verified', JSON.stringify(old.evidence));
    assert.equal(old.evidence.version, '2.1.288');
    stub(second, '2.1.340'); pin(second);
    assert.equal((await inspectStrictProvider({ backend: 'claude', program: first, env, scope: 'launch' })).evidence.state, 'unknown');
    const fresh = await inspectStrictProvider({ backend: 'claude', program: second, env, scope: 'launch' });
    assert.equal(fresh.evidence.state, 'verified', JSON.stringify(fresh.evidence));
    assert.equal(fresh.evidence.version, '2.1.340');
    assert.ok(!JSON.stringify(fresh).includes(env.ANTHROPIC_API_KEY));
  } finally { setConfig(original); rmSync(dir, { recursive: true, force: true }); }
});

test('unsupported providers cannot claim their own local credential preflight', async () => {
  const { auditedLocalProbe } = await import('./strict-provider-probes.js');
  // opencode has an entry now, but only as a route-owned credential: no provider hook, no stored file.
  assert.equal(auditedLocalProbe('opencode')?.credentialSource, 'route');
  assert.equal(auditedLocalProbe('any-future-provider'), null);
  for (const id of ['opencode', 'any-future-provider']) {
    const result = await inspectStrictProvider({ backend: id, scope: 'launch', env: {} });
    assert.equal(result.evidence.state, 'unknown');
    assert.equal(result.evidence.credentials, 'unknown');
  }
});

const ROUTE_KEY = 'sk-or-integration-never-logged';
/** The registry caches its active list; a binary pin alone does not invalidate it. */
async function refreshRegistry(): Promise<void> {
  const { registerFileProfile } = await import('./backends/registry.js');
  registerFileProfile('strict-route-refresh', { id: 'strict-route-refresh', dialect: 'codex', label: 'refresh', defaultModel: null, models: [] } as never)();
}
const OPENROUTER = { id: 'openrouter-free', name: 'OpenRouter free', baseUrl: 'https://openrouter.ai/api/v1', envKey: 'BACKEND_OPENROUTER_API_KEY', wireApi: 'responses' };

test('opencode qualifies only on the exact qualified release, with the anonymous route Timon imposes', { skip: process.platform === 'win32' }, async () => {
  await import('../tests/helpers/claude-provider.js');
  const { config, setConfig } = await import('./config/load.js');
  const { requireStrictProviderDeclaration, strictRouteBinding } = await import('./strict-host-preflight.js');
  const { applyOpencodeRoute, prepareOpencodeHome } = await import('./strict-route.js');
  const original = config();
  const dir = mkdtempSync(join(tmpdir(), 'timon-preflight-opencode-'));
  const bin = join(dir, 'opencode');
  const stub = (version: string) => { writeFileSync(bin, `#!/bin/sh\necho "${version}"\n`); chmodSync(bin, 0o755); };
  try {
    stub('1.19.5');
    setConfig({ ...original, host: { ...original.host, binaries: { ...original.host.binaries, opencode: bin } } });
    await refreshRegistry();
    assert.equal(strictRouteBinding('opencode')?.family, 'opencode-anonymous-free');
    assert.doesNotThrow(() => requireStrictProviderDeclaration('opencode'));
    const env: NodeJS.ProcessEnv = { OPENCODE_API_KEY: 'paid-key' };
    applyOpencodeRoute(env, 'opencode/free', prepareOpencodeHome(dir));
    const ok = await inspectStrictProvider({ backend: 'opencode', program: bin, env, scope: 'launch' });
    assert.equal(ok.evidence.state, 'verified', JSON.stringify(ok.evidence));
    assert.equal(ok.evidence.version, '1.19.5');
    assert.equal(ok.evidence.credentials, 'verified');
    // The provider's own key, put back after the route was applied, is not the anonymous route.
    assert.equal((await inspectStrictProvider({ backend: 'opencode', program: bin, env: { ...env, OPENCODE_API_KEY: 'paid-key' }, scope: 'launch' })).evidence.credentials, 'unavailable');
    assert.equal((await inspectStrictProvider({ backend: 'opencode', program: bin, env: {}, scope: 'launch' })).evidence.credentials, 'unavailable');
    assert.equal((await inspectStrictProvider({ backend: 'opencode', program: bin, env, scope: 'doctor' })).evidence.state, 'unknown');
    for (const version of ['1.19.6', '1.19.4', '2.0.0']) {
      stub(version);
      const drift = await inspectStrictProvider({ backend: 'opencode', program: bin, env, scope: 'launch' });
      assert.equal(drift.evidence.state, 'unavailable', version);
      assert.match(drift.evidence.reason ?? '', /qualified/);
    }
  } finally { setConfig(original); await refreshRegistry(); rmSync(dir, { recursive: true, force: true }); }
});

test('a Responses profile qualifies on its own route only: audited endpoint, its own key, never the codex PASS', { skip: process.platform === 'win32' }, async () => {
  await import('../tests/helpers/claude-provider.js');
  const { config, setConfig } = await import('./config/load.js');
  const { registerFileProfile } = await import('./backends/registry.js');
  const { requireStrictProviderDeclaration, strictRouteBinding } = await import('./strict-host-preflight.js');
  const original = config();
  const dir = mkdtempSync(join(tmpdir(), 'timon-preflight-responses-'));
  const bin = join(dir, 'codex');
  writeFileSync(bin, '#!/bin/sh\necho "codex-cli 0.160.0"\n'); chmodSync(bin, 0o755);
  const disposers: Array<() => void> = [];
  const add = (id: string, extra: object) => disposers.push(registerFileProfile('strict-route-test', { id, dialect: 'codex', label: id, defaultModel: null, models: [], ...extra } as never));
  try {
    setConfig({ ...original, host: { ...original.host, binaries: { ...original.host.binaries, codex: bin } } });
    add('or-free-test', { providerConfig: OPENROUTER });
    add('elsewhere-test', { providerConfig: { ...OPENROUTER, baseUrl: 'https://responses.example/v1' } });
    add('env-route-test', { env: { OPENAI_BASE_URL: 'https://openrouter.ai/api/v1' } });
    assert.deepEqual(strictRouteBinding('or-free-test'), { family: 'codex-responses', provider: OPENROUTER });
    assert.equal(strictRouteBinding('codex')?.family, 'codex-openai');
    for (const id of ['elsewhere-test', 'env-route-test', 'ollama-cloud']) {
      assert.equal(strictRouteBinding(id), null, id);
      assert.throws(() => requireStrictProviderDeclaration(id), MissionPreflightRefusedError);
    }
    const env = { [OPENROUTER.envKey]: ROUTE_KEY };
    const ok = await inspectStrictProvider({ backend: 'or-free-test', program: bin, env, scope: 'launch' });
    assert.equal(ok.evidence.state, 'verified', JSON.stringify(ok.evidence));
    assert.ok(!JSON.stringify(ok).includes(ROUTE_KEY));
    // A host OpenAI credential next to the route key, or no route key at all, is not this route's credential.
    assert.equal((await inspectStrictProvider({ backend: 'or-free-test', program: bin, env: { ...env, OPENAI_API_KEY: 'paid' }, scope: 'launch' })).evidence.credentials, 'unavailable');
    assert.equal((await inspectStrictProvider({ backend: 'or-free-test', program: bin, env: { OPENAI_API_KEY: 'paid' }, scope: 'launch' })).evidence.credentials, 'unavailable');
  } finally { for (const dispose of disposers) dispose(); setConfig(original); rmSync(dir, { recursive: true, force: true }); }
});
