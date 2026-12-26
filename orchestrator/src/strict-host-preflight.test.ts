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
  assert.equal(auditedLocalProbe('opencode'), null);
  assert.equal(auditedLocalProbe('any-future-provider'), null);
  for (const id of ['opencode', 'any-future-provider']) {
    const result = await inspectStrictProvider({ backend: id, scope: 'launch', env: {} });
    assert.equal(result.evidence.state, 'unknown');
    assert.equal(result.evidence.credentials, 'unknown');
  }
});
