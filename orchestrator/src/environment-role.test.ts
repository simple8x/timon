import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { environmentRoleReport, projectEnvironmentRole } from './environment-role.js';
import { inspectStrictHost } from './strict-host-preflight.js';
import { getHost, type Host } from './host/index.js';

function linuxHost(abi: number, available = true, fallback?: 'namespaces'): Host {
  const host = getHost();
  return { ...host, platform: 'linux', fence: {
    mechanism: 'landlock', probe: () => ({ abi, available, ...(fallback ? { fallback } : {}) }),
    wrap: () => { throw Error('diagnostic must not launch'); },
  } };
}

test('native strict host observation maps through the existing gate without launching anything', () => {
  const report = projectEnvironmentRole(inspectStrictHost(linuxHost(7), 'enforce'), true, 'local');
  assert.equal(report.schema, 'aios.environment.role.v1');
  assert.equal(report.component, 'timon');
  assert.equal(report.status, 'UNKNOWN');
  assert.equal(report.profile, 'native-strict');
  assert.equal(report.checks.native_fence, 'PASS');
  assert.equal(report.checks.unix_socket_denial, 'UNKNOWN');
  assert.equal(report.authority, 'NONE');
});

test('unavailable, namespace fallback, and inadequate ABI from native preflight are not PASS', () => {
  for (const host of [linuxHost(7, false), linuxHost(2), linuxHost(0, true, 'namespaces')]) {
    const report = projectEnvironmentRole(inspectStrictHost(host, 'enforce'), true, 'local');
    assert.equal(report.status, 'FAIL');
    assert.equal(report.profile, 'lab');
    assert.equal(report.checks.native_fence, 'FAIL');
  }
  assert.equal(projectEnvironmentRole(inspectStrictHost(linuxHost(7), 'off'), true, 'local').status, 'FAIL');
});

test('strict mode off and unknown host evidence cannot certify strict capability', () => {
  const observation = inspectStrictHost(linuxHost(7), 'enforce');
  const legacy = projectEnvironmentRole(observation, false, 'local');
  assert.equal(legacy.status, 'FAIL');
  assert.equal(legacy.profile, 'development');
  assert.equal(projectEnvironmentRole({ ...observation, fence: 'unknown' }, true, 'local').status, 'UNKNOWN');
  assert.equal(projectEnvironmentRole(observation, null, 'local').status, 'UNKNOWN');
  assert.equal(projectEnvironmentRole(null, true, 'local').status, 'UNKNOWN');
  for (const invalid of [{ abi: 2 }, { abi: NaN }, { abi: '7' }, { mechanism: 'unknown' }, { fence: 'unexpected' }]) {
    assert.equal(projectEnvironmentRole({ ...observation, ...invalid }, true, 'local').status, 'UNKNOWN');
  }
});

test('remote and Windows are unsupported even with borrowed passing evidence', () => {
  const observation = inspectStrictHost(linuxHost(7), 'enforce');
  for (const report of [
    projectEnvironmentRole(observation, true, 'remote'),
    projectEnvironmentRole({ ...observation, platform: 'win32' }, true, 'local'),
  ]) {
    assert.equal(report.status, 'FAIL');
    assert.equal(report.profile, 'unsupported');
    assert.equal(report.authority, 'NONE');
  }
  assert.equal(projectEnvironmentRole(observation, true, 'unknown').status, 'UNKNOWN');
});

test('only fixed keys and bounded enum values leave the diagnostic', () => {
  const observation = {...inspectStrictHost(linuxHost(7), 'enforce'),
    kernel: 'private-hostname', reason: '/private/path', adapterCapabilities: ['private-token'],
    path: '/private/path', credential: 'private-key',
  };
  const report = projectEnvironmentRole(observation, true, 'local');
  assert.deepEqual(Object.keys(report).sort(), ['authority', 'checks', 'component', 'profile', 'schema', 'status']);
  assert.deepEqual(Object.keys(report.checks).sort(), ['local_execution', 'native_fence', 'native_host', 'strict_enabled', 'systemd', 'unix_socket_denial']);
  assert.ok(Object.values(report.checks).every(value => ['PASS', 'FAIL', 'UNKNOWN'].includes(value)));
  assert.ok(!JSON.stringify(report).includes('private'));
});

test('missing systemd does not become a false fence failure; live report still grants no authority', () => {
  const observation = inspectStrictHost(linuxHost(7), 'enforce');
  for (const systemd of ['unavailable', 'unknown']) {
    const report = projectEnvironmentRole({ ...observation, systemd }, true, 'local');
    assert.equal(report.status, 'UNKNOWN');
    assert.equal(report.checks.systemd, systemd === 'unknown' ? 'UNKNOWN' : 'FAIL');
  }
  assert.equal(environmentRoleReport().authority, 'NONE');
});
