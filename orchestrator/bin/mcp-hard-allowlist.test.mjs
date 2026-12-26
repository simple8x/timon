import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHardAllowlist } from './mcp-hard-allowlist.mjs';

const tools = [
  { name: 'read_item' },
  { name: 'write_item' },
  { name: 'delete_item' },
];

test('full catalogue hard allowlist exposes and executes exact grants only', async () => {
  const gate = createHardAllowlist({
    tools,
    readAccess: async () => ({ granted: ['read_item'], denied: [], wildcard: false }),
  });
  assert.deepEqual((await gate.listed()).map((tool) => tool.name), ['read_item']);
  assert.equal(await gate.allowed('read_item'), true);
  assert.equal(await gate.allowed('write_item'), false);
});

test('wildcard grants permit all known tools except explicit denials', async () => {
  const gate = createHardAllowlist({
    tools,
    readAccess: async () => ({ granted: [], denied: ['delete_item'], wildcard: true }),
  });
  assert.deepEqual((await gate.listed()).map((tool) => tool.name), ['read_item', 'write_item']);
  assert.equal(await gate.allowed('delete_item'), false);
  assert.equal(await gate.allowed('not_a_tool'), false);
});

test('revocation is re-read before each list and execution check', async () => {
  let granted = true;
  const gate = createHardAllowlist({
    tools,
    readAccess: async () => ({ granted: granted ? ['write_item'] : [], denied: [], wildcard: false }),
  });
  assert.equal(await gate.allowed('write_item'), true);
  granted = false;
  assert.equal(await gate.allowed('write_item'), false);
  assert.deepEqual(await gate.listed(), []);
});

test('unreadable ruleset fails closed for both listing and execution', async () => {
  const gate = createHardAllowlist({
    tools,
    readAccess: async () => { throw new Error('daemon unavailable'); },
  });
  await assert.rejects(gate.listed(), /daemon unavailable/);
  await assert.rejects(gate.allowed('read_item'), /daemon unavailable/);
});

test('a malformed strict ruleset cannot turn a missing deny list into wildcard authorization', async () => {
  const gate = createHardAllowlist({ tools, readAccess: async () => ({ granted: [], wildcard: true }) });
  await assert.rejects(gate.listed(), /Invalid Timon MCP tool rules/);
  await assert.rejects(gate.allowed('delete_item'), /Invalid Timon MCP tool rules/);
});
