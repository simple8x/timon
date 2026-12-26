import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createToolset, normalizeToolAccess } from './mcp-toolset.mjs';

const tools = [
  { name: 'kanban_mark_as_done', description: 'Mutates a task.', inputSchema: {} },
  { name: 'kanban_get', description: 'Reads a task.', inputSchema: {} },
  { name: 'agent_delete', description: 'Deletes an agent.', inputSchema: {} },
];

function setup({ granted = [], denied = [], saved = null, wildcard = false, hardAllowlist = true } = {}) {
  return createToolset({
    tools,
    profile: 'chat',
    hardAllowlist,
    table: {},
    readAccess: async () => ({ granted, denied, wildcard }),
    readSaved: async () => saved,
  });
}

test('the implicit chat core is not an execution grant', async () => {
  const set = setup({ granted: ['kanban_get'] });
  const listed = await set.listed();
  assert.deepEqual(listed.map((tool) => tool.name), ['tool_list', 'tool_get', 'kanban_get']);
  assert.equal(await set.allowed('kanban_mark_as_done'), false);
  assert.equal(await set.allowed('kanban_get'), true);
});

test('a saved toolset cannot resurrect a tool whose explicit grant is absent', async () => {
  const set = setup({ granted: ['kanban_get'], saved: ['kanban_mark_as_done', 'agent_delete', 'kanban_get'] });
  assert.deepEqual((await set.listed()).map((tool) => tool.name), ['tool_list', 'tool_get', 'kanban_get']);
});

test('tool_get refuses an ungranted core tool and permits an explicitly granted tool', async () => {
  const set = setup({ granted: ['kanban_get'] });
  await assert.rejects(set.get({ names: ['kanban_mark_as_done'] }), /Not allowed for this agent/);
  const result = await set.get({ names: ['kanban_get'] });
  assert.match(result.text, /Already open: kanban_get/);
});

test('a refusal overrides an explicit grant, including for direct calls', async () => {
  const set = setup({ granted: ['kanban_get', 'agent_delete'], denied: ['agent_delete'] });
  assert.equal(await set.allowed('agent_delete'), false);
  assert.equal(await set.allowed('kanban_get'), true);
  await assert.rejects(set.get({ names: ['agent_delete'] }), /Not allowed for this agent/);
});

test('an unreadable live ruleset fails closed for direct execution checks', async () => {
  const set = createToolset({
    tools, profile: 'chat', table: {}, hardAllowlist: true,
    readAccess: async () => { throw new Error('daemon unavailable'); },
  });
  await assert.rejects(set.allowed('kanban_get'), /could not read this agent's tool rules/);
});

test('an explicit wildcard grant authorizes tools without listing the whole catalogue initially', async () => {
  const set = setup({ wildcard: true });
  assert.deepEqual((await set.listed()).map((tool) => tool.name), ['tool_list', 'tool_get', 'kanban_mark_as_done', 'kanban_get']);
  assert.equal(await set.allowed('agent_delete'), true);
  await set.get({ names: ['agent_delete'] });
  assert.deepEqual((await set.listed()).map((tool) => tool.name), ['tool_list', 'tool_get', 'kanban_mark_as_done', 'kanban_get', 'agent_delete']);
});

test('daemon wildcard grants survive the MCP response adapter', () => {
  assert.deepEqual(normalizeToolAccess({
    granted: ['kanban_get', 7],
    denied: ['agent_delete'],
    wildcard: true,
  }), {
    granted: ['kanban_get'],
    denied: ['agent_delete'],
    wildcard: true,
  });
  assert.equal(normalizeToolAccess({ granted: [], denied: [] }).wildcard, false);
});

test('a malformed strict ruleset fails closed even when passed directly to the core helper', async () => {
  const set = createToolset({ tools, profile: 'chat', table: {}, hardAllowlist: true,
    readAccess: async () => ({ granted: [], wildcard: true }) });
  await assert.rejects(set.listed(), /Invalid Timon MCP tool rules/);
  await assert.rejects(set.allowed('agent_delete'), /Invalid Timon MCP tool rules/);
});

test('opening a new strict grant saves only still-authorized names', async () => {
  let access = { granted: [], denied: [], wildcard: true };
  const saved = [];
  const set = createToolset({ tools, profile: 'chat', table: {}, hardAllowlist: true,
    readAccess: async () => access, save: async (names) => saved.push(names) });
  await set.listed();
  access = { granted: ['agent_delete'], denied: [], wildcard: false };
  await set.get({ names: ['agent_delete'] });
  assert.deepEqual(saved, [['agent_delete']]);
});
