/** Free-only through the real dispatcher (owner audit of 3d4322eb, gates 1 and 3).
 * The task asked for opencode; a fallback rewrites it to a paid backend before its first
 * spawn; strict Timon is off. The dispatcher's mission must not reach a paid provider. */
import './test-home.js';
import '../tests/helpers/paid-license.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';

process.env.TIMON_RESOURCE_GUARD_ENABLED = '0';
process.env.TIMON_LOAD_THRESHOLD = '1000';
delete process.env.TIMON_MCP_HARD_ALLOWLIST;
delete process.env.TIMON_STRICT_FREE_ONLY;

const { getHost } = await import('./host/index.js');
await import('../tests/helpers/claude-provider.js');
const { upsertAgent } = await import('./agent.js');
const { db, dbApi } = await import('./db.js');
const { startDispatcher } = await import('./dispatcher.js');

const settle = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const missionsFor = (taskId: string): string[] =>
  (db.prepare(`SELECT id FROM missions WHERE json_extract(source_meta, '$.task_id') = ? ORDER BY started_at`)
    .all(taskId) as { id: string }[]).map((r) => r.id);

test('dispatcher: a task that asked for opencode, rewritten to a paid backend before its first spawn, never reaches the paid provider (strict off)', async () => {
  const host = getHost(), original = host.spawn;
  let spawned = 0;
  host.spawn = (() => { spawned++; throw Error('paid provider spawned'); }) as typeof host.spawn;
  upsertAgent({ name: 'fo.dispatch', system_prompt: 'witness', config: { backend: 'claude', model: 'opus', cwd: tmpdir(), skills: [], mcp_servers: [], memory_scope: 'NONE' } });
  const taskId = randomUUID();
  dbApi.createTask(taskId, 'free task', 'fo.dispatch', { type: 'chore', backendOverride: 'opencode', modelOverride: 'opencode/free-model' });
  // The selector's fallback, before any mission of the task exists.
  dbApi.setTaskLlm(taskId, 'claude', 'opus');
  const stop = startDispatcher(40);
  try {
    const end = Date.now() + 4_000;
    while (Date.now() < end && missionsFor(taskId).length === 0 && dbApi.getTask(taskId)?.status === 'PENDING') await settle(20);
    await settle(400);
  } finally { stop(); host.spawn = original; }
  assert.equal(spawned, 0, 'the paid backend was spawned for a free-only task');
  assert.match(dbApi.getTask(taskId)?.blocked_reason ?? '', /free-only/, 'refused by the free-only policy, not by something else');
  assert.notEqual(dbApi.getTask(taskId)?.status, 'IN_PROGRESS');
});
