/** Free-only through the real launch paths, strict off: `spawnAgent`, model and backend changes and
 * daemon one-shots, against a fake ACP `opencode` binary. No model is ever called. */
import './test-home.js';
import '../tests/helpers/paid-license.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

const linux = process.platform === 'linux';
const root = realpathSync(mkdtempSync(join(tmpdir(), 'timon-free-launch-')));
const bin = join(root, 'bin'), versionFile = join(root, 'version'), work = join(root, 'work');
for (const dir of [bin, work, join(root, 'home')]) mkdirSync(dir, { recursive: true });
writeFileSync(versionFile, '1.19.5');
writeFileSync(join(bin, 'opencode'), `#!${process.execPath}
const fs = require('node:fs');
if (process.argv[2] === '--version') { console.log(fs.readFileSync(${JSON.stringify(versionFile)}, 'utf8')); process.exit(0); }
const send = (m) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\\n');
if (JSON.parse(process.env.OPENCODE_CONFIG_CONTENT || '{}').model === 'opencode/free-linger') process.on('SIGTERM', () => {});
require('node:readline').createInterface({ input: process.stdin }).on('line', (line) => {
  const m = JSON.parse(line);
  if (m.method === 'initialize') send({ id: m.id, result: { protocolVersion: 1, agentCapabilities: {}, authMethods: [] } });
  else if (m.method === 'session/new') {
    const asked = JSON.parse(process.env.OPENCODE_CONFIG_CONTENT || '{}').model;
    const actual = asked === 'opencode/missing-model' ? 'opencode/free-model' : (asked || 'anthropic/claude-sonnet');
    send({ id: m.id, result: { sessionId: 'ses-' + process.pid, configOptions: [{ id: 'model', category: 'model', currentValue: actual, options: [{ value: actual }] }] } });
  } else if (m.method === 'session/set_config_option' && m.params.configId === 'model' && m.params.value === 'opencode/missing-model') {
    send({ id: m.id, error: { code: -32602, message: 'Invalid params: model not found' } });
  }
  else if (m.method === 'session/prompt') {
    const reply = () => {
      send({ method: 'session/update', params: { sessionId: m.params.sessionId, update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'ok' } } } });
      send({ id: m.id, result: { stopReason: 'end_turn' } });
    };
    if (m.params.prompt.some((p) => p.text === 'first-slow')) setTimeout(reply, 300); else reply();
  } else if (m.id !== undefined && m.method) send({ id: m.id, result: {} });
});
`);
chmodSync(join(bin, 'opencode'), 0o755);
// A home of the test's own (`~/.opencode` is inspected), and a daemon that inherits its environment
// with billable keys in it: none may reach a free-only process.
process.env.HOME = join(root, 'home');
process.env.PATH = `${bin}${delimiter}${process.env.PATH}`;
process.env.TIMON_STRICT_RETAINING_ROUTE_ROOTS = root;
process.env.TIMON_RESOURCE_GUARD_ENABLED = '0';
process.env.TIMON_LOAD_THRESHOLD = '1000';
delete process.env.TIMON_MCP_HARD_ALLOWLIST;
delete process.env.TIMON_STRICT_FREE_ONLY;
const BILLABLE = ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'OPENROUTER_API_KEY', 'OPENCODE_API_KEY',
  'NODE_PROVIDER_TOKEN', 'npm_config_provider_token', 'SSH_AUTH_SOCK', 'DBUS_SESSION_BUS_ADDRESS', 'HTTPS_PROXY'];
for (const key of BILLABLE) process.env[key] = 'sk-synthetic-never-used';
writeFileSync(join(process.env.TIMON_HOME!, 'timon.config.json'), JSON.stringify({ secrets: { inheritEnv: true } }));

const { getHost } = await import('./host/index.js');
await import('../tests/helpers/claude-provider.js');
const agents = await import('./agent.js');
const { db, dbApi } = await import('./db.js');
const { oneShotPrompt } = await import('./summary.js');

const launches: NodeJS.ProcessEnv[] = [];
const host = getHost(), realSpawn = host.spawn.bind(host);
host.spawn = ((cmd: string, args: readonly string[], opts: { env?: NodeJS.ProcessEnv }) => {
  if (args.includes('acp')) launches.push({ ...opts.env });
  return realSpawn(cmd, args as string[], opts as never);
}) as typeof host.spawn;

const base = { cwd: work, permission_mode: 'acceptEdits' as const, skills: [], mcp_servers: [], memory_scope: 'NONE' as const };
const PAID = 'anthropic/claude-sonnet', FREE = 'opencode/free-model';
agents.upsertAgent({ name: 'fl.paid', system_prompt: 't', config: { backend: 'opencode', model: PAID, ...base } });
agents.upsertAgent({ name: 'fl.free', system_prompt: 't', config: { backend: 'opencode', model: FREE, ...base } });

async function until(done: () => boolean): Promise<void> {
  const end = Date.now() + 15_000;
  while (!done() && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
  assert.ok(done(), 'timed out');
}
const idle = (id: string) => until(() => !agents.missionTurnActive(id));
const rowsOf = (agent: string) => (db.prepare('SELECT COUNT(*) AS n FROM missions WHERE agent_name = ?').get(agent) as { n: number }).n;
function assertAnonymous(env: NodeJS.ProcessEnv, model: string): void {
  assert.equal(env.OPENCODE_AUTH_CONTENT, '{}', 'anonymous route imposed');
  const config = JSON.parse(env.OPENCODE_CONFIG_CONTENT!) as { model: string; enabled_providers: string[] };
  assert.equal(config.model, model);
  assert.deepEqual(config.enabled_providers, ['opencode']);
  for (const key of BILLABLE) assert.equal(env[key], undefined, `${key} reached a free-only process`);
}
const end = (id: string) => agents.killAgent(id, { source: 'test' });

test('spawnAgent: a free model override on a paid opencode agent launches anonymous, and no paid switch is taken after', { skip: !linux }, async () => {
  const before = launches.length;
  const id = await agents.spawnAgent('fl.paid', 'hello', undefined, { modelOverride: FREE });
  try {
    await until(() => launches.length > before);
    assertAnonymous(launches.at(-1)!, FREE);
    assert.equal(dbApi.getMission(id)!.free_only, 1);
    await idle(id);
    const count = launches.length;
    await assert.rejects(agents.setMissionModel(id, PAID), /free-only/);
    await assert.rejects(agents.switchMissionBackend(id, { backend: 'claude', model: 'sonnet' }), /free-only/);
    assert.equal(dbApi.getMission(id)!.model_override, FREE);
    assert.equal(dbApi.getMission(id)!.backend_override ?? 'opencode', 'opencode');
    assert.equal(launches.length, count, 'nothing was started');
  } finally { end(id); }
});

test('spawnAgent: a free agent with a paid override is refused before any row or process', { skip: !linux }, async () => {
  const rows = rowsOf('fl.free'), count = launches.length;
  for (const opts of [{ backendOverride: 'claude' as const, modelOverride: 'sonnet' }, { modelOverride: PAID }]) {
    await assert.rejects(agents.spawnAgent('fl.free', 'hello', undefined, opts), /free-only/);
  }
  assert.equal(rowsOf('fl.free'), rows);
  assert.equal(launches.length, count);
});

test('hot switch to a free model: the process started on the paid route never serves it', { skip: !linux }, async () => {
  const before = launches.length;
  const id = await agents.spawnAgent('fl.paid', 'hello');
  try {
    await until(() => launches.length > before);
    assert.equal(launches.at(-1)!.OPENCODE_AUTH_CONTENT, undefined, 'a paid launch is unchanged');
    assert.equal(launches.at(-1)!.ANTHROPIC_API_KEY, 'sk-synthetic-never-used');
    await idle(id);
    await until(() => !!dbApi.getMission(id)!.session_id);
    const outcome = await agents.setMissionModel(id, FREE);
    assert.equal(outcome?.status, 'persisted');
    const count = launches.length;
    assert.equal(await agents.sendToAgent(id, 'again'), 'delivered');
    assert.equal(launches.length, count + 1, 'relaunched');
    assertAnonymous(launches.at(-1)!, FREE);
    await idle(id);
  } finally { end(id); }
});

test('a different anonymous model is relaunched under a fresh route before the next turn', { skip: !linux }, async () => {
  const id = await agents.spawnAgent('fl.free', 'first');
  try {
    await idle(id);
    await until(() => !!dbApi.getMission(id)!.session_id);
    const before = launches.length;
    const first = launches.at(-1)!;
    const other = 'opencode/other-free';
    const outcome = await agents.setMissionModel(id, other);
    assert.equal(outcome?.status, 'persisted');
    assert.equal(launches.length, before, 'model setting is not an inference');
    assert.equal(await agents.sendToAgent(id, 'next'), 'delivered');
    await idle(id);
    assert.equal(launches.length, before + 1);
    assertAnonymous(launches.at(-1)!, other);
    assert.notEqual(launches.at(-1)!.XDG_DATA_HOME, first.XDG_DATA_HOME);
  } finally { end(id); }
});

test('a model change during an anonymous turn is deferred and the following turn restarts', { skip: !linux }, async () => {
  const id = await agents.spawnAgent('fl.free', 'first-slow');
  try {
    assert.equal(agents.missionTurnActive(id), true);
    const before = launches.length;
    const next = 'opencode/next-free';
    const outcome = await agents.setMissionModel(id, next);
    assert.equal(outcome?.status, 'persisted');
    await idle(id);
    assert.equal(launches.length, before);
    assert.equal(await agents.sendToAgent(id, 'next'), 'delivered');
    await idle(id);
    assert.equal(launches.length, before + 1);
    assertAnonymous(launches.at(-1)!, next);
  } finally { end(id); }
});

test('one-shot with no mission: a free model asked of a paid agent runs anonymous; a free agent never pays', { skip: !linux }, async () => {
  const before = launches.length;
  await oneShotPrompt('fl.paid', { backend: 'opencode', model: FREE, ...base }, 'summarise', 'system');
  assert.equal(launches.length, before + 1);
  assertAnonymous(launches.at(-1)!, FREE);
  for (const cfg of [{ backend: 'opencode' as const, model: PAID }, { backend: 'claude' as const, model: 'sonnet' }]) {
    await assert.rejects(oneShotPrompt('fl.free', { ...cfg, ...base }, 'summarise', 'system'), /free-only/);
  }
  assert.equal(launches.length, before + 1);
});

test('an unavailable imposed ACP model never sends the mission or one-shot prompt', { skip: !linux }, async () => {
  const missing = 'opencode/missing-model';
  const id = await agents.spawnAgent('fl.free', 'must never reach provider', undefined, { modelOverride: missing });
  try {
    await idle(id);
    await until(() => dbApi.getMission(id)?.status !== 'running');
    const ev = db.prepare('SELECT type,payload FROM events WHERE mission_id=? ORDER BY id').all(id) as { type: string; payload: string }[];
    assert.equal(ev.some((e) => e.type === 'assistant' || e.type === 'assistant_delta'), false);
    assert.ok(ev.some((e) => e.type === 'result' && /pinned model.*not applied/.test(e.payload)), 'explicit route failure result');
    const before = launches.length;
    await assert.rejects(oneShotPrompt('fl.free', { backend: 'opencode', model: missing, ...base }, 'must never be sent', 'system'), /pinned model.*not applied/);
    assert.equal(launches.length, before + 1, 'no fallback process started');
  } finally { end(id); }
});

test('a free one-shot home remains until a SIGTERM-resistant provider actually exits', { skip: !linux }, async () => {
  const before = launches.length;
  await oneShotPrompt('fl.free', { backend: 'opencode', model: 'opencode/free-linger', ...base }, 'fixture', 'system');
  assert.equal(launches.length, before + 1);
  const home = launches.at(-1)!.XDG_DATA_HOME!;
  assert.ok(existsSync(home), 'do not remove an active process route home in the caller finally');
  await until(() => !existsSync(home));
});

test('strict off: an unqualified opencode release starts nothing, mission or one-shot', { skip: !linux }, async () => {
  writeFileSync(versionFile, '1.0.0');
  try {
    const count = launches.length;
    await assert.rejects(agents.spawnAgent('fl.free', 'hello'), /free-only.*release/);
    await assert.rejects(oneShotPrompt('fl.free', { backend: 'opencode', model: FREE, ...base }, 'x', 'y'), /free-only.*release/);
    assert.equal(launches.length, count);
  } finally { writeFileSync(versionFile, '1.19.5'); }
});

test('independent: fork of a free-only source must not launch paid route', { skip: !linux }, async () => {
  const { forkMission } = await import('./summary.js');
  const source = await agents.spawnAgent('fl.free', 'fixture');
  let child: string | null = null;
  try {
    await idle(source);
    assert.equal(dbApi.getMission(source)!.free_only, 1);
    const before = launches.length;
    try {
      const result = await forkMission({sourceMissionId: source, targetAgent: 'fl.paid', modelOverride: PAID});
      child = result.missionId;
      await until(() => launches.length > before);
      console.log('FORK_CHILD_FREE_ONLY', dbApi.getMission(child)?.free_only,
        'BILLABLE_SYNTHETIC_KEY_PRESENT', Boolean(launches.at(-1)?.ANTHROPIC_API_KEY));
      assert.fail('free-only source was forked to a paid route');
    } catch (e) {
      if (child) throw e;
      assert.match(String(e), /free-only/);
    }
  } finally { if(child) end(child); end(source); }
});

test('independent: free lineage propagates to a delegated mission and task before launch', { skip: !linux }, async () => {
  const source = await agents.spawnAgent('fl.free', 'fixture');
  let child: string | null = null;
  try {
    await idle(source);
    const before = launches.length;
    await assert.rejects(agents.spawnAgent('fl.paid', 'delegated', undefined, { parentMissionId: source }), /free-only/);
    assert.equal(launches.length, before);
    dbApi.createTask('lineage-task', 'fixture', 'fl.paid', { creatorMissionId: source });
    dbApi.createTask('lineage-child-task', 'fixture', 'fl.paid', { parentTaskId: 'lineage-task' });
    assert.equal(dbApi.getTask('lineage-task')!.free_only, 1);
    assert.equal(dbApi.getTask('lineage-child-task')!.free_only, 1);
    child = await agents.spawnAgent('fl.paid', 'delegated free', undefined, { parentMissionId: source, modelOverride: FREE });
    await idle(child);
    assert.equal(dbApi.getMission(child)!.free_only, 1);
    assertAnonymous(launches.at(-1)!, FREE);
    await assert.rejects(agents.setMissionModel(child, PAID), /free-only/);
  } finally { if(child) end(child); end(source); }
});
