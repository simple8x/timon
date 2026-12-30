import './test-home.js';
/** B29 regressions: Cloudflare Workers AI strict route + loopback broker.
 * Every provider answer here is a fake HTTP fixture; the positive path uses fixtures labelled
 * TEST ONLY (model table, evidence source). Nothing here is live evidence of anything. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MissionPreflightRefusedError } from './resources.js';
import type { FencePolicy } from './host/isolation.js';
import { classifyRefusal, providerErrorCode, type UpstreamFetch, type UpstreamResponse } from './cloudflare-workers-ai-broker.js';
import {
  CLOUDFLARE_FREE_EVIDENCE_SOURCES, CLOUDFLARE_QUALIFIED_MODELS, CLOUDFLARE_ROUTE, cloudflareOpencodeModel, productionCloudflareDeps,
  qualifyCloudflareRoute, type CloudflareRouteDeps, type FreeEvidenceSource,
} from './strict-cloudflare-route.js';
import { runQualifyCli } from './cloudflare-route-qualify.js';
import {
  AIOS_PUBLIC_WRITER_ROUTE, OPENCODE_ROUTE, applyOpencodeOneShotRoute, isFreeFamily, isProvenFreeFamily, requireStrictRoute, resolveStrictRouteFamily, type RouteGrant,
} from './strict-route.js';
import { isProvenFreeRoute, routeAsksFree } from './free-only-policy.js';
import { aiosWriterRouteAllowed } from './aios-public-fence.js';

const TEST_ONLY_MODEL = '@cf/test-only/fixture-model';
const TEST_ONLY_MODELS = Object.freeze([{ model: TEST_ONLY_MODEL, freePlanSource: 'TEST ONLY fixture', toolCallingSource: 'TEST ONLY fixture', restToolCalls: 'verified' as const }]);
const TEST_ONLY_SOURCE = 'TEST-ONLY-fixture-evidence';
const ACCOUNT = '0123456789abcdef0123456789abcdef';
const TOKEN = 'TESTONLYfakeCredentialNeverReal_0123456789abcdef';
const ENDPOINT = `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/ai/v1/chat/completions`;
const BOUND = cloudflareOpencodeModel(TEST_ONLY_MODEL);
const uid = process.getuid?.() ?? 0;

type Fixture = { dir: string; custody: string; credFile: string; bindingFile: string; cwd: string; missionDir: string; home: string; fence: FencePolicy };

function fixture(binding: Record<string, unknown> = {}, opts: { timeoutMs?: number } = {}): Fixture {
  const dir = mkdtempSync(join(tmpdir(), 'timon-cf-route-'));
  const custody = join(dir, 'custody'); mkdirSync(custody, { mode: 0o700 });
  const credFile = join(custody, 'token'); writeFileSync(credFile, `${TOKEN}\n`, { mode: 0o600 });
  const cwd = join(dir, 'work'); mkdirSync(cwd);
  const missionDir = join(dir, 'mission'); mkdirSync(missionDir);
  const home = join(dir, 'home'); mkdirSync(home);
  const bindingFile = join(custody, 'route.json');
  writeFileSync(bindingFile, JSON.stringify({ version: CLOUDFLARE_ROUTE.bindingVersion, account_id: ACCOUNT, model: TEST_ONLY_MODEL, credential_file: credFile, request_timeout_ms: opts.timeoutMs ?? 5_000, ...binding }), { mode: 0o600 });
  const fence: FencePolicy = { mode: 'strict' as never, enabled: true, ro: ['/'], rw: [cwd, missionDir], exec: ['/'], deny: [custody], denyUnderTimonHome: [], unixSockets: 'deny', ignored: [] };
  return { dir, custody, credFile, bindingFile, cwd, missionDir, home, fence };
}

function evidenceSource(overrides: Record<string, unknown> = {}, id = TEST_ONLY_SOURCE): FreeEvidenceSource & { reads: number } {
  const source = { id, reads: 0, read: async (q: { accountId: string; tokenId: string; model: string }) => {
    source.reads++;
    return { version: 'cloudflare-free-evidence.v1', source: id, authoritative: true, account_id: q.accountId, token_id: q.tokenId, model: q.model,
      plan: 'workers-free', provider_hard_cap: true, paid_models_accessible: false, observed_at: Date.now(), ...overrides };
  } };
  return source;
}

type Call = { url: string; headers: Record<string, string>; body: string; signal: AbortSignal };
function upstream(script: (n: number, call: Call) => Promise<UpstreamResponse> | UpstreamResponse): { fetch: UpstreamFetch; calls: Call[] } {
  const calls: Call[] = [];
  return { calls, fetch: async (url, init) => {
    const call = { url, headers: init.headers, body: Buffer.from(init.body).toString('utf8'), signal: init.signal };
    calls.push(call);
    return script(calls.length, call);
  } };
}
function stream(chunks: string[], hang = false, signal?: AbortSignal): ReadableStream<Uint8Array> {
  return new ReadableStream({
    async start(controller) {
      for (const c of chunks) controller.enqueue(new TextEncoder().encode(c));
      if (!hang) { controller.close(); return; }
      signal?.addEventListener('abort', () => controller.error(new Error('aborted')));
    },
  });
}
const headers = (type: string) => ({ get: (n: string) => (n.toLowerCase() === 'content-type' ? type : null) });
const chunk = (extra: Record<string, unknown>, model = TEST_ONLY_MODEL) => `data: ${JSON.stringify({ id: 'chatcmpl-test-only', object: 'chat.completion.chunk', model, ...extra })}\n\n`;
const okStream = (model = TEST_ONLY_MODEL): UpstreamResponse => ({ status: 200, headers: headers('text/event-stream'),
  body: stream([chunk({ choices: [{ index: 0, delta: { role: 'assistant', content: 'hi' }, finish_reason: null }] }, model),
    chunk({ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }, model), 'data: [DONE]\n\n']) });
const toolStream = (): UpstreamResponse => ({ status: 200, headers: headers('text/event-stream'),
  body: stream([chunk({ choices: [{ index: 0, delta: { role: 'assistant', content: null, tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'read', arguments: '{"pa' } }] }, finish_reason: null }] }),
    chunk({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: 'th":"a"}' } }] }, finish_reason: null }] }),
    chunk({ choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] }), 'data: [DONE]\n\n']) });
const errorAnswer = (status: number, body: unknown): UpstreamResponse => ({ status, headers: headers('application/json'), body: stream([JSON.stringify(body)]) });

function deps(f: Fixture, extra: Partial<CloudflareRouteDeps> = {}): CloudflareRouteDeps {
  return {
    bindingPath: () => f.bindingFile, models: TEST_ONLY_MODELS, evidence: evidenceSource(), vouchedEvidenceSources: [TEST_ONLY_SOURCE],
    fetch: upstream(() => okStream()).fetch, uid: () => uid, now: Date.now, home: () => f.home, platform: 'linux',
    retainingRoots: () => f.cwd, maxRequestBytes: 1024 * 1024, maxResponseBytes: 1024 * 1024, ...extra,
  };
}

async function launch(f: Fixture, d: CloudflareRouteDeps, over: { env?: NodeJS.ProcessEnv; model?: string; fence?: FencePolicy | null; args?: string[]; cwd?: string } = {}): Promise<{ grant: RouteGrant; env: NodeJS.ProcessEnv }> {
  const env: NodeJS.ProcessEnv = over.env ?? { PATH: '/usr/bin', HOME: f.home };
  const grant = await requireStrictRoute({
    family: 'cloudflare-workers-ai', provider: null, model: over.model ?? BOUND, env, args: over.args ?? ['acp'],
    cwd: over.cwd ?? f.cwd, missionDir: f.missionDir, freeOnly: true, fencePolicy: over.fence === undefined ? f.fence : over.fence,
  }, { fetch: async () => { throw new Error('no metadata fetch on this route'); }, home: () => f.home, platform: 'linux', retainingRoots: () => f.cwd, cloudflare: d });
  return { grant, env };
}

function brokerOf(env: NodeJS.ProcessEnv): { url: string; capability: string } {
  const cfg = JSON.parse(env.OPENCODE_CONFIG_CONTENT!);
  const p = cfg.provider[CLOUDFLARE_ROUTE.modelNamespace].options;
  return { url: p.baseURL, capability: p.apiKey };
}
const chat = (extra: Record<string, unknown> = {}) => JSON.stringify({ model: TEST_ONLY_MODEL, messages: [{ role: 'user', content: 'x' }], stream: true, ...extra });
async function post(env: NodeJS.ProcessEnv, body = chat(), hdrs: Record<string, string> = {}, path = '/chat/completions', signal?: AbortSignal): Promise<{ status: number; text: string }> {
  const b = brokerOf(env);
  const res = await fetch(b.url + path, { method: 'POST', headers: { authorization: `Bearer ${b.capability}`, 'content-type': 'application/json', ...hdrs }, body, signal });
  return { status: res.status, text: await res.text() };
}

const holds = (p: Promise<unknown>, pattern?: RegExp) => assert.rejects(p, (e: unknown) => {
  assert.ok(e instanceof MissionPreflightRefusedError, String(e));
  assert.match((e as Error).message, / HOLD before inference: /);
  if (pattern) assert.match((e as Error).message, pattern);
  assert.ok(!(e as Error).message.includes(TOKEN));
  return true;
});
const refuses = (p: Promise<unknown>, pattern?: RegExp) => assert.rejects(p, (e: unknown) => {
  assert.ok(e instanceof MissionPreflightRefusedError, String(e));
  if (pattern) assert.match((e as Error).message, pattern);
  assert.ok(!(e as Error).message.includes(TOKEN));
  return true;
});

// ------------------------------------------------------------ release data and policy

test('release data: no model, no evidence source; the DeepSeek/OpenCode writer route is unchanged', () => {
  assert.deepEqual([...CLOUDFLARE_QUALIFIED_MODELS], []);
  assert.deepEqual([...CLOUDFLARE_FREE_EVIDENCE_SOURCES], []);
  assert.deepEqual({ ...AIOS_PUBLIC_WRITER_ROUTE }, { backend: 'opencode', family: 'opencode-anonymous-free', model: 'opencode/deepseek-v4.1-flash-free' });
  assert.deepEqual([...OPENCODE_ROUTE.qualifiedVersions], ['1.19.5']);
  assert.equal(CLOUDFLARE_ROUTE.endpointTemplate, 'https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions');
});

test('family: only the route namespace on opencode is the Cloudflare route; it is always free-only', () => {
  assert.equal(resolveStrictRouteFamily('opencode-anonymous-free', BOUND), 'cloudflare-workers-ai');
  assert.equal(resolveStrictRouteFamily('opencode-anonymous-free', 'opencode/deepseek-v4.1-flash-free'), 'opencode-anonymous-free');
  assert.equal(resolveStrictRouteFamily('codex-openai', BOUND), 'codex-openai');
  assert.equal(resolveStrictRouteFamily(null, BOUND), null);
  assert.ok(routeAsksFree('opencode-anonymous-free', BOUND));
  assert.ok(isProvenFreeRoute('opencode-anonymous-free', BOUND));
  assert.ok(isProvenFreeRoute('opencode-anonymous-free', 'opencode/deepseek-v4.1-flash-free'));
  assert.ok(!isProvenFreeRoute('opencode-anonymous-free', 'anthropic/claude'));
  assert.ok(isFreeFamily('cloudflare-workers-ai') && isProvenFreeFamily('cloudflare-workers-ai'));
});

test('a daemon one-shot never takes the Cloudflare model through the anonymous opencode route', () => {
  assert.throws(() => applyOpencodeOneShotRoute({}, BOUND, ['acp'], '/tmp'), MissionPreflightRefusedError);
});

test('AIOS writer: DeepSeek route as before; Cloudflare only on explicit operator opt-in', () => {
  assert.ok(aiosWriterRouteAllowed('opencode', 'opencode/deepseek-v4.1-flash-free', {}));
  assert.ok(!aiosWriterRouteAllowed('opencode', BOUND, {}));
  assert.ok(aiosWriterRouteAllowed('opencode', BOUND, { TIMON_AIOS_WRITER_ROUTE: 'cloudflare-workers-ai' }));
  assert.ok(!aiosWriterRouteAllowed('codex', BOUND, { TIMON_AIOS_WRITER_ROUTE: 'cloudflare-workers-ai' }));
  assert.ok(!aiosWriterRouteAllowed('opencode', 'opencode/other-free', { TIMON_AIOS_WRITER_ROUTE: 'cloudflare-workers-ai' }));
  assert.ok(!aiosWriterRouteAllowed('opencode', `${CLOUDFLARE_ROUTE.modelNamespace}/x`, { TIMON_AIOS_WRITER_ROUTE: 'cloudflare-workers-ai' }));
});

// ------------------------------------------------------------ production entrypoint = HOLD/REFUSED

test('production dependencies: an opted-in valid binding is HOLD before inference (no evidence source); nothing is started', async () => {
  const f = fixture();
  try {
    const up = upstream(() => okStream());
    const prod = { ...productionCloudflareDeps({ home: () => f.home, platform: 'linux', retainingRoots: () => f.cwd }), bindingPath: () => f.bindingFile, fetch: up.fetch, onReceipt: undefined };
    // Release table is empty: the binding's model is refused first.
    await refuses(launch(f, prod), /not a release-vouched free-plan model/);
    // With a TEST ONLY model table the production evidence (none) still holds the route.
    const env: NodeJS.ProcessEnv = { PATH: '/usr/bin' };
    await holds(launch(f, { ...prod, models: TEST_ONLY_MODELS }, { env }), /no authoritative machine-readable account-bound free hard-cap evidence/);
    assert.equal(up.calls.length, 0);
    assert.equal(env.OPENCODE_CONFIG_CONTENT, undefined, 'no route was imposed');
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('not opted in, wrong platform, wrong args, wrong launch model: refused', async () => {
  const f = fixture();
  try {
    await refuses(launch(f, deps(f, { bindingPath: () => undefined })), /not opted in/);
    await refuses(launch(f, deps(f, { platform: 'darwin' })), /platform darwin/);
    await refuses(launch(f, deps(f), { args: ['acp', '--print-logs'] }), /opencode acp/);
    await refuses(launch(f, deps(f), { model: cloudflareOpencodeModel('@cf/other/model') }), /exactly the bound model/);
    await refuses(launch(f, deps(f), { model: 'opencode/deepseek-v4.1-flash-free' }), /exactly the bound model/);
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('binding: extra key, version, account, model shape and unvouched model are refused', async () => {
  for (const [binding, pattern] of [
    [{ extra: 1 }, /exactly/], [{ version: 'v0' }, /version/], [{ account_id: 'ABC' }, /account_id/],
    [{ model: 'auto' }, /concrete/], [{ model: '@cf/meta/llama-3.1-8b-instruct' }, /release-vouched/],
    [{ request_timeout_ms: 0 }, /request_timeout_ms/], [{ credential_file: 'relative/token' }, /credential_file/],
  ] as const) {
    const f = fixture(binding as Record<string, unknown>);
    try { await refuses(launch(f, deps(f)), pattern); } finally { rmSync(f.dir, { recursive: true, force: true }); }
  }
});

test('custody: open permissions, symlinks, fence-readable or in-mission credential, Cloudflare env are refused', async () => {
  let f = fixture();
  try {
    chmodSync(f.credFile, 0o640);
    await refuses(launch(f, deps(f)), /permissions are too open/);
    chmodSync(f.credFile, 0o600);
    await refuses(launch(f, deps(f), { fence: null }), /no enabled mission fence/);
    await refuses(launch(f, deps(f), { fence: { ...f.fence, deny: [] } }), /fence lets the agent read/);
    await refuses(launch(f, deps(f), { env: { PATH: '/usr/bin', CLOUDFLARE_API_TOKEN: 'x' } }), /Cloudflare variable/);
    await refuses(launch(f, deps(f), { env: { PATH: '/usr/bin', SOMETHING: `prefix${TOKEN}` } }), /carries the route credential/);
    await refuses(launch(f, deps(f), { cwd: f.custody }), /inside a mission folder|retain/);
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
  f = fixture();
  try {
    const link = join(f.custody, 'link'); symlinkSync(f.credFile, link);
    writeFileSync(f.bindingFile, JSON.stringify({ version: CLOUDFLARE_ROUTE.bindingVersion, account_id: ACCOUNT, model: TEST_ONLY_MODEL, credential_file: link, request_timeout_ms: 5000 }), { mode: 0o600 });
    await refuses(launch(f, deps(f)), /goes through a link/);
    writeFileSync(f.credFile, 'not a token!\n', { mode: 0o600 });
    writeFileSync(f.bindingFile, JSON.stringify({ version: CLOUDFLARE_ROUTE.bindingVersion, account_id: ACCOUNT, model: TEST_ONLY_MODEL, credential_file: f.credFile, request_timeout_ms: 5000 }), { mode: 0o600 });
    await refuses(launch(f, deps(f)), /does not hold one token/);
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('evidence: spoofed plan, price claim, account, token, model, staleness, authority or source are HOLD with zero provider calls', async () => {
  for (const [ev, pattern] of [
    [evidenceSource({ plan: 'workers-paid' }), /Workers Free/],
    [evidenceSource({ price: 0 }), /exactly the expected/],
    [evidenceSource({ account_id: 'f'.repeat(32) }), /another account/],
    [evidenceSource({ token_id: '0'.repeat(16) }), /another token/],
    [evidenceSource({ model: '@cf/other/model' }), /another model/],
    [evidenceSource({ observed_at: Date.now() - 60_000 }), /not fresh/],
    [evidenceSource({ authoritative: 'yes' }), /not authoritative/],
    [evidenceSource({ provider_hard_cap: false }), /hard cap/],
    [evidenceSource({ paid_models_accessible: true }), /paid usage/],
    [evidenceSource({}, 'self-declared'), /not release-vouched/],
    [{ id: TEST_ONLY_SOURCE, read: async () => { throw new Error('down'); } }, /could not be read/],
  ] as const) {
    const f = fixture();
    const up = upstream(() => okStream());
    try {
      await holds(launch(f, deps(f, { evidence: ev as FreeEvidenceSource, fetch: up.fetch })), pattern);
      assert.equal(up.calls.length, 0);
    } finally { rmSync(f.dir, { recursive: true, force: true }); }
  }
});

// ------------------------------------------------------------ TEST ONLY positive transport path

test('TEST ONLY positive path: exact URL, exact content, credential only upstream, capability only in the mission', async () => {
  const f = fixture();
  const up = upstream(() => okStream());
  const ev = evidenceSource();
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch, evidence: ev }));
    assert.equal(grant.evidence.family, 'cloudflare-workers-ai');
    assert.equal(grant.evidence.endpoint, ENDPOINT);
    assert.equal(grant.evidence.credential, 'broker-custody');
    assert.ok(!JSON.stringify(env).includes(TOKEN), 'the credential never enters the mission environment');
    assert.equal(env.OPENCODE_AUTH_CONTENT, '{}');
    const cfg = JSON.parse(env.OPENCODE_CONFIG_CONTENT!);
    assert.deepEqual(cfg.enabled_providers, [CLOUDFLARE_ROUTE.modelNamespace]);
    assert.equal(cfg.model, BOUND);
    assert.match(brokerOf(env).url, /^http:\/\/127\.0\.0\.1:\d+\/v1$/);
    grant.witness();
    const body = chat({ tools: [{ type: 'function', function: { name: 'read', parameters: {} } }] });
    const res = await post(env, body);
    assert.equal(res.status, 200);
    assert.match(res.text, /\[DONE\]/);
    assert.equal(up.calls.length, 1);
    assert.equal(up.calls[0]!.url, ENDPOINT);
    assert.equal(up.calls[0]!.body, JSON.stringify(JSON.parse(body)), 'the checked value is what is sent (canonical)');
    assert.equal(up.calls[0]!.headers.authorization, `Bearer ${TOKEN}`);
    assert.ok(ev.reads >= 2, 'evidence read at launch and again before the request');
    assert.equal(await grant.afterExit!(), null, 'a clean run leaves no violation');
    assert.ok(!grant.observeFailure!());
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('TEST ONLY tool round trip: complete streamed tool call, then its result answers the same id', async () => {
  const f = fixture();
  let n = 0;
  const up = upstream(() => (++n === 1 ? toolStream() : okStream()));
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch }));
    const first = await post(env, chat({ tools: [{ type: 'function', function: { name: 'read', parameters: { type: 'object' } } }] }));
    assert.equal(first.status, 200);
    assert.match(first.text, /call_1/);
    const history = [{ role: 'user', content: 'x' }, { role: 'assistant', content: null, tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'read', arguments: '{"path":"a"}' } }] }];
    assert.equal((await post(env, chat({ messages: [...history, { role: 'tool', tool_call_id: 'call_9', content: 'r' }] }))).status, 400, 'a result for no call is refused');
    assert.equal(up.calls.length, 1);
    assert.equal((await post(env, chat({ messages: [...history, { role: 'tool', tool_call_id: 'call_1', content: 'r' }] }))).status, 200);
    assert.equal(up.calls.length, 2);
    assert.equal(await grant.afterExit!(), null);
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('broker: wrong capability, extra auth, other model, extra key, other path, bad Host or n are refused locally', async () => {
  const f = fixture();
  const up = upstream(() => okStream());
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch }));
    const b = brokerOf(env);
    const wrong = await fetch(b.url + '/chat/completions', { method: 'POST', headers: { authorization: 'Bearer nope', 'content-type': 'application/json' }, body: chat() });
    assert.equal(wrong.status, 401);
    assert.equal((await post(env, chat(), { 'x-api-key': 'k' })).status, 400);
    assert.equal((await post(env, chat(), { 'cf-aig-authorization': 'Bearer k' })).status, 400);
    assert.equal((await post(env, chat({ model: '@cf/other/model' }))).status, 400);
    assert.equal((await post(env, chat({ provider: { order: ['x'] } }))).status, 400);
    assert.equal((await post(env, chat({ n: 2 }))).status, 400);
    assert.equal((await post(env, chat(), {}, '/models')).status, 400);
    assert.equal((await post(env, chat(), { 'content-type': 'text/plain' })).status, 400);
    assert.equal(up.calls.length, 0, 'nothing reached the provider');
    assert.equal(await grant.afterExit!(), null);
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

async function terminal(answer: (n: number, call: Call) => Promise<UpstreamResponse> | UpstreamResponse, expect: { status?: number; outcome: string; explicit: boolean; reason?: RegExp }, timeoutMs?: number) {
  const f = fixture({}, timeoutMs ? { timeoutMs } : {});
  const up = upstream(answer);
  const receipts: string[] = [];
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch, onReceipt: (r) => receipts.push(r.outcome) }));
    const first = await post(env).catch(() => ({ status: -1, text: '' }));
    if (expect.status !== undefined) assert.equal(first.status, expect.status);
    assert.equal(up.calls.length, 1);
    // An agent-side retry (the AI SDK retries 429/5xx by default) never reaches the provider.
    const again = await post(env);
    assert.equal(again.status, 503);
    assert.equal(up.calls.length, 1, 'no replay, no retry');
    assert.ok(receipts.includes(expect.outcome), `${receipts.join(',')} has ${expect.outcome}`);
    assert.equal(grant.observeFailure!.observedFailure!(), expect.explicit);
    if (expect.explicit) assert.match(grant.observeFailure!()!, expect.reason!); else assert.equal(grant.observeFailure!(), null);
    assert.throws(() => grant.witness(), MissionPreflightRefusedError);
    const reason = await grant.afterExit!();
    assert.ok(reason && !reason.includes(TOKEN));
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
}

test('429 code 3036: quota terminal, explicit, STOP, no retry', () =>
  terminal(() => errorAnswer(429, { success: false, errors: [{ code: 3036, message: 'Account limited' }] }), { status: 429, outcome: 'quota-terminal', explicit: true, reason: /3036/ }));
test('403 code 5035: paid-only terminal, explicit, STOP, no retry', () =>
  terminal(() => errorAnswer(403, { success: false, errors: [{ code: 5035, message: 'requires Workers Paid' }] }), { status: 403, outcome: 'paid-only-terminal', explicit: true, reason: /5035/ }));
test('429 without code 3036 is not read as quota: terminal UNKNOWN, no retry', () =>
  terminal(() => errorAnswer(429, { error: 'slow down' }), { status: 429, outcome: 'http-terminal', explicit: false }));
test('429 code 3040 capacity: terminal, not quota, no retry', () =>
  terminal(() => errorAnswer(429, { errors: [{ code: 3040 }] }), { status: 429, outcome: 'capacity-terminal', explicit: false }));
test('timeout: UNKNOWN, no retry', () =>
  terminal((_n, call) => new Promise((_r, reject) => call.signal.addEventListener('abort', () => reject(new Error('aborted')))), { status: 502, outcome: 'unknown-timeout', explicit: false }, 50));
test('lost acknowledgement (transport error after send): UNKNOWN, no replay', () =>
  terminal(() => { throw new Error('socket hang up'); }, { status: 502, outcome: 'unknown-transport', explicit: false }));
test('truncated stream (no [DONE]): UNKNOWN, no retry', () =>
  terminal(() => ({ status: 200, headers: headers('text/event-stream'), body: stream([chunk({ choices: [{ index: 0, delta: { content: 'x' }, finish_reason: null }] })]) }), { outcome: 'unknown-truncated', explicit: false }));
test('answer naming another model: route violation, STOP', () =>
  terminal(() => okStream('@cf/other/model'), { outcome: 'route-violation', explicit: false }));
test('redirect: route violation, STOP', () =>
  terminal(() => ({ ...okStream(), redirected: true, url: 'https://evil.example/' }), { status: 502, outcome: 'route-violation', explicit: false }));

test('cancellation mid-stream aborts the provider call, UNKNOWN, no retry, no fallback', async () => {
  const f = fixture();
  let aborted = false;
  const up = upstream((_n, call) => {
    call.signal.addEventListener('abort', () => { aborted = true; });
    return { status: 200, headers: headers('text/event-stream'), body: stream([chunk({ choices: [{ index: 0, delta: { content: 'x' }, finish_reason: null }] })], true, call.signal) };
  });
  const receipts: string[] = [];
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch, onReceipt: (r) => receipts.push(r.outcome) }));
    const controller = new AbortController();
    const b = brokerOf(env);
    const pending = fetch(b.url + '/chat/completions', { method: 'POST', headers: { authorization: `Bearer ${b.capability}`, 'content-type': 'application/json' }, body: chat(), signal: controller.signal });
    for (let i = 0; i < 100 && up.calls.length === 0; i++) await new Promise((r) => setTimeout(r, 5));
    // The answer is held until it is complete: the client has nothing yet when it cancels.
    controller.abort();
    await assert.rejects(pending);
    for (let i = 0; i < 50 && !receipts.includes('unknown-cancelled'); i++) await new Promise((r) => setTimeout(r, 10));
    assert.ok(aborted, 'provider call aborted');
    assert.ok(receipts.includes('unknown-cancelled'), receipts.join(','));
    assert.equal((await post(env)).status, 503);
    assert.equal(up.calls.length, 1);
    assert.ok(await grant.afterExit!());
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('evidence turning to HOLD between requests: nothing sent, STOP', async () => {
  const f = fixture();
  const up = upstream(() => okStream());
  let paid = false;
  const ev: FreeEvidenceSource = { id: TEST_ONLY_SOURCE, read: async (q) => ({ version: 'cloudflare-free-evidence.v1', source: TEST_ONLY_SOURCE, authoritative: true,
    account_id: q.accountId, token_id: q.tokenId, model: q.model, plan: paid ? 'workers-paid' : 'workers-free', provider_hard_cap: true, paid_models_accessible: false, observed_at: Date.now() }) };
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch, evidence: ev }));
    assert.equal((await post(env)).status, 200);
    paid = true;
    const held = await post(env);
    assert.equal(held.status, 503);
    assert.match(held.text, /HOLD before inference/);
    assert.equal(up.calls.length, 1);
    paid = false;
    assert.equal((await post(env)).status, 503, 'a HOLD stops the launch; no new call');
    assert.equal(up.calls.length, 1);
    assert.match((await grant.afterExit!())!, /HOLD/);
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('witness: tampered env or a replaced credential after the preflight refuses the spawn and stops the broker', async () => {
  const f = fixture();
  const up = upstream(() => okStream());
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch }));
    env.OPENCODE_CONFIG_CONTENT = env.OPENCODE_CONFIG_CONTENT!.replace('127.0.0.1', 'evil.example');
    assert.throws(() => grant.witness(), MissionPreflightRefusedError);
    await grant.afterExit!();
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
  const g = fixture();
  try {
    const { grant } = await launch(g, deps(g, { fetch: up.fetch }));
    rmSync(g.credFile); writeFileSync(g.credFile, `${TOKEN}\n`, { mode: 0o600 });
    assert.throws(() => grant.witness(), /credential file changed/);
    await grant.afterExit!();
  } finally { rmSync(g.dir, { recursive: true, force: true }); }
});

test('TEST ONLY fake ACP-side client: the spawned process sees no credential and its retry after 3036 reaches nothing', async () => {
  const f = fixture();
  const up = upstream(() => errorAnswer(429, { errors: [{ code: 3036 }] }));
  try {
    const { grant, env } = await launch(f, deps(f, { fetch: up.fetch }));
    // A stand-in for opencode's provider client: reads its own config and environment, calls twice.
    const script = `
      const fs = require('node:fs');
      const environ = fs.readFileSync('/proc/self/environ', 'utf8');
      const cfg = JSON.parse(process.env.OPENCODE_CONFIG_CONTENT);
      const p = cfg.provider[${JSON.stringify(CLOUDFLARE_ROUTE.modelNamespace)}].options;
      const call = () => fetch(p.baseURL + '/chat/completions', { method: 'POST', headers: { authorization: 'Bearer ' + p.apiKey, 'content-type': 'application/json' },
        body: JSON.stringify({ model: ${JSON.stringify(TEST_ONLY_MODEL)}, messages: [{ role: 'user', content: 'x' }] }) }).then((r) => r.status);
      (async () => { const a = await call(); const b = await call();
        process.stdout.write(JSON.stringify({ a, b, sawToken: environ.includes(${JSON.stringify(TOKEN)}) || process.argv.join(' ').includes(${JSON.stringify(TOKEN)}) })); })();`;
    const child = spawn(process.execPath, ['-e', script], { env: { ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    const code = await new Promise<number | null>((resolve) => child.once('close', resolve));
    assert.equal(code, 0);
    assert.deepEqual(JSON.parse(out), { a: 429, b: 503, sawToken: false });
    assert.equal(up.calls.length, 1);
    assert.ok(grant.observeFailure!.observedFailure!());
    await grant.afterExit!();
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

// ------------------------------------------------------------ qualification CLI

test('qualification CLI: production evidence = HOLD (exit 3), no model = REFUSED (exit 2), TEST ONLY fixtures = QUALIFIED; never prints the credential', async () => {
  const f = fixture();
  try {
    const prod = { ...productionCloudflareDeps({ home: () => f.home, platform: 'linux', retainingRoots: () => f.cwd }), bindingPath: () => f.bindingFile, onReceipt: undefined };
    const lines: string[] = [];
    assert.equal(await runQualifyCli(prod, (l) => lines.push(l)), 2);
    assert.equal(JSON.parse(lines.at(-1)!).verdict, 'REFUSED');
    assert.equal(await runQualifyCli({ ...prod, models: TEST_ONLY_MODELS }, (l) => lines.push(l)), 3);
    const held = JSON.parse(lines.at(-1)!);
    assert.equal(held.verdict, 'HOLD');
    assert.equal(held.providerCalls, 0);
    assert.equal(await runQualifyCli(deps(f), (l) => lines.push(l)), 0);
    assert.equal(JSON.parse(lines.at(-1)!).verdict, 'QUALIFIED');
    assert.ok(!lines.join('\n').includes(TOKEN));
    assert.ok(!lines.join('\n').includes(ACCOUNT));
    assert.equal((await qualifyCloudflareRoute({ ...prod, bindingPath: () => undefined })).verdict, 'REFUSED');
  } finally { rmSync(f.dir, { recursive: true, force: true }); }
});

test('provider error parsing and classification are exact', () => {
  assert.equal(providerErrorCode(JSON.stringify({ errors: [{ code: 3036 }] })), 3036);
  assert.equal(providerErrorCode(JSON.stringify({ errors: [{ code: 3036 }, { code: 5035 }] })), null);
  assert.equal(providerErrorCode('not json'), null);
  assert.equal(classifyRefusal(429, 3036).outcome, 'quota-terminal');
  assert.equal(classifyRefusal(429, 5035).outcome, 'http-terminal');
  assert.equal(classifyRefusal(403, 5035).outcome, 'paid-only-terminal');
  assert.equal(classifyRefusal(403, 3036).outcome, 'http-terminal');
  assert.equal(classifyRefusal(429, null).outcome, 'http-terminal');
  assert.equal(classifyRefusal(302, null).outcome, 'route-violation');
});
