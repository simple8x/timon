import './test-home.js';
/** B31 acceptance T01-T12: authenticated AIOS bridge of the Cloudflare Workers AI broker.
 * Everything is TEST ONLY: a fixture authority on a real unix socket with a per-test key, a fake
 * upstream fetch that is the wire (an independent file counts every physical call), fixture model
 * and evidence tables. No provider, no real token, no real key. */
import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { appendFileSync, chmodSync, chownSync, existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MissionPreflightRefusedError } from './resources.js';
import type { FencePolicy } from './host/isolation.js';
import type { UpstreamFetch, UpstreamResponse, BrokerReceipt } from './cloudflare-workers-ai-broker.js';
import { startCloudflareBroker } from './cloudflare-workers-ai-broker.js';
import {
  BRIDGE_PROFILE_VERSION, CLOUDFLARE_BRIDGE_VOUCHED_AUTHORITIES, canonicalJson, openProtectedLane, realJournalIo, recoverLaneJournal, type JournalIo,
} from './cloudflare-bridge.js';
import { CLOUDFLARE_ROUTE, cloudflareOpencodeModel, productionCloudflareDeps, type CloudflareRouteDeps, type FreeEvidenceSource } from './strict-cloudflare-route.js';
import { requireStrictRoute, type RouteGrant } from './strict-route.js';
import * as fence from './aios-public-fence.js';
const { AIOS_FENCED_PREFIX } = fence;
// Namespace import: on a base without B31 the missing export fails ONE test, not the file.
const aiosRouteContext = (...a: Parameters<typeof fence.aiosRouteContext>) => (fence as Partial<typeof fence>).aiosRouteContext!(...a);
import { startFixtureAuthority, type Fault, type FixtureAuthority } from '../tests/helpers/cf-bridge-authority.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const uid = process.getuid?.() ?? 0;
const IS_ROOT = uid === 0;
const MODEL = '@cf/test-only/fixture-model';
const MODELS = Object.freeze([{ model: MODEL, freePlanSource: 'TEST ONLY', toolCallingSource: 'TEST ONLY', restToolCalls: 'verified' as const }]);
const SOURCE = 'TEST-ONLY-fixture-evidence';
const ACCOUNT = '0123456789abcdef0123456789abcdef';
const TOKEN = 'TESTONLYfakeCredentialNeverReal_0123456789abcdef';
const ENDPOINT = `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/ai/v1/chat/completions`;
const BOUND = cloudflareOpencodeModel(MODEL);
const OPERATION = 'ab'.repeat(32);
const ADMISSION = 'cd'.repeat(32);
const MISSION = '11111111-2222-4333-8444-555555555555';
const AGENT = AIOS_FENCED_PREFIX + OPERATION.slice(0, 24);
const sha = (b: string | Buffer) => createHash('sha256').update(b).digest('hex');

// ------------------------------------------------------------------ fixtures

const headers = (type: string) => ({ get: (n: string) => (n.toLowerCase() === 'content-type' ? type : null) });
function stream(chunks: string[], hang?: AbortSignal): ReadableStream<Uint8Array> {
  return new ReadableStream({ start(c) {
    for (const x of chunks) c.enqueue(new TextEncoder().encode(x));
    if (!hang) c.close(); else hang.addEventListener('abort', () => c.error(new Error('aborted')));
  } });
}
const chunk = (extra: Record<string, unknown>) => `data: ${JSON.stringify({ id: 'chatcmpl-test-only', object: 'chat.completion.chunk', model: MODEL, ...extra })}\n\n`;
const okStream = (): UpstreamResponse => ({ status: 200, headers: headers('text/event-stream'), body: stream([
  chunk({ choices: [{ index: 0, delta: { role: 'assistant', content: 'hi' }, finish_reason: null }] }), chunk({ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }), 'data: [DONE]\n\n']) });
const toolStream = (): UpstreamResponse => ({ status: 200, headers: headers('text/event-stream'), body: stream([
  chunk({ choices: [{ index: 0, delta: { role: 'assistant', content: null, tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'read', arguments: '{"path":"a"}' } }] }, finish_reason: null }] }),
  chunk({ choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] }), 'data: [DONE]\n\n']) });
const errorAnswer = (status: number, body: unknown): UpstreamResponse => ({ status, headers: headers('application/json'), body: stream([JSON.stringify(body)]) });
const chat = (extra: Record<string, unknown> = {}) => JSON.stringify({ model: MODEL, messages: [{ role: 'user', content: 'x' }], stream: true, ...extra });
const toolTurn = () => JSON.stringify({ model: MODEL, stream: true, messages: [{ role: 'user', content: 'x' },
  { role: 'assistant', content: null, tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'read', arguments: '{"path":"a"}' } }] },
  { role: 'tool', tool_call_id: 'call_1', content: 'file a' }] });

function evidenceSource(): FreeEvidenceSource {
  return { id: SOURCE, read: async (q) => ({ version: 'cloudflare-free-evidence.v1', source: SOURCE, authoritative: true, account_id: q.accountId, token_id: q.tokenId, model: q.model,
    plan: 'workers-free', provider_hard_cap: true, paid_models_accessible: false, observed_at: Date.now() }) };
}

type World = {
  dir: string; custody: string; credFile: string; bindingFile: string; cwd: string; missionDir: string; home: string; fence: FencePolicy;
  journalDir: string; fenceProfile: string; profile: string; wireFile: string; authority: FixtureAuthority; receipts: BrokerReceipt[];
  fetch: UpstreamFetch; deps: CloudflareRouteDeps;
};
type WorldOpts = { maxSends?: number; fault?: Fault; answer?: (n: number, signal: AbortSignal) => UpstreamResponse | Promise<UpstreamResponse>;
  profile?: Record<string, unknown>; vouched?: string[]; bridge?: boolean; timeoutMs?: number; journalIo?: JournalIo; journalDir?: string; base?: string };

async function world(o: WorldOpts = {}): Promise<World> {
  const dir = mkdtempSync(join(o.base ?? tmpdir(), 'timon-b31-'));
  const custody = join(dir, 'custody'); mkdirSync(custody, { mode: 0o700 });
  const credFile = join(custody, 'token'); writeFileSync(credFile, `${TOKEN}\n`, { mode: 0o600 });
  const cwd = join(dir, 'work'); mkdirSync(cwd);
  const missionDir = join(dir, 'mission'); mkdirSync(missionDir);
  const home = join(dir, 'home'); mkdirSync(home);
  const bindingFile = join(custody, 'route.json');
  writeFileSync(bindingFile, JSON.stringify({ version: CLOUDFLARE_ROUTE.bindingVersion, account_id: ACCOUNT, model: MODEL, credential_file: credFile, request_timeout_ms: o.timeoutMs ?? 10_000 }), { mode: 0o600 });
  const journalDir = o.journalDir ?? join(dir, 'journal');
  if (!o.journalDir) mkdirSync(journalDir, { mode: 0o700 });
  const fenceProfile = join(dir, 'aios-fence-profile.json'); writeFileSync(fenceProfile, '{"fixture":"TEST ONLY AIOS fence profile"}', { mode: 0o644 });
  const authority = await startFixtureAuthority({ dir, maxSends: o.maxSends ?? 2, ttlMs: 60_000, sessionMs: 600_000, ...(o.fault ? { fault: o.fault } : {}) });
  const profile = join(dir, 'bridge-profile.json');
  writeFileSync(profile, JSON.stringify({ version: BRIDGE_PROFILE_VERSION, operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION,
    fence_profile_sha256: sha(readFileSync(fenceProfile)), authority_signer: authority.signer, authority_key: authority.publicKeyHex,
    authority_socket: authority.socket, authority_uid: uid, authority_gid: process.getgid?.() ?? 0, ...o.profile }), { mode: 0o600 });
  const wireFile = join(dir, 'wire.log');
  const fence: FencePolicy = { mode: 'strict' as never, enabled: true, ro: ['/'], rw: [cwd, missionDir], exec: ['/'], deny: [custody, journalDir, join(dir, 'authority')], denyUnderTimonHome: [], unixSockets: 'deny', ignored: [] };
  let n = 0;
  const answer = o.answer ?? (() => okStream());
  const fetch: UpstreamFetch = async (url, init) => {
    n++;
    appendFileSync(wireFile, `${sha(Buffer.from(init.body))} ${url} ${init.headers.authorization === `Bearer ${TOKEN}` ? 'token' : 'no-token'}\n`);
    return answer(n, init.signal);
  };
  const receipts: BrokerReceipt[] = [];
  const deps: CloudflareRouteDeps = {
    bindingPath: () => bindingFile, models: MODELS, evidence: evidenceSource(), vouchedEvidenceSources: [SOURCE], fetch, uid: () => uid, now: Date.now,
    home: () => home, platform: 'linux', retainingRoots: () => cwd, maxRequestBytes: 1 << 20, maxResponseBytes: 1 << 20, onReceipt: (r) => receipts.push(r),
    ...(o.bridge === false ? {} : { bridge: { profilePath: () => profile, trustedOwners: [0, uid], vouchedAuthorities: o.vouched ?? [authority.publicKeyHex], journalDir, sameUidAuthority: 'TEST-ONLY-fixture' as const,
      ...(o.journalIo ? { journalIo: o.journalIo } : {}) } }),
  };
  return { dir, custody, credFile, bindingFile, cwd, missionDir, home, fence, journalDir, fenceProfile, profile, wireFile, authority, receipts, fetch, deps };
}

const wire = (w: World): string[] => (existsSync(w.wireFile) ? readFileSync(w.wireFile, 'utf8').trim().split('\n').filter(Boolean) : []);
const journalOf = (w: World) => join(w.journalDir, `${OPERATION}.jsonl`);
/** Recovery pinned outside the journal (R1 F1): the fixture authority's own key. */
const pinOf = (w: World) => ({ operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION, signer: w.authority.signer, key: w.authority.publicKeyHex,
  bridgeProfileSha256: sha(readFileSync(w.profile)), fenceProfileSha256: sha(readFileSync(w.fenceProfile)) });
const recovered = (w: World) => recoverLaneJournal(journalOf(w), pinOf(w));
const noAdmission = (w: World) => !existsSync(journalOf(w)) || recovered(w).sends.length === 0;

async function launch(w: World, over: { aios?: boolean; env?: NodeJS.ProcessEnv; mission?: string; agent?: string } = {}): Promise<{ grant: RouteGrant; env: NodeJS.ProcessEnv }> {
  const env: NodeJS.ProcessEnv = over.env ?? { PATH: '/usr/bin:/bin', HOME: w.home };
  const grant = await requireStrictRoute({
    family: 'cloudflare-workers-ai', provider: null, model: BOUND, env, args: ['acp'], cwd: w.cwd, missionDir: w.missionDir, freeOnly: true, fencePolicy: w.fence,
    aios: over.aios === false ? null : { agent: over.agent ?? AGENT, mission: over.mission ?? MISSION, fenceProfilePath: w.fenceProfile },
  }, { fetch: async () => { throw new Error('no metadata fetch'); }, home: () => w.home, platform: 'linux', retainingRoots: () => w.cwd, cloudflare: w.deps });
  open.add(grant);
  return { grant, env };
}
/** Every grant ends with its test, passed or failed: a failing test leaks no broker or lane. */
const open = new Set<RouteGrant>();
afterEach(async () => { for (const g of [...open]) { open.delete(g); await g.afterExit?.().catch(() => undefined); } });
/** A wait that fails instead of hanging (a base without B31 never asks the authority). */
const within = <T>(p: Promise<T>, ms = 5_000): Promise<T> => Promise.race([p, new Promise<T>((_r, rej) => setTimeout(() => rej(new Error(`not reached within ${ms} ms`)), ms).unref())]);
function brokerOf(env: NodeJS.ProcessEnv): { url: string; capability: string } {
  const p = JSON.parse(env.OPENCODE_CONFIG_CONTENT!).provider[CLOUDFLARE_ROUTE.modelNamespace].options;
  return { url: p.baseURL, capability: p.apiKey };
}
async function post(env: NodeJS.ProcessEnv, body = chat(), signal?: AbortSignal): Promise<{ status: number; text: string }> {
  const b = brokerOf(env);
  try {
    const res = await fetch(`${b.url}/chat/completions`, { method: 'POST', headers: { authorization: `Bearer ${b.capability}`, 'content-type': 'application/json' }, body, signal });
    return { status: res.status, text: await res.text() };
  } catch { return { status: 0, text: '' }; }
}
const holds = (p: Promise<unknown>, pattern?: RegExp) => assert.rejects(p, (e: unknown) => {
  assert.ok(e instanceof MissionPreflightRefusedError, String(e));
  assert.match((e as Error).message, / HOLD before inference: /);
  if (pattern) assert.match((e as Error).message, pattern);
  assert.ok(!(e as Error).message.includes(TOKEN));
  return true;
});
const outcomes = (w: World) => w.receipts.map((r) => r.outcome);
const settle = (ms = 30) => new Promise((r) => setTimeout(r, ms));
/** A completed protected exchange: the receipt says completed and the authority agrees. */
async function finish(g: RouteGrant): Promise<void> { await g.afterExit?.(); }

// ------------------------------------------------------------------ T01 standalone + default HOLD

test('B31-T01 standalone B29 route (no AIOS mission) is unchanged: legacy receipt shape, no lane, no journal', async () => {
  const w = await world();
  const { grant, env } = await launch(w, { aios: false });
  grant.witness();
  assert.equal((await post(env)).status, 200);
  await settle();
  assert.deepEqual(outcomes(w), ['completed']);
  assert.deepEqual(Object.keys(w.receipts[0]!).sort(), ['at', 'code', 'outcome', 'reason', 'requestSha256', 'seq', 'status', 'upstream']);
  assert.equal(wire(w).length, 1);
  assert.equal(w.authority.log.length, 0, 'the standalone route never talks to an AIOS authority');
  assert.ok(noAdmission(w));
  await finish(grant);
});

test('B31-T01 protected mission without bridge / with production deps / unvouched authority: HOLD, zero broker, zero sends', async () => {
  const w = await world({ bridge: false });
  let reads = 0;
  const src = w.deps.evidence!; w.deps.evidence = { id: src.id, read: async (q, s) => { reads++; return src.read(q, s); } };
  await holds(launch(w), /needs the authenticated AIOS bridge/);
  assert.equal(reads, 0, 'refused before the credential and evidence');
  const prod = productionCloudflareDeps({ home: () => w.home, platform: 'linux', retainingRoots: () => w.cwd });
  assert.equal(prod.bridge, null);
  assert.deepEqual([...CLOUDFLARE_BRIDGE_VOUCHED_AUTHORITIES], []);
  const w2 = await world({ vouched: [...CLOUDFLARE_BRIDGE_VOUCHED_AUTHORITIES] });
  await holds(launch(w2), /not release-vouched/);
  assert.equal(w2.authority.log.length, 0);
  assert.equal(wire(w).length + wire(w2).length, 0);
  assert.equal(existsSync(journalOf(w2)), false);
});

test('B31-T01 aiosRouteContext marks only protected AIOS agents', () => {
  assert.equal(aiosRouteContext('plain.agent', MISSION, '/p'), null);
  assert.deepEqual(aiosRouteContext(AGENT, MISSION, '/p'), { agent: AGENT, mission: MISSION, fenceProfilePath: '/p' });
});

// ------------------------------------------------------------------ T02 digest binding

test('B31-T02 the admitted digest is the SHA-256 of the exact canonical bytes on the wire', async () => {
  const w = await world();
  const { grant, env } = await launch(w);
  const raw = '{ "stream": true, "messages": [ {"content":"x","role":"user"} ], "model": "' + MODEL + '" }';
  assert.equal((await post(env, raw)).status, 200);
  const admit = w.authority.log.find((l) => l.kind === 'cf-bridge-admit')!;
  const onWire = wire(w)[0]!.split(' ')[0];
  assert.equal(admit.body.request_sha256, onWire);
  assert.notEqual(onWire, sha(raw), 'canonical bytes, not the raw client bytes');
  assert.equal(admit.body.request_bytes, Buffer.byteLength(JSON.stringify(JSON.parse(raw))));
  await finish(grant);
});

for (const [name, mutate] of [
  ['ACK for another digest', (b: Record<string, unknown>) => ({ ...b, request_sha256: 'ee'.repeat(32) })],
  ['ACK for another byte count', (b: Record<string, unknown>) => ({ ...b, request_bytes: (b.request_bytes as number) + 1 })],
] as const) {
  test(`B31-T02 ${name}: zero sends`, async () => {
    const w = await world({ fault: (kind, _req, reply) => (kind === 'cf-bridge-admit' ? { body: mutate(reply) } : undefined) });
    const { grant, env } = await launch(w);
    assert.equal((await post(env)).status, 503);
    assert.equal(wire(w).length, 0);
    assert.deepEqual(outcomes(w), ['held']);
    assert.equal((await post(env)).status, 503, 'latched: no further send');
    assert.equal(wire(w).length, 0);
    await finish(grant);
  });
}

test('B31-T02 duplicate JSON key: refused locally, no admission asked, zero sends', async () => {
  const w = await world();
  const { grant, env } = await launch(w);
  const r = await post(env, `{"model":"${MODEL}","model":"@cf/foreign/model","messages":[{"role":"user","content":"x"}]}`);
  assert.equal(r.status, 400);
  assert.equal(w.authority.log.filter((l) => l.kind === 'cf-bridge-admit').length, 0);
  assert.equal(wire(w).length, 0);
  await finish(grant);
});

test('B31-T02 canonical JSON equals AIOS canonical() (python json.dumps sort_keys, ensure_ascii)', (t) => {
  const py = spawnSync('python3', ['-c', 'import json,sys;v=json.loads(sys.stdin.read());print(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False),end="")'], {
    input: JSON.stringify([{ b: 1, a: '\u00e9\u007f\u0001\n"\\/', z: [null, true, false, -3, 'π😀'], A: {}, aa: 'x' }, '\u00fc', 9007199254740991]) });
  if (py.status !== 0) { t.skip('NOT RUN: python3 unavailable'); return; }
  assert.equal(canonicalJson([{ b: 1, a: '\u00e9\u007f\u0001\n"\\/', z: [null, true, false, -3, 'π😀'], A: {}, aa: 'x' }, '\u00fc', 9007199254740991]), py.stdout.toString());
  assert.throws(() => canonicalJson({ x: 1.5 }));
  assert.throws(() => canonicalJson('\ud800'));
});

// ------------------------------------------------------------------ T03 authentication / binding

const helloFaults: [string, Fault | null, Record<string, unknown> | null][] = [
  ['wrong signing key (impostor peer)', (k, _q, r) => (k === 'cf-bridge-hello' ? { signWith: generateKeyPairSync('ed25519').privateKey, body: r } as never : undefined), null],
  ['wrong signer name', (k) => (k === 'cf-bridge-hello' ? { signer: 'someone-else' } : undefined), null],
  ['wrong version in the signed bytes', (k) => (k === 'cf-bridge-hello' ? { version: 'timon.cf-bridge.v0' } : undefined), null],
  ['other operation', (k, _q, r) => (k === 'cf-bridge-hello' ? { body: { ...r, operation: 'ef'.repeat(32) } } : undefined), null],
  ['other mission', (k, _q, r) => (k === 'cf-bridge-hello' ? { body: { ...r, mission: '99999999-2222-4333-8444-555555555555' } } : undefined), null],
  ['other fence profile', (k, _q, r) => (k === 'cf-bridge-hello' ? { body: { ...r, fence_profile_sha256: '00'.repeat(32) } } : undefined), null],
  ['other nonce', (k, _q, r) => (k === 'cf-bridge-hello' ? { body: { ...r, nonce: '00'.repeat(32) } } : undefined), null],
  ['no signed budget', (k, _q, r) => (k === 'cf-bridge-hello' ? { body: { ...r, max_sends: 0 } } : undefined), null],
  ['expired session', (k, _q, r) => (k === 'cf-bridge-hello' ? { body: { ...r, not_after_ms: Date.now() - 1 } } : undefined), null],
  ['extra field', (k, _q, r) => (k === 'cf-bridge-hello' ? { body: { ...r, retry: true } } : undefined), null],
  ['unsigned refusal', (k) => (k === 'cf-bridge-hello' ? { refuse: 'no' } : undefined), null],
  ['profile for another mission', null, { mission: '99999999-2222-4333-8444-555555555555' }],
  ['profile for another agent', null, { agent: AIOS_FENCED_PREFIX + 'other' }],
  ['profile for another fence profile', null, { fence_profile_sha256: '11'.repeat(32) }],
  ['profile names another authority uid than the socket owner', null, { authority_uid: uid + 1 }],
];
for (const [name, fault, profile] of helloFaults) {
  test(`B31-T03 session: ${name} → HOLD before the broker, zero sends`, async () => {
    const w = await world({ ...(fault ? { fault } : {}), ...(profile ? { profile } : {}) });
    await holds(launch(w));
    assert.equal(wire(w).length, 0);
    assert.ok(noAdmission(w), 'no admission recorded');
  });
}

for (const [name, mutate] of [
  ['other ordinal', (b: Record<string, unknown>) => ({ ...b, ordinal: 2 })],
  ['other session', (b: Record<string, unknown>) => ({ ...b, session: '00'.repeat(32) })],
  ['other operation', (b: Record<string, unknown>) => ({ ...b, operation: 'ef'.repeat(32) })],
  ['other mission', (b: Record<string, unknown>) => ({ ...b, mission: '99999999-2222-4333-8444-555555555555' })],
  ['other admission', (b: Record<string, unknown>) => ({ ...b, admission: '00'.repeat(32) })],
  ['other nonce (replayed ACK)', (b: Record<string, unknown>) => ({ ...b, nonce: '00'.repeat(32) })],
  ['expired ACK', (b: Record<string, unknown>) => ({ ...b, expires_at_ms: Date.now() - 1 })],
] as const) {
  test(`B31-T03 admission: ${name} → zero sends, lane latched`, async () => {
    const w = await world({ fault: (k, _q, r) => (k === 'cf-bridge-admit' ? { body: mutate(r) } : undefined) });
    const { grant, env } = await launch(w);
    assert.equal((await post(env)).status, 503);
    assert.equal(wire(w).length, 0);
    assert.equal(recovered(w).sends[0]?.state, 'UNKNOWN', 'the authority may hold it admitted: UNKNOWN, never retried');
    assert.throws(() => grant.witness(), /latched|stopped/);
    await finish(grant);
  });
}

test('B31-T03 admission ACK signed by another key: zero sends', async () => {
  const other = generateKeyPairSync('ed25519').privateKey;
  const w = await world({ fault: (k) => (k === 'cf-bridge-admit' ? { signWith: other } : undefined) });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 503);
  assert.equal(wire(w).length, 0);
  await finish(grant);
});

test('B31-T03 untrusted paths: socket via symlink, socket under an others-writable dir, profile writable/linked → HOLD, zero', async () => {
  const w1 = await world();
  const link = join(w1.dir, 'link.sock'); symlinkSync(w1.authority.socket, link);
  writeFileSync(w1.profile, readFileSync(w1.profile, 'utf8').replace(w1.authority.socket, link));
  await holds(launch(w1), /link/);
  const w2 = await world();
  chmodSync(dirname(w2.authority.socket), 0o777);
  await holds(launch(w2), /others can change/);
  const w3 = await world();
  chmodSync(w3.profile, 0o666);
  await holds(launch(w3), /permissions are too open/);
  const w4 = await world();
  const pl = join(w4.dir, 'profile-link.json'); symlinkSync(w4.profile, pl); w4.deps.bridge = { ...w4.deps.bridge!, profilePath: () => pl };
  await holds(launch(w4), /link/);
  assert.equal(wire(w1).length + wire(w2).length + wire(w3).length + wire(w4).length, 0);
});

test('B31-T03 actual OS boundary: the authority socket owned by another uid (chown) → HOLD, zero', { skip: IS_ROOT ? false : 'NOT RUN: needs root to chown a socket' }, async () => {
  const w = await world();
  chownSync(w.authority.socket, 65534, 65534);
  await holds(launch(w), /owned by another uid/);
  assert.equal(w.authority.log.length, 0);
  assert.equal(wire(w).length, 0);
});

// ------------------------------------------------------------------ T04 positive

test('B31-T04 fixture grant: one request → exactly one wire call, COMPLETED at Timon and the authority', async () => {
  const w = await world();
  const { grant, env } = await launch(w);
  grant.witness();
  const r = await post(env);
  assert.equal(r.status, 200);
  await settle();
  assert.equal(wire(w).length, 1);
  assert.match(wire(w)[0]!, new RegExp(` ${ENDPOINT.replace(/[/.]/g, '\\$&')} token$`));
  assert.deepEqual(outcomes(w), ['completed']);
  assert.equal(w.receipts[0]!.sendSeq, 1);
  assert.deepEqual(recovered(w).sends, [{ ordinal: 1, state: 'COMPLETED' }]);
  assert.equal(w.authority.sends.get(1)!.state, 'COMPLETED');
  await finish(grant);
  assert.equal(recovered(w).journal, 'OK');
});

test('B31-T04 two tool turns → exactly two calls within the signed budget; a third is HOLD, no fallback', async () => {
  const w = await world({ maxSends: 2, answer: (n) => (n === 1 ? toolStream() : okStream()) });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 200);
  assert.equal((await post(env, toolTurn())).status, 200);
  assert.equal((await post(env)).status, 503);
  await settle();
  assert.equal(wire(w).length, 2);
  assert.ok(wire(w).every((l) => l.includes(ENDPOINT)), 'one URL only');
  assert.deepEqual(outcomes(w), ['completed', 'completed', 'held']);
  assert.deepEqual(w.receipts.map((r) => r.sendSeq), [1, 2, null]);
  assert.equal(w.authority.log.filter((l) => l.kind === 'cf-bridge-admit').length, 2, 'budget refused locally, nothing asked');
  await finish(grant);
});

// ------------------------------------------------------------------ T05 STOP / cancel / drift

test('B31-T05 STOP during the evidence gate → zero, no admission asked', async () => {
  const w = await world();
  let release!: () => void;
  const gateHeld = new Promise<void>((r) => { release = r; });
  const src = w.deps.evidence!;
  let reads = 0;
  w.deps.evidence = { id: src.id, read: async (q, s) => { reads++; if (reads === 2) await gateHeld; return src.read(q, s); } };
  const { grant, env } = await launch(w);
  const p = post(env);
  await settle(50);
  // STOP from outside (route witness failure / launch end) while the gate awaits.
  writeFileSync(w.bindingFile, readFileSync(w.bindingFile, 'utf8').replace('10000', '10001'));
  assert.throws(() => grant.witness());
  release();
  assert.equal((await p).status, 503);
  assert.equal(wire(w).length, 0);
  assert.equal(w.authority.log.filter((l) => l.kind === 'cf-bridge-admit').length, 0);
  await finish(grant);
});

test('B31-T05 STOP while the authority holds the admission answer → zero sends; authority side UNKNOWN', async () => {
  let release!: () => void; let seen!: () => void;
  const held = new Promise<void>((r) => { release = r; }); const asked = new Promise<void>((r) => { seen = r; });
  const w = await world({ fault: (k) => { if (k === 'cf-bridge-admit') { seen(); return { delay: held }; } return undefined; } });
  const { grant, env } = await launch(w);
  const p = post(env);
  await within(asked);
  writeFileSync(w.bindingFile, readFileSync(w.bindingFile, 'utf8').replace('10000', '10001'));
  assert.throws(() => grant.witness()); // latches the broker: STOP
  release();
  assert.equal((await p).status, 503);
  assert.equal(wire(w).length, 0);
  assert.equal(w.authority.sends.get(1)!.state, 'ADMITTED', 'admitted at the authority, never dispatched: reconcile reads UNKNOWN');
  assert.equal(recovered(w).sends[0]!.state, 'UNKNOWN');
  await finish(grant);
});

test('B31-T05 client cancel while the admission is asked → zero sends', async () => {
  let release!: () => void; let seen!: () => void;
  const held = new Promise<void>((r) => { release = r; }); const asked = new Promise<void>((r) => { seen = r; });
  const w = await world({ fault: (k) => { if (k === 'cf-bridge-admit') { seen(); return { delay: held }; } return undefined; } });
  const { grant, env } = await launch(w);
  const ac = new AbortController();
  const p = post(env, chat(), ac.signal);
  await within(asked); ac.abort(); await settle(50); release();
  await p; await settle(50);
  assert.equal(wire(w).length, 0);
  assert.ok(outcomes(w).includes('aborted-before-send'), outcomes(w).join());
  await finish(grant);
});

test('B31-T05 drift (binding file changed) after the ACK, before the wire → zero; recorded NOT_DISPATCHED', async () => {
  const w = await world({ fault: (k) => (k === 'cf-bridge-admit' ? { delay: Promise.resolve().then(() => { writeFileSync(w.bindingFile, readFileSync(w.bindingFile, 'utf8').replace('10000', '10001')); }) } : undefined) });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 503);
  await settle(80);
  assert.equal(wire(w).length, 0);
  assert.deepEqual(outcomes(w), ['refused-stopped']);
  assert.equal(w.authority.sends.get(1)!.state, 'STOPPED_NO_SEND');
  assert.equal(recovered(w).sends[0]!.state, 'STOPPED_NO_SEND');
  await finish(grant);
});

test('B31-T05 linearization: STOP after the dispatch → the send stands, UNKNOWN, never "undone"', async () => {
  let w!: World;
  w = await world({ answer: (_n, signal) => new Promise<UpstreamResponse>((_res, rej) => signal.addEventListener('abort', () => rej(new Error('aborted')))) });
  const { grant, env } = await launch(w);
  const p = post(env);
  for (let i = 0; i < 100 && wire(w).length === 0; i++) await settle(10);
  assert.equal(wire(w).length, 1);
  writeFileSync(w.bindingFile, readFileSync(w.bindingFile, 'utf8').replace('10000', '10001'));
  assert.throws(() => grant.witness());
  assert.equal((await p).status, 502);
  await settle(80);
  assert.equal(wire(w).length, 1);
  const r = w.receipts.at(-1)!;
  assert.match(r.outcome, /^unknown-/);
  assert.match(r.reason, /UNKNOWN, no retry/);
  assert.doesNotMatch(r.reason, /undone|rolled back|cancelled at the provider/);
  assert.equal(w.authority.sends.get(1)!.state, 'UNKNOWN');
  await finish(grant);
});

test('B31-T05 admission expiry passes between ACK and dispatch (controlled clock) → zero', async () => {
  const w = await world();
  let clock = Date.now();
  const lane = await openProtectedLane({ profilePath: w.profile, trustedOwners: [0, uid], vouchedAuthorities: [w.authority.publicKeyHex], journalDir: w.journalDir, uid,
    now: () => clock, launch: { agent: AGENT, mission: MISSION, fenceProfileSha256: sha(readFileSync(w.fenceProfile)) }, route: { model: MODEL, bindingSha256: helloBinding(w) },
    signal: AbortSignal.timeout(10_000), sameUidAuthority: 'TEST-ONLY-fixture' });
  const broker = await startCloudflareBroker({ endpoint: ENDPOINT, model: MODEL, credential: TOKEN, requestTimeoutMs: 10_000, maxRequestBytes: 1 << 20, maxResponseBytes: 1 << 20,
    gate: async () => undefined, fetch: w.fetch, lane, sendWitness: () => { clock += 3_600_000; return null; } });
  const res = await fetch(`${broker.url}/chat/completions`, { method: 'POST', headers: { authorization: `Bearer ${broker.capability}`, 'content-type': 'application/json' }, body: chat() });
  assert.equal(res.status, 503);
  await settle(50);
  assert.equal(wire(w).length, 0);
  assert.equal(broker.stopped(), 'held');
  await broker.close(); lane.close();
});
function helloBinding(w: World): string { return sha(readFileSync(w.bindingFile)); }

// ------------------------------------------------------------------ T06 / T07 real crash

async function crashChild(w: World, crash: 'before-wire' | 'after-wire'): Promise<{ code: number | null; signal: string | null; out: string }> {
  const child = spawn(process.execPath, ['--import', 'tsx', join(HERE, '..', 'tests', 'helpers', 'cf-bridge-crash-child.ts'), JSON.stringify({
    profile: w.profile, journalDir: w.journalDir, wireFile: w.wireFile, crash, agent: AGENT, mission: MISSION, fenceSha: sha(readFileSync(w.fenceProfile)),
    model: MODEL, bindingSha: helloBinding(w), vouched: w.authority.publicKeyHex, timeoutMs: 10_000 })], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { out += d; });
  return new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal, out })));
}

test('B31-T06 real SIGKILL after the admission ACK, before the wire → zero sends, UNKNOWN, no replay, no respawn', async () => {
  const w = await world();
  const r = await crashChild(w, 'before-wire');
  assert.equal(r.signal, 'SIGKILL', r.out);
  assert.equal(wire(w).length, 0);
  const rec = recovered(w);
  assert.deepEqual(rec.sends, [{ ordinal: 1, state: 'UNKNOWN' }]);
  assert.equal(rec.retry, false);
  assert.equal(w.authority.sends.get(1)!.state, 'ADMITTED');
  // Same operation again: refused before any authority call (journal exists).
  const before = w.authority.log.length;
  await holds(launch(w), /already launched once/);
  assert.equal(w.authority.log.length, before);
  assert.equal(wire(w).length, 0);
});

test('B31-T06 lost admission ACK (authority admitted, answer lost) → zero sends, UNKNOWN, no replay', async () => {
  const w = await world({ fault: (k) => (k === 'cf-bridge-admit' ? { drop: true } : undefined) });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 503);
  assert.equal((await post(env)).status, 503);
  assert.equal(wire(w).length, 0);
  assert.equal(w.authority.sends.get(1)!.state, 'ADMITTED');
  assert.equal(w.authority.log.filter((l) => l.kind === 'cf-bridge-admit').length, 1, 'never asked again');
  assert.equal(recovered(w).sends[0]!.state, 'UNKNOWN');
  await finish(grant);
});

test('B31-T07 real SIGKILL after the wire, before persistence → one send, UNKNOWN, never retried', async () => {
  const w = await world();
  const r = await crashChild(w, 'after-wire');
  assert.equal(r.signal, 'SIGKILL', r.out);
  assert.equal(wire(w).length, 1);
  assert.deepEqual(recovered(w).sends, [{ ordinal: 1, state: 'UNKNOWN' }]);
  await holds(launch(w), /already launched once/);
  assert.equal(wire(w).length, 1);
});

test('B31-T07 transport loss after the wire → UNKNOWN recorded, no retry', async () => {
  const w = await world({ answer: () => { throw new Error('connection reset'); } });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 502);
  assert.equal((await post(env)).status, 503);
  await settle(50);
  assert.equal(wire(w).length, 1);
  assert.deepEqual(outcomes(w), ['unknown-transport', 'refused-stopped']);
  assert.equal(w.authority.sends.get(1)!.state, 'UNKNOWN');
  await finish(grant);
});

// ------------------------------------------------------------------ T08 durability

function enospcAt(kind: string): JournalIo {
  return { ...realJournalIo, append: (fd, bytes) => {
    if (bytes.toString('utf8').includes(`"kind":"${kind}"`)) throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' });
    realJournalIo.append(fd, bytes);
  } };
}

test('B31-T08 disk full at the OUTCOME record → client gets no answer, no completed, no further send', async () => {
  const w = await world({ journalIo: enospcAt('OUTCOME') });
  const { grant, env } = await launch(w);
  const r = await post(env);
  assert.equal(r.status, 502);
  assert.doesNotMatch(r.text, /"hi"/);
  assert.equal((await post(env)).status, 503);
  await settle(50);
  assert.equal(wire(w).length, 1);
  assert.deepEqual(outcomes(w), ['unknown-unpersisted', 'refused-stopped']);
  assert.ok(!outcomes(w).includes('completed'));
  assert.equal(recovered(w).sends[0]!.state, 'UNKNOWN');
  await finish(grant);
});

test('B31-T08 real disk full (tmpfs) at the journal OPEN → HOLD before the broker, zero', { skip: IS_ROOT ? false : 'NOT RUN: needs root to mount a tmpfs' }, async (t) => {
  const mnt = mkdtempSync(join(tmpdir(), 'timon-b31-full-'));
  const m = spawnSync('mount', ['-t', 'tmpfs', '-o', 'size=16k,mode=0700', 'tmpfs', mnt]);
  if (m.status !== 0) { t.skip('NOT RUN: mount refused'); return; }
  try {
    chmodSync(mnt, 0o700);
    spawnSync('sh', ['-c', `dd if=/dev/zero of=${mnt}/filler bs=1k 2>/dev/null; true`]);
    const w = await world({ journalDir: mnt });
    await holds(launch(w), /journal|space/);
    assert.equal(wire(w).length, 0);
    assert.equal(recovered(w).sends.length, 0);
  } finally { spawnSync('umount', [mnt]); }
});

for (const [name, fault, clientOk] of [
  ['lost VALIDATED-outcome ACK', ((k: string, q: Record<string, unknown>) => (k === 'cf-bridge-outcome' && q.phase === 'validated' ? { drop: true } : undefined)) as Fault, false],
  ['outcome ACK for another response digest', ((k: string, q: Record<string, unknown>, r: Record<string, unknown>) => (k === 'cf-bridge-outcome' && q.phase === 'validated' ? { body: { ...r, response_sha256: '00'.repeat(32) } } : undefined)) as Fault, false],
  ['outcome ACK for another ordinal', ((k: string, _q: Record<string, unknown>, r: Record<string, unknown>) => (k === 'cf-bridge-outcome' ? { body: { ...r, ordinal: 2 } } : undefined)) as Fault, false],
  ['lost delivery ACK', ((k: string) => (k === 'cf-bridge-delivery' ? { drop: true } : undefined)) as Fault, true],
] as const) {
  test(`B31-T08 ${name} → never completed, no further send`, async () => {
    const w = await world({ fault });
    const { grant, env } = await launch(w);
    const r = await post(env);
    assert.equal(r.status === 200, clientOk);
    assert.equal((await post(env)).status, 503);
    await settle(50);
    assert.equal(wire(w).length, 1);
    assert.ok(!outcomes(w).includes('completed'), outcomes(w).join());
    assert.equal(outcomes(w)[0], 'unknown-unpersisted');
    assert.notEqual(recovered(w).sends[0]!.state, 'COMPLETED');
    await finish(grant);
  });
}

test('B31-T08 torn, corrupt or missing journal never reads COMPLETED', async () => {
  const w = await world();
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 200);
  await finish(grant);
  const path = journalOf(w);
  const pin = pinOf(w);
  assert.equal(recoverLaneJournal(path, pin).sends[0]!.state, 'COMPLETED');
  const text = readFileSync(path, 'utf8');
  const torn = join(w.dir, 'torn.jsonl'); writeFileSync(torn, text); truncateSync(torn, text.length - 5);
  const flipped = join(w.dir, 'flip.jsonl'); writeFileSync(flipped, text.replace('"COMPLETED"', '"COMPLETEX"').replace('"ordinal":1', '"ordinal":1 '));
  const forged = join(w.dir, 'forged.jsonl'); writeFileSync(forged, text.split('\n').filter((l) => !l.includes('"kind":"DELIVERY"')).join('\n'));
  for (const p of [torn, flipped, forged]) {
    const r = recoverLaneJournal(p, pin);
    assert.equal(r.journal, 'CORRUPT', p);
    assert.ok(r.sends.every((s) => s.state !== 'COMPLETED'), p);
  }
  assert.deepEqual(recoverLaneJournal(join(w.dir, 'missing.jsonl'), pin), { journal: 'MISSING', authority: 'VERIFIED', operation: null, sends: [], retry: false, reason: 'no journal: nothing is proven, and nothing may be retried' });
});

// ------------------------------------------------------------------ T09 stale / replay / restart

test('B31-T09 replayed earlier ACK (exact signed envelope of ordinal 1) for ordinal 2 → refused, no double-apply', async () => {
  const w = await world({ maxSends: 3, fault: (k, q, _r, a) => {
    if (k !== 'cf-bridge-admit' || q.ordinal !== 2) return undefined;
    const first = a.replies.find((x) => 'kind' in x && x.kind === 'cf-bridge-admit-ack');
    return { raw: first };
  } });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 200);
  assert.equal((await post(env)).status, 503);
  await settle(50);
  assert.equal(wire(w).length, 1);
  await finish(grant);
});

test('B31-T09 conflicting outcome state from the authority → refused, latched, no further send', async () => {
  const w = await world({ answer: () => errorAnswer(429, { errors: [{ code: 3036 }] }), fault: (k, _q, r) => (k === 'cf-bridge-outcome' ? { body: { ...r, state: 'COMPLETED' } } : undefined) });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 429);
  assert.equal((await post(env)).status, 503);
  await settle(50);
  assert.equal(wire(w).length, 1);
  assert.equal(recovered(w).sends[0]!.state, 'UNKNOWN');
  await finish(grant);
});

test('B31-T09 local refusal between admitted sends: diagnostic seq ≠ admitted sendSeq, ordinals contiguous', async () => {
  const w = await world({ maxSends: 2 });
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 200);
  assert.equal((await post(env, '{"model":"x"}')).status, 400);
  assert.equal((await post(env)).status, 200);
  await settle(50);
  assert.deepEqual(w.receipts.map((r) => [r.seq, r.outcome, r.sendSeq]), [[1, 'completed', 1], [2, 'refused-local', null], [3, 'completed', 2]]);
  assert.deepEqual(w.authority.log.filter((l) => l.kind === 'cf-bridge-admit').map((l) => l.body.ordinal), [1, 2]);
  assert.equal(wire(w).length, 2);
  await finish(grant);
});

test('B31-T09 restart of the same operation after a clean run → refused (no respawn, no replay)', async () => {
  const w = await world();
  const { grant, env } = await launch(w);
  assert.equal((await post(env)).status, 200);
  await finish(grant);
  await holds(launch(w), /already launched once/);
  assert.equal(wire(w).length, 1);
});

// ------------------------------------------------------------------ T10 B29 terminals through the lane

for (const [name, answer, outcome, state] of [
  ['429 code 3036 quota', () => errorAnswer(429, { errors: [{ code: 3036 }] }), 'quota-terminal', 'TERMINAL_REFUSED'],
  ['403 code 5035 paid-only', () => errorAnswer(403, { errors: [{ code: 5035 }] }), 'paid-only-terminal', 'TERMINAL_REFUSED'],
  ['429 code 3040 capacity', () => errorAnswer(429, { errors: [{ code: 3040 }] }), 'capacity-terminal', 'TERMINAL_REFUSED'],
  ['bare 429', () => errorAnswer(429, { message: 'slow down' }), 'http-terminal', 'UNKNOWN'],
  ['302 redirect', () => errorAnswer(302, {}), 'route-violation', 'UNKNOWN'],
  ['answer from another URL', () => ({ ...okStream(), redirected: true, url: 'https://evil.example/x' }), 'route-violation', 'UNKNOWN'],
  ['invalid stream', () => ({ status: 200, headers: headers('text/event-stream'), body: stream(['event: x\n\n']) }), 'unknown-invalid', 'UNKNOWN'],
  ['truncated stream', () => ({ status: 200, headers: headers('text/event-stream'), body: stream([chunk({ choices: [{ index: 0, delta: { content: 'x' }, finish_reason: null }] })]) }), 'unknown-truncated', 'UNKNOWN'],
] as const) {
  test(`B31-T10 ${name} → ${outcome}, authority ${state}, one wire call, no retry`, async () => {
    const w = await world({ answer: answer as () => UpstreamResponse });
    const { grant, env } = await launch(w);
    assert.notEqual((await post(env)).status, 200);
    assert.equal((await post(env)).status, 503);
    await settle(80);
    assert.equal(wire(w).length, 1);
    assert.deepEqual(outcomes(w), [outcome, 'refused-stopped']);
    assert.equal(w.authority.sends.get(1)!.state, state);
    assert.equal(recovered(w).sends[0]!.state, state);
    assert.equal(w.authority.log.filter((l) => l.kind === 'cf-bridge-admit').length, 1);
    await finish(grant);
  });
}

// ------------------------------------------------------------------ T11 / T12 real child process

const AGENT_SCRIPT = `
const fs=require('fs'),net=require('net'),path=require('path');
const [cred,journal,sock,posts]=JSON.parse(fs.readFileSync(process.argv[1],'utf8'));
const code=(f)=>{try{f();return 'OPEN'}catch(e){return e.code||String(e)}};
const out={env:process.env,argv:process.argv,cmdline:fs.readFileSync('/proc/self/cmdline','utf8'),
  readCred:code(()=>fs.readFileSync(cred)),readJournal:code(()=>fs.readFileSync(journal)),listJournal:code(()=>fs.readdirSync(path.dirname(journal)))};
const c=net.createConnection({path:sock});
c.on('connect',()=>{out.authority='CONNECTED';c.destroy();go()});c.on('error',(e)=>{out.authority=e.code;go()});
async function go(){
  const cfg=JSON.parse(process.env.OPENCODE_CONFIG_CONTENT).provider['${CLOUDFLARE_ROUTE.modelNamespace}'].options;
  out.statuses=[];
  for(const body of posts){const r=await fetch(cfg.baseURL+'/chat/completions',{method:'POST',headers:{authorization:'Bearer '+cfg.apiKey,'content-type':'application/json'},body});out.statuses.push(r.status);await r.text()}
  process.stdout.write(JSON.stringify(out));
}`;

function runAgent(w: World, env: NodeJS.ProcessEnv, posts: string[], asNobody: boolean): Promise<Record<string, unknown>> {
  // The probe's own targets go in a file, so the agent's argv holds no path of what it must not see.
  const probe = join(w.dir, `probe-${posts.length}.json`);
  writeFileSync(probe, JSON.stringify([w.credFile, journalOf(w), w.authority.socket, posts]), { mode: 0o644 });
  const child = spawn(process.execPath, ['-e', AGENT_SCRIPT, probe], {
    env, cwd: w.cwd, stdio: ['ignore', 'pipe', 'pipe'], ...(asNobody ? { uid: 65534, gid: 65534 } : {}),
  });
  let out = ''; let err = '';
  child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { err += d; });
  return new Promise((resolve, reject) => child.once('exit', (code) => (code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`agent exit ${code}: ${err}`)))));
}

test('B31-T11 actual worker custody: env/argv carry no provider token, key or journal; credential, journal and authority socket denied; only the capability works', { skip: IS_ROOT ? false : 'NOT RUN: needs root to run the agent as another uid' }, async () => {
  // Under /tmp itself (root, sticky): the run's private tmp would keep the agent out of its own cwd.
  const w = await world({ base: '/tmp' });
  // The fixture dir must be traversable by the agent uid for its cwd; the custody, journal and authority dirs stay 0700.
  chmodSync(w.dir, 0o755); chmodSync(w.cwd, 0o777);
  const { grant, env } = await launch(w);
  grant.witness();
  let r: Record<string, unknown>;
  try { r = await runAgent(w, env, [chat()], true); } catch (error) { await finish(grant); throw error; }
  const seen = JSON.stringify(r.env) + JSON.stringify(r.argv) + String(r.cmdline);
  const priv = (w.authority.privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer);
  for (const secret of [TOKEN, priv.toString('hex'), priv.toString('base64'), journalOf(w), w.journalDir, w.credFile, w.profile]) assert.ok(!seen.includes(secret), `the agent sees ${secret.slice(0, 12)}…`);
  assert.ok(!Object.keys(r.env as object).some((k) => /^(?:CLOUDFLARE|CF)_|TIMON_AIOS_LOCAL_|BRIDGE/i.test(k)));
  assert.equal(r.readCred, 'EACCES'); assert.equal(r.readJournal, 'EACCES'); assert.equal(r.listJournal, 'EACCES');
  assert.equal(r.authority, 'EACCES', 'the agent cannot reach the AIOS authority socket');
  assert.deepEqual(r.statuses, [200], 'the broker capability works');
  const b = brokerOf(env);
  const asProvider = await fetch(`${b.url}/chat/completions`, { method: 'POST', headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' }, body: chat() });
  assert.equal(asProvider.status, 401, 'the provider token is not a capability');
  await settle(50);
  assert.equal(wire(w).length, 1);
  await finish(grant);
});

test('B31-T12 actual route → witness → real spawn → fake wire → durable outcome → close', async () => {
  const w = await world({ maxSends: 2, answer: (n) => (n === 1 ? toolStream() : okStream()) });
  const { grant, env } = await launch(w);
  grant.witness();
  const r = await runAgent(w, env, [chat(), toolTurn()], false);
  assert.deepEqual(r.statuses, [200, 200]);
  await grant.afterExit!();
  assert.equal(wire(w).length, 2);
  assert.deepEqual(recovered(w), { journal: 'OK', authority: 'VERIFIED', operation: OPERATION, sends: [{ ordinal: 1, state: 'COMPLETED' }, { ordinal: 2, state: 'COMPLETED' }], retry: false, reason: null });
  assert.deepEqual([...w.authority.sends.values()].map((s) => s.state), ['COMPLETED', 'COMPLETED']);
  assert.match(readFileSync(journalOf(w), 'utf8').trim().split('\n').at(-1)!, /"kind":"CLOSE"/);
  const { url } = brokerOf(env);
  const port = Number(new URL(url).port);
  const refused = await new Promise<boolean>((res) => { const c = createConnection({ host: '127.0.0.1', port }); c.once('connect', () => { c.destroy(); res(false); }); c.once('error', () => res(true)); });
  assert.equal(refused, true, 'broker closed with the launch');
});

test('B31-T12 wrong profile or STOP before the launch → zero sends; synchronous spawn failure leaks no broker or lane', async () => {
  const w1 = await world({ profile: { agent: AIOS_FENCED_PREFIX + 'someone-else' } });
  await holds(launch(w1));
  assert.equal(wire(w1).length, 0);
  const w2 = await world();
  const { grant: g2, env: e2 } = await launch(w2);
  writeFileSync(w2.credFile, `${TOKEN}\n`); // same bytes, new identity: STOP before the launch
  assert.throws(() => g2.witness());
  assert.equal((await post(e2)).status, 503);
  await g2.afterExit!();
  assert.equal(wire(w2).length, 0);
  // agent.ts: `try { spawned = host.spawn(...) } finally { if (!spawned) void routeAfterExit?.() }`.
  const w3 = await world();
  const { grant: g3, env: e3 } = await launch(w3);
  g3.witness();
  let spawned: unknown;
  try { try { spawned = (() => { throw new Error('spawn EACCES'); })(); } finally { if (!spawned) await g3.afterExit!(); } } catch { /* the launch fails */ }
  assert.equal((await post(e3)).status, 0, 'no broker left listening');
  assert.match(readFileSync(journalOf(w3), 'utf8').trim().split('\n').at(-1)!, /"kind":"CLOSE"/);
  assert.equal(wire(w3).length, 0);
  // agent.ts passes the protected context to the route (source of the actual launch path).
  const agentSrc = readFileSync(join(HERE, 'agent.ts'), 'utf8');
  assert.match(agentSrc, /aios: aiosRouteContext\(agentName, missionId\),/);
});
