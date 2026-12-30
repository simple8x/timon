import './test-home.js';
/** B31 R1 (Dot review R1 HOLD): F1 recovery false success, F2 directory durability, F3 cross-UID
 * least privilege. F1/F2 use the fixture authority IN PROCESS (no unix socket), so they run where
 * sockets are not permitted. Everything is TEST ONLY: per-test keys, fake wire, no provider. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { chmodSync, chownSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, Server } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as bridge from './cloudflare-bridge.js';
import type { UpstreamResponse } from './cloudflare-workers-ai-broker.js';
import { AIOS_FENCED_PREFIX } from './aios-public-fence.js';
import { signBody, startInProcessAuthority, type Fault, type FixtureAuthority } from '../tests/helpers/cf-bridge-authority.js';

const { BRIDGE_PROFILE_VERSION, canonicalDigest, canonicalJson, openProtectedLane, realJournalIo } = bridge;
type JournalIo = bridge.JournalIo;
/** Called with the pin it is given: a base that ignores the pin still shows its own verdict. */
const recover = (path: string, pin: bridge.RecoveryPin | null) => (bridge.recoverLaneJournal as (p: string, q: bridge.RecoveryPin | null) => bridge.Recovery)(path, pin);
const HERE = dirname(fileURLToPath(import.meta.url));
const uid = process.getuid?.() ?? 0;
const gid = process.getgid?.() ?? 0;
const IS_ROOT = uid === 0;
const MODEL = '@cf/test-only/fixture-model';
const OPERATION = 'ab'.repeat(32);
const ADMISSION = 'cd'.repeat(32);
const MISSION = '11111111-2222-4333-8444-555555555555';
const AGENT = AIOS_FENCED_PREFIX + OPERATION.slice(0, 24);
const BINDING = 'be'.repeat(32);
const sha = (b: string | Buffer) => createHash('sha256').update(b).digest('hex');

// ------------------------------------------------------------------ fixtures

const headers = (type: string) => ({ get: (n: string) => (n.toLowerCase() === 'content-type' ? type : null) });
const stream = (chunks: string[]) => new ReadableStream<Uint8Array>({ start(c) { for (const x of chunks) c.enqueue(new TextEncoder().encode(x)); c.close(); } });
const chunk = (extra: Record<string, unknown>) => `data: ${JSON.stringify({ id: 'chatcmpl-test-only', object: 'chat.completion.chunk', model: MODEL, ...extra })}\n\n`;
const okStream = (): UpstreamResponse => ({ status: 200, headers: headers('text/event-stream'), body: stream([
  chunk({ choices: [{ index: 0, delta: { role: 'assistant', content: 'hi' }, finish_reason: null }] }), chunk({ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }), 'data: [DONE]\n\n']) });
const quota = (): UpstreamResponse => ({ status: 429, headers: headers('application/json'), body: stream([JSON.stringify({ errors: [{ code: 3036 }] })]) });
const chat = () => JSON.stringify({ model: MODEL, messages: [{ role: 'user', content: 'x' }], stream: true });

type LW = { dir: string; journalDir: string; profile: string; fenceSha: string; authority: FixtureAuthority; journal: string; wire: string[] };
async function laneWorld(o: { maxSends?: number; fault?: Fault; profile?: Record<string, unknown>; authority?: FixtureAuthority } = {}): Promise<LW> {
  const dir = mkdtempSync(join(tmpdir(), 'timon-b31r1-'));
  const journalDir = join(dir, 'journal'); mkdirSync(journalDir, { mode: 0o700 });
  const fence = join(dir, 'fence.json'); writeFileSync(fence, '{"fixture":"TEST ONLY"}');
  // In process only: F1/F2 never bind a socket (they run where unix sockets are EPERM).
  const authority = o.authority ?? await startInProcessAuthority({ dir, maxSends: o.maxSends ?? 2, ttlMs: 60_000, sessionMs: 600_000, ...(o.fault ? { fault: o.fault } : {}) });
  const profile = join(dir, 'bridge-profile.json');
  writeFileSync(profile, JSON.stringify({ version: BRIDGE_PROFILE_VERSION, operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION,
    fence_profile_sha256: sha(readFileSync(fence)), authority_signer: authority.signer, authority_key: authority.publicKeyHex,
    authority_socket: authority.socket, authority_uid: uid, authority_gid: gid, ...o.profile }), { mode: 0o600 });
  return { dir, journalDir, profile, fenceSha: sha(readFileSync(fence)), authority, journal: join(journalDir, `${OPERATION}.jsonl`), wire: [] };
}
function start(w: LW, extra: Partial<bridge.LaneStart> = {}) {
  return openProtectedLane({ profilePath: w.profile, trustedOwners: [0, uid], vouchedAuthorities: [w.authority.publicKeyHex], journalDir: w.journalDir, uid, now: Date.now,
    launch: { agent: AGENT, mission: MISSION, fenceProfileSha256: w.fenceSha }, route: { model: MODEL, bindingSha256: BINDING }, signal: AbortSignal.timeout(10_000),
    transport: () => w.authority.transport(), sameUidAuthority: 'TEST-ONLY-fixture', ...extra } as bridge.LaneStart);
}
const pinOf = (w: LW): bridge.RecoveryPin => ({ operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION, signer: w.authority.signer, key: w.authority.publicKeyHex,
  bridgeProfileSha256: sha(readFileSync(w.profile)), fenceProfileSha256: w.fenceSha } as bridge.RecoveryPin);

/** The actual lane driven exactly as the broker drives it (B8), in-process transport, no
 * broker and no listen at all (R2: offline). `answers` per wire call; a drift stops before dispatch. */
async function run(w: LW, answers: (() => UpstreamResponse)[], requests: number, opts: { sendWitness?: () => string | null } = {}): Promise<number[]> {
  const lane = await start(w);
  const statuses: number[] = [];
  const signal = AbortSignal.timeout(10_000);
  let n = 0;
  for (let i = 0; i < requests; i++) {
    const bytes = Buffer.from(JSON.stringify(JSON.parse(chat())), 'utf8');
    const digest = sha(bytes);
    let adm: bridge.LaneAdmission;
    try { adm = await lane.admit({ requestSha256: digest, requestBytes: bytes.length }, signal); } catch { statuses.push(503); continue; }
    if (opts.sendWitness?.()) {
      await lane.record(adm, { outcome: 'not-dispatched', upstream: false, status: null, code: null, responseSha256: null, phase: 'not-dispatched' }, signal).catch(() => undefined);
      lane.latch('drift'); statuses.push(503); continue;
    }
    try { lane.dispatch(adm, digest); } catch { statuses.push(503); continue; }
    w.wire.push(digest);
    const answer = (answers[n++] ?? okStream)();
    if (answer.status === 200) {
      const resp = sha(`TEST ONLY answer ${i}`);
      await lane.record(adm, { outcome: 'validated', upstream: true, status: 200, code: null, responseSha256: resp, phase: 'validated' }, signal);
      await lane.delivery(adm, true, resp, signal);
      statuses.push(200);
    } else {
      await lane.record(adm, { outcome: 'quota-terminal', upstream: true, status: answer.status, code: 3036, responseSha256: null, phase: 'terminal' }, signal);
      statuses.push(answer.status);
    }
  }
  lane.close();
  return statuses;
}

/** R2: an F1/F2 test runs with every `listen` refused, as on a host where sockets are EPERM. */
function offline(name: string, fn: () => Promise<void>): void {
  test(name, async () => {
    const orig = Server.prototype.listen;
    Server.prototype.listen = function () { throw Object.assign(new Error('listen EPERM (offline guard)'), { code: 'EPERM' }); } as typeof orig;
    try { await fn(); } finally { Server.prototype.listen = orig; }
  });
}

type Row = { v: string; prev: string; kind: string; data: Record<string, unknown>; self: string };
const rowsOf = (path: string): Row[] => readFileSync(path, 'utf8').trim().split('\n').map((l) => JSON.parse(l) as Row);
/** An attacker who can write the journal: rows rewritten and the unkeyed chain recomputed. */
function rehash(path: string, rows: Omit<Row, 'self' | 'prev' | 'v'>[], v = 'timon.cf-bridge-journal.v1'): string {
  let prev = '0'.repeat(64); let out = '';
  for (const r of rows) { const row = { v, prev, kind: r.kind, data: r.data }; const self = canonicalDigest(row); out += `${canonicalJson({ ...row, self })}\n`; prev = self; }
  writeFileSync(path, out); return path;
}
const noSuccess = (r: bridge.Recovery) => assert.ok(r.sends.every((s) => s.state !== 'COMPLETED' && s.state !== 'TERMINAL_REFUSED' && s.state !== 'STOPPED_NO_SEND'), JSON.stringify(r));
const copyRows = (w: LW) => rowsOf(w.journal).map((r) => ({ kind: r.kind, data: JSON.parse(JSON.stringify(r.data)) as Record<string, unknown> }));

async function completedTwice(): Promise<LW> {
  const w = await laneWorld({ maxSends: 2 });
  assert.deepEqual(await run(w, [okStream, okStream], 2), [200, 200]);
  return w;
}

// ------------------------------------------------------------------ F1 recovery

offline('R1-F1-01 Dot probe: OPEN + OUTCOME_ACKED{COMPLETED} with a valid recomputed chain is never COMPLETED', async () => {
  const w = await laneWorld();
  const p = rehash(join(w.dir, 'probe.jsonl'), [{ kind: 'OPEN', data: { operation: 'a'.repeat(64) } }, { kind: 'OUTCOME_ACKED', data: { ordinal: 1, state: 'COMPLETED' } }]);
  for (const pin of [null, { ...pinOf(w), operation: 'a'.repeat(64) }]) {
    const r = recover(p, pin);
    noSuccess(r);
    assert.notEqual(r.journal, 'OK');
  }
});

offline('R1-F1-02 an ACK re-signed by another key (chain recomputed) gives no terminal success', async () => {
  const w = await completedTwice();
  const other = generateKeyPairSync('ed25519').privateKey;
  for (const kind of ['ADMITTED', 'OUTCOME_ACKED', 'COMPLETED', 'OPEN']) {
    const rows = copyRows(w);
    const at = rows.findIndex((r) => r.kind === kind);
    const env = rows[at]!.data.ack as { signer: string; kind: string; body: Record<string, unknown> };
    rows[at]!.data.ack = signBody(other, env.signer, env.kind, env.body);
    const r = recover(rehash(join(w.dir, `resign-${kind}.jsonl`), rows), pinOf(w));
    assert.equal(r.journal, 'CORRUPT', kind); noSuccess(r);
  }
});

offline('R1-F1-03 ordinal-1 signed ACK swapped into ordinal 2 (chain recomputed) is refused', async () => {
  const w = await completedTwice();
  for (const kind of ['ADMITTED', 'OUTCOME_ACKED', 'COMPLETED']) {
    const rows = copyRows(w);
    const first = rows.find((r) => r.kind === kind && r.data.ordinal === 1)!;
    const second = rows.find((r) => r.kind === kind && r.data.ordinal === 2)!;
    second.data.ack = first.data.ack;
    const r = recover(rehash(join(w.dir, `swap-${kind}.jsonl`), rows), pinOf(w));
    assert.equal(r.journal, 'CORRUPT', kind); noSuccess(r);
  }
});

offline('R1-F1-04 DELIVERY row removed (chain recomputed) is not COMPLETED', async () => {
  const w = await completedTwice();
  const rows = copyRows(w).filter((r) => !(r.kind === 'DELIVERY' && r.data.ordinal === 1));
  const r = recover(rehash(join(w.dir, 'nodelivery.jsonl'), rows), pinOf(w));
  assert.equal(r.journal, 'CORRUPT'); noSuccess(r);
});

offline('R1-F1-05 DELIVERY response digest altered (chain recomputed) is not COMPLETED', async () => {
  const w = await completedTwice();
  const rows = copyRows(w);
  rows.find((r) => r.kind === 'DELIVERY')!.data.response_sha256 = '00'.repeat(32);
  const r = recover(rehash(join(w.dir, 'altered.jsonl'), rows), pinOf(w));
  assert.equal(r.journal, 'CORRUPT'); noSuccess(r);
});

offline('R1-F1-06 unknown field or unknown row kind (chain recomputed) is CORRUPT', async () => {
  const w = await completedTwice();
  const a = copyRows(w); a.find((r) => r.kind === 'DISPATCHED')!.data.extra = true;
  const b = copyRows(w); b.splice(3, 0, { kind: 'RETRY_OK', data: { ordinal: 1 } });
  for (const [name, rows] of [['field', a], ['kind', b]] as const) {
    const r = recover(rehash(join(w.dir, `unknown-${name}.jsonl`), rows), pinOf(w));
    assert.equal(r.journal, 'CORRUPT', name); noSuccess(r);
  }
});

offline('R1-F1-07 illegal order (DISPATCHED before ADMITTED) and a replayed ADMIT_REQUESTED are CORRUPT', async () => {
  const w = await completedTwice();
  const a = copyRows(w);
  const ia = a.findIndex((r) => r.kind === 'ADMITTED'); const id = a.findIndex((r) => r.kind === 'DISPATCHED');
  [a[ia], a[id]] = [a[id]!, a[ia]!];
  const b = copyRows(w);
  const req = b.find((r) => r.kind === 'ADMIT_REQUESTED')!;
  b.splice(b.indexOf(req) + 1, 0, { kind: 'ADMIT_REQUESTED', data: { ...req.data } });
  for (const [name, rows] of [['order', a], ['replay', b]] as const) {
    const r = recover(rehash(join(w.dir, `illegal-${name}.jsonl`), rows), pinOf(w));
    assert.equal(r.journal, 'CORRUPT', name); noSuccess(r);
  }
});

offline('R1-F1-08 a valid journal of another operation, mission or admission recovers no success', async () => {
  const w = await completedTwice();
  for (const over of [{ operation: 'ef'.repeat(32) }, { mission: '99999999-2222-4333-8444-555555555555' }, { admission: '00'.repeat(32) }, { agent: AIOS_FENCED_PREFIX + 'x' }]) {
    const r = recover(w.journal, { ...pinOf(w), ...over });
    noSuccess(r); assert.equal(r.journal, 'CORRUPT', JSON.stringify(over));
  }
});

offline('R1-F1-09 a signed hello ACK of another session spliced in is refused (stale session)', async () => {
  const w = await completedTwice();
  // Same authority key, another session: a second, independent run of another operation.
  const w2 = await laneWorld({ authority: w.authority, profile: { operation: 'ef'.repeat(32) } });
  const lane = await start(w2); lane.close();
  const other = rowsOf(join(w2.journalDir, `${'ef'.repeat(32)}.jsonl`)).find((r) => r.kind === 'OPEN')!;
  const rows = copyRows(w);
  rows.find((r) => r.kind === 'OPEN')!.data = JSON.parse(JSON.stringify(other.data));
  const r = recover(rehash(join(w.dir, 'stale.jsonl'), rows), pinOf(w));
  assert.equal(r.journal, 'CORRUPT'); noSuccess(r);
});

offline('R1-F1-10 a corrupt chain is never STOPPED_NO_SEND, TERMINAL_REFUSED or COMPLETED', async () => {
  const q = await laneWorld();
  await run(q, [quota], 1);
  const d = await laneWorld();
  await run(d, [okStream], 1, { sendWitness: () => 'TEST ONLY drift' });
  const c = await completedTwice();
  assert.deepEqual(recover(q.journal, pinOf(q)).sends, [{ ordinal: 1, state: 'TERMINAL_REFUSED' }]);
  assert.deepEqual(recover(d.journal, pinOf(d)).sends, [{ ordinal: 1, state: 'STOPPED_NO_SEND' }]);
  for (const w of [q, d, c]) {
    const text = readFileSync(w.journal, 'utf8');
    const broken = join(w.dir, 'broken.jsonl');
    writeFileSync(broken, text.replace(/"broker_instance":"[0-9a-f]/, (m) => m.slice(0, -1) + (m.endsWith('0') ? '1' : '0')));
    const r = recover(broken, pinOf(w));
    assert.equal(r.journal, 'CORRUPT'); noSuccess(r);
    const torn = join(w.dir, 'torn.jsonl'); writeFileSync(torn, text.slice(0, -3));
    noSuccess(recover(torn, pinOf(w)));
  }
});

offline('R1-F1-11 without a pinned verifier the journal is diagnostic only: UNVERIFIED, all UNKNOWN', async () => {
  const w = await completedTwice();
  const r = recover(w.journal, null);
  assert.equal(r.authority, 'UNVERIFIED');
  assert.deepEqual(r.sends.map((s) => s.state), ['UNKNOWN', 'UNKNOWN']);
});

offline('R1-F1-12 valid real journals verify from the trusted profile: COMPLETED x2, TERMINAL_REFUSED, STOPPED_NO_SEND; unvouched key refused', async () => {
  const c = await completedTwice();
  const byProfile = (w: LW) => bridge.recoverLaneFromProfile({ profilePath: w.profile, uid, trustedOwners: [0, uid], vouchedAuthorities: [w.authority.publicKeyHex], journalDir: w.journalDir });
  assert.deepEqual(byProfile(c), { journal: 'OK', authority: 'VERIFIED', operation: OPERATION, sends: [{ ordinal: 1, state: 'COMPLETED' }, { ordinal: 2, state: 'COMPLETED' }], retry: false, reason: null });
  const q = await laneWorld(); await run(q, [quota], 1);
  assert.deepEqual(byProfile(q).sends, [{ ordinal: 1, state: 'TERMINAL_REFUSED' }]);
  const d = await laneWorld(); await run(d, [okStream], 1, { sendWitness: () => 'TEST ONLY drift' });
  assert.deepEqual(byProfile(d).sends, [{ ordinal: 1, state: 'STOPPED_NO_SEND' }]);
  assert.throws(() => bridge.recoverLaneFromProfile({ profilePath: c.profile, uid, trustedOwners: [0, uid], vouchedAuthorities: [], journalDir: c.journalDir }), /not release-vouched/);
  assert.equal(c.wire.length, 2); assert.equal(q.wire.length, 1); assert.equal(d.wire.length, 0);
});

// ------------------------------------------------------------------ F2 directory durability

function tracedIo(log: string[], w: LW, failSyncDir = false): JournalIo {
  return {
    openExclusive: (p) => { log.push('open'); return realJournalIo.openExclusive(p); },
    append: (fd, b) => { log.push(`append:${/"kind":"([A-Z_]+)"/.exec(b.toString())?.[1]}`); realJournalIo.append(fd, b); },
    syncDir: (d) => { log.push(`syncDir:authority-calls=${w.authority.log.length}`); if (failSyncDir) throw Object.assign(new Error('EIO: directory fsync failed'), { code: 'EIO' }); realJournalIo.syncDir(d); },
    close: (fd) => realJournalIo.close(fd),
  };
}

offline('R1-F2-01 injected directory fsync failure → HOLD, zero authority calls, zero sends', async () => {
  const w = await laneWorld();
  const log: string[] = [];
  await assert.rejects(start(w, { journalIo: tracedIo(log, w, true) }), /HOLD: journal creation is not durable/);
  assert.equal(w.authority.log.length, 0);
  assert.equal(w.wire.length, 0);
});

offline('R1-F2-02 order: create → CREATED fsync → directory fsync → only then the authority hears of the lane', async () => {
  const w = await laneWorld();
  const log: string[] = [];
  const lane = await start(w, { journalIo: tracedIo(log, w) });
  lane.close();
  assert.deepEqual(log.slice(0, 3), ['open', 'append:CREATED', 'syncDir:authority-calls=0']);
  assert.equal(log[3], 'append:OPEN');
  assert.equal(w.authority.log[0]!.kind, 'cf-bridge-hello');
});

offline('R1-F2-03 journal lost after a run (directory entry gone): relaunch is refused by the authority, zero sends', async () => {
  const w = await laneWorld();
  assert.deepEqual(await run(w, [okStream], 1), [200]);
  rmSync(w.journal);
  await assert.rejects(start(w), /operation already opened once/);
  assert.equal(w.wire.length, 1);
  assert.equal(w.authority.log.filter((l) => l.kind === 'cf-bridge-admit').length, 1);
  // The refused relaunch spent the operation again locally: a journal with no admission, never a retry.
  const r = recover(w.journal, pinOf(w));
  assert.deepEqual([r.journal, r.sends, r.retry], ['OK', [], false]);
  assert.match(readFileSync(w.journal, 'utf8'), /session not opened: .*operation already opened once/);
});

offline('R1-F2-04 realJournalIo.syncDir fsyncs a real directory and refuses a non-directory', async () => {
  const w = await laneWorld();
  (bridge.realJournalIo as JournalIo).syncDir(w.journalDir);
  writeFileSync(join(w.dir, 'f'), 'x');
  assert.throws(() => (bridge.realJournalIo as JournalIo).syncDir(join(w.dir, 'f')));
});

// ------------------------------------------------------------------ F3 cross-UID least privilege

test('R1-F3-01 an authority on the daemon\'s own uid is HOLD without the TEST-ONLY fixture flag', async () => {
  const w = await laneWorld();
  await assert.rejects(start(w, { sameUidAuthority: undefined }), /must run as its own uid/);
  assert.equal(w.authority.log.length, 0);
  assert.equal(existsSync(w.journal), false);
});

test('R1-F3-02 the daemon outside the authority group is refused; socket / directory open to others, other gid → refused', async () => {
  const w = await laneWorld({ profile: { authority_uid: uid + 1 } });
  await assert.rejects(start(w, { groups: () => [gid + 12345] }), /not in the authority socket group/);
  assert.equal(w.authority.log.length, 0);
  const dir = mkdtempSync(join(tmpdir(), 'timon-b31r1-sock-')); chmodSync(dir, 0o750);
  const path = join(dir, 's.sock');
  const srv = createServer(); await new Promise<void>((r) => srv.listen(path, () => r()));
  try {
    const p = (bridge.socketPathProblem as (a: string, b: { uid: number; gid: number }, c: number) => string | null);
    chmodSync(path, 0o660);
    assert.equal(p(path, { uid, gid }, uid), null, 'positive control');
    chmodSync(path, 0o666); assert.match(p(path, { uid, gid }, uid) ?? '', /accessible to others/);
    chmodSync(path, 0o660); chmodSync(dir, 0o751); assert.match(p(path, { uid, gid }, uid) ?? '', /directory is accessible to others/);
    chmodSync(dir, 0o750); assert.match(p(path, { uid, gid: gid + 1 }, uid) ?? '', /group/);
  } finally { srv.close(); }
});

// Real 4-UID test: numeric ids only (no passwd entries are created or needed).
const R = 47101, T = 47102, A = 47103, U = 47104, W = 47105, G = 47110;
const hasCrypto = () => spawnOk('python3', ['-I', '-c', 'import cryptography.hazmat.primitives.asymmetric.ed25519']);
function spawnOk(cmd: string, args: string[]): boolean { try { return spawnSync(cmd, args).status === 0; } catch { return false; } }
function child(cmd: string, args: string[], id: { uid: number; gid: number }, env: NodeJS.ProcessEnv = {}) {
  const c = spawn(cmd, args, { uid: id.uid, gid: id.gid, env: { PATH: process.env.PATH, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
  let out = ''; let err = '';
  c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { err += d; });
  const line = (re: RegExp, ms = 15_000) => new Promise<string>((res, rej) => {
    const t = setTimeout(() => rej(new Error(`no ${re} in ${ms} ms: ${out} ${err}`)), ms);
    const check = () => { const m = re.exec(out); if (m) { clearTimeout(t); res(m[1] ?? m[0]); } };
    c.stdout.on('data', check); check();
  });
  const exit = new Promise<{ code: number | null; out: string; err: string }>((res) => c.once('exit', (code) => res({ code, out, err })));
  return { c, line, exit };
}
const PROBE = `
const fs=require('fs'),net=require('net');const [sock,journal,key,cap,url]=process.argv.slice(1);
const code=(f)=>{try{f();return 'OPEN'}catch(e){return e.code||String(e)}};let done=false;
const out={readJournal:code(()=>fs.readFileSync(journal)),readKey:code(()=>fs.readFileSync(key))};
const c=net.createConnection({path:sock});let buf=Buffer.alloc(0);
c.on('data',(d)=>{buf=Buffer.concat([buf,d])});
c.on('connect',()=>{out.connect='CONNECTED';const b=Buffer.from(JSON.stringify({kind:'cf-bridge-hello',body:{}}));const h=Buffer.alloc(4);h.writeUInt32BE(b.length);c.write(Buffer.concat([h,b]))});
c.on('error',(e)=>{if(out.connect!=='CONNECTED')out.connect=e.code;else out.after=e.code});
c.on('close',()=>{out.answer=buf.length>4?buf.subarray(4).toString():'';go()});
async function go(){if(done)return;done=true;if(cap){try{const r=await fetch(url+'/chat/completions',{method:'POST',headers:{authorization:'Bearer '+cap,'content-type':'application/json'},body:${JSON.stringify(chat())}});out.post=r.status;await r.text()}catch(e){out.post=String(e)}}
  process.stdout.write(JSON.stringify(out));}`;

test('R1-F3-03 real 4-UID isolation: receiver R signs (SO_PEERCRED), Timon T completes, agent A and unrelated U denied, group member W refused', {
  skip: !IS_ROOT ? 'NOT RUN: needs root to run four uids' : !hasCrypto() ? 'NOT RUN: python3 cryptography unavailable' : false,
}, async () => {
  const base = mkdtempSync(join('/tmp', 'timon-b31r1-uid-')); chmodSync(base, 0o755);
  const rdir = join(base, 'receiver'); mkdirSync(rdir); chownSync(rdir, R, G); chmodSync(rdir, 0o750);
  const jdir = join(base, 'journal'); mkdirSync(jdir); chownSync(jdir, T, T); chmodSync(jdir, 0o700);
  const tmpT = join(base, 'tmp-timon'); mkdirSync(tmpT); chownSync(tmpT, T, G); chmodSync(tmpT, 0o700);
  const wire = join(base, 'wire.log'); writeFileSync(wire, ''); chownSync(wire, T, T); chmodSync(wire, 0o600);
  const fence = join(base, 'fence.json'); writeFileSync(fence, '{"fixture":"TEST ONLY"}'); chmodSync(fence, 0o644);
  const sock = join(rdir, 'bridge.sock'); const keyFile = join(rdir, 'receiver.key'); const pubFile = join(rdir, 'receiver.pub');
  const receiver = child('python3', ['-I', join(HERE, '..', 'tests', 'helpers', 'cf-bridge-receiver.py'), JSON.stringify({ socket: sock, key: keyFile, pub: pubFile, timon_uid: T, signer: 'aios-receiver-fixture', max_sends: 2, ttl_ms: 60_000, session_ms: 600_000 })], { uid: R, gid: G });
  let timon: ReturnType<typeof child> | null = null;
  try {
    const pub = await receiver.line(/READY ([0-9a-f]{64})/);
    // The test pins the key it read from the receiver itself, never from Timon's journal.
    const profile = join(base, 'bridge-profile.json');
    writeFileSync(profile, JSON.stringify({ version: BRIDGE_PROFILE_VERSION, operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION,
      fence_profile_sha256: sha(readFileSync(fence)), authority_signer: 'aios-receiver-fixture', authority_key: pub, authority_socket: sock, authority_uid: R, authority_gid: G }));
    chmodSync(profile, 0o644);
    timon = child(process.execPath, ['--import', 'tsx', join(HERE, '..', 'tests', 'helpers', 'cf-bridge-timon-child.ts'), JSON.stringify({ profile, journalDir: jdir, wireFile: wire, fenceSha: sha(readFileSync(fence)),
      agent: AGENT, mission: MISSION, model: MODEL, bindingSha: BINDING, vouched: pub, receiverKey: keyFile, timeoutMs: 15_000 })], { uid: T, gid: G }, { TMPDIR: tmpT, HOME: tmpT });
    const ready = JSON.parse(await timon.line(/^READY (\{.*\})$/m, 30_000)) as { url: string; capability: string };
    const journal = join(jdir, `${OPERATION}.jsonl`);
    const probe = (id: { uid: number; gid: number }, withCap: boolean) => child(process.execPath, ['-e', PROBE, sock, journal, keyFile, withCap ? ready.capability : '', ready.url], id).exit;
    const agent = JSON.parse((await probe({ uid: A, gid: A }, true)).out);
    const unrelated = JSON.parse((await probe({ uid: U, gid: U }, false)).out);
    const member = JSON.parse((await probe({ uid: W, gid: G }, false)).out);
    timon.c.stdin.end('done\n');
    const t = await timon.exit;
    assert.equal(t.code, 0, t.err);
    const tr = JSON.parse(/^RESULT (\{.*\})$/m.exec(t.out)![1]!) as { states: unknown; readKey: string };
    // Timon (T): one admitted send, COMPLETED, verified from outside the journal with the receiver's key.
    assert.deepEqual(tr.states, [{ ordinal: 1, state: 'COMPLETED' }]);
    assert.equal(tr.readKey, 'EACCES', 'Timon cannot read the receiver signing key');
    const rec = recover(journal, { operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION, signer: 'aios-receiver-fixture', key: pub,
      bridgeProfileSha256: sha(readFileSync(profile)), fenceProfileSha256: sha(readFileSync(fence)) } as bridge.RecoveryPin);
    assert.deepEqual(rec.sends, [{ ordinal: 1, state: 'COMPLETED' }]); assert.equal(rec.authority, 'VERIFIED');
    assert.equal(readFileSync(wire, 'utf8').trim().split('\n').filter(Boolean).length, 1);
    // Agent (A): no socket, no journal, no key; only its capability works.
    assert.deepEqual([agent.connect, agent.readJournal, agent.readKey, agent.post], ['EACCES', 'EACCES', 'EACCES', 200]);
    // Unrelated (U): nothing.
    assert.deepEqual([unrelated.connect, unrelated.readJournal, unrelated.readKey], ['EACCES', 'EACCES', 'EACCES']);
    // Group member that is not Timon (W): the filesystem lets it connect; SO_PEERCRED refuses it.
    assert.equal(member.connect, 'CONNECTED');
    assert.match(member.answer, /"ok":false.*peer uid/);
    assert.equal(await receiver.line(/(PEER_REFUSED uid=47105)/), 'PEER_REFUSED uid=47105');
    assert.equal(member.readKey, 'EACCES');
  } finally {
    if (timon && timon.c.exitCode === null) { timon.c.kill('SIGKILL'); await timon.exit; }
    receiver.c.kill('SIGTERM'); await receiver.exit;
  }
});
