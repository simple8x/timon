import './test-home.js';
/** B31 R2 (Dot review R2): recovery must pin the independently read bridge-profile bytes and the
 * AIOS fence-profile digest. Direct-lane, in-process authority, and every `listen` refused: these
 * tests need no socket of any kind. TEST ONLY keys and data; no provider. */
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as bridge from './cloudflare-bridge.js';
import { AIOS_FENCED_PREFIX } from './aios-public-fence.js';
import { signBody, startInProcessAuthority, type FixtureAuthority } from '../tests/helpers/cf-bridge-authority.js';

const { BRIDGE_PROFILE_VERSION, canonicalDigest, canonicalJson, openProtectedLane } = bridge;
const fromProfile = bridge.recoverLaneFromProfile as (o: Record<string, unknown>) => bridge.Recovery;
const recover = bridge.recoverLaneJournal as (p: string, q: Record<string, unknown> | null) => bridge.Recovery;
const uid = process.getuid?.() ?? 0;
const gid = process.getgid?.() ?? 0;
const MODEL = '@cf/test-only/fixture-model';
const OPERATION = 'ab'.repeat(32);
const ADMISSION = 'cd'.repeat(32);
const MISSION = '11111111-2222-4333-8444-555555555555';
const AGENT = AIOS_FENCED_PREFIX + OPERATION.slice(0, 24);
const sha = (b: string | Buffer) => createHash('sha256').update(b).digest('hex');

// No socket anywhere in this file: any listen is refused, as on a host where sockets are EPERM.
const origListen = Server.prototype.listen;
before(() => { Server.prototype.listen = function () { throw Object.assign(new Error('listen EPERM (offline guard)'), { code: 'EPERM' }); } as typeof origListen; });
after(() => { Server.prototype.listen = origListen; });

type W = { dir: string; journalDir: string; profile: string; fence: string; authority: FixtureAuthority; journal: string; profileBody: Record<string, unknown> };
function writeProfile(w: Pick<W, 'profile'>, body: Record<string, unknown>): void { writeFileSync(w.profile, JSON.stringify(body), { mode: 0o600 }); }
async function world(): Promise<W> {
  const dir = mkdtempSync(join(tmpdir(), 'timon-b31r2-'));
  const journalDir = join(dir, 'journal'); mkdirSync(journalDir, { mode: 0o700 });
  const fence = join(dir, 'fence.json'); writeFileSync(fence, '{"fixture":"TEST ONLY AIOS fence profile"}');
  const authority = await startInProcessAuthority({ dir, maxSends: 2, ttlMs: 60_000, sessionMs: 600_000 });
  assert.equal(existsSync(authority.socket), false, 'the in-process fixture binds no socket');
  const profileBody = { version: BRIDGE_PROFILE_VERSION, operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION,
    fence_profile_sha256: sha(readFileSync(fence)), authority_signer: authority.signer, authority_key: authority.publicKeyHex,
    authority_socket: join(dir, 'authority', 'bridge.sock'), authority_uid: uid, authority_gid: gid };
  const w = { dir, journalDir, profile: join(dir, 'bridge-profile.json'), fence, authority, journal: join(journalDir, `${OPERATION}.jsonl`), profileBody };
  writeProfile(w, profileBody);
  return w;
}
/** One genuine send driven directly on the lane (admit, dispatch, validated outcome, delivery). */
async function completedRun(w: W): Promise<void> {
  const lane = await openProtectedLane({ profilePath: w.profile, trustedOwners: [0, uid], vouchedAuthorities: [w.authority.publicKeyHex], journalDir: w.journalDir, uid, now: Date.now,
    launch: { agent: AGENT, mission: MISSION, fenceProfileSha256: sha(readFileSync(w.fence)) }, route: { model: MODEL, bindingSha256: 'be'.repeat(32) },
    signal: AbortSignal.timeout(10_000), transport: () => w.authority.transport(), sameUidAuthority: 'TEST-ONLY-fixture' } as bridge.LaneStart);
  const s = AbortSignal.timeout(10_000);
  const req = sha('TEST ONLY canonical request');
  const adm = await lane.admit({ requestSha256: req, requestBytes: 42 }, s);
  lane.dispatch(adm, req);
  const resp = sha('TEST ONLY answer');
  assert.equal(await lane.record(adm, { outcome: 'validated', upstream: true, status: 200, code: null, responseSha256: resp, phase: 'validated' }, s), 'VALIDATED');
  assert.equal(await lane.delivery(adm, true, resp, s), 'COMPLETED');
  lane.close();
}
const opts = (w: W, extra: Record<string, unknown> = {}) => ({ profilePath: w.profile, uid, trustedOwners: [0, uid], vouchedAuthorities: [w.authority.publicKeyHex], journalDir: w.journalDir, ...extra });
const fullPin = (w: W) => ({ operation: OPERATION, mission: MISSION, agent: AGENT, admission: ADMISSION, signer: w.authority.signer, key: w.authority.publicKeyHex,
  bridgeProfileSha256: sha(readFileSync(w.profile)), fenceProfileSha256: sha(readFileSync(w.fence)) });
const noSuccess = (r: bridge.Recovery) => assert.ok(r.sends.every((s) => !['COMPLETED', 'TERMINAL_REFUSED', 'STOPPED_NO_SEND'].includes(s.state)), JSON.stringify(r));
type Row = { kind: string; data: Record<string, unknown> };
const rowsOf = (p: string): Row[] => readFileSync(p, 'utf8').trim().split('\n').map((l) => { const r = JSON.parse(l); return { kind: r.kind, data: r.data }; });
function rehash(path: string, rows: Row[]): string {
  let prev = '0'.repeat(64); let out = '';
  for (const r of rows) { const row = { v: 'timon.cf-bridge-journal.v1', prev, kind: r.kind, data: r.data }; const self = canonicalDigest(row); out += `${canonicalJson({ ...row, self })}\n`; prev = self; }
  writeFileSync(path, out); return path;
}

test('R2-01 unchanged trusted profile: genuine send recovers VERIFIED COMPLETED', async () => {
  const w = await world(); await completedRun(w);
  assert.deepEqual(fromProfile(opts(w)), { journal: 'OK', authority: 'VERIFIED', operation: OPERATION, sends: [{ ordinal: 1, state: 'COMPLETED' }], retry: false, reason: null });
  assert.deepEqual(fromProfile(opts(w, { fenceProfilePath: w.fence })).sends, [{ ordinal: 1, state: 'COMPLETED' }]);
});

test('R2-02 Dot repro: only fence_profile_sha256 of the trusted profile replaced → no terminal success', async () => {
  const w = await world(); await completedRun(w);
  writeProfile(w, { ...w.profileBody, fence_profile_sha256: '2'.repeat(64) });
  const r = fromProfile(opts(w));
  noSuccess(r); assert.equal(r.journal, 'CORRUPT');
});

test('R2-03 any other change of the trusted profile bytes (same operation, mission, agent, admission, key) → no success', async () => {
  const w = await world(); await completedRun(w);
  writeProfile(w, { ...w.profileBody, authority_socket: join(w.dir, 'other', 'bridge.sock') });
  const r = fromProfile(opts(w));
  noSuccess(r); assert.equal(r.journal, 'CORRUPT');
});

test('R2-04 a pin without both digests (missing or malformed) is diagnostic only: UNVERIFIED, all UNKNOWN', async () => {
  const w = await world(); await completedRun(w);
  const full = fullPin(w);
  assert.deepEqual(recover(w.journal, full).sends, [{ ordinal: 1, state: 'COMPLETED' }], 'positive control');
  for (const drop of ['bridgeProfileSha256', 'fenceProfileSha256']) {
    const pin: Record<string, unknown> = { ...full }; delete pin[drop];
    const r = recover(w.journal, pin);
    assert.equal(r.authority, 'UNVERIFIED', drop); noSuccess(r);
  }
  const bad = recover(w.journal, { ...full, fenceProfileSha256: 'not-a-digest' });
  assert.equal(bad.authority, 'UNVERIFIED'); noSuccess(bad);
});

test('R2-05 genuinely signed hello ACK with another profile or fence digest (chain recomputed) → CORRUPT', async () => {
  const w = await world(); await completedRun(w);
  for (const field of ['bridge_profile_sha256', 'fence_profile_sha256']) {
    const rows = rowsOf(w.journal);
    const open = rows.find((r) => r.kind === 'OPEN')!;
    const env = open.data.ack as { signer: string; kind: string; body: Record<string, unknown> };
    open.data.ack = signBody(w.authority.privateKey, env.signer, env.kind, { ...env.body, [field]: '3'.repeat(64) });
    const r = recover(rehash(join(w.dir, `hello-${field}.jsonl`), rows), fullPin(w));
    assert.equal(r.journal, 'CORRUPT', field); noSuccess(r);
  }
  // CREATED rewritten to another profile digest, genuine hello untouched: refused by the pin and the ACK.
  const rows = rowsOf(w.journal);
  rows[0]!.data.bridge_profile_sha256 = '4'.repeat(64);
  const r = recover(rehash(join(w.dir, 'created.jsonl'), rows), { ...fullPin(w), bridgeProfileSha256: '4'.repeat(64) });
  assert.equal(r.journal, 'CORRUPT'); noSuccess(r);
});

test('R2-06 an old valid journal recovered under another trusted profile → no success', async () => {
  const w = await world(); await completedRun(w);
  const old = readFileSync(w.journal);
  const w2 = await world();
  // Same authority key, operation, mission, agent, admission; another profile (other bytes).
  w2.profileBody = { ...w2.profileBody, authority_signer: w.authority.signer, authority_key: w.authority.publicKeyHex, fence_profile_sha256: w.profileBody.fence_profile_sha256 };
  writeProfile(w2, w2.profileBody);
  writeFileSync(w2.journal, old);
  const r = fromProfile(opts(w2, { vouchedAuthorities: [w.authority.publicKeyHex] }));
  noSuccess(r); assert.equal(r.journal, 'CORRUPT');
});

test('R2-07 the AIOS fence profile file itself, when named, must match the pinned digest', async () => {
  const w = await world(); await completedRun(w);
  writeFileSync(w.fence, '{"fixture":"TEST ONLY changed fence profile"}');
  assert.throws(() => fromProfile(opts(w, { fenceProfilePath: w.fence })), /fence profile/);
});

test('R2-08 a signed hello ACK and an unchanged journal stay valid only with their own profile: wrong key pinned → CORRUPT', async () => {
  const w = await world(); await completedRun(w);
  const other = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { x: string };
  const r = recover(w.journal, { ...fullPin(w), key: Buffer.from(other.x, 'base64url').toString('hex') });
  assert.equal(r.journal, 'CORRUPT'); noSuccess(r);
});
