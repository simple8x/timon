/** B31: the authenticated bridge between the Cloudflare Workers AI broker of a PROTECTED AIOS
 * mission and the AIOS authority (contract `timon.cf-bridge.v1`, BRIDGE_CONTRACT.md).
 *
 * Staging only. Production is HOLD: `CLOUDFLARE_BRIDGE_VOUCHED_AUTHORITIES` is EMPTY and
 * `productionCloudflareDeps` configures no bridge, so a protected launch on this route starts
 * nothing. The standalone B29 route (no AIOS mission) does not use this module.
 *
 * Invariants (fail closed):
 *  X1 Authentication: every authority answer is an AIOS-shaped signed envelope
 *     `{signer,kind,body,signature}`, Ed25519 over the canonical JSON of
 *     `{version,signer,kind,body}`, verified against the ONE key of the operator's private
 *     bridge profile that is also release-vouched. Timon holds no signing key.
 *  X2 Peer path (R1 F3, least privilege): the authority runs as its OWN uid (never the daemon's;
 *     a TEST-ONLY fixture flag aside). Its unix socket is owned by the profile's uid and gid,
 *     reached without a link, under directories nobody else can change, with no access for
 *     others on the socket or its directory, the daemon a member of that gid, the same inode
 *     before and after the connect. Node reads no SO_PEERCRED: Timon knows the peer by X1;
 *     the authority checks Timon's uid with SO_PEERCRED (AIOS side).
 *  X3 Binding: every answer echoes this request's fresh nonce, session, operation, mission,
 *     admission, fence profile, ordinal and the SHA-256 of the exact canonical bytes the
 *     broker will put on the wire; the admitted ordinal is the next one, within the signed
 *     budget, and its expiry (same-host clock) not passed at the synchronous dispatch.
 *  X4 Durability: a hash-chained, fsync'd journal per operation, created O_EXCL and its
 *     directory entry fsync'd BEFORE the first authority call (R1 F2). ADMIT_REQUESTED precedes
 *     the admit call, DISPATCHED the wire, OUTCOME its acknowledgement. A record that cannot be
 *     made durable is a failure, never a success. A missing journal permits nothing: the
 *     authority refuses a second session for an operation (contract §7, AIOS B32).
 *  X6 Recovery (R1 F1): terminal states come only from the FULL signed ACK envelopes kept in
 *     the journal, verified against a key, signer and operation pinned outside the journal
 *     (trusted profile + vouched list), under a strict row grammar. The hash chain only detects
 *     tearing; it is unkeyed and proves nothing. Without a pinned verifier, all is UNKNOWN.
 *  X5 No false completion: COMPLETED only after a validated answer was persisted and
 *     acknowledged, handed to the client, and that delivery persisted and acknowledged. Any
 *     admitted ordinal without that is UNKNOWN; nothing is ever retried or replayed.
 */
import { createHash, createPublicKey, randomBytes, verify as verifySignature, type KeyObject } from 'node:crypto';
import { closeSync, constants, existsSync, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, writeSync } from 'node:fs';
import { createConnection } from 'node:net';
import { dirname, join } from 'node:path';
import { ancestorsSafe, canonicalPath, readPrivate } from './private-file.js';
import { parseStrictJsonBytes } from './strict-json.js';

export const BRIDGE_VERSION = 'timon.cf-bridge.v1';
export const BRIDGE_PROFILE_VERSION = 'timon.cf-bridge-profile.v1';
export const BRIDGE_JOURNAL_VERSION = 'timon.cf-bridge-journal.v1';
/** Same bound as AIOS core/vnext_ipc.py MAX_FRAME (reused, not chosen here). */
export const BRIDGE_MAX_FRAME = 131072;
/** Release-vouched authority public keys (hex Ed25519): EMPTY. Production lane = HOLD. */
export const CLOUDFLARE_BRIDGE_VOUCHED_AUTHORITIES: readonly string[] = Object.freeze([]);

export class BridgeRefusal extends Error {
  constructor(message: string) { super(`cf-bridge: ${message}`); this.name = 'BridgeRefusal'; }
}
const refuse = (reason: string): never => { throw new BridgeRefusal(reason); };

const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const SIGNER = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/;
const sha256 = (data: Uint8Array | string) => createHash('sha256').update(data).digest('hex');
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ------------------------------------------------------------------ canonical JSON (= AIOS)

function codePointCompare(a: string, b: string): number {
  const x = Array.from(a); const y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i]!.codePointAt(0)! - y[i]!.codePointAt(0)!;
    if (d !== 0) return d;
  }
  return x.length - y.length;
}
function asciiString(s: string): string {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) { const n = s.charCodeAt(i + 1); if (!(n >= 0xdc00 && n <= 0xdfff)) refuse('unpaired surrogate'); i++; }
    else if (c >= 0xdc00 && c <= 0xdfff) refuse('unpaired surrogate');
  }
  // Python's ensure_ascii escapes everything outside 0x20-0x7e (0x7f included).
  return JSON.stringify(s).replace(/[\u007f-\uffff]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}
/** Python `json.dumps(v, sort_keys=True, separators=(",",":"), ensure_ascii=True)` for the
 * values this contract carries: null, booleans, safe integers, strings, lists, objects. */
export function canonicalJson(v: unknown): string {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) refuse('only safe integers are canonical'); return String(v); }
  if (typeof v === 'string') return asciiString(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (isRecord(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v))) {
    const keys = Object.keys(v).sort(codePointCompare);
    return `{${keys.map((k) => `${asciiString(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  }
  return refuse('value is not canonical JSON');
}
export const canonicalDigest = (v: unknown) => sha256(canonicalJson(v));

// ------------------------------------------------------------------ signed envelopes (X1)

export type SignedEnvelope = { signer: string; kind: string; body: Record<string, unknown>; signature: string };
export function signingBytes(signer: string, kind: string, body: unknown): Buffer {
  return Buffer.from(canonicalJson({ version: BRIDGE_VERSION, signer, kind, body }), 'utf8');
}
export function publicKeyFromHex(hex: string): KeyObject {
  if (!HEX64.test(hex)) refuse('authority key is not 32 bytes of hex');
  return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hex, 'hex').toString('base64url') }, format: 'jwk' });
}
/** The body of `raw` iff it is exactly an envelope of `kind` by `signer`, signed by `key`. */
export function verifyEnvelope(raw: unknown, expect: { signer: string; kind: string; key: KeyObject }): Record<string, unknown> {
  if (!isRecord(raw)) refuse(`${expect.kind}: answer is not an object`);
  const v = raw as Record<string, unknown>;
  if (Object.keys(v).length === 2 && v.ok === false) refuse(`${expect.kind}: authority refused (${String(v.reason ?? '').slice(0, 160)})`);
  const keys = Object.keys(v).sort();
  if (keys.join(',') !== 'body,kind,signature,signer') refuse(`${expect.kind}: answer is not a signed envelope`);
  if (v.signer !== expect.signer) refuse(`${expect.kind}: answer signed by another principal`);
  if (v.kind !== expect.kind) refuse(`${expect.kind}: answer is of another kind`);
  if (!isRecord(v.body)) refuse(`${expect.kind}: answer body is not an object`);
  if (typeof v.signature !== 'string' || !/^[0-9a-f]{128}$/.test(v.signature)) refuse(`${expect.kind}: signature is not 64 bytes of hex`);
  let ok = false;
  try { ok = verifySignature(null, signingBytes(expect.signer, expect.kind, v.body), expect.key, Buffer.from(v.signature as string, 'hex')); } catch { ok = false; }
  if (!ok) refuse(`${expect.kind}: signature does not verify with the pinned authority key`);
  return v.body as Record<string, unknown>;
}

function exactKeys(body: Record<string, unknown>, keys: readonly string[], what: string): void {
  const got = Object.keys(body).sort().join(',');
  if (got !== [...keys].sort().join(',')) refuse(`${what}: fields are not exactly the contract's`);
}
function same(body: Record<string, unknown>, want: Record<string, unknown>, what: string): void {
  for (const [k, v] of Object.entries(want)) if (body[k] !== v) refuse(`${what}: ${k} is not the bound value`);
}

// ------------------------------------------------------------------ profile

export type BridgeProfile = {
  version: typeof BRIDGE_PROFILE_VERSION; operation: string; mission: string; agent: string; admission: string;
  fence_profile_sha256: string; authority_signer: string; authority_key: string; authority_socket: string; authority_uid: number; authority_gid: number;
};
const PROFILE_KEYS = ['version', 'operation', 'mission', 'agent', 'admission', 'fence_profile_sha256', 'authority_signer', 'authority_key', 'authority_socket', 'authority_uid', 'authority_gid'];

export function parseBridgeProfile(raw: Buffer): BridgeProfile {
  let v: unknown;
  try { v = parseStrictJsonBytes(raw); } catch { refuse('bridge profile is not strict JSON'); }
  if (!isRecord(v)) refuse('bridge profile is not an object');
  const p = v as Record<string, unknown>;
  exactKeys(p, PROFILE_KEYS, 'bridge profile');
  if (p.version !== BRIDGE_PROFILE_VERSION) refuse('bridge profile version is not supported');
  for (const k of ['operation', 'admission', 'fence_profile_sha256', 'authority_key']) if (typeof p[k] !== 'string' || !HEX64.test(p[k] as string)) refuse(`bridge profile ${k} is not a sha256/key hex`);
  if (typeof p.mission !== 'string' || !UUID.test(p.mission)) refuse('bridge profile mission is not a mission id');
  if (typeof p.agent !== 'string' || !p.agent || p.agent.length > 200) refuse('bridge profile agent is not an agent name');
  if (typeof p.authority_signer !== 'string' || !SIGNER.test(p.authority_signer)) refuse('bridge profile authority_signer is not a principal name');
  if (!canonicalPath(p.authority_socket)) refuse('bridge profile authority_socket is not canonical and absolute');
  for (const k of ['authority_uid', 'authority_gid']) if (!Number.isSafeInteger(p[k]) || (p[k] as number) < 0) refuse(`bridge profile ${k} is not an id`);
  return p as unknown as BridgeProfile;
}

/** The profile from a trusted file, its key release-vouched (never a key from a journal). */
export function readTrustedProfile(path: string, opts: { uid: number; trustedOwners: readonly number[]; vouchedAuthorities: readonly string[] }): { profile: BridgeProfile; sha256: string } {
  const read = readPrivate(path, 'bridge profile', { uid: opts.uid, owners: opts.trustedOwners, maxBytes: 4096, noGroupOther: false }, refuse);
  const profile = parseBridgeProfile(read.raw);
  if (!opts.vouchedAuthorities.includes(profile.authority_key)) refuse('HOLD: the authority key is not release-vouched');
  return { profile, sha256: sha256(read.raw) };
}

// ------------------------------------------------------------------ transport (X2)

export type BridgeTransport = (request: Record<string, unknown>, signal: AbortSignal) => Promise<unknown>;
export type SocketPin = { uid: number; gid: number };

export function socketPathProblem(path: string, pin: SocketPin, daemonUid: number): string | null {
  if (!canonicalPath(path)) return 'authority socket path is not canonical';
  try {
    if (realpathSync(path) !== path) return 'authority socket path goes through a link';
    const s = lstatSync(path);
    if (!s.isSocket()) return 'authority socket is not a socket';
    if (s.uid !== pin.uid) return 'authority socket is owned by another uid than the profile names';
    if (!ancestorsSafe(path, daemonUid) && !ancestorsSafe(path, pin.uid)) return 'authority socket sits under a directory others can change';
    if (s.gid !== pin.gid) return 'authority socket group is not the profile\'s authority_gid';
    if (s.mode & 0o007) return 'authority socket is accessible to others';
    const d = lstatSync(dirname(path));
    if (d.uid !== pin.uid && d.uid !== 0) return 'authority socket directory is not the authority\'s';
    if (d.mode & 0o007) return 'authority socket directory is accessible to others';
  } catch { return 'authority socket cannot be inspected'; }
  return null;
}

export function encodeFrame(value: unknown): Buffer {
  const raw = Buffer.from(canonicalJson(value), 'utf8');
  if (raw.length < 1 || raw.length > BRIDGE_MAX_FRAME) refuse('frame bound');
  const head = Buffer.alloc(4); head.writeUInt32BE(raw.length, 0);
  return Buffer.concat([head, raw]);
}

/** One request per connection: connect, one frame out, one frame in, close. */
export function unixSocketTransport(path: string, pin: SocketPin, daemonUid: number): BridgeTransport {
  return (request, signal) => new Promise((resolve, reject) => {
    const problem = socketPathProblem(path, pin, daemonUid);
    if (problem) { reject(new BridgeRefusal(problem)); return; }
    const before = lstatSync(path);
    if (signal.aborted) { reject(new BridgeRefusal('aborted before the authority call')); return; }
    const sock = createConnection({ path });
    let buf = Buffer.alloc(0);
    let settled = false;
    const done = (err: Error | null, value?: unknown) => {
      if (settled) return; settled = true;
      signal.removeEventListener('abort', onAbort); sock.destroy();
      if (err) reject(err); else resolve(value);
    };
    const onAbort = () => done(new BridgeRefusal('authority call aborted'));
    signal.addEventListener('abort', onAbort, { once: true });
    sock.once('connect', () => {
      try {
        const after = lstatSync(path);
        if (after.dev !== before.dev || after.ino !== before.ino || after.uid !== pin.uid || after.gid !== pin.gid) { done(new BridgeRefusal('authority socket changed during the connect')); return; }
        sock.write(encodeFrame(request));
      } catch (error) { done(error as Error); }
    });
    sock.on('data', (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length >= 4) {
        const n = buf.readUInt32BE(0);
        if (n < 1 || n > BRIDGE_MAX_FRAME) { done(new BridgeRefusal('answer frame bound')); return; }
        if (buf.length > 4 + n) { done(new BridgeRefusal('bytes after the answer frame')); return; }
        if (buf.length === 4 + n) {
          try { done(null, parseStrictJsonBytes(buf.subarray(4))); } catch { done(new BridgeRefusal('answer frame is not strict JSON')); }
        }
      }
    });
    sock.once('error', () => done(new BridgeRefusal('authority socket error')));
    sock.once('close', () => done(new BridgeRefusal('authority closed the connection without an answer')));
  });
}

// ------------------------------------------------------------------ journal (X4)

export type JournalIo = {
  openExclusive(path: string): number;
  append(fd: number, bytes: Buffer): void;
  /** fsync of a directory, so a created entry survives a host crash (R1 F2). */
  syncDir(dir: string): void;
  close(fd: number): void;
};
export const realJournalIo: JournalIo = {
  openExclusive: (path) => openSync(path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600),
  append: (fd, bytes) => {
    let off = 0;
    while (off < bytes.length) off += writeSync(fd, bytes, off, bytes.length - off);
    fsyncSync(fd);
  },
  syncDir: (dir) => {
    const fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try { fsyncSync(fd); } finally { closeSync(fd); }
  },
  close: (fd) => closeSync(fd),
};

export type JournalKind = 'CREATED' | 'OPEN' | 'ADMIT_REQUESTED' | 'ADMITTED' | 'ADMIT_FAILED' | 'DISPATCHED' | 'NOT_DISPATCHED'
  | 'OUTCOME' | 'OUTCOME_ACKED' | 'DELIVERY' | 'COMPLETED' | 'LATCHED' | 'CLOSE';
/** Exact data fields of every row kind (recovery refuses anything else). */
export const JOURNAL_ROW_FIELDS: Readonly<Record<JournalKind, readonly string[]>> = Object.freeze({
  CREATED: ['operation', 'mission', 'agent', 'admission', 'broker_instance', 'hello_nonce', 'bridge_profile_sha256', 'fence_profile_sha256'],
  OPEN: ['session', 'max_sends', 'ack'],
  ADMIT_REQUESTED: ['ordinal', 'request_sha256', 'request_bytes', 'nonce'],
  ADMITTED: ['ordinal', 'ack'],
  ADMIT_FAILED: ['ordinal', 'reason'],
  DISPATCHED: ['ordinal', 'request_sha256'],
  NOT_DISPATCHED: ['ordinal'],
  OUTCOME: ['ordinal', 'phase', 'outcome', 'upstream', 'status', 'code', 'response_sha256', 'nonce'],
  OUTCOME_ACKED: ['ordinal', 'ack'],
  DELIVERY: ['ordinal', 'delivered', 'response_sha256', 'nonce'],
  COMPLETED: ['ordinal', 'ack'],
  LATCHED: ['reason'],
  CLOSE: [],
});

export function journalDirProblem(dir: string, uid: number): string | null {
  if (!canonicalPath(dir)) return 'journal directory is not canonical';
  try {
    if (realpathSync(dir) !== dir) return 'journal directory goes through a link';
    const s = lstatSync(dir);
    if (!s.isDirectory() || s.uid !== uid || (s.mode & 0o077)) return 'journal directory is not private to the daemon user (0700)';
    if (!ancestorsSafe(join(dir, 'x'), uid)) return 'journal directory sits under a directory others can change';
  } catch { return 'journal directory cannot be inspected'; }
  return null;
}

const ZERO = '0'.repeat(64);
/** One journal line for `row` after `prev` (exported for tests that rebuild chains). */
export function journalLine(prev: string, kind: string, data: Record<string, unknown>): { line: string; self: string } {
  const row = { v: BRIDGE_JOURNAL_VERSION, prev, kind, data };
  const self = canonicalDigest(row);
  return { line: `${canonicalJson({ ...row, self })}\n`, self };
}

class Journal {
  private prev = ZERO;
  private fd: number | null;
  constructor(readonly path: string, private readonly io: JournalIo) { this.fd = io.openExclusive(path); }
  /** Durable or throws. */
  write(kind: JournalKind, data: Record<string, unknown>): string {
    if (this.fd === null) refuse('journal closed');
    const { line, self } = journalLine(this.prev, kind, data);
    this.io.append(this.fd!, Buffer.from(line, 'utf8'));
    this.prev = self;
    return self;
  }
  close(): void { if (this.fd !== null) { const fd = this.fd; this.fd = null; this.io.close(fd); } }
}

// ------------------------------------------------------------------ recovery (X6)

export type SendState = 'ADMISSION_UNKNOWN' | 'ADMITTED' | 'DISPATCHED' | 'STOPPED_NO_SEND' | 'VALIDATED' | 'TERMINAL_REFUSED' | 'UNKNOWN' | 'COMPLETED';
/** Everything a terminal state is checked against, read OUTSIDE the journal. R2: the digest of the
 * independently read trusted bridge-profile bytes and the AIOS fence-profile digest are part of it;
 * a pin missing or malforming any field verifies nothing (diagnostic, all UNKNOWN). */
export type RecoveryPin = { operation: string; mission: string; agent: string; admission: string; signer: string; key: string; bridgeProfileSha256: string; fenceProfileSha256: string };
function pinComplete(pin: RecoveryPin | null): pin is RecoveryPin {
  if (!isRecord(pin)) return false;
  return ['operation', 'admission', 'key', 'bridgeProfileSha256', 'fenceProfileSha256'].every((k) => typeof pin[k as keyof RecoveryPin] === 'string' && HEX64.test(pin[k as keyof RecoveryPin] as string))
    && typeof pin.mission === 'string' && UUID.test(pin.mission) && typeof pin.agent === 'string' && pin.agent.length > 0
    && typeof pin.signer === 'string' && SIGNER.test(pin.signer);
}
export type Recovery = {
  journal: 'OK' | 'CORRUPT' | 'MISSING'; authority: 'VERIFIED' | 'UNVERIFIED'; operation: string | null;
  sends: { ordinal: number; state: SendState }[]; retry: false; reason: string | null;
};
const FINAL: ReadonlySet<SendState> = new Set(['COMPLETED', 'TERMINAL_REFUSED', 'STOPPED_NO_SEND']);

type Ord = { stage: string; request_sha256: string; request_bytes: number; nonce: string; outcome?: Record<string, unknown>; delivery?: Record<string, unknown>; state: SendState };

/** Reconciliation view of a journal, never a retry permission. A terminal state stands only
 * when its signed ACK verifies against `pin` (from outside the journal) and every row before it
 * follows the grammar; without `pin` the view is diagnostic and every send reads UNKNOWN. */
export function recoverLaneJournal(path: string, given: RecoveryPin | null): Recovery {
  const pin = pinComplete(given) ? given : null;
  const base = { authority: (pin ? 'VERIFIED' : 'UNVERIFIED') as Recovery['authority'], retry: false as const };
  if (!existsSync(path)) return { ...base, journal: 'MISSING', operation: null, sends: [], reason: 'no journal: nothing is proven, and nothing may be retried' };
  const corrupt = (why: string, operation: string | null, ords: Map<number, Ord>): Recovery => ({
    ...base, journal: 'CORRUPT', operation, reason: why,
    sends: [...ords.keys()].sort((a, b) => a - b).map((ordinal) => ({ ordinal, state: 'UNKNOWN' as SendState })),
  });
  const ords = new Map<number, Ord>();
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path)); } catch { return corrupt('journal is not UTF-8', null, ords); }
  const lines = text.split('\n');
  if (lines[lines.length - 1] !== '') return corrupt('last record is torn (no newline)', null, ords);
  let key: KeyObject | null = null;
  try { if (pin) key = publicKeyFromHex(pin.key); } catch { return corrupt('pinned key is not a key', null, ords); }
  const verify = (env: unknown, kind: string): Record<string, unknown> | null => {
    if (!key || !pin) return null;
    try { return verifyEnvelope(env, { signer: pin.signer, kind, key }); } catch { return null; }
  };
  let prev = ZERO;
  let created: Record<string, unknown> | null = null;
  let session: string | null = null;
  let maxSends = 0;
  let closed = false;
  let last = 0;
  try {
    for (const [i, line] of lines.slice(0, -1).entries()) {
      let row: Record<string, unknown>;
      try { row = parseStrictJsonBytes(Buffer.from(line, 'utf8')) as Record<string, unknown>; } catch { throw new Error(`row ${i} is not strict JSON`); }
      if (!isRecord(row)) throw new Error(`row ${i} is not an object`);
      if (Object.keys(row).sort().join(',') !== 'data,kind,prev,self,v') throw new Error(`row ${i} has other fields`);
      const { self, ...rest } = row;
      if (row.v !== BRIDGE_JOURNAL_VERSION || row.prev !== prev || self !== canonicalDigest(rest)) throw new Error(`row ${i} breaks the chain`);
      prev = self as string;
      const kind = row.kind as JournalKind;
      const fields = Object.hasOwn(JOURNAL_ROW_FIELDS, kind as string) ? JOURNAL_ROW_FIELDS[kind] : null;
      const d = row.data as Record<string, unknown>;
      if (!fields || !isRecord(d) || Object.keys(d).sort().join(',') !== [...fields].sort().join(',')) throw new Error(`row ${i} (${String(kind)}) has another shape`);
      if (closed) throw new Error(`row ${i} after CLOSE`);
      if (i === 0 && kind !== 'CREATED') throw new Error('first row is not CREATED');
      if (kind === 'CREATED') {
        if (i !== 0) throw new Error('CREATED twice');
        for (const k of ['operation', 'admission', 'hello_nonce', 'broker_instance', 'bridge_profile_sha256', 'fence_profile_sha256']) if (typeof d[k] !== 'string' || !HEX64.test(d[k] as string)) throw new Error(`CREATED ${k}`);
        if (pin && (d.operation !== pin.operation || d.mission !== pin.mission || d.agent !== pin.agent || d.admission !== pin.admission)) throw new Error('journal is for another operation, mission, agent or admission');
        if (pin && (d.bridge_profile_sha256 !== pin.bridgeProfileSha256 || d.fence_profile_sha256 !== pin.fenceProfileSha256)) throw new Error('journal was written under another trusted profile or fence profile');
        created = d; continue;
      }
      if (kind === 'LATCHED') { if (typeof d.reason !== 'string') throw new Error('LATCHED reason'); continue; }
      if (kind === 'CLOSE') { closed = true; continue; }
      if (kind === 'OPEN') {
        if (session !== null) throw new Error('OPEN twice');
        if (typeof d.session !== 'string' || !HEX64.test(d.session) || !Number.isSafeInteger(d.max_sends) || (d.max_sends as number) < 1) throw new Error('OPEN fields');
        session = d.session; maxSends = d.max_sends as number;
        const ack = verify(d.ack, 'cf-bridge-hello-ack');
        if (pin) {
          if (!ack) throw new Error('hello ACK does not verify with the pinned key');
          if (ack.session !== session || ack.max_sends !== maxSends || ack.nonce !== created!.hello_nonce || ack.operation !== pin.operation || ack.mission !== pin.mission
            || ack.agent !== pin.agent || ack.admission !== pin.admission
            || ack.bridge_profile_sha256 !== pin.bridgeProfileSha256 || ack.fence_profile_sha256 !== pin.fenceProfileSha256) throw new Error('hello ACK binds another session, profile or fence profile');
        }
        continue;
      }
      if (session === null) throw new Error(`${kind} before OPEN`);
      const n = d.ordinal;
      if (!Number.isSafeInteger(n) || (n as number) < 1) throw new Error(`${kind} ordinal`);
      const o = ords.get(n as number);
      const stage = (want: string) => { if (!o || o.stage !== want) throw new Error(`${kind} for ordinal ${String(n)} does not follow ${want}`); return o; };
      const ackBase = (b: Record<string, unknown>, x: Ord) => b.session === session && b.operation === created!.operation && b.mission === created!.mission
        && b.ordinal === n && b.request_sha256 === x.request_sha256;
      switch (kind) {
        case 'ADMIT_REQUESTED': {
          if (o) throw new Error(`ordinal ${String(n)} requested twice`);
          if (n !== last + 1) throw new Error('ordinals are not contiguous');
          if (last > 0 && ords.get(last)!.stage !== 'COMPLETED') throw new Error('an admission after a send that did not complete');
          if ((n as number) > maxSends) throw new Error('ordinal beyond the signed budget');
          if (typeof d.request_sha256 !== 'string' || !HEX64.test(d.request_sha256) || !Number.isSafeInteger(d.request_bytes) || typeof d.nonce !== 'string' || !HEX64.test(d.nonce)) throw new Error('ADMIT_REQUESTED fields');
          ords.set(n as number, { stage: 'ADMIT_REQUESTED', request_sha256: d.request_sha256, request_bytes: d.request_bytes as number, nonce: d.nonce, state: 'UNKNOWN' });
          last = n as number; break;
        }
        case 'ADMITTED': {
          const x = stage('ADMIT_REQUESTED');
          const ack = verify(d.ack, 'cf-bridge-admit-ack');
          if (pin && !(ack && ackBase(ack, x) && ack.admission === created!.admission && ack.request_bytes === x.request_bytes && ack.nonce === x.nonce && Number.isSafeInteger(ack.expires_at_ms))) throw new Error('admit ACK does not verify or bind');
          x.stage = 'ADMITTED'; break;
        }
        case 'ADMIT_FAILED': { const x = stage('ADMIT_REQUESTED'); x.stage = 'ADMIT_FAILED'; break; }
        case 'DISPATCHED': { const x = stage('ADMITTED'); if (d.request_sha256 !== x.request_sha256) throw new Error('dispatched other bytes'); x.stage = 'DISPATCHED'; break; }
        case 'NOT_DISPATCHED': { const x = stage('ADMITTED'); x.stage = 'NOT_DISPATCHED'; break; }
        case 'OUTCOME': {
          if (!o) throw new Error('OUTCOME without admission');
          const phase = d.phase;
          if (!((phase === 'not-dispatched' && o.stage === 'NOT_DISPATCHED') || ((phase === 'validated' || phase === 'terminal') && o.stage === 'DISPATCHED'))) throw new Error('OUTCOME does not follow its phase');
          if (typeof d.nonce !== 'string' || !HEX64.test(d.nonce)) throw new Error('OUTCOME nonce');
          o.outcome = d; o.stage = 'OUTCOME'; break;
        }
        case 'OUTCOME_ACKED': {
          const x = stage('OUTCOME');
          const out = x.outcome!;
          let want: SendState;
          try { want = expectedOutcomeState({ outcome: out.outcome as string, upstream: out.upstream as boolean, status: out.status as number | null, code: out.code as number | null, responseSha256: out.response_sha256 as string | null, phase: out.phase as LanePhase }); }
          catch { throw new Error('OUTCOME claims an impossible state'); }
          const ack = verify(d.ack, 'cf-bridge-outcome-ack');
          if (pin && !(ack && ackBase(ack, x) && ['outcome', 'upstream', 'status', 'code', 'response_sha256', 'phase', 'nonce'].every((k) => ack[k] === out[k]) && ack.state === want)) throw new Error('outcome ACK does not verify or bind');
          x.stage = 'OUTCOME_ACKED';
          x.state = want === 'TERMINAL_REFUSED' || want === 'STOPPED_NO_SEND' ? want : want === 'VALIDATED' ? 'VALIDATED' : 'UNKNOWN';
          break;
        }
        case 'DELIVERY': {
          const x = stage('OUTCOME_ACKED');
          if (x.state !== 'VALIDATED') throw new Error('DELIVERY of a send that is not validated');
          if (d.response_sha256 !== x.outcome!.response_sha256 || typeof d.delivered !== 'boolean' || typeof d.nonce !== 'string' || !HEX64.test(d.nonce)) throw new Error('DELIVERY binds another answer');
          x.delivery = d; x.stage = 'DELIVERY'; x.state = 'UNKNOWN'; break;
        }
        case 'COMPLETED': {
          const x = stage('DELIVERY');
          const dl = x.delivery!;
          if (dl.delivered !== true) throw new Error('COMPLETED of an undelivered answer');
          const ack = verify(d.ack, 'cf-bridge-delivery-ack');
          if (pin && !(ack && ackBase(ack, x) && ack.response_sha256 === dl.response_sha256 && ack.delivered === true && ack.nonce === dl.nonce && ack.state === 'COMPLETED')) throw new Error('delivery ACK does not verify or bind');
          x.stage = 'COMPLETED'; x.state = 'COMPLETED'; break;
        }
        default: throw new Error(`row kind ${String(kind)} is unknown`);
      }
    }
  } catch (error) {
    return corrupt((error as Error).message, typeof created?.operation === 'string' ? created.operation : null, ords);
  }
  const sends = [...ords.entries()].sort((a, b) => a[0] - b[0]).map(([ordinal, x]) => ({
    ordinal, state: (pin && FINAL.has(x.state) ? x.state : 'UNKNOWN') as SendState,
  }));
  return { ...base, journal: 'OK', operation: (created?.operation as string | undefined) ?? null, sends, reason: pin ? null : 'no pinned authority key: diagnostic only, nothing proven' };
}

/** Recovery pinned by the operator's trusted profile and the vouched list, never by the journal. */
export function recoverLaneFromProfile(opts: { profilePath: string; uid: number; trustedOwners: readonly number[]; vouchedAuthorities: readonly string[]; journalDir: string;
  /** When named, the AIOS fence profile file's bytes must hash to the profile's pinned digest. */
  fenceProfilePath?: string; }): Recovery {
  const { profile, sha256: profileSha } = readTrustedProfile(opts.profilePath, opts);
  if (opts.fenceProfilePath !== undefined && trustedFileSha256(opts.fenceProfilePath, opts.trustedOwners, opts.uid, 8192) !== profile.fence_profile_sha256) refuse('the AIOS fence profile file differs from the pinned digest');
  return recoverLaneJournal(join(opts.journalDir, `${profile.operation}.jsonl`), {
    operation: profile.operation, mission: profile.mission, agent: profile.agent, admission: profile.admission, signer: profile.authority_signer, key: profile.authority_key,
    bridgeProfileSha256: profileSha, fenceProfileSha256: profile.fence_profile_sha256,
  });
}

// ------------------------------------------------------------------ the lane (X3, X5)

export type LaneAdmission = { readonly ordinal: number; readonly requestSha256: string; readonly expiresAtMs: number; readonly ackDigest: string };
export type LanePhase = 'validated' | 'terminal' | 'not-dispatched';
export type LaneOutcome = { outcome: string; upstream: boolean; status: number | null; code: number | null; responseSha256: string | null; phase: LanePhase };

export type ProtectedLane = {
  readonly session: string; readonly operation: string; readonly maxSends: number; readonly journalPath: string;
  /** Asks the authority for ONE send of these exact bytes. Throws: nothing may be sent. */
  admit(req: { requestSha256: string; requestBytes: number }, signal: AbortSignal): Promise<LaneAdmission>;
  /** Synchronous, the last step before the wire: throws = not dispatched. */
  dispatch(adm: LaneAdmission, requestSha256: string): void;
  /** Durable + acknowledged, or throws (then nothing counts as done). */
  record(adm: LaneAdmission, out: LaneOutcome, signal: AbortSignal): Promise<string>;
  delivery(adm: LaneAdmission, delivered: boolean, responseSha256: string | null, signal: AbortSignal): Promise<string>;
  latch(reason: string): void;
  problem(): string | null;
  states(): { ordinal: number; state: SendState }[];
  close(): void;
};

export type LaneStart = {
  profilePath: string; trustedOwners: readonly number[]; vouchedAuthorities: readonly string[]; journalDir: string;
  uid: number; now: () => number; launch: { agent: string; mission: string; fenceProfileSha256: string };
  route: { model: string; bindingSha256: string }; signal: AbortSignal;
  transport?: (profile: BridgeProfile) => BridgeTransport; journalIo?: JournalIo;
  /** The daemon's groups (for the authority_gid check); default `process.getgroups()` + gid. */
  groups?: () => readonly number[];
  /** TEST-ONLY: a fixture authority on the daemon's own uid. Never set by production deps. */
  sameUidAuthority?: 'TEST-ONLY-fixture';
};

const HELLO_ACK = ['session', 'operation', 'mission', 'agent', 'admission', 'fence_profile_sha256', 'bridge_profile_sha256', 'binding_sha256', 'model', 'nonce', 'max_sends', 'not_after_ms'];
const ADMIT_ACK = ['session', 'operation', 'mission', 'admission', 'ordinal', 'request_sha256', 'request_bytes', 'nonce', 'expires_at_ms'];
const OUTCOME_ACK = ['session', 'operation', 'mission', 'ordinal', 'request_sha256', 'outcome', 'upstream', 'status', 'code', 'response_sha256', 'phase', 'nonce', 'state'];
const DELIVERY_ACK = ['session', 'operation', 'mission', 'ordinal', 'request_sha256', 'response_sha256', 'delivered', 'nonce', 'state'];
const EXPLICIT_REFUSALS: ReadonlySet<string> = new Set(['quota-terminal', 'paid-only-terminal', 'capacity-terminal']);

/** The authority state Timon expects for a recorded outcome (AIOS cf_send_outcome semantics). */
export function expectedOutcomeState(out: LaneOutcome): SendState {
  if (out.phase === 'not-dispatched') return out.upstream ? refuse('a not-dispatched outcome cannot claim an upstream call') : 'STOPPED_NO_SEND';
  if (out.phase === 'validated') return out.outcome === 'validated' && out.upstream && out.status === 200 && typeof out.responseSha256 === 'string' && HEX64.test(out.responseSha256) ? 'VALIDATED' : refuse('validated phase without a validated 200 answer');
  if (out.phase !== 'terminal') return refuse('unknown phase');
  return EXPLICIT_REFUSALS.has(out.outcome) && out.upstream ? 'TERMINAL_REFUSED' : 'UNKNOWN';
}

const nonce = () => randomBytes(32).toString('hex');
const daemonGroups = () => [...new Set([...(process.getgroups?.() ?? []), process.getgid?.() ?? -1])];

export async function openProtectedLane(s: LaneStart): Promise<ProtectedLane> {
  const { profile, sha256: profileSha } = readTrustedProfile(s.profilePath, s);
  if (profile.agent !== s.launch.agent) refuse('bridge profile is for another agent');
  if (profile.mission !== s.launch.mission) refuse('bridge profile is for another mission');
  if (profile.fence_profile_sha256 !== s.launch.fenceProfileSha256) refuse('bridge profile is for another AIOS fence profile');
  // X2: the authority holds the signing key; on the daemon's own uid the daemon could read it.
  if (profile.authority_uid === s.uid && s.sameUidAuthority !== 'TEST-ONLY-fixture') refuse('HOLD: the AIOS authority must run as its own uid, not the daemon\'s');
  if (profile.authority_uid !== s.uid && !(s.groups ?? daemonGroups)().includes(profile.authority_gid)) refuse('the daemon is not in the authority socket group');
  const dirProblem = journalDirProblem(s.journalDir, s.uid);
  if (dirProblem) refuse(dirProblem);
  const journalPath = join(s.journalDir, `${profile.operation}.jsonl`);
  if (existsSync(journalPath)) refuse('this operation already launched once: reconcile only, never a respawn');
  const key = publicKeyFromHex(profile.authority_key);
  const transport = (s.transport ?? ((p) => unixSocketTransport(p.authority_socket, { uid: p.authority_uid, gid: p.authority_gid }, s.uid)))(profile);
  const io = s.journalIo ?? realJournalIo;

  // X4/F2: the journal and its directory entry are durable BEFORE the authority hears of us.
  const brokerInstance = nonce();
  const helloNonce = nonce();
  let journal: Journal;
  try { journal = new Journal(journalPath, io); }
  catch { return refuse('journal cannot be created exclusively (operation already launched, or no space)'); }
  try {
    journal.write('CREATED', { operation: profile.operation, mission: profile.mission, agent: profile.agent, admission: profile.admission,
      broker_instance: brokerInstance, hello_nonce: helloNonce, bridge_profile_sha256: profileSha, fence_profile_sha256: profile.fence_profile_sha256 });
    io.syncDir(s.journalDir);
  } catch (error) { try { journal.close(); } catch { /* */ } return refuse(`HOLD: journal creation is not durable (${(error as Error).message.slice(0, 80)})`); }

  // close() ends every pending authority call: nothing outlives the launch.
  const closing = new AbortController();
  const call = async (kind: string, body: Record<string, unknown>, signal: AbortSignal): Promise<{ body: Record<string, unknown>; envelope: unknown }> => {
    const raw = await transport({ kind, body }, AbortSignal.any([signal, closing.signal]));
    return { body: verifyEnvelope(raw, { signer: profile.authority_signer, kind: `${kind}-ack`, key }), envelope: raw };
  };
  let session: string; let maxSends: number; let notAfter: number;
  try {
    const { body: ack, envelope } = await call('cf-bridge-hello', {
      version: BRIDGE_VERSION, operation: profile.operation, mission: profile.mission, agent: profile.agent, admission: profile.admission,
      fence_profile_sha256: profile.fence_profile_sha256, bridge_profile_sha256: profileSha, binding_sha256: s.route.bindingSha256,
      model: s.route.model, broker_instance: brokerInstance, nonce: helloNonce,
    }, s.signal);
    exactKeys(ack, HELLO_ACK, 'hello ack');
    same(ack, { operation: profile.operation, mission: profile.mission, agent: profile.agent, admission: profile.admission,
      fence_profile_sha256: profile.fence_profile_sha256, bridge_profile_sha256: profileSha, binding_sha256: s.route.bindingSha256,
      model: s.route.model, nonce: helloNonce }, 'hello ack');
    if (typeof ack.session !== 'string' || !HEX64.test(ack.session)) refuse('hello ack session is not a digest');
    if (!Number.isSafeInteger(ack.max_sends) || (ack.max_sends as number) < 1) refuse('hello ack has no signed send budget');
    if (!Number.isSafeInteger(ack.not_after_ms) || (ack.not_after_ms as number) <= s.now()) refuse('hello ack session already expired');
    session = ack.session as string; maxSends = ack.max_sends as number; notAfter = ack.not_after_ms as number;
    journal.write('OPEN', { session, max_sends: maxSends, ack: envelope });
  } catch (error) {
    // The operation is spent: a refused or unrecorded session never becomes a retry.
    try { journal.write('LATCHED', { reason: `session not opened: ${(error as Error).message.slice(0, 160)}` }); journal.write('CLOSE', {}); } catch { /* */ }
    try { journal.close(); } catch { /* */ }
    throw error instanceof BridgeRefusal ? error : new BridgeRefusal((error as Error).message);
  }

  const states = new Map<number, SendState>();
  const issued = new WeakMap<LaneAdmission, { used: boolean; nonce: string; requestBytes: number }>();
  let latched: string | null = null;
  let closed = false;
  let current: LaneAdmission | null = null;
  const base = { session, operation: profile.operation, mission: profile.mission };
  const durable = (kind: JournalKind, data: Record<string, unknown>) => {
    try { return journal.write(kind, data); } catch (error) { lane.latch(`journal record ${kind} is not durable`); throw new BridgeRefusal(`journal record ${kind} is not durable (${(error as Error).message.slice(0, 80)})`); }
  };
  const live = () => { if (closed) refuse('lane closed'); if (latched) refuse(`lane latched: ${latched}`); };

  const lane: ProtectedLane = {
    session, operation: profile.operation, maxSends, journalPath,
    async admit(req, signal) {
      live();
      if (current && states.get(current.ordinal) !== 'COMPLETED') refuse('an earlier admitted send is not completed: no further send');
      if (!HEX64.test(req.requestSha256) || !Number.isSafeInteger(req.requestBytes) || req.requestBytes < 1) refuse('request digest or size is malformed');
      const ordinal = states.size + 1;
      if (ordinal > maxSends) { lane.latch('signed send budget exhausted'); refuse('HOLD: the signed send budget is exhausted'); }
      const n = nonce();
      durable('ADMIT_REQUESTED', { ordinal, request_sha256: req.requestSha256, request_bytes: req.requestBytes, nonce: n });
      // From here the authority may hold this ordinal admitted: every failure is UNKNOWN there.
      states.set(ordinal, 'ADMISSION_UNKNOWN');
      let a: Record<string, unknown>; let envelope: unknown;
      try {
        ({ body: a, envelope } = await call('cf-bridge-admit', { version: BRIDGE_VERSION, ...base, admission: profile.admission, ordinal, request_sha256: req.requestSha256, request_bytes: req.requestBytes, nonce: n }, signal));
        exactKeys(a, ADMIT_ACK, 'admit ack');
        same(a, { ...base, admission: profile.admission, ordinal, request_sha256: req.requestSha256, request_bytes: req.requestBytes, nonce: n }, 'admit ack');
        if (!Number.isSafeInteger(a.expires_at_ms)) refuse('admit ack has no expiry');
        if ((a.expires_at_ms as number) <= s.now()) refuse('admit ack already expired');
      } catch (error) {
        try { journal.write('ADMIT_FAILED', { ordinal, reason: (error as Error).message.slice(0, 200) }); } catch { /* the ADMIT_REQUESTED record already reads UNKNOWN */ }
        lane.latch(`admission ${ordinal} not proven: ${(error as Error).message.slice(0, 120)}`);
        throw error instanceof BridgeRefusal ? error : new BridgeRefusal((error as Error).message);
      }
      durable('ADMITTED', { ordinal, ack: envelope });
      states.set(ordinal, 'ADMITTED');
      const adm: LaneAdmission = Object.freeze({ ordinal, requestSha256: req.requestSha256, expiresAtMs: a.expires_at_ms as number, ackDigest: canonicalDigest(envelope) });
      issued.set(adm, { used: false, nonce: n, requestBytes: req.requestBytes });
      current = adm;
      return adm;
    },
    dispatch(adm, requestSha256) {
      live();
      const meta = issued.get(adm);
      if (!meta || meta.used || current !== adm) return refuse('dispatch without its own fresh admission');
      if (adm.requestSha256 !== requestSha256) refuse('dispatch of other bytes than admitted');
      if (states.get(adm.ordinal) !== 'ADMITTED') refuse('admission is not in the admitted state');
      const now = s.now();
      if (now >= adm.expiresAtMs || now >= notAfter) refuse('admission expired before the dispatch');
      durable('DISPATCHED', { ordinal: adm.ordinal, request_sha256: requestSha256 });
      meta.used = true;
      states.set(adm.ordinal, 'DISPATCHED');
    },
    async record(adm, out, signal) {
      if (closed) refuse('lane closed');
      if (!issued.get(adm)) refuse('outcome for an admission this lane did not issue');
      const was = states.get(adm.ordinal);
      if (out.phase === 'not-dispatched' ? was !== 'ADMITTED' : was !== 'DISPATCHED') refuse('outcome does not follow the recorded phase');
      const want = expectedOutcomeState(out);
      if (out.phase === 'not-dispatched') { durable('NOT_DISPATCHED', { ordinal: adm.ordinal }); states.set(adm.ordinal, 'UNKNOWN'); }
      else states.set(adm.ordinal, 'UNKNOWN'); // until the authority acknowledges it
      const n = nonce();
      const fields = { outcome: out.outcome, upstream: out.upstream, status: out.status, code: out.code, response_sha256: out.responseSha256, phase: out.phase };
      durable('OUTCOME', { ordinal: adm.ordinal, ...fields, nonce: n });
      const body = { ...base, ordinal: adm.ordinal, request_sha256: adm.requestSha256, ...fields };
      let a: Record<string, unknown>; let envelope: unknown;
      try {
        ({ body: a, envelope } = await call('cf-bridge-outcome', { version: BRIDGE_VERSION, ...body, nonce: n }, signal));
        exactKeys(a, OUTCOME_ACK, 'outcome ack');
        same(a, { ...body, nonce: n, state: want }, 'outcome ack');
      } catch (error) {
        lane.latch(`outcome ${adm.ordinal} not acknowledged`);
        throw error instanceof BridgeRefusal ? error : new BridgeRefusal((error as Error).message);
      }
      durable('OUTCOME_ACKED', { ordinal: adm.ordinal, ack: envelope });
      states.set(adm.ordinal, want);
      if (want !== 'VALIDATED') lane.latch(`send ${adm.ordinal} ended ${want}`);
      return want;
    },
    async delivery(adm, delivered, responseSha256, signal) {
      if (closed) refuse('lane closed');
      if (!issued.get(adm) || states.get(adm.ordinal) !== 'VALIDATED') refuse('delivery of a send that is not validated and acknowledged');
      const want: SendState = delivered ? 'COMPLETED' : 'UNKNOWN';
      states.set(adm.ordinal, 'UNKNOWN');
      const n = nonce();
      durable('DELIVERY', { ordinal: adm.ordinal, delivered, response_sha256: responseSha256, nonce: n });
      const body = { ...base, ordinal: adm.ordinal, request_sha256: adm.requestSha256, response_sha256: responseSha256, delivered };
      let a: Record<string, unknown>; let envelope: unknown;
      try {
        ({ body: a, envelope } = await call('cf-bridge-delivery', { version: BRIDGE_VERSION, ...body, nonce: n }, signal));
        exactKeys(a, DELIVERY_ACK, 'delivery ack');
        same(a, { ...body, nonce: n, state: want }, 'delivery ack');
      } catch (error) {
        lane.latch(`delivery ${adm.ordinal} not acknowledged`);
        throw error instanceof BridgeRefusal ? error : new BridgeRefusal((error as Error).message);
      }
      if (delivered) {
        durable('COMPLETED', { ordinal: adm.ordinal, ack: envelope });
        states.set(adm.ordinal, 'COMPLETED');
      } else lane.latch(`send ${adm.ordinal} not delivered`);
      return want;
    },
    latch(reason) {
      if (latched) return;
      latched = reason;
      try { if (!closed) journal.write('LATCHED', { reason: reason.slice(0, 200) }); } catch { /* latched in memory anyway */ }
    },
    problem: () => (closed ? 'lane closed' : latched ? `lane latched: ${latched}` : null),
    states: () => [...states.entries()].sort((a, b) => a[0] - b[0]).map(([ordinal, state]) => ({ ordinal, state })),
    close() {
      if (closed) return;
      try { journal.write('CLOSE', {}); } catch { /* recovery reads what is durable */ }
      closed = true;
      closing.abort();
      try { journal.close(); } catch { /* */ }
    },
  };
  return lane;
}

/** sha256 of a trusted file's exact bytes (the AIOS fence profile the lane binds). */
export function trustedFileSha256(path: string, owners: readonly number[], uid: number, maxBytes: number): string {
  const r = readPrivate(path, 'AIOS fence profile', { uid, owners, maxBytes, noGroupOther: false }, refuse);
  return sha256(r.raw);
}
