/** TEST ONLY: a fixture AIOS authority for B31 (cloudflare-bridge.ts) over a REAL unix socket.
 * It signs with a key generated per test (never a real key) and keeps the send ledger with the
 * semantics AIOS `cf_send_open/admit/outcome` has (BRIDGE_CONTRACT.md mapping): next ordinal
 * only, every earlier send completed, signed budget, one outcome per ordinal, conflict refused.
 * Faults are injected per call; nothing here contacts a provider. */
import { generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { chmodSync, mkdirSync } from 'node:fs';
import { createServer, type Server, type Socket } from 'node:net';
import { join } from 'node:path';
import { BRIDGE_VERSION, canonicalJson, encodeFrame, type SendState } from '../../src/cloudflare-bridge.js';
import { parseStrictJsonBytes } from '../../src/strict-json.js';

export type Reply = { signer: string; kind: string; body: Record<string, unknown>; signature: string } | { ok: false; reason: string };
export type FaultAction =
  | { drop: true } | { close: true } | { body: Record<string, unknown> } | { signWith: KeyObject } | { signer: string }
  | { version: string } | { raw: unknown } | { delay: Promise<void> } | { refuse: string };
export type Fault = (kind: string, req: Record<string, unknown>, reply: Record<string, unknown>, a: FixtureAuthority) => FaultAction | undefined | Promise<FaultAction | undefined>;

export type FixtureAuthority = {
  socket: string; signer: string; publicKeyHex: string; privateKey: KeyObject;
  log: { kind: string; body: Record<string, unknown> }[];
  sends: Map<number, { state: SendState; request_sha256: string; outcome?: string }>;
  replies: Reply[];
  /** The same authority without a socket (where unix sockets are not permitted). */
  transport(): (request: Record<string, unknown>, signal: AbortSignal) => Promise<unknown>;
  close(): Promise<void>;
};

const hex = () => randomBytes(32).toString('hex');
const EXPLICIT = new Set(['quota-terminal', 'paid-only-terminal', 'capacity-terminal']);

export function signBody(key: KeyObject, signer: string, kind: string, body: Record<string, unknown>, version = BRIDGE_VERSION): Reply {
  const bytes = Buffer.from(canonicalJson({ version, signer, kind, body }), 'utf8');
  return { signer, kind, body, signature: sign(null, bytes, key).toString('hex') };
}

export type AuthorityOpts = {
  dir: string; signer?: string; maxSends: number;
  /** TEST ONLY fixture windows: not proposals for any real value. */
  ttlMs: number; sessionMs: number; now?: () => number; fault?: Fault;
};

/** The fixture authority on a REAL unix socket (createServer + listen). */
export async function startFixtureAuthority(opts: AuthorityOpts): Promise<FixtureAuthority> {
  return buildAuthority(opts, true);
}

/** The same authority IN PROCESS ONLY: no server is created, nothing listens, no socket file
 * exists. For tests that do not need a socket (and run where unix sockets are not permitted). */
export function startInProcessAuthority(opts: AuthorityOpts): Promise<FixtureAuthority> {
  return buildAuthority(opts, false);
}

async function buildAuthority(opts: AuthorityOpts, listen: boolean): Promise<FixtureAuthority> {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  const sockDir = join(opts.dir, 'authority');
  if (listen) { mkdirSync(sockDir, { recursive: true, mode: 0o700 }); chmodSync(sockDir, 0o700); }
  const socket = join(sockDir, 'bridge.sock');
  const signer = opts.signer ?? 'aios-receiver-fixture';
  const now = opts.now ?? Date.now;
  const sessions = new Set<string>();
  /** B32 obligation, modelled: one hello per operation, ever (a lost Timon journal permits nothing). */
  const operations = new Set<string>();
  const a: FixtureAuthority = {
    socket, signer, publicKeyHex: Buffer.from(jwk.x, 'base64url').toString('hex'), privateKey,
    log: [], sends: new Map(), replies: [], close: async () => undefined, transport: () => { throw new Error('set below'); },
  };
  const refuse = (reason: string): Reply => ({ ok: false, reason });
  const handle = (kind: string, b: Record<string, unknown>): { reply: Record<string, unknown> } | Reply => {
    const { version, nonce, ...rest } = b;
    if (version !== BRIDGE_VERSION) return refuse('version');
    switch (kind) {
      case 'cf-bridge-hello': {
        if (operations.has(rest.operation as string)) return refuse('operation already opened once');
        operations.add(rest.operation as string);
        const session = hex(); sessions.add(session);
        const { broker_instance: _bi, ...echo } = rest;
        return { reply: { ...echo, nonce, session, max_sends: opts.maxSends, not_after_ms: now() + opts.sessionMs } };
      }
      case 'cf-bridge-admit': {
        if (!sessions.has(rest.session as string)) return refuse('session');
        const ordinal = rest.ordinal as number;
        if (ordinal !== a.sends.size + 1) return refuse('ordinal');
        if ([...a.sends.values()].some((s) => s.state !== 'COMPLETED')) return refuse('earlier send not completed');
        if (ordinal > opts.maxSends) return refuse('budget');
        a.sends.set(ordinal, { state: 'ADMITTED', request_sha256: rest.request_sha256 as string });
        return { reply: { ...rest, nonce, expires_at_ms: now() + opts.ttlMs } };
      }
      case 'cf-bridge-outcome': {
        const s = a.sends.get(rest.ordinal as number);
        if (!s || s.request_sha256 !== rest.request_sha256) return refuse('outcome for a send never admitted');
        const state: SendState = rest.phase === 'not-dispatched' ? 'STOPPED_NO_SEND' : rest.phase === 'validated' ? 'VALIDATED'
          : EXPLICIT.has(rest.outcome as string) ? 'TERMINAL_REFUSED' : 'UNKNOWN';
        if (s.outcome !== undefined && s.outcome !== `${rest.phase}:${rest.outcome}`) return refuse('conflicting outcome');
        s.outcome = `${rest.phase}:${rest.outcome}`; s.state = state;
        return { reply: { ...rest, nonce, state } };
      }
      case 'cf-bridge-delivery': {
        const s = a.sends.get(rest.ordinal as number);
        if (!s || s.state !== 'VALIDATED') return refuse('delivery of a send not validated');
        s.state = rest.delivered === true ? 'COMPLETED' : 'UNKNOWN';
        return { reply: { ...rest, nonce, state: s.state } };
      }
      default: return refuse('kind');
    }
  };
  const DROP = Symbol('drop');
  /** One request → one reply (or DROP), with the test's fault applied. */
  const answer = async (req: { kind: string; body: Record<string, unknown> }): Promise<Reply | typeof DROP> => {
    a.log.push({ kind: req.kind, body: req.body });
    const r = handle(req.kind, req.body);
    let reply: Reply = 'reply' in r ? signBody(privateKey, signer, `${req.kind}-ack`, r.reply as Record<string, unknown>) : r;
    const f = 'reply' in r && opts.fault ? await opts.fault(req.kind, req.body, r.reply as Record<string, unknown>, a) : undefined;
    if (f) {
      if ('delay' in f) await f.delay;
      if ('drop' in f || 'close' in f) return DROP;
      if ('refuse' in f) reply = refuse(f.refuse);
      if ('body' in f) reply = signBody(privateKey, signer, `${req.kind}-ack`, f.body);
      if ('signWith' in f) reply = signBody(f.signWith, signer, `${req.kind}-ack`, (reply as { body: Record<string, unknown> }).body);
      if ('signer' in f) reply = signBody(privateKey, f.signer, `${req.kind}-ack`, (reply as { body: Record<string, unknown> }).body);
      if ('version' in f) reply = signBody(privateKey, signer, `${req.kind}-ack`, (reply as { body: Record<string, unknown> }).body, f.version);
      if ('raw' in f) reply = f.raw as Reply;
    }
    a.replies.push(reply);
    return reply;
  };
  a.transport = () => async (request, signal) => {
    if (signal.aborted) throw new Error('aborted before the authority call');
    // Through the real frame encoding and strict decoding, as on the socket.
    const req = parseStrictJsonBytes(encodeFrame(request).subarray(4)) as { kind: string; body: Record<string, unknown> };
    const reply = await answer(req);
    if (signal.aborted) throw new Error('authority call aborted');
    if (reply === DROP) throw new Error('authority closed the connection without an answer');
    return parseStrictJsonBytes(encodeFrame(reply).subarray(4));
  };
  if (!listen) return a;
  const server: Server = createServer((conn: Socket) => {
    let buf = Buffer.alloc(0);
    conn.on('data', async (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length < 4 || buf.length < 4 + buf.readUInt32BE(0)) return;
      const reply = await answer(parseStrictJsonBytes(buf.subarray(4, 4 + buf.readUInt32BE(0))) as { kind: string; body: Record<string, unknown> });
      if (reply === DROP) { conn.destroy(); return; }
      if (!conn.destroyed) conn.end(encodeFrame(reply));
    });
    conn.on('error', () => undefined);
  });
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(socket, () => resolve()); });
  chmodSync(socket, 0o600);
  server.unref();
  a.close = () => new Promise<void>((resolve) => server.close(() => resolve()));
  return a;
}
