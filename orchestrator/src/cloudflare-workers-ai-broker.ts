/** Loopback broker of the Cloudflare Workers AI strict route (strict-cloudflare-route.ts).
 *
 * The provider credential stays in this daemon process. The agent's opencode gets
 * only a per-launch capability for a 127.0.0.1 port; the broker sends exactly one
 * fixed request shape to exactly one fixed https URL and nothing else.
 *
 * Invariants (fail closed; every failure latches STOP for the launch):
 *  B1 Egress fixed: one URL (account bound), POST, `redirect: 'error'`, no other host.
 *  B2 Content bound: path `/v1/chat/completions`, Host = this socket, no extra authentication
 *     header, bounded body, ONE reading of it (strict-json.ts: duplicate keys at any depth,
 *     unpaired surrogates, invalid UTF-8 are refused), known keys, exact model, n=1, coherent
 *     messages (a tool result answers a tool call of an earlier assistant message). What is sent
 *     is the canonical serialisation of the value that was checked, never the raw bytes.
 *  B3 The free-plan evidence gate runs fresh before EVERY upstream request; a HOLD sends nothing.
 *  B4 Admission: one request at a time, under one deadline that covers the body, the gate and
 *     the provider call. A client that is gone, a STOP or the deadline before the send sends
 *     nothing (`aborted-before-send`, never UNKNOWN). The last checks and the send are in one
 *     synchronous step. Only a call that may have been sent can be UNKNOWN.
 *  B5 An answer is buffered, bounded and validated whole before the client gets one byte:
 *     strict SSE framing (data lines only), UTF-8 across chunks, one completion identity, the
 *     exact bound model in every event, one choice, a terminal `stop` or `tool_calls`, complete
 *     tool calls (id, name, JSON arguments, unique ids), `[DONE]` last. `completed` only after
 *     a valid answer was handed to the client socket; anything else is UNKNOWN or a violation.
 *  B6 Never retried, never replayed: any outcome but `completed` latches STOP; later calls get a
 *     local refusal and reach no provider. 429+3036 quota and 403+5035 paid-only are explicit;
 *     a 429 without 3036 is NOT read as quota.
 *  B7 Receipts hold the outcome, status, provider code and the digest of the bytes sent, never
 *     the credential, the capability or the content.
 *  B8 (B31, protected AIOS lane only; `lane` set): the authority admits each send of the exact
 *     canonical bytes (digest + size) before the wire; the admitted ordinal (`sendSeq`) is
 *     separate from the diagnostic `seq` that also counts local refusals. The answer reaches the
 *     client only after its VALIDATED record is durable and acknowledged; `completed` only after
 *     the delivery is durable and acknowledged, otherwise `unknown-unpersisted`. Without `lane`
 *     nothing of B1-B7 changes (legacy receipts keep their exact shape). */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { parseStrictJson, parseStrictJsonBytes, StrictJsonError } from './strict-json.js';
import type { LaneAdmission, LaneOutcome, ProtectedLane } from './cloudflare-bridge.js';

export type BrokerOutcome =
  | 'completed' | 'held' | 'refused-local' | 'refused-stopped' | 'aborted-before-send'
  | 'quota-terminal' | 'paid-only-terminal' | 'capacity-terminal' | 'http-terminal'
  | 'unknown-timeout' | 'unknown-transport' | 'unknown-truncated' | 'unknown-invalid' | 'unknown-cancelled' | 'unknown-undelivered'
  | 'unknown-unpersisted' | 'route-violation';

export type BrokerReceipt = {
  seq: number; at: string; outcome: BrokerOutcome; status: number | null; code: number | null;
  requestSha256: string | null; upstream: boolean; reason: string;
  /** B8, protected lane only: the admitted send ordinal, null when nothing was admitted. */
  sendSeq?: number | null;
};

export type UpstreamResponse = {
  status: number; headers: { get(name: string): string | null };
  body: ReadableStream<Uint8Array> | null; redirected?: boolean; url?: string;
};
export type UpstreamFetch = (url: string, init: {
  method: 'POST'; headers: Record<string, string>; body: Uint8Array; signal: AbortSignal; redirect: 'error';
}) => Promise<UpstreamResponse>;

/** Throws to HOLD; resolves only on fresh, authoritative, account-bound free evidence.
 * The signal ends with the admission deadline, the client or a STOP. */
export type FreeEvidenceGate = (signal: AbortSignal) => Promise<void>;

export type BrokerConfig = {
  /** The one URL requests go to (B1). */
  endpoint: string;
  /** The one model a request may name (B2). */
  model: string;
  /** In memory only; never logged, returned or forwarded anywhere but `endpoint`. */
  credential: string;
  /** Owner-bound (binding file), no default in code: the deadline from admission to the answer. */
  requestTimeoutMs: number;
  maxRequestBytes: number;
  /** Bounds the whole answer, hence any one SSE line or event too. */
  maxResponseBytes: number;
  gate: FreeEvidenceGate;
  fetch: UpstreamFetch;
  onReceipt?: (receipt: BrokerReceipt) => void;
  /** B8: the protected AIOS lane (cloudflare-bridge.ts). Absent = standalone B29 route. */
  lane?: ProtectedLane;
  /** Synchronous drift check right before every dispatch (binding/credential identity). */
  sendWitness?: () => string | null;
};

export type Broker = {
  readonly url: string; readonly port: number; readonly capability: string;
  /** The terminal outcome that stopped the launch, or null. */
  stopped(): BrokerOutcome | null;
  terminalReason(): string | null;
  /** An explicit provider refusal (3036 quota or 5035 paid-only) was observed. */
  explicitRefusal(): boolean;
  receipts(): readonly BrokerReceipt[];
  upstreamCalls(): number;
  /** STOP from outside (route witness failure, launch ended). */
  latch(reason: string): void;
  close(): Promise<void>;
};

/** Request keys the OpenAI-compatible client of opencode sends; anything else is refused. */
export const BROKER_REQUEST_KEYS: ReadonlySet<string> = new Set([
  'model', 'messages', 'tools', 'tool_choice', 'stream', 'stream_options', 'max_tokens', 'max_completion_tokens',
  'temperature', 'top_p', 'frequency_penalty', 'presence_penalty', 'seed', 'stop', 'response_format', 'parallel_tool_calls',
]);
const MESSAGE_KEYS: ReadonlySet<string> = new Set(['role', 'content', 'name', 'tool_calls', 'tool_call_id']);
const ROLES: ReadonlySet<string> = new Set(['system', 'user', 'assistant', 'tool']);
/** Headers that would carry a second credential or session: never accepted (B2). */
const EXTRA_AUTH_HEADERS = ['proxy-authorization', 'cookie', 'x-api-key', 'api-key', 'x-auth-key', 'x-auth-email', 'x-auth-user-service-key', 'cf-aig-authorization', 'cf-access-client-id', 'cf-access-client-secret', 'openai-organization', 'openai-project'];
const ERROR_BODY_CAP = 64 * 1024;
const TERMINAL_FINISH: ReadonlySet<string> = new Set(['stop', 'tool_calls']);

export const CF_CODE_QUOTA = 3036;
export const CF_CODE_PAID_ONLY = 5035;
export const CF_CODE_CAPACITY = 3040;

const sha256 = (data: Uint8Array | string) => createHash('sha256').update(data).digest('hex');
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

class Invalid extends Error {
  constructor(message: string, readonly violation = false) { super(message); this.name = 'Invalid'; }
}

/** The provider's own error code: Cloudflare v4 envelope `errors[].code`, or an `error.code`. */
export function providerErrorCode(text: string): number | null {
  let parsed: unknown;
  try { parsed = parseStrictJson(text); } catch { return null; }
  if (!isRecord(parsed)) return null;
  const codes: number[] = [];
  if (Array.isArray(parsed.errors)) for (const e of parsed.errors) if (isRecord(e) && Number.isInteger(e.code)) codes.push(e.code as number);
  if (isRecord(parsed.error) && Number.isInteger(parsed.error.code)) codes.push(parsed.error.code as number);
  if (isRecord(parsed.error) && typeof parsed.error.code === 'string' && /^\d+$/.test(parsed.error.code)) codes.push(Number(parsed.error.code));
  // Two different codes in one answer: the answer says nothing exact.
  return new Set(codes).size === 1 ? codes[0]! : null;
}

/** Status + provider code → terminal outcome. Exact pairs only (B6). */
export function classifyRefusal(status: number, code: number | null): { outcome: BrokerOutcome; reason: string } {
  if (status === 429 && code === CF_CODE_QUOTA) return { outcome: 'quota-terminal', reason: 'Cloudflare Workers AI daily free allocation used up (HTTP 429 code 3036); no retry' };
  if (status === 403 && code === CF_CODE_PAID_ONLY) return { outcome: 'paid-only-terminal', reason: 'Cloudflare Workers AI model requires Workers Paid (HTTP 403 code 5035); no retry' };
  if (status === 429 && code === CF_CODE_CAPACITY) return { outcome: 'capacity-terminal', reason: 'Cloudflare Workers AI out of capacity (HTTP 429 code 3040); no retry' };
  if (status >= 300 && status < 400) return { outcome: 'route-violation', reason: `Cloudflare Workers AI answered a redirect (HTTP ${status}); no retry` };
  return { outcome: 'http-terminal', reason: `Cloudflare Workers AI answered HTTP ${status}${code === null ? '' : ` code ${code}`}; outcome not proven, no retry` };
}

function bearerMatches(header: string | undefined, capability: string): boolean {
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return false;
  const given = Buffer.from(header.slice('Bearer '.length));
  const want = Buffer.from(capability);
  return given.length === want.length && timingSafeEqual(given, want);
}

function countRaw(req: IncomingMessage, name: string): number {
  let n = 0;
  for (let i = 0; i < req.rawHeaders.length; i += 2) if (req.rawHeaders[i]!.toLowerCase() === name) n++;
  return n;
}

/** One complete tool call: id, function name, JSON-object arguments (strictly read). */
function toolCallProblem(call: unknown, where: string): string | null {
  if (!isRecord(call)) return `${where} is not an object`;
  for (const key of Object.keys(call)) if (!['id', 'type', 'function', 'index'].includes(key)) return `${where} has key ${key}`;
  if (!nonEmpty(call.id)) return `${where} has no id`;
  if (call.type !== 'function') return `${where} is not a function call`;
  const fn = call.function;
  if (!isRecord(fn) || !nonEmpty(fn.name) || typeof fn.arguments !== 'string') return `${where} has no function name or arguments`;
  try { if (!isRecord(parseStrictJson(fn.arguments))) return `${where} arguments are not a JSON object`; } catch { return `${where} arguments are not strict JSON`; }
  return null;
}

function contentProblem(content: unknown, where: string): string | null {
  if (content === null || content === undefined || typeof content === 'string') return null;
  if (Array.isArray(content) && content.every((part) => isRecord(part) && typeof part.type === 'string')) return null;
  return `${where} content is neither text, parts nor null`;
}

/** B2 on the parsed body: keys, model, messages and the tool-call graph. */
export function chatRequestProblem(parsed: unknown, model: string): string | null {
  if (!isRecord(parsed)) return 'request body is not an object';
  for (const key of Object.keys(parsed)) if (!BROKER_REQUEST_KEYS.has(key)) return `request key ${key} is not allowed on this route`;
  if (parsed.model !== model) return 'request model is not the bound model';
  if ('stream' in parsed && typeof parsed.stream !== 'boolean') return 'stream must be a boolean';
  if ('tools' in parsed) {
    if (!Array.isArray(parsed.tools)) return 'tools is not a list';
    for (const tool of parsed.tools) if (!isRecord(tool) || tool.type !== 'function' || !isRecord(tool.function) || !nonEmpty(tool.function.name)) return 'a tool is not a named function';
  }
  if (!Array.isArray(parsed.messages) || parsed.messages.length === 0) return 'request has no messages';
  const issued = new Set<string>();
  const answered = new Set<string>();
  for (const [n, m] of parsed.messages.entries()) {
    const where = `message ${n}`;
    if (!isRecord(m)) return `${where} is not an object`;
    for (const key of Object.keys(m)) if (!MESSAGE_KEYS.has(key)) return `${where} key ${key} is not allowed`;
    if (typeof m.role !== 'string' || !ROLES.has(m.role)) return `${where} role is not allowed`;
    const problem = contentProblem(m.content, where);
    if (problem) return problem;
    if (m.role === 'assistant') {
      if ('tool_call_id' in m) return `${where} assistant has a tool_call_id`;
      if ('tool_calls' in m) {
        if (!Array.isArray(m.tool_calls) || m.tool_calls.length === 0) return `${where} tool_calls is not a non-empty list`;
        for (const [k, call] of m.tool_calls.entries()) {
          const bad = toolCallProblem(call, `${where} tool call ${k}`);
          if (bad) return bad;
          const id = (call as { id: string }).id;
          if (issued.has(id)) return `${where} repeats tool call id`;
          issued.add(id);
        }
      } else if (m.content === null || m.content === undefined) return `${where} assistant has neither content nor tool calls`;
    } else {
      if ('tool_calls' in m) return `${where} only an assistant message carries tool calls`;
      if (m.content === undefined || m.content === null) return `${where} has no content`;
    }
    if (m.role === 'tool') {
      if (!nonEmpty(m.tool_call_id) || !issued.has(m.tool_call_id)) return `${where} answers no earlier tool call`;
      if (answered.has(m.tool_call_id)) return `${where} answers a tool call twice`;
      answered.add(m.tool_call_id);
    } else if ('tool_call_id' in m) return `${where} only a tool message carries a tool_call_id`;
  }
  return null;
}

/** B2 on the request line and headers, then one strict reading of the body. Returns the
 * canonical bytes to send, or the refusal. */
export function checkRequest(req: IncomingMessage, body: Buffer | null, cfg: { capability: string; port: number; model: string; maxRequestBytes: number }): { problem: string } | { bytes: Uint8Array; stream: boolean } {
  if (req.method !== 'POST') return { problem: 'only POST is served' };
  if (req.url !== '/v1/chat/completions') return { problem: 'only /v1/chat/completions is served' };
  if (req.headers.host !== `127.0.0.1:${cfg.port}`) return { problem: 'Host is not this loopback broker' };
  if (countRaw(req, 'authorization') !== 1 || !bearerMatches(req.headers.authorization, cfg.capability)) return { problem: 'capability missing or wrong' };
  for (const name of EXTRA_AUTH_HEADERS) if (countRaw(req, name) > 0) return { problem: `extra authentication header ${name} is refused` };
  if (countRaw(req, 'content-type') !== 1 || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(String(req.headers['content-type'] ?? ''))) return { problem: 'content-type is not application/json' };
  if (!body) return { problem: 'request body missing or larger than the bound' };
  if (body.length > cfg.maxRequestBytes) return { problem: 'request body larger than the bound' };
  let parsed: unknown;
  try { parsed = parseStrictJsonBytes(body); } catch (error) { return { problem: `request body is not strict JSON (${(error as Error).message})` }; }
  const problem = chatRequestProblem(parsed, cfg.model);
  if (problem) return { problem };
  const bytes = Buffer.from(JSON.stringify(parsed), 'utf8');
  if (bytes.length > cfg.maxRequestBytes) return { problem: 'canonical request larger than the bound' };
  return { bytes, stream: (parsed as { stream?: boolean }).stream === true };
}

/** The refusal text of `checkRequest`, or null. */
export function requestProblem(req: IncomingMessage, body: Buffer | null, cfg: { capability: string; port: number; model: string; maxRequestBytes: number }): string | null {
  const r = checkRequest(req, body, cfg);
  return 'problem' in r ? r.problem : null;
}

// ------------------------------------------------------------------ answers (B5)

type ToolAcc = { id: string | null; name: string | null; args: string };

function finalToolCalls(calls: ToolAcc[]): void {
  const ids = new Set<string>();
  for (let k = 0; k < calls.length; k++) {
    const c = calls[k];
    if (!c) throw new Invalid(`tool call ${k} missing`);
    if (!nonEmpty(c.id) || !nonEmpty(c.name)) throw new Invalid(`tool call ${k} has no id or name`);
    if (ids.has(c.id)) throw new Invalid('tool call ids repeat');
    ids.add(c.id);
    let args: unknown;
    try { args = parseStrictJson(c.args); } catch { throw new Invalid(`tool call ${k} arguments are not strict JSON`); }
    if (!isRecord(args)) throw new Invalid(`tool call ${k} arguments are not a JSON object`);
  }
}

function errorEnvelope(obj: Record<string, unknown>): void {
  if ('error' in obj || 'errors' in obj) throw new Invalid('answer is an error envelope');
}

/** A whole non-streamed completion. */
export function validateCompletion(bytes: Uint8Array, model: string): void {
  let obj: unknown;
  try { obj = parseStrictJsonBytes(bytes); } catch (error) { throw new Invalid(`answer is not strict JSON (${(error as Error).message})`); }
  if (!isRecord(obj)) throw new Invalid('answer is not an object');
  errorEnvelope(obj);
  if (obj.model !== model) throw new Invalid('the answer does not name the bound model', true);
  if (!nonEmpty(obj.id)) throw new Invalid('the answer has no completion id');
  if ('object' in obj && obj.object !== 'chat.completion') throw new Invalid('the answer is not a chat completion');
  if (!Array.isArray(obj.choices) || obj.choices.length !== 1) throw new Invalid('the answer does not hold exactly one choice');
  const choice = obj.choices[0];
  if (!isRecord(choice) || choice.index !== 0 || !isRecord(choice.message) || choice.message.role !== 'assistant') throw new Invalid('the choice is not one assistant message');
  const finish = choice.finish_reason;
  if (typeof finish !== 'string' || !TERMINAL_FINISH.has(finish)) throw new Invalid('the answer has no terminal finish reason (stop or tool_calls)');
  const calls = choice.message.tool_calls;
  if (finish === 'tool_calls') {
    if (!Array.isArray(calls) || calls.length === 0) throw new Invalid('finish tool_calls without tool calls');
    const ids = new Set<string>();
    calls.forEach((call, k) => {
      const bad = toolCallProblem(call, `tool call ${k}`);
      if (bad) throw new Invalid(bad);
      const id = (call as { id: string }).id;
      if (ids.has(id)) throw new Invalid('tool call ids repeat');
      ids.add(id);
    });
  } else {
    if (calls !== undefined && calls !== null && !(Array.isArray(calls) && calls.length === 0)) throw new Invalid('finish stop with tool calls');
    if (typeof choice.message.content !== 'string') throw new Invalid('finish stop without text');
  }
}

/** Strict SSE reader of a streamed completion, fed chunk by chunk. */
export class StreamValidator {
  private readonly decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  private line = '';
  private data: string[] = [];
  private eventChars = 0;
  private first = true;
  private id: string | null = null;
  private finish: string | null = null;
  private done = false;
  private readonly calls: ToolAcc[] = [];
  constructor(private readonly model: string, private readonly cap: number) {}

  feed(chunk: Uint8Array): void {
    let text: string;
    try { text = this.decoder.decode(chunk, { stream: true }); } catch { throw new Invalid('the stream is not valid UTF-8'); }
    this.text(text);
  }

  end(): void {
    let rest: string;
    try { rest = this.decoder.decode(); } catch { throw new Invalid('the stream ends inside a UTF-8 character'); }
    this.text(rest);
    if (this.line !== '' || this.data.length) throw new Invalid('the stream ends inside an event');
    if (!this.done) throw new Invalid(this.finish ? 'the stream ended without [DONE]' : 'the stream ended without a terminal finish reason');
    if (this.finish === 'tool_calls') {
      if (!this.calls.length) throw new Invalid('finish tool_calls without tool calls');
      finalToolCalls(this.calls);
    } else if (this.calls.length) throw new Invalid('finish stop with tool calls');
  }

  private text(text: string): void {
    for (const piece of text.split(/(\n)/)) {
      if (piece !== '\n') {
        this.line += piece;
        if (this.line.length > this.cap) throw new Invalid('an SSE line is longer than the bound');
        continue;
      }
      const line = this.line.endsWith('\r') ? this.line.slice(0, -1) : this.line;
      this.line = '';
      this.lineDone(line);
    }
  }

  private lineDone(line: string): void {
    if (this.first && line.charCodeAt(0) === 0xfeff) throw new Invalid('the stream starts with a byte order mark');
    this.first = false;
    if (line === '') { this.dispatch(); return; }
    if (line.startsWith(':')) return; // an SSE comment carries nothing
    if (!line.startsWith('data:')) throw new Invalid('the stream holds a field other than data');
    const value = line.slice(5).startsWith(' ') ? line.slice(6) : line.slice(5);
    this.eventChars += value.length;
    if (this.eventChars > this.cap) throw new Invalid('an SSE event is larger than the bound');
    this.data.push(value);
  }

  private dispatch(): void {
    if (!this.data.length) return;
    const payload = this.data.join('\n');
    this.data = []; this.eventChars = 0;
    if (this.done) throw new Invalid('data after [DONE]');
    if (payload === '[DONE]') {
      if (!this.finish) throw new Invalid('[DONE] before a terminal finish reason');
      this.done = true; return;
    }
    let obj: unknown;
    try { obj = parseStrictJson(payload); } catch (error) { throw new Invalid(`an event is not strict JSON (${(error as Error).message})`); }
    if (!isRecord(obj)) throw new Invalid('an event is not an object');
    errorEnvelope(obj);
    if (obj.model !== this.model) throw new Invalid('an event does not name the bound model', true);
    if (!nonEmpty(obj.id)) throw new Invalid('an event has no completion id');
    if (this.id === null) this.id = obj.id;
    else if (obj.id !== this.id) throw new Invalid('the stream holds two completions', true);
    if ('object' in obj && obj.object !== 'chat.completion.chunk') throw new Invalid('an event is not a completion chunk');
    if (!Array.isArray(obj.choices)) throw new Invalid('an event has no choices');
    if (obj.choices.length === 0) {
      // Only the usage summary after the end carries no choice.
      if (!this.finish || !isRecord(obj.usage)) throw new Invalid('an event has no choice');
      return;
    }
    if (obj.choices.length !== 1) throw new Invalid('an event holds more than one choice');
    const choice = obj.choices[0];
    if (!isRecord(choice) || choice.index !== 0) throw new Invalid('the choice is not choice 0');
    const delta = choice.delta;
    if (delta !== undefined && !isRecord(delta)) throw new Invalid('a delta is not an object');
    const d = (delta ?? {}) as Record<string, unknown>;
    const adds = (typeof d.content === 'string' && d.content !== '') || (Array.isArray(d.tool_calls) && d.tool_calls.length > 0);
    if (this.finish && adds) throw new Invalid('content after the finish reason');
    if ('role' in d && d.role !== 'assistant' && d.role !== null) throw new Invalid('a delta is not from the assistant');
    if ('content' in d && d.content !== null && typeof d.content !== 'string') throw new Invalid('a delta content is not text');
    if ('tool_calls' in d && d.tool_calls !== null) {
      if (!Array.isArray(d.tool_calls)) throw new Invalid('delta tool_calls is not a list');
      for (const t of d.tool_calls) this.toolDelta(t);
    }
    const finish = choice.finish_reason;
    if (finish !== undefined && finish !== null) {
      if (this.finish) throw new Invalid('a second finish reason');
      if (typeof finish !== 'string' || !TERMINAL_FINISH.has(finish)) throw new Invalid(`finish reason ${String(finish).slice(0, 40)} is not terminal (stop or tool_calls)`);
      this.finish = finish;
    }
  }

  private toolDelta(t: unknown): void {
    if (!isRecord(t) || !Number.isInteger(t.index) || (t.index as number) < 0) throw new Invalid('a tool call delta has no index');
    const k = t.index as number;
    if (k > this.calls.length) throw new Invalid('tool call deltas skip an index');
    const acc = this.calls[k] ?? (this.calls[k] = { id: null, name: null, args: '' });
    if ('type' in t && t.type !== 'function' && t.type !== null) throw new Invalid('a tool call is not a function call');
    if (t.id !== undefined && t.id !== null) {
      if (!nonEmpty(t.id) || (acc.id !== null && acc.id !== t.id)) throw new Invalid('a tool call changes its id');
      acc.id = t.id;
    }
    const fn = t.function;
    if (fn !== undefined && fn !== null) {
      if (!isRecord(fn)) throw new Invalid('a tool call function is not an object');
      if (fn.name !== undefined && fn.name !== null) {
        if (!nonEmpty(fn.name) || (acc.name !== null && acc.name !== fn.name)) throw new Invalid('a tool call changes its name');
        acc.name = fn.name;
      }
      if (fn.arguments !== undefined && fn.arguments !== null) {
        if (typeof fn.arguments !== 'string') throw new Invalid('tool call arguments are not text');
        acc.args += fn.arguments;
        if (acc.args.length > this.cap) throw new Invalid('tool call arguments are larger than the bound');
      }
    }
  }
}

// ------------------------------------------------------------------ transport

function sendLocal(res: ServerResponse, status: number, message: string): void {
  if (res.headersSent || res.destroyed) { res.destroy(); return; }
  const text = JSON.stringify({ error: { message: `timon-cloudflare-broker: ${message}`, type: 'timon_route_refusal' } });
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text), connection: 'close' });
  res.end(text);
}

class Aborted extends Error { constructor() { super('aborted'); this.name = 'Aborted'; } }

/** `promise`, or Aborted as soon as `signal` ends (the promise keeps running, its result unused). */
function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) { promise.catch(() => undefined); return Promise.reject(new Aborted()); }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new Aborted());
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then((v) => { signal.removeEventListener('abort', onAbort); resolve(v); }, (e) => { signal.removeEventListener('abort', onAbort); reject(e); });
  });
}

function readBody(req: IncomingMessage, cap: number, signal: AbortSignal): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const cleanup = () => { req.off('data', onData); req.off('end', onEnd); req.off('error', onError); signal.removeEventListener('abort', onAbort); };
    const onData = (chunk: Buffer) => {
      total += chunk.length;
      if (total > cap) { cleanup(); req.resume(); resolve(null); return; }
      chunks.push(chunk);
    };
    const onEnd = () => { cleanup(); resolve(Buffer.concat(chunks)); };
    const onError = () => { cleanup(); reject(new Aborted()); };
    const onAbort = () => { cleanup(); reject(new Aborted()); };
    if (signal.aborted) { onAbort(); return; }
    req.on('data', onData); req.once('end', onEnd); req.once('error', onError);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function readCappedText(body: ReadableStream<Uint8Array> | null, cap: number): Promise<string> {
  if (!body) return '';
  const reader = body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) { await reader.cancel().catch(() => undefined); break; }
      parts.push(value);
    }
  } catch { /* an unreadable error body leaves only the status */ }
  return Buffer.concat(parts).toString('utf8');
}

/** Hands the validated answer to the client; true once the socket took all of it. */
function deliver(res: ServerResponse, type: string, bytes: Uint8Array): Promise<boolean> {
  return new Promise((resolve) => {
    if (res.destroyed || res.writableEnded) { resolve(false); return; }
    let settled = false;
    const done = (ok: boolean) => { if (!settled) { settled = true; resolve(ok); } };
    res.once('finish', () => done(true));
    res.once('close', () => done(res.writableFinished));
    res.writeHead(200, { 'content-type': type, 'content-length': bytes.byteLength, 'cache-control': 'no-store' });
    res.end(bytes);
  });
}

export async function startCloudflareBroker(cfg: BrokerConfig): Promise<Broker> {
  if (!cfg.endpoint.startsWith('https://')) throw new Error('broker endpoint must be https');
  if (!Number.isSafeInteger(cfg.requestTimeoutMs) || cfg.requestTimeoutMs <= 0) throw new Error('broker request timeout is not owner-bound');
  if (!Number.isSafeInteger(cfg.maxResponseBytes) || cfg.maxResponseBytes <= 0) throw new Error('broker answer bound is missing');
  const capability = randomBytes(32).toString('hex');
  const receipts: BrokerReceipt[] = [];
  let seq = 0;
  let stop: { outcome: BrokerOutcome; reason: string } | null = null;
  let busy = false;
  let ended = false;
  let calls = 0;
  let port = 0;
  const controllers = new Set<AbortController>();

  const lane = cfg.lane;
  const receipt = (outcome: BrokerOutcome, reason: string, extra: Partial<BrokerReceipt> = {}): void => {
    const row: BrokerReceipt = { seq: ++seq, at: new Date().toISOString(), outcome, status: null, code: null, requestSha256: null, upstream: false, reason, ...(lane ? { sendSeq: null } : {}), ...extra };
    if (!lane) delete row.sendSeq;
    receipts.push(row);
    try { cfg.onReceipt?.(row); } catch { /* a receipt sink never decides */ }
  };
  const latch = (outcome: BrokerOutcome, reason: string): void => {
    if (!stop) stop = { outcome, reason };
    for (const c of controllers) c.abort();
  };
  const halted = () => stop !== null || ended;

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    // B4: who is listening is known before anything is read or awaited.
    let clientGone = req.socket.destroyed || res.destroyed;
    const admission = new AbortController();
    const onGone = () => { if (!res.writableFinished) { clientGone = true; admission.abort(); } };
    res.on('close', onGone);
    if (halted()) { const why = stop?.reason ?? 'launch ended'; receipt('refused-stopped', why); sendLocal(res, 503, `route stopped: ${why}`); req.resume(); res.off('close', onGone); return; }
    if (busy) { receipt('refused-local', 'one request at a time'); sendLocal(res, 409, 'one request at a time on this route'); req.resume(); res.off('close', onGone); return; }
    busy = true;
    controllers.add(admission);
    let timedOut = false;
    // One deadline from admission: body, evidence gate and provider call together.
    // B8: the lane's records after a STOP still run under the same owner deadline (not the STOP).
    const deadline = new AbortController();
    const timer = setTimeout(() => { timedOut = true; admission.abort(); deadline.abort(); }, cfg.requestTimeoutMs);
    const signal = admission.signal;
    const beforeSend = (digest: string | null): boolean => {
      if (halted()) { receipt('refused-stopped', stop?.reason ?? 'launch ended', { requestSha256: digest }); sendLocal(res, 503, 'route stopped'); return false; }
      if (clientGone || timedOut || signal.aborted) {
        const why = clientGone ? 'the client went away before the send' : 'the deadline passed before the send';
        latch('aborted-before-send', why); receipt('aborted-before-send', why, { requestSha256: digest }); sendLocal(res, 503, why); return false;
      }
      return true;
    };
    try {
      if (!beforeSend(null)) { req.resume(); return; }
      let body: Buffer | null;
      try { body = await readBody(req, cfg.maxRequestBytes, signal); } catch { beforeSend(null); return; }
      const checked = checkRequest(req, body, { capability, port, model: cfg.model, maxRequestBytes: cfg.maxRequestBytes });
      if ('problem' in checked) { receipt('refused-local', checked.problem); sendLocal(res, checked.problem.startsWith('capability') ? 401 : 400, checked.problem); return; }
      const digest = sha256(checked.bytes);
      // B3: fresh evidence before the call, under the same deadline.
      try { await abortable(cfg.gate(signal), signal); } catch (error) {
        if (error instanceof Aborted || signal.aborted || halted()) { beforeSend(digest); return; }
        const why = `HOLD before inference: ${(error as Error).message}`;
        latch('held', why); receipt('held', why, { requestSha256: digest }); sendLocal(res, 503, why); return;
      }
      // B8: the authority admits these exact bytes (protected lane only).
      let adm: LaneAdmission | null = null;
      if (lane) {
        if (!beforeSend(digest)) return;
        try { adm = await abortable(lane.admit({ requestSha256: digest, requestBytes: checked.bytes.length }, signal), signal); }
        catch (error) {
          if (error instanceof Aborted || signal.aborted || halted()) { lane.latch('stopped while the admission was asked'); beforeSend(digest); return; }
          const why = `HOLD before inference: ${(error as Error).message}`;
          latch('held', why); receipt('held', why, { requestSha256: digest }); sendLocal(res, 503, why); return;
        }
      }
      const notDispatched = (why: string): void => {
        if (!lane || !adm) return;
        const a = adm;
        void lane.record(a, { outcome: 'not-dispatched', upstream: false, status: null, code: null, responseSha256: null, phase: 'not-dispatched' }, deadline.signal).catch(() => undefined);
        lane.latch(why);
      };
      // The last checks and the send, in one synchronous step (B4): the linearization point.
      const drift = cfg.sendWitness?.() ?? null;
      if (drift) {
        const why = `route drift before the send: ${drift}`;
        latch('refused-stopped', why); receipt('refused-stopped', why, { requestSha256: digest, ...(adm ? { sendSeq: adm.ordinal } : {}) });
        notDispatched(why); sendLocal(res, 503, why); return;
      }
      if (!beforeSend(digest)) { notDispatched('stopped before the dispatch'); return; }
      if (lane && adm) {
        try { lane.dispatch(adm, digest); }
        catch (error) {
          const why = `HOLD before inference: ${(error as Error).message}`;
          latch('held', why); receipt('held', why, { requestSha256: digest, sendSeq: adm.ordinal }); notDispatched(why); sendLocal(res, 503, why); return;
        }
      }
      calls++;
      const sent = cfg.fetch(cfg.endpoint, {
        method: 'POST',
        headers: { authorization: `Bearer ${cfg.credential}`, 'content-type': 'application/json', accept: checked.stream ? 'text/event-stream' : 'application/json' },
        body: checked.bytes, signal, redirect: 'error',
      });
      const unknown = (): BrokerOutcome => (timedOut ? 'unknown-timeout' : clientGone ? 'unknown-cancelled' : 'unknown-transport');
      const sendSeq = adm ? { sendSeq: adm.ordinal } : {};
      /** After the dispatch every end is recorded with the authority; a failed record only
       * keeps it UNKNOWN there (nothing is retried). The lane's own signal: the request's may be over. */
      const recordEnd = async (out: Omit<LaneOutcome, 'phase'>): Promise<void> => {
        if (!lane || !adm) return;
        await lane.record(adm, { ...out, phase: 'terminal' }, deadline.signal).catch(() => undefined);
      };
      let upstream: UpstreamResponse;
      try { upstream = await abortable(sent, signal); } catch {
        // Sent or not, the provider may have run it: never replayed.
        const outcome = unknown();
        const why = `Cloudflare Workers AI call ${outcome.replace('unknown-', '')}: outcome UNKNOWN, no retry`;
        latch(outcome, why); receipt(outcome, why, { requestSha256: digest, upstream: true, ...sendSeq });
        await recordEnd({ outcome, upstream: true, status: null, code: null, responseSha256: null }); sendLocal(res, 502, why); return;
      }
      const meta = { status: upstream.status, requestSha256: digest, upstream: true, ...sendSeq };
      if (upstream.redirected || (upstream.url && upstream.url !== cfg.endpoint)) {
        const why = 'Cloudflare Workers AI answer came from another URL; no retry';
        latch('route-violation', why); receipt('route-violation', why, meta);
        await upstream.body?.cancel().catch(() => undefined);
        await recordEnd({ outcome: 'route-violation', upstream: true, status: upstream.status, code: null, responseSha256: null }); sendLocal(res, 502, why); return;
      }
      if (upstream.status !== 200) {
        const text = await abortable(readCappedText(upstream.body, ERROR_BODY_CAP), signal).catch(() => '');
        const code = providerErrorCode(text);
        const { outcome, reason } = classifyRefusal(upstream.status, code);
        latch(outcome, reason); receipt(outcome, reason, { ...meta, code });
        await recordEnd({ outcome, upstream: true, status: upstream.status, code, responseSha256: null });
        sendLocal(res, upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502, reason); return;
      }
      // B5: the whole answer, bounded and validated, before the client gets a byte.
      let answer: Uint8Array;
      let type: string;
      try {
        type = upstream.headers.get('content-type') ?? '';
        const streaming = /^text\/event-stream(?:\s*;.*)?$/i.test(type);
        const json = /^application\/json(?:\s*;.*)?$/i.test(type);
        if (streaming !== checked.stream || (!streaming && !json)) throw new Invalid('the answer is not the media type the request asked for');
        if (!upstream.body) throw new Invalid('the answer has no body');
        const watch = streaming ? new StreamValidator(cfg.model, cfg.maxResponseBytes) : null;
        const reader = upstream.body.getReader();
        const parts: Uint8Array[] = [];
        let total = 0;
        for (;;) {
          const { done, value } = await abortable(reader.read(), signal);
          if (done) break;
          total += value.byteLength;
          if (total > cfg.maxResponseBytes) { await reader.cancel().catch(() => undefined); throw new Invalid('the answer is larger than the bound'); }
          watch?.feed(value);
          parts.push(value);
        }
        answer = Buffer.concat(parts);
        if (watch) watch.end(); else validateCompletion(answer, cfg.model);
      } catch (error) {
        const outcome: BrokerOutcome = error instanceof Invalid
          ? (error.violation ? 'route-violation' : /without \[DONE\]|ended without|ends inside/.test(error.message) ? 'unknown-truncated' : 'unknown-invalid')
          : error instanceof StrictJsonError ? 'unknown-invalid' : unknown();
        const why = `Cloudflare Workers AI answer ${error instanceof Invalid && error.violation ? 'violated the route' : 'refused'} (${(error as Error).message.slice(0, 160)}): outcome UNKNOWN, no retry`;
        latch(outcome, why); receipt(outcome, why, meta);
        await recordEnd({ outcome, upstream: true, status: 200, code: null, responseSha256: null }); sendLocal(res, 502, why); return;
      }
      const answerSha = sha256(answer);
      // B8: validated is not persisted is not delivered. The client gets nothing the authority
      // has not durably acknowledged as validated.
      if (lane && adm) {
        try { await lane.record(adm, { outcome: 'validated', upstream: true, status: 200, code: null, responseSha256: answerSha, phase: 'validated' }, signal); }
        catch (error) {
          const why = `validated answer not durably recorded (${(error as Error).message.slice(0, 120)}): not delivered, outcome UNKNOWN, no retry`;
          latch('unknown-unpersisted', why); receipt('unknown-unpersisted', why, meta); sendLocal(res, 502, why); return;
        }
      }
      const delivered = await deliver(res, type, answer);
      if (!delivered) {
        const why = 'Cloudflare Workers AI answer was not handed to the client: outcome UNKNOWN, no retry';
        latch('unknown-undelivered', why); receipt('unknown-undelivered', why, meta);
        if (lane && adm) await lane.delivery(adm, false, answerSha, deadline.signal).catch(() => undefined);
        return;
      }
      if (lane && adm) {
        try { await lane.delivery(adm, true, answerSha, deadline.signal); }
        catch (error) {
          const why = `answer delivered but its completion is not durably recorded (${(error as Error).message.slice(0, 120)}): outcome UNKNOWN, no further send`;
          latch('unknown-unpersisted', why); receipt('unknown-unpersisted', why, meta); return;
        }
      }
      receipt('completed', 'valid answer delivered', meta);
    } finally {
      clearTimeout(timer);
      controllers.delete(admission);
      res.off('close', onGone);
      busy = false;
    }
  };

  const run = (req: IncomingMessage, res: ServerResponse): Promise<void> => handle(req, res).catch(() => {
    latch('unknown-transport', 'broker internal failure');
    receipt('unknown-transport', 'broker internal failure');
    try { sendLocal(res, 500, 'broker internal failure'); } catch { /* socket gone */ }
  });
  // B8: on the protected lane a request waits for the one before it to finish its records
  // (the client may send its next turn the moment it has the answer); close() waits too, so
  // the end of the launch never cuts a completion record short. Standalone: unchanged.
  let tail: Promise<void> = Promise.resolve();
  const server = createServer((req, res) => {
    if (!lane) { void run(req, res); return; }
    tail = tail.then(() => run(req, res));
  });
  server.headersTimeout = 10_000;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen({ host: '127.0.0.1', port: 0, exclusive: true }, () => { server.off('error', reject); resolve(); });
  });
  port = (server.address() as AddressInfo).port;
  let closed: Promise<void> | null = null;
  return {
    url: `http://127.0.0.1:${port}/v1`, port, capability,
    stopped: () => stop?.outcome ?? null,
    terminalReason: () => stop?.reason ?? null,
    explicitRefusal: () => stop?.outcome === 'quota-terminal' || stop?.outcome === 'paid-only-terminal',
    receipts: () => receipts.slice(),
    upstreamCalls: () => calls,
    latch: (reason: string) => latch('refused-stopped', reason),
    close: () => {
      ended = true;
      for (const c of controllers) c.abort();
      closed ??= tail.then(() => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections(); }));
      return closed;
    },
  };
}
