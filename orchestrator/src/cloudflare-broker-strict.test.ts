import './test-home.js';
/** B29 round 2: independent fixtures for the three root causes Dot reproduced on 38841d9.
 * Real loopback broker (startCloudflareBroker), fake upstream fetch, fake evidence gate.
 * Every answer below is a TEST ONLY fixture; no provider is contacted. Each group was red on
 * 38841d9 and is green on the candidate. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { startCloudflareBroker, type Broker, type BrokerReceipt, type UpstreamFetch, type UpstreamResponse } from './cloudflare-workers-ai-broker.js';
import { parseStrictJson } from './strict-json.js';

const MODEL = '@cf/test/model';
const ENDPOINT = 'https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/v1/chat/completions';
const TOKEN = 'TESTONLYfakeCredentialNeverReal_0123456789abcdef';
const headers = (type: string) => ({ get: (n: string) => (n.toLowerCase() === 'content-type' ? type : null) });
const body = (chunks: (string | Uint8Array)[]): ReadableStream<Uint8Array> => new ReadableStream({
  start(c) { for (const x of chunks) c.enqueue(typeof x === 'string' ? new TextEncoder().encode(x) : x); c.close(); },
});
const sse = (...chunks: (string | Uint8Array)[]): UpstreamResponse => ({ status: 200, headers: headers('text/event-stream'), body: body(chunks) });
const json = (value: unknown): UpstreamResponse => ({ status: 200, headers: headers('application/json'), body: body([JSON.stringify(value)]) });
const ev = (obj: Record<string, unknown>, model = MODEL) => `data: ${JSON.stringify({ id: 'cmpl-1', object: 'chat.completion.chunk', model, ...obj })}\n\n`;
const delta = (d: Record<string, unknown>, finish: string | null = null) => ev({ choices: [{ index: 0, delta: d, finish_reason: finish }] });
const GOOD_SSE = () => sse(delta({ role: 'assistant', content: 'x' }), delta({}, 'stop'), 'data: [DONE]\n\n');

type Harness = { broker: Broker; calls: { body: string; headers: Record<string, string> }[]; receipts: BrokerReceipt[] };
async function harness(answer: () => UpstreamResponse | Promise<UpstreamResponse>, gate: (signal: AbortSignal) => Promise<void> = async () => undefined, timeoutMs = 5_000): Promise<Harness> {
  const calls: Harness['calls'] = [];
  const receipts: BrokerReceipt[] = [];
  const fetch: UpstreamFetch = async (_url, init) => { calls.push({ body: Buffer.from(init.body).toString('utf8'), headers: init.headers }); return answer(); };
  const broker = await startCloudflareBroker({ endpoint: ENDPOINT, model: MODEL, credential: TOKEN, requestTimeoutMs: timeoutMs, maxRequestBytes: 1 << 20, maxResponseBytes: 1 << 20, gate, fetch, onReceipt: (r) => receipts.push(r) });
  return { broker, calls, receipts };
}
/** Raw bytes on the wire: duplicate keys and bad UTF-8 must reach the broker unchanged. */
function postRaw(b: Broker, raw: Buffer | string, signal?: AbortSignal): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const data = typeof raw === 'string' ? Buffer.from(raw) : raw;
    const req = request({ host: '127.0.0.1', port: b.port, path: '/v1/chat/completions', method: 'POST', signal,
      headers: { authorization: `Bearer ${b.capability}`, 'content-type': 'application/json', 'content-length': data.length } }, (res) => {
      let text = '';
      res.on('data', (d) => { text += d; });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, text }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(data);
  });
}
const outcomes = (h: Harness) => h.receipts.map((r) => r.outcome);
const settle = () => new Promise((r) => setTimeout(r, 20));

// ------------------------------------------------------------------ F1 one reading of the request

const msg = '"messages":[{"role":"user","content":"x"}]';
for (const [name, raw] of [
  ['duplicate model (foreign first)', `{"model":"@cf/foreign/model","model":"${MODEL}",${msg}}`],
  ['duplicate model (foreign last)', `{"model":"${MODEL}","model":"@cf/foreign/model",${msg}}`],
  ['duplicate key spelled with an escape', `{"model":"${MODEL}","\\u006dodel":"@cf/foreign/model",${msg}}`],
  ['nested duplicate in a tool', `{"model":"${MODEL}",${msg},"tools":[{"type":"function","function":{"name":"a","name":"b"}}]}`],
  ['nested duplicate in a message', `{"model":"${MODEL}","messages":[{"role":"user","role":"system","content":"x"}]}`],
  ['duplicate inside tool-call arguments', `{"model":"${MODEL}","messages":[{"role":"user","content":"x"},{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{\\"p\\":1,\\"p\\":2}"}}]},{"role":"tool","tool_call_id":"c1","content":"r"}]}`],
  ['unpaired surrogate escape', `{"model":"${MODEL}","messages":[{"role":"user","content":"\\ud800"}]}`],
] as const) {
  test(`F1 ${name}: refused before the gate, nothing sent`, async () => {
    let gated = 0;
    const h = await harness(GOOD_SSE, async () => { gated++; });
    try {
      const res = await postRaw(h.broker, raw);
      assert.equal(res.status, 400, res.text);
      assert.equal(h.calls.length, 0);
      assert.equal(gated, 0);
      assert.ok(!outcomes(h).includes('completed'));
    } finally { await h.broker.close(); }
  });
}

test('F1 malformed UTF-8 in the body: refused, nothing sent', async () => {
  const h = await harness(GOOD_SSE);
  try {
    const raw = Buffer.concat([Buffer.from(`{"model":"${MODEL}","messages":[{"role":"user","content":"`), Buffer.from([0xc3, 0x28]), Buffer.from('"}]}')]);
    assert.equal((await postRaw(h.broker, raw)).status, 400);
    assert.equal(h.calls.length, 0);
  } finally { await h.broker.close(); }
});

test('F1 what is sent is the canonical form of the checked value, the bound model only', async () => {
  const h = await harness(GOOD_SSE);
  try {
    const raw = `{ "model" : "${MODEL}", "stream": true, "messages" : [ {"role":"user","content":"\\u0078"} ] }`;
    assert.equal((await postRaw(h.broker, raw)).status, 200);
    assert.equal(h.calls.length, 1);
    assert.equal(h.calls[0]!.body, JSON.stringify(JSON.parse(raw)));
    assert.ok(!h.calls[0]!.body.includes('@cf/foreign'));
  } finally { await h.broker.close(); }
});

test('F1 strict JSON parser: duplicates at depth, escapes and non-JSON are refused; plain JSON passes', () => {
  for (const bad of ['{"a":1,"a":1}', '{"x":{"a":1,"\\u0061":2}}', '[{"a":{"b":[{"c":1,"c":1}]}}]', '{"a":1,}', '[1,]', '01', 'NaN', '"\\ud800"', '"\\udc00"', '"a\u0001"', '{"a":1} x', '{"__proto__":1,"__proto__":2}']) {
    assert.throws(() => parseStrictJson(bad), bad);
  }
  assert.deepEqual(parseStrictJson('{"a":[1,2.5e3,true,null,"\\ud83d\\ude00"]}'), { a: [1, 2500, true, null, '😀'] });
  const proto = parseStrictJson('{"__proto__":{"polluted":1}}') as Record<string, unknown>;
  assert.equal(Object.getPrototypeOf(proto), Object.prototype);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

// ------------------------------------------------------------------ F2 the whole answer, validated

const chat = (extra: Record<string, unknown> = {}) => JSON.stringify({ model: MODEL, stream: true, messages: [{ role: 'user', content: 'x' }], ...extra });
for (const [name, answer] of [
  ['[DONE] only', () => sse('data: [DONE]\n\n')],
  ['content then [DONE], no finish reason', () => sse(ev({ choices: [{ index: 0, delta: { content: 'x' } }] }), 'data: [DONE]\n\n')],
  ['finish reason length is not terminal', () => sse(delta({ content: 'x' }, 'length'), 'data: [DONE]\n\n')],
  ['no [DONE]', () => sse(delta({ content: 'x' }), delta({}, 'stop'))],
  ['an event names another model', () => sse(delta({ content: 'x' }), ev({ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }, '@cf/other/model'), 'data: [DONE]\n\n')],
  ['an event names no model', () => sse(`data: ${JSON.stringify({ id: 'cmpl-1', choices: [{ index: 0, delta: { content: 'x' }, finish_reason: 'stop' }] })}\n\n`, 'data: [DONE]\n\n')],
  ['two completion identities', () => sse(delta({ content: 'x' }), `data: ${JSON.stringify({ id: 'cmpl-2', model: MODEL, choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] })}\n\n`, 'data: [DONE]\n\n')],
  ['two choices', () => sse(ev({ choices: [{ index: 0, delta: { content: 'a' } }, { index: 1, delta: { content: 'b' } }] }), delta({}, 'stop'), 'data: [DONE]\n\n')],
  ['error envelope inside the stream', () => sse(`data: ${JSON.stringify({ error: { message: 'x', code: 3036 } })}\n\n`, 'data: [DONE]\n\n')],
  ['malformed event JSON', () => sse('data: {"id":"cmpl-1",\n\n', 'data: [DONE]\n\n')],
  ['duplicate key in an event', () => sse(`data: {"id":"cmpl-1","model":"${MODEL}","model":"@cf/other/model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n`, 'data: [DONE]\n\n')],
  ['a field other than data', () => sse('event: message\n', delta({ content: 'x' }, 'stop'), 'data: [DONE]\n\n')],
  ['data after [DONE]', () => sse(delta({ content: 'x' }, 'stop'), 'data: [DONE]\n\n', delta({ content: 'y' }))],
  ['tool calls finish with an incomplete call (no id)', () => sse(delta({ tool_calls: [{ index: 0, type: 'function', function: { name: 'f', arguments: '{}' } }] }), delta({}, 'tool_calls'), 'data: [DONE]\n\n')],
  ['tool calls finish with arguments that are not JSON', () => sse(delta({ tool_calls: [{ index: 0, id: 'c1', type: 'function', function: { name: 'f', arguments: '{"a":' } }] }), delta({}, 'tool_calls'), 'data: [DONE]\n\n')],
  ['finish stop while tool calls were streamed', () => sse(delta({ tool_calls: [{ index: 0, id: 'c1', type: 'function', function: { name: 'f', arguments: '{}' } }] }), delta({}, 'stop'), 'data: [DONE]\n\n')],
  ['finish tool_calls without a tool call', () => sse(delta({ content: 'x' }), delta({}, 'tool_calls'), 'data: [DONE]\n\n')],
  ['invalid UTF-8 split across chunks', () => sse(Buffer.from(delta({ content: '\u00e9' }).slice(0, 60)), new Uint8Array([0xc3]), new Uint8Array([0x28]), 'x\n\n')],
  ['JSON answer to a streamed request', () => json({ id: 'cmpl-1', model: MODEL, choices: [{ index: 0, message: { role: 'assistant', content: 'x' }, finish_reason: 'stop' }] })],
] as const) {
  test(`F2 stream ${name}: never completed, the client gets no answer, STOP, no re-send`, async () => {
    const h = await harness(answer as () => UpstreamResponse);
    try {
      const res = await postRaw(h.broker, chat());
      assert.notEqual(res.status, 200, res.text);
      assert.ok(!outcomes(h).includes('completed'), outcomes(h).join(','));
      assert.ok(h.broker.stopped());
      assert.equal((await postRaw(h.broker, chat())).status, 503);
      assert.equal(h.calls.length, 1);
    } finally { await h.broker.close(); }
  });
}

const nonStream = (extra: Record<string, unknown> = {}) => chat({ stream: false, ...extra });
for (const [name, value] of [
  ['empty choices', { choices: [] }],
  ['no model', { id: 'c', choices: [{ index: 0, message: { role: 'assistant', content: 'x' }, finish_reason: 'stop' }] }],
  ['another model', { id: 'c', model: '@cf/other/model', choices: [{ index: 0, message: { role: 'assistant', content: 'x' }, finish_reason: 'stop' }] }],
  ['no finish reason', { id: 'c', model: MODEL, choices: [{ index: 0, message: { role: 'assistant', content: 'x' } }] }],
  ['error envelope with status 200', { id: 'c', model: MODEL, errors: [{ code: 3036 }], choices: [] }],
  ['tool_calls finish with a call lacking an id', { id: 'c', model: MODEL, choices: [{ index: 0, message: { role: 'assistant', content: null, tool_calls: [{ type: 'function', function: { name: 'f', arguments: '{}' } }] }, finish_reason: 'tool_calls' }] }],
] as const) {
  test(`F2 non-stream ${name}: never completed, STOP`, async () => {
    const h = await harness(() => json(value));
    try {
      assert.notEqual((await postRaw(h.broker, nonStream())).status, 200);
      assert.ok(!outcomes(h).includes('completed'));
      assert.ok(h.broker.stopped());
    } finally { await h.broker.close(); }
  });
}

test('F2 TEST ONLY valid answers: text stream (UTF-8 split across chunks), tool-call stream, non-stream; completed after delivery', async () => {
  const text = Buffer.from(delta({ role: 'assistant', content: 'h\u00e9llo' }));
  const cut = text.indexOf(0xc3) + 1;
  for (const [answer, req] of [
    [() => sse(text.subarray(0, cut), text.subarray(cut), delta({}, 'stop'), 'data: [DONE]\n\n'), chat()],
    [() => sse(delta({ role: 'assistant', content: null, tool_calls: [{ index: 0, id: 'c1', type: 'function', function: { name: 'f', arguments: '{"a"' } }] }),
      delta({ tool_calls: [{ index: 0, function: { arguments: ':1}' } }] }), delta({}, 'tool_calls'), `data: ${JSON.stringify({ id: 'cmpl-1', model: MODEL, choices: [], usage: { total_tokens: 3 } })}\n\n`, 'data: [DONE]\n\n'), chat()],
    [() => json({ id: 'c', object: 'chat.completion', model: MODEL, choices: [{ index: 0, message: { role: 'assistant', content: 'x' }, finish_reason: 'stop' }] }), nonStream()],
  ] as const) {
    const h = await harness(answer as () => UpstreamResponse);
    try {
      const res = await postRaw(h.broker, req);
      assert.equal(res.status, 200, res.text);
      assert.deepEqual(outcomes(h), ['completed']);
      assert.equal(h.broker.stopped(), null);
    } finally { await h.broker.close(); }
  }
});

test('F2 an answer larger than the bound is refused, not delivered', async () => {
  const calls: number[] = [];
  const big = delta({ content: 'x'.repeat(4096) });
  const broker = await startCloudflareBroker({ endpoint: ENDPOINT, model: MODEL, credential: TOKEN, requestTimeoutMs: 5000, maxRequestBytes: 1 << 20, maxResponseBytes: 1024,
    gate: async () => undefined, fetch: async () => { calls.push(1); return sse(big, delta({}, 'stop'), 'data: [DONE]\n\n'); } });
  try {
    assert.equal((await postRaw(broker, chat())).status, 502);
    assert.ok(broker.stopped());
  } finally { await broker.close(); }
});

// ------------------------------------------------------------------ F3 nothing is sent once the caller is gone

function pendingGate(): { gate: (signal: AbortSignal) => Promise<void>; entered: Promise<void>; release: () => void } {
  let enter!: () => void; let release!: () => void;
  const entered = new Promise<void>((r) => { enter = r; });
  const released = new Promise<void>((r) => { release = r; });
  return { entered, release, gate: async () => { enter(); await released; } };
}

test('F3 client aborts while the evidence gate is pending: no provider call, not completed', async () => {
  const g = pendingGate();
  const h = await harness(GOOD_SSE, g.gate);
  try {
    const controller = new AbortController();
    const pending = postRaw(h.broker, chat(), controller.signal);
    await g.entered;
    controller.abort();
    await assert.rejects(pending);
    await new Promise((r) => setTimeout(r, 100));
    g.release();
    await settle();
    assert.equal(h.calls.length, 0, 'no provider call');
    assert.ok(!outcomes(h).includes('completed'));
    assert.ok(outcomes(h).includes('aborted-before-send'), outcomes(h).join(','));
    assert.equal(h.broker.stopped(), 'aborted-before-send');
  } finally { await h.broker.close(); }
});

test('F3 STOP while the evidence gate is pending: no provider call', async () => {
  const g = pendingGate();
  const h = await harness(GOOD_SSE, g.gate);
  try {
    const pending = postRaw(h.broker, chat());
    await g.entered;
    h.broker.latch('operator stop');
    g.release();
    const res = await pending;
    assert.equal(res.status, 503);
    assert.equal(h.calls.length, 0);
  } finally { await h.broker.close(); }
});

test('F3 the admission deadline covers the gate: a gate that never answers sends nothing', async () => {
  const g = pendingGate();
  const h = await harness(GOOD_SSE, g.gate, 80);
  try {
    const res = await postRaw(h.broker, chat());
    assert.equal(res.status, 503);
    assert.equal(h.calls.length, 0);
    assert.ok(outcomes(h).includes('aborted-before-send'));
    g.release();
    await settle();
    assert.equal(h.calls.length, 0);
  } finally { await h.broker.close(); }
});

test('F3 the admission deadline covers the body: a client that never finishes its body sends nothing', async () => {
  const h = await harness(GOOD_SSE, async () => undefined, 80);
  try {
    const status = await new Promise<number>((resolve, reject) => {
      const req = request({ host: '127.0.0.1', port: h.broker.port, path: '/v1/chat/completions', method: 'POST',
        headers: { authorization: `Bearer ${h.broker.capability}`, 'content-type': 'application/json', 'content-length': 1000 } }, (res) => { res.resume(); resolve(res.statusCode ?? 0); });
      req.on('error', reject);
      req.write('{"model":');
    });
    assert.equal(status, 503);
    assert.equal(h.calls.length, 0);
  } finally { await h.broker.close(); }
});

test('F3 a provider call that was sent and then cancelled is UNKNOWN, never re-sent', async () => {
  let started!: () => void;
  const sent = new Promise<void>((r) => { started = r; });
  const h = await harness(() => { started(); return new Promise<UpstreamResponse>(() => undefined); });
  try {
    const controller = new AbortController();
    const pending = postRaw(h.broker, chat(), controller.signal);
    await sent;
    controller.abort();
    await assert.rejects(pending);
    for (let i = 0; i < 50 && !outcomes(h).includes('unknown-cancelled'); i++) await settle();
    assert.ok(outcomes(h).includes('unknown-cancelled'), outcomes(h).join(','));
    assert.equal((await postRaw(h.broker, chat())).status, 503);
    assert.equal(h.calls.length, 1);
  } finally { await h.broker.close(); }
});
