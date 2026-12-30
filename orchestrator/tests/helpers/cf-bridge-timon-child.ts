/** TEST ONLY (B31 R1 F3): the Timon daemon side as its own uid T (gid = authority group): the
 * actual lane over the actual unix socket transport (no fixture flag: separate uids), the actual
 * broker with a fake wire file. Prints READY {url,capability}; on "done" closes and prints RESULT. */
import { appendFileSync, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { openProtectedLane } from '../../src/cloudflare-bridge.js';
import { startCloudflareBroker } from '../../src/cloudflare-workers-ai-broker.js';

const cfg = JSON.parse(process.argv[2]!) as { profile: string; journalDir: string; wireFile: string; fenceSha: string; agent: string; mission: string; model: string; bindingSha: string; vouched: string; receiverKey: string; timeoutMs: number };
const uid = process.getuid!();
const lane = await openProtectedLane({
  profilePath: cfg.profile, trustedOwners: [0], vouchedAuthorities: [cfg.vouched], journalDir: cfg.journalDir, uid, now: Date.now,
  launch: { agent: cfg.agent, mission: cfg.mission, fenceProfileSha256: cfg.fenceSha }, route: { model: cfg.model, bindingSha256: cfg.bindingSha },
  signal: AbortSignal.timeout(cfg.timeoutMs),
});
let n = 0;
const broker = await startCloudflareBroker({
  endpoint: 'https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/v1/chat/completions', model: cfg.model,
  credential: 'TESTONLYfakeCredentialNeverReal_0123456789abcdef', requestTimeoutMs: cfg.timeoutMs, maxRequestBytes: 1 << 20, maxResponseBytes: 1 << 20,
  gate: async () => undefined, lane,
  fetch: async () => {
    appendFileSync(cfg.wireFile, `call ${++n}\n`);
    const ev = (o: object) => `data: ${JSON.stringify({ id: 'chatcmpl-test-only', object: 'chat.completion.chunk', model: cfg.model, ...o })}\n\n`;
    const text = ev({ choices: [{ index: 0, delta: { role: 'assistant', content: 'hi' }, finish_reason: null }] }) + ev({ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }) + 'data: [DONE]\n\n';
    return { status: 200, headers: { get: (h: string) => (h.toLowerCase() === 'content-type' ? 'text/event-stream' : null) }, body: new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(text)); c.close(); } }) };
  },
});
process.stdout.write(`READY ${JSON.stringify({ url: broker.url, capability: broker.capability })}\n`);
await new Promise<void>((resolve) => createInterface({ input: process.stdin }).once('line', () => resolve()));
await broker.close();
const states = lane.states();
lane.close();
let readKey = 'OPEN';
try { readFileSync(cfg.receiverKey); } catch (e) { readKey = (e as NodeJS.ErrnoException).code ?? String(e); }
process.stdout.write(`RESULT ${JSON.stringify({ states, readKey })}\n`);
