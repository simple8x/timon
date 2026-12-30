/** TEST ONLY (B31 T06/T07): a real process running the actual broker with the actual lane over a
 * real unix socket, killed by SIGKILL at a chosen point. The fake fetch is the wire: it appends
 * one line per call to an independent file before anything else. No provider is contacted. */
import { appendFileSync } from 'node:fs';
import { openProtectedLane } from '../../src/cloudflare-bridge.js';
import { startCloudflareBroker } from '../../src/cloudflare-workers-ai-broker.js';

const cfg = JSON.parse(process.argv[2]!) as {
  profile: string; journalDir: string; wireFile: string; crash: 'before-wire' | 'after-wire' | 'none';
  agent: string; mission: string; fenceSha: string; model: string; bindingSha: string; vouched: string; timeoutMs: number;
};
const uid = process.getuid?.() ?? -1;
const lane = await openProtectedLane({
  profilePath: cfg.profile, trustedOwners: [0, uid], vouchedAuthorities: [cfg.vouched], journalDir: cfg.journalDir, uid, now: Date.now,
  launch: { agent: cfg.agent, mission: cfg.mission, fenceProfileSha256: cfg.fenceSha }, route: { model: cfg.model, bindingSha256: cfg.bindingSha },
  signal: AbortSignal.timeout(cfg.timeoutMs), sameUidAuthority: 'TEST-ONLY-fixture',
});
const broker = await startCloudflareBroker({
  endpoint: 'https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/v1/chat/completions',
  model: cfg.model, credential: 'TESTONLYfakeCredentialNeverReal_0123456789abcdef', requestTimeoutMs: cfg.timeoutMs,
  maxRequestBytes: 1 << 20, maxResponseBytes: 1 << 20, gate: async () => undefined, lane,
  // Runs in the synchronous step after the admission ACK, before the dispatch record and the wire.
  sendWitness: () => { if (cfg.crash === 'before-wire') process.kill(process.pid, 'SIGKILL'); return null; },
  fetch: async () => {
    appendFileSync(cfg.wireFile, 'call\n');
    if (cfg.crash === 'after-wire') process.kill(process.pid, 'SIGKILL');
    throw new Error('fixture wire never answers');
  },
});
process.stdout.write('ready\n');
const res = await fetch(`${broker.url}/chat/completions`, {
  method: 'POST', headers: { authorization: `Bearer ${broker.capability}`, 'content-type': 'application/json' },
  body: JSON.stringify({ model: cfg.model, messages: [{ role: 'user', content: 'x' }], stream: true }),
});
process.stdout.write(`status ${res.status}\n`);
await broker.close(); lane.close();
