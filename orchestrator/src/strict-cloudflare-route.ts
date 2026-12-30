/** Cloudflare Workers AI strict route: an EXPLICIT opt-in route for opencode, served by a
 * loopback broker of the daemon (cloudflare-workers-ai-broker.ts). It reuses none of the
 * anonymous OpenCode cost policy: its cost claim is its own and is checked per request.
 *
 * Invariants (all fail closed: refusal = BLOCKED/HOLD before inference, never a fallback):
 *  C1 Opt-in: the daemon environment names an operator binding file
 *     (`TIMON_CLOUDFLARE_WORKERS_AI_ROUTE`); no file = no route. The binding pins ONE account,
 *     ONE model, the credential file and the request timeout; exact keys, private file.
 *  C2 Model: only a release-vouched model (strict-cloudflare-constants.ts, EMPTY today) whose
 *     free-plan access and tool calling the owner verified; the launch must ask for exactly
 *     `timon-cloudflare-workers-ai/<bound model>`. No model is chosen by Timon.
 *  C3 Custody: the credential file is owned by the daemon user, mode 0600-or-stricter, one
 *     link, under directories nobody else can replace, OUTSIDE what the mission fence reads,
 *     and outside the mission folders. Its value never enters the mission environment,
 *     arguments, config or logs; the agent gets a per-launch loopback capability only.
 *  C4 Cost: fresh, authoritative, machine-readable, account-, token- and model-bound evidence
 *     that the provider enforces the FREE hard cap, read through a release-vouched source
 *     (EMPTY today), before the launch AND before every request. A declared price of 0, a local
 *     budget or a remaining-quota count is never evidence. None = HOLD before inference.
 *  C5 Egress fixed to the account's chat/completions URL; no other provider, model, account
 *     or endpoint; no retry, no rotation, STOP on any non-success (broker B1-B5).
 *  C6 Re-checked synchronously before spawn (witness): env, home, args, binding and
 *     credential file identity, broker state; and again before EVERY send (B31 sendWitness).
 *  C7 (B31) A PROTECTED AIOS mission (`RouteLaunch.aios`) runs only through the authenticated
 *     AIOS bridge (cloudflare-bridge.ts): no bridge configured, an unvouched authority, a wrong
 *     profile or any refusal = HOLD before the broker starts. Production configures none. */
import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { canonicalPath as canonical, readPrivate as readPrivateFile, sameFile, type PrivateRead } from './private-file.js';
import { fenceAccess, type FencePolicy } from './host/isolation.js';
import { MissionPreflightRefusedError } from './resources.js';
import { startCloudflareBroker, type Broker, type BrokerReceipt, type UpstreamFetch } from './cloudflare-workers-ai-broker.js';
import { BridgeRefusal, openProtectedLane, trustedFileSha256, type BridgeProfile, type BridgeTransport, type JournalIo, type ProtectedLane } from './cloudflare-bridge.js';
import { CLOUDFLARE_FREE_EVIDENCE_SOURCES, CLOUDFLARE_QUALIFIED_MODELS, CLOUDFLARE_ROUTE, type CloudflareModelQualification } from './strict-cloudflare-constants.js';
import {
  OPENCODE_FIXED_FLAGS, STRICT_ROUTE_POLICY_REVISION, opencodeArgsProblems, opencodeHomeProblems, opencodeHostProblems,
  prepareOpencodeHome, requireRetainingRouteAllowed, type RouteEvidence, type RouteGrant, type RouteLaunch,
} from './strict-route.js';
import type { RouteFailureProbe } from './backends/types.js';

export { CLOUDFLARE_ROUTE, CLOUDFLARE_QUALIFIED_MODELS, CLOUDFLARE_FREE_EVIDENCE_SOURCES };

function refuse(reason: string): never { throw new MissionPreflightRefusedError(`cloudflare-workers-ai route: ${reason}`); }
function hold(reason: string): never { throw new MissionPreflightRefusedError(`cloudflare-workers-ai route HOLD before inference: ${reason}`); }

const ACCOUNT_ID = /^[0-9a-f]{32}$/;
const CF_MODEL = /^@(?:cf|hf)\/[a-z0-9][a-z0-9._-]{0,63}\/[a-z0-9][a-z0-9._-]{0,127}$/;
/** Shape only (Cloudflare API tokens are opaque url-safe strings). */
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{32,256}$/;
const BINDING_KEYS = ['version', 'account_id', 'model', 'credential_file', 'request_timeout_ms'];

export type CloudflareBinding = { accountId: string; model: string; credentialFile: string; requestTimeoutMs: number; digest: string };

export function cloudflareEndpoint(accountId: string): string {
  if (!ACCOUNT_ID.test(accountId)) refuse('account id is not 32 lowercase hex characters');
  return CLOUDFLARE_ROUTE.endpointTemplate.replace('{account_id}', accountId);
}

export function cloudflareOpencodeModel(model: string): string { return `${CLOUDFLARE_ROUTE.modelNamespace}/${model}`; }

// ------------------------------------------------------------ private files (private-file.ts)

function readPrivate(path: unknown, what: string, opts: { uid: number; owners: readonly number[]; maxBytes: number; noGroupOther: boolean }): PrivateRead {
  return readPrivateFile(path, what, opts, refuse);
}

/** C1: the operator binding, exact. */
export function parseCloudflareBinding(text: string, models: readonly CloudflareModelQualification[]): CloudflareBinding {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { refuse('binding file is not JSON'); }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) refuse('binding file is not an object');
  const v = raw as Record<string, unknown>;
  const keys = Object.keys(v);
  if (keys.length !== BINDING_KEYS.length || BINDING_KEYS.some((k) => !Object.hasOwn(v, k))) refuse(`binding file must hold exactly ${BINDING_KEYS.join(', ')}`);
  if (v.version !== CLOUDFLARE_ROUTE.bindingVersion) refuse('binding file version is not supported');
  if (typeof v.account_id !== 'string' || !ACCOUNT_ID.test(v.account_id)) refuse('binding account_id is not 32 lowercase hex characters');
  if (typeof v.model !== 'string' || !CF_MODEL.test(v.model)) refuse('binding model is not one concrete @cf/@hf model id');
  if (!canonical(v.credential_file)) refuse('binding credential_file is not canonical and absolute');
  // Owner-bound value; Timon has no default (PROPOSED/UNKNOWN until the owner writes one).
  if (typeof v.request_timeout_ms !== 'number' || !Number.isSafeInteger(v.request_timeout_ms) || v.request_timeout_ms <= 0) refuse('binding request_timeout_ms is not a positive integer');
  const qualified = models.filter((m) => m.model === v.model && m.restToolCalls === 'verified');
  if (qualified.length !== 1) refuse('binding model is not a release-vouched free-plan model with verified REST tool calling');
  return { accountId: v.account_id, model: v.model, credentialFile: v.credential_file, requestTimeoutMs: v.request_timeout_ms, digest: createHash('sha256').update(text).digest('hex') };
}

/** C3: the credential, read by the daemon, unreachable by the mission. */
export function custodyProblems(credentialFile: string, fence: FencePolicy | null | undefined, roots: readonly (string | null | undefined)[]): string[] {
  const problems: string[] = [];
  if (!fence || !fence.enabled) problems.push('no enabled mission fence keeps the credential file out of the agent\'s reach');
  else if (fenceAccess(fence, credentialFile).read) problems.push('the mission fence lets the agent read the credential file');
  for (const root of roots) {
    if (!root || !isAbsolute(root)) continue;
    let real: string;
    try { real = realpathSync(root); } catch { continue; }
    const rel = relative(real, credentialFile);
    if (rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))) problems.push('the credential file lies inside a mission folder');
  }
  return problems;
}

export function credentialEnvProblems(env: NodeJS.ProcessEnv, credential: string): string[] {
  const problems: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (/^(?:CLOUDFLARE|CF)_/i.test(key)) problems.push(`${key} is a Cloudflare variable in the mission environment`);
    if (typeof value === 'string' && credential && value.includes(credential)) problems.push(`${key} carries the route credential`);
  }
  return problems;
}

// ------------------------------------------------------------ evidence (C4)

export type FreeEvidenceQuery = { accountId: string; tokenId: string; model: string };
/** A source of free hard-cap evidence. Only an id listed as release-vouched is ever asked. */
export type FreeEvidenceSource = { id: string; read(query: FreeEvidenceQuery, signal: AbortSignal): Promise<unknown> };
const EVIDENCE_KEYS = ['version', 'source', 'authoritative', 'account_id', 'token_id', 'model', 'plan', 'provider_hard_cap', 'paid_models_accessible', 'observed_at'];

export function tokenId(accountId: string, credential: string): string {
  return createHash('sha256').update(`cloudflare-workers-ai\0${accountId}\0${credential}`).digest('hex').slice(0, 16);
}

/** The evidence object must be produced in this very check (fresh), by this source, for this
 * account, token and model, and say the provider enforces the free cap with paid access off. */
export function evidenceProblem(raw: unknown, sourceId: string, q: FreeEvidenceQuery, startedAt: number, endedAt: number): string | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return 'evidence is not an object';
  const v = raw as Record<string, unknown>;
  if (Object.keys(v).length !== EVIDENCE_KEYS.length || EVIDENCE_KEYS.some((k) => !Object.hasOwn(v, k))) return 'evidence fields are not exactly the expected ones';
  if (v.version !== 'cloudflare-free-evidence.v1') return 'evidence version is unknown';
  if (v.source !== sourceId) return 'evidence names another source';
  if (v.authoritative !== true) return 'evidence is not authoritative';
  if (v.account_id !== q.accountId) return 'evidence is for another account';
  if (v.token_id !== q.tokenId) return 'evidence is for another token';
  if (v.model !== q.model) return 'evidence is for another model';
  if (v.plan !== 'workers-free') return 'evidence does not show the Workers Free plan';
  if (v.provider_hard_cap !== true) return 'evidence does not show a provider-enforced hard cap';
  if (v.paid_models_accessible !== false) return 'evidence does not show paid usage disabled';
  if (typeof v.observed_at !== 'number' || !Number.isFinite(v.observed_at) || v.observed_at < startedAt || v.observed_at > endedAt) return 'evidence is not fresh (not observed during this check)';
  return null;
}

export function freeEvidenceGate(source: FreeEvidenceSource | null, vouched: readonly string[], q: FreeEvidenceQuery, now: () => number): (signal: AbortSignal) => Promise<void> {
  return async (signal) => {
    if (!source) hold('no authoritative machine-readable account-bound free hard-cap evidence source is qualified');
    if (!vouched.includes(source.id)) hold(`evidence source ${source.id} is not release-vouched`);
    const startedAt = now();
    let raw: unknown;
    try { raw = await source.read({ ...q }, signal); } catch { hold('free hard-cap evidence could not be read'); }
    if (signal.aborted) hold('free hard-cap evidence was read after the deadline');
    const problem = evidenceProblem(raw, source.id, q, startedAt, now());
    if (problem) hold(problem);
  };
}

// ------------------------------------------------------------ opencode side

export function cloudflareOpencodeConfig(model: string, brokerUrl: string, capability: string): string {
  const id = CLOUDFLARE_ROUTE.modelNamespace;
  const bound = cloudflareOpencodeModel(model);
  return JSON.stringify({
    model: bound, small_model: bound, enabled_providers: [id], share: 'disabled', autoupdate: false, mcp: {},
    provider: { [id]: { npm: CLOUDFLARE_ROUTE.opencodeProviderNpm, name: 'Timon Cloudflare Workers AI broker',
      options: { baseURL: brokerUrl, apiKey: capability }, models: { [model]: { name: model, tool_call: true } } } },
  });
}

function expectedEnv(model: string, home: string, broker: { url: string; capability: string }): Record<string, string> {
  return {
    ...OPENCODE_FIXED_FLAGS,
    OPENCODE_CONFIG_CONTENT: cloudflareOpencodeConfig(model, broker.url, broker.capability),
    XDG_CONFIG_HOME: join(home, 'config'), XDG_DATA_HOME: join(home, 'data'), XDG_CACHE_HOME: join(home, 'cache'), XDG_STATE_HOME: join(home, 'state'),
  };
}

export function applyCloudflareOpencodeRoute(env: NodeJS.ProcessEnv, model: string, home: string, broker: { url: string; capability: string }): void {
  for (const key of Object.keys(env)) if (key.startsWith('OPENCODE_')) delete env[key];
  Object.assign(env, expectedEnv(model, home, broker));
}

export function cloudflareEnvProblems(env: NodeJS.ProcessEnv, model: string, home: string, broker: { url: string; capability: string }): string[] {
  const expected = expectedEnv(model, home, broker);
  const problems: string[] = [];
  for (const [key, value] of Object.entries(expected)) if (env[key] !== value) problems.push(`${key} is not the bound value`);
  for (const key of Object.keys(env)) if (key.startsWith('OPENCODE_') && !(key in expected)) problems.push(`${key} is not allowed on the cloudflare-workers-ai route`);
  return problems;
}

// ------------------------------------------------------------ launch

export type CloudflareRouteDeps = {
  bindingPath: () => string | undefined;
  models: readonly CloudflareModelQualification[];
  evidence: FreeEvidenceSource | null;
  vouchedEvidenceSources: readonly string[];
  fetch: UpstreamFetch;
  uid: () => number;
  now: () => number;
  home: () => string;
  platform: NodeJS.Platform;
  retainingRoots: () => string;
  maxRequestBytes: number;
  maxResponseBytes: number;
  onReceipt?: (receipt: BrokerReceipt) => void;
  /** B31: the authenticated AIOS bridge of a protected mission. Absent/null = protected HOLD. */
  bridge?: CloudflareBridgeDeps | null;
};

export type CloudflareBridgeDeps = {
  /** The operator's private bridge profile (cloudflare-bridge.ts `timon.cf-bridge-profile.v1`). */
  profilePath: () => string | undefined;
  /** Owners a profile (and the AIOS fence profile it binds) may have. */
  trustedOwners: readonly number[];
  /** Release-vouched authority keys; production list is EMPTY. */
  vouchedAuthorities: readonly string[];
  /** Daemon-private (0700) directory of the per-operation journals. */
  journalDir: string;
  transport?: (profile: BridgeProfile) => BridgeTransport;
  journalIo?: JournalIo;
  /** TEST-ONLY: a fixture authority on the daemon's own uid. Production deps never set it. */
  sameUidAuthority?: 'TEST-ONLY-fixture';
};

const defaultUpstreamFetch: UpstreamFetch = async (url, init) => {
  const res = await fetch(url, { method: init.method, headers: init.headers, body: init.body as unknown as BodyInit, signal: init.signal, redirect: init.redirect });
  return { status: res.status, headers: res.headers, body: res.body as ReadableStream<Uint8Array> | null, redirected: res.redirected, url: res.url };
};

/** Production dependencies: no evidence source exists, so every launch is HOLD (C4). */
export function productionCloudflareDeps(base: { home: () => string; platform: NodeJS.Platform; retainingRoots: () => string }): CloudflareRouteDeps {
  return {
    bindingPath: () => process.env[CLOUDFLARE_ROUTE.bindingEnv],
    models: CLOUDFLARE_QUALIFIED_MODELS, evidence: null, vouchedEvidenceSources: CLOUDFLARE_FREE_EVIDENCE_SOURCES,
    fetch: defaultUpstreamFetch, uid: () => process.getuid?.() ?? -1, now: Date.now,
    home: base.home, platform: base.platform, retainingRoots: base.retainingRoots,
    // PROPOSED: reuses the route metadata bound of strict-route.ts (16 MiB), not an owner value.
    maxRequestBytes: 16 * 1024 * 1024,
    // PROPOSED: same bound for a whole answer (hence any SSE line, event or tool arguments).
    maxResponseBytes: 16 * 1024 * 1024,
    // B31: no authenticated AIOS bridge is configured in production: a protected AIOS mission is HOLD.
    bridge: null,
    onReceipt: (r) => process.stderr.write(`[strict-route:cloudflare] receipt seq=${r.seq} outcome=${r.outcome} status=${r.status ?? '-'} code=${r.code ?? '-'} upstream=${r.upstream} request=${r.requestSha256?.slice(0, 16) ?? '-'}\n`),
  };
}

function fail(problems: string[]): void { if (problems.length) refuse(problems[0]!); }

type Prepared = { bindingPath: string; bindingRead: PrivateRead; binding: CloudflareBinding; credRead: PrivateRead; credential: string; gate: (signal: AbortSignal) => Promise<void> };

/** C1-C4 without a launch: binding, model, credential custody on disk, evidence. No network
 * but the evidence source, no model call. `launch` adds the launch's own checks. */
async function prepareCloudflareRoute(deps: CloudflareRouteDeps, launch: RouteLaunch | null): Promise<Prepared> {
  const bindingPath = deps.bindingPath();
  if (!bindingPath) refuse(`not opted in (${CLOUDFLARE_ROUTE.bindingEnv} names no binding file)`);
  if (!(CLOUDFLARE_ROUTE.platforms as readonly string[]).includes(deps.platform)) refuse(`platform ${deps.platform} is not qualified`);
  const uid = deps.uid();
  if (uid < 0) refuse('the daemon user cannot be read');
  const bindingRead = readPrivate(bindingPath, 'binding file', { uid, owners: [0, uid], maxBytes: 4096, noGroupOther: false });
  const binding = parseCloudflareBinding(bindingRead.text, deps.models);
  if (launch) {
    if (launch.model !== cloudflareOpencodeModel(binding.model)) refuse('the launch does not ask for exactly the bound model');
    // C7: a protected AIOS mission never runs on the standalone broker.
    if (launch.aios && !deps.bridge) hold('a protected AIOS mission needs the authenticated AIOS bridge (B31); none is configured');
    if (launch.aios && !launch.aios.fenceProfilePath) hold('a protected AIOS mission names no AIOS fence profile');
    fail(opencodeHostProblems(deps.home(), deps.platform));
    requireRetainingRouteAllowed(launch.cwd, deps.retainingRoots());
    fail(opencodeArgsProblems(launch.args));
    fail(custodyProblems(binding.credentialFile, launch.fencePolicy, [launch.cwd, launch.missionDir]));
  }
  const credRead = readPrivate(binding.credentialFile, 'credential file', { uid, owners: [uid], maxBytes: 1024, noGroupOther: true });
  const credential = credRead.text.endsWith('\n') ? credRead.text.slice(0, -1) : credRead.text;
  if (!TOKEN_SHAPE.test(credential)) refuse('credential file does not hold one token');
  if (launch) fail(credentialEnvProblems(launch.env, credential));
  const query: FreeEvidenceQuery = { accountId: binding.accountId, tokenId: tokenId(binding.accountId, credential), model: binding.model };
  const gate = freeEvidenceGate(deps.evidence, deps.vouchedEvidenceSources, query, deps.now);
  // C4: HOLD here starts nothing (no broker, no home, no process); bounded by the owner's deadline.
  await gate(AbortSignal.timeout(binding.requestTimeoutMs));
  return { bindingPath, bindingRead, binding, credRead, credential, gate };
}

export type CloudflareQualification = {
  route: typeof CLOUDFLARE_ROUTE.family; verdict: 'QUALIFIED' | 'HOLD' | 'REFUSED'; reason: string | null;
  model: string | null; accountSha: string | null; bindingSha256: string | null; endpointHost: 'api.cloudflare.com';
  qualifiedModels: string[]; vouchedEvidenceSources: string[]; providerCalls: 0; launchChecks: 'not-run (fence, env, home, args are checked at launch)';
};

/** The qualification entrypoint (CLI): what a launch would decide before any inference. Never
 * prints the credential; calls no model. QUALIFIED still leaves the launch's own checks. */
export async function qualifyCloudflareRoute(deps: CloudflareRouteDeps): Promise<CloudflareQualification> {
  const base = { route: CLOUDFLARE_ROUTE.family, endpointHost: 'api.cloudflare.com' as const, providerCalls: 0 as const,
    qualifiedModels: deps.models.map((m) => m.model), vouchedEvidenceSources: [...deps.vouchedEvidenceSources],
    launchChecks: 'not-run (fence, env, home, args are checked at launch)' as const };
  try {
    const p = await prepareCloudflareRoute(deps, null);
    return { ...base, verdict: 'QUALIFIED', reason: null, model: p.binding.model, accountSha: createHash('sha256').update(p.binding.accountId).digest('hex').slice(0, 16), bindingSha256: p.binding.digest };
  } catch (error) {
    if (!(error instanceof MissionPreflightRefusedError)) throw error;
    const message = error.message;
    return { ...base, verdict: message.includes(' HOLD ') ? 'HOLD' : 'REFUSED', reason: message, model: null, accountSha: null, bindingSha256: null };
  }
}

export async function requireCloudflareRoute(input: RouteLaunch, deps: CloudflareRouteDeps): Promise<RouteGrant> {
  const { bindingPath, bindingRead, binding, credRead, credential, gate } = await prepareCloudflareRoute(deps, input);
  const endpoint = cloudflareEndpoint(binding.accountId);
  // C7: the lane (session with the AIOS authority) exists before the broker, or nothing starts.
  let lane: ProtectedLane | undefined;
  if (input.aios) {
    const bridge = deps.bridge!;
    const uid = deps.uid();
    try {
      const profilePath = bridge.profilePath();
      if (!profilePath) hold('no AIOS bridge profile is named');
      const fenceProfileSha256 = trustedFileSha256(input.aios.fenceProfilePath!, bridge.trustedOwners, uid, 8192);
      lane = await openProtectedLane({
        profilePath, trustedOwners: bridge.trustedOwners, vouchedAuthorities: bridge.vouchedAuthorities, journalDir: bridge.journalDir,
        uid, now: deps.now, launch: { agent: input.aios.agent, mission: input.aios.mission, fenceProfileSha256 },
        route: { model: binding.model, bindingSha256: binding.digest }, signal: AbortSignal.timeout(binding.requestTimeoutMs),
        ...(bridge.transport ? { transport: bridge.transport } : {}), ...(bridge.journalIo ? { journalIo: bridge.journalIo } : {}),
        ...(bridge.sameUidAuthority ? { sameUidAuthority: bridge.sameUidAuthority } : {}),
      });
    } catch (error) {
      if (error instanceof BridgeRefusal) hold(error.message);
      throw error;
    }
  }
  const sendWitness = (): string | null => {
    if (!sameFile(bindingPath, bindingRead.id)) return 'binding file changed after the preflight';
    if (!sameFile(binding.credentialFile, credRead.id)) return 'credential file changed after the preflight';
    return lane?.problem() ?? null;
  };
  let broker: Broker;
  try {
    broker = await startCloudflareBroker({
      endpoint, model: binding.model, credential, requestTimeoutMs: binding.requestTimeoutMs, maxRequestBytes: deps.maxRequestBytes, maxResponseBytes: deps.maxResponseBytes,
      gate, fetch: deps.fetch, ...(deps.onReceipt ? { onReceipt: deps.onReceipt } : {}), ...(lane ? { lane, sendWitness } : {}),
    });
  } catch (error) { lane?.close(); throw error; }
  try {
    const home = prepareOpencodeHome(input.missionDir);
    applyCloudflareOpencodeRoute(input.env, binding.model, home, broker);
    fail(cloudflareEnvProblems(input.env, binding.model, home, broker));
    fail(credentialEnvProblems(input.env, credential));
    fail(opencodeHomeProblems(home));
    const evidence: RouteEvidence = {
      family: CLOUDFLARE_ROUTE.family, provider: 'cloudflare-workers-ai', endpoint, model: binding.model,
      credential: 'broker-custody', cost: 'provider-free-hard-cap', toolCalling: 'verified', dataUse: CLOUDFLARE_ROUTE.dataUse, policy: STRICT_ROUTE_POLICY_REVISION,
    };
    const probe = (() => (broker.explicitRefusal() ? broker.terminalReason() : null)) as RouteFailureProbe;
    probe.observedFailure = () => broker.explicitRefusal();
    const witness = () => {
      const problems = [
        ...(broker.stopped() ? [`broker stopped: ${broker.terminalReason()}`] : []),
        ...opencodeHostProblems(deps.home(), deps.platform),
        ...opencodeArgsProblems(input.args),
        ...cloudflareEnvProblems(input.env, binding.model, home, broker),
        ...credentialEnvProblems(input.env, credential),
        ...opencodeHomeProblems(home),
        ...custodyProblems(binding.credentialFile, input.fencePolicy, [input.cwd, input.missionDir]),
        ...(sameFile(bindingPath, bindingRead.id) ? [] : ['binding file changed after the preflight']),
        ...(sameFile(binding.credentialFile, credRead.id) ? [] : ['credential file changed after the preflight']),
        ...(lane?.problem() ? [`AIOS bridge ${lane.problem()}`] : []),
      ];
      if (problems.length) { broker.latch(problems[0]!); refuse(problems[0]!); }
    };
    return {
      evidence, witness, observeFailure: probe,
      afterExit: async () => { const reason = broker.terminalReason(); try { await broker.close(); } finally { lane?.close(); } return reason; },
    };
  } catch (error) { try { await broker.close(); } finally { lane?.close(); } throw error; }
}
