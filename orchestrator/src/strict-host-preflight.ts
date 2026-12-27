/** Fresh, local-only prerequisites for strict write-capable mission launches.
 * Doctor observations are evidence, not authorization; no PASS is persisted or
 * consulted by the gate. Provider authentication means local credential
 * presence only, not a network login, quota, permission or model capability. */
import { realpathSync, statSync } from 'node:fs';
import { release } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { getHost, type Host } from './host/index.js';
import { systemdPreflight } from './host/systemd.js';
import { config } from './config/load.js';
import { hostFenceStatus, MissionPreflightRefusedError, type MissionFenceOutcome } from './resources.js';
import { confinementGuaranteeProblem } from './account-confinement.js';
import { strictTimonEnabled } from './mcp-strict-mode.js';
import { activeProfiles, backendTrust, installedProfiles, isFileProfile, profileDeclarations, type ResolvedProfile } from './backends/registry.js';
import { isRemoteDialect } from './backends/types.js';
import { resolveCapabilities } from './backends/capabilities.js';
import { baseBackendId } from './backends/instance-id.js';
import { credentialAccountOf } from './backends/host-sign-in.js';
import { accountConfigDir } from './backends/accounts.js';
import { probeIdentifiedVersion } from './backends/binary-identity.js';
import { compareVersions } from './host/cli-version.js';
import { auditedLocalProbe, codexResponsesProbe, familyDialect, responsesBinaryProfile, type LocalProbePolicy } from './strict-provider-probes.js';
import { auditedEndpoint, type CodexProviderConfig, type StrictRouteFamily } from './strict-route.js';
import type { ProviderBinaryIdentity } from './backends/provider-declarations.js';

export type PreflightState = 'verified' | 'unavailable' | 'unknown';
export type HostPreflight = {
  platform: NodeJS.Platform; arch: string; kernel: string; adapterCapabilities: string[];
  systemd: PreflightState; fence: PreflightState; mechanism: string | null; abi: number | null;
  reason: string | null;
};
export type ProviderPreflight = {
  backend: string; checkedAt: string; scope: 'startup' | 'doctor' | 'launch';
  state: PreflightState; path: string | null; version: string | null; minimum: string | null;
  credentials: PreflightState; reason: string | null;
};
export type StrictPreflightReport = { enabled: boolean; host: HostPreflight; providers: ProviderPreflight[] };

type Stamp = { path: string; identity: string };
function fileStamp(path: string): Stamp | null {
  try {
    if (!isAbsolute(path)) return null;
    const real = realpathSync(path);
    const st = statSync(real, { bigint: true });
    return st.isFile() ? { path: real, identity: `${st.dev}:${st.ino}:${st.size}:${st.mtimeNs}:${st.ctimeNs}` } : null;
  } catch { return null; }
}
function sameStamp(a: Stamp | null, b: Stamp | null): boolean {
  return a !== null && b !== null && a.path === b.path && a.identity === b.identity;
}

/** The installed adapter owns platform/capabilities/fence detection; this
 * classifies its current evidence, rather than maintaining a second sandbox. */
export function inspectStrictHost(host: Host = getHost(), mode = config().host.isolation.filesystem): HostPreflight {
  let capabilities: string[] = [];
  try { capabilities = host.capabilities(); } catch { /* no capability evidence */ }
  const result: HostPreflight = { platform: host.platform, arch: process.arch, kernel: release(), adapterCapabilities: capabilities,
    systemd: systemdPreflight(host.platform), fence: 'unknown', mechanism: host.fence?.mechanism ?? null, abi: null, reason: null };
  if (mode === 'off') return { ...result, fence: 'unavailable', reason: 'filesystem fence is configured off' };
  try {
    const status = hostFenceStatus(host.fence);
    if (status.state !== 'ready' || !host.fence) return { ...result, fence: 'unavailable', reason: 'host fence is unavailable or not trusted' };
    const gap = confinementGuaranteeProblem(host.fence.mechanism, status.abi, status.fallback);
    return gap ? { ...result, fence: 'unavailable', abi: status.abi, reason: gap }
      : { ...result, fence: 'verified', abi: status.abi };
  } catch { return { ...result, reason: 'host fence probe failed' }; }
}

/** Only the existing plain, effectively read-only source exemption qualifies.
 * `plan` is a provider permission mode, not this stronger mission authority. */
export function strictWriteRequired(readOnlySource: unknown, enabled = strictTimonEnabled()): boolean {
  return enabled && readOnlySource !== true;
}

export function requireStrictHost(input: { readOnlySource: unknown; remote: boolean; unguarded: boolean }, inspect = inspectStrictHost, enabled = strictTimonEnabled()): void {
  if (!strictWriteRequired(input.readOnlySource, enabled)) return;
  if (input.remote) throw new MissionPreflightRefusedError('remote backend write capability has no local host proof');
  if (input.unguarded) throw new MissionPreflightRefusedError('unguarded permission mode cannot qualify');
  const host = inspect();
  if (host.fence !== 'verified') throw new MissionPreflightRefusedError(host.reason ?? 'host fence is not verified');
  // systemd is a resource supervisor, not the filesystem security boundary.
}

export function requireStrictFence(outcome: MissionFenceOutcome | null): void {
  if (outcome?.state !== 'fenced' || !outcome.policy.enabled || outcome.policy.unixSockets !== 'deny') {
    throw new MissionPreflightRefusedError('the actual launch must have an applied filesystem fence and deny Unix sockets');
  }
}

type ProfileEvidence = {
  expected: string; identity: ProviderBinaryIdentity; minimum: string | null;
  family?: StrictRouteFamily; qualified?: readonly string[] | null; provider?: CodexProviderConfig | null;
};
type ProviderInputs = { backend: string; program?: string; env: NodeJS.ProcessEnv; scope: ProviderPreflight['scope'] };
type ProviderDeps = {
  identify: (backend: string) => ProfileEvidence | null;
  stamp: (path: string) => Stamp | null;
  version: (path: string, identity: ProviderBinaryIdentity) => Promise<string | null>;
  credentials: (backend: string, env: NodeJS.ProcessEnv, scope: ProviderPreflight['scope']) => Promise<PreflightState>;
};

/** R1 (strict-route.ts): the family comes from release-vouched data. A product
 * profile is matched by its id AND dialect, and only without a provider table
 * of its own; a user's file profile qualifies only as a codex Responses profile
 * on an audited endpoint. Everything else is UNKNOWN. */
function strictProbeForProfile(id: string, entry: ResolvedProfile): LocalProbePolicy | null {
  const file = isFileProfile(entry.profile.id);
  const policy = file
    ? (auditedEndpoint(entry.profile.providerConfig) ? codexResponsesProbe() : null)
    : (entry.profile.providerConfig || entry.profile.custom ? null : auditedLocalProbe(baseBackendId(id)));
  return policy && familyDialect(policy.family) === entry.profile.dialect ? policy : null;
}

function minimumOf(policy: LocalProbePolicy, entry: ResolvedProfile): string | null | undefined {
  if (policy.family !== 'codex-responses') return entry.profile.minCliVersion ?? null;
  // A file profile picks no binary: it runs the product codex, under the product's floor.
  const productId = responsesBinaryProfile();
  const product = activeProfiles().find((row) => row.profile.id === productId && !isFileProfile(row.profile.id));
  return product ? product.profile.minCliVersion ?? null : undefined;
}

function identifyProvider(id: string): ProfileEvidence | null {
  const entry = activeProfiles().find((row) => row.profile.id === id);
  if (!entry || isRemoteDialect(entry.dialect) || backendTrust(id) === 'third-party'
      || !resolveCapabilities(entry.dialect, entry.profile).timonMcp) return null;
  const policy = strictProbeForProfile(id, entry);
  if (!policy) return null;
  const identity = profileDeclarations(id)?.binary?.identity ?? policy.identityFallback;
  const minimum = minimumOf(policy, entry);
  if (!identity || minimum === undefined) return null;
  return { expected: getHost().bin(entry.profile.cmd ?? entry.dialect.defaultCmd), identity, minimum,
    family: policy.family, qualified: policy.qualifiedVersions ?? null, provider: entry.profile.providerConfig ?? null };
}

/** The route family a backend id DECLARES, from its profile alone: no binary, sign-in or
 * capability is consulted, so a provider that is momentarily unavailable (the reason a
 * fallback fires) is still known for what it was asked to be (free-only-policy.ts). */
export function declaredRouteFamily(id: string): StrictRouteFamily | null {
  try {
    const base = baseBackendId(id);
    const profile = installedProfiles().find((row) => row.id === id || row.id === base);
    if (!profile) return null;
    const file = isFileProfile(profile.id);
    const policy = file
      ? (auditedEndpoint(profile.providerConfig) ? codexResponsesProbe() : null)
      : (profile.providerConfig || profile.custom ? null : auditedLocalProbe(base));
    return policy && familyDialect(policy.family) === profile.dialect ? policy.family : null;
  } catch { return null; }
}

/** What the launch binds its route to (strict-route.ts), or null when unqualified. */
export function strictRouteBinding(id: string): { family: StrictRouteFamily; provider: CodexProviderConfig | null } | null {
  try {
    const found = identifyProvider(id);
    return found?.family ? { family: found.family, provider: found.provider ?? null } : null;
  } catch { return null; }
}

/** The route's credential (strict-route.ts R2), present in the launch's own
 * environment. Only a launch has that environment; diagnostics get UNKNOWN. */
function routeCredentials(id: string, env: NodeJS.ProcessEnv, scope: ProviderPreflight['scope']): PreflightState {
  if (scope !== 'launch') return 'unknown';
  const bound = strictRouteBinding(id);
  if (bound?.family === 'opencode-anonymous-free') {
    const stray = Object.keys(env).some((key) => key.startsWith('OPENCODE_') && /KEY|TOKEN|PASSWORD|SECRET/.test(key) && env[key]);
    return env.OPENCODE_AUTH_CONTENT === '{}' && !stray && !!env.XDG_DATA_HOME ? 'verified' : 'unavailable';
  }
  if (bound?.family === 'codex-responses' && bound.provider) {
    return env[bound.provider.envKey] && !env.OPENAI_API_KEY && !env.CODEX_API_KEY ? 'verified' : 'unavailable';
  }
  return 'unknown';
}

/** These built-in checks have an audited local-only implementation. A provider
 * that opens a session to discover sign-in (e.g. ACP), or a custom profile,
 * receives UNKNOWN. Never run a provider's arbitrary auth hook as a preflight. */
async function localCredentials(id: string, env: NodeJS.ProcessEnv, scope: ProviderPreflight['scope']): Promise<PreflightState> {
  const entry = activeProfiles().find((row) => row.profile.id === id);
  const policy = entry ? strictProbeForProfile(id, entry) : null;
  if (!policy || backendTrust(id) === 'third-party') return 'unknown';
  if (policy.credentialSource === 'route') return routeCredentials(id, env, scope);
  const checker = profileDeclarations(id)?.authStatus;
  if (!checker) return 'unknown';
  const account = credentialAccountOf(id);
  const accountDir = account ? accountConfigDir(account) : null;
  const relevant: Record<string, string> = {};
  for (const key of [...policy.credentialKeys, policy.credentialDirEnv]) relevant[key] = env[key] ?? '';
  // A provider may prepare its actual credential directory for this launch.
  // A separate selected subscription account may not fall back to host keys.
  const launchDir = scope === 'launch' && policy.launchDirEnv ? env[policy.launchDirEnv] : undefined;
  const credentialDir = launchDir || accountDir;
  if (credentialDir) relevant[policy.credentialDirEnv] = credentialDir;
  if (accountDir) for (const key of policy.credentialKeys) relevant[key] = '';
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const check = Promise.resolve(checker(relevant));
    const status = await Promise.race([check, new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), 3_000); })]);
    if (!status) return 'unknown';
    if (accountDir && status.ok && (status.source !== 'file' || status.path !== join(credentialDir ?? accountDir, policy.accountCredentialFile))) return 'unknown';
    return status.ok ? 'verified' : 'unavailable';
  } catch { return 'unknown'; }
  finally { if (timer) clearTimeout(timer); }
}

export function requireStrictProviderDeclaration(id: string): void {
  try { if (identifyProvider(id)) return; } catch { /* fail closed */ }
  throw new MissionPreflightRefusedError('provider has no supported trusted local identity and credential probe');
}

function stableVersion(value: string): boolean {
  return /^\d+\.\d+\.\d+$/.test(value) && value.split('.').every((part) => Number.isSafeInteger(Number(part)));
}
function sameDeclaration(a: ProfileEvidence, b: ProfileEvidence): boolean {
  return a.minimum === b.minimum && a.identity.pattern === b.identity.pattern && a.family === b.family &&
    JSON.stringify(a.qualified ?? null) === JSON.stringify(b.qualified ?? null) &&
    JSON.stringify(a.provider ?? null) === JSON.stringify(b.provider ?? null) &&
    JSON.stringify(a.identity.args ?? ['--version']) === JSON.stringify(b.identity.args ?? ['--version']);
}

const deps: ProviderDeps = { identify: identifyProvider, stamp: fileStamp, version: probeIdentifiedVersion, credentials: localCredentials };
type Recorded = { evidence: ProviderPreflight; stamp: Stamp | null; host: string };
const observations = new Map<string, Recorded>();
let diagnosticRefresh: Promise<void> | null = null;
const hostKey = (host: HostPreflight) => JSON.stringify([host.platform, host.arch, host.kernel, host.fence, host.mechanism, host.abi, host.systemd]);

/** Each call does the bounded probes afresh. The exact file is compared before
 * and after probes; its identity is also checked again synchronously at spawn. */
export async function inspectStrictProvider(input: ProviderInputs, probe: ProviderDeps = deps): Promise<{ evidence: ProviderPreflight; stamp: Stamp | null }> {
  const result: ProviderPreflight = { backend: input.backend, scope: input.scope, checkedAt: new Date().toISOString(), state: 'unknown', path: null, version: null, minimum: null, credentials: 'unknown', reason: null };
  const refuse = (reason: string, state: PreflightState = 'unknown') => ({ evidence: { ...result, state, reason }, stamp: null });
  try {
    const profile = probe.identify(input.backend);
    if (!profile) return refuse('trusted local Timon-capable provider identity is not declared');
    result.minimum = profile.minimum;
    const expected = probe.stamp(profile.expected);
    const program = input.program ?? profile.expected;
    const stamp = probe.stamp(program);
    result.path = program;
    if (!sameStamp(stamp, expected)) return refuse('resolved provider binary is missing or differs from the launch program');
    const version = await probe.version(program, profile.identity);
    if (!version) return refuse('provider binary identity or version did not answer the bounded probe');
    if (!stableVersion(version) || (profile.minimum !== null && !stableVersion(profile.minimum))) return refuse('provider release or declared version floor is unqualified');
    result.version = version;
    if (profile.minimum && compareVersions(version, profile.minimum) < 0) return refuse('provider CLI version is below the declared minimum', 'unavailable');
    if (profile.qualified && !profile.qualified.includes(version)) return refuse('provider CLI release is not one the strict route was qualified on', 'unavailable');
    result.credentials = await probe.credentials(input.backend, input.env, input.scope);
    if (result.credentials !== 'verified') return refuse('local provider credential presence is not verified', result.credentials);
    const current = probe.identify(input.backend);
    if (!current || !sameDeclaration(current, profile) || !sameStamp(stamp, probe.stamp(program)) || !sameStamp(stamp, probe.stamp(current.expected))) {
      return refuse('provider path or file changed during preflight');
    }
    return { evidence: { ...result, state: 'verified' }, stamp };
  } catch { return refuse('provider preflight could not obtain local evidence'); }
}

export async function requireStrictProvider(backend: string, program: string, env: NodeJS.ProcessEnv): Promise<() => void> {
  const host = inspectStrictHost();
  if (host.fence !== 'verified') throw new MissionPreflightRefusedError(host.reason ?? 'host fence is not verified');
  const declared = identifyProvider(backend);
  const result = await inspectStrictProvider({ backend, program, env, scope: 'launch' });
  observations.set(backend, { ...result, host: hostKey(host) });
  if (host.fence !== 'verified' || result.evidence.state !== 'verified' || !result.stamp) {
    throw new MissionPreflightRefusedError(host.reason ?? result.evidence.reason ?? 'provider prerequisites are unverified');
  }
  // The actual launch's existing pin is checked as well; this witness is not
  // allowed to survive a replacement during the asynchronous checks.
  return () => {
    const current = identifyProvider(backend);
    if (!current || !declared || !sameDeclaration(current, declared) || !sameStamp(result.stamp, fileStamp(program)) || !sameStamp(result.stamp, fileStamp(current.expected))) {
      throw new MissionPreflightRefusedError('provider binary changed after preflight');
    }
    const fresh = inspectStrictHost();
    if (fresh.fence !== 'verified' || fresh.mechanism !== host.mechanism || fresh.abi !== host.abi ||
      fresh.platform !== host.platform || fresh.kernel !== host.kernel || fresh.arch !== host.arch) {
      throw new MissionPreflightRefusedError('host fence changed after preflight');
    }
  };
}

/** Free-only with strict off: no filesystem fence is required, but the binary must still be the
 * qualified one, on a qualified release, with no credential on its route (strict-route.ts). */
export async function requireFreeProvider(backend: string, program: string, env: NodeJS.ProcessEnv, probe: ProviderDeps = deps): Promise<() => void> {
  const result = await inspectStrictProvider({ backend, program, env, scope: 'launch' }, probe);
  if (result.evidence.state !== 'verified' || !result.stamp) {
    throw new MissionPreflightRefusedError(`free-only: ${result.evidence.reason ?? 'the provider binary is not qualified'}`);
  }
  return () => {
    if (!sameStamp(result.stamp, probe.stamp(program))) throw new MissionPreflightRefusedError('free-only: provider binary changed after preflight');
  };
}

/** Startup/registry/doctor diagnostics only, never consulted for a launch. */
export function refreshStrictPreflight(env: () => NodeJS.ProcessEnv, scope: 'startup' | 'doctor' = 'startup'): Promise<void> {
  if (!strictTimonEnabled()) return Promise.resolve();
  if (diagnosticRefresh) return diagnosticRefresh;
  const work = (async () => {
    await undefined;
    const host = inspectStrictHost();
    const ids = [...new Set(installedProfiles().map((entry) => entry.id))];
    // Keep startup finite even on a machine with many subscription accounts.
    const candidates = ids.filter((id) => id === baseBackendId(id));
    for (const backend of candidates) {
      const result = await inspectStrictProvider({ backend, env: env(), scope });
      observations.set(backend, { ...result, host: hostKey(host) });
    }
  })().catch(() => undefined).finally(() => { if (diagnosticRefresh === work) diagnosticRefresh = null; });
  diagnosticRefresh = work;
  return work;
}

/** Only the last observation is shown, and replacement invalidates its PASS.
 * Credential presence can change independently; a launch never uses the report. */
export function strictPreflightReport(): StrictPreflightReport {
  const host = inspectStrictHost();
  const providers = [...observations.values()].map(({ evidence, stamp, host: seen }) => {
    if (evidence.state !== 'verified') return evidence;
    try {
      const expected = identifyProvider(evidence.backend);
      if (seen === hostKey(host) && expected && expected.minimum === evidence.minimum && evidence.path && sameStamp(stamp, fileStamp(evidence.path)) && sameStamp(stamp, fileStamp(expected.expected))) return evidence;
    } catch { /* stale observation */ }
    return { ...evidence, state: 'unknown' as const, reason: 'host or provider changed since this observation' };
  });
  return { enabled: strictTimonEnabled(), host, providers };
}

export function formatStrictPreflight(report: StrictPreflightReport): string {
  const host = report.host;
  const lines = [`Strict host preflight: ${report.enabled ? 'enabled' : 'disabled (legacy launch policy)'}`,
    `  ${host.platform}/${host.arch}, kernel ${host.kernel}; systemd ${host.systemd}; fence ${host.fence}${host.mechanism ? ` (${host.mechanism}, ABI ${host.abi ?? '?'})` : ''}`];
  if (host.reason) lines.push(`  ${host.reason}`);
  for (const entry of report.providers) lines.push(`  ${entry.backend}: ${entry.state}; version ${entry.version ?? 'unknown'}${entry.minimum ? ` (minimum ${entry.minimum})` : ''}; local credentials ${entry.credentials}; ${entry.path ?? 'path unknown'} — ${entry.scope} ${entry.checkedAt}${entry.reason ? `; ${entry.reason}` : ''}`);
  if (!report.providers.length && report.enabled) lines.push('  Provider observations unavailable; a write-capable launch checks its provider before starting.');
  lines.push('  Observations only: every strict write-capable launch checks current prerequisites; credentials are not tested online.');
  return lines.join('\n');
}
