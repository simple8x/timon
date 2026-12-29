/**
 * B24: bounded host diagnostic projection for coordinators.
 * This is not a launch receipt, provider approval, or authorization.
 * Do not replace requireStrictHost/requireStrictProvider/requireStrictFence
 * with this report. It deliberately never probes providers or exports host
 * names, paths, credentials, kernel strings, or untrusted diagnostic reasons.
 */
import { inspectStrictHost } from './strict-host-preflight.js';
import { strictTimonEnabled } from './mcp-strict-mode.js';

export type EnvironmentCheck = 'PASS' | 'FAIL' | 'UNKNOWN';
export type EnvironmentProfile = 'native-strict' | 'lab' | 'development' | 'unsupported';
export type EnvironmentRole = {
  schema: 'aios.environment.role.v1';
  component: 'timon';
  status: EnvironmentCheck;
  profile: EnvironmentProfile;
  checks: {
    local_execution: EnvironmentCheck;
    native_host: EnvironmentCheck;
    strict_enabled: EnvironmentCheck;
    native_fence: EnvironmentCheck;
    unix_socket_denial: EnvironmentCheck;
    systemd: EnvironmentCheck;
  };
  authority: 'NONE';
};

const state = (value: unknown): EnvironmentCheck =>
  value === 'verified' ? 'PASS' : value === 'unavailable' ? 'FAIL' : 'UNKNOWN';

/** Only the native host report's fixed enum and numeric ABI fields may
 * influence evidence; all other fields are excluded from the wire format. */
export function projectEnvironmentRole(host: unknown, enabled: unknown, locality: 'local' | 'remote' | 'unknown'): EnvironmentRole {
  const checks: EnvironmentRole['checks'] = {
    local_execution: locality === 'local' ? 'PASS' : locality === 'remote' ? 'FAIL' : 'UNKNOWN',
    native_host: 'UNKNOWN',
    strict_enabled: enabled === true ? 'PASS' : enabled === false ? 'FAIL' : 'UNKNOWN',
    native_fence: 'UNKNOWN',
    unix_socket_denial: 'UNKNOWN',
    systemd: 'UNKNOWN',
  };
  const result = (status: EnvironmentCheck, profile: EnvironmentProfile): EnvironmentRole =>
    ({ schema: 'aios.environment.role.v1', component: 'timon', status, profile, checks, authority: 'NONE' });
  // A local host report cannot establish a remote backend's execution boundary.
  if (locality === 'remote') return result('FAIL', 'unsupported');
  if (locality !== 'local' || !host || typeof host !== 'object') return result('UNKNOWN', 'unsupported');
  const h = host as Record<string, unknown>;
  if (h.platform === 'win32') {
    checks.native_host = 'FAIL';
    checks.native_fence = 'FAIL';
    return result('FAIL', 'unsupported');
  }
  if (h.platform !== 'linux' && h.platform !== 'darwin') return result('UNKNOWN', 'unsupported');
  checks.native_host = 'PASS';
  checks.systemd = state(h.systemd); // supervisor only; not the filesystem boundary.
  checks.native_fence = state(h.fence);
  if (checks.native_fence === 'PASS') {
    // Guard against malformed/contradictory host evidence. The actual native
    // inspectStrictHost already rejects insufficient Landlock and namespace fallback.
    if (h.platform === 'linux' && (h.mechanism !== 'landlock' || typeof h.abi !== 'number' ||
        !Number.isSafeInteger(h.abi) || h.abi < 3)) checks.native_fence = 'UNKNOWN';
    if (h.platform === 'darwin' && (h.mechanism !== 'seatbelt' || typeof h.abi !== 'number' ||
        !Number.isSafeInteger(h.abi) || h.abi < 0)) checks.native_fence = 'UNKNOWN';
  }
  if (checks.strict_enabled === 'FAIL') return result('FAIL', 'development');
  if (checks.native_fence === 'FAIL') return result('FAIL', 'lab');
  if (checks.strict_enabled !== 'PASS' || checks.native_fence !== 'PASS') return result('UNKNOWN', 'lab');
  // Host preflight proves fence availability, not the actual mission policy's
  // Unix-socket denial. The latter is checked by requireStrictFence at spawn.
  // Keep that required common check UNKNOWN, hence the role is UNKNOWN.
  // systemd is optional and cannot fill this evidence gap.
  return result('UNKNOWN', 'native-strict');
}

export function environmentRoleReport(): EnvironmentRole {
  const enabled = strictTimonEnabled();
  try { return projectEnvironmentRole(inspectStrictHost(), enabled, 'local'); }
  catch { return projectEnvironmentRole(null, enabled, 'local'); }
}
