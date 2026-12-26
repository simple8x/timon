/** Security-reviewed local credential probes: NOT a provider's self-declared
 * assurance. Only a first-party, release-vouched provider can use an entry.
 * A new entry requires reviewing that its authStatus only reads local
 * credentials (never launches a model/session or contacts a provider),
 * verifying its identity query and account path, and adding fixtures.
 * No entry means UNKNOWN, never an optimistic fallback. */
import type { ProviderBinaryIdentity } from './backends/provider-declarations.js';

type LocalProbePolicy = {
  readonly identityFallback?: ProviderBinaryIdentity;
  readonly credentialKeys: readonly string[];
  readonly credentialDirEnv: string;
  readonly launchDirEnv?: string;
  readonly accountCredentialFile: string;
};
const AUDITED_PROBES: ReadonlyMap<string, LocalProbePolicy> = new Map([
  ['codex', {
    credentialKeys: ['CODEX_API_KEY', 'OPENAI_API_KEY'],
    credentialDirEnv: 'CODEX_AUTH_DIR',
    launchDirEnv: 'CODEX_HOME',
    accountCredentialFile: 'auth.json',
  }],
  ['claude', {
    // Its official manifest does not yet declare an identity query.
    identityFallback: { pattern: '^\\d+\\.\\d+\\.\\d+ \\(Claude Code\\)$' },
    credentialKeys: ['CLAUDE_CODE_OAUTH_TOKEN', 'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN'],
    credentialDirEnv: 'CLAUDE_CONFIG_DIR',
    accountCredentialFile: '.credentials.json',
  }],
]);

export function auditedLocalProbe(baseId: string): LocalProbePolicy | null {
  return AUDITED_PROBES.get(baseId) ?? null;
}
