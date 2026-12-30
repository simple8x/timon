/** Security-reviewed local credential probes: NOT a provider's self-declared
 * assurance. Only a first-party, release-vouched provider can use an entry.
 * A new entry requires reviewing that its authStatus only reads local
 * credentials (never launches a model/session or contacts a provider),
 * verifying its identity query and account path, and adding fixtures.
 * No entry means UNKNOWN, never an optimistic fallback. */
import type { ProviderBinaryIdentity } from './backends/provider-declarations.js';
import { OPENCODE_ROUTE, type StrictRouteFamily } from './strict-route.js';

export type LocalProbePolicy = {
  readonly family: StrictRouteFamily;
  readonly identityFallback?: ProviderBinaryIdentity;
  /** Exact releases the route was verified on; absent = minimum version only. */
  readonly qualifiedVersions?: readonly string[];
  /** `route`: the credential is the route's (strict-route.ts), never a provider hook. */
  readonly credentialSource: 'local-files' | 'route';
  readonly credentialKeys: readonly string[];
  readonly credentialDirEnv: string;
  readonly launchDirEnv?: string;
  readonly accountCredentialFile: string;
};
const AUDITED_PROBES: ReadonlyMap<string, LocalProbePolicy> = new Map([
  ['codex', {
    family: 'codex-openai',
    credentialSource: 'local-files',
    credentialKeys: ['CODEX_API_KEY', 'OPENAI_API_KEY'],
    credentialDirEnv: 'CODEX_AUTH_DIR',
    launchDirEnv: 'CODEX_HOME',
    accountCredentialFile: 'auth.json',
  }],
  ['claude', {
    family: 'claude-anthropic',
    credentialSource: 'local-files',
    // Its official manifest does not yet declare an identity query.
    identityFallback: { pattern: '^\\d+\\.\\d+\\.\\d+ \\(Claude Code\\)$' },
    credentialKeys: ['CLAUDE_CODE_OAUTH_TOKEN', 'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN'],
    credentialDirEnv: 'CLAUDE_CONFIG_DIR',
    accountCredentialFile: '.credentials.json',
  }],
  // Anonymous free route only (strict-route.ts R2/R3): no stored credential is
  // ever read, its manifest declares no identity query, `opencode --version`
  // printed exactly `1.19.5` on the qualified release.
  ['opencode', {
    family: OPENCODE_ROUTE.family,
    identityFallback: { pattern: '^\\d+\\.\\d+\\.\\d+$' },
    qualifiedVersions: OPENCODE_ROUTE.qualifiedVersions,
    credentialSource: 'route',
    credentialKeys: [],
    credentialDirEnv: 'XDG_DATA_HOME',
    accountCredentialFile: 'auth.json',
  }],
]);

/** A user's own Responses profile on the codex dialect: the codex binary's
 * identity, its route-bound key only (strict-route.ts). Not a release entry:
 * reached only through `strictProbeForProfile` for a file profile. */
const CODEX_RESPONSES: LocalProbePolicy = {
  family: 'codex-responses',
  credentialSource: 'route',
  credentialKeys: [],
  credentialDirEnv: 'CODEX_HOME',
  accountCredentialFile: 'auth.json',
};

export function codexResponsesProbe(): LocalProbePolicy { return CODEX_RESPONSES; }

/** The dialect each family must run on: a profile on another dialect is not that family. */
const FAMILY_DIALECT: Readonly<Record<StrictRouteFamily, string>> = {
  'codex-openai': 'codex', 'claude-anthropic': 'claude', 'opencode-anonymous-free': 'opencode', 'codex-responses': 'codex',
  'cloudflare-workers-ai': 'opencode',
};
export function familyDialect(family: StrictRouteFamily): string { return FAMILY_DIALECT[family]; }

/** A Responses file profile picks no binary: it runs the product codex, under that profile's floor. */
export function responsesBinaryProfile(): string { return 'codex'; }

export function auditedLocalProbe(baseId: string): LocalProbePolicy | null {
  return AUDITED_PROBES.get(baseId) ?? null;
}
