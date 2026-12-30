/** Strict route qualification: WHICH provider, endpoint, model and credential a
 * strict write-capable launch actually uses, checked by Timon on the launch's
 * own artefacts (environment, arguments, the per-mission config file) instead
 * of what a provider or its CLI says about itself.
 *
 * Invariants (all fail closed, refusal = BLOCKED, never a fallback):
 *  R1 A route family is resolved from release-vouched data only; a family with
 *     no entry here is UNKNOWN.
 *  R2 The route the process receives is the bound one: no extra provider,
 *     endpoint, config source or credential can reach the process.
 *  R3 A route claimed free has evidence for it that Timon checks itself:
 *     - opencode: no billable credential can reach the process (anonymous);
 *     - Responses endpoint: the endpoint's own price list says 0 for the exact
 *       model, the model takes tools, and the key cannot spend (criteria below
 *       are PROPOSED until the owner confirms them on the real endpoint).
 *  R4 A route whose provider may keep prompts only runs on projects the
 *     operator listed for it (`TIMON_STRICT_RETAINING_ROUTE_ROOTS`); none by default.
 *  R5 The bound route is checked again synchronously right before spawn.
 *  R6 Free-only (free-only-policy.ts) is decided from the task before routing and
 *     enforced here and at every other inference entry: a free-only launch takes
 *     only a route proven free before any request (opencode anonymous). No such
 *     route = BLOCKED, never a paid, unclaimed or launch-only-proven route.
 *
 * Nothing here contacts a model. The only network read is the Responses
 * endpoint's metadata (price list, key status), at launch, never in tests
 * (the fetcher is injected) and never in diagnostics. */
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { isAbsolute, join, relative } from 'node:path';
import { MissionPreflightRefusedError } from './resources.js';
import { createOpenCodeQuotaProbe } from './strict-opencode-quota.js';
import type { RouteFailureProbe } from './backends/types.js';
import type { FencePolicy } from './host/isolation.js';
import { CLOUDFLARE_FREE_EVIDENCE_SOURCES, CLOUDFLARE_QUALIFIED_MODELS, CLOUDFLARE_ROUTE } from './strict-cloudflare-constants.js';
import type { CloudflareRouteDeps } from './strict-cloudflare-route.js';

export type StrictRouteFamily = 'codex-openai' | 'claude-anthropic' | 'opencode-anonymous-free' | 'codex-responses' | 'cloudflare-workers-ai';

/** R1 for the explicit Cloudflare Workers AI route (strict-cloudflare-route.ts): an opencode
 * backend asked for a model of the route's own namespace is that route, never the anonymous
 * one; every other launch keeps the family its backend declares. */
export function resolveStrictRouteFamily(family: StrictRouteFamily | null, model: string | null | undefined): StrictRouteFamily | null {
  if (family === 'opencode-anonymous-free' && typeof model === 'string' && model.startsWith(`${CLOUDFLARE_ROUTE.modelNamespace}/`)) return CLOUDFLARE_ROUTE.family; // portability: provider/model identifier, not a filesystem path
  return family;
}

/** OpenCode: only the anonymous route of its own `opencode` provider. Versions
 * are the ones whose config loading was read and observed (1.19.5, owner-named);
 * any other release is unqualified until re-verified. */
export const OPENCODE_ROUTE = Object.freeze({
  family: 'opencode-anonymous-free' as const,
  qualifiedVersions: Object.freeze(['1.19.5']),
  provider: 'opencode',
  platforms: Object.freeze(['linux'] as NodeJS.Platform[]),
  dataUse: 'provider-may-retain' as const,
  /** Entries the opencode installer itself writes under `~/.opencode`. */
  homeDotAllowed: Object.freeze(['bin']),
});

/** Owner-reviewed AIOS proposal route. This is a narrower security policy,
 * not a provider declaration or a model fallback. Keep the name in the
 * existing independently audited route registry, not in orchestration core. */
export const AIOS_PUBLIC_WRITER_ROUTE = Object.freeze({
  backend: OPENCODE_ROUTE.provider,
  family: OPENCODE_ROUTE.family,
  model: 'opencode/deepseek-v4.1-flash-free',
});

/** Every `OPENCODE_*` variable the process receives, exactly; any other is removed.
 * Sources (opencode 1.19.5): config/config.ts, auth/index.ts, effect/runtime-flags.ts. */
export const OPENCODE_FIXED_FLAGS = Object.freeze({
  OPENCODE_DISABLE_PROJECT_CONFIG: '1', // no opencode.json / .opencode of the project
  OPENCODE_PURE: '1', // no external plugin
  OPENCODE_DISABLE_CLAUDE_CODE: '1', // no ~/.claude prompt or skills
  OPENCODE_DISABLE_EXTERNAL_SKILLS: '1',
  OPENCODE_DISABLE_AUTOUPDATE: '1',
  OPENCODE_DISABLE_LSP_DOWNLOAD: '1',
  OPENCODE_AUTH_CONTENT: '{}', // replaces auth.json: no stored key, OAuth or well-known remote config
});

export type ResponsesEndpoint = {
  readonly id: string; readonly baseUrl: string; readonly wireApi: 'responses';
  readonly modelsUrl: string; readonly keyUrl: string; readonly dataUse: 'provider-may-retain';
  /** Namespaces served by the endpoint's own routers / meta-models: never a pinned model. */
  readonly routerNamespaces: readonly string[];
  /** Variant suffixes that keep the same concrete model (`:free` = its free endpoints only). */
  readonly pinnedVariants: readonly string[];
};
/** Audited Responses endpoints. Field mapping of the metadata answers is
 * PROPOSED (from the endpoint's documentation, not yet observed by Timon):
 * the VPS smoke prints the raw answers for the owner to confirm. */
export const RESPONSES_ENDPOINTS: readonly ResponsesEndpoint[] = Object.freeze([
  Object.freeze({
    id: 'openrouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    wireApi: 'responses' as const,
    modelsUrl: 'https://openrouter.ai/api/v1/models',
    keyUrl: 'https://openrouter.ai/api/v1/key',
    dataUse: 'provider-may-retain' as const,
    // `openrouter/auto`, `openrouter/free` and every other `openrouter/*` entry pick a model
    // server-side: the price of the slug says nothing about what answers.
    routerNamespaces: Object.freeze(['openrouter']),
    pinnedVariants: Object.freeze(['', ':free']),
  }),
]);

/** Bounds of the metadata read. PROPOSED: the timeout reuses the existing local
 * credential probe bound; the size cap only has to hold the endpoint's model list.
 * The cap is enforced while the body streams, never after a full download. */
export const ROUTE_METADATA_TIMEOUT_MS = 3_000;
export const ROUTE_METADATA_MAX_BYTES = 16 * 1024 * 1024;

/** Changes whenever any qualification rule above changes. */
export const STRICT_ROUTE_POLICY_REVISION = createHash('sha256')
  .update(JSON.stringify({ v: 1, OPENCODE_ROUTE, OPENCODE_FIXED_FLAGS, RESPONSES_ENDPOINTS, ROUTE_METADATA_TIMEOUT_MS, ROUTE_METADATA_MAX_BYTES, CLOUDFLARE_ROUTE, CLOUDFLARE_QUALIFIED_MODELS, CLOUDFLARE_FREE_EVIDENCE_SOURCES }))
  .digest('hex').slice(0, 16);

export const FREE_FAMILIES: ReadonlySet<StrictRouteFamily> = new Set(['opencode-anonymous-free', 'codex-responses', 'cloudflare-workers-ai']);
export function isFreeFamily(family: StrictRouteFamily | null | undefined): boolean { return !!family && FREE_FAMILIES.has(family); }

/** Families whose zero cost is proven BEFORE any request: no billable credential can reach
 * the process. A Responses route proves its price list at launch, not each request.
 * Cloudflare Workers AI: the credential stays with the daemon's broker, which reads fresh
 * provider free hard-cap evidence before EVERY request and sends nothing without it (HOLD). */
export const PROVEN_FREE_FAMILIES: ReadonlySet<StrictRouteFamily> = new Set(['opencode-anonymous-free', 'cloudflare-workers-ai']);
export function isProvenFreeFamily(family: StrictRouteFamily | null | undefined): boolean { return !!family && PROVEN_FREE_FAMILIES.has(family); }

export type RouteEvidence = {
  family: StrictRouteFamily; provider: string; endpoint: string; model: string | null;
  credential: 'anonymous' | 'route-key' | 'provider-local' | 'broker-custody'; cost: 'no-billable-credential' | 'verified-zero' | 'not-claimed' | 'provider-free-hard-cap';
  toolCalling: 'verified' | 'not-claimed'; dataUse: 'provider-may-retain' | 'not-claimed'; policy: string;
};

function refuse(reason: string): never { throw new MissionPreflightRefusedError(reason); }

const PLAIN_MODEL = /^[A-Za-z0-9][\w.:/@+-]{0,199}$/;

function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/** R4. Operator-owned list (daemon environment, not the mission's). Empty by default. */
export function requireRetainingRouteAllowed(cwd: string | null | undefined, roots = process.env.TIMON_STRICT_RETAINING_ROUTE_ROOTS ?? ''): void {
  const listed = roots.split(':').map((entry) => entry.trim()).filter(Boolean);
  if (!cwd || !isAbsolute(cwd)) refuse('route provider may retain prompts and the mission has no absolute working directory');
  let real: string;
  try { real = realpathSync(cwd); } catch { refuse('route provider may retain prompts and the working directory cannot be resolved'); }
  for (const root of listed) {
    if (!isAbsolute(root)) continue;
    try { if (within(realpathSync(root), real)) return; } catch { /* a missing root approves nothing */ }
  }
  refuse('route provider may retain prompts; this project is not listed by the operator for such routes (TIMON_STRICT_RETAINING_ROUTE_ROOTS)');
}

// ---------------------------------------------------------------- opencode

export function opencodeStrictModel(model: string | null | undefined): string {
  // portability: a model slug `<provider>/<model>`, not a path
  if (typeof model !== 'string' || !PLAIN_MODEL.test(model) || !model.startsWith(`${OPENCODE_ROUTE.provider}/`) || model.includes('{')) {
    refuse('opencode strict route needs an explicit model of its own anonymous provider (opencode/<model>)');
  }
  return model;
}

function opencodeConfigContent(model: string): string {
  // OPENCODE_CONFIG_CONTENT is merged last; with every other source removed it is the whole config.
  return JSON.stringify({ model, small_model: model, enabled_providers: [OPENCODE_ROUTE.provider], share: 'disabled', autoupdate: false, mcp: {} });
}

/** Host files opencode reads whatever the flags (observed on 1.19.5:
 * `~/.opencode/opencode.json` was merged with every strict flag set). */
export function opencodeHostProblems(home = homedir(), platform: NodeJS.Platform = process.platform): string[] {
  const problems: string[] = [];
  if (!OPENCODE_ROUTE.platforms.includes(platform)) problems.push(`platform ${platform} is not qualified for the opencode strict route`);
  if (existsSync('/etc/opencode')) problems.push('a system-managed opencode configuration (/etc/opencode) exists');
  const dot = join(home, '.opencode');
  try {
    const st = lstatSync(dot);
    if (!st.isDirectory()) problems.push('~/.opencode is not a plain folder');
    else for (const name of readdirSync(dot)) if (!OPENCODE_ROUTE.homeDotAllowed.includes(name)) problems.push(`~/.opencode/${name} is read by opencode outside Timon's control`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') problems.push('~/.opencode cannot be inspected');
  }
  return problems;
}

function expectedOpencodeEnv(model: string, home: string): Record<string, string> {
  return {
    ...OPENCODE_FIXED_FLAGS,
    OPENCODE_CONFIG_CONTENT: opencodeConfigContent(model),
    XDG_CONFIG_HOME: join(home, 'config'),
    XDG_DATA_HOME: join(home, 'data'),
    XDG_CACHE_HOME: join(home, 'cache'),
    XDG_STATE_HOME: join(home, 'state'),
  };
}

const OPENCODE_HOME_DIRS = Object.freeze(['config', 'data', 'cache', 'state']);

/** A FRESH opencode home for this launch, under the folder the fence granted.
 * The mission can write its home while it runs, so nothing an earlier launch
 * left (configuration, account, database) is ever read again: the earlier homes
 * are removed and the new one starts empty. Session continuity across launches
 * is given up on purpose. */
export function prepareOpencodeHome(missionDir: string | null | undefined): string {
  if (!missionDir || !isAbsolute(missionDir)) refuse('opencode strict route needs the fenced mission folder');
  const root = realpathSync(missionDir);
  const base = join(root, 'timon-strict-opencode');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const st = lstatSync(base);
  if (!st.isDirectory() || st.isSymbolicLink() || realpathSync(base) !== base) refuse('opencode strict home is not a plain folder');
  for (const old of readdirSync(base)) rmSync(join(base, old), { recursive: true, force: true });
  if (readdirSync(base).length) refuse('an earlier opencode strict home could not be removed');
  const home = join(base, randomUUID());
  mkdirSync(home, { mode: 0o700 });
  for (const name of OPENCODE_HOME_DIRS) mkdirSync(join(home, name), { mode: 0o700 });
  const problems = opencodeHomeProblems(home);
  if (problems.length || !within(root, home)) refuse(problems[0] ?? 'opencode strict home escapes the mission folder');
  return home;
}

/** The manifest of a home at spawn: exactly the four folders, plain and empty. */
export function opencodeHomeProblems(home: string): string[] {
  try {
    const st = lstatSync(home);
    if (!st.isDirectory() || st.isSymbolicLink() || realpathSync(home) !== home) return ['opencode strict home is not a plain folder'];
    const entries = readdirSync(home).sort();
    if (JSON.stringify(entries) !== JSON.stringify([...OPENCODE_HOME_DIRS].sort())) return ['opencode strict home holds something Timon did not create'];
    for (const name of OPENCODE_HOME_DIRS) {
      const dir = join(home, name);
      const sub = lstatSync(dir);
      if (!sub.isDirectory() || sub.isSymbolicLink()) return [`opencode strict ${name} folder is not a plain folder`];
      if (readdirSync(dir).length) return [`opencode strict ${name} folder is not empty at spawn`];
    }
    return [];
  } catch { return ['opencode strict home cannot be inspected']; }
}

/** R2 applied: every OPENCODE_* and XDG_* the process would get is replaced. */
export function applyOpencodeRoute(env: NodeJS.ProcessEnv, model: string, home: string): void {
  for (const key of Object.keys(env)) if (key.startsWith('OPENCODE_')) delete env[key];
  Object.assign(env, expectedOpencodeEnv(model, home));
}

export function opencodeEnvProblems(env: NodeJS.ProcessEnv, model: string, home: string): string[] {
  const expected = expectedOpencodeEnv(model, home);
  const problems: string[] = [];
  for (const [key, value] of Object.entries(expected)) if (env[key] !== value) problems.push(`${key} is not the bound value`);
  for (const key of Object.keys(env)) if (key.startsWith('OPENCODE_') && !(key in expected)) problems.push(`${key} is not allowed on the opencode strict route`);
  return problems;
}

export function opencodeArgsProblems(args: readonly string[]): string[] {
  return args.length === 1 && args[0] === 'acp' ? [] : ['opencode is not launched as `opencode acp` alone'];
}

/** A daemon one-shot (summary, dreaming, title…) under free-only on opencode: the same
 * anonymous route, in a throwaway home, every tool denied. Returns the cleanup. */
export function applyOpencodeOneShotRoute(env: NodeJS.ProcessEnv, model: string | null | undefined, args: readonly string[], cwd: string | null | undefined,
  deps: Pick<RouteDeps, 'home' | 'platform' | 'retainingRoots'> = defaultDeps): (() => void) & { observeFailure: RouteFailureProbe } {
  const bound = opencodeStrictModel(model);
  fail(opencodeHostProblems(deps.home(), deps.platform));
  requireRetainingRouteAllowed(cwd, deps.retainingRoots());
  fail(opencodeArgsProblems(args));
  const scratch = mkdtempSync(join(tmpdir(), 'timon-oneshot-opencode-'));
  const cleanup = () => rmSync(scratch, { recursive: true, force: true });
  try {
    const home = prepareOpencodeHome(scratch);
    applyOpencodeRoute(env, bound, home);
    env.OPENCODE_CONFIG_CONTENT = JSON.stringify({ ...JSON.parse(env.OPENCODE_CONFIG_CONTENT!), permission: { '*': 'deny', invalid: 'allow' } });
    const problems = [...opencodeHomeProblems(home), ...opencodeEnvProblems(env, bound, home).filter((p) => !p.startsWith('OPENCODE_CONFIG_CONTENT'))];
    fail(problems);
    const observeFailure = createOpenCodeQuotaProbe(home, OPENCODE_ROUTE.provider);
    return Object.assign(() => { observeFailure.endTurn?.(); cleanup(); }, { observeFailure });
  } catch (error) { cleanup(); throw error; }
}

// ------------------------------------------------------------------- codex

export type CodexProviderConfig = { id: string; name: string; baseUrl: string; envKey: string; wireApi: string };

const CODEX_ROUTE_ARGS = /^(model_provider|model_providers|openai_base_url|chatgpt_base_url|profile|profiles|oss_provider)\b/;
const CODEX_ROUTE_FLAGS = new Set(['--profile', '-p', '--oss', '--local-provider']);
/** Route-changing variables of the default OpenAI provider (codex reads them itself). */
const OPENAI_ROUTE_ENV = ['OPENAI_BASE_URL', 'OPENAI_API_BASE', 'CODEX_OSS_BASE_URL', 'CODEX_OSS_PORT'];
const OTHER_SCOPE_KEYS = ['OPENAI_API_KEY', 'CODEX_API_KEY'];

/** Billed extras a free route must not carry: codex's hosted web search. */
const WEB_SEARCH_OFF = 'web_search=disabled';
export function strictRouteArgs(family: StrictRouteFamily | null, args: readonly string[]): string[] {
  if (family !== 'codex-responses') return [...args];
  const at = args.indexOf('exec');
  if (at < 0) return [...args];
  return [...args.slice(0, at + 1), '-c', WEB_SEARCH_OFF, ...args.slice(at + 1)];
}
export function billedExtrasProblems(args: readonly string[]): string[] {
  const problems: string[] = [];
  let off = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--search' || arg.startsWith('--search=')) problems.push('codex hosted web search is billed separately');
    const value = arg === '-c' || arg === '--config' ? args[i + 1] ?? '' : arg.startsWith('--config=') ? arg.slice('--config='.length) : null;
    if (value !== null && /^web_search\s*=/.test(value)) {
      if (value.replace(/\s+/g, '').replace(/"/g, '') === WEB_SEARCH_OFF) off = true;
      else problems.push('codex hosted web search is billed separately');
    }
    if (value !== null && /^(tools\.web_search|features\.web_search)/.test(value)) problems.push('codex hosted web search is billed separately');
  }
  if (!off) problems.push('codex hosted web search is not switched off');
  return problems;
}

export function codexArgsProblems(args: readonly string[]): string[] {
  const problems: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (CODEX_ROUTE_FLAGS.has(arg) || [...CODEX_ROUTE_FLAGS].some((flag) => arg.startsWith(`${flag}=`))) problems.push(`codex argument ${arg} changes the route`);
    if ((arg === '-c' || arg === '--config') && CODEX_ROUTE_ARGS.test(args[i + 1] ?? '')) problems.push('a codex -c override changes the route');
    if (arg.startsWith('--config=') && CODEX_ROUTE_ARGS.test(arg.slice('--config='.length))) problems.push('a codex --config override changes the route');
  }
  return problems;
}

/** A model passed with `--model`; `-m` and `--model=` included. */
function codexModelArgs(args: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--model' || arg === '-m') out.push(args[i + 1] ?? '');
    else if (arg.startsWith('--model=')) out.push(arg.slice('--model='.length));
    else if (arg === '-c' && /^model\s*=/.test(args[i + 1] ?? '')) out.push('<-c model>');
  }
  return out;
}

type TomlDoc = { root: Map<string, string>; tables: Map<string, Map<string, string>>; headers: string[] };

/** Only what the route needs from the per-mission file: table headers and
 * `key = value` lines (values kept raw). Anything unreadable is a refusal. */
export function readTomlShape(text: string): TomlDoc | null {
  const doc: TomlDoc = { root: new Map(), tables: new Map(), headers: [] };
  let current: Map<string, string> = doc.root;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const header = /^\[\[?\s*([^\]]+?)\s*\]\]?$/.exec(line);
    if (header) {
      // Quoted segments name the same table (`["model_providers".'x']` is `model_providers.x`).
      const name = header[1]!.replace(/["']/g, '').replace(/\s*\.\s*/g, '.');
      doc.headers.push(name);
      if (!doc.tables.has(name)) doc.tables.set(name, new Map());
      current = doc.tables.get(name)!;
      continue;
    }
    const pair = /^("(?:[^"\\]|\\.)*"|[A-Za-z0-9_.-]+)\s*=\s*(.*)$/.exec(line);
    if (!pair) { if (current === doc.root) return null; continue; }
    current.set(pair[1]!.replace(/^"|"$/g, ''), pair[2]!.trim());
  }
  return doc;
}

function tomlString(raw: string | undefined): string | null {
  if (raw === undefined) return null;
  try { const value = JSON.parse(raw); return typeof value === 'string' ? value : null; } catch { return null; }
}

function routeTable(name: string): boolean {
  return name === 'model_providers' || name.startsWith('model_providers.') || name === 'profiles' || name.startsWith('profiles.');
}

/** R2 on the file codex really reads (`$CODEX_HOME/config.toml`, written per launch). */
export function codexConfigProblems(env: NodeJS.ProcessEnv, provider: CodexProviderConfig | null): string[] {
  const home = env.CODEX_HOME;
  if (!home || !isAbsolute(home)) return ['CODEX_HOME is not an absolute per-mission folder'];
  let text: string;
  try { text = readFileSync(join(home, 'config.toml'), 'utf8'); } catch { return ['the per-mission codex config cannot be read']; }
  const doc = readTomlShape(text);
  if (!doc) return ['the per-mission codex config has an unreadable root line'];
  const problems: string[] = [];
  const rootKeys = [...doc.root.keys()];
  if (!provider) {
    if (rootKeys.length) problems.push(`the default OpenAI route config has root keys: ${rootKeys.join(', ')}`);
    if (doc.headers.some(routeTable)) problems.push('the default OpenAI route config declares a provider or profile');
    return problems;
  }
  if (rootKeys.length !== 1 || tomlString(doc.root.get('model_provider')) !== provider.id) problems.push('model_provider is not exactly the bound provider');
  const tables = doc.headers.filter(routeTable);
  const own = `model_providers.${provider.id}`;
  if (tables.length !== 1 || tables[0] !== own) problems.push('the config declares another provider or profile');
  const table = doc.tables.get(own);
  const want: Record<string, string> = { name: provider.name, base_url: provider.baseUrl, env_key: provider.envKey, wire_api: provider.wireApi };
  if (!table || table.size !== Object.keys(want).length) problems.push('the provider table is not exactly the bound one');
  else for (const [key, value] of Object.entries(want)) if (tomlString(table.get(key)) !== value) problems.push(`provider ${key} is not the bound value`);
  return problems;
}

export function codexEnvProblems(env: NodeJS.ProcessEnv, provider: CodexProviderConfig | null): string[] {
  const problems = OPENAI_ROUTE_ENV.filter((key) => env[key]).map((key) => `${key} would change the route`);
  if (provider) {
    for (const key of OTHER_SCOPE_KEYS) if (env[key]) problems.push(`${key} is a credential of another scope`);
    if (OTHER_SCOPE_KEYS.includes(provider.envKey)) problems.push('the route key must not reuse an OpenAI credential name');
    if (!env[provider.envKey]) problems.push('the route key is not present');
  }
  return problems;
}

function normalizedUrl(url: string): string { return url.replace(/\/+$/, ''); }

export function auditedEndpoint(provider: CodexProviderConfig | null | undefined): ResponsesEndpoint | null {
  if (!provider || provider.wireApi !== 'responses') return null;
  return RESPONSES_ENDPOINTS.find((entry) => entry.baseUrl === normalizedUrl(provider.baseUrl) && entry.wireApi === provider.wireApi) ?? null;
}

/** A concrete model `<vendor>/<model>[variant]`: not a router namespace, no alias
 * characters, no fallback list, only a variant that keeps the same model. The
 * endpoint's own list must then hold exactly this id (an alias is not listed). */
const PINNED_SLUG = /^([a-z0-9][a-z0-9._-]{0,63})\/([a-z0-9][a-z0-9._-]{0,127})(:[a-z]+)?$/;
export function responsesModel(endpoint: ResponsesEndpoint, model: string | null | undefined): string {
  const pinned = typeof model === 'string' ? PINNED_SLUG.exec(model) : null;
  if (!pinned || endpoint.routerNamespaces.includes(pinned[1]!) || !endpoint.pinnedVariants.includes(pinned[3] ?? '')) {
    refuse('Responses free route needs one pinned concrete model slug (no router, alias, variant or fallback list)');
  }
  return model as string;
}

export type RouteResponse = { ok: boolean; status: number; headers?: { get(name: string): string | null }; body: ReadableStream<Uint8Array> | null };
export type RouteFetch = (url: string, init: { headers: Record<string, string>; signal: AbortSignal; redirect: 'error' }) => Promise<RouteResponse>;

/** Reads at most `cap` bytes from the stream, cancelling it beyond. */
export async function readCapped(body: ReadableStream<Uint8Array> | null, cap = ROUTE_METADATA_MAX_BYTES): Promise<string> {
  if (!body) refuse('route metadata has no body');
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      await reader.cancel().catch(() => undefined);
      refuse('route metadata answer is too large');
    }
    chunks.push(value);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
}

async function readJson(fetcher: RouteFetch, url: string, headers: Record<string, string>): Promise<unknown> {
  if (!url.startsWith('https://')) refuse('route metadata must be read over https');
  const signal = AbortSignal.timeout(ROUTE_METADATA_TIMEOUT_MS);
  let text: string;
  try {
    const res = await fetcher(url, { headers, signal, redirect: 'error' });
    if (!res.ok) refuse(`route metadata answered HTTP ${res.status}`);
    const declared = Number(res.headers?.get('content-length') ?? NaN);
    if (Number.isFinite(declared) && declared > ROUTE_METADATA_MAX_BYTES) refuse('route metadata answer is too large');
    text = await readCapped(res.body);
  } catch (error) {
    if (error instanceof MissionPreflightRefusedError) throw error;
    refuse('route metadata could not be read');
  }
  try { return JSON.parse(text); } catch { refuse('route metadata is not JSON'); }
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const exactZero = (v: unknown) => (typeof v === 'string' || typeof v === 'number') && String(v).trim() !== '' && Number(v) === 0;
const amount = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);

/** What the key has spent so far: its own credits and its BYOK traffic (a request
 * served with the account's own provider key is billed by that provider, not here).
 * PROPOSED field mapping (`usage`, `byok_usage`); either missing = cannot prove = BLOCKED. */
export type KeySpend = { usage: number; byok: number };

async function keySpend(endpoint: ResponsesEndpoint, key: string, fetcher: RouteFetch): Promise<{ spend: KeySpend; cannotSpend: boolean }> {
  const status = await readJson(fetcher, endpoint.keyUrl, { accept: 'application/json', authorization: `Bearer ${key}` });
  const data = isRecord(status) && isRecord(status.data) ? status.data : null;
  const usage = data ? amount(data.usage) : null;
  const byok = data ? amount(data.byok_usage) : null;
  if (!data || usage === null || byok === null) refuse('the route key does not report its own and BYOK spend');
  // Necessary, not sufficient: the spend comparison below is what holds across the mission.
  return { spend: { usage, byok }, cannotSpend: data.is_free_tier === true || data.limit === 0 };
}

/** The key's spend at each launch must equal the last one Timon recorded for it
 * (after the previous turn): any spend, own or BYOK, taints the route until the
 * daemon restarts or the operator replaces the key. Never stores the key itself. */
const recordedSpend = new Map<string, KeySpend>();
const tainted = new Map<string, string>();
export function routeKeyId(endpoint: ResponsesEndpoint, key: string): string {
  return createHash('sha256').update(`${endpoint.baseUrl}\0${key}`).digest('hex').slice(0, 16);
}
export function resetRouteSpendForTest(): void { recordedSpend.clear(); tainted.clear(); }

function compareSpend(id: string, now: KeySpend, when: string): void {
  const before = recordedSpend.get(id);
  if (before && (now.usage !== before.usage || now.byok !== before.byok)) {
    tainted.set(id, `the route key spent ${when} (own ${before.usage}→${now.usage}, BYOK ${before.byok}→${now.byok})`);
  }
  if (!tainted.has(id)) recordedSpend.set(id, now);
}

/** R3 for a Responses endpoint, fresh at each launch. Never logs or returns the key. */
export async function inspectResponsesRoute(endpoint: ResponsesEndpoint, model: string, key: string, fetcher: RouteFetch): Promise<RouteEvidence & { keyId: string }> {
  const id = routeKeyId(endpoint, key);
  const already = tainted.get(id);
  if (already) refuse(already);
  const models = await readJson(fetcher, endpoint.modelsUrl, { accept: 'application/json' });
  const list = isRecord(models) && Array.isArray(models.data) ? models.data : null;
  if (!list) refuse('route price list has no model data');
  const matches = list.filter((row) => isRecord(row) && row.id === model);
  if (matches.length !== 1) refuse('the bound model is missing or ambiguous in the endpoint price list');
  const row = matches[0] as Record<string, unknown>;
  const pricing = isRecord(row.pricing) ? row.pricing : null;
  if (!pricing || !('prompt' in pricing) || !('completion' in pricing) || !Object.values(pricing).every(exactZero)) {
    refuse('the endpoint price list does not show every price of the bound model as exactly 0');
  }
  const parameters = Array.isArray(row.supported_parameters) ? row.supported_parameters : [];
  if (!parameters.includes('tools')) refuse('the bound model does not declare tool calling');
  const { spend, cannotSpend } = await keySpend(endpoint, key, fetcher);
  if (!cannotSpend) refuse('the route key is not shown unable to spend (free tier or limit 0)');
  compareSpend(id, spend, 'between launches');
  const now = tainted.get(id);
  if (now) refuse(now);
  return { family: 'codex-responses', provider: endpoint.id, endpoint: endpoint.baseUrl, model, credential: 'route-key', cost: 'verified-zero', toolCalling: 'verified', dataUse: endpoint.dataUse, policy: STRICT_ROUTE_POLICY_REVISION, keyId: id };
}

/** After the process of a turn ended: the key's spend must not have moved. A move
 * cannot be undone; it is reported and refuses every later launch on that key. */
export async function checkResponsesSpendAfter(endpoint: ResponsesEndpoint, key: string, fetcher: RouteFetch): Promise<string | null> {
  const id = routeKeyId(endpoint, key);
  try {
    const { spend } = await keySpend(endpoint, key, fetcher);
    compareSpend(id, spend, 'during the turn');
  } catch (error) {
    tainted.set(id, `the route key spend could not be read after the turn: ${(error as Error).message}`);
  }
  return tainted.get(id) ?? null;
}

export const defaultRouteFetch: RouteFetch = async (url, init) => {
  const res = await fetch(url, init);
  return { ok: res.ok, status: res.status, headers: res.headers, body: res.body as ReadableStream<Uint8Array> | null };
};

// ------------------------------------------------------------------ launch

export type RouteLaunch = {
  family: StrictRouteFamily | null; model: string | null | undefined; env: NodeJS.ProcessEnv; args: readonly string[];
  cwd: string | null | undefined; missionDir: string | null | undefined; provider: CodexProviderConfig | null;
  /** R6 (`strictFreeOnly`): this launch must be on a free route. */
  freeOnly: boolean;
  /** The mission fence of this launch (a route that keeps a credential checks it cannot be read). */
  fencePolicy?: FencePolicy | null;
  /** B31: a PROTECTED AIOS mission (aios-public-fence.ts `aiosRouteContext`). A route that keeps
   * its own send authority (the Cloudflare broker) then needs the authenticated AIOS bridge. */
  aios?: { agent: string; mission: string; fenceProfilePath: string | undefined } | null;
};
export type RouteDeps = { fetch: RouteFetch; home: () => string; platform: NodeJS.Platform; retainingRoots: () => string; cloudflare?: CloudflareRouteDeps };
const defaultDeps: RouteDeps = { fetch: defaultRouteFetch, home: homedir, platform: process.platform, retainingRoots: () => process.env.TIMON_STRICT_RETAINING_ROUTE_ROOTS ?? '' };

function fail(problems: string[]): void { if (problems.length) refuse(problems[0]!); }

/** R1-R4 at launch. Mutates `env` only for opencode (the route Timon imposes).
 * Returns the evidence and R5's synchronous re-check. */
export type RouteGrant = { evidence: RouteEvidence; witness: () => void; afterExit?: () => Promise<string | null>; observeFailure?: RouteFailureProbe };
export async function requireStrictRoute(input: RouteLaunch, deps: RouteDeps = defaultDeps): Promise<RouteGrant> {
  if (input.freeOnly !== false && !isProvenFreeFamily(input.family)) {
    refuse('this mission is free-only: only a route whose zero cost is proven before each request is taken (none available = blocked)');
  }
  switch (input.family) {
    case 'opencode-anonymous-free': {
      const model = opencodeStrictModel(input.model);
      fail(opencodeHostProblems(deps.home(), deps.platform));
      requireRetainingRouteAllowed(input.cwd, deps.retainingRoots());
      fail(opencodeArgsProblems(input.args));
      const home = prepareOpencodeHome(input.missionDir);
      applyOpencodeRoute(input.env, model, home);
      fail(opencodeEnvProblems(input.env, model, home));
      fail(opencodeHomeProblems(home));
      const evidence: RouteEvidence = { family: input.family, provider: OPENCODE_ROUTE.provider, endpoint: 'opencode-builtin', model, credential: 'anonymous', cost: 'no-billable-credential', toolCalling: 'not-claimed', dataUse: OPENCODE_ROUTE.dataUse, policy: STRICT_ROUTE_POLICY_REVISION };
      return { evidence, observeFailure: createOpenCodeQuotaProbe(home, OPENCODE_ROUTE.provider), witness: () => {
        fail(opencodeHostProblems(deps.home(), deps.platform));
        fail(opencodeArgsProblems(input.args));
        fail(opencodeEnvProblems(input.env, model, home));
        fail(opencodeHomeProblems(home));
      } };
    }
    case 'codex-responses': {
      const endpoint = auditedEndpoint(input.provider);
      if (!endpoint || !input.provider) refuse('the Responses endpoint is not an audited free route');
      const model = responsesModel(endpoint, input.model);
      requireRetainingRouteAllowed(input.cwd, deps.retainingRoots());
      const key = input.env[input.provider.envKey] ?? '';
      const keyId = routeKeyId(endpoint, key);
      const check = () => {
        fail(codexArgsProblems(input.args));
        fail(billedExtrasProblems(input.args));
        if (routeKeyId(endpoint, input.env[input.provider!.envKey] ?? '') !== keyId) refuse('the route key changed after the preflight');
        const models = codexModelArgs(input.args);
        if (models.length !== 1 || models[0] !== model) refuse('the codex launch does not pass exactly the bound model');
        fail(codexEnvProblems(input.env, input.provider));
        fail(codexConfigProblems(input.env, input.provider));
      };
      check();
      const { keyId: _keyId, ...evidence } = await inspectResponsesRoute(endpoint, model, key, deps.fetch);
      return { evidence, witness: check, afterExit: () => checkResponsesSpendAfter(endpoint, key, deps.fetch) };
    }
    case 'cloudflare-workers-ai': {
      // Loaded on use: the route module builds on this one (no load-time cycle).
      const { productionCloudflareDeps, requireCloudflareRoute } = await import('./strict-cloudflare-route.js');
      return requireCloudflareRoute(input, deps.cloudflare ?? productionCloudflareDeps(deps));
    }
    case 'codex-openai': {
      const check = () => {
        fail(codexArgsProblems(input.args));
        fail(codexEnvProblems(input.env, null));
        fail(codexConfigProblems(input.env, null));
      };
      check();
      const evidence: RouteEvidence = { family: input.family, provider: 'openai', endpoint: 'codex-builtin', model: input.model ?? null, credential: 'provider-local', cost: 'not-claimed', toolCalling: 'not-claimed', dataUse: 'not-claimed', policy: STRICT_ROUTE_POLICY_REVISION };
      return { evidence, witness: check };
    }
    case 'claude-anthropic': {
      // Provider-local credentials, no free claim; only its endpoint variable is a route change.
      const check = () => fail(['ANTHROPIC_BASE_URL'].filter((key) => input.env[key]).map((key) => `${key} would change the route`));
      check();
      const evidence: RouteEvidence = { family: input.family, provider: 'anthropic', endpoint: 'claude-builtin', model: input.model ?? null, credential: 'provider-local', cost: 'not-claimed', toolCalling: 'not-claimed', dataUse: 'not-claimed', policy: STRICT_ROUTE_POLICY_REVISION };
      return { evidence, witness: check };
    }
    default: return refuse('provider route family is not qualified');
  }
}
