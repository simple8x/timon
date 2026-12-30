import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MissionPreflightRefusedError } from './resources.js';
import {
  applyOpencodeRoute, auditedEndpoint, codexArgsProblems, codexConfigProblems, codexEnvProblems, inspectResponsesRoute,
  opencodeEnvProblems, opencodeHostProblems, opencodeStrictModel, prepareOpencodeHome, requireRetainingRouteAllowed,
  billedExtrasProblems, isFreeFamily, isProvenFreeFamily, opencodeHomeProblems, strictRouteArgs,
  readCapped, requireStrictRoute, resetRouteSpendForTest, responsesModel, RESPONSES_ENDPOINTS, STRICT_ROUTE_POLICY_REVISION, type RouteDeps, type RouteFetch,
} from './strict-route.js';

const KEY = 'sk-or-test-never-logged-0123456789';
const OR = { id: 'openrouter-free', name: 'OpenRouter free', baseUrl: 'https://openrouter.ai/api/v1', envKey: 'BACKEND_OPENROUTER_API_KEY', wireApi: 'responses' };
const FREE = 'vendor/model-a:free';
const refused = (fn: () => unknown) => assert.throws(fn, MissionPreflightRefusedError);
const refusedAsync = (fn: () => Promise<unknown>, pattern?: RegExp) => assert.rejects(fn, (error: unknown) => {
  assert.ok(error instanceof MissionPreflightRefusedError, String(error));
  if (pattern) assert.match((error as Error).message, pattern);
  assert.ok(!(error as Error).message.includes(KEY));
  return true;
});

function scratch(): string { return mkdtempSync(join(tmpdir(), 'timon-strict-route-')); }

// ----------------------------------------------------------------- opencode

test('opencode route replaces every OPENCODE_* variable and isolates every config, data and credential source', () => {
  const dir = scratch();
  try {
    const home = prepareOpencodeHome(dir);
    const env: NodeJS.ProcessEnv = {
      PATH: '/usr/bin', OPENCODE_API_KEY: 'paid-key', OPENCODE_CONFIG: '/home/u/evil.json', OPENCODE_CONFIG_DIR: '/home/u/.oc',
      OPENCODE_PERMISSION: '{"*":"allow"}', OPENCODE_MODELS_URL: 'https://evil.example', OPENCODE_CONSOLE_TOKEN: 't',
      OPENCODE_CONFIG_CONTENT: '{"mcp":{"x":{}}}', XDG_CONFIG_HOME: '/home/u/.config', XDG_DATA_HOME: '/home/u/.local/share',
    };
    applyOpencodeRoute(env, 'opencode/free-model', home);
    assert.deepEqual(opencodeEnvProblems(env, 'opencode/free-model', home), []);
    assert.equal(env.PATH, '/usr/bin');
    for (const key of ['OPENCODE_API_KEY', 'OPENCODE_CONFIG', 'OPENCODE_CONFIG_DIR', 'OPENCODE_PERMISSION', 'OPENCODE_MODELS_URL', 'OPENCODE_CONSOLE_TOKEN']) assert.equal(env[key], undefined, key);
    assert.equal(env.OPENCODE_AUTH_CONTENT, '{}');
    assert.equal(env.OPENCODE_DISABLE_PROJECT_CONFIG, '1');
    assert.equal(env.OPENCODE_PURE, '1');
    assert.ok(env.XDG_CONFIG_HOME!.startsWith(home) && env.XDG_DATA_HOME!.startsWith(home));
    const content = JSON.parse(env.OPENCODE_CONFIG_CONTENT!);
    assert.deepEqual(content, { model: 'opencode/free-model', small_model: 'opencode/free-model', enabled_providers: ['opencode'], share: 'disabled', autoupdate: false, mcp: {} });
    // Each tampering, after Timon applied the route, is seen.
    for (const [key, value] of [['OPENCODE_API_KEY', 'k'], ['OPENCODE_PURE', '0'], ['OPENCODE_AUTH_CONTENT', '{"opencode":{}}'], ['XDG_DATA_HOME', '/home/u/.local/share'],
      ['OPENCODE_CONFIG_CONTENT', JSON.stringify({ ...content, enabled_providers: ['opencode', 'anthropic'] })], ['OPENCODE_FUTURE_FLAG', '1']] as const) {
      const copy = { ...env, [key]: value };
      assert.ok(opencodeEnvProblems(copy, 'opencode/free-model', home).length > 0, key);
    }
    const removed = { ...env };
    delete removed.OPENCODE_DISABLE_PROJECT_CONFIG;
    assert.ok(opencodeEnvProblems(removed, 'opencode/free-model', home).length > 0);
    assert.ok(opencodeEnvProblems(env, 'opencode/another-model', home).length > 0, 'route drift of the model');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('opencode strict route takes only an explicit model of its anonymous provider', () => {
  for (const model of [undefined, null, '', 'anthropic/claude', 'openrouter/x:free', 'opencode/{env:KEY}', 'opencode', 'opencode/a b']) refused(() => opencodeStrictModel(model));
  assert.equal(opencodeStrictModel('opencode/muse-spark-1.3-contributor-free'), 'opencode/muse-spark-1.3-contributor-free');
});

test('host files opencode reads whatever the flags refuse the route; the installer bin folder does not', () => {
  const home = scratch();
  try {
    assert.deepEqual(opencodeHostProblems(home, 'linux').filter((p) => !p.includes('/etc/opencode')), []);
    mkdirSync(join(home, '.opencode', 'bin'), { recursive: true });
    assert.deepEqual(opencodeHostProblems(home, 'linux').filter((p) => !p.includes('/etc/opencode')), []);
    writeFileSync(join(home, '.opencode', 'opencode.json'), '{"mcp":{"homeevil":{"type":"local","command":["true"]}}}');
    assert.ok(opencodeHostProblems(home, 'linux').some((p) => p.includes('opencode.json')));
    rmSync(join(home, '.opencode', 'opencode.json'));
    mkdirSync(join(home, '.opencode', 'plugin'));
    assert.ok(opencodeHostProblems(home, 'linux').some((p) => p.includes('plugin')));
    assert.ok(opencodeHostProblems(scratch(), 'darwin').some((p) => p.includes('darwin')), 'unqualified platform');
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test('the opencode home stays a plain folder under the fenced mission folder', () => {
  const dir = scratch();
  try {
    refused(() => prepareOpencodeHome(null));
    refused(() => prepareOpencodeHome('relative/dir'));
    const outside = scratch();
    symlinkSync(outside, join(dir, 'timon-strict-opencode'));
    assert.throws(() => prepareOpencodeHome(dir));
    rmSync(outside, { recursive: true, force: true });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a route that may retain prompts runs only on projects the operator listed', () => {
  const root = scratch();
  try {
    const project = join(root, 'fake-repo'); mkdirSync(project);
    const sibling = `${root}-other`; mkdirSync(sibling);
    refused(() => requireRetainingRouteAllowed(project, ''));
    refused(() => requireRetainingRouteAllowed(project, 'relative'));
    refused(() => requireRetainingRouteAllowed(sibling, root));
    refused(() => requireRetainingRouteAllowed(null, root));
    assert.doesNotThrow(() => requireRetainingRouteAllowed(project, `/nonexistent:${root}`));
    rmSync(sibling, { recursive: true, force: true });
  } finally { rmSync(root, { recursive: true, force: true }); }
});

function deps(home: string, roots: string, fetch: RouteFetch = async () => { throw Error('no network in tests'); }): RouteDeps {
  return { fetch, home: () => home, platform: 'linux', retainingRoots: () => roots };
}

test('opencode launch: imposed route, evidence, and a re-check that sees changes made after preflight', { skip: process.platform !== 'linux' }, async () => {
  const dir = scratch(), home = scratch();
  try {
    const env: NodeJS.ProcessEnv = { OPENCODE_API_KEY: 'paid' };
    const route = await requireStrictRoute({ family: 'opencode-anonymous-free', provider: null, model: 'opencode/free', env, args: ['acp'], cwd: dir, missionDir: dir, freeOnly: true }, deps(home, dir));
    assert.equal(route.evidence.credential, 'anonymous');
    assert.equal(route.evidence.cost, 'no-billable-credential');
    assert.equal(route.evidence.policy, STRICT_ROUTE_POLICY_REVISION);
    assert.equal(env.OPENCODE_API_KEY, undefined);
    assert.doesNotThrow(route.witness);
    env.OPENCODE_CONFIG = '/evil.json';
    refused(route.witness);
    delete env.OPENCODE_CONFIG;
    mkdirSync(join(home, '.opencode')); writeFileSync(join(home, '.opencode', 'opencode.jsonc'), '{}');
    refused(route.witness);
    await refusedAsync(() => requireStrictRoute({ family: 'opencode-anonymous-free', provider: null, model: 'opencode/free', env: {}, args: ['acp', '--port', '1'], cwd: dir, missionDir: dir }, deps(scratch(), dir)));
    await refusedAsync(() => requireStrictRoute({ family: 'opencode-anonymous-free', provider: null, model: 'opencode/free', env: {}, args: ['acp'], cwd: dir, missionDir: dir }, deps(scratch(), '')), /operator/);
  } finally { rmSync(dir, { recursive: true, force: true }); rmSync(home, { recursive: true, force: true }); }
});

test('an unqualified route family is refused', async () => {
  await refusedAsync(() => requireStrictRoute({ family: null, provider: null, model: 'x', env: {}, args: [], cwd: '/', missionDir: '/', freeOnly: false }));
});

// -------------------------------------------------------------------- codex

function codexHome(config: string): { env: NodeJS.ProcessEnv; dir: string } {
  const dir = scratch();
  writeFileSync(join(dir, 'config.toml'), config);
  return { env: { CODEX_HOME: dir }, dir };
}
const sandbox = '[sandbox_workspace_write]\nnetwork_access = true\n';
const mcp = '[mcp_servers.timon]\ncommand = "node"\nenv_vars = ["TIMON_API_TOKEN"]\n';
const providerToml = (p = OR) => `model_provider = ${JSON.stringify(p.id)}\n\n${sandbox}${mcp}[model_providers.${p.id}]\nname = ${JSON.stringify(p.name)}\nbase_url = ${JSON.stringify(p.baseUrl)}\nenv_key = ${JSON.stringify(p.envKey)}\nwire_api = ${JSON.stringify(p.wireApi)}\n`;

test('codex route is read from the per-mission config file codex actually loads', () => {
  const cases: Array<[string, typeof OR | null, boolean]> = [
    [`\n${sandbox}${mcp}`, null, true],
    [`model_provider = "x"\n${sandbox}`, null, false],
    [`${sandbox}[model_providers.x]\nbase_url = "https://e"\n`, null, false],
    [`${sandbox}[profiles.p]\nmodel = "m"\n`, null, false],
    [providerToml(), OR, true],
    [providerToml({ ...OR, baseUrl: 'https://evil.example/v1' }), OR, false],
    [providerToml({ ...OR, envKey: 'OPENAI_API_KEY' }), OR, false],
    [`${providerToml()}[model_providers.paid]\nbase_url = "https://api.openai.com/v1"\n`, OR, false],
    [`${providerToml()}[profiles.fallback]\nmodel_provider = "openai"\n`, OR, false],
    [`openai_base_url = "https://evil"\n${providerToml()}`, OR, false],
    [`${providerToml()}["model_providers".'paid']\nbase_url = "https://api.openai.com/v1"\n`, OR, false],
    [`${sandbox}[ "profiles" . p ]\nmodel = "m"\n`, null, false],
    [`${providerToml()}`.replace('wire_api = "responses"', 'wire_api = "responses"\nquery_params = "x"'), OR, false],
    ['not toml at all', OR, false],
  ];
  for (const [text, provider, ok] of cases) {
    const { env, dir } = codexHome(text);
    try { assert.equal(codexConfigProblems(env, provider).length === 0, ok, text); } finally { rmSync(dir, { recursive: true, force: true }); }
  }
  assert.ok(codexConfigProblems({}, null).length > 0);
  assert.ok(codexConfigProblems({ CODEX_HOME: '/nonexistent-codex-home' }, OR).length > 0);
});

test('codex route drift through arguments or the environment is refused, and credentials of another scope do not mix', () => {
  assert.deepEqual(codexArgsProblems(['exec', '--json', '--model', FREE, '-c', 'model_reasoning_effort=low', '-']), []);
  for (const args of [['-c', 'model_provider="openai"'], ['-c', 'model_providers.x.base_url="https://e"'], ['--profile', 'p'], ['-p', 'p'], ['--oss'],
    ['--local-provider', 'ollama'], ['--config=openai_base_url="https://e"'], ['-c', 'profile="p"']]) {
    assert.ok(codexArgsProblems(args).length > 0, args.join(' '));
  }
  assert.deepEqual(codexEnvProblems({}, null), []);
  assert.ok(codexEnvProblems({ OPENAI_BASE_URL: 'https://evil' }, null).length > 0);
  assert.deepEqual(codexEnvProblems({ BACKEND_OPENROUTER_API_KEY: KEY }, OR), []);
  assert.ok(codexEnvProblems({ BACKEND_OPENROUTER_API_KEY: KEY, OPENAI_API_KEY: 'paid' }, OR).length > 0);
  assert.ok(codexEnvProblems({ BACKEND_OPENROUTER_API_KEY: KEY, CODEX_API_KEY: 'paid' }, OR).length > 0);
  assert.ok(codexEnvProblems({}, OR).length > 0, 'missing route key');
});

test('only an audited Responses endpoint, over https, with one explicit model qualifies', async () => {
  assert.equal(auditedEndpoint(OR)?.id, 'openrouter');
  assert.equal(auditedEndpoint({ ...OR, baseUrl: 'https://openrouter.ai/api/v1/' })?.id, 'openrouter');
  for (const provider of [{ ...OR, baseUrl: 'http://openrouter.ai/api/v1' }, { ...OR, baseUrl: 'https://openrouter.ai.evil.example/api/v1' },
    { ...OR, baseUrl: 'https://api.openai.com/v1' }, { ...OR, wireApi: 'chat' }, null]) assert.equal(auditedEndpoint(provider), null);
  const { env, dir } = codexHome(providerToml());
  env.BACKEND_OPENROUTER_API_KEY = KEY;
  try {
    for (const model of [undefined, '', 'openrouter/auto', 'openrouter/free', `${FREE},paid/model`]) {
      await refusedAsync(() => requireStrictRoute({ family: 'codex-responses', provider: OR, model, env, args: ['--model', String(model)], cwd: dir, missionDir: dir, freeOnly: false }, deps(dir, dir)));
    }
    await refusedAsync(() => requireStrictRoute({ family: 'codex-responses', provider: { ...OR, baseUrl: 'https://api.openai.com/v1' }, model: FREE, env, args: ['--model', FREE], cwd: dir, missionDir: dir, freeOnly: false }, deps(dir, dir)), /audited/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

type Answer = { status?: number; body: unknown } | Error;
function stream(text: string, chunk = 64 * 1024): ReadableStream<Uint8Array> {
  const bytes = new TextEncoder().encode(text);
  let at = 0;
  return new ReadableStream({ pull(controller) {
    if (at >= bytes.length) { controller.close(); return; }
    controller.enqueue(bytes.slice(at, at + chunk)); at += chunk;
  } });
}
function fakeFetch(models: Answer, key: Answer | (() => Answer), seen: Array<{ url: string; auth: string | undefined; redirect: string }> = []): RouteFetch {
  return async (url, init) => {
    seen.push({ url, auth: init.headers.authorization, redirect: init.redirect });
    const answer = url.endsWith('/models') ? models : typeof key === 'function' ? key() : key;
    if (answer instanceof Error) throw answer;
    const status = answer.status ?? 200;
    return { ok: status === 200, status, body: stream(JSON.stringify(answer.body)) };
  };
}
const freeRow = { id: FREE, pricing: { prompt: '0', completion: '0', request: '0', image: '0' }, supported_parameters: ['tools', 'tool_choice'] };
const paidRow = { id: 'vendor/model-a', pricing: { prompt: '0.000001', completion: '0.000002' }, supported_parameters: ['tools'] };
const freeKey = { data: { is_free_tier: true, limit: null, usage: 0, byok_usage: 0 } };
const spent = (usage: number, byok = 0) => ({ data: { is_free_tier: true, limit: null, usage, byok_usage: byok } });

test('free Responses route: exact zero price, tool calling and a key that cannot spend, read fresh; the key only goes to the key endpoint', async () => {
  resetRouteSpendForTest();
  const endpoint = RESPONSES_ENDPOINTS[0]!;
  const seen: Array<{ url: string; auth: string | undefined; redirect: string }> = [];
  const ok = await inspectResponsesRoute(endpoint, FREE, KEY, fakeFetch({ body: { data: [paidRow, freeRow] } }, { body: freeKey }, seen));
  assert.deepEqual({ cost: ok.cost, tools: ok.toolCalling, credential: ok.credential }, { cost: 'verified-zero', tools: 'verified', credential: 'route-key' });
  assert.ok(!JSON.stringify(ok).includes(KEY));
  assert.equal(seen.find((s) => s.url === endpoint.modelsUrl)?.auth, undefined);
  assert.equal(seen.find((s) => s.url === endpoint.keyUrl)?.auth, `Bearer ${KEY}`);
  assert.ok(seen.every((s) => s.redirect === 'error'));
  assert.equal((await inspectResponsesRoute(endpoint, FREE, KEY, fakeFetch({ body: { data: [freeRow] } }, { body: { data: { is_free_tier: false, limit: 0, usage: 0, byok_usage: 0 } } }))).cost, 'verified-zero');
  const blocked: Array<[string, Answer, Answer]> = [
    ['paid price', { body: { data: [{ ...freeRow, pricing: { ...freeRow.pricing, completion: '0.0000001' } }] } }, { body: freeKey }],
    ['price unknown', { body: { data: [{ ...freeRow, pricing: { prompt: '0' } }] } }, { body: freeKey }],
    ['price not a number', { body: { data: [{ ...freeRow, pricing: { prompt: '0', completion: '' } }] } }, { body: freeKey }],
    ['model gone: no fallback to the paid sibling', { body: { data: [paidRow] } }, { body: freeKey }],
    ['ambiguous model', { body: { data: [freeRow, freeRow] } }, { body: freeKey }],
    ['no tool calling', { body: { data: [{ ...freeRow, supported_parameters: ['temperature'] }] } }, { body: freeKey }],
    ['key can spend', { body: { data: [freeRow] } }, { body: { data: { is_free_tier: false, limit: null, usage: 0, byok_usage: 0 } } }],
    ['own spend unreported', { body: { data: [freeRow] } }, { body: { data: { is_free_tier: true, byok_usage: 0 } } }],
    ['BYOK spend unreported', { body: { data: [freeRow] } }, { body: { data: { is_free_tier: true, usage: 0 } } }],
    ['router pricing -1', { body: { data: [{ ...freeRow, pricing: { prompt: '-1', completion: '-1' } }] } }, { body: freeKey }],
    ['key status unknown', { body: { data: [freeRow] } }, { body: {} }],
    ['quota or auth error', { body: { data: [freeRow] } }, { status: 401, body: {} }],
    ['price list down', { status: 503, body: {} }, { body: freeKey }],
    ['network error carrying the key', new Error(`failed ${KEY}`), { body: freeKey }],
    ['not json', { body: 'x' }, { body: freeKey }],
  ];
  for (const [why, models, key] of blocked) {
    await refusedAsync(() => inspectResponsesRoute(endpoint, FREE, KEY, fakeFetch(models, key)));
    assert.ok(why);
  }
});

test('codex free launch binds model, file, environment and evidence, and the re-check sees a rewritten config', async () => {
  resetRouteSpendForTest();
  const { env, dir } = codexHome(providerToml());
  env.BACKEND_OPENROUTER_API_KEY = KEY;
  const args = ['exec', '-c', 'web_search=disabled', '--json', '--model', FREE, '-'];
  try {
    const fetch = fakeFetch({ body: { data: [freeRow] } }, { body: freeKey });
    const route = await requireStrictRoute({ family: 'codex-responses', provider: OR, model: FREE, env, args, cwd: dir, missionDir: dir, freeOnly: false }, deps(dir, dir, fetch));
    assert.equal(route.evidence.provider, 'openrouter');
    assert.equal(route.evidence.model, FREE);
    assert.doesNotThrow(route.witness);
    writeFileSync(join(dir, 'config.toml'), providerToml({ ...OR, baseUrl: 'https://api.openai.com/v1' }));
    refused(route.witness);
    writeFileSync(join(dir, 'config.toml'), providerToml());
    await refusedAsync(() => requireStrictRoute({ family: 'codex-responses', provider: OR, model: FREE, env, args: ['exec', '-c', 'web_search=disabled', '--model', 'vendor/model-a', '-'], cwd: dir, missionDir: dir, freeOnly: false }, deps(dir, dir, fetch)), /bound model/);
    await refusedAsync(() => requireStrictRoute({ family: 'codex-responses', provider: OR, model: FREE, env, args, cwd: dir, missionDir: dir, freeOnly: false }, deps(dir, '', fetch)), /operator/);
    // The default OpenAI route keeps launching, and refuses a provider table it did not bind.
    const builtin = codexHome(`\n${sandbox}`);
    try {
      const plain = await requireStrictRoute({ family: 'codex-openai', provider: null, model: 'gpt-5.6-sol', env: builtin.env, args: ['exec', '--model', 'gpt-5.6-sol', '-'], cwd: dir, missionDir: dir, freeOnly: false });
      assert.equal(plain.evidence.cost, 'not-claimed');
      writeFileSync(join(builtin.dir, 'config.toml'), providerToml());
      refused(plain.witness);
    } finally { rmSync(builtin.dir, { recursive: true, force: true }); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('only a pinned concrete model qualifies: no router namespace, alias, routing variant or list', () => {
  const endpoint = RESPONSES_ENDPOINTS[0]!;
  for (const model of ['openrouter/auto', 'openrouter/free', 'openrouter/anything', '~anthropic/claude-latest', 'vendor/model:nitro', 'vendor/model:floor',
    'vendor/model:online', 'model-without-vendor', 'Vendor/Model:free', 'vendor/model:free:free', 'vendor/a,vendor/b', 'vendor/model ', 'vendor//model']) {
    refused(() => responsesModel(endpoint, model));
  }
  assert.equal(responsesModel(endpoint, FREE), FREE);
  assert.equal(responsesModel(endpoint, 'vendor/model-a'), 'vendor/model-a');
});

test('the key spend is held for the whole mission: any own or BYOK spend after a launch refuses every later launch on that key', async () => {
  resetRouteSpendForTest();
  const { env, dir } = codexHome(providerToml());
  env.BACKEND_OPENROUTER_API_KEY = KEY;
  const args = ['exec', '-c', 'web_search=disabled', '--model', FREE, '-'];
  let key: unknown = spent(1.5, 0);
  const fetch = fakeFetch({ body: { data: [freeRow] } }, () => ({ body: key }));
  const launch = () => requireStrictRoute({ family: 'codex-responses', provider: OR, model: FREE, env, args, cwd: dir, missionDir: dir, freeOnly: false }, deps(dir, dir, fetch));
  try {
    const first = await launch();
    assert.equal(await first.afterExit!(), null, 'no spend during the turn');
    const second = await launch();
    key = spent(1.5, 0.02);
    const violation = await second.afterExit!();
    assert.match(violation ?? '', /BYOK/);
    assert.ok(!violation!.includes(KEY));
    await refusedAsync(launch, /spent/);
    key = spent(1.5, 0);
    await refusedAsync(launch, /spent/);
    // A spend between turns (outside a watched process) is seen at the next launch too.
    resetRouteSpendForTest(); key = spent(0, 0);
    await launch();
    key = spent(0.001, 0);
    await refusedAsync(launch, /between launches/);
    // An unreadable spend after a turn cannot be proven zero: tainted.
    resetRouteSpendForTest(); key = spent(0, 0);
    const third = await launch();
    key = new Error(`down ${KEY}`);
    assert.match((await third.afterExit!()) ?? '', /could not be read/);
    key = spent(0, 0);
    await refusedAsync(launch);
  } finally { resetRouteSpendForTest(); rmSync(dir, { recursive: true, force: true }); }
});

test('metadata is cut while it streams: the cap is enforced before a full download', async () => {
  let pulled = 0;
  const endless = new ReadableStream<Uint8Array>({ pull(controller) { pulled++; controller.enqueue(new Uint8Array(1024)); } });
  await assert.rejects(readCapped(endless, 10 * 1024), /too large/);
  assert.ok(pulled <= 12, `stopped after ${pulled} chunks`);
  assert.equal(await readCapped(stream('x'.repeat(4096), 1000), 4096), 'x'.repeat(4096));
  await assert.rejects(readCapped(stream('x'.repeat(4097), 1000), 4096), /too large/);
  await assert.rejects(readCapped(null), MissionPreflightRefusedError);
  await assert.rejects(readCapped(stream('\xff'.repeat(4)).pipeThrough(new TransformStream({ transform(c, ctl) { ctl.enqueue(new Uint8Array([0xff, 0xfe])); } }))));
  const declared: RouteFetch = async () => ({ ok: true, status: 200, headers: { get: (n: string) => (n === 'content-length' ? String(64 * 1024 * 1024) : null) }, body: stream('{}') });
  await refusedAsync(() => inspectResponsesRoute(RESPONSES_ENDPOINTS[0]!, FREE, KEY, declared), /too large/);
});

test('a free-only launch takes only a route proven free before each request', async () => {
  assert.ok(isFreeFamily('codex-responses') && isFreeFamily('opencode-anonymous-free') && !isFreeFamily('codex-openai') && !isFreeFamily(null));
  assert.ok(isProvenFreeFamily('opencode-anonymous-free') && !isProvenFreeFamily('codex-responses') && !isProvenFreeFamily('codex-openai'));
  for (const family of ['codex-openai', 'claude-anthropic', 'codex-responses', null] as const) {
    await refusedAsync(() => requireStrictRoute({ family, provider: OR, model: FREE, env: {}, args: [], cwd: '/', missionDir: '/', freeOnly: true }), /free-only/);
  }
});

test('billed extras: Timon switches hosted web search off for a free Responses route, and nothing may switch it back', () => {
  const args = strictRouteArgs('codex-responses', ['exec', '--json', '--model', FREE, '-']);
  assert.deepEqual(args.slice(0, 3), ['exec', '-c', 'web_search=disabled']);
  assert.deepEqual(billedExtrasProblems(args), []);
  assert.deepEqual(strictRouteArgs('codex-openai', ['exec', '-']), ['exec', '-'], 'the OpenAI route is left as is');
  for (const extra of [['--search'], ['-c', 'web_search="live"'], ['-c', 'web_search=cached'], ['--config=web_search=live'], ['-c', 'tools.web_search=true'], ['-c', 'features.web_search_request=true']]) {
    assert.ok(billedExtrasProblems([...args, ...extra]).length > 0, extra.join(' '));
  }
  assert.ok(billedExtrasProblems(['exec', '--model', FREE, '-']).length > 0, 'not switched off');
});

test('the opencode home of a launch is fresh and its manifest is checked at spawn', { skip: process.platform !== 'linux' }, () => {
  const dir = scratch();
  try {
    const first = prepareOpencodeHome(dir);
    writeFileSync(join(first, 'data', 'opencode.db'), 'earlier account and sessions');
    const second = prepareOpencodeHome(dir);
    assert.notEqual(first, second);
    assert.ok(!existsSync(first), 'earlier homes are removed');
    assert.deepEqual(opencodeHomeProblems(second), []);
    for (const plant of [['config', 'opencode.json'], ['data', 'auth.json'], ['cache', 'models.json'], ['state', 'x']]) {
      const file = join(second, plant[0]!, plant[1]!);
      writeFileSync(file, '{}');
      assert.ok(opencodeHomeProblems(second).length > 0, plant.join('/'));
      rmSync(file);
    }
    writeFileSync(join(second, 'extra'), '');
    assert.ok(opencodeHomeProblems(second).length > 0);
    rmSync(join(second, 'extra'));
    rmSync(join(second, 'cache'), { recursive: true }); symlinkSync(scratch(), join(second, 'cache'));
    assert.ok(opencodeHomeProblems(second).length > 0, 'a symlinked folder');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the policy revision names this exact rule set', () => {
  assert.match(STRICT_ROUTE_POLICY_REVISION, /^[0-9a-f]{16}$/);
});

test('anonymous route hands the observer only its own fresh log tree, old launch cannot report quota for the next one', {skip:process.platform!=='linux'}, async () => {
  const dir=scratch(),home=scratch();
  try {
    const env:NodeJS.ProcessEnv={};
    const first=await requireStrictRoute({family:'opencode-anonymous-free',provider:null,model:'opencode/free',env,args:['acp'],cwd:dir,missionDir:dir,freeOnly:true},deps(home,dir));
    first.observeFailure?.beginTurn?.();
    assert.equal(first.observeFailure?.(),null);
    const log=join(env.XDG_DATA_HOME!,'opencode','log');mkdirSync(log,{recursive:true});
    writeFileSync(join(log,'provider.log'),'ERROR 2026-12-30T00:53:46.724Z free usage limit reached\n');
    assert.match(first.observeFailure!()!,/free usage limit reached/);
    const second=await requireStrictRoute({family:'opencode-anonymous-free',provider:null,model:'opencode/free',env,args:['acp'],cwd:dir,missionDir:dir,freeOnly:true},deps(home,dir));
    assert.equal(first.observeFailure!(),null);
    assert.equal(second.observeFailure!(),null);
    first.observeFailure?.endTurn?.(); second.observeFailure?.endTurn?.();
  } finally {rmSync(dir,{recursive:true,force:true});rmSync(home,{recursive:true,force:true});}
});
