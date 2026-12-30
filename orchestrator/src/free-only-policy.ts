/** One free-only policy, from the task to every inference call (strict-route.ts R6, generalised).
 * It holds whether or not strict Timon is on: free-only is what was asked, not a strict mode.
 *
 * WHEN a call is free-only:
 *  - the operator says so for everything (`TIMON_STRICT_FREE_ONLY=1`);
 *  - the agent is configured on a route that claims to be free;
 *  - the task or mission was ever asked to run on such a route: the database records it
 *    (`free_only`, db.ts triggers) in the same statement that creates the row or changes
 *    its LLM or agent, the dispatcher records the backend it planned before any redirect,
 *    and a mission inherits its task's record at creation, before its first spawn. The
 *    record is never cleared, and a failed write fails the change itself.
 *
 * WHAT a free-only call may use: a route whose zero cost is proven BEFORE any request
 * is sent. Only the opencode anonymous route qualifies: no billable credential can reach
 * the process (Timon imposes the route, strict or not). A Responses route only claims a
 * price; it is refused. Every other route claims no cost.
 *
 * WHERE it is enforced: every inference entry of the daemon calls `requireFreeOnlyInference`
 * or the launch route gate (agent.ts launch and turn, summary.ts one-shots, sub-agent prompts,
 * native compaction). Nothing is sent when the policy cannot be read. */
import { agentModelOn } from './agent-config.js';
import { MissionPreflightRefusedError } from './resources.js';
import { isFreeFamily, isProvenFreeFamily, resolveStrictRouteFamily, type StrictRouteFamily } from './strict-route.js';

/** A backend and model someone is about to run, or asked to. */
export type Route = { backend: string | null; model: string | null };
export type InferenceScope = { agentName?: string | null; missionId?: string | null; taskId?: string | null; route?: Route | null; inheritedFreeOnly?: boolean; parentMissionIds?: string[] };
type Row = { free_only?: number | null; backend_override?: string | null; model_override?: string | null; agent_name?: string | null; parent_mission_id?: string | null; forked_from?: string | null; parent_task_id?: string | null; creator_mission_id?: string | null; task_id?: string | null; parentMissionIds?: string[] };
export type PolicyReaders = {
  /** The agent's own backend and model. */
  agentRoute(agentName: string): { backend: string | null; model: string | null } | null;
  familyOf(backend: string): StrictRouteFamily | null;
  /** The mission row and the task it was launched for (linked, or named in its source). */
  mission(missionId: string): (Row & { task_id?: string | null }) | null;
  task(taskId: string): Row | null;
};

let readers: PolicyReaders | null = null;
export function setFreeOnlyReaders(next: PolicyReaders | null): void { readers = next; }

/** Does this backend + model ask for a free route? A Responses route that claims to be free
 * does, whatever the model (it is bound to its pinned one); opencode does when the model is
 * one of its own provider's (`opencode/…`), the provider its anonymous route serves. Opencode
 * on another provider's model, or on its configured default, is an ordinary (paid) request. */
export function routeAsksFree(family: StrictRouteFamily | null, model: string | null | undefined): boolean {
  // The Cloudflare Workers AI route (opencode on its own model namespace) is always free-only:
  // it never runs outside the route gate, wherever it was asked.
  if (resolveStrictRouteFamily(family, model) === 'cloudflare-workers-ai') return true;
  if (family === 'opencode-anonymous-free') return typeof model === 'string' && model.startsWith('opencode/');
  return isFreeFamily(family);
}
export function backendAsksFree(backend: string, model: string | null | undefined, read: PolicyReaders | null = readers): boolean {
  if (!read) return true;
  return routeAsksFree(read.familyOf(backend), model);
}

/** Free-only opencode is Linux-only. Do not inherit broad system families:
 * NODE_OPTIONS and npm_config_* can load code or credentials; proxy/SSH/DBUS
 * pointers can expose another credential route. XDG gets a fresh explicit
 * route home from strict-route.ts. Mission identity is added separately. */
export function anonymousFreeProcessEnv(source: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const result: NodeJS.ProcessEnv = {};
  for (const key of ['PATH','HOME','LANG','LC_ALL','LC_CTYPE','TMPDIR']) {
    if (source[key] !== undefined) result[key] = source[key];
  }
  return result;
}

/** THE route a row runs on: its overrides over its agent's configuration. The agent's model
 * only goes with the agent's own backend (`agentModelOn`, the rule every launch applies). */
export function effectiveRoute(agent: Route | null, row: { backend_override?: string | null; model_override?: string | null } = {}): Route {
  const backend = row.backend_override || agent?.backend || null;
  const own = agent ? agentModelOn({ backend: (agent.backend ?? undefined) as never, model: agent.model ?? undefined }, row.backend_override) : null;
  return { backend, model: row.model_override || own || null };
}

/** A route that may be taken under free-only: proven free, on a model of that route's own provider. */
export function isProvenFreeRoute(family: StrictRouteFamily | null, model: string | null | undefined): boolean {
  const resolved = resolveStrictRouteFamily(family, model);
  return isProvenFreeFamily(resolved) && routeAsksFree(resolved, model);
}

export function freeOnlyFor(scope: InferenceScope, env: NodeJS.ProcessEnv = process.env, read: PolicyReaders | null = readers): boolean {
  if (env.TIMON_STRICT_FREE_ONLY === '1' || scope.inheritedFreeOnly) return true;
  if (!read) return true;
  try {
    const agentOf = (name: string | null | undefined) => (name ? read.agentRoute(name) : null);
    const agent = agentOf(scope.agentName);
    // Asking is read widely: a model named on the agent counts even where the backend is overridden.
    const free = (own: Route | null, backend: string | null | undefined, model: string | null | undefined) => {
      const route = backend || own?.backend;
      return !!route && routeAsksFree(read.familyOf(route), model || own?.model || null);
    };
    // Any stored value other than 0 (or an absent column) keeps the row free-only.
    const marked = (row: Row | null) => {
      if (!row) return false;
      if (row.free_only !== undefined && row.free_only !== 0) return true;
      const own = row.agent_name ? agentOf(row.agent_name) : agent;
      return free(own, row.backend_override, row.model_override);
    };
    if (agent && free(agent, null, null)) return true;
    if (scope.route && free(agent, scope.route.backend, scope.route.model)) return true;
    // Follow the causal lineage, not just the selected agent. Fork/delegation
    // and pipeline children retain the same cost restriction.
    const pending: { kind: 'mission' | 'task'; id: string; ancestor: boolean }[] = [];
    if (scope.missionId) pending.push({ kind: 'mission', id: scope.missionId, ancestor: false });
    if (scope.taskId) pending.push({ kind: 'task', id: scope.taskId, ancestor: false });
    for (const id of scope.parentMissionIds ?? []) pending.push({ kind: 'mission', id, ancestor: true });
    const seen = new Set<string>();
    let steps = 0;
    while (pending.length) {
      if (++steps > 256) return true;
      const node = pending.pop()!;
      const key = node.kind + ':' + node.id;
      if (seen.has(key)) continue;
      seen.add(key);
      const row = node.kind === 'mission' ? read.mission(node.id) : read.task(node.id);
      if (!row) { if (node.ancestor) return true; continue; }
      if (row.agent_name && free(agentOf(row.agent_name), null, null)) return true;
      if (marked(row)) return true;
      for (const id of [row.parent_mission_id, row.forked_from, row.creator_mission_id, ...(row.parentMissionIds ?? [])]) {
        if (id) pending.push({ kind: 'mission', id, ancestor: true });
      }
      for (const id of [row.parent_task_id, row.task_id]) {
        if (id) pending.push({ kind: 'task', id, ancestor: true });
      }
    }
    return false;
  } catch { return true; }
}

/** Under a free-only scope, `route` must be proven free; refused before anything is created,
 * rebound, started or sent. */
export function requireFreeOnlyRoute(scope: InferenceScope, family: StrictRouteFamily | null, route: Route, what: string): boolean {
  const freeOnly = freeOnlyFor({ ...scope, route });
  if (freeOnly && !isProvenFreeRoute(family, route.model)) {
    throw new MissionPreflightRefusedError(`free-only ${what}: ${route.backend ?? 'default backend'}/${route.model ?? 'default model'} is not proven free before each request; nothing is sent`);
  }
  return freeOnly;
}

/** Every inference call: under free-only, only a route proven free before any request. */
export function requireFreeOnlyInference(scope: InferenceScope, family: StrictRouteFamily | null, what: string): boolean {
  const freeOnly = freeOnlyFor(scope);
  if (freeOnly && !isProvenFreeFamily(family)) {
    throw new MissionPreflightRefusedError(`free-only ${what}: the route's zero cost is not proven before each request (${family ?? 'unqualified route'}); nothing is sent`);
  }
  return freeOnly;
}
