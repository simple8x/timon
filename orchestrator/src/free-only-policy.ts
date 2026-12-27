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
import { MissionPreflightRefusedError } from './resources.js';
import { isFreeFamily, isProvenFreeFamily, type StrictRouteFamily } from './strict-route.js';

export type InferenceScope = { agentName?: string | null; missionId?: string | null; taskId?: string | null };
type Row = { free_only?: number | null; backend_override?: string | null; model_override?: string | null };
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
  if (family === 'opencode-anonymous-free') return typeof model === 'string' && model.startsWith('opencode/');
  return isFreeFamily(family);
}
export function backendAsksFree(backend: string, model: string | null | undefined, read: PolicyReaders | null = readers): boolean {
  if (!read) return true;
  return routeAsksFree(read.familyOf(backend), model);
}

export function freeOnlyFor(scope: InferenceScope, env: NodeJS.ProcessEnv = process.env, read: PolicyReaders | null = readers): boolean {
  if (env.TIMON_STRICT_FREE_ONLY === '1') return true;
  if (!read) return true;
  try {
    const agent = scope.agentName ? read.agentRoute(scope.agentName) : null;
    const free = (backend: string | null | undefined, model: string | null | undefined) =>
      !!backend && routeAsksFree(read.familyOf(backend), model ?? agent?.model ?? null);
    const marked = (row: Row | null) => !!row && (row.free_only === 1 || free(row.backend_override, row.model_override));
    if (agent && free(agent.backend, agent.model)) return true;
    const mission = scope.missionId ? read.mission(scope.missionId) : null;
    if (marked(mission)) return true;
    for (const taskId of new Set([scope.taskId, mission?.task_id].filter((id): id is string => !!id))) {
      if (marked(read.task(taskId))) return true;
    }
    return false;
  } catch { return true; }
}

/** Every inference call: under free-only, only a route proven free before any request. */
export function requireFreeOnlyInference(scope: InferenceScope, family: StrictRouteFamily | null, what: string): boolean {
  const freeOnly = freeOnlyFor(scope);
  if (freeOnly && !isProvenFreeFamily(family)) {
    throw new MissionPreflightRefusedError(`free-only ${what}: the route's zero cost is not proven before each request (${family ?? 'unqualified route'}); nothing is sent`);
  }
  return freeOnly;
}
