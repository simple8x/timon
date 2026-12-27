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
type Row = { free_only?: number | null; backend_override?: string | null };
export type PolicyReaders = {
  agentBackend(agentName: string): string | null;
  familyOf(backend: string): StrictRouteFamily | null;
  /** The mission row and the task it was launched for (linked, or named in its source). */
  mission(missionId: string): (Row & { task_id?: string | null }) | null;
  task(taskId: string): Row | null;
};

let readers: PolicyReaders | null = null;
export function setFreeOnlyReaders(next: PolicyReaders | null): void { readers = next; }

/** Does this backend ask for a free route (claimed or proven)? */
export function backendAsksFree(backend: string, read: PolicyReaders | null = readers): boolean {
  if (!read) return true;
  return isFreeFamily(read.familyOf(backend));
}

export function freeOnlyFor(scope: InferenceScope, env: NodeJS.ProcessEnv = process.env, read: PolicyReaders | null = readers): boolean {
  if (env.TIMON_STRICT_FREE_ONLY === '1') return true;
  if (!read) return true;
  try {
    const free = (backend: string | null | undefined) => !!backend && isFreeFamily(read.familyOf(backend));
    const marked = (row: Row | null) => !!row && (row.free_only === 1 || free(row.backend_override));
    if (scope.agentName && free(read.agentBackend(scope.agentName))) return true;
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
