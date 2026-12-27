/** One free-only policy, from the task to every inference call (strict-route.ts R6, generalised).
 *
 * WHEN a call is free-only (only while strict Timon or the operator switch is on):
 *  - the operator says so for everything (`TIMON_STRICT_FREE_ONLY=1`);
 *  - the agent is configured on a route that claims to be free;
 *  - the task requested such a route (its own LLM override), or was marked when it
 *    did: a mark is written at task creation and BEFORE every change of the task's
 *    LLM, so a selector or a fallback that rewrites the task (even before its first
 *    spawn) cannot erase what was asked;
 *  - the mission (or its task) once launched on a free route.
 * Marks are daemon-only files under TIMON_HOME (the fence keeps missions out), never removed.
 *
 * WHAT a free-only call may use: a route whose zero cost is proven BEFORE any request
 * is sent. Today only the opencode anonymous route qualifies: no billable credential
 * can reach the process. A Responses route proves its price at launch only, not per
 * request (no per-request gate yet): it is refused. Every other route claims no cost.
 *
 * WHERE it is enforced: every inference entry of the daemon calls `requireFreeOnlyInference`
 * or the strict launch gate (agent.ts writer launch, remote session, summary.ts one-shots,
 * sub-agent prompts, native compaction). Nothing is sent when the policy cannot be read. */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { TIMON_HOME } from './paths.js';
import { strictTimonEnabled } from './mcp-strict-mode.js';
import { MissionPreflightRefusedError } from './resources.js';
import { isFreeFamily, isProvenFreeFamily, type StrictRouteFamily } from './strict-route.js';

export type InferenceScope = { agentName?: string | null; missionId?: string | null; taskId?: string | null };
export type PolicyReaders = {
  agentBackend(agentName: string): string | null;
  familyOf(backend: string): StrictRouteFamily | null;
  taskOfMission(missionId: string): { id: string; backend_override: string | null } | null;
  task(taskId: string): { id: string; backend_override: string | null } | null;
  missionBackend(missionId: string): string | null;
};

const ID = /^[A-Za-z0-9_-]{1,128}$/;
type MarkKind = 'mission' | 'task';
function markPath(kind: MarkKind, id: string): string | null {
  return ID.test(id) ? join(TIMON_HOME, 'strict', 'free-only', kind === 'mission' ? id : `task-${id}`) : null;
}
export function isMarkedFreeOnly(kind: MarkKind, id: string): boolean {
  const path = markPath(kind, id);
  if (!path) return true;
  try { return existsSync(path); } catch { return true; }
}
export function markFreeOnly(kind: MarkKind, id: string): void {
  const path = markPath(kind, id);
  if (!path) throw new MissionPreflightRefusedError(`${kind} id cannot carry the free-only mark`);
  mkdirSync(join(TIMON_HOME, 'strict', 'free-only'), { recursive: true, mode: 0o700 });
  writeFileSync(path, '', { mode: 0o600 });
  if (!existsSync(path)) throw new MissionPreflightRefusedError(`the free-only mark of the ${kind} could not be written`);
}

export function freeOnlyPolicyActive(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.TIMON_STRICT_FREE_ONLY === '1' || (env === process.env ? strictTimonEnabled() : env.TIMON_MCP_HARD_ALLOWLIST === '1');
}

let readers: PolicyReaders | null = null;
/** Registered by the daemon (agent.ts), which owns the registry and the database. */
export function setFreeOnlyReaders(next: PolicyReaders | null): void { readers = next; }

/** Whether a call in `scope` must be free-only. Unreadable = free-only. */
export function freeOnlyFor(scope: InferenceScope, env: NodeJS.ProcessEnv = process.env, read: PolicyReaders | null = readers): boolean {
  if (!freeOnlyPolicyActive(env)) return false;
  if (env.TIMON_STRICT_FREE_ONLY === '1') return true;
  if (!read) return true;
  try {
    const freeBackend = (backend: string | null | undefined) => !!backend && isFreeFamily(read.familyOf(backend));
    if (scope.agentName && freeBackend(read.agentBackend(scope.agentName))) return true;
    const task = scope.taskId ? read.task(scope.taskId) : scope.missionId ? read.taskOfMission(scope.missionId) : null;
    if (task && (isMarkedFreeOnly('task', task.id) || freeBackend(task.backend_override))) return true;
    if (scope.missionId && (isMarkedFreeOnly('mission', scope.missionId) || freeBackend(read.missionBackend(scope.missionId)))) return true;
    return false;
  } catch { return true; }
}

/** Called at task creation and before every change of a task's LLM: what was asked stays asked. */
export function noteRoute(kind: MarkKind, id: string, backends: ReadonlyArray<string | null | undefined>, agentName: string | null, read: PolicyReaders | null = readers): void {
  if (!freeOnlyPolicyActive() || !read) return;
  try {
    const requested = [...backends, agentName ? read.agentBackend(agentName) : null];
    if (requested.some((backend) => !!backend && isFreeFamily(read.familyOf(backend)))) markFreeOnly(kind, id);
  } catch { /* the launch gate re-derives the policy and fails closed */ }
}

export function noteTaskRoute(taskId: string, backends: ReadonlyArray<string | null | undefined>, agentName: string | null, read: PolicyReaders | null = readers): void {
  noteRoute('task', taskId, backends, agentName, read);
}

/** Every inference call: under free-only, only a route proven free before any request. */
export function requireFreeOnlyInference(scope: InferenceScope, family: StrictRouteFamily | null, what: string): boolean {
  const freeOnly = freeOnlyFor(scope);
  if (freeOnly && !isProvenFreeFamily(family)) {
    throw new MissionPreflightRefusedError(`free-only ${what}: the route's zero cost is not proven before each request (${family ?? 'unqualified route'}); nothing is sent`);
  }
  return freeOnly;
}
