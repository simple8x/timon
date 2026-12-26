/**
 * Authoritative checks for selected built-in Timon REST effects. Mounted after
 * daemon authentication and JSON parsing, before either bundled or installed
 * routes. A mission cannot remove the daemon's gate by changing its own stdio
 * environment or by using the CLI/REST spelling of one of these effects.
 *
 * This is deliberately an explicit coverage table, NOT a generic REST/shell
 * sandbox. Other APIs and other MCP servers keep their independent policies.
 */
import { Router, type Request, type RequestHandler } from 'express';
import { apiError } from './api-error.js';
import { dbApi } from './db.js';
import { loadMcpCatalog } from './remote-mcp/catalog.js';
import { strictTimonEnabled, timonToolAccess, timonToolPermitted } from './mcp-tool-access.js';

type Method = 'get' | 'post' | 'put' | 'delete' | 'patch';
/** Each inner array is an alternative for one required operation; all groups must pass. */
type Requirements = readonly (readonly string[])[];
type Select = (req: Request) => Requirements;
type GuardedRoute = readonly [Method, string, string | Select];

function taskUpdate(req: Request): Requirements {
  // The generic task edit route can also close a card. A grant to edit a title
  // must not silently substitute for authority to report the terminal result.
  const status = req.body?.status;
  return [['kanban_update'], ...(status === 'DONE' ? [['kanban_mark_as_done']]
    : status === 'BLOCKED' ? [['kanban_mark_as_failed']] : [])];
}

function taskClose(req: Request): Requirements {
  // The historical REST spelling defaults an absent outcome to done. Unknown
  // outcomes are rejected here rather than guessed from a caller's header.
  const outcome = req.body?.outcome ?? 'done';
  return outcome === 'done' ? [['kanban_mark_as_done']]
    : outcome === 'failed' ? [['kanban_mark_as_failed']] : [[]];
}

function agentMessage(req: Request): Requirements {
  // Both named tools deliberately address this same effect. In a reply grant
  // only the response spelling with an original message reference qualifies.
  const reply = req.body?.kind === 'response' && typeof req.body?.in_reply_to === 'string' && req.body.in_reply_to.length > 0;
  return [reply ? ['agent_send_message', 'agent_reply'] : ['agent_send_message']];
}

/** Keep this explicit list in sync with the public strict-mode coverage note. */
const routes: readonly GuardedRoute[] = [
  ['get', '/api/agents', 'agent_list'],
  ['delete', '/api/agents/:name', 'agent_delete'],
  ['post', '/api/missions', 'mission_spawn'],
  ['post', '/api/missions/delegate', 'mission_spawn'],
  ['post', '/api/agents/:id/send', 'mission_send'],
  ['post', '/api/missions/:id/steer', 'mission_steer'],
  ['delete', '/api/missions/:id', 'mission_kill'],
  ['post', '/api/missions/:id/interrupt', 'mission_kill'],
  ['post', '/api/stop', 'stop_scope'],
  ['post', '/api/missions/:id/permission-mode', 'mission_permission_mode_set'],
  ['post', '/api/missions/:id/messages', 'chat_post_message'],
  ['post', '/api/messages', agentMessage],
  ['post', '/api/tasks', 'kanban_add'],
  ['put', '/api/tasks/:id', taskUpdate],
  ['delete', '/api/tasks/:id', 'kanban_delete'],
  ['post', '/api/tasks/close', taskClose],
  ['post', '/api/tasks/:id/retry', 'kanban_retry'],
  ['post', '/api/tasks/:id/attach-series', 'kanban_attach_series'],
  ['post', '/api/tasks/:id/worktree', 'worktree_create'],
  ['delete', '/api/tasks/:id/worktree', 'worktree_dispose'],
  ['post', '/api/tasks/:id/worktree/detach', 'worktree_dispose'],
  ['post', '/api/tasks/:id/mark-merged', 'kanban_mark_as_done'],
  ['post', '/api/tasks/:id/merged-sha', 'kanban_mark_as_done'],
  ['post', '/api/tasks/:id/pull-request', 'pr_open'],
  ['post', '/api/series/:id/pull-request', 'pr_open'],
  ['post', '/api/tasks/:id/pull-request/reconcile', 'pr_reconcile'],
  ['post', '/api/series/:id/pull-request/reconcile', 'pr_reconcile'],
  ['post', '/api/kanban/landings/:id/reconcile', 'pr_reconcile'],
  ['post', '/api/kanban/landings/:id/land', 'pr_land'],
  ['post', '/api/memory/rules', 'memory_rule_add'],
  ['delete', '/api/memory/rules/:id', 'memory_rule_rm'],
];

function guard(select: string | Select): RequestHandler {
  return async (req, res, next) => {
    const auth = req.auth;
    // The operator and ordinary person/device routes retain their separate
    // auth. Never trust X-TIMON-Mission, body identities or a client-side flag.
    if (!strictTimonEnabled()) { next(); return; }
    // Loopback/first-run may otherwise permit anonymous REST access. Strict
    // effects need a real identity even if the general daemon auth is optional.
    if (!auth) { res.status(401).json(apiError('unauthorized', 'unauthorized')); return; }
    if (auth.kind !== 'api-token' || !auth.missionId) { next(); return; }
    try {
      const mission = dbApi.getMission(auth.missionId);
      if (!mission || mission.status !== 'running') throw new Error('Mission tool rules unavailable');
      const access = await timonToolAccess(mission.id, mission.agent_name);
      const { TOOLS } = await loadMcpCatalog();
      const known = new Set(TOOLS.map((tool) => tool.name));
      const needed = typeof select === 'string' ? [[select]] : select(req);
      if (!needed.every((alternatives) => alternatives.some((name) => known.has(name) && timonToolPermitted(access, name)))) {
        res.status(403).json(apiError('tool_denied', 'not allowed for this mission', { names: needed.flat().join(', ') }));
        return;
      }
      const live = dbApi.getMission(mission.id);
      if (!live || live.status !== 'running' || live.agent_name !== mission.agent_name) throw new Error('Mission tool rules unavailable');
    } catch {
      res.status(503).json(apiError('tool_rules_unreadable', 'the agent\'s tool rules cannot be read'));
      return;
    }
    next();
  };
}

/** Use the same Express matching as the actual routes, including the usual
 * case-insensitive and optional trailing slash spellings. */
export function createStrictTimonEffectGate(): RequestHandler {
  const router = Router();
  for (const [method, path, select] of routes) router[method](path, guard(select));
  return router;
}
