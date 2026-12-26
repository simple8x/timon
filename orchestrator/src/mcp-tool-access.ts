/**
 * Which tools of Timon's own `timon` MCP server one mission may use, read from the rules its calls are judged on
 * (`missionToolRules`: the agent's config, its skills' `allowed-tools`, the mission's `extra_allowed_tools`).
 *
 * The server serves a core toolset to a model with a small context window (`TIMON_MCP_TOOLSET`,
 * `bin/mcp-toolset.mjs`) and opens the rest on demand. This answer drives the toolset's listing, opening and
 * per-call execution gate, and the opt-in hard gate for the full catalogue (`TIMON_MCP_HARD_ALLOWLIST=1`).
 * The provider's own permission rules and `sessionPermissionGate` remain independent enforcement layers.
 */
import { missionToolRules } from './agent.js';
import { mcpToolDenied } from './approval-rules.js';
import { loadMcpCatalog } from './remote-mcp/catalog.js';

/** The server's key in every MCP config Timon writes, hence the `mcp__timon__…` of the rules. */
const TIMON_SERVER = 'timon';

export type TimonToolAccess = {
  /** Tools the agent's grants name one by one (`mcp__timon__<tool>`), in catalogue order, none of them refused. */
  readonly granted: readonly string[];
  /** Tools a refusal covers, by name, by server or as every MCP tool, in catalogue order. */
  readonly denied: readonly string[];
  /** A deliberate server-wide grant authorizes every non-denied tool without opening the whole catalogue up front. */
  readonly wildcard: boolean;
};

/** The daemon owns this opt-in as well as the provider's stdio process. It must
 * not depend on the environment or headers a mission supplies to a tool call. */
export function strictTimonEnabled(): boolean {
  return process.env.TIMON_MCP_HARD_ALLOWLIST === '1';
}

/** Callers first establish that the requested name belongs to the catalogue. */
export function timonToolPermitted(access: TimonToolAccess, name: string): boolean {
  return !access.denied.includes(name) && (access.wildcard || access.granted.includes(name));
}

/** Strict calls throw on unreadable/malformed source rules, not just a malformed REST response. */
export async function timonToolAccess(missionId: string, agentName: string): Promise<TimonToolAccess> {
  const rules = missionToolRules(missionId, agentName, strictTimonEnabled());
  const { TOOLS } = await loadMcpCatalog();
  const names = TOOLS.map((tool) => tool.name);
  const denied = names.filter((name) => mcpToolDenied(rules.disallowed, TIMON_SERVER, name));
  const refused = new Set(denied);
  // A wildcard grant (`mcp__timon__*`) pre-approves calls; it does not ask for the whole catalogue up front.
  const named = new Set(rules.allowed.map((rule) => rule.trim()));
  const granted = names.filter((name) => !refused.has(name) && named.has(`mcp__${TIMON_SERVER}__${name}`));
  const wildcard = rules.allowed.some((rule) => ['mcp__timon', 'mcp__timon__*', 'mcp__*'].includes(rule.trim()));
  return { granted, denied, wildcard };
}
