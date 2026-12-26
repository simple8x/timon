/** Hard allowlist for the full Timon MCP catalogue. Disabled unless explicitly opted in. */
export function assertStrictToolAccess(access) {
  if (!access || !Array.isArray(access.granted) || access.granted.some((name) => typeof name !== 'string')
    || !Array.isArray(access.denied) || access.denied.some((name) => typeof name !== 'string')
    || typeof access.wildcard !== 'boolean') throw new Error('Invalid Timon MCP tool rules');
  return access;
}

export function createHardAllowlist({ tools, readAccess }) {
  const known = new Set(tools.map((tool) => tool.name));

  async function accessNow() {
    // A ruleset read error is deliberately propagated: callers must fail closed.
    const access = assertStrictToolAccess(await readAccess());
    const granted = new Set(access.granted);
    const denied = new Set(access.denied);
    const wildcard = access?.wildcard === true;
    return (name) => known.has(name) && (wildcard || granted.has(name)) && !denied.has(name);
  }

  return {
    async allowed(name) {
      const allowed = await accessNow();
      return allowed(name);
    },
    async listed(catalogue = tools) {
      const allowed = await accessNow();
      return catalogue.filter((tool) => allowed(tool.name));
    },
  };
}
