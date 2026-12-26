/** Hard allowlist for the full Timon MCP catalogue. Disabled unless explicitly opted in. */
export function createHardAllowlist({ tools, readAccess }) {
  const known = new Set(tools.map((tool) => tool.name));

  async function accessNow() {
    // A ruleset read error is deliberately propagated: callers must fail closed.
    const access = await readAccess();
    const granted = new Set(Array.isArray(access?.granted)
      ? access.granted.filter((name) => typeof name === 'string')
      : []);
    const denied = new Set(Array.isArray(access?.denied)
      ? access.denied.filter((name) => typeof name === 'string')
      : []);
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
