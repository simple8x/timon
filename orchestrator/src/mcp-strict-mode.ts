/** One daemon-owned opt-in, shared by the Timon catalogue and host launch gates. */
export function strictTimonEnabled(): boolean {
  return process.env.TIMON_MCP_HARD_ALLOWLIST === '1';
}
