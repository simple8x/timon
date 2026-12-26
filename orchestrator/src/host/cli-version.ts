/** Pure local CLI version parsing and ordering. No update checks or network. */
const VERSION = /\b(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\b/;

/** `2.1.310 (Claude Code)`, `codex-cli 0.159.0`, `grok 1.0.13 (5e9a585) [stable]` → the version. */
export function parseCliVersion(output: string): string | null {
  return VERSION.exec(output)?.[1] ?? null;
}

/** Semver order, enough for release versions: numbers first, a prerelease below its release. */
export function compareVersions(a: string, b: string): number {
  const [coreA = '', preA] = a.split('-', 2);
  const [coreB = '', preB] = b.split('-', 2);
  const partsA = coreA.split('.').map(Number);
  const partsB = coreB.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    const diff = (partsA[i] ?? 0) - (partsB[i] ?? 0);
    if (diff !== 0) return Math.sign(diff);
  }
  if (preA === preB) return 0;
  if (preA === undefined) return 1;
  if (preB === undefined) return -1;
  return preA < preB ? -1 : 1;
}
