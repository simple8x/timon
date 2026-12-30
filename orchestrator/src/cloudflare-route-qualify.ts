/** CLI: qualification of the Cloudflare Workers AI strict route, as a launch would decide it
 * before inference (strict-cloudflare-route.ts C1-C4). No model call, no credential printed.
 *
 *   TIMON_CLOUDFLARE_WORKERS_AI_ROUTE=/etc/timon/cf-route.json npx tsx src/cloudflare-route-qualify.ts
 *
 * Exit: 0 QUALIFIED (launch checks still apply), 3 HOLD, 2 REFUSED, 1 internal error. */
import { homedir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { productionCloudflareDeps, qualifyCloudflareRoute, type CloudflareRouteDeps } from './strict-cloudflare-route.js';

export async function runQualifyCli(deps: CloudflareRouteDeps, out: (line: string) => void): Promise<number> {
  try {
    const result = await qualifyCloudflareRoute(deps);
    out(JSON.stringify(result));
    return result.verdict === 'QUALIFIED' ? 0 : result.verdict === 'HOLD' ? 3 : 2;
  } catch (error) {
    out(JSON.stringify({ route: 'cloudflare-workers-ai', verdict: 'ERROR', reason: (error as Error).name }));
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const deps = productionCloudflareDeps({ home: homedir, platform: process.platform, retainingRoots: () => process.env.TIMON_STRICT_RETAINING_ROUTE_ROOTS ?? '' });
  delete deps.onReceipt;
  runQualifyCli(deps, (line) => process.stdout.write(`${line}\n`)).then((code) => { process.exitCode = code; });
}
