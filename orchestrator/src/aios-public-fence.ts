/**
 * Opt-in local backend launch bridge for one owner-bound AIOS proposal.
 * No new provider, authorization token or remote acceptance claim. The
 * protected namespace cannot use any ordinary unguarded launch path.
 */
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, normalize } from 'node:path';

export const AIOS_FENCED_PREFIX = 'aios-fenced-';
/** First insertion and rename protection are in the same SQLite statement as
 * the mission row. A daemon reboot or deletion cannot turn a protected
 * mission into an ordinary one. */
export const AIOS_FENCED_MISSION_SQL = `
CREATE TABLE IF NOT EXISTS aios_fenced_missions (
  id TEXT PRIMARY KEY, agent_name TEXT NOT NULL
);
INSERT OR IGNORE INTO aios_fenced_missions
  SELECT id, agent_name FROM missions WHERE lower(substr(agent_name,1,12))='aios-fenced-';
CREATE TRIGGER IF NOT EXISTS aios_fenced_mission_reuse BEFORE INSERT ON missions
  WHEN EXISTS(SELECT 1 FROM aios_fenced_missions WHERE id=NEW.id)
  BEGIN SELECT RAISE(ABORT,'protected AIOS mission identity cannot be reused'); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_mission_insert AFTER INSERT ON missions
  WHEN lower(substr(NEW.agent_name,1,12))='aios-fenced-'
  BEGIN INSERT INTO aios_fenced_missions VALUES(NEW.id,NEW.agent_name); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_mission_rebind BEFORE UPDATE OF id,agent_name ON missions
  WHEN (NEW.id<>OLD.id OR NEW.agent_name<>OLD.agent_name)
    AND (EXISTS(SELECT 1 FROM aios_fenced_missions WHERE id=OLD.id OR id=NEW.id)
      OR lower(substr(NEW.agent_name,1,12))='aios-fenced-')
  BEGIN SELECT RAISE(ABORT,'protected AIOS mission cannot be rebound'); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_marker_update BEFORE UPDATE ON aios_fenced_missions
  BEGIN SELECT RAISE(ABORT,'protected AIOS marker is immutable'); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_marker_delete BEFORE DELETE ON aios_fenced_missions
  BEGIN SELECT RAISE(ABORT,'protected AIOS marker is immutable'); END;
`;
export function requireAiosMissionBinding(agent: string, marker: string | undefined): void {
  const protectedName=agent.toLowerCase().startsWith(AIOS_FENCED_PREFIX);
  if ((marker !== undefined || protectedName) && marker !== agent)
    throw new Error('AIOS protected mission binding missing or changed');
}
export function requireAiosInitialRoute(ctx: {agent:string;marker?:string;backend:string;model?:string|null;strict:boolean;resume:boolean;remote:boolean}, profilePath=process.env.TIMON_AIOS_PUBLIC_FENCE_PROFILE): void {
  requireAiosMissionBinding(ctx.agent,ctx.marker);
  if (ctx.marker===undefined) return;
  if (!profilePath || !ctx.strict || ctx.resume || ctx.remote || ctx.backend!=='opencode' || ctx.model!==MODEL)
    throw new Error('AIOS protected mission permits only its first strict free local turn');
}


const DIGEST = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const MODEL = 'opencode/deepseek-v4.1-flash-free';
export interface AiosFenceProfile {
  version: 'aios.timon-backend-fence.v1';
  operation: string;
  agent: string;
  workspace: string;
  review: string;
  effect: string;
  shim: string;
  shim_sha256: string;
  receiver_config: string;
  receiver_state: string;
  receiver_key: string;
  receiver: string;
  plan: string;
  native_fence_sha256: string;
  timon_commit: string;
  timon_tree: string;
  timon_state: string;
  timon_repo: string;
  timon_unit: string;
  timon_api: string;
}
function canonicalPath(p: unknown): p is string {
  return typeof p === 'string' && isAbsolute(p) && normalize(p) === p && !p.includes('\0');
}
export function parseAiosFenceProfile(raw: unknown): AiosFenceProfile {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('AIOS fence profile rejected');
  const v = raw as Record<string, unknown>;
  const keys = ['version','operation','agent','workspace','review','effect','shim','shim_sha256','receiver_config','receiver_state','receiver_key','receiver','plan','native_fence_sha256','timon_commit','timon_tree','timon_state','timon_repo','timon_unit','timon_api'];
  if (Object.keys(v).length !== keys.length || keys.some(k => !Object.hasOwn(v,k)) ||
      v.version !== 'aios.timon-backend-fence.v1' ||
      ['operation','review','effect','shim_sha256','native_fence_sha256'].some(k => typeof v[k] !== 'string' || !DIGEST.test(v[k] as string)) ||
      v.agent !== AIOS_FENCED_PREFIX + (v.operation as string).slice(0,24) ||
      ['workspace','shim','receiver_config','receiver_state','receiver_key','plan','timon_state','timon_repo'].some(k => !canonicalPath(v[k])) ||
      ['timon_commit','timon_tree'].some(k => typeof v[k] !== 'string' || !/^[0-9a-f]{40}$/.test(v[k] as string)) ||
      typeof v.timon_unit !== 'string' || !/^timon-[a-zA-Z0-9_.-]+\.service$/.test(v.timon_unit) ||
      typeof v.timon_api !== 'string' || !/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(v.timon_api) ||
      Number(v.timon_api.slice(v.timon_api.lastIndexOf(':')+1))<1 || Number(v.timon_api.slice(v.timon_api.lastIndexOf(':')+1))>65535 ||
      typeof v.receiver !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/.test(v.receiver)) {
    throw new Error('AIOS fence profile rejected');
  }
  return v as unknown as AiosFenceProfile;
}
function trustedFile(path: string, limit: number): Buffer {
  if (!canonicalPath(path) || realpathSync(path) !== path) throw new Error('AIOS fence file is not canonical');
  // A root-owned file beneath a replaceable directory is not a root pin.
  for (let dir = dirname(path);;dir = dirname(dir)) {
    const s = lstatSync(dir);
    if (!s.isDirectory() || s.uid !== 0 || (s.mode & 0o022)) throw new Error('AIOS fence parent is mutable');
    if (dir === '/') break;
  }
  const fd = openSync(path,constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const s = fstatSync(fd);
    if (!s.isFile() || s.uid !== 0 || s.nlink !== 1 || (s.mode & 0o022) || s.size < 1 || s.size > limit)
      throw new Error('AIOS fence file is mutable or oversized');
    const raw = readFileSync(fd);
    if (raw.length !== s.size) throw new Error('AIOS fence file changed');
    return raw;
  } finally { closeSync(fd); }
}
type Launch = { cmd: string; args: string[] };
function policyDigest(path: string): string {
  if (!canonicalPath(path) || realpathSync(path) !== path) throw new Error('AIOS policy path is not canonical');
  const fd=openSync(path, constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd);
    if (!st.isFile() || st.uid!==process.getuid?.() || st.nlink!==1 || (st.mode&0o077) || st.size<1 || st.size>16*1024*1024)
      throw new Error('AIOS native policy is not private and bounded');
    const raw=readFileSync(fd);
    if (raw.length!==st.size) throw new Error('AIOS policy changed');
    return createHash('sha256').update(raw).digest('hex');
  } finally {closeSync(fd);}
}
type Context = {
  policyFile?: string;
  agent: string; mission: string; cwd: string | null | undefined;
  backend: string; model: string | undefined | null;
  strict: boolean; freeOnly: boolean; nativeFence: boolean; platform: string;
};
export function bindAiosBackendLaunch(ctx: Context, launch: Launch, profilePath = process.env.TIMON_AIOS_PUBLIC_FENCE_PROFILE): Launch {
  if (!ctx.agent.toLowerCase().startsWith(AIOS_FENCED_PREFIX)) return launch;
  if (!profilePath || ctx.platform !== 'linux' || !ctx.strict || !ctx.freeOnly || !ctx.nativeFence ||
      ctx.backend !== 'opencode' || ctx.model !== MODEL || !UUID.test(ctx.mission))
    throw new Error('AIOS protected proposal requires an exact strict free local fence');
  const profile = parseAiosFenceProfile(JSON.parse(trustedFile(profilePath,8192).toString('utf8')));
  if (profile.agent !== ctx.agent || profile.workspace !== ctx.cwd ||
      !ctx.policyFile || launch.args[0]!=='--policy' || launch.args[1]!==ctx.policyFile || launch.args[2]!=='--' ||
      dirname(ctx.policyFile)!==profile.timon_state+'/run/fence' ||
      !canonicalPath(launch.cmd) || createHash('sha256').update(trustedFile(launch.cmd,16777216)).digest('hex') !== profile.native_fence_sha256 ||
      createHash('sha256').update(trustedFile(profile.shim,262144)).digest('hex') !== profile.shim_sha256)
    throw new Error('AIOS fenced launch differs from the pinned profile');
  // The trusted shim will independently obtain and retain both authority FDs,
  // consume the operation once, then exec this exact sealed argv. It replaces
  // itself, preserving the process identity / stdio Timon already tracks.
  return {cmd:'/usr/bin/python3',args:['-I',profile.shim,'--profile',profilePath,
    '--mission',ctx.mission,'--agent',ctx.agent,'--policy-sha256',policyDigest(ctx.policyFile),'--',launch.cmd,...launch.args]};
}

/** The trusted shim is outside Landlock until its final native exec. Do not
 * let a provider's environment preload code into that trusted process. */
export function finalizeAiosBackendLaunch(ctx: { agent: string; mission: string }, launch: Launch, env: NodeJS.ProcessEnv): Launch {
  if (!ctx.agent.toLowerCase().startsWith(AIOS_FENCED_PREFIX)) return launch;
  if (env.TIMON_AGENT!==ctx.agent || env.TIMON_MISSION_ID!==ctx.mission ||
      Object.keys(env).some(k=>/^(?:LD_|DYLD_|PYTHON|GCONV_PATH$|BASH_ENV$|ENV$|NODE_OPTIONS$|NODE_PATH$|TIMON_AIOS_LOCAL_)/i.test(k)))
    throw new Error('AIOS trusted native launcher environment is not isolated');
  if (launch.cmd==='/usr/bin/python3') return launch;
  if (launch.cmd!=='systemd-run') throw new Error('AIOS unexpected outer resource wrapper');
  const args=[...launch.args];
  const cut=args.indexOf('--');
  if (cut<0 || args[cut+1]!=='nice' || args[cut+2]!=='-n' || args[cut+4]!=='ionice' || args[cut+5]!=='-c')
    throw new Error('AIOS unexpected resource wrapper arguments');
  const executable=args[cut+6]==='2' ? cut+9 : cut+7;
  if (args[cut+6]==='2' && (args[cut+7]!=='-n'||args[cut+8]!=='6'))
    throw new Error('AIOS unexpected resource wrapper priority');
  if (args[executable]!=='/usr/bin/python3')
    throw new Error('AIOS resource wrapper lost its protected shim');
  for(const command of ['/usr/bin/systemd-run','/usr/bin/nice','/usr/bin/ionice']) trustedFile(command,16*1024*1024);
  args[cut+1]='/usr/bin/nice';args[cut+4]='/usr/bin/ionice';
  return {cmd:'/usr/bin/systemd-run',args};
}
