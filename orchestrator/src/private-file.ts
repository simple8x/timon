/** Private, operator-owned files read by the daemon (moved unchanged from
 * strict-cloudflare-route.ts so the Cloudflare route and its AIOS bridge share ONE
 * reading; B31). Every refusal goes through the caller's `refuse`. */
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, normalize } from 'node:path';

export function canonicalPath(p: unknown): p is string { return typeof p === 'string' && isAbsolute(p) && normalize(p) === p && !p.includes('\0'); }

/** Every ancestor is a real directory nobody but root or the daemon user can rewrite
 * (a root-owned sticky directory such as /tmp keeps others from replacing an entry). */
export function ancestorsSafe(path: string, uid: number): boolean {
  for (let dir = dirname(path); ; dir = dirname(dir)) {
    const s = lstatSync(dir);
    if (!s.isDirectory() || s.isSymbolicLink() || (s.uid !== 0 && s.uid !== uid)) return false;
    if ((s.mode & 0o022) && !((s.mode & 0o1000) && s.uid === 0)) return false;
    if (dir === '/') return true;
  }
}

export type FileId = { dev: number; ino: number; size: number; mtimeMs: number };
export type PrivateRead = { text: string; raw: Buffer; id: FileId };
export type Refuse = (reason: string) => never;

export function readPrivate(path: unknown, what: string, opts: { uid: number; owners: readonly number[]; maxBytes: number; noGroupOther: boolean }, refuse: Refuse): PrivateRead {
  if (!canonicalPath(path)) refuse(`${what} path is not canonical and absolute`);
  let fd: number | undefined;
  let refusal: string | null = null;
  try {
    if (realpathSync(path) !== path) refusal = `${what} path goes through a link`;
    else if (!ancestorsSafe(path, opts.uid)) refusal = `${what} sits under a directory others can change`;
    else {
      fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const s = fstatSync(fd);
      if (!s.isFile() || s.nlink !== 1 || !opts.owners.includes(s.uid)) refusal = `${what} is not a single-link file of the expected owner`;
      else if (opts.noGroupOther ? (s.mode & 0o077) : (s.mode & 0o022)) refusal = `${what} permissions are too open`;
      else if (s.size < 1 || s.size > opts.maxBytes) refusal = `${what} size is out of bounds`;
      else {
        const raw = readFileSync(fd);
        if (raw.length !== s.size) refusal = `${what} changed while read`;
        else return { text: new TextDecoder('utf-8', { fatal: true }).decode(raw), raw, id: { dev: s.dev, ino: s.ino, size: s.size, mtimeMs: s.mtimeMs } };
      }
    }
  } catch {
    refusal = `${what} cannot be read safely`;
  } finally { if (fd !== undefined) closeSync(fd); }
  return refuse(refusal ?? `${what} cannot be read safely`);
}

export function sameFile(path: string, id: FileId): boolean {
  try { const s = lstatSync(path); return s.isFile() && s.dev === id.dev && s.ino === id.ino && s.size === id.size && s.mtimeMs === id.mtimeMs; } catch { return false; }
}
