/** Diagnostic only: a fresh anonymous OpenCode 1.19.5 home can report a
 * quota refusal in its own log while ACP keeps the prompt pending. This
 * signal can only STOP a turn, never authorize, retry, or switch a model.
 *
 * The provider owns the log tree, so never follow its symlinks or open
 * devices/FIFOs. Bind the data inode before launch, walk via directory FDs
 * and read bounded tails; no log body is returned to the daemon/UI.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, opendirSync, readSync } from 'node:fs';
import { join } from 'node:path';

const TAIL_BYTES = 64 * 1024;
const MAX_ENTRIES = 64;
const DIR_FLAGS = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const FILE_FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const QUOTA = 'free usage limit reached (OpenCode provider log; no retry)';

function quotaLine(line: string): boolean {
  return /(?:^|\s)ERROR(?:\s|$)/.test(line)
    && /\b20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d/.test(line)
    && /\bfree usage limit reached\b/i.test(line);
}

export function createOpenCodeQuotaProbe(home: string, providerDirectory: string): () => string | null {
  if (!/^[a-z][a-z0-9-]*$/.test(providerDirectory)) throw new Error('invalid provider log directory');
  const data = join(home, 'data');
  const initial = lstatSync(data);
  if (!initial.isDirectory()) throw new Error('strict provider data directory missing');
  return () => {
    const fds: number[] = [];
    try {
      const root = openSync(data, DIR_FLAGS);
      fds.push(root);
      const info = fstatSync(root);
      if (info.dev !== initial.dev || info.ino !== initial.ino || info.uid !== initial.uid) return null;
      let parent = root;
      for (const name of [providerDirectory, 'log']) {
        const fd = openSync(`/proc/self/fd/${parent}/${name}`, DIR_FLAGS);
        fds.push(fd);
        if (fstatSync(fd).uid !== initial.uid) return null;
        parent = fd;
      }
      const dir = opendirSync(`/proc/self/fd/${parent}`);
      try {
        for (let seen = 0; seen < MAX_ENTRIES; seen++) {
          const entry = dir.readSync();
          if (!entry) break;
          if (!entry.isFile() || !entry.name.endsWith('.log')) continue;
          let file: number | undefined;
          try {
            file = openSync(`/proc/self/fd/${parent}/${entry.name}`, FILE_FLAGS);
            const st = fstatSync(file);
            if (!st.isFile() || st.nlink !== 1 || st.uid !== initial.uid) continue;
            const size = Math.min(st.size, TAIL_BYTES);
            const bytes = Buffer.alloc(size);
            const n = readSync(file, bytes, 0, size, st.size - size);
            if (bytes.subarray(0, n).toString('utf8').split('\n').some(quotaLine)) return QUOTA;
          } catch { /* unavailable or changed log: no invented quota */ }
          finally { if (file !== undefined) closeSync(file); }
        }
      } finally { dir.closeSync(); }
    } catch { /* missing logs, denied/swapped paths: preserve normal ACP timeout */ }
    finally { for (const fd of fds.reverse()) closeSync(fd); }
    return null;
  };
}
