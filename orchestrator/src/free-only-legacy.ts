/** Upgrade of the free-only marks written as files (`<home>/strict/free-only/<mission id>` and
 * `task-<task id>`) into the database. Run while the database opens, before anything can be
 * dispatched or change model. One transaction, repeatable at every start; the files are never
 * removed. Anything unreadable or unexpected throws: the daemon does not start, nothing is sent. */
import { lstatSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { Database } from 'better-sqlite3';

const ID = /^[A-Za-z0-9_-]{1,128}$/;
export type LegacyMark = { kind: 'mission' | 'task'; id: string };

function refuse(reason: string): never {
  throw new Error(`free-only upgrade: ${reason}; Timon does not start, so that no paid request can be made`);
}

function statOrNull(path: string): ReturnType<typeof lstatSync> | null {
  try { return lstatSync(path); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    refuse(`${path} cannot be inspected (${(error as NodeJS.ErrnoException).code ?? 'unknown error'})`);
  }
}

export function scanLegacyFreeOnlyMarks(home: string): LegacyMark[] {
  let dir = home;
  for (const part of ['strict', 'free-only']) {
    dir = join(dir, part);
    const st = statOrNull(dir);
    if (!st) return [];
    if (!st.isDirectory()) refuse(`${dir} is not a plain folder`);
  }
  let names: string[];
  try { names = readdirSync(dir); } catch { refuse(`${dir} cannot be read`); }
  // Dot files are the desktop's (`.DS_Store`): no id starts with a dot.
  return names.filter((name) => !name.startsWith('.')).map((name) => {
    const task = name.startsWith('task-');
    const id = task ? name.slice('task-'.length) : name;
    if (!ID.test(id) || !statOrNull(join(dir, name))?.isFile()) refuse(`${join(dir, name)} is not a free-only mark`);
    return { kind: task ? 'task' as const : 'mission' as const, id };
  });
}

/** Needs the `free_only` columns and the `free_only_legacy` table. */
export function importLegacyFreeOnlyMarks(database: Database, home: string): number {
  const marks = scanLegacyFreeOnlyMarks(home);
  if (!marks.length) return 0;
  database.transaction(() => {
    // Kept even without a row: one written later under this id is free-only too (triggers).
    const keep = database.prepare(`INSERT OR IGNORE INTO free_only_legacy (kind, id) VALUES (?, ?)`);
    for (const mark of marks) keep.run(mark.kind, mark.id);
    database.exec(`
      UPDATE tasks SET free_only = 1 WHERE free_only IS NOT 1 AND id IN (SELECT id FROM free_only_legacy WHERE kind = 'task');
      UPDATE missions SET free_only = 1 WHERE free_only IS NOT 1 AND (
        id IN (SELECT id FROM free_only_legacy WHERE kind = 'mission')
        OR id IN (SELECT mission_id FROM tasks WHERE free_only = 1 AND mission_id IS NOT NULL)
        OR CASE WHEN json_valid(source_meta) THEN json_extract(source_meta, '$.task_id') END
           IN (SELECT id FROM tasks WHERE free_only = 1));
    `);
  }).immediate();
  return marks.length;
}
