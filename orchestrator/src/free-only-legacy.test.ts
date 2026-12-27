/** Upgrade of the free-only mark files into the database: reopened on the same home, and every
 * unreadable or failing state refuses to start rather than forget a mark. */
import './test-home.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { importLegacyFreeOnlyMarks, scanLegacyFreeOnlyMarks } from './free-only-legacy.js';

const scratch = () => mkdtempSync(join(tmpdir(), 'timon-free-legacy-'));
const marksDir = (home: string) => join(home, 'strict', 'free-only');
function mark(home: string, ...names: string[]): void {
  mkdirSync(marksDir(home), { recursive: true });
  for (const name of names) writeFileSync(join(marksDir(home), name), '');
}

function daemon(home: string, body: string) {
  return spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e',
    `const { db, dbApi } = await import('./src/db.ts');\n${body}`],
  { env: { ...process.env, TIMON_HOME: home }, encoding: 'utf8', timeout: 60_000 });
}

function schema(): InstanceType<typeof Database> {
  const database = new Database(':memory:');
  database.exec(`CREATE TABLE tasks (id TEXT PRIMARY KEY, mission_id TEXT, free_only);
    CREATE TABLE missions (id TEXT PRIMARY KEY, source_meta TEXT, free_only);
    CREATE TABLE free_only_legacy (kind TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (kind, id));
    INSERT INTO tasks VALUES ('t1', 'm-linked', 0), ('t2', NULL, NULL), ('paid', NULL, 0);
    INSERT INTO missions VALUES ('m1', NULL, 0), ('m-linked', 'not json', 0), ('m-meta', '{"task_id":"t2"}', 'junk'), ('paid', NULL, 0);`);
  return database;
}
const flags = (database: InstanceType<typeof Database>, table: string) =>
  Object.fromEntries((database.prepare(`SELECT id, free_only FROM ${table}`).all() as { id: string; free_only: unknown }[]).map((r) => [r.id, r.free_only]));

test('import: task and mission marks reach their rows and the task\'s missions, repeatably, keeping the files', () => {
  const home = scratch(), database = schema();
  try {
    mark(home, 'task-t1', 'task-t2', 'm1', '.DS_Store', 'task-not-created-yet');
    for (let run = 0; run < 2; run++) assert.equal(importLegacyFreeOnlyMarks(database, home), 4);
    assert.deepEqual(flags(database, 'tasks'), { t1: 1, t2: 1, paid: 0 });
    assert.deepEqual(flags(database, 'missions'), { m1: 1, 'm-linked': 1, 'm-meta': 1, paid: 0 });
    assert.ok(existsSync(join(marksDir(home), 'task-t1')), 'a mark is never removed');
  } finally { database.close(); rmSync(home, { recursive: true, force: true }); }
});

test('import: a write that fails commits nothing and keeps the marks; the retry succeeds', () => {
  const home = scratch(), database = schema();
  try {
    mark(home, 'task-t1', 'm1');
    database.exec(`CREATE TRIGGER boom BEFORE UPDATE ON missions BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`);
    assert.throws(() => importLegacyFreeOnlyMarks(database, home), /disk I\/O error/);
    assert.deepEqual(flags(database, 'tasks'), { t1: 0, t2: null, paid: 0 }, 'rolled back');
    assert.equal((database.prepare('SELECT COUNT(*) AS n FROM free_only_legacy').get() as { n: number }).n, 0);
    database.exec('DROP TRIGGER boom');
    importLegacyFreeOnlyMarks(database, home);
    assert.equal(flags(database, 'missions').m1, 1);
  } finally { database.close(); rmSync(home, { recursive: true, force: true }); }
});

test('scan: no marks is nothing to do; anything that is not a mark is a refusal', () => {
  const cases: ((home: string) => void)[] = [
    (home) => { mkdirSync(join(home, 'strict')); writeFileSync(marksDir(home), 'x'); },
    (home) => writeFileSync(join(home, 'strict'), 'x'),
    (home) => { mkdirSync(join(marksDir(home), 'm1'), { recursive: true }); },
    (home) => mark(home, 'task-'),
    (home) => mark(home, 'bad id'),
  ];
  const empty = scratch();
  try { assert.deepEqual(scanLegacyFreeOnlyMarks(empty), []); } finally { rmSync(empty, { recursive: true, force: true }); }
  for (const corrupt of cases) {
    const home = scratch();
    try { corrupt(home); assert.throws(() => scanLegacyFreeOnlyMarks(home), /does not start/); }
    finally { rmSync(home, { recursive: true, force: true }); }
  }
});

test('reopen: marked rows are free-only when the database next opens, and stay so through a paid model', () => {
  const home = scratch();
  try {
    const created = daemon(home, `
      dbApi.createTask('task-old', 'x', 'a', { backendOverride: 'codex' });
      dbApi.createMission('mission-old', 'a', 'x');
      console.log(db.prepare('SELECT SUM(free_only) AS n FROM (SELECT free_only FROM tasks UNION ALL SELECT free_only FROM missions)').get().n);`);
    assert.equal(created.status, 0, created.stderr);
    assert.equal(created.stdout.trim(), '0');
    mark(home, 'task-task-old', 'mission-old', 'task-later');
    const reopened = daemon(home, `
      dbApi.setTaskLlm('task-old', 'codex', 'gpt-paid');
      dbApi.setMissionLlmOverrides('mission-old', 'codex', 'gpt-paid');
      dbApi.createTask('later', 'x', 'a', { backendOverride: 'codex' });
      console.log(JSON.stringify([dbApi.getTask('task-old').free_only, dbApi.getMission('mission-old').free_only, dbApi.getTask('later').free_only]));`);
    assert.equal(reopened.status, 0, reopened.stderr);
    assert.equal(reopened.stdout.trim(), '[1,1,1]');
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test('reopen: an unreadable mark store stops the daemon before anything can be dispatched', () => {
  const home = scratch();
  try {
    mkdirSync(join(home, 'strict'), { recursive: true });
    writeFileSync(marksDir(home), 'not a folder');
    const run = daemon(home, `console.log('OPENED');`);
    assert.notEqual(run.status, 0);
    assert.doesNotMatch(run.stdout, /OPENED/);
    assert.match(run.stderr, /free-only upgrade/);
  } finally { rmSync(home, { recursive: true, force: true }); }
});
