import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openHub } from './storage.mjs';
import { openDatabase } from './sqlite.mjs';

function databasePath(t) {
  const root = mkdtempSync(join(tmpdir(), 'hub-sqlite-bootstrap-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return join(root, 'queue.sqlite');
}

test('atomic bootstrap rolls back earlier DDL when later DDL fails', t => {
  const path = databasePath(t);
  assert.throws(() => openDatabase(path, 'CREATE TABLE first (id INTEGER); INVALID SQL;', { atomicSchema: true }), /near "INVALID"/u);
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='first'").get().n, 0);
  } finally { db.close(); }
});

test('atomic bootstrap retains FULL and existing rows across reopen', t => {
  const path = databasePath(t);
  for (const iteration of [0, 1]) {
    const db = openDatabase(path, 'CREATE TABLE IF NOT EXISTS record (id INTEGER PRIMARY KEY);', { atomicSchema: true });
    try {
      assert.equal(db.prepare('PRAGMA synchronous').get().synchronous, 2);
      if (!iteration) db.exec('INSERT INTO record VALUES (42);');
      assert.equal(db.prepare('SELECT id FROM record').get().id, 42);
    } finally { db.close(); }
  }
});

test('legacy hub migrates and opens through its existing read-only entry', t => {
  const path = databasePath(t);
  const legacy = new DatabaseSync(path);
  try {
    legacy.exec(`CREATE TABLE tasks (
      work_id TEXT PRIMARY KEY, runner TEXT NOT NULL, brief TEXT NOT NULL, attempt_id TEXT NOT NULL UNIQUE,
      claim_receipt TEXT, started_at INTEGER, result TEXT, completed_at INTEGER
    ) STRICT; INSERT INTO tasks(work_id,runner,brief,attempt_id) VALUES('legacy','runner','brief','attempt');`);
  } finally { legacy.close(); }
  openHub(path).close();
  openHub(path, Date.now, { existing: true, readOnly: true }).close();
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    assert.equal(db.prepare('SELECT work_id FROM tasks').get().work_id, 'legacy');
    const columns = db.prepare("SELECT name FROM pragma_table_info('tasks')").all().map(({name}) => name);
    assert.ok(columns.includes('reconciliation') && columns.includes('expired_at_ms'));
  } finally { db.close(); }
});
