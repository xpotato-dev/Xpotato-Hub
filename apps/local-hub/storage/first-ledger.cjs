'use strict';
// One embedded/source product module. Built-in dependencies only; neither reads a backup nor decides recovery.
const { link, lstat, mkdir, open, readdir, realpath, unlink } = require('node:fs/promises');
const { basename, dirname, join, normalize } = require('node:path');
const { randomUUID } = require('node:crypto');
const process = require('node:process');

// Cross-process exclusive creation. A crashed process leaves a fail-closed lock;
// there is deliberately no time-based deletion or automatic takeover.
async function withLedgerLock(path, operation) {
  await mkdir(dirname(path), { recursive: true });
  let lock;
  try { lock = await open(`${path}.lock`, 'wx'); }
  catch (e) {
    if (e.code === 'EEXIST') throw Object.assign(new Error('原本がロックされています。再読込してください。残留lockは所有process停止を確認してから手動回復'), { status: 409 });
    throw e;
  }
  try {
    await lock.writeFile(JSON.stringify({ pid: process.pid, at: new Date().toISOString() }) + '\n', 'utf8'); await lock.sync();
    return await operation();
  } finally { await lock.close(); await unlink(`${path}.lock`); }
}

async function destinationExists(path) {
  try { await lstat(path); return true; }
  catch (e) { if (e.code === 'ENOENT') return false; throw e; }
}

// Only the checkout's documented run.ps1 outputs prove previous operation.
// A bare configuration or unrelated development log is not an operating record.
async function previousCheckoutRun(path) {
  const dir = dirname(path), runtime = dirname(dir);
  if (basename(path).toLowerCase() !== 'tasks.json' || basename(dir).toLowerCase() !== 'data' ||
      basename(runtime).toLowerCase() !== 'runtime') return false;
  if (await destinationExists(join(runtime, 'processes.json'))) return true;
  const logDir = join(runtime, 'logs');
  let entry;
  try { entry = await lstat(logDir); } catch (e) { if (e.code === 'ENOENT') return false; throw e; }
  if (!entry.isDirectory() || entry.isSymbolicLink()) return true;
  const names = await readdir(logDir);
  return names.some(name => /^(?:local|view)\.(?:stdout|stderr)\.log$/i.test(name));
}

function priorLedgerError() {
  return Object.assign(new Error('旧台帳の痕跡があります。空の台帳は作成しません。バックアップと元の台帳を確認してください。'), {code:'HUB_PRIOR_LEDGER'});
}

// Source checkout uses this before creating a missing data directory; the guarded
// publication below repeats it while holding the same lock as ordinary writes.
async function checkCheckoutRecovery(path) {
  if (!await destinationExists(path) && await previousCheckoutRun(path)) throw priorLedgerError();
}

async function createFreshLedger(path) {
  const dir = dirname(path);
  const parent = await lstat(dir);
  if (!parent.isDirectory() || parent.isSymbolicLink() || normalize(dir) !== await realpath(dir)) {
    throw new Error('台帳には実在する通常のデータディレクトリを指定してください。');
  }
  if (await destinationExists(path)) return 'exists';
  return withLedgerLock(path, async () => {
    if (await destinationExists(path)) return 'exists';
    await checkCheckoutRecovery(path);
    if ((await readdir(dir)).some(name => name !== basename(path) + '.lock')) throw priorLedgerError();
    return createEmpty(dir, path);
  });
}

async function createEmpty(dir, path) {
  const now = new Date().toISOString();
  const blank = { schemaVersion: 1, revision: 1, seededAt: now, updatedAt: now,
    sourceNote: '', sourceThread: null, tasks: [], history: [] };
  const temp = join(dir, '.init-' + randomUUID() + '.tmp');
  const f = await open(temp, 'wx', 0o600);
  try {
    try { await f.writeFile(JSON.stringify(blank, null, 2) + '\n', 'utf8'); await f.sync(); }
    finally { await f.close(); }
    // Atomic create-only publication on NTFS, APFS and ordinary Linux filesystems.
    // A competing initializer can see only a complete file. Never fall back to replacing it.
    try { await link(temp, path); }
    catch (e) {
      if (e.code === 'EEXIST') return 'exists';
      if (['ENOTSUP', 'EOPNOTSUPP', 'EPERM'].includes(e.code)) {
        throw new Error('台帳を安全に作成できません。権限またはファイルシステムのハードリンク対応を確認してください。');
      }
      throw e;
    }
    return 'created';
  } finally { await unlink(temp); }
}

module.exports = Object.freeze({ withLedgerLock, createFreshLedger, checkCheckoutRecovery });
