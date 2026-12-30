// Source-checkout entry only; never run on ordinary startup or from the SEA installer.
import { lstat, mkdir, open, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import firstLedger from '../apps/local-hub/storage/first-ledger.cjs';
import { loadData } from '../apps/local-hub/storage/store.mjs';

async function directory(parent, name) {
  const path = join(parent, name);
  try { await mkdir(path, { mode: 0o700 }); }
  catch (e) { if (e.code !== 'EEXIST') throw e; }
  const entry = await lstat(path);
  if (!entry.isDirectory() || entry.isSymbolicLink() || await realpath(path) !== path) {
    throw new Error('初期化先はチェックアウト内の通常のディレクトリにしてください。');
  }
  return path;
}

async function existing(path) {
  let entry;
  try { entry = await lstat(path); } catch (e) { if (e.code === 'ENOENT') return false; throw e; }
  if (!entry.isFile() || entry.isSymbolicLink() || await realpath(path) !== path) {
    throw new Error('既存の台帳が通常ファイルでないため変更しません。');
  }
  // Read from the opened file; never repair, replace or migrate an existing ledger.
  const f = await open(path, 'r');
  try {
    const opened = await f.stat();
    if (!opened.isFile() || opened.dev !== entry.dev || opened.ino !== entry.ino) throw new Error('changed');
    await loadData(f);
  } catch { throw new Error('既存の台帳を検証できません。上書きはしていません。'); }
  finally { await f.close(); }
  return true;
}

export async function initializeSourceLedger() {
  const root = await realpath(fileURLToPath(new URL('../', import.meta.url)));
  const runtime = await directory(root, 'runtime');
  const path = join(runtime, 'data', 'tasks.json');
  try { await lstat(join(runtime, 'data')); }
  catch (e) { if (e.code !== 'ENOENT') throw e; await firstLedger.checkCheckoutRecovery(path); }
  await directory(runtime, 'data');
  const result = await firstLedger.createFreshLedger(path);
  if (result === 'exists' && !await existing(path)) throw new Error('検証前に台帳が移動されました。再度確認してください。');
  return result;
}
