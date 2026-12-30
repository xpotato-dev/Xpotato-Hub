import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startServer } from './apps/local-hub/server.mjs';

export * from './apps/local-hub/server.mjs';

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--init') {
    try {
      const { initializeSourceLedger } = await import('./scripts/local-source-init.mjs');
      const result = await initializeSourceLedger();
      console.log(result === 'created' ? '空の台帳を作成しました。' : '既存の台帳を確認しました。変更はありません。');
      console.log('起動: node server.mjs');
    } catch (e) { console.error(e.message); process.exitCode = 1; }
  } else {
    if (args.length && (args.length !== 2 || args[0] !== '--device-profiles' || !args[1])) {
      throw new Error('node server.mjs [--init | --device-profiles <ローカル JSON の絶対パス>]');
    }
    try { await startServer(args[1]); }
    catch (e) {
      if (e.code !== 'ENOENT' || e.path !== fileURLToPath(new URL('./runtime/data/tasks.json', import.meta.url))) throw e;
      console.error('台帳がありません。新規に使う場合: node server.mjs --init');
      process.exitCode = 1;
    }
  }
}
