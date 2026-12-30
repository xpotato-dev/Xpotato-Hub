import assert from 'node:assert/strict';
import test from 'node:test';
import { cp, mkdir, mkdtemp, readFile, readdir, rm, rmdir, stat, symlink, unlink, writeFile, realpath } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { seed } from './fixture.mjs';

const project = fileURLToPath(new URL('../', import.meta.url));
test('fresh checkout: explicit init, existing ledger, then a loopback Hub without other services', {timeout:45000}, async t => {
  const parent = await realpath(tmpdir());
  const scratch = await mkdtemp(join(parent,'hub-source-first-'));
  t.after(async () => {
    if (dirname(await realpath(scratch)) !== parent || !basename(scratch).startsWith('hub-source-first-')) throw new Error('unexpected cleanup target');
    await rm(scratch,{recursive:true,force:true});
  });
  const root = join(scratch,'checkout'); await mkdir(root);
  for (const path of ['server.mjs','package.json','apps/local-hub','apps/local-runner','public','project-overview','packages','third_party',
      'scripts/local-source-init.mjs','scripts/data.mjs']) {
    await cp(join(project,path),join(root,path),{recursive:true,filter:p=>basename(p)!=='node_modules'&&basename(p)!=='.git'});
  }
  const env=Object.fromEntries(['PATH','SystemRoot','TEMP','TMP','TMPDIR','LANG'].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
  function start(args,more) {
    const p=spawn(process.execPath,args,{cwd:root,env:{...env,...more},windowsHide:true});
    let out='',err='';p.stdout.setEncoding('utf8').on('data',x=>out+=x);p.stderr.setEncoding('utf8').on('data',x=>err+=x);
    const closed=once(p,'close').then(([code])=>({code,out,err}));
    return {p,closed,out:()=>out};
  }
  const run=args=>start(args,{}).closed;
  const db=join(root,'runtime/data/tasks.json'); const dir=dirname(db);
  await t.test('bare startup gives instructions and creates nothing',async()=>{
    const r=await run(['server.mjs']);assert.equal(r.code,1);assert.match(r.err,/node server\.mjs --init/);
    assert.notEqual((await run(['server.mjs','--init','--data','x'])).code,0);
    await assert.rejects(stat(join(root,'runtime')),{code:'ENOENT'});
  });
  await t.test('previous checkout process record or role log blocks init, unrelated development files do not',async()=>{
    const runtime=join(root,'runtime'); await mkdir(runtime);
    const registry=join(runtime,'processes.json');await writeFile(registry,'old process record');
    const refuse=async()=>{const r=await run(['server.mjs','--init']);assert.equal(r.code,1);assert.match(r.err,/旧台帳/);await assert.rejects(stat(dir),{code:'ENOENT'});};
    await refuse();assert.equal(await readFile(registry,'utf8'),'old process record');await unlink(registry);
    const logs=join(runtime,'logs');await mkdir(logs);
    for(const name of ['local.stdout.log','local.stderr.log','view.stdout.log','view.stderr.log']){
      const log=join(logs,name);await writeFile(log,'original');await refuse();assert.equal(await readFile(log,'utf8'),'original');await unlink(log);
    }
    // Configuration and unrelated development files may legitimately be present before first start.
    await mkdir(join(runtime,'config'));await writeFile(join(runtime,'config','prepare.txt'),'ready');
    await writeFile(join(logs,'developer.log'),'keep');await writeFile(join(runtime,'build.stamp'),'keep');
  });
  await t.test('six concurrent initializers create once, publish a complete empty ledger, and start no jobs',async()=>{
    const results=await Promise.all(Array.from({length:6},()=>run(['server.mjs','--init'])));
    for(const r of results)if(r.code!==0){assert.equal(r.code,1);assert.match(r.err,/ロック/);}
    assert.equal(results.filter(r=>r.out.includes('作成しました')).length,1);
    const v=JSON.parse(await readFile(db,'utf8'));assert.deepEqual(Object.keys(v).sort(),
      ['schemaVersion','revision','seededAt','updatedAt','sourceNote','sourceThread','tasks','history'].sort());
    assert.equal(v.revision,1);assert.deepEqual(v.tasks,[]);assert.deepEqual(v.history,[]);
    assert.deepEqual(await readdir(dir),['tasks.json']);
    assert.equal((await run(['scripts/data.mjs','validate'])).code,0);
  });
  await t.test('missing ledger plus existing backup, abandoned lock or pending write requires recovery',async()=>{
    await unlink(db);
    const backups=join(dir,'backups');await mkdir(backups);const old=join(backups,'revision-8-record.json');await writeFile(old,'old');
    let r=await run(['server.mjs','--init']);assert.equal(r.code,1);assert.match(r.err,/旧台帳/);
    await assert.rejects(stat(db),{code:'ENOENT'});assert.equal(await readFile(old,'utf8'),'old');
    await unlink(old);r=await run(['server.mjs','--init']);assert.equal(r.code,1);await rmdir(backups);
    const tmp=db+'.dead.tmp';await writeFile(tmp,'preserve');r=await run(['server.mjs','--init']);assert.equal(r.code,1);
    assert.equal(await readFile(tmp,'utf8'),'preserve');await unlink(tmp);
    const lock=db+'.lock';await writeFile(lock,'old-lock');r=await run(['server.mjs','--init']);assert.equal(r.code,1);assert.match(r.err,/ロック/);
    assert.equal(await readFile(lock,'utf8'),'old-lock');await assert.rejects(stat(db),{code:'ENOENT'});await unlink(lock);
    const {withLedgerLock}=await import(pathToFileURL(join(root,'apps/local-hub/storage/store.mjs')));
    await withLedgerLock(db,async()=>{
      const before=await readFile(lock,'utf8');r=await run(['server.mjs','--init']);assert.equal(r.code,1);assert.match(r.err,/ロック/);
      assert.equal(await readFile(lock,'utf8'),before);await assert.rejects(stat(db),{code:'ENOENT'});
    });
    assert.equal((await run(['server.mjs','--init'])).code,0);
  });
  async function loopback(expect) {
    const probe=net.createServer();probe.listen(0,'127.0.0.1');await once(probe,'listening');
    const {port}=probe.address();await new Promise(ok=>probe.close(ok));
    const k=start(['server.mjs'],{PORT:String(port)});
    try{
      for(let n=0;n<150&&!k.out().includes('http://')&&k.p.exitCode===null;n++)await new Promise(ok=>setTimeout(ok,20));
      assert.match(k.out(),/loopback only|localhost:/);
      const base='http://127.0.0.1:'+port;
      for(const endpoint of ['/project/','/api/tasks','/project/ui-source.json']){
        const r=await fetch(base+endpoint);assert.equal(r.status,200,endpoint);
        if(endpoint==='/api/tasks')assert.deepEqual((await r.json()).tasks.map(task=>task.id),expect);else await r.arrayBuffer();
      }
    }finally{if(k.p.exitCode===null)k.p.kill();await k.closed;}
  }
  await t.test('actual empty Hub and populated Hub both serve the original ledger',async()=>{
    await loopback([]);const existing=JSON.stringify(seed,null,1);await writeFile(db,existing);
    const r=await run(['server.mjs','--init']);assert.equal(r.code,0,r.err);assert.match(r.out,/変更はありません/);
    await loopback(seed.tasks.map(task=>task.id));assert.equal(await readFile(db,'utf8'),existing);
  });
  await t.test('invalid existing file is kept byte for byte; a directory or parent redirection is refused',async()=>{
    await writeFile(db,'invalid');assert.equal((await run(['server.mjs','--init'])).code,1);assert.equal(await readFile(db,'utf8'),'invalid');
    await unlink(db);await mkdir(db);assert.equal((await run(['server.mjs','--init'])).code,1);
    await rmdir(db);await rmdir(dir);
    const target=join(scratch,'other');await mkdir(target);
    await symlink(target,dir,process.platform==='win32'?'junction':'dir');
    try{assert.equal((await run(['server.mjs','--init'])).code,1);assert.deepEqual(await readdir(target),[]);}finally{await unlink(dir);}
  });
});
