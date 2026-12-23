import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,readdirSync,rmSync,rmdirSync,unlinkSync,realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {verifyPackage,commandPlan} from './entry.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const fakeManifest=(root,files)=>{
 const rows=Object.entries(files).map(([path,body])=>{writeFileSync(join(root,path),body);return {path,size:Buffer.byteLength(body),sha256:sha(body),executable:false};});
 writeFileSync(join(root,'manifest.json'),JSON.stringify({schema:'hub.addon.manifest.v1',stage:'private-unpublished',sourceRevision:'a'.repeat(40),files:rows}));
};
test('Existing Runner static guard and optional source dependency graphs close separately',()=>{
 // Both builders use VM modules solely to inspect the static dependency graph.
 // Keep the flag confined to the verifier's test subprocess, as in the Runner SEA test.
 const runner=new URL('../runner/assets.mjs',import.meta.url).href;
 const addon=new URL('./assets.mjs',import.meta.url).href;
 const result=spawnSync(process.execPath,['--experimental-vm-modules','--input-type=module','-e',
  `import {verifyRunnerAssets} from ${JSON.stringify(runner)}; import {verifyAddonAssets} from ${JSON.stringify(addon)}; verifyRunnerAssets(); verifyAddonAssets();`,
 ],{encoding:'utf8',timeout:10000});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
});
test('Local optional source package verifies manifest and refuses extra, changed or missing data',()=>{
 const root=realpathSync.native(mkdtempSync(join(tmpdir(),'addon-manifest-')));
 try{
  fakeManifest(root,{'one.txt':'one'});assert.equal(verifyPackage(root).files,1);
  writeFileSync(join(root,'one.txt'),'two');assert.throws(()=>verifyPackage(root));
  writeFileSync(join(root,'one.txt'),'one');mkdirSync(join(root,'unexpected'));assert.throws(()=>verifyPackage(root));
  rmdirSync(join(root,'unexpected'));writeFileSync(join(root,'extra.txt'),'extra');assert.throws(()=>verifyPackage(root));
  unlinkSync(join(root,'extra.txt'));unlinkSync(join(root,'one.txt'));assert.throws(()=>verifyPackage(root));
 }finally{rmSync(root,{recursive:true,force:true});}
});
test('Unconfigured or unsupported entry never plans an execution, explicit fixed routes only',()=>{
 const outer=realpathSync.native(mkdtempSync(join(tmpdir(),'addon-plan-'))),root=join(outer,'package'),data=join(outer,'data');
 mkdirSync(root);mkdirSync(data);const db=join(data,'db.sqlite');writeFileSync(db,'synthetic only');
 const missing=join(data,'missing.json'),capacity=data;
 const state=join(data,'state');mkdirSync(state);const certs=['ca','client-cert','client-key'].map(n=>join(data,n));for(const f of certs)writeFileSync(f,'not a credential');
 const cfg=join(data,'base.json');writeFileSync(cfg,JSON.stringify({url:'https://127.0.0.1:48444',caFile:certs[0],certFile:certs[1],keyFile:certs[2],stateDir:state}));
 try{
  for(const cmd of ['arithmetic-run','git-run','codex-read'])assert.throws(()=>commandPlan(root,[cmd,missing,db,'work','attempt'],'win32','x64'));
  for(const cmd of ['runner-join','runner-status','runner-fingerprint'])assert.throws(()=>commandPlan(root,[cmd,missing],'win32','x64'));
  assert.throws(()=>commandPlan(root,['diagnose',capacity],'darwin','x64'));
  assert.throws(()=>commandPlan(root,['run',missing],'win32','x64'));
  assert.throws(()=>commandPlan(root,['watch',missing],'win32','x64'));
  assert.throws(()=>commandPlan(root,['hub-init',db],'win32','x64'));
  for(const [name,cmd] of [['runner-join','cooperative-join'],['runner-status','cooperative-peer-status'],['runner-fingerprint','cooperative-fingerprint']]){
   const planned=commandPlan(root,[name,cfg],'win32','x64');assert.equal(planned.argv[2],cmd);
  }
  const diag=commandPlan(root,['diagnose-capacity-preview',capacity],'win32','x64');
  assert.equal(diag.exe,process.execPath);assert.ok(diag.argv.includes('--nbeat-capacity-preview'));
  assert.throws(()=>commandPlan(root,['diagnose-capacity-preview',capacity],'linux','x64'));
  const registration=commandPlan(root,['git-register',db,'work','attempt'],'win32','x64');
  assert.equal(registration.argv[2],'cooperative-git-register');
  assert.ok(registration.argv[0].endsWith('hub.mjs'));
 }finally{rmSync(outer,{recursive:true,force:true});}
});
test('Built package actual local help/verify and absent config HOLD do not touch any account or task', {skip:!process.env.HUB_ADDON_TEST_DIR},()=>{
 const root=realpathSync.native(process.env.HUB_ADDON_TEST_DIR);
 const ver=verifyPackage(root);
 const start=args=>spawnSync(process.execPath,[join(root,'addon.mjs'),...args],{encoding:'utf8',timeout:15000});
 const check=start(['verify']);assert.equal(check.status,0,check.stderr);
 assert.equal(JSON.parse(check.stdout).files,ver.files);
 const help=start(['--help']);assert.equal(help.status,0);assert.ok(help.stdout.includes('codex-read'));
 const missing=join(tmpdir(),'missing-addon-config-'+Date.now()+'.json');
 for(const args of [['runner-join',missing],['codex-read',missing,missing,'work','attempt'],['not-a-command'],['bootstrap']]){
  const r=start(args);assert.equal(r.status,3);assert.equal(JSON.parse(r.stdout).state,'hold');
 }
 const direct=spawnSync(process.execPath,[join(root,'apps/local-runner/cli.mjs'),missing,'cooperative-join'],{encoding:'utf8',timeout:5000});
 assert.equal(direct.status,3);assert.equal(JSON.parse(direct.stdout).state,'hold');
 assert.deepEqual(verifyPackage(root),ver);
});
