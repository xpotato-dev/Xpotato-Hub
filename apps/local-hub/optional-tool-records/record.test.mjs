import test from 'node:test';
import assert from 'node:assert/strict';
import { link, mkdir, mkdtemp, readFile, realpath, rename, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { classify, readRecord, sameFile, withBudget } from './record.mjs';

const cli=fileURLToPath(new URL('./cli.mjs',import.meta.url));
const p={schema:'permit.status.v1',state:'not-configured',issuance_available:false,effect_available:false};
const n=(t,status='fresh',num=12345)=>({status,observation:{schema:'endpoint-observation.capacity.v1',
  scope:'selected-local',scope_ref:'abcdef0123456789abcdef0123456789',observed_at:t-3,expires_at:t+27,available_bytes:num}});
const shape=(name,file)=>({schema:'hub.optional-tool-file.v1',product:name,state:'unknown',source:'unverified',file});
const bytes=o=>Buffer.from(JSON.stringify(o));
async function dir(t){const d=await realpath(await mkdtemp(join(tmpdir(),'hub-optional-records-')));
  t.after(()=>rm(d,{recursive:true,force:true}));return d;}
test('valid records stay unknown and only the format is acknowledged; no source data is forwarded',async t=>{
  const where=await dir(t),ts=Math.floor(Date.now()/1000);
  for(const [name,o] of [['pscope',p],['nbeat',n(ts)]]){
    const f=join(where,name+'.json');
    await writeFile(f,'\uFEFF'+JSON.stringify(o,null,2)+'\n');
    const r=spawnSync(process.execPath,[cli,name,f],{encoding:'utf8'});
    assert.equal(r.status,0);assert.equal(r.stderr,'');assert.deepEqual(JSON.parse(r.stdout),shape(name,'recognized'));
    for(const forbid of ['abcdef','12345',where,'binarySha','not-configured','capacityState','issuance_available']){
      assert(!r.stdout.includes(forbid));
    }
  }
});
test('opaque, missing, suspicious, overlarge and wrong named files never become observations',async t=>{
  const where=await dir(t),f=join(where,'pscope.json');
  assert.deepEqual(await readRecord('pscope',f),shape('pscope','not-found'));
  assert.equal((await readRecord('pscope',join(where,'credentials.json'))).file,'invalid-path');
  assert.equal((await readRecord('pscope','pscope.json')).file,'invalid-path');
  for (const [data,reason] of [[Buffer.alloc(0),'invalid-size'],[Buffer.alloc(8193),'invalid-size'],
    [Buffer.from([0xff,0xfe,0xfb]),'invalid-format'],[Buffer.from('not json'),'invalid-format'],
    [Buffer.from(JSON.stringify({...p,effect_available:true})),'invalid-format'],
    [Buffer.from(JSON.stringify(p).replace('{','{"effect_available":true,')),'invalid-format'],
    [bytes({...p,extra:'sensitive'}),'invalid-format']]){
    await writeFile(f,data);assert.equal((await readRecord('pscope',f)).file,reason);
  }
  const r=spawnSync(process.execPath,[cli,'bad','private-secret'],{encoding:'utf8'});
  assert.equal(r.status,2);assert.equal(r.stdout,'');assert(!r.stderr.includes('private-secret'));
});
test('no claims from stale/future files, observer inconsistencies, or untrusted time windows',async t=>{
  const where=await dir(t),f=join(where,'pscope.json'),ms=Date.now(),ts=Math.floor(ms/1000);
  await writeFile(f,bytes(p));
  for(const v of [ms-600000,ms+600000]){
    await utimes(f,new Date(v),new Date(v));assert.equal((await readRecord('pscope',f)).file,'not-current');
  }
  for(const [data,reason] of [[n(ts-500),'not-current'],[n(ts+500),'not-current'],
    [n(ts,'unknown',null),'recognized-no-value'],[n(ts,'unknown',17),'inconsistent-record'],
    [n(ts,'fresh',null),'inconsistent-record'],[n(ts,'stale',4),'not-current'],
    [n(ts,'fresh',-1),'invalid-format'],[n(ts,'fresh',1.25),'invalid-format']]){
    assert.equal(classify('nbeat',bytes(data),ms),reason);
  }
  const x=n(ts);x.observation.scope_ref='wrong';assert.equal(classify('nbeat',bytes(x),ms),'invalid-format');
});
test('linked directories and hardlinks are rejected; no assumptions about the file creator',async t=>{
  const where=await dir(t),base=join(where,'base'),alias=join(where,'alias');
  await mkdir(base);const file=join(base,'pscope.json');await writeFile(file,bytes(p));
  await symlink(base,alias,process.platform==='win32'?'junction':'dir');
  assert.deepEqual(await readRecord('pscope',join(alias,'pscope.json')),shape('pscope','changed-or-linked'));
  const other=join(where,'pscope.json');await link(file,other);
  assert.deepEqual(await readRecord('pscope',other),shape('pscope','changed-or-linked'));
  assert.deepEqual(await readFile(other),bytes(p));
});
test('replacement with the same bytes and length has a different snapshot identity',async t=>{
  const where=await dir(t),a=join(where,'pscope.json'),b=join(where,'old.json');
  await writeFile(a,bytes(p)); const old=await stat(a,{bigint:true});
  await rename(a,b);await writeFile(a,bytes(p));
  const fresh=await stat(a,{bigint:true});
  assert.equal(old.size,fresh.size);assert.equal(sameFile(old,fresh),false);assert.equal(sameFile(fresh,fresh),true);
});

test('depth is bounded before the reader opens or walks an overlong chain',async t=>{
  const where=await dir(t),deep=join(where,...Array(33).fill('a'),'pscope.json');
  assert.equal((await readRecord('pscope',deep)).file,'path-too-deep');
});
test('a stalled asynchronous read returns an unknown timeout; a late continuation is stopped',async()=>{
  let release,continued=false,finished;
  const idle=new Promise(r=>{release=r;});
  const done=new Promise(r=>{finished=r;});
  const out=await withBudget(async check=>{
    try {await idle;check();continued=true;}finally{finished();}
  },()=>shape('nbeat','time-limit'),20);
  assert.deepEqual(out,shape('nbeat','time-limit'));
  release();await done;assert.equal(continued,false);
});
