import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import pins from './pins.json' with { type:'json' };
import { inspectOptionalTools, project } from './probe.mjs';

const cli = fileURLToPath(new URL('./cli.mjs',import.meta.url));
const empty = {state:'unknown',reason:'not-configured'};
test('nothing configured: no probe, no observation and no simulated permission',async()=>{
  assert.deepEqual(await inspectOptionalTools(),{schema:'hub.optional-tools.local.v1',pscope:empty,nbeat:empty});
  const result=JSON.parse(execFileSync(process.execPath,[cli],{encoding:'utf8'}));
  assert.deepEqual(result.nbeat,empty);
  assert.deepEqual(Object.keys(result).sort(),['nbeat','pscope','schema']);
});
test('unknown and missing binaries cannot claim even a known manifest version',{skip:process.platform!=='linux'},async t=>{
  const dir=await mkdtemp(join(process.env.HUB_TEST_PRIVATE_TMPDIR || homedir(),'hub-probe-unit-'));t.after(()=>rm(dir,{recursive:true,force:true}));
  await writeFile(join(dir,'BUILD.json'), JSON.stringify({package_id:pins.pscope.packageId}));
  assert.deepEqual((await inspectOptionalTools({pscopeDir:dir})).pscope,{state:'unknown',reason:'not-found'});
  const file=join(dir,process.platform==='win32'?'pscope.exe':'pscope');
  await writeFile(file,'wrong edition',{mode:0o700});
  const result=await inspectOptionalTools({pscopeDir:dir,nbeatDir:'relative'});
  assert.deepEqual(result.pscope,{state:'unknown',reason:'unrecognized-binary'});
  assert.deepEqual(result.nbeat,{state:'unknown',reason:'invalid-directory'});
  assert.equal(JSON.stringify(result).includes(dir),false);
});
test('CLI rejects unknown, trailing, duplicate and unpaired options without echoing inputs',()=>{
  for(const args of [['--enable'],['some-private-path'],['--nbeat-dir','some-private-path'],
    ['--capacity-dir','some-private-path'],['--pscope-dir','some-private-path','--pscope-dir','twice']]){
    const r=spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});
    assert.equal(r.status,2);assert.equal(r.stdout,'');assert.doesNotMatch(r.stderr,/some-private-path/u);
  }
});
test('unverified native execution policy is explicitly refused without probing',{skip:process.platform==='linux'},async()=>{
  const r=await inspectOptionalTools({pscopeDir:tmpdir(), nbeatDir:tmpdir(), capacityDir:tmpdir()});
  for (const n of ['pscope','nbeat']) assert.deepEqual(r[n],{state:'unknown',reason:'execution-policy-unverified'});
});
test('only the pinned pScope schema is accepted, without a report ID or authority',()=>{
  const s={schema:'permit.status.v1',state:'not-configured',effect_available:false,issuance_available:false};
  assert.equal(project('pscope',s).gate,'not-configured');
  for(const bad of [{...s,reportId:'other'},{...s,issuance_available:true},{...s,effect_available:true},
    {...s,schema:'unrelated.report'}]) assert.equal(project('pscope',bad),null);
});
test('observer and local freshness checks must agree',()=>{
  const o={schema:'endpoint-observation.capacity.v1',scope:'selected-local',scope_ref:'binding',
    observed_at:100,expires_at:130,available_bytes:0};
  const check=(status,fields={},t=101,scope='binding')=>project('nbeat',{status,observation:{...o,...fields}},scope,t);
  assert.equal(check('fresh').capacityState,'fresh');
  for(const status of ['unknown','stale']) assert.equal(check(status).state,'unknown');
  for(const value of [null,-1,1.5,Number.MAX_SAFE_INTEGER+1]) assert.equal(check('fresh',{available_bytes:value}).state,'unknown');
  assert.equal(check('fresh',{},130).state,'unknown');assert.equal(check('fresh',{},99).state,'unknown');
  assert.equal(check('fresh',{},101,'different'),null);assert.equal(check('fresh',{expires_at:131}),null);
});
const real=process.env.HUB_TEST_PINNED_CLI_DIR;
test('canonical local placement is mandatory; original executable restrictions are unchanged',
  {skip:!real||process.platform!=='linux'},async t=>{
  const dir=await mkdtemp(join(process.env.HUB_TEST_PRIVATE_TMPDIR || homedir(),'hub-placement-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const bin=join(dir,'pscope');
  const source=join(real,'pscope','pscope');
  await copyFile(source,bin);await chmod(bin,0o600);
  const r=await inspectOptionalTools({pscopeDir:dir});
  assert.deepEqual(r.pscope,{state:'unknown',reason:'execution-not-permitted'});
  assert.equal((await stat(bin)).mode&0o777,0o600);
  assert.deepEqual(await readFile(bin),await readFile(source));
  const alias=join(dir,'aliased');
  await symlink(join(real,'pscope'),alias,'dir');
  assert.equal((await inspectOptionalTools({pscopeDir:alias})).pscope.reason,'untrusted-placement');
  const shared=join(dir,'shared');await mkdir(shared);await chmod(shared,0o770);
  assert.equal((await inspectOptionalTools({pscopeDir:shared})).pscope.reason,'untrusted-placement');
});
test('real packaged Go binaries: installed CLI checks identities and never returns capacity or scope',{skip:!real},async t=>{
  const selected=await mkdtemp(join(tmpdir(),'hub-selected-'));t.after(()=>rm(selected,{recursive:true,force:true}));
  const r=spawnSync(process.execPath,[cli,'--pscope-dir',join(real,'pscope'),'--nbeat-dir',join(real,'nbeat'),
    '--capacity-dir',selected],{encoding:'utf8',timeout:20000});
  assert.equal(r.status,0);assert.equal(r.stderr,'');
  const data=JSON.parse(r.stdout);
  assert.deepEqual(Object.keys(data).sort(),['nbeat','pscope','schema']);
  if(process.platform!=='linux'){
    for(const n of ['pscope','nbeat']) assert.deepEqual(data[n],{state:'unknown',reason:'execution-policy-unverified'});
    return;
  }
  for(const n of ['pscope','nbeat']){
    const p=pins[n];assert.deepEqual(data[n].build,{packageId:p.packageId,sourceRevision:p.revision,
      binarySha256:p.targets[process.platform+'/'+process.arch]});
  }
  assert.deepEqual(data.pscope,{state:'observed',gate:'not-configured',effectAvailable:false,issuanceAvailable:false,build:data.pscope.build});
  assert.deepEqual(data.nbeat,process.platform==='linux'
    ? {state:'observed',capacityState:'fresh',build:data.nbeat.build}
    : {state:'unknown',reason:'capacity-unavailable',build:data.nbeat.build});
  assert(!r.stdout.includes(selected));assert(!r.stdout.includes(real));
  const missing=await inspectOptionalTools({nbeatDir:join(real,'nbeat'),capacityDir:join(selected,'absent')});
  assert.equal(missing.nbeat.reason,'capacity-unavailable'); assert.deepEqual(missing.pscope,empty);
});
