import assert from 'node:assert/strict';
import test from 'node:test';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { openResidentBriefSource, createResidentBriefSource } from './mcp/resident-brief-source.mjs';
import { withHeldIntakePair, invalidateIntakeContinuityForRestore } from './intake-owner.mjs';
import { readHeldIntakeContinuity } from './intake-store.mjs';
import { loadData, localProjectId, writeData } from './storage/store.mjs';

// Synthetic caller owns each connection. No network, production scope, approval,
// publication, Runner, or authority is supplied by the held read helper.
const root=realpathSync.native(tmpdir());
const project='Synthetic held pair', projectId=localProjectId(project);
const actorId='fixture-orchestrator',residentId='fixture-resident',commandId='fixture-command';
const request=Object.freeze({fixture:true}), start=Date.now();
const deps={authenticate:input=>input===request?{kind:'dot',id:residentId,projectId}:null,
  resolvePolicy:scope=>scope===projectId?{projectId,residentId,orchestratorId:actorId,
    grantRef:'fixture-grant',notBeforeMs:start-1000,expiresAtMs:start+60000}:null,clock:()=>start};
const input={projectId,commandId,title:'Synthetic request',objective:'Verify held read only'};
const selector={actorId,projectId,commandId};
const denied = error => error?.status === 409;

async function fixture(t,{identity=true,pairMismatch=false,ledgerMismatch=false}={}) {
  const home=realpathSync.native(mkdtempSync(join(root,'held-pair-fixture-')));
  assert.equal(dirname(home),root);
  const owned=[];
  t.after(()=>{
    for(const db of owned) if(db.isOpen) db.close();
    assert.equal(realpathSync.native(home),home);
    assert.equal(dirname(home),root);
    rmSync(home,{recursive:true,force:true});
  });
  const dirs=['intake','ledger','anchor'].map(name=>join(home,name));
  for(const path of dirs) mkdirSync(path,{mode:0o700});
  const intakePath=join(dirs[0],'intake.sqlite'),ledgerPath=join(dirs[1],'tasks.json'),anchorPath=join(dirs[2],'continuity.jsonl');
  const pair={kind:'pair',intakeId:randomUUID(),ledgerId:randomUUID(),restoreEpoch:randomUUID(),intakePath,ledgerPath,ledgerRevision:1};
  const stamp='2026-01-01T00:00:00.000Z';
  await writeData(ledgerPath,{schemaVersion:1,revision:1,seededAt:stamp,updatedAt:stamp,
    sourceNote:'synthetic',sourceThread:null,intakeContinuityId:ledgerMismatch?randomUUID():pair.ledgerId,tasks:[],history:[]});
  // Legacy opener performs only its existing initialization and record semantics.
  const legacy=openResidentBriefSource(intakePath,deps,{create:true});
  let saved;
  try {saved=await legacy.record(request,input);assert.equal((await legacy.resolveStanding(selector)).sourceRef,saved.sourceRef);}
  finally {legacy.close();}
  const db=new DatabaseSync(intakePath);owned.push(db);
  if(identity){
    db.exec('CREATE TABLE intake_continuity_identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1),pairId TEXT NOT NULL) STRICT');
    db.prepare('INSERT INTO intake_continuity_identity VALUES(1,?)').run(pairMismatch?randomUUID():pair.intakeId);
  }
  writeFileSync(anchorPath,JSON.stringify(pair)+'\n',{flag:'wx',mode:0o600});
  let current=true, chosen=db;
  const selection={anchorPath,intakePath,ledgerPath,intakeId:pair.intakeId,ledgerId:pair.ledgerId,restoreEpoch:pair.restoreEpoch,
    database:db,requireDatabase:()=>chosen,current:()=>current};
  const baseline={sqlite:readFileSync(intakePath),ledger:readFileSync(ledgerPath),anchor:readFileSync(anchorPath)};
  const assertUnchanged=({anchor=true}={})=>{
    assert.deepEqual(readFileSync(intakePath),baseline.sqlite);
    assert.deepEqual(readFileSync(ledgerPath),baseline.ledger);
    if(anchor) assert.deepEqual(readFileSync(anchorPath),baseline.anchor);
    assert.equal(db.isOpen,true);
    assert.equal(db.isTransaction,false);
    assert.equal(existsSync(anchorPath+'.lock'),false);
  };
  return {home,db,pair,selection,saved,baseline,assertUnchanged,owned,
    choose(value){chosen=value;},revoke(){current=false;}};
}

test('exact borrowed paired read snapshot resolves persisted resident; legacy opener unchanged', {timeout:8000},async t=>{
  const f=await fixture(t);
  let retained;
  const result=await withHeldIntakePair(f.selection,async guard=>{
    retained=guard;
    assert.deepEqual(Object.keys(guard).sort(),['assertCurrent','verifyCanonical']);
    assert.equal(f.db.isTransaction,true);
    assert.equal(existsSync(f.selection.anchorPath+'.lock'),true);
    assert.equal(guard.assertCurrent(),true);
    assert.equal(guard.verifyCanonical(await loadData(f.pair.ledgerPath)),true);
    assert.equal(readHeldIntakeContinuity(f.db).pairId,f.pair.intakeId);
    // Caller already owns the exact DB, helper does not expose it.
    const held=createResidentBriefSource(f.db,deps,{create:false});
    assert.equal(Object.hasOwn(held,'close'),false);
    const standing=await held.resolveStanding(selector);
    assert.equal(standing.sourceRef,f.saved.sourceRef);
    assert.equal(standing.residentHandoff.commandId,commandId);
    let competing=0;
    await assert.rejects(invalidateIntakeContinuityForRestore(f.selection.anchorPath,()=>{competing++;}),denied);
    await assert.rejects(withHeldIntakePair(f.selection,()=>{competing++;}),denied);
    assert.equal(competing,0);
    assert.equal(guard.assertCurrent(),true);
    return standing.sourceRef;
  });
  assert.equal(result,f.saved.sourceRef);
  assert.throws(()=>retained.assertCurrent(),denied);
  assert.throws(()=>readHeldIntakeContinuity(f.db),/snapshot required/);
  f.assertUnchanged();
  const legacy=openResidentBriefSource(f.pair.intakePath,deps,{create:false});
  try {assert.equal((await legacy.resolveStanding(selector)).sourceRef,f.saved.sourceRef);}
  finally {legacy.close();}
  f.assertUnchanged();
});

test('same-path different SQLite object, wrong generation and wrong host paths deny before operation', {timeout:8000},async t=>{
  const f=await fixture(t);
  const other=new DatabaseSync(f.pair.intakePath);f.owned.push(other);
  let calls=0;const op=()=>{calls++;};
  assert.notEqual(other,f.db);
  assert.equal(other.location('main'),f.db.location('main'));
  f.choose(other);
  await assert.rejects(withHeldIntakePair(f.selection,op),denied);
  assert.equal(other.isTransaction,false);f.choose(f.db);
  for(const changed of [
    {restoreEpoch:randomUUID()},{intakeId:randomUUID()},{ledgerId:randomUUID()},
    {ledgerPath:join(f.home,'unexpected.json')},
  ]) await assert.rejects(withHeldIntakePair({...f.selection,...changed},op),denied);
  assert.equal(calls,0);f.assertUnchanged();
});

test('wrong persisted SQLite or JSON identity and absent identity deny without recreating', {timeout:8000},async t=>{
  for(const opts of [{pairMismatch:true},{ledgerMismatch:true},{identity:false}]){
    const f=await fixture(t,opts);
    let calls=0;
    await assert.rejects(withHeldIntakePair(f.selection,()=>{calls++;}));
    assert.equal(calls,0);f.assertUnchanged();
    if(opts.identity===false) assert.equal(f.db.prepare("SELECT 1 FROM sqlite_schema WHERE name='intake_continuity_identity'").get(),undefined);
  }
});

test('pending and invalidated journal deny; no pair recreation or borrowed close', {timeout:8000},async t=>{
  const f=await fixture(t);
  let calls=0;const op=()=>{calls++;};
  const anchor=f.selection.anchorPath;
  writeFileSync(anchor,JSON.stringify({kind:'begin'})+'\n',{flag:'a'});
  const pending=readFileSync(anchor);
  await assert.rejects(withHeldIntakePair(f.selection,op),denied);
  assert.deepEqual(readFileSync(anchor),pending);
  f.assertUnchanged({anchor:false});
  // Independent fixture reset only, then real invalidation API. No operation
  // on an actual deployment and no reactivation of the invalidated generation.
  writeFileSync(anchor,f.baseline.anchor);
  assert.equal(await invalidateIntakeContinuityForRestore(anchor,()=>true),true);
  const invalidated=readFileSync(anchor);
  await assert.rejects(withHeldIntakePair(f.selection,op),denied);
  assert.deepEqual(readFileSync(anchor),invalidated);
  assert.equal(calls,0);f.assertUnchanged({anchor:false});
});

test('borrowed existing transaction remains owned; revocation or callback throw releases only helper snapshot', {timeout:8000},async t=>{
  const f=await fixture(t);
  let calls=0;
  f.db.exec('BEGIN');
  try {
    await assert.rejects(withHeldIntakePair(f.selection,()=>{calls++;}),denied);
    assert.equal(f.db.isTransaction,true);
    assert.equal(existsSync(f.selection.anchorPath+'.lock'),false);
  } finally {f.db.exec('ROLLBACK');}
  assert.equal(calls,0);f.assertUnchanged();
  const marker=new Error('fixture callback failure');
  await assert.rejects(withHeldIntakePair(f.selection,()=>{throw marker;}),e=>e===marker);
  f.assertUnchanged();
  let later;
  await assert.rejects(withHeldIntakePair(f.selection,async guard=>{
    later=guard;await Promise.resolve();f.revoke();
  }),denied);
  assert.throws(()=>later.assertCurrent(),denied);
  f.assertUnchanged();
});
