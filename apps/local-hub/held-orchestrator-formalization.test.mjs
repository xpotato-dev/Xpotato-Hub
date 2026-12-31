import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { openResidentBriefSource } from './mcp/resident-brief-source.mjs';
import { createHeldOrchestratorFormalization, openOrchestratorBriefStore } from './orchestrator-intake.mjs';
import { invalidateIntakeContinuityForRestore } from './intake-owner.mjs';
import { loadData, localProjectId, writeData } from './storage/store.mjs';
import { digest } from './domain/workflow.mjs';

// Test-only authority/leases for the same real persisted synthetic files.
// No listener, network, provider, real account, Runner, or host activation.
const root=realpathSync.native(tmpdir());
const project='Synthetic held formalization',projectId=localProjectId(project);
const residentId='fixture-resident',actorId='fixture-orchestrator',approverId='fixture-approver',commandId='fixture-command',grantRef='fixture-grant';
const brief={projectId,commandId,title:'Synthetic request',objective:'Verify the same held pair'};
const actor={kind:'agent',role:'orchestrator',id:actorId,projectId};
const req=Object.freeze({fixture:'resident'}),context=Object.freeze({fixture:'separate-publication'});
const start=Date.now(),until=start+60000,clock=()=>start;
const sha=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const receiptId=sha(['orchestrator-receipt-v1',actorId,projectId,commandId]);
const taskId='intake-task-'+receiptId.slice(0,32);
const input={actorId,projectId,commandId,receiptId};
const deny=error=>[403,409].includes(error?.status);
const lockDeny=error=>error?.status===409&&/^intake-anchor-locked:/.test(error.message);
const freshCounters=()=>({canonicalAcquires:0,canonicalReleases:0,approvalCalls:0,publicationAcquires:0,publicationReleases:0,
  standingCalls:0,publishChecks:0,restoreCallbacks:0});

async function fixture(t,{legacy=false}={}) {
  const home=realpathSync.native(mkdtempSync(join(root,'held-formalization-fixture-')));
  assert.equal(dirname(home),root);
  const owned=[];
  t.after(()=>{
    for(const db of owned) if(db.isOpen) db.close();
    assert.equal(realpathSync.native(home),home);
    assert.equal(dirname(home),root);
    rmSync(home,{recursive:true,force:true});
  });
  const dirs=['intake','ledger','anchor'].map(name=>join(home,name));
  for(const d of dirs) mkdirSync(d,{mode:0o700});
  const intakePath=join(dirs[0],'intake.sqlite'),ledgerPath=join(dirs[1],'tasks.json'),anchorPath=join(dirs[2],'continuity.jsonl');
  const pair={kind:'pair',intakeId:randomUUID(),ledgerId:randomUUID(),restoreEpoch:randomUUID(),intakePath,ledgerPath,ledgerRevision:1};
  const stamp='2026-01-01T00:00:00.000Z';
  await writeData(ledgerPath,{schemaVersion:1,revision:1,seededAt:stamp,updatedAt:stamp,sourceNote:'synthetic',sourceThread:null,
    intakeContinuityId:pair.ledgerId,tasks:[],history:[]});
  const counts=freshCounters(),events=[];
  let db,mode='',armed=false,active=true,selectedDb,canonicalHeld=false,canonicalCurrent=true,publishHeld=false,claimed={};
  function scopeHeld() {
    if(legacy) return;
    assert.equal(db.isTransaction,true);
    assert.equal(existsSync(anchorPath+'.lock'),true);
  }
  const residentDependencies={authenticate:x=>x===req?{kind:'dot',id:residentId,projectId}:null,clock,
    async resolvePolicy(scope){
      if(armed){scopeHeld();counts.standingCalls++;
        if(mode==='standing'){await Promise.resolve();active=false;}
        if(mode==='canonical-standing'){await Promise.resolve();canonicalCurrent=false;}}
      return scope===projectId?{projectId,residentId,orchestratorId:actorId,grantRef,notBeforeMs:start-1000,expiresAtMs:until}:null;
    }};
  let resident=openResidentBriefSource(intakePath,residentDependencies,{create:true});
  let captured;
  try {captured=await resident.record(req,brief);} finally {resident.close();}
  const resolveStanding=async selector=>{
    const source=openResidentBriefSource(intakePath,residentDependencies,{create:false});
    try {return await source.resolveStanding(selector);}finally{source.close();}
  };
  let store=openOrchestratorBriefStore(intakePath,{resolveStanding,now:clock},{create:true,requireResidentHandoff:true});
  try {assert.deepEqual(await store.acceptBrief(actor,brief),{receiptId,projectId,state:'pending',dispatchAuthorized:false});}
  finally {store.close();}
  db=new DatabaseSync(intakePath);owned.push(db);selectedDb=db;
  db.exec('CREATE TABLE intake_continuity_identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1),pairId TEXT NOT NULL) STRICT');
  db.prepare('INSERT INTO intake_continuity_identity VALUES(1,?)').run(pair.intakeId);
  writeFileSync(anchorPath,JSON.stringify(pair)+'\n',{flag:'wx',mode:0o600});
  const baseline={sqlite:readFileSync(intakePath),ledger:readFileSync(ledgerPath),anchor:readFileSync(anchorPath)};
  const contentHash=sha(['orchestrator-brief-v1',projectId,captured.sourceRef,brief.title,brief.objective]);
  function checkSubject(subject,binding) {
    assert.equal(subject.actorId,actorId);assert.equal(subject.projectId,projectId);
    assert.equal(subject.commandId,commandId);assert.equal(subject.receiptId,receiptId);
    assert.equal(subject.residentId,residentId);assert.equal(subject.sourceRef,captured.sourceRef);
    assert.equal(subject.grantRef,grantRef);assert.equal(subject.contentHash,contentHash);
    assert.equal(sha(subject),binding);
    if(subject.canonical) {
      assert.deepEqual(subject.canonical,{project,ledgerId:pair.ledgerId,restoreEpoch:pair.restoreEpoch,expectedRevision:1,
        taskId,commandId:'intake-create-'+receiptId.slice(0,32)});
    }
  }
  const deps={residentDependencies,now:clock,
    async verifyCandidateApproval(proof,subject,binding) {
      scopeHeld();counts.approvalCalls++;
      assert.equal(proof,context);checkSubject(subject,binding);
      if(mode==='approval'){await Promise.resolve();active=false;}
      return {purpose:subject.purpose,projectId,binding,expiresAtMs:until,current:()=>true,
        ...(subject.canonical?{approverId}:{})};
    },
    async holdCanonical(proof,selected) {
      scopeHeld();assert.equal(proof,context);assert.deepEqual(selected,input);assert.equal(canonicalHeld,false);
      canonicalHeld=true;canonicalCurrent=true;counts.canonicalAcquires++;events.push('canonical.acquire');
      if(mode==='canonical'){await Promise.resolve();active=false;}
      if(mode==='ledger-drift'){
        const data=await loadData(ledgerPath);
        await writeData(ledgerPath,{...data,intakeContinuityId:randomUUID()});
      }
      return {path:ledgerPath,project,ledgerId:pair.ledgerId,restoreEpoch:pair.restoreEpoch,expectedRevision:1,
        current:()=>canonicalHeld&&canonicalCurrent,...claimed,async release(){
          scopeHeld();assert.equal(canonicalHeld,true);assert.equal(publishHeld,false);
          if(!legacy) await assert.rejects(invalidateIntakeContinuityForRestore(anchorPath,()=>{counts.restoreCallbacks++;}),lockDeny);
          canonicalHeld=false;counts.canonicalReleases++;events.push('canonical.release');
          if(mode==='lost-ack') active=false;
        }};
    },
    async holdPublication(proof,subject,binding) {
      scopeHeld();assert.equal(proof,context);checkSubject(subject,binding);assert.equal(canonicalHeld,true);assert.equal(publishHeld,false);
      publishHeld=true;counts.publicationAcquires++;events.push('publication.acquire');
      if(mode==='publication'){await Promise.resolve();active=false;}
      return {purpose:subject.purpose,projectId,binding,current(){
        scopeHeld();counts.publishChecks++;
        if(mode==='before-publish'&&counts.publishChecks===2) active=false;
        return publishHeld;
      },async release(){
        scopeHeld();assert.equal(canonicalHeld,true);assert.equal(publishHeld,true);
        if(!legacy) await assert.rejects(invalidateIntakeContinuityForRestore(anchorPath,()=>{counts.restoreCallbacks++;}),lockDeny);
        publishHeld=false;counts.publicationReleases++;events.push('publication.release');
      }};
    }};
  const selection={anchorPath,intakePath,ledgerPath,intakeId:pair.intakeId,ledgerId:pair.ledgerId,restoreEpoch:pair.restoreEpoch,
    database:db,requireDatabase:()=>selectedDb,current:()=>active};
  const api=createHeldOrchestratorFormalization(db,deps,selection);
  armed=true;
  const setMode=x=>{mode=x;};
  const closed=()=>{
    assert.equal(db.isOpen,true);assert.equal(db.isTransaction,false);
    assert.equal(existsSync(anchorPath+'.lock'),false);
    assert.equal(canonicalHeld,false);assert.equal(publishHeld,false);
    assert.equal(counts.canonicalAcquires,counts.canonicalReleases);
    assert.equal(counts.publicationAcquires,counts.publicationReleases);
    assert.equal(counts.restoreCallbacks,0);
    assert.deepEqual(readFileSync(intakePath),baseline.sqlite);
  };
  const unchanged=()=>{closed();assert.deepEqual(readFileSync(ledgerPath),baseline.ledger);assert.deepEqual(readFileSync(anchorPath),baseline.anchor);};
  return {db,owned,pair,selection,api,deps,resolveStanding,baseline,captured,counts,events,closed,unchanged,
    setMode,claim:x=>{claimed=x;},choose:x=>{selectedDb=x;},restoreCurrent:()=>{active=true;},revoke:()=>{active=false;}};
}
const formalize=f=>f.api.formalizeBriefCandidate(context,input);
async function assertTask(f) {
  const data=await loadData(f.selection.ledgerPath);
  assert.equal(data.tasks.length,1);assert.equal(data.tasks[0].id,taskId);
  assert.equal(data.tasks[0].title,brief.title);assert.equal(data.tasks[0].nextAction,brief.objective);
  assert.equal(data.workflow.commands.length,1);assert.equal(data.workflow.items.length,0);
  const row=data.workflow.commands[0];
  assert.equal(row.operation,'task.create');assert.equal(row.actorId,approverId);assert.equal(row.taskId,taskId);
  assert.equal(row.runId,null);assert.equal(row.fence,null);assert.equal(row.residentBrief.receiptId,receiptId);
  assert.equal(row.residentBrief.sourceRef,f.captured.sourceRef);assert.equal(row.residentBrief.ledgerId,f.pair.ledgerId);
  assert.equal(row.residentBrief.restoreEpoch,f.pair.restoreEpoch);assert.equal(row.hash,digest(row.residentBrief));
  return data;
}

test('same borrowed actual resident/receipt, one task, exact replay, no dispatch or extra publication',{timeout:8000},async t=>{
  const f=await fixture(t);
  assert.deepEqual(Object.keys(f.api).sort(),['formalizeBriefCandidate','prepareBriefCandidate']);
  const prepared=await f.api.prepareBriefCandidate(context,input);
  assert.equal(prepared.state,'prepared');assert.equal(prepared.canonicalTaskCreated,false);assert.equal(prepared.dispatchAuthorized,false);
  f.unchanged();
  const first=await formalize(f);
  assert.equal(first.taskId,taskId);assert.equal(first.replay,false);assert.equal(first.dispatchAuthorized,false);
  const settled=await assertTask(f);
  assert.deepEqual(f.events,['canonical.acquire','publication.acquire','publication.release','canonical.release']);
  f.closed();assert.equal(f.counts.publicationAcquires,1);
  const replay=await formalize(f);
  assert.equal(replay.replay,true);assert.equal(replay.taskId,first.taskId);assert.equal(replay.revision,first.revision);
  assert.equal(replay.dispatchAuthorized,false);assert.deepEqual(await loadData(f.selection.ledgerPath),settled);
  assert.equal(f.counts.publicationAcquires,1);assert.equal(f.counts.canonicalAcquires,2);f.closed();
  assert.deepEqual(readFileSync(f.selection.anchorPath),f.baseline.anchor);
});

test('actual locked canonical identity drift after advisory read denies new and replay before approval',{timeout:8000},async t=>{
  for(const replay of [false,true]){
    const f=await fixture(t);
    if(replay) await formalize(f);
    const before=await loadData(f.selection.ledgerPath),approvals=f.counts.approvalCalls,pubs=f.counts.publicationAcquires;
    f.setMode('ledger-drift');
    await assert.rejects(formalize(f),deny);
    const actual=await loadData(f.selection.ledgerPath);
    assert.notEqual(actual.intakeContinuityId,before.intakeContinuityId);
    assert.deepEqual(actual,{...before,intakeContinuityId:actual.intakeContinuityId});
    assert.equal(f.counts.approvalCalls,approvals);assert.equal(f.counts.publicationAcquires,pubs);f.closed();
  }
});

test('different SQLite object or selection and claimed lease path/id/epoch/project deny',{timeout:8000},async t=>{
  const f=await fixture(t),other=new DatabaseSync(f.selection.intakePath);f.owned.push(other);
  assert.equal(other.location('main'),f.db.location('main'));
  assert.throws(()=>createHeldOrchestratorFormalization(other,f.deps,f.selection),TypeError);
  assert.throws(()=>createHeldOrchestratorFormalization(f.db,{...f.deps,resolveStanding:()=>null},f.selection),TypeError);
  f.choose(other);await assert.rejects(formalize(f),deny);assert.equal(other.isTransaction,false);f.choose(f.db);
  for(const changed of [{path:join(f.selection.ledgerPath,'not-ledger')},{ledgerId:randomUUID()},{restoreEpoch:randomUUID()},{project:'wrong project'}]){
    f.claim(changed);await assert.rejects(formalize(f),deny);
  }
  assert.equal(f.counts.approvalCalls,0);assert.equal(f.counts.publicationAcquires,0);
  f.unchanged();
});

test('guard revocation at each actual await and synchronous beforePublish denies and releases',{timeout:12000},async t=>{
  for(const mode of ['canonical','standing','approval','publication','before-publish']){
    const f=await fixture(t);f.setMode(mode);
    await assert.rejects(formalize(f),deny);
    if(mode==='before-publish') assert.equal(f.counts.publishChecks,2);
    const acquired=['publication','before-publish'].includes(mode)?1:0;
    assert.equal(f.counts.publicationAcquires,acquired);
    assert.equal(f.counts.publicationReleases,acquired);
    f.unchanged();
  }
});

test('independent canonical lease revokes during actual resident standing await before approval',{timeout:8000},async t=>{
  const f=await fixture(t);
  f.setMode('canonical-standing');
  await assert.rejects(formalize(f),deny);
  assert.equal(f.selection.current(),true);
  assert.equal(f.counts.standingCalls,1);
  assert.equal(f.counts.approvalCalls,0);
  assert.equal(f.counts.publicationAcquires,0);
  assert.equal(f.counts.publicationReleases,0);
  assert.equal(f.counts.canonicalAcquires,1);
  assert.equal(f.counts.canonicalReleases,1);
  f.unchanged();
});

test('revoked await on existing replay never grants publication or duplicates; retained API rechecks scope',{timeout:8000},async t=>{
  const f=await fixture(t);await formalize(f);const settled=await assertTask(f);
  f.setMode('approval');
  await assert.rejects(formalize(f),deny);
  assert.equal(f.counts.publicationAcquires,1);
  const before=f.counts.canonicalAcquires;
  await assert.rejects(formalize(f),deny);
  assert.equal(f.counts.canonicalAcquires,before);
  assert.deepEqual(await loadData(f.selection.ledgerPath),settled);f.closed();
});

test('actual held lock survives release; postcommit lost ACK is not rollback; invalidated pair cannot replay',{timeout:8000},async t=>{
  const f=await fixture(t);f.setMode('lost-ack');
  await assert.rejects(formalize(f),deny);
  const settled=await assertTask(f); // The actual publication committed before release revoked the scope.
  assert.deepEqual(f.events,['canonical.acquire','publication.acquire','publication.release','canonical.release']);
  f.closed();
  f.setMode('');f.restoreCurrent();
  const replay=await formalize(f);
  assert.equal(replay.replay,true);assert.equal(f.counts.publicationAcquires,1);
  assert.deepEqual(await loadData(f.selection.ledgerPath),settled);f.closed();
  await invalidateIntakeContinuityForRestore(f.selection.anchorPath,()=>true);
  const invalidated=readFileSync(f.selection.anchorPath),before=f.counts.canonicalAcquires;
  await assert.rejects(formalize(f),deny);
  assert.equal(f.counts.canonicalAcquires,before);assert.deepEqual(readFileSync(f.selection.anchorPath),invalidated);
  assert.deepEqual(await loadData(f.selection.ledgerPath),settled);f.closed();
});

test('legacy plain path opener works without opt-in, no anchor acquisition',{timeout:8000},async t=>{
  const f=await fixture(t,{legacy:true});
  const store=openOrchestratorBriefStore(f.selection.intakePath,{resolveStanding:f.resolveStanding,now:clock,
    verifyCandidateApproval:f.deps.verifyCandidateApproval,holdCanonical:f.deps.holdCanonical,holdPublication:f.deps.holdPublication},
    {create:false,requireResidentHandoff:true});
  try {
    assert.equal((await store.prepareBriefCandidate(context,input)).state,'prepared');
    assert.equal((await store.formalizeBriefCandidate(context,input)).replay,false);
    assert.equal((await store.formalizeBriefCandidate(context,input)).replay,true);
    assert.equal(existsSync(f.selection.anchorPath+'.lock'),false);
    assert.deepEqual(readFileSync(f.selection.anchorPath),f.baseline.anchor);
  } finally {store.close();}
  await assertTask(f);f.closed();
});
