import assert from 'node:assert/strict';
import test from 'node:test';
import { randomUUID } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { PassThrough } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { formalizeOwnerIntake, invalidateIntakeContinuityForRestore } from './intake-owner.mjs';
import { openIntakeStore } from './intake-store.mjs';
import { loadData, writeData } from './storage/store.mjs';

// Only disposable synthetic stores. No production credentials, listeners,
// network, OS permission changes, external restore or authority creation.
const root = realpathSync.native(tmpdir());
const actorId = 'fixture-owner', scopeId = 'fixture-scope';
const read = path => readFileSync(path);
const journal = path => read(path).toString('utf8').trimEnd().split('\n').map(JSON.parse);
const locked = error => error?.status === 409 && /^intake-anchor-locked:/.test(error.message);
const unresolved = error => error?.status === 409 && error.message === 'intake-anchor-unresolved';
const deferred = () => { let resolve, reject; const promise = new Promise((a,b)=>{resolve=a;reject=b}); return {promise,resolve,reject}; };

async function makePair(t) {
  const home = realpathSync.native(mkdtempSync(join(root,'paired-restore-seam-')));
  assert.equal(dirname(home),root);
  t.after(()=>{
    assert.equal(realpathSync.native(home),home);
    assert.equal(dirname(home),root);
    rmSync(home,{recursive:true,force:true});
  });
  const dirs = ['intake','ledger','anchor'].map(name=>join(home,name));
  for(const d of dirs) mkdirSync(d,{mode:0o700});
  const [sqlite,ledger,anchor] = [join(dirs[0],'intake.sqlite'),join(dirs[1],'tasks.json'),join(dirs[2],'continuity.jsonl')];
  const pair = {kind:'pair',intakeId:randomUUID(),ledgerId:randomUUID(),restoreEpoch:randomUUID(),
    intakePath:sqlite,ledgerPath:ledger,ledgerRevision:1};
  const stamp='2026-01-01T00:00:00.000Z';
  await writeData(ledger,{schemaVersion:1,revision:1,seededAt:stamp,updatedAt:stamp,sourceNote:'synthetic',sourceThread:null,
    intakeContinuityId:pair.ledgerId,tasks:[],history:[]});
  const store=openIntakeStore(sqlite);
  let lookup;
  try {
    const candidate=store.capture({actorId,scopeId,commandId:'fixture-command',kind:'self-note',
      text:'Synthetic local restore fixture',sourceRef:null}).candidate;
    assert.ok(candidate.candidateId);
    lookup={actorId,scopeId,candidateId:candidate.candidateId,expectedVersion:1};
    const prepared=store.prepareSelfNote({...lookup,expectedVersion:0},JSON.stringify({
      project:'Synthetic project',title:'Synthetic title',owner:'Fixture owner',nextAction:'Read fixture'}));
    assert.equal(prepared.version,1);
    assert.deepEqual(prepared.missingFields,[]);
  } finally {store.close();}
  const db=new DatabaseSync(sqlite);
  try {
    db.exec('CREATE TABLE intake_continuity_identity (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), pairId TEXT NOT NULL) STRICT');
    db.prepare('INSERT INTO intake_continuity_identity VALUES (1, ?)').run(pair.intakeId);
  } finally {db.close();}
  writeFileSync(anchor,JSON.stringify(pair)+'\n',{flag:'wx',mode:0o600});
  assert.deepEqual(journal(anchor),[pair]);
  assert.equal((await loadData(ledger)).intakeContinuityId,pair.ledgerId);
  return {home,sqlite,ledger,anchor,pair,lookup,lock:anchor+'.lock',oldSqlite:read(sqlite),oldLedger:read(ledger)};
}

function io() {
  const stdin=new PassThrough(),stdout=new PassThrough();
  stdin.isTTY=stdout.isTTY=true;
  let output='';const prompt=deferred();
  stdout.on('data',chunk=>{
    output+=chunk.toString();
    const token=/Confirm ([a-f0-9]{64}): $/.exec(output)?.[1];
    if(token) prompt.resolve(token);
  });
  return {stdin,stdout,prompt:prompt.promise,output:()=>output,
    close(){stdin.destroy();stdout.destroy();}};
}
async function refused(f,matcher) {
  const x=io();
  try {
    await assert.rejects(formalizeOwnerIntake(f.sqlite,f.lookup,{anchorPath:f.anchor,stdin:x.stdin,stdout:x.stdout}),matcher);
    assert.equal(x.output(),'');
  } finally { x.close(); }
}
function compareOld(f) {
  assert.deepEqual(read(f.sqlite),f.oldSqlite);
  assert.deepEqual(read(f.ledger),f.oldLedger);
}
function assertInvalidate(f) {
  assert.equal(existsSync(f.lock),true);
  assert.equal(lstatSync(f.lock).isFile(),true);
  assert.equal(read(f.anchor).toString('utf8').endsWith('\n'),true);
  assert.deepEqual(journal(f.anchor).at(-1),{kind:'invalidated'});
}
async function deadline(p,ms=4000) {
  let timer;try {return await Promise.race([p,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('fixture prompt timeout')),ms)})]);}
  finally {clearTimeout(timer);}
}

test('actual anchor excludes both directions and invalidation survives exact old pair restore',{timeout:12000},async t=>{
  const f=await makePair(t);
  const x=io();
  let contenderCalls=0;
  const formalize=formalizeOwnerIntake(f.sqlite,f.lookup,{anchorPath:f.anchor,stdin:x.stdin,stdout:x.stdout});
  // Capture a pre-prompt reject too; avoid an unhandled rejection while waiting.
  const terminal=formalize.then(value=>({value}),error=>({error}));
  try {
    const token=await deadline(Promise.race([x.prompt,terminal.then(r=>{throw r.error??new Error('formalized without prompt')})]));
    assert.equal(existsSync(f.lock),true);
    await assert.rejects(invalidateIntakeContinuityForRestore(f.anchor,()=>{contenderCalls++;}),locked);
    assert.equal(contenderCalls,0);
    assert.deepEqual(journal(f.anchor),[f.pair]);
    compareOld(f);
    x.stdin.write(token+'\n');
    const result=await deadline(terminal);
    if(result.error) throw result.error;
    assert.equal(result.value,0);
  } finally {x.close();await terminal;}
  assert.equal(existsSync(f.lock),false);
  assert.equal((await loadData(f.ledger)).tasks.length,1);
  const committedLedger=read(f.ledger),committedSqlite=read(f.sqlite);
  assert.notDeepEqual(committedLedger,f.oldLedger);
  assert.notDeepEqual(committedSqlite,f.oldSqlite);
  const committedJournal=journal(f.anchor);
  assert.deepEqual(committedJournal.map(r=>r.kind),['pair','begin','commit']);
  let restoreCalls=0;
  const result=await invalidateIntakeContinuityForRestore(f.anchor,async()=>{
    restoreCalls++;
    assertInvalidate(f);
    assert.deepEqual(journal(f.anchor).slice(0,-1),committedJournal);
    // Both competing paths run during an actual asynchronously held restore.
    await refused(f,locked);
    await assert.rejects(invalidateIntakeContinuityForRestore(f.anchor,()=>{contenderCalls++;}),locked);
    assert.equal(contenderCalls,0);
    assert.equal(existsSync(f.lock),true);
    assert.deepEqual(read(f.ledger),committedLedger);
    assert.deepEqual(read(f.sqlite),committedSqlite);
    // Synthetic local replacement only; the independent anchor is untouched.
    writeFileSync(f.sqlite,f.oldSqlite);
    writeFileSync(f.ledger,f.oldLedger);
    compareOld(f);
    return 'fixture-restored';
  });
  assert.equal(result,'fixture-restored');
  assert.equal(restoreCalls,1);
  assert.equal(existsSync(f.lock),false);
  assert.deepEqual(journal(f.anchor),[...committedJournal,{kind:'invalidated'}]);
  compareOld(f);
  await refused(f,unresolved);
  compareOld(f);
  assert.equal(existsSync(f.lock),false);
  assert.deepEqual(journal(f.anchor),[...committedJournal,{kind:'invalidated'}]);
  assert.equal((await loadData(f.ledger)).tasks.length,0);
  t.diagnostic('actual anchor held in both directions; exact old SQLite/JSON restored; independent invalidation still denies before prompt');
});

test('throwing actual restore callback leaves invalidation and releases only own lock',{timeout:8000},async t=>{
  const f=await makePair(t);
  const marker=new Error('fixture restore failed');
  let calls=0;
  await assert.rejects(invalidateIntakeContinuityForRestore(f.anchor,async()=>{
    calls++;
    assertInvalidate(f);
    await refused(f,locked);
    throw marker;
  }),error=>error===marker);
  assert.equal(calls,1);
  assert.equal(existsSync(f.lock),false);
  assert.deepEqual(journal(f.anchor),[f.pair,{kind:'invalidated'}]);
  compareOld(f);
  await refused(f,unresolved);
  compareOld(f);
  assert.equal(existsSync(f.lock),false);
  assert.deepEqual(journal(f.anchor),[f.pair,{kind:'invalidated'}]);
});

test('path guards refuse missing/relative/nonregular anchor before callback',{timeout:8000},async t=>{
  const f=await makePair(t);
  let calls=0;const operation=()=>{calls++;};
  await assert.rejects(invalidateIntakeContinuityForRestore('relative-anchor.jsonl',operation),
    error=>error?.status===409&&error.message==='intake-continuity-path-invalid');
  await assert.rejects(invalidateIntakeContinuityForRestore(join(dirname(f.anchor),'nonexistent.jsonl'),operation),
    error=>error?.code==='ENOENT');
  await assert.rejects(invalidateIntakeContinuityForRestore(dirname(f.anchor),operation),
    error=>error?.status===409&&error.message==='intake-continuity-path-invalid');
  assert.equal(calls,0);
  assert.deepEqual(journal(f.anchor),[f.pair]);
  compareOld(f);
  assert.equal(existsSync(f.lock),false);
});
