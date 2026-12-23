import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createOrchestratorIntake, openOrchestratorBriefStore } from './orchestrator-intake.mjs';

const principal = { id: 'orch-1', kind: 'agent', role: 'orchestrator' };
const brief = { projectId: 'project-one', commandId: 'cmd-1', title: '  要件を整理する ', objective: '重複  を整理する' };
const standing = { actorId: principal.id, projectId: brief.projectId, action: 'brief-intake',
  sourceRef: 'trusted-ref-1', grantRef: 'grant-1', notBeforeMs: 1, expiresAtMs: 100 };
function fixture(t, dependencies = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'hub-brief-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const file = join(directory, 'intake.sqlite');
  const open = ({ create = false, ...override } = {}) => openOrchestratorBriefStore(file, {
    resolveStanding: async request => {
      assert.deepEqual(request, { actorId: principal.id, projectId: brief.projectId, commandId: brief.commandId });
      return standing;
    },
    now: () => 40, ...dependencies, ...override,
  }, { create });
  return { open, file };
}

test('persist sanitized receipt, stable replay after reopen, and never convey dispatch authority', async t => {
  const { open, file } = fixture(t);
  assert.equal(open(), null);
  let store = open({ create: true });
  const first = await store.acceptBrief(principal, brief);
  store.close();
  store = open();
  try {
    assert.deepEqual(first, { receiptId: first.receiptId, projectId: 'project-one', state: 'pending', dispatchAuthorized: false });
    assert.match(first.receiptId, /^[a-f0-9]{64}$/);
    assert.deepEqual(await store.acceptBrief(principal, { ...brief, title: '要件を整理する', objective: '重複 を整理する' }), first);
    await assert.rejects(store.acceptBrief(principal, { ...brief, title: 'another' }), { status: 409 });
    const db = new DatabaseSync(file, { readOnly: true });
    try {
      const row = db.prepare('SELECT title,objective,sourceRef FROM intake_orchestrator_brief').all();
      assert.deepEqual(row.map(value => ({ ...value })), [{ title: '要件を整理する', objective: '重複 を整理する', sourceRef: 'trusted-ref-1' }]);
      const tables = db.prepare('SELECT name FROM sqlite_schema WHERE type = ?').all('table');
      assert.deepEqual(tables.map(table => table.name), ['intake_orchestrator_brief']);
    } finally { db.close(); }
  } finally { store.close(); }
});

test('reject spoofed identity, privilege fields, control characters and wrong host scope', async t => {
  const { open } = fixture(t, { resolveStanding: async () => ({ ...standing, projectId: 'project-two' }) });
  const store = open({ create: true });
  try {
    await assert.rejects(store.acceptBrief({ ...principal, role: 'worker' }, brief), { status: 403 });
    for (const extra of [{ actorId: 'owner' }, { sourceRef: 'spoof-ref' }, { dispatchAuthorized: true }])
      await assert.rejects(store.acceptBrief(principal, { ...brief, ...extra }), { status: 400 });
    await assert.rejects(store.acceptBrief(principal, { ...brief, title: 'abc\u202Edef' }), { status: 400 });
    await assert.rejects(store.acceptBrief(principal, brief), { status: 403 });
  } finally { store.close(); }
});

test('check grant expiry again at commit, and never replay from another source reference', async t => {
  const { open } = fixture(t);
  let clock = [90, 100];
  let store = open({ create: true, now: () => clock.shift() });
  try {
    await assert.rejects(store.acceptBrief(principal, brief), { status: 403 });
  } finally { store.close(); }
  store = open();
  try { await store.acceptBrief(principal, brief); }
  finally { store.close(); }
  store = open({ resolveStanding: async () => ({ ...standing, sourceRef: 'different-ref' }) });
  try { await assert.rejects(store.acceptBrief(principal, brief), { status: 409 }); }
  finally { store.close(); }
});


test('recover lost response using only project and command; reject expired and changed-source lookups', async t => {
  const { open } = fixture(t);
  const selector = { projectId: brief.projectId, commandId: brief.commandId };
  let store = open({ create: true });
  let accepted;
  try {
    await assert.rejects(store.readBriefReceipt(principal, selector), { status: 404 });
    accepted = await store.acceptBrief(principal, brief);
  } finally { store.close(); }
  store = open();
  try {
    assert.deepEqual(await store.readBriefReceipt(principal, selector), accepted);
    await assert.rejects(store.readBriefReceipt({ ...principal, role: 'resident' }, selector), { status: 403 });
    await assert.rejects(store.readBriefReceipt(principal, { ...selector, runId: 'none' }), { status: 400 });
  } finally { store.close(); }
  for (const [override, status, requester = principal] of [
    [{ now: () => 100 }, 403],
    [{ resolveStanding: async () => ({ ...standing, sourceRef: 'different-source' }) }, 404],
    [{ resolveStanding: async ({ actorId }) => ({ ...standing, actorId }) }, 404, { ...principal, id: 'other-orchestrator' }],
  ]) {
    store = open(override);
    try {
      await assert.rejects(store.readBriefReceipt(requester, selector), { status });
    } finally { store.close(); }
  }
});

test('lost ACK recovery checks expiry after the standing lookup resumes', async () => {
  const db = new DatabaseSync(':memory:');
  let time = 40;
  let expireAfterLookup = false;
  try {
    const acceptBrief = createOrchestratorIntake(db, {
      resolveStanding: async () => standing,
      now: () => {
        if (expireAfterLookup) queueMicrotask(() => { time = standing.expiresAtMs; });
        return time;
      },
    }, { create: true });
    const accepted = await acceptBrief(principal, brief);
    const selector = { projectId: brief.projectId, commandId: brief.commandId };
    assert.deepEqual(await acceptBrief.readBriefReceipt(principal, selector), accepted);
    expireAfterLookup = true;
    await assert.rejects(acceptBrief.readBriefReceipt(principal, selector), { status: 403 });
  } finally { db.close(); }
});

test('replacing the standing grant cannot read or replay a durable receipt with identical source and content', async t => {
  let active = standing;
  const { open, file } = fixture(t, { resolveStanding: async () => active });
  const selector = { projectId: brief.projectId, commandId: brief.commandId };
  let store = open({ create: true });
  const accepted = await store.acceptBrief(principal, brief);
  store.close();
  store = open();
  try {
    assert.deepEqual(await store.readBriefReceipt(principal, selector), accepted);
    assert.deepEqual(await store.acceptBrief(principal, brief), accepted);
    active = { ...standing, grantRef: 'grant-2' };
    await assert.rejects(store.readBriefReceipt(principal, selector), { status: 404 });
    await assert.rejects(store.acceptBrief(principal, brief), { status: 409 });
    const db = new DatabaseSync(file, { readOnly: true });
    try {
      assert.deepEqual(db.prepare('SELECT grantRef FROM intake_orchestrator_brief').all()
        .map(row => row.grantRef), [standing.grantRef]);
    } finally { db.close(); }
  } finally { store.close(); }
});

test('prepares only the exact resident receipt for a separate current approver', async () => {
  const db = new DatabaseSync(':memory:');
  try {
    const selector = { actorId:principal.id, projectId:brief.projectId, commandId:brief.commandId };
    const approver = {};
    const linked = {...standing,residentHandoff:{
      sourceRef:standing.sourceRef,residentId:'resident',projectId:brief.projectId,
      commandId:brief.commandId,orchestratorId:principal.id,title:brief.title,objective:brief.objective,
    }};
    let live = linked, at = 40, mode = 'ok', approved = true;
    const intake = createOrchestratorIntake(db,{
      resolveStanding:()=>live, now:()=>at,
      verifyCandidateApproval(context,subject,binding) {
        if (context!==approver) return null;
        assert.equal(subject.projectId,brief.projectId);
        assert.equal(subject.sourceRef,standing.sourceRef);
        assert.equal(subject.grantRef,standing.grantRef);
        assert.match(subject.contentHash,/^[a-f0-9]{64}$/u);
        if (mode==='replacement') live = {...linked,grantRef:'replacement'};
        if (mode==='different-content') live = {...linked,residentHandoff:{...linked.residentHandoff,objective:'Different'}};
        return {purpose:subject.purpose,projectId:subject.projectId,binding:mode==='mismatch'?'different':binding,
          expiresAtMs:60,current:()=>approved};
      },
    },{create:true,requireResidentHandoff:true});
    const receipt = await intake(principal,brief);
    const request = {...selector,receiptId:receipt.receiptId};
    const { prepareBriefCandidate:prepare } = intake;
    const result = await prepare(approver,request);
    assert.deepEqual(result,{kind:'resident-brief-candidate/v1',projectId:brief.projectId,receiptId:receipt.receiptId,
      binding:result.binding,expiresAtMs:60,state:'prepared',canonicalTaskCreated:false,dispatchAuthorized:false});
    assert.deepEqual(await prepare(approver,request),result);
    await assert.rejects(prepare({scope:'owner.self.read'},request),{status:403});
    await assert.rejects(prepare(principal,request),{status:403});
    await assert.rejects(prepare(approver,{...request,projectId:'different'}),{status:403});
    await assert.rejects(prepare(approver,{...request,receiptId:'f'.repeat(64)}),{status:403});
    for (const scenario of ['mismatch','replacement','different-content']) {
      mode=scenario;
      await assert.rejects(prepare(approver,request));
      live=linked;
    }
    mode='ok'; approved=false;
    await assert.rejects(prepare(approver,request),{status:403});
    approved=true; at=60;
    await assert.rejects(prepare(approver,request),{status:403});
    at=40;
    assert.deepEqual(await intake.readBriefReceipt(principal,{
      projectId:brief.projectId,commandId:brief.commandId
    }),receipt);
    assert.throws(()=>db.prepare('SELECT * FROM intake_self_note_reservation').all(),/no such table/u);
  } finally { db.close(); }
});

test('formalizes one held resident receipt atomically, without authorizing its execution',async t=>{
  const { loadData,localProjectId,writeData } = await import('./storage/store.mjs');
  const dir=mkdtempSync(join(tmpdir(),'resident-formalization-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  const path=join(dir,'hub.json'),project='Independent fixture',projectId=localProjectId(project);
  const now=new Date().toISOString();
  await writeData(path,{schemaVersion:1,revision:1,seededAt:now,updatedAt:now,sourceNote:'synthetic',
    sourceThread:null,history:[],tasks:[]});
  const input={...brief,projectId};
  const grant={...standing,projectId,residentHandoff:{
    sourceRef:standing.sourceRef,residentId:'resident',projectId,commandId:input.commandId,
    orchestratorId:principal.id,title:input.title,objective:input.objective,
  }};
  const approver={}, context={};
  let held=false, live=true, current=true, clock=40, epoch='restore-one', revision=1;
  let loss, publishChecks=0, publicationHeld=false, allowed=true, wrongBinding=false;
  let requestRevocation=false, revoked=false, queued, commitAtRelease;
  const staged = () => readdirSync(dir).some(name=>name.startsWith('hub.json.') && name.endsWith('.tmp'));
  const intake=createOrchestratorIntake(db,{
    now:()=>clock,resolveStanding:()=>live ? grant : null,
    holdCanonical(proof) {
      if(proof!==approver || held) return null;
      held=true;
      return {path,project,ledgerId:'ledger-one',restoreEpoch:epoch,expectedRevision:revision,
        current() {
          if (loss==='expiry' && staged()) { publishChecks++; clock=60; }
          return held && current;
        },release(){assert.ok(held);held=false;}};
    },
    holdPublication(proof,subject,binding) {
      if (proof!==approver || !held || publicationHeld || !allowed || revoked) return null;
      publicationHeld=true;
      return {purpose:subject.purpose,projectId,binding:wrongBinding?'other-binding':binding,
        current() {
          if (requestRevocation && staged() && !queued) {
            // The fixture supervisor starts revocation during real file staging.
            // It cannot acknowledge the revocation until the held publish releases.
            queued=Promise.withResolvers();
            assert.equal(revoked,false);
          }
          return publicationHeld && !revoked;
        },
        async release() {
          assert.equal(held,true);
          assert.equal(publicationHeld,true);
          publicationHeld=false;
          if (queued && !revoked) {
            commitAtRelease=(await loadData(path)).revision;
            revoked=true;
            queued.resolve();
          }
        }};
    },
    verifyCandidateApproval(proof,subject,binding) {
      if(proof!==approver || !held || revoked) return null;
      assert.equal(subject.purpose,'formalize-resident-brief-candidate/v1');
      return {purpose:subject.purpose,projectId,binding,expiresAtMs:60,
        approverId:'separate-approver',current(){
          if (loss==='revoked' && staged()) { publishChecks++; return false; }
          return held&&current;
        }};
    },
  },{create:true,requireResidentHandoff:true});
  const pending=await intake(principal,input);
  const select={actorId:principal.id,projectId,commandId:input.commandId,receiptId:pending.receiptId};
  const formalize=intake.formalizeBriefCandidate;
  const unfenced=createOrchestratorIntake(db,{
    now:()=>clock,resolveStanding:()=>grant,
    verifyCandidateApproval(){throw Error('no approval callback without a publication fence');},
    holdCanonical(){throw Error('no canonical lease without a publication fence');},
  },{requireResidentHandoff:true});
  await assert.rejects(unfenced.formalizeBriefCandidate(approver,select),{status:403});
  assert.deepEqual((await loadData(path)).tasks,[]);
  await assert.rejects(formalize(context,select),{status:403});
  await assert.rejects(formalize(principal,select),{status:403});
  revision=2;
  await assert.rejects(formalize(approver,select),{status:409});
  assert.equal((await loadData(path)).revision,1);
  revision=1;
  for (const how of ['expiry','revoked']) {
    loss=how;
    await assert.rejects(formalize(approver,select),{status:403});
    assert.equal(publishChecks,how==='expiry'?1:2);
    assert.equal(clock,how==='expiry'?60:40);
    assert.equal((await loadData(path)).revision,1);
    assert.deepEqual((await loadData(path)).tasks,[]);
    assert.equal(held,false);
    assert.equal(staged(),false);
    assert.equal(readdirSync(join(dir,'backups')).length,0);
    clock=40;
  }
  loss=undefined;
  allowed=false;
  await assert.rejects(formalize(approver,select),{status:403});
  allowed=true; wrongBinding=true;
  await assert.rejects(formalize(approver,select),{status:403});
  assert.equal(publicationHeld,false);
  assert.equal(held,false);
  assert.equal((await loadData(path)).revision,1);
  assert.deepEqual((await loadData(path)).tasks,[]);
  wrongBinding=false; requestRevocation=true;
  const created=await formalize(approver,select);
  assert.ok(queued);
  await queued.promise;
  assert.equal(commitAtRelease,2);
  assert.equal(revoked,true);
  assert.equal(publicationHeld,false);
  await assert.rejects(formalize(approver,select),{status:403});
  requestRevocation=false; queued=undefined; revoked=false;
  assert.equal(created.replay,false);
  assert.equal(created.dispatchAuthorized,false);
  assert.equal(created.canonicalTaskCreated,true);
  const snapshot=await loadData(path);
  const [stored]=snapshot.workflow.commands;
  assert.equal(snapshot.tasks[0].id,created.taskId);
  assert.equal(stored.actorId,'separate-approver');
  assert.equal(stored.residentBrief.receiptId,pending.receiptId);
  assert.equal(stored.residentBrief.sourceRef,grant.sourceRef);
  assert.match(stored.residentBrief.contentHash,/^[a-f0-9]{64}$/u);
  assert.deepEqual(snapshot.workflow.items,[]);
  assert.deepEqual(await formalize(approver,select),{...created,replay:true});
  epoch='restore-two';
  await assert.rejects(formalize(approver,select),{status:409});
  epoch='restore-one'; current=false;
  await assert.rejects(formalize(approver,select),{status:403});
  current=true; clock=60;
  await assert.rejects(formalize(approver,select),{status:403});
  clock=40; live=false;
  await assert.rejects(formalize(approver,select),{status:403});
  assert.deepEqual(await loadData(path),snapshot);
  assert.equal(held,false);
});
