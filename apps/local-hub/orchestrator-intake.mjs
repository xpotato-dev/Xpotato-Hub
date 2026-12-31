import { createHash } from 'node:crypto';
import { isAbsolute } from 'node:path';
import { localProjectId, transaction } from './storage/store.mjs';
import { digest, ensureWorkflow } from './domain/workflow.mjs';
import { openPrivateIntakeExtension } from './intake-store.mjs';
import { createResidentBriefSource } from './mcp/resident-brief-source.mjs';
import { withHeldIntakePair } from './intake-owner.mjs';

export function openOrchestratorBriefStore(path, dependencies, options) {
  return openPrivateIntakeExtension(path, db => {
    const acceptBrief = createOrchestratorIntake(db, dependencies, options);
    return { acceptBrief, readBriefReceipt: acceptBrief.readBriefReceipt, prepareBriefCandidate:acceptBrief.prepareBriefCandidate, formalizeBriefCandidate:acceptBrief.formalizeBriefCandidate };
  }, options);
}

const id = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const fail = (status, message) => Object.assign(new Error(message), { status });
const hash = parts => createHash('sha256').update(JSON.stringify(parts), 'utf8').digest('hex');
const shape = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));

function briefText(value, cap) {
  if (typeof value !== 'string' || !value.isWellFormed() || /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/u.test(value))
    throw fail(400, 'invalid-orchestrator-brief');
  const clean = value.trim().normalize('NFC').replace(/ {2,}/g, ' ');
  if (!clean || Buffer.byteLength(clean, 'utf8') > cap) throw fail(400, 'invalid-orchestrator-brief');
  return clean;
}

// Private intake store, not the canonical workflow or Runner queue. The
// launcher authenticates principal; resolveStanding is a trusted host lookup,
// never request data. This receipt never conveys task or dispatch authority.
export function createOrchestratorIntake(db, dependencies, options = {}) {
  return createOrchestratorIntakeCore(db, dependencies, options);
}

// Explicit trusted host only. Each method takes its own real held-pair scope;
// no caller-supplied guard or resident resolver, reopen, DDL, accept or record.
export function createHeldOrchestratorFormalization(db, dependencies, selection) {
  if (!dependencies || Object.hasOwn(dependencies, 'resolveStanding') ||
      selection?.database !== db) throw new TypeError('exact held resident intake selection required');
  const { residentDependencies, now, verifyCandidateApproval, holdCanonical, holdPublication } = dependencies;
  const pair = Object.freeze({
    anchorPath:selection.anchorPath, intakePath:selection.intakePath, ledgerPath:selection.ledgerPath,
    intakeId:selection.intakeId, ledgerId:selection.ledgerId, restoreEpoch:selection.restoreEpoch,
    database:db, requireDatabase:selection.requireDatabase, current:selection.current,
  });
  const run = (method, context, input) => withHeldIntakePair(pair, async guard => {
    const source = createResidentBriefSource(db, residentDependencies, {create:false});
    const intake = createOrchestratorIntakeCore(db, {
      resolveStanding:source.resolveStanding, now, verifyCandidateApproval, holdCanonical, holdPublication,
    }, {create:false, requireResidentHandoff:true}, {guard, pair});
    return intake[method](context, input);
  });
  return Object.freeze({
    prepareBriefCandidate:(context,input)=>run('prepareBriefCandidate',context,input),
    formalizeBriefCandidate:(context,input)=>run('formalizeBriefCandidate',context,input),
  });
}

function createOrchestratorIntakeCore(db, { resolveStanding, now = Date.now, verifyCandidateApproval, holdCanonical, holdPublication }, { create = false, requireResidentHandoff = false } = {}, paired) {
  if (typeof resolveStanding !== 'function') throw new TypeError('standing intake authority required');
  if (create) db.exec(`
    CREATE TABLE IF NOT EXISTS intake_orchestrator_brief (
      actorId TEXT NOT NULL,
      projectId TEXT NOT NULL,
      commandId TEXT NOT NULL,
      receiptId TEXT NOT NULL UNIQUE,
      requestHash TEXT NOT NULL,
      sourceRef TEXT NOT NULL,
      grantRef TEXT NOT NULL,
      title TEXT NOT NULL,
      objective TEXT NOT NULL,
      receivedAt INTEGER NOT NULL,
      PRIMARY KEY (actorId, projectId, commandId)
    ) STRICT;`);
  const read = db.prepare(`SELECT receiptId, requestHash FROM intake_orchestrator_brief
    WHERE actorId = ? AND projectId = ? AND commandId = ? AND sourceRef = ? AND grantRef = ?`);
  const insert = db.prepare(`INSERT INTO intake_orchestrator_brief VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(actorId, projectId, commandId) DO NOTHING`);
  const checkHeld = () => { paired?.guard.assertCurrent(); };
  const checkCanonical = (data, lease) => {
    if (paired) {
      if (lease.path !== paired.pair.ledgerPath || lease.ledgerId !== paired.pair.ledgerId ||
          lease.restoreEpoch !== paired.pair.restoreEpoch || data.intakeContinuityId !== lease.ledgerId) {
        throw fail(409,'orchestrator-formalization-conflict');
      }
      paired.guard.assertCurrent();
      if (typeof lease.current !== 'function' || lease.current() !== true) throw fail(403,'orchestrator-formalization-denied');
      paired.guard.verifyCanonical(data);
    }
  };
  function actor(principal) {
    if (principal?.kind !== 'agent' || principal?.role !== 'orchestrator' || !id(principal.id))
      throw fail(403, 'orchestrator-intake-denied');
    return principal.id;
  }
  function validAt() {
    const at = now();
    if (!Number.isSafeInteger(at) || at < 0) throw fail(503, 'orchestrator-intake-clock');
    return at;
  }
  function checkGrantWindow(grant, at) {
    if (!Number.isSafeInteger(grant.notBeforeMs) || !Number.isSafeInteger(grant.expiresAtMs) ||
        at < grant.notBeforeMs || at >= grant.expiresAtMs)
      throw fail(403, 'orchestrator-intake-denied');
  }
  async function authority(actorId, projectId, commandId, checkScope = checkHeld) {
    checkScope();
    const grant = await resolveStanding({ actorId, projectId, commandId });
    checkScope();
    const receivedAt = validAt();
    if (!grant || grant.actorId !== actorId || grant.projectId !== projectId ||
        grant.action !== 'brief-intake' || !id(grant.sourceRef) || !id(grant.grantRef))
      throw fail(403, 'orchestrator-intake-denied');
    checkGrantWindow(grant, receivedAt);
    // A launcher configured for resident handoffs is bound to host-verified
    // source data. Neither resident identity nor verification can be supplied
    // through MCP; the standing lookup is responsible for verification.
    if (requireResidentHandoff) {
      const resident = grant.residentHandoff;
      if (!shape(resident, ['sourceRef', 'residentId', 'projectId', 'commandId', 'orchestratorId', 'title', 'objective']) ||
          !id(resident.residentId) || resident.sourceRef !== grant.sourceRef ||
          resident.projectId !== projectId || resident.commandId !== commandId || resident.orchestratorId !== actorId)
        throw fail(403, 'resident-handoff-denied');
      let contentHash;
      try {
        contentHash = hash(['orchestrator-brief-v1', projectId, grant.sourceRef,
          briefText(resident.title, 240), briefText(resident.objective, 1200)]);
      } catch { throw fail(403, 'resident-handoff-denied'); }
      return { grant, receivedAt, contentHash };
    }
    return { grant, receivedAt, contentHash: null };
  }
  const receipt = (receiptId, projectId) => ({ receiptId, projectId, state: 'pending', dispatchAuthorized: false });
  async function readBriefReceipt(principal, input) {
    const actorId = actor(principal);
    if (!shape(input, ['projectId', 'commandId']) || !id(input.projectId) || !id(input.commandId))
      throw fail(400, 'invalid-orchestrator-receipt');
    const { projectId, commandId } = input;
    const { grant, contentHash } = await authority(actorId, projectId, commandId);
    checkGrantWindow(grant, validAt());
    const row = read.get(actorId, projectId, commandId, grant.sourceRef, grant.grantRef);
    if (!row || (contentHash !== null && row.requestHash !== contentHash))
      throw fail(404, 'orchestrator-receipt-not-found');
    return receipt(row.receiptId, projectId);
  }
  async function saveOrchestratorBrief(principal, input) {
    const actorId = actor(principal);
    if (!shape(input, ['projectId', 'commandId', 'title', 'objective']) ||
        !id(input.projectId) || !id(input.commandId)) throw fail(400, 'invalid-orchestrator-brief');
    const { projectId, commandId } = input;
    const title = briefText(input.title, 240), objective = briefText(input.objective, 1200);
    const { grant, receivedAt, contentHash } = await authority(actorId, projectId, commandId);
    const requestHash = hash(['orchestrator-brief-v1', projectId, grant.sourceRef, title, objective]);
    if (contentHash !== null && contentHash !== requestHash) throw fail(403, 'resident-handoff-denied');
    const receiptId = hash(['orchestrator-receipt-v1', actorId, projectId, commandId]);
    db.exec('BEGIN IMMEDIATE');
    try {
      checkGrantWindow(grant, validAt());
      insert.run(actorId, projectId, commandId, receiptId, requestHash,
        grant.sourceRef, grant.grantRef, title, objective, receivedAt);
      const row = read.get(actorId, projectId, commandId, grant.sourceRef, grant.grantRef);
      if (row?.receiptId !== receiptId || row.requestHash !== requestHash)
        throw fail(409, 'orchestrator-intake-command-conflict');
      db.exec('COMMIT');
      return receipt(receiptId, projectId);
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }
  // This is not the self-note formalization schema. Prepare a distinct
  // candidate only, never reserve IDs/write either ledger or grant dispatch.
  async function selectCandidate(context, input, canonical, checkScope = checkHeld) {
    const deny = () => fail(403, 'orchestrator-candidate-denied');
    if (!requireResidentHandoff || typeof verifyCandidateApproval !== 'function' ||
        !shape(input, ['actorId', 'projectId', 'commandId', 'receiptId'])) throw deny();
    const { actorId, projectId, commandId, receiptId } = input;
    if (![actorId, projectId, commandId].every(id) || typeof receiptId !== 'string' || !/^[a-f0-9]{64}$/u.test(receiptId) ||
        receiptId !== hash(['orchestrator-receipt-v1', actorId, projectId, commandId])) throw deny();
    async function select() {
      const { grant, contentHash } = await authority(actorId, projectId, commandId, checkScope);
      checkScope();
      checkGrantWindow(grant, validAt());
      const row = read.get(actorId, projectId, commandId, grant.sourceRef, grant.grantRef);
      if (!row || row.receiptId !== receiptId || row.requestHash !== contentHash) throw deny();
      const subject = Object.freeze({purpose:canonical ? 'formalize-resident-brief-candidate/v1' : 'prepare-resident-brief-candidate/v1',
        actorId, projectId, commandId, receiptId, residentId:grant.residentHandoff.residentId,
        sourceRef:grant.sourceRef, grantRef:grant.grantRef, contentHash,
        notBeforeMs:grant.notBeforeMs, expiresAtMs:grant.expiresAtMs,...(canonical ? {canonical} : {})});
      return { subject, digest:hash(subject), title:briefText(grant.residentHandoff.title,240), objective:briefText(grant.residentHandoff.objective,1200) };
    }
    const chosen = await select();
    checkScope();
    // The host must verify this separate authority; the context is never
    // interpreted as an owner session or an orchestrator principal here.
    const approval = await verifyCandidateApproval(context, chosen.subject, chosen.digest);
    checkScope();
    if (!shape(approval, ['purpose','projectId','binding','expiresAtMs','current',...(canonical ? ['approverId'] : [])]) ||
        approval.purpose !== chosen.subject.purpose || approval.projectId !== projectId ||
        approval.binding !== chosen.digest || !Number.isSafeInteger(approval.expiresAtMs) || typeof approval.current !== 'function') throw deny();
    const until = Math.min(approval.expiresAtMs, chosen.subject.expiresAtMs);
    const current = await select();
    checkScope();
    if (current.digest !== chosen.digest || validAt() >= until || approval.current() !== true) throw deny();
    checkScope();
    if (canonical && (!id(approval.approverId) || approval.approverId === actorId || approval.approverId === chosen.subject.residentId)) throw deny();
    return { ...chosen, until, approval };
  }
  async function prepareBriefCandidate(context, input) {
    checkHeld();
    const chosen = await selectCandidate(context,input);
    checkHeld();
    const {projectId,receiptId} = chosen.subject;
    return Object.freeze({kind:'resident-brief-candidate/v1', projectId, receiptId,
      binding:chosen.digest, expiresAtMs:chosen.until, state:'prepared', canonicalTaskCreated:false, dispatchAuthorized:false});
  }
  async function formalizeBriefCandidate(context, input) {
    const deny = () => fail(403,'orchestrator-formalization-denied');
    if (!requireResidentHandoff || typeof verifyCandidateApproval !== 'function' ||
        typeof holdCanonical !== 'function' || typeof holdPublication !== 'function' || !shape(input,['actorId','projectId','commandId','receiptId']) ||
        typeof input.receiptId !== 'string' || !/^[a-f0-9]{64}$/u.test(input.receiptId)) throw deny();
    const source = Object.freeze({...input});
    checkHeld();
    const lease = await holdCanonical(context, source);
    let publication;
    try {
      checkHeld();
      // The embedding authority holds selection and independent restore
      // continuity until release; request input never supplies a filename.
      const {path,project,ledgerId,restoreEpoch,expectedRevision,current} = lease ?? {};
      if (typeof lease?.release !== 'function' || typeof path !== 'string' || !isAbsolute(path) ||
          typeof project !== 'string' || localProjectId(project) !== source.projectId ||
          !id(ledgerId) || !id(restoreEpoch) || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1 ||
          typeof current !== 'function' || current() !== true) throw deny();
      checkHeld();
      if (paired && (path !== paired.pair.ledgerPath || ledgerId !== paired.pair.ledgerId ||
          restoreEpoch !== paired.pair.restoreEpoch)) throw deny();
      const key = source.receiptId.slice(0,32);
      const taskId = 'intake-task-' + key, commandId = 'intake-create-' + key;
      const canonical = Object.freeze({project,ledgerId,restoreEpoch,expectedRevision,taskId,commandId});
      // Never return the full ledger or reuse self-note continuity records.
      const settled = await transaction(path, async data => {
        checkCanonical(data, lease);
        const candidate = await selectCandidate(context,source,canonical, () => checkCanonical(data, lease));
        checkCanonical(data, lease);
        const {sourceRef,grantRef,contentHash,residentId,actorId} = candidate.subject;
        const approverId = candidate.approval.approverId;
        const provenance = {kind:'resident-brief-adoption/v1',receiptId:source.receiptId,
          sourceRef,grantRef,contentHash,residentId,orchestratorId:actorId,
          projectId:source.projectId,ledgerId,restoreEpoch};
        const commands = ensureWorkflow(data).commands;
        const matches = commands.filter(c=>c.commandId===commandId || c.residentBrief?.receiptId===source.receiptId);
        const task = data.tasks.find(row=>row.id===taskId);
        const recheckApproval = () => {
          checkCanonical(data, lease);
          if (current() !== true || candidate.approval.current() !== true || validAt() >= candidate.until) throw deny();
          checkCanonical(data, lease);
        };
        recheckApproval();
        if (matches.length) {
          const [old] = matches;
          if (matches.length!==1 || old.commandId!==commandId || old.taskId!==taskId ||
              old.operation!=='task.create' || old.actorId!==approverId || old.hash!==digest(provenance) ||
              !old.residentBrief || digest(old.residentBrief)!==old.hash || task?.project!==project)
            throw fail(409,'orchestrator-formalization-conflict');
          if (paired) recheckApproval();
          return {replay:true,receipt:old};
        }
        if (data.revision!==expectedRevision || task) throw fail(409,'orchestrator-formalization-conflict');
        // The independent supervisor must serialize external revocation against
        // this exact publication. Merely polling an approval is not a fence.
        publication = await holdPublication(context,candidate.subject,candidate.digest);
        checkCanonical(data, lease);
        if (!shape(publication,['purpose','projectId','binding','current','release']) ||
            publication.purpose!==candidate.subject.purpose || publication.projectId!==source.projectId ||
            publication.binding!==candidate.digest || typeof publication.current!=='function' ||
            typeof publication.release!=='function') throw deny();
        const beforePublish = () => {
          checkCanonical(data, lease);
          if (publication.current() !== true) throw deny();
          recheckApproval();
          return true;
        };
        beforePublish();
        const at = new Date().toISOString();
        const after = {id:taskId,project,title:candidate.title,owner:'\u672a\u5272\u5f53',nextAction:candidate.objective,
          status:'\u672a\u78ba\u8a8d',deadline:null,updatedAt:at,verifiedAt:null,sourceUrl:null,
          progressThread:null,progressRef:null,notes:'',completionNote:''};
        const receipt = {actorId:approverId,commandId,hash:digest(provenance),residentBrief:provenance,
          revision:data.revision+1,at,taskId,operation:'task.create',runId:null,fence:null};
        data.tasks.push(after);
        commands.push(receipt);
        return {receipt,at,reason:'Approved resident brief formalization',before:null,after,beforePublish,
          eventName:'hub.task.changed',taskId,actorId:approverId,operation:'task.create'};
      });
      checkHeld();
      return Object.freeze({taskId,receiptId:source.receiptId,revision:settled.receipt.revision,
        replay:settled.replay,canonicalTaskCreated:true,dispatchAuthorized:false});
    } finally {
      // In the success case transaction() has awaited the atomic rename. The
      // canonical restore lease remains held until the publication lease is released.
      try { if (typeof publication?.release === 'function') await publication.release(); }
      finally { await lease?.release?.(); }
    }
  }
  return Object.assign(saveOrchestratorBrief, { readBriefReceipt, prepareBriefCandidate, formalizeBriefCandidate });
}
