// Explicit protected host composition. Never imported by the ordinary Viewer or Runner.
// No network, filesystem paths, enrollment secrets, private keys, or proof parsing here.
import { createHash, randomUUID } from 'node:crypto';
import { PROBE_ACTION,isOwnerConnectivitySource } from './connectivity-source.mjs';
import { types } from 'node:util';
import { PROFILE, SCOPE, validId } from '../../local-runner/protocol.mjs';
const hex=/^[a-f0-9]{64}$/u, fp=/^(?:[A-F0-9]{2}:){31}[A-F0-9]{2}$/u;
const id=x=>typeof x==='string'&&/^[A-Za-z0-9._:-]{1,120}$/u.test(x);
const match=(re,x)=>typeof x==='string'&&re.test(x);
const nonceOK=x=>match(/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u,x);
const fail=(reason='not-authorized')=>{throw Object.assign(new Error(reason),{reason});};
const life=(x,now)=>Number.isSafeInteger(x)&&x>now;
const activation='activate-pilot-runner/v1';
const expectedOrigin=s=>{try{return typeof s==='string'&&s.startsWith('https://')&&new URL(s).origin===s;}catch{return false;}};
// Run once, only on the independently selected new/opted-in pilot database.
// No default migration, no schema creation on startup, no dynamic SQL.
export function provisionApprovalSchema(db){
  db.exec('CREATE TABLE protected_runner_activation_v1 (nonce TEXT PRIMARY KEY, approval_id TEXT NOT NULL UNIQUE, owner_id TEXT NOT NULL, issuer TEXT NOT NULL, installation TEXT NOT NULL, epoch TEXT NOT NULL, subject_json TEXT NOT NULL, committed_ms INTEGER NOT NULL) STRICT');
}
// Explicit preprovisioning, never called by the ordinary host.
export function provisionConnectivitySchema(db){
  db.exec('CREATE TABLE protected_runner_connectivity_v1 (nonce TEXT PRIMARY KEY, approval_id TEXT NOT NULL UNIQUE, owner_id TEXT NOT NULL, issuer TEXT NOT NULL, installation TEXT NOT NULL, epoch TEXT NOT NULL, subject_json TEXT NOT NULL, committed_ms INTEGER NOT NULL, runner TEXT NOT NULL, reg TEXT NOT NULL, invite TEXT NOT NULL, UNIQUE(installation,epoch,runner,reg,invite)) STRICT');
}
export function composeRunnerApproval({db,origin,issuer,installation,epoch,clock=Date.now,signal,
  purpose=activation, requireCurrentRoleForOffer=false, ledgerHeld, readBrowser, selectInstall, holdApproval, reservationSource, targetOptions, checkTarget}={}){
  const fn=k=>typeof Object.getOwnPropertyDescriptor(reservationSource??{},k)?.value==='function';
  const scoped=!!reservationSource && ('beginAssertion' in reservationSource || 'reserveWithAssertion' in reservationSource);
  const connectivity=purpose===PROBE_ACTION;
  if((!connectivity && purpose!==activation) || (connectivity && (holdApproval!==undefined ||
    (reservationSource!==undefined && !isOwnerConnectivitySource(reservationSource)))))throw new TypeError('Independent target-bound connectivity authority required');
  if(requireCurrentRoleForOffer!==false && (requireCurrentRoleForOffer!==true || !connectivity || !isOwnerConnectivitySource(reservationSource)))throw new TypeError('An independent connectivity role is required');
  if(!expectedOrigin(origin)||!id(issuer)||!id(installation)||!id(epoch)||!(signal instanceof globalThis.AbortSignal)||
     !db||![clock,ledgerHeld,readBrowser,selectInstall].every(x=>typeof x==='function')||
     (holdApproval!==undefined && (typeof holdApproval!=='function'||reservationSource!==undefined))||
     (reservationSource!==undefined && (!reservationSource||!Object.isFrozen(reservationSource)||
       !['acquire','abandon'].every(fn) || (scoped ? ('reserve' in reservationSource ||
         !['beginAssertion','reserveWithAssertion'].every(fn) || ![targetOptions,checkTarget].every(x=>typeof x==='function')) : !fn('reserve')))))throw new TypeError('Protected supervisor inputs required');
  const q=db.prepare('SELECT r.state,r.fingerprint,r.cert_until,i.expires,i.digest FROM runners r JOIN invitations i USING(runner) WHERE r.runner=?');
  const extra=db.prepare(`SELECT EXISTS(SELECT 1 FROM document_review_grants WHERE runner=?1 UNION ALL SELECT 1 FROM git_preflight_grants WHERE runner=?1 UNION ALL SELECT 1 FROM tasks WHERE runner=?1 UNION ALL SELECT 1 FROM runner_schedules WHERE runner=?1 UNION ALL SELECT 1 FROM runner_host_memory_capabilities WHERE runner=?1) AS present`);
  const old=db.prepare(connectivity?'SELECT owner_id,issuer,installation,epoch,committed_ms FROM protected_runner_connectivity_v1 WHERE nonce=?':'SELECT owner_id,issuer,installation,epoch,committed_ms FROM protected_runner_activation_v1 WHERE nonce=?');
  const done=connectivity&&db.prepare('SELECT 1 FROM protected_runner_connectivity_v1 WHERE installation=? AND epoch=? AND runner=? AND reg=? AND invite=?');
  const receipt=db.prepare(connectivity?'INSERT INTO protected_runner_connectivity_v1 VALUES (?,?,?,?,?,?,?,?,?,?,?)':'INSERT INTO protected_runner_activation_v1 VALUES (?,?,?,?,?,?,?,?)');
  const cas=!connectivity && db.prepare("UPDATE runners SET state='active' WHERE runner=? AND fingerprint=? AND state='pending' AND cert_until>? AND EXISTS(SELECT 1 FROM invitations i WHERE i.runner=runners.runner AND i.expires>? AND i.digest=?)");
  // 'held' also binds the exact DB handle/incarnation through COMMIT, with restore/revocation fencing.
  let last=-1;
  function time(){const t=clock();if(!Number.isSafeInteger(t)||t<0||t<last)fail('not-current');last=t;return t;}
  function context(req){
    const t=time();
    if(signal.aborted||ledgerHeld(db,installation,epoch)!==true)fail();
    const b=readBrowser(req); // trusted host: same genuine connection, current principal, and readable selection
    if(!b||b.issuer!==issuer||!id(b.ownerId)||!id(b.sessionGeneration)||!life(b.expiresAt,t))fail();
    return b;
  }
  function take(req,b){
    const snap=selectInstall(b); // fixed independently identified selected candidate, not a field in the HTTP form
    if(!snap||!validId(snap.runner)||!match(fp,snap.fingerprint)||!match(hex,snap.packageSha256)||
       !id(snap.registrationGeneration)||!life(snap.expiresAt,time()))fail('not-current');
    const row=q.get(snap.runner);
    if(!row||!match(hex,row.digest)||extra.get({'1':snap.runner}).present||row.state!=='pending'||row.fingerprint!==snap.fingerprint||!life(row.cert_until,time())||!life(row.expires,time()))fail('not-pending');
    if(done && done.get(installation,epoch,snap.runner,snap.registrationGeneration,row.digest))fail('already-confirmed');
    return {snap,row};
  }
  const offered=new Map(),pending=new Map(),prepared=new Map();let unresolved=0;
  function retire(n){prepared.delete(n);offered.delete(n);pending.get(n)?.abort();}
  // A superseded offer cannot regain eligibility when a slow authority responds.
  signal.addEventListener('abort',()=>{offered.clear();prepared.clear();},{once:true});
  function subject(b,snap,row,nonce,expiresAt){
    return Object.freeze({purpose,origin,issuer,installation,epoch,ownerId:b.ownerId,sessionGeneration:b.sessionGeneration,
      runner:snap.runner,registrationGeneration:snap.registrationGeneration,fingerprint:snap.fingerprint,packageSha256:snap.packageSha256,
      workspaceId:connectivity?'connectivity-only':SCOPE.workspaceId,projectId:connectivity?'none':SCOPE.projectId,repoId:connectivity?'none':SCOPE.repoId,profile:connectivity?'runner-status-only/v1':PROFILE,
      inviteBinding:row.digest,nonce,expiresAt});
  }
  function projected(s){return Object.freeze({nonce:s.nonce,expiresAt:s.expiresAt,runner:s.runner,fingerprint:s.fingerprint,
    packageSha256:s.packageSha256,workspaceId:s.workspaceId,projectId:s.projectId,repoId:s.repoId,profile:s.profile});}
  function lookup(req,nonce){
    if(!nonceOK(nonce))fail();const b=context(req),r=old.get(nonce);
    // A receipt is history, NOT current registration and NOT authority to submit a job.
    return r&&r.owner_id===b.ownerId&&r.issuer===issuer&&r.installation===installation&&r.epoch===epoch
      ?{state:connectivity?'previously-confirmed-connectivity':'previously-activated',committedMs:r.committed_ms}:{state:'no-confirmed-receipt'};
  }
  function offer(req){
    const b=context(req),{snap,row}=take(req,b),t=time();
    for(const [k,s] of offered){if(s.expiresAt<=t||
      (s.ownerId===b.ownerId&&s.sessionGeneration===b.sessionGeneration))retire(k);}
    if(offered.size>=32)fail('busy');
    const nonce=randomUUID(),expires=Math.min(t+60_000,b.expiresAt,snap.expiresAt,row.expires,row.cert_until);
    if(!life(expires,t))fail('not-current');
    const s=subject(b,snap,row,nonce,expires);
    if(requireCurrentRoleForOffer && reservationSource.mayPresent(s)!==true)fail('approval-source-unavailable');
    offered.set(nonce,s);return (scoped || (!holdApproval&&!reservationSource)) ? {...projected(s),confirmation:"target-passkey"} : projected(s);
  }
  function bound(req,n) {
    const b=context(req),s=offered.get(n);
    if(!s||!nonceOK(n)||!life(s.expiresAt,time())||b.ownerId!==s.ownerId||b.sessionGeneration!==s.sessionGeneration)fail('new-offer-required');
    const {snap,row}=take(req,b);
    if(JSON.stringify(subject(b,snap,row,n,s.expiresAt))!==JSON.stringify(s))fail('not-current');
    return s;
  }
  function options(req,n){
    if(!scoped)fail('approval-source-unavailable');
    const s=bound(req,n);
    if(prepared.has(n)||pending.has(n))fail('new-offer-required');
    // Trusted issuer returns fresh 32-byte entropy only if it can verify this actor/purpose/selection.
    // Preflight is not a reservation, grant, counter change or receipt.
    let salt;
    try{salt=reservationSource.beginAssertion(s);}
    catch{fail('approval-source-unavailable');}
    if(types.isPromise(salt)){Promise.prototype.then.call(salt,undefined,()=>{});fail('approval-source-unavailable');}
    if(typeof salt!=='string'||!/^[A-Za-z0-9_-]{43}$/u.test(salt)||Buffer.from(salt,'base64url').toString('base64url')!==salt)fail('approval-source-unavailable');
    const digest=createHash('sha256').update(JSON.stringify(s,Object.keys(s).sort())).digest();
    const challenge=Buffer.concat([Buffer.from('hub-pilot-uv/v1\0'),Buffer.from(salt,'base64url'),digest]).toString('base64url');
    if(bound(req,n)!==s)fail('not-current');
    const options=targetOptions(req,challenge,s.expiresAt-time());
    if(bound(req,n)!==s || !options||options.challenge!==challenge||options.userVerification!=='required')fail('not-current');
    prepared.set(n,{s,challenge,used:false});return {options};
  }
  async function assertTarget(req,n,response,requestSignal){
    if(!scoped)fail('approval-source-unavailable');
    const s=bound(req,n),rec=prepared.get(n);
    if(!rec||rec.s!==s||rec.used)fail('new-offer-required');
    rec.used=true;
    const current=()=>!requestSignal?.aborted && prepared.get(n)===rec && bound(req,n)===s;
    try{
      if(!current() || await checkTarget(req,rec.challenge,response,current)!==true || !current())fail('not-current');
      // Independent source re-verifies this signed response against its own challenge/subject and credential.
      // Never pass a boolean standing in for consent; this proof alone is not an approval lease.
      return await reserved(req,n,s,requestSignal,currentOrFail,response);
    }finally{if(prepared.get(n)===rec)retire(n);}
    function currentOrFail(){if(!current())fail('not-current');}
  }
  function confirm(req,nonce,requestSignal){
    if(scoped)fail('target-assertion-required');
    if(!nonceOK(nonce))fail();
    const b=context(req),s=offered.get(nonce);
    if(!s||s.ownerId!==b.ownerId||s.sessionGeneration!==b.sessionGeneration||!life(s.expiresAt,time()))fail('new-offer-required');
    // Never silently retry confirmation after disconnect or uncertainty.
    // A fresh offer is required for any deliberate reattempt; approval_id is one-use across offers.
    if(pending.has(nonce))fail('new-offer-required');
    function verify(){
      const who=context(req),{snap,row}=take(req,who);
      if(!life(s.expiresAt,time())||JSON.stringify(subject(who,snap,row,nonce,s.expiresAt))!==JSON.stringify(s))fail('not-current');
    }
    try{verify();}catch(e){retire(nonce);throw e;}
    if(reservationSource!==undefined) return reserved(req,nonce,s,requestSignal,verify);
    offered.delete(nonce);
    if(!holdApproval)fail('approval-source-unavailable');
    return consume(req,nonce,b,s,verify,holdApproval(req,b,s));
  }
  async function reserved(req,nonce,s,requestSignal,verify,responseProof){
    if(unresolved>=32){retire(nonce);fail('busy');}
    const ctl=new globalThis.AbortController();
    const until=globalThis.AbortSignal.any([ctl.signal,signal,...(requestSignal?[requestSignal]:[]),
      globalThis.AbortSignal.timeout(Math.max(0,s.expiresAt-time()))]);
    pending.set(nonce,ctl);let tkn,consumed=false,listener;
    const abandon=v=>{if(v && typeof v==='object')reservationSource.abandon(v,s);};
    try{
      if(until.aborted)fail('not-current');
      const cancelled=new Promise((_,reject)=>{listener=()=>reject(Object.assign(new Error('cancelled'),{reason:'not-current'}));until.addEventListener('abort',listener,{once:true});});
      unresolved++;
      const response=Promise.resolve().then(()=>{
        if(until.aborted)fail('not-current');
        return scoped ? reservationSource.reserveWithAssertion(s,until,responseProof) : reservationSource.reserve(s,until); // complete immutable subject only, never HTTP/DB/credentials
      }).then(v=>{if(until.aborted){abandon(v);fail('not-current');}tkn=v;}).finally(()=>{unresolved--;});
      await Promise.race([cancelled,response]);
      if(!tkn||typeof tkn!=='object')fail('not-authorized');
      if(until.aborted||offered.get(nonce)!==s)fail('not-current');
      verify();const b=context(req);
      const h=reservationSource.acquire(tkn,s); // synchronous exchange; no wait under BEGIN IMMEDIATE
      if(!h || typeof h.release!=='function')fail();
      consumed=true;
      return consume(req,nonce,b,s,verify,h,until);
    }finally{
      if(listener)until.removeEventListener('abort',listener);pending.delete(nonce);offered.delete(nonce);
      if(!consumed)abandon(tkn);
    }
  }
  function consume(req,nonce,b,s,verify,h,until){
    if(!h||typeof h.release!=='function')fail();
    let tx=false,committing=false;
    try{
      if(!id(h.approvalId)||h.authorizedSubject!==s||typeof h.current!=='function'||!life(h.expiresAt,time()))fail();
      const approvalId=h.approvalId;
      const live=()=>{if(!life(h.expiresAt,time())||h.current()!==true||signal.aborted||until?.aborted||
        ledgerHeld(db,installation,epoch)!==true||!life(s.expiresAt,time()))fail('not-current');};
      live();db.exec('BEGIN IMMEDIATE');tx=true;
      verify();live();const t=time();
      if(!connectivity && cas.run(s.runner,s.fingerprint,t,t,s.inviteBinding).changes!==1)fail('not-pending');
      receipt.run(nonce,approvalId,b.ownerId,issuer,installation,epoch,JSON.stringify(s),t,...(connectivity?[s.runner,s.registrationGeneration,s.inviteBinding]:[]));
      const who=context(req); const selected=selectInstall(who); // an independent inventory, NOT the just-written pending row
      if(who.ownerId!==s.ownerId||who.sessionGeneration!==s.sessionGeneration||!selected||
        selected.runner!==s.runner||selected.fingerprint!==s.fingerprint||selected.packageSha256!==s.packageSha256||
        selected.registrationGeneration!==s.registrationGeneration||!life(selected.expiresAt,time()))fail('not-current');
      live();committing=true;db.exec('COMMIT');tx=false;
      return {state:connectivity?'connectivity-consent-recorded':'activation-committed',committedMs:t};
    }catch(e){
      if(tx){try{db.exec('ROLLBACK');}catch{}}
      if(committing)fail('outcome-unconfirmed-check-receipt');
      throw e;
    }finally{
      try{h.release(committing?'check-receipt':'not-committed');}
      catch{fail(committing?'outcome-unconfirmed-check-receipt':'not-authorized');}
    }
  }
  return Object.freeze({origin,authenticate:context,offer,options,assertTarget,confirm,lookup});
}
