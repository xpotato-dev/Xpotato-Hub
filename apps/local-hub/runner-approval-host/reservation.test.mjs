import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as flush } from 'node:timers/promises';
import { composeRunnerApproval } from './approval.mjs';
import { fixture } from './fixture.test-helper.mjs';

// FIXTURE: this source has no keys, issues no evidence and selects no production authority.
function rig(t,mods={}){
 const f=fixture(t);const opened=Promise.withResolvers(),response=Promise.withResolvers();
 const token=Object.freeze({}),released=[],discarded=[];let expected,calls=0,acquires=0;
 const source=Object.freeze({
  reserve(subject,signal){calls++;expected=subject;opened.resolve({subject,signal});return response.promise;},
  acquire(ticket,subject){acquires++;if(ticket!==token||subject!==expected)return null;
   return {authorizedSubject:subject,approvalId:'fixture-only-a',expiresAt:8000,current:()=>true,release:outcome=>released.push(outcome)};},
  abandon(t,s){discarded.push([t,s]);},...mods,
 });
 const api=composeRunnerApproval({...f.conf,holdApproval:undefined,reservationSource:source});
 const start=(sig)=>{const {nonce}=api.offer(f.req);return {nonce,result:api.confirm(f.req,nonce,sig)};};
 return {f,api,start,token,opened,response,released,discarded,calls:()=>calls,acquires:()=>acquires};
}
test('no authority means no update; direct legacy and reservation are exclusive',t=>{
 const f=fixture(t),api=composeRunnerApproval({...f.conf,holdApproval:undefined});
 const o=api.offer(f.req);assert.throws(()=>api.confirm(f.req,o.nonce),{reason:'approval-source-unavailable'});
 assert.throws(()=>api.confirm(f.req,o.nonce));assert.equal(f.nrows(),0);
 assert.throws(()=>composeRunnerApproval({...f.conf,reservationSource:Object.freeze({reserve(){},acquire(){},abandon(){}})}));
});
test('exact immutable subject; no write lock while reserving; one synchronous consume, no second issue',async t=>{
 const r=rig(t),{f,api}=r;const {result,nonce}=r.start();const {subject,signal}=await r.opened.promise;
 assert.ok(Object.isFrozen(subject));assert.equal(subject.nonce,nonce);
 assert.deepEqual(Object.keys(subject).sort(),['purpose','origin','issuer','installation','epoch','ownerId','sessionGeneration','runner','registrationGeneration','fingerprint','packageSha256','workspaceId','projectId','repoId','profile','inviteBinding','nonce','expiresAt'].sort());
 f.intruder.exec('BEGIN IMMEDIATE');assert.equal(f.ledger(),'pending');f.intruder.exec('ROLLBACK');
 assert.equal(api.lookup(f.req,nonce).state,'no-confirmed-receipt');assert.throws(()=>api.confirm(f.req,nonce));assert.equal(signal.aborted,false);
 r.response.resolve(r.token);assert.equal((await result).state,'activation-committed');assert.equal(r.calls(),1);
 assert.deepEqual(r.released,['check-receipt']);assert.equal(f.nrows(),1);assert.equal(f.ledger(),'active');
 assert.equal(api.lookup(f.req,nonce).state,'previously-activated');assert.throws(()=>api.confirm(f.req,nonce));
});
for(const [key,change] of Object.entries({owner:{actor:'new'},session:{session:'new'},target:{target:'CC:'.repeat(31)+'CC'},version:{build:'4'.repeat(64)},registration:{gen:'2'},epoch:{held:false},deadline:{now:10000}})){
 test('reservation refused after change in '+key,async t=>{
  const r=rig(t),{result,nonce}=r.start(),{subject}=await r.opened.promise;r.f.set(change);r.response.resolve(r.token);
  await assert.rejects(result);assert.deepEqual(r.discarded,[[r.token,subject]]);assert.equal(r.acquires(),0);
  assert.equal(r.f.nrows(),0);assert.equal(r.f.ledger(),'pending');assert.throws(()=>r.api.confirm(r.f.req,nonce));
 });
}
for(const by of ['disconnect','replacement','host-stop']){
 test('cancellation via '+by+' returns immediately; a late ticket is abandoned once',async t=>{
  const r=rig(t),ctl=new AbortController(),{result,nonce}=r.start(ctl.signal),{subject}=await r.opened.promise;
  const checked=assert.rejects(result);if(by==='disconnect')ctl.abort();else if(by==='replacement')r.api.offer(r.f.req);else r.f.set({abort:true});
  await checked;assert.equal(r.acquires(),0);assert.equal(r.f.nrows(),0);
  r.response.resolve(r.token);await flush();assert.deepEqual(r.discarded,[[r.token,subject]]);assert.throws(()=>r.api.confirm(r.f.req,nonce));
 });
}
test('negative results and unknown ticket never promote; mutable/false/role/foreign evidence is not approval',async t=>{
 for(const response of [null,false,true,Object.freeze({role:'admin'}),Object.freeze({approvalId:'wrong-purpose'})]){
  const r=rig(t),{result}=r.start();await r.opened.promise;r.response.resolve(response);
  await assert.rejects(result);assert.equal(r.f.nrows(),0);assert.equal(r.f.ledger(),'pending');}
});
test('expired or mismatched acquired lease cannot commit; revoked at the fence rolls back both changes',async t=>{
 for(const mode of ['expired','wrong-subject','revoked']){
  let checks=0;
  const r=rig(t,{acquire:(_ticket,s)=>({approvalId:'fixture-only-rejected',authorizedSubject:mode==='wrong-subject'?{...s,purpose:'different'}:s,
   expiresAt:mode==='expired'?1000:7000,current:()=>mode!=='revoked'||++checks<3,release:()=>{}})});
  const {result}=r.start();await r.opened.promise;r.response.resolve(r.token);await assert.rejects(result);assert.equal(r.f.ledger(),'pending');assert.equal(r.f.nrows(),0);
 }
});
test('uncertain reserve or release is not retried; receipt from same incarnation is authoritative',async t=>{
 const u=rig(t),o=u.start();await u.opened.promise;u.response.reject(Error('transport outcome unknown'));
 await assert.rejects(o.result);assert.throws(()=>u.api.confirm(u.f.req,o.nonce));assert.equal(u.calls(),1);
 assert.equal(u.api.lookup(u.f.req,o.nonce).state,'no-confirmed-receipt');
 const r=rig(t,{acquire:(_ticket,s)=>({approvalId:'fixture-lost-response',authorizedSubject:s,expiresAt:8000,current:()=>true,
  release(){throw Error('lost completion acknowledgement');}})});
 const a=r.start();await r.opened.promise;r.response.resolve(r.token);await assert.rejects(a.result,{reason:'outcome-unconfirmed-check-receipt'});assert.equal(r.f.nrows(),1);
 assert.equal(r.api.lookup(r.f.req,a.nonce).state,'previously-activated');assert.equal(r.f.hub.status(r.f.cert).state,'active');
 assert.throws(()=>r.api.confirm(r.f.req,a.nonce));assert.equal(r.calls(),1);
});

test('reservation expires during a real wait without polling or leaving a write lock',async t=>{
 const r=rig(t);r.f.set({end:1025});const {result}=r.start();await r.opened.promise;
 const keepAlive=setTimeout(()=>{},1000);
 try{await assert.rejects(result,{reason:'not-current'});}finally{clearTimeout(keepAlive);}
 r.response.resolve(r.token);await flush();assert.equal(r.discarded.length,1);assert.equal(r.acquires(),0);assert.equal(r.f.nrows(),0);
});
test('a noncooperative provider cannot accumulate unlimited work after cancellation',async t=>{
 const f=fixture(t);const requests=[];let calls=0;
 const api=composeRunnerApproval({...f.conf,holdApproval:undefined,reservationSource:Object.freeze({
   reserve(){calls++;const q=Promise.withResolvers();requests.push(q);return q.promise;},acquire(){assert.fail();},abandon(){}
 })});
 for(let i=0;i<32;i++){const c=new AbortController(),o=api.offer(f.req);const stop=assert.rejects(api.confirm(f.req,o.nonce,c.signal));await flush();c.abort();await stop;}
 const o=api.offer(f.req);await assert.rejects(api.confirm(f.req,o.nonce),{reason:'busy'});assert.equal(calls,32);
 for(const q of requests)q.resolve(null);await flush();assert.equal(f.nrows(),0);
});
