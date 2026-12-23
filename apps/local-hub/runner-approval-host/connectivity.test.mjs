import test from 'node:test';
import assert from 'node:assert/strict';
import {fixture} from './fixture.test-helper.mjs';
import {composeRunnerApproval,provisionConnectivitySchema} from './approval.mjs';
import {createOwnerConnectivitySource,PROBE_ACTION} from './connectivity-source.mjs';
import {pinnedOwnerId} from '../owner-bootstrap-claim.mjs';
import {host,origin,id,publicKey,assertion} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {qaRole,connectivityFixture} from './connectivity.test-helper.mjs';
function setup(t){
 const f=fixture(t),ctl=new AbortController();const realm=Object.freeze({issuer:'hub-owner',origin,rpID:host});
 const ownerId=pinnedOwnerId(realm,id,'v1');let pin='v1',role,clock=1000,held=true,releases=[];
 f.set({actor:ownerId});provisionConnectivitySchema(f.db);
 const g=qaRole({ownerId,...realm,installation:'qa-install',epoch:'restore-gen-1',runner:'runner-a',registrationGeneration:'reg-gen-1',fingerprint:f.cert.fingerprint,packageSha256:'1'.repeat(64),pinGeneration:'v1',credentialId:id,expiresAt:9000});role=g;
 const auth=connectivityFixture({ownerScope:realm,signal:ctl.signal,readPinnedOwner:()=>({credentialId:id,version:pin}),
   role:()=>role,clock:()=>clock,id,publicKey,checkFence:()=>held,onRelease:x=>releases.push(x)});
 const readBrowser=req=>({...f.conf.readBrowser(req),issuer:realm.issuer});
 const cfg={...f.conf,origin,issuer:realm.issuer,purpose:PROBE_ACTION,readBrowser,holdApproval:undefined,
   reservationSource:auth.source,targetOptions:(_,challenge)=>({options:{challenge},challenge,userVerification:'required'}),
   checkTarget:async()=>true}; // Only for boundary faults; real assertions are separately re-verified by the issuer.
 const api=composeRunnerApproval(cfg), n=api.offer(f.req).nonce;
 const count=()=>f.db.prepare('SELECT count(*) n FROM protected_runner_connectivity_v1').get().n;
 return {f,g,ctl,api,n,cfg,count,auth,releases,grant:x=>{role=x;},pin:x=>{pin=x;},at:x=>{clock=x;},hold:x=>{held=x;}};
}
test('absence of authority or a legacy/nonbranded authority never grants connectivity',t=>{
 const a=setup(t); const denied=composeRunnerApproval({...a.cfg,reservationSource:undefined});
 assert.throws(()=>denied.options(a.f.req,denied.offer(a.f.req).nonce),{reason:'approval-source-unavailable'});
 assert.throws(()=>composeRunnerApproval({...a.cfg,reservationSource:Object.freeze({...a.auth.source})}));
 assert.throws(()=>composeRunnerApproval({...a.cfg,holdApproval:()=>true}));
 assert.throws(()=>createOwnerConnectivitySource({authority:{}}));assert.equal(a.count(),0);
});
test('an independently verified, live, exact-scope role projection is required before any prompt',t=>{
 const a=setup(t);
 for(const delta of [null,{role:'owner.self.read'},{purpose:'activate-pilot-runner/v1'},{ownerId:'other'},
  {issuer:'other'},{origin:'https://other.example.test'},{installation:'other'},{epoch:'restore-gen-2'},
  {runner:'*'},{registrationGeneration:'other'},{fingerprint:'00:'.repeat(31)+'00'},{packageSha256:'2'.repeat(64)},
  {credentialId:'other'},{pinGeneration:'v2'},{state:'revoked'},{notBefore:1001},{expiresAt:1000},
  {effects:[]},{effects:['record-connectivity-consent','execute']},{policySha256:null},{authorityGeneration:''},{grantId:''}]){
  a.grant(delta && {...a.g,...delta});assert.throws(()=>a.api.options(a.f.req,a.n),{reason:'approval-source-unavailable'});
 }
 a.grant(a.g);a.pin('v2');assert.throws(()=>a.api.options(a.f.req,a.n));
 assert.equal(a.auth.count(),0);assert.equal(a.count(),0);assert.equal(a.f.ledger(),'pending');
});
for(const change of ['role-revoked','authority-generation','policy-snapshot','role-id','pin-replaced','expired','host-stop']){
 test('changed after options: '+change+' cannot produce a confirmation',async t=>{
  const a=setup(t),o=a.api.options(a.f.req,a.n);
  if(change==='role-revoked')a.grant({...a.g,state:'revoked'});
  if(change==='authority-generation')a.grant({...a.g,authorityGeneration:'replacement'});
  if(change==='policy-snapshot')a.grant({...a.g,policySha256:'2'.repeat(64)});
  if(change==='role-id')a.grant({...a.g,grantId:'changed'});
  if(change==='pin-replaced')a.pin('v2');
  if(change==='expired')a.at(9000);
  if(change==='host-stop')a.ctl.abort();
  await assert.rejects(a.api.assertTarget(a.f.req,a.n,assertion(o,1).response));
  assert.equal(a.auth.count(),0);assert.equal(a.count(),0);assert.equal(a.f.ledger(),'pending');
 });
}
test('revocation fence becoming invalid after the receipt INSERT rolls back before COMMIT',async t=>{
 const a=setup(t),o=a.api.options(a.f.req,a.n);
 a.f.db.function('fence_lost',()=>{a.hold(false);return 0;});
 a.f.db.exec('CREATE TEMP TRIGGER simulated_fence_fault AFTER INSERT ON protected_runner_connectivity_v1 BEGIN SELECT fence_lost(); END');
 await assert.rejects(a.api.assertTarget(a.f.req,a.n,assertion(o,1).response));
 assert.equal(a.auth.count(),1);assert.deepEqual(a.releases,['not-committed']);assert.equal(a.count(),0);
 assert.equal(a.f.ledger(),'pending');assert.equal(a.f.nrows(),0);
});
test('an honestly signed assertion cannot replace lost preparation at the independent source',async t=>{
 const a=setup(t),o=a.api.options(a.f.req,a.n);
 a.auth.dropPrepared();await assert.rejects(a.api.assertTarget(a.f.req,a.n,assertion(o,1).response));
 assert.equal(a.auth.count(),0);assert.equal(a.count(),0);assert.equal(a.f.ledger(),'pending');
});
test('expired or wrong credential proof is not a receipt, even when local verifier passes',async t=>{
 const a=setup(t),o=a.api.options(a.f.req,a.n),v=assertion(o,1).response;v.id='foreign';
 await assert.rejects(a.api.assertTarget(a.f.req,a.n,v));assert.equal(a.auth.count(),0);assert.equal(a.count(),0);
});
