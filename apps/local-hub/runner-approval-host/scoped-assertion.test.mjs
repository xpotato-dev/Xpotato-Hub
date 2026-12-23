import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {composeRunnerApproval} from './approval.mjs';
import {fixture} from './fixture.test-helper.mjs';

test('fixed flat subject bytes match the existing XDG canonical vector',()=>{
 const v=JSON.parse(readFileSync(new URL('./reservation-vector.json',import.meta.url),'utf8'));
 assert.equal(createHash('sha256').update(JSON.stringify(v.subject,Object.keys(v.subject).sort())).digest('hex'),v.expectedSubjectSha256);
});
test('missing or unavailable preparatory authority never requests a credential',t=>{
 const f=fixture(t);
 for(const beginAssertion of [()=>null,()=>{throw Error('unavailable');},()=>Promise.reject(Error('offline'))]){
  let prompts=0;
  const api=composeRunnerApproval({...f.conf,holdApproval:undefined,reservationSource:Object.freeze({beginAssertion,reserveWithAssertion(){},acquire(){},abandon(){}}),
    targetOptions(){prompts++;},checkTarget(){prompts++;}});
  assert.throws(()=>api.options(f.req,api.offer(f.req).nonce),{reason:'approval-source-unavailable'});
  assert.equal(prompts,0);assert.equal(f.nrows(),0);
 }
});

// No production authority. Delay only the passkey verifier so selection/lifetime changes can be observed.
for(const reason of ['owner','session','registration','fingerprint','package','epoch','expiry','disconnect','replacement','shutdown']){
 test('target assertion: '+reason+' changing during verification cannot reserve or write',async t=>{
  const f=fixture(t),verified=Promise.withResolvers(),entered=Promise.withResolvers(),request=new AbortController();
  let reservations=0; const src=Object.freeze({beginAssertion:()=>randomBytes(32).toString('base64url'),
    reserveWithAssertion:()=>{reservations++;return null;},acquire(){},abandon(){}});
  const api=composeRunnerApproval({...f.conf,holdApproval:undefined,reservationSource:src,
    targetOptions:(_,challenge)=>({challenge,userVerification:'required'}),checkTarget:async()=>{entered.resolve();return verified.promise;}});
  const {nonce}=api.offer(f.req);api.options(f.req,nonce);assert.equal(f.nrows(),0);
  const result=assert.rejects(api.assertTarget(f.req,nonce,{},request.signal));await entered.promise;
  if(reason==='disconnect')request.abort();
  else if(reason==='replacement')api.offer(f.req);
  else f.set(({owner:{actor:'replacement'},session:{session:'replacement'},registration:{gen:'replacement'},fingerprint:{target:'unknown'},
    package:{build:'2'.repeat(64)},epoch:{held:false},expiry:{now:10000},shutdown:{abort:true}})[reason]);
  verified.resolve(true);await result;
  assert.equal(reservations,0);assert.equal(f.nrows(),0);assert.equal(f.ledger(),'pending');
 });
}
test('unknown/partial source is not converted to a nonce-only source; no proof substitutes for independent authorization',async t=>{
 const f=fixture(t),o=()=>({challenge:'x',userVerification:'required'}),a=()=>true,deny=()=>null;
 const source=Object.freeze({beginAssertion:()=>randomBytes(32).toString('base64url'),reserveWithAssertion:deny,acquire(){},abandon(){}});
 const setup=s=>composeRunnerApproval({...f.conf,holdApproval:undefined,reservationSource:s,targetOptions:o,checkTarget:a});
 assert.throws(()=>setup(Object.freeze({...source,reserve:deny})));assert.throws(()=>setup(Object.freeze({...source,reserveWithAssertion:null})));
 const no=setup(undefined),n=no.offer(f.req).nonce;assert.throws(()=>no.options(f.req,n),{reason:'approval-source-unavailable'});
 const exact=composeRunnerApproval({...f.conf,holdApproval:undefined,reservationSource:source,targetOptions:(_,challenge)=>({challenge,userVerification:'required'}),checkTarget:a});
 const {nonce}=exact.offer(f.req);exact.options(f.req,nonce);assert.throws(()=>exact.confirm(f.req,nonce));await assert.rejects(exact.assertTarget(f.req,nonce,{}));
 assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),0);
});
