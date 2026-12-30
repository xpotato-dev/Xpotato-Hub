// Integration of the actual tab protocol and TCP peer gate; no live Tailscale or account.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:https';
import {assertion,base} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {socketTabFixture} from './connection-tab.test-helper.mjs';
import {bindSelectedWindowsTailnetIngress} from './windows-host.mjs';
test('selected direct ingress has no automatic listener or production authority',()=>{
 assert.equal(bindSelectedWindowsTailnetIngress(),null);
 const realm=Object.freeze({origin:'https://qa.example.test:49999'}),installation=Object.freeze({}),server=createServer(),ctl=new globalThis.AbortController();let reads=0;
 const bound=bindSelectedWindowsTailnetIngress({realm,installation,server,signal:ctl.signal,authority:{holdExistingDirectTlsPeerIngress(){reads++;return null;}}});
 if(process.platform==='win32'){
  assert.equal(typeof bound,'function');const s=Object.freeze({realm,installation,signal:ctl.signal,purpose:'start-existing-owner-read/v1',current:()=>true});
  assert.equal(bound.call(s,()=>{},Object.freeze({...realm}),ctl.signal),null);assert.equal(reads,0);
  assert.equal(bound.call(s,()=>{},realm,ctl.signal),null);assert.equal(reads,1);
 }else assert.equal(bound,null);assert.equal(server.listenerCount('request'),0);assert.equal(server.listening,false);
});
test('a lost LocalAPI peer at the point of written consent does not consume a signature or change the queue',async t=>{
 const n=await socketTabFixture(t),x=n.x,a='/owner/runner-approval',post=(p,body,h)=>n.call(p,'POST',body,h);
 assert.equal((await n.call('/owner/view/tasks')).status,403);
 const b=await post(base+'/options',{}),op=JSON.parse(b.body);assert.equal(b.status,200);
 const done=await post(base+'/finish',assertion(op,1,n.origin),{authorization:'Bearer '+op.attemptProof});
 assert.equal(done.status,200);assert.deepEqual(done.cookies,[]);
 const h={authorization:'Bearer '+JSON.parse(done.body).sessionProof},read=()=>n.call('/owner/view/tasks','GET',undefined,h);
 assert.deepEqual(JSON.parse((await read()).body).tasks.map(x=>x.taskId),['read-a']);
 assert.ok(await x.attach(x.candidate()));const offer=await post(a+'/offer',{},h),o=JSON.parse(offer.body);
 assert.equal(offer.status,200);assert.equal(o.runner,'runner-a');
 const c=await post(a+'/options',{nonce:o.nonce},h);assert.equal(c.status,200);
 const target=assertion(JSON.parse(c.body),2,n.origin).response;n.allowPeer(false);
 assert.equal((await post(a+'/assert',{nonce:o.nonce,response:target},h)).status,403);
 assert.equal((await read()).status,403);assert.equal(x.f.counter(),1);assert.deepEqual(x.receipts(),[]);assert.deepEqual(x.states(),['pending','pending']);
 n.allowPeer(true);
 assert.equal(JSON.parse((await post(a+'/receipt',{nonce:o.nonce},h)).body).state,'no-confirmed-receipt');
 assert.equal((await read()).status,200);assert.equal(x.commits(),0);assert.equal(x.q.inspect().tasks.length,0);assert.equal(x.q.inspect().gitGrants.length,0);
 assert(n.observed()>=9);assert(n.checkedPorts()>=1);assert.equal(await x.f.hash(),x.f.before);
});

test('peer key valid at WhoIs but expired during final status: titles, offer and even a prior receipt are not disclosed',async t=>{
 const n=await socketTabFixture(t),x=n.x,a='/owner/runner-approval',post=(p,b,h)=>n.call(p,'POST',b,h);
 const start=JSON.parse((await post(base+'/options',{})).body);
 const verified=await post(base+'/finish',assertion(start,1,n.origin),{authorization:'Bearer '+start.attemptProof});assert.equal(verified.status,200);
 const h={authorization:'Bearer '+JSON.parse(verified.body).sessionProof};assert.ok(await x.attach(x.candidate()));
 const o=await post(a+'/offer',{},h);assert.equal(o.status,200);const {nonce}=JSON.parse(o.body),opts=await post(a+'/options',{nonce},h);assert.equal(opts.status,200);
 const receipt=await post(a+'/assert',{nonce,response:assertion(JSON.parse(opts.body),2,n.origin).response},h);assert.equal(receipt.status,200);
 const expected=[['runner-a','reg1']];assert.deepEqual(x.receipts(),expected);
 const check=async fn=>{assert.equal((await fn()).status,200);
  const previous=n.expiryWaits();n.expireDuringFinalStatus();const response=await fn();
  assert.equal(n.expiryWaits(),previous+1);assert.equal(response.status,403);assert.equal(response.body,'');assert.deepEqual(response.cookies,[]);
 };
 await check(()=>n.call('/owner/view/tasks','GET',undefined,h));await check(()=>post(a+'/receipt',{nonce},h));x.selectSecond();await check(()=>post(a+'/offer',{},h));
 assert.equal(n.expiryWaits(),3);assert.equal(x.f.counter(),2);assert.equal(x.commits(),1);assert.deepEqual(x.receipts(),expected);
 assert.deepEqual(x.states(),['pending','pending']);assert.equal(await x.f.hash(),x.f.before);
});
