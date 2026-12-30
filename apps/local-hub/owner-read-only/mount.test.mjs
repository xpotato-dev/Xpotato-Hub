import {bootFixture,attachFixture} from './connectivity-scope.test-helper.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {host,origin,base,assertion} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {startSelectedOwnerReader} from './cold-start.mjs';
import {sumBrief} from '../../local-runner/protocol.mjs';
import {mountOwnerReadOnly} from './mount.mjs';
import {lock, self, titles, pid, grant, fixture, pair, ownerId} from './scope.test-helper.mjs';

async function signIn(call){
  const b=await call(base+'/options','POST',{});assert.equal(b.status,200);
  const x=JSON.parse(b.body);assert.deepEqual(b.cookies,[]);
  const r=await call(base+'/finish','POST',assertion(x),{authorization:'Bearer '+x.attemptProof});
  assert.deepEqual(r.cookies,[]);assert.equal(r.status,200);return {authorization:'Bearer '+JSON.parse(r.body).sessionProof};
}
test('one real ordinary Viewer; matched passkey; intersection of two independent scopes, titles only',async t=>{
  const f=await fixture(t);assert.equal(f.runtime.runner,null);assert.equal(f.runtime.controller,null);
  assert.ok(f.open());assert.equal(mountOwnerReadOnly(f.hub,f.select()),null);const c=f.call();
  const local=await (await fetch('http://127.0.0.1:'+f.runtime.viewer.address().port+'/api/tasks')).json();
  assert.deepEqual(local.tasks.map(v=>v.id),['read-a','read-b']);
  assert.equal((await c('/owner/console')).status,200);assert.equal((await c('/owner/view/tasks')).status,403);
  const h=await signIn(c);assert.equal(f.counter(),1);
  assert.equal(JSON.parse((await c('/owner/self','GET',undefined,h)).body).scope,self);
  const seen=await c('/owner/view/tasks','GET',undefined,h);assert.equal(seen.status,200);
  assert.deepEqual(JSON.parse(seen.body),{tasks:[{projectId:pid,taskId:'read-a',title:'Title <A> & note'}]});
  const html=await c('/owner/view/tasks','GET',undefined,{...h,accept:'text/html'});assert.equal(html.status,200);
  assert.match(html.body,/<li>Title &lt;A&gt; &amp; note<\/li>/);assert.doesNotMatch(html.body,/private notes|Title 1|Title 2/);
  for(const p of ['/owner/enroll','/owner/runner-approval','/owner/research','/mcp','/api/tasks','/project/','/owner/view/tasks?all=true']){
    assert.equal((await c(p,'GET',undefined,h)).status,404);
  }
  assert.equal((await c('/owner/view/tasks','POST',{},h)).status,405);
  assert.equal((await c('/owner/view/tasks','GET',undefined,{...h,origin:'https://other.test'})).status,403);
  assert.equal(await f.hash(),f.before);
  assert.equal((await c(base+'/logout','POST',{},h)).status,204);
  assert.equal((await c('/owner/view/tasks','GET',undefined,h)).status,403);
});
for(const [label,g,unscoped] of [['self only',grant(self),false],['different recipient',grant(titles,'a'.repeat(64)),false],['desktop default all',grant(),true]]){
  test(label+' cannot disclose task titles',async t=>{const f=await fixture(t,{unscoped});assert.ok(f.open(g));const c=f.call(),h=await signIn(c);
    assert.equal((await c('/owner/self','GET',undefined,h)).status,200);assert.equal((await c('/owner/view/tasks','GET',undefined,h)).status,403);
    if(g.scope===self)assert.doesNotMatch((await c('/owner/console')).body,/owner\/view\/tasks/);
    assert.equal(await f.hash(),f.before);});
}
test('no grant, expired, substituted installation/root/realm/viewer/pin/store, unknown purpose or malformed grant: no mount',async t=>{
 const f=await fixture(t);
 assert.equal(mountOwnerReadOnly(f.hub,{}),null);assert.equal(mountOwnerReadOnly(f.hub,{holdReadOnlyInstallation:()=>null}),null);
 for(const k of ['installation','root','realm','viewer','pin','ownerStore','hub'])assert.equal(f.open(grant(),{[k]:lock({})}),null,k);
 assert.equal(f.open(grant(),{expiresAt:Date.now()-1}),null);assert.equal(f.open(grant(),{purpose:'activate-pilot-runner/v1'}),null);
 assert.equal(f.open(lock({scope:titles,ownerId,pairs:lock([pair('read-a'),pair('read-a')])})),null);
 assert.equal(f.counter(),0);assert.equal(await f.hash(),f.before);
});
for(const mode of ['lease','pin','signal','viewer'])test('after '+mode+' loss deny old session; no recovery, enrollment or job',async t=>{
 const f=await fixture(t);assert.ok(f.open());const c=f.call(),h=await signIn(c);
 if(mode==='lease')f.expire();if(mode==='pin')f.rotate();if(mode==='signal')f.revoke.abort();if(mode==='viewer')await f.runtime.close();
 assert.equal((await c('/owner/view/tasks','GET',undefined,h)).status,403);f.restore();
 assert.equal((await c(base+'/options','POST',{})).status,403);
 assert.equal(f.release(),1);assert.equal(f.counter(),1);assert.equal(await f.hash(),f.before);
});

// Positive and negative first boot through the actual launcher and the selected admission port.
test('authorized read-only cold start; fresh session reads existing rows; no second Viewer or grant from restart',async t=>{
 const e=await bootFixture(t);const boot=await e.start();assert.ok(boot);assert.equal(e.readCount(),1);
 assert.equal(await startSelectedOwnerReader(e.a),null);assert.equal(e.release(),0);
 const h=await signIn(e.call);assert.deepEqual(JSON.parse((await e.call('/owner/view/tasks','GET',undefined,h)).body).tasks.map(r=>r.taskId),['read-a']);
 assert.equal((await fetch('http://127.0.0.1:'+e.view().address().port+'/mcp',{method:'POST'})).status,405);
 assert.equal((await e.call('/owner/enroll','POST',{},h)).status,404);assert.equal(e.f.counter(),1);assert.equal(await e.f.hash(),e.f.before);
 e.hold(false);assert.equal((await e.call('/owner/view/tasks','GET',undefined,h)).status,403);e.hold(true);
 assert.equal((await e.call('/owner/view/tasks','GET',undefined,h)).status,403);await e.close();
 assert.equal(e.view().listening,false);assert.equal(e.readerHeld(),1);assert.equal(e.release(),1);
});
test('no read deployment or wrong binding shuts down the actual viewer, and a missing or expired start grant never opens a route',async t=>{
 assert.equal(await startSelectedOwnerReader(),null);
 for(const opts of [{noRead:true},{read:{root:lock({})}},{read:{grant:grant(titles,'f'.repeat(64))}},{start:{grant:undefined}},{start:{expiresAt:1}},{start:{current:()=>false}},{start:{viewerPolicy:lock({})}}]){
  const e=await bootFixture(t,opts);assert.equal(await e.start(),null);assert.equal(e.view()?.listening??false,false);
  assert.equal(e.release(),1);assert.equal(e.f.counter(),0);assert.equal(await e.f.hash(),e.f.before);
 }
});

// Joining both fixed lanes: a single already-running ordinary Viewer session and independently held queue.
const route='/owner/runner-approval';
test('one Viewer boot/sign-in; attach one status-only grant later; no Runner/assignment; detach leaves reads alive',async t=>{
  const x=await attachFixture(t),{e}=x,viewer=e.view(),address=viewer.address().port,h=await signIn(e.call);
  const get=(p)=>e.call(p,'GET',undefined,h),post=(p,v)=>e.call(route+p,'POST',v,h);
  const read=async()=>{assert.deepEqual(JSON.parse((await get('/owner/view/tasks')).body).tasks.map(x=>x.taskId),['read-a']);};
  await read();const before=JSON.parse((await get('/owner/self')).body);assert.equal((await get(route)).status,404);
  assert.equal(await x.boot.attachConnectivity({}),null);await read();
  const staged=await x.attach(x.candidate());assert.ok(staged);const opts=JSON.parse((await post('/offer',{})).body);
  assert.equal(opts.profile,'runner-status-only/v1');assert.equal(opts.runner,'runner-a');assert.deepEqual(x.receipts(),[]);
  const a=await post('/options',{nonce:opts.nonce});assert.equal(a.status,200);assert.equal(x.f.counter(),1);
  assert.equal((await post('/confirm',{nonce:opts.nonce})).status,404);
  const s=await post('/assert',{nonce:opts.nonce,response:assertion(JSON.parse(a.body),2).response});
  assert.equal(s.status,200);assert.equal(JSON.parse(s.body).state,'connectivity-consent-recorded');assert.equal(s.cookies.length,0);
  assert.deepEqual(x.receipts(),[['runner-a','reg1']]);assert.deepEqual(x.states(),['pending','pending']);
  assert.equal(JSON.parse((await post('/receipt',{nonce:opts.nonce})).body).state,'previously-confirmed-connectivity');
  assert.equal((await post('/assert',{nonce:opts.nonce,response:assertion(JSON.parse(a.body),3).response})).status,403);
  assert.equal(x.commits(),1);assert.equal(x.q.inspect().tasks.length,0);assert.equal(x.q.inspect().gitGrants.length,0);
  assert.throws(()=>x.q.dispatch('runner-a','no-task',sumBrief('1, 2')),{status:403});
  assert.throws(()=>x.q.claim({fingerprint:x.fp,validFrom:1,validTo:x.end}),{status:403});
  assert.equal((await get('/owner/enroll')).status,404);assert.equal((await fetch('http://127.0.0.1:'+address+route)).status,404);
  await read();assert.deepEqual(JSON.parse((await get('/owner/self')).body),{...before,connectivity:true});
  staged.close();assert.equal((await get(route)).status,404);await read();
  assert.strictEqual(e.view(),viewer);assert.equal(e.view().address().port,address);assert.equal(e.readCount(),1);assert.equal(e.release(),0);
  assert.equal(await e.f.hash(),e.f.before);assert.equal(x.f.counter(),2);
});
for(const mode of ['authority-revoked','role-expired','queue-selection-lost','installation-lost'])test(mode+' during user confirmation; no receipt, no promotion',async t=>{
  const x=await attachFixture(t),{e}=x,h=await signIn(e.call),post=(p,v)=>e.call(route+p,'POST',v,h);
  assert.ok(await x.attach(x.candidate()));const {nonce}=JSON.parse((await post('/offer',{})).body);
  const options=await post('/options',{nonce});assert.equal(options.status,200);
  if(mode==='authority-revoked')x.revoke();if(mode==='role-expired')x.setRoleEnd(1);
  if(mode==='queue-selection-lost')x.drop();if(mode==='installation-lost')e.hold(false);
  const result=await post('/assert',{nonce,response:assertion(JSON.parse(options.body),2).response});
  assert.ok(result.status>=400);assert.deepEqual(x.receipts(),[]);assert.deepEqual(x.states(),['pending','pending']);assert.equal(x.commits(),0);
  assert.equal((await e.call('/owner/view/tasks','GET',undefined,h)).status,mode==='installation-lost'?403:200);assert.equal(await e.f.hash(),e.f.before);
});
test('no duplicate/reused or cross-installation holder, expired surface or lookalike queue; default reader has no attach method',async t=>{
  const limited=await bootFixture(t),readOnly=await limited.start();assert.ok(readOnly);assert.equal(readOnly.attachConnectivity,undefined);
  const x=await attachFixture(t),h=await signIn(x.e.call);
  for(const bad of [{root:lock({})},{installation:lock({})},{pin:lock({})},{realm:lock({})},{lease:lock({...x.l,epoch:'restore-2'})},
      {purpose:'activate-pilot-runner/v1'},{queue:lock({})},{expiresAt:1},{current:()=>false}]){
    assert.equal(await x.attach(x.candidate(bad)),null);assert.equal((await x.e.call(route,'GET',undefined,h)).status,404);
  }
  const held=x.candidate();const stage=await x.attach(held);assert.ok(stage);assert.equal(await x.attach(held),null);
  x.hc.abort();assert.equal((await x.e.call(route,'GET',undefined,h)).status,404);assert.equal(await x.attach(held),null);
  assert.deepEqual(x.receipts(),[]);assert.equal((await x.e.call('/owner/view/tasks','GET',undefined,h)).status,200);
});

test('separate surface lost in the SQLite transaction after insertion: no receipt survives, existing login remains',async t=>{
 const x=await attachFixture(t),{e}=x,h=await signIn(e.call);
 assert.ok(await x.attach(x.candidate()));const post=(p,v)=>e.call(route+p,'POST',v,h);
 const {nonce}=JSON.parse((await post('/offer',{})).body);const opts=await post('/options',{nonce});assert.equal(opts.status,200);
 x.injectExpiry();const out=await post('/assert',{nonce,response:assertion(JSON.parse(opts.body),2).response});
 assert.equal(out.status,403);assert.equal(x.afterAcquire(),2);assert.equal(x.commits(),1);
 assert.deepEqual(x.receipts(),[]);assert.deepEqual(x.states(),['pending','pending']);assert.equal(x.f.counter(),2);
 assert.equal((await e.call(route,'GET',undefined,h)).status,404);assert.equal((await e.call('/owner/view/tasks','GET',undefined,h)).status,200);
});
test('mounted surface without a current per-device role cannot disclose the selected device or request a signature',async t=>{
 const x=await attachFixture(t),h=await signIn(x.e.call);x.revoke();assert.ok(await x.attach(x.candidate()));
 const o=await x.e.call(route+'/offer','POST',{},h);assert.equal(o.status,503);assert.doesNotMatch(o.body,/runner-a|AA:/u);
 assert.equal(x.f.counter(),1);assert.deepEqual(x.receipts(),[]);assert.equal((await x.e.call('/owner/view/tasks','GET',undefined,h)).status,200);
});
test('the reader only accepts explicit tab proofs; a valid legacy-style cookie, another port and a query are not credentials', async t=>{
 const f=await fixture(t);assert.ok(f.open());const c=f.call();
 const page=await c('/owner/console'),opts=await c(base+'/options','POST',{}),x=JSON.parse(opts.body),w=assertion(x);
 assert.equal(opts.status,200);assert.match(x.attemptProof,/^[A-Za-z0-9_-]{43}$/u);
 const ambient={cookie:'__Host-hub-login-attempt='+x.attemptProof};
 assert.equal((await c(base+'/finish','POST',w,ambient)).status,403);
 const fin=await c(base+'/finish','POST',w,{authorization:'Bearer '+x.attemptProof}),s=JSON.parse(fin.body).sessionProof;
 assert.equal(fin.status,200);assert.notEqual(s,x.attemptProof);assert.match(s,/^[A-Za-z0-9_-]{43}$/u);
 const h={authorization:'Bearer '+s},self=await c('/owner/self','GET',undefined,h),view=await c('/owner/view/tasks','GET',undefined,h);
 assert.equal(self.status,200);assert.equal(JSON.parse(self.body).taskTitles,true);assert.equal(view.status,200);
 const legacy={cookie:'__Host-hub-owner-session='+s},other={...h,origin:'https://'+host+':48444'};
 for(const p of ['/owner/self','/owner/view/tasks']){
   assert.equal((await c(p,'GET',undefined,legacy)).status,403);
   assert.equal((await c(p,'GET',undefined,other)).status,403);
   assert.equal((await c(p,'GET',undefined,{authorization:'Bearer '+x.attemptProof})).status,403);
   assert.equal((await c(p+'?session='+s)).status,404);
 }
 assert.equal((await c(base+'/logout','POST',{},legacy)).status,403);
 const out=await c(base+'/logout','POST',{},h);assert.equal(out.status,204);
 assert.equal((await c('/owner/self','GET',undefined,h)).status,403);
 for(const r of [page,opts,fin,self,view,out]){
  assert.deepEqual(r.cookies,[]);assert.equal(r.headers['cache-control'],'no-store');
  assert.equal(r.headers['access-control-allow-origin'],undefined);
  assert.equal(r.headers['referrer-policy'],'no-referrer');
 }
});
