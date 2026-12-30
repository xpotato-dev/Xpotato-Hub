import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {createHash} from 'node:crypto';
import {createOwnerRunnerJoin} from './host.mjs';
import {fixture,fp,other,hash} from '../runner-approval-host/fixture.test-helper.mjs';
import {host,origin,base,key,cert,publicKey,id,assertion,memoryTlsClient} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {PROFILE,SCOPE} from '../../local-runner/protocol.mjs';

const approval='/owner/runner-approval';
function env(t){
 const f=fixture(t), ctl=new AbortController();let at=1000,ver='v1',count=0,selected=true,grant=null,seen,release=0;
 const s={runner:'runner-a',registrationGeneration:'reg-gen-1',fingerprint:fp,packageSha256:hash,expiresAt:10000};
 const expectedOwner=createHash('sha256').update(JSON.stringify(['pinned-owner/v1','hub-owner',origin,host,id,'v1'])).digest('hex');
 const args={origin,rpID:host,signal:ctl.signal,readPinnedOwner:()=>ver?{credentialId:id,version:ver}:null,
   readOwnerCredential:()=>ver?{id,version:ver,publicKey,counter:count}:undefined,
   updateOwnerCounter:u=>u.counter===count&&u.credentialVersion===ver&&(count=u.newCounter)>0,
   monotonicClock:()=>at,wallClock:()=>at,db:f.db,installation:f.conf.installation,epoch:f.conf.epoch,ledgerHeld:f.conf.ledgerHeld,
   selectInstall:b=>{seen=b;return selected?{...s}:null;},
   holdApproval:(_req,_browser,subject)=>{
     // Test-only: compare to a separate pre-existing exact grant; never accept whatever the UI requests.
     if(!grant || Object.keys(subject).length!==Object.keys(grant).length || !Object.entries(subject).every(([k,v])=>grant[k]===v))return;
     const current=grant;
     return {authorizedSubject:subject,approvalId:'qa-independent-approval-1',expiresAt:current.expiresAt,current:()=>grant===current,
       release:()=>{release++;grant=null;}};
   }};
 const joined=createOwnerRunnerJoin(args);
 const server=createServer({key,cert,minVersion:'TLSv1.3'},joined.handle),call=memoryTlsClient(t,server);
 t.after(()=>{ctl.abort();joined.close();});
 const next=f.hub.invite('runner-b');assert.equal(f.hub.join({fingerprint:other,validFrom:1,validTo:30000},next.token).state,'pending');
 const pair=()=>f.db.prepare('SELECT runner,state FROM runners ORDER BY runner').all().map(r=>[r.runner,r.state]);
 const post=async(path,v,cookie)=>call(approval+path,'POST',v,cookie?{cookie}:{});
 async function signIn(){
   const b=await call(base+'/options','POST',{});assert.equal(b.status,200);
   const r=await call(base+'/finish','POST',assertion(JSON.parse(b.body),count+1),{cookie:b.cookies[0].split(';')[0]});assert.equal(r.status,204);
   return r.cookies[1].split(';')[0];}
 async function offer(cookie){const r=await post('/offer',{},cookie);assert.equal(r.status,200);const o=JSON.parse(r.body);assert.equal(o.runner,'runner-a');return o;}
 function issue(o,override={}){ // represents separately administered test provider; never part of createOwnerRunnerJoin
   assert.equal(seen.ownerId,expectedOwner);assert.match(seen.sessionGeneration,/^[a-f0-9-]{36}$/);
   const {digest}=f.db.prepare("SELECT digest FROM invitations WHERE runner='runner-a'").get();
   grant={purpose:'activate-pilot-runner/v1',origin,issuer:'hub-owner',installation:f.conf.installation,epoch:f.conf.epoch,
     ownerId:expectedOwner,sessionGeneration:seen.sessionGeneration,runner:'runner-a',registrationGeneration:'reg-gen-1',
     fingerprint:fp,packageSha256:hash,...SCOPE,profile:PROFILE,inviteBinding:digest,nonce:o.nonce,expiresAt:o.expiresAt,...override};}
 return {f,call,post,signIn,offer,issue,pair,stop:()=>ctl.abort(),version:x=>{ver=x;},time:x=>{at=x;},select:x=>{selected=x;},
   release:()=>release, setBuild:x=>{s.packageSha256=x;}, snapshot:()=>seen};
}
const wait=[['runner-a','pending'],['runner-b','pending']];
test('verified passkey identity reaches protected page but no grant changes no runner; exact separate consent activates just one',async t=>{
 const f=env(t);assert.equal((await f.call(approval)).status,403);
 assert.equal((await f.call('/owner/enroll')).status,404);assert.equal((await f.call('/runner/v1/join','POST',{})).status,404);
 const cookie=await f.signIn();assert.equal((await f.call(approval,'GET',undefined,{cookie})).status,200);
 assert.equal(JSON.parse((await f.call('/owner/self','GET',undefined,{cookie})).body).scope,'owner.self.read');
 let o=await f.offer(cookie);assert.equal(o.fingerprint,fp);assert.equal(o.packageSha256,hash);assert.equal(o.profile,PROFILE);
 assert.equal((await f.post('/confirm',{nonce:o.nonce},cookie)).status,403);assert.deepEqual(f.pair(),wait);assert.equal(f.f.nrows(),0);
 o=await f.offer(cookie);f.issue(o);
 const ok=await f.post('/confirm',{nonce:o.nonce},cookie);assert.equal(ok.status,200);assert.equal(JSON.parse(ok.body).state,'activation-committed');
 assert.deepEqual(f.pair(),[['runner-a','active'],['runner-b','pending']]);assert.equal(f.f.nrows(),1);assert.equal(f.release(),1);
 assert.equal(JSON.parse((await f.post('/receipt',{nonce:o.nonce},cookie)).body).state,'previously-activated');
 assert.equal((await f.post('/confirm',{nonce:o.nonce},cookie)).status,403);assert.equal(f.f.nrows(),1);
});
test('independent authority cannot authorize the wrong target, package, generation, use or browser session',async t=>{
 const f=env(t),cookie=await f.signIn();
 for(const override of [{runner:'runner-b'},{fingerprint:other},{packageSha256:'2'.repeat(64)},{registrationGeneration:'other'},
   {purpose:'unrelated-action'},{profile:'different-use'},{sessionGeneration:'unrelated-session'},{ownerId:'unknown-owner'}]){
   const o=await f.offer(cookie);f.issue(o,override);assert.equal((await f.post('/confirm',{nonce:o.nonce},cookie)).status,403);
   assert.deepEqual(f.pair(),wait);assert.equal(f.f.nrows(),0);}
 const o=await f.offer(cookie);f.issue(o);f.setBuild('2'.repeat(64));
 assert.equal((await f.post('/confirm',{nonce:o.nonce},cookie)).status,403);assert.deepEqual(f.pair(),wait);
 f.select(false);assert.equal((await f.post('/offer',{},cookie)).status,403);
});
test('session rotation invalidates former consent; revoked pinned identity and lost supervisor deny immediately',async t=>{
 const f=env(t),old=await f.signIn(),o=await f.offer(old);f.issue(o);const gen=f.snapshot().sessionGeneration;
 const next=await f.signIn();assert.equal((await f.post('/confirm',{nonce:o.nonce},old)).status,403);
 assert.equal((await f.post('/confirm',{nonce:o.nonce},next)).status,403);
 const fresh=await f.offer(next);assert.notEqual(gen,f.snapshot().sessionGeneration);f.issue(fresh);f.version('v2');
 assert.equal((await f.post('/confirm',{nonce:fresh.nonce},next)).status,403);assert.equal((await f.call(approval,'GET',undefined,{cookie:next})).status,403);
 f.stop();assert.equal((await f.call(base)).status,404);assert.equal((await f.call(approval)).status,404);assert.deepEqual(f.pair(),wait);
});
test('expired real owner session, logout, and cross-site context are denied without a pilot activation', async t=>{
 const f=env(t);let c=await f.signIn();
 assert.equal((await f.call(approval,'GET',undefined,{cookie:c,'sec-fetch-site':'cross-site'})).status,403);
 const old=await f.offer(c);f.issue(old);assert.equal((await f.call(base+'/logout','POST',{}, {cookie:c})).status,204);
 assert.equal((await f.post('/confirm',{nonce:old.nonce},c)).status,403);
 c=await f.signIn();const o=await f.offer(c);f.issue(o);f.time(601001);
 assert.equal((await f.call(approval,'GET',undefined,{cookie:c})).status,403);assert.equal((await f.post('/confirm',{nonce:o.nonce},c)).status,403);
 assert.deepEqual(f.pair(),wait);assert.equal(f.f.nrows(),0);
});

test('no default arm and no caller-selected identity substituted for the independently pinned owner',()=>{
 assert.throws(()=>createOwnerRunnerJoin());
 assert.throws(()=>createOwnerRunnerJoin({origin,rpID:host,signal:new AbortController().signal,readBrowser:()=>({})}),/Pinned identity only/);
});

test('first explicit sign-in after an independent pin rotation uses only the current identity',async t=>{
 const f=env(t),previous=await f.signIn(),completed=await f.offer(previous);f.issue(completed);
 assert.equal((await f.post('/confirm',{nonce:completed.nonce},previous)).status,200);
 f.version('v2'); // Do not read /self or use the old cookie before the next explicit login.
 const fresh=await f.signIn();
 assert.equal((await f.call('/owner/self','GET',undefined,{cookie:previous})).status,403);
 assert.equal((await f.call('/owner/self','GET',undefined,{cookie:fresh})).status,200);
 const readback=await f.post('/receipt',{nonce:completed.nonce},fresh);
 assert.equal(readback.status,200);assert.deepEqual(JSON.parse(readback.body),{state:'no-confirmed-receipt'});
 assert.equal(f.f.nrows(),1);assert.deepEqual(f.pair(),[['runner-a','active'],['runner-b','pending']]);
});
test('a withdrawn pin does not issue a new challenge or carry over the former consent',async t=>{
 const f=env(t),previous=await f.signIn(),o=await f.offer(previous);f.issue(o);f.version(null);
 assert.equal((await f.call(base+'/options','POST',{})).status,403);
 assert.equal((await f.post('/confirm',{nonce:o.nonce},previous)).status,403);
 assert.deepEqual(f.pair(),wait);assert.equal(f.f.nrows(),0);
});

test('joined screen offers only the fixed follow-up GET, never an automatic confirmation',async t=>{
 const f=env(t),page=await f.call(base);assert.equal(page.status,200);
 assert.match(page.body,/<a hidden id="runner-next" href="\/owner\/runner-approval">登録待ち端末を確認<\/a>/u);
 assert.equal((await f.call(approval)).status,403);const cookie=await f.signIn();
 assert.equal((await f.call(approval,'GET',undefined,{cookie})).status,200);
 assert.deepEqual(f.pair(),wait);assert.equal(f.f.nrows(),0);
});
