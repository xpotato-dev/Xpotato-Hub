import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {host,origin,base,key,cert,publicKey,id,assertion,memoryTlsClient} from './tls-authenticator.test-helper.mjs';
import {createProtectedOwnerServices} from '../protected-owner-services.mjs';
import {createOwnerLoginPort} from './login.mjs';

function env(t) {
 let elapsed=1000,counter=0,valid=true;
 const lifetime=new AbortController(),deploy=new AbortController();
 const port=createOwnerLoginPort({origin,signal:lifetime.signal,elapsed:()=>elapsed});
 const scope={issuer:'hub-owner',rpID:host,origin};
 const svc=createProtectedOwnerServices({sessionConfiguration:{...scope,verifyIngress:port.verifyIngress,monotonicClock:()=>elapsed,wallClock:()=>elapsed,
  readOwnerCredential:()=>valid?{id,version:'v1',publicKey,counter}:undefined,
  updateOwnerCounter:u=>{if(!valid||u.credentialVersion!=='v1'||u.counter!==counter)return false;counter=u.newCounter;return true;}},
  readPinnedOwner:()=>valid?{credentialId:id,version:'v1'}:null,resolveOwnerRequest:port.resolveOwnerRequest});
 const api={origin,begin:svc.beginOwnerSession,finish:svc.finishOwnerSession,logout:svc.logoutOwnerSession};
 const server=createServer({key,cert,minVersion:'TLSv1.3'},(req,res)=>req.url==='/owner/self'?svc.ownerSelf(req,res):port.handle(req,res));
 const call=memoryTlsClient(t,server);t.after(()=>{lifetime.abort();svc.stopOwnerSessions();});
 const mount=()=>port.mount(api,deploy.signal);
 async function begin(){const o=await call(base+'/options','POST',{});assert.equal(o.status,200);return {input:JSON.parse(o.body),cookie:o.cookies[0].split(';')[0],flags:o.cookies[0]};}
 async function finish(b){const r=await call(base+'/finish','POST',assertion(b.input,counter+1),{cookie:b.cookie});assert.equal(r.status,204);assert.equal(r.body,'');assert.equal(r.cookies.length,2);return {cookie:r.cookies[1].split(';')[0],flags:r.cookies[1]};}
 return {call,mount,begin,finish,revoke:()=>{valid=false;},expire:ms=>{elapsed+=ms;},deployAbort:()=>deploy.abort(),counter:()=>counter};}
test('stock off; private direct-HTTPS sign in and existing signed passkey verification produce only owner.self.read',async t=>{
 const f=env(t);assert.equal((await f.call(base)).status,404);f.mount();
 assert.doesNotMatch((await f.call(base)).body,/runner-next|\/owner\/runner-approval/u);
 assert.match((await f.call(base)).body,/パスキー/);assert.match((await f.call(base+'/ui.js')).body,/navigator.credentials.get/);
 const b=await f.begin();assert.match(b.flags,/Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=120/);assert.equal(b.input.options.userVerification,'required');
 assert.equal((await f.call('/owner/self','GET',undefined,{cookie:b.cookie})).status,403);const s=await f.finish(b);
 assert.match(s.flags,/Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=600/);assert.notEqual(s.cookie,b.cookie);assert.equal(f.counter(),1);
 const r=await f.call('/owner/self','GET',undefined,{cookie:s.cookie});assert.equal(r.status,200);assert.equal(JSON.parse(r.body).scope,'owner.self.read');
 assert.equal((await f.call('/owner/runner-approval/confirm','POST',{}, {cookie:s.cookie})).status,404);
 assert.equal((await f.call(base+'/finish','POST',assertion(b.input),{cookie:b.cookie})).status,403);
 f.revoke();assert.equal((await f.call('/owner/self','GET',undefined,{cookie:s.cookie})).status,403);
});
test('same-site POST, session expiry and protected deployment teardown',async t=>{
 const f=env(t);f.mount();assert.equal((await f.call(base+'/options','POST',{}, {origin:'https://else.example.test'})).status,403);
 assert.equal((await f.call(base+'/options','POST',{}, {'sec-fetch-site':'cross-site'})).status,403);
 assert.equal((await f.call(base+'/options','POST',{}, {host:'wrong.example.test'})).status,404);
 const b=await f.begin();f.expire(120000);assert.equal((await f.call(base+'/finish','POST',assertion(b.input),{cookie:b.cookie})).status,403);
 const next=await f.begin(),s=await f.finish(next);assert.equal((await f.call('/owner/self','GET',undefined,{cookie:s.cookie})).status,200);
 f.expire(600000);assert.equal((await f.call('/owner/self','GET',undefined,{cookie:s.cookie})).status,403);
 f.deployAbort();assert.equal((await f.call(base)).status,404);
});
test('logout invalidates readback, missing/ambiguous attempt cookies and wrong challenge binding do not sign in',async t=>{
 const f=env(t);f.mount();const b=await f.begin(),v=assertion(b.input);
 assert.equal((await f.call(base+'/finish','POST',v)).status,403);assert.equal((await f.call(base+'/finish','POST',v,{cookie:b.cookie+'; '+b.cookie})).status,403);
 assert.equal((await f.call(base+'/finish','POST',{...v,browserBinding:'obsolete'},{cookie:b.cookie})).status,403);assert.equal(f.counter(),0);
 const c=await f.begin(),s=await f.finish(c);assert.equal((await f.call(base+'/logout','POST',{}, {cookie:s.cookie})).status,204);assert.equal((await f.call('/owner/self','GET',undefined,{cookie:s.cookie})).status,403);
});

test('browser script executes a single intended sign-in with synthetic platform credential and real HTTPS handler',async t=>{
 const {runInNewContext}=await import('node:vm');const f=env(t);f.mount();
 const html=await f.call(base),src=await f.call(base+'/ui.js');assert.equal(html.status,200);assert.match(html.body,/id="go"/);assert.match(html.body,/id="out"/);
 let cookie,attempts=0;const seen=[],fields={'#out':{},'#go':{disabled:false,addEventListener(k,fn){this[k]=fn;}}};
 const exactArray=b=>{const x=Buffer.from(b,'base64url');return x.buffer.slice(x.byteOffset,x.byteOffset+x.byteLength);};
 const navigator={credentials:{get:async({publicKey})=>{attempts++;const ch=Buffer.from(publicKey.challenge).toString('base64url');
  assert.equal(publicKey.userVerification,'required');assert.equal(Buffer.from(publicKey.allowCredentials[0].id).toString('base64url'),id);
  const expected=assertion({options:{challenge:ch}}).response;
  return {id,rawId:exactArray(id),type:'public-key',getClientExtensionResults:()=>({}),response:{clientDataJSON:exactArray(expected.response.clientDataJSON),authenticatorData:exactArray(expected.response.authenticatorData),signature:exactArray(expected.response.signature),userHandle:null}};}}};
 runInNewContext(src.body,{performance,navigator,location:{reload(){}},addEventListener(){},document:{querySelector:k=>fields[k]},AbortController,atob,btoa,fetch:async(p,r)=>{
   seen.push(p);const resp=await f.call(p,'POST',JSON.parse(r.body),cookie?{cookie}:{});
   const last=resp.cookies.at(-1);if(last)cookie=last.split(';')[0];return {ok:resp.status>=200&&resp.status<300,status:resp.status,json:()=>JSON.parse(resp.body)};}});
 await Promise.all([fields['#go'].click(),fields['#go'].click()]);assert.equal(attempts,1);assert.deepEqual(seen,[base+'/options',base+'/finish']);assert.match(fields['#out'].textContent,/まだ承認していません/);
 assert.equal(JSON.parse((await f.call('/owner/self','GET',undefined,{cookie})).body).scope,'owner.self.read');
});

test('cancelled browser prompt and reloaded page respect pending lifetime without a retry or logout',async t=>{
 const {runInNewContext}=await import('node:vm'),f=env(t);f.mount();
 // A previously signed-in session stays live during a second pending attempt, including its cancellation.
 const prior=await f.finish(await f.begin());
 const src=(await f.call(base+'/ui.js')).body;let when=0,attempts=0,requests=0,preCookie;
 const build=()=>{
  let wake;const el={'#out':{},'#go':{addEventListener(k,fn){this[k]=fn;}}};
  runInNewContext(src,{performance:{now:()=>when},navigator:{credentials:{get:async()=>{attempts++;throw Error('browser cancelled');}}},
    location:{reload(){}},addEventListener(){},document:{querySelector:k=>el[k]},AbortController,atob,btoa,
    setTimeout(fn,ms){wake={fn,ms};return 1;},clearTimeout(){},fetch:async(p,r)=>{requests++;const resp=await f.call(p,'POST',JSON.parse(r.body),preCookie?{cookie:preCookie}:{});
      if(resp.cookies[0])preCookie=resp.cookies[0].split(';')[0];
      return {ok:resp.status===200,status:resp.status,headers:{get:k=>resp.headers[k]},json:()=>JSON.parse(resp.body)};}});
  return {el,again:()=>el['#go'].click(),timer:()=>wake};
 };
 const u=build();await u.again();assert.equal(attempts,1);assert.equal(requests,1);
 assert.equal(u.el['#go'].disabled,true);assert.match(u.el['#out'].textContent,/120秒/);assert.equal(u.timer().ms,120000);
 await u.again();assert.equal(requests,1);
 f.expire(119999);when+=119999;
 // Fresh page doesn't know when the other page started; use the server's ceiling in seconds.
 const outside=await f.call(base+'/options','POST',{});assert.equal(outside.status,409);assert.equal(outside.headers['retry-after'],'120');
 const reload=build();await reload.again();assert.equal(requests,2);assert.equal(attempts,1);
 assert.equal(reload.el['#go'].disabled,true);assert.match(reload.el['#out'].textContent,/1秒/);assert.equal(reload.timer().ms,1000);
 assert.equal((await f.call('/owner/self','GET',undefined,{cookie:prior.cookie})).status,200);
 f.expire(1);when++;u.timer().fn();assert.equal(u.el['#go'].disabled,false);assert.equal(requests,2);
 await u.again();assert.equal(requests,3);assert.equal(attempts,2);
 assert.equal((await f.call('/owner/self','GET',undefined,{cookie:prior.cookie})).status,200);
});
