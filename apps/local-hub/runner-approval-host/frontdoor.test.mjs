import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {Agent,request} from 'node:https';
import { connect } from 'node:tls';
import {Duplex} from 'node:stream';
import {fixture} from './fixture.test-helper.mjs';
import {composeRunnerApproval} from './approval.mjs';
import {createRunnerApprovalFrontdoor} from './frontdoor.mjs';
const origin='https://pair.example.test:48443',base='/owner/runner-approval';
const ephemeral=spawnSync('openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-days','1','-subj','/CN=pair.example.test','-addext','subjectAltName=DNS:pair.example.test','-keyout','-','-out','-'],{encoding:'utf8'});
const key=ephemeral.stdout?.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/u)?.[0];
const cert=ephemeral.stdout?.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/u)?.[0];
async function rig(t,configure=()=>({})){
 assert.ok(key&&cert,'ephemeral test certificate required');
 const f=fixture(t),known=new WeakSet();let fixtureCredentialAccepted=true;
 const api=composeRunnerApproval({...f.conf,...configure(f),readBrowser:req=>known.has(req.socket)&&fixtureCredentialAccepted?f.conf.readBrowser(f.req):null});
 const server=createRunnerApprovalFrontdoor(api,{key,cert});
 // FIXTURE ONLY: outside this test, TLS connection alone never identifies an owner.
 server.prependListener('secureConnection',socket=>known.add(socket));
 const agent=new Agent({keepAlive:false,maxCachedSessions:0});
 agent.createConnection=options=>{
  const side=()=>new Duplex({read(){},write(b,_,cb){this.peer.push(b);cb();},final(cb){this.peer.push(null);cb();},destroy(e,cb){this.peer.push(null);cb(e);}});
  const client=side(),peer=side();client.peer=peer;peer.peer=client;
  server.emit('connection',peer);
  return connect({...options,socket:client,servername:'pair.example.test',ca:cert,rejectUnauthorized:true});
 };
 t.after(()=>{agent.destroy();server.close();}); // does not bind any system/network port
 const call=(p,method='GET',data,hs={})=>new Promise((resolve,reject)=>{
  const req=request(origin+p,{method,agent,headers:{...(method==='POST'?{origin,'content-type':'application/json'}:{}),...hs}},res=>{
    let text='';res.setEncoding('utf8');res.on('data',b=>text+=b);res.on('end',()=>resolve({code:res.statusCode,text,h:res.headers}));
  });req.on('error',reject);req.end(data);
 });
 return {f,call,anon:()=>{fixtureCredentialAccepted=false;}};
}
test('explicit in-process TLS frontdoor: page→offer→one confirmation→read-only receipt; no network listener or public trust setup',async t=>{
 const {f,call}=await rig(t);
 const page=await call(base);assert.equal(page.code,200);assert.match(page.text,/一度承認/);assert.equal(page.h['cache-control'],'no-store');
 assert.equal((await call(base+'/ui.js')).code,200);
 const o=JSON.parse((await call(base+'/offer','POST','{}')).text);assert.equal(f.ledger(),'pending');
 const msg=JSON.stringify({nonce:o.nonce});assert.equal(JSON.parse((await call(base+'/confirm','POST',msg)).text).state,'activation-committed');
 assert.equal(f.ledger(),'active');assert.equal((await call(base+'/confirm','POST',msg)).code,403);
 assert.equal(JSON.parse((await call(base+'/receipt','POST',msg)).text).state,'previously-activated');
});
test('private listener admits only exact origin / fixed routes / exact commands, no viewer, remote shell or other capabilities',async t=>{
 const {f,call,anon}=await rig(t);assert.equal((await call('/owner/self')).code,404);assert.equal((await call('/runner/v1/join','POST','{}')).code,404);
 assert.equal((await call(base+'/offer')).code,405);
 assert.equal((await call(base+'/offer','POST','{}',{origin:'https://other.example.test'})).code,403);
 assert.equal((await call(base+'/offer','POST','{}',{host:'other.example.test'})).code,403);
 assert.equal((await call(base+'/offer','POST','{"fingerprint":"user-input"}')).code,400);
 anon();assert.equal((await call(base,'GET',undefined,{'x-forwarded-user':'owner-a'})).code,403);
 assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),0);
});

test('authenticated confirm without a registered source reports unconfigured, not a success or a retry',async t=>{
 const {f,call}=await rig(t,()=>({holdApproval:undefined}));
 const o=JSON.parse((await call(base+'/offer','POST','{}')).text),v=JSON.stringify({nonce:o.nonce});
 const r=await call(base+'/confirm','POST',v);assert.equal(r.code,503);assert.deepEqual(JSON.parse(r.text),{state:'approval-source-unavailable'});
 assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),0);assert.equal(JSON.parse((await call(base+'/receipt','POST',v)).text).state,'no-confirmed-receipt');
});
