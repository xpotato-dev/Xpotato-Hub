import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { createServer, request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { Script } from 'node:vm';
import { encodeCBOR } from '@levischuck/tiny-cbor';
import { ownerBootstrapClaimSchema } from './owner-bootstrap-claim.mjs';
import { acquireOwnerStoreLock } from './owner-store-lock.mjs';
import { createProtectedOwnerEnrollment } from './protected-owner-enrollment.mjs';

const origin='https://owner.example.test', rpID='owner.example.test', endpoint='/owner/enroll';
const deployment={issuer:'hub-owner',origin,rpID};
const openssl=process.env.HUB_PILOT_OPENSSL ?? 'openssl';
const certResult=spawnSync(openssl,['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
  '-noenc','-days','1','-subj','/CN=owner.example.test','-addext','subjectAltName=DNS:owner.example.test',
  '-keyout','-','-out','-'],{encoding:'utf8'});
const makeProof=(challenge,{uv=true,proofOrigin=origin,crossOrigin=false}={})=>{
  const {publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const {x,y}=publicKey.export({format:'jwk'});
  const cose=encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(x,'base64url')],[-3,Buffer.from(y,'base64url')]]));
  const id=randomBytes(32);
  const auth=Buffer.concat([createHash('sha256').update(rpID).digest(),Buffer.of(0x41|(uv?4:0)),
    Buffer.alloc(4+16),Buffer.of(0,id.length),id,cose]);
  const attestation=encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',auth]]));
  return {id:id.toString('base64url'),rawId:id.toString('base64url'),type:'public-key',
    response:{clientDataJSON:Buffer.from(JSON.stringify({type:'webauthn.create',challenge,origin:proofOrigin,crossOrigin})).toString('base64url'),
      attestationObject:Buffer.from(attestation).toString('base64url'),transports:['internal']},
    clientExtensionResults:{}};
};
async function setup(t) {
  assert.equal(certResult.status,0,certResult.error?.message ?? certResult.stderr);
  const key=certResult.stdout.match(/-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/u)[0];
  const cert=certResult.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/u)[0];
  const dir=mkdtempSync(join(realpathSync(tmpdir()),'hub-enrollment-'));
  const db=new DatabaseSync(join(dir,'credentials.sqlite'));
  const sidecarPath=join(dir,'lock.sqlite'), sidecar=new DatabaseSync(sidecarPath);
  db.exec('CREATE TABLE owner_passkey_credentials(issuer TEXT,origin TEXT,rp_id TEXT,credential_id TEXT,version TEXT,public_key BLOB,counter INTEGER,active INTEGER) STRICT;');
  db.exec(ownerBootstrapClaimSchema);
  const ownerStoreLock=acquireOwnerStoreLock(db,sidecar,sidecarPath);
  assert.ok(ownerStoreLock);
  const controller=new AbortController(), first={}, second={}, receipt={};
  let remaining=true, pinned=false, operation={};
  const port=createProtectedOwnerEnrollment({deployment,signal:controller.signal,canEnroll:()=>!pinned,configuration:{
    ownerStoreLock, readBrowser(req) {
      // Test transport correlates fixture browser identity. This is not a production header contract.
      if(req.headers.cookie==='browser=fixture-b') return {context:second,operation};
      if(req.headers.cookie==='browser=fixture-a') return {context:first,operation,consentReceipt:remaining?receipt:undefined};
    }, consumeVerifiedConsent(supplied,scope) {
      if(!remaining || supplied!==receipt) return false;
      assert.deepEqual(scope,deployment);remaining=false;return true;
    },
  }});
  const server=createServer({key,cert},port);
  t.after(async()=>{
    controller.abort();
    await new Promise(resolve=>server.close(resolve));
    ownerStoreLock.close();
    db.close();
    for(const name of ['credentials.sqlite','lock.sqlite'])rmSync(join(dir,name));
    const {rmdirSync}=await import('node:fs');rmdirSync(dir);
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const get=(path,{method='GET',cookie='browser=fixture-a',from=origin,body=undefined}={})=>new Promise((resolve,reject)=>{
    const payload=body===undefined?undefined:JSON.stringify(body);
    const req=request({hostname:'127.0.0.1',port:server.address().port,servername:rpID,path,method,ca:cert,
      headers:{host:rpID,cookie,origin:from,...(payload===undefined?{}:{'content-type':'application/json',
        'content-length':Buffer.byteLength(payload)})}},res=>{
      const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({
        code:res.statusCode,headers:res.headers,text:Buffer.concat(chunks).toString()}));
    });
    req.on('error',reject); req.end(payload);
  });
  return {get,db,controller, pin:()=>{pinned=true;}, replaceOperation:()=>{operation={};}};
}
const post=(get,path,body,extra={})=>get(endpoint+path,{method:'POST',body,...extra});
test('exact HTTPS browser can enroll once using verified WebAuthn registration; status is not login',async t=>{
  const {get,db,controller}=await setup(t);
  assert.equal((await get(endpoint,{cookie:'absent'})).code,404);
  assert.equal((await get(endpoint+'?receipt=fixture')).code,404);
  const ui=await get(endpoint);
  assert.equal(ui.code,200);assert.equal(ui.headers['cache-control'],'no-store');
  assert.match(ui.text,/navigator\.credentials\.create/);
  assert.match(ui.headers['content-security-policy'],/frame-ancestors 'none'/);
  const script=ui.text.match(/<script nonce="([^"]+)">([\s\S]*?)<\/script>/u);
  assert.ok(script);
  assert(ui.headers['content-security-policy'].includes("'nonce-"+script[1]+"'"));
  assert.doesNotThrow(()=>new Script(script[2]));
  assert.equal((await post(get,'/options',{consentReceipt:'client-assertion'})).code,400);
  assert.equal((await post(get,'/options',{}, {from:'https://other.example.test'})).code,404);
  const start=await post(get,'/options',{});
  assert.equal(start.code,200);
  const options=JSON.parse(start.text);
  assert.equal(options.rp.id,rpID);assert.equal(options.authenticatorSelection.userVerification,'required');
  assert(!Object.hasOwn(options,'claim'));
  const proof=makeProof(options.challenge);
  assert.equal((await post(get,'/complete',proof,{cookie:'browser=fixture-b'})).code,403);
  assert.equal((await post(get,'/complete',proof)).code,204);
  assert.equal(db.prepare('SELECT credential_id FROM owner_passkey_credentials').get().credential_id,proof.id);
  assert.equal((await post(get,'/complete',proof)).code,403);
  assert.equal((await post(get,'/options',{})).code,409);
  controller.abort();assert.equal((await get(endpoint)).code,404);
});
for(const variant of ['expired','no-uv','bad-origin','cross-origin','independent-pin','replaced-operation']) {
  test('HTTPS enrollment refuses '+variant+' and never persists a credential',async t=>{
    const {get,db,pin,replaceOperation}=await setup(t);
    let simulatedTime=performance.now();
    if(variant==='expired')t.mock.method(performance,'now',()=>simulatedTime);
    const start=await post(get,'/options',{});assert.equal(start.code,200);
    const {challenge}=JSON.parse(start.text);
    const proof=makeProof(challenge,{uv:variant!=='no-uv',proofOrigin:variant==='bad-origin'?'https://evil.example.test':origin,crossOrigin:variant==='cross-origin'});
    if(variant==='expired')simulatedTime+=120_000;
    if(variant==='independent-pin')pin();
    if(variant==='replaced-operation')replaceOperation();
    assert.equal((await post(get,'/complete',proof)).code,variant==='independent-pin'?404:403);
    assert.equal(db.prepare('SELECT count(*) AS n FROM owner_passkey_credentials').get().n,0);
    assert.equal((await post(get,'/complete',makeProof(challenge))).code,variant==='independent-pin'?404:403);
  });
}

test('served registration UI gates duplicate submission, departure and back/forward restore',async t=>{
  const {get}=await setup(t), page=await get(endpoint);
  assert.match(page.text,/aria-describedby=status/);
  assert.match(page.text,/role=status aria-atomic=true/);
  const script=new Script(page.text.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/u)[1]);
  const options={rp:{id:rpID},challenge:'AA',user:{id:'AA'},excludeCredentials:[{id:'AA'}]};
  const deferred=()=>{
    let resolve,reject;
    const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});
    return {promise,resolve,reject};
  };
  function boot(env={}) {
    const events=new Map(), calls=[], ceremonies=[];
    const status={textContent:''}, button={disabled:false,addEventListener:(evt,fn)=>events.set(evt,fn)};
    const start=env.start??deferred(), finish=env.finish??deferred(), ceremony=env.ceremony??deferred();
    script.runInNewContext({AbortController,atob,btoa,addEventListener:(evt,fn)=>events.set(evt,fn),
      navigator:env.unsupported?{}:{credentials:{create: input=>{ceremonies.push(input);return ceremony.promise;}}},
      document:{getElementById:()=>status,querySelector:()=>button},
      fetch:(path,init)=>{calls.push({path,init});return path.endsWith('/options')?start.promise:finish.promise;},
    });
    return {events,calls,ceremonies,status,button,start,finish,ceremony};
  }
  const tick=()=>new Promise(resolve=>setImmediate(resolve));
  const response=()=>({ok:true,status:200,json:async()=>structuredClone(options)});
  {
    const ui=boot(), first=ui.events.get('click')(), duplicate=ui.events.get('click')();
    assert.equal(ui.calls.length,1);
    assert.equal(ui.button.disabled,true);
    ui.start.resolve(response()); await tick();
    assert.equal(ui.ceremonies.length,1);
    assert.equal(ui.ceremonies[0].signal,ui.calls[0].init.signal);
    ui.ceremony.resolve({toJSON:()=>({id:'synthetic-browser-result'})}); await tick();
    assert.equal(ui.calls.length,2);
    assert.deepEqual(JSON.parse(ui.calls[1].init.body),{id:'synthetic-browser-result'});
    ui.finish.resolve({ok:true,status:204});await Promise.all([first,duplicate]);await ui.events.get('click')();
    assert.match(ui.status.textContent,/Passkey saved/);
    assert.equal(ui.calls.length,2);
  }
  {
    const ui=boot(), first=ui.events.get('click')();
    ui.events.get('pagehide')({});
    assert.equal(ui.calls[0].init.signal.aborted,true);
    ui.start.resolve(response());await first;
    assert.equal(ui.ceremonies.length,0);
    ui.events.get('pageshow')({persisted:true});await ui.events.get('click')();
    assert.equal(ui.calls.length,1);
    assert.match(ui.status.textContent,/Reload/);
  }
  {
    const ui=boot(), first=ui.events.get('click')();
    ui.start.resolve(response()); await tick();
    ui.events.get('pageshow')({persisted:true});
    assert.equal(ui.ceremonies[0].signal.aborted,true);
    ui.ceremony.resolve({toJSON:()=>({id:'late'})});await first;
    assert.equal(ui.calls.length,1);
    assert.match(ui.status.textContent,/Reload/);
  }
  {
    const ui=boot(), first=ui.events.get('click')();
    ui.start.resolve(response());await tick();
    ui.ceremony.resolve({toJSON:()=>({id:'late-response'})});await tick();
    assert.equal(ui.calls.length,2);
    ui.events.get('pagehide')({});
    ui.finish.resolve({ok:true,status:204});await first;
    assert.match(ui.status.textContent,/Reload/);
    assert.doesNotMatch(ui.status.textContent,/Passkey saved/);
  }
  {
    const ui=boot(), first=ui.events.get('click')();
    ui.start.resolve(response()); await tick();
    ui.ceremony.reject(new Error('browser cancellation'));await first;await ui.events.get('click')();
    assert.equal(ui.calls.length,1);
    assert.match(ui.status.textContent,/not confirmed/);
  }
  {
    const ui=boot({unsupported:true});await ui.events.get('click')();
    assert.equal(ui.calls.length,0);
    assert.match(ui.status.textContent,/not confirmed/);
  }
});
