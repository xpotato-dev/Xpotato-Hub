// Synthetic acceptance-only HTTPS host. No production ingress is supplied
// by this fixture; the exact result comes from the ordinary read-only Hub.
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ownerBootstrapClaimSchema } from '../owner-bootstrap-claim.mjs';
import { acquireOwnerStoreLock } from '../owner-store-lock.mjs';
import { createServer, request } from 'node:https';
import { composeProtectedOwnerDeployment } from '../../../scripts/distribution/protected-owner-deployment.mjs';
import launcher from '../../../scripts/distribution/launcher.cjs';
import { encodeCBOR } from '@levischuck/tiny-cbor';

export async function openOwnerReadbackFixture({tls, dataPath, taskId, projectId, observation, residentIntake, formalization}) {
  const origin = 'https://fixture-owner.example.test', rpID = 'example.test';
  const credentialId = 'b3duZXI';
  const context = {}, browser = {};
  const { publicKey, privateKey } = generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const {x,y} = publicKey.export({format:'jwk'});
  const cose=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(x,'base64url'),
    Buffer.from('225820','hex'),Buffer.from(y,'base64url')]);
  const dir=mkdtempSync(join(realpathSync(tmpdir()),'hub-e2e-owner-'));
  const db=new DatabaseSync(join(dir,'credentials.sqlite'));
  const sidePath=join(dir,'owner-store.sqlite'), side=new DatabaseSync(sidePath);
  db.exec(`CREATE TABLE main.owner_passkey_credentials (
    issuer TEXT NOT NULL, origin TEXT NOT NULL, rp_id TEXT NOT NULL,
    credential_id TEXT NOT NULL, version TEXT NOT NULL, public_key BLOB NOT NULL,
    counter INTEGER NOT NULL, active INTEGER NOT NULL,
    PRIMARY KEY (issuer, origin, rp_id, credential_id)) STRICT;`);
  db.exec(ownerBootstrapClaimSchema);
  const lock=acquireOwnerStoreLock(db,side,sidePath);
  const scope=Object.freeze({issuer:'hub-owner',origin,rpID});
  const consent=Object.freeze({});
  let sessionId, pin, current=true, available=true;
  const operation = Object.freeze({});
  const lifetime = new globalThis.AbortController();
  let mounted, hosted;
  const selected = {
    dataPath,signal:lifetime.signal,ownerDb:db,observation,residentIntake,formalization,
    isHeld: value=>value===selected,
    ownerIngress:{
      ...scope,visibleTaskIds:[{projectId,taskId}],
      readPinnedOwner:()=>current ? pin ?? null : undefined,
      resolveOwnerRequest:req=>req.socket.authorized && req.headers.host===new URL(origin).host
        ? {origin,context,sessionId} : null,
      verifyIngress:value=>value===context ? {origin,browser} : null,
      enrollment:{
        ownerStoreLock:lock,
        readBrowser(req,selection) {
          if(!current || !req.socket.authorized || selection!==undefined && selection.origin!==origin) return;
          return {context,operation,consentReceipt:available?consent:undefined};
        },
        consumeVerifiedConsent(value,selection){
          if(!current || !available || value!==consent || selection.issuer!==scope.issuer ||
            selection.origin!==origin || selection.rpID!==rpID) return false;
          available=false;
          return true;
        },
      },
      mountOwner(api) {
        mounted=api;
        return ()=>{mounted=null;};
      },
    },
  };
  const provider = composeProtectedOwnerDeployment(selected);
  const chosenPath='/owner/self';
  const server=createServer({...tls,ca:tls.cert,requestCert:true,rejectUnauthorized:true},
    async (req,res)=>{
      if(['/owner/enroll','/owner/enroll/options','/owner/enroll/complete'].includes(req.url)) {
        if(!mounted?.enroll) return res.writeHead(404).end();
        return mounted.enroll(req,res);
      }
      if(req.url!==chosenPath || req.method!=='GET') return res.writeHead(404).end();
      let verified=false;
      mounted?.readSelf(req,{writeHead(code){verified=code===200;return this;},end(){}});
      const reply=(code,body='')=>res.writeHead(code,{'cache-control':'no-store','content-type':'application/json'}).end(body);
      if(!verified) return reply(403);
      try {
        const response=await globalThis.fetch('http://127.0.0.1:'+hosted.viewer.address().port+'/api/tasks?id='+taskId);
        const result=await response.json();
        verified=false;
        mounted?.readSelf(req,{writeHead(code){verified=code===200;return this;},end(){}});
        if(!verified || response.status!==200 || result.task?.id!==taskId) return reply(403);
        const {id,status,owner:assignee,nextAction}=result.task;
        return reply(200,JSON.stringify({revision:result.revision,task:{id,status,owner:assignee,nextAction},
          ...(result.latestRun ? {latestRun:result.latestRun} : {})}));
      } catch { return reply(403); }
    });
  try {
    const raw = {...provider,mountOwner(){throw Error('uncomposed enrollment mounted');}};
    if(await launcher.startEmbeddedProtectedOwner({dataPath,port:0,signal:lifetime.signal},raw)!==null) {
      throw Error('an uncomposed provider must not expose enrollment');
    }
    const real = provider.readHeld();
    const {enrollment,...rawOwner}=real.owner;
    let injected=false;
    // Raw legacy owner providers remain read-only. A change while launch is
    // awaiting startup must not enable enrollment after admission.
    const mutable = {...real,owner:rawOwner};
    const late = await launcher.startEmbeddedProtectedOwner({dataPath,port:0,signal:lifetime.signal},{
      readHeld:()=>mutable,
      isHeld(value){
        if(!injected){injected=true;mutable.owner.enrollment=enrollment;}
        return value===mutable;
      },
      mountOwner(api){
        if(api.enroll!==undefined) throw Error('late raw enrollment mounted');
        return ()=>{};
      },
    });
    if(!late || !injected) throw Error('raw read-only branch did not start');
    await late.close();
    hosted = await launcher.startEmbeddedProtectedOwner({dataPath,port:0,signal:lifetime.signal},provider);
    if (!hosted) throw Error('fixture composition did not start');
    await once(server.listen(0,'127.0.0.1'),'listening');
  } catch (error) {
    lifetime.abort();
    try { await hosted?.closed; }
    finally { lock?.close(); db.close(); rmSync(dir,{recursive:true,force:true}); }
    throw error;
  }
  const exchange = (path,{method='GET',body,authenticated=true}={}) => new Promise((resolve,reject)=>{
    const content=body===undefined?undefined:JSON.stringify(body);
    const req=request({hostname:'127.0.0.1',port:server.address().port,
      ca:tls.cert,...(authenticated?{key:tls.key,cert:tls.cert}:{}),path,method,
      headers:{host:new URL(origin).host,origin,...(content===undefined?{}:{
        'content-type':'application/json','content-length':Buffer.byteLength(content)})}},async res=>{
      let text='';for await(const chunk of res)text+=chunk;
      resolve({status:res.statusCode,text});
    });
    req.on('error',reject);req.end(content);
  });
  const enroll = async () => {
    if(mounted.begin(context)!==undefined || !mounted.enroll) return false;
    const page=await exchange('/owner/enroll');
    if(page.status!==200 || !page.text.includes('navigator.credentials.create')) return false;
    const start=await exchange('/owner/enroll/options',{method:'POST',body:{}});
    if(start.status!==200 || db.prepare('SELECT count(*) n FROM owner_passkey_credentials').get().n!==0) return false;
    const options=JSON.parse(start.text);
    if(options.rp.id!==rpID || options.authenticatorSelection.userVerification!=='required') return false;
    const id=Buffer.from(credentialId,'base64url');
    const auth=Buffer.concat([createHash('sha256').update(rpID).digest(),Buffer.of(0x45,0,0,0,1),
      Buffer.alloc(16),Buffer.of(0,id.length),id,cose]);
    const attestation=encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',auth]]));
    const proof={id:credentialId,rawId:credentialId,type:'public-key',clientExtensionResults:{},
      response:{clientDataJSON:Buffer.from(JSON.stringify({type:'webauthn.create',challenge:options.challenge,
        origin,crossOrigin:false})).toString('base64url'),attestationObject:Buffer.from(attestation).toString('base64url')}};
    const finish=await exchange('/owner/enroll/complete',{method:'POST',body:proof});
    if(finish.status!==204 || mounted.begin(context)!==undefined ||
       (await exchange('/owner/enroll/complete',{method:'POST',body:proof})).status!==403) return false;
    const saved=db.prepare('SELECT credential_id,version FROM owner_passkey_credentials').get();
    if(saved?.credential_id!==credentialId || !saved.version) return false;
    // This opt-in fixture independently pins the credential only after verified
    // enrollment. Production pin publication is never inferred from this test.
    pin={credentialId,version:saved.version};
    return (await exchange('/owner/enroll')).status===404;
  };
  return {
    recordResidentBrief:hosted.recordResidentBrief,
    formalizeBriefCandidate:provider.formalizeBriefCandidate,
    async login() {
      if (!await enroll()) return false;
      const begun=mounted.begin(context);
      const bytes=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:begun.options.challenge,origin}));
      const auth=Buffer.concat([createHash('sha256').update(rpID).digest(),Buffer.from([5,0,0,0,2])]);
      const sig=sign('sha256',Buffer.concat([auth,createHash('sha256').update(bytes).digest()]),privateKey);
      sessionId=await mounted.finish(context,{browserBinding:begun.browserBinding,response:{
        id:credentialId,rawId:credentialId,type:'public-key',clientExtensionResults:{},
        response:{clientDataJSON:bytes.toString('base64url'),authenticatorData:auth.toString('base64url'),signature:sig.toString('base64url')},
      }});
      return !!sessionId && db.prepare('SELECT counter FROM main.owner_passkey_credentials').get().counter===2;
    },
    detail() {
      return new Promise((resolve,reject)=>{
        const req=request({hostname:'127.0.0.1',port:server.address().port,
          ca:tls.cert,key:tls.key,cert:tls.cert,path:chosenPath,headers:{host:new URL(origin).host}},async res=>{
          let body='';
          for await(const chunk of res) body+=chunk;
          resolve({status:res.statusCode,body:body ? JSON.parse(body) : null});
        });
        req.on('error',reject); req.end();
      });
    },
    revoke() { current=false; },
    async close() {
      lifetime.abort();
      try { await Promise.all([hosted.closed,new Promise(resolve=>server.close(resolve))]); }
      finally { lock?.close(); db.close(); rmSync(dir,{recursive:true}); }
    },
  };
}
