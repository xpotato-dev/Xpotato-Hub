import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {createServer} from 'node:https';
import {key,cert,host,origin,id,publicKey,memoryTlsClient} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {startSelectedOwnerReader} from './cold-start.mjs';
import {openHub} from '../../local-runner/storage.mjs';
import {provisionConnectivitySchema} from '../runner-approval-host/approval.mjs';
import {PROBE_ACTION} from '../runner-approval-host/connectivity-source.mjs';
import {qaRole,connectivityFixture} from '../runner-approval-host/connectivity.test-helper.mjs';
import {lock,grant,pid,pair,ownerIdFor,fixture} from './scope.test-helper.mjs';
export async function bootFixture(t,options={}){
  const fixtureOrigin=options.fixtureOrigin??origin, f=await fixture(t,{deferRuntime:true,fixtureOrigin}),routeLife=new globalThis.AbortController(),g=grant(undefined,ownerIdFor(fixtureOrigin));let call,view,release=0,readerHeld=0;
  let allowed=true,boot,readCount=0;
  const scope=lock({visibleProjectIds:lock([pid]),visibleTaskIds:lock([pair('read-a'),pair('read-b')])});
  const s=lock({...f.hub,grant:g,purpose:'start-existing-owner-read/v1',dataPath:f.dataPath,port:0,viewerPolicy:scope,signal:routeLife.signal,
    expiresAt:Date.now()+300000,current:actual=>actual===s&&allowed,release:()=>release++,
    mountDirectTls(handler,realm,signal){assert.strictEqual(realm,s.realm);assert.equal(signal.aborted,false);
      call=memoryTlsClient(t,createServer({key,cert,minVersion:'TLSv1.3'},handler));return ()=>{};},...options.start});
  const a={holdExistingReadInstallation:()=>s,
    holdReadOnlyInstallation(h,install){readCount++;assert.strictEqual(install,s);view=h.viewer;
      if(options.noRead)return null;
      return lock({...h,hub:h,grant:g,purpose:'owner-read-console/v1',signal:routeLife.signal,
       expiresAt:s.expiresAt,current:()=>true,release:()=>readerHeld++,...options.read});}};
  t.after(async()=>{await boot?.close();routeLife.abort();});
  return {f,s,a,start:async hostOptions=>boot=await startSelectedOwnerReader(a,hostOptions),call:(...args)=>call(...args),view:()=>view,
    release:()=>release,readerHeld:()=>readerHeld,readCount:()=>readCount,hold:v=>{allowed=v;},close:()=>boot?.close()};
}
export async function attachFixture(t,{fixtureOrigin=origin,mountDirectTls}={}){
  const dir=await mkdtemp(join(tmpdir(),'one-queue-read-')),qp=join(dir,'queue.sqlite'),qc=new globalThis.AbortController(),hc=new globalThis.AbortController(),
    install='fixture-one',epoch='restore-1',end=Date.now()+120000,fp='AA:'.repeat(31)+'AA',other='BB:'.repeat(31)+'BB',
    snap=lock({runner:'runner-a',registrationGeneration:'reg1',fingerprint:fp,packageSha256:'a'.repeat(64),expiresAt:end});
  let selected=snap;let q,l,bound=true,roleActive=true,roleEnd=end,pinVersion='v1',released=0,commits=0,selectedCalls=0,expireDuringWrite=false,afterAcquire=0,mountValid=true;
  const e=await bootFixture(t,{fixtureOrigin,start:{...(mountDirectTls?{mountDirectTls}:{}),installationId:install,restoreEpoch:epoch,
    isSelectedConnectivityQueue:(candidate,held)=>{selectedCalls++;return bound&&candidate===q&&held===l;}}});
  const boot=await e.start({allowConnectivity:true});assert.ok(boot);
  const f=e.f,who={origin:fixtureOrigin,issuer:'hub-owner',rpID:host},ownerId=ownerIdFor(fixtureOrigin);
  const readPinnedOwner=()=>({credentialId:id,version:pinVersion});
  const probe=connectivityFixture({ownerScope:who,readPinnedOwner,id,publicKey,signal:qc.signal,
    role:()=>roleActive&&qaRole({ownerId,...who,installation:install,epoch,...selected,credentialId:id,pinGeneration:pinVersion,expiresAt:roleEnd}),
    onHold:()=>{commits++;},checkFence:()=>bound});
  l=lock({purpose:PROBE_ACTION,...who,installation:install,epoch,signal:qc.signal,isHeld:(queue,i,ep)=>q===queue&&i===install&&ep===epoch,
    selectInstall:()=>{if(expireDuringWrite&&commits>0&&++afterAcquire===2)mountValid=false;return selected;},reservationSource:probe.source});
  openHub(qp).close();
  const db=new DatabaseSync(qp);provisionConnectivitySchema(db);
  q=openHub(qp,Date.now,{existing:true,pilotLease:l});
  for(const [r,fp2] of [['runner-a',fp],['runner-b',other]]){
    const i=q.invite(r);assert.equal(q.join({fingerprint:fp2,validFrom:1,validTo:end},i.token).state,'pending');
  }
  const states=()=>[fp,other].map(fingerprint=>q.status({fingerprint,validFrom:1,validTo:end}).state);
  const receipts=()=>db.prepare('SELECT runner,reg FROM protected_runner_connectivity_v1 ORDER BY runner').all().map(x=>[x.runner,x.reg]);
  const candidate=(override={})=>lock({purpose:'mount-existing-connectivity-consent/v1',installation:e.s.installation,root:e.s.root,
    realm:e.s.realm,pin:e.s.pin,expiresAt:end,queue:q,lease:l,signal:hc.signal,current:()=>mountValid,release:()=>{released++;},...override});
  const attach=h=>boot.attachConnectivity({holdExistingConnectivityMount:()=>h});
  t.after(async()=>{await e.close();qc.abort();hc.abort();q.close();db.close();await rm(dir,{recursive:true,force:true});});
  return {boot,e,f,q,l,db,fp,other,end,selectSecond:()=>{selected=lock({...snap,runner:'runner-b',fingerprint:other,registrationGeneration:'reg2'});},states,receipts,attach,candidate,qc,hc,probe,commits:()=>commits,released:()=>released,selectedCalls:()=>selectedCalls,injectExpiry:()=>{expireDuringWrite=true;},afterAcquire:()=>afterAcquire,
    revoke:()=>{roleActive=false;},enable:()=>{roleActive=true;},setRoleEnd:n=>{roleEnd=n;},drop:()=>{bound=false;},repin:()=>{pinVersion='v2';}}; // all subjects, roles and grants here are QA-only
}
