import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,mkdtempSync,realpathSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {execFileSync} from 'node:child_process';
import {createRunnerServer} from '../../local-runner/transport.mjs';
import {createHash, randomBytes, X509Certificate} from 'node:crypto';
import {verifyAuthenticationResponse} from '../passkey-verifier-source.mjs';
import {createServer} from 'node:https';
import {openHub} from '../../local-runner/storage.mjs';
import {PROFILE,SCOPE,sumBrief} from '../../local-runner/protocol.mjs';
import {GIT_PROFILE} from '../../local-runner/git-contract.mjs';
import {qaRole,connectivityFixture} from '../runner-approval-host/connectivity.test-helper.mjs';
import {pinnedOwnerId} from '../owner-bootstrap-claim.mjs';
import {PROBE_ACTION} from '../runner-approval-host/connectivity-source.mjs';
import {provisionApprovalSchema,provisionConnectivitySchema} from '../runner-approval-host/approval.mjs';
import {prepareSingleHubPilotIngress} from './single-hub.mjs';
import {composePilotOwnerDeployment,composeProtectedOwnerDeployment} from '../../../scripts/distribution/protected-owner-deployment.mjs';
import launcher from '../../../scripts/distribution/launcher.cjs';
import {localProjectId,writeData} from '../storage/store.mjs';
import {host,origin,base,key,cert,publicKey,id,assertion,memoryTlsClient} from '../owner-login-port/tls-authenticator.test-helper.mjs';

for(const mode of ['sync','reservation','target-signature','connectivity'])test('one trusted embedded Hub: same login, queue and separate pilot consent ('+mode+')',async t=>{
 const dir=realpathSync(mkdtempSync(join(tmpdir(),'single-hub-test-'))),dataPath=join(dir,'data.json'),dbPath=join(dir,'runner.sqlite');
 const ctl=new AbortController(),signal=ctl.signal,issuer='hub-owner',epoch='restore-one',installation='fixture-install',stamp=new Date().toISOString();
 const wire=mode==='connectivity' && execFileSync('openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-days','1','-subj','/CN=connectivity-qa','-keyout','-','-out','-'],{encoding:'utf8',stdio:['ignore','pipe','ignore']});
 const runnerCreds=wire&&{cert:wire.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/u)[0],key:wire.match(/-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/u)[0]};
 const projectId=localProjectId('Fixture'),at=Date.now(),end=at+300000,fp=wire?new X509Certificate(runnerCreds.cert).fingerprint256:'AA:'.repeat(31)+'AA',fpB='BB:'.repeat(31)+'BB';
 const hash='1'.repeat(64),snap={runner:'runner-a',registrationGeneration:'g1',fingerprint:fp,packageSha256:hash,expiresAt:end};
 let queue,actual,ingress,hosted,seen,grant,pin='v1',serial=0,grantCount=0,stale=false;
 let scopeEnabled=false,authorityVerified=0,sourceCounter=0;const issued=new Map();
 const ownerDb=new DatabaseSync(':memory:');
 const acquire=(_req,_b,s)=>{
   if(!grant||Object.keys(s).length!==Object.keys(grant).length||Object.entries(s).some(([k,v])=>grant[k]!==v))return null;
   const exact=grant;return {authorizedSubject:s,approvalId:'independent-one',expiresAt:grant.expiresAt,current:()=>grant===exact,release:()=>{grant=null;grantCount++;}};
 };
 const probe=mode==='connectivity',targetMode=probe||mode==='target-signature';
 const realm={origin,issuer,rpID:host},readPinnedOwner=()=>({credentialId:id,version:pin});
 const probeAuth=probe && connectivityFixture({ownerScope:realm,readPinnedOwner,signal,id,publicKey,
   role:()=>scopeEnabled&&qaRole({ownerId:pinnedOwnerId(realm,id,'v1'),origin,issuer,installation,epoch,...snap,pinGeneration:'v1',credentialId:id,expiresAt:end}),
   onHold:()=>grantCount++});
 const lease=Object.freeze({purpose:probe?PROBE_ACTION:'activate-pilot-runner/v1',origin,rpID:host,issuer,installation,epoch,signal,
  isHeld:(q,i,e)=>q===actual && i===installation && e===epoch && !stale,
  selectInstall:b=>{seen=b;return snap;},
  ...(probe?{reservationSource:probeAuth.source}:mode==='sync'?{holdApproval:acquire}:{reservationSource:Object.freeze({
    ...(mode==='target-signature'?{
      beginAssertion(s){
       if(!scopeEnabled)return null;
       const entropy=randomBytes(32),digest=createHash('sha256').update(JSON.stringify(s,Object.keys(s).sort())).digest();
       issued.set(s.nonce,{s,challenge:Buffer.concat([Buffer.from('hub-pilot-uv/v1\0'),entropy,digest]).toString('base64url')});
       return entropy.toString('base64url');
      },
      async reserveWithAssertion(s,signal,response){
       const entry=issued.get(s.nonce);issued.delete(s.nonce);
       if(signal.aborted || !scopeEnabled || entry?.s!==s || grant?.nonce!==s.nonce)return null;
       // Independent TEST issuer checks signed bytes itself, not a Hub-verified flag.
       const verified=await verifyAuthenticationResponse({response,expectedChallenge:entry.challenge,expectedOrigin:origin,expectedRPID:host,
           requireUserVerification:true,expectedType:'webauthn.get',credential:{id,publicKey,counter:sourceCounter}});
       if(!verified.verified||!verified.authenticationInfo.userVerified)return null;
       sourceCounter=verified.authenticationInfo.newCounter;authorityVerified++;return Object.freeze({subject:s});
      },
    }:{reserve:async s=>grant?.nonce===s.nonce?Object.freeze({subject:s}):null}),
    acquire:(ticket,s)=>ticket.subject===s?acquire(null,null,s):null,abandon(){}
  })})});
 t.after(async()=>{ctl.abort();ingress?.close();await hosted?.close();queue?.close();ownerDb.close();rmSync(dir,{recursive:true,force:true});});
 await writeData(dataPath,{schemaVersion:1,revision:1,seededAt:stamp,updatedAt:stamp,sourceNote:'synthetic',sourceThread:null,history:[],tasks:[]});
 ownerDb.exec('CREATE TABLE owner_passkey_credentials(issuer TEXT NOT NULL,origin TEXT NOT NULL,rp_id TEXT NOT NULL,credential_id TEXT NOT NULL,version TEXT NOT NULL,public_key BLOB NOT NULL,counter INTEGER NOT NULL,active INTEGER NOT NULL,PRIMARY KEY(issuer,origin,rp_id,credential_id)) STRICT');
 ownerDb.prepare('INSERT INTO owner_passkey_credentials VALUES (?,?,?,?,?,?,?,?)').run(issuer,origin,host,id,pin,publicKey,0,1);
 const init=openHub(dbPath);init.close();
 const setup=new DatabaseSync(dbPath);try{if(probe)provisionConnectivitySchema(setup);else provisionApprovalSchema(setup);}finally{setup.close();}
 queue=openHub(dbPath,Date.now,{existing:true,pilotLease:lease});actual=queue;
 for(const [r,f] of [['runner-a',fp],['runner-b',fpB]]){const invite=queue.invite(r);assert.equal(queue.join({fingerprint:f,validFrom:1,validTo:end},invite.token).state,'pending');}
 const enroll=fp=>queue.status({fingerprint:fp,validFrom:1,validTo:end}).state;
 const common={lease,signal,origin,issuer,rpID:host}, copy=openHub(dbPath,Date.now,{existing:true});
 try{await assert.rejects(prepareSingleHubPilotIngress({...common,queue:copy}));}finally{copy.close();}
 assert.throws(()=>openHub(dbPath,Date.now,{existing:true,pilotLease:lease}));
 ingress=await prepareSingleHubPilotIngress({...common,queue});
 const selected={dataPath,ownerDb,signal,isHeld:x=>x===selected,
   ownerIngress:{issuer,origin,rpID:host,verifyIngress:ingress.verifyIngress,resolveOwnerRequest:ingress.resolveOwnerRequest,
     mountOwner:ingress.mountOwner,readPinnedOwner,visibleTaskIds:[],capacity:{selectScope:()=>null,readProjection:()=>null}},
   observation:{port:0,tls:{key,cert},host:{projectId,action:GIT_PROFILE,queue,authenticate:()=>null,
     readStandingTicket:()=>null,readVerifiedRunner:()=>null,workerObservation:{staleAfterMs:100,challengeTtlMs:50}}},
   residentIntake:{path:join(dir,'unopened-resident.sqlite'),resolveResidentPolicy:()=>null},
   formalization:{holdCanonical:()=>null,verifyCandidateApproval:()=>null}};
 const start=provider=>launcher.startEmbeddedProtectedOwner({dataPath,port:0,signal},provider);
 await assert.rejects(composePilotOwnerDeployment({...selected,ownerIngress:{...selected.ownerIngress,issuer:'another'}},ingress));
 await assert.rejects(composePilotOwnerDeployment({...selected,ownerIngress:{...selected.ownerIngress,verifyIngress:()=>null}},ingress));
 const notBranded={...selected};notBranded.isHeld=s=>s===notBranded;
 await assert.rejects(start(composeProtectedOwnerDeployment(notBranded)),/Current composed owner mount required/u);
 const provider=await composePilotOwnerDeployment(selected,ingress);hosted=await start(provider);assert.ok(hosted);
 assert.equal(await start(provider),null);
 const view='http://127.0.0.1:'+hosted.viewer.address().port;
 assert.equal((await fetch(view+'/project/')).status,200);
 assert.equal((await fetch(view+'/owner/runner-approval')).status,404);
 const call=memoryTlsClient(t,createServer({key,cert},ingress.handle)),a='/owner/runner-approval';
 const signIn=async()=>{const opts=await call(base+'/options','POST',{});assert.equal(opts.status,200);
  const pre=opts.cookies[0].split(';')[0],resp=await call(base+'/finish','POST',assertion(JSON.parse(opts.body),++serial),{cookie:pre});
  assert.equal(resp.status,204);return resp.cookies.find(x=>x.startsWith('__Host-hub-owner-session=')).split(';')[0];};
 assert.equal((await call(a)).status,403);
 const cookie=await signIn(),headers={cookie},post=(p,v)=>call(a+p,'POST',v,headers);
 assert.equal(JSON.parse((await call('/owner/self','GET',undefined,headers)).body).scope,'owner.self.read');
 assert.equal((await call(a,'GET',undefined,headers)).status,200);
 const offer=async()=>{const r=await post('/offer',{});assert.equal(r.status,200);return JSON.parse(r.body);};
 let o=await offer();assert.equal((await post('/confirm',{nonce:o.nonce})).status,403);
 assert.deepEqual([enroll(fp),enroll(fpB)],['pending','pending']);o=await offer();
 const reader=new DatabaseSync(dbPath,{readOnly:true});let digest;
 try{digest=reader.prepare("SELECT digest FROM invitations WHERE runner='runner-a'").get().digest;}finally{reader.close();}
 let opts;
 if(targetMode){
  const before=await call('/owner/self','GET',undefined,headers),generation=seen.sessionGeneration;
  assert.equal(o.confirmation,'target-passkey');
  assert.equal((await post('/options',{nonce:o.nonce})).status,503);assert.equal(issued.size,0);
  scopeEnabled=true;
  const options=async n=>{const r=await post('/options',{nonce:n});assert.equal(r.status,200);return JSON.parse(r.body);};
  opts=await options(o.nonce);assert.equal(authorityVerified,0);assert.equal(enroll(fp),'pending');
  // A separate login challenge must never satisfy the approval verifier.
  const login=await call(base+'/options','POST',{});assert.equal(login.status,200);
  const attempt=JSON.parse(login.body),pre=login.cookies[0].split(';')[0];
  const wrongLogin={browserBinding:attempt.browserBinding,response:assertion(opts,++serial).response};
  assert.equal((await call(base+'/finish','POST',wrongLogin,{cookie:pre})).status,403);
  assert.equal((await post('/assert',{nonce:o.nonce,response:assertion(attempt,++serial).response})).status,403);
  assert.equal(authorityVerified,0);
  const oldOffer=await offer(),oldOpts=await options(oldOffer.nonce);
  o=await offer();opts=await options(o.nonce);
  assert.equal((await post('/assert',{nonce:o.nonce,response:assertion(oldOpts,++serial).response})).status,403);
  assert.equal(authorityVerified,0);assert.equal(enroll(fp),'pending');
  o=await offer();opts=await options(o.nonce);
  assert.equal((await post('/confirm',{nonce:o.nonce})).status,403);
  assert.equal((await post('/assert',{nonce:o.nonce,response:{verified:true},role:'owner'})).status,400);
  assert.equal(seen.sessionGeneration,generation);
  assert.equal(JSON.parse((await call('/owner/self','GET',undefined,headers)).body).expiresAt,JSON.parse(before.body).expiresAt);
 }
 grant={purpose:lease.purpose,origin,issuer,installation,epoch,ownerId:createHash('sha256').update(JSON.stringify(['pinned-owner/v1',issuer,origin,host,id,pin])).digest('hex'),
  sessionGeneration:seen.sessionGeneration,runner:snap.runner,registrationGeneration:snap.registrationGeneration,fingerprint:fp,packageSha256:hash,
  ...SCOPE,profile:PROFILE,inviteBinding:digest,nonce:o.nonce,expiresAt:o.expiresAt};
 if(targetMode){
  const previous=await call('/owner/self','GET',undefined,headers);const response=assertion(opts,++serial).response;
  const result=await post('/assert',{nonce:o.nonce,response});assert.equal(result.status,200);assert.equal(result.cookies.length,0);
  assert.equal((await post('/assert',{nonce:o.nonce,response})).status,403);assert.equal(probe?probeAuth.count():authorityVerified,probe?serial:1);
  if(probe)assert.equal(JSON.parse(result.body).state,'connectivity-consent-recorded');
  assert.equal(ownerDb.prepare('SELECT counter FROM owner_passkey_credentials').get().counter,serial);
  const next=await call('/owner/self','GET',undefined,headers);assert.equal(JSON.parse(next.body).expiresAt,JSON.parse(previous.body).expiresAt);
 }else assert.equal((await post('/confirm',{nonce:o.nonce})).status,200);
 assert.equal(grantCount,1);
 assert.deepEqual([enroll(fp),enroll(fpB)],[probe?'pending':'active','pending']);assert.equal(queue.inspect().tasks.length,0);assert.equal(queue.inspect().gitGrants.length,0);
 assert.equal(JSON.parse((await post('/receipt',{nonce:o.nonce})).body).state,probe?'previously-confirmed-connectivity':'previously-activated');
 if(probe){
  const runnerClient=memoryTlsClient(t,createRunnerServer(queue,{key,cert}),runnerCreds);
  const status=await runnerClient('/runner/v1/status','POST',{});assert.equal(status.status,200);
  assert.deepEqual([JSON.parse(status.body).state,JSON.parse(status.body).fingerprint],['pending',fp]);
  assert.equal((await runnerClient('/runner/v1/claim','POST',{})).status,403);
  assert.equal(o.profile,'runner-status-only/v1');assert.equal(o.repoId,'none');
  assert.throws(()=>queue.dispatch('runner-a','sample',sumBrief('17, 25')),{status:403});
  assert.throws(()=>queue.claim({fingerprint:fp,validFrom:1,validTo:end}),{status:403});
  assert.equal((await post('/offer',{})).status,403);
  const audit=new DatabaseSync(dbPath,{readOnly:true});try{
    assert.equal(audit.prepare('SELECT count(*) n FROM protected_runner_connectivity_v1').get().n,1);
    assert.equal(audit.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='protected_runner_activation_v1'").get().n,0);
  }finally{audit.close();}
 }
 assert.equal((await call(base+'/logout','POST',{},headers)).status,204);
 assert.equal((await call('/owner/self','GET',undefined,headers)).status,403);assert.equal((await call(a,'GET',undefined,headers)).status,403);
 const second={cookie:await signIn()};pin='v2';assert.equal((await call('/owner/self','GET',undefined,second)).status,403);assert.equal((await call(a,'GET',undefined,second)).status,403);
 stale=true;assert.equal((await call(base)).status,404);stale=false;assert.equal((await call(base)).status,404);
 ctl.abort();await hosted.closed;assert.equal((await call(a)).status,404);
});
test('pilot is absent by default, requires pre-provisioned receipt schema, and never substitutes an equal second queue',async t=>{
 const dir=realpathSync(mkdtempSync(join(tmpdir(),'single-pilot-deny-'))),p=join(dir,'one.sqlite'),other=join(dir,'other.sqlite');
 const ctl=new AbortController(),{signal}=ctl;let queue,second;
 const common={origin,issuer:'hub-owner',rpID:host,signal},lease=Object.freeze({...common,purpose:'activate-pilot-runner/v1',installation:'test-one',epoch:'e1',
  isHeld:q=>q===queue,selectInstall:()=>null,holdApproval:()=>null});
 t.after(()=>{ctl.abort();queue?.close();second?.close();rmSync(dir,{recursive:true,force:true});});
 const missing=join(dir,'absent.sqlite');
 assert.throws(()=>openHub(missing,Date.now,{existing:true,pilotLease:lease}));
 assert.equal(existsSync(missing),false);
 openHub(p).close();openHub(other).close();
 assert.throws(()=>openHub(p,Date.now,{pilotLease:lease}));
 assert.throws(()=>openHub(p,Date.now,{existing:true,readOnly:true,pilotLease:lease}));
 queue=openHub(p,Date.now,{existing:true,pilotLease:lease});second=openHub(other,Date.now,{existing:true});
 await assert.rejects(prepareSingleHubPilotIngress({...common,queue:second,lease}));
 await assert.rejects(prepareSingleHubPilotIngress({...common,queue,lease,issuer:'unrecognized'}));
 await assert.rejects(prepareSingleHubPilotIngress({...common,queue,lease}),/no such table/u);
 const db=new DatabaseSync(p,{readOnly:true});
 try{assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='protected_runner_activation_v1'").get().n,0);}finally{db.close();}
});
