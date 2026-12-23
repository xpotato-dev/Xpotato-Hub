import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createOwnerCredentialCounter } from './owner-credential-counter.mjs';
import { createOwnerCredentialReader } from './owner-credential-reader.mjs';
import { createOwnerSession } from './owner-session.mjs';

const origin = 'https://owner.example.test';
const rpID = 'example.test';
const credentialId = 'fake-owner-id';
const scope = { issuer: 'test-owner', origin, rpID, credentialId };
const browser = {};
const context = {};
const otherContext = {};

const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const { x, y } = publicKey.export({ format: 'jwk' });
const coseKey = Buffer.concat([
  Buffer.from('a5010203262001215820', 'hex'), Buffer.from(x, 'base64url'),
  Buffer.from('225820', 'hex'), Buffer.from(y, 'base64url'),
]);

function fixture(overrides = {}) {
  let elapsed = 1_000.5;
  let wallTime = 1_000;
  let counter = 1;
  let current = true;
  const calls = [];
  const api = createOwnerSession({
    ...scope,
    monotonicClock: () => elapsed,
    wallClock: () => wallTime,
    verifyIngress: value => value === context ? { origin, browser } :
      value === otherContext ? { origin, browser: otherContext } : undefined,
    readOwnerCredential(selected) {
      assert.deepEqual(selected, scope);
      return current ? { id: credentialId, version: 'v1', publicKey: coseKey, counter } : undefined;
    },
    updateOwnerCounter(update) {
      assert.deepEqual(update.scope, scope);
      if (!current || update.credentialVersion !== 'v1' || update.counter !== counter) return false;
      calls.push(update);
      counter = update.newCounter;
      return true;
    },
    ...overrides,
  });
  return {
    api, calls,
    advance: ms => { elapsed += ms; },
    moveWall: ms => { wallTime += ms; },
    revoke: () => { current = false; },
  };
}

function signedAssertion(begun, { challenge = begun.options.challenge, flags = 0x05 } = {}) {
  const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
  const authenticatorData = Buffer.concat([
    createHash('sha256').update(rpID).digest(), Buffer.alloc(5),
  ]);
  authenticatorData[32] = flags;
  authenticatorData.writeUInt32BE(2, 33);
  const signed = Buffer.concat([authenticatorData, createHash('sha256').update(clientData).digest()]);
  return {
    browserBinding: begun.browserBinding,
    response: {
      id: credentialId, rawId: credentialId, type: 'public-key', clientExtensionResults: {},
      response: {
        clientDataJSON: clientData.toString('base64url'),
        authenticatorData: authenticatorData.toString('base64url'),
        signature: sign('sha256', signed, privateKey).toString('base64url'),
      },
    },
  };
}

test('opens and logs out a read-only owner session with a signed passkey assertion', async t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE owner_passkey_credentials (
      issuer TEXT NOT NULL, origin TEXT NOT NULL, rp_id TEXT NOT NULL, credential_id TEXT NOT NULL,
      version TEXT NOT NULL, public_key BLOB NOT NULL, counter INTEGER NOT NULL, active INTEGER NOT NULL,
      PRIMARY KEY (issuer, origin, rp_id, credential_id)
    ) STRICT;
  `);
  db.prepare('INSERT INTO owner_passkey_credentials VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(scope.issuer, origin, rpID, credentialId, 'v1', coseKey, 1, 1);
  const readOwnerCredential = createOwnerCredentialReader(db);
  const updateOwnerCounter = createOwnerCredentialCounter(db);
  const ingress = new Map([[context, { origin, browser }], [otherContext, { origin, browser: {} }]]);
  const api = createOwnerSession({
    ...scope, wallClock: () => 1_000, readOwnerCredential, updateOwnerCounter,
    verifyIngress: value => ingress.get(value),
  });

  for (const [wrongChallenge, flags] of [[true, 0x05], [false, 0x01]]) {
    const begun = api.begin(context);
    const challenge = wrongChallenge ? 'd3JvbmctY2hhbGxlbmdl' : begun.options.challenge;
    assert.equal(await api.finish(context, signedAssertion(begun, { challenge, flags })), undefined);
    assert.equal(readOwnerCredential(scope).counter, 1);
  }

  const begun = api.begin(context);
  const session = await api.finish(context, signedAssertion(begun));
  assert.match(session, /^[A-Za-z0-9_-]{43}$/u);
  assert.deepEqual(api.read(context, session), { scope: 'owner.self.read', expiresAt: 601_000 });
  assert.equal(api.read(otherContext, session), undefined);
  assert.equal(readOwnerCredential(scope).counter, 2);
  assert.equal(updateOwnerCounter({ scope, credentialVersion: 'v1', counter: 1, newCounter: 3 }), false);
  assert.equal(readOwnerCredential(scope).counter, 2);
  api.logout(context);
  assert.equal(api.read(context, session), undefined);
});

test('requires exact HTTPS scope, verified ingress and a synchronous writer', () => {
  assert.throws(() => fixture({ origin: 'http://owner.example.test' }), TypeError);
  assert.throws(() => fixture({ verifyIngress: undefined }), TypeError);
  assert.throws(() => fixture({ updateOwnerCounter: undefined }), TypeError);
  assert.throws(() => fixture({ updateOwnerCounter: async () => true }), TypeError);
  assert.throws(() => fixture({ verifyAuthenticationResponse: () => true }), TypeError);
});

test('binds one verified read-only session to the browser and spends the assertion', async () => {
  const { api, calls, advance, moveWall } = fixture();
  assert.equal(api.begin({}), undefined);
  const begun = api.begin(context);
  const request = signedAssertion(begun);
  assert.match(begun.options.challenge, /^[A-Za-z0-9_-]{43}$/u);
  assert.match(begun.browserBinding, /^[A-Za-z0-9_-]{43}$/u);
  assert.equal(await api.finish(context, { ...request, issuer: 'other' }), undefined);
  assert.equal(await api.finish(otherContext, request), undefined);
  const session = await api.finish(context, request);
  assert.match(session, /^[A-Za-z0-9_-]{43}$/u);
  assert.deepEqual(api.read(context, session), { scope: 'owner.self.read', expiresAt: 601_000 });
  assert.equal(api.read(otherContext, session), undefined);
  assert.deepEqual(calls, [{ scope, credentialVersion: 'v1', counter: 1, newCounter: 2 }]);
  assert.equal(await api.finish(context, request), undefined);
  advance(599_999);
  moveWall(-900);
  assert.deepEqual(api.read(context, session), { scope: 'owner.self.read', expiresAt: 601_000 });
  advance(1);
  assert.equal(api.read(context, session), undefined);
});

test('expires a challenge at 120 seconds of elapsed time when the wall clock moves backwards', async () => {
  const { api, calls, advance, moveWall } = fixture();
  const expired = signedAssertion(api.begin(context));
  moveWall(-900);
  advance(120_000);
  assert.equal(await api.finish(context, expired), undefined);
  assert.deepEqual(calls, []);
});

test('rejects a session when the selected credential is revoked', async () => {
  const { api, revoke } = fixture();
  const session = await api.finish(context, signedAssertion(api.begin(context)));
  assert.match(session, /^[A-Za-z0-9_-]{43}$/u);
  revoke();
  assert.equal(api.read(context, session), undefined);
});

for (const action of ['logout', 'stop']) {
  test(`${action} prevents an in-flight assertion from issuing a session`, async () => {
    const { api, calls } = fixture();
    const request = signedAssertion(api.begin(context));
    const finishing = api.finish(context, request);
    const duplicate = api.finish(context, request);
    assert.equal(api.begin(context), undefined);
    api[action](context);
    assert.equal(await finishing, undefined);
    assert.equal(await duplicate, undefined);
    assert.deepEqual(calls, []);
    assert.equal(await api.finish(context, request), undefined);
  });
}

for (const [failure, fail] of [
  ['returns false', () => false],
  ['throws synchronously', () => { throw new Error('write failed'); }],
  ['returns a rejected promise', () => Promise.reject(new Error('write failed'))],
]) {
  test(`spends a verified assertion when the counter writer ${failure}`, async () => {
    let calls = 0;
    const { api } = fixture({
      updateOwnerCounter() {
        calls += 1;
        return calls === 1 ? fail() : true;
      },
    });
    const request = signedAssertion(api.begin(context));
    assert.equal(await api.finish(context, request), undefined);
    assert.equal(await api.finish(context, request), undefined);
    assert.equal(calls, 1);
  });
}

test('trusted configuration status is coarse and only read after verified owner authentication', async () => {
  let reads=0, state='independent-pin-absent';
  const {api,revoke}=fixture({readVerifiedSetupConfiguration(){reads++;if(state instanceof Error)throw state;return state;}});
  assert.equal(api.read(context,'x'.repeat(43)),undefined);
  const session=await api.finish(context,signedAssertion(api.begin(context)));
  assert.equal(api.read(otherContext,session),undefined);
  assert.equal(reads,0);
  assert.deepEqual(api.read(context,session).ownerBootstrapSetup,{state:'independent-pin-absent',canAuthorizeWrite:false});
  state='configured';
  assert.deepEqual(api.read(context,session).ownerBootstrapSetup,{state:'configured',canAuthorizeWrite:false});
  for(const invalid of [{credentialId:'internal'},new Error('internal'),Promise.reject(Error('internal'))]){
    state=invalid;
    assert.deepEqual(api.read(context,session).ownerBootstrapSetup,{state:'adapter-unavailable',canAuthorizeWrite:false});
  }
  revoke();
  assert.equal(api.read(context,session),undefined);
  assert.equal(reads,5);
});

test('setup callback cannot expose a result after crossing owner session expiry', async () => {
  let advance;
  const f=fixture({readVerifiedSetupConfiguration(){advance(600_000);return 'configured';}});
  advance=f.advance;
  const session=await f.api.finish(context,signedAssertion(f.api.begin(context)));
  assert.equal(f.api.read(context,session),undefined);
});

test('explicit protected host composition exposes only signed owner self read over its fixture HTTP handler', async t=>{
  const {createProtectedOwnerServices}=await import('./protected-owner-services.mjs');
  const {createServer}=await import('node:http');
  const {once}=await import('node:events');
  assert.throws(()=>createProtectedOwnerServices(), /Verified owner request resolver required/u);
  let verifiedSession, matches=true;
  const services=createProtectedOwnerServices({
    sessionConfiguration:{...scope,wallClock:()=>1000,monotonicClock:()=>1000,
      verifyIngress: value=>value===context?{origin,browser}:undefined,
      readOwnerCredential:()=>({id:credentialId,version:'v1',publicKey:coseKey,counter:1}),
      readVerifiedSetupConfiguration:()=> 'configured',updateOwnerCounter:()=>true},
    resolveOwnerRequest: req=>matches&&req.headers['x-fixture-owner'] === 'verified'
      ? {origin,context,sessionId:verifiedSession}:undefined,
  });
  t.after(()=>services.stopOwnerSessions());
  const server=createServer((req,res)=>{
    if(req.url==='/fixture-only/owner-self')return services.ownerSelf(req,res);
    res.writeHead(404).end();
  });
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  await once(server.listen(0,'127.0.0.1'),'listening');
  const base='http://127.0.0.1:'+server.address().port+'/fixture-only/owner-self';
  assert.equal((await fetch(base,{headers:{'x-fixture-owner':'verified'}})).status,403);
  verifiedSession=await services.finishOwnerSession(context,signedAssertion(services.beginOwnerSession(context)));
  assert.equal((await fetch(base)).status,403);
  assert.equal((await fetch(base,{method:'POST',headers:{'x-fixture-owner':'verified'}})).status,405);
  assert.equal((await fetch(base,{headers:{'x-fixture-owner':'verified',origin:'https://other.example.test'}})).status,403);
  const ok=await fetch(base,{headers:{'x-fixture-owner':'verified'}});
  assert.equal(ok.status,200);
  assert.equal(ok.headers.get('cache-control'),'no-store');
  assert.deepEqual(await ok.json(),{scope:'owner.self.read',expiresAt:601000,
    ownerBootstrapSetup:{state:'configured',canAuthorizeWrite:false}});
  matches=false;
  assert.equal((await fetch(base,{headers:{'x-fixture-owner':'verified'}})).status,403);
  assert.equal(services.issueBootstrap({}),undefined);
  assert.equal(services.consumeBootstrap({},scope,()=>true),false);
});

for (const packaged of [false,true]) test('private host keeps signed owner read and authorized resident intake independent' + (packaged ? ' through launcher trusted embedding' : ''), async t => {
  const { startProtectedOwnerHost } = await import('./protected-owner-host.mjs');
  const { openOrchestratorBriefStore } = await import('./orchestrator-intake.mjs');
  const { openResidentBriefSource } = await import('./mcp/resident-brief-source.mjs');
  const { GIT_PROFILE } = await import('../local-runner/git-contract.mjs');
  const { localProjectId, loadData, writeData } = await import('./storage/store.mjs');
  const { mkdtemp, rm, realpath } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { spawnSync } = await import('node:child_process');
  const pem = spawnSync(process.env.HUB_PILOT_OPENSSL ?? 'openssl', [
    'req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc',
    '-days','1','-subj','/CN=protected-owner-fixture','-keyout','-','-out','-',
  ], { encoding:'utf8' });
  assert.equal(pem.status,0,pem.error?.message ?? pem.stderr);
  const key = pem.stdout.match(/-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/u)[0];
  const cert = pem.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/u)[0];
  const dir = await realpath(await mkdtemp(join(tmpdir(),'protected-owner-host-')));
  const dataPath = join(dir,'data.json'), path = join(dir,'intake.sqlite');
  const stamp = new Date().toISOString(), projectId = localProjectId('Fixture');
  const authenticatedResident = {}, ownerRequest = { method:'GET', headers:{} };
  const ownerPeers = new WeakSet();
  const resident = {kind:'dot',id:'resident',projectId};
  const lifetime = new AbortController();
  let hosted, sessionId, counter = 1, authorized = true, mount, ingress, httpsStatus, deploymentDb, detached = 0;
  const capacityRef='a'.repeat(32), capacityEndpoint='fixture-owner-capacity';
  const certificateExpiresAt=Date.now()+57_000;
  let capacityGeneration=Object.freeze({}), capacityRegistered=true, capacityRefResult=capacityRef;
  let capacityReads=0, afterCapacityRead, tlsCalls=0, nextTlsPath, expectedOwnerReq, currentOwnerPin=true, afterResolveOwner;
  let responseNow;
  t.after(async () => {
    lifetime.abort();
    await hosted?.close();
    await hosted?.closed;
    if(ingress?.listening) await new Promise(resolve=>ingress.close(resolve));
    deploymentDb?.close();
    await rm(dir,{recursive:true,force:true});
  });
  await writeData(dataPath,{schemaVersion:1,revision:1,seededAt:stamp,updatedAt:stamp,
    sourceNote:'synthetic',sourceThread:null,history:[],tasks:[]});
  const authenticate = request => request === authenticatedResident ? resident : null;
  let waitPolicy;
  const policyExpiresAt = Date.now()+60_000;
  const policy = async () => {
    if (waitPolicy) await waitPolicy();
    return authorized ? {projectId,residentId:'resident',orchestratorId:'orchestrator',
    grantRef:'independent-fixture-grant',notBeforeMs:1,expiresAtMs:policyExpiresAt} : null;
  };
  openOrchestratorBriefStore(path,{resolveStanding:()=>null},{create:true}).close();
  openResidentBriefSource(path,{authenticate,resolvePolicy:policy},{create:true}).close();
  const { credentialId: pinnedId, ...deployment } = scope;
  const inputs = {
    dataPath,port:0,signal:lifetime.signal,
    owner:{
      visibleTaskIds:[{projectId,taskId:'one-task'}],
      readPinnedOwner:()=>currentOwnerPin ? {credentialId:pinnedId,version:'v1'} : null,
      resolveOwnerRequest:request=>(request===ownerRequest || ownerPeers.has(request)) ? {origin,context,sessionId} : null,
      sessionConfiguration:{...deployment,issuer:'hub-owner',verifyIngress:value=>value===context ? {origin,browser} : null,
        readOwnerCredential:()=>({id:pinnedId,version:'v1',publicKey:coseKey,counter}),
        updateOwnerCounter:update=>{if (update.counter!==counter) return false; counter=update.newCounter; return true;}},
    },
    trustedObservation:{port:0,tls:{key,cert},host:{
      projectId,action:GIT_PROFILE,authenticate,queue:Object.fromEntries(['status','dispatchRegisteredGit','readRegisteredGit','start','result'].map(name=>[name,()=>{throw Error('must not dispatch');}])),
      readStandingTicket(){throw Error('must not authorize dispatch');},readVerifiedRunner(){throw Error('no Runner use');},
      workerObservation:{staleAfterMs:100,challengeTtlMs:50},intake:{path,resolveResidentPolicy:policy},
    }},
  };
  const approvalContext = {};
  let deploymentProvider, canonicalHeld = false, publicationHeld = false, approvalWait;
  if (packaged) {
    const { composeProtectedOwnerDeployment } = await import('../../scripts/distribution/protected-owner-deployment.mjs');
    const { default: { startEmbeddedProtectedOwner } } = await import('../../scripts/distribution/launcher.cjs');
    const launchProtectedOwnerEntry = startEmbeddedProtectedOwner;
    const { createServer, request } = await import('node:https');
    const { once } = await import('node:events');
    const held = {owner:inputs.owner,trustedObservation:inputs.trustedObservation};
    const provider = { readHeld:()=>held, isHeld:value=>value===held,
      mountOwner(api) { mount=api; return ()=>{ detached++; }; } };
    assert.equal(await launchProtectedOwnerEntry(inputs,{...provider,isHeld:()=>false}),null);
    assert.equal(await launchProtectedOwnerEntry(inputs,{...provider,isHeld(){throw Error('provider unavailable');}}),null);
    deploymentDb = new DatabaseSync(join(dir,'owner.sqlite'));
    deploymentDb.exec(`CREATE TABLE owner_passkey_credentials (
      issuer TEXT NOT NULL, origin TEXT NOT NULL, rp_id TEXT NOT NULL,
      credential_id TEXT NOT NULL, version TEXT NOT NULL, public_key BLOB NOT NULL,
      counter INTEGER NOT NULL, active INTEGER NOT NULL,
      PRIMARY KEY(issuer,origin,rp_id,credential_id)) STRICT`);
    deploymentDb.prepare('INSERT INTO owner_passkey_credentials VALUES (?,?,?,?,?,?,?,?)')
      .run('hub-owner',origin,rpID,pinnedId,'v1',coseKey,1,1);
    const {intake,...authHost} = inputs.trustedObservation.host;
    const selected = {
      dataPath, signal:lifetime.signal, ownerDb:deploymentDb, isHeld: value=>value===selected,
      ownerIngress:{...deployment,issuer:'hub-owner',verifyIngress:inputs.owner.sessionConfiguration.verifyIngress,
        resolveOwnerRequest(req) {
          afterResolveOwner?.();
          return inputs.owner.resolveOwnerRequest(req);
        },
        readPinnedOwner:inputs.owner.readPinnedOwner,
        capacity:{
          selectScope(req, authenticatedContext) {
            assert.equal(req,expectedOwnerReq);
            assert.equal(req.url,'/owner/self');
            assert.equal(req.socket.encrypted,true);
            assert.equal(req.socket.authorized,true);
            assert.equal(authenticatedContext,context);
            return capacityRegistered ? {endpointId:capacityEndpoint,expectedScopeRef:capacityRef,
              binding:capacityGeneration,registrationCurrent:true,certificateExpiresAtMs:certificateExpiresAt} : null;
          },
          readProjection(binding){
            assert.deepEqual({endpointId:binding.endpointId,expectedScopeRef:binding.expectedScopeRef},
              {endpointId:capacityEndpoint,expectedScopeRef:capacityRef});
            capacityReads++;
            const result={status:'fresh',observation:{schema:'endpoint-observation.capacity.v1',
              scope:'selected-local',scope_ref:capacityRefResult,observed_at:binding.nowSeconds,
              expires_at:binding.nowSeconds+120,available_bytes:4096}};
            afterCapacityRead?.();
            return result;
          },
        },
        visibleTaskIds:inputs.owner.visibleTaskIds,mountOwner:provider.mountOwner},
      observation:{...inputs.trustedObservation,host:authHost}, residentIntake:intake,
      formalization:{
        holdCanonical(proof) {
          if (proof!==approvalContext || canonicalHeld) return null;
          canonicalHeld=true;
          return {path:dataPath,project:'Fixture',ledgerId:'one-ledger',restoreEpoch:'one-epoch',expectedRevision:1,
            current:()=>canonicalHeld,release(){canonicalHeld=false;}};
        },
        holdPublication(proof,subject,binding) {
          if (proof!==approvalContext || !canonicalHeld || publicationHeld) return null;
          publicationHeld=true;
          return {purpose:subject.purpose,projectId,binding,current:()=>publicationHeld && canonicalHeld,
            release(){assert.ok(canonicalHeld);publicationHeld=false;}};
        },
        async verifyCandidateApproval(proof,subject,binding) {
          if (approvalWait) await approvalWait();
          if (proof!==approvalContext || !canonicalHeld) return null;
          return {purpose:subject.purpose,projectId,binding,approverId:'fixture-approver',
            expiresAtMs:policyExpiresAt,current:()=>canonicalHeld};
        },
      },
    };
    assert.throws(()=>composeProtectedOwnerDeployment({...selected,formalization:{}}),TypeError);
    for (const [field, invalid] of [
      ['selectScope',async ()=>{assert.fail('async selector must not run');}],
      ['readProjection',(async ()=>{assert.fail('bound async cache reader must not run');}).bind(null)],
    ]) {
      assert.throws(()=>composeProtectedOwnerDeployment({...selected,isHeld:()=>true,
        ownerIngress:{...selected.ownerIngress,capacity:{...selected.ownerIngress.capacity,[field]:invalid}},
      }),/Synchronous protected selected registration and cache readers required/u);
    }
    const mismatched = composeProtectedOwnerDeployment({...selected,isHeld:()=>true});
    assert.equal(await launchProtectedOwnerEntry({...inputs,dataPath:join(dir,'wrong.json')},mismatched),null);
    deploymentProvider = composeProtectedOwnerDeployment(selected);
    assert.equal(composeProtectedOwnerDeployment(selected),null);
    assert.equal(mount,undefined);
    const nativeNow=Date.now;
    Date.now=()=>responseNow ?? nativeNow();
    t.after(()=>{Date.now=nativeNow;});
    hosted = await launchProtectedOwnerEntry(inputs,deploymentProvider);
    assert.equal(await launchProtectedOwnerEntry(inputs,deploymentProvider),null);
    ingress = createServer({key,cert,ca:cert,requestCert:true,rejectUnauthorized:true},(req,res)=>{
      tlsCalls++;
      assert.equal(req.url,nextTlsPath);
      if (req.socket.authorized) ownerPeers.add(req);
      expectedOwnerReq=req;
      mount.readSelf(req,res);
      assert.equal(req.url,nextTlsPath);
    });
    await once(ingress.listen(0,'127.0.0.1'),'listening');
    httpsStatus = (host,{path='/owner/self',headers={},method='GET',client=true}={}) => new Promise((resolve,reject)=>{
      nextTlsPath=path;
      const req=request({hostname:'127.0.0.1',port:ingress.address().port,path,method,
        ca:cert,...(client ? {key,cert}:{}) ,servername:'protected-owner-fixture',headers:{host,...headers},
        signal:AbortSignal.timeout(5000)},async res=>{
          try {
            let bytes='';
            for await (const piece of res) bytes+=piece;
            resolve({code:res.statusCode,cache:res.headers['cache-control'],body:bytes?JSON.parse(bytes):null});
          } catch (error){reject(error);}
        });
      req.on('error',reject); req.end();
    });
    // Ordinary HTTP cannot forward or use the authenticated HTTPS pathname.
    assert.equal((await httpsStatus('other.example.test')).code,403);
    assert.equal((await httpsStatus('owner.example.test')).code,403);
    const authenticatedTlsCalls=tlsCalls;
    await assert.rejects(httpsStatus('owner.example.test',{client:false}));
    assert.equal(tlsCalls,authenticatedTlsCalls,'untrusted TLS peer cannot access the owner handler');
    assert.equal(capacityReads,0,'no session or TLS trust means no cache read');
  } else hosted = await startProtectedOwnerHost(inputs);
  assert.ok(hosted);
  const self = () => {
    let code;
    (mount?.readSelf ?? hosted.owner.readSelf)(ownerRequest,{writeHead(status){code=status;return this;},end(){}});
    return code;
  };
  assert.equal(self(),403);
  const auth = mount ?? hosted.owner;
  sessionId = await auth.finish(context,signedAssertion(auth.begin(context)));
  assert.ok(sessionId);
  assert.equal(self(),packaged ? 403 : 200);
  if (packaged) {
    const route='owner.example.test';
    assert.equal(mount.enroll,undefined,'an already configured host without separate consent never mounts enrollment');
    const accepted=await httpsStatus(route);
    assert.equal(accepted.code,200);
    assert.equal(accepted.cache,'no-store');
    const {ownerCapacityHint,scope,...baseSelf}=accepted.body;
    assert.equal(scope,'owner.self.read');
    assert.deepEqual(ownerCapacityHint,{availableBytes:4096,expiresAtMs:certificateExpiresAt});
    assert(!JSON.stringify(accepted.body).includes(capacityEndpoint));
    assert(!JSON.stringify(accepted.body).includes(capacityRef));
    assert(!Object.hasOwn(baseSelf,'sessionId'));
    assert.equal(capacityReads,1);
    for(const options of [
      {path:'/api/local/runner-management'},
      {path:'/owner/self?endpoint=fixture-owner-capacity'},
      {method:'POST'},
      {headers:{origin:'https://other.example.test'}},
      {headers:{'sec-fetch-site':'cross-site'}},
    ]) {
      const rejected=await httpsStatus(route,options);
      assert.equal(rejected.code,options.method==='POST'?405:403);
      assert.equal(rejected.body,null);
    }
    assert.equal(capacityReads,1);
    capacityRegistered=false;
    const noRegistration=await httpsStatus(route);
    assert.equal(noRegistration.code,200);
    assert(!Object.hasOwn(noRegistration.body,'ownerCapacityHint'));
    assert.equal(capacityReads,1);
    capacityRegistered=true;
    afterCapacityRead=()=>{capacityGeneration=Object.freeze({});};
    const changedDuringRead=await httpsStatus(route);
    assert.equal(changedDuringRead.code,200);
    assert(!Object.hasOwn(changedDuringRead.body,'ownerCapacityHint'));
    afterCapacityRead=undefined;
    assert.equal(capacityReads,2);
    capacityRefResult='b'.repeat(32);
    const foreignObservation=await httpsStatus(route);
    assert.equal(foreignObservation.code,200);
    assert(!Object.hasOwn(foreignObservation.body,'ownerCapacityHint'));
    capacityRefResult=capacityRef;
    // A final credential/session re-read can cross the Runner certificate
    // deadline. Keep the real mTLS request and signed session; in this case
    // move only the Node wall clock deterministically at that last read.
    responseNow=certificateExpiresAt-1;
    let responseReads=0;
    try {
      afterResolveOwner=()=>{if(++responseReads===4) responseNow=certificateExpiresAt;};
      const expiredWhileRevalidating=await httpsStatus(route);
      assert.equal(responseReads,4);
      assert.equal(expiredWhileRevalidating.code,200);
      assert(!Object.hasOwn(expiredWhileRevalidating.body,'ownerCapacityHint'));
    } finally {
      afterResolveOwner=undefined;
      responseNow=undefined;
    }
    const before=capacityReads;
    const plain = 'http://127.0.0.1:'+hosted.viewer.address().port;
    const viewer=await fetch(plain+'/api/local/runner-management');
    assert.equal(viewer.status,200);
    assert(!JSON.stringify(await viewer.json()).includes('ownerCapacityHint'));
    assert.equal((await fetch(plain+'/owner/self')).status,404);
    assert.equal(capacityReads,before);
  }
  const input = {projectId,commandId:'one-brief',title:'Verify fixture',objective:'Read pinned revision'};
  await assert.rejects(hosted.recordResidentBrief(ownerRequest,input),{status:403});
  const accepted = await hosted.recordResidentBrief(authenticatedResident,input);
  assert.equal(accepted.commandId,input.commandId);
  if (packaged) {
    assert.equal(deploymentDb.prepare('SELECT counter FROM owner_passkey_credentials').get().counter,2);
    assert.equal(mount.formalizeBriefCandidate,undefined);
    const source = openResidentBriefSource(path,{authenticate,resolvePolicy:policy});
    const pending = openOrchestratorBriefStore(path,{
      resolveStanding:selector=>source.resolveStanding(selector),
    },{requireResidentHandoff:true});
    try {
      const receipt = await pending.acceptBrief({id:'orchestrator',kind:'agent',role:'orchestrator',projectId},input);
      const select = {actorId:'orchestrator',projectId,commandId:input.commandId,receiptId:receipt.receiptId};
      await assert.rejects(deploymentProvider.formalizeBriefCandidate(ownerRequest,select),{status:403});
      await assert.rejects(deploymentProvider.formalizeBriefCandidate(approvalContext,{...select,projectId:'foreign'}),{status:403});
      let approvalEntered, releaseApproval;
      const approving = new Promise(resolve => { approvalEntered=resolve; });
      const approvalHold = new Promise(resolve => { releaseApproval=resolve; });
      approvalWait = () => { approvalEntered(); return approvalHold; };
      const interrupted = deploymentProvider.formalizeBriefCandidate(approvalContext,select);
      await approving;
      authorized=false;
      releaseApproval();
      await assert.rejects(interrupted,{status:403});
      assert.equal(canonicalHeld,false);
      assert.deepEqual((await loadData(dataPath)).tasks,[]);
      approvalWait=undefined;
      authorized=true;
      const created = await deploymentProvider.formalizeBriefCandidate(approvalContext,select);
      assert.equal(created.dispatchAuthorized,false);
      assert.equal(created.receiptId,receipt.receiptId);
      assert.deepEqual((await loadData(dataPath)).tasks.map(task=>task.id),[created.taskId]);
      assert.equal((await deploymentProvider.formalizeBriefCandidate(approvalContext,select)).replay,true);
      authorized=false;
      await assert.rejects(deploymentProvider.formalizeBriefCandidate(approvalContext,select),{status:403});
    } finally { pending.close(); source.close(); }
  }
  if (packaged) {
    afterCapacityRead=()=>{currentOwnerPin=false;};
    const checksBefore=capacityReads;
    const revokedDuringRead=await httpsStatus('owner.example.test');
    assert.equal(revokedDuringRead.code,403);
    assert.equal(revokedDuringRead.body,null);
    assert.equal(capacityReads,checksBefore+1);
    assert.equal((await httpsStatus('owner.example.test')).code,403);
    assert.equal(capacityReads,checksBefore+1);
  }
  authorized = false;
  await assert.rejects(hosted.recordResidentBrief(authenticatedResident,input),{status:403});
  const url = 'http://127.0.0.1:'+hosted.viewer.address().port;
  assert.equal((await fetch(url+'/owner/self')).status,404);
  assert.equal((await fetch(url+'/api/tasks',{method:'POST'})).status,405);
  authorized = true;
  let entered, release;
  const waiting = new Promise(resolve => { entered = resolve; });
  const hold = new Promise(resolve => { release = resolve; });
  waitPolicy = () => { entered(); return hold; };
  const pending = hosted.recordResidentBrief(authenticatedResident,{...input,commandId:'late-brief'});
  await waiting;
  lifetime.abort();
  release();
  await assert.rejects(pending,{status:403});
  await hosted.closed;
  assert.equal(detached,Number(packaged));
  assert.equal(self(),403);
  assert.throws(()=>hosted.recordResidentBrief(authenticatedResident,input),{status:503});
});
