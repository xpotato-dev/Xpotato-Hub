import assert from 'node:assert/strict';
import { spawn,spawnSync } from 'node:child_process';
import { X509Certificate,createHash } from 'node:crypto';
import { mkdtempSync,mkdirSync,statSync,readFileSync,readdirSync,writeFileSync,renameSync } from 'node:fs';
import { join,resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { openHub } from '../../apps/local-runner/storage.mjs';
import { runnerRequest } from '../../apps/local-runner/transport.mjs';
import { sumBrief } from '../../apps/local-runner/protocol.mjs';

assert.equal(process.platform,'win32');
const bin=resolve(process.argv[2]), base=resolve(process.argv[3]), here=mkdtempSync(join(base,'held-arithmetic-'));
const home=join(here,'home'),pool=join(home,'new'),state=join(here,'runner'),dbPath=join(here,'hub.sqlite'),configPath=join(here,'config.json');
mkdirSync(home,{mode:0o700});mkdirSync(state,{mode:0o700});
const env={...process.env,HOME:home,USERPROFILE:home,NODE_NO_WARNINGS:'1'};
const hubCli=fileURLToPath(new URL('../../apps/local-runner/hub.mjs',import.meta.url));
const runnerCli=fileURLToPath(new URL('../../apps/local-runner/cli.mjs',import.meta.url));
const run=(exe,args,code=0)=>{
  const p=spawnSync(exe,args,{env,encoding:'utf8',timeout:30000});
  assert.equal(p.status,code,JSON.stringify([args,p.status,p.stdout,p.stderr]));return p.stdout;
};
const j=(exe,args,code=0)=>JSON.parse(run(exe,args,code));
const hubCall=(verb,args,code=0)=>j(process.execPath,[hubCli,dbPath,'cooperative-'+verb,...args],code);
function cert(label,server=false){
  const key=join(here,label+'.key'),pem=join(here,label+'.pem');
  run(process.argv[4],['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-days','1',
    '-subj','/CN=Disposable local acceptance','-keyout',key,'-out',pem,...(server?['-addext','subjectAltName=IP:127.0.0.1']:[])]);
  return {key,pem};
}
assert.equal(j(bin,['cooperative','init','--root',pool,'--json']).state,'initialized');
const tls=cert('server',true),client=cert('client'), other=cert('unregistered');
const fp=new X509Certificate(readFileSync(client.pem));
let hub=openHub(dbPath);
let ident={fingerprint:fp.fingerprint256,validFrom:Date.parse(fp.validFrom),validTo:Date.parse(fp.validTo)};
const work='local-arithmetic';
const inv=hub.invite('qa-local');
hub.join(ident,inv.token);hub.approve('qa-local',ident.fingerprint);
hub.dispatch('qa-local',work,sumBrief('17, 25'));
const attempt=hub.inspect().tasks[0].attemptId;hub.close();
assert.equal(hubCall('select',[bin,pool]).state,'selected');
const registration=hubCall('register',[work,attempt]);assert.equal(registration.state,'recorded');
const kid=join(pool,'pool','work-'+registration.wkeepId);
const conn=new DatabaseSync(dbPath,{readOnly:true});
const mapping=conn.prepare('SELECT * FROM hub_coop_attempt WHERE attempt_id=?').get(attempt);
const selection=conn.prepare('SELECT * FROM hub_coop_selection').get();conn.close();
const observationArgs=['cooperative','status','--work-id',mapping.lookup_id,'--selection-sha256',selection.selection_hash,
  '--request-id',mapping.request_id,'--observe-child','--json'];
const physical=j(bin,observationArgs).observed_child;
assert.match(physical.file_id,/^[a-f0-9]{32}$/u);
const initialFile=String(statSync(kid,{bigint:true}).ino);
// Actual retained helper, without giving it an authorization or arithmetic request.
// Reject both child and ancestor rename in this interval; after EOF it must exit.
const helper=join(resolve(bin,'..'),'wkeep-cooperative-arithmetic.exe');
const hold=spawn(helper,['hold',selection.selection_hash,mapping.lookup_id,mapping.request_id],{env,stdio:['pipe','pipe','ignore'],windowsHide:true});
let readyText='';
const ended=once(hold,'close');
const ready=await new Promise((ok,bad)=>{
  const deadline=setTimeout(()=>bad(Error('No held proof')),5000);
  hold.on('error',bad);hold.stdout.on('data',b=>{readyText+=b.toString();if(readyText.includes('\n')){clearTimeout(deadline);ok(JSON.parse(readyText));}});
});
assert.equal(ready.phase,'ready');assert.deepEqual(ready.physical,physical);
assert.throws(()=>renameSync(kid,kid+'-forbidden'));
assert.throws(()=>renameSync(pool,pool+'-forbidden'));
hold.stdin.end();const [holdExit]=await ended;assert.notEqual(holdExit,0);
const ledger=join(pool,'control','begin.journal');
const bytes=()=>createHash('sha256').update(readFileSync(ledger)).digest('hex');
const before=bytes();
const task=()=>{const db=new DatabaseSync(dbPath,{readOnly:true});try{return db.prepare('SELECT started_at,result,completed_at FROM tasks WHERE attempt_id=?').get(attempt);}finally{db.close();}};
let server;
async function start(enabled){
  assert.equal(server,undefined);
  server=spawn(process.execPath,[hubCli,dbPath,'serve','127.0.0.1','0',tls.key,tls.pem,...(enabled?['--enable-cooperative-arithmetic']:[])],
    {env,stdio:['ignore','pipe','ignore']});
  const url=await new Promise((ok,bad)=>{
    const timer=setTimeout(()=>bad(Error('No actual listener')),5000);
    let data='';server.stdout.on('data',b=>{data+=b.toString();const match=data.match(/https:\/\/127\.0\.0\.1:\d+\//u);
      if(match){clearTimeout(timer);ok(match[0]);}});
    server.once('error',bad);server.once('exit',c=>{clearTimeout(timer);bad(Error('Listener exited '+c));});
  });
  const settings={url,caFile:tls.pem,certFile:client.pem,keyFile:client.key,stateDir:state};
  writeFileSync(configPath,JSON.stringify(settings),{mode:0o600});
  return {url,ca:readFileSync(tls.pem),cert:readFileSync(client.pem),key:readFileSync(client.key)};
}
async function stop(){const done=once(server,'close');server.kill('SIGTERM');await done;server=undefined;}
try{
  const ordinary=await start(false);
  await assert.rejects(runnerRequest(ordinary,'cooperative-claim',{workId:work,attemptId:attempt}),/disabled/u);
  assert.equal(await runnerRequest(ordinary,'claim'),null);assert.equal(task().started_at,null);
  await stop();
  const credentials=await start(true);
  await assert.rejects(runnerRequest({...credentials,cert:readFileSync(other.pem),key:readFileSync(other.key)},'cooperative-claim',{workId:work,attemptId:attempt}),/not authorized/u);
  const claimed=await runnerRequest(credentials,'cooperative-claim',{workId:work,attemptId:attempt});assert.equal(claimed.attemptId,attempt);
  await assert.rejects(runnerRequest(credentials,'cooperative-start',{workId:work,attemptId:attempt,physical:{...physical,inode:'1'}}),/refused/u);
  await assert.rejects(runnerRequest(credentials,'cooperative-start',{workId:work,attemptId:attempt,physical:{...physical,file_id:'f'.repeat(32)}}),/refused/u);
  await assert.rejects(runnerRequest(credentials,'start',{workId:work,attemptId:attempt}));assert.equal(task().started_at,null);
  renameSync(kid,kid+'-detached');
  mkdirSync(kid,{mode:0o700});
  await assert.rejects(runnerRequest(credentials,'cooperative-start',{workId:work,attemptId:attempt,physical}),/not proved/u);
  assert.equal(task().started_at,null);
  // Preserve both test objects. Restore the exact original name after moving
  // the mismatch outside the selected child name, rather than adopting it.
  renameSync(kid,join(here,'unrelated-replacement'));renameSync(kid+'-detached',kid);
  // spawn asynchronously so this QA never blocks the separately running TLS server.
  const outcome=j(process.execPath,[runnerCli,configPath,'cooperative-run',dbPath,work,attempt]);
  assert.equal(outcome.state,'returned',JSON.stringify(outcome));assert.equal(outcome.launchObserved,true);
  assert.equal(outcome.result.answer,42);assert.deepEqual(outcome.physical,physical);assert.equal(outcome.cleanupPermitted,false);
  const row=task();assert.equal(JSON.parse(row.result).answer,42);assert.ok(Number.isSafeInteger(row.started_at)&&row.completed_at>=row.started_at);
  const replay=j(process.execPath,[runnerCli,configPath,'cooperative-run',dbPath,work,attempt]);
  assert.equal(replay.launchObserved,false);assert.equal(replay.state,'idle');
  assert.deepEqual(task(),row);assert.equal(bytes(),before);
  assert.deepEqual(readdirSync(join(pool,'pool')),['work-'+registration.wkeepId]);
  assert.equal(String(statSync(kid,{bigint:true}).ino),initialFile);assert.deepEqual(j(bin,observationArgs).observed_child,physical);assert.deepEqual(readdirSync(kid),[]);
  console.log(JSON.stringify({pass:true,transport:'real TLS with pinned client identity',sameAttempt:true,actualChild:'Win32 actual cwd and inherited NTFS handle matched',fullId:true,heldRenameRefused:true,answer:42,
    refused:['default-route','unregistered-client','other-inode','other-128-bit-id','legacy-start','replacement','repeat'],physicalChildren:1,delete:false}));
}finally{if(server) await stop();}
