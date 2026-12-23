import assert from 'node:assert/strict';
import { spawn,spawnSync } from 'node:child_process';
import { X509Certificate,createHash,randomUUID } from 'node:crypto';
import { mkdirSync,mkdtempSync,writeFileSync,readFileSync,statSync,lstatSync,readdirSync,cpSync,realpathSync,renameSync } from 'node:fs';
import { join,resolve,relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { openHub } from '../../apps/local-runner/storage.mjs';
import { runnerRequest } from '../../apps/local-runner/transport.mjs';
assert.equal(process.platform,'win32');
const bin=resolve(process.argv[2]),parent=resolve(process.argv[3]),git=realpathSync.native(resolve(process.argv[4]));
const here=mkdtempSync(join(parent,'held-git-')),home=join(here,'home'),root=join(home,'new'),runner=join(here,'runner'),database=join(here,'hub.sqlite'),cfg=join(here,'runner.json');
mkdirSync(home,{mode:0o700});mkdirSync(runner,{mode:0o700});
const env={HOME:home,USERPROFILE:home,SystemRoot:process.env.SystemRoot,PATH:process.env.SystemRoot+'\\System32;'+git.slice(0,git.lastIndexOf('\\')),GIT_AUTHOR_DATE:'2000-01-01T00:00:00Z',GIT_COMMITTER_DATE:'2000-01-01T00:00:00Z',NODE_NO_WARNINGS:'1',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_TERMINAL_PROMPT:'0'};
const hubCli=fileURLToPath(new URL('../../apps/local-runner/hub.mjs',import.meta.url));
const runnerCli=fileURLToPath(new URL('../../apps/local-runner/cli.mjs',import.meta.url));
const run=(exe,args,code=0)=>{
  const p=spawnSync(exe,args,{env,encoding:'utf8',timeout:30000});
  assert.equal(p.status,code,JSON.stringify([args,p.status,p.stdout,p.stderr]));return p.stdout;
};
const j=(exe,args,code=0)=>JSON.parse(run(exe,args,code));
const hubCall=(verb,args,code=0)=>j(process.execPath,[hubCli,database,'cooperative-'+verb,...args],code);
function cert(label,server=false){
  const key=join(here,label+'.key'),pem=join(here,label+'.pem');
  run(process.argv[5],['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-days','1',
    '-subj','/CN=Disposable local Git acceptance','-keyout',key,'-out',pem,...(server?['-addext','subjectAltName=IP:127.0.0.1']:[])]);
  return {key,pem};
}
const fixture=join(here,'toy-source');mkdirSync(fixture,{mode:0o700});
run(git,['-C',fixture,'init','-q','--initial-branch=main']);
writeFileSync(join(fixture,'sample.txt'),'isolated original\n',{mode:0o600});
run(git,['-C',fixture,'add','sample.txt']);
run(git,['-C',fixture,'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','synthetic']);
const sha=run(git,['-C',fixture,'rev-parse','HEAD']).trim();assert.match(sha,/^[a-f0-9]{40}$/u);
const tls=cert('server',true),client=cert('client'),fp=new X509Certificate(readFileSync(client.pem));
const id={fingerprint:fp.fingerprint256,validFrom:Date.parse(fp.validFrom),validTo:Date.parse(fp.validTo)};
const work='toy-git',repoId='toy-repo',rid='qa-local';
let hub=openHub(database);
const inv=hub.invite(rid);hub.join(id,inv.token);hub.approve(rid,id.fingerprint);
assert.throws(()=>hub.dispatchGit(rid,work,repoId,sha)); // no implicit Git authorization
hub.approveGit(rid,id.fingerprint,repoId);hub.dispatchGit(rid,work,repoId,sha);
const attempt=hub.inspect().tasks[0].attemptId;hub.close();
assert.equal(j(bin,['cooperative','init','--root',root,'--json']).state,'initialized');
assert.equal(hubCall('select',[bin,root]).state,'selected');
assert.equal(hubCall('register',[work,attempt],3).state,'unknown'); // arithmetic is not Git approval
const reg=hubCall('git-register',[work,attempt]);assert.equal(reg.state,'recorded');
const child=join(root,'pool','work-'+reg.wkeepId);
cpSync(fixture,child,{recursive:true}); // fixture preparation, not a product automation
writeFileSync(join(child,'sample.txt'),'isolated changed\n');
const conn=new DatabaseSync(database,{readOnly:true});
const mapping=conn.prepare('SELECT * FROM hub_coop_attempt WHERE attempt_id=?').get(attempt);
const selection=conn.prepare('SELECT * FROM hub_coop_selection').get();conn.close();
const observeArgs=['cooperative','status','--work-id',mapping.lookup_id,'--selection-sha256',selection.selection_hash,'--request-id',mapping.request_id,'--observe-child','--json'];
const physical=j(bin,observeArgs).observed_child;
assert.match(physical.file_id,/^[a-f0-9]{32}$/u);
const proof=spawn(join(resolve(bin,'..'),'wkeep-cooperative-git.exe'),['hold',selection.selection_hash,mapping.lookup_id,mapping.request_id],{env,stdio:['pipe','pipe','ignore'],windowsHide:true});
const gone=once(proof,'close');
let seen='';
const ready=await new Promise((ok,bad)=>{const tm=setTimeout(()=>bad(Error('No Git hold')),20000);
  proof.stdout.on('data',b=>{seen+=b.toString();if(seen.includes('\n')){clearTimeout(tm);ok(JSON.parse(seen));}});
  proof.once('error',bad);proof.once('close',c=>bad(Error('Git hold ended '+c)));});
assert.equal(ready.phase,'ready');assert.deepEqual(ready.physical,physical);
assert.match(ready.metadata.file_id,/^[a-f0-9]{32}$/u);
assert.throws(()=>renameSync(join(child,'.git'),join(child,'.git-forbidden')));
assert.throws(()=>renameSync(child,child+'-forbidden'));
proof.stdin.end();const [closed]=await gone;assert.notEqual(closed,0);

const ledger=join(root,'control','begin.journal');
function snapshot(path){
 const result={};function collect(p){const s=lstatSync(p,{bigint:true});if(s.isDirectory()){for(const child of readdirSync(p).sort())collect(join(p,child));}
 else result[relative(path,p)]=[createHash('sha256').update(readFileSync(p)).digest('hex'),String(s.ino),String(s.mtimeNs)];}collect(path);return result;
}
const before=snapshot(child),journal=createHash('sha256').update(readFileSync(ledger)).digest('hex');
const row=()=>{const db=new DatabaseSync(database,{readOnly:true});try{return db.prepare('SELECT started_at,result,completed_at FROM tasks WHERE attempt_id=?').get(attempt);}finally{db.close();}};
let server;
async function start(flag){
 server=spawn(process.execPath,[hubCli,database,'serve','127.0.0.1','0',tls.key,tls.pem,flag],{env,stdio:['ignore','pipe','ignore']});
 const url=await new Promise((ok,bad)=>{
   const timer=setTimeout(()=>bad(Error('No actual listener')),5000);
   let text='';server.stdout.on('data',b=>{text+=b.toString();const m=text.match(/https:\/\/127\.0\.0\.1:\d+\//u);if(m){clearTimeout(timer);ok(m[0]);}});
   server.once('exit',c=>{clearTimeout(timer);bad(Error('Listener exited '+c));});server.once('error',bad);
 });
 writeFileSync(cfg,JSON.stringify({url,caFile:tls.pem,certFile:client.pem,keyFile:client.key,stateDir:runner,gitPreflight:{executable:git,checkouts:{[repoId]:child}}}),{mode:0o600});
 return {url,ca:readFileSync(tls.pem),cert:readFileSync(client.pem),key:readFileSync(client.key)};
}
async function stop(){const done=once(server,'close');server.kill('SIGTERM');await done;server=undefined;}
try{
 const ordinary=await start('--enable-cooperative-arithmetic');
 await assert.rejects(runnerRequest(ordinary,'cooperative-git-claim',{workId:work,attemptId:attempt}),/disabled/u);
 await assert.rejects(runnerRequest(ordinary,'cooperative-claim',{workId:work,attemptId:attempt}));
 assert.equal(await runnerRequest(ordinary,'claim',{gitProfile:'local-git-preflight-v1'}),null);
 await stop();
 const config=await start('--enable-cooperative-git');
 await assert.rejects(runnerRequest(config,'cooperative-git-claim',{workId:work,attemptId:randomUUID()}));
 const claimed=await runnerRequest(config,'cooperative-git-claim',{workId:work,attemptId:attempt});
 assert.equal(claimed.expectedSha,sha);assert.equal(claimed.scope.repoId,repoId);
 await assert.rejects(runnerRequest(config,'cooperative-git-start',{workId:work,attemptId:attempt,physical:{...physical,inode:'1'}}),/refused/u);
 await assert.rejects(runnerRequest(config,'cooperative-git-start',{workId:work,attemptId:attempt,physical:{...physical,file_id:'f'.repeat(32)}}),/refused/u);
 await assert.rejects(runnerRequest(config,'start',{workId:work,attemptId:attempt}));assert.equal(row().started_at,null);
 const original=readFileSync(cfg);
 const altered=JSON.parse(original);altered.gitPreflight.checkouts[repoId]=fixture;
 writeFileSync(cfg,JSON.stringify(altered));const wrong=j(process.execPath,[runnerCli,cfg,'cooperative-git-run',database,work,attempt],3);
 assert.equal(wrong.state,'hold');assert.equal(wrong.launchObserved,false);assert.equal(row().started_at,null);
 writeFileSync(cfg,original);
 const outcome=j(process.execPath,[runnerCli,cfg,'cooperative-git-run',database,work,attempt]);
 assert.equal(outcome.state,'returned',JSON.stringify(outcome));assert.equal(outcome.launchObserved,true);
 assert.deepEqual(outcome.result,{status:'dirty',headSha:sha,dirty:true});assert.deepEqual(outcome.physical,physical);
 const completed=row();assert.deepEqual(JSON.parse(completed.result),outcome.result);assert.ok(completed.completed_at>=completed.started_at);
 const replay=j(process.execPath,[runnerCli,cfg,'cooperative-git-run',database,work,attempt]);
 assert.equal(replay.state,'idle');assert.equal(replay.launchObserved,false);assert.deepEqual(row(),completed);
 assert.deepEqual(snapshot(child),before);assert.equal(createHash('sha256').update(readFileSync(ledger)).digest('hex'),journal);
 assert.deepEqual(readdirSync(join(root,'pool')),['work-'+reg.wkeepId]);
 console.log(JSON.stringify({pass:true,profile:'existing local-git-preflight-v1',scope:'explicit granted isolated repo',sameTask:true,transport:'real mutual TLS',heldRootAndMetadata:true,actualNativeDualHandleProof:true,bothRenamesRefused:true,actualStatus:'dirty',headSha:sha,oldRouteAndIncorrectScopeRefused:true,replayNoLaunch:true,allFilesAndJournalUnchanged:true,delete:false}));
}finally{if(server)await stop();}
