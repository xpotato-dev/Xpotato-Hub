// Explicit cooperative renewal. Existing ledger, independent new identity, no grants or work.
import {spawn,spawnSync} from 'node:child_process';
import {createHash,randomBytes,X509Certificate} from 'node:crypto';
import {lstatSync,mkdirSync,readFileSync,realpathSync} from 'node:fs';
import {isAbsolute,join,normalize,relative,sep} from 'node:path';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {pins,verifyHelperPlacement,portAvailable,fileNew} from './bootstrap.mjs';

const held=reason=>Object.assign(Error('Local rotation held'),{hold:reason});
const generation=x=>x==='initial'||typeof x==='string'&&/^generation-[a-f0-9]{16}$/u.test(x);
const local=x=>typeof x==='string'&&isAbsolute(x)&&normalize(x)===x&&!/[\x00-\x1f\x7f]/u.test(x);
const outside=(a,b)=>{const r=relative(a,b);return r==='..'||r.startsWith('..'+sep)||isAbsolute(r);};
const fpr=x=>typeof x==='string'&&/^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/u.test(x);
const runner=x=>typeof x==='string'&&/^local-[a-f0-9]{16}$/u.test(x);
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function jsonFile(path){
 const s=lstatSync(path,{throwIfNoEntry:false});
 if(!s?.isFile()||s.nlink!==1||s.size<1||s.size>32768||realpathSync.native(path)!==path)throw held('rotation-existing-local-record-required');
 return JSON.parse(readFileSync(path,'utf8'));
}
function paths(root,selected){
 const dir=selected==='initial'?root:join(root,selected),tls=join(dir,'tls');
 return {dir,tls,configPath:join(dir,'runner.json'),stateDir:join(dir,'runner-state'),
 serverPem:join(tls,'server.pem'),serverKey:join(tls,'server.key'),clientPem:join(tls,'client.pem'),clientKey:join(tls,'client.key')};
}
function configValid(p,old){
 let u;try{u=new URL(old.url);}catch{return false;}
 return Object.keys(old).sort().join(',')==='caFile,certFile,keyFile,stateDir,url'&&
 u.protocol==='https:'&&u.hostname==='127.0.0.1'&&u.port&&old.url===u.origin+'/'&&
 old.caFile===p.serverPem&&old.certFile===p.clientPem&&old.keyFile===p.clientKey&&old.stateDir===p.stateDir;
}
function snapshot(database){
 const db=new DatabaseSync(database,{readOnly:true,allowExtension:false});
 try{
  db.exec('PRAGMA trusted_schema=OFF; BEGIN');
  const rows=(sql)=>db.prepare(sql).all().map(x=>({...x}));
  const result={runners:rows('SELECT runner,state,fingerprint,cert_until FROM runners ORDER BY runner'),
   invitations:rows('SELECT runner,expires FROM invitations ORDER BY runner'),
   git:rows('SELECT runner,repo_id FROM git_preflight_grants ORDER BY runner,repo_id'),
   review:rows('SELECT runner FROM document_review_grants ORDER BY runner'),
   tasks:rows('SELECT work_id,runner,attempt_id,started_at,completed_at FROM tasks ORDER BY work_id'),
   schedules:rows('SELECT schedule_id,runner,next_due_ms,enabled FROM runner_schedules ORDER BY schedule_id')};
  db.exec('COMMIT');return result;
 }finally{db.close();}
}
async function runClient(entry,args,env,cwd,input){
 return await new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,[entry,...args],{env,cwd,shell:false,windowsHide:true,stdio:['pipe','pipe','ignore']});
  let data='',finished=false;
  const kill=()=>{if(!finished)child.kill();};
  const timeout=setTimeout(kill,15000);
  child.stdin.on('error',()=>{});child.stdin.end(input);
  child.stdout.on('data',b=>{data+=b.toString();if(data.length>65536)kill();});
  child.once('error',()=>{finished=true;clearTimeout(timeout);reject(held('rotation-enrollment-held'));});
  child.once('close',(code,signal)=>{finished=true;clearTimeout(timeout);
   if(code!==0||signal||data.length>65536)return reject(held('rotation-enrollment-held'));
   try{resolve(JSON.parse(data));}catch{reject(held('rotation-enrollment-held'));}
  });
 });
}
export async function rotateLocal(pkg,args){
 const platform=process.platform+'-'+process.arch;
 if(!Object.hasOwn(pins,platform)||process.platform==='linux'&&process.geteuid()===0)throw held('rotation-platform-or-user-unsupported');
 if(args.length!==3)throw held('rotation-explicit-root-generation-port-required');
 const [root,previous,portText]=args,port=Number(portText);
 if(!local(root)||!outside(pkg,root)||!generation(previous)||!/^[1-9][0-9]{3,4}$/u.test(portText)||port<1024||port>65535)
  throw held('rotation-explicit-root-generation-port-required');
 const {inspect,localPath,identity}=await import(pathToFileURL(join(pkg,'apps/local-runner/workspace-paths.mjs')).href);
 const {openHub}=await import(pathToFileURL(join(pkg,'apps/local-runner/storage.mjs')).href);
 const {createLocalEnrollmentServer}=await import(pathToFileURL(join(pkg,'apps/local-runner/transport.mjs')).href);
 const verified=(p,type)=>inspect(localPath(p),type);
 const database=join(root,'hub.sqlite'),old=paths(root,previous),fence=join(root,'rotation-from-'+previous+'.json');
 const rootStat=verified(root,'isDirectory');verifyHelperPlacement(root);if(process.platform==='linux'&&(rootStat.uid!==BigInt(process.getuid())||(rootStat.mode&0o077n)!==0n))throw held('rotation-private-data-root-required');
 const dbIdentity=identity(verified(database,'isFile'));
 const assertDb=()=>{if(identity(verified(database,'isFile'))!==dbIdentity)throw held('rotation-database-changed');};
 const requireFile=p=>{verified(p,'isFile');verifyHelperPlacement(p,false);};
 requireFile(database);
 const initial=join(root,'bootstrap-started.json');
 requireFile(initial);const start=jsonFile(initial);
 if(start.schema!=='hub.cooperative-bootstrap.v1'||start.state!=='preparing')throw held('rotation-bootstrap-root-required');
 const markerPath=join(old.dir,previous==='initial'?'bootstrap-pending.json':'rotation-pending.json');
 requireFile(markerPath);const marker=jsonFile(markerPath);
 if(marker.schema!==(previous==='initial'?'hub.cooperative-bootstrap.v1':'hub.cooperative-rotation.v1')||
  marker.state!=='pending-owner-approval'||marker.configPath!==old.configPath||marker.database!==database||
  !runner(marker.runner)||!fpr(marker.fingerprint)||!Number.isSafeInteger(marker.expiresAt)||marker.approved!==false||
  (previous!=='initial'&&(marker.generation!==previous||marker.databaseIdentity!==dbIdentity)))throw held('rotation-generation-record-mismatch');
 if(previous!=='initial'){
  if(!generation(marker.previousGeneration))throw held('rotation-generation-record-mismatch');
  const priorFence=join(root,'rotation-from-'+marker.previousGeneration+'.json');requireFile(priorFence);
  const selection=jsonFile(priorFence);
  if(selection.schema!=='hub.cooperative-rotation-fence.v1'||selection.generation!==previous||
     selection.databaseIdentity!==dbIdentity||selection.newRunner!==marker.runner)
    throw held('rotation-generation-record-mismatch');
 }
 if(lstatSync(fence,{throwIfNoEntry:false}))throw held('rotation-predecessor-already-reserved-no-retry');
 for(const p of [old.configPath,old.serverPem,old.clientPem,old.serverKey,old.clientKey])requireFile(p);
 verified(old.stateDir,'isDirectory');
 const oldConfig=jsonFile(old.configPath);
 if(!configValid(old,oldConfig)||Number(new URL(oldConfig.url).port)===port)throw held('rotation-separate-loopback-port-required');
 const oldClient=new X509Certificate(readFileSync(old.clientPem)),oldServer=new X509Certificate(readFileSync(old.serverPem));
 // Expired local certificates may be renewed, but never silently extended or revived.
 if(!oldClient.verify(oldClient.publicKey)||!oldServer.verify(oldServer.publicKey)||oldServer.checkIP('127.0.0.1')===undefined||
    oldClient.fingerprint256!==marker.fingerprint||Date.parse(oldClient.validTo)!==marker.expiresAt)throw held('rotation-predecessor-certificate-mismatch');
 const before=snapshot(database),row=before.runners.find(x=>x.runner===marker.runner);
 if(!row||row.fingerprint!==marker.fingerprint||row.cert_until!==marker.expiresAt||row.state!=='active')
   throw held('rotation-predecessor-not-active');
 const exe=join(pkg,'tools',platform,'bootstrap',process.platform==='win32'?'hub-local-keygen.exe':'hub-local-keygen');
 verified(exe,'isFile');verifyHelperPlacement(exe);
 if(createHash('sha256').update(readFileSync(exe)).digest('hex')!==pins[platform])throw held('rotation-helper-mismatch');
 // Require the old listener to be stopped, not switched behind its operator.
 await portAvailable(Number(new URL(oldConfig.url).port));await portAvailable(port);
 assertDb();
 const next='generation-'+randomBytes(8).toString('hex'),nextRunner='local-'+randomBytes(8).toString('hex'),fresh=paths(root,next);
 // A single non-overwriting reservation per predecessor. Uncertain progress
 // is preserved and cannot be mistaken for a fresh invocation.
 fileNew(fence,JSON.stringify({schema:'hub.cooperative-rotation-fence.v1',previousGeneration:previous,
  previousRunner:marker.runner,previousFingerprint:marker.fingerprint,generation:next,newRunner:nextRunner,
  databaseIdentity:dbIdentity,port})+'\n');
 let hub,server;
 try{
  mkdirSync(fresh.dir,{mode:0o700});mkdirSync(fresh.tls,{mode:0o700});mkdirSync(fresh.stateDir,{mode:0o700});
  const env=Object.fromEntries(Object.entries(process.env).filter(([name])=>/^(HOME|USERPROFILE|SYSTEMROOT|WINDIR|SYSTEMDRIVE|PATH|TEMP|TMP|TMPDIR|NODE_NO_WARNINGS)$/iu.test(name)));
  const generated=spawnSync(exe,[fresh.tls],{env,cwd:fresh.dir,shell:false,windowsHide:true,encoding:'utf8',timeout:15000,maxBuffer:65536});
  if(generated.status!==0||generated.signal||generated.error)throw held('rotation-key-generation-held');
  const meta=JSON.parse(generated.stdout);
  for(const file of [fresh.serverPem,fresh.serverKey,fresh.clientPem,fresh.clientKey])verified(file,'isFile');
  const serverCert=new X509Certificate(readFileSync(fresh.serverPem)),clientCert=new X509Certificate(readFileSync(fresh.clientPem));
  if(meta.state!=='generated'||serverCert.checkIP('127.0.0.1')===undefined||!serverCert.verify(serverCert.publicKey)||!clientCert.verify(clientCert.publicKey)||
    meta.serverFingerprint!==serverCert.fingerprint256||meta.clientFingerprint!==clientCert.fingerprint256||
    serverCert.fingerprint256===clientCert.fingerprint256||serverCert.fingerprint256===oldServer.fingerprint256||
    clientCert.fingerprint256===oldClient.fingerprint256||Date.parse(clientCert.validTo)!==meta.expiresAt)
      throw held('rotation-certificate-verification-held');
  const url='https://127.0.0.1:'+port+'/';
  fileNew(fresh.configPath,JSON.stringify({url,caFile:fresh.serverPem,certFile:fresh.clientPem,keyFile:fresh.clientKey,stateDir:fresh.stateDir},null,2)+'\n');
  assertDb();if(!equal(snapshot(database),before))throw held('rotation-ledger-changed-before-invite');
  const location=pathToFileURL(database);location.searchParams.set('mode','rw');
  hub=openHub(location.href,Date.now,{existing:true});
  const invite=hub.invite(nextRunner);
  if(invite.runner!==nextRunner||!/^[A-Za-z0-9_-]{43}$/u.test(invite.token??''))throw held('rotation-invitation-held');
  // Same canonical TLS possession / invite / status validation, but an
  // explicit narrow listener that cannot claim, start or report any work.
  server=createLocalEnrollmentServer(hub,{key:readFileSync(fresh.serverKey),cert:readFileSync(fresh.serverPem)},
   clientCert.fingerprint256);
  await new Promise((ok,bad)=>{server.once('error',bad);server.listen(port,'127.0.0.1',ok);});
  const entry=join(pkg,'apps/local-runner/cli.mjs');
  const joined=await runClient(entry,[fresh.configPath,'cooperative-join'],env,fresh.dir,invite.token+'\n');
  const status=await runClient(entry,[fresh.configPath,'cooperative-peer-status'],env,fresh.dir,'');
  for(const x of [joined,status])if(x.runner!==nextRunner||x.fingerprint!==clientCert.fingerprint256||x.state!=='pending')
   throw held('rotation-not-pending');
  await new Promise(ok=>server.close(ok));server=undefined;hub.close();hub=undefined;
  assertDb();const after=snapshot(database);
  const added=after.runners.find(x=>x.runner===nextRunner),addedInvite=after.invitations.find(x=>x.runner===nextRunner);
  if(!added||added.state!=='pending'||added.fingerprint!==clientCert.fingerprint256||added.cert_until!==meta.expiresAt||!addedInvite||
   !equal({...after,runners:after.runners.filter(x=>x.runner!==nextRunner),invitations:after.invitations.filter(x=>x.runner!==nextRunner)},before))
   throw held('rotation-ledger-changed-or-inheritance-refused');
  const result={schema:'hub.cooperative-rotation.v1',state:'pending-owner-approval',generation:next,previousGeneration:previous,
   previousRunner:marker.runner,previousFingerprint:marker.fingerprint,previousExpiresAt:marker.expiresAt,previousState:'active',
   runner:nextRunner,fingerprint:clientCert.fingerprint256,expiresAt:meta.expiresAt,database,databaseIdentity:dbIdentity,configPath:fresh.configPath,
   localOnly:true,temporaryListenerStopped:true,approved:false,scopeInherited:false,previousRevoked:false,executionPermitted:false,modelInvoked:false,
   approvalCommand:['hub-approve',database,nextRunner,clientCert.fingerprint256]};
  fileNew(join(fresh.dir,'rotation-pending.json'),JSON.stringify(result,null,2)+'\n');return result;
 }catch{throw held('rotation-incomplete-preserve-existing-and-new-generation');}
 finally{if(server){server.closeAllConnections();await new Promise(ok=>server.close(ok));}hub?.close();}
}
