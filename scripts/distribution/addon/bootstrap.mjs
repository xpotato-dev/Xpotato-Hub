// Explicit first setup of the optional local cooperative pilot only.
// No external CA/store, service, login, grant, job or automatic approval.
import { spawn,spawnSync } from 'node:child_process';
import { createHash,randomBytes,X509Certificate } from 'node:crypto';
import { accessSync,constants,lstatSync,mkdirSync,readFileSync,realpathSync,writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname,isAbsolute,join,normalize,relative,sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';

export const pins={'win32-x64':'46168dd7d1c5a8e4be6fb2a8e8908233c246d663b0666a61ff6f2de1e10de177',
 'linux-x64':'30c725ef513fa07d61efd78a70a08a3b7c73205801cd78fc03e6f9db27cf59ec'};
const fail=reason=>Object.assign(Error('Local bootstrap held'),{hold:reason});
const outside=(a,b)=>{const r=relative(a,b);return r==='..'||r.startsWith('..'+sep)||isAbsolute(r);};
const cheap=(name)=>typeof name==='string'&&isAbsolute(name)&&normalize(name)===name&&!/[\x00-\x1f\x7f]/u.test(name);
// Reuse the Windows local diagnostic's trusted-placement policy before
// invoking any native key generator. Content hashes alone do not defend
// against an unrelated principal who can replace package code after a check.
const windowsPlacement=Buffer.from([
 "$ErrorActionPreference='Stop'",
 "try {",
 " $id=[Security.Principal.WindowsIdentity]::GetCurrent()",
 " if(([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 1}",
 " $trusted=@($id.User.Value,'S-1-5-18','S-1-5-32-544')",
 " $p=$env:HUB_BOOTSTRAP_HELPER_PATH",
 " $volume=[IO.Path]::GetPathRoot($p)",
 " while($p){",
 "  $i=Get-Item -LiteralPath $p -Force",
 "  if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){exit 1}",
 "  $d=[Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Access,Owner'))",
 "  if($d.Owner.Value -notin $trusted -or $null -eq $d.DiscretionaryAcl){exit 1}",
 "  $mask=if($p -eq $volume){0x500c0040}else{0x500d0156}",
 "  foreach($a in $d.DiscretionaryAcl){",
 "   if(([int]$a.AceFlags -band 8) -ne 0){continue}",
 "   if($a -isnot [Security.AccessControl.CommonAce] -or $a.IsCallback){exit 1}",
 "   if($a.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied){continue}",
 "   if($a.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed){exit 1}",
 "   if($a.SecurityIdentifier.Value -notin $trusted -and ($a.AccessMask -band $mask)){exit 1}",
 "  }",
 "  if($p -eq $volume){break}; $p=[IO.Path]::GetDirectoryName($p)",
 " }",
 " exit 0",
 "}catch{exit 1}",
].join('\n'),'utf16le').toString('base64');
export function verifyHelperPlacement(exe,executable=true){
 if(process.platform==='win32'){
  const system=process.env.SystemRoot;
  if(!cheap(system))throw fail('bootstrap-helper-placement-held');
  const ps=join(system,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const r=spawnSync(ps,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',windowsPlacement],
   {env:{SystemRoot:system,HUB_BOOTSTRAP_HELPER_PATH:exe},stdio:'ignore',shell:false,windowsHide:true,timeout:6000});
  if(r.status!==0)throw fail('bootstrap-helper-placement-held');
 }else{
  for(let p=exe;;p=dirname(p)){
   const s=lstatSync(p);if((s.uid!==0&&s.uid!==process.getuid())||(s.mode&0o022)!==0)throw fail('bootstrap-helper-placement-held');
   if(dirname(p)===p)break;
  }
  try{if(executable)accessSync(exe,constants.X_OK);}catch{throw fail('linux-bootstrap-helper-execute-permission-required');}
 }
}
export async function portAvailable(port){
 const probe=createServer();
 try{await new Promise((ok,bad)=>{probe.once('error',bad);probe.listen(port,'127.0.0.1',ok);});}
 catch{throw fail('selected-loopback-port-unavailable');}
 finally{if(probe.listening)await new Promise(ok=>probe.close(ok));}
}
export function fileNew(path,data){writeFileSync(path,data,{mode:0o600,flag:'wx'});}
export async function bootstrapLocal(pkg,args){
 const key=process.platform+'-'+process.arch;
 if(!Object.hasOwn(pins,key)||process.platform==='linux'&&process.geteuid()===0)throw fail('bootstrap-platform-or-user-unsupported');
 if(args.length<1||args.length>2)throw fail('bootstrap-explicit-new-root-required');
 const [root,portText='48444']=args,port=Number(portText);
 if(!cheap(root)||!outside(pkg,root)||lstatSync(root,{throwIfNoEntry:false})||
    !/^[0-9]+$/u.test(portText)||!Number.isSafeInteger(port)||port<1024||port>65535)throw fail('bootstrap-explicit-new-root-required');
 const {inspect,localPath}=await import(pathToFileURL(join(pkg,'apps/local-runner/workspace-paths.mjs')).href);
 inspect(localPath(dirname(root)),'isDirectory');
 const exe=join(pkg,'tools',key,'bootstrap',process.platform==='win32'?'hub-local-keygen.exe':'hub-local-keygen');
 inspect(localPath(exe),'isFile');
 verifyHelperPlacement(exe);
 if(createHash('sha256').update(readFileSync(exe)).digest('hex')!==pins[key])throw fail('bootstrap-helper-mismatch');
 await portAvailable(port);
 // Fresh root only. Crash/failure never removes credentials or retries in it.
 mkdirSync(root,{mode:0o700});
 const tls=join(root,'tls'),stateDir=join(root,'runner-state'),database=join(root,'hub.sqlite'),configPath=join(root,'runner.json');
 fileNew(join(root,'bootstrap-started.json'),JSON.stringify({schema:'hub.cooperative-bootstrap.v1',state:'preparing'}));
 mkdirSync(tls,{mode:0o700});mkdirSync(stateDir,{mode:0o700});
 const env=Object.fromEntries(Object.entries(process.env).filter(([name])=>/^(HOME|USERPROFILE|SYSTEMROOT|WINDIR|SYSTEMDRIVE|PATH|TEMP|TMP|TMPDIR|NODE_NO_WARNINGS)$/iu.test(name)));
 const hub=join(pkg,'apps/local-runner/hub.mjs'),runner=join(pkg,'apps/local-runner/cli.mjs');
 const run=(exe,args,input)=>{
  const p=spawnSync(exe,args,{env,cwd:root,input,shell:false,windowsHide:true,encoding:'utf8',timeout:15000,maxBuffer:65536});
  if(p.status!==0||p.signal||p.error)throw fail('bootstrap-step-held');
  try{return JSON.parse(p.stdout.trim());}catch{throw fail('bootstrap-response-held');}
 };
 let server;
 try{
  const generated=run(exe,[tls]);if(generated.state!=='generated')throw fail('local-key-generation-held');
  const serverPem=join(tls,'server.pem'),serverKey=join(tls,'server.key'),clientPem=join(tls,'client.pem'),clientKey=join(tls,'client.key');
  for(const file of [serverPem,serverKey,clientPem,clientKey])inspect(localPath(file),'isFile');
  const serverCert=new X509Certificate(readFileSync(serverPem)),clientCert=new X509Certificate(readFileSync(clientPem));
  if(serverCert.checkIP('127.0.0.1')===undefined||!serverCert.verify(serverCert.publicKey)||!clientCert.verify(clientCert.publicKey)||
    generated.serverFingerprint!==serverCert.fingerprint256||generated.clientFingerprint!==clientCert.fingerprint256||
    generated.serverFingerprint===generated.clientFingerprint||Date.parse(clientCert.validTo)!==generated.expiresAt)throw fail('local-certificate-verification-held');
  const url='https://127.0.0.1:'+port+'/';
  const config={url,caFile:serverPem,certFile:clientPem,keyFile:clientKey,stateDir};
  fileNew(configPath,JSON.stringify(config,null,2)+'\n');
  if(run(process.execPath,[hub,database,'init']).state!=='initialized')throw fail('local-db-init-held');
  const runnerId='local-'+randomBytes(8).toString('hex');
  // Ordinary invite remains pending until an actual operator separately approves it.
  const invited=run(process.execPath,[hub,database,'invite',runnerId]);
  if(invited.runner!==runnerId||!/^[A-Za-z0-9_-]{43}$/u.test(invited.token??''))throw fail('local-invitation-held');
  // Temporary canonical listener without any cooperative/schedule start flag.
  server=spawn(process.execPath,[hub,database,'serve','127.0.0.1',String(port),serverKey,serverPem],{env,cwd:root,shell:false,windowsHide:true,stdio:['ignore','pipe','ignore']});
  await new Promise((ok,bad)=>{
   let b='';const timer=setTimeout(()=>bad(fail('local-bootstrap-listener-held')),6000);
   server.stdout.on('data',part=>{b+=part.toString();if(b.length>4096){clearTimeout(timer);bad(fail('local-bootstrap-listener-held'));}
    if(b.includes(url+'runner/v1/')){clearTimeout(timer);ok();}});
   server.once('error',()=>{clearTimeout(timer);bad(fail('local-bootstrap-listener-held'));});
   server.once('exit',()=>{clearTimeout(timer);bad(fail('local-bootstrap-listener-held'));});
  });
  const joined=run(process.execPath,[runner,configPath,'cooperative-join'],invited.token+'\n');
  if(joined.runner!==runnerId||joined.fingerprint!==clientCert.fingerprint256||joined.state!=='pending')throw fail('local-enrollment-not-pending');
  const status=run(process.execPath,[runner,configPath,'cooperative-peer-status']);
  if(status.runner!==runnerId||status.fingerprint!==clientCert.fingerprint256||status.state!=='pending')throw fail('local-enrollment-not-pending');
  const db=new DatabaseSync(database,{readOnly:true,allowExtension:false});
  try{db.exec('PRAGMA trusted_schema=OFF;');
   const rows=db.prepare('SELECT runner,state,fingerprint FROM runners').all();
   if(rows.length!==1||rows[0].runner!==runnerId||rows[0].state!=='pending'||rows[0].fingerprint!==clientCert.fingerprint256||
      db.prepare('SELECT count(*) n FROM tasks').get().n!==0||db.prepare('SELECT count(*) n FROM git_preflight_grants').get().n!==0)throw fail('local-enrollment-not-pending');
  }finally{db.close();}
  if(server.exitCode===null){const closed=once(server,'close');server.kill('SIGTERM');await closed;}
  server=undefined;
  const result={schema:'hub.cooperative-bootstrap.v1',state:'pending-owner-approval',runner:runnerId,
   fingerprint:clientCert.fingerprint256,expiresAt:generated.expiresAt,
   database,configPath,localOnly:true,temporaryListenerStopped:true,approved:false,executionPermitted:false,modelInvoked:false,
   approvalCommand:['hub-approve',database,runnerId,clientCert.fingerprint256]};
  fileNew(join(root,'bootstrap-pending.json'),JSON.stringify(result,null,2)+'\n');
  return result;
 }catch{
  throw fail('bootstrap-incomplete-preserve-new-directory');
 }finally{
  if(server&&server.exitCode===null){const closed=once(server,'close');server.kill('SIGTERM');await closed;}
 }
}
