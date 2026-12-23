import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {accessSync,constants,lstatSync,readFileSync,readdirSync,realpathSync} from 'node:fs';
import {dirname,isAbsolute,join,normalize,relative,sep} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';

const base=dirname(fileURLToPath(import.meta.url));
const schema='hub.addon.manifest.v1';
const wkeepPins={'win32-x64':'ef73a9d4fbefdc30a60568fa1ba2642879514940633f6a14f56e7236a13da01b',
  'linux-x64':'e0d20356419d986de9de90caa51786adcf37555b4c73fa4221a5182d9775bc38'};
const hold=reason=>Object.assign(new Error('Add-on action on hold'),{hold:reason});
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const local=(x)=>typeof x==='string'&&isAbsolute(x)&&normalize(x)===x&&!/[\x00-\x1f\x7f]/u.test(x);
const outside=(root,p)=>{const r=relative(root,p);return r==='..'||r.startsWith('..'+sep)||isAbsolute(r);};
const safeRelative=p=>typeof p==='string'&&p.length<=240&&p.split('/').every(x=>/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(x)&&x!=='.'&&x!=='..');
const usage=`Optional same-PC Hub add-on (Windows x64 / Linux x64, Node.js 24)
  node addon.mjs verify
  node addon.mjs bootstrap <new-absolute-data-directory> [loopback-port]
  node addon.mjs rotate-local <bootstrap-data-root> <initial|generation-id> <new-loopback-port>
  node addon.mjs diagnose <absolute-existing-capacity-directory>
  node addon.mjs diagnose-capacity-preview <absolute-existing-capacity-directory>   (Windows)
  node addon.mjs wkeep-plan | wkeep-init <new-absolute-workspace-root>
  node addon.mjs hub-init | hub-inspect <absolute-separate-Runner-db>
  node addon.mjs hub-invite | hub-revoke <db> <runner>
  node addon.mjs hub-approve <db> <runner> <certificate-fingerprint>
  node addon.mjs hub-approve-git <db> <runner> <certificate-fingerprint> <repo-id>
  node addon.mjs hub-dispatch <db> <runner> <work-id> <"integer, integer">
  node addon.mjs hub-dispatch-git <db> <runner> <work-id> <repo-id> <full-commit-sha>
  node addon.mjs hub-serve <db> <port> <server-key> <server-cert> <arithmetic|git>
  node addon.mjs runner-fingerprint | runner-join | runner-status <base-config>
  node addon.mjs select <db> <previously-initialized-workspace-root>
  node addon.mjs register | status | git-register | git-status <db> <work-id> <attempt-id>
  node addon.mjs arithmetic-run | git-run | codex-read <recipe-config> <db> <work-id> <attempt-id>
No automatic services, enrollment approval, model call, deletion or migration. See START-HERE.md.`;
function fileBytes(root,path,max=16*1024*1024){
 const f=join(root,path),s=lstatSync(f);
 if(!s.isFile()||s.nlink!==1||s.size<1||s.size>max||realpathSync.native(f)!==f)throw hold('package-content-invalid');
 const data=readFileSync(f);
 if(data.length!==s.size)throw hold('package-content-invalid');
 return data;
}
export function verifyPackage(root){
 if(!local(root)||realpathSync.native(root)!==root||!lstatSync(root).isDirectory())throw hold('package-location-invalid');
 const m=JSON.parse(fileBytes(root,'manifest.json',256*1024).toString('utf8'));
 if(m.schema!==schema||m.stage!=='private-unpublished'||!(/^[a-f0-9]{40}$/u.test(m.sourceRevision??''))||!Array.isArray(m.files)||m.files.length>300)throw hold('package-manifest-invalid');
 const files=new Map(),dirs=new Set(['']);
 for(const row of m.files){
  if(!row||!safeRelative(row.path)||row.path==='manifest.json'||files.has(row.path)||
     !/^[a-f0-9]{64}$/u.test(row.sha256??'')||!Number.isSafeInteger(row.size)||row.size<1||row.size>16*1024*1024||
     typeof row.executable!=='boolean')throw hold('package-manifest-invalid');
  files.set(row.path,row);
  const segments=row.path.split('/');for(let i=1;i<segments.length;i++)dirs.add(segments.slice(0,i).join('/'));
 }
 const seen=new Set();
 function visit(dir=''){
  const f=join(root,dir);if(!dirs.has(dir)||!lstatSync(f).isDirectory()||realpathSync.native(f)!==f)throw hold('package-content-invalid');
  for(const e of readdirSync(f,{withFileTypes:true})){
   const rel=dir?dir+'/'+e.name:e.name;
   if(e.isDirectory())visit(rel);
   else if(e.isFile()){
    if(rel==='manifest.json')continue;
    const row=files.get(rel);if(!row)throw hold('unexpected-package-file');
    const bytes=fileBytes(root,rel);
    if(bytes.length!==row.size||sha(bytes)!==row.sha256)throw hold('package-content-changed');
    seen.add(rel);
   }else throw hold('unexpected-package-file');
  }
 }
 visit();if(seen.size!==files.size)throw hold('package-content-missing');
 return {sourceRevision:m.sourceRevision,files:files.size};
}
function requirePath(root,p,type){
 if(!local(p)||!outside(root,p))throw hold('external-explicit-path-required');
 const st=lstatSync(p,{throwIfNoEntry:false});
 if(type){
  if(!st||!st[type]()||realpathSync.native(p)!==p)throw hold('explicit-input-unavailable');
 }else if(st?realpathSync.native(p)!==p:!lstatSync(dirname(p),{throwIfNoEntry:false})?.isDirectory()||realpathSync.native(dirname(p))!==dirname(p))throw hold('explicit-input-unavailable');
 return p;
}
function checkConfig(root,p,extra=false){
 requirePath(root,p,'isFile');
 if(lstatSync(p).size>16384)throw hold('runner-config-unavailable');
 let c;try{c=JSON.parse(readFileSync(p,'utf8').replace(/^\uFEFF/u,''));}catch{throw hold('runner-config-unavailable');}
 // Paths only. Never print config contents or inspect key contents here.
 if(!c||typeof c!=='object')throw hold('runner-config-unavailable');
 for(const k of ['caFile','certFile','keyFile'])requirePath(root,c[k],'isFile');
 requirePath(root,c.stateDir,'isDirectory');
 let url;try{url=new URL(c.url);}catch{throw hold('runner-config-unavailable');}
 if(url.protocol!=='https:'||url.hostname!=='127.0.0.1'||url.username||url.password)throw hold('loopback-tls-required');
 if(extra==='git'&&!c.gitPreflight)throw hold('git-grant-config-required');
 if(extra==='codex'&&c.codexRead?.recipe!=='synthetic-sum-read-v1')throw hold('optional-codex-config-required');
 return p;
}
export function commandPlan(root,args,platform=process.platform,arch=process.arch){
 const [command,...a]=args,key=platform+'-'+arch;
 if(!Object.hasOwn(wkeepPins,key))throw hold('platform-not-accepted');
 const win=platform==='win32',dir=join(root,'tools',key),wkeep=join(dir,'cooperative',win?'wkeep.exe':'wkeep');
 const node=(module,argv)=>({exe:process.execPath,argv:[join(root,module),...argv]});
 const hub=(db,cmd,argv)=>node('apps/local-runner/hub.mjs',[db,cmd,...argv]);
 const runner=(cfg,cmd,argv)=>node('apps/local-runner/cli.mjs',[cfg,cmd,...argv]);
 const count=n=>{if(a.length!==n)throw hold('explicit-command-arguments-required');};
 const db=p=>requirePath(root,p,'isFile');
 const external=p=>requirePath(root,p);
 const wkeepCommand=argv=>{if(sha(fileBytes(root,relative(root,wkeep)))!==wkeepPins[key])throw hold('cooperative-binary-mismatch');return {exe:wkeep,argv};};
 if(command==='diagnose'||command==='diagnose-capacity-preview'){
  count(1);if(command.endsWith('preview')&&!win)throw hold('windows-capacity-preview-only');
  const capacity=requirePath(root,a[0],'isDirectory'),tools=join(dir,'diagnostics');
  return node('apps/local-hub/optional-tools/cli.mjs',['--all-tools',...(win?['--windows-native']:[]),
    ...(command.endsWith('preview')?['--nbeat-capacity-preview']:[]),'--pscope-dir',join(tools,'pscope'),
    '--nbeat-dir',join(tools,command.endsWith('preview')?'nbeat-preview':'nbeat'),'--capacity-dir',capacity,'--wkeep-dir',join(tools,'wkeep')]);
 }
 if(command==='wkeep-plan'||command==='wkeep-init'){count(1);return wkeepCommand(['cooperative',command.endsWith('plan')?'plan':'init','--root',external(a[0]),'--json']);}
 if(command==='hub-init'){count(1);const p=external(a[0]);if(lstatSync(p,{throwIfNoEntry:false}))throw hold('existing-database-preserved');return hub(p,'init',[]);}
 if(command==='hub-inspect'){count(1);return hub(db(a[0]),'inspect',[]);}
 const admin={'hub-invite':['invite',2],'hub-revoke':['revoke',2],'hub-approve':['approve',3],'hub-approve-git':['approve-git',4],
  'hub-dispatch':['dispatch',4],'hub-dispatch-git':['dispatch-git',5]};
 if(Object.hasOwn(admin,command)){const [cmd,n]=admin[command];count(n);return hub(db(a[0]),cmd,a.slice(1));}
 if(command==='hub-serve'){
  count(5);if(!['arithmetic','git'].includes(a[4])||!/^[0-9]+$/u.test(a[1])||Number(a[1])<1024||Number(a[1])>65535)throw hold('explicit-local-listener-required');
  return hub(db(a[0]),'serve',['127.0.0.1',a[1],requirePath(root,a[2],'isFile'),requirePath(root,a[3],'isFile'),'--enable-cooperative-'+a[4]]);
 }
 const enroll={'runner-fingerprint':'cooperative-fingerprint','runner-join':'cooperative-join','runner-status':'cooperative-peer-status'};
 if(Object.hasOwn(enroll,command)){count(1);return runner(checkConfig(root,a[0]),enroll[command],[]);}
 if(command==='select'){
  count(2);if(sha(fileBytes(root,relative(root,wkeep)))!==wkeepPins[key])throw hold('cooperative-binary-mismatch');
  return hub(db(a[0]),win?'cooperative-select':'cooperative-select-linux-7050c931',[wkeep,requirePath(root,a[1],'isDirectory')]);
 }
 if(['register','status','git-register','git-status'].includes(command)){count(3);return hub(db(a[0]),'cooperative-'+command,a.slice(1));}
 const launches={'arithmetic-run':['cooperative-run',false],'git-run':['cooperative-git-run','git'],'codex-read':['cooperative-codex-read','codex']};
 if(Object.hasOwn(launches,command)){
  count(4);if(command==='codex-read'&&!win)throw hold('codex-preview-windows-only');
  const [cmd,extra]=launches[command];return runner(checkConfig(root,a[0],extra),cmd,[db(a[1]),a[2],a[3]]);
 }
 throw hold('explicit-command-required');
}
async function main(args){
 if(!args.length||args[0]==='--help'||args[0]==='help'){console.log(usage);return;}
 if(Number(process.versions.node.split('.')[0])!==24)throw hold('node-24-required');
 const root=realpathSync.native(base),identity=verifyPackage(root);
 if(args[0]==='verify'&&args.length===1){console.log(JSON.stringify({state:'verified',...identity,platform:process.platform,arch:process.arch,
   targetSupported:Object.hasOwn(wkeepPins,process.platform+'-'+process.arch),releaseApproved:false}));return;}
 if(args[0]==='bootstrap'){const {bootstrapLocal}=await import('./bootstrap.mjs');console.log(JSON.stringify(await bootstrapLocal(root,args.slice(1))));return;}
 if(args[0]==='rotate-local'){const {rotateLocal}=await import('./rotation.mjs');console.log(JSON.stringify(await rotateLocal(root,args.slice(1))));return;}
 const plan=commandPlan(root,args);
 if(plan.exe!==process.execPath&&process.platform==='linux'){
  try{accessSync(plan.exe,constants.X_OK);}catch{throw hold('linux-packaged-executable-permission-required');}
 }
 // No shell, no guessed provider, no retries, no service/background registration.
 // A selected foreground command may reach its existing legitimate local TLS
 // or, only for codex-read, the product's own previously verified official gate.
 await new Promise(resolve=>{
  const child=spawn(plan.exe,plan.argv,{shell:false,stdio:'inherit',cwd:root,windowsHide:true});
  child.once('error',()=>{console.log(JSON.stringify({state:'hold',reason:'selected-command-unavailable'}));process.exitCode=3;resolve();});
  child.once('close',(code,signal)=>{if(code===null){process.exitCode=3;console.log(JSON.stringify({state:'hold',reason:'command-interrupted-no-retry'}));}
    else process.exitCode=code;resolve();});
 });
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url)main(process.argv.slice(2)).catch(e=>{
 console.log(JSON.stringify({state:'hold',reason:e?.hold??'package-or-explicit-input-unavailable'}));process.exitCode=3;
});
