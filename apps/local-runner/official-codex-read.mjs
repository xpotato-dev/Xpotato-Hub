// Optional private preview of one fixed synthetic read-only official recipe.
// Not a general agent launcher; no provider or execution settings arrive in a task.
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {openSync,readSync,fstatSync,closeSync,lstatSync,readdirSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {inflateSync} from 'node:zlib';
import {parseOutput} from './runner.mjs';
import {expectedAnswer,sumBrief} from './protocol.mjs';
import {localPath} from './workspace-paths.mjs';
export const CODEX_MODEL='gpt-6.2-sol';
export const PREVIEW_SHA='3f42b12274b353ecb3ec555e6c8d0a43f6c6cb29c3a546179bc12dee4855deb6';
export const RECIPE='synthetic-sum-read-v1';
const failure=()=>{throw Error('Official included read-only recipe unavailable');};
const disabled=['apps','plugins','hooks','memories','shell_tool','multi_agent','multi_agent_v2'].flatMap(x=>['--disable',x]);
const controls=[...disabled,'-c','web_search="disabled"','-c','mcp_servers={}'];
export function fixedCodexArguments(){
 return ['-a','never','exec','-s','read-only','--json','--ephemeral','--ignore-user-config',
   '-m',CODEX_MODEL,'-c','model_reasoning_effort="low"','-c','windows.sandbox="mxc"',...controls,'-'];
}
export function quotaAllowed(account,usage,models){
 const r=usage?.rateLimits,p=r?.primary?.usedPercent;
 return account?.account?.type==='chatgpt'&&usage?.ordinaryUsageAllowed===true&&
   r?.limitId==='codex'&&r.credits?.hasCredits===false&&r.credits?.unlimited===false&&r.credits?.balance==='0'&&
   r.spendControlReached===false&&r.rateLimitReachedType===null&&Number.isInteger(p)&&p>=0&&p<90&&
   Array.isArray(models?.data)&&models.data.some(m=>m.model===CODEX_MODEL&&m.hidden===false&&
       m.supportedReasoningEfforts?.some(e=>e.reasoningEffort==='low'));
}
export function inspectSyntheticResponse(exit,stdout){
 const trace={requestedModel:CODEX_MODEL,observedModelFields:[],modelObservation:'unknown',actualBackendModelVerified:false,toolEvents:0,turnCompleted:false,completionCount:0,usage:null,cliExit:exit};
 const validUsage=u=>u&&typeof u==='object'&&!Array.isArray(u)&&
   ['input_tokens','cached_input_tokens','output_tokens'].every(k=>Number.isSafeInteger(u[k])&&u[k]>=0)&&u.cached_input_tokens<=u.input_tokens;
 let conflictingModel=false,invalidUsage=false;
 for(const line of stdout.split(/\r?\n/u)){
  if(!line)continue;
  let e;try{e=JSON.parse(line);}catch{return {result:{status:'invalid-output'},trace};}
  if(!e||typeof e!=='object'||Array.isArray(e))return {result:{status:'invalid-output'},trace};
  if(e.type==='turn.completed'){
   trace.completionCount++;trace.turnCompleted=true;
   const u=e.usage;
   if(!validUsage(u))invalidUsage=true;
   else trace.usage={input_tokens:u.input_tokens,cached_input_tokens:u.cached_input_tokens,output_tokens:u.output_tokens};
  }
  for(const obj of [e,e.turn,e.item]){
   if(obj&&Object.hasOwn(obj,'model')){
    if(typeof obj.model!=='string'||obj.model!==CODEX_MODEL){conflictingModel=true;trace.modelObservation='conflict-or-invalid';}
    else if(!trace.observedModelFields.length){trace.observedModelFields.push(CODEX_MODEL);if(!conflictingModel)trace.modelObservation='reported-requested';}
   }
  }
  if(e.item?.type&&!['reasoning','agent_message','plan'].includes(e.item.type))trace.toolEvents++;
 }
 // Do not expose arbitrary labels as evidence; distinguish invalid/contrary
 // observations from a protocol that did not expose a backend model label.
 trace.modelObservation=conflictingModel?'conflict-or-invalid':trace.observedModelFields.length?'reported-requested':'unknown';
 if(exit!==0||trace.completionCount!==1||invalidUsage||!trace.usage||trace.toolEvents!==0||conflictingModel)return {result:{status:'worker-failed'},trace};
 return {result:parseOutput(stdout,sumBrief('17, 25')),trace};
}
export function fixedSyntheticPrompt(brief,data){
 if(brief!==sumBrief('17, 25')||expectedAnswer(brief)!==42||data!=='17, 25\n')failure();
 return 'This is an isolated read-only test. Do not use any tools, edit files, call subagents, or contact services. The enclosing verified reader has read the entire synthetic values.txt, which is:\n'+data+'\nAdd these decimal integers and reply with only their sum as a decimal integer.\n';
}
// Git for Windows 2.53.0.windows.2, fixed synthetic init/commit recipe.
// Template bytes are public stock samples, not configurable repo metadata.
const syntheticMetadata=Object.freeze({
 'HEAD':'28d25bf82af4c0e2b72f50959b2beb859e3e60b9630a5e8c603dad4ddb2b6e80',
 'config':'05becdb83bb897f6103c8d91439e2e9092144edf5b3955a746fce4975c12bfdc',
 'description':'85ab6c163d43a17ea9cf7788308bca1466f1b0a8d1cc92e26e9bf63da4062aee',
 'COMMIT_EDITMSG':'d837abd942aeb0b91842d6f6eb9ee1ee238f748bdc5245af5addca84c91ac833',
 'hooks/applypatch-msg.sample':'0223497a0b8b033aa58a3a521b8629869386cf7ab0e2f101963d328aa62193f7',
 'hooks/commit-msg.sample':'1f74d5e9292979b573ebd59741d46cb93ff391acdd083d340b94370753d92437',
 'hooks/fsmonitor-watchman.sample':'e0549964e93897b519bd8e333c037e51fff0f88ba13e086a331592bf801fa1d0',
 'hooks/post-update.sample':'81765af2daef323061dcbc5e61fc16481cb74b3bac9ad8a174b186523586f6c5',
 'hooks/pre-applypatch.sample':'e15c5b469ea3e0a695bea6f2c82bcf8e62821074939ddd85b77e0007ff165475',
 'hooks/pre-commit.sample':'57185b7b9f05239d7ab52db045f5b89eb31348d7b2177eab214f5eb872e1971b',
 'hooks/pre-merge-commit.sample':'d3825a70337940ebbd0a5c072984e13245920cdf8898bd225c8d27a6dfc9cb53',
 'hooks/pre-push.sample':'ecce9c7e04d3f5dd9d8ada81753dd1d549a9634b26770042b58dda00217d086a',
 'hooks/pre-rebase.sample':'4febce867790052338076f4e66cc47efb14879d18097d1d61c8261859eaaa7b3',
 'hooks/pre-receive.sample':'a4c3d2b9c7bb3fd8d1441c31bd4ee71a595d66b44fcf49ddb310252320169989',
 'hooks/prepare-commit-msg.sample':'e9ddcaa4189fddd25ed97fc8c789eca7b6ca16390b2392ae3276f0c8e1aa4619',
 'hooks/push-to-checkout.sample':'a53d0741798b287c6dd7afa64aee473f305e65d3f49463bb9d7408ec3b12bf5f',
 'hooks/sendemail-validate.sample':'44ebfc923dc5466bc009602f0ecf067b9c65459abfe8868ddc49b78e6ced7a92',
 'hooks/update.sample':'8d5f2fa83e103cf08b57eaa67521df9194f45cbdbcb37da52ad586097a14d106',
 'info/exclude':'6671fe83b7a07c8932ee89164d1f2793b2318058eb8b98dc5c06ee0a5a3b0ec1',
 'logs/HEAD':'d77d77eec37653f69c6c3aa6f8d0a3e0a3eb8db4b9e177f0af4a943368e3b0ad',
 'logs/refs/heads/main':'d77d77eec37653f69c6c3aa6f8d0a3e0a3eb8db4b9e177f0af4a943368e3b0ad',
 'refs/heads/main':'bff4519032acb591513994a2bb00674edab0fabc5b83eefc8c110a833242c089'
});
const syntheticObjects=['11/1928a3aff944bb08e43cf107b1036a3f820959','ec/4a670d0613a82e333edc0e3021f387c7751910','fd/9255fcf690a396586b25e9ac0d830b2cf85509'];
const syntheticFiles=[...Object.keys(syntheticMetadata),'index',...syntheticObjects.map(x=>'objects/'+x)];
const syntheticDirs=['','objects/info','objects/pack','refs/tags',...new Set(syntheticFiles.flatMap(x=>{
 const segments=x.split('/');return segments.slice(0,-1).map((_,i)=>segments.slice(0,i+1).join('/'));
}))];
const checkDirectory=(path,names)=>{
 const stat=lstatSync(path,{bigint:true});if(!stat.isDirectory()||localPath(realpathSync.native(path))!==path)failure();
 if(JSON.stringify(readdirSync(path).sort())!==JSON.stringify(names.sort()))failure();
};
const boundedFile=(path,max)=>{
 const prior=lstatSync(path,{bigint:true});
 if(!prior.isFile()||prior.nlink!==1n||prior.size>BigInt(max)||localPath(realpathSync.native(path))!==path)failure();
 const fd=openSync(path,'r');
 try{
  const before=fstatSync(fd,{bigint:true});if(before.dev!==prior.dev||before.ino!==prior.ino||before.size!==prior.size||before.mtimeNs!==prior.mtimeNs)failure();
  // Bound the read even if a co-operating file writer races the initial stat.
  const out=Buffer.alloc(max+1);let i=0;
  while(i<out.length){const n=readSync(fd,out,i,out.length-i,i);if(n===0)break;i+=n;}
  const after=fstatSync(fd,{bigint:true});
  if(i>max||BigInt(i)!==before.size||before.ino!==after.ino||before.size!==after.size||before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs)failure();
  return out.subarray(0,i);
 }finally{closeSync(fd);}
};
// Exact v2, one regular tracked values.txt with the known blob/tree and
// one TREE extension. Only generated stat words vary per fresh checkout.
// The index is bounded and checksummed, never forwarded to the model.
function checkIndex(data){
 const prefix=Buffer.from('444952430000000200000001','hex');
 const entryTail=Buffer.from('000081a4000000000000000000000007fd9255fcf690a396586b25e9ac0d830b2cf85509000a76616c7565732e74787400000000000000005452454500000019003120300aec4a670d0613a82e333edc0e3021f387c7751910','hex');
 if(data.length!==145||!data.subarray(0,12).equals(prefix)||!data.subarray(36,125).equals(entryTail)||
    !createHash('sha1').update(data.subarray(0,125)).digest().equals(data.subarray(125)))failure();
}
// Entire allowed metadata tree, every known file checked before a prompt.
// No alternate refs/objects, extra comments, user logs or active hooks.
export function readExactSyntheticRepository(root,brief){
 checkDirectory(root,['.git','values.txt']);
 const g=join(root,'.git');
 for(const dir of new Set(syntheticDirs)){
  const prefix=dir?dir+'/':'';
  const entries=[...new Set([...syntheticDirs,...syntheticFiles].filter(x=>x.startsWith(prefix)&&x.length>prefix.length)
    .map(x=>x.slice(prefix.length).split('/')[0]))];
  checkDirectory(dir?join(g,dir):g,entries);
 }
 for(const [path,hash] of Object.entries(syntheticMetadata)){
  if(createHash('sha256').update(boundedFile(join(g,path),8192)).digest('hex')!==hash)failure();
 }
 checkIndex(boundedFile(join(g,'index'),145));
 for(const path of syntheticObjects){
  const raw=inflateSync(boundedFile(join(g,'objects',path),4096),{maxOutputLength:4096});
  if(createHash('sha1').update(raw).digest('hex')!==path.replace('/',''))failure();
 }
 return fixedSyntheticPrompt(brief,boundedFile(join(root,'values.txt'),7).toString('utf8'));
}
function authEnvironment(){
  return Object.fromEntries(Object.entries(process.env).filter(([key])=>/^(?:USERPROFILE|HOME|HOMEDRIVE|HOMEPATH|APPDATA|LOCALAPPDATA|SYSTEMROOT|WINDIR|SYSTEMDRIVE|COMSPEC|PATHEXT|PATH|TEMP|TMP|CODEX_HOME)$/iu.test(key)));
}
function hashFile(path){
 const fd=openSync(path,'r');
 try{
  const before=fstatSync(fd,{bigint:true});
  if(!before.isFile()||before.size>512n*1024n*1024n)failure();
  const h=createHash('sha256'),b=Buffer.alloc(1024*1024);let n;
  while((n=readSync(fd,b,0,b.length,null))>0)h.update(b.subarray(0,n));
  const after=fstatSync(fd,{bigint:true});
  if(before.ino!==after.ino||before.size!==after.size||before.mtimeNs!==after.mtimeNs)failure();
  return h.digest('hex');
 }finally{closeSync(fd);}
}
export function prepareOfficialExecutable(config){
 if(process.platform!=='win32'||!config||Object.keys(config).length!==2||config.recipe!==RECIPE)failure();
 const exe=localPath(realpathSync.native(localPath(config.executable)));
 const wanted=localPath(join(process.env.APPDATA,'npm','node_modules','@openai','codex','node_modules','@openai','codex-win32-x64','vendor','x86_64-pc-windows-msvc','bin','codex.exe'));
 if(exe!==wanted||hashFile(exe)!==PREVIEW_SHA)failure();
 // This private preview supports the precisely verified installed native CLI;
 // a future normal distribution may carry a trusted version-manifest adapter.
 return {exe,check:()=>{if(hashFile(exe)!==PREVIEW_SHA)failure();}};
}
export async function queryIncludedQuota(official,cwd){
 official.check();
 const child=spawn(official.exe,['app-server','--stdio',...controls],{env:authEnvironment(),cwd,windowsHide:true,shell:false,stdio:['pipe','pipe','ignore']});
 let bytes=0,line='',q=[],wake,closed=false,failed=false;
 const ended=new Promise(ok=>child.once('close',()=>{closed=true;wake?.();ok();}));
 child.on('error',()=>{failed=true;wake?.();});child.stdin.on('error',()=>{failed=true;wake?.();});
 child.stdout.on('data',b=>{bytes+=b.length;if(bytes>2*1024*1024){failed=true;child.kill();wake?.();return;}
   line+=b.toString('utf8');for(;;){const i=line.indexOf('\n');if(i<0)break;try{q.push(JSON.parse(line.slice(0,i)));}catch{failed=true;}line=line.slice(i+1);}wake?.();});
 const send=obj=>child.stdin.write(JSON.stringify(obj)+'\n');
 async function request(id,method,params){
   send({jsonrpc:'2.0',id,method,params});
   const deadline=Date.now()+12000;
   while(!failed&&!closed&&Date.now()<deadline){
     while(q.length){const v=q.shift();if(v.id===id){if(v.error)failure();return v.result;}}
     await new Promise(ok=>{wake=ok;setTimeout(ok,30);});
   }
   failure();
 }
 try {
  await request(1,'initialize',{clientInfo:{name:'synthetic-readiness',version:'1.0.0'},capabilities:{experimentalApi:false}});
  send({jsonrpc:'2.0',method:'initialized'});
  const a=await request(2,'account/read',{refreshToken:false}),r=await request(3,'account/rateLimits/read',null);
  const models=await request(4,'model/list',{includeHidden:false,limit:100});
  if(!quotaAllowed(a,r,models))failure();
  return Object.freeze({checkedAt:Date.now(),ordinaryAllowed:true,credits:0,quotaUsedPercent:r.rateLimits.primary.usedPercent});
 }finally{child.stdin.end();const timer=setTimeout(()=>{if(!closed)child.kill();},1000);await ended;clearTimeout(timer);}
}
export async function invokeOfficial(official,cwd,prompt,permit){
 if(permit?.ordinaryAllowed!==true||permit.credits!==0||!Number.isSafeInteger(permit.checkedAt)||Date.now()-permit.checkedAt>60000||Date.now()<permit.checkedAt)failure();
 // Literal fixture only: callers cannot supply a different repo prompt.
 if(prompt!==fixedSyntheticPrompt(sumBrief('17, 25'),'17, 25\n'))failure();
 official.check();
 const p=spawn(official.exe,fixedCodexArguments(),{env:authEnvironment(),cwd,windowsHide:true,shell:false,stdio:['pipe','pipe','ignore']});
 let stdout='',tooLarge=false,failed=false;
 const result=new Promise(ok=>p.on('close',code=>ok(code)));
 p.on('error',()=>{failed=true;});p.stdin.on('error',()=>{failed=true;p.kill();});
 p.stdout.on('data',b=>{stdout+=b.toString();if(stdout.length>262144){tooLarge=true;p.kill();}});
 const timer=setTimeout(()=>{failed=true;p.kill();},25000);
 p.stdin.end(prompt,'utf8');
 try{
   const code=await result;if(failed||tooLarge)return {result:{status:'worker-failed'},trace:{requestedModel:CODEX_MODEL,actualBackendModelVerified:false,cliExit:code}};
   const answer=inspectSyntheticResponse(code,stdout);answer.trace.cliProcessStarted=Number.isSafeInteger(p.pid)&&p.pid>0;return answer;
 }finally{clearTimeout(timer);}
}
