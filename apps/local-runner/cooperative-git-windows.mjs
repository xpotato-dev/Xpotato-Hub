import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { lstatSync,realpathSync,readFileSync } from 'node:fs';
import { join,relative,isAbsolute,sep } from 'node:path';
import { createHeldGitPreflight } from './git-preflight.mjs';
import { fields } from './protocol.mjs';
import { sameCooperativePhysical } from './cooperative-workspace.mjs';
import { localPath } from './workspace-paths.mjs';

export async function prepareWindowsHeldProof(held){
  if(process.platform!=='win32'||!held.helper)throw Error('Held proof unavailable');
  held.check();
  const child=spawn(held.helper,held.args,{windowsHide:true,shell:false,stdio:['pipe','pipe','ignore'],
    env:{USERPROFILE:localPath(homedir()),SystemRoot:localPath(process.env.SystemRoot)}});
  let buffer='',bytes=0,state=0,failed=false,closed=false,meta,phaseResolve,phaseReject,done;
  const finished=new Promise(ok=>{done=ok;});
  let waiting;
  const wait=()=>{waiting=new Promise((ok,bad)=>{phaseResolve=ok;phaseReject=bad;});return waiting;};
  wait();
  const reject=()=>{failed=true;phaseReject?.(Error('Windows held Git proof unavailable'));if(!closed)child.kill();};
  const timer=setTimeout(reject,20000);
  child.on('error',reject);child.stdin.on('error',reject);
  child.stdout.on('data',b=>{
    try{
      bytes+=b.length;if(bytes>8192)throw Error('Oversized helper reply');buffer+=b.toString('utf8');
      for(;;){
        const newline=buffer.indexOf('\n');if(newline<0)break;
        const row=JSON.parse(buffer.slice(0,newline));buffer=buffer.slice(newline+1);
        fields(row,['phase','physical','metadata']);
        if(!sameCooperativePhysical(row.physical,held.physical)||
          !sameCooperativePhysical(row.metadata,row.metadata)||sameCooperativePhysical(row.metadata,row.physical))throw Error('Wrong identities');
        if(state===0&&row.phase==='ready'){meta=Object.freeze(row.metadata);state=1;clearTimeout(timer);phaseResolve();}
        else if(state===2&&row.phase==='proved'&&sameCooperativePhysical(row.metadata,meta)){state=3;phaseResolve();}
        else if(state===4&&row.phase==='finished'&&sameCooperativePhysical(row.metadata,meta)){state=5;phaseResolve();}
        else throw Error('Unexpected proof phase');
      }
    }catch{reject();}
  });
  child.on('close',code=>{
    closed=true;clearTimeout(timer);
    if(state!==5)phaseReject?.(Error('Held Git helper exited'));done(code===0&&!failed&&state===5&&!buffer.trim());
  });
  try{await waiting;}catch(e){await finished;throw e;}
  const root=held.path,g=join(root,'.git');
  let rootId,gitId;
  try{rootId=String(lstatSync(root,{bigint:true}).ino);gitId=String(lstatSync(g,{bigint:true}).ino);}
  catch(e){child.stdin.end();await finished;throw e;}
  const check=()=>{
    if(closed||failed||child.exitCode!==null||state<1||state>3)throw Error('Held Git unavailable');
    const r=lstatSync(root,{bigint:true}),m=lstatSync(g,{bigint:true});
    if(!r.isDirectory()||!m.isDirectory()||String(r.ino)!==rootId||String(m.ino)!==gitId||
      localPath(realpathSync.native(root))!==root||localPath(realpathSync.native(g))!==g)throw Error('Git path changed');
  };
  return {
    check,
    async withFreshStart(startedAt,readFixed){
      check();held.check();
      if(state!==1||!Number.isSafeInteger(startedAt)||startedAt<=0)throw Error('Missing fresh start');
      state=2;wait();child.stdin.write(JSON.stringify({started_at:startedAt})+'\n');
      let limit=setTimeout(reject,15000);try{await waiting;}finally{clearTimeout(limit);}
      check();
      const result=await readFixed();
      check();held.check();
      state=4;wait();child.stdin.end('finish\n');
      limit=setTimeout(reject,15000);
      try{await waiting;if(!await finished)throw Error('Final held proof failed');return result;}finally{clearTimeout(limit);}
    },
    async close(){
      if(!closed){child.stdin.end();const limit=setTimeout(()=>child.kill(),1500);await finished;clearTimeout(limit);}
    }
  };
}

export async function prepareWindowsHeldGit(held,config,target){
  if(process.platform!=='win32'||!held.helper||!config||Object.keys(config).length!==2||
     !config.checkouts||Object.keys(config.checkouts).length!==1||config.checkouts[target.repoId]!==held.path||
     typeof config.executable!=='string'||!isAbsolute(config.executable))throw Error('Unproved Windows Git grant');
  const exe=localPath(realpathSync.native(localPath(config.executable)));
  if(!exe.toLowerCase().endsWith('\\git.exe')||!lstatSync(exe).isFile())throw Error('Fixed native Git required');
  const gitStat=lstatSync(exe,{bigint:true});
  if(gitStat.size>128n*1024n*1024n)throw Error('Git executable exceeds fixed validation limit');
  const hash=()=>createHash('sha256').update(readFileSync(exe)).digest('hex');
  const pinnedGit=hash();

  const proof=await prepareWindowsHeldProof(held);
  const root=held.path;
  const check=()=>{
    proof.check();
    const exeNow=lstatSync(exe,{bigint:true});
    if(exeNow.ino!==gitStat.ino||exeNow.dev!==gitStat.dev||exeNow.size!==gitStat.size||exeNow.mtimeNs!==gitStat.mtimeNs)throw Error('Git executable changed');
  };
  const route={check,path:p=>{
    const r=relative(root,p);
    if(r==='..'||r.startsWith('..'+sep)||isAbsolute(r))throw Error('External Git path');
    return p;
  }};
  return {check,close:proof.close,run:(task,startedAt,observeChild)=>proof.withFreshStart(startedAt,async()=>{
    check();
    const read=createHeldGitPreflight({executable:exe,checkouts:{[target.repoId]:root}},route);
    const result=await read(task,undefined,observeChild);
    check();if(hash()!==pinnedGit)throw Error('Git executable changed');
    return result;
  })};
}
