import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { runOnce } from './runner.mjs';
import { runnerRequest } from './transport.mjs';
import { fields } from './protocol.mjs';
import { gitInput,encodeGitResult,GIT_PROFILE } from './git-contract.mjs';
import { holdCooperativeChild,scopedCooperativeGit,supportedCooperativeRuntime } from './cooperative-workspace.mjs';
import { prepareWindowsHeldGit } from './cooperative-git-windows.mjs';
import { prepareHeldGit } from './held-git-route.mjs';
import { inspect,localPath } from './workspace-paths.mjs';
const script=fileURLToPath(new URL('./cooperative-git-child.mjs',import.meta.url));
const same=(a,b)=>a?.workId===b.workId&&a?.attemptId===b.attemptId;
export async function runCooperativeGit(config,[dbPath,workId,attemptId],prepareOutbox){
  let held,prepared,outbox,db;
  const id={workId,attemptId};
  let acknowledged=0, launched=false;
  try{
    if(!supportedCooperativeRuntime())throw Error('Unsupported Linux Git host');
    inspect(localPath(dbPath),'isFile');
    db=new DatabaseSync(dbPath,{readOnly:true,allowExtension:false});
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=1200;');
    const target=scopedCooperativeGit(db,workId,attemptId);
    held=holdCooperativeChild(db,dbPath,workId,attemptId,true);
    db.close();db=null;
    prepared=process.platform==='win32'?await prepareWindowsHeldGit(held,config.gitPreflight,target):prepareHeldGit(held,config.gitPreflight,target);
    outbox=prepareOutbox();
    if(outbox.pending().some(e=>!same(e,id)))throw Error('Different pending result');
    const checkTask=t=>same(t,id)&&t.profile===GIT_PROFILE&&t.scope?.repoId===target.repoId&&t.expectedSha===target.expectedSha;
    const request=async(action, body)=>{
      if(action==='claim'){
        const task=await runnerRequest(config,'cooperative-git-claim',id);
        if(task!==null&&!checkTask(task))throw Error('Unexpected Git assignment');
        return task;
      }
      if(!same(body,id))throw Error('Unexpected assignment');
      if(action==='start'){
        held.check();prepared.check();
        const receipt=await runnerRequest(config,'cooperative-git-start',{...id,physical:held.physical});
        fields(receipt,['startedAt']);
        if(!Number.isSafeInteger(receipt.startedAt)||receipt.startedAt<=0)throw Error('Invalid start');
        acknowledged=receipt.startedAt;
        return receipt;
      }
      if(action==='result')return runnerRequest(config,action,body);
      throw Error('Unsupported action');
    };
    const outcome=await runOnce(request,outbox,undefined,{
      launchGit:async task=>{
        if(!checkTask(task)||!acknowledged||launched)return {status:'error',code:'aborted'};
        try{
          held.check();prepared.check();
          if(process.platform==='win32') return await prepared.run(task,acknowledged,p=>{if(Number.isSafeInteger(p?.pid)&&p.pid>0)launched=true;});
          const p=spawnSync(process.execPath,[script,prepared.root,prepared.rootId,prepared.gitId,prepared.exe,
            target.repoId,target.expectedSha],{cwd:'/proc/'+process.pid+'/fd/'+held.fd,
            stdio:['ignore','pipe','ignore',held.fd,prepared.gitFd],env:{},encoding:'utf8',timeout:10000,maxBuffer:4096});
          launched=p.pid!==undefined&&p.pid>0;
          if(p.status!==0||p.error)return {status:'error',code:'git-launch'};
          held.check();prepared.check();
          return JSON.parse(encodeGitResult(JSON.parse(p.stdout),target.expectedSha));
        }catch{return {status:'error',code:'checkout-changed'};}
      }});
    return {...outcome,...id,launchObserved:launched,physical:held.physical,cleanupPermitted:false};
  }catch{return {state:'hold',...id,launchObserved:launched,cleanupPermitted:false};}
  finally{await prepared?.close();held?.close();outbox?.close();db?.close();}
}
