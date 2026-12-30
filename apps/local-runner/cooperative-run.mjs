import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { runOnce } from './runner.mjs';
import { runnerRequest } from './transport.mjs';
import { expectedAnswer, fields } from './protocol.mjs';
import { holdCooperativeChild, supportedCooperativeRuntime, sameCooperativePhysical } from './cooperative-workspace.mjs';
import { holdWindowsArithmetic } from './cooperative-windows-run.mjs';
import { inspect,localPath } from './workspace-paths.mjs';

const script=fileURLToPath(new URL('./cooperative-arithmetic-child.mjs',import.meta.url));
const same=(a,b)=>a?.workId===b.workId&&a?.attemptId===b.attemptId;
// Dedicated local-only Runner entry. The only executable is the running
// Node installation and the only workload is this fixed arithmetic program.
export async function runCooperativeArithmetic(config,[dbPath,workId,attemptId],prepareOutbox){
  let held, outbox, db, native;
  const id={workId,attemptId};
  let acknowledged=0, launched=false, launchRequested=false;
  try{
    if(!supportedCooperativeRuntime()) throw Error('Unsupported platform or user');
    inspect(localPath(dbPath),'isFile');
    db=new DatabaseSync(dbPath,{readOnly:true,allowExtension:false});
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=1200;');
    held=holdCooperativeChild(db,dbPath,workId,attemptId);
    db.close();db=null;
    if(process.platform==='win32') native=await holdWindowsArithmetic(held);
    outbox=prepareOutbox();
    if(outbox.pending().some(e=>!same(e,id))) throw Error('Different pending result');
    const request=async(action,body)=>{
      if(action==='claim'){
        const answer=await runnerRequest(config,'cooperative-claim',id);
        if(answer!==null&&!same(answer,id)) throw Error('Unexpected assignment');
        return answer;
      }
      if(!same(body,id)) throw Error('Unexpected assignment');
      if(action==='start'){
        held.check();native?.check();
        const answer=await runnerRequest(config,'cooperative-start',{...id,physical:held.physical});
        fields(answer,['startedAt']);
        if(!Number.isSafeInteger(answer.startedAt)||answer.startedAt<=0) throw Error('Invalid start');
        acknowledged=answer.startedAt;
        return answer;
      }
      if(action==='result') return runnerRequest(config,action,body);
      throw Error('Unsupported action');
    };
    const result=await runOnce(request,outbox,async task=>{
      if(!same(task,id)||!acknowledged||launchRequested) return {status:'worker-failed'};
      try{
        held.check();
        const answer=expectedAnswer(task.brief);
        if(native){
          native.check();
          const addends=task.brief.slice(task.brief.lastIndexOf(': ')+2).split(', ').map(Number);
          launchRequested=true;
          const record=await native.launch(acknowledged,addends);
          if(!record||record.answer!==answer||!sameCooperativePhysical(record.physical,held.physical)) return {status:'worker-failed'};
          launched=true;
          return {status:'completed',answer:record.answer};
        }
        launchRequested=true;
        // cwd is a kernel reference through our *retained* directory descriptor.
        // Child receives the same descriptor as fd 3 and must confirm both.
        const p=spawnSync(process.execPath,[script,held.physical.device,held.physical.inode,task.brief],
          {cwd:'/proc/'+process.pid+'/fd/'+held.fd,stdio:['ignore','pipe','ignore',held.fd],env:{},
            encoding:'utf8',timeout:5000,maxBuffer:4096});
        launched=p.pid!==undefined&&p.pid>0;
        if(p.status!==0||p.error) return {status:'worker-failed'};
        const observed=JSON.parse(p.stdout);
        fields(observed,['answer','device','inode']);
        if(observed.answer!==answer||observed.device!==held.physical.device||observed.inode!==held.physical.inode) return {status:'invalid-output'};
        return {status:'completed',answer:observed.answer};
      }catch{return {status:'worker-failed'};}
    },{beforeCodexStart:attempt=>{
      if(attempt!==attemptId) throw Error('Unexpected attempt');
      held.check();native?.check();
    }});
    return {...result,...id,launchObserved:launched,launchRequested,physical:held.physical,cleanupPermitted:false};
  }catch{
    return {state:'hold',...id,launchObserved:launched,launchRequested,cleanupPermitted:false};
  }finally{await native?.close();db?.close();outbox?.close();held?.close();}
}
