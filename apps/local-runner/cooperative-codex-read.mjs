import { DatabaseSync } from 'node:sqlite';
import { holdCooperativeChild } from './cooperative-workspace.mjs';
import { prepareWindowsHeldProof } from './cooperative-git-windows.mjs';
import { prepareOfficialExecutable,queryIncludedQuota,readExactSyntheticRepository,invokeOfficial,CODEX_MODEL } from './official-codex-read.mjs';
import { inspect,localPath } from './workspace-paths.mjs';
import { expectedAnswer,sumBrief,fields,PROFILE } from './protocol.mjs';
import { runOnce } from './runner.mjs';
import { runnerRequest } from './transport.mjs';
const same=(t,id)=>t?.workId===id.workId&&t?.attemptId===id.attemptId;
// Only an explicit single-run command enters here. No watch, schedules,
// hidden provider fallback or grant issued by a local worker.
export async function runCooperativeCodexRead(config,[dbPath,workId,attemptId],prepareOutbox){
 const id={workId,attemptId};let held,holder,db,outbox,ack=0,sent=false,trace,permit;
 try{
  if(process.platform!=='win32')throw Error('Unsupported recipe host');
  inspect(localPath(dbPath),'isFile');
  db=new DatabaseSync(dbPath,{readOnly:true,allowExtension:false});
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=1200;');
  const task=db.prepare('SELECT brief,started_at,result FROM tasks WHERE work_id=? AND attempt_id=?').get(workId,attemptId);
  if(task?.brief!==sumBrief('17, 25'))throw Error('Non-synthetic assignment');
  held=holdCooperativeChild(db,dbPath,workId,attemptId,true);
  db.close();db=null;
  holder=await prepareWindowsHeldProof(held);
  const prompt=readExactSyntheticRepository(held.path,task.brief);
  const official=prepareOfficialExecutable(config.codexRead);
  // The account gate is verified before a local start-intent or any model
  // turn. It reads ordinary usage only; no auth refresh or purchase.
  permit=await queryIncludedQuota(official,held.path);
  outbox=prepareOutbox();
  if(outbox.pending().some(e=>!same(e,id)))throw Error('Different pending result');
  const request=async(action,body)=>{
    if(action==='claim'){
      const a=await runnerRequest(config,'cooperative-claim',id);
      if(a!==null&&(!same(a,id)||a.profile!==PROFILE||a.brief!==task.brief))throw Error('Unexpected assignment');
      return a;
    }
    if(!same(body,id))throw Error('Unexpected assignment');
    if(action==='start'){
      holder.check();held.check();
      if(Date.now()-permit.checkedAt>30000||readExactSyntheticRepository(held.path,task.brief)!==prompt)throw Error('Stale included use or fixture');
      const receipt=await runnerRequest(config,'cooperative-start',{...id,physical:held.physical});
      fields(receipt,['startedAt']);
      if(!Number.isSafeInteger(receipt.startedAt)||receipt.startedAt<=0)throw Error('Missing start acknowledgement');
      ack=receipt.startedAt;return receipt;
    }
    if(action==='result')return runnerRequest(config,action,body);
    throw Error('Unsupported action');
  };
  const outcome=await runOnce(request,outbox,async assignment=>{
    if(!same(assignment,id)||assignment.brief!==task.brief||expectedAnswer(assignment.brief)!==42||!ack||sent)return {status:'worker-failed'};
    try{
      return await holder.withFreshStart(ack,async()=>{
        if(readExactSyntheticRepository(held.path,assignment.brief)!==prompt)throw Error('Different fixture');
        sent=true; // one attempt, even if an invocation or response is uncertain
        const actual=await invokeOfficial(official,held.path,prompt,permit);
        trace=actual.trace;
        if(readExactSyntheticRepository(held.path,assignment.brief)!==prompt)throw Error('Fixture changed');
        return actual.result;
      });
    }catch{return {status:'worker-failed'};}
  },{beforeCodexStart:attempt=>{if(attempt!==attemptId)throw Error('Unexpected attempt');held.check();holder.check();}});
  return {...outcome,...id,oneShotRecipeAttempted:sent,officialCli:trace??null,requestedModel:CODEX_MODEL,
    actualBackendModelVerified:false,cleanupPermitted:false};
 }catch{return {state:'hold',...id,oneShotRecipeAttempted:sent,officialCli:trace??null,actualBackendModelVerified:false,cleanupPermitted:false};}
 finally{await holder?.close();held?.close();outbox?.close();db?.close();}
}
