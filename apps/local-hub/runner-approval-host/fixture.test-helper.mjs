import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync,rmSync } from 'node:fs';
import { join } from 'node:path';
import {tmpdir} from 'node:os';
import { openHub } from '../../local-runner/storage.mjs';
import { composeRunnerApproval,provisionApprovalSchema } from './approval.mjs';
export const fp=Array(32).fill('AA').join(':');
export const other=Array(32).fill('BB').join(':');
export const hash='1'.repeat(64);
export function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'isolated-hub-approval-'));const path=join(dir,'pilot.sqlite');
 let at=1000,held=true,actor='owner-a',session='browser-a',allowed=true,install='qa-install',end=10000,gen='reg-gen-1',releaseCount=0,build=hash,target=fp,approvedId='proof-a',onCheck=()=>true;
 const stop=new globalThis.AbortController(),hub=openHub(path,()=>at),db=new DatabaseSync(path),intruder=new DatabaseSync(path);intruder.exec('PRAGMA busy_timeout=1');db.exec('PRAGMA busy_timeout=5');
 t.after(()=>{stop.abort();intruder.close();db.close();hub.close();rmSync(dir,{recursive:true,force:true});});
 provisionApprovalSchema(db);const invite=hub.invite('runner-a'),cert={fingerprint:fp,validFrom:1,validTo:30000};
 assert.equal(hub.join(cert,invite.token).state,'pending');
 let observed;
 const conf={db,issuer:'owner-realm-a',origin:'https://pair.example.test:48443',epoch:'restore-gen-1',installation:'qa-install',clock:()=>at,signal:stop.signal,
  ledgerHeld:(d,site,epoch)=>d===db&&held&&site===install&&epoch==='restore-gen-1',
  readBrowser:req=>req?.genuine===true&&actor?{issuer:'owner-realm-a',ownerId:actor,sessionGeneration:session,expiresAt:end}:null,
  selectInstall:()=>({runner:'runner-a',registrationGeneration:gen,fingerprint:target,packageSha256:build,expiresAt:end}),
  holdApproval:(_req,_browser,s)=>{observed=s;return allowed?{authorizedSubject:s,approvalId:approvedId,expiresAt:end,current:()=>onCheck(),release:()=>releaseCount++}:null;}
 };
 const api=composeRunnerApproval(conf);const req={genuine:true};
 const ledger=()=>db.prepare('SELECT state FROM runners WHERE runner=?').get('runner-a').state;
 const nrows=()=>db.prepare('SELECT COUNT(*) n FROM protected_runner_activation_v1').get().n;
 return {api,conf,hub,db,cert,intruder,req,scope:()=>observed,ledger,nrows,releaseCount:()=>releaseCount,set:v=>{
  if('now'in v)at=v.now;if('current'in v)onCheck=v.current;if('actor'in v)actor=v.actor;if('session'in v)session=v.session;
  if('allow'in v)allowed=v.allow;if('target'in v)target=v.target;if('build'in v)build=v.build;if('gen'in v)gen=v.gen;
  if('end'in v)end=v.end;if('held'in v)held=v.held;if('abort'in v)stop.abort();if('approvalId'in v)approvedId=v.approvalId;
 }};
}
