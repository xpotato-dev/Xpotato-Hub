import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { request } from 'node:https';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execute, loadData, localProjectId, writeData } from '../storage/store.mjs';
import { launchHeadlessMcp } from './stdio-readonly.mjs';
import { protocolVersion } from './server.mjs';
import { openHub } from '../../local-runner/storage.mjs';
import { createFixedGitRunnerServer, createRunnerServer, runnerRequest } from '../../local-runner/transport.mjs';
import { GIT_PROFILE } from '../../local-runner/git-contract.mjs';

const git = process.env.HUB_GIT_TEST_EXE, openssl = process.env.HUB_PILOT_OPENSSL;
const runnerCli = fileURLToPath(new URL('../../local-runner/cli.mjs', import.meta.url));
const hubCli = fileURLToPath(new URL('../../local-runner/hub.mjs', import.meta.url));
const osEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => /^(?:SystemRoot|WINDIR|TEMP|TMP|TMPDIR|COMSPEC|PATH)$/i.test(k)));

test('enrolled CLI checks a real checkout over loopback TLS and reports back to its original Hub task',
  { skip: !(git && openssl && isAbsolute(git) && isAbsolute(openssl)) && 'requires explicit absolute native Git and OpenSSL test paths', timeout: 45000 },
  async t => {
    const base = await realpath(await mkdtemp(join(tmpdir(), 'hub-registered-cli-')));
    const stateDir=join(base,'state'), workspaceRoot=join(base,'jobs'), codexHome=join(base,'codex'), checkout=join(base,'checkout');
    const dbPath=join(base,'runner.sqlite'), ledger=join(base,'ledger.json'), cfg=join(base,'runner.json');
    const runEnv={ ...osEnv, HOME:base, USERPROFILE:base, GIT_CONFIG_NOSYSTEM:'1', GIT_CONFIG_GLOBAL:'/dev/null',
      GIT_OPTIONAL_LOCKS:'0', GIT_TERMINAL_PROMPT:'0', GIT_ALLOW_PROTOCOL:'' };
    if (process.platform==='win32') runEnv.GIT_CONFIG_GLOBAL='NUL';
    let enroll, work, mcp, q;
    const stop=async s=>{if(s?.listening) await new Promise(r=>s.close(r));};
    t.after(async()=>{await stop(enroll);await stop(work);await mcp?.close();q?.close();await rm(base,{recursive:true,force:true});});
    await Promise.all([stateDir,workspaceRoot,codexHome,checkout].map(x=>mkdir(x)));
    const g=(...args)=>execFileSync(git,['-C',checkout,...args],{encoding:'utf8',env:runEnv,windowsHide:true,timeout:5000}).trim();
    g('init','-q','--template=');await writeFile(join(checkout,'sample.txt'),'local only\n');
    g('config','core.autocrlf','false');g('add','--','sample.txt');
    g('-c','user.name=Acceptance Test','-c','user.email=acceptance@example.invalid','-c','commit.gpgsign=false','commit','-q','-m','fixed input');
    const sha=g('rev-parse','HEAD');assert.equal(g('status','--porcelain=v1'),'');
    const pair=async(name,role)=>{
      const keyPath=join(base,name+'.key.pem'), certPath=join(base,name+'.crt.pem');
      execFileSync(openssl,['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-days','1',
        '-subj','/CN='+name,'-addext','subjectAltName=IP:127.0.0.1','-addext','extendedKeyUsage='+role,'-keyout',keyPath,'-out',certPath],
        {stdio:'ignore',env:runEnv,windowsHide:true,timeout:5000});
      const cert=await readFile(certPath),key=await readFile(keyPath);
      return {cert,key,certPath,keyPath,fingerprint:new X509Certificate(cert).fingerprint256};
    };
    const [tls,op,runner]=await Promise.all([pair('test-hub','serverAuth'),pair('test-orchestrator','clientAuth'),pair('test-runner','clientAuth')]);
    const cli=(args,input)=>new Promise((resolve,reject)=>{
      const p=execFile(process.execPath,args,{env:runEnv,encoding:'utf8',cwd:base,timeout:12000,windowsHide:true,maxBuffer:300000},(error,out,err)=>{
        if(error){reject(new Error('CLI '+basename(args[0])+' '+(args[2]??'')+' failed: '+String(err).split('\n').filter(s=>!s.includes('ExperimentalWarning')&&!s.includes('--trace-warnings')).slice(0,3).join(' ')));return;}
        resolve(out.trim());
      });
      p.stdin.end(input??'');
    });
    await cli([hubCli,dbPath,'init']);
    q=openHub(dbPath);
    const listen=async s=>{const ready=once(s,'listening');s.listen(0,'127.0.0.1');await ready;return s.address().port;};
    enroll=createRunnerServer(q,tls);const ep=await listen(enroll);
    // This file is deliberately not executable. A generic model command must never be launched by this read-only profile.
    const executable=join(base,'forbidden-generic.exe');await writeFile(executable,'not an executable');
    const configure=port=>writeFile(cfg,JSON.stringify({url:'https://127.0.0.1:'+port,executable,caFile:tls.certPath,
      certFile:runner.certPath,keyFile:runner.keyPath,stateDir,workspaceRoot,codexHome,
      gitPreflight:{executable:git,checkouts:{'repo-1':checkout}}}));
    await configure(ep);assert.equal(await cli([runnerCli,cfg,'fingerprint']),runner.fingerprint);
    const invite=JSON.parse(await cli([hubCli,dbPath,'invite','runner-1']));
    assert.equal(JSON.parse(await cli([runnerCli,cfg,'join'],invite.token+'\n')).state,'pending');
    const pending=JSON.parse(await cli([runnerCli,cfg,'status']));assert.equal(pending.state,'pending');
    assert.equal(pending.fingerprint,runner.fingerprint);
    await assert.rejects(cli([hubCli,dbPath,'approve','runner-1',op.fingerprint]));
    assert.equal(JSON.parse(await cli([runnerCli,cfg,'status'])).state,'pending');
    await cli([hubCli,dbPath,'approve','runner-1',runner.fingerprint]);
    assert.equal(JSON.parse(await cli([runnerCli,cfg,'status'])).state,'active');await stop(enroll);
    const taskId='interop-task',project='Synthetic Project',projectId=localProjectId(project), at=new Date().toISOString();
    await writeData(ledger,{schemaVersion:1,revision:1,seededAt:at,updatedAt:at,sourceNote:'synthetic',sourceThread:null,history:[],
      tasks:[{id:taskId,project,title:'Confirm the fixed checkout',status:'未確認',owner:'fixture',nextAction:'Check SHA',deadline:null,
        updatedAt:at,verifiedAt:null,sourceUrl:null,progressThread:null,progressRef:null,notes:'',completionNote:''}]});
    const scope={ action:GIT_PROFILE,taskId,projectId,orchestratorId:'agent-1',ticketId:'ticket-1',approvalRef:'approval-1',
      sourceRef:'owner-ref-1',runnerId:'runner-1',repoId:'repo-1',expectedSha:sha,orchestratorFingerprint:op.fingerprint,runnerCertificate:runner.cert.toString() };
    const policy={environment:'LLM-01',scope:'git-read-only',approvalRef:scope.approvalRef,executionApproved:true,authorizedKinds:['agent'],nextAction:'Read SHA'};
    await execute(ledger,{operation:'register',revision:1,reason:'fixture',commandId:'register-fixture',taskId,...policy});
    const actor={id:scope.orchestratorId,role:'orchestrator',kind:'agent',taskIds:[taskId],allowedEnvironments:['LLM-01']};
    const claim=await execute(ledger,{operation:'claim',revision:2,reason:'fixture',commandId:'claim-fixture',taskId,leaseMs:60000},actor);
    const sel={taskId,ticketId:scope.ticketId},now=Date.now();
    const ticket={expiresAtMs:now+60000,binding:{...sel,projectId,actorId:actor.id,planVersion:1,intentRef:'intent-1',approvalRef:scope.approvalRef,
      environment:policy.environment,scope:policy.scope,runId:claim.receipt.runId,fence:claim.receipt.fence,
      runnerId:scope.runnerId,fingerprint:runner.fingerprint,repoId:scope.repoId,expectedSha:sha,profile:GIT_PROFILE}};
    const grant={sourceRef:scope.sourceRef,planVersion:1,intentRef:'intent-1',notBeforeMs:now-100,ticket};
    // Only the isolated test supplies the exact standing grant. Never interpret this as a deployment authority.
    mcp=await launchHeadlessMcp([],{dataPath:ledger,fixedTls:{tls:{key:tls.key,cert:tls.cert,ca:op.cert},queue:q,scope,readOwnerApproval:()=>grant}});
    const {port}=await mcp.listen();let id=0;
    const call=(name,args)=>new Promise((resolve,reject)=>{
      const req=request({host:'127.0.0.1',port,path:'/mcp',method:'POST',agent:false,ca:tls.cert,cert:op.cert,key:op.key,headers:{
        'content-type':'application/json','mcp-protocol-version':protocolVersion,'mcp-method':'tools/call','mcp-name':name}},async res=>{
        const chunks=[];for await(const c of res)chunks.push(c);try{assert.equal(res.statusCode,200);const msg=JSON.parse(Buffer.concat(chunks));
          assert.ok(!msg.error,JSON.stringify(msg.error));resolve(msg.result.structuredContent);}catch(e){reject(e);}
      });req.once('error',reject);req.end(JSON.stringify({jsonrpc:'2.0',id:++id,method:'tools/call',params:{name,arguments:args,
        _meta:{'io.modelcontextprotocol/protocolVersion':protocolVersion,'io.modelcontextprotocol/clientCapabilities':{}}}}));
    });
    const before=await call('hub_registered_dispatch_status',{taskId});
    await assert.rejects(call('hub_dispatch_registered_git',sel), /"code":1003/u);
    assert.equal(q.inspect().tasks.length,0);
    await cli([hubCli,dbPath,'approve-git','runner-1',runner.fingerprint,'repo-1']);
    const dispatched=await call('hub_dispatch_registered_git',sel);assert.equal(dispatched.state,'accepted');
    const row=q.readRegisteredGit(dispatched.workId);assert.equal(row.expectedSha,sha);
    work=createFixedGitRunnerServer(mcp.controller,tls,mcp.controller.withRunningObservation);
    const wp=await listen(work);await configure(wp);
    await assert.rejects(runnerRequest({url:'https://127.0.0.1:'+wp,ca:tls.cert,cert:op.cert,key:op.key},'claim',{gitProfile:GIT_PROFILE}),{status:403});
    const outcome=JSON.parse(await cli([runnerCli,cfg,'run']));
    assert.equal(outcome.workId,dispatched.workId); assert.deepEqual(outcome.result,{status:'matched',headSha:sha,dirty:false});
    assert.equal(outcome.resultReceiptCount,1);assert.equal(outcome.resultReceipts[0].workId,dispatched.workId);
    const status=await call('hub_registered_dispatch_status',{taskId});assert.notDeepEqual(before,status);
    assert.equal(status.taskId,taskId);assert.equal(status.state,'result-recorded');assert.equal(status.kind,'fixed-git-preflight');
    const saved=await loadData(ledger), run=saved.workflow.items[0].runs[0];assert.equal(run.id??run.runId,claim.receipt.runId);
    assert.ok(run.result);const tasks=q.inspect().tasks;assert.equal(tasks.length,1);assert.equal(tasks[0].workId,dispatched.workId);
    assert.deepEqual(tasks[0].result,outcome.result);assert.equal(tasks[0].attemptId,outcome.resultReceipts[0].attemptId);
    assert.equal(g('status','--porcelain=v1'),'');
    const repeated=await call('hub_dispatch_registered_git',sel);assert.equal(repeated.workId,dispatched.workId);assert.equal(q.inspect().tasks.length,1);
    assert.deepEqual(q.inspect().tasks[0],tasks[0]);
    t.diagnostic(JSON.stringify({taskId,expectedSha:sha,workId:dispatched.workId,runId:claim.receipt.runId,
      rejections:{wrongFingerprint:'still-pending',missingGitGrant:'refused-no-task',wrongPeer:'403'},replayedDispatch:'same-row-unchanged',
      observation:status,result:outcome.result,receiptCount:outcome.resultReceiptCount,taskRows:q.inspect().tasks.length}));
  });

