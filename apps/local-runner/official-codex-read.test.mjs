import assert from 'node:assert/strict';
import test from 'node:test';
import {cpSync,mkdtempSync,readFileSync,writeFileSync,unlinkSync,linkSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {fixedCodexArguments,quotaAllowed,inspectSyntheticResponse,fixedSyntheticPrompt,readExactSyntheticRepository,prepareOfficialExecutable,CODEX_MODEL} from './official-codex-read.mjs';
import {sumBrief} from './protocol.mjs';
const account={account:{type:'chatgpt'}},ordinary={ordinaryUsageAllowed:true,rateLimits:{
 limitId:'codex',primary:{usedPercent:12},credits:{hasCredits:false,unlimited:false,balance:'0'},spendControlReached:false,rateLimitReachedType:null}};
const listed={data:[{model:CODEX_MODEL,hidden:false,supportedReasoningEfforts:[{reasoningEffort:'low'}]}]};
test('Only currently included, zero-extra-credit ordinary use and a listed fixed model permits this recipe',()=>{
 assert.equal(quotaAllowed(account,ordinary,listed),true);
 for(const update of [r=>r.ordinaryUsageAllowed=null,r=>r.ordinaryUsageAllowed=false,r=>r.rateLimits=undefined,
  r=>r.rateLimits.credits.hasCredits=true,r=>r.rateLimits.credits.balance='1',r=>r.rateLimits.credits.balance=null,
  r=>r.rateLimits.credits.unlimited=true,r=>r.rateLimits.spendControlReached=null,r=>r.rateLimits.spendControlReached=true,
  r=>r.rateLimits.primary.usedPercent=90,r=>r.rateLimits.primary=undefined,r=>r.rateLimits.rateLimitReachedType='rate_limit_reached']){
  const r=structuredClone(ordinary);update(r);assert.equal(quotaAllowed(account,r,listed),false);
 }
 assert.equal(quotaAllowed({account:{type:'apiKey'}},ordinary,listed),false);
 assert.equal(quotaAllowed(account,ordinary,{data:[]}),false);
 assert.equal(quotaAllowed(account,ordinary,{data:[{...listed.data[0],hidden:true}]}),false);
 assert.equal(quotaAllowed(account,ordinary,{data:[{...listed.data[0],supportedReasoningEfforts:[]}]}),false);
});
test('Invocation is explicitly read-only, ephemeral and no arbitrary tools or rule bypass',()=>{
 const a=fixedCodexArguments();assert.ok(a.includes('read-only')&&a.includes('--ephemeral'));
 assert.ok(a.includes(CODEX_MODEL)&&a.includes('never'));
 for(const banned of ['--ignore-rules','--trust','--dangerously-bypass-approvals-and-sandbox','workspace-write','danger-full-access']) assert.ok(!a.includes(banned));
 for(const feature of ['apps','plugins','hooks','memories','shell_tool','multi_agent','multi_agent_v2'])assert.ok(a.some((x,i)=>x==='--disable'&&a[i+1]===feature));
 assert.ok(a.includes('web_search="disabled"')&&a.includes('mcp_servers={}'));
});
test('Fixed recipe accepts only the exact known synthetic fixture bytes and canonical task',()=>{
 const prompt=fixedSyntheticPrompt(sumBrief('17, 25'),'17, 25\n');
 assert.equal(createHash('sha256').update(prompt).digest('hex'),'6d9ec48597c01f5881235771d57d4a75617b275eb5ee94f13c233859789c18bc');
 assert.throws(()=>fixedSyntheticPrompt(sumBrief('17, 26'),'17, 25\n'));
 assert.throws(()=>fixedSyntheticPrompt(sumBrief('17, 25'),'some other data'));
 assert.throws(()=>prepareOfficialExecutable({recipe:'anything-else',executable:'fake'}));
 if(process.env.QA_SYNTHETIC_ROOT)assert.equal(readExactSyntheticRepository(process.env.QA_SYNTHETIC_ROOT,sumBrief('17, 25')),prompt);
});
const item={type:'item.completed',item:{type:'agent_message',text:'42'}};
const end={type:'turn.completed',usage:{input_tokens:4,cached_input_tokens:0,output_tokens:1}};
const stream=(...events)=>events.map(e=>JSON.stringify(e)).join('\n');
test('Synthetic event contract checks completion/tool absence, not unobservable backend identity',()=>{
 const a=inspectSyntheticResponse(0,stream(item,end));
 assert.deepEqual(a.result,{status:'completed',answer:42});assert.equal(a.trace.actualBackendModelVerified,false);
 assert.deepEqual(a.trace.observedModelFields,[]);
 assert.equal(inspectSyntheticResponse(1,stream(item,end)).result.status,'worker-failed');
 assert.equal(inspectSyntheticResponse(0,stream(item)).result.status,'worker-failed');
 assert.equal(inspectSyntheticResponse(0,stream({type:'item.completed',item:{type:'command_execution'}},item,end)).result.status,'worker-failed');
 assert.equal(inspectSyntheticResponse(0,stream(item,{...end,model:'gpt-5.6-luna'})).result.status,'worker-failed');
 assert.equal(inspectSyntheticResponse(0,stream({type:'item.completed',item:{type:'agent_message',text:'43'}},end)).result.status,'invalid-output');
});
test('Explicit contrary or malformed model observations are not unknown; completion and usage are strict',()=>{
 const accepted=inspectSyntheticResponse(0,stream(item,{...end,model:CODEX_MODEL}));
 assert.equal(accepted.result.status,'completed');assert.equal(accepted.trace.modelObservation,'reported-requested');
 assert.equal(accepted.trace.actualBackendModelVerified,false);
 assert.equal(inspectSyntheticResponse(0,stream(item,end)).trace.modelObservation,'unknown');
 for(const value of ['unrecognized-model',CODEX_MODEL+'-preview','',null,1,{},[],false]){
  for(const e of [{...end,model:value},{...end,turn:{model:value}},{...item,item:{...item.item,model:value}}]){
   const events=e.type==='turn.completed'?[item,e]:[e,end];
   const r=inspectSyntheticResponse(0,stream(...events));
   assert.equal(r.result.status,'worker-failed');assert.equal(r.trace.modelObservation,'conflict-or-invalid');
  }
 }
 const both=inspectSyntheticResponse(0,stream({...item,model:CODEX_MODEL},{...end,model:'not-the-request'}));
 assert.equal(both.result.status,'worker-failed');assert.equal(both.trace.modelObservation,'conflict-or-invalid');
 for(const usage of [null,undefined,{},[],{...end.usage,input_tokens:'4'},{...end.usage,input_tokens:-1},
   {...end.usage,cached_input_tokens:5},{...end.usage,output_tokens:1.5},{...end.usage,output_tokens:2**53}])
  assert.equal(inspectSyntheticResponse(0,stream(item,{...end,usage})).result.status,'worker-failed');
 assert.equal(inspectSyntheticResponse(0,stream(item,end,end)).result.status,'worker-failed');
 assert.equal(inspectSyntheticResponse(0,stream(item,end,{type:'turn.completed'})).result.status,'worker-failed');
 assert.equal(inspectSyntheticResponse(0,stream(null,item,end)).result.status,'invalid-output');
});
test('Fixed synthetic metadata tree rejects extra or modified entries, logs, index and hardlinks',
 {skip:!process.env.QA_SYNTHETIC_ROOT},()=>{
 const src=process.env.QA_SYNTHETIC_ROOT,brief=sumBrief('17, 25');
 const prompt=readExactSyntheticRepository(src,brief);
 // All destructive operations affect a newly allocated disposable copy.
 const temp=mkdtempSync(join(tmpdir(),'synthetic-metadata-qa-'));
 try{
  const root=join(temp,'new');cpSync(src,root,{recursive:true});
  const g=join(root,'.git'),check=()=>readExactSyntheticRepository(root,brief);
  assert.equal(check(),prompt);
  for(const name of ['extra-synthetic-note.txt','.git/extra-synthetic-note.txt','.git/hooks/pre-commit',
    '.git/refs/heads/another','.git/logs/refs/heads/another','.git/objects/info/alternates']){
   const f=join(root,name);writeFileSync(f,'synthetic extra');
   try{assert.throws(check,name);}finally{unlinkSync(f);}
  }
  for(const name of ['description','COMMIT_EDITMSG','info/exclude','hooks/pre-commit.sample','logs/HEAD','config']){
   const f=join(g,name),initial=readFileSync(f);writeFileSync(f,Buffer.concat([initial,Buffer.from('extra')]));
   try{assert.throws(check,name);}finally{writeFileSync(f,initial);}
  }
  const index=join(g,'index'),original=readFileSync(index),changed=Buffer.from(original);
  changed[75]=0x78;
  createHash('sha1').update(changed.subarray(0,125)).digest().copy(changed,125);
  writeFileSync(index,changed);try{assert.throws(check,'changed index entry with valid checksum');}finally{writeFileSync(index,original);}
  const h=join(temp,'outside-link');linkSync(join(g,'description'),h);
  try{assert.throws(check,'metadata linked outside root');}finally{unlinkSync(h);}
  assert.equal(check(),prompt);
 }finally{rmSync(temp,{recursive:true,force:true});}
});
