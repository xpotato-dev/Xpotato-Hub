// Acceptance only. Run with the normal fixed Go binary and a disposable local parent.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtempSync,mkdirSync,readFileSync,statSync,readdirSync,writeFileSync } from 'node:fs';
import { join,resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openHub } from '../../apps/local-runner/storage.mjs';
import { sumBrief } from '../../apps/local-runner/protocol.mjs';
import { DatabaseSync } from 'node:sqlite';
const bin=resolve(process.argv[2]), parent=resolve(process.argv[3]), here=mkdtempSync(join(parent,'registration-'));
const home=join(here,'home'), root=join(home,'workspace'), dbPath=join(here,'hub.sqlite');
mkdirSync(home,{mode:0o700});
const env={...process.env,HOME:home,USERPROFILE:home,NODE_NO_WARNINGS:'1'};
const hubCli=fileURLToPath(new URL('../../apps/local-runner/hub.mjs',import.meta.url));
function cli(program,args, code=0) {
  const p=spawnSync(program,args,{env,encoding:'utf8',timeout:25000,windowsHide:true});
  assert.equal(p.status,code,JSON.stringify([args,p.status,p.stdout,p.stderr]));
  return JSON.parse(p.stdout);
}
const K=(state,r)=>{assert.equal(r.state,state,JSON.stringify(r));assert.equal(r.executionPermitted,false);assert.equal(r.deletionPermitted,false);assert.equal(r.hubStartAuthorized,false);return r;};
const cmd=(v,ar,code)=>cli(process.execPath,[hubCli,dbPath,'cooperative-'+v,...ar],code);
const snap=p=>[createHash('sha256').update(readFileSync(p)).digest('hex'),String(statSync(p,{bigint:true}).ino),String(statSync(p,{bigint:true}).mtimeNs)];
const hub=openHub(dbPath);
const ident={fingerprint:'AB:'.repeat(31)+'AB',validFrom:Date.now()-5000,validTo:Date.now()+3600000};
const work='first-preview';const inv=hub.invite('local-preview');
hub.join(ident,inv.token);hub.approve('local-preview',ident.fingerprint);
hub.dispatch('local-preview',work,sumBrief('3, 4'));
const attempt=hub.inspect().tasks[0].attemptId;
assert.match(attempt,/^[a-f0-9-]{36}$/u);
const ident2={...ident,fingerprint:'CD:'.repeat(31)+'CD'};
const inv2=hub.invite('other-preview');hub.join(ident2,inv2.token);hub.approve('other-preview',ident2.fingerprint);
hub.dispatch('other-preview','other-work',sumBrief('2, 2'));
const other=hub.inspect().tasks.find(t=>t.workId==='other-work').attemptId;
const children=()=>readdirSync(join(root,'pool')).sort();
const f=join(root,'control','begin.journal'),selection=join(home,'.wkeep-cooperative-v1','selection.json');
try {
  K('unknown',cmd('status',[work,attempt],3));
  assert.equal(cli(bin,['cooperative','init','--root',root,'--json']).state,'initialized');
  K('unknown',cmd('select',[bin,here],3));
  K('selected',cmd('select',[bin,root]));
  K('unknown',cmd('select',[bin,root],3)); // no implicit rebind
  const initially=snap(f);
  const validSelection=readFileSync(selection);
  writeFileSync(selection,Buffer.concat([validSelection,Buffer.from('\n')]));
  K('unknown',cmd('register',[work,attempt],3));
  writeFileSync(selection,validSelection);
  const untouched=new DatabaseSync(dbPath,{readOnly:true});
  assert.equal(untouched.prepare('SELECT count(*) AS n FROM hub_coop_attempt').get().n,0);untouched.close();
  K('not-selected-for-attempt',cmd('status',[work,attempt]));
  K('unknown',cmd('register',[work,randomUUID()],3));
  K('unknown',cmd('register',[work,other],3)); // another real task
  assert.deepEqual(children(),[]);assert.deepEqual(snap(f),initially);
  const r=K('recorded',cmd('register',[work,attempt]));assert.equal(r.replayed,false);assert.equal(r.durableStage,'bound-unresolved');
  const child=join(root,'pool','work-'+r.wkeepId), physical=String(statSync(child,{bigint:true}).ino), bound=snap(f);
  assert.deepEqual(children(),['work-'+r.wkeepId]);
  const q=K('recorded',cmd('status',[work,attempt]));
  const replay=K('recorded',cmd('register',[work,attempt]));
  assert.equal(replay.replayed,true);assert.equal(replay.wkeepId,r.wkeepId);assert.equal(q.wkeepId,r.wkeepId);
  assert.deepEqual(snap(f),bound);assert.equal(String(statSync(child,{bigint:true}).ino),physical);
  assert.equal(hub.claim(ident),null); // legacy Runner must not claim the selected task
  assert.throws(()=>hub.start(ident,work,attempt),/Start already recorded or not claimed/u);
  const c=hub.claim(ident2);assert.equal(c.attemptId,other);
  assert.equal(typeof hub.start(ident2,'other-work',other).startedAt,'number'); // isolated control. No process started.
  K('unknown',cmd('register',['other-work',other],3));
  const sel=readFileSync(selection);writeFileSync(selection,Buffer.concat([sel,Buffer.from('\n')]));
  K('unknown',cmd('register',[work,attempt],3));assert.deepEqual(snap(f),bound);writeFileSync(selection,sel);
  const d=new DatabaseSync(dbPath,{readOnly:true});
  assert.equal(d.prepare('SELECT count(*) AS n FROM hub_coop_attempt').get().n,1);
  assert.equal(d.prepare('SELECT started_at AS s FROM tasks WHERE attempt_id=?').get(attempt).s,null);d.close();
  assert.equal(children().length,1);
  console.log(JSON.stringify({result:'pass',actualHubDispatchedAttempt:true,registration:'real Go CLI',separateQueries:true,
    oneChildAndOneMapping:true,atomicLegacyStartBlocked:true,otherAttemptAuthorizationUnaffected:true,
    selectedTaskStart:false,taskProcessLaunched:false,deletion:false}));
} finally {hub.close();}
