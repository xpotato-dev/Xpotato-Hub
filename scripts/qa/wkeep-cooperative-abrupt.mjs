// Black-box acceptance against isolated REAL local ledgers. Fault injection is
// outside the product, only between calls. No actual runner process is started.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, statSync, readdirSync } from 'node:fs';
import { join,resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { openHub } from '../../apps/local-runner/storage.mjs';
import { sumBrief } from '../../apps/local-runner/protocol.mjs';

const bin=resolve(process.argv[2]), base=resolve(process.argv[3]);
const cli=fileURLToPath(new URL('../../apps/local-runner/hub.mjs', import.meta.url));
const hook=fileURLToPath(new URL('./cooperative-abrupt-child.cjs', import.meta.url));
const snapshot=p=>[createHash('sha256').update(readFileSync(p)).digest('hex'),String(statSync(p,{bigint:true}).ino),String(statSync(p,{bigint:true}).mtimeNs)];
const result=[];
for(const mode of ['before','after','foreign']){
  const here=mkdtempSync(join(base,'crash-'+mode+'-')), home=join(here,'home'), root=join(home,'private-root'), dbPath=join(here,'hub.sqlite');
  mkdirSync(home,{mode:0o700});writeFileSync(join(here,'fixture-only'),'disposable');
  const env={...process.env,HOME:home,USERPROFILE:home,NODE_NO_WARNINGS:'1'};
  const child=(args,extra={})=>spawnSync(process.execPath,args,{env,encoding:'utf8',timeout:25000,windowsHide:true,...extra});
  const ask=(verb,params,code=0)=>{
    const p=child([cli,dbPath,'cooperative-'+verb,...params]);assert.equal(p.status,code,p.stderr+' '+p.stdout);
    const r=JSON.parse(p.stdout);assert.equal(r.executionPermitted,false);assert.equal(r.hubStartAuthorized,false);assert.equal(r.deletionPermitted,false);return r;
  };
  const wkeep=args=>spawnSync(bin,['cooperative',...args,'--json'],{env,encoding:'utf8',timeout:10000,windowsHide:true});
  const init=wkeep(['init','--root',root]);assert.equal(init.status,0,init.stderr);
  const hub=openHub(dbPath);
  const ident={fingerprint:'AB:'.repeat(31)+'AB',validFrom:Date.now()-1000,validTo:Date.now()+360000};
  const work='abrupt-local';
  try{
    const inv=hub.invite('qa');hub.join(ident,inv.token);hub.approve('qa',ident.fingerprint);
    hub.dispatch('qa',work,sumBrief('2, 3'));const attempt=hub.inspect().tasks[0].attemptId;
    assert.equal(ask('select',[bin,root]).state,'selected');
    const ledger=join(root,'control','begin.journal'), fresh=snapshot(ledger), pool=join(root,'pool');
    const shot=child(['--require',hook,cli,dbPath,'cooperative-register',work,attempt],
      {env:{...env,QA_COOP_BIN:bin,QA_COOP_BOUNDARY:mode,QA_COOP_PROOF:here}});
    assert.equal(readFileSync(join(here,'reached'),'utf8'),mode);
    if(mode==='foreign'){assert.equal(shot.status,3);assert.equal(JSON.parse(shot.stdout).state,'unknown');}
    else {if(process.platform==='win32') assert.equal(shot.status,1); else assert.equal(shot.signal,'SIGKILL');assert.notEqual(shot.status,0);assert.equal(shot.stdout,'');}
    const db=new DatabaseSync(dbPath,{readOnly:true}), reservation=db.prepare('SELECT * FROM hub_coop_attempt').all();db.close();
    assert.equal(reservation.length,1);
    const m=reservation[0];assert.equal(m.work_id,work);assert.equal(m.attempt_id,attempt);assert.match(m.request_id,/^join-[a-f0-9]{32}$/u);
    assert.notEqual(m.lookup_id,m.request_id);
    const key=m.lookup_id, childPath=join(pool,'work-'+key);
    if(mode==='before'){
      assert.deepEqual(readdirSync(pool),[]);assert.deepEqual(snapshot(ledger),fresh);
      const absent=ask('status',[work,attempt],3);assert.equal(absent.state,'registration-unconfirmed');
      const issued=ask('register',[work,attempt]);assert.equal(issued.state,'recorded');assert.equal(issued.replayed,false);
    }else{
      assert.equal(readdirSync(pool).length,1);
      const before=snapshot(ledger);
      const observed=ask('status',[work,attempt],mode==='foreign'?3:0);
      assert.equal(observed.state,mode==='foreign'?'unknown':'recorded');
      assert.deepEqual(snapshot(ledger),before);
    }
    const physical=String(statSync(childPath,{bigint:true}).ino), bytes=snapshot(ledger);
    const retry=ask('register',[work,attempt],mode==='foreign'?3:0), q=ask('status',[work,attempt],mode==='foreign'?3:0);
    const entry=JSON.parse(readFileSync(ledger,'utf8').trimEnd().split('\n').at(-1));
    assert.equal(Object.keys(entry.Children).length,1);
    assert.equal(entry.Work[key],mode==='foreign'?key:m.request_id);
    assert.equal(q.state,mode==='foreign'?'unknown':'recorded');
    assert.equal(retry.state,q.state);
    if(mode!=='foreign'){assert.equal(retry.replayed,true);assert.equal(q.wkeepId,key);}
    assert.deepEqual(snapshot(ledger),bytes);assert.deepEqual(readdirSync(pool),['work-'+key]);
    assert.equal(String(statSync(childPath,{bigint:true}).ino),physical);
    const d=new DatabaseSync(dbPath,{readOnly:true});
    assert.equal(d.prepare('SELECT request_id FROM hub_coop_attempt').get().request_id,m.request_id);
    assert.equal(d.prepare('SELECT started_at FROM tasks WHERE attempt_id=?').get(attempt).started_at,null);d.close();
    result.push({boundary:mode,observed:q.state,physicalChildren:1,sourceMatches:mode!=='foreign',launch:false});
  }finally{hub.close();}
}
console.log(JSON.stringify({result:'pass',boundaries:result,method:'QA process termination outside the product, real SQLite and Go CLI'}));
