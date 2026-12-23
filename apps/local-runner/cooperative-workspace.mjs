// Same-user, local-only workspace registration. Does not authorize a task or launch a Runner.
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fail, fields, expectedAnswer, validId } from './protocol.mjs';
import { GIT_PROFILE,gitInput } from './git-contract.mjs';
import { identity, inspect, localPath, version } from './workspace-paths.mjs';

const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const deny = () => { throw new Error('Cooperative workspace unavailable; preserve the existing assignment and check its selection.'); };
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const selectLinux7050='cooperative-select-linux-7050c931';
const names = new Set(['cooperative-select',selectLinux7050, 'cooperative-register', 'cooperative-status','cooperative-git-register','cooperative-git-status']);
// Hashes of the normal binaries at the pinned Wkeep source revision, not user-supplied executables.
const built = Object.freeze({win32:'ef73a9d4fbefdc30a60568fa1ba2642879514940633f6a14f56e7236a13da01b', linux:'efb0754c0792436fa1bef2165a6d737373bf1c7c248f27bd80fcaabfd435d78b'});
const selectTable = 'CREATE TABLE hub_coop_selection (one INTEGER PRIMARY KEY CHECK(one=1), db_identity TEXT NOT NULL, executable TEXT NOT NULL, root TEXT NOT NULL, selection_hash TEXT NOT NULL) STRICT';
// New opt-in schemas carry their exact expected build and are not legacy selections.
const linux7050='e0d20356419d986de9de90caa51786adcf37555b4c73fa4221a5182d9775bc38';
const newLinuxSupported=()=>process.platform==='linux'&&process.arch==='x64'&&process.getuid()!==0;
const linuxSelectTable = `CREATE TABLE hub_coop_selection (one INTEGER PRIMARY KEY CHECK(one=1), db_identity TEXT NOT NULL, executable TEXT NOT NULL, root TEXT NOT NULL, selection_hash TEXT NOT NULL, binary_sha256 TEXT NOT NULL CHECK(binary_sha256='${linux7050}')) STRICT`;
const workTable = 'CREATE TABLE hub_coop_attempt (attempt_id TEXT PRIMARY KEY, work_id TEXT UNIQUE NOT NULL, lookup_id TEXT UNIQUE NOT NULL, request_id TEXT UNIQUE NOT NULL, permitted_at INTEGER) STRICT';
// A committed reservation may outlive the initiating process. Every Hub using this DB,
// including an older Hub, must be blocked from starting the legacy second workspace.
const guard = "CREATE TRIGGER hub_coop_no_legacy_start BEFORE UPDATE OF started_at ON tasks WHEN NEW.started_at IS NOT NULL AND EXISTS(SELECT 1 FROM hub_coop_attempt WHERE attempt_id=OLD.attempt_id AND (permitted_at IS NULL OR permitted_at<>NEW.started_at)) BEGIN SELECT RAISE(ABORT,'Cooperative workspace has no Runner handoff'); END";
const gitBindingTable='CREATE TABLE hub_coop_git_binding (attempt_id TEXT PRIMARY KEY, work_id TEXT UNIQUE NOT NULL, repo_id TEXT NOT NULL, expected_sha TEXT NOT NULL) STRICT';
function gitTable(db,create=false){
  const x=db.prepare("SELECT sql FROM sqlite_schema WHERE name='hub_coop_git_binding'").get();
  if(!x&&create){db.exec(gitBindingTable);return true;}
  if(x&&x.sql!==gitBindingTable)deny();
  return !!x;
}
export function cooperativeGitTarget(db,work,attempt){
  if(!supportedCooperativeRuntime()||/^handoff-[a-f0-9]{56}$/u.test(work))deny();
  const x=db.prepare('SELECT t.runner,t.brief,g.repo_id,g.expected_sha FROM tasks t JOIN git_preflight_inputs g USING(work_id) WHERE t.work_id=? AND t.attempt_id=?').get(work,attempt);
  if(!x||x.brief!==GIT_PROFILE||!db.prepare('SELECT 1 FROM git_preflight_grants WHERE runner=? AND repo_id=?').get(x.runner,x.repo_id)
      ||!db.prepare("SELECT 1 FROM runners WHERE runner=? AND state='active' AND cert_until>?").get(x.runner,Date.now())
      ||db.prepare('SELECT 1 FROM correction_releases WHERE work_id=?').get(work)) deny();
  return gitInput(x.repo_id,x.expected_sha);
}
export function scopedCooperativeGit(db,work,attempt){
  const target=cooperativeGitTarget(db,work,attempt);
  if(!gitTable(db))deny();
  const row=db.prepare('SELECT * FROM hub_coop_git_binding WHERE attempt_id=? AND work_id=?').get(attempt,work);
  if(!row||row.repo_id!==target.repoId||row.expected_sha!==target.expectedSha)deny();
  return target;
}
const layout = [[selectTable,'hub_coop_selection'],[workTable,'hub_coop_attempt'],[guard,'hub_coop_no_legacy_start']];
const common = {hubStartAuthorized:false, executionPermitted:false, deletionPermitted:false, preserve:true};
const exactFile = (path, limit) => {
  const stat = inspect(localPath(path),'isFile');
  if (!stat || stat.size < 1n || stat.size > BigInt(limit)) deny();
  const fd = openSync(path,'r');
  try {
    if(version(fstatSync(fd,{bigint:true})) !== version(stat)) deny();
    const bytes=readFileSync(fd);
    if(bytes.length !== Number(stat.size) || version(fstatSync(fd,{bigint:true})) !== version(stat)) deny();
    return bytes;
  } finally { closeSync(fd); }
};
function call(executable, binaryPin, digest, verb, key, reservation = null, observe = false) {
  if (!['register','status'].includes(verb) || !/^[a-f0-9]{64}$/u.test(digest) ||
      !Object.hasOwn(built,process.platform) || process.arch !== 'x64' || sha(exactFile(executable,16*1024*1024)) !== binaryPin) deny();
  const home = localPath(homedir());
  const env = process.platform === 'win32' ? {USERPROFILE:home,SystemRoot:localPath(process.env.SystemRoot)} : {HOME:home};
  if(reservation!==null && !/^join-[a-f0-9]{32}$/u.test(reservation)) deny();
  const args = ['cooperative',verb,'--work-id',key,'--selection-sha256',digest,
    ...(reservation===null?[]:['--request-id',reservation]),...(observe?['--observe-child']:[]),'--json'];
  const bytes = execFileSync(executable, args,
    {env,stdio:['ignore','pipe','pipe'],maxBuffer:4096,timeout:5000,windowsHide:true,shell:false});
  const r=JSON.parse(bytes.toString('utf8'));
  const props=['schema','state','work_id','preserve','hub_binding','execution_permitted','apply_available'];
  if(observe) props.push('observed_child');
  if(Object.hasOwn(r,'replayed')) props.push('replayed');
  if(Object.hasOwn(r,'durable_stage')) props.push('durable_stage');
  fields(r,props);
  if(r.schema!=='wkeep.cooperative.result.v1' || r.work_id!==key || r.preserve!==true ||
      r.hub_binding!=='unconfigured' || r.execution_permitted!==false || r.apply_available!==false ||
      !['recorded','not-recorded'].includes(r.state) ||
      (r.state==='recorded' ? !['bound-unresolved','reserved-unresolved'].includes(r.durable_stage) : r.durable_stage!==undefined) ||
      (r.replayed!==undefined && (r.replayed!==true || verb!=='register' || r.state!=='recorded')) ||
      (verb==='register' && r.state!=='recorded')) deny();
  if(observe) {
    fields(r.observed_child,physicalFields());
    if(r.state!=='recorded'||r.durable_stage!=='bound-unresolved'|| !validPhysical(r.observed_child)) deny();
  }
  return r;
}
function checkLayout(db) {
  const q = db.prepare('SELECT sql FROM sqlite_schema WHERE name=?');
  if(!layout.slice(1).every(([sql,name])=>q.get(name)?.sql===sql)) deny();
  const schema=q.get('hub_coop_selection')?.sql;
  if(schema===selectTable&&Object.hasOwn(built,process.platform)) return built[process.platform];
  if(schema===linuxSelectTable&&newLinuxSupported()&&
      db.prepare('SELECT binary_sha256 FROM hub_coop_selection WHERE one=1').get()?.binary_sha256===linux7050) return linux7050;
  deny();
}
function tx(db, mutating, fn) {
  db.exec(mutating ? 'BEGIN IMMEDIATE' : 'BEGIN');
  try {const v=fn();db.exec('COMMIT');return v;} catch(e){db.exec('ROLLBACK');throw e;}
}
function hubTables(db) {
  // Reject empty, unrelated, partially migrated and nonstandard task stores.
  for (const [table,cols] of [['tasks',['work_id','runner','brief','attempt_id','claim_receipt','started_at','result','completed_at','reconciliation','expired_at_ms']],
    ['runners',['runner','fingerprint','state']],['runner_schedule_occurrences',['work_id','latest_start_ms']]]) {
    if(db.prepare("SELECT count(*) AS n FROM pragma_table_list WHERE schema='main' AND type='table' AND strict=1 AND name=?").get(table).n!==1) deny();
    const actual=db.prepare('SELECT name FROM pragma_table_info(?)').all(table).map(v=>v.name);
    if(!cols.every(k=>actual.includes(k))) deny();
  }
}
export function cooperativeCli(dbPath, command, args) {
  try {
    if (!names.has(command) || args.length!==2) deny();
    const alternate=command===selectLinux7050, select=command==='cooperative-select'||alternate, git=command.startsWith('cooperative-git-'), register=command.endsWith('-register');
    if(alternate&&!newLinuxSupported()) deny();
    const dbId=identity(inspect(localPath(dbPath),'isFile'));
    if (!select && (!validId(args[0]) || !UUID.test(args[1]) || args[1].length!==36)) deny();
    const db=new DatabaseSync(dbPath,{readOnly:!select&&!register,allowExtension:false});
    try {
      db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=1200;');
      if(select||register) {
        if(!['delete','truncate','persist','wal'].includes(db.prepare('PRAGMA journal_mode').get().journal_mode)) deny();
        db.exec('PRAGMA synchronous=FULL;');
      }
      hubTables(db);
      if (select) {
        const exe=localPath(args[0]), root=localPath(args[1]), path=join(localPath(homedir()),'.wkeep-cooperative-v1','selection.json');
        const bytes=exactFile(path,8192), sel=JSON.parse(bytes.toString('utf8'));
        if(sel.Schema!=='wkeep.cooperative.selection.v1' || sel.Root!==root) deny();
        const digest=sha(bytes);
        const pin=alternate?linux7050:built[process.platform];
        call(exe,pin,digest,'status','hub-coop-selection-probe');
        tx(db,true,()=>{
          db.exec(alternate?linuxSelectTable:selectTable);
          for(const [sql] of layout.slice(1)) db.exec(sql);
          if(alternate) db.prepare('INSERT INTO hub_coop_selection VALUES(1,?,?,?,?,?)').run(dbId,exe,root,digest,pin);
          else db.prepare('INSERT INTO hub_coop_selection VALUES(1,?,?,?,?)').run(dbId,exe,root,digest);
        });
        return {state:'selected',...common};
      }
      const [work,attempt]=args;
      const picked=tx(db,register,()=>{
        const pin=checkLayout(db);
        const s=db.prepare('SELECT db_identity,executable,selection_hash FROM hub_coop_selection WHERE one=1').get();
        if(!s || s.db_identity!==dbId) deny();
        const t=db.prepare('SELECT brief,started_at,claim_receipt,result,completed_at,reconciliation,expired_at_ms FROM tasks WHERE work_id=? AND attempt_id=?').get(work,attempt);
        if(!t) deny();
        const target=git?cooperativeGitTarget(db,work,attempt):null;
        if(!git) expectedAnswer(t.brief);
        if(db.prepare('SELECT 1 FROM runner_schedule_occurrences WHERE work_id=?').get(work)) deny();
        const key='hub-'+sha(JSON.stringify(['hub-coop-attempt.v1',dbId,work,attempt])).slice(0,44);
        const row=db.prepare('SELECT lookup_id,work_id,request_id FROM hub_coop_attempt WHERE attempt_id=?').get(attempt);
        if(git&&row)scopedCooperativeGit(db,work,attempt);
        if(row && (row.lookup_id!==key || row.work_id!==work || !/^join-[a-f0-9]{32}$/u.test(row.request_id))) deny();
        let reservation = row?.request_id;
        if(register) {
          if(t.started_at!==null || t.result!==null || t.completed_at!==null || t.reconciliation!==null || t.expired_at_ms!==null || (!row && t.claim_receipt!==null)) deny();
          if(!row) {
            // Prove the pinned selection can serve this *unrecorded* key before fencing
            // the attempt. A preexisting Wkeep directory/history is not ours to adopt.
            // This bounded read may briefly delay a competing Hub write; nothing is
            // allocated until AFTER an independent durable commit on the Hub side.
            reservation='join-'+randomBytes(16).toString('hex');
            if(call(s.executable,pin,s.selection_hash,'status',key,reservation).state!=='not-recorded') deny();
            db.prepare('INSERT INTO hub_coop_attempt(attempt_id,work_id,lookup_id,request_id) VALUES(?,?,?,?)').run(attempt,work,key,reservation);
            if(git){
              gitTable(db,true);
              db.prepare('INSERT INTO hub_coop_git_binding VALUES(?,?,?,?)').run(attempt,work,target.repoId,target.expectedSha);
            }
          }
        }
        return {s,pin,key,reservation,bound:!!row||register};
      });
      if(!picked.bound) return {state:'not-selected-for-attempt',workId:work,attemptId:attempt,...common};
      const r=call(picked.s.executable,picked.pin,picked.s.selection_hash,register?'register':'status',picked.key,picked.reservation);
      return {state:r.state==='recorded'&&r.durable_stage==='bound-unresolved'?'recorded':'registration-unconfirmed', workId:work,attemptId:attempt,
        wkeepId:picked.key,...(r.durable_stage?{durableStage:r.durable_stage}:{}),...(register?{replayed:r.replayed===true}:{}),...common};
    } finally {db.close();}
  } catch {return {state:'unknown',...common};}
}

const physicalValue=v=>typeof v==='string' && /^[1-9][0-9]{0,19}$/u.test(v) && BigInt(v)<=18446744073709551615n;
export const physicalFields=()=>process.platform==='win32'?['device','inode','volume_serial','file_id']:['device','inode'];
const validPhysical=p=>physicalValue(p?.device)&&physicalValue(p?.inode)&&(process.platform!=='win32'||
   physicalValue(p?.volume_serial)&&typeof p?.file_id==='string'&&/^[a-f0-9]{32}$/u.test(p.file_id)&&!/^0+$/u.test(p.file_id));
export const sameCooperativePhysical=(a,b)=>validPhysical(a)&&validPhysical(b)&&physicalFields().every(k=>a[k]===b[k])&&Object.keys(a).length===physicalFields().length&&Object.keys(b).length===physicalFields().length;
export const supportedCooperativeRuntime=()=>process.arch==='x64' && (process.platform==='win32'||process.platform==='linux'&&process.getuid()!==0);
const gitHelperSha='a2cc97f275a7e436a6fd72ba1595f1dfe58166080c252cc6e89735de2f5533bd';
const helperSha='0361407be2342f811b6df2d84ebf90159818c51a9d838ccae96ff70228d46a70';
const samePhysical=(s,p)=>s?.isDirectory()&&s.uid===BigInt(process.getuid())&& (s.mode&0o7777n)===0o700n && String(s.dev)===p.device && String(s.ino)===p.inode;
export function selectedCooperativeAttempt(db, attempt) {
  const table=db.prepare("SELECT 1 FROM sqlite_schema WHERE name='hub_coop_attempt'").get();
  return !!table && !!db.prepare('SELECT 1 FROM hub_coop_attempt WHERE attempt_id=?').get(attempt);
}
// Use the same selected Hub DB, exact Wkeep request and a retained Linux
// directory fd. Never use an untrusted or merely matching pathname as authority.
export function holdCooperativeChild(db,path,work,attempt,gitMode=false) {
  try {
    if(!supportedCooperativeRuntime()||!validId(work)||!UUID.test(attempt)) deny();
    const pin=checkLayout(db);
    const row=db.prepare('SELECT * FROM hub_coop_selection WHERE one=1').get();
    const m=db.prepare('SELECT * FROM hub_coop_attempt WHERE attempt_id=? AND work_id=?').get(attempt,work);
    if(!row || !m || row.db_identity!==identity(inspect(localPath(path),'isFile')) ||
      !/^hub-[a-f0-9]{44}$/u.test(m.lookup_id)||!/^join-[a-f0-9]{32}$/u.test(m.request_id)) deny();
    const expected='hub-'+sha(JSON.stringify(['hub-coop-attempt.v1',row.db_identity,work,attempt])).slice(0,44);
    if(expected!==m.lookup_id) deny();
    const candidate=localPath(join(row.root,'pool','work-'+m.lookup_id));
    const observed=()=>call(row.executable,pin,row.selection_hash,'status',m.lookup_id,m.request_id,true).observed_child;
    const p=observed();
    if(process.platform==='win32'){
      const helper=localPath(join(dirname(row.executable),gitMode?'wkeep-cooperative-git.exe':'wkeep-cooperative-arithmetic.exe'));
      const check=()=>{
        if(sha(exactFile(helper,16*1024*1024))!==(gitMode?gitHelperSha:helperSha)||!sameCooperativePhysical(observed(),p)) deny();
      };
      check();
      // The Windows helper, rather than the portable JS server, retains
      // the actual no-delete-sharing handle and all ancestors during execution.
      return Object.freeze({physical:Object.freeze({...p}),key:m.lookup_id,path:candidate,check,close:()=>{},
        helper,args:Object.freeze(['hold',row.selection_hash,m.lookup_id,m.request_id])});
    }
    const named=inspect(candidate,'isDirectory');
    if(!samePhysical(named,p)) deny();
    const fd=openSync(candidate,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try{
      const check=()=>{
        const now=observed();
        if(now.device!==p.device||now.inode!==p.inode||!samePhysical(fstatSync(fd,{bigint:true}),p)||
          !samePhysical(inspect(candidate,'isDirectory'),p)) deny();
      };
      check();
      return Object.freeze({fd,physical:Object.freeze({...p}),key:m.lookup_id,path:candidate,check,close:()=>closeSync(fd)});
    }catch(error){closeSync(fd);throw error;}
  } catch {fail(409,'Selected cooperative child is not proved');}
}
