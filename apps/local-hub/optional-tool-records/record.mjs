import { performance } from 'node:perf_hooks';
import { constants } from 'node:fs';
import { open, lstat, realpath } from 'node:fs/promises';
import { dirname, basename, isAbsolute, resolve } from 'node:path';

const ceiling=8192;
const maxParents=32;
const maxMs=3000;

// Starts no subprocess or service. A pending kernel request cannot reliably
// be cancelled by Node on every OS; stop further reads once control returns.
export async function withBudget(work,onLimit,ms=maxMs){
  const end=performance.now()+ms;let stopped=false,timer;
  const check=()=>{if(stopped||performance.now()>=end)throw error('time-limit');};
  try {
    return await Promise.race([
      Promise.resolve().then(()=>work(check)).then(value=>{check();return value;})
        .catch(e=>{if(e.file==='time-limit')return onLimit();throw e;}),
      new Promise(done=>{timer=setTimeout(()=>{stopped=true;done(onLimit());},ms);}),
    ]);
  } finally {stopped=true;clearTimeout(timer);}
}
const fileTTL=300000;
const result=(product,file)=>({schema:'hub.optional-tool-file.v1',product,state:'unknown',source:'unverified',file});
const error=file=>Object.assign(new Error('Record unavailable'),{file});
const isProduct=n=>n==='pscope'||n==='nbeat';
const keys=(o,ks)=>o!==null && typeof o==='object' && !Array.isArray(o) &&
  Object.keys(o).length===ks.length && ks.every(k=>Object.hasOwn(o,k));
const seconds=n=>Number.isSafeInteger(n)&&n>=0;

// A recognized document is NEVER a producer identity or a capacity/permit verdict.
export function classify(product,bytes,ms) {
  let raw,txt;
  try {
    txt=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    raw=JSON.parse(txt);
  } catch {return 'invalid-format';}
  if (!isProduct(product)||!Number.isSafeInteger(ms)||ms<0) return 'invalid-format';
  if(product==='pscope'){
    if(!keys(raw,['schema','state','effect_available','issuance_available']) || raw.schema!=='permit.status.v1' ||
       raw.state!=='not-configured' || raw.effect_available!==false || raw.issuance_available!==false) return 'invalid-format';
  } else {
    const o=raw?.observation;
    if(!keys(raw,['status','observation']) || !['fresh','stale','unknown'].includes(raw.status) ||
       !keys(o,['schema','scope','scope_ref','observed_at','expires_at','available_bytes']) ||
       o.schema!=='endpoint-observation.capacity.v1' || o.scope!=='selected-local' ||
       typeof o.scope_ref!=='string' || !/^[a-f0-9]{32}$/u.test(o.scope_ref) ||
       !seconds(o.observed_at)||!seconds(o.expires_at)||o.expires_at<=o.observed_at||o.expires_at-o.observed_at>3600 ||
       (o.available_bytes!==null && !seconds(o.available_bytes))) return 'invalid-format';
  }
  // Pinned producers use only ASCII field names, fixed string enums, hex,
  // booleans, null and decimal integers. Reject duplicate keys/ambiguous wire
  // representations, but accept presentation whitespace and a UTF-8 BOM.
  if (txt.replace(/[ \t\r\n]/gu,'')!==JSON.stringify(raw)) return 'invalid-format';
  if(product==='pscope') return 'recognized';
  const o=raw.observation, t=Math.floor(ms/1000);
  if(t<o.observed_at||t>=o.expires_at||raw.status==='stale') return 'not-current';
  if(raw.status==='unknown' && o.available_bytes===null) return 'recognized-no-value';
  if(raw.status!=='fresh' || o.available_bytes===null) return 'inconsistent-record';
  return 'recognized';
}

function canonicalInput(name,p) {
  if(!isProduct(name)||typeof p!=='string'||p.length>4096||p.includes('\0')||
     !isAbsolute(p)||resolve(p)!==p||basename(p)!==name+'.json')return false;
  if(process.platform==='win32'){
    if(!/^[A-Za-z]:\\/u.test(p))return false; // no UNC, device prefix, alternate data streams, or device aliases
    if(p.slice(3).split('\\').some(k=>/[:<>|"*?\x00-\x1f]/u.test(k)||/[. ]$/u.test(k)||
       /^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/iu.test(k)))return false;
  }
  return true;
}

const fields=['dev','ino','size','ctimeNs','mtimeNs','nlink','mode'];
export function sameFile(a,b) {return fields.every(k=>Object.hasOwn(a,k)&&a[k]===b[k]);}
const stableDir=(a,b)=>a.dev===b.dev && a.ino===b.ino && a.mode===b.mode;
const notAccepted=()=>error('changed-or-linked');
async function snapshot(p,check) {
  check();
  const chain=[]; let d=dirname(p);
  for(;;){if(chain.length>=maxParents)throw error('path-too-deep');chain.unshift(d);const prev=dirname(d);if(prev===d)break;d=prev;}
  const dirs=[];
  for(const entry of chain) {
    check();const dir=await lstat(entry,{bigint:true});
    if(!dir.isDirectory()||dir.isSymbolicLink()||dir.ino===0n)throw notAccepted();
    dirs.push(dir);
  }
  check();const s=await lstat(p,{bigint:true});
  if(!s.isFile() || s.isSymbolicLink() || s.ino===0n || s.nlink!==1n) throw notAccepted();
  check();if(await realpath(p)!==p) throw notAccepted();
  check();return {dirs,s};
}

export async function readRecord(product,path) {
  if(!isProduct(product))throw new TypeError('Unsupported product');
  const report=reason=>result(product,reason);
  if(!canonicalInput(product,path))return report('invalid-path');
  return withBudget(check=>readSelected(product,path,check),()=>report('time-limit'));
}

async function readSelected(product,path,check) {
  const report=reason=>result(product,reason);
  const started=Date.now();
  let handle;
  try {
    const before=await snapshot(path,check);
    const s=before.s;
    if(s.size<1n || s.size>BigInt(ceiling))return report('invalid-size');
    check();handle=await open(path,constants.O_RDONLY|(constants.O_NONBLOCK||0)|(constants.O_NOFOLLOW||0));
    check();if(!sameFile(s,await handle.stat({bigint:true})))return report('changed-or-linked');
    const bytes=Buffer.alloc(Number(s.size));let at=0;
    while(at<bytes.length) {
      check();const {bytesRead}=await handle.read(bytes,at,bytes.length-at,at);
      if(bytesRead===0)return report('changed-or-linked');at+=bytesRead;
    }
    check();if((await handle.read(Buffer.alloc(1),0,1,at)).bytesRead!==0)return report('changed-or-linked');
    const after=await snapshot(path,check); check();
    if(!sameFile(s,after.s)||!sameFile(s,await handle.stat({bigint:true}))||
       before.dirs.length!==after.dirs.length||before.dirs.some((d,i)=>!stableDir(d,after.dirs[i])))return report('changed-or-linked');
    check();const end=Date.now(), modified=Number(s.mtimeNs/1000000n);
    if(end<started || modified> end || end-modified>=fileTTL)return report('not-current');
    return report(classify(product,bytes,end));
  } catch(e){return report(e.file || (e.code==='ENOENT'?'not-found':'unreadable'));}
  finally{if(handle)await handle.close();}
}
