// Windows v1.104.5 identifies the caller on a system-owned named pipe at
// SecurityIdentification. Node's pipe dial is not a substitute for this.
// No user-provided helper, dev pipe, generic command, environment prefix or network fallback.
import {execFile} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync,realpathSync,readFileSync} from 'node:fs';
import {win32} from 'node:path';
import {isIP} from 'node:net';
const numericId=Symbol('numeric JSON identity');
export const decimalId=x=>x?.[numericId];
export const parseLocalMetadata=raw=>JSON.parse(raw,(name,val,ctx)=>{
 if(typeof val==='number' && ['ID','User','Sharer'].includes(name)){
  const digits=ctx?.source;return /^(?:0|[1-9][0-9]{0,18})$/u.test(digits??'')?Object.freeze({[numericId]:digits}):null;
 }
 return val;
});
const localPath=p=>typeof p==='string'&&/^[A-Za-z]:\\/u.test(p)&&win32.resolve(p)===p;
export function createHeldWindowsPeerReader(lease){
 if(process.platform!=='win32'||!Object.isFrozen(lease)||!Object.isFrozen(lease?.helper)||
    typeof lease.current!=='function'||typeof lease.holdsProtectedHelper!=='function')return null;
 const h=lease.helper;
 if(!localPath(h.path)||!localPath(h.windowsSystemRoot)||win32.basename(h.path)!=='HubTailnetReadLocalApi.exe'||
    !/^[0-9a-f]{64}$/u.test(h.sha256))return null;
 const current=()=>lease.current(lease)===true&&lease.holdsProtectedHelper(h,lease,lease.installation)===true&&!lease.signal.aborted;
 try{
  if(!current())return null;
  const f=lstatSync(h.path);if(!f.isFile()||f.isSymbolicLink()||f.nlink!==1||f.size<=0||f.size>134217728||
    realpathSync.native(h.path)!==h.path||createHash('sha256').update(readFileSync(h.path)).digest('hex')!==h.sha256)return null;
 }catch{return null;}
 // Positive proof and source ACLs MUST be current across spawn; hashing a worker-writable pathname is insufficient.
 function read(args,signal){
  if(!current()||!(signal instanceof globalThis.AbortSignal)||signal.aborted)return Promise.reject(Error('No protected LocalAPI client'));
  return new Promise((yes,no)=>{
   const fail=()=>no(Error('Local metadata unavailable'));
   execFile(h.path,args,{windowsHide:true,shell:false,timeout:1100,maxBuffer:8192,encoding:'utf8',signal,
      cwd:win32.dirname(h.path),env:{SystemRoot:h.windowsSystemRoot}},(err,out)=>{
    try{if(err||signal.aborted||!current())return fail();yes(parseLocalMetadata(out));}catch{fail();}
   });
  });
 }
 return Object.freeze({status:signal=>read(['status'],signal),whoIs:(ip,p,signal)=>{
  if(!isIP(ip)||ip.includes('%')||!Number.isInteger(p)||p<1||p>65535)return Promise.reject(Error('Invalid socket tuple'));
  return read(['whois',ip,String(p)],signal);
 }});
}
