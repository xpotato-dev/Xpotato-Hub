
import {types} from 'node:util';
import {canonicalOwnerBootstrapScope,pinnedOwnerId} from '../owner-bootstrap-claim.mjs';

// Protected host library only. There is no default authority, signer, environment switch or RPC.
// The registered port represents the separately administered XDG authority, not a browser/owner login.
export const PROBE_ACTION = 'confirm-runner-connectivity/v1';
export const PROBE_ROLE = 'owner-runner-connectivity-approver/v1';
const fp=/^(?:[A-F0-9]{2}:){31}[A-F0-9]{2}$/u, hash=/^[a-f0-9]{64}$/u;
const id=x=>typeof x==='string' && /^[A-Za-z0-9._:-]{1,120}$/u.test(x);
const b64=x=>typeof x==='string' && x.length>0 && x.length<=2048 && /^[A-Za-z0-9_-]+$/u.test(x) && Buffer.from(x,'base64url').toString('base64url')===x;
const fail=()=>{throw new Error('No current independent runner connectivity approval');};
const branded=new WeakSet();
export const isOwnerConnectivitySource=x=>branded.has(x);
const sync=x=>{if(types.isPromise(x)){Promise.prototype.then.call(x,undefined,()=>{});fail();}return x;};
const nowValid=(x,t)=>Number.isSafeInteger(x)&&x>t;
const own=(o,k)=>!!o && Object.hasOwn(Object.getOwnPropertyDescriptor(o,k)??{},'value');
const callable=(o,keys)=>!!o&&Object.isFrozen(o)&&keys.every(k=>own(o,k)&&typeof o[k]==='function');
const same=(a,b)=>a.length===b.length && a.every((x,i)=>x===b[i]);
export function createOwnerConnectivitySource({authority,readPinnedOwner,ownerScope,clock=Date.now,signal}={}){
 const realm=canonicalOwnerBootstrapScope(ownerScope);
 if(!realm||!callable(authority,['readVerifiedRole','beginScopedAssertion','reserveVerifiedAssertion','acquireCommitFence','abandon']) ||
    typeof readPinnedOwner!=='function'||typeof clock!=='function'||!(signal instanceof globalThis.AbortSignal)||signal.aborted)fail();
 const pre=new WeakMap(), reservations=new WeakMap();
 let last=-1;function time(){const t=clock();if(!Number.isSafeInteger(t)||t<last||t<0)fail();return last=t;}
 function scope(s){
  const t=time();if(signal.aborted||s?.purpose!==PROBE_ACTION||!Object.isFrozen(s)||!nowValid(s.expiresAt,t)||
    s.profile!=='runner-status-only/v1'||s.workspaceId!=='connectivity-only'||s.projectId!=='none'||s.repoId!=='none'||
    !id(s.ownerId)||!id(s.sessionGeneration)||!id(s.installation)||!id(s.epoch)||!id(s.issuer)||!id(s.runner)||!id(s.registrationGeneration)||
    !fp.test(s.fingerprint)||!hash.test(s.packageSha256))fail();
  // Pin comes from the existing held owner store, including durable generation; never from HTTP.
  const p=sync(readPinnedOwner(realm));
  if(!p||realm.issuer!==s.issuer||realm.origin!==s.origin||!id(p.version)||!b64(p.credentialId)||
     pinnedOwnerId(realm,p.credentialId,p.version)!==s.ownerId)fail();
  const g=sync(authority.readVerifiedRole(s,Object.freeze({credentialId:p.credentialId,pinGeneration:p.version})));
  // Host verified receipt + exact action policy must be current; host checks the COMPLETE subject and policy, not just this projection.
  if(!g||g.state!=='active'||!Number.isSafeInteger(g.notBefore)||g.notBefore<0||g.notBefore>t||
    !Array.isArray(g.effects)||g.effects.length!==1||g.effects[0]!=='record-connectivity-consent'||g.purpose!==PROBE_ACTION||g.role!==PROBE_ROLE||g.ownerId!==s.ownerId||g.origin!==s.origin||g.issuer!==s.issuer||
    g.installation!==s.installation||g.epoch!==s.epoch||g.runner!==s.runner||g.registrationGeneration!==s.registrationGeneration||
    g.fingerprint!==s.fingerprint||g.packageSha256!==s.packageSha256||g.pinGeneration!==p.version||g.credentialId!==p.credentialId||
    !id(g.grantId)||!id(g.authorityGeneration)||!hash.test(g.policySha256)||!nowValid(g.expiresAt,t))fail();
  return Object.freeze({grantId:g.grantId,authorityGeneration:g.authorityGeneration,policySha256:g.policySha256,
   pinGeneration:p.version,credentialId:p.credentialId,notBefore:g.notBefore,expiresAt:g.expiresAt});
 }
 const current=(s,b)=>same(Object.values(scope(s)),Object.values(b));
 const src=Object.freeze({
  mayPresent(s){try{return !!scope(s);}catch{return false;}}, // read-only role check; no nonce, UV or reservation
  beginAssertion(s){
   const b=scope(s);if(pre.has(s))fail();
   // The independent authority, not the Hub, issues entropy and records its digest/binding BEFORE the UV prompt.
   const salt=sync(authority.beginScopedAssertion(s,b));
   if(typeof salt!=='string'||salt.length!==43||!b64(salt)||!current(s,b))fail();
   pre.set(s,{b});return salt;
  },
  async reserveWithAssertion(s,until,proof){
   const p=pre.get(s);pre.delete(s);
   if(!p||until?.aborted||!current(s,p.b)||!proof||proof.id!==p.b.credentialId||proof.rawId!==p.b.credentialId)fail();
   const h=await authority.reserveVerifiedAssertion(Object.freeze({subject:s,binding:p.b,response:proof}),until);
   if(!h||typeof h!=='object')fail();
   try{if(signal.aborted||until?.aborted||!current(s,p.b))fail();}
   catch(e){authority.abandon(h,s);throw e;}
   const token=Object.freeze({});reservations.set(token,{s,b:p.b,h});return token;
  },
  acquire(token,s){
   const p=reservations.get(token);if(!p||p.s!==s||!current(s,p.b))fail();
   const lease=sync(authority.acquireCommitFence(p.h,s,p.b));
   if(!lease||typeof lease.release!=='function')fail();
   reservations.delete(token);
   try{
    if(lease.authorizedSubject!==s||lease.grantId!==p.b.grantId||lease.authorityGeneration!==p.b.authorityGeneration||
       !id(lease.approvalId)||typeof lease.current!=='function'||!nowValid(lease.expiresAt,time())||lease.current()!==true||!current(s,p.b))fail();
    let open=true;
    return Object.freeze({authorizedSubject:s,approvalId:lease.approvalId,expiresAt:Math.min(lease.expiresAt,p.b.expiresAt,s.expiresAt),
     current:()=>open && !signal.aborted && lease.current()===true && current(s,p.b),
     release:result=>{if(open){open=false;lease.release(result);}}});
   }catch(e){lease.release('not-committed');throw e;}
  },
  abandon(token,s){const p=reservations.get(token);if(p?.s===s){reservations.delete(token);authority.abandon(p.h,s);}}
 });branded.add(src);return src;
}
