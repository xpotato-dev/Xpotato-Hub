// Internal composition: no HTTP route, listener, credentials or authority provider by default.
// The shipped selection fixes LocalAPI to the protected Windows service pipe (see windows-host).
import {Server as HttpsServer} from 'node:https';
import {isIP} from 'node:net';
import {performance} from 'node:perf_hooks';
import {TLSSocket} from 'node:tls';
import {decimalId} from './windows-localapi.mjs';
const stable=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/u.test(x);
const offOrAbsent=(record,key)=>!Object.hasOwn(record,key)||record[key]===false;
const validExpiry=(s,now)=>s===undefined||typeof s==='string'&&Number.isFinite(Date.parse(s))&&Date.parse(s)>now;
const addr=ip=>isIP(ip)===6 && !ip.includes('%')?(new URL('http://['+ip+']/')).hostname.slice(1,-1):isIP(ip)===4?ip:null;
export const tailAddress=ip=>{
 const s=addr(ip);if(!s)return false;
 if(isIP(s)===4){const p=s.split('.').map(Number);return p[0]===100&&p[1]>=64&&p[1]<=127;}
 return s.startsWith('fd7a:115c:a1e0:');
};
const headersDenied=key=>key==='forwarded'||key.startsWith('x-forwarded-')||key.startsWith('tailscale-')||key==='x-real-ip'||key==='proxy-authorization';
function nowLease(srv,h,root,realm,end){
 return !!h&&!h.signal.aborted&&h.server===srv&&h.installation===root&&h.realm===realm&&
  Number.isSafeInteger(h.expiresAt)&&Date.now()<h.expiresAt&&performance.now()<end&&h.current(h)===true;
}
function evidence(req,srv,h,realm){
 const s=req.socket,a=srv.address(),url=new URL(realm.origin);
 const names=(req.rawHeaders??[]).filter((_,i)=>i%2===0).map(x=>x.toLowerCase());
 if(names.filter(x=>x==='host').length!==1||['origin','authorization'].some(k=>names.filter(x=>x===k).length>1))return;
 if(!(s instanceof TLSSocket)||!s.encrypted||s.destroyed||!srv.listening||!a||typeof a==='string'||s.server!==srv||
  s.servername!==url.hostname||req.headers.host!==url.host||Number(url.port||443)!==h.port||
  s.localPort!==h.port||a.port!==h.port||addr(a.address)!==h.localAddress||addr(s.localAddress)!==h.localAddress||
  !isIP(s.remoteAddress)||addr(s.remoteAddress)===null||!Number.isInteger(s.remotePort)||s.remotePort<1||s.remotePort>65535||
  Object.keys(req.headers).some(headersDenied))return;
 const leaf=s.getCertificate();if(!leaf||leaf.fingerprint256!==h.leafFingerprint256||typeof leaf.valid_to!=='string'||!validExpiry(leaf.valid_to,Date.now())||
    !Number.isFinite(Date.parse(leaf.valid_from))||Date.parse(leaf.valid_from)>Date.now())return;
 return {socket:s,remote:addr(s.remoteAddress),port:s.remotePort,local:h.localAddress};
}
export function statusMatches(x,h,local,now){
 return x?.BackendState==='Running'&&x.TUN===true&&x.Self?.Online===true&&x.Self.ID===h.localNodeId&&
  x.CurrentTailnet?.StableID===h.tailnetId&&x.Self.DNSName===new URL(h.realm.origin).hostname+'.'&&
  offOrAbsent(x.Self,'Expired')&&validExpiry(x.Self.KeyExpiry,now)&&Array.isArray(x.Self.TailscaleIPs)&&x.Self.TailscaleIPs.some(v=>addr(v)===local);
}
export function whoMatches(x,h,remote,now){
 const n=x?.Node;if(!n||!x.UserProfile||decimalId(n.User)!==h.ownerUserId||decimalId(x.UserProfile.ID)!==h.ownerUserId||
   n.StableID!==h.peerNodeId||n.StableID===h.localNodeId||n.MachineAuthorized!==true||
   !['Expired','UnsignedPeerAPIOnly','IsWireGuardOnly','IsJailed'].every(key=>offOrAbsent(n,key))||
   n.Sharer!==undefined||!validExpiry(n.KeyExpiry,now)||(n.Tags!=null&&(!Array.isArray(n.Tags)||n.Tags.length)))return false;
 return Array.isArray(n.Addresses)&&n.Addresses.some(v=>{
  if(typeof v!=='string')return false;const [a,b,...extra]=v.split('/');return !extra.length&&addr(a)===remote&&b===(isIP(remote)===6?'128':'32');
 });
}
const refuse=res=>{if(!res.destroyed&&!res.headersSent)res.writeHead(403,{'cache-control':'no-store','content-length':'0'}).end();};
export function composePeerGate({server,installation,realm,lease,localAPI,peerAddressAllowed,handler}) {
 // Only the private production constructor may equip the guard with trusted IO and a positive lease.
 const fixedOrigin=typeof realm?.origin==='string'?URL.parse(realm.origin):null;
 if(!fixedOrigin||!(server instanceof HttpsServer)||!Object.isFrozen(realm)||!installation||!Object.isFrozen(lease)||lease.server!==server||
    lease.installation!==installation||lease.realm!==realm||lease.purpose!=='owner.read.direct-tailnet/v1'||
    !(lease.signal instanceof globalThis.AbortSignal)||lease.signal.aborted||typeof lease.current!=='function'||
    typeof handler!=='function'||!stable(lease.tailnetId)||!stable(lease.localNodeId)||!stable(lease.peerNodeId)||lease.localNodeId===lease.peerNodeId||
    typeof lease.ownerUserId!=='string'||!/^[1-9][0-9]{0,18}$/u.test(lease.ownerUserId)||
    !Number.isInteger(lease.port)||lease.port<1024||lease.port>65535||!Number.isSafeInteger(lease.expiresAt)||lease.expiresAt<=Date.now()||
    !/^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/u.test(lease.leafFingerprint256)||addr(lease.localAddress)!==lease.localAddress||
    !peerAddressAllowed(lease.localAddress)||!fixedOrigin.hostname||fixedOrigin.origin!==realm.origin||fixedOrigin.protocol!=='https:')return null;
 const end=performance.now()+Math.max(0,lease.expiresAt-Date.now());let checking=0;
 return async (req,res)=>{
  let counted=false, cleanup;
  try{
   const current=()=>nowLease(server,lease,installation,realm,end);
   if(checking>=8||!current()){refuse(res);return;}
   const e=evidence(req,server,lease,realm);
   if(!e||!peerAddressAllowed(e.remote)){refuse(res);return;}
   checking++;counted=true;
   const ctl=new globalThis.AbortController(),lost=()=>ctl.abort(),kill=()=>{ctl.abort();if(!res.destroyed)res.destroy();};
   const timer=setTimeout(lost,2500);timer.unref?.();
   const until=setTimeout(kill,Math.min(2147483647,Math.max(1,Math.ceil(end-performance.now()))));until.unref?.();
   const onDone=()=>{clearTimeout(until);lease.signal.removeEventListener('abort',kill);req.socket.removeListener('close',kill);res.removeListener('finish',onDone);res.removeListener('close',onDone);};
   lease.signal.addEventListener('abort',kill,{once:true});req.socket.once('close',kill);res.once('finish',onDone);res.once('close',onDone);
   cleanup=()=>clearTimeout(timer);
   const live=()=>!ctl.signal.aborted&&!res.destroyed&&!req.socket.destroyed&&current();
   // Same expected immutable IDs on both status reads. Not an atomic snapshot or a universal connection receipt.
   if(!live()||!statusMatches(await localAPI.status(ctl.signal),lease,e.local,Date.now())||!live()){refuse(res);return;}
   const who=await localAPI.whoIs(e.remote,e.port,ctl.signal),when=Date.now(),tick=performance.now();
   if(!live()||!whoMatches(who,lease,e.remote,when)){refuse(res);return;}
   const wallLimit=who.Node.KeyExpiry===undefined?Infinity:Date.parse(who.Node.KeyExpiry);
   const elapsedLimit=tick+(wallLimit-when);
   if(!statusMatches(await localAPI.status(ctl.signal),lease,e.local,Date.now())||!live()){refuse(res);return;}
   const endPeer=evidence(req,server,lease,realm);if(!endPeer||endPeer.socket!==e.socket||endPeer.port!==e.port||endPeer.remote!==e.remote||
     !(Date.now()<wallLimit&&performance.now()<elapsedLimit)){refuse(res);return;}
   // No further asynchronous operation before dispatch. This compares the known expiry, not future netmap changes.
   cleanup();cleanup=null;checking--;counted=false;
   await handler(req,res); // Existing WebAuthn and row scope checks still apply; this grants neither.
  }catch{refuse(res);}finally{cleanup?.();if(counted)checking--;}
 };
}
