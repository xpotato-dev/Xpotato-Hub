// Private link-time attachment for an independently held, dedicated, native HTTPS listener.
// Never start a service, open a listening port, change a profile or obtain credentials here.
// Build the callback for a separately held existing read installation. No generic transport or plain HTTP fallback.
import {Server as HttpsServer} from 'node:https';
import {composePeerGate,tailAddress} from './peer-guard.mjs';
import {createHeldWindowsPeerReader} from './windows-localapi.mjs';
export function mountWindowsTailnetReadHost({server,installation,realm,authority,signal},handler){
 if(process.platform!=='win32'||!(server instanceof HttpsServer)||!(signal instanceof globalThis.AbortSignal)||signal.aborted||
    !Object.isFrozen(realm)||typeof authority?.holdExistingDirectTlsPeerIngress!=='function'||
    ['request','upgrade','checkContinue','checkExpectation','connect'].some(k=>server.listenerCount(k)))return null;
 let lease,gate,stopped=false;
 function cleanup(){if(stopped)return;stopped=true;
   signal.removeEventListener('abort',cleanup);lease?.signal?.removeEventListener('abort',cleanup);server.off('request',selected);
   try{server.closeAllConnections();}finally{lease?.release?.();}}
 function selected(req,res){if(stopped||signal.aborted||server.listenerCount('request')!==1||
   server.listeners('request')[0]!==selected)return res.destroy();
  return gate(req,res);}
 try{
  lease=authority.holdExistingDirectTlsPeerIngress(installation,server,realm);
  if(!lease||typeof lease.release!=='function')return null;
  const api=createHeldWindowsPeerReader(lease);
  gate=api&&composePeerGate({server,installation,realm,lease,localAPI:api,peerAddressAllowed:tailAddress,handler});
  if(!gate||signal.aborted||lease.signal.aborted||lease.current(lease)!==true){lease.release();return null;}
  signal.addEventListener('abort',cleanup,{once:true});lease.signal.addEventListener('abort',cleanup,{once:true});server.on('request',selected);
  return cleanup;
 }catch{if(lease&&!stopped)lease.release?.();return null;}
}

// The trusted supervisor alone supplies this binding when constructing its *existing* installation selection.
// No additional listener, Viewer, scheduler, session store or role is created here.
export function bindSelectedWindowsTailnetIngress({server,installation,realm,authority,signal}={}){
 if(process.platform!=='win32'||!(server instanceof HttpsServer)||!installation||!Object.isFrozen(realm)||
    !(signal instanceof globalThis.AbortSignal)||signal.aborted||typeof authority?.holdExistingDirectTlsPeerIngress!=='function')return null;
 return function mountDirectTls(handler,actualRealm,life){
  if(typeof handler!=='function'||!Object.isFrozen(this)||this?.purpose!=='start-existing-owner-read/v1'||this.installation!==installation||
     this.realm!==realm||actualRealm!==realm||this.signal!==signal||signal.aborted||!(life instanceof globalThis.AbortSignal)||life.aborted||
     typeof this.current!=='function'||this.current(this)!==true)return null;
  const stop=mountWindowsTailnetReadHost({server,installation,realm,authority,signal:life},handler);
  if(!stop)return null; // The launcher must reject startup if its selected direct ingress cannot be held.
  const release=()=>{signal.removeEventListener('abort',release);stop();};
  signal.addEventListener('abort',release,{once:true});
  if(signal.aborted||life.aborted){release();return null;}return release;
 };
}
