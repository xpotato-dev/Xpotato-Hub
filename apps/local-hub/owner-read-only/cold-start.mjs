// Private embedding point. No command-line, environment, DB discovery, TLS forwarding,
// enrollment or automatic recovery. Stock launch does not import this entry point.
import {isAbsolute} from 'node:path';
import {lstat,realpath} from 'node:fs/promises';
import {performance} from 'node:perf_hooks';
import {startLocalHubRuntime} from '../local-runtime.mjs';
import {mountOwnerReadOnly,isBoundedReadDelegation} from './mount.mjs';

const starting=new WeakSet(),seen=new WeakSet();
const obj=x=>!!x&&typeof x==='object';
const canonical=/^hub-project-[0-9a-f]{64}$/u;
function validPolicy(policy){
  return obj(policy)&&Object.isFrozen(policy)&&Array.isArray(policy.visibleProjectIds)&&Object.isFrozen(policy.visibleProjectIds)&&
    policy.visibleProjectIds.every(p=>canonical.test(p))&&Array.isArray(policy.visibleTaskIds)&&Object.isFrozen(policy.visibleTaskIds)&&
    policy.visibleTaskIds.every(p=>obj(p)&&Object.isFrozen(p)&&policy.visibleProjectIds.includes(p.projectId)&&/^[a-z0-9][a-z0-9-]{1,79}$/u.test(p.taskId));
}
// Only an exclusive supervisor for this existing installation can issue this selection.
// Its two holds are for distinct decisions: selected installation startup versus
// which pinned owner may view which rows. No single browser input supplies either.
export async function startSelectedOwnerReader(authority,{allowConnectivity=false}={}){
  if(typeof authority?.holdExistingReadInstallation!=='function'||typeof authority.holdReadOnlyInstallation!=='function')return null;
  const s=authority.holdExistingReadInstallation();
  if(!obj(s)||typeof s.release!=='function')return null;
  if(seen.has(s))return null;seen.add(s);
  let run,port,unmount,timer,stopped,stopPromise,claimed=false,finishStartup;
  const startupDone=new Promise(y=>{finishStartup=y;});
  const life=new globalThis.AbortController();
  function stop(){
    if(stopped)return stopPromise;
    stopped=true;clearTimeout(timer);s.signal?.removeEventListener?.('abort',stop);
    life.abort();try{unmount?.();}finally{try{port?.close();}finally{
      stopPromise=startupDone.then(()=>run?.close()).finally(()=>{try{s.release();}finally{if(claimed)starting.delete(s.installation);}});
    }}return stopPromise;
  }
  try{
    const {expiresAt}=s,end=performance.now()+Math.max(0,expiresAt-Date.now());
    const held=()=>{if(stopped)return false;
      try{if(!s.signal.aborted&&performance.now()<end&&Date.now()<expiresAt&&s.current(s)===true)return true;}catch{/* lost independent hold */}
      void stop();return false;};
    const must=()=>{if(!held())throw Error('Selected existing installation is no longer held');};
    if(!Object.isFrozen(s)||s.purpose!=='start-existing-owner-read/v1'||!(s.signal instanceof globalThis.AbortSignal)||
       !Number.isSafeInteger(expiresAt)||typeof s.current!=='function'||!obj(s.installation)||starting.has(s.installation)||
       !obj(s.root)||!Object.isFrozen(s.realm)||!Object.isFrozen(s.pin)||typeof s.readPinnedOwner!=='function'||
       !s.ownerStore||!isBoundedReadDelegation(s.grant)||!validPolicy(s.viewerPolicy)||!isAbsolute(s.dataPath)||typeof s.mountDirectTls!=='function'||
       !Number.isInteger(s.port)||(s.port!==0&&(s.port<1024||s.port>65535))){void stop();return null;}
    must();starting.add(s.installation);claimed=true;
    const [path,metadata]=await Promise.all([realpath(s.dataPath),lstat(s.dataPath)]);
    if(path!==s.dataPath||!metadata.isFile()||metadata.nlink!==1){void stop();return null;}
    must();s.signal.addEventListener('abort',stop,{once:true});
    // No Runner, MCP, scheduler, research intake, approval UI or metadata proxy.
    run=await startLocalHubRuntime({dataPath:s.dataPath,port:s.port,viewerOptions:{visibleProjectIds:s.viewerPolicy.visibleProjectIds,visibleTaskIds:s.viewerPolicy.visibleTaskIds},signal:life.signal});
    if(!run||run.runner!==null||run.controller!==null){await run?.close();void stop();return null;}
    // A concurrent abort can complete while startLocalHubRuntime is awaiting listen.
    if(stopped){await run.close();return null;}must();
    const hub=Object.freeze({installation:s.installation,root:s.root,realm:s.realm,pin:s.pin,
      viewer:run.viewer,installationHeld:held,
      ...(allowConnectivity===true?{installationId:s.installationId,restoreEpoch:s.restoreEpoch,isSelectedConnectivityQueue:s.isSelectedConnectivityQueue}:{}),ownerStore:s.ownerStore,readPinnedOwner:s.readPinnedOwner,signal:life.signal});
    port=mountOwnerReadOnly(hub,{holdReadOnlyInstallation(h){
      if(!held())return null;
      const lease=authority.holdReadOnlyInstallation(h,s);
      if(!lease)return null;if(lease.grant!==s.grant){lease.release?.();return null;}return lease;
    }},{allowConnectivity});
    if(!port){void stop();return null;}must();
    unmount=s.mountDirectTls(port.handle,s.realm,life.signal);
    if(typeof unmount!=='function')throw Error('No owned HTTPS route');
    if(stopped){unmount();return null;}must();
    function expire(){try{must();timer=setTimeout(expire,Math.min(2147483647,Math.max(1,Math.ceil(Math.min(expiresAt-Date.now(),end-performance.now())))));timer.unref?.();}catch{void stop();}}
    expire();if(stopped)return null;
    void run.closed.then(stop);
    return Object.freeze({close:stop,...(port.attachConnectivity?{attachConnectivity:port.attachConnectivity}:{})}); // Neither Viewer, DB, reader nor execution handles go to the browser.
  }catch{void stop();return null;}finally{finishStartup();if(stopped)await stopPromise;}
}
