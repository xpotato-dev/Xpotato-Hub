// Optional direct-TLS host composition. No new runtime, queue, session, listener, migration or work rights.
import {performance} from 'node:perf_hooks';
import {isCurrentPilotQueue,prepareQueuePilotApproval} from '../../local-runner/storage.mjs';
import {PROBE_ACTION,isOwnerConnectivitySource} from '../runner-approval-host/connectivity-source.mjs';
import {createRunnerApprovalHandler} from '../runner-approval-host/frontdoor.mjs';

const consumed=new WeakSet();
const id=x=>typeof x==='string'&&/^[a-zA-Z0-9._:-]{1,120}$/u.test(x);
export async function stageConnectivity(hub,p,authority){
  if(!id(hub?.installationId)||!id(hub.restoreEpoch)||typeof hub.isSelectedConnectivityQueue!=='function'||
    !Object.isFrozen(p)||!p.live()||typeof authority?.holdExistingConnectivityMount!=='function')return null;
  // This distinct trusted custodian owns the resource; we never send it the current login or Viewer/owner DB.
  const h=authority.holdExistingConnectivityMount();
  if(!h||typeof h!=='object'||consumed.has(h)||typeof h.release!=='function')return null;
  consumed.add(h);
  let done=false,timer;
  const life=new globalThis.AbortController(),l=h.lease,q=h.queue,deadline=h.expiresAt;
  const end=performance.now()+Math.max(0,deadline-Date.now());
  function close(){
    if(done)return;done=true;clearTimeout(timer);life.abort();
    for(const s of [p.signal,h.signal,l?.signal])s?.removeEventListener?.('abort',close);
    try{h.release();}catch{/* retired locally; release failure must not terminate the independent reader */}
  }
  const selected=()=>hub.isSelectedConnectivityQueue(q,l)===true && isCurrentPilotQueue(q,l) &&
    h.current()===true && p.live()===true;
  function current(){
    if(done)return false;
    try{if(!p.signal.aborted&&!h.signal.aborted&&!l.signal.aborted&&Date.now()<deadline&&performance.now()<end&&selected())return true;}catch{/* lost authoritative selection */}
    close();return false;
  }
  try{
    if(!Object.isFrozen(h)||h.purpose!=='mount-existing-connectivity-consent/v1'||!Number.isSafeInteger(deadline)||
      !(h.signal instanceof globalThis.AbortSignal)||!Object.isFrozen(l)||!(l?.signal instanceof globalThis.AbortSignal)||
      l.purpose!==PROBE_ACTION||!isOwnerConnectivitySource(l.reservationSource)||l.issuer!==hub.realm.issuer||
      l.origin!==hub.realm.origin||l.rpID!==hub.realm.rpID||l.installation!==hub.installationId||l.epoch!==hub.restoreEpoch||
      !['installation','root','realm','pin'].every(k=>h[k]===hub[k])||typeof h.current!=='function'||!current()){close();return null;}
    for(const s of [p.signal,h.signal,l.signal])s.addEventListener('abort',close,{once:true});
    const handle=createRunnerApprovalHandler(await prepareQueuePilotApproval(q,l,{
      origin:l.origin,issuer:l.issuer,signal:life.signal,contextHeld:current,requireCurrentRoleForOffer:true,readBrowser:req=>current()?p.readBrowser(req):undefined,
      targetOptions:(...v)=>current()?p.targetOptions(...v):undefined,checkTarget:(...v)=>current()?p.checkTarget(...v):false
    }));
    if(!current())return null;
    function expire(){if(!current())return;timer=setTimeout(expire,Math.min(2147483647,Math.max(1,Math.ceil(Math.min(deadline-Date.now(),end-performance.now())))));timer.unref?.();}
    expire();return Object.freeze({handle,current,close});
  }catch{close();return null;}
}
