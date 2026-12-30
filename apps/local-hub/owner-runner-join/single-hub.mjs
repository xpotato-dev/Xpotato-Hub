// Explicit trusted embedding only; no socket, DB opening, DDL, auth issuance or process startup.
import { canonicalOwnerBootstrapScope } from '../owner-bootstrap-claim.mjs';
import { TLSSocket } from 'node:tls';
import { createOwnerLoginPort } from '../owner-login-port/login.mjs';
import { createRunnerApprovalHandler } from '../runner-approval-host/frontdoor.mjs';
import { prepareQueuePilotApproval, isCurrentPilotQueue } from '../../local-runner/storage.mjs';

const staged=new WeakMap(), leases=new WeakSet();
export function matchesSingleHubIngress(value,selected) {
  const spec=staged.get(value), owner=selected?.ownerIngress;
  return !!spec && isCurrentPilotQueue(spec.queue,spec.lease) && !spec.signal.aborted && spec.signal===selected.signal && spec.queue===selected.observation?.host?.queue &&
    !!owner && spec.origin===owner.origin && spec.issuer===owner.issuer && spec.rpID===owner.rpID &&
    owner.mountOwner===value.mountOwner && owner.resolveOwnerRequest===value.resolveOwnerRequest && owner.verifyIngress===value.verifyIngress;
}

export async function prepareSingleHubPilotIngress({queue,lease,signal,origin,issuer,rpID}={}) {
  if (!canonicalOwnerBootstrapScope({origin,issuer,rpID}) || !(signal instanceof globalThis.AbortSignal) || signal.aborted || !lease || leases.has(lease) || signal!==lease.signal || issuer!==lease?.issuer || origin!==lease?.origin || rpID!==lease?.rpID)
    throw new TypeError('Exact held realm required');
  const {hostname,host}=new URL(origin);
  const life=new globalThis.AbortController(), port=createOwnerLoginPort({origin,signal:life.signal});
  let api, used=false;
  const close=()=>{api=undefined;life.abort();port.close();signal.removeEventListener('abort',close);};
  signal.addEventListener('abort',close,{once:true});
  try {
    if(signal.aborted) throw new TypeError('Expired selection');
    const approval=createRunnerApprovalHandler(await prepareQueuePilotApproval(queue,lease,{origin,issuer,signal:life.signal,
      targetOptions:(...args)=>api?.held()===true?api.targetOptions(...args):undefined,
      checkTarget:(...args)=>api?.held()===true?api.checkTarget(...args):false,
      readBrowser:req=>api?.held()===true ? api.readCurrentOwner(req) : undefined}));
    if(leases.has(lease)||signal.aborted) throw new TypeError('Pilot lease unavailable');
    leases.add(lease);
    const result=Object.freeze({
      verifyIngress:port.verifyIngress, resolveOwnerRequest:port.resolveOwnerRequest,
      mountOwner(callbacks,until) {
        if(used||life.signal.aborted||until?.aborted||callbacks?.origin!==origin ||
          typeof callbacks.readCurrentOwner!=='function'||callbacks.held?.()!==true) throw new TypeError('Current composed owner mount required');
        used=true;
        port.mount(callbacks,until);api=callbacks;
        until.addEventListener('abort',close,{once:true});
        return close;
      },
      handle(req,res) {
        if(!life.signal.aborted && isCurrentPilotQueue(queue,lease) && api?.held()===true && req.socket instanceof TLSSocket &&
          req.socket.encrypted===true && req.socket.servername===hostname && req.headers.host===host){
          if(req.url==='/owner/login'||req.url.startsWith('/owner/login/'))return port.handleJoined(req,res);
          if(req.url==='/owner/self')return api.readSelf(req,res);
          if(api.enroll && (req.url==='/owner/enroll'||req.url.startsWith('/owner/enroll/')))return api.enroll(req,res);
          if(req.url==='/owner/runner-approval'||req.url.startsWith('/owner/runner-approval/'))return approval(req,res);
        }
        res.writeHead(404,{'cache-control':'no-store'}).end();
      },close,
    });
    staged.set(result,{queue,lease,signal,origin,issuer,rpID});return result;
  }catch(e){close();throw e;}
}
