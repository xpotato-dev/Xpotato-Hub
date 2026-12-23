// Private composition only: no socket, migration, inventory, authorization or default entrypoint.
import {createOwnerLoginPort} from '../owner-login-port/login.mjs';
import {createPinnedOwnerIdentityServices} from '../protected-owner-services.mjs';
import {composeRunnerApproval} from '../runner-approval-host/approval.mjs';
import {createRunnerApprovalHandler} from '../runner-approval-host/frontdoor.mjs';

export function createOwnerRunnerJoin({origin, rpID, signal, readPinnedOwner, readOwnerCredential,
  updateOwnerCounter, db, installation, epoch, ledgerHeld, selectInstall, holdApproval,
  monotonicClock, wallClock} = {}) {
  const controller=new globalThis.AbortController();
  if(!(signal instanceof globalThis.AbortSignal)||signal.aborted) throw TypeError('Live supervisor required');
  const stop=()=>controller.abort(), until=controller.signal;
  const port=createOwnerLoginPort({origin,signal:until,elapsed:monotonicClock});
  let services;
  try {
    const issuer='hub-owner';
    services=createPinnedOwnerIdentityServices({readPinnedOwner,resolveOwnerRequest:port.resolveOwnerRequest,
      sessionConfiguration:{origin,rpID,issuer,verifyIngress:port.verifyIngress,readOwnerCredential,updateOwnerCounter,
        ...(monotonicClock?{monotonicClock}:{}),...(wallClock?{wallClock}:{})}});
    const api=composeRunnerApproval({origin,issuer,db,installation,epoch,signal:until,clock:wallClock,
      ledgerHeld,selectInstall,holdApproval,readBrowser:services.readOwnerIdentity});
    const approval=createRunnerApprovalHandler(api);
    port.mount({origin,begin:services.beginOwnerSession,finish:services.finishOwnerSession,logout:services.logoutOwnerSession},until);
    const close=()=>{signal.removeEventListener('abort',close);stop();services.stopOwnerSessions();};
    signal.addEventListener('abort',close,{once:true});
    if(signal.aborted){close();throw TypeError('Supervisor expired');}
    return Object.freeze({close,handle(req,res){
      if(!until.aborted){
        if(req.url==='/owner/login'||req.url.startsWith('/owner/login/'))return port.handleJoined(req,res);
        if(req.url==='/owner/runner-approval'||req.url.startsWith('/owner/runner-approval/'))return approval(req,res);
        if(req.url==='/owner/self')return services.ownerSelf(req,res);
      }
      res.writeHead(404,{'cache-control':'no-store'}).end();
    }});
  } catch(e){stop();services?.stopOwnerSessions();throw e;}
}
