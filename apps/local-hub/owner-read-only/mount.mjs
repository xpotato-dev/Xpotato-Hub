// Link-time adapter for the single, already held Hub. No file paths, listeners,
// enrollment or job interfaces. This module does not issue or verify deployment grants.
import {performance} from 'node:perf_hooks';
import {readExistingViewerTaskTitles} from '../server.mjs';
import {createPinnedOwnerIdentityServices,createPilotBoundOwnerServices} from '../protected-owner-services.mjs';
import {createOwnerCredentialReader} from '../owner-credential-reader.mjs';
import {createOwnerCredentialCounter} from '../owner-credential-counter.mjs';
import {TLSSocket} from 'node:tls';
import {createTabBoundOwnerLoginPort} from '../owner-login-port/login.mjs';

const mounted=new WeakSet();
const self='owner.self.read', taskRead='owner.viewer.task-titles.read';
const validKey=s=>typeof s==='string'&&/^[a-z0-9][a-z0-9-]{1,79}$/u.test(s);
const pairKey=(p,t)=>JSON.stringify([p,t]);
const escape=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const list=rows=>'<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>閲覧を許可された課題</title><h1>閲覧を許可された課題</h1>'+
  (rows.length?'<ul>'+rows.map(v=>'<li>'+escape(v.title)+'</li>').join('')+'</ul>':'<p>表示できる課題はありません。</p>')+'<a href="/owner/console">戻る</a></html>';
function reply(res,status,body='',type='application/json; charset=utf-8'){
  res.writeHead(status,{'content-type':type,'cache-control':'no-store','x-content-type-options':'nosniff',
    'referrer-policy':'no-referrer','content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}).end(body);
}
function snapshot(grant) {
  if(!grant || !Object.isFrozen(grant) || !Array.isArray(grant.pairs) || !Object.isFrozen(grant.pairs) ||
      grant.pairs.length>1000 || (grant.scope!==self && grant.scope!==taskRead)) return;
  if(grant.scope===self && grant.pairs.length!==0)return;
  if(grant.scope===taskRead && !/^[a-f0-9]{64}$/u.test(grant.ownerId))return;
  const ids=new Set();
  for(const p of grant.pairs){
    if(!p||!Object.isFrozen(p)||!/^hub-project-[a-f0-9]{64}$/u.test(p.projectId)||!validKey(p.taskId))return;
    const key=pairKey(p.projectId,p.taskId);if(ids.has(key))return;ids.add(key);
  }
  return ids;
}
export const isBoundedReadDelegation=grant=>snapshot(grant)!==undefined;
const fns=(o,keys)=>o&&keys.every(k=>typeof o[k]==='function');

// Both arguments come from trusted, separately chosen deployment code, NEVER
// from a browser, env, JSON, or worker task. A legitimate authority must attest
// exact held installation/store/pin/Viewer identity and fence revocation. Neither
// object assertions nor this adapter are a production root of trust.
export function mountOwnerReadOnly(hub,authority,{allowConnectivity=false}={}){
  if(!hub||!Object.isFrozen(hub)||mounted.has(hub.viewer)||!fns(hub,['readPinnedOwner','installationHeld'])||
     !fns(authority,['holdReadOnlyInstallation'])||!(hub.signal instanceof globalThis.AbortSignal)||hub.signal.aborted)return null;
  const url=typeof hub.realm?.origin==='string'?URL.parse(hub.realm.origin):null;
  if(!url||url.protocol!=='https:'||url.origin!==hub.realm.origin||!Object.isFrozen(hub.realm)||
    !hub.pin||!Object.isFrozen(hub.pin)||typeof hub.pin.credentialId!=='string'||typeof hub.pin.version!=='string'||typeof hub.realm.issuer!=='string'||!hub.realm.issuer||typeof hub.realm.rpID!=='string'||
    (url.hostname!==hub.realm.rpID&&!url.hostname.endsWith('.'+hub.realm.rpID))||
    ![hub.installation,hub.root,hub.viewer,hub.ownerStore,hub.pin].every(x=>x&&typeof x==='object'))return null;
  const lease=authority.holdReadOnlyInstallation(hub);
  if(!lease)return null;
  const grant=lease.grant,deadline=lease.expiresAt,monotonicDeadline=performance.now()+Math.max(0,deadline-Date.now());
  let owner,login,side,attaching=false,ended=false;const life=new globalThis.AbortController();
  const stop=()=>{if(ended)return;ended=true;life.abort();side?.close();
    hub.signal.removeEventListener('abort',stop);lease.signal?.removeEventListener?.('abort',stop);
    try{owner?.stopOwnerSessions();}finally{lease.release?.();}};
  const exact=()=>grant===lease.grant&&lease.expiresAt===deadline&&lease.hub===hub&&lease.purpose==='owner-read-console/v1'&&
    ['installation','root','realm','viewer','pin','ownerStore'].every(k=>lease[k]===hub[k]);
  function live(){
    if(ended)return false;
    try{if(!hub.signal.aborted&&!lease.signal.aborted&&hub.viewer.listening===true&&hub.installationHeld()===true&&exact()&&Date.now()<deadline&&performance.now()<monotonicDeadline&&lease.current()===true)return true;}catch{/* refuse unverifiable selection */}
    stop();return false;
  }
  try{
    if(!Object.isFrozen(lease)||!(lease.signal instanceof globalThis.AbortSignal)||!fns(lease,['current','release'])||
      !Number.isSafeInteger(lease.expiresAt)||!live()){stop();return null;}
    const ids=snapshot(lease.grant);if(!ids){stop();return null;}
    hub.signal.addEventListener('abort',stop,{once:true});lease.signal.addEventListener('abort',stop,{once:true});
    login=createTabBoundOwnerLoginPort({origin:url.origin,signal:life.signal});
    // Only the genuine deployed service can open its attenuated login/signature-counter
    // handle. It must keep the SAME pin version/store current, including while verifying.
    const readCredential=createOwnerCredentialReader(hub.ownerStore),update=createOwnerCredentialCounter(hub.ownerStore);
    const readPin=()=>{if(!live())return;const current=hub.readPinnedOwner(hub.realm);
      if(current?.credentialId!==hub.pin.credentialId||current?.version!==hub.pin.version){stop();return;}
      return {credentialId:current.credentialId,version:current.version};};
    if(!readPin()||!readCredential({...hub.realm,credentialId:hub.pin.credentialId})){stop();return null;}
    owner=(allowConnectivity===true?createPilotBoundOwnerServices:createPinnedOwnerIdentityServices)({readPinnedOwner:readPin,
      resolveOwnerRequest:req=>live()?login.resolveOwnerRequest(req):undefined,
      sessionConfiguration:{...hub.realm,verifyIngress:ctx=>live()?login.verifyIngress(ctx):undefined,
        readOwnerCredential:s=>readPin()?readCredential(s):undefined,updateOwnerCounter:u=>!!readPin()&&update(u)}});
    if(!live()){owner.stopOwnerSessions();return null;}
    login.mount({origin:url.origin,begin:c=>live()?owner.beginOwnerSession(c):undefined,
      finish:async(c,v)=>{if(!live())return;const sid=await owner.finishOwnerSession(c,v);return live()?sid:undefined;},
      logout:c=>owner.logoutOwnerSession(c)},life.signal);
    mounted.add(hub.viewer);
    const direct=req=>req.socket instanceof TLSSocket&&req.socket.encrypted===true&&req.socket.servername===url.hostname&&
      req.headers.host===url.host;
    const same=req=>(req.headers.origin===undefined||req.headers.origin===url.origin)&&
      (req.headers['sec-fetch-site']===undefined||['same-origin','none'].includes(req.headers['sec-fetch-site']));
    const identity=req=>{
      if(!live())return;const who=owner.readOwnerIdentity(req);
      if(who&&who.issuer===hub.realm.issuer&&typeof who.ownerId==='string'&&who.ownerId&&
        typeof who.sessionGeneration==='string'&&who.sessionGeneration&&Number.isSafeInteger(who.expiresAt)&&
        who.expiresAt>Date.now()&&live())return who;
    };
    // Only available to the trusted embedding host, never exposed by an HTTP endpoint.
    async function attachConnectivity(custodian){
      if(allowConnectivity!==true||!live()||attaching||side?.current()===true)return null;
      attaching=true;
      try{
        const {stageConnectivity}=await import('./connectivity-mount.mjs');
        if(!live())return null;
        const added=await stageConnectivity(hub,Object.freeze({signal:life.signal,live,
          readBrowser:identity,targetOptions:(...v)=>owner.targetOptions(...v),checkTarget:(...v)=>owner.checkTarget(...v)}),custodian);
        if(!added)return null;if(!live()||!added.current()){added.close();return null;}side=added;
        return Object.freeze({close:added.close});
      }catch{return null;}finally{attaching=false;}
    }
    async function handle(req,res){
      try{
        if(!live()||!direct(req)||!same(req))return reply(res,403);
        const p=req.url;
        if(['/owner/runner-approval/offer','/owner/runner-approval/options','/owner/runner-approval/assert','/owner/runner-approval/receipt'].includes(p)&&side?.current())return side.handle(req,res);
        if(p==='/owner/console'||p==='/owner/login'||p.startsWith('/owner/login/'))return login.handle(req,res);
        if(!['/owner/self','/owner/view/tasks'].includes(p))return reply(res,404);
        if(req.method!=='GET')return reply(res,405);

        const who=identity(req);if(!who)return reply(res,403);
        if(p==='/owner/self')return reply(res,200,JSON.stringify({scope:self,expiresAt:who.expiresAt,taskTitles:grant.scope===taskRead&&grant.ownerId===who.ownerId,...(allowConnectivity===true?{connectivity:side?.current()===true}:{})}));
        // A viewer delegation is separate from owner sign-in. Existing Viewer
        // policy limits rows before this second intersection with the grant.
        if(lease.grant.scope!==taskRead||lease.grant.ownerId!==who.ownerId)return reply(res,403);
        const rows=await readExistingViewerTaskTitles(hub.viewer,ids);
        const end=identity(req);if(!end||end.ownerId!==who.ownerId||end.sessionGeneration!==who.sessionGeneration||!Array.isArray(rows))return reply(res,403);
        const out=[];for(const v of rows){
          if(!v||!ids.has(pairKey(v.projectId,v.taskId)))continue;
          if(typeof v.title!=='string'||v.title.length>4096)return reply(res,403);
          out.push({projectId:v.projectId,taskId:v.taskId,title:v.title});
        }
        if(!live())return reply(res,403);
        if((req.headers.accept??'').split(',').some(x=>x.split(';')[0].trim()==='text/html'))return reply(res,200,list(out),'text/html; charset=utf-8');
        return reply(res,200,JSON.stringify({tasks:out}));
      }catch{if(!res.headersSent&&!res.destroyed)return reply(res,403);}
    }
    return Object.freeze({handle,close:stop,...(allowConnectivity===true?{attachConnectivity}:{})});
  }catch{stop();return null;}
}
