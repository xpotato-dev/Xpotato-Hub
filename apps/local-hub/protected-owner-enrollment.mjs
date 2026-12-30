import { randomBytes, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';
import { canonicalOwnerBootstrapScope, createOwnerBootstrapClaimStore } from './owner-bootstrap-claim.mjs';
import { generateRegistrationOptions, verifyRegistrationResponse } from './passkey-verifier-source.mjs';

const endpoint = '/owner/enroll';
const paths = new Set([endpoint, endpoint + '/options', endpoint + '/complete']);
const enrollmentWindow = 120_000;
const bodyLimit = 24_576;
const synchronous = fn => typeof fn === 'function' && !types.isAsyncFunction(fn) &&
  !types.isProxy(fn) && Object.getPrototypeOf(fn) !== Object.getPrototypeOf(async()=>{});
export function isOwnerEnrollmentConfiguration(value) {
  return !!value && ['readBrowser', 'consumeVerifiedConsent'].every(key => synchronous(value[key])) &&
    typeof value.ownerStoreLock?.requireDatabase === 'function';
}

const browserScript = String.raw`
const from64 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0));
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const out = document.getElementById('status');
const button = document.querySelector('button');
let retired = false;
let attempt;
function retire() {
  retired = true;
  button.disabled = true;
  attempt?.abort();
  out.textContent = 'Reload this page to check whether enrollment is still available.';
}
addEventListener('pagehide', retire);
addEventListener('pageshow', event => { if (event.persisted) retire(); });
async function post(path, obj, signal) {
  const resp = await fetch(path, {method:'POST', credentials:'same-origin', cache:'no-store', signal,
    headers:{'Content-Type':'application/json'}, body:JSON.stringify(obj)});
  if (!resp.ok) throw new Error('enrollment not available');
  return resp.status === 204 ? null : resp.json();
}
button.addEventListener('click', async () => {
  if (retired || attempt) return;
  attempt = new AbortController();
  const {signal} = attempt;
  button.disabled = true;
  out.textContent = 'Follow your browser’s passkey instructions.';
  try {
    if (!navigator.credentials?.create) throw new Error('unsupported passkeys');
    const o = await post('/owner/enroll/options', {}, signal);
    if (retired) return;
    o.challenge = from64(o.challenge);
    o.user.id = from64(o.user.id);
    o.excludeCredentials = (o.excludeCredentials || []).map(x=>({...x,id:from64(x.id)}));
    const k = await navigator.credentials.create({publicKey:o,signal});
    if (retired) return;
    if (!k) throw new Error('cancelled');
    const v = k.toJSON ? k.toJSON() : {
      id:k.id,rawId:b64(k.rawId),type:k.type,
      response:{clientDataJSON:b64(k.response.clientDataJSON),
        attestationObject:b64(k.response.attestationObject),
        transports:k.response.getTransports?.() || []},clientExtensionResults:k.getClientExtensionResults()
    };
    await post('/owner/enroll/complete', v, signal);
    if (retired) return;
    out.textContent = 'Passkey saved. Sign-in will be available after the host confirms it.';
  } catch { if (!retired) out.textContent = 'Enrollment was not confirmed. Reload to check its status before starting again.'; }
});
`;
async function jsonBody(req) {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '')) return undefined;
  const len = req.headers['content-length'];
  if (len !== undefined && (!/^\d+$/.test(len) || Number(len)>bodyLimit)) return undefined;
  const items=[];
  let length=0;
  for await (const part of req) {
    length+=part.length;
    if (length>bodyLimit) return undefined;
    items.push(part);
  }
  return JSON.parse(Buffer.concat(items).toString('utf8'));
}

// The same verified browser identity must be obtained from the real HTTPS request on every call.
// Its opaque receipt is supplied and spent by the independent host, never by HTTP input.
export function createProtectedOwnerEnrollment({ configuration, deployment, signal, canEnroll }) {
  const scope = canonicalOwnerBootstrapScope(deployment);
  if (!scope || !isOwnerEnrollmentConfiguration(configuration) ||
      !(signal instanceof globalThis.AbortSignal) || !synchronous(canEnroll)) throw new TypeError('Protected enrollment configuration required');
  const { readBrowser, consumeVerifiedConsent, ownerStoreLock }=configuration;
  const claims = createOwnerBootstrapClaimStore(ownerStoreLock,scope,undefined,
    ()=>Math.floor(performance.now()),consumeVerifiedConsent);
  const host = new URL(scope.origin).host;
  let pending, preparing=false;
  signal.addEventListener('abort',()=>{pending=undefined;},{once:true});
  const eligible = () => !signal.aborted && canEnroll()===true && !signal.aborted;
  const browser = req => {
    if (signal.aborted) return undefined;
    const verified=readBrowser(req,scope);
    if(types.isPromise(verified)){Promise.prototype.then.call(verified,undefined,()=>{});return undefined;}
    if (!verified || typeof verified !== 'object' || types.isProxy(verified)) return undefined;
    const fields=Object.getOwnPropertyDescriptors(verified);
    if (!fields.context || !Object.hasOwn(fields.context,'value') ||
        (fields.consentReceipt && !Object.hasOwn(fields.consentReceipt,'value'))) return undefined;
    const context=fields.context.value;
    if (!context || !['object','symbol'].includes(typeof context)) return undefined;
    const operation=fields.operation && Object.hasOwn(fields.operation,'value') && fields.operation.value;
    if (!operation || !['object','symbol'].includes(typeof operation)) return undefined;
    return {context,operation,consentReceipt:fields.consentReceipt?.value};
  };
  const reply=(res,status,body='',extra={})=>res.writeHead(status,{
    'cache-control':'no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff',
    'cross-origin-resource-policy':'same-origin','content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    ...extra,
  }).end(body);
  return async function enroll(req,res) {
    try {
      if (signal.aborted || !paths.has(req.url) || req.socket?.encrypted!==true ||
          req.headers.host!==host || (req.headers.origin!==undefined && req.headers.origin!==scope.origin) ||
          (req.headers['sec-fetch-site'] && !['same-origin','none'].includes(req.headers['sec-fetch-site']))) return reply(res,404);
      const page=req.url===endpoint;
      if(req.method!==(page?'GET':'POST')) return reply(res,405,'',{allow:page?'GET':'POST'});
      if(!page && req.headers.origin!==scope.origin) return reply(res,403);
      if(!eligible()) return reply(res,404);
      const initial=browser(req);
      if(!initial) return reply(res,404);
      if(page) {
        if(initial.consentReceipt==null) return reply(res,404);
        const nonce=randomBytes(18).toString('base64');
        const html='<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><title>Hub owner enrollment</title><h1>Set up an owner passkey</h1><button type=button aria-describedby=status>Create a passkey</button><p id=status role=status aria-atomic=true></p><script nonce="'+nonce+'">'+browserScript+'</script>';
        return reply(res,200,html,{'content-type':'text/html; charset=utf-8',
          'content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; connect-src 'self'; script-src 'nonce-"+nonce+"'"});
      }
      if(req.url===endpoint+'/options') {
        if(preparing || initial.consentReceipt==null ||
           (pending && performance.now()<pending.deadline)) return reply(res,409);
        preparing=true;
        try {
          pending=undefined;
          const body=await jsonBody(req);
          if(!body || Array.isArray(body) || typeof body!=='object' || Object.keys(body).length) return reply(res,400);
          const options=await generateRegistrationOptions({rpName:'Hub',rpID:scope.rpID,
            userID:randomBytes(32),userName:'Hub owner',attestationType:'none',
            timeout:enrollmentWindow,authenticatorSelection:{residentKey:'required',userVerification:'required'}});
          const current=browser(req);
          if(current?.context!==initial.context || current.operation!==initial.operation ||
             current.consentReceipt!==initial.consentReceipt || !eligible()) return reply(res,403);
          const claim=claims.issue(current.consentReceipt);
          if(!claim) return reply(res,403);
          pending={claim,challenge:options.challenge,context:current.context,operation:current.operation,deadline:performance.now()+enrollmentWindow};
          return reply(res,200,JSON.stringify(options),{'content-type':'application/json; charset=utf-8'});
        } finally { preparing=false; }
      }
      const attempt=pending;
      if(!attempt || attempt.context!==initial.context || attempt.operation!==initial.operation) return reply(res,403);
      pending=undefined;
      const response=await jsonBody(req);
      if(!response || performance.now()>=attempt.deadline) return reply(res,403);
      // Registration is server-verified, including required UV and the exact held RP/origin.
      const client=JSON.parse(Buffer.from(response.response?.clientDataJSON??'', 'base64url').toString('utf8'));
      if(client.crossOrigin===true || client.topOrigin!==undefined) return reply(res,403);
      const verification=await verifyRegistrationResponse({response,expectedChallenge:attempt.challenge,
        expectedOrigin:scope.origin,expectedRPID:scope.rpID,requireUserVerification:true});
      const credential=verification.registrationInfo?.credential;
      const current=browser(req);
      if(!verification.verified || !credential || current?.context!==attempt.context ||
          current.operation!==attempt.operation || !eligible() ||
          performance.now()>=attempt.deadline) return reply(res,403);
      const saved=claims.consume(attempt.claim,scope,insert=>insert({
        id:credential.id,version:randomUUID(),publicKey:credential.publicKey,counter:credential.counter,
      }));
      return reply(res,saved?204:403);
    } catch { return reply(res,403); }
  };
}
