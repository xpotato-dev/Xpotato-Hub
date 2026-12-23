import { randomUUID } from 'node:crypto';
import { types } from 'node:util';
import { normalizeResearchAggregate } from '../../packages/hub-contracts/research-evidence-summary.mjs';
import { createOwnerSession, parseOwnerSessionConfiguration } from './owner-session.mjs';
import { createOwnerCapacityReadModel, projectOwnerCapacityHint, ownerCapacityHintIsCurrent } from './domain/endpoint-capacity-display.mjs';
import { pinnedOwnerId, canonicalOwnerBootstrapScope, createOwnerBootstrapClaimStore } from './owner-bootstrap-claim.mjs';

const scopeId=value=>typeof value==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{1,99}$/u.test(value);
function coarseAggregate(value,taskId,runId) {
  if(value?.taskId!==taskId || value.runId!==runId || value.state!=='pending-verification' ||
    value.kind!=='research-evidence-v1') return null;
  const record=normalizeResearchAggregate(value.aggregate);
  if(!record) return null;
  // Never serialize the callback object or any receipt/provenance metadata.
  const {unit,count,minimumMilliunits,maximumMilliunits,meanMilliunits}=record;
  return {unit,count,minimumMilliunits,maximumMilliunits,meanMilliunits};
}

function readPin(reader, scope) {
  try {
    const pin = reader(scope);
    if (pin === null) return null;
    if (types.isPromise(pin)) {
      Promise.prototype.then.call(pin, undefined, () => {});
      return;
    }
    if (!pin || typeof pin !== 'object' || types.isProxy(pin) ||
        ![Object.prototype, null].includes(Object.getPrototypeOf(pin))) return;
    const fields = Object.getOwnPropertyDescriptors(pin);
    if (Reflect.ownKeys(fields).length !== 2 ||
        !['credentialId', 'version'].every(key => Object.hasOwn(fields, key) &&
          Object.hasOwn(fields[key], 'value'))) return;
    const credentialId = fields.credentialId.value;
    const version = fields.version.value;
    if (typeof credentialId === 'string' && /^[A-Za-z0-9_-]+$/u.test(credentialId) &&
        typeof version === 'string' && version.length && !version.includes('\0')) return { credentialId, version };
  } catch { /* fail closed */ }
}

function createPinnedOwnerHolder(configuration, scope, readPinnedOwner) {
  const { verifyIngress, readOwnerCredential, updateOwnerCounter } = configuration;
  let bound;
  let hasBound = false;
  let stopped = false;

  function clear(binding) {
    if (bound !== binding) return;
    bound = undefined;
    binding?.session.stop();
  }

  function stop() {
    stopped = true;
    clear(bound);
  }

  function matchingCredential(pin, credentialScope) {
    if (stopped || !pin) return;
    try {
      const credential = readOwnerCredential(credentialScope);
      const { publicKey, counter } = credential ?? {};
      if (!stopped && credential?.id === pin.credentialId && credential.version === pin.version &&
          types.isUint8Array(publicKey) && publicKey.length &&
          Number.isInteger(counter) && counter >= 0 && counter <= 0xffffffff) {
        return credential;
      }
    } catch { /* fail closed */ }
  }

  function currentCredential(binding) {
    if (stopped || bound !== binding) return;
    const pin = readPin(readPinnedOwner, scope);
    const { anchor } = binding;
    const credential = bound === binding && pin?.credentialId === anchor.credentialId && pin.version === anchor.version
      ? matchingCredential(pin, anchor.scope) : undefined;
    if (stopped || bound !== binding) return;
    if (!credential) {
      clear(binding);
      return;
    }
    hasBound = true;
    return credential;
  }

  function begin(context) {
    if (stopped) return;
    const previous = bound;
    const pin = readPin(readPinnedOwner, scope);
    if (stopped || previous !== bound) return;
    if (!pin) {
      if (previous) clear(previous);
      return;
    }
    // A fresh, explicit login after an independent rotation may start under the
    // new pin. A previous challenge/session can never finish under its replacement.
    if (previous && (previous.anchor.credentialId !== pin.credentialId || previous.anchor.version !== pin.version)) {
      clear(previous);
      if (stopped || bound) return;
    }
    if (!bound) {
      const credentialScope = Object.freeze({ ...scope, credentialId: pin.credentialId });
      const binding = { anchor: { ...pin, scope: credentialScope } };
      const readCredential = () => currentCredential(binding);
      binding.session = createOwnerSession({
        ...configuration, credentialId: pin.credentialId,
        verifyIngress: context => readCredential() ? verifyIngress(context) : undefined,
        readOwnerCredential: readCredential,
        updateOwnerCounter(update) {
          if (!readCredential()) return false;
          return updateOwnerCounter(update);
        },
      });
      bound = binding;
    }
    const binding = bound;
    const challenge = binding.session.begin(context);
    return currentCredential(binding) ? challenge : undefined;
  }

  // The private receiver reads the same verified session and independently pinned credential as ownerSelf.
  const generations = new WeakMap();
  function readIdentity(context, sessionId) {
    const binding = bound;
    if (!binding) return;
    const self = binding.session.read(context, sessionId);
    if (!self || self.scope !== 'owner.self.read' || !currentCredential(binding)) return;
    const { credentialId, version } = binding.anchor;
    const ownerId = pinnedOwnerId(scope, credentialId, version);
    let gen = generations.get(context);
    if (gen?.sessionId !== sessionId) {
      gen = { sessionId, id:randomUUID() };
      generations.set(context, gen);
    }
    return Object.freeze({issuer:scope.issuer, ownerId, sessionGeneration:gen.id, expiresAt:self.expiresAt});
  }

  return Object.freeze({
    readIdentity, begin,
    approvalOptions(ctx,sid,challenge,ttl){return bound?.session.approvalOptions(ctx,sid,challenge,ttl);},
    checkApproval(ctx,sid,challenge,response,held){return bound?.session.checkApproval(ctx,sid,challenge,response,held);},
    async finish(context, input) {
      const binding = bound;
      if (!binding) return;
      const sessionId = await binding.session.finish(context, input);
      return currentCredential(binding) ? sessionId : undefined;
    },
    read(context, sessionId) {
      const binding = bound;
      if (!binding) return;
      const self = binding.session.read(context, sessionId);
      return currentCredential(binding) ? self : undefined;
    },
    logout(context) {
      bound?.session.logout(context);
    },
    stop,
    canEnroll() {
      if (bound) {
        currentCredential(bound);
        return false;
      }
      // Losing the session does not reopen initial enrollment.
      return !stopped && !hasBound && readPin(readPinnedOwner, scope) === null &&
        !stopped && !hasBound && !bound;
    },
  });
}

// Separable composition. The installer must supply a separately protected
// ingress, pinned operator verifier and protected stores. Normal CLI/SEA
// and the Tailnet viewer do not call this initializer or expose these methods.
export function createProtectedOwnerServices(input) {
  return buildOwnerServices(input, false);
}

// Not a write or workflow authority. Only for trusted server-side composition.
export function createPinnedOwnerIdentityServices(input) {
  return buildOwnerServices(input, true);
}

// Private protected host only: readSelf/capacity and identity share one pinned holder.
export function createPilotBoundOwnerServices(input) {
  if (typeof input?.readPinnedOwner !== 'function' || input.bootstrap !== undefined || input.researchPreview !== undefined)
    throw new TypeError('Existing pinned owner service required');
  return buildOwnerServices(input,'with-existing-reads');
}

function buildOwnerServices({
  sessionConfiguration, resolveOwnerRequest, bootstrap, researchPreview, readPinnedOwner, ownerCapacity,
} = {}, identityProjection) {
  if (identityProjection === true && (typeof readPinnedOwner !== 'function' || bootstrap !== undefined ||
      researchPreview !== undefined || ownerCapacity !== undefined)) throw new TypeError('Pinned identity only');
  if (typeof resolveOwnerRequest !== 'function' || types.isAsyncFunction(resolveOwnerRequest)) {
    throw new TypeError('Verified owner request resolver required');
  }
  if (bootstrap === undefined && researchPreview!==undefined && (!researchPreview ||
      typeof researchPreview.readTask!=='function' || typeof researchPreview.readAggregate!=='function')) {
    throw new TypeError('Protected research preview callbacks required');
  }
  const pinned = readPinnedOwner !== undefined;
  if (pinned && (typeof readPinnedOwner !== 'function' || types.isAsyncFunction(readPinnedOwner))) {
    throw new TypeError('Synchronous owner pin reader required');
  }
  // Only the explicit pinned read-only host supplies this input. It cannot
  // make enrollment, workflow authority or normal Viewer access available.
  if (ownerCapacity !== undefined && (!pinned || bootstrap !== undefined)) {
    throw new TypeError('Pinned protected capacity ingress required');
  }
  const capacityReadModel = ownerCapacity === undefined ? undefined : createOwnerCapacityReadModel(ownerCapacity);
  let verifiedScope, session, expectedOrigin;
  if (bootstrap !== undefined) {
    if (!bootstrap || typeof bootstrap !== 'object' || types.isProxy(bootstrap)) {
      throw new TypeError('Independently verified bootstrap consent required');
    }
    const deployment = Object.getOwnPropertyDescriptor(bootstrap, 'deployment');
    verifiedScope = deployment && Object.hasOwn(deployment, 'value') &&
      canonicalOwnerBootstrapScope(deployment.value);
    if (!verifiedScope) throw new TypeError('Owner session and bootstrap scope mismatch');
  }
  if (bootstrap !== undefined || pinned) {
    if (!sessionConfiguration || typeof sessionConfiguration !== 'object' ||
        types.isProxy(sessionConfiguration) ||
        ![Object.prototype, null].includes(Object.getPrototypeOf(sessionConfiguration))) {
      throw new TypeError('Owner session and bootstrap scope mismatch');
    }
    const fields = Object.getOwnPropertyDescriptors(sessionConfiguration);
    if (!Reflect.ownKeys(fields).every(key => Object.hasOwn(fields[key], 'value')) ||
        !['issuer', 'origin', 'rpID'].every(key => Object.hasOwn(fields, key) &&
          (!verifiedScope || fields[key].value === verifiedScope[key]))) {
      throw new TypeError('Owner session and bootstrap scope mismatch');
    }
    const snapshot = Object.freeze(Object.fromEntries(Reflect.ownKeys(fields).map(key => [key, fields[key].value])));
    expectedOrigin = snapshot.origin;
    if (pinned) {
      const configuration = parseOwnerSessionConfiguration(snapshot, true);
      const { issuer, origin, rpID } = configuration;
      const scope = verifiedScope ?? canonicalOwnerBootstrapScope({ issuer, origin, rpID });
      if (!scope) throw new TypeError('Invalid pinned owner session configuration');
      session = createPinnedOwnerHolder(configuration, scope, readPinnedOwner);
    } else {
      session = createOwnerSession(snapshot);
    }
  } else {
    session = createOwnerSession(sessionConfiguration);
    expectedOrigin = sessionConfiguration.origin;
  }
  if (bootstrap !== undefined && (typeof bootstrap.consumeVerifiedConsent !== 'function' ||
      types.isAsyncFunction(bootstrap.consumeVerifiedConsent))) {
    throw new TypeError('Independently verified bootstrap consent required');
  }
  if (bootstrap !== undefined && researchPreview!==undefined && (!researchPreview || typeof researchPreview.readTask!=='function' ||
      typeof researchPreview.readAggregate!=='function')) throw new TypeError('Protected research preview callbacks required');
  const claims = bootstrap === undefined ? null : createOwnerBootstrapClaimStore(
    bootstrap.ownerStoreLock, verifiedScope, undefined, bootstrap.monotonicNow,
    bootstrap.consumeVerifiedConsent);
  const headers = { 'cache-control':'no-store', 'content-type':'application/json; charset=utf-8',
    'x-content-type-options':'nosniff', 'referrer-policy':'no-referrer',
    'content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'" };

  const reply=(res,status,body='',extra={})=>{res.writeHead(status,{...headers,...extra});res.end(body);};
  const sameOrigin=req=>(req.headers.origin===undefined || req.headers.origin===expectedOrigin) &&
    (!req.headers['sec-fetch-site'] || ['same-origin','none'].includes(req.headers['sec-fetch-site']));
  function authenticate(req) {
    const resolved=resolveOwnerRequest(req);
    if(types.isPromise(resolved)){Promise.prototype.then.call(resolved,undefined,()=>{});return null;}
    if(resolved?.origin!==expectedOrigin) return null;
    const self=session.read(resolved.context,resolved.sessionId);
    return self ? {context:resolved.context,sessionId:resolved.sessionId,self} : null;
  }
  function ownerSelf(req,res) {
    if (req.method!=='GET') return reply(res,405,'', {allow:'GET'});
    // An absent Origin on a same-origin navigation is allowed only because
    // the transport resolver independently binds the effective HTTPS origin.
    if (!sameOrigin(req)) return reply(res,403);
    try {
      const owner=authenticate(req);
      if (!owner) return reply(res,403);
      const tlsOwnerSelf = capacityReadModel && req.socket?.encrypted === true &&
        req.headers.host === new URL(expectedOrigin).host && req.url === '/owner/self';
      let hint = tlsOwnerSelf
        ? projectOwnerCapacityHint(req, capacityReadModel, owner, authenticate) : undefined;
      // A provider/read callback can coincide with session or deployment
      // loss. In that case the response does not retain even stale owner.self.
      if (tlsOwnerSelf) {
        const current = authenticate(req);
        if (!current || current.context !== owner.context || current.sessionId !== owner.sessionId ||
            current.self.expiresAt !== owner.self.expiresAt) return reply(res,403);
        if (!ownerCapacityHintIsCurrent(capacityReadModel, hint)) hint = undefined;
      }
      return reply(res,200,JSON.stringify(hint ? {...owner.self,ownerCapacityHint:hint} : owner.self));
    } catch {return reply(res,403);}
  }

  // Optional protected host only. Selection/authorization and verified
  // aggregate are provided by trusted host callbacks, never by HTTP input.
  async function ownerResearchPreview(req,res) {
    if (req.method!=='GET') return reply(res,405,'',{allow:'GET'});
    if (!sameOrigin(req) || req.url?.includes('?')) return reply(res,403);
    try {
      const owner=authenticate(req);
      if(!owner) return reply(res,403);
      const context=Object.freeze({context:owner.context,self:owner.self});
      const current=()=> {
        const active=authenticate(req);
        return active?.context===owner.context && active?.sessionId===owner.sessionId;
      };
      const selected=await researchPreview.readTask(context);
      if(!current()) return reply(res,403);
      const taskId=selected?.taskId,runId=selected?.runId;
      if(!scopeId(taskId) || !scopeId(runId)) return reply(res,204);
      const output=await researchPreview.readAggregate(taskId,context);
      if(!current()) return reply(res,403);
      const latest=await researchPreview.readTask(context);
      if(!current()) return reply(res,403);
      const aggregate=latest?.taskId===taskId && latest.runId===runId
        ? coarseAggregate(output,taskId,runId) : null;
      return aggregate ? reply(res,200,JSON.stringify({taskId,kind:'research-evidence-v1',
        state:'pending-verification',aggregate})) : reply(res,204);
    } catch {return reply(res,403);}
  }

  return Object.freeze({
    ...(identityProjection === 'with-existing-reads' ? {
      targetOptions(req,challenge,ttl){const b=sameOrigin(req)&&authenticate(req);return b?session.approvalOptions(b.context,b.sessionId,challenge,ttl):undefined;},
      checkTarget(req,challenge,response,held){const b=sameOrigin(req)&&authenticate(req);return b?session.checkApproval(b.context,b.sessionId,challenge,response,held):false;},
    } : {}),
    ...(identityProjection ? {readOwnerIdentity(req) {
      try {
        if (!sameOrigin(req)) return;
        const r = resolveOwnerRequest(req);
        if (r?.origin !== expectedOrigin || !r.context) return;
        return session.readIdentity(r.context, r.sessionId);
      } catch { return undefined; }
    }} : {}),
    ownerSelf,...(researchPreview!==undefined ? {ownerResearchPreview} : {}),beginOwnerSession:session.begin, finishOwnerSession:session.finish,
    logoutOwnerSession:session.logout, stopOwnerSessions:session.stop,
    canEnrollOwner: () => pinned && session.canEnroll(),
    issueBootstrap: receipt=>claims && (!pinned || session.canEnroll()) ? claims.issue(receipt) : undefined,
    consumeBootstrap: (claim,recipient,writeCredential)=>claims && (!pinned || session.canEnroll())
      ? claims.consume(claim,recipient,writeCredential) : false,
  });
}
