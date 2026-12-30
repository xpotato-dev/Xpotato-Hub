// Embedded launcher boundary only. The stock SEA launcher has no provider.
// A deployment host, never argv/env/headers, supplies one independently
// authenticated HTTPS ingress and the current owner and resident adapters.
import { startProtectedOwnerHost } from '../../apps/local-hub/protected-owner-host.mjs';
import { isComposedOwnerEnrollment, isComposedPilotMount } from './protected-owner-deployment.mjs';
import { createProtectedOwnerEnrollment } from '../../apps/local-hub/protected-owner-enrollment.mjs';

const used = new WeakSet(), starts=new WeakMap();
// One-use and bound to these exact runtime inputs; a copied provider cannot request the projection.
export function consumePilotRuntimeStart(proof,input) {
  if(!proof || starts.get(proof)!==input) return false;
  starts.delete(proof);return true;
}

export async function launchProtectedOwnerEntry({ dataPath, port, signal } = {}, provider) {
  if (!(signal instanceof AbortSignal) || !provider || typeof provider !== 'object' ||
      typeof provider.readHeld !== 'function' || typeof provider.isHeld !== 'function' ||
      typeof provider.mountOwner !== 'function') {
    throw new TypeError('Protected owner deployment provider required');
  }
  if (signal.aborted || used.has(provider)) return null;
  used.add(provider);
  let selected;
  try { selected = provider.readHeld(); } catch { return null; }
  if (selected?.dataPath !== undefined && selected.dataPath !== dataPath) return null;
  const pilot=isComposedPilotMount(provider,selected);
  const enrollment = selected?.owner?.enrollment;
  if (enrollment !== undefined && !isComposedOwnerEnrollment(provider,selected)) return null;
  if (selected?.signal instanceof AbortSignal) signal = AbortSignal.any([signal, selected.signal]);
  const origin = selected?.owner?.sessionConfiguration?.origin;
  const url = typeof origin === 'string' ? URL.parse(origin) : null;
  const held = () => {
    try { return !signal.aborted && provider.isHeld(selected) === true; } catch { return false; }
  };
  if (typeof selected?.owner?.resolveOwnerRequest !== 'function' ||
      typeof selected?.trustedObservation?.host?.intake?.resolveResidentPolicy !== 'function' ||
      !url || url.protocol !== 'https:' || url.origin !== origin || !held()) return null;

  const lifetime = new AbortController();
  let stopped = false, unmount, runtime, cleanupError;
  const stop = () => {
    if (stopped) return;
    stopped = true;
    lifetime.abort();
    signal.removeEventListener('abort', stop);
    try { unmount?.(); } catch (error) { cleanupError = error; }
  };
  signal.addEventListener('abort', stop, { once:true });
  const current = () => {
    if (!stopped && !held()) stop();
    return !stopped;
  };
  try {
    const startup = {
      dataPath, port, signal:lifetime.signal,
      owner: {...selected.owner, resolveOwnerRequest(request) {
        return current() ? selected.owner.resolveOwnerRequest(request) : null;
      }},
      trustedObservation: {
        ...selected.trustedObservation,
        host: { ...selected.trustedObservation?.host, intake: {
          ...selected.trustedObservation?.host?.intake,
          async resolveResidentPolicy(projectId) {
            if (!current()) return null;
            const policy = await selected.trustedObservation.host.intake.resolveResidentPolicy(projectId);
            return current() ? policy : null;
          },
        } },
      },
    };
    const proof=pilot ? Object.freeze({}) : undefined;
    if(proof) starts.set(proof,startup);
    try {runtime = await startProtectedOwnerHost(startup,proof);}
    finally {if(proof) starts.delete(proof);}
    if (!runtime || !current()) {
      stop();
      await runtime?.closed;
      return null;
    }
    // The host owns TLS and private browser-session bootstrap. These methods
    // cannot be attached to the ordinary Viewer or to a forwarded HTTP hop.
    const config = selected.owner.sessionConfiguration;
    const enroll = enrollment === undefined ? undefined : createProtectedOwnerEnrollment({
      configuration:enrollment, deployment:{issuer:config.issuer,origin,rpID:config.rpID},
      canEnroll:()=>current() && runtime.owner.canEnroll()===true && current(),
      signal:lifetime.signal,
    });
    const cleanup = provider.mountOwner(Object.freeze({
      origin,
      ...(pilot ? {held:current, readCurrentOwner:req=>current()?runtime.owner.readCurrentOwner(req):undefined, targetOptions:(...args)=>current()?runtime.owner.targetOptions(...args):undefined, checkTarget:(...args)=>current()?runtime.owner.checkTarget(...args):false} : {}),
      ...(enroll ? { enroll(req,res) {
        if (!current()) return res.writeHead(404,{'cache-control':'no-store'}).end();
        return enroll(req,res);
      } } : {}),
      begin: context => current() ? runtime.owner.begin(context) : undefined,
      async finish(context, assertion) {
        if (!current()) return;
        const session = await runtime.owner.finish(context, assertion);
        return current() ? session : undefined;
      },
      logout: context => runtime.owner.logout(context),
      readSelf(req, res) {
        if (!current() || req.socket?.encrypted !== true || req.headers?.host !== url.host ||
            req.url !== '/owner/self') {
          res.writeHead(403, {'cache-control':'no-store'}).end();
          return;
        }
        return runtime.owner.readSelf(req, res);
      },
    }), lifetime.signal);
    if (typeof cleanup !== 'function') throw new TypeError('Protected ingress teardown required');
    if (stopped) cleanup(); else unmount = cleanup;
    if (!current()) {
      stop();
      await runtime.closed;
      return null;
    }
    const closed = runtime.closed.finally(() => { stop(); if (cleanupError) throw cleanupError; });
    return Object.freeze({ viewer:runtime.viewer, closed,
      close:async () => { try { stop(); } finally { await closed; } },
      recordResidentBrief(request, input) {
        if (!current()) throw Object.assign(new Error('protected-host-unavailable'), {status:503});
        return runtime.recordResidentBrief(request, input);
      } });
  } catch (error) {
    try { stop(); } finally { await runtime?.closed; }
    throw error;
  }
}
