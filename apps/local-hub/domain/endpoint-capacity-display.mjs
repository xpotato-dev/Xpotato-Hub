import { types } from 'node:util';
import { validId } from '../../local-runner/protocol.mjs';

const wireSchema = 'endpoint-observation.capacity.v1';
const scopePattern = /^[a-f0-9]{32}$/u;
const maxDateMs = 8.64e15;
const readModels = new WeakMap();
const issuedHints = new WeakMap();

const record = value => value !== null && typeof value === 'object' &&
  !Array.isArray(value) && !types.isProxy(value);
const whole = value => Number.isSafeInteger(value) && value >= 0;
const asyncFunctionPrototype = Object.getPrototypeOf(async()=>{});
export const isSynchronousCapacityReader = callback => typeof callback === 'function' &&
  !types.isProxy(callback) && !types.isAsyncFunction(callback) && Object.getPrototypeOf(callback) !== asyncFunctionPrototype;

function completed(value) {
  if (types.isPromise(value)) {
    Promise.prototype.then.call(value, undefined, () => {});
    return undefined;
  }
  return value;
}

// Private deployment inputs; neither callback is read from HTTP. The request
// is the exact authenticated TLS owner request, not a forwarded Viewer hop.
// Both readers are synchronous read-only lookups; no probe or launch occurs.
export function createOwnerCapacityReadModel({
  selectScope, readProjection, clock = Date.now,
} = {}) {
  if (![selectScope, readProjection, clock].every(isSynchronousCapacityReader)) {
    throw new TypeError('Synchronous protected capacity read inputs required');
  }
  const model = Object.freeze({});
  readModels.set(model, { selectScope, readProjection, clock });
  return model;
}

function ownerExpiry(owner, nowMs) {
  const self = owner?.self;
  return self?.scope === 'owner.self.read' && whole(self.expiresAt) &&
    self.expiresAt > nowMs && self.expiresAt <= maxDateMs ? self.expiresAt : undefined;
}

function selectedScope(value) {
  if (!record(value)) return undefined;
  const fields = Object.getOwnPropertyDescriptors(value);
  const keys = ['endpointId', 'expectedScopeRef', 'binding', 'registrationCurrent', 'certificateExpiresAtMs'];
  if (!keys.every(key => fields[key] && Object.hasOwn(fields[key], 'value'))) return undefined;
  const selected = Object.fromEntries(keys.map(key => [key, fields[key].value]));
  const { endpointId, expectedScopeRef, binding, registrationCurrent, certificateExpiresAtMs } = selected;
  // A binding is a private host identity, never a request string or wire field.
  return validId(endpointId) && typeof expectedScopeRef === 'string' && scopePattern.test(expectedScopeRef) &&
    (typeof binding === 'symbol' || record(binding)) && registrationCurrent === true &&
    whole(certificateExpiresAtMs) && certificateExpiresAtMs <= maxDateMs ? selected : undefined;
}

function data(values, keys) {
  if (!record(values)) return undefined;
  const descriptors = Object.getOwnPropertyDescriptors(values);
  if (!keys.every(key => descriptors[key] && Object.hasOwn(descriptors[key], 'value'))) return undefined;
  return Object.fromEntries(keys.map(key => [key, descriptors[key].value]));
}

function capacityData(projected) {
  const envelope = data(projected, ['status', 'observation']);
  return envelope?.status === 'fresh' ? data(envelope.observation,
    ['schema', 'scope', 'scope_ref', 'observed_at', 'expires_at', 'available_bytes']) : undefined;
}

function publicHint(o, expectedScopeRef, nowMs, verifiedOwnerExpiry) {
  if (!o) return undefined;
  if (o.schema !== wireSchema || o.scope !== 'selected-local' || o.scope_ref !== expectedScopeRef ||
      !whole(o.observed_at) || !whole(o.expires_at) || o.expires_at <= o.observed_at ||
      o.expires_at - o.observed_at > 3600 || !whole(o.available_bytes) ||
      o.expires_at > Math.floor(maxDateMs / 1000) || o.observed_at > Math.floor(nowMs / 1000)) return undefined;
  const expiresAtMs = Math.min(verifiedOwnerExpiry, o.expires_at * 1000);
  if (expiresAtMs <= nowMs) return undefined;
  return { availableBytes: o.available_bytes, expiresAtMs };
}

// authenticate and initialOwner come from the existing owner service, never
// from a mock response, a header, a request query or a public Viewer API.
export function projectOwnerCapacityHint(req, model, initialOwner, authenticate) {
  const reader = readModels.get(model);
  if (!reader || req?.method !== 'GET') return undefined;
  try {
    const before = reader.clock();
    if (!whole(before) || before > maxDateMs) return undefined;
    const initialExpiry = ownerExpiry(initialOwner, before);
    if (initialExpiry === undefined) return undefined;
    const sameOwner = (current, time) => current?.context === initialOwner.context &&
      current?.sessionId === initialOwner.sessionId && ownerExpiry(current, time) === initialExpiry;
    const selected = selectedScope(completed(reader.selectScope(req, initialOwner.context)));
    if (!selected || selected.certificateExpiresAtMs <= before) return undefined;

    const projection = capacityData(completed(reader.readProjection(Object.freeze({
      endpointId: selected.endpointId, expectedScopeRef: selected.expectedScopeRef,
      nowSeconds: Math.floor(before / 1000),
    }))));
    const after = reader.clock();
    if (!whole(after) || after < before || after > maxDateMs ||
        !sameOwner(authenticate(req), after)) return undefined;

    // Re-read the current registration after revalidating the owner. The
    // stable private binding identifies this particular registration generation.
    const current = selectedScope(completed(reader.selectScope(req, initialOwner.context)));
    if (!current || current.binding !== selected.binding || current.endpointId !== selected.endpointId ||
        current.expectedScopeRef !== selected.expectedScopeRef ||
        current.certificateExpiresAtMs !== selected.certificateExpiresAtMs) return undefined;
    const final = reader.clock();
    const viewDeadline = Math.min(initialExpiry, current.certificateExpiresAtMs);
    if (!whole(final) || final < after || final >= viewDeadline ||
        !sameOwner(authenticate(req), final)) return undefined;
    const hint = publicHint(projection, current.expectedScopeRef, final, viewDeadline);
    if (hint) issuedHints.set(hint, { model, at:final });
    return hint;
  } catch {
    // Unavailable, stale or rejected authority is not zero capacity.
    return undefined;
  }
}

// Verify against the same trusted clock after the outer service has finished
// revalidating the owner, at the response boundary. Do not extend a hint if
// the clock moved back since projection.
export function ownerCapacityHintIsCurrent(model, hint) {
  const issued = issuedHints.get(hint);
  if (!issued || issued.model !== model) return false;
  try {
    const now = readModels.get(model).clock();
    return whole(now) && now >= issued.at && now < hint.expiresAtMs;
  } catch { return false; }
}
