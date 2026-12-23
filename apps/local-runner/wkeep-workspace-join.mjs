// Pure comparison for an optional, pre-enrolled Wkeep allocator. Nothing
// returned here is a capability, a path, or permission to launch a process.
import { validId } from './protocol.mjs';

const key = (x) => typeof x === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/u.test(x);
const uuid = (x) => typeof x === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u.test(x);
const exact = (a, b, keys) => keys.every((k) => a[k] === b[k]);
const anchor = ['installId', 'hubId', 'workerPrincipal', 'managerPrincipal', 'scope', 'epoch',
  'rootId', 'poolId', 'ledgerId', 'fenceId'];
const physical = ['rootId', 'poolId', 'ledgerId', 'fenceId'];
const attempt = ['hubWorkId', 'attemptId'];

function snapshot(value, fields) {
  if (!value || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) return null;
  const d = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(d).length !== fields.length || !fields.every((k) => d[k] && Object.hasOwn(d[k], 'value'))) return null;
  return Object.fromEntries(fields.map((k) => [k, d[k].value]));
}

function result(state, reason) {
  return Object.freeze({ state, reason, preserve: true, executionPermitted: false, createLocalDirectory: false });
}

// Only intended for internal typed observations, not a wire protocol. Caller
// authentication, proof lifetimes and one-use consumption are separate from
// this pure function. It is intentionally not wired to Runner launch.
export function compareManagedWorkspace(selection, pinnedInstall, acknowledged, durable, heldUse) {
  try {
    const choice = snapshot(selection, ['mode', 'installId']);
    if (!choice || choice.mode !== 'wkeep' || !key(choice.installId)) return result('hold', 'not-selected');
    const p = snapshot(pinnedInstall, anchor);
    if (!p || p.installId !== choice.installId || !anchor.filter((k) => k !== 'epoch').every((k) => key(p[k]))
        || !/^[a-z0-9-]{1,64}$/u.test(p.scope) || !Number.isSafeInteger(p.epoch) || p.epoch < 1 || p.workerPrincipal === p.managerPrincipal
        || new Set(physical.map((k) => p[k])).size !== physical.length) return result('hold', 'installation-unproved');
    const h = snapshot(acknowledged, ['hubId', 'workerPrincipal', ...attempt, 'startedAt']);
    if (!h || !exact(h, p, ['hubId', 'workerPrincipal']) || !validId(h.hubWorkId) || !uuid(h.attemptId)
        || !Number.isSafeInteger(h.startedAt) || h.startedAt < 1) return result('hold', 'no-correlated-hub-start');
    const b = snapshot(durable, [...anchor, ...attempt, 'workId', 'requestId', 'childId', 'stage']);
    if (!b || !exact(b, p, anchor) || !exact(b, h, attempt) || b.workId !== 'hub-' + h.attemptId
        || b.requestId !== b.workId || b.stage !== 'bound-unresolved' || !key(b.childId)
        || physical.some((k) => p[k] === b.childId)) return result('hold', 'no-scoped-durable-binding');
    const t = snapshot(heldUse, [...anchor, ...attempt, 'workId', 'childId', 'purpose']);
    if (!t || !exact(t, p, anchor) || !exact(t, b, [...attempt, 'workId', 'childId'])
        || t.purpose !== 'use-existing-workspace') return result('hold', 'no-matching-held-child');
    return result('matched', 'live-handoff-check-still-required');
  } catch {
    return result('hold', 'unreadable-observation');
  }
}
