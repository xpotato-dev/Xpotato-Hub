import test from 'node:test';
import assert from 'node:assert/strict';
import { compareManagedWorkspace as compare } from './wkeep-workspace-join.mjs';

// These are already-normalized SYNTHETIC observations. This file tests the
// comparer, not the existence or authenticity of a Hub/OS/manager grant.
const p = Object.freeze({ installId: 'wk1', hubId: 'hub-one', workerPrincipal: 'user-a',
  managerPrincipal: 'manager-a', scope: 'one', epoch: 4, rootId: 'vol:10', poolId: 'vol:11',
  ledgerId: 'vol:12', fenceId: 'vol:13' });
const c = { mode: 'wkeep', installId: p.installId };
const h = { hubId: p.hubId, workerPrincipal: p.workerPrincipal, hubWorkId: 'work', attemptId: 'a5b41dd2-5fc9-4af4-a306-510867dd8611', startedAt: 10 };
const workId = 'hub-' + h.attemptId;
const common = { ...p, hubWorkId: h.hubWorkId, attemptId: h.attemptId, workId, childId: 'vol:15' };
const b = { ...common, requestId: workId, stage: 'bound-unresolved' };
const t = { ...common, purpose: 'use-existing-workspace' };
const call = (vals) => compare(...[c, p, h, b, t].map((v, i) => Object.hasOwn(vals, i) ? vals[i] : v));
const check = (r, state) => {
  assert.equal(r.state, state); assert.equal(r.executionPermitted, false);
  assert.equal(r.createLocalDirectory, false); assert.equal(r.preserve, true);
  assert.deepEqual(Object.keys(r).sort(), ['createLocalDirectory','executionPermitted','preserve','reason','state']);
};
test('two permissions cannot substitute for each other or for the held child', () => {
  check(call({}), 'matched');
  for (let i = 0; i < 5; ++i) check(call({ [i]: undefined }), 'hold');
  check(call({ 2: b }), 'hold'); check(call({ 3: h }), 'hold');
  check(call({ 4: { ...t, purpose: 'inspect-only' } }), 'hold');
});
test('each pinned endpoint/physical object and both Hub identifiers must match independently', () => {
  for (const k of Object.keys(p)) {
    const v = k === 'epoch' ? 5 : 'other';
    check(call({ 3: { ...b, [k]: v } }), 'hold');
    check(call({ 4: { ...t, [k]: v } }), 'hold');
  }
  for (const k of ['hubWorkId','attemptId','workId','childId']) check(call({ 4: { ...t, [k]: 'other' } }), 'hold');
  check(call({ 3: { ...b, hubWorkId: 'another' } }), 'hold');
  check(call({ 3: { ...b, requestId: 'else' } }), 'hold');
  check(call({ 3: { ...b, stage: 'reserved-unresolved' } }), 'hold');
  check(call({ 1: { ...p, managerPrincipal: p.workerPrincipal } }), 'hold');
});
test('untrusted flags, path selection, guessed names and missing start cannot supply a receipt', () => {
  check(call({ 0: { mode: 'wkeep', rootPath: '/tmp/other' } }), 'hold');
  check(call({ 3: { ...b, verified: true } }), 'hold');
  check(call({ 3: { ...b, childId: p.poolId }, 4: { ...t, childId: p.poolId } }), 'hold');
  check(call({ 2: { ...h, startedAt: null } }), 'hold');
  check(call({ 2: { ...h, attemptId: 'last' } }), 'hold');
  let invoked=false;
  const bad={ ...b }; Object.defineProperty(bad, 'childId',{ enumerable:true, get(){invoked=true;return t.childId;} });
  check(call({3:bad}), 'hold'); assert.equal(invoked,false);
});
