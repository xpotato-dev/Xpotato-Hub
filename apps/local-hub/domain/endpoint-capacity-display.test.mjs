import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import vm from 'node:vm';
import { createOwnerCapacityReadModel, projectOwnerCapacityHint } from './endpoint-capacity-display.mjs';
import { createServer } from '../server.mjs';
import { writeData } from '../storage/store.mjs';

const path = '/api/local/runner-management';
const endpointId = 'capacity-endpoint';
const ref = 'a'.repeat(32);
const now = 100_000;
const readRequest = Object.freeze({ method: 'GET' });
const capacity = value => ({ status: 'fresh', observation: {
  schema: 'endpoint-observation.capacity.v1', scope: 'selected-local', scope_ref: ref,
  observed_at: 99, expires_at: 110, available_bytes: value,
} });

function fixture(overrides = {}) {
  const context = {};
  let allowed = true, sessionId = 'private-fixture-session';
  let scope = { endpointId, expectedScopeRef: ref, binding: {}, registrationCurrent: true,
    certificateExpiresAtMs: 107_000 };
  let time = now, ownerUntil = 105_000, projection = capacity(4096);
  const reads = [];
  const authenticate = req => allowed && req === readRequest
    ? { context, sessionId, self:{ scope:'owner.self.read', expiresAt:ownerUntil } } : null;
  const options = {
    selectScope(req, ownerContext) {
      assert.equal(req, readRequest);
      assert.equal(ownerContext, context);
      return scope;
    },
    readProjection(binding) { reads.push(binding); return projection; },
    clock() { return time; },
    ...overrides,
  };
  const model = createOwnerCapacityReadModel(options);
  return { project: () => projectOwnerCapacityHint(readRequest, model, authenticate(readRequest), authenticate), reads,
    deny() { allowed = false; }, setProjection(value) { projection = value; },
    setTime(value) { time = value; }, setScope(value) { scope = { ...scope, ...value }; },
    setSessionId(value) { sessionId = value; }, setOwnerUntil(value) { ownerUntil = value; } };
}

test('protected projection emits only two display fields and preserves observed zero', () => {
  const f = fixture();
  f.setProjection({ ...capacity(0), ignoredPath: '/private', authorization: true });
  assert.deepEqual(f.project(), { availableBytes:0, expiresAtMs:105_000 });
  assert.deepEqual(f.reads, [{ endpointId, expectedScopeRef:ref, nowSeconds:100 }]);
  assert.equal(projectOwnerCapacityHint(readRequest, {}, {}, () => null), undefined);
});

test('no owner or current selected registration means no cache read', () => {
  for (const fields of [{ registrationCurrent:false }, { registrationCurrent:undefined },
    { certificateExpiresAtMs:undefined }, { certificateExpiresAtMs:now }, { certificateExpiresAtMs:now-1 },
    { binding:'untrusted' }, { endpointId:'../bad' }]) {
    const f = fixture();
    f.setScope(fields);
    assert.equal(f.project(), undefined);
    assert.deepEqual(f.reads, []);
  }
  const missing = fixture();
  missing.deny();
  assert.equal(missing.project(), undefined);
  assert.deepEqual(missing.reads, []);
  const short = fixture();
  short.setScope({ certificateExpiresAtMs:102_000 });
  assert.deepEqual(short.project(), {availableBytes:4096, expiresAtMs:102_000});
});

test('wrong scope, stale, future, expired, missing, negative and unsafe byte fields never project', () => {
  const f = fixture();
  for (const candidate of [
    undefined, capacity(null), capacity(-1), capacity(Number.MAX_SAFE_INTEGER+1), capacity('4096'),
    { ...capacity(4096), status:'stale' }, { ...capacity(4096), status:'unknown' },
    ...[
      { schema:'unknown.v1' }, { scope:'network' }, { scope_ref:'b'.repeat(32) },
      { observed_at:101 }, { expires_at:100 }, { expires_at:3700 },
    ].map(override => ({status:'fresh', observation:{...capacity(4096).observation,...override}})),
  ]) {
    f.setProjection(candidate);
    assert.equal(f.project(), undefined);
  }
  const observation = capacity(4096).observation;
  let accessed = false;
  Object.defineProperty(observation, 'available_bytes', {get() { accessed=true; return 4096; }});
  f.setProjection({status:'fresh', observation});
  assert.equal(f.project(), undefined);
  assert.equal(accessed, false);
});

test('denies revoked, switched-session, moved, rebound and expired ownership after cache read', () => {
  for (const invalidate of [
    f => f.deny(), f => f.setSessionId('different-session-at-same-expiry'),
    f => f.setScope({binding:{}}), f => f.setScope({registrationCurrent:false}),
    f => f.setScope({expectedScopeRef:'b'.repeat(32)}), f => f.setScope({endpointId:'other-endpoint'}),
    f => f.setOwnerUntil(108_000), f => f.setTime(105_000),
  ]) {
    const f = fixture({readProjection() { invalidate(f); return capacity(4096); }});
    assert.equal(f.project(), undefined);
  }
  const promise = fixture({readProjection() { return Promise.reject(new Error('not a snapshot')); }});
  assert.equal(promise.project(), undefined);
  assert.throws(() => createOwnerCapacityReadModel({async selectScope() {}, readProjection() {}}),
    /Synchronous protected/u);
});

test('ordinary management HTTP cannot use the retired opt-in or return a capacity number', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'hub-nbeat-capacity-view-'));
  t.after(() => rm(dir,{recursive:true,force:true}));
  const dataPath = join(dir,'tasks.json'), runnerSnapshotPath = join(dir,'runner.sqlite');
  const stamp = new Date().toISOString();
  await writeData(dataPath,{schemaVersion:1,revision:1,seededAt:stamp,updatedAt:stamp,
    sourceNote:'fixture',sourceThread:null,tasks:[],history:[]});
  const db = new DatabaseSync(runnerSnapshotPath);
  db.exec('CREATE TABLE runners (runner TEXT PRIMARY KEY, state TEXT, cert_until INTEGER); '+
    'CREATE TABLE tasks (work_id TEXT PRIMARY KEY, runner TEXT, started_at INTEGER, completed_at INTEGER, brief TEXT);');
  db.prepare('INSERT INTO runners VALUES (?,?,?)').run(endpointId,'active',Date.now()+86_400_000);
  db.close();
  const [before,files] = await Promise.all([readFile(runnerSnapshotPath),readdir(dir)]);
  const reader = createOwnerCapacityReadModel({selectScope(){assert.fail('must not query scope');},
    readProjection(){assert.fail('must not read capacity');}});
  const hub = createServer(dataPath,{runnerSnapshotPath,ownerCapacityReadModel:reader,
    readEndpointObservationCounts:()=>new Map([[endpointId,{activeObservedGitJobs:2,lastGitObservationAtMs:2}]])});
  await once(hub.listen(0,'127.0.0.1'),'listening');
  t.after(() => new Promise(resolve=>hub.close(resolve)));
  const origin = 'http://127.0.0.1:'+hub.address().port;
  const call = (route=path,options) => fetch(origin+route,{...options,signal:AbortSignal.timeout(5000)});
  for (const route of [path,path+'?project=*']) {
    const response=await call(route);
    assert.equal(response.status,200);
    assert.equal(response.headers.get('cache-control'),'no-store');
    const data=await response.json();
    assert.equal(data.endpoints[0].activeObservedGitJobs,2);
    assert(!Object.hasOwn(data.endpoints[0],'ownerCapacityHint'));
  }
  assert.equal((await call('/owner/self')).status,404);
  assert.equal((await call(path,{method:'HEAD'})).status,200);
  assert.equal((await call(path,{method:'POST'})).status,405);
  assert.equal((await call(path,{headers:{Origin:'https://fixture.invalid'}})).status,403);
  assert.equal((await call(path+'?scopeRef='+ref)).status,404);
  assert.deepEqual(await readFile(runnerSnapshotPath),before);
  assert.deepEqual(await readdir(dir),files);
});

test('browser management builds only current exact hints and removes them at the deadline', async () => {
  const src = await readFile(new URL('../../../public/management.mjs', import.meta.url), 'utf8');
  const start = src.indexOf('let ownerCapacityExpiryTimer;');
  const end = src.indexOf('function updateCard(', start);
  assert(start >= 0 && end > start);
  assert(src.includes('ownerCapacityParagraph(endpoint.ownerCapacityHint)'));
  assert(src.includes("querySelectorAll('.management-owner-capacity')"));
  let time = now, monotonic = 10, scheduled;
  const all = [];
  const state = {
    Date: { now: () => time },
    performance: { now: () => monotonic },
    currentEndpoints: [], withoutOwnerCapacity({ownerCapacityHint: omitted,...rest}) { return rest; },
    endpoints: { querySelectorAll: () => all.filter(item => !item.removed) },
    clearTimeout: () => { scheduled = undefined; },
    setTimeout: fn => { scheduled = fn; return 1; },
    bytes: amount => amount + ' B',
    node: (_tag, textContent) => ({
      textContent, dataset: {}, removed: false,
      remove() { this.removed = true; },
    }),
  };
  vm.runInNewContext(src.slice(start, end) +
    '\nglobalThis.renderCapacity = (hint) => { ownerCapacityRemaining(hint, Date.now(), performance.now(), true); return ownerCapacityParagraph(hint); }; globalThis.recheck = updateOwnerCapacityExpiry;',
  state);
  for (const hint of [undefined, { availableBytes:null, expiresAtMs:100001 },
    { availableBytes:-1, expiresAtMs:100001 }, { availableBytes:0, expiresAtMs:100000 },
    { availableBytes:Number.MAX_SAFE_INTEGER+1, expiresAtMs:100001 }]) assert.equal(state.renderCapacity(hint), null);
  const hint={ availableBytes:0, expiresAtMs:100001 };
  const displayed = state.renderCapacity(hint);
  state.currentEndpoints=[{name:'visible',ownerCapacityHint:hint},{name:'filtered',ownerCapacityHint:hint}];
  assert.match(displayed.textContent, /0 B/u);
  all.push(displayed);
  state.recheck();
  time = 100001;
  scheduled();
  assert.equal(displayed.removed, true);
  assert(state.currentEndpoints.every(row=>!Object.hasOwn(row,'ownerCapacityHint')));
  assert.equal(scheduled, undefined);
  const newHint = state.renderCapacity({ availableBytes: 2, expiresAtMs: 100_006 });
  all.push(newHint);
  state.recheck();
  time = 99_990;
  monotonic += 5;
  scheduled();
  assert.equal(newHint.removed, true);
});

test('browser lifecycle clears a retained DOM and cannot import pre-hide or hidden GET results on restore', async () => {
  const src = await readFile(new URL('../../../public/management.mjs', import.meta.url), 'utf8');
  const life = src.slice(src.indexOf('let ownerCapacityViewEpoch'), src.indexOf('function render(data'));
  const loadAndEvents = src.slice(src.indexOf('async function load()'), src.lastIndexOf('load();'));
  assert(life.includes('currentEndpoints.map(withoutOwnerCapacity)'));
  assert(loadAndEvents.includes('resumeOwnerCapacity(event.persisted === true)'));
  const win = new Map(), dom = new Map(), pending = [];
  let shown = [], dismissals = 0, gets = 0;
  const attr = () => ({ setAttribute() {}, removeAttribute() {}, getAttribute() {}, addEventListener() {} });
  const status = {};
  const state = {
    generation: 0, displayed: false, currentEndpoints: [], projects: [{ id:'pr' }],
    endpoints: { ...attr(), querySelectorAll: () => shown.filter(row => !row.removed) },
    reload: attr(), status, header: { dismiss() { dismissals++; }, setFilters() {} },
    document: { visibilityState:'visible', addEventListener(event, fn) { dom.set(event, fn); } },
    window: { addEventListener(event, fn) { win.set(event, fn); } },
    location: { hash:'' }, lastHash:'', readScope: () => ({}), groups: () => ({}),
    updateOwnerCapacityExpiry() {}, unknownGitActivity: 'unknown',
    fetchSnapshot: () => { gets++; return new Promise(resolve => pending.push(resolve)); },
    render(data, _filters, canShow) {
      state.currentEndpoints = canShow ? data.endpoints : data.endpoints.map(({ownerCapacityHint: omitted,...rest})=>rest);
      shown = canShow ? data.endpoints.filter(row => row.ownerCapacityHint).map(row => ({
        value: row.ownerCapacityHint.availableBytes, removed: false, remove() { this.removed = true; },
      })) : [];
      state.displayed = true;
    },
  };
  vm.runInNewContext(life + '\n' + loadAndEvents + '\nglobalThis.request = load;', state);
  const values = () => shown.filter(row => !row.removed).map(row => row.value);
  const fresh = value => ({ projects:[], endpoints:[{ ownerCapacityHint:{ availableBytes:value, expiresAtMs:110000 } }] });
  const complete = async (promise, frame) => { pending.shift()(frame); await promise; };
  await complete(state.request(), fresh(3));
  assert.deepEqual(values(), [3]);
  win.get('pageshow')({persisted:true});
  assert.deepEqual(values(), [], 'a restored document must clear even without a pagehide signal');
  assert(!Object.hasOwn(state.currentEndpoints[0], 'ownerCapacityHint'));
  await complete(state.request(), fresh(3));

  win.get('pagehide')({ persisted: true });
  assert.deepEqual(values(), []);
  assert(!Object.hasOwn(state.currentEndpoints[0], 'ownerCapacityHint'));
  assert.equal(dismissals, 1);
  win.get('pageshow')({ persisted: true });
  assert.deepEqual(values(), []);
  assert.equal(gets, 2, 'restore must not add a new GET');

  const begunBeforeHide = state.request();
  win.get('pagehide')({ persisted:true });
  state.document.visibilityState = 'hidden';
  dom.get('visibilitychange')();
  state.document.visibilityState = 'visible';
  win.get('pageshow')({ persisted:true });
  await complete(begunBeforeHide, fresh(4));
  assert.deepEqual(values(), [], 'pre-hide in-flight response must not repopulate');

  state.document.visibilityState = 'hidden';
  dom.get('visibilitychange')();
  const begunWhileHidden = state.request();
  state.document.visibilityState = 'visible';
  dom.get('visibilitychange')();
  await complete(begunWhileHidden, fresh(5));
  assert.deepEqual(values(), [], 'hidden in-flight request must not repopulate after unhide');

  state.document.visibilityState='hidden';
  const noVisibilityEvent=state.request();
  state.document.visibilityState='visible';
  await complete(noVisibilityEvent,fresh(5));
  assert.deepEqual(values(), [], 'must be visible when GET is started and completed');
  const hidesBeforeResponse=state.request();
  state.document.visibilityState='hidden';
  await complete(hidesBeforeResponse,fresh(5));
  assert.deepEqual(values(), [], 'hidden completion must not repopulate');
  state.document.visibilityState='visible';
  await complete(state.request(), fresh(6));
  assert.deepEqual(values(), [6], 'only a new established GET after restore may show bytes');
  const refresh = state.request();
  assert.deepEqual(values(), [], 'clear before an owner recheck on refresh');
  await complete(refresh, { projects:[], endpoints:[{}] });
  assert.deepEqual(values(), [], 'rejected/revoked owner response cannot restore prior value');
});
