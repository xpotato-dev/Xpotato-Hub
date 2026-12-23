import test from 'node:test';
import assert from 'node:assert/strict';
import {composeRunnerApproval} from './approval.mjs';
import {fixture,fp,other,hash} from './fixture.test-helper.mjs';
test('pilot join is pending, phone offer grants nothing; only independent exact activation changes real pilot status',t=>{
 const f=fixture(t),o=f.api.offer(f.req);assert.equal(f.nrows(),0);assert.equal(f.hub.status(f.cert).state,'pending');
 assert.equal(o.packageSha256,hash);assert.equal(o.profile,'pilot-codex-sum-v1');assert.equal('inviteBinding'in o,false);
 assert.equal(f.api.confirm(f.req,o.nonce).state,'activation-committed');assert.equal(f.hub.status(f.cert).state,'active');
 assert.equal(f.releaseCount(),1);assert.equal(f.nrows(),1);assert.equal(f.scope().nonce,o.nonce);
 assert.throws(()=>f.api.confirm(f.req,o.nonce));assert.equal(f.nrows(),1);
 assert.equal(f.db.prepare('SELECT COUNT(*) n FROM tasks').get().n,0);
 for(const table of ['git_preflight_grants','document_review_grants'])assert.equal(f.db.prepare('SELECT COUNT(*) n FROM '+table).get().n,0);
});
test('lost response readback survives fresh composition and later revoke; no POST replay/adoption',t=>{
 const f=fixture(t),o=f.api.offer(f.req);f.api.confirm(f.req,o.nonce);f.hub.revoke('runner-a');
 const fresh=composeRunnerApproval(f.conf);assert.deepEqual(fresh.lookup(f.req,o.nonce),{state:'previously-activated',committedMs:1000});assert.equal(f.ledger(),'revoked');
 f.set({actor:'someone-else'});assert.equal(fresh.lookup(f.req,o.nonce).state,'no-confirmed-receipt');
});
for(const [name,change] of Object.entries({session:{session:'other'},owner:{actor:'other'},approval:{allow:false},expiry:{now:10000},fingerprint:{target:other},distribution:{build:'2'.repeat(64)},registration:{gen:'new-gen'},selection:{held:false},shutdown:{abort:true}})){
 test('changed '+name+' cannot activate',t=>{const f=fixture(t),o=f.api.offer(f.req);f.set(change);assert.throws(()=>f.api.confirm(f.req,o.nonce));assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),0);});
}
test('copy of a consent subject does not authorize; same app session without independent scope does not either',t=>{
 const f=fixture(t);let released=false;const bad=composeRunnerApproval({...f.conf,holdApproval:(_q,_b,s)=>({authorizedSubject:{...s},approvalId:'unbound',expiresAt:10000,current:()=>true,release:()=>{released=true;}})});
 const o=bad.offer(f.req);assert.throws(()=>bad.confirm(f.req,o.nonce));assert.equal(released,true);assert.equal(f.ledger(),'pending');
});
test('late loss at publication rolls back both CAS and receipt',t=>{
 const f=fixture(t),o=f.api.offer(f.req);let count=0;f.set({current:()=>++count<3});
 assert.throws(()=>f.api.confirm(f.req,o.nonce));assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),0);assert.equal(f.releaseCount(),1);
});
test('replaced pending rows, independent CLI activation, and two views never create a second approval',t=>{
 const f=fixture(t),first=f.api.offer(f.req),next=f.api.offer(f.req);assert.throws(()=>f.api.confirm(f.req,first.nonce));
 f.hub.approve('runner-a',fp);assert.throws(()=>f.api.confirm(f.req,next.nonce));assert.equal(f.nrows(),0);assert.equal(f.api.lookup(f.req,next.nonce).state,'no-confirmed-receipt');
});
test('competing SQLite write fails closed without consuming the durable approval or publishing',t=>{
 const f=fixture(t),one=f.api.offer(f.req);f.intruder.exec('BEGIN IMMEDIATE');try{assert.throws(()=>f.api.confirm(f.req,one.nonce));}finally{f.intruder.exec('ROLLBACK');}
 assert.equal(f.nrows(),0);assert.equal(f.ledger(),'pending');assert.throws(()=>f.api.confirm(f.req,one.nonce));
 const two=f.api.offer(f.req);assert.equal(f.api.confirm(f.req,two.nonce).state,'activation-committed');
});
test('scope-limited UI shape; anonymous request cannot read or initiate',t=>{
 const f=fixture(t),o=f.api.offer(f.req);assert.equal(Object.keys(o).length,9);assert.throws(()=>f.api.offer({}));assert.throws(()=>f.api.lookup({},o.nonce));
});

test('pending activation cannot awaken existing review, Git, task, timer or host-memory authority',t=>{
 const f=fixture(t),one=f.api.offer(f.req);
 f.db.prepare('INSERT INTO git_preflight_grants VALUES (?,?)').run('runner-a','old-repo');
 assert.throws(()=>f.api.confirm(f.req,one.nonce));assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),0);
});
test('rollback if the independent approval id was already spent; this request never gets a receipt',t=>{
 const f=fixture(t),one=f.api.offer(f.req);
 f.db.prepare('INSERT INTO protected_runner_activation_v1 VALUES (?,?,?,?,?,?,?,?)').run('different','proof-a','prior','old','old','old','{}',2);
 assert.throws(()=>f.api.confirm(f.req,one.nonce));assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),1);
 assert.equal(f.api.lookup(f.req,one.nonce).state,'no-confirmed-receipt');
});
test('two sessions choose same pending target: winner receipt only; delayed competing operation does not adopt winner',t=>{
 const f=fixture(t),a=f.api.offer(f.req);f.set({session:'browser-b'});const b=f.api.offer(f.req);
 f.set({session:'browser-a'});f.api.confirm(f.req,a.nonce);
 f.set({session:'browser-b'});assert.throws(()=>f.api.confirm(f.req,b.nonce));assert.equal(f.nrows(),1);
 assert.equal(f.api.lookup(f.req,b.nonce).state,'no-confirmed-receipt');
});

test('receipt selection distinguishes same-named owner from another issuer',t=>{
 const f=fixture(t),one=f.api.offer(f.req);f.api.confirm(f.req,one.nonce);
 const alt=composeRunnerApproval({...f.conf,issuer:'owner-realm-b',readBrowser:r=>({...f.conf.readBrowser(r),issuer:'owner-realm-b'})});
 assert.equal(alt.lookup(f.req,one.nonce).state,'no-confirmed-receipt');
});
test('lost acknowledgement inside COMMIT is unknown until independent receipt read, with no retry',t=>{
 const f=fixture(t);let interrupt=true;
 const db={prepare:q=>f.db.prepare(q),exec:q=>{const v=f.db.exec(q);if(q==='COMMIT'&&interrupt){interrupt=false;throw Error('fixture lost acknowledgement');}return v;}};
 const a=composeRunnerApproval({...f.conf,db,ledgerHeld:(exact,site,epoch)=>exact===db&&f.conf.ledgerHeld(f.db,site,epoch)});
 const o=a.offer(f.req);assert.throws(()=>a.confirm(f.req,o.nonce),{reason:'outcome-unconfirmed-check-receipt'});assert.equal(f.nrows(),1);
 assert.equal(a.lookup(f.req,o.nonce).state,'previously-activated');assert.throws(()=>a.confirm(f.req,o.nonce));
});
test('renewed invitation binding prevents adoption of a pending name even if fingerprint is still the same',t=>{
 const f=fixture(t),o=f.api.offer(f.req);f.db.prepare("UPDATE invitations SET digest=? WHERE runner=?").run('fresh-generation','runner-a');
 assert.throws(()=>f.api.confirm(f.req,o.nonce));assert.equal(f.ledger(),'pending');assert.equal(f.nrows(),0);
});
