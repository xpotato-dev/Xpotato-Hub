import assert from 'node:assert/strict';
import {mkdtemp,readFile,rename,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {createProtectedPublicationSupervisor} from './protected-publication-supervisor.mjs';

const projectId='fixture-project', ledgerId='fixture-ledger', restoreEpoch='fixture-restore';
const purpose='formalize-resident-brief-candidate/v1';
const scope={projectId,ledgerId,restoreEpoch};
const subject=Object.freeze({purpose,projectId,canonical:Object.freeze({ledgerId,restoreEpoch})});
const binding='a'.repeat(64);
const approve={};
const retire={};

test('cannot issue on absent or mismatched authority, scope or binding', async () => {
  let reads=0, time=20, approved=true, authorityBinding=binding;
  assert.throws(()=>createProtectedPublicationSupervisor(scope),TypeError);
  const supervisor=createProtectedPublicationSupervisor({...scope,now:()=>time,
    readPublicationAuthority(context) {
      reads++;
      if (context!==approve) return null;
      return {purpose,projectId,binding:authorityBinding,expiresAtMs:30,current:()=>approved};
    },
    commitRetirement:()=>false,
  });
  assert.equal(await supervisor.holdPublication(approve,{...subject,projectId:'other'},binding),null);
  assert.equal(await supervisor.holdPublication(approve,{...subject,canonical:{ledgerId,restoreEpoch:'old'}},binding),null);
  assert.equal(await supervisor.holdPublication(approve,subject,'wrong'),null);
  assert.equal(reads,0);
  assert.equal(await supervisor.holdPublication({},subject,binding),null);
  authorityBinding='b'.repeat(64);
  assert.equal(await supervisor.holdPublication(approve,subject,binding),null);
  authorityBinding=binding;
  const lease=await supervisor.holdPublication(approve,subject,binding);
  assert.ok(lease.current());
  assert.equal(await supervisor.holdPublication(approve,subject,binding),null);
  approved=false;
  assert.equal(lease.current(),false);
  approved=true; time=30;
  assert.equal(lease.current(),false);
  lease.release();
  await assert.rejects(supervisor.retire(retire),/unconfirmed/u);
  time=20;
  assert.equal(await supervisor.holdPublication(approve,subject,binding),null);
});

test('independent retirement waits for real publication while refusing new leases', async t => {
  const root=await mkdtemp(join(tmpdir(),'hub-publication-order-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const ledger=join(root,'ledger.json'), staged=join(root,'ledger.tmp');
  await writeFile(ledger,'1',{flag:'wx'});
  await writeFile(staged,'2',{flag:'wx'});
  let observed, writes=0;
  const supervisor=createProtectedPublicationSupervisor({...scope,now:()=>20,
    readPublicationAuthority: context=>context===approve ? {purpose,projectId,binding,expiresAtMs:30,current:()=>true} : null,
    async commitRetirement(context, actual) {
      assert.equal(context,retire);
      assert.deepEqual(actual,scope);
      observed=await readFile(ledger,'utf8');
      writes++;
      return true;
    },
  });
  const lease=await supervisor.holdPublication(approve,subject,binding);
  const retiring=supervisor.retire(retire);
  assert.equal(supervisor.retire(retire),retiring);
  await assert.rejects(supervisor.retire({}),/already retiring/u);
  assert.equal(await supervisor.holdPublication(approve,subject,binding),null);
  assert.equal(writes,0);
  assert.equal(lease.current(),true);
  await rename(staged,ledger);
  assert.equal(writes,0);
  lease.release();
  assert.equal(await retiring,true);
  assert.equal(observed,'2');
  assert.equal(writes,1);
  assert.equal(lease.current(),false);
  assert.equal(await supervisor.holdPublication(approve,subject,binding),null);
});

test('late external approval never reopens a retired selection', async () => {
  const pending=Promise.withResolvers();
  const supervisor=createProtectedPublicationSupervisor({...scope,now:()=>20,
    readPublicationAuthority:()=>pending.promise,
    commitRetirement:context=>context===retire,
  });
  const acquiring=supervisor.holdPublication(approve,subject,binding);
  assert.equal(await supervisor.retire(retire),true);
  pending.resolve({purpose,projectId,binding,expiresAtMs:30,current:()=>true});
  assert.equal(await acquiring,null);
});

test('a retirement requested by the authoritative check wins admission', async () => {
  let retirePromise, retired=false;
  const supervisor=createProtectedPublicationSupervisor({...scope,now:()=>20,
    readPublicationAuthority:()=>({purpose,projectId,binding,expiresAtMs:30,
      current(){retirePromise=supervisor.retire(retire);return true;}}),
    commitRetirement(context){assert.equal(context,retire);retired=true;return true;},
  });
  assert.equal(await supervisor.holdPublication(approve,subject,binding),null);
  assert.equal(await retirePromise,true);
  assert.equal(retired,true);
});
