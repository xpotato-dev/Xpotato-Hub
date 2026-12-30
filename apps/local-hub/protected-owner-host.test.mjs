import assert from 'node:assert/strict';
import test from 'node:test';
import { startProtectedOwnerHost } from './protected-owner-host.mjs';

test('protected host refuses missing or mismatched private selections and honors retired launch', async () => {
  const lifetime = new AbortController();
  const owner = {
    visibleTaskIds: [{ projectId:'project', taskId:'test' }],
    readPinnedOwner() { throw Error('must not acquire an owner pin'); },
    resolveOwnerRequest() { throw Error('must not authenticate a request'); },
  };
  const trustedObservation = {
    host: { projectId:'project', intake: { resolveResidentPolicy() {
      throw Error('must not read an intake policy');
    } } },
  };
  const input = { owner, trustedObservation, signal:lifetime.signal };
  const denies = value => assert.rejects(startProtectedOwnerHost(value), /Independent owner and resident/u);
  await denies();
  await denies({ ...input, owner:undefined });
  await denies({ ...input, trustedObservation:undefined });
  await denies({ ...input, owner:{ ...owner, visibleTaskIds:[{projectId:'other',taskId:'test'}] } });
  await denies({ ...input, owner:{ ...owner, readPinnedOwner:undefined } });
  await denies({ ...input, trustedObservation:{ host:{projectId:'project', intake:{resolveStanding(){}}} } });
  lifetime.abort();
  assert.equal(await startProtectedOwnerHost(input), null);
});
