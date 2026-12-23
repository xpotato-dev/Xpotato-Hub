import test from 'node:test';
import assert from 'node:assert/strict';
import {privateMetadataKinds} from './privacy-guard.mjs';

const hits=x=>privateMetadataKinds(Buffer.from(x));

test('operator metadata denied by shape without embedding an operator identity',()=>{
  assert.deepEqual(hits(['C:', 'Users', 'synthetic-account', 'file'].join('\\')),['absolute-user-home-path']);
  assert.deepEqual(hits(JSON.stringify(['C:', 'Users', 'synthetic-account', 'file'].join('\\'))),['absolute-user-home-path']);
  assert.deepEqual(hits('/'+'home'+'/synthetic-account/file'),['absolute-user-home-path']);
  assert.deepEqual(hits(['sample-host','tail'+'a1b2c3d4','ts','net'].join('.')),['private-tailnet-host']);
  assert.deepEqual(hits(['fixture','non-reserved-placeholder.tld'].join('@')),['non-example-email']);
  assert.deepEqual(privateMetadataKinds(Buffer.from(['C:', 'Users', 'synthetic-account', 'file'].join('\\'),'utf16le')),['absolute-user-home-path']);
});

test('only a complete static key shape and token shape are flagged',()=>{
  // Deliberately invalid content, not an actual credential.
  const marker='PRIVATE'+' KEY';
  const begin='-----BEGIN '+marker+'-----';
  const end='-----END '+marker+'-----';
  assert.deepEqual(hits(begin),[]);
  assert.deepEqual(hits([begin,'A'.repeat(64),end].join('\n')),['private-key-shaped-material']);
  assert.deepEqual(hits([begin,'A'.repeat(64),end].join('\\n')),['private-key-shaped-material']);
  assert.deepEqual(hits('gh'+'p_'+'A'.repeat(40)),['credential-shaped-token']);
});

test('reserved documentation-only examples and generic public URLs are allowed',()=>{
  assert.deepEqual(hits('fixture@example.invalid fixture@example.com fixture@host.test https://api.example.com/users/sample'),[]);
  assert.deepEqual(hits('https://127.0.0.1:48444/ ./fixture.json %USERPROFILE%'),[]);
});
