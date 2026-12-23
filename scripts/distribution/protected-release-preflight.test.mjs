import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { diagnoseProtectedRelease, supportsWindowsSeaRuntime } from './protected-release-preflight.mjs';

const compatible = { platform:'win32', arch:'x64', nodeVersion:'26.14.0' };
const entry = fileURLToPath(new URL('./protected-release-preflight.mjs', import.meta.url));
const statuses = report => report.checks.map(({ status }) => status);

test('Windows x64 Node 26 compatibility is not official binary or release evidence', () => {
  assert.equal(supportsWindowsSeaRuntime(compatible), true);
  for (const args of [
    { ...compatible, nodeVersion:'24.22.3' },
    { ...compatible, nodeVersion:'26.0.0-rc.1' },
    { ...compatible, arch:'arm64' },
    { ...compatible, platform:'linux' },
    {},
  ]) assert.equal(supportsWindowsSeaRuntime(args), false);
  const report = diagnoseProtectedRelease(compatible);
  assert.equal(report.windowsSeaRuntime, 'compatible-version');
  assert.deepEqual(report.installerNodePin, {
    expectedVersion:'26.14.0', status:'matches-declared-version',
  });
  const different26 = diagnoseProtectedRelease({...compatible,nodeVersion:'26.15.0'});
  assert.equal(different26.windowsSeaRuntime,'compatible-version');
  assert.equal(different26.installerNodePin.status,'version-mismatch');
  assert.equal(different26.decision,'HOLD');
  const incompatible = diagnoseProtectedRelease({...compatible,arch:'arm64'});
  assert.equal(incompatible.installerNodePin.status,'matches-declared-version');
  assert.equal(incompatible.windowsSeaRuntime,'incompatible-version');
  assert.equal(report.decision, 'HOLD');
  assert.equal(report.diagnosticOnly, true);
  assert.deepEqual(statuses(report), Array(6).fill('unverified'));
});

test('exact matching synthetic boundary records are diagnostics, not real proofs', () => {
  const tree = 'a'.repeat(40);
  const profiles = {
    'official-node':'pinned-node26-windows-x64',
    'production-provider':'held-independent-provider',
    'owner-https':'authenticated-owner-https',
    'owner-bootstrap':'single-use-enrollment-and-signed-login',
    'independent-approval':'exact-receipt-approval-with-publication-fence',
    'unsigned-sea':'native-unsigned-sea-build-and-launch',
  };
  const checks = Object.fromEntries(Object.entries(profiles).map(([id, profile]) =>
    [id, { candidateTree:tree, evidenceSha256:'b'.repeat(64), profile }]));
  const fixture = { kind:'synthetic-only', candidateTree:tree, checks };
  const report = diagnoseProtectedRelease(compatible,fixture);
  assert.deepEqual(report.checks.map(c=>c.diagnostic), Array(6).fill('matched-fixture-only'));
  assert.deepEqual(statuses(report), Array(6).fill('unverified'));
  assert.equal(report.decision,'HOLD');
  checks['owner-https'].candidateTree = 'c'.repeat(40);
  checks['owner-bootstrap'].evidenceSha256 = 'invalid';
  checks['independent-approval'].profile = 'release-approval';
  assert.equal(diagnoseProtectedRelease(compatible,fixture).checks.filter(c=>c.diagnostic==='rejected-fixture').length,3);
  assert.equal(diagnoseProtectedRelease(compatible,{...fixture,kind:'production'}).checks.find(c=>c.diagnostic),undefined);
  assert(!JSON.stringify(report).includes(tree),'diagnostic does not emit candidate evidence values');
});

test('actual CLI is read-only HOLD and ignores authority-like environment variables', () => {
  const proc = spawnSync(process.execPath,[entry],{
    encoding:'utf8',env:{...process.env,HUB_PROTECTED_OWNER_PROVIDER:'not-a-module',
      HUB_RELEASE_AUTHORIZED:'true',HUB_UNSIGNED_SEA_PATH:'not-an-artifact'},
  });
  assert.equal(proc.status,1,proc.error?.message ?? proc.stderr);
  assert.equal(proc.stderr,'');
  const report = JSON.parse(proc.stdout);
  assert.equal(report.decision,'HOLD');
  assert.equal(report.installerNodePin.expectedVersion,'26.14.0');
  assert.equal(report.installerNodePin.status,process.versions.node==='26.14.0'
    ? 'matches-declared-version' : 'version-mismatch');
  assert.deepEqual(statuses(report),Array(6).fill('unverified'));
  assert(!proc.stdout.includes('not-an-artifact'));
});

test('the real CLI rejects extra arguments without processing them', () => {
  const proc = spawnSync(process.execPath,[entry,'--provider','secret-fixture','--approve'],{encoding:'utf8'});
  assert.equal(proc.status,2,proc.error?.message ?? proc.stderr);
  assert.equal(proc.stdout,'');
  assert.match(proc.stderr,/No arguments accepted/u);
  assert(!proc.stderr.includes('secret-fixture'));
});
