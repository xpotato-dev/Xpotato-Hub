import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, posix } from 'node:path';
import test from 'node:test';

const repo = new URL('../../', import.meta.url);
const read = path => readFileSync(new URL(path, repo), 'utf8');

test('SEA manifest includes the direct optional review intake module graph', () => {
  const manifest = read('scripts/distribution/build.mjs');
  const nodes = [
    'apps/local-hub/trusted-review-ingress.mjs',
    'apps/local-hub/registered-review-lifecycle.mjs',
    'apps/local-hub/review-intake.mjs',
    'apps/local-hub/supervised-correction.mjs',
  ];
  for (const node of nodes) {
    assert.ok(manifest.includes(`'${node}'`), `SEA requires ${node}`);
    for (const match of read(node).matchAll(/^import\s+.*?\s+from\s+['"](\.[^'"]+)['"];?\s*$/gm)) {
      const dependency = posix.normalize(`${dirname(node).replaceAll('\\', '/')}/${match[1]}`);
      assert.ok(manifest.includes(`'${dependency}'`), `${node} requires ${dependency}`);
    }
  }
});

test('SEA protected owner graph resolves through the embedded verifier, not node_modules', () => {
  const manifest = read('scripts/distribution/build.mjs');
  for (const node of [
    'scripts/distribution/protected-owner-entry.mjs',
    'scripts/distribution/protected-owner-deployment.mjs',
    'apps/local-hub/owner-credential-counter.mjs',
    'apps/local-hub/owner-credential-reader.mjs',
    'apps/local-hub/protected-owner-host.mjs',
    'apps/local-hub/protected-owner-services.mjs',
    'apps/local-hub/owner-session.mjs',
    'apps/local-hub/owner-bootstrap-claim.mjs',
    'apps/local-hub/protected-owner-enrollment.mjs',
    'apps/local-hub/owner-store-lock.mjs',
  ]) {
    assert.ok(manifest.includes(`'${node}'`), `SEA requires ${node}`);
    const code = read(node);
    for (const match of code.matchAll(/(?:from\s+|import\()['"](\.[^'"]+)['"]/gu)) {
      const dependency = posix.normalize(`${dirname(node).replaceAll('\\', '/')}/${match[1]}`);
      assert.ok(manifest.includes(`'${dependency}'`), `${node} requires ${dependency}`);
    }
  }
  assert.match(manifest, /'apps\/local-hub\/passkey-verifier-source\.mjs': join\(verifier, 'passkey-verifier\.mjs'\)/u);
  for (const notice of ['passkey-verifier-NOTICES.txt', 'passkey-verifier-licenses.json']) {
    assert.ok(manifest.includes(`'licenses/${notice}': join(verifier, '${notice}')`));
  }
});

test('SEA packages capacity projection for the protected owner service only', () => {
  const manifest = read('scripts/distribution/build.mjs');
  const modulePath = 'apps/local-hub/domain/endpoint-capacity-display.mjs';
  assert.match(read('apps/local-hub/protected-owner-services.mjs'), /from '\.\/domain\/endpoint-capacity-display\.mjs'/u);
  assert.doesNotMatch(read('apps/local-hub/server.mjs'), /endpoint-capacity-display|ownerCapacityReadModel/u);
  assert.ok(manifest.includes("'" + modulePath + "'"));
  assert.match(read(modulePath), /from '\.\.\/\.\.\/local-runner\/protocol\.mjs'/u);
  assert.ok(manifest.includes("'apps/local-runner/protocol.mjs'"));
});
