import { spawnSync } from 'node:child_process';
import { readFileSync, constants, copyFileSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { browserAssets } from '../../project-overview/browser-assets.mjs';

import { checkedXdgCoreAssets } from './xdg-core-assets.mjs';
import { buildHubService } from './windows/build-service.mjs';

const assets = [
  'apps/local-hub/domain/assignment-advisor.mjs',
  'apps/local-hub/domain/delegated-execution-evidence.mjs',
  'apps/local-hub/domain/project-role-roster.mjs',
  ...checkedXdgCoreAssets(),
  'apps/local-hub/server.mjs',
  'apps/local-hub/domain/endpoint-capacity-display.mjs',
  'apps/local-hub/task-history-request.mjs',
  'apps/local-hub/local-runtime.mjs',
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
  'apps/local-hub/trusted-review-ingress.mjs',
  'apps/local-hub/registered-review-lifecycle.mjs',
  'apps/local-runner/transport.mjs',
  'apps/local-runner/observation-transport.mjs',
  'apps/local-runner/fixed-git-observer.mjs',
  'apps/local-runner/observation-client.mjs',
  'apps/local-hub/domain/registered-runner-observation.mjs',
  'packages/hub-contracts/worker-observation.mjs',
  'packages/hub-contracts/worker-observation-receiver.mjs',
  'apps/local-hub/intake-cli.mjs',
  'apps/local-hub/intake-core.mjs',
  'apps/local-hub/intake-store.mjs',
  'apps/local-hub/orchestrator-intake.mjs',
  'apps/local-hub/intake-owner.mjs',
  'apps/local-hub/domain/intake-formalize-plan.mjs',
  'apps/local-hub/review-intake.mjs',
  'apps/local-hub/source-correction-result.mjs',
  'apps/local-hub/correction-revision.mjs',
  'apps/local-runner/correction-binding.mjs',
  'apps/local-hub/supervised-correction.mjs',
  'apps/local-runner/git-preflight.mjs',
  'apps/local-runner/source-correction.mjs',
  'apps/local-hub/domain/correction-queue.mjs',
  'apps/local-hub/runner-management.mjs',
  'apps/local-hub/ci-job-observation.mjs',
  'apps/local-hub/ci-observation-reader.mjs',
  'apps/local-hub/ci-repair-candidates-cli.mjs',
  'apps/local-hub/ci-repair-candidates-db.mjs',
  'apps/local-hub/schedule-management.mjs',
  'apps/local-hub/device-profiles.mjs',
  'apps/local-runner/protocol.mjs',
  'apps/local-runner/host-memory-task.mjs',
  'apps/local-runner/document-review.mjs',
  'apps/local-runner/git-contract.mjs',
  'apps/local-runner/schedule.mjs',
  'apps/local-runner/sqlite.mjs',
  'apps/local-runner/storage.mjs',
  // Static guards imported even by the normal read-only Viewer.
  'apps/local-runner/cooperative-workspace.mjs',
  'apps/local-runner/workspace-paths.mjs',
  'packages/hub-contracts/research-evidence-summary.mjs',
  'packages/hub-backup/index.mjs',
  'packages/hub-backup/inspect-cli.mjs',
  'packages/hub-contracts/work-claim.ts',
  'apps/local-hub/storage/store.mjs',
  'apps/local-hub/storage/first-ledger.cjs',
  'apps/local-hub/domain/workflow.mjs',
  'apps/local-hub/mcp/stdio-readonly.mjs',
  'apps/local-hub/mcp/stdio-readonly-session.mjs',
  'apps/local-hub/mcp/server.mjs',
  'apps/local-hub/mcp/headless-launcher.mjs',
  'apps/local-hub/mcp/fixed-git-host-authority.mjs',
  'apps/local-hub/mcp/assignment-readiness.mjs',
  'apps/local-hub/mcp/assignment-snapshot.mjs',
  'apps/local-hub/mcp/resident-brief-source.mjs',
  'apps/local-hub/domain/registered-runner-dispatch.mjs',
  'apps/local-hub/domain/registered-runner-handoff.mjs',
  'apps/local-hub/mcp/events.mjs',
  'apps/local-hub/mcp/delegation-contract.mjs',
  'public/management.html',
  'public/management.mjs',
  'public/schedules.html',
  'public/schedules.mjs',
  'public/model.mjs',
  'public/style.css',
  // Browser files shared by the project preview, management header and local review.
  'project-overview/browser-assets.mjs',
  ...Array.from(browserAssets.values(), ([filename]) => 'project-overview/' + filename),
  // Local review request handler and its optional GitHub adapter.
  'project-overview/github-review-http.mjs',
  'project-overview/github-readers.mjs',
  'project-overview/github-canary.mjs',
  'project-overview/adapters/github-readonly.mjs',
];

function build() {
  if (process.platform !== 'win32' || process.arch !== 'x64' || process.versions.node.split('.')[0] !== '26') {
    throw new Error('Use a compatible official Node.js 26 Windows x64 executable.');
  }
  const [directory, ...extra] = process.argv.slice(2);
  const embedOwner = extra.length === 1 && extra[0] === '--with-owner-ingress-assets';
  if (!directory || (extra.length && !embedOwner) || !isAbsolute(directory)) {
    throw new Error('Provide an absolute output directory, optionally followed by --with-owner-ingress-assets.');
  }
  const repo = realpathSync(fileURLToPath(new URL('../../', import.meta.url)));
  const outputDir = realpathSync(directory);
  const fromRepo = relative(repo, outputDir);
  if (!fromRepo || (!isAbsolute(fromRepo) && fromRepo !== '..' && !fromRepo.startsWith(`..${sep}`))) {
    throw new Error('The output directory must be outside the repository.');
  }
  if (!statSync(outputDir).isDirectory()) throw new Error('The output directory must already exist.');

  const hubExecutable = join(outputDir, 'xpotato-hub.exe');
  if (lstatSync(hubExecutable, { throwIfNoEntry: false })) throw new Error('xpotato-hub.exe already exists.');
  const serviceDirectory = join(outputDir, 'hub-service-build');
  const recipientDirectory = join(outputDir, 'passkey-notices');
  const work = mkdtempSync(join(tmpdir(), 'hub-sea-build-'));
  let serviceDirectoryCreated = false;
  let recipientDirectoryCreated = false;
  let published = false;
  try {
    mkdirSync(serviceDirectory);
    serviceDirectoryCreated = true;
    const { verifyHubServiceSha256 } = buildHubService({ outputDirectory: serviceDirectory });
    const digestFile = join(work, 'VerifyHubService.sha256');
    writeFileSync(digestFile, verifyHubServiceSha256, { encoding: 'ascii', flag: 'wx' });
    // Bundle the locked WebAuthn implementation, never resolve node_modules at runtime.
    const verifierBuild = spawnSync(process.execPath,
      [fileURLToPath(new URL('./build-passkey-verifier.mjs', import.meta.url)), work],
      { cwd: work, stdio: 'inherit' });
    if (verifierBuild.status !== 0) throw new Error('Embedded passkey verifier build failed.');
    const verifier = join(work, 'passkey-verifier');
    const output = join(work, 'xpotato-hub.exe');
    const config = join(work, 'sea-config.json');
    const mainName = 'launcher.cjs';
    const main = fileURLToPath(new URL('./launcher.cjs', import.meta.url));
    copyFileSync(main, join(work, mainName), constants.COPYFILE_EXCL);
    writeFileSync(config, JSON.stringify({
      main: mainName,
      output,
      execArgvExtension: 'none',
      assets: {
        ...Object.fromEntries([...assets, ...(embedOwner ? [
          'apps/local-hub/owner-login-port/login.mjs',
          'apps/local-hub/owner-login-port/ui.mjs',
          'apps/local-hub/owner-login-port/reader-ui.mjs',
          'apps/local-hub/owner-tailnet-peer/windows-host.mjs',
          'apps/local-hub/owner-tailnet-peer/peer-guard.mjs',
          'apps/local-hub/owner-tailnet-peer/windows-localapi.mjs',
          'apps/local-hub/owner-read-only/cold-start.mjs',
          'apps/local-hub/owner-read-only/mount.mjs',
          'apps/local-hub/owner-read-only/connectivity-mount.mjs',
          'apps/local-hub/owner-runner-join/host.mjs',
          'apps/local-hub/owner-runner-join/single-hub.mjs',
          'apps/local-hub/runner-approval-host/approval.mjs',
          'apps/local-hub/runner-approval-host/connectivity-source.mjs',
          'apps/local-hub/runner-approval-host/frontdoor.mjs',
        ] : [])].map(path => [path, join(repo, path)])),
        'apps/local-hub/passkey-verifier-source.mjs': join(verifier, 'passkey-verifier.mjs'),
        'licenses/passkey-verifier-licenses.json': join(verifier, 'passkey-verifier-licenses.json'),
        'licenses/passkey-verifier-NOTICES.txt': join(verifier, 'passkey-verifier-NOTICES.txt'),
        'windows/VerifyHubService.sha256': digestFile,
        'windows/hub-service-proof.cjs': fileURLToPath(new URL('./windows/hub-service-proof.cjs', import.meta.url)),
      },
    }), { flag: 'wx' });
    const result = spawnSync(process.execPath, ['--build-sea', config], { cwd: work, stdio: 'ignore' });
    if (result.status !== 0) throw new Error('SEA build failed. Check Node.js compatibility and source files.');
    // Assert the actual Node x64 SEA entry field, not an incidental path string.
    const sized = bytes => {
      const n = Buffer.alloc(8);
      n.writeBigUInt64LE(BigInt(bytes.length));
      return Buffer.concat([n, bytes]);
    };
    const image = readFileSync(output);
    const frame = Buffer.concat([sized(Buffer.from(mainName)), sized(readFileSync(main))]);
    const position = image.indexOf(frame);
    if (position < 0 || image.indexOf(frame, position + 1) !== -1) throw new Error('Expected a unique fixed SEA entry.');
    for (const path of [repo, work, process.env.USERPROFILE]) {
      if (!path || path.length <= 3) continue;
      for (const spelling of new Set([path, path.replaceAll('\\', '/'), path.toLowerCase(), path.toUpperCase()])) {
        if (image.includes(Buffer.from(spelling)) || image.includes(Buffer.from(spelling, 'utf16le'))) {
          throw new Error('A private build path was found in the SEA.');
        }
      }
    }
    // Export the very same locked inputs that were embedded above. Fail before publishing the exe on a collision.
    mkdirSync(recipientDirectory);
    recipientDirectoryCreated = true;
    for (const name of ['passkey-verifier-licenses.json', 'passkey-verifier-NOTICES.txt']) {
      copyFileSync(join(verifier, name), join(recipientDirectory, name), constants.COPYFILE_EXCL);
    }
    copyFileSync(output, hubExecutable, constants.COPYFILE_EXCL);
    published = true;
    console.log('Created xpotato-hub.exe.');
  } finally {
    try {
      if (recipientDirectoryCreated && !published) rmSync(recipientDirectory, { recursive: true, force: true });
      if (serviceDirectoryCreated && !published) rmSync(serviceDirectory, { recursive: true, force: true });
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}

try {
  build();
} catch (error) {
  console.error(error.code ? 'Build failed. Check the output directory, permissions, and existing executable.' : error.message);
  process.exitCode = 1;
}
