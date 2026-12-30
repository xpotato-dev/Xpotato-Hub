import { pathToFileURL } from 'node:url';

const installerNodePin = '26.14.0';
const treeId = value => typeof value === 'string' && /^[a-f0-9]{40}$/u.test(value);
const sha256 = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);

const blockers = Object.freeze({
  'official-node': 'Node version is not evidence of the official Windows x64 binary or its provenance.',
  'production-provider': 'Stock launcher does not supply an independently authenticated held production provider.',
  'owner-https': 'Stock launcher has no provisioned protected owner HTTPS ingress.',
  'owner-bootstrap': 'Synthetic bootstrap is not a real owner enrollment and passkey login.',
  'independent-approval': 'The fixture approval and publication fence do not supply production authority.',
  'unsigned-sea': 'No authenticated native unsigned SEA evidence is established by this preflight.',
});

export function supportsWindowsSeaRuntime({ platform, arch, nodeVersion } = {}) {
  return platform === 'win32' && arch === 'x64' &&
    typeof nodeVersion === 'string' && /^26\.\d+\.\d+$/u.test(nodeVersion);
}

// Synthetic diagnostics exist only to test classification and candidate binding.
// They cannot establish real evidence; the CLI has no mechanism to supply them.
const fixtureProfiles = Object.freeze({
  'official-node': 'pinned-node26-windows-x64',
  'production-provider': 'held-independent-provider',
  'owner-https': 'authenticated-owner-https',
  'owner-bootstrap': 'single-use-enrollment-and-signed-login',
  'independent-approval': 'exact-receipt-approval-with-publication-fence',
  'unsigned-sea': 'native-unsigned-sea-build-and-launch',
});

function fixtureStatus(id, fixture) {
  if (!fixture || fixture.kind !== 'synthetic-only' || !treeId(fixture.candidateTree) ||
      !Object.hasOwn(fixture.checks ?? {}, id)) return undefined;
  const item = fixture.checks[id];
  return item?.candidateTree === fixture.candidateTree &&
    item.profile === fixtureProfiles[id] && sha256(item.evidenceSha256)
    ? 'matched-fixture-only' : 'rejected-fixture';
}

export function diagnoseProtectedRelease(runtime, fixture) {
  return Object.freeze({
    decision: 'HOLD',
    diagnosticOnly: true,
    windowsSeaRuntime: supportsWindowsSeaRuntime(runtime) ? 'compatible-version' : 'incompatible-version',
    installerNodePin: Object.freeze({
      expectedVersion: installerNodePin,
      status: runtime?.nodeVersion === installerNodePin ? 'matches-declared-version' : 'version-mismatch',
    }),
    checks: Object.freeze(Object.entries(blockers).map(([id, reason]) => {
      const diagnostic = fixtureStatus(id, fixture);
      return Object.freeze({ id, status: 'unverified', reason, ...(diagnostic ? { diagnostic } : {}) });
    })),
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 2) {
    console.error('No arguments accepted. This read-only diagnostic never authorizes release.');
    process.exitCode = 2;
  } else {
    const { platform, arch, versions: { node: nodeVersion } } = process;
    console.log(JSON.stringify(diagnoseProtectedRelease({ platform, arch, nodeVersion }), null, 2));
    process.exitCode = 1;
  }
}
