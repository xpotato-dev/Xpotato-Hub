// Explicit embedding boundary. No normal CLI/SEA route mounts this API.
// The host must independently establish and retain the protected HTTPS
// ingress, existing owner pin, private stores and scoped resident policy.
import { startLocalHubRuntime } from './local-runtime.mjs';


export async function startProtectedOwnerHost(input={}, proof=undefined) {
  const {dataPath, port, signal, owner, trustedObservation}=input;
  const pilot=proof !== undefined && (await import('../../scripts/distribution/protected-owner-entry.mjs')).consumePilotRuntimeStart(proof,input);
  if (proof && !pilot) throw new TypeError('Unrecognized pilot mount');
  const host = trustedObservation?.host;
  const projectId = host?.projectId;
  if (!(signal instanceof globalThis.AbortSignal) ||
      !Array.isArray(owner?.visibleTaskIds) ||
      typeof owner?.readPinnedOwner !== 'function' ||
      typeof owner?.resolveOwnerRequest !== 'function' ||
      typeof host?.intake?.resolveResidentPolicy !== 'function' ||
      typeof projectId !== 'string' ||
      owner.visibleTaskIds.some(pair => pair?.projectId !== projectId)) {
    throw new TypeError('Independent owner and resident host inputs required');
  }
  if (signal.aborted) return null;
  const visibleTaskIds = owner.visibleTaskIds.map(pair => ({ ...pair }));
  // Deliberately no bootstrap: read-only owner authentication is not
  // independent consent, an MCP principal or dispatch authority.
  const servicesModule = await import('./protected-owner-services.mjs');
  const createServices = pilot ? servicesModule.createPilotBoundOwnerServices : servicesModule.createProtectedOwnerServices;
  if (signal.aborted) return null;
  const ownerServices = createServices({
    sessionConfiguration: owner.sessionConfiguration,
    resolveOwnerRequest: owner.resolveOwnerRequest,
    readPinnedOwner: owner.readPinnedOwner,
    ownerCapacity: owner.capacity,
  });
  let stopped = false;
  const stopOwner = () => { stopped = true; ownerServices.stopOwnerSessions(); };
  signal.addEventListener('abort', stopOwner, { once:true });
  const resolveResidentPolicy = host.intake.resolveResidentPolicy.bind(host.intake);
  const observed = { ...trustedObservation, host:{ ...host, projectId, intake:{
    path: host.intake.path,
    async resolveResidentPolicy(selectedProject) {
      if (stopped || signal.aborted || selectedProject !== projectId || host.projectId !== projectId) return null;
      const policy = await resolveResidentPolicy(selectedProject);
      return stopped || signal.aborted || host.projectId !== projectId ? null : policy;
    },
  } } };
  let runtime;
  try {
    runtime = await startLocalHubRuntime({
      dataPath, port, signal,
      viewerOptions: { visibleProjectIds:[projectId], visibleTaskIds },
    }, observed);
    if (!runtime || signal.aborted || typeof runtime.recordResidentBrief !== 'function') {
      await runtime?.close();
      stopOwner();
      signal.removeEventListener('abort', stopOwner);
      return null;
    }
  } catch (error) {
    stopOwner();
    signal.removeEventListener('abort', stopOwner);
    throw error;
  }
  const closed = runtime.closed.finally(() => {
    stopOwner();
    signal.removeEventListener('abort', stopOwner);
  });
  return Object.freeze({
    // This interface is private to the authenticated deployment host.
    owner: Object.freeze({
      ...(pilot ? {readCurrentOwner:ownerServices.readOwnerIdentity,targetOptions:ownerServices.targetOptions,checkTarget:ownerServices.checkTarget} : {}),
      readSelf:ownerServices.ownerSelf,
      begin:ownerServices.beginOwnerSession,
      finish:ownerServices.finishOwnerSession,
      logout:ownerServices.logoutOwnerSession,
      canEnroll:ownerServices.canEnrollOwner,
    }),
    viewer: runtime.viewer,
    recordResidentBrief(request, input) {
      if (stopped || signal.aborted) throw Object.assign(new Error('protected-host-closed'), { status:503 });
      return runtime.recordResidentBrief(request, input);
    },
    close() { stopOwner(); return runtime.close(); },
    closed,
  });
}
