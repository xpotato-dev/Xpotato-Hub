import { isAbsolute } from 'node:path';
import { isOwnerEnrollmentConfiguration } from '../../apps/local-hub/protected-owner-enrollment.mjs';
import { isSynchronousCapacityReader } from '../../apps/local-hub/domain/endpoint-capacity-display.mjs';
import { openOrchestratorBriefStore } from '../../apps/local-hub/orchestrator-intake.mjs';
import { openResidentBriefSource } from '../../apps/local-hub/mcp/resident-brief-source.mjs';
import { createOwnerCredentialCounter } from '../../apps/local-hub/owner-credential-counter.mjs';
import { createOwnerCredentialReader } from '../../apps/local-hub/owner-credential-reader.mjs';

const used = new WeakSet();
const enrollmentSelections = new WeakMap(), pilotSelections = new WeakMap();
export const isComposedPilotMount = (provider,selection)=>!!selection && pilotSelections.get(provider)===selection;
// Only an explicitly composed, in-process provider can expose the additional private mount.
export async function composePilotOwnerDeployment(selection,ingress) {
  const {matchesSingleHubIngress} = await import('../../apps/local-hub/owner-runner-join/single-hub.mjs');
  if (!matchesSingleHubIngress(ingress,selection)) throw new TypeError('Exact pilot ingress and Runner queue required');
  const provider=composeProtectedOwnerDeployment(selection);
  if (!provider) return null;
  const held=provider.readHeld();
  if (!held || !matchesSingleHubIngress(ingress,selection) ||
      held.trustedObservation.host.queue!==selection.observation.host.queue) return null;
  pilotSelections.set(provider,held);
  return provider;
}
export const isComposedOwnerEnrollment = (provider,held) =>
  !!held && enrollmentSelections.get(provider) === held;
const fn = value => typeof value === 'function';

// The deployment supervisor supplies held resources, never serializable proofs.
// The owner is a reader; the resident authenticator and policy are supplied
// independently. No owner callback is reused as a principal or intake approval.
export function composeProtectedOwnerDeployment(selection) {
  const { dataPath, ownerDb, ownerIngress, observation, residentIntake, formalization, signal, isHeld } = selection ?? {};
  const { issuer, origin, rpID, verifyIngress, resolveOwnerRequest, readPinnedOwner, mountOwner,
    visibleTaskIds, capacity, enrollment } = ownerIngress ?? {};
  const { host } = observation ?? {};
  const { projectId } = host ?? {};
  const { path, resolveResidentPolicy } = residentIntake ?? {};
  const { holdCanonical, verifyCandidateApproval, holdPublication } = formalization ?? {};
  if (!(signal instanceof globalThis.AbortSignal) || !fn(isHeld) || !host || !fn(host.authenticate) ||
      typeof dataPath !== 'string' || !isAbsolute(dataPath) ||
      ![holdCanonical, verifyCandidateApproval].every(fn) ||
      typeof projectId !== 'string' || !projectId || host.intake !== undefined ||
      typeof path !== 'string' || !isAbsolute(path) || !fn(resolveResidentPolicy) ||
      typeof issuer !== 'string' || !issuer.trim() || typeof rpID !== 'string' ||
      typeof origin !== 'string' || URL.parse(origin)?.origin !== origin ||
      !origin.startsWith('https://') ||
      ![verifyIngress, resolveOwnerRequest, readPinnedOwner, mountOwner].every(fn) ||
      !Array.isArray(visibleTaskIds) || visibleTaskIds.some(pair =>
        pair?.projectId !== projectId || typeof pair.taskId !== 'string' || !pair.taskId)) {
    throw new TypeError('Held owner and independent resident deployment inputs required');
  }
  if (used.has(selection)) return null;
  used.add(selection);
  let live = true;
  const current = () => {
    if (live) {
      try { live = !signal.aborted && isHeld(selection) === true; } catch { live = false; }
    }
    return live;
  };
  if (!current()) return null;
  const read = createOwnerCredentialReader(ownerDb);
  const update = createOwnerCredentialCounter(ownerDb);
  const exact = scope => scope?.issuer === issuer && scope.origin === origin && scope.rpID === rpID;
  const deploymentScope = Object.freeze({ issuer, origin, rpID });
  const capacityEnabled = capacity !== undefined;
  const { selectScope, readProjection } = capacity ?? {};
  if (capacityEnabled && ![selectScope, readProjection].every(isSynchronousCapacityReader)) {
    throw new TypeError('Synchronous protected selected registration and cache readers required');
  }
  if (enrollment !== undefined && (!isOwnerEnrollmentConfiguration(enrollment) ||
      enrollment.ownerStoreLock.requireDatabase() !== ownerDb)) {
    throw new TypeError('Independent consent and the held credential store are required for enrollment');
  }
  const enrollmentLock = enrollment?.ownerStoreLock;
  const enrollmentRead = enrollment?.readBrowser;
  const enrollmentConsume = enrollment?.consumeVerifiedConsent;
  const enrollmentSelection = enrollment === undefined ? undefined : Object.freeze({
    ownerStoreLock:enrollmentLock,
    readBrowser: (request,scope) => current() && exact(scope) ? enrollmentRead(request,scope) : undefined,
    consumeVerifiedConsent: (receipt,scope) => current() && exact(scope) &&
      enrollmentConsume(receipt,scope) === true && current(),
  });
  const owner = Object.freeze({
    ...(enrollmentSelection ? {enrollment:enrollmentSelection} : {}),
    visibleTaskIds: Object.freeze(visibleTaskIds.map(({taskId}) => Object.freeze({ projectId, taskId }))),
    readPinnedOwner: scope => current() && exact(scope) ? readPinnedOwner(scope) : null,
    resolveOwnerRequest: request => current() ? resolveOwnerRequest(request) : null,
    ...(capacityEnabled ? {capacity:Object.freeze({
      selectScope(request, context) {
        if (!current()) return undefined;
        return selectScope(request, context);
      },
      readProjection(selection) {
        if (!current()) return undefined;
        return readProjection(selection);
      },
    })} : {}),
    sessionConfiguration: Object.freeze({
      ...deploymentScope,
      verifyIngress: input => current() ? verifyIngress(input) : null,
      readOwnerCredential: scope => current() && exact(scope) ? read(scope) : undefined,
      updateOwnerCounter: input => current() && exact(input?.scope) && update(input),
    }),
  });
  const authenticate = host.authenticate.bind(host);
  const trustedObservation = Object.freeze({ ...observation, host: Object.freeze({
    ...host,
    async authenticate(request) {
      if (!current()) return null;
      const principal = await authenticate(request);
      return current() && principal?.projectId === projectId ? principal : null;
    },
    intake: Object.freeze({ path, async resolveResidentPolicy(project) {
      if (!current() || project !== projectId) return null;
      const policy = await resolveResidentPolicy(project);
      return current() ? policy : null;
    } }),
  }) });
  const held = Object.freeze({ dataPath, signal, owner, trustedObservation });

  let mounted = false;
  const deny = () => Object.assign(new Error('orchestrator-formalization-denied'), {status:403});
  if (!current()) return null;
  const provider=Object.freeze({
    readHeld: () => current() ? held : null,
    isHeld: value => value === held && current(),
    mountOwner: (api, lifetime) => {
      if (!current() || lifetime.aborted) throw new Error('Protected owner selection is no longer held');
      const cleanup = mountOwner(api, lifetime);
      if (!fn(cleanup)) return null;
      mounted = !lifetime.aborted && current();
      return () => { mounted = false; cleanup(); };
    },
    // Retained by the supervisor only; not part of the owner ingress or MCP.
    async formalizeBriefCandidate(approvalContext, input) {
      const active = () => mounted && current();
      if (!active() || !fn(holdPublication) || input?.projectId !== projectId) throw deny();
      const auth = trustedObservation.host;
      const source = openResidentBriefSource(path, {authenticate:auth.authenticate,
        resolvePolicy:auth.intake.resolveResidentPolicy});
      if (!source) throw deny();
      let store;
      try {
        store = openOrchestratorBriefStore(path, {
          resolveStanding: selector => active() ? source.resolveStanding(selector) : null,
          async holdCanonical(context, selected) {
            if (!active()) return null;
            const lease = await holdCanonical(context, selected);
            if (!lease) return null;
            const {path, project, ledgerId, restoreEpoch, expectedRevision, current, release} = lease;
            if (!fn(release)) return null;
            return {path, project, ledgerId, restoreEpoch, expectedRevision,
              current: () => active() && path === dataPath && fn(current) && current.call(lease) === true,
              release: () => release.call(lease)};
          },
          async holdPublication(context, subject, binding) {
            if (!active() || subject.projectId !== projectId) return null;
            // Return the original opaque lease so the store can release it
            // even if the selection disappears while this acquisition awaits.
            return holdPublication(context, subject, binding);
          },
          async verifyCandidateApproval(context, subject, binding) {
            if (!active() || subject.projectId !== projectId) return null;
            const approval = await verifyCandidateApproval(context, subject, binding);
            if (!active() || !fn(approval?.current)) return null;
            return Object.freeze({...approval, current: () => active() && approval.current() === true});
          },
        }, {requireResidentHandoff:true});
        if (!store) throw deny();
        return await store.formalizeBriefCandidate(approvalContext, input);
      } finally { try { store?.close(); } finally { source.close(); } }
    },
  });
  if(enrollmentSelection) enrollmentSelections.set(provider,held);
  return provider;
}
