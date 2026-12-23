// Lifecycle coordination for one trusted supervisor selection. This does not
// resolve an owner, authenticate an approval, or authorize a restore.
const purpose = 'formalize-resident-brief-candidate/v1';
const validId = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u.test(value);
const isBinding = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);

export function createProtectedPublicationSupervisor({
  projectId, ledgerId, restoreEpoch, readPublicationAuthority, commitRetirement, now = Date.now,
} = {}) {
  if (![projectId, ledgerId, restoreEpoch].every(validId) ||
      ![readPublicationAuthority, commitRetirement, now].every(value => typeof value === 'function')) {
    throw new TypeError('Independent publication and retirement authorities required');
  }
  const scope = Object.freeze({projectId, ledgerId, restoreEpoch});
  let accepting = true, active, retirement, retirementContext;
  const mismatched = subject => subject?.purpose !== purpose || subject.projectId !== scope.projectId ||
    !Object.isFrozen(subject) || !Object.isFrozen(subject.canonical) ||
    subject.canonical?.ledgerId !== scope.ledgerId || subject.canonical.restoreEpoch !== scope.restoreEpoch;
  const safeCurrent = authority => {
    try {
      if (authority?.current() !== true) return false;
      const at = now();
      return Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(authority.expiresAtMs) &&
        at < authority.expiresAtMs;
    } catch { return false; }
  };

  return Object.freeze({
    async holdPublication(context, subject, binding) {
      if (!accepting || active || mismatched(subject) || !isBinding(binding)) return null;
      let authority;
      try { authority = await readPublicationAuthority(context, subject, binding, scope); }
      catch { return null; }
      // Acquisitions awaiting a remote/async authority must recheck admission.
      if (!accepting || active || mismatched(subject) || authority?.purpose !== purpose ||
          authority.projectId !== scope.projectId || authority.binding !== binding || !safeCurrent(authority) ||
          !accepting || active) return null;
      const held = Promise.withResolvers();
      active = held;
      let live = true;
      return Object.freeze({
        purpose, projectId:scope.projectId, binding,
        current() {
          live = live && active === held && safeCurrent(authority) && active === held;
          return live;
        },
        release() {
          if (active !== held) return;
          live = false;
          active = undefined;
          held.resolve();
        },
      });
    },

    // This is private to the already-authorized supervisor, not an ingress.
    // The configured authority must authenticate context before persisting a
    // revocation or restore. An unsuccessful retirement leaves admission shut.
    retire(context) {
      if (retirement) {
        if (context !== retirementContext) return Promise.reject(new Error('Publication selection already retiring'));
        return retirement;
      }
      accepting = false;
      retirementContext = context;
      retirement = Promise.resolve(active?.promise).then(async () => {
        if (await commitRetirement(context, scope) !== true) throw new Error('Publication retirement unconfirmed');
        return true;
      });
      return retirement;
    },
  });
}
