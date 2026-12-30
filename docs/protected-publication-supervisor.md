# Protected publication supervisor adapter

The stock launcher installs no supervisor. `createProtectedPublicationSupervisor`
is a private composition utility for a separately authorized, single-process
deployment supervisor; it is not called by the stock executable. It issues a
lease only while a current authority supplied by that supervisor validates the
exact adoption purpose, project, ledger, restore epoch, and approval binding.

Supply `readPublicationAuthority` from the deployed approval verifier. It must
authenticate the opaque approval context and return the independently validated
binding, expiry and currentness predicate. The adapter cannot authenticate this
source itself. Supply `commitRetirement` from the deployed authority or restore
coordinator; success must mean its revocation or invalidation is durable. The
adapter never creates or rotates external grants, owners, restore epochs, or
trust records.

A trusted embedding host passes only `holdPublication` to the existing protected
composition. It retains `retire` privately. Every competing revocation and restore
for this selection must enter through `retire`, which refuses new holds
immediately and defers the authoritative mutation and its acknowledgment until
the outstanding writer releases. Multiple processes or out-of-band changes must
use a real external transaction/fence that covers those processes, or leave
formalization disabled. This single-process adapter is not a substitute for it.
A failed retirement closes admission and needs a newly authorized selection
after reconciliation; it never silently resumes the old selection.

The older self-note intake anchor is a distinct journal, with a distinct
authorization process. Do not repurpose it as a resident-brief approval.
No unsigned stock build or fixture constitutes a deployed supervisor.
