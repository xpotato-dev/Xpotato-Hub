# One managed workspace per Hub attempt (private contract candidate)

**Status:** comparison logic only; not installed or enabled. No change to the normal Runner. A managed workspace registration is not a command-start receipt. The current Hub and Wkeep CLIs do not have an authenticated supplier that implements this contract together.

## Four parties, two permissions

- The local operator may *select* one enrolled Wkeep installation (for example `mode=wkeep, installId=wk1`). The identifier is a selector, not a path, proof or authority. The existing local allocator remains the default. Managed mode must be an alternative, not a decorator.
- The Hub authenticates the assignment and authorizes this worker's one start. In the current Runner this means a confirmed response to the actual `start({workId,attemptId})` in the current invocation after checking the claim, profile and scope and reserving the local start intent. A timestamp from disk or JSON is not a new permit.
- Wkeep's **independently enrolled local manager** authorizes the worker for this particular registration and use. The operator-selected installation resolves there to an authenticated Hub identity, manager and worker OS principals, scope, generation and the exact root/pool/ledger/fence object identities. Root paths or equal textual IDs supplied by the worker do not establish these facts.
- The execution adapter, if separately permitted and available, receives the *already bound* work directory from that manager. The manager owns workspace allocation. The worker never makes a second one and a successful registration cannot start a process.

## Intended sequence (not a new executable route)

1. Before consuming a Hub start, check the selected manager is live, at the correct generation, and authorized for this worker and managed pool; check the capacity of that pool. If not qualified, hold without claiming a new start, creating a directory or switching to local allocation.
2. Inside the existing Hub start invocation, correlate the authenticated reply with the assignment. Send the existing typed begin operation only once for the named attempt. For this namespace, `work_id=request_id=hub-<attempt UUID>`. This spelling is not sufficient to establish identity.
3. Under the manager's own fence, durably bind the authenticated Hub identity, Hub work/attempt IDs, installation and epoch to the Wkeep record and the precise child identity. Retain the association on the manager side (or an independently authorized manager-backed equivalent). The present isolated Go journal stores the Wkeep intent and physical binding, **not** the entire Hub association. Do not infer it from a UUID, mirror it from an untrusted second ledger, or import an existing folder. A partial or conflicting binding cannot be used for launch.
4. A separate exact-worker use lease must present that same child, without creation or path rediscovery. The holder must verify containment, generation, private root identity, worker permission and cancellation while the grant is live, not merely pass back a string. The OS launch boundary must preserve the same child identity across handoff and launch. If the platform only accepts a path and cannot prove identity continuity, retain the observation but **do not launch**. In particular, do not call the existing local `createAttempt` to fulfill a managed request.
5. Even if two authenticated facts match, one-use launch must remain owned by the worker/Hub start protocol. A read, recovered record, replayed begin or `matched` comparison can never substitute for the live unspent start and current lease. There is no atomic commit across the Hub and Wkeep assumed here. Lost starts remain uncertain; reconcile Wkeep read-only using an authenticated exact-attempt association. If accepted registration occurred before failure, keep that one folder. Do not reconstruct start authority or create another folder as recovery.

## Comparison and release gates

`apps/local-runner/wkeep-workspace-join.mjs` compares **data-only observations which trusted adapters would have normalized**. It has no I/O, install/registration surface, authority verification, startup or fallback. Even a caller supplying perfectly matching invented objects receives no authority. It returns no path, root facts or work IDs. The values `executionPermitted` and `createLocalDirectory` are always false. The process which supplies the observations must authenticate them independently.

| Evidence / operation | Current status |
|---|---|
| Hub start accepted; ordinary local Runner directory | Existing features; neither proves Wkeep registration. |
| Existing Go begin -> durable isolated reservation/binding -> cold read/replay | Verified on isolated Linux/Windows; not an enrolled manager. |
| Cross-check two scopes, epoch, work/attempt IDs and OS child identity | This candidate, pure synthetic contract checks. |
| Normal install supplies independently authenticated manager + worker and signed-in/established association with this Hub | Not demonstrated. No new account, mandatory admin, second PC or network transport is implied for standard read-only use. |
| Actual same-child work-directory transfer and process start under a real authorized worker | Not enabled. A filesystem identity comparison alone is not proof of OS process launch confinement. |

A safe trial uses only disposable data, no program launch via the managed workspace, no release/deletion and no normal Runner claim. Before enabling managed operation, independently test receipt loss, generation changes and the actual platform's held-directory transfer: stale, different or replaced objects must preserve existing data and prevent fallback.
