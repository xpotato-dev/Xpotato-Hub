# Protected owner host integration

The opt-in in-process entry is `startProtectedOwnerHost` in
`apps/local-hub/protected-owner-host.mjs`. The normal CLI, SEA, and Tailnet
viewer do not select or mount it. The returned owner methods are private
to the embedding host, not routes on the ordinary Viewer.

The deployment host must independently supply:

- a protected HTTPS ingress, the previously enrolled and pinned owner
  credential, its atomic counter store, and a request resolver tied to the
  authenticated browser;
- an explicit project/task allowlist, the existing canonical ledger and
  private intake store, plus an authenticated and current policy selecting
  the resident and orchestrator for that project;
- the existing registered Runner/observation adapter, TLS and an abort
  signal bound to the deployment lifetime.

The owner session permits readback only. It does not grant resident or
orchestrator identity, accept intake, authorize a Runner, or register an
owner. The separately authenticated resident can offer a brief through the
existing resident source. The orchestrator still uses the existing scoped
intake method; its receipt is not dispatch authority. The ordinary Viewer
does not gain write or owner-session routes.

**Deployment HOLD:** no independent production ingress, owner pin or
authorization is provisioned by this adapter. Do not substitute request
headers, Viewer options or environment variables for these inputs. Without
a trusted embedding host this is not a production installation path.

## Packaging boundary

`scripts/distribution/protected-owner-entry.mjs` is the input adapter for a
separately verified embedding launcher. It expects one held provider snapshot,
ongoing independent currentness, and a synchronous owner ingress mount.
Mounting must be atomic or self-clean on failure and return a synchronous,
nonblocking teardown. The provider owns TLS and forwards no generic HTTP hop.
Exact authority and transport checks are additional to, not a replacement
for, the existing per-request owner resolver. The mount is revoked on abort
or observed selection loss; the provider must signal unconditional loss even
while requests are idle.

The distribution launcher exposes the same fixed entry to a trusted
in-process embedding host. The stock executable supplies no such provider:
no flag, environment variable, external module, service identity, or
request can opt in. The ordinary loopback Viewer remains unchanged.
If an explicitly composed protected start fails, it does not fall back
to the ordinary launch.

The SEA build packages the exact protected dependency closure and places
the locked, self-contained ESM passkey verifier at the existing static
import path alongside its notices and license manifest. It does not
discover providers or install a Windows service. The local fixture
exercises the source launcher with a synthetic trusted provider, not an
installed service, native SEA, or production ingress.

Redistributors must ship the generated notices and license manifest with
the download; embedding them in temporary runtime assets does not make
them visible to recipients.

## Held deployment composition

A reviewed in-process supervisor can construct the launcher provider with
`composeProtectedOwnerDeployment`. It selects the canonical data path,
a held SQLite credential handle, the owner ingress and pin, a private
resident source and current policy, and separate canonical approval
and restore-continuity capabilities. The credential handle remains
owned by the supervisor. The adapter installs only the existing reader,
counter and signed-session implementation, with no registration capability.

The returned private provider can formalize a pending receipt after mount,
using the very same resident store and current standing policy. It
requires a separate opaque approval context, a held lease for the exact
selected canonical ledger, and the existing verified approval of the
specific receipt. Neither the mounted owner API nor MCP can invoke this
method; adoption creates an unassigned task, not dispatch permission.
The lease provider must hold canonical selection and restore fencing
through durable publication, not merely return a currentness predicate.
The writer checks the held selection and the approval again immediately before
submitting the atomic rename. Protected formalization also requires a separate
`holdPublication` supervisor method for the exact approval context, subject and
approval binding. The returned lease identifies that purpose, project and
binding. Its synchronous `current` check and `release` method are private to the
writer. A missing or mismatched lease denies publication without affecting
read-only owner access or the resident briefing inbox.

The supervisory authority must serialize external revocations with acquisition
and release: deny acquisition after revocation, and do not acknowledge a
concurrent revocation as complete while an existing writer holds the lease.
Acquisition must not re-enter or wait on the canonical ledger lock. The writer
retains this fence until rename completes or fails, then releases the canonical
lease. It does not invent a fence from a currentness predicate or provision the
external supervisory authority. A provider that fails while acquiring must
clean its own partial lease.

This composes capabilities but does not supply independent owner ingress,
authentication, approval or storage continuity in the stock distribution.

## Optional protected capacity hint

An embedding supervisor may configure a private `ownerIngress.capacity` with
two synchronous, read-only callbacks. This does not enable the feature in a
stock binary, ordinary loopback Viewer, Runner transport, MCP or CLI.
The existing mounted HTTPS `GET /owner/self` is the sole response that can
carry it. There is no new route, forwarded credential or rewritten request.

- `selectScope(request, ownerContext)` uses the exact request that the existing
  owner service authenticated and the verified private context. It independently
  looks up the authorized selected endpoint in the current authoritative Runner
  registration; it must not use request parameters or a Viewer snapshot as
  authority. Return the selected `endpointId`, the canonical `expectedScopeRef`,
  an opaque stable `binding` for this registration generation,
  `registrationCurrent: true`, and `certificateExpiresAtMs`. Return no value
  on registration/identity uncertainty, revocation or stale evidence. An old
  binding must not be reused following replacement or re-enrollment.
- `readProjection({ endpointId, expectedScopeRef, nowSeconds })` reads one
  already authenticated, nbeat-validated fresh observation from a private
  in-memory cache. It does not probe a drive, fetch remote data, or grant
  workspace, quota, scheduling, execution or cleanup rights.

Before disclosure, the owner service revalidates the existing owner session
and private registration generation on that same request; loss of the
original session rejects the owner response. A missing or rejected observation
omits `ownerCapacityHint`. Its two public fields are `availableBytes` (a safe,
nonnegative integer, including zero) and `expiresAtMs` (bounded by the current
owner session, the current certificate and the observation expiry). The
existing `Cache-Control: no-store` remains. It does not return an endpoint ID,
registration generation, scope reference, private path, raw report, or any
other person's capacity.

The protected host must retain and revalidate the session and registration
sources for each request. A previous successful GET does not establish
continuing entitlement. No production capacity provider, TLS deployment, or
protected browser display is installed or supplied by this optional bridge.

## Read-only release preflight

Run `node scripts/distribution/protected-release-preflight.mjs` to see
which protected deployment evidence still needs independent verification.
Exit 1 means HOLD; extra arguments are rejected with exit 2. A compatible
Node version means only a stable Windows x64 Node 26 runtime was detected,
not that it matches the installer’s declared pin, `26.14.0`. The diagnostic
reports a pin match or mismatch separately, even on otherwise compatible
Node 26. Neither result verifies official binary provenance or a SEA build.

Before release, separately verify the official runtime's provenance, the
actual held provider and protected HTTPS owner route, real initial enrollment
and signed login, independent approval and its publication fence, and the
native unsigned SEA build and launch against the same exact candidate.
The preflight does not read credentials, accept evidence files, start a
listener, build anything, or authorize deployment. Successful synthetic
diagnostic records and an unsigned SEA cannot replace independent protected
review, approval or release signing.

## Optional browser passkey enrollment

A separately reviewed supervisor may supply `ownerIngress.enrollment` with
the held owner credential-store lock and two independent synchronous
ports. The launch provider can mount its private `enroll(req,res)` only for
the exact existing protected HTTPS authority, at GET `/owner/enroll` and
same-origin POST `/owner/enroll/options` or `/owner/enroll/complete`.
No stock launcher, ordinary Viewer, insecure proxy, environment or query
parameter enables this port. The provider owns ingress and routes the genuine
TLS request. Use a browser-accessible, independently trusted certificate.

`readBrowser(request,scope)` returns the authenticated enrollment browser`s
stable private context, an independently current opaque enrollment-operation
identity, and, before issue only, an opaque consent receipt. Changing or
withdrawing an operation cannot complete an older browser challenge.
This is a separate independently established operator/browser binding, not
a request-supplied identity or receipt. Re-read it for every authorization
boundary, and return no context on revocation, expiry or loss of hold. The
context must remain verifiable through completion even after its receipt is
spent. `consumeVerifiedConsent(receipt,scope)` must synchronously verify and
spend the independent exact-scope consent once. The same trusted host must
provision the existing claim schema and retain the dedicated store lock.

The browser invokes its own passkey API. The service binds a short challenge
to one held browser and exact RP/origin, requires user verification, and
persists only credentials verified by the locked WebAuthn library through
the existing atomic claim store. The existing independent owner-pin holder must explicitly allow initial enrollment before issuance and completion. It never returns the claim or issues a
viewer, resident, Runner, or owner session. After enrollment the independent
pin supplier must confirm the exact persisted credential and version;
sign-in still requires a fresh signed assertion. Failure to provision the
authentic provider or pin leaves access on HOLD. Do not recover by deleting
a credential or bypassing an operator`s approval.

The protected entry accepts enrollment only from the same locally composed
provider and its exact held snapshot. A copied provider/snapshot cannot mount
this interface. This check is not host authentication and does not provision
authority. A host must use the same packaged module instances and existing
trusted in-process supervisor boundary.
