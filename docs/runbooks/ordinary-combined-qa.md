# Ordinary single-PC integration candidate

This private source candidate joins the previously reviewed standard first
start/Setup branch, the separate three-tool local diagnostic branch, and the
explicit cooperative Runner branch. Ordinary operation does not require
administrator privileges, a second PC, the protected owner deployment,
Tailscale, or an AI account.

## Standard viewer

With Node.js 24, from a fresh checkout:

```sh
node server.mjs --init
node server.mjs
```

Only a genuinely new ledger is initialized. A missing previous ledger with
existing recovery artifacts is refused; an existing ledger is preserved. The
ordinary HTTP viewer is local and read-only. See [Windows setup](../../scripts/distribution/windows/README.md)
for the separately built standard GUI/PowerShell install. The stock Windows SEA
embeds the guard modules statically required by the normal viewer's storage
and transport, not the optional Runner CLI or Codex CLI preview. Running the
viewer never chooses a worker.

## Explicit optional tools

See [local diagnostic CLI](../../apps/local-hub/optional-tools/README.md)
for pScope, nbeat and Wkeep status. Existing v1 and v2 defaults, previous
pinned binaries, and the explicit Windows-native and nbeat-capacity trial
selectors are retained. These reports observe only supported capabilities;
they do not issue a permit, start an assignment, or delete anything.

The diagnostics' Wkeep inspection pin is still the earlier independently
reviewed 974f26cb distribution. It is not silently replaced by the cooperative
7050c931 executable. Selecting the latter for execution-related work and
measuring its status in the same diagnostic invocation would require a
separately reviewed new diagnostic package/explicit pin, not a manual hash
override. Existing diagnostic and cooperative artifact selections stay
distinct.

## Explicit cooperative work

See [a selected cooperative attempt](cooperative-attempt.md): the Runner's
separate SQLite assignment ledger, one explicitly selected Wkeep managed root,
registration and status, real local TLS claim and one-use start, retained
directory identity, and bounded results remain separate from the viewer's JSON
ledger. Registration or diagnostics never authorize execution. The fixed
Linux and Windows arithmetic/Git recipes are opt-in. Linux 7050c931 has its own
new explicit selector; legacy Linux and Windows pins are unchanged. No
automatic migration, broad shell execution or deletion.

The fixed Windows official-Codex preview is a separate explicit
`cooperative-codex-read` source CLI, not a normal installer prerequisite.
It accepts one fixed public synthetic fixture and an existing separately
approved task only. The earlier fixed 8c674e1 component was actually accepted
once with an included-use gate and no extra credits; the merged candidate has
not made another model call. Requested model label is not backend
verification. Portable official-tool identity/selection and a distinct general
task authorization/result contract are still required for arbitrary
repositories/tasks. macOS native execution and this combined Windows installer
are not established by the earlier component trials.

## Scope of this integration

The protected owner source already present in the standard lineage remains
opt-in; later issuer/SCM/installation custody candidates are not included.
No real protected deployment, registry/account/credential changes, existing
data migration, external calls or public release are implied. Previous
component evidence and any new merged-code regressions are documented
separately; component success is not a claim that a new combined installer,
official remote CI or production service has been accepted.
