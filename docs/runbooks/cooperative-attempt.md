# Reserve a local workspace without starting a Runner

This optional paired preview runs on a single Windows x64 or Linux x64 PC as an ordinary user. It uses the standard Hub and Wkeep CLIs, not a service. It does **not** permit job execution, delete anything, or enroll an independent worker. Do not point this private preview at a production DB or home. The default Hub setup and its help output are unchanged.

1. With the matching Wkeep binary, run `wkeep cooperative plan --root <new-absolute-folder> --json` and then `init` with the same arguments. Never use an existing folder. The parent must be private, and the filesystem must be supported by Wkeep.
2. For an existing local Hub SQLite database explicitly opt in once:
   `node apps/local-runner/hub.mjs <absolute-hub-db> cooperative-select <absolute-wkeep-binary> <absolute-workspace-folder>`.
   The selection binds the local database's file identity, verified executable, root path and Wkeep installation file digest. No manual hash entry or administrator rights are needed. Replacing the database, helper binary or Wkeep installation is not an automatic migration.
3. For a normal, manually assigned arithmetic pilot task, before any worker claims it, invoke
   `node apps/local-runner/hub.mjs <absolute-hub-db> cooperative-register <work-id> <attempt-uuid>`.
   Use the IDs returned for the actual assignment, not an invented UUID. Before modifying the task's local routing, Hub requires an empty Wkeep lookup on the selected installation. Hub then durably reserves the tuple and a separate random request identifier before asking Wkeep for **one** new directory. Wkeep verifies the selected installation and exactly that request identifier under its existing native fence. It never calls the legacy directory allocator. The reservation forbids legacy claim/start for this attempt, even after restart, and is not an execution grant. Other assignments are unaffected.
4. Use `cooperative-status` with the same two IDs in a new process. If a registration response was lost, inspect first. Retrying the same register for a still-open assignment is safe: a recorded Wkeep reservation/child is not recreated. If the Hub process dies before sending, a verified absence allows the same request to continue; if the response is lost after Wkeep commits, the exact persisted request is recovered. If a separate ordinary Wkeep CLI has registered the same work ID, the different request identity makes that outcome unknown rather than adopting an unrelated directory. A reservation without a committed binding (including a crash after mkdir), partial journal or ambiguous occupant remains registration-unconfirmed/unknown; no automated repair, allocation or cleanup follows. On an uncertain read or an incomplete selection, retain data, do not switch roots or make a new ID. A historical binding does not prove the child is still in its original place.

This is cooperative storage, not protection from another program with the same user account. This preview correlates cooperative requests; request identifiers are not secrets or independently signed permissions. It does not defend against a same-user actor who reads and deliberately impersonates another request, or rewrites both ledgers. The one-to-one routing lives in two opt-in Hub tables and a start-blocking trigger; do not manually remove them to start the task. The previous preview schema lacks a request binding. Do not upgrade an existing preview mapping implicitly. There is **no** general worker handoff, un-enrollment or migration in this version. A failed attempt is not permission to repair its directory or retry through the legacy Runner. Status never issues a query for unrelated work and does not change either ledger. A validation read on first registration briefly holds the Hub write transaction; the Wkeep mutation is a separate step, never represented as a distributed atomic commit.

For isolated acceptance, build the matched Wkeep the matched child-observation revision (clean LF sources, such as a canonical Git archive) with Go 1.26.8, CGO disabled, `go build -trimpath -buildvcs=false`. Then run `node scripts/qa/wkeep-cooperative-attempt.mjs <absolute-wkeep> <disposable-local-parent>`. This intentionally leaves the generated temporary test directory in that parent for inspection. It uses the ordinary product binaries and product assignment API with temporary enrollment only. No real task, process, deployment or command execution follows. macOS and other unverified combinations do not activate this integration.

For isolated crash and competing-registration acceptance, run `node scripts/qa/wkeep-cooperative-abrupt.mjs <absolute-wkeep> <disposable-local-parent>`. Its QA-only external Node preload terminates the real Hub subprocess immediately before the real Go invocation or after its successful response; an independent real Go invocation also attempts the same work ID in the gap. None of these test hooks are present in the product entry or on an ordinary invocation. This proves these two process-loss boundaries and a normal separate caller conflict, not arbitrary power-loss recovery or same-user adversarial integrity.


## Optional Linux fixed arithmetic pilot (not general command execution)

This private preview adds one explicit local execution path on normal-user Linux x64 with a supported local filesystem. For registration-only Windows, use the matching Windows Wkeep and sibling fixed arithmetic adapter described below. Existing preview mapping schemas are not automatically migrated. The ordinary listener/Runner unchanged for unselected assignments.

With a newly selected, already registered manual arithmetic assignment, start the canonical pilot Hub listener on loopback with its existing TLS credentials:

    node apps/local-runner/hub.mjs <absolute-hub-db> serve 127.0.0.1 <port> <server-key> <server-cert> --enable-cooperative-arithmetic

This mode is explicit, never enables schedules, and collects no credentials. The ordinary enrolled runner uses its existing local TLS trust/client certificate, with a local config containing url, caFile, certFile, keyFile, stateDir. To process precisely the selected task only:

    node apps/local-runner/cli.mjs <absolute-local-config> cooperative-run <same-absolute-hub-db> <work-id> <attempt-id>

The enrollment, assignment claim and start transition remain Hub-authorized. Both peers re-observe the selected request and native Wkeep binding of the current child. Runner retains the physical Linux directory FD, then obtains a fresh, one-use start acknowledgement over actual local mutual TLS. The normal path-based allocator is never called. The fixed arithmetic child receives an inherited FD and a kernel directory reference for cwd; it checks both against the observed device/inode, performs arithmetic, and returns to the original Hub task via the ordinary durable outbox. The worker has no shell, arbitrary executable or command, and does not create or delete files in the workspace. A missing or uncertain start acknowledgement cannot launch; the outbox retains its intent. The separately scoped arithmetic outbox refuses unrelated pending results.

This is same-user cooperation, not adversarial isolation, and not proof of independent authority, general Codex launch, whole-process-tree cleanup, remote clients or Windows handoff. An invalid or replaced named child, wrong certificate, wrong attempt, prior consumed start or unsupported platform does not lead to legacy allocation. No automatic fallback. To validate the fixed synthetic workload using temporary local keys and actual loopback TLS, run `node scripts/qa/wkeep-held-arithmetic.mjs <matched-linux-wkeep> <private-disposable-parent>`. Unlike the previous record-only test, this deliberately executes a real bounded arithmetic-only Node subprocess after the verified start and checks the actual final Hub result.

## Optional Windows x64 fixed arithmetic pilot

The same explicit loopback listener flag and `cooperative-run` command are
available with this Windows candidate. Use **both matched private binaries**
in a local ordinary directory: `wkeep.exe` and its fixed sibling
`wkeep-cooperative-arithmetic.exe`. The program verifies both hashes before
use, not a path supplied by task input. Standard registration-only
commands do not require the extra helper. Existing Windows strong-mode
configurations, privileges, and processes are not changed.

Wkeep observes the exact recorded child on local NTFS with a normal
non-elevated token. Its historical ID is retained and the full 128-bit
FileIdInfo of the same handle is read separately. The separate arithmetic
adapter opens and retains every ancestor and the child without
FILE_SHARE_DELETE, preventing path renames/replacement during the
cooperative operation. The real registered client may send exactly one
bounded arithmetic request to this retained adapter **only after** the
canonical Hub TLS start acknowledgement. The child is the exact adapter
executable; Go passes the specified inheritable directory handle in its
Windows explicit handle list. The actual child checks both that inherited
handle and its real cwd with Win32 file IDs, and reports its arithmetic
result. No shell, workspace write or cleanup method follows. An invalid
certificate, different recorded/request identity, changed selected
installation or child, bad acknowledgement, early EOF, or already used
start does not authorize a fallback.

The server independently re-observes the same full NTFS identity at grant
time; the Runner's adapter retains its handle through execution. This is a
cooperative same-user binding, not protection from deliberate same-SID
modification or a malicious enrolled client. It is fixed arithmetic only,
not proof of a generic Windows job or arbitrary descendant cleanup.
The previous independent Linux pair remains fixed; this candidate
changes the Windows path and has not yet repeated Linux execution with the
new source. For a disposable Windows-only acceptance:
`node scripts/qa/wkeep-held-arithmetic-windows.mjs <absolute-wkeep.exe> <private-local-parent> <absolute-openssl.exe>`.
## Separate opt-in: Linux held Git preflight

The new path is intentionally base 6d51b1fc/a0943092, not a change to the
separate Windows arithmetic candidate. It uses the same ordinary non-root
Linux x64 Wkeep binary, native directory observation, and no new privilege
or credential source. The owner first approves the particular repo ID for
an already enrolled Runner using the existing `approve-git` command and
dispatches the existing `dispatch-git` profile with its full expected SHA.
The arithmetic registration does not accept that task. Explicitly select
the Wkeep installation as above, then:

    node apps/local-runner/hub.mjs <db> cooperative-git-register <work-id> <attempt-id>

This binds that exact work, attempt, repo ID, expected SHA and separately
reserved Wkeep request in one local durable selection transaction, then
registers the workspace. This is not a start grant. A separate repository
grant is still required for claim/start. The chosen task is withheld from
the old Runner path; no second workspace is created.

Place a small, ordinary, stand-alone repository in that already-recorded
workspace by the user's existing explicit preparation procedure. The pilot
does **not** copy, clone, populate or alter any existing repository.
The supported layout deliberately refuses links, external object stores,
linked worktrees, filters, submodules and nonstandard configuration in this
cooperative trial. Direct children are bounded and owned by the current
user. The same-account threat model is unchanged: independently malicious
concurrent mutation of the same account's source and ledgers is not covered.

Enable the separately named loopback listener flag, not the arithmetic flag:

    node apps/local-runner/hub.mjs <db> serve 127.0.0.1 <port> <server-key> <server-cert> --enable-cooperative-git

Use the standard local mTLS config with `gitPreflight` containing exactly
the fixed local executable and a single `checkouts` entry from the approved
repo ID to the recorded Wkeep child, alongside url, caFile, certFile, keyFile,
stateDir:

    node apps/local-runner/cli.mjs <config> cooperative-git-run <db> <work-id> <attempt-id>

With a matching grant and current held child, the ordinary Hub one-use
start and outbox are used. Runner retains both root and .git descriptors,
and the fixed recipe subprocess inherits them as fd3/fd4, independently
checks actual cwd and IDs, then uses the existing Git preflight allowlist.
All Git command cwd, GIT_DIR, GIT_WORK_TREE and the explicit config probe
map through held kernel directory references. The probe uses no optional
locks, lazy fetch, replacement objects, network protocol, hooks, user
configuration or shell. The defined return format remains the original
status, HEAD SHA and dirty flag (or its defined refusal code). No new Git
mutation, arbitrary commands, repository cleanup or strong independent
authority is offered. Linux only. The fixture acceptance runs
`node scripts/qa/wkeep-held-git.mjs <fixed-wkeep> <private-disposable-parent> <absolute-git>`,
prepares a generated toy repository solely inside that private trial, tests
the actual dirty status, and checks no file bytes, mtime, inode or Wkeep
journal change after the read and replay.

### Windows held Git continuation

This private integration combines the two earlier fixed Hub branches. Linux's
held-FD Git recipe remains as before. The Windows matched registration
executable and arithmetic sibling remain byte-identical to their previous
independently tested versions; add the separately pinned
`wkeep-cooperative-git.exe` sibling for Git only. The Git holder opens the
recorded workspace and its actual standalone .git directory with every
ancestor retained and no delete sharing. It validates the current Wkeep
binding, both full NTFS identities, and a bounded conservative local metadata
layout. An exact fixed proof child, launched **only after** the existing
canonical one-shot authenticated Hub start, explicitly inherits both
directory handles, reopens its actual cwd/.git and checks both complete
Win32 file identities. The holder remains alive with both handles during the
entire existing JS read-only Git preflight process sequence. The actual Git
process does not itself consume raw directory handles; its canonical
cwd and GIT_DIR are fixed to the proved paths whose replacement is prevented
by the native retained handles. The Git executable is explicitly local and
its file identity and bytes are compared before/after the recipe.

The same `cooperative-git-register`, `--enable-cooperative-git` loopback
listener and `cooperative-git-run` entry apply on non-elevated Windows x64.
No other Git operations or shell command are exposed. On EOF before
permission, mismatched identity, early holder loss, or a failed final
verification, no verified success is returned. Existing Windows Git init's
core.symlinks=false is permitted by the otherwise narrow local config
allowlist. The proof child does not perform file writes or permission
assignment, and the same-account process arrangement is not independent
protection from deliberately malicious local configuration. No generic
worker process supervision or deletion authority is claimed.

For Windows acceptance use
`node scripts/qa/wkeep-held-git-windows.mjs <absolute-wkeep.exe> <private-parent> <absolute-native-git.exe> <absolute-openssl.exe>`.

### Separate Linux x64 build trial (7050c931)

On a fresh, disposable Hub database and Wkeep root, use
`cooperative-select-linux-7050c931 <absolute-wkeep-path> <absolute-root>`
in place of `cooperative-select` to select the one separately reviewed Linux
build from Wkeep 7050c931 (SHA-256
`e0d20356419d986de9de90caa51786adcf37555b4c73fa4221a5182d9775bc38`).
Do not place it over a previously selected binary. Existing selections and
the original command keep their original pins. The alternative is neither
an upgrade/migration nor a Windows selection. A mismatched executable is
not accepted; no other digest can be passed on the command line. No grant
or listener is enabled by selecting a build. Subsequent registration,
single-use start and fixed local read-only Git checks are unchanged.

For a single private acceptance run use:
`node scripts/qa/wkeep-held-git.mjs <new-wkeep> <private-parent> <absolute-git> --linux-7050c931`.
The same run checks rejection by the original selector before adopting the new
pin. No production or remote Git access is required.

## Separate explicit official Codex read-only fixture recipe (private Windows preview)

The previous one-shot acceptance of the official CLI is recorded separately.
This candidate does not change installation defaults, ordinary arithmetic or
Git selection, watcher, schedule, or execution authorization. The operator
must explicitly choose `cooperative-codex-read` for one already selected
canonical arithmetic fixture task, with the existing local TLS listener and
runner config, and the additional config field
`codexRead: {recipe: "synthetic-sum-read-v1", executable: "<absolute native Codex executable>"}`.

This private optional recipe recognizes the exact previously observed official
npm native CLI 0.172.0 Windows installation/digest. Unknown versions, paths or
binaries hold; no installation, login, token transfer, auto-update, alternative
provider or extra credit purchase is attempted. A future regular public
package must replace this preview-specific release identity with an audited
official-version manifest, not ask normal OSS users to use a particular PC or
buy credits. Most ordinary OSS functions never use this recipe.

Only the explicitly constructed original synthetic Git fixture with one
values.txt containing 17, 25 and its fixed known public object identifiers
and no alternate repository/config is accepted. No arbitrary user checkout,
prompt, executable, model or arguments arrive from the Hub assignment.
The exact user-local official app-server account/rateLimits/model metadata is
queried without a refresh, thread or turn. Included ordinary usage must be
explicitly allowed, the balance must be zero with no extra credits, no spend
limit reached, room below the conservative 90% quota ceiling, and the fixed
model must be visible with low effort. Missing, stale or contrary evidence
holds without a model call. Normal global user guidance is maintained; it is
not copied into an artifact. Rules are not bypassed. Configured external
connectors, tools, memories, hooks, plugins and subagents are turned off
for this read-only ephemeral recipe. Only the fixed synthetic file bytes
are directly inserted into its explicit prompt.

The existing one-shot canonical start and selected Windows native dual-handle
holder are reused. The recipe computes only the bounded answer, with no
model filesystem tools. The ordinary result codec validates 42; the response
must be completed, exit zero, contain no observed action/tool event and no
reported conflicting model label. No automatic retry or fallback. The
ordinary model request label is not independent evidence of physical backend
routing. Quota metadata is point-in-time; resource availability is not
guaranteed later. No paid/reset credit is selected. This is not a claim of
arbitrary agent execution or private hostile-process isolation.

The candidate gate, fixed invocation/fixture validation and synthetic event
decoder have offline tests in official-codex-read.test.mjs. The actual prior
official use was one explicitly authorized acceptance using the equivalent
fixed invocation and same real Wkeep/Hub mechanism. A later, separately authorized one-shot acceptance on fixed 8c674e1 used the actual stock entry and returned 42 to the same isolated Hub task. No further model call was made for this combined candidate. The backend identity was not exposed; both acceptances were limited to the fixed synthetic fixture.

The private Windows preview recognizes the exact public Git for Windows
2.53.0.windows.2 synthetic template and initial commit, including its bounded
metadata. Construct it in an isolated fresh workspace with system/global Git
config disabled (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`),
both author/committer dates `2000-01-01T00:00:00Z`, and no custom template.
Use `git init -q --initial-branch=main`, write only UTF-8 (no BOM)
`values.txt` with the seven bytes `17, 25\n`, run `git add values.txt`,
then `git -c "user.name=Synthetic QA" -c "user.email=fixture@example.invalid" commit -qm "Synthetic fixed values"`.
The expected HEAD is `111928a3aff944bb08e43cf107b1036a3f820959`.
Extra directory entries anywhere in .git, modified template samples/reflogs/
configuration, nonregular metadata, and other index entries/extensions hold.
Only normal generated index stat words may vary; its one fixed tracked entry,
cache tree and checksum are checked. These checks are for the bounded local
cooperative fixture, not hostile same-user filesystem isolation. The model
receives the verified values, not full metadata or repository files. Changes
to the Git template/tool version may require a separately reviewed fixture.
The offline check can be repeated by setting `QA_SYNTHETIC_ROOT` to an
absolute path of that fixture; negative metadata tests modify only a new copy.

The response gate requires exactly one `turn.completed` event with finite
non-negative safe-integer input/cached/output token counts (cached no greater
than input). If a model field is present on an event/turn/item, it must be an
exact string match to the requested model; different or malformed values
are explicit conflicting/invalid observations, not missing data. When no
model field is exposed, the observation stays unknown. Even an exact
reported request label does not independently verify backend routing.
