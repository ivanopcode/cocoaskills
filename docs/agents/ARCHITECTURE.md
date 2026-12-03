# Local agent stations

This design targets candidate 1e2c830. The normative source is environments revision 1 at 015993d. Chapters 07 and 24 of the Swarma book at bc1132c separate the launch request, the lifetime of the session and the authority to deliver input.

## Data and ownership

The existing installer owns Skillfile, project and global skill links, shell initialization, shims and MCP projections. A profile resolves a distinct, role-scoped package closure. The profile store lives next to config.json under the manager home. Installation snapshots source bytes and binds the ordered set to a lock digest. The managed-home writer consumes that immutable material. It records its writes in a marker. Runtime-created auth stores and transcripts are outside its ownership. The project clone stays the working directory of the child.

An adapter maps an environment ID to its home mechanism, root document, skills, launch channels and model arguments. Resolution checks ownership and drift and returns a versioned fragment. The native launcher first resolves policy, acquires the home lease, rechecks the generation and applies the same fragment. Only manager-controlled command roots can extend PATH. The execution layer takes argv elements and a mapping. There is no shell interpolation.

## Transactions and concurrency

Profile and configuration writes serialize at the manager root. Stage and validate new content before switching the active generation. Save the previous config bytes before upgrading its schema. Home changes must refuse symlink escapes, foreign ownership and unrecorded edits. A lease covers the lifetime of the actual agent. Recovery may declare a session unknown. PID existence alone cannot authorize takeover or signal delivery.

## Host and bridge

A station record binds one project, role, environment, model, effort, runtime and kind. The host owns a private local control endpoint, the session writer and the durable inbox. Persist a stable item ID before dispatch, mark uncertainty before a possible side effect, and require a positive protocol receipt before recording completion. After loss of the host, uncertain work requires reconciliation. Rate limits, pause and debounce act before an attempt to launch. A mail plugin watches or counts outside the agent. MCP supplies pull operations to an already-running turn.

A runtime may admit a new turn only with positive idle evidence. Separate transports have separate readiness signals. GUI instance presence proves liveness only. Human attach must use a vendor-supported client and must preserve input ownership. Chapters 07 and 24 describe higher isolation levels. This design runs the user's level-zero host and runner under one account.

## Private layout

| Relative to the directory containing config.json | Ownership and lifetime |
|---|---|
| environments/profiles, environments/locks, environments/store | Registrations, complete CCJ identities and checked package bytes. A role name resolves to a specific generation |
| environments/homes/PROFILE/ENV | Vendor home and .agent-environment.json. The OpenCode layout adds the native opencode child under the XDG parent |
| environments/ownership/PROFILE/ENV | Manager-only marker digest, file receipts, origin binding, local process lease and GUI/host reservation fences |
| environments/trust/grants.json | Exact-path consent history with repository identity. A stale tuple cannot become a new grant during resolve |
| state/home-leases/v1 | External reservation ledger, immutable acquisition bindings and audited terminal events. The local host and direct-PID mechanisms are separately identified |
| stations/ID | Private station record, control token, socket, host lock, queue.sqlite and operation log. Unknown rows keep their observed request identity |
| hosts/claude_desktop/PROFILE | Private Desktop instance data. Independent of CLI transcripts |
| launch-defaults.json | Optional machine defaults for model, effort and permission selection |

The native selector never discovers an executable from a newly prepended command root. It resolves the vendor executable first. The station creates runtime processes in their own groups. A persisted spawn reservation covers the interval before a headless process can be bound to its observed PID and kernel birth identity. Native exec retains the home descriptor and records its own incarnation. If a supervised live receiver closes descriptors and its host disappears, an unreconciled station fence blocks other writers. Reconciliation of queue effects and proof of process termination are separate decisions.

For filesystem-only producers, file-queue intake uses a private incoming directory and a private claim directory inside the station. An envelope carries a stable ID and untrusted text. It cannot assert a sender grant. Intake binds the exact file and station generation, commits deduplicated content to SQLite and only then removes the observed claim. The receipt and contents are independent of the original pathname after it is claimed. Native OS directory notifications wake the host; a bounded timer is the fallback when the notification API is unavailable.
