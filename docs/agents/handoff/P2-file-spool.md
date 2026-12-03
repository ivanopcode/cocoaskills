# Directory mailbox

The host remains the only writer into a running session (book §07). Incoming envelopes are untrusted mailbox data (book §24). A filesystem producer publishes one document in the private station incoming directory, with a stable request id. It has no station-control token, sender authority or delivery-mode selection. The station owns its SQLite cursor, deduplication and turn/ACK lifecycle.

An intake lock serializes hosted and MCP/native consumers. After inspecting the producer's entry with no-follow opens, intake moves it into a private claim directory and confirms the identity and contents under that claim. A restart replays claims through the same idempotent insert. Commit precedes removal. A new file published under the original producer name cannot be removed by cleanup of a previous claim. The station account must retain exclusive mutation of its manager-private claim and database state. The host watches directory events, registering before its initial scan. Native and MCP readers can import on demand without an agent-side wait. A missing platform notification primitive falls back to the host's configured interval.

## Producer contract

A file-queue station (including MCP backed by file-queue) creates `incoming/` in its station directory. Existing stations initialize the directories on first host startup or pull. The directory mode is 0700. Choose an immutable ASCII station item id of at most 96 characters and publish `<id>.json` using the same id inside the envelope.

```json
{"schema":"csk-file-queue/1","id":"request-0001","text":"Review the attached update."}
```

Write to a fresh hidden temporary file with mode 0600, flush and fsync its bytes, then rename it inside the directory. Fsync the directory for a durable producer receipt. Only the three displayed members are admitted. Use a new id for changed content and leave an already pending producer filename alone. The station passes the body as untrusted data and records an empty sender. The established authenticated station-to-station mail_send path retains its address selection and original sending station id.

Each regular, singly linked, operator-owned ready file must be at most 128 KiB. The decoded UTF-8 message is limited to 64 KiB. A consumer examines up to 128 directory entries per directory per pass. Larger valid bursts continue in bounded batches. When retained invalid entries or abandoned writer temp files fill a scan, the station status reports `station_spool_capacity`; the producer should reconcile its files. The first outstanding validation/ingestion error is exposed as `file_queue_error`. Unrecognized schemas, wrong names, invalid JSON, unexpected sender claims, unsafe links and conflicting duplicate ids do not become new turns. A duplicate of the same immutable message preserves its existing queue state.

The host status identifies `kqueue`, `inotify` or `timer` as `file_queue_trigger`. kqueue and inotify are armed before the initial scan. The fallback uses the configured station poll interval. Recoverable claim/SQLite failures also receive bounded retry. Pausing a station still permits ingestion, while the dispatcher retains authority over wake limits, debounce, busy boundaries and delivery. There is no agent-side waiting process. MCP queries and authenticated native boundary hooks can pull a deposit even with no running host.

## Lifecycle and uncertainty

Filesystem intake takes the same private spool lock as station archival. It checks the station directory identity after acquiring the lock and pins it through SQLite commit, claim cleanup and diagnostic updates. rm refuses a nonempty producer or claim directory or concurrent intake. The archive operation checks both directories again after its rename to detect a deposit that raced its first check. A file-queue MCP process retains a handle to the station generation for its lifetime and checks it under the lock before reading, acknowledging or sending. Retired handles cannot act on a new station with the same id.

A failed input remains on disk. Invalid published entries can be inspected at their producer name; valid files moved into `spool-claimed/` are manager-private and replay on restart. A conflicting request id retains the original database row and preserves the other input for explicit reconciliation. Producers should use the current station path and stop publication before station removal; holding an old producer directory descriptor across an archive addresses the retired mailbox. The host does not delete or truncate a producer's replacement entry.

## Execution evidence

On macOS the public station-up fixture observed kqueue delivery with its timer configured to 120 seconds, pause/resume with no unsolicited turn, empty sender identity and a verified conversation continuation. The neighboring GUI, hooks, external-mail, reconciliation and existing station suites passed 60 tests in 32.67 seconds. The final closure ran 49 spool, core station, hook and external-mail tests in 23.61 seconds (work/.temp/spool-tests/final-closure.log). Strict mypy reported no issues in six changed modules (work/.temp/env-mypy/spool-mypy-02.log). The independent reviewer accepted the final implementation after 46 fixture checks and the archive-boundary and stale-MCP corrections. Linux runtime evidence is recorded independently in the delivery environment report.
