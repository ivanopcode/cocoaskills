# Station amendments for discussion

## CIP-0024 and station/1

The local station record names an exact project checkout, installed role, environment ID, interface, model/effort, runtime, mail address, context mode and wake policy. The csk host persists queue disposition, session identity and a journal, owns an authenticated local control endpoint, and holds a home lease across child execution. A transport request has no implicit sender authority. A failed fetch, unavailable runtime or incomplete turn must retain a distinguishable outcome.

The local resolve/launch boundary implements selected station behaviours. It does not implement station/1's complete dispatcher, launch receipts, shared board registry, 22-state transition table, OS-user isolation or multi-host fencing. Specify level zero separately so its local process observations cannot be mistaken for these stronger guarantees. Proposed external plugin identifier: `csk-station-plugin/1`. Define an idempotency scope and crash policy for a process that accepts a request before its caller loses the reply.

## D0021

Replace the retired ax route with a typed launcher request, runtime-specific executor and explicit ownership of the input channel. A native launch may return control to the runtime. A hosted launch retains a single writer and exposes wake, status, stop and deliver operations. Native continuation requires positive evidence of the target's current binding. Never fall through to terminal input on a failed receiver lookup.

## CIP-0036

Separate instance binding from session delivery in the capability set. A verified process, per-profile user-data directory and matching singleton prove an instance binding. They do not grant authority to submit a turn to any session. The new-turn candidates are addressed native ingress, a GUI client attached to a host-owned server, negotiated MCP push that explicitly starts a turn, or a turn-boundary hook. Notify-human is a separate fallback that leaves letters pending. GUI resume belongs to the vendor session list.

The local OpenCode HTTP tests exercise scoped server submission and completion. They do not establish live rendering in a second GUI client or writing exclusion there. No new attended GUI receipt accompanied GUI-PROBES.md. Keep the Draft capability conditions pending the versioned C, X, O and A-series probes. Treat any positive finding as specific to the tested build and exact home/session pairing.

The local mailbox subprocess contract was exercised with an external executable. The host persists identified inbound items before acknowledging their transport. OpenCode station attach now emits selected, read-only host observations. Its output contains neither the server password nor a writable server descriptor. These observations narrow the remaining O1–O6 question to independent native or GUI client arbitration and rendering.

For runtimes that write structured process output, require the result to identify the pinned session. An exit code alone cannot complete headless work. The host accepts a bounded frame while the child is running and parks uncertain work before any replay. The external plugin's claimed continuation is compared again at the dispatch boundary.
