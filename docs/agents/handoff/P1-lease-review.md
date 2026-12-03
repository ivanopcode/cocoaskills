# Independent lease review

The external request store binds acquisition intent and terminal evidence under a manager lock. Positive external bind/release require an authoritative observer and currently refuse. The Linux/Darwin incarnation helper, per-home inherited file descriptor and durable reservation are separate evidence sources. The ordinary inherited-descriptor crash test is a valid bounded witness. It cannot qualify arbitrary agent programs or descendants that close inherited descriptors.

1. Reject an incorrectly typed leases array (including an empty object or string), duplicate request IDs, duplicate lease IDs, missing audit or orphaned terminal event entries. Verify the terminal transition and event operation agree, and every immutable binding remains complete. A malformed ledger must never be interpreted as empty.
2. Validate process tuples against the host platform, including the tick-rate domain and stable retained binding. A syntactically valid changed PID/start time/UID or incorrect platform variant is insufficient evidence to declare no activity after corrupted state. A protected binding digest or cross-observation can distinguish drift from actual exit.
3. Before releasing hosted custody, account for a provider that closes its inherited file descriptor while its host crashes. A surviving descendant may also discard that descriptor. Retain a durable uncertain fence when the host cannot prove termination. The caller cannot promote a remote stop reply into evidence by itself.
4. Recheck process incarnation before signaling. On Linux, a disappearing and reappearing /proc PID directory can mix stat and status data across reads. A held directory descriptor or a second birth/owner comparison can remove ambiguity; unknown retains the fence.

The external record writer is not an implementation of every positive HL observer path. Reporting this boundary distinctly is part of the launch contract.
