# Independent review of live pipe protocols

Wire messages have a deadline and a frame bound. The dispatcher serializes deliveries and correlates result identities, including a second Pi idle observation after its terminal event. Unknown replies preserve uncertainty. Fresh restarts close the old owned process group first. Reviewed live_protocol.py and live_runtime.py.

* Check the status field on fresh Codex thread/start as well as thread/resume. A returned thread identifier alone must not allow a first delivery if the returned thread reports active, systemError or another unsupported status. Include an injected busy or missing status with a fake that records no turn/start.
* A reply carrying an unexpected server request or unsolicited state change during RPC must never disappear. The Codex observe callback currently ignores notifications besides turn/started and turn/completed. Validate relevant thread identity and terminal errors; retain diagnostics for benign unrelated progress. Add a control with a mismatched thread and one with a same-thread benign progress event.
* Verify model and effort propagation per protocol. For servers where the ordinary CLI's selector flags do not precede the subcommand, filter and pass those values through the session request. Do not pass a CLI flag solely because a fake executable accepts arbitrary argv.
