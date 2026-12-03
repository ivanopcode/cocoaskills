# Addressing an agent and starting a turn

This matrix distinguishes command discovery, controlled protocol execution and provider-side observation. A fake receiver can establish the chosen session ID, argv, ordering and rejection of a malformed receipt. A real help page establishes only the existence and spelling of an interface. No signed-in CLI or GUI turn was attempted.

| Environment and version | Native interactive | Host-owned live session | Headless continuation |
|---|---|---|---|
| Claude Code 2.1.333 | Background session listing, attach, respawn and Remote Control are described by the installed CLI. The empty temporary registry returned []. None of the inspected commands documents an unattended text submission to a particular open TUI. Known detached launches refuse until the lease can be transferred to the observed background process. For native station launches a count-only hook can report queued mail at an existing activity boundary. An OS notification covers indefinitely idle sessions. | `claude-stream-json` sends a user envelope on private pipes following initialization, then requires success for the same session. Tested next_turn. | `claude -p --resume ID`. First and later calls tested with a fake, including duplicate delivery and child death. |
| Codex CLI 0.171.0 in GUI-PROBES. Host reference 0.167.0 | A bound native station can supply a mail count at an existing hook boundary. The native UI may require hook trust. There is no verified independent writer to an already idle TUI. The installed launcher resolves inside the protected personal Codex tree and was excluded from live help probes. | `codex-app-server` uses initialize, thread/start or thread/resume, turn/start and turn/completed. Tested next_turn. An explicit station policy can admit steer/interrupt bound to the active turn. | `codex exec resume ID`. Adapter consumes structured events. Provider-side continuation unverified. |
| OpenCode 1.18.30 | `serve`, `attach`, `run --attach` and `--session` exist. An existing independent TUI does not supply a verified exclusive writer to csk. | `opencode-server` launches an authenticated loopback server. The plugin checks the server version, project, session and idle state, and posts a message to that session. Host attach is a read-only observer. Native ACP is also available via `acp`. Tested next_turn. | `opencode run --session ID`. Option present in installed help. |
| pi 0.84.2 | No verified external ingress to an independently opened TUI. MCP has no revision-1 native launch channel. | `pi-rpc` uses get_state, prompt, agent_settled and a final idle check. agent_end alone cannot confirm settlement. Explicit policy can enable steer/interrupt. | `pi --session-id ID` selects an exact session. Headless continuation uses the station-selected ID. |
| Muse 1.4.25-R9361.1 | `muse session-message send --target UUID --json` submits through the vendor queue with external ingress enabled. The csk native station binds an explicit UUID, managed home, profile pin and exact project. It checks the home-scoped registry and refuses a missing, stale or ambiguous target. The success receipt is submitted. | `muse-msp` owns a private server, observes session/read, then correlates turn/start, turn/completed and lastTurn for the same UUID. Tests cover repeated delivery and resume. The serve form refuses exclusive-root profiles. The standalone `muse-session-message` hosted route lacks this terminal evidence. | `muse exec --session-id UUID` is a documented selector. Headless station integration is not qualified. |
| Antigravity CLI 1.5.17 | Remote Control is documented. No noninteractive independent writer to an existing native TUI or IDE was established. | `agy-stream-json` uses the first admitted item to start a private stream and an exact conversation SUCCESS result before its next turn. `acp` negotiates ACP v1, session creation/load and prompt completion. Tested next_turn. | `agy -p --conversation ID`. Option verified in isolated help. |
| Gemini, Cursor, Windsurf | Existing skills-only integration. The Gemini package identifies as 0.54.4, but its isolated CLI help probe failed. No managed-home station addressing is admitted by this registry. | No admitted csk managed runtime. | No csk resume route. |

## Commands

For a hosted CLI station, create it with the applicable runtime, then use its logical ID for every delivery. Repeat the same request ID and body after a lost control reply. An unknown turn outcome requires reconciliation before retry.

```sh
csk station create reviewer --project /work/project --profile reviewer --agent codex_cli --runtime codex-app-server
csk station up reviewer
csk station deliver reviewer --request-id request-41 'Review the latest changes.'
csk station status reviewer
```

For a native Muse station use an explicit vendor UUID in the managed launch and the same UUID in the addressed send. Separate invocations use the same station record and home. The session must support external ingress.

```sh
csk run muse --station researcher -- resume "$SESSION_UUID"
csk station deliver researcher --native-session "$SESSION_UUID" 'There is a new document to inspect.'
```

For every hosted runtime, the event source is the host/mail plugin. A local sender rings the control endpoint after durable publication. The file-queue host also watches its incoming directory for atomic external deposits. a2a wait stays outside the agent. Pause accumulates mail. Polling, where used, checks the queue before starting work. Conventional MCP calls pull mail during a turn. See GUI-DELIVERY.md for unattended GUI evidence and per-vendor probe IDs.

## Evidence

Local static help probes used clean temporary homes on macOS arm64 under a network-denying sandbox. ENVIRONMENT.md links their per-command outcomes. The technical sources include a2a's `internal/tmuxwake/muse.go` (native Muse sender only), `docs/antigravity-station.md`, the session host's `internal/codexadapter/protocol.go`, pi's installed `docs/rpc.md`, and official ACP v1 initialization, session and turn contracts. [ACP initialization](https://agentclientprotocol.com/protocol/v1/initialization) · [Session setup](https://agentclientprotocol.com/protocol/v1/session-setup) · [Prompt turn](https://agentclientprotocol.com/protocol/v1/prompt-turn)
