# Migrating a persistent bench

The orchestrator owns the cutover. The development fixtures never touch either live bench. Migrate one bench at a time.

1. Inventory the actual project path, selected profile, pinned lock, agent version, home, model, effort, exact authorized transport senders, mailbox identity, retry policy and any existing native conversation. Inspect operator records without dumping an environment or credential store.
2. Prepare the project clone under a clean root. Check every ancestor above the clone for AGENTS.md and CLAUDE.md. Allocate one profile home and one mailbox identity per station. Materialize and validate the new home with csk. Perform a separate interactive login if the provider requires one.
3. Run the file-mailbox canary with a dedicated throwaway profile, project, station, fake sender and fake agent first. Verify limit, debounce, pause, handling of unknown outcomes, and the second turn's native continuation ID. This avoids a second consumer of a production mailbox.
4. Pause the old supervisor. Confirm that its current turn, subprocess group and mailbox wait have ended through the orchestrator's own service controls. Preserve its complete state and retained inbox. Never copy session files, tokens or credentials. A native resume needs proof of the same machine, runtime, managed home and profile pin. A different home starts fresh with a reviewed handoff.
5. Create a station with the real project/profile selectors, explicit sender grants, context policy, wake limits and the bench's a2a identity. Verify that the address and permissions select the intended identity. Start it paused. Resolve or explicitly account for every already-receipted item from the old bench before resuming intake. Confirm no duplicate Matrix subscription or binding takes ownership.
6. Resume mail, send a benign addressed message through the operator's channel and correlate the transport event ID, journal, wake count and conversation ID. Verify the second message resumes the same conversation. Record installed versions and release evidence locally.
7. For rollback, pause and stop the new host, prove its runtime and descendants have ended, and reconcile queued, applied and unknown items. Never replay an unknown side effect without inspecting downstream state. Then restore the old supervisor using its existing retained state.

The old script's per-bench shell environment overlay, git identity, permission bypass and additional writable directories require explicit operator choices. Preserve the role's effective permissions and independent authentication during migration. The operator decides when to archive an old bench.

For a headless bench, record the required permission mode in the selected role’s machine policy, for example `csk env config set permissions.reviewer native`. The headless host resolves that policy and the machine lock at launch. An authenticated sender cannot change it by including flags in a message body.

## Orchestrator command template

Run this once for dev8, then separately for rev8 after the canary and old-waiter shutdown. Supply values from that bench’s inventory. The sender argument is an exact transport sender identity. Repeat it for additional authorized senders. Leave the station paused until its inbox cursor and outstanding work have been reconciled.

```sh
csk env resolve "$ENV_ID" --profile "$ROLE" --repair --format json
csk station create "$BENCH" --project "$CLONE" --profile "$ROLE" \
  --agent "$ENV_ID" --model "$MODEL" --effort "$EFFORT" \
  --kind cli --runtime headless-resume --context-mode continue \
  --mail a2a --address "$A2A_ID" --allow-sender "$EXACT_SENDER" \
  --max-per-hour "$WAKE_CAP" --min-interval "$MIN_GAP" --debounce "$DEBOUNCE" --paused
csk station up "$BENCH"
csk station status "$BENCH"
```

After the orchestrator verifies the selected account and project, `csk station resume-mail "$BENCH"` opens wake delivery. Continue mode retains the first confirmed station conversation ID. A new csk-managed home does not inherit an old vendor session by name. Pass an explicitly reviewed handoff as the first piece of work where the old home/pin cannot be preserved.
