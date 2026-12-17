# Tier 2 OS Sandboxes, Profile Slots, Composable Gateway Chains, and Shared Pools

CocoaSkills (`csk`) runs concurrent headless and interactive agent sessions inside verified OS sandboxes without exposing real API credentials, letting sibling sessions collide on managed homes, or requiring custom daemon scripts. This guide explains static-secret custody, prefix-bound placeholder brokering, composable multi-hop gateway chains, fenced `shared_pool` sidecars, RPM windows, the metadata-only usage ledger, `SafeName` profile slots, Tier 2 OS sandboxing, `sandboxed_bypass`, and `csk doctor` diagnostics.

## Configuration schemas

Machine configuration uses schema 11 (`src/csk/agent_schemas/sandbox-runtime-v1/manager-config-v11.schema.json`), which extends schema 10 additively. System policy uses schema 4 (`src/csk/agent_schemas/sandbox-runtime-v1/system-config-v4.schema.json`), which extends schema 3 additively. Interactive operator overrides remain in `launch-defaults.json` (schema 2) and apply strictly to interactive TTY sessions; headless sandbox and permission settings always live in `config.json` and System Policy.

You can validate a configuration document offline against either schema:

```bash
csk env config validate manager-config-v11 ~/.cocoaskills/config.json
csk env config validate system-config-v4 /etc/cocoaskills/config.json
```

The command validates the file without mutating state and exits `0` on success or `3` on policy or schema refusal.

## Static secrets and custody tier disclosure

Gateways that authenticate with an API key or static bearer token use `driver: "static-secret-gateway"` and `auth.mode: "static_secret"`. You store or rotate the secret through `csk gateway set-secret`, which accepts input only from an interactive terminal prompt (`getpass`) or from `--stdin`. Passing secrets on the command line (such as `--secret`, `--token`, `--api-key`, `--password`, or `--value`) is refused.

To store a static secret for a gateway or for a specific provider path prefix, pipe it on standard input or enter it interactively:

```bash
csk gateway set-secret vendor-egress --stdin < /path/to/secret.txt
csk gateway set-secret vendor-egress --prefix /anthropic --stdin < /path/to/anthropic-key.txt
```

`csk` stores the payload in the OS secret store under the canonical RFC 8785 JSON Canonicalization Scheme (JCS) slot key for that gateway. On rotation or `csk gateway logout`, `csk` bumps `~/.cocoaskills/state/gateways/<id>.epoch` before deleting the secret-store item so active proxies terminate in-flight streams immediately.

### Honest `tier1_same_uid_scripting` disclosure

`csk` runs as a Python process under your user UID. Its credential custody tier is **`tier1_same_uid_scripting`**, never `tier2_app_bound_keychain` or `tier3_hardware_non_exportable`.

This boundary has clear strengths and limits:

- **What it protects against:** Sandboxed agent harnesses, subprocess environment dumps, config files, usage ledgers, and terminal logs never receive real gateway secrets.
- **What it does not protect against:** An unsandboxed process running as the same local user UID can access the same user Keychain items or inspect same-UID process memory.

Every `csk gateway status`, `csk gateway set-secret`, `csk gateway start`, and `csk doctor` output reports `tier1_same_uid_scripting` explicitly. If your organization requires a stronger custody boundary, configure `security.min_custody_tier` in `config.json` (schema 11) or lock `"security.min_custody_tier"` in System Policy (schema 4):

```json
{
  "schema_version": 4,
  "locked": ["security.min_custody_tier"],
  "security": {
    "min_custody_tier": "tier2_app_bound_keychain"
  }
}
```

When `security.min_custody_tier` is set to `"tier2_app_bound_keychain"` or `"tier3_hardware_non_exportable"`, `csk` fails closed with `custody_tier_insufficient` (exit `3`) on gateway operations, gateway-backed launches, and `csk doctor`. Offline `csk gateway status` and `csk doctor` surface custody-tier policy errors directly instead of hiding configured chains or pools.

## Swap modes, placeholder brokering, and FD secret channels

Each gateway selects one of two mutually exclusive `auth.swap_mode` values: `"passthrough"` (the default) or `"brokered_placeholder"`.

### `passthrough` mode (Dual-Auth Separation)

In `"passthrough"` mode, the reverse proxy preserves provider-native authentication headers (`Authorization`, `X-Api-Key`, `Chatgpt-Account-Id`) sent by the harness and injects only the corporate gateway header (default `x-gateway-token`) from the OS secret store. Native vendor auth header names remain forbidden as gateway inject headers in this mode.

### `brokered_placeholder` mode

In `"brokered_placeholder"` mode, the agent never holds a real vendor API key. For every session, the proxy mints a distinct 256-bit CSPRNG placeholder token (`csk-ph-<64hex>`) bound to `(session_id, provider_prefix, expected_wire_header)`.

On every incoming request, the reverse proxy enforces four rules in order:

1. Verifies in constant time that `X-Csk-Cap` matches the session's capability token (`cap_0`) and that the exact `expected_wire_header` carries the exact placeholder minted for `(session_id, provider_prefix)`. Any mismatch or cross-prefix reuse returns `403 Forbidden`.
2. Strips all native vendor authentication headers (`Authorization`, `X-Api-Key`, `Chatgpt-Account-Id`, `x-goog-api-key`, case-insensitive) and `X-Csk-Cap`.
3. Injects only the real credential bound to that `provider_prefix`.
4. Streams every upstream response chunk and error body through a Multi-Secret Knuth-Morris-Pratt (KMP) redactor covering all real secrets held by that proxy instance (raw, bearer-stripped, URL-encoded, and base64 forms) with bounded holdback so leaked credential bytes never cross chunk boundaries back to the agent.

Bearer scheme spellings and the corresponding bare token share one expansion quota. Token bytes remain case-sensitive. The gateway preserves raw and primary transport encodings and reserves canonical UTF-8 JSON forms for tokens up to 256 bytes. These include Go, System.Text.Json, Gson and the four PHP JSON_HEX flags, with both slash spellings. Additional spellings and JSON variants for longer values use the remaining budget. If mandatory encodings cannot fit, `gateway_redaction_capacity_exceeded` stops forwarding before an upstream response starts.

### Safe harness delivery channels

When `brokered_placeholder` is active, `csk` delivers each placeholder through the harness's narrowest non-conflicting channel:

| Harness (`--harness`) | Canonical ID | Placeholder delivery channel | Scrubbed native env vars |
| --- | --- | --- | --- |
| `claude` | `claude_code` | `ANTHROPIC_AUTH_TOKEN` | `ANTHROPIC_API_KEY` scrubbed |
| `codex` | `codex_cli` | `CSK_GATEWAY_PLACEHOLDER_KEY` via `model_providers.<id>.env_key` | `OPENAI_API_KEY` scrubbed |
| `pi` | `pi` | Per-provider placeholder in managed read-only `models.json` | Native provider key env vars scrubbed |
| `opencode` | `opencode` | Per-provider placeholder in managed `OPENCODE_CONFIG_CONTENT` / isolated provider config | Native provider key env vars scrubbed |

### FD-channel sidecar capability delivery

When sidecars (`csk.gateway_sidecar` or `csk.gateway_pool`) handle `Acquire` RPCs, neither `cap_0` nor `placeholders` is ever serialized as plaintext in control-FD JSON. The JSON response contains only non-secret `secret_channel_descriptors` metadata. The secret payload travels over a private OS channel:

- **macOS and Linux:** Passed via `SCM_RIGHTS` over an `AF_UNIX` socket as a read-only file descriptor whose write end is closed immediately; the caller reads once and closes the descriptor.
- **Windows:** Passed over a private single-use named pipe (`\\.\pipe\csk-sec-<uuid>`) protected by an owner-only DACL with `max_instances=1`; the caller reads once and closes the handle.

`Inspect`, `Bind`, `Release`, `Revoke`, and `Shutdown` RPCs remain strictly non-secret.

## Composable gateway chains, shared pools, RPM windows, and usage ledger

Operators can compose independent local policy hops and egress hops into a single verifiable chain and optionally share it across concurrent sessions through a fenced `shared_pool` sidecar.

### Composable `gateway_chain`

Define chains under `network.chains.<chain_id>` in `config.json` (schema 11) or lock `"network.chains"` in System Policy (schema 4). A chain declares an ordered list of 1 to 4 unique gateway IDs in `hops`, where index `0` faces the agent and the final hop connects to the upstream network.

Chain validation enforces these invariants fail-closed:

- **Length and uniqueness:** `1 <= len(hops) <= 4` (`gateway_chain_invalid`, exit `3`); duplicate canonical gateway IDs or aliases fail with `gateway_chain_cycle` (exit `3`).
- **Acyclicity and collision refusal:** Cycles across canonical IDs or aliases fail with `gateway_chain_cycle` (exit `3`). A chain ID cannot collide with any gateway ID or alias.
- **Policy-proxy placement:** Only `driver: "policy-proxy"` allows `upstream_base_url: null`. A standalone `policy-proxy` without a downstream egress hop fails with `gateway_chain_invalid` (exit `3`).
- **Single CONNECT relay:** At most one hop in a chain may enable `connect_relay`.

At runtime, `csk` acquires hops from tail to head (`hop_k` down to `hop_0`). Each upstream hop `i` connects to `hop_{i+1}` via an `upstream_override`: on macOS and Linux, hops connect over private `0700` Unix domain sockets (`httpx.AsyncHTTPTransport(uds=...)`) enforcing an exact `Host: localhost` header; on Windows, hops use `loopback_http` with constant-time capability verification. Each inter-hop capability `cap_{i+1}` is transferred exclusively through a read-only secret-channel FD, and hops never see another hop's upstream credentials.

At launch-plan time, `csk` computes `chain_digest_sha256` across the ordered tuple `[(hop_index, gateway_id, gateway_profile_sha256, driver, auth_mode), ...]` and re-verifies it before spawning the harness (`launch_digest_mismatch` / `gateway_chain_binding_mismatch`, exit `5`). Releases run head to tail; if any hop exits, fails, or observes an `.epoch` increment, the chain supervisor tears down all hops and terminates active streams immediately (`gateway_chain_broken`).

### Fenced `shared_pool` sidecar

Setting `lifecycle: "shared_pool"` on a gateway (or on any hop of a chain) enables a fenced background sidecar shared across concurrent `csk run` workers. `csk` coordinates pool startup and shutdown under `~/.cocoaskills/locks/gateway-pools/<id>.lock` and serves control RPCs on a `0700` private Unix domain socket at `~/.cocoaskills/run/gateway-pools/<id>.sock` (verifying peer UID via `SO_PEERCRED` or `LOCAL_PEERCRED` on POSIX, or an owner-only DACL named pipe on Windows).

Each `csk run` worker auto-starts a stopped `shared_pool` gateway or chain, calls `Acquire` and `Bind(holder_pid, incarnation)`, and receives its own unique per-session `cap_i` and placeholders over the secret-channel FD. When one worker finishes or exits, the pool revokes only that worker's `cap_i`. When you run `csk gateway logout` or rotate the secret, the `.epoch` increment revokes every active `cap_i` and drops all open streams immediately.

Use the pool subcommands to manage a shared pool explicitly:

```bash
csk gateway start corp-chain
csk gateway status corp-chain --json
csk gateway stop corp-chain
csk gateway stop corp-chain --force
```

`csk gateway stop` refuses with `lease_conflict` (`reason_code: "gateway_pool_holders_active"`) while live sessions hold bindings unless you pass `--force`.

### Local RPM windows (`rpm_policy`)

Any gateway or `policy-proxy` hop can attach an `rpm_policy` token bucket evaluated in a standard IANA time zone (`tz`, using Python stdlib `zoneinfo`):

- **Time windows:** `windows[]` accepts `{"name", "start": "HH:MM", "end": "HH:MM", "rpm"}`. Midnight wrap is supported (`start > end`, such as `22:00` to `06:00`).
- **Rate precedence:** `per_model_rpm[model]` overrides an active window's `rpm`, which overrides `default_rpm`.
- **Limit action:** `on_limit: "queue"` holds requests in FIFO order up to `max_queue_wait_ms` (default `30000`) before returning `429` with `Retry-After`; `on_limit: "refuse_429"` returns `429` with `Retry-After` immediately.

### Metadata-only JSONL usage ledger (`telemetry_sink`)

Enabling `telemetry_sink` records request accounting to `~/.cocoaskills/telemetry/gateway-usage.jsonl` (or a safe relative path under `~/.cocoaskills/`). `csk` opens the file with `0600` permissions and `O_NOFOLLOW`, refusing symlinks and path traversal outside `~/.cocoaskills/`.

Each JSONL line contains strictly 18 metadata fields: `ts_utc`, `schema_version` (`1`), `session_id`, `launch_id`, `profile`, `slot_tag`, `harness`, `gateway_id`, `hop_index`, `model`, `http_status`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `latency_ms`, `rate_limited`, and `refusal_code`. `csk` parses the top-level `model` field from requests and token counters from both JSON and Server-Sent Events (`text/event-stream`) responses in bounded memory without buffering or logging prompt text, completions, HTTP headers, cookies, query strings, or secrets.

Query aggregated usage offline with `csk gateway usage`:

```bash
csk gateway usage --since 24h --by slot
csk gateway usage --since 2026-01-01 --by model --json
```

The command reads the local JSONL ledger without opening network sockets and groups totals by `model`, `profile`, `slot`, or `gateway`.

### Example 2-hop chain configuration

The schema 11 configuration below composes a `policy-proxy` rate-limiting and accounting hop (`local-policy`) in front of a `static-secret-gateway` egress hop (`vendor-egress`) running as a `shared_pool`:

```json
{
  "schema_version": 11,
  "skills_root": "/path/to/skills",
  "projects": {},
  "network": {
    "route": "gateway",
    "gateway": "corp-chain",
    "gateways": {
      "local-policy": {
        "driver": "policy-proxy",
        "upstream_base_url": null,
        "auth": { "mode": "none" },
        "lifecycle": "shared_pool",
        "provider_prefixes": {
          "anthropic": "/anthropic",
          "openai": "/openai"
        },
        "rpm_policy": {
          "default_rpm": 30,
          "tz": "America/New_York",
          "windows": [
            { "name": "night-burst", "start": "22:00", "end": "06:00", "rpm": 120 }
          ],
          "per_model_rpm": {
            "claude-sonnet-4-5": 45
          },
          "on_limit": "queue",
          "max_queue_wait_ms": 15000
        },
        "telemetry_sink": {
          "enabled": true,
          "path": "telemetry/gateway-usage.jsonl"
        }
      },
      "vendor-egress": {
        "driver": "static-secret-gateway",
        "upstream_base_url": "https://gateway.corp.example",
        "auth": {
          "mode": "static_secret",
          "swap_mode": "brokered_placeholder",
          "inject_header": "x-api-key",
          "inject_prefix": ""
        },
        "lifecycle": "shared_pool",
        "provider_prefixes": {
          "anthropic": "/anthropic",
          "openai": "/openai"
        }
      }
    },
    "chains": {
      "corp-chain": {
        "description": "Local RPM and usage ledger hop feeding brokered static-secret egress",
        "hops": ["local-policy", "vendor-egress"]
      }
    }
  }
}
```

With this configuration, concurrent workers targeting `corp-chain` share one fenced pool daemon, enforce day and night RPM limits locally, log metadata-only token counts per slot, and keep real vendor keys out of every agent process.

## `SafeName` profile slots

Each managed profile home holds an exclusive `LOCK_EX` lease while an agent runs. To run multiple concurrent sessions against the same installed profile without sharing writable harness state, fork isolated **profile slots**.

A slot tag (`slot_tag`) must satisfy `^[a-z0-9][a-z0-9._-]{0,47}$` with no `@`, `~`, `..`, or path separators. Ephemeral slots receive generated tags of the form `tmp-<12hex>` with `"ephemeral": true`.

### On-disk layout and CLI syntax

You can reference a slot with `profile@tag` sugar or with `--slot <tag>`. `csk` parses `profile@tag` strictly at CLI ingress into `(root_profile, slot_tag)` and refuses conflicting combinations such as `--profile dev@w1 --slot w2`. Neither `@` nor `~` ever appears in on-disk paths:

- **Slot managed home:** `~/.cocoaskills/environments/slots/<root_profile>/<slot_tag>/<env_id>/` (and `.../opencode/opencode` for OpenCode).
- **Slot metadata (`0600`):** `~/.cocoaskills/environments/slots/<root_profile>/<slot_tag>/slot.json`.
- **Slot lease:** `~/.cocoaskills/environments/slot-ownership/<root_profile>/<slot_tag>/<env_id>/lease`.

Manage and launch slots with the `csk profile` and `csk run` commands:

```bash
csk profile fork dev --tag worker-1 --auth-mode brokered_placeholder
csk profile fork dev --ephemeral --auth-mode brokered_placeholder
csk profile slots dev
csk run my-repo --profile dev@worker-1 --harness claude --sandbox
csk run my-repo --profile dev --slot worker-1 --harness codex --sandbox
csk profile prune-slots dev --ephemeral-only
csk profile prune-slots dev --all-idle --dry-run
```

`csk profile slots` lists every persisted slot alongside its live lease status and `slot_auth_mode`. `csk profile prune-slots` removes only idle slots while holding non-blocking exclusive locks so active workers are never disturbed. `csk gc` also prunes idle ephemeral slots automatically.

### Four-mode `slot_auth_mode`

Each forked slot records a `slot_auth_mode` in `slot.json`:

| `slot_auth_mode` | Behavior | Restrictions |
| --- | --- | --- |
| `brokered_placeholder` | No vendor credentials in the slot; gateway delivers per-session placeholders over the FD channel. | Allowed for all harnesses; recommended for sandboxed and pooled runs. |
| `none` | Clean isolated slot home with no copied or linked credentials. | Allowed for all harnesses. |
| `copy_api_token` | Copies the parent profile's static API token file (`0600`) into the slot. | Refused under `sandboxed_bypass`, under `--sandbox` with `yolo` or native bypass flags, and unconditionally refused for `claude_code` (`slot_auth_mode_unsupported`, exit `3`). |
| `symlink_subscription` | Symlinks the parent profile's subscription auth file into the slot. | Qualified only for `codex_cli`, `opencode`, and `pi`; unconditionally refused for `claude_code` and refused under Tier 2 OS sandboxing (`slot_auth_mode_unsupported`, exit `3`). |

### Policy inheritance, busy-home flow, and GUI refusal

Slots inherit all security boundaries from `<root_profile>`:

- **Root-profile policy resolution:** Permissions, sandbox settings, gateway bindings, and System Policy locks always resolve against `<root_profile>`, never against `<root_profile>@<tag>`.
- **Multi-slot idleness checks:** Profile updates and removals verify that the root home and every slot of `<root_profile>` are idle before mutating profile state.
- **Desktop GUI refusal:** Managed Desktop GUI hosts (`station_gui`) explicitly refuse slotted profile references.
- **Explicit-consent busy-home flow:** When the root home is already leased, non-interactive runs (`--non-interactive` or non-TTY) fail closed with `lease_conflict` (`reason_code: "home_busy"`). Interactive TTY runs prompt you to abort, select a named slot, or create an ephemeral slot unless `environments.allow_slot_cloning` is set to `false` (lockable in System Policy).

## Tier 2 OS sandbox and `sandboxed_bypass`

Passing `--sandbox` on `csk run`, enabling `environments.sandbox.<root_profile>.enabled`, or enabling `projects.<id>.sandbox.enabled` confines the harness inside a verified Tier 2 OS sandbox. Omitted fields in `projects.<id>.sandbox` inherit from `environments.sandbox.<root_profile>` and System Policy with monotone narrowing (OR semantics for `enabled`, never downgrading `clone_or_cow`, and `false_wins` for `allow_destructive_bypass_in_sandbox`). Setting `environments.permissions.<root_profile> = "sandboxed_bypass"` does not enable the sandbox on its own; it requires an already-active Tier 2 OS sandbox and fails closed with `sandbox_required_for_bypass` (exit `3`) otherwise. Persistent and non-headless station runtimes (`live`, `agy-stream-json`, `opencode-server`, `muse-msp`, `gui`, `external:*`) fail closed with `containment_unavailable` when Tier 2 sandboxing is required; use `csk run --sandbox` or `headless-resume` stations instead. Under Tier 2 sandboxing, `headless-resume` stations do not inherit `yolo` permissions (preserving `sandboxed_bypass` only when explicitly configured on the profile) and require `--mail none` because `file-queue` `csk-mail` MCP servers cannot access curator state inside the sandbox (`containment_unavailable`).

### Threat model and platform drivers

| Platform | Driver | Containment mechanisms | Unavailable behavior |
| --- | --- | --- | --- |
| macOS | `sandbox-exec` (Seatbelt) | Deterministic last-match-wins profile with realpath `-D` parameters. Revokes `process-info*`, `sysctl-read`, and `mach-lookup` immediately after `(import "system.sb")` (keeping a 13-entry `sysctl-name` allowlist so `KERN_PROCARGS2` sibling inspection fails with `EPERM`, and restricting Mach lookups exclusively to 5 minimal system services: `com.apple.system.logger`, `com.apple.CoreServices.coreservicesd`, `com.apple.SecurityServer`, `com.apple.trustd.agent`, and `com.apple.FSEvents`), allows `process-exec` and `process-fork`, and narrows Homebrew reads to `/opt/homebrew/{bin,lib,Cellar,opt,Frameworks,share}` (excluding `etc` and `var`). Applies post-RW `(deny file-write*)` on nested managed RO dirs, intermediate ancestor dirs, `extra_ro_paths` (both inside and outside `csk_home`, with intermediate ancestors), baseline and harness managed files (`models.json`, `CLAUDE.md`, `AGENTS.md`, `.agent-environment.json`, `config/muse/settings.json`, `config/muse/trust.json`, and seeded managed files), `(literal WORKSPACE_GIT_DIR)`, `.git/{hooks,config,config.worktree,commondir,gitdir,info,info/attributes,objects/info/alternates,objects/info/http-alternates,modules,worktrees,remotes,branches}` (plus existing `rebase-merge`/`sequencer` directories, in-workspace `gitdir`, `commondir`, `[include]` targets, pre-existing nested `.git` submodules, bounded `worktrees/*` and `modules/*` configs, and a post-RW regex denying new nested `<subdir>/.git` creation), denies `file-write-flags`, `file-write-acl`, `system-fsctl` `FSIOC_CAS_BSDFLAGS`, and writes under `/cores`, and coordinates shared inode-pinned workspace baselines across concurrent sessions so post-exit quarantine runs only when the last worker exits (clearing BSD immutable/append flags on owner-owned non-symlink targets with matching device and inode during post-exit quarantine and host stub recovery if needed, never during startup discovery). Explicitly denies host credential trees (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.netrc`, `~/.git-credentials`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/Library/Keychains`, 1Password container, `~/.local/share/opencode`, `~/.local/share/keyrings`) and sensitive `~/.cocoaskills/` state (`state`, `locks`, `telemetry`, `config.json`, `launch-defaults.json`, `environments/ownership`, `environments/slot-ownership`, `environments/profiles`, `environments/history`, `run/gateway-pools`). Denies all network access except rules mechanically compiled from `allowed_endpoints[]`. Exports `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, and prepends Command Line Tools and Homebrew `bin` ahead of `/usr/bin` for non-`xcrun` `git`. | Fails closed with `containment_unavailable` (`sandbox_exec_unavailable`, exit `3`). |
| Linux | `bwrap` (bubblewrap) | Launches `bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --proc /proc --dev /dev` with read-only system roots, store, and session dir plus `--tmpfs /tmp` and final `--remount-ro /` root-tmpfs lock. Mounts the workspace RW, pins `.git` as its own mountpoint (making `rename(".git", ...)` fail with `EBUSY`), overlays `.git/{hooks,config,config.worktree,commondir,gitdir,info/attributes,objects/info/alternates,objects/info/http-alternates,modules,worktrees,remotes,branches}` (plus existing `rebase-merge`/`sequencer` directories without creating absent stubs, in-workspace `gitdir`, `commondir`, `[include]` targets, pre-existing nested `.git` submodules, and bounded `worktrees/*` and `modules/*` configs) read-only using a two-phase BFS mount emitter and lock-coordinated host mountpoint stubs across concurrent workers, defers quarantine of newly created or replaced nested `<subdir>/.git` and rebase-state entries until the last active worker exits using a shared inode-pinned baseline, pins intermediate home ancestor directories, overlays nested managed home directories and baseline managed files read-only after the RW slot bind, and emits intermediate ancestor `--bind` pins plus `--ro-bind` overlays for existing `extra_ro_paths` landing inside `workspace_rw` or `home_slot_data_rw` after the enclosing writable bind so they stay read-only (absent targets are skipped on Linux, unlike macOS Seatbelt). Mounts only allowlisted endpoint sockets individually under `/run/curator/endpoints` and executes an in-netns loopback-to-UDS init-shim with `PR_SET_DUMPABLE=0` and `PR_SET_PDEATHSIG=SIGTERM` that binds listeners, closes its ready pipe before `execvpe`, and connects to host sockets checked with `SO_PEERCRED` and `SO_PEERPIDFD`. | Fails closed with `containment_unavailable` (`bwrap_unavailable`, exit `3`). |
| Windows | `none` | No Tier 2 OS sandbox driver is claimed on Windows. | Fails closed honestly with `containment_unavailable` (`sandbox_platform_unsupported`, exit `3`). |

### Repository Git commands under workspace isolation

Start from a trusted checkout. With `ro_git_hooks`, the agent can edit source files in the same working tree that host Git will use later. Read-only protection covers Git metadata and selected paths. It cannot certify what an existing hook or a program on the host will do with edited source files. Review existing hooks and the host tool installation before use.

The Linux and macOS drivers inspect repository settings, included files, and worktree configuration before launching the agent using a strict positive allowlist of vetted, non-executing standard Git keys and sections (including safe `core`, `user`, `extensions`, `branch`, `remote`, `submodule`, `init`, `fetch`, `pull`, `push`, `merge`, `rebase`, `diff`, `status`, `color`, `log`, `commit`, `tag`, `format`, `pack`, `gc`, `repack`, `rerere`, `advice`, `checkout`, `clean`, `column`, `grep`, `apply`, `am`, `revert`, `stash`, `blame`, `notes`, `filter.lfs.required`, `trailer`, `lfs`, `http`, `url`, and `bundle` settings with subsection scoping). Any unlisted Git or companion-tool setting (such as `gc.recentObjectsHook`, `remote.<name>.vcs`, `remote.<name>.uploadpack`, `remote.<name>.receivepack`, `diff.tool`, `merge.tool`, `diff.external`, `diff.<name>.textconv`, `merge.<name>.driver`, `delta.*`, `lfs.extension.*`, `lfs.customtransfer.*`, `lfs.standalonetransferagent`, `credential.*`, `difftool.*`, `mergetool.*`, `safe.*`, `http.cookieFile`, `http.sslCAInfo`, or `http.pinnedPubkey`) fails closed before launch with `sandbox_spec_invalid`. Value-restricted keys further limit `gpg.format` to `openpgp`, `x509`, or `ssh`, `http.sslKeyType` and `http.sslCertType` to `PEM`, `DER`, or `P12`, `http.followRedirects` to `initial` or `false`, and `core.sharedRepository` to `false`, `0`, `umask`, `group`, `true`, `1`, `0640`, or `0660` (ASCII case-insensitive). Security-downgrade booleans are also enforced: `core.protectHFS`, `core.protectNTFS`, `http.sslVerify`, `fetch.fsckObjects`, and `clean.requireForce` must evaluate to true, while `submodule.recurse` and `core.symlinks` must evaluate to false.

The following table lists the supported forms for command settings. The check compares a complete decoded Git value, including any fixed options. It does not evaluate shell syntax.

| Setting | Accepted values |
| --- | --- |
| `core.fsmonitor` | `true`, `false` |
| `core.pager` | Empty, `cat`, `less`, `less -FRX`, `delta` |
| `pager.<command>` | The same pagers, standard boolean words, `1`, `0` or empty |
| `filter.lfs.clean` | `git-lfs clean -- %f` |
| `filter.lfs.smudge` | `git-lfs smudge -- %f` |
| `filter.lfs.process` | `git-lfs filter-process` |
| `tar.<format>.command` | `gzip -cn` |
| `alias.<name>` | `status`, `diff`, `show`, `log` without arguments |
| `submodule.<name>.update` | `checkout`, `merge`, `rebase`, `none` |

Protocol and URL directives are restricted to prevent external transport helpers:

- `protocol.allow` and `protocol.<name>.allow` accept `never` for any entry, `always`, `user`, or `never` for `http`, `https`, `git`, and `ssh`, and `user` or `never` for `file`. All other combinations (such as `[protocol] allow = always` or `[protocol "ext"] allow = user`) are rejected.
- Remote-helper `::` URL syntax (such as `ext::` or `fd::`, matching `^(?!\[)[^/:]*::`), control characters (including `U+2028` and `U+2029`), whitespace characters, and leading `-` characters are rejected on `remote.<name>.url`, `remote.<name>.pushurl`, every `remote.<name>` subsection name itself (because Git falls back to `<name>` when `url` is omitted or empty), `submodule.<name>.url`, `bundle.<name>.uri`, `branch.<name>.remote`, `branch.<name>.pushremote`, `extensions.partialClone`, `checkout.defaultRemote`, `lfs.url`, and both the base URL subsection and value of `url.<base>.insteadOf` and `url.<base>.pushInsteadOf`. On those remote, submodule, bundle, branch, partial-clone, default-remote, and `url.<base>.insteadOf` / `url.<base>.pushInsteadOf` references, any explicit `<scheme>://` URL must use a lowercase ASCII scheme in `http`, `https`, `git`, `ssh`, or `file`; `lfs.url` requires an explicit lowercase `http://`, `https://`, or `ssh://` URL (rejecting empty and scheme-less values such as local paths, `file:/...`, or SCP-style strings). `url.<base>.insteadOf` and `url.<base>.pushInsteadOf` require a non-empty, non-whitespace value and a non-empty ASCII `<base>` (without control characters or a leading `-`) starting with a lowercase allowed scheme (`http://`, `https://`, `git://`, `ssh://`, or `file://`), an SCP-style `user@host:` prefix, `[`, or `/` so a rewrite cannot splice a remote-helper prefix across `<base>` and a suffix.

Unsupported command or configuration settings, including local scripts, custom trailer commands, shell pipelines, local SSH commands, interpreter invocations, and unlisted keys, stop startup with `sandbox_spec_invalid`. The diagnostic identifies `section.key` (or the setting label on path-validation errors) and the source path without copying the raw setting value. Use a listed form or a separate trusted checkout without the custom setting. For ordinary compressed archives, Git also supports built-in `tar.gz` and `tgz` formats. Moving a command to the global Git file can affect other repositories. Both sandbox drivers disable the global and system Git files inside the sandbox.

Passing a bare Git repository or gitdir directly as `workspace_rw` (including when joining a workspace whose `.git` is a coordinator stub), passing a `workspace_rw` equal to or inside any `.git` path component (case-insensitive) or any readable strict ancestor matching bare-repository or gitdir detection (ignoring `PermissionError` on unreadable parent directories, falling back to canonical marker `lstat` probes on execute-only `0o111` ancestors under case-insensitive checks when directory listing fails with `EACCES`/`EPERM`, and never matching normal repositories that only contain a child `.git` directory), or passing a `cwd` equal to or inside any tracked Git directory (including external tracked Git directories reached through `gitdir`/`commondir` pointers and the non-git `.git` coordinator stub on a joining worker) is refused at startup with `sandbox_spec_invalid`. Bare-repository and gitdir detection matches `HEAD` plus `objects` plus `refs` or `reftable`, `HEAD` plus `commondir`, `commondir` plus `gitdir` (checking entries without following symlinks so symlinked `HEAD`, `commondir`, or `gitdir` entries count), or a regular `config` file up to 64 KiB that evaluates `core.bare` to true, with optional case-insensitive matching on macOS; harmless directories containing only `HEAD` or a non-bare `config` are not treated as bare. The drivers protect in-workspace `core.attributesFile`, `core.excludesFile`, `gpg.ssh.allowedSignersFile`, and `gpg.ssh.revocationFile` as read-only files, and `core.hooksPath` and `init.templateDir` as read-only directories. They also protect `user.signingKey` as a read-only file when it resolves as a path (`gpg.format = ssh`, where hex-shaped key IDs are still pinned as paths, an explicit `/`, `./`, `../`, or `~` prefix, any value containing `/` such as `keys/id_ed25519`, or an existing entry under the worktree root, excluding `key::` literals, legacy inline `ssh-<type> <key>` public key literals, and hex OpenPGP key IDs when `gpg.format` is not `ssh`), existing `.gitmodules` under each hardened in-workspace worktree root (as well as absent `.gitmodules` when `submodule.<name>.update` is configured), `.lfsconfig` (including when absent) whenever `[lfs]` or `[filter "lfs"]` is configured, and both `objects/info/alternates` and `objects/info/http-alternates` (including when absent, with `objects` and `objects/info` pinned against renames) in every hardened in-workspace Git directory. External linked worktrees whose `commondir` chains point back inside `workspace_rw` (boomerang external worktrees) are followed with inherited worktree and ancestor external Git directory roots preserved. Combining `core.bare = true` with `core.worktree` (whether in a single config file, split across `config` and an enabled `config.worktree`, across `commondir/config` and `config.worktree`, or reached through `[include]` or `[includeIf]`) is refused at startup with `sandbox_spec_invalid` without echoing raw values. Resolution of `core.worktree`, `core.bare`, and `extensions.worktreeConfig` follows `[include]` and `[includeIf]` inline with active-stack cycle detection (so repeated non-cyclic includes are expanded without failing on cycles) up to depth `10` and `64` total file reads: depth-0 direct keys remain last-value-wins (with `config.worktree` scanned unconditionally only when `extensions.worktreeConfig` is directly enabled at depth 0), while included and conditional entries are aggregated monotonically (never clearing `true` to `false` or dropping reachable `core.worktree` roots). When `core.bare` is true, relative path directives for `core.hooksPath`, `init.templateDir`, `core.attributesFile`, `core.excludesFile`, `gpg.ssh.allowedSignersFile`, `gpg.ssh.revocationFile`, and path-form `user.signingKey` (including across included or worktree configuration files) fail closed with `sandbox_spec_invalid` because Git resolves them against the caller's working directory. On non-bare repositories, relative `core.hooksPath` (preserving workflows such as `.husky` and `.githooks`), `gpg.ssh.allowedSignersFile`, `gpg.ssh.revocationFile`, and relative path-form `user.signingKey` values (including deferred cross-file SSH keys) are resolved and pinned read-only relative to the Git directory itself (including each linked worktree's own Git directory and inherited external Git directories when `gitdir` differs from `commondir`) and fail closed if their normalized relative tail is empty (such as `.` or `..`). When a normalized relative `core.hooksPath`, `gpg.ssh.allowedSignersFile`, `gpg.ssh.revocationFile`, or path-form `user.signingKey` starts with `k >= 2` leading `..` segments, every intermediate depth `("../" * s) + tail` for `1 <= s < min(k, len(gitdir.parts))` is also resolved against each tracked Git directory so every match landing inside `workspace_rw` is pinned read-only and any match hitting `home_slot_data_rw`, `tmp_rw`, `workspace_rw`, or its ancestors fails closed. At startup, scanning tracked Git directories rejects any pre-existing entry matching a normalized relative target tail when that entry is writable (such as `.git/objects/pack` for `core.hooksPath = pack`, `.git/refs/heads/myhooks`, or `.git/objects/mykey` for an SSH `user.signingKey`) without echoing raw values, as well as any pre-existing symlink matching a tail or intermediate prefix of a multi-segment tail; entries equal to or inside already read-only pinned Git directory paths (such as `<gitdir>/hooks`, `<gitdir>/rebase-merge`, `<gitdir>/sequencer`, or directly pinned regular-file targets; directories and symlinks are never whitelisted via a read-only file entry) are excluded from refusal and retained across exit. On macOS Seatbelt, matching Linux behavior, any existing non-symlink non-regular entry at a hardened Git metadata file path (`config`, `config.worktree`, `commondir`, `gitdir`, `info/attributes`, `objects/info/alternates`, `objects/info/http-alternates`) or a non-directory `info` entry fails closed with `sandbox_spec_invalid` without echoing raw paths or values.

An independent bare repository nested inside the workspace stops startup with `sandbox_spec_invalid` before the agent launches. Move the bare repository outside the workspace or use a regular checkout. Detection uses the Git layout, so a directory name ending in `.git` is insufficient on its own. A checkout with a `.git` file pointing to its own Git directory remains supported. Git layout checks use the literal name `.git` and the exact `gitdir: ` prefix. For a symbolic `HEAD`, the `refs/` prefix must fit in the first 255 bytes. A linked checkout must have traversable `objects` and `refs` in its common directory. A standalone `config` file does not establish a nested repository at discovery time.

Both drivers inspect worktree and module metadata, including external Git directories and nested module namespaces. They validate backlinks, reject symlinks, incorrect metadata types, and direct non-directory `HEAD`, `config`, `config.worktree`, `commondir`, or `gitdir` entries directly inside `worktrees/` or `modules/` containers, and inspect `config.worktree` even when there is no `commondir`. Each directory listing is limited to 256 entries. A separate shared budget counts up to 256 administrative entries across unique listings. Regular files and standard metadata in validated leaves do not consume that shared budget. The total scan limit is 8192 entries, including skipped entries, except that two-character hex `objects/00`..`ff` fanout directories (lowercase on Linux, case-insensitive on macOS) and `objects/pack` directly under a validated leaf's `objects/` directory do not consume the scan limit (while still checking for symlinks and scanning any subdirectories inside them). Inside validated leaves, `refs/` and `logs/` allow nesting up to depth `64`, files under `refs/`, `logs/`, `objects/`, and `rr-cache/` are not parsed as Git config files (so branch names such as `refs/heads/config` remain valid), though subdirectories with bare-repository markers inside them are still rejected, direct `config` files are skipped only under `lfs/` and `rebase-apply/`, and directories named `config` or `config.worktree` are still descended. Only validated Git directory leaves (not `worktrees/`, `modules/`, or plain intermediate module-namespace directories) are recorded in `tracked_admin_gitdirs`. On case-sensitive filesystems a differently spelled directory must refer to the same inode to qualify for an exemption. Configuration paths are still resolved for each relevant worktree. Discovery rejects Git paths containing a backslash or control character that cannot be recorded safely. Before replacing `state.json`, the coordinator validates the new baseline with the same checks used to read it, and always serializes `tracked_admin_gitdirs` (even when empty `[]`). Legacy baselines containing `preexisting_nested_bare_dirs`, or omitting `tracked_admin_gitdirs` while listing non-empty `tracked_gitdirs`, fail closed when joining an active worker; stale recovery still preserves unchanged inode-matched directories and skips descending into `<tracked_gitdir>/{modules,worktrees}` for baselines that omit `tracked_admin_gitdirs` while cleaning up changed or newly created bare markers elsewhere.

On last-worker exit, newly created or replaced matching entries and intermediate symlink prefixes inside tracked Git directories are quarantined (recursively descending into newly renamed matching directories so nested matches such as `myhooks/myhooks` are also quarantined) so commands run inside `.git` cannot load attacker-planted hooks or signing keys. Both `extensions.worktreeConfig` and `core.bare` reject ambiguous or non-ASCII boolean values while honoring ASCII binary, octal, decimal, and hexadecimal integer booleans. The config parser enforces strict ASCII section and key names without leading or trailing spaces inside `[...]`, rejects valueless keys followed by inline comments or bare trailing carriage returns to match Git, and preserves unquoted trailing whitespace immediately before a backslash-newline continuation. An unsupported setting does not create placeholder scripts or modules.

Preexisting `rebase-merge` and `sequencer` directories inside hardened in-workspace Git directories are protected read-only at launch (`--ro-bind` on Linux, post-RW `(deny file-write* (subpath ...))` plus case-insensitive APFS regex rules on macOS) without creating empty placeholder directories when absent, so normal repositories do not appear mid-rebase while workspace source files stay editable for conflict resolution and a later host `git rebase --continue`. Preexisting non-directory `rebase-merge` or `sequencer` entries (such as regular files or symlinks) fail closed at startup with `sandbox_spec_invalid`. On exit, both drivers coordinate through `meta.lock` and a shared `state.json` baseline recording `(st_dev, st_ino)` for preexisting nested `.git` entries, `rebase-merge`/`sequencer` directories, already read-only pinned matching relative `core.hooksPath`, `gpg.ssh.allowedSignersFile`, `gpg.ssh.revocationFile`, and path-form `user.signingKey` entries inside tracked Git directories, and preexisting root bare-repository marker entries regardless of whether the root `.git` entry is absent, a directory, or a regular gitfile (`HEAD`, `objects`, `refs`, `reftable`, `config`, `commondir`, `gitdir`, `config.worktree`): joining workers inherit that baseline (failing closed with `sandbox_spec_invalid` if `state.json` is missing, corrupt, symlinked, or contains invalid paths, control characters, or inode values), stub-state writes enforce the same 1 MiB size limit before writing a temporary file, abort and lease-release finalization require a valid baseline whenever the lease mandates one, and quarantine is deferred while any sibling worker remains active. Under `meta.lock`, `state.json` is never removed while a baseline is present unless `active.lock` is acquired exclusively and quarantine completes cleanly; stale-state finalization validates the baseline before sweeping tracked stubs when a baseline is required, preserving `state.json` on failure, and if quarantine fails, stubs are swept and `state.json` is retained with an empty stub list and the original baseline intact so the next launch recovers and retries before starting (failing closed with `sandbox_spec_invalid` if a stale `state.json` has a missing or corrupt baseline). If a worker fails during setup after acquiring `active.lock` (including when persisting `home_slot_data_rw` stub state fails), it sweeps only its own newly created stubs, releases `active.lock` before dropping `meta.lock`, leaves any active sibling's state (and any corrupt `state.json` when a baseline is required) untouched, and runs shared-baseline quarantine if it became the last active holder. When the last active worker exits, it sweeps tracked coordinator stubs first, then quarantines any nested `.git`, rebase-state, or matching relative `core.hooksPath`, `gpg.ssh.allowedSignersFile`, `gpg.ssh.revocationFile`, or path-form `user.signingKey` entry (or intermediate symlink prefix of a multi-segment relative target) absent from the baseline or whose `(st_dev, st_ino)` changed using `dir_fd`-pinned renames (with Unicode NFD normalization and casefolding on case-insensitive macOS checks), and finally removes `state.json`. Discovery and post-exit quarantine also descend into pre-existing non-symlink `.git` directories (exempting only validated tracked Git directories, pre-existing Git directories inside read-only pinned workspace paths such as `core.hooksPath` on Linux, and validated administrative leaves recorded in the baseline) so independent bare repositories or nested `.git` entries planted beneath writable `.git` subdirectories are refused at startup and quarantined on exit. Non-preexisting `.git` entries in a directory are quarantined before checking whether a surviving pre-existing entry resolves to literal `.git` with matching inode, preventing a decoy case-variant entry on case-sensitive filesystems from suppressing nested bare quarantine. For both git and non-git workspaces, newly formed nested bare-repository or gitdir subdirectories outside validated tracked Git directories have their bare-marker entries (`HEAD`, `objects`, `refs`, `reftable`, `commondir`, `gitdir`, `config.worktree`, and bare or symlinked `config`) quarantined in place via `dir_fd`-pinned renames while leaving unrelated user files untouched. If the workspace started without a root `.git` or that directory is no longer valid at cleanup, the coordinator checks for a bare layout at the root. When it finds one, it quarantines new or replaced markers (and any pre-existing root `config` rewritten in place to set `core.bare = true`, replaced by a symlink, or failing closed on oversized `>64 KiB`, non-UTF-8, or unreadable reads) while preserving unchanged non-bare baseline entries whose device and inode still match; if the root remains a bare layout afterward, remaining non-directory `HEAD`, `config`, `commondir`, `gitdir`, and `config.worktree` entries are quarantined regardless of inode, failing closed with `sandbox_git_quarantine_failed` if the root is still bare. During quarantine, symlinks encountered for `rebase-merge`/`sequencer` or for relative-target tails and their intermediate prefixes are renamed aside and raise `sandbox_git_quarantine_failed`, whereas newly created nested `.git` symlinks and bare-marker symlinks are safely renamed aside without raising unless the rename itself fails; any I/O, permission, or traversal-limit error during quarantine fails closed with `sandbox_git_quarantine_failed`.

### Outside-sandbox `home_lease` custody

During Tier 2 sandboxed execution, the unsandboxed `csk` supervisor holds the `O_RDWR` `home_lease` file descriptor outside the sandbox, marks it non-inheritable (`os.set_inheritable(fd, False)`), and spawns the sandboxed child with `pass_fds=()`. Inside the sandbox, `/proc/self/fd` (Linux) and `/dev/fd` (macOS) contain zero inherited `O_RDWR` lease or `csk` control descriptors. Non-Tier-2 launches preserve `pass_fds` inheritance unchanged. Host XDG seed symlinking and OpenCode `~/.local/share/*` host symlinking are also disabled inside Tier 2 sandboxes.

### Headless `sandboxed_bypass` and monotone policy locks

Per-profile permission mode lives strictly in `environments.permissions.<root_profile>` with a monotone restriction order (higher rank is more restrictive):

- `"yolo"` (rank `0`): unrestricted bypass.
- `"sandboxed_bypass"` (rank `1`): autonomous execution permitted only inside a verified Tier 2 OS sandbox with workspace protection (`ro_git_hooks` or `clone_or_cow`). If Tier 2 containment is unavailable, `csk run` fails closed with `sandbox_required_for_bypass` (exit `3`).
- `"native"` (rank `2`): normal prompt-gated harness behavior.

Under `sandboxed_bypass`, `csk` configures each supported harness automatically:

- **`claude`:** passes `--permission-mode bypassPermissions` (or `--dangerously-skip-permissions` only when destructive bypass in sandbox is explicitly granted).
- **`codex`:** passes `--ask-for-approval never --sandbox workspace-write` (or `--dangerously-bypass-approvals-and-sandbox` only when destructive bypass in sandbox is explicitly granted).
- **`opencode`:** preserves `argv` length unchanged and merges `"permission": {"*": "allow"}` into `OPENCODE_CONFIG_CONTENT`.
- **`pi`:** passes `--no-approve`.

`permissions.allow_destructive_bypass_in_sandbox` defaults to `false` and uses `false_wins` intersection across System Policy, machine `permissions`, `environments.sandbox.<root_profile>`, and `projects.<id>.sandbox`. Enabling it requires a verified Tier 2 sandbox and `workspace_isolation: "clone_or_cow"`. Because copy-on-write workspace staging is not yet implemented, requesting `workspace_isolation: "clone_or_cow"` fails closed with `containment_unavailable` (`workspace_isolation_unsupported`, exit `3`); use `"ro_git_hooks"`. In `hardened` posture, `allow_destructive_bypass_in_sandbox`, `yolo`, and native permission-bypass flags are **unconditionally forbidden** (`destructive_bypass_forbidden_in_hardened`, exit `3`).

The System Policy schema 4 example below locks `dev` (and every slot `dev@*`) to at least `sandboxed_bypass`, requires sandboxing for bypass, locks `environments.sandbox`, and keeps destructive bypass disabled:

```json
{
  "schema_version": 4,
  "locked": [
    "environments.permissions.dev",
    "environments.sandbox",
    "sandbox.required_for_bypass",
    "permissions.allow_destructive_bypass_in_sandbox"
  ],
  "environments": {
    "permissions": {
      "dev": "sandboxed_bypass"
    },
    "sandbox": {
      "dev": {
        "enabled": true,
        "workspace_isolation": "ro_git_hooks",
        "allow_destructive_bypass_in_sandbox": false
      }
    }
  },
  "sandbox": {
    "required_for_bypass": true
  },
  "permissions": {
    "allow_destructive_bypass_in_sandbox": false
  }
}
```

With this policy in place, attempting to widen `dev` or `dev@worker-1` to `"yolo"` fails closed with `policy_widening_forbidden` (exit `3`), while narrowing to `"native"` remains permitted.

## Diagnostics with `csk doctor`

`csk doctor` runs strictly read-only health checks without writing files, acquiring locks, or starting sidecar pools. In addition to configuration, store, recovery, harnesses, shims, gateways, catalogs, and local models, `csk doctor` reports four runtime checks:

| Check name | What it inspects | Status and exit code behavior |
| --- | --- | --- |
| `custody_tier` | Reports `"tier1_same_uid_scripting"` and validates `security.min_custody_tier`. | `ok` when satisfied; `error` with `reason_code: "custody_tier_insufficient"` (exit `3`) when `security.min_custody_tier` requires `tier2_app_bound_keychain` or `tier3_hardware_non_exportable`. |
| `sandbox_runtime` | By default (`csk doctor`), runs a zero-spawn static check (`probe_mode: "static"`) of platform, trusted system binary presence (`sandbox-exec` or `bwrap`), and Linux user-namespace sysctls. With `csk doctor --all` or `csk doctor --probe-sandbox`, runs the live kernel `probe_sandbox_runtime()` check (`probe_mode: "live"`). | `ok` (`available: true`, `tier: "tier2_os_sandbox"`) when verified; `warn` when unavailable and not mandated by policy, or `error` (exit `3`) when unavailable and mandated by `environments.sandbox`, `projects.*.sandbox`, or `sandboxed_bypass` (`driver: "none"`, `tier: "none"`, `reason_code`: `sandbox_platform_unsupported`, `bwrap_unavailable`, or `sandbox_exec_unavailable`). |
| `gateway_pools` | Inspects configured and running `shared_pool` sidecars read-only via `pool_status()`, reporting count, running PIDs, active holder counts, `chain_digest_sha256`, and `custody_tier`. Never starts pools. | `ok` when healthy or empty; `warn` if stale or revoked pool state exists; `error` on store or custody inspection failure. |
| `profile_slots` | Inventories slots read-only via `list_slots()`, reporting `total_count`, `leased_count`, `idle_ephemeral_count`, and per-mode `auth_modes` counts. | `ok` when slot store is healthy; `error` (exit `3`) if slot directory custody or symlink checks fail. |

Run `csk doctor` in text or JSON mode to inspect a machine:

```bash
csk doctor
csk doctor --json
csk doctor --all --json
```

Default `csk doctor` stays strictly read-only and zero-spawn (`probe_mode: "static"`), printing one summary line per check (with per-pool and per-slot detail lines when configured), while `csk doctor --all` or `csk doctor --probe-sandbox` executes the live kernel sandbox probe (`probe_mode: "live"`).
