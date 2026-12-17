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

When `security.min_custody_tier` is set to `"tier2_app_bound_keychain"` or `"tier3_hardware_non_exportable"`, `csk` fails closed with `custody_tier_insufficient` (exit `3`) on gateway operations, launches, and `csk doctor`.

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

- **Length and uniqueness:** `1 <= len(hops) <= 4` with unique canonical gateway IDs (`gateway_chain_invalid`, exit `3`).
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
| `copy_api_token` | Copies the parent profile's static API token file (`0600`) into the slot. | Refused under `sandboxed_bypass` and unconditionally refused for `claude_code` (`slot_auth_mode_unsupported`, exit `3`). |
| `symlink_subscription` | Symlinks the parent profile's subscription auth file into the slot. | Qualified only for `codex_cli`, `opencode`, and `pi`; unconditionally refused for `claude_code` (`slot_auth_mode_unsupported`, exit `3`). |

### Policy inheritance, busy-home flow, and GUI refusal

Slots inherit all security boundaries from `<root_profile>`:

- **Root-profile policy resolution:** Permissions, sandbox settings, gateway bindings, and System Policy locks always resolve against `<root_profile>`, never against `<root_profile>@<tag>`.
- **Multi-slot idleness checks:** Profile updates and removals verify that the root home and every slot of `<root_profile>` are idle before mutating profile state.
- **Desktop GUI refusal:** Managed Desktop GUI hosts (`station_gui`) explicitly refuse slotted profile references.
- **Explicit-consent busy-home flow:** When the root home is already leased, non-interactive runs (`--non-interactive` or non-TTY) fail closed with `lease_conflict` (`reason_code: "home_busy"`). Interactive TTY runs prompt you to abort, select a named slot, or create an ephemeral slot unless `environments.allow_slot_cloning` is set to `false` (lockable in System Policy).

## Tier 2 OS sandbox and `sandboxed_bypass`

Passing `--sandbox` on `csk run`, enabling `environments.sandbox.<root_profile>.enabled`, or running with `environments.permissions.<root_profile> = "sandboxed_bypass"` confines the harness inside a verified Tier 2 OS sandbox.

### Threat model and platform drivers

| Platform | Driver | Containment mechanisms | Unavailable behavior |
| --- | --- | --- | --- |
| macOS | `sandbox-exec` (Seatbelt) | Deterministic last-match-wins profile with realpath `-D` parameters. Revokes `process-info*` and `sysctl-read` immediately after `(import "system.sb")` (keeping a 13-entry `sysctl-name` allowlist so `KERN_PROCARGS2` sibling inspection fails with `EPERM`), allows `process-exec` and `process-fork`, restricts Mach lookups to 5 minimal system services, and narrows Homebrew reads to `/opt/homebrew/{bin,lib,Cellar,opt,Frameworks,share}` (excluding `etc` and `var`). Applies post-RW `(deny file-write*)` on nested managed RO dirs, baseline managed files (`models.json`, `CLAUDE.md`, `AGENTS.md`, `.agent-environment.json`), `(literal WORKSPACE_GIT_DIR)`, `.git/hooks`, and `.git/config`. Explicitly denies host credential trees (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.netrc`, `~/.git-credentials`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/Library/Keychains`, 1Password container) and sensitive `~/.cocoaskills/` state (`state`, `locks`, `telemetry`, `config.json`, `launch-defaults.json`, `environments/ownership`, `environments/slot-ownership`). Denies all network access except rules mechanically compiled from `allowed_endpoints[]`. Exports `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, and prepends Command Line Tools and Homebrew `bin` ahead of `/usr/bin` for non-`xcrun` `git`. | Fails closed with `containment_unavailable` (`sandbox_exec_unavailable`, exit `3`). |
| Linux | `bwrap` (bubblewrap) | Launches `bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --proc /proc --dev /dev` with read-only system roots, store, and session dir plus `--tmpfs /tmp`. Mounts the workspace RW, pins `.git` as its own mountpoint (making `rename(".git", ...)` fail with `EBUSY`), overlays `.git/hooks` (or an empty `0555` directory if absent) and `.git/config` read-only, and overlays nested managed home directories and baseline managed files read-only after the RW slot bind. Mounts only allowlisted endpoint sockets individually under `/run/curator/endpoints` and executes an in-netns loopback-to-UDS init-shim with `PR_SET_DUMPABLE=0` and `PR_SET_PDEATHSIG=SIGTERM` that binds listeners, closes its ready pipe before `execvpe`, and connects to host sockets checked with `SO_PEERCRED` and `SO_PEERPIDFD`. | Fails closed with `containment_unavailable` (`bwrap_unavailable`, exit `3`). |
| Windows | `none` | No Tier 2 OS sandbox driver is claimed on Windows. | Fails closed honestly with `containment_unavailable` (`sandbox_platform_unsupported`, exit `3`). |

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

`permissions.allow_destructive_bypass_in_sandbox` defaults to `false` and uses `false_wins` intersection across System Policy, machine `permissions`, `environments.sandbox.<root_profile>`, and `projects.<id>.sandbox`. Enabling it requires a verified Tier 2 sandbox and `workspace_isolation: "clone_or_cow"`. In `hardened` posture, `allow_destructive_bypass_in_sandbox` is **unconditionally forbidden** (`destructive_bypass_forbidden_in_hardened`, exit `3`).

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
| `sandbox_runtime` | By default (`csk doctor`), runs a zero-spawn static check (`probe_mode: "static"`) of platform, binary presence (`sandbox-exec` or `bwrap`), and Linux user-namespace sysctls. With `csk doctor --all`, runs the live kernel `probe_sandbox_runtime()` check (`probe_mode: "live"`). | `ok` (`available: true`, `tier: "tier2_os_sandbox"`) when verified; `warn` (`available: false`, `driver: "none"`, `tier: "none"`, `reason_code`: `sandbox_platform_unsupported`, `bwrap_unavailable`, or `sandbox_exec_unavailable`) when unavailable. |
| `gateway_pools` | Inspects configured and running `shared_pool` sidecars read-only via `pool_status()`, reporting count, running PIDs, active holder counts, `chain_digest_sha256`, and `custody_tier`. Never starts pools. | `ok` when healthy or empty; `warn` if stale or revoked pool state exists; `error` on store or custody inspection failure. |
| `profile_slots` | Inventories slots read-only via `list_slots()`, reporting `total_count`, `leased_count`, `idle_ephemeral_count`, and per-mode `auth_modes` counts. | `ok` when slot store is healthy; `error` (exit `3`) if slot directory custody or symlink checks fail. |

Run `csk doctor` in text or JSON mode to inspect a machine:

```bash
csk doctor
csk doctor --json
csk doctor --all --json
```

Default `csk doctor` stays strictly read-only and zero-spawn (`probe_mode: "static"`), printing one summary line per check (with per-pool and per-slot detail lines when configured), while `csk doctor --all` executes the live kernel sandbox probe (`probe_mode: "live"`).
