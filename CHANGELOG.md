# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.27.0] - 2026-12-18

### Added

- Run supported agents in an OS sandbox on Linux and macOS. Use
  `csk doctor` to check availability and configuration.
- Fork named profile slots for concurrent runs and manage them with
  `csk profile slots` and `csk profile prune-slots`.
- Configure managed gateway chains, shared pools, rate limits and
  metadata-only usage accounting.

### Changed

- The `dev` extra pins mypy to 2.5.0 instead of accepting any `mypy>=1.14`.
  On 2026-12-16 the new mypy 2.5.0 failed the strict type check on an
  unchanged tree; CI now type-checks with one exact release, and moving to a
  newer mypy is a separate pull request.

### Fixed

- Sandbox startup now refuses independent nested bare repositories. Ordinary
  checkouts and linked worktrees remain supported. Both drivers validate
  worktree and module metadata, follow external Git references and count
  administrative entries once across shared worktrees.
- Protected Git metadata, signing keys, signer lists and revocation files
  with read-only rules on Linux and macOS. Unsupported commands, ambiguous
  paths and invalid coordinator state stop startup. The final worker
  quarantines newly created Git state, and subsequent launches retry
  interrupted cleanup.
- Preserved canonical JSON redactions across mixed Bearer and bare credentials.
  Slot I/O failures use typed errors, and new profile files remain private
  with a group-writable creation mask.
- The release workflow bumps the Homebrew tap formula again. Since the formula
  vendors its runtime dependencies as `resource` blocks, the bump refused with
  "formula must contain exactly one sha256 row", and 0.26.1 reached the tap by
  hand. The bump now rewrites only the formula's own top-level `url` and
  `sha256` rows, leaves the resource digests as they are, and still refuses a
  formula with zero or several top-level rows of either kind.
- `.scripts/release.sh` no longer stops right after opening the release pull
  request when GitHub has not registered its checks yet: on exactly that
  answer it reads the checks again, for about five minutes. Its trunk gate
  passes `--timeout 5h` to `delivery trunk-verify`, so the 2-2.5 hour trunk
  pipeline no longer outlasts delivery's 60-minute default wait and ends the
  release with an unknown verdict before the tag.

## [0.26.1] - 2026-12-16

### Added

- Added a repository `.gitleaks.toml` that keeps the default gitleaks rules
  and allowlists only the generated SHA-256 fixture manifests and the
  synthetic redaction matrix. Synthetic values in test sources carry
  line-level `gitleaks:allow` markers.

### Fixed

- On recent macOS (observed on 27.2) `net.inet.tcp.pcblist_n` reports only
  the caller's own sockets, so csk could not see the owner of a loopback
  socket held by another process. Attached and managed local model endpoints
  refused with `local_model_custody_mismatch`, and the GUI host relay refused
  its own app with `gateway_peer_uid_unauthorized`. csk now also looks for the
  socket among the current user's processes through libproc; a socket of
  another user stays unknown and is still refused. Local model ownership also
  checks the listening socket when the probe connection has already closed.
- `csk run --check` and other commands that inspect state without the home
  lock no longer advise `csk recover --rollback` for a publication that
  another csk process is committing at that moment. The check looks again for
  up to a second; a journal that stays is still reported as unfinished.
- csk no longer fails with `PermissionError` on macOS when it signals a
  process group whose only member is an exited but unreaped leader. This hit
  the headless station runtime, the harness model catalogue check (a passed
  `csk run --check` could report `environment_model_check_failed`), stopping
  the OpenCode server, closing a live session and reading a station process
  lease. csk now reaps its own leader and asks again; a group that still
  refuses the signal counts as running, and a station lease stays held.
- On macOS, `csk run` and station turns no longer fail with
  `environment_lease_release_unconfirmed` (exit code 4) when the agent exits
  just as csk records its process lease. macOS stops identifying a process
  that is inside exit before it can be waited for; csk now waits up to five
  seconds for such a process and returns its own exit status. A process that
  is still running after that is stopped and refused as before.
- Gateway login, token refresh and logout on Windows no longer fail with
  `PermissionError: [WinError 5] Access is denied` when a running gateway
  relay is reading the session's `.epoch` file at that moment. Windows refuses
  to replace a file that another handle holds open; csk now retries the
  replace for up to two seconds and still fails if the file stays held.
- Local model engines are no longer refused as
  `local_model_executable_untrusted` when `otool`, `readelf` or `ldd` takes
  more than ten seconds on a heavily loaded machine. These tools now get a
  one-minute hang guard; a tool that does not answer within it still fails
  closed.
- Native Go builds on macOS and Windows no longer refuse with
  `build_execution_worker_identity_invalid`. In 0.26.0 the go-v1 worker loaded
  `httpx`, `httpcore`, `h11`, `certifi` and `truststore` through `csk.cli`,
  outside its trusted code base of the standard library and the csk package.
  The gateway, catalog and model fetcher modules now import these packages
  only where they are used, and a regression test keeps the worker entry
  modules free of third-party imports.
- Raised the station Git root check bound from 5 to 30 seconds, so a slow
  `git` start on a loaded host no longer refuses a valid project with
  `station_project_check_timeout`.
- The release CHANGELOG cut now moves the `[Unreleased]` compare link to the
  new tag and adds the version link, refuses malformed link states, and keeps
  CRLF line endings. Restored the missing compare links from 0.18.2 to 0.25.0.

## [0.26.0] - 2026-12-14

### Added

- Managed network gateways (`csk gateway add|list|show|alias|sync|remove|login|logout|status`)
  with per-session zero-daemon routing and OS Keychain custody:
  - Ephemeral `127.0.0.1:0` HTTP/1.1 reverse proxy (`:p1`) backed by `h11>=0.16`
    with a bounded 64 KiB raw header pre-scan, constant-time 64-hex `X-Csk-Cap`
    capability tokens, strict method/origin-form/path validation, full-segment
    `provider_prefixes` matching, `blocked_agent_path_prefixes`, redirect and
    encoded-body refusal, and bounded-holdback KMP streaming token redaction.
  - Phase-split CONNECT relay (`:p2` runtime CLI proxy with `Proxy-Authorization`,
    TLS 1.2+ broker dialing, `zone_header` echo verification, fragmented
    `ClientHello` SNI matching, and `run_allowed_hosts`/`blocked_hosts`/`unlisted_hosts`
    policy; `:p2b` bounded-TTL login-window browser proxy restricted to
    `login_allowed_hosts` and verified against the spawned isolated Chromium
    child-PID tree via OS kernel APIs).
  - Canonical RFC 8785 JCS Keychain slot custody with zero `argv` secrets across
    macOS (native `Security.framework` via `ctypes`), Windows (`advapi32.dll`
    immutable generation-tagged chunked manifests over 2,000 bytes with SHA-256),
    and Linux (`secret-tool` plus documented Tier 1 `0600` file fallback refused
    in `hardened` posture), paired with `0600` `state/gateways/<id>.epoch`
    revocation tombstones bumped before Keychain deletion, orthogonal cross-process
    locks, single-flight RFC 8628 OAuth 2.0 Device Flow refresh with subject/scope
    binding, and zone health probes.
  - Fenced session sidecar (`python -I -m csk.gateway_sidecar --control-fd <fd>`
    on POSIX, `--control-stdio` on Windows) wired into station runtimes
    (`station_runtime.py`, `live_runtime.py`, `agent_opencode.py`,
    `live_muse.py`, and `station_gui.py`).
- Configuration schema v10 (`manager-config-v10.schema.json`), enforced system
  policy schema v3 (`system-config-v3.schema.json`) with leaf-level locks
  covering `network.*`, `permissions.allow_destructive_bypass`,
  `defaults.harness`, `environments.*`, and `catalogs`, root/owner/ACL custody
  verification on system policy paths, and bit-for-bit preservation of
  `v1/system-config-v2.schema.json`.
- Per-project bindings (`default_profile`, `default_harness`, `gateway`, `backend`)
  via `csk project set`, canonical physical-path lookup on `csk run .` and
  `csk run <path>`, and reserved project aliases for `gateway`, `catalog`, and
  `local-model`.
- Single-file interactive-only operator launch defaults at
  `~/.cocoaskills/launch-defaults.json` (schema v2) spanning global, profile,
  and project scopes across the six canonical harnesses (`claude_code`,
  `codex_cli`, `opencode`, `pi`, `muse`, `antigravity`), configured via
  `csk config set` (`defaults.launch.*`, `environments.profiles.*.launch_defaults.*`,
  `projects.*.launch_defaults.*`, `defaults.harness`) and skippable per run via
  `--no-defaults`.
- Supervised main-thread `Popen` runtime with foreground TTY process group
  preservation, single `SIGINT`/`SIGQUIT` delivery, `pass_fds` lease inheritance,
  Linux `setpriv --pdeathsig` / Windows Job Object lifecycle cleanup, combined
  `0600` OS and corporate CA bundles, `NO_PROXY` with PSL-validated
  `internal_no_proxy_suffixes`, `NODE_USE_ENV_PROXY=1`, interactive
  `defaults.harness` cascade, `profile.providers` gateway allowlist mapping, and
  unified adapters for all six harnesses (`claude`, `codex`, qualified `opencode`
  `1.18.30` with upward repo provider gate and isolated `XDG_DATA_HOME`, `pi`
  with `LOCK_EX` atomic `models.json` and baseline restore, and fail-closed
  active-gateway rules for `muse` and `agy`).
- Vendor login proxy support via `csk env login --browser-proxy` using `:p2` and
  `:p2b` with cross-platform `codex login --device-auth` and POSIX
  `open`/`xdg-open` + `BROWSER` opener shims to isolated Chromium for
  `claude_code` and `opencode` (failing closed for `pi`, which has no CLI login
  subcommand).
- Git-backed catalog system (`csk catalog add|list|show|update|remove`) loading
  root `catalog.json` under hardened zero-hook Git admission, `<catalog>/<entry>`
  short names in `csk profile install`, `csk profile compose add`, and `csk skill`,
  narrow `gateway_templates` validation (disabled by default in `hardened`
  posture), live-system-first consumer-bound `gateway_slot` dependency injection
  (`--bind-gateway`, `--confirm-gateway-digest`), non-mutating `csk catalog update`
  drift detection, `csk gateway sync`, and opt-in
  `--apply-recommended-launch-params`.
- Hardware-aware local model catalog, confined fetchers, content-addressed model
  store, closed inference engine compiler, and `csk local-model` CLI (`search`,
  `recommend`, `install`, `add`, `list`, `show`, `start`, `stop`, `status`,
  `remove`):
  - Offline host hardware probing and variant ranking with zero telemetry and
    explicit estimate labels.
  - Confined model fetchers (`https` with `Range` resume and anti-SSRF redirect
    checks, `huggingface` with pinned commits and cross-origin Bearer stripping,
    `local_file` confined to `local_file_allowed_roots` with `O_NOFOLLOW`, and
    opt-in hardened `bittorrent` via `aria2c` requiring allowlisted `https://`
    trackers, rejecting WebSeed/exact-source parameters, and disabled under
    `sensitive_egress=true`), zero-trust `0700` staging, SHA-256 plus
    `curator-model-bundle-sha256/2` verification, CAS blob store at
    `~/.cocoaskills/models/blobs/sha256/<hex64>`, and five-root garbage-collection
    protection on `csk local-model remove --purge-blobs`.
  - Closed typed `launch_presets` (`low_mem`, `medium_ctx`, `max_context`) and
    zero-shell engine compiler for `llama.cpp`, `strata`, `mlx-lm`, `vllm`, and
    `ollama`; hardened `llama-server` on short-path (`<= 96` B) `0700` UDS (or
    Windows loopback) with `0600` `--api-key-file`, `--offline`, `--no-webui`,
    and `--no-slots` fronted by a per-session `X-Csk-Cap` loopback guard;
    `LLAMA_ARG_*`/`LLAMA_API_KEY`/`DYLD_*`/`LD_*` scrubbing; `operator_extra_args`
    allowlisting and `hardened`/`sensitive_egress` refusal; and content-addressed
    engine binary closures in `hardened` posture.
  - `managed_shared` kernel-incarnation holder leases with atomic `acquire`/`drain`
    coordination, dead-holder crash reaper, `stop` refusal on active holders
    without `--force`, `csk run --backend local:<id>` across Claude Code, Codex
    CLI (`openai_responses`), OpenCode, and `pi`, fail-closed `sensitive_egress`
    and locked-gateway local-model policy floors, and honest Tier 1 label
    `"no cloud model fallback (cooperative)"`.
- Managed Desktop GUI hosts (`claude-desktop`, `codex-desktop`,
  `opencode-desktop`) on macOS and Linux (Windows GUI stations gated fail-closed
  with `gui_host_platform_unsupported` until Windows station IPC/home lands)
  wired to fenced `gateway_sidecar.py` (`:p1` plus OS-API loopback
  peer-UID-verified `:p2` with honest `tier1-cooperative-loopback-uid`
  containment framing, `hardened` posture refusal `gateway_gui_unsupported`,
  per-build qualification, and dedicated `gui_connect_allowed_hosts[]`),
  direct-spawn singleton PID/image checks, fail-closed sidecar revocation on
  unrouted relaunch/clean exit/stop timeout, pre-created/verified `0700`
  `userData`, loopback-callback-safe `--proxy-bypass-list`, Codex Desktop
  `CODEX_ELECTRON_USER_DATA_PATH` + `csk-login-shell` proxy pin + cross-surface
  `config.toml` crash recovery, OpenCode Desktop merged `OPENCODE_CONFIG_CONTENT`
  + utility-process verification, and Linux `~/.pki/nssdb` corporate CA guidance
  in `station status` metadata.
- Strictly offline `csk doctor` rows for `gateways`, `catalogs`, `local_models`,
  and deprecated `legacy_claude_env`, plus operator guide
  [`docs/network-gateway-and-models.md`](docs/network-gateway-and-models.md).

### Changed

- Added runtime dependencies `h11>=0.16,<1` (CVE-2025-43859 fix),
  `httpcore>=1.0.9,<2`, `truststore>=0.10,<1`, and `httpx>=0.28,<1`.
- Deprecated `extensions.claude_env` in `config.json` as a read-only fallback
  superseded by `~/.cocoaskills/launch-defaults.json` (schema v2) and flagged by
  `csk doctor`.
- Made `agent_models.check_catalogue()` strictly offline and non-spawning during
  `csk run --check`.

### Security

- Fixed `_scrub_child_env` ordering in `agent_run.py` so denylist, proxy, route,
  CA, and escalation variables are scrubbed before checking `admitted`, refusing
  `network_route_conflict` if a profile requests a managed route variable, and
  refusing `env_reserved_name` on explicit CLI `--env` overrides of managed route
  or proxy variables.
- Gated `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS=1` behind the
  distinct typed `allow_destructive_bypass` capability (requiring `yolo`
  permissions, explicit approval, interactive operator TTY, and per-build
  qualification), refusing policy widening with `policy_widening_forbidden` and
  scrubbing ambient escalation variables even in `direct` mode.
- Expanded `native_args` guards across harnesses: blocked `--settings` and
  `--setting-sources` in Claude Code, `--auto` in OpenCode, `features.*` and
  provider/URL overrides in Codex CLI, `--approve`/`-a` in `pi`, and
  `--remote-agent`/`--remote-control` in `agy`.
- Blocked dangerous native override arguments in `csk run` (`agent_run.py`):
  - Codex `-p`/`--profile` and `-c`/`--config` overrides for `profiles.*`,
    `mcp_servers.*`, `projects.*`, `model_providers.*`, `openai_base_url`,
    `chatgpt_base_url`, and `oss_provider` are refused before launch.
  - Codex `-c model_provider=...` is refused when the profile declares
    providers, permissions are locked, or `security_posture` is `hardened`.
  - Managed system-prompt overrides (`model_instructions_file` for Codex,
    `--system-prompt` / `--system-prompt-file` for Claude, and
    `--system-prompt` / `--append-system-prompt` for Pi) are refused while
    `--system-prompt` is active.
- Added targeted child-environment scrubbing in `csk run`:
  - Cross-harness home/config selectors (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
    `PI_CODING_AGENT_DIR`, `OPENCODE_CONFIG*`, `TBH_CREDENTIAL_BACKEND`,
    `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`) and `CSK_*` variables are removed from
    child environments unless explicitly admitted.
  - In `isolated` homes or profiles with declared providers, ambient auth and
    `*_BASE_URL` variables for the target harness are scrubbed unless admitted
    via `providers[*].env_name`, `mcp.env_names`, or `passable_env_names`.

### Fixed

- Structurally stripped legacy foreign guardrail blocks (provider table and
  top-level `model_provider`) in `codex_seed()` while preserving rejection of
  unknown literal secrets.
- Replaced inline-table dumping in `codex_seed()` with a standard TOML 1.0
  table serializer and switched `agent_models.provider_files()` to structural
  `model_providers` merging, preventing `TOMLDecodeError` when seeding a
  `~/.codex/config.toml` that contains both stripped sections
  (`projects`/`mcp_servers`) and `[model_providers.*]`.
- Allowed validated `env_http_headers` tables (mapping header names to
  `^[A-Z_][A-Z0-9_]*$` environment variable names) and native `$VAR` /
  `{env:VAR}` references in `_no_literal_credentials()` while keeping literal
  `http_headers` and `experimental_bearer_token` blocked.
- Preserved Codex `-c model_provider=...` binding when passing native
  `-- --model ...` or attached `-m<val>` flags on provider-backed profiles,
  and hardened `agent_models.check_catalogue()` to parse `-c`/`--config`
  strictly before `--` with a 15-second `codex app-server` RPC timeout.

## [0.25.0] - 2026-12-10

### Added

- Unified root CLI surface and stabilized v0.25.0 command grammar:
  - Top-level `csk --help` now presents `project`, `profile`, `config`, `env`,
    `run`, `skill`, `audit`, `doctor`, `gc`, `recover`, `completion`, and
    `schema` directly without needing `csk agents` (kept as a compatibility
    alias alongside v1 commands such as `init`, `install`, `update`, `status`,
    and `shell-init`).
  - `csk project` now groups project lifecycle commands (`init`, `add`,
    `install`, `update`, `status`, `remove`, `trust`, `resolve`), and
    `project add` refuses reserved aliases (CLI command names, harness names,
    UUIDs, and `proj-`/`ses-` prefixes).
  - `csk profile` adds `status [name] [--json]` (read-only), shorthand
    `rollback <name> [pin]`, `--json` and `--dry-run` on `install`, `update`,
    and `remove`, and accepts both `compose <name> add|remove|list ...` and
    `compose add|remove|list <name> ...`.
  - `csk config` adds top-level `get`, `set`, `unset`, and `effective`
    (with provenance reporting and read-only lookups) alongside `show`,
    `build-ssh`, `build-https`, and `env config`.
  - `csk env` exposes `status`, `materialize` (accepting `--harness`), and
    explicit `repair` (`--dry-run`, `--json`, `--harness`) on its primary help
    surface while keeping advanced subcommands functional.
  - Added read-only `csk doctor [--all] [--json]`, `csk completion
    <bash|zsh|fish|powershell>`, `csk schema [list|show <name>] [--json]`, and
    read-only `--dry-run` / `--json` support on `csk gc` and `csk recover`.
  - Added global `--non-interactive` and automatic headless detection for
    non-TTY streams and standard CI environment variables (`CI`,
    `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL`, `CSK_HEADLESS`).

- Approvals for project shell fragments. `csk hook approve <path>` records the
  SHA-256 digest of a project `.agents/env.sh` or `.agents/env.ps1`,
  `csk hook approvals` lists the recorded approvals and `csk hook revoke <path>`
  removes one; `csk install` records approvals for the fragments it generates.
  The shell hook checks the selected fragment against these approvals: it starts
  the csk interpreter once per project activation and warns once per session
  with `shell_hook_env_unapproved` or `shell_hook_env_changed` and the
  `csk hook approve` command. This release still sources every fragment by its
  path, approved or not, so fragments written by every earlier csk release, LF
  or CRLF, and edited fragments keep their `CSK_PROJECT_ROOT` and `PATH`.
  A fragment whose trust cannot be established (a linked fragment or `.agents`
  directory, an unreadable file, or a linked or group-writable manager home) is
  reported once as `shell_hook_env_unapproved` and still sourced. With a
  group-writable manager home, `csk install` does not record approvals and
  prints the reason with the remedy (`chmod go-w <home>`), and `csk status`
  reports each fragment as unapproved with a `reason`. The hook starts its
  check through Homebrew's stable `opt` path, and site installations run it by
  module name, so `brew upgrade` followed by cleanup does not break activation.
  In Git Bash and Cygwin on Windows the hook gives the check the fragment's
  Windows path from `cygpath`, so it checks the file the shell sources.
  Run `csk shell-init --install` once after upgrading to 0.25.0 to regenerate a
  cached hook, and again after moving or removing the csk installation.

- `csk status` starts its text report with the machine security posture:
  `security_posture`, `hook-trust`, `registry-policy`, `audit-mode` and
  `source-allowlist`, each with the origin of its value (`profile` for a
  default, including an unlocked system default, `explicit` for the machine
  file, `lock` for a locked system setting, and `shipped`); a locked system
  `audit` object marks both `audit-mode` and `registry-policy` as `lock`. JSON
  output carries
  the same rows in `security_posture_rows`. It also lists known project shell
  fragments with their trust state; a linked, special or unreadable fragment is
  one row with a `reason`, and `status --check` exits 1 when an approved
  fragment changed or disappeared. Because a schema-1 machine configuration
  always runs the permissive posture, `csk status`, `csk config show` and
  `csk audit` print a `security_posture_permissive` warning once on stderr that
  names the schema-1 settings to tighten (`audit.mode`,
  `audit.registry_policy`, `allowed_sources`). A `security_posture` field in a
  schema-1 machine or system file is refused with an error naming the field and
  the schema it requires. Later configuration schemas support managed environments
  and show their effective gates. A hardened installation requires an allowed source
  list and refuses to proceed when a trusted registry is unreachable.

- Go-built skills can use Go 1.27.4 that csk downloads from go.dev, verifies
  against a pinned SHA-256 and keeps in
  `<csk-home>/tools/store/go/1.27.4/<os>-<arch>/`, on macOS and Linux (amd64
  and arm64); see Changed for how Go is selected. `CSK_NO_AUTO_TOOLCHAIN`
  accepts `1`, `true`, `yes` or `on` (case-insensitive) to disable downloads and
  `0`, `false`, `no`, `off` or an empty value to allow them; other values are
  refused with `invalid_toolchain_opt_out`. Status and dry runs never download.
  A download that receives no data for 30 seconds or does not finish within an
  hour fails with `toolchain_download_timeout`, separate from the 256 MiB size
  limit; nothing is published, and the next run starts again. A damaged stored
  toolchain is kept, never used or overwritten: a qualified system Go still
  serves the build, otherwise the refusal names the exact store entry to move
  away. A `GOROOT` or `CSK_GO` that names csk's own stored Go selects that copy.

- Install, compose and roll back agent profiles, materialize managed homes and
  launch an agent with its profile. Hosted stations accept addressed mail,
  preserve delivery state and support explicit reconciliation of unknown outcomes.

- csk can initialize, install and inspect projects before creating a machine configuration.
  Configuration writes create a validated schema-1 file on first use. The optional
  `csk bootstrap` uses the skills directory beside the config file by default.
- Added `csk cache prune` with per-source retention, age windows, dry runs and JSON
  reports. Snapshot garbage collection honors source locks, current and retained profile
  generations, and a 24-hour grace period. Ages count from publication on all platforms.

### Changed

- Stabilized `csk run` grammar and defaults:
  - Canonical form is now `csk run [project|path] --harness <H> [--profile P]
    [--cwd DIR] [--env NAME=VALUE]... [--permissions native|yolo] [--model M]
    [--effort E] [--check] [--json] [--no-defaults] [-- <native args...>]`,
    accepting short harness aliases (`claude`/`claude-code`, `codex`/`codex-cli`,
    `agy`/`antigravity`, `opencode`, `pi`, `muse`). Legacy positional runtime
    IDs (such as `csk run codex_cli ...`) continue to work with a stderr
    deprecation notice.
  - Interactive launches now default to safe `--permissions native` instead of
    `yolo`; `yolo` requires explicit `--permissions yolo` or explicit
    `launch-defaults.json` configuration.
  - `csk run --check` is strictly read-only (`repair=False`, no silent file
    mutations or lock creation, while still detecting active leases and drift),
    printing text by default and JSON with `--json`; `--json` without `--check`
    refuses with exit code `2`.

- Unified CLI exit codes (`0` success, `1` I/O, network or external tool error,
  `2` CLI argument/syntax error with zero side effects, `3` policy, audit,
  signature, schema, manifest or security refusal, `4` lock or active lease
  contention, `5` state drift requiring explicit `update`, `recover`, or
  `repair`) across both root and managed-agent commands, with stable machine
  error codes printed as the first token on stderr. For backwards compatibility
  with v1 scripts and golden fixtures, v1 inspection commands that report
  findings cleanly (`csk skill check`, `csk audit` with `BLOCK`/`REQUIRE_PIN`,
  and `csk status --check`) continue to exit `1`, while policy/manifest/config
  exceptions and refusals (`profile_audit_blocked`, `ManifestError`,
  `ConfigError`, `AuditError`) exit `3`.

- Automatic recovery keeps a transaction journal whose recorded project and Git common directory are missing, because a moved, renamed or unmounted project looks the same as a deleted one. It changes nothing and reports `transaction_project_missing` with the journal ID and project path. Restore the project at that path and rerun `csk install`, or, after confirming the deletion, run `csk recover --rollback ID`. That command now also finishes cleanup of a committed journal whose project is missing, and warns which project part it discarded. If it stops after giving the project up, rerun it: csk never touches files at a given-up path again, even when the project returns.

- A schema-1 user configuration without `skills_root` now fails even when the system configuration supplies it, because the frozen schema requires the field in the user file. The error names both files and the value to add; copy `skills_root` from the system file into the user file.

- `csk gc` now exits 1 when reading the snapshot or runtime store, or removing an entry, fails, so scripts can detect an unfinished cleanup. Entries retained on purpose (uncertain references or cache boundaries, unexpected files beside a snapshot, a modified runtime tree) only produce warnings and exit 0, as in 0.24.1.

- Publishing a Skillfile, a project `.gitignore` or Git `info/exclude` now refuses when csk cannot keep the file's POSIX owner and group, for example in a group-writable shared repository where another user owns the file. 0.24.1 replaced the file and made the current user its owner.

- `csk init`, `csk add` and `csk remove` share one project lock. The first `csk init` may create that lock file in the manager directory, even before a machine `config.json` exists.

- Strict audit (`audit.mode: strict`) blocks a skill that contains a file larger than 1,000,000 bytes, binary files included, whatever `fail_on` says, because csk cannot scan such a file completely. The default advisory audit only warns.

- Installing a source-based Skillfile (schema 2 or 3) refuses with
  `source_ownership_unproven` when `.agents/skills/` holds a directory or link
  that csk did not install: a directory without a current csk install marker
  for its name, or a link. The message lists every such path with its reason
  and nothing is changed; move those entries out of `.agents/skills/` and
  rerun. 0.24.1 ignored them. Plain files there, such as `.DS_Store`,
  `Thumbs.db`, `desktop.ini` or `.keep`, are never skills and are left alone,
  as in 0.24.1; a plain file at a declared skill's own path is still refused.
  csk first finishes any interrupted install, so its own partly published
  skills are not reported; `--dry-run` instead refuses with
  `transaction_recovery_required` while an interrupted install in the manager
  home is pending.

- **Breaking:** Go builds no longer take `go` from `PATH` or from goenv, asdf or
  mise shims. csk selects Go in this order:
  1. `CSK_GO` or an exported `GOROOT`; when both are set they must name the
     same executable. This selection is strict and never overridden: an old
     `export GOROOT` that names an unsupported Go now refuses instead of
     falling back to a newer Go on `PATH`.
  2. The verified Go 1.27.4 in csk's store.
  3. The first qualified system Go at the fixed roots, in this order:
     `/opt/homebrew/opt/go/libexec`, `/usr/local/go`, `/usr/lib/go` and
     `/usr/local/opt/go/libexec`.
  4. A download of Go 1.27.4 (about 70 MB) from go.dev on the first build.

  Steps 2 to 4 exist only on macOS and Linux amd64 and arm64; on Windows and
  other Linux architectures a build refuses with `go_toolchain_missing` unless
  `CSK_GO` or `GOROOT` is set. With `CSK_NO_AUTO_TOOLCHAIN` set to a true value
  and no Go from steps 1 to 3, the build refuses with
  `go-v1 go_toolchain_missing: no sealed or compatible trusted host Go
  toolchain is available`; select Go with `CSK_GO` or `GOROOT`, or allow the
  download.
  A fixed root qualifies only with Go 1.26.11 or a later 1.26 release, or 1.27.4
  or a later 1.27 release, and only when its `bin/go`, its `bin` directory, the
  resolved root and every parent directory up to `/`, on both the fixed path and
  its resolved target, are owned by root or the current user and are not
  writable by other users. Group write is accepted only for a root-equivalent
  group: gid 0 (root or wheel) or, on macOS, gid 80 (admin). A standard Homebrew
  prefix therefore qualifies. A root that fails the ownership checks is skipped
  with `go-v1 go_root_skipped`, naming the path and the reason, so a prefix
  shared through another group leads to a download unless `CSK_GO` or `GOROOT`
  selects it, for example `CSK_GO=/opt/homebrew/opt/go/libexec/bin/go`.
  Go 1.26.10 and 1.27.3 are now refused: the
  floors 1.26.11 and 1.27.4 are the first releases with the 2026-11-10 toolchain
  security fixes (cgo, the go command, the compiler, the linker and net/http),
  which also carry the 2026-10-19 crypto/x509 fix. The downloaded Go takes about
  230 MB in `<csk-home>/tools/store/go/<version>/` and is never removed
  automatically; to reclaim it, stop csk and delete that directory (see
  `docs/cli.md`).

### Fixed

- Pure-context / manifestless skills (no `scripts/` directory, no executable
  files, and no declared commands, builds, or runtime roots) no longer block
  `csk profile install` with `profile_audit_blocked` on ordinary reference
  `http(s)://` links inside `SKILL.md` and `references/*.md`; those links now
  produce advisory warnings while hard blocking remains enforced for canary
  hosts, executable files / `scripts/`, non-markdown files, and manifested
  skills with declared commands. `csk skill check` and `csk profile install`
  now share this contact classification logic.

- `csk profile install` checks host commands declared by skills before publishing
  the profile. It reports every missing executable with its skill and installation
  hint. A satisfied system prerequisite can coexist with a built command and a
  managed CLI in the same profile.

- On Windows, a manager home and shell-hook approval file owned by
  `BUILTIN\Administrators`, SYSTEM or the token's default owner is accepted, not
  only one owned by the user. Windows gives the files an elevated csk creates the
  owner `BUILTIN\Administrators`, so approvals recorded from an elevated shell
  stay valid in a normal shell and in Git Bash; permissions are still checked.

- Apply incomplete-audit policy consistently and identify download pipelines that invoke a supported interpreter through an explicit path or wrapper.

- Recovery handles each unfinished transaction journal separately: a journal
  that cannot be recovered keeps its files and is reported by its ID, and the
  other journals still finish.

- A manager home or project below a system or user link, such as macOS `/tmp` and `/var` or Fedora Atomic `/home`, works again for installs and `csk gc`. Links inside the manager home or a project are still refused.

- Windows with Python 3.12 or later no longer reports an unchanged consumer registry, source lock or ignore file as changed while csk reads it.

- `csk global install` warns when it skips a preferred user command directory
  (`~/.local/bin`, `~/bin` or `CSK_GLOBAL_USER_BIN`) because it or a parent
  directory is a link, a plain file, not writable or cannot be inspected; the
  warning names the path and the reason, even when csk uses a fallback
  directory.

- `csk project add` and `csk hybrid add` store a relative path as an absolute
  path resolved from the current directory. A hybrid target with a separator,
  such as `team/app`, is a path; a single name such as `app` is a project alias,
  so use `./app` for a directory. To update an older hybrid entry with a
  relative path, rerun `csk hybrid add` from the directory it is relative to.

- Read legacy consumer registries and give repair guidance when verification fails. The consumer registry is read through a linked or execute-only directory above the manager home; a damaged registry and an unreachable manager home now report different errors that name the file and a supported remedy.

- Report blocked snapshot removals and retain the ordering of complete snapshots with unexpected neighbors.

- `csk gc` ignores Finder `.DS_Store` files in the runtime and skill stores and plain files such as a README in a skill store, and says when it skips the snapshot sweep. A linked cache root stays preserved and no longer counts as a failed cleanup.

- Creating a missing Git `info/exclude` or project `.gitignore` works again on file systems without hard links, such as exFAT, FAT, SMB and some FUSE mounts.

- Report configuration read errors consistently and preserve inherited settings across writes.

- The read-only build SSH doctor identifies effective defaults when the optional
  machine file is absent and reports configuration read failures separately.

- `csk status --attest` combined with `--json` or `--check` is a usage error
  instead of ignoring those flags. `csk audit --all` reports a project or the
  global manifest that cannot be audited as an error, still prints the other
  reports and exits 2, instead of stopping at the first failure. `csk add`
  refuses a schema 2 or 3 Skillfile and says to edit the source selectors and
  run `csk upgrade`. Preserve dry-run state, honor existing audit pins, and
  classify local packages and mixed Go build commands correctly. Generated
  `env.ps1` files join `PATH` with the platform's path separator, so PowerShell
  on macOS and Linux keeps its existing `PATH` entries; run `csk install` to
  regenerate them. `csk gc` keeps an external build cache entry it cannot
  inspect and reports it as a warning.

- Preserve installed state when a context marker or consumer registry cannot be
  validated. When the consumer registry cannot be verified, `csk global install`
  keeps every installed runtime and skips runtime cleanup, printing
  `global: retaining existing runtimes because consumer membership could not be
  verified`; check the permissions and contents of `consumers.json` in the csk
  home. A project whose install history cannot be confirmed must be reinstalled
  with `csk install` before its commands run again.
  Check moved tags in the owning project or hybrid store.
- Honor spaced source revocation patterns, block truncated finding inventories
  at the critical threshold, recognize versioned Python pipe targets, and block
  oversized backend requests in strict audit mode.
- Suppress askpass programs during Git credential lookup, disclose unverified
  MCP package-manager commands before consent, and exclude disabled Codex MCP
  entries from configured dependencies.
- Selective global installs preserve context and commands for a directly declared, installed provider reached through a runtime dependency.

- Concurrent installs now publish complete snapshots from private staging directories.
  Legacy runtime validation can read snapshots through a linked cache root. Garbage
  collection continues to preserve it. External repository SSH accepts POSIX agent
  socket and known-hosts paths containing spaces and refuses paths that OpenSSH
  could expand to a different location.

- Publish Skillfile and project ignore edits atomically and refuse linked files.
  Selective global installation stops when an unselected marker cannot be read.
  Publication accepts a stable alias above an admitted project or manager home.
  Preparing transactions can discard private Git exclude staging after a consumer
  disappears if the recorded Git common directory still proves its identity.

## [0.24.1] - 2026-12-01

### Fixed

- Tolerate CPython bytecode caches in installed runtime trees, agent contexts
  and copied adapter mirrors. A `__pycache__` directory in an inventoried
  directory that holds only regular `<module>.<tag>.pyc` or
  `<module>.<tag>.opt-<n>.pyc` files for that directory's own inventoried
  `<module>.py` files no longer makes `install`, `upgrade`, `global install`
  or `gc` refuse with `runtime_tree_modified`, and `status` no longer reports
  it as drift. Runtime inventories come from the retained snapshot; context
  inventories come from the install marker, so a command-less skill whose
  `scripts/` an agent runs from its context is covered. Staging leaves the
  cache out of every republished tree and adapter copy, and a replaced or
  collected tree takes its cache along, so runtimes that an earlier release
  left writable, Windows runtimes and contexts are no longer blocked by a
  skill run. Any other entry, including any other content in or as
  `__pycache__`, is still refused with the same remedy.
- `status` no longer reports an installed context as current when one of its
  directories cannot be listed; it reports an error instead.

## [0.24.0] - 2026-11-25

### Added

- Validate declared dependency URLs (`dependencies.skills.*.git`) in
  `csk skill check` using the shared offline URL validator and
  `canonical_urls.SpellingIndex` (reporting invalid URLs as
  `skill.dependency_url_invalid` and within-manifest dependency spelling
  conflicts as `skill.dependency_url_conflict`, plus an informational `note:`
  suggesting `csk skill check --network` when HTTP(S) URLs are present offline).
  External build repositories (`build_repositories.*.git`) keep their existing
  manifest validation and do not participate in spelling conflicts; install-time
  validation is unchanged.
- Add `csk skill check --network` to send one discovery request per unique
  declared HTTP(S) repository URL (`dependencies.skills.*.git` and
  `build_repositories.*.git`) through the shared `git_ops.probe_declared_url`
  probe (without credential helpers, prompts, extra headers or cookies),
  reporting redirects as `skill.dependency_url_redirect` errors (exit code 1)
  with the canonical spelling when identified and unreachable/unverified URLs as
  `skill.dependency_url_unverified` warnings (exit code 0, omitting `: ok`).
- Report invalid declared Git URLs in `csk check --canonical-urls` so the
  installer, `csk check --canonical-urls` and `csk skill check` agree on the
  same inputs.

## [0.23.2] - 2026-11-25

### Fixed

- Update `git_ops.fetch_repo` test stubs in the protocol lifecycle observation
  harness (and CLI/global dry-run tests) to accept the optional `declared_url`
  parameter, restoring the Merge protocol conformance lifecycle suite and adding
  a representative `test_rc6_manager_lifecycle_case` slice to the pull-request
  `fast_protocol` lane.
- Enumerate snapshot cache entries by walking `cache/<source>/<commit>/snapshot`
  without descending into snapshot contents, staging directories, `cache/registry`,
  or symbolic links, so live snapshots whose repositories contain a `snapshot/`
  directory are never deleted by GC or shadowed during legacy runtime inventory
  validation. Ignore `.DS_Store` metadata siblings, retain shallow or malformed
  `snapshot` entries and source paths containing a `snapshot` segment with a
  warning during GC, and keep read-only legacy runtime lookups working for
  skills named `registry`, snapshots with adjacent files, and sources with a
  `snapshot` segment.
- Validate every global config mutation through the load parser before writing
  atomically (`csk bootstrap`, `csk config build-ssh add/remove`,
  `csk config build-https add/login/remove`, `csk project add`, and interactive
  build credential persistence) and verify the target project directory exists
  before persisting `csk project add`, leaving `config.json` byte-identical on
  any refusal.
- Allow `csk config build-ssh remove <scope>` (and `build-https remove <scope>`)
  to repair an already-invalid scope entry written by an earlier release, and
  include the config path and `projects.<alias>` key in invalid project-alias
  load errors.
- Handle macOS `renamex_np` `EACCES`/`EPERM` failures on read-only (`0555`)
  directory targets and cleanup sidecars inside the transaction engine via a
  write-ahead journaled, single-directory owner-write thaw, atomic rename retry,
  durable mode restoration, and post-restore digest verification, allowing
  sealed runtime publication, rollback, and recovery of journals left in
  `rolling_back` by earlier releases to complete without manual `chmod`.
- Preserve all non-localized YAML keys, nested structures, multi-line values,
  key ordering, and original line endings (including CRLF) during localized
  rendering of `SKILL.md` frontmatter and `agents/openai.yaml`, keeping source
  `triggers` intact when the selected locale catalog supplies none. When a
  selected locale omits `description` or when `SKILL.md` frontmatter or
  `agents/openai.yaml` uses a YAML form the targeted rewriter does not support
  (such as a flow-mapping `interface`), `csk install` leaves that field or file
  untouched as in the source, emits a warning naming the skill, locale, and
  field, and continues instead of refusing or falling back to a lossy rebuild;
  `csk skill check --locale <locale>` reports the same condition as a warning
  issue for skill authors.
- Refuse symlinked or non-directory csk-owned managed directories (`.agents`,
  `.agents/bin`, `.agents/skills`, `global`, `global/bin`, `global/skills`,
  `hybrid`, `hybrid/skills`, and `runtime`) during shim cleanup, shim writes,
  and project/global installs so foreign files in a linked target directory are
  never deleted or overwritten. User-owned agent directories (such as
  `~/.claude` or `.claude`) continue to be followed via their `.csk-managed.json`
  ledger; symlinked user-bin forwarding targets (`~/.local/bin`, `~/bin`, or
  `CSK_GLOBAL_USER_BIN`) are skipped with a warning advising operators to point
  `CSK_GLOBAL_USER_BIN` at a real writable directory, add
  `~/.cocoaskills/global/bin` to `PATH`, or run `csk shell-init`.

## [0.23.1] - 2026-11-23

### Fixed

- Refresh installed skill markers on project and global `csk install` and
  `csk upgrade` (across context, hybrid and marker-only nodes) whenever closure
  metadata such as `requirers`, `dependencies`, `requirements`, `runtime_roots`,
  `source` or `git` changes at the same commit. Installer currentness and
  `csk status --check` now share one closure-comparison definition so unchanged
  closures keep their marker byte-identical while changed closure metadata
  rewrites the marker without rebuilding cached build artifacts. Selective global
  runs (`--only`) preserve unselected live `requirers`, and shared hybrid-store
  markers omit per-project `requirers` (migrating existing hybrid markers once
  without rebuilding).
- Name the credential-free canonical repository identity in rendered private Git
  failures on both skill source fetches and external build-source fetches,
  preserving failure classes and fixed next steps without exposing URL userinfo,
  tokens or raw child stderr.
- Mention `csk config build-ssh doctor` and `csk config build-https` in the
  fixed `next:` advice for `ssh-auth-rejected`, `auth-unavailable` and
  `unclassified` transport failures.

## [0.23.0] - 2026-11-13

### Upgrade notes

- Mixed URL spellings of one repository now refuse. csk requires one
  canonical spelling per repository across every registered project and
  worktree, the global and hybrid declarations and dependency specs (see
  "Canonical source URLs" in `docs/reference.md`). If an old worktree still
  declares `https://host/team/skill` while your branch declares
  `https://host/team/skill.git`, `csk update` and `csk upgrade` refuse that
  repository and name both places until every place uses one spelling or the
  stale worktree leaves the registry. Run `csk check --canonical-urls --all`
  before upgrading to find them.
- A refused `csk install` keeps the clones it made before the refusal. A
  later `csk install` installs from those clones without the spelling check;
  `csk check --canonical-urls`, `csk update` and `csk upgrade` keep reporting
  the conflict until every place uses one spelling.
- csk fetches only the declared URL. A Skillfile or dependency declaration
  whose URL redirects now fails even when you corrected the clone's `origin`
  by hand: the stored `origin` is not a fallback. Correct the declaration on
  every branch; dependency declarations need a new tag of the declaring skill.
- HTTP(S) credentials injected through a Git URL rewrite, such as
  `url."https://user:token@host/".insteadOf "https://host/"`, are refused,
  like userinfo in a declared URL. Use a credential helper instead.

### Added

- `csk check --canonical-urls [--all] [target]` reports repositories declared
  with more than one URL spelling, offline, and exits 1 on any disagreement;
  it is meant for CI. With `--all` and no registered project it checks the
  global Skillfile. `--network` adds one discovery request per declared
  HTTP(S) URL and reports URLs that answer with a redirect, with the canonical
  form when the server identifies it. That request uses no credential helper,
  prompt, extra header or cookie; Git always lets libcurl read `~/.netrc`, so a
  netrc entry may still answer an authentication challenge from the same host,
  which makes it two HTTP requests.

### Fixed

- Reconcile existing skill clone remotes with the declared endpoint when both
  identify the same repository, including explicit `.git` URL corrections.
  Upgrade, global upgrade, global update and `csk update` fetch the declared
  URL and store it as `origin` only after the fetch succeeds; a different
  repository identity is refused without fetching or rewriting the remote.
  Redirect refusal and TLS trust pinning remain enforced.
- Recheck source authorization and repository identity on cached installs,
  audits and every shared-cache declaration, including deduplicated upgrades,
  and refuse a declaration that a remote-less cached clone cannot verify (any
  source other than that clone's own local path). Reject HTTP(S) URL userinfo
  before Git execution, in declarations and in stored remotes.
- Resolve relative local `git` paths against the directory of the declaring
  Skillfile (project, global or hybrid root) in install, upgrade, status and
  update, instead of the invocation directory. An install started from another
  directory now clones the project-relative path. Relative `git` paths in
  `Skillfile.dev.json` resolve against the project root, like its `path`
  entries.

### Changed

- `csk update` applies registered project, global, applicable hybrid and
  cached dependency declarations to existing clones, including nested source
  paths and dependencies that resolve to a nested project source. It remains
  fetch-only: a declared source without a clone is reported as skipped and is
  not cloned. Symlinked clones are followed as install and upgrade follow them.
- `csk update` refusals are per clone and name it (`update refused <source>:
  ...`): a different repository identity, a source outside `allowed_sources`,
  a repository declared with more than one URL spelling, a stored `origin` with HTTP(S)
  userinfo, a declared clone whose `origin` has several URLs, or a skill spec
  that cannot be read at the cached declared ref. Other clones are still
  fetched and the command exits 1. A clone whose stored `origin` contains
  userinfo stops updating, and install and upgrade refuse it too, until the
  userinfo is removed from the remote. A malformed registered Skillfile, hybrid
  or global manifest refuses the whole update before any fetch.
- `csk upgrade`, `csk install` (when it clones), `csk global update` and
  `csk global upgrade` apply the same canonical-URL rule as `csk update`, over
  the same registry scan, so the commands give one verdict on one state.
  `csk upgrade --all` and `csk install --all` judge each project as
  `csk upgrade <project>` or `csk install <project>` would at the start of the
  command, whatever the project order and whether earlier projects failed.
  When one project's upgrade fetches a corrected dependency declaration, the
  other projects see it from the next command. Within one project the verdict
  does not depend on the declaration order in its Skillfile: when a dependency
  spec read later declares a repository that the command already cloned or
  fetched with another spelling, the command refuses at that declaration.
  `csk global update` counts the
  dependency declarations of the global Skillfile's cached skill specs, like
  `csk update`.
- A declared URL that answers with a redirect fails with csk's own error:
  the URL is not canonical, and, when the redirect target is the same
  repository, the canonical spelling to declare. csk reads the target from one
  repeat of the refused request and never fetches it. The repeat uses no
  credential helper, prompt, extra header or cookie (a `~/.netrc` entry may
  answer an authentication challenge from the same host, as for the fetch,
  which makes the repeat two HTTP requests), and its response headers stay in
  memory: csk writes no trace file. csk makes the same single repeat when Git
  reports an HTTP failure that csk does not classify (`unable to access` with
  a libcurl error): newer libcurl releases refuse some redirect responses
  after the status line, for example for a header with a bare CR, and Git then
  reports that error instead of the redirect. Then csk reads, from Git's
  trace, the status of the declared server's final answer to Git's discovery
  request (`GET .../info/refs`) and counts a 3xx as a redirect, here and in
  `csk check --canonical-urls --network`; the canonical spelling comes from
  that answer's `Location`. Interim 1xx responses, a proxy's answer to
  `CONNECT` and headers that only look like a status line do not count. Two
  limits remain. For a plain `http://` URL through a proxy, csk, like Git,
  cannot tell the proxy's own answer from the server's. A server that
  deliberately sends malformed HTTP/2 header fields can make csk report a
  redirect it never sent, because libcurl copies those bytes into the trace;
  only a hostile server can do this, and it could get the same verdict with
  a genuine 301. Either way csk still fetches only the declared URL, the
  repeat still uses no credential helper, cookie or extra header, and
  nothing is written to disk. The repeat is limited to 60 seconds,
  so a failure that timed out can take up to 60 seconds longer, and when the
  repeat succeeds Git also lists the refs (one more request with protocol
  v2). On `http://` URLs csk does not classify DNS failures, refused or
  timed-out connections, or the statuses 401, 403, 502, 503 and 504 (those
  patterns expect `https://`), so they also start the repeat. When any fetch
  of a declared URL fails, `csk update` also names the places that declare
  that URL.
- `csk install` with a tag or branch missing from the local clone suggests
  `csk upgrade`, which fetches it.

## [0.22.1] - 2026-11-10

### Fixed

- Audit every selected and transitive skill in schema-2/3 source closures through
  confined snapshots, without publishing project, runtime or lock changes.
  Empty or incomplete selections refuse instead of returning an empty success.
- Guide schema-2/3 project removal through `csk upgrade`, preserving frozen
  install's stale-lock refusal.

### Added

- Offline Ubuntu CI coverage for the non-build lifecycle, with native Ubuntu
  x86-64 and AArch64 evidence and a bounded Linux support statement. External
  Go builds remain refused on Linux.

## [0.22.0] - 2026-11-09

### Added

- Inspect selected SSH keys locally before repository traffic; proven unusable
  keys report an authentication availability failure and preserve declared fallback.
- Add read-only `csk config build-ssh doctor` with platform guidance and explicit
  real-token verification limits; fix file-only menu choices to use private paths.

- Document SSH credential setup before private builds, including platform limits
  and operator-managed agent lifetimes.
- Document operator-managed Python environments outside installed runtimes,
  including full recreation when the interpreter or locked dependencies change.

### Changed

- Scan every regular snapshot file regardless of suffix or runtime root, report
  bounded scan omissions, and invalidate cached audit verdicts when detectors change.
- Acquire and validate selected external build sources before audit, artifact
  lookup or compilation; reuse successful acquisitions within a pass and guard
  later passes until earlier build teardown is confirmed.

### Fixed

- Ignore ambient agent sockets during Windows credential discovery; document the
  standard service pipe in every CLI reference.

- Refuse expansion-capable Windows SSH paths before launch with a clear diagnostic
  so native SSH cannot substitute a sibling file, including paths reached through
  symlinks or junctions.

- Preserve Windows SSH timeout hints after bounded tree cleanup and keep the Git
  runner accessible to cross-platform regression tests.

- Preserve spaces in native Windows SSH identity/private paths and enforce bounded
  Git descendant cleanup for SSH and HTTPS using a Windows Job Object.
- Offer the standard Windows service agent in credential discovery and remove
  the retired feature-branch trigger from native SSH CI.

- Native Windows SSH build fetches synthesize an empty private `PROGRAMDATA`, required by Win32-OpenSSH initialization, ignoring its ambient value. The operation still excludes ambient PATH and pins SSH configuration and host trust files. A dedicated Windows CI job exercises real Git, native SSH and the service agent with generated loopback credentials, rejecting skipped native cases.

- Windows SSH build repositories can explicitly select the OpenSSH service agent with `agent=auto` without `SSH_AUTH_SOCK`. Only the standard local agent pipe is admitted; missing services and other pipe paths refuse. Non-interactive SSH options remain unchanged.

- Preserve private build repository failure classes and SSH hints through
  install, with actionable credential and connection diagnostics.
- Classify current curl connection and GnuTLS certificate verification failures
  while retaining compatibility with older curl diagnostics.
- Keep healthy sibling skills' status unchanged when another member fails;
  report unavailable build currentness as a closure-resolution failure.
- Allow bounded cold package ownership queries for Linux MCP launchers and
  report incomplete verification on timeout without changing launcher trust policy.
- Explain missing, excluded or non-executable system dependencies and invalid
  declarations with repair advice appropriate to each failure.
- Clean up POSIX build-worker process groups on manager loss; descendants
  that create a separate session remain outside this cleanup.

- Keep each repository transport attempt within the original timeout budget.

### Security

- Detect committed credential values as static audit findings, mask secret
  evidence and backend diagnostics, and preserve complete integrity digests.
- Bound audit input and backend output before processing; strict policy and
  revocations reject unread inputs while batch audits retain other reports.
- Bound JSON file reads and parser nesting, reject non-regular inputs, and keep
  supported legacy encodings and existing file-error diagnostics.
- Escape control characters in CLI output and prompts while preserving JSON
  values and copyable, byte-preserving shell remediation commands.

## [0.21.1] - 2026-10-30

### Исправлено

- Linux MCP launchers whose resolved paths contain invalid UTF-8 bytes now refuse with `mcp_launcher_path_invalid` before install or dry-run planning. Repairing permissions no longer leads to a silent exit 0 without installation; valid Unicode paths and existing consent keep their previous behavior.

- Linux launcher ownership refusals now distinguish skipped non-root checks and fixed per-backend package-query outcomes from the same attempt. Trust, exact-path matching, fallback and consent policy are unchanged; diagnostics do not include tool output or paths.
- Schema-2/3 status now reports `build-input-drift` when the selected Go toolchain or target changes, without requiring an artifact for the new input. Same-input cache failures retain their protection diagnostics; status does not build or repair.
- MCP host admission now requires current-platform native headers: bounded Mach-O/ELF fixed-header checks and native opaque-interpreter prefixes retain the 1024/2-byte read limits. Foreign, short and observably malformed headers refuse; full kernel/architecture validity remains outside the contract.
- Windows MCP admission checks both modeled libuv and Rust PATH choices, including quoted entries/SystemRoot and dotted-name suffix fallback. Either choice can refuse before consent; batch ordering, missing-command policy and evaluator/base-system identity checks remain unchanged. Implicit search directories remain outside the model.

- Точечная remediation для foreign runtime-каталога теперь восстанавливает owner access только у каталогов внутри этого subtree перед удалением, включая читаемые каталоги без write permission и вложенные ограничения. Файлы, внешние hardlinks и symlink targets не меняют права; автоматического удаления нет.
- Исправлены границы runtime cleanup: внешние hardlinks сохраняют права, нечитаемые чужие каталоги получают безопасную точечную remediation; protocol corruption fixture снова достигает integrity gate.
- Запись скилла в установленное runtime-дерево больше не приводит к непонятному отказу install или upgrade: `runtime_tree_modified` называет скилл, member, посторонний путь и точную shell-quoted команду удаления только этого entry. Автоматического удаления нет. На POSIX runtime публикуется без write bits у файлов и каталогов с сохранением execute; install, upgrade, удаление и GC используют журналируемые permission steps и recovery. Существующие деревья защищаются при следующей успешной установке. На Windows права не меняются, действует диагностический отказ.

### Изменено

- Совместимость Skillfile в 0.21.x: `ignore_mode` и `cursor` в `server.environments` принимаются только на входе. Для каждой формы выводится одно предупреждение в stderr за команду, без загрязнения JSON stdout; обычные writers отказывают с `skillfile_deprecated_form`. `csk ignore-mode set` и `csk mcp migrate` удаляют только свою форму, сохраняя остальные bytes, и работают в любом порядке. Skillfile переносим после обеих миграций; в 0.22 чтение deprecated forms прекращается. Само предупреждение не ломает `status --check`.
- Ignore policy теперь определяется расположением managed block: `.gitignore` означает `gitignore`, иначе используется `$GIT_COMMON_DIR/info/exclude`. До миграции legacy поле сохраняет приоритет для install, status, init и gates. `csk ignore-mode show` указывает источник режима; `set exclude|gitignore` удаляет legacy override и перемещает правила одной транзакцией под project/shared-exclude locks. Пользовательские bytes и выбранный режим сохраняются после reload; отказ или recovery после crash восстанавливает policy files и Skillfile.
- `server.environments` использует общий vocabulary: `claude_code`, `codex_cli`, `opencode`, `pi`, `muse`. Явные цели без writer дают `skipped: unsupported` с недоступным путём, включая отдельный отказ. Отсутствующий selector выбирает все writable targets независимо от skill `agents`: Claude Code, Codex CLI и csk-local Cursor. Для ограничения укажите `"environments": ["claude_code"]`; Cursor не является canonical adapter.
- `csk mcp migrate` атомарно удаляет legacy Cursor selector и сохраняет отдельно одобренный local target; Cursor-only требует явного `--targets` и не превращается в отсутствующий или пустой selector. Новый destination требует собственного consent; добавление local target требует terminal consent, удаление собственного grant разрешено без TTY. Manager configuration и grants хранятся вне любого репозитория, с привязкой к canonical project identity. Повтор миграции с незавершённым journal отказывает до публикации; после recovery preimages проверяются заново. Все writers отклоняют неизвестные, пустые и повторяющиеся selectors до записи с `mcp_declaration_invalid`.

### Добавлено

- `csk mcp local-target add|remove|list cursor [--server NAME] [--project PATH]`: operator-local выбор Cursor без изменения shared selector, с отдельным consent для каждого project/server target и отзывом только собственного grant. Неверный local id даёт `mcp_local_target_invalid`. Install и status показывают `local: cursor`; native writes проходят обычные ownership, no-start и rollback gates.


## [0.21.0] - 2026-10-26

### Добавлено

- HTTP MCP headers поддерживают `prefix: "api-token"` и `"token"` для Claude Code и Cursor без чтения или записи значений секретов. Codex отклоняет эти префиксы с `mcp_header_prefix_unsupported`; `none` и `bearer` сохранены.
- Несекретные literal headers задаются объектом `{ "value": "issues,merge_requests" }` и не требуют consent. Запрещены секретные имена и значения, `$`, управляющие символы, смешение с `env`/`prefix` и значения длиннее 1024 UTF-8 bytes.
- `server.launcher` объявляет app-bundled MCP helper по идентичности издателя вместо абсолютного пути. macOS ищет bundle в каталогах Applications и Setapp, проверяет весь bundle и helper системным codesign: strict seal, notarization, Apple anchor, Team ID и identifiers. Любой отказ проверки блокирует установку.
- Windows launcher разрешает только локальные известные roots и contained realpath, проверяет Authenticode через WinVerifyTrust и точный Subject CN. Валидная подпись в Program Files даёт `verified`, в LocalAppData — `signed-user-writable`; invalid/tampered или чужая подпись всегда отклоняется. Linux проверяет executable, realpath, owner и права файла и родителей; root-owned helper с подтверждённой package ownership получает `verified`. Unsigned Windows и прочие Linux helpers требуют `trust: allow-unverified` и local consent. Документация явно ограничивает point-in-time проверку, offline revocation и package ownership без checksum.
- MCP consent связывает resolved path, trust level и publisher. Повторное согласие не нужно для изменения только содержимого при той же идентичности, в том числе unverified helper; path/publisher change и trust downgrade требуют согласия. `status` повторно проверяет helper: `updated (informational)` сохраняет успешный `--check`, а `untrusted` при отказе macOS/Windows signature даёт 1. Native configs получают абсолютный путь без shim; приложение и helper не запускаются. Windows/Linux replay повторно проверяет сохранённую observation и останавливается до публикации при несовпадении.

### Изменено

- `auth.kind: "oauth"` для HTTP совместим с env и literal headers: consent нужен только при env reference. `csk check` проверяет те же правила без записи. Обновлены recipes Allure TestOps и GitLab.
- Для общих Git excludes используются OS lock и отдельные блоки для каждого проекта/worktree. При одновременной записи сохраняются оба набора правил; восстановление после сбоя или rollback сохраняет записи других проектов.
- Проектный ignore по умолчанию хранится в `$GIT_COMMON_DIR/info/exclude`, общем для linked worktrees: `.gitignore` не создаётся и не меняется. Управляемый блок сохраняет пользовательские байты; небезопасный exclude отказывает с `git_exclude_invalid`. Staged Git-проверка не допускает неэффективных правил и tracked собственных путей.
- Верхнеуровневое поле `ignore_mode` в Skillfile schema 2/3 принимает `exclude` или `gitignore`; неверная декларация даёт `ignore_mode_invalid`. Существующий блок `.gitignore` без поля сохраняет legacy-режим, status советует явную настройку. Init использует локальный exclude и требует Git; `--fix-gitignore` в exclude-режиме сообщает no-op. Global/hybrid без изменений.

### Исправлено

- Legacy Git clone redirects now explain redirect refusal and point to the
  provider's canonical clone URL. Documentation clarifies that `.git` is
  provider-specific; direct suffixless smart-HTTP endpoints remain valid.

- Linux MCP launchers отклоняют group/world write у каждого элемента до объявленного root, указывая точный путь, octal mode и shell-quoted команду chmod. При Ubuntu/Debian umask `002` может потребоваться однократное исправление permissions; исключений по group/account database нет.
- Windows MCP launcher получает Program Files и LocalAppData через OS known-folder API. Несовпадение environment с OS folder блокирует установку; ошибка API не допускает fallback. Trust определяется фактическим расположением helper, поэтому placeholder не может выдать per-user каталог за per-machine.
- Старые command/HTTP MCP journals из 0.20.1 восстанавливаются по сохранённым ledger targets без выдуманной launcher observation и без чтения текущего Skillfile для классификации. Launcher без observation и неклассифицируемый journal сохраняют fail-closed отказ; `csk recover --rollback TRANSACTION_ID` явно откатывает незавершённую публикацию перед новой установкой, сохраняя lock и publication-boundary checks.
- Проверки launcher recovery охватывают и ledger-only либо consent/ledger journals без изменения native configuration. Явный rollback восстанавливает записанные files/symlinks, но может оставить пустые каталоги и более строгие directory modes; этот предел теперь указан в документации и выводе команды. Directory permissions не расширяются.
- Отказ проверки MCP launcher после consent не оставляет новый source snapshot: source-v1 trees и records публикуются в одной transaction с native configs, consent, ledger и ignore entries. Отказ до commit откатывает эти изменения и созданные каталоги, сохраняя существующие snapshots.
- Crash recovery повторно проверяет сохранённую launcher observation до публикации любых targets. Invalid signature, изменившийся path/publisher или trust downgrade останавливают replay с сохранением journal для доверенного retry; валидный content-only update сохраняет approval. Ошибка cleanup после durable commit и незавершённый rollback получают отдельные коды, точное состояние targets и recovery hint вместо обычного отказа.

## [0.20.1] - 2026-10-23

### Изменено

- Windows MCP admission использует native PATH candidates (.com/.exe) и PE `MZ`, без POSIX X_OK/shebang; batch launchers сохраняют ранний `mcp_windows_batch_unsupported`. Различия libuv/Rust search описаны явно. POSIX host-проверка base inode запрещает и имена вне датированного inventory; tests не предполагают полный inventory для всех OS versions.
- Системные программы ОС не могут быть MCP-сервером, кроме двух точных Apple recipes: `xcrun` с args `["mcpbridge"]` и `safaridriver` с args `["--mcp"]`. Обе требуют совпадения kernel-resolved inode выбранного executable с base file того же имени; evaluator alias, отдельная копия или отсутствующий кандидат запрещены. Датированный base-system inventory запрещает нормализованные command names независимо от PATH, включая `jq`. Exec-capable имена дополнены для args и interpreters. Shebang с `#` внутри interpreter word, строкой длиннее 256 bytes с учётом newline, невалидным/неисполняемым interpreter или вложенным script даёт fail-closed отказ. Читаются первые 1024 bytes выбранного executable и только первые 2 bytes непрозрачного interpreter, без обхода вложенных chains. Непрочитанный header выбранного executable запрещён; пустой файл и текст без `#!` запрещены. Допустимы shebang или native magic Mach-O/ELF/PE; universal Mach-O требует arch count 1–16, обычный Java-class header запрещён. Magic не доказывает полную loader validity. Windows проверяет final kernel path относительно SystemRoot без обхода его каталогов; отсутствующий или неразрешимый SystemRoot запрещает stdio, включая exact-pin runners. Проверка read-only и point-in-time; same-user PATH writers и downstream PATH fallback `xcrun` вне границы.
- MCP evaluator aliases (`view`, `vimdiff`, `rview`, `editor` и системные scripts) входят в общий command/args inventory. `check` и install дополнительно проверяют kernel-resolved inode identity и shebang в host PATH без запуска программ; читаются только первые 1024 bytes выбранного executable и первые 2 bytes непрозрачного interpreter. Проверка зависит от host, exact-pin runners сохранены, неизвестные binaries остаются непрозрачными. Датированный scan и package sources сохранены в test fixtures.
- MCP pin/no-eval rules применяются к распознанным runners/evaluators: evaluator-capable команды запрещены целиком, а `args` проверяются по словам, включая `a=npx pkg`, `system("npx pkg")`, `--exec=npx`. Ложные срабатывания вроде слова `node` намеренно закрыты отказом; `--node-id`, `my-server --port 1` и точные `npx`/`uvx` сохранены. Любая другая bare program запускается как есть: csk не проверяет, что она запускает; consent показывает точные command/args и этот предел. Это не sandbox; неизвестные non-default evaluators и скрытая семантика программ остаются вне гарантии.
- Staged MCP ignore сохраняет live-разрешение относительного `core.excludesFile`; уже действующее исключение не вызывает отказ или лишнее изменение `.gitignore`.

- MCP stdio запрещает runner/evaluator в любом токене `args`, включая неизвестные wrappers и path/case/suffix aliases (`.exe`, `.cmd`, `.bat`, `.ps1`, `.com`); намеренные данные вроде `--tool node` тоже отклоняются. Прямые закреплённые `npx`/`uvx` сохранены.
- Автоматический MCP ignore проверяется эффективным matcher Git на staged hierarchy: поздняя root negation исправляется, конфликт вложенных правил даёт `gitignore_required` до публикации. Готовность существующих output parents проверяется до consent; поздние проверки и rollback сохранены.

- `go-v1` требует Go 1.26.10 или новее в семействе 1.26 либо Go 1.27.3 или новее в семействе 1.27 для исправленной проверки TLS-сертификатов, встроенной в собранные CLI. Более ранние и prerelease-версии этих семейств отклоняются с `insecure_go_release` до сборки и чтения кэша; Go 1.25 больше не квалифицирован. Сообщение предлагает Go 1.27.3 или новее первым в `PATH`. Политика предупреждения или отказа для будущих семейств сохранена; CI закрепляет Go 1.26.10 и 1.27.3.

### Исправлено

- На Windows отказ Git HTTPS с записью OpenSSL о результате проверки сертификата распознаётся как TLS-отказ. Текст от сервера и искажённые записи по-прежнему не классифицируются.
- Перед каждым запуском git из выбранного CA bundle удаляются CA из встроенного списка отказа и закрепляется приватная копия оставшихся исходных PEM-блоков; `git_trust_anchor_distrusted` один раз за процесс предупреждает об удалённых CA и исходном пути. Пустой после фильтрации bundle и мусор вне PEM вызывают `git_trust_anchor_invalid`; Windows без явного файла использует Schannel. URL rewrites, подмена исходного файла и лишние байты DER не обходят проверку. Невалидный `git.https_ca_bundle` или `CSK_GIT_CA_BUNDLE` останавливает также SSH и локальные команды. Сохраняются native Git include-файлы и boolean-синтаксис.
- `csk check` проверяет schema 3 и MCP declarations с кодами install, без записи и сети. Установка автоматически добавляет ignore entries для собственных MCP configs, сообщает изменения и не дублирует заголовок `.gitignore`; политика остальных generated paths сохранена.
- MCP consent запрашивается после неинтерактивных preflight-проверок и публикуется атомарно вместе с конфигурациями: ошибка установки не оставляет новое согласие. Строки отказа называют действительную причину проекта, а сервер без потребности в consent не получает чужой отказ как собственный.
- Wrappers вроде `nice`, `arch`, `caffeinate`, `timeout` и evaluators `osascript`/`open` больше не обходят exact-pin/no-eval policy. Прямые `npx` и `uvx` с точными версиями сохранены. Исправлены повтор кода MCP-ошибки и номер schema в сообщении status об отсутствующем lock.

- Сборки Go-CLI на macOS больше не завершаются ошибкой `build_execution_worker_identity_invalid` при использовании статически слинкованного Python из uv или mise.
- Скрипт быстрой установки выбирает uv 0.13.4+ с системным хранилищем сертификатов, затем pipx с shared pip 26.2.2+, затем pip 26.2.2+. Старые и непроверенные клиенты отклоняются с командами обновления; установка на macOS рекомендует Homebrew и актуальный curl.

## [0.20.0] - 2026-10-21

### Добавлено

- Project Skillfile schema 3 объявляет MCP-серверы через URL shorthand или объект `server`/`install`. `install` содержит локальные параметры записи и аутентификации устанавливающего менеджера. `csk install` пишет `.mcp.json` для Claude Code, `.codex/config.toml` для Codex CLI и `.cursor/mcp.json` для Cursor, печатает строку для каждой пары server/agent и запрашивает consent для stdio или env references. Установка не запускает серверы и не выполняет аутентификацию.
- `csk status` показывает состояния project MCP в тексте и `--json`; `--check` возвращает 1 для неактуальных записей или `mcp_ownership_unknown`, не меняя конфигурации и не проверяя auth/connectivity.
- MCP project configs предназначены для native agent sessions. Managed sessions других environment managers пока не видят эти конфигурации.

- `server.environments` использует известные environment ids: без поля — resolved agents проекта, явно указанные writable ids — даже вне этого набора. Известные unsupported ids получают строку `skipped: unsupported` без пути, включая отказы и dry-run; status показывает `unsupported` без влияния на `--check`. Пустые списки, дубликаты и неизвестные ids отклоняются. Consent связывает только writable agents; новый writable агент требует согласия. Локальные параметры записи и аутентификации находятся в нейтральном `install`; старое поле `csk` отклоняется без alias.

### Исправлено

- Missing system commands are checked once across the full selected closure (roots and transitive requirements) during schema-1 and schema-2 install resolution, and once over locked members on schema-2 frozen reinstalls. One diagnostic reports every missing tool before install publication: store records, builds, adapters, markers, runtime and install locks. Schema-1 acquisition may populate its immutable, content-addressed snapshot cache while reading manifests; schema-2 refusal publishes no new source-store snapshot or record. Global source-isolation fallback combines missing tools from every readable closure in one check and one diagnostic. Exit codes and all-or-nothing behavior are unchanged.
- `csk status` без блокировки читает замыкание офлайн и никогда не обращается к сети: path-источники читаются напрямую, Git-источники только из проверенного локального store, транзитивные требования раскрываются везде, где store их отдаёт. Все найденные недостающие инструменты выводятся одной диагностикой, а члены, которые офлайн прочитать нельзя, перечисляются в списке «not checked» с подсказкой `csk install --dry-run`. Git-источник больше не скрывает недостающие инструменты соседних path-членов.
- `csk upgrade`, `csk update` и глобальные обновления получают переназначенные upstream-теги без ошибки Git `would clobber existing tag`. Обычное обновление предупреждает о каждом изменении относительно установленного commit; `--strict-tags` отказывает с диагностикой `moved_tag` и списком старых и новых commit.
- Clarify the closed usage-error boundary: command execution may show positional
  data and non-credential option values, including audit `--publish PATH`.
  The CLI `--token-env` NAME grammar accepts only ASCII identifiers up to 128
  characters; existing broader configuration identifiers remain loadable.
- Ошибки использования (usage) больше не показывают значения из argv. Каждый парсер и подпарсер печатает сообщение, собранное по allowlist шаблонов argparse (CPython 3.11–3.14) только из частей, заданных парсером: строк опций, dest, metavar и объявленных choices. Любая часть, пришедшая из argv (неизвестные аргументы, значение вне choices, неприводимое типизированное значение, неоднозначный префикс опции), заменяется текстом `<value not shown>`; сообщение, не подошедшее ни под один шаблон, заменяется фиксированным `invalid usage (details not shown); run 'csk <command> --help'`. Код возврата остаётся 2. Предиката по написанию `--token*` больше нет: опечатки, лукалайки, сокращения и склеенные формы не особенные, они закрыты тем же механизмом.
- Значения опций с учётными данными (`--token-file` PATH, `--token-env` NAME, `--token-source`) не выводятся ни в одной ошибке или диагностике. Ошибка установки с незаданной переменной окружения теперь называет только область: `the environment variable configured for build_https scope '<scope>' is not set`. `csk config build-https list` по-прежнему показывает настроенное NAME. Значение `--token-env` должно быть именем переменной окружения (`[A-Za-z_][A-Za-z0-9_]{0,127}`, полное совпадение).
- Граница, принятая сознательно: позиционные аргументы являются данными команды. Значение, переданное позиционно, в том числе после `--`, может появиться в собственных ошибках этой команды (например, `Unknown project alias: …`); ошибки usage значений argv не показывают.

## [0.19.0] - 2026-10-13

### Исправлено

- Префикс PATH в launcher содержит только каталоги менеджера: каталог bin скилла и каталог интерпретатора. Каталоги системных зависимостей определяются единым resolver менеджера и добавляются суффиксом после унаследованного PATH, поэтому PATH вызывающей стороны всегда побеждает. Каталоги shim csk и цепочки ссылок через них отклоняются; если допустимый инструмент не найден, установка отказывает до публикации launcher. Правило действует для обычных и schema-2 установок.
- `csk install --dry-run` в Windows больше не сообщает `corrupt` для допустимого локального build-репозитория при отсутствующем кэше внешних сборок. Отсутствующий путь считается промахом кэша, и dry-run сообщает `would-preflight-and-build`, как реальная установка.
- Файлы токенов проверяются по identity до и после открытия, включая отказ для symlink и Windows reparse point. Токены допускают только ASCII `A-Za-z0-9-._~+/=` без пробелов; ошибки HTTP и сокращённые token options не раскрывают значения.
- `csk audit --publish` читает токен из `CSK_REGISTRY_TOKEN` или `--token-file PATH`. Файл должен быть обычным, размером не более 64 KiB и на POSIX не иметь прав чтения для группы и остальных пользователей. Явно указанный файл имеет приоритет; непригодный файл приводит к отказу без перехода к переменной окружения.
- Флаг `--token` отклоняется с подсказкой без вывода его значения. Для выбора источника HTTPS-учётных данных в `csk config build-https add` используется `--token-source` вместо `--token`. Скрипты с `--token git-credentials` или `--token keyring` нужно перевести на `--token-source git-credentials` или `--token-source keyring`.
- Дочерние процессы аудита `codex` и `command` получают только разрешённые переменные окружения. Произвольные переменные, токены, ключи, `SSH_AUTH_SOCK` и `GIT_*` не передаются, включая записи `command.env`.
- Менеджер запускает `git` и `ssh-add` по абсолютным путям. Единый поиск исключает `.agents/bin` и каталоги shim csk, включая цели символических ссылок, относительные пути и файлы, которые не являются обычными исполняемыми файлами.
- При планировании установки скиллам запрещено публиковать команды с именами менеджера (`csk`, `cocoaskills`, `csk-*`) и фиксированным набором имён системных инструментов. Проверка не учитывает регистр и суффиксы Windows `.exe`, `.cmd`, `.bat`, `.ps1`; отказ `command_name_reserved` предлагает переименовать команду. Проверка конфликтов команд между скиллами сохранена.
- Проектные `env.sh` и `env.ps1` добавляют `.agents/bin` в конец `PATH`, чтобы команды скиллов не подменяли уже доступные бинарники. Для обновления ранее созданных файлов окружения выполните `csk install`.
- Поиск инструментов исключает shim-каталоги и при другом регистре пути в файловых системах без учёта регистра. Для перенесённого глобального каталога проверяется также идентичность каталогов.

## [0.18.3] - 2026-09-29

### Исправлено

- Shim Go из goenv, asdf и mise в `PATH` больше не блокирует сборку CLI. csk один раз запрашивает у shim `go env GOROOT`, проверяет, что ответ является установкой Go (`VERSION`, `src/runtime`, `pkg/tool`), и собирает бинарником `<GOROOT>/bin/go`. Если shim не вернул пригодный GOROOT, установка отклоняется с `toolchain_shim_unresolved`.
- Каждый исполняемый файл тулчейна перед запуском проходит одну проверку допуска: и путь, и его полностью разрешённая цель не должны лежать в каталоге проекта или репозитория.

## [0.18.2] - 2026-09-29

### Исправлено

- Skillfile schema 2 в Windows на Python 3.11 больше не отклоняет каждый выбранный скилл как подменённый. Идентичность файла берётся из no-follow NT-дескриптора при инспекции и при чтении, поэтому реальная подмена файла по-прежнему отклоняется.
- Исправлен conformance harness для будущих семейств Go: вектор отказа запускается в строгом режиме, а тест и запись отклонения фиксируют режим `warn` по умолчанию согласно curator-spec issue #101.

## [0.18.1] - 2026-09-28

### Изменено

- `go-v1` принимает квалифицированные Go 1.26 и 1.27. Более новые семейства проходят под полным lockdown с предупреждением `untested_go_family`; строгий отказ включается через `builds.go_future_families = "refuse"` или `CSK_GO_FUTURE_FAMILIES=refuse`.

### Исправлено

- Установка по аннотированному Git-тегу теперь фиксирует peeled commit; для лока с OID объекта тега предлагается выполнить `csk upgrade`.
- Исправлена установка из Claude Code worktree: предок `.claude` не считается install target проекта, collection selectors переобходятся с границей владельца, а алиасы собственных managed targets, включая `.git`, отклоняются.
- `csk install` и `csk global install` показывают причины отказа и безопасную цепочку ошибок; секреты брокеров и URL-учётные данные скрываются.

## [0.18.0] - 2026-09-27

### Изменено

- Skillfile schema 2 работает в Windows. `csk install`, `csk upgrade` и восстановление по `Skillfile.lock.json` больше не отклоняют schema 2 с `source_selection_invalid`: выборка источников открывает каждый элемент через `NtCreateFile` относительно удерживаемого каталога. Symlink и junction проверяются как ссылки; остальные reparse-теги, включая заглушки облачных файлов, отклоняются с именем тега.
- Набор соответствия для Skillfile schema 2 закреплён на принятом корпусе `conformance/skillfile-sources-v1` из curator-spec `v1.0.0-rc.13` вместо черновых векторов.
- Линия CI `fast_draft_sources` прогоняет корпус соответствия и на windows-latest.

## [0.17.0] - 2026-09-25

### Изменено

- Schema 2 стала основным форматом проектного Skillfile. Команды `csk check`, `csk install`, `csk upgrade` и `csk status` принимают её по умолчанию.
- Schema 1 сохраняет прежнее поведение и остаётся поддерживаемым legacy-форматом.
- Старые настройки `experimental.skillfile_sources` и `CSK_EXPERIMENTAL_SKILLFILE_SOURCES` принимаются как no-op. Метка удалена из вывода.
- Глобальная область остаётся на schema 1. Conformance pin сохраняет draft vectors до выхода следующей редакции спецификации.
- `csk install` восстанавливает отсутствующий снимок по неизменённому `Skillfile.lock.json`: для `path` читает текущие байты, для `git` и `repository` получает точный commit из лока. При расхождении команда сообщает `source_snapshot_changed`, при недоступном источнике сообщает `source_snapshot_unavailable`; лок не меняется.

### Исправлено

- `csk install` для schema 2 использует `Skillfile.locale` наравне с `csk status`; скилл без файлов локализации больше не получает ложный `marker-mismatch` после чистой установки.
- `csk bootstrap` без интерактивного stdin и без `--non-interactive` возвращает структурированную ошибку; закрытый stdin не даёт traceback, а `--if-missing` с существующим config сохраняет прежний config.

## [0.16.0] - 2026-09-24

### Добавлено

- Черновая поддержка источников Skillfile schema 2 (`draft skillfile-sources-v1 (opt-in)`): команды `csk install`, `csk upgrade` и `csk status` работают с локом `Skillfile.lock.json`, новая команда `csk check` проверяет schema-2 Skillfile без установки, сбои выбора источников, лока и транспорта выводятся как тринадцать стабильных классов с причиной и строкой `remediation:` без секретов. Включается флагом `experimental.skillfile_sources` или переменной `CSK_EXPERIMENTAL_SKILLFILE_SOURCES=1`; без включения поведение релизной версии 1 сохраняется побитово. Поддержка не проходит релизную квалификацию, соответствие спецификации не заявляется.
- Машинная транспортная политика `source-policy.json` (`CSK_SOURCE_POLICY`) рядом с глобальной конфигурацией для контроля сетевых репозиториев, портов и зеркал (`mirror_of`).
- Маркер установки install marker schema 5 (`.agents/skills/*/.csk-install.json`) с фиксацией типа пакета `package`, привязкой лока `lock_sha256` вместо наследуемой идентичности источникового репозитория, снимками `source-v1` и атомарной публикацией.
- Квитанции сборок build receipts schema 3 (`csk-receipt.ccj.json` в кэше сборок `<csk-home>/builds/` `go-v1-receipt-v3` `/`) с оборачиванием входов `package` (с идентичностью пакета в `identity`) и `build` и параметров происхождения для проверки актуальности.
- Поддержка спецификации Curator Protocol v1.0.0-rc.10.

## [0.15.0] - 2026-08-25

### Добавлено

- Аутентификация приватных HTTPS build-репозиториев через manager credential broker. Скоупы `build_https` в глобальном конфиге хранят источник токена (`git-credentials`, `keyring`, `token_env`), никогда сам токен; та же longest-prefix грамматика канонической идентичности, что у `build_ssh`, применение пер-репо. Сабкоманды `csk config build-https add/login/list/remove`, интерактивный precheck с обнаруженными кандидатами перед первым fetch, run-wide override `CSK_BUILD_HTTPS_TOKEN` (с необязательными `CSK_BUILD_HTTPS_USERNAME` и пином хоста `CSK_BUILD_HTTPS_HOST`; без пина токен уходит каждому HTTPS-хосту замыкания). Креды читает менеджер до fetch через `git credential fill/approve/reject` при отключённых интерактивных запросах; брокер отвечает только на два промпта Git и только для запиненного хоста, любой другой ввод завершается fail-closed. Helper, который молча ничего не сохранил, обнаруживается обратным чтением. Анонимный HTTPS остаётся рабочим транспортом, когда ни один скоуп не совпал.
- Authoring-контракт `agent-skill.json` schema 8 (`csk-skill.json` тоже): опциональный
  список `modules` на локальной команде `go-v1` и опциональная пара
  `execution_policy` + `interpreter` на script-команде. Схемы 1-7 отклоняют оба
  поля и на верхнем уровне, и на каждой команде.
- Declared first-party module roots для `go-v1`: менеджер проверяет объявленные
  каталоги модулей по замороженному снапшоту до фиксированного `go list`
  (portable relative path, не `.`, уникальность, реальный link-free каталог,
  `go.mod` прямо внутри, попарная непересекаемость с другими объявленными
  модулями, build roots и runtime roots под точным и platform-path сравнением),
  затем после `go list` и до `go build` читает эффективный replace-set только из
  `<build root>/vendor/modules.txt`, сверяет selection-аннотации с
  unversioned-left директивами, отклоняет версию с любой стороны и
  module-to-module redirect и проверяет биекцию в обе стороны. Пакеты
  заменённого модуля допускаются ровно на этом множестве, поверхность сканирования
  расширена на объявленные каталоги и их vendor-копии, а послабление для
  аудированного стороннего vendor-кода к заменённым модулям не применяется.
  Диагностики: `build_module_root_declaration_invalid`,
  `build_module_root_containment_invalid`,
  `build_module_root_directive_form_unsupported`,
  `build_module_root_directive_undeclared`,
  `build_module_root_declaration_unused`.
- Install marker schema 4: та же форма и та же семантика записей сборки, что и у
  marker v3, но описывает установку schema-8. Мутация установки schema 8
  записывает marker v4, schema 7 по-прежнему marker v3, схемы 1-6 по-прежнему
  marker v2. Читаются marker-схемы 1, 2, 3 и 4.
- Fail-closed отказ `script_execution_policy_unsupported`: csk не реализует
  `script-worker-v1`, поэтому script-команда, выбравшая эту политику,
  отклоняется на установке и в `csk check` и никогда не публикуется как
  declared-only shim.
- Кандидатская линия CI действительно читает публикуемые ей schema-8 семейства.
  `.github/ci/candidate-artifacts.tsv` объявляет, какие артефакты корня нужны
  каждому потребителю, `.github/ci/candidate-cases.tsv` называет тесты, которые
  прогон обязан выполнить и пройти на каждом раннере, а
  `.github/scripts/candidate_consumption.py` проверяет обе таблицы: первую по
  манифесту кандидата до pytest, вторую по реальному потоку результатов этого же
  прогона. Новый потребитель `tests/test_schema8_candidate_conformance.py`
  прогоняет обе манифест-семьи schema 8, семью install-marker-v4 и оба
  поведенческих семейства (`vectors/module-roots.json`,
  `vectors/script-host-execution-policy.json`) через реальные загрузчик
  манифеста, читатель маркера и драйвер go-v1, включая границу отказа
  go-list/go-build. Корень, который семейство не публикует, откладывает
  потребителя по имени; кандидатская линия требует полностью обслуживающего
  корня, поэтому непрочитанное семейство больше не может выглядеть зелёным.
- Объявленный кандидат обновлён до `curator-spec` 6001dc3
  (`sha256:803918bf...b44403`, протокол `1.0.0-rc.9`).

### Изменено

- `RELEASED_SUITE_PIN` переведён с 0c81c1f8 (протокол `1.0.0-rc.6`) на 0ed5c691 —
  релизный коммит `v1.0.0-rc.9` в `curator-spec` main, публикующий ту самую
  сюиту, против которой менеджер уже квалифицирован на всех трёх раннерах.
  Перевод fail-closed на всех уровнях сразу, иначе прогон краснеет на сборе:
  `tests/test_protocol_conformance.py` и `tests/test_build_metadata.py`
  аутентифицируют дайджест манифеста до чтения любого байта сюиты, а верификатор
  Windows-шардов пинит ревизию отдельно. rc.9 — строгое надмножество rc.6
  (ни один файл не удалён, 6 изменены, 243 добавлены), поэтому единственный
  эффект на сбор — 8 новых параметризаций
  `test_rc6_generated_schema_case_is_consumed` от восьми кейсов `invalid-v8-*`,
  которые rc.9 добавляет в `agent-skill-v6` и `csk-skill-v6`: baseline
  Windows-шардов вырос с 1045 до 1053 узлов, новые узлы наследуют footprint,
  атомарный кластер и шард своей же функции. Там же обновлены пинованные счётчики
  исчерпывающей инвентаризации: `agent-skill-v6` и `csk-skill-v6` по 24 -> 28
  кейсов, `SCHEMA_CASES` 102 -> 110; остальные счётчики не изменились. Имена
  тестов сохраняют исторический префикс `rc6_`: они и есть контракт упорядоченных
  node id, переименование переписало бы весь классификатор без выигрыша в
  поведении.

### Исправлено

- Записи substitution во внешней сборке marker'а сверяются с эффективным
  источником, который они описывают. Структурный ref `branch` теперь
  принимается наравне с `tag` и `revision`; `local-path` substitution требует
  эффективную идентичность `operator-local-git`, а `network-git` требует
  `network-git`;
  структурный `revision` обязан быть полным object id того object format, что
  записан в эффективном состоянии. Прежде читатель принимал marker, который
  сам себе противоречил, и отклонял допустимый протоколом `branch`.
- Установка go-repository-v1 на macOS больше не падает случайным `build_execution_control_unavailable: cannot prove complete worker-domain termination and join`. Darwin отвечает на групповой сигнал кодом `EPERM`, пока последний участник группы уже завершился, но ещё не покинул таблицу процессов; это состояние длится сотни микросекунд и означает, что выполнять код уже некому. Прежде оно читалось как отказ доказательства. Теперь ограниченное по времени ожидание продолжается, а единственным принимаемым доказательством полного отсутствия домена остаётся `ESRCH`: группа, которая так и не покинула таблицу процессов, по-прежнему отклоняется по истечении отведённого времени.
- Отказ доказательства завершения worker-домена называет наблюдение, которое его вызвало, вместо одного и того же текста для любой причины.

## [0.14.1] - 2026-08-22

### Добавлено

- Предварительная проверка build-SSH показывает обнаруженных кандидатов: живой ssh-agent (с числом загруженных ключей) и `*.pub` из `~/.ssh` в виде интерактивного меню с вариантом по умолчанию "агент + пин ключа" и в виде готовых команд `csk config build-ssh add` в fail-closed сообщении. Обнаружение только перечисляет материал; использование остаётся явным выбором оператора, а сохранение выполняется только с явным скоупом.

## [0.14.0] - 2026-08-21

### Исправлено

- Лаунчер менеджера, вызванный через симлинк пакетного менеджера (Homebrew, pipx, uv), канонизируется до проверки идентичности; раньше любая такая установка падала на go-repository-v1 с `build_execution_worker_identity_invalid`.
- Псевдоним `lib64 -> lib` в префиксе virtualenv больше не читается как два дерева пакета csk.
- Внешний статический аудит не блокирует установку на неисполняемом тексте внутри `vendor/` сторонних модулей (например, `curl | sh` в Makefile завендоренной cobra); исполняемые файлы в vendor и все critical-находки блокируют по-прежнему.
- Ошибка манифеста скилла из замыкания зависимостей называет скилл и реф-источник (`Invalid skill manifest for <skill> tag <ref> (via ...)`).
- `config.add_project` сохраняет все поля конфига (`dataclasses.replace` вместо ручной пересборки).
- `toolchain_executable_mismatch` для шимов goenv/asdf/mise дополнена подсказкой: положить в PATH настоящий `$(go env GOROOT)/bin`.

### Добавлено

- Скоупы `build_ssh` в глобальном конфиге: выбор SSH-кредов по префиксу канонической идентичности билд-репозитория, longest-prefix, пер-репо применение. Сабкоманда `csk config build-ssh add/list/remove`, предварительная проверка кредов перед первым fetch (интерактивный промпт на TTY, fail-closed с готовой командой без TTY), таблица источников кредов в `--dry-run`, опциональный вопрос в `csk bootstrap`.

## [0.13.0] - 2026-08-08

### Добавлено

- Добавлен селектор `--only <name>` (повторяемый) для `csk global install`,
  `csk global update` и `csk global upgrade`. Раньше глобальная установка
  всегда резолвила и фетчила все объявленные скиллы, поэтому одна недоступная
  декларация ломала запуск, ради которого оператор пришёл. Теперь выбранная
  декларация тянет только своё required-замыкание, невыбранный источник не
  клонируется и не фетчится, а уже установленный скилл вне выборки сохраняет
  контекст, shim-ы, runtime-дерево и записи адаптеров. Обычный
  `csk global install` по-прежнему удаляет более не объявленные скиллы;
  `--only` не удаляет ничего вне выбранного замыкания. Команда, уже занятая
  сохранённым скиллом, отклоняется как collision до любой записи.
- Добавлена first-class операторская поверхность SSH для приватных external
  build repositories: `--build-ssh-identity`, `--build-ssh-agent`,
  `--build-ssh-known-hosts` и переменные `CSK_BUILD_SSH_IDENTITY`,
  `CSK_BUILD_SSH_AGENT`, `CSK_BUILD_SSH_KNOWN_HOSTS`. `SSHPolicy` и
  `exact_ssh_command` теперь подключены к реальному fetch: менеджер пишет
  приватный wrapper с одним закреплённым argv и указывает на него
  `GIT_SSH_COMMAND`. Operator-provided `ssh` на `PATH` используется как есть и
  не требует подмены. Identity и agent можно указать вместе — agent хранит
  ключ, identity закрепляет, какой именно ключ предлагается, иначе заполненный
  agent исчерпывает лимит `MaxAuthTries` на сервере. SSH-источник без выбранных
  credentials завершается с `build_repository_ssh_credential_missing` до
  создания launcher, snapshot или cache artifact.
- Добавлен authoring-контракт `agent-skill.json` schema 6: исключённые из
  контекста `build_roots` и закрытые команды
  `{"type":"build","driver":"go-v1","source_dir":"..."}` рядом с
  существующими script/system-командами.
- Добавлена сборка одного нативного Go executable из vendor-only `package
  main`. Нижняя граница протокола остаётся Go 1.23, а текущий операторский
  allowlist csk принимает только семейство 1.25.
- Добавлены защищённый immutable cache Go builds, canonical receipts, marker
  v2 build state, прямые Unix/Windows launchers, build-aware
  `status --json --check`, reinstall repair и locked conservative GC с
  24-часовым grace period.

### Изменено

- Project, global и адресованные hybrid installs включают compilation,
  publication и все materialization surfaces в provider-first
  all-or-rollback lifecycle. Compiler-free dry-run сообщает стабильные
  outcomes cache и ничего не сохраняет.
- Логические build inputs и receipts являются переносимыми; физическая
  раскладка `<csk-home>/builds/go-v1/...` остаётся деталью csk.
  Installed-tree `content_sha256` отделён от raw build-source identity, а
  receipt consistency — от protected-state provenance.
- Драйвер `go-v1` реализует четыре узких vendored-исключения из
  `curator-spec` decision 0005: `GOROOT/src/vendor` packages с пустым `Root`
  и префиксом импорта `vendor/` остаются trusted; `SFiles` разрешены только
  для vendored packages без cgo/C/SWIG-входов и host objects, где каждый
  файл — regular file под build root; `//go:cgo_import_dynamic` разрешён
  только для `golang.org/x/sys` и его subpackages; `//go:generate` инертен
  в vendored `GoFiles` и по-прежнему отклоняется вне `vendor/`.
  Профиль остаётся закрытым и vendor-only, исполнение при install не
  добавляется.

### Исправлено

- Deadline toolchain fingerprint для `go-v1` измеряется часами, разрешения
  которых хватает на deadline, который он же и обещает. `time.monotonic()` —
  разные часы на разных платформах: в Windows CPython до 3.13 это
  `GetTickCount64()` с тиком 15.625 мс, поэтому два отсчёта внутри одного
  тика равны, и deadline короче тика ненаблюдаем — уже исчерпанный deadline
  читался как недостигнутый и молча пропускал работу, которую обязан был
  отклонить. Модуль перешёл на `time.perf_counter()`: это
  `QueryPerformanceCounter()` на всех поддерживаемых Windows CPython и
  `CLOCK_MONOTONIC` на остальных платформах, так что deadline означает одно и
  то же на каждой ноге матрицы. Направление проверки не изменилось:
  превышение deadline по-прежнему отклоняет toolchain и никогда не допускает.
- Deadline toolchain fingerprint для `go-v1` больше не зажат жёстко на 120
  секунд: default поднят до 600 секунд, caller задаёт его через
  `ToolchainConfig(fingerprint_timeout=...)` или аргумент `timeout` у
  `fingerprint_toolchain`, а оператор — через `CSK_GO_FINGERPRINT_TIMEOUT`.
  Раньше любой caller override выше default молча схлопывался обратно, поэтому
  холодный `GOROOT` за on-access антивирусом падал на первом install и
  проходил только на прогретом retry. Bound остаётся liveness-ограничением с
  потолком 3600 секунд: security gate не изменён, превышение deadline
  по-прежнему отклоняет toolchain.
- Границы install теперь печатают заметки (`__notes__`), которые несёт
  упавшее исключение, а не только его сообщение. Первая строка остаётся
  прежней protocol-строкой, а под ней оператор видит подсказку — например,
  как поднять deadline toolchain fingerprint, — и вторичные диагностики
  вроде неудавшегося teardown, которые раньше пропадали.

### Безопасность

- Portable policy `manager-worker-v1` фиксирует manager-owned worker,
  fingerprinted `GOROOT/bin/go` и `GOROOT/pkg/tool` children, identity checks
  до и после исполнения, frozen snapshot, worker-domain teardown и правило
  never-run для артефакта внутри manager lifecycle.
- `capability-evidence-v1` отражает точный
  `rc5-native-control-inventory-v1`: process/memory Job Object limits доступны
  на Windows и недоступны на macOS, а `RLIMIT_FSIZE` доступен на macOS и
  недоступен на Windows. Недоступный inventory control не отклоняет portable
  build; отсутствующий mandatory portable control отклоняет его до worker.
- Source-aware `go-v1` доступен на macOS и Windows и fail-closed на других
  host-ах. Linux явно отложен в `TASK-260728-1skseh` и
  `TASK-260728-1e6811`.
- Portable policy не заявляет шесть отложенных hardened guarantees:
  `total-network-denial`, `read-only-source-and-toolchain`,
  `private-build-root-only-writes`,
  `hard-aggregate-descendant-resource-bounds`,
  `exact-executable-allowlisting` и
  `fail-closed-capability-preflight`.

### Документация

- README, архитектурные и security-документы на английском и русском, а также
  skill authoring guide теперь описывают полный schema-6 author/operator
  lifecycle, cache/status/repair/GC и прямую Unix/Windows activation без
  shell-profile prerequisite.

## [0.12.5] - 2026-07-14

### Добавлено

- Добавлены общие conformance-векторы для canonical-only, legacy-only,
  одинаковых и конфликтующих пар манифестов, невалидных файлов и fallback на
  `agents/runtime.json`.

### Изменено

- `agent-skill.json` стал нейтральным каноническим именем манифеста скилла для
  новых пакетов, документации и диагностик.
- `csk-skill.json` сохранён как legacy-имя для чтения в течение protocol 1.x.

### Исправлено

- При одновременном наличии обоих имён CocoaSkills теперь независимо проверяет
  оба файла, принимает только одинаковые JSON-значения и блокирует расхождение
  ошибкой `conflicting_skill_manifests`.
- Невалидный modern-манифест больше нельзя скрыть вторым именем или fallback на
  `agents/runtime.json`.

## [0.12.4] - 2026-07-13

### Добавлено

- Добавлен `csk bootstrap --if-missing` для идемпотентной настройки новых
  машин из проектного task runner без перезаписи пользовательского конфига.
- Добавлены исполняемые production-векторы registry client для ротации ключей,
  безопасных retry, лимитов ответов и отказов rollback-state.

### Изменено

- `csk upgrade <project>` теперь обновляет только прямые и транзитивные
  репозитории скиллов выбранного проекта; `--all` переиспользует общий fetch
  между проектами, а глобальный `csk update` сохраняет прежнюю семантику.
- Runtime-шимы проекта и global scope теперь добавляют собственный bin,
  Python-окружение `csk` и каталоги объявленных системных зависимостей в
  дочерний `PATH`, не требуя `.zshrc`, `.bashrc` или PowerShell profile.
- Snapshot high-water state реестра перенесён из удаляемого response cache в
  защищённое долговечное хранилище с fail-closed миграцией, атомарной записью и
  каталогом, обнаруживающим удаление после первого использования.
- Сетевые ошибки, `429` и `503` повторяются безопасно и не более трёх попыток;
  redirect запрещён, а POST повторяется только с теми же байтами и
  `Idempotency-Key`.

### Исправлено

- Проектный и глобальный `csk upgrade --dry-run` больше не обновляют постоянный
  кэш, не создают `skills_root` и корректно работают на ещё не
  инициализированной машине.
- Windows `.cmd`-шимы передают минимальный runtime `PATH` и код возврата
  вложенной команды; POSIX-шимы делают то же через переносимый `/bin/sh`.

## [0.12.3] - 2026-07-13

### Исправлено

- zsh-hook теперь помечает проектное окружение активным до загрузки `env.sh`,
  чтобы внутренний `cd` при вычислении корня проекта не запускал рекурсивный
  `chpwd`/`_csk_auto_env` на macOS и в нагруженных shell-процессах.
- Git Bash теперь нормализует переданный через `CSK_CONFIG` Windows drive-path
  и корректно находит глобальное окружение CocoaSkills.

## [0.12.2] - 2026-07-13

### Добавлено

- `csk shell-init --install` теперь автоматически выбирает zsh или bash из
  `SHELL`, PowerShell на Windows и сохраняет Git Bash как POSIX-окружение.
- `csk skill check` предупреждает, если скилл с управляемыми runtime-командами
  не описывает shell-neutral резолюцию через project shim, global shim,
  проверенный bare command и `.cmd` на Windows.

### Изменено

- Shell profile больше не является частью обязательного онбординга: agent
  skills вызывают команды по явным `.agents/bin` и global shim-путям на zsh,
  bash, PowerShell, Git Bash, CI и в неинтерактивных процессах.
- `csk bootstrap` больше не рекомендует bash-hook всем пользователям и явно
  помечает кэшированный hook как опциональное удобство для человека.

### Исправлено

- Повторное подключение POSIX-hook больше не дублирует `_csk_auto_env` в
  `PROMPT_COMMAND` или zsh `chpwd` hooks.

## [0.12.1] - 2026-07-13

### Добавлено

- Добавлена команда `csk shell-init <shell> --install`: она атомарно кэширует
  сгенерированный shell-hook и печатает команду подключения для профиля.
- Добавлена переменная `CSK_AUTO_ENV=0`, отключающая обход проектных директорий
  на зависшей или нездоровой файловой системе без потери глобальных команд.
- `csk skill check` теперь предупреждает, если prompt-visible Markdown ссылается
  в runtime-only директорию или угадывает source layout команды-провайдера;
  проверяются пути с POSIX- и Windows-разделителями.
- В CI добавлен авторитетный conformance-набор Curator Protocol для Linux,
  macOS и Windows: общие fixtures контекста и хэшей, нормализованные install
  markers, байты CCJ-1, идентификаторы источников, переносимые пути, порядок
  замыкания зависимостей и подписанные объекты registry.

### Изменено

- Клиент registry усилен подписями, привязанными к идентификатору ключа,
  строгим JSON CCJ-1, ограниченной пагинацией запросов, атомарными кэшами,
  полным состоянием rollback/equivocation снимков, стабильными ответами
  публикации и ключами идемпотентности протокола.
- Переносимые пути и идентификаторы теперь проверяются до распаковки и
  хэширования, некорректные сетевые источники отклоняются до клонирования,
  поля-множества install marker формируются детерминированно, а PowerShell
  активирует проектное окружение для каждого приглашения с сохранением
  исходного prompt.
- После проектной установки csk сообщает явный путь к `.agents/bin` и способ
  установить кэшированный hook, если проектные shim-команды отсутствуют в
  текущем `PATH`.

### Исправлено

- Исправлен бесконечный поиск `.agents/env.sh` при пустом или относительном
  `PWD`: обход теперь принимает только абсолютный путь и гарантированно
  завершается в корне файловой системы.
- Из POSIX-hook удалены внешние вызовы `dirname`, создававшие лишние процессы
  при старте shell и на каждом обходе родителей.

## [0.12.0] - 2026-07-09

### Added

- Added `csk audit --publish <record> --registry <url> --token <token>`, which
  submits a signed audit record to a registry. The token may also come from
  the `CSK_REGISTRY_TOKEN` environment variable.
- Recognized `opencode` and `windsurf` as known agents. Both environments
  discover the canonical `.agents/skills/` directory natively, so no
  project-level mirror is created for them; global installs are additionally
  mirrored into `~/.agents/skills/` when either agent is targeted.
- Added MCP configuration surfaces for the new agents: OpenCode resolves
  against the `mcp` block of `opencode.json` / `opencode.jsonc` in the project
  and `~/.config/opencode/`, honoring `"enabled": false`; Windsurf resolves
  against `~/.codeium/windsurf/mcp_config.json`.
- Added the project-level MCP surfaces that Codex CLI and Gemini CLI read:
  `.codex/config.toml` and `.gemini/settings.json` in the project root now
  count toward MCP requirement resolution.
- Added static MCP availability checks on install. A configured stdio server
  whose command does not resolve on PATH produces a warning, and a server
  declared only in project-level config produces a hint that agents keep such
  servers pending until the checkout is trusted. csk never launches a server.

### Changed

- A server listed in `disabledMcpjsonServers` of `.claude/settings.json` or
  `.claude/settings.local.json` no longer counts as configured for Claude
  Code: the agent will not activate a rejected server.

## [0.11.0] - 2026-07-07

### Added

- Added an enforced system configuration layer read before the user config:
  `/etc/cocoaskills/config.json` on Unix and `%ProgramData%\cocoaskills\config.json`
  on Windows. Keys listed under `locked` take their value from the system
  config and cannot be overridden from the user config, so an organization
  distributes registry trust and source policy through device management. An
  unlocked system key acts as a default the user config may override.
- Added the strict registry policy: `audit.registry_policy: strict` fails an
  install when a skill is not audited by any trusted registry, while a
  verified revocation always denies regardless of policy.
- Added `csk status --attest`, which re-checks installed skills against the
  trusted registries so a revocation issued after install surfaces on demand.
- Added registry snapshot verification: before resolving, csk fetches each
  registry's signed snapshot and excludes a registry that serves a tampered
  view (bad signature, a version that moved backward, or a stale snapshot),
  which defends against rollback and freeze. An unreachable snapshot warns
  but does not exclude, since per-record signatures still protect the install.
- Added the audit registry client (RFC 0008, advisory): a machine can pin
  trusted registries in `audit_registries` (name, url, Ed25519 public keys),
  and `csk install` resolves each skill against them by source identity,
  commit, and content hash. A verified `revoked` record denies the install
  under a deny-wins federation rule; a verified `audited` record is recorded
  as an attestation in the install marker. Signatures are verified with a
  vendored, standard-library-only Ed25519 implementation, so the runtime
  keeps no third-party dependency. Lookups cache with a TTL and an offline
  grace window. `disable_builtin_registries` drops the built-in defaults for
  closed networks.

## [0.10.0] - 2026-07-07

### Added

- Added the hybrid install scope: skills declared in
  `~/.cocoaskills/hybrid/Skillfile.json` with per-skill `targets` (project
  alias, absolute path, or path glob) are stored once per machine, activated
  only for targeted projects through managed adapter links and project
  shims, and leave nothing in the target repository. Managed through
  `csk hybrid add/remove/list/status`; shadowing order is project, then
  hybrid, then global; closure resolution and audit gates apply unchanged.
- Added `csk-skill.json` schema v5 with `dependencies.mcp_servers`: a skill
  declares the MCP servers it relies on (`hint` required, optional
  `transport`, `required_in: any|all`), and `csk install` verifies each
  server against the configuration of the target agent environments
  (Claude Code, Codex CLI, Cursor, Gemini) before the skill lands. Install
  markers record where each server was found.

## [0.9.0] - 2026-07-05

### Added

- Added `csk-skill.json` schema v4 with `dependencies.skills`: self-contained
  skill-to-skill requirements (git URL, exact `tag`/`revision` ref, activation
  mode). Branch refs and version ranges on requirements are parse errors
  (RFC 0007, docs/v0.9-design.md).
- Added transitive closure resolution: requirement providers are fetched,
  unified by name to one commit and one canonical source, ordered before
  their consumers, and audited as part of the install. Cycles, version
  conflicts, and source conflicts fail with the requirement chains.
- Added activation modes `full`, `runtime`, and `context`. Command shims and
  prompt context materialize per effective surface; command collisions are
  checked over active shims only, and install markers record the activation,
  the requirers, and any substitution.
- Added a machine-level source allowlist: `allowed_sources` in
  `~/.cocoaskills/config.json` lists canonical `host/path` prefixes and is
  checked before any clone of a declared git source. SSH and HTTPS URLs of
  one repository normalize to one identity.
- Added development substitutions through `Skillfile.dev.json`: a provider is
  replaced by a local checkout path or a git source with any ref kind,
  branches included. `csk install` and `csk status` print active
  substitutions, `csk init` adds the file to the managed `.gitignore` block,
  and strict audit refuses substituted installs.
- Added `csk skill check` to validate intrinsic skill requirements without
  requiring global config or a consuming project.

### Changed

- Installs of skills that declare `dependencies.commands` entries with
  `type: "skill"` now print a migration warning pointing to schema v4
  `dependencies.skills`.
- Relaxed locale installation: if the selected locale is unavailable but the
  skill has another consistent locale catalog, installation falls back to the
  source `SKILL.md` with a warning instead of failing.
- Locale warnings are emitted before the install marker fast-path, so they
  remain visible for up-to-date installs and dry runs.

## [0.8.0] - 2026-06-17

### Security

- Added v0.8 audit backend hardening for LLM-assisted extraction: backend
  findings with `verifiable=false` are report-only and cannot block strict
  installs; Codex local backends must declare `oss=true` and a
  `local_provider`; unsafe Codex argument overrides are rejected.
- Cloud audit backend requests now redact file contents before process
  invocation. Oversized backend requests produce an auditable
  `audit.request.too-large` finding instead of silently truncating skill
  content.
- Added the RFC 0005 audit foundation: `csk-skill.json` schema v3 capability
  manifests, deterministic static audit findings, `csk audit`, install-time
  audit gates, strict `require_pin` handling for undeclared schema v1/v2 skills,
  and a content-addressed verdict cache.
- Skill names, source directory names, and command names are now validated as
  safe identifiers. Previously a command key like `../../x` in a third-party
  `csk-skill.json` could write a shim outside the designated bin directory.
- `git clone` of `Skillfile.json` `git` URLs now rejects option-like URLs,
  separates the URL with `--`, and restricts transports to
  `file/git/http/https/ssh` via `GIT_ALLOW_PROTOCOL`, blocking remote-helper
  URLs such as `ext::sh -c ...` that executed commands during `csk install`.

### Added

- Added typed `audit.backends` config with `null`, `command`, and `codex`
  backends, per-backend timeout plumbing, backend canaries, and request-size
  limits.
- Added a generic `command` audit backend using a stable JSON stdin/stdout
  protocol for local auditor processes.
- Added a first-party `codex` audit backend over `codex exec` with an empty
  working directory, stdin prompt input, JSON schema output, `--ephemeral`,
  `--ignore-rules`, and no web search.
- Added `csk install --audit`, `csk install --audit strict`, and matching
  global install/upgrade flags for one-shot audit gating without changing
  global config.
- Added `csk status --check`, exiting non-zero unless every skill of every
  selected project is up-to-date, and `csk status --json` for machine-readable
  output.
- Added project-scope `csk add <name>` and `csk remove <name>` for editing
  `Skillfile.json` declarations, mirroring `csk global add/remove`.
- Added `csk gc` for explicit garbage collection. The snapshot cache under
  `~/.cocoaskills/cache/` is now collected: entries not referenced by any
  install marker are removed.
- `csk bootstrap` supports scripted setup via `--skills-root`,
  `--preferred-locale`, `--default-agents`, `--non-interactive`, and
  `--force`, and rejects an empty skills_root.
- Runtime GC now tracks unregistered checkouts ('csk install .') through a
  consumer registry at `~/.cocoaskills/consumers.json`, so it no longer
  deletes runtime still referenced by worktree installs. Dead registry entries
  are pruned automatically.

### Changed

- `csk install <target>` with an explicitly requested project now exits `1`
  when the project is refused (gitignore gate, missing Skillfile) instead of
  reporting success; `--all` keeps reporting skips without failing the run.
- `--verbose` now prints the full resolved commit and the shim destination of
  every installed command; `csk global install/upgrade --strict-tags` now
  performs the moved-tag check it advertised.

### Fixed

- `csk global install` now publishes managed forwarding shims into a safe
  PATH-visible user bin when available, so global skill commands can work from
  arbitrary directories without requiring `csk shell-init`.
- Generated `.agents/env.sh` now resolves the project root correctly under
  zsh; previously it fell back to the caller's working directory.
- A missing `git` binary now produces an actionable error instead of a raw
  Python traceback.
- A stale global lock left by a crashed process is now detected via the
  recorded pid and broken safely instead of blocking every command until the
  file is removed by hand.
- Orphaned `.tmp-<pid>` and `.backup-<pid>` directories from interrupted
  installs are swept by GC once the owning process is gone.
- The `status` error label now reports its cause in the table and in
  `--json`; unknown agent names warn instead of being silently ignored;
  project `install --dry-run` no longer creates `skills_root`;
  `schema_version` errors distinguish missing and wrong-type values from
  genuinely newer files.

## [0.6.0] - 2026-05-27

### Added

- Added user-wide global skills under `~/.cocoaskills/global/`, managed through
  `csk global init/add/remove/list/status/install/update/upgrade`.
- Added global command shims under `~/.cocoaskills/global/bin` and shell-init
  activation that exposes global commands everywhere while project-local shims
  shadow them inside checkouts.
- Added user-level global adapters for Claude Code, Codex CLI, Cursor, and
  Gemini with `.csk-managed.json` ownership so handwritten user content is
  preserved.

### Changed

- Runtime GC now scans global skill markers as well as project markers, so
  runtime entries referenced only by global skills are preserved.

## [0.5.0] - 2026-05-19

### Added

- Added `csk-skill.json` schema v2 with `runtime_roots` for multi-file command
  runtimes. Runtime roots are copied to the global runtime store and excluded
  from installed agent prompt context, while sibling files remain available to
  command entrypoints at execution time.
- Hardened `type: system` command validation in schema v2 with a closed
  allow-list of fields (`type`, `command`, `hint`) and explicit rejection of
  `install`, `check`, `post_install`, `script`, and `command_args`.
- Markers now record `skill_schema_version` and `runtime_roots` for
  diagnostics.

### Changed

- Hardened schema v2 `system` command declarations: `csk` validates only
  `type`, `command`, and `hint`, checks presence with `shutil.which`, and never
  runs manifest-provided install or check commands.
- Missing `type: system` dependencies block skill installation before writes
  to runtime store, project context, or shims, leaving any previously installed
  version untouched.
- Schema v1 skills and `agents/runtime.json` fallback remain supported
  unchanged.

## [0.4.0] - 2026-05-18

### Added

- Added optional `git` URLs in `Skillfile.json` skill declarations. When a
  declared local source repository is missing, `csk install` clones the URL into
  `skills_root` before resolving the pinned ref.

## [0.3.0] - 2026-05-18

### Added

- Added `csk init` for one-time per-project setup. It creates
  `Skillfile.json`, writes `project.alias` and `agents`, and appends the
  managed CocoaSkills `.gitignore` block.
- Added `--all` to `install`, `upgrade`, and `status` for explicit
  multi-project operations over registered projects.

### Changed

- `csk install`, `csk status`, and `csk upgrade` without a target now operate
  on the current project resolved by walking up to `Skillfile.json`.
- `csk install .` and path-based installs no longer auto-register checkouts in
  global config.
- `csk bootstrap` now only writes machine-level config and no longer prompts
  for project registration.
- `csk project add` remains the explicit opt-in path for registering projects
  used by `--all`.

## [0.2.1] - 2026-05-15

### Changed

- Added transitional warnings for the planned v0.3.0 current-project install
  model: bare `install`/`status`/`upgrade`, path auto-registration, and
  `--fix-gitignore`.
- Added accepted RFC 0001 documenting the `csk init`, explicit `--all`, and
  current-project install migration plan.

## [0.2.0] - 2026-05-15

### Changed

- Renamed the published distribution package from `cocoaskill` to
  `cocoaskills`. The CLI command remains `csk`, and existing runtime/config
  paths under `~/.cocoaskills/` are unchanged.
- Updated install documentation, install script, distribution smoke tests, and
  Homebrew instructions to use `cocoaskills`.

## [0.1.2] - 2026-05-14

### Added

- Current-checkout install resolution with `csk install .`, `csk status .`,
  and `csk project resolve .`.
- Worktree-aware checkout aliases derived from `Skillfile.json` project aliases,
  branch task ids, and stable path hashes.
- Distribution smoke workflow for published package installs across pipx, uv,
  mise, install.sh, and Homebrew.

### Fixed

- Dry-run installs no longer populate the persistent snapshot cache.
- Lock timeout is testable through `CSK_LOCK_TIMEOUT`.
- Windows smoke tests use native paths where required.
- Tilde paths are recognized as path targets.

## [0.1.1] - 2026-05-13

### Fixed

- Updated the published install script domain to `cocoaskills.org`.

## [0.1.0] - 2026-05-13

Initial public release.

### Added

- `csk` CLI installable from PyPI as `cocoaskill`.
- Project manifest `Skillfile.json` declaring per-project skill dependencies
  with `tag`, `branch`, or `revision` git refs.
- Global config `~/.cocoaskills/config.json` listing managed projects and the
  local `skills_root` containing git repositories.
- Stripped install layout under `<project>/.agents/skills/<skill>/` with
  reproducible content hashing in `.csk-install.json` markers.
- Multi-agent adapters for Claude Code, Codex CLI, Cursor, and Gemini, with
  per-adapter ownership tracking via `.csk-managed.json`.
- Project-local `.agents/bin/` command shim layer with global runtime store at
  `~/.cocoaskills/runtime/<skill>/<commit>/bin/`.
- POSIX `env.sh` and PowerShell `env.ps1` generation plus `csk shell-init` for
  automatic `PATH` activation on directory change.
- Gitignore gate that refuses installation when generated paths are not ignored
  by git, with opt-in `--fix-gitignore` to append a managed block.
- Optional `csk-skill.json` skill command manifest with `script` and `system`
  command types; fallback to legacy `agents/runtime.json`.
- Locale rendering for skills declaring `locales/metadata.json` plus
  `.skill_triggers/<locale>.md`.
- Snapshot cache under `~/.cocoaskills/cache/<source>/<commit>/snapshot/` for
  reuse across projects.
- Global install lock with 30 s timeout and exit code `3` on contention.
- Stable exit codes: `0` success, `1` partial failure, `2` configuration error,
  `3` lock contention.
- Hardened `git archive` extraction with `tarfile` data filter and Python 3.11
  manual path-traversal fallback.
- `--strict-tags` flag rejecting locally moved tags.
- `csk status` with stable labels: `up-to-date`, `missing`, `update-available`,
  `content-drift`, `error`.

[Unreleased]: https://github.com/ivanopcode/cocoaskills/compare/v0.27.0...main
[0.27.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.26.1...v0.27.0
[0.26.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.26.0...v0.26.1
[0.26.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.24.1...v0.25.0
[0.24.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.24.0...v0.24.1
[0.24.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.23.2...v0.24.0
[0.23.2]: https://github.com/ivanopcode/cocoaskills/compare/v0.23.1...v0.23.2
[0.23.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.23.0...v0.23.1
[0.23.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.22.1...v0.23.0
[0.22.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.22.0...v0.22.1
[0.22.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.21.1...v0.22.0
[0.21.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.18.3...v0.19.0
[0.18.3]: https://github.com/ivanopcode/cocoaskills/compare/v0.18.2...v0.18.3
[0.18.2]: https://github.com/ivanopcode/cocoaskills/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.12.5...v0.13.0
[0.12.5]: https://github.com/ivanopcode/cocoaskills/compare/v0.12.4...v0.12.5
[0.12.4]: https://github.com/ivanopcode/cocoaskills/compare/v0.12.3...v0.12.4
[0.12.3]: https://github.com/ivanopcode/cocoaskills/compare/v0.12.2...v0.12.3
[0.12.2]: https://github.com/ivanopcode/cocoaskills/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.6.0...v0.8.0
[0.6.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/ivanopcode/cocoaskills/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/ivanopcode/cocoaskills/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/ivanopcode/cocoaskills/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ivanopcode/cocoaskills/releases/tag/v0.1.0
