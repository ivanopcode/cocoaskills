# Network Gateways, Catalogs, Local Models, Launch Defaults, and Desktop GUI Hosts

CocoaSkills (`csk`) routes agent sessions through authenticated corporate gateways or verified local inference engines without modifying personal shell profiles or storing tokens on disk. This guide covers the runtime architecture, CLI commands, zero-touch corporate device-management policy, three end-to-end walkthroughs, managed Desktop GUI hosts, and offline verification.

> **Russian User Guides ([`docs/guides/ru/`](guides/ru/README.md)):** Step-by-step Russian walkthroughs for `csk >= 0.26.0` cover [agent profiles](guides/ru/profiles.md), [skill registries](guides/ru/skill-registry.md), [profile registries](guides/ru/profile-registry.md), [network gateways](guides/ru/gateway.md), and [local models](guides/ru/local-models.md).

## Architecture overview

When a session uses a managed network gateway, `csk` starts ephemeral loopback listeners owned by that session instead of running a persistent background daemon. No background process survives after the session ends unless you explicitly run a hosted station or a shared local model engine.

### Per-session reverse proxy (`:p1`)

For model API calls, `csk` binds a per-session HTTP/1.1 reverse proxy on `127.0.0.1:0` (`<p1>`) and generates a 32-byte CSPRNG session capability token (`<cap1>`, 64 lowercase hex characters). Before parsing with `h11` (`>= 0.16`), the proxy runs a bounded 64 KiB raw header pre-scan that rejects duplicate `Content-Length` headers, obsolete line folding, bare `\n` delimiters, and oversized header blocks with `400`.

The reverse proxy enforces the following request and response rules:

- Accepts only `GET`, `HEAD`, and `POST` in origin-form with an exact single `Host: 127.0.0.1:<p1>` header.
- Requires a single `X-Csk-Cap` capability header checked in constant time, then strips it before forwarding.
- Rejects browser-origin and protocol-upgrade headers (`Origin`, `Referer`, `Sec-Fetch-Site`, `Upgrade`, or `upgrade` inside `Connection`) with `403`, while permitting `Sec-Fetch-Mode`.
- Rejects ambiguous request paths (backslashes, `%2f`, `%5c`, `//`, control characters, NUL bytes, and `.`/`..`/`;` dot segments) with `400`, blocks configured `blocked_agent_path_prefixes` with `403`, and requires a full-segment match against `provider_prefixes` (`404` otherwise).
- Rejects encoded request bodies (`Content-Encoding` other than absent or `identity`, or `Transfer-Encoding` other than absent or `chunked`) with `403` (`guardrail_unreadable`) before forwarding any bytes.
- Verifies the `.epoch` custody file, acquires the corporate OAuth access token from the OS Keychain, strips hop-by-hop and forwarding headers (`Proxy-*`, `X-Forwarded-*`, `Forwarded`, `Connection`-nominated headers), preserves provider-native auth headers (`Authorization`, `X-Api-Key`, `Chatgpt-Account-Id`, which are symmetrically forbidden for gateway header injection), and injects the configured corporate auth header (default `x-gateway-token`), `extra_headers`, and `Accept-Encoding: identity`.
- Dials upstream with `httpx` (`trust_env=False`, redirects disabled, pre-captured host proxy, combined OS and corporate TLS trust, and an idle-stream watchdog). Redirect responses (`301`, `302`, `303`, `307`, `308`, or `300` with `Location`) fail closed with `502` (`gateway_redirect_refused`); `304 Not Modified` passes through. Encoded upstream responses fail with `502` (`gateway_unreadable_response`).
- Streams response headers and bodies through a bounded-holdback Knuth-Morris-Pratt redactor keyed to the active request's corporate access token so leaked token bytes are never returned to the agent.

### Phase-split CONNECT relay (`:p2` and `:p2b`)

When a gateway defines `connect_relay`, `csk` splits outbound HTTPS tunneling into two isolated listeners that accept only `CONNECT <dns-host>:443` and reject IP literals, non-443 ports, and plain HTTP:

- **Runtime CLI relay (`:p2`):** Requires constant-time `Proxy-Authorization: Basic base64("cap:" + <cap2>)` (returning `407` otherwise) and strips the proxy auth header before dialing upstream. Any host in `blocked_hosts[]` returns `403`. Hosts in `run_allowed_hosts[]` dial the corporate TLS 1.2+ CONNECT broker using neutral `auth_username` and `zone_header`, verify a `200` response (`101` is refused) and echoed `zone_header` when `require_zone_echo` is `true` (the default), inspect the client's fragmented TLS `ClientHello` (up to 16 KiB over 10 seconds) to verify that SNI matches the requested CONNECT host (tolerating GREASE ECH and refusing real ECH mismatches or non-TLS payloads), and splice the streams. Unlisted hosts either verify TLS `ClientHello` SNI (blocking SNI mismatch, `blocked_hosts[]` SNI fronting, and non-TLS) and dial the vetted resolved IP through the pre-captured host proxy or direct TCP with zero corporate credentials and loopback/link-local/DNS-rebinding SSRF blocking (`unlisted_hosts: "upstream"` in permissive/standard posture), or fail closed with `403` (`unlisted_hosts: "refuse"`, mandatory in `hardened` posture).
- **Login-window browser proxy (`:p2b`):** Created only during `csk env login --browser-proxy` with a bounded TTL and closed immediately on exit. It verifies every connecting loopback socket against the spawned isolated Chromium child-PID tree and current user UID using OS kernel APIs (macOS `proc_listchildpids` and `proc_pidfdinfo`, Linux `/proc/<pid>/fd` with `NETLINK_SOCK_DIAG` or `/proc/net/tcp`, Windows `GetExtendedTcpTable`), passes zero credentials in Chromium `argv`, and allows only `login_allowed_hosts[]`. If peer-PID inspection is unavailable on the host, `csk` fails closed with `gateway_browser_proxy_unsupported`.

Hosted stations and managed Desktop GUI hosts acquire `:p1` and `:p2` through a fenced helper subprocess (`python -I -m csk.gateway_sidecar --control-fd <fd>`) exposing `Acquire`, `Inspect`, and `Release` with idempotency tokens and holder-PID liveness checks.

### Credential custody and `.epoch` revocation tombstones

Gateway OAuth tokens live strictly in the platform secret store and never appear in CLI arguments, config files, or JSON output. Each gateway maps to a canonical RFC 8785 JSON Canonicalization Scheme (JCS) slot key computed as `SHA256(JCS([id, normalized_base_url, normalized_broker_url_or_empty, normalized_issuer, client_id]))`.

- **macOS:** Uses native `Security.framework` via `ctypes` (`SecItemAdd`, `SecItemCopyMatching`, `SecItemDelete`, returning `gateway_keychain_locked` on `errSecInteractionNotAllowed`).
- **Windows:** Uses `advapi32.dll` Credential Manager with immutable generation-tagged chunked manifests and SHA-256 verification when payloads exceed 2,000 bytes (committing new chunks before swapping the manifest and deleting old chunks after commit).
- **Linux:** Uses `secret-tool` over `stdin`, with a documented Tier 1 `0600` file fallback inside an `lstat`-verified `0700` directory; the file fallback is refused in `hardened` posture.

Beside the OS Keychain, `csk` maintains a non-secret `0600` tombstone file at `~/.cocoaskills/state/gateways/<id>.epoch` containing `{epoch, login_generation, revoked}` coordinated under an orthogonal cross-process lock at `~/.cocoaskills/locks/gateways/<id>.lock` (`O_NOFOLLOW | O_CLOEXEC`). On `csk gateway logout` or `remove`, `csk` increments `.epoch` before deleting the Keychain item and signals active session relays to close open tunnels and abort in-flight streams. Any disagreement between `.epoch` and the Keychain fails closed.

Interactive authentication uses OAuth 2.0 Device Flow (RFC 8628) outside the lock so concurrent operations do not stall and stale logins never overwrite a newer logout. On login completion, `csk` verifies `health_probe` (`200` and expected JSON zone with redirects disabled), binds `(sub, issuer, audience, granted_scopes)` to the stored session, and refuses silent account or scope changes with `gateway_account_changed`. A provider `401` response never revokes the corporate OAuth grant.

### Combined CA bundle, proxy variables, and supervised `Popen`

When a gateway specifies `ca_bundle_path`, `csk` writes a per-session `0600` combined CA bundle containing OS trust roots plus the corporate CA chain and exports `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `CODEX_CA_CERTIFICATE`. For Node-based harnesses, `NODE_EXTRA_CA_CERTS` points strictly to the corporate chain file, and `NODE_USE_ENV_PROXY=1` activates proxy routing when `:p2` is active. `NO_PROXY` and `no_proxy` contain `127.0.0.1,localhost,::1` plus any PSL-validated `internal_no_proxy_suffixes[]` disjoint from `blocked_hosts` and phase allowlists.

During `csk run`, the reverse proxy and CONNECT relay run on a dedicated background thread while the child harness spawns from the main thread inside the foreground TTY process group. `csk` installs Python no-op handlers (never `SIG_IGN`) for `SIGINT` and `SIGQUIT` before `Popen` so the child inherits `SIG_DFL` and receives single Ctrl-C delivery, relays `SIGTERM` and `SIGHUP`, preserves `pass_fds` inheritance for home leases, and binds lifecycle cleanup to `setpriv --pdeathsig` on Linux or Job Objects (`KILL_ON_JOB_CLOSE`) on Windows.

### Six-harness support matrix

CocoaSkills manages six harnesses: `claude` (`claude_code`), `codex` (`codex_cli`), `opencode` (`opencode`), `pi` (`pi`), `muse` (`muse`), and `agy` (`antigravity`).

| Harness (`--harness`) | Canonical ID | Direct mode | Active gateway (`:p1` / `:p2`) | Local model (`--backend local:<id>`) | Key isolation rules |
| --- | --- | --- | --- | --- | --- |
| `claude` | `claude_code` | Native | Supported | Supported (`anthropic` dialect) | Launch env sets `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST=1`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_CUSTOM_HEADERS`, `CLAUDE_CODE_GZIP_REQUEST_BODIES=0`, and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. Unified `0600` `--settings` file pins all 25 provider selectors empty and all 12 proxy vars. Native `--settings` and `--setting-sources` are refused. |
| `codex` | `codex_cli` | Native | Supported | Supported (`openai_responses` only) | Passes `-c` overrides for `features.enable_request_compression=false`, `model_provider=csk_gateway`, `wire_api="responses"`, `env_http_headers`, `CSK_GATEWAY_CAP`, `-p csk-mcp`, and help-gated `--no-daemon`. Rejects `wire_api="chat"` for local models and blocks `features.*`, `model_provider*`, `openai_base_url`, `chatgpt_base_url`, `profiles.*`, `mcp_servers.*`, and `projects.*` overrides. |
| `opencode` | `opencode` | Native (any version) | Qualified build `1.18.30` only | Supported | Refuses unqualified `2.x` builds under active gateway (`gateway_harness_build_unqualified`). Scans project configs (`opencode.json`, `opencode.jsonc`, `.opencode/opencode.json*`) up to the repo root and refuses `network_route_conflict` (`repo_provider_override_forbidden`) if any defines `provider` or `providers`. Uses a persistent per-home opaque provider ID for custom, API-key, and local backends; pins canonical OAuth provider, `whitelist`, and per-model `provider` objects; isolates `XDG_DATA_HOME` per profile; blocks `--auto`. |
| `pi` | `pi` | Native | Supported | Supported | Acquires exclusive `LOCK_EX` home lease, writes atomic `0600` `models.json` and mode-tagged `provider-pin` receipt (restoring baseline files on exit and crash-reconciling on next launch), passes `${CSK_GATEWAY_CAP}` and `--no-approve`, blocks `--approve`/`-a`, sets `NODE_USE_ENV_PROXY=1`. |
| `muse` | `muse` | Native | Refused (`gateway_harness_unsupported`) | Refused | Direct mode stays native; active gateway fails closed because Muse has no qualified gateway transport adapter. |
| `agy` | `antigravity` | Native | Dialect-gated (`gateway_dialect_unsupported` by default) | Dialect-gated | Routes under active gateway only if the gateway explicitly advertises a matching dialect prefix; otherwise fails closed. Native `--remote-agent` and `--remote-control` are always refused. |

## CLI reference

The tables below group the commands for gateways, catalogs, project bindings, local models, vendor login, and interactive launch defaults.

### Network gateways (`csk gateway`)

| Command | Purpose | Network / writes |
| --- | --- | --- |
| `csk gateway add <name> --url <https-url> [...]` | Register or update a user gateway (`--from-file`, `--auth-mode`, `--issuer`, `--client-id`, `--scope`, `--auth-header`, `--auth-prefix`, `--extra-header`, `--provider-prefix`, `--blocked-path-prefix`, `--ca-bundle`, `--upstream-proxy`, `--alias`, `--health-probe-*`, `--broker-url`, `--broker-username`, `--zone-header`, `--zone-value`, `--require-zone-echo`, `--login-allowed-host`, `--run-allowed-host`, `--blocked-host`, `--gui-connect-allowed-host`, `--no-proxy-suffix`, `--unlisted-hosts`, `--set-default`). Refuses secret flags on the CLI. | Offline; writes `config.json`. |
| `csk gateway list [--json]` | List all configured gateways and aliases. | Offline, read-only. |
| `csk gateway show <name> [--json]` | Show one gateway definition and offline custody metadata. | Offline, read-only. |
| `csk gateway alias <name> [<slot>] [--remove]` | Create or remove a local gateway alias/slot mapping for gateway `<name>` (omit `<slot>` with single-argument `--remove`). | Offline; writes `config.json`. |
| `csk gateway sync [name] [--from-file PATH] [--confirm-gateway-digest sha256:<hex>] [--dry-run] [--json]` | Inspect drift or apply an updated non-locked gateway definition after digest or interactive TTY confirmation (refuses `--non-interactive` without `--confirm-gateway-digest`). Refuses system-locked gateways. | Offline; updates `config.json` and revokes custody if identity changes. |
| `csk gateway remove <name> [--force] [--json]` | Bump `.epoch` tombstone, clear OS Keychain custody, and delete a user gateway. Refuses system-locked gateways and active references (`gateway_in_use`) unless `--force` is given. | Offline; writes `.epoch`, Keychain, `config.json`. |
| `csk gateway login [name] [--timeout SECONDS] [--no-browser] [--json]` | Authenticate via OAuth 2.0 Device Flow and run `health_probe`. Defaults to `network.gateway`. | Online; writes Keychain and `.epoch`. |
| `csk gateway logout [name] [--json]` | Bump `.epoch` tombstone first, signal active relays to terminate, and delete Keychain entry. | Offline; writes `.epoch` and Keychain. |
| `csk gateway status [name] [--online] [--json]` | Show offline custody state (`.epoch`, expiration, storage tier); add `--online` to run the live zone health probe. | Offline by default; online with `--online`. |

### Git catalogs and profile slots (`csk catalog`, `csk profile`)

| Command | Purpose | Network / writes |
| --- | --- | --- |
| `csk catalog add <name> <url> [--ref REF] [--no-gateway-templates] [--json]` | Fetch a Git catalog repository containing root `catalog.json` under `repository_policy`, `allowed_sources`, and `source_signers`. | Online (Git); caches under `~/.cocoaskills/catalogs/<name>/`. |
| `csk catalog list [--json]` | List registered catalogs and template admission state. | Offline, read-only. |
| `csk catalog show <catalog\|catalog/entry> [--json]` | Inspect a cached catalog index or one entry (`profile`, `overlay`, `skill`, `gateway`, `model`). | Offline, read-only. |
| `csk catalog update [name] [--json]` | Refresh cached catalog snapshots and report gateway-template drift without mutating already-admitted gateways or consumer bindings. | Online (Git); updates snapshot cache only. |
| `csk catalog remove <name> [--json]` | Unregister a catalog and delete its local snapshot cache. | Offline; updates `config.json` and cache. |
| `csk profile install <catalog>/<entry> [--as NAME] [--bind-gateway SLOT=GW] [--confirm-gateway-digest sha256:<hex>] [--apply-recommended-launch-params]` | Install a catalog profile and resolve any declared `gateway_slot` using live-system-first dependency injection. | Online (Git) unless cached; writes profile and slot receipt. |
| `csk profile compose <name> add <catalog>/<overlay> [--weight N]` | Attach a catalog overlay to an installed profile (both `compose <name> add ...` and `compose add <name> ...` are accepted). | Online (Git) unless cached; updates profile composition. |

### Project bindings and launch (`csk project set`, `csk env login`, `csk run`)

| Command | Purpose | Notes |
| --- | --- | --- |
| `csk project set <alias> [--profile NAME\|inherit] [--harness H\|inherit] [--gateway GW\|direct\|inherit \| --backend local:<id>\|inherit]` | Persist project-level defaults for profile, harness, and gateway or local model backend. | `gateway`, `catalog`, and `local-model` are reserved and cannot be used as project aliases. |
| `csk env login [--profile P] [--gateway GW\|direct] [--browser-proxy] <harness>` | Authenticate a vendor CLI inside its isolated managed home (accepts canonical IDs and short aliases). | `--browser-proxy` routes CLI traffic over `:p2` and isolated Chromium over `:p2b` (POSIX `open`/`xdg-open` + `BROWSER` shim for `claude_code` and `opencode`; cross-platform `codex login --device-auth` for `codex_cli`). `csk env login pi` fails closed (`gateway_browser_proxy_unsupported` / `environment_login_unsupported`) because `pi` has no CLI login subcommand. |
| `csk run [project\|path] [--harness H] [--profile P] [--gateway GW\|direct \| --backend local:<id>] [--permissions native\|yolo] [--no-defaults] [--check] [--json] [--non-interactive] [-- <native args...>]` | Validate (`--check`, read-only and offline) or launch a supervised harness session. | `csk run .` and `csk run <path>` match registered projects by canonical physical path. |

### Local model registry (`csk local-model`)

| Command | Purpose | Network / writes |
| --- | --- | --- |
| `csk local-model search [query] [--catalog NAME] [--json]` | Search cached catalogs for model entries. | Offline, read-only. |
| `csk local-model recommend <catalog>/<model> [--json]` | Probe local CPU, RAM, and GPU memory offline and rank quantizations and presets as labeled estimates. | Offline, read-only (zero telemetry). |
| `csk local-model install <catalog>/<model> [--quant Q] [--preset low_mem\|medium_ctx\|max_context] [--fetcher https\|huggingface\|bittorrent\|local_file] [--engine llama.cpp\|strata\|mlx-lm\|vllm\|ollama] [--executable PATH] [--as ID] [--lifecycle managed_shared\|managed_per_session] [--json]` | Download through a confined fetcher into `0700` staging, verify SHA-256 and `curator-model-bundle-sha256/2`, promote to CAS blobs, and register the local model profile. | Online (except `local_file`); writes CAS blobs and `local-models.json`. |
| `csk local-model add <id> --engine <engine> [--weights PATH] [--executable PATH] [--attached-url URL] [--dialect D] [--lifecycle L] [--extra-arg ARG] [--served-model-id NAME] [--ack-attached] [--json]` | Register local weights or an existing loopback/UDS endpoint manually. | Offline; writes `local-models.json`. |
| `csk local-model list [--json]` / `show <id> [--json]` | Inspect registered user and admin-pinned local models. | Offline, read-only. |
| `csk local-model start <id> [--json]` | Start a `managed_shared` local engine explicitly. | Offline; spawns engine on short-path `0700` UDS (POSIX) or loopback (Windows). |
| `csk local-model stop <id> [--force] [--json]` | Stop a `managed_shared` engine. Refuses with `local_model_holders_active` while live sessions hold leases unless `--force` is given. | Offline; drains and stops engine. |
| `csk local-model status [id] [--json]` | Show engine state, live holder count, and Tier 1 containment label. | Offline, read-only. |
| `csk local-model remove <id> [--purge-blobs] [--force] [--json]` | Delete a user local model profile; `--purge-blobs` deletes only CAS blobs unreferenced by all five GC roots. | Offline; updates `local-models.json` and optionally CAS store. |

### Operator configuration (`csk config set`)

| Config key (`csk config set <key> <value>`) | Target file | Effect |
| --- | --- | --- |
| `defaults.harness` | `~/.cocoaskills/config.json` | Interactive operator TTY fallback harness (`claude`, `codex`, `opencode`, `pi`, `muse`, `agy`). |
| `network.route` / `network.gateway` / `network.internal_no_proxy_suffixes` | `~/.cocoaskills/config.json` | Default route (`direct`, `gateway`, `proxy`, `auto`), default gateway name, and top-level PSL-validated no-proxy suffixes. Cannot widen a locked System Policy. |
| `network.allow_local_models` / `network.allowed_model_fetchers` / `network.allowed_model_hosts` / `network.local_file_allowed_roots` / `network.allow_gateway_templates` | `~/.cocoaskills/config.json` | Local model and catalog gateway-template admission settings (list keys accept JSON arrays or comma-separated values). |
| `permissions.allow_destructive_bypass` | `~/.cocoaskills/config.json` | Machine-level opt-in for destructive bypass (`false` by default; lockable by System Policy). |
| `defaults.launch.<harness>.env.<KEY>` / `.args` / `.permissions` / `.allow_destructive_bypass` / `.model` / `.effort` | `~/.cocoaskills/launch-defaults.json` | Global interactive operator launch defaults for one harness. |
| `environments.profiles.<p>.launch_defaults.<harness>.*` | `~/.cocoaskills/launch-defaults.json` | Per-profile interactive operator launch defaults (respects `environments.permissions` locks). |
| `projects.<id>.launch_defaults.<harness>.*` | `~/.cocoaskills/launch-defaults.json` | Per-project interactive operator launch defaults. |

## Zero-touch corporate MDM policy

Organizations distribute machine policy through device management at `/etc/cocoaskills/config.json` on macOS and Linux, or `C:\ProgramData\cocoaskills\config.json` on Windows. On POSIX hosts, `csk` requires both the file and its parent directory to be non-symlinks owned by `root` without world write bits. Once a default system policy file exists on disk, `CSK_SYSTEM_CONFIG` cannot redirect or bypass it.

The schema 3 system policy below enforces hardened posture, locks traffic through `corp-gw`, pins the corporate CA bundle and catalog, and disables unapproved gateway templates and local models. Note that `hardened` posture refuses Tier 1 cooperative loopback Desktop GUI gateways (`gateway_gui_unsupported`); organizations authorizing managed Desktop GUI hosts omit `security_posture` for standard mode (only `"hardened"` is valid when specifying `security_posture` in schema 3). Schema 3 (`system-config-v3.schema.json`) also supports locking `network.gateways`, `network.gateway_aliases`, and `network.internal_no_proxy_suffixes`:

```json
{
  "schema_version": 3,
  "security_posture": "hardened",
  "allowed_sources": [
    "git.corp.example/ai/*",
    "git.corp.example/platform/*"
  ],
  "locked": [
    "security_posture",
    "allowed_sources",
    "catalogs",
    "environments.permissions",
    "permissions.allow_destructive_bypass",
    "network.route",
    "network.gateway",
    "network.allowed_gateway_origins",
    "network.sensitive_egress",
    "network.allow_local_models",
    "network.allowed_model_fetchers",
    "network.allowed_model_hosts",
    "network.allow_gateway_templates"
  ],
  "environments": {
    "permissions": {
      "backend-work": "native"
    }
  },
  "permissions": {
    "allow_destructive_bypass": false
  },
  "catalogs": {
    "corp": {
      "url": "https://git.corp.example/ai/catalog.git",
      "allow_gateway_templates": false
    }
  },
  "network": {
    "route": "gateway",
    "gateway": "corp-gw",
    "allowed_gateway_origins": [
      "https://gateway.corp.example"
    ],
    "sensitive_egress": true,
    "allow_local_models": false,
    "allowed_model_fetchers": [
      "https"
    ],
    "allowed_model_hosts": [
      "models.corp.example"
    ],
    "allow_gateway_templates": false,
    "gateways": {
      "corp-gw": {
        "url": "https://gateway.corp.example",
        "auth": {
          "mode": "oauth_device",
          "issuer": "https://idp.corp.example/oauth2/default",
          "client_id": "csk-gateway-cli",
          "scopes": [
            "openid",
            "gateway:invoke"
          ],
          "inject_header": "X-Corp-Gateway-Auth",
          "inject_prefix": "Bearer "
        },
        "extra_headers": {
          "X-Corp-Zone": "restricted"
        },
        "provider_prefixes": {
          "anthropic": "/v1/anthropic",
          "openai": "/v1/openai"
        },
        "blocked_agent_path_prefixes": [
          "/admin",
          "/oauth2"
        ],
        "ca_bundle_path": "/etc/ssl/certs/corp-ca.pem",
        "health_probe": {
          "path": "/health",
          "field": "zone",
          "expected_zone": "restricted"
        },
        "connect_relay": {
          "broker_url": "https://connect-broker.corp.example",
          "auth_username": "csk-relay",
          "zone_header": "X-Corp-Zone",
          "zone_value": "restricted",
          "require_zone_echo": true,
          "login_allowed_hosts": [
            "idp.corp.example",
            "auth.anthropic.com",
            "auth.openai.com"
          ],
          "run_allowed_hosts": [
            "git.corp.example"
          ],
          "blocked_hosts": [
            "api.anthropic.com",
            "api.openai.com"
          ],
          "gui_connect_allowed_hosts": [
            "claude.ai",
            "api.anthropic.com",
            "chatgpt.com",
            "api.openai.com"
          ],
          "internal_no_proxy_suffixes": [
            "internal.corp.example"
          ],
          "unlisted_hosts": "refuse"
        }
      }
    }
  }
}
```

With this file deployed by MDM, an employee opens a terminal without configuring URLs, CA paths, or proxy variables manually. Any attempt to pass `--gateway direct`, set `network.route=direct`, override `network.allow_local_models`, or enable `allow_destructive_bypass` exits with code `3` (`policy_widening_forbidden`).

## Step-by-step walkthroughs

The three walkthroughs below cover daily corporate gateway work, hardware-aware local model sharing, and interactive personal launch defaults.

### Example 1: Corporate gateway, profile composition, and multi-terminal daily workflow

This walkthrough sets up a corporate catalog, authenticates with a corporate gateway, composes a team overlay onto a base profile, binds a project repository, and runs multiple terminals concurrently.

1. Register the corporate Git catalog (skip this step when MDM already provides `catalogs.corp` in `/etc/cocoaskills/config.json`):

   ```bash
   csk catalog add corp https://git.corp.example/ai/catalog.git
   csk catalog show corp
   ```

   `csk catalog add` fetches root `catalog.json` through zero-hook Git admission and caches the verified snapshot under `~/.cocoaskills/catalogs/corp/`. `csk catalog show` prints the cached profiles, overlays, skills, gateway templates, and models offline.

2. Authenticate with the corporate gateway using OAuth 2.0 Device Flow:

   ```bash
   csk gateway login corp-gw
   csk gateway status corp-gw --online
   ```

   `csk gateway login` prompts you to complete browser verification at `https://idp.corp.example/...`, stores the OAuth session in your OS Keychain under its canonical JCS slot, records the `.epoch` generation, and verifies `health_probe`. `csk gateway status --online` confirms the active zone (`restricted`).

3. Install a base profile from the catalog and compose a team overlay:

   ```bash
   csk profile install corp/backend-base --as backend-work --bind-gateway primary=corp-gw
   csk profile compose backend-work add corp/security-overlay --weight 20
   ```

   `csk profile install` resolves the profile's declared `gateway_slot` (`primary`) in live-system-first order: live System Policy lock and `allowed_gateway_origins[]` first, then any existing consumer receipt in `state/catalog-bindings.json`, then `--bind-gateway` or a local `csk gateway alias`, then digest-confirmed template admission (`--confirm-gateway-digest sha256:<hex64>`), failing closed with `gateway_slot_unbound` if a required slot remains unresolved. `csk profile compose` layers `corp/security-overlay` onto `backend-work` at weight `20`.

4. Register the project repository and save its defaults:

   ```bash
   csk project add api ~/work/api
   csk project set api --profile backend-work --harness claude --gateway corp-gw
   ```

   `csk project set` records `default_profile`, `default_harness`, and `gateway` on project `api` in `~/.cocoaskills/config.json`.

5. If your harness requires a vendor OAuth login inside the managed home, authenticate through the gateway's isolated browser proxy:

   ```bash
   csk env login --browser-proxy --gateway corp-gw --profile backend-work claude_code
   ```

   `csk env login --browser-proxy` starts `:p2` for the CLI and a bounded-TTL `:p2b` proxy restricted to `login_allowed_hosts[]` for an isolated Chromium window, then closes `:p2b` as soon as login exits. For Codex CLI, `csk env login --browser-proxy --gateway corp-gw --profile backend-work codex_cli` uses `codex login --device-auth` across macOS, Linux, and Windows without launching a browser. (`csk env login pi` is refused fail-closed because `pi` has no CLI login subcommand.)

6. Validate the launch plan offline before opening sessions:

   ```bash
   csk run api --check
   ```

   `csk run --check` performs zero network calls and writes zero files; it confirms the effective gateway, profile, harness, and permissions (`native`).

7. Open two parallel terminals in the same repository (canonical physical path matching resolves `.` to `api`):

   ```bash
   # Terminal 1: uses project defaults (claude + backend-work + corp-gw)
   cd ~/work/api
   csk run .

   # Terminal 2: same repo and gateway, switched to Codex CLI
   cd ~/work/api
   csk run . --harness codex
   ```

   Each terminal runs its own ephemeral `:p1` reverse proxy, `:p2` CONNECT relay, and CSPRNG capability tokens while sharing the single OS Keychain custody slot. When the catalog later updates its gateway template, `csk catalog update corp` reports drift without modifying your active `corp-gw` configuration; inspect and apply changes explicitly with `csk gateway sync corp-gw --dry-run` followed by `csk gateway sync corp-gw --confirm-gateway-digest sha256:<hex64>`.

### Example 2: Hardware-aware local model catalog and multi-harness VRAM sharing

This walkthrough discovers a model that fits host memory, downloads verified weights into the content-addressed store (CAS), starts a shared `llama.cpp` server on a short-path `0700` Unix domain socket, and shares VRAM across multiple harnesses.

When `network.sensitive_egress` is `true` or System Policy locks `network.route = "gateway"`, `allow_local_models` defaults to `false`. Under those policies, local models require an explicit System Policy grant (`network.allow_local_models = true`) and admit only admin-pinned engines; user `attached` or `custom` forwarders are refused with `policy_widening_forbidden`. Local model sessions carry the Tier 1 label `"no cloud model fallback (cooperative)"` because `csk` scrubs cloud credentials and redirects harness endpoints without kernel network-namespace enforcement.

1. Search the cached catalog and rank model variants offline against host hardware:

   ```bash
   csk local-model search qwen
   csk local-model recommend corp/qwen-coder-32b
   ```

   `csk local-model recommend` probes local CPU cores, system RAM, and GPU or unified memory with zero network calls and zero telemetry. It prints ranked quantizations (`q4_k_m`, `q8_0`) and closed launch presets (`low_mem`, `medium_ctx`, `max_context`) labeled explicitly as memory estimates.

2. Install the chosen variant into the local CAS model store:

   ```bash
   csk local-model install corp/qwen-coder-32b \
     --quant q4_k_m \
     --preset medium_ctx \
     --fetcher https \
     --engine llama.cpp \
     --lifecycle managed_shared \
     --as coder-local
   ```

   `csk` downloads weights through the confined `https` fetcher (validating `allowed_model_hosts` and blocking private-IP redirects on every hop) into a `0700` staging directory, verifies exact byte length, individual file SHA-256 digests, and the UTF-8-sorted `curator-model-bundle-sha256/2` manifest digest, then promotes blobs atomically to `~/.cocoaskills/models/blobs/sha256/<hex64>`. Other confined fetchers include `huggingface` (pinned commit with cross-origin Bearer stripping), `local_file` (confined to `local_file_allowed_roots[]` with `O_NOFOLLOW`), and opt-in hardened `bittorrent` via `aria2c` (refused under `sensitive_egress=true`, requiring allowlisted `https://` trackers, rejecting WebSeed `ws`/`xs`/`as` and `url-list`/`httpseeds` fields, and disabling DHT, PEX, LPD, RPC, and seeding).

   Catalog launch presets use a closed typed schema (`ctx_size`, `gpu_layers`, `temperature_milli`, `flash_attn` in `on`/`off`/`auto`) compiled to fixed engine arguments with zero `shell=True`; catalog presets cannot supply `executable` or arbitrary `extra_args`. Supported engines are `llama.cpp`, `strata`, `mlx-lm`, `vllm`, and `ollama`.

3. Start the shared engine (or let the first `csk run --backend local:coder-local` start it on demand):

   ```bash
   csk local-model start coder-local
   csk local-model status coder-local
   ```

   For `llama.cpp`, `csk` compiles a hardened `llama-server` command appending `--model`, `--host`, `--api-key-file` (`0600`), `--offline`, `--no-webui`, `--no-slots`, and `--alias` last, scrubbing all `LLAMA_ARG_*`, `LLAMA_API_KEY`, `DYLD_*`, and `LD_*` variables. On POSIX, `llama-server` binds a short-path `0700` Unix domain socket (`<= 96` UTF-8 bytes, for example `~/.cocoaskills/r/<12hex>.sock`, falling back to a per-UID owner-verified `0700` `/tmp/csk-r-<uid>/<12hex>.sock` when `$HOME` is long); on Windows, it binds `127.0.0.1:<ephemeral>` with `--api-key-file`. In `hardened` posture, `csk` verifies every symlink hop and copies the engine binary plus transitive shared-library closure into `~/.cocoaskills/models/closures/<sha256>/` before launch.

4. Bind a project or launch multiple harnesses against the same loaded VRAM weights:

   ```bash
   # Optional: set as project default backend
   csk project set api --backend local:coder-local

   # Terminal 1: Claude Code (anthropic dialect via X-Csk-Cap loopback guard -> UDS)
   csk run api --harness claude

   # Terminal 2: Codex CLI (requires openai_responses dialect)
   csk run api --harness codex

   # Terminal 3: pi CLI sharing the exact same managed_shared engine
   csk run api --harness pi
   ```

   Each session acquires a kernel-incarnation holder lease under `~/.cocoaskills/locks/local-models/coder-local.lock` and connects through a per-session `X-Csk-Cap` loopback proxy that injects the engine API key without exposing it to the harness. All cloud credentials and proxy variables are scrubbed from the child environment.

5. Inspect active holders and stop or remove the model cleanly:

   ```bash
   csk local-model status coder-local
   csk local-model stop coder-local
   csk local-model remove coder-local --purge-blobs
   ```

   `csk local-model stop` refuses with `local_model_holders_active` while any session holds a live lease unless you pass `--force`. `csk local-model remove --purge-blobs` deletes only CAS blobs unreferenced by all five garbage-collection roots: installed local model profiles, active `managed_shared` engine leases, active `managed_per_session` records, in-progress staging directories, and pending publication journals.

### Example 3: Interactive-only personal launch defaults (`launch-defaults.json` v2) and `allow_destructive_bypass`

Personal launch defaults live in a single canonical file, `~/.cocoaskills/launch-defaults.json` (schema v2), covering global defaults, per-profile overrides, and per-project overrides across the six canonical harness IDs (`claude_code`, `codex_cli`, `opencode`, `pi`, `muse`, `antigravity`). Legacy `extensions.claude_env` in `config.json` remains a read-only deprecated fallback and triggers a `legacy_claude_env` warning in `csk doctor`.

`csk` applies `launch-defaults.json` and `defaults.harness` (project, global `defaults.harness`, and single-harness inference) only when `owner == "operator"` and the session runs in an interactive TTY. When `--non-interactive` is passed, when `stdin`/`stdout`/`stderr` is not a TTY, when CI variables (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL`, `CSK_HEADLESS`) are set, or when a hosted station launches a turn, `csk` ignores personal defaults completely and refuses missing selectors with `missing_required_selector`.

1. Configure your interactive harness default, safe environment variables, and allowlisted tail flags:

   ```bash
   csk config set defaults.harness claude
   csk config set defaults.launch.claude.env.BASH_MAX_OUTPUT_LENGTH 32768
   csk config set defaults.launch.claude.env.DISABLE_TELEMETRY 1
   csk config set defaults.launch.claude.args '["--verbose"]'
   ```

   CLI short names such as `claude` normalize to `claude_code` in `launch-defaults.json`. `env` accepts only safe non-reserved variables (rejecting `CLAUDE_*`, loader, CA, proxy, route, and credential variables with `env_reserved_name`); `args` passes through the harness's closed tail-flag allowlist and native-argument guards.

2. Configure a disposable sandbox profile with `yolo` permissions (and optionally explicit destructive bypass):

   ```bash
   csk config set environments.profiles.sandbox.launch_defaults.claude.permissions yolo
   csk config set environments.profiles.sandbox.launch_defaults.claude.env.MAX_THINKING_TOKENS 16000
   ```

   In `~/.cocoaskills/launch-defaults.json`, CLI permission mode `native` is stored as `"prompt"` and `yolo` is stored as `"bypass"`. Setting `yolo` never enables `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS=1` on its own.

3. Opt into `allow_destructive_bypass` only on machines where System Policy does not lock `permissions.allow_destructive_bypass` to `false` or `environments.permissions.<profile>` to `native`:

   ```bash
   csk config set permissions.allow_destructive_bypass true
   csk config set environments.profiles.sandbox.launch_defaults.claude.allow_destructive_bypass true
   ```

   The resulting `~/.cocoaskills/launch-defaults.json` has this canonical schema v2 shape:

   ```json
   {
     "schema_version": 2,
     "defaults": {
       "claude_code": {
         "env": {
           "BASH_MAX_OUTPUT_LENGTH": "32768",
           "DISABLE_TELEMETRY": "1"
         },
         "args": [
           "--verbose"
         ]
       }
     },
     "profiles": {
       "sandbox": {
         "claude_code": {
           "permissions": "bypass",
           "allow_destructive_bypass": true,
           "env": {
             "MAX_THINKING_TOKENS": "16000"
           }
         }
       }
     },
     "projects": {}
   }
   ```

   `csk` exports `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS=1` only when all four conditions hold at launch time: effective permissions equal `yolo`, both machine policy and profile launch defaults explicitly enable `allow_destructive_bypass: true`, the session is an interactive operator TTY, and the target Claude Code build qualifies. Whenever permissions are locked to `native` or destructive bypass is unapproved, `csk` refuses explicit attempts with `policy_widening_forbidden` and scrubs ambient `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS` from the child environment even in `direct` mode.

4. Verify interactive versus non-interactive behavior offline:

   ```bash
   # Interactive TTY: applies launch-defaults.json
   csk run --profile sandbox --check

   # Skip personal defaults for one invocation (System Policy locks still apply)
   csk run --profile sandbox --harness claude --no-defaults --check

   # Non-interactive / CI: ignores launch-defaults.json and defaults.harness
   csk run --non-interactive --profile sandbox --harness claude --check
   ```

   Passing `--no-defaults` skips `~/.cocoaskills/launch-defaults.json` while keeping every System Policy floor intact. Passing `--non-interactive` omits personal defaults and keeps safe `native` permissions unless explicitly overridden where policy allows.

## Managed Desktop GUI hosts

CocoaSkills supports three managed Desktop GUI station hosts on macOS and Linux: `claude-desktop` (`claude_code`), `codex-desktop` (`codex_cli`), and `opencode-desktop` (`opencode`). GUI stations bind a dedicated profile home, direct-spawn singleton PID and executable identity verification (`authority/gui-holder`), and a pre-created, symlink-verified `0700` `userData` directory under `hosts/<host>/<profile>`. Windows Desktop GUI stations are currently gated fail-closed (`gui_host_platform_unsupported`) until Windows station IPC and home-lease support lands.

### Tier 1 containment framing and qualification gate

When a managed gateway is active, GUI stations acquire a fenced `gateway_sidecar` (`:p1` plus a GUI-mode `:p2` CONNECT relay) and report the explicit containment label `tier1-cooperative-loopback-uid`. Because Electron and Chromium desktop apps do not accept per-request custom proxy auth headers on every internal socket, `:p2` verifies the connecting local loopback socket's owning UID via OS kernel APIs (`net.inet.tcp.pcblist_n` on macOS, `NETLINK_SOCK_DIAG` on Linux, `GetExtendedTcpTable` on Windows). This is Tier 1 cooperative same-user containment, not a kernel network namespace or mutual-TLS loopback boundary.

Before launching any GUI host under an active gateway, `csk` verifies five prerequisites and fails closed with `gateway_gui_unsupported` (or `gateway_harness_build_unqualified` on an unqualified app build) if any is absent:

1. Security posture is NOT `hardened`: Tier 1 cooperative loopback `peer_uid` containment is refused fail-closed under `hardened` posture (`gateway_gui_unsupported`); managed Desktop GUI gateway routing requires `permissive` (default/standard) posture.
2. The gateway's `connect_relay` declares a non-empty dedicated `gui_connect_allowed_hosts[]` list (kept strictly separate from CLI `blocked_hosts[]` so CLI inference blocking stays intact while Desktop hosts reach qualified web/app origins).
3. The CONNECT broker carries zone or DLP qualification (`zone_header`, `zone_value`, and `require_zone_echo: true`).
4. Host-specific `:p1` provider prefixes are declared (`codex-desktop`, `opencode-desktop`) and the installed host binary passes per-build version qualification (`claude-desktop`, `codex-desktop`, and `opencode-desktop 1.18.30`).
5. OS-API loopback peer-UID lookup succeeds on the current host.

### Per-host desktop protections

All three GUI hosts receive Chromium proxy flags `--proxy-server=http://127.0.0.1:<p2>` and `--proxy-bypass-list=127.0.0.1;localhost;[::1]` so local OAuth callbacks stay reachable without disabling loopback routing. Whenever a managed GUI host exits, relaunches unrouted (including outside `userData`), or times out on `stop()`, `csk` records the violation and actively revokes the gateway sidecar fail-closed.

- **`claude-desktop` (`claude_code`):** Routes through `:p2` restricted to `gui_connect_allowed_hosts[]`, sets `NODE_USE_ENV_PROXY=1`, receives the `0600` combined OS+corporate CA bundle (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `CODEX_CA_CERTIFICATE`), and receives `NODE_EXTRA_CA_CERTS` pointing strictly to the corporate CA chain file (`ca_bundle_path`).
- **`codex-desktop` (`codex_cli`):** Wires loopback `:p1` (`env_http_headers` + `CSK_GATEWAY_CAP`, WAL `0600` `CODEX_HOME/config.toml` stripping foreign providers and `oss_provider`, with cross-surface crash recovery back to baseline) and `:p2` (`gui_connect_allowed_hosts[]`), pins `CODEX_ELECTRON_USER_DATA_PATH` to the verified `0700` `userData` directory, pins proxy variables via a `csk-login-shell` wrapper that strips leading `-l`/`-i`/`-ilc`/`-lic`/`--login`/`--interactive` flags while preserving post-`-c`/`--` arguments verbatim, and verifies live singleton identity so an unrouted post-update relaunch or clean exit is detected and immediately revokes the sidecar (`gateway_gui_relaunch_unrouted` / `gui_process_exited`).
- **`opencode-desktop` (`opencode`):** Injects merged `OPENCODE_CONFIG_CONTENT` with isolated `XDG_DATA_HOME`, routes through `:p2`, enforces the qualified `1.18.30` build and repo provider gate, and verifies that spawned utility/server child processes inherit the managed environment and proxy settings.

### Linux corporate CA trust (`~/.pki/nssdb`)

On Linux, Chromium and Electron read the user NSS database (`~/.pki/nssdb`) in addition to `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS`. When a gateway configures `ca_bundle_path` on Linux, import the corporate root CA into NSS once per user before launching a managed Desktop GUI host:

```bash
mkdir -p "$HOME/.pki/nssdb"
certutil -d "sql:$HOME/.pki/nssdb" -A -t "C,," -n "csk-gateway-ca" -i /etc/ssl/certs/corp-ca.pem
certutil -d "sql:$HOME/.pki/nssdb" -L
```

`certutil -L` lists `csk-gateway-ca` with trust flags `C,,`. `csk` never mutates `~/.pki/nssdb` automatically; it exposes this `certutil` command in `GuiGatewayQualification.nss_ca_hint` and `station status` metadata (`gui.nss_ca_hint`) when a Linux GUI station uses a gateway with `ca_bundle_path`.

## Troubleshooting and offline verification

All diagnostic commands below are read-only and offline by default (zero network calls and zero config writes):

```bash
csk doctor --all
csk gateway status
csk local-model status
csk config effective
csk run <project-or-path> --check
```

`csk doctor` reports `gateways` (config validity, `.epoch`, expiration, storage tier), `catalogs` (snapshot presence, template policy, and drifted gateways), `local_models` (policy allowance, Tier 1 label, engine state, and live holder counts), and `legacy_claude_env` (deprecated `extensions.claude_env` migration warning). Add `--json` to any of these commands for machine-readable output, or `csk gateway status --online` to run a live zone health probe.

### Common refusal codes

| Machine error code | Exit code | Cause | Remedy |
| --- | ---: | --- | --- |
| `policy_widening_forbidden` | `3` | Command attempted to bypass a locked System Policy setting (`network.route`, `network.gateway`, `environments.permissions`, `permissions.allow_destructive_bypass`, or `allow_local_models`). | Run under the locked policy, or ask the device administrator to update `/etc/cocoaskills/config.json`. |
| `network_route_conflict` | `3` | Requested `direct` route under `sensitive_egress`, declared an unmapped external provider URL in a profile, requested a managed route variable from a profile, or project `opencode.json` / `.opencode/opencode.json*` defined `provider` or `providers` (`repo_provider_override_forbidden`). | Use an allowed gateway (`--gateway <name>`), map the provider in `provider_prefixes`, or remove conflicting route or repo-local provider overrides. |
| `gateway_login_required` | `1` | No valid or non-revoked OAuth custody session is stored for the target gateway. | Authenticate with `csk gateway login <name>` before starting the session. |
| `gateway_upstream_unreachable` / `local_model_unavailable` | `1` | Upstream gateway/broker or local inference engine could not be reached or failed health checks. | Check network/proxy connectivity or run `csk gateway status --online` / `csk local-model status`. |
| `gateway_keychain_locked` | `1` | OS Keychain rejected non-interactive unlock (`errSecInteractionNotAllowed`). | Unlock the login Keychain, then rerun `csk gateway login`. |
| `gateway_account_changed` | `3` | Refreshed token returned a different `sub`, `issuer`, `audience`, or narrower `scopes` than bound at login. | Run `csk gateway logout` and re-authenticate with `csk gateway login`. |
| `gateway_harness_build_unqualified` | `3` | OpenCode CLI/Desktop (`1.18.30`) or Desktop GUI (`claude-desktop`, `codex-desktop`) binary under active gateway is not a qualified build. | Install a qualified build for gateway mode, or use `direct` mode where policy permits. |
| `gateway_harness_unsupported` / `gateway_dialect_unsupported` | `3` | Target harness (`muse`, or `agy` without a matching gateway dialect prefix) has no qualified gateway adapter. | Use a qualified harness (`claude`, `codex`, `opencode 1.18.30`, `pi`) or configure the required dialect prefix. |
| `gateway_browser_proxy_unsupported` | `3` | Host OS or harness lacks a qualified no-system-browser login path or child-PID socket inspection (including `csk env login pi`, because `pi` has no CLI login subcommand). | Use `codex_cli` (`--device-auth`), use a qualified POSIX host with isolated Chromium for `claude_code`/`opencode`, or configure `pi` credentials via its supported gateway/env flow. |
| `gateway_gui_unsupported` | `3` | Security posture is `hardened` (Tier 1 cooperative loopback `peer_uid` is refused in `hardened`), or the active gateway lacks `gui_connect_allowed_hosts[]`, broker zone qualification, required `:p1` provider prefixes, or OS-API peer-UID verification. | Use `permissive` (default) posture where policy permits, and add qualified `gui_connect_allowed_hosts[]`, broker zone settings, and required provider prefixes to the gateway profile. |
| `gui_host_platform_unsupported` | `3` | Managed Desktop GUI stations were invoked on an unsupported platform (Windows GUI stations are gated until Windows station IPC/home lands). | Run managed Desktop GUI stations on macOS or Linux. |
| `gateway_gui_relaunch_unrouted` / `gateway_gui_utility_unrouted` | `3` | Managed Desktop GUI host relaunched outside managed routing or spawned an unrouted utility child process (sidecar actively revoked). | Stop and relaunch the GUI station through `csk station up`. |
| `gateway_slot_unbound` | `3` | Profile requires a `gateway_slot` that could not be resolved from System Policy, receipts, `--bind-gateway`, aliases, or confirmed template. | Pass `--bind-gateway <slot>=<gateway>` or confirm the template digest with `--confirm-gateway-digest`. |
| `env_reserved_name` | `3` | CLI `--env` or `launch-defaults.json` attempted to set a reserved proxy, route, CA, loader, credential, or `CLAUDE_*` variable. | Remove the reserved variable; use `csk gateway` or `csk config set` for managed routing. |
| `missing_required_selector` | `2` | Non-interactive or headless `csk run` omitted `--harness` (personal `defaults.harness` is ignored outside an interactive operator TTY). | Pass `--harness <claude\|codex\|opencode\|pi\|muse\|agy>` explicitly. |
| `local_model_holders_active` | `4` | `csk local-model stop` called while live sessions hold leases on a `managed_shared` engine (error message lists active holder PIDs). | Close active sessions first, or pass `--force` to terminate immediately. |
| `local_model_arg_forbidden` | `3` | `operator_extra_args[]` used under `hardened`/`sensitive_egress`, or contained a disallowed engine flag. | Remove `operator_extra_args[]` and select a closed launch preset (`low_mem`, `medium_ctx`, `max_context`). |
| `model_fetcher_disallowed` / `model_fetcher_tracker_required` | `3` | Requested fetcher is disabled by policy (for example `bittorrent` under `sensitive_egress=true`), used WebSeed params, or omitted an allowlisted `https://` tracker. | Select an allowed fetcher (`https`, `huggingface`, `local_file`) or supply an allowlisted `https://` tracker. |
