"""CLI subcommands for ``csk gateway`` (add, list, show, alias, sync, remove, login, logout, set-secret, start, stop, status, usage).

Design invariants:
- ``list``, ``show``, and ``status`` (without ``--online``) are strictly offline and read-only
  (0 network calls, 0 file/lock/config writes).
- Zero secrets are accepted in CLI flags, printed to stdout/stderr, or emitted in ``--json``.
- ``remove`` and ``sync`` refuse ``policy_widening_forbidden`` on system-locked gateways, and
  bump ``.epoch`` tombstones BEFORE OS Keychain cleanup.
- All user-controlled text rendered for humans is escaped via ``terminal_text()``.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

from . import catalog, config, gateway_chain, gateway_ledger, gateway_pool, identifiers, protocol_json, usage_errors
from .exit_codes import EXIT_OK, is_non_interactive
from .gateway_auth import (
    DeviceCodePrompt,
    GatewayAuthError,
    GatewayLock,
    login_device_flow_sync,
    logout_gateway,
    verify_health_probe_sync,
)
from .gateway_config import (
    DEFAULT_AUTH_HEADER,
    DEFAULT_AUTH_PREFIX,
    GatewayConfigError,
    GatewayProfile,
    capture_host_proxy_url,
    check_allowed_origins,
    enforce_min_custody_tier,
    load_gateway_chains_from_config,
    load_gateways_from_config,
    parse_gateway_profile,
    resolve_gateway_reference,
    validate_gateway_layer,
    validate_path_prefix,
)
from .gateway_keychain import (
    CUSTODY_TIER_TIER1_SAME_UID,
    GatewayCredentialStore,
    GatewayKeychainError,
    jcs_canonicalize,
    slot_key_for_gateway,
)
from .locking import ManagerHomeLock
from .terminal import terminal_text

GATEWAY_SECRET_FLAG_REFUSED_MESSAGE = f"unexpected option string: {usage_errors.VALUE_NOT_SHOWN}"


class _RefuseGatewaySecretFlag(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        del namespace, values, option_string
        parser.error(GATEWAY_SECRET_FLAG_REFUSED_MESSAGE)


def register_gateway(subparsers: Any) -> None:
    """Register the ``csk gateway`` subcommand group on the root CLI parser."""
    gw = subparsers.add_parser(
        "gateway",
        help="Manage authenticated network gateways and credential custody.",
    )
    ops = gw.add_subparsers(dest="gateway_command", required=True)

    # csk gateway add
    add = ops.add_parser("add", help="Add or update a user-configured network gateway.")
    add.add_argument("name", help="portable gateway identifier")
    add.add_argument("--url", default=None, help="gateway HTTPS base URL (no trailing slash)")
    add.add_argument("--from-file", default=None, metavar="PATH", help="load gateway JSON definition from file")
    add.add_argument(
        "--auth-mode",
        choices=("oauth_device", "static_secret", "none"),
        default=None,
        help="gateway authentication mode",
    )
    add.add_argument(
        "--swap-mode",
        choices=("passthrough", "brokered_placeholder"),
        default=None,
        help="credential swap mode (passthrough or brokered_placeholder)",
    )
    add.add_argument(
        "--driver",
        choices=("managed-gateway", "static-secret-gateway", "policy-proxy"),
        default=None,
        help="gateway driver",
    )
    add.add_argument("--issuer", default=None, help="OAuth/OIDC HTTPS issuer URL")
    add.add_argument("--client-id", default=None, help="OAuth public client identifier")
    add.add_argument("--device-endpoint", default=None, help="explicit RFC 8628 device authorization endpoint")
    add.add_argument("--token-endpoint", default=None, help="explicit OAuth token endpoint")
    add.add_argument("--audience", default=None, help="OAuth token audience")
    add.add_argument("--scope", dest="scopes", action="append", default=[], help="OAuth scope (repeatable)")
    add.add_argument(
        "--auth-header",
        "--inject-header",
        dest="auth_header",
        default=None,
        help=f"corporate auth injection header (default: {DEFAULT_AUTH_HEADER})",
    )
    add.add_argument(
        "--auth-prefix",
        "--inject-prefix",
        dest="auth_prefix",
        default=None,
        help=f"corporate auth value prefix (default: {DEFAULT_AUTH_PREFIX!r})",
    )
    add.add_argument(
        "--extra-header",
        dest="extra_headers",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="static non-secret header to inject upstream (repeatable)",
    )
    add.add_argument(
        "--provider-prefix",
        dest="provider_prefixes",
        action="append",
        default=[],
        metavar="PROVIDER=/PREFIX",
        help="allowlisted full-segment provider path prefix (repeatable)",
    )
    add.add_argument(
        "--blocked-path-prefix",
        dest="blocked_path_prefixes",
        action="append",
        default=[],
        metavar="/PREFIX",
        help="full-segment path prefix blocked for agent traffic (repeatable)",
    )
    add.add_argument(
        "--ca-bundle",
        "--ca-bundle-path",
        dest="ca_bundle",
        default=None,
        metavar="PATH",
        help="absolute path to corporate PEM CA bundle",
    )
    add.add_argument("--upstream-proxy", default=None, metavar="URL", help="explicit upstream HTTP(S) proxy URL")
    add.add_argument("--alias", dest="aliases", action="append", default=[], help="gateway alias (repeatable)")
    add.add_argument("--health-probe-path", default=None, help="zone health probe path (e.g. /health)")
    add.add_argument("--health-probe-field", default=None, help="JSON field checked by health probe (default: zone)")
    add.add_argument("--health-probe-zone", default=None, help="expected zone value returned by health probe")
    add.add_argument("--broker-url", default=None, help="CONNECT relay HTTPS broker URL (no trailing slash)")
    add.add_argument("--broker-username", default=None, help="neutral CONNECT broker Basic auth username")
    add.add_argument("--zone-header", default=None, help="CONNECT relay zone header name")
    add.add_argument("--zone-value", default=None, help="CONNECT relay zone header value")
    add.add_argument(
        "--require-zone-echo",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="require CONNECT broker to echo zone_header verbatim",
    )
    add.add_argument("--login-allowed-host", dest="login_allowed_hosts", action="append", default=[])
    add.add_argument("--run-allowed-host", dest="run_allowed_hosts", action="append", default=[])
    add.add_argument("--blocked-host", dest="blocked_hosts", action="append", default=[])
    add.add_argument("--gui-connect-allowed-host", dest="gui_connect_allowed_hosts", action="append", default=[])
    add.add_argument("--no-proxy-suffix", dest="no_proxy_suffixes", action="append", default=[])
    add.add_argument("--unlisted-hosts", choices=("upstream", "refuse"), default=None)
    add.add_argument("--set-default", action="store_true", help="set network.gateway to this gateway")
    add.add_argument("--json", action="store_true", help="print machine-readable JSON")
    for forbidden in (
        "--token",
        "--access-token",
        "--refresh-token",
        "--secret",
        "--password",
        "--api-key",
        "--client-secret",
    ):
        add.add_argument(forbidden, action=_RefuseGatewaySecretFlag, nargs="?", help=argparse.SUPPRESS)

    # csk gateway list
    lst = ops.add_parser("list", help="List configured gateways (offline, read-only).")
    lst.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway show
    show = ops.add_parser("show", help="Show one gateway configuration and offline custody metadata (read-only).")
    show.add_argument("name", help="gateway name or alias")
    show.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway alias <name> <slot> [--remove]
    al = ops.add_parser("alias", help="Manage gateway aliases.")
    al.add_argument("name", help="gateway name (or alias name with --remove)")
    al.add_argument("slot", nargs="?", default=None, help="alias/slot name (omit with single-arg --remove)")
    al.add_argument("--remove", action="store_true", help="remove the specified alias")
    al.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway sync
    sync = ops.add_parser("sync", help="Synchronize a non-locked gateway definition.")
    sync.add_argument("name", nargs="?", default=None, help="gateway name or alias (default: all non-locked gateways)")
    sync.add_argument("--from-file", default=None, metavar="PATH", help="updated gateway JSON definition file")
    sync.add_argument(
        "--confirm-gateway-digest",
        "--confirm-digest",
        dest="confirm_gateway_digest",
        default=None,
        metavar="SHA256",
        help="expected SHA-256 digest (sha256:<hex64>) of updated gateway definition",
    )
    sync.add_argument("--dry-run", action="store_true", help="inspect drift without modifying configuration or custody")
    sync.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway remove
    rem = ops.add_parser("remove", help="Revoke custody and remove a user-configured gateway.")
    rem.add_argument("name", help="gateway name or alias")
    rem.add_argument(
        "--force",
        action="store_true",
        help="remove gateway even if referenced by network.gateway, projects, or gateway_bindings",
    )
    rem.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway login
    login = ops.add_parser("login", help="Authenticate with a gateway using OAuth 2.0 Device Flow.")
    login.add_argument("name", nargs="?", default=None, help="gateway name or alias (defaults to network.gateway)")
    login.add_argument("--timeout", default=None, metavar="SECONDS", help="maximum wait time for authorization")
    login.add_argument(
        "--no-browser",
        action="store_true",
        help="print verification URL and user code only without opening a browser",
    )
    login.add_argument("--json", action="store_true", help="print machine-readable JSON")
    for forbidden in (
        "--token",
        "--access-token",
        "--refresh-token",
        "--secret",
        "--password",
        "--api-key",
        "--client-secret",
    ):
        login.add_argument(forbidden, action=_RefuseGatewaySecretFlag, nargs="?", help=argparse.SUPPRESS)

    # csk gateway logout
    logout = ops.add_parser("logout", help="Revoke gateway custody (.epoch tombstone + Keychain delete).")
    logout.add_argument("name", nargs="?", default=None, help="gateway name or alias (defaults to network.gateway)")
    logout.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway set-secret
    set_sec = ops.add_parser(
        "set-secret",
        help="Store or rotate a static secret in the OS secret store (interactive TTY or --stdin only).",
    )
    set_sec.add_argument("name", help="gateway name or alias")
    set_sec.add_argument(
        "--stdin",
        action="store_true",
        help="read the secret from stdin instead of an interactive terminal prompt",
    )
    set_sec.add_argument(
        "--prefix",
        default=None,
        metavar="/PREFIX",
        help="optional provider path prefix or secret key to bind this secret to",
    )
    set_sec.add_argument("--json", action="store_true", help="print machine-readable JSON")
    for forbidden in (
        "--token",
        "--access-token",
        "--refresh-token",
        "--secret",
        "--password",
        "--api-key",
        "--client-secret",
        "--value",
    ):
        set_sec.add_argument(forbidden, action=_RefuseGatewaySecretFlag, nargs="?", help=argparse.SUPPRESS)

    # csk gateway start
    start = ops.add_parser("start", help="Start a fenced shared_pool sidecar for a gateway or chain.")
    start.add_argument("name", help="gateway name, alias, or chain identifier")
    start.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway stop
    stop = ops.add_parser("stop", help="Stop a running fenced shared_pool gateway or chain sidecar.")
    stop.add_argument("name", help="gateway name, alias, or chain identifier")
    stop.add_argument(
        "--force",
        action="store_true",
        help="revoke all active holder sessions and stop immediately",
    )
    stop.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway status
    st = ops.add_parser("status", help="Show offline gateway custody and pool status (or run live zone probe with --online).")
    st.add_argument("name", nargs="?", default=None, help="gateway name, alias, or chain ID (default: all configured gateways)")
    st.add_argument("--online", action="store_true", help="perform live zone health probe against the gateway")
    st.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk gateway usage
    usage = ops.add_parser("usage", help="Aggregate metadata-only gateway usage from the local JSONL ledger (read-only).")
    usage.add_argument(
        "--since",
        default=None,
        metavar="WINDOW",
        help="include records since relative window (e.g. 24h, 7d) or date (YYYY-MM-DD)",
    )
    usage.add_argument(
        "--by",
        choices=gateway_ledger.VALID_USAGE_GROUP_BY,
        default="model",
        help="group aggregated usage by model, profile, slot, or gateway",
    )
    usage.add_argument(
        "--gateway",
        default=None,
        help="optional gateway name or alias whose configured telemetry_sink ledger to query",
    )
    usage.add_argument("--json", action="store_true", help="print machine-readable JSON")


def _read_system_network_and_locks() -> tuple[dict[str, Any], set[str]]:
    sys_path = config.system_config_path()
    config.verify_system_config_custody(sys_path)
    sys_doc = config._read_config_object(sys_path, "system")
    if sys_doc is None:
        return {}, set()
    sys_net = sys_doc.get("network")
    locks = set(sys_doc.get("locked", [])) if isinstance(sys_doc.get("locked"), list) else set()
    return (dict(sys_net) if isinstance(sys_net, dict) else {}), locks


def _is_gateway_system_locked(
    gw_id: str,
    cfg: config.GlobalConfig,
    sys_net: Mapping[str, Any],
    locks: set[str],
    profiles: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str],
) -> bool:
    sys_gateways = sys_net.get("gateways")
    if isinstance(sys_gateways, Mapping) and gw_id in sys_gateways:
        return True
    # Also protect any hop belonging to a System-defined or locked network.chains entry.
    chains = load_gateway_chains_from_config(
        cfg,
        profiles=profiles,
        aliases=aliases,
        require_hop_targets=False,
    )
    sys_chains = sys_net.get("chains")
    if isinstance(sys_chains, Mapping):
        for cid, raw_chain in sys_chains.items():
            if isinstance(raw_chain, Mapping) and isinstance(raw_chain.get("hops"), list):
                for raw_hop in raw_chain["hops"]:
                    if not isinstance(raw_hop, str):
                        continue
                    try:
                        if resolve_gateway_reference(raw_hop, profiles, aliases).id == gw_id:
                            return True
                    except GatewayConfigError:
                        if raw_hop == gw_id:
                            return True
            if cid in chains:
                for raw_hop in chains[cid].hops:
                    try:
                        if resolve_gateway_reference(raw_hop, profiles, aliases).id == gw_id:
                            return True
                    except GatewayConfigError:
                        if raw_hop == gw_id:
                            return True

    def _target_includes_gw(target_ref: str | None) -> bool:
        if not target_ref:
            return False
        if target_ref in chains:
            for raw_hop in chains[target_ref].hops:
                try:
                    if resolve_gateway_reference(raw_hop, profiles, aliases).id == gw_id:
                        return True
                except GatewayConfigError:
                    if raw_hop == gw_id:
                        return True
            return False
        try:
            return resolve_gateway_reference(target_ref, profiles, aliases).id == gw_id
        except GatewayConfigError:
            return target_ref == gw_id

    if "network.gateway" in locks and cfg.network.gateway is not None:
        if _target_includes_gw(cfg.network.gateway):
            return True
    if "network.route" in locks and cfg.network.route in {"gateway", "proxy"}:
        if _target_includes_gw(cfg.network.gateway) or (len(profiles) == 1 and gw_id in profiles):
            return True
    return False


def _gateway_definition_digest(profile: GatewayProfile) -> str:
    return hashlib.sha256(jcs_canonicalize(profile.to_dict())).hexdigest()


_AUTH_PREFIX_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,31} ?$")
_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:bearer|basic|token|digest|apikey)\s+\S+", re.IGNORECASE),
    re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*"),
    re.compile(r"(?:^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?:^|[^A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{8,}"),
    re.compile(r"(?:^|[^A-Za-z0-9])github_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"(?:^|[^A-Za-z0-9])AKIA[0-9A-Z]{16}"),
    re.compile(r"(?:^|[^A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{8,}"),
    re.compile(r"(?:^|[^A-Za-z0-9])AIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)
_SECRET_HEADER_NAME_MARKERS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "api-key",
    "apikey",
    "access-token",
    "refresh-token",
    "auth-token",
    "bearer",
    "private-key",
    "credential",
)


def _looks_like_secret_value(value: str) -> bool:
    return any(pat.search(value) is not None for pat in _SECRET_VALUE_PATTERNS)


def _validate_cli_auth_prefix(raw: str) -> str:
    """Refuse secret-bearing tokens passed via ``--auth-prefix`` in argv without echoing them."""
    if raw == "":
        return raw
    if not _AUTH_PREFIX_SCHEME_RE.fullmatch(raw) or _looks_like_secret_value(raw):
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"--auth-prefix must be an empty string or a short auth scheme prefix without token material "
            f"({usage_errors.VALUE_NOT_SHOWN})",
        )
    return raw


def _validate_cli_extra_headers(pairs: Mapping[str, str]) -> None:
    """Refuse secret-bearing header names or values passed via ``--extra-header`` in argv."""
    for key, val in pairs.items():
        key_lower = key.lower()
        if any(marker in key_lower for marker in _SECRET_HEADER_NAME_MARKERS) or _looks_like_secret_value(val):
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"--extra-header for {key!r} must not contain secret or credential material "
                f"({usage_errors.VALUE_NOT_SHOWN})",
            )


def _parse_kv_pairs(items: list[str], *, flag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise GatewayConfigError("gateway_config_invalid", f"{flag} entries must be KEY=VALUE")
        key, _, val = item.partition("=")
        if not key:
            raise GatewayConfigError("gateway_config_invalid", f"{flag} entry missing key")
        if key in out:
            raise GatewayConfigError("gateway_config_invalid", f"duplicate {flag} key {key!r}")
        out[key] = val
    return out


def _read_user_config_raw(cfg_path: Path) -> dict[str, Any]:
    if config.config_file_missing(cfg_path):
        return {
            "schema_version": config.LATEST_SCHEMA_VERSION,
            "skills_root": str(cfg_path.parent / "skills"),
            "projects": {},
        }
    loaded = protocol_json.loads(protocol_json.read_bytes(cfg_path, follow_symlinks=False))
    if not isinstance(loaded, dict):
        raise config.ConfigError("config_invalid: global config must be a JSON object")
    return dict(loaded)


def _check_config_path_safe(cfg_path: Path) -> None:
    if cfg_path.is_symlink() or cfg_path.parent.is_symlink():
        raise config.ConfigError("config_path_unsafe: config path must not be a symlink")


def _commit_user_network_doc(cfg_path: Path, user_doc: dict[str, Any]) -> None:
    """Validate merged effective config with system policy, then atomically write user config."""
    user_doc["schema_version"] = max(int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION)
    # Validate both standalone user document and effective system-merged config BEFORE writing.
    config.parse_config(user_doc, cfg_path)
    config.validate_effective_config(user_doc, cfg_path, quiet=True)
    config._write_json_atomic(cfg_path, user_doc)


def _resolve_target_gateway(
    name: str | None,
    cfg: config.GlobalConfig,
    profiles: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str],
) -> GatewayProfile:
    target = name if name is not None else cfg.network.gateway
    if not target:
        raise GatewayConfigError(
            "gateway_unknown",
            "no gateway name supplied and network.gateway is not set",
        )
    return resolve_gateway_reference(target, profiles, aliases)


def _build_raw_gateway_from_add_args(args: argparse.Namespace) -> dict[str, Any]:
    raw: dict[str, Any] = {}
    if args.from_file:
        src_path = Path(args.from_file).expanduser()
        try:
            loaded = protocol_json.loads(protocol_json.read_bytes(src_path, follow_symlinks=False))
        except (OSError, protocol_json.ProtocolJSONError) as exc:
            raise GatewayConfigError("gateway_config_invalid", f"cannot read gateway file: {exc}") from exc
        if not isinstance(loaded, dict):
            raise GatewayConfigError("gateway_config_invalid", "gateway JSON file must contain an object")
        raw = dict(loaded)
        raw.pop("id", None)

    if getattr(args, "driver", None) is not None:
        raw["driver"] = args.driver
    if args.url is not None:
        raw["url"] = args.url
    if "url" not in raw and raw.get("driver") != "policy-proxy":
        raise GatewayConfigError("gateway_config_invalid", "csk gateway add requires --url or --from-file")

    # Auth fields
    auth_raw: dict[str, Any] = dict(raw["auth"]) if isinstance(raw.get("auth"), dict) else {}
    has_oauth_flags = any(
        v is not None for v in (args.issuer, args.client_id, args.device_endpoint, args.token_endpoint, args.audience)
    ) or bool(args.scopes)
    if args.auth_mode is not None:
        auth_raw["mode"] = args.auth_mode
    elif "mode" not in auth_raw:
        if raw.get("driver") == "static-secret-gateway":
            auth_raw["mode"] = "static_secret"
        else:
            auth_raw["mode"] = "oauth_device" if (has_oauth_flags or "issuer" in auth_raw or "client_id" in auth_raw) else "none"
    if getattr(args, "swap_mode", None) is not None:
        auth_raw["swap_mode"] = args.swap_mode
    if args.issuer is not None:
        auth_raw["issuer"] = args.issuer
    if args.client_id is not None:
        auth_raw["client_id"] = args.client_id
    if args.device_endpoint is not None:
        auth_raw["device_authorization_endpoint"] = args.device_endpoint
    if args.token_endpoint is not None:
        auth_raw["token_endpoint"] = args.token_endpoint
    if args.audience is not None:
        auth_raw["audience"] = args.audience
    if args.scopes:
        parsed_scopes: list[str] = []
        for entry in args.scopes:
            for tok in entry.replace(",", " ").split():
                if tok and tok not in parsed_scopes:
                    parsed_scopes.append(tok)
        auth_raw["scopes"] = parsed_scopes
    if args.auth_header is not None:
        auth_raw["inject_header"] = args.auth_header
    if args.auth_prefix is not None:
        auth_raw["inject_prefix"] = _validate_cli_auth_prefix(args.auth_prefix)
    raw["auth"] = auth_raw

    if args.aliases:
        raw["aliases"] = list(args.aliases)
    if args.extra_headers:
        cli_extra = _parse_kv_pairs(args.extra_headers, flag="--extra-header")
        _validate_cli_extra_headers(cli_extra)
        merged_headers = dict(raw.get("extra_headers", {})) if isinstance(raw.get("extra_headers"), dict) else {}
        merged_headers.update(cli_extra)
        raw["extra_headers"] = merged_headers
    if args.provider_prefixes:
        merged_prefixes = dict(raw.get("provider_prefixes", {})) if isinstance(raw.get("provider_prefixes"), dict) else {}
        merged_prefixes.update(_parse_kv_pairs(args.provider_prefixes, flag="--provider-prefix"))
        raw["provider_prefixes"] = merged_prefixes
    if args.blocked_path_prefixes:
        raw["blocked_agent_path_prefixes"] = list(args.blocked_path_prefixes)
    if args.ca_bundle is not None:
        raw["ca_bundle_path"] = args.ca_bundle
    if args.upstream_proxy is not None:
        raw["upstream_proxy"] = args.upstream_proxy

    if any(v is not None for v in (args.health_probe_path, args.health_probe_field, args.health_probe_zone)):
        probe_raw = dict(raw.get("health_probe", {})) if isinstance(raw.get("health_probe"), dict) else {}
        if args.health_probe_path is not None:
            probe_raw["path"] = args.health_probe_path
        if args.health_probe_field is not None:
            probe_raw["field"] = args.health_probe_field
        if args.health_probe_zone is not None:
            probe_raw["expected_zone"] = args.health_probe_zone
        raw["health_probe"] = probe_raw

    has_connect_flags = any(
        [
            args.broker_url is not None,
            args.broker_username is not None,
            args.zone_header is not None,
            args.zone_value is not None,
            args.require_zone_echo is not None,
            bool(args.login_allowed_hosts),
            bool(args.run_allowed_hosts),
            bool(args.blocked_hosts),
            bool(getattr(args, "gui_connect_allowed_hosts", None)),
            bool(args.no_proxy_suffixes),
            args.unlisted_hosts is not None,
        ]
    )
    if has_connect_flags:
        cr_raw = dict(raw.get("connect_relay", {})) if isinstance(raw.get("connect_relay"), dict) else {}
        if args.broker_url is not None:
            cr_raw["broker_url"] = args.broker_url
        if args.broker_username is not None:
            cr_raw["auth_username"] = args.broker_username
        if args.zone_header is not None:
            cr_raw["zone_header"] = args.zone_header
        if args.zone_value is not None:
            cr_raw["zone_value"] = args.zone_value
        if args.require_zone_echo is not None:
            cr_raw["require_zone_echo"] = bool(args.require_zone_echo)
        if args.login_allowed_hosts:
            cr_raw["login_allowed_hosts"] = list(args.login_allowed_hosts)
        if args.run_allowed_hosts:
            cr_raw["run_allowed_hosts"] = list(args.run_allowed_hosts)
        if args.blocked_hosts:
            cr_raw["blocked_hosts"] = list(args.blocked_hosts)
        if getattr(args, "gui_connect_allowed_hosts", None):
            cr_raw["gui_connect_allowed_hosts"] = list(args.gui_connect_allowed_hosts)
        if args.no_proxy_suffixes:
            cr_raw["internal_no_proxy_suffixes"] = list(args.no_proxy_suffixes)
        if args.unlisted_hosts is not None:
            cr_raw["unlisted_hosts"] = args.unlisted_hosts
        raw["connect_relay"] = cr_raw

    raw.setdefault("source", "operator")
    return raw


def _cmd_add(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    _check_config_path_safe(cfg_path)
    cfg = config.load_config(cfg_path, quiet=True)
    sys_net, locks = _read_system_network_and_locks()
    profiles, existing_aliases = load_gateways_from_config(cfg)

    raw_gw = _build_raw_gateway_from_add_args(args)
    profile = parse_gateway_profile(
        args.name,
        raw_gw,
        posture=cfg.security_posture,
        from_system_policy=False,
    )

    check_allowed_origins(profile, cfg.network.allowed_gateway_origins)

    sys_gws = sys_net.get("gateways")
    if _is_gateway_system_locked(profile.id, cfg, sys_net, locks, profiles, existing_aliases):
        raise GatewayConfigError(
            "policy_widening_forbidden",
            f"gateway {profile.id!r} is system-locked and cannot be modified",
        )
    if args.set_default and "network.gateway" in locks and cfg.network.gateway != profile.id:
        raise GatewayConfigError(
            "policy_widening_forbidden",
            f"network.gateway is locked to {cfg.network.gateway!r} by system policy",
        )

    def _prepare_updated_user_doc(
        base_doc: dict[str, Any],
        *,
        target_profile: GatewayProfile,
        posture: str,
        live_sys_gws: Any,
    ) -> dict[str, Any]:
        candidate = dict(base_doc)
        net = dict(candidate.get("network") or {}) if isinstance(candidate.get("network"), dict) else {}
        gws = dict(net.get("gateways") or {}) if isinstance(net.get("gateways"), dict) else {}
        aliases = dict(net.get("gateway_aliases") or {}) if isinstance(net.get("gateway_aliases"), dict) else {}

        gws[target_profile.id] = target_profile.to_dict()
        # Validate unique name ∪ aliases across the user layer and merged effective layer.
        validate_gateway_layer(
            gws,
            aliases,
            posture=posture,
            require_alias_targets=False,
            from_system_policy=False,
        )
        sys_gws_map = dict(live_sys_gws) if isinstance(live_sys_gws, Mapping) else {}
        merged_gws = {**gws, **sys_gws_map}
        validate_gateway_layer(
            merged_gws,
            aliases,
            posture=posture,
            system_gateways=sys_gws_map,
        )

        net["gateways"] = gws
        if args.set_default:
            net["gateway"] = target_profile.id
        candidate["network"] = net
        candidate["schema_version"] = max(int(candidate.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION)
        config.parse_config(candidate, cfg_path)
        config.validate_effective_config(candidate, cfg_path, quiet=True)
        return candidate

    # Pre-validate candidate config before acquiring ManagerHomeLock.
    _prepare_updated_user_doc(
        _read_user_config_raw(cfg_path),
        target_profile=profile,
        posture=cfg.security_posture,
        live_sys_gws=sys_gws,
    )

    slot_changed = False
    with ManagerHomeLock(cfg_path.parent):
        _check_config_path_safe(cfg_path)
        live_sys_net, live_locks = _read_system_network_and_locks()
        live_cfg = config.load_config(cfg_path, quiet=True)
        live_profiles, live_aliases = load_gateways_from_config(live_cfg)
        live_profile = parse_gateway_profile(
            args.name,
            raw_gw,
            posture=live_cfg.security_posture,
            from_system_policy=False,
        )
        check_allowed_origins(live_profile, live_cfg.network.allowed_gateway_origins)
        live_sys_origins = live_sys_net.get("allowed_gateway_origins")
        if isinstance(live_sys_origins, list):
            check_allowed_origins(live_profile, live_sys_origins)
        if _is_gateway_system_locked(
            live_profile.id, live_cfg, live_sys_net, live_locks, live_profiles, live_aliases
        ):
            raise GatewayConfigError(
                "policy_widening_forbidden",
                f"gateway {live_profile.id!r} is system-locked and cannot be modified",
            )
        if args.set_default and "network.gateway" in live_locks and live_cfg.network.gateway != live_profile.id:
            raise GatewayConfigError(
                "policy_widening_forbidden",
                f"network.gateway is locked to {live_cfg.network.gateway!r} by system policy",
            )
        user_doc = _prepare_updated_user_doc(
            _read_user_config_raw(cfg_path),
            target_profile=live_profile,
            posture=live_cfg.security_posture,
            live_sys_gws=live_sys_net.get("gateways"),
        )
        existing_profile = live_profiles.get(live_profile.id)
        slot_changed = existing_profile is not None and (
            slot_key_for_gateway(existing_profile) != slot_key_for_gateway(live_profile)
            or existing_profile.keychain_namespace != live_profile.keychain_namespace
        )
        if slot_changed and existing_profile is not None:
            # Bump .epoch tombstone BEFORE OS Keychain deletion when overwriting with a changed slot identity.
            logout_gateway(csk_home, existing_profile, posture=live_cfg.security_posture)
        config._write_json_atomic(cfg_path, user_doc)
        profile = live_profile

    payload = {
        "gateway": profile.id,
        "url": profile.url,
        "slot_key_prefix": slot_key_for_gateway(profile)[:12],
        "digest": _gateway_definition_digest(profile),
        "default": bool(args.set_default),
        "slot_changed": slot_changed,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        suffix = " (default)" if args.set_default else ""
        rev_note = " (credentials revoked due to identity change)" if slot_changed else ""
        url_display = terminal_text(profile.url) if profile.url else "(chained)"
        print(f"Configured gateway {terminal_text(profile.id)} -> {url_display}{suffix}{rev_note}")
    return EXIT_OK


def _cmd_list(args: argparse.Namespace) -> int:
    # Strictly offline, read-only (0 writes, 0 network).
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    sys_net, locks = _read_system_network_and_locks()
    profiles, aliases = load_gateways_from_config(cfg)
    store = GatewayCredentialStore(csk_home, posture=cfg.security_posture)

    aliases_by_target: dict[str, list[str]] = {gw_id: list(p.aliases) for gw_id, p in profiles.items()}
    for al_name, target_id in sorted(aliases.items()):
        if target_id in aliases_by_target and al_name not in aliases_by_target[target_id]:
            aliases_by_target[target_id].append(al_name)

    rows: list[dict[str, Any]] = []
    for gw_id in sorted(profiles):
        prof = profiles[gw_id]
        meta = store.inspect_metadata_offline(prof, check_backend=False)
        locked = _is_gateway_system_locked(gw_id, cfg, sys_net, locks, profiles, aliases)
        is_default = cfg.network.gateway == gw_id or (
            cfg.network.gateway is not None and aliases.get(cfg.network.gateway) == gw_id
        )
        drift = catalog.detect_gateway_drift(cfg, csk_home, gw_id, sys_net=sys_net, sys_locks=locks)
        rows.append(
            {
                "id": gw_id,
                "url": prof.url,
                "aliases": sorted(aliases_by_target.get(gw_id, [])),
                "default": is_default,
                "system_locked": locked,
                "auth_mode": prof.auth.mode,
                "swap_mode": prof.auth.swap_mode,
                "custody_tier": meta.custody_tier,
                "authenticated": meta.authenticated,
                "revoked": meta.revoked,
                "epoch": meta.epoch,
                "login_generation": meta.login_generation,
                "expired": meta.expired,
                "slot_key_prefix": meta.slot_key_prefix,
                "template_ref": prof.template_ref,
                "template_drifted": bool(drift and drift.drifted),
                "template_latest_digest": drift.latest_digest if drift else None,
            }
        )

    if args.json:
        print(json.dumps({"gateways": rows, "default_gateway": cfg.network.gateway, "route": cfg.network.route}, indent=2, sort_keys=True))
    elif not rows:
        print("No gateways configured.")
    else:
        for row in rows:
            flags: list[str] = []
            if row["default"]:
                flags.append("default")
            if row["system_locked"]:
                flags.append("system-locked")
            if row["revoked"]:
                flags.append("revoked")
            elif row["authenticated"]:
                flags.append("expired" if row["expired"] else "authenticated")
            else:
                flags.append("unauthenticated")
            if row["template_drifted"]:
                flags.append("drift")
            alias_str = f" aliases=[{terminal_text(','.join(row['aliases']))}]" if row["aliases"] else ""
            url_str = terminal_text(row["url"]) if row["url"] else "(chained)"
            print(
                f"{terminal_text(row['id'])}  {url_str}{alias_str}  "
                f"({', '.join(flags)})"
            )
    return EXIT_OK


def _cmd_show(args: argparse.Namespace) -> int:
    # Strictly offline, read-only (0 writes, 0 network).
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    sys_net, locks = _read_system_network_and_locks()
    profiles, aliases = load_gateways_from_config(cfg)
    prof = resolve_gateway_reference(args.name, profiles, aliases)
    store = GatewayCredentialStore(csk_home, posture=cfg.security_posture)
    meta = store.inspect_metadata_offline(prof, check_backend=False)
    locked = _is_gateway_system_locked(prof.id, cfg, sys_net, locks, profiles, aliases)
    extra_aliases = sorted(
        {
            *prof.aliases,
            *(al for al, target in aliases.items() if target == prof.id),
        }
    )

    drift = catalog.detect_gateway_drift(cfg, csk_home, prof.id, sys_net=sys_net, sys_locks=locks)
    payload = {
        "id": prof.id,
        "config": prof.to_dict(),
        "aliases": extra_aliases,
        "system_locked": locked,
        "digest": _gateway_definition_digest(prof),
        "custody_tier": meta.custody_tier,
        "custody": meta.to_dict(),
        "drift": drift.to_dict() if drift is not None else None,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Gateway: {terminal_text(prof.id)}")
        print(f"URL: {terminal_text(prof.url) if prof.url else '(chained)'}")
        print(f"Auth mode: {terminal_text(prof.auth.mode)}")
        print(f"Custody tier: {terminal_text(meta.custody_tier)}")
        if prof.auth.issuer:
            print(f"Issuer: {terminal_text(prof.auth.issuer)}")
        if prof.auth.client_id:
            print(f"Client ID: {terminal_text(prof.auth.client_id)}")
        if extra_aliases:
            print(f"Aliases: {terminal_text(', '.join(extra_aliases))}")
        print(f"System locked: {'yes' if locked else 'no'}")
        print(
            f"Custody: slot={terminal_text(meta.slot_key_prefix)} "
            f"epoch={meta.epoch} gen={meta.login_generation} "
            f"tier={terminal_text(meta.storage_tier)} "
            f"custody_tier={terminal_text(meta.custody_tier)} "
            f"authenticated={'yes' if meta.authenticated else 'no'} "
            f"revoked={'yes' if meta.revoked else 'no'}"
        )
        if drift is not None:
            drift_state = (
                f"drift detected; run 'csk gateway sync {terminal_text(prof.id)}'"
                if drift.drifted
                else "up-to-date"
            )
            print(f"Template: {terminal_text(drift.template_ref)} ({drift_state})")
            if drift.drifted and drift.diff_text:
                print(drift.diff_text)
    return EXIT_OK


def _cmd_alias(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    _check_config_path_safe(cfg_path)
    cfg = config.load_config(cfg_path, quiet=True)
    sys_net, locks = _read_system_network_and_locks()
    profiles, existing_aliases = load_gateways_from_config(cfg)

    reserved_names = {"direct", "inherit", "auto", "none", "local"}
    arg1: str = args.name
    arg2: str | None = args.slot

    if not identifiers.is_valid_identifier(arg1) or arg1.lower() in reserved_names:
        raise GatewayConfigError("gateway_alias_invalid", f"invalid gateway alias or name {arg1!r}")
    if arg2 is not None and (not identifiers.is_valid_identifier(arg2) or arg2.lower() in reserved_names):
        raise GatewayConfigError("gateway_alias_invalid", f"invalid gateway alias or name {arg2!r}")

    if args.remove:
        with ManagerHomeLock(cfg_path.parent):
            _check_config_path_safe(cfg_path)
            live_sys_net, live_locks = _read_system_network_and_locks()
            live_cfg = config.load_config(cfg_path, quiet=True)
            live_profiles, live_aliases = load_gateways_from_config(live_cfg)
            user_doc = _read_user_config_raw(cfg_path)
            net = dict(user_doc.get("network") or {}) if isinstance(user_doc.get("network"), dict) else {}
            user_aliases = dict(net.get("gateway_aliases") or {}) if isinstance(net.get("gateway_aliases"), dict) else {}

            if arg2 is None:
                alias_name = arg1
                if alias_name not in user_aliases:
                    raise GatewayConfigError("gateway_unknown", f"unknown gateway alias {alias_name!r}")
            else:
                # Support both `gateway alias <name> <slot> --remove` and `gateway alias <slot> <name> --remove`.
                if arg2 in user_aliases:
                    alias_name = arg2
                    expected_gw = resolve_gateway_reference(arg1, live_profiles, live_aliases)
                    if user_aliases[alias_name] != expected_gw.id:
                        raise GatewayConfigError(
                            "gateway_unknown",
                            f"alias {alias_name!r} does not target gateway {expected_gw.id!r}",
                        )
                elif arg1 in user_aliases:
                    alias_name = arg1
                    expected_gw = resolve_gateway_reference(arg2, live_profiles, live_aliases)
                    if user_aliases[alias_name] != expected_gw.id:
                        raise GatewayConfigError(
                            "gateway_unknown",
                            f"alias {alias_name!r} does not target gateway {expected_gw.id!r}",
                        )
                else:
                    raise GatewayConfigError("gateway_unknown", f"unknown gateway alias {arg2!r}")

            if "network.gateway_aliases" in live_locks:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    "network.gateway_aliases is locked by system policy",
                )
            if "network.gateway" in live_locks and live_cfg.network.gateway == alias_name:
                raise GatewayConfigError(
                    "policy_widening_forbidden",
                    f"cannot remove alias {alias_name!r} while network.gateway is locked to it",
                )
            del live_sys_net
            user_aliases.pop(alias_name)
            if user_aliases:
                net["gateway_aliases"] = user_aliases
            else:
                net.pop("gateway_aliases", None)
            if net:
                user_doc["network"] = net
            else:
                user_doc.pop("network", None)
            _commit_user_network_doc(cfg_path, user_doc)
        if args.json:
            print(json.dumps({"alias": alias_name, "removed": True}, sort_keys=True))
        else:
            print(f"Removed gateway alias {terminal_text(alias_name)}")
        return EXIT_OK

    if arg2 is None:
        raise ValueError("usage: csk gateway alias requires <name> <slot> (or --remove <alias>)")
    if arg1.lower() == arg2.lower():
        raise GatewayConfigError("gateway_alias_invalid", f"alias {arg2!r} must not reference itself")

    known_lower = {k.lower() for k in profiles} | {k.lower() for k in existing_aliases}
    arg1_is_known = arg1.lower() in known_lower
    arg2_is_known = arg2.lower() in known_lower

    if arg1_is_known and not arg2_is_known:
        # Canonical `<name> <slot>` syntax.
        target_prof = resolve_gateway_reference(arg1, profiles, existing_aliases)
        alias_name = arg2
    elif arg2_is_known and not arg1_is_known:
        # Backwards-compatible `<alias> <target>` syntax.
        target_prof = resolve_gateway_reference(arg2, profiles, existing_aliases)
        alias_name = arg1
    elif arg1_is_known and arg2_is_known:
        raise GatewayConfigError(
            "gateway_alias_invalid",
            f"alias {arg2!r} collides with an existing gateway name or alias",
        )
    else:
        raise GatewayConfigError("gateway_unknown", f"unknown gateway {arg1!r}")

    with ManagerHomeLock(cfg_path.parent):
        _check_config_path_safe(cfg_path)
        live_sys_net, live_locks = _read_system_network_and_locks()
        if "network.gateway_aliases" in live_locks:
            raise GatewayConfigError(
                "policy_widening_forbidden",
                "network.gateway_aliases is locked by system policy",
            )
        live_cfg = config.load_config(cfg_path, quiet=True)
        user_doc = _read_user_config_raw(cfg_path)
        net = dict(user_doc.get("network") or {}) if isinstance(user_doc.get("network"), dict) else {}
        user_gws = dict(net.get("gateways") or {}) if isinstance(net.get("gateways"), dict) else {}
        user_aliases = dict(net.get("gateway_aliases") or {}) if isinstance(net.get("gateway_aliases"), dict) else {}
        user_aliases[alias_name] = target_prof.id
        sys_gws_map = dict(live_sys_net.get("gateways") or {}) if isinstance(live_sys_net.get("gateways"), Mapping) else {}
        merged_gws = {**user_gws, **sys_gws_map}
        validate_gateway_layer(
            merged_gws,
            user_aliases,
            posture=live_cfg.security_posture,
            system_gateways=sys_gws_map,
        )
        net["gateway_aliases"] = user_aliases
        user_doc["network"] = net
        _commit_user_network_doc(cfg_path, user_doc)

    if args.json:
        print(json.dumps({"alias": alias_name, "target": target_prof.id}, sort_keys=True))
    else:
        print(f"Aliased gateway {terminal_text(alias_name)} -> {terminal_text(target_prof.id)}")
    return EXIT_OK


def _cmd_sync(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    _check_config_path_safe(cfg_path)
    cfg = config.load_config(cfg_path, quiet=True)
    sys_net, locks = _read_system_network_and_locks()
    profiles, aliases = load_gateways_from_config(cfg)

    if args.name is not None:
        targets = [resolve_gateway_reference(args.name, profiles, aliases)]
    else:
        targets = [profiles[k] for k in sorted(profiles)]

    if args.from_file and len(targets) != 1:
        raise ValueError("usage: --from-file requires specifying a single gateway name")

    confirm_digest = getattr(args, "confirm_gateway_digest", None)
    results: list[dict[str, Any]] = []
    for prof in targets:
        if _is_gateway_system_locked(prof.id, cfg, sys_net, locks, profiles, aliases):
            raise GatewayConfigError(
                "policy_widening_forbidden",
                f"gateway {prof.id!r} is system-locked and cannot be synced by operator",
            )

        if args.from_file:
            src_path = Path(args.from_file).expanduser()
            try:
                loaded = protocol_json.loads(protocol_json.read_bytes(src_path, follow_symlinks=False))
            except (OSError, protocol_json.ProtocolJSONError) as exc:
                raise GatewayConfigError("gateway_config_invalid", f"cannot read sync file: {exc}") from exc
            if not isinstance(loaded, dict):
                raise GatewayConfigError("gateway_config_invalid", "gateway sync file must be a JSON object")
            candidate_raw = dict(loaded)
            candidate_raw.pop("id", None)
            updated = parse_gateway_profile(
                prof.id,
                candidate_raw,
                posture=cfg.security_posture,
                from_system_policy=False,
            )
            check_allowed_origins(
                updated, cfg.network.allowed_gateway_origins, context="synced gateway"
            )
            old_digest = _gateway_definition_digest(prof)
            new_digest = _gateway_definition_digest(updated)
            old_slot = slot_key_for_gateway(prof)
            new_slot = slot_key_for_gateway(updated)
            namespace_changed = prof.keychain_namespace != updated.keychain_namespace
            slot_changed = (old_slot != new_slot) or namespace_changed
            changed = old_digest != new_digest
            diff_text, changed_fields = catalog.render_gateway_template_diff(
                prof.to_dict(),
                updated.to_dict(),
                gateway_id=prof.id,
                old_digest=f"sha256:{old_digest}",
                new_digest=f"sha256:{new_digest}",
                slot_changed=slot_changed,
            )

            if confirm_digest is not None:
                expected_hex = confirm_digest.strip().lower().removeprefix("sha256:")
                if not hmac.compare_digest(expected_hex, new_digest):
                    raise GatewayConfigError(
                        "gateway_template_drift",
                        f"sync digest mismatch: expected {confirm_digest}, computed {new_digest}",
                    )

            if changed and not args.dry_run:
                if confirm_digest is None:
                    catalog._prompt_operator_confirmation(
                        diff_text,
                        f"Apply file sync to gateway {terminal_text(prof.id)} (sha256:{new_digest})? [y/N]: ",
                        non_interactive=is_non_interactive(args, require_stderr_tty=True),
                        prompt_fn=None,
                        out_stream=None,
                        digest=f"sha256:{new_digest}",
                        target_label=f"gateway {prof.id!r}",
                    )

                with ManagerHomeLock(cfg_path.parent):
                    _check_config_path_safe(cfg_path)
                    # Reload live System Policy and effective config inside ManagerHomeLock
                    # and complete ALL validation BEFORE revoking custody!
                    live_sys_net, live_locks = _read_system_network_and_locks()
                    live_cfg = config.load_config(cfg_path, quiet=True)
                    live_profiles, live_aliases = load_gateways_from_config(live_cfg)
                    live_prof = resolve_gateway_reference(prof.id, live_profiles, live_aliases)
                    if _is_gateway_system_locked(
                        live_prof.id, live_cfg, live_sys_net, live_locks, live_profiles, live_aliases
                    ):
                        raise GatewayConfigError(
                            "policy_widening_forbidden",
                            f"gateway {live_prof.id!r} is system-locked and cannot be synced by operator",
                        )
                    try:
                        live_loaded = protocol_json.loads(protocol_json.read_bytes(src_path, follow_symlinks=False))
                    except (OSError, protocol_json.ProtocolJSONError) as exc:
                        raise GatewayConfigError("gateway_config_invalid", f"cannot read sync file: {exc}") from exc
                    if not isinstance(live_loaded, dict):
                        raise GatewayConfigError("gateway_config_invalid", "gateway sync file must be a JSON object")
                    live_candidate_raw = dict(live_loaded)
                    live_candidate_raw.pop("id", None)
                    live_updated = parse_gateway_profile(
                        live_prof.id,
                        live_candidate_raw,
                        posture=live_cfg.security_posture,
                        from_system_policy=False,
                    )
                    live_new_digest = _gateway_definition_digest(live_updated)
                    if not hmac.compare_digest(live_new_digest, new_digest):
                        raise GatewayConfigError(
                            "gateway_template_drift",
                            f"sync file changed before commit (expected {new_digest}, observed {live_new_digest})",
                        )
                    check_allowed_origins(
                        live_updated, live_cfg.network.allowed_gateway_origins, context="synced gateway"
                    )
                    sys_origins = live_sys_net.get("allowed_gateway_origins")
                    if isinstance(sys_origins, list):
                        check_allowed_origins(live_updated, sys_origins, context="synced gateway")

                    user_doc = _read_user_config_raw(cfg_path)
                    net = dict(user_doc.get("network") or {}) if isinstance(user_doc.get("network"), dict) else {}
                    gws = dict(net.get("gateways") or {}) if isinstance(net.get("gateways"), dict) else {}
                    user_aliases = dict(net.get("gateway_aliases") or {}) if isinstance(net.get("gateway_aliases"), dict) else {}
                    gws[live_prof.id] = live_updated.to_dict()
                    validate_gateway_layer(
                        gws,
                        user_aliases,
                        posture=live_cfg.security_posture,
                        require_alias_targets=False,
                        from_system_policy=False,
                    )
                    sys_gws_map = (
                        dict(live_sys_net.get("gateways") or {})
                        if isinstance(live_sys_net.get("gateways"), Mapping)
                        else {}
                    )
                    merged_gws = {**gws, **sys_gws_map}
                    validate_gateway_layer(
                        merged_gws,
                        user_aliases,
                        posture=live_cfg.security_posture,
                        system_gateways=sys_gws_map,
                    )
                    net["gateways"] = gws
                    user_doc["network"] = net
                    user_doc["schema_version"] = max(
                        int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION
                    )
                    config.parse_config(user_doc, cfg_path)
                    config.validate_effective_config(user_doc, cfg_path, quiet=True)

                    live_namespace_changed = live_prof.keychain_namespace != live_updated.keychain_namespace
                    live_slot_changed = (
                        slot_key_for_gateway(live_prof) != slot_key_for_gateway(live_updated)
                    ) or live_namespace_changed
                    slot_changed = live_slot_changed
                    namespace_changed = live_namespace_changed
                    if live_slot_changed:
                        # Bump .epoch tombstone BEFORE Keychain cleanup ONLY AFTER all validation passes!
                        logout_gateway(csk_home, live_prof, posture=live_cfg.security_posture)
                    config._write_json_atomic(cfg_path, user_doc)

            results.append(
                {
                    "id": prof.id,
                    "changed": changed,
                    "slot_changed": slot_changed,
                    "namespace_changed": namespace_changed,
                    "dry_run": bool(args.dry_run),
                    "old_digest": old_digest,
                    "new_digest": new_digest,
                    "changed_fields": list(changed_fields),
                    "diff": diff_text,
                }
            )
        else:
            sync_res = catalog.apply_gateway_sync(
                cfg,
                csk_home,
                prof.id,
                confirm_gateway_digest=confirm_digest,
                dry_run=bool(args.dry_run),
                non_interactive=is_non_interactive(args, require_stderr_tty=True),
            )
            results.append(sync_res)

    if args.json:
        print(json.dumps({"synced": results}, indent=2, sort_keys=True))
    elif not results:
        print("No gateways to sync.")
    else:
        for item in results:
            if item.get("changed") and item.get("dry_run") and item.get("diff"):
                print(item["diff"])
            state = "would update" if (item["changed"] and item["dry_run"]) else ("updated" if item["changed"] else "up-to-date")
            rev_note = " (credentials revoked due to identity change)" if (item["slot_changed"] and not item["dry_run"]) else ""
            print(f"{terminal_text(item['id'])}: {state}{rev_note}")
    return EXIT_OK


def _gateway_references(
    prof: GatewayProfile,
    cfg: config.GlobalConfig,
    aliases: Mapping[str, str],
) -> list[str]:
    """Return config reference descriptions pointing to ``prof`` or any of its aliases."""
    target_names = {
        prof.id,
        *prof.aliases,
        *(al for al, tgt in aliases.items() if tgt == prof.id),
    }
    refs: list[str] = []
    if cfg.network.gateway in target_names:
        refs.append("network.gateway")
    for proj_id, proj_cfg in sorted(cfg.projects.items()):
        if proj_cfg.gateway in target_names:
            refs.append(f"projects.{proj_id}.gateway")
    for bind_key, bind_gw in sorted(cfg.network.gateway_bindings.items()):
        if bind_gw in target_names:
            refs.append(f"network.gateway_bindings.{bind_key}")
    for chain_id, chain_raw in sorted(cfg.network.chains.items()):
        hops_raw = (
            chain_raw.get("hops")
            if isinstance(chain_raw, Mapping)
            else getattr(chain_raw, "hops", None)
        )
        if isinstance(hops_raw, (list, tuple)) and any(isinstance(h, str) and h in target_names for h in hops_raw):
            refs.append(f"network.chains.{chain_id}")
    return refs


def _cmd_remove(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    _check_config_path_safe(cfg_path)
    cfg = config.load_config(cfg_path, quiet=True)
    sys_net, locks = _read_system_network_and_locks()
    profiles, aliases = load_gateways_from_config(cfg)
    prof = resolve_gateway_reference(args.name, profiles, aliases)

    if _is_gateway_system_locked(prof.id, cfg, sys_net, locks, profiles, aliases):
        raise GatewayConfigError(
            "policy_widening_forbidden",
            f"gateway {prof.id!r} is system-locked and cannot be removed",
        )

    force = bool(getattr(args, "force", False))
    refs = _gateway_references(prof, cfg, aliases)
    if refs and not force:
        raise GatewayConfigError(
            "gateway_in_use",
            f"gateway {prof.id!r} is still referenced by {', '.join(refs)}; pass --force to remove",
        )

    # Validate & update user config under ManagerHomeLock; bump .epoch BEFORE OS Keychain deletion.
    with ManagerHomeLock(cfg_path.parent):
        _check_config_path_safe(cfg_path)
        live_sys_net, live_locks = _read_system_network_and_locks()
        live_cfg = config.load_config(cfg_path, quiet=True)
        live_profiles, live_aliases = load_gateways_from_config(live_cfg)
        live_prof = resolve_gateway_reference(prof.id, live_profiles, live_aliases)
        if _is_gateway_system_locked(
            live_prof.id, live_cfg, live_sys_net, live_locks, live_profiles, live_aliases
        ):
            raise GatewayConfigError(
                "policy_widening_forbidden",
                f"gateway {live_prof.id!r} is system-locked and cannot be removed",
            )
        live_refs = _gateway_references(live_prof, live_cfg, live_aliases)
        if live_refs and not force:
            raise GatewayConfigError(
                "gateway_in_use",
                f"gateway {live_prof.id!r} is still referenced by {', '.join(live_refs)}; pass --force to remove",
            )

        user_doc = _read_user_config_raw(cfg_path)
        net = dict(user_doc.get("network") or {}) if isinstance(user_doc.get("network"), dict) else {}
        gws = dict(net.get("gateways") or {}) if isinstance(net.get("gateways"), dict) else {}
        gws.pop(live_prof.id, None)
        if gws:
            net["gateways"] = gws
        else:
            net.pop("gateways", None)

        user_aliases = dict(net.get("gateway_aliases") or {}) if isinstance(net.get("gateway_aliases"), dict) else {}
        removed_aliases = [al for al, tgt in user_aliases.items() if tgt == live_prof.id]
        for al in removed_aliases:
            user_aliases.pop(al, None)
        if user_aliases:
            net["gateway_aliases"] = user_aliases
        else:
            net.pop("gateway_aliases", None)

        removed_names = {live_prof.id, *live_prof.aliases, *removed_aliases}
        chains_map = dict(net.get("chains") or {}) if isinstance(net.get("chains"), dict) else {}
        removed_chains: list[str] = []
        for cid, cdoc in list(chains_map.items()):
            hops_raw = cdoc.get("hops") if isinstance(cdoc, Mapping) else None
            if isinstance(hops_raw, list) and any(isinstance(h, str) and h in removed_names for h in hops_raw):
                chains_map.pop(cid, None)
                removed_chains.append(cid)
        if chains_map:
            net["chains"] = chains_map
        else:
            net.pop("chains", None)
        removed_names.update(removed_chains)

        if net.get("gateway") in removed_names:
            net.pop("gateway", None)

        gw_bindings = dict(net.get("gateway_bindings") or {}) if isinstance(net.get("gateway_bindings"), dict) else {}
        for bk, bv in list(gw_bindings.items()):
            if bv in removed_names:
                gw_bindings.pop(bk, None)
        if gw_bindings:
            net["gateway_bindings"] = gw_bindings
        else:
            net.pop("gateway_bindings", None)

        projects_raw = user_doc.get("projects")
        if isinstance(projects_raw, dict):
            updated_projects = dict(projects_raw)
            for pid, pdoc in list(updated_projects.items()):
                if isinstance(pdoc, dict) and pdoc.get("gateway") in removed_names:
                    cleaned = dict(pdoc)
                    cleaned.pop("gateway", None)
                    updated_projects[pid] = cleaned
            user_doc["projects"] = updated_projects

        if net:
            user_doc["network"] = net
        else:
            user_doc.pop("network", None)

        user_doc["schema_version"] = max(int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION)
        config.parse_config(user_doc, cfg_path)
        config.validate_effective_config(user_doc, cfg_path, quiet=True)

        # Bump .epoch tombstone BEFORE OS Keychain deletion under GatewayLock.
        tombstone = logout_gateway(csk_home, live_prof, posture=live_cfg.security_posture)
        config._write_json_atomic(cfg_path, user_doc)

    payload = {
        "removed": prof.id,
        "epoch": tombstone.epoch,
        "revoked": tombstone.revoked,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Removed gateway {terminal_text(prof.id)} (revoked at epoch {tombstone.epoch})")
    return EXIT_OK


def _cmd_login(args: argparse.Namespace) -> int:
    if is_non_interactive(args, require_stderr_tty=True):
        raise ValueError("non_interactive_required: csk gateway login requires an interactive terminal")
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    profiles, aliases = load_gateways_from_config(cfg)
    prof = _resolve_target_gateway(args.name, cfg, profiles, aliases)
    enforce_min_custody_tier(
        cfg.security_min_custody_tier,
        CUSTODY_TIER_TIER1_SAME_UID,
        context=f"gateway {prof.id!r}",
    )
    proxy_url = prof.upstream_proxy or capture_host_proxy_url()

    def _display_prompt(prompt: DeviceCodePrompt) -> None:
        url_to_show = prompt.verification_uri_complete or prompt.verification_uri
        print(
            f"Open {terminal_text(url_to_show)} and enter code: {terminal_text(prompt.user_code)}",
            file=sys.stderr,
        )

    timeout_seconds: float | None = None
    if args.timeout is not None:
        try:
            timeout_seconds = float(args.timeout)
        except ValueError as exc:
            raise ValueError("invalid_argument: --timeout must be a positive number of seconds") from exc
        if timeout_seconds != timeout_seconds or timeout_seconds <= 0.0:
            raise ValueError("invalid_argument: --timeout must be a positive number of seconds")

    result = login_device_flow_sync(
        csk_home,
        prof,
        posture=cfg.security_posture,
        on_prompt=_display_prompt,
        proxy_url=proxy_url,
        max_wait_seconds=timeout_seconds,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        probe_note = (
            f" zone={terminal_text(result.health_probe.observed_zone)}"
            if result.health_probe.observed_zone
            else ""
        )
        print(
            f"Authenticated gateway {terminal_text(prof.id)} as {terminal_text(result.subject)} "
            f"(epoch={result.epoch_state.epoch}, gen={result.epoch_state.login_generation}){probe_note}"
        )
    return EXIT_OK


def _cmd_logout(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    profiles, aliases = load_gateways_from_config(cfg)
    prof = _resolve_target_gateway(args.name, cfg, profiles, aliases)

    tombstone = logout_gateway(csk_home, prof, posture=cfg.security_posture)
    payload = {
        "gateway": prof.id,
        "epoch": tombstone.epoch,
        "login_generation": tombstone.login_generation,
        "revoked": tombstone.revoked,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Logged out gateway {terminal_text(prof.id)} (revoked at epoch {tombstone.epoch})")
    return EXIT_OK


def _cmd_set_secret(args: argparse.Namespace) -> int:
    use_stdin = bool(getattr(args, "stdin", False))
    if not use_stdin:
        stdin_is_tty = (
            sys.stdin is not None
            and callable(getattr(sys.stdin, "isatty", None))
            and bool(sys.stdin.isatty())
        )
        if is_non_interactive(args, require_stderr_tty=True) or not stdin_is_tty:
            raise ValueError(
                "non_interactive_required: csk gateway set-secret requires an interactive terminal or --stdin"
            )

    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    profiles, aliases = load_gateways_from_config(cfg)
    prof = resolve_gateway_reference(args.name, profiles, aliases)
    if prof.auth.mode != "static_secret":
        raise GatewayConfigError(
            "gateway_config_invalid",
            f"gateway {prof.id!r} has auth.mode={prof.auth.mode!r}; set-secret requires auth.mode='static_secret'",
        )
    enforce_min_custody_tier(
        cfg.security_min_custody_tier,
        CUSTODY_TIER_TIER1_SAME_UID,
        context=f"gateway {prof.id!r}",
    )

    prefix_arg: str | None = getattr(args, "prefix", None)
    normalized_prefix: str | None = None
    if prefix_arg is not None:
        if prefix_arg == "/":
            normalized_prefix = "/"
        elif prefix_arg.startswith("/"):
            normalized_prefix = validate_path_prefix(prefix_arg, context="--prefix")
        elif identifiers.is_valid_identifier(prefix_arg):
            normalized_prefix = prefix_arg
        else:
            raise GatewayConfigError(
                "gateway_config_invalid",
                f"--prefix must be a '/' path prefix or valid identifier",
            )

    if use_stdin:
        import selectors
        import time as _time

        # Read up to 65,536 secret bytes + 2 bytes (\r\n) + 1 sentinel byte to detect overflow/extra lines.
        max_read_bytes = 65_539
        stdin_fd: int | None = None
        if os.name == "posix":
            try:
                fd_cand = sys.stdin.fileno()
                if isinstance(fd_cand, int) and fd_cand >= 0:
                    stdin_fd = fd_cand
            except (AttributeError, OSError, ValueError):
                stdin_fd = None
        if stdin_fd is not None:
            buf = bytearray()
            deadline = _time.monotonic() + 30.0
            sel = selectors.DefaultSelector()
            try:
                registered = False
                try:
                    sel.register(stdin_fd, selectors.EVENT_READ)
                    registered = True
                except (OSError, ValueError):
                    registered = False
                while len(buf) < max_read_bytes:
                    try:
                        chunk_b = os.read(stdin_fd, min(8192, max_read_bytes - len(buf)))
                    except BlockingIOError:
                        rem = deadline - _time.monotonic()
                        if rem <= 0:
                            raise ValueError("invalid_argument: timed out waiting for non-blocking stdin secret")
                        if registered:
                            sel.select(timeout=min(0.25, rem))
                        else:
                            _time.sleep(min(0.01, rem))
                        continue
                    except InterruptedError:
                        continue
                    if chunk_b == b"":
                        break
                    buf.extend(chunk_b)
            finally:
                sel.close()
            if len(buf) >= max_read_bytes:
                raise ValueError(
                    "invalid_argument: gateway secret exceeds maximum length (65536 bytes)"
                )
            try:
                raw_input = bytes(buf).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    "invalid_argument: gateway secret must be a non-empty single-line printable ASCII value"
                ) from exc
        else:
            stdin_chunks: list[str] = []
            remaining = max_read_bytes
            while remaining > 0:
                chunk = sys.stdin.read(min(8192, remaining))
                if not chunk:
                    break
                stdin_chunks.append(chunk)
                remaining -= len(chunk)
            raw_input = "".join(stdin_chunks)
            if len(raw_input) >= max_read_bytes:
                raise ValueError(
                    "invalid_argument: gateway secret exceeds maximum length (65536 bytes)"
                )
        if raw_input.endswith("\r\n"):
            raw_secret = raw_input[:-2]
        elif raw_input.endswith("\n"):
            raw_secret = raw_input[:-1]
        else:
            raw_secret = raw_input
    else:
        label = (
            f"{terminal_text(prof.id)} ({terminal_text(normalized_prefix)})"
            if normalized_prefix is not None
            else terminal_text(prof.id)
        )
        raw_secret = getpass.getpass(f"Enter static secret for gateway {label}: ")

    if (
        not raw_secret
        or not raw_secret.strip()
        or len(raw_secret) > 65_536
        or len(raw_secret.encode("utf-8")) > 65_536
        or any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in raw_secret)
    ):
        raise ValueError(
            "invalid_argument: gateway secret must be a non-empty single-line printable ASCII value"
        )

    store = GatewayCredentialStore(csk_home, posture=cfg.security_posture)
    with GatewayLock(csk_home, prof.id):
        prev_epoch = store.read_epoch(prof.id)
        rotated = bool(prev_epoch is not None and not prev_epoch.revoked)
        existing_primary = ""
        existing_prefixes: dict[str, str] = {}
        if rotated:
            try:
                existing_rec = store.load_static_secret(prof)
            except GatewayKeychainError as exc:
                if exc.code in {"gateway_not_authenticated", "gateway_session_revoked"}:
                    existing_rec = None
                else:
                    raise
            if existing_rec is not None:
                existing_primary = existing_rec.secret
                existing_prefixes = dict(existing_rec.prefix_secrets)
        if normalized_prefix is not None:
            existing_prefixes[normalized_prefix] = raw_secret
            published = store.store_static_secret(
                prof,
                existing_primary,
                prefix_secrets=existing_prefixes,
            )
        else:
            published = store.store_static_secret(
                prof,
                raw_secret,
                prefix_secrets=existing_prefixes or None,
            )

    payload: dict[str, Any] = {
        "gateway": prof.id,
        "epoch": published.epoch,
        "login_generation": published.login_generation,
        "revoked": published.revoked,
        "rotated": rotated,
        "storage_tier": published.storage_tier,
        "custody_tier": CUSTODY_TIER_TIER1_SAME_UID,
        "prefix": normalized_prefix,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        verb = "Rotated" if rotated else "Stored"
        pfx_note = f" prefix={terminal_text(normalized_prefix)}" if normalized_prefix else ""
        print(
            f"{verb} static secret for gateway {terminal_text(prof.id)}{pfx_note} "
            f"(epoch={published.epoch}, gen={published.login_generation}, "
            f"custody_tier={CUSTODY_TIER_TIER1_SAME_UID})"
        )
    return EXIT_OK


def _cmd_start(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    status = gateway_pool.start_pool(csk_home, args.name, cfg=cfg)
    if args.json:
        print(json.dumps(status, indent=2, sort_keys=True))
    else:
        pool_id = str(status.get("pool_id", args.name))
        pid = status.get("pid")
        endpoints_raw = status.get("endpoints")
        endpoints: Mapping[str, Any] = endpoints_raw if isinstance(endpoints_raw, Mapping) else {}
        proxy_url = endpoints.get("proxy_url")
        holders = status.get("active_holder_count", 0)
        tier = str(status.get("custody_tier") or CUSTODY_TIER_TIER1_SAME_UID)
        verb = "Already running" if status.get("already_running") else "Started"
        url_part = f", url={terminal_text(proxy_url)}" if proxy_url else ""
        print(
            f"{verb} gateway pool {terminal_text(pool_id)} "
            f"(pid={pid}{url_part}, holders={holders}, custody_tier={terminal_text(tier)})"
        )
    return EXIT_OK


def _cmd_stop(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    result = gateway_pool.stop_pool(
        csk_home,
        args.name,
        force=bool(getattr(args, "force", False)),
        cfg=cfg,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        pool_id = str(result.get("pool_id", args.name))
        if result.get("already_stopped"):
            print(f"Gateway pool {terminal_text(pool_id)} is not running.")
        else:
            revoked = int(result.get("revoked_sessions", 0))
            rev_note = f" (revoked {revoked} active session(s))" if revoked else ""
            print(f"Stopped gateway pool {terminal_text(pool_id)}{rev_note}")
    return EXIT_OK


def _cmd_usage(args: argparse.Namespace) -> int:
    # Strictly offline, read-only (0 writes, 0 network).
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    gw_filter = getattr(args, "gateway", None)
    if gw_filter is not None:
        profiles, aliases = load_gateways_from_config(cfg)
        prof = resolve_gateway_reference(gw_filter, profiles, aliases)
        ledger_path = gateway_ledger.resolve_ledger_path(csk_home, prof.telemetry_sink)
    else:
        ledger_path = gateway_ledger.resolve_ledger_path(csk_home, None)

    report = gateway_ledger.query_usage(
        ledger_path,
        since=getattr(args, "since", None),
        group_by=str(getattr(args, "by", "model")),
        csk_home=csk_home,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        totals = report["totals"]
        groups = report["groups"]
        if totals["requests"] == 0 and not groups:
            print("No gateway usage recorded.")
        else:
            since_note = f" since={terminal_text(report['since'])}" if report.get("since") else ""
            print(f"Gateway usage (by {terminal_text(report['group_by'])}{since_note}):")
            for grp in groups:
                print(
                    f"  {terminal_text(grp['key'])}: requests={grp['requests']} "
                    f"in={grp['input_tokens']} out={grp['output_tokens']} "
                    f"cache_read={grp['cache_read_tokens']} cache_write={grp['cache_write_tokens']} "
                    f"rate_limited={grp['rate_limited']} refused={grp['refused']}"
                )
            print(
                f"Total: requests={totals['requests']} "
                f"in={totals['input_tokens']} out={totals['output_tokens']} "
                f"cache_read={totals['cache_read_tokens']} cache_write={totals['cache_write_tokens']} "
                f"rate_limited={totals['rate_limited']} refused={totals['refused']}"
            )
    return EXIT_OK


def _cmd_status(args: argparse.Namespace) -> int:
    # Offline & read-only by default; --online executes live health/zone probe.
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    sys_net, locks = _read_system_network_and_locks()
    profiles, aliases = load_gateways_from_config(cfg)
    chains = load_gateway_chains_from_config(cfg, profiles=profiles, aliases=aliases, require_hop_targets=False)
    store = GatewayCredentialStore(csk_home, posture=cfg.security_posture)

    if args.name is not None and args.name in chains:
        chain_cfg = chains[args.name]
        hops = gateway_chain.validate_gateway_chain(
            chain_cfg,
            profiles,
            aliases,
            min_custody_tier=cfg.security_min_custody_tier,
        )
        chain_digest = gateway_chain.compute_chain_digest_sha256(hops)
        p_status = gateway_pool.pool_status(csk_home, chain_cfg.id, cfg=cfg)
        chain_custody_tier = str(
            p_status.get("custody_tier")
            or (hops[0].custody_tier if hops else CUSTODY_TIER_TIER1_SAME_UID)
        )
        chain_row: dict[str, Any] = {
            "id": chain_cfg.id,
            "kind": "chain",
            "hops": [h.id for h in hops],
            "lifecycle": "shared_pool" if gateway_pool.is_shared_pool_hops(hops) else "per_session",
            "custody_tier": chain_custody_tier,
            "chain_digest_sha256": chain_digest,
            "pool": p_status,
            "online_checked": bool(args.online),
        }
        if args.online:
            enforce_min_custody_tier(
                cfg.security_min_custody_tier,
                CUSTODY_TIER_TIER1_SAME_UID,
                context=f"gateway chain {chain_cfg.id!r}",
            )
            egress = hops[-1]
            token: str | None = None
            if egress.auth.mode == "static_secret":
                with GatewayLock(csk_home, egress.id):
                    static_sec = store.load_static_secret(egress)
                    token = static_sec.secret_for_prefix(None) or (
                        static_sec.all_secrets()[0] if static_sec.all_secrets() else None
                    )
            elif egress.auth.mode != "none":
                with GatewayLock(csk_home, egress.id):
                    secret = store.load_session(egress)
                    token = secret.access_token
            proxy_url = egress.upstream_proxy or capture_host_proxy_url()
            probe = verify_health_probe_sync(egress, token, proxy_url=proxy_url)
            chain_row["health_probe"] = probe.to_dict()
        if args.json:
            print(json.dumps({"online": bool(args.online), "chain": chain_row, "pool": p_status}, indent=2, sort_keys=True))
        else:
            pool_state = (
                f"running(pid={p_status.get('pid')}, holders={p_status.get('active_holder_count', 0)})"
                if p_status.get("running")
                else "stopped"
            )
            hop_list = " -> ".join(terminal_text(h.id) for h in hops)
            print(
                f"{terminal_text(chain_cfg.id)}: chain [{hop_list}] "
                f"(lifecycle={terminal_text(chain_row['lifecycle'])}, "
                f"custody_tier={terminal_text(chain_custody_tier)}, pool={pool_state})"
            )
        return EXIT_OK

    if args.name is not None:
        targets = [resolve_gateway_reference(args.name, profiles, aliases)]
    else:
        targets = [profiles[k] for k in sorted(profiles)]

    rows: list[dict[str, Any]] = []
    for prof in targets:
        meta = store.inspect_metadata_offline(prof, check_backend=False)
        locked = _is_gateway_system_locked(prof.id, cfg, sys_net, locks, profiles, aliases)
        drift = catalog.detect_gateway_drift(cfg, csk_home, prof.id, sys_net=sys_net, sys_locks=locks)
        p_status = gateway_pool.pool_status(csk_home, prof.id, cfg=cfg)
        row: dict[str, Any] = {
            "id": prof.id,
            "url": prof.url,
            "lifecycle": prof.lifecycle,
            "system_locked": locked,
            "online_checked": bool(args.online),
            "template_ref": prof.template_ref,
            "template_drifted": bool(drift and drift.drifted),
            "template_latest_digest": drift.latest_digest if drift else None,
            **meta.to_dict(),
        }
        if prof.lifecycle == "shared_pool" or p_status.get("running"):
            row["pool"] = p_status
        if args.online:
            enforce_min_custody_tier(
                cfg.security_min_custody_tier,
                CUSTODY_TIER_TIER1_SAME_UID,
                context=f"gateway {prof.id!r}",
            )
            token = None
            if prof.auth.mode == "static_secret":
                with GatewayLock(csk_home, prof.id):
                    static_sec = store.load_static_secret(prof)
                    token = static_sec.secret_for_prefix(None) or (
                        static_sec.all_secrets()[0] if static_sec.all_secrets() else None
                    )
            elif prof.auth.mode != "none":
                with GatewayLock(csk_home, prof.id):
                    secret = store.load_session(prof)
                    token = secret.access_token
            proxy_url = prof.upstream_proxy or capture_host_proxy_url()
            probe = verify_health_probe_sync(prof, token, proxy_url=proxy_url)
            row["health_probe"] = probe.to_dict()
        rows.append(row)

    chain_rows: list[dict[str, Any]] = []
    if args.name is None and chains:
        for cid in sorted(chains):
            ccfg = chains[cid]
            try:
                chops = gateway_chain.validate_gateway_chain(
                    ccfg, profiles, aliases, min_custody_tier=cfg.security_min_custody_tier
                )
            except GatewayConfigError as exc:
                cpool = gateway_pool.pool_status(csk_home, ccfg.id, cfg=cfg)
                chain_rows.append(
                    {
                        "id": ccfg.id,
                        "hops": list(ccfg.hops),
                        "lifecycle": "unknown",
                        "custody_tier": str(cpool.get("custody_tier") or CUSTODY_TIER_TIER1_SAME_UID),
                        "chain_digest_sha256": cpool.get("chain_digest_sha256"),
                        "pool": cpool,
                        "reason_code": exc.code,
                        "error": str(exc),
                    }
                )
                continue
            cpool = gateway_pool.pool_status(csk_home, ccfg.id, cfg=cfg)
            chain_rows.append(
                {
                    "id": ccfg.id,
                    "hops": [h.id for h in chops],
                    "lifecycle": "shared_pool" if gateway_pool.is_shared_pool_hops(chops) else "per_session",
                    "custody_tier": str(
                        cpool.get("custody_tier")
                        or (chops[0].custody_tier if chops else CUSTODY_TIER_TIER1_SAME_UID)
                    ),
                    "chain_digest_sha256": gateway_chain.compute_chain_digest_sha256(chops),
                    "pool": cpool,
                }
            )

    if args.json:
        out_doc: dict[str, Any] = {"online": bool(args.online), "gateways": rows}
        if chain_rows:
            out_doc["chains"] = chain_rows
        print(json.dumps(out_doc, indent=2, sort_keys=True))
    elif not rows and not chain_rows:
        print("No gateways configured.")
    else:
        for row in rows:
            state = "revoked" if row["revoked"] else (
                "expired" if (row["authenticated"] and row["expired"]) else (
                    "authenticated" if row["authenticated"] else "unauthenticated"
                )
            )
            extra = ""
            if row.get("pool"):
                ps = row["pool"]
                if ps.get("running"):
                    extra += f" pool=running(pid={ps.get('pid')},holders={ps.get('active_holder_count', 0)})"
                else:
                    extra += " pool=stopped"
                if ps.get("error"):
                    extra += f" error={terminal_text(ps.get('reason_code') or ps['error'])}"
            if row.get("health_probe"):
                hp = row["health_probe"]
                if hp.get("skipped"):
                    extra += " probe=skipped"
                else:
                    extra += f" probe=ok(zone={terminal_text(hp.get('observed_zone', ''))})"
            if row.get("template_drifted"):
                extra += " drift=yes"
            if row.get("issue") and row["issue"] != "revoked":
                extra += f" issue={terminal_text(row['issue'])}"
            print(
                f"{terminal_text(row['id'])}: {state} "
                f"(epoch={row['epoch']}, gen={row['login_generation']}, "
                f"tier={terminal_text(row['storage_tier'])}, "
                f"custody_tier={terminal_text(row['custody_tier'])}, "
                f"slot={terminal_text(row['slot_key_prefix'])}){extra}"
            )
        for crow in chain_rows:
            ps = crow["pool"]
            pstr = (
                f"running(pid={ps.get('pid')},holders={ps.get('active_holder_count', 0)})"
                if ps.get("running")
                else "stopped"
            )
            hop_list = " -> ".join(terminal_text(h) for h in crow["hops"])
            err_suffix = (
                f" error={terminal_text(crow['reason_code'] or crow['error'])}"
                if crow.get("error")
                else ""
            )
            print(
                f"chain {terminal_text(crow['id'])}: [{hop_list}] "
                f"(lifecycle={terminal_text(crow['lifecycle'])}, "
                f"custody_tier={terminal_text(crow['custody_tier'])}, pool={pstr}){err_suffix}"
            )
    return EXIT_OK


def dispatch_gateway(args: argparse.Namespace) -> int:
    """Dispatch parsed ``csk gateway <subcommand>`` invocations."""
    action = getattr(args, "gateway_command", None)
    if action == "add":
        return _cmd_add(args)
    if action == "list":
        return _cmd_list(args)
    if action == "show":
        return _cmd_show(args)
    if action == "alias":
        return _cmd_alias(args)
    if action == "sync":
        return _cmd_sync(args)
    if action == "remove":
        return _cmd_remove(args)
    if action == "login":
        return _cmd_login(args)
    if action == "logout":
        return _cmd_logout(args)
    if action == "set-secret":
        return _cmd_set_secret(args)
    if action == "start":
        return _cmd_start(args)
    if action == "stop":
        return _cmd_stop(args)
    if action == "status":
        return _cmd_status(args)
    if action == "usage":
        return _cmd_usage(args)
    raise ValueError(f"usage: unknown gateway command: {action}")
