"""Hardened Git catalog system, closed gateway template validation, and slot DI.

Design and security invariants:
- Catalog repositories expose a root ``catalog.json`` fetched via hardened zero-hook
  Git admission enforcing ``repository_policy``, ``allowed_sources``, and
  ``source_signers`` / ``require_source_signers``.
- Catalog snapshots live under ``~/.cocoaskills/catalogs/<name>/`` (``0700`` dir,
  ``0600`` metadata/manifest, symlink-safe ``follow_symlinks=False`` reads).
- ``gateway_templates`` use a closed narrow allowlist that strictly rejects host-trust
  and privilege fields (``ca_bundle_path``, ``upstream_proxy``, ``aliases``,
  ``keychain_namespace``, ``capability_header``, DLP/redaction/TLS toggles) and
  validates HTTPS URLs (no trailing slash), PSL-checked host rules, disjoint
  allow/block/no-proxy sets, full-segment ``provider_prefixes``, and symmetric
  forbidden-header checks across BOTH ``auth_header`` and ``extra_headers``.
- ``hardened`` posture defaults ``allow_gateway_templates = False`` unless explicitly
  enabled; ``standard``/``permissive`` default ``True`` unless ``--no-gateway-templates``
  or ``network.allow_gateway_templates = false``.
- ``resolve_gateway_slot()`` enforces live-system-first 5-step resolution:
  (1) live System Policy lock & ``allowed_gateway_origins[]`` ceiling FIRST (even
      overriding older consumer receipts),
  (2) existing consumer-bound ``(catalog_id, profile_name, slot) -> gateway_id``
      receipt in ``state/catalog-bindings.json``,
  (3) operator ``--bind-gateway`` or unique operator local alias (``gateway alias``),
  (4) digest-bound template admission with full effective diff, TTY or
      ``--confirm-gateway-digest`` consent, and lock-scoped digest re-verification,
  (5) unresolved required slot -> fail-closed ``gateway_slot_unbound``.
- ``catalog update`` refreshes catalog snapshots ONLY — it NEVER mutates already-admitted
  gateways in ``config.json#network.gateways`` or already-bound consumer receipts.
  Updates require explicit ``csk gateway sync`` with full diff, digest consent, and
  ``.epoch`` tombstone revocation BEFORE Keychain cleanup on identity change.
- ``catalog list``, ``catalog show``, and drift inspection are strictly offline and
  read-only (0 network calls, 0 writes).
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
from typing import Any, Literal
import unicodedata
import urllib.parse

from . import (
    config,
    gateway_connect,
    git_admission,
    identifiers,
    launch_defaults,
    model_fetchers,
    protocol_json,
    transactions,
)
from .exit_codes import EXIT_OK, is_non_interactive
from .gateway_auth import logout_gateway
from .gateway_config import (
    GatewayConfigError,
    GatewayProfile,
    _is_ip_or_numeric_host,
    _validate_host_rule_list,
    load_gateways_from_config,
    normalize_gateway_url,
    normalize_origin,
    parse_gateway_profile,
    resolve_gateway_reference,
    validate_gateway_layer,
)
from .gateway_keychain import (
    GatewayKeychainError,
    _ensure_private_dir,
    jcs_canonicalize,
    slot_key_for_gateway,
)
from .locking import ManagerHomeLock
from .source_identity import is_allowed
from .sources import modes, skillfile_v2, transport
from .sources.errors import SourceError
from .terminal import terminal_text

CATALOG_MANIFEST_FILENAME = "catalog.json"
CATALOG_METADATA_FILENAME = "metadata.json"
CATALOG_TREE_DIRNAME = "tree"
CATALOGS_DIRNAME = "catalogs"
CATALOG_BINDINGS_RELPATH = Path("state") / "catalog-bindings.json"

CATALOG_MANIFEST_SCHEMA_VERSION = 1
CATALOG_MANIFEST_SCHEMA_VERSION_V2 = 2
SUPPORTED_CATALOG_SCHEMA_VERSIONS: frozenset[int] = frozenset({1, 2})
CATALOG_SCHEMA_V2_ID = "curator-catalog/2"
CATALOG_METADATA_SCHEMA_VERSION = 1
CATALOG_BINDINGS_SCHEMA_VERSION = 1

_MAX_CATALOG_JSON_BYTES = 4 * 1024 * 1024  # 4 MiB ceiling for catalog.json
_MAX_BINDINGS_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB ceiling for catalog-bindings.json
_MAX_TREE_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB ceiling for cached snapshot tree

_SLOT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_RESERVED_CATALOG_NAMES: frozenset[str] = frozenset(
    {"direct", "inherit", "auto", "none", "local", "default", "system", "_direct", "_local"}
)

CatalogEntryKind = Literal["profile", "overlay", "skill", "gateway", "model"]
GatewaySlotSourceKind = Literal[
    "system_locked",
    "receipt",
    "operator_bind",
    "operator_alias",
    "catalog_template",
    "unbound_optional",
]

# Closed narrow allowlist for catalog gateway_templates.<name> (v1 and canonical curator-catalog/2).
ALLOWED_TEMPLATE_FIELDS: frozenset[str] = frozenset(
    {
        "url",
        "description",
        "display_name",
        "upstream_base_url",
        "issuer",
        "client_id",
        "auth",
        "auth_header",
        "extra_headers",
        "provider_prefixes",
        "provider_upstream_map",
        "blocked_agent_path_prefixes",
        "connect_relay",
        "connect_broker_url",
        "connect_login_allowed_hosts",
        "connect_run_allowed_hosts",
        "health_probe",
        "stream_idle_timeout_seconds",
        "max_header_bytes",
        "extensions",
    }
)

_V2_FLAT_TEMPLATE_FIELDS: frozenset[str] = frozenset(
    {
        "display_name",
        "upstream_base_url",
        "issuer",
        "client_id",
        "connect_broker_url",
        "connect_login_allowed_hosts",
        "connect_run_allowed_hosts",
    }
)

_V2_GATEWAY_TEMPLATE_KEYS: frozenset[str] = frozenset(
    {
        "display_name",
        "upstream_base_url",
        "issuer",
        "client_id",
        "auth_header",
        "extra_headers",
        "provider_prefixes",
        "connect_broker_url",
        "connect_login_allowed_hosts",
        "connect_run_allowed_hosts",
        "extensions",
    }
)

# Explicitly enumerated high-risk fields forbidden in catalog gateway_templates
# (defense-in-depth alongside ALLOWED_TEMPLATE_FIELDS closed validation).
FORBIDDEN_TEMPLATE_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "aliases",
        "ca_bundle_path",
        "ca_bundle",
        "ca_pem",
        "ca_cert",
        "ca_certs",
        "upstream_proxy",
        "keychain_namespace",
        "capability_header",
        "dlp",
        "disable_dlp",
        "disable_redaction",
        "redaction",
        "redact_tokens",
        "skip_redaction",
        "allow_insecure_tls",
        "insecure_tls",
        "verify_tls",
        "skip_tls_verify",
        "tls_verify",
        "source",
        "template_ref",
        "template_digest",
        "system_locked",
        "locked",
    }
)

# Keys stripped from GatewayProfile.to_dict() when computing canonical template digest
# and performing drift comparisons so operator-local custody/CA/proxy/aliases never drift.
_OPERATOR_LOCAL_GATEWAY_KEYS: frozenset[str] = frozenset(
    {
        "aliases",
        "ca_bundle_path",
        "upstream_proxy",
        "keychain_namespace",
        "source",
        "template_ref",
        "template_digest",
    }
)

_CATALOG_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "schema",
        "schema_version",
        "catalog_id",
        "id",
        "name",
        "title",
        "display_name",
        "description",
        "version",
        "published_at",
        "updated_at",
        "generated_at",
        "maintainers",
        "profiles",
        "overlays",
        "skills",
        "gateway_templates",
        "models",
        "extensions",
    }
)

_V2_CATALOG_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "schema_version",
        "catalog_id",
        "gateway_templates",
        "profiles",
        "overlays",
        "skills",
        "models",
        "extensions",
    }
)

_V2_PROFILE_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "display_name",
        "source",
        "dir",
        "recommended_overlays",
        "gateway_slot",
        "gateway_mode",
        "recommended_launch_params",
        "extensions",
    }
)

_V2_OVERLAY_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "display_name",
        "source",
        "dir",
        "default_weight",
        "extensions",
    }
)

_V2_SKILL_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "display_name",
        "source",
        "dir",
        "extensions",
    }
)

_V2_MODEL_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "display_name",
        "family",
        "dialects",
        "supported_engines",
        "artifacts",
        "extensions",
    }
)

_PROFILE_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "git",
        "path",
        "source",
        "dir",
        "directory",
        "display_name",
        "tag",
        "branch",
        "revision",
        "range",
        "description",
        "gateway_slot",
        "gateway_mode",
        "gateway_template",
        "recommended_overlays",
        "recommended_launch_params",
        "extensions",
    }
)

_OVERLAY_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "git",
        "path",
        "source",
        "dir",
        "directory",
        "display_name",
        "tag",
        "branch",
        "revision",
        "range",
        "default_weight",
        "weight",
        "description",
        "extensions",
    }
)

_SKILL_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "git",
        "source",
        "dir",
        "directory",
        "display_name",
        "tag",
        "branch",
        "revision",
        "description",
        "extensions",
    }
)

_MODEL_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "display_name",
        "family",
        "description",
        "params_billions",
        "quantization",
        "context_length",
        "min_ram_gb",
        "min_vram_gb",
        "engines",
        "supported_engines",
        "dialects",
        "dialect_prefixes",
        "artifacts",
        "variants",
        "quants",
        "launch_presets",
        "recommended_launch_params",
        "tags",
        "license",
        "architecture",
        "modalities",
        "capabilities",
        "extensions",
    }
)

_SUPPORTED_CATALOG_DIALECTS: frozenset[str] = frozenset(
    {"anthropic", "openai_responses", "openai_chat", "openai_completions", "antigravity"}
)

_FORBIDDEN_RECOMMENDED_LAUNCH_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "permissions",
        "allow_destructive_bypass",
        "bypass",
        "yolo",
        "args",
        "ca_bundle_path",
        "upstream_proxy",
        "executable",
        "binary",
        "command",
        "argv",
        "shell",
    }
)

_V2_SAFE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9_-])?$")
_V2_WINDOWS_RESERVED: frozenset[str] = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"{prefix}{idx}" for prefix in ("com", "lpt") for idx in range(10)}
)
_V2_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_V2_PROVIDER_PREFIX_VAL_RE = re.compile(r"^(/[A-Za-z0-9._~-]+)+$")
_V2_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}$")
_V2_HF_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_V2_HF_REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_V2_MAGNET_RE = re.compile(r"^magnet:\?xt=urn:btih:[0-9a-fA-F]{40}(&[A-Za-z0-9._~%+=:/-]+)*$")
_V2_QUANT_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_V2_PRESET_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_V2_PROVIDER_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_V2_OVERLAY_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}$")
_V2_SAFE_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_V2_EXTENSION_KEY_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+/[a-z0-9][a-z0-9._-]{0,63}$")
_V2_MODEL_FORMATS: frozenset[str] = frozenset({"gguf", "safetensors", "mlx"})
_V2_MODEL_ACCELERATORS: frozenset[str] = frozenset({"metal", "cuda", "rocm", "cpu"})
_V2_MODEL_ENGINES: frozenset[str] = frozenset({"llama.cpp", "strata", "mlx-lm", "vllm", "ollama"})
_V2_MODEL_FETCHERS: frozenset[str] = frozenset({"https", "huggingface", "local_file", "bittorrent"})
_V2_ARTIFACT_KEYS: frozenset[str] = frozenset(
    {"format", "min_hardware", "recommended_hardware", "files", "sources", "launch_presets"}
)
_V2_SOURCE_KEYS_BY_FETCHER: dict[str, frozenset[str]] = {
    "https": frozenset({"fetcher", "url"}),
    "huggingface": frozenset({"fetcher", "repo", "revision", "file"}),
    "bittorrent": frozenset({"fetcher", "magnet", "torrent_url", "file_index"}),
    "local_file": frozenset({"fetcher", "path"}),
}
_V2_SOURCE_KEYS: frozenset[str] = frozenset().union(*_V2_SOURCE_KEYS_BY_FETCHER.values())
_V2_LAUNCH_PRESET_KEYS: frozenset[str] = frozenset(
    {
        "min_memory_gb",
        "ctx_size",
        "gpu_layers",
        "flash_attn",
        "cache_type_k",
        "cache_type_v",
        "parallel",
        "temperature_milli",
        "jinja",
        "reasoning_format",
    }
)
_V2_CACHE_TYPES: frozenset[str] = frozenset({"f16", "q8_0", "q4_0", "q4_1", "iq4_nl", "q5_0", "q5_1"})
_V2_REASONING_FORMATS: frozenset[str] = frozenset({"none", "deepseek", "deepseek-legacy", "auto"})
_V2_EFFORT_VALUES: frozenset[str] = frozenset({"low", "medium", "high", "max"})
_MAX_UINT53 = (1 << 53) - 1

_FORBIDDEN_MODEL_PRESET_KEYS: frozenset[str] = frozenset(
    {
        "executable",
        "binary",
        "command",
        "argv",
        "extra_args",
        "operator_extra_args",
        "shell",
        "env",
    }
)


class CatalogError(ValueError):
    """Typed catalog / gateway-template / slot-resolution refusal carrying a machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# Internal low-level helpers
# ---------------------------------------------------------------------------

def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _has_control_or_newline(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"}
        for ch in value
    )


def _validate_catalog_name(raw: Any, *, code: str = "catalog_config_invalid") -> str:
    if not isinstance(raw, str) or not identifiers.is_valid_identifier(raw):
        raise CatalogError(code, f"invalid catalog identifier {raw!r}")
    if raw.lower() in _RESERVED_CATALOG_NAMES:
        raise CatalogError(code, f"catalog name {raw!r} is reserved")
    return raw


def _validate_entry_name(raw: Any, *, context: str, code: str = "catalog_manifest_invalid") -> str:
    if not isinstance(raw, str) or not identifiers.is_valid_identifier(raw):
        raise CatalogError(code, f"{context}: invalid entry identifier {raw!r}")
    return raw


def validate_gateway_slot_name(raw: Any, *, code: str = "catalog_manifest_invalid") -> str:
    """Validate a portable ``gateway_slot`` identifier (``^[a-z0-9][a-z0-9._-]{0,63}$``)."""
    if not isinstance(raw, str) or not _SLOT_ID_RE.fullmatch(raw) or not identifiers.is_valid_identifier(raw):
        raise CatalogError(code, f"invalid gateway_slot identifier {raw!r}")
    if raw in {"direct", "inherit", "auto", "none", "local"}:
        raise CatalogError(code, f"gateway_slot {raw!r} is reserved")
    return raw


def _validate_binding_catalog_id(raw: Any) -> str:
    if raw is None or raw == "":
        return "_direct"
    if not isinstance(raw, str):
        raise CatalogError("catalog_binding_invalid", "catalog_id must be a string")
    if raw in {"_direct", "_local"}:
        return raw
    if not identifiers.is_valid_identifier(raw):
        raise CatalogError("catalog_binding_invalid", f"invalid catalog_id {raw!r}")
    return raw


def normalize_gateway_digest(raw: str) -> str:
    """Validate and normalize a SHA-256 template digest to ``sha256:<lowercase-hex64>``."""
    if not isinstance(raw, str) or not raw:
        raise CatalogError("catalog_config_invalid", "gateway digest must be a non-empty sha256:<hex64> string")
    candidate = raw.strip()
    if candidate.startswith("sha256:"):
        hex_part = candidate[len("sha256:") :]
    else:
        hex_part = candidate
    if not _HEX64_RE.fullmatch(hex_part):
        raise CatalogError(
            "catalog_config_invalid",
            "gateway digest must be a 64-character SHA-256 hex digest (optionally prefixed with 'sha256:')",
        )
    return "sha256:" + hex_part.lower()


def _optional_description(raw: Any, *, context: str) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str) or len(raw) > 2048 or _has_control_or_newline(raw):
        raise CatalogError("catalog_manifest_invalid", f"{context}.description: must be a clean string")
    return raw


def _check_config_path_safe(cfg_path: Path) -> None:
    if cfg_path.is_symlink() or cfg_path.parent.is_symlink():
        raise CatalogError("catalog_store_untrusted", "config path must not be a symlink")


def _read_user_config_raw(cfg_path: Path) -> dict[str, Any]:
    if config.config_file_missing(cfg_path):
        return {
            "schema_version": config.LATEST_SCHEMA_VERSION,
            "skills_root": str(cfg_path.parent / "skills"),
            "projects": {},
        }
    loaded = protocol_json.loads(protocol_json.read_bytes(cfg_path, follow_symlinks=False))
    if not isinstance(loaded, dict):
        raise CatalogError("catalog_config_invalid", "global config must be a JSON object")
    return dict(loaded)


def _atomic_write_private_bytes(path: Path, payload: bytes, *, mode: int = 0o600) -> None:
    """Atomically write ``payload`` to ``path`` (temp + fsync + os.replace) with ``0600`` mode."""
    parent = path.parent
    _ensure_private_dir(parent, create=True, strict_0700=True)
    if os.path.lexists(path):
        try:
            info = path.lstat()
        except OSError as exc:
            raise CatalogError("catalog_store_untrusted", f"cannot stat {path}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise CatalogError("catalog_store_untrusted", f"refusing to overwrite non-regular file {path}")

    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=parent)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        transactions._sync_directory(parent)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _read_private_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    """Read a regular non-symlink file with bounded size and POSIX permission hygiene."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise CatalogError("catalog_store_untrusted", f"cannot inspect {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise CatalogError("catalog_store_untrusted", f"refusing to read non-regular or symlink file {path}")
    if sys.platform != "win32":
        if info.st_uid != os.geteuid():
            raise CatalogError("catalog_store_untrusted", f"owner mismatch on {path}")
        if info.st_mode & 0o022:
            raise CatalogError("catalog_store_untrusted", f"unsafe group/world-writable permissions on {path}")
    if info.st_size > max_bytes:
        raise CatalogError("catalog_store_untrusted", f"file exceeds size limit ({max_bytes} bytes): {path}")
    try:
        data = protocol_json.read_bytes(path, follow_symlinks=False)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CatalogError("catalog_store_untrusted", f"symlink refused at {path}") from exc
        raise CatalogError("catalog_store_untrusted", f"cannot read {path}: {exc}") from exc
    if len(data) > max_bytes:
        raise CatalogError("catalog_store_untrusted", f"file exceeds size limit ({max_bytes} bytes): {path}")
    return data


def _read_live_system_policy() -> tuple[dict[str, Any], set[str], dict[str, Any]]:
    """Read live System Policy ``(system_network, system_locks, full_system_doc)``."""
    sys_path = config.system_config_path()
    try:
        config.verify_system_config_custody(sys_path)
        sys_doc = config._read_config_object(sys_path, "system")
    except config.ConfigError as exc:
        raise CatalogError("policy_widening_forbidden", str(exc)) from exc
    if sys_doc is None:
        return {}, set(), {}
    sys_net = sys_doc.get("network")
    locks_raw = sys_doc.get("locked", [])
    locks = set(locks_raw) if isinstance(locks_raw, list) else set()
    return (dict(sys_net) if isinstance(sys_net, dict) else {}), locks, dict(sys_doc)


def _is_route_locked_direct(
    cfg: config.GlobalConfig,
    sys_net: Mapping[str, Any],
    sys_locks: Collection[str],
) -> bool:
    """Return ``True`` when live System Policy locks ``network.route`` to ``"direct"``."""
    if "network.route" not in sys_locks:
        return False
    raw_route = sys_net.get("route")
    effective_route = raw_route if isinstance(raw_route, str) and raw_route else cfg.network.route
    return effective_route == "direct"


def _system_locked_gateway_info(
    cfg: config.GlobalConfig,
    sys_net: Mapping[str, Any],
    sys_locks: Collection[str],
    profiles: Mapping[str, GatewayProfile] | None = None,
    aliases: Mapping[str, str] | None = None,
) -> tuple[GatewayProfile | None, set[str]]:
    """Return ``(locked_gateway_profile, system_policy_aliases_for_it)`` if a gateway is system-locked.

    Evaluates strictly from the live System Policy layer FIRST so stale user-layer gateway
    definitions colliding with newly rolled-out System Policy aliases can never break Step 1.
    """
    raw_sys_gws = sys_net.get("gateways")
    sys_gws: Mapping[str, Any] = raw_sys_gws if isinstance(raw_sys_gws, Mapping) else {}
    raw_sys_aliases = sys_net.get("gateway_aliases")
    sys_aliases_map: Mapping[str, Any] = raw_sys_aliases if isinstance(raw_sys_aliases, Mapping) else {}

    locked_ref: str | None = None
    if "network.gateway" in sys_locks:
        raw_gw = sys_net.get("gateway") if sys_net.get("gateway") is not None else cfg.network.gateway
        if isinstance(raw_gw, str) and raw_gw:
            locked_ref = raw_gw
    elif "network.route" in sys_locks and (sys_net.get("route") or cfg.network.route) in {"gateway", "proxy"}:
        raw_gw = sys_net.get("gateway")
        if isinstance(raw_gw, str) and raw_gw:
            locked_ref = raw_gw
        elif len(sys_gws) == 1:
            locked_ref = next(iter(sys_gws))

    if locked_ref is None:
        return None, set()

    # Parse ONLY System Policy gateways first!
    sys_profiles: dict[str, GatewayProfile] = {}
    sys_alias_to_id: dict[str, str] = {}
    if sys_gws:
        try:
            sys_profiles, sys_alias_to_id = validate_gateway_layer(
                sys_gws,
                {k: v for k, v in sys_aliases_map.items() if isinstance(k, str) and isinstance(v, str)},
                posture=cfg.security_posture,
                require_alias_targets=False,
            )
        except GatewayConfigError:
            if locked_ref in sys_gws:
                try:
                    p = parse_gateway_profile(locked_ref, sys_gws[locked_ref], posture=cfg.security_posture)
                    sys_profiles[p.id] = p
                except GatewayConfigError:
                    pass

    locked_profile: GatewayProfile | None = None
    if sys_profiles:
        try:
            locked_profile = resolve_gateway_reference(locked_ref, sys_profiles, sys_alias_to_id)
        except GatewayConfigError:
            locked_profile = None

    if locked_profile is None and profiles is not None:
        try:
            locked_profile = resolve_gateway_reference(locked_ref, profiles, aliases)
        except GatewayConfigError as exc:
            raise CatalogError(
                "gateway_slot_incompatible",
                f"system-locked gateway {locked_ref!r} is not resolvable: {exc}",
            ) from exc

    if locked_profile is None:
        # Fallback: parse merged user config if System Policy locked gateway by ID defined in user config.
        try:
            merged_profiles, merged_aliases = load_gateways_from_config(cfg)
            locked_profile = resolve_gateway_reference(locked_ref, merged_profiles, merged_aliases)
        except GatewayConfigError as exc:
            raise CatalogError(
                "gateway_slot_incompatible",
                f"system-locked gateway {locked_ref!r} is not resolvable: {exc}",
            ) from exc

    # Collect ONLY System Policy aliases (never operator-local aliases) for compatibility matching!
    sys_aliases: set[str] = set()
    sys_gw_raw = sys_gws.get(locked_profile.id)
    if isinstance(sys_gw_raw, Mapping):
        raw_al = sys_gw_raw.get("aliases")
        if isinstance(raw_al, list):
            for item in raw_al:
                if isinstance(item, str) and item:
                    sys_aliases.add(item)
    for al_key, al_tgt in sys_aliases_map.items():
        if isinstance(al_key, str) and al_tgt == locked_profile.id:
            sys_aliases.add(al_key)
    return locked_profile, sys_aliases


def _effective_allowed_gateway_origins(
    cfg: config.GlobalConfig,
    sys_net: Mapping[str, Any],
) -> set[str] | None:
    """Return normalized ``network.allowed_gateway_origins`` enforcing live System Policy ceiling.

    ``None`` means unrestricted; an empty set admits nothing. When both the live
    System Policy and the effective config carry a list, only their intersection
    is admitted.
    """

    def _normalize(raw_list: Collection[Any]) -> set[str]:
        allowed: set[str] = set()
        for item in raw_list:
            try:
                allowed.add(normalize_origin(item, field_name="network.allowed_gateway_origins"))
            except GatewayConfigError as exc:
                raise CatalogError("catalog_config_invalid", str(exc)) from exc
        return allowed

    sys_origins = sys_net.get("allowed_gateway_origins")
    sys_allowed = _normalize(sys_origins) if isinstance(sys_origins, list) else None
    cfg_origins = cfg.network.allowed_gateway_origins
    cfg_allowed = _normalize(cfg_origins) if cfg_origins is not None else None
    if sys_allowed is None:
        return cfg_allowed
    if cfg_allowed is None:
        return sys_allowed
    return sys_allowed & cfg_allowed


def _assert_origin_allowed(origin: str, allowed_origins: Collection[str] | None, *, context: str) -> None:
    if allowed_origins is None:
        return
    if origin not in allowed_origins:
        raise CatalogError(
            "policy_widening_forbidden",
            f"{context}: gateway origin {origin!r} is not permitted by network.allowed_gateway_origins "
            "(gateway_origin_disallowed)",
        )


def _assert_profile_origins_allowed(
    profile: GatewayProfile,
    allowed_origins: Collection[str] | None,
    *,
    context: str,
) -> None:
    if allowed_origins is None:
        return
    if profile.origin is not None:
        _assert_origin_allowed(profile.origin, allowed_origins, context=context)
    elif profile.driver != "policy-proxy":
        raise CatalogError(
            "policy_widening_forbidden",
            f"{context}: gateway origin is missing and cannot satisfy network.allowed_gateway_origins "
            "(gateway_origin_disallowed)",
        )
    broker_orig = profile.connect_broker_origin
    if broker_orig is not None:
        _assert_origin_allowed(
            broker_orig,
            allowed_origins,
            context=f"{context}.connect_relay.broker_url",
        )


def _profile_origins_allowed(
    profile: GatewayProfile,
    allowed_origins: Collection[str] | None,
) -> tuple[bool, str | None]:
    if allowed_origins is None:
        return True, None
    if profile.origin is not None:
        if profile.origin not in allowed_origins:
            return (
                False,
                f"gateway origin {profile.origin!r} is not permitted by "
                "network.allowed_gateway_origins (gateway_origin_disallowed)",
            )
    elif profile.driver != "policy-proxy":
        return (
            False,
            "gateway origin is missing and not permitted by "
            "network.allowed_gateway_origins (gateway_origin_disallowed)",
        )
    broker_orig = profile.connect_broker_origin
    if broker_orig is not None and broker_orig not in allowed_origins:
        return (
            False,
            f"gateway connect_relay.broker_url origin {broker_orig!r} is not permitted by "
            "network.allowed_gateway_origins (gateway_origin_disallowed)",
        )
    return True, None


def _is_gateway_system_locked(
    gw_id: str,
    cfg: config.GlobalConfig,
    sys_net: Mapping[str, Any],
    sys_locks: Collection[str],
    profiles: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str],
) -> bool:
    sys_gateways = sys_net.get("gateways")
    if isinstance(sys_gateways, Mapping) and gw_id in sys_gateways:
        return True
    if "network.gateway" in sys_locks and cfg.network.gateway is not None:
        try:
            locked_prof = resolve_gateway_reference(cfg.network.gateway, profiles, aliases)
            if locked_prof.id == gw_id:
                return True
        except GatewayConfigError:
            if cfg.network.gateway == gw_id:
                return True
    if "network.route" in sys_locks and cfg.network.route in {"gateway", "proxy"}:
        if cfg.network.gateway == gw_id or (len(profiles) == 1 and gw_id in profiles):
            return True
    return False


# ---------------------------------------------------------------------------
# Public Dataclasses (Catalogs, Entries, Templates, Models, Receipts, Drift)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CatalogRef:
    """Parsed ``<catalog>/<entry>`` short-name reference."""

    catalog: str
    entry: str

    @property
    def canonical(self) -> str:
        return f"{self.catalog}/{self.entry}"


@dataclass(frozen=True)
class CatalogRecord:
    """Registered catalog entry stored in ``config.json#catalogs.<name>``."""

    name: str
    url: str
    allow_gateway_templates: bool
    ref: str | None = None
    ref_kind: str | None = None
    commit: str | None = None
    manifest_digest: str | None = None
    source_identity: str | None = None
    signer: str | None = None
    updated_at: str | None = None

    def to_config_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "url": self.url,
            "allow_gateway_templates": self.allow_gateway_templates,
        }
        if self.ref is not None:
            out["ref"] = self.ref
        if self.ref_kind is not None:
            out["ref_kind"] = self.ref_kind
        if self.commit is not None:
            out["commit"] = self.commit
        if self.manifest_digest is not None:
            out["manifest_digest"] = self.manifest_digest
        if self.source_identity is not None:
            out["source_identity"] = self.source_identity
        if self.signer is not None:
            out["signer"] = self.signer
        if self.updated_at is not None:
            out["updated_at"] = self.updated_at
        return out

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, **self.to_config_dict()}


@dataclass(frozen=True)
class CatalogProfileEntry:
    """One profile declaration in ``catalog.json#profiles.<name>``."""

    name: str
    catalog: str
    git: str | None = None
    path: str | None = None
    directory: str | None = None
    tag: str | None = None
    branch: str | None = None
    revision: str | None = None
    range: str | None = None
    description: str = ""
    gateway_slot: str | None = None
    gateway_mode: str | None = None
    gateway_template: str | None = None
    recommended_launch_params: dict[str, Any] = field(default_factory=dict)
    display_name: str = ""
    source: str | None = None
    recommended_overlays: tuple[str, ...] = ()

    def to_profile_declaration(self, catalog_tree_root: Path | None = None) -> dict[str, Any]:
        """Return a source declaration dict compatible with ``agent_profiles_graph``."""
        if self.path is not None:
            raw_path = Path(self.path)
            if raw_path.is_absolute():
                return {"path": str(raw_path)}
            if catalog_tree_root is None:
                raise CatalogError(
                    "catalog_source_unavailable",
                    f"catalog {self.catalog!r} snapshot tree is missing for relative profile path {self.path!r}",
                )
            resolved = (catalog_tree_root / raw_path).resolve()
            root_resolved = catalog_tree_root.resolve()
            try:
                resolved.relative_to(root_resolved)
            except ValueError as exc:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"profile {self.name!r} path {self.path!r} escapes catalog root",
                ) from exc
            return {"path": str(resolved)}
        git_url = self.git or self.source
        if not git_url:
            raise CatalogError("catalog_manifest_invalid", f"profile {self.name!r} has neither git nor path")
        decl: dict[str, Any] = {"git": git_url}
        if self.revision is not None:
            decl["revision"] = self.revision
        elif self.tag is not None:
            decl["tag"] = self.tag
        elif self.range is not None:
            decl["range"] = self.range
        elif self.branch is not None:
            decl["branch"] = self.branch
        else:
            decl["range"] = "latest"
        if self.directory is not None:
            decl["directory"] = self.directory
        return decl

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "catalog": self.catalog}
        if self.display_name:
            out["display_name"] = self.display_name
        if self.git is not None:
            out["git"] = self.git
        if self.path is not None:
            out["path"] = self.path
        if self.source is not None:
            out["source"] = self.source
        if self.directory is not None:
            out["directory"] = self.directory
        if self.tag is not None:
            out["tag"] = self.tag
        if self.branch is not None:
            out["branch"] = self.branch
        if self.revision is not None:
            out["revision"] = self.revision
        if self.range is not None:
            out["range"] = self.range
        if self.description:
            out["description"] = self.description
        if self.gateway_slot is not None:
            out["gateway_slot"] = self.gateway_slot
        if self.gateway_mode is not None:
            out["gateway_mode"] = self.gateway_mode
        if self.gateway_template is not None:
            out["gateway_template"] = self.gateway_template
        if self.recommended_overlays:
            out["recommended_overlays"] = list(self.recommended_overlays)
        if self.recommended_launch_params:
            out["recommended_launch_params"] = dict(self.recommended_launch_params)
        return out


@dataclass(frozen=True)
class CatalogOverlayEntry:
    """Content-only overlay declaration in ``catalog.json#overlays.<name>``."""

    name: str
    catalog: str
    git: str | None = None
    path: str | None = None
    directory: str | None = None
    tag: str | None = None
    branch: str | None = None
    revision: str | None = None
    range: str | None = None
    default_weight: int | None = None
    description: str = ""
    display_name: str = ""
    source: str | None = None

    def to_overlay_declaration(self, catalog_tree_root: Path | None = None) -> dict[str, Any]:
        """Return an overlay source declaration dict compatible with ``agent_profiles``."""
        if self.path is not None:
            raw_path = Path(self.path)
            if raw_path.is_absolute():
                return {"source": str(raw_path)}
            if catalog_tree_root is None:
                raise CatalogError(
                    "catalog_source_unavailable",
                    f"catalog {self.catalog!r} snapshot tree is missing for relative overlay path {self.path!r}",
                )
            resolved = (catalog_tree_root / raw_path).resolve()
            root_resolved = catalog_tree_root.resolve()
            try:
                resolved.relative_to(root_resolved)
            except ValueError as exc:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"overlay {self.name!r} path {self.path!r} escapes catalog root",
                ) from exc
            return {"source": str(resolved)}
        git_url = self.git or self.source
        if not git_url:
            raise CatalogError("catalog_manifest_invalid", f"overlay {self.name!r} has neither git nor path")
        decl: dict[str, Any] = {"source": git_url}
        if self.revision is not None:
            decl["revision"] = self.revision
        elif self.tag is not None:
            decl["tag"] = self.tag
        elif self.range is not None:
            decl["range"] = self.range
        elif self.branch is not None:
            decl["branch"] = self.branch
        else:
            decl["range"] = "latest"
        if self.directory is not None:
            decl["directory"] = self.directory
        if self.default_weight is not None:
            decl["weight"] = self.default_weight
        return decl

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "catalog": self.catalog}
        if self.display_name:
            out["display_name"] = self.display_name
        if self.git is not None:
            out["git"] = self.git
        if self.path is not None:
            out["path"] = self.path
        if self.source is not None:
            out["source"] = self.source
        if self.directory is not None:
            out["directory"] = self.directory
        if self.tag is not None:
            out["tag"] = self.tag
        if self.branch is not None:
            out["branch"] = self.branch
        if self.revision is not None:
            out["revision"] = self.revision
        if self.range is not None:
            out["range"] = self.range
        if self.default_weight is not None:
            out["default_weight"] = self.default_weight
        if self.description:
            out["description"] = self.description
        return out


@dataclass(frozen=True)
class CatalogSkillEntry:
    """Skill declaration in ``catalog.json#skills.<name>``."""

    name: str
    catalog: str
    git: str | None = None
    source: str | None = None
    directory: str | None = None
    tag: str | None = None
    branch: str | None = None
    revision: str | None = None
    description: str = ""
    display_name: str = ""

    def default_ref(self) -> tuple[str, str]:
        if self.revision is not None:
            return "revision", self.revision
        if self.tag is not None:
            return "tag", self.tag
        if self.branch is not None:
            return "branch", self.branch
        raise CatalogError("catalog_manifest_invalid", f"skill {self.name!r} has no default ref")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "catalog": self.catalog}
        if self.display_name:
            out["display_name"] = self.display_name
        if self.git is not None:
            out["git"] = self.git
        if self.source is not None:
            out["source"] = self.source
        if self.directory is not None:
            out["directory"] = self.directory
        if self.tag is not None:
            out["tag"] = self.tag
        if self.branch is not None:
            out["branch"] = self.branch
        if self.revision is not None:
            out["revision"] = self.revision
        if self.description:
            out["description"] = self.description
        return out


@dataclass(frozen=True)
class CatalogGatewayTemplate:
    """Closed, validated gateway template in ``catalog.json#gateway_templates.<name>``."""

    name: str
    catalog: str
    profile: GatewayProfile
    digest: str
    raw_canonical: dict[str, Any]
    description: str = ""

    @property
    def template_ref(self) -> str:
        return f"{self.catalog}/{self.name}" if self.catalog else self.name

    def to_admitted_gateway_dict(self, gateway_id: str | None = None) -> dict[str, Any]:
        """Build the ``config.json#network.gateways.<id>`` dict carrying provenance & digest."""
        del gateway_id
        payload = dict(self.raw_canonical)
        if self.catalog:
            payload["source"] = f"catalog:{self.catalog}"
            payload["template_ref"] = f"{self.catalog}/{self.name}"
        else:
            payload["source"] = "catalog"
            payload["template_ref"] = self.name
        payload["template_digest"] = self.digest
        return payload

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "catalog": self.catalog,
            "template_ref": self.template_ref,
            "digest": self.digest,
            "origin": self.profile.origin,
            "template": dict(self.raw_canonical),
        }
        if self.description:
            out["description"] = self.description
        return out


@dataclass(frozen=True)
class CatalogModelEntry:
    """Forward-compatible hardware-aware local model entry in ``catalog.json#models.<id>``."""

    id: str
    catalog: str
    family: str = ""
    description: str = ""
    params_billions: int | None = None
    quantization: str | None = None
    context_length: int | None = None
    min_ram_gb: int | None = None
    min_vram_gb: int | None = None
    engines: tuple[str, ...] = ()
    dialects: tuple[str, ...] = ()
    dialect_prefixes: dict[str, str] = field(default_factory=dict)
    artifacts: tuple[dict[str, Any], ...] = ()
    variants: tuple[dict[str, Any], ...] = ()
    quants: dict[str, dict[str, Any]] = field(default_factory=dict)
    launch_presets: dict[str, dict[str, Any]] = field(default_factory=dict)
    recommended_launch_params: dict[str, Any] = field(default_factory=dict)
    tags: tuple[str, ...] = ()
    license: str | None = None
    architecture: str | None = None
    modalities: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    display_name: str = ""

    def __post_init__(self) -> None:
        for fname, val, high in (
            ("params_billions", self.params_billions, 1_000_000),
            ("context_length", self.context_length, 16_777_216),
            ("min_ram_gb", self.min_ram_gb, 4096),
            ("min_vram_gb", self.min_vram_gb, 4096),
        ):
            if val is not None:
                if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > high:
                    raise CatalogError(
                        "catalog_manifest_invalid",
                        f"models.{self.id}.{fname}: must be an integer between 1 and {high}",
                    )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "catalog": self.catalog}
        if self.display_name:
            out["display_name"] = self.display_name
        if self.family:
            out["family"] = self.family
        if self.description:
            out["description"] = self.description
        if self.params_billions is not None:
            out["params_billions"] = self.params_billions
        if self.quantization is not None:
            out["quantization"] = self.quantization
        if self.context_length is not None:
            out["context_length"] = self.context_length
        if self.min_ram_gb is not None:
            out["min_ram_gb"] = self.min_ram_gb
        if self.min_vram_gb is not None:
            out["min_vram_gb"] = self.min_vram_gb
        if self.engines:
            out["engines"] = list(self.engines)
        if self.dialects:
            out["dialects"] = list(self.dialects)
        if self.dialect_prefixes:
            out["dialect_prefixes"] = dict(sorted(self.dialect_prefixes.items()))
        if self.artifacts:
            out["artifacts"] = [dict(a) for a in self.artifacts]
        if self.variants:
            out["variants"] = [dict(v) for v in self.variants]
        if self.quants:
            out["quants"] = {k: dict(v) for k, v in sorted(self.quants.items())}
        if self.launch_presets:
            out["launch_presets"] = {k: dict(v) for k, v in sorted(self.launch_presets.items())}
        if self.recommended_launch_params:
            out["recommended_launch_params"] = dict(self.recommended_launch_params)
        if self.tags:
            out["tags"] = list(self.tags)
        if self.license is not None:
            out["license"] = self.license
        if self.architecture is not None:
            out["architecture"] = self.architecture
        if self.modalities:
            out["modalities"] = list(self.modalities)
        if self.capabilities:
            out["capabilities"] = list(self.capabilities)
        return out


@dataclass(frozen=True)
class CatalogManifest:
    """Parsed, validated root ``catalog.json`` document."""

    schema_version: int
    catalog_id: str
    description: str = ""
    profiles: dict[str, CatalogProfileEntry] = field(default_factory=dict)
    overlays: dict[str, CatalogOverlayEntry] = field(default_factory=dict)
    skills: dict[str, CatalogSkillEntry] = field(default_factory=dict)
    gateway_templates: dict[str, CatalogGatewayTemplate] = field(default_factory=dict)
    models: dict[str, CatalogModelEntry] = field(default_factory=dict)
    raw_digest: str = ""
    schema: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "catalog_id": self.catalog_id,
            "description": self.description,
            "raw_digest": self.raw_digest,
            "profiles": {k: v.to_dict() for k, v in sorted(self.profiles.items())},
            "overlays": {k: v.to_dict() for k, v in sorted(self.overlays.items())},
            "skills": {k: v.to_dict() for k, v in sorted(self.skills.items())},
            "gateway_templates": {k: v.to_dict() for k, v in sorted(self.gateway_templates.items())},
            "models": {k: v.to_dict() for k, v in sorted(self.models.items())},
        }
        if self.schema is not None:
            out["schema"] = self.schema
            out["type"] = self.schema
        return out


@dataclass(frozen=True)
class CatalogBindingReceipt:
    """Consumer-bound ``(catalog_id, profile_name, slot) -> gateway_id`` receipt."""

    catalog_id: str
    profile_name: str
    slot: str
    gateway_id: str
    template_digest: str | None = None
    bound_at: str = ""
    source_kind: str = "operator_bind"

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.catalog_id, self.profile_name, self.slot)

    @property
    def serialized_key(self) -> str:
        return f"{self.catalog_id}::{self.profile_name}::{self.slot}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "catalog_id": self.catalog_id,
            "profile_name": self.profile_name,
            "slot": self.slot,
            "gateway_id": self.gateway_id,
            "template_digest": self.template_digest,
            "bound_at": self.bound_at,
            "source_kind": self.source_kind,
        }


@dataclass(frozen=True)
class ResolvedCatalogEntry:
    """Result of offline ``<catalog>/<entry>`` short-name resolution."""

    kind: CatalogEntryKind
    catalog: str
    name: str
    entry: (
        CatalogProfileEntry
        | CatalogOverlayEntry
        | CatalogSkillEntry
        | CatalogGatewayTemplate
        | CatalogModelEntry
    )
    record: CatalogRecord
    manifest: CatalogManifest
    catalog_tree_root: Path | None = None

    @property
    def ref(self) -> str:
        return f"{self.catalog}/{self.name}"


@dataclass(frozen=True)
class GatewaySlotResolution:
    """Result of live-system-first 5-step ``gateway_slot`` resolution."""

    slot: str
    gateway_mode: str
    bound: bool
    gateway_id: str | None
    gateway: GatewayProfile | None
    source_kind: GatewaySlotSourceKind
    template_ref: str | None = None
    template_digest: str | None = None
    template_admitted: bool = False
    diff_text: str | None = None
    receipt: CatalogBindingReceipt | None = None
    admitted_gateway_payload: dict[str, Any] | None = None
    pending_template: CatalogGatewayTemplate | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "gateway_mode": self.gateway_mode,
            "bound": self.bound,
            "gateway_id": self.gateway_id,
            "source_kind": self.source_kind,
            "template_ref": self.template_ref,
            "template_digest": self.template_digest,
            "template_admitted": self.template_admitted,
            "receipt": self.receipt.to_dict() if self.receipt is not None else None,
        }


@dataclass(frozen=True)
class GatewayDriftReport:
    """Offline comparison between an admitted gateway and its source catalog template."""

    gateway_id: str
    catalog_name: str
    template_name: str
    template_ref: str
    admitted_digest: str | None
    latest_digest: str | None
    drifted: bool
    template_missing: bool
    catalog_missing: bool
    slot_changed: bool
    system_locked: bool
    origin_allowed: bool
    origin_error: str | None
    diff_text: str
    changed_fields: tuple[str, ...]
    old_canonical: dict[str, Any]
    new_canonical: dict[str, Any] | None = None
    latest_template: CatalogGatewayTemplate | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "gateway_id": self.gateway_id,
            "catalog": self.catalog_name,
            "template": self.template_name,
            "template_ref": self.template_ref,
            "admitted_digest": self.admitted_digest,
            "latest_digest": self.latest_digest,
            "drifted": self.drifted,
            "template_missing": self.template_missing,
            "catalog_missing": self.catalog_missing,
            "slot_changed": self.slot_changed,
            "system_locked": self.system_locked,
            "origin_allowed": self.origin_allowed,
            "origin_error": self.origin_error,
            "changed_fields": list(self.changed_fields),
            "diff": self.diff_text,
        }


@dataclass(frozen=True)
class CatalogUpdateResult:
    """Non-mutating ``csk catalog update`` result for one registered catalog."""

    name: str
    url: str
    old_commit: str | None
    new_commit: str
    old_digest: str | None
    new_digest: str
    changed: bool
    signer: str | None = None
    drifted_gateways: tuple[GatewayDriftReport, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "url": self.url,
            "old_commit": self.old_commit,
            "new_commit": self.new_commit,
            "old_digest": self.old_digest,
            "new_digest": self.new_digest,
            "changed": self.changed,
            "signer": self.signer,
            "drifted_gateways": [item.to_dict() for item in self.drifted_gateways],
        }


# ---------------------------------------------------------------------------
# Closed Narrow Gateway Template Validation, Digest & Effective Diff
# ---------------------------------------------------------------------------

def gateway_profile_to_template_canonical(profile: GatewayProfile) -> dict[str, Any]:
    """Return the normalized template-owned dict for digesting and drift comparison."""
    raw = profile.to_dict()
    for local_key in _OPERATOR_LOCAL_GATEWAY_KEYS:
        raw.pop(local_key, None)
    return raw


def _validate_template_digest_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 64:
        raise CatalogError(
            "catalog_gateway_template_invalid",
            "gateway template exceeds maximum nesting depth",
        )
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CatalogError(
                "catalog_gateway_template_invalid",
                "non-finite float forbidden in gateway template",
            )
        return value
    if isinstance(value, str):
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise CatalogError(
                "catalog_gateway_template_invalid",
                "control or surrogate character forbidden in gateway template",
            )
        return value
    if isinstance(value, (list, tuple)):
        return [_validate_template_digest_value(item, depth=depth + 1) for item in value]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise CatalogError(
                    "catalog_gateway_template_invalid",
                    "gateway template keys must be strings",
                )
            _validate_template_digest_value(k, depth=depth + 1)
            out[k] = _validate_template_digest_value(v, depth=depth + 1)
        return out
    raise CatalogError(
        "catalog_gateway_template_invalid",
        f"unsupported value type in gateway template: {type(value).__name__}",
    )


def compute_gateway_template_digest(canonical_template: Mapping[str, Any]) -> str:
    """Compute canonical domain-separated RFC 8785 JCS SHA-256 template digest (``sha256:<hex64>``)."""
    if not isinstance(canonical_template, Mapping):
        raise CatalogError(
            "catalog_gateway_template_invalid",
            "gateway template must be a JSON object",
        )
    validated = _validate_template_digest_value(canonical_template)
    try:
        canonical_bytes = jcs_canonicalize(validated)
    except GatewayKeychainError as exc:
        raise CatalogError("catalog_gateway_template_invalid", str(exc)) from exc
    return (
        "sha256:"
        + hashlib.sha256(
            b"curator-gateway-template/2\x00" + canonical_bytes
        ).hexdigest()
    )


def _check_nested_forbidden_template_keys(value: Any, *, context: str) -> None:
    if not isinstance(value, Mapping):
        return
    for key, subval in value.items():
        if not isinstance(key, str):
            continue
        low = key.lower()
        if low in FORBIDDEN_TEMPLATE_FIELDS:
            raise CatalogError(
                "catalog_gateway_template_invalid",
                f"{context}: forbidden field {key!r} is not permitted in catalog gateway templates",
            )
        if isinstance(subval, Mapping):
            _check_nested_forbidden_template_keys(subval, context=f"{context}.{key}")


def _assert_catalog_https_url_not_ssrf(
    raw_url: Any,
    *,
    context: str,
    code: str = "catalog_manifest_invalid",
) -> str:
    """Validate an HTTPS catalog URL and refuse loopback, private, link-local, and local SSRF targets."""
    try:
        normalized = normalize_gateway_url(raw_url, field_name=context)
    except GatewayConfigError as exc:
        raise CatalogError(code, exc.detail or str(exc)) from exc
    parsed = urllib.parse.urlsplit(normalized)
    host = (parsed.hostname or "").lower().strip("[]")
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise CatalogError(code, f"{context}: SSRF-blocked hostname {host!r}")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        if _is_ip_or_numeric_host(host):
            raise CatalogError(code, f"{context}: numeric IP host {host!r} is forbidden")
    else:
        if gateway_connect.is_ssrf_blocked_ip(ip_obj):
            raise CatalogError(code, f"{context}: SSRF-blocked IP address {host!r}")
    return normalized


def _validate_catalog_extension_value(
    value: Any,
    *,
    context: str,
    code: str = "catalog_manifest_invalid",
    depth: int = 0,
) -> None:
    if depth > 16:
        raise CatalogError(code, f"{context}: extension exceeds maximum nesting depth")
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if not (0 <= value <= _MAX_UINT53):
            raise CatalogError(code, f"{context}: extension integer out of uint53 range")
        return
    if isinstance(value, str):
        if len(value) > 4096 or _has_control_or_newline(value):
            raise CatalogError(code, f"{context}: invalid extension string")
        return
    if isinstance(value, list):
        if len(value) > 64:
            raise CatalogError(code, f"{context}: extension array exceeds 64 items")
        for item in value:
            _validate_catalog_extension_value(item, context=context, code=code, depth=depth + 1)
        return
    if isinstance(value, Mapping):
        if len(value) > 32:
            raise CatalogError(code, f"{context}: extension object exceeds 32 keys")
        for k, v in value.items():
            if not isinstance(k, str) or _has_control_or_newline(k):
                raise CatalogError(code, f"{context}: invalid extension key")
            _validate_catalog_extension_value(v, context=f"{context}.{k}", code=code, depth=depth + 1)
        return
    raise CatalogError(code, f"{context}: unsupported extension value type")


def _is_v2_safe_name(value: Any) -> bool:
    if not isinstance(value, str) or _V2_SAFE_NAME_RE.fullmatch(value) is None:
        return False
    stem = value.split(".", 1)[0].casefold()
    return stem not in _V2_WINDOWS_RESERVED


def _reject_null_values(
    obj: Mapping[str, Any],
    *,
    context: str,
    code: str = "catalog_manifest_invalid",
) -> None:
    for key, val in obj.items():
        if val is None:
            raise CatalogError(code, f"{context}.{key}: null is not permitted")


def _validate_catalog_extensions(
    raw: Any,
    *,
    context: str,
    code: str = "catalog_manifest_invalid",
    allow_none: bool = True,
) -> None:
    if raw is None:
        if not allow_none:
            raise CatalogError(code, f"{context}.extensions: null is not permitted")
        return
    if not isinstance(raw, Mapping):
        raise CatalogError(code, f"{context}.extensions: must be an object")
    unknown = sorted(set(raw.keys()) - {"critical", "non_critical"})
    if unknown:
        raise CatalogError(code, f"{context}.extensions: unsupported field(s): {', '.join(unknown)}")
    if "critical" in raw:
        critical = raw["critical"]
        if not isinstance(critical, Mapping):
            raise CatalogError(code, f"{context}.extensions.critical: must be an object")
        if critical:
            raise CatalogError(
                code,
                f"{context}.extensions.critical: unsupported critical extension(s): {', '.join(sorted(map(str, critical.keys())))}",
            )
    if "non_critical" in raw:
        non_critical = raw["non_critical"]
        if not isinstance(non_critical, Mapping) or len(non_critical) > 32:
            raise CatalogError(code, f"{context}.extensions.non_critical: must be an object (max 32)")
        for ek, ev in non_critical.items():
            if not isinstance(ek, str) or len(ek) > 256 or _V2_EXTENSION_KEY_RE.fullmatch(ek) is None:
                raise CatalogError(code, f"{context}.extensions.non_critical: invalid key {ek!r}")
            if not isinstance(ev, Mapping) or len(ev) > 32:
                raise CatalogError(code, f"{context}.extensions.non_critical.{ek}: must be an object")
            _validate_catalog_extension_value(ev, context=f"{context}.extensions.non_critical.{ek}", code=code)


def validate_gateway_template(
    name: str,
    raw: Any,
    *,
    catalog_name: str = "",
    posture: str = "permissive",
    allowed_origins: Collection[str] | None = None,
    strict_v2: bool = False,
) -> CatalogGatewayTemplate:
    """Strictly validate one ``gateway_templates.<name>`` entry with a closed narrow allowlist."""
    tpl_name = validate_gateway_slot_name(name, code="catalog_gateway_template_invalid")
    if strict_v2 and not _is_v2_safe_name(tpl_name):
        raise CatalogError("catalog_gateway_template_invalid", f"gateway_templates: invalid template id {name!r}")
    context = f"gateway_templates.{tpl_name}"
    if not isinstance(raw, Mapping):
        raise CatalogError("catalog_gateway_template_invalid", f"{context}: must be a JSON object")

    for key in sorted(raw.keys()):
        if not isinstance(key, str):
            raise CatalogError("catalog_gateway_template_invalid", f"{context}: keys must be strings")
        if key in FORBIDDEN_TEMPLATE_FIELDS or key.lower() in FORBIDDEN_TEMPLATE_FIELDS:
            raise CatalogError(
                "catalog_gateway_template_invalid",
                f"{context}: forbidden field {key!r} is not permitted in catalog gateway templates",
            )
        if key not in ALLOWED_TEMPLATE_FIELDS:
            raise CatalogError(
                "catalog_gateway_template_invalid",
                f"{context}: unsupported field {key!r} in catalog gateway template",
            )

    is_v2_flat = "upstream_base_url" in raw or any(
        k in raw
        for k in ("issuer", "client_id", "connect_broker_url", "connect_login_allowed_hosts", "connect_run_allowed_hosts")
    )

    if strict_v2 or is_v2_flat:
        unknown_v2_tpl = sorted(set(raw.keys()) - _V2_GATEWAY_TEMPLATE_KEYS)
        if unknown_v2_tpl:
            raise CatalogError(
                "catalog_gateway_template_invalid",
                f"{context}: unsupported v2 gateway template field(s): {', '.join(unknown_v2_tpl)}",
            )
        _reject_null_values(raw, context=context, code="catalog_gateway_template_invalid")

    _check_nested_forbidden_template_keys(raw.get("auth"), context=f"{context}.auth")
    _check_nested_forbidden_template_keys(raw.get("connect_relay"), context=f"{context}.connect_relay")
    _check_nested_forbidden_template_keys(raw.get("health_probe"), context=f"{context}.health_probe")
    if "extensions" in raw:
        _validate_catalog_extensions(
            raw["extensions"],
            context=context,
            code="catalog_gateway_template_invalid",
            allow_none=not (strict_v2 or is_v2_flat),
        )

    if "url" in raw and "upstream_base_url" in raw:
        raise CatalogError(
            "catalog_gateway_template_invalid",
            f"{context}: cannot mix v1 'url' and v2 'upstream_base_url'",
        )
    if "auth" in raw and ("issuer" in raw or "client_id" in raw):
        raise CatalogError(
            "catalog_gateway_template_invalid",
            f"{context}: cannot mix nested 'auth' with flat 'issuer'/'client_id'",
        )
    if "connect_relay" in raw and any(
        k in raw for k in ("connect_broker_url", "connect_login_allowed_hosts", "connect_run_allowed_hosts")
    ):
        raise CatalogError(
            "catalog_gateway_template_invalid",
            f"{context}: cannot mix nested 'connect_relay' with flat connect_* fields",
        )

    display_name = ""
    if "display_name" in raw:
        dn = raw["display_name"]
        if not isinstance(dn, str) or not (1 <= len(dn) <= 128) or _has_control_or_newline(dn):
            raise CatalogError("catalog_gateway_template_invalid", f"{context}.display_name: invalid string")
        display_name = dn

    description = _optional_description(raw.get("description"), context=context) or display_name

    if strict_v2 or is_v2_flat:
        if "upstream_base_url" not in raw or not display_name or "provider_prefixes" not in raw:
            raise CatalogError(
                "catalog_gateway_template_invalid",
                f"{context}: v2 gateway template requires display_name, upstream_base_url, and provider_prefixes",
            )
        upstream_url = _assert_catalog_https_url_not_ssrf(
            raw["upstream_base_url"],
            context=f"{context}.upstream_base_url",
            code="catalog_gateway_template_invalid",
        )
        prefixes_raw = raw["provider_prefixes"]
        if not isinstance(prefixes_raw, Mapping) or not (1 <= len(prefixes_raw) <= 32):
            raise CatalogError(
                "catalog_gateway_template_invalid",
                f"{context}.provider_prefixes: must be a non-empty object (1..32 entries)",
            )
        for pk, pv in prefixes_raw.items():
            if not isinstance(pk, str) or _V2_PROVIDER_KEY_RE.fullmatch(pk) is None:
                raise CatalogError(
                    "catalog_gateway_template_invalid",
                    f"{context}.provider_prefixes: invalid provider key {pk!r}",
                )
            if (
                not isinstance(pv, str)
                or len(pv) > 256
                or _V2_PROVIDER_PREFIX_VAL_RE.fullmatch(pv) is None
                or any(seg in {".", ".."} for seg in pv.split("/")[1:])
            ):
                raise CatalogError(
                    "catalog_gateway_template_invalid",
                    f"{context}.provider_prefixes.{pk}: invalid prefix {pv!r}",
                )
        candidate: dict[str, Any] = {
            "url": upstream_url,
            "provider_prefixes": dict(prefixes_raw),
        }
        if "auth_header" in raw:
            ah = raw["auth_header"]
            if not isinstance(ah, str) or _V2_HEADER_NAME_RE.fullmatch(ah) is None:
                raise CatalogError("catalog_gateway_template_invalid", f"{context}.auth_header: invalid header name")
            candidate["auth_header"] = ah
        if "extra_headers" in raw:
            extra_raw = raw["extra_headers"]
            if not isinstance(extra_raw, Mapping) or len(extra_raw) > 16:
                raise CatalogError(
                    "catalog_gateway_template_invalid",
                    f"{context}.extra_headers: must be an object (max 16 entries)",
                )
            for ek, ev in extra_raw.items():
                if not isinstance(ek, str) or _V2_HEADER_NAME_RE.fullmatch(ek) is None:
                    raise CatalogError(
                        "catalog_gateway_template_invalid",
                        f"{context}.extra_headers: invalid header name {ek!r}",
                    )
                if not isinstance(ev, str) or not (1 <= len(ev) <= 512) or _has_control_or_newline(ev):
                    raise CatalogError(
                        "catalog_gateway_template_invalid",
                        f"{context}.extra_headers.{ek}: invalid header value",
                    )
            candidate["extra_headers"] = dict(extra_raw)

        issuer_val: str | None = None
        if "issuer" in raw:
            issuer_val = _assert_catalog_https_url_not_ssrf(
                raw["issuer"],
                context=f"{context}.issuer",
                code="catalog_gateway_template_invalid",
            )
        client_id_val: str | None = None
        if "client_id" in raw:
            cid = raw["client_id"]
            if (
                not isinstance(cid, str)
                or not (1 <= len(cid) <= 128)
                or _has_control_or_newline(cid)
                or any(ch.isspace() for ch in cid)
            ):
                raise CatalogError("catalog_gateway_template_invalid", f"{context}.client_id: invalid client_id")
            client_id_val = cid

        if issuer_val is not None and client_id_val is not None:
            candidate["auth"] = {
                "mode": "oauth_device",
                "issuer": issuer_val,
                "client_id": client_id_val,
            }
        elif issuer_val is not None or client_id_val is not None:
            auth_none: dict[str, Any] = {"mode": "none"}
            if issuer_val is not None:
                auth_none["issuer"] = issuer_val
            if client_id_val is not None:
                auth_none["client_id"] = client_id_val
            candidate["auth"] = auth_none

        login_hosts: tuple[str, ...] = ()
        if "connect_login_allowed_hosts" in raw:
            try:
                login_hosts = _validate_host_rule_list(
                    raw["connect_login_allowed_hosts"],
                    context=f"{context}.connect_login_allowed_hosts",
                    allow_wildcard_star=False,
                )
            except GatewayConfigError as exc:
                raise CatalogError("catalog_gateway_template_invalid", exc.detail or str(exc)) from exc
            if len(login_hosts) > 64:
                raise CatalogError(
                    "catalog_gateway_template_invalid",
                    f"{context}.connect_login_allowed_hosts: exceeds 64 entries",
                )
        run_hosts: tuple[str, ...] = ()
        if "connect_run_allowed_hosts" in raw:
            try:
                run_hosts = _validate_host_rule_list(
                    raw["connect_run_allowed_hosts"],
                    context=f"{context}.connect_run_allowed_hosts",
                    allow_wildcard_star=False,
                )
            except GatewayConfigError as exc:
                raise CatalogError("catalog_gateway_template_invalid", exc.detail or str(exc)) from exc
            if len(run_hosts) > 64:
                raise CatalogError(
                    "catalog_gateway_template_invalid",
                    f"{context}.connect_run_allowed_hosts: exceeds 64 entries",
                )
        if "connect_broker_url" in raw:
            broker_url = _assert_catalog_https_url_not_ssrf(
                raw["connect_broker_url"],
                context=f"{context}.connect_broker_url",
                code="catalog_gateway_template_invalid",
            )
            cr_payload: dict[str, Any] = {
                "broker_url": broker_url,
                "require_zone_echo": False,
            }
            if login_hosts:
                cr_payload["login_allowed_hosts"] = list(login_hosts)
            if run_hosts:
                cr_payload["run_allowed_hosts"] = list(run_hosts)
            candidate["connect_relay"] = cr_payload
    else:
        candidate = {k: v for k, v in raw.items() if k not in {"description", "display_name", "extensions"}}

    try:
        profile = parse_gateway_profile(tpl_name, candidate, posture=posture)
    except GatewayConfigError as exc:
        if exc.code == "policy_widening_forbidden":
            raise CatalogError("policy_widening_forbidden", exc.detail or str(exc)) from exc
        raise CatalogError("catalog_gateway_template_invalid", exc.detail or str(exc)) from exc

    # Anti-SSRF verification on ALL template URLs (both v1 and canonical v2).
    _assert_catalog_https_url_not_ssrf(profile.url, context=f"{context}.url", code="catalog_gateway_template_invalid")
    if profile.auth.issuer:
        _assert_catalog_https_url_not_ssrf(
            profile.auth.issuer,
            context=f"{context}.auth.issuer",
            code="catalog_gateway_template_invalid",
        )
    for ep_name, ep_val in (
        ("device_authorization_endpoint", profile.auth.device_authorization_endpoint),
        ("token_endpoint", profile.auth.token_endpoint),
        ("revocation_endpoint", profile.auth.revocation_endpoint),
    ):
        if ep_val is not None:
            _assert_catalog_https_url_not_ssrf(
                ep_val,
                context=f"{context}.auth.{ep_name}",
                code="catalog_gateway_template_invalid",
            )
    if profile.connect_relay is not None:
        _assert_catalog_https_url_not_ssrf(
            profile.connect_relay.broker_url,
            context=f"{context}.connect_relay.broker_url",
            code="catalog_gateway_template_invalid",
        )

    # Defense in depth: guarantee operator-only fields are absent even after parsing.
    if (
        profile.ca_bundle_path is not None
        or profile.upstream_proxy is not None
        or profile.aliases
        or profile.keychain_namespace is not None
    ):
        raise CatalogError(
            "catalog_gateway_template_invalid",
            f"{context}: operator-only custody/TLS/alias fields are forbidden in catalog templates",
        )

    if allowed_origins is not None:
        normalized_allowed = {
            normalize_origin(o, field_name="network.allowed_gateway_origins")
            for o in allowed_origins
        }
        _assert_profile_origins_allowed(profile, normalized_allowed, context=context)

    canonical = gateway_profile_to_template_canonical(profile)
    digest = compute_gateway_template_digest(canonical)
    return CatalogGatewayTemplate(
        name=tpl_name,
        catalog=catalog_name,
        profile=profile,
        digest=digest,
        raw_canonical=canonical,
        description=description,
    )


def _flatten_canonical_fields(doc: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in sorted(doc.keys()):
        val = doc[key]
        full_key = f"{prefix}.{key}" if prefix else key
        if isinstance(val, Mapping):
            if not val:
                out[full_key] = {}
            else:
                out.update(_flatten_canonical_fields(val, full_key))
        else:
            out[full_key] = val
    return out


def _format_diff_value(value: Any) -> str:
    return terminal_text(json.dumps(value, sort_keys=True, ensure_ascii=False))


def render_gateway_template_diff(
    old_canonical: Mapping[str, Any] | None,
    new_canonical: Mapping[str, Any],
    *,
    gateway_id: str,
    template_ref: str | None = None,
    old_digest: str | None = None,
    new_digest: str | None = None,
    slot_changed: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Render a deterministic, terminal-safe full effective diff for a gateway template."""
    old_flat = _flatten_canonical_fields(old_canonical) if old_canonical is not None else {}
    new_flat = _flatten_canonical_fields(new_canonical)
    all_keys = sorted(set(old_flat.keys()) | set(new_flat.keys()))

    header_lines: list[str] = []
    action_label = "Admit gateway" if old_canonical is None else "Sync gateway"
    ref_part = f" from template {terminal_text(template_ref)}" if template_ref else ""
    header_lines.append(f"{action_label} {terminal_text(gateway_id)}{ref_part}:")
    if old_digest is not None and new_digest is not None:
        header_lines.append(f"  digest: {terminal_text(old_digest)} -> {terminal_text(new_digest)}")
    elif new_digest is not None:
        header_lines.append(f"  digest: {terminal_text(new_digest)}")
    if slot_changed:
        header_lines.append(
            "  WARNING: gateway identity (url/broker/issuer/client_id) changed; "
            "existing credentials will be revoked (.epoch tombstone + Keychain cleanup) before applying."
        )

    diff_lines: list[str] = []
    changed_fields: list[str] = []
    for key in all_keys:
        in_old = key in old_flat
        in_new = key in new_flat
        if in_old and not in_new:
            changed_fields.append(key)
            diff_lines.append(f"  - {terminal_text(key)}: {_format_diff_value(old_flat[key])}")
        elif not in_old and in_new:
            changed_fields.append(key)
            diff_lines.append(f"  + {terminal_text(key)}: {_format_diff_value(new_flat[key])}")
        elif old_flat[key] != new_flat[key]:
            changed_fields.append(key)
            diff_lines.append(
                f"  ~ {terminal_text(key)}: {_format_diff_value(old_flat[key])} -> {_format_diff_value(new_flat[key])}"
            )

    if not diff_lines:
        diff_lines.append("  (no effective field changes)")

    return "\n".join([*header_lines, *diff_lines]), tuple(changed_fields)


# ---------------------------------------------------------------------------
# Catalog Manifest Parser (catalog.json)
# ---------------------------------------------------------------------------

def _validate_optional_str_field(
    raw: Mapping[str, Any],
    key: str,
    *,
    context: str,
    max_len: int = 2048,
) -> str | None:
    if key not in raw or raw[key] is None:
        return None
    val = raw[key]
    if not isinstance(val, str) or not val or len(val) > max_len or _has_control_or_newline(val):
        raise CatalogError("catalog_manifest_invalid", f"{context}.{key}: must be a non-empty string")
    return val


def _validate_git_or_path_refs(
    entry: Mapping[str, Any],
    *,
    context: str,
    allow_path: bool = True,
    allow_source: bool = False,
    source_allows_url: bool = False,
    allow_range: bool = True,
    require_explicit_ref: bool = False,
) -> dict[str, str | None]:
    git_val = _validate_optional_str_field(entry, "git", context=context, max_len=4096)
    path_val = _validate_optional_str_field(entry, "path", context=context, max_len=1024) if allow_path else None
    source_val = (
        _validate_optional_str_field(entry, "source", context=context, max_len=2048 if source_allows_url else 256)
        if allow_source
        else None
    )
    directory_val = _validate_optional_str_field(entry, "directory", context=context, max_len=1024)
    dir_raw = entry.get("dir")
    dir_val: str | None = None
    if dir_raw is not None:
        if not isinstance(dir_raw, str) or len(dir_raw) > 512 or _has_control_or_newline(dir_raw):
            raise CatalogError("catalog_manifest_invalid", f"{context}.dir: must be a clean relative path string")
        if dir_raw:
            if not identifiers.is_valid_portable_path(dir_raw):
                raise CatalogError("catalog_manifest_invalid", f"{context}.dir: invalid portable path")
            dir_val = dir_raw
    if directory_val is not None and not identifiers.is_valid_portable_path(directory_val):
        raise CatalogError("catalog_manifest_invalid", f"{context}.directory: invalid portable path")
    if directory_val is not None and dir_val is not None and directory_val != dir_val:
        raise CatalogError("catalog_manifest_invalid", f"{context}: conflicting dir and directory values")
    effective_directory = directory_val if directory_val is not None else dir_val

    origin_count = sum(1 for v in (git_val, path_val, source_val) if v is not None)
    if origin_count != 1:
        allowed_src = "git, path, or source" if (allow_path and allow_source) else ("git or source" if allow_source else "git or path")
        raise CatalogError("catalog_manifest_invalid", f"{context}: must declare exactly one of {allowed_src}")

    if path_val is not None:
        if Path(path_val).is_absolute():
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.path: absolute host paths are forbidden in catalog.json",
            )
        if not identifiers.is_valid_portable_path(path_val):
            raise CatalogError("catalog_manifest_invalid", f"{context}.path: invalid relative path")
    if source_val is not None:
        if source_allows_url:
            if "://" in source_val or source_val.startswith("git@"):
                try:
                    skillfile_v2._parse_git_declaration(context, source_val)
                except SourceError as exc:
                    raise CatalogError("catalog_manifest_invalid", f"{context}.source: {exc}") from exc
            elif (
                source_val.startswith("-")
                or "\\" in source_val
                or any(ch.isspace() for ch in source_val)
                or Path(source_val).is_absolute()
                or ".." in source_val.replace("\\", "/").split("/")
            ):
                raise CatalogError("catalog_manifest_invalid", f"{context}.source: invalid source reference")
        elif not identifiers.is_valid_identifier(source_val):
            raise CatalogError("catalog_manifest_invalid", f"{context}.source: invalid identifier")
    if git_val is not None:
        try:
            skillfile_v2._parse_git_declaration(context, git_val)
        except SourceError as exc:
            raise CatalogError("catalog_manifest_invalid", f"{context}.git: {exc}") from exc

    tag_val = _validate_optional_str_field(entry, "tag", context=context, max_len=255)
    branch_val = _validate_optional_str_field(entry, "branch", context=context, max_len=255)
    rev_val = _validate_optional_str_field(entry, "revision", context=context, max_len=64)
    range_val = _validate_optional_str_field(entry, "range", context=context, max_len=255) if allow_range else None

    refs_present = [k for k, v in (("tag", tag_val), ("branch", branch_val), ("revision", rev_val), ("range", range_val)) if v is not None]
    if len(refs_present) > 1:
        raise CatalogError("catalog_manifest_invalid", f"{context}: specify at most one of tag/branch/revision/range")
    if path_val is not None and refs_present:
        raise CatalogError("catalog_manifest_invalid", f"{context}: path entry must not specify git refs")
    if require_explicit_ref and not refs_present:
        raise CatalogError("catalog_manifest_invalid", f"{context}: must specify one of tag, branch, or revision")
    if tag_val is not None and not skillfile_v2.is_valid_git_ref_name(tag_val):
        raise CatalogError("catalog_manifest_invalid", f"{context}.tag: invalid git ref name")
    if branch_val is not None and not skillfile_v2.is_valid_git_ref_name(branch_val):
        raise CatalogError("catalog_manifest_invalid", f"{context}.branch: invalid git ref name")
    if rev_val is not None and not skillfile_v2.is_valid_commit(rev_val):
        raise CatalogError("catalog_manifest_invalid", f"{context}.revision: invalid git commit hash")

    return {
        "git": git_val,
        "path": path_val,
        "source": source_val,
        "directory": effective_directory,
        "tag": tag_val,
        "branch": branch_val,
        "revision": rev_val,
        "range": range_val,
    }


def _reject_json_floats(value: Any, *, context: str, depth: int = 0) -> None:
    if depth > 64:
        raise CatalogError("catalog_manifest_invalid", f"{context}: exceeds maximum nesting depth")
    if isinstance(value, float):
        raise CatalogError("catalog_manifest_invalid", f"{context}: floating-point numbers are forbidden")
    if isinstance(value, Mapping):
        for k, v in value.items():
            _reject_json_floats(v, context=f"{context}.{k}", depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _reject_json_floats(item, context=f"{context}[{idx}]", depth=depth + 1)


_PROFILE_RECOMMENDED_LAUNCH_PARAM_KEYS: frozenset[str] = frozenset(
    {"model", "effort", "safe_launch_env", "env"}
)
_V2_PROFILE_RECOMMENDED_LAUNCH_PARAM_KEYS: frozenset[str] = frozenset(
    {"model", "effort", "safe_launch_env"}
)
_MODEL_RECOMMENDED_LAUNCH_PARAM_KEYS: frozenset[str] = frozenset(
    {"model", "effort", "safe_launch_env", "env", "preset", "quant", "quantization"}
)
_V2_MODEL_DIALECTS: frozenset[str] = frozenset({"openai_chat", "openai_responses", "anthropic"})


def _parse_recommended_launch_params(
    raw: Any,
    *,
    context: str,
    allowed_keys: Collection[str] = _PROFILE_RECOMMENDED_LAUNCH_PARAM_KEYS,
    allow_none: bool = True,
) -> dict[str, Any]:
    if raw is None:
        if not allow_none:
            raise CatalogError("catalog_manifest_invalid", f"{context}.recommended_launch_params: null is not permitted")
        return {}
    if not isinstance(raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", f"{context}.recommended_launch_params: must be an object")
    out: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or len(key) > 128 or _has_control_or_newline(key):
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.recommended_launch_params: invalid key {key!r}",
            )
        if key.lower() in _FORBIDDEN_RECOMMENDED_LAUNCH_PARAM_KEYS:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.recommended_launch_params: forbidden key {key!r}",
            )
        if key not in allowed_keys:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.recommended_launch_params: unsupported key {key!r}",
            )
        if value is None:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.recommended_launch_params.{key}: null is not permitted",
            )
        if isinstance(value, str) and _has_control_or_newline(value):
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.recommended_launch_params.{key}: control characters are forbidden",
            )
        _reject_json_floats(value, context=f"{context}.recommended_launch_params.{key}")
        if key == "model":
            if not isinstance(value, str) or not (1 <= len(value) <= 128):
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.recommended_launch_params.model: must be a non-empty string (1..128)",
                )
            out[key] = value
        elif key == "effort":
            if not isinstance(value, str) or value not in _V2_EFFORT_VALUES:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.recommended_launch_params.effort: must be one of {sorted(_V2_EFFORT_VALUES)}",
                )
            out[key] = value
        elif key == "safe_launch_env":
            if not isinstance(value, Mapping) or len(value) > 16:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.recommended_launch_params.safe_launch_env: must be an object (max 16)",
                )
            cleaned_env: dict[str, str] = {}
            for env_k, env_v in value.items():
                if not isinstance(env_k, str) or _V2_SAFE_ENV_KEY_RE.fullmatch(env_k) is None:
                    raise CatalogError(
                        "catalog_manifest_invalid",
                        f"{context}.recommended_launch_params.safe_launch_env: invalid env var name {env_k!r}",
                    )
                if not isinstance(env_v, str) or len(env_v) > 1024 or _has_control_or_newline(env_v):
                    raise CatalogError(
                        "catalog_manifest_invalid",
                        f"{context}.recommended_launch_params.safe_launch_env.{env_k}: invalid value",
                    )
                if launch_defaults.is_reserved_env_name(env_k) or env_k not in launch_defaults.SAFE_LAUNCH_ENV_NAMES:
                    raise CatalogError(
                        "catalog_manifest_invalid",
                        f"{context}.recommended_launch_params.safe_launch_env: env_reserved_name {env_k!r} is forbidden",
                    )
                cleaned_env[env_k] = env_v
            out[key] = cleaned_env
        elif key == "env":
            try:
                out[key] = launch_defaults.validate_launch_env(value)
            except launch_defaults.LaunchDefaultsError as exc:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.recommended_launch_params.env: {exc}",
                ) from exc
        elif key in {"preset", "quant", "quantization"}:
            if (
                not isinstance(value, str)
                or not (1 <= len(value) <= 128)
                or _has_control_or_newline(value)
                or value.startswith("-")
                or not identifiers.is_valid_identifier(value)
            ):
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.recommended_launch_params.{key}: must be a valid identifier string",
                )
            out[key] = value
        else:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.recommended_launch_params: unsupported key {key!r}",
            )
    return out


def _parse_v2_model_artifacts(
    artifacts_raw: Mapping[str, Any],
    *,
    context: str,
) -> tuple[tuple[dict[str, Any], ...], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    from . import model_engines

    if not (1 <= len(artifacts_raw) <= 16):
        raise CatalogError(
            "catalog_manifest_invalid",
            f"{context}.artifacts: must declare between 1 and 16 quantization entries",
        )
    _reject_json_floats(artifacts_raw, context=f"{context}.artifacts")
    flat_artifacts: list[dict[str, Any]] = []
    quants_map: dict[str, dict[str, Any]] = {}
    merged_presets: dict[str, dict[str, Any]] = {}

    for quant_key, art_raw in sorted(artifacts_raw.items()):
        if not isinstance(quant_key, str) or _V2_QUANT_KEY_RE.fullmatch(quant_key) is None:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.artifacts: invalid quantization key {quant_key!r}",
            )
        actx = f"{context}.artifacts.{quant_key}"
        if not isinstance(art_raw, Mapping):
            raise CatalogError("catalog_manifest_invalid", f"{actx}: must be an object")
        for k in art_raw:
            if not isinstance(k, str):
                raise CatalogError("catalog_manifest_invalid", f"{actx}: keys must be strings")
        unknown_a = sorted(set(art_raw.keys()) - _V2_ARTIFACT_KEYS)
        if unknown_a:
            raise CatalogError("catalog_manifest_invalid", f"{actx}: unsupported field(s): {', '.join(unknown_a)}")
        _reject_null_values(art_raw, context=actx)
        for req_k in ("format", "files", "sources"):
            if req_k not in art_raw:
                raise CatalogError("catalog_manifest_invalid", f"{actx}: missing required field {req_k!r}")

        fmt = art_raw["format"]
        if not isinstance(fmt, str) or fmt not in _V2_MODEL_FORMATS:
            raise CatalogError("catalog_manifest_invalid", f"{actx}.format: unsupported format {fmt!r}")

        min_hw_out: dict[str, Any] | None = None
        if "min_hardware" in art_raw:
            mhw = art_raw["min_hardware"]
            if not isinstance(mhw, Mapping):
                raise CatalogError("catalog_manifest_invalid", f"{actx}.min_hardware: must be an object")
            unknown_mhw = sorted(set(mhw.keys()) - {"accelerator", "memory_gb"})
            if unknown_mhw or "memory_gb" not in mhw:
                raise CatalogError("catalog_manifest_invalid", f"{actx}.min_hardware: invalid fields")
            _reject_null_values(mhw, context=f"{actx}.min_hardware")
            mem = mhw["memory_gb"]
            if isinstance(mem, bool) or not isinstance(mem, int) or not (1 <= mem <= 4096):
                raise CatalogError("catalog_manifest_invalid", f"{actx}.min_hardware.memory_gb: out of range [1, 4096]")
            min_hw_out = {"memory_gb": mem}
            if "accelerator" in mhw:
                acc = mhw["accelerator"]
                if (
                    not isinstance(acc, list)
                    or not (1 <= len(acc) <= 8)
                    or not all(isinstance(a, str) and a in _V2_MODEL_ACCELERATORS for a in acc)
                    or len(set(acc)) != len(acc)
                ):
                    raise CatalogError("catalog_manifest_invalid", f"{actx}.min_hardware.accelerator: invalid accelerators")
                min_hw_out["accelerator"] = list(acc)

        rec_hw_out: dict[str, Any] | None = None
        if "recommended_hardware" in art_raw:
            rhw = art_raw["recommended_hardware"]
            if not isinstance(rhw, Mapping) or set(rhw.keys()) != {"memory_gb"}:
                raise CatalogError("catalog_manifest_invalid", f"{actx}.recommended_hardware: must contain only memory_gb")
            _reject_null_values(rhw, context=f"{actx}.recommended_hardware")
            rmem = rhw["memory_gb"]
            if isinstance(rmem, bool) or not isinstance(rmem, int) or not (1 <= rmem <= 4096):
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{actx}.recommended_hardware.memory_gb: out of range [1, 4096]",
                )
            rec_hw_out = {"memory_gb": rmem}

        files_raw = art_raw["files"]
        if not isinstance(files_raw, list) or not (1 <= len(files_raw) <= 128):
            raise CatalogError("catalog_manifest_invalid", f"{actx}.files: must be a non-empty list (1..128)")
        seen_rel_paths: set[str] = set()
        validated_files: list[dict[str, Any]] = []
        for idx, fobj in enumerate(files_raw):
            fctx = f"{actx}.files[{idx}]"
            if not isinstance(fobj, Mapping) or set(fobj.keys()) != {"rel_path", "bytes", "sha256"}:
                raise CatalogError("catalog_manifest_invalid", f"{fctx}: must declare exact keys rel_path, bytes, sha256")
            _reject_null_values(fobj, context=fctx)
            try:
                rel_path = model_fetchers.validate_rel_posix_path(fobj["rel_path"], code="model_manifest_invalid")
            except model_fetchers.ModelFetcherError as exc:
                raise CatalogError("catalog_manifest_invalid", f"{fctx}.rel_path: {exc}") from exc
            if len(rel_path) > 512:
                raise CatalogError("catalog_manifest_invalid", f"{fctx}.rel_path: exceeds 512 chars")
            if rel_path in seen_rel_paths:
                raise CatalogError("catalog_manifest_invalid", f"{actx}.files: duplicate rel_path {rel_path!r}")
            seen_rel_paths.add(rel_path)
            fbytes = fobj["bytes"]
            if isinstance(fbytes, bool) or not isinstance(fbytes, int) or not (1 <= fbytes <= _MAX_UINT53):
                raise CatalogError("catalog_manifest_invalid", f"{fctx}.bytes: must be integer in [1, {_MAX_UINT53}]")
            fsha = fobj["sha256"]
            if not isinstance(fsha, str) or _V2_HEX64_LOWER_RE.fullmatch(fsha) is None:
                raise CatalogError("catalog_manifest_invalid", f"{fctx}.sha256: must be lowercase 64-hex SHA-256")
            validated_files.append({"rel_path": rel_path, "bytes": fbytes, "sha256": fsha})

        sources_raw = art_raw["sources"]
        if not isinstance(sources_raw, list) or not (1 <= len(sources_raw) <= 16):
            raise CatalogError("catalog_manifest_invalid", f"{actx}.sources: must be a non-empty list (1..16)")
        validated_sources: list[dict[str, Any]] = []
        for idx, sobj in enumerate(sources_raw):
            sctx = f"{actx}.sources[{idx}]"
            if not isinstance(sobj, Mapping):
                raise CatalogError("catalog_manifest_invalid", f"{sctx}: must be an object")
            for sk in sobj:
                if not isinstance(sk, str):
                    raise CatalogError("catalog_manifest_invalid", f"{sctx}: keys must be strings")
            _reject_null_values(sobj, context=sctx)
            unknown_s = sorted(set(sobj.keys()) - _V2_SOURCE_KEYS)
            if unknown_s:
                raise CatalogError("catalog_manifest_invalid", f"{sctx}: unsupported field(s): {', '.join(unknown_s)}")
            fetcher_name = sobj.get("fetcher")
            if not isinstance(fetcher_name, str) or fetcher_name not in _V2_MODEL_FETCHERS:
                raise CatalogError("catalog_manifest_invalid", f"{sctx}.fetcher: unsupported fetcher {fetcher_name!r}")
            allowed_fetcher_keys = _V2_SOURCE_KEYS_BY_FETCHER[fetcher_name]
            disallowed_for_fetcher = sorted(set(sobj.keys()) - allowed_fetcher_keys)
            if disallowed_for_fetcher:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{sctx}: unsupported field(s) for {fetcher_name} fetcher: {', '.join(disallowed_for_fetcher)}",
                )
            if fetcher_name == "https":
                raw_url = sobj.get("url")
                if not isinstance(raw_url, str) or not (10 <= len(raw_url) <= 2048):
                    raise CatalogError("catalog_manifest_invalid", f"{sctx}.url: must be an HTTPS URL")
                _assert_catalog_https_url_not_ssrf(raw_url, context=f"{sctx}.url", code="catalog_manifest_invalid")
            elif fetcher_name == "huggingface":
                repo = sobj.get("repo")
                rev = sobj.get("revision")
                hf_file = sobj.get("file")
                if not isinstance(repo, str) or len(repo) > 256 or _V2_HF_REPO_RE.fullmatch(repo) is None:
                    raise CatalogError("catalog_manifest_invalid", f"{sctx}.repo: invalid Hugging Face repo")
                if not isinstance(rev, str) or _V2_HF_REVISION_RE.fullmatch(rev) is None:
                    raise CatalogError("catalog_manifest_invalid", f"{sctx}.revision: must be pinned 40/64-hex commit")
                try:
                    hf_rel = model_fetchers.validate_rel_posix_path(hf_file, code="model_manifest_invalid")
                except model_fetchers.ModelFetcherError as exc:
                    raise CatalogError("catalog_manifest_invalid", f"{sctx}.file: {exc}") from exc
                if len(hf_rel) > 512:
                    raise CatalogError("catalog_manifest_invalid", f"{sctx}.file: exceeds 512 chars")
            elif fetcher_name == "local_file":
                lpath = sobj.get("path")
                if not isinstance(lpath, str) or not (1 <= len(lpath) <= 1024) or _has_control_or_newline(lpath):
                    raise CatalogError("catalog_manifest_invalid", f"{sctx}.path: invalid local_file path")
            elif fetcher_name == "bittorrent":
                has_magnet = "magnet" in sobj
                has_turl = "torrent_url" in sobj
                if has_magnet == has_turl:
                    raise CatalogError(
                        "catalog_manifest_invalid",
                        f"{sctx}: bittorrent source must specify exactly one of magnet or torrent_url",
                    )
                if has_magnet:
                    mag = sobj["magnet"]
                    if not isinstance(mag, str) or len(mag) > 2048 or _V2_MAGNET_RE.fullmatch(mag) is None:
                        raise CatalogError("catalog_manifest_invalid", f"{sctx}.magnet: invalid magnet URI")
                if has_turl:
                    turl = sobj["torrent_url"]
                    if not isinstance(turl, str) or not (10 <= len(turl) <= 2048):
                        raise CatalogError("catalog_manifest_invalid", f"{sctx}.torrent_url: must be an HTTPS URL")
                    _assert_catalog_https_url_not_ssrf(
                        turl,
                        context=f"{sctx}.torrent_url",
                        code="catalog_manifest_invalid",
                    )
                if "file_index" in sobj:
                    fidx = sobj["file_index"]
                    if isinstance(fidx, bool) or not isinstance(fidx, int) or not (0 <= fidx <= 1_000_000):
                        raise CatalogError(
                            "catalog_manifest_invalid",
                            f"{sctx}.file_index: must be a non-negative integer",
                        )
            validated_sources.append(dict(sobj))

        art_presets: dict[str, dict[str, Any]] = {}
        if "launch_presets" in art_raw:
            lp_raw = art_raw["launch_presets"]
            if not isinstance(lp_raw, Mapping) or len(lp_raw) > 16:
                raise CatalogError("catalog_manifest_invalid", f"{actx}.launch_presets: must be an object (max 16)")
            for pname, pobj in lp_raw.items():
                if not isinstance(pname, str) or _V2_PRESET_KEY_RE.fullmatch(pname) is None:
                    raise CatalogError("catalog_manifest_invalid", f"{actx}.launch_presets: invalid preset name {pname!r}")
                pctx = f"{actx}.launch_presets.{pname}"
                if not isinstance(pobj, Mapping):
                    raise CatalogError("catalog_manifest_invalid", f"{pctx}: must be an object")
                for pk in pobj:
                    if not isinstance(pk, str) or pk.lower() in _FORBIDDEN_MODEL_PRESET_KEYS:
                        raise CatalogError("catalog_manifest_invalid", f"{pctx}: forbidden field {pk!r}")
                unknown_lp = sorted(set(pobj.keys()) - _V2_LAUNCH_PRESET_KEYS)
                if unknown_lp:
                    raise CatalogError("catalog_manifest_invalid", f"{pctx}: unsupported field(s): {', '.join(unknown_lp)}")
                _reject_null_values(pobj, context=pctx)
                if "ctx_size" in pobj:
                    cs = pobj["ctx_size"]
                    if isinstance(cs, bool) or not isinstance(cs, int) or not (256 <= cs <= 1_048_576):
                        raise CatalogError("catalog_manifest_invalid", f"{pctx}.ctx_size: out of range [256, 1048576]")
                if "gpu_layers" in pobj:
                    gl = pobj["gpu_layers"]
                    if isinstance(gl, bool) or not isinstance(gl, int) or not (0 <= gl <= 999):
                        raise CatalogError("catalog_manifest_invalid", f"{pctx}.gpu_layers: out of range [0, 999]")
                for ck in ("cache_type_k", "cache_type_v"):
                    if ck in pobj and (not isinstance(pobj[ck], str) or pobj[ck] not in _V2_CACHE_TYPES):
                        raise CatalogError("catalog_manifest_invalid", f"{pctx}.{ck}: unsupported cache type")
                if "reasoning_format" in pobj and (
                    not isinstance(pobj["reasoning_format"], str) or pobj["reasoning_format"] not in _V2_REASONING_FORMATS
                ):
                    raise CatalogError("catalog_manifest_invalid", f"{pctx}.reasoning_format: unsupported format")
                try:
                    validated_preset = model_engines.parse_launch_preset(pobj, context=pctx)
                except model_engines.ModelEngineError as exc:
                    raise CatalogError("catalog_manifest_invalid", str(exc)) from exc
                art_presets[pname] = validated_preset.to_dict()
                if pname not in merged_presets:
                    merged_presets[pname] = validated_preset.to_dict()

        art_record: dict[str, Any] = {
            "quantization": quant_key,
            "format": fmt,
            "files": validated_files,
            "sources": validated_sources,
        }
        if min_hw_out is not None:
            art_record["min_hardware"] = min_hw_out
        if rec_hw_out is not None:
            art_record["recommended_hardware"] = rec_hw_out
        if art_presets:
            art_record["launch_presets"] = art_presets
        flat_artifacts.append(art_record)
        quants_map[quant_key] = dict(art_record)

    return tuple(flat_artifacts), quants_map, merged_presets


def _parse_model_entry(
    model_id: str,
    raw: Any,
    *,
    catalog_name: str,
    is_v2_manifest: bool = False,
) -> CatalogModelEntry:
    from . import model_engines

    mid = _validate_entry_name(model_id, context="models")
    if is_v2_manifest and not _is_v2_safe_name(mid):
        raise CatalogError("catalog_manifest_invalid", f"models: invalid v2 model identifier {model_id!r}")
    context = f"models.{mid}"
    if not isinstance(raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", f"{context}: must be an object")
    allowed_model_keys = _V2_MODEL_ENTRY_KEYS if is_v2_manifest else _MODEL_ENTRY_KEYS
    unknown = sorted(set(raw.keys()) - allowed_model_keys)
    if unknown:
        raise CatalogError("catalog_manifest_invalid", f"{context}: unsupported field(s): {', '.join(unknown)}")
    if is_v2_manifest:
        _reject_null_values(raw, context=context)
    if "id" in raw and raw["id"] is not None and raw["id"] != mid:
        raise CatalogError("catalog_manifest_invalid", f"{context}.id: does not match key {mid!r}")
    if "extensions" in raw:
        _validate_catalog_extensions(raw["extensions"], context=context, allow_none=not is_v2_manifest)

    display_name = ""
    if "display_name" in raw and raw["display_name"] is not None:
        dn = raw["display_name"]
        if not isinstance(dn, str) or not (1 <= len(dn) <= 128) or _has_control_or_newline(dn):
            raise CatalogError("catalog_manifest_invalid", f"{context}.display_name: invalid string")
        display_name = dn

    def _opt_pos_int(key: str, *, maximum: int = 16_777_216) -> int | None:
        val = raw.get(key)
        if val is None:
            return None
        if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > maximum:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.{key}: must be an integer between 1 and {maximum}",
            )
        return val

    def _opt_str_tuple(key: str) -> tuple[str, ...]:
        val = raw.get(key)
        if val is None:
            return ()
        if not isinstance(val, list) or not all(
            isinstance(x, str) and x and len(x) <= 256 and not _has_control_or_newline(x) for x in val
        ):
            raise CatalogError("catalog_manifest_invalid", f"{context}.{key}: must be a list of strings")
        return tuple(val)

    engines = _opt_str_tuple("engines")
    if "supported_engines" in raw and raw["supported_engines"] is not None:
        raw_se = raw["supported_engines"]
        if (
            not isinstance(raw_se, list)
            or not (1 <= len(raw_se) <= 8)
            or not all(isinstance(e, str) and e in _V2_MODEL_ENGINES for e in raw_se)
            or len(set(raw_se)) != len(raw_se)
        ):
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.supported_engines: must be a unique list of supported engine names",
            )
        se_tuple = tuple(raw_se)
        if engines and engines != se_tuple:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}: conflicting engines and supported_engines values",
            )
        engines = se_tuple

    artifacts_raw = raw.get("artifacts", None if is_v2_manifest else [])
    is_v2_model = is_v2_manifest or isinstance(artifacts_raw, Mapping) or "supported_engines" in raw

    raw_dialects = raw.get("dialects")
    dialects: tuple[str, ...] = ()
    if raw_dialects is not None:
        if is_v2_model:
            if (
                not isinstance(raw_dialects, list)
                or not (1 <= len(raw_dialects) <= 8)
                or not all(isinstance(d, str) and d in _V2_MODEL_DIALECTS for d in raw_dialects)
                or len(set(raw_dialects)) != len(raw_dialects)
            ):
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.dialects: must be a unique non-empty list of supported v2 dialect names",
                )
            dialects = tuple(raw_dialects)
        else:
            if not isinstance(raw_dialects, list) or not all(
                isinstance(d, str) and d in _SUPPORTED_CATALOG_DIALECTS for d in raw_dialects
            ):
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.dialects: must be a list of supported dialect names",
                )
            dialects = tuple(dict.fromkeys(raw_dialects))
    elif is_v2_model:
        raise CatalogError("catalog_manifest_invalid", f"{context}.dialects: required for v2 model entries")

    family_val = _validate_optional_str_field(raw, "family", context=context, max_len=128) or ""
    if is_v2_model:
        if not display_name:
            raise CatalogError("catalog_manifest_invalid", f"{context}.display_name: required for v2 model entries")
        if not family_val or not _is_v2_safe_name(family_val):
            raise CatalogError(
                "catalog_manifest_invalid",
                f"{context}.family: must be a valid SafeName for v2 model entries",
            )
        if not engines:
            raise CatalogError("catalog_manifest_invalid", f"{context}.supported_engines: required for v2 model entries")

    raw_dialect_prefixes = raw.get("dialect_prefixes")
    dialect_prefixes: dict[str, str] = {}
    if raw_dialect_prefixes is not None:
        if not isinstance(raw_dialect_prefixes, Mapping):
            raise CatalogError("catalog_manifest_invalid", f"{context}.dialect_prefixes: must be an object")
        for dk, dv in raw_dialect_prefixes.items():
            if (
                not isinstance(dk, str)
                or dk not in _SUPPORTED_CATALOG_DIALECTS
                or not isinstance(dv, str)
                or _has_control_or_newline(dv)
            ):
                raise CatalogError("catalog_manifest_invalid", f"{context}.dialect_prefixes: invalid entry {dk!r}")
            dialect_prefixes[dk] = dv

    v2_quants: dict[str, dict[str, Any]] = {}
    v2_presets: dict[str, dict[str, Any]] = {}
    if isinstance(artifacts_raw, Mapping):
        artifacts, v2_quants, v2_presets = _parse_v2_model_artifacts(artifacts_raw, context=context)
    elif not is_v2_manifest and isinstance(artifacts_raw, list) and all(isinstance(a, Mapping) for a in artifacts_raw):
        _reject_json_floats(artifacts_raw, context=f"{context}.artifacts")
        artifacts = tuple(dict(a) for a in artifacts_raw)
    else:
        expected_shape = (
            "quantization-keyed object map"
            if is_v2_manifest
            else "list of objects or quantization-keyed object map"
        )
        raise CatalogError(
            "catalog_manifest_invalid",
            f"{context}.artifacts: must be a {expected_shape}",
        )

    variants_raw = raw.get("variants")
    variants: tuple[dict[str, Any], ...] = ()
    if variants_raw is not None:
        if isinstance(variants_raw, list) and all(isinstance(v, Mapping) for v in variants_raw):
            _reject_json_floats(variants_raw, context=f"{context}.variants")
            variants = tuple(dict(v) for v in variants_raw)
        elif isinstance(variants_raw, Mapping) and all(
            isinstance(k, str) and k and isinstance(v, Mapping) for k, v in variants_raw.items()
        ):
            _reject_json_floats(variants_raw, context=f"{context}.variants")
            variants = tuple({"id": k, **dict(v)} for k, v in sorted(variants_raw.items()))
        else:
            raise CatalogError("catalog_manifest_invalid", f"{context}.variants: must be a list or object of variant entries")

    quants_raw = raw.get("quants")
    quants: dict[str, dict[str, Any]] = dict(v2_quants)
    if quants_raw is not None:
        if isinstance(quants_raw, Mapping):
            _reject_json_floats(quants_raw, context=f"{context}.quants")
            for qk, qv in quants_raw.items():
                if not isinstance(qk, str) or not qk or len(qk) > 128 or _has_control_or_newline(qk):
                    raise CatalogError("catalog_manifest_invalid", f"{context}.quants: invalid quant name {qk!r}")
                if not isinstance(qv, Mapping):
                    raise CatalogError("catalog_manifest_invalid", f"{context}.quants.{qk}: must be an object")
                quants[qk] = dict(qv)
        elif isinstance(quants_raw, list) and all(isinstance(q, Mapping) for q in quants_raw):
            _reject_json_floats(quants_raw, context=f"{context}.quants")
            for idx, qv in enumerate(quants_raw):
                qlabel = qv.get("quantization") or qv.get("quant") or qv.get("id") or f"q{idx}"
                if not isinstance(qlabel, str) or not qlabel or _has_control_or_newline(qlabel):
                    raise CatalogError("catalog_manifest_invalid", f"{context}.quants[{idx}]: invalid quant entry")
                quants[qlabel] = dict(qv)
        else:
            raise CatalogError("catalog_manifest_invalid", f"{context}.quants: must be an object or list of quant entries")

    presets_raw = raw.get("launch_presets", {})
    if not isinstance(presets_raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", f"{context}.launch_presets: must be an object")
    launch_presets: dict[str, dict[str, Any]] = dict(v2_presets)
    for preset_name, preset_obj in presets_raw.items():
        if not isinstance(preset_name, str) or not identifiers.is_valid_identifier(preset_name):
            raise CatalogError("catalog_manifest_invalid", f"{context}.launch_presets: invalid preset name {preset_name!r}")
        if not isinstance(preset_obj, Mapping):
            raise CatalogError("catalog_manifest_invalid", f"{context}.launch_presets.{preset_name}: must be an object")
        for pk in preset_obj:
            if not isinstance(pk, str) or pk.lower() in _FORBIDDEN_MODEL_PRESET_KEYS:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{context}.launch_presets.{preset_name}: forbidden field {pk!r}",
                )
        try:
            validated_preset = model_engines.parse_launch_preset(
                preset_obj,
                context=f"{context}.launch_presets.{preset_name}",
            )
        except model_engines.ModelEngineError as exc:
            raise CatalogError("catalog_manifest_invalid", str(exc)) from exc
        launch_presets[preset_name] = validated_preset.to_dict()

    rec_launch = _parse_recommended_launch_params(
        raw.get("recommended_launch_params"),
        context=context,
        allowed_keys=_MODEL_RECOMMENDED_LAUNCH_PARAM_KEYS,
    )

    return CatalogModelEntry(
        id=mid,
        catalog=catalog_name,
        family=family_val,
        description=_optional_description(raw.get("description"), context=context) or display_name,
        params_billions=_opt_pos_int("params_billions", maximum=1_000_000),
        quantization=_validate_optional_str_field(raw, "quantization", context=context, max_len=64),
        context_length=_opt_pos_int("context_length", maximum=16_777_216),
        min_ram_gb=_opt_pos_int("min_ram_gb", maximum=4096),
        min_vram_gb=_opt_pos_int("min_vram_gb", maximum=4096),
        engines=engines,
        dialects=dialects,
        dialect_prefixes=dialect_prefixes,
        artifacts=artifacts,
        variants=variants,
        quants=quants,
        launch_presets=launch_presets,
        recommended_launch_params=rec_launch,
        tags=_opt_str_tuple("tags"),
        license=_validate_optional_str_field(raw, "license", context=context, max_len=128),
        architecture=_validate_optional_str_field(raw, "architecture", context=context, max_len=128),
        modalities=_opt_str_tuple("modalities"),
        capabilities=_opt_str_tuple("capabilities"),
        display_name=display_name,
    )


def parse_catalog_manifest(
    raw: Any,
    *,
    catalog_name: str,
    posture: str = "permissive",
) -> CatalogManifest:
    """Validate and parse a root ``catalog.json`` document (v1 or ``curator-catalog/2``)."""
    del posture  # Structural validation is posture-independent; posture is enforced at admission/sync.
    if not isinstance(raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", "catalog.json must be a JSON object")
    unknown_top = sorted(set(raw.keys()) - _CATALOG_MANIFEST_KEYS)
    if unknown_top:
        raise CatalogError(
            "catalog_manifest_invalid",
            f"catalog.json contains unsupported top-level field(s): {', '.join(unknown_top)}",
        )
    declared_type: str | None = None
    if "type" in raw:
        declared_type_raw = raw["type"]
        if not isinstance(declared_type_raw, str) or declared_type_raw != CATALOG_SCHEMA_V2_ID:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"catalog.json type must be {CATALOG_SCHEMA_V2_ID!r} when specified",
            )
        declared_type = declared_type_raw
    declared_schema_field: str | None = None
    if "schema" in raw:
        declared_schema_raw = raw["schema"]
        if not isinstance(declared_schema_raw, str) or declared_schema_raw != CATALOG_SCHEMA_V2_ID:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"catalog.json schema must be {CATALOG_SCHEMA_V2_ID!r} when specified",
            )
        declared_schema_field = declared_schema_raw
    declared_schema: str | None = declared_type or declared_schema_field
    sv = raw.get("schema_version")
    is_strict_v2 = declared_type == CATALOG_SCHEMA_V2_ID or (
        not isinstance(sv, bool)
        and isinstance(sv, int)
        and sv == CATALOG_MANIFEST_SCHEMA_VERSION_V2
        and declared_schema_field is None
    )

    if is_strict_v2:
        unknown_v2_top = sorted(set(raw.keys()) - _V2_CATALOG_MANIFEST_KEYS)
        if unknown_v2_top:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"catalog.json (curator-catalog/2) contains unsupported top-level field(s): {', '.join(unknown_v2_top)}",
            )
        _reject_null_values(raw, context="catalog.json")
        if declared_type != CATALOG_SCHEMA_V2_ID:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"catalog.json schema_version=2 requires type={CATALOG_SCHEMA_V2_ID!r}",
            )
        if isinstance(sv, bool) or not isinstance(sv, int) or sv != CATALOG_MANIFEST_SCHEMA_VERSION_V2:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"catalog.json {CATALOG_SCHEMA_V2_ID!r} requires integer schema_version={CATALOG_MANIFEST_SCHEMA_VERSION_V2}",
            )
        if "catalog_id" not in raw or not _is_v2_safe_name(raw["catalog_id"]):
            raise CatalogError(
                "catalog_manifest_invalid",
                "catalog.json (curator-catalog/2) requires a valid SafeName catalog_id",
            )
        resolved_sv = CATALOG_MANIFEST_SCHEMA_VERSION_V2
        catalog_id = str(raw["catalog_id"])
        description = ""
        if "extensions" in raw:
            _validate_catalog_extensions(raw["extensions"], context="catalog.json", allow_none=False)
    else:
        if sv is None and declared_schema_field == CATALOG_SCHEMA_V2_ID:
            resolved_sv = CATALOG_MANIFEST_SCHEMA_VERSION_V2
        elif isinstance(sv, bool) or not isinstance(sv, int) or sv not in SUPPORTED_CATALOG_SCHEMA_VERSIONS:
            raise CatalogError(
                "catalog_manifest_invalid",
                f"catalog.json schema_version must be one of {sorted(SUPPORTED_CATALOG_SCHEMA_VERSIONS)} "
                f"(or type/schema={CATALOG_SCHEMA_V2_ID!r})",
            )
        else:
            if declared_schema == CATALOG_SCHEMA_V2_ID and sv != CATALOG_MANIFEST_SCHEMA_VERSION_V2:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"catalog.json {CATALOG_SCHEMA_V2_ID!r} requires schema_version={CATALOG_MANIFEST_SCHEMA_VERSION_V2}",
                )
            resolved_sv = sv
        declared_ids: list[str] = []
        for id_key in ("catalog_id", "id", "name"):
            candidate_id = raw.get(id_key)
            if candidate_id is not None:
                if not isinstance(candidate_id, str) or not identifiers.is_valid_identifier(candidate_id):
                    raise CatalogError(
                        "catalog_manifest_invalid",
                        f"catalog.json {id_key} must be a portable identifier",
                    )
                declared_ids.append(candidate_id)
        if len(set(declared_ids)) > 1:
            raise CatalogError(
                "catalog_manifest_invalid",
                "catalog.json declares conflicting catalog_id/id/name values",
            )
        catalog_id = declared_ids[0] if declared_ids else catalog_name
        for meta_key in ("title", "display_name", "version", "published_at", "updated_at", "generated_at"):
            _validate_optional_str_field(raw, meta_key, context="catalog.json", max_len=256)
        if raw.get("maintainers") is not None:
            raw_maint = raw["maintainers"]
            if not isinstance(raw_maint, list) or not all(
                isinstance(m, str) and m and len(m) <= 256 and not _has_control_or_newline(m)
                for m in raw_maint
            ):
                raise CatalogError("catalog_manifest_invalid", "catalog.json.maintainers: must be a list of strings")
        description = _optional_description(raw.get("description"), context="catalog.json")
        if "extensions" in raw:
            _validate_catalog_extensions(raw["extensions"], context="catalog.json")

    is_v2_manifest = resolved_sv == CATALOG_MANIFEST_SCHEMA_VERSION_V2

    # 1. Gateway templates (closed narrow validator — fail closed immediately on any forbidden field!)
    templates_raw = raw.get("gateway_templates", {})
    if not isinstance(templates_raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", "gateway_templates must be an object")
    if len(templates_raw) > 32:
        raise CatalogError("catalog_manifest_invalid", "gateway_templates exceeds maximum 32 entries")
    gateway_templates: dict[str, CatalogGatewayTemplate] = {}
    for tname, traw in templates_raw.items():
        if not isinstance(tname, str):
            raise CatalogError("catalog_gateway_template_invalid", "gateway_templates keys must be strings")
        tpl = validate_gateway_template(
            tname,
            traw,
            catalog_name=catalog_name,
            posture="permissive",
            strict_v2=is_strict_v2,
        )
        gateway_templates[tpl.name] = tpl

    # 2. Profiles
    profiles_raw = raw.get("profiles", {})
    if not isinstance(profiles_raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", "profiles must be an object")
    if len(profiles_raw) > 128:
        raise CatalogError("catalog_manifest_invalid", "profiles exceeds maximum 128 entries")
    profiles: dict[str, CatalogProfileEntry] = {}
    for pname, praw in profiles_raw.items():
        valid_pname = _validate_entry_name(pname, context="profiles")
        if is_strict_v2 and not _is_v2_safe_name(valid_pname):
            raise CatalogError("catalog_manifest_invalid", f"profiles: invalid v2 identifier {pname!r}")
        ctx = f"profiles.{valid_pname}"
        if not isinstance(praw, Mapping):
            raise CatalogError("catalog_manifest_invalid", f"{ctx}: must be an object")
        allowed_p_keys = _V2_PROFILE_ENTRY_KEYS if is_strict_v2 else _PROFILE_ENTRY_KEYS
        unknown_p = sorted(set(praw.keys()) - allowed_p_keys)
        if unknown_p:
            raise CatalogError("catalog_manifest_invalid", f"{ctx}: unsupported field(s): {', '.join(unknown_p)}")
        if is_strict_v2:
            _reject_null_values(praw, context=ctx)
            if "display_name" not in praw or "source" not in praw:
                raise CatalogError("catalog_manifest_invalid", f"{ctx}: v2 profile requires display_name and source")
        if "extensions" in praw:
            _validate_catalog_extensions(praw["extensions"], context=ctx, allow_none=not is_strict_v2)
        p_display = _validate_optional_str_field(praw, "display_name", context=ctx, max_len=128) or ""
        refs = _validate_git_or_path_refs(
            praw,
            context=ctx,
            allow_path=not is_strict_v2,
            allow_source=is_v2_manifest,
            source_allows_url=is_v2_manifest,
            allow_range=not is_strict_v2,
        )
        gw_slot: str | None = None
        if praw.get("gateway_slot") is not None:
            gw_slot = validate_gateway_slot_name(praw["gateway_slot"], code="catalog_manifest_invalid")
            if is_strict_v2 and not _is_v2_safe_name(gw_slot):
                raise CatalogError("catalog_manifest_invalid", f"{ctx}.gateway_slot: invalid SafeName {gw_slot!r}")
        gw_mode: str | None = None
        if praw.get("gateway_mode") is not None:
            if praw["gateway_mode"] not in {"none", "required", "optional"}:
                raise CatalogError("catalog_manifest_invalid", f"{ctx}.gateway_mode: must be 'none', 'required', or 'optional'")
            gw_mode = str(praw["gateway_mode"])
        elif gw_slot is not None:
            gw_mode = "required"
        gw_tpl: str | None = None
        if praw.get("gateway_template") is not None:
            gw_tpl = validate_gateway_slot_name(praw["gateway_template"], code="catalog_manifest_invalid")
            if gw_tpl not in gateway_templates:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{ctx}.gateway_template: references unknown gateway_template {gw_tpl!r}",
                )
        rec_overlays: tuple[str, ...] = ()
        if praw.get("recommended_overlays") is not None:
            raw_ov = praw["recommended_overlays"]
            if (
                not isinstance(raw_ov, list)
                or len(raw_ov) > 32
                or not all(isinstance(o, str) and _V2_OVERLAY_REF_RE.fullmatch(o) is not None for o in raw_ov)
                or len(set(raw_ov)) != len(raw_ov)
            ):
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{ctx}.recommended_overlays: must be a unique list of '<catalog>/<overlay>' refs (max 32)",
                )
            rec_overlays = tuple(raw_ov)
        rec_launch = (
            _parse_recommended_launch_params(
                praw["recommended_launch_params"],
                context=ctx,
                allowed_keys=(
                    _V2_PROFILE_RECOMMENDED_LAUNCH_PARAM_KEYS
                    if is_strict_v2
                    else _PROFILE_RECOMMENDED_LAUNCH_PARAM_KEYS
                ),
                allow_none=not is_strict_v2,
            )
            if "recommended_launch_params" in praw
            else {}
        )
        profiles[valid_pname] = CatalogProfileEntry(
            name=valid_pname,
            catalog=catalog_name,
            git=refs["git"],
            path=refs["path"],
            directory=refs["directory"],
            tag=refs["tag"],
            branch=refs["branch"],
            revision=refs["revision"],
            range=refs["range"],
            description=_optional_description(praw.get("description"), context=ctx) or p_display,
            gateway_slot=gw_slot,
            gateway_mode=gw_mode,
            gateway_template=gw_tpl,
            recommended_launch_params=rec_launch,
            display_name=p_display,
            source=refs["source"],
            recommended_overlays=rec_overlays,
        )

    # 3. Overlays (STRICTLY content-only — never gateway_slot / gateway_mode / gateway_template!)
    overlays_raw = raw.get("overlays", {})
    if not isinstance(overlays_raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", "overlays must be an object")
    if len(overlays_raw) > 128:
        raise CatalogError("catalog_manifest_invalid", "overlays exceeds maximum 128 entries")
    overlays: dict[str, CatalogOverlayEntry] = {}
    for oname, oraw in overlays_raw.items():
        valid_oname = _validate_entry_name(oname, context="overlays")
        if is_strict_v2 and not _is_v2_safe_name(valid_oname):
            raise CatalogError("catalog_manifest_invalid", f"overlays: invalid v2 identifier {oname!r}")
        ctx = f"overlays.{valid_oname}"
        if not isinstance(oraw, Mapping):
            raise CatalogError("catalog_manifest_invalid", f"{ctx}: must be an object")
        for forbidden_ov in ("gateway", "gateway_slot", "gateway_mode", "gateway_template"):
            if forbidden_ov in oraw:
                raise CatalogError(
                    "catalog_manifest_invalid",
                    f"{ctx}: overlays are content-only and must not declare {forbidden_ov!r}",
                )
        allowed_o_keys = _V2_OVERLAY_ENTRY_KEYS if is_strict_v2 else _OVERLAY_ENTRY_KEYS
        unknown_o = sorted(set(oraw.keys()) - allowed_o_keys)
        if unknown_o:
            raise CatalogError("catalog_manifest_invalid", f"{ctx}: unsupported field(s): {', '.join(unknown_o)}")
        if is_strict_v2:
            _reject_null_values(oraw, context=ctx)
            if "source" not in oraw:
                raise CatalogError("catalog_manifest_invalid", f"{ctx}: v2 overlay requires source")
        if "extensions" in oraw:
            _validate_catalog_extensions(oraw["extensions"], context=ctx, allow_none=not is_strict_v2)
        o_display = _validate_optional_str_field(oraw, "display_name", context=ctx, max_len=128) or ""
        refs = _validate_git_or_path_refs(
            oraw,
            context=ctx,
            allow_path=not is_strict_v2,
            allow_source=is_v2_manifest,
            source_allows_url=is_v2_manifest,
            allow_range=not is_strict_v2,
        )
        weight_raw = oraw.get("default_weight", oraw.get("weight"))
        default_weight: int | None = None
        if weight_raw is not None:
            if isinstance(weight_raw, bool) or not isinstance(weight_raw, int) or not (-100000 <= weight_raw <= 100000):
                raise CatalogError("catalog_manifest_invalid", f"{ctx}.default_weight: must be an integer")
            if (is_strict_v2 or (is_v2_manifest and "source" in oraw)) and not (0 <= weight_raw <= 1000):
                raise CatalogError("catalog_manifest_invalid", f"{ctx}.default_weight: must be between 0 and 1000")
            default_weight = weight_raw
        overlays[valid_oname] = CatalogOverlayEntry(
            name=valid_oname,
            catalog=catalog_name,
            git=refs["git"],
            path=refs["path"],
            directory=refs["directory"],
            tag=refs["tag"],
            branch=refs["branch"],
            revision=refs["revision"],
            range=refs["range"],
            default_weight=default_weight,
            description=_optional_description(oraw.get("description"), context=ctx) or o_display,
            display_name=o_display,
            source=refs["source"],
        )

    # 4. Skills
    skills_raw = raw.get("skills", {})
    if not isinstance(skills_raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", "skills must be an object")
    if len(skills_raw) > 256:
        raise CatalogError("catalog_manifest_invalid", "skills exceeds maximum 256 entries")
    skills: dict[str, CatalogSkillEntry] = {}
    for sname, sraw in skills_raw.items():
        valid_sname = _validate_entry_name(sname, context="skills")
        if is_strict_v2 and not _is_v2_safe_name(valid_sname):
            raise CatalogError("catalog_manifest_invalid", f"skills: invalid v2 identifier {sname!r}")
        ctx = f"skills.{valid_sname}"
        if not isinstance(sraw, Mapping):
            raise CatalogError("catalog_manifest_invalid", f"{ctx}: must be an object")
        allowed_s_keys = _V2_SKILL_ENTRY_KEYS if is_strict_v2 else _SKILL_ENTRY_KEYS
        unknown_s = sorted(set(sraw.keys()) - allowed_s_keys)
        if unknown_s:
            raise CatalogError("catalog_manifest_invalid", f"{ctx}: unsupported field(s): {', '.join(unknown_s)}")
        if is_strict_v2:
            _reject_null_values(sraw, context=ctx)
            if "source" not in sraw:
                raise CatalogError("catalog_manifest_invalid", f"{ctx}: v2 skill requires source")
        if "extensions" in sraw:
            _validate_catalog_extensions(sraw["extensions"], context=ctx, allow_none=not is_strict_v2)
        s_display = _validate_optional_str_field(sraw, "display_name", context=ctx, max_len=128) or ""
        v2_skill_source = is_v2_manifest and isinstance(sraw.get("source"), str) and "git" not in sraw
        refs = _validate_git_or_path_refs(
            sraw,
            context=ctx,
            allow_path=False,
            allow_source=True,
            source_allows_url=is_v2_manifest,
            allow_range=False,
            require_explicit_ref=not v2_skill_source,
        )
        skills[valid_sname] = CatalogSkillEntry(
            name=valid_sname,
            catalog=catalog_name,
            git=refs["git"],
            source=refs["source"],
            directory=refs["directory"],
            tag=refs["tag"],
            branch=refs["branch"],
            revision=refs["revision"],
            description=_optional_description(sraw.get("description"), context=ctx) or s_display,
            display_name=s_display,
        )

    # 5. Forward-compatible hardware-aware models
    models_raw = raw.get("models", {})
    if not isinstance(models_raw, Mapping):
        raise CatalogError("catalog_manifest_invalid", "models must be an object")
    if len(models_raw) > 128:
        raise CatalogError("catalog_manifest_invalid", "models exceeds maximum 128 entries")
    models: dict[str, CatalogModelEntry] = {}
    for mid, mraw in models_raw.items():
        if not isinstance(mid, str):
            raise CatalogError("catalog_manifest_invalid", "models keys must be strings")
        entry = _parse_model_entry(mid, mraw, catalog_name=catalog_name, is_v2_manifest=is_strict_v2)
        models[entry.id] = entry

    try:
        raw_digest = "sha256:" + hashlib.sha256(jcs_canonicalize(dict(raw))).hexdigest()
    except GatewayKeychainError as exc:
        raise CatalogError("catalog_manifest_invalid", str(exc)) from exc
    return CatalogManifest(
        schema_version=resolved_sv,
        catalog_id=catalog_id,
        description=description,
        profiles=profiles,
        overlays=overlays,
        skills=skills,
        gateway_templates=gateway_templates,
        models=models,
        raw_digest=raw_digest,
        schema=declared_schema,
    )


# ---------------------------------------------------------------------------
# Catalog Config Parsing & Posture Defaults
# ---------------------------------------------------------------------------

def default_allow_gateway_templates(
    cfg: config.GlobalConfig,
    *,
    no_gateway_templates: bool = False,
) -> bool:
    """Compute default ``allow_gateway_templates`` for a newly added catalog.

    - ``hardened`` posture defaults to ``False``.
    - ``standard``/``permissive`` default to ``True`` unless ``--no-gateway-templates``
      or ``network.allow_gateway_templates == false``.
    """
    if no_gateway_templates:
        return False
    if cfg.network.allow_gateway_templates is False:
        return False
    if cfg.security_posture == "hardened":
        return False
    return True


def effective_allow_gateway_templates(
    cfg: config.GlobalConfig,
    record: CatalogRecord | None,
    *,
    sys_net: Mapping[str, Any] | None = None,
    sys_locks: Collection[str] | None = None,
) -> bool:
    """Return whether catalog gateway template admission is effectively permitted."""
    if sys_net is not None and sys_locks is not None:
        if "network.allow_gateway_templates" in sys_locks and sys_net.get("allow_gateway_templates") is False:
            return False
    if cfg.network.allow_gateway_templates is False:
        return False
    if record is not None:
        if not record.allow_gateway_templates:
            return False
        # Even if config.json omitted it or posture changed later:
        return True
    if cfg.security_posture == "hardened":
        return False
    return True


def parse_catalog_record(
    name: str,
    raw: Any,
    *,
    posture: str = "permissive",
    network_allow_templates: bool | None = None,
) -> CatalogRecord:
    """Parse one ``config.json#catalogs.<name>`` entry into a ``CatalogRecord``."""
    valid_name = _validate_catalog_name(name)
    if not isinstance(raw, Mapping):
        raise CatalogError("catalog_config_invalid", f"catalogs.{valid_name}: must be an object")
    url = raw.get("url")
    if not isinstance(url, str) or not url or len(url) > 4096 or _has_control_or_newline(url):
        raise CatalogError("catalog_config_invalid", f"catalogs.{valid_name}.url: must be a non-empty string")
    raw_allow = raw.get("allow_gateway_templates")
    if raw_allow is None:
        allow_templates = False if (posture == "hardened" or network_allow_templates is False) else True
    elif isinstance(raw_allow, bool):
        allow_templates = raw_allow
    else:
        raise CatalogError(
            "catalog_config_invalid",
            f"catalogs.{valid_name}.allow_gateway_templates: must be a boolean",
        )

    def _opt_str(key: str) -> str | None:
        val = raw.get(key)
        if val is None:
            return None
        if not isinstance(val, str) or not val or len(val) > 512 or _has_control_or_newline(val):
            raise CatalogError("catalog_config_invalid", f"catalogs.{valid_name}.{key}: invalid string")
        return val

    ref_kind = _opt_str("ref_kind")
    if ref_kind is not None and ref_kind not in {"branch", "tag", "revision"}:
        raise CatalogError("catalog_config_invalid", f"catalogs.{valid_name}.ref_kind: invalid ref_kind")

    return CatalogRecord(
        name=valid_name,
        url=url,
        allow_gateway_templates=allow_templates,
        ref=_opt_str("ref"),
        ref_kind=ref_kind,
        commit=_opt_str("commit"),
        manifest_digest=_opt_str("manifest_digest"),
        source_identity=_opt_str("source_identity"),
        signer=_opt_str("signer"),
        updated_at=_opt_str("updated_at"),
    )


def load_catalog_records(cfg: config.GlobalConfig) -> dict[str, CatalogRecord]:
    """Parse all registered catalogs from ``cfg.catalogs`` (offline, read-only)."""
    out: dict[str, CatalogRecord] = {}
    for name, raw in sorted(cfg.catalogs.items()):
        out[name] = parse_catalog_record(
            name,
            raw,
            posture=cfg.security_posture,
            network_allow_templates=cfg.network.allow_gateway_templates,
        )
    return out


# ---------------------------------------------------------------------------
# Hardened Zero-Hook Git Catalog Fetching
# ---------------------------------------------------------------------------

def _classify_catalog_url(url: str) -> tuple[Literal["local", "network"], Path | None, str | None]:
    """Classify catalog URL into local Git repo path vs network Git URL."""
    if not isinstance(url, str) or not url.strip() or len(url) > 4096 or _has_control_or_newline(url):
        raise CatalogError("catalog_source_invalid", "catalog URL must be a non-empty string without control chars")
    value = url.strip()

    if value.startswith("file://"):
        parsed = urllib.parse.urlsplit(value)
        if parsed.netloc not in {"", "localhost"}:
            raise CatalogError("catalog_source_invalid", "file:// catalog URL must reference the local host only")
        if parsed.query or parsed.fragment:
            raise CatalogError("catalog_source_invalid", "file:// catalog URL must not contain query or fragment")
        local_path = urllib.parse.unquote(parsed.path)
        if not local_path:
            raise CatalogError("catalog_source_invalid", "file:// catalog URL requires a filesystem path")
        if os.name == "nt" and len(local_path) >= 3 and local_path[0] == "/" and local_path[2] == ":":
            local_path = local_path[1:]
        return "local", Path(local_path), None

    if (
        value.startswith(("/", "./", "../", "~"))
        or (os.name == "nt" and bool(re.match(r"^[A-Za-z]:[\\/]", value)))
    ):
        return "local", Path(value).expanduser(), None

    try:
        _, identity = skillfile_v2._parse_git_declaration("catalog", value)
    except SourceError as exc:
        raise CatalogError("catalog_source_invalid", f"invalid catalog git URL: {exc}") from exc
    return "network", None, identity


def _resolve_local_git_ref_oid(
    git_dir: Path,
    object_format: str,
    ref: str | None,
    ref_kind: str | None,
) -> tuple[str, str | None]:
    """Pure-Python symlink-safe ref resolution inside a local ``.git`` or bare repo dir."""
    expected_len = 40 if object_format == "sha1" else 64
    max_symref_depth = 16

    def _is_oid(tok: str) -> bool:
        return len(tok) == expected_len and all(c in "0123456789abcdef" for c in tok)

    def _safe_ref_target(rel: str) -> Path | None:
        if not rel or "\x00" in rel or "\\" in rel or _has_control_or_newline(rel) or rel.startswith("/"):
            raise CatalogError("catalog_source_invalid", f"invalid local ref path {rel!r}")
        parts = rel.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise CatalogError("catalog_source_invalid", f"invalid local ref path {rel!r}")
        cur = git_dir
        for idx, part in enumerate(parts):
            cur = cur / part
            if not os.path.lexists(cur):
                return None
            try:
                info = cur.lstat()
            except OSError as exc:
                raise CatalogError("catalog_source_invalid", f"cannot inspect local ref {rel!r}: {exc}") from exc
            if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0)):
                raise CatalogError("catalog_source_invalid", f"symlink refused inside local git refs: {rel!r}")
            if idx < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise CatalogError("catalog_source_invalid", f"non-directory parent in local git ref: {rel!r}")
        return cur

    def _read_packed_ref(full_ref: str) -> str | None:
        packed = _safe_ref_target("packed-refs")
        if packed is None:
            return None
        text = _read_private_regular_bytes(packed, max_bytes=4 * 1024 * 1024).decode("utf-8", "strict")
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("^"):
                continue
            parts = line.split(" ", 1)
            if len(parts) == 2 and parts[1] == full_ref and _is_oid(parts[0]):
                return parts[0]
        return None

    def _read_ref_file(rel: str, *, depth: int = 0, seen: frozenset[str] = frozenset()) -> str | None:
        if depth > max_symref_depth:
            raise CatalogError(
                "catalog_source_invalid",
                f"symbolic ref recursion depth exceeded maximum ({max_symref_depth})",
            )
        if rel in seen:
            raise CatalogError("catalog_source_invalid", f"symbolic ref cycle detected at {rel!r}")
        next_seen = seen | {rel}
        target = _safe_ref_target(rel)
        if target is None:
            if depth > 0 and rel.startswith("refs/"):
                return _read_packed_ref(rel)
            return None
        raw = _read_private_regular_bytes(target, max_bytes=4096).decode("utf-8", "strict").strip()
        if raw.startswith("ref:"):
            sub = raw[4:].strip()
            if not sub.startswith("refs/") or ".." in sub or "\\" in sub or _has_control_or_newline(sub):
                raise CatalogError("catalog_source_invalid", "invalid symbolic ref in local repository")
            return _read_ref_file(sub, depth=depth + 1, seen=next_seen)
        if not _is_oid(raw):
            raise CatalogError("catalog_source_invalid", f"invalid object id in local ref {rel!r}")
        return raw

    def _lookup_full_ref(full_ref: str) -> str | None:
        if not full_ref.startswith("refs/") or ".." in full_ref or "\\" in full_ref:
            return None
        return _read_ref_file(full_ref) or _read_packed_ref(full_ref)

    if ref is None:
        oid = _read_ref_file("HEAD")
        if oid is None:
            raise CatalogError("catalog_source_unavailable", "local catalog repository has no HEAD commit")
        return oid, None

    if ref_kind == "revision" or (ref_kind is None and _is_oid(ref)):
        if not _is_oid(ref):
            raise CatalogError("catalog_source_invalid", f"invalid catalog revision {ref!r}")
        return ref, None

    if not skillfile_v2.is_valid_git_ref_name(ref):
        raise CatalogError("catalog_source_invalid", f"invalid catalog ref {ref!r}")

    candidates: list[tuple[str, str | None]] = []
    if ref_kind == "tag":
        candidates.append((f"refs/tags/{ref}", ref))
    elif ref_kind == "branch":
        candidates.append((f"refs/heads/{ref}", None))
    elif ref.startswith("refs/tags/"):
        candidates.append((ref, ref[len("refs/tags/") :]))
    elif ref.startswith("refs/heads/"):
        candidates.append((ref, None))
    else:
        candidates.append((f"refs/heads/{ref}", None))
        candidates.append((f"refs/tags/{ref}", ref))

    for full_ref, exact_tag in candidates:
        found = _lookup_full_ref(full_ref)
        if found is not None:
            return found, exact_tag
    raise CatalogError("catalog_source_unavailable", f"ref {ref!r} not found in local catalog repository")


def _admit_local_git_repo_zero_hook(
    repo_path: Path,
    *,
    ref: str | None = None,
    ref_kind: str | None = None,
) -> git_admission.Snapshot:
    """Admit a local Git repository (working tree or bare) with ZERO hooks or source git execution."""
    from . import installer
    from .builds import toolchain

    try:
        root_info = repo_path.lstat()
    except OSError as exc:
        raise CatalogError("catalog_source_unavailable", f"catalog repository unavailable: {exc}") from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise CatalogError("catalog_source_invalid", "local catalog repository must be a real directory (not a symlink)")

    search_path = toolchain.capture_operator_search_path()
    try:
        tool = installer._external_git_tool(search_path, require_ssh=False)
    except git_admission.GitAdmissionError as exc:
        raise CatalogError("catalog_source_unavailable", str(exc)) from exc

    is_bare = git_admission._looks_bare(repo_path)
    # Copy objects into an isolated private bare repo using the exact zero-hook admission
    # primitives — NEVER running git against the source repo (zero hooks, zero source config execution).
    git_dir = repo_path if is_bare else repo_path / ".git"
    try:
        git_info = git_dir.lstat()
    except OSError as exc:
        raise CatalogError("catalog_source_invalid", f"local .git directory unavailable: {exc}") from exc
    if stat.S_ISREG(git_info.st_mode):
        raise CatalogError("catalog_source_invalid", "local .git gitfile is unsupported")
    if stat.S_ISLNK(git_info.st_mode) or bool(getattr(git_info, "st_reparse_tag", 0)) or not stat.S_ISDIR(git_info.st_mode):
        raise CatalogError("catalog_source_invalid", "local .git must be an ordinary directory")
    if any(os.path.lexists(git_dir / name) for name in ("commondir", "worktrees", "config.worktree")):
        raise CatalogError("catalog_source_invalid", "linked worktree state is unsupported")
    objects_dir = git_dir / "objects"
    try:
        obj_info = objects_dir.lstat()
    except OSError as exc:
        raise CatalogError("catalog_source_invalid", f"local .git/objects unavailable: {exc}") from exc
    if stat.S_ISLNK(obj_info.st_mode) or bool(getattr(obj_info, "st_reparse_tag", 0)) or not stat.S_ISDIR(obj_info.st_mode):
        raise CatalogError("catalog_source_invalid", "local .git/objects must be an ordinary directory")

    limits = git_admission.Limits()
    try:
        config_data, _ = git_admission._read_proved_file(git_dir / "config", 1 << 20)
        object_format = git_admission._parse_local_config(config_data)
    except git_admission.GitAdmissionError as exc:
        raise CatalogError("catalog_source_invalid", str(exc)) from exc

    selected_oid, exact_tag = _resolve_local_git_ref_oid(git_dir, object_format, ref, ref_kind)

    private_root = Path(tempfile.mkdtemp(prefix="csk-catalog-local-"))
    try:
        paths = git_admission._make_private_paths(private_root)
        env = git_admission._clean_git_environment(paths, tool, "")
        git_admission._run_git(
            tool,
            paths,
            env,
            f"--git-dir={paths.repository}",
            "-c",
            "init.defaultBranch=csk-invalid",
            "init",
            "--bare",
            "--quiet",
            f"--template={paths.template}",
            f"--object-format={object_format}",
            "--ref-format=files",
            limits=limits,
        )
        git_admission._copy_local_objects(
            git_dir / "objects",
            paths.repository / "objects",
            object_format,
            limits,
        )
        git_admission._seal_object_store(paths.repository / "objects")
        return git_admission._prove_repository(
            tool,
            env,
            paths,
            object_format,
            selected_oid,
            exact_tag,
            limits,
        )
    except git_admission.GitAdmissionError as exc:
        raise CatalogError("catalog_source_invalid", str(exc)) from exc
    finally:
        git_admission._remove_private_root(private_root)


def fetch_catalog_snapshot(
    cfg: config.GlobalConfig,
    csk_home: Path,
    url: str,
    *,
    ref: str | None = None,
    ref_kind: str | None = None,
) -> tuple[git_admission.Snapshot, str | None, str | None, str | None, str | None]:
    """Fetch a catalog repository snapshot via hardened zero-hook Git admission.

    Returns ``(snapshot, source_identity, signer, resolved_ref, resolved_ref_kind)``.
    Enforces ``repository_policy``, ``allowed_sources``, and ``source_signers`` /
    ``require_source_signers`` identically to ``agent_profiles_graph.git_package``.
    """
    kind, local_path, identity = _classify_catalog_url(url)
    policy = cfg.agent_policy()

    if kind == "local":
        assert local_path is not None
        signers = policy.get("source_signers", {}).get(url)
        if signers is None and policy.get("require_source_signers"):
            raise CatalogError(
                "context_source_signers_missing",
                f"source signers are required for catalog {url!r}",
            )
        snap = _admit_local_git_repo_zero_hook(local_path, ref=ref, ref_kind=ref_kind)
        signer: str | None = None
        if signers is not None:
            from .agent_profiles_signers import verify

            signer = verify(snap, signers, csk_home)
        return snap, None, signer, ref, ref_kind

    assert identity is not None
    if cfg.security_posture == "hardened" and not cfg.allowed_sources:
        raise CatalogError(
            "source_allowlist_empty",
            "hardened posture requires a non-empty allowed_sources allowlist for network catalogs",
        )
    if not is_allowed(identity, cfg.allowed_sources):
        raise CatalogError(
            "source_not_allowed",
            f"catalog source {identity!r} is not permitted by allowed_sources",
        )
    signers = policy.get("source_signers", {}).get(identity)
    if signers is None and policy.get("require_source_signers"):
        raise CatalogError(
            "context_source_signers_missing",
            f"catalog source {identity!r} requires configured source_signers",
        )

    from .audit.runner import _source_tools
    from .build_repository import LockedCommit

    mode = modes.ResolvingSources(
        home=csk_home,
        workspace=Path.cwd(),
        tool_for_endpoint=_source_tools(cfg),
        policy_path=config.source_policy_path(cfg.path),
    )

    attempts: list[tuple[str, str]] = []
    if ref is None:
        attempts = [("branch", "main"), ("branch", "master")]
    elif ref_kind in {"branch", "tag", "revision"}:
        attempts = [(ref_kind, ref)]
    elif skillfile_v2.is_valid_commit(ref):
        attempts = [("revision", ref)]
    elif ref.startswith("refs/tags/"):
        attempts = [("tag", ref[len("refs/tags/") :])]
    elif ref.startswith("refs/heads/"):
        attempts = [("branch", ref[len("refs/heads/") :])]
    else:
        attempts = [("branch", ref), ("tag", ref)]

    resolved: modes.AliasResolution | None = None
    chosen_ref_kind: str | None = None
    chosen_ref_val: str | None = None
    last_exc: Exception | None = None

    for rk, rv in attempts:
        req = {"git": url, rk: rv}
        try:
            parsed = skillfile_v2._parse_acquisition("catalog", req, scope="project")
            if not isinstance(parsed, skillfile_v2.GitSource):
                raise CatalogError("catalog_source_invalid", "catalog must be a git source")
            resolved = modes.resolve_git_alias(mode, "catalog", parsed)
            chosen_ref_kind = rk
            chosen_ref_val = rv
            break
        except (SourceError, git_admission.GitAdmissionError, transport.TransportError) as exc:
            last_exc = exc
            if getattr(exc, "code", None) == "source_member_missing" or getattr(exc, "failure_class", None) == "ref-missing":
                continue
            code = getattr(exc, "code", None) or "catalog_source_unavailable"
            if code in {"repository_policy_invalid", "source_not_allowed"}:
                raise CatalogError(code, str(exc)) from exc
            raise CatalogError("catalog_source_unavailable", str(exc)) from exc

    if resolved is None:
        raise CatalogError(
            "catalog_source_unavailable",
            f"unable to resolve catalog ref: {last_exc or 'ref not found'}",
        )

    try:
        if signers is None:
            snap = modes.acquire_git_commit(
                mode,
                identity=resolved.identity,
                commit=resolved.commit,
                object_format=resolved.object_format,
                declared_url=url,
                label="catalog",
            )
            signer = None
        else:
            from .agent_profiles_signers import verify

            acquired = transport.acquire(
                resolved.identity,
                LockedCommit(resolved.object_format, resolved.commit),
                declaration=url,
                declared_url=url,
                policy_path=mode.policy_path,
                tool_for_endpoint=mode.tool_for_endpoint,
                tag=chosen_ref_val if chosen_ref_kind == "tag" else None,
            )
            snap = acquired.snapshot
            signer = verify(snap, signers, csk_home)
    except (SourceError, git_admission.GitAdmissionError, transport.TransportError) as exc:
        code = getattr(exc, "code", None) or "catalog_source_unavailable"
        if code in {"repository_policy_invalid", "context_source_unsigned", "context_source_signer_rejected"}:
            raise CatalogError(code, str(exc)) from exc
        raise CatalogError("catalog_source_unavailable", str(exc)) from exc

    return snap, identity, signer, chosen_ref_val, chosen_ref_kind


# ---------------------------------------------------------------------------
# Catalog Snapshot Persistence (~/.cocoaskills/catalogs/<name>/)
# ---------------------------------------------------------------------------

def catalogs_root_dir(csk_home: Path) -> Path:
    return csk_home / CATALOGS_DIRNAME


def catalog_dir(csk_home: Path, name: str) -> Path:
    valid_name = _validate_catalog_name(name)
    return catalogs_root_dir(csk_home) / valid_name


def catalog_manifest_path(csk_home: Path, name: str) -> Path:
    return catalog_dir(csk_home, name) / CATALOG_MANIFEST_FILENAME


def catalog_metadata_path(csk_home: Path, name: str) -> Path:
    return catalog_dir(csk_home, name) / CATALOG_METADATA_FILENAME


def catalog_tree_dir(csk_home: Path, name: str) -> Path:
    return catalog_dir(csk_home, name) / CATALOG_TREE_DIRNAME


def _write_snapshot_tree_atomic(cdir: Path, snap: git_admission.Snapshot) -> None:
    """Safely materialize non-symlink snapshot files into ``catalogs/<name>/tree/``."""
    total_bytes = sum(len(f.content) for f in snap.files)
    if total_bytes > _MAX_TREE_TOTAL_BYTES:
        raise CatalogError(
            "catalog_manifest_invalid",
            f"catalog snapshot exceeds maximum allowed size ({_MAX_TREE_TOTAL_BYTES} bytes)",
        )
    staging = Path(tempfile.mkdtemp(prefix=".tree-stage-", dir=cdir))
    if os.name == "posix":
        os.chmod(staging, 0o700)
    try:
        for item in snap.files:
            if not identifiers.is_valid_portable_path(item.path):
                continue
            dest = staging / item.path
            dest.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                cur = dest.parent
                while cur != staging and cur != cur.parent:
                    os.chmod(cur, 0o700)
                    cur = cur.parent
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(item.content)
        target = cdir / CATALOG_TREE_DIRNAME
        backup = cdir / ".tree-old"
        if os.path.lexists(backup):
            binfo = backup.lstat()
            if stat.S_ISLNK(binfo.st_mode) or bool(getattr(binfo, "st_reparse_tag", 0)) or not stat.S_ISDIR(binfo.st_mode):
                raise CatalogError("catalog_store_untrusted", f"catalog tree backup must not be a symlink: {backup}")
            shutil.rmtree(backup)
        if os.path.lexists(target):
            tinfo = target.lstat()
            if stat.S_ISLNK(tinfo.st_mode) or bool(getattr(tinfo, "st_reparse_tag", 0)) or not stat.S_ISDIR(tinfo.st_mode):
                raise CatalogError("catalog_store_untrusted", f"catalog tree must not be a symlink: {target}")
            os.replace(target, backup)
        os.replace(staging, target)
        if os.path.lexists(backup) and not backup.is_symlink():
            shutil.rmtree(backup, ignore_errors=True)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _persist_catalog_snapshot(
    csk_home: Path,
    name: str,
    snap: git_admission.Snapshot,
    manifest_bytes: bytes,
    metadata: Mapping[str, Any],
) -> None:
    root = catalogs_root_dir(csk_home)
    _ensure_private_dir(root, create=True, strict_0700=True)
    cdir = catalog_dir(csk_home, name)
    _ensure_private_dir(cdir, create=True, strict_0700=True)

    _atomic_write_private_bytes(cdir / CATALOG_MANIFEST_FILENAME, manifest_bytes, mode=0o600)
    meta_bytes = (json.dumps(dict(metadata), indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_private_bytes(cdir / CATALOG_METADATA_FILENAME, meta_bytes, mode=0o600)
    _write_snapshot_tree_atomic(cdir, snap)


def load_catalog_metadata(csk_home: Path, name: str) -> dict[str, Any] | None:
    """Read ``catalogs/<name>/metadata.json`` offline and symlink-safely."""
    mpath = catalog_metadata_path(csk_home, name)
    try:
        raw = _read_private_regular_bytes(mpath, max_bytes=256 * 1024)
    except FileNotFoundError:
        return None
    try:
        loaded = protocol_json.loads(raw)
    except protocol_json.ProtocolJSONError as exc:
        raise CatalogError("catalog_store_untrusted", f"corrupt catalog metadata for {name!r}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise CatalogError("catalog_store_untrusted", f"catalog metadata for {name!r} must be a JSON object")
    return dict(loaded)


def load_catalog_manifest(
    csk_home: Path,
    name: str,
    *,
    posture: str = "permissive",
) -> CatalogManifest:
    """Load and validate cached ``catalogs/<name>/catalog.json`` strictly offline."""
    valid_name = _validate_catalog_name(name)
    root = catalogs_root_dir(csk_home)
    if os.path.lexists(root):
        info = root.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise CatalogError("catalog_store_untrusted", "catalogs directory must not be a symlink")
    cdir = catalog_dir(csk_home, valid_name)
    if os.path.lexists(cdir):
        cinfo = cdir.lstat()
        if stat.S_ISLNK(cinfo.st_mode) or not stat.S_ISDIR(cinfo.st_mode):
            raise CatalogError("catalog_store_untrusted", f"catalog directory {valid_name!r} must not be a symlink")
    mpath = cdir / CATALOG_MANIFEST_FILENAME
    try:
        raw_bytes = _read_private_regular_bytes(mpath, max_bytes=_MAX_CATALOG_JSON_BYTES)
    except FileNotFoundError as exc:
        raise CatalogError(
            "catalog_source_unavailable",
            f"catalog {valid_name!r} has no local snapshot; run 'csk catalog update {valid_name}'",
        ) from exc
    try:
        doc = protocol_json.loads(raw_bytes)
    except protocol_json.ProtocolJSONError as exc:
        raise CatalogError("catalog_manifest_invalid", f"malformed catalog.json for {valid_name!r}: {exc}") from exc
    return parse_catalog_manifest(doc, catalog_name=valid_name, posture=posture)


# ---------------------------------------------------------------------------
# Consumer-Bound Receipt Store (state/catalog-bindings.json)
# ---------------------------------------------------------------------------

def catalog_bindings_path(csk_home: Path) -> Path:
    return csk_home / CATALOG_BINDINGS_RELPATH


def _parse_bindings_document(raw_bytes: bytes) -> dict[tuple[str, str, str], CatalogBindingReceipt]:
    try:
        doc = protocol_json.loads(raw_bytes)
    except protocol_json.ProtocolJSONError as exc:
        raise CatalogError("catalog_store_untrusted", f"corrupt catalog-bindings.json: {exc}") from exc
    if not isinstance(doc, dict):
        raise CatalogError("catalog_store_untrusted", "catalog-bindings.json must be a JSON object")
    if doc.get("schema_version") != CATALOG_BINDINGS_SCHEMA_VERSION:
        raise CatalogError("catalog_store_untrusted", "unsupported catalog-bindings.json schema_version")
    entries = doc.get("bindings", {})
    if not isinstance(entries, dict):
        raise CatalogError("catalog_store_untrusted", "catalog-bindings.json#bindings must be an object")
    out: dict[tuple[str, str, str], CatalogBindingReceipt] = {}
    for ser_key, row in entries.items():
        if not isinstance(row, dict):
            raise CatalogError("catalog_store_untrusted", f"invalid catalog binding row {ser_key!r}")
        cid = _validate_binding_catalog_id(row.get("catalog_id"))
        prof_name = row.get("profile_name")
        if not isinstance(prof_name, str) or not identifiers.is_valid_identifier(prof_name):
            raise CatalogError("catalog_store_untrusted", f"invalid binding profile_name {prof_name!r}")
        slot = validate_gateway_slot_name(row.get("slot"), code="catalog_store_untrusted")
        gw_id = row.get("gateway_id")
        if not isinstance(gw_id, str) or not identifiers.is_valid_identifier(gw_id):
            raise CatalogError("catalog_store_untrusted", f"invalid binding gateway_id {gw_id!r}")
        tpl_digest = row.get("template_digest")
        if tpl_digest is not None and not isinstance(tpl_digest, str):
            raise CatalogError("catalog_store_untrusted", "invalid binding template_digest")
        bound_at = str(row.get("bound_at") or "")
        source_kind = str(row.get("source_kind") or "operator_bind")
        receipt = CatalogBindingReceipt(
            catalog_id=cid,
            profile_name=prof_name,
            slot=slot,
            gateway_id=gw_id,
            template_digest=tpl_digest,
            bound_at=bound_at,
            source_kind=source_kind,
        )
        out[receipt.key] = receipt
    return out


def _serialize_bindings_document(bindings: Mapping[tuple[str, str, str], CatalogBindingReceipt]) -> bytes:
    payload = {
        "schema_version": CATALOG_BINDINGS_SCHEMA_VERSION,
        "bindings": {
            receipt.serialized_key: receipt.to_dict()
            for _, receipt in sorted(bindings.items(), key=lambda pair: pair[0])
        },
    }
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def load_catalog_bindings(csk_home: Path) -> dict[tuple[str, str, str], CatalogBindingReceipt]:
    """Load consumer-bound ``(catalog_id, profile_name, slot) -> receipt`` map offline."""
    path = catalog_bindings_path(csk_home)
    state_dir = path.parent
    if os.path.lexists(state_dir):
        sinfo = state_dir.lstat()
        if stat.S_ISLNK(sinfo.st_mode) or not stat.S_ISDIR(sinfo.st_mode):
            raise CatalogError("catalog_store_untrusted", f"state directory must not be a symlink: {state_dir}")
    try:
        raw_bytes = _read_private_regular_bytes(path, max_bytes=_MAX_BINDINGS_JSON_BYTES)
    except FileNotFoundError:
        return {}
    return _parse_bindings_document(raw_bytes)


def get_catalog_binding(
    csk_home: Path,
    catalog_id: str,
    profile_name: str,
    slot: str,
) -> CatalogBindingReceipt | None:
    """Return an existing consumer-bound receipt for ``(catalog_id, profile_name, slot)``."""
    cid = _validate_binding_catalog_id(catalog_id)
    valid_slot = validate_gateway_slot_name(slot, code="catalog_binding_invalid")
    return load_catalog_bindings(csk_home).get((cid, profile_name, valid_slot))


def plan_catalog_binding_write(
    csk_home: Path,
    receipt: CatalogBindingReceipt,
    *,
    existing_bytes: bytes | None = None,
) -> dict[Path, bytes]:
    """Return ``{state/catalog-bindings.json: bytes}`` for transactional atomic publication."""
    if existing_bytes is not None:
        current = _parse_bindings_document(existing_bytes)
    else:
        current = load_catalog_bindings(csk_home)
    cid = _validate_binding_catalog_id(receipt.catalog_id)
    valid_slot = validate_gateway_slot_name(receipt.slot, code="catalog_binding_invalid")
    normalized = CatalogBindingReceipt(
        catalog_id=cid,
        profile_name=receipt.profile_name,
        slot=valid_slot,
        gateway_id=receipt.gateway_id,
        template_digest=receipt.template_digest,
        bound_at=receipt.bound_at or _utc_now(),
        source_kind=receipt.source_kind,
    )
    current[normalized.key] = normalized
    return {catalog_bindings_path(csk_home): _serialize_bindings_document(current)}


def save_catalog_binding(
    csk_home: Path,
    receipt: CatalogBindingReceipt,
    *,
    lock_held: bool = False,
) -> CatalogBindingReceipt:
    """Atomically persist one consumer-bound receipt in ``state/catalog-bindings.json``."""
    cid = _validate_binding_catalog_id(receipt.catalog_id)
    valid_slot = validate_gateway_slot_name(receipt.slot, code="catalog_binding_invalid")
    normalized = CatalogBindingReceipt(
        catalog_id=cid,
        profile_name=receipt.profile_name,
        slot=valid_slot,
        gateway_id=receipt.gateway_id,
        template_digest=receipt.template_digest,
        bound_at=receipt.bound_at or _utc_now(),
        source_kind=receipt.source_kind,
    )

    def _write() -> None:
        current = load_catalog_bindings(csk_home)
        current[normalized.key] = normalized
        _atomic_write_private_bytes(
            catalog_bindings_path(csk_home),
            _serialize_bindings_document(current),
            mode=0o600,
        )

    if lock_held:
        _write()
    else:
        with ManagerHomeLock(csk_home):
            _write()
    return normalized


def plan_catalog_bindings_removal_for_profile(
    csk_home: Path,
    profile_name: str,
) -> dict[Path, bytes]:
    """Return ``{state/catalog-bindings.json: bytes}`` removing receipts for ``profile_name``."""
    current = load_catalog_bindings(csk_home)
    kept = {k: v for k, v in current.items() if k[1] != profile_name}
    if len(kept) == len(current):
        return {}
    return {catalog_bindings_path(csk_home): _serialize_bindings_document(kept)}


def remove_catalog_bindings_for_profile(
    csk_home: Path,
    profile_name: str,
    *,
    lock_held: bool = False,
) -> int:
    """Remove consumer-bound receipts for ``profile_name`` (e.g. on profile removal)."""
    removed = 0

    def _write() -> None:
        nonlocal removed
        current = load_catalog_bindings(csk_home)
        kept = {k: v for k, v in current.items() if k[1] != profile_name}
        removed = len(current) - len(kept)
        if removed:
            _atomic_write_private_bytes(
                catalog_bindings_path(csk_home),
                _serialize_bindings_document(kept),
                mode=0o600,
            )

    if lock_held:
        _write()
    else:
        with ManagerHomeLock(csk_home):
            _write()
    return removed


# ---------------------------------------------------------------------------
# Short-Name <catalog>/<entry> Resolver (Offline, Read-Only)
# ---------------------------------------------------------------------------

def parse_catalog_ref(raw: Any) -> CatalogRef | None:
    """Parse ``<catalog>/<entry>`` short-name syntax without clashing with URLs or paths."""
    if not isinstance(raw, str) or not raw or "/" not in raw:
        return None
    if raw.startswith(("/", "./", "../", "~")) or "://" in raw or ":" in raw or "\\" in raw:
        return None
    if any(ch.isspace() for ch in raw) or _has_control_or_newline(raw):
        return None
    parts = raw.split("/")
    if len(parts) != 2:
        return None
    cat_name, entry_name = parts
    if not identifiers.is_valid_identifier(cat_name) or not identifiers.is_valid_identifier(entry_name):
        return None
    if cat_name.lower() in _RESERVED_CATALOG_NAMES:
        return None
    return CatalogRef(catalog=cat_name, entry=entry_name)


def looks_like_catalog_ref(raw: Any, cfg: config.GlobalConfig | None = None) -> bool:
    """Return True if ``raw`` should be resolved as a ``<catalog>/<entry>`` short name."""
    parsed = parse_catalog_ref(raw)
    if parsed is None:
        return False
    if cfg is not None and parsed.catalog in cfg.catalogs:
        return True
    # Avoid shadowing an actual relative directory on disk unless the catalog is registered.
    try:
        if os.path.lexists(raw):
            return False
    except OSError:
        pass
    return True


def resolve_catalog_entry(
    cfg: config.GlobalConfig,
    csk_home: Path,
    ref: str,
    *,
    kind: CatalogEntryKind | None = None,
) -> ResolvedCatalogEntry:
    """Resolve ``<catalog>/<entry>`` strictly offline from local catalog snapshots."""
    parsed = parse_catalog_ref(ref)
    if parsed is None:
        raise CatalogError("catalog_entry_unknown", f"invalid catalog reference {ref!r}; expected <catalog>/<entry>")
    records = load_catalog_records(cfg)
    record = records.get(parsed.catalog)
    if record is None:
        raise CatalogError("catalog_unknown", f"unknown catalog {parsed.catalog!r}")
    manifest = load_catalog_manifest(csk_home, parsed.catalog, posture=cfg.security_posture)
    tree_dir = catalog_tree_dir(csk_home, parsed.catalog)
    tree_root = tree_dir if tree_dir.is_dir() and not tree_dir.is_symlink() else None

    sections: list[tuple[CatalogEntryKind, Mapping[str, Any]]] = [
        ("profile", manifest.profiles),
        ("overlay", manifest.overlays),
        ("skill", manifest.skills),
        ("gateway", manifest.gateway_templates),
        ("model", manifest.models),
    ]
    if kind is not None:
        for sec_kind, mapping in sections:
            if sec_kind == kind:
                item = mapping.get(parsed.entry)
                if item is None:
                    raise CatalogError(
                        "catalog_entry_unknown",
                        f"catalog {parsed.catalog!r} has no {kind} entry {parsed.entry!r}",
                    )
                return ResolvedCatalogEntry(
                    kind=sec_kind,
                    catalog=parsed.catalog,
                    name=parsed.entry,
                    entry=item,
                    record=record,
                    manifest=manifest,
                    catalog_tree_root=tree_root,
                )
        raise CatalogError("catalog_entry_unknown", f"unsupported catalog entry kind {kind!r}")

    matches: list[ResolvedCatalogEntry] = []
    for sec_kind, mapping in sections:
        item = mapping.get(parsed.entry)
        if item is not None:
            matches.append(
                ResolvedCatalogEntry(
                    kind=sec_kind,
                    catalog=parsed.catalog,
                    name=parsed.entry,
                    entry=item,
                    record=record,
                    manifest=manifest,
                    catalog_tree_root=tree_root,
                )
            )
    if not matches:
        raise CatalogError(
            "catalog_entry_unknown",
            f"catalog {parsed.catalog!r} has no entry {parsed.entry!r}",
        )
    if len(matches) > 1:
        kinds_str = ", ".join(m.kind for m in matches)
        raise CatalogError(
            "catalog_entry_ambiguous",
            f"catalog entry {parsed.canonical!r} matches multiple kinds ({kinds_str})",
        )
    return matches[0]


# ---------------------------------------------------------------------------
# Live-System-First 5-Step gateway_slot Resolution
# ---------------------------------------------------------------------------

def reverify_gateway_template_under_lock(
    csk_home: Path,
    catalog_id: str,
    template_name: str,
    expected_digest: str,
    *,
    posture: str = "permissive",
    allowed_origins: Collection[str] | None = None,
) -> CatalogGatewayTemplate:
    """Re-read ``catalog.json`` bytes under lock and verify template digest matches exactly."""
    norm_expected = normalize_gateway_digest(expected_digest)
    manifest = load_catalog_manifest(csk_home, catalog_id, posture=posture)
    raw_tpl = manifest.gateway_templates.get(template_name)
    if raw_tpl is None:
        raise CatalogError(
            "gateway_template_drift",
            f"template {catalog_id}/{template_name} disappeared before commit",
        )
    # Re-validate under active posture & origin ceiling.
    rechecked = validate_gateway_template(
        template_name,
        raw_tpl.raw_canonical,
        catalog_name=catalog_id,
        posture=posture,
        allowed_origins=allowed_origins,
    )
    if not hmac.compare_digest(rechecked.digest, norm_expected):
        raise CatalogError(
            "gateway_template_drift",
            f"template {catalog_id}/{template_name} changed on disk before commit "
            f"(expected {norm_expected}, got {rechecked.digest})",
        )
    return rechecked


def _choose_admitted_gateway_id(
    slot: str,
    catalog_id: str,
    profiles: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str],
) -> str:
    if slot not in profiles and slot not in aliases:
        return slot
    prefixed = f"{catalog_id}-{slot}"
    if (
        identifiers.is_valid_identifier(prefixed)
        and prefixed not in profiles
        and prefixed not in aliases
    ):
        return prefixed
    raise CatalogError(
        "gateway_config_invalid",
        f"cannot admit gateway template for slot {slot!r}: local gateway name {slot!r} is already in use; "
        f"use --bind-gateway {slot}=<existing-gateway>",
    )


def _prompt_operator_confirmation(
    diff_text: str,
    prompt_text: str,
    *,
    non_interactive: bool,
    prompt_fn: Callable[[str], str] | None,
    out_stream: Any,
    digest: str,
    target_label: str,
) -> None:
    stream = sys.stderr if out_stream is None else out_stream
    if prompt_fn is None and (non_interactive or is_non_interactive(require_stderr_tty=True)):
        raise CatalogError(
            "gateway_consent_required",
            f"non_interactive_required: admitting/syncing {target_label} ({digest}) requires "
            f"an interactive terminal or --confirm-gateway-digest {digest}",
        )
    if non_interactive and prompt_fn is None:
        raise CatalogError(
            "gateway_consent_required",
            f"non_interactive_required: admitting/syncing {target_label} ({digest}) requires "
            f"--confirm-gateway-digest {digest}",
        )
    print(diff_text, file=stream)
    asker = input if prompt_fn is None else prompt_fn
    try:
        answer = asker(prompt_text)
    except EOFError as exc:
        raise CatalogError("gateway_consent_declined", "operator declined gateway confirmation (EOF)") from exc
    if not isinstance(answer, str) or answer.strip().lower() not in {"y", "yes"}:
        raise CatalogError("gateway_consent_declined", "operator declined gateway confirmation")


def _commit_config_and_binding_under_lock(
    cfg_path: Path,
    csk_home: Path,
    user_doc: Mapping[str, Any] | None,
    receipt: CatalogBindingReceipt,
    *,
    lock: ManagerHomeLock | None,
) -> None:
    """Commit updated ``config.json`` (optional) and ``state/catalog-bindings.json`` cleanly under lock."""
    bindings_changes = plan_catalog_binding_write(csk_home, receipt)
    if user_doc is not None and os.name == "posix" and lock is not None and cfg_path.parent == csk_home:
        _ensure_private_dir(csk_home, create=True, strict_0700=False)
        _ensure_private_dir(catalog_bindings_path(csk_home).parent, create=True, strict_0700=True)
        from .agent_env import publish_activation

        cfg_bytes = (json.dumps(dict(user_doc), indent=2, sort_keys=True) + "\n").encode("utf-8")
        changes: dict[Path, Any] = {cfg_path: cfg_bytes, **bindings_changes}
        publish_activation(csk_home, [], lock, changes)
        return
    if user_doc is not None:
        config._write_json_atomic(cfg_path, dict(user_doc))
    save_catalog_binding(csk_home, receipt, lock_held=True)


def _commit_binding_receipt_under_lock(
    cfg_path: Path,
    csk_home: Path,
    receipt: CatalogBindingReceipt,
    *,
    valid_slot: str,
    expected_gw_id: str,
    require_alias_match: bool = False,
    expected_digest: str | None = None,
    bind_profile_gateway: str | None = None,
    lock_held: bool = False,
) -> GatewayProfile:
    """Reload live System Policy & config under ``ManagerHomeLock``, re-verify, and persist binding."""

    def _do_commit(lock: ManagerHomeLock | None) -> GatewayProfile:
        _check_config_path_safe(cfg_path)
        live_sys_net, live_sys_locks, _ = _read_live_system_policy()
        live_cfg = config.load_config(cfg_path, quiet=True)
        if _is_route_locked_direct(live_cfg, live_sys_net, live_sys_locks):
            raise CatalogError(
                "policy_widening_forbidden",
                "network.route became system-locked to 'direct' before binding commit",
            )
        live_locked, _ = _system_locked_gateway_info(live_cfg, live_sys_net, live_sys_locks)
        if live_locked is not None:
            raise CatalogError(
                "policy_widening_forbidden",
                f"gateway policy became system-locked ({live_locked.id!r}) before binding commit",
            )
        live_allowed = _effective_allowed_gateway_origins(live_cfg, live_sys_net)
        try:
            live_profiles, live_aliases = load_gateways_from_config(live_cfg)
        except GatewayConfigError as exc:
            raise CatalogError(exc.code, exc.detail or str(exc)) from exc
        if require_alias_match and live_aliases.get(valid_slot) != expected_gw_id:
            raise CatalogError(
                "gateway_template_drift",
                f"operator alias for slot {valid_slot!r} changed before commit",
            )
        live_gw = live_profiles.get(expected_gw_id)
        if live_gw is None:
            raise CatalogError(
                "gateway_unknown",
                f"gateway {expected_gw_id!r} disappeared before binding commit",
            )
        _assert_profile_origins_allowed(live_gw, live_allowed, context=f"gateway.{live_gw.id}")
        if expected_digest is not None:
            norm_exp = normalize_gateway_digest(expected_digest)
            live_canon_digest = compute_gateway_template_digest(gateway_profile_to_template_canonical(live_gw))
            live_alias_digest = live_gw.template_digest or live_canon_digest
            if not (
                hmac.compare_digest(norm_exp, live_alias_digest)
                or hmac.compare_digest(norm_exp, live_canon_digest)
            ):
                raise CatalogError(
                    "gateway_template_drift",
                    f"aliased gateway {live_gw.id!r} changed before commit "
                    f"(expected {norm_exp}, got {live_alias_digest})",
                )

        user_doc: dict[str, Any] | None = None
        if bind_profile_gateway is not None:
            user_doc = _read_user_config_raw(cfg_path)
            net = dict(user_doc.get("network") or {}) if isinstance(user_doc.get("network"), dict) else {}
            gw_bindings = (
                dict(net.get("gateway_bindings") or {})
                if isinstance(net.get("gateway_bindings"), dict)
                else {}
            )
            gw_bindings[bind_profile_gateway] = live_gw.id
            net["gateway_bindings"] = gw_bindings
            user_doc["network"] = net
            user_doc["schema_version"] = max(int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION)
            config.parse_config(user_doc, cfg_path)
            config.validate_effective_config(user_doc, cfg_path, quiet=True)

        _commit_config_and_binding_under_lock(cfg_path, csk_home, user_doc, receipt, lock=lock)
        return live_gw

    if lock_held:
        return _do_commit(None)
    with ManagerHomeLock(csk_home) as held_lock:
        return _do_commit(held_lock)


def _commit_admitted_gateway_and_receipt(
    cfg_path: Path,
    csk_home: Path,
    cfg: config.GlobalConfig,
    admit_gw_id: str,
    admit_payload: Mapping[str, Any],
    receipt: CatalogBindingReceipt,
    *,
    catalog_id: str,
    template_name: str,
    expected_digest: str,
    reverify_on_disk: bool,
    bind_profile_gateway: str | None = None,
    lock_held: bool = False,
) -> GatewayProfile:
    def _do_commit(lock: ManagerHomeLock | None) -> GatewayProfile:
        _check_config_path_safe(cfg_path)
        live_sys_net, live_sys_locks, _ = _read_live_system_policy()
        live_cfg = config.load_config(cfg_path, quiet=True)
        if _is_route_locked_direct(live_cfg, live_sys_net, live_sys_locks):
            raise CatalogError(
                "policy_widening_forbidden",
                "network.route became system-locked to 'direct' before template commit",
            )
        live_locked, _ = _system_locked_gateway_info(live_cfg, live_sys_net, live_sys_locks)
        if live_locked is not None:
            raise CatalogError(
                "policy_widening_forbidden",
                f"gateway policy became system-locked ({live_locked.id!r}) before template commit",
            )
        live_allowed = _effective_allowed_gateway_origins(live_cfg, live_sys_net)
        live_records = load_catalog_records(live_cfg)

        final_payload = dict(admit_payload)
        if reverify_on_disk or catalog_id in live_records:
            rechecked = reverify_gateway_template_under_lock(
                csk_home,
                catalog_id,
                template_name,
                expected_digest,
                posture=live_cfg.security_posture,
                allowed_origins=live_allowed,
            )
            final_payload = rechecked.to_admitted_gateway_dict(admit_gw_id)
        else:
            parsed_check = parse_gateway_profile(admit_gw_id, final_payload, posture=live_cfg.security_posture)
            _assert_profile_origins_allowed(parsed_check, live_allowed, context=f"gateway.{admit_gw_id}")

        user_doc = _read_user_config_raw(cfg_path)
        net = dict(user_doc.get("network") or {}) if isinstance(user_doc.get("network"), dict) else {}
        user_gws = dict(net.get("gateways") or {}) if isinstance(net.get("gateways"), dict) else {}
        user_aliases = (
            dict(net.get("gateway_aliases") or {}) if isinstance(net.get("gateway_aliases"), dict) else {}
        )
        sys_gws = live_sys_net.get("gateways")
        sys_gws_dict = dict(sys_gws) if isinstance(sys_gws, Mapping) else {}
        if admit_gw_id in sys_gws_dict:
            raise CatalogError(
                "policy_widening_forbidden",
                f"gateway {admit_gw_id!r} is defined by system policy and cannot be overwritten",
            )
        user_gws[admit_gw_id] = final_payload
        merged_gws = {**user_gws, **sys_gws_dict}
        validate_gateway_layer(merged_gws, user_aliases, posture=live_cfg.security_posture)

        net["gateways"] = user_gws
        if bind_profile_gateway is not None:
            gw_bindings = (
                dict(net.get("gateway_bindings") or {})
                if isinstance(net.get("gateway_bindings"), dict)
                else {}
            )
            gw_bindings[bind_profile_gateway] = admit_gw_id
            net["gateway_bindings"] = gw_bindings
        user_doc["network"] = net
        user_doc["schema_version"] = max(int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION)
        config.parse_config(user_doc, cfg_path)
        config.validate_effective_config(user_doc, cfg_path, quiet=True)
        _commit_config_and_binding_under_lock(cfg_path, csk_home, user_doc, receipt, lock=lock)
        return parse_gateway_profile(admit_gw_id, final_payload, posture=live_cfg.security_posture)

    if lock_held:
        return _do_commit(None)
    with ManagerHomeLock(csk_home) as held_lock:
        return _do_commit(held_lock)


def resolve_gateway_slot(
    cfg: config.GlobalConfig,
    csk_home: Path,
    *,
    catalog_id: str,
    profile_name: str,
    slot: str,
    gateway_mode: str = "required",
    template: CatalogGatewayTemplate | None = None,
    bind_gateways: Mapping[str, str] | None = None,
    confirm_gateway_digest: str | None = None,
    non_interactive: bool = False,
    dry_run: bool = False,
    commit: bool = True,
    bind_profile_config: bool = False,
    prompt_fn: Callable[[str], str] | None = None,
    out_stream: Any = None,
    lock_held: bool = False,
) -> GatewaySlotResolution:
    """Resolve a profile's ``gateway_slot`` using strict live-system-first 5-step DI.

    Resolution order (fail-closed):
      1. Live System Policy lock (``system-locked``) & ``allowed_gateway_origins[]``
         ceiling checked FIRST — incompatible system-locked gateway refuses
         ``gateway_slot_incompatible`` EVEN OVER an existing older consumer receipt.
      2. Existing consumer-bound receipt ``(catalog_id, profile_name, slot) -> gateway_id``
         (still honored if ``allow_gateway_templates`` is later disabled on an unlocked
         machine, provided the gateway exists and passes live origin ceiling).
      3. Operator ``--bind-gateway <slot>=<local_gw>`` or unique operator local alias
         (``csk gateway alias``), persisted atomically as a consumer receipt.
      4. Digest-bound template admission (ONLY if unlocked, ``allow_gateway_templates``
         is enabled, and origins allowed): shows full effective diff, requires TTY
         confirmation or ``--confirm-gateway-digest``, re-verifies template bytes/digest
         under ``ManagerHomeLock``, and commits gateway + consumer receipt atomically.
      5. Unresolved required slot -> fail closed ``gateway_slot_unbound``.
    """
    valid_slot = validate_gateway_slot_name(slot, code="gateway_slot_incompatible")
    if gateway_mode not in {"required", "optional"}:
        raise CatalogError("catalog_manifest_invalid", f"invalid gateway_mode {gateway_mode!r}")
    norm_catalog_id = _validate_binding_catalog_id(catalog_id)

    sys_net, sys_locks, _ = _read_live_system_policy()
    allowed_origins = _effective_allowed_gateway_origins(cfg, sys_net)
    locked_gw, sys_locked_aliases = _system_locked_gateway_info(cfg, sys_net, sys_locks)

    # ------------------------------------------------------------------
    # Step 1: Live System Policy lock & allowed_gateway_origins[] FIRST
    # ------------------------------------------------------------------
    if _is_route_locked_direct(cfg, sys_net, sys_locks):
        if bind_gateways and valid_slot in bind_gateways:
            req_bind = bind_gateways[valid_slot]
            raise CatalogError(
                "policy_widening_forbidden",
                f"--bind-gateway {valid_slot}={req_bind} violates system-locked network.route='direct'",
            )
        existing_old = get_catalog_binding(csk_home, norm_catalog_id, profile_name, valid_slot)
        if gateway_mode == "required" or existing_old is not None:
            raise CatalogError(
                "gateway_slot_incompatible",
                f"system-locked network.route='direct' is incompatible with gateway slot {valid_slot!r}",
            )
        return GatewaySlotResolution(
            slot=valid_slot,
            gateway_mode=gateway_mode,
            bound=False,
            gateway_id=None,
            gateway=None,
            source_kind="unbound_optional",
        )

    if locked_gw is not None:
        if bind_gateways and valid_slot in bind_gateways:
            req_bind = bind_gateways[valid_slot]
            if req_bind != locked_gw.id and req_bind not in sys_locked_aliases:
                raise CatalogError(
                    "policy_widening_forbidden",
                    f"--bind-gateway {valid_slot}={req_bind} violates system-locked gateway {locked_gw.id!r}",
                )

        compatible = locked_gw.id == valid_slot or valid_slot in sys_locked_aliases
        if not compatible:
            existing_old = get_catalog_binding(csk_home, norm_catalog_id, profile_name, valid_slot)
            if gateway_mode == "required" or existing_old is not None:
                raise CatalogError(
                    "gateway_slot_incompatible",
                    f"system-locked gateway {locked_gw.id!r} is incompatible with slot {valid_slot!r}",
                )
            return GatewaySlotResolution(
                slot=valid_slot,
                gateway_mode=gateway_mode,
                bound=False,
                gateway_id=None,
                gateway=None,
                source_kind="unbound_optional",
            )
        _assert_profile_origins_allowed(locked_gw, allowed_origins, context=f"gateway.{locked_gw.id}")
        return GatewaySlotResolution(
            slot=valid_slot,
            gateway_mode=gateway_mode,
            bound=True,
            gateway_id=locked_gw.id,
            gateway=locked_gw,
            source_kind="system_locked",
            template_ref=locked_gw.template_ref,
            template_digest=locked_gw.template_digest,
        )

    try:
        profiles, aliases = load_gateways_from_config(cfg)
    except GatewayConfigError as exc:
        raise CatalogError(exc.code, exc.detail or str(exc)) from exc

    # ------------------------------------------------------------------
    # Step 2: Existing consumer-bound receipt (unless explicit --bind-gateway overrides)
    # ------------------------------------------------------------------
    explicit_bind = bind_gateways.get(valid_slot) if bind_gateways else None
    if explicit_bind is None:
        existing_receipt = get_catalog_binding(csk_home, norm_catalog_id, profile_name, valid_slot)
        if existing_receipt is not None and existing_receipt.gateway_id in profiles:
            bound_gw = profiles[existing_receipt.gateway_id]
            _assert_profile_origins_allowed(bound_gw, allowed_origins, context=f"gateway.{bound_gw.id}")
            return GatewaySlotResolution(
                slot=valid_slot,
                gateway_mode=gateway_mode,
                bound=True,
                gateway_id=bound_gw.id,
                gateway=bound_gw,
                source_kind="receipt",
                template_ref=bound_gw.template_ref,
                template_digest=existing_receipt.template_digest or bound_gw.template_digest,
                receipt=existing_receipt,
            )

    # ------------------------------------------------------------------
    # Step 3: Operator --bind-gateway <slot>=<local_gw> OR unique local alias
    # ------------------------------------------------------------------
    if explicit_bind is not None:
        try:
            target_gw = resolve_gateway_reference(explicit_bind, profiles, aliases)
        except GatewayConfigError as exc:
            raise CatalogError(exc.code, exc.detail or str(exc)) from exc
        _assert_profile_origins_allowed(target_gw, allowed_origins, context=f"gateway.{target_gw.id}")
        receipt = CatalogBindingReceipt(
            catalog_id=norm_catalog_id,
            profile_name=profile_name,
            slot=valid_slot,
            gateway_id=target_gw.id,
            template_digest=target_gw.template_digest,
            bound_at=_utc_now(),
            source_kind="operator_bind",
        )
        if commit and not dry_run:
            target_gw = _commit_binding_receipt_under_lock(
                cfg.path,
                csk_home,
                receipt,
                valid_slot=valid_slot,
                expected_gw_id=target_gw.id,
                require_alias_match=False,
                expected_digest=None,
                bind_profile_gateway=profile_name if bind_profile_config else None,
                lock_held=lock_held,
            )
        return GatewaySlotResolution(
            slot=valid_slot,
            gateway_mode=gateway_mode,
            bound=True,
            gateway_id=target_gw.id,
            gateway=target_gw,
            source_kind="operator_bind",
            template_ref=target_gw.template_ref,
            template_digest=target_gw.template_digest,
            receipt=receipt,
        )

    # Unique operator local alias (`csk gateway alias <slot> <local_gw>` or GatewayProfile.aliases).
    # NOTE: Never auto-bind bare gateway_id == slot here, so consumer-bound isolation holds!
    alias_target_id = aliases.get(valid_slot)
    if alias_target_id is not None and alias_target_id in profiles:
        target_gw = profiles[alias_target_id]
        _assert_profile_origins_allowed(target_gw, allowed_origins, context=f"gateway.{target_gw.id}")
        canonical_gw_digest = compute_gateway_template_digest(gateway_profile_to_template_canonical(target_gw))
        alias_digest = target_gw.template_digest or canonical_gw_digest
        alias_lines = [
            f"Operator alias binding for profile {terminal_text(profile_name)}:",
            f"  slot:    {terminal_text(valid_slot)}",
            f"  gateway: {terminal_text(target_gw.id)}",
            f"  origin:  {terminal_text(target_gw.origin)}",
        ]
        if target_gw.connect_broker_origin is not None:
            alias_lines.append(f"  broker:  {terminal_text(target_gw.connect_broker_origin)}")
        alias_lines.append(f"  digest:  {alias_digest}")
        alias_diff = "\n".join(alias_lines)

        receipt = CatalogBindingReceipt(
            catalog_id=norm_catalog_id,
            profile_name=profile_name,
            slot=valid_slot,
            gateway_id=target_gw.id,
            template_digest=target_gw.template_digest,
            bound_at=_utc_now(),
            source_kind="operator_alias",
        )
        if dry_run:
            return GatewaySlotResolution(
                slot=valid_slot,
                gateway_mode=gateway_mode,
                bound=False,
                gateway_id=target_gw.id,
                gateway=target_gw,
                source_kind="operator_alias",
                template_ref=target_gw.template_ref,
                template_digest=alias_digest,
                diff_text=alias_diff,
                receipt=receipt,
            )

        if confirm_gateway_digest is not None:
            norm_confirm = normalize_gateway_digest(confirm_gateway_digest)
            if not (
                hmac.compare_digest(norm_confirm, alias_digest)
                or hmac.compare_digest(norm_confirm, canonical_gw_digest)
            ):
                raise CatalogError(
                    "gateway_template_drift",
                    f"aliased gateway digest mismatch for {valid_slot}->{target_gw.id}: "
                    f"expected {norm_confirm}, computed {alias_digest}",
                )
        else:
            _prompt_operator_confirmation(
                alias_diff,
                f"Bind profile {terminal_text(profile_name)} slot {terminal_text(valid_slot)} "
                f"to aliased gateway {terminal_text(target_gw.id)} ({terminal_text(target_gw.origin)})? [y/N]: ",
                non_interactive=non_interactive,
                prompt_fn=prompt_fn,
                out_stream=out_stream,
                digest=alias_digest,
                target_label=f"aliased gateway {target_gw.id} for slot {valid_slot}",
            )

        if commit:
            target_gw = _commit_binding_receipt_under_lock(
                cfg.path,
                csk_home,
                receipt,
                valid_slot=valid_slot,
                expected_gw_id=target_gw.id,
                require_alias_match=True,
                expected_digest=alias_digest,
                bind_profile_gateway=profile_name if bind_profile_config else None,
                lock_held=lock_held,
            )
        return GatewaySlotResolution(
            slot=valid_slot,
            gateway_mode=gateway_mode,
            bound=True,
            gateway_id=target_gw.id,
            gateway=target_gw,
            source_kind="operator_alias",
            template_ref=target_gw.template_ref,
            template_digest=alias_digest,
            diff_text=alias_diff,
            receipt=receipt,
        )

    # ------------------------------------------------------------------
    # Step 4: Digest-bound template admission (ONLY if unlocked & allowed)
    # ------------------------------------------------------------------
    records = load_catalog_records(cfg)
    cat_record = records.get(norm_catalog_id)
    templates_allowed = effective_allow_gateway_templates(
        cfg,
        cat_record,
        sys_net=sys_net,
        sys_locks=sys_locks,
    )

    if template is not None and templates_allowed:
        validated_tpl = validate_gateway_template(
            template.name,
            template.raw_canonical,
            catalog_name=template.catalog or norm_catalog_id,
            posture=cfg.security_posture,
            allowed_origins=allowed_origins,
        )
        admit_gw_id = _choose_admitted_gateway_id(valid_slot, norm_catalog_id, profiles, aliases)
        diff_text, _ = render_gateway_template_diff(
            None,
            validated_tpl.raw_canonical,
            gateway_id=admit_gw_id,
            template_ref=validated_tpl.template_ref,
            new_digest=validated_tpl.digest,
            slot_changed=False,
        )
        admit_payload = validated_tpl.to_admitted_gateway_dict(admit_gw_id)
        receipt = CatalogBindingReceipt(
            catalog_id=norm_catalog_id,
            profile_name=profile_name,
            slot=valid_slot,
            gateway_id=admit_gw_id,
            template_digest=validated_tpl.digest,
            bound_at=_utc_now(),
            source_kind="catalog_template",
        )

        if dry_run:
            return GatewaySlotResolution(
                slot=valid_slot,
                gateway_mode=gateway_mode,
                bound=False,
                gateway_id=admit_gw_id,
                gateway=validated_tpl.profile,
                source_kind="catalog_template",
                template_ref=validated_tpl.template_ref,
                template_digest=validated_tpl.digest,
                template_admitted=False,
                diff_text=diff_text,
                receipt=receipt,
                admitted_gateway_payload=admit_payload,
                pending_template=validated_tpl,
            )

        if confirm_gateway_digest is not None:
            norm_confirm = normalize_gateway_digest(confirm_gateway_digest)
            if not hmac.compare_digest(norm_confirm, validated_tpl.digest):
                raise CatalogError(
                    "gateway_template_drift",
                    f"gateway template digest mismatch for {validated_tpl.template_ref}: "
                    f"expected {norm_confirm}, computed {validated_tpl.digest}",
                )
        else:
            _prompt_operator_confirmation(
                diff_text,
                f"Admit gateway {terminal_text(admit_gw_id)} from {terminal_text(validated_tpl.template_ref)} "
                f"({validated_tpl.digest})? [y/N]: ",
                non_interactive=non_interactive,
                prompt_fn=prompt_fn,
                out_stream=out_stream,
                digest=validated_tpl.digest,
                target_label=f"gateway template {validated_tpl.template_ref}",
            )

        reverify_on_disk = norm_catalog_id in records
        admitted_profile = parse_gateway_profile(admit_gw_id, admit_payload, posture=cfg.security_posture)
        if commit:
            admitted_profile = _commit_admitted_gateway_and_receipt(
                cfg.path,
                csk_home,
                cfg,
                admit_gw_id,
                admit_payload,
                receipt,
                catalog_id=norm_catalog_id,
                template_name=validated_tpl.name,
                expected_digest=validated_tpl.digest,
                reverify_on_disk=reverify_on_disk,
                bind_profile_gateway=profile_name if bind_profile_config else None,
                lock_held=lock_held,
            )

        return GatewaySlotResolution(
            slot=valid_slot,
            gateway_mode=gateway_mode,
            bound=True,
            gateway_id=admit_gw_id,
            gateway=admitted_profile,
            source_kind="catalog_template",
            template_ref=validated_tpl.template_ref,
            template_digest=validated_tpl.digest,
            template_admitted=commit,
            diff_text=diff_text,
            receipt=receipt,
            admitted_gateway_payload=admit_payload,
            pending_template=validated_tpl,
        )

    # ------------------------------------------------------------------
    # Step 5: Unresolved slot -> fail closed if required
    # ------------------------------------------------------------------
    if gateway_mode == "required":
        if template is not None and not templates_allowed:
            raise CatalogError(
                "gateway_slot_unbound",
                f"required gateway slot {valid_slot!r} is unbound (gateway template admission is disabled; "
                f"pass --bind-gateway {valid_slot}=<gateway> or configure 'csk gateway alias {valid_slot} <gateway>')",
            )
        raise CatalogError(
            "gateway_slot_unbound",
            f"required gateway slot {valid_slot!r} is unbound; "
            f"pass --bind-gateway {valid_slot}=<gateway> or configure 'csk gateway alias {valid_slot} <gateway>'",
        )
    return GatewaySlotResolution(
        slot=valid_slot,
        gateway_mode="optional",
        bound=False,
        gateway_id=None,
        gateway=None,
        source_kind="unbound_optional",
    )


# ---------------------------------------------------------------------------
# Non-Mutating Drift Detection & Gateway Sync
# ---------------------------------------------------------------------------

def detect_gateway_drift(
    cfg: config.GlobalConfig,
    csk_home: Path,
    gateway_id: str,
    *,
    sys_net: Mapping[str, Any] | None = None,
    sys_locks: Collection[str] | None = None,
) -> GatewayDriftReport | None:
    """Compare an admitted gateway against its source catalog template strictly offline."""
    profiles, aliases = load_gateways_from_config(cfg)
    prof = resolve_gateway_reference(gateway_id, profiles, aliases)
    if not prof.template_ref:
        return None
    parsed_ref = parse_catalog_ref(prof.template_ref)
    if parsed_ref is None:
        return None

    if sys_net is None or sys_locks is None:
        sys_net, sys_locks, _ = _read_live_system_policy()
    locked = _is_gateway_system_locked(prof.id, cfg, sys_net, sys_locks, profiles, aliases)
    allowed_origins = _effective_allowed_gateway_origins(cfg, sys_net)
    old_canonical = gateway_profile_to_template_canonical(prof)
    admitted_digest = prof.template_digest or compute_gateway_template_digest(old_canonical)

    if parsed_ref.catalog not in cfg.catalogs:
        return GatewayDriftReport(
            gateway_id=prof.id,
            catalog_name=parsed_ref.catalog,
            template_name=parsed_ref.entry,
            template_ref=parsed_ref.canonical,
            admitted_digest=admitted_digest,
            latest_digest=None,
            drifted=False,
            template_missing=False,
            catalog_missing=True,
            slot_changed=False,
            system_locked=locked,
            origin_allowed=True,
            origin_error=None,
            diff_text=f"Gateway {terminal_text(prof.id)}: source catalog {terminal_text(parsed_ref.catalog)} is not registered",
            changed_fields=(),
            old_canonical=old_canonical,
            new_canonical=None,
            latest_template=None,
        )

    try:
        manifest = load_catalog_manifest(csk_home, parsed_ref.catalog, posture=cfg.security_posture)
    except CatalogError as exc:
        return GatewayDriftReport(
            gateway_id=prof.id,
            catalog_name=parsed_ref.catalog,
            template_name=parsed_ref.entry,
            template_ref=parsed_ref.canonical,
            admitted_digest=admitted_digest,
            latest_digest=None,
            drifted=False,
            template_missing=False,
            catalog_missing=True,
            slot_changed=False,
            system_locked=locked,
            origin_allowed=True,
            origin_error=str(exc),
            diff_text=f"Gateway {terminal_text(prof.id)}: source catalog unavailable ({terminal_text(exc)})",
            changed_fields=(),
            old_canonical=old_canonical,
            new_canonical=None,
            latest_template=None,
        )

    latest_tpl = manifest.gateway_templates.get(parsed_ref.entry)
    if latest_tpl is None:
        return GatewayDriftReport(
            gateway_id=prof.id,
            catalog_name=parsed_ref.catalog,
            template_name=parsed_ref.entry,
            template_ref=parsed_ref.canonical,
            admitted_digest=admitted_digest,
            latest_digest=None,
            drifted=True,
            template_missing=True,
            catalog_missing=False,
            slot_changed=False,
            system_locked=locked,
            origin_allowed=True,
            origin_error=None,
            diff_text=(
                f"Gateway {terminal_text(prof.id)}: source template "
                f"{terminal_text(parsed_ref.canonical)} was removed from catalog"
            ),
            changed_fields=("template_removed",),
            old_canonical=old_canonical,
            new_canonical=None,
            latest_template=None,
        )

    origin_allowed, origin_error = _profile_origins_allowed(latest_tpl.profile, allowed_origins)

    merged_candidate = _merge_template_into_existing_gateway(prof, latest_tpl, posture="permissive")
    slot_changed = slot_key_for_gateway(prof) != slot_key_for_gateway(merged_candidate)
    drifted = (admitted_digest != latest_tpl.digest) or (old_canonical != latest_tpl.raw_canonical)
    diff_text, changed_fields = render_gateway_template_diff(
        old_canonical,
        latest_tpl.raw_canonical,
        gateway_id=prof.id,
        template_ref=parsed_ref.canonical,
        old_digest=admitted_digest,
        new_digest=latest_tpl.digest,
        slot_changed=slot_changed,
    )
    return GatewayDriftReport(
        gateway_id=prof.id,
        catalog_name=parsed_ref.catalog,
        template_name=parsed_ref.entry,
        template_ref=parsed_ref.canonical,
        admitted_digest=admitted_digest,
        latest_digest=latest_tpl.digest,
        drifted=drifted,
        template_missing=False,
        catalog_missing=False,
        slot_changed=slot_changed,
        system_locked=locked,
        origin_allowed=origin_allowed,
        origin_error=origin_error,
        diff_text=diff_text,
        changed_fields=changed_fields,
        old_canonical=old_canonical,
        new_canonical=latest_tpl.raw_canonical,
        latest_template=latest_tpl,
    )


def detect_all_gateway_drifts(
    cfg: config.GlobalConfig,
    csk_home: Path,
    *,
    catalog_filter: str | None = None,
) -> list[GatewayDriftReport]:
    """Inspect all configured gateways offline for catalog template drift."""
    sys_net, sys_locks, _ = _read_live_system_policy()
    try:
        profiles, _ = load_gateways_from_config(cfg)
    except GatewayConfigError:
        return []
    reports: list[GatewayDriftReport] = []
    for gw_id in sorted(profiles):
        report = detect_gateway_drift(cfg, csk_home, gw_id, sys_net=sys_net, sys_locks=sys_locks)
        if report is None:
            continue
        if catalog_filter is not None and report.catalog_name != catalog_filter:
            continue
        reports.append(report)
    return reports


def _merge_template_into_existing_gateway(
    existing: GatewayProfile,
    template: CatalogGatewayTemplate,
    *,
    posture: str,
) -> GatewayProfile:
    """Apply ``template`` fields while preserving operator-local CA/proxy/aliases/namespace."""
    merged = template.to_admitted_gateway_dict(existing.id)
    if existing.aliases:
        merged["aliases"] = list(existing.aliases)
    if existing.ca_bundle_path is not None:
        merged["ca_bundle_path"] = existing.ca_bundle_path
    if existing.upstream_proxy is not None:
        merged["upstream_proxy"] = existing.upstream_proxy
    if existing.keychain_namespace is not None:
        merged["keychain_namespace"] = existing.keychain_namespace
    return parse_gateway_profile(existing.id, merged, posture=posture)


def apply_gateway_sync(
    cfg: config.GlobalConfig,
    csk_home: Path,
    gateway_id: str,
    *,
    confirm_gateway_digest: str | None = None,
    dry_run: bool = False,
    non_interactive: bool = False,
    prompt_fn: Callable[[str], str] | None = None,
    out_stream: Any = None,
) -> dict[str, Any]:
    """Synchronize an admitted gateway with its catalog template update.

    Enforces:
    - Refuses ``system-locked`` gateways with ``policy_widening_forbidden``.
    - Enforces live ``network.allowed_gateway_origins[]`` and active posture.
    - Displays full effective diff and requires TTY confirmation or
      ``--confirm-gateway-digest <sha256:...>``.
    - Re-verifies template bytes/digest under ``ManagerHomeLock``.
    - Bumps ``.epoch`` tombstone BEFORE OS Keychain cleanup via ``logout_gateway()``
      whenever gateway identity ``(id, url, broker_url, issuer, client_id)`` changes.
    """
    cfg_path = cfg.path
    _check_config_path_safe(cfg_path)
    sys_net, sys_locks, _ = _read_live_system_policy()
    profiles, aliases = load_gateways_from_config(cfg)
    prof = resolve_gateway_reference(gateway_id, profiles, aliases)

    if _is_gateway_system_locked(prof.id, cfg, sys_net, sys_locks, profiles, aliases):
        raise CatalogError(
            "policy_widening_forbidden",
            f"gateway {prof.id!r} is system-locked and cannot be synced by operator",
        )

    drift = detect_gateway_drift(cfg, csk_home, prof.id, sys_net=sys_net, sys_locks=sys_locks)
    if drift is None:
        cur_digest = compute_gateway_template_digest(gateway_profile_to_template_canonical(prof))
        return {
            "id": prof.id,
            "changed": False,
            "slot_changed": False,
            "dry_run": bool(dry_run),
            "old_digest": cur_digest,
            "new_digest": cur_digest,
            "template_ref": None,
            "changed_fields": [],
            "diff": "",
            "revoked_epoch": None,
        }

    if drift.catalog_missing:
        raise CatalogError("catalog_unknown", f"source catalog {drift.catalog_name!r} is unavailable for gateway {prof.id!r}")
    if drift.template_missing or drift.latest_template is None or drift.latest_digest is None:
        raise CatalogError(
            "catalog_entry_unknown",
            f"source gateway template {drift.template_ref!r} is missing from catalog {drift.catalog_name!r}",
        )

    # Validate under active posture AND live allowed origins BEFORE any prompt or commit.
    allowed_origins = _effective_allowed_gateway_origins(cfg, sys_net)
    validated_tpl = validate_gateway_template(
        drift.template_name,
        drift.latest_template.raw_canonical,
        catalog_name=drift.catalog_name,
        posture=cfg.security_posture,
        allowed_origins=allowed_origins,
    )

    if not drift.drifted:
        return {
            "id": prof.id,
            "changed": False,
            "slot_changed": False,
            "dry_run": bool(dry_run),
            "old_digest": drift.admitted_digest,
            "new_digest": validated_tpl.digest,
            "template_ref": drift.template_ref,
            "changed_fields": [],
            "diff": drift.diff_text,
            "revoked_epoch": None,
        }

    if dry_run:
        return {
            "id": prof.id,
            "changed": True,
            "slot_changed": drift.slot_changed,
            "dry_run": True,
            "old_digest": drift.admitted_digest,
            "new_digest": validated_tpl.digest,
            "template_ref": drift.template_ref,
            "changed_fields": list(drift.changed_fields),
            "diff": drift.diff_text,
            "revoked_epoch": None,
        }

    if confirm_gateway_digest is not None:
        norm_confirm = normalize_gateway_digest(confirm_gateway_digest)
        if not hmac.compare_digest(norm_confirm, validated_tpl.digest):
            raise CatalogError(
                "gateway_template_drift",
                f"gateway sync digest mismatch for {prof.id!r}: expected {norm_confirm}, computed {validated_tpl.digest}",
            )
    else:
        _prompt_operator_confirmation(
            drift.diff_text,
            f"Apply catalog update to gateway {terminal_text(prof.id)} ({validated_tpl.digest})? [y/N]: ",
            non_interactive=non_interactive,
            prompt_fn=prompt_fn,
            out_stream=out_stream,
            digest=validated_tpl.digest,
            target_label=f"gateway {prof.id!r} ({drift.template_ref})",
        )

    revoked_epoch: int | None = None
    with ManagerHomeLock(csk_home):
        _check_config_path_safe(cfg_path)
        live_sys_net, live_sys_locks, _ = _read_live_system_policy()
        live_cfg = config.load_config(cfg_path, quiet=True)
        live_profiles, live_aliases = load_gateways_from_config(live_cfg)
        live_prof = resolve_gateway_reference(prof.id, live_profiles, live_aliases)
        if _is_gateway_system_locked(live_prof.id, live_cfg, live_sys_net, live_sys_locks, live_profiles, live_aliases):
            raise CatalogError(
                "policy_widening_forbidden",
                f"gateway {live_prof.id!r} became system-locked before sync commit",
            )
        live_allowed = _effective_allowed_gateway_origins(live_cfg, live_sys_net)
        rechecked_tpl = reverify_gateway_template_under_lock(
            csk_home,
            drift.catalog_name,
            drift.template_name,
            validated_tpl.digest,
            posture=live_cfg.security_posture,
            allowed_origins=live_allowed,
        )
        updated_prof = _merge_template_into_existing_gateway(
            live_prof, rechecked_tpl, posture=live_cfg.security_posture
        )
        slot_changed = slot_key_for_gateway(live_prof) != slot_key_for_gateway(updated_prof)

        # Pre-validate complete user/effective config BEFORE revoking credentials!
        user_doc = _read_user_config_raw(cfg_path)
        net = dict(user_doc.get("network") or {}) if isinstance(user_doc.get("network"), dict) else {}
        user_gws = dict(net.get("gateways") or {}) if isinstance(net.get("gateways"), dict) else {}
        user_aliases = (
            dict(net.get("gateway_aliases") or {}) if isinstance(net.get("gateway_aliases"), dict) else {}
        )
        user_gws[live_prof.id] = updated_prof.to_dict()
        sys_gws = live_sys_net.get("gateways")
        sys_gws_map = dict(sys_gws) if isinstance(sys_gws, Mapping) else {}
        merged_gws = {**user_gws, **sys_gws_map}
        validate_gateway_layer(
            merged_gws,
            user_aliases,
            posture=live_cfg.security_posture,
            system_gateways=sys_gws_map,
        )
        net["gateways"] = user_gws
        user_doc["network"] = net
        user_doc["schema_version"] = max(int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION)
        config.parse_config(user_doc, cfg_path)
        config.validate_effective_config(user_doc, cfg_path, quiet=True)

        # CRITICAL: Bump .epoch tombstone BEFORE Keychain deletion when identity changed!
        if slot_changed:
            tombstone = logout_gateway(csk_home, live_prof, posture=live_cfg.security_posture)
            revoked_epoch = tombstone.epoch

        config._write_json_atomic(cfg_path, user_doc)

        # Refresh recorded template_digest on consumer receipts pointing to this gateway (never altering slot->gw_id).
        bindings = load_catalog_bindings(csk_home)
        updated_any_binding = False
        for bkey, rec in list(bindings.items()):
            if rec.gateway_id == live_prof.id and rec.template_digest != rechecked_tpl.digest:
                bindings[bkey] = CatalogBindingReceipt(
                    catalog_id=rec.catalog_id,
                    profile_name=rec.profile_name,
                    slot=rec.slot,
                    gateway_id=rec.gateway_id,
                    template_digest=rechecked_tpl.digest,
                    bound_at=rec.bound_at,
                    source_kind=rec.source_kind,
                )
                updated_any_binding = True
        if updated_any_binding:
            _atomic_write_private_bytes(
                catalog_bindings_path(csk_home),
                _serialize_bindings_document(bindings),
                mode=0o600,
            )

    return {
        "id": prof.id,
        "changed": True,
        "slot_changed": slot_changed,
        "dry_run": False,
        "old_digest": drift.admitted_digest,
        "new_digest": validated_tpl.digest,
        "template_ref": drift.template_ref,
        "changed_fields": list(drift.changed_fields),
        "diff": drift.diff_text,
        "revoked_epoch": revoked_epoch,
    }


# ---------------------------------------------------------------------------
# Catalog Lifecycle Operations (add, list, show, update, remove)
# ---------------------------------------------------------------------------

def _extract_catalog_json_bytes(snap: git_admission.Snapshot) -> bytes:
    for item in snap.files:
        if item.path == CATALOG_MANIFEST_FILENAME:
            if len(item.content) > _MAX_CATALOG_JSON_BYTES:
                raise CatalogError("catalog_manifest_invalid", "catalog.json exceeds maximum allowed size")
            return item.content
    raise CatalogError("catalog_manifest_invalid", f"catalog repository is missing root {CATALOG_MANIFEST_FILENAME}")


def add_catalog(
    cfg: config.GlobalConfig,
    csk_home: Path,
    name: str,
    url: str,
    *,
    ref: str | None = None,
    ref_kind: str | None = None,
    no_gateway_templates: bool = False,
) -> tuple[CatalogRecord, CatalogManifest]:
    """Fetch, validate, persist, and register a catalog in ``config.json#catalogs.<name>``."""
    valid_name = _validate_catalog_name(name)
    cfg_path = cfg.path
    _check_config_path_safe(cfg_path)
    _, sys_locks, sys_doc = _read_live_system_policy()
    if "catalogs" in sys_locks:
        raise CatalogError("policy_widening_forbidden", "catalogs are locked by system policy")
    sys_cats = sys_doc.get("catalogs")
    if isinstance(sys_cats, Mapping) and valid_name in sys_cats:
        raise CatalogError("policy_widening_forbidden", f"catalog {valid_name!r} is managed by system policy")

    snap, source_identity, signer, resolved_ref, resolved_ref_kind = fetch_catalog_snapshot(
        cfg, csk_home, url, ref=ref, ref_kind=ref_kind
    )
    raw_bytes = _extract_catalog_json_bytes(snap)
    try:
        raw_doc = protocol_json.loads(raw_bytes)
    except protocol_json.ProtocolJSONError as exc:
        raise CatalogError("catalog_manifest_invalid", f"malformed catalog.json: {exc}") from exc
    manifest = parse_catalog_manifest(raw_doc, catalog_name=valid_name, posture=cfg.security_posture)

    allow_templates = default_allow_gateway_templates(cfg, no_gateway_templates=no_gateway_templates)
    now = _utc_now()
    record = CatalogRecord(
        name=valid_name,
        url=url.strip(),
        allow_gateway_templates=allow_templates,
        ref=ref if ref is not None else resolved_ref,
        ref_kind=ref_kind if ref_kind is not None else resolved_ref_kind,
        commit=snap.commit,
        manifest_digest=manifest.raw_digest,
        source_identity=source_identity,
        signer=signer,
        updated_at=now,
    )
    metadata = {
        "schema_version": CATALOG_METADATA_SCHEMA_VERSION,
        "name": valid_name,
        "url": record.url,
        "ref": record.ref,
        "ref_kind": record.ref_kind,
        "source_identity": source_identity,
        "commit": snap.commit,
        "manifest_digest": manifest.raw_digest,
        "signer": signer,
        "fetched_at": now,
    }

    with ManagerHomeLock(csk_home):
        _check_config_path_safe(cfg_path)
        user_doc = _read_user_config_raw(cfg_path)
        cats = dict(user_doc.get("catalogs") or {}) if isinstance(user_doc.get("catalogs"), dict) else {}
        cats[valid_name] = record.to_config_dict()
        user_doc["catalogs"] = cats
        user_doc["schema_version"] = max(int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION)
        config.parse_config(user_doc, cfg_path)
        config.validate_effective_config(user_doc, cfg_path, quiet=True)
        _persist_catalog_snapshot(csk_home, valid_name, snap, raw_bytes, metadata)
        config._write_json_atomic(cfg_path, user_doc)

    return record, manifest


def update_catalog(
    cfg: config.GlobalConfig,
    csk_home: Path,
    name: str | None = None,
) -> list[CatalogUpdateResult]:
    """Refresh catalog snapshot(s) strictly WITHOUT mutating gateways or consumer bindings."""
    cfg_path = cfg.path
    _check_config_path_safe(cfg_path)
    records = load_catalog_records(cfg)
    if name is not None:
        valid_name = _validate_catalog_name(name, code="catalog_unknown")
        if valid_name not in records:
            raise CatalogError("catalog_unknown", f"unknown catalog {valid_name!r}")
        targets = [records[valid_name]]
    else:
        targets = [records[k] for k in sorted(records)]

    _, sys_locks, sys_doc = _read_live_system_policy()
    raw_sys_cats = sys_doc.get("catalogs")
    sys_cats: Mapping[str, Any] = raw_sys_cats if isinstance(raw_sys_cats, Mapping) else {}
    results: list[CatalogUpdateResult] = []

    for rec in targets:
        snap, source_identity, signer, resolved_ref, resolved_ref_kind = fetch_catalog_snapshot(
            cfg, csk_home, rec.url, ref=rec.ref, ref_kind=rec.ref_kind
        )
        raw_bytes = _extract_catalog_json_bytes(snap)
        try:
            raw_doc = protocol_json.loads(raw_bytes)
        except protocol_json.ProtocolJSONError as exc:
            raise CatalogError("catalog_manifest_invalid", f"malformed catalog.json: {exc}") from exc
        manifest = parse_catalog_manifest(raw_doc, catalog_name=rec.name, posture=cfg.security_posture)

        old_meta = load_catalog_metadata(csk_home, rec.name) or {}
        old_commit = old_meta.get("commit") if isinstance(old_meta.get("commit"), str) else rec.commit
        old_digest = (
            old_meta.get("manifest_digest")
            if isinstance(old_meta.get("manifest_digest"), str)
            else rec.manifest_digest
        )
        now = _utc_now()
        metadata = {
            "schema_version": CATALOG_METADATA_SCHEMA_VERSION,
            "name": rec.name,
            "url": rec.url,
            "ref": rec.ref or resolved_ref,
            "ref_kind": rec.ref_kind or resolved_ref_kind,
            "source_identity": source_identity,
            "commit": snap.commit,
            "manifest_digest": manifest.raw_digest,
            "signer": signer,
            "fetched_at": now,
        }

        with ManagerHomeLock(csk_home):
            _persist_catalog_snapshot(csk_home, rec.name, snap, raw_bytes, metadata)
            # Only refresh catalog index metadata in user config if catalogs are not locked
            # and this catalog is registered in user config. NEVER touch network.gateways
            # or state/catalog-bindings.json!
            if "catalogs" not in sys_locks and rec.name not in sys_cats:
                _check_config_path_safe(cfg_path)
                user_doc = _read_user_config_raw(cfg_path)
                cats = dict(user_doc.get("catalogs") or {}) if isinstance(user_doc.get("catalogs"), dict) else {}
                if rec.name in cats and isinstance(cats[rec.name], dict):
                    updated_cat = dict(cats[rec.name])
                    updated_cat["commit"] = snap.commit
                    updated_cat["manifest_digest"] = manifest.raw_digest
                    updated_cat["updated_at"] = now
                    if signer is not None:
                        updated_cat["signer"] = signer
                    cats[rec.name] = updated_cat
                    user_doc["catalogs"] = cats
                    user_doc["schema_version"] = max(
                        int(user_doc.get("schema_version", 1)), config.LATEST_SCHEMA_VERSION
                    )
                    config.parse_config(user_doc, cfg_path)
                    config.validate_effective_config(user_doc, cfg_path, quiet=True)
                    config._write_json_atomic(cfg_path, user_doc)

        # Reload read-only config and compute gateway drift (non-mutating!).
        refreshed_cfg = config.load_config(cfg_path, quiet=True)
        drifts = tuple(
            d for d in detect_all_gateway_drifts(refreshed_cfg, csk_home, catalog_filter=rec.name) if d.drifted
        )
        changed = (old_commit != snap.commit) or (old_digest != manifest.raw_digest)
        results.append(
            CatalogUpdateResult(
                name=rec.name,
                url=rec.url,
                old_commit=old_commit,
                new_commit=snap.commit,
                old_digest=old_digest,
                new_digest=manifest.raw_digest,
                changed=changed,
                signer=signer,
                drifted_gateways=drifts,
            )
        )
    return results


def remove_catalog(cfg: config.GlobalConfig, csk_home: Path, name: str) -> dict[str, Any]:
    """Remove a user-registered catalog and its cached snapshot (leaves admitted gateways intact)."""
    valid_name = _validate_catalog_name(name, code="catalog_unknown")
    cfg_path = cfg.path
    _check_config_path_safe(cfg_path)
    _, sys_locks, sys_doc = _read_live_system_policy()
    if "catalogs" in sys_locks:
        raise CatalogError("policy_widening_forbidden", "catalogs are locked by system policy")
    raw_sys_cats = sys_doc.get("catalogs")
    sys_cats: Mapping[str, Any] = raw_sys_cats if isinstance(raw_sys_cats, Mapping) else {}
    if valid_name in sys_cats:
        raise CatalogError("policy_widening_forbidden", f"catalog {valid_name!r} is managed by system policy")
    if valid_name not in cfg.catalogs:
        raise CatalogError("catalog_unknown", f"unknown catalog {valid_name!r}")

    with ManagerHomeLock(csk_home):
        _check_config_path_safe(cfg_path)
        user_doc = _read_user_config_raw(cfg_path)
        cats = dict(user_doc.get("catalogs") or {}) if isinstance(user_doc.get("catalogs"), dict) else {}
        if valid_name not in cats:
            raise CatalogError("catalog_unknown", f"unknown catalog {valid_name!r}")
        cats.pop(valid_name, None)
        if cats:
            user_doc["catalogs"] = cats
        else:
            user_doc.pop("catalogs", None)
        config.parse_config(user_doc, cfg_path)
        config.validate_effective_config(user_doc, cfg_path, quiet=True)
        config._write_json_atomic(cfg_path, user_doc)

        cdir = catalog_dir(csk_home, valid_name)
        if os.path.lexists(cdir):
            if cdir.is_symlink():
                cdir.unlink()
            else:
                shutil.rmtree(cdir)

    return {"removed": valid_name}


def list_catalogs_offline(cfg: config.GlobalConfig, csk_home: Path) -> list[dict[str, Any]]:
    """Collect strictly offline, read-only catalog summary rows."""
    records = load_catalog_records(cfg)
    sys_net, sys_locks, _ = _read_live_system_policy()
    drifts = detect_all_gateway_drifts(cfg, csk_home)
    drift_count_by_cat: dict[str, int] = {}
    for d in drifts:
        if d.drifted:
            drift_count_by_cat[d.catalog_name] = drift_count_by_cat.get(d.catalog_name, 0) + 1

    rows: list[dict[str, Any]] = []
    for name, rec in sorted(records.items()):
        meta = load_catalog_metadata(csk_home, name)
        snapshot_present = False
        snapshot_error: str | None = None
        counts = {"profiles": 0, "overlays": 0, "skills": 0, "gateway_templates": 0, "models": 0}
        try:
            manifest = load_catalog_manifest(csk_home, name, posture=cfg.security_posture)
            snapshot_present = True
            counts = {
                "profiles": len(manifest.profiles),
                "overlays": len(manifest.overlays),
                "skills": len(manifest.skills),
                "gateway_templates": len(manifest.gateway_templates),
                "models": len(manifest.models),
            }
        except CatalogError as exc:
            snapshot_error = str(exc)

        rows.append(
            {
                "name": name,
                "url": rec.url,
                "ref": rec.ref,
                "commit": (meta.get("commit") if isinstance(meta, dict) else None) or rec.commit,
                "manifest_digest": (meta.get("manifest_digest") if isinstance(meta, dict) else None)
                or rec.manifest_digest,
                "allow_gateway_templates": effective_allow_gateway_templates(
                    cfg, rec, sys_net=sys_net, sys_locks=sys_locks
                ),
                "configured_allow_gateway_templates": rec.allow_gateway_templates,
                "snapshot_present": snapshot_present,
                "snapshot_error": snapshot_error,
                "counts": counts,
                "drifted_gateways": drift_count_by_cat.get(name, 0),
                "updated_at": (meta.get("fetched_at") if isinstance(meta, dict) else None) or rec.updated_at,
            }
        )
    return rows


def show_catalog_offline(cfg: config.GlobalConfig, csk_home: Path, target: str) -> dict[str, Any]:
    """Inspect one catalog or ``<catalog>/<entry>`` strictly offline and read-only."""
    parsed_ref = parse_catalog_ref(target)
    sys_net, sys_locks, _ = _read_live_system_policy()
    allowed_origins = _effective_allowed_gateway_origins(cfg, sys_net)

    if parsed_ref is not None:
        resolved = resolve_catalog_entry(cfg, csk_home, target)
        entry_payload = resolved.entry.to_dict()
        extra: dict[str, Any] = {}
        if resolved.kind == "gateway" and isinstance(resolved.entry, CatalogGatewayTemplate):
            origin_ok, _ = _profile_origins_allowed(resolved.entry.profile, allowed_origins)
            extra["origin_allowed"] = origin_ok
            extra["allow_gateway_templates"] = effective_allow_gateway_templates(
                cfg, resolved.record, sys_net=sys_net, sys_locks=sys_locks
            )
        return {
            "target_type": "entry",
            "ref": resolved.ref,
            "catalog": resolved.catalog,
            "kind": resolved.kind,
            "name": resolved.name,
            "entry": entry_payload,
            **extra,
        }

    valid_name = _validate_catalog_name(target, code="catalog_unknown")
    records = load_catalog_records(cfg)
    rec = records.get(valid_name)
    if rec is None:
        raise CatalogError("catalog_unknown", f"unknown catalog {valid_name!r}")
    manifest = load_catalog_manifest(csk_home, valid_name, posture=cfg.security_posture)
    meta = load_catalog_metadata(csk_home, valid_name)
    drifts = detect_all_gateway_drifts(cfg, csk_home, catalog_filter=valid_name)
    return {
        "target_type": "catalog",
        "catalog": rec.to_dict(),
        "effective_allow_gateway_templates": effective_allow_gateway_templates(
            cfg, rec, sys_net=sys_net, sys_locks=sys_locks
        ),
        "metadata": meta,
        "manifest": manifest.to_dict(),
        "drifted_gateways": [d.to_dict() for d in drifts if d.drifted],
    }


def collect_catalog_doctor_summary(
    cfg: config.GlobalConfig,
    csk_home: Path,
) -> dict[str, Any]:
    """Strictly offline read-only health/drift summary for ``csk doctor``."""
    rows = list_catalogs_offline(cfg, csk_home)
    drifts = detect_all_gateway_drifts(cfg, csk_home)
    drifted = [d for d in drifts if d.drifted]
    errors: list[str] = []
    warnings: list[str] = []

    for row in rows:
        if not row["snapshot_present"]:
            errors.append(f"{row['name']}: {row['snapshot_error'] or 'snapshot_missing'}")
    for d in drifted:
        if d.template_missing:
            warnings.append(f"{d.gateway_id}: template {d.template_ref} removed from catalog")
        elif not d.origin_allowed:
            warnings.append(f"{d.gateway_id}: template {d.template_ref} drifted to disallowed origin")
        else:
            warnings.append(
                f"{d.gateway_id}: template {d.template_ref} drifted "
                f"({(d.admitted_digest or '')[:19]} -> {(d.latest_digest or '')[:19]}; "
                f"run 'csk gateway sync {d.gateway_id}')"
            )

    if errors:
        status_label = "error"
        detail: str | None = "; ".join(errors)
    elif drifted:
        status_label = "drift"
        detail = "; ".join(warnings)
    else:
        status_label = "ok"
        detail = None

    return {
        "name": "catalogs",
        "status": status_label,
        "count": len(rows),
        "catalogs": rows,
        "drifted_gateways": [d.to_dict() for d in drifted],
        **({"detail": detail} if detail else {}),
    }


# ---------------------------------------------------------------------------
# CLI Registration & Dispatch (`csk catalog add|list|show|update|remove`)
# ---------------------------------------------------------------------------

def register_catalog(subparsers: Any) -> None:
    """Register the cross-platform ``csk catalog`` subcommand group on the root CLI parser."""
    cat = subparsers.add_parser(
        "catalog",
        help="Manage Git-backed skill, profile, gateway template, and model catalogs.",
    )
    ops = cat.add_subparsers(dest="catalog_command", required=True)

    add = ops.add_parser("add", help="Register and fetch a Git catalog repository.")
    add.add_argument("name", help="portable catalog identifier")
    add.add_argument("url", help="catalog Git URL or local Git repository path")
    add.add_argument(
        "--no-gateway-templates",
        action="store_true",
        help="disable admitting gateway templates from this catalog",
    )
    add.add_argument("--ref", default=None, metavar="REF", help="Git branch, tag, or commit revision")
    add.add_argument("--json", action="store_true", help="print machine-readable JSON")

    lst = ops.add_parser("list", help="List registered catalogs (offline, read-only).")
    lst.add_argument("--json", action="store_true", help="print machine-readable JSON")

    show = ops.add_parser("show", help="Show a catalog or <catalog>/<entry> (offline, read-only).")
    show.add_argument("target", help="catalog name or <catalog>/<entry>")
    show.add_argument("--json", action="store_true", help="print machine-readable JSON")

    upd = ops.add_parser("update", help="Refresh catalog indexes without mutating admitted gateways.")
    upd.add_argument("name", nargs="?", default=None, help="catalog name (default: all registered catalogs)")
    upd.add_argument("--json", action="store_true", help="print machine-readable JSON")

    rem = ops.add_parser("remove", help="Unregister a catalog and delete its local snapshot.")
    rem.add_argument("name", help="catalog name")
    rem.add_argument("--json", action="store_true", help="print machine-readable JSON")


def _cmd_catalog_add(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    record, manifest = add_catalog(
        cfg,
        csk_home,
        args.name,
        args.url,
        ref=getattr(args, "ref", None),
        no_gateway_templates=bool(getattr(args, "no_gateway_templates", False)),
    )
    payload = {
        "catalog": record.to_dict(),
        "counts": {
            "profiles": len(manifest.profiles),
            "overlays": len(manifest.overlays),
            "skills": len(manifest.skills),
            "gateway_templates": len(manifest.gateway_templates),
            "models": len(manifest.models),
        },
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        tpl_state = "enabled" if record.allow_gateway_templates else "disabled"
        commit_short = (record.commit or "")[:12]
        print(
            f"Added catalog {terminal_text(record.name)} ({terminal_text(record.url)}) "
            f"at {terminal_text(commit_short)} "
            f"[profiles={len(manifest.profiles)}, overlays={len(manifest.overlays)}, "
            f"skills={len(manifest.skills)}, gateway_templates={len(manifest.gateway_templates)} ({tpl_state}), "
            f"models={len(manifest.models)}]"
        )
    return EXIT_OK


def _cmd_catalog_list(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    rows = list_catalogs_offline(cfg, csk_home)
    if getattr(args, "json", False):
        print(json.dumps({"catalogs": rows}, indent=2, sort_keys=True))
    elif not rows:
        print("No catalogs configured.")
    else:
        for row in rows:
            flags: list[str] = []
            flags.append(
                "gateway-templates=on" if row["allow_gateway_templates"] else "gateway-templates=off"
            )
            if not row["snapshot_present"]:
                flags.append("snapshot-missing")
            if row["drifted_gateways"]:
                flags.append(f"drift={row['drifted_gateways']}")
            commit_short = str(row.get("commit") or "")[:12] or "unfetched"
            print(
                f"{terminal_text(row['name'])}  {terminal_text(row['url'])}  "
                f"{terminal_text(commit_short)}  ({', '.join(flags)})"
            )
    return EXIT_OK


def _cmd_catalog_show(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    payload = show_catalog_offline(cfg, csk_home, args.target)
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif payload["target_type"] == "entry":
        print(f"Entry: {terminal_text(payload['ref'])} ({terminal_text(payload['kind'])})")
        entry = payload["entry"]
        if entry.get("description"):
            print(f"Description: {terminal_text(entry['description'])}")
        if payload["kind"] == "gateway":
            print(f"Origin: {terminal_text(entry.get('origin', ''))}")
            print(f"Digest: {terminal_text(entry.get('digest', ''))}")
            print(f"Origin allowed: {'yes' if payload.get('origin_allowed') else 'no'}")
            print(f"Templates enabled: {'yes' if payload.get('allow_gateway_templates') else 'no'}")
        else:
            if entry.get("git"):
                print(f"Git: {terminal_text(entry['git'])}")
            if entry.get("path"):
                print(f"Path: {terminal_text(entry['path'])}")
            if entry.get("gateway_slot"):
                print(
                    f"Gateway slot: {terminal_text(entry['gateway_slot'])} "
                    f"({terminal_text(entry.get('gateway_mode') or 'required')})"
                )
    else:
        cat = payload["catalog"]
        man = payload["manifest"]
        print(f"Catalog: {terminal_text(cat['name'])}")
        print(f"URL: {terminal_text(cat['url'])}")
        if cat.get("commit"):
            print(f"Commit: {terminal_text(cat['commit'])}")
        print(
            f"Gateway templates: {'enabled' if payload['effective_allow_gateway_templates'] else 'disabled'}"
        )
        print(f"Profiles ({len(man['profiles'])}): {terminal_text(', '.join(sorted(man['profiles'])) or 'none')}")
        print(f"Overlays ({len(man['overlays'])}): {terminal_text(', '.join(sorted(man['overlays'])) or 'none')}")
        print(f"Skills ({len(man['skills'])}): {terminal_text(', '.join(sorted(man['skills'])) or 'none')}")
        tpl_names = [
            f"{k} ({v['digest'][:19]})"
            for k, v in sorted(man["gateway_templates"].items())
        ]
        print(f"Gateway templates ({len(man['gateway_templates'])}): {terminal_text(', '.join(tpl_names) or 'none')}")
        print(f"Models ({len(man['models'])}): {terminal_text(', '.join(sorted(man['models'])) or 'none')}")
        if payload["drifted_gateways"]:
            drifted_ids = ", ".join(d["gateway_id"] for d in payload["drifted_gateways"])
            print(f"Drifted gateways: {terminal_text(drifted_ids)} (run 'csk gateway sync <name>')")
    return EXIT_OK


def _cmd_catalog_update(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    results = update_catalog(cfg, csk_home, getattr(args, "name", None))
    if getattr(args, "json", False):
        print(json.dumps({"updated": [r.to_dict() for r in results]}, indent=2, sort_keys=True))
    elif not results:
        print("No catalogs configured.")
    else:
        for res in results:
            state = "updated" if res.changed else "up-to-date"
            print(
                f"{terminal_text(res.name)}: {state} ({terminal_text(res.new_commit[:12])})"
            )
            for drift in res.drifted_gateways:
                print(
                    f"  drift: gateway {terminal_text(drift.gateway_id)} "
                    f"({terminal_text(drift.template_ref)}): "
                    f"run 'csk gateway sync {terminal_text(drift.gateway_id)}'"
                )
    return EXIT_OK


def _cmd_catalog_remove(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    result = remove_catalog(cfg, csk_home, args.name)
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Removed catalog {terminal_text(result['removed'])}")
    return EXIT_OK


def dispatch_catalog(args: argparse.Namespace) -> int:
    """Dispatch parsed ``csk catalog <subcommand>`` invocations."""
    action = getattr(args, "catalog_command", None)
    if action == "add":
        return _cmd_catalog_add(args)
    if action == "list":
        return _cmd_catalog_list(args)
    if action == "show":
        return _cmd_catalog_show(args)
    if action == "update":
        return _cmd_catalog_update(args)
    if action == "remove":
        return _cmd_catalog_remove(args)
    raise ValueError(f"usage: unknown catalog command: {action}")
