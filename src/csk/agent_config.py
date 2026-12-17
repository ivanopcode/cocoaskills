"""Machine profile settings and local-only validation of pinned wire schemas."""
from __future__ import annotations

import errno
import json
import os
import re
import tempfile
from collections.abc import Mapping
from contextlib import nullcontext
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import config, protocol_json
from .locking import ManagerHomeLock

# Monotone permission order: higher rank = more restrictive.
PERMISSION_RANK: dict[str, int] = {
    "yolo": 0,
    "bypass": 0,
    "sandboxed_bypass": 1,
    "native": 2,
    "prompt": 2,
}
_PER_PROFILE_PERMISSION_LOCK_RE = re.compile(
    r"^environments\.permissions\.([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?)$"
)
_PER_PROFILE_SANDBOX_LOCK_RE = re.compile(
    r"^environments\.sandbox\.([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?)$"
)
_SANDBOX_ENTRY_FIELDS = frozenset({"enabled", "workspace_isolation", "allow_destructive_bypass_in_sandbox"})
_CUSTODY_TIER_ORDER: dict[str, int] = {
    "tier1_same_uid_scripting": 1,
    "tier2_app_bound_keychain": 2,
    "tier3_hardware_non_exportable": 3,
}
_WORKSPACE_ISOLATION_RANK: dict[str, int] = {
    "ro_git_hooks": 0,
    "clone_or_cow": 1,
}


def permission_rank(mode: str) -> int:
    """Return the monotone restrictiveness rank for a permission mode (higher = stricter)."""
    if mode not in PERMISSION_RANK:
        raise config.ConfigError(f"environment_knob_invalid: unsupported permission mode {mode!r}")
    return PERMISSION_RANK[mode]


def root_profile_name(profile: str) -> str:
    """Strip any ``@<slot_tag>`` suffix so policies resolve strictly against the root profile."""
    return profile.split("@", 1)[0]


@lru_cache
def _schemas() -> tuple[dict[str, Any], Any]:
    from referencing import Registry, Resource

    schemas = {}
    resources = []
    for path in Path(__file__).with_name("agent_schemas").rglob("*.json"):
        schema = json.loads(path.read_bytes())
        schemas[path.stem.removesuffix(".schema")] = schema
        resources.append((schema["$id"], Resource.from_contents(schema)))
    return schemas, Registry().with_resources(resources)


def validate_wire(name: str, data: Any) -> None:
    from jsonschema import Draft202012Validator  # type: ignore[import-untyped]

    successor = {"launch-env-fragment-v5": "rc7-carriers-v1", "manager-config-v5": "rc7-carriers-v1", "manager-config-v6": "local-setup-token-v1", "manager-config-v9": "machine-claude-env-v1"}
    if name in successor:
        from .agent_env_validation import _validator
        validator = _validator(f"{successor[name]}/{name}.schema.json")
    else:
        schemas, registry = _schemas()
        validator = Draft202012Validator(schemas[name], registry=registry)
    error = next(validator.iter_errors(data), None)
    if error:
        # An instance value or property name can contain credential material.
        raise config.ConfigError(f"{name}_invalid ({error.validator})")


def _read_system_config_raw() -> dict[str, Any] | None:
    path = config.system_config_path()
    try:
        raw = protocol_json.loads(config.read_system_config_bytes(path))
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise config.ConfigError(f"system_config_untrusted: System config must not be a symlink: {path}") from exc
        raise config.ConfigError("system_config_invalid") from exc
    except protocol_json.ProtocolJSONError as exc:
        raise config.ConfigError("system_config_invalid") from exc
    if not isinstance(raw, dict):
        raise config.ConfigError("system_config_invalid")
    return raw


def system_locks() -> set[str]:
    raw = _read_system_config_raw()
    if raw is None:
        return set()
    locked = raw.get("locked", [])
    if not isinstance(locked, list) or not all(isinstance(item, str) for item in locked):
        raise config.ConfigError("system_config_invalid")
    return set(locked)


def _lookup_profile_ci(mapping: Mapping[str, Any], profile: str) -> tuple[str, Any] | None:
    """Look up ``profile`` in ``mapping`` preferring exact match, then case-insensitive match."""
    if profile in mapping:
        return profile, mapping[profile]
    folded = profile.casefold()
    for key, val in mapping.items():
        if isinstance(key, str) and key.casefold() == folded:
            return key, val
    return None


def lookup_profile_map(mapping: Any, profile: str | None) -> Any:
    """Look up ``profile`` case-insensitively inside a profile-keyed mapping, or return None."""
    if not isinstance(mapping, Mapping) or not profile:
        return None
    matched = _lookup_profile_ci(mapping, root_profile_name(profile))
    return matched[1] if matched is not None else None


def _reject_case_colliding_keys(
    mapping: Any,
    *,
    context: str,
    code: str = "environment_config_invalid",
) -> None:
    """Reject profile-keyed maps containing distinct keys that collide under ``casefold()``."""
    if not isinstance(mapping, Mapping):
        return
    seen: dict[str, str] = {}
    for key in mapping:
        if not isinstance(key, str):
            continue
        folded = key.casefold()
        prev = seen.get(folded)
        if prev is not None and prev != key:
            raise config.ConfigError(
                f"{code}: {context} has case-colliding profile keys {prev!r} and {key!r}"
            )
        seen[folded] = key


def _per_profile_locks(
    locks: set[str],
    pattern: re.Pattern[str],
    prefix: str,
) -> dict[str, str]:
    """Return ``{casefolded_profile: canonical_lock_profile}`` for per-profile locks."""
    from .identifiers import is_valid_identifier

    out: dict[str, str] = {}
    for key in sorted(locks):
        if not key.startswith(prefix):
            continue
        if "\n" in key or "\r" in key:
            raise config.ConfigError(f"system_config_invalid: locked entry contains control characters: {key!r}")
        match = pattern.fullmatch(key)
        if match is not None:
            prof_name = match.group(1)
            if len(prof_name) <= 128 and is_valid_identifier(prof_name):
                folded = prof_name.casefold()
                prev = out.get(folded)
                if prev is not None and prev != prof_name:
                    raise config.ConfigError(
                        f"system_config_invalid: locked has case-colliding entries {prefix}{prev} and {prefix}{prof_name}"
                    )
                out[folded] = prof_name
    return out


def profile_sandbox_floor(
    profile: str | None = None,
) -> tuple[bool, str, bool] | None:
    """Return ``(enabled, workspace_isolation, is_locked)`` from System Policy for ``profile``, or None.

    Applies to both locked and unlocked ``environments.sandbox.<root>`` entries so
    project-level ``projects.<id>.sandbox`` and CLI ``--workspace-isolation`` cannot
    weaken a System Policy sandbox floor at launch time.
    """
    if not profile:
        return None
    raw = _read_system_config_raw()
    if raw is None:
        return None
    locked_raw = raw.get("locked", [])
    if not isinstance(locked_raw, list) or not all(isinstance(item, str) for item in locked_raw):
        raise config.ConfigError("system_config_invalid")
    locks = set(locked_raw)
    sys_envs = raw.get("environments", {})
    sys_sb = sys_envs.get("sandbox", {}) if isinstance(sys_envs, dict) else {}
    if not isinstance(sys_sb, dict):
        return None
    _reject_case_colliding_keys(sys_sb, context="system environments.sandbox", code="system_config_invalid")
    root = root_profile_name(profile)
    matched = _lookup_profile_ci(sys_sb, root)
    if matched is None or not isinstance(matched[1], dict):
        return None
    sys_key, sys_entry = matched
    per_prof_locks = _per_profile_locks(locks, _PER_PROFILE_SANDBOX_LOCK_RE, "environments.sandbox.")
    is_locked = ("environments.sandbox" in locks) or (sys_key.casefold() in per_prof_locks)
    enabled = bool(sys_entry.get("enabled", False))
    ws_iso = str(sys_entry.get("workspace_isolation", "ro_git_hooks"))
    return enabled, ws_iso, is_locked


def profile_permission_floor(
    profile: str | None = None,
    effective_cfg: config.GlobalConfig | None = None,
) -> str | None:
    """Return the minimum permission mode enforced by System Policy for ``profile`` (and all its slots), or None."""
    del effective_cfg
    raw = _read_system_config_raw()
    if raw is None:
        return None
    locked_raw = raw.get("locked", [])
    if not isinstance(locked_raw, list) or not all(isinstance(item, str) for item in locked_raw):
        raise config.ConfigError("system_config_invalid")
    locks = set(locked_raw)
    sys_schema = raw.get("schema_version", 1)
    sys_envs = raw.get("environments", {})
    sys_perms = sys_envs.get("permissions", {}) if isinstance(sys_envs, dict) else {}
    if isinstance(sys_perms, dict):
        _reject_case_colliding_keys(sys_perms, context="system environments.permissions", code="system_config_invalid")
    root = root_profile_name(profile) if profile is not None else None
    matched = _lookup_profile_ci(sys_perms, root) if (root is not None and isinstance(sys_perms, dict)) else None

    floor: str | None = None
    if "environments.permissions" in locks:
        if matched is not None and sys_schema >= 4:
            floor = str(matched[1])
        else:
            floor = "native"
    if root is not None:
        per_prof_locks = _per_profile_locks(locks, _PER_PROFILE_PERMISSION_LOCK_RE, "environments.permissions.")
        locked_prof = per_prof_locks.get(root.casefold())
        if locked_prof is not None:
            if not isinstance(sys_perms, dict) or locked_prof not in sys_perms:
                raise config.ConfigError(f"system_environment_lock_missing_value: environments.permissions.{locked_prof}")
            prof_floor = str(sys_perms[locked_prof])
            if floor is None or permission_rank(prof_floor) > permission_rank(floor):
                floor = prof_floor
        elif sys_schema >= 4 and matched is not None:
            prof_floor = str(matched[1])
            if floor is None or permission_rank(prof_floor) > permission_rank(floor):
                floor = prof_floor
    return floor


def is_profile_permissions_locked(profile: str | None = None) -> bool:
    """Return True if System Policy locks global or per-profile permissions for ``profile``."""
    raw = _read_system_config_raw()
    if raw is None:
        return False
    locked_raw = raw.get("locked", [])
    if not isinstance(locked_raw, list) or not all(isinstance(item, str) for item in locked_raw):
        raise config.ConfigError("system_config_invalid")
    locks = set(locked_raw)
    if "environments.permissions" in locks:
        return True
    if profile is None:
        return False
    root = root_profile_name(profile)
    per_prof_locks = _per_profile_locks(locks, _PER_PROFILE_PERMISSION_LOCK_RE, "environments.permissions.")
    return root.casefold() in per_prof_locks


def enforce_profile_permission_lock(
    profile: str | None,
    requested_mode: str,
    *,
    floor: str | None = None,
) -> None:
    """Refuse ``requested_mode`` with ``policy_widening_forbidden`` if it is less restrictive than locked floor."""
    eff_floor = profile_permission_floor(profile) if floor is None else floor
    if eff_floor is None:
        return
    if permission_rank(requested_mode) < permission_rank(eff_floor):
        target = root_profile_name(profile) if profile is not None else "*"
        raise config.ConfigError(
            f"policy_widening_forbidden: environments.permissions.{target}={requested_mode!r} "
            f"widens locked system policy {eff_floor!r}"
        )


def is_profile_permissions_locked_native(
    profile: str | None = None,
    effective_cfg: config.GlobalConfig | None = None,
) -> bool:
    """Return True whenever system policy locks ``profile`` (or global permissions) to native."""
    floor = profile_permission_floor(profile, effective_cfg)
    return floor == "native"


def is_destructive_bypass_locked_false(
    effective_cfg: config.GlobalConfig | None = None,
) -> bool:
    """Return True if system policy locks permissions.allow_destructive_bypass to False."""
    if "permissions.allow_destructive_bypass" not in system_locks():
        return False
    cfg = config.load_config(quiet=True) if effective_cfg is None else effective_cfg
    return not cfg.permissions.allow_destructive_bypass


def is_destructive_bypass_in_sandbox_locked_false(
    effective_cfg: config.GlobalConfig | None = None,
    *,
    profile: str | None = None,
) -> bool:
    """Return True if hardened posture or system policy forbids allow_destructive_bypass_in_sandbox."""
    cfg = config.load_config(quiet=True) if effective_cfg is None else effective_cfg
    if cfg.security_posture == "hardened":
        return True
    locks = system_locks()
    if "permissions.allow_destructive_bypass_in_sandbox" in locks:
        if not cfg.permissions.allow_destructive_bypass_in_sandbox:
            return True
    if "environments.sandbox" in locks:
        if profile is None:
            return True
        root_profile = root_profile_name(profile)
        matched = _lookup_profile_ci(cfg.environments_sandbox, root_profile)
        if matched is None or matched[1].allow_destructive_bypass_in_sandbox is not True:
            return True
    if profile is not None:
        root_profile = root_profile_name(profile)
        folded_target = f"environments.sandbox.{root_profile}".casefold()
        if any(lk.casefold() == folded_target for lk in locks):
            matched = _lookup_profile_ci(cfg.environments_sandbox, root_profile)
            if matched is None or matched[1].allow_destructive_bypass_in_sandbox is not True:
                return True
    return False


def _backup(path: Path, raw: bytes, *, previous_schema: int = 1) -> None:
    backup = path.with_name(f"{path.name}.schema-{previous_schema}.bak")
    fd, filename = tempfile.mkstemp(dir=path.parent, prefix=".config-backup-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(filename, backup)
        except FileExistsError:
            if protocol_json.read_bytes(backup, follow_symlinks=False) != raw:
                raise config.ConfigError("config_backup_conflict") from None
    finally:
        os.unlink(filename)


def _check_config_path_safe(path: Path) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise config.ConfigError("config_path_unsafe")


def plan_knob(name: str, value: Any) -> dict[Path, bytes]:
    """Build a complete edit under the caller's manager lock without writing."""
    path = config.config_path()
    _check_config_path_safe(path)
    effective = config.load_config(path, quiet=True)
    locks = system_locks()
    if name == "permissions" and isinstance(value, dict):
        for prof_name, perm_mode in value.items():
            if isinstance(prof_name, str) and isinstance(perm_mode, str):
                enforce_profile_permission_lock(prof_name, perm_mode)
    elif name in {"sandbox", "allow_slot_cloning"}:
        # Monotone narrowing against locked environments.sandbox / environments.sandbox.<p>
        # and environments.allow_slot_cloning is validated via validate_effective_config() below.
        pass
    elif "environments." + name in locks:
        raise config.ConfigError("environment_knob_locked")
    required = effective.environments.get("require_current_profile")
    if name == "current_profile" and required and value != required:
        raise config.ConfigError("environment_current_profile_required")
    raw = None
    if not config.config_file_missing(path):
        raw = protocol_json.read_bytes(path, follow_symlinks=False)
        document = protocol_json.loads(raw)
    else:
        document = {"schema_version": 1, "projects": {}, "skills_root": str(path.parent / "skills")}
    previous = document["schema_version"]
    revision = {
        "credential_store": 5,
        "credential_source": 6,
        "sandbox": 11,
        "allow_slot_cloning": 11,
    }.get(name, 2)
    if name == "permissions" and isinstance(value, dict) and "sandboxed_bypass" in value.values():
        revision = 11
    document["schema_version"] = max(previous, revision)
    document.setdefault("environments", {})[name] = value
    config.parse_config(document, path)
    from copy import deepcopy as _deepcopy
    config.validate_effective_config(_deepcopy(document), path, quiet=True)
    changes = {path: (json.dumps(document, sort_keys=True, indent=2) + "\n").encode()}
    if raw is not None and previous == 1:
        backup = path.with_name(path.name + ".schema-1.bak")
        if not config.config_file_missing(backup):
            if protocol_json.read_bytes(backup, follow_symlinks=False) != raw:
                raise config.ConfigError("config_backup_conflict")
        else:
            changes[backup] = raw
    return changes


def set_knob(name: str, value: Any, *, locked: bool = False) -> None:
    path = config.config_path()
    if not locked:
        # Validate safety, locks, and schema before acquiring ManagerHomeLock so refused calls never create .lock.
        plan_knob(name, value)
    with nullcontext() if locked else ManagerHomeLock(path.parent):
        changes = plan_knob(name, value)
        for target, content in changes.items():
            if target != path:
                _backup(path, content)
        config._write_json_atomic(path, protocol_json.loads(changes[path]))


# Locked set-valued network leaves: a user value may only narrow the System value.
_SET_VALUED_NETWORK_LEAVES = frozenset(
    {
        "allowed_gateway_origins",
        "allowed_model_fetchers",
        "allowed_model_hosts",
        "local_file_allowed_roots",
        "internal_no_proxy_suffixes",
    }
)
_HOST_PATTERN_LEAVES = frozenset({"allowed_model_hosts", "internal_no_proxy_suffixes"})


def _host_rule_kind(rule: str) -> tuple[str, str]:
    lowered = rule.strip().lower().rstrip(".")
    if lowered.startswith("*."):
        return "star", lowered[2:]
    if lowered.startswith("."):
        return "dot", lowered[1:]
    return "exact", lowered


def _host_rule_within(user_rule: str, system_rule: str) -> bool:
    """Return True when every host matched by ``user_rule`` is matched by ``system_rule``."""
    user_kind, user_domain = _host_rule_kind(user_rule)
    sys_kind, sys_domain = _host_rule_kind(system_rule)
    if user_kind == "exact":
        if sys_kind == "exact":
            return user_domain == sys_domain
        if sys_kind == "dot":
            return user_domain == sys_domain or user_domain.endswith("." + sys_domain)
        return user_domain.endswith("." + sys_domain)
    if sys_kind == "exact":
        return False
    if user_domain.endswith("." + sys_domain):
        return True
    if user_domain == sys_domain:
        return sys_kind == "dot" or user_kind == "star"
    return False


def _normalized_leaf_item(leaf: str, item: str) -> str:
    if leaf == "allowed_gateway_origins":
        from .gateway_config import GatewayConfigError, normalize_origin

        try:
            return normalize_origin(item, field_name=f"network.{leaf}")
        except GatewayConfigError as exc:
            raise config.ConfigError(f"network_config_invalid: network.{leaf}: {exc}") from exc
    if leaf == "local_file_allowed_roots":
        return os.path.normpath(os.path.expanduser(item))
    return item.strip().lower()


def _leaf_item_within(leaf: str, user_item: str, system_items: list[str]) -> bool:
    if leaf == "internal_no_proxy_suffixes":
        from .gateway_config import no_proxy_suffix_rule

        user_suffix = no_proxy_suffix_rule(user_item)
        if not user_suffix:
            return False
        return any(
            _host_rule_within(user_suffix, sys_suffix)
            for rule in system_items
            if (sys_suffix := no_proxy_suffix_rule(rule))
        )
    if leaf in _HOST_PATTERN_LEAVES:
        return any(_host_rule_within(user_item, rule) for rule in system_items)
    normalized = _normalized_leaf_item(leaf, user_item)
    system_normalized = [_normalized_leaf_item(leaf, rule) for rule in system_items]
    if leaf == "local_file_allowed_roots":
        expanded_user = Path(os.path.expanduser(user_item))
        if not expanded_user.is_absolute() or ".." in expanded_user.parts:
            return False
        user_path = Path(normalized)
        real_user = Path(os.path.realpath(user_path))
        for root in system_normalized:
            sys_root = Path(root)
            if not (user_path == sys_root or sys_root in user_path.parents):
                continue
            real_sys_root = Path(os.path.realpath(sys_root))
            if not (real_user == real_sys_root or real_sys_root in real_user.parents):
                continue
            rel = user_path.relative_to(sys_root)
            cur = sys_root
            has_symlink = False
            for part in rel.parts:
                cur = cur / part
                try:
                    if cur.is_symlink():
                        has_symlink = True
                        break
                except OSError:
                    has_symlink = True
                    break
            if not has_symlink:
                return True
        return False
    return normalized in system_normalized


def _effective_system_set_leaf(leaf: str, system_value: Any, *, posture: str) -> Any:
    """Coerce ``null`` to empty deny-all list under hardened posture for fail-closed allowlists."""
    if posture == "hardened" and system_value is None and leaf in {"allowed_gateway_origins", "allowed_model_hosts"}:
        return []
    return system_value


def _intersect_locked_set_leaf(
    leaf: str,
    user_value: Any,
    system_value: Any,
    *,
    posture: str = "permissive",
) -> Any:
    """Return the effective value of a set-valued System Policy leaf, preserving user narrowing.

    ``null`` System values are unrestricted in standard posture (any user list narrows them)
    and fail-closed ``[]`` in ``hardened`` posture for ``allowed_gateway_origins`` and
    ``allowed_model_hosts``. A System list admits a user list only when every user item lies
    within a System pattern. Anything else widens the policy and is refused.
    """
    lock_key = f"network.{leaf}"
    effective_sys = _effective_system_set_leaf(leaf, system_value, posture=posture)
    if user_value is None:
        if leaf == "allowed_model_fetchers" or effective_sys is None:
            return effective_sys
        raise config.ConfigError(
            f"policy_widening_forbidden: {lock_key}=null (unrestricted) widens the system policy allowlist"
        )
    if not isinstance(user_value, list) or not all(isinstance(item, str) for item in user_value):
        raise config.ConfigError(f"network_config_invalid: {lock_key} must be a list of strings")
    if effective_sys is None:
        return list(user_value)
    if not isinstance(effective_sys, list):
        raise config.ConfigError("system_config_invalid")
    widened = [item for item in user_value if not _leaf_item_within(leaf, item, effective_sys)]
    if widened:
        raise config.ConfigError(
            f"policy_widening_forbidden: {lock_key} is restricted by system policy; "
            f"{len(widened)} user entr{'y' if len(widened) == 1 else 'ies'} fall outside the system allowlist"
        )
    return list(user_value)


def _gateway_inline_alias_collisions(gateways_map: Mapping[str, Any], reserved_names: set[str]) -> list[str]:
    collisions: list[str] = []
    for gw_entry in gateways_map.values():
        if not isinstance(gw_entry, Mapping):
            continue
        inline_aliases = gw_entry.get("aliases")
        if not isinstance(inline_aliases, list):
            continue
        for item in inline_aliases:
            if isinstance(item, str) and item.lower() in reserved_names:
                collisions.append(item)
    return sorted(collisions)


def _merge_system_gateways(
    leaf: str,
    user_value: Any,
    system_value: Any,
    *,
    locked: bool,
    reserved_names: set[str],
) -> dict[str, Any]:
    """Merge ``network.gateways``/``network.gateway_aliases`` so System Policy always wins."""
    lock_key = f"network.{leaf}"
    if not isinstance(system_value, dict):
        raise config.ConfigError("system_config_invalid")
    if user_value is None:
        user_value = {}
    if not isinstance(user_value, dict):
        raise config.ConfigError(f"network_config_invalid: {lock_key} must be an object")
    if locked and user_value:
        raise config.ConfigError(
            f"policy_widening_forbidden: {lock_key} is locked by system policy; user entries are not permitted"
        )
    collisions = sorted(name for name in user_value if isinstance(name, str) and name.lower() in reserved_names)
    if collisions:
        raise config.ConfigError(
            f"policy_widening_forbidden: {lock_key}.{collisions[0]} is defined by system policy and cannot be "
            "redefined in the user config"
        )
    if leaf == "gateways":
        inline_collisions = _gateway_inline_alias_collisions(user_value, reserved_names)
        if inline_collisions:
            raise config.ConfigError(
                f"policy_widening_forbidden: {lock_key} inline alias {inline_collisions[0]!r} shadows a gateway "
                "defined by system policy"
            )
    return {**user_value, **system_value}


def _binding_requests_direct(val: Any) -> bool:
    if isinstance(val, str):
        return val.strip().lower() == "direct"
    if isinstance(val, Mapping):
        gw = val.get("gateway")
        route = val.get("route")
        return (
            (isinstance(gw, str) and gw.strip().lower() == "direct")
            or (isinstance(route, str) and route.strip().lower() == "direct")
        )
    return False


def _canonical_harness_value(raw: Any) -> Any:
    if not isinstance(raw, str):
        return raw
    from .agent_env_adapters import resolve_harness_id

    try:
        return resolve_harness_id(raw)
    except ValueError:
        return raw


def _validate_sandbox_entry_types(entry: Mapping[str, Any], *, context: str) -> None:
    """Validate field names and explicit types of a sandbox configuration mapping."""
    unknown = sorted(set(entry) - _SANDBOX_ENTRY_FIELDS)
    if unknown:
        raise config.ConfigError(
            f"sandbox_config_invalid: {context} has unsupported field(s): {', '.join(repr(k) for k in unknown)}"
        )
    if "enabled" in entry and not isinstance(entry["enabled"], bool):
        raise config.ConfigError(f"sandbox_config_invalid: {context}.enabled must be a boolean")
    if "allow_destructive_bypass_in_sandbox" in entry and not isinstance(
        entry["allow_destructive_bypass_in_sandbox"], bool
    ):
        raise config.ConfigError(
            f"sandbox_config_invalid: {context}.allow_destructive_bypass_in_sandbox must be a boolean"
        )
    if "workspace_isolation" in entry:
        iso = entry["workspace_isolation"]
        if not isinstance(iso, str) or iso not in _WORKSPACE_ISOLATION_RANK:
            raise config.ConfigError(
                f"sandbox_config_invalid: {context}.workspace_isolation must be 'ro_git_hooks' or 'clone_or_cow'"
            )


def _check_sandbox_monotone(
    user_sb: Mapping[str, Any],
    sys_sb: Mapping[str, Any],
    *,
    context: str,
    locked: bool = True,
    preserve_omitted: bool = False,
) -> dict[str, Any]:
    """Validate that ``user_sb`` does not weaken a System sandbox entry and return the stricter merge."""
    _validate_sandbox_entry_types(user_sb, context=context)
    sys_enabled = bool(sys_sb.get("enabled", False))
    user_enabled = user_sb["enabled"] if "enabled" in user_sb else sys_enabled
    if sys_enabled and not user_enabled:
        raise config.ConfigError(
            f"policy_widening_forbidden: {context}.enabled=false weakens system sandbox policy"
        )
    sys_iso = str(sys_sb.get("workspace_isolation", "ro_git_hooks"))
    user_iso = str(user_sb.get("workspace_isolation", sys_iso))
    if _WORKSPACE_ISOLATION_RANK[user_iso] < _WORKSPACE_ISOLATION_RANK[sys_iso]:
        raise config.ConfigError(
            f"policy_widening_forbidden: {context}.workspace_isolation={user_iso!r} weakens "
            f"system workspace_isolation={sys_iso!r}"
        )
    sys_adb = bool(sys_sb.get("allow_destructive_bypass_in_sandbox", False))
    user_adb = (
        bool(user_sb["allow_destructive_bypass_in_sandbox"])
        if "allow_destructive_bypass_in_sandbox" in user_sb
        else (sys_adb if preserve_omitted else False)
    )
    if locked and not sys_adb and user_adb:
        raise config.ConfigError(
            f"policy_widening_forbidden: {context}.allow_destructive_bypass_in_sandbox=true weakens locked system policy"
        )
    eff_iso = (
        user_iso
        if _WORKSPACE_ISOLATION_RANK[user_iso] >= _WORKSPACE_ISOLATION_RANK[sys_iso]
        else sys_iso
    )
    merged = {
        "enabled": sys_enabled or user_enabled,
        "workspace_isolation": eff_iso,
        "allow_destructive_bypass_in_sandbox": sys_adb and user_adb,
    }
    if preserve_omitted:
        return {k: v for k, v in merged.items() if k in user_sb}
    return merged


def merge_system(system: dict[str, Any], user: dict[str, Any], path: Path, quiet: bool) -> dict[str, Any]:
    sys_schema = system["schema_version"]
    validate_wire(f"system-config-v{sys_schema}", system)
    locks = set(system.get("locked", []))
    nested = system.get("environments", {})
    _extended_sections = {
        "locked",
        "schema_version",
        "security_posture",
        "environments",
        "network",
        "catalogs",
        "defaults",
        "permissions",
        "security",
        "sandbox",
    }
    base = {k: v for k, v in system.items() if k not in _extended_sections}
    base["schema_version"] = 1
    base["locked"] = sorted(locks.intersection(config.LOCKABLE_KEYS))
    merged = config._apply_system_config(base, user, path, quiet=quiet)
    # Network, catalog, defaults, and permissions policy exists from system schema 3+;
    # sandbox/security/chains/per-profile-permission policy exists from system schema 4+.
    min_merged_schema = 11 if sys_schema >= 4 else (10 if sys_schema >= 3 else 2)
    merged["schema_version"] = max(min_merged_schema, user["schema_version"])
    requested = user.get("environments", {})
    if not isinstance(requested, dict) or (user.get("schema_version") == 1 and "environments" in user):
        raise config.ConfigError("environment_config_invalid")
    env = dict(requested)
    # Early check for hardened posture so unlocked system false never masks hardened refusal.
    if system.get("security_posture") == "hardened" or user.get("security_posture") == "hardened":
        for src_label, src_doc in (("user", user), ("system", system)):
            src_perms = src_doc.get("permissions")
            if isinstance(src_perms, dict) and src_perms.get("allow_destructive_bypass_in_sandbox") is True:
                raise config.ConfigError(
                    "destructive_bypass_forbidden_in_hardened: permissions.allow_destructive_bypass_in_sandbox=true "
                    "is forbidden in hardened posture"
                )
            src_envs = src_doc.get("environments")
            if isinstance(src_envs, dict) and isinstance(src_envs.get("sandbox"), dict):
                for prof_name, sb_entry in src_envs["sandbox"].items():
                    if isinstance(sb_entry, dict) and sb_entry.get("allow_destructive_bypass_in_sandbox") is True:
                        raise config.ConfigError(
                            f"destructive_bypass_forbidden_in_hardened: environments.sandbox.{prof_name}."
                            "allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
                        )
            src_projs = src_doc.get("projects")
            if isinstance(src_projs, dict):
                for alias, proj_entry in src_projs.items():
                    if (
                        isinstance(proj_entry, dict)
                        and isinstance(proj_entry.get("sandbox"), dict)
                        and proj_entry["sandbox"].get("allow_destructive_bypass_in_sandbox") is True
                    ):
                        raise config.ConfigError(
                            f"destructive_bypass_forbidden_in_hardened: projects.{alias}.sandbox."
                            "allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
                        )

    for map_key, err_code in (
        ("permissions", "environment_config_invalid"),
        ("sandbox", "sandbox_config_invalid"),
        ("isolation", "environment_config_invalid"),
        ("credential_store", "environment_config_invalid"),
        ("credential_source", "environment_config_invalid"),
    ):
        _reject_case_colliding_keys(nested.get(map_key), context=f"system environments.{map_key}", code="system_config_invalid")
        _reject_case_colliding_keys(requested.get(map_key), context=f"environments.{map_key}", code=err_code)

    per_profile_perm_locks: dict[str, str] = {}
    per_profile_sandbox_locks: dict[str, str] = {}
    for key in sorted(locks):
        if "\n" in key or "\r" in key:
            raise config.ConfigError("system_config_invalid")
        if key.startswith("environments."):
            perm_match = _PER_PROFILE_PERMISSION_LOCK_RE.fullmatch(key)
            sb_match = _PER_PROFILE_SANDBOX_LOCK_RE.fullmatch(key)
            if perm_match is not None:
                prof_name = perm_match.group(1)
                sys_perms_map = nested.get("permissions")
                if not isinstance(sys_perms_map, dict) or prof_name not in sys_perms_map:
                    raise config.ConfigError(f"system_environment_lock_missing_value: {key}")
                folded = prof_name.casefold()
                if folded in per_profile_perm_locks and per_profile_perm_locks[folded] != prof_name:
                    raise config.ConfigError("system_config_invalid")
                per_profile_perm_locks[folded] = prof_name
            elif sb_match is not None:
                prof_name = sb_match.group(1)
                sys_sb_map = nested.get("sandbox")
                if not isinstance(sys_sb_map, dict) or prof_name not in sys_sb_map:
                    raise config.ConfigError(f"system_environment_lock_missing_value: {key}")
                folded = prof_name.casefold()
                if folded in per_profile_sandbox_locks and per_profile_sandbox_locks[folded] != prof_name:
                    raise config.ConfigError("system_config_invalid")
                per_profile_sandbox_locks[folded] = prof_name
            elif key.split(".", 1)[1] not in nested:
                raise config.ConfigError("system_environment_lock_missing_value")
    for key, value in nested.items():
        if "environments." + key in locks:
            if key == "isolation":
                user_iso_map = requested.get(key, {})
                if not isinstance(user_iso_map, dict):
                    raise config.ConfigError("environment_config_invalid")
                for u_prof, u_modes in user_iso_map.items():
                    matched_sys = _lookup_profile_ci(value, u_prof)
                    if matched_sys is not None:
                        sys_prof, sys_modes = matched_sys
                        if sys_prof != u_prof:
                            raise config.ConfigError(
                                f"policy_widening_forbidden: environments.isolation.{u_prof} collides "
                                f"case-insensitively with locked system policy key {sys_prof!r}"
                            )
                        if isinstance(u_modes, dict) and isinstance(sys_modes, dict):
                            if any(u_modes.get(e) == "shared" and mode == "isolated" for e, mode in sys_modes.items()):
                                raise config.ConfigError("environment_isolation_lock_conflict")
                env[key] = value
            elif key == "permissions":
                user_permissions = requested.get(key, {})
                if not isinstance(user_permissions, dict):
                    raise config.ConfigError("environment_config_invalid")
                for prof_name, user_mode in user_permissions.items():
                    if not isinstance(user_mode, str) or user_mode not in PERMISSION_RANK:
                        raise config.ConfigError("environment_config_invalid")
                    matched_sys = _lookup_profile_ci(value, prof_name)
                    if matched_sys is not None and matched_sys[0] != prof_name:
                        raise config.ConfigError(
                            f"policy_widening_forbidden: environments.permissions.{prof_name} collides "
                            f"case-insensitively with locked system policy key {matched_sys[0]!r}"
                        )
                    floor = str(matched_sys[1]) if (sys_schema >= 4 and matched_sys is not None) else "native"
                    if permission_rank(user_mode) < permission_rank(floor):
                        raise config.ConfigError(
                            f"policy_widening_forbidden: environments.permissions.{prof_name}={user_mode!r} "
                            f"widens locked system policy {floor!r}"
                        )
                if sys_schema >= 4:
                    merged_perms = dict(value)
                    for prof_name, user_mode in user_permissions.items():
                        if prof_name in merged_perms:
                            if permission_rank(user_mode) > permission_rank(merged_perms[prof_name]):
                                merged_perms[prof_name] = user_mode
                        else:
                            merged_perms[prof_name] = user_mode
                    env[key] = merged_perms
                else:
                    env[key] = value
            elif key == "sandbox":
                user_sb_map = requested.get(key, {})
                if not isinstance(user_sb_map, dict):
                    raise config.ConfigError("sandbox_config_invalid")
                merged_sb: dict[str, Any] = {}
                for u_prof, u_sb in user_sb_map.items():
                    if not isinstance(u_sb, dict):
                        raise config.ConfigError("sandbox_config_invalid")
                    _validate_sandbox_entry_types(u_sb, context=f"environments.sandbox.{u_prof}")
                    matched_sys = _lookup_profile_ci(value, u_prof)
                    if matched_sys is not None and matched_sys[0] != u_prof:
                        raise config.ConfigError(
                            f"policy_widening_forbidden: environments.sandbox.{u_prof} collides "
                            f"case-insensitively with locked system policy key {matched_sys[0]!r}"
                        )
                    if matched_sys is None:
                        if u_sb.get("allow_destructive_bypass_in_sandbox") is True:
                            raise config.ConfigError(
                                f"policy_widening_forbidden: environments.sandbox.{u_prof}."
                                "allow_destructive_bypass_in_sandbox=true widens locked environments.sandbox"
                            )
                        merged_sb[u_prof] = {
                            **u_sb,
                            "allow_destructive_bypass_in_sandbox": False,
                        }
                for prof_name, sys_sb in value.items():
                    if prof_name in user_sb_map:
                        merged_sb[prof_name] = _check_sandbox_monotone(
                            user_sb_map[prof_name],
                            sys_sb,
                            context=f"environments.sandbox.{prof_name}",
                            locked=True,
                        )
                    else:
                        merged_sb[prof_name] = {
                            **sys_sb,
                            "allow_destructive_bypass_in_sandbox": False,
                        }
                env[key] = merged_sb
            elif key == "allow_slot_cloning":
                if key in requested:
                    req_val = requested[key]
                    if not isinstance(req_val, bool):
                        raise config.ConfigError("environment_config_invalid")
                    if value is False and req_val is True:
                        raise config.ConfigError(
                            "policy_widening_forbidden: environments.allow_slot_cloning is locked to false by system policy"
                        )
                    env[key] = False if (value is False or req_val is False) else True
                else:
                    env[key] = bool(value)
            elif key == "source_signers":
                env[key] = {**env.get(key, {}), **value}
            else:
                env[key] = value
        elif key == "permissions" and (per_profile_perm_locks or sys_schema >= 4):
            user_permissions = requested.get(key, {})
            if not isinstance(user_permissions, dict):
                raise config.ConfigError("environment_config_invalid")
            merged_perms = dict(value)
            for prof_name, user_mode in user_permissions.items():
                if not isinstance(user_mode, str) or user_mode not in PERMISSION_RANK:
                    raise config.ConfigError("environment_config_invalid")
                matched_sys = _lookup_profile_ci(value, prof_name)
                if matched_sys is not None:
                    sys_key, sys_mode = matched_sys
                    is_prof_locked = sys_key.casefold() in per_profile_perm_locks
                    if is_prof_locked and sys_key != prof_name:
                        raise config.ConfigError(
                            f"policy_widening_forbidden: environments.permissions.{prof_name} collides "
                            f"case-insensitively with locked system policy key {sys_key!r}"
                        )
                    if is_prof_locked or sys_schema >= 4:
                        if permission_rank(user_mode) < permission_rank(str(sys_mode)):
                            raise config.ConfigError(
                                f"policy_widening_forbidden: environments.permissions.{prof_name}={user_mode!r} "
                                f"widens system policy {sys_mode!r}"
                            )
                        merged_perms[sys_key] = (
                            user_mode
                            if permission_rank(user_mode) >= permission_rank(str(sys_mode))
                            else str(sys_mode)
                        )
                    else:
                        merged_perms[prof_name] = user_mode
                else:
                    merged_perms[prof_name] = user_mode
            env[key] = merged_perms
        elif key == "sandbox":
            user_sb_map = requested.get(key, {})
            if not isinstance(user_sb_map, dict):
                raise config.ConfigError("sandbox_config_invalid")
            merged_sb = {}
            matched_sys_keys: set[str] = set()
            for u_prof, u_sb in user_sb_map.items():
                if not isinstance(u_sb, dict):
                    raise config.ConfigError("sandbox_config_invalid")
                _validate_sandbox_entry_types(u_sb, context=f"environments.sandbox.{u_prof}")
                matched_sys = _lookup_profile_ci(value, u_prof)
                if matched_sys is not None:
                    sys_key, sys_sb = matched_sys
                    is_prof_locked = sys_key.casefold() in per_profile_sandbox_locks
                    if is_prof_locked and sys_key != u_prof:
                        raise config.ConfigError(
                            f"policy_widening_forbidden: environments.sandbox.{u_prof} collides "
                            f"case-insensitively with locked system policy key {sys_key!r}"
                        )
                    matched_sys_keys.add(sys_key)
                    merged_sb[sys_key] = _check_sandbox_monotone(
                        u_sb,
                        sys_sb,
                        context=f"environments.sandbox.{u_prof}",
                        locked=is_prof_locked,
                    )
                else:
                    merged_sb[u_prof] = dict(u_sb)
            for prof_name, sys_sb in value.items():
                if prof_name not in matched_sys_keys:
                    merged_sb[prof_name] = {
                        **sys_sb,
                        "allow_destructive_bypass_in_sandbox": False,
                    }
            env[key] = merged_sb
        elif key == "allow_slot_cloning":
            if key in requested:
                req_val = requested[key]
                if not isinstance(req_val, bool):
                    raise config.ConfigError("environment_config_invalid")
                if value is False and req_val is True:
                    raise config.ConfigError(
                        "policy_widening_forbidden: environments.allow_slot_cloning=true violates system policy floor "
                        "environments.allow_slot_cloning=false"
                    )
                env[key] = False if (value is False or req_val is False) else True
            else:
                env[key] = bool(value)
        else:
            env.setdefault(key, value)
    if env:
        merged["environments"] = env
    if "security_posture" in locks and "security_posture" not in system:
        raise config.ConfigError("system_security_posture_missing")
    if system.get("security_posture") == "hardened":
        if user.get("security_posture") == "permissive" and (
            sys_schema >= 3 or user.get("schema_version", 1) >= 10
        ):
            raise config.ConfigError(
                "policy_widening_forbidden: security_posture='permissive' violates system policy "
                "security_posture='hardened'"
            )
        merged["security_posture"] = "hardened"
    elif "security_posture" in system and ("security_posture" in locks or "security_posture" not in merged):
        merged["security_posture"] = system["security_posture"]

    eff_posture = str(merged.get("security_posture", "permissive"))

    # Leaf-level network.* locks, monotone System Policy floors, and defaults
    sys_net = system.get("network", {})
    for key in locks:
        if key.startswith("network.") and key.split(".", 1)[1] not in sys_net:
            raise config.ConfigError(f"system_network_lock_missing_value: {key}")
    user_net_raw = user.get("network", {})
    if user_net_raw is not None and not isinstance(user_net_raw, dict):
        raise config.ConfigError("network_config_invalid")
    user_net = dict(user_net_raw or {})
    if "system_route_floor" in user_net:
        raise config.ConfigError(
            "network_config_invalid: network.system_route_floor is system-only and cannot be set in user config"
        )
    if "system_sensitive_egress_floor" in user_net:
        raise config.ConfigError(
            "network_config_invalid: network.system_sensitive_egress_floor is system-only and cannot be set in user config"
        )
    net = dict(user_net)
    sys_gateways = sys_net.get("gateways") if isinstance(sys_net.get("gateways"), dict) else {}
    sys_aliases = sys_net.get("gateway_aliases") if isinstance(sys_net.get("gateway_aliases"), dict) else {}
    sys_chains = sys_net.get("chains") if isinstance(sys_net.get("chains"), dict) else {}
    # System gateway IDs, top-level aliases, inline aliases, and chain IDs form one reserved namespace.
    reserved_gateway_names = {str(name).lower() for name in (*sys_gateways, *sys_aliases, *sys_chains)}
    for gw_entry in sys_gateways.values():
        if isinstance(gw_entry, dict):
            inline_aliases = gw_entry.get("aliases")
            if isinstance(inline_aliases, list):
                for item in inline_aliases:
                    if isinstance(item, str) and item:
                        reserved_gateway_names.add(item.lower())
    for leaf, sys_val in sys_net.items():
        lock_key = f"network.{leaf}"
        if leaf in {"gateways", "gateway_aliases", "chains"}:
            net[leaf] = _merge_system_gateways(
                leaf,
                user_net.get(leaf),
                sys_val,
                locked=lock_key in locks,
                reserved_names=reserved_gateway_names,
            )
        elif lock_key in locks:
            if leaf in user_net:
                uval = user_net[leaf]
                if leaf == "sensitive_egress" and not isinstance(uval, bool):
                    raise config.ConfigError("network_config_invalid")
                if leaf in {"allow_local_models", "allow_gateway_templates"} and (
                    uval is not None and not isinstance(uval, bool)
                ):
                    raise config.ConfigError("network_config_invalid")
                if leaf in {"route", "gateway"} and uval != sys_val:
                    raise config.ConfigError(
                        f"policy_widening_forbidden: {lock_key} is locked to {sys_val!r} by system policy"
                    )
                if leaf in _SET_VALUED_NETWORK_LEAVES:
                    net[leaf] = _intersect_locked_set_leaf(leaf, uval, sys_val, posture=eff_posture)
                    continue
                if leaf == "sensitive_egress":
                    if sys_val is True and uval is False:
                        raise config.ConfigError(
                            "policy_widening_forbidden: network.sensitive_egress is locked to true by system policy"
                        )
                    net[leaf] = True if (sys_val is True or uval is True) else False
                    continue
                if leaf == "allow_local_models":
                    if sys_val is False and uval is True:
                        raise config.ConfigError(
                            "policy_widening_forbidden: network.allow_local_models is locked to false by system policy"
                        )
                    net[leaf] = False if (sys_val is False or uval is False) else sys_val
                    continue
                if leaf == "allow_gateway_templates":
                    if sys_val is False and uval is True:
                        raise config.ConfigError(
                            "policy_widening_forbidden: network.allow_gateway_templates is locked to false by system policy"
                        )
                    net[leaf] = False if (sys_val is False or uval is False) else sys_val
                    continue
            net[leaf] = (
                _effective_system_set_leaf(leaf, sys_val, posture=eff_posture)
                if leaf in _SET_VALUED_NETWORK_LEAVES
                else sys_val
            )
        elif leaf in _SET_VALUED_NETWORK_LEAVES:
            eff_sys = _effective_system_set_leaf(leaf, sys_val, posture=eff_posture)
            if leaf not in user_net:
                net[leaf] = eff_sys
            elif eff_sys is not None:
                net[leaf] = _intersect_locked_set_leaf(leaf, user_net[leaf], eff_sys, posture=eff_posture)
        elif leaf in {"sensitive_egress", "allow_local_models", "allow_gateway_templates"}:
            if leaf in user_net:
                uval = user_net[leaf]
                if leaf == "sensitive_egress" and not isinstance(uval, bool):
                    raise config.ConfigError("network_config_invalid")
                if leaf in {"allow_local_models", "allow_gateway_templates"} and (
                    uval is not None and not isinstance(uval, bool)
                ):
                    raise config.ConfigError("network_config_invalid")
            if leaf == "sensitive_egress" and sys_val is True:
                if leaf in user_net and user_net[leaf] is False:
                    raise config.ConfigError(
                        "policy_widening_forbidden: network.sensitive_egress=false violates system policy floor "
                        "network.sensitive_egress=true"
                    )
                net[leaf] = True
            elif leaf == "allow_local_models" and sys_val is False:
                if leaf in user_net and user_net[leaf] is True:
                    raise config.ConfigError(
                        "policy_widening_forbidden: network.allow_local_models=true violates system policy floor "
                        "network.allow_local_models=false"
                    )
                net[leaf] = False
            elif leaf == "allow_gateway_templates" and sys_val is False:
                if leaf in user_net and user_net[leaf] is True:
                    raise config.ConfigError(
                        "policy_widening_forbidden: network.allow_gateway_templates=true violates system policy floor "
                        "network.allow_gateway_templates=false"
                    )
                net[leaf] = False
            elif leaf in user_net and user_net[leaf] is None:
                net[leaf] = sys_val
            else:
                net.setdefault(leaf, sys_val)
        elif leaf == "route" and sys_val in {"gateway", "proxy"}:
            if leaf in user_net:
                if user_net[leaf] not in {"gateway", "proxy"}:
                    raise config.ConfigError(
                        f"policy_widening_forbidden: network.route={user_net[leaf]!r} violates system policy floor "
                        f"network.route={sys_val!r}"
                    )
            else:
                net[leaf] = sys_val
        else:
            net.setdefault(leaf, sys_val)
    # Names the user defines must not shadow System gateways/chains through another namespace.
    for leaf in ("gateways", "gateway_aliases", "chains"):
        if leaf in sys_net:
            continue
        user_names = user_net.get(leaf)
        if isinstance(user_names, dict):
            shadowing = sorted(n for n in user_names if isinstance(n, str) and n.lower() in reserved_gateway_names)
            if shadowing:
                raise config.ConfigError(
                    f"policy_widening_forbidden: network.{leaf}.{shadowing[0]} shadows a gateway or chain defined by "
                    "system policy"
                )
            if leaf == "gateways":
                inline_shadowing = _gateway_inline_alias_collisions(user_names, reserved_gateway_names)
                if inline_shadowing:
                    raise config.ConfigError(
                        f"policy_widening_forbidden: network.gateways inline alias {inline_shadowing[0]!r} shadows "
                        "a gateway or chain defined by system policy"
                    )
    sys_route_value = sys_net.get("route")
    if isinstance(sys_route_value, str):
        net["system_route_floor"] = sys_route_value
    sys_route_floor = sys_route_value in {"gateway", "proxy"}
    sys_sensitive_floor = sys_net.get("sensitive_egress") is True
    if sys_sensitive_floor:
        net["system_sensitive_egress_floor"] = True
    if net.get("sensitive_egress") is True and net.get("route") == "direct":
        if sys_sensitive_floor:
            raise config.ConfigError(
                "policy_widening_forbidden: network.route='direct' violates system network.sensitive_egress=true"
            )
        raise config.ConfigError(
            "network_route_conflict: network.route='direct' conflicts with network.sensitive_egress=true"
        )
    bindings_raw = net.get("gateway_bindings")
    _reject_case_colliding_keys(bindings_raw, context="network.gateway_bindings", code="network_config_invalid")
    if isinstance(bindings_raw, dict) and (
        sys_route_floor
        or sys_sensitive_floor
        or ("network.gateway" in locks and net.get("gateway") is not None)
    ):
        for bind_key, bind_val in bindings_raw.items():
            if _binding_requests_direct(bind_val):
                raise config.ConfigError(
                    f"policy_widening_forbidden: network.gateway_bindings.{bind_key}='direct' violates system policy"
                )
    if net:
        merged["network"] = net

    # Validate project-level routing bindings against locked network.* policy and System floors
    projects_raw = merged.get("projects")
    sys_local_models_floor = sys_net.get("allow_local_models") is False
    if isinstance(projects_raw, dict):
        for alias, proj in projects_raw.items():
            if not isinstance(proj, dict):
                continue
            proj_gw = proj.get("gateway")
            proj_requests_direct = isinstance(proj_gw, str) and proj_gw.strip().lower() == "direct"
            if (
                ("network.route" in locks or sys_route_floor)
                and net.get("route") in {"gateway", "proxy"}
                and proj_requests_direct
            ):
                raise config.ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.gateway='direct' violates system "
                    f"network.route={net.get('route')!r}"
                )
            if sys_sensitive_floor and proj_requests_direct:
                raise config.ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.gateway='direct' violates system "
                    "network.sensitive_egress=true"
                )
            if (
                "network.gateway" in locks
                and net.get("gateway") is not None
                and proj.get("gateway") is not None
                and proj.get("gateway") != net.get("gateway")
            ):
                raise config.ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.gateway conflicts with locked network.gateway"
                )
            if (
                ("network.allow_local_models" in locks or sys_local_models_floor)
                and net.get("allow_local_models") is False
                and isinstance(proj.get("backend"), str)
                and proj["backend"].startswith("local:")
            ):
                raise config.ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.backend violates system network.allow_local_models=false"
                )

    # Leaf-level permissions.* locks, false_wins, and hardened destructive-bypass ban
    sys_perms = system.get("permissions", {})
    for key in locks:
        if key.startswith("permissions.") and key.split(".", 1)[1] not in sys_perms:
            raise config.ConfigError(f"system_permissions_lock_missing_value: {key}")
    user_perms_raw = user.get("permissions", {})
    if user_perms_raw is not None and not isinstance(user_perms_raw, dict):
        raise config.ConfigError("permissions_config_invalid")
    user_perms = dict(user_perms_raw or {})
    perms = dict(user_perms)
    for leaf, sys_val in sys_perms.items():
        lock_key = f"permissions.{leaf}"
        if leaf in {"allow_destructive_bypass", "allow_destructive_bypass_in_sandbox"}:
            user_bool = user_perms.get(leaf, False)
            if not isinstance(user_bool, bool):
                raise config.ConfigError(f"permissions_config_invalid: {lock_key} must be an explicit boolean")
            if lock_key in locks and sys_val is False and user_bool is True:
                raise config.ConfigError(
                    f"policy_widening_forbidden: {lock_key} is locked to false by system policy"
                )
            # Strict false_wins intersection across locked and unlocked System/user layers.
            perms[leaf] = bool(sys_val) and bool(user_bool)
        elif lock_key in locks:
            perms[leaf] = sys_val
        else:
            perms.setdefault(leaf, sys_val)
    if (
        "permissions.allow_destructive_bypass_in_sandbox" in locks
        and sys_perms.get("allow_destructive_bypass_in_sandbox") is False
    ):
        user_sb_check = requested.get("sandbox")
        if isinstance(user_sb_check, dict):
            for prof_name, sb_entry in user_sb_check.items():
                if isinstance(sb_entry, dict) and sb_entry.get("allow_destructive_bypass_in_sandbox") is True:
                    raise config.ConfigError(
                        f"policy_widening_forbidden: environments.sandbox.{prof_name}."
                        "allow_destructive_bypass_in_sandbox=true violates locked "
                        "permissions.allow_destructive_bypass_in_sandbox=false"
                    )
    if eff_posture == "hardened":
        if perms.get("allow_destructive_bypass_in_sandbox") is True:
            raise config.ConfigError(
                "destructive_bypass_forbidden_in_hardened: permissions.allow_destructive_bypass_in_sandbox=true "
                "is forbidden in hardened posture"
            )
        if "allow_destructive_bypass_in_sandbox" in perms:
            perms["allow_destructive_bypass_in_sandbox"] = False
        eff_sb_map = env.get("sandbox")
        if isinstance(eff_sb_map, dict):
            for prof_name, sb_entry in eff_sb_map.items():
                if isinstance(sb_entry, dict) and sb_entry.get("allow_destructive_bypass_in_sandbox") is True:
                    raise config.ConfigError(
                        f"destructive_bypass_forbidden_in_hardened: environments.sandbox.{prof_name}."
                        "allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
                    )
    if perms:
        merged["permissions"] = perms

    # Project-level sandbox checks against System environments.sandbox, permissions, and hardened posture
    sys_sb_all_map = nested.get("sandbox") if isinstance(nested.get("sandbox"), dict) else {}
    if isinstance(projects_raw, dict):
        projects_copy = dict(projects_raw)
        projects_mutated = False
        for alias, proj in projects_raw.items():
            if not isinstance(proj, dict):
                continue
            proj_sb = proj.get("sandbox")
            if not isinstance(proj_sb, dict):
                continue
            if eff_posture == "hardened" and proj_sb.get("allow_destructive_bypass_in_sandbox") is True:
                raise config.ConfigError(
                    f"destructive_bypass_forbidden_in_hardened: projects.{alias}.sandbox."
                    "allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
                )
            if (
                "permissions.allow_destructive_bypass_in_sandbox" in locks
                and sys_perms.get("allow_destructive_bypass_in_sandbox") is False
                and proj_sb.get("allow_destructive_bypass_in_sandbox") is True
            ):
                raise config.ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.sandbox.allow_destructive_bypass_in_sandbox=true "
                    "violates locked permissions.allow_destructive_bypass_in_sandbox=false"
                )
            default_prof = proj.get("default_profile")
            matched_sys_sb = (
                _lookup_profile_ci(sys_sb_all_map, root_profile_name(default_prof))
                if isinstance(default_prof, str)
                else None
            )
            if matched_sys_sb is not None:
                sys_sb_key, sys_sb_val = matched_sys_sb
                sb_locked = ("environments.sandbox" in locks) or (
                    sys_sb_key.casefold() in per_profile_sandbox_locks
                )
                proj_copy = dict(proj)
                proj_copy["sandbox"] = _check_sandbox_monotone(
                    proj_sb,
                    sys_sb_val,
                    context=f"projects.{alias}.sandbox",
                    locked=sb_locked,
                    preserve_omitted=True,
                )
                projects_copy[alias] = proj_copy
                projects_mutated = True
            elif "environments.sandbox" in locks and proj_sb.get("allow_destructive_bypass_in_sandbox") is True:
                raise config.ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.sandbox.allow_destructive_bypass_in_sandbox=true "
                    "widens locked environments.sandbox"
                )
        if projects_mutated:
            merged["projects"] = projects_copy

    # Leaf-level security.* locks and monotone min_custody_tier floor
    sys_sec = system.get("security", {})
    for key in locks:
        if key.startswith("security.") and key.split(".", 1)[1] not in sys_sec:
            raise config.ConfigError(f"system_security_lock_missing_value: {key}")
    user_sec_raw = user.get("security", {})
    if user_sec_raw is not None and not isinstance(user_sec_raw, dict):
        raise config.ConfigError("security_config_invalid")
    user_sec = dict(user_sec_raw or {})
    sec = dict(user_sec)
    if "min_custody_tier" in sys_sec:
        sys_tier = sys_sec["min_custody_tier"]
        user_tier_present = "min_custody_tier" in user_sec
        user_tier = user_sec.get("min_custody_tier")
        if "security.min_custody_tier" in locks:
            if sys_tier is not None:
                if user_tier_present and (
                    user_tier is None
                    or _CUSTODY_TIER_ORDER.get(str(user_tier), 0) < _CUSTODY_TIER_ORDER.get(str(sys_tier), 0)
                ):
                    raise config.ConfigError(
                        f"policy_widening_forbidden: security.min_custody_tier={user_tier!r} "
                        f"weakens locked system policy {sys_tier!r}"
                    )
                if user_tier is not None and _CUSTODY_TIER_ORDER.get(str(user_tier), 0) > _CUSTODY_TIER_ORDER.get(str(sys_tier), 0):
                    sec["min_custody_tier"] = user_tier
                else:
                    sec["min_custody_tier"] = sys_tier
            else:
                sec.setdefault("min_custody_tier", sys_tier)
        elif sys_tier is not None:
            if user_tier is not None and _CUSTODY_TIER_ORDER.get(str(user_tier), 0) < _CUSTODY_TIER_ORDER.get(str(sys_tier), 0):
                raise config.ConfigError(
                    f"policy_widening_forbidden: security.min_custody_tier={user_tier!r} "
                    f"weakens system policy floor {sys_tier!r}"
                )
            if user_tier is None:
                sec["min_custody_tier"] = sys_tier
    if sec:
        merged["security"] = sec

    # Leaf-level sandbox.* locks and monotone required_for_bypass floor
    sys_sb_pol = system.get("sandbox", {})
    for key in locks:
        if key.startswith("sandbox.") and key.split(".", 1)[1] not in sys_sb_pol:
            raise config.ConfigError(f"system_sandbox_lock_missing_value: {key}")
    user_sb_pol_raw = user.get("sandbox", {})
    if user_sb_pol_raw is not None and not isinstance(user_sb_pol_raw, dict):
        raise config.ConfigError("sandbox_config_invalid")
    user_sb_pol = dict(user_sb_pol_raw or {})
    sb_pol = dict(user_sb_pol)
    if "required_for_bypass" in user_sb_pol and not isinstance(user_sb_pol["required_for_bypass"], bool):
        raise config.ConfigError("sandbox_config_invalid: sandbox.required_for_bypass must be a boolean")
    if "required_for_bypass" in sys_sb_pol:
        sys_req = sys_sb_pol["required_for_bypass"]
        if not isinstance(sys_req, bool):
            raise config.ConfigError("system_config_invalid: sandbox.required_for_bypass must be a boolean")
        user_req = user_sb_pol.get("required_for_bypass")
        if sys_req is True:
            if user_req is False:
                raise config.ConfigError(
                    "policy_widening_forbidden: sandbox.required_for_bypass=false violates system policy "
                    "sandbox.required_for_bypass=true"
                )
            sb_pol["required_for_bypass"] = True
        elif "sandbox.required_for_bypass" in locks:
            sb_pol["required_for_bypass"] = True if user_req is True else sys_req
        else:
            sb_pol.setdefault("required_for_bypass", sys_req)
    if sb_pol:
        merged["sandbox"] = sb_pol

    # Leaf-level defaults.* locks and defaults
    sys_defs = system.get("defaults", {})
    for key in locks:
        if key.startswith("defaults.") and key.split(".", 1)[1] not in sys_defs:
            raise config.ConfigError(f"system_defaults_lock_missing_value: {key}")
    user_defs_raw = user.get("defaults", {})
    if user_defs_raw is not None and not isinstance(user_defs_raw, dict):
        raise config.ConfigError("defaults_config_invalid")
    user_defs = dict(user_defs_raw or {})
    defs = dict(user_defs)
    for leaf, sys_val in sys_defs.items():
        lock_key = f"defaults.{leaf}"
        if lock_key in locks:
            if leaf in user_defs and user_defs[leaf] != sys_val:
                raise config.ConfigError(
                    f"policy_widening_forbidden: {lock_key} is locked to {sys_val!r} by system policy"
                )
            defs[leaf] = sys_val
        else:
            defs.setdefault(leaf, sys_val)
    if defs:
        merged["defaults"] = defs
    if "defaults.harness" in locks and isinstance(projects_raw, dict):
        locked_harness = _canonical_harness_value(sys_defs.get("harness"))
        for alias, proj in projects_raw.items():
            if not isinstance(proj, dict):
                continue
            proj_harness = proj.get("default_harness")
            if proj_harness is not None and _canonical_harness_value(proj_harness) != locked_harness:
                raise config.ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.default_harness={proj_harness!r} violates locked "
                    f"defaults.harness={sys_defs.get('harness')!r}"
                )

    # Top-level catalogs lock and merge (System Policy always wins; user cannot redefine System catalog names)
    if "catalogs" in locks and "catalogs" not in system:
        raise config.ConfigError("system_catalogs_lock_missing_value")
    if "catalogs" in system:
        sys_cats = system["catalogs"]
        user_cats = user.get("catalogs", {})
        if user_cats is not None and not isinstance(user_cats, dict):
            raise config.ConfigError("catalog_config_invalid")
        sys_cat_names_lower = {str(name).lower() for name in sys_cats}
        if "catalogs" in locks:
            if user_cats:
                colliding = sorted(
                    name
                    for name in user_cats
                    if isinstance(name, str) and (name in sys_cats or name.lower() in sys_cat_names_lower)
                )
                detail = (
                    f"catalogs.{colliding[0]} is defined by system policy"
                    if colliding
                    else "user catalogs are not permitted"
                )
                raise config.ConfigError(f"policy_widening_forbidden: catalogs is locked by system policy; {detail}")
            merged["catalogs"] = dict(sys_cats)
        else:
            user_cats_dict = dict(user_cats or {})
            colliding = sorted(
                name
                for name in user_cats_dict
                if isinstance(name, str) and (name in sys_cats or name.lower() in sys_cat_names_lower)
            )
            if colliding:
                raise config.ConfigError(
                    f"policy_widening_forbidden: catalogs.{colliding[0]} is defined by system policy and cannot be "
                    "redefined in the user config"
                )
            merged["catalogs"] = {**user_cats_dict, **sys_cats}

    return merged


def register_config(subparsers: Any) -> None:
    parser = subparsers.add_parser("config", help="Inspect or update machine environment settings")
    actions = parser.add_subparsers(dest="config_action", required=True)
    actions.add_parser("get")
    put = actions.add_parser("set")
    put.add_argument("name")
    put.add_argument("value", help="JSON value")
    check = actions.add_parser("validate")
    check.add_argument(
        "schema",
        choices=[
            "manager-config-v2",
            "manager-config-v3",
            "manager-config-v10",
            "manager-config-v11",
            "system-config-v2",
            "system-config-v3",
            "system-config-v4",
            "launch-defaults-v2",
        ],
    )
    check.add_argument("file", type=Path)
    parser.set_defaults(agent_handler=_config_action)


def _config_action(args: Any) -> int:
    if args.config_action == "validate":
        validate_wire(args.schema, protocol_json.loads(protocol_json.read_bytes(args.file)))
    elif args.config_action == "set":
        key, *names = args.name.split(".")
        if not names:
            set_knob(key, protocol_json.loads(args.value))
        else:
            from copy import deepcopy
            from .identifiers import is_valid_identifier
            if not all(is_valid_identifier(v) for v in names):
                raise config.ConfigError("environment_knob_invalid")
            path = config.config_path()
            _check_config_path_safe(path)
            if key not in {"permissions", "sandbox", "allow_slot_cloning"} and "environments." + key in system_locks():
                raise config.ConfigError("environment_knob_locked")
            try:
                val = protocol_json.loads(args.value)
            except protocol_json.ProtocolJSONError:
                val = args.value
            def _merged_nested() -> dict[str, Any]:
                user_envs: dict[str, Any] = {}
                if not config.config_file_missing(path):
                    loaded = protocol_json.loads(protocol_json.read_bytes(path, follow_symlinks=False))
                    if isinstance(loaded, dict) and isinstance(loaded.get("environments"), dict):
                        user_envs = loaded["environments"]
                raw_knob = user_envs.get(key, {})
                values = deepcopy(raw_knob) if isinstance(raw_knob, dict) else {}
                target = values
                for part in names[:-1]:
                    nxt = target.setdefault(part, {})
                    if not isinstance(nxt, dict):
                        raise config.ConfigError("environment_knob_invalid")
                    target = nxt
                target[names[-1]] = val
                return values
            plan_knob(key, _merged_nested())
            with ManagerHomeLock(path.parent):
                set_knob(key, _merged_nested(), locked=True)
    else:
        print(json.dumps(config.load_config(quiet=True).environments, sort_keys=True))
    return 0
