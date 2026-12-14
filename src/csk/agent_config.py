"""Machine profile settings and local-only validation of pinned wire schemas."""
from __future__ import annotations

import errno
import json
import os
import tempfile
from collections.abc import Mapping
from contextlib import nullcontext
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import config, protocol_json
from .locking import ManagerHomeLock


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


def system_locks() -> set[str]:
    path = config.system_config_path()
    try:
        raw = protocol_json.loads(config.read_system_config_bytes(path))
    except FileNotFoundError:
        return set()
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise config.ConfigError(f"system_config_untrusted: System config must not be a symlink: {path}") from exc
        raise config.ConfigError("system_config_invalid") from exc
    except protocol_json.ProtocolJSONError as exc:
        raise config.ConfigError("system_config_invalid") from exc
    if not isinstance(raw, dict):
        raise config.ConfigError("system_config_invalid")
    locked = raw.get("locked", [])
    if not isinstance(locked, list) or not all(isinstance(item, str) for item in locked):
        raise config.ConfigError("system_config_invalid")
    return set(locked)


def is_profile_permissions_locked_native(
    profile: str | None = None,
    effective_cfg: config.GlobalConfig | None = None,
) -> bool:
    """Return True whenever system policy locks environments.permissions to native."""
    del profile, effective_cfg
    return "environments.permissions" in system_locks()


def is_destructive_bypass_locked_false(
    effective_cfg: config.GlobalConfig | None = None,
) -> bool:
    """Return True if system policy locks permissions.allow_destructive_bypass to False."""
    if "permissions.allow_destructive_bypass" not in system_locks():
        return False
    cfg = config.load_config(quiet=True) if effective_cfg is None else effective_cfg
    return not cfg.permissions.allow_destructive_bypass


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
    if "environments." + name in system_locks():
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
    revision = {"credential_store": 5, "credential_source": 6}.get(name, 2)
    document["schema_version"] = max(previous, revision)
    document.setdefault("environments", {})[name] = value
    config.parse_config(document, path)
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


def merge_system(system: dict[str, Any], user: dict[str, Any], path: Path, quiet: bool) -> dict[str, Any]:
    sys_schema = system["schema_version"]
    validate_wire(f"system-config-v{sys_schema}", system)
    locks = set(system.get("locked", []))
    nested = system.get("environments", {})
    _extended_sections = {"locked", "schema_version", "security_posture", "environments", "network", "catalogs", "defaults", "permissions"}
    base = {k: v for k, v in system.items() if k not in _extended_sections}
    base["schema_version"] = 1
    base["locked"] = sorted(locks.intersection(config.LOCKABLE_KEYS))
    merged = config._apply_system_config(base, user, path, quiet=quiet)
    # Network, catalog, defaults, and permissions policy exists only in system schema 3+.
    needs_v10 = sys_schema >= 3
    merged["schema_version"] = max(10 if needs_v10 else 2, user["schema_version"])
    requested = user.get("environments", {})
    if not isinstance(requested, dict) or (user.get("schema_version") == 1 and "environments" in user):
        raise config.ConfigError("environment_config_invalid")
    env = dict(requested)
    for key in locks:
        if key.startswith("environments.") and key.split(".", 1)[1] not in nested:
            raise config.ConfigError("system_environment_lock_missing_value")
    for key, value in nested.items():
        if "environments." + key in locks:
            if key == "isolation":
                for profile, modes in value.items():
                    explicit = requested.get(key, {}).get(profile, {})
                    if any(explicit.get(e) == "shared" and mode == "isolated" for e, mode in modes.items()):
                        raise config.ConfigError("environment_isolation_lock_conflict")
            if key == "permissions":
                user_permissions = requested.get(key, {})
                if isinstance(user_permissions, dict) and any(
                    mode != "native" for mode in user_permissions.values()
                ):
                    raise config.ConfigError(
                        "policy_widening_forbidden: environments.permissions is locked to native by system policy"
                    )
            if key == "source_signers":
                value = {**env.get(key, {}), **value}
            env[key] = value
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
    # System gateway IDs, top-level aliases, and inline aliases form one reserved namespace.
    reserved_gateway_names = {str(name).lower() for name in (*sys_gateways, *sys_aliases)}
    for gw_entry in sys_gateways.values():
        if isinstance(gw_entry, dict):
            inline_aliases = gw_entry.get("aliases")
            if isinstance(inline_aliases, list):
                for item in inline_aliases:
                    if isinstance(item, str) and item:
                        reserved_gateway_names.add(item.lower())
    for leaf, sys_val in sys_net.items():
        lock_key = f"network.{leaf}"
        if leaf in {"gateways", "gateway_aliases"}:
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
                if leaf in {"route", "gateway"} and uval != sys_val:
                    raise config.ConfigError(
                        f"policy_widening_forbidden: {lock_key} is locked to {sys_val!r} by system policy"
                    )
                if leaf in _SET_VALUED_NETWORK_LEAVES:
                    net[leaf] = _intersect_locked_set_leaf(leaf, uval, sys_val, posture=eff_posture)
                    continue
                if leaf == "sensitive_egress" and sys_val is True and uval is False:
                    raise config.ConfigError(
                        "policy_widening_forbidden: network.sensitive_egress is locked to true by system policy"
                    )
                if leaf == "allow_local_models" and sys_val is False and uval is True:
                    raise config.ConfigError(
                        "policy_widening_forbidden: network.allow_local_models is locked to false by system policy"
                    )
                if leaf == "allow_gateway_templates" and sys_val is False and uval is True:
                    raise config.ConfigError(
                        "policy_widening_forbidden: network.allow_gateway_templates is locked to false by system policy"
                    )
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
        elif leaf == "sensitive_egress" and sys_val is True:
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
    # Names the user defines must not shadow System gateways through the other namespace.
    for leaf in ("gateways", "gateway_aliases"):
        if leaf in sys_net:
            continue
        user_names = user_net.get(leaf)
        if isinstance(user_names, dict):
            shadowing = sorted(n for n in user_names if isinstance(n, str) and n.lower() in reserved_gateway_names)
            if shadowing:
                raise config.ConfigError(
                    f"policy_widening_forbidden: network.{leaf}.{shadowing[0]} shadows a gateway defined by "
                    "system policy"
                )
            if leaf == "gateways":
                inline_shadowing = _gateway_inline_alias_collisions(user_names, reserved_gateway_names)
                if inline_shadowing:
                    raise config.ConfigError(
                        f"policy_widening_forbidden: network.gateways inline alias {inline_shadowing[0]!r} shadows "
                        "a gateway defined by system policy"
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

    # Leaf-level permissions.* locks and defaults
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
        if lock_key in locks:
            if leaf == "allow_destructive_bypass" and sys_val is False and user_perms.get(leaf) is True:
                raise config.ConfigError(
                    "policy_widening_forbidden: permissions.allow_destructive_bypass is locked to false by system policy"
                )
            perms[leaf] = sys_val
        elif leaf == "allow_destructive_bypass" and sys_val is False:
            # false_wins: a System floor of false is never raised by the user layer.
            perms[leaf] = False
        else:
            perms.setdefault(leaf, sys_val)
    if perms:
        merged["permissions"] = perms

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
            "system-config-v2",
            "system-config-v3",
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
            if "environments." + key in system_locks():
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
