"""Unified top-level ``csk config get|set|unset|effective`` operations."""
from __future__ import annotations

from copy import deepcopy
import errno
import json
from pathlib import Path
from typing import Any

from . import agent_config, config, launch_defaults, protocol_json, status
from .identifiers import is_valid_identifier
from .locking import GlobalLock, ManagerHomeLock
from .terminal import terminal_text

KNOWN_ENV_KNOBS = frozenset(
    {
        "current_profile",
        "scoped_current",
        "require_current_profile",
        "isolation",
        "permissions",
        "sandbox",
        "allow_slot_cloning",
        "backup_retention",
        "overlays",
        "overlays_allowed",
        "overlay_default_weight",
        "credential_store",
        "credential_source",
        "in_place_mode",
        "provider_directories",
        "require_source_signers",
        "source_signers",
        "transitive_system_modules",
        "system_module_waivers",
        "secret_material_waivers",
        "mcp_package_allowlist",
        "passable_env_names",
        "precedence",
        "targets",
        "xdg_seed_allowlist",
        "system_prompt_files",
        "shadow_acknowledged",
        "forms",
    }
)
_PROFILE_KEYED_ENV_KNOBS = frozenset(
    {
        "permissions",
        "sandbox",
        "isolation",
        "credential_store",
        "credential_source",
    }
)

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "skills_root",
        "preferred_locale",
        "default_agents",
        "adapter_mode",
        "worktree_alias_pattern",
        "security_posture",
        "allowed_sources",
        "disable_builtin_registries",
        "audit",
        "builds",
        "git",
        "environments",
        "projects",
        "network",
        "catalogs",
        "defaults",
        "permissions",
        "security",
        "sandbox",
    }
)

_SET_TOP_SCALAR_KEYS = frozenset(
    {
        "skills_root",
        "preferred_locale",
        "default_agents",
        "adapter_mode",
        "worktree_alias_pattern",
        "security_posture",
        "allowed_sources",
        "disable_builtin_registries",
    }
)

_SET_AUDIT_KEYS = frozenset(
    {
        "enabled",
        "mode",
        "fail_on",
        "backend",
        "model",
        "allow_cloud",
        "registry_policy",
        "max_request_bytes",
        "snapshot_max_age_seconds",
        "snapshot_clock_skew_seconds",
        "cache_ttl_seconds",
        "offline_grace_seconds",
    }
)

_SET_BUILDS_KEYS = frozenset({"go_future_families"})
_SET_GIT_KEYS = frozenset({"https_ca_bundle"})
_SET_NETWORK_KEYS = frozenset(
    {
        "route",
        "gateway",
        "sensitive_egress",
        "allow_local_models",
        "allowed_model_fetchers",
        "allowed_model_hosts",
        "allowed_gateway_origins",
        "local_file_allowed_roots",
        "allow_gateway_templates",
        "internal_no_proxy_suffixes",
    }
)
_SET_DEFAULTS_KEYS = frozenset({"harness"})
_SET_PERMISSIONS_KEYS = frozenset({"allow_destructive_bypass", "allow_destructive_bypass_in_sandbox"})
_SET_SECURITY_KEYS = frozenset({"min_custody_tier"})
_SET_SANDBOX_KEYS = frozenset({"required_for_bypass"})
_SET_PROJECT_SANDBOX_KEYS = frozenset({"enabled", "workspace_isolation", "allow_destructive_bypass_in_sandbox"})
_NULLABLE_KEYS = frozenset(
    {
        "preferred_locale",
        "audit.model",
        "git.https_ca_bundle",
        "network.route",
        "network.gateway",
        "network.allow_local_models",
        "network.allow_gateway_templates",
        "network.allowed_gateway_origins",
        "network.allowed_model_hosts",
        "defaults.harness",
        "security.min_custody_tier",
    }
)
_CSV_LIST_KEYS = frozenset(
    {
        "default_agents",
        "allowed_sources",
        "network.allowed_model_fetchers",
        "network.allowed_model_hosts",
        "network.allowed_gateway_origins",
        "network.local_file_allowed_roots",
        "network.internal_no_proxy_suffixes",
    }
)
_LAUNCH_DEFAULTS_SCALAR_FIELDS = frozenset(
    {"args", "permissions", "allow_destructive_bypass", "model", "effort"}
)

_FORBIDDEN_KEY_FRAGMENTS = ("token", "secret", "password", "build_ssh", "build_https")


def _check_parent_safe(path: Path) -> None:
    if path.parent.is_symlink():
        raise config.ConfigError("config_path_unsafe")


def _check_path_safe(path: Path) -> None:
    if path.is_symlink():
        raise config.ConfigError("config_path_unsafe")
    _check_parent_safe(path)


def _read_raw_bytes(path: Path) -> bytes | None:
    if config.config_file_missing(path):
        return None
    return protocol_json.read_bytes(path, follow_symlinks=False)


def _read_raw_doc(path: Path) -> dict[str, Any] | None:
    raw = _read_raw_bytes(path)
    if raw is None:
        return None
    loaded = protocol_json.loads(raw)
    return dict(loaded) if isinstance(loaded, dict) else None


def _read_system_doc() -> dict[str, Any] | None:
    path = config.system_config_path()
    try:
        raw = config.read_system_config_bytes(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise config.ConfigError(f"system_config_untrusted: System config must not be a symlink: {path}") from exc
        raise config.ConfigError(f"Cannot read system config {path}: {exc}") from exc
    loaded = protocol_json.loads(raw)
    return dict(loaded) if isinstance(loaded, dict) else None


def _effective_mapping(cfg: config.GlobalConfig) -> dict[str, Any]:
    return {
        "schema_version": cfg.schema_version,
        "skills_root": str(cfg.skills_root),
        "preferred_locale": cfg.preferred_locale,
        "default_agents": list(cfg.default_agents),
        "adapter_mode": cfg.adapter_mode,
        "worktree_alias_pattern": cfg.worktree_alias_pattern,
        "security_posture": cfg.security_posture,
        "allowed_sources": list(cfg.allowed_sources),
        "disable_builtin_registries": cfg.disable_builtin_registries,
        "audit": {
            "enabled": cfg.audit.enabled,
            "mode": cfg.audit.mode,
            "fail_on": cfg.audit.fail_on,
            "backend": cfg.audit.backend,
            "model": cfg.audit.model,
            "allow_cloud": cfg.audit.allow_cloud,
            "registry_policy": cfg.audit.registry_policy,
            "max_request_bytes": cfg.audit.max_request_bytes,
            "snapshot_max_age_seconds": cfg.audit.snapshot_max_age_seconds,
            "snapshot_clock_skew_seconds": cfg.audit.snapshot_clock_skew_seconds,
            "cache_ttl_seconds": cfg.audit.cache_ttl_seconds,
            "offline_grace_seconds": cfg.audit.offline_grace_seconds,
        },
        "builds": {
            "go_future_families": cfg.builds.go_future_families,
        },
        "git": {
            "https_ca_bundle": cfg.git.https_ca_bundle,
        },
        "network": {
            "route": cfg.network.route,
            "gateway": cfg.network.gateway,
            "allowed_gateway_origins": (
                None if cfg.network.allowed_gateway_origins is None else list(cfg.network.allowed_gateway_origins)
            ),
            "sensitive_egress": cfg.network.sensitive_egress,
            "allow_local_models": cfg.network.allow_local_models,
            "allowed_model_fetchers": list(cfg.network.allowed_model_fetchers),
            "allowed_model_hosts": (
                None if cfg.network.allowed_model_hosts is None else list(cfg.network.allowed_model_hosts)
            ),
            "local_file_allowed_roots": list(cfg.network.local_file_allowed_roots),
            "allow_gateway_templates": cfg.network.allow_gateway_templates,
            "internal_no_proxy_suffixes": list(cfg.network.internal_no_proxy_suffixes),
            "chains": {cid: chain.to_dict() for cid, chain in sorted(cfg.network.chains.items())},
        },
        "catalogs": deepcopy(cfg.catalogs),
        "defaults": {
            "harness": cfg.defaults.harness,
        },
        "permissions": {
            "allow_destructive_bypass": cfg.permissions.allow_destructive_bypass,
            "allow_destructive_bypass_in_sandbox": cfg.permissions.allow_destructive_bypass_in_sandbox,
        },
        "security": {
            "min_custody_tier": cfg.security_min_custody_tier,
        },
        "sandbox": {
            "required_for_bypass": cfg.sandbox_required_for_bypass,
        },
        "environments": deepcopy(cfg.environments),
        "projects": {
            alias: {
                "path": str(proj.path),
                "agents": list(proj.agents),
                **({"default_profile": proj.default_profile} if proj.default_profile is not None else {}),
                **({"default_harness": proj.default_harness} if proj.default_harness is not None else {}),
                **({"gateway": proj.gateway} if proj.gateway is not None else {}),
                **({"backend": proj.backend} if proj.backend is not None else {}),
                **({"sandbox": proj.sandbox.to_dict()} if proj.sandbox is not None else {}),
            }
            for alias, proj in sorted(cfg.projects.items())
        },
    }


def _provenance_for_key(
    key: str,
    user_doc: dict[str, Any] | None,
    system_doc: dict[str, Any] | None,
) -> str:
    raw_locks = system_doc.get("locked", []) if isinstance(system_doc, dict) else []
    locks = set(raw_locks) if isinstance(raw_locks, list) else set()
    locks_folded = {item.casefold() for item in locks if isinstance(item, str)}
    parts = key.split(".")
    top = parts[0]
    if (
        key in locks
        or top in locks
        or (
            top in {"environments", "network", "defaults", "permissions", "security", "sandbox"}
            and len(parts) >= 2
            and f"{top}.{parts[1]}" in locks
        )
        or (
            top == "environments"
            and len(parts) >= 3
            and parts[1] in {"permissions", "sandbox"}
            and f"environments.{parts[1]}.{parts[2]}".casefold() in locks_folded
        )
    ):
        return "lock"
    if _nested_has(user_doc, parts):
        return "user"
    if (
        top == "environments"
        and len(parts) >= 3
        and parts[1] in _PROFILE_KEYED_ENV_KNOBS
        and _nested_has_profile_ci(user_doc, parts)
    ):
        return "user"
    # Non-merged object sections: if user defines the parent object, unlocked system
    # keys inside that section are shadowed rather than merged.
    if top in {"audit", "builds", "git"} and len(parts) >= 2 and _nested_has(user_doc, [top]):
        return "default"
    if (
        top == "environments"
        and len(parts) >= 3
        and parts[1] not in {"permissions", "sandbox"}
        and _nested_has(user_doc, ["environments", parts[1]])
    ):
        return "default"
    if _nested_has(system_doc, parts):
        return "system"
    if (
        top == "environments"
        and len(parts) >= 3
        and parts[1] in _PROFILE_KEYED_ENV_KNOBS
        and _nested_has_profile_ci(system_doc, parts)
    ):
        return "system"
    return "default"


def _nested_has(doc: dict[str, Any] | None, parts: list[str]) -> bool:
    if doc is None:
        return False
    cur: Any = doc
    for part in parts:
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    return True


def _nested_has_profile_ci(doc: dict[str, Any] | None, parts: list[str]) -> bool:
    if doc is None or len(parts) < 3:
        return False
    cur: Any = doc
    for idx, part in enumerate(parts):
        if not isinstance(cur, dict):
            return False
        if idx == 2:
            matched = agent_config._lookup_profile_ci(cur, part)
            if matched is None:
                return False
            cur = matched[1]
        else:
            if part not in cur:
                return False
            cur = cur[part]
    return True


def _canonical_key(raw_key: str) -> str:
    if not raw_key or any(part == "" for part in raw_key.split(".")):
        raise ValueError("config_key_unknown")
    parts = raw_key.split(".")
    if parts[0] == "permissions" and (len(parts) == 1 or parts[1] not in _SET_PERMISSIONS_KEYS):
        return "environments." + raw_key
    if parts[0] in KNOWN_ENV_KNOBS and parts[0] not in _TOP_LEVEL_KEYS:
        return "environments." + raw_key
    return raw_key


def _parse_cli_value(key: str, raw_value: str) -> Any:
    if key == "audit.backend" and raw_value.strip() == "null":
        return "null"
    try:
        parsed = protocol_json.loads(raw_value)
    except protocol_json.ProtocolJSONError:
        parsed = raw_value
    if key in _CSV_LIST_KEYS and isinstance(parsed, str):
        return [item.strip() for item in parsed.split(",") if item.strip()]
    return parsed


def _parse_env_cli_string(raw_value: str) -> str:
    """Parse an environment variable value for launch-defaults (always returns str)."""
    stripped = raw_value.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        try:
            decoded = protocol_json.loads(stripped)
        except protocol_json.ProtocolJSONError:
            return raw_value
        if isinstance(decoded, str):
            return decoded
    return raw_value


def _parse_launch_defaults_key(parts: list[str]) -> tuple[str, str | None, str, str, str | None] | None:
    """Parse a dotted key targeting ~/.cocoaskills/launch-defaults.json, or return None."""
    if len(parts) >= 2 and parts[0] == "defaults" and parts[1] == "launch":
        if len(parts) == 5 and parts[3] == "env":
            harness = launch_defaults.normalize_harness_id(parts[2])
            return ("defaults", None, harness, "env", parts[4])
        if len(parts) == 4 and parts[3] in _LAUNCH_DEFAULTS_SCALAR_FIELDS:
            harness = launch_defaults.normalize_harness_id(parts[2])
            return ("defaults", None, harness, parts[3], None)
        raise ValueError("config_key_unknown")
    if len(parts) >= 4 and parts[0] == "environments" and parts[1] == "profiles" and parts[3] == "launch_defaults":
        profile = parts[2]
        if not is_valid_identifier(profile):
            raise config.ConfigError("environment_knob_invalid")
        if len(parts) == 7 and parts[5] == "env":
            harness = launch_defaults.normalize_harness_id(parts[4])
            return ("profiles", profile, harness, "env", parts[6])
        if len(parts) == 6 and parts[5] in _LAUNCH_DEFAULTS_SCALAR_FIELDS:
            harness = launch_defaults.normalize_harness_id(parts[4])
            return ("profiles", profile, harness, parts[5], None)
        raise ValueError("config_key_unknown")
    if len(parts) >= 3 and parts[0] == "projects" and parts[2] == "launch_defaults":
        project_id = parts[1]
        if not is_valid_identifier(project_id):
            raise config.ConfigError("environment_knob_invalid")
        if len(parts) == 6 and parts[4] == "env":
            harness = launch_defaults.normalize_harness_id(parts[3])
            return ("projects", project_id, harness, "env", parts[5])
        if len(parts) == 5 and parts[4] in _LAUNCH_DEFAULTS_SCALAR_FIELDS:
            harness = launch_defaults.normalize_harness_id(parts[3])
            return ("projects", project_id, harness, parts[4], None)
        raise ValueError("config_key_unknown")
    return None


def _get_launch_defaults_value(
    key: str,
    parsed_key: tuple[str, str | None, str, str, str | None],
) -> tuple[str, Any, str]:
    scope_kind, scope_name, harness, field_name, env_key = parsed_key
    csk_home = config.config_path().parent
    store = launch_defaults.load_launch_defaults(csk_home)
    if scope_kind == "defaults":
        entry = store.defaults.get(harness)
    elif scope_kind == "profiles":
        assert scope_name is not None
        folded = scope_name.casefold()
        matched_prof = next((v for k, v in store.profiles.items() if k.casefold() == folded), {})
        entry = matched_prof.get(harness)
    else:
        assert scope_name is not None
        entry = store.projects.get(scope_name, {}).get(harness)
    if entry is None:
        raise ValueError("config_key_not_found")
    if field_name == "env":
        assert env_key is not None
        matched_env = next((k for k in entry.env if k.upper() == env_key.upper()), None)
        if matched_env is None:
            raise ValueError("config_key_not_found")
        return key, entry.env[matched_env], "user"
    if field_name == "args":
        if not entry.args:
            raise ValueError("config_key_not_found")
        return key, list(entry.args), "user"
    val = getattr(entry, field_name)
    if val is None:
        raise ValueError("config_key_not_found")
    return key, val, "user"


def _set_launch_defaults_value(
    key: str,
    parsed_key: tuple[str, str | None, str, str, str | None],
    raw_value: str,
) -> tuple[str, Any]:
    scope_kind, scope_name, harness, field_name, env_key = parsed_key
    path = config.config_path()
    csk_home = path.parent
    _check_path_safe(path)
    # Pre-validate store path and existing file before taking ManagerHomeLock.
    launch_defaults.load_launch_defaults(csk_home)
    profile_arg = scope_name if scope_kind == "profiles" else None
    project_arg = scope_name if scope_kind == "projects" else None

    if field_name == "env":
        assert env_key is not None
        str_val = _parse_env_cli_string(raw_value)
        validated_key, validated_val = launch_defaults.validate_launch_env_entry(env_key, str_val)
        with ManagerHomeLock(csk_home):
            _check_path_safe(path)
            launch_defaults.set_default_env(
                csk_home,
                harness,
                validated_key,
                validated_val,
                profile=profile_arg,
                project_id=project_arg,
            )
        return key, validated_val

    if field_name == "args":
        try:
            parsed_args = protocol_json.loads(raw_value)
        except protocol_json.ProtocolJSONError as exc:
            raise launch_defaults.LaunchDefaultsError(
                "defaults_config_invalid", "args must be a valid JSON array of strings"
            ) from exc
        validated_args = launch_defaults.validate_launch_args(harness, parsed_args)
        with ManagerHomeLock(csk_home):
            _check_path_safe(path)
            launch_defaults.set_default_args(
                csk_home,
                harness,
                validated_args,
                profile=profile_arg,
                project_id=project_arg,
            )
        return key, list(validated_args)

    if field_name == "permissions":
        normalized_perm = launch_defaults.normalize_permission_value(_parse_env_cli_string(raw_value))
        perm_floor = agent_config.profile_permission_floor(profile_arg)
        if normalized_perm == "bypass" and perm_floor in {"native", "sandboxed_bypass"}:
            raise config.ConfigError(
                f"policy_widening_forbidden: environments.permissions enforces {perm_floor!r} by system policy"
            )
        with ManagerHomeLock(csk_home):
            _check_path_safe(path)
            launch_defaults.set_default_permissions(
                csk_home,
                harness,
                normalized_perm,
                profile=profile_arg,
                project_id=project_arg,
            )
        return key, normalized_perm

    if field_name == "allow_destructive_bypass":
        try:
            parsed_bool = protocol_json.loads(raw_value)
        except protocol_json.ProtocolJSONError as exc:
            raise launch_defaults.LaunchDefaultsError(
                "defaults_config_invalid", "allow_destructive_bypass must be true or false"
            ) from exc
        if not isinstance(parsed_bool, bool):
            raise launch_defaults.LaunchDefaultsError(
                "defaults_config_invalid", "allow_destructive_bypass must be an explicit boolean"
            )
        perm_floor = agent_config.profile_permission_floor(profile_arg)
        if parsed_bool and (
            agent_config.is_destructive_bypass_locked_false()
            or perm_floor in {"native", "sandboxed_bypass"}
        ):
            raise config.ConfigError(
                "policy_widening_forbidden: allow_destructive_bypass is forbidden by system policy"
            )
        if parsed_bool and not config.effective_allow_destructive_bypass(config.load_config(path, quiet=True)):
            # false_wins: the machine/System ceiling must explicitly grant destructive bypass.
            raise config.ConfigError(
                "policy_widening_forbidden: allow_destructive_bypass requires "
                "permissions.allow_destructive_bypass=true in the machine configuration"
            )
        with ManagerHomeLock(csk_home):
            _check_path_safe(path)
            launch_defaults.set_allow_destructive_bypass(
                csk_home,
                harness,
                parsed_bool,
                profile=profile_arg,
                project_id=project_arg,
            )
        return key, parsed_bool

    if field_name == "model":
        str_val = _parse_env_cli_string(raw_value)
        launch_defaults._validate_model_or_effort(str_val, "model")
        with ManagerHomeLock(csk_home):
            _check_path_safe(path)
            saved = launch_defaults.set_default_model(
                csk_home, harness, str_val, profile=profile_arg, project_id=project_arg
            )
        return key, saved

    if field_name == "effort":
        str_val = _parse_env_cli_string(raw_value)
        launch_defaults._validate_model_or_effort(str_val, "effort")
        with ManagerHomeLock(csk_home):
            _check_path_safe(path)
            saved = launch_defaults.set_default_effort(
                csk_home, harness, str_val, profile=profile_arg, project_id=project_arg
            )
        return key, saved

    raise ValueError("config_key_unknown")


def _unset_launch_defaults_value(
    key: str,
    parsed_key: tuple[str, str | None, str, str, str | None],
) -> str:
    scope_kind, scope_name, harness, field_name, env_key = parsed_key
    path = config.config_path()
    csk_home = path.parent
    _check_path_safe(path)
    # Pre-check key presence before acquiring ManagerHomeLock.
    _get_launch_defaults_value(key, parsed_key)
    profile_arg = scope_name if scope_kind == "profiles" else None
    project_arg = scope_name if scope_kind == "projects" else None
    with ManagerHomeLock(csk_home):
        _check_path_safe(path)
        if field_name == "env":
            assert env_key is not None
            removed = launch_defaults.unset_default_env(
                csk_home, harness, env_key, profile=profile_arg, project_id=project_arg
            )
        else:
            removed = launch_defaults.unset_default_field(
                csk_home, harness, field_name, profile=profile_arg, project_id=project_arg
            )
    if not removed:
        raise ValueError("config_key_not_found")
    return key


def get_value(raw_key: str) -> tuple[str, Any, str]:
    """Read one effective config value and its source without writing to disk."""
    _check_path_safe(config.config_path())
    key = _canonical_key(raw_key)
    parts = key.split(".")
    ld_key = _parse_launch_defaults_key(parts)
    if ld_key is not None:
        return _get_launch_defaults_value(key, ld_key)
    if parts[0] not in _TOP_LEVEL_KEYS:
        raise ValueError("config_key_unknown")
    cfg = config.load_config(quiet=True)
    effective = _effective_mapping(cfg)
    cur: Any = effective
    for idx, part in enumerate(parts):
        if not isinstance(cur, dict):
            raise ValueError("config_key_not_found")
        if part not in cur:
            if (
                idx == 2
                and parts[0] == "environments"
                and parts[1] in _PROFILE_KEYED_ENV_KNOBS
            ) or (
                idx == 2
                and parts[0] == "network"
                and parts[1] == "gateway_bindings"
            ):
                ci_match = agent_config._lookup_profile_ci(cur, part)
                if ci_match is not None:
                    cur = ci_match[1]
                    continue
            if (
                idx == 1
                and len(parts) == 2
                and parts[0] == "environments"
                and part in KNOWN_ENV_KNOBS
            ):
                cur = cfg.allow_slot_cloning if part == "allow_slot_cloning" else None
                break
            raise ValueError("config_key_not_found")
        cur = cur[part]
    user_doc = _read_raw_doc(cfg.path)
    system_doc = _read_system_doc()
    source = _provenance_for_key(key, user_doc, system_doc)
    return key, cur, source


def _reject_unknown_or_forbidden_key(key: str) -> None:
    lower = key.lower()
    if any(frag in lower for frag in _FORBIDDEN_KEY_FRAGMENTS):
        raise ValueError("config_value_invalid")
    raise ValueError("config_key_unknown")


def set_value(raw_key: str, raw_value: str) -> tuple[str, Any]:
    """Set one machine config, launch-defaults v2, or environment knob with full validation."""
    key = _canonical_key(raw_key)
    parts = key.split(".")
    ld_key = _parse_launch_defaults_key(parts)
    if ld_key is not None:
        return _set_launch_defaults_value(key, ld_key, raw_value)
    path = config.config_path()
    if parts[0] == "environments":
        if len(parts) < 2 or not parts[1]:
            raise ValueError("config_key_unknown")
        knob, *names = parts[1:]
        if knob not in KNOWN_ENV_KNOBS:
            _reject_unknown_or_forbidden_key(knob)
        if names and not all(is_valid_identifier(part) for part in names):
            raise config.ConfigError("environment_knob_invalid")
        _check_path_safe(path)
        locks = agent_config.system_locks()
        locks_folded = {lk.casefold() for lk in locks}
        value = _parse_cli_value(key, raw_value)
        if knob == "permissions":
            if names:
                if isinstance(value, str):
                    agent_config.enforce_profile_permission_lock(names[0], value)
            elif isinstance(value, dict):
                for p_name, p_mode in value.items():
                    if isinstance(p_name, str) and isinstance(p_mode, str):
                        agent_config.enforce_profile_permission_lock(p_name, p_mode)
        elif knob in {"sandbox", "allow_slot_cloning"}:
            # Monotone narrowing against locked environments.sandbox / environments.sandbox.<p>
            # and environments.allow_slot_cloning is enforced via agent_config.plan_knob() ->
            # validate_effective_config().
            pass
        elif (
            f"environments.{knob}".casefold() in locks_folded
            or key.casefold() in locks_folded
            or (
                knob in _PROFILE_KEYED_ENV_KNOBS
                and names
                and f"environments.{knob}.{names[0]}".casefold() in locks_folded
            )
        ):
            raise config.ConfigError("environment_knob_locked")
        if not names:
            agent_config.set_knob(knob, value)
            return key, value

        def _build_nested() -> dict[str, Any]:
            raw_doc = _read_raw_doc(path)
            user_envs = raw_doc.get("environments", {}) if isinstance(raw_doc, dict) else {}
            raw_knob = user_envs.get(knob, {}) if isinstance(user_envs, dict) else {}
            values = deepcopy(raw_knob) if isinstance(raw_knob, dict) else {}
            effective_names = list(names)
            if knob in _PROFILE_KEYED_ENV_KNOBS and effective_names:
                ci_match = agent_config._lookup_profile_ci(values, effective_names[0])
                if ci_match is not None:
                    effective_names[0] = ci_match[0]
            target = values
            for part in effective_names[:-1]:
                nxt = target.setdefault(part, {})
                if not isinstance(nxt, dict):
                    raise config.ConfigError("environment_knob_invalid")
                target = nxt
            target[effective_names[-1]] = value
            return values

        # Pre-validate before taking ManagerHomeLock so refused calls never create .lock.
        agent_config.plan_knob(knob, _build_nested())
        with ManagerHomeLock(path.parent):
            _check_path_safe(path)
            agent_config.set_knob(knob, _build_nested(), locked=True)
        return key, value

    if parts[0] == "projects" and len(parts) in {3, 4} and parts[2] == "sandbox":
        proj_alias = parts[1]
        sb_field = parts[3] if len(parts) == 4 else None
        if sb_field is not None and sb_field not in _SET_PROJECT_SANDBOX_KEYS:
            _reject_unknown_or_forbidden_key(key)
        _check_path_safe(path)
        value = _parse_cli_value(key, raw_value)

        def _build_project_sandbox_doc() -> tuple[bytes | None, int, dict[str, Any]]:
            existing_raw = _read_raw_bytes(path)
            existing = protocol_json.loads(existing_raw) if existing_raw is not None else None
            if existing is None or not isinstance(existing, dict):
                raise ValueError("config_key_not_found")
            document = deepcopy(existing)
            previous_schema = int(document.get("schema_version", 1))
            projs = document.get("projects")
            if not isinstance(projs, dict) or proj_alias not in projs or not isinstance(projs[proj_alias], dict):
                raise ValueError("config_key_not_found")
            document["schema_version"] = max(previous_schema, 11)
            if sb_field is None:
                if value is None:
                    projs[proj_alias].pop("sandbox", None)
                else:
                    projs[proj_alias]["sandbox"] = value
            else:
                sb_obj = projs[proj_alias].setdefault("sandbox", {})
                if not isinstance(sb_obj, dict):
                    raise config.ConfigError("sandbox_config_invalid")
                sb_obj[sb_field] = value
            config.parse_config(document, path)
            config.validate_effective_config(deepcopy(document), path, quiet=True)
            return existing_raw, previous_schema, document

        _build_project_sandbox_doc()
        with GlobalLock(path.parent):
            _check_path_safe(path)
            existing_raw, previous_schema, document = _build_project_sandbox_doc()
            new_schema = int(document.get("schema_version", 1))
            if existing_raw is not None and new_schema > previous_schema:
                agent_config._backup(path, existing_raw, previous_schema=previous_schema)
            config._write_json_atomic(path, document)
        return key, value

    if len(parts) == 1 and parts[0] in _SET_TOP_SCALAR_KEYS:
        top_key = parts[0]
        sub_key: str | None = None
    elif len(parts) == 2 and (
        (parts[0] == "audit" and parts[1] in _SET_AUDIT_KEYS)
        or (parts[0] == "builds" and parts[1] in _SET_BUILDS_KEYS)
        or (parts[0] == "git" and parts[1] in _SET_GIT_KEYS)
        or (parts[0] == "network" and parts[1] in _SET_NETWORK_KEYS)
        or (parts[0] == "defaults" and parts[1] in _SET_DEFAULTS_KEYS)
        or (parts[0] == "permissions" and parts[1] in _SET_PERMISSIONS_KEYS)
        or (parts[0] == "security" and parts[1] in _SET_SECURITY_KEYS)
        or (parts[0] == "sandbox" and parts[1] in _SET_SANDBOX_KEYS)
    ):
        top_key, sub_key = parts[0], parts[1]
    else:
        _reject_unknown_or_forbidden_key(key)
        raise AssertionError("unreachable")

    _check_path_safe(path)
    locks = agent_config.system_locks()
    value = _parse_cli_value(key, raw_value)
    _monotone_v11_scalar_keys = {
        "security.min_custody_tier",
        "sandbox.required_for_bypass",
        "permissions.allow_destructive_bypass_in_sandbox",
    }
    if key in locks or top_key in locks:
        if key in _monotone_v11_scalar_keys:
            if key == "security.min_custody_tier" and value is None:
                sys_doc = _read_system_doc()
                sys_sec = sys_doc.get("security") if isinstance(sys_doc, dict) else None
                sys_tier = sys_sec.get("min_custody_tier") if isinstance(sys_sec, dict) else None
                if sys_tier is not None:
                    raise config.ConfigError(
                        f"policy_widening_forbidden: {key}=null weakens locked system policy {sys_tier!r}"
                    )
        elif top_key in {"network", "permissions", "defaults", "security", "sandbox"}:
            raise config.ConfigError(f"policy_widening_forbidden: {key} is locked by system policy")
        else:
            raise config.ConfigError("environment_knob_locked")

    if key == "defaults.harness" and value is not None:
        if not isinstance(value, str):
            raise launch_defaults.LaunchDefaultsError("defaults_config_invalid", "defaults.harness must be a string or null")
        value = launch_defaults.normalize_harness_id(value)

    def _build_scalar_document() -> tuple[bytes | None, int, dict[str, Any]]:
        existing_raw = _read_raw_bytes(path)
        existing = protocol_json.loads(existing_raw) if existing_raw is not None else None
        if existing is None or not isinstance(existing, dict):
            effective_root = config.load_config(path, quiet=True).skills_root
            document: dict[str, Any] = {
                "schema_version": 1,
                "skills_root": str(effective_root),
                "projects": {},
            }
            previous_schema = 1
        else:
            document = deepcopy(existing)
            previous_schema = int(document.get("schema_version", 1))
        if top_key == "security_posture":
            document["schema_version"] = max(previous_schema, 2)
        elif top_key in {"security", "sandbox"} or key == "permissions.allow_destructive_bypass_in_sandbox":
            document["schema_version"] = max(previous_schema, 11)
        elif top_key in {"network", "catalogs", "defaults", "permissions"}:
            document["schema_version"] = max(previous_schema, 10)
        if sub_key is None:
            if value is None and key in _NULLABLE_KEYS:
                document.pop(top_key, None)
            else:
                document[top_key] = value
        else:
            section = document.setdefault(top_key, {})
            if not isinstance(section, dict):
                raise config.ConfigError(f"Global config field '{top_key}' must be an object")
            if value is None and key in _NULLABLE_KEYS:
                section.pop(sub_key, None)
                if not section and top_key in {"network", "defaults", "permissions", "security", "sandbox"}:
                    document.pop(top_key, None)
            else:
                section[sub_key] = value
        config.parse_config(document, path)
        config.validate_effective_config(deepcopy(document), path, quiet=True)
        return existing_raw, previous_schema, document

    # Pre-validate in memory before taking GlobalLock so refused calls never create .lock.
    _build_scalar_document()
    with GlobalLock(path.parent):
        _check_path_safe(path)
        existing_raw, previous_schema, document = _build_scalar_document()
        new_schema = int(document.get("schema_version", 1))
        if existing_raw is not None and new_schema > previous_schema:
            agent_config._backup(path, existing_raw, previous_schema=previous_schema)
        config._write_json_atomic(path, document)
    return key, value


def unset_value(raw_key: str) -> str:
    """Remove one user-configured setting, honoring system locks and validation."""
    key = _canonical_key(raw_key)
    parts = key.split(".")
    ld_key = _parse_launch_defaults_key(parts)
    if ld_key is not None:
        return _unset_launch_defaults_value(key, ld_key)
    path = config.config_path()
    _check_path_safe(path)
    locks = agent_config.system_locks()

    if parts[0] == "environments":
        if len(parts) < 2 or not parts[1]:
            raise ValueError("config_key_unknown")
        knob, *names = parts[1:]
        if knob not in KNOWN_ENV_KNOBS:
            raise ValueError("config_key_unknown")
        locks_folded = {item.casefold() for item in locks}
        env_key_locked = (
            f"environments.{knob}" in locks
            or key in locks
            or key.casefold() in locks_folded
            or (
                knob in {"permissions", "sandbox"}
                and bool(names)
                and f"environments.{knob}.{names[0]}".casefold() in locks_folded
            )
            or (
                knob in {"permissions", "sandbox"}
                and not names
                and any(lk.startswith(f"environments.{knob}.") for lk in locks_folded)
            )
        )
        if env_key_locked:
            raise config.ConfigError("environment_knob_locked")
        effective = config.load_config(path, quiet=True)
        if knob == "current_profile" and not names and effective.environments.get("require_current_profile"):
            raise config.ConfigError("environment_current_profile_required")

        def _build_unset_env_document() -> dict[str, Any]:
            existing = _read_raw_doc(path)
            if existing is None:
                raise ValueError("config_key_not_found")
            document = deepcopy(existing)
            envs = document.get("environments")
            if not isinstance(envs, dict) or knob not in envs:
                raise ValueError("config_key_not_found")
            if not names:
                del envs[knob]
            else:
                cur: Any = envs[knob]
                effective_names = list(names)
                if knob in _PROFILE_KEYED_ENV_KNOBS and isinstance(cur, dict) and effective_names:
                    ci_match = agent_config._lookup_profile_ci(cur, effective_names[0])
                    if ci_match is not None:
                        effective_names[0] = ci_match[0]
                for part in effective_names[:-1]:
                    if not isinstance(cur, dict) or part not in cur:
                        raise ValueError("config_key_not_found")
                    cur = cur[part]
                if not isinstance(cur, dict) or effective_names[-1] not in cur:
                    raise ValueError("config_key_not_found")
                del cur[effective_names[-1]]
            config.parse_config(document, path)
            config.validate_effective_config(deepcopy(document), path, quiet=True)
            return document

        # Pre-check key existence and post-unset validity before taking ManagerHomeLock.
        _build_unset_env_document()
        with ManagerHomeLock(path.parent):
            _check_path_safe(path)
            document = _build_unset_env_document()
            config._write_json_atomic(path, document)
        return key

    if parts[0] == "projects" and len(parts) in {3, 4} and parts[2] == "sandbox":
        proj_alias = parts[1]
        sb_field = parts[3] if len(parts) == 4 else None
        if sb_field is not None and sb_field not in _SET_PROJECT_SANDBOX_KEYS:
            raise ValueError("config_key_unknown")

        def _build_unset_proj_sandbox() -> dict[str, Any]:
            existing = _read_raw_doc(path)
            if existing is None:
                raise ValueError("config_key_not_found")
            document = deepcopy(existing)
            projs = document.get("projects")
            if not isinstance(projs, dict) or proj_alias not in projs or not isinstance(projs[proj_alias], dict):
                raise ValueError("config_key_not_found")
            if sb_field is None:
                if "sandbox" not in projs[proj_alias]:
                    raise ValueError("config_key_not_found")
                del projs[proj_alias]["sandbox"]
            else:
                sb_obj = projs[proj_alias].get("sandbox")
                if not isinstance(sb_obj, dict) or sb_field not in sb_obj:
                    raise ValueError("config_key_not_found")
                del sb_obj[sb_field]
                if not sb_obj:
                    del projs[proj_alias]["sandbox"]
            config.parse_config(document, path)
            config.validate_effective_config(deepcopy(document), path, quiet=True)
            return document

        _build_unset_proj_sandbox()
        with GlobalLock(path.parent):
            _check_path_safe(path)
            document = _build_unset_proj_sandbox()
            config._write_json_atomic(path, document)
        return key

    if len(parts) == 1 and parts[0] in _SET_TOP_SCALAR_KEYS - {"skills_root"}:
        top_key = parts[0]
        sub_key: str | None = None
    elif len(parts) == 2 and (
        (parts[0] == "audit" and parts[1] in _SET_AUDIT_KEYS)
        or (parts[0] == "builds" and parts[1] in _SET_BUILDS_KEYS)
        or (parts[0] == "git" and parts[1] in _SET_GIT_KEYS)
        or (parts[0] == "network" and parts[1] in _SET_NETWORK_KEYS)
        or (parts[0] == "defaults" and parts[1] in _SET_DEFAULTS_KEYS)
        or (parts[0] == "permissions" and parts[1] in _SET_PERMISSIONS_KEYS)
        or (parts[0] == "security" and parts[1] in _SET_SECURITY_KEYS)
        or (parts[0] == "sandbox" and parts[1] in _SET_SANDBOX_KEYS)
    ):
        top_key, sub_key = parts[0], parts[1]
    elif key in {"skills_root", "schema_version"}:
        raise ValueError("config_value_invalid")
    else:
        raise ValueError("config_key_unknown")

    if key in locks or top_key in locks:
        if top_key in {"network", "permissions", "defaults", "security", "sandbox"}:
            raise config.ConfigError(f"policy_widening_forbidden: {key} is locked by system policy")
        raise config.ConfigError("environment_knob_locked")

    def _build_unset_scalar_document() -> dict[str, Any]:
        existing = _read_raw_doc(path)
        if existing is None:
            raise ValueError("config_key_not_found")
        document = deepcopy(existing)
        if sub_key is None:
            if top_key not in document:
                raise ValueError("config_key_not_found")
            del document[top_key]
        else:
            section = document.get(top_key)
            if not isinstance(section, dict) or sub_key not in section:
                raise ValueError("config_key_not_found")
            del section[sub_key]
            if not section:
                del document[top_key]
        config.parse_config(document, path)
        config.validate_effective_config(deepcopy(document), path, quiet=True)
        return document

    # Pre-check key existence and post-unset validity before taking GlobalLock.
    _build_unset_scalar_document()
    with GlobalLock(path.parent):
        _check_path_safe(path)
        document = _build_unset_scalar_document()
        config._write_json_atomic(path, document)
    return key


def effective_report() -> dict[str, Any]:
    """Build a read-only effective configuration report with per-key provenance."""
    _check_path_safe(config.config_path())
    cfg = config.load_config(quiet=True)
    values = _effective_mapping(cfg)
    user_doc = _read_raw_doc(cfg.path)
    system_doc = _read_system_doc()
    sources: dict[str, str] = {}
    for top in sorted(values):
        sources[top] = _provenance_for_key(top, user_doc, system_doc)
    for sub in sorted(values["audit"]):
        sources[f"audit.{sub}"] = _provenance_for_key(f"audit.{sub}", user_doc, system_doc)
    for sub in sorted(values["builds"]):
        sources[f"builds.{sub}"] = _provenance_for_key(f"builds.{sub}", user_doc, system_doc)
    for sub in sorted(values["git"]):
        sources[f"git.{sub}"] = _provenance_for_key(f"git.{sub}", user_doc, system_doc)
    for sub in sorted(values["network"]):
        sources[f"network.{sub}"] = _provenance_for_key(f"network.{sub}", user_doc, system_doc)
    for sub in sorted(values["defaults"]):
        sources[f"defaults.{sub}"] = _provenance_for_key(f"defaults.{sub}", user_doc, system_doc)
    for sub in sorted(values["permissions"]):
        sources[f"permissions.{sub}"] = _provenance_for_key(f"permissions.{sub}", user_doc, system_doc)
    for sub in sorted(values["security"]):
        sources[f"security.{sub}"] = _provenance_for_key(f"security.{sub}", user_doc, system_doc)
    for sub in sorted(values["sandbox"]):
        sources[f"sandbox.{sub}"] = _provenance_for_key(f"sandbox.{sub}", user_doc, system_doc)
    for sub in sorted(values["environments"]):
        sources[f"environments.{sub}"] = _provenance_for_key(f"environments.{sub}", user_doc, system_doc)
    return {
        "config_path": str(cfg.path),
        "system_config_path": str(config.system_config_path()),
        "user_file_exists": not cfg.user_file_was_missing,
        "values": values,
        "sources": sources,
        "security_posture_rows": status.security_posture_rows(cfg),
    }


def render_effective_text(report: dict[str, Any]) -> str:
    lines = [
        f"Config path: {terminal_text(report['config_path'])} ({'present' if report['user_file_exists'] else 'absent; using defaults'})",
        f"System config: {terminal_text(report['system_config_path'])}",
    ]
    values = report["values"]
    sources = report["sources"]
    for key in (
        "schema_version",
        "skills_root",
        "preferred_locale",
        "default_agents",
        "adapter_mode",
        "worktree_alias_pattern",
        "security_posture",
        "allowed_sources",
        "disable_builtin_registries",
    ):
        val = json.dumps(values[key], ensure_ascii=False) if isinstance(values[key], (list, dict, bool)) or values[key] is None else str(values[key])
        lines.append(f"  {key} = {terminal_text(val)} ({sources.get(key, 'default')})")
    for section_name in ("audit", "builds", "git", "network", "defaults", "permissions", "security", "sandbox"):
        section = values.get(section_name, {})
        if isinstance(section, dict) and section:
            lines.append(f"  {section_name}:")
            for sub in sorted(section):
                src = sources.get(f"{section_name}.{sub}", "default")
                raw_val = section[sub]
                val = json.dumps(raw_val, sort_keys=True, ensure_ascii=False) if isinstance(raw_val, (list, dict, bool)) or raw_val is None else str(raw_val)
                lines.append(f"    {terminal_text(sub)} = {terminal_text(val)} ({src})")
    if values["environments"]:
        lines.append("  environments:")
        for knob in sorted(values["environments"]):
            src = sources.get(f"environments.{knob}", "default")
            val = json.dumps(values["environments"][knob], sort_keys=True, ensure_ascii=False)
            lines.append(f"    {terminal_text(knob)} = {terminal_text(val)} ({src})")
    if values["projects"]:
        lines.append("  projects:")
        for alias in sorted(values["projects"]):
            proj = values["projects"][alias]
            lines.append(f"    {terminal_text(alias)} = {terminal_text(proj['path'])}")
    return "\n".join(lines)
