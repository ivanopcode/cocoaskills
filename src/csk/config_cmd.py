"""Unified top-level ``csk config get|set|unset|effective`` operations."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from typing import Any

from . import agent_config, config, protocol_json, status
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
_NULLABLE_KEYS = frozenset({"preferred_locale", "audit.model", "git.https_ca_bundle"})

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
        raw = protocol_json.read_bytes(path)
    except FileNotFoundError:
        return None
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
        "environments": deepcopy(cfg.environments),
        "projects": {
            alias: {
                "path": str(proj.path),
                "agents": list(proj.agents),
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
    parts = key.split(".")
    top = parts[0]
    if key in locks or top in locks or (top == "environments" and len(parts) >= 2 and f"environments.{parts[1]}" in locks):
        return "lock"
    if _nested_has(user_doc, parts):
        return "user"
    # Non-merged object sections: if user defines the parent object, unlocked system
    # keys inside that section are shadowed rather than merged.
    if top in {"audit", "builds", "git"} and len(parts) >= 2 and _nested_has(user_doc, [top]):
        return "default"
    if top == "environments" and len(parts) >= 3 and _nested_has(user_doc, ["environments", parts[1]]):
        return "default"
    if _nested_has(system_doc, parts):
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


def _canonical_key(raw_key: str) -> str:
    if not raw_key or any(part == "" for part in raw_key.split(".")):
        raise ValueError("config_key_unknown")
    parts = raw_key.split(".")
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
    if key in {"default_agents", "allowed_sources"} and isinstance(parsed, str):
        return [item.strip() for item in parsed.split(",") if item.strip()]
    return parsed


def get_value(raw_key: str) -> tuple[str, Any, str]:
    """Read one effective config value and its source without writing to disk."""
    _check_path_safe(config.config_path())
    key = _canonical_key(raw_key)
    parts = key.split(".")
    if parts[0] not in _TOP_LEVEL_KEYS:
        raise ValueError("config_key_unknown")
    cfg = config.load_config(quiet=True)
    effective = _effective_mapping(cfg)
    cur: Any = effective
    for idx, part in enumerate(parts):
        if not isinstance(cur, dict) or part not in cur:
            if idx == 1 and parts[0] == "environments" and part in KNOWN_ENV_KNOBS:
                cur = None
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
    """Set one machine config or environment knob with full validation."""
    key = _canonical_key(raw_key)
    parts = key.split(".")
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
        if f"environments.{knob}" in locks or key in locks:
            raise config.ConfigError("environment_knob_locked")
        value = _parse_cli_value(key, raw_value)
        if not names:
            agent_config.set_knob(knob, value)
            return key, value

        def _build_nested() -> dict[str, Any]:
            raw_doc = _read_raw_doc(path)
            user_envs = raw_doc.get("environments", {}) if isinstance(raw_doc, dict) else {}
            raw_knob = user_envs.get(knob, {}) if isinstance(user_envs, dict) else {}
            values = deepcopy(raw_knob) if isinstance(raw_knob, dict) else {}
            target = values
            for part in names[:-1]:
                nxt = target.setdefault(part, {})
                if not isinstance(nxt, dict):
                    raise config.ConfigError("environment_knob_invalid")
                target = nxt
            target[names[-1]] = value
            return values

        # Pre-validate before taking ManagerHomeLock so refused calls never create .lock.
        agent_config.plan_knob(knob, _build_nested())
        with ManagerHomeLock(path.parent):
            _check_path_safe(path)
            agent_config.set_knob(knob, _build_nested(), locked=True)
        return key, value

    if len(parts) == 1 and parts[0] in _SET_TOP_SCALAR_KEYS:
        top_key = parts[0]
        sub_key: str | None = None
    elif len(parts) == 2 and (
        (parts[0] == "audit" and parts[1] in _SET_AUDIT_KEYS)
        or (parts[0] == "builds" and parts[1] in _SET_BUILDS_KEYS)
        or (parts[0] == "git" and parts[1] in _SET_GIT_KEYS)
    ):
        top_key, sub_key = parts[0], parts[1]
    else:
        _reject_unknown_or_forbidden_key(key)
        raise AssertionError("unreachable")

    _check_path_safe(path)
    locks = agent_config.system_locks()
    if key in locks or top_key in locks:
        raise config.ConfigError("environment_knob_locked")

    value = _parse_cli_value(key, raw_value)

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
            else:
                section[sub_key] = value
        config.parse_config(document, path)
        config.validate_effective_config(document, path, quiet=True)
        return existing_raw, previous_schema, document

    # Pre-validate in memory before taking GlobalLock so refused calls never create .lock.
    _build_scalar_document()
    with GlobalLock(path.parent):
        _check_path_safe(path)
        existing_raw, previous_schema, document = _build_scalar_document()
        if existing_raw is not None and previous_schema == 1 and int(document.get("schema_version", 1)) >= 2:
            agent_config._backup(path, existing_raw)
        config._write_json_atomic(path, document)
    return key, value


def unset_value(raw_key: str) -> str:
    """Remove one user-configured setting, honoring system locks and validation."""
    key = _canonical_key(raw_key)
    parts = key.split(".")
    path = config.config_path()
    _check_path_safe(path)
    locks = agent_config.system_locks()

    if parts[0] == "environments":
        if len(parts) < 2 or not parts[1]:
            raise ValueError("config_key_unknown")
        knob, *names = parts[1:]
        if knob not in KNOWN_ENV_KNOBS:
            raise ValueError("config_key_unknown")
        if f"environments.{knob}" in locks or key in locks:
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
                for part in names[:-1]:
                    if not isinstance(cur, dict) or part not in cur:
                        raise ValueError("config_key_not_found")
                    cur = cur[part]
                if not isinstance(cur, dict) or names[-1] not in cur:
                    raise ValueError("config_key_not_found")
                del cur[names[-1]]
            config.parse_config(document, path)
            config.validate_effective_config(document, path, quiet=True)
            return document

        # Pre-check key existence and post-unset validity before taking ManagerHomeLock.
        _build_unset_env_document()
        with ManagerHomeLock(path.parent):
            _check_path_safe(path)
            document = _build_unset_env_document()
            config._write_json_atomic(path, document)
        return key

    if len(parts) == 1 and parts[0] in _SET_TOP_SCALAR_KEYS - {"skills_root"}:
        top_key = parts[0]
        sub_key: str | None = None
    elif len(parts) == 2 and (
        (parts[0] == "audit" and parts[1] in _SET_AUDIT_KEYS)
        or (parts[0] == "builds" and parts[1] in _SET_BUILDS_KEYS)
        or (parts[0] == "git" and parts[1] in _SET_GIT_KEYS)
    ):
        top_key, sub_key = parts[0], parts[1]
    elif key in {"skills_root", "schema_version"}:
        raise ValueError("config_value_invalid")
    else:
        raise ValueError("config_key_unknown")

    if key in locks or top_key in locks:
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
        config.validate_effective_config(document, path, quiet=True)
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
    for section_name in ("audit", "builds", "git"):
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
