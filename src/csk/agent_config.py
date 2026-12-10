"""Machine profile settings and local-only validation of pinned wire schemas."""
from __future__ import annotations

import json
import os
import tempfile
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
    try:
        raw = protocol_json.loads(protocol_json.read_bytes(config.system_config_path()))
    except FileNotFoundError:
        return set()
    except (OSError, protocol_json.ProtocolJSONError) as exc:
        raise config.ConfigError("system_config_invalid") from exc
    if not isinstance(raw, dict):
        raise config.ConfigError("system_config_invalid")
    locked = raw.get("locked", [])
    if not isinstance(locked, list) or not all(isinstance(item, str) for item in locked):
        raise config.ConfigError("system_config_invalid")
    return set(locked)


def _backup(path: Path, raw: bytes) -> None:
    backup = path.with_name(path.name + ".schema-1.bak")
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


def merge_system(system: dict[str, Any], user: dict[str, Any], path: Path, quiet: bool) -> dict[str, Any]:
    validate_wire("system-config-v2", system)
    locks = set(system.get("locked", []))
    nested = system.get("environments", {})
    base = {k: v for k, v in system.items() if k not in {"locked", "schema_version", "security_posture", "environments"}}
    base["schema_version"] = 1
    base["locked"] = sorted(locks.intersection(config.LOCKABLE_KEYS))
    merged = config._apply_system_config(base, user, path, quiet=quiet)
    merged["schema_version"] = max(2, user["schema_version"])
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
            if key == "source_signers":
                value = {**env.get(key, {}), **value}
            env[key] = value
        else:
            env.setdefault(key, value)
    if env:
        merged["environments"] = env
    if "security_posture" in locks and "security_posture" not in system:
        raise config.ConfigError("system_security_posture_missing")
    if "security_posture" in system and ("security_posture" in locks or "security_posture" not in merged):
        merged["security_posture"] = system["security_posture"]
    return merged


def register_config(subparsers: Any) -> None:
    parser = subparsers.add_parser("config", help="Inspect or update machine environment settings")
    actions = parser.add_subparsers(dest="config_action", required=True)
    actions.add_parser("get")
    put = actions.add_parser("set")
    put.add_argument("name")
    put.add_argument("value", help="JSON value")
    check = actions.add_parser("validate")
    check.add_argument("schema", choices=["manager-config-v2", "manager-config-v3", "system-config-v2"])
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
