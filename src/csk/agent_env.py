"""Verified profile projection, managed-home publication and local lease custody."""
from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import os
import re
import stat
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from . import config, profile_slots, protocol_json
from .agent_env_adapters import (
    ADAPTERS,
    HARNESS_ALIASES,
    PROMPT_CHANNELS,
    credential_policy,
    file_metadata as file_metadata,
    home_env,
    login_readiness,
    mcp_file,
    resolve_harness_id,
    tree_hash,
    wire,
    write_wire_json,
)
from .agent_env_surfaces import SKILLS_ONLY, root_files, skills as skill_files, no_collisions
from .identifiers import is_valid_identifier, is_valid_portable_path
from .terminal import shell_word, terminal_text
from .locking import ManagerHomeLock
from .transactions import MutableTarget, TransactionEngine, TransactionPlan, digest_target

MARKER = ".agent-environment.json"
BACKUP = ".agent-environment-backup"


def _posix_euid() -> int:
    if sys.platform == "win32":
        raise ValueError("environment_platform_unsupported")
    return os.geteuid()


def _platform(env_id: str) -> None:
    if sys.platform not in {"linux", "darwin"}:
        raise ValueError("environment_platform_unsupported")
    if env_id not in ADAPTERS:
        raise ValueError("environment_unsupported")


def _directory(root: Path, path: Path, *, create: bool = False) -> None:
    if not root.is_absolute() or not path.is_relative_to(root) or ".." in path.parts:
        raise ValueError("environment_store_untrusted")
    euid = _posix_euid()
    current = root
    for part in ("", *path.relative_to(root).parts):
        current /= part
        entry = file_metadata(current)
        if entry is None:
            if not create:
                return
            current.mkdir(mode=0o700)
            entry = current.lstat()
        if stat.S_ISLNK(entry.st_mode):
            raise ValueError("environment_write_would_follow_link")
        if entry.st_uid != euid:
            raise ValueError(f"environment_store_untrusted: ownership: {current}")
        if entry.st_mode & 0o022:
            raise ValueError(f"environment_store_untrusted: permissions: {current}")
        if not stat.S_ISDIR(entry.st_mode):
            raise ValueError(f"environment_store_untrusted: regular_types: {current}")


def _bytes(path: Path) -> bytes | None:
    info = file_metadata(path)
    if info is None:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            info.st_uid != _posix_euid() or info.st_mode & 0o022):
        raise ValueError("environment_store_untrusted")
    return protocol_json.read_bytes(path, follow_symlinks=False)


def _names(name: str, env_id: str) -> None:
    _platform(env_id)
    if not is_valid_identifier(name):
        raise ValueError("profile_unknown")


def managed_home(
    root: Path,
    env_id: str,
    profile: str,
    *,
    slot_tag: str | None = None,
) -> Path:
    _names(profile, env_id)
    if slot_tag is not None:
        return profile_slots.slot_managed_home(root, profile, slot_tag, env_id)
    base = root / "environments" / "homes" / profile / env_id
    return base / "opencode" if env_id == "opencode" else base


def _state(
    root: Path,
    name: str,
    env_id: str,
    *,
    slot_tag: str | None = None,
) -> Path:
    if slot_tag is not None:
        return profile_slots.slot_state_dir(root, name, slot_tag, env_id)
    return root / "environments" / "ownership" / name / env_id


@contextlib.contextmanager
def _lease_fd(
    root: Path,
    env_id: str,
    profile: str,
    *,
    create: bool,
    external_guard: bool = True,
    exclusive: bool = True,
    slot_tag: str | None = None,
) -> Iterator[int]:
    if sys.platform == "win32":
        raise ValueError("environment_platform_unsupported")
    import fcntl
    _names(profile, env_id)
    if slot_tag is not None:
        slot_tag = profile_slots.validate_slot_tag(slot_tag)
    path = _state(root, profile, env_id, slot_tag=slot_tag) / "lease"
    _directory(root, path.parent, create=create)
    if external_guard and slot_tag is None:
        from .agent_leases import blocks
        blocks(root, env_id, profile)
    from .agent_process_lease import check_free
    check_free(root, path.parent)
    if file_metadata(path.parent / "gui-holder") is not None:
        raise ValueError("environment_home_leased")
    open_mode = (os.O_RDWR | os.O_CREAT) if create else os.O_RDONLY
    try:
        fd = os.open(path, os.O_NOFOLLOW | open_mode | os.O_NONBLOCK, 0o600)
    except FileNotFoundError:
        if create:
            raise
        yield -1
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError("environment_store_untrusted")
        lock_mode = fcntl.LOCK_EX if (create or exclusive) else fcntl.LOCK_SH
        try:
            fcntl.flock(fd, lock_mode | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("environment_home_leased") from exc
        yield fd
    finally:
        os.close(fd)


def _assert_home_lock(csk_home: Path, locked: Any) -> ManagerHomeLock:
    from .locking import LockOrderError, canonical_manager_home_identity

    if not isinstance(locked, ManagerHomeLock):
        raise TypeError("locked must be a ManagerHomeLock")
    locked.assert_held()
    if locked.home_identity != canonical_manager_home_identity(csk_home):
        raise LockOrderError("lock_home_mismatch")
    return locked


@contextlib.contextmanager
def home_lease(
    csk_home: Path,
    env_id: str,
    profile: str,
    *,
    slot_tag: str | None = None,
    tier2_sandbox: bool = False,
    locked: ManagerHomeLock | None = None,
) -> Iterator[int]:
    """Acquire an exclusive ``O_RDWR`` managed-home lease descriptor.

    Non-sandboxed runs pass this descriptor into the agent process so a host crash
    preserves custody. Tier 2 sandboxed runs hold the lease strictly in the
    outside-sandbox supervisor process and never pass it into the sandboxed child.
    """
    with contextlib.ExitStack() as stack:
        lock_cm: Any
        if locked is not None:
            _assert_home_lock(csk_home, locked)
            lock_cm = contextlib.nullcontext(locked)
        else:
            lock_cm = ManagerHomeLock(csk_home)
        with lock_cm as held:
            resolve_environment(
                csk_home,
                env_id,
                profile,
                locked=held,
                slot_tag=slot_tag,
                tier2_sandbox=tier2_sandbox,
            )
            fd = stack.enter_context(
                _lease_fd(csk_home, env_id, profile, create=True, slot_tag=slot_tag)
            )
        yield fd


def ensure_profile_idle(
    csk_home: Path,
    profile: str,
    *,
    locked: ManagerHomeLock | None = None,
) -> None:
    """Verify idleness across BOTH the root profile AND all existing profile slots.

    Holds every root and slot lease simultaneously before releasing so no
    competing launch can slip into an already-checked slot mid-sweep.
    """
    if locked is not None:
        _assert_home_lock(csk_home, locked)
    with contextlib.ExitStack() as stack:
        for env_id in sorted(ADAPTERS):
            stack.enter_context(_lease_fd(csk_home, env_id, profile, create=False))
        for slot_tag, slot_env_id, state_dir in profile_slots.iter_profile_slot_state_dirs(csk_home, profile):
            if slot_env_id in ADAPTERS:
                stack.enter_context(
                    _lease_fd(
                        csk_home,
                        slot_env_id,
                        profile,
                        create=False,
                        external_guard=False,
                        slot_tag=slot_tag,
                    )
                )
            else:
                busy, fd = profile_slots._try_acquire_slot_state_lock(csk_home, state_dir)
                if fd is not None:
                    stack.callback(os.close, fd)
                if busy:
                    raise ValueError("environment_home_leased")


def _settings(root: Path) -> dict[str, Any]:
    path = config.config_path()
    cfg = config.load_config(path if path.parent == root else root / "config.json", quiet=True)
    return cfg.agent_policy()


def _profile(root: Path, name: str | None, env_id: str) -> dict[str, Any]:
    from .agent_profiles import load_profile
    if env_id not in SKILLS_ONLY:
        _platform(env_id)
    return load_profile(root, name, env_id)


def _slot_origin(
    root: Path,
    home: Path,
    state: Path,
    env_id: str,
    data: dict[str, Any],
    previous: dict[str, Any],
) -> tuple[Path, dict[Path, bytes]]:
    from .agent_env_adapters import check_native_path, native_path
    from .agent_env_origin import SELECTORS, _authority_paths
    from .agent_env_validation import _semantic, _validator

    if env_id not in SELECTORS:
        source = native_path(env_id)
        check_native_path(env_id, source)
        return source, {}
    path = state / "origin.json"
    binding = {"profile": data["name"], "lock_sha256": data["pin"], "managed_target": str(home)}
    schema = "provisioning-origin-v1/provisioning-origin-v1.schema.json"
    try:
        _directory(root, state)
        raw = _bytes(path)
        if raw is None and previous:
            raise ValueError("environment_provisioning_origin_required")
        if raw is not None:
            obj = protocol_json.loads(raw)
            if not _validator(schema).is_valid(obj):
                raise ValueError("environment_provisioning_origin_invalid")
            _semantic(schema, obj)
            bound = obj["binding"]
            if (
                not previous
                or obj["adapter"] != env_id
                or bound["profile"] != data["name"]
                or bound["managed_target"] != str(home)
                or bound["lock_sha256"] != "sha256:" + previous["profile"]["lock_sha256"]
            ):
                raise ValueError("environment_provisioning_origin_invalid")
            source = Path(obj["native_root"])
            obj["binding"] = binding
        else:
            key = SELECTORS[env_id]
            value = os.environ.get(key)
            selector: dict[str, Any] = {
                "name": key,
                "state": "absent" if value is None else ("present-value" if value else "present-empty"),
            }
            if value is not None:
                selector["value"] = value
            if value:
                base = Path(value)
                if not base.is_absolute() or str(base) != value or ".." in base.parts:
                    raise ValueError("environment_provisioning_origin_invalid")
                source = base / env_id if env_id in ("muse", "opencode") else base
            else:
                source = native_path(env_id)
            obj = {
                "record": "provisioning-origin/1",
                "adapter": env_id,
                "operator_home": str(Path.home()),
                "selector": selector,
                "native_root": str(source),
                "binding": binding,
                "capture": {
                    "method": "provisioning",
                    "authority": "native-selection",
                    "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                },
            }
        _authority_paths(obj, root, home)
        if source.resolve().is_relative_to(root.resolve()) or root.resolve().is_relative_to(source.resolve()):
            raise ValueError("environment_provisioning_origin_invalid")
        check_native_path(env_id, source)
        serialized = wire(obj)
        return source, {} if serialized == raw else {path: serialized}
    except ValueError as exc:
        if str(exc) == "environment_provisioning_origin_required":
            raise
        raise ValueError("environment_provisioning_origin_invalid") from exc
    except (KeyError, TypeError, OSError, RuntimeError) as exc:
        raise ValueError("environment_provisioning_origin_invalid") from exc


def _slot_credential_policy(
    root: Path,
    env_id: str,
    name: str,
    slot_tag: str,
    knobs: dict[str, Any],
    source: Path,
    *,
    tier2_sandbox: bool = False,
) -> tuple[dict[str, Any], Path | None, dict[str, Any] | None]:
    meta = profile_slots.read_slot_metadata(root, name, slot_tag)
    if meta is None:
        raise profile_slots.ProfileSlotError(
            "slot_metadata_missing",
            f"slot.json is missing for slot {name}@{slot_tag}",
        )
    slot_auth_mode = meta.slot_auth_mode
    profile_slots.validate_slot_auth_mode(
        slot_auth_mode,
        harness=env_id,
        tier2_sandbox=tier2_sandbox,
    )

    from . import agent_config

    iso_map = dict(knobs.get("isolation", {}))
    prof_iso_raw = agent_config.lookup_profile_map(iso_map, name)
    prof_iso = dict(prof_iso_raw) if isinstance(prof_iso_raw, dict) else {}
    root_iso_setting = prof_iso.get(env_id)
    sys_locks = agent_config.system_locks()
    sys_locks_folded = {lk.casefold() for lk in sys_locks}
    iso_locked = (
        "environments.isolation" in sys_locks
        or f"environments.isolation.{name}".casefold() in sys_locks_folded
        or f"environments.isolation.{name}.{env_id}".casefold() in sys_locks_folded
    )
    root_is_isolated = root_iso_setting == "isolated"
    store_map = dict(knobs.get("credential_store", {}))
    prof_store_raw = agent_config.lookup_profile_map(store_map, name)
    prof_store = dict(prof_store_raw) if isinstance(prof_store_raw, dict) else {}

    if slot_auth_mode == "symlink_subscription":
        if root_is_isolated and (iso_locked or env_id in profile_slots.SYMLINK_SUBSCRIPTION_HARNESSES):
            raise profile_slots.ProfileSlotError(
                "policy_widening_forbidden",
                f"slot_auth_mode 'symlink_subscription' is forbidden when environments.isolation.{name}.{env_id}='isolated'",
            )
        prof_iso[env_id] = "shared"
        iso_map[name] = prof_iso
        slot_knobs = {**knobs, "isolation": iso_map}
        record, link, credential_store = credential_policy(env_id, name, slot_knobs, source)
        if env_id in {"codex_cli", "pi"}:
            resolved_src = profile_slots.resolve_subscription_auth_source(
                root,
                name,
                env_id,
                native_source=source,
                allow_native_fallback=not root_is_isolated,
            )
            if resolved_src is not None:
                link = resolved_src
                if record.get("backend") != "file":
                    record = {
                        **record,
                        "isolation": "shared",
                        "strategy": "file-link",
                        "backend": "file",
                        "source_role": "native",
                        "path": "auth.json",
                    }
        return record, link, credential_store

    # For "none", "brokered_placeholder", and "copy_api_token": never link native host credentials.
    if env_id == "opencode":
        prof_iso[env_id] = "shared"
    else:
        prof_iso[env_id] = "isolated"
    iso_map[name] = prof_iso
    slot_knobs = {**knobs, "isolation": iso_map}
    try:
        record, _link, credential_store = credential_policy(env_id, name, slot_knobs, source)
    except ValueError as exc:
        if env_id == "codex_cli" and str(exc) == "environment_isolated_unsupported":
            prof_store[env_id] = "file"
            store_map[name] = prof_store
            slot_knobs = {**slot_knobs, "credential_store": store_map}
            record, _link, credential_store = credential_policy(env_id, name, slot_knobs, source)
        else:
            raise
    return record, None, credential_store


def _projection(
    root: Path,
    data: dict[str, Any],
    env_id: str,
    source: Path | None = None,
    previous: dict[str, Any] | None = None,
    *,
    slot_tag: str | None = None,
    tier2_sandbox: bool = False,
) -> tuple[dict[str, Any], dict[str, bytes], dict[str, Any], Path | None]:
    name = data["name"]
    home = managed_home(root, env_id, name, slot_tag=slot_tag)
    state = _state(root, name, env_id, slot_tag=slot_tag)
    knobs = _settings(root)
    from .agent_models import admit_provider_names
    admit_provider_names(data, env_id, knobs)
    from . import agent_config
    perms = knobs.get("permissions", {})
    perm_entry = agent_config._lookup_profile_ci(perms, name) if isinstance(perms, dict) else None
    perm_floor = agent_config.profile_permission_floor(name)
    locked_native = perm_floor == "native"
    if locked_native:
        frag_perm_mode = "native"
        frag_perm_locked = True
        frag_perm_source = "global"
    else:
        frag_perm_mode = str(perm_entry[1]) if perm_entry is not None else "native"
        if perm_floor is not None and agent_config.permission_rank(frag_perm_mode) < agent_config.permission_rank(perm_floor):
            frag_perm_mode = perm_floor
        frag_perm_locked = False
        frag_perm_source = "profile" if (perm_entry is not None or perm_floor is not None) else "default"
    frag_env = dict(home_env(env_id, home))
    fragment: dict[str, Any] = {
        "fragment": "launch-env-fragment-v4", "environment": env_id,
        "profile": {"name": name, "lock_sha256": data["pin"].removeprefix("sha256:")},
        "precedence": data["precedence"], "env": frag_env,
        "permissions": {"mode": frag_perm_mode, "locked": frag_perm_locked,
                        "source": frag_perm_source},
    }
    if env_id == "antigravity":
        fragment.update(fragment="launch-env-fragment-v7", home={"path": str(home), "transport": "flag"})
    if source is None:
        previous, _ = _ownership(root, home, state, False)
        if slot_tag is not None:
            source, _ = _slot_origin(root, home, state, env_id, data, previous)
        else:
            from .agent_env_origin import origin
            source, _ = origin(root, home, env_id, data, previous)
    if slot_tag is not None:
        record, link, credential_store = _slot_credential_policy(
            root, env_id, name, slot_tag, knobs, source, tier2_sandbox=tier2_sandbox
        )
    else:
        record, link, credential_store = credential_policy(env_id, name, knobs, source)
    if credential_store:
        if env_id == "codex_cli" and credential_store.get("config_overrides"):
            fragment.update(fragment="launch-env-fragment-v5", credential_store={"selection":credential_store["selection"]},
                            codex_settings=credential_store["config_overrides"])
        else:
            fragment["credential_store"] = credential_store
    marker: dict[str, Any] = dict(version=3, hash_version=2, mode="managed-home", profile=data["marker_profile"],
                                  members=data["members"], precedence=data["precedence"], surfaces={}, seeds=[],
                                  passthrough=[record])
    files: dict[str, bytes] = {}

    def surface(key: str, entries: dict[str, bytes]) -> None:
        if set(files).intersection(entries) or not all(is_valid_portable_path(x) for x in entries):
            raise ValueError("environment_surface_unmanaged_conflict")
        files.update(entries)
        marker["surfaces"][key] = {"paths": sorted(entries), "content_sha256": tree_hash(entries),
            "copies": [{"path": x, "reason": "claude-code-root-context" if env_id == "claude_code" and
                        key == "root-context" else "symlink-fallback"} for x in sorted(entries)]}

    adapter = ADAPTERS[env_id]
    form, root_surface = root_files(data, env_id, home, knobs, previous or {})
    if root_surface:
        surface("root-context", root_surface)
        marker["surfaces"]["root-context"]["form"] = form
        if env_id == "muse":
            fragment["root_context"] = {"exclusive": True}
    if adapter.skills:
        entries = skill_files(data, adapter.skills)
        if entries:
            surface("skills", entries)
    if data["system_prompt"] is not None and env_id in PROMPT_CHANNELS:
        path = ".agent-context/system-prompt.md"
        values = {path: data["system_prompt"]}
        if env_id == "pi":
            selected = knobs.get("system_prompt_files", {}).get(name, {}).get("pi", "off")
            if selected != "off":
                values[{"replace": "SYSTEM.md", "append": "APPEND_SYSTEM.md"}[selected]] = data["system_prompt"]
        surface("system-prompt", values)
        fragment["system_prompt"] = {"path": str(home / path), "channels": PROMPT_CHANNELS[env_id]}
    if data["mcp"] and env_id in {"claude_code", "codex_cli", "opencode", "antigravity"}:
        path, content, channel = mcp_file(env_id, data["mcp"])
        env_names = sorted({key for item in data["mcp"].values() for key in item.get("env_names", [])})
        surface("mcp", {path: content})
        fragment["mcp"] = {"path": str(home / path), "env_names": env_names, "channels": [channel]}
    if data.get("command_fragment"):
        fragment.update(fragment="launch-env-fragment-v9", **data["command_fragment"])
    no_collisions(files)
    return marker, files, fragment, link


def _ownership(root: Path, home: Path, state: Path, takeover: bool) -> tuple[dict[str, Any], bool]:
    _directory(root, state)
    _directory(root, home)
    entry = file_metadata(home / MARKER)
    if entry is not None and stat.S_ISLNK(entry.st_mode):
        raise ValueError(f"environment_store_untrusted: link_safety: {home / MARKER}")
    marker_bytes = _bytes(home / MARKER)
    receipt = _bytes(state / "marker.sha256")
    if marker_bytes is None and receipt is None:
        return {}, False
    if marker_bytes is None or receipt != hashlib.sha256(marker_bytes).hexdigest().encode():
        if receipt is not None:
            try:
                protocol_json.loads(marker_bytes or b"")
            except (ValueError, protocol_json.ProtocolJSONError) as exc:
                raise ValueError("environment_marker_unreadable") from exc
        if not takeover or marker_bytes is None:
            raise ValueError("environment_foreign_manager_detected")
        return {}, True
    try:
        marker = protocol_json.loads(marker_bytes)
        if not isinstance(marker, dict) or marker["mode"] != "managed-home" or marker["version"] not in (1, 2, 3, 5, 6, 7):
            raise ValueError
    except (ValueError, KeyError) as exc:
        raise ValueError("environment_marker_unreadable") from exc
    return marker, False


def _ledger_files(marker: dict[str, Any]) -> set[str]:
    return {rel for entry in marker.get("surfaces", {}).values() for rel in entry["paths"]}


def _validate_paths(marker: dict[str, Any], env_id: str, *, validated: bool = False) -> None:
    from .agent_config import validate_wire
    try:
        if not validated and marker["version"] in {1,2}:
            from .agent_env_validation import _validator
            if not _validator(f"v1/agent-environment-marker-v{marker['version']}.schema.json").is_valid(marker):
                raise ValueError("environment_marker_unreadable")
        elif not validated and marker["version"] in {5,6}:
            from .agent_env_validation import _validator
            family = "rc7-carriers-v1" if marker["version"] == 5 else "local-setup-token-v1"
            if not _validator(f"{family}/agent-environment-marker-v{marker['version']}.schema.json").is_valid(marker):
                raise ValueError("environment_marker_unreadable")
        elif not validated:
            validate_wire(f"agent-environment-marker-v{marker['version']}", marker)
    except (config.ConfigError, KeyError, TypeError) as exc:
        raise ValueError("environment_marker_unreadable") from exc
    adapter = ADAPTERS.get(env_id)
    skill_prefix = SKILLS_ONLY[env_id][1] if env_id in SKILLS_ONLY else (adapter.skills if adapter is not None else None)
    allowed = {"root-context": {adapter.root} if adapter else set(), "system-prompt": {".agent-context/system-prompt.md"},
               "mcp": {"claude_code": {".agent-context/mcp/claude_code.json"}, "codex_cli": {"csk-mcp.config.toml"},
                       "opencode": {".agent-context/mcp/opencode.json"}, "antigravity": {"config/mcp_config.json"}}.get(env_id, set())}
    if env_id == "pi":
        allowed["system-prompt"].update({"SYSTEM.md", "APPEND_SYSTEM.md"})
    try:
        for key, surface in marker["surfaces"].items():
            for rel in surface["paths"]:
                if not is_valid_portable_path(rel) or not (
                        (key == "skills" and skill_prefix and rel.startswith(skill_prefix + "/"))
                        or (key == "root-context" and env_id in {"claude_code","opencode"} and rel.startswith(".agent-context/modules/"))
                        or (key == "root-context" and env_id == "opencode" and rel == "opencode.json")
                        or rel in allowed.get(key, set())):
                    raise ValueError("environment_marker_unreadable")
    except (AttributeError, TypeError, KeyError) as exc:
        raise ValueError("environment_marker_unreadable") from exc


def _backups(root: Path, home: Path) -> list[Path]:
    base = home / BACKUP
    _directory(root, base)
    if file_metadata(base) is None:
        return []
    result = []
    for entry in base.iterdir():
        if not re.fullmatch("[1-9][0-9]*", entry.name):
            raise ValueError("environment_backup_record_unreadable")
        _directory(root, entry)
        result.append(entry)
    return sorted(result, key=lambda p: int(p.name))


def _link_matches(path: Path, target: Path) -> bool:
    meta = file_metadata(path)
    if meta is None:
        return False
    if not stat.S_ISLNK(meta.st_mode) or Path(os.readlink(path)) != target:
        raise ValueError("environment_credential_conflict")
    return True


@dataclass(frozen=True)
class StagedTree:
    path: Path


Payload = bytes | Path | StagedTree | None


def _publish(root: Path, lock: ManagerHomeLock, changes: Mapping[Path, Payload], *, natives: tuple[Path, ...] = (), binding_grant: bool = False) -> None:
    _assert_home_lock(root, lock)
    if not changes:
        return
    engine = TransactionEngine(root)
    engine.require_recovered(lock)
    with tempfile.TemporaryDirectory(prefix=".csk-env-", dir=root) as tmp:
        targets = []
        for idx, (live, value) in enumerate(changes.items()):
            boundary = next((n for n in natives if live.is_relative_to(n)), root)
            _directory(boundary, live.parent, create=True)
            stage = None
            if value is not None:
                stage = Path(tmp) / str(idx)
                if isinstance(value, StagedTree):
                    stage = value.path
                elif isinstance(value, Path):
                    stage.symlink_to(value)
                else:
                    stage.write_bytes(value)
                    stage.chmod(0o600)
            kind = "workspace-binding-grant" if binding_grant else "agent-environment"
            targets.append(MutableTarget(kind, str(live), live, stage,
                                         expected_preimage_digest=digest_target(live, kind="entry"), kind="entry"))
        plan = TransactionPlan("environment-" + uuid.uuid4().hex, str(root), tuple(targets))
        engine.prepare(lock, plan)
        engine.commit(lock, plan.transaction_id)


def _load_retained_profile(
    root: Path,
    name: str,
    env_id: str,
    pinned_lock_sha256: str,
) -> dict[str, Any]:
    """Load the verified retained profile generation ``pinned_lock_sha256`` for ``--no-track-parent`` slots."""
    from .agent_profiles import HEX, load_profile
    from .agent_profiles_store import ProfileError, checked_dir

    sha = pinned_lock_sha256.removeprefix("sha256:")
    if not isinstance(sha, str) or HEX.fullmatch(sha) is None:
        raise ValueError("slot_pinned_generation_unavailable")
    try:
        hist_root = checked_dir(root / "environments" / "history")
        hist_dir = checked_dir(hist_root / name)
        hist_file = hist_dir / sha
        if not os.path.lexists(hist_file):
            raise ValueError("slot_pinned_generation_unavailable")
        retained = load_profile(root, name, env_id, _reconciling=True, _retained=hist_file)
    except (FileNotFoundError, ProfileError) as exc:
        raise ValueError("slot_pinned_generation_unavailable") from exc
    if retained.get("pin") != "sha256:" + sha:
        raise ValueError("slot_pinned_generation_unavailable")
    return retained


def load_profile_for_slot(
    root: Path,
    profile: str | None,
    env_id: str,
    *,
    slot_tag: str | None = None,
    takeover: bool = False,
) -> dict[str, Any]:
    """Load profile data honoring ``--no-track-parent`` pinned generation BEFORE live parent G2.

    For ``track_parent=False`` slots, consults ``slot.json`` ``pinned_lock_sha256`` (or
    a legacy ownership marker's ``profile.lock_sha256``) and loads the retained
    generation directly so neither a mutated nor broken live parent G2 affects the slot.
    """
    if slot_tag is None:
        return _profile(root, profile, env_id)
    validated_tag = profile_slots.validate_slot_tag(slot_tag)
    if profile is not None and is_valid_identifier(profile):
        root_name = profile
    else:
        root_name = str(_profile(root, profile, env_id)["name"])
    slot_meta = profile_slots.read_slot_metadata(root, root_name, validated_tag)
    if slot_meta is None:
        raise profile_slots.ProfileSlotError(
            "slot_metadata_missing",
            f"slot.json is missing for slot {root_name}@{validated_tag}",
        )
    if not slot_meta.track_parent and not takeover:
        pinned_sha = slot_meta.pinned_lock_sha256
        home = managed_home(root, env_id, root_name, slot_tag=validated_tag)
        state = _state(root, root_name, env_id, slot_tag=validated_tag)
        previous, _ = _ownership(root, home, state, False)
        prev_lock = previous.get("profile", {}).get("lock_sha256") if previous else None
        valid_prev_lock = (
            prev_lock if isinstance(prev_lock, str) and re.fullmatch(r"[0-9a-f]{64}", prev_lock) else None
        )
        if pinned_sha and valid_prev_lock and pinned_sha != valid_prev_lock:
            raise ValueError("slot_pinned_generation_unavailable")
        if not pinned_sha:
            if valid_prev_lock:
                pinned_sha = valid_prev_lock
            elif bool(previous):
                raise ValueError("slot_pinned_generation_unavailable")
        if pinned_sha:
            try:
                return _load_retained_profile(root, root_name, env_id, pinned_sha)
            except ValueError:
                live = _profile(root, root_name, env_id)
                if live.get("pin") == "sha256:" + pinned_sha:
                    return live
                raise ValueError("slot_pinned_generation_unavailable")
    return _profile(root, root_name, env_id)


def _plan(
    root: Path,
    env_id: str,
    profile: str | None,
    *,
    repair: bool,
    takeover: bool = False,
    data: dict[str, Any] | None = None,
    slot_tag: str | None = None,
    tier2_sandbox: bool = False,
    dry_run: bool = False,
) -> tuple[dict[str, Any], dict[Path, Payload]]:
    slot_meta: profile_slots.SlotMetadata | None = None
    if slot_tag is not None:
        slot_tag = profile_slots.validate_slot_tag(slot_tag)
    if data is None:
        data = load_profile_for_slot(root, profile, env_id, slot_tag=slot_tag, takeover=takeover)
    if slot_tag is not None:
        slot_meta = profile_slots.read_slot_metadata(root, data["name"], slot_tag)
        if slot_meta is None:
            raise profile_slots.ProfileSlotError(
                "slot_metadata_missing",
                f"slot.json is missing for slot {data['name']}@{slot_tag}",
            )
    home = managed_home(root, env_id, data["name"], slot_tag=slot_tag)
    if repair and not dry_run:
        from . import sandbox_runtime

        sandbox_runtime.cleanup_stale_home_stubs(root, home)
        if env_id == "opencode":
            sandbox_runtime.cleanup_stale_home_stubs(root, home.parent)
    state = _state(root, data["name"], env_id, slot_tag=slot_tag)
    previous, foreign = _ownership(root, home, state, takeover)
    if slot_meta is not None and not slot_meta.track_parent and previous and not takeover:
        prev_lock = previous.get("profile", {}).get("lock_sha256")
        if (
            slot_meta.pinned_lock_sha256
            and isinstance(prev_lock, str)
            and prev_lock
            and slot_meta.pinned_lock_sha256 != prev_lock
        ):
            raise ValueError("slot_pinned_generation_unavailable")
        if isinstance(prev_lock, str) and prev_lock and data["pin"] != "sha256:" + prev_lock:
            data = _load_retained_profile(root, data["name"], env_id, prev_lock)
    if slot_tag is not None:
        source, origin_changes = _slot_origin(root, home, state, env_id, data, previous)
    else:
        from .agent_env_origin import origin
        source, origin_changes = origin(root, home, env_id, data, previous)
    marker, desired, fragment, target = _projection(
        root, data, env_id, source, previous, slot_tag=slot_tag, tier2_sandbox=tier2_sandbox
    )
    changes: dict[Path, Payload] = dict(origin_changes)
    if previous:
        _validate_paths(previous, env_id)
    backups: dict[str, bytes | Path] = {}
    if foreign:
        old = _bytes(home / MARKER)
        assert old is not None
        backups[MARKER] = old
    record = marker["passthrough"][0]
    if previous:
        permitted = marker["passthrough"]
        if previous["version"] == 1:
            permitted = [{k:v for k,v in r.items() if k in ("strategy","path")} for r in permitted]
        if previous.get("passthrough") != permitted:
            raise ValueError("environment_credential_conflict")
    euid = _posix_euid()
    if target is not None:
        link = home / record["path"]
        _directory(root, link.parent)
        correct = _link_matches(link, target)
        meta = file_metadata(target)
        if meta is not None:
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_uid != euid or meta.st_mode & 0o077:
                raise ValueError("environment_passthrough_unreadable")
            if not correct:
                changes[link] = target
        elif correct or env_id in {"muse", "antigravity"}:
            raise ValueError("environment_passthrough_detached")
    elif record["isolation"] == "isolated" and "path" in record:
        path = home / record["path"]
        _directory(root, path.parent)
        info = file_metadata(path)
        if info is not None and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                                 info.st_uid != euid or info.st_mode & 0o077):
            raise ValueError("environment_credential_conflict")
    shadows = {"pi": ("AGENTS.override.md",), "antigravity": ("config/GEMINI.md", "config/rules", "GEMINI.md", "AGENTS.md")}
    acknowledged = _settings(root).get("shadow_acknowledged", [])
    for rel in shadows.get(env_id, ()):
        path = home / rel
        _directory(root, path.parent)
        try:
            present = file_metadata(path) is not None
        except OSError:
            present = True
        if present and {"env": env_id, "path": str(path)} not in acknowledged:
            raise ValueError("environment_shadowing_path_present")
    owned = _ledger_files(previous)
    for rel in sorted(owned | desired.keys()):
        if not is_valid_portable_path(rel):
            raise ValueError("environment_marker_unreadable")
        path = home / rel
        _directory(root, path.parent)
        meta = file_metadata(path)
        if meta:
            if rel not in owned and not takeover:
                raise ValueError("environment_surface_unmanaged_conflict")
            if stat.S_ISLNK(meta.st_mode):
                old_value: bytes | Path | None = Path(os.readlink(path))
            else:
                old_value = _bytes(path)
            if rel not in owned:
                assert old_value is not None
                backups[rel] = old_value
        else:
            old_value = None
        if old_value != desired.get(rel):
            changes[path] = desired.get(rel)
    from .agent_env_seeds import plan_seeds
    changes.update(plan_seeds(root, home, state, env_id, previous, marker, data, source))
    if env_id == "opencode":
        changes.update(
            _xdg_seeds(
                root,
                home,
                source.parent,
                previous,
                marker,
                _settings(root),
                tier2_sandbox=tier2_sandbox,
            )
        )

    if backups:
        changes.update(_backup_plan(root, home, state, backups, _settings(root).get("backup_retention", 5)))
    _validate_paths(marker, env_id)
    marker_data = wire(marker)
    if previous != marker:
        changes[home / MARKER] = marker_data
        changes[state / "marker.sha256"] = hashlib.sha256(marker_data).hexdigest().encode()
    if changes and not repair:
        raise ValueError("environment_home_stale")
    return fragment, changes


def _xdg_seeds(
    root: Path,
    home: Path,
    native: Path,
    previous: dict[str, Any],
    marker: dict[str, Any],
    knobs: dict[str, Any],
    *,
    tier2_sandbox: bool = False,
) -> dict[Path, Payload]:
    allowed = set() if tier2_sandbox else set(knobs.get("xdg_seed_allowlist", {"git", "gh", "ssh"}))
    existing = set(previous.get("seed_links", []))
    if any(not is_valid_identifier(name) or name == "opencode" for name in allowed | existing):
        raise ValueError("environment_seed_unreadable")
    changes: dict[Path, Payload] = {}
    entries = []
    for name in sorted(existing | allowed):
        path = home.parent / name
        src = native / name
        try:
            info = file_metadata(path)
            source = None if tier2_sandbox else (src.stat() if file_metadata(src) else None)
        except OSError as exc:
            raise ValueError("environment_seed_unreadable") from exc
        owned = name in existing
        if info and (not owned or not stat.S_ISLNK(info.st_mode) or Path(os.readlink(path)) != src):
            if name in allowed:
                print("environment_seed_shadowed", file=sys.stderr)
            continue
        if name in allowed and source:
            if info is None:
                changes[path] = src
            entries.append(name)
        elif owned and info:
            changes[path] = None
    marker["seed_links"] = entries
    return changes


def preflight_environment(
    csk_home: Path,
    env_id: str,
    profile: str | None,
    *,
    repair: bool = True,
    slot_tag: str | None = None,
    tier2_sandbox: bool = False,
) -> None:
    fragment, changes = _plan(
        csk_home,
        env_id,
        profile,
        repair=repair,
        slot_tag=slot_tag,
        tier2_sandbox=tier2_sandbox,
    )
    if changes:
        with _lease_fd(csk_home, env_id, fragment["profile"]["name"], create=False, slot_tag=slot_tag):
            pass


def resolve_environment(
    csk_home: Path,
    env_id: str,
    profile: str | None = None,
    *,
    repair: bool = False,
    preserve_lock: bool = False,
    locked: ManagerHomeLock | None | bool = None,
    takeover: bool = False,
    record_lapse: bool = True,
    cwd: Path | None = None,
    slot_tag: str | None = None,
    tier2_sandbox: bool = False,
) -> dict[str, Any]:
    _platform(env_id)
    if locked is True or (locked not in (None, False) and not isinstance(locked, ManagerHomeLock)):
        raise TypeError("locked must be a ManagerHomeLock or None")
    if isinstance(locked, ManagerHomeLock):
        _assert_home_lock(csk_home, locked)
    if slot_tag is not None:
        slot_tag = profile_slots.validate_slot_tag(slot_tag)
    if preserve_lock and not repair or takeover and not repair:
        raise ValueError("usage")
    if repair and not preserve_lock and not isinstance(locked, ManagerHomeLock):
        with ManagerHomeLock(csk_home) as held:
            return resolve_environment(
                csk_home,
                env_id,
                profile,
                repair=repair,
                preserve_lock=preserve_lock,
                locked=held,
                takeover=takeover,
                record_lapse=record_lapse,
                cwd=cwd,
                slot_tag=slot_tag,
                tier2_sandbox=tier2_sandbox,
            )
    if isinstance(locked, ManagerHomeLock):
        TransactionEngine(csk_home).require_recovered(locked)
    else:
        TransactionEngine(csk_home).check_recovery_for_plan()
    from .agent_env_migration import selected, migrate
    legacy = None if slot_tag is not None else selected(csk_home, env_id, profile)
    from .agent_env_trust import check_grants
    check_grants(
        csk_home,
        env_id,
        cwd or Path.cwd(),
        lock=locked if isinstance(locked, ManagerHomeLock) else None,
        record_lapse=record_lapse,
        read_only=not record_lapse and not isinstance(locked, ManagerHomeLock),
    )
    if legacy:
        hint = f"csk env resolve {env_id} --profile {legacy[0]} --repair"
        if preserve_lock:
            raise ValueError("environment_repair_needs_lock_migration: " + hint)
        if not repair:
            raise ValueError("environment_home_stale: " + hint)
        with (contextlib.nullcontext(locked) if isinstance(locked, ManagerHomeLock) else ManagerHomeLock(csk_home)) as held:
            return migrate(csk_home, env_id, legacy, held)
    from .agent_profiles_store import ProfileError
    try:
        fragment, changes = _plan(
            csk_home,
            env_id,
            profile,
            repair=repair,
            takeover=takeover,
            slot_tag=slot_tag,
            tier2_sandbox=tier2_sandbox,
        )
    except ProfileError as exc:
        if exc.code != "environment_store_untrusted":
            raise
        from .agent_env_store import recover_store, store_plan
        # Always diagnose structural failures before proposing a rebuild.
        pending = store_plan(csk_home, env_id, profile, repair=repair)
        if not pending:
            raise
        with (contextlib.nullcontext(locked) if isinstance(locked, ManagerHomeLock) else ManagerHomeLock(csk_home)) as held:
            recover_store(csk_home, env_id, profile, held)
            fragment, changes = _plan(
                csk_home,
                env_id,
                profile,
                repair=repair,
                takeover=takeover,
                slot_tag=slot_tag,
                tier2_sandbox=tier2_sandbox,
            )
            if changes:
                with _lease_fd(csk_home, env_id, fragment["profile"]["name"], create=False, slot_tag=slot_tag):
                    _publish(csk_home, held, changes)
            return fragment
    if not changes:
        return fragment
    before = fragment["profile"]["lock_sha256"]
    with (contextlib.nullcontext(locked) if isinstance(locked, ManagerHomeLock) else ManagerHomeLock(csk_home)) as lock:
        lock.assert_held()
        TransactionEngine(csk_home).require_recovered(lock)
        if preserve_lock:
            from .agent_profiles import _locations, _registration
            regs, _, _ = _locations(csk_home)
            if _registration(regs, fragment["profile"]["name"])["lock"] != before:
                raise ValueError("environment_repair_failed")
        fragment, changes = _plan(
            csk_home,
            env_id,
            profile,
            repair=True,
            takeover=takeover,
            slot_tag=slot_tag,
            tier2_sandbox=tier2_sandbox,
        )
        if preserve_lock and fragment["profile"]["lock_sha256"] != before:
            raise ValueError("environment_repair_failed")
        with _lease_fd(csk_home, env_id, fragment["profile"]["name"], create=False, slot_tag=slot_tag):
            _publish(csk_home, lock, changes)
    return fragment


def ensure_home(
    csk_home: Path,
    env_id: str,
    profile: str | None = None,
    *,
    slot_tag: str | None = None,
    repair: bool = True,
    takeover: bool = False,
    locked: ManagerHomeLock | bool = False,
    cwd: Path | None = None,
    tier2_sandbox: bool = False,
) -> dict[str, Any]:
    """Ensure a managed root or slot home is materialized and current."""
    return resolve_environment(
        csk_home,
        env_id,
        profile,
        repair=repair,
        takeover=takeover,
        locked=locked,
        cwd=cwd,
        slot_tag=slot_tag,
        tier2_sandbox=tier2_sandbox,
    )


def prepare(
    csk_home: Path,
    env_id: str,
    profile: str | None = None,
    *,
    slot_tag: str | None = None,
    repair: bool = True,
    preserve_lock: bool = False,
    takeover: bool = False,
    locked: ManagerHomeLock | bool = False,
    record_lapse: bool = True,
    cwd: Path | None = None,
    tier2_sandbox: bool = False,
) -> dict[str, Any]:
    """Prepare a managed root or slot home and return its launch environment fragment."""
    return resolve_environment(
        csk_home,
        env_id,
        profile,
        repair=repair,
        preserve_lock=preserve_lock,
        takeover=takeover,
        locked=locked,
        record_lapse=record_lapse,
        cwd=cwd,
        slot_tag=slot_tag,
        tier2_sandbox=tier2_sandbox,
    )


def _backup_entries(root: Path, generation: Path, *, allowed: set[str]) -> dict[str, bytes | Path]:
    result: dict[str, bytes | Path] = {}
    for parent, dirs, names in os.walk(generation, followlinks=False, onerror=lambda error: (_ for _ in ()).throw(error)):
        _directory(root, Path(parent))
        for name in dirs.copy():
            path = Path(parent) / name
            if path.is_symlink():
                dirs.remove(name)
                names.append(name)
        for name in names:
            path = Path(parent) / name
            rel = path.relative_to(generation).as_posix()
            if not is_valid_portable_path(rel) or rel not in allowed:
                raise ValueError("environment_backup_record_unreadable")
            if path.is_symlink():
                result[rel] = Path(os.readlink(path))
            else:
                raw = _bytes(path)
                if raw is None:
                    raise ValueError("environment_backup_record_unreadable")
                result[rel] = raw
    return result


def _backup_receipt(data: Mapping[str, bytes | Path]) -> dict[str, str]:
    return {name: hashlib.sha256((b"L" + os.fsencode(value)) if isinstance(value, Path) else b"F" + value).hexdigest()
            for name, value in data.items()}


def _owned_backups(root: Path, home: Path, state: Path) -> list[Path]:
    folder = state / "backups"
    _directory(root, folder)
    if file_metadata(folder) is None:
        return []
    ids = []
    for receipt in folder.iterdir():
        if not re.fullmatch("[1-9][0-9]*", receipt.name):
            raise ValueError("environment_backup_record_unreadable")
        generation = home / BACKUP / receipt.name
        _directory(home, generation)
        if file_metadata(generation) is None or _bytes(receipt) is None:
            raise ValueError("environment_backup_record_unreadable")
        ids.append(generation)
    return sorted(ids, key=lambda path: int(path.name))


def _verified_backup(root: Path, home: Path, state: Path, generation: Path) -> dict[str, bytes | Path]:
    path = state / "backups" / generation.name
    _directory(root, path.parent)
    try:
        recorded = protocol_json.loads(_bytes(path) or b"")
        if not isinstance(recorded, dict) or not recorded:
            raise ValueError
        for name in recorded:
            if not is_valid_portable_path(name) or name in {"auth.json", ".credentials.json", ".claude.json", "config.toml"}:
                raise ValueError
        files = _backup_entries(home, generation, allowed=set(recorded))
        if _backup_receipt(files) != recorded:
            raise ValueError
        return files
    except (ValueError, TypeError, OSError, protocol_json.ProtocolJSONError) as exc:
        raise ValueError("environment_backup_record_unreadable") from exc


def _backup_plan(root: Path, home: Path, state: Path, data: Mapping[str, bytes | Path], retained: int) -> dict[Path, Payload]:
    all_generations = _backups(home, home)
    owned = _owned_backups(root, home, state)
    generation = str(int(all_generations[-1].name) + 1 if all_generations else 1)
    changes: dict[Path, Payload] = {home / BACKUP / generation / key: value for key, value in data.items()}
    changes[state / "backups" / generation] = wire(_backup_receipt(data))
    prune = owned[:max(0, len(owned) + 1 - retained)] if retained else []
    for old in prune:
        _verified_backup(root, home, state, old)
        changes[old] = None
        changes[state / "backups" / old.name] = None
    return changes


def _native_plan(root: Path, env_id: str, name: str, *, takeover: bool = False,
                 remove: bool = False, restore: bool = False) -> tuple[Path, dict[Path, Payload]]:
    from .agent_env_adapters import native_path
    if env_id in {"muse", "antigravity"}:
        if remove:
            raise ValueError("environment_in_place_unsupported")
        return root, {}
    native = Path.home() / SKILLS_ONLY[env_id][0] if env_id in SKILLS_ONLY else native_path(env_id)
    _directory(Path.home(), native)
    _directory(root, root)
    state = root / "environments" / "native-ownership" / env_id
    _directory(root, state)
    receipt_path = state / "receipt"
    receipt = _bytes(receipt_path)
    old = _bytes(native / MARKER)
    previous: dict[str, Any] = {}
    foreign = old is not None and (receipt != hashlib.sha256(old).hexdigest().encode())
    if foreign and (not takeover or remove) or receipt is not None and old is None:
        raise ValueError("environment_foreign_manager_detected")
    if old is not None and not foreign:
        previous = protocol_json.loads(old)
        if previous.get("mode") not in {"copied", "linked"} or previous.get("version") != 3:
            raise ValueError("environment_marker_unreadable")
        _validate_paths(previous, env_id)
    if remove and not previous:
        raise ValueError("environment_in_place_unmanaged")
    data = _profile(root, name, env_id)
    if remove and previous["profile"]["name"] != name:
        raise ValueError("environment_profile_mismatch")
    knobs = _settings(root)
    mode = knobs.get("in_place_mode", {}).get(env_id, "linked")
    marker = dict(version=3, hash_version=2, mode=mode, profile=data["marker_profile"],
                  members=data["members"], precedence=data["precedence"], surfaces={})
    changes: dict[Path, Payload] = {}
    backups: dict[str, bytes | Path] = {}
    if foreign and old is not None:
        backups[MARKER] = old
    surfaces: dict[str, dict[str, bytes]] = {}
    form = "monolithic"
    skill_prefix = SKILLS_ONLY[env_id][1] if env_id in SKILLS_ONLY else ADAPTERS[env_id].skills
    if not remove:
        if env_id not in SKILLS_ONLY:
            form, roots = root_files(data, env_id, native, knobs, previous, native=True)
            if roots:
                surfaces["root-context"] = roots
        if skill_prefix:
            entries = skill_files(data, skill_prefix)
            if entries:
                surfaces["skills"] = entries
    desired: dict[str, Payload] = {}
    for surface, entries in surfaces.items():
        entry: dict[str, Any] = {"paths": sorted(entries), "content_sha256": tree_hash(entries)}
        if surface == "root-context":
            entry["form"] = form
        if mode == "linked":
            entry["copies"] = []
        for rel, content in entries.items():
            copy_claude = env_id == "claude_code" and rel == ADAPTERS[env_id].root
            if mode == "linked" and not copy_claude:
                obj = state / "objects" / hashlib.sha256(content).hexdigest()
                _directory(root, obj.parent)
                existing = _bytes(obj)
                if existing is None:
                    changes[obj] = content
                elif existing != content:
                    raise ValueError("environment_store_untrusted")
                desired[rel] = obj
            else:
                desired[rel] = content
                if mode == "linked":
                    entry["copies"].append({"path": rel, "reason": "claude-code-root-context"})
        marker["surfaces"][surface] = entry
    owned = _ledger_files(previous)
    if not desired and not previous and not foreign:
        return native, {}
    _validate_paths(previous, env_id) if previous else None
    for rel in sorted(owned | desired.keys()):
        path = native / rel
        _directory(native, path.parent)
        info = file_metadata(path)
        if info and rel not in owned and not takeover:
            raise ValueError("environment_surface_unmanaged_conflict")
        current = Path(os.readlink(path)) if info and stat.S_ISLNK(info.st_mode) else _bytes(path)
        if info and rel not in owned:
            assert current is not None
            backups[rel] = current
        if current != desired.get(rel):
            changes[path] = desired.get(rel)
    generations = _owned_backups(root, native, state)
    if backups:
        changes.update(_backup_plan(root, native, state, backups, knobs.get("backup_retention", 5)))
    if remove:
        changes.update({native / MARKER: None, receipt_path: None})
        if restore and generations:
            for k, value in _verified_backup(root, native, state, generations[-1]).items():
                changes[native / k] = value
    elif previous != marker:
        payload = wire(marker)
        changes.update({native / MARKER: payload, receipt_path: hashlib.sha256(payload).hexdigest().encode()})
    return native, changes


def plan_activation(root: Path, targets: list[str], name: str, lock: ManagerHomeLock, *, takeover: bool = False, explicit_target: bool = False) -> dict[Path, Payload]:
    _assert_home_lock(root, lock)
    combined: dict[Path, Payload] = {}
    from .agent_env_secondary import TARGET, plan
    for env_id in targets:
        if env_id == TARGET:
            continue
        managed = {} if env_id in SKILLS_ONLY else _plan(root, env_id, name, repair=True, takeover=takeover)[1]
        if managed:
            with _lease_fd(root, env_id, name, create=False):
                pass
        _, native = _native_plan(root, env_id, name, takeover=takeover)
        global_skills = _native_plan(root, "windsurf", name, takeover=takeover)[1] if env_id == "opencode" else {}
        for group in (managed, native, global_skills):
            for path, payload in group.items():
                if path in combined and combined[path] != payload:
                    raise ValueError("environment_surface_unmanaged_conflict")
                combined[path] = payload
    _, secondary = plan(root, name, targets, takeover, explicit_target=explicit_target)
    if combined.keys() & secondary.keys():
        raise ValueError("environment_surface_unmanaged_conflict")
    combined.update(secondary)
    return combined


def publish_activation(root: Path, targets: list[str], lock: ManagerHomeLock, changes: dict[Path, Payload], *, explicit_target: bool = False, binding_grant: bool = False) -> None:
    _assert_home_lock(root, lock)
    from .agent_env_adapters import native_path
    from .agent_env_secondary import TARGET, probe
    paths = [Path.home() / SKILLS_ONLY[e][0] if e in SKILLS_ONLY else native_path(e) for e in targets if e != TARGET]
    if "opencode" in targets:
        paths.append(Path.home() / ".agents")
    if TARGET in targets:
        knobs = _settings(root)
        if explicit_target:
            knobs = {**knobs, "targets":{**knobs.get("targets",{}), TARGET:{"participation":"enabled"}}}
        target, _ = probe(root, knobs)
        if target is not None:
            paths.append(target)
    _publish(root, lock, changes, natives=tuple(paths), binding_grant=binding_grant)


def preflight_in_place(root: Path, env_id: str, name: str, *, takeover: bool = False) -> None:
    _native_plan(root, env_id, name, takeover=takeover)


def materialize_in_place(root: Path, env_id: str, name: str, lock: ManagerHomeLock, *, takeover: bool = False) -> None:
    _assert_home_lock(root, lock)
    native, changes = _native_plan(root, env_id, name, takeover=takeover)
    _publish(root, lock, changes, natives=(native,))


def _unmanage(root: Path, env_id: str, name: str, restore: bool) -> None:
    from .agent_config import plan_knob
    with ManagerHomeLock(root) as lock:
        native, changes = _native_plan(root, env_id, name, remove=True, restore=restore)
        knobs = _settings(root)
        scoped = knobs.get("scoped_current", {})
        if scoped.get(env_id) == name:
            changes.update(plan_knob("scoped_current", {k: v for k, v in scoped.items() if k != env_id}))
        elif knobs.get("current_profile") == name:
            changes.update(plan_knob("current_profile", None))
        _publish(root, lock, changes, natives=(native,))


def _scrub(root: Path, env_id: str, profile: str, days: int) -> int:
    from .agent_env_adapters import native_path
    if days < 0:
        raise ValueError("usage")
    native = Path.home() / SKILLS_ONLY[env_id][0] if env_id in SKILLS_ONLY else native_path(env_id)
    native_state = root / "environments" / "native-ownership" / env_id
    areas = [(native, native_state)]
    if env_id in ADAPTERS:
        areas.append((managed_home(root, env_id, profile), _state(root, profile, env_id)))
    count = 0
    changes: dict[Path, Payload] = {}
    with ManagerHomeLock(root) as lock:
        if env_id in ADAPTERS:
            with _lease_fd(root, env_id, profile, create=False):
                pass
        for base, state in areas:
            for generation in _owned_backups(root, base, state):
                if time.time() - generation.stat().st_mtime < days * 86400:
                    continue
                _verified_backup(root, base, state, generation)
                changes[generation] = None
                changes[state / "backups" / generation.name] = None
                count += 1
        _publish(root, lock, changes, natives=(native,))
    return count


def _select_env_id(args: argparse.Namespace, *, required: bool = True, strict: bool = True) -> str:
    positional: str | None = getattr(args, "env_id", None)
    flag_harness: str | None = getattr(args, "harness", None)
    raw: str | None
    if positional and flag_harness:
        if HARNESS_ALIASES.get(positional, positional) != HARNESS_ALIASES.get(flag_harness, flag_harness):
            raise ValueError("usage")
        raw = flag_harness
    else:
        raw = flag_harness or positional
    if not raw:
        if required:
            raise ValueError("usage")
        return ""
    if strict:
        return resolve_harness_id(raw)
    return HARNESS_ALIASES.get(raw, raw)


def _action(args: argparse.Namespace) -> int:
    import json
    if os.name != "posix":
        raise ValueError("environment_platform_unsupported")
    root = config.config_path().parent
    raw_env_id: str = getattr(args, "env_id", "") or ""
    env_id = HARNESS_ALIASES.get(raw_env_id, raw_env_id) if raw_env_id else ""
    if args.env_action == "resolve":
        if args.dry_run:
            if not args.repair or args.takeover:
                raise ValueError("usage")
            from .agent_env_store import store_plan
            pending = store_plan(root, env_id, args.profile, repair=True, dry=True)
            if pending:
                print("would-rebuild-untrusted-store")
            else:
                _, changes = _plan(root, env_id, args.profile, repair=True, dry_run=True)
                print("would-repair-home" if changes else "current")
            return 0
        fragment = resolve_environment(root, env_id, args.profile, repair=args.repair, preserve_lock=args.preserve_lock,
                                       takeover=args.takeover)
        if env_id == "codex_cli":
            from .agent_env_seeds import report_seed, seed_status
            name = fragment["profile"]["name"]
            marker, _ = _ownership(root, managed_home(root, env_id, name), _state(root, name, env_id), False)
            if not marker or marker["profile"]["lock_sha256"] != fragment["profile"]["lock_sha256"]:
                raise ValueError("environment_home_stale")
            report_seed(seed_status(marker))
        if args.format != "json" and fragment.get("codex_settings"):
            raise ValueError("codex_settings_unsupported")
        if args.format == "json":
            write_wire_json(wire(fragment))
        else:
            if args.format == "env" and any(terminal_text(v) != v for v in fragment["env"].values()):
                raise ValueError("environment_value_not_representable")
            exports = [f"export {k}={shell_word(v)}" if args.format == "shell" else f"{k}={v}"
                       for k, v in fragment["env"].items()]
            if args.format == "shell" and fragment.get("command_root") and fragment.get("path_prepend"):
                from .agent_profiles import verify_command_root
                command_path = verify_command_root(root, fragment)
                exports.append("export PATH=" + shell_word(str(command_path)) + ':"$PATH"')
            print("\n".join(exports))
    elif args.env_action == "repair":
        selected_env = _select_env_id(args, required=False, strict=True)
        cfg = config.load_config(quiet=True)
        targets = [selected_env] if selected_env else ([e for e in cfg.default_agents if e in ADAPTERS] or ["claude_code"])
        results: list[dict[str, Any]] = []
        for target_env in targets:
            if args.dry_run:
                from .agent_env_store import store_plan
                pending = store_plan(root, target_env, args.profile, repair=True, dry=True)
                if pending:
                    state_label = "would-rebuild-untrusted-store"
                else:
                    _, changes = _plan(root, target_env, args.profile, repair=True, dry_run=True)
                    state_label = "would-repair-home" if changes else "current"
                results.append({"environment": target_env, "status": state_label, "dry_run": True})
            else:
                fragment = resolve_environment(
                    root, target_env, args.profile,
                    repair=True, preserve_lock=args.preserve_lock, takeover=args.takeover,
                )
                results.append({
                    "environment": target_env,
                    "profile": fragment["profile"]["name"],
                    "status": "repaired",
                    "dry_run": False,
                })
        if args.json:
            print(json.dumps(results[0] if selected_env else results, sort_keys=True))
        else:
            for item in results:
                print(f"{terminal_text(item['environment'])}: {terminal_text(item['status'])}")
        return 0
    elif args.env_action == "materialize":
        target_env = _select_env_id(args, required=True, strict=True)
        from .agent_env_snapshot import snapshot
        if args.manifest_only and args.format != "json":
            raise ValueError("usage")
        payload = snapshot(root, target_env, args.profile, args.into)
        if args.format == "json":
            write_wire_json(payload)
        else:
            print(terminal_text(args.into))
    elif args.env_action == "trust":
        if args.trust_operation == "unbind":
            from .agent_env_bind import retire
            with ManagerHomeLock(root) as held:
                _publish(root, held, retire(root, binding_id=args.binding_id))
            return 0
        from .agent_env_trust import trust_action
        args.env_id = HARNESS_ALIASES.get(args.env_id, args.env_id)
        print(json.dumps(trust_action(root, args)))
    elif args.env_action == "status":
        env_id = _select_env_id(args, required=False, strict=True)
        from . import status
        cfg = config.load_config(quiet=True)
        status.warn_permissive_posture(cfg)
        posture = status.security_posture_rows(cfg) if cfg.schema_version >= 2 else []
        rows = []
        selected = [env_id] if env_id else list(ADAPTERS)
        participants = set(cfg.default_agents) if not env_id else {env_id}
        for entry in selected:
            row: dict[str, Any] = {"environment": entry, "current": False}
            try:
                from .agent_env_migration import selected as select_legacy, legacy_status
                legacy = select_legacy(root, entry, args.profile)
                if legacy:
                    rows.append(legacy_status(root, entry, legacy))
                    continue
                data = _profile(root, args.profile, entry)
                name = data["name"]
                home = managed_home(root, entry, name)
                _directory(root, home)
                from .agent_env_origin import origin
                previous, _ = _ownership(root, home, _state(root, name, entry), False)
                source, _ = origin(root, home, entry, data, previous)
                record, link, store = credential_policy(entry, name, _settings(root), source)
                from .agent_process_lease import status as local_lease_status
                row.update(profile=name, home=str(home), lease=local_lease_status(root, name, entry),
                           **login_readiness(home, record, link, store))
                if entry == "codex_cli" and previous:
                    from .agent_env_seeds import seed_status
                    row["codex_seed"] = seed_status(previous)
                if entry in {"claude_code","codex_cli"}:
                    from .agent_env_secondary import TARGET, probe
                    target_path, target_status = probe(root, _settings(root))
                    row["secondary_target"] = {"id":TARGET, "participation":target_status,
                        "home":str(target_path) if target_path is not None else None, "ungoverned":["mcp","commands/"]}
                from .agent_env_trust import check_grants
                check_grants(root, entry, Path.cwd(), record_lapse=False)
                _plan(root, entry, name, repair=False, data=data)
                row.update(current=True, backup_generations=len(_backups(root, home)))
            except (ValueError, OSError) as exc:
                row["diagnostic"] = str(exc)
                if getattr(exc, "code", None) == "environment_store_untrusted":
                    from .agent_env_store import store_plan
                    try:
                        store_plan(root, entry, args.profile, repair=False)
                    except (ValueError, OSError) as reason:
                        row["diagnostic"] = str(reason)
            rows.append(row)
        if posture:
            for row in rows:
                row["security_posture_rows"] = posture
        print(json.dumps(rows, sort_keys=True))
        if args.check:
            errors = status.posture_check_errors(cfg)
            for error in errors:
                print(error, file=sys.stderr)
            if errors:
                from .exit_codes import EXIT_POLICY
                return EXIT_POLICY
        if args.check and any(not r["current"] or r.get("login") != "present" for r in rows if r["environment"] in participants):
            return 1
    else:
        name = _profile(root, args.profile, env_id)["name"]
        if args.env_action == "unmanage":
            _unmanage(root, env_id, name, args.restore_backups)
        elif args.env_action == "backups":
            print(_scrub(root, env_id, name, args.older_than))
    return 0


def _suppress_advanced_help(commands: Any, visible: set[str]) -> None:
    actions = getattr(commands, "_choices_actions", None)
    if isinstance(actions, list):
        actions[:] = [a for a in actions if getattr(a, "dest", None) in visible]


def register_env(subparsers: Any) -> None:
    from .agent_config import register_config
    group = subparsers.add_parser(
        "env",
        help="Inspect, materialize, and repair managed agent homes",
        epilog=(
            "Primary commands: status, materialize, repair.\n"
            "Legacy/advanced commands remain available: resolve, unmanage, origin, lease, login, "
            "credential, posture, project-context, validate, verify-policy, backups, trust, config."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = group.add_subparsers(
        dest="env_action",
        required=True,
        metavar="{status,materialize,repair}",
    )
    # Primary minimal surface
    st = commands.add_parser("status", help="Show read-only status of managed agent homes")
    st.add_argument("env_id", nargs="?", metavar="HARNESS")
    st.add_argument("--harness", choices=sorted(HARNESS_ALIASES), help="Target agent harness")
    st.add_argument("--profile")
    st.add_argument("--json", action="store_true")
    st.add_argument("--check", action="store_true")
    st.set_defaults(agent_handler=_action)

    mat = commands.add_parser("materialize", help="Export a portable verified environment snapshot")
    mat.add_argument("env_id", nargs="?", metavar="HARNESS")
    mat.add_argument("--harness", choices=sorted(HARNESS_ALIASES), help="Target agent harness")
    mat.add_argument("--profile")
    dest = mat.add_mutually_exclusive_group(required=True)
    dest.add_argument("--into", type=Path)
    dest.add_argument("--manifest-only", action="store_true")
    mat.add_argument("--format", choices=["json"])
    mat.set_defaults(agent_handler=_action)

    rep = commands.add_parser("repair", help="Explicitly repair stale or drifted managed agent homes")
    rep.add_argument("env_id", nargs="?", metavar="HARNESS")
    rep.add_argument("--harness", choices=sorted(HARNESS_ALIASES), help="Target agent harness")
    rep.add_argument("--profile")
    rep.add_argument("--dry-run", action="store_true", help="Plan repair without writing")
    rep.add_argument("--preserve-lock", action="store_true")
    rep.add_argument("--takeover", action="store_true")
    rep.add_argument("--json", action="store_true")
    rep.set_defaults(agent_handler=_action)

    # Legacy / advanced subcommands kept functional, suppressed from primary help
    register_config(commands)
    from .agent_env_origin import register_origin
    register_origin(commands)
    from .agent_machine_claude import register as register_claude_env
    register_claude_env(commands)
    from .agent_leases import register_lease
    register_lease(commands)
    from .agent_login import register_login, register_credential
    register_login(commands)
    register_credential(commands)
    from .agent_posture import register_posture
    register_posture(commands)
    from .agent_project_context import register as register_project_context
    register_project_context(commands)
    from .agent_env_validation import register_validate
    register_validate(commands)
    from .agent_env_store import inspect_policy
    verify = commands.add_parser("verify-policy")
    verify.add_argument("file", type=Path)
    verify.set_defaults(agent_handler=inspect_policy)
    for name in ("resolve", "unmanage", "backups", "trust"):
        cmd = commands.add_parser(name)
        if name == "backups":
            cmd = cmd.add_subparsers(required=True).add_parser("scrub")
            cmd.add_argument("--older-than", type=int, default=0)
        if name == "trust":
            operations = cmd.add_subparsers(dest="trust_operation", required=True)
            from .agent_workspace_policy import register as register_policy
            register_policy(operations)
            unbind = operations.add_parser("unbind")
            unbind.add_argument("binding_id")
            unbind.set_defaults(agent_handler=_action)
            for op in ("add", "list", "remove"):
                sub = operations.add_parser(op)
                sub.add_argument("env_id")
                if op != "list":
                    sub.add_argument("path")
                if op == "add":
                    sub.add_argument("--reason", required=True)
                sub.set_defaults(agent_handler=_action)
            continue
        cmd.add_argument("env_id")
        cmd.add_argument("--profile")
        cmd.set_defaults(agent_handler=_action)
        if name == "resolve":
            cmd.add_argument("--repair", action="store_true")
            cmd.add_argument("--dry-run", action="store_true")
            cmd.add_argument("--preserve-lock", action="store_true")
            cmd.add_argument("--takeover", action="store_true")
            cmd.add_argument("--format", choices=("json", "env", "shell"), default="json",
                             help="JSON fragment, single-line assignments (env), or Bash/Zsh exports (shell)")
        elif name == "unmanage":
            cmd.add_argument("--restore-backups", action="store_true")
    _suppress_advanced_help(commands, {"status", "materialize", "repair"})
