"""The Xcode managed target selected by its documented per-user override."""
from __future__ import annotations

import os
import plistlib
import stat
import sys
from pathlib import Path
from typing import Any

from .agent_env_adapters import ADAPTERS, file_metadata, native_path, tree_hash, wire
from .agent_env_surfaces import no_collisions, skills
from . import protocol_json

TARGET = "xcode-coding-assistant"
PREF_KEY = "IDEChatOverrideAgenticHomeDirectory"


def probe(root: Path, knobs: dict[str, Any]) -> tuple[Path | None, str]:
    from .agent_env import _directory
    targets = knobs.get("targets", {})
    if set(targets) - {TARGET}:
        raise ValueError("environment_target_unknown")
    cfg = targets.get(TARGET, {})
    mode = cfg.get("participation", "auto")
    if mode == "off":
        return None, "off"
    if sys.platform != "darwin":
        if mode == "enabled":
            raise ValueError("environment_target_platform_unsupported")
        return None, "not-present"
    user = Path.home()
    pref = user / "Library/Preferences/com.apple.dt.Xcode.plist"
    _directory(user, pref.parent)
    meta = file_metadata(pref)
    value = None
    if meta is not None:
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o022:
            raise ValueError("environment_target_probe_unreadable")
        try:
            doc = plistlib.loads(protocol_json.read_bytes(pref, follow_symlinks=False))
            value = doc.get(PREF_KEY)
        except (OSError, ValueError, AttributeError, plistlib.InvalidFileException) as exc:
            raise ValueError("environment_target_probe_unreadable") from exc
    if value is None:
        if mode == "enabled":
            raise ValueError("environment_xcode_default_path_stub")
        return None, "default-path-unknown"
    if not isinstance(value, str) or not value.startswith("/") or ".." in Path(value).parts:
        raise ValueError("environment_target_probe_unreadable")
    target = Path(value)
    if target == user or not target.is_relative_to(user) or target.is_relative_to(root):
        raise ValueError("environment_target_probe_unreadable")
    for env_id in ADAPTERS:
        known = native_path(env_id)
        if known.is_relative_to(target) or target.is_relative_to(known):
            raise ValueError("environment_target_probe_unreadable")
    _directory(user, target)
    if file_metadata(target) is None:
        return None, "not-present"
    if mode != "enabled" and not cfg.get("consented"):
        return target, "consent-required"
    return target, "participating"


def plan(root: Path, name: str, envs: list[str], takeover: bool, *, explicit_target: bool = False) -> tuple[Path | None, dict[Path, Any]]:
    from .agent_env import _backup_plan, _bytes, _directory, _ledger_files, _profile, _settings, MARKER
    import hashlib
    adapters = ("claude_code","codex_cli")
    if TARGET not in envs:
        return None, {}
    knobs = _settings(root)
    if explicit_target:
        knobs = {**knobs, "targets":{**knobs.get("targets",{}), TARGET:{"participation":"enabled"}}}
    target, state = probe(root, knobs)
    if state == "consent-required":
        raise ValueError("environment_target_consent_required: " + TARGET)
    if target is None:
        if explicit_target:
            raise ValueError("environment_target_missing")
        return None, {}
    receipt = root / "environments" / "target-ownership" / TARGET
    _directory(root, receipt)
    old = _bytes(target / MARKER)
    sig = _bytes(receipt / "marker.sha256")
    owned = set()
    backups: dict[str,bytes | Path] = {}
    if sig:
        if old is None or hashlib.sha256(old).hexdigest().encode() != sig:
            raise ValueError("environment_marker_unreadable")
        prior = protocol_json.loads(old)
        if prior.get("mode") != "copied":
            raise ValueError("environment_marker_unreadable")
        owned = _ledger_files(prior)
        from .identifiers import is_valid_portable_path
        if any(not is_valid_portable_path(p) or not (p in {"AGENTS.md","CLAUDE.md"} or p.startswith("skills/")) for p in owned):
            raise ValueError("environment_marker_unreadable")
    elif old is not None:
        if not takeover:
            raise ValueError("environment_foreign_manager_detected")
        backups[MARKER] = old
    roots: dict[str,bytes] = {}
    skill_data: dict[str,bytes] = {}
    for env_id in adapters:
        data = _profile(root, name, env_id)
        if data["root_context"] is not None:
            roots[ADAPTERS[env_id].root] = data["root_context"]
        projected = skills(data, "skills")
        if any(skill_data[k] != projected[k] for k in skill_data.keys() & projected.keys()):
            raise ValueError("environment_surface_unmanaged_conflict")
        skill_data.update(projected)
    desired = {**roots, **skill_data}
    no_collisions(desired)
    if not desired and not owned:
        return target, {}
    surfaces = {}
    if roots:
        surfaces["root-context"] = {"paths":sorted(roots),"content_sha256":tree_hash(roots),"form":"monolithic"}
    if skill_data:
        surfaces["skills"] = {"paths":sorted(skill_data),"content_sha256":tree_hash(skill_data)}
    marker = wire(dict(version=3,hash_version=2,mode="copied",profile=data["marker_profile"],
                       members=data["members"],precedence=data["precedence"],surfaces=surfaces))
    changes: dict[Path, Any] = {}
    for rel in owned | desired.keys():
        path = target / rel
        _directory(target, path.parent)
        info = file_metadata(path)
        if info and rel not in owned and not takeover:
            raise ValueError("environment_surface_unmanaged_conflict")
        current: bytes | Path | None
        if info and stat.S_ISLNK(info.st_mode):
            current = Path(os.readlink(path))
        else:
            current = _bytes(path)
        if current is not None and rel not in owned:
            backups[rel] = current
        if current != desired.get(rel):
            changes[path] = desired.get(rel)
    if backups:
        changes.update(_backup_plan(root, target, receipt, backups, _settings(root).get("backup_retention",5)))
    if old != marker:
        changes[target / MARKER] = marker
        changes[receipt / "marker.sha256"] = hashlib.sha256(marker).hexdigest().encode()
    return target, changes
