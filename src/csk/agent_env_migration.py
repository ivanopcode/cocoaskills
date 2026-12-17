"""Identity-only v1→v2 migration from the locked bytes, without source resolution."""
from __future__ import annotations

import contextlib
import hashlib
import tempfile
from pathlib import Path
from typing import Any

from . import protocol_json
from .agent_env_validation import _validator, _semantic
from .agent_profiles_store import scan, digest, write_tree, record, Package, ProfileError
from .locking import ManagerHomeLock


def selected(root: Path, env_id: str, profile: str | None) -> tuple[str, dict[str, Any], dict[str, Any]] | None:
    from .agent_profiles import _locations, _registration, _load_config, _pin
    cfg = _load_config(root)
    name = profile or cfg.environments.get("scoped_current", {}).get(env_id) or cfg.environments.get("current_profile")
    if not name:
        return None
    try:
        regs, _, locks = _locations(root)
        meta = _registration(regs, name)
        lock = record(locks / meta["lock"])
    except FileNotFoundError:
        return None
    except ProfileError as exc:
        if exc.code == "profile_unknown":
            return None
        raise
    if not isinstance(lock, dict) or lock.get("schema_version") != 1:
        return None
    schema = "v1/context-lock-v1.schema.json"
    if not _validator(schema).is_valid(lock) or _pin(lock) != meta["lock"]:
        raise ValueError("environment_store_untrusted")
    _semantic(schema, lock)
    if cfg.agent_policy().get("overlays", {}).get(name, []) != meta["overlays"]:
        raise ValueError("composition_lock_mismatch")
    return name, meta, lock


def _v1(files: dict[str, bytes]) -> str:
    if any(b"\0" in value for value in files.values()):
        raise ValueError("environment_store_untrusted")
    return hashlib.sha256(b"\0".join(name.encode() + b"\0" + raw for name, raw in sorted(files.items()))).hexdigest()


def migrate(root: Path, env_id: str, legacy: tuple[str,dict[str,Any],dict[str,Any]], lock: ManagerHomeLock) -> dict[str, Any]:
    from .agent_env import _directory, _plan, _publish, ensure_profile_idle, Payload, StagedTree
    from .agent_profiles import _locations, _load_config, _pin, expected_git_digest, project_verified
    from .agent_profiles_graph import read_manifest
    name, meta, source_lock = legacy
    current = selected(root, env_id, name)
    if current != legacy:
        raise ValueError("environment_repair_failed")
    ensure_profile_idle(root, name, locked=lock)
    regs, store, locks = _locations(root)
    cfg = _load_config(root)
    entries = {(r["kind"],r["name"]):r for r in meta["entries"]}
    changes: dict[Path, Payload] = {}
    pairs = []
    packages = []
    with tempfile.TemporaryDirectory(prefix=".csk-migration-", dir=root) as scratch:
        shadow = Path(scratch)
        for m in source_lock["members"]:
            row = entries.get((m["kind"],m["name"]))
            if row is None:
                raise ValueError("environment_store_untrusted")
            ident = row["digest"]
            if not isinstance(ident,str) or len(ident) != 64 or any(c not in "0123456789abcdef" for c in ident):
                raise ValueError("environment_store_untrusted")
            files, dirs = scan(store / ident)
            new_hash = digest(files)
            member = dict(m)
            if "state_sha256" in m:
                if ident != m["state_sha256"] or _v1(files) != ident:
                    raise ValueError("environment_store_untrusted")
                member["state_sha256"] = new_hash
                scan(Path(row["source"]["path"]), source=True, metadata=True)
            elif ident != new_hash or expected_git_digest(root, m) != new_hash:
                raise ValueError("environment_store_untrusted")
            manifest = read_manifest(m["kind"], files, dirs, path="state_sha256" in m)
            package = Package(manifest, files, dirs, row["source"], member)
            packages.append(package)
            pairs.append({**row, "digest":new_hash})
            tree = shadow / new_hash
            if not tree.exists():
                tree.mkdir(mode=0o700)
                write_tree(tree, files, dirs)
            target = store / new_hash
            if target.exists() or target.is_symlink():
                if digest(scan(target)[0]) != new_hash:
                    raise ValueError("environment_store_untrusted")
            else:
                changes[target] = StagedTree(tree)
        if len(entries) != len(packages) or len(entries) != len(meta["entries"]):
            raise ValueError("environment_store_untrusted")
        successor = {**source_lock,"members":[p.member for p in packages],"schema_version":2,"hash_version":2}
        pin = _pin(successor)
        new_meta = {**meta, "entries":pairs, "lock":pin, "previous":meta["lock"]}
        if (locks / pin).exists():
            if record(locks / pin) != successor:
                raise ValueError("environment_store_untrusted")
        else:
            changes[locks / pin] = protocol_json.canonical_bytes(successor)
        changes[regs / (name + ".json")] = protocol_json.canonical_bytes(new_meta)
        history = store.parent / "history" / name
        _directory(root, history)
        for digest_key, registration in ((meta["lock"], meta), (pin, new_meta)):
            item = history / digest_key
            try:
                retained = record(item)
            except FileNotFoundError:
                changes[item] = protocol_json.canonical_bytes(registration)
            else:
                if retained != registration:
                    raise ValueError("environment_store_untrusted")
        data = project_verified(root, cfg, cfg.agent_policy(), name, new_meta, successor, packages, shadow, env_id)
        fragment, surfaces = _plan(root, env_id, name, repair=True, data=data)
        changes.update(surfaces)
        _publish(root, lock, changes)
        return fragment


def legacy_status(root: Path, env_id: str, legacy: tuple[str,dict[str,Any],dict[str,Any]]) -> dict[str,Any]:
    """Read pre-framing-2 state without acquiring a mutation lock or migrating it."""
    from .agent_env import _bytes, _directory, _state, _validate_paths, managed_home, MARKER
    from .agent_env_adapters import credential_policy, login_readiness
    from .agent_profiles import _locations, _load_config, expected_git_digest
    from .agent_env_origin import origin
    from .agent_env_store import structure
    name, meta, lock = legacy
    home = managed_home(root, env_id, name)
    side = _state(root, name, env_id)
    _, store, _ = _locations(root)
    entries = {(r["kind"],r["name"]):r for r in meta["entries"]}
    for m in lock["members"]:
        r = entries[(m["kind"],m["name"])]
        expected = m.get("state_sha256") or expected_git_digest(root, m)
        if r["digest"] != expected:
            raise ValueError("environment_store_untrusted")
        structure(store / expected, m["kind"])
        files, _ = scan(store / expected)
        if (_v1(files) if "state_sha256" in m else digest(files)) != expected:
            raise ValueError("environment_store_untrusted")
    _directory(root, home)
    _directory(root, side)
    raw = _bytes(home / MARKER)
    if raw is None:
        raise ValueError("environment_home_stale")
    if _bytes(side / "marker.sha256") != hashlib.sha256(raw).hexdigest().encode():
        raise ValueError("environment_foreign_manager_detected")
    marker = protocol_json.loads(raw)
    if marker.get("version") not in (1,2) or marker["profile"]["lock_sha256"] != meta["lock"]:
        raise ValueError("environment_home_stale")
    schema = "v1/agent-environment-marker-v" + str(marker["version"]) + ".schema.json"
    if not _validator(schema).is_valid(marker):
        raise ValueError("environment_marker_unreadable")
    _semantic(schema, marker)
    _validate_paths(marker, env_id, validated=True)
    for surface in marker["surfaces"].values():
        captured = {}
        for rel in surface["paths"]:
            _directory(root, (home / rel).parent)
            value = _bytes(home / rel)
            if value is None:
                raise ValueError("environment_home_stale")
            captured[rel] = value
        if "sha256:" + _v1(captured) != surface["content_sha256"]:
            raise ValueError("environment_home_stale")
    knobs = _load_config(root).agent_policy()
    record, link, backend = credential_policy(env_id, name, knobs)
    return {"environment":env_id,"current":True,"profile":name,"home":str(home),"lock_sha256":meta["lock"],
            **login_readiness(home,record,link,backend)}
