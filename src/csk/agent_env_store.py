"""Local verification and recovery of immutable Git acquisition snapshots."""
from __future__ import annotations

import os
import stat
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .agent_profiles_store import digest, scan, write_tree, record, protected
from .identifiers import is_valid_portable_path
from .locking import ManagerHomeLock
from .transactions import TransactionEngine, TransactionPlan, MutableTarget, digest_target


class StoreProblem(ValueError):
    def __init__(self, code: str, check: str, path: Path):
        self.code, self.check, self.path = code, check, path
        super().__init__(f"{code}: {check}: {path}")


def retain_git_snapshot(root: Path, member: dict[str, Any], files: dict[str, bytes], dirs: set[str]) -> None:
    """Called only with newly acquired, verified Git bytes under the manager lock."""
    from .agent_env import _directory
    folder = root / "environments" / "acquired"
    _directory(root, folder, create=True)
    expected = digest(files)
    target = folder / expected
    if not os.path.lexists(target):
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            tree = Path(temp) / "snapshot"
            tree.mkdir(mode=0o700)
            write_tree(tree, files, dirs)
            os.rename(tree, target)
    if digest(scan(target)[0]) != expected:
        raise StoreProblem("environment_store_untrusted", "pin_hash", target)


def structure(entry: Path, kind: str) -> set[str]:
    """Inspect every directory by retained descriptor and forbid linked or mutable entries."""
    from unicodedata import normalize
    seen: set[str] = set()
    def inspect(parent: int | None, path: Path, rel: str, *, directory: bool = False) -> None:
        name = path if parent is None else path.name
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if info.st_uid != os.geteuid():
            raise StoreProblem("environment_store_untrusted", "ownership", path)
        if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022:
            raise StoreProblem("environment_store_untrusted", "permissions", path)
        if stat.S_ISLNK(info.st_mode):
            external = not Path(os.path.abspath(path.parent / os.readlink(name, dir_fd=parent))).is_relative_to(entry.parent)
            raise StoreProblem("environment_store_untrusted", "containment" if external else "link_safety", path)
        if stat.S_ISDIR(info.st_mode):
            fd = os.open(name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                if not os.path.samestat(os.fstat(fd), info):
                    raise StoreProblem("environment_store_untrusted", "link_safety", path)
                folded: set[str] = set()
                for child in sorted(os.listdir(fd)):
                    key = normalize("NFD", child).casefold()
                    if key in folded or not is_valid_portable_path(child):
                        raise StoreProblem("skill_integrity_boundary_invalid" if kind == "skill" else "environment_store_untrusted",
                                           "portable_path", path / child)
                    folded.add(key)
                    inspect(fd, path / child, rel + "/" + child if rel else child)
            finally:
                os.close(fd)
        elif directory or not stat.S_ISREG(info.st_mode):
            raise StoreProblem("environment_store_untrusted", "regular_types", path)
        elif info.st_nlink != 1:
            raise StoreProblem("skill_integrity_boundary_invalid" if kind == "skill" else "environment_store_untrusted", "single_link", path)
        else:
            seen.add(rel)
    inspect(None, entry, "", directory=True)
    return seen


@dataclass
class Restore:
    commit: str
    target: Path
    expected: str
    capture: Path
    preimage: str


def store_plan(root: Path, env: str, profile: str | None, *, repair: bool, dry: bool = False) -> list[Restore]:
    from .agent_profiles import _locations, _registration, _load_config, _pin, validate_profile_lock, expected_git_digest
    from .agent_env import _directory
    cfg = _load_config(root)
    policy = cfg.agent_policy()
    name = profile or policy.get("scoped_current", {}).get(env) or policy.get("current_profile")
    if not name:
        raise ValueError("profile_unknown")
    regs, store, locks = _locations(root)
    reg = _registration(regs, name)
    lock = record(locks / reg["lock"])
    validate_profile_lock(lock)
    if _pin(lock) != reg["lock"]:
        raise StoreProblem("environment_store_untrusted", "pin_hash", locks / reg["lock"])
    if policy.get("overlays", {}).get(name, []) != reg["overlays"]:
        raise ValueError("composition_lock_mismatch")
    members = lock["members"]
    inputs = {(r["kind"], r["name"]):r for r in reg["entries"]}
    if len(inputs) != len(reg["entries"]) or set(inputs) != {(m["kind"], m["name"]) for m in members}:
        raise ValueError("environment_store_untrusted")
    entries = []
    # Structural problems anywhere must win before offering byte repair or staging.
    for m in members:
        r = inputs[(m["kind"], m["name"])]
        expected = m["state_sha256"] if "state_sha256" in m else expected_git_digest(root, m)
        if expected != r["digest"]:
            raise StoreProblem("environment_store_untrusted", "pin_hash", store)
        path = store / expected
        try:
            names = structure(path, m["kind"])
        except FileNotFoundError as exc:
            if path.exists():
                raise StoreProblem("environment_store_untrusted", "regular_types", path) from exc
            names = None
        entries.append((m, path, expected, names))
    from .agent_env import managed_home, _state, _ownership
    home = managed_home(root, env, name)
    prior, _ = _ownership(root, home, _state(root, name, env), False)
    home_stale = not prior or prior["profile"]["lock_sha256"] != reg["lock"]
    pending = []
    for m, path, expected, names in entries:
        check = "regular_types" if names is None else "pin_hash"
        if names is not None and digest(scan(path)[0]) == expected:
            continue
        if "commit" in m:
            capture = root / "environments" / "acquired" / expected
            _directory(root, capture.parent)
            true_files, _ = scan(capture)
            if digest(true_files) != expected:
                raise StoreProblem("environment_store_untrusted", "pin_hash", capture)
            if names is not None and set(true_files) - names:
                raise StoreProblem("environment_store_untrusted", "regular_types", path)
        elif repair:
            raise StoreProblem("environment_repair_failed", check, path)
        if not repair and home_stale:
            raise StoreProblem("environment_home_stale", "home_currency", home)
        if not repair:
            raise StoreProblem("environment_store_untrusted", check, path)
        pending.append(Restore(m["commit"], path, expected, capture, digest_target(path)))
    return pending


def recover_store(root: Path, env: str, profile: str | None, lock: ManagerHomeLock) -> None:
    from .agent_env import _assert_home_lock, ensure_profile_idle
    from .agent_profiles import _load_config
    _assert_home_lock(root, lock)
    cfg = _load_config(root)
    selected = profile or cfg.environments.get("scoped_current", {}).get(env) or cfg.environments.get("current_profile")
    pending = store_plan(root, env, selected, repair=True)
    if not pending:
        return
    # Shared store entries may be in use by another registered profile. Refuse
    # publication until every affected local process has relinquished custody.
    for path in (root / "environments/profiles").glob("*.json"):
        registration = record(path)
        if any(r["digest"] == p.expected for r in registration["entries"] for p in pending):
            ensure_profile_idle(root, registration["name"], locked=lock)
    engine = TransactionEngine(root)
    engine.require_recovered(lock)
    targets = tuple(MutableTarget("agent-store", p.expected, p.target, p.capture,
                                  expected_preimage_digest=p.preimage) for p in pending)
    plan = TransactionPlan("store-" + uuid.uuid4().hex, str(root), targets)
    engine.prepare(lock, plan)
    engine.commit(lock, plan.transaction_id)


def verification_policy(policy: dict[str, Any]) -> tuple[int, bool]:
    """Aggregate completed verification evidence. Structural checks run separately."""
    if (not isinstance(policy, dict) or set(policy) - {"global_level","profile_minimums","local_evidence","centre"}
            or not {"local_evidence","centre","profile_minimums"} <= policy.keys()):
        raise ValueError("startup_verification_invalid")
    global_level = policy.get("global_level", 3)
    minimums, evidence, centre = policy["profile_minimums"], policy["local_evidence"], policy["centre"]
    if (type(global_level) is not int or not 1 <= global_level <= 4 or not isinstance(minimums, list)
            or any(type(n) is not int or not 1 <= n <= 4 for n in minimums)
            or not isinstance(evidence,list) or not evidence or any(v not in ("pass","mismatch","unavailable") for v in evidence)
            or centre not in ("unconfigured","unreachable","confirmed","denied","invalid")):
        raise ValueError("startup_verification_invalid")
    if any(n < global_level for n in minimums):
        raise ValueError("startup_verification_weakening")
    level = max([global_level, *minimums])
    if level >= 2 and "mismatch" in evidence:
        raise ValueError("startup_verification_failed")
    if level >= 3 and "unavailable" in evidence:
        raise ValueError("startup_verification_unavailable")
    if level == 4 and centre in ("denied","invalid"):
        raise ValueError("verification_centre_" + centre)
    return level, any(v != "pass" for v in evidence) or (level == 4 and centre != "confirmed")


def inspect_policy(args: Any) -> int:
    import json
    from . import protocol_json
    level, warning = verification_policy(protocol_json.loads(protocol_json.read_bytes(args.file, follow_symlinks=False)))
    print(json.dumps({"level":level,"warning":warning,"evaluated":True,"launch_authorized":False}))
    return 0
