from __future__ import annotations

import math
import os
import re
import shutil
import stat
import sys
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from . import (
    consumers,
    install_marker,
    locking,
    profile_slots,
    protocol_json,
    published_trees,
    snapshot,
    snapshot_retention as retention,
    transactions,
)
from .build_repository_pipeline import (
    EXTERNAL_ARTIFACT_NAMESPACES,
    EXTERNAL_SNAPSHOT_NAMESPACES,
    DiskProtectedStore,
    EffectiveState,
    ExternalBuildError,
    snapshot_key,
)
from .builds import cache as build_cache
from .config import GlobalConfig
from .locking import _pid_alive
from .sources import lock as source_lock
from .sources.errors import SourceError


# Interrupted installs leave exact PID-owned temporary generations behind.
# Current runtime staging adds a numeric allocation index; legacy project and
# global staging does not.  Match only those two closed shapes so unrelated
# dotfiles are never treated as manager-owned garbage.
_ORPHAN_RE = re.compile(
    r"^\..+\.(?:(?:tmp|backup)-([1-9]\d*)(?:-(?:0|[1-9]\d*))?"
    r"|stale-([1-9]\d*)-(?:0|[1-9]\d*))$"
)
BUILD_GRACE_SECONDS = 24 * 60 * 60


class _GcLockWitness(
    build_cache.CacheMutationGuard,
    transactions.HomeLockWitness,
    Protocol,
):
    pass


@dataclass
class GcStats:
    runtime_removed: int = 0
    snapshots_removed: int = 0
    builds_removed: int = 0
    external_builds_removed: int = 0
    external_snapshots_removed: int = 0
    consumers_pruned: int = 0
    warnings: list[str] = field(default_factory=list)
    snapshot_sweep_complete: bool = False
    # An entry gc tried to inspect or remove raised an error. Retention by
    # documented policy (uncertain references or boundaries) is only a warning.
    cleanup_failed: bool = False
    ephemeral_slots_pruned: int = 0


@dataclass
class _References:
    runtime: set[tuple[str, str]] = field(default_factory=set)
    snapshots: set[tuple[str, str]] = field(default_factory=set)
    commits: set[str] = field(default_factory=set)
    builds: set[str] = field(default_factory=set)
    external_builds: set[str] = field(default_factory=set)
    external_snapshots: set[str] = field(default_factory=set)


def collect_runtime(
    config: GlobalConfig,
    csk_home: Path,
    *,
    guard: _GcLockWitness | None = None,
    now: float | None = None,
    build_grace_seconds: float = BUILD_GRACE_SECONDS,
) -> GcStats:
    """Collect manager state under exactly one manager-home mutation lock.

    Existing callers that do not already hold the lock acquire it here.  The
    installer passes its witness explicitly, avoiding lock recursion while
    making the build-cache mutation authority visible to the backend.
    """

    if guard is None:
        with locking.ManagerHomeLock(csk_home) as acquired:
            return _collect_locked(
                config,
                csk_home,
                guard=acquired,
                now=now,
                build_grace_seconds=build_grace_seconds,
            )
    guard.assert_held()
    if (
        isinstance(guard, locking.ManagerHomeLock)
        and guard.home_identity != locking.canonical_manager_home_identity(csk_home)
    ):
        raise locking.LockOrderError("lock_home_mismatch")
    return _collect_locked(
        config,
        csk_home,
        guard=guard,
        now=now,
        build_grace_seconds=build_grace_seconds,
    )


def _plan_local_builds_dry_run(
    csk_home: Path,
    referenced_keys: set[str],
    *,
    older_than: float,
    warnings: list[str],
) -> int:
    if os.name == "posix":
        from .builds import cache_posix, metadata as build_metadata

        if not cache_posix._protection_supported():
            warnings.append(
                "build cache retained: required POSIX protection primitives are unavailable"
            )
            return 0
        try:
            referenced = {cache_posix._key_component(key) for key in referenced_keys}
        except build_cache.BuildCacheError as exc:
            warnings.append(
                f"build cache retained because collection could not prove its boundary: {exc}"
            )
            return 0
        removed = 0
        try:
            with cache_posix._open_manager_home(csk_home) as home_fd:
                try:
                    with cache_posix._open_private_directory_at(
                        home_fd,
                        cache_posix.LIVE_ROOT_NAME,
                        "build cache root",
                        missing=cache_posix._MissingState("build cache root is absent"),
                    ) as builds_fd:
                        for namespace in build_cache.LOCAL_BUILD_CACHE_NAMESPACES:
                            try:
                                with cache_posix._open_private_directory_at(
                                    builds_fd,
                                    namespace,
                                    "build driver cache",
                                    missing=cache_posix._MissingState(
                                        "build driver cache is absent"
                                    ),
                                ) as driver_fd:
                                    names = cache_posix._directory_names(
                                        driver_fd,
                                        "build driver cache",
                                    )
                                    for component in names:
                                        if not cache_posix._is_key_component(component):
                                            warnings.append(
                                                "build cache retained unknown entry "
                                                f"{component!r}"
                                            )
                                            continue
                                        if component in referenced:
                                            continue
                                        try:
                                            with cache_posix._open_private_directory_at(
                                                driver_fd,
                                                component,
                                                "cache entry",
                                                missing=cache_posix._MissingState(
                                                    "cache entry is absent"
                                                ),
                                                immutable=True,
                                            ) as entry_fd:
                                                before = os.fstat(entry_fd)
                                                if before.st_mtime >= older_than:
                                                    continue
                                                cache_posix._inspect_gc_entry(
                                                    entry_fd,
                                                    f"sha256:{component}",
                                                )
                                                after = os.fstat(entry_fd)
                                                if not cache_posix._stable_directory_state(
                                                    before,
                                                    after,
                                                ):
                                                    raise cache_posix._UntrustedState(
                                                        "cache entry changed during GC inspection"
                                                    )
                                                removed += 1
                                        except cache_posix._MissingState:
                                            continue
                                        except (
                                            cache_posix._UntrustedState,
                                            cache_posix._CorruptState,
                                            build_metadata.BuildMetadataError,
                                            build_cache.BuildCacheError,
                                            OSError,
                                            ValueError,
                                        ) as exc:
                                            warnings.append(
                                                "build cache retained uncertain entry "
                                                f"sha256:{component}: {exc}"
                                            )
                                            continue
                            except cache_posix._MissingState:
                                continue
                except cache_posix._MissingState:
                    return 0
        except cache_posix._MissingState:
            return 0
        except (cache_posix._UntrustedState, OSError) as exc:
            warnings.append(
                f"build cache retained because its protected boundary is uncertain: {exc}"
            )
            return 0
        return removed

    builds_root = csk_home / "builds"
    try:
        root_info = builds_root.lstat()
    except FileNotFoundError:
        return 0
    except OSError as exc:
        warnings.append(f"build cache retained because its boundary could not be inspected: {exc}")
        return 0
    if retention.is_link(root_info) or not stat.S_ISDIR(root_info.st_mode):
        warnings.append(f"build cache retained because it is not a real directory: {builds_root}")
        return 0
    referenced = {key.removeprefix("sha256:") for key in referenced_keys}
    removed = 0
    for namespace in build_cache.LOCAL_BUILD_CACHE_NAMESPACES:
        ns_dir = builds_root / namespace
        try:
            ns_info = ns_dir.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            warnings.append(f"build driver cache retained at {ns_dir}: {exc}")
            continue
        if retention.is_link(ns_info) or not stat.S_ISDIR(ns_info.st_mode):
            warnings.append(f"build driver cache retained because it is not a real directory: {ns_dir}")
            continue
        try:
            entries = list(ns_dir.iterdir())
        except OSError as exc:
            warnings.append(f"build driver cache retained at {ns_dir}: {exc}")
            continue
        for entry in entries:
            if not re.fullmatch(r"[0-9a-f]{64}", entry.name):
                continue
            if entry.name in referenced:
                continue
            try:
                info = entry.lstat()
            except OSError:
                continue
            if retention.is_link(info) or not stat.S_ISDIR(info.st_mode):
                continue
            receipt = entry / "csk-receipt.ccj.json"
            try:
                receipt_info = receipt.lstat()
            except OSError as exc:
                warnings.append(
                    f"build cache retained uncertain entry sha256:{entry.name}: {exc}"
                )
                continue
            if retention.is_link(receipt_info) or not stat.S_ISREG(receipt_info.st_mode):
                warnings.append(
                    f"build cache retained uncertain entry sha256:{entry.name}: cache receipt is not a regular file"
                )
                continue
            if info.st_mtime < older_than:
                removed += 1
    return removed


def collect_runtime_dry_run(
    config: GlobalConfig,
    csk_home: Path,
    *,
    now: float | None = None,
    build_grace_seconds: float = BUILD_GRACE_SECONDS,
) -> GcStats:
    """Plan garbage collection strictly read-only without creating locks or files."""
    timestamp = time.time() if now is None else now
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(timestamp)
    ):
        raise ValueError("GC time must be a finite timestamp")
    if (
        isinstance(build_grace_seconds, bool)
        or not isinstance(build_grace_seconds, (int, float))
        or not math.isfinite(build_grace_seconds)
        or build_grace_seconds < 0
    ):
        raise ValueError("build GC grace must be a finite non-negative duration")
    stats = GcStats()
    if not os.path.lexists(csk_home):
        return stats
    csk_home = retention.trusted_root(csk_home)
    engine = transactions.TransactionEngine(csk_home)
    engine.check_recovery_for_plan()
    references = _References()
    warnings: list[str] = []
    try:
        retention.directory_chain(csk_home)
        known = _load_consumers_strict(csk_home)
    except (OSError, ValueError) as exc:
        known = []
        warnings.append(f"consumer registry is uncertain; retaining referenced state: {exc}")

    scope_roots: dict[Path, Path] = {}
    for project in config.projects.values():
        root = retention.trusted_root(project.path)
        scope_roots[root] = root / ".agents" / "skills"
    for consumer in known:
        root = retention.trusted_root(consumer)
        scope_roots[root] = root / ".agents" / "skills"
    for name in ("global", "hybrid"):
        scope_roots[csk_home / name] = csk_home / name / "skills"
    active: set[Path] = set()
    for scope, store in scope_roots.items():
        try:
            if not retention.directory_chain(scope):
                continue
        except (OSError, ValueError) as exc:
            active.add(scope)
            warnings.append(f"consumer {scope} is uncertain; retaining it: {exc}")
            continue
        try:
            if _collect_scope_lock(scope, references):
                active.add(scope)
        except (OSError, ValueError, SourceError) as exc:
            active.add(scope)
            warnings.append(f"uncertain source lock at {scope}: {exc}")
        try:
            if not retention.directory_chain(store):
                continue
            found, problems = _collect_marker_root(store, references)
            warnings.extend(problems)
            if found or problems:
                active.add(scope)
        except (OSError, ValueError) as exc:
            active.add(scope)
            warnings.append(f"consumer {scope} is uncertain; retaining it: {exc}")
    try:
        references.commits.update(_installed_profile_commits(csk_home))
    except (OSError, ValueError) as exc:
        warnings.append(f"installed profile locks are uncertain; retaining referenced state: {exc}")
    if warnings:
        stats.warnings.extend(warnings)
        stats.warnings.append(
            "GC retained runtime, snapshot, and build entries because the mark phase was incomplete"
        )
        return stats
    alive = [p for p in known if retention.trusted_root(p) in active]
    stats.consumers_pruned = len(known) - len(alive)

    failures: list[str] = []
    runtime_removed, runtime_warnings = _collect_runtime_entries(
        csk_home,
        references.runtime,
        guard=None,
        failures=failures,
        dry_run=True,
    )
    stats.runtime_removed = runtime_removed
    stats.warnings.extend(runtime_warnings)
    if runtime_warnings:
        stats.warnings.append("snapshot sweep skipped because runtime entries were retained")
    else:
        report, stats.snapshot_sweep_complete = retention.collect(
            csk_home,
            references.snapshots,
            references.commits,
            [],
            guard=None,
            policy=retention.Policy(),
            now_ns=int(timestamp * retention.SECOND),
            dry_run=True,
            failures=failures,
        )
        stats.snapshots_removed = sum(row["action"] == "remove" for row in report.entries)
        stats.warnings.extend(report.warnings)

    stats.builds_removed = _plan_local_builds_dry_run(
        csk_home,
        references.builds,
        older_than=float(timestamp - build_grace_seconds),
        warnings=stats.warnings,
    )
    try:
        (
            stats.external_builds_removed,
            stats.external_snapshots_removed,
        ) = _collect_external_cache(csk_home, references, stats.warnings, dry_run=True)
    except (ExternalBuildError, OSError, ValueError) as exc:
        stats.warnings.append(
            f"external build cache retained because collection could not prove its boundary: {exc}"
        )
    try:
        slot_errors: list[str] = []
        pruned_slots = profile_slots.prune_idle_ephemeral_slots(
            csk_home,
            dry_run=True,
            skip_corrupt=True,
            warnings_out=stats.warnings,
            errors_out=slot_errors,
        )
        stats.ephemeral_slots_pruned = len(pruned_slots)
        if slot_errors:
            failures.extend(slot_errors)
    except (profile_slots.ProfileSlotError, OSError, ValueError) as exc:
        msg = f"ephemeral profile slots retained because collection could not prove their boundary: {exc}"
        stats.warnings.append(msg)
        if not _can_soft_retain_empty_untrusted_slot_store(csk_home):
            failures.append(msg)
    stats.cleanup_failed = bool(failures)
    return stats


def _can_soft_retain_empty_untrusted_slot_store(csk_home: Path) -> bool:
    """Allow soft retention only when ``csk_home`` is untrusted AND no slot/trash store exists."""
    if sys.platform == "win32" or os.name != "posix":
        return False
    try:
        st = csk_home.lstat()
    except OSError:
        return False
    untrusted_home = (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISDIR(st.st_mode)
        or st.st_uid != os.geteuid()
        or bool(st.st_mode & 0o022)
    )
    if not untrusted_home:
        return False
    for store_dir in (profile_slots.slots_root(csk_home), profile_slots.slot_trash_root(csk_home)):
        try:
            store_dir.lstat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return False
        else:
            return False
    return True


def _collect_locked(
    config: GlobalConfig,
    csk_home: Path,
    *,
    guard: _GcLockWitness,
    now: float | None,
    build_grace_seconds: float,
) -> GcStats:
    guard.assert_held()
    if (
        isinstance(guard, locking.ManagerHomeLock)
        and guard.home_identity != locking.canonical_manager_home_identity(csk_home)
    ):
        raise locking.LockOrderError("lock_home_mismatch")
    timestamp = time.time() if now is None else now
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(timestamp)
    ):
        raise ValueError("GC time must be a finite timestamp")
    if (
        isinstance(build_grace_seconds, bool)
        or not isinstance(build_grace_seconds, (int, float))
        or not math.isfinite(build_grace_seconds)
        or build_grace_seconds < 0
    ):
        raise ValueError("build GC grace must be a finite non-negative duration")

    stats = GcStats()
    csk_home = retention.trusted_root(csk_home)
    references, warnings, known, alive, orphan_roots = _scan_references(config, csk_home, guard)
    if warnings:
        stats.warnings.extend(warnings)
        stats.warnings.append(
            "GC retained runtime, snapshot, and build entries because the mark phase was incomplete"
        )
        return stats

    for root in orphan_roots:
        sweep_orphans(root)

    stats.consumers_pruned = len(known) - len(alive)
    if alive != known:
        consumers.replace_consumers(csk_home, alive)

    failures: list[str] = []
    runtime_removed, runtime_warnings = _collect_runtime_entries(
        csk_home,
        references.runtime,
        guard=guard,
        failures=failures,
    )
    stats.runtime_removed = runtime_removed
    stats.warnings.extend(runtime_warnings)
    if runtime_warnings:
        stats.warnings.append("snapshot sweep skipped because runtime entries were retained")
    else:
        # In-process GC can be called by a publisher holding a prepared journal.
        # Its owner retains recovery authority; defer this sweep in that case.
        try:
            transactions.TransactionEngine(csk_home).require_recovered(guard)
        except transactions.TransactionError as exc:
            stats.warnings.append(f"snapshot sweep deferred: {exc}")
        else:
            report, stats.snapshot_sweep_complete = retention.collect(
                csk_home, references.snapshots, references.commits, [],
                guard=guard, policy=retention.Policy(), now_ns=int(timestamp * retention.SECOND),
                dry_run=False, failures=failures,
            )
            stats.snapshots_removed = sum(row["removed"] is True for row in report.entries)
            stats.warnings.extend(report.warnings)

    try:
        collected = build_cache.cache_for_manager_home(csk_home).collect(
            references.builds,
            older_than=float(timestamp - build_grace_seconds),
            guard=guard,
        )
    except (build_cache.BuildCacheError, AttributeError) as exc:
        stats.warnings.append(
            f"build cache retained because collection could not prove its boundary: {exc}"
        )
    else:
        stats.builds_removed = collected.removed
        stats.warnings.extend(collected.warnings)
    try:
        (
            stats.external_builds_removed,
            stats.external_snapshots_removed,
        ) = _collect_external_cache(csk_home, references, stats.warnings)
    except (ExternalBuildError, OSError, ValueError) as exc:
        stats.warnings.append(
            f"external build cache retained because collection could not prove its boundary: {exc}"
        )
    try:
        slot_errors: list[str] = []
        pruned_slots = profile_slots.prune_idle_ephemeral_slots(
            csk_home,
            dry_run=False,
            locked=guard,
            skip_corrupt=True,
            warnings_out=stats.warnings,
            errors_out=slot_errors,
        )
        stats.ephemeral_slots_pruned = len(pruned_slots)
        failures.extend(slot_errors)
    except (profile_slots.ProfileSlotError, OSError, ValueError) as exc:
        msg = f"ephemeral profile slots retained because collection could not prove their boundary: {exc}"
        stats.warnings.append(msg)
        if not _can_soft_retain_empty_untrusted_slot_store(csk_home):
            failures.append(msg)
    stats.cleanup_failed = bool(failures)
    return stats


def _scan_references(
    config: GlobalConfig, home: Path, guard: transactions.HomeLockWitness,
) -> tuple[_References, list[str], list[Path], list[Path], list[Path]]:
    references = _References()
    warnings: list[str] = []
    # Aliases above the home or a project name its location; links below stay refused.
    home = retention.trusted_root(home)
    try:
        retention.directory_chain(home)
        known = _load_consumers_strict(home)
    except (OSError, ValueError) as exc:
        known = []
        warnings.append(f"consumer registry is uncertain; retaining referenced state: {exc}")

    scope_roots: dict[Path, Path] = {}
    for project in config.projects.values():
        root = retention.trusted_root(project.path)
        scope_roots[root] = root / ".agents" / "skills"
    for consumer in known:
        root = retention.trusted_root(consumer)
        scope_roots[root] = root / ".agents" / "skills"
    for name in ("global", "hybrid"):
        scope_roots[home / name] = home / name / "skills"
    active: set[Path] = set()
    orphan_roots = []
    for scope, store in scope_roots.items():
        try:
            if not retention.directory_chain(scope):
                continue
        except (OSError, ValueError) as exc:
            active.add(scope)
            warnings.append(f"consumer {scope} is uncertain; retaining it: {exc}")
            continue
        try:
            if _collect_scope_lock(scope, references):
                active.add(scope)
        except (OSError, ValueError, SourceError) as exc:
            active.add(scope)
            warnings.append(f"uncertain source lock at {scope}: {exc}")
        try:
            if not retention.directory_chain(store):
                continue
            found, problems = _collect_marker_root(store, references)
            warnings.extend(problems)
            if found or problems:
                active.add(scope)
            if not problems:
                orphan_roots.append(store)
        except (OSError, ValueError) as exc:
            active.add(scope)
            warnings.append(f"consumer {scope} is uncertain; retaining it: {exc}")

    try:
        references.commits.update(_installed_profile_commits(home))
    except (OSError, ValueError) as exc:
        warnings.append(f"installed profile locks are uncertain; retaining referenced state: {exc}")

    try:
        engine = transactions.TransactionEngine(home)
        retention.directory_chain(engine.journal_root)
        for group in engine.referenced_install_marker_groups(guard):
            warnings.extend(_collect_journal_marker_group(group, references))
    except (transactions.TransactionError, OSError, ValueError) as exc:
        warnings.append(f"transaction journals are uncertain; retaining referenced state: {exc}")
    return references, warnings, known, [p for p in known if retention.trusted_root(p) in active], orphan_roots


def _installed_profile_commits(home: Path) -> set[str]:
    """Mark Git members of current and selectable retained profile generations."""
    env = home / "environments"
    regs = env / "profiles"
    if not retention.directory_chain(regs):
        return set()

    from . import agent_profiles as profiles
    from .agent_profiles_store import protected

    def record(path: Path) -> Any:
        protected(path, False)
        return protocol_json.loads_canonical(retention.read_reference(path, path.lstat()))

    inventories: dict[Path, os.stat_result | None] = {}

    def entries(directory: Path, *, required: bool = False) -> list[Path]:
        if not retention.directory_chain(directory):
            if required:
                raise ValueError(f"profile reference directory disappeared: {directory}")
            inventories[directory] = None
            return []
        protected(directory, True)
        inventories[directory] = directory.lstat()
        return sorted(directory.iterdir())

    protected(home, True)
    protected(env, True)
    pins: set[str] = set()
    for path in entries(regs, required=True):
        if path.suffix != ".json":
            continue
        name = path.stem
        registration = profiles.validate_registration(record(path), name)
        pins.add(registration["lock"])
        history = env / "history"
        retained: set[str] = set()
        if retention.directory_chain(history):
            protected(history, True)
        for generation in entries(history / name):
            selected = profiles.validate_registration(record(generation), name)
            if selected["lock"] != generation.name:
                raise ValueError(f"profile generation lock does not match its name: {generation}")
            retained.add(generation.name)
        previous = registration.get("previous")
        if "previous" in registration and (not isinstance(previous, str) or previous not in retained):
            raise ValueError(f"previous profile generation is unavailable: {path}")
        pins.update(retained)

    commits: set[str] = set()
    if pins:
        locks = env / "locks"
        retention.directory_chain(locks)
        protected(locks, True)
        for pin in sorted(pins):
            value = profiles.validated_installed_lock(record(locks / pin), pin)
            commits.update(member["commit"] for member in value["members"] if "commit" in member)
    for directory, before in inventories.items():
        exists = retention.directory_chain(directory)
        if exists != (before is not None) or (before is not None and
                _path_state(before) != _path_state(directory.lstat())):
            raise ValueError(f"profile reference directory changed: {directory}")
    return commits


def _collect_scope_lock(scope: Path, references: _References) -> bool:
    path = scope / "Skillfile.lock.json"
    try:
        before = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(before.st_mode) or retention.is_link(before):
        raise ValueError(f"source lock is not a regular non-link file: {path}")
    lock = source_lock.read_lock(retention.read_reference(path, before))
    if _path_state(before) != _path_state(path.lstat()) or not retention.directory_chain(scope):
        raise ValueError(f"source lock changed while being read: {path}")
    for member in lock.members:
        if isinstance(member.package, (source_lock.ConfiguredGit, source_lock.NetworkGit)):
            references.commits.add(member.package.commit.hex)
    return True


def recover_for_collection(home: Path, guard: transactions.HomeLockWitness, *, dry_run: bool) -> None:
    from . import mcp_project
    from .sources import publish

    engine = transactions.TransactionEngine(home, pre_write_hook=publish.make_publication_hook(),
                                            pre_commit_hook=mcp_project.recheck_commit)
    retention.directory_chain(engine.journal_root)
    if dry_run:
        engine.require_recovered(guard)
    else:
        engine.recover(guard)


def prune_snapshots(config: GlobalConfig, policy: retention.Policy, *,
                    dry_run: bool) -> tuple[retention.Report, bool]:
    home = retention.trusted_root(config.path.parent)
    with locking.ManagerHomeLock(home) as guard:
        try:
            recover_for_collection(home, guard, dry_run=dry_run)
        except (transactions.TransactionError, OSError, ValueError) as exc:
            if dry_run:
                raise transactions.TransactionError(
                    f"run csk cache prune without --dry-run to complete recovery first: {exc}"
                ) from exc
            return retention.collect(
                home, set(), set(), [f"transaction recovery incomplete: {exc}"],
                guard=guard, policy=policy, now_ns=time.time_ns(), dry_run=False,
            )
        refs, warnings, _, _, _ = _scan_references(config, home, guard)
        return retention.collect(home, refs.snapshots, refs.commits, warnings,
                                 guard=guard, policy=policy, now_ns=time.time_ns(), dry_run=dry_run)


def _load_consumers_strict(csk_home: Path) -> list[Path]:
    return consumers.load_consumers(csk_home)


def _collect_marker_root(
    skills_root: Path,
    references: _References,
) -> tuple[bool, list[str]]:
    try:
        before = skills_root.lstat()
    except FileNotFoundError:
        return False, []
    except OSError as exc:
        return False, [f"cannot inspect skill store {skills_root}: {exc}"]
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISDIR(before.st_mode):
        return False, [f"skill store is not a real directory: {skills_root}"]
    try:
        children = sorted(
            skills_root.iterdir(),
            key=lambda item: item.name.encode("utf-8"),
        )
    except OSError as exc:
        return False, [f"cannot list skill store {skills_root}: {exc}"]
    found = False
    warnings: list[str] = []
    for child in children:
        if _ORPHAN_RE.match(child.name):
            continue
        try:
            info = child.lstat()
        except OSError as exc:
            warnings.append(f"cannot inspect skill entry {child}: {exc}")
            continue
        if stat.S_ISREG(info.st_mode) and not retention.is_link(info):
            # A plain file (Finder metadata, a README) cannot hold an install
            # marker, so it adds no reference and leaves the mark complete.
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            warnings.append(f"skill entry is not a real directory: {child}")
            continue
        marker_found, warning = _collect_marker_directory(
            child,
            references,
            expected_name=child.name,
        )
        if warning is None:
            found = found or marker_found
        else:
            warnings.append(f"uncertain install marker at {child}: {warning}")
    try:
        after = skills_root.lstat()
    except OSError as exc:
        warnings.append(f"skill store changed while scanning {skills_root}: {exc}")
    else:
        if _path_state(before) != _path_state(after):
            warnings.append(f"skill store changed while scanning: {skills_root}")
    return found, warnings


def _collect_marker_directory(
    directory: Path,
    references: _References,
    *,
    expected_name: str | None = None,
) -> tuple[bool, str | None]:
    try:
        if not retention.directory_chain(directory.parent):
            return False, None
        directory_info = directory.lstat()
    except FileNotFoundError:
        return False, None
    except (ValueError, OSError) as exc:
        return False, str(exc)
    if retention.is_link(directory_info) or not stat.S_ISDIR(
        directory_info.st_mode
    ):
        return False, "marker parent is not a real directory"
    marker_path = directory / ".csk-install.json"
    try:
        before = marker_path.lstat()
    except FileNotFoundError:
        # A registered store can also hold unmanaged directories. Journal
        # generations, by contrast, are known manager-owned targets.
        if expected_name is None:
            return False, "marker is missing"
        try:
            if (not retention.directory_chain(directory)
                    or _path_state(directory.lstat()) != _path_state(directory_info)):
                return False, "marker parent changed while checking for a marker"
        except (OSError, ValueError) as exc:
            return False, str(exc)
        return False, None
    except OSError as exc:
        return False, str(exc)
    if retention.is_link(before) or not stat.S_ISREG(before.st_mode):
        return False, "marker is not a regular non-link file"
    try:
        raw = retention.read_reference(marker_path, before)
        after = marker_path.lstat()
        marker = install_marker.read_install_marker(raw)
    except (OSError, ValueError, install_marker.InstallMarkerError) as exc:
        return False, str(exc)
    if _path_state(before) != _path_state(after):
        return False, "marker changed while it was read"
    if expected_name is not None and marker.name != expected_name:
        return False, f"marker name {marker.name!r} does not match store entry"
    if isinstance(marker, install_marker.InstallMarkerV5):
        # Both v5 record arms bind receipt 3, and the collectors below sweep
        # the receipt-3 namespaces: every arm must be marked here, or the
        # sweep destroys live entries by construction. Schema-2 runtime and
        # snapshot state lives under the source-v1 namespace, which no
        # collector walks, so a v5 marker contributes build references only.
        if isinstance(marker.package, (source_lock.ConfiguredGit, source_lock.NetworkGit)):
            references.commits.add(marker.package.commit.hex)
        _mark_receipted_builds(marker.builds.values(), references)
        return True, None
    references.commits.add(marker.commit)
    references.runtime.add((marker.name, marker.commit))
    references.snapshots.add((marker.source, marker.commit))
    if isinstance(marker, install_marker.InstallMarkerV2):
        references.builds.update(build.cache_key for build in marker.builds.values())
    elif isinstance(marker, (install_marker.InstallMarkerV3, install_marker.InstallMarkerV4)):
        _mark_receipted_builds(marker.builds.values(), references)
    return True, None


def _mark_receipted_builds(
    builds: Iterable[
        install_marker.InstallMarkerBuildV3 | install_marker.InstallMarkerBuildV5
    ],
    references: _References,
) -> None:
    """Mark every local or external build reference one marker carries.

    Local ``go-v1`` records retain the shared ``builds`` reference set across
    both the legacy and the receipt-3 namespaces; external
    ``go-repository-v1`` records retain the shared external build set across
    both artifact namespaces plus the snapshot their evidence binds. Markers
    v3 through v5 share these record rules and only move the bound receipt
    version, so all three mark through this one function: a record arm added
    here is necessarily retained in every namespace the sweep walks.
    """

    for build in builds:
        if build.driver == "go-v1":
            references.builds.add(build.cache_key)
            continue
        references.external_builds.add(build.cache_key)
        assert build.effective_identity is not None
        assert build.object_format is not None and build.commit is not None
        assert build.build_source is not None
        references.external_snapshots.add(
            snapshot_key(
                EffectiveState(
                    identity_kind=build.effective_identity.kind,
                    identity=build.effective_identity.value,
                    transport=None,
                    object_format=build.object_format,
                    commit=build.commit,
                    substituted=bool(build.substituted),
                ),
                build.build_source.content_sha256,
            )
        )


def _collect_journal_marker_group(
    group: transactions.InstallMarkerGenerationGroup,
    references: _References,
) -> list[str]:
    """Mark every safe generation and require one valid marker per target."""

    before, state_warnings = _generation_states(group.paths)
    candidate_references = _References()
    found = False
    warnings = list(state_warnings)
    for path in group.paths:
        marker_found, warning = _collect_marker_directory(
            path,
            candidate_references,
        )
        found = found or marker_found
        if warning is not None:
            warnings.append(f"{path}: {warning}")
    after, after_warnings = _generation_states(group.paths)
    warnings.extend(after_warnings)
    if before != after:
        warnings.append("generation paths changed while they were scanned")
    if not found:
        warnings.append("no valid install marker generation remains")
    if warnings:
        prefix = (
            f"journal {group.transaction_id} context target "
            f"{group.target_identifier!r} is uncertain"
        )
        return [f"{prefix}: {warning}" for warning in warnings]
    references.commits.update(candidate_references.commits)
    references.runtime.update(candidate_references.runtime)
    references.snapshots.update(candidate_references.snapshots)
    references.builds.update(candidate_references.builds)
    references.external_builds.update(candidate_references.external_builds)
    references.external_snapshots.update(candidate_references.external_snapshots)
    return []


def _collect_external_cache(
    csk_home: Path,
    references: _References,
    warnings: list[str] | None = None,
    *,
    dry_run: bool = False,
) -> tuple[int, int]:
    if warnings is None:
        warnings = []
    root = csk_home / "external-builds"
    if not root.exists():
        return 0, 0
    # Reuse the store's boundary proof before deleting anything. GC does not
    # repair permissions or infer liveness from receipt contents. Both sides
    # derive from the one external-namespace table: artifact namespaces sweep
    # against the external build references, snapshot namespaces against the
    # external snapshot references.
    DiskProtectedStore(root)._prepare(mutate=False)
    removed_builds = sum(
        _sweep_external_namespace(root, kind, references.external_builds, warnings, dry_run=dry_run)
        for kind in EXTERNAL_ARTIFACT_NAMESPACES
    )
    removed_snapshots = sum(
        _sweep_external_namespace(root, kind, references.external_snapshots, warnings, dry_run=dry_run)
        for kind in EXTERNAL_SNAPSHOT_NAMESPACES
    )
    return removed_builds, removed_snapshots


def _sweep_external_namespace(
    root: Path,
    kind: str,
    live: set[str],
    warnings: list[str],
    *,
    dry_run: bool = False,
) -> int:
    """Sweep one external-cache namespace, returning the entries removed."""

    parent = root / kind
    if not parent.exists():
        return 0
    DiskProtectedStore(root)._protected_dir(parent, create=False)
    count = 0
    for entry in parent.iterdir():
        key = "sha256:" + entry.name
        if key in live:
            continue
        try:
            DiskProtectedStore(root)._protected_dir(entry, create=False)
        except (ExternalBuildError, OSError, ValueError) as exc:
            warnings.append(f"external build cache retained entry {entry}: {exc}")
            continue
        if not dry_run:
            _remove_unreferenced_entry(entry)
        count += 1
    return count


def _remove_unreferenced_entry(entry: Path) -> None:
    """Remove one proved unreferenced entry, however deeply it nests.

    Sealed entries are read-only by design, and snapshot entries nest a
    sealed ``files`` tree, so relaxing only the top directory leaves the
    removal failing part-way. The entry already passed the store's boundary
    proof; relax the proved subtree just long enough to remove it, never
    following a link.
    """

    for child in sorted(entry.rglob("*"), reverse=True):
        if child.is_symlink():
            child.unlink()
        elif child.is_dir():
            child.chmod(0o700)
        else:
            child.chmod(0o600)
    entry.chmod(0o700)
    shutil.rmtree(entry)


def _generation_states(
    paths: tuple[Path, ...],
) -> tuple[dict[Path, tuple[int, int, int, int, int, int] | None], list[str]]:
    states: dict[Path, tuple[int, int, int, int, int, int] | None] = {}
    warnings: list[str] = []
    for path in paths:
        try:
            states[path] = _path_state(path.lstat())
        except FileNotFoundError:
            states[path] = None
        except OSError as exc:
            warnings.append(f"cannot inspect generation {path}: {exc}")
    return states, warnings


def _collect_snapshots(
    csk_home: Path,
    referenced: set[tuple[str, str]],
    *,
    warnings: list[str] | None = None,
) -> int:
    # Low-level callers with an already established mark set use the same plan.
    with locking.ManagerHomeLock(csk_home) as guard:
        report, _ok = retention.collect(
            csk_home, referenced, {commit for _, commit in referenced}, [],
            guard=guard, policy=retention.Policy(), now_ns=time.time_ns(), dry_run=False,
        )
    if warnings is not None:
        warnings.extend(report.warnings)
    return sum(row["removed"] is True for row in report.entries)


def _collect_runtime_entries(
    csk_home: Path,
    referenced: set[tuple[str, str]],
    *,
    guard: _GcLockWitness | None = None,
    failures: list[str] | None = None,
    dry_run: bool = False,
) -> tuple[int, list[str]]:
    if not dry_run:
        assert guard is not None
        guard.assert_held()
    failures = [] if failures is None else failures
    runtime_root = csk_home / "runtime"
    try:
        root_info = runtime_root.lstat()
    except FileNotFoundError:
        return 0, []
    except OSError as exc:
        failures.append(f"runtime store retained: {exc}")
        return 0, [failures[-1]]
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        return 0, [f"runtime store retained because it is not a real directory: {runtime_root}"]
    removed = 0
    warnings: list[str] = []
    for skill_dir in runtime_root.iterdir():
        try:
            skill_info = skill_dir.lstat()
        except OSError as exc:
            warnings.append(f"runtime entry retained at {skill_dir}: {exc}")
            failures.append(warnings[-1])
            continue
        if _ignored_metadata(skill_dir.name, skill_info):
            continue
        if stat.S_ISLNK(skill_info.st_mode) or not stat.S_ISDIR(skill_info.st_mode):
            warnings.append(f"runtime entry retained because it is not a real directory: {skill_dir}")
            continue
        if not dry_run:
            sweep_orphans(skill_dir)
        for commit_dir in skill_dir.iterdir():
            if _ORPHAN_RE.match(commit_dir.name):
                continue
            try:
                commit_info = commit_dir.lstat()
            except OSError as exc:
                warnings.append(f"runtime generation retained at {commit_dir}: {exc}")
                failures.append(warnings[-1])
                continue
            if _ignored_metadata(commit_dir.name, commit_info):
                continue
            if stat.S_ISLNK(commit_info.st_mode) or not stat.S_ISDIR(
                commit_info.st_mode
            ):
                warnings.append(
                    f"runtime generation retained because it is not a real directory: {commit_dir}"
                )
                continue
            if (skill_dir.name, commit_dir.name) not in referenced:
                try:
                    published_trees.validate_legacy_runtime(commit_dir, home=csk_home)
                except published_trees.RuntimeTreeModified as exc:
                    # A modified tree is retained by policy.
                    warnings.append(str(exc))
                    continue
                except published_trees.RuntimeInventoryUnavailable as exc:
                    warnings.append(str(exc))
                    failures.append(str(exc))
                    continue
                if not dry_run:
                    assert guard is not None
                    # Rename the live generation first. The engine journals owner-write
                    # restoration on its private tomb, including interrupted cleanup.
                    engine = transactions.TransactionEngine(csk_home)
                    plan = transactions.TransactionPlan(
                        transaction_id=f"runtime-gc-{uuid.uuid4().hex}",
                        project_identity="runtime-gc",
                        targets=(transactions.MutableTarget(
                            target_class="80-removal", identifier=f"{skill_dir.name}/{commit_dir.name}",
                            live_path=commit_dir, desired_path=None, kind="entry",
                            expected_preimage_digest=transactions.digest_target(commit_dir, kind="entry"),
                        ),),
                    )
                    engine.prepare(guard, plan)
                    engine.commit(guard, plan.transaction_id)
                removed += 1
    return removed, warnings


def _ignored_metadata(name: str, info: os.stat_result) -> bool:
    """Finder metadata files are not store entries (snapshot.IGNORED_METADATA_NAMES)."""
    return name in snapshot.IGNORED_METADATA_NAMES and stat.S_ISREG(info.st_mode) and not retention.is_link(info)


def sweep_orphans(directory: Path) -> None:
    try:
        info = directory.lstat()
    except OSError:
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return
    try:
        children = list(directory.iterdir())
    except OSError:
        return
    for child in children:
        match = _ORPHAN_RE.match(child.name)
        if not match:
            continue
        pid = match.group(1) or match.group(2)
        assert pid is not None
        if _pid_alive(int(pid)):
            continue
        try:
            child_info = child.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(child_info.st_mode) and not stat.S_ISLNK(
            child_info.st_mode
        ):
            shutil.rmtree(child, ignore_errors=True)
        else:
            try:
                child.unlink()
            except OSError:
                pass


def _path_state(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )
