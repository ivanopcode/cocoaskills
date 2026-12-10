"""Inventory and retention policy for commit-keyed snapshots (manager §10.1)."""

from __future__ import annotations

import os
import re
import shutil
import stat
import uuid
from contextlib import contextmanager
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import protocol_json, snapshot, snapshot_retention_windows
from .snapshot import is_link as is_link
from .transactions import HomeLockWitness

SECOND = 1_000_000_000
GRACE_SECONDS = 86_400
_COMPONENT = re.compile(r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)", re.ASCII)
_UNIT_NS = {"ns": 1, "us": 1000, "µs": 1000, "μs": 1000, "ms": 10**6,
            "s": SECOND, "m": 60 * SECOND, "h": 3600 * SECOND}


def duration_ns(text: str) -> int:
    """Parse non-negative Go durations or whole days without losing precision."""
    value = text.removeprefix("+")
    days = re.fullmatch(r"([0-9]+)d?", value)
    total = 0
    if days:
        total = int(days[1]) * 86400 * SECOND
    else:
        pos = 0
        while pos < len(value):
            match = _COMPONENT.match(value, pos)
            if match is None:
                raise ValueError("expected a non-negative duration or whole days")
            digits, _, fraction = match[1].partition(".")
            scale = _UNIT_NS[match[2]]
            total += int(digits or 0) * scale
            if fraction:
                total += int(fraction) * scale // (10 ** len(fraction))
            pos = match.end()
        if not pos:
            raise ValueError("empty duration")
    if total >= 1 << 63:
        raise ValueError("duration exceeds supported range")
    return total


def keep_count(text: str) -> int:
    if not re.fullmatch(r"\+?[0-9]+", text):
        raise ValueError("expected a non-negative integer")
    return int(text)


@dataclass(frozen=True)
class Policy:
    keep_last: int | None = None
    older_than_ns: int | None = None
    grace_seconds: int = GRACE_SECONDS


@dataclass(frozen=True)
class Entry:
    source: str
    commit: str
    used_ns: int
    reachable: bool
    allocated: int = 0
    logical: int = 0


def decisions(entries: list[Entry], certain: bool, now_ns: int,
              policy: Policy) -> list[tuple[Entry, str]]:
    ranked = sorted(entries, key=lambda e: (e.source.encode(), -e.used_ns, e.commit.encode()))
    counts: dict[str, int] = {}
    rows = []
    for entry in ranked:
        rank = counts.get(entry.source, 0)
        counts[entry.source] = rank + 1
        age = now_ns - entry.used_ns
        if entry.reachable:
            reason = "reachable"
        elif not certain:
            reason = "reference_uncertain"
        elif age < policy.grace_seconds * SECOND:
            reason = "grace"
        elif rank < (policy.keep_last or 0):
            reason = "keep_last"
        elif policy.older_than_ns is not None and age <= policy.older_than_ns:
            reason = "newer_than"
        else:
            reason = "unreachable"
        rows.append((entry, reason))
    return sorted(rows, key=lambda row: (row[0].source.encode(), row[0].commit.encode()))


def trusted_root(path: Path) -> Path:
    """Resolve aliases above a manager home or project root, never the root itself.

    A link above the root names the configured location (macOS ``/var`` and
    ``/tmp``, Fedora Atomic ``/home``, a user alias). The root entry and every
    path below it keep the link-free proof of :func:`directory_chain`.
    """
    absolute = Path(os.path.abspath(path))
    if absolute.parent == absolute:
        return absolute
    return Path(os.path.realpath(absolute.parent)) / absolute.name


def directory_chain(path: Path) -> bool:
    """Prove every component of an absolute directory path, allowing true absence."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"non-canonical directory path: {path}")
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            return False
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"not a real directory: {component}")
    return True


def _state(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns


# A path stat and a handle stat of one unchanged file can disagree on
# st_ctime_ns on Windows (CPython 3.12+); there the size stands in for it.
_HANDLE_CTIME_UNRELIABLE = os.name == "nt"


def _opened_state(info: os.stat_result) -> tuple[int, int, int, int, int]:
    """State for comparing a path stat with a handle stat of the same file."""
    if _HANDLE_CTIME_UNRELIABLE:
        return info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_size
    return _state(info)


def _sizes(root: Path) -> tuple[int, int]:
    allocated = logical = 0
    seen: set[tuple[int, int]] = set()
    pending = [root]
    while pending:
        path = pending.pop()
        info = path.lstat()
        if is_link(info):
            continue
        if stat.S_ISDIR(info.st_mode):
            pending.extend(path.iterdir())
        elif stat.S_ISREG(info.st_mode):
            key = info.st_dev, info.st_ino
            if info.st_ino and key in seen:
                continue
            seen.add(key)
            logical += info.st_size
            blocks = getattr(info, "st_blocks", None)
            allocated += info.st_size if blocks is None else 512 * int(blocks)
    return allocated, logical


@dataclass
class Report:
    dry_run: bool
    policy: dict[str, int | None]
    size_measure: str = "allocated"
    entries: list[dict[str, object]] = field(default_factory=list)
    totals: dict[str, int] = field(default_factory=lambda: dict.fromkeys(
        ("entries", "allocated_bytes", "logical_bytes", "remove_entries",
         "remove_allocated_bytes", "remove_logical_bytes"), 0
    ))
    warnings: list[str] = field(default_factory=list)


def _windows_mutations_available() -> bool:
    return os.name == "nt" and snapshot_retention_windows.available()


def _descriptor_mutations_available() -> bool:
    required = (os.open, os.rename, os.rmdir, os.unlink, os.stat)
    return (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
            and all(op in os.supports_dir_fd for op in required)
            and shutil.rmtree.avoids_symlink_attacks)


class DirectoryWalkError(OSError, ValueError):
    """A directory above a reference could not be walked without following links.

    It is both an OSError and a ValueError, so existing callers that classify
    either keep doing so; new callers can tell the walk from the file itself.
    """

    def __init__(self, directory: Path, detail: str) -> None:
        super().__init__(f"cannot open directory {directory} without following links: {detail}")
        self.directory = directory


# A search-only descriptor reaches a child through an execute-only directory
# (mode 0311 or 0711) and still refuses a link with O_NOFOLLOW | O_DIRECTORY.
_SEARCH_ONLY = getattr(os, "O_SEARCH", 0) or getattr(os, "O_PATH", 0)


def _open_walk_component(name: str, flags: int, dir_fd: int | None, shown: Path, *, search: bool) -> int:
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except PermissionError as exc:
        if not (search and _SEARCH_ONLY):
            raise DirectoryWalkError(shown, exc.strerror or str(exc)) from exc
        try:
            return os.open(name, flags | _SEARCH_ONLY, dir_fd=dir_fd)
        except FileNotFoundError:
            raise
        except OSError as retry:
            raise DirectoryWalkError(shown, retry.strerror or str(retry)) from retry
    except OSError as exc:
        raise DirectoryWalkError(shown, exc.strerror or str(exc)) from exc


@contextmanager
def _pinned_directory(path: Path, *, mutate: bool = False) -> Iterator[int | None]:
    """Pin each parent independently of later renames on descriptor-capable hosts.

    Reads may pass execute-only directories through search-only descriptors.
    Mutations keep read descriptors for every component.
    """
    try:
        present = directory_chain(path)
    except ValueError as exc:
        raise DirectoryWalkError(path, str(exc)) from exc
    if not present:
        raise FileNotFoundError(path)
    if not _descriptor_mutations_available():
        if mutate:
            raise ValueError("snapshot removal requires descriptor-relative directory operations on this platform")
        yield None
        return
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0)
    shown = Path(path.anchor)
    fd = _open_walk_component(path.anchor, flags, None, shown, search=not mutate)
    try:
        for part in path.parts[1:]:
            shown = shown / part
            child = _open_walk_component(part, flags, fd, shown, search=not mutate)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_reference(path: Path, expected: os.stat_result) -> bytes:
    """Read a bounded reference from its checked parent and compare the open file."""
    if is_link(expected) or not stat.S_ISREG(expected.st_mode):
        raise ValueError(f"reference is not a regular non-link file: {path}")
    with _pinned_directory(path.parent) as parent:
        if parent is None:
            fd = protocol_json._open_regular(os.fspath(path), os.O_RDONLY)
        else:
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path.name, flags, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            if _opened_state(os.fstat(fd)) != _opened_state(expected):
                raise ValueError(f"reference changed while opening: {path}")
            data = protocol_json._read_bounded(stream, protocol_json.MAX_INPUT_BYTES)
            if len(data) > protocol_json.MAX_INPUT_BYTES:
                raise ValueError(f"reference is too large: {path}")
            if _opened_state(os.fstat(fd)) != _opened_state(expected):
                raise ValueError(f"reference changed while reading: {path}")
        if not directory_chain(path.parent) or _state(path.lstat()) != _state(expected):
            raise ValueError(f"reference moved during reading: {path}")
    return data


def _cleanup_tomb(root: Path, tomb: Path) -> None:
    if tomb.parent != root or not snapshot.REMOVAL_TOMB.fullmatch(tomb.name):
        raise ValueError(f"unsafe snapshot removal path: {tomb}")
    if _windows_mutations_available():
        snapshot_retention_windows.remove_tomb(tomb)
        return
    with _pinned_directory(root, mutate=True) as root_fd:
        path = tomb if root_fd is None else Path(tomb.name)
        info = os.stat(path, dir_fd=root_fd, follow_symlinks=False)
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"snapshot removal leftover is not a real directory: {tomb}")
        shutil.rmtree(path, dir_fd=root_fd)


def _detach(root: Path, item: snapshot.SnapshotEntry,
            expected: tuple[int, int, int, int, int]) -> Path:
    tomb = root / f".snapshot-removed-v1-{uuid.uuid4().hex}.tmp"
    if _windows_mutations_available():
        snapshot_retention_windows.rename_snapshot(item.snapshot_dir, tomb, expected)
        return tomb
    with _pinned_directory(item.commit_dir, mutate=True) as src_fd, _pinned_directory(root, mutate=True) as dst_fd:
        src = item.snapshot_dir if src_fd is None else Path(item.snapshot_dir.name)
        dst = tomb if dst_fd is None else Path(tomb.name)
        if _state(os.stat(src, dir_fd=src_fd, follow_symlinks=False)) != expected:
            raise ValueError(f"snapshot changed before removal: {item.snapshot_dir}")
        os.rename(src, dst, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
    return tomb


def _prune_empty(path: Path, root: Path) -> None:
    if _windows_mutations_available():
        snapshot_retention_windows.remove_empty_parents(path, root)
        return
    while path != root:
        with _pinned_directory(path.parent, mutate=True) as fd:
            leaf = path if fd is None else Path(path.name)
            try:
                os.rmdir(leaf, dir_fd=fd)
            except OSError:
                # An active publisher or another retained entry owns this parent.
                return
        path = path.parent


def _prune_metadata(directory: Path) -> None:
    if _windows_mutations_available():
        snapshot_retention_windows.remove_metadata(directory / ".DS_Store")
        return
    with _pinned_directory(directory, mutate=True) as fd:
        name = (directory / ".DS_Store") if fd is None else Path(".DS_Store")
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISREG(info.st_mode) and not is_link(info):
            os.unlink(name, dir_fd=fd)


def collect(home: Path, refs: set[tuple[str, str]], commits: set[str],
            uncertainties: list[str], *, guard: HomeLockWitness | None, policy: Policy, now_ns: int,
            dry_run: bool, failures: list[str] | None = None) -> tuple[Report, bool]:
    """Read the full inventory and remove unreachable entries when ``dry_run`` is False.

    Mutating calls require a live ``guard`` witness for the home lock. Read-only
    ``dry_run=True`` callers may pass ``guard=None`` to plan without creating a
    lock file.

    ``failures`` collects errors raised while reading the store or removing an
    entry. Retention by policy (uncertain references, protected entries) is
    reported as a warning only and is not a failure.
    """
    if failures is None:
        failures = []
    if guard is not None:
        guard.assert_held()
    elif not dry_run:
        raise ValueError("snapshot removal requires an active manager home lock")
    root = home / snapshot.CACHE_DIRNAME
    report = Report(dry_run, {
        "keep_last": policy.keep_last,
        "older_than_seconds": None if policy.older_than_ns is None else policy.older_than_ns // SECOND,
        "grace_seconds": policy.grace_seconds,
    }, warnings=list(uncertainties))
    ok = not uncertainties
    try:
        if not directory_chain(root):
            return report, ok
        leftovers = sorted(p for p in root.iterdir() if snapshot.REMOVAL_TOMB.fullmatch(p.name))
    except (OSError, ValueError) as exc:
        report.warnings.append(str(exc))
        try:
            linked_root = is_link(root.lstat())
        except OSError:
            linked_root = False
        if not linked_root:
            # A linked cache root is preserved on purpose; anything else failed.
            failures.append(str(exc))
        return report, False
    entries, warnings = snapshot.iter_snapshot_entries(home)
    report.warnings.extend(warnings)
    paths = [snapshot.snapshot_dir(home, src, commit) for src, commit in refs]
    inventory: list[Entry] = []
    protected_paths: set[Path] = set()
    locations: dict[Entry, tuple[snapshot.SnapshotEntry, tuple[int, int, int, int, int]]] = {}
    for item in entries:
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", item.commit):
            report.warnings.append(f"snapshot retained because the key is not a full Git commit: {item.commit_dir}")
            continue
        try:
            if item.unexpected_siblings:
                report.warnings.append(f"snapshot retained because commit directory contains unexpected entries: {item.commit_dir}")
                protected_paths.add(item.snapshot_dir)
            if any(p != item.snapshot_dir and p.is_relative_to(item.snapshot_dir) for p in paths):
                report.warnings.append(f"snapshot retained because a referenced snapshot lies under it: {item.snapshot_dir}")
                protected_paths.add(item.snapshot_dir)
            if not directory_chain(item.snapshot_dir):
                raise ValueError(f"snapshot disappeared: {item.snapshot_dir}")
            info = item.snapshot_dir.lstat()
            allocated, logical = _sizes(item.snapshot_dir)
            if _state(item.snapshot_dir.lstat()) != _state(info):
                raise ValueError(f"snapshot changed during inventory: {item.snapshot_dir}")
            entry = Entry(item.source, item.commit, info.st_mtime_ns,
                          item.commit in commits, allocated, logical)
            locations[entry] = item, _state(info)
            inventory.append(entry)
        except (OSError, ValueError) as exc:
            report.warnings.append(str(exc))
            failures.append(str(exc))
            ok = False

    certain = not uncertainties
    for tomb in leftovers:
        report.warnings.append(f"interrupted snapshot removal: {tomb}")
        if certain and not dry_run:
            try:
                assert guard is not None
                guard.assert_held()
                _cleanup_tomb(root, tomb)
            except (OSError, ValueError) as exc:
                ok = False
                report.warnings.append(str(exc))
                failures.append(str(exc))
    for entry, reason in decisions(inventory, certain, now_ns, policy):
        remove = reason == "unreachable"
        removed = False
        item, expected = locations[entry]
        protected = item.snapshot_dir in protected_paths
        # Policy ranks the whole inventory. A separate store-boundary refusal
        # prevents execution of an unreachable entry; dry-run reports it as
        # retained and marks the sweep incomplete to match real collection.
        if remove and protected:
            ok = False
        countable_remove = remove and not (dry_run and protected)
        for prefix in ("", "remove_") if countable_remove else ("",):
            report.totals[prefix + "entries"] += 1
            report.totals[prefix + "allocated_bytes"] += entry.allocated
            report.totals[prefix + "logical_bytes"] += entry.logical
        if remove and not dry_run and not protected:
            try:
                assert guard is not None
                guard.assert_held()
                tomb = _detach(root, item, expected)
                removed = True
                _cleanup_tomb(root, tomb)
                _prune_metadata(item.commit_dir)
                _prune_empty(item.commit_dir, root)
            except (OSError, ValueError) as exc:
                report.warnings.append(str(exc))
                failures.append(str(exc))
                ok = False
        seconds, nanos = divmod(entry.used_ns, SECOND)
        iso = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        if nanos:
            iso += ("." + f"{nanos:09}").rstrip("0")
        report.entries.append({
            "source": entry.source, "commit": entry.commit, "last_used_at": iso + "Z",
            "allocated_bytes": entry.allocated, "logical_bytes": entry.logical,
            "reachable": entry.reachable, "action": "remove" if countable_remove else "retain",
            "reason": reason, "removed": removed,
        })
    return report, ok
