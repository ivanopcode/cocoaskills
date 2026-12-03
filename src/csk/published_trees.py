"""Admission and private staging permissions for manager-published skill trees.

Inventories come from retained source snapshots or install markers, never from
the live runtime being checked. Permission changes here apply only to private
staging copies; the transaction engine journals publication and backup cleanup.
"""

from __future__ import annotations

from . import protocol_json

import os
from pathlib import Path
import re
from .terminal import shell_word
import stat
from typing import Iterable, Mapping

from . import install_marker, skillspec


CODE_RUNTIME_TREE_MODIFIED = "runtime_tree_modified"
AUTHORING_GUIDE = "https://github.com/ivanopcode/cocoaskills/blob/main/docs/skill-authoring.md"
BYTECODE_CACHE_DIRECTORY = "__pycache__"
_BYTECODE_OPTIMIZATION = re.compile(r"opt-[0-9]+")
_BYTECODE_TAG = re.compile(r"[a-z](?=[a-z0-9-]*[0-9])[a-z0-9-]*")


class RuntimeTreeModified(Exception):
    """A foreign entry must be removed explicitly before publication can proceed."""

    code = CODE_RUNTIME_TREE_MODIFIED


class RuntimeInventoryUnavailable(Exception):
    """An unverified generation cannot be adopted or silently discarded."""


def _entries(
    root: Path, *, inventory: Mapping[str, str] | None = None,
) -> list[tuple[Path, int]]:
    """Walk real directories only, without opening links or special files."""
    entries: list[tuple[Path, int]] = []
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            children = sorted(directory.iterdir())
            for path in children:
                mode = path.lstat().st_mode
                entries.append((path, mode))
                if stat.S_ISDIR(mode):
                    pending.append(path)
        except PermissionError:
            relative = directory.relative_to(root).as_posix()
            if inventory is None or inventory.get(relative) == "directory" or directory == root:
                raise
            # Its parent already proves this directory is foreign; no descent is needed.
    return sorted(entries)


def _add_parents(inventory: dict[str, str], relative: str) -> None:
    for parent in Path(relative).parents:
        if parent != Path("."):
            inventory[parent.as_posix()] = "directory"


def runtime_inventory(snapshot: Path) -> dict[str, str]:
    """Describe the paths csk publishes from one retained, immutable snapshot."""
    spec = skillspec.load_skill_spec(snapshot)
    entries = [entry for root in spec.runtime_roots for entry in _entries(snapshot / root)]
    inventory = runtime_inventory_from_files(
        spec, (path.relative_to(snapshot).as_posix() for path, mode in entries if not stat.S_ISDIR(mode))
    )
    for path, mode in entries:
        if stat.S_ISDIR(mode):
            inventory[path.relative_to(snapshot).as_posix()] = "directory"
    return inventory


def runtime_inventory_from_files(spec: skillspec.SkillSpec, files: Iterable[str]) -> dict[str, str]:
    """Describe a verified frozen capture before its store record is published."""
    inventory: dict[str, str] = {}
    if spec.runtime_roots:
        for root in spec.runtime_roots:
            inventory[root] = "directory"
            _add_parents(inventory, root)
        for relative in files:
            if any(relative.startswith(root + "/") for root in spec.runtime_roots):
                inventory[relative] = "file"
                _add_parents(inventory, relative)
    else:
        for name, command in spec.commands.items():
            if command.type != "script":
                continue
            command_path = command.win_path if os.name == "nt" else command.unix_path
            if command_path is not None:
                filename = name + ".cmd" if os.name == "nt" and not name.endswith(".cmd") else name
                inventory[f"bin/{filename}"] = "file"
                inventory["bin"] = "directory"
    return inventory


def bytecode_cache_source(name: str) -> str | None:
    """Return the ``<stem>.py`` a CPython bytecode cache file name belongs to.

    Only ``<stem>.<tag>.pyc`` and ``<stem>.<tag>.opt-<n>.pyc`` qualify, the
    names CPython's import system writes into ``__pycache__`` for
    ``<stem>.py``. The name is read right to left: ``.pyc``, then an optional
    ``.opt-<n>`` with decimal ``<n>``, then exactly one ``<tag>`` shaped like
    an implementation cache tag (a lowercase letter, then lowercase letters,
    digits or hyphens, with at least one digit, such as ``cpython-313`` or
    ``pypy310``). Everything left is ``<stem>``: non-empty and otherwise free,
    because CPython also writes caches for files such as ``helper.tool.py``,
    ``.a.py`` or ``main..py``; the inventory proof decides.
    """
    if not name.endswith(".pyc"):
        return None
    rest = name[: -len(".pyc")]
    head, separator, last = rest.rpartition(".")
    if separator and _BYTECODE_OPTIMIZATION.fullmatch(last) is not None:
        rest = head
    stem, separator, tag = rest.rpartition(".")
    if not separator or _BYTECODE_TAG.fullmatch(tag) is None:
        return None
    if not stem:
        return None
    return stem + ".py"


def _reparse_point(info: os.stat_result) -> bool:
    # lstat reports Windows junctions as directories; they are links all the same.
    attributes = getattr(info, "st_file_attributes", 0) or 0
    return bool(getattr(info, "st_reparse_tag", 0)) or bool(
        attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def _bytecode_cache_files(
    path: Path, *, root: Path, inventory: Mapping[str, str],
) -> tuple[Path, ...] | None:
    """Return the cache files that prove ``path`` a regenerable cache, else None."""
    if path.name != BYTECODE_CACHE_DIRECTORY:
        return None
    try:
        relative = path.relative_to(root).as_posix()
        parent = path.parent.relative_to(root).as_posix()
        info = path.lstat()
    except (ValueError, OSError):
        return None
    if (
        relative in inventory
        or inventory.get(parent) != "directory"
        or not stat.S_ISDIR(info.st_mode)
        or _reparse_point(info)
    ):
        return None
    proven: list[Path] = []
    try:
        for child in sorted(path.iterdir()):
            child_info = child.lstat()
            source = bytecode_cache_source(child.name)
            if (
                not stat.S_ISREG(child_info.st_mode)
                or _reparse_point(child_info)
                or source is None
                or inventory.get(f"{parent}/{source}") != "file"
            ):
                return None
            proven.append(child)
    except OSError:
        return None
    return tuple(proven)


def is_regenerable_bytecode_cache(
    path: Path, *, root: Path, inventory: Mapping[str, str],
) -> bool:
    """Return whether one entry is a CPython bytecode cache of the tree's own modules.

    The entry must be a real ``__pycache__`` directory (lstat, never followed)
    that the inventory does not list, inside a directory the inventory lists,
    holding only regular cache files whose ``<stem>.py`` is an inventoried
    file of that same directory. Every other shape remains a foreign entry.
    """
    return _bytecode_cache_files(path, root=root, inventory=inventory) is not None


def _proven_bytecode_caches(
    root: Path, inventory: Mapping[str, str] | None,
) -> tuple[tuple[Path, tuple[Path, ...]], ...]:
    if inventory is None:
        return ()
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            return ()
    except FileNotFoundError:
        return ()
    proven: list[tuple[Path, tuple[Path, ...]]] = []
    for entry, mode in _entries(root, inventory=inventory):
        if stat.S_ISDIR(mode):
            files = _bytecode_cache_files(entry, root=root, inventory=inventory)
            if files is not None:
                proven.append((entry, files))
    return tuple(proven)


def regenerable_bytecode_caches(
    root: Path, inventory: Mapping[str, str] | None,
) -> tuple[Path, ...]:
    """List a tree's regenerable bytecode caches; without an inventory there are none."""
    return tuple(cache for cache, _files in _proven_bytecode_caches(root, inventory))


def discard_private_bytecode_caches(
    path: Path, inventory: Mapping[str, str] | None,
) -> tuple[Path, ...]:
    """Drop regenerable bytecode caches from a private staging copy before sealing.

    Only the files the predicate proved are unlinked. Copies keep modes, so a
    proven ``__pycache__`` directory first gains owner write and search in
    the copy, and on Windows a proven read-only file with no other link loses
    its read-only attribute; nothing else changes mode. A cache that still
    cannot be removed completely, including one that gained another entry,
    stays in place for the shared predicate to judge. Never call this on a
    live tree: a replaced live tree takes its cache along through the
    transaction engine's journaled cleanup.
    """
    try:
        proven = _proven_bytecode_caches(path, inventory)
    except OSError:
        return ()
    removed: list[Path] = []
    for cache, files in proven:
        try:
            if not _remove_private_cache(cache, files):
                continue
        except OSError:
            continue
        removed.append(cache)
    return tuple(removed)


_DIR_FD_REMOVAL = (
    os.name == "posix"
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and os.unlink in os.supports_dir_fd
)
# Windows refuses to delete a read-only file, so its attribute must be cleared first.
_CLEARS_READ_ONLY_FILES = os.name == "nt"


def _remove_private_cache(cache: Path, files: tuple[Path, ...]) -> bool:
    """Remove one proven cache unless it stopped being a real directory since the proof."""
    info = cache.lstat()
    if not stat.S_ISDIR(info.st_mode) or _reparse_point(info):
        return False
    mode = stat.S_IMODE(info.st_mode)
    wanted = mode | stat.S_IWUSR | stat.S_IXUSR
    if _DIR_FD_REMOVAL:
        # Work through a no-follow handle on the proven directory, so a later
        # substitution of its path cannot redirect the chmod or the unlinks.
        fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not os.path.samestat(info, os.fstat(fd)):
                return False
            if wanted != mode:
                os.chmod(fd, wanted)
            for file in files:
                os.unlink(file.name, dir_fd=fd)
        finally:
            os.close(fd)
    else:
        if wanted != mode:
            cache.chmod(wanted)
        for file in files:
            if _CLEARS_READ_ONLY_FILES and not _prepare_private_cache_file(file):
                return False
            file.unlink()
    cache.rmdir()
    return True


def _prepare_private_cache_file(file: Path) -> bool:
    """Let a proven cache file be unlinked, or report that it must stay for the backstop.

    The file must still be what the proof saw: a regular, non-reparse file.
    A read-only one loses that attribute only while it has no other link,
    because the change would follow a link (and be shared by a hard link).
    """
    info = file.lstat()
    if not stat.S_ISREG(info.st_mode) or _reparse_point(info):
        return False
    if info.st_mode & stat.S_IWRITE:
        return True
    if info.st_nlink != 1:
        return False
    file.chmod(stat.S_IMODE(info.st_mode) | stat.S_IWRITE)
    return True


def validate_tree(
    path: Path, *, home: Path, skill: str, member: str,
    inventory: Mapping[str, str] | None,
    allow_bytecode_caches: bool = False,
) -> None:
    """Refuse foreign paths without changing modes, bytes, or namespace entries.

    Runtime and context callers pass ``allow_bytecode_caches`` so a
    regenerable CPython bytecode cache of the tree's own modules is not
    reported as foreign.
    """
    try:
        root_mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    # A substituted root is handled by the existing publication-boundary gate.
    if not stat.S_ISDIR(root_mode):
        return
    entries = _entries(path, inventory=inventory)
    caches = (
        {
            entry
            for entry, mode in entries
            if stat.S_ISDIR(mode) and is_regenerable_bytecode_cache(entry, root=path, inventory=inventory)
        }
        if allow_bytecode_caches and inventory is not None
        else set()
    )
    foreign: list[Path] = []
    special: list[Path] = []
    for entry, mode in entries:
        if entry in caches or entry.parent in caches:
            continue
        kind = "directory" if stat.S_ISDIR(mode) else "file"
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            special.append(entry)
        relative = entry.relative_to(path).as_posix()
        if inventory is not None and inventory.get(relative) != kind:
            foreign.append(entry)
    if not special and not foreign:
        return
    offending = special[0] if special else foreign[0]
    remedy = offending
    for parent in reversed((offending, *offending.parents)):
        if parent in foreign:
            remedy = parent
            break
    try:
        display = "$CSK_HOME/" + offending.relative_to(home).as_posix()
    except ValueError:
        display = str(offending)
    if os.name == "nt":
        quoted = "'" + str(remedy).replace("'", "''") + "'"
        command = f"Remove-Item -LiteralPath {quoted} -Recurse -Force"
    else:
        quoted = shell_word(str(remedy))
        command = f"rm -rf -- {quoted}"
        if any(entry == remedy and stat.S_ISDIR(mode) for entry, mode in entries):
            # Traversal can succeed without unlink permission; nested directories may also be restrictive.
            # Grant access only inside the proven foreign subtree, never to files or symlink referents.
            command = (f"chmod u+rwx {quoted} && find -P {quoted} -type d "
                       f"-exec chmod u+rwx {{}} \\; && {command}")
    raise RuntimeTreeModified(
        f"{CODE_RUNTIME_TREE_MODIFIED}: skill {skill!r}, member {member!r}: "
        f"foreign entry {display!r}. Skills must not write into their installed "
        f"runtime tree; see {AUTHORING_GUIDE}\n"
        f"remediation: remove only the foreign entry with {command}; "
        "then rerun the same command"
    )


def _read_context_marker(
    path: Path, *, recover_v2_inventory: bool = False,
) -> install_marker.InstallMarker | None:
    marker_path = path / ".csk-install.json"
    try:
        if not stat.S_ISDIR(path.lstat().st_mode):
            return None
        marker_info = marker_path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(marker_info.st_mode) or _reparse_point(marker_info):
        raise ValueError(f"{marker_path} is not a regular non-link marker")
    raw = protocol_json.read_bytes(marker_path, follow_symlinks=False)
    try:
        return install_marker.read_install_marker(raw)
    except install_marker.InstallMarkerError:
        if not recover_v2_inventory:
            raise
        # Older installs can carry a v2 marker with only the v3 discriminator.
        # This fallback supplies the file inventory for a checked replacement.
        # Status, marker serialization and authorization use the strict reader.
        body = protocol_json.loads_canonical(raw)
        if (
            not isinstance(body, dict)
            or type(body.get("schema_version")) is not int
            or body["schema_version"] != install_marker.INSTALL_MARKER_V3_SCHEMA_VERSION
            or body.get("name") != path.name
        ):
            raise
        return install_marker.parse_install_marker(
            {**body, "schema_version": install_marker.INSTALL_MARKER_V2_SCHEMA_VERSION}
        )


def context_inventory_from_files(files: Iterable[str]) -> dict[str, str]:
    """Describe a published context from its install marker's file list."""
    inventory = {name: "file" for name in files}
    inventory[".csk-install.json"] = "file"
    for name in tuple(inventory):
        _add_parents(inventory, name)
    return inventory


def context_inventory(path: Path) -> dict[str, str] | None:
    """Read a published context's marker inventory; None without a readable marker."""
    try:
        marker = _read_context_marker(path)
    except (OSError, ValueError, install_marker.InstallMarkerError):
        return None
    return None if marker is None else context_inventory_from_files(marker.files)


def bytecode_cache_files(root: Path, inventory: Mapping[str, str] | None) -> frozenset[str]:
    """Relative paths of the files inside a tree's regenerable bytecode caches.

    Comparisons of an installed tree with its expected bytes leave exactly
    these out; a tree that cannot be inspected is compared in full.
    """
    try:
        return frozenset(
            file.relative_to(root).as_posix()
            for _cache, files in _proven_bytecode_caches(root, inventory)
            for file in files
        )
    except OSError:
        return frozenset()


def discard_private_context_caches(context: Path) -> tuple[Path, ...]:
    """Drop regenerable bytecode caches from a private staged copy of a published context.

    The inventory is the copy's own install marker; without one nothing is
    removed. Never call this on a live context.
    """
    return discard_private_bytecode_caches(context, context_inventory(context))


def validate_context(path: Path, *, home: Path) -> None:
    """Use a published context's marker as its file inventory, when available."""
    try:
        marker = _read_context_marker(path, recover_v2_inventory=True)
    except (OSError, ValueError, install_marker.InstallMarkerError) as exc:
        raise RuntimeInventoryUnavailable(
            f"runtime_inventory_unavailable: cannot verify {path / '.csk-install.json'}; "
            "check access and restore the original install marker from backup before retrying. "
            "The context has been preserved"
        ) from exc
    if marker is None:
        return
    inventory = context_inventory_from_files(marker.files)
    member = getattr(marker, "commit", None)
    if member is None:
        package = marker.package if isinstance(marker, install_marker.InstallMarkerV5) else None
        commit = getattr(package, "commit", None)
        member = commit.hex if commit is not None else str(getattr(package, "snapshot", "local snapshot"))
    validate_tree(path, home=home, skill=marker.name, member=member, inventory=inventory,
                  allow_bytecode_caches=True)


def validate_legacy_runtime(path: Path, *, home: Path) -> None:
    """Find a legacy generation's content-addressed source snapshot, if retained."""
    if path.name.startswith("."):
        # Private interrupted staging is not a published member generation.
        return
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(mode):
        return
    skill, commit = path.parent.name, path.name
    inventory = None
    from . import snapshot as snapshot_mod

    # Equal Git commit IDs identify the same source tree across aliases.
    snap_path = snapshot_mod.find_snapshot_for_commit(
        home, commit, preferred_source=skill
    )
    if snap_path is not None:
        inventory = runtime_inventory(snap_path)
    if inventory is None:
        # Still report a known unsafe entry with its precise removal remedy.
        validate_tree(path, home=home, skill=skill, member=commit, inventory=None,
                      allow_bytecode_caches=True)
        raise RuntimeInventoryUnavailable(
            f"runtime_inventory_unavailable: skill {skill!r}, member {commit!r}: "
            "the retained source snapshot is missing; restore it from the trusted "
            "source before retrying. The runtime tree has been preserved"
        )
    validate_tree(path, home=home, skill=skill, member=commit, inventory=inventory,
                  allow_bytecode_caches=True)


def validate_legacy_store(home: Path) -> None:
    """Validate every generation copied by legacy private materialization."""
    root = home / "runtime"
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            return
    except FileNotFoundError:
        return
    for skill in sorted(root.iterdir()):
        if not stat.S_ISDIR(skill.lstat().st_mode):
            continue
        for member in sorted(skill.iterdir()):
            if not member.name.startswith("."):
                validate_legacy_runtime(member, home=home)


def make_private_writable(path: Path) -> None:
    """Thaw an unpublished copy; never call this on a live runtime generation."""
    if os.name != "posix" or not path.exists():
        return
    entries = [(path, path.lstat().st_mode), *_entries(path)]
    for entry, mode in entries:
        if stat.S_ISDIR(mode):
            entry.chmod(stat.S_IMODE(mode) | stat.S_IRWXU)
        elif stat.S_ISREG(mode):
            desired = stat.S_IMODE(mode) | stat.S_IRUSR | stat.S_IWUSR
            require_exclusive_mode_change(entry, entry.lstat(), desired)
            if desired != stat.S_IMODE(mode):
                entry.chmod(desired)


def seal_private_runtime(path: Path) -> None:
    """Record read-only desired modes; publication finalizes them durably."""
    if os.name != "posix":
        return
    entries = [(path, path.lstat().st_mode), *_entries(path)]
    for entry, mode in reversed(entries):
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
            desired = stat.S_IMODE(mode) & ~0o222
            require_exclusive_mode_change(entry, entry.lstat(), desired)
            if desired != stat.S_IMODE(mode):
                entry.chmod(desired)


def require_exclusive_mode_change(path: Path, info: os.stat_result, mode: int) -> None:
    """A private pathname does not imply an exclusively owned regular-file inode."""
    if stat.S_ISREG(info.st_mode) and info.st_nlink > 1 and stat.S_IMODE(info.st_mode) != mode:
        remedy = (f"unlink only the hard-linked entry {str(path)!r} without changing its file attributes"
                  if os.name == "nt" else f"rm -f -- {shell_word(str(path))}")
        raise RuntimeTreeModified(
            f"{CODE_RUNTIME_TREE_MODIFIED}: non-exclusive file inode at {str(path)!r}; "
            f"refusing to change permissions on another hardlink. See {AUTHORING_GUIDE}\n"
            f"remediation: {remedy}; then rerun the same command"
        )
