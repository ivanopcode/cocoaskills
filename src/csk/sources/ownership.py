"""Ownership evidence for an existing canonical source node."""

from __future__ import annotations

import hashlib
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from .. import install_marker, protocol_json, published_trees
from . import _selection_fs as fs
from .errors import CODE_OUTPUT_OVERLAP, CODE_OWNERSHIP_UNPROVEN, SourceError


@dataclass(frozen=True)
class OwnedContext:
    marker_sha256: bytes
    files: tuple[str, ...] | None

    def validate_contents(self, path: Path, *, home: Path) -> None:
        """Keep foreign-entry checks independent of unrelated build or audit evidence."""
        if self.files is None:
            raise published_trees.RuntimeInventoryUnavailable(
                f"runtime_inventory_unavailable: cannot read file inventory in {path}; "
                "restore the install marker before retrying"
            )
        published_trees.validate_tree(
            path, home=home, skill=path.name, member="installed context",
            inventory=published_trees.context_inventory_from_files(self.files),
            allow_bytecode_caches=True,
        )


# Transaction sidecars are named .csk-txn-*; recovery owns them, so they stay unproven.
_TRANSACTION_SIDECAR_PREFIX = ".csk-txn-"


def _plain_file(root_fd: int, name: str) -> bool:
    """A regular, non-link file is never a skill and csk never writes or deletes one here.

    Finder ``.DS_Store``, ``Thumbs.db``, ``desktop.ini`` or a ``.keep`` file
    adds no ownership claim and is left untouched. Member destinations are
    checked separately and refuse a non-directory, so such a file can never
    be replaced by a skill. Directories, links and transaction sidecars are
    still classified.
    """
    if name.startswith(_TRANSACTION_SIDECAR_PREFIX):
        return False
    try:
        info = fs._stat_child(root_fd, name, parent_path=None, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode) and not fs._is_reparse_point(info)


class _Unproven(ValueError):
    """A fixed, operator-facing reason that contains no marker data."""


def _owned_node(root_fd: int, name: str) -> OwnedContext:
    """Read the bounded marker through held, non-following directory handles."""
    leaf = ".csk-install.json"
    with ExitStack() as handles:
        try:
            directory = fs._open_child_directory(root_fd, name)
        except FileNotFoundError as exc:
            raise _Unproven("canonical node disappeared") from exc
        except OSError as exc:
            raise _Unproven("cannot open canonical node as a real directory") from exc
        handles.callback(fs._close_quietly, directory)
        try:
            entry = fs._stat_child(directory, leaf, parent_path=None, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise _Unproven("missing marker") from exc
        if not stat.S_ISREG(entry.st_mode) or fs._is_reparse_point(entry):
            raise _Unproven("marker is not a regular file")
        descriptor = fs._open_child_file(directory, leaf)
        handles.callback(fs._close_quietly, descriptor)
        opened = fs._fstat(descriptor, code=CODE_OWNERSHIP_UNPROVEN, context=name, path=leaf)
        if not stat.S_ISREG(opened.st_mode) or fs._identity_from_stat(opened) != fs._identity_from_stat(entry):
            raise _Unproven("marker changed during inspection")
        payload = bytearray()
        while len(payload) <= protocol_json.MAX_INPUT_BYTES:
            size = min(65536, protocol_json.MAX_INPUT_BYTES + 1 - len(payload))
            chunk = fs._read_descriptor(descriptor, size, parent_fd=directory, name=leaf)
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > protocol_json.MAX_INPUT_BYTES:
            raise _Unproven("marker exceeds the size limit")
        try:
            marker = protocol_json.loads(bytes(payload))
        except protocol_json.ProtocolJSONError as exc:
            raise _Unproven("invalid marker JSON") from exc
        if not isinstance(marker, dict):
            raise _Unproven("marker is not an object")
        if type(marker.get("schema_version")) is not int or marker["schema_version"] != install_marker.INSTALL_MARKER_V5_SCHEMA_VERSION:
            raise _Unproven("unrecognized marker schema")
        if marker.get("name") != name:
            raise _Unproven("marker name mismatch")
        files = marker.get("files")
        inventory = tuple(files) if isinstance(files, list) and all(isinstance(x, str) for x in files) else None
        return OwnedContext(hashlib.sha256(payload).digest(), inventory)


def canonical_nodes(project: Path) -> dict[str, OwnedContext]:
    """Return the proven canonical children, or refuse with every unproven path."""
    root = Path(".agents") / "skills"
    location = Path(".")
    try:
        with ExitStack() as handles:
            fd = fs._open_descriptor(project.resolve(strict=True), fs._directory_flags())
            handles.callback(fs._close_quietly, fd)
            for component in (".agents", "skills"):
                location = location / component
                try:
                    fd = fs._open_child_directory(fd, component)
                except FileNotFoundError:
                    return {}
                handles.callback(fs._close_quietly, fd)
            with fs._scandir(fd) as entries:
                names = tuple(sorted(entry.name for entry in entries))
            proven_nodes: dict[str, OwnedContext] = {}
            unproven = []
            for name in names:
                if _plain_file(fd, name):
                    continue
                try:
                    proven_nodes[name] = _owned_node(fd, name)
                except _Unproven as exc:
                    unproven.append(f"{(root / name).as_posix()} ({exc})")
                except (OSError, ValueError, SourceError):
                    unproven.append(f"{(root / name).as_posix()} (cannot read marker)")
    except NotADirectoryError as exc:
        raise SourceError(CODE_OUTPUT_OVERLAP, f"Canonical context root {root} is not a directory") from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise SourceError(CODE_OWNERSHIP_UNPROVEN, f"Cannot inspect canonical directory {location.as_posix()}") from exc
    if unproven:
        raise SourceError(CODE_OWNERSHIP_UNPROVEN, "Unproven canonical ownership: " + ", ".join(unproven))
    return proven_nodes


def recheck(project: Path, expected: dict[str, OwnedContext]) -> None:
    current = canonical_nodes(project)
    changed = sorted(name for name in current.keys() | expected.keys() if current.get(name) != expected.get(name))
    if changed:
        details = []
        for name in changed:
            if name not in current:
                reason = "node disappeared"
            elif name not in expected:
                reason = "new node"
            else:
                reason = "marker changed"
            details.append(f".agents/skills/{name} ({reason})")
        paths = ", ".join(details)
        raise SourceError(CODE_OWNERSHIP_UNPROVEN, f"Canonical ownership changed since planning: {paths}")
