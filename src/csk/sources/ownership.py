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


def _owned_node(root_fd: int, name: str) -> OwnedContext | None:
    """Read the bounded marker through held, non-following directory handles."""
    leaf = ".csk-install.json"
    with ExitStack() as handles:
        directory = fs._open_child_directory(root_fd, name)
        handles.callback(fs._close_quietly, directory)
        entry = fs._stat_child(directory, leaf, parent_path=None, follow_symlinks=False)
        if not stat.S_ISREG(entry.st_mode) or fs._is_reparse_point(entry):
            return None
        descriptor = fs._open_child_file(directory, leaf)
        handles.callback(fs._close_quietly, descriptor)
        opened = fs._fstat(descriptor, code=CODE_OWNERSHIP_UNPROVEN, context=name, path=leaf)
        if not stat.S_ISREG(opened.st_mode) or fs._identity_from_stat(opened) != fs._identity_from_stat(entry):
            return None
        payload = bytearray()
        while len(payload) <= protocol_json.MAX_INPUT_BYTES:
            size = min(65536, protocol_json.MAX_INPUT_BYTES + 1 - len(payload))
            chunk = fs._read_descriptor(descriptor, size, parent_fd=directory, name=leaf)
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > protocol_json.MAX_INPUT_BYTES:
            return None
        marker = protocol_json.loads(bytes(payload))
        if not (
            isinstance(marker, dict)
            and type(marker.get("schema_version")) is int
            and marker["schema_version"] == install_marker.INSTALL_MARKER_V5_SCHEMA_VERSION
            and marker.get("name") == name
        ):
            return None
        files = marker.get("files")
        inventory = tuple(files) if isinstance(files, list) and all(isinstance(x, str) for x in files) else None
        return OwnedContext(hashlib.sha256(payload).digest(), inventory)


def canonical_nodes(project: Path) -> dict[str, OwnedContext]:
    """Return the proven canonical children, or refuse with every unproven path."""
    root = Path(".agents") / "skills"
    location = project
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
                try:
                    proven = _owned_node(fd, name)
                except (OSError, ValueError, SourceError):
                    proven = None
                if proven is None:
                    unproven.append(str(root / name))
                else:
                    proven_nodes[name] = proven
    except NotADirectoryError as exc:
        raise SourceError(CODE_OUTPUT_OVERLAP, f"Canonical context root {root} is not a directory") from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise SourceError(CODE_OWNERSHIP_UNPROVEN, f"Cannot inspect {location}: {exc}") from exc
    if unproven:
        raise SourceError(CODE_OWNERSHIP_UNPROVEN, "Unproven canonical ownership: " + ", ".join(unproven))
    return proven_nodes

def recheck(project: Path, expected: dict[str, OwnedContext]) -> None:
    current = canonical_nodes(project)
    changed = sorted(name for name in current.keys() | expected.keys() if current.get(name) != expected.get(name))
    if changed:
        paths = ", ".join(f".agents/skills/{name}" for name in changed)
        raise SourceError(CODE_OWNERSHIP_UNPROVEN, f"Canonical ownership changed since planning: {paths}")
