from __future__ import annotations

from . import dispatch, protocol_json, snapshot_retention

import json
import os
import stat
from collections.abc import Iterable
from pathlib import Path

# Runtime GC must not delete runtime referenced by checkouts that are not
# registered in the global config: 'csk install .' deliberately does not
# register the project (v0.3 design). Every successful project install is
# therefore recorded here, and GC treats registry entries as additional
# runtime consumers. Entries whose checkout disappeared or holds no install
# markers are pruned during GC.
SCHEMA_VERSION = 1
REGISTRY_NAME = "consumers.json"


def registry_path(csk_home: Path) -> Path:
    return csk_home / REGISTRY_NAME


def load_consumers(csk_home: Path) -> list[Path]:
    """Read current or pre-schema membership without changing the registry.

    A stable alias above the manager home is accepted, as for publication;
    the home itself and the registry must be real, link-free entries.
    """
    path = registry_path(csk_home)
    home = Path(os.path.abspath(csk_home))
    readable = registry_path(Path(os.path.realpath(home.parent)) / home.name)

    def invalid(detail: str) -> ValueError:
        return ValueError(
            f"cannot verify consumer registry {path}: {detail}. Retry after concurrent writes finish. "
            "If this persists, the file listing the projects installed with this manager home is "
            f"damaged: move the file aside (for example to {path}.damaged), then rerun csk install "
            "in every project that uses this manager home. Run csk gc only afterwards: until a "
            "project is reinstalled, gc may remove runtimes that only it uses"
        )

    def unreachable(exc: BaseException) -> ValueError:
        return ValueError(
            f"cannot reach consumer registry {path}: {exc}. The registry was not read or changed. "
            "csk opens every directory from the root to the manager home without following links: "
            "make each one a real directory that this user can search, or set CSK_CONFIG to a "
            "config file in a manager home that meets this, for example on a local file system"
        )

    try:
        info = readable.lstat()
    except FileNotFoundError:
        return []
    except (PermissionError, NotADirectoryError) as exc:
        raise unreachable(exc) from exc
    except OSError as exc:
        raise invalid(f"cannot inspect file: {exc}") from exc
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise invalid("not a regular non-link file")
    try:
        value = protocol_json.loads(snapshot_retention.read_reference(readable, info))
    except snapshot_retention.DirectoryWalkError as exc:
        raise unreachable(exc) from exc
    except (OSError, ValueError) as exc:
        raise invalid(f"cannot read file: {exc}") from exc
    if not isinstance(value, dict):
        raise invalid("invalid object shape")
    legacy = set(value) == {"consumers"}
    if not legacy:
        if set(value) != {"schema_version", "consumers"}:
            raise invalid("invalid object shape")
        if type(value.get("schema_version")) is not int or value["schema_version"] != SCHEMA_VERSION:
            raise invalid("unsupported schema_version")
    raw = value.get("consumers")
    if (
        not isinstance(raw, list)
        or not all(isinstance(item, str) and item and "\x00" not in item for item in raw)
        or (not legacy and raw != sorted(set(raw)))
    ):
        raise invalid("invalid consumers list")
    result: list[Path] = []
    for item in raw:
        candidate = Path(item)
        if not candidate.is_absolute() or (not legacy and Path(os.path.abspath(candidate)) != candidate):
            raise invalid("non-canonical consumer path")
        result.append(candidate)
    return result


def record_consumer(csk_home: Path, project_root: Path) -> None:
    resolved = str(Path(project_root).resolve())
    existing = {str(path) for path in load_consumers(csk_home)}
    if resolved in existing:
        return
    existing.add(resolved)
    _write(csk_home, sorted(existing))


def replace_consumers(csk_home: Path, consumers: list[Path]) -> None:
    _write(csk_home, sorted({str(path) for path in consumers}))


def encode_consumers(values: Iterable[Path]) -> bytes:
    consumers = sorted({str(Path(path).resolve()) for path in values})
    return (
        json.dumps(
            {"schema_version": SCHEMA_VERSION, "consumers": consumers},
            indent=2,
        )
        + "\n"
    ).encode("utf-8")


def _write(csk_home: Path, consumers: list[str]) -> None:
    csk_home.mkdir(parents=True, exist_ok=True)
    dispatch.atomic_write_bytes(
        registry_path(csk_home), encode_consumers(Path(path) for path in consumers), mode=0o600
    )
