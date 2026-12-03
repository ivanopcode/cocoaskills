"""Portable verified content exports. No mutable provider files enter the inventory."""
from __future__ import annotations

import contextlib
import hashlib
import os
import stat
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import protocol_json
from . import __version__, protocol_json
from .agent_env import _profile, _projection, resolve_environment
from .agent_env_adapters import ADAPTERS, native_path, wire
from .locking import ManagerHomeLock

FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW if os.name == "posix" else 0


@contextlib.contextmanager
def parent_fd(path: Path, *, protect: bool = False, forbidden: set[tuple[int,int]] | None = None) -> Iterator[int]:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("environment_materialize_destination_invalid")
    fd = os.open("/", FLAGS)
    try:
        for name in path.parts[1:]:
            # A sticky root-owned system temporary directory protects its child
            # names. Pin each selected entry by descriptor and validate each
            # remaining ancestor for unauthorised mutation.
            info = os.fstat(fd)
            if protect and (info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022 and
                            not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)):
                raise ValueError("environment_materialize_destination_invalid")
            child = os.open(name, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            node = os.fstat(fd)
            if forbidden and (node.st_dev,node.st_ino) in forbidden:
                raise ValueError("environment_materialize_destination_invalid")
        yield fd
    finally:
        os.close(fd)


def _verify(fd: int, files: dict[str, bytes], dirs: set[str], execute: set[str], prefix: str = "") -> None:
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("environment_materialize_snapshot_mismatch")
    expected = {p[len(prefix):].split("/")[0] for p in files.keys() | dirs if p.startswith(prefix)}
    if set(os.listdir(fd)) != expected:
        raise ValueError("environment_materialize_snapshot_mismatch")
    for name in expected:
        rel = prefix + name
        is_dir = rel in dirs
        obj = os.open(name, FLAGS if is_dir else os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(obj)
            if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != (0o700 if is_dir or rel in execute else 0o600)):
                raise ValueError("environment_materialize_snapshot_mismatch")
            if is_dir:
                _verify(obj, files, dirs, execute, rel + "/")
            elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != len(files[rel]):
                raise ValueError("environment_materialize_snapshot_mismatch")
            else:
                with os.fdopen(os.dup(obj), "rb") as stream:
                    if protocol_json._read_bounded(stream, info.st_size) != files[rel]:
                        raise ValueError("environment_materialize_snapshot_mismatch")
        finally:
            os.close(obj)


def _contents(root: Path, env_id: str, profile: str | None, lock: ManagerHomeLock) -> tuple[dict[str, bytes], set[str], set[str]]:
    if env_id in {"opencode", "antigravity"}:
        raise ValueError("environment_materialize_adapter_unsupported")
    frag = resolve_environment(root, env_id, profile, locked=lock)
    data = _profile(root, profile, env_id)
    marker, surface, projection, _ = _projection(root, data, env_id)
    if frag != projection:
        raise ValueError("environment_materialize_capture_drift")
    if any(s in frag for s in ("path_prepend", "command_environment", "provider_roots", "codex_settings")):
        raise ValueError("environment_materialize_relocation_unsupported")
    if data.get("providers", {}).get(env_id):
        raise ValueError("environment_materialize_relocation_unsupported")
    desc: dict[str, Any] = {key: value for key, value in frag.items() if key not in ("fragment", "credential_store")}
    desc["descriptor"] = "snapshot-launch-v1"
    dirs = {"home"}
    if env_id == "muse":
        desc["env"] = {"XDG_" + k.upper() + "_HOME": "home/" + k for k in ("config", "data", "state", "cache")}
        dirs.update(desc["env"].values())
    else:
        desc["env"] = {k: "home" for k in frag["env"]}
    for key, label in (("system_prompt", "system-prompt"), ("mcp", "mcp")):
        if key in frag:
            rel = next(rel for rel in marker["surfaces"][label]["paths"] if frag[key]["path"].endswith("/" + rel))
            desc[key] = {**frag[key], "path": "home/" + rel}
    if env_id == "claude_code" and marker["surfaces"].get("root-context", {}).get("form") == "referenced":
        raise ValueError("environment_materialize_relocation_unsupported")
    files = {"home/" + k: v for k, v in surface.items()}
    for path in files:
        dirs.update(p.as_posix() for p in Path(path).parents if p != Path("."))
    execute: set[str] = set()
    grants = data.get("skill_executables", {})
    for skill in data["skills"]:
        if skill not in grants:
            raise ValueError("environment_materialize_relocation_unsupported")
        for relative in grants[skill]:
            path = f"home/{ADAPTERS[env_id].skills}/{skill}/{relative}"
            if path not in files:
                raise ValueError("environment_materialize_capture_drift")
            execute.add(path)
    records = [dict(path=p, size=len(value), sha256=hashlib.sha256(value).hexdigest(), mode="0700" if p in execute else "0600")
               for p, value in sorted(files.items())]
    files["launch.json"] = wire(desc)
    files["manifest.json"] = wire(dict(snapshot="managed-home-snapshot-v1", adapter=env_id, profile=frag["profile"],
        curator_version=__version__, fragment_sha256=hashlib.sha256(protocol_json.canonical_bytes(frag)).hexdigest(),
        launch_sha256=hashlib.sha256(files["launch.json"]).hexdigest(), files=records))
    return files, dirs, execute


def snapshot(root: Path, env_id: str, profile: str | None, dest: Path | None) -> bytes:
    if os.name != "posix":
        raise ValueError("environment_platform_unsupported")
    with ManagerHomeLock(root) as lock:
        files, dirs, execute = _contents(root, env_id, profile, lock)
        if dest is None:
            return files["manifest.json"]
        dest = dest.absolute()
        protected = [root, Path.cwd(), *(native_path(e) for e in ("claude_code", "codex_cli", "opencode", "muse", "pi", "antigravity"))]
        if (".git" in dest.parts or dest == Path.home() or any(dest.is_relative_to(p) or p.is_relative_to(dest) for p in protected)):
            raise ValueError("environment_materialize_destination_invalid")
        try:
            forbidden = set()
            for directory in protected:
                try:
                    info = directory.stat()
                except FileNotFoundError:
                    continue
                forbidden.add((info.st_dev, info.st_ino))
            with parent_fd(dest.parent, protect=True, forbidden=forbidden) as parent:
                info = os.fstat(parent)
                if info.st_mode & 0o077 or info.st_uid != os.geteuid():
                    raise ValueError("environment_materialize_destination_invalid")
                try:
                    prior = os.open(dest.name, FLAGS, dir_fd=parent)
                except FileNotFoundError:
                    pass
                else:
                    try:
                        if not os.listdir(prior):
                            raise ValueError("environment_materialize_destination_invalid")
                        _verify(prior, files, dirs, execute)
                        return files["manifest.json"]
                    finally:
                        os.close(prior)
                staging = ".csk-snapshot-" + uuid.uuid4().hex
                os.mkdir(staging, 0o700, dir_fd=parent)
                stage = os.open(staging, FLAGS, dir_fd=parent)
                try:
                    for relative_dir in sorted(dirs):
                        os.mkdir(relative_dir, 0o700, dir_fd=stage)
                    for name, payload in files.items():
                        new = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700 if name in execute else 0o600, dir_fd=stage)
                        with os.fdopen(new, "wb") as stream:
                            stream.write(payload)
                    _verify(stage, files, dirs, execute)
                    if _contents(root, env_id, profile, lock) != (files, dirs, execute):
                        raise ValueError("environment_materialize_capture_drift")
                    from .builds.cache_posix import _rename_noreplace
                    _rename_noreplace(parent, staging, parent, dest.name)
                    final = os.open(dest.name, FLAGS, dir_fd=parent)
                    try:
                        _verify(final, files, dirs, execute)
                    finally:
                        os.close(final)
                finally:
                    os.close(stage)
                    import shutil
                    try:
                        shutil.rmtree(staging, dir_fd=parent)
                    except FileNotFoundError:
                        pass
        except OSError as exc:
            raise ValueError("environment_materialize_destination_invalid") from exc
        return files["manifest.json"]
