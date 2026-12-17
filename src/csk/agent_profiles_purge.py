"""Explicit profile purge. Only metadata is inspected; credential bytes are never opened."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from typing import Any, Iterator

from .agent_profiles_store import ProfileError, checked_dir, ident, protected, record, save
from .protocol_json import canonical_bytes

CODE = "profile_purge_boundary_untrusted"


@contextmanager
def command_lease(home: Path, name: str, *, exclusive: bool = False) -> Iterator[int]:
    import fcntl
    folder = checked_dir(checked_dir(home/"environments")/"exec-leases", create=True)
    path = folder / ident(name)
    fd = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ProfileError(CODE)
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ProfileError("profile_in_use") from exc
        yield fd
    finally:
        os.close(fd)


def ticket(home: Path, name: str) -> Path | None:
    if not os.path.lexists(home):
        return None
    checked_dir(home)
    if not os.path.lexists(home/"environments"):
        return None
    folder = checked_dir(home/"environments")/"purges"
    if not os.path.lexists(folder):
        return None
    checked_dir(folder)
    path = folder / (ident(name) + ".json")
    if not os.path.lexists(path):
        return None
    protected(path, False)
    return path


def _paths(home: Path, name: str) -> dict[str, Path]:
    base = home/"environments"
    return {
        "homes": base/"homes"/name,
        "ownership": base/"ownership"/name,
        "history": base/"history"/name,
        "slots": base/"slots"/name,
        "slot_ownership": base/"slot-ownership"/name,
    }


def plan(home: Path, name: str) -> tuple[Path, bytes]:
    from .agent_env import MARKER, _bytes, _ownership, _state, managed_home
    from .agent_env_adapters import ADAPTERS
    base = checked_dir(home/"environments")
    folder = checked_dir(base/"purges", create=True)
    roots = _paths(home, name)
    evidence = {}
    markers = {}
    for k, path in roots.items():
        if not os.path.lexists(path.parent):
            continue
        checked_dir(path.parent)
        if not os.path.lexists(path):
            continue
        checked_dir(path)
        if k == "homes":
            for item in path.iterdir():
                if item.name not in ADAPTERS:
                    raise ProfileError(CODE)
                native = managed_home(home,item.name,name)
                marker, _ = _ownership(home,native,_state(home,name,item.name),False)
                if not marker or marker["profile"]["name"] != name:
                    raise ProfileError(CODE)
                raw_marker = _bytes(native/MARKER)
                if raw_marker is None:
                    raise ProfileError(CODE)
                markers[item.name] = hashlib.sha256(raw_marker).hexdigest()
        fd = os.open(path.parent,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _visit(fd,path.name,_mount(fd),delete=False)
        finally:
            os.close(fd)
        info = path.lstat()
        evidence[k] = [info.st_dev,info.st_ino]
    # Command roots are retained until separately guarded retirement (a resumed native process may retain them).
    return folder/(name+".json"), canonical_bytes({"name":name,"nonce":secrets.token_hex(16),"roots":evidence,"markers":markers,"phase":"prepared"})


def _mount(fd: int) -> tuple[int, str]:
    info = os.fstat(fd)
    if sys.platform.startswith("linux"):
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
            for line in stream:
                if line.startswith("mnt_id:"):
                    return info.st_dev,line.partition(":")[2].strip()
        raise ProfileError(CODE)
    return info.st_dev,""


def _visit(parent: int, name: str, mount: tuple[int,str], *, delete: bool) -> None:
    info = os.stat(name,dir_fd=parent,follow_symlinks=False)
    if stat.S_ISDIR(info.st_mode):
        fd = os.open(name,os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY,dir_fd=parent)
        try:
            if _mount(fd) != mount or not os.path.samestat(info,os.fstat(fd)) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ProfileError(CODE)
            for child in os.listdir(fd):
                _visit(fd,child,mount,delete=delete)
        finally:
            os.close(fd)
        if delete:
            if not os.path.samestat(info,os.stat(name,dir_fd=parent,follow_symlinks=False)):
                raise ProfileError(CODE)
            os.rmdir(name,dir_fd=parent)
    elif info.st_dev != mount[0]:
        raise ProfileError(CODE)
    elif delete:
        if not os.path.samestat(info,os.stat(name,dir_fd=parent,follow_symlinks=False)):
            raise ProfileError(CODE)
        os.unlink(name,dir_fd=parent)


def finish(home: Path, name: str, claim: Path) -> None:
    from .builds.cache_posix import _rename_noreplace
    if ticket(home,name) != claim:
        raise ProfileError(CODE)
    raw = record(claim)
    roots = _paths(home,name)
    if (not isinstance(raw,dict) or set(raw) != {"name","nonce","roots","phase","markers"} or raw["name"] != name or
        not isinstance(raw["nonce"],str) or not re.fullmatch("[0-9a-f]{32}",raw["nonce"]) or
        raw["phase"] not in ("prepared","detached") or not isinstance(raw["markers"],dict) or
        not isinstance(raw["roots"],dict) or raw["roots"].keys() - roots.keys()):
        raise ProfileError(CODE)
    staging = checked_dir(claim.parent/("detached-"+raw["nonce"]), create=True)
    dfd = os.open(staging,os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        mount = _mount(dfd)
        order = [k for k in ("homes", "history", "ownership", "slots", "slot_ownership") if k in raw["roots"]]
        if raw["phase"] == "prepared" and "homes" in order:
            from .agent_env import MARKER, _bytes, _ownership, _state, managed_home
            live = roots["homes"]
            source = live if os.path.lexists(live) else staging/"homes"
            checked_dir(source)
            if set(os.listdir(source)) != raw["markers"].keys():
                raise ProfileError(CODE)
            for env_id, expected in raw["markers"].items():
                managed = managed_home(home,env_id,name)
                location = source / managed.relative_to(live)
                if source == live:
                    verified,_ = _ownership(home,managed,_state(home,name,env_id),False)
                    if not verified or verified["profile"]["name"] != name:
                        raise ProfileError(CODE)
                marker = _bytes(location/MARKER)
                if marker is None or hashlib.sha256(marker).hexdigest() != expected:
                    raise ProfileError(CODE)
        for k in order:
            identity = raw["roots"][k]
            path = roots[k]
            checked_dir(path.parent)
            if os.path.lexists(path):
                if raw["phase"] == "detached":
                    raise ProfileError(CODE)
                protected(path,True)
                observed = path.lstat()
                if [observed.st_dev,observed.st_ino] != identity or os.path.lexists(staging/k):
                    raise ProfileError(CODE)
                pfd = os.open(path.parent,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    _visit(pfd,path.name,mount,delete=False)
                    _rename_noreplace(pfd,path.name,dfd,k)
                finally:
                    os.close(pfd)
        if raw["phase"] == "prepared":
            save(claim,{**raw,"phase":"detached"})
        for k in os.listdir(dfd):
            info = os.stat(k,dir_fd=dfd,follow_symlinks=False)
            if [info.st_dev,info.st_ino] != raw["roots"].get(k):
                raise ProfileError(CODE)
            _visit(dfd,k,mount,delete=True)
    finally:
        os.close(dfd)
    staging.rmdir()
    from . import profile_slots
    try:
        _swept, trash_errors = profile_slots.sweep_slot_trash(home, dry_run=False)
    except (profile_slots.ProfileSlotError, OSError) as exc:
        raise ProfileError(CODE) from exc
    if trash_errors:
        raise ProfileError(CODE)
    claim.unlink()
