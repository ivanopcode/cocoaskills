"""Handle-relative mutation of the Windows commit-keyed snapshot store."""

from __future__ import annotations

import ctypes
import os
import stat
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .builds import cache_windows as native
from .sources import _selection_fs_windows as fs

_DELETE = 0x10000
_LIST_DIRECTORY = 0x0001
_FILE_DISPOSITION_INFO = 4


def available() -> bool:
    return not fs.missing_apis()


@contextmanager
def _child(parent: int, name: str, *, deleting: bool = False, access: int = _LIST_DIRECTORY) -> Iterator[int]:
    # An open handle binds the object. Denying delete sharing also keeps its
    # ancestor path stable when the existing Windows rename API verifies it.
    handle = fs._create_relative_raw(
        parent, name, directory=None, nofollow=True,
        case_sensitive=fs.directory_case_sensitive(parent),
        extra_access=access | (_DELETE if deleting else 0),
        share_delete=False,
    )
    try:
        yield handle
    finally:
        fs.close_handle(handle)


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"invalid snapshot directory: {path}")
    with ExitStack() as stack:
        current = fs.open_path(path.anchor, directory=True, nofollow=True)
        stack.callback(fs.close_handle, current)
        for part in path.parts[1:]:
            current = stack.enter_context(_child(current, part))
            if not stat.S_ISDIR(fs.stat_handle(current).st_mode):
                raise ValueError(f"snapshot directory has a linked or non-directory ancestor: {path}")
        yield current


@contextmanager
def stamp_stage_after_archive(path: Path) -> Iterator[None]:
    # Opening the commit directory as the root preserves operator-owned cache aliases.
    parent = fs.open_path(str(path.parent), directory=True, nofollow=True)
    try:
        with _child(parent, path.name, access=native._FILE_WRITE_ATTRIBUTES) as handle:
            if not stat.S_ISDIR(fs.stat_handle(handle).st_mode):
                raise NotADirectoryError(f"Snapshot stage is not a real directory: {path}")
            original = path.lstat()
            yield
            if not os.path.samestat(original, path.lstat()):
                raise ValueError(f"Snapshot staging directory changed: {path}")
            # FILE_BASIC_INFO accepts 100 ns ticks since 1601. Zero leaves other fields alone.
            ticks = time.time_ns() // 100 + 116_444_736_000_000_000
            basic = native._FileBasicInfo(last_access_time=ticks, last_write_time=ticks)
            if not native._api().kernel32.SetFileInformationByHandle(
                handle, native._FILE_BASIC_INFO_CLASS, ctypes.byref(basic), ctypes.sizeof(basic)
            ):
                raise native._windows_error(native._last_error(), "cannot timestamp snapshot stage", path)
    finally:
        fs.close_handle(parent)


def _remove_handle(handle: int) -> None:
    # FileDispositionInfo sets deletion on the exact open file object.
    disposition = ctypes.c_ubyte(1)
    api = native._api()
    if not api.kernel32.SetFileInformationByHandle(
        handle, _FILE_DISPOSITION_INFO, ctypes.byref(disposition), ctypes.sizeof(disposition)
    ):
        raise native._windows_error(native._last_error(), "cannot delete open snapshot entry")


def rename_snapshot(source: Path, target: Path, expected: tuple[int, int, int, int, int]) -> None:
    with _directory(source.parent) as parent, _directory(target.parent) as root:
        with _child(parent, source.name, deleting=True) as handle:
            if not stat.S_ISDIR(fs.stat_handle(handle).st_mode):
                raise ValueError(f"snapshot is not a real directory: {source}")
            info = source.lstat()
            if (info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns) != expected:
                raise ValueError(f"snapshot changed before removal: {source}")
            try:
                native._move_handle_no_replace(
                    native._handle_details(handle, source), native._handle_details(root, target.parent),
                    target.name,
                )
            except native._UntrustedState as exc:
                raise ValueError(f"snapshot rename boundary changed: {source}") from exc


def _remove_children(parent: int) -> None:
    for name in fs._directory_names(parent):
        with _child(parent, name, deleting=True) as child:
            if stat.S_ISDIR(fs.stat_handle(child).st_mode):
                _remove_children(child)
            _remove_handle(child)


def remove_tomb(path: Path) -> None:
    with _directory(path.parent) as root, _child(root, path.name, deleting=True) as tomb:
        if not stat.S_ISDIR(fs.stat_handle(tomb).st_mode):
            raise ValueError(f"snapshot removal leftover is not a real directory: {path}")
        _remove_children(tomb)
        _remove_handle(tomb)


def remove_metadata(path: Path) -> None:
    with _directory(path.parent) as parent:
        try:
            with _child(parent, path.name, deleting=True) as handle:
                if stat.S_ISREG(fs.stat_handle(handle).st_mode):
                    _remove_handle(handle)
        except FileNotFoundError:
            return


def remove_empty_parents(path: Path, root: Path) -> None:
    while path != root:
        with _directory(path.parent) as parent, _child(parent, path.name, deleting=True) as child:
            if not stat.S_ISDIR(fs.stat_handle(child).st_mode) or fs._directory_names(child):
                return
            _remove_handle(child)
        path = path.parent
