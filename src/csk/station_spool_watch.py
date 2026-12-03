"""Event-driven file-queue observation with a stop-aware timer fallback."""
from __future__ import annotations

import contextlib
import ctypes
import os
import select
import sqlite3
import struct
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

from .station_spool import directories, scan
from .station_store import database, put, state

Wait = Callable[[], bool]


@contextlib.contextmanager
def _notifications(folder: int, stopped: threading.Event) -> Iterator[tuple[str,Wait]]:
    if sys.platform == "darwin":
        with contextlib.closing(select.kqueue()) as queue:
            mask = select.KQ_NOTE_WRITE | select.KQ_NOTE_RENAME | select.KQ_NOTE_DELETE | select.KQ_NOTE_REVOKE
            observe = select.kevent(folder, filter=select.KQ_FILTER_VNODE,
                                    flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR, fflags=mask)
            queue.control([observe],0,0)
            def kqueue_event() -> bool:
                while not stopped.is_set():
                    events = queue.control(None,1,0.25)
                    if events:
                        if events[0].fflags & (select.KQ_NOTE_DELETE | select.KQ_NOTE_REVOKE | select.KQ_NOTE_RENAME):
                            raise OSError("spool directory replaced")
                        return True
                return False
            yield "kqueue", kqueue_event
        return
    if sys.platform == "linux":
        lib = ctypes.CDLL(None,use_errno=True)
        init, watch = lib.inotify_init1, lib.inotify_add_watch
        init.argtypes, init.restype = [ctypes.c_int], ctypes.c_int
        watch.argtypes, watch.restype = [ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32], ctypes.c_int
        fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            raise OSError(ctypes.get_errno(),"inotify_init1")
        try:
            # CLOSE_WRITE, MOVED_FROM/TO, CREATE/DELETE, DELETE_SELF and MOVE_SELF.
            if watch(fd,os.fsencode(f"/proc/self/fd/{folder}"),0x8 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800) < 0:
                raise OSError(ctypes.get_errno(),"inotify_add_watch")
            header = struct.Struct("iIII")
            def inotify_event() -> bool:
                while not stopped.is_set():
                    if not select.select([fd],[],[],0.25)[0]:
                        continue
                    events = os.read(fd,65536)
                    offset = 0
                    while offset < len(events):
                        _, mask, _, size = header.unpack_from(events,offset)
                        if mask & (0x400 | 0x800 | 0x8000):  # directory removal, move, ignored watch
                            raise OSError("spool directory replaced")
                        offset += header.size + size
                    return True
                return False
            yield "inotify", inotify_event
        finally:
            os.close(fd)
        return
    raise OSError("no directory notification backend")


def _trigger(path: Path, backend: str) -> None:
    with database(path) as db:
        if state(db,"spool_trigger") != backend:
            put(db,"spool_trigger",backend)


def watch(path: Path, interval: float, stopped: threading.Event, ring: Callable[[],None]) -> None:
    while not stopped.is_set():
        try:
            with directories(path) as (_,incoming,_claims), _notifications(incoming,stopped) as (backend,wait):
                _trigger(path,backend)
                # Arm before reading, closing the initial scan/subscription gap.
                while not stopped.is_set():
                    observed = scan(path)
                    if observed.accepted:
                        ring()
                    if observed.retry:
                        # A transient SQL/FS failure or concurrent consumer need
                        # not create a second directory event.
                        stopped.wait(min(interval, 2))
                        continue
                    if not wait():
                        return
        except (OSError, ValueError, AttributeError, sqlite3.Error):
            try:
                _trigger(path,"timer")
            except (OSError, ValueError, sqlite3.Error):
                pass
            if scan(path).accepted:
                ring()
            # Try to re-arm native notification at the next fallback interval.
            if stopped.wait(interval):
                return
