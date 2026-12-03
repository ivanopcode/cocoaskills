"""Crash-replayable, untrusted filesystem ingress for a local station."""
from __future__ import annotations

import contextlib
import os
import re
import sqlite3
import stat
import time
import uuid
from dataclasses import dataclass
from collections.abc import Callable, Iterator
from pathlib import Path

from . import protocol_json
from .station_store import StationError, bounded, database, enqueue, name, private, put, require, state

FORMAT = "csk-file-queue/1"
INCOMING = "incoming"
CLAIMED = "spool-claimed"
LOCK = "spool.lock"
MAX_BYTES = 128 * 1024
MAX_ENTRIES = 128
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW if os.name == "posix" else 0
CLAIM_NAME = re.compile(r"^[a-f0-9]{32}-(.+\.json)$", re.ASCII)


def _private_dir(fd: int) -> None:
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "station_spool_directory_unsafe")


@contextlib.contextmanager
def _root(path: Path) -> Iterator[int]:
    private(path, directory=True)
    fd = os.open(path, DIR_FLAGS)
    try:
        _private_dir(fd)
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def _children(root: int) -> Iterator[tuple[int,int]]:
    with contextlib.ExitStack() as stack:
        components = (INCOMING, CLAIMED)
        for component in components:
            try:
                info = os.stat(component, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                continue
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and
                    stat.S_IMODE(info.st_mode) == 0o700, "station_spool_directory_unsafe")
        children = []
        for component in components:
            try:
                os.mkdir(component, 0o700, dir_fd=root)
            except FileExistsError:
                pass
            fd = os.open(component, DIR_FLAGS, dir_fd=root)
            stack.callback(os.close,fd)
            _private_dir(fd)
            require(os.path.samestat(os.fstat(fd),os.stat(component,dir_fd=root,follow_symlinks=False)),
                    "station_spool_directory_unsafe")
            children.append(fd)
        yield children[0], children[1]


@contextlib.contextmanager
def directories(path: Path) -> Iterator[tuple[int,int,int]]:
    """Pin both notification directories for the lifetime of an existing host."""
    with _root(path) as root, _children(root) as (incoming, claims):
        yield root,incoming,claims


@contextlib.contextmanager
def intake_lock(path: Path, *, timeout: float = 0, expected: os.stat_result | None = None) -> Iterator[int]:
    import fcntl
    with _root(path) as root:
        fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=root)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid() and
                    stat.S_IMODE(info.st_mode) == 0o600, "station_spool_lock_unsafe")
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise StationError("station_spool_busy") from None
                    time.sleep(0.02)
            # A reader could have opened an old station just before rm archived it.
            # All subsequent SQLite and filesystem operations must address this generation.
            current = os.fstat(root)
            require(os.path.samestat(current,path.lstat()) and
                    (expected is None or os.path.samestat(current,expected)), "station_spool_generation_changed")
            yield root
        finally:
            os.close(fd)


def archive_check(root: int) -> None:
    # Older stations need no on-disk migration to establish that a spool
    # directory is absent; a non-directory or unreadable entry is a refusal.
    for component in (INCOMING, CLAIMED):
        try:
            fd = os.open(component,DIR_FLAGS,dir_fd=root)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise StationError("station_spool_directory_unsafe") from exc
        try:
            _private_dir(fd)
            with os.scandir(fd) as entries:
                require(next(entries,None) is None,"station_unreconciled")
        finally:
            os.close(fd)


def _names(fd: int) -> tuple[list[str],bool]:
    found: list[str] = []
    with os.scandir(fd) as entries:
        for count, entry in enumerate(entries, 1):
            if count > MAX_ENTRIES:
                return sorted(found),True
            if not entry.name.startswith(".") and entry.name.endswith(".json"):
                found.append(entry.name)
    return sorted(found),False


def _entry(info: os.stat_result) -> None:
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid() and
            stat.S_IMODE(info.st_mode) == 0o600, "station_spool_file_unsafe")
    require(0 < info.st_size <= MAX_BYTES, "station_spool_message_invalid")


def _current(fd: int, folder: int, filename: str, raw: bytes) -> None:
    actual = os.stat(filename, dir_fd=folder, follow_symlinks=False)
    _entry(actual)
    pinned = os.fstat(fd)
    require(os.path.samestat(actual,pinned) and pinned.st_size == len(raw) and
            os.pread(fd, len(raw) + 1, 0) == raw, "station_spool_changed")


def _decode(filename: str, raw: bytes) -> tuple[str,str]:
    try:
        doc = protocol_json.loads(raw)
        require(isinstance(doc,dict) and set(doc) == {"schema","id","text"} and
                doc["schema"] == FORMAT, "station_spool_message_invalid")
        ident = name(doc["id"])
        require(filename == ident + ".json", "station_spool_message_invalid")
        return ident, bounded(doc["text"])
    except (ValueError, protocol_json.ProtocolJSONError, UnicodeError) as exc:
        raise StationError("station_spool_message_invalid") from exc


def _consume(path: Path, source: int, claim_dir: int, filename: str, *, claimed: bool,
             after_commit: Callable[[],None] | None) -> None:
    match = CLAIM_NAME.fullmatch(filename) if claimed else None
    if claimed and not match:
        raise StationError("station_spool_claim_invalid")
    original = match.group(1) if match else filename
    # Avoid opening a device or FIFO even when a malicious name has the .json suffix.
    before = os.stat(filename, dir_fd=source, follow_symlinks=False)
    _entry(before)
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source)
    try:
        opened = os.fstat(fd)
        _entry(opened)
        require(os.path.samestat(opened,before), "station_spool_changed")
        raw = os.pread(fd, MAX_BYTES + 1, 0)
        require(len(raw) == opened.st_size, "station_spool_changed")
        ident, text = _decode(original, raw)
        claim = filename
        if not claimed:
            # Permanent request-id conflicts can stay visible to the producer;
            # enqueue still rechecks under its write transaction after the move.
            with database(path) as db:
                prior = db.execute("SELECT body,mode,origin,sender FROM items WHERE id=?", (ident,)).fetchone()
            require(prior is None or tuple(prior) == (text,"next_turn","file-queue",""), "station_request_conflict")
            claim = uuid.uuid4().hex + "-" + original
            os.fsync(fd)
            from .builds.cache_posix import _rename_noreplace
            _rename_noreplace(source,filename,claim_dir,claim)
            os.fsync(claim_dir)
            os.fsync(source)
        _current(fd,claim_dir,claim,raw)
        with database(path) as db:
            db.execute("PRAGMA synchronous=FULL")
            enqueue(db, ident, text, "next_turn", "file-queue", "")
        if after_commit:
            after_commit()
        # The producer name is never removed here. Only csk consumes claims under
        # its private directory and intake lock. Uncertain identity keeps the claim.
        _current(fd,claim_dir,claim,raw)
        os.unlink(claim, dir_fd=claim_dir)
        os.fsync(claim_dir)
    finally:
        os.close(fd)


def _report(path: Path, error: str) -> None:
    with database(path) as db:
        if state(db,"spool_error") != error:
            put(db,"spool_error",error)


@dataclass(frozen=True)
class Scan:
    accepted: int
    retry: bool


def scan(path: Path, *, after_commit: Callable[[], None] | None = None, held: int | None = None) -> Scan:
    """Drain closed envelopes. Existing rows survive duplicate or conflicting ingress."""
    accepted = 0
    retry = False
    first_error = ""
    try:
        with (intake_lock(path) if held is None else contextlib.nullcontext(held)) as root:
            try:
                with _children(root) as (incoming,claims):
                    for source, claimed in ((claims,True),(incoming,False)):
                        files, overflow = _names(source)
                        if overflow:
                            first_error = first_error or "station_spool_capacity"
                        reservations = len(_names(claims)[0]) if not claimed else 0
                        for candidate in files:
                            if not claimed and reservations >= MAX_ENTRIES:
                                # Do not strand unbounded claims when a large batch fails.
                                reservations = len(_names(claims)[0])
                                require(reservations < MAX_ENTRIES, "station_spool_capacity")
                            try:
                                _consume(path,source,claims,candidate,claimed=claimed,after_commit=after_commit)
                                accepted += 1
                            except FileNotFoundError:
                                continue
                            except StationError as exc:
                                first_error = first_error or str(exc)
                                reservations += 1
                                retry |= str(exc) == "station_spool_changed"
                            except (OSError, sqlite3.Error):
                                first_error = first_error or "station_spool_ingress_uncertain"
                                reservations += 1
                                retry = True
                        retry |= overflow and accepted > 0
            except StationError as exc:
                first_error = first_error or str(exc)
            except (OSError, sqlite3.Error):
                first_error = first_error or "station_spool_ingress_uncertain"
                retry = True
            # Never attribute a completed scan or an error to a recreated station.
            _report(path,first_error)
    except (OSError, sqlite3.Error, StationError):
        retry = True
    return Scan(accepted,retry)


def ingest(path: Path, *, after_commit: Callable[[],None] | None = None) -> int:
    return scan(path,after_commit=after_commit).accepted


@contextlib.contextmanager
def readthrough(path: Path, expected: os.stat_result | None = None) -> Iterator[None]:
    """Bind both ingestion and the following mailbox read or ACK to one station generation."""
    with intake_lock(path,timeout=3,expected=expected) as root:
        scan(path,held=root)
        yield

@contextlib.contextmanager
def generation(path: Path) -> Iterator[os.stat_result]:
    """Keep a persistent MCP session bound to this exact station directory."""
    with _root(path) as fd:
        yield os.fstat(fd)
