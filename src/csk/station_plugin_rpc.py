"""A bounded external runtime operation on the pinned executable descriptor."""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import sys
import subprocess
import tempfile
import time
from typing import Iterator

from . import protocol_json
from .station_store import Record, StationError, require


def _identity(fd: int) -> tuple[int,int,int,int]:
    info=os.fstat(fd)
    return info.st_dev,info.st_ino,info.st_ctime_ns,info.st_size


def _digest(fd: int) -> str:
    h=hashlib.sha256()
    os.lseek(fd,0,os.SEEK_SET)
    while chunk:=os.read(fd,65536):
        h.update(chunk)
    os.lseek(fd,0,os.SEEK_SET)
    return h.hexdigest()


def fingerprint(exe: Path, identity: tuple[int,int,int,int]) -> str:
    fd=os.open(exe,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        require(_identity(fd)==identity,"station_plugin_executable_changed")
        sha=_digest(fd)
        require(_identity(fd)==identity,"station_plugin_executable_changed")
        return sha
    finally:
        os.close(fd)


@contextlib.contextmanager
def pinned_image(fd: int, exe: Path, sha: str, state: Path) -> Iterator[str]:
    if sys.platform == "linux":
        require(_digest(fd)==sha,"station_plugin_executable_changed")
        yield f"/proc/self/fd/{fd}"
        return
    require(sys.platform=="darwin","station_plugin_platform_unsupported")
    # Darwin denies execve on /dev/fd. fcopyfile preserves the data and extended
    # attributes (including quarantine); a private directory fences other users.
    with tempfile.TemporaryDirectory(prefix=".runtime-",dir=state) as tmp:
        target=Path(tmp)/exe.name
        copy=os.open(target,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            libc=ctypes.CDLL(None,use_errno=True)
            require(libc.fcopyfile(fd,copy,None,(1<<2)|(1<<3))==0,"station_plugin_copy_failed")
            require(_digest(copy)==sha,"station_plugin_executable_changed")
            os.fchmod(copy,0o500)
        finally:
            os.close(copy)
        yield str(target)


def stop_plugin(child: subprocess.Popen[bytes]) -> None:
    if child.poll() is not None:
        return
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # The pipe writer can finish between poll and killpg. Only retain the
        # original operation error if the process has been reaped and its group is gone.
        try:
            with contextlib.suppress(ProcessLookupError):
                child.kill()
            child.wait(timeout=2)
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                return
        except (PermissionError, subprocess.TimeoutExpired) as exc:
            raise StationError("station_termination_unconfirmed") from exc
        raise StationError("station_termination_unconfirmed")
    child.wait()


def exchange(exe: Path, identity: tuple[int,int,int,int], sha: str, request: Record, lease: int,
             state: Path, cwd: str) -> Record:
    fd = os.open(exe,os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        require(_identity(fd)==identity,"station_plugin_executable_changed")
        with pinned_image(fd,exe,sha,state) as executable, tempfile.TemporaryFile(dir=state) as data:
            data.write(json.dumps(request,ensure_ascii=True,allow_nan=False,separators=(",",":")).encode())
            data.seek(0)
            require(_identity(fd)==identity,"station_plugin_executable_changed")
            child=subprocess.Popen([str(exe)],executable=executable,cwd=cwd,stdin=data,stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,env={**os.environ,"CSK_STATION_LEASE_FD":str(lease),
                                                                "CSK_STATION_PLUGIN_SOURCE":str(exe)},
                                   pass_fds=(fd,lease),start_new_session=True)
            try:
                assert child.stdout
                raw=bytearray()
                deadline=time.monotonic()+120
                with child.stdout:
                    while True:
                        remaining=deadline-time.monotonic()
                        require(remaining>0 and select.select([child.stdout],[],[],remaining)[0],"station_plugin_timeout")
                        block=os.read(child.stdout.fileno(),min(8192,65537-len(raw)))
                        if not block:
                            break
                        raw.extend(block)
                        require(len(raw)<=65536,"station_plugin_response_oversize")
                require(child.wait(timeout=max(0,deadline-time.monotonic()))==0,"station_plugin_operation_failed")
            finally:
                stop_plugin(child)
        decoded=protocol_json.loads(bytes(raw))
        require(isinstance(decoded,dict),"station_plugin_response_invalid")
        return dict(decoded)
    finally:
        os.close(fd)
