"""Process probes shared by tests that observe their own child processes."""

from __future__ import annotations

import ctypes
import functools
import os
import subprocess
import sys
from pathlib import Path


def exited_unreaped_or_gone(pid: int) -> bool:
    """Report whether ``pid`` has exited, without reaping it.

    A child that exited but is not reaped yet is a zombie (state ``Z``). Linux
    reports the state in ``/proc/<pid>/stat``; macOS reports it through
    ``/bin/ps``. A missing process counts as exited.
    """
    if sys.platform.startswith("linux"):
        stat_path = Path("/proc") / str(pid) / "stat"
        if not stat_path.exists():
            return True
        tail = stat_path.read_bytes().rpartition(b")")[2].split()
        return bool(tail) and tail[0] in (b"Z", b"X", b"x")
    if sys.platform == "darwin":
        state = subprocess.run(
            ["/bin/ps", "-o", "stat=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        return not state or state.startswith("Z")
    raise NotImplementedError(f"no process state probe for {sys.platform}")


@functools.lru_cache(maxsize=1)
def interpreter_images() -> frozenset[str]:
    """Resolved executable paths the kernel may report for a child of ``sys.executable``.

    A framework build of Python on macOS (python.org, Homebrew, the GitHub macOS
    runners) starts through a launcher that execs
    ``Python.app/Contents/MacOS/Python``, so the running image is not
    ``sys.executable``. This process runs the same interpreter, so the image the
    kernel reports for it is included as well.
    """
    images = {str(Path(sys.executable).resolve())}
    if sys.platform == "darwin":
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        buffer = ctypes.create_string_buffer(4096)
        if libproc.proc_pidpath(os.getpid(), buffer, ctypes.sizeof(buffer)) > 0:
            images.add(str(Path(os.fsdecode(buffer.value)).resolve()))
    elif sys.platform.startswith("linux"):
        images.add(str(Path("/proc/self/exe").resolve()))
    return frozenset(images)
