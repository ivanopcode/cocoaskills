"""Process state probes for tests that wait on a child without reaping it."""

from __future__ import annotations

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
