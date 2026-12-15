"""Signal POSIX process groups whose leader may already have exited."""

from __future__ import annotations

import os
import subprocess
from typing import Any


def signal_group(pgid: int, sig: int, leader: subprocess.Popen[Any] | None = None) -> bool:
    """Send ``sig`` to a process group; return False once the group is gone.

    macOS refuses a signal to a group whose members are all zombies with
    EPERM instead of ESRCH, for example while the exited leader is not reaped
    yet. When the caller owns the leader, reap it and ask once more. A group
    that still answers EPERM keeps a member csk may not signal, so it counts
    as present and callers fail closed.
    """
    for attempt in (0, 1):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            return False
        except PermissionError:
            if leader is None or attempt:
                return True
            leader.poll()
            continue
        return True
    return True
