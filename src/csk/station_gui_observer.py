"""Darwin desktop instance evidence. Process-environment values never leave this observer."""
from __future__ import annotations

import ctypes
import json
import stat
import errno
import os
import socket
import struct
import subprocess
import uuid
from pathlib import Path

from .station_store import StationError, require


class DarwinObserver:
    def __init__(self, authority: Path) -> None:
        self.occupancy = authority / "gui-home-observer"
        self.lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        self.sys = ctypes.CDLL(None, use_errno=True)
        try:
            boot_id = subprocess.check_output(
                ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"],
                stderr=subprocess.DEVNULL, timeout=3,
            )
            self.boot = str(uuid.UUID(boot_id.strip().decode("ascii")))
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raise StationError("gui_process_observation_unknown") from exc

    def check_provider(self) -> None:
        try:
            info = self.occupancy.lstat()
        except FileNotFoundError as exc:
            raise StationError("gui_home_observer_stub") from exc
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
                and info.st_mode & 0o777 == 0o700 and self.occupancy.resolve() == self.occupancy,
                "gui_observer_untrusted")

    def identity(self, pid: int) -> tuple[int, int, str, int, int, str] | None:
        # struct proc_bsdinfo, Darwin SDK sys/proc_info.h. Refuse a different layout.
        b = ctypes.create_string_buffer(136)
        n = self.lib.proc_pidinfo(pid, 3, 0, b, len(b))  # PROC_PIDTBSDINFO
        if not n and ctypes.get_errno() in (errno.ESRCH, errno.ENOENT):
            return None
        require(n == len(b), "gui_process_observation_unknown")
        actual, _, uid, _, ruid = struct.unpack_from("=5I", b.raw, 12)
        require(actual == pid and uid == ruid == os.getuid(), "gui_process_identity_mismatch")
        sec, usec = struct.unpack_from("=QQ", b.raw, 120)
        path = ctypes.create_string_buffer(4096)
        require(self.lib.proc_pidpath(pid, path, len(path)) > 0, "gui_process_observation_unknown")
        return pid, uid, self.boot, sec, usec, os.fsdecode(path.value)

    def has_home(self, pid: int, home: Path) -> bool:
        # Compare only exact NUL-terminated NAME=value fields following argv. Return one bit.
        mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
        size = ctypes.c_size_t()
        for _ in range(2):
            if self.sys.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
                if ctypes.get_errno() == errno.ESRCH:
                    return False
                raise StationError("gui_process_observation_unknown")
            require(4 < size.value <= 8 * 1024 * 1024, "gui_process_observation_unknown")
            buf = ctypes.create_string_buffer(size.value)
            try:
                if self.sys.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
                    if ctypes.get_errno() == errno.ESRCH:
                        return False
                    if ctypes.get_errno() == errno.ENOMEM:
                        continue
                    raise StationError("gui_process_observation_unknown")
                view = memoryview(buf).cast("B")[:size.value]
                argc = struct.unpack_from("=i", view)[0]
                require(argc >= 0, "gui_process_observation_unknown")
                position = 4
                while position < len(view) and view[position]:
                    position += 1
                while position < len(view) and not view[position]:
                    position += 1
                for _arg in range(argc):
                    while position < len(view) and view[position]:
                        position += 1
                    position += 1
                expected = b"CLAUDE_CONFIG_DIR=" + os.fsencode(home)
                while position < len(view) and view[position]:
                    end = position
                    while end < len(view) and view[end]:
                        end += 1
                    if view[position:end] == expected:
                        return True
                    position = end + 1
                return False
            finally:
                ctypes.memset(buf, 0, len(buf))
        raise StationError("gui_process_observation_unknown")

    def empty(self, home: Path) -> bool:
        # A machine-admitted observer can track launches in an isolated seat. The host
        # never scans other processes' environments to answer this occupancy question.
        self.check_provider()
        raw = json.dumps({"protocol":"csk-gui-occupancy/1", "operation":"status", "home":str(home)}).encode()
        with subprocess.Popen([str(self.occupancy)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env={"PATH":os.defpath}, cwd=self.occupancy.parent) as child:
            try:
                output, _ = child.communicate(raw, timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise StationError("gui_process_observation_unknown") from None
        require(child.returncode == 0 and len(output) <= 4096, "gui_process_observation_unknown")
        from . import protocol_json
        evidence = protocol_json.loads(output)
        require(isinstance(evidence, dict) and set(evidence) == {"protocol","home","occupied"}
                and evidence["protocol"] == "csk-gui-occupancy/1" and evidence["home"] == str(home)
                and type(evidence["occupied"]) is bool, "gui_process_observation_unknown")
        return evidence["occupied"] is False


def singleton(path: Path) -> int | None:
    lock = path / "SingletonLock"
    try:
        target = os.readlink(lock)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StationError("gui_singleton_unknown") from exc
    host, sep, pid = target.rpartition("-")
    require(host == socket.gethostname() and sep and pid.isascii() and pid.isdigit() and 0 < int(pid) < 2**31,
            "gui_singleton_unknown")
    return int(pid)
