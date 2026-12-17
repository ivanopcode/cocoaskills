"""Cross-platform desktop GUI process evidence and relaunch/utility verification.

Process-environment values NEVER leave these observers: every environment check
returns a single boolean after comparing exact NUL-delimited NAME=VALUE entries
in constant time and wiping any scratch buffers.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
import contextlib
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import errno
import hmac
import inspect
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import time
from typing import Any
import uuid

from .station_store import StationError, require

ProcessIdentity = tuple[int, int, str, int, int, str]

_DEFAULT_HOME_ENV_VAR = "CLAUDE_CONFIG_DIR"
_MAX_PROCARGS_BYTES = 8 * 1024 * 1024
_MAX_PROC_ENV_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class GuiProcessAudit:
    """Non-secret verification outcome for a managed desktop GUI process."""

    ok: bool
    reason: str | None
    live_pid: int | None
    identity: ProcessIdentity | None
    utility_pids: tuple[int, ...] = ()


def _posix_uid() -> int:
    if sys.platform == "win32":
        raise StationError("gui_process_observation_unknown")
    return os.getuid()


def _validate_pid(pid: int) -> int:
    require(type(pid) is int and 0 < pid <= 2_147_483_647, "gui_process_observation_unknown")
    return pid


def _validate_env_name(env_var: str) -> bytes:
    require(
        isinstance(env_var, str)
        and bool(env_var)
        and "=" not in env_var
        and "\x00" not in env_var,
        "gui_process_observation_unknown",
    )
    return os.fsencode(env_var)


def _match_all_env_entries(
    entries: Sequence[bytes],
    required: Mapping[str, str],
) -> bool:
    """Return True iff every ``NAME=VALUE`` pair in ``required`` appears verbatim in ``entries``."""
    if not required:
        return True
    expected_pairs = [
        _validate_env_name(k) + b"=" + os.fsencode(v)
        for k, v in required.items()
    ]
    for target in expected_pairs:
        if not any(hmac.compare_digest(entry, target) for entry in entries):
            return False
    return True


def _call_has_home(observer: Any, pid: int, home: Path, env_var: str) -> bool:
    """Invoke ``observer.has_home`` while preserving compatibility with legacy 2-arg mocks."""
    fn = observer.has_home
    if env_var == _DEFAULT_HOME_ENV_VAR:
        return bool(fn(pid, home))
    try:
        sig = inspect.signature(fn)
        if "env_var" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            return bool(fn(pid, home, env_var=env_var))
    except (TypeError, ValueError):
        pass
    has_env = getattr(observer, "has_env", None)
    if callable(has_env):
        return bool(has_env(pid, env_var, str(home)))
    return bool(fn(pid, home))


class _BaseProcessObserver:
    """Shared occupancy-provider verification for platform process observers."""

    occupancy: Path
    boot: str

    def check_provider(self) -> None:
        try:
            info = self.occupancy.lstat()
        except FileNotFoundError as exc:
            raise StationError("gui_home_observer_stub") from exc
        if sys.platform != "win32":
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and info.st_uid == os.getuid()
                and info.st_mode & 0o777 == 0o700
                and self.occupancy.resolve() == self.occupancy,
                "gui_observer_untrusted",
            )
        else:
            require(
                stat.S_ISREG(info.st_mode)
                and not self.occupancy.is_symlink()
                and self.occupancy.resolve() == self.occupancy,
                "gui_observer_untrusted",
            )

    def identity(self, pid: int) -> ProcessIdentity | None:
        raise NotImplementedError

    def has_env_vars(self, pid: int, required: Mapping[str, str]) -> bool:
        raise NotImplementedError

    def has_env(self, pid: int, env_var: str, expected_value: str) -> bool:
        return self.has_env_vars(pid, {env_var: expected_value})

    def has_home(
        self,
        pid: int,
        home: Path,
        *,
        env_var: str = _DEFAULT_HOME_ENV_VAR,
    ) -> bool:
        return self.has_env(pid, env_var, str(home))

    def has_argv_flag(self, pid: int, expected_arg: str) -> bool:
        raise NotImplementedError

    def child_pids(self, pid: int) -> list[int]:
        raise NotImplementedError

    def empty(self, home: Path) -> bool:
        # A machine-admitted observer can track launches in an isolated seat. The host
        # never scans other processes' environments to answer this occupancy question.
        self.check_provider()
        raw = json.dumps(
            {"protocol": "csk-gui-occupancy/1", "operation": "status", "home": str(home)}
        ).encode()
        with subprocess.Popen(
            [str(self.occupancy)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": os.defpath},
            cwd=self.occupancy.parent,
        ) as child:
            try:
                output, _ = child.communicate(raw, timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise StationError("gui_process_observation_unknown") from None
        require(child.returncode == 0 and len(output) <= 4096, "gui_process_observation_unknown")
        from . import protocol_json

        evidence = protocol_json.loads(output)
        require(
            isinstance(evidence, dict)
            and set(evidence) == {"protocol", "home", "occupied"}
            and evidence["protocol"] == "csk-gui-occupancy/1"
            and evidence["home"] == str(home)
            and type(evidence["occupied"]) is bool,
            "gui_process_observation_unknown",
        )
        return evidence["occupied"] is False


def _configure_darwin_libproc(lib: Any, sys_lib: Any = None) -> None:
    """Declare explicit ctypes ABI signatures for macOS libproc and sysctl functions."""
    for fn_name, argtypes, restype in (
        (
            "proc_pidinfo",
            [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int],
            ctypes.c_int,
        ),
        (
            "proc_pidpath",
            [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32],
            ctypes.c_int,
        ),
        (
            "proc_listchildpids",
            [ctypes.c_int, ctypes.c_void_p, ctypes.c_int],
            ctypes.c_int,
        ),
    ):
        fn = getattr(lib, fn_name, None)
        if fn is not None:
            with contextlib.suppress(AttributeError, TypeError):
                fn.argtypes = argtypes
                fn.restype = restype
    if sys_lib is not None:
        sysctl_fn = getattr(sys_lib, "sysctl", None)
        if sysctl_fn is not None:
            with contextlib.suppress(AttributeError, TypeError):
                sysctl_fn.argtypes = [
                    ctypes.POINTER(ctypes.c_int),
                    ctypes.c_uint,
                    ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_size_t),
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                ]
                sysctl_fn.restype = ctypes.c_int


class DarwinObserver(_BaseProcessObserver):
    """macOS process observer using libproc and KERN_PROCARGS2.

    CRITICAL BACKWARD COMPAT:
      ``DarwinObserver(Path("/")).identity(pid)`` returns the exact 6-tuple
      ``(pid, uid, boot, sec, usec, exe_path)`` expected by ``agent_process_lease.py``.
    """

    def __init__(self, authority: Path) -> None:
        self.occupancy = authority / "gui-home-observer"
        self.lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        self.sys = ctypes.CDLL(None, use_errno=True)
        _configure_darwin_libproc(self.lib, self.sys)
        try:
            boot_id = subprocess.check_output(
                ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"],
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            self.boot = str(uuid.UUID(boot_id.strip().decode("ascii")))
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raise StationError("gui_process_observation_unknown") from exc

    def identity(self, pid: int) -> ProcessIdentity | None:
        _validate_pid(pid)
        # struct proc_bsdinfo, Darwin SDK sys/proc_info.h. Refuse a different layout.
        b = ctypes.create_string_buffer(136)
        ctypes.set_errno(0)
        n = self.lib.proc_pidinfo(pid, 3, 0, b, len(b))  # PROC_PIDTBSDINFO
        if not n and ctypes.get_errno() in (errno.ESRCH, errno.ENOENT):
            return None
        require(n == len(b), "gui_process_observation_unknown")
        pbi_status = struct.unpack_from("=I", b.raw, 4)[0]
        if pbi_status == 5:  # SZOMB
            return None
        actual, _, uid, _, ruid = struct.unpack_from("=5I", b.raw, 12)
        require(actual == pid and uid == ruid == _posix_uid(), "gui_process_identity_mismatch")
        sec, usec = struct.unpack_from("=QQ", b.raw, 120)
        path = ctypes.create_string_buffer(4096)
        ctypes.set_errno(0)
        plen = self.lib.proc_pidpath(pid, path, len(path))
        if plen <= 0 and ctypes.get_errno() in (errno.ESRCH, errno.ENOENT):
            return None
        require(plen > 0, "gui_process_observation_unknown")
        return pid, uid, self.boot, sec, usec, os.fsdecode(path.value)

    def _inspect_procargs2(
        self,
        pid: int,
        *,
        required_env: Mapping[str, str] | None = None,
        expected_arg: str | None = None,
    ) -> bool:
        _validate_pid(pid)
        mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
        size = ctypes.c_size_t()
        for _ in range(2):
            if self.sys.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
                if ctypes.get_errno() == errno.ESRCH:
                    return False
                raise StationError("gui_process_observation_unknown")
            require(4 < size.value <= _MAX_PROCARGS_BYTES, "gui_process_observation_unknown")
            buf = ctypes.create_string_buffer(size.value)
            try:
                if self.sys.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
                    if ctypes.get_errno() == errno.ESRCH:
                        return False
                    if ctypes.get_errno() == errno.ENOMEM:
                        continue
                    raise StationError("gui_process_observation_unknown")
                view = memoryview(buf).cast("B")[: size.value]
                argc = struct.unpack_from("=i", view)[0]
                require(argc >= 0, "gui_process_observation_unknown")
                position = 4
                while position < len(view) and view[position]:
                    position += 1
                while position < len(view) and not view[position]:
                    position += 1
                argv_tokens: list[bytes] = []
                for _arg in range(argc):
                    end = position
                    while end < len(view) and view[end]:
                        end += 1
                    argv_tokens.append(bytes(view[position:end]))
                    position = end + 1
                if expected_arg is not None:
                    target_arg = os.fsencode(expected_arg)
                    if not any(hmac.compare_digest(tok, target_arg) for tok in argv_tokens[1:]):
                        return False
                if required_env is not None:
                    env_entries: list[bytes] = []
                    while position < len(view) and view[position]:
                        end = position
                        while end < len(view) and view[end]:
                            end += 1
                        env_entries.append(bytes(view[position:end]))
                        position = end + 1
                    if not _match_all_env_entries(env_entries, required_env):
                        return False
                return True
            finally:
                ctypes.memset(buf, 0, len(buf))
        raise StationError("gui_process_observation_unknown")

    def has_env_vars(self, pid: int, required: Mapping[str, str]) -> bool:
        return self._inspect_procargs2(pid, required_env=required)

    def has_home(
        self,
        pid: int,
        home: Path,
        *,
        env_var: str = _DEFAULT_HOME_ENV_VAR,
    ) -> bool:
        # Compare only exact NUL-terminated NAME=value fields following argv. Return one bit.
        return self._inspect_procargs2(pid, required_env={env_var: str(home)})

    def has_argv_flag(self, pid: int, expected_arg: str) -> bool:
        return self._inspect_procargs2(pid, expected_arg=expected_arg)

    def child_pids(self, pid: int) -> list[int]:
        _validate_pid(pid)
        _configure_darwin_libproc(self.lib)
        expected_uid = _posix_uid()
        found: list[int] = []
        seen: set[int] = {pid}
        queue: list[int] = [pid]
        while queue:
            cur = queue.pop()
            needed = int(self.lib.proc_listchildpids(cur, None, 0))
            if needed <= 0:
                continue
            count = max(needed + 16, 64)
            arr = (ctypes.c_int32 * count)()
            got = int(self.lib.proc_listchildpids(cur, arr, ctypes.sizeof(arr)))
            if got <= 0:
                continue
            for idx in range(min(got, count)):
                cpid = int(arr[idx])
                if cpid <= 0 or cpid in seen:
                    continue
                try:
                    ident = self.identity(cpid)
                except StationError:
                    continue
                if ident is not None and ident[1] == expected_uid:
                    seen.add(cpid)
                    found.append(cpid)
                    queue.append(cpid)
        return sorted(found)


class LinuxObserver(_BaseProcessObserver):
    """Linux process observer backed by ``/proc/<pid>/{stat,status,exe,environ,cmdline}``."""

    proc_root: Path
    _hz: int

    def __init__(self, authority: Path, *, proc_root: Path = Path("/proc")) -> None:
        if sys.platform == "win32":
            raise StationError("gui_process_observation_unknown")
        self.occupancy = authority / "gui-home-observer"
        self.proc_root = proc_root
        try:
            raw_boot = (self.proc_root / "sys" / "kernel" / "random" / "boot_id").read_text(
                encoding="ascii"
            )
            self.boot = str(uuid.UUID(raw_boot.strip()))
            self._hz = int(os.sysconf("SC_CLK_TCK"))
            require(self._hz > 0, "gui_process_observation_unknown")
        except (OSError, ValueError) as exc:
            raise StationError("gui_process_observation_unknown") from exc

    def _read_uid(self, proc: Path) -> tuple[int, int] | None:
        try:
            status_text = (proc / "status").read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StationError("gui_process_observation_unknown") from exc
        for line in status_text.splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 3:
                    try:
                        return int(parts[1]), int(parts[2])
                    except ValueError as exc:
                        raise StationError("gui_process_observation_unknown") from exc
        raise StationError("gui_process_observation_unknown")

    def identity(self, pid: int) -> ProcessIdentity | None:
        _validate_pid(pid)
        proc = self.proc_root / str(pid)
        try:
            stat_raw = (proc / "stat").read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StationError("gui_process_observation_unknown") from exc

        tail = stat_raw.rpartition(b")")[2].split()
        require(len(tail) > 19, "gui_process_observation_unknown")
        if tail[0] in (b"Z", b"X", b"x"):
            return None

        uids = self._read_uid(proc)
        if uids is None:
            return None
        ruid, euid = uids
        require(ruid == euid == _posix_uid(), "gui_process_identity_mismatch")

        try:
            ticks = int(tail[19])
        except ValueError as exc:
            raise StationError("gui_process_observation_unknown") from exc
        sec = ticks // self._hz
        usec = ((ticks % self._hz) * 1_000_000) // self._hz

        try:
            exe_path = os.readlink(proc / "exe")
        except FileNotFoundError:
            if not proc.exists():
                return None
            raise StationError("gui_process_observation_unknown") from None
        except OSError as exc:
            raise StationError("gui_process_observation_unknown") from exc

        return pid, ruid, self.boot, sec, usec, exe_path

    def _read_proc_nul_file(self, pid: int, leaf: str) -> list[bytes] | None:
        _validate_pid(pid)
        target = self.proc_root / str(pid) / leaf
        try:
            raw = target.read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            return None
        except OSError as exc:
            raise StationError("gui_process_observation_unknown") from exc
        require(len(raw) <= _MAX_PROC_ENV_BYTES, "gui_process_observation_unknown")
        if not raw:
            return []
        return [entry for entry in raw.split(b"\x00") if entry]

    def has_env_vars(self, pid: int, required: Mapping[str, str]) -> bool:
        entries = self._read_proc_nul_file(pid, "environ")
        if entries is None:
            return False
        return _match_all_env_entries(entries, required)

    def has_argv_flag(self, pid: int, expected_arg: str) -> bool:
        tokens = self._read_proc_nul_file(pid, "cmdline")
        if tokens is None:
            return False
        target = os.fsencode(expected_arg)
        return any(hmac.compare_digest(tok, target) for tok in tokens[1:])

    def child_pids(self, pid: int) -> list[int]:
        _validate_pid(pid)
        expected_uid = _posix_uid()
        found: list[int] = []
        seen: set[int] = {pid}
        queue: list[int] = [pid]
        used_task_children = False

        while queue:
            cur = queue.pop()
            task_dir = self.proc_root / str(cur) / "task"
            try:
                tids = list(task_dir.iterdir())
            except OSError:
                continue
            for tid_entry in tids:
                children_file = tid_entry / "children"
                try:
                    raw = children_file.read_text(encoding="ascii")
                    used_task_children = True
                except OSError:
                    continue
                for tok in raw.split():
                    try:
                        cpid = int(tok)
                    except ValueError:
                        continue
                    if cpid <= 0 or cpid in seen:
                        continue
                    try:
                        ident = self.identity(cpid)
                    except StationError:
                        continue
                    if ident is not None and ident[1] == expected_uid:
                        seen.add(cpid)
                        found.append(cpid)
                        queue.append(cpid)

        if not used_task_children:
            children_by_ppid: dict[int, list[int]] = {}
            try:
                proc_entries = list(self.proc_root.iterdir())
            except OSError:
                return sorted(found)
            for entry in proc_entries:
                if not entry.name.isdigit():
                    continue
                cand_pid = int(entry.name)
                try:
                    stat_raw = (entry / "stat").read_bytes()
                    after_comm = stat_raw.rpartition(b")")[2].split()
                    ppid = int(after_comm[1])
                except (OSError, IndexError, ValueError):
                    continue
                children_by_ppid.setdefault(ppid, []).append(cand_pid)

            q2 = list(seen)
            while q2:
                cur = q2.pop()
                for cpid in children_by_ppid.get(cur, ()):
                    if cpid in seen:
                        continue
                    try:
                        ident = self.identity(cpid)
                    except StationError:
                        continue
                    if ident is not None and ident[1] == expected_uid:
                        seen.add(cpid)
                        found.append(cpid)
                        q2.append(cpid)

        return sorted(found)


def _split_windows_cmdline_rules(cmdline: str) -> list[str]:
    """Tokenize a Windows command line per Win32 Shell32 ``CommandLineToArgvW`` rules.

    Specifically:
      - ``argv[0]`` does NOT perform backslash escaping (a quoted program name ends
        at the next ``"``; an unquoted program name ends at the first space/tab).
      - ``argv[1:]`` follow the Shell32 ``CommandLineToArgvW`` ``bcount`` + ``qcount``
        rules for backslashes and consecutive double quotes.
    """
    if not cmdline or not cmdline.strip(" \t"):
        return []
    tokens: list[str] = []
    n = len(cmdline)
    i = 0

    # Skip leading spaces/tabs so leading whitespace cannot shift argv[0] into argv[1].
    while i < n and cmdline[i] in (" ", "\t"):
        i += 1
    if i >= n:
        return []

    # Parse argv[0] without backslash escaping, honoring embedded quotes so neither
    # quoted spaces nor unseparated tokens after a closing quote can split argv[0]
    # into spoofed argv[1:] flags.
    arg0: list[str] = []
    in_quotes = False
    while i < n:
        ch = cmdline[i]
        if ch == '"':
            in_quotes = not in_quotes
            i += 1
        elif ch in (" ", "\t") and not in_quotes:
            break
        else:
            arg0.append(ch)
            i += 1
    tokens.append("".join(arg0))

    # Parse argv[1:] with Shell32 CommandLineToArgvW qcount semantics.
    while i < n:
        while i < n and cmdline[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break
        buf: list[str] = []
        qcount = 0
        bcount = 0
        while i < n:
            ch = cmdline[i]
            if ch in (" ", "\t") and qcount == 0:
                break
            if ch == "\\":
                buf.append("\\")
                bcount += 1
                i += 1
            elif ch == '"':
                if (bcount & 1) == 0:
                    half = bcount // 2
                    if half:
                        del buf[-half:]
                    qcount += 1
                else:
                    drop = (bcount // 2) + 1
                    del buf[-drop:]
                    buf.append('"')
                i += 1
                bcount = 0
                while i < n and cmdline[i] == '"':
                    qcount += 1
                    if qcount == 3:
                        buf.append('"')
                        qcount = 0
                    i += 1
                if qcount == 2:
                    qcount = 0
            else:
                buf.append(ch)
                bcount = 0
                i += 1
        tokens.append("".join(buf))
    return tokens


def _split_windows_cmdline(cmdline: str) -> list[str]:
    """Tokenize a Windows command line via ``shell32.CommandLineToArgvW`` on win32 or exact Shell32 rules."""
    if not cmdline or not cmdline.strip(" \t"):
        return []
    if sys.platform == "win32":
        windll = getattr(ctypes, "windll", None)
        shell32 = getattr(windll, "shell32", None) if windll is not None else None
        kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
        if shell32 is not None and kernel32 is not None:
            cmd_to_argv = getattr(shell32, "CommandLineToArgvW", None)
            local_free = getattr(kernel32, "LocalFree", None)
            if cmd_to_argv is not None and local_free is not None:
                with contextlib.suppress(AttributeError, TypeError):
                    cmd_to_argv.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
                    cmd_to_argv.restype = ctypes.POINTER(wintypes.LPWSTR)
                    local_free.argtypes = [ctypes.c_void_p]
                    local_free.restype = ctypes.c_void_p
                argc = ctypes.c_int(0)
                argv_ptr = cmd_to_argv(cmdline, ctypes.byref(argc))
                if argv_ptr:
                    try:
                        return [argv_ptr[idx] or "" for idx in range(argc.value)]
                    finally:
                        local_free(ctypes.cast(argv_ptr, ctypes.c_void_p))
    return _split_windows_cmdline_rules(cmdline)


_WIN_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_WIN_MEM_COMMIT = 0x1000
_WIN_PAGE_NOACCESS = 0x01
_WIN_PAGE_GUARD = 0x100
_WIN_SYSTEM_TIME_OF_DAY_INFORMATION = 3


class _WinSystemTimeOfDayInfo(ctypes.Structure):
    _fields_ = [
        ("BootTime", ctypes.c_int64),
        ("CurrentTime", ctypes.c_int64),
        ("TimeZoneBias", ctypes.c_int64),
        ("TimeZoneId", ctypes.c_uint32),
        ("Reserved", ctypes.c_uint32),
        ("BootTimeBias", ctypes.c_uint64),
        ("SleepTimeBias", ctypes.c_uint64),
    ]


class _WinMemoryBasicInformation(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
    ]


def _find_utf16_double_nul(buf: bytes | bytearray, start: int = 0) -> int | None:
    """Return the even byte offset of a UTF-16LE double-NUL terminator, or ``None``.

    Scans strictly on 2-byte code-unit boundaries so an odd-aligned
    ``00 00 00 00`` byte sequence spanning adjacent code units never causes
    premature truncation of a Windows environment block.
    """
    n = len(buf)
    if n >= 2 and buf[0] == 0 and buf[1] == 0:
        return 0
    pos = max(0, start - (start % 2))
    limit = n - 3
    while pos < limit:
        idx = buf.find(b"\x00\x00\x00\x00", pos)
        if idx < 0:
            return None
        if idx % 2 == 0:
            return idx
        pos = idx + 1
    return None


def _set_ctypes_sig(dll: Any, name: str, argtypes: list[Any], restype: Any) -> None:
    fn = getattr(dll, name, None)
    if fn is not None:
        with contextlib.suppress(AttributeError, TypeError):
            fn.argtypes = argtypes
            fn.restype = restype


def _configure_win32_observer_apis(windll: Any) -> None:
    """Declare explicit 64-bit Win32 ABI signatures on kernel32, advapi32, and ntdll."""
    kernel32 = getattr(windll, "kernel32", None)
    if kernel32 is not None:
        _set_ctypes_sig(kernel32, "GetTickCount64", [], ctypes.c_uint64)
        _set_ctypes_sig(kernel32, "GetCurrentProcess", [], wintypes.HANDLE)
        _set_ctypes_sig(
            kernel32,
            "OpenProcess",
            [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD],
            wintypes.HANDLE,
        )
        _set_ctypes_sig(kernel32, "CloseHandle", [wintypes.HANDLE], wintypes.BOOL)
        _set_ctypes_sig(
            kernel32,
            "GetExitCodeProcess",
            [wintypes.HANDLE, ctypes.c_void_p],
            wintypes.BOOL,
        )
        _set_ctypes_sig(
            kernel32,
            "GetProcessTimes",
            [
                wintypes.HANDLE,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ],
            wintypes.BOOL,
        )
        _set_ctypes_sig(
            kernel32,
            "QueryFullProcessImageNameW",
            [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.c_void_p],
            wintypes.BOOL,
        )
        _set_ctypes_sig(
            kernel32,
            "ReadProcessMemory",
            [
                wintypes.HANDLE,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
            ],
            wintypes.BOOL,
        )
        _set_ctypes_sig(
            kernel32,
            "VirtualQueryEx",
            [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t],
            ctypes.c_size_t,
        )
        _set_ctypes_sig(
            kernel32,
            "CreateToolhelp32Snapshot",
            [wintypes.DWORD, wintypes.DWORD],
            wintypes.HANDLE,
        )
        _set_ctypes_sig(
            kernel32,
            "Process32FirstW",
            [wintypes.HANDLE, ctypes.c_void_p],
            wintypes.BOOL,
        )
        _set_ctypes_sig(
            kernel32,
            "Process32NextW",
            [wintypes.HANDLE, ctypes.c_void_p],
            wintypes.BOOL,
        )

    advapi32 = getattr(windll, "advapi32", None)
    if advapi32 is not None:
        _set_ctypes_sig(
            advapi32,
            "OpenProcessToken",
            [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p],
            wintypes.BOOL,
        )
        _set_ctypes_sig(
            advapi32,
            "GetTokenInformation",
            [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p],
            wintypes.BOOL,
        )
        _set_ctypes_sig(advapi32, "GetLengthSid", [ctypes.c_void_p], wintypes.DWORD)

    ntdll = getattr(windll, "ntdll", None)
    if ntdll is not None:
        _set_ctypes_sig(
            ntdll,
            "NtQueryInformationProcess",
            [wintypes.HANDLE, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p],
            ctypes.c_int32,
        )
        _set_ctypes_sig(
            ntdll,
            "NtQuerySystemInformation",
            [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p],
            ctypes.c_int32,
        )


def _derive_windows_boot_id(windll: Any) -> str:
    """Derive a stable per-boot UUID from Windows kernel boot time."""
    _configure_win32_observer_apis(windll)
    hostname = socket.gethostname()
    ntdll = getattr(windll, "ntdll", None)
    if ntdll is not None:
        query = getattr(ntdll, "NtQuerySystemInformation", None)
        if query is not None:
            info = _WinSystemTimeOfDayInfo()
            ret_len = ctypes.c_uint32(0)
            try:
                status = int(
                    query(
                        _WIN_SYSTEM_TIME_OF_DAY_INFORMATION,
                        ctypes.byref(info),
                        ctypes.sizeof(info),
                        ctypes.byref(ret_len),
                    )
                )
            except (OSError, TypeError, ValueError):
                status = -1
            if status == 0 and info.BootTime > 0:
                return str(
                    uuid.uuid5(
                        uuid.NAMESPACE_DNS,
                        f"win32-boot:{hostname}:filetime:{int(info.BootTime)}",
                    )
                )
    kernel32 = getattr(windll, "kernel32", None)
    if kernel32 is not None:
        get_tick = getattr(kernel32, "GetTickCount64", None)
        if get_tick is not None:
            try:
                tick_ms = int(get_tick())
            except (AttributeError, OSError, TypeError, ValueError):
                tick_ms = -1
            if tick_ms >= 0:
                boot_epoch = int(round(time.time() - (tick_ms / 1000.0)))
                return str(
                    uuid.uuid5(
                        uuid.NAMESPACE_DNS,
                        f"win32-boot:{hostname}:epoch:{boot_epoch}",
                    )
                )
    raise StationError("gui_process_observation_unknown")


class WindowsObserver(_BaseProcessObserver):
    """Windows process observer backed by Win32 Kernel32/Advapi32/NtDll APIs."""

    def __init__(self, authority: Path) -> None:
        self.occupancy = authority / "gui-home-observer"
        self._windll = getattr(ctypes, "windll", None)
        if self._windll is None:
            raise StationError("gui_process_observation_unknown")
        _configure_win32_observer_apis(self._windll)
        self.boot = self._read_boot_id()

    def _read_boot_id(self) -> str:
        assert self._windll is not None
        return _derive_windows_boot_id(self._windll)

    def _is_same_user_handle(self, proc_handle: int) -> bool:
        assert self._windll is not None
        _configure_win32_observer_apis(self._windll)
        kernel32 = self._windll.kernel32
        advapi32 = self._windll.advapi32

        def _get_sid(hproc: int) -> bytes | None:
            tok = ctypes.c_void_p()
            if not advapi32.OpenProcessToken(hproc, 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
                return None
            tok_val = tok.value
            if not tok_val:
                return None
            try:
                needed = ctypes.c_uint32(0)
                advapi32.GetTokenInformation(tok_val, 1, None, 0, ctypes.byref(needed))  # TokenUser
                if needed.value == 0:
                    return None
                tbuf = ctypes.create_string_buffer(needed.value)
                if not advapi32.GetTokenInformation(tok_val, 1, tbuf, needed.value, ctypes.byref(needed)):
                    return None
                sid_ptr = ctypes.c_void_p.from_buffer(tbuf).value
                if not sid_ptr:
                    return None
                sid_len = int(advapi32.GetLengthSid(ctypes.c_void_p(sid_ptr)))
                if sid_len <= 0:
                    return None
                return ctypes.string_at(sid_ptr, sid_len)
            finally:
                kernel32.CloseHandle(tok_val)

        cur_sid = _get_sid(kernel32.GetCurrentProcess())
        other_sid = _get_sid(proc_handle)
        return cur_sid is not None and other_sid is not None and hmac.compare_digest(cur_sid, other_sid)

    def identity(self, pid: int) -> ProcessIdentity | None:
        _validate_pid(pid)
        assert self._windll is not None
        _configure_win32_observer_apis(self._windll)
        kernel32 = self._windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle or handle == _WIN_INVALID_HANDLE_VALUE:
            return None
        try:
            exit_code = ctypes.c_uint32(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                raise StationError("gui_process_observation_unknown")
            if exit_code.value != 259:  # STILL_ACTIVE
                return None
            require(self._is_same_user_handle(handle), "gui_process_identity_mismatch")

            creation = ctypes.c_uint64(0)
            exit_t = ctypes.c_uint64(0)
            kernel_t = ctypes.c_uint64(0)
            user_t = ctypes.c_uint64(0)
            if not kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            ):
                raise StationError("gui_process_observation_unknown")
            # FILETIME is 100-nanosecond intervals since 1601-01-01.
            total_us = int(creation.value) // 10
            sec = total_us // 1_000_000
            usec = total_us % 1_000_000

            buf_len = ctypes.c_uint32(4096)
            path_buf = ctypes.create_unicode_buffer(buf_len.value)
            if not kernel32.QueryFullProcessImageNameW(handle, 0, path_buf, ctypes.byref(buf_len)):
                raise StationError("gui_process_observation_unknown")
            return pid, 0, self.boot, sec, usec, path_buf.value
        finally:
            kernel32.CloseHandle(handle)

    def _read_peb_strings(self, pid: int) -> tuple[str, list[bytes]] | None:
        """Read (command_line, utf8_env_entries) from a Windows process PEB; fail closed on denial."""
        _validate_pid(pid)
        assert self._windll is not None
        _configure_win32_observer_apis(self._windll)
        kernel32 = self._windll.kernel32
        ntdll = self._windll.ntdll
        # PROCESS_QUERY_INFORMATION (0x0400) | PROCESS_VM_READ (0x0010)
        handle = kernel32.OpenProcess(0x0410, False, pid)
        if not handle or handle == _WIN_INVALID_HANDLE_VALUE:
            return None
        try:
            if not self._is_same_user_handle(handle):
                raise StationError("gui_process_identity_mismatch")
            ptr_size = ctypes.sizeof(ctypes.c_void_p)
            pbi = (ctypes.c_void_p * 6)()
            ret_len = ctypes.c_uint32(0)
            status = int(
                ntdll.NtQueryInformationProcess(
                    handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len)
                )
            )
            if status != 0 or not pbi[1]:
                raise StationError("gui_process_observation_unknown")
            peb_addr = int(pbi[1])

            # ProcessParameters pointer offset inside PEB: 0x20 on 64-bit, 0x10 on 32-bit.
            params_ptr_offset = 0x20 if ptr_size == 8 else 0x10
            params_ptr = ctypes.c_void_p()
            read_bytes = ctypes.c_size_t(0)
            if not kernel32.ReadProcessMemory(
                handle,
                ctypes.c_void_p(peb_addr + params_ptr_offset),
                ctypes.byref(params_ptr),
                ptr_size,
                ctypes.byref(read_bytes),
            ) or not params_ptr.value:
                raise StationError("gui_process_observation_unknown")

            # Read RTL_USER_PROCESS_PARAMETERS header (CommandLine UNICODE_STRING + Environment ptr).
            hdr_size = 0x90 if ptr_size == 8 else 0x58
            hdr_buf = ctypes.create_string_buffer(hdr_size)
            if not kernel32.ReadProcessMemory(
                handle,
                params_ptr,
                hdr_buf,
                hdr_size,
                ctypes.byref(read_bytes),
            ):
                raise StationError("gui_process_observation_unknown")

            if ptr_size == 8:
                cmd_len = struct.unpack_from("<H", hdr_buf.raw, 0x70)[0]
                cmd_ptr = struct.unpack_from("<Q", hdr_buf.raw, 0x78)[0]
                env_ptr = struct.unpack_from("<Q", hdr_buf.raw, 0x80)[0]
            else:
                cmd_len = struct.unpack_from("<H", hdr_buf.raw, 0x40)[0]
                cmd_ptr = struct.unpack_from("<I", hdr_buf.raw, 0x44)[0]
                env_ptr = struct.unpack_from("<I", hdr_buf.raw, 0x48)[0]

            cmdline = ""
            if cmd_len > 0 and cmd_ptr:
                require(cmd_len <= _MAX_PROC_ENV_BYTES, "gui_process_observation_unknown")
                cmd_buf = ctypes.create_string_buffer(cmd_len)
                try:
                    if not kernel32.ReadProcessMemory(
                        handle,
                        ctypes.c_void_p(cmd_ptr),
                        cmd_buf,
                        cmd_len,
                        ctypes.byref(read_bytes),
                    ):
                        raise StationError("gui_process_observation_unknown")
                    cmdline = cmd_buf.raw[: read_bytes.value].decode("utf-16-le", errors="replace")
                finally:
                    ctypes.memset(cmd_buf, 0, len(cmd_buf))

            env_entries: list[bytes] = []
            if env_ptr:
                # Bound each ReadProcessMemory call to committed readable VM regions via
                # VirtualQueryEx and scan strictly on 2-byte UTF-16LE boundaries.
                chunk_size = 65_536
                collected = bytearray()
                offset = 0
                term_idx: int | None = None
                try:
                    while offset < _MAX_PROC_ENV_BYTES:
                        cur_addr = env_ptr + offset
                        mbi = _WinMemoryBasicInformation()
                        vq_ret = int(
                            kernel32.VirtualQueryEx(
                                handle,
                                ctypes.c_void_p(cur_addr),
                                ctypes.byref(mbi),
                                ctypes.sizeof(mbi),
                            )
                        )
                        if vq_ret == 0:
                            break
                        if (
                            mbi.State != _WIN_MEM_COMMIT
                            or mbi.Protect == 0
                            or (mbi.Protect & (_WIN_PAGE_NOACCESS | _WIN_PAGE_GUARD))
                        ):
                            break
                        region_base = int(mbi.BaseAddress or 0)
                        region_end = region_base + int(mbi.RegionSize)
                        if region_end <= cur_addr:
                            break
                        to_read = min(
                            chunk_size,
                            region_end - cur_addr,
                            _MAX_PROC_ENV_BYTES - offset,
                        )
                        if to_read <= 0:
                            break
                        chunk = ctypes.create_string_buffer(to_read)
                        try:
                            read_bytes = ctypes.c_size_t(0)
                            ok = kernel32.ReadProcessMemory(
                                handle,
                                ctypes.c_void_p(cur_addr),
                                chunk,
                                to_read,
                                ctypes.byref(read_bytes),
                            )
                            if not ok or read_bytes.value == 0:
                                break
                            prev_len = len(collected)
                            collected.extend(chunk.raw[: read_bytes.value])
                            offset += int(read_bytes.value)
                            term_idx = _find_utf16_double_nul(
                                collected,
                                start=max(0, prev_len - 4),
                            )
                            if term_idx is not None:
                                break
                        finally:
                            ctypes.memset(chunk, 0, len(chunk))
                    if not collected:
                        raise StationError("gui_process_observation_unknown")
                    if term_idx is None and offset >= _MAX_PROC_ENV_BYTES:
                        raise StationError("gui_process_observation_unknown")
                    valid_len = (
                        term_idx
                        if term_idx is not None
                        else len(collected) - (len(collected) % 2)
                    )
                    text = bytes(collected[:valid_len]).decode("utf-16-le", errors="replace")
                    env_entries = [part.encode("utf-8") for part in text.split("\x00") if part]
                finally:
                    if collected:
                        collected[:] = b"\x00" * len(collected)
            return cmdline, env_entries
        finally:
            kernel32.CloseHandle(handle)

    def has_env_vars(self, pid: int, required: Mapping[str, str]) -> bool:
        res = self._read_peb_strings(pid)
        if res is None:
            return False
        _, entries = res
        return _match_all_env_entries(entries, required)

    def has_argv_flag(self, pid: int, expected_arg: str) -> bool:
        res = self._read_peb_strings(pid)
        if res is None:
            return False
        cmdline, _ = res
        tokens = _split_windows_cmdline(cmdline)
        return any(hmac.compare_digest(tok, expected_arg) for tok in tokens[1:])

    def child_pids(self, pid: int) -> list[int]:
        _validate_pid(pid)
        assert self._windll is not None
        _configure_win32_observer_apis(self._windll)
        kernel32 = self._windll.kernel32

        class _ProcessEntry32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", ctypes.c_uint32),
                ("cntUsage", ctypes.c_uint32),
                ("th32ProcessID", ctypes.c_uint32),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", ctypes.c_uint32),
                ("cntThreads", ctypes.c_uint32),
                ("th32ParentProcessID", ctypes.c_uint32),
                ("pcPriClassBase", ctypes.c_int32),
                ("dwFlags", ctypes.c_uint32),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
        if not snap or snap == _WIN_INVALID_HANDLE_VALUE:
            raise StationError("gui_process_observation_unknown")
        children: dict[int, list[int]] = {}
        try:
            entry = _ProcessEntry32W()
            entry.dwSize = ctypes.sizeof(_ProcessEntry32W)
            if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
                while True:
                    children.setdefault(int(entry.th32ParentProcessID), []).append(
                        int(entry.th32ProcessID)
                    )
                    if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                        break
        finally:
            kernel32.CloseHandle(snap)

        found: list[int] = []
        seen: set[int] = {pid}
        queue: list[int] = [pid]
        while queue:
            cur = queue.pop()
            for cpid in children.get(cur, ()):
                if cpid <= 0 or cpid in seen:
                    continue
                try:
                    ident = self.identity(cpid)
                except StationError:
                    continue
                if ident is not None:
                    seen.add(cpid)
                    found.append(cpid)
                    queue.append(cpid)
        return sorted(found)


def default_observer(authority: Path, *, platform: str | None = None) -> _BaseProcessObserver:
    """Return the native process observer for the current (or requested) platform."""
    plat = sys.platform if platform is None else platform
    if plat == "darwin":
        return DarwinObserver(authority)
    if plat.startswith("linux"):
        return LinuxObserver(authority)
    if plat == "win32":
        return WindowsObserver(authority)
    raise StationError("gui_host_platform_unsupported")


def singleton(path: Path) -> int | None:
    lock = path / "SingletonLock"
    try:
        target = os.readlink(lock)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if sys.platform == "win32" and lock.is_file() and not lock.is_symlink():
            try:
                target = lock.read_text(encoding="ascii").strip()
            except OSError as read_exc:
                raise StationError("gui_singleton_unknown") from read_exc
        else:
            raise StationError("gui_singleton_unknown") from exc
    host, sep, pid = target.rpartition("-")
    require(
        host == socket.gethostname() and sep and pid.isascii() and pid.isdigit() and 0 < int(pid) < 2**31,
        "gui_singleton_unknown",
    )
    return int(pid)


def verify_live_gui_binding(
    observer: Any,
    *,
    data_dir: Path,
    expected_exe: Path | str,
    expected_home: Path,
    home_env_var: str = _DEFAULT_HOME_ENV_VAR,
    expected_identity: ProcessIdentity | None = None,
    required_env: Mapping[str, str] | None = None,
    required_argv: Sequence[str] = (),
    raise_on_failure: bool = True,
) -> GuiProcessAudit:
    """Verify a live desktop GUI singleton has not drifted or relaunched unrouted.

    Detects auto-update relaunches where the Electron app exits and restarts a
    fresh PID or replaced executable outside ``csk`` supervision (dropping the
    managed home env var, proxy/sidecar env vars, or ``--proxy-server`` flag).
    Refuses fail-closed with ``StationError("gateway_gui_relaunch_unrouted")``.
    """
    expected_exe_str = str(expected_exe)
    live_pid = singleton(data_dir)
    if live_pid is None:
        if expected_identity is not None:
            try:
                orig_ident = observer.identity(expected_identity[0])
            except StationError:
                if raise_on_failure:
                    raise StationError("gateway_gui_relaunch_unrouted")
                return GuiProcessAudit(
                    ok=False,
                    reason="gateway_gui_relaunch_unrouted",
                    live_pid=expected_identity[0],
                    identity=None,
                )
            if orig_ident is None:
                if raise_on_failure:
                    raise StationError("gui_process_exited")
                return GuiProcessAudit(ok=False, reason="gui_process_exited", live_pid=None, identity=None)
            # Singleton lock disappeared while original process is still running.
            if raise_on_failure:
                raise StationError("gateway_gui_relaunch_unrouted")
            return GuiProcessAudit(
                ok=False,
                reason="gateway_gui_relaunch_unrouted",
                live_pid=expected_identity[0],
                identity=orig_ident,
            )
        if raise_on_failure:
            raise StationError("gui_process_exited")
        return GuiProcessAudit(ok=False, reason="gui_process_exited", live_pid=None, identity=None)

    try:
        live_ident = observer.identity(live_pid)
    except StationError:
        if raise_on_failure:
            raise StationError("gateway_gui_relaunch_unrouted")
        return GuiProcessAudit(
            ok=False,
            reason="gateway_gui_relaunch_unrouted",
            live_pid=live_pid,
            identity=None,
        )

    def _fail(reason: str = "gateway_gui_relaunch_unrouted") -> GuiProcessAudit:
        if raise_on_failure:
            raise StationError(reason)
        return GuiProcessAudit(ok=False, reason=reason, live_pid=live_pid, identity=live_ident)

    if live_ident is None:
        return _fail("gateway_gui_relaunch_unrouted")

    # Detect PID/incarnation change (post-update relaunch) or replaced binary image.
    if expected_identity is not None and live_ident != expected_identity:
        return _fail("gateway_gui_relaunch_unrouted")
    if live_ident[-1] != expected_exe_str:
        return _fail("gateway_gui_relaunch_unrouted")

    # Verify expected managed home env variable.
    try:
        home_ok = _call_has_home(observer, live_pid, expected_home, home_env_var)
    except StationError:
        home_ok = False
    if not home_ok:
        return _fail("gateway_gui_relaunch_unrouted")

    # Verify managed proxy/sidecar env variables (if requested).
    if required_env:
        has_env_vars_fn = getattr(observer, "has_env_vars", None)
        if callable(has_env_vars_fn):
            try:
                env_ok = bool(has_env_vars_fn(live_pid, required_env))
            except StationError:
                env_ok = False
            if not env_ok:
                return _fail("gateway_gui_relaunch_unrouted")
        else:
            has_env_fn = getattr(observer, "has_env", None)
            if callable(has_env_fn):
                for ek, ev in required_env.items():
                    try:
                        if not bool(has_env_fn(live_pid, ek, ev)):
                            return _fail("gateway_gui_relaunch_unrouted")
                    except StationError:
                        return _fail("gateway_gui_relaunch_unrouted")

    # Verify managed Chromium proxy argv flags (if requested).
    if required_argv:
        has_argv_fn = getattr(observer, "has_argv_flag", None)
        if callable(has_argv_fn):
            for flag in required_argv:
                try:
                    if not bool(has_argv_fn(live_pid, flag)):
                        return _fail("gateway_gui_relaunch_unrouted")
                except StationError:
                    return _fail("gateway_gui_relaunch_unrouted")

    return GuiProcessAudit(ok=True, reason=None, live_pid=live_pid, identity=live_ident)


def verify_utility_children(
    observer: Any,
    root_pid: int,
    *,
    required_env: Mapping[str, str],
    expected_home: Path | None = None,
    home_env_var: str | None = None,
    expected_exe_names: Collection[str] | None = None,
    require_at_least_one: bool = False,
    raise_on_failure: bool = True,
) -> tuple[int, ...]:
    """Verify spawned GUI utility/server child processes inherit managed env and proxy settings.

    Refuses fail-closed with ``StationError("gateway_gui_utility_unrouted")`` if any
    matching child process drops managed home/proxy/config env vars, or if
    ``require_at_least_one=True`` and no matching child process is alive.
    """
    child_fn = getattr(observer, "child_pids", None)
    if not callable(child_fn):
        if require_at_least_one and raise_on_failure:
            raise StationError("gateway_gui_utility_unrouted")
        return ()

    raw_children: list[int] = list(child_fn(root_pid))
    verified: list[int] = []
    wanted_names = {n.lower() for n in expected_exe_names} if expected_exe_names else None

    for cpid in raw_children:
        try:
            ident = observer.identity(cpid)
        except StationError:
            if raise_on_failure:
                raise StationError("gateway_gui_utility_unrouted")
            return ()
        if ident is None:
            continue
        if wanted_names is not None and Path(ident[-1]).name.lower() not in wanted_names:
            continue
        if expected_home is not None and home_env_var is not None:
            try:
                if not _call_has_home(observer, cpid, expected_home, home_env_var):
                    if raise_on_failure:
                        raise StationError("gateway_gui_utility_unrouted")
                    return ()
            except StationError:
                if raise_on_failure:
                    raise StationError("gateway_gui_utility_unrouted")
                return ()
        if required_env:
            has_env_vars_fn = getattr(observer, "has_env_vars", None)
            if callable(has_env_vars_fn):
                try:
                    ok = bool(has_env_vars_fn(cpid, required_env))
                except StationError:
                    ok = False
                if not ok:
                    if raise_on_failure:
                        raise StationError("gateway_gui_utility_unrouted")
                    return ()
        verified.append(cpid)

    if require_at_least_one and not verified:
        if raise_on_failure:
            raise StationError("gateway_gui_utility_unrouted")
        return ()
    return tuple(verified)
