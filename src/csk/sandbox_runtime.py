"""Tier 2 OS sandbox compiler and runtime driver (macOS Seatbelt and Linux bubblewrap).

Provides fail-closed OS containment for agent harnesses:
  - macOS: compiles a deterministic, last-match-wins Seatbelt (``sandbox-exec``)
    profile using ``-D`` realpath parameters, revoking broad ``system.sb``
    grants immediately, hardening workspace ``.git`` metadata and managed
    read-only files/directories post-RW, denying host credential trees, and
    generating network allowlists mechanically from ``allowed_endpoints``.
  - Linux: builds a ``bwrap --unshare-all --die-with-parent --new-session
    --cap-drop ALL`` sandbox with mountpoint-pinned ``.git`` protection,
    post-RW read-only binds on managed home paths, private ``/run/curator/endpoints``
    UDS socket mounts, and a ``PR_SET_DUMPABLE=0`` in-netns loopback-to-UDS
    init-shim that binds loopback listeners before agent ``exec``.
  - Windows: fails closed with ``containment_unavailable``
    (``reason_code="sandbox_platform_unsupported"``).
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
import contextlib
from dataclasses import dataclass
import errno
import functools
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import selectors
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Literal
import unicodedata

_fcntl: Any
try:
    if sys.platform != "win32":
        import fcntl as _fcntl
    else:  # pragma: no cover - non-POSIX
        _fcntl = None
except ImportError:
    _fcntl = None


SANDBOX_DRIVER_SEATBELT: Literal["sandbox-exec"] = "sandbox-exec"
SANDBOX_DRIVER_BWRAP: Literal["bwrap"] = "bwrap"
SANDBOX_DRIVER_NONE: Literal["none"] = "none"

SANDBOX_TIER_TIER2: Literal["tier2_os_sandbox"] = "tier2_os_sandbox"
SANDBOX_TIER_NONE: Literal["none"] = "none"

SANDBOX_ENDPOINTS_MOUNT_DIR = "/run/curator/endpoints"
DEFAULT_MACOS_SANDBOX_EXEC = "/usr/bin/sandbox-exec"
MAX_UDS_SOCKET_PATH_BYTES = 96

WorkspaceIsolation = Literal["ro_git_hooks", "clone_or_cow"]
SandboxDriver = Literal["sandbox-exec", "bwrap", "none"]
SandboxTier = Literal["tier2_os_sandbox", "none"]
EndpointTransport = Literal["uds", "loopback_tcp"]

_ENDPOINT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_VALID_WORKSPACE_ISOLATIONS: frozenset[str] = frozenset({"ro_git_hooks", "clone_or_cow"})

# Baseline managed files inside home_slot_data_rw that must always remain read-only.
_BASELINE_MANAGED_RO_FILENAMES: tuple[str, ...] = (
    "models.json",
    "CLAUDE.md",
    "AGENTS.md",
    ".agent-environment.json",
)

# Relative user-home credential trees explicitly denied on macOS Seatbelt and
# forbidden in extra_ro_paths on all platforms. Tuple of (param_key, rel_parts, kind).
_USER_CREDENTIAL_DENY_SPECS: tuple[tuple[str, tuple[str, ...], Literal["subpath", "literal"]], ...] = (
    ("DENY_SSH", (".ssh",), "subpath"),
    ("DENY_AWS", (".aws",), "subpath"),
    ("DENY_GNUPG", (".gnupg",), "subpath"),
    ("DENY_KUBE", (".kube",), "subpath"),
    ("DENY_GH", (".config", "gh"), "subpath"),
    ("DENY_NETRC", (".netrc",), "literal"),
    ("DENY_GIT_CREDENTIALS", (".git-credentials",), "literal"),
    ("DENY_DOCKER", (".docker",), "subpath"),
    ("DENY_NPMRC", (".npmrc",), "literal"),
    ("DENY_PYPIRC", (".pypirc",), "literal"),
    ("DENY_KEYCHAINS", ("Library", "Keychains"), "subpath"),
    (
        "DENY_1PASSWORD",
        ("Library", "Group Containers", "2BUA8C4S2C.com.1password"),
        "subpath",
    ),
)

# Sensitive curator state subtrees under csk_home that are additionally denied post-RW
# on macOS Seatbelt as defense-in-depth alongside the baseline DENY_CURATOR_STATE rule.
_CURATOR_SENSITIVE_SUBTREES: tuple[tuple[str, tuple[str, ...], Literal["subpath", "literal"]], ...] = (
    ("DENY_CURATOR_STATE_DIR", ("state",), "subpath"),
    ("DENY_CURATOR_LOCKS_DIR", ("locks",), "subpath"),
    ("DENY_CURATOR_TELEMETRY_DIR", ("telemetry",), "subpath"),
    ("DENY_CURATOR_CONFIG_FILE", ("config.json",), "literal"),
    ("DENY_CURATOR_LAUNCH_DEFAULTS_FILE", ("launch-defaults.json",), "literal"),
    ("DENY_CURATOR_OWNERSHIP_DIR", ("environments", "ownership"), "subpath"),
    ("DENY_CURATOR_SLOT_OWNERSHIP_DIR", ("environments", "slot-ownership"), "subpath"),
    ("DENY_CURATOR_PROFILES_DIR", ("environments", "profiles"), "subpath"),
    ("DENY_CURATOR_HISTORY_DIR", ("environments", "history"), "subpath"),
    ("DENY_CURATOR_GATEWAY_POOLS_RUN", ("run", "gateway-pools"), "subpath"),
)

_SENSITIVE_USER_LOCAL_SUBTREES: tuple[tuple[str, ...], ...] = (
    (".local", "share", "opencode"),
    (".local", "share", "keyrings"),
)

_FORBIDDEN_WORKSPACE_EXACT_ROOTS: frozenset[str] = frozenset(
    {
        "/",
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/run",
        "/var/run",
        "/private/var/run",
        "/private/var",
        "/var",
        "/home",
        "/Users",
        "/etc",
        "/private/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/dev",
        "/proc",
        "/sys",
        "/private",
        "/System",
        "/System/Volumes",
        "/System/Volumes/Data",
        "/Volumes",
    }
)
_FORBIDDEN_WORKSPACE_SUBTREE_ROOTS: tuple[Path, ...] = tuple(
    Path(p)
    for p in (
        "/run",
        "/var/run",
        "/private/var/run",
        "/etc",
        "/private/etc",
        "/dev",
        "/proc",
        "/sys",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
    )
)
_FORBIDDEN_EXTRA_RO_SUBTREE_ROOTS: tuple[Path, ...] = tuple(
    Path(p)
    for p in (
        "/run",
        "/var/run",
        "/private/var/run",
        "/dev",
        "/proc",
        "/sys",
        "/etc/ssh",
        "/private/etc/ssh",
    )
)

MAX_GITDIR_CHAIN = 10
_MAX_NESTED_GIT_WALK_DEPTH = 64
_MAX_NESTED_GIT_WALK_DIRS = 25000
_MAX_POST_EXIT_GIT_SCAN_DIRS = 200000
_MAX_SKIPPED_RO_DIRS = 256
_MAX_GITDIR_SUBENTRIES = 256
_MAX_HELD_DIR_FDS = 16
_MAX_GIT_CONFIG_BYTES = 65536
_MAX_STUB_STATE_BYTES = 1_048_576
_GIT_HARDENED_RO_FILES: tuple[tuple[str, ...], ...] = (
    ("config",),
    ("config.worktree",),
    ("commondir",),
    ("gitdir",),
    ("info", "attributes"),
    ("objects", "info", "alternates"),
    ("objects", "info", "http-alternates"),
)
_GIT_HARDENED_SUBDIRS: tuple[str, ...] = (
    "hooks",
    "modules",
    "worktrees",
    "remotes",
    "branches",
)
_GIT_ADMIN_SUBDIRS: tuple[str, ...] = ("worktrees", "modules")
_GIT_STD_ADMIN_SUBDIRS: frozenset[str] = frozenset(
    {
        "objects",
        "refs",
        "reftable",
        "logs",
        "hooks",
        "info",
        "branches",
        "remotes",
        "worktrees",
        "modules",
        "rr-cache",
        "lfs",
        "rebase-apply",
        "rebase-merge",
        "sequencer",
    }
)
_GIT_REBASE_STATE_DIRS: tuple[str, ...] = (
    "rebase-merge",
    "sequencer",
)
_GIT_BARE_MARKER_NAMES: tuple[str, ...] = (
    "HEAD",
    "objects",
    "refs",
    "reftable",
    "config",
    "commondir",
    "gitdir",
    "config.worktree",
)
_GIT_BARE_MARKER_NAMES_CF: frozenset[str] = frozenset(n.casefold() for n in _GIT_BARE_MARKER_NAMES)
_GIT_ADMIN_LEAF_MARKERS: frozenset[str] = frozenset(
    {"HEAD", "config", "config.worktree", "commondir", "gitdir"}
)
_GIT_ADMIN_LEAF_MARKERS_CF: frozenset[str] = frozenset(m.casefold() for m in _GIT_ADMIN_LEAF_MARKERS)

_EMPTY_JSON_STUB_FILENAMES: frozenset[str] = frozenset(
    {
        "settings.json",
        "settings.local.json",
        ".claude.json",
        "opencode.json",
        "opencode.jsonc",
        "hooks.json",
        "mcp_config.json",
        "trust.json",
    }
)

# Narrowed macOS read-only system roots (deliberately excludes /opt/homebrew/etc,
# /opt/homebrew/var, /usr/local/etc, and /usr/local/var).
_MACOS_STATIC_RO_SUBPATHS: tuple[str, ...] = (
    "/bin",
    "/usr/bin",
    "/usr/lib",
    "/usr/share",
    "/System/Library",
    "/private/etc",
    "/private/var/select",
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app/Contents",
    "/opt/homebrew/bin",
    "/opt/homebrew/lib",
    "/opt/homebrew/Cellar",
    "/opt/homebrew/opt",
    "/opt/homebrew/Frameworks",
    "/opt/homebrew/share",
    "/usr/local/bin",
    "/usr/local/lib",
    "/usr/local/share",
)

_MACOS_STATIC_RO_LITERALS: tuple[str, ...] = (
    "/Library/Preferences/com.apple.dt.Xcode.plist",
)

# Non-xcrun macOS git/toolchain directories prepended ahead of /usr/bin.
_MACOS_NON_XCRUN_PREPEND_PATHS: tuple[str, ...] = (
    "/Library/Developer/CommandLineTools/usr/bin",
    "/opt/homebrew/bin",
)

_LINUX_STATIC_RO_ROOTS: tuple[str, ...] = (
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/sbin",
    "/etc",
)

# Linux kernel constants for prctl(2) and SO_PEERPIDFD.
_LINUX_SO_PEERPIDFD_FALLBACK = 77
_MACOS_SOL_LOCAL = 0
_MACOS_LOCAL_PEERCRED = 0x001
_MACOS_LOCAL_PEERPID = 0x002
_MACOS_XUCRED_SIZE = 76


# Pure-stdlib in-netns loopback-to-UDS init-shim executed inside Linux bwrap.
#
# Protocol:
#   argv[1]: JSON list of {"port": int, "uds_path": str}
#   argv[2]: "--"
#   argv[3:]: child_argv to execvpe after all loopback listeners are bound
#
# Invariants:
#   - Dedicated forked forwarder calls prctl(PR_SET_DUMPABLE, 0) and
#     prctl(PR_SET_PDEATHSIG, SIGTERM) before binding listeners.
#   - Forwarder redirects fds 0/1/2 to /dev/null so it never holds agent stdio
#     pipes open, then writes b"OK\n" to the ready pipe and closes it.
#   - Parent blocks on the ready pipe with a bounded timeout, closes it so zero
#     ready-pipe FDs leak, and replaces itself via os.execvpe.
_IN_NETNS_FORWARDER_SHIM = r"""
import ctypes
import json
import os
import selectors
import signal
import socket
import sys
import threading
import time

PR_SET_PDEATHSIG = 1
PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
READY_TIMEOUT_SECONDS = 10.0
MAX_ACTIVE_CONNECTIONS = 256


def _fail_child(w_fd, msg):
    if w_fd >= 0:
        try:
            os.write(w_fd, ("ERR:" + msg + "\n").encode("utf-8", errors="replace"))
        except OSError:
            pass
        try:
            os.close(w_fd)
        except OSError:
            pass
    os._exit(1)


def _run_forwarder(forwards, parent_pid, w_fd):
    try:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
        except OSError:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        libc.prctl.restype = ctypes.c_int

        if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            _fail_child(w_fd, "prctl_set_dumpable_failed")
        if libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
            _fail_child(w_fd, "prctl_verify_dumpable_failed")
        if libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGTERM), 0, 0, 0) != 0:
            _fail_child(w_fd, "prctl_set_pdeathsig_failed")
        if os.getppid() != parent_pid:
            os._exit(0)

        def _on_term(_signum, _frame):
            os._exit(0)

        signal.signal(signal.SIGTERM, _on_term)
        signal.signal(signal.SIGINT, signal.SIG_IGN)

        sel = selectors.DefaultSelector()
        listeners = []
        for entry in forwards:
            port = int(entry["port"])
            uds_path = str(entry["uds_path"])
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", port))
            srv.listen(128)
            srv.setblocking(False)
            os.set_inheritable(srv.fileno(), False)
            listeners.append(srv)
            sel.register(srv, selectors.EVENT_READ, data=uds_path)

        devnull = os.open(os.devnull, os.O_RDWR)
        try:
            for std_fd in (0, 1, 2):
                os.dup2(devnull, std_fd)
        finally:
            if devnull > 2:
                os.close(devnull)

        os.write(w_fd, b"OK\n")
        os.close(w_fd)
        w_fd = -1
    except BaseException as exc:
        _fail_child(w_fd, f"{type(exc).__name__}:{exc}")

    sem = threading.Semaphore(MAX_ACTIVE_CONNECTIONS)

    def _pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_connection(cli, uds_path):
        uds = None
        try:
            cli.setblocking(True)
            uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            uds.connect(uds_path)
            t_up = threading.Thread(target=_pump, args=(cli, uds), daemon=True)
            t_dn = threading.Thread(target=_pump, args=(uds, cli), daemon=True)
            t_up.start()
            t_dn.start()
            t_up.join()
            t_dn.join()
        except OSError:
            pass
        finally:
            try:
                cli.close()
            except OSError:
                pass
            if uds is not None:
                try:
                    uds.close()
                except OSError:
                    pass
            sem.release()

    try:
        while True:
            if os.getppid() != parent_pid:
                os._exit(0)
            for key, _ in sel.select(timeout=0.5):
                srv = key.fileobj
                uds_path = key.data
                while True:
                    try:
                        cli, _ = srv.accept()
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    if not sem.acquire(blocking=False):
                        try:
                            cli.close()
                        except OSError:
                            pass
                        continue
                    threading.Thread(
                        target=_handle_connection,
                        args=(cli, uds_path),
                        daemon=True,
                    ).start()
    finally:
        sel.close()
        for srv in listeners:
            try:
                srv.close()
            except OSError:
                pass
        os._exit(0)


def _main():
    if len(sys.argv) < 4 or sys.argv[2] != "--":
        sys.stderr.write("sandbox init-shim: invalid arguments\n")
        os._exit(2)
    forwards = json.loads(sys.argv[1])
    child_argv = sys.argv[3:]
    parent_pid = os.getpid()

    r_fd, w_fd = os.pipe()
    os.set_inheritable(r_fd, False)
    os.set_inheritable(w_fd, False)

    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        _run_forwarder(forwards, parent_pid, w_fd)
        os._exit(1)

    os.close(w_fd)
    sel = selectors.DefaultSelector()
    sel.register(r_fd, selectors.EVENT_READ)
    buf = bytearray()
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    timed_out = False
    try:
        while b"\n" not in buf and len(buf) < 4096:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            try:
                chunk = os.read(r_fd, 4096 - len(buf))
            except InterruptedError:
                continue
            if not chunk:
                break
            buf.extend(chunk)
    finally:
        sel.close()
        os.close(r_fd)

    if timed_out:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        sys.stderr.write("sandbox init-shim: timed out waiting for forwarder readiness\n")
        os._exit(1)

    line = bytes(buf).split(b"\n", 1)[0]
    if line != b"OK":
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        detail = line.decode("utf-8", errors="replace") or "eof"
        sys.stderr.write(f"sandbox init-shim: forwarder failed ({detail})\n")
        os._exit(1)

    os.execvpe(child_argv[0], child_argv, os.environ)


_main()
""".strip()


class SandboxRuntimeError(RuntimeError):
    """Typed refusal raised when Tier 2 OS sandboxing is unavailable or misconfigured."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        reason_code: str | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.reason_code = reason_code or code
        message = f"{code}: {detail}" if detail else code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SandboxAllowedEndpoint:
    """Typed network endpoint allowed across the OS sandbox boundary."""

    name: str
    transport: EndpointTransport
    uds_path: Path | None = None
    port: int | None = None
    host_uds_path: Path | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _ENDPOINT_NAME_RE.match(self.name):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"invalid sandbox endpoint name: {self.name!r}",
                reason_code="sandbox_spec_invalid",
            )
        if self.transport not in ("uds", "loopback_tcp"):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unsupported sandbox endpoint transport: {self.transport!r}",
                reason_code="sandbox_spec_invalid",
            )
        if self.transport == "uds":
            if self.uds_path is None and self.host_uds_path is None:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"uds endpoint {self.name!r} requires uds_path or host_uds_path",
                    reason_code="sandbox_spec_invalid",
                )
            if self.port is not None:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"uds endpoint {self.name!r} must not specify port",
                    reason_code="sandbox_spec_invalid",
                )
        else:
            if (
                isinstance(self.port, bool)
                or not isinstance(self.port, int)
                or not (1 <= self.port <= 65535)
            ):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"loopback_tcp endpoint {self.name!r} requires valid TCP port 1..65535",
                    reason_code="sandbox_spec_invalid",
                )
        for p in (self.uds_path, self.host_uds_path):
            if p is not None:
                _validate_path_value(p, f"endpoint {self.name!r} uds path")

    @property
    def effective_host_uds_path(self) -> Path | None:
        return self.host_uds_path if self.host_uds_path is not None else self.uds_path

    @property
    def sandbox_mount_uds_path(self) -> Path:
        return Path(SANDBOX_ENDPOINTS_MOUNT_DIR) / f"{self.name}.sock"


@dataclass(frozen=True, slots=True)
class SandboxProbeResult:
    """Result of probing host Tier 2 OS sandbox availability."""

    available: bool
    driver: SandboxDriver
    tier: SandboxTier
    reason_code: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "driver": self.driver,
            "tier": self.tier,
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class SandboxSpec:
    """Declarative filesystem and network containment specification."""

    workspace_rw: Path
    home_slot_data_rw: Path
    store_ro: Path
    session_dir_ro: Path
    tmp_rw: Path
    csk_home: Path
    harness: str
    workspace_isolation: WorkspaceIsolation = "ro_git_hooks"
    home_managed_ro_dirs: tuple[Path, ...] = ()
    home_managed_ro_files: tuple[Path, ...] = ()
    allowed_endpoints: tuple[SandboxAllowedEndpoint, ...] = ()
    extra_ro_paths: tuple[Path, ...] = ()
    user_home: Path | None = None


@dataclass(slots=True)
class _StubCoordinatorLease:
    """Holds a non-inheritable shared flock on ``active_lock_path`` for a stub scope."""

    scope_real: Path
    meta_lock_path: Path
    active_lock_path: Path
    state_path: Path
    active_fd: int | None
    released: bool = False
    other_active: bool = False
    require_baseline: bool = False

    def release_and_cleanup(
        self,
        *,
        after_release_under_meta_lock: Callable[[frozenset[str]], None] | None = None,
    ) -> None:
        if self.released:
            return
        self.released = True
        _release_stub_coordinator_lease(
            self,
            after_release_under_meta_lock=after_release_under_meta_lock,
        )


@dataclass(frozen=True, slots=True)
class PreparedSandboxCommand:
    """Compiled OS sandbox command ready for subprocess execution."""

    argv: list[str]
    env_overrides: dict[str, str]
    cleanup_paths: tuple[Path, ...] = ()
    driver: str = ""
    seatbelt_profile_path: Path | None = None
    endpoints_dir: Path | None = None
    ephemeral_mountpoints: tuple[Path, ...] = ()
    _stub_leases: tuple[_StubCoordinatorLease, ...] = ()
    _ws_git_root: Path | None = None
    _preexisting_nested_git: frozenset[str] = frozenset()
    _skipped_preexisting_dirs: frozenset[str] = frozenset()
    _ws_scan_start_ctime_ns: int = 0
    _case_insensitive_git: bool = False
    _quarantine_root_git: bool = False
    _tracked_gitdirs: frozenset[str] = frozenset()
    _tracked_admin_gitdirs: frozenset[str] = frozenset()
    _preexisting_git_state_dirs: frozenset[str] = frozenset()
    _preexisting_nested_git_inodes: tuple[tuple[str, int, int], ...] | None = None
    _preexisting_git_state_dir_inodes: tuple[tuple[str, int, int], ...] | None = None
    _relative_git_targets: frozenset[str] = frozenset()
    _preexisting_relative_git_target_inodes: tuple[tuple[str, int, int], ...] | None = None
    _preexisting_bare_marker_inodes: tuple[tuple[str, int, int], ...] | None = None

    def cleanup(self) -> None:
        """Remove any temporary host artifacts created while compiling this command."""
        cleanup_sandbox_command(self)


@dataclass(frozen=True, slots=True)
class UdsPeerIdentity:
    """Kernel-attested peer identity on a POSIX AF_UNIX socket."""

    uid: int
    gid: int | None = None
    pid: int | None = None
    pidfd_verified: bool = False


# ---------------------------------------------------------------------------
# Path Validation, Realpath Normalization & Cleanup Helpers
# ---------------------------------------------------------------------------


def _validate_path_value(path: Path, label: str) -> None:
    if not isinstance(path, Path):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must be a Path",
            reason_code="sandbox_spec_invalid",
        )
    raw = os.fspath(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} contains forbidden empty or control characters",
            reason_code="sandbox_spec_invalid",
        )


def _realpath_str(path: Path) -> str:
    resolved = os.path.realpath(os.fspath(path))
    if sys.platform == "darwin" and _fcntl is not None:
        cur = resolved
        tail_parts: list[str] = []
        while cur and not os.path.lexists(cur):
            parent, name = os.path.split(cur)
            if not parent or parent == cur:
                break
            if name:
                tail_parts.append(name)
            cur = parent
        if cur and os.path.lexists(cur):
            o_cloexec = getattr(os, "O_CLOEXEC", 0)
            o_nonblock = getattr(os, "O_NONBLOCK", 0)
            o_evtonly = 0x8000
            try:
                fd = os.open(cur, o_evtonly | o_cloexec)
            except OSError:
                try:
                    fd = os.open(cur, os.O_RDONLY | o_nonblock | o_cloexec)
                except OSError:
                    return resolved
            try:
                raw = _fcntl.fcntl(fd, 50, bytes(1024))  # F_GETPATH on macOS canonicalizes APFS case
                canon = raw.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
                if canon:
                    return os.path.join(canon, *reversed(tail_parts)) if tail_parts else canon
            except (OSError, ValueError):
                pass
            finally:
                os.close(fd)
    return resolved


def _resolve_user_home(spec: SandboxSpec) -> Path:
    base = spec.user_home if spec.user_home is not None else Path.home()
    _validate_path_value(base, "user_home")
    return Path(_realpath_str(base))


def _norm_ci_name(name: str, *, ci: bool) -> str:
    """Normalize a path segment or relative path for case/APFS NFD comparison."""
    if not ci:
        return name
    return unicodedata.normalize("NFD", name).casefold()


def _is_path_equal_or_under(
    candidate: Path,
    ancestor: Path,
    *,
    case_insensitive: bool = False,
) -> bool:
    if not case_insensitive:
        try:
            candidate.relative_to(ancestor)
            return True
        except ValueError:
            return False
    cand_parts = tuple(_norm_ci_name(p, ci=True) for p in candidate.parts)
    anc_parts = tuple(_norm_ci_name(p, ci=True) for p in ancestor.parts)
    if not anc_parts or len(cand_parts) < len(anc_parts):
        return False
    return cand_parts[: len(anc_parts)] == anc_parts


def _is_path_equal(a: Path, b: Path, *, case_insensitive: bool = False) -> bool:
    if not case_insensitive:
        return a == b
    return tuple(_norm_ci_name(p, ci=True) for p in a.parts) == tuple(
        _norm_ci_name(p, ci=True) for p in b.parts
    )


def _validate_spec(spec: SandboxSpec) -> None:
    if not isinstance(spec.harness, str) or not spec.harness.strip():
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "sandbox spec requires a non-empty harness name",
            reason_code="sandbox_spec_invalid",
        )
    if spec.workspace_isolation not in _VALID_WORKSPACE_ISOLATIONS:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unsupported workspace_isolation: {spec.workspace_isolation!r}",
            reason_code="sandbox_spec_invalid",
        )
    if spec.workspace_isolation == "clone_or_cow":
        raise SandboxRuntimeError(
            "containment_unavailable",
            "workspace_isolation='clone_or_cow' is not yet implemented; use 'ro_git_hooks'",
            reason_code="workspace_isolation_unsupported",
        )
    for label, p in (
        ("workspace_rw", spec.workspace_rw),
        ("home_slot_data_rw", spec.home_slot_data_rw),
        ("store_ro", spec.store_ro),
        ("session_dir_ro", spec.session_dir_ro),
        ("tmp_rw", spec.tmp_rw),
        ("csk_home", spec.csk_home),
    ):
        _validate_path_value(p, label)
    for p in spec.home_managed_ro_dirs:
        _validate_path_value(p, "home_managed_ro_dirs entry")
    for p in spec.home_managed_ro_files:
        _validate_path_value(p, "home_managed_ro_files entry")
    for p in spec.extra_ro_paths:
        _validate_path_value(p, "extra_ro_paths entry")

    seen_names: set[str] = set()
    seen_ports: set[int] = set()
    for ep in spec.allowed_endpoints:
        if not isinstance(ep, SandboxAllowedEndpoint):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "allowed_endpoints must contain SandboxAllowedEndpoint entries",
                reason_code="sandbox_spec_invalid",
            )
        if ep.name in seen_names:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"duplicate sandbox endpoint name: {ep.name!r}",
                reason_code="sandbox_spec_invalid",
            )
        seen_names.add(ep.name)
        if ep.transport == "loopback_tcp" and ep.port is not None:
            if ep.port in seen_ports:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"duplicate sandbox loopback_tcp port: {ep.port}",
                    reason_code="sandbox_spec_invalid",
                )
            seen_ports.add(ep.port)


def _assert_no_symlink_components(
    path: Path,
    *,
    base: Path | None = None,
    label: str = "sandbox path",
) -> None:
    """Reject ``path`` if it or any component below ``base`` is a symbolic link."""
    if os.path.islink(path):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must not be a symlink: {path}",
            reason_code="sandbox_spec_invalid",
        )
    if base is None:
        return
    try:
        rel = path.relative_to(base)
    except ValueError:
        try:
            rel = Path(os.path.abspath(os.fspath(path))).relative_to(Path(os.path.abspath(os.fspath(base))))
        except ValueError:
            return
    cur = base
    for part in rel.parts:
        cur = cur / part
        if os.path.islink(cur):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"{label} contains symlink component: {cur}",
                reason_code="sandbox_spec_invalid",
            )


def _validate_workspace_rw_safe(
    ws_real: Path,
    *,
    user_home_real: Path,
    csk_home_real: Path,
    store_ro_real: Path,
    session_ro_real: Path,
    case_insensitive: bool | None = None,
) -> None:
    """Fail closed when ``workspace_rw`` would expose host home, system roots, or curator state."""
    ci = (sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)
    if any(_is_path_equal(ws_real, Path(root), case_insensitive=ci) for root in _FORBIDDEN_WORKSPACE_EXACT_ROOTS) or any(
        _is_path_equal_or_under(ws_real, sys_root, case_insensitive=ci)
        or _is_path_equal_or_under(sys_root, ws_real, case_insensitive=ci)
        for sys_root in _FORBIDDEN_WORKSPACE_SUBTREE_ROOTS
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace_rw must not mount broad system or temporary root: {ws_real}",
            reason_code="sandbox_spec_invalid",
        )
    if _is_path_equal_or_under(user_home_real, ws_real, case_insensitive=ci):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace_rw must not equal or enclose host user home: {ws_real}",
            reason_code="sandbox_spec_invalid",
        )
    if _is_path_equal_or_under(csk_home_real, ws_real, case_insensitive=ci) or _is_path_equal_or_under(
        ws_real, csk_home_real, case_insensitive=ci
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace_rw must not overlap curator home: {ws_real}",
            reason_code="sandbox_spec_invalid",
        )
    for ro_label, ro_root in (("store_ro", store_ro_real), ("session_dir_ro", session_ro_real)):
        if _is_path_equal_or_under(ro_root, ws_real, case_insensitive=ci) or _is_path_equal_or_under(
            ws_real, ro_root, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace_rw must not overlap {ro_label}: {ws_real}",
                reason_code="sandbox_spec_invalid",
            )
    for _, rel_parts, _ in _USER_CREDENTIAL_DENY_SPECS:
        cred_path = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(ws_real, cred_path, case_insensitive=ci) or _is_path_equal_or_under(
            cred_path, ws_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace_rw must not overlap host credential path: {ws_real}",
                reason_code="sandbox_spec_invalid",
            )
    for rel_parts in _SENSITIVE_USER_LOCAL_SUBTREES:
        local_cred = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(ws_real, local_cred, case_insensitive=ci) or _is_path_equal_or_under(
            local_cred, ws_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace_rw must not overlap sensitive user local path: {ws_real}",
                reason_code="sandbox_spec_invalid",
            )
    if any(
        _is_path_equal(ws_real, p, case_insensitive=ci)
        for p in (user_home_real / ".local", user_home_real / ".local" / "share")
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace_rw must not mount broad user local root: {ws_real}",
            reason_code="sandbox_spec_invalid",
        )
    if any(part.casefold() == ".git" for part in ws_real.parts):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace_rw must not be equal to or inside a .git directory: {ws_real}",
            reason_code="sandbox_spec_invalid",
        )
    for anc in ws_real.parents:
        if anc.parent == anc:
            break
        try:
            is_bare_anc = _is_bare_git_repo_dir(anc, ignore_dotgit=True, case_insensitive=ci)
        except PermissionError:
            continue
        except SandboxRuntimeError as exc:
            cause = exc.__cause__
            if isinstance(cause, OSError) and cause.errno in (errno.EACCES, errno.EPERM):
                continue
            raise
        if is_bare_anc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace_rw must not be inside a bare Git repository or gitdir: {ws_real}",
                reason_code="sandbox_spec_invalid",
            )


def _validate_tmp_rw_safe(
    tmp_rw_real: Path,
    *,
    user_home_real: Path,
    csk_home_real: Path,
    store_ro_real: Path,
    session_ro_real: Path,
    ws_real: Path,
    home_rw_real: Path,
    case_insensitive: bool | None = None,
) -> None:
    """Fail closed when ``tmp_rw`` overlaps system roots, home, curator state, or sandbox mounts."""
    ci = (sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)
    if any(
        _is_path_equal(tmp_rw_real, Path(root), case_insensitive=ci) for root in _FORBIDDEN_WORKSPACE_EXACT_ROOTS
    ) or any(
        _is_path_equal_or_under(tmp_rw_real, sys_root, case_insensitive=ci)
        or _is_path_equal_or_under(sys_root, tmp_rw_real, case_insensitive=ci)
        for sys_root in _FORBIDDEN_WORKSPACE_SUBTREE_ROOTS
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"tmp_rw must not mount broad system or temporary root: {tmp_rw_real}",
            reason_code="sandbox_spec_invalid",
        )
    if _is_path_equal_or_under(user_home_real, tmp_rw_real, case_insensitive=ci):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"tmp_rw must not equal or enclose host user home: {tmp_rw_real}",
            reason_code="sandbox_spec_invalid",
        )
    for label, other in (
        ("csk_home", csk_home_real),
        ("store_ro", store_ro_real),
        ("session_dir_ro", session_ro_real),
        ("workspace_rw", ws_real),
        ("home_slot_data_rw", home_rw_real),
    ):
        if _is_path_equal_or_under(other, tmp_rw_real, case_insensitive=ci) or _is_path_equal_or_under(
            tmp_rw_real, other, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"tmp_rw must not overlap {label}: {tmp_rw_real}",
                reason_code="sandbox_spec_invalid",
            )
    for _, rel_parts, _ in _USER_CREDENTIAL_DENY_SPECS:
        cred_path = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(tmp_rw_real, cred_path, case_insensitive=ci) or _is_path_equal_or_under(
            cred_path, tmp_rw_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"tmp_rw must not overlap host credential path: {tmp_rw_real}",
                reason_code="sandbox_spec_invalid",
            )
    for rel_parts in _SENSITIVE_USER_LOCAL_SUBTREES:
        local_cred = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(tmp_rw_real, local_cred, case_insensitive=ci) or _is_path_equal_or_under(
            local_cred, tmp_rw_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"tmp_rw must not overlap sensitive user local path: {tmp_rw_real}",
                reason_code="sandbox_spec_invalid",
            )
    if any(
        _is_path_equal(tmp_rw_real, p, case_insensitive=ci)
        for p in (user_home_real / ".local", user_home_real / ".local" / "share")
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"tmp_rw must not mount broad user local root: {tmp_rw_real}",
            reason_code="sandbox_spec_invalid",
        )


def _validate_home_slot_data_rw_safe(
    home_rw_real: Path,
    *,
    user_home_real: Path,
    csk_home_real: Path,
    store_ro_real: Path,
    session_ro_real: Path,
    ws_real: Path,
    tmp_rw_real: Path,
    case_insensitive: bool | None = None,
) -> None:
    """Fail closed when ``home_slot_data_rw`` overlaps system roots, curator state, host credentials, or other mounts."""
    ci = (sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)
    if any(
        _is_path_equal(home_rw_real, Path(root), case_insensitive=ci) for root in _FORBIDDEN_WORKSPACE_EXACT_ROOTS
    ) or any(
        _is_path_equal_or_under(home_rw_real, sys_root, case_insensitive=ci)
        or _is_path_equal_or_under(sys_root, home_rw_real, case_insensitive=ci)
        for sys_root in _FORBIDDEN_WORKSPACE_SUBTREE_ROOTS
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"home_slot_data_rw must not mount broad system or temporary root: {home_rw_real}",
            reason_code="sandbox_spec_invalid",
        )
    if _is_path_equal_or_under(user_home_real, home_rw_real, case_insensitive=ci):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"home_slot_data_rw must not equal or enclose host user home: {home_rw_real}",
            reason_code="sandbox_spec_invalid",
        )
    if _is_path_equal_or_under(csk_home_real, home_rw_real, case_insensitive=ci):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"home_slot_data_rw must not equal or enclose curator home: {home_rw_real}",
            reason_code="sandbox_spec_invalid",
        )
    if any(
        _is_path_equal(home_rw_real, p, case_insensitive=ci)
        for p in (user_home_real / ".local", user_home_real / ".local" / "share")
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"home_slot_data_rw must not mount broad user local directory: {home_rw_real}",
            reason_code="sandbox_spec_invalid",
        )
    for label, other in (
        ("store_ro", store_ro_real),
        ("session_dir_ro", session_ro_real),
        ("workspace_rw", ws_real),
        ("tmp_rw", tmp_rw_real),
    ):
        if _is_path_equal_or_under(other, home_rw_real, case_insensitive=ci) or _is_path_equal_or_under(
            home_rw_real, other, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"home_slot_data_rw must not overlap {label}: {home_rw_real}",
                reason_code="sandbox_spec_invalid",
            )
    for _, rel_parts, _ in _USER_CREDENTIAL_DENY_SPECS:
        cred_path = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(home_rw_real, cred_path, case_insensitive=ci) or _is_path_equal_or_under(
            cred_path, home_rw_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"home_slot_data_rw must not overlap host credential path: {home_rw_real}",
                reason_code="sandbox_spec_invalid",
            )
    for rel_parts in _SENSITIVE_USER_LOCAL_SUBTREES:
        local_cred = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(home_rw_real, local_cred, case_insensitive=ci) or _is_path_equal_or_under(
            local_cred, home_rw_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"home_slot_data_rw must not overlap sensitive user local path: {home_rw_real}",
                reason_code="sandbox_spec_invalid",
            )
    for _, rel_parts, _ in _CURATOR_SENSITIVE_SUBTREES:
        sub_path = csk_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(home_rw_real, sub_path, case_insensitive=ci) or _is_path_equal_or_under(
            sub_path, home_rw_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"home_slot_data_rw must not overlap sensitive curator state: {home_rw_real}",
                reason_code="sandbox_spec_invalid",
            )


def _validate_extra_ro_path_safe(
    candidate_real: Path,
    *,
    user_home_real: Path,
    csk_home_real: Path,
    store_ro_real: Path | None = None,
    session_ro_real: Path | None = None,
    case_insensitive: bool | None = None,
) -> None:
    """Refuse extra_ro_paths that would mount '/', '/tmp', '/run', host $HOME, csk_home, or credential trees."""
    ci = (sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)
    if (
        any(_is_path_equal(candidate_real, Path(root), case_insensitive=ci) for root in _FORBIDDEN_WORKSPACE_EXACT_ROOTS)
        or any(
            _is_path_equal_or_under(candidate_real, sys_root, case_insensitive=ci)
            or _is_path_equal_or_under(sys_root, candidate_real, case_insensitive=ci)
            for sys_root in _FORBIDDEN_EXTRA_RO_SUBTREE_ROOTS
        )
        or _is_path_equal(candidate_real, user_home_real, case_insensitive=ci)
        or _is_path_equal(candidate_real, csk_home_real, case_insensitive=ci)
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"extra_ro_paths must not mount broad or sensitive root: {candidate_real}",
            reason_code="sandbox_spec_invalid",
        )
    # Refuse mounting any ancestor of user_home or csk_home (e.g., /home or /Users).
    if _is_path_equal_or_under(user_home_real, candidate_real, case_insensitive=ci) or _is_path_equal_or_under(
        csk_home_real, candidate_real, case_insensitive=ci
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"extra_ro_paths must not cover host home or curator home: {candidate_real}",
            reason_code="sandbox_spec_invalid",
        )
    if any(
        _is_path_equal(candidate_real, p, case_insensitive=ci)
        for p in (user_home_real / ".local", user_home_real / ".local" / "share")
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"extra_ro_paths must not mount broad user local directory: {candidate_real}",
            reason_code="sandbox_spec_invalid",
        )
    # Refuse mounting any credential tree or sensitive curator subtree.
    for _, rel_parts, _ in _USER_CREDENTIAL_DENY_SPECS:
        cred_path = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, cred_path, case_insensitive=ci) or _is_path_equal_or_under(
            cred_path, candidate_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"extra_ro_paths must not expose credential path: {candidate_real}",
                reason_code="sandbox_spec_invalid",
            )
    for rel_parts in _SENSITIVE_USER_LOCAL_SUBTREES:
        local_cred = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, local_cred, case_insensitive=ci) or _is_path_equal_or_under(
            local_cred, candidate_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"extra_ro_paths must not expose sensitive user local path: {candidate_real}",
                reason_code="sandbox_spec_invalid",
            )
    for _, rel_parts, _ in _CURATOR_SENSITIVE_SUBTREES:
        sub_path = csk_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, sub_path, case_insensitive=ci) or _is_path_equal_or_under(
            sub_path, candidate_real, case_insensitive=ci
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"extra_ro_paths must not expose curator state path: {candidate_real}",
                reason_code="sandbox_spec_invalid",
            )
    if _is_path_equal_or_under(candidate_real, csk_home_real, case_insensitive=ci):
        allowed_csk_subtrees: list[Path] = [csk_home_real / "environments" / "commands"]
        if store_ro_real is not None:
            allowed_csk_subtrees.append(store_ro_real)
        if session_ro_real is not None:
            allowed_csk_subtrees.append(session_ro_real)
        if not any(
            _is_path_equal_or_under(candidate_real, ok, case_insensitive=ci) for ok in allowed_csk_subtrees
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"extra_ro_paths must not expose curator internal path: {candidate_real}",
                reason_code="sandbox_spec_invalid",
            )


def _collect_intermediate_ancestors(
    targets: Sequence[Path],
    *,
    root_real: Path,
    case_insensitive: bool = False,
) -> list[Path]:
    """Return deduplicated strict ancestor directories between ``root_real`` and each target."""
    ancestors: dict[str, Path] = {}
    root_parts_norm = (
        tuple(_norm_ci_name(p, ci=True) for p in root_real.parts)
        if case_insensitive
        else ()
    )
    for target in targets:
        if case_insensitive:
            target_parts_norm = tuple(_norm_ci_name(p, ci=True) for p in target.parts)
            if (
                not root_parts_norm
                or len(target_parts_norm) <= len(root_parts_norm) + 1
                or target_parts_norm[: len(root_parts_norm)] != root_parts_norm
            ):
                continue
            rel_parts = target.parts[len(root_real.parts) : -1]
        else:
            try:
                rel = target.relative_to(root_real)
            except ValueError:
                continue
            if len(rel.parts) <= 1:
                continue
            rel_parts = rel.parts[:-1]
        cur = root_real
        for part in rel_parts:
            cur = cur / part
            ancestors.setdefault(_norm_ci_name(str(cur), ci=case_insensitive), cur)
    return sorted(ancestors.values(), key=lambda p: (len(p.parts), str(p)))


def _resolve_git_pointer_target(
    raw_base: Path,
    raw_target: str,
    *,
    ws_real: Path,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
    label: str = "workspace git pointer target",
    allow_ws_root: bool = False,
) -> Path | None:
    """Resolve a git ``gitdir``/``commondir`` target without collapsing ``..`` over symlinks."""
    if not raw_target or "\x00" in raw_target or "\n" in raw_target or "\r" in raw_target:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"invalid {label}",
            reason_code="sandbox_spec_invalid",
        )
    raw_path = Path(raw_target)
    if raw_path.is_absolute():
        cur = Path(raw_path.anchor)
        parts = raw_path.parts[1:]
    else:
        cur = raw_base
        parts = raw_path.parts
    seen_non_dotdot = False
    for part in parts:
        if not part or part == ".":
            continue
        if part == "..":
            if seen_non_dotdot:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"{label} must not contain '..' after path component",
                    reason_code="sandbox_spec_invalid",
                )
            cur = cur.parent
            continue
        seen_non_dotdot = True
        cur = cur / part
        if os.path.islink(cur):
            if (
                sys.platform == "darwin"
                and len(cur.parts) == 2
                and part in {"tmp", "var", "etc"}
                and not _is_path_equal_or_under(cur, ws_real)
            ):
                cur = Path(_realpath_str(cur))
                continue
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"{label} traverses symlink component: {cur}",
                reason_code="sandbox_spec_invalid",
            )
    target_real = Path(_realpath_str(cur))
    if _is_path_equal_or_under(ws_real, target_real) and not (allow_ws_root and target_real == ws_real):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must not point to workspace root or its ancestor: {target_real}",
            reason_code="sandbox_spec_invalid",
        )
    for rw_label, rw_root in (
        ("home_slot_data_rw", home_rw_real),
        ("tmp_rw", tmp_rw_real),
    ):
        if rw_root is not None and (
            _is_path_equal_or_under(target_real, rw_root)
            or _is_path_equal_or_under(rw_root, target_real)
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"{label} must not target sandbox-writable {rw_label}: {target_real}",
                reason_code="sandbox_spec_invalid",
            )
    if _is_path_equal_or_under(target_real, ws_real):
        _assert_no_symlink_components(target_real, base=ws_real, label=label)
        return target_real
    return None


def _lstat_or_none_enoent(path: Path, *, label: str) -> os.stat_result | None:
    """Return ``os.lstat(path)``, or ``None`` strictly on ``ENOENT``/``ENOTDIR`` (failing closed on ``EACCES``/``EPERM``)."""
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unable to stat {label} {path}: {exc}",
            reason_code="sandbox_spec_invalid",
        ) from exc


def _read_small_git_pointer_file(
    path: Path,
    label: str,
    *,
    dir_fd: int | None = None,
    entry_name: str | None = None,
) -> str | None:
    if dir_fd is not None and entry_name is not None:
        try:
            pre_st: os.stat_result | None = os.lstat(entry_name, dir_fd=dir_fd)
        except (FileNotFoundError, NotADirectoryError):
            pre_st = None
        except OSError as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unable to stat {label} {path}: {exc}",
                reason_code="sandbox_spec_invalid",
            ) from exc
    else:
        pre_st = _lstat_or_none_enoent(path, label=label)
    if pre_st is None:
        return None
    if stat.S_ISLNK(pre_st.st_mode):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must not be a symlink: {path}",
            reason_code="sandbox_spec_invalid",
        )
    if stat.S_ISDIR(pre_st.st_mode):
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = (
            os.open(entry_name, flags, dir_fd=dir_fd)
            if dir_fd is not None and entry_name is not None
            else os.open(path, flags)
        )
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unable to read {label} {path}: {exc}",
            reason_code="sandbox_spec_invalid",
        ) from exc
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            return None
        if not stat.S_ISREG(st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"{label} has unsupported file type",
                reason_code="sandbox_spec_invalid",
            )
        chunks: list[bytes] = []
        total = 0
        while total <= 4096:
            chunk = os.read(fd, 4097 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > 4096:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} exceeds maximum pointer file size (4096 bytes): {path}",
            reason_code="sandbox_spec_invalid",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} is not valid UTF-8: {path}",
            reason_code="sandbox_spec_invalid",
        ) from exc
    trimmed = text.rstrip("\r\n")
    if "\n" in trimmed or "\r" in trimmed:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must be a single line: {path}",
            reason_code="sandbox_spec_invalid",
        )
    return trimmed if trimmed else None


def _has_valid_gitdir_pointer_text(first_line: str | None) -> bool:
    """Return True if ``first_line`` is a well-formed ``gitdir: <target>`` line."""
    if first_line is None:
        return False
    if not first_line.startswith("gitdir: "):
        return False
    raw_target = first_line[8:]
    return bool(raw_target) and raw_target == raw_target.strip()


def _parse_gitdir_with_external(
    git_file: Path,
    ws_real: Path,
    *,
    base_dir: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> tuple[Path | None, Path | None]:
    """Return ``(in_ws_gitdir, external_gitdir)`` for a gitfile pointer, rejecting unsafe targets."""
    first_line = _read_small_git_pointer_file(git_file, "workspace .git")
    if first_line is None:
        return None, None
    if not first_line.startswith("gitdir: "):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace .git has malformed gitdir prefix: {git_file}",
            reason_code="sandbox_spec_invalid",
        )
    raw_target = first_line[8:]
    if not raw_target or raw_target != raw_target.strip():
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace .git gitdir target has ambiguous whitespace: {git_file}",
            reason_code="sandbox_spec_invalid",
        )
    resolve_base = base_dir if base_dir is not None else Path(_realpath_str(git_file.parent))
    in_ws = _resolve_git_pointer_target(
        resolve_base,
        raw_target,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        label="workspace gitdir target",
    )
    if in_ws is not None:
        return in_ws, None
    raw_p = Path(raw_target)
    ext_cand = Path(_realpath_str(raw_p if raw_p.is_absolute() else (resolve_base / raw_p)))
    ext_st = _lstat_or_none_enoent(ext_cand, label="external workspace gitdir")
    if ext_st is not None and stat.S_ISDIR(ext_st.st_mode):
        return None, ext_cand
    return None, None


def _parse_in_workspace_gitdir(
    git_file: Path,
    ws_real: Path,
    *,
    base_dir: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> Path | None:
    """If ``git_file`` is a gitfile pointing inside ``ws_real``, return that target directory."""
    in_ws, _ext = _parse_gitdir_with_external(
        git_file,
        ws_real,
        base_dir=base_dir,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    return in_ws


def _parse_commondir_with_external(
    commondir_file: Path,
    git_dir: Path,
    ws_real: Path,
    *,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> tuple[Path | None, Path | None]:
    """Return ``(in_ws_commondir, external_commondir)`` for a ``commondir`` pointer file."""
    raw_target = _read_small_git_pointer_file(commondir_file, "workspace .git/commondir")
    if raw_target is None:
        return None, None
    if raw_target != raw_target.strip():
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace .git/commondir has ambiguous whitespace: {commondir_file}",
            reason_code="sandbox_spec_invalid",
        )
    if raw_target == ".":
        return None, None
    in_ws = _resolve_git_pointer_target(
        git_dir,
        raw_target,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        label="workspace commondir target",
    )
    if in_ws is not None:
        return (None, None) if in_ws == git_dir else (in_ws, None)
    raw_p = Path(raw_target)
    ext_cand = Path(_realpath_str(raw_p if raw_p.is_absolute() else (git_dir / raw_p)))
    if ext_cand == git_dir:
        return None, None
    ext_st = _lstat_or_none_enoent(ext_cand, label="external workspace commondir")
    if ext_st is not None and stat.S_ISDIR(ext_st.st_mode):
        return None, ext_cand
    return None, None


def _parse_in_workspace_commondir(
    commondir_file: Path,
    git_dir: Path,
    ws_real: Path,
    *,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> Path | None:
    """If ``commondir_file`` points inside ``ws_real`` (outside ``git_dir``), return that target."""
    in_ws, _ext = _parse_commondir_with_external(
        commondir_file,
        git_dir,
        ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    return in_ws


# Each administrative directory is listed once. Configuration evaluation
# still carries every effective worktree and Git directory root.
_GitAdminRoot = tuple[Path, int, tuple[Path, ...], bool]


def _collect_external_gitdir_configs(
    ext_gitdir: Path,
    ws_real: Path,
    *,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
    start_depth: int = 1,
    visited_ext_out: set[Path],
    admin_roots: list[_GitAdminRoot],
    case_insensitive: bool | None = None,
) -> tuple[
    list[tuple[Path, int, tuple[Path, ...], tuple[Path, ...], bool]],
    list[tuple[Path, int, tuple[Path, ...], Path, bool, tuple[Path, ...]]],
]:
    """Follow an external linked-worktree ``gitdir`` + ``commondir`` chain to collect configs to scan.

    Returns ``(in_ws_boomerang_gitdirs_with_context, external_config_files_with_context)``,
    propagating ancestor external ``gitdir`` roots across ``commondir`` hops.
    """
    in_ws_dirs: list[tuple[Path, int, tuple[Path, ...], tuple[Path, ...], bool]] = []
    ext_configs: list[tuple[Path, int, tuple[Path, ...], Path, bool, tuple[Path, ...]]] = []
    seen_ext: set[str] = set()
    queue: list[tuple[Path, int, tuple[Path, ...], tuple[Path, ...]]] = [
        (ext_gitdir, start_depth, (), ())
    ]
    while queue:
        cur_gd, depth, inherited_wts, inherited_gds = queue.pop(0)
        if depth > MAX_GITDIR_CHAIN:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"external workspace gitdir chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {cur_gd}",
                reason_code="sandbox_spec_invalid",
            )
        cur_str = str(cur_gd)
        if cur_str in seen_ext:
            continue
        seen_ext.add(cur_str)
        cur_st = _lstat_or_none_enoent(cur_gd, label="external workspace gitdir")
        if cur_st is not None:
            if stat.S_ISLNK(cur_st.st_mode) or not stat.S_ISDIR(cur_st.st_mode):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    "external workspace gitdir must be a directory",
                    reason_code="sandbox_spec_invalid",
                )
            _validate_child_gitdir(cur_gd, ws_real)
        gd_core_wts, gd_is_bare = _resolve_gitdir_core_worktree_info_all(
            cur_gd,
            ws_real,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
        )
        backlink_wt = _resolve_worktree_backlink_root(
            cur_gd,
            ws_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
        )
        enclosing = cur_gd.parent if _is_git_entry_name(cur_gd.name, case_insensitive=case_insensitive) else None
        eff_ext_wts = _worktree_root_union(*inherited_wts, *gd_core_wts, backlink_wt, enclosing)
        eff_ext_gds = _worktree_root_union(*inherited_gds, cur_gd)
        for cfg_name in ("config", "config.worktree"):
            cfg_p = cur_gd / cfg_name
            cfg_st = _lstat_or_none_enoent(cfg_p, label=f"external gitdir {cfg_name}")
            if cfg_st is not None and not stat.S_ISDIR(cfg_st.st_mode):
                ext_configs.append((cfg_p, depth, eff_ext_wts, cur_gd, gd_is_bare, eff_ext_gds))
        in_ws_cd, ext_cd = _parse_commondir_with_external(
            cur_gd / "commondir",
            cur_gd,
            ws_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
        )
        if cur_gd not in visited_ext_out:
            visited_ext_out.add(cur_gd)
            sources = _worktree_root_union(cur_gd, in_ws_cd, ext_cd)
            admin_roots.append((cur_gd, depth, sources, gd_is_bare))
        if in_ws_cd is not None:
            if depth + 1 > MAX_GITDIR_CHAIN:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"external workspace gitdir chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {in_ws_cd}",
                    reason_code="sandbox_spec_invalid",
                )
            in_ws_dirs.append((in_ws_cd, depth + 1, eff_ext_wts, eff_ext_gds, gd_is_bare))
        elif ext_cd is not None:
            queue.append((ext_cd, depth + 1, eff_ext_wts, eff_ext_gds))
    return in_ws_dirs, ext_configs


def _is_git_entry_name(name: str, *, case_insensitive: bool | None = None) -> bool:
    ci = (sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)
    return name.lower() == ".git" if ci else name == ".git"


def _fd_mnt_id_linux(fd: int) -> int | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def _read_bounded_regular_file(path: Path, *, max_bytes: int, label: str) -> bytes | None:
    """Open ``path`` non-blocking with ``O_NOFOLLOW`` and read up to ``max_bytes``."""
    pre_st = _lstat_or_none_enoent(path, label=label)
    if pre_st is None:
        return None
    if stat.S_ISLNK(pre_st.st_mode):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must not be a symlink: {path}",
            reason_code="sandbox_spec_invalid",
        )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unable to read {label} {path}: {exc}",
            reason_code="sandbox_spec_invalid",
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"{label} must be a regular file: {path}",
                reason_code="sandbox_spec_invalid",
            )
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} exceeds maximum safe size ({max_bytes} bytes): {path}",
            reason_code="sandbox_spec_invalid",
        )
    return raw


# Section and variable names fold to lowercase. Quoted subsection names retain case.
_GitConfigEntry = tuple[str, str | None, str, str]
_GIT_SECTION_RE = re.compile(
    r'\[([A-Za-z0-9-]+)(?:\.([A-Za-z0-9.-]+)|[ \t]+"((?:[^"\\\n]|\\[^\n])*)")?\]'
)
_GIT_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")


def _iter_git_config_entries(
    raw: bytes,
    *,
    label: str,
    path: Path,
) -> list[_GitConfigEntry]:
    """Lex Git config syntax (BOM, inline section+key, ``\\`` continuations, quoted spaces)."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} is not valid UTF-8: {path}",
            reason_code="sandbox_spec_invalid",
        ) from exc
    if text.startswith("\ufeff"):
        text = text[1:]

    def malformed() -> SandboxRuntimeError:
        return SandboxRuntimeError(
            "sandbox_spec_invalid", f"invalid {label} syntax in {path}",
            reason_code="sandbox_spec_invalid",
        )

    if "\x00" in text:
        raise malformed()
    entries: list[_GitConfigEntry] = []
    n = len(text)
    i = 0
    current_section = ""
    subsection: str | None = None

    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch in ("#", ";"):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "[":
            header = _GIT_SECTION_RE.match(text, i)
            if header is None:
                raise malformed()
            current_section = header[1].lower()
            subsection = None
            if header[2] is not None:
                subsection = header[2].lower()
            elif header[3] is not None:
                subsection = re.sub(r"\\(.)", r"\1", header[3])
            i = header.end()
            continue

        # Parse variable key name (strictly ASCII [A-Za-z][A-Za-z0-9-]*).
        key_match = _GIT_KEY_RE.match(text, i)
        if key_match is None or not current_section:
            raise malformed()
        key = key_match[0].lower()
        i = key_match.end()
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i >= n or text[i] == "\n":
            if i < n:
                i += 1
            # A valueless boolean is true, whereas an explicit empty value is false.
            entries.append((current_section, subsection, key, "true"))
            continue
        if text[i] == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                entries.append((current_section, subsection, key, "true"))
                continue
            raise malformed()
        if text[i] != "=":
            raise malformed()
        i += 1  # consume '='

        # Skip leading unquoted whitespace before value.
        while i < n and text[i] in (" ", "\t", "\r"):
            i += 1

        # Parse value preserving quoted whitespace and folding backslash-newline continuations.
        val_chars: list[str] = []
        last_significant_len = 0
        in_quotes = False
        while i < n:
            vc = text[i]
            if vc == "\\":
                if text.startswith("\\\n", i) or text.startswith("\\\r\n", i):
                    last_significant_len = len(val_chars)
                    i += 2 if text[i + 1] == "\n" else 3
                    if i == n:
                        raise malformed()
                    continue
                escapes = {"n": "\n", "t": "\t", "b": "\b", "\\": "\\", '"': '"'}
                if i + 1 >= n or text[i + 1] not in escapes:
                    raise malformed()
                val_chars.append(escapes[text[i + 1]])
                last_significant_len = len(val_chars)
                i += 2
                continue
            if vc == '"':
                in_quotes = not in_quotes
                last_significant_len = len(val_chars)
                i += 1
                continue
            if not in_quotes:
                if vc == "\n":
                    i += 1
                    break
                if vc in ("#", ";"):
                    while i < n and text[i] != "\n":
                        i += 1
                    break
                if vc in (" ", "\t", "\r") and not val_chars:
                    i += 1
                    continue
                val_chars.append(vc)
                if vc not in (" ", "\t", "\r"):
                    last_significant_len = len(val_chars)
                i += 1
                continue
            # Inside double quotes: keep whitespace verbatim.
            if vc == "\n":
                raise malformed()
            val_chars.append(vc)
            last_significant_len = len(val_chars)
            i += 1

        if in_quotes:
            raise malformed()
        parsed_val = "".join(val_chars[:last_significant_len])
        entries.append((current_section, subsection, key, parsed_val))

    return entries


def _resolve_git_config_path_value(
    raw_val: str,
    *,
    relative_base: Path,
    ws_real: Path,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
    label: str,
    return_external: bool = False,
) -> tuple[Path | None, Path | None]:
    """Resolve a Git config path value including ``~/`` expansion; fail closed on ``~user/``.

    Returns ``(in_ws_target, external_regular_target)``.
    """
    if not raw_val:
        return None, None
    if raw_val.startswith("~/"):
        eff_home = (
            user_home_real
            if user_home_real is not None
            else Path(_realpath_str(Path.home()))
        )
        rest = raw_val[2:].lstrip("/")
        if not rest:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"{label} must not target user home root directly",
                reason_code="sandbox_spec_invalid",
            )
        in_ws = _resolve_git_pointer_target(
            eff_home,
            rest,
            ws_real=ws_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
            label=label,
        )
        if in_ws is not None or not return_external:
            return in_ws, None
        ext_cand = Path(_realpath_str(eff_home / rest))
        return None, ext_cand if (os.path.lexists(ext_cand) and ext_cand.is_file() and not os.path.islink(ext_cand)) else None
    if raw_val.startswith("~"):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} uses unsupported tilde user expansion",
            reason_code="sandbox_spec_invalid",
        )
    in_ws = _resolve_git_pointer_target(
        relative_base,
        raw_val,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        label=label,
    )
    if in_ws is not None or not return_external:
        return in_ws, None
    raw_p = Path(raw_val)
    ext_cand = Path(_realpath_str(raw_p if raw_p.is_absolute() else (relative_base / raw_p)))
    return None, ext_cand if (os.path.lexists(ext_cand) and ext_cand.is_file() and not os.path.islink(ext_cand)) else None


_GIT_SAFE_KEYS_NO_SUBSECTION: dict[str, frozenset[str]] = {
    "advice": frozenset(
        {
            "addemptypathspec",
            "addembeddedrepo",
            "addignoredfile",
            "amworkdirs",
            "commitbeforemerge",
            "detachedhead",
            "diverging",
            "forcecreatedbranch",
            "graftfiledeprecated",
            "ignoredhook",
            "implicitidentity",
            "mergeconflict",
            "nestedtag",
            "objectnamewarning",
            "pushalreadyexists",
            "pushfetchfirst",
            "pushneedsforce",
            "pushnonffcurrent",
            "pushnonffmatching",
            "pushrefneedupdate",
            "pushunqualifiedrefname",
            "pushupdaterejected",
            "resetnorefresh",
            "resolveconflict",
            "rmhints",
            "setupstreamfailure",
            "skippedcherrypicks",
            "statusaheadbehind",
            "statushints",
            "statusuoption",
            "submodulesnotupdated",
            "suggestdetachedhead",
            "updatesparsepath",
            "waitingforeditor",
            "worktreeaddorphan",
        }
    ),
    "am": frozenset({"keepcr", "threeway"}),
    "apply": frozenset({"ignorespacechange", "whitespace"}),
    "blame": frozenset(
        {
            "blankboundary",
            "coloring",
            "date",
            "markignoredlines",
            "markunblamablelines",
            "showemail",
            "showroot",
        }
    ),
    "branch": frozenset({"autosetupmerge", "autosetuprebase", "sort"}),
    "bundle": frozenset({"heuristic", "mode", "version"}),
    "checkout": frozenset({"defaultremote", "guess", "thresholdforparallelism", "workers"}),
    "color": frozenset(
        {
            "advice",
            "branch",
            "decorate",
            "diff",
            "grep",
            "interactive",
            "pager",
            "push",
            "remote",
            "showbranch",
            "status",
            "transport",
            "ui",
        }
    ),
    "column": frozenset({"branch", "clean", "status", "tag", "ui"}),
    "commit": frozenset({"cleanup", "gpgsign", "status", "verbose"}),
    "core": frozenset(
        {
            "abbrev",
            "autocrlf",
            "bare",
            "bigfilethreshold",
            "checkstat",
            "commentchar",
            "commentstring",
            "commitgraph",
            "compression",
            "createobject",
            "deltabasecachelimit",
            "eol",
            "filemode",
            "fscache",
            "fsync",
            "fsyncmethod",
            "fsyncobjectfiles",
            "hidedotfiles",
            "ignorecase",
            "ignorestat",
            "logallrefupdates",
            "longpaths",
            "loosecompression",
            "multipackindex",
            "packedgitlimit",
            "packedgitwindowsize",
            "precomposeunicode",
            "preloadindex",
            "quotepath",
            "repositoryformatversion",
            "safecrlf",
            "splitindex",
            "trustctime",
            "untrackedcache",
            "warnambiguousrefs",
            "whitespace",
            "worktree",
        }
    ),
    "diff": frozenset(
        {
            "algorithm",
            "autorefreshindex",
            "colormoved",
            "colormovedws",
            "context",
            "dirstat",
            "dstprefix",
            "ignoresubmodules",
            "indentheuristic",
            "interhunkcontext",
            "mnemonicprefix",
            "noprefix",
            "relative",
            "renamelimit",
            "renames",
            "srcprefix",
            "statcount",
            "statgraphwidth",
            "statnamewidth",
            "statwidth",
            "submodule",
            "suppressblankempty",
            "wordregex",
            "wserrorhighlight",
        }
    ),
    "extensions": frozenset(
        {
            "objectformat",
            "partialclone",
            "preciousobjects",
            "refstorage",
            "relativeworktrees",
            "worktreeconfig",
        }
    ),
    "fetch": frozenset(
        {
            "all",
            "negotiationalgorithm",
            "output",
            "parallel",
            "prune",
            "prunetags",
            "recursesubmodules",
            "showforcedupdates",
            "unpacklimit",
            "writecommitgraph",
        }
    ),
    "format": frozenset(
        {
            "coverfromdescription",
            "coverletter",
            "encodeemailheaders",
            "filenamemaxlength",
            "from",
            "noprefix",
            "numbered",
            "pretty",
            "signature",
            "signoff",
            "subjectprefix",
            "thread",
            "useautobase",
        }
    ),
    "gc": frozenset(
        {
            "aggressive",
            "aggressivedepth",
            "aggressivewindow",
            "auto",
            "autodetach",
            "autopacklimit",
            "bigpackthreshold",
            "cruftpacks",
            "logexpiry",
            "packrefs",
            "pruneexpire",
            "reflogexpire",
            "reflogexpireunreachable",
            "rerereresolved",
            "rerereunresolved",
            "worktreepruneexpire",
            "writecommitgraph",
        }
    ),
    "grep": frozenset(
        {
            "column",
            "extendedregexp",
            "fallbacktonoindex",
            "fullname",
            "linenumber",
            "patterntype",
            "threads",
        }
    ),
    "http": frozenset(
        {
            "lowspeedlimit",
            "lowspeedtime",
            "maxrequests",
            "postbuffer",
            "version",
        }
    ),
    "init": frozenset({"defaultbranch"}),
    "lfs": frozenset(
        {
            "activitystats",
            "concurrenttransfers",
            "fetchexclude",
            "fetchinclude",
            "locksverify",
            "repositoryformatversion",
            "url",
        }
    ),
    "log": frozenset(
        {
            "abbrevcommit",
            "date",
            "decorate",
            "diffmerges",
            "excludedecoration",
            "follow",
            "graphcolors",
            "initialdecorationfilter",
            "mailmap",
            "showroot",
            "showsignature",
        }
    ),
    "merge": frozenset(
        {
            "autostash",
            "branchdesc",
            "conflictstyle",
            "defaulttoupstream",
            "directoryrenames",
            "ff",
            "log",
            "renamelimit",
            "renames",
            "renormalize",
            "stat",
            "summary",
            "suppressdest",
            "verbosity",
            "verifysignatures",
        }
    ),
    "notes": frozenset({"displayref", "rewritemode", "rewriteref"}),
    "pack": frozenset(
        {
            "compression",
            "deltacachelimit",
            "deltacachesize",
            "depth",
            "indexversion",
            "packsizelimit",
            "threads",
            "usebitmaps",
            "usesparse",
            "window",
            "windowmemory",
            "writebitmaphashcache",
            "writebitmaps",
        }
    ),
    "pull": frozenset({"ff", "rebase"}),
    "push": frozenset(
        {
            "autosetupremote",
            "default",
            "followtags",
            "gpgsign",
            "negotiate",
            "recursesubmodules",
            "usebitmaps",
            "useforceifincludes",
        }
    ),
    "rebase": frozenset(
        {
            "abbreviatecommands",
            "autosquash",
            "autostash",
            "backend",
            "forkpoint",
            "maxorighead",
            "missingcommitscheck",
            "rebasemerges",
            "reschedulefailedexec",
            "stat",
            "updaterefs",
        }
    ),
    "repack": frozenset(
        {
            "cruftdepth",
            "cruftthreads",
            "cruftwindow",
            "cruftwindowmemory",
            "packkeptobjects",
            "updateserverinfo",
            "usedeltaislands",
            "usedeltabaseoffset",
            "writebitmaps",
        }
    ),
    "rerere": frozenset({"autoupdate", "enabled"}),
    "revert": frozenset({"reference"}),
    "stash": frozenset({"showincludeuntracked", "showpatch", "showstat"}),
    "status": frozenset(
        {
            "aheadbehind",
            "branch",
            "displaycommentprefix",
            "hints",
            "relativepaths",
            "renamelimit",
            "renames",
            "short",
            "showstash",
            "showuntrackedfiles",
            "submodulesummary",
        }
    ),
    "submodule": frozenset({"active", "fetchrecursesubmodules"}),
    "tag": frozenset({"forcesignannotated", "gpgsign", "sort"}),
    "trailer": frozenset({"ifexists", "ifmissing", "separators", "where"}),
    "user": frozenset({"email", "name", "signingkey", "useconfigonly"}),
}
_GIT_SAFE_KEYS_WITH_SUBSECTION: dict[str, frozenset[str]] = {
    "branch": frozenset({"description", "merge", "pushremote", "rebase", "remote"}),
    "bundle": frozenset({"creationtoken", "filter", "uri"}),
    "remote": frozenset(
        {
            "fetch",
            "followremotehead",
            "mirror",
            "partialclonefilter",
            "promisor",
            "prune",
            "prunetags",
            "push",
            "pushurl",
            "skipdefaultupdate",
            "skipfetchall",
            "tagopt",
            "url",
        }
    ),
    "submodule": frozenset(
        {"active", "branch", "fetchrecursesubmodules", "ignore", "path", "shallow", "url"}
    ),
    "trailer": frozenset({"ifexists", "ifmissing", "key", "where"}),
    "url": frozenset({"insteadof", "pushinsteadof"}),
}
_GIT_SAFE_KEYS_EXACT_SUBSECTION: dict[tuple[str, str], frozenset[str]] = {
    ("filter", "lfs"): frozenset({"required"}),
    ("color", "advice"): frozenset({"hint"}),
    ("color", "branch"): frozenset({"current", "local", "plain", "remote", "upstream"}),
    ("color", "decorate"): frozenset({"branch", "grafted", "head", "remotebranch", "stash", "tag"}),
    ("color", "diff"): frozenset(
        {
            "commit",
            "context",
            "contextbold",
            "contextdimmed",
            "frag",
            "func",
            "meta",
            "new",
            "newbold",
            "newdimmed",
            "newmoved",
            "newmovedalternative",
            "newmovedalternativedimmed",
            "newmoveddimmed",
            "old",
            "oldbold",
            "olddimmed",
            "oldmoved",
            "oldmovedalternative",
            "oldmovedalternativedimmed",
            "oldmoveddimmed",
            "plain",
            "whitespace",
        }
    ),
    ("color", "grep"): frozenset(
        {
            "column",
            "context",
            "filename",
            "function",
            "linenumber",
            "match",
            "matchcontext",
            "matchselected",
            "selected",
            "separator",
        }
    ),
    ("color", "interactive"): frozenset({"error", "header", "help", "prompt"}),
    ("color", "push"): frozenset({"error"}),
    ("color", "remote"): frozenset({"error", "hint", "success", "warning"}),
    ("color", "status"): frozenset(
        {
            "added",
            "branch",
            "changed",
            "header",
            "localbranch",
            "nobranch",
            "remotebranch",
            "unmerged",
            "untracked",
            "updated",
        }
    ),
    ("color", "transport"): frozenset({"rejected"}),
}
_GIT_SAFE_VALUES_NO_SUBSECTION: dict[tuple[str, str], frozenset[str]] = {
    ("gpg", "format"): frozenset({"openpgp", "x509", "ssh"}),
    ("http", "sslkeytype"): frozenset({"PEM", "DER", "P12"}),
    ("http", "sslcerttype"): frozenset({"PEM", "DER", "P12"}),
}
_GIT_SAFE_CI_VALUES_NO_SUBSECTION: dict[tuple[str, str], frozenset[str]] = {
    ("http", "followredirects"): frozenset({"initial", "false"}),
    ("core", "sharedrepository"): frozenset(
        {"false", "0", "umask", "group", "true", "1", "0640", "0660"}
    ),
}
_GIT_REQUIRED_BOOL_NO_SUBSECTION: dict[tuple[str, str], bool] = {
    ("core", "protecthfs"): True,
    ("core", "protectntfs"): True,
    ("http", "sslverify"): True,
    ("fetch", "fsckobjects"): True,
    ("clean", "requireforce"): True,
    ("submodule", "recurse"): False,
    ("core", "symlinks"): False,
}
_GIT_OPENPGP_KEYID_RE = re.compile(
    r"^(?:0x[0-9A-Fa-f]{8,40}|[0-9A-Fa-f]{8,40}!|[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})$"
)
_GIT_SSH_INLINE_PUBKEY_RE = re.compile(r"^ssh-[A-Za-z0-9@._-]+\s+\S+")
_GIT_REMOTE_HELPER_RE = re.compile(r"^(?!\[)[^/:]*::")
_GIT_SAFE_URL_BASE_RE = re.compile(
    r"^(?:(?:https?|git|ssh|file)://|[^/:@]+@[^/:]+:|\[|/)"
)
_GIT_URL_SCHEME_RE = re.compile(r"^([^/:]*)://")
_GIT_REMOTE_HELPER_URL_KEYS: frozenset[tuple[str, str]] = frozenset(
    {
        ("branch", "pushremote"),
        ("branch", "remote"),
        ("bundle", "uri"),
        ("remote", "pushurl"),
        ("remote", "url"),
        ("submodule", "url"),
        ("url", "insteadof"),
        ("url", "pushinsteadof"),
    }
)
_GIT_ALLOWED_PROTOCOLS = frozenset({"http", "https", "git", "ssh"})
_GIT_ALLOWED_URL_SCHEMES = _GIT_ALLOWED_PROTOCOLS | {"file"}
_GIT_LFS_ALLOWED_URL_SCHEMES = frozenset({"http", "https", "ssh"})


def _has_control_char(val: str) -> bool:
    return any(ord(c) < 0x20 or (0x7F <= ord(c) <= 0x9F) or c in ("\u2028", "\u2029") for c in val)


def _is_safe_git_remote_ref(
    val: str,
    *,
    allowed_schemes: frozenset[str] = _GIT_ALLOWED_URL_SCHEMES,
) -> bool:
    """Return True if ``val`` is free of control chars, whitespace, leading '-', remote-helper syntax, and disallowed schemes."""
    if _has_control_char(val):
        return False
    if any(ch.isspace() for ch in val):
        return False
    if val.startswith("-"):
        return False
    if _GIT_REMOTE_HELPER_RE.match(val) is not None:
        return False
    scheme_match = _GIT_URL_SCHEME_RE.match(val)
    if scheme_match is not None and scheme_match[1] not in allowed_schemes:
        return False
    return True
_GIT_PAGERS = frozenset({"cat", "less", "less -FRX", "delta"})
_GIT_FILTER_LITERALS = {
    "clean": "git-lfs clean -- %f",
    "smudge": "git-lfs smudge -- %f",
    "process": "git-lfs filter-process",
}
_GIT_BOOL_WORDS = {"yes": True, "on": True, "true": True, "no": False, "off": False, "false": False, "": False}
_GIT_INTEGER_RE = re.compile(r"[+-]?(0b[01]+|0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)([kmg]?)")


def _parse_git_bool(raw: str) -> bool:
    """Reject ambiguous or non-ASCII Git booleans instead of silently disabling protection."""
    if not raw.isascii():
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "unsupported non-ASCII Git boolean value",
            reason_code="sandbox_spec_invalid",
        )
    word = raw.lower()
    if word in _GIT_BOOL_WORDS:
        return _GIT_BOOL_WORDS[word]
    match = _GIT_INTEGER_RE.fullmatch(word)
    if match is not None:
        digits = match[1]
        base = 8 if digits.startswith("0") and not digits.startswith(("0x", "0b")) else 0
        # Git uses signed int bounds for numeric booleans. Bound conversion first.
        if len(digits) <= 64:
            value = int(digits, base) * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[match[2]]
            if value <= (2**31 if word.startswith("-") else 2**31 - 1):
                return value != 0
    raise SandboxRuntimeError(
        "sandbox_spec_invalid",
        "unsupported Git boolean value",
        reason_code="sandbox_spec_invalid",
    )


def _validate_git_command(
    section: str, subsection: str | None, key: str, value: str, *, source: Path | None = None,
) -> None:
    """Match the complete decoded directive. Never interpret shell or program options.

    The only variable field is Git's filename substitution after the LFS separator.
    No accepted command may need an executable, program or config from a writable root.
    """
    if section == "core" and subsection is None:
        if key == "pager" and (value == "" or value in _GIT_PAGERS):
            return
        if key == "fsmonitor" and value.isascii() and value.lower() in {"true", "false"}:
            return
    if section == "pager" and subsection is None:
        if value in _GIT_PAGERS or (value.isascii() and value.lower() in _GIT_BOOL_WORDS) or value in {"0", "1"}:
            return
    if section == "alias" and subsection is None and value in {"diff", "log", "show", "status"}:
        return
    if section == "filter" and subsection == "lfs" and _GIT_FILTER_LITERALS.get(key) == value:
        return
    if section == "tar" and subsection and key == "command" and value == "gzip -cn":
        return
    location = f" in {source}" if source is not None else ""
    raise SandboxRuntimeError(
        "sandbox_spec_invalid",
        f"unsupported repository Git command or setting in {section}.{key}{location}. "
        "Use a supported literal or setting from the sandbox guide or a checkout without that directive.",
        reason_code="sandbox_spec_invalid",
    )


def _resolve_core_worktree_value(
    raw_val: str,
    *,
    gitdir_root: Path,
    ws_real: Path,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> Path | None:
    """Resolve ``[core] worktree`` relative to ``gitdir_root``, rejecting symlinks/writable-root escape."""
    if not raw_val:
        return None
    if raw_val.startswith("~/"):
        eff_home = (
            user_home_real if user_home_real is not None else Path(_realpath_str(Path.home()))
        )
        rest = raw_val[2:].lstrip("/")
        if not rest:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "workspace git core.worktree must not target user home root",
                reason_code="sandbox_spec_invalid",
            )
        in_ws = _resolve_git_pointer_target(
            eff_home,
            rest,
            ws_real=ws_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
            label="workspace git core.worktree",
            allow_ws_root=True,
        )
        return in_ws if in_ws is not None else Path(_realpath_str(eff_home / rest))
    if raw_val.startswith("~"):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "workspace git core.worktree uses unsupported tilde user expansion",
            reason_code="sandbox_spec_invalid",
        )
    in_ws = _resolve_git_pointer_target(
        gitdir_root,
        raw_val,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        label="workspace git core.worktree",
        allow_ws_root=True,
    )
    if in_ws is not None:
        return in_ws
    raw_p = Path(raw_val)
    return Path(_realpath_str(raw_p if raw_p.is_absolute() else (gitdir_root / raw_p)))


def _config_file_sets_core_bare(
    cfg_path: Path,
    *,
    dir_fd: int | None = None,
    entry_name: str | None = None,
    st: os.stat_result | None = None,
    fail_closed: bool = False,
) -> bool:
    """Return True if a regular, bounded Git config file evaluates ``core.bare`` to true."""
    try:
        raw: bytes | None
        if dir_fd is not None and entry_name is not None:
            if st is not None:
                if stat.S_ISDIR(st.st_mode):
                    return False
                if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_GIT_CONFIG_BYTES:
                    return fail_closed
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(entry_name, flags, dir_fd=dir_fd)
            try:
                fst = os.fstat(fd)
                if stat.S_ISDIR(fst.st_mode):
                    return False
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > _MAX_GIT_CONFIG_BYTES:
                    return fail_closed
                chunks: list[bytes] = []
                total = 0
                while total <= _MAX_GIT_CONFIG_BYTES:
                    chunk = os.read(fd, _MAX_GIT_CONFIG_BYTES + 1 - total)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                if total > _MAX_GIT_CONFIG_BYTES:
                    return fail_closed
                raw = b"".join(chunks)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        else:
            cfg_st = st if st is not None else _lstat_or_none_enoent(cfg_path, label="workspace config")
            if cfg_st is None or stat.S_ISDIR(cfg_st.st_mode):
                return False
            if not stat.S_ISREG(cfg_st.st_mode) or cfg_st.st_size > _MAX_GIT_CONFIG_BYTES:
                return fail_closed
            raw = _read_bounded_regular_file(
                cfg_path,
                max_bytes=_MAX_GIT_CONFIG_BYTES,
                label="workspace config",
            )
        if raw is None:
            return False
        entries = _iter_git_config_entries(raw, label="workspace config", path=cfg_path)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return False
        return fail_closed
    except (SandboxRuntimeError, UnicodeDecodeError):
        return fail_closed
    is_bare = False
    for sec, subsection, key, val in entries:
        if sec == "core" and subsection is None and key == "bare":
            try:
                is_bare = _parse_git_bool(val)
            except SandboxRuntimeError:
                if fail_closed:
                    return True
                continue
    return is_bare


def _is_bare_git_dir_from_fd(
    cur_fd: int,
    cur_path: Path,
    marker_names: Sequence[str],
    *,
    case_insensitive: bool,
    allow_config_only: bool = True,
) -> bool:
    """Return True if ``marker_names`` inside ``cur_fd`` satisfy bare-repository or gitdir markers."""
    has_head = False
    has_objects = False
    has_refs_or_reftable = False
    has_commondir = False
    has_gitdir = False
    config_names: list[tuple[str, os.stat_result]] = []
    head_key = "head" if case_insensitive else "HEAD"
    for name in marker_names:
        try:
            st = os.lstat(name, dir_fd=cur_fd)
        except OSError:
            continue
        key = name.casefold() if case_insensitive else name
        is_file_or_link = stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)
        if key == head_key:
            has_head = has_head or is_file_or_link
        elif key == "objects":
            has_objects = True
        elif key in ("refs", "reftable"):
            has_refs_or_reftable = True
        elif key == "commondir":
            has_commondir = has_commondir or is_file_or_link
        elif key == "gitdir":
            has_gitdir = has_gitdir or is_file_or_link
        elif key == "config":
            config_names.append((name, st))
    if (
        (has_head and has_objects and has_refs_or_reftable)
        or (has_head and has_commondir)
        or (has_commondir and has_gitdir)
    ):
        return True
    if not allow_config_only:
        return False
    for cname, cst in config_names:
        if _config_file_sets_core_bare(cur_path / cname, dir_fd=cur_fd, entry_name=cname, st=cst):
            return True
    return False


_ASCII_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


def _is_valid_git_head_text(first_line: str | None) -> bool:
    """Under-approximate Git's ``validate_headref()`` for a single-line ``HEAD`` value."""
    if not first_line or "\x00" in first_line:
        return False
    if first_line.startswith("ref:"):
        # Git reads at most 255 bytes, including the ref: prefix and padding.
        return first_line.encode("utf-8")[4:255].lstrip(b" \t").startswith(b"refs/")
    return len(first_line) in (40, 64) and all(ch in _ASCII_HEX_CHARS for ch in first_line)


def _is_valid_dotgit_entry(
    path: Path,
    *,
    case_insensitive: bool,
    dir_fd: int | None = None,
    entry_name: str | None = None,
    allow_commondir: bool = False,
    widened_inodes: frozenset[tuple[int, int]] = frozenset(),
) -> bool:
    """Return True only for a valid ``gitdir:`` file or a non-symlink Git directory.

    Under-approximates Git's ``is_git_directory()`` / ``validate_headref()`` using literal
    names (so kernel case-folding matches Git) so decoy ``.git/`` dirs cannot suppress
    bare-repository rejection.
    """
    # Directory enumeration can return a case variant. Let the filesystem
    # decide whether Git's literal spelling resolves to that entry.
    if case_insensitive and path.name.casefold() == ".git":
        path = path.with_name(".git")
        if entry_name is not None:
            entry_name = ".git"
    use_fd = sys.platform != "win32" and dir_fd is not None and entry_name is not None
    try:
        st = os.lstat(entry_name, dir_fd=dir_fd) if (use_fd and entry_name is not None) else os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return False
    def _has_widened_dir(target: Path, origin_parent: Path) -> bool:
        if not widened_inodes:
            return False
        norm_origin = os.path.normpath(origin_parent)
        norm_target = os.path.normpath(target)
        try:
            common = Path(os.path.commonpath([norm_origin, norm_target]))
        except ValueError:
            return True
        cur = Path(norm_target)
        while cur != common:
            try:
                cst = os.lstat(cur)
            except OSError:
                return True
            if (cst.st_dev, cst.st_ino) in widened_inodes:
                return True
            nxt = cur.parent
            if nxt == cur:
                break
            cur = nxt
        return False

    if stat.S_ISREG(st.st_mode):
        try:
            line = _read_small_git_pointer_file(
                path,
                "workspace .git",
                dir_fd=(dir_fd if use_fd else None),
                entry_name=(entry_name if use_fd else None),
            )
        except SandboxRuntimeError:
            return False
        if line is None or not _has_valid_gitdir_pointer_text(line):
            return False
        origin_parent = path.parent
        path = origin_parent / line[8:]
        try:
            _assert_no_symlink_components(path, base=Path(path.anchor), label="Git directory")
            st = os.lstat(path)
        except (OSError, ValueError, SandboxRuntimeError):
            return False
        if _has_widened_dir(path, origin_parent):
            return False
        dir_fd = entry_name = None
        allow_commondir = True
    if not stat.S_ISDIR(st.st_mode):
        return False
    if widened_inodes and (st.st_dev, st.st_ino) in widened_inodes:
        return False
    isjunction = getattr(os.path, "isjunction", None)
    if sys.platform == "win32" and callable(isjunction) and isjunction(path):
        return False

    dir_o_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    def _check_dir(cur_fd: int | None) -> bool:
        try:
            head = _read_small_git_pointer_file(
                path / "HEAD",
                "workspace .git HEAD",
                dir_fd=cur_fd,
                entry_name=("HEAD" if cur_fd is not None else None),
            )
        except SandboxRuntimeError:
            return False
        if not _is_valid_git_head_text(head):
            return False

        def _is_traversable_dir(name: str) -> bool:
            if cur_fd is None:
                try:
                    sub_p = path / name
                    if sys.platform == "win32":
                        sub_isjunction = getattr(os.path, "isjunction", None)
                        if callable(sub_isjunction) and sub_isjunction(sub_p):
                            return False
                    sst = os.lstat(sub_p)
                    return stat.S_ISDIR(sst.st_mode) and (sst.st_dev, sst.st_ino) not in widened_inodes
                except OSError:
                    return False
            try:
                sfd = os.open(name, dir_o_flags, dir_fd=cur_fd)
            except OSError:
                return False
            try:
                fst = os.fstat(sfd)
                if not stat.S_ISDIR(fst.st_mode) or (fst.st_dev, fst.st_ino) in widened_inodes:
                    return False
                os.lstat(".", dir_fd=sfd)
                return bool(os.access(name, os.X_OK, dir_fd=cur_fd))
            except (OSError, NotImplementedError):
                return False
            finally:
                with contextlib.suppress(OSError):
                    os.close(sfd)

        # An explicit common directory takes precedence over local storage.
        # The Linux coordinator uses a regular file containing "." as a stub.
        common = "."
        try:
            st_cd = os.lstat("commondir", dir_fd=cur_fd) if cur_fd is not None else os.lstat(path / "commondir")
        except FileNotFoundError:
            pass
        except OSError:
            return False
        else:
            if not stat.S_ISREG(st_cd.st_mode):
                return False
            try:
                cd = _read_small_git_pointer_file(
                    path / "commondir", "workspace .git commondir",
                    dir_fd=cur_fd, entry_name="commondir",
                )
                if not cd or (cd != "." and not allow_commondir) or "\x00" in cd:
                    return False
                if cd != ".":
                    target = path / cd
                    _assert_no_symlink_components(target, base=Path(target.anchor), label="common directory")
                    if _has_widened_dir(target, path):
                        return False
                    common = cd
            except SandboxRuntimeError:
                return False
        return all(_is_traversable_dir(os.path.join(common, name)) for name in ("objects", "refs"))

    if sys.platform != "win32":
        try:
            gd_fd = (
                os.open(entry_name, dir_o_flags, dir_fd=dir_fd)
                if (dir_fd is not None and entry_name is not None)
                else os.open(path, dir_o_flags)
            )
        except OSError:
            return False
        try:
            if widened_inodes:
                fst_gd = os.fstat(gd_fd)
                if (fst_gd.st_dev, fst_gd.st_ino) in widened_inodes:
                    return False
            return _check_dir(gd_fd)
        finally:
            with contextlib.suppress(OSError):
                os.close(gd_fd)
    return _check_dir(None)


def _is_bare_git_repo_dir(
    ws_real: Path,
    *,
    ignore_dotgit: bool = False,
    case_insensitive: bool = False,
    allow_config_only: bool = True,
    widened_inodes: frozenset[tuple[int, int]] = frozenset(),
) -> bool:
    """Return True if ``ws_real`` appears to be a bare Git repository or gitdir."""
    if case_insensitive:
        has_head = False
        has_objects = False
        has_refs_or_reftable = False
        has_commondir = False
        has_gitdir = False
        config_entries: list[tuple[Path, os.stat_result]] = []
        scan_denied = False
        try:
            with os.scandir(ws_real) as it:
                for entry in it:
                    cf = entry.name.casefold()
                    if not ignore_dotgit and cf == ".git" and _is_valid_dotgit_entry(
                        ws_real / entry.name, case_insensitive=True, widened_inodes=widened_inodes
                    ):
                        return False
                    if cf not in _GIT_BARE_MARKER_NAMES_CF:
                        continue
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        if exc.errno == errno.ENOENT:
                            continue
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"unable to stat workspace entry {ws_real / entry.name}: {exc}",
                            reason_code="sandbox_spec_invalid",
                        ) from exc
                    is_file_or_link = stat.S_ISREG(est.st_mode) or stat.S_ISLNK(est.st_mode)
                    if cf == "head":
                        has_head = has_head or is_file_or_link
                    elif cf == "objects":
                        has_objects = True
                    elif cf in ("refs", "reftable"):
                        has_refs_or_reftable = True
                    elif cf == "commondir":
                        has_commondir = has_commondir or is_file_or_link
                    elif cf == "gitdir":
                        has_gitdir = has_gitdir or is_file_or_link
                    elif cf == "config":
                        config_entries.append((ws_real / entry.name, est))
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as exc:
            if isinstance(exc, PermissionError) or exc.errno in (errno.EACCES, errno.EPERM):
                scan_denied = True
            else:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"unable to inspect directory {ws_real}: {exc}",
                    reason_code="sandbox_spec_invalid",
                ) from exc
        if scan_denied:
            if not ignore_dotgit and _is_valid_dotgit_entry(
                ws_real / ".git", case_insensitive=True, widened_inodes=widened_inodes
            ):
                return False
            for marker in (
                "HEAD",
                "head",
                "objects",
                "refs",
                "reftable",
                "commondir",
                "gitdir",
                "config",
            ):
                mst = _lstat_or_none_enoent(ws_real / marker, label=f"workspace {marker}")
                if mst is None:
                    continue
                cf = marker.casefold()
                is_file_or_link = stat.S_ISREG(mst.st_mode) or stat.S_ISLNK(mst.st_mode)
                if cf == "head":
                    has_head = has_head or is_file_or_link
                elif cf == "objects":
                    has_objects = True
                elif cf in ("refs", "reftable"):
                    has_refs_or_reftable = True
                elif cf == "commondir":
                    has_commondir = has_commondir or is_file_or_link
                elif cf == "gitdir":
                    has_gitdir = has_gitdir or is_file_or_link
                elif cf == "config":
                    config_entries.append((ws_real / marker, mst))
        if (
            (has_head and has_objects and has_refs_or_reftable)
            or (has_head and has_commondir)
            or (has_commondir and has_gitdir)
        ):
            return True
        if not allow_config_only:
            return False
        return any(_config_file_sets_core_bare(cp, st=cst) for cp, cst in config_entries)

    if not ignore_dotgit and _is_valid_dotgit_entry(
        ws_real / ".git", case_insensitive=False, widened_inodes=widened_inodes
    ):
        return False
    head_st = _lstat_or_none_enoent(ws_real / "HEAD", label="workspace HEAD")
    objects_st = _lstat_or_none_enoent(ws_real / "objects", label="workspace objects")
    refs_st = _lstat_or_none_enoent(ws_real / "refs", label="workspace refs")
    reftable_st = _lstat_or_none_enoent(ws_real / "reftable", label="workspace reftable")
    commondir_st = _lstat_or_none_enoent(ws_real / "commondir", label="workspace commondir")
    gitdir_st = _lstat_or_none_enoent(ws_real / "gitdir", label="workspace gitdir")
    has_head = head_st is not None and (stat.S_ISREG(head_st.st_mode) or stat.S_ISLNK(head_st.st_mode))
    has_commondir = commondir_st is not None and (
        stat.S_ISREG(commondir_st.st_mode) or stat.S_ISLNK(commondir_st.st_mode)
    )
    has_gitdir = gitdir_st is not None and (stat.S_ISREG(gitdir_st.st_mode) or stat.S_ISLNK(gitdir_st.st_mode))
    if (
        (has_head and objects_st is not None and (refs_st is not None or reftable_st is not None))
        or (has_head and has_commondir)
        or (has_commondir and has_gitdir)
    ):
        return True
    if not allow_config_only:
        return False
    return _config_file_sets_core_bare(ws_real / "config")


def _resolve_gitdir_core_worktree_state(
    git_dir: Path,
    ws_real: Path,
    *,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> tuple[Path | None, tuple[Path, ...], bool]:
    """Return ``(last_unconditional_wt_or_gitdir, all_reachable_wts, is_effective_bare)``."""
    resolved_wt: Path | None = None
    all_wts: list[Path] = []
    seen_wts: set[str] = set()
    is_bare = False
    gitdir_real = Path(_realpath_str(git_dir))
    worktree_cfg_direct = False
    worktree_cfg_from_include = False

    # Linked worktrees store repository config in <commondir>/config and ignore <git_dir>/config.
    cd_in_ws, cd_ext = _parse_commondir_with_external(
        git_dir / "commondir",
        git_dir,
        ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    cd_dir = cd_in_ws if cd_in_ws is not None else cd_ext
    if cd_dir is not None and str(Path(_realpath_str(cd_dir))) != str(gitdir_real):
        cfg_main = cd_dir / "config"
    else:
        cfg_main = git_dir / "config"

    def _scan_core_config(
        cfg_path: Path,
        cfg_label: str,
        depth: int,
        active_stack: frozenset[str],
        in_conditional: bool,
        read_budget: list[int],
        *,
        track_worktree_cfg: bool = True,
    ) -> None:
        nonlocal worktree_cfg_direct, worktree_cfg_from_include, is_bare, resolved_wt
        if depth > MAX_GITDIR_CHAIN:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace git config include chain exceeds maximum depth ({MAX_GITDIR_CHAIN})",
                reason_code="sandbox_spec_invalid",
            )
        cfg_key = _realpath_str(cfg_path)
        if cfg_key in active_stack:
            return
        read_budget[0] += 1
        if read_budget[0] > 64:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "workspace git config include traversal exceeds maximum file count (64)",
                reason_code="sandbox_spec_invalid",
            )
        raw_cfg = _read_bounded_regular_file(
            cfg_path,
            max_bytes=_MAX_GIT_CONFIG_BYTES,
            label=cfg_label,
        )
        if raw_cfg is None:
            return
        next_active = active_stack | {cfg_key}
        inc_base = Path(_realpath_str(cfg_path.parent))
        for sec, subsection, key, val in _iter_git_config_entries(raw_cfg, label=cfg_label, path=cfg_path):
            is_inc = sec == "include" and subsection is None
            is_inc_if = sec == "includeif" and bool(subsection)
            if (is_inc or is_inc_if) and key == "path":
                inc_in_ws, inc_ext = _resolve_git_config_path_value(
                    val,
                    relative_base=inc_base,
                    ws_real=ws_real,
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                    label="workspace git config include target",
                    return_external=True,
                )
                inc_target = inc_in_ws if inc_in_ws is not None else inc_ext
                if inc_target is not None:
                    inc_st = _lstat_or_none_enoent(inc_target, label="workspace git config include target")
                    if inc_st is not None and not stat.S_ISDIR(inc_st.st_mode):
                        _scan_core_config(
                            inc_target,
                            cfg_label,
                            depth + 1,
                            next_active,
                            in_conditional or is_inc_if,
                            read_budget,
                            track_worktree_cfg=track_worktree_cfg,
                        )
            elif sec == "extensions" and subsection is None and key == "worktreeconfig":
                parsed_wt_cfg = _parse_git_bool(val)
                if track_worktree_cfg:
                    if depth == 0 and not in_conditional:
                        worktree_cfg_direct = parsed_wt_cfg
                    else:
                        worktree_cfg_from_include = worktree_cfg_from_include or parsed_wt_cfg
            elif sec == "core" and subsection is None and key == "bare":
                parsed_bare = _parse_git_bool(val)
                is_bare = (is_bare or parsed_bare) if (in_conditional or depth > 0) else parsed_bare
            elif sec == "core" and subsection is None and key == "worktree":
                cand_wt = _resolve_core_worktree_value(
                    val,
                    gitdir_root=gitdir_real,
                    ws_real=ws_real,
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                )
                if cand_wt is not None:
                    wt_key = str(cand_wt)
                    if wt_key not in seen_wts:
                        seen_wts.add(wt_key)
                        all_wts.append(cand_wt)
                    if not in_conditional and depth == 0:
                        resolved_wt = cand_wt

    read_budget = [0]
    _scan_core_config(cfg_main, "workspace git config", 0, frozenset(), False, read_budget)

    # Git evaluates extensions.worktreeConfig strictly at depth 0 of the main config;
    # include-only enablement scans config.worktree conservatively as conditional.
    if worktree_cfg_direct or worktree_cfg_from_include:
        _scan_core_config(
            git_dir / "config.worktree",
            "workspace git config.worktree",
            0,
            frozenset(),
            not worktree_cfg_direct,
            read_budget,
            track_worktree_cfg=False,
        )
    if is_bare and (bool(all_wts) or resolved_wt is not None):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "workspace git config must not combine core.bare and core.worktree",
            reason_code="sandbox_spec_invalid",
        )
    if is_bare:
        return gitdir_real, (gitdir_real,), True
    return resolved_wt, tuple(all_wts), False


def _resolve_gitdir_core_worktree_info_all(
    git_dir: Path,
    ws_real: Path,
    *,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> tuple[tuple[Path, ...], bool]:
    """Return ``(all_reachable_worktrees_or_gitdir, is_effective_bare)`` for ``git_dir``."""
    _resolved_wt, all_wts, is_bare = _resolve_gitdir_core_worktree_state(
        git_dir,
        ws_real,
        user_home_real=user_home_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    return all_wts, is_bare


def _resolve_gitdir_core_worktree_info(
    git_dir: Path,
    ws_real: Path,
    *,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> tuple[Path | None, bool]:
    """Return ``(effective_worktree_or_gitdir, is_effective_bare)`` for ``git_dir``."""
    resolved_wt, _all_wts, is_bare = _resolve_gitdir_core_worktree_state(
        git_dir,
        ws_real,
        user_home_real=user_home_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    return resolved_wt, is_bare


def _resolve_gitdir_core_worktree(
    git_dir: Path,
    ws_real: Path,
    *,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> Path | None:
    """Inspect ``<commondir>/config`` (or ``<git_dir>/config``) and enabled ``config.worktree`` for ``[core] worktree`` or ``bare``."""
    resolved_wt, _is_bare = _resolve_gitdir_core_worktree_info(
        git_dir,
        ws_real,
        user_home_real=user_home_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    return resolved_wt


def _worktree_root_union(*roots: Path | None) -> tuple[Path, ...]:
    """Return deduplicated non-None worktree roots preserving order so primary roots are never dropped."""
    seen: set[str] = set()
    out: list[Path] = []
    for root in roots:
        if root is None:
            continue
        key = str(root)
        if key not in seen:
            seen.add(key)
            out.append(root)
    return tuple(out)


def _is_valid_baseline_rel_path(val: Any) -> bool:
    """Return True if ``val`` is a strict non-empty POSIX relative path without control/traversal segments."""
    if not isinstance(val, str) or not val:
        return False
    if _has_control_char(val) or val.startswith("/") or "\\" in val:
        return False
    return all(seg not in ("", ".", "..") for seg in val.split("/"))


def _require_baseline_path(rel: str) -> None:
    if not _is_valid_baseline_rel_path(rel):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid", "unsupported path in workspace Git metadata",
            reason_code="sandbox_spec_invalid",
        )


def _split_relative_git_target(raw_val: str, *, label: str) -> tuple[int, str]:
    """Normalize ``raw_val`` and return ``(leading_dotdot_count, non_empty_relative_tail)``."""
    if not raw_val or "\x00" in raw_val or "\n" in raw_val or "\r" in raw_val or "\\" in raw_val:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"invalid relative {label}",
            reason_code="sandbox_spec_invalid",
        )
    norm = posixpath.normpath(raw_val)
    parts = [seg for seg in norm.split("/") if seg]
    idx = 0
    leading_dotdot = 0
    while idx < len(parts) and parts[idx] in (".", ".."):
        if parts[idx] == "..":
            leading_dotdot += 1
        idx += 1
    tail = "/".join(parts[idx:])
    if not _is_valid_baseline_rel_path(tail):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} resolves to an empty relative target",
            reason_code="sandbox_spec_invalid",
        )
    return leading_dotdot, tail


def _normalize_relative_git_target_tail(raw_val: str, *, label: str) -> str:
    """Return the normalized relative tail after stripping leading ``./`` and ``../`` segments."""
    return _split_relative_git_target(raw_val, label=label)[1]


def _gitdir_relative_target_candidates(
    raw_val: str,
    leading_dotdot: int,
    tail: str,
    *,
    gitdir_real: Path,
    eff_wt_root: Path,
) -> list[str]:
    """Return relative target candidates to evaluate against ``gitdir_real`` including intermediate ``..`` depths."""
    candidates: list[str] = []
    seen: set[str] = set()
    if gitdir_real != eff_wt_root:
        candidates.append(raw_val)
        seen.add(raw_val)
    if leading_dotdot >= 2:
        for step in range(1, min(leading_dotdot, len(gitdir_real.parts))):
            cand = ("../" * step) + tail
            if cand not in seen:
                candidates.append(cand)
                seen.add(cand)
    return candidates


@dataclass(slots=True)
class _GitSigningKeyState:
    """Tracks cross-file ``gpg.format = ssh`` and deferred bare ``user.signingkey`` values per worktree root."""

    ssh_worktrees: set[str]
    deferred: list[tuple[str, Path, bool, Path | None]]


def _resolve_git_signingkey_path(
    skey_val: str,
    *,
    eff_wt_root: Path,
    eff_is_bare: bool,
    ws_real: Path,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> Path | None:
    """Resolve a path-form ``user.signingkey``; fail closed on bare relative paths and non-regular files."""
    if skey_val.startswith("key::") or _GIT_SSH_INLINE_PUBKEY_RE.match(skey_val) is not None:
        return None
    label = "workspace git user.signingkey"
    if eff_is_bare and bool(skey_val) and not skey_val.startswith(("/", "~/")):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must not be a relative path when core.bare is enabled",
            reason_code="sandbox_spec_invalid",
        )
    target, _ = _resolve_git_config_path_value(
        skey_val,
        relative_base=eff_wt_root,
        ws_real=ws_real,
        user_home_real=user_home_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        label=label,
    )
    if target is None:
        return None
    info = _lstat_or_none_enoent(target, label=label)
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} has an unexpected file type: {target}",
            reason_code="sandbox_spec_invalid",
        )
    return target


def _resolve_deferred_ssh_signingkeys(
    signing_state: _GitSigningKeyState,
    *,
    ws_real: Path,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
    relative_targets_out: set[str] | None = None,
) -> list[tuple[Path, Path]]:
    """Resolve bare ``user.signingkey`` entries deferred before ``gpg.format = ssh`` was observed."""
    resolved: list[tuple[Path, Path]] = []
    seen: set[tuple[str, str, bool, str]] = set()
    seen_targets: set[tuple[str, str]] = set()
    for skey_val, eff_wt_root, eff_is_bare, gd_root in signing_state.deferred:
        if str(eff_wt_root) not in signing_state.ssh_worktrees:
            continue
        if skey_val.startswith("key::") or _GIT_SSH_INLINE_PUBKEY_RE.match(skey_val) is not None:
            continue
        gd_key = str(gd_root) if gd_root is not None else ""
        key = (skey_val, str(eff_wt_root), eff_is_bare, gd_key)
        if key in seen:
            continue
        seen.add(key)
        target = _resolve_git_signingkey_path(
            skey_val,
            eff_wt_root=eff_wt_root,
            eff_is_bare=eff_is_bare,
            ws_real=ws_real,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
        )
        if target is not None:
            tkey = (str(target), str(eff_wt_root))
            if tkey not in seen_targets:
                seen_targets.add(tkey)
                resolved.append((target, eff_wt_root))
        if not eff_is_bare and bool(skey_val) and not skey_val.startswith(("/", "~")):
            leading_dd, tail = _split_relative_git_target(skey_val, label="workspace git user.signingkey")
            if relative_targets_out is not None:
                relative_targets_out.add(tail)
            if gd_root is not None:
                gd_real = Path(_realpath_str(gd_root))
                for cand_val in _gitdir_relative_target_candidates(
                    skey_val, leading_dd, tail, gitdir_real=gd_real, eff_wt_root=eff_wt_root
                ):
                    gd_target = _resolve_git_signingkey_path(
                        cand_val,
                        eff_wt_root=gd_real,
                        eff_is_bare=eff_is_bare,
                        ws_real=ws_real,
                        user_home_real=user_home_real,
                        home_rw_real=home_rw_real,
                        tmp_rw_real=tmp_rw_real,
                    )
                    if gd_target is not None:
                        gtkey = (str(gd_target), str(eff_wt_root))
                        if gtkey not in seen_targets:
                            seen_targets.add(gtkey)
                            resolved.append((gd_target, eff_wt_root))
    return resolved


def _parse_in_workspace_git_config_directives(
    config_file: Path,
    ws_real: Path,
    *,
    worktree_root: Path | None = None,
    gitdir_root: Path | None = None,
    is_bare: bool | None = None,
    signing_state: _GitSigningKeyState | None = None,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
    relative_targets_out: set[str] | None = None,
) -> tuple[list[Path], list[Path], list[Path], list[Path]]:
    """Return ``(include_config_files, non_config_ro_files, in_ws_ro_dirs, external_include_files)``."""
    raw = _read_bounded_regular_file(
        config_file,
        max_bytes=_MAX_GIT_CONFIG_BYTES,
        label="workspace git config",
    )
    if raw is None:
        return [], [], [], []
    entries = _iter_git_config_entries(raw, label="workspace git config", path=config_file)
    base_dir = Path(_realpath_str(config_file.parent))
    eff_wt_root = worktree_root if worktree_root is not None else ws_real
    gitdir_real = Path(_realpath_str(gitdir_root)) if gitdir_root is not None else None
    local_bare = False
    local_has_wt = False
    for sec, sub, k, v in entries:
        if sec == "extensions" and sub is None and k == "worktreeconfig":
            _parse_git_bool(v)
        elif sec == "core" and sub is None and k == "bare":
            local_bare = _parse_git_bool(v)
        elif sec == "core" and sub is None and k == "worktree" and v:
            _resolve_core_worktree_value(
                v,
                gitdir_root=gitdir_real if gitdir_real is not None else base_dir,
                ws_real=ws_real,
                user_home_real=user_home_real,
                home_rw_real=home_rw_real,
                tmp_rw_real=tmp_rw_real,
            )
            local_has_wt = True
    if local_bare and local_has_wt:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "workspace git config must not combine core.bare and core.worktree",
            reason_code="sandbox_spec_invalid",
        )
    eff_is_bare = local_bare if is_bare is None else (bool(is_bare) or local_bare)
    include_files: list[Path] = []
    non_config_ro_files: list[Path] = []
    ro_dirs: list[Path] = []
    ext_includes: list[Path] = []
    gpg_format: str | None = None
    signing_keys: list[str] = []
    has_filter_lfs = False
    for section, subsection, key, parsed_val in entries:
        if (
            (section == "include" and subsection is None)
            or (section == "includeif" and bool(subsection))
        ) and key == "path":
            resolved, ext_inc = _resolve_git_config_path_value(
                parsed_val,
                relative_base=base_dir,
                ws_real=ws_real,
                user_home_real=user_home_real,
                home_rw_real=home_rw_real,
                tmp_rw_real=tmp_rw_real,
                label="workspace git config include target",
                return_external=True,
            )
            if resolved is not None:
                res_st = _lstat_or_none_enoent(resolved, label="workspace git config include target")
                if res_st is not None and stat.S_ISDIR(res_st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace git config include target is a directory: {resolved}",
                        reason_code="sandbox_spec_invalid",
                    )
                include_files.append(resolved)
            elif ext_inc is not None:
                ext_includes.append(ext_inc)
        elif (
            (
                subsection is None
                and (section, key)
                in {
                    ("core", "hookspath"),
                    ("core", "attributesfile"),
                    ("core", "excludesfile"),
                    ("init", "templatedir"),
                }
            )
            or (
                section == "gpg"
                and subsection == "ssh"
                and key in {"allowedsignersfile", "revocationfile"}
            )
        ):
            label = (
                f"workspace git gpg.ssh.{key}"
                if section == "gpg" and subsection == "ssh"
                else f"workspace git {section}.{key}"
            )
            is_relative_path = bool(parsed_val) and not parsed_val.startswith(("/", "~/"))
            if eff_is_bare and is_relative_path:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"{label} must not be a relative path when core.bare is enabled",
                    reason_code="sandbox_spec_invalid",
                )
            target, _ = _resolve_git_config_path_value(
                parsed_val, relative_base=eff_wt_root, ws_real=ws_real,
                user_home_real=user_home_real, home_rw_real=home_rw_real,
                tmp_rw_real=tmp_rw_real, label=label,
            )
            directory = key in {"hookspath", "templatedir"}
            if target is not None:
                info = _lstat_or_none_enoent(target, label=label)
                if info is not None and not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid", f"{label} has an unexpected file type: {target}",
                        reason_code="sandbox_spec_invalid",
                    )
                if directory:
                    if target not in ro_dirs:
                        ro_dirs.append(target)
                elif target not in non_config_ro_files:
                    non_config_ro_files.append(target)
            track_relative = (
                (section == "core" and subsection is None and key == "hookspath")
                or (
                    section == "gpg"
                    and subsection == "ssh"
                    and key in {"allowedsignersfile", "revocationfile"}
                )
            )
            if (
                not eff_is_bare
                and track_relative
                and is_relative_path
                and not parsed_val.startswith("~")
            ):
                leading_dd, tail = _split_relative_git_target(parsed_val, label=label)
                if relative_targets_out is not None:
                    relative_targets_out.add(tail)
                if gitdir_real is not None:
                    for cand_val in _gitdir_relative_target_candidates(
                        parsed_val, leading_dd, tail, gitdir_real=gitdir_real, eff_wt_root=eff_wt_root
                    ):
                        gd_target, _ = _resolve_git_config_path_value(
                            cand_val, relative_base=gitdir_real, ws_real=ws_real,
                            user_home_real=user_home_real, home_rw_real=home_rw_real,
                            tmp_rw_real=tmp_rw_real, label=label,
                        )
                        if gd_target is not None:
                            gd_info = _lstat_or_none_enoent(gd_target, label=label)
                            if gd_info is not None and not (
                                stat.S_ISDIR(gd_info.st_mode) if directory else stat.S_ISREG(gd_info.st_mode)
                            ):
                                raise SandboxRuntimeError(
                                    "sandbox_spec_invalid", f"{label} has an unexpected file type: {gd_target}",
                                    reason_code="sandbox_spec_invalid",
                                )
                            if directory:
                                if gd_target not in ro_dirs:
                                    ro_dirs.append(gd_target)
                            elif gd_target not in non_config_ro_files:
                                non_config_ro_files.append(gd_target)
        elif section == "submodule" and bool(subsection) and key == "update":
            if parsed_val not in {"checkout", "merge", "rebase", "none"}:
                _validate_git_command(section, subsection, key, parsed_val, source=config_file)
            modules = eff_wt_root / ".gitmodules"
            if _is_path_equal_or_under(modules, ws_real):
                _assert_no_symlink_components(modules, base=ws_real, label="workspace .gitmodules")
                info = _lstat_or_none_enoent(modules, label="workspace .gitmodules")
                if info is not None and not stat.S_ISREG(info.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid", "workspace .gitmodules must be a regular file",
                        reason_code="sandbox_spec_invalid",
                    )
                non_config_ro_files.append(modules)
        elif section == "protocol" and key == "allow":
            proto_val = parsed_val.lower() if parsed_val.isascii() else ""
            if subsection == "" or not (
                proto_val == "never"
                or (subsection in _GIT_ALLOWED_PROTOCOLS and proto_val in {"always", "user", "never"})
                or (subsection == "file" and proto_val in {"user", "never"})
            ):
                _validate_git_command(section, subsection, key, parsed_val, source=config_file)
        elif subsection is None and (section, key) in _GIT_SAFE_VALUES_NO_SUBSECTION:
            if parsed_val not in _GIT_SAFE_VALUES_NO_SUBSECTION[(section, key)]:
                _validate_git_command(section, subsection, key, parsed_val, source=config_file)
            if section == "gpg" and key == "format":
                gpg_format = parsed_val
                if parsed_val == "ssh" and signing_state is not None:
                    signing_state.ssh_worktrees.add(str(eff_wt_root))
        elif subsection is None and (section, key) in _GIT_SAFE_CI_VALUES_NO_SUBSECTION:
            if not (
                parsed_val.isascii()
                and parsed_val.lower() in _GIT_SAFE_CI_VALUES_NO_SUBSECTION[(section, key)]
            ):
                _validate_git_command(section, subsection, key, parsed_val, source=config_file)
        elif subsection is None and (section, key) in _GIT_REQUIRED_BOOL_NO_SUBSECTION:
            if _parse_git_bool(parsed_val) is not _GIT_REQUIRED_BOOL_NO_SUBSECTION[(section, key)]:
                _validate_git_command(section, subsection, key, parsed_val, source=config_file)
        elif subsection is None and key in _GIT_SAFE_KEYS_NO_SUBSECTION.get(section, ()):
            if (section, key) in {("extensions", "partialclone"), ("checkout", "defaultremote")}:
                if not _is_safe_git_remote_ref(parsed_val):
                    _validate_git_command(section, subsection, key, parsed_val, source=config_file)
            elif (section, key) == ("lfs", "url"):
                if (
                    not parsed_val
                    or _GIT_URL_SCHEME_RE.match(parsed_val) is None
                    or not _is_safe_git_remote_ref(parsed_val, allowed_schemes=_GIT_LFS_ALLOWED_URL_SCHEMES)
                ):
                    _validate_git_command(section, subsection, key, parsed_val, source=config_file)
            elif (section, key) == ("user", "signingkey") and parsed_val:
                signing_keys.append(parsed_val)
        elif (
            subsection is not None
            and key in _GIT_SAFE_KEYS_EXACT_SUBSECTION.get((section, subsection), ())
        ):
            if section == "filter" and subsection == "lfs":
                has_filter_lfs = True
        elif subsection and key in _GIT_SAFE_KEYS_WITH_SUBSECTION.get(section, ()):
            if section == "remote" and not _is_safe_git_remote_ref(subsection):
                _validate_git_command(section, subsection, key, parsed_val, source=config_file)
            if (section, key) in _GIT_REMOTE_HELPER_URL_KEYS:
                if section == "url":
                    if (
                        not parsed_val.strip()
                        or _has_control_char(parsed_val)
                        or _has_control_char(subsection)
                        or any(ch.isspace() for ch in subsection)
                        or subsection.startswith("-")
                        or not subsection.isascii()
                        or _GIT_REMOTE_HELPER_RE.match(subsection) is not None
                        or _GIT_SAFE_URL_BASE_RE.match(subsection) is None
                        or not _is_safe_git_remote_ref(parsed_val)
                    ):
                        _validate_git_command(section, subsection, key, parsed_val, source=config_file)
                elif not _is_safe_git_remote_ref(parsed_val):
                    _validate_git_command(section, subsection, key, parsed_val, source=config_file)
        else:
            _validate_git_command(section, subsection, key, parsed_val, source=config_file)
        if section == "lfs" or (section == "filter" and subsection == "lfs"):
            has_filter_lfs = True
    for skey_val in signing_keys:
        if skey_val.startswith("key::") or _GIT_SSH_INLINE_PUBKEY_RE.match(skey_val) is not None:
            continue
        has_path_prefix = skey_val.startswith(("/", "./", "../", "~")) or "/" in skey_val
        is_ssh = gpg_format == "ssh" or (
            signing_state is not None and str(eff_wt_root) in signing_state.ssh_worktrees
        )
        exists_in_wt = False
        if not has_path_prefix and not is_ssh and _GIT_OPENPGP_KEYID_RE.fullmatch(skey_val) is None:
            with contextlib.suppress(OSError, ValueError):
                exists_in_wt = os.path.lexists(eff_wt_root / skey_val)
        if is_ssh or has_path_prefix or exists_in_wt:
            target = _resolve_git_signingkey_path(
                skey_val,
                eff_wt_root=eff_wt_root,
                eff_is_bare=eff_is_bare,
                ws_real=ws_real,
                user_home_real=user_home_real,
                home_rw_real=home_rw_real,
                tmp_rw_real=tmp_rw_real,
            )
            if target is not None and target not in non_config_ro_files:
                non_config_ro_files.append(target)
            if not eff_is_bare and not skey_val.startswith(("/", "~")):
                skey_dd, skey_tail = _split_relative_git_target(skey_val, label="workspace git user.signingkey")
                if relative_targets_out is not None:
                    relative_targets_out.add(skey_tail)
                if gitdir_real is not None:
                    for cand_val in _gitdir_relative_target_candidates(
                        skey_val, skey_dd, skey_tail, gitdir_real=gitdir_real, eff_wt_root=eff_wt_root
                    ):
                        gd_skey_target = _resolve_git_signingkey_path(
                            cand_val,
                            eff_wt_root=gitdir_real,
                            eff_is_bare=eff_is_bare,
                            ws_real=ws_real,
                            user_home_real=user_home_real,
                            home_rw_real=home_rw_real,
                            tmp_rw_real=tmp_rw_real,
                        )
                        if gd_skey_target is not None and gd_skey_target not in non_config_ro_files:
                            non_config_ro_files.append(gd_skey_target)
        elif signing_state is not None:
            signing_state.deferred.append((skey_val, eff_wt_root, eff_is_bare, gitdir_real))
    if has_filter_lfs and _is_path_equal_or_under(eff_wt_root, ws_real):
        lfscfg = eff_wt_root / ".lfsconfig"
        _assert_no_symlink_components(lfscfg, base=ws_real, label="workspace .lfsconfig")
        lfs_info = _lstat_or_none_enoent(lfscfg, label="workspace .lfsconfig")
        if lfs_info is not None and not stat.S_ISREG(lfs_info.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "workspace .lfsconfig must be a regular file",
                reason_code="sandbox_spec_invalid",
            )
        if lfscfg not in non_config_ro_files:
            non_config_ro_files.append(lfscfg)
    return include_files, non_config_ro_files, ro_dirs, ext_includes


def _parse_in_workspace_git_config_includes(
    config_file: Path,
    ws_real: Path,
    *,
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> list[Path]:
    """Return in-workspace ``[include]`` / ``[includeIf]`` target file paths from a Git config file."""
    includes, _non_cfg, _hooks, _ext = _parse_in_workspace_git_config_directives(
        config_file,
        ws_real,
        user_home_real=user_home_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    return includes


def _darwin_fd_realpath(fd: int) -> Path | None:
    if sys.platform != "darwin" or _fcntl is None:
        return None
    try:
        raw = _fcntl.fcntl(fd, 50, bytes(1024))
        canon = raw.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
        return Path(canon) if canon else None
    except OSError:
        return None


def _clear_bsd_immutable_flags_no_follow(
    path: Path,
    *,
    my_uid: int,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
) -> bool:
    """Clear user immutable/append BSD flags on a verified owner-owned non-symlink entry."""
    if sys.platform != "darwin" or not hasattr(os, "chflags"):
        return False
    clear_mask = getattr(stat, "UF_IMMUTABLE", 0) | getattr(stat, "UF_APPEND", 0)
    if not clear_mask:
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or st.st_uid != my_uid:
        return False
    if expected_dev is not None and st.st_dev != expected_dev:
        return False
    if expected_ino is not None and st.st_ino != expected_ino:
        return False
    cur_flags = int(getattr(st, "st_flags", 0))
    if (cur_flags & clear_mask) == 0:
        return False
    new_flags = cur_flags & ~clear_mask
    try:
        lchflags = getattr(os, "lchflags", None)
        if callable(lchflags):
            lchflags(path, new_flags)
        else:
            chflags = getattr(os, "chflags")
            chflags(path, new_flags, follow_symlinks=False)
        return True
    except (OSError, NotImplementedError, TypeError):
        return False


def _rename_quarantine_entry(
    dir_fd: int,
    src_name: str,
    dst_name: str,
    *,
    my_uid: int,
) -> None:
    """Rename ``src_name`` to ``dst_name`` under ``dir_fd``, clearing BSD immutable flags on Darwin retry."""
    try:
        os.rename(src_name, dst_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        return
    except OSError as exc:
        if sys.platform != "darwin" or exc.errno not in (errno.EPERM, errno.EACCES):
            raise
    cleared = False
    parent_path = _darwin_fd_realpath(dir_fd)
    if parent_path is not None:
        try:
            pst = os.fstat(dir_fd)
            if _clear_bsd_immutable_flags_no_follow(
                parent_path,
                my_uid=my_uid,
                expected_dev=pst.st_dev,
                expected_ino=pst.st_ino,
            ):
                cleared = True
        except OSError:
            pass
        try:
            est = os.lstat(src_name, dir_fd=dir_fd)
            if not stat.S_ISLNK(est.st_mode) and _clear_bsd_immutable_flags_no_follow(
                parent_path / src_name,
                my_uid=my_uid,
                expected_dev=est.st_dev,
                expected_ino=est.st_ino,
            ):
                cleared = True
        except OSError:
            pass
    if not cleared:
        os.rename(src_name, dst_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        return
    os.rename(src_name, dst_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _open_dir_fd_with_temp_owner_0700(
    name: str | Path,
    *,
    parent_fd: int | None,
    root_dev: int | None,
    root_mnt_id: int | None,
    my_uid: int,
    allow_clear_immutable: bool = False,
) -> tuple[int, int | None, os.stat_result | None, str | None]:
    """Open a non-symlink directory pinned by ``parent_fd``, widening owner mode to ``0o700`` if needed.

    Returns ``(dir_fd, restore_mode, fstat_result, fatal_error)`` where ``dir_fd == -1`` and
    ``fatal_error is None`` indicates a benign skip (absent, symlink, non-dir, cross-mount, or
    unowned non-readable directory), while a non-None ``fatal_error`` signals a resource or
    owner-permission failure (``EMFILE``/``ENFILE``/``EPERM``/``EACCES``/``mnt_id`` loss) that
    callers must fail closed on.
    """
    if sys.platform == "win32":
        return -1, None, None, None
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_path = getattr(os, "O_PATH", 0)
    benign_errnos = {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}
    fatal_errnos = {errno.EMFILE, errno.ENFILE, errno.EIO, errno.ENOMEM}

    def _validate_st(fd: int, st: os.stat_result) -> tuple[bool, str | None]:
        if not stat.S_ISDIR(st.st_mode):
            return False, None
        if root_dev is not None and st.st_dev != root_dev:
            return False, None
        if sys.platform.startswith("linux"):
            fmnt = _fd_mnt_id_linux(fd)
            if fmnt is None:
                return False, f"mnt_id_unavailable({name})"
            if root_mnt_id is not None and fmnt != root_mnt_id:
                return False, None
        return True, None

    # Linux O_PATH fast/race-free path: handles chmod 0000/0111/0500/0555 with zero path TOCTOU.
    if sys.platform.startswith("linux") and o_path:
        try:
            if parent_fd is None:
                pfd = os.open(name, o_path | o_dir | o_nofollow | o_cloexec)
            else:
                pfd = os.open(str(name), o_path | o_dir | o_nofollow | o_cloexec, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in benign_errnos:
                return -1, None, None, None
            return -1, None, None, f"open_path({name}): {exc}"
        restore_mode: int | None = None
        try:
            pst = os.fstat(pfd)
            ok, ferr = _validate_st(pfd, pst)
            if not ok:
                return -1, None, None, ferr
            orig_mode = stat.S_IMODE(pst.st_mode)
            if pst.st_uid == my_uid and (orig_mode & 0o700) != 0o700:
                try:
                    os.chmod(f"/proc/self/fd/{pfd}", orig_mode | 0o700)
                    restore_mode = orig_mode
                except OSError as exc:
                    return -1, None, None, f"chmod({name}): {exc}"
            try:
                cfd = os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | o_dir | o_cloexec)
            except OSError as exc:
                if restore_mode is not None:
                    with contextlib.suppress(OSError):
                        os.chmod(f"/proc/self/fd/{pfd}", restore_mode)
                if exc.errno in benign_errnos:
                    return -1, None, None, None
                if pst.st_uid != my_uid and exc.errno in (errno.EACCES, errno.EPERM):
                    return -1, None, None, None
                return -1, None, None, f"open_rdonly({name}): {exc}"
            try:
                cst = os.fstat(cfd)
                ok2, ferr2 = _validate_st(cfd, cst)
                if cst.st_dev != pst.st_dev or cst.st_ino != pst.st_ino or not ok2:
                    with contextlib.suppress(OSError):
                        os.close(cfd)
                    if restore_mode is not None:
                        with contextlib.suppress(OSError):
                            os.chmod(f"/proc/self/fd/{pfd}", restore_mode)
                    return -1, None, None, ferr2
                return cfd, restore_mode, cst, None
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(cfd)
                if restore_mode is not None:
                    with contextlib.suppress(OSError):
                        os.chmod(f"/proc/self/fd/{pfd}", restore_mode)
                raise
        finally:
            with contextlib.suppress(OSError):
                os.close(pfd)

    # Non-Linux POSIX (macOS/BSD): try O_RDONLY first, falling back to dir_fd fchmodat on EACCES.
    restore_mode = None

    def _restore_chmod_by_name(mode_val: int) -> None:
        with contextlib.suppress(OSError, NotImplementedError):
            if parent_fd is None:
                os.chmod(name, mode_val, follow_symlinks=False)
            else:
                os.chmod(str(name), mode_val, dir_fd=parent_fd, follow_symlinks=False)

    try:
        if parent_fd is None:
            cfd = os.open(name, os.O_RDONLY | o_dir | o_nofollow | o_cloexec)
        else:
            cfd = os.open(str(name), os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=parent_fd)
    except PermissionError as perm_exc:
        try:
            lst = os.lstat(name) if parent_fd is None else os.lstat(str(name), dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in benign_errnos:
                return -1, None, None, None
            return -1, None, None, f"lstat({name}): {exc}"
        if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
            return -1, None, None, None
        if root_dev is not None and lst.st_dev != root_dev:
            return -1, None, None, None
        if lst.st_uid != my_uid:
            return -1, None, None, None
        orig_mode = stat.S_IMODE(lst.st_mode)
        try:
            if parent_fd is None:
                os.chmod(name, orig_mode | 0o700, follow_symlinks=False)
            else:
                os.chmod(str(name), orig_mode | 0o700, dir_fd=parent_fd, follow_symlinks=False)
            restore_mode = orig_mode
        except OSError as exc:
            cleared = False
            if allow_clear_immutable and sys.platform == "darwin" and exc.errno in (errno.EPERM, errno.EACCES):
                target_path = Path(name) if parent_fd is None else (
                    (p / str(name)) if (p := _darwin_fd_realpath(parent_fd)) is not None else None
                )
                if target_path is not None:
                    cleared = _clear_bsd_immutable_flags_no_follow(
                        target_path,
                        my_uid=my_uid,
                        expected_dev=lst.st_dev,
                        expected_ino=lst.st_ino,
                    )
            if cleared:
                try:
                    if parent_fd is None:
                        os.chmod(name, orig_mode | 0o700, follow_symlinks=False)
                    else:
                        os.chmod(str(name), orig_mode | 0o700, dir_fd=parent_fd, follow_symlinks=False)
                    restore_mode = orig_mode
                except (OSError, NotImplementedError) as retry_exc:
                    return -1, None, None, f"fchmodat({name}): {retry_exc}"
            else:
                return -1, None, None, f"fchmodat({name}): {exc}"
        except NotImplementedError as exc:
            return -1, None, None, f"fchmodat({name}): {exc}"
        try:
            if parent_fd is None:
                cfd = os.open(name, os.O_RDONLY | o_dir | o_nofollow | o_cloexec)
            else:
                cfd = os.open(str(name), os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=parent_fd)
        except OSError as exc:
            _restore_chmod_by_name(restore_mode)
            if exc.errno in benign_errnos:
                return -1, None, None, None
            return -1, None, None, f"reopen({name}): {exc}"
        try:
            cst = os.fstat(cfd)
            ok, ferr = _validate_st(cfd, cst)
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.close(cfd)
            _restore_chmod_by_name(restore_mode)
            return -1, None, None, f"fstat({name}): {exc}"
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(cfd)
            _restore_chmod_by_name(restore_mode)
            raise
        if cst.st_dev != lst.st_dev or cst.st_ino != lst.st_ino or not ok:
            with contextlib.suppress(OSError):
                os.close(cfd)
            _restore_chmod_by_name(restore_mode)
            return -1, None, None, ferr
        return cfd, restore_mode, cst, None
    except OSError as exc:
        if exc.errno in benign_errnos:
            return -1, None, None, None
        if exc.errno in fatal_errnos or exc.errno in (errno.EACCES, errno.EPERM):
            return -1, None, None, f"open({name}): {exc}"
        return -1, None, None, f"open({name}): {exc}"

    try:
        cst = os.fstat(cfd)
        ok, ferr = _validate_st(cfd, cst)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.close(cfd)
        return -1, None, None, f"fstat({name}): {exc}"
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(cfd)
        raise
    if not ok:
        with contextlib.suppress(OSError):
            os.close(cfd)
        return -1, None, None, ferr
    orig_mode = stat.S_IMODE(cst.st_mode)
    if cst.st_uid == my_uid and (orig_mode & 0o700) != 0o700:
        try:
            os.fchmod(cfd, orig_mode | 0o700)
            restore_mode = orig_mode
        except OSError as exc:
            cleared = False
            if allow_clear_immutable and sys.platform == "darwin" and exc.errno in (errno.EPERM, errno.EACCES):
                cfd_path = _darwin_fd_realpath(cfd)
                if cfd_path is not None:
                    cleared = _clear_bsd_immutable_flags_no_follow(
                        cfd_path,
                        my_uid=my_uid,
                        expected_dev=cst.st_dev,
                        expected_ino=cst.st_ino,
                    )
            if cleared:
                try:
                    os.fchmod(cfd, orig_mode | 0o700)
                    restore_mode = orig_mode
                except OSError as retry_exc:
                    with contextlib.suppress(OSError):
                        os.close(cfd)
                    return -1, None, None, f"fchmod({name}): {retry_exc}"
            else:
                with contextlib.suppress(OSError):
                    os.close(cfd)
                return -1, None, None, f"fchmod({name}): {exc}"
    return cfd, restore_mode, cst, None


def _restore_widened_dir_mode(
    root_fd: int,
    rel_parts: tuple[str, ...],
    orig_mode: int,
    *,
    root_dev: int,
    root_mnt_id: int | None,
    my_uid: int,
    expected_ino: int | None = None,
) -> None:
    """Restore ``orig_mode`` on ``rel_parts`` under ``root_fd`` using at most 2 open FDs."""
    if sys.platform == "win32" or not rel_parts:
        return
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_path = getattr(os, "O_PATH", 0)
    open_flag = (o_path if (sys.platform.startswith("linux") and o_path) else os.O_RDONLY) | o_dir | o_nofollow | o_cloexec
    cur_fd = root_fd
    owns_cur = False
    try:
        for seg in rel_parts:
            try:
                nxt_fd = os.open(seg, open_flag, dir_fd=cur_fd)
            except OSError:
                return
            prev_fd = cur_fd if owns_cur else None
            cur_fd = nxt_fd
            owns_cur = True
            if prev_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(prev_fd)
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_dev != root_dev:
                return
            if sys.platform.startswith("linux"):
                fmnt = _fd_mnt_id_linux(cur_fd)
                if root_mnt_id is not None and (fmnt is None or fmnt != root_mnt_id):
                    return
        st_leaf = os.fstat(cur_fd)
        if st_leaf.st_uid != my_uid:
            return
        if expected_ino is not None and st_leaf.st_ino != expected_ino:
            return
        if sys.platform.startswith("linux") and o_path:
            with contextlib.suppress(OSError):
                os.chmod(f"/proc/self/fd/{cur_fd}", orig_mode)
        else:
            with contextlib.suppress(OSError):
                os.fchmod(cur_fd, orig_mode)
    finally:
        if owns_cur:
            with contextlib.suppress(OSError):
                os.close(cur_fd)


class _BoundedDirFdWalker:
    """Iterative sliding-window ``dir_fd`` opener holding at most ``_MAX_HELD_DIR_FDS`` open FDs."""

    def __init__(
        self,
        root_fd: int,
        *,
        root_dev: int,
        root_mnt_id: int | None,
        my_uid: int,
        allow_clear_immutable: bool = False,
    ) -> None:
        self._root_fd = root_fd
        self._root_dev = root_dev
        self._root_mnt_id = root_mnt_id
        self._my_uid = my_uid
        self._allow_clear_immutable = allow_clear_immutable
        self._window: list[tuple[tuple[str, ...], int]] = []
        self._widened_order: list[tuple[tuple[str, ...], int, int]] = []
        self._widened_seen: set[tuple[str, ...]] = set()
        self._expected_inos: dict[tuple[str, ...], int] = {}

    def open_rel(self, target_parts: tuple[str, ...]) -> tuple[int, str | None]:
        """Return a valid ``dir_fd`` for ``target_parts`` (owned by this walker) or ``(-1, err)``."""
        if not target_parts:
            return self._root_fd, None
        while self._window:
            w_parts, w_fd = self._window[-1]
            if len(w_parts) <= len(target_parts) and target_parts[: len(w_parts)] == w_parts:
                break
            self._window.pop()
            os.close(w_fd)
        if self._window:
            cur_parts, cur_fd = self._window[-1]
        else:
            cur_parts, cur_fd = (), self._root_fd

        for seg in target_parts[len(cur_parts) :]:
            cfd, restore_mode, cst, ferr = _open_dir_fd_with_temp_owner_0700(
                seg,
                parent_fd=cur_fd,
                root_dev=self._root_dev,
                root_mnt_id=self._root_mnt_id,
                my_uid=self._my_uid,
                allow_clear_immutable=self._allow_clear_immutable,
            )
            if cfd < 0 or cst is None:
                if cfd >= 0:
                    os.close(cfd)
                return -1, ferr
            next_parts = (*cur_parts, seg)
            prev_ino = self._expected_inos.get(next_parts)
            if prev_ino is not None and cst.st_ino != prev_ino:
                os.close(cfd)
                return -1, f"directory inode changed during traversal: {'/'.join(next_parts)}"
            self._expected_inos[next_parts] = cst.st_ino
            if restore_mode is not None and next_parts not in self._widened_seen:
                self._widened_seen.add(next_parts)
                self._widened_order.append((next_parts, restore_mode, cst.st_ino))
            self._window.append((next_parts, cfd))
            if len(self._window) > _MAX_HELD_DIR_FDS:
                _ev_parts, ev_fd = self._window.pop(0)
                os.close(ev_fd)
            cur_parts, cur_fd = next_parts, cfd
        return cur_fd, None

    def widened_untraversable_inodes(self) -> frozenset[tuple[int, int]]:
        """Return ``(st_dev, st_ino)`` pairs widened from modes lacking owner read or execute."""
        return frozenset(
            (self._root_dev, ino)
            for _parts, orig_mode, ino in self._widened_order
            if (orig_mode & 0o500) != 0o500
        )

    def close_and_restore(self) -> None:
        while self._window:
            _w_parts, w_fd = self._window.pop()
            with contextlib.suppress(OSError):
                os.close(w_fd)
        for w_parts, orig_mode, orig_ino in reversed(self._widened_order):
            _restore_widened_dir_mode(
                self._root_fd,
                w_parts,
                orig_mode,
                root_dev=self._root_dev,
                root_mnt_id=self._root_mnt_id,
                my_uid=self._my_uid,
                expected_ino=orig_ino,
            )
        self._widened_order.clear()
        self._widened_seen.clear()
        self._expected_inos.clear()


def _discover_preexisting_nested_git_entries_with_bounds(
    ws_real: Path,
    *,
    case_insensitive: bool | None = None,
    ignore_paths: frozenset[str] = frozenset(),
    user_home_real: Path | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
    nested_bare_candidates: set[str] | None = None,
) -> tuple[list[Path], frozenset[str], int]:
    """Find pre-existing nested ``<subdir>/.git`` entries via iterative FD-bounded DFS plus ``.gitmodules``.

    Counts directories (not regular files), temporarily widens owner-owned restricted
    directories (``0000``/``0111``/``0400``/``0500``) and restores them on unwind, and
    returns any subtrees exceeding traversal bounds so callers can mount them read-only.
    """
    found: dict[str, Path] = {}
    skipped_dirs: set[str] = set()
    visited_dirs = 0
    ci = (sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)

    if sys.platform != "win32" and os.path.lexists(ws_real) and not os.path.islink(ws_real):
        my_uid = os.geteuid()
        root_fd, root_restore_mode, root_st, root_err = _open_dir_fd_with_temp_owner_0700(
            ws_real,
            parent_fd=None,
            root_dev=None,
            root_mnt_id=None,
            my_uid=my_uid,
        )
        if root_err is not None:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unable to inspect workspace {ws_real} for nested .git entries: {root_err}",
                reason_code="sandbox_spec_invalid",
            )
        if root_fd >= 0 and root_st is not None:
            root_dev = root_st.st_dev
            root_mnt_id = _fd_mnt_id_linux(root_fd)
            if sys.platform.startswith("linux") and root_mnt_id is None:
                if root_restore_mode is not None:
                    with contextlib.suppress(OSError):
                        os.fchmod(root_fd, root_restore_mode)
                with contextlib.suppress(OSError):
                    os.close(root_fd)
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"unable to verify mount ID for workspace {ws_real}",
                    reason_code="sandbox_spec_invalid",
                )
            walker = _BoundedDirFdWalker(
                root_fd,
                root_dev=root_dev,
                root_mnt_id=root_mnt_id,
                my_uid=my_uid,
            )
            try:
                non_exec_ancestors: set[tuple[str, ...]] = set()
                stack: list[tuple[tuple[str, ...], int]] = [((), 0)]
                while stack:
                    rel_parts, depth = stack.pop()
                    rel_prefix = "/".join(rel_parts)
                    cur_path = ws_real.joinpath(*rel_parts) if rel_parts else ws_real
                    prev_widened_len = len(walker._widened_order)
                    cur_fd, open_err = walker.open_rel(rel_parts)
                    if open_err is not None:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"unable to inspect workspace directory {cur_path}: {open_err}",
                            reason_code="sandbox_spec_invalid",
                        )
                    for w_parts, w_orig_mode, _w_ino in walker._widened_order[prev_widened_len:]:
                        if (w_orig_mode & 0o100) == 0:
                            non_exec_ancestors.add(w_parts)
                    top_nx: tuple[str, ...] | None = None
                    if non_exec_ancestors and rel_parts:
                        for idx in range(1, len(rel_parts) + 1):
                            prefix_parts = rel_parts[:idx]
                            if prefix_parts in non_exec_ancestors:
                                top_nx = prefix_parts
                                break
                    if cur_fd < 0:
                        if rel_prefix and os.path.lexists(cur_path) and not os.path.islink(cur_path) and os.path.isdir(cur_path):
                            skipped_dirs.add("/".join(top_nx) if top_nx is not None else rel_prefix)
                        continue
                    child_dirs: list[tuple[tuple[str, ...], str]] = []
                    bare_marker_names: list[str] = []
                    has_dotgit_child = False
                    try:
                        with os.scandir(cur_fd) as it:
                            for entry in it:
                                name = entry.name
                                entry_path = cur_path / name
                                if str(entry_path) in ignore_paths:
                                    continue
                                if _is_git_entry_name(name, case_insensitive=case_insensitive):
                                    if rel_prefix and _is_valid_dotgit_entry(
                                        entry_path,
                                        case_insensitive=ci,
                                        dir_fd=cur_fd,
                                        entry_name=name,
                                        widened_inodes=walker.widened_untraversable_inodes(),
                                    ):
                                        has_dotgit_child = True
                                    _require_baseline_path(entry_path.relative_to(ws_real).as_posix())
                                    if not rel_prefix:
                                        if not entry.is_symlink():
                                            try:
                                                if entry.is_dir(follow_symlinks=False):
                                                    child_dirs.append(((*rel_parts, name), name))
                                            except OSError:
                                                pass
                                        continue
                                    if entry.is_symlink():
                                        raise SandboxRuntimeError(
                                            "sandbox_spec_invalid",
                                            f"nested workspace .git must not be a symlink: {entry_path}",
                                            reason_code="sandbox_spec_invalid",
                                        )
                                    if top_nx is not None:
                                        # Ancestor lacks owner execute bit (e.g. 0000/0400) so bwrap
                                        # cannot traverse into entry_path once restored; mount top_nx
                                        # itself read-only and fully audit pointers/includes fail-closed.
                                        top_nx_path = ws_real.joinpath(*top_nx)
                                        nx_git_queue: list[tuple[Path, Path, int]] = []
                                        nx_cfg_queue: list[tuple[Path, Path, Path, bool, int]] = []
                                        nx_seen_git: set[tuple[str, str]] = set()
                                        nx_seen_cfg: set[tuple[str, str, str, bool]] = set()
                                        nx_admin_roots: list[_GitAdminRoot] = []
                                        nx_visited_containers: set[Path] = set()
                                        nx_validated_admin: set[Path] = set()
                                        nx_admin_budget: list[int] = [0]
                                        nx_admin_scan_budget: list[int] = [0]
                                        if entry.is_file(follow_symlinks=False):
                                            ptr = _parse_in_workspace_gitdir(
                                                entry_path,
                                                ws_real,
                                                base_dir=entry_path.parent,
                                                home_rw_real=home_rw_real,
                                                tmp_rw_real=tmp_rw_real,
                                            )
                                            if ptr is None or not _is_path_equal_or_under(
                                                ptr, top_nx_path, case_insensitive=ci
                                            ):
                                                raise SandboxRuntimeError(
                                                    "sandbox_spec_invalid",
                                                    f"untraversable directory {top_nx_path} contains external .git pointer: {entry_path}",
                                                    reason_code="sandbox_spec_invalid",
                                                )
                                            nx_git_queue.append((ptr, entry_path.parent, 1))
                                        elif entry.is_dir(follow_symlinks=False):
                                            nx_git_queue.append((entry_path, entry_path.parent, 0))
                                        else:
                                            raise SandboxRuntimeError(
                                                "sandbox_spec_invalid",
                                                f"untraversable directory {top_nx_path} contains unsupported .git entry: {entry_path}",
                                                reason_code="sandbox_spec_invalid",
                                            )
                                        while nx_git_queue or nx_admin_roots:
                                            while nx_git_queue:
                                                nx_gd, nx_wt, nx_depth = nx_git_queue.pop(0)
                                                if nx_depth > MAX_GITDIR_CHAIN:
                                                    raise SandboxRuntimeError(
                                                        "sandbox_spec_invalid",
                                                        f"untraversable directory {top_nx_path} exceeds git pointer depth: {nx_gd}",
                                                        reason_code="sandbox_spec_invalid",
                                                    )
                                                if not _is_path_equal_or_under(
                                                    nx_gd, top_nx_path, case_insensitive=ci
                                                ):
                                                    raise SandboxRuntimeError(
                                                        "sandbox_spec_invalid",
                                                        f"untraversable directory {top_nx_path} contains external gitdir: {nx_gd}",
                                                        reason_code="sandbox_spec_invalid",
                                                    )
                                                nx_gkey = (str(nx_gd), str(nx_wt))
                                                if nx_gkey in nx_seen_git:
                                                    continue
                                                nx_seen_git.add(nx_gkey)
                                                gd_st = _lstat_or_none_enoent(nx_gd, label="untraversable workspace .git")
                                                if gd_st is None:
                                                    continue
                                                if stat.S_ISLNK(gd_st.st_mode) or not stat.S_ISDIR(gd_st.st_mode):
                                                    raise SandboxRuntimeError(
                                                        "sandbox_spec_invalid",
                                                        f"untraversable directory {top_nx_path} contains invalid gitdir: {nx_gd}",
                                                        reason_code="sandbox_spec_invalid",
                                                    )
                                                _validate_child_gitdir(nx_gd, ws_real)
                                                cd_st = _lstat_or_none_enoent(
                                                    nx_gd / "commondir",
                                                    label="untraversable workspace .git/commondir",
                                                )
                                                if cd_st is not None:
                                                    raise SandboxRuntimeError(
                                                        "sandbox_spec_invalid",
                                                        f"untraversable directory {top_nx_path} contains .git/commondir: {nx_gd}",
                                                        reason_code="sandbox_spec_invalid",
                                                    )
                                                nx_backlink = _resolve_worktree_backlink_root(
                                                    nx_gd,
                                                    ws_real,
                                                    home_rw_real=home_rw_real,
                                                    tmp_rw_real=tmp_rw_real,
                                                )
                                                if nx_backlink is not None and not _is_path_equal_or_under(
                                                    nx_backlink, top_nx_path, case_insensitive=ci
                                                ):
                                                    raise SandboxRuntimeError(
                                                        "sandbox_spec_invalid",
                                                        f"untraversable directory {top_nx_path} contains gitdir targeting outside subtree: {nx_gd}",
                                                        reason_code="sandbox_spec_invalid",
                                                    )
                                                nx_core_wts, nx_is_bare = _resolve_gitdir_core_worktree_info_all(
                                                    nx_gd,
                                                    ws_real,
                                                    user_home_real=user_home_real,
                                                    home_rw_real=home_rw_real,
                                                    tmp_rw_real=tmp_rw_real,
                                                )
                                                for nx_core_wt in nx_core_wts:
                                                    if not _is_path_equal_or_under(
                                                        nx_core_wt, top_nx_path, case_insensitive=ci
                                                    ):
                                                        raise SandboxRuntimeError(
                                                            "sandbox_spec_invalid",
                                                            f"untraversable directory {top_nx_path} contains core.worktree targeting outside subtree: {nx_gd}",
                                                            reason_code="sandbox_spec_invalid",
                                                        )
                                                for nx_wt_cand in _worktree_root_union(nx_wt, nx_backlink, *nx_core_wts):
                                                    _check_existing_gitmodules(nx_wt_cand, ws_real)
                                                    for cfg_leaf in ("config", "config.worktree"):
                                                        cfg_p = nx_gd / cfg_leaf
                                                        cfg_st = _lstat_or_none_enoent(
                                                            cfg_p,
                                                            label=f"untraversable workspace .git/{cfg_leaf}",
                                                        )
                                                        if cfg_st is not None:
                                                            nx_cfg_queue.append(
                                                                (cfg_p, nx_wt_cand, nx_gd, nx_is_bare, nx_depth)
                                                            )
                                                nx_admin_roots.append((nx_gd, nx_depth, (nx_gd,), nx_is_bare))
                                            if nx_admin_roots:
                                                def _nx_enqueue_cfg(
                                                    c: Path, w: Path, g: Path | None, b: bool, d: int
                                                ) -> None:
                                                    if not _is_path_equal_or_under(
                                                        c, top_nx_path, case_insensitive=ci
                                                    ) or not _is_path_equal_or_under(
                                                        w, top_nx_path, case_insensitive=ci
                                                    ):
                                                        raise SandboxRuntimeError(
                                                            "sandbox_spec_invalid",
                                                            f"untraversable directory {top_nx_path} contains git metadata targeting outside subtree: {c}",
                                                            reason_code="sandbox_spec_invalid",
                                                        )
                                                    nx_cfg_queue.append((c, w, g or c.parent, b, d))

                                                def _nx_enqueue_in_ws(p: Path, w: Path, d: int) -> None:
                                                    if not _is_path_equal_or_under(
                                                        p, top_nx_path, case_insensitive=ci
                                                    ) or not _is_path_equal_or_under(
                                                        w, top_nx_path, case_insensitive=ci
                                                    ):
                                                        raise SandboxRuntimeError(
                                                            "sandbox_spec_invalid",
                                                            f"untraversable directory {top_nx_path} contains external gitdir: {p}",
                                                            reason_code="sandbox_spec_invalid",
                                                        )
                                                    nx_git_queue.append((p, w, d))

                                                def _nx_enqueue_ext(
                                                    p: Path, _w: Path, _lg: Path | None, _d: int
                                                ) -> None:
                                                    raise SandboxRuntimeError(
                                                        "sandbox_spec_invalid",
                                                        f"untraversable directory {top_nx_path} contains external gitdir: {p}",
                                                        reason_code="sandbox_spec_invalid",
                                                    )

                                                def _nx_check_gm(w: Path) -> None:
                                                    if not _is_path_equal_or_under(
                                                        w, top_nx_path, case_insensitive=ci
                                                    ):
                                                        raise SandboxRuntimeError(
                                                            "sandbox_spec_invalid",
                                                            f"untraversable directory {top_nx_path} contains worktree outside subtree",
                                                            reason_code="sandbox_spec_invalid",
                                                        )
                                                    _check_existing_gitmodules(w, ws_real)

                                                _scan_gitdir_worktrees_and_modules(
                                                    nx_admin_roots,
                                                    ws_real=ws_real,
                                                    user_home_real=user_home_real,
                                                    home_rw_real=home_rw_real,
                                                    tmp_rw_real=tmp_rw_real,
                                                    visited_containers=nx_visited_containers,
                                                    validated_admin_gitdirs=nx_validated_admin,
                                                    budget=nx_admin_budget,
                                                    enqueue_config=_nx_enqueue_cfg,
                                                    enqueue_in_ws_gitdir=_nx_enqueue_in_ws,
                                                    enqueue_ext_gitdir=_nx_enqueue_ext,
                                                    check_gitmodules=_nx_check_gm,
                                                    case_insensitive=ci,
                                                    scan_budget=nx_admin_scan_budget,
                                                )
                                        nx_signing_state = _GitSigningKeyState(set(), [])
                                        while nx_cfg_queue:
                                            nx_cfg, nx_wt, nx_gd_root, nx_bare, nx_depth = nx_cfg_queue.pop(0)
                                            if nx_depth > MAX_GITDIR_CHAIN:
                                                raise SandboxRuntimeError(
                                                    "sandbox_spec_invalid",
                                                    f"untraversable directory {top_nx_path} exceeds git config include depth: {nx_cfg}",
                                                    reason_code="sandbox_spec_invalid",
                                                )
                                            nx_ckey = (str(nx_cfg), str(nx_wt), str(nx_gd_root), nx_bare)
                                            if nx_ckey in nx_seen_cfg:
                                                continue
                                            nx_seen_cfg.add(nx_ckey)
                                            nx_incs, nx_ro_f, nx_ro_d, nx_ext = _parse_in_workspace_git_config_directives(
                                                nx_cfg,
                                                ws_real,
                                                worktree_root=nx_wt,
                                                gitdir_root=nx_gd_root,
                                                is_bare=nx_bare,
                                                signing_state=nx_signing_state,
                                                user_home_real=user_home_real,
                                                home_rw_real=home_rw_real,
                                                tmp_rw_real=tmp_rw_real,
                                            )
                                            if nx_ext or any(
                                                not _is_path_equal_or_under(p, top_nx_path, case_insensitive=ci)
                                                for p in (*nx_incs, *nx_ro_f, *nx_ro_d)
                                            ):
                                                raise SandboxRuntimeError(
                                                    "sandbox_spec_invalid",
                                                    f"untraversable directory {top_nx_path} contains git config targeting outside subtree: {nx_cfg}",
                                                    reason_code="sandbox_spec_invalid",
                                                )
                                            for sub_inc in nx_incs:
                                                nx_cfg_queue.append((sub_inc, nx_wt, nx_gd_root, nx_bare, nx_depth + 1))
                                        for def_sk, _def_wt in _resolve_deferred_ssh_signingkeys(
                                            nx_signing_state,
                                            ws_real=ws_real,
                                            user_home_real=user_home_real,
                                            home_rw_real=home_rw_real,
                                            tmp_rw_real=tmp_rw_real,
                                        ):
                                            if not _is_path_equal_or_under(def_sk, top_nx_path, case_insensitive=ci):
                                                raise SandboxRuntimeError(
                                                    "sandbox_spec_invalid",
                                                    f"untraversable directory {top_nx_path} contains git config targeting outside subtree: {entry_path}",
                                                    reason_code="sandbox_spec_invalid",
                                                )
                                        skipped_dirs.add("/".join(top_nx))
                                    else:
                                        found[str(entry_path)] = entry_path
                                        try:
                                            if entry.is_dir(follow_symlinks=False):
                                                child_dirs.append(((*rel_parts, name), f"{rel_prefix}/{name}"))
                                        except OSError:
                                            pass
                                    continue
                                if nested_bare_candidates is not None and rel_prefix:
                                    if (
                                        name.casefold() in _GIT_BARE_MARKER_NAMES_CF
                                        if ci
                                        else name in _GIT_BARE_MARKER_NAMES
                                    ):
                                        bare_marker_names.append(name)
                                if entry.is_symlink():
                                    continue
                                try:
                                    if entry.is_dir(follow_symlinks=False):
                                        child_parts = (*rel_parts, name)
                                        child_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                                        child_dirs.append((child_parts, child_rel))
                                except OSError:
                                    continue
                    except OSError as exc:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"unable to scan workspace directory {cur_path}: {exc}",
                            reason_code="sandbox_spec_invalid",
                        ) from exc
                    if (
                        nested_bare_candidates is not None
                        and rel_prefix
                        and not has_dotgit_child
                        and len(bare_marker_names) > 1
                        and _is_bare_git_dir_from_fd(
                            cur_fd,
                            cur_path,
                            bare_marker_names,
                            case_insensitive=ci,
                            allow_config_only=False,
                        )
                    ):
                        if top_nx is not None:
                            raise SandboxRuntimeError(
                                "sandbox_spec_invalid",
                                "untraversable workspace directory contains a bare Git repository",
                                reason_code="sandbox_spec_invalid",
                            )
                        nested_bare_candidates.add(rel_prefix)
                    for child_parts, child_rel in reversed(child_dirs):
                        if depth >= _MAX_NESTED_GIT_WALK_DEPTH or visited_dirs >= _MAX_NESTED_GIT_WALK_DIRS:
                            skipped_dirs.add("/".join(top_nx) if top_nx is not None else child_rel)
                            continue
                        visited_dirs += 1
                        stack.append((child_parts, depth + 1))
            finally:
                walker.close_and_restore()
                if root_restore_mode is not None:
                    with contextlib.suppress(OSError):
                        os.fchmod(root_fd, root_restore_mode)
                with contextlib.suppress(OSError):
                    os.close(root_fd)

    gitmodules = ws_real / ".gitmodules"
    raw_gm = _read_bounded_regular_file(
        gitmodules,
        max_bytes=_MAX_GIT_CONFIG_BYTES,
        label="workspace .gitmodules",
    )
    if raw_gm is not None:
        for section, _subsection, key, rel_sub in _iter_git_config_entries(
            raw_gm,
            label="workspace .gitmodules",
            path=gitmodules,
        ):
            if section == "submodule" and key == "path" and rel_sub:
                sub_real = _resolve_git_pointer_target(
                    ws_real,
                    rel_sub,
                    ws_real=ws_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                    label="workspace .gitmodules path",
                )
                if sub_real is not None:
                    sub_git = sub_real / ".git"
                    if os.path.islink(sub_git):
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"nested workspace .git must not be a symlink: {sub_git}",
                            reason_code="sandbox_spec_invalid",
                        )
                    if os.path.lexists(sub_git) and str(sub_git) not in ignore_paths:
                        found[str(sub_git)] = sub_git

    start_ctime_ns = time.time_ns()
    return (
        sorted(found.values(), key=lambda p: (len(p.parts), str(p))),
        frozenset(skipped_dirs),
        start_ctime_ns,
    )


def _discover_preexisting_nested_git_entries(
    ws_real: Path,
    *,
    case_insensitive: bool | None = None,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> list[Path]:
    """Find pre-existing nested ``<subdir>/.git`` entries via iterative FD-bounded DFS plus ``.gitmodules``."""
    entries, _skipped, _ctime_ns = _discover_preexisting_nested_git_entries_with_bounds(
        ws_real,
        case_insensitive=case_insensitive,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    return entries


def _collapse_rel_subtrees(rel_dirs: Iterable[str]) -> list[str]:
    """Collapse relative directory paths shallowest-first and enforce ``_MAX_SKIPPED_RO_DIRS``."""
    collapsed: list[str] = []
    collapsed_paths: list[Path] = []
    for rel in sorted(set(rel_dirs), key=lambda r: (len(Path(r).parts), r)):
        p = Path(rel)
        if any(_is_path_equal_or_under(p, anc) for anc in collapsed_paths):
            continue
        collapsed.append(rel)
        collapsed_paths.append(p)
        if len(collapsed) > _MAX_SKIPPED_RO_DIRS:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace directory tree exceeds safe git-hardening scan limit (>{_MAX_SKIPPED_RO_DIRS} skipped subtrees)",
                reason_code="sandbox_spec_invalid",
            )
    return collapsed


def _resolve_linked_worktree_root(
    git_dir: Path,
    ws_real: Path,
    *,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> Path | None:
    """If ``git_dir / 'gitdir'`` points to a worktree ``.git`` inside ``ws_real``, return its parent worktree dir."""
    gitdir_back = git_dir / "gitdir"
    if not os.path.lexists(gitdir_back) or os.path.islink(gitdir_back):
        return None
    raw = _read_small_git_pointer_file(gitdir_back, "workspace .git/gitdir")
    if not raw or raw != raw.strip():
        return None
    target = _resolve_git_pointer_target(
        git_dir,
        raw,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        label="workspace .git/gitdir target",
    )
    if target is not None and _is_path_equal_or_under(target.parent, ws_real):
        return target.parent
    return None


def _seatbelt_regex_escape(text: str) -> str:
    """Quote literal path characters for POSIX ERE, independently of SBPL syntax."""
    return "".join("\\" + ch if ch in r"\.^$*+?()[]{}|" else ch for ch in text)


def _seatbelt_git_regex(pattern: str, params: dict[str, str]) -> str:
    # SBPL raw regex literals end at the first double quote and are capped at
    # 1024 bytes by the parser. Pass quoted, multiline, or long patterns via -D.
    if '"' in pattern or "\n" in pattern or "\r" in pattern or len(pattern.encode("utf-8", errors="surrogateescape")) > 512:
        key = f"GIT_REGEX_{len(params)}"
        params[key] = pattern
        return f'    (regex (param "{key}"))'
    return f'    (regex #"{pattern}")'


@functools.lru_cache(maxsize=1)
def _unicode_casefold_peers() -> dict[str, tuple[str, ...]]:
    """Build a lookup from any cased Unicode character to its Unicode casefold peers."""
    by_fold: dict[str, list[str]] = {}
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        if not (ch.islower() or ch.isupper() or ch.istitle()):
            continue
        by_fold.setdefault(ch.casefold(), []).append(ch)
    out: dict[str, tuple[str, ...]] = {}
    for members in by_fold.values():
        if len(members) <= 1:
            continue
        tup = tuple(
            sorted(
                members,
                key=lambda c: (
                    0 if ("A" <= c <= "Z") else (1 if ("a" <= c <= "z") else 2),
                    ord(c),
                ),
            )
        )
        for m in tup:
            out[m] = tup
    return out


def _seatbelt_ci_path_suffix(rel: str) -> str:
    """Convert a relative POSIX path into a case-insensitive Seatbelt ERE suffix."""
    peers_map = _unicode_casefold_peers()
    out: list[str] = []
    for ch in rel:
        peers = peers_map.get(ch)
        if peers is not None:
            if len(peers) == 2 and all(ord(p) < 128 for p in peers):
                out.append(f"[{peers[0]}{peers[1]}]")
            else:
                out.append("(" + "|".join(_seatbelt_regex_escape(p) for p in peers) + ")")
        else:
            out.append(_seatbelt_regex_escape(ch))
    return "".join(out)


def _scan_git_state_dirs(
    ws_real: Path,
    gitdirs: Iterable[Path],
    *,
    case_insensitive: bool = False,
) -> tuple[frozenset[str], dict[str, tuple[int, int]]]:
    """Scan existing in-workspace gitdirs and ``rebase-merge``/``sequencer`` entries with ``(st_dev, st_ino)``."""
    tracked: set[str] = set()
    preexisting: dict[str, tuple[int, int]] = {}
    for gd in gitdirs:
        if not _is_path_equal_or_under(gd, ws_real) or gd == ws_real:
            continue
        _assert_no_symlink_components(gd, base=ws_real, label="workspace gitdir")
        gd_st = _lstat_or_none_enoent(gd, label="workspace gitdir")
        if gd_st is None or not stat.S_ISDIR(gd_st.st_mode):
            continue
        gd_rel = str(gd.relative_to(ws_real))
        tracked.add(gd_rel)
        if case_insensitive:
            def _collect_ci_entries(it: Iterable[os.DirEntry[str]]) -> None:
                for entry in it:
                    if entry.name.casefold() not in _GIT_REBASE_STATE_DIRS:
                        continue
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace git state entry must be a directory: {gd / entry.name}",
                            reason_code="sandbox_spec_invalid",
                        )
                    est = entry.stat(follow_symlinks=False)
                    preexisting[f"{gd_rel}/{entry.name}"] = (est.st_dev, est.st_ino)

            try:
                if sys.platform != "win32":
                    o_flags = (
                        os.O_RDONLY
                        | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_CLOEXEC", 0)
                    )
                    gd_fd = os.open(gd, o_flags)
                    try:
                        if not stat.S_ISDIR(os.fstat(gd_fd).st_mode):
                            raise SandboxRuntimeError(
                                "sandbox_spec_invalid",
                                f"workspace gitdir is not a directory: {gd}",
                                reason_code="sandbox_spec_invalid",
                            )
                        with os.scandir(gd_fd) as it:
                            _collect_ci_entries(it)
                    finally:
                        with contextlib.suppress(OSError):
                            os.close(gd_fd)
                else:
                    with os.scandir(gd) as it:
                        _collect_ci_entries(it)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"unable to inspect workspace gitdir {gd}: {exc}",
                        reason_code="sandbox_spec_invalid",
                    ) from exc
        else:
            for sname in _GIT_REBASE_STATE_DIRS:
                sp = gd / sname
                _assert_no_symlink_components(sp, base=ws_real, label="workspace git metadata")
                sp_st = _lstat_or_none_enoent(sp, label="workspace git metadata")
                if sp_st is not None:
                    if stat.S_ISLNK(sp_st.st_mode) or not stat.S_ISDIR(sp_st.st_mode):
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace git state entry must be a directory: {sp}",
                            reason_code="sandbox_spec_invalid",
                        )
                    preexisting[f"{gd_rel}/{sname}"] = (sp_st.st_dev, sp_st.st_ino)
    return frozenset(tracked), preexisting


def _snapshot_git_state_dirs(
    ws_real: Path,
    gitdirs: Iterable[Path],
    *,
    case_insensitive: bool = False,
) -> tuple[frozenset[str], frozenset[str]]:
    """Record existing in-workspace gitdirs and preexisting ``rebase-merge``/``sequencer`` entries."""
    tracked, preexisting = _scan_git_state_dirs(
        ws_real,
        gitdirs,
        case_insensitive=case_insensitive,
    )
    return tracked, frozenset(preexisting.keys())


def _build_relative_target_tails(
    relative_git_targets: Iterable[str],
    *,
    case_insensitive: bool,
) -> tuple[
    dict[str, list[tuple[str, ...]]],
    dict[str, list[tuple[str, ...]]],
    list[str],
]:
    """Index validated relative target tails and their proper non-empty prefixes by leaf segment."""
    by_leaf: dict[str, list[tuple[str, ...]]] = {}
    prefixes_by_leaf: dict[str, list[tuple[str, ...]]] = {}
    invalid: list[str] = []
    for raw in sorted(set(relative_git_targets)):
        if not _is_valid_baseline_rel_path(raw):
            invalid.append(raw)
            continue
        parts = tuple(_norm_ci_name(seg, ci=case_insensitive) for seg in raw.split("/"))
        bucket = by_leaf.setdefault(parts[-1], [])
        if parts not in bucket:
            bucket.append(parts)
        for k in range(1, len(parts)):
            prefix = parts[:k]
            pbucket = prefixes_by_leaf.setdefault(prefix[-1], [])
            if prefix not in pbucket:
                pbucket.append(prefix)
    return by_leaf, prefixes_by_leaf, invalid


def _matches_relative_target_tail(
    entry_parts_norm: tuple[str, ...],
    tails_by_leaf: Mapping[str, list[tuple[str, ...]]],
) -> bool:
    candidates = tails_by_leaf.get(entry_parts_norm[-1])
    if not candidates:
        return False
    n = len(entry_parts_norm)
    return any(n >= len(t) and entry_parts_norm[n - len(t) :] == t for t in candidates)


def _rel_posix_set(paths: Iterable[Path], root: Path) -> frozenset[str]:
    """Return non-empty POSIX relative path strings for entries equal to or under ``root``."""
    out: set[str] = set()
    for p in paths:
        try:
            rel = p.relative_to(root)
        except ValueError:
            continue
        if rel.parts:
            _require_baseline_path(rel.as_posix())
            out.add(rel.as_posix())
    return frozenset(out)


def _is_under_rel_set(rel_parts: tuple[str, ...], roots_norm: frozenset[str], ci: bool) -> bool:
    """Return True if ``rel_parts`` equals or lies inside any normalized relative path in ``roots_norm``."""
    if not roots_norm or not rel_parts:
        return False
    cur = ""
    for seg in rel_parts:
        s = seg.casefold() if ci else seg
        cur = f"{cur}/{s}" if cur else s
        if cur in roots_norm:
            return True
    return False


def _build_casefold_rel_map(rels: Iterable[str]) -> dict[str, tuple[str, ...]]:
    grouped: dict[str, list[str]] = {}
    for rel in rels:
        grouped.setdefault(_norm_ci_name(rel, ci=True), []).append(rel)
    return {k: tuple(v) for k, v in grouped.items()}


def _build_ci_inode_sets(
    inodes: Mapping[str, tuple[int, int]] | None,
    *,
    ci: bool,
) -> dict[str, set[tuple[int, int]]]:
    if not inodes:
        return {}
    out: dict[str, set[tuple[int, int]]] = {}
    for k, val in inodes.items():
        out.setdefault(_norm_ci_name(k, ci=ci), set()).add(val)
    return out


def _matches_baseline_inode(
    exact_map: Mapping[str, tuple[int, int]] | None,
    ci_sets: Mapping[str, set[tuple[int, int]]],
    rel: str,
    actual: tuple[int, int],
    *,
    ci: bool,
) -> bool:
    if exact_map is None:
        return False
    exact_id = exact_map.get(rel)
    if exact_id is not None:
        return actual == exact_id
    if not ci:
        return False
    return actual in ci_sets.get(_norm_ci_name(rel, ci=True), ())


def _is_same_dir_inode(ws_real: Path, rel_a: str, rel_b: str) -> bool:
    if rel_a == rel_b:
        return True
    if not _is_valid_baseline_rel_path(rel_b):
        return False
    try:
        pa, pb = ws_real / rel_a, ws_real / rel_b
        _assert_no_symlink_components(pa, base=ws_real, label="workspace directory")
        _assert_no_symlink_components(pb, base=ws_real, label="workspace directory")
        st_a, st_b = os.lstat(pa), os.lstat(pb)
    except (OSError, SandboxRuntimeError):
        return False
    return (
        stat.S_ISDIR(st_a.st_mode)
        and stat.S_ISDIR(st_b.st_mode)
        and (st_a.st_dev, st_a.st_ino) == (st_b.st_dev, st_b.st_ino)
    )


def _scan_relative_git_targets(
    ws_real: Path,
    tracked_gitdirs: Iterable[str],
    relative_git_targets: Iterable[str],
    *,
    case_insensitive: bool = False,
    ro_pinned_dirs: Iterable[str] = (),
    ro_pinned_files: Iterable[str] = (),
) -> dict[str, tuple[int, int]]:
    """Snapshot RO-pinned preexisting matches inside ``tracked_gitdirs``; fail closed on writable ones."""
    if sys.platform == "win32" or not os.path.isdir(ws_real) or os.path.islink(ws_real):
        return {}
    tracked_list = sorted(set(tracked_gitdirs))
    if not tracked_list:
        return {}
    tails_by_leaf, prefixes_by_leaf, invalid_targets = _build_relative_target_tails(
        relative_git_targets, case_insensitive=case_insensitive
    )
    if invalid_targets:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "invalid relative Git target path in workspace configuration",
            reason_code="sandbox_spec_invalid",
        )
    if not tails_by_leaf:
        return {}
    my_uid = os.geteuid()
    root_fd, root_restore_mode, root_st, root_err = _open_dir_fd_with_temp_owner_0700(
        ws_real,
        parent_fd=None,
        root_dev=None,
        root_mnt_id=None,
        my_uid=my_uid,
    )
    if root_err is not None:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"failed to open workspace root {ws_real} for relative target snapshot: {root_err}",
            reason_code="sandbox_spec_invalid",
        )
    if root_fd < 0 or root_st is None:
        return {}
    root_dev = root_st.st_dev
    root_mnt_id = _fd_mnt_id_linux(root_fd)
    if sys.platform.startswith("linux") and root_mnt_id is None:
        if root_restore_mode is not None:
            with contextlib.suppress(OSError):
                os.fchmod(root_fd, root_restore_mode)
        with contextlib.suppress(OSError):
            os.close(root_fd)
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unable to verify mount ID for workspace {ws_real} during relative target snapshot",
            reason_code="sandbox_spec_invalid",
        )
    found: dict[str, tuple[int, int]] = {}
    ro_dirs_norm = frozenset(_norm_ci_name(p, ci=case_insensitive) for p in ro_pinned_dirs if p)
    ro_files_norm = frozenset(_norm_ci_name(p, ci=case_insensitive) for p in ro_pinned_files if p)
    visited_dirs = 0
    walker = _BoundedDirFdWalker(
        root_fd,
        root_dev=root_dev,
        root_mnt_id=root_mnt_id,
        my_uid=my_uid,
    )
    try:
        for gd_rel in tracked_list:
            if not _is_valid_baseline_rel_path(gd_rel):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    "invalid tracked gitdir path during relative target snapshot",
                    reason_code="sandbox_spec_invalid",
                )
            gd_parts = tuple(gd_rel.split("/"))
            gd_parts_norm = tuple(_norm_ci_name(p, ci=case_insensitive) for p in gd_parts)
            stack: list[tuple[tuple[str, ...], tuple[str, ...]]] = [((), ())]
            while stack:
                sub_parts, sub_norm = stack.pop()
                cur_fd, open_err = walker.open_rel((*gd_parts, *sub_parts))
                if open_err is not None:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"failed to inspect workspace gitdir during relative target snapshot: {open_err}",
                        reason_code="sandbox_spec_invalid",
                    )
                if cur_fd < 0:
                    continue
                child_dirs: list[tuple[str, str]] = []
                try:
                    with os.scandir(cur_fd) as it:
                        for entry in it:
                            name = entry.name
                            name_norm = _norm_ci_name(name, ci=case_insensitive)
                            is_sym = entry.is_symlink()
                            entry_norm_parts = (*sub_norm, name_norm)
                            if name_norm in tails_by_leaf and _matches_relative_target_tail(
                                entry_norm_parts, tails_by_leaf
                            ):
                                entry_rel = "/".join((*gd_parts, *sub_parts, name))
                                if is_sym:
                                    raise SandboxRuntimeError(
                                        "sandbox_spec_invalid",
                                        f"workspace gitdir entry matching relative target must not be a symlink: {ws_real / entry_rel}",
                                        reason_code="sandbox_spec_invalid",
                                    )
                                try:
                                    est = os.lstat(name, dir_fd=cur_fd)
                                except OSError as exc:
                                    if exc.errno == errno.ENOENT:
                                        continue
                                    raise SandboxRuntimeError(
                                        "sandbox_spec_invalid",
                                        f"unable to stat workspace gitdir entry {ws_real / entry_rel}: {exc}",
                                        reason_code="sandbox_spec_invalid",
                                    ) from exc
                                if stat.S_ISLNK(est.st_mode):
                                    raise SandboxRuntimeError(
                                        "sandbox_spec_invalid",
                                        f"workspace gitdir entry matching relative target must not be a symlink: {ws_real / entry_rel}",
                                        reason_code="sandbox_spec_invalid",
                                    )
                                full_norm_parts = (*gd_parts_norm, *sub_norm, name_norm)
                                full_norm_key = "/".join(full_norm_parts)
                                is_ro = (stat.S_ISREG(est.st_mode) and full_norm_key in ro_files_norm) or _is_under_rel_set(
                                    full_norm_parts, ro_dirs_norm, False
                                )
                                if not is_ro:
                                    raise SandboxRuntimeError(
                                        "sandbox_spec_invalid",
                                        "workspace gitdir contains a pre-existing writable entry matching a configured relative Git path",
                                        reason_code="sandbox_spec_invalid",
                                    )
                                found[entry_rel] = (int(est.st_dev), int(est.st_ino))
                            elif name_norm in prefixes_by_leaf and _matches_relative_target_tail(
                                entry_norm_parts, prefixes_by_leaf
                            ):
                                entry_rel = "/".join((*gd_parts, *sub_parts, name))
                                if is_sym:
                                    raise SandboxRuntimeError(
                                        "sandbox_spec_invalid",
                                        f"workspace gitdir entry matching relative target must not be a symlink: {ws_real / entry_rel}",
                                        reason_code="sandbox_spec_invalid",
                                    )
                                try:
                                    pst = os.lstat(name, dir_fd=cur_fd)
                                except OSError as exc:
                                    if exc.errno == errno.ENOENT:
                                        continue
                                    raise SandboxRuntimeError(
                                        "sandbox_spec_invalid",
                                        f"unable to stat workspace gitdir entry {ws_real / entry_rel}: {exc}",
                                        reason_code="sandbox_spec_invalid",
                                    ) from exc
                                if stat.S_ISLNK(pst.st_mode):
                                    raise SandboxRuntimeError(
                                        "sandbox_spec_invalid",
                                        f"workspace gitdir entry matching relative target must not be a symlink: {ws_real / entry_rel}",
                                        reason_code="sandbox_spec_invalid",
                                    )
                            if is_sym:
                                continue
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    child_dirs.append((name, name_norm))
                            except OSError:
                                continue
                except OSError as exc:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"unable to scan workspace gitdir during relative target snapshot: {exc}",
                        reason_code="sandbox_spec_invalid",
                    ) from exc
                for cname, cnorm in reversed(child_dirs):
                    visited_dirs += 1
                    if visited_dirs > _MAX_POST_EXIT_GIT_SCAN_DIRS:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            "workspace gitdir exceeds scan limit during relative target snapshot",
                            reason_code="sandbox_spec_invalid",
                        )
                    stack.append(((*sub_parts, cname), (*sub_norm, cnorm)))
    finally:
        walker.close_and_restore()
        if root_restore_mode is not None:
            with contextlib.suppress(OSError):
                os.fchmod(root_fd, root_restore_mode)
        with contextlib.suppress(OSError):
            os.close(root_fd)
    return found


def _snapshot_root_bare_markers(
    ws_real: Path,
    *,
    case_insensitive: bool = False,
) -> dict[str, tuple[int, int]]:
    """Snapshot preexisting root bare-repository marker entries with ``(st_dev, st_ino)``."""
    out: dict[str, tuple[int, int]] = {}
    if not os.path.isdir(ws_real) or os.path.islink(ws_real):
        return out

    def _collect(it: Iterable[os.DirEntry[str]]) -> None:
        for entry in it:
            name = entry.name
            matched = (
                name.casefold() in _GIT_BARE_MARKER_NAMES_CF
                if case_insensitive
                else name in _GIT_BARE_MARKER_NAMES
            )
            if not matched:
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"unable to stat workspace entry {ws_real / name}: {exc}",
                    reason_code="sandbox_spec_invalid",
                ) from exc
            out[name] = (int(st.st_dev), int(st.st_ino))

    try:
        if sys.platform != "win32":
            o_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(ws_real, o_flags)
            try:
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    return out
                with os.scandir(fd) as it:
                    _collect(it)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        else:
            with os.scandir(ws_real) as it:
                _collect(it)
    except SandboxRuntimeError:
        raise
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENOTDIR):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unable to inspect workspace root {ws_real}: {exc}",
                reason_code="sandbox_spec_invalid",
            ) from exc
    return out


def _validate_cwd_not_in_gitdirs(
    cwd: Path,
    ws_real: Path,
    tracked_gitdirs: Iterable[Path],
    *,
    case_insensitive: bool = False,
) -> None:
    """Reject ``cwd`` equal to or inside any tracked (in-workspace or external) Git directory."""
    _validate_path_value(cwd, "cwd")
    cwd_real = Path(_realpath_str(cwd))
    ws_parts = tuple(_norm_ci_name(p, ci=case_insensitive) for p in ws_real.parts)
    cwd_parts = tuple(_norm_ci_name(p, ci=case_insensitive) for p in cwd_real.parts)
    if not cwd_parts:
        return
    for gd in tracked_gitdirs:
        gd_real = Path(_realpath_str(gd))
        if gd_real.parent == gd_real:
            continue
        gd_parts = tuple(_norm_ci_name(p, ci=case_insensitive) for p in gd_real.parts)
        if gd_parts == ws_parts:
            continue
        if len(cwd_parts) >= len(gd_parts) and cwd_parts[: len(gd_parts)] == gd_parts:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "sandbox cwd must not be equal to or inside a workspace Git directory",
                reason_code="sandbox_spec_invalid",
            )


def _sanitize_new_nested_git_entries(
    ws_real: Path,
    preexisting: frozenset[str],
    *,
    skipped_preexisting: frozenset[str] = frozenset(),
    start_ctime_ns: int = 0,
    case_insensitive: bool | None = None,
    quarantine_root_git: bool = False,
    tracked_gitdirs: frozenset[str] = frozenset(),
    tracked_admin_gitdirs: frozenset[str] = frozenset(),
    preexisting_git_state_dirs: frozenset[str] = frozenset(),
    preexisting_inodes: Mapping[str, tuple[int, int]] | None = None,
    preexisting_git_state_dir_inodes: Mapping[str, tuple[int, int]] | None = None,
    relative_git_targets: frozenset[str] = frozenset(),
    preexisting_relative_git_target_inodes: Mapping[str, tuple[int, int]] | None = None,
    preexisting_bare_marker_inodes: Mapping[str, tuple[int, int]] | None = None,
    preexisting_nested_bare_dirs: Mapping[str, tuple[int, int]] | None = None,
) -> None:
    """Quarantine any newly created nested ``<subdir>/.git`` entries and Git rebase state dirs on exit.

    Uses an iterative sliding-window ``dir_fd`` walker (holding at most ``_MAX_HELD_DIR_FDS``
    open descriptors regardless of nesting depth, eliminating ``EMFILE`` and ``RecursionError``)
    verifying ``st_dev`` and Linux ``mnt_id`` at every step. Temporarily widens restricted
    owner-owned directories (``0555``/``0500``/``0111``/``0000``), restores modes deepest-first,
    and fails closed with ``sandbox_git_quarantine_failed`` on any symlink, resource, or permission error.
    """
    del start_ctime_ns  # Skipped pre-existing subtrees are mounted RO for the full sandbox lifetime.
    if sys.platform == "win32":
        return
    if not os.path.lexists(ws_real):
        return
    if os.path.islink(ws_real):
        if tracked_gitdirs:
            raise SandboxRuntimeError(
                "sandbox_git_quarantine_failed",
                f"workspace root is a symlink during git quarantine: {ws_real}",
                reason_code="sandbox_git_quarantine_failed",
            )
        return
    my_uid = os.geteuid()
    root_fd, root_restore_mode, root_st, root_err = _open_dir_fd_with_temp_owner_0700(
        ws_real,
        parent_fd=None,
        root_dev=None,
        root_mnt_id=None,
        my_uid=my_uid,
        allow_clear_immutable=True,
    )
    if root_err is not None:
        raise SandboxRuntimeError(
            "sandbox_git_quarantine_failed",
            f"failed to open workspace root {ws_real} for nested .git quarantine: {root_err}",
            reason_code="sandbox_git_quarantine_failed",
        )
    if root_fd < 0 or root_st is None:
        return
    root_dev = root_st.st_dev
    root_mnt_id = _fd_mnt_id_linux(root_fd)
    if sys.platform.startswith("linux") and root_mnt_id is None:
        if root_restore_mode is not None:
            with contextlib.suppress(OSError):
                os.fchmod(root_fd, root_restore_mode)
        with contextlib.suppress(OSError):
            os.close(root_fd)
        raise SandboxRuntimeError(
            "sandbox_git_quarantine_failed",
            f"unable to verify mount ID for workspace {ws_real} during nested .git quarantine",
            reason_code="sandbox_git_quarantine_failed",
        )
    visited_dirs = 0
    quarantine_errors: list[str] = []
    ci = (sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)
    preexisting_norm = frozenset(_norm_ci_name(p, ci=ci) for p in preexisting)
    preexisting_inode_sets = _build_ci_inode_sets(preexisting_inodes, ci=ci)
    skipped_cf = _build_casefold_rel_map(skipped_preexisting) if ci else {}
    exempt_gitdirs = tracked_gitdirs | tracked_admin_gitdirs
    exempt_cf = _build_casefold_rel_map(exempt_gitdirs) if (ci and exempt_gitdirs) else {}
    tracked_prefixes = set(exempt_gitdirs)
    for gd in exempt_gitdirs:
        tracked_prefixes.update(parent.as_posix() for parent in Path(gd).parents if parent.parts)
    prefixes_cf = _build_casefold_rel_map(tracked_prefixes) if ci else {}
    preexisting_nested_bare_sets = _build_ci_inode_sets(preexisting_nested_bare_dirs, ci=ci)

    walker = _BoundedDirFdWalker(
        root_fd,
        root_dev=root_dev,
        root_mnt_id=root_mnt_id,
        my_uid=my_uid,
        allow_clear_immutable=True,
    )
    try:
        stack: list[tuple[str, ...]] = [()]
        while stack:
            rel_parts = stack.pop()
            rel_prefix = "/".join(rel_parts)
            cur_fd, open_err = walker.open_rel(rel_parts)
            if open_err is not None:
                quarantine_errors.append(f"open({rel_prefix or '.'}): {open_err}")
                continue
            if cur_fd < 0:
                continue
            git_names: list[str] = []
            child_dir_names: list[str] = []
            bare_marker_names: list[str] = []
            is_exempt_gitdir = bool(rel_prefix) and (
                rel_prefix in exempt_gitdirs
                or (
                    ci
                    and any(
                        _is_same_dir_inode(ws_real, rel_prefix, orig)
                        for orig in exempt_cf.get(_norm_ci_name(rel_prefix, ci=True), ())
                    )
                )
            )
            check_nested_bare = bool(rel_prefix) and not is_exempt_gitdir
            try:
                with os.scandir(cur_fd) as it:
                    for entry in it:
                        name = entry.name
                        if _is_git_entry_name(name, case_insensitive=ci):
                            if rel_prefix or quarantine_root_git:
                                git_names.append(name)
                            elif not entry.is_symlink():
                                try:
                                    if entry.is_dir(follow_symlinks=False):
                                        child_dir_names.append(name)
                                except OSError:
                                    pass
                            continue
                        if check_nested_bare and (
                            name.casefold() in _GIT_BARE_MARKER_NAMES_CF
                            if ci
                            else name in _GIT_BARE_MARKER_NAMES
                        ):
                            bare_marker_names.append(name)
                        if entry.is_symlink():
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                child_dir_names.append(name)
                        except OSError:
                            continue
            except OSError as exc:
                quarantine_errors.append(f"scandir({rel_prefix or '.'}): {exc}")
                continue

            has_valid_preexisting_dotgit = False
            quarantined_git_dirs: list[str] = []
            preexisting_git_entries: list[tuple[str, os.stat_result | None]] = []
            for gname in git_names:
                rel = f"{rel_prefix}/{gname}" if rel_prefix else gname
                rel_key = _norm_ci_name(rel, ci=ci)
                gst: os.stat_result | None = None
                is_preexisting = False
                if rel in preexisting or rel_key in preexisting_norm:
                    if preexisting_inodes is None:
                        is_preexisting = rel in preexisting or (
                            ci
                            and any(
                                _norm_ci_name(orig, ci=True) == rel_key and _is_same_dir_inode(ws_real, rel, orig)
                                for orig in preexisting
                            )
                        )
                    else:
                        try:
                            gst = os.lstat(gname, dir_fd=cur_fd)
                        except OSError as exc:
                            if exc.errno != errno.ENOENT:
                                quarantine_errors.append(f"lstat({rel}): {exc}")
                            continue
                        is_preexisting = _matches_baseline_inode(
                            preexisting_inodes,
                            preexisting_inode_sets,
                            rel,
                            (gst.st_dev, gst.st_ino),
                            ci=ci,
                        )
                if is_preexisting:
                    preexisting_git_entries.append((gname, gst))
                    continue
                if gst is None:
                    try:
                        gst = os.lstat(gname, dir_fd=cur_fd)
                    except OSError as exc:
                        if exc.errno != errno.ENOENT:
                            quarantine_errors.append(f"lstat({rel}): {exc}")
                        continue
                quarantine_name = f"{gname}.csk-quarantined-{secrets.token_hex(4)}"
                try:
                    _rename_quarantine_entry(cur_fd, gname, quarantine_name, my_uid=my_uid)
                    if stat.S_ISDIR(gst.st_mode):
                        quarantined_git_dirs.append(quarantine_name)
                except OSError as exc:
                    quarantine_errors.append(f"rename({rel}): {exc}")

            for gname, gst in preexisting_git_entries:
                if gst is None:
                    try:
                        gst = os.lstat(gname, dir_fd=cur_fd)
                    except OSError:
                        gst = None
                if rel_prefix and not has_valid_preexisting_dotgit and gst is not None:
                    matches_literal = gname == ".git"
                    if not matches_literal and ci:
                        try:
                            lit_st = os.lstat(".git", dir_fd=cur_fd)
                            matches_literal = (lit_st.st_dev, lit_st.st_ino) == (gst.st_dev, gst.st_ino)
                        except OSError:
                            matches_literal = False
                    if matches_literal and _is_valid_dotgit_entry(
                        ws_real.joinpath(*rel_parts, ".git"),
                        case_insensitive=ci,
                        dir_fd=cur_fd,
                        entry_name=".git",
                        widened_inodes=walker.widened_untraversable_inodes(),
                    ):
                        has_valid_preexisting_dotgit = True
                if gst is not None and not stat.S_ISLNK(gst.st_mode) and stat.S_ISDIR(gst.st_mode):
                    child_dir_names.append(gname)

            renamed_children: dict[str, str] = {}
            if check_nested_bare and not has_valid_preexisting_dotgit and len(bare_marker_names) > 1:
                is_unchanged_preexisting_bare = False
                if preexisting_nested_bare_dirs is not None:
                    try:
                        cur_dir_st = os.fstat(cur_fd)
                        is_unchanged_preexisting_bare = _matches_baseline_inode(
                            preexisting_nested_bare_dirs,
                            preexisting_nested_bare_sets,
                            rel_prefix,
                            (cur_dir_st.st_dev, cur_dir_st.st_ino),
                            ci=ci,
                        )
                    except OSError as exc:
                        quarantine_errors.append(f"fstat({rel_prefix}): {exc}")
                if not is_unchanged_preexisting_bare and _is_bare_git_dir_from_fd(
                    cur_fd,
                    ws_real.joinpath(*rel_parts),
                    bare_marker_names,
                    case_insensitive=ci,
                    allow_config_only=False,
                ):
                    for bname in bare_marker_names:
                        try:
                            bst = os.lstat(bname, dir_fd=cur_fd)
                        except OSError as exc:
                            if exc.errno != errno.ENOENT:
                                quarantine_errors.append(f"lstat({rel_prefix}/{bname}): {exc}")
                            continue
                        bkey = _norm_ci_name(bname, ci=ci)
                        brel = f"{rel_prefix}/{bname}"
                        if brel in tracked_prefixes or (
                            ci
                            and any(
                                _is_same_dir_inode(ws_real, brel, orig)
                                for orig in prefixes_cf.get(_norm_ci_name(brel, ci=True), ())
                            )
                        ):
                            continue
                        if bkey == "config" and not stat.S_ISLNK(bst.st_mode):
                            if not _config_file_sets_core_bare(
                                ws_real.joinpath(*rel_parts, bname),
                                dir_fd=cur_fd,
                                entry_name=bname,
                                st=bst,
                            ):
                                continue
                        bqname = f"{bname}.csk-quarantined-{secrets.token_hex(4)}"
                        try:
                            _rename_quarantine_entry(cur_fd, bname, bqname, my_uid=my_uid)
                            renamed_children[bname] = bqname
                        except OSError as exc:
                            quarantine_errors.append(f"rename({rel_prefix}/{bname}): {exc}")

            for qname in reversed(quarantined_git_dirs):
                visited_dirs += 1
                if visited_dirs > _MAX_POST_EXIT_GIT_SCAN_DIRS:
                    quarantine_errors.append("post_exit_git_scan_limit_exceeded")
                    break
                stack.append((*rel_parts, qname))

            for cname in reversed(child_dir_names):
                child_rel = f"{rel_prefix}/{cname}" if rel_prefix else cname
                if child_rel in skipped_preexisting or (
                    ci
                    and any(
                        _is_same_dir_inode(ws_real, child_rel, orig)
                        for orig in skipped_cf.get(_norm_ci_name(child_rel, ci=True), ())
                    )
                ):
                    # Pre-existing deep/capped subtree was mounted RO for the entire sandbox lifetime.
                    continue
                next_name = renamed_children.get(cname, cname)
                visited_dirs += 1
                if visited_dirs > _MAX_POST_EXIT_GIT_SCAN_DIRS:
                    quarantine_errors.append("post_exit_git_scan_limit_exceeded")
                    break
                stack.append((*rel_parts, next_name))

        if tracked_gitdirs:
            preexisting_state_norm = frozenset(_norm_ci_name(p, ci=ci) for p in preexisting_git_state_dirs)
            preexisting_state_inode_sets = _build_ci_inode_sets(preexisting_git_state_dir_inodes, ci=ci)
            rel_tails_by_leaf, rel_prefixes_by_leaf, invalid_rel_targets = _build_relative_target_tails(
                relative_git_targets, case_insensitive=ci
            )
            for bad_t in invalid_rel_targets:
                quarantine_errors.append(f"invalid_relative_target({bad_t})")
            preexisting_rel_inode_sets = _build_ci_inode_sets(preexisting_relative_git_target_inodes, ci=ci)
            for gd_rel in sorted(tracked_gitdirs):
                if not _is_valid_baseline_rel_path(gd_rel):
                    quarantine_errors.append(f"invalid_gitdir({gd_rel})")
                    continue
                gd_parts = tuple(gd_rel.split("/"))
                gd_fd, gd_err = walker.open_rel(gd_parts)
                if gd_err is not None:
                    quarantine_errors.append(f"open({gd_rel}): {gd_err}")
                    continue
                if gd_fd < 0:
                    cur_p = ws_real
                    for seg in gd_parts:
                        cur_p = cur_p / seg
                        try:
                            seg_st = os.lstat(cur_p)
                        except OSError as exc:
                            if exc.errno != errno.ENOENT:
                                quarantine_errors.append(f"lstat({gd_rel}): {exc}")
                            break
                        if stat.S_ISLNK(seg_st.st_mode) or not stat.S_ISDIR(seg_st.st_mode):
                            quarantine_errors.append(f"unsafe_gitdir({gd_rel})")
                            break
                    else:
                        quarantine_errors.append(f"unopened_gitdir({gd_rel})")
                    continue
                try:
                    with os.scandir(gd_fd) as it:
                        state_names = [
                            e.name
                            for e in it
                            if _norm_ci_name(e.name, ci=ci) in _GIT_REBASE_STATE_DIRS
                        ]
                except OSError as exc:
                    quarantine_errors.append(f"scandir({gd_rel}): {exc}")
                    continue
                for sname in state_names:
                    srel = f"{gd_rel}/{sname}"
                    try:
                        sst = os.lstat(sname, dir_fd=gd_fd)
                    except OSError as exc:
                        if exc.errno != errno.ENOENT:
                            quarantine_errors.append(f"lstat({srel}): {exc}")
                        continue
                    qname = f"{sname}.csk-quarantined-{secrets.token_hex(4)}"
                    if stat.S_ISLNK(sst.st_mode):
                        with contextlib.suppress(OSError):
                            _rename_quarantine_entry(gd_fd, sname, qname, my_uid=my_uid)
                        quarantine_errors.append(f"symlink({srel})")
                        continue
                    skey = _norm_ci_name(srel, ci=ci)
                    if stat.S_ISDIR(sst.st_mode) and (srel in preexisting_git_state_dirs or skey in preexisting_state_norm):
                        if preexisting_git_state_dir_inodes is None:
                            continue
                        if _matches_baseline_inode(
                            preexisting_git_state_dir_inodes,
                            preexisting_state_inode_sets,
                            srel,
                            (sst.st_dev, sst.st_ino),
                            ci=ci,
                        ):
                            continue
                    try:
                        _rename_quarantine_entry(gd_fd, sname, qname, my_uid=my_uid)
                    except OSError as exc:
                        quarantine_errors.append(f"rename({srel}): {exc}")
                if rel_tails_by_leaf:
                    gd_stack: list[tuple[tuple[str, ...], tuple[str, ...]]] = [((), ())]
                    while gd_stack:
                        sub_parts, sub_norm = gd_stack.pop()
                        cur_gd_fd, cur_gd_err = walker.open_rel((*gd_parts, *sub_parts))
                        if cur_gd_err is not None:
                            quarantine_errors.append(
                                f"open({'/'.join((*gd_parts, *sub_parts))}): {cur_gd_err}"
                            )
                            continue
                        if cur_gd_fd < 0:
                            continue
                        gd_entries: list[tuple[str, str, bool, bool]] = []
                        try:
                            with os.scandir(cur_gd_fd) as it:
                                for entry in it:
                                    ename = entry.name
                                    enorm = _norm_ci_name(ename, ci=ci)
                                    is_sym = entry.is_symlink()
                                    is_dir = False
                                    if not is_sym:
                                        try:
                                            is_dir = entry.is_dir(follow_symlinks=False)
                                        except OSError:
                                            is_dir = False
                                    gd_entries.append((ename, enorm, is_sym, is_dir))
                        except OSError as exc:
                            quarantine_errors.append(
                                f"scandir({'/'.join((*gd_parts, *sub_parts))}): {exc}"
                            )
                            continue
                        gd_child_dirs: list[tuple[str, str]] = []
                        for ename, enorm, is_sym, is_dir in gd_entries:
                            entry_norm_parts = (*sub_norm, enorm)
                            matched = enorm in rel_tails_by_leaf and _matches_relative_target_tail(
                                entry_norm_parts, rel_tails_by_leaf
                            )
                            if matched:
                                erel = "/".join((*gd_parts, *sub_parts, ename))
                                try:
                                    est = os.lstat(ename, dir_fd=cur_gd_fd)
                                except OSError as exc:
                                    if exc.errno != errno.ENOENT:
                                        quarantine_errors.append(f"lstat({erel}): {exc}")
                                    continue
                                eqname = f"{ename}.csk-quarantined-{secrets.token_hex(4)}"
                                if stat.S_ISLNK(est.st_mode):
                                    with contextlib.suppress(OSError):
                                        _rename_quarantine_entry(cur_gd_fd, ename, eqname, my_uid=my_uid)
                                    quarantine_errors.append(f"symlink({erel})")
                                    continue
                                if _matches_baseline_inode(
                                    preexisting_relative_git_target_inodes,
                                    preexisting_rel_inode_sets,
                                    erel,
                                    (est.st_dev, est.st_ino),
                                    ci=ci,
                                ):
                                    if stat.S_ISDIR(est.st_mode):
                                        gd_child_dirs.append((ename, enorm))
                                    continue
                                try:
                                    _rename_quarantine_entry(cur_gd_fd, ename, eqname, my_uid=my_uid)
                                except OSError as exc:
                                    quarantine_errors.append(f"rename({erel}): {exc}")
                                else:
                                    if stat.S_ISDIR(est.st_mode):
                                        gd_child_dirs.append((eqname, _norm_ci_name(eqname, ci=ci)))
                                continue
                            if enorm in rel_prefixes_by_leaf and _matches_relative_target_tail(
                                entry_norm_parts, rel_prefixes_by_leaf
                            ):
                                erel = "/".join((*gd_parts, *sub_parts, ename))
                                try:
                                    pst = os.lstat(ename, dir_fd=cur_gd_fd)
                                except OSError as exc:
                                    if exc.errno != errno.ENOENT:
                                        quarantine_errors.append(f"lstat({erel}): {exc}")
                                    continue
                                if stat.S_ISLNK(pst.st_mode):
                                    pqname = f"{ename}.csk-quarantined-{secrets.token_hex(4)}"
                                    with contextlib.suppress(OSError):
                                        _rename_quarantine_entry(cur_gd_fd, ename, pqname, my_uid=my_uid)
                                    quarantine_errors.append(f"symlink({erel})")
                                    continue
                                if stat.S_ISDIR(pst.st_mode):
                                    gd_child_dirs.append((ename, enorm))
                                continue
                            if is_dir and not is_sym:
                                gd_child_dirs.append((ename, enorm))
                        for cname, cnorm in reversed(gd_child_dirs):
                            visited_dirs += 1
                            if visited_dirs > _MAX_POST_EXIT_GIT_SCAN_DIRS:
                                quarantine_errors.append("post_exit_git_scan_limit_exceeded")
                                break
                            gd_stack.append(((*sub_parts, cname), (*sub_norm, cnorm)))
        widened_inodes = walker.widened_untraversable_inodes()
        walker.close_and_restore()
        if preexisting_bare_marker_inodes is not None:
            try:
                # A formerly valid checkout may no longer be valid at cleanup.
                is_now_bare = _is_bare_git_repo_dir(
                    ws_real,
                    ignore_dotgit=quarantine_root_git,
                    case_insensitive=ci,
                    widened_inodes=widened_inodes,
                )
            except SandboxRuntimeError as exc:
                quarantine_errors.append(f"bare_check: {exc}")
                is_now_bare = False
            if is_now_bare:
                bare_inode_sets = _build_ci_inode_sets(preexisting_bare_marker_inodes, ci=ci)
                bare_names: list[str] = []
                try:
                    with os.scandir(root_fd) as it:
                        for entry in it:
                            bname = entry.name
                            if (
                                bname.casefold() in _GIT_BARE_MARKER_NAMES_CF
                                if ci
                                else bname in _GIT_BARE_MARKER_NAMES
                            ):
                                bare_names.append(bname)
                except OSError as exc:
                    quarantine_errors.append(f"scandir(.): {exc}")
                quarantined_bare: set[str] = set()
                for bname in bare_names:
                    try:
                        bst = os.lstat(bname, dir_fd=root_fd)
                    except OSError as exc:
                        if exc.errno != errno.ENOENT:
                            quarantine_errors.append(f"lstat({bname}): {exc}")
                        continue
                    bkey = _norm_ci_name(bname, ci=ci)
                    if _matches_baseline_inode(
                        preexisting_bare_marker_inodes,
                        bare_inode_sets,
                        bname,
                        (bst.st_dev, bst.st_ino),
                        ci=ci,
                    ):
                        if bkey == "config" and (
                            stat.S_ISLNK(bst.st_mode)
                            or _config_file_sets_core_bare(
                                ws_real / bname,
                                dir_fd=root_fd,
                                entry_name=bname,
                                st=bst,
                                fail_closed=True,
                            )
                        ):
                            pass
                        else:
                            continue
                    bqname = f"{bname}.csk-quarantined-{secrets.token_hex(4)}"
                    try:
                        _rename_quarantine_entry(root_fd, bname, bqname, my_uid=my_uid)
                        quarantined_bare.add(bname)
                    except OSError as exc:
                        quarantine_errors.append(f"rename({bname}): {exc}")
                try:
                    still_bare = _is_bare_git_repo_dir(
                        ws_real,
                        ignore_dotgit=quarantine_root_git,
                        case_insensitive=ci,
                        widened_inodes=widened_inodes,
                    )
                except SandboxRuntimeError as exc:
                    quarantine_errors.append(f"bare_check: {exc}")
                    still_bare = False
                if still_bare:
                    fallback_markers = _GIT_ADMIN_LEAF_MARKERS_CF if ci else _GIT_ADMIN_LEAF_MARKERS
                    for bname in bare_names:
                        if bname in quarantined_bare:
                            continue
                        if (bname.casefold() if ci else bname) not in fallback_markers:
                            continue
                        try:
                            bst = os.lstat(bname, dir_fd=root_fd)
                        except OSError as exc:
                            if exc.errno != errno.ENOENT:
                                quarantine_errors.append(f"lstat({bname}): {exc}")
                            continue
                        if stat.S_ISDIR(bst.st_mode):
                            continue
                        bqname = f"{bname}.csk-quarantined-{secrets.token_hex(4)}"
                        try:
                            _rename_quarantine_entry(root_fd, bname, bqname, my_uid=my_uid)
                            quarantined_bare.add(bname)
                        except OSError as exc:
                            quarantine_errors.append(f"rename({bname}): {exc}")
                    try:
                        if _is_bare_git_repo_dir(
                            ws_real,
                            ignore_dotgit=quarantine_root_git,
                            case_insensitive=ci,
                            widened_inodes=widened_inodes,
                        ):
                            quarantine_errors.append("root_bare_repo_remained")
                    except SandboxRuntimeError as exc:
                        quarantine_errors.append(f"bare_check: {exc}")
    finally:
        walker.close_and_restore()
        if root_restore_mode is not None:
            with contextlib.suppress(OSError):
                os.fchmod(root_fd, root_restore_mode)
        with contextlib.suppress(OSError):
            os.close(root_fd)

    if quarantine_errors:
        raise SandboxRuntimeError(
            "sandbox_git_quarantine_failed",
            f"failed to quarantine newly created nested .git entries under {ws_real}: "
            + "; ".join(quarantine_errors[:5]),
            reason_code="sandbox_git_quarantine_failed",
        )


def _ensure_stub_state_dir(csk_home_real: Path, rel_parts: tuple[str, ...]) -> Path:
    """Create and verify private ``0700`` stub-coordinator directory under ``csk_home_real``."""
    from .gateway_keychain import GatewayKeychainError, _ensure_private_dir

    if not csk_home_real.exists():
        csk_home_real.mkdir(parents=True, mode=0o700, exist_ok=True)
    cur = csk_home_real
    for idx, part in enumerate(rel_parts):
        cur = cur / part
        is_leaf = idx == len(rel_parts) - 1
        try:
            _ensure_private_dir(cur, create=True, strict_0700=is_leaf)
        except (GatewayKeychainError, OSError) as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unsafe sandbox stub state directory {cur}: {exc}",
                reason_code="sandbox_spec_invalid",
            ) from exc
    return cur


def _stub_scope_paths(state_dir: Path, scope_real: Path) -> tuple[Path, Path, Path]:
    digest = hashlib.sha256(os.fsencode(str(scope_real))).hexdigest()[:32]
    return (
        state_dir / f"{digest}.meta.lock",
        state_dir / f"{digest}.active.lock",
        state_dir / f"{digest}.json",
    )


def _open_lock_fd(path: Path) -> int:
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unable to open sandbox stub lock path {path}: {exc}",
            reason_code="sandbox_spec_invalid",
        ) from exc
    try:
        os.set_inheritable(fd, False)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"sandbox stub lock path is not a regular file: {path}",
                reason_code="sandbox_spec_invalid",
            )
    except SandboxRuntimeError:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unable to inspect sandbox stub lock path {path}: {exc}",
            reason_code="sandbox_spec_invalid",
        ) from exc
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def _flock(fd: int, op: int) -> None:
    if _fcntl is not None:
        _fcntl.flock(fd, op)


def _stat_rel_inodes(ws_real: Path, rels: Iterable[str]) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for rel in rels:
        try:
            st = os.lstat(ws_real / rel)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                continue
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unable to stat workspace entry {ws_real / rel}: {exc}",
                reason_code="sandbox_spec_invalid",
            ) from exc
        out[rel] = (st.st_dev, st.st_ino)
    return out


def _make_workspace_baseline(
    *,
    nested_git_inodes: Mapping[str, tuple[int, int]],
    git_state_dir_inodes: Mapping[str, tuple[int, int]],
    tracked_gitdirs: Iterable[str],
    tracked_admin_gitdirs: Iterable[str] = (),
    skipped_preexisting_dirs: Iterable[str],
    scan_start_ctime_ns: int,
    quarantine_root_git: bool,
    relative_git_targets: Iterable[str] = (),
    preexisting_relative_git_targets: Mapping[str, tuple[int, int]] | None = None,
    preexisting_bare_markers: Mapping[str, tuple[int, int]] | None = None,
    preexisting_nested_bare_dirs: Mapping[str, tuple[int, int]] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "preexisting_nested_git": {k: [v[0], v[1]] for k, v in sorted(nested_git_inodes.items())},
        "preexisting_git_state_dirs": {k: [v[0], v[1]] for k, v in sorted(git_state_dir_inodes.items())},
        "tracked_gitdirs": sorted(set(tracked_gitdirs)),
        "skipped_preexisting_dirs": sorted(set(skipped_preexisting_dirs)),
        "scan_start_ctime_ns": int(scan_start_ctime_ns),
        "quarantine_root_git": bool(quarantine_root_git),
    }
    admin_list = sorted(set(tracked_admin_gitdirs))
    doc["tracked_admin_gitdirs"] = admin_list
    rel_list = sorted(set(relative_git_targets))
    if rel_list:
        doc["relative_git_targets"] = rel_list
    if preexisting_relative_git_targets is not None:
        doc["preexisting_relative_git_targets"] = {
            k: [v[0], v[1]] for k, v in sorted(preexisting_relative_git_targets.items())
        }
    if preexisting_bare_markers is not None:
        doc["preexisting_bare_markers"] = {
            k: [v[0], v[1]] for k, v in sorted(preexisting_bare_markers.items())
        }
    if preexisting_nested_bare_dirs:
        doc["preexisting_nested_bare_dirs"] = {
            k: [v[0], v[1]] for k, v in sorted(preexisting_nested_bare_dirs.items())
        }
    return doc


def _parse_inode_map(raw: Any) -> dict[str, tuple[int, int]] | None:
    if not isinstance(raw, dict):
        return None
    out: dict[str, tuple[int, int]] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not _is_valid_baseline_rel_path(k):
            return None
        if (
            not isinstance(v, list)
            or len(v) != 2
            or type(v[0]) is not int
            or type(v[1]) is not int
            or v[0] < 0
            or v[1] < 0
        ):
            return None
        out[k] = (v[0], v[1])
    return out


def _parse_workspace_baseline(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    nested = _parse_inode_map(raw.get("preexisting_nested_git"))
    state_dirs = _parse_inode_map(raw.get("preexisting_git_state_dirs"))
    tracked = raw.get("tracked_gitdirs")
    skipped = raw.get("skipped_preexisting_dirs")
    ctime_ns = raw.get("scan_start_ctime_ns")
    q_root = raw.get("quarantine_root_git")
    if nested is None or state_dirs is None:
        return None
    if not isinstance(tracked, list) or not all(
        isinstance(x, str) and _is_valid_baseline_rel_path(x) for x in tracked
    ):
        return None
    if not isinstance(skipped, list) or not all(
        isinstance(x, str) and _is_valid_baseline_rel_path(x) for x in skipped
    ):
        return None
    if type(ctime_ns) is not int or ctime_ns < 0:
        return None
    if type(q_root) is not bool:
        return None
    has_admin_gitdirs = "tracked_admin_gitdirs" in raw
    admin_gitdirs: list[str] = []
    if has_admin_gitdirs:
        raw_admin = raw.get("tracked_admin_gitdirs")
        if not isinstance(raw_admin, list) or not all(
            isinstance(x, str) and _is_valid_baseline_rel_path(x) for x in raw_admin
        ):
            return None
        admin_gitdirs = list(raw_admin)
    rel_targets: list[str] = []
    if "relative_git_targets" in raw:
        raw_rel_targets = raw.get("relative_git_targets")
        if not isinstance(raw_rel_targets, list) or not all(
            isinstance(x, str) and _is_valid_baseline_rel_path(x) for x in raw_rel_targets
        ):
            return None
        rel_targets = list(raw_rel_targets)
    pre_rel_targets: dict[str, tuple[int, int]] | None = None
    if "preexisting_relative_git_targets" in raw:
        pre_rel_targets = _parse_inode_map(raw.get("preexisting_relative_git_targets"))
        if pre_rel_targets is None:
            return None
    pre_bare_markers: dict[str, tuple[int, int]] | None = None
    if "preexisting_bare_markers" in raw:
        pre_bare_markers = _parse_inode_map(raw.get("preexisting_bare_markers"))
        if pre_bare_markers is None or any(
            "/" in k or k.casefold() not in _GIT_BARE_MARKER_NAMES_CF for k in pre_bare_markers
        ):
            return None
    pre_nested_bare_dirs: dict[str, tuple[int, int]] | None = None
    if "preexisting_nested_bare_dirs" in raw:
        pre_nested_bare_dirs = _parse_inode_map(raw.get("preexisting_nested_bare_dirs"))
        if pre_nested_bare_dirs is None:
            return None
    parsed = _make_workspace_baseline(
        nested_git_inodes=nested,
        git_state_dir_inodes=state_dirs,
        tracked_gitdirs=tracked,
        tracked_admin_gitdirs=admin_gitdirs,
        skipped_preexisting_dirs=skipped,
        scan_start_ctime_ns=ctime_ns,
        quarantine_root_git=q_root,
        relative_git_targets=rel_targets,
        preexisting_relative_git_targets=pre_rel_targets,
        preexisting_bare_markers=pre_bare_markers,
        preexisting_nested_bare_dirs=pre_nested_bare_dirs,
    )
    if not has_admin_gitdirs:
        parsed.pop("tracked_admin_gitdirs", None)
    return parsed


def _is_legacy_missing_admin_baseline(baseline: Mapping[str, Any] | None) -> bool:
    """Return True if ``baseline`` predates ``tracked_admin_gitdirs`` while tracking gitdirs."""
    return (
        baseline is not None
        and "tracked_admin_gitdirs" not in baseline
        and bool(baseline.get("tracked_gitdirs"))
    )


def _load_stub_state_with_baseline(
    state_path: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None, bool]:
    if not os.path.lexists(state_path):
        return {}, None, False
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(state_path, flags)
    except OSError:
        return {}, None, False
    try:
        max_bytes = _MAX_STUB_STATE_BYTES
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return {}, None, False
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return {}, None, False
        raw = b"".join(chunks)
    except OSError:
        return {}, None, False
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}, None, False
    if not isinstance(doc, dict):
        return {}, None, False
    stubs = doc.get("stubs")
    if not isinstance(stubs, list):
        return {}, None, False
    loaded: dict[str, dict[str, Any]] = {}
    for item in stubs:
        if not isinstance(item, dict):
            continue
        raw_p = item.get("path")
        dev = item.get("dev")
        ino = item.get("ino")
        kind = item.get("kind")
        if (
            isinstance(raw_p, str)
            and raw_p
            and isinstance(dev, int)
            and not isinstance(dev, bool)
            and isinstance(ino, int)
            and not isinstance(ino, bool)
            and kind in ("file", "dir")
        ):
            rec_item: dict[str, Any] = {
                "path": raw_p,
                "dev": dev,
                "ino": ino,
                "kind": kind,
                "non_git": bool(item.get("non_git", False)),
            }
            exp_size = item.get("expected_size")
            if isinstance(exp_size, int) and not isinstance(exp_size, bool) and exp_size >= 0:
                rec_item["expected_size"] = exp_size
            exp_sha = item.get("expected_sha256")
            if isinstance(exp_sha, str) and len(exp_sha) == 64:
                rec_item["expected_sha256"] = exp_sha
            loaded[raw_p] = rec_item
    has_baseline = "baseline" in doc
    baseline = _parse_workspace_baseline(doc.get("baseline")) if has_baseline else None
    if has_baseline and baseline is None:
        return loaded, None, False
    return loaded, baseline, True


def _load_stub_state(state_path: Path) -> dict[str, dict[str, Any]]:
    loaded, _baseline, _valid = _load_stub_state_with_baseline(state_path)
    return loaded


def _save_stub_state(
    state_path: Path,
    stubs: Mapping[str, Mapping[str, Any]],
    *,
    baseline: Mapping[str, Any] | None = None,
) -> None:
    if not stubs and baseline is None:
        try:
            state_path.unlink(missing_ok=True)
        except OSError:
            pass
        except UnicodeEncodeError as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid", "invalid Unicode in coordinator state path", reason_code="sandbox_spec_invalid",
            ) from exc
        return
    doc: dict[str, Any] = {"version": 1, "stubs": list(stubs.values())}
    if baseline is not None:
        # Never replace a recoverable state with one the next worker cannot load.
        checked = _parse_workspace_baseline(dict(baseline)) if isinstance(baseline, Mapping) else None
        if checked is None:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid", "invalid workspace stub coordinator baseline",
                reason_code="sandbox_spec_invalid",
            )
        doc["baseline"] = checked
    tmp_path = state_path.with_name(
        f".{state_path.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
    )
    try:
        payload = json.dumps(
            doc,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        os.fsencode(tmp_path)
    except UnicodeEncodeError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "sandbox stub coordinator state contains invalid Unicode",
            reason_code="sandbox_spec_invalid",
        ) from exc
    if len(payload) > _MAX_STUB_STATE_BYTES:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"sandbox stub coordinator state exceeds maximum size ({_MAX_STUB_STATE_BYTES} bytes)",
            reason_code="sandbox_spec_invalid",
        )
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    raw_fd = os.open(tmp_path, flags, 0o600)
    fd: int | None = raw_fd
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(raw_fd, view[written:])
        fd = None
        os.close(raw_fd)
    except BaseException:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    try:
        os.replace(tmp_path, state_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _verify_and_remove_stub_entry(entry: Mapping[str, Any], *, scope_real: Path) -> None:
    """Remove a recorded host mountpoint stub ONLY if its ``(st_dev, st_ino)`` still matches."""
    if sys.platform == "win32":
        return
    raw_p = entry.get("path")
    dev = entry.get("dev")
    ino = entry.get("ino")
    kind = entry.get("kind")
    if (
        not isinstance(raw_p, str)
        or not isinstance(dev, int)
        or isinstance(dev, bool)
        or not isinstance(ino, int)
        or isinstance(ino, bool)
        or kind not in ("file", "dir")
    ):
        return
    target = Path(raw_p)
    if target == scope_real or not _is_path_equal_or_under(target, scope_real):
        return
    rel = target.relative_to(scope_real)
    if not rel.parts:
        return
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd: int | None = None
    try:
        cur_fd = os.open(scope_real, dir_flags)
        for part in rel.parts[:-1]:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            old_fd = cur_fd
            cur_fd = next_fd
            with contextlib.suppress(OSError):
                os.close(old_fd)
        leaf = rel.parts[-1]
        st = os.lstat(leaf, dir_fd=cur_fd)
        if stat.S_ISLNK(st.st_mode):
            return
        if st.st_dev != dev or st.st_ino != ino:
            return
        if kind == "file":
            expected_size = int(entry.get("expected_size", 0))
            expected_sha = entry.get("expected_sha256")
            if stat.S_ISREG(st.st_mode) and st.st_size == expected_size:
                content_ok = True
                if isinstance(expected_sha, str) and expected_size > 0:
                    check_fd: int | None = None
                    try:
                        check_fd = os.open(
                            leaf,
                            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                            dir_fd=cur_fd,
                        )
                        cst = os.fstat(check_fd)
                        if cst.st_dev != dev or cst.st_ino != ino or cst.st_size != expected_size:
                            content_ok = False
                        else:
                            data = os.read(check_fd, expected_size + 1)
                            content_ok = (
                                len(data) == expected_size
                                and hashlib.sha256(data).hexdigest() == expected_sha
                            )
                    except OSError:
                        content_ok = False
                    finally:
                        if check_fd is not None:
                            with contextlib.suppress(OSError):
                                os.close(check_fd)
                if content_ok:
                    try:
                        os.unlink(leaf, dir_fd=cur_fd)
                    except OSError as exc:
                        if sys.platform == "darwin" and exc.errno in (errno.EPERM, errno.EACCES):
                            my_uid = os.geteuid()
                            pdir = _darwin_fd_realpath(cur_fd)
                            if pdir is not None:
                                pst = os.fstat(cur_fd)
                                _clear_bsd_immutable_flags_no_follow(
                                    pdir, my_uid=my_uid, expected_dev=pst.st_dev, expected_ino=pst.st_ino
                                )
                                _clear_bsd_immutable_flags_no_follow(
                                    pdir / leaf, my_uid=my_uid, expected_dev=dev, expected_ino=ino
                                )
                                os.unlink(leaf, dir_fd=cur_fd)
                            else:
                                raise
                        else:
                            raise
        elif stat.S_ISDIR(st.st_mode):
            try:
                os.rmdir(leaf, dir_fd=cur_fd)
            except OSError as exc:
                if sys.platform == "darwin" and exc.errno in (errno.EPERM, errno.EACCES):
                    my_uid = os.geteuid()
                    pdir = _darwin_fd_realpath(cur_fd)
                    if pdir is not None:
                        pst = os.fstat(cur_fd)
                        _clear_bsd_immutable_flags_no_follow(
                            pdir, my_uid=my_uid, expected_dev=pst.st_dev, expected_ino=pst.st_ino
                        )
                        _clear_bsd_immutable_flags_no_follow(
                            pdir / leaf, my_uid=my_uid, expected_dev=dev, expected_ino=ino
                        )
                        os.rmdir(leaf, dir_fd=cur_fd)
                    else:
                        raise
                else:
                    raise
    except OSError:
        return
    finally:
        if cur_fd is not None:
            with contextlib.suppress(OSError):
                os.close(cur_fd)


def _sweep_tracked_stubs(
    stubs: Mapping[str, Mapping[str, Any]],
    *,
    scope_real: Path,
) -> None:
    entries = sorted(
        stubs.values(),
        key=lambda e: len(Path(str(e.get("path", ""))).parts),
        reverse=True,
    )
    for entry in entries:
        _verify_and_remove_stub_entry(entry, scope_real=scope_real)


def _match_tracked_stub(
    target: Path,
    tracked_stubs: Mapping[str, Mapping[str, Any]],
    *,
    require_empty_dir: bool = True,
    expected_kind: Literal["dir", "file"] | None = None,
) -> dict[str, Any] | None:
    rec = tracked_stubs.get(str(target))
    if rec is None or not os.path.lexists(target):
        return None
    if expected_kind is not None and rec.get("kind") != expected_kind:
        return None
    try:
        st = target.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return None
    if st.st_dev != rec["dev"] or st.st_ino != rec["ino"]:
        return None
    if rec["kind"] == "dir":
        if not stat.S_ISDIR(st.st_mode):
            return None
        if require_empty_dir:
            try:
                with os.scandir(target) as it:
                    if next(it, None) is not None:
                        return None
            except OSError:
                return None
    elif rec["kind"] == "file":
        expected_size = int(rec.get("expected_size", 0))
        if not stat.S_ISREG(st.st_mode) or st.st_size != expected_size:
            return None
        expected_sha = rec.get("expected_sha256")
        if isinstance(expected_sha, str) and expected_size > 0:
            try:
                raw_fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    data = os.read(raw_fd, expected_size + 1)
                finally:
                    os.close(raw_fd)
                if len(data) != expected_size or hashlib.sha256(data).hexdigest() != expected_sha:
                    return None
            except OSError:
                return None
    return dict(rec)


def _run_quarantine_from_baseline(
    ws_real: Path,
    baseline: Mapping[str, Any],
    *,
    case_insensitive: bool,
) -> None:
    """Invoke post-exit Git quarantine using a parsed workspace baseline mapping."""
    nested_inodes: dict[str, tuple[int, int]] = {
        k: (int(v[0]), int(v[1]))
        for k, v in baseline["preexisting_nested_git"].items()
    }
    state_inodes: dict[str, tuple[int, int]] = {
        k: (int(v[0]), int(v[1]))
        for k, v in baseline["preexisting_git_state_dirs"].items()
    }
    raw_rel_targets = baseline.get("relative_git_targets") or ()
    raw_rel_inodes = baseline.get("preexisting_relative_git_targets")
    rel_inodes: dict[str, tuple[int, int]] | None = (
        {k: (int(v[0]), int(v[1])) for k, v in raw_rel_inodes.items()}
        if raw_rel_inodes is not None
        else None
    )
    raw_bare_inodes = baseline.get("preexisting_bare_markers")
    bare_inodes: dict[str, tuple[int, int]] | None = (
        {k: (int(v[0]), int(v[1])) for k, v in raw_bare_inodes.items()}
        if raw_bare_inodes is not None
        else None
    )
    raw_nested_bare = baseline.get("preexisting_nested_bare_dirs")
    nested_bare_inodes: dict[str, tuple[int, int]] | None = (
        {k: (int(v[0]), int(v[1])) for k, v in raw_nested_bare.items()}
        if raw_nested_bare is not None
        else None
    )
    tracked_gitdirs = frozenset(baseline["tracked_gitdirs"])
    skipped_preexisting = frozenset(baseline["skipped_preexisting_dirs"])
    if _is_legacy_missing_admin_baseline(baseline):
        skipped_preexisting = skipped_preexisting | frozenset(
            f"{gd}/{sub}"
            for gd in tracked_gitdirs
            if _is_valid_baseline_rel_path(gd)
            for sub in _GIT_ADMIN_SUBDIRS
        )
    _sanitize_new_nested_git_entries(
        ws_real,
        frozenset(nested_inodes.keys()),
        skipped_preexisting=skipped_preexisting,
        start_ctime_ns=int(baseline["scan_start_ctime_ns"]),
        case_insensitive=case_insensitive,
        quarantine_root_git=bool(baseline["quarantine_root_git"]),
        tracked_gitdirs=tracked_gitdirs,
        tracked_admin_gitdirs=frozenset(baseline.get("tracked_admin_gitdirs") or ()),
        preexisting_git_state_dirs=frozenset(state_inodes.keys()),
        preexisting_inodes=nested_inodes,
        preexisting_git_state_dir_inodes=state_inodes,
        relative_git_targets=frozenset(raw_rel_targets),
        preexisting_relative_git_target_inodes=rel_inodes,
        preexisting_bare_marker_inodes=bare_inodes,
        preexisting_nested_bare_dirs=nested_bare_inodes,
    )


def _make_baseline_quarantine_cb(
    state_path: Path,
    ws_real: Path,
    *,
    case_insensitive: bool,
    fallback_baseline: Mapping[str, Any] | None = None,
) -> Callable[[frozenset[str]], None]:
    """Return a last-holder quarantine callback reading ``state_path`` (falling back if absent)."""

    def _run(_active_stubs: frozenset[str]) -> None:
        _, disk_baseline, _ = _load_stub_state_with_baseline(state_path)
        eff = disk_baseline if disk_baseline is not None else fallback_baseline
        if eff is not None:
            _run_quarantine_from_baseline(ws_real, eff, case_insensitive=case_insensitive)

    return _run


def _finalize_stub_state_under_meta_lock(
    state_path: Path,
    scope_real: Path,
    *,
    quarantine_cb: Callable[[frozenset[str]], None] | None = None,
    recover_baseline: Callable[[dict[str, Any]], None] | None = None,
    require_valid_baseline: bool = False,
) -> None:
    """Under ``meta.lock (EX)`` and ``active.lock (EX)``, sweep stubs, quarantine, and unlink ``state.json``.

    Never unlinks ``state.json`` while a valid baseline is present unless quarantine
    completes without raising. If quarantine raises, persists ``stubs={}`` with the
    original baseline intact so a later recovery can retry, and re-raises.
    """
    stubs, baseline, file_valid = _load_stub_state_with_baseline(state_path)
    if require_valid_baseline and (not file_valid or baseline is None):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"missing or invalid workspace stub coordinator state: {state_path}",
            reason_code="sandbox_spec_invalid",
        )
    if stubs:
        _sweep_tracked_stubs(stubs, scope_real=scope_real)
    if recover_baseline is not None and baseline is not None:
        try:
            recover_baseline(baseline)
        except BaseException:
            with contextlib.suppress(OSError):
                _save_stub_state(state_path, {}, baseline=baseline)
            raise
    elif quarantine_cb is not None:
        try:
            quarantine_cb(frozenset())
        except BaseException:
            if baseline is not None:
                with contextlib.suppress(OSError):
                    _save_stub_state(state_path, {}, baseline=baseline)
            raise
    elif baseline is not None:
        if stubs:
            with contextlib.suppress(OSError):
                _save_stub_state(state_path, {}, baseline=baseline)
        return
    with contextlib.suppress(OSError):
        state_path.unlink(missing_ok=True)


def _stub_identities(
    stubs: Mapping[str, Mapping[str, Any]],
) -> dict[str, tuple[Any, Any, Any]]:
    return {k: (v.get("dev"), v.get("ino"), v.get("kind")) for k, v in stubs.items()}


def _diff_new_stubs(
    stubs: Mapping[str, Mapping[str, Any]],
    initial_identities: Mapping[str, tuple[Any, Any, Any]],
) -> dict[str, Mapping[str, Any]]:
    return {
        k: v
        for k, v in stubs.items()
        if initial_identities.get(k) != (v.get("dev"), v.get("ino"), v.get("kind"))
    }


def _abort_stub_scope_under_meta_lock(
    lease: _StubCoordinatorLease,
    new_stubs: Mapping[str, Mapping[str, Any]],
    *,
    other_active: bool,
    quarantine_cb: Callable[[frozenset[str]], None] | None = None,
) -> None:
    """Abort an in-progress stub scope while holding ``meta.lock (EX)``.

    Sweeps only ``new_stubs``, closes ``lease.active_fd`` and marks ``lease.released``
    before ``meta.lock`` drops, and for a joining worker probes ``active.lock (EX | NB)``
    so becoming the last active holder finalizes (and retains ``state.json`` on failure)
    while an active sibling's state and stubs remain untouched.
    """
    if new_stubs:
        with contextlib.suppress(BaseException):
            _sweep_tracked_stubs(new_stubs, scope_real=lease.scope_real)
    if lease.active_fd is not None:
        with contextlib.suppress(OSError):
            os.close(lease.active_fd)
        lease.active_fd = None
    lease.released = True
    if not other_active:
        if os.path.lexists(lease.state_path):
            _stubs, existing_baseline, valid = _load_stub_state_with_baseline(lease.state_path)
            if valid and existing_baseline is None and not lease.require_baseline:
                with contextlib.suppress(OSError):
                    lease.state_path.unlink(missing_ok=True)
        return
    if _fcntl is None:
        return
    probe_fd: int | None = None
    try:
        try:
            probe_fd = _open_lock_fd(lease.active_lock_path)
            _flock(probe_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        except BlockingIOError:
            return
        except (OSError, SandboxRuntimeError) as exc:
            if quarantine_cb is not None:
                raise SandboxRuntimeError(
                    "sandbox_git_quarantine_failed",
                    f"unable to verify stub coordinator active.lock during abort quarantine: {lease.active_lock_path}",
                    reason_code="sandbox_git_quarantine_failed",
                ) from exc
            return
        _finalize_stub_state_under_meta_lock(
            lease.state_path,
            lease.scope_real,
            quarantine_cb=quarantine_cb,
            require_valid_baseline=lease.require_baseline,
        )
    finally:
        if probe_fd is not None:
            with contextlib.suppress(OSError):
                os.close(probe_fd)


def _open_stub_scope_ex(
    csk_home_real: Path,
    rel_parts: tuple[str, ...],
    scope_real: Path,
    *,
    require_baseline_if_active: bool = False,
    recover_baseline: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[int, _StubCoordinatorLease, dict[str, dict[str, Any]], bool, dict[str, Any] | None]:
    """Acquire ``meta.lock (EX)`` and ``active.lock (SH)`` for a coordinated stub scope.

    Returns ``(meta_fd, lease, tracked_stubs, other_active, shared_baseline)``.
    If no other active sandbox worker holds ``active.lock``, any stale crash stubs
    recorded in ``state.json`` are swept cleanly (and any stale baseline recovered
    when ``require_baseline_if_active`` is True) before downgrading ``active.lock``
    to ``LOCK_SH``. When ``require_baseline_if_active`` is True, a missing, corrupt,
    or untrusted ``state.json`` baseline fails closed.
    """
    state_dir = _ensure_stub_state_dir(csk_home_real, rel_parts)
    meta_lock_path, active_lock_path, state_path = _stub_scope_paths(state_dir, scope_real)
    meta_fd = _open_lock_fd(meta_lock_path)
    active_fd: int | None = None
    try:
        if _fcntl is not None:
            try:
                _flock(meta_fd, _fcntl.LOCK_EX)
            except OSError as exc:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"unable to lock sandbox stub coordinator {meta_lock_path}: {exc}",
                    reason_code="sandbox_spec_invalid",
                ) from exc
        active_fd = _open_lock_fd(active_lock_path)
        tracked: dict[str, dict[str, Any]]
        other_active = False
        shared_baseline: dict[str, Any] | None = None
        if _fcntl is not None:
            try:
                _flock(active_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            except BlockingIOError:
                other_active = True
                try:
                    _flock(active_fd, _fcntl.LOCK_SH)
                except OSError as exc:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"unable to lock sandbox stub coordinator {active_lock_path}: {exc}",
                        reason_code="sandbox_spec_invalid",
                    ) from exc
                raw_loaded, shared_baseline, file_valid = _load_stub_state_with_baseline(state_path)
                # Old, idle baselines still need inode-aware cleanup. Never join a
                # worker that allowed an independent bare repository at startup.
                if require_baseline_if_active and (
                    not file_valid
                    or shared_baseline is None
                    or shared_baseline.get("preexisting_nested_bare_dirs")
                    or _is_legacy_missing_admin_baseline(shared_baseline)
                ):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"missing or invalid workspace stub coordinator state while another worker is active: {state_path}",
                        reason_code="sandbox_spec_invalid",
                    ) from None
                tracked = {
                    k: v
                    for k, v in raw_loaded.items()
                    if _match_tracked_stub(Path(k), raw_loaded, require_empty_dir=False) is not None
                }
            except OSError as exc:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"unable to lock sandbox stub coordinator {active_lock_path}: {exc}",
                    reason_code="sandbox_spec_invalid",
                ) from exc
            else:
                if os.path.lexists(state_path):
                    eff_recover = recover_baseline
                    if eff_recover is None and require_baseline_if_active:
                        def _default_recover(baseline: dict[str, Any]) -> None:
                            _run_quarantine_from_baseline(
                                scope_real,
                                baseline,
                                case_insensitive=(sys.platform == "darwin"),
                            )

                        eff_recover = _default_recover
                    _finalize_stub_state_under_meta_lock(
                        state_path,
                        scope_real,
                        recover_baseline=eff_recover,
                        require_valid_baseline=require_baseline_if_active,
                    )
                try:
                    _flock(active_fd, _fcntl.LOCK_SH)
                except OSError as exc:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"unable to lock sandbox stub coordinator {active_lock_path}: {exc}",
                        reason_code="sandbox_spec_invalid",
                    ) from exc
                tracked = {}
        else:
            tracked = {}
        lease = _StubCoordinatorLease(
            scope_real=scope_real,
            meta_lock_path=meta_lock_path,
            active_lock_path=active_lock_path,
            state_path=state_path,
            active_fd=active_fd,
            other_active=other_active,
            require_baseline=require_baseline_if_active,
        )
        return meta_fd, lease, tracked, other_active, shared_baseline
    except BaseException:
        if active_fd is not None:
            with contextlib.suppress(OSError):
                os.close(active_fd)
        with contextlib.suppress(OSError):
            os.close(meta_fd)
        raise


def _open_stub_scope(
    csk_home_real: Path,
    rel_parts: tuple[str, ...],
    scope_real: Path,
) -> tuple[int, _StubCoordinatorLease, dict[str, dict[str, Any]]]:
    """Acquire ``meta.lock (EX)`` and ``active.lock (SH)`` for a coordinated stub scope."""
    meta_fd, lease, tracked, _other_active, _baseline = _open_stub_scope_ex(
        csk_home_real,
        rel_parts,
        scope_real,
        require_baseline_if_active=False,
    )
    return meta_fd, lease, tracked


def _finish_stub_scope(
    meta_fd: int,
    lease: _StubCoordinatorLease,
    tracked_stubs: Mapping[str, Mapping[str, Any]],
    *,
    baseline: Mapping[str, Any] | None = None,
    release_if_save_fails: bool = False,
    other_active: bool = False,
    initial_stub_identities: Mapping[str, tuple[Any, Any, Any]] | None = None,
    quarantine_cb: Callable[[frozenset[str]], None] | None = None,
) -> None:
    try:
        if lease.released:
            return
        _save_stub_state(lease.state_path, tracked_stubs, baseline=baseline)
    except BaseException:
        if release_if_save_fails or other_active:
            if initial_stub_identities is not None:
                new_stubs: Mapping[str, Mapping[str, Any]] = _diff_new_stubs(
                    tracked_stubs, initial_stub_identities
                )
            else:
                new_stubs = dict(tracked_stubs) if not other_active else {}
            _abort_stub_scope_under_meta_lock(
                lease,
                new_stubs,
                other_active=other_active,
                quarantine_cb=quarantine_cb,
            )
        raise
    finally:
        with contextlib.suppress(OSError):
            os.close(meta_fd)


def _release_stub_coordinator_lease(
    lease: _StubCoordinatorLease,
    *,
    after_release_under_meta_lock: Callable[[frozenset[str]], None] | None = None,
) -> None:
    """Release ``lease.active_fd`` and sweep stubs ONLY if we are the last active worker.

    When ``after_release_under_meta_lock`` is supplied, invokes it while still holding
    ``meta.lock (EX)`` only when we are the last active worker, after sweeping stubs
    and before removing ``state.json``.
    """
    meta_fd: int | None = None
    probe_fd: int | None = None
    try:
        try:
            meta_fd = _open_lock_fd(lease.meta_lock_path)
            if _fcntl is not None:
                _flock(meta_fd, _fcntl.LOCK_EX)
        except (OSError, SandboxRuntimeError):
            if meta_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(meta_fd)
                meta_fd = None
        if lease.active_fd is not None:
            with contextlib.suppress(OSError):
                os.close(lease.active_fd)
            lease.active_fd = None
        if meta_fd is None:
            if after_release_under_meta_lock is not None:
                raise SandboxRuntimeError(
                    "sandbox_git_quarantine_failed",
                    f"unable to acquire stub coordinator meta.lock for serialized post-exit quarantine: {lease.meta_lock_path}",
                    reason_code="sandbox_git_quarantine_failed",
                )
        else:
            other_active = False
            probe_failed = False
            if _fcntl is not None:
                try:
                    probe_fd = _open_lock_fd(lease.active_lock_path)
                    _flock(probe_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                except BlockingIOError:
                    other_active = True
                except (OSError, SandboxRuntimeError):
                    other_active = True
                    probe_failed = True
            if probe_failed and after_release_under_meta_lock is not None:
                raise SandboxRuntimeError(
                    "sandbox_git_quarantine_failed",
                    f"unable to verify stub coordinator active.lock for serialized post-exit quarantine: {lease.active_lock_path}",
                    reason_code="sandbox_git_quarantine_failed",
                )
            if not other_active:
                _finalize_stub_state_under_meta_lock(
                    lease.state_path,
                    lease.scope_real,
                    quarantine_cb=after_release_under_meta_lock,
                    require_valid_baseline=lease.require_baseline,
                )
    finally:
        if lease.active_fd is not None:
            with contextlib.suppress(OSError):
                os.close(lease.active_fd)
            lease.active_fd = None
        if probe_fd is not None:
            with contextlib.suppress(OSError):
                os.close(probe_fd)
        if meta_fd is not None:
            with contextlib.suppress(OSError):
                os.close(meta_fd)


def cleanup_stale_home_stubs(csk_home: Path, home: Path) -> None:
    """Clean up stale home-local sandbox mountpoint stubs left behind after a SIGKILL crash.

    Safe to call at any time: returns immediately when no state file exists, does
    nothing while any live sandbox worker still holds ``active.lock``, and removes
    only host entries matching the exact recorded ``(st_dev, st_ino)`` that remain
    0-byte regular files or empty directories.
    """
    if sys.platform == "win32":
        return
    csk_home_real = Path(_realpath_str(csk_home))
    home_real = Path(_realpath_str(home))
    state_dir = csk_home_real / "run" / "sandbox-stubs"
    if not state_dir.is_dir() or os.path.islink(state_dir):
        return
    meta_lock_path, active_lock_path, state_path = _stub_scope_paths(state_dir, home_real)
    if not os.path.lexists(state_path):
        return
    meta_fd: int | None = None
    probe_fd: int | None = None
    try:
        meta_fd = _open_lock_fd(meta_lock_path)
        if _fcntl is not None:
            _flock(meta_fd, _fcntl.LOCK_EX)
            probe_fd = _open_lock_fd(active_lock_path)
            try:
                _flock(probe_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            except BlockingIOError:
                return
        _finalize_stub_state_under_meta_lock(state_path, home_real)
    except (OSError, SandboxRuntimeError):
        return
    finally:
        if probe_fd is not None:
            with contextlib.suppress(OSError):
                os.close(probe_fd)
        if meta_fd is not None:
            with contextlib.suppress(OSError):
                os.close(meta_fd)


def _remove_ephemeral_mountpoint_best_effort(path: Path) -> None:
    if not os.path.lexists(path):
        return
    try:
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            return
        if stat.S_ISREG(st.st_mode) and st.st_size == 0:
            path.unlink(missing_ok=True)
        elif stat.S_ISDIR(st.st_mode):
            path.rmdir()
    except OSError:
        pass


def _remove_path_best_effort(path: Path) -> None:
    if not os.path.lexists(path):
        return
    try:
        st = path.lstat()
        if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            for root, dirs, _files in os.walk(path, topdown=True, followlinks=False):
                with contextlib.suppress(OSError):
                    os.chmod(root, 0o700)
                for d in dirs:
                    dp = os.path.join(root, d)
                    if not os.path.islink(dp):
                        with contextlib.suppress(OSError):
                            os.chmod(dp, 0o700)
            shutil.rmtree(path, ignore_errors=True)
        else:
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)
    except OSError:
        pass


def cleanup_sandbox_command(prepared: PreparedSandboxCommand) -> None:
    """Clean up temporary sandbox artifacts recorded in ``prepared``."""
    ws_root = prepared._ws_git_root
    quarantine_ran = False
    ws_lease_attempted = False
    quarantine_exc: BaseException | None = None
    lease_exc: BaseException | None = None

    def _make_ws_quarantine_cb(
        lease_obj: _StubCoordinatorLease | None,
    ) -> Callable[[frozenset[str]], None]:
        def _run_ws_quarantine(_active_stub_paths: frozenset[str]) -> None:
            nonlocal quarantine_ran
            if ws_root is None:
                return
            quarantine_ran = True
            shared_baseline: dict[str, Any] | None = None
            if lease_obj is not None:
                _, shared_baseline, _ = _load_stub_state_with_baseline(lease_obj.state_path)
            if shared_baseline is not None:
                _run_quarantine_from_baseline(
                    ws_root,
                    shared_baseline,
                    case_insensitive=prepared._case_insensitive_git,
                )
            else:
                nested_inodes: dict[str, tuple[int, int]] | None = (
                    {k: (dev, ino) for k, dev, ino in prepared._preexisting_nested_git_inodes}
                    if prepared._preexisting_nested_git_inodes is not None
                    else None
                )
                state_inodes: dict[str, tuple[int, int]] | None = (
                    {k: (dev, ino) for k, dev, ino in prepared._preexisting_git_state_dir_inodes}
                    if prepared._preexisting_git_state_dir_inodes is not None
                    else None
                )
                rel_inodes: dict[str, tuple[int, int]] | None = (
                    {k: (dev, ino) for k, dev, ino in prepared._preexisting_relative_git_target_inodes}
                    if prepared._preexisting_relative_git_target_inodes is not None
                    else None
                )
                bare_inodes: dict[str, tuple[int, int]] | None = (
                    {k: (dev, ino) for k, dev, ino in prepared._preexisting_bare_marker_inodes}
                    if prepared._preexisting_bare_marker_inodes is not None
                    else None
                )
                _sanitize_new_nested_git_entries(
                    ws_root,
                    prepared._preexisting_nested_git,
                    skipped_preexisting=prepared._skipped_preexisting_dirs,
                    start_ctime_ns=prepared._ws_scan_start_ctime_ns,
                    case_insensitive=prepared._case_insensitive_git,
                    quarantine_root_git=prepared._quarantine_root_git,
                    tracked_gitdirs=prepared._tracked_gitdirs,
                    tracked_admin_gitdirs=prepared._tracked_admin_gitdirs,
                    preexisting_git_state_dirs=prepared._preexisting_git_state_dirs,
                    preexisting_inodes=nested_inodes,
                    preexisting_git_state_dir_inodes=state_inodes,
                    relative_git_targets=prepared._relative_git_targets,
                    preexisting_relative_git_target_inodes=rel_inodes,
                    preexisting_bare_marker_inodes=bare_inodes,
                )

        return _run_ws_quarantine

    try:
        for lease in prepared._stub_leases:
            if ws_root is not None and not quarantine_ran and not ws_lease_attempted and lease.scope_real == ws_root:
                ws_lease_attempted = True
                try:
                    lease.release_and_cleanup(after_release_under_meta_lock=_make_ws_quarantine_cb(lease))
                except BaseException as exc:
                    if quarantine_exc is None:
                        quarantine_exc = exc
            else:
                try:
                    lease.release_and_cleanup()
                except BaseException as exc:
                    if lease_exc is None:
                        lease_exc = exc
        if not prepared._stub_leases:
            for mp in sorted(prepared.ephemeral_mountpoints, key=lambda p: len(p.parts), reverse=True):
                _remove_ephemeral_mountpoint_best_effort(mp)
        if ws_root is not None and not quarantine_ran and not ws_lease_attempted:
            try:
                _make_ws_quarantine_cb(None)(frozenset())
            except BaseException as exc:
                if quarantine_exc is None:
                    quarantine_exc = exc
    finally:
        for p in prepared.cleanup_paths:
            _remove_path_best_effort(p)
    if quarantine_exc is not None:
        raise quarantine_exc
    if lease_exc is not None:
        raise lease_exc


def allocate_sandbox_endpoints_dir(csk_home: Path, session_tag: str) -> Path:
    """Create a private ``0700`` directory suitable for AF_UNIX endpoint sockets.

    Falls back to a short directory under ``tempfile.gettempdir()`` when the
    ``<csk_home>/run/sandbox-endpoints/<tag>`` path would leave insufficient room
    for ``<name>.sock`` within ``MAX_UDS_SOCKET_PATH_BYTES``.
    """
    from .gateway_keychain import GatewayKeychainError, _ensure_private_dir

    safe_tag = re.sub(r"[^a-zA-Z0-9._-]", "_", session_tag)[:24] or "sess"
    preferred = csk_home / "run" / "sandbox-endpoints" / safe_tag
    sample_sock = preferred / ("x" * 24 + ".sock")
    if len(os.fsencode(os.fspath(sample_sock))) <= MAX_UDS_SOCKET_PATH_BYTES:
        try:
            _ensure_private_dir(csk_home / "run", create=True)
            _ensure_private_dir(preferred.parent, create=True)
            _ensure_private_dir(preferred, create=True)
        except (GatewayKeychainError, OSError) as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unsafe sandbox endpoints directory {preferred}: {exc}",
                reason_code="sandbox_spec_invalid",
            ) from exc
        return preferred
    short_dir = Path(tempfile.mkdtemp(prefix="csk-ep-"))
    with contextlib.suppress(OSError):
        os.chmod(short_dir, 0o700)
    return short_dir


# ---------------------------------------------------------------------------
# POSIX AF_UNIX Peer Credential Verification (SO_PEERCRED / SO_PEERPIDFD / LOCAL_PEERCRED)
# ---------------------------------------------------------------------------


def inspect_uds_peer(conn_sock: socket.socket) -> UdsPeerIdentity | None:
    """Inspect kernel-attested peer credentials on a POSIX AF_UNIX socket."""
    if sys.platform == "win32":
        return None
    try:
        if sys.platform.startswith("linux"):
            so_peercred = getattr(socket, "SO_PEERCRED", None)
            if so_peercred is None:
                return None
            raw = conn_sock.getsockopt(
                socket.SOL_SOCKET,
                int(so_peercred),
                struct.calcsize("iII"),
            )
            peer_pid, peer_uid, peer_gid = struct.unpack("iII", raw)
            pidfd_verified = False
            so_peerpidfd = getattr(socket, "SO_PEERPIDFD", _LINUX_SO_PEERPIDFD_FALLBACK)
            try:
                pidfd_raw = conn_sock.getsockopt(
                    socket.SOL_SOCKET,
                    int(so_peerpidfd),
                    struct.calcsize("i"),
                )
                (pidfd,) = struct.unpack("i", pidfd_raw)
                if pidfd < 0:
                    return None
                try:
                    pidfd_verified = True
                finally:
                    with contextlib.suppress(OSError):
                        os.close(pidfd)
            except OSError as exc:
                if exc.errno not in (
                    errno.ENOPROTOOPT,
                    errno.EOPNOTSUPP,
                    errno.EINVAL,
                ):
                    return None
            return UdsPeerIdentity(
                uid=int(peer_uid),
                gid=int(peer_gid),
                pid=int(peer_pid) if peer_pid > 0 else None,
                pidfd_verified=pidfd_verified,
            )

        if sys.platform == "darwin":
            raw = conn_sock.getsockopt(
                _MACOS_SOL_LOCAL,
                _MACOS_LOCAL_PEERCRED,
                _MACOS_XUCRED_SIZE,
            )
            if len(raw) < 8:
                return None
            cr_version, peer_uid = struct.unpack("II", raw[:8])
            if cr_version != 0:
                return None
            peer_pid_val: int | None = None
            with contextlib.suppress(OSError):
                pid_raw = conn_sock.getsockopt(
                    _MACOS_SOL_LOCAL,
                    _MACOS_LOCAL_PEERPID,
                    struct.calcsize("i"),
                )
                (pid_num,) = struct.unpack("i", pid_raw)
                if pid_num > 0:
                    peer_pid_val = int(pid_num)
            return UdsPeerIdentity(
                uid=int(peer_uid),
                gid=None,
                pid=peer_pid_val,
                pidfd_verified=False,
            )
    except OSError:
        return None
    return None


def verify_uds_peer_same_uid(
    conn_sock: socket.socket,
    *,
    expected_uid: int | None = None,
) -> bool:
    """Verify same-UID peer ownership on a POSIX AF_UNIX socket (fail closed)."""
    if sys.platform == "win32":
        return False
    if expected_uid is None:
        geteuid = getattr(os, "geteuid", None)
        if not callable(geteuid):
            return False
        target_uid = int(geteuid())
    else:
        target_uid = int(expected_uid)
    identity = inspect_uds_peer(conn_sock)
    if identity is None:
        return False
    if sys.platform.startswith("linux") and (identity.pid is None or identity.pid <= 0):
        return False
    return identity.uid == target_uid


# ---------------------------------------------------------------------------
# Host-Side Authenticated UDS-to-Loopback Bridge (for Linux bwrap endpoints)
# ---------------------------------------------------------------------------


class HostUdsToTcpBridge:
    """Host-side ``0700`` UDS server bridging same-UID sandbox clients to loopback TCP.

    Each accepted AF_UNIX connection is authenticated with
    :func:`verify_uds_peer_same_uid` before forwarding bytes to
    ``(target_host, target_port)`` on host loopback.
    """

    def __init__(
        self,
        *,
        uds_path: Path,
        target_port: int,
        target_host: str = "127.0.0.1",
        max_connections: int = 256,
    ) -> None:
        _validate_path_value(uds_path, "bridge uds_path")
        if target_host not in ("127.0.0.1", "localhost", "::1"):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"HostUdsToTcpBridge refuses non-loopback target_host: {target_host!r}",
                reason_code="sandbox_spec_invalid",
            )
        if (
            isinstance(target_port, bool)
            or not isinstance(target_port, int)
            or not (1 <= target_port <= 65535)
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"HostUdsToTcpBridge requires valid TCP port 1..65535, got {target_port!r}",
                reason_code="sandbox_spec_invalid",
            )
        self._uds_path = uds_path
        self._target_host = "127.0.0.1" if target_host == "localhost" else target_host
        self._target_port = int(target_port)
        self._sem = threading.Semaphore(max(1, int(max_connections)))
        self._srv_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._wake_r: socket.socket | None = None
        self._wake_w: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._accepted_count = 0
        self._rejected_count = 0
        self._lock = threading.Lock()

    @property
    def uds_path(self) -> Path:
        return self._uds_path

    @property
    def accepted_count(self) -> int:
        with self._lock:
            return self._accepted_count

    @property
    def rejected_count(self) -> int:
        with self._lock:
            return self._rejected_count

    def start(self) -> Path:
        if self._srv_sock is not None:
            return self._uds_path
        af_unix = getattr(socket, "AF_UNIX", None)
        if sys.platform == "win32" or af_unix is None:
            raise SandboxRuntimeError(
                "containment_unavailable",
                "AF_UNIX sockets are unsupported on this platform",
                reason_code="sandbox_platform_unsupported",
            )
        parent = self._uds_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        if os.path.islink(parent):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"bridge UDS parent directory must not be a symlink: {parent}",
                reason_code="sandbox_spec_invalid",
            )
        with contextlib.suppress(OSError):
            os.chmod(parent, 0o700)
        if os.path.lexists(self._uds_path):
            st = self._uds_path.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"refusing to overwrite non-socket path: {self._uds_path}",
                    reason_code="sandbox_spec_invalid",
                )
            self._uds_path.unlink()

        srv = socket.socket(int(af_unix), socket.SOCK_STREAM)
        try:
            srv.bind(str(self._uds_path))
            os.chmod(self._uds_path, 0o700)
            srv.listen(128)
            srv.setblocking(False)
            wake_r, wake_w = socket.socketpair()
            wake_r.setblocking(False)
            wake_w.setblocking(False)
        except BaseException:
            with contextlib.suppress(OSError):
                srv.close()
            with contextlib.suppress(OSError):
                self._uds_path.unlink(missing_ok=True)
            raise

        self._srv_sock = srv
        self._wake_r = wake_r
        self._wake_w = wake_w
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._serve_loop,
            name=f"csk-uds-bridge-{self._target_port}",
            daemon=True,
        )
        self._thread.start()
        return self._uds_path

    def _serve_loop(self) -> None:
        srv = self._srv_sock
        wake_r = self._wake_r
        if srv is None or wake_r is None:
            return
        sel = selectors.DefaultSelector()
        sel.register(srv, selectors.EVENT_READ, data="accept")
        sel.register(wake_r, selectors.EVENT_READ, data="wake")
        try:
            while not self._stop_event.is_set():
                for key, _ in sel.select(timeout=0.5):
                    if key.data == "wake":
                        with contextlib.suppress(OSError):
                            wake_r.recv(64)
                        return
                    while not self._stop_event.is_set():
                        try:
                            conn, _ = srv.accept()
                        except BlockingIOError:
                            break
                        except OSError:
                            return
                        if not verify_uds_peer_same_uid(conn):
                            with self._lock:
                                self._rejected_count += 1
                            with contextlib.suppress(OSError):
                                conn.close()
                            continue
                        if not self._sem.acquire(blocking=False):
                            with contextlib.suppress(OSError):
                                conn.close()
                            continue
                        with self._lock:
                            self._accepted_count += 1
                        threading.Thread(
                            target=self._relay_connection,
                            args=(conn,),
                            daemon=True,
                        ).start()
        finally:
            sel.close()

    def _relay_connection(self, uds_conn: socket.socket) -> None:
        tcp_conn: socket.socket | None = None
        try:
            uds_conn.setblocking(True)
            tcp_conn = socket.create_connection(
                (self._target_host, self._target_port),
                timeout=10.0,
            )
            tcp_conn.settimeout(None)
            t1 = threading.Thread(target=self._pump, args=(uds_conn, tcp_conn), daemon=True)
            t2 = threading.Thread(target=self._pump, args=(tcp_conn, uds_conn), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                uds_conn.close()
            if tcp_conn is not None:
                with contextlib.suppress(OSError):
                    tcp_conn.close()
            self._sem.release()

    @staticmethod
    def _pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    def stop(self) -> None:
        self._stop_event.set()
        if self._wake_w is not None:
            with contextlib.suppress(OSError):
                self._wake_w.sendall(b"x")
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        for sock in (self._srv_sock, self._wake_r, self._wake_w):
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
        self._srv_sock = None
        self._wake_r = None
        self._wake_w = None
        if os.path.lexists(self._uds_path):
            with contextlib.suppress(OSError):
                st = self._uds_path.lstat()
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISSOCK(st.st_mode):
                    self._uds_path.unlink(missing_ok=True)

    close = stop

    def __enter__(self) -> HostUdsToTcpBridge:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# macOS Seatbelt (sandbox-exec) Compiler & Command Builder
# ---------------------------------------------------------------------------


def _collect_macos_managed_ro_paths(
    spec: SandboxSpec,
    *,
    home_rw_real: Path,
) -> tuple[list[str], list[str], list[str]]:
    """Collect deduplicated realpath lists of managed RO dirs, files, and intermediate ancestors."""
    dir_seen: set[str] = set()
    dir_paths: list[str] = []
    target_paths_under_home: list[Path] = []
    for d in spec.home_managed_ro_dirs:
        _assert_no_symlink_components(d, base=spec.home_slot_data_rw, label="managed read-only directory")
        _assert_no_symlink_components(d, base=home_rw_real, label="managed read-only directory")
        rd = _realpath_str(d)
        if rd not in dir_seen:
            dir_seen.add(rd)
            dir_paths.append(rd)
            target_paths_under_home.append(Path(rd))

    file_seen: set[str] = set()
    file_paths: list[str] = []
    for f in spec.home_managed_ro_files:
        _assert_no_symlink_components(f, base=spec.home_slot_data_rw, label="managed read-only file")
        _assert_no_symlink_components(f, base=home_rw_real, label="managed read-only file")
        rf = _realpath_str(f)
        if rf not in file_seen:
            file_seen.add(rf)
            file_paths.append(rf)
            target_paths_under_home.append(Path(rf))

    # Always include baseline managed filenames under home_slot_data_rw so they
    # cannot be overwritten or created by the sandboxed process.
    for name in _BASELINE_MANAGED_RO_FILENAMES:
        baseline = home_rw_real / name
        _assert_no_symlink_components(baseline, base=home_rw_real, label="baseline managed read-only file")
        rf = _realpath_str(baseline)
        if rf not in file_seen:
            file_seen.add(rf)
            file_paths.append(rf)
            target_paths_under_home.append(Path(rf))

    ancestors = _collect_intermediate_ancestors(target_paths_under_home, root_real=home_rw_real, case_insensitive=True)
    ancestor_paths = [str(anc) for anc in ancestors if str(anc) not in dir_seen]
    return dir_paths, file_paths, ancestor_paths


@dataclass(frozen=True, slots=True)
class _MacosSeatbeltCompiled:
    profile_text: str
    params: dict[str, str]
    ws_real: Path
    nested_git_entries: list[Path]
    skipped_dirs: frozenset[str]
    scan_start_ctime_ns: int
    has_root_git: bool
    git_dirs: tuple[Path, ...]
    relative_git_targets: frozenset[str] = frozenset()
    external_git_dirs: tuple[Path, ...] = ()
    admin_gitdirs: frozenset[str] = frozenset()
    ro_pinned_dirs: frozenset[str] = frozenset()
    ro_pinned_files: frozenset[str] = frozenset()


def compile_macos_seatbelt_profile(
    spec: SandboxSpec,
    *,
    cwd: Path | None = None,
) -> tuple[str, dict[str, str]]:
    """Compile a deterministic macOS Seatbelt (``sandbox-exec``) profile and ``-D`` params.

    macOS Seatbelt evaluates rules **last-match-wins**; the emitted section order
    is security-critical:
      1. ``(version 1)``, ``(deny default)``, ``(import "system.sb")``
      2. Immediate revocation of ``process-info*`` and ``sysctl-read`` + strict allowlist
      3. ``(allow process-exec process-fork)`` (without ``(target self)``) and
         ``(allow signal (target self))``
      4. Minimal 5 Mach services
      5. ``(allow file-read-metadata)``
      6. Narrowed read-only system roots + ``extra_ro_paths``
      7. PTY and null/urandom device access
      8. Baseline ``(deny file-read* file-write* (subpath (param "DENY_CURATOR_STATE")))``
      9. Explicit carve-outs for ``STORE_RO``, ``SESSION_DIR_RO``, ``HOME_MANAGED_RO_*``,
         and RW mounts ``WORKSPACE_RW``, ``HOME_SLOT_DATA_RW``, ``TMP_RW``
     10. Post-RW ``(deny file-write* ...)`` on ``STORE_RO``, ``SESSION_DIR_RO``,
         intermediate ancestor dirs, all ``home_managed_ro_dirs``, and all ``home_managed_ro_files``
     11. Post-RW workspace ``.git`` hardening (``WORKSPACE_GIT_DIR`` literal,
         ``WORKSPACE_GIT_HOOKS`` subpath, ``WORKSPACE_GIT_CONFIG`` literal,
         ``config.worktree``, ``info/attributes``, ``modules``, ``worktrees``)
     12. Post-RW explicit ``(deny file-read* file-write* ...)`` on all 12 user-home
         credential trees and sensitive curator state subtrees
     13. ``(deny network*)`` + mechanically generated rules for ``spec.allowed_endpoints``
    """
    compiled = _compile_macos_seatbelt_profile(spec, cwd=cwd)
    return compiled.profile_text, compiled.params


def _check_existing_gitmodules(wt_root: Path, ws_real: Path) -> Path | None:
    """Return ``wt_root / '.gitmodules'`` if it exists under ``ws_real``, failing closed on symlinks/non-files."""
    if not _is_path_equal_or_under(wt_root, ws_real):
        return None
    gm_path = wt_root / ".gitmodules"
    _assert_no_symlink_components(gm_path, base=ws_real, label="workspace .gitmodules")
    gm_st = _lstat_or_none_enoent(gm_path, label="workspace .gitmodules")
    if gm_st is None:
        return None
    if not stat.S_ISREG(gm_st.st_mode):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "workspace .gitmodules must be a regular file",
            reason_code="sandbox_spec_invalid",
        )
    return gm_path


def _validate_gitdir_objects_info(git_dir: Path, label_prefix: str) -> None:
    """Fail closed if ``objects``, ``objects/info``, ``alternates``, or ``http-alternates`` is a symlink or wrong type."""
    for rel_parts, kind_label in ((("objects",), "objects"), (("objects", "info"), "objects/info")):
        obj_dir = git_dir.joinpath(*rel_parts)
        obj_st = _lstat_or_none_enoent(obj_dir, label=f"workspace {label_prefix}/{kind_label}")
        if obj_st is not None and stat.S_ISLNK(obj_st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace {label_prefix}/{kind_label} must not be a symlink: {obj_dir}",
                reason_code="sandbox_spec_invalid",
            )
        if obj_st is not None and not stat.S_ISDIR(obj_st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace {label_prefix}/{kind_label} is not a directory: {obj_dir}",
                reason_code="sandbox_spec_invalid",
            )
    for alt_name in ("alternates", "http-alternates"):
        alt_path = git_dir / "objects" / "info" / alt_name
        alt_st = _lstat_or_none_enoent(alt_path, label=f"workspace {label_prefix}/objects/info/{alt_name}")
        if alt_st is not None and stat.S_ISLNK(alt_st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace {label_prefix}/objects/info/{alt_name} must not be a symlink: {alt_path}",
                reason_code="sandbox_spec_invalid",
            )
        if alt_st is not None and not stat.S_ISREG(alt_st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace {label_prefix}/objects/info/{alt_name} is not a regular file: {alt_path}",
                reason_code="sandbox_spec_invalid",
            )


def _validate_gitdir_ro_metadata_files(
    git_dir: Path,
    *,
    ws_real: Path,
    include_info_dir: bool = False,
    rel_entries: Sequence[tuple[str, ...]] = _GIT_HARDENED_RO_FILES,
) -> None:
    """Fail closed if any existing hardened Git metadata file entry is a symlink or non-regular file."""
    if include_info_dir:
        info_dir = git_dir / "info"
        _assert_no_symlink_components(info_dir, base=ws_real, label="workspace git metadata")
        try:
            info_st: os.stat_result | None = os.lstat(info_dir)
        except (FileNotFoundError, NotADirectoryError):
            info_st = None
        except OSError as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "unable to inspect workspace git metadata entry info",
                reason_code="sandbox_spec_invalid",
            ) from exc
        if info_st is not None and not stat.S_ISDIR(info_st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "workspace git metadata entry info must be a directory",
                reason_code="sandbox_spec_invalid",
            )
    for rel_parts in rel_entries:
        rel_name = "/".join(rel_parts)
        target = git_dir.joinpath(*rel_parts)
        _assert_no_symlink_components(target, base=ws_real, label="workspace git metadata")
        try:
            st = os.lstat(target)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unable to inspect workspace git metadata entry {rel_name}",
                reason_code="sandbox_spec_invalid",
            ) from exc
        if not stat.S_ISREG(st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace git metadata entry {rel_name} must be a regular file",
                reason_code="sandbox_spec_invalid",
            )


def _list_bounded_gitdir_subdirs(
    parent_dir: Path,
    *,
    ws_real: Path,
    label: str,
    budget: list[int],
    max_entries: int = _MAX_GITDIR_SUBENTRIES,
    ignore_stubs: Mapping[str, Mapping[str, Any]] | None = None,
    count_files: bool = True,
    skip_dir_names: frozenset[str] = frozenset(),
    reject_entry_names: frozenset[str] = frozenset(),
    case_insensitive: bool = False,
    scan_budget: list[int] | None = None,
) -> list[Path]:
    """Return sorted direct child directories of ``parent_dir``, failing closed on symlinks or excess entries."""
    _assert_no_symlink_components(parent_dir, base=ws_real, label=label)
    st = _lstat_or_none_enoent(parent_dir, label=label)
    if st is None:
        return []
    if not stat.S_ISDIR(st.st_mode):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must be a directory",
            reason_code="sandbox_spec_invalid",
        )
    if ignore_stubs and _match_tracked_stub(parent_dir, ignore_stubs, expected_kind="dir") is not None:
        return []
    dirs: list[Path] = []
    local_seen = 0
    max_scan = max_entries * 32

    def _collect(it: Iterable[os.DirEntry[str]]) -> None:
        nonlocal local_seen
        for entry in it:
            local_seen += 1
            if scan_budget is not None:
                scan_budget[0] += 1
            if local_seen > max_entries or (scan_budget is not None and scan_budget[0] > max_scan):
                limit = max_entries if local_seen > max_entries else max_scan
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"{label} exceeds maximum entry count ({limit})",
                    reason_code="sandbox_spec_invalid",
                )
            if entry.is_symlink():
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"{label} entry must not be a symlink",
                    reason_code="sandbox_spec_invalid",
                )
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"unable to inspect {label} entry",
                    reason_code="sandbox_spec_invalid",
                ) from exc
            if stat.S_ISLNK(est.st_mode):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"{label} entry must not be a symlink",
                    reason_code="sandbox_spec_invalid",
                )
            is_dir = stat.S_ISDIR(est.st_mode)
            if reject_entry_names and not is_dir:
                rname = entry.name.casefold() if case_insensitive else entry.name
                if rname in reject_entry_names:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"{label} must not contain direct repository metadata entry",
                        reason_code="sandbox_spec_invalid",
                    )
            child_path = parent_dir / entry.name
            if not count_files and stat.S_ISREG(est.st_mode):
                continue
            if is_dir and skip_dir_names:
                cname = entry.name.casefold() if case_insensitive else entry.name
                if cname in skip_dir_names and _is_same_dir_inode(parent_dir, entry.name, cname):
                    continue
            if (
                not count_files
                and is_dir
                and ignore_stubs
                and _match_tracked_stub(child_path, ignore_stubs, expected_kind="dir") is not None
            ):
                continue
            budget[0] += 1
            if budget[0] > max_entries:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"{label} exceeds maximum entry count ({max_entries})",
                    reason_code="sandbox_spec_invalid",
                )
            if is_dir:
                dirs.append(child_path)

    try:
        if sys.platform != "win32":
            o_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(parent_dir, o_flags)
            try:
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"{label} must be a directory",
                        reason_code="sandbox_spec_invalid",
                    )
                with os.scandir(fd) as it:
                    _collect(it)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        else:
            with os.scandir(parent_dir) as it:
                _collect(it)
    except FileNotFoundError:
        return []
    except SandboxRuntimeError:
        raise
    except OSError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"unable to inspect {label}",
            reason_code="sandbox_spec_invalid",
        ) from exc
    return sorted(dirs, key=lambda p: p.name)


def _resolve_worktree_backlink_root(
    wt_gd: Path,
    ws_real: Path,
    *,
    home_rw_real: Path | None = None,
    tmp_rw_real: Path | None = None,
) -> Path | None:
    """Resolve ``<wt_gd>/gitdir`` to its parent worktree root (including external paths)."""
    gitdir_back = wt_gd / "gitdir"
    _assert_no_symlink_components(gitdir_back, base=ws_real, label="workspace git worktree gitdir")
    try:
        st = os.lstat(gitdir_back)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "unable to inspect workspace git worktree gitdir",
            reason_code="sandbox_spec_invalid",
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "workspace git worktree gitdir must be a regular file",
            reason_code="sandbox_spec_invalid",
        )
    raw = _read_small_git_pointer_file(gitdir_back, "workspace .git/worktrees gitdir")
    if not raw:
        return None
    if raw != raw.strip():
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "workspace git worktree gitdir has ambiguous whitespace",
            reason_code="sandbox_spec_invalid",
        )
    in_ws = _resolve_git_pointer_target(
        wt_gd,
        raw,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        label="workspace git worktree gitdir target",
    )
    if in_ws is not None:
        return in_ws.parent
    raw_p = Path(raw)
    ext_target = Path(_realpath_str(raw_p if raw_p.is_absolute() else (wt_gd / raw_p)))
    return ext_target.parent


def _reject_bare_and_worktree_in_config(cfg_path: Path, *, label: str) -> None:
    """Fail closed if ``cfg_path`` combines ``core.bare = true`` with ``core.worktree``."""
    raw = _read_bounded_regular_file(
        cfg_path,
        max_bytes=_MAX_GIT_CONFIG_BYTES,
        label=label,
    )
    if raw is None:
        return
    is_bare = False
    has_wt = False
    for sec, subsection, key, val in _iter_git_config_entries(raw, label=label, path=cfg_path):
        if sec == "core" and subsection is None and key == "bare":
            is_bare = _parse_git_bool(val)
        elif sec == "core" and subsection is None and key == "worktree" and val:
            has_wt = True
    if is_bare and has_wt:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"{label} must not combine core.bare and core.worktree",
            reason_code="sandbox_spec_invalid",
        )


def _reject_nested_bare_repositories(
    candidates: set[str], gitdirs: Sequence[Path], ws_real: Path, *, case_insensitive: bool,
) -> None:
    """Distinguish referenced Git directories from independent bare repositories."""
    if not candidates:
        return
    tracked = _rel_posix_set(gitdirs, ws_real)
    # Only the actual directories visited by the bounded admin scan qualify.
    # A skipped metadata subtree does not exempt repositories nested below it.
    tracked_cf = _build_casefold_rel_map(tracked) if case_insensitive else {}
    for rel in candidates:
        _require_baseline_path(rel)
        if rel not in tracked and not any(
            _is_same_dir_inode(ws_real, rel, orig) for orig in tracked_cf.get(_norm_ci_name(rel, ci=True), ())
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid", "workspace contains an unsupported nested bare Git repository",
                reason_code="sandbox_spec_invalid",
            )


def _validate_gitdir_subdir_types(git_dir: Path) -> None:
    for sub in ("hooks", "remotes", "branches"):
        st = _lstat_or_none_enoent(git_dir / sub, label=f"workspace git metadata entry {sub}")
        if st is not None and not stat.S_ISDIR(st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace git metadata entry {sub} must be a directory",
                reason_code="sandbox_spec_invalid",
            )


def _validate_child_gitdir(path: Path, ws_real: Path) -> None:
    """Check all protected metadata before consuming any child config or backlink."""
    _validate_gitdir_ro_metadata_files(path, ws_real=ws_real, include_info_dir=True)
    _validate_gitdir_objects_info(path, "child gitdir")
    for name in (*_GIT_HARDENED_SUBDIRS, *_GIT_REBASE_STATE_DIRS):
        st = _lstat_or_none_enoent(path / name, label="workspace git metadata directory")
        if st is not None and not stat.S_ISDIR(st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid", f"child gitdir {name} must be a directory",
                reason_code="sandbox_spec_invalid",
            )


def _scan_gitdir_worktrees_and_modules(
    admin_roots: list[_GitAdminRoot],
    *,
    ws_real: Path,
    user_home_real: Path | None,
    home_rw_real: Path | None,
    tmp_rw_real: Path | None,
    visited_containers: set[Path],
    budget: list[int],
    enqueue_config: Callable[[Path, Path, Path | None, bool, int], None],
    enqueue_in_ws_gitdir: Callable[[Path, Path, int], None],
    enqueue_ext_gitdir: Callable[[Path, Path, Path | None, int], None],
    check_gitmodules: Callable[[Path], None],
    ignore_stubs: Mapping[str, Mapping[str, Any]] | None = None,
    case_insensitive: bool = False,
    scan_budget: list[int] | None = None,
    validated_admin_gitdirs: set[Path] | None = None,
) -> None:
    """Share one bounded traversal across primary, linked and external Git directories."""
    eff_scan_budget = scan_budget if scan_budget is not None else [0]
    forbidden_container_entries = _GIT_ADMIN_LEAF_MARKERS_CF if case_insensitive else _GIT_ADMIN_LEAF_MARKERS

    def children(
        container: Path,
        *,
        count_files: bool = True,
        skip_dir_names: frozenset[str] = frozenset(),
        reject_entry_names: frozenset[str] = frozenset(),
    ) -> list[Path]:
        if container in visited_containers:
            return []
        visited_containers.add(container)
        return _list_bounded_gitdir_subdirs(
            container,
            ws_real=ws_real,
            label="workspace git administrative directory",
            budget=budget,
            ignore_stubs=ignore_stubs,
            count_files=count_files,
            skip_dir_names=skip_dir_names,
            reject_entry_names=reject_entry_names,
            case_insensitive=case_insensitive,
            scan_budget=eff_scan_budget,
        )

    while admin_roots:
        parent, depth, parent_configs, parent_bare = admin_roots.pop()
        pending = [
            (child, True, depth + 1)
            for child in children(parent / "worktrees", reject_entry_names=forbidden_container_entries)
        ]
        pending.extend(
            (child, False, depth + 1)
            for child in children(parent / "modules", reject_entry_names=forbidden_container_entries)
        )
        while pending:
            gd, worktree, level = pending.pop()
            if level > MAX_GITDIR_CHAIN:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid", "workspace git metadata nesting exceeds maximum depth",
                    reason_code="sandbox_spec_invalid",
                )
            _require_baseline_path(gd.name)
            # A module name may span several directories. Only regular
            # metadata files identify a leaf. A directory named "objects"
            # or "config" may itself be part of a module name.
            has_leaf_marker = False
            for marker in ("config", "config.worktree", "HEAD", "commondir", "gitdir"):
                st = _lstat_or_none_enoent(gd / marker, label="workspace git module metadata")
                if st is None or stat.S_ISDIR(st.st_mode):
                    continue
                if not stat.S_ISREG(st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid", "invalid git module metadata file",
                        reason_code="sandbox_spec_invalid",
                    )
                has_leaf_marker = True
            if not worktree and not has_leaf_marker:
                pending.extend((child, False, level + 1) for child in children(gd))
                continue

            is_full_gitdir = _is_valid_dotgit_entry(
                gd, case_insensitive=case_insensitive, allow_commondir=worktree
            )
            skip_names = _GIT_STD_ADMIN_SUBDIRS if is_full_gitdir else frozenset(_GIT_ADMIN_SUBDIRS)
            for child in children(gd, count_files=False, skip_dir_names=skip_names):
                pending.append((child, worktree, level + 1))

            if is_full_gitdir:
                # Inspect skipped standard metadata subdirs (excluding worktrees/modules)
                # for hidden config files without charging the container budget or
                # exempting nested bare repositories under them.
                max_std_scan = _MAX_GITDIR_SUBENTRIES * 32
                std_stack: list[tuple[Path, int, str]] = []
                for std_name in sorted(_GIT_STD_ADMIN_SUBDIRS - frozenset(_GIT_ADMIN_SUBDIRS)):
                    std_p = gd / std_name
                    std_st = _lstat_or_none_enoent(std_p, label="workspace git metadata directory")
                    if std_st is not None and stat.S_ISDIR(std_st.st_mode) and not stat.S_ISLNK(std_st.st_mode):
                        std_stack.append((std_p, level + 1, std_name))
                while std_stack:
                    std_cur, std_lvl, cur_std_name = std_stack.pop()
                    depth_cap = 64 if cur_std_name in ("refs", "logs") else MAX_GITDIR_CHAIN
                    if std_lvl > depth_cap:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            "workspace git metadata nesting exceeds maximum depth",
                            reason_code="sandbox_spec_invalid",
                        )
                    if ignore_stubs and _match_tracked_stub(std_cur, ignore_stubs, expected_kind="dir") is not None:
                        continue
                    skip_config_parse = cur_std_name in ("refs", "logs", "objects", "rr-cache")
                    std_bare_markers: list[str] = []
                    try:
                        with os.scandir(std_cur) as std_it:
                            for std_e in std_it:
                                ename = std_e.name
                                ename_norm = ename.casefold() if case_insensitive else ename
                                if skip_config_parse and (
                                    ename_norm in ("head", "objects", "refs", "reftable", "commondir", "gitdir")
                                    if case_insensitive
                                    else ename in ("HEAD", "objects", "refs", "reftable", "commondir", "gitdir")
                                ):
                                    std_bare_markers.append(ename)
                                if not skip_config_parse and ename_norm in ("config", "config.worktree"):
                                    if std_e.is_symlink():
                                        raise SandboxRuntimeError(
                                            "sandbox_spec_invalid",
                                            "workspace git administrative directory entry must not be a symlink",
                                            reason_code="sandbox_spec_invalid",
                                        )
                                    try:
                                        is_cfg_file = std_e.is_file(follow_symlinks=False)
                                    except OSError:
                                        is_cfg_file = False
                                    if is_cfg_file:
                                        is_allowed_direct_std_cfg = (
                                            std_lvl == level + 1
                                            and ename_norm == "config"
                                            and cur_std_name in ("lfs", "rebase-apply")
                                        )
                                        if not is_allowed_direct_std_cfg:
                                            eff_scan_budget[0] += 1
                                            if eff_scan_budget[0] > max_std_scan:
                                                raise SandboxRuntimeError(
                                                    "sandbox_spec_invalid",
                                                    f"workspace git administrative directory exceeds maximum entry count ({max_std_scan})",
                                                    reason_code="sandbox_spec_invalid",
                                                )
                                            cfg_p = std_cur / ename
                                            _reject_bare_and_worktree_in_config(
                                                cfg_p, label="workspace git config"
                                            )
                                            enqueue_config(cfg_p, std_cur, std_cur, False, std_lvl)
                                        continue
                                is_obj_fanout = (
                                    cur_std_name == "objects"
                                    and std_lvl == level + 1
                                    and (
                                        ename_norm == "pack"
                                        or (
                                            len(ename_norm) == 2
                                            and all(ch in "0123456789abcdef" for ch in ename_norm)
                                        )
                                    )
                                )
                                if std_e.is_symlink():
                                    if is_obj_fanout:
                                        raise SandboxRuntimeError(
                                            "sandbox_spec_invalid",
                                            "workspace git administrative directory entry must not be a symlink",
                                            reason_code="sandbox_spec_invalid",
                                        )
                                    continue
                                try:
                                    if std_e.is_dir(follow_symlinks=False):
                                        if not is_obj_fanout:
                                            eff_scan_budget[0] += 1
                                            if eff_scan_budget[0] > max_std_scan:
                                                raise SandboxRuntimeError(
                                                    "sandbox_spec_invalid",
                                                    f"workspace git administrative directory exceeds maximum entry count ({max_std_scan})",
                                                    reason_code="sandbox_spec_invalid",
                                                )
                                        std_stack.append((std_cur / ename, std_lvl + 1, cur_std_name))
                                except OSError:
                                    continue
                        if len(std_bare_markers) > 1 and _is_bare_git_repo_dir(
                            std_cur,
                            ignore_dotgit=True,
                            case_insensitive=case_insensitive,
                            allow_config_only=False,
                        ):
                            raise SandboxRuntimeError(
                                "sandbox_spec_invalid",
                                "workspace git metadata directory must not contain a nested bare repository",
                                reason_code="sandbox_spec_invalid",
                            )
                    except FileNotFoundError:
                        continue
                    except SandboxRuntimeError:
                        raise
                    except OSError as exc:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            "unable to inspect workspace git administrative directory",
                            reason_code="sandbox_spec_invalid",
                        ) from exc

            _validate_child_gitdir(gd, ws_real)
            backlink = _resolve_worktree_backlink_root(
                gd, ws_real, home_rw_real=home_rw_real, tmp_rw_real=tmp_rw_real,
            )
            core_roots, bare = _resolve_gitdir_core_worktree_info_all(
                gd, ws_real, user_home_real=user_home_real,
                home_rw_real=home_rw_real, tmp_rw_real=tmp_rw_real,
            )
            common, external = _parse_commondir_with_external(
                gd / "commondir", gd, ws_real, home_rw_real=home_rw_real, tmp_rw_real=tmp_rw_real,
            )
            # A detached administrative entry can have its own config even
            # without a commondir. Validate both files regardless of activation.
            _reject_bare_and_worktree_in_config(gd / "config.worktree", label="workspace git config.worktree")
            sources = _worktree_root_union(common, external, *(parent_configs if worktree else ()))
            for root in _worktree_root_union(backlink, *core_roots, gd):
                check_gitmodules(root)
                if common is not None and common not in (parent, gd):
                    enqueue_in_ws_gitdir(common, root, level + 1)
                if external is not None and external not in (parent, gd):
                    enqueue_ext_gitdir(external, root, gd, level + 1)
                for filename in ("config", "config.worktree"):
                    cfg = gd / filename
                    if os.path.lexists(cfg):
                        enqueue_config(cfg, root, gd, bare, level)
                for directory in sources:
                    if directory != gd and os.path.lexists(directory / "config"):
                        enqueue_config(directory / "config", root, gd, bare or (worktree and parent_bare), level)
            if validated_admin_gitdirs is not None and has_leaf_marker:
                validated_admin_gitdirs.add(gd)
            admin_roots.append((gd, level, _worktree_root_union(gd, common, external), bare))


def _compile_macos_seatbelt_profile(
    spec: SandboxSpec,
    *,
    ignore_nested_paths: frozenset[str] = frozenset(),
    ignore_root_git_stub: bool = False,
    cwd: Path | None = None,
) -> _MacosSeatbeltCompiled:
    _validate_spec(spec)

    ws_real = Path(_realpath_str(spec.workspace_rw))
    home_rw_real = Path(_realpath_str(spec.home_slot_data_rw))
    store_ro_real = Path(_realpath_str(spec.store_ro))
    session_ro_real = Path(_realpath_str(spec.session_dir_ro))
    tmp_rw_real = Path(_realpath_str(spec.tmp_rw))
    csk_home_real = Path(_realpath_str(spec.csk_home))
    user_home_real = _resolve_user_home(spec)

    _validate_workspace_rw_safe(
        ws_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        case_insensitive=True,
    )
    _validate_home_slot_data_rw_safe(
        home_rw_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        ws_real=ws_real,
        tmp_rw_real=tmp_rw_real,
        case_insensitive=True,
    )
    _validate_tmp_rw_safe(
        tmp_rw_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        case_insensitive=True,
    )

    git_entry = ws_real / ".git"
    if os.path.isdir(ws_real):
        try:
            root_git_matches: list[os.DirEntry[str]] = []
            with os.scandir(ws_real) as _ws_it:
                for _ws_e in _ws_it:
                    if _is_git_entry_name(_ws_e.name, case_insensitive=True):
                        if _ws_e.is_symlink():
                            raise SandboxRuntimeError(
                                "sandbox_spec_invalid",
                                f"workspace .git must not be a symlink: {ws_real / _ws_e.name}",
                                reason_code="sandbox_spec_invalid",
                            )
                        root_git_matches.append(_ws_e)
            if len(root_git_matches) > 1:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"workspace contains multiple case-variant root .git entries: {[e.name for e in root_git_matches]}",
                    reason_code="sandbox_spec_invalid",
                )
            if len(root_git_matches) == 1:
                git_entry = ws_real / root_git_matches[0].name
        except SandboxRuntimeError:
            raise
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ENOTDIR):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"unable to inspect workspace root {ws_real}: {exc}",
                    reason_code="sandbox_spec_invalid",
                ) from exc
    root_git_is_stub = ignore_root_git_stub or (
        os.path.lexists(git_entry) and str(git_entry) in ignore_nested_paths
    )
    if (
        os.path.isdir(ws_real)
        and (root_git_is_stub or not _is_valid_dotgit_entry(git_entry, case_insensitive=True))
        and _is_bare_git_repo_dir(ws_real, ignore_dotgit=True, case_insensitive=True)
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "bare Git repository cannot be used directly as workspace_rw",
            reason_code="sandbox_spec_invalid",
        )
    for git_rel in (
        (),
        ("hooks",),
        ("config",),
        ("config.worktree",),
        ("commondir",),
        ("gitdir",),
        ("info",),
        ("info", "attributes"),
        ("objects",),
        ("objects", "info"),
        ("objects", "info", "alternates"),
        ("objects", "info", "http-alternates"),
        ("modules",),
        ("worktrees",),
        ("remotes",),
        ("branches",),
        ("rebase-merge",),
        ("sequencer",),
    ):
        _assert_no_symlink_components(git_entry.joinpath(*git_rel), base=ws_real, label="workspace git metadata")

    extra_git_dirs: list[Path] = []
    extra_git_files: list[Path] = []
    extra_hooks_dirs: list[Path] = []
    seen_extra_git: set[str] = {str(git_entry)}
    seen_git_dir_wt: set[tuple[str, str]] = {(str(git_entry), str(ws_real))}
    seen_extra_files: set[str] = set()
    seen_inc_config_wt: set[tuple[str, str, str, bool]] = set()
    seen_hooks_dirs: set[str] = set()
    seen_ext_configs: set[tuple[str, str, str, bool]] = set()
    visited_admin_containers: set[Path] = set()
    validated_admin_gitdirs: set[Path] = set()
    subentry_budget: list[int] = [0]
    admin_scan_budget: list[int] = [0]
    git_dir_queue: list[tuple[Path, Path, int]] = []
    config_queue: list[tuple[Path, Path, Path | None, bool, int]] = []
    signing_state = _GitSigningKeyState(set(), [])
    relative_git_targets: set[str] = set()
    external_git_dirs: set[Path] = set()
    admin_roots: list[_GitAdminRoot] = []

    def _enqueue_git_dir(cand: Path | None, depth: int, *, worktree_root: Path | None = None) -> None:
        if cand is None:
            return
        if depth > MAX_GITDIR_CHAIN:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace git pointer chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {cand}",
                reason_code="sandbox_spec_invalid",
            )
        cand_str = str(cand)
        eff_wt = (
            worktree_root
            if worktree_root is not None
            else (cand.parent if _is_git_entry_name(cand.name, case_insensitive=True) else ws_real)
        )
        if cand_str not in seen_extra_git:
            seen_extra_git.add(cand_str)
            extra_git_dirs.append(cand)
        wt_key = (cand_str, str(eff_wt))
        if wt_key not in seen_git_dir_wt:
            seen_git_dir_wt.add(wt_key)
            git_dir_queue.append((cand, eff_wt, depth))

    def _enqueue_hooks_dir(cand: Path) -> None:
        cand_str = str(cand)
        if cand_str not in seen_hooks_dirs:
            seen_hooks_dirs.add(cand_str)
            extra_hooks_dirs.append(cand)

    def _enqueue_git_file(
        cand: Path,
        depth: int,
        *,
        worktree_root: Path | None = None,
        gitdir_root: Path | None = None,
        is_bare: bool = False,
        scan_includes: bool = False,
    ) -> None:
        if scan_includes and depth > MAX_GITDIR_CHAIN:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace git config include chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {cand}",
                reason_code="sandbox_spec_invalid",
            )
        cand_str = str(cand)
        if cand_str not in seen_extra_files:
            seen_extra_files.add(cand_str)
            extra_git_files.append(cand)
        if scan_includes:
            eff_wt = worktree_root if worktree_root is not None else ws_real
            gd_key = str(gitdir_root) if gitdir_root is not None else ""
            ckey = (cand_str, str(eff_wt), gd_key, is_bare)
            if ckey not in seen_inc_config_wt:
                seen_inc_config_wt.add(ckey)
                config_queue.append((cand, eff_wt, gitdir_root, is_bare, depth))

    def _enqueue_external_config(
        cand: Path,
        depth: int,
        *,
        worktree_root: Path,
        gitdir_root: Path | None = None,
        is_bare: bool = False,
    ) -> None:
        if depth > MAX_GITDIR_CHAIN:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace git external config include chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {cand}",
                reason_code="sandbox_spec_invalid",
            )
        gd_key = str(gitdir_root) if gitdir_root is not None else ""
        ekey = (str(cand), str(worktree_root), gd_key, is_bare)
        if ekey not in seen_ext_configs and ekey not in seen_inc_config_wt:
            seen_ext_configs.add(ekey)
            config_queue.append((cand, worktree_root, gitdir_root, is_bare, depth))

    def _enqueue_external_gitdir(
        ext_gd: Path | None,
        depth: int,
        *,
        worktree_root: Path,
        linked_gitdir: Path | None = None,
    ) -> None:
        if ext_gd is None:
            return
        in_ws_boomerangs, ext_cfgs = _collect_external_gitdir_configs(
            ext_gd,
            ws_real,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
            start_depth=depth,
            visited_ext_out=external_git_dirs,
            admin_roots=admin_roots,
            case_insensitive=True,
        )
        for bgd, bgd_depth, ext_wts, ext_anc_gds, bgd_is_bare in in_ws_boomerangs:
            for wt_u in _worktree_root_union(worktree_root, *ext_wts):
                _enqueue_git_dir(bgd, bgd_depth, worktree_root=wt_u)
                if os.path.isdir(bgd) and not os.path.islink(bgd):
                    bgd_real = Path(_realpath_str(bgd))
                    for gd_cand in _worktree_root_union(*ext_anc_gds, linked_gitdir):
                        if Path(_realpath_str(gd_cand)) != bgd_real:
                            _enqueue_git_file(
                                bgd / "config",
                                bgd_depth,
                                worktree_root=wt_u,
                                gitdir_root=gd_cand,
                                is_bare=bgd_is_bare,
                                scan_includes=True,
                            )
        for ecfg, ecfg_depth, ext_wts, ext_gd_root, ext_is_bare, ext_anc_gds in ext_cfgs:
            for wt_u in _worktree_root_union(worktree_root, *ext_wts):
                for gd_cand in _worktree_root_union(ext_gd_root, *ext_anc_gds, linked_gitdir):
                    _enqueue_external_config(
                        ecfg,
                        ecfg_depth,
                        worktree_root=wt_u,
                        gitdir_root=gd_cand,
                        is_bare=ext_is_bare,
                    )

    in_ws_gitdir, ext_root_gitdir = _parse_gitdir_with_external(
        git_entry,
        ws_real,
        base_dir=ws_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
    )
    _enqueue_git_dir(in_ws_gitdir, 1, worktree_root=ws_real)
    _enqueue_external_gitdir(ext_root_gitdir, 1, worktree_root=ws_real)
    git_entry_st = _lstat_or_none_enoent(git_entry, label="workspace .git")
    if git_entry_st is not None and not (stat.S_ISREG(git_entry_st.st_mode) or stat.S_ISDIR(git_entry_st.st_mode)):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "workspace .git has unsupported file type",
            reason_code="sandbox_spec_invalid",
        )
    if git_entry_st is not None and stat.S_ISREG(git_entry_st.st_mode):
        root_gm = _check_existing_gitmodules(ws_real, ws_real)
        if root_gm is not None:
            _enqueue_git_file(root_gm, 0, worktree_root=ws_real, scan_includes=False)
    if git_entry_st is not None and stat.S_ISDIR(git_entry_st.st_mode) and not root_git_is_stub:
        _validate_gitdir_ro_metadata_files(git_entry, ws_real=ws_real, include_info_dir=True)
        _validate_gitdir_subdir_types(git_entry)
        _validate_gitdir_objects_info(git_entry, ".git")
        root_core_wts, root_is_bare = _resolve_gitdir_core_worktree_info_all(
            git_entry,
            ws_real,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
        )
        root_wt_roots = _worktree_root_union(ws_real, *root_core_wts)
        in_ws_cd, ext_cd = _parse_commondir_with_external(
            git_entry / "commondir",
            git_entry,
            ws_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
        )
        for wt_u in root_wt_roots:
            wt_gm = _check_existing_gitmodules(wt_u, ws_real)
            if wt_gm is not None:
                _enqueue_git_file(wt_gm, 0, worktree_root=wt_u, scan_includes=False)
            _enqueue_git_dir(in_ws_cd, 1, worktree_root=wt_u)
            if (
                in_ws_cd is not None
                and Path(_realpath_str(in_ws_cd)) != Path(_realpath_str(git_entry))
                and os.path.isdir(in_ws_cd)
                and not os.path.islink(in_ws_cd)
            ):
                _enqueue_git_file(
                    in_ws_cd / "config",
                    1,
                    worktree_root=wt_u,
                    gitdir_root=git_entry,
                    is_bare=root_is_bare,
                    scan_includes=True,
                )
            _enqueue_external_gitdir(ext_cd, 1, worktree_root=wt_u, linked_gitdir=git_entry)
            for cfg_name in ("config", "config.worktree"):
                incs, non_cfg_ro, hps, ext_incs = _parse_in_workspace_git_config_directives(
                    git_entry / cfg_name,
                    ws_real,
                    worktree_root=wt_u,
                    gitdir_root=git_entry,
                    is_bare=root_is_bare,
                    signing_state=signing_state,
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                    relative_targets_out=relative_git_targets,
                )
                for inc in incs:
                    _enqueue_git_file(
                        inc,
                        1,
                        worktree_root=wt_u,
                        gitdir_root=git_entry,
                        is_bare=root_is_bare,
                        scan_includes=True,
                    )
                for ro_f in non_cfg_ro:
                    _enqueue_git_file(ro_f, 1, worktree_root=wt_u, scan_includes=False)
                for hp in hps:
                    _enqueue_hooks_dir(hp)
                for ext_c in ext_incs:
                    _enqueue_external_config(
                        ext_c,
                        1,
                        worktree_root=wt_u,
                        gitdir_root=git_entry,
                        is_bare=root_is_bare,
                    )
        admin_roots.append((git_entry, 0, _worktree_root_union(git_entry, in_ws_cd, ext_cd), root_is_bare))

    sb_nested_bare: set[str] = set()
    if ignore_nested_paths:
        nested_entries_sb, skipped_sb_dirs, sb_ctime_ns = _discover_preexisting_nested_git_entries_with_bounds(
            ws_real,
            case_insensitive=True,
            ignore_paths=ignore_nested_paths,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
            nested_bare_candidates=sb_nested_bare,
        )
    else:
        nested_entries_sb, skipped_sb_dirs, sb_ctime_ns = _discover_preexisting_nested_git_entries_with_bounds(
            ws_real,
            case_insensitive=True,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
            nested_bare_candidates=sb_nested_bare,
        )
    collapsed_skipped_sb = _collapse_rel_subtrees(skipped_sb_dirs)
    for skip_rel in collapsed_skipped_sb:
        _enqueue_hooks_dir(ws_real / skip_rel)

    for nested_git in nested_entries_sb:
        _assert_no_symlink_components(nested_git, base=ws_real, label="nested workspace .git")
        ng_st = _lstat_or_none_enoent(nested_git, label="nested workspace .git")
        if ng_st is not None and stat.S_ISDIR(ng_st.st_mode):
            _enqueue_git_dir(nested_git, 0, worktree_root=nested_git.parent)
        elif ng_st is not None and stat.S_ISREG(ng_st.st_mode):
            _enqueue_git_file(nested_git, 0, worktree_root=nested_git.parent)
            nested_gm = _check_existing_gitmodules(nested_git.parent, ws_real)
            if nested_gm is not None:
                _enqueue_git_file(nested_gm, 0, worktree_root=nested_git.parent, scan_includes=False)
            n_in_ws, n_ext = _parse_gitdir_with_external(
                nested_git,
                ws_real,
                base_dir=nested_git.parent,
                home_rw_real=home_rw_real,
                tmp_rw_real=tmp_rw_real,
            )
            _enqueue_git_dir(n_in_ws, 1, worktree_root=nested_git.parent)
            _enqueue_external_gitdir(n_ext, 1, worktree_root=nested_git.parent)
        elif ng_st is not None:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "nested workspace .git has unsupported file type",
                reason_code="sandbox_spec_invalid",
            )

    while git_dir_queue or admin_roots:
        while git_dir_queue:
            gd, gd_wt_root, depth = git_dir_queue.pop(0)
            for gd_rel in (
                (),
                ("hooks",),
                ("config",),
                ("config.worktree",),
                ("commondir",),
                ("gitdir",),
                ("info",),
                ("info", "attributes"),
                ("objects",),
                ("objects", "info"),
                ("objects", "info", "alternates"),
                ("objects", "info", "http-alternates"),
                ("modules",),
                ("worktrees",),
                ("remotes",),
                ("branches",),
                ("rebase-merge",),
                ("sequencer",),
            ):
                _assert_no_symlink_components(
                    gd.joinpath(*gd_rel),
                    base=ws_real,
                    label="workspace gitdir metadata",
                )
            gd_st = _lstat_or_none_enoent(gd, label="workspace gitdir")
            if gd_st is not None and not stat.S_ISDIR(gd_st.st_mode):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"workspace gitdir target is not a directory: {gd}",
                    reason_code="sandbox_spec_invalid",
                )
            if gd_st is not None and stat.S_ISDIR(gd_st.st_mode):
                _validate_gitdir_ro_metadata_files(gd, ws_real=ws_real, include_info_dir=True)
                _validate_gitdir_subdir_types(gd)
                _validate_gitdir_objects_info(gd, str(gd.relative_to(ws_real)))
                linked_wt = _resolve_linked_worktree_root(
                    gd,
                    ws_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                )
                gd_core_wts, gd_is_bare = _resolve_gitdir_core_worktree_info_all(
                    gd,
                    ws_real,
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                )
                gd_wt_roots = _worktree_root_union(gd_wt_root, linked_wt, *gd_core_wts)
                gd_in_ws_cd, gd_ext_cd = _parse_commondir_with_external(
                    gd / "commondir",
                    gd,
                    ws_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                )
                for wt_u in gd_wt_roots:
                    wt_gm = _check_existing_gitmodules(wt_u, ws_real)
                    if wt_gm is not None:
                        _enqueue_git_file(wt_gm, 0, worktree_root=wt_u, scan_includes=False)
                    _enqueue_git_dir(gd_in_ws_cd, depth + 1, worktree_root=wt_u)
                    if (
                        gd_in_ws_cd is not None
                        and Path(_realpath_str(gd_in_ws_cd)) != Path(_realpath_str(gd))
                        and os.path.isdir(gd_in_ws_cd)
                        and not os.path.islink(gd_in_ws_cd)
                    ):
                        _enqueue_git_file(
                            gd_in_ws_cd / "config",
                            depth + 1,
                            worktree_root=wt_u,
                            gitdir_root=gd,
                            is_bare=gd_is_bare,
                            scan_includes=True,
                        )
                    _enqueue_external_gitdir(gd_ext_cd, depth + 1, worktree_root=wt_u, linked_gitdir=gd)
                    for cfg_name in ("config", "config.worktree"):
                        incs, non_cfg_ro, hps, ext_incs = _parse_in_workspace_git_config_directives(
                            gd / cfg_name,
                            ws_real,
                            worktree_root=wt_u,
                            gitdir_root=gd,
                            is_bare=gd_is_bare,
                            signing_state=signing_state,
                            user_home_real=user_home_real,
                            home_rw_real=home_rw_real,
                            tmp_rw_real=tmp_rw_real,
                            relative_targets_out=relative_git_targets,
                        )
                        for inc in incs:
                            _enqueue_git_file(
                                inc,
                                depth + 1,
                                worktree_root=wt_u,
                                gitdir_root=gd,
                                is_bare=gd_is_bare,
                                scan_includes=True,
                            )
                        for ro_f in non_cfg_ro:
                            _enqueue_git_file(ro_f, depth + 1, worktree_root=wt_u, scan_includes=False)
                        for hp in hps:
                            _enqueue_hooks_dir(hp)
                        for ext_c in ext_incs:
                            _enqueue_external_config(
                                ext_c,
                                depth + 1,
                                worktree_root=wt_u,
                                gitdir_root=gd,
                                is_bare=gd_is_bare,
                            )
                admin_roots.append((
                    gd, depth, _worktree_root_union(gd, gd_in_ws_cd, gd_ext_cd), gd_is_bare,
                ))
        _scan_gitdir_worktrees_and_modules(
            admin_roots, ws_real=ws_real,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
            visited_containers=visited_admin_containers,
            budget=subentry_budget,
            enqueue_config=lambda c, w, g, b, d: _enqueue_external_config(
                c, d, worktree_root=w, gitdir_root=g, is_bare=b
            ),
            enqueue_in_ws_gitdir=lambda p, w, d: _enqueue_git_dir(p, d, worktree_root=w),
            enqueue_ext_gitdir=lambda p, w, lg, d: _enqueue_external_gitdir(
                p, d, worktree_root=w, linked_gitdir=lg
            ),
            check_gitmodules=lambda w: (
                _enqueue_git_file(gm, 0, worktree_root=w, scan_includes=False)
                if (gm := _check_existing_gitmodules(w, ws_real)) is not None
                else None
            ),
            case_insensitive=True,
            scan_budget=admin_scan_budget,
            validated_admin_gitdirs=validated_admin_gitdirs,
        )
    existing_sb_gitdirs: list[Path] = (
        [git_entry] if (git_entry_st is not None and not root_git_is_stub) else []
    ) + list(extra_git_dirs)
    _reject_nested_bare_repositories(
        sb_nested_bare, [*existing_sb_gitdirs, *validated_admin_gitdirs], ws_real, case_insensitive=True,
    )

    while config_queue:
        cfg_file, wt_root, gd_root, cfg_is_bare, depth = config_queue.pop(0)
        incs, non_cfg_ro, hps, ext_incs = _parse_in_workspace_git_config_directives(
            cfg_file,
            ws_real,
            worktree_root=wt_root,
            gitdir_root=gd_root,
            is_bare=cfg_is_bare,
            signing_state=signing_state,
            user_home_real=user_home_real,
            home_rw_real=home_rw_real,
            tmp_rw_real=tmp_rw_real,
            relative_targets_out=relative_git_targets,
        )
        for inc in incs:
            _enqueue_git_file(
                inc,
                depth + 1,
                worktree_root=wt_root,
                gitdir_root=gd_root,
                is_bare=cfg_is_bare,
                scan_includes=True,
            )
        for ro_f in non_cfg_ro:
            _enqueue_git_file(ro_f, depth + 1, worktree_root=wt_root, scan_includes=False)
        for hp in hps:
            _enqueue_hooks_dir(hp)
        for ext_c in ext_incs:
            _enqueue_external_config(
                ext_c,
                depth + 1,
                worktree_root=wt_root,
                gitdir_root=gd_root,
                is_bare=cfg_is_bare,
            )

    for def_sk, def_wt in _resolve_deferred_ssh_signingkeys(
        signing_state,
        ws_real=ws_real,
        user_home_real=user_home_real,
        home_rw_real=home_rw_real,
        tmp_rw_real=tmp_rw_real,
        relative_targets_out=relative_git_targets,
    ):
        _enqueue_git_file(def_sk, 0, worktree_root=def_wt, scan_includes=False)

    ci_git_dirs: list[Path] = (
        [git_entry] if (git_entry_st is not None and not root_git_is_stub) else []
    ) + list(extra_git_dirs)
    _tracked_sb_gitdirs, existing_state_inodes = _scan_git_state_dirs(
        ws_real,
        ci_git_dirs,
        case_insensitive=True,
    )
    if cwd is not None:
        sb_cwd_gitdirs: list[Path] = [
            *(ws_real / rel for rel in _tracked_sb_gitdirs),
            *external_git_dirs,
        ]
        if root_git_is_stub or git_entry_st is None:
            sb_cwd_gitdirs.append(git_entry)
        _validate_cwd_not_in_gitdirs(
            cwd,
            ws_real,
            sb_cwd_gitdirs,
            case_insensitive=True,
        )
    existing_state_dirs: list[Path] = [ws_real / rel for rel in sorted(existing_state_inodes.keys())]

    params: dict[str, str] = {
        "WORKSPACE_RW": str(ws_real),
        "HOME_SLOT_DATA_RW": str(home_rw_real),
        "STORE_RO": str(store_ro_real),
        "SESSION_DIR_RO": str(session_ro_real),
        "TMP_RW": str(tmp_rw_real),
        "WORKSPACE_GIT_DIR": str(git_entry),
        "WORKSPACE_GIT_HOOKS": str(git_entry / "hooks"),
        "WORKSPACE_GIT_CONFIG": str(git_entry / "config"),
        "WORKSPACE_GIT_CONFIG_WORKTREE": str(git_entry / "config.worktree"),
        "WORKSPACE_GIT_COMMONDIR": str(git_entry / "commondir"),
        "WORKSPACE_GIT_GITDIR": str(git_entry / "gitdir"),
        "WORKSPACE_GIT_INFO_DIR": str(git_entry / "info"),
        "WORKSPACE_GIT_INFO_ATTRIBUTES": str(git_entry / "info" / "attributes"),
        "WORKSPACE_GIT_OBJECTS_DIR": str(git_entry / "objects"),
        "WORKSPACE_GIT_OBJECTS_INFO_DIR": str(git_entry / "objects" / "info"),
        "WORKSPACE_GIT_OBJECTS_INFO_ALTERNATES": str(git_entry / "objects" / "info" / "alternates"),
        "WORKSPACE_GIT_OBJECTS_INFO_HTTP_ALTERNATES": str(git_entry / "objects" / "info" / "http-alternates"),
        "WORKSPACE_GIT_MODULES": str(git_entry / "modules"),
        "WORKSPACE_GIT_WORKTREES": str(git_entry / "worktrees"),
        "WORKSPACE_GIT_REMOTES": str(git_entry / "remotes"),
        "WORKSPACE_GIT_BRANCHES": str(git_entry / "branches"),
        "DENY_CURATOR_STATE": str(csk_home_real),
    }
    in_ws_gitdir_rules: list[tuple[Literal["literal", "subpath"], str]] = []
    git_ancestors: list[Path] = []
    if extra_git_dirs or extra_git_files or extra_hooks_dirs or existing_state_dirs:
        git_ancestors = _collect_intermediate_ancestors(
            [*extra_git_dirs, *extra_git_files, *extra_hooks_dirs, *existing_state_dirs],
            root_real=ws_real,
            case_insensitive=True,
        )
        for anc_idx, anc in enumerate(git_ancestors):
            anc_key = f"WORKSPACE_GITDIR_ANC_{anc_idx}"
            params[anc_key] = str(anc)
            in_ws_gitdir_rules.append(("literal", anc_key))
        for gd_idx, gd in enumerate(extra_git_dirs):
            pfx = "WORKSPACE_GITDIR" if gd_idx == 0 else f"WORKSPACE_GITDIR_{gd_idx}"
            gitdir_specs: tuple[tuple[str, Path, Literal["literal", "subpath"]], ...] = (
                (f"{pfx}_DIR", gd, "literal"),
                (f"{pfx}_HOOKS", gd / "hooks", "subpath"),
                (f"{pfx}_CONFIG", gd / "config", "literal"),
                (f"{pfx}_CONFIG_WORKTREE", gd / "config.worktree", "literal"),
                (f"{pfx}_COMMONDIR", gd / "commondir", "literal"),
                (f"{pfx}_GITDIR", gd / "gitdir", "literal"),
                (f"{pfx}_INFO_DIR", gd / "info", "literal"),
                (f"{pfx}_INFO_ATTRIBUTES", gd / "info" / "attributes", "literal"),
                (f"{pfx}_OBJECTS_DIR", gd / "objects", "literal"),
                (f"{pfx}_OBJECTS_INFO_DIR", gd / "objects" / "info", "literal"),
                (f"{pfx}_OBJECTS_INFO_ALTERNATES", gd / "objects" / "info" / "alternates", "literal"),
                (f"{pfx}_OBJECTS_INFO_HTTP_ALTERNATES", gd / "objects" / "info" / "http-alternates", "literal"),
                (f"{pfx}_MODULES", gd / "modules", "subpath"),
                (f"{pfx}_WORKTREES", gd / "worktrees", "subpath"),
                (f"{pfx}_REMOTES", gd / "remotes", "subpath"),
                (f"{pfx}_BRANCHES", gd / "branches", "subpath"),
            )
            for key, target_p, kind in gitdir_specs:
                params[key] = str(target_p)
                in_ws_gitdir_rules.append((kind, key))
        for gf_idx, gf in enumerate(extra_git_files):
            gf_key = f"WORKSPACE_GIT_EXTRA_FILE_{gf_idx}"
            params[gf_key] = str(gf)
            in_ws_gitdir_rules.append(("literal", gf_key))
        for hp_idx, hp in enumerate(extra_hooks_dirs):
            hp_key = f"WORKSPACE_GIT_HOOKSPATH_{hp_idx}"
            params[hp_key] = str(hp)
            in_ws_gitdir_rules.append(("subpath", hp_key))
        for sd_idx, sd in enumerate(existing_state_dirs):
            sd_key = f"WORKSPACE_GIT_STATE_DIR_{sd_idx}"
            params[sd_key] = str(sd)
            in_ws_gitdir_rules.append(("subpath", sd_key))

    managed_ro_dirs, managed_ro_files, managed_ro_ancestors = _collect_macos_managed_ro_paths(
        spec,
        home_rw_real=home_rw_real,
    )
    managed_dir_keys: list[str] = []
    for idx, dpath in enumerate(managed_ro_dirs):
        key = f"HOME_MANAGED_RO_DIR_{idx}"
        params[key] = dpath
        managed_dir_keys.append(key)

    managed_file_keys: list[str] = []
    for idx, fpath in enumerate(managed_ro_files):
        key = f"HOME_MANAGED_RO_FILE_{idx}"
        params[key] = fpath
        managed_file_keys.append(key)

    managed_anc_keys: list[str] = []
    for idx, apath in enumerate(managed_ro_ancestors):
        key = f"HOME_MANAGED_RO_ANC_{idx}"
        params[key] = apath
        managed_anc_keys.append(key)

    extra_ro_outside_csk: list[tuple[Literal["subpath", "literal"], str]] = []
    extra_ro_inside_csk: list[tuple[Literal["subpath", "literal"], str]] = []
    extra_ro_paths_real: list[Path] = []
    seen_extra: set[str] = set()
    extra_counter = 0
    for extra in spec.extra_ro_paths:
        extra_real = Path(_realpath_str(extra))
        _validate_extra_ro_path_safe(
            extra_real,
            user_home_real=user_home_real,
            csk_home_real=csk_home_real,
            store_ro_real=store_ro_real,
            session_ro_real=session_ro_real,
            case_insensitive=True,
        )
        extra_str = str(extra_real)
        if extra_str in seen_extra:
            continue
        seen_extra.add(extra_str)
        extra_ro_paths_real.append(extra_real)
        idx = extra_counter
        extra_counter += 1
        if extra_real.exists() and extra_real.is_file():
            key = f"EXTRA_RO_FILE_{idx}"
            params[key] = extra_str
            entry: tuple[Literal["subpath", "literal"], str] = ("literal", key)
        else:
            key = f"EXTRA_RO_DIR_{idx}"
            params[key] = extra_str
            entry = ("subpath", key)
        if _is_path_equal_or_under(extra_real, csk_home_real, case_insensitive=True):
            extra_ro_inside_csk.append(entry)
        else:
            extra_ro_outside_csk.append(entry)

    extra_ro_anc_keys: list[str] = []
    extra_ro_anc_seen: set[str] = set()
    for rw_root in (ws_real, home_rw_real, tmp_rw_real):
        for anc in _collect_intermediate_ancestors(extra_ro_paths_real, root_real=rw_root, case_insensitive=True):
            anc_str = str(anc)
            if anc_str not in extra_ro_anc_seen:
                extra_ro_anc_seen.add(anc_str)
                akey = f"EXTRA_RO_ANC_{len(extra_ro_anc_keys)}"
                params[akey] = anc_str
                extra_ro_anc_keys.append(akey)

    for param_key, rel_parts, _kind in _USER_CREDENTIAL_DENY_SPECS:
        params[param_key] = str(user_home_real.joinpath(*rel_parts))

    user_local_deny_keys: list[str] = []
    for idx, rel_parts in enumerate(_SENSITIVE_USER_LOCAL_SUBTREES):
        lkey = f"DENY_USER_LOCAL_{idx}"
        params[lkey] = str(user_home_real.joinpath(*rel_parts))
        user_local_deny_keys.append(lkey)

    for param_key, rel_parts, _kind in _CURATOR_SENSITIVE_SUBTREES:
        params[param_key] = str(csk_home_real.joinpath(*rel_parts))

    endpoint_rules: list[str] = []
    uds_endpoint_keys: list[str] = []
    for idx, ep in enumerate(spec.allowed_endpoints):
        if ep.transport == "uds":
            sock_target = ep.uds_path if ep.uds_path is not None else ep.host_uds_path
            assert sock_target is not None
            key = f"EP_SOCK_{idx}"
            params[key] = _realpath_str(sock_target)
            uds_endpoint_keys.append(key)
            endpoint_rules.append(
                f'(allow network-outbound (remote unix-socket (path-literal (param "{key}"))))'
            )
        else:
            assert ep.port is not None
            key = f"EP_PORT_{idx}"
            params[key] = str(ep.port)
            endpoint_rules.append(
                f'(allow network-outbound (remote tcp (string-append "localhost:" (param "{key}"))))'
            )

    lines: list[str] = [
        "(version 1)",
        "(deny default)",
        '(import "system.sb")',
        "",
        "; Immediately revoke broad process-info and sysctl grants from system.sb",
        "(deny process-info*)",
        "(allow process-info* (target self))",
        "(deny sysctl-read)",
        "(allow sysctl-read",
        '    (sysctl-name-prefix "hw.")',
        '    (sysctl-name-prefix "machdep.")',
        '    (sysctl-name "kern.osrelease")',
        '    (sysctl-name "kern.ostype")',
        '    (sysctl-name "kern.osversion")',
        '    (sysctl-name "kern.version")',
        '    (sysctl-name "kern.hostname")',
        '    (sysctl-name "kern.argmax")',
        '    (sysctl-name "kern.maxfilesperproc")',
        '    (sysctl-name "kern.ngroups")',
        '    (sysctl-name "kern.boottime")',
        '    (sysctl-name "kern.secure_kernel")',
        '    (sysctl-name "vm.pagesize"))',
        "",
        "; Process lifecycle",
        "(allow process-exec process-fork)",
        "(allow signal (target self))",
        "",
        "; Minimal Mach services",
        "(deny mach-lookup)",
        "(allow mach-lookup",
        '    (global-name "com.apple.system.logger")',
        '    (global-name "com.apple.CoreServices.coreservicesd")',
        '    (global-name "com.apple.SecurityServer")',
        '    (global-name "com.apple.trustd.agent")',
        '    (global-name "com.apple.FSEvents"))',
        "",
        "; Path traversal metadata",
        "(allow file-read-metadata)",
        "",
        "; Narrowed read-only system and toolchain roots",
        "(allow file-read*",
    ]
    for sp in _MACOS_STATIC_RO_SUBPATHS:
        lines.append(f'    (subpath "{sp}")')
    for lit in _MACOS_STATIC_RO_LITERALS:
        lines.append(f'    (literal "{lit}")')
    for kind, key in extra_ro_outside_csk:
        lines.append(f'    ({kind} (param "{key}"))')
    lines[-1] = lines[-1] + ")"

    lines.extend(
        [
            "",
            "; PTY and standard character devices",
            "(allow file-read* file-write*",
            '    (literal "/dev/null")',
            '    (literal "/dev/urandom")',
            '    (literal "/dev/tty")',
            '    (literal "/dev/ptmx")',
            '    (regex #"^/dev/ttys[0-9]+$"))',
            "",
            "; Default-deny curator home before carving out session/store/slot paths",
            "(deny file-read* file-write*",
            '    (subpath (param "DENY_CURATOR_STATE")))',
            "",
            "; Read-only session, store, and managed home surfaces",
            "(allow file-read*",
            '    (subpath (param "STORE_RO"))',
            '    (subpath (param "SESSION_DIR_RO"))',
        ]
    )
    for kind, key in extra_ro_inside_csk:
        lines.append(f'    ({kind} (param "{key}"))')
    for key in managed_dir_keys:
        lines.append(f'    (subpath (param "{key}"))')
    for key in managed_file_keys:
        lines.append(f'    (literal (param "{key}"))')
    lines[-1] = lines[-1] + ")"

    lines.extend(
        [
            "",
            "; Writable workspace, slot data, and temporary roots",
            "(allow file-read* file-write*",
            '    (subpath (param "WORKSPACE_RW"))',
            '    (subpath (param "HOME_SLOT_DATA_RW"))',
            '    (subpath (param "TMP_RW")))',
            "",
            "; Post-RW write denies on store, session, intermediate RO ancestors, and managed RO home surfaces",
            "(deny file-write*",
            '    (subpath (param "STORE_RO"))',
            '    (subpath (param "SESSION_DIR_RO"))',
        ]
    )
    for kind, key in extra_ro_inside_csk:
        lines.append(f'    ({kind} (param "{key}"))')
    for kind, key in extra_ro_outside_csk:
        lines.append(f'    ({kind} (param "{key}"))')
    for key in extra_ro_anc_keys:
        lines.append(f'    (literal (param "{key}"))')
    for key in managed_anc_keys:
        lines.append(f'    (literal (param "{key}"))')
    for key in managed_dir_keys:
        lines.append(f'    (subpath (param "{key}"))')
    for key in managed_file_keys:
        lines.append(f'    (literal (param "{key}"))')
    lines[-1] = lines[-1] + ")"
    lines.extend(
        [
            "",
            "; Prevent BSD immutable/append flags, ACL tampering, and core dumps",
            "(deny file-write-flags)",
            "(deny file-write-acl)",
            "(deny system-fsctl (fsctl-command FSIOC_CAS_BSDFLAGS))",
            '(deny file-write* (subpath "/cores"))',
        ]
    )

    git_suffix = _seatbelt_ci_path_suffix(".git")
    ws_git_regex_rule = (
        _seatbelt_git_regex(f'^{_seatbelt_regex_escape(str(ws_real))}/(.+/)?{git_suffix}(/|$)', params)
        if (git_entry_st is None or root_git_is_stub)
        else _seatbelt_git_regex(f'^{_seatbelt_regex_escape(str(ws_real))}/.+/{git_suffix}(/|$)', params)
    )
    lines.extend(
        [
            "",
            "; Post-RW workspace .git hardening",
            "(deny file-write*",
            '    (literal (param "WORKSPACE_GIT_DIR"))',
            '    (subpath (param "WORKSPACE_GIT_HOOKS"))',
            '    (literal (param "WORKSPACE_GIT_CONFIG"))',
            '    (literal (param "WORKSPACE_GIT_CONFIG_WORKTREE"))',
            '    (literal (param "WORKSPACE_GIT_COMMONDIR"))',
            '    (literal (param "WORKSPACE_GIT_GITDIR"))',
            '    (literal (param "WORKSPACE_GIT_INFO_DIR"))',
            '    (literal (param "WORKSPACE_GIT_INFO_ATTRIBUTES"))',
            '    (literal (param "WORKSPACE_GIT_OBJECTS_DIR"))',
            '    (literal (param "WORKSPACE_GIT_OBJECTS_INFO_DIR"))',
            '    (literal (param "WORKSPACE_GIT_OBJECTS_INFO_ALTERNATES"))',
            '    (literal (param "WORKSPACE_GIT_OBJECTS_INFO_HTTP_ALTERNATES"))',
            '    (subpath (param "WORKSPACE_GIT_MODULES"))',
            '    (subpath (param "WORKSPACE_GIT_WORKTREES"))',
            '    (subpath (param "WORKSPACE_GIT_REMOTES"))',
            '    (subpath (param "WORKSPACE_GIT_BRANCHES"))',
            ws_git_regex_rule,
            _seatbelt_git_regex(f'^{_seatbelt_regex_escape(str(home_rw_real))}/(.+/)?{git_suffix}(/|$)', params),
            _seatbelt_git_regex(f'^{_seatbelt_regex_escape(str(tmp_rw_real))}/(.+/)?{git_suffix}(/|$)', params),
        ]
    )
    def _ws_ci_regex_path(target_p: Path) -> str | None:
        try:
            rel_p = target_p.relative_to(ws_real)
        except ValueError:
            return None
        if not rel_p.parts:
            return None
        return f"{_seatbelt_regex_escape(str(ws_real))}/{_seatbelt_ci_path_suffix(rel_p.as_posix())}"

    for ci_gd in ci_git_dirs:
        gd_rel_prefix = (
            f"{_seatbelt_regex_escape(str(ws_real))}/{git_suffix}"
            if ci_gd == git_entry
            else (_ws_ci_regex_path(ci_gd) or _seatbelt_regex_escape(str(ci_gd)))
        )
        if ci_gd != git_entry and _lstat_or_none_enoent(ci_gd, label="workspace gitdir") is None:
            lines.append(_seatbelt_git_regex(f'^{gd_rel_prefix}(/|$)', params))
        else:
            lines.append(_seatbelt_git_regex(f'^{gd_rel_prefix}$', params))
        for sub_name in _GIT_HARDENED_SUBDIRS:
            lines.append(_seatbelt_git_regex(f'^{gd_rel_prefix}/{_seatbelt_ci_path_suffix(sub_name)}(/|$)', params))
        for lit_rel in (
            "config",
            "config.worktree",
            "commondir",
            "gitdir",
            "info",
            "info/attributes",
            "objects",
            "objects/info",
            "objects/info/alternates",
            "objects/info/http-alternates",
        ):
            lines.append(_seatbelt_git_regex(f'^{gd_rel_prefix}/{_seatbelt_ci_path_suffix(lit_rel)}$', params))
    for ci_anc in git_ancestors:
        anc_ci_rx = _ws_ci_regex_path(ci_anc)
        if anc_ci_rx is not None:
            lines.append(_seatbelt_git_regex(f'^{anc_ci_rx}$', params))
    for ci_gf in extra_git_files:
        gf_ci_rx = _ws_ci_regex_path(ci_gf)
        if gf_ci_rx is not None:
            lines.append(_seatbelt_git_regex(f'^{gf_ci_rx}$', params))
    for ci_hp in extra_hooks_dirs:
        hp_ci_rx = _ws_ci_regex_path(ci_hp)
        if hp_ci_rx is not None:
            lines.append(_seatbelt_git_regex(f'^{hp_ci_rx}(/|$)', params))
    for ci_sd in existing_state_dirs:
        sd_ci_rx = _ws_ci_regex_path(ci_sd)
        if sd_ci_rx is not None:
            lines.append(_seatbelt_git_regex(f'^{sd_ci_rx}(/|$)', params))
    for kind, key in in_ws_gitdir_rules:
        lines.append(f'    ({kind} (param "{key}"))')
    lines[-1] = lines[-1] + ")"
    lines.extend(
        [
            "",
            "; Post-RW explicit denies on host credential trees and sensitive curator state",
            "(deny file-read* file-write*",
        ]
    )
    for param_key, _rel_parts, kind in _USER_CREDENTIAL_DENY_SPECS:
        lines.append(f'    ({kind} (param "{param_key}"))')
    for lkey in user_local_deny_keys:
        lines.append(f'    (subpath (param "{lkey}"))')
    for param_key, _rel_parts, kind in _CURATOR_SENSITIVE_SUBTREES:
        lines.append(f'    ({kind} (param "{param_key}"))')
    lines[-1] = lines[-1] + ")"

    if uds_endpoint_keys:
        lines.extend(["", "; Metadata traversal for allowed UDS endpoints"])
        lines.append("(allow file-read-metadata")
        for key in uds_endpoint_keys:
            lines.append(f'    (literal (param "{key}"))')
        lines[-1] = lines[-1] + ")"

    lines.extend(
        [
            "",
            "; Network default-deny plus mechanically generated allowed_endpoints",
            "(deny network*)",
        ]
    )
    lines.extend(endpoint_rules)
    lines.append("")

    for gf in extra_git_files:
        _assert_no_symlink_components(gf, base=ws_real, label="workspace git metadata")
        gf_st = _lstat_or_none_enoent(gf, label="workspace git metadata")
        if gf_st is not None and not stat.S_ISREG(gf_st.st_mode):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                "workspace git metadata file must be a regular file",
                reason_code="sandbox_spec_invalid",
            )
    sb_ro_dir_paths: list[Path] = [*extra_hooks_dirs, *existing_state_dirs]
    sb_ro_file_paths: list[Path] = list(extra_git_files)
    for ci_gd in ci_git_dirs:
        if ci_gd != git_entry and _lstat_or_none_enoent(ci_gd, label="workspace gitdir") is None:
            sb_ro_dir_paths.append(ci_gd)
        for sub_name in _GIT_HARDENED_SUBDIRS:
            sb_ro_dir_paths.append(ci_gd / sub_name)
        for lit_rel in (
            "config",
            "config.worktree",
            "commondir",
            "gitdir",
            "info/attributes",
            "objects/info/alternates",
            "objects/info/http-alternates",
        ):
            sb_ro_file_paths.append(ci_gd / lit_rel)

    return _MacosSeatbeltCompiled(
        profile_text="\n".join(lines),
        params=params,
        ws_real=ws_real,
        nested_git_entries=nested_entries_sb,
        skipped_dirs=frozenset(collapsed_skipped_sb),
        scan_start_ctime_ns=sb_ctime_ns,
        has_root_git=(git_entry_st is not None and not root_git_is_stub),
        git_dirs=((git_entry,) if not root_git_is_stub else ()) + tuple(extra_git_dirs),
        relative_git_targets=frozenset(relative_git_targets),
        external_git_dirs=tuple(sorted(external_git_dirs, key=str)),
        admin_gitdirs=_rel_posix_set(validated_admin_gitdirs, ws_real),
        ro_pinned_dirs=_rel_posix_set(sb_ro_dir_paths, ws_real),
        ro_pinned_files=_rel_posix_set(sb_ro_file_paths, ws_real),
    )


def _build_macos_sandbox_path(
    existing_path: str | None,
    *,
    check_path_exists: bool,
) -> str:
    """Prepend non-xcrun CLT/Homebrew bin directories ahead of ``/usr/bin``."""
    raw_entries = [p for p in (existing_path or "/usr/bin:/bin").split(":") if p]
    prepend_dirs: list[str] = []
    for candidate in _MACOS_NON_XCRUN_PREPEND_PATHS:
        if not check_path_exists or os.path.isdir(candidate):
            prepend_dirs.append(candidate)
    if check_path_exists and not prepend_dirs:
        xcode_usr_bin = "/Applications/Xcode.app/Contents/Developer/usr/bin"
        if os.path.isdir(xcode_usr_bin):
            prepend_dirs.append(xcode_usr_bin)

    ordered: list[str] = []
    seen: set[str] = set()
    for p in prepend_dirs:
        if p not in seen:
            seen.add(p)
            ordered.append(p)
    for p in raw_entries:
        if p not in seen:
            seen.add(p)
            ordered.append(p)
    return ":".join(ordered)


def build_macos_sandbox_command(
    spec: SandboxSpec,
    child_argv: Sequence[str],
    child_env: Mapping[str, str],
    *,
    sandbox_exec_path: str | None = None,
    check_path_exists: bool | None = None,
    cwd: Path | None = None,
) -> PreparedSandboxCommand:
    """Build a ``sandbox-exec`` command with a compiled ``0600`` profile file and ``-D`` params."""
    if not child_argv:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "child_argv must not be empty",
            reason_code="sandbox_spec_invalid",
        )
    _validate_spec(spec)
    ws_real = Path(_realpath_str(spec.workspace_rw))
    home_rw_real = Path(_realpath_str(spec.home_slot_data_rw))
    store_ro_real = Path(_realpath_str(spec.store_ro))
    session_ro_real = Path(_realpath_str(spec.session_dir_ro))
    tmp_rw_real = Path(_realpath_str(spec.tmp_rw))
    csk_home_real = Path(_realpath_str(spec.csk_home))
    user_home_real = _resolve_user_home(spec)
    _validate_workspace_rw_safe(
        ws_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        case_insensitive=True,
    )
    _validate_home_slot_data_rw_safe(
        home_rw_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        ws_real=ws_real,
        tmp_rw_real=tmp_rw_real,
        case_insensitive=True,
    )
    _validate_tmp_rw_safe(
        tmp_rw_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        case_insensitive=True,
    )
    if cwd is not None:
        _validate_path_value(cwd, "cwd")

    def _recover_ws_baseline(stale_baseline: dict[str, Any]) -> None:
        _run_quarantine_from_baseline(ws_real, stale_baseline, case_insensitive=True)

    ws_meta_fd, ws_lease, ws_stubs, ws_other_active, ws_shared_baseline = _open_stub_scope_ex(
        csk_home_real,
        ("locks", "workspace-stubs"),
        ws_real,
        require_baseline_if_active=True,
        recover_baseline=_recover_ws_baseline,
    )
    ws_initial_stub_identities = _stub_identities(ws_stubs)
    ws_baseline: dict[str, Any] | None = ws_shared_baseline if ws_other_active else None
    profile_dir: Path | None = None
    try:
        try:
            matched_root_git_stub = _match_tracked_stub(ws_real / ".git", ws_stubs, expected_kind="dir")
            ws_root_git_is_stub = matched_root_git_stub is not None and bool(matched_root_git_stub.get("non_git"))
            compiled = _compile_macos_seatbelt_profile(
                spec,
                ignore_nested_paths=frozenset(ws_stubs.keys()),
                ignore_root_git_stub=ws_root_git_is_stub,
                cwd=cwd,
            )
            profile_text = compiled.profile_text
            params = compiled.params

            profile_dir = Path(tempfile.mkdtemp(prefix="csk-seatbelt-"))
            with contextlib.suppress(OSError):
                os.chmod(profile_dir, 0o700)
            profile_path = profile_dir / "profile.sb"
            fd = os.open(profile_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(profile_text)

            exec_bin = sandbox_exec_path or DEFAULT_MACOS_SANDBOX_EXEC
            argv: list[str] = [exec_bin, "-f", str(profile_path)]
            for key in sorted(params):
                argv.extend(["-D", f"{key}={params[key]}"])
            argv.append("--")
            argv.extend(str(arg) for arg in child_argv)

            should_check_exists = (sys.platform == "darwin") if check_path_exists is None else check_path_exists
            env_overrides: dict[str, str] = {
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
                "TMPDIR": params["TMP_RW"],
                "PATH": _build_macos_sandbox_path(
                    child_env.get("PATH"),
                    check_path_exists=should_check_exists,
                ),
            }

            ws_real = compiled.ws_real
            local_nested_rels = frozenset(
                str(p.relative_to(ws_real)) for p in compiled.nested_git_entries
            )
            local_tracked_gitdirs, local_preexisting_state_dirs = _snapshot_git_state_dirs(
                ws_real,
                compiled.git_dirs,
                case_insensitive=True,
            )
            if ws_other_active and ws_shared_baseline is not None:
                baseline_nested_inodes: dict[str, tuple[int, int]] = {
                    k: (int(v[0]), int(v[1]))
                    for k, v in ws_shared_baseline["preexisting_nested_git"].items()
                }
                baseline_state_inodes: dict[str, tuple[int, int]] = {
                    k: (int(v[0]), int(v[1]))
                    for k, v in ws_shared_baseline["preexisting_git_state_dirs"].items()
                }
                raw_sb_rel_inodes = ws_shared_baseline.get("preexisting_relative_git_targets")
                baseline_rel_inodes: dict[str, tuple[int, int]] | None = (
                    {k: (int(v[0]), int(v[1])) for k, v in raw_sb_rel_inodes.items()}
                    if raw_sb_rel_inodes is not None
                    else None
                )
                raw_sb_bare_inodes = ws_shared_baseline.get("preexisting_bare_markers")
                baseline_bare_inodes: dict[str, tuple[int, int]] | None = (
                    {k: (int(v[0]), int(v[1])) for k, v in raw_sb_bare_inodes.items()}
                    if raw_sb_bare_inodes is not None
                    else None
                )
                preexisting_nested_git_rels = frozenset(baseline_nested_inodes.keys())
                preexisting_git_state_dirs = frozenset(baseline_state_inodes.keys())
                tracked_gitdirs = frozenset(ws_shared_baseline["tracked_gitdirs"])
                tracked_admin_gitdirs = frozenset(ws_shared_baseline.get("tracked_admin_gitdirs") or ())
                if cwd is not None:
                    join_cwd_gitdirs: list[Path] = [
                        *(ws_real / rel for rel in tracked_gitdirs),
                        *compiled.external_git_dirs,
                    ]
                    if ws_root_git_is_stub or bool(ws_shared_baseline["quarantine_root_git"]):
                        join_cwd_gitdirs.append(ws_real / ".git")
                    _validate_cwd_not_in_gitdirs(
                        cwd,
                        ws_real,
                        join_cwd_gitdirs,
                        case_insensitive=True,
                    )
                skipped_preexisting_dirs = frozenset(ws_shared_baseline["skipped_preexisting_dirs"])
                scan_start_ctime_ns = int(ws_shared_baseline["scan_start_ctime_ns"])
                quarantine_root_git = bool(ws_shared_baseline["quarantine_root_git"])
                relative_git_targets = frozenset(ws_shared_baseline.get("relative_git_targets") or ())
                ws_baseline = ws_shared_baseline
            else:
                baseline_nested_inodes = _stat_rel_inodes(ws_real, local_nested_rels)
                baseline_state_inodes = _stat_rel_inodes(ws_real, local_preexisting_state_dirs)
                preexisting_nested_git_rels = frozenset(baseline_nested_inodes.keys())
                preexisting_git_state_dirs = frozenset(baseline_state_inodes.keys())
                tracked_gitdirs = local_tracked_gitdirs
                tracked_admin_gitdirs = compiled.admin_gitdirs
                skipped_preexisting_dirs = compiled.skipped_dirs
                scan_start_ctime_ns = compiled.scan_start_ctime_ns
                quarantine_root_git = not compiled.has_root_git
                relative_git_targets = compiled.relative_git_targets
                baseline_rel_inodes = (
                    _scan_relative_git_targets(
                        ws_real,
                        tracked_gitdirs,
                        relative_git_targets,
                        case_insensitive=True,
                        ro_pinned_dirs=compiled.ro_pinned_dirs,
                        ro_pinned_files=compiled.ro_pinned_files,
                    )
                    if relative_git_targets
                    else None
                )
                baseline_bare_inodes = _snapshot_root_bare_markers(ws_real, case_insensitive=True)
                ws_baseline = _make_workspace_baseline(
                    nested_git_inodes=baseline_nested_inodes,
                    git_state_dir_inodes=baseline_state_inodes,
                    tracked_gitdirs=tracked_gitdirs,
                    tracked_admin_gitdirs=tracked_admin_gitdirs,
                    skipped_preexisting_dirs=skipped_preexisting_dirs,
                    scan_start_ctime_ns=scan_start_ctime_ns,
                    quarantine_root_git=quarantine_root_git,
                    relative_git_targets=relative_git_targets,
                    preexisting_relative_git_targets=baseline_rel_inodes,
                    preexisting_bare_markers=baseline_bare_inodes,
                )
        except BaseException:
            ws_new_stubs = _diff_new_stubs(ws_stubs, ws_initial_stub_identities)
            ws_abort_bl = ws_shared_baseline if ws_other_active else None
            ws_abort_cb = (
                _make_baseline_quarantine_cb(
                    ws_lease.state_path, ws_real, case_insensitive=True, fallback_baseline=ws_abort_bl
                )
                if ws_other_active
                else None
            )
            _abort_stub_scope_under_meta_lock(
                ws_lease,
                ws_new_stubs,
                other_active=ws_other_active,
                quarantine_cb=ws_abort_cb,
            )
            raise
        finally:
            ws_save_bl = ws_baseline if ws_baseline is not None else ws_shared_baseline
            ws_save_cb = (
                _make_baseline_quarantine_cb(
                    ws_lease.state_path, ws_real, case_insensitive=True, fallback_baseline=ws_save_bl
                )
                if ws_other_active
                else None
            )
            _finish_stub_scope(
                ws_meta_fd,
                ws_lease,
                ws_stubs,
                baseline=ws_baseline,
                release_if_save_fails=(not ws_other_active),
                other_active=ws_other_active,
                initial_stub_identities=ws_initial_stub_identities,
                quarantine_cb=ws_save_cb,
            )
    except BaseException:
        ws_outer_bl = ws_baseline if ws_baseline is not None else ws_shared_baseline
        ws_outer_cb = (
            _make_baseline_quarantine_cb(
                ws_lease.state_path, ws_real, case_insensitive=True, fallback_baseline=ws_outer_bl
            )
            if ws_outer_bl is not None
            else None
        )
        with contextlib.suppress(BaseException):
            ws_lease.release_and_cleanup(after_release_under_meta_lock=ws_outer_cb)
        if profile_dir is not None:
            _remove_path_best_effort(profile_dir)
        raise

    return PreparedSandboxCommand(
        argv=argv,
        env_overrides=env_overrides,
        cleanup_paths=(profile_dir,),
        driver=SANDBOX_DRIVER_SEATBELT,
        seatbelt_profile_path=profile_path,
        endpoints_dir=None,
        _stub_leases=(ws_lease,),
        _ws_git_root=ws_real,
        _preexisting_nested_git=preexisting_nested_git_rels,
        _skipped_preexisting_dirs=skipped_preexisting_dirs,
        _ws_scan_start_ctime_ns=scan_start_ctime_ns,
        _case_insensitive_git=True,
        _quarantine_root_git=quarantine_root_git,
        _tracked_gitdirs=tracked_gitdirs,
        _tracked_admin_gitdirs=tracked_admin_gitdirs,
        _preexisting_git_state_dirs=preexisting_git_state_dirs,
        _preexisting_nested_git_inodes=tuple(
            (k, v[0], v[1]) for k, v in sorted(baseline_nested_inodes.items())
        ),
        _preexisting_git_state_dir_inodes=tuple(
            (k, v[0], v[1]) for k, v in sorted(baseline_state_inodes.items())
        ),
        _relative_git_targets=relative_git_targets,
        _preexisting_relative_git_target_inodes=(
            tuple((k, v[0], v[1]) for k, v in sorted(baseline_rel_inodes.items()))
            if baseline_rel_inodes is not None
            else None
        ),
        _preexisting_bare_marker_inodes=(
            tuple((k, v[0], v[1]) for k, v in sorted(baseline_bare_inodes.items()))
            if baseline_bare_inodes is not None
            else None
        ),
    )


# ---------------------------------------------------------------------------
# Linux Bubblewrap (bwrap) Command Builder
# ---------------------------------------------------------------------------


_TRUSTED_BWRAP_PATHS: tuple[str, ...] = ("/usr/bin/bwrap", "/bin/bwrap")
_TRUSTED_SEATBELT_PATHS: tuple[str, ...] = (DEFAULT_MACOS_SANDBOX_EXEC,)


def _is_trusted_system_binary(candidate: str) -> bool:
    if not candidate or not os.path.isabs(candidate):
        return False
    if not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
        return False
    if os.name != "posix":
        return True
    try:
        real = os.path.realpath(candidate)
        st = os.stat(real)
        if not stat.S_ISREG(st.st_mode):
            return False
        if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
            return False
        parent_st = os.stat(os.path.dirname(real))
        if parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
            return False
    except OSError:
        return False
    return True


def _locate_trusted_in_defpath(name: str, pinned: tuple[str, ...]) -> str | None:
    seen: set[str] = set()
    for cand in pinned:
        seen.add(cand)
        if _is_trusted_system_binary(cand):
            return cand
    for raw_dir in (os.defpath or "").split(os.pathsep):
        if not raw_dir or not os.path.isabs(raw_dir):
            continue
        cand = os.path.join(raw_dir, name)
        if cand in seen:
            continue
        seen.add(cand)
        if _is_trusted_system_binary(cand):
            return cand
    return None


def _locate_bwrap() -> str | None:
    return _locate_trusted_in_defpath("bwrap", _TRUSTED_BWRAP_PATHS)


def _locate_macos_sandbox_exec() -> str | None:
    return _locate_trusted_in_defpath("sandbox-exec", _TRUSTED_SEATBELT_PATHS)


def _stub_content_for_ro_file(path: Path) -> bytes:
    if path.name == "models.json":
        return b'{"providers":{}}\n'
    if path.name in _EMPTY_JSON_STUB_FILENAMES:
        return b"{}\n"
    return b""


def _is_under_any(candidate: Path, roots: Sequence[Path]) -> bool:
    return any(_is_path_equal_or_under(candidate, root) for root in roots)


def build_linux_bwrap_command(
    spec: SandboxSpec,
    child_argv: Sequence[str],
    child_env: Mapping[str, str],
    *,
    bwrap_path: str | None = None,
    cwd: Path | None = None,
) -> PreparedSandboxCommand:
    """Build a hardened Linux ``bwrap`` command with optional ``PR_SET_DUMPABLE=0`` init-shim."""
    del child_env  # Environment overrides are passed via --setenv and env_overrides.
    if not child_argv:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "child_argv must not be empty",
            reason_code="sandbox_spec_invalid",
        )
    _validate_spec(spec)

    bwrap_bin = bwrap_path or _locate_bwrap()
    if not bwrap_bin:
        raise SandboxRuntimeError(
            "containment_unavailable",
            "bubblewrap (bwrap) binary is not installed",
            reason_code="bwrap_unavailable",
        )

    ws_real = Path(_realpath_str(spec.workspace_rw))
    home_rw_real = Path(_realpath_str(spec.home_slot_data_rw))
    store_ro_real = Path(_realpath_str(spec.store_ro))
    session_ro_real = Path(_realpath_str(spec.session_dir_ro))
    tmp_rw_real = Path(_realpath_str(spec.tmp_rw))
    csk_home_real = Path(_realpath_str(spec.csk_home))
    user_home_real = _resolve_user_home(spec)

    _validate_workspace_rw_safe(
        ws_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        case_insensitive=False,
    )
    _validate_home_slot_data_rw_safe(
        home_rw_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        ws_real=ws_real,
        tmp_rw_real=tmp_rw_real,
        case_insensitive=False,
    )
    _validate_tmp_rw_safe(
        tmp_rw_real,
        user_home_real=user_home_real,
        csk_home_real=csk_home_real,
        store_ro_real=store_ro_real,
        session_ro_real=session_ro_real,
        ws_real=ws_real,
        home_rw_real=home_rw_real,
        case_insensitive=False,
    )

    if not ws_real.exists() or not ws_real.is_dir():
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"workspace_rw must be an existing directory: {ws_real}",
            reason_code="sandbox_spec_invalid",
        )
    if not home_rw_real.exists() or not home_rw_real.is_dir():
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"home_slot_data_rw must be an existing directory: {home_rw_real}",
            reason_code="sandbox_spec_invalid",
        )
    if cwd is not None:
        _validate_path_value(cwd, "cwd")

    cleanup_paths: list[Path] = []
    ephemeral_mountpoints: list[Path] = []
    stub_leases: list[_StubCoordinatorLease] = []
    ws_lease: _StubCoordinatorLease | None = None
    ws_baseline: dict[str, Any] | None = None
    ws_shared_baseline: dict[str, Any] | None = None
    scratch_dir: Path | None = None
    stub_counter = 0

    def _ensure_scratch_dir() -> Path:
        nonlocal scratch_dir
        if scratch_dir is None:
            scratch_dir = Path(tempfile.mkdtemp(prefix="csk-bwrap-"))
            with contextlib.suppress(OSError):
                os.chmod(scratch_dir, 0o700)
            cleanup_paths.append(scratch_dir)
        return scratch_dir

    def _make_empty_ro_dir(prefix: str) -> Path:
        nonlocal stub_counter
        stub_counter += 1
        d = _ensure_scratch_dir() / f"{prefix}-{stub_counter}"
        d.mkdir(mode=0o555, exist_ok=False)
        os.chmod(d, 0o555)
        return d

    def _make_empty_ro_file(prefix: str, content: bytes = b"") -> Path:
        nonlocal stub_counter
        stub_counter += 1
        f = _ensure_scratch_dir() / f"{prefix}-{stub_counter}"
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            if content:
                os.write(fd, content)
        finally:
            os.close(fd)
        os.chmod(f, 0o444)
        return f

    def _ensure_tracked_stub_dir(
        target: Path,
        tracked: dict[str, dict[str, Any]],
        *,
        non_git: bool = False,
    ) -> bool:
        """Create/reuse a tracked empty host dir mountpoint stub; return True if stub."""
        if _match_tracked_stub(target, tracked, expected_kind="dir") is not None:
            return True
        if os.path.lexists(target):
            return False
        try:
            os.mkdir(target, 0o700)
        except FileExistsError:
            if os.path.islink(target):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"sandbox mountpoint target must not be a symlink: {target}",
                    reason_code="sandbox_spec_invalid",
                )
            return False
        except OSError as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unable to prepare sandbox mountpoint directory {target}: {exc}",
                reason_code="sandbox_spec_invalid",
            ) from exc
        st = target.lstat()
        tracked[str(target)] = {
            "path": str(target),
            "dev": int(st.st_dev),
            "ino": int(st.st_ino),
            "kind": "dir",
            "non_git": non_git,
        }
        ephemeral_mountpoints.append(target)
        return True

    def _ensure_tracked_stub_file(
        target: Path,
        tracked: dict[str, dict[str, Any]],
        *,
        host_content: bytes = b"",
    ) -> bool:
        """Create/reuse a tracked host file mountpoint stub; return True if stub."""
        if _match_tracked_stub(target, tracked, expected_kind="file") is not None:
            return True
        if os.path.lexists(target):
            return False
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags, 0o600)
            try:
                if host_content:
                    view = memoryview(host_content)
                    written = 0
                    while written < len(view):
                        written += os.write(fd, view[written:])
            finally:
                os.close(fd)
        except FileExistsError:
            if os.path.islink(target):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"sandbox mountpoint target must not be a symlink: {target}",
                    reason_code="sandbox_spec_invalid",
                )
            return False
        except OSError as exc:
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"unable to prepare sandbox mountpoint file {target}: {exc}",
                reason_code="sandbox_spec_invalid",
            ) from exc
        st = target.lstat()
        rec: dict[str, Any] = {
            "path": str(target),
            "dev": int(st.st_dev),
            "ino": int(st.st_ino),
            "kind": "file",
            "non_git": False,
        }
        if host_content:
            rec["expected_size"] = len(host_content)
            rec["expected_sha256"] = hashlib.sha256(host_content).hexdigest()
        tracked[str(target)] = rec
        ephemeral_mountpoints.append(target)
        return True

    try:
        argv: list[str] = [
            bwrap_bin,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ]

        # 1. Static RO system roots.
        mounted_ro_roots: list[Path] = []
        for root_str in _LINUX_STATIC_RO_ROOTS:
            if os.path.lexists(root_str):
                argv.extend(["--ro-bind", root_str, root_str])
                mounted_ro_roots.append(Path(root_str))

        # 2. Validate extra RO paths (including loopback shim interpreter prefixes) up front
        #    and pin any /tmp intermediate ancestors so RO mounts under /tmp cannot be swapped
        #    via parent-dir rename inside bwrap.
        raw_extra_ro: list[Path] = []
        seen_extra_ro: set[str] = set()
        for extra in spec.extra_ro_paths:
            extra_real = Path(_realpath_str(extra))
            _validate_extra_ro_path_safe(
                extra_real,
                user_home_real=user_home_real,
                csk_home_real=csk_home_real,
                store_ro_real=store_ro_real,
                session_ro_real=session_ro_real,
                case_insensitive=False,
            )
            extra_str = str(extra_real)
            if (
                extra_str in seen_extra_ro
                or _is_under_any(extra_real, mounted_ro_roots)
                or not extra_real.exists()
            ):
                continue
            seen_extra_ro.add(extra_str)
            raw_extra_ro.append(extra_real)

        shim_python: Path | None = None
        if any(ep.transport == "loopback_tcp" for ep in spec.allowed_endpoints):
            shim_python = Path(_realpath_str(Path(sys.executable)))
            if not _is_under_any(shim_python, mounted_ro_roots):
                base_prefix = Path(_realpath_str(Path(sys.base_prefix)))
                for candidate in (base_prefix, shim_python.parent):
                    cand_str = str(candidate)
                    if (
                        cand_str not in seen_extra_ro
                        and not _is_under_any(candidate, mounted_ro_roots)
                        and candidate.exists()
                    ):
                        _validate_extra_ro_path_safe(
                            candidate,
                            user_home_real=user_home_real,
                            csk_home_real=csk_home_real,
                            store_ro_real=store_ro_real,
                            session_ro_real=session_ro_real,
                            case_insensitive=False,
                        )
                        seen_extra_ro.add(cand_str)
                        raw_extra_ro.append(candidate)

        existing_fixed_ro: list[Path] = [
            p for p in (store_ro_real, session_ro_real) if p.exists()
        ]
        raw_ws_extra_ro: list[Path] = []
        raw_home_extra_ro: list[Path] = []
        raw_outer_extra_ro: list[Path] = []
        for candidate in raw_extra_ro:
            if _is_path_equal_or_under(candidate, ws_real):
                raw_ws_extra_ro.append(candidate)
            elif _is_path_equal_or_under(candidate, home_rw_real):
                raw_home_extra_ro.append(candidate)
            else:
                raw_outer_extra_ro.append(candidate)

        def _collapse_extra_ro(items: list[Path]) -> list[Path]:
            collapsed: list[Path] = []
            for candidate in sorted(items, key=lambda p: (len(p.parts), str(p))):
                if _is_under_any(candidate, existing_fixed_ro) or _is_under_any(candidate, collapsed):
                    continue
                collapsed.append(candidate)
            return collapsed

        ws_extra_ro = _collapse_extra_ro(raw_ws_extra_ro)
        home_extra_ro = _collapse_extra_ro(raw_home_extra_ro)
        outer_extra_ro = _collapse_extra_ro(raw_outer_extra_ro)
        validated_extra_ro: list[Path] = [*outer_extra_ro, *ws_extra_ro, *home_extra_ro]

        # Isolated /tmp BEFORE session/workspace/store mounts so tmp_path-hosted
        # workspaces or stores mount cleanly on top of /tmp.
        argv.extend(["--tmpfs", "/tmp"])

        tmp_root = Path("/tmp")
        tmp_ro_targets = [
            p
            for p in (*existing_fixed_ro, *validated_extra_ro)
            if _is_path_equal_or_under(p, tmp_root) and p != tmp_root
        ]
        tmp_pin_targets = [
            p
            for p in (*existing_fixed_ro, *validated_extra_ro, ws_real, home_rw_real)
            if _is_path_equal_or_under(p, tmp_root) and p != tmp_root
        ]
        tmp_ro_ancestors = [
            anc
            for anc in _collect_intermediate_ancestors(tmp_pin_targets, root_real=tmp_root)
            if not _is_path_equal_or_under(anc, ws_real)
            and not _is_path_equal_or_under(anc, home_rw_real)
            and not any(_is_path_equal_or_under(anc, ro_t) for ro_t in tmp_ro_targets)
        ]
        for tmp_anc in tmp_ro_ancestors:
            argv.extend(["--tmpfs", str(tmp_anc)])

        # 3. Extra RO toolchain paths outside writable roots (never host $HOME, /, /tmp, /run, or credential trees).
        for extra_real in outer_extra_ro:
            extra_str = str(extra_real)
            argv.extend(["--ro-bind", extra_str, extra_str])

        # 4. Writable workspace + 2-phase BFS coordinated .git hardening (zero mount-shadowing).
        argv.extend(["--bind", str(ws_real), str(ws_real)])

        def _recover_ws_baseline_linux(stale_baseline: dict[str, Any]) -> None:
            _run_quarantine_from_baseline(ws_real, stale_baseline, case_insensitive=False)

        ws_meta_fd, ws_lease, ws_stubs, ws_other_active, ws_shared_baseline = _open_stub_scope_ex(
            csk_home_real,
            ("locks", "workspace-stubs"),
            ws_real,
            require_baseline_if_active=True,
            recover_baseline=_recover_ws_baseline_linux,
        )
        ws_initial_stub_identities = _stub_identities(ws_stubs)
        ws_baseline = ws_shared_baseline if ws_other_active else None
        stub_leases.append(ws_lease)
        try:
            # Discover pre-existing nested .git entries INSIDE meta.lock AFTER stale stub sweep
            # (ignoring active tracked stubs held by concurrent workers).
            local_nested_bare: set[str] = set()
            preexisting_nested_git, skipped_preexisting_dirs, scan_start_ctime_ns = (
                _discover_preexisting_nested_git_entries_with_bounds(
                    ws_real,
                    ignore_paths=frozenset(ws_stubs.keys()),
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                    nested_bare_candidates=local_nested_bare,
                )
            )
            collapsed_skipped_rels = _collapse_rel_subtrees(skipped_preexisting_dirs)
            skipped_preexisting_dirs = frozenset(collapsed_skipped_rels)
            baseline_nested_inodes: dict[str, tuple[int, int]] = (
                {}
                if ws_other_active
                else _stat_rel_inodes(
                    ws_real,
                    (str(p.relative_to(ws_real)) for p in preexisting_nested_git),
                )
            )
            rw_gitdirs: dict[str, Path] = {}
            extra_rw_pin_dirs: dict[str, Path] = {}
            raw_ro_dirs: dict[str, tuple[Path, str, str, bool, bool]] = {}
            raw_ro_files: dict[str, tuple[Path, str, str, bytes, bytes, bool]] = {}
            visited_git_targets: set[tuple[str, str]] = set()
            visited_config_files: set[tuple[str, str, str, bool]] = set()
            git_dir_bfs: list[tuple[Path, str, Path, int]] = []
            config_bfs: list[tuple[Path, Path, Path | None, bool, int]] = []
            external_git_dirs: set[Path] = set()
            admin_roots: list[_GitAdminRoot] = []

            def _record_ro_dir(
                target_dir: Path,
                label: str,
                stub_prefix: str,
                *,
                non_git: bool = False,
                create_if_absent: bool = True,
            ) -> None:
                td_st = _lstat_or_none_enoent(target_dir, label=f"workspace {label}")
                if td_st is not None and stat.S_ISLNK(td_st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} must not be a symlink: {target_dir}",
                        reason_code="sandbox_spec_invalid",
                    )
                if td_st is not None and not stat.S_ISDIR(td_st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} is not a directory: {target_dir}",
                        reason_code="sandbox_spec_invalid",
                    )
                key = str(target_dir)
                existing_rec = raw_ro_dirs.get(key)
                if existing_rec is None:
                    raw_ro_dirs[key] = (target_dir, label, stub_prefix, non_git, create_if_absent)
                elif create_if_absent and not existing_rec[4]:
                    raw_ro_dirs[key] = (existing_rec[0], existing_rec[1], existing_rec[2], existing_rec[3], True)

            # Mount any pre-existing subtrees beyond discovery depth/dir bounds RO so neither
            # in-place .git/config poisoning nor new nested .git creation can occur inside them.
            for skip_rel in collapsed_skipped_rels:
                _record_ro_dir(ws_real / skip_rel, skip_rel, "skipped-deep-dir")

            def _record_ro_file(
                target_file: Path,
                label: str,
                stub_prefix: str,
                *,
                stub_content: bytes = b"",
                host_stub_content: bytes = b"",
                create_if_absent: bool = True,
                scan_includes: bool = False,
                worktree_root: Path | None = None,
                gitdir_root: Path | None = None,
                is_bare: bool = False,
                depth: int = 0,
            ) -> None:
                tf_st = _lstat_or_none_enoent(target_file, label=f"workspace {label}")
                if tf_st is not None and stat.S_ISLNK(tf_st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} must not be a symlink: {target_file}",
                        reason_code="sandbox_spec_invalid",
                    )
                if tf_st is not None and not stat.S_ISREG(tf_st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} is not a regular file: {target_file}",
                        reason_code="sandbox_spec_invalid",
                    )
                key = str(target_file)
                existing_rec = raw_ro_files.get(key)
                if existing_rec is None:
                    raw_ro_files[key] = (
                        target_file,
                        label,
                        stub_prefix,
                        stub_content,
                        host_stub_content,
                        create_if_absent,
                    )
                elif create_if_absent and not existing_rec[5]:
                    raw_ro_files[key] = (
                        existing_rec[0],
                        existing_rec[1],
                        existing_rec[2],
                        existing_rec[3],
                        existing_rec[4],
                        True,
                    )
                eff_wt = worktree_root if worktree_root is not None else ws_real
                gd_key = str(gitdir_root) if gitdir_root is not None else ""
                cfg_key = (key, str(eff_wt), gd_key, is_bare)
                if scan_includes and cfg_key not in visited_config_files:
                    if depth > MAX_GITDIR_CHAIN:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace git config include chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {target_file}",
                            reason_code="sandbox_spec_invalid",
                        )
                    visited_config_files.add(cfg_key)
                    config_bfs.append((target_file, eff_wt, gitdir_root, is_bare, depth))

            def _enqueue_git_dir_target(
                target_dir: Path,
                label_prefix: str,
                stub_prefix: str,
                depth: int,
                *,
                worktree_root: Path | None = None,
            ) -> None:
                if depth > MAX_GITDIR_CHAIN:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace git pointer chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {target_dir}",
                        reason_code="sandbox_spec_invalid",
                    )
                td_st = _lstat_or_none_enoent(target_dir, label="workspace gitdir target")
                if td_st is not None and stat.S_ISLNK(td_st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace gitdir target must not be a symlink: {target_dir}",
                        reason_code="sandbox_spec_invalid",
                    )
                _assert_no_symlink_components(target_dir, base=ws_real, label="workspace gitdir target")
                key = str(target_dir)
                eff_wt = (
                    worktree_root
                    if worktree_root is not None
                    else (target_dir.parent if target_dir.name == ".git" else ws_real)
                )
                wt_key = (key, str(eff_wt))
                if wt_key in visited_git_targets:
                    return
                visited_git_targets.add(wt_key)
                if _match_tracked_stub(target_dir, ws_stubs, expected_kind="dir") is not None or td_st is None:
                    _record_ro_dir(target_dir, label_prefix, stub_prefix, non_git=False)
                elif stat.S_ISDIR(td_st.st_mode):
                    rw_gitdirs[key] = target_dir
                    git_dir_bfs.append((target_dir, label_prefix, eff_wt, depth))
                else:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace gitdir target is not a directory: {target_dir}",
                        reason_code="sandbox_spec_invalid",
                    )

            def _enqueue_external_gitdir_linux(
                ext_gd: Path | None,
                depth: int,
                *,
                worktree_root: Path,
                linked_gitdir: Path | None = None,
            ) -> None:
                if ext_gd is None:
                    return
                in_ws_boomerangs, ext_cfgs = _collect_external_gitdir_configs(
                    ext_gd,
                    ws_real,
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                    start_depth=depth,
                    visited_ext_out=external_git_dirs,
                    admin_roots=admin_roots,
                    case_insensitive=False,
                )
                for bgd, bgd_depth, ext_wts, ext_anc_gds, bgd_is_bare in in_ws_boomerangs:
                    for wt_u in _worktree_root_union(worktree_root, *ext_wts):
                        _enqueue_git_dir_target(
                            bgd,
                            str(bgd.relative_to(ws_real)),
                            "empty-ext-commondir",
                            bgd_depth,
                            worktree_root=wt_u,
                        )
                        if (
                            bgd.is_dir()
                            and not os.path.islink(bgd)
                            and _match_tracked_stub(bgd, ws_stubs, expected_kind="dir") is None
                        ):
                            bgd_real = Path(_realpath_str(bgd))
                            for gd_cand in _worktree_root_union(*ext_anc_gds, linked_gitdir):
                                if Path(_realpath_str(gd_cand)) != bgd_real:
                                    _record_ro_file(
                                        bgd / "config",
                                        f"{bgd.relative_to(ws_real)}/config",
                                        "empty-git-config",
                                        scan_includes=True,
                                        worktree_root=wt_u,
                                        gitdir_root=gd_cand,
                                        is_bare=bgd_is_bare,
                                        depth=bgd_depth,
                                    )
                for ecfg, ecfg_depth, ext_wts, ext_gd_root, ext_is_bare, ext_anc_gds in ext_cfgs:
                    if ecfg_depth > MAX_GITDIR_CHAIN:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace git external config include chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {ecfg}",
                            reason_code="sandbox_spec_invalid",
                        )
                    for wt_u in _worktree_root_union(worktree_root, *ext_wts):
                        for gd_cand in _worktree_root_union(ext_gd_root, *ext_anc_gds, linked_gitdir):
                            ext_key = (str(ecfg), str(wt_u), str(gd_cand), ext_is_bare)
                            if ext_key not in visited_config_files:
                                visited_config_files.add(ext_key)
                                config_bfs.append((ecfg, wt_u, gd_cand, ext_is_bare, ecfg_depth))

            # Seed Phase 1 BFS with root .git
            ws_root_is_non_git = False
            git_entry = ws_real / ".git"
            if os.path.islink(git_entry):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"workspace .git must not be a symlink: {git_entry}",
                    reason_code="sandbox_spec_invalid",
                )
            matched_git_stub = _match_tracked_stub(git_entry, ws_stubs, expected_kind="dir")
            root_git_is_non_git_stub = matched_git_stub is not None and bool(matched_git_stub.get("non_git"))
            if (
                root_git_is_non_git_stub or not _is_valid_dotgit_entry(git_entry, case_insensitive=False)
            ) and _is_bare_git_repo_dir(ws_real, ignore_dotgit=True, case_insensitive=False):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    "bare Git repository cannot be used directly as workspace_rw",
                    reason_code="sandbox_spec_invalid",
                )
            if root_git_is_non_git_stub or not os.path.lexists(git_entry):
                ws_root_is_non_git = True
                _record_ro_dir(git_entry, ".git", "empty-git", non_git=True)
            elif git_entry.is_file():
                _record_ro_file(git_entry, ".git", "git-pointer")
                root_gm = _check_existing_gitmodules(ws_real, ws_real)
                if root_gm is not None:
                    _record_ro_file(root_gm, ".gitmodules", "gitmodules", create_if_absent=False)
                in_ws_gitdir, ext_root_gitdir = _parse_gitdir_with_external(
                    git_entry,
                    ws_real,
                    base_dir=ws_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                )
                if in_ws_gitdir is not None:
                    _enqueue_git_dir_target(
                        in_ws_gitdir,
                        str(in_ws_gitdir.relative_to(ws_real)),
                        "empty-gitdir",
                        1,
                        worktree_root=ws_real,
                    )
                _enqueue_external_gitdir_linux(ext_root_gitdir, 1, worktree_root=ws_real)
            elif git_entry.is_dir():
                _enqueue_git_dir_target(git_entry, ".git", "empty-git", 0, worktree_root=ws_real)
            else:
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    "workspace .git has unsupported file type",
                    reason_code="sandbox_spec_invalid",
                )

            # Seed Phase 1 BFS with pre-existing nested <subdir>/.git entries (e.g., submodules)
            for nested_git in preexisting_nested_git:
                _assert_no_symlink_components(nested_git, base=ws_real, label="nested workspace .git")
                nested_rel = str(nested_git.relative_to(ws_real))
                if nested_git.is_file():
                    _record_ro_file(nested_git, nested_rel, "nested-git-pointer")
                    nested_gm = _check_existing_gitmodules(nested_git.parent, ws_real)
                    if nested_gm is not None:
                        _record_ro_file(
                            nested_gm,
                            str(nested_gm.relative_to(ws_real)),
                            "gitmodules",
                            create_if_absent=False,
                        )
                    nested_target, nested_ext = _parse_gitdir_with_external(
                        nested_git,
                        ws_real,
                        base_dir=nested_git.parent,
                        home_rw_real=home_rw_real,
                        tmp_rw_real=tmp_rw_real,
                    )
                    if nested_target is not None:
                        _enqueue_git_dir_target(
                            nested_target,
                            str(nested_target.relative_to(ws_real)),
                            "empty-nested-gitdir",
                            1,
                            worktree_root=nested_git.parent,
                        )
                    _enqueue_external_gitdir_linux(nested_ext, 1, worktree_root=nested_git.parent)
                elif nested_git.is_dir():
                    _enqueue_git_dir_target(
                        nested_git,
                        nested_rel,
                        "empty-nested-git",
                        0,
                        worktree_root=nested_git.parent,
                    )
                else:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        "nested workspace .git has unsupported file type",
                        reason_code="sandbox_spec_invalid",
                    )

            # Expand Phase 1 BFS over all discovered in-workspace gitdirs
            visited_admin_containers: set[Path] = set()
            validated_admin_gitdirs: set[Path] = set()
            subentry_budget: list[int] = [0]
            admin_scan_budget: list[int] = [0]

            def _enqueue_sub_config_linux(
                cfg_p: Path,
                wt_root_p: Path,
                gd_root_p: Path | None,
                cfg_bare: bool,
                cfg_depth: int,
            ) -> None:
                if cfg_depth > MAX_GITDIR_CHAIN:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace git config include chain exceeds maximum depth ({MAX_GITDIR_CHAIN})",
                        reason_code="sandbox_spec_invalid",
                    )
                gd_key = str(gd_root_p) if gd_root_p is not None else ""
                ckey = (str(cfg_p), str(wt_root_p), gd_key, cfg_bare)
                if ckey not in visited_config_files:
                    visited_config_files.add(ckey)
                    config_bfs.append((cfg_p, wt_root_p, gd_root_p, cfg_bare, cfg_depth))

            def _check_sub_gitmodules_linux(wt_root_p: Path) -> None:
                gm = _check_existing_gitmodules(wt_root_p, ws_real)
                if gm is not None:
                    _record_ro_file(
                        gm,
                        str(gm.relative_to(ws_real)),
                        "gitmodules",
                        create_if_absent=False,
                    )

            while git_dir_bfs or admin_roots:
                while git_dir_bfs:
                    git_dir, label_prefix, gd_wt_root, depth = git_dir_bfs.pop(0)
                    for sub_name in _GIT_HARDENED_SUBDIRS:
                        _record_ro_dir(
                            git_dir / sub_name,
                            f"{label_prefix}/{sub_name}",
                            f"empty-git-{sub_name}",
                        )
                    for state_name in _GIT_REBASE_STATE_DIRS:
                        state_path = git_dir / state_name
                        _assert_no_symlink_components(
                            state_path,
                            base=ws_real,
                            label=f"workspace {label_prefix}/{state_name}",
                        )
                        state_st = _lstat_or_none_enoent(
                            state_path,
                            label=f"workspace {label_prefix}/{state_name}",
                        )
                        if state_st is not None:
                            if stat.S_ISLNK(state_st.st_mode) or not stat.S_ISDIR(state_st.st_mode):
                                raise SandboxRuntimeError(
                                    "sandbox_spec_invalid",
                                    f"workspace git state entry must be a directory: {state_path}",
                                    reason_code="sandbox_spec_invalid",
                                )
                            _record_ro_dir(
                                state_path,
                                f"{label_prefix}/{state_name}",
                                f"empty-git-{state_name}",
                                create_if_absent=False,
                            )
                    linked_wt = _resolve_linked_worktree_root(
                        git_dir,
                        ws_real,
                        home_rw_real=home_rw_real,
                        tmp_rw_real=tmp_rw_real,
                    )
                    gd_core_wts, gd_is_bare = _resolve_gitdir_core_worktree_info_all(
                        git_dir,
                        ws_real,
                        user_home_real=user_home_real,
                        home_rw_real=home_rw_real,
                        tmp_rw_real=tmp_rw_real,
                    )
                    gd_wt_roots = _worktree_root_union(gd_wt_root, linked_wt, *gd_core_wts)
                    for wt_u in gd_wt_roots:
                        wt_gm = _check_existing_gitmodules(wt_u, ws_real)
                        if wt_gm is not None:
                            _record_ro_file(
                                wt_gm,
                                str(wt_gm.relative_to(ws_real)),
                                "gitmodules",
                                create_if_absent=False,
                            )
                        _record_ro_file(
                            git_dir / "config",
                            f"{label_prefix}/config",
                            "empty-git-config",
                            scan_includes=True,
                            worktree_root=wt_u,
                            gitdir_root=git_dir,
                            is_bare=gd_is_bare,
                            depth=depth,
                        )
                        _record_ro_file(
                            git_dir / "config.worktree",
                            f"{label_prefix}/config.worktree",
                            "empty-git-worktree-cfg",
                            scan_includes=True,
                            worktree_root=wt_u,
                            gitdir_root=git_dir,
                            is_bare=gd_is_bare,
                            depth=depth,
                        )
                    commondir_target: Path | None = None
                    commondir_ext: Path | None = None
                    commondir_path = git_dir / "commondir"
                    commondir_st = _lstat_or_none_enoent(commondir_path, label=f"workspace {label_prefix}/commondir")
                    if (
                        commondir_st is not None
                        and _match_tracked_stub(commondir_path, ws_stubs, expected_kind="file") is None
                    ):
                        commondir_target, commondir_ext = _parse_commondir_with_external(
                            commondir_path,
                            git_dir,
                            ws_real,
                            home_rw_real=home_rw_real,
                            tmp_rw_real=tmp_rw_real,
                        )
                        for wt_u in gd_wt_roots:
                            if commondir_target is not None:
                                _enqueue_git_dir_target(
                                    commondir_target,
                                    str(commondir_target.relative_to(ws_real)),
                                    "empty-commondir",
                                    depth + 1,
                                    worktree_root=wt_u,
                                )
                                if (
                                    Path(_realpath_str(commondir_target)) != Path(_realpath_str(git_dir))
                                    and commondir_target.is_dir()
                                    and not os.path.islink(commondir_target)
                                    and _match_tracked_stub(commondir_target, ws_stubs, expected_kind="dir") is None
                                ):
                                    _record_ro_file(
                                        commondir_target / "config",
                                        f"{commondir_target.relative_to(ws_real)}/config",
                                        "empty-git-config",
                                        scan_includes=True,
                                        worktree_root=wt_u,
                                        gitdir_root=git_dir,
                                        is_bare=gd_is_bare,
                                        depth=depth + 1,
                                    )
                            _enqueue_external_gitdir_linux(
                                commondir_ext, depth + 1, worktree_root=wt_u, linked_gitdir=git_dir
                            )
                    _record_ro_file(
                        commondir_path,
                        f"{label_prefix}/commondir",
                        "git-commondir",
                        stub_content=b".\n",
                        host_stub_content=b".\n",
                    )
                    _record_ro_file(git_dir / "gitdir", f"{label_prefix}/gitdir", "empty-git-gitdir")

                    info_dir = git_dir / "info"
                    info_st = _lstat_or_none_enoent(info_dir, label=f"workspace {label_prefix}/info")
                    if info_st is not None and stat.S_ISLNK(info_st.st_mode):
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace {label_prefix}/info must not be a symlink: {info_dir}",
                            reason_code="sandbox_spec_invalid",
                        )
                    if info_st is not None and not stat.S_ISDIR(info_st.st_mode):
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace {label_prefix}/info is not a directory: {info_dir}",
                            reason_code="sandbox_spec_invalid",
                        )
                    extra_rw_pin_dirs.setdefault(str(info_dir), info_dir)
                    _record_ro_file(
                        info_dir / "attributes",
                        f"{label_prefix}/info/attributes",
                        "empty-git-attrs",
                    )

                    _validate_gitdir_objects_info(git_dir, label_prefix)
                    obj_dir = git_dir / "objects"
                    obj_info_dir = obj_dir / "info"
                    extra_rw_pin_dirs.setdefault(str(obj_dir), obj_dir)
                    extra_rw_pin_dirs.setdefault(str(obj_info_dir), obj_info_dir)
                    _record_ro_file(
                        obj_info_dir / "alternates",
                        f"{label_prefix}/objects/info/alternates",
                        "empty-git-alternates",
                    )
                    _record_ro_file(
                        obj_info_dir / "http-alternates",
                        f"{label_prefix}/objects/info/http-alternates",
                        "empty-git-http-alternates",
                    )
                    admin_roots.append((
                        git_dir, depth, _worktree_root_union(git_dir, commondir_target, commondir_ext), gd_is_bare,
                    ))
                _scan_gitdir_worktrees_and_modules(
                    admin_roots, ws_real=ws_real,
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                    visited_containers=visited_admin_containers,
                    budget=subentry_budget,
                    enqueue_config=_enqueue_sub_config_linux,
                    enqueue_in_ws_gitdir=lambda p, w, d: _enqueue_git_dir_target(
                        p,
                        str(p.relative_to(ws_real)),
                        "empty-commondir",
                        d,
                        worktree_root=w,
                    ),
                    enqueue_ext_gitdir=lambda p, w, lg, d: _enqueue_external_gitdir_linux(
                        p, d, worktree_root=w, linked_gitdir=lg
                    ),
                    check_gitmodules=_check_sub_gitmodules_linux,
                    ignore_stubs=ws_stubs,
                    case_insensitive=False,
                    scan_budget=admin_scan_budget,
                    validated_admin_gitdirs=validated_admin_gitdirs,
                )
            _reject_nested_bare_repositories(
                local_nested_bare, [*rw_gitdirs.values(), *validated_admin_gitdirs], ws_real, case_insensitive=False,
            )

            # Expand [include] / [includeIf], [core] hooksPath, and exec targets from hardened git configs
            signing_state = _GitSigningKeyState(set(), [])
            local_relative_git_targets: set[str] = set()
            while config_bfs:
                cfg_file, wt_root, gd_root, cfg_is_bare, depth = config_bfs.pop(0)
                cfg_st = _lstat_or_none_enoent(cfg_file, label="workspace git config")
                if (
                    cfg_st is None
                    or _match_tracked_stub(cfg_file, ws_stubs, expected_kind="file") is not None
                ):
                    continue
                incs, non_cfg_ro, hps, ext_incs = _parse_in_workspace_git_config_directives(
                    cfg_file,
                    ws_real,
                    worktree_root=wt_root,
                    gitdir_root=gd_root,
                    is_bare=cfg_is_bare,
                    signing_state=signing_state,
                    user_home_real=user_home_real,
                    home_rw_real=home_rw_real,
                    tmp_rw_real=tmp_rw_real,
                    relative_targets_out=local_relative_git_targets,
                )
                for inc in incs:
                    _record_ro_file(
                        inc,
                        str(inc.relative_to(ws_real)),
                        "empty-git-include",
                        scan_includes=True,
                        worktree_root=wt_root,
                        gitdir_root=gd_root,
                        is_bare=cfg_is_bare,
                        depth=depth + 1,
                    )
                for ro_f in non_cfg_ro:
                    _record_ro_file(
                        ro_f,
                        str(ro_f.relative_to(ws_real)),
                        "empty-git-exec",
                        scan_includes=False,
                    )
                for hp in hps:
                    _record_ro_dir(
                        hp,
                        str(hp.relative_to(ws_real)),
                        "empty-git-hookspath",
                    )
                for ext_c in ext_incs:
                    if depth + 1 > MAX_GITDIR_CHAIN:
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace git external config include chain exceeds maximum depth ({MAX_GITDIR_CHAIN}): {ext_c}",
                            reason_code="sandbox_spec_invalid",
                        )
                    gd_key = str(gd_root) if gd_root is not None else ""
                    ext_key = (str(ext_c), str(wt_root), gd_key, cfg_is_bare)
                    if ext_key not in visited_config_files:
                        visited_config_files.add(ext_key)
                        config_bfs.append((ext_c, wt_root, gd_root, cfg_is_bare, depth + 1))

            for def_sk, _def_wt in _resolve_deferred_ssh_signingkeys(
                signing_state,
                ws_real=ws_real,
                user_home_real=user_home_real,
                home_rw_real=home_rw_real,
                tmp_rw_real=tmp_rw_real,
                relative_targets_out=local_relative_git_targets,
            ):
                _record_ro_file(
                    def_sk,
                    str(def_sk.relative_to(ws_real)),
                    "empty-git-exec",
                    scan_includes=False,
                )

            # Snapshot git-intrinsic RO pins before adding per-worker extra_ro_paths so a
            # worker that mounts workspace subtrees read-only cannot exempt them from the
            # shared baseline tracked across concurrent workers.
            git_ro_dir_paths: list[Path] = [entry[0] for entry in raw_ro_dirs.values()]
            git_ro_file_paths: list[Path] = [entry[0] for entry in raw_ro_files.values()]

            # Include workspace-scoped extra_ro_paths in Phase 2 so ancestor pins and
            # --ro-bind overlays are emitted after --bind ws_real without shadowing git RO pins.
            for extra_real in ws_extra_ro:
                _assert_no_symlink_components(extra_real, base=ws_real, label="extra_ro_paths entry")
                ex_rel = extra_real.relative_to(ws_real)
                ex_label = ex_rel.as_posix() if ex_rel.parts else "."
                ex_st = _lstat_or_none_enoent(extra_real, label=f"workspace {ex_label}")
                if ex_st is None:
                    continue
                if stat.S_ISDIR(ex_st.st_mode):
                    _record_ro_dir(extra_real, ex_label, "extra-ro-dir", create_if_absent=False)
                elif stat.S_ISREG(ex_st.st_mode):
                    _record_ro_file(extra_real, ex_label, "extra-ro-file", create_if_absent=False)
                else:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {ex_label} has unsupported file type for extra_ro_paths: {extra_real}",
                        reason_code="sandbox_spec_invalid",
                    )

            # Phase 2a: Collapse RO dir targets shallowest-first so nested targets under an RO dir
            # never create redundant mounts or stubs inside an RO subtree.
            ro_dir_entries: list[tuple[Path, str, str, bool, bool]] = []
            ro_dir_paths: list[Path] = []
            for entry in sorted(raw_ro_dirs.values(), key=lambda e: (len(e[0].parts), str(e[0]))):
                target_dir = entry[0]
                if _is_under_any(target_dir, ro_dir_paths):
                    continue
                ro_dir_entries.append(entry)
                ro_dir_paths.append(target_dir)

            ro_file_entries: list[tuple[Path, str, str, bytes, bytes, bool]] = [
                entry
                for entry in sorted(raw_ro_files.values(), key=lambda e: (len(e[0].parts), str(e[0])))
                if not _is_under_any(entry[0], ro_dir_paths)
            ]
            tracked_gitdirs, preexisting_git_state_dirs = _snapshot_git_state_dirs(
                ws_real,
                (gd for gd in rw_gitdirs.values() if not _is_under_any(gd, git_ro_dir_paths)),
                case_insensitive=False,
            )
            if cwd is not None:
                cwd_gitdirs: list[Path] = [
                    *rw_gitdirs.values(),
                    *(ws_real / rel for rel in tracked_gitdirs),
                    *external_git_dirs,
                ]
                if ws_root_is_non_git:
                    cwd_gitdirs.append(git_entry)
                if ws_other_active and ws_shared_baseline is not None:
                    cwd_gitdirs.extend(
                        ws_real / rel for rel in ws_shared_baseline["tracked_gitdirs"]
                    )
                    if bool(ws_shared_baseline["quarantine_root_git"]):
                        cwd_gitdirs.append(git_entry)
                _validate_cwd_not_in_gitdirs(cwd, ws_real, cwd_gitdirs, case_insensitive=False)
            baseline_rel_inodes: dict[str, tuple[int, int]] | None = (
                None
                if ws_other_active or not local_relative_git_targets
                else _scan_relative_git_targets(
                    ws_real,
                    tracked_gitdirs,
                    local_relative_git_targets,
                    case_insensitive=False,
                    ro_pinned_dirs=_rel_posix_set(git_ro_dir_paths, ws_real),
                    ro_pinned_files=_rel_posix_set(git_ro_file_paths, ws_real),
                )
            )
            baseline_bare_inodes: dict[str, tuple[int, int]] | None = (
                None
                if ws_other_active
                else _snapshot_root_bare_markers(ws_real, case_insensitive=False)
            )

            # Phase 2b: Emit ALL deduplicated RW ancestor/gitdir --bind pins shallowest-first,
            # strictly excluding any path at or under an RO dir target.
            all_ws_targets: list[Path] = [
                *rw_gitdirs.values(),
                *extra_rw_pin_dirs.values(),
                *ro_dir_paths,
                *(e[0] for e in ro_file_entries),
            ]
            rw_pin_map: dict[str, Path] = {}
            for cand in (
                *rw_gitdirs.values(),
                *extra_rw_pin_dirs.values(),
                *_collect_intermediate_ancestors(all_ws_targets, root_real=ws_real),
            ):
                if cand == ws_real or _is_under_any(cand, ro_dir_paths):
                    continue
                rw_pin_map.setdefault(str(cand), cand)

            for pin_dir in sorted(rw_pin_map.values(), key=lambda p: (len(p.parts), str(p))):
                _assert_no_symlink_components(pin_dir, base=ws_real, label="workspace gitdir ancestor")
                if os.path.lexists(pin_dir):
                    if not pin_dir.is_dir():
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"workspace gitdir ancestor is not a directory: {pin_dir}",
                            reason_code="sandbox_spec_invalid",
                        )
                else:
                    _ensure_tracked_stub_dir(pin_dir, ws_stubs, non_git=False)
                argv.extend(["--bind", str(pin_dir), str(pin_dir)])

            # Phase 2c: Emit ALL --ro-bind dir mounts AFTER every RW --bind pin.
            for target_dir, label, stub_prefix, non_git, create_if_absent in ro_dir_entries:
                if os.path.islink(target_dir):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} must not be a symlink: {target_dir}",
                        reason_code="sandbox_spec_invalid",
                    )
                matched = _match_tracked_stub(target_dir, ws_stubs, expected_kind="dir")
                if matched is not None and (not non_git or matched.get("non_git")):
                    stub_d = _make_empty_ro_dir(stub_prefix)
                    argv.extend(["--ro-bind", str(stub_d), str(target_dir)])
                elif target_dir.is_dir():
                    argv.extend(["--ro-bind", str(target_dir), str(target_dir)])
                elif os.path.lexists(target_dir):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} is not a directory: {target_dir}",
                        reason_code="sandbox_spec_invalid",
                    )
                elif create_if_absent:
                    is_stub = _ensure_tracked_stub_dir(target_dir, ws_stubs, non_git=non_git)
                    if is_stub:
                        stub_d = _make_empty_ro_dir(stub_prefix)
                        argv.extend(["--ro-bind", str(stub_d), str(target_dir)])
                    else:
                        argv.extend(["--ro-bind", str(target_dir), str(target_dir)])
                else:
                    continue
                if (
                    not ws_other_active
                    and target_dir.name == ".git"
                    and target_dir.parent != ws_real
                    and _match_tracked_stub(target_dir, ws_stubs, expected_kind="dir") is None
                ):
                    rel_ng = str(target_dir.relative_to(ws_real))
                    if rel_ng not in baseline_nested_inodes:
                        baseline_nested_inodes.update(_stat_rel_inodes(ws_real, (rel_ng,)))

            # Phase 2d: Emit ALL --ro-bind file mounts AFTER every RW --bind pin.
            for target_file, label, stub_prefix, stub_content, host_stub_content, create_if_absent in ro_file_entries:
                if os.path.islink(target_file):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} must not be a symlink: {target_file}",
                        reason_code="sandbox_spec_invalid",
                    )
                if _match_tracked_stub(target_file, ws_stubs, expected_kind="file") is not None:
                    stub_f = _make_empty_ro_file(stub_prefix, stub_content)
                    argv.extend(["--ro-bind", str(stub_f), str(target_file)])
                elif target_file.is_file():
                    argv.extend(["--ro-bind", str(target_file), str(target_file)])
                elif os.path.lexists(target_file):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"workspace {label} is not a regular file: {target_file}",
                        reason_code="sandbox_spec_invalid",
                    )
                elif create_if_absent:
                    is_stub = _ensure_tracked_stub_file(
                        target_file,
                        ws_stubs,
                        host_content=host_stub_content,
                    )
                    if is_stub:
                        stub_f = _make_empty_ro_file(stub_prefix, stub_content)
                        argv.extend(["--ro-bind", str(stub_f), str(target_file)])
                    else:
                        argv.extend(["--ro-bind", str(target_file), str(target_file)])
                else:
                    continue
                if (
                    not ws_other_active
                    and target_file.name == ".git"
                    and target_file.parent != ws_real
                    and _match_tracked_stub(target_file, ws_stubs, expected_kind="file") is None
                ):
                    rel_ng = str(target_file.relative_to(ws_real))
                    if rel_ng not in baseline_nested_inodes:
                        baseline_nested_inodes.update(_stat_rel_inodes(ws_real, (rel_ng,)))

            if ws_other_active and ws_shared_baseline is not None:
                baseline_nested_inodes = {
                    k: (int(v[0]), int(v[1]))
                    for k, v in ws_shared_baseline["preexisting_nested_git"].items()
                }
                baseline_state_inodes = {
                    k: (int(v[0]), int(v[1]))
                    for k, v in ws_shared_baseline["preexisting_git_state_dirs"].items()
                }
                raw_sb_rel = ws_shared_baseline.get("preexisting_relative_git_targets")
                baseline_rel_inodes = (
                    {k: (int(v[0]), int(v[1])) for k, v in raw_sb_rel.items()}
                    if raw_sb_rel is not None
                    else None
                )
                raw_sb_bare = ws_shared_baseline.get("preexisting_bare_markers")
                baseline_bare_inodes = (
                    {k: (int(v[0]), int(v[1])) for k, v in raw_sb_bare.items()}
                    if raw_sb_bare is not None
                    else None
                )
                preexisting_nested_git_rels = frozenset(baseline_nested_inodes.keys())
                preexisting_git_state_dirs = frozenset(baseline_state_inodes.keys())
                tracked_gitdirs = frozenset(ws_shared_baseline["tracked_gitdirs"])
                tracked_admin_gitdirs = frozenset(ws_shared_baseline.get("tracked_admin_gitdirs") or ())
                skipped_preexisting_dirs = frozenset(ws_shared_baseline["skipped_preexisting_dirs"])
                scan_start_ctime_ns = int(ws_shared_baseline["scan_start_ctime_ns"])
                quarantine_root_git = bool(ws_shared_baseline["quarantine_root_git"])
                relative_git_targets = frozenset(ws_shared_baseline.get("relative_git_targets") or ())
                ws_baseline = ws_shared_baseline
            else:
                baseline_state_inodes = _stat_rel_inodes(ws_real, preexisting_git_state_dirs)
                preexisting_nested_git_rels = frozenset(baseline_nested_inodes.keys())
                preexisting_git_state_dirs = frozenset(baseline_state_inodes.keys())
                tracked_admin_gitdirs = _rel_posix_set(validated_admin_gitdirs, ws_real) | (
                    _rel_posix_set(rw_gitdirs.values(), ws_real) - tracked_gitdirs
                )
                quarantine_root_git = ws_root_is_non_git
                relative_git_targets = frozenset(local_relative_git_targets)
                ws_baseline = _make_workspace_baseline(
                    nested_git_inodes=baseline_nested_inodes,
                    git_state_dir_inodes=baseline_state_inodes,
                    tracked_gitdirs=tracked_gitdirs,
                    tracked_admin_gitdirs=tracked_admin_gitdirs,
                    skipped_preexisting_dirs=skipped_preexisting_dirs,
                    scan_start_ctime_ns=scan_start_ctime_ns,
                    quarantine_root_git=quarantine_root_git,
                    relative_git_targets=relative_git_targets,
                    preexisting_relative_git_targets=baseline_rel_inodes,
                    preexisting_bare_markers=baseline_bare_inodes,
                )
        except BaseException:
            ws_new_stubs = _diff_new_stubs(ws_stubs, ws_initial_stub_identities)
            ws_abort_bl = ws_shared_baseline if ws_other_active else None
            ws_abort_cb = (
                _make_baseline_quarantine_cb(
                    ws_lease.state_path, ws_real, case_insensitive=False, fallback_baseline=ws_abort_bl
                )
                if ws_other_active
                else None
            )
            _abort_stub_scope_under_meta_lock(
                ws_lease,
                ws_new_stubs,
                other_active=ws_other_active,
                quarantine_cb=ws_abort_cb,
            )
            raise
        finally:
            ws_save_bl = ws_baseline if ws_baseline is not None else ws_shared_baseline
            ws_save_cb = (
                _make_baseline_quarantine_cb(
                    ws_lease.state_path, ws_real, case_insensitive=False, fallback_baseline=ws_save_bl
                )
                if ws_other_active
                else None
            )
            _finish_stub_scope(
                ws_meta_fd,
                ws_lease,
                ws_stubs,
                baseline=ws_baseline,
                release_if_save_fails=(not ws_other_active),
                other_active=ws_other_active,
                initial_stub_identities=ws_initial_stub_identities,
                quarantine_cb=ws_save_cb,
            )

        # 5. Read-only store and session directories (mounted AFTER workspace_rw).
        if store_ro_real.exists():
            argv.extend(["--ro-bind", str(store_ro_real), str(store_ro_real)])
        if session_ro_real.exists():
            argv.extend(["--ro-bind", str(session_ro_real), str(session_ro_real)])

        # 6. Writable home_slot_data_rw followed by ancestor pinning and RO binds on managed dirs & files.
        argv.extend(["--bind", str(home_rw_real), str(home_rw_real)])
        home_meta_fd, home_lease, home_stubs = _open_stub_scope(
            csk_home_real, ("run", "sandbox-stubs"), home_rw_real
        )
        home_other_active = home_lease.other_active
        home_initial_stub_identities = _stub_identities(home_stubs)
        stub_leases.append(home_lease)
        try:
            target_ro_dirs: list[Path] = []
            seen_managed_dirs: set[str] = set()
            raw_managed_dirs = sorted(
                spec.home_managed_ro_dirs,
                key=lambda p: len(Path(_realpath_str(p)).parts),
            )
            for d in raw_managed_dirs:
                _assert_no_symlink_components(
                    d, base=spec.home_slot_data_rw, label="managed read-only directory"
                )
                _assert_no_symlink_components(d, base=home_rw_real, label="managed read-only directory")
                rd = Path(_realpath_str(d))
                rd_str = str(rd)
                if rd_str in seen_managed_dirs or _is_under_any(rd, target_ro_dirs):
                    continue
                if os.path.lexists(rd):
                    if not rd.is_dir():
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"managed read-only directory entry is not a directory: {rd}",
                            reason_code="sandbox_spec_invalid",
                        )
                elif not _is_path_equal_or_under(rd, home_rw_real):
                    continue
                seen_managed_dirs.add(rd_str)
                target_ro_dirs.append(rd)

            home_extra_dirs: list[Path] = []
            home_extra_files: list[Path] = []
            for extra_real in home_extra_ro:
                _assert_no_symlink_components(extra_real, base=home_rw_real, label="extra_ro_paths entry")
                ex_st = _lstat_or_none_enoent(extra_real, label="extra_ro_paths entry")
                if ex_st is None:
                    continue
                if stat.S_ISDIR(ex_st.st_mode):
                    home_extra_dirs.append(extra_real)
                elif stat.S_ISREG(ex_st.st_mode):
                    home_extra_files.append(extra_real)
                else:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"extra_ro_paths entry has unsupported file type: {extra_real}",
                        reason_code="sandbox_spec_invalid",
                    )
            if home_extra_dirs:
                collapsed_home_dirs: list[Path] = []
                for md in sorted(
                    [*target_ro_dirs, *home_extra_dirs],
                    key=lambda p: (len(p.parts), str(p)),
                ):
                    if _is_under_any(md, collapsed_home_dirs):
                        continue
                    collapsed_home_dirs.append(md)
                target_ro_dirs = collapsed_home_dirs

            candidate_ro_files: list[Path] = list(spec.home_managed_ro_files)
            for name in _BASELINE_MANAGED_RO_FILENAMES:
                candidate_ro_files.append(home_rw_real / name)

            target_ro_files: list[Path] = []
            seen_managed_files: set[str] = set()
            for f in candidate_ro_files:
                _assert_no_symlink_components(f, base=spec.home_slot_data_rw, label="managed read-only file")
                _assert_no_symlink_components(f, base=home_rw_real, label="managed read-only file")
                rf = Path(_realpath_str(f))
                rf_str = str(rf)
                if rf_str in seen_managed_files:
                    continue
                if _is_under_any(rf, target_ro_dirs):
                    continue
                if os.path.lexists(rf):
                    if not rf.is_file():
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"managed read-only file entry is not a regular file: {rf}",
                            reason_code="sandbox_spec_invalid",
                        )
                elif not _is_path_equal_or_under(rf, home_rw_real):
                    continue
                seen_managed_files.add(rf_str)
                target_ro_files.append(rf)

            for ef in home_extra_files:
                ef_str = str(ef)
                if ef_str in seen_managed_files or _is_under_any(ef, target_ro_dirs):
                    continue
                seen_managed_files.add(ef_str)
                target_ro_files.append(ef)

            # Pin every intermediate ancestor directory between home_slot_data_rw and any
            # managed RO target so renaming a parent directory (e.g. opencode/, config/)
            # fails with EBUSY instead of replacing nested RO targets.
            intermediate_ancestors = _collect_intermediate_ancestors(
                [*target_ro_dirs, *target_ro_files],
                root_real=home_rw_real,
            )
            for anc in intermediate_ancestors:
                if _is_under_any(anc, target_ro_dirs):
                    continue
                _assert_no_symlink_components(anc, base=home_rw_real, label="managed read-only ancestor")
                if os.path.lexists(anc):
                    if not anc.is_dir():
                        raise SandboxRuntimeError(
                            "sandbox_spec_invalid",
                            f"managed read-only ancestor is not a directory: {anc}",
                            reason_code="sandbox_spec_invalid",
                        )
                else:
                    _ensure_tracked_stub_dir(anc, home_stubs, non_git=False)
                argv.extend(["--bind", str(anc), str(anc)])

            for rd in target_ro_dirs:
                if _match_tracked_stub(rd, home_stubs, expected_kind="dir") is not None:
                    stub_dir = _make_empty_ro_dir("ro-dir")
                    argv.extend(["--ro-bind", str(stub_dir), str(rd)])
                elif os.path.lexists(rd):
                    argv.extend(["--ro-bind", str(rd), str(rd)])
                else:
                    is_stub = _ensure_tracked_stub_dir(rd, home_stubs, non_git=False)
                    if is_stub:
                        stub_dir = _make_empty_ro_dir("ro-dir")
                        argv.extend(["--ro-bind", str(stub_dir), str(rd)])
                    else:
                        argv.extend(["--ro-bind", str(rd), str(rd)])

            for rf in target_ro_files:
                if _match_tracked_stub(rf, home_stubs, expected_kind="file") is not None:
                    stub_file = _make_empty_ro_file("ro-file", _stub_content_for_ro_file(rf))
                    argv.extend(["--ro-bind", str(stub_file), str(rf)])
                elif os.path.lexists(rf):
                    argv.extend(["--ro-bind", str(rf), str(rf)])
                else:
                    is_stub = _ensure_tracked_stub_file(rf, home_stubs)
                    if is_stub:
                        stub_file = _make_empty_ro_file("ro-file", _stub_content_for_ro_file(rf))
                        argv.extend(["--ro-bind", str(stub_file), str(rf)])
                    else:
                        argv.extend(["--ro-bind", str(rf), str(rf)])
        except BaseException:
            home_new_stubs = _diff_new_stubs(home_stubs, home_initial_stub_identities)
            _abort_stub_scope_under_meta_lock(
                home_lease,
                home_new_stubs,
                other_active=home_other_active,
            )
            raise
        finally:
            _finish_stub_scope(
                home_meta_fd,
                home_lease,
                home_stubs,
                release_if_save_fails=(not home_other_active),
                other_active=home_other_active,
                initial_stub_identities=home_initial_stub_identities,
            )

        # 7. Allowed endpoint UDS sockets mounted individually under /run/curator/endpoints.
        loopback_forwards: list[dict[str, Any]] = []
        endpoints_dir_result: Path | None = None
        if spec.allowed_endpoints:
            argv.extend(["--dir", SANDBOX_ENDPOINTS_MOUNT_DIR])
            for ep in spec.allowed_endpoints:
                raw_host_uds = ep.effective_host_uds_path
                if raw_host_uds is None:
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"Linux sandbox endpoint {ep.name!r} requires host_uds_path",
                        reason_code="sandbox_spec_invalid",
                    )
                if os.path.islink(raw_host_uds):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"endpoint UDS path must not be a symlink: {raw_host_uds}",
                        reason_code="sandbox_spec_invalid",
                    )
                host_uds_real = Path(_realpath_str(raw_host_uds))
                if not os.path.lexists(host_uds_real):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"endpoint UDS socket does not exist: {host_uds_real}",
                        reason_code="sandbox_spec_invalid",
                    )
                st = host_uds_real.lstat()
                if not stat.S_ISSOCK(st.st_mode):
                    raise SandboxRuntimeError(
                        "sandbox_spec_invalid",
                        f"endpoint UDS path is not a socket: {host_uds_real}",
                        reason_code="sandbox_spec_invalid",
                    )
                sandbox_sock = str(ep.sandbox_mount_uds_path)
                argv.extend(["--ro-bind", str(host_uds_real), sandbox_sock])
                if endpoints_dir_result is None:
                    endpoints_dir_result = host_uds_real.parent
                if ep.transport == "loopback_tcp":
                    assert ep.port is not None
                    loopback_forwards.append(
                        {"port": int(ep.port), "uds_path": sandbox_sock}
                    )

        # 8. If loopback forwarding is needed, wrap child_argv with the in-netns forwarder shim.
        final_child_argv: list[str] = [str(a) for a in child_argv]
        if loopback_forwards:
            if shim_python is None:
                shim_python = Path(_realpath_str(Path(sys.executable)))
            final_child_argv = [
                str(shim_python),
                "-I",
                "-c",
                _IN_NETNS_FORWARDER_SHIM,
                json.dumps(loopback_forwards, separators=(",", ":")),
                "--",
                *final_child_argv,
            ]

        # 8b. Remount pinned /tmp intermediate RO ancestors read-only (deepest first),
        #     and lock the root tmpfs read-only so auto-created parent directories cannot be renamed.
        for tmp_anc in reversed(tmp_ro_ancestors):
            argv.extend(["--remount-ro", str(tmp_anc)])
        argv.extend(["--remount-ro", "/"])

        # 9. Working directory and sandbox environment guarantees.
        effective_chdir = ws_real
        if cwd is not None:
            _validate_path_value(cwd, "cwd")
            cwd_real = Path(_realpath_str(cwd))
            if cwd_real.exists() and cwd_real.is_dir() and _is_path_equal_or_under(cwd_real, ws_real):
                effective_chdir = cwd_real
        argv.extend(["--chdir", str(effective_chdir)])

        env_overrides: dict[str, str] = {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "TMPDIR": "/tmp",
        }
        for k, v in env_overrides.items():
            argv.extend(["--setenv", k, v])

        argv.append("--")
        argv.extend(final_child_argv)

        return PreparedSandboxCommand(
            argv=argv,
            env_overrides=env_overrides,
            cleanup_paths=tuple(cleanup_paths),
            driver=SANDBOX_DRIVER_BWRAP,
            seatbelt_profile_path=None,
            endpoints_dir=endpoints_dir_result,
            ephemeral_mountpoints=tuple(ephemeral_mountpoints),
            _stub_leases=tuple(stub_leases),
            _ws_git_root=ws_real,
            _preexisting_nested_git=preexisting_nested_git_rels,
            _skipped_preexisting_dirs=skipped_preexisting_dirs,
            _ws_scan_start_ctime_ns=scan_start_ctime_ns,
            _case_insensitive_git=False,
            _quarantine_root_git=quarantine_root_git,
            _tracked_gitdirs=tracked_gitdirs,
            _tracked_admin_gitdirs=tracked_admin_gitdirs,
            _preexisting_git_state_dirs=preexisting_git_state_dirs,
            _preexisting_nested_git_inodes=tuple(
                (k, v[0], v[1]) for k, v in sorted(baseline_nested_inodes.items())
            ),
            _preexisting_git_state_dir_inodes=tuple(
                (k, v[0], v[1]) for k, v in sorted(baseline_state_inodes.items())
            ),
            _relative_git_targets=relative_git_targets,
            _preexisting_relative_git_target_inodes=(
                tuple((k, v[0], v[1]) for k, v in sorted(baseline_rel_inodes.items()))
                if baseline_rel_inodes is not None
                else None
            ),
            _preexisting_bare_marker_inodes=(
                tuple((k, v[0], v[1]) for k, v in sorted(baseline_bare_inodes.items()))
                if baseline_bare_inodes is not None
                else None
            ),
        )
    except BaseException:
        try:
            ws_outer_bl = ws_baseline if ws_baseline is not None else ws_shared_baseline
            ws_outer_cb = (
                _make_baseline_quarantine_cb(
                    ws_lease.state_path, ws_real, case_insensitive=False, fallback_baseline=ws_outer_bl
                )
                if ws_lease is not None and ws_outer_bl is not None
                else None
            )
            for lease in stub_leases:
                with contextlib.suppress(BaseException):
                    if lease is ws_lease and ws_outer_cb is not None:
                        lease.release_and_cleanup(after_release_under_meta_lock=ws_outer_cb)
                    else:
                        lease.release_and_cleanup()
            if not stub_leases:
                for mp in sorted(ephemeral_mountpoints, key=lambda p: len(p.parts), reverse=True):
                    _remove_ephemeral_mountpoint_best_effort(mp)
        finally:
            for p in cleanup_paths:
                _remove_path_best_effort(p)
        raise


# ---------------------------------------------------------------------------
# Unified Host Probe & Sandbox Command Dispatch
# ---------------------------------------------------------------------------


def _probe_linux_bwrap() -> SandboxProbeResult:
    bwrap_bin = _locate_bwrap()
    if not bwrap_bin:
        return SandboxProbeResult(
            available=False,
            driver=SANDBOX_DRIVER_NONE,
            tier=SANDBOX_TIER_NONE,
            reason_code="bwrap_unavailable",
            detail="bubblewrap (bwrap) binary not found in PATH or /usr/bin/bwrap",
        )
    cmd: list[str] = [
        bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    for root_str in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
        if os.path.lexists(root_str):
            cmd.extend(["--ro-bind", root_str, root_str])
    if os.path.exists("/bin/true"):
        probe_exec = ["/bin/true"]
    elif os.path.exists("/usr/bin/true"):
        probe_exec = ["/usr/bin/true"]
    else:
        probe_exec = [str(Path(_realpath_str(Path(sys.executable)))), "-I", "-c", ""]
    cmd.extend(["--", *probe_exec])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return SandboxProbeResult(
            available=False,
            driver=SANDBOX_DRIVER_NONE,
            tier=SANDBOX_TIER_NONE,
            reason_code="bwrap_unavailable",
            detail=f"bwrap probe execution failed: {exc}",
        )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return SandboxProbeResult(
            available=False,
            driver=SANDBOX_DRIVER_NONE,
            tier=SANDBOX_TIER_NONE,
            reason_code="bwrap_unavailable",
            detail=f"bwrap user-namespace probe failed (exit {proc.returncode}): {err}",
        )
    return SandboxProbeResult(
        available=True,
        driver=SANDBOX_DRIVER_BWRAP,
        tier=SANDBOX_TIER_TIER2,
        reason_code=None,
        detail=f"bubblewrap verified at {bwrap_bin}",
    )


def _probe_macos_seatbelt() -> SandboxProbeResult:
    exec_bin = _locate_macos_sandbox_exec()
    if not exec_bin:
        return SandboxProbeResult(
            available=False,
            driver=SANDBOX_DRIVER_NONE,
            tier=SANDBOX_TIER_NONE,
            reason_code="sandbox_exec_unavailable",
            detail="macOS sandbox-exec binary not found",
        )
    smoke_profile = (
        '(version 1)(deny default)(import "system.sb")'
        "(allow process-exec)"
        '(allow file-read* (subpath "/usr/bin")(subpath "/usr/lib")(subpath "/System/Library"))'
    )
    try:
        proc = subprocess.run(
            [exec_bin, "-p", smoke_profile, "--", "/usr/bin/true"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return SandboxProbeResult(
            available=False,
            driver=SANDBOX_DRIVER_NONE,
            tier=SANDBOX_TIER_NONE,
            reason_code="sandbox_exec_unavailable",
            detail=f"sandbox-exec probe execution failed: {exc}",
        )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return SandboxProbeResult(
            available=False,
            driver=SANDBOX_DRIVER_NONE,
            tier=SANDBOX_TIER_NONE,
            reason_code="sandbox_exec_unavailable",
            detail=f"sandbox-exec probe failed (exit {proc.returncode}): {err}",
        )
    return SandboxProbeResult(
        available=True,
        driver=SANDBOX_DRIVER_SEATBELT,
        tier=SANDBOX_TIER_TIER2,
        reason_code=None,
        detail=f"sandbox-exec verified at {exec_bin}",
    )


def probe_sandbox_runtime(*, platform_override: str | None = None) -> SandboxProbeResult:
    """Probe whether a verified Tier 2 OS sandbox driver is available on this host."""
    platform_name = (platform_override or sys.platform).lower()
    if platform_name == "win32" or platform_name.startswith("win") or platform_name == "cygwin":
        return SandboxProbeResult(
            available=False,
            driver=SANDBOX_DRIVER_NONE,
            tier=SANDBOX_TIER_NONE,
            reason_code="sandbox_platform_unsupported",
            detail="Tier 2 OS sandbox is not supported on Windows",
        )
    if platform_name == "darwin":
        return _probe_macos_seatbelt()
    if platform_name.startswith("linux"):
        return _probe_linux_bwrap()
    return SandboxProbeResult(
        available=False,
        driver=SANDBOX_DRIVER_NONE,
        tier=SANDBOX_TIER_NONE,
        reason_code="sandbox_platform_unsupported",
        detail=f"Tier 2 OS sandbox is not supported on platform {platform_name!r}",
    )


def build_sandbox_command(
    spec: SandboxSpec,
    child_argv: Sequence[str],
    child_env: Mapping[str, str],
    *,
    platform_override: str | None = None,
    cwd: Path | None = None,
) -> PreparedSandboxCommand:
    """Compile and return a fail-closed Tier 2 OS sandbox command for the target platform."""
    platform_name = (platform_override or sys.platform).lower()
    if platform_name == "win32" or platform_name.startswith("win") or platform_name == "cygwin":
        raise SandboxRuntimeError(
            "containment_unavailable",
            "Tier 2 OS sandbox is not supported on Windows",
            reason_code="sandbox_platform_unsupported",
        )
    if platform_name == "darwin":
        probe = probe_sandbox_runtime(platform_override="darwin")
        if not probe.available:
            raise SandboxRuntimeError(
                "containment_unavailable",
                probe.detail or "macOS sandbox-exec is unavailable",
                reason_code=probe.reason_code or "sandbox_exec_unavailable",
            )
        return build_macos_sandbox_command(spec, child_argv, child_env, cwd=cwd)
    if platform_name.startswith("linux"):
        probe = probe_sandbox_runtime(platform_override="linux")
        if not probe.available:
            raise SandboxRuntimeError(
                "containment_unavailable",
                probe.detail or "Linux bubblewrap (bwrap) is unavailable",
                reason_code=probe.reason_code or "bwrap_unavailable",
            )
        return build_linux_bwrap_command(spec, child_argv, child_env, cwd=cwd)
    raise SandboxRuntimeError(
        "containment_unavailable",
        f"Tier 2 OS sandbox is not supported on platform {platform_name!r}",
        reason_code="sandbox_platform_unsupported",
    )
