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

from collections.abc import Mapping, Sequence
import contextlib
from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from typing import Any, Literal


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
        signal.signal(signal.SIGINT, _on_term)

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


@dataclass(frozen=True, slots=True)
class PreparedSandboxCommand:
    """Compiled OS sandbox command ready for subprocess execution."""

    argv: list[str]
    env_overrides: dict[str, str]
    cleanup_paths: tuple[Path, ...] = ()
    driver: str = ""
    seatbelt_profile_path: Path | None = None
    endpoints_dir: Path | None = None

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
    return os.path.realpath(os.fspath(path))


def _resolve_user_home(spec: SandboxSpec) -> Path:
    base = spec.user_home if spec.user_home is not None else Path.home()
    _validate_path_value(base, "user_home")
    return Path(_realpath_str(base))


def _is_path_equal_or_under(candidate: Path, ancestor: Path) -> bool:
    try:
        candidate.relative_to(ancestor)
        return True
    except ValueError:
        return False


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


def _validate_extra_ro_path_safe(
    candidate_real: Path,
    *,
    user_home_real: Path,
    csk_home_real: Path,
) -> None:
    """Refuse extra_ro_paths that would mount '/', host $HOME, csk_home, or credential trees."""
    if str(candidate_real) == "/" or candidate_real == user_home_real or candidate_real == csk_home_real:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"extra_ro_paths must not mount broad or sensitive root: {candidate_real}",
            reason_code="sandbox_spec_invalid",
        )
    # Refuse mounting any ancestor of user_home or csk_home (e.g., /home or /Users).
    if _is_path_equal_or_under(user_home_real, candidate_real) or _is_path_equal_or_under(
        csk_home_real, candidate_real
    ):
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"extra_ro_paths must not cover host home or curator home: {candidate_real}",
            reason_code="sandbox_spec_invalid",
        )
    # Refuse mounting any credential tree or sensitive curator subtree.
    for _, rel_parts, _ in _USER_CREDENTIAL_DENY_SPECS:
        cred_path = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, cred_path) or _is_path_equal_or_under(
            cred_path, candidate_real
        ):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"extra_ro_paths must not expose credential path: {candidate_real}",
                reason_code="sandbox_spec_invalid",
            )
    for _, rel_parts, _ in _CURATOR_SENSITIVE_SUBTREES:
        sub_path = csk_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, sub_path):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"extra_ro_paths must not expose curator state path: {candidate_real}",
                reason_code="sandbox_spec_invalid",
            )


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
    """Clean up temporary sandbox artifacts recorded in ``prepared.cleanup_paths``."""
    for p in prepared.cleanup_paths:
        _remove_path_best_effort(p)


def allocate_sandbox_endpoints_dir(csk_home: Path, session_tag: str) -> Path:
    """Create a private ``0700`` directory suitable for AF_UNIX endpoint sockets.

    Falls back to a short directory under ``tempfile.gettempdir()`` when the
    ``<csk_home>/run/sandbox-endpoints/<tag>`` path would leave insufficient room
    for ``<name>.sock`` within ``MAX_UDS_SOCKET_PATH_BYTES``.
    """
    safe_tag = re.sub(r"[^a-zA-Z0-9._-]", "_", session_tag)[:24] or "sess"
    preferred = csk_home / "run" / "sandbox-endpoints" / safe_tag
    sample_sock = preferred / ("x" * 24 + ".sock")
    if len(os.fsencode(os.fspath(sample_sock))) <= MAX_UDS_SOCKET_PATH_BYTES:
        preferred.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(preferred.parent, 0o700)
        preferred.mkdir(mode=0o700, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(preferred, 0o700)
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
                struct.calcsize("3i"),
            )
            peer_pid, peer_uid, peer_gid = struct.unpack("3i", raw)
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
            _cr_version, peer_uid = struct.unpack("II", raw[:8])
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
) -> tuple[list[str], list[str]]:
    """Collect deduplicated realpath lists of managed RO dirs and files for Seatbelt."""
    dir_seen: set[str] = set()
    dir_paths: list[str] = []
    for d in spec.home_managed_ro_dirs:
        rd = _realpath_str(d)
        if rd not in dir_seen:
            dir_seen.add(rd)
            dir_paths.append(rd)

    file_seen: set[str] = set()
    file_paths: list[str] = []
    for f in spec.home_managed_ro_files:
        rf = _realpath_str(f)
        if rf not in file_seen:
            file_seen.add(rf)
            file_paths.append(rf)

    # Always include baseline managed filenames under home_slot_data_rw so they
    # cannot be overwritten or created by the sandboxed process.
    for name in _BASELINE_MANAGED_RO_FILENAMES:
        rf = _realpath_str(home_rw_real / name)
        if rf not in file_seen:
            file_seen.add(rf)
            file_paths.append(rf)

    return dir_paths, file_paths


def compile_macos_seatbelt_profile(spec: SandboxSpec) -> tuple[str, dict[str, str]]:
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
         all ``home_managed_ro_dirs``, and all ``home_managed_ro_files``
     11. Post-RW workspace ``.git`` hardening (``WORKSPACE_GIT_DIR`` literal,
         ``WORKSPACE_GIT_HOOKS`` subpath, ``WORKSPACE_GIT_CONFIG`` literal)
     12. Post-RW explicit ``(deny file-read* file-write* ...)`` on all 12 user-home
         credential trees and sensitive curator state subtrees
     13. ``(deny network*)`` + mechanically generated rules for ``spec.allowed_endpoints``
    """
    _validate_spec(spec)

    ws_real = Path(_realpath_str(spec.workspace_rw))
    home_rw_real = Path(_realpath_str(spec.home_slot_data_rw))
    store_ro_real = Path(_realpath_str(spec.store_ro))
    session_ro_real = Path(_realpath_str(spec.session_dir_ro))
    tmp_rw_real = Path(_realpath_str(spec.tmp_rw))
    csk_home_real = Path(_realpath_str(spec.csk_home))
    user_home_real = _resolve_user_home(spec)

    params: dict[str, str] = {
        "WORKSPACE_RW": str(ws_real),
        "HOME_SLOT_DATA_RW": str(home_rw_real),
        "STORE_RO": str(store_ro_real),
        "SESSION_DIR_RO": str(session_ro_real),
        "TMP_RW": str(tmp_rw_real),
        "WORKSPACE_GIT_DIR": str(ws_real / ".git"),
        "WORKSPACE_GIT_HOOKS": str(ws_real / ".git" / "hooks"),
        "WORKSPACE_GIT_CONFIG": str(ws_real / ".git" / "config"),
        "DENY_CURATOR_STATE": str(csk_home_real),
    }

    managed_ro_dirs, managed_ro_files = _collect_macos_managed_ro_paths(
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

    extra_ro_entries: list[tuple[Literal["subpath", "literal"], str]] = []
    seen_extra: set[str] = set()
    for extra in spec.extra_ro_paths:
        extra_real = Path(_realpath_str(extra))
        _validate_extra_ro_path_safe(
            extra_real,
            user_home_real=user_home_real,
            csk_home_real=csk_home_real,
        )
        extra_str = str(extra_real)
        if extra_str in seen_extra:
            continue
        seen_extra.add(extra_str)
        idx = len(extra_ro_entries)
        if extra_real.exists() and extra_real.is_file():
            key = f"EXTRA_RO_FILE_{idx}"
            params[key] = extra_str
            extra_ro_entries.append(("literal", key))
        else:
            key = f"EXTRA_RO_DIR_{idx}"
            params[key] = extra_str
            extra_ro_entries.append(("subpath", key))

    for param_key, rel_parts, _kind in _USER_CREDENTIAL_DENY_SPECS:
        params[param_key] = str(user_home_real.joinpath(*rel_parts))

    for param_key, rel_parts, _kind in _CURATOR_SENSITIVE_SUBTREES:
        params[param_key] = str(csk_home_real.joinpath(*rel_parts))

    endpoint_rules: list[str] = []
    for idx, ep in enumerate(spec.allowed_endpoints):
        if ep.transport == "uds":
            sock_target = ep.uds_path if ep.uds_path is not None else ep.host_uds_path
            assert sock_target is not None
            key = f"EP_SOCK_{idx}"
            params[key] = _realpath_str(sock_target)
            endpoint_rules.append(
                f'(allow network-outbound (remote unix-socket (path-literal (param "{key}"))))'
            )
        else:
            assert ep.port is not None
            key = f"EP_PORT_{idx}"
            params[key] = str(ep.port)
            endpoint_rules.append(
                f'(allow network-outbound (remote ip (string-append "localhost:" (param "{key}"))))'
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
    for kind, key in extra_ro_entries:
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
            "; Post-RW write denies on store, session, and managed read-only home surfaces",
            "(deny file-write*",
            '    (subpath (param "STORE_RO"))',
            '    (subpath (param "SESSION_DIR_RO"))',
        ]
    )
    for key in managed_dir_keys:
        lines.append(f'    (subpath (param "{key}"))')
    for key in managed_file_keys:
        lines.append(f'    (literal (param "{key}"))')
    lines[-1] = lines[-1] + ")"

    lines.extend(
        [
            "",
            "; Post-RW workspace .git hardening",
            "(deny file-write*",
            '    (literal (param "WORKSPACE_GIT_DIR"))',
            '    (subpath (param "WORKSPACE_GIT_HOOKS"))',
            '    (literal (param "WORKSPACE_GIT_CONFIG")))',
            "",
            "; Post-RW explicit denies on host credential trees and sensitive curator state",
            "(deny file-read* file-write*",
        ]
    )
    for param_key, _rel_parts, kind in _USER_CREDENTIAL_DENY_SPECS:
        lines.append(f'    ({kind} (param "{param_key}"))')
    for param_key, _rel_parts, kind in _CURATOR_SENSITIVE_SUBTREES:
        lines.append(f'    ({kind} (param "{param_key}"))')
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

    return "\n".join(lines), params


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
) -> PreparedSandboxCommand:
    """Build a ``sandbox-exec`` command with a compiled ``0600`` profile file and ``-D`` params."""
    if not child_argv:
        raise SandboxRuntimeError(
            "sandbox_spec_invalid",
            "child_argv must not be empty",
            reason_code="sandbox_spec_invalid",
        )
    profile_text, params = compile_macos_seatbelt_profile(spec)

    profile_dir = Path(tempfile.mkdtemp(prefix="csk-seatbelt-"))
    with contextlib.suppress(OSError):
        os.chmod(profile_dir, 0o700)
    profile_path = profile_dir / "profile.sb"
    fd = os.open(profile_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(profile_text)
    except BaseException:
        _remove_path_best_effort(profile_dir)
        raise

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

    return PreparedSandboxCommand(
        argv=argv,
        env_overrides=env_overrides,
        cleanup_paths=(profile_dir,),
        driver=SANDBOX_DRIVER_SEATBELT,
        seatbelt_profile_path=profile_path,
        endpoints_dir=None,
    )


# ---------------------------------------------------------------------------
# Linux Bubblewrap (bwrap) Command Builder
# ---------------------------------------------------------------------------


def _locate_bwrap() -> str | None:
    found = shutil.which("bwrap")
    if found:
        return found
    if os.path.isfile("/usr/bin/bwrap") and os.access("/usr/bin/bwrap", os.X_OK):
        return "/usr/bin/bwrap"
    return None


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
    csk_home_real = Path(_realpath_str(spec.csk_home))
    user_home_real = _resolve_user_home(spec)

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

    cleanup_paths: list[Path] = []
    scratch_dir: Path | None = None

    def _ensure_scratch_dir() -> Path:
        nonlocal scratch_dir
        if scratch_dir is None:
            scratch_dir = Path(tempfile.mkdtemp(prefix="csk-bwrap-"))
            with contextlib.suppress(OSError):
                os.chmod(scratch_dir, 0o700)
            cleanup_paths.append(scratch_dir)
        return scratch_dir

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

        # 2. Isolated /tmp BEFORE session/workspace/store mounts so tmp_path-hosted
        # workspaces or stores mount cleanly on top of /tmp.
        argv.extend(["--tmpfs", "/tmp"])

        # 3. Extra RO toolchain paths (never host $HOME, /, or credential trees).
        seen_extra_ro: set[str] = set()
        for extra in spec.extra_ro_paths:
            extra_real = Path(_realpath_str(extra))
            _validate_extra_ro_path_safe(
                extra_real,
                user_home_real=user_home_real,
                csk_home_real=csk_home_real,
            )
            extra_str = str(extra_real)
            if (
                extra_str in seen_extra_ro
                or _is_under_any(extra_real, mounted_ro_roots)
                or not extra_real.exists()
            ):
                continue
            seen_extra_ro.add(extra_str)
            argv.extend(["--ro-bind", extra_str, extra_str])

        # 4. Read-only store and session directories.
        if store_ro_real.exists():
            argv.extend(["--ro-bind", str(store_ro_real), str(store_ro_real)])
        if session_ro_real.exists():
            argv.extend(["--ro-bind", str(session_ro_real), str(session_ro_real)])

        # 5. Writable workspace + .git mountpoint & hooks/config hardening.
        argv.extend(["--bind", str(ws_real), str(ws_real)])
        git_entry = ws_real / ".git"
        if os.path.islink(git_entry):
            raise SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"workspace .git must not be a symlink: {git_entry}",
                reason_code="sandbox_spec_invalid",
            )
        if git_entry.is_file():
            # Worktree pointer file: mount read-only, never expose parent .git RW.
            argv.extend(["--ro-bind", str(git_entry), str(git_entry)])
        elif git_entry.is_dir():
            # Pin .git as its own mountpoint so rename(".git", ...) fails with EBUSY
            # while git add/commit succeed.
            argv.extend(["--bind", str(git_entry), str(git_entry)])

            hooks_path = git_entry / "hooks"
            if os.path.islink(hooks_path):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"workspace .git/hooks must not be a symlink: {hooks_path}",
                    reason_code="sandbox_spec_invalid",
                )
            if hooks_path.is_dir():
                argv.extend(["--ro-bind", str(hooks_path), str(hooks_path)])
            elif hooks_path.exists():
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"workspace .git/hooks is not a directory: {hooks_path}",
                    reason_code="sandbox_spec_invalid",
                )
            else:
                empty_hooks = _ensure_scratch_dir() / "empty-hooks"
                empty_hooks.mkdir(mode=0o555, exist_ok=False)
                os.chmod(empty_hooks, 0o555)
                argv.extend(["--ro-bind", str(empty_hooks), str(hooks_path)])

            config_path = git_entry / "config"
            if os.path.islink(config_path):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"workspace .git/config must not be a symlink: {config_path}",
                    reason_code="sandbox_spec_invalid",
                )
            if config_path.is_file():
                argv.extend(["--ro-bind", str(config_path), str(config_path)])
            elif config_path.exists():
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"workspace .git/config is not a regular file: {config_path}",
                    reason_code="sandbox_spec_invalid",
                )

        # 6. Writable home_slot_data_rw followed by RO binds on managed dirs & files.
        argv.extend(["--bind", str(home_rw_real), str(home_rw_real)])

        mounted_managed_dirs: list[Path] = []
        seen_managed_dirs: set[str] = set()
        raw_managed_dirs = sorted(
            spec.home_managed_ro_dirs,
            key=lambda p: len(Path(_realpath_str(p)).parts),
        )
        for d in raw_managed_dirs:
            if os.path.islink(d):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"managed read-only directory must not be a symlink: {d}",
                    reason_code="sandbox_spec_invalid",
                )
            rd = Path(_realpath_str(d))
            rd_str = str(rd)
            if rd_str in seen_managed_dirs or not rd.exists():
                continue
            if not rd.is_dir():
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"managed read-only directory entry is not a directory: {rd}",
                    reason_code="sandbox_spec_invalid",
                )
            seen_managed_dirs.add(rd_str)
            mounted_managed_dirs.append(rd)
            argv.extend(["--ro-bind", rd_str, rd_str])

        candidate_ro_files: list[Path] = list(spec.home_managed_ro_files)
        for name in _BASELINE_MANAGED_RO_FILENAMES:
            baseline = home_rw_real / name
            if os.path.lexists(baseline) and not os.path.islink(baseline) and baseline.is_file():
                candidate_ro_files.append(baseline)

        seen_managed_files: set[str] = set()
        for f in candidate_ro_files:
            if os.path.islink(f):
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"managed read-only file must not be a symlink: {f}",
                    reason_code="sandbox_spec_invalid",
                )
            rf = Path(_realpath_str(f))
            rf_str = str(rf)
            if rf_str in seen_managed_files or not rf.exists():
                continue
            if _is_under_any(rf, mounted_managed_dirs):
                continue
            if not rf.is_file():
                raise SandboxRuntimeError(
                    "sandbox_spec_invalid",
                    f"managed read-only file entry is not a regular file: {rf}",
                    reason_code="sandbox_spec_invalid",
                )
            seen_managed_files.add(rf_str)
            argv.extend(["--ro-bind", rf_str, rf_str])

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

        # 8. If loopback forwarding is needed, ensure shim interpreter prefix is mounted RO.
        final_child_argv: list[str] = [str(a) for a in child_argv]
        if loopback_forwards:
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
                        )
                        seen_extra_ro.add(cand_str)
                        argv.extend(["--ro-bind", cand_str, cand_str])
            final_child_argv = [
                str(shim_python),
                "-I",
                "-c",
                _IN_NETNS_FORWARDER_SHIM,
                json.dumps(loopback_forwards, separators=(",", ":")),
                "--",
                *final_child_argv,
            ]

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
        )
    except BaseException:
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
    exec_bin = shutil.which("sandbox-exec")
    if not exec_bin and os.path.isfile(DEFAULT_MACOS_SANDBOX_EXEC) and os.access(
        DEFAULT_MACOS_SANDBOX_EXEC, os.X_OK
    ):
        exec_bin = DEFAULT_MACOS_SANDBOX_EXEC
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
        return build_macos_sandbox_command(spec, child_argv, child_env)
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
