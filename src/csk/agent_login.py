"""A trusted interactive vendor login owns its own terminal and token storage.

Supports both direct isolated vendor login and managed gateway ``--browser-proxy``
login using per-session authenticated ``:p2`` CLI CONNECT relay, bounded-TTL
child-tree PID-verified ``:p2b`` isolated Chromium browser proxy (POSIX opener
shims + supplemental URL watcher), and cross-platform ``--device-auth`` for
Codex CLI.
"""
from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Mapping, Sequence
import contextlib
import ctypes
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from typing import Any, Literal

from . import config, gateway_auth, gateway_config, gateway_connect, gateway_keychain, identifiers, model_backend
from .agent_env import _ownership, _profile, _settings, _state, home_lease, managed_home, resolve_environment
from .agent_profiles import load_profile
from .agent_profiles_store import ProfileError
from .agent_env_adapters import (
    ADAPTERS,
    HARNESS_ALIASES,
    credential_policy,
    file_metadata,
    login_readiness,
    resolve_harness_id,
)
from .agent_env_origin import origin
from .exit_codes import EXIT_USAGE, is_non_interactive
from .gateway_proxy import (
    GatewayProxyError,
    StaticTokenProvider,
    TokenProvider,
    _provider_is_revoked,
)

BrowserProxyStrategy = Literal["device_auth", "posix_opener_shim"]

LOGIN: dict[str, list[str]] = {
    "claude_code": ["auth", "login"],
    "codex_cli": ["login"],
    "opencode": ["auth", "login"],
    "muse": ["login"],
}

# In direct mode (without --browser-proxy / active gateway), OpenCode remains
# ambient-only and pi is unsupported because it provides no CLI login subcommand.
DIRECT_LOGIN_SUPPORTED: frozenset[str] = frozenset({"claude_code", "codex_cli", "muse"})

# Harnesses with a qualified cross-platform device-code login flow (no browser needed).
DEVICE_AUTH_LOGIN_ARGS: dict[str, list[str]] = {
    "codex_cli": ["login", "--device-auth"],
}

# Harnesses qualified for POSIX open/xdg-open + BROWSER opener shim -> isolated Chromium :p2b.
POSIX_OPENER_SHIM_HARNESSES: frozenset[str] = frozenset({"claude_code", "opencode"})

_CREDENTIAL_CONFLICTS: dict[str, frozenset[str]] = {
    "claude_code": frozenset({"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"}),
    "codex_cli": frozenset({"OPENAI_API_KEY", "CODEX_API_KEY"}),
    "opencode": frozenset({"OPENCODE_API_KEY"}),
    "pi": frozenset({"PI_API_KEY"}),
    "muse": frozenset({"MUSE_API_KEY"}),
}

_ALLOWED_BASE_ENV: frozenset[str] = frozenset(
    {
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TERM",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "TMPDIR",
        "SYSTEMROOT",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
    }
)

_ALLOWED_CHROMIUM_ENV: frozenset[str] = frozenset(
    {
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TERM",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "TMPDIR",
    }
)

_NETLINK_SOCK_DIAG = 4
_URL_SCAN_RE = re.compile(r"https://[^\s<>\"'()\[\]{}\\\x00-\x1f\x7f]+")
_TRAILING_URL_PUNCT = ".,;:!?"
_MAX_URL_LENGTH = 8192
_MAX_IPC_LINE_BYTES = 16_384

_DARWIN_CHROMIUM_APP_PATHS: tuple[str, ...] = (
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
)

_POSIX_CHROMIUM_BINARIES: tuple[str, ...] = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "brave-browser",
    "microsoft-edge",
)


# ---------------------------------------------------------------------------
# Qualified no-system-browser path matrix & platform :p2b probe
# ---------------------------------------------------------------------------


def _current_platform() -> str:
    """Return active platform identifier (indirected for cross-platform tests)."""
    return sys.platform.lower()


def _probe_p2b_platform_support(platform: str) -> bool:
    """Return True iff kernel child-tree PID socket inspection is usable on ``platform``."""
    plat = platform.lower()
    if plat.startswith("linux"):
        if not Path("/proc/self/fd").is_dir():
            return False
        af_netlink = getattr(socket, "AF_NETLINK", None)
        if af_netlink is not None:
            try:
                sock = socket.socket(af_netlink, socket.SOCK_DGRAM, _NETLINK_SOCK_DIAG)
                sock.close()
                return True
            except OSError:
                pass
        try:
            with Path("/proc/net/tcp").open("rb") as handle:
                handle.read(1)
            return True
        except OSError:
            return False
    if plat == "darwin":
        try:
            libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            for fn in ("proc_pidinfo", "proc_listchildpids", "proc_pidfdinfo"):
                if not hasattr(libproc, fn):
                    return False
            return True
        except OSError:
            return False
    return False


def qualify_browser_proxy_path(
    env_id: str,
    *,
    platform: str | None = None,
    p2b_supported: bool | None = None,
) -> BrowserProxyStrategy:
    """Return the qualified no-system-browser login strategy or fail closed.

    Checked strictly BEFORE spawning any harness or browser subprocess:
      - ``codex_cli``: ``device_auth`` across macOS, Linux, and Windows.
      - ``claude_code``, ``opencode`` on POSIX (``darwin`` / ``linux``):
        ``posix_opener_shim`` (requires available kernel ``:p2b`` child-tree PID lookup).
      - All other OS/harness pairs (e.g. non-device-auth harnesses on Windows,
        ``pi``, ``muse``, ``antigravity``, or unavailable ``:p2b`` peer lookup):
        refuse fail-closed with ``gateway_browser_proxy_unsupported``.
    """
    plat = (_current_platform() if platform is None else platform).lower()
    if env_id == "pi":
        raise ValueError(
            "gateway_browser_proxy_unsupported: pi does not provide a CLI login subcommand; "
            "authenticate pi interactively via its /login command or configure managed gateway API-key credentials"
        )
    if env_id in DEVICE_AUTH_LOGIN_ARGS:
        if plat == "darwin" or plat.startswith("linux") or plat == "win32":
            return "device_auth"
        raise ValueError("gateway_browser_proxy_unsupported")

    if env_id in POSIX_OPENER_SHIM_HARNESSES:
        if plat == "darwin" or plat.startswith("linux"):
            supported = _probe_p2b_platform_support(plat) if p2b_supported is None else bool(p2b_supported)
            if not supported:
                raise ValueError("gateway_browser_proxy_unsupported")
            return "posix_opener_shim"
        raise ValueError("gateway_browser_proxy_unsupported")

    raise ValueError("gateway_browser_proxy_unsupported")


# ---------------------------------------------------------------------------
# Executable & URL validation helpers
# ---------------------------------------------------------------------------


def _banned_executable_roots(root: Path, cfg: config.GlobalConfig) -> tuple[Path, Path, Path]:
    return (root.resolve(), cfg.skills_root.resolve(), Path.cwd().resolve())


def _check_trusted_executable(exe: Path, root: Path, cfg: config.GlobalConfig) -> Path:
    resolved = exe.resolve(strict=True)
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise ValueError("environment_executable_missing")
    banned = _banned_executable_roots(root, cfg)
    if any(resolved.is_relative_to(prefix) for prefix in banned) or ".agents" in resolved.parts:
        raise ValueError("environment_login_executable_untrusted")
    return resolved


def _resolve_trusted_executable(root: Path, cfg: config.GlobalConfig, executable_name: str) -> Path:
    path = shutil.which(executable_name)
    if not path:
        raise ValueError("environment_executable_missing")
    return _check_trusted_executable(Path(path), root, cfg)


def _resolve_chromium_executable(
    root: Path,
    cfg: config.GlobalConfig,
    *,
    explicit: str | Path | None = None,
    platform: str | None = None,
) -> Path:
    """Locate and trust-check an isolated Chromium-family binary before login launch."""
    plat = (_current_platform() if platform is None else platform).lower()
    if explicit is not None:
        cand = Path(explicit)
        if not cand.is_file() or not os.access(cand, os.X_OK):
            raise ValueError("gateway_browser_proxy_unsupported")
        resolved = cand.resolve(strict=True)
        banned = _banned_executable_roots(root, cfg)
        if any(resolved.is_relative_to(prefix) for prefix in banned) or ".agents" in resolved.parts:
            raise ValueError("environment_login_executable_untrusted")
        return resolved

    candidates: list[Path] = []
    if plat == "darwin":
        candidates.extend(Path(p) for p in _DARWIN_CHROMIUM_APP_PATHS)
    for name in _POSIX_CHROMIUM_BINARIES:
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))

    banned = _banned_executable_roots(root, cfg)
    for cand in candidates:
        if not cand.is_file() or not os.access(cand, os.X_OK):
            continue
        try:
            resolved = cand.resolve(strict=True)
        except OSError:
            continue
        if any(resolved.is_relative_to(prefix) for prefix in banned) or ".agents" in resolved.parts:
            continue
        return resolved

    raise ValueError("gateway_browser_proxy_unsupported")


def validate_login_browser_url(
    raw_url: str,
    *,
    blocked_hosts: Sequence[str] = (),
    login_allowed_hosts: Sequence[str] = (),
    internal_no_proxy_suffixes: Sequence[str] = (),
) -> str:
    """Validate an OAuth URL handed to the isolated Chromium launcher.

    Enforces ``https://`` scheme only (preventing flag injection and local file /
    javascript / chrome URL smuggling), bounded length, no control chars, no userinfo,
    strict ASCII LDH DNS authority with port ``None`` or ``443``, unconditional refusal
    of IP/numeric literals, ``localhost`` / ``*.localhost``, suffix-equivalent
    ``internal_no_proxy_suffixes``, and canonical inference hosts. Fails closed with
    ``gateway_login_host_not_allowed`` whenever ``login_allowed_hosts`` is empty or
    does not admit the host (or ``gateway_host_blocked`` if blocked).
    """
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or len(raw_url) > _MAX_URL_LENGTH
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw_url)
    ):
        raise ValueError("gateway_browser_url_invalid")
    try:
        parsed = urllib.parse.urlsplit(raw_url)
    except ValueError as exc:
        raise ValueError("gateway_browser_url_invalid") from exc
    if (
        parsed.scheme.lower() != "https"
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("gateway_browser_url_invalid")
    if "\\" in parsed.netloc or "@" in parsed.netloc or not parsed.netloc.isascii():
        raise ValueError("gateway_browser_url_invalid")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("gateway_browser_url_invalid") from exc
    if port not in (None, 443):
        raise ValueError("gateway_browser_url_invalid")
    if ":" in parsed.netloc:
        _, _, port_text = parsed.netloc.rpartition(":")
        if port_text != "443":
            raise ValueError("gateway_browser_url_invalid")
    raw_host = parsed.hostname
    if raw_host.endswith(".") or not gateway_config.is_valid_ascii_dns_hostname(raw_host):
        raise ValueError("gateway_browser_url_invalid")
    host = raw_host.lower()
    if not host:
        raise ValueError("gateway_browser_url_invalid")
    if gateway_config._is_ip_or_numeric_host(host):
        raise ValueError("gateway_browser_url_invalid")
    if host == "localhost" or host.endswith(".localhost"):
        raise ValueError("gateway_browser_url_invalid")
    if internal_no_proxy_suffixes and gateway_config.host_matches_no_proxy_suffixes(host, internal_no_proxy_suffixes):
        raise ValueError("gateway_browser_url_invalid")
    if gateway_connect.is_canonical_inference_host(host):
        raise ValueError("gateway_host_blocked")
    if not login_allowed_hosts:
        if blocked_hosts and gateway_connect.host_matches_any(host, blocked_hosts):
            raise ValueError("gateway_host_blocked")
        raise ValueError("gateway_login_host_not_allowed")
    if any(label.startswith("xn--") for label in host.split(".")):
        exact_allowed = {
            entry.strip().lower()
            for entry in login_allowed_hosts
            if isinstance(entry, str)
            and entry.strip()
            and not entry.strip().startswith((".", "*"))
            and "*" not in entry
        }
        if host in exact_allowed:
            return raw_url
        if blocked_hosts and gateway_connect.host_matches_any(host, blocked_hosts):
            raise ValueError("gateway_host_blocked")
        raise ValueError("gateway_login_host_not_allowed")
    if gateway_connect.is_login_phase_host_admitted(host, login_allowed_hosts):
        return raw_url
    if blocked_hosts and gateway_connect.host_matches_any(host, blocked_hosts):
        raise ValueError("gateway_host_blocked")
    raise ValueError("gateway_login_host_not_allowed")


def build_chromium_proxy_bypass_list(internal_no_proxy_suffixes: Sequence[str] = ()) -> str:
    """Build Chromium ``--proxy-bypass-list`` preserving local OAuth callbacks."""
    entries: list[str] = ["127.0.0.1", "localhost", "[::1]"]
    for idx, suffix in enumerate(internal_no_proxy_suffixes):
        validated = gateway_config.validate_psl_host_rule(
            suffix,
            context=f"internal_no_proxy_suffixes[{idx}]",
            allow_wildcard_star=False,
        )
        if validated not in entries:
            entries.append(validated)
    return ";".join(entries)


# ---------------------------------------------------------------------------
# :p2b Chromium PID-tree registry, isolated browser launcher, & opener IPC
# ---------------------------------------------------------------------------


class BrowserPidRegistry:
    """Thread-safe registry of isolated Chromium root PIDs authorized on ``:p2b``.

    Holding ``registry.lock`` across ``subprocess.Popen`` + ``register_locked``
    eliminates any race between browser startup and its first ``:p2b`` CONNECT.
    """

    def __init__(self, *, custom_verifier: gateway_connect.PeerVerifier | None = None) -> None:
        self._lock = threading.Lock()
        self._pids: set[int] = set()
        self._custom_verifier = custom_verifier

    @property
    def lock(self) -> threading.Lock:
        return self._lock

    def register_locked(self, pid: int) -> None:
        if pid > 0:
            self._pids.add(pid)

    def register(self, pid: int) -> None:
        with self._lock:
            self.register_locked(pid)

    def clear(self) -> None:
        with self._lock:
            self._pids.clear()

    def active_pids(self) -> tuple[int, ...]:
        with self._lock:
            return tuple(sorted(self._pids))

    def verify_peer(self, peer_port: int, local_port: int) -> bool:
        with self._lock:
            pids = tuple(self._pids)
        if not pids:
            return False
        if self._custom_verifier is not None:
            return self._custom_verifier(peer_port, local_port)
        for pid in pids:
            if gateway_connect.verify_peer_in_child_tree(peer_port, local_port, pid):
                return True
        return False


class IsolatedBrowserLauncher:
    """Spawns isolated Chromium instances pinned strictly to ``:p2b`` (zero argv secrets)."""

    def __init__(
        self,
        *,
        chromium_exe: Path,
        p2b_port: int,
        user_data_dir: Path,
        proxy_bypass_list: str,
        pid_registry: BrowserPidRegistry,
        blocked_hosts: Sequence[str] = (),
        login_allowed_hosts: Sequence[str] = (),
        internal_no_proxy_suffixes: Sequence[str] = (),
        combined_ca_path: Path | None = None,
        base_env: Mapping[str, str] | None = None,
    ) -> None:
        self.chromium_exe = chromium_exe
        self.p2b_port = p2b_port
        self.user_data_dir = user_data_dir
        self.proxy_bypass_list = proxy_bypass_list
        self.pid_registry = pid_registry
        self.blocked_hosts = tuple(blocked_hosts)
        self.login_allowed_hosts = tuple(login_allowed_hosts)
        self.internal_no_proxy_suffixes = tuple(internal_no_proxy_suffixes)
        self.combined_ca_path = combined_ca_path
        self._base_env = dict(os.environ if base_env is None else base_env)

        self._lock = threading.Lock()
        self._closed = False
        self._seen_urls: set[str] = set()
        self._launched_argvs: list[list[str]] = []
        self._processes: list[subprocess.Popen[bytes]] = []

    @property
    def launched_argvs(self) -> list[list[str]]:
        with self._lock:
            return [list(a) for a in self._launched_argvs]

    def build_chromium_argv(self, url: str) -> list[str]:
        validated = validate_login_browser_url(
            url,
            blocked_hosts=self.blocked_hosts,
            login_allowed_hosts=self.login_allowed_hosts,
            internal_no_proxy_suffixes=self.internal_no_proxy_suffixes,
        )
        proxy_arg = f"--proxy-server=http://127.0.0.1:{self.p2b_port}"
        return [
            str(self.chromium_exe),
            proxy_arg,
            f"--proxy-bypass-list={self.proxy_bypass_list}",
            f"--user-data-dir={self.user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--",
            validated,
        ]

    def _build_chromium_env(self) -> dict[str, str]:
        env = {k: self._base_env[k] for k in _ALLOWED_CHROMIUM_ENV if k in self._base_env}
        env["PATH"] = os.defpath
        if self.combined_ca_path is not None:
            env["SSL_CERT_FILE"] = str(self.combined_ca_path)
        return env

    def open_url(self, url: str) -> bool:
        validated = validate_login_browser_url(
            url,
            blocked_hosts=self.blocked_hosts,
            login_allowed_hosts=self.login_allowed_hosts,
            internal_no_proxy_suffixes=self.internal_no_proxy_suffixes,
        )
        with self._lock:
            if self._closed:
                return False
            if validated in self._seen_urls:
                return True
            argv = self.build_chromium_argv(validated)
            env = self._build_chromium_env()
            # Hold pid_registry.lock across spawn+register so :p2b admits the very first socket.
            with self.pid_registry.lock:
                proc = subprocess.Popen(
                    argv,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                )
                self.pid_registry.register_locked(proc.pid)
            self._seen_urls.add(validated)
            self._launched_argvs.append(argv)
            self._processes.append(proc)
            return True

    def close(self) -> None:
        with self._lock:
            self._closed = True
            procs = list(self._processes)
            self._processes.clear()
        self.pid_registry.clear()
        for proc in procs:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
        for proc in procs:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=1.5)


class _OpenerIpcServer:
    """Per-session authenticated loopback IPC receiving URLs from POSIX opener shims."""

    def __init__(self, on_url: Callable[[str], bool]) -> None:
        self._on_url = on_url
        self._nonce = secrets.token_hex(32)
        self._stop_event = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.25)
        self._port = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(
            target=self._serve_loop,
            name="csk-login-opener-ipc",
            daemon=True,
        )
        self._thread.start()

    @property
    def port(self) -> int:
        return self._port

    @property
    def nonce(self) -> str:
        return self._nonce

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not addr or addr[0] != "127.0.0.1":
                with contextlib.suppress(OSError):
                    conn.close()
                continue
            self._handle_client(conn)

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            buf = bytearray()
            while len(buf) < _MAX_IPC_LINE_BYTES:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in buf:
                    break
            raw_line = bytes(buf).split(b"\n", 1)[0]
            payload = json.loads(raw_line.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("invalid_payload")
            token = payload.get("token")
            url = payload.get("url")
            if not isinstance(token, str) or not hmac.compare_digest(token, self._nonce):
                resp: dict[str, Any] = {"ok": False, "error": "unauthorized"}
            elif not isinstance(url, str):
                resp = {"ok": False, "error": "invalid_url"}
            else:
                try:
                    ok = self._on_url(url)
                    resp = {"ok": bool(ok)}
                except ValueError as exc:
                    resp = {"ok": False, "error": str(exc)}
            conn.sendall((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
        except Exception:
            with contextlib.suppress(OSError):
                conn.sendall(b'{"ok":false,"error":"bad_request"}\n')
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def close(self) -> None:
        self._stop_event.set()
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=3.0)


def install_posix_opener_shims(
    opener_dir: Path,
    *,
    ipc_port: int,
    ipc_nonce: str,
    platform: str,
) -> Path:
    """Create a ``0700`` POSIX opener shim directory (``open`` or ``xdg-open``).

    The generated shim never executes any system browser or ``/usr/bin/open`` /
    ``/usr/bin/xdg-open``; it sends the extracted OAuth URL over loopback IPC to
    Core's isolated Chromium launcher.
    """
    opener_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(opener_dir, 0o700)

    shim_py = opener_dir / "_opener_shim.py"
    shim_py_code = f"""from __future__ import annotations
import json
import socket
import sys

IPC_PORT = {int(ipc_port)}
IPC_NONCE = {ipc_nonce!r}


def _extract_url(argv: list[str]) -> str | None:
    skip_next = False
    after_sep = False
    for arg in argv:
        if skip_next:
            skip_next = False
            continue
        if not after_sep:
            if arg in ("-a", "-b", "--args"):
                skip_next = True
                continue
            if arg == "--":
                after_sep = True
                continue
        if arg.startswith(("https://", "http://")):
            return arg
    return None


def main() -> int:
    url = _extract_url(sys.argv[1:])
    if not url:
        return 1
    try:
        with socket.create_connection(("127.0.0.1", IPC_PORT), timeout=10.0) as sock:
            payload = json.dumps({{"token": IPC_NONCE, "url": url}}, separators=(",", ":")) + "\\n"
            sock.sendall(payload.encode("utf-8"))
            data = b""
            while b"\\n" not in data and len(data) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                data += chunk
            reply = json.loads(data.split(b"\\n", 1)[0].decode("utf-8"))
            return 0 if reply.get("ok") else 1
    except Exception:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
"""
    shim_py.write_text(shim_py_code, encoding="utf-8")
    os.chmod(shim_py, 0o700)

    shim_name = "open" if platform.lower() == "darwin" else "xdg-open"
    shim_path = opener_dir / shim_name
    wrapper = f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -I {shlex.quote(str(shim_py))} \"$@\"\n"
    shim_path.write_text(wrapper, encoding="utf-8")
    os.chmod(shim_path, 0o700)
    return shim_path


class SupplementalUrlWatcher:
    """Watches login child output for ``login_allowed_hosts`` OAuth URLs."""

    def __init__(
        self,
        *,
        login_allowed_hosts: Sequence[str],
        blocked_hosts: Sequence[str],
        on_url: Callable[[str], bool],
        internal_no_proxy_suffixes: Sequence[str] = (),
    ) -> None:
        self._allowed = tuple(login_allowed_hosts)
        self._blocked = tuple(blocked_hosts)
        self._internal_no_proxy = tuple(internal_no_proxy_suffixes)
        self._on_url = on_url
        self._pending = ""
        self._seen: set[str] = set()

    def _scan_text(self, text: str) -> None:
        if not self._allowed:
            return
        for match in _URL_SCAN_RE.finditer(text):
            raw = match.group(0).rstrip(_TRAILING_URL_PUNCT)
            if not raw or raw in self._seen:
                continue
            try:
                validated = validate_login_browser_url(
                    raw,
                    blocked_hosts=self._blocked,
                    login_allowed_hosts=self._allowed,
                    internal_no_proxy_suffixes=self._internal_no_proxy,
                )
            except ValueError:
                continue
            self._seen.add(validated)
            with contextlib.suppress(ValueError, OSError):
                self._on_url(validated)

    def feed(self, chunk: str) -> None:
        if not chunk:
            return
        combined = self._pending + chunk
        lines = combined.splitlines(keepends=True)
        if lines and not lines[-1].endswith(("\n", "\r")):
            self._pending = lines.pop()
            if len(self._pending) > 16_384:
                self._scan_text(self._pending)
                self._pending = ""
        else:
            self._pending = ""
        for line in lines:
            self._scan_text(line)

    def flush(self) -> None:
        if self._pending:
            self._scan_text(self._pending)
            self._pending = ""


def _write_stream_bytes(stream: Any, data: bytes) -> None:
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        with contextlib.suppress(OSError):
            buf.write(data)
            buf.flush()
    else:
        with contextlib.suppress(OSError):
            stream.write(data.decode("utf-8", errors="replace"))
            stream.flush()


def _disable_onlcr(fd: int) -> None:
    if sys.platform == "win32":
        return
    with contextlib.suppress(ImportError, OSError):
        import termios
        attrs = termios.tcgetattr(fd)
        attrs[1] &= ~termios.ONLCR
        termios.tcsetattr(fd, termios.TCSANOW, attrs)


def _run_posix_child_with_url_watcher(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    pass_fds: tuple[int, ...],
    watcher_out: SupplementalUrlWatcher,
    watcher_err: SupplementalUrlWatcher,
) -> int:
    """Run login child on POSIX preserving TTY semantics while watching stdout/stderr for OAuth URLs."""
    if sys.platform == "win32":
        res = subprocess.run(argv, cwd=cwd, env=env, pass_fds=pass_fds)
        return res.returncode
    try:
        import pty
        master_out, slave_out = pty.openpty()
        try:
            master_err, slave_err = pty.openpty()
        except OSError:
            os.close(master_out)
            os.close(slave_out)
            raise
    except (ImportError, OSError):
        res = subprocess.run(argv, cwd=cwd, env=env, pass_fds=pass_fds)
        return res.returncode

    _disable_onlcr(slave_out)
    _disable_onlcr(slave_err)

    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdout=slave_out,
            stderr=slave_err,
            pass_fds=pass_fds,
        )
    except BaseException:
        for fd in (slave_out, master_out, slave_err, master_err):
            with contextlib.suppress(OSError):
                os.close(fd)
        raise

    os.close(slave_out)
    os.close(slave_err)
    open_fds: dict[int, tuple[Any, SupplementalUrlWatcher]] = {
        master_out: (sys.stdout, watcher_out),
        master_err: (sys.stderr, watcher_err),
    }

    def _drain_fd(fd: int) -> bool:
        try:
            data = os.read(fd, 4096)
        except OSError:
            return False
        if not data:
            return False
        stream, watcher = open_fds[fd]
        _write_stream_bytes(stream, data)
        watcher.feed(data.decode("utf-8", errors="replace"))
        return True

    try:
        while open_fds:
            ready, _, _ = select.select(list(open_fds), [], [], 0.1)
            if ready:
                for fd in ready:
                    if not _drain_fd(fd):
                        open_fds.pop(fd, None)
            elif proc.poll() is not None:
                # Child exited; drain any remaining buffered PTY output non-blockingly.
                while open_fds:
                    r2, _, _ = select.select(list(open_fds), [], [], 0.05)
                    if not r2:
                        break
                    for fd in r2:
                        if not _drain_fd(fd):
                            open_fds.pop(fd, None)
                break
        watcher_out.flush()
        watcher_err.flush()
        return proc.wait()
    finally:
        for fd in (master_out, master_err):
            with contextlib.suppress(OSError):
                os.close(fd)
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()
            with contextlib.suppress(Exception):
                proc.wait(timeout=2.0)


# ---------------------------------------------------------------------------
# Background asyncio gateway bridge (:p2 + optional :p2b)
# ---------------------------------------------------------------------------


class _LoginGatewayBridge:
    """Manages per-session ``:p2`` and optional ``:p2b`` listeners in a background thread."""

    def __init__(
        self,
        *,
        root: Path,
        cfg: config.GlobalConfig,
        gateway: gateway_config.GatewayProfile,
        strategy: BrowserProxyStrategy,
        captured_proxy: str | None,
        token_provider: TokenProvider | None = None,
        peer_verifier: gateway_connect.PeerVerifier | None = None,
        dns_resolver: gateway_connect.DnsResolver | None = None,
        p2b_ttl_seconds: float | None = None,
    ) -> None:
        assert gateway.connect_relay is not None
        self._root = root
        self._cfg = cfg
        self._gateway = gateway
        self._relay = gateway.connect_relay
        self._strategy = strategy
        self._captured_proxy = captured_proxy
        self._injected_token_provider = token_provider
        self._dns_resolver = dns_resolver
        self._p2b_ttl_seconds = p2b_ttl_seconds
        self.pid_registry = BrowserPidRegistry(custom_verifier=peer_verifier)

        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._token_provider: TokenProvider | None = None
        self._owns_token_watcher = False
        self._p2_server: gateway_connect.ConnectRelayServer | None = None
        self._p2b_server: gateway_connect.BrowserLoginConnectServer | None = None
        self._p2_port = 0
        self._p2_cap = ""
        self._p2_proxy_url = ""
        self._p2b_port: int | None = None
        self._p2b_proxy_url: str | None = None
        self._closed = False

    @property
    def p2_port(self) -> int:
        return self._p2_port

    @property
    def p2_capability(self) -> str:
        return self._p2_cap

    @property
    def p2_proxy_url(self) -> str:
        return self._p2_proxy_url

    @property
    def p2b_port(self) -> int | None:
        return self._p2b_port

    @property
    def p2b_proxy_url(self) -> str | None:
        return self._p2b_proxy_url

    def start(self) -> None:
        ready_event = threading.Event()
        startup_error: list[BaseException] = []

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                loop.run_until_complete(self._async_start())
            except BaseException as exc:
                startup_error.append(exc)
                ready_event.set()
                with contextlib.suppress(Exception):
                    loop.run_until_complete(self._async_stop())
                loop.close()
                return
            ready_event.set()
            try:
                loop.run_forever()
            finally:
                with contextlib.suppress(Exception):
                    loop.run_until_complete(self._async_stop())
                loop.close()

        self._thread = threading.Thread(
            target=_runner,
            name="csk-login-gateway-loop",
            daemon=True,
        )
        self._thread.start()
        ready_event.wait()
        if startup_error:
            self._thread.join(timeout=3.0)
            raise startup_error[0]

    async def _async_start(self) -> None:
        store = gateway_keychain.GatewayCredentialStore(self._root, posture=self._cfg.security_posture)
        epoch_file = store.epoch_path(self._gateway.id)
        if self._injected_token_provider is not None:
            self._token_provider = self._injected_token_provider
        elif self._gateway.auth.mode == "none":
            self._token_provider = StaticTokenProvider(
                "",
                epoch_file=epoch_file,
                allow_empty=True,
            )
        else:
            manager = gateway_auth.GatewayTokenManager(
                self._root,
                self._gateway,
                store=store,
                posture=self._cfg.security_posture,
                proxy_url=self._captured_proxy,
            )
            self._owns_token_watcher = True
            self._token_provider = manager

        # Verify revocation and acquire an initial valid access token BEFORE binding
        # :p2/:p2b listeners or launching any harness/browser so missing or revoked
        # gateway sessions fail closed upfront (`gateway_login_required` / `gateway_session_revoked`).
        acheck_revoked = getattr(self._token_provider, "acheck_revoked", None)
        if callable(acheck_revoked):
            if await acheck_revoked():
                raise gateway_auth.GatewayAuthError(
                    "gateway_session_revoked",
                    f"gateway {self._gateway.id!r} session has been revoked",
                )
        elif _provider_is_revoked(self._token_provider):
            raise gateway_auth.GatewayAuthError(
                "gateway_session_revoked",
                f"gateway {self._gateway.id!r} session has been revoked",
            )
        if self._gateway.auth.mode != "none":
            try:
                token = await self._token_provider.get_access_token()
            except (
                gateway_auth.GatewayAuthError,
                gateway_keychain.GatewayKeychainError,
                GatewayProxyError,
            ) as exc:
                if exc.code in {
                    "gateway_not_authenticated",
                    "gateway_token_unavailable",
                    "gateway_token_expired",
                    "gateway_refresh_failed",
                }:
                    raise gateway_auth.GatewayAuthError(
                        "gateway_login_required",
                        f"gateway {self._gateway.id!r} requires login: {exc}",
                    ) from exc
                raise
            if not isinstance(token, str) or not token:
                raise gateway_auth.GatewayAuthError(
                    "gateway_login_required",
                    f"gateway {self._gateway.id!r} requires login",
                )
        if self._owns_token_watcher and isinstance(
            self._token_provider, gateway_auth.GatewayTokenManager
        ):
            self._token_provider.start_revocation_watcher()

        broker_cfg = gateway_connect.ConnectBrokerConfig(
            broker_url=self._relay.broker_url,
            auth_username=self._relay.auth_username,
            zone_header=self._relay.zone_header,
            expected_zone=self._relay.zone_value,
            require_zone_echo=self._relay.require_zone_echo,
            ca_bundle_path=self._gateway.ca_bundle_path,
        )
        # During login, :p2 evaluates login_allowed_hosts[] explicitly ahead of
        # wildcard blocked_hosts[] while refusing canonical inference hosts, and
        # keeps run_allowed_hosts[] (token refresh/exchange) and non-login blocked_hosts[] intact.
        p2_cfg = gateway_connect.ConnectRelayConfig(
            broker=broker_cfg,
            blocked_hosts=self._relay.blocked_hosts,
            run_allowed_hosts=self._relay.run_allowed_hosts,
            login_allowed_hosts=self._relay.login_allowed_hosts,
            gui_connect_allowed_hosts=self._relay.gui_connect_allowed_hosts,
            unlisted_hosts=self._relay.effective_unlisted_hosts(posture=self._cfg.security_posture),
            auth_mode="capability",
            captured_proxy=self._captured_proxy,
            ca_bundle_path=self._gateway.ca_bundle_path,
            epoch_file=epoch_file,
            dns_resolver=self._dns_resolver,
        )
        self._p2_server = gateway_connect.ConnectRelayServer(p2_cfg, self._token_provider)
        await self._p2_server.start()
        self._p2_port = self._p2_server.port
        self._p2_cap = self._p2_server.capability
        self._p2_proxy_url = self._p2_server.proxy_url

        if self._strategy == "posix_opener_shim":
            ttl = (
                float(self._p2b_ttl_seconds)
                if self._p2b_ttl_seconds is not None
                else float(self._relay.login_window_ttl_seconds)
            )
            # :p2b shares the exact same unified login-phase evaluation as
            # BrowserLoginConnectConfig.from_gateway_profile() (no rule stripping).
            p2b_cfg = gateway_connect.BrowserLoginConnectConfig(
                root_pid=0,
                login_allowed_hosts=self._relay.login_allowed_hosts,
                broker=broker_cfg,
                blocked_hosts=self._relay.blocked_hosts,
                captured_proxy=self._captured_proxy,
                ttl_seconds=ttl,
                epoch_file=epoch_file,
                peer_verifier=self.pid_registry.verify_peer,
            )
            self._p2b_server = gateway_connect.BrowserLoginConnectServer(p2b_cfg, self._token_provider)
            await self._p2b_server.start()
            self._p2b_port = self._p2b_server.port
            self._p2b_proxy_url = self._p2b_server.proxy_url

    async def _async_stop(self) -> None:
        if self._p2b_server is not None:
            with contextlib.suppress(Exception):
                await self._p2b_server.stop()
            self._p2b_server = None
        if self._p2_server is not None:
            with contextlib.suppress(Exception):
                await self._p2_server.stop()
            self._p2_server = None
        if self._owns_token_watcher and self._token_provider is not None:
            stop_watcher = getattr(self._token_provider, "stop_revocation_watcher", None)
            if callable(stop_watcher):
                with contextlib.suppress(Exception):
                    await stop_watcher()
            if isinstance(self._token_provider, gateway_auth.GatewayTokenManager):
                self._token_provider._cached_secret = None
            self._owns_token_watcher = False
        elif self._injected_token_provider is None and isinstance(
            self._token_provider, StaticTokenProvider
        ):
            self._token_provider.set_token("")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.pid_registry.clear()
        loop = self._loop
        thread = self._thread
        if loop is not None and loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._async_stop(), loop)
            with contextlib.suppress(Exception):
                fut.result(timeout=5.0)
            with contextlib.suppress(Exception):
                loop.call_soon_threadsafe(loop.stop)
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# OpenCode isolated XDG_DATA_HOME & readiness helpers
# ---------------------------------------------------------------------------


def _prepare_opencode_xdg_data_home(root: Path, profile_name: str) -> Path:
    """Prepare the per-profile isolated ``XDG_DATA_HOME`` shared with ``model_backend``.

    Uses ``<csk_home>/environments/ownership/<profile>/opencode/xdg-data`` so
    ``csk env login opencode --browser-proxy`` writes ``opencode/auth.json`` to
    the exact isolated directory mounted by ``csk run opencode --gateway``.
    """
    isolated_dir = _state(root, profile_name, "opencode") / "xdg-data"
    return model_backend.isolate_opencode_xdg_data_home(isolated_dir, raw_env=os.environ)


def _file_login_readiness(path: Path, *, source: str, store_selection: str = "native") -> dict[str, Any]:
    detail = {
        "source": source,
        "store": store_selection,
        "backend": "file",
        "session": "caller",
        "reason": "unqualified-backend",
    }
    login_state = "unknown"
    try:
        meta = file_metadata(path)
        if meta is None:
            login_state, detail["reason"] = "absent", "candidate-absent"
        elif not stat.S_ISREG(meta.st_mode):
            detail["reason"] = "untrusted-home"
        elif sys.platform != "win32" and os.name == "posix" and (meta.st_uid != os.geteuid() or meta.st_mode & 0o077):
            detail["reason"] = "untrusted-home"
        elif meta.st_size == 0:
            detail["reason"] = "empty-file"
        else:
            login_state, detail["reason"] = "present", "candidate-present"
    except OSError:
        detail["reason"] = "metadata-unavailable"
    return {"login": login_state, "login_detail": detail}


# ---------------------------------------------------------------------------
# Main login entrypoint & CLI registration
# ---------------------------------------------------------------------------


def login(
    root: Path,
    env_id: str,
    profile: str | None = None,
    *,
    non_interactive: bool = False,
    browser_proxy: bool = False,
    gateway: str | None = None,
    token_provider: TokenProvider | None = None,
    browser_executable: str | Path | None = None,
    peer_verifier: gateway_connect.PeerVerifier | None = None,
    dns_resolver: gateway_connect.DnsResolver | None = None,
    p2b_ttl_seconds: float | None = None,
) -> int:
    if non_interactive or is_non_interactive(
        stdin=sys.stdin,
        stdout=sys.stdout,
        require_stderr_tty=bool(browser_proxy),
    ):
        print("environment_login_interactive_required", file=sys.stderr)
        return EXIT_USAGE

    env_id = resolve_harness_id(env_id)

    cfg_path = config.config_path()
    resolved_cfg_path = cfg_path if cfg_path.parent == root else root / "config.json"
    cfg = config.load_config(resolved_cfg_path, quiet=True)

    policy = cfg.agent_policy()
    effective_profile: str | None = profile
    if effective_profile is None:
        raw_scoped = policy.get("scoped_current", {}).get(env_id)
        raw_current = policy.get("current_profile")
        if isinstance(raw_scoped, str) and raw_scoped:
            effective_profile = raw_scoped
        elif isinstance(raw_current, str) and raw_current:
            effective_profile = raw_current

    profile_settings: dict[str, Any] = {}
    if effective_profile and identifiers.is_valid_identifier(effective_profile):
        with contextlib.suppress(ProfileError):
            profile_settings = load_profile(root, effective_profile, env_id)
    from . import agent_config
    raw_profile_gw = profile_settings.get("gateway") or agent_config.lookup_profile_map(
        cfg.network.gateway_bindings, effective_profile
    )
    profile_gateway = raw_profile_gw if isinstance(raw_profile_gw, str) and raw_profile_gw else None
    profile_gateway_mode = (
        profile_settings.get("gateway_mode")
        if isinstance(profile_settings.get("gateway_mode"), str)
        else None
    )

    sys_route_floor = getattr(cfg.network, "system_route_floor", None)
    if sys_route_floor in {"gateway", "proxy"} and (
        gateway == "direct" or profile_gateway == "direct"
    ):
        raise gateway_config.GatewayConfigError(
            "policy_widening_forbidden",
            "direct route violates system policy network.route floor",
        )
    route = gateway_config.resolve_network_route(
        cfg,
        profile_gateway=profile_gateway,
        cli_gateway=gateway,
    )
    if profile_gateway_mode == "required" and (
        route.route not in {"gateway", "proxy"} or route.gateway is None or route.gateway_id in (None, "", "direct")
    ):
        raise gateway_config.GatewayConfigError(
            "gateway_slot_unbound",
            f"profile {effective_profile!r} requires a bound gateway (gateway_mode='required')",
        )
    gateway_mode = bool(browser_proxy) or route.route in {"gateway", "proxy"}

    if not gateway_mode:
        return _direct_login(root, cfg, env_id, profile)

    if is_non_interactive(
        stdin=sys.stdin,
        stdout=sys.stdout,
        stderr=sys.stderr,
        require_stderr_tty=True,
    ):
        print("environment_login_interactive_required", file=sys.stderr)
        return EXIT_USAGE

    return _gateway_login(
        root,
        cfg,
        route,
        env_id,
        profile,
        token_provider=token_provider,
        browser_executable=browser_executable,
        peer_verifier=peer_verifier,
        dns_resolver=dns_resolver,
        p2b_ttl_seconds=p2b_ttl_seconds,
    )


def _direct_login(root: Path, cfg: config.GlobalConfig, env_id: str, profile: str | None) -> int:
    if env_id == "pi":
        raise ValueError(
            "environment_login_unsupported: pi does not provide a CLI login subcommand; "
            "authenticate pi interactively via its /login command or configure provider API-key credentials"
        )
    if env_id not in DIRECT_LOGIN_SUPPORTED or env_id not in LOGIN:
        raise ValueError("environment_login_unsupported")
    fragment = resolve_environment(root, env_id, profile)
    name = fragment["profile"]["name"]
    home = managed_home(root, env_id, name)
    previous, _ = _ownership(root, home, _state(root, name, env_id), False)
    source, _ = origin(root, home, env_id, _profile(root, name, env_id), previous)
    record, link, store = credential_policy(env_id, name, _settings(root), source)
    if record["isolation"] != "isolated":
        raise ValueError("environment_login_shared_use_native")
    # Refuse inherited token selection: this ceremony specifically authorizes a home-owned login.
    if any(key in os.environ for key in _CREDENTIAL_CONFLICTS.get(env_id, frozenset())):
        raise ValueError("environment_credential_conflict")
    exe = _resolve_trusted_executable(root, cfg, ADAPTERS[env_id].executable)
    with home_lease(root, env_id, name) as lease, tempfile.TemporaryDirectory(prefix="csk-login-") as neutral:
        if resolve_environment(root, env_id, name) != fragment:
            raise ValueError("environment_generation_changed")
        argv = [str(exe)]
        if env_id == "codex_cli":
            for key, value in (store or {}).get("config_overrides", {}).items():
                argv += ["-c", key + "=" + json.dumps(value)]
        # Preserve the operator's terminal/display and login session; omit provider, shell-loader and project overrides.
        env = {key: os.environ[key] for key in _ALLOWED_BASE_ENV if key in os.environ}
        env.update(fragment["env"])
        env["PATH"] = os.defpath
        result = subprocess.run(argv + LOGIN[env_id], cwd=neutral, env=env, pass_fds=(lease,))
        if result.returncode:
            print("environment_login_child_failed", file=sys.stderr)
            return result.returncode if result.returncode > 0 else 128 - result.returncode
        row = login_readiness(managed_home(root, env_id, name), record, link, store)
        print(json.dumps(row))
        return 0 if row["login"] == "present" else 1


def _gateway_login(
    root: Path,
    cfg: config.GlobalConfig,
    route: gateway_config.ResolvedNetworkRoute,
    env_id: str,
    profile: str | None,
    *,
    token_provider: TokenProvider | None = None,
    browser_executable: str | Path | None = None,
    peer_verifier: gateway_connect.PeerVerifier | None = None,
    dns_resolver: gateway_connect.DnsResolver | None = None,
    p2b_ttl_seconds: float | None = None,
) -> int:
    if route.route not in {"gateway", "proxy"} or route.gateway is None:
        raise gateway_config.GatewayConfigError(
            "network_route_conflict",
            "--browser-proxy requires an active gateway with connect_relay configured",
        )
    gw = route.gateway
    relay = gw.connect_relay
    if relay is None:
        raise gateway_config.GatewayConfigError(
            "gateway_config_invalid",
            f"gateway {gw.id!r} has no connect_relay configured",
        )
    if not relay.login_allowed_hosts:
        raise gateway_config.GatewayConfigError(
            "gateway_config_invalid",
            f"gateway {gw.id!r} connect_relay.login_allowed_hosts must be non-empty",
        )

    # Check qualified no-system-browser path matrix BEFORE spawning any harness or Chromium.
    plat = _current_platform()
    strategy = qualify_browser_proxy_path(env_id, platform=plat)

    # Validate corporate CA bundle path upfront before spawning or binding sockets.
    if gw.ca_bundle_path is not None:
        gateway_config.validate_ca_bundle_path(gw.ca_bundle_path)

    # Refuse inherited token selection before spawning.
    if any(key in os.environ for key in _CREDENTIAL_CONFLICTS.get(env_id, frozenset())):
        raise ValueError("environment_credential_conflict")

    exe = _resolve_trusted_executable(root, cfg, ADAPTERS[env_id].executable)
    chromium_exe: Path | None = None
    if strategy == "posix_opener_shim":
        chromium_exe = _resolve_chromium_executable(
            root,
            cfg,
            explicit=browser_executable,
            platform=plat,
        )

    # Resolve managed environment metadata (POSIX uses full managed home + home_lease;
    # Windows codex_cli --device-auth manages CODEX_HOME cleanly without POSIX-only fcntl).
    is_posix_host = plat in {"linux", "darwin"} or plat.startswith("linux")
    fragment: dict[str, Any] | None = None
    record: dict[str, Any] | None = None
    link: Path | None = None
    store: dict[str, Any] | None = None
    opencode_data_home: Path | None = None
    win_codex_home: Path | None = None
    profile_name: str

    if is_posix_host:
        fragment = resolve_environment(root, env_id, profile)
        profile_name = str(fragment["profile"]["name"])
        home = managed_home(root, env_id, profile_name)
        previous, _ = _ownership(root, home, _state(root, profile_name, env_id), False)
        source, _ = origin(root, home, env_id, _profile(root, profile_name, env_id), previous)
        record, link, store = credential_policy(env_id, profile_name, _settings(root), source)
    else:
        # Only codex_cli (device_auth) is qualified on non-POSIX (Windows).
        effective_profile = profile
        if effective_profile is None:
            policy = cfg.agent_policy()
            raw_scoped = policy.get("scoped_current", {}).get(env_id)
            raw_current = policy.get("current_profile")
            if isinstance(raw_scoped, str) and raw_scoped:
                effective_profile = raw_scoped
            elif isinstance(raw_current, str) and raw_current:
                effective_profile = raw_current
        profile_name = effective_profile or "default"
        if not identifiers.is_valid_identifier(profile_name):
            raise ValueError("profile_name_invalid")
        win_codex_home = root / "environments" / "homes" / profile_name / "codex_cli"
        win_codex_home.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(win_codex_home, 0o700)

    # Capture host upstream proxy BEFORE building the scrubbed child environment.
    captured_proxy = gw.upstream_proxy or gateway_config.capture_host_proxy_url(os.environ)

    with contextlib.ExitStack() as lease_stack:
        neutral = lease_stack.enter_context(tempfile.TemporaryDirectory(prefix="csk-login-"))
        lease: int | None = None
        if is_posix_host:
            lease = lease_stack.enter_context(home_lease(root, env_id, profile_name))
            if resolve_environment(root, env_id, profile_name) != fragment:
                raise ValueError("environment_generation_changed")
            if env_id == "opencode":
                opencode_data_home = _prepare_opencode_xdg_data_home(root, profile_name)

        session_dir = Path(tempfile.mkdtemp(prefix="csk-login-session-"))
        if os.name == "posix":
            os.chmod(session_dir, 0o700)

        bridge: _LoginGatewayBridge | None = None
        browser_launcher: IsolatedBrowserLauncher | None = None
        opener_ipc: _OpenerIpcServer | None = None
        ca_cleanup: Callable[[], None] | None = None
        try:
            ca_env, combined_ca_path, ca_cleanup = model_backend.export_combined_ca_env(
                gw.ca_bundle_path,
                session_dir=session_dir,
            )

            bridge = _LoginGatewayBridge(
                root=root,
                cfg=cfg,
                gateway=gw,
                strategy=strategy,
                captured_proxy=captured_proxy,
                token_provider=token_provider,
                peer_verifier=peer_verifier,
                dns_resolver=dns_resolver,
                p2b_ttl_seconds=p2b_ttl_seconds,
            )
            bridge.start()

            opener_dir: Path | None = None
            shim_path: Path | None = None
            watcher_out: SupplementalUrlWatcher | None = None
            watcher_err: SupplementalUrlWatcher | None = None

            effective_no_proxy_suffixes = tuple(
                dict.fromkeys((*route.internal_no_proxy_suffixes, *relay.internal_no_proxy_suffixes))
            )

            if strategy == "posix_opener_shim":
                assert chromium_exe is not None
                assert bridge.p2b_port is not None
                chromium_user_data = session_dir / "chromium-profile"
                chromium_user_data.mkdir(mode=0o700)
                os.chmod(chromium_user_data, 0o700)

                bypass_list = build_chromium_proxy_bypass_list(effective_no_proxy_suffixes)
                browser_launcher = IsolatedBrowserLauncher(
                    chromium_exe=chromium_exe,
                    p2b_port=bridge.p2b_port,
                    user_data_dir=chromium_user_data,
                    proxy_bypass_list=bypass_list,
                    pid_registry=bridge.pid_registry,
                    blocked_hosts=relay.blocked_hosts,
                    login_allowed_hosts=relay.login_allowed_hosts,
                    internal_no_proxy_suffixes=effective_no_proxy_suffixes,
                    combined_ca_path=combined_ca_path,
                    base_env=os.environ,
                )
                opener_ipc = _OpenerIpcServer(browser_launcher.open_url)
                opener_dir = session_dir / "opener-bin"
                shim_path = install_posix_opener_shims(
                    opener_dir,
                    ipc_port=opener_ipc.port,
                    ipc_nonce=opener_ipc.nonce,
                    platform=plat,
                )
                watcher_out = SupplementalUrlWatcher(
                    login_allowed_hosts=relay.login_allowed_hosts,
                    blocked_hosts=relay.blocked_hosts,
                    internal_no_proxy_suffixes=effective_no_proxy_suffixes,
                    on_url=browser_launcher.open_url,
                )
                watcher_err = SupplementalUrlWatcher(
                    login_allowed_hosts=relay.login_allowed_hosts,
                    blocked_hosts=relay.blocked_hosts,
                    internal_no_proxy_suffixes=effective_no_proxy_suffixes,
                    on_url=browser_launcher.open_url,
                )

            # Build login child argv.
            argv = [str(exe)]
            if env_id == "codex_cli":
                for key, value in (store or {}).get("config_overrides", {}).items():
                    argv += ["-c", key + "=" + json.dumps(value)]
                login_subargs = DEVICE_AUTH_LOGIN_ARGS["codex_cli"]
            else:
                login_subargs = LOGIN[env_id]
            child_argv = argv + login_subargs

            # Build scrubbed child environment with authenticated :p2 + NO_PROXY + CA bundle.
            env = {key: os.environ[key] for key in _ALLOWED_BASE_ENV if key in os.environ}
            if is_posix_host and fragment is not None and record is not None:
                if env_id == "opencode":
                    env.update(fragment["env"])
                    assert opencode_data_home is not None
                    env["XDG_DATA_HOME"] = str(opencode_data_home)
                elif record["isolation"] == "isolated":
                    env.update(fragment["env"])
                # For shared non-opencode homes under --browser-proxy, omitting the managed-home
                # variable writes cleanly to the shared native credential target that `link` tracks.
            elif win_codex_home is not None:
                env["CODEX_HOME"] = str(win_codex_home)

            env.update(
                model_backend.build_proxy_env(
                    connect_port=bridge.p2_port,
                    connect_cap=bridge.p2_capability,
                    internal_no_proxy_suffixes=effective_no_proxy_suffixes,
                    node_use_env_proxy=True,
                )
            )
            env.update(ca_env)

            if strategy == "posix_opener_shim":
                assert opener_dir is not None and shim_path is not None
                env["PATH"] = f"{opener_dir}{os.pathsep}{os.defpath}"
                env["BROWSER"] = str(shim_path)
            else:
                env["PATH"] = os.defpath

            pass_fds: tuple[int, ...] = (lease,) if (lease is not None and os.name == "posix") else ()
            if (
                strategy == "posix_opener_shim"
                and watcher_out is not None
                and watcher_err is not None
                and os.name == "posix"
            ):
                rc = _run_posix_child_with_url_watcher(
                    child_argv,
                    cwd=neutral,
                    env=env,
                    pass_fds=pass_fds,
                    watcher_out=watcher_out,
                    watcher_err=watcher_err,
                )
            else:
                if pass_fds:
                    result = subprocess.run(child_argv, cwd=neutral, env=env, pass_fds=pass_fds)
                else:
                    result = subprocess.run(child_argv, cwd=neutral, env=env)
                rc = result.returncode
        finally:
            if opener_ipc is not None:
                with contextlib.suppress(Exception):
                    opener_ipc.close()
            if browser_launcher is not None:
                with contextlib.suppress(Exception):
                    browser_launcher.close()
            if bridge is not None:
                with contextlib.suppress(Exception):
                    bridge.close()
            if ca_cleanup is not None:
                with contextlib.suppress(Exception):
                    ca_cleanup()
            shutil.rmtree(session_dir, ignore_errors=True)

    if rc:
        print("environment_login_child_failed", file=sys.stderr)
        return rc if rc > 0 else 128 - rc

    if env_id == "opencode" and opencode_data_home is not None:
        row = _file_login_readiness(opencode_data_home / "opencode" / "auth.json", source="per-home")
    elif win_codex_home is not None:
        row = _file_login_readiness(win_codex_home / "auth.json", source="per-home")
    else:
        assert record is not None
        row = login_readiness(managed_home(root, env_id, profile_name), record, link, store)
    print(json.dumps(row))
    return 0 if row["login"] == "present" else 1


def command(args: argparse.Namespace) -> int:
    try:
        return login(
            config.config_path().parent,
            resolve_harness_id(args.env_id),
            args.profile,
            non_interactive=bool(getattr(args, "non_interactive", False)),
            browser_proxy=bool(getattr(args, "browser_proxy", False)),
            gateway=getattr(args, "gateway", None),
        )
    except (
        ValueError,
        config.ConfigError,
        GatewayProxyError,
        gateway_connect.ConnectRelayError,
        gateway_auth.GatewayAuthError,
        gateway_keychain.GatewayKeychainError,
    ) as exc:
        from .exit_codes import classify_code, classify_exception, extract_error_code, format_error_line

        extracted = extract_error_code(exc)
        mapped = classify_code(extracted) if extracted is not None else None
        if mapped is not None and extracted is not None:
            code, default_code = mapped, extracted
        else:
            code, default_code = classify_exception(exc)
        print(format_error_line(exc, default_code), file=sys.stderr)
        return code


def register_login(commands: Any) -> None:
    parser = commands.add_parser("login", help="Open an isolated vendor login from a terminal")
    parser.add_argument("env_id", choices=sorted(HARNESS_ALIASES))
    parser.add_argument("--profile")
    parser.add_argument(
        "--browser-proxy",
        action="store_true",
        help="Route vendor login through the active gateway CONNECT relay and isolated browser proxy",
    )
    parser.add_argument(
        "--gateway",
        help="Named network gateway (or 'direct') for this login session",
    )
    parser.set_defaults(agent_handler=command)


def register_credential(commands: Any) -> None:
    parser = commands.add_parser("credential", help="Inspect availability of owner-managed setup-token custody")
    actions = parser.add_subparsers(dest="credential_action", required=True)
    for action in ("enrol", "status", "revoke"):
        child = actions.add_parser(action)
        child.add_argument("--node", required=True)
        if action == "enrol":
            child.add_argument("env_id", choices=["claude_code"])
            child.add_argument("--token-stdin", action="store_true", required=True)
            child.add_argument("--issued-at")
        child.set_defaults(agent_handler=credential_stub)


def credential_stub(args: argparse.Namespace) -> int:
    from .identifiers import is_valid_identifier

    if not is_valid_identifier(args.node):
        raise ValueError("usage")
    # All three calls refuse before stdin, keychain, filesystem or process access.
    raise ValueError("credential_node_custody_stub")
