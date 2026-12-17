"""Fenced gateway sidecar process and client API for station and desktop callers.

Entrypoint:
    python -I -m csk.gateway_sidecar --control-fd <fd>

Lifecycle guarantees:
  - Zero tokens, capabilities, or secrets in argv or world-readable files.
  - JSON-line RPC over the private inherited control FD:
      Acquire  -> idempotent session creation (:p1 + optional :p2)
      Bind     -> bind session to a verified live holder_pid incarnation
      Inspect  -> non-secret session status inspection
      Release  -> idempotent teardown of :p1 and :p2
      Revoke   -> immediate active revocation of streams and tunnels
      Shutdown -> graceful exit
  - Crash rollback: if an Acquire with require_bind=True (or without holder_pid)
    never completes Bind before bind_timeout_seconds or before the control FD
    closes, listeners are torn down immediately.
  - Holder liveness watchdog: bound sessions monitor holder_pid kernel
    incarnation (PID + UID + boot/start time) and shut down cleanly once the
    holder exits.
"""
from __future__ import annotations

import argparse
import array
import asyncio
from collections import OrderedDict
from collections.abc import Mapping
import contextlib
import ctypes
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Literal
import uuid

from . import agent_process_lease, config, gateway_auth, gateway_config, gateway_keychain, gateway_ledger
from .gateway_connect import (
    ConnectBrokerConfig,
    ConnectRelayConfig,
    ConnectRelayServer,
)
from .gateway_proxy import (
    DEFAULT_AUTH_INJECT_HEADER,
    DEFAULT_AUTH_INJECT_PREFIX,
    DEFAULT_CAPABILITY_HEADER,
    DEFAULT_STREAM_IDLE_TIMEOUT,
    GatewayProxyError,
    ProxyAuthMode,
    ReverseProxyConfig,
    ReverseProxyServer,
    StaticTokenProvider,
    SwapMode,
    TokenProvider,
    UpstreamOverride,
    UpstreamTransportMode,
    _provider_is_revoked,
)


MAX_CONTROL_LINE_BYTES = 262_144
# StreamReader buffer limit for the control channel; must admit a full frame.
CONTROL_READER_LIMIT = MAX_CONTROL_LINE_BYTES + 1
MAX_IDEMPOTENCY_REPLAY_ENTRIES = 1024
DEFAULT_LIVENESS_INTERVAL = 0.25
DEFAULT_BIND_TIMEOUT_SECONDS = 30.0
DEFAULT_RPC_TIMEOUT_SECONDS = 15.0

# Pre-spawn auth failures that require the operator to (re-)run `csk gateway login`.
_LOGIN_REQUIRED_CODES: frozenset[str] = frozenset(
    {
        "gateway_login_required",
        "gateway_session_revoked",
        "gateway_not_authenticated",
        "gateway_token_expired",
        "gateway_token_unavailable",
        "gateway_refresh_failed",
        "gateway_custody_mismatch",
        "gateway_account_changed",
        "gateway_epoch_changed",
    }
)
_CONFIG_ERROR_CODE_RE = re.compile(r"^([a-z][a-z0-9_]{2,63}):")


class GatewaySidecarError(RuntimeError):
    """Typed refusal raised by the gateway sidecar or its client."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


SECRET_CHANNEL_FORMAT = "json_v1"
SECRET_CHANNEL_FIELDS: tuple[str, ...] = ("proxy_cap", "connect_cap", "connect_url", "placeholders")
_PIPE_INLINE_THRESHOLD_BYTES = 32_768
_MAX_SCM_FDS = 8


@dataclass(frozen=True)
class GatewaySession:
    """Active per-session gateway handle returned by Acquire / Bind."""

    session_id: str
    gateway_id: str
    idempotency_token: str = field(repr=False)
    holder_pid: int | None
    proxy_port: int
    proxy_url: str
    capability_header: str
    proxy_cap: str = field(repr=False)
    connect_port: int | None
    connect_url: str | None = field(repr=False)
    connect_cap: str | None = field(repr=False)
    connect_auth_mode: str
    sidecar_pid: int
    state: str
    placeholders: dict[str, str] = field(default_factory=dict, repr=False)
    placeholder_wire_headers: dict[str, str] = field(default_factory=dict)
    custody_tier: str = gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID
    uds_path: Path | None = None
    swap_mode: str = "passthrough"

    @property
    def proxy_headers(self) -> dict[str, str]:
        return {self.capability_header: self.proxy_cap}

    @classmethod
    def from_wire(
        cls,
        payload: Mapping[str, Any],
        *,
        secrets: Mapping[str, Any] | None = None,
    ) -> GatewaySession:
        sec_src: Mapping[str, Any] = secrets if secrets is not None else payload
        raw_placeholders = sec_src.get("placeholders")
        placeholders: dict[str, str] = (
            {str(k): str(v) for k, v in raw_placeholders.items()}
            if isinstance(raw_placeholders, Mapping)
            else {}
        )
        raw_wire_hdrs = payload.get("placeholder_wire_headers")
        wire_hdrs: dict[str, str] = (
            {str(k): str(v) for k, v in raw_wire_hdrs.items()}
            if isinstance(raw_wire_hdrs, Mapping)
            else {}
        )
        raw_uds = payload.get("uds_path")
        uds_path = Path(str(raw_uds)) if raw_uds else None
        raw_connect_url = sec_src.get("connect_url")
        raw_connect_cap = sec_src.get("connect_cap")
        return cls(
            session_id=str(payload["session_id"]),
            gateway_id=str(payload["gateway_id"]),
            idempotency_token=str(payload["idempotency_token"]),
            holder_pid=int(payload["holder_pid"]) if payload.get("holder_pid") is not None else None,
            proxy_port=int(payload["proxy_port"]),
            proxy_url=str(payload["proxy_url"]),
            capability_header=str(payload["capability_header"]),
            proxy_cap=str(sec_src.get("proxy_cap", "")),
            connect_port=(
                int(payload["connect_port"]) if payload.get("connect_port") is not None else None
            ),
            connect_url=str(raw_connect_url) if raw_connect_url is not None else None,
            connect_cap=str(raw_connect_cap) if raw_connect_cap is not None else None,
            connect_auth_mode=str(payload.get("connect_auth_mode", "capability")),
            sidecar_pid=int(payload["sidecar_pid"]),
            state=str(payload["state"]),
            placeholders=placeholders,
            placeholder_wire_headers=wire_hdrs,
            custody_tier=str(
                payload.get("custody_tier", gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID)
            ),
            uds_path=uds_path,
            swap_mode=str(payload.get("swap_mode", "passthrough")),
        )


# ---------------------------------------------------------------------------
# Private OS Secret Channels (POSIX SCM_RIGHTS FD & Windows Single-Use Pipe)
# ---------------------------------------------------------------------------


_WINDOWS_SECRET_PIPE_RE = re.compile(r"^\\\\\.\\pipe\\csk-sec-[0-9a-f]{32}$")
_WIRE_FORBIDDEN_SECRET_KEYS = frozenset({"static_token", "upstream_cap_secret"})


def _pipe_writer_worker(w_fd: int, payload: bytes, timeout_seconds: float = 10.0) -> None:
    """Write ``payload`` to non-blocking pipe write-end with bounded timeout, then close."""
    sel: selectors.BaseSelector | None = None
    try:
        set_blocking = getattr(os, "set_blocking", None)
        if callable(set_blocking):
            set_blocking(w_fd, False)
        view = memoryview(payload)
        written = 0
        deadline = time.monotonic() + timeout_seconds
        while written < len(payload):
            try:
                n = os.write(w_fd, view[written:])
                if n <= 0:
                    break
                written += n
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if sel is None:
                    sel = selectors.DefaultSelector()
                    sel.register(w_fd, selectors.EVENT_WRITE)
                events = sel.select(timeout=min(0.25, remaining))
                if not events:
                    continue
    except (OSError, ValueError):
        pass
    finally:
        if sel is not None:
            with contextlib.suppress(Exception):
                sel.close()
        with contextlib.suppress(OSError):
            os.close(w_fd)


def _create_secret_payload_fd(payload: bytes) -> int:
    """Create a strictly read-only in-memory FD containing ``payload`` for POSIX ``SCM_RIGHTS``.

    Never writes plaintext secrets to ``$TMPDIR`` on disk:
      - Normal payloads (<= 32 KiB) use ``os.pipe()`` with immediate write-end close.
      - Larger payloads use ``os.memfd_create()`` reopened ``O_RDONLY`` on Linux, or a
        bounded-timeout ``os.pipe()`` writer thread returning the strictly ``O_RDONLY`` read end.
    """
    if len(payload) > MAX_CONTROL_LINE_BYTES:
        raise GatewaySidecarError("sidecar_secret_payload_too_large")
    if len(payload) <= _PIPE_INLINE_THRESHOLD_BYTES:
        r_fd, w_fd = os.pipe()
        try:
            os.set_inheritable(r_fd, False)
            os.set_inheritable(w_fd, False)
            set_blocking = getattr(os, "set_blocking", None)
            if callable(set_blocking):
                set_blocking(w_fd, False)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(w_fd, view[written:])
                if n <= 0:
                    raise BlockingIOError("short pipe write")
                written += n
            os.close(w_fd)
            w_fd = -1
            return r_fd
        except BlockingIOError:
            if w_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(w_fd)
            with contextlib.suppress(OSError):
                os.close(r_fd)
        except BaseException:
            if w_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(w_fd)
            with contextlib.suppress(OSError):
                os.close(r_fd)
            raise

    memfd_create = getattr(os, "memfd_create", None)
    if sys.platform == "linux" and callable(memfd_create):
        mfd_flags = int(getattr(os, "MFD_CLOEXEC", 0)) | int(getattr(os, "MFD_ALLOW_SEALING", 0))
        mfd: int = -1
        try:
            mfd = int(memfd_create("csk-sec", mfd_flags))
            os.set_inheritable(mfd, False)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(mfd, view[written:])
                if n <= 0:
                    raise GatewaySidecarError("sidecar_secret_channel_error")
                written += n
            os.lseek(mfd, 0, os.SEEK_SET)
            sealed = False
            try:
                import fcntl as _fcntl

                f_add_seals = int(getattr(_fcntl, "F_ADD_SEALS", 1033))
                seal_flags = (
                    int(getattr(_fcntl, "F_SEAL_SEAL", 0x0001))
                    | int(getattr(_fcntl, "F_SEAL_SHRINK", 0x0002))
                    | int(getattr(_fcntl, "F_SEAL_GROW", 0x0004))
                    | int(getattr(_fcntl, "F_SEAL_WRITE", 0x0008))
                )
                _fcntl.fcntl(mfd, f_add_seals, seal_flags)
                sealed = True
            except OSError:
                sealed = False
            ro_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            try:
                ro_fd = os.open(f"/proc/self/fd/{mfd}", ro_flags)
            except OSError:
                if sealed:
                    os.set_inheritable(mfd, False)
                    out_fd = mfd
                    mfd = -1
                    return out_fd
                os.close(mfd)
                mfd = -1
            else:
                os.set_inheritable(ro_fd, False)
                os.close(mfd)
                mfd = -1
                return ro_fd
        except OSError:
            if mfd >= 0:
                with contextlib.suppress(OSError):
                    os.close(mfd)
        except BaseException:
            if mfd >= 0:
                with contextlib.suppress(OSError):
                    os.close(mfd)
            raise

    r_fd, w_fd = os.pipe()
    try:
        os.set_inheritable(r_fd, False)
        os.set_inheritable(w_fd, False)
        writer_thread = threading.Thread(
            target=_pipe_writer_worker,
            args=(w_fd, payload),
            name="csk-sec-pipe-writer",
            daemon=True,
        )
        writer_thread.start()
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(r_fd)
        with contextlib.suppress(OSError):
            os.close(w_fd)
        raise
    return r_fd


def _read_secret_payload_fd(fd: int, *, max_bytes: int = MAX_CONTROL_LINE_BYTES) -> dict[str, Any]:
    """Read once from a received secret-channel FD, close it immediately, and parse JSON."""
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise GatewaySidecarError("sidecar_secret_payload_too_large")
            chunks.append(chunk)
    except OSError as exc:
        raise GatewaySidecarError("sidecar_secret_channel_error") from exc
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)

    raw = b"".join(chunks)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GatewaySidecarError("sidecar_secret_channel_error") from exc
    if not isinstance(doc, dict):
        raise GatewaySidecarError("sidecar_secret_channel_error")
    return doc


def _extract_scm_rights_fds(ancdata: list[tuple[int, int, bytes]]) -> list[int]:
    fds: list[int] = []
    scm_rights = getattr(socket, "SCM_RIGHTS", None)
    if scm_rights is None:
        return fds
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == scm_rights:
            arr = array.array("i")
            usable = len(cmsg_data) - (len(cmsg_data) % arr.itemsize)
            arr.frombytes(cmsg_data[:usable])
            for fd in arr:
                with contextlib.suppress(OSError):
                    os.set_inheritable(fd, False)
                fds.append(int(fd))
    return fds


def _close_fds(fds: list[int]) -> None:
    for fd in fds:
        with contextlib.suppress(OSError):
            os.close(fd)
    fds.clear()


def _windows_process_token_sid_str(proc_handle: Any) -> str | None:
    """Return the string SID (e.g. ``S-1-5-21-...``) of ``proc_handle``'s TokenUser."""
    if sys.platform != "win32":
        return None
    from ctypes import wintypes

    win_dll: Any = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    kernel32: Any = win_dll("kernel32", use_last_error=True)
    advapi32: Any = win_dll("advapi32", use_last_error=True)
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    token = wintypes.HANDLE(0)
    # TOKEN_QUERY (0x0008)
    if not advapi32.OpenProcessToken(proc_handle, 0x0008, ctypes.byref(token)):
        return None
    try:
        needed = wintypes.DWORD(0)
        # TokenUser (1)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if needed.value == 0 or needed.value > 65_536:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, 1, buf, needed.value, ctypes.byref(needed)):
            return None
        sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents
        if not sid_ptr.value:
            return None
        str_ptr = ctypes.c_void_p(0)
        if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)) or not str_ptr.value:
            return None
        try:
            return str(ctypes.wstring_at(str_ptr.value))
        finally:
            kernel32.LocalFree(str_ptr)
    finally:
        kernel32.CloseHandle(token)


def _windows_current_user_sid_str() -> str | None:
    if sys.platform != "win32":
        return None
    from ctypes import wintypes

    win_dll: Any = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    kernel32: Any = win_dll("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    return _windows_process_token_sid_str(kernel32.GetCurrentProcess())


def _windows_verify_pipe_peer_sid(
    kernel32: Any,
    pipe_handle: Any,
    *,
    is_server: bool,
    expected_sid: str,
) -> bool:
    """Verify the Windows named-pipe peer process belongs to ``expected_sid``."""
    del kernel32  # Avoid mutating caller-shared WinDLL prototypes across concurrent worker threads.
    if sys.platform != "win32":
        return False
    from ctypes import wintypes

    win_dll: Any = getattr(ctypes, "WinDLL")
    local_k32: Any = win_dll("kernel32", use_last_error=True)
    fn_name = "GetNamedPipeClientProcessId" if is_server else "GetNamedPipeServerProcessId"
    pid_fn = getattr(local_k32, fn_name, None)
    if pid_fn is None:
        return False
    pid_fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    pid_fn.restype = wintypes.BOOL
    local_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    local_k32.OpenProcess.restype = wintypes.HANDLE
    local_k32.CloseHandle.argtypes = [wintypes.HANDLE]
    local_k32.CloseHandle.restype = wintypes.BOOL

    peer_pid = wintypes.ULONG(0)
    if not pid_fn(pipe_handle, ctypes.byref(peer_pid)) or peer_pid.value == 0:
        return False
    # PROCESS_QUERY_LIMITED_INFORMATION (0x1000)
    proc_handle = local_k32.OpenProcess(0x1000, False, int(peer_pid.value))
    if not proc_handle:
        return False
    try:
        peer_sid = _windows_process_token_sid_str(proc_handle)
        return peer_sid is not None and peer_sid == expected_sid
    finally:
        local_k32.CloseHandle(proc_handle)


def _create_windows_secret_pipe(payload: bytes, *, connect_timeout_ms: int = 10_000) -> str:
    """Create a private explicit-SID single-use Windows named pipe serving ``payload`` once."""
    if sys.platform != "win32":
        raise GatewaySidecarError("sidecar_secret_channel_error")
    if len(payload) > MAX_CONTROL_LINE_BYTES:
        raise GatewaySidecarError("sidecar_secret_payload_too_large")
    from ctypes import wintypes

    user_sid = _windows_current_user_sid_str()
    if not user_sid:
        raise GatewaySidecarError("sidecar_secret_channel_error")

    win_dll: Any = getattr(ctypes, "WinDLL")
    kernel32: Any = win_dll("kernel32", use_last_error=True)
    advapi32: Any = win_dll("advapi32", use_last_error=True)

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_SecurityAttributes),
    ]
    kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
    kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
    kernel32.ResetEvent.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetOverlappedResult.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_Overlapped),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    ]
    kernel32.GetOverlappedResult.restype = wintypes.BOOL
    kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Overlapped)]
    kernel32.CancelIoEx.restype = wintypes.BOOL
    kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Overlapped)]
    kernel32.ConnectNamedPipe.restype = wintypes.BOOL
    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_Overlapped),
    ]
    kernel32.WriteFile.restype = wintypes.BOOL
    kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    sd_ptr = ctypes.c_void_p(0)
    # Explicit current TokenUser SID DACL with read-only client access (GR); no remote/other-user access.
    sddl = f"D:P(A;;GR;;;{user_sid})"
    ok = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl,
        1,
        ctypes.byref(sd_ptr),
        None,
    )
    if not ok or not sd_ptr.value:
        raise GatewaySidecarError("sidecar_secret_channel_error")

    pipe_name = f"\\\\.\\pipe\\csk-sec-{uuid.uuid4().hex}"
    sa = _SecurityAttributes()
    sa.nLength = ctypes.sizeof(_SecurityAttributes)
    sa.lpSecurityDescriptor = sd_ptr.value
    sa.bInheritHandle = False

    # PIPE_ACCESS_OUTBOUND (0x2) | FILE_FLAG_FIRST_PIPE_INSTANCE (0x00080000) | FILE_FLAG_OVERLAPPED (0x40000000)
    # PIPE_TYPE_BYTE (0x0) | PIPE_WAIT (0x0) | PIPE_REJECT_REMOTE_CLIENTS (0x00000008), nMaxInstances=1
    buf_sz = max(4096, len(payload))
    handle: Any = None
    try:
        handle = kernel32.CreateNamedPipeW(
            pipe_name,
            0x00000002 | 0x00080000 | 0x40000000,
            0x00000008,
            1,
            buf_sz,
            buf_sz,
            5000,
            ctypes.byref(sa),
        )
    finally:
        kernel32.LocalFree(sd_ptr)

    invalid_handle = ctypes.c_void_p(-1).value
    if not handle or handle == invalid_handle:
        raise GatewaySidecarError("sidecar_secret_channel_error")

    def _serve_once() -> None:
        event = kernel32.CreateEventW(None, True, False, None)
        if not event:
            kernel32.CloseHandle(handle)
            return
        try:
            kernel32.ResetEvent(event)
            ov = _Overlapped()
            ov.hEvent = event
            connected = bool(kernel32.ConnectNamedPipe(handle, ctypes.byref(ov)))
            if not connected:
                err = int(getattr(ctypes, "get_last_error")())
                if err == 997:  # ERROR_IO_PENDING
                    wait_res = int(kernel32.WaitForSingleObject(event, connect_timeout_ms))
                    if wait_res != 0:  # WAIT_OBJECT_0
                        kernel32.CancelIoEx(handle, ctypes.byref(ov))
                        drain_dummy = wintypes.DWORD(0)
                        kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(drain_dummy), True)
                        return
                    dummy = wintypes.DWORD(0)
                    if not kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(dummy), False):
                        return
                elif err != 535:  # ERROR_PIPE_CONNECTED
                    return
            if not _windows_verify_pipe_peer_sid(kernel32, handle, is_server=True, expected_sid=user_sid):
                kernel32.DisconnectNamedPipe(handle)
                return
            offset = 0
            total_len = len(payload)
            write_deadline = time.monotonic() + (connect_timeout_ms / 1000.0)
            while offset < total_len:
                rem_ms = int((write_deadline - time.monotonic()) * 1000.0)
                if rem_ms <= 0:
                    return
                kernel32.ResetEvent(event)
                chunk_bytes = payload[offset:]
                chunk_buf = ctypes.create_string_buffer(chunk_bytes, len(chunk_bytes))
                written = wintypes.DWORD(0)
                w_ov = _Overlapped()
                w_ov.hEvent = event
                w_ok = bool(
                    kernel32.WriteFile(handle, chunk_buf, len(chunk_bytes), None, ctypes.byref(w_ov))
                )
                if not w_ok:
                    w_err = int(getattr(ctypes, "get_last_error")())
                    if w_err == 997:  # ERROR_IO_PENDING
                        wait_res = int(kernel32.WaitForSingleObject(event, rem_ms))
                        if wait_res != 0:
                            kernel32.CancelIoEx(handle, ctypes.byref(w_ov))
                            drain_written = wintypes.DWORD(0)
                            kernel32.GetOverlappedResult(
                                handle, ctypes.byref(w_ov), ctypes.byref(drain_written), True
                            )
                            return
                    else:
                        return
                if not kernel32.GetOverlappedResult(handle, ctypes.byref(w_ov), ctypes.byref(written), False):
                    return
                if written.value <= 0:
                    return
                offset += int(written.value)
        finally:
            kernel32.CloseHandle(event)
            kernel32.CloseHandle(handle)

    thread = threading.Thread(target=_serve_once, name="csk-sec-pipe", daemon=True)
    try:
        thread.start()
    except BaseException:
        kernel32.CloseHandle(handle)
        raise
    return pipe_name


def _read_windows_secret_pipe(
    pipe_name: str,
    *,
    max_bytes: int = MAX_CONTROL_LINE_BYTES,
    timeout_seconds: float = DEFAULT_RPC_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Read once from a private Windows single-use named pipe with bounded overlapped I/O."""
    if not isinstance(pipe_name, str) or _WINDOWS_SECRET_PIPE_RE.fullmatch(pipe_name) is None:
        raise GatewaySidecarError("sidecar_secret_channel_error")
    raw: bytes = b""
    if sys.platform == "win32":
        from ctypes import wintypes

        expected_sid = _windows_current_user_sid_str()
        if not expected_sid:
            raise GatewaySidecarError("sidecar_secret_channel_error")

        class _SecReadOverlapped(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_size_t),
                ("InternalHigh", ctypes.c_size_t),
                ("Offset", wintypes.DWORD),
                ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE),
            ]

        win_dll: Any = getattr(ctypes, "WinDLL")
        kernel32: Any = win_dll("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateEventW.restype = wintypes.HANDLE
        kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
        kernel32.ResetEvent.restype = wintypes.BOOL
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.ReadFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(_SecReadOverlapped),
        ]
        kernel32.ReadFile.restype = wintypes.BOOL
        kernel32.GetOverlappedResult.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_SecReadOverlapped),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
        ]
        kernel32.GetOverlappedResult.restype = wintypes.BOOL
        kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SecReadOverlapped)]
        kernel32.CancelIoEx.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        invalid_handle = ctypes.c_void_p(-1).value
        generic_read = 0x80000000
        open_existing = 3
        flags_attr = 0x40000000 | 0x00100000  # FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS
        h_pipe = kernel32.CreateFileW(pipe_name, generic_read, 0, None, open_existing, flags_attr, None)
        if not h_pipe or h_pipe == invalid_handle:
            raise GatewaySidecarError("sidecar_secret_channel_error")
        io_ev = kernel32.CreateEventW(None, True, False, None)
        try:
            if not io_ev:
                raise GatewaySidecarError("sidecar_secret_channel_error")
            if not _windows_verify_pipe_peer_sid(
                kernel32,
                h_pipe,
                is_server=False,
                expected_sid=expected_sid,
            ):
                raise GatewaySidecarError("sidecar_secret_channel_error")
            deadline = time.monotonic() + max(0.5, float(timeout_seconds))
            pipe_chunks: list[bytes] = []
            remaining = max_bytes + 1
            rbuf = ctypes.create_string_buffer(8192)
            while remaining > 0:
                rem_ms = int((deadline - time.monotonic()) * 1000.0)
                if rem_ms <= 0:
                    raise GatewaySidecarError("sidecar_secret_channel_error")
                kernel32.ResetEvent(io_ev)
                to_read = min(8192, remaining)
                bytes_read = wintypes.DWORD(0)
                r_ov = _SecReadOverlapped()
                r_ov.hEvent = io_ev
                r_ok = bool(kernel32.ReadFile(h_pipe, rbuf, to_read, None, ctypes.byref(r_ov)))
                if not r_ok:
                    r_err = int(getattr(ctypes, "get_last_error")())
                    if r_err == 997:
                        wait_r = int(kernel32.WaitForSingleObject(io_ev, rem_ms))
                        if wait_r != 0:
                            kernel32.CancelIoEx(h_pipe, ctypes.byref(r_ov))
                            drain_r = wintypes.DWORD(0)
                            kernel32.GetOverlappedResult(h_pipe, ctypes.byref(r_ov), ctypes.byref(drain_r), True)
                            raise GatewaySidecarError("sidecar_secret_channel_error")
                    elif r_err == 109:  # ERROR_BROKEN_PIPE (clean EOF)
                        break
                    else:
                        raise GatewaySidecarError("sidecar_secret_channel_error")
                if not kernel32.GetOverlappedResult(h_pipe, ctypes.byref(r_ov), ctypes.byref(bytes_read), False):
                    r_err2 = int(getattr(ctypes, "get_last_error")())
                    if r_err2 == 109:
                        break
                    raise GatewaySidecarError("sidecar_secret_channel_error")
                if bytes_read.value == 0:
                    break
                pipe_chunks.append(rbuf.raw[: bytes_read.value])
                remaining -= int(bytes_read.value)
            raw = b"".join(pipe_chunks)
        finally:
            if io_ev:
                kernel32.CloseHandle(io_ev)
            kernel32.CloseHandle(h_pipe)
    else:
        raise GatewaySidecarError("sidecar_secret_channel_error")
    if len(raw) > max_bytes:
        raise GatewaySidecarError("sidecar_secret_payload_too_large")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GatewaySidecarError("sidecar_secret_channel_error") from exc
    if not isinstance(doc, dict):
        raise GatewaySidecarError("sidecar_secret_channel_error")
    return doc


async def _async_recvmsg(
    sock: socket.socket,
    bufsize: int,
    ancbufsize: int,
) -> tuple[bytes, list[int]]:
    """Non-blocking ``sock.recvmsg`` integrated with the running asyncio loop."""
    loop = asyncio.get_running_loop()
    flags = int(getattr(socket, "MSG_CMSG_CLOEXEC", 0))
    msg_ctrunc = int(getattr(socket, "MSG_CTRUNC", 0))
    recvmsg_fn: Any = getattr(sock, "recvmsg", None)
    while True:
        try:
            if recvmsg_fn is not None and ancbufsize > 0:
                data, ancdata, msg_flags, _addr = recvmsg_fn(bufsize, ancbufsize, flags)
                fds = _extract_scm_rights_fds(ancdata)
                if msg_ctrunc and (int(msg_flags) & msg_ctrunc):
                    _close_fds(fds)
                    raise GatewaySidecarError("sidecar_secret_channel_error")
                return bytes(data), fds
            return sock.recv(bufsize), []
        except BlockingIOError:
            fut: asyncio.Future[None] = loop.create_future()

            def _on_readable() -> None:
                if not fut.done():
                    fut.set_result(None)

            fd = sock.fileno()
            loop.add_reader(fd, _on_readable)
            try:
                await fut
            finally:
                with contextlib.suppress(Exception):
                    loop.remove_reader(fd)


async def _async_send_with_fds(
    sock: socket.socket,
    data: bytes,
    fds: list[int],
) -> None:
    """Non-blocking ``sock.sendmsg`` attaching ``fds`` via ``SCM_RIGHTS`` on the first write."""
    if not data:
        return
    loop = asyncio.get_running_loop()
    sendmsg_fn: Any = getattr(sock, "sendmsg", None)
    scm_rights = getattr(socket, "SCM_RIGHTS", None)
    offset = 0
    fds_sent = not fds
    view = memoryview(data)
    while offset < len(data):
        try:
            if not fds_sent and sendmsg_fn is not None and scm_rights is not None:
                anc = [(socket.SOL_SOCKET, int(scm_rights), array.array("i", fds))]
                sent = int(sendmsg_fn([view[offset:]], anc))
                if sent > 0:
                    fds_sent = True
            else:
                sent = int(sock.send(view[offset:]))
            if sent <= 0:
                raise ConnectionResetError("control socket write returned 0")
            offset += sent
        except BlockingIOError:
            fut: asyncio.Future[None] = loop.create_future()

            def _on_writable() -> None:
                if not fut.done():
                    fut.set_result(None)

            fd = sock.fileno()
            loop.add_writer(fd, _on_writable)
            try:
                await fut
            finally:
                with contextlib.suppress(Exception):
                    loop.remove_writer(fd)


# ---------------------------------------------------------------------------
# Cross-platform holder_pid incarnation & liveness verification
# ---------------------------------------------------------------------------


def _windows_process_incarnation(pid: int) -> dict[str, Any] | None:
    if sys.platform != "win32":
        return None
    from ctypes import wintypes

    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    current_sid = _windows_current_user_sid_str()
    if not current_sid:
        return None
    try:
        kernel32 = win_dll("kernel32", use_last_error=True)
    except OSError:
        return None
    # Explicit 64-bit prototypes on a private WinDLL handle (no HANDLE truncation).
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    # PROCESS_QUERY_LIMITED_INFORMATION (0x1000) | SYNCHRONIZE (0x00100000)
    handle = kernel32.OpenProcess(0x00101000, False, pid)
    if not handle:
        return None
    try:
        # WAIT_TIMEOUT (0x00000102) proves the process is still running (immune to exit code 259).
        if int(kernel32.WaitForSingleObject(handle, 0)) != 0x00000102:
            return None
        proc_sid = _windows_process_token_sid_str(handle)
        if not proc_sid or proc_sid != current_sid:
            return None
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
            return None
        return {
            "pid": pid,
            "start_time": {"kind": "win32-creation-filetime", "ticks": str(creation.value)},
        }
    finally:
        kernel32.CloseHandle(handle)


def capture_holder_incarnation(pid: int) -> dict[str, Any] | None:
    """Capture kernel-verified process incarnation for ``pid`` owned by current user."""
    if type(pid) is not int or pid <= 0 or pid > 2_147_483_647:
        return None
    if sys.platform in ("linux", "darwin"):
        try:
            inc = agent_process_lease.incarnation(pid)
        except ValueError:
            return None
        if inc is None:
            return None
        if inc.get("uid") != os.getuid():
            return None
        # Confirm process is not a zombie on Linux (state 'Z' or 'X').
        if sys.platform == "linux":
            try:
                stat_raw = (Path("/proc") / str(pid) / "stat").read_bytes()
                state = stat_raw.rpartition(b")")[2].split()[0]
                if state in (b"Z", b"X", b"x"):
                    return None
            except (OSError, IndexError):
                return None
        return inc
    if sys.platform == "win32":
        return _windows_process_incarnation(pid)
    # Fallback POSIX check.
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    return {"pid": pid, "start_time": {"kind": "posix-kill-0"}}


def is_holder_alive(expected_incarnation: Mapping[str, Any]) -> bool:
    """Return True iff the exact process incarnation captured earlier is still alive."""
    pid = expected_incarnation.get("pid")
    if type(pid) is not int:
        return False
    current = capture_holder_incarnation(pid)
    if current is None:
        return False
    return current == dict(expected_incarnation)


# ---------------------------------------------------------------------------
# Serialization helpers for proxy/connect configs over private control FD
# ---------------------------------------------------------------------------


def _seconds_to_ms(value: int | float) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GatewaySidecarError("sidecar_invalid_config")
    try:
        finite = math.isfinite(value)
        if not finite or value < 0:
            raise GatewaySidecarError("sidecar_invalid_config")
        return int(round(value * 1000))
    except (OverflowError, ValueError) as exc:
        raise GatewaySidecarError("sidecar_invalid_config") from exc


def _read_duration_seconds(
    data: Mapping[str, Any],
    ms_key: str,
    sec_key: str,
    default_seconds: float,
    *,
    min_seconds: float = 0.0,
    max_seconds: float | None = None,
) -> float:
    val: float | None = None
    if ms_key in data and data[ms_key] is not None:
        raw_ms = data[ms_key]
        if isinstance(raw_ms, bool) or not isinstance(raw_ms, int) or raw_ms < 0:
            raise GatewaySidecarError("sidecar_invalid_config")
        try:
            val = raw_ms / 1000.0
        except OverflowError as exc:
            raise GatewaySidecarError("sidecar_invalid_config") from exc
    elif sec_key in data and data[sec_key] is not None:
        raw_sec = data[sec_key]
        if isinstance(raw_sec, bool) or not isinstance(raw_sec, (int, float)):
            raise GatewaySidecarError("sidecar_invalid_config")
        try:
            val = float(raw_sec)
        except OverflowError as exc:
            raise GatewaySidecarError("sidecar_invalid_config") from exc
        if not math.isfinite(val) or val < 0:
            raise GatewaySidecarError("sidecar_invalid_config")
    else:
        val = default_seconds
    if not math.isfinite(val) or val < min_seconds or (max_seconds is not None and val > max_seconds):
        raise GatewaySidecarError("sidecar_invalid_config")
    return val


def serialize_proxy_config(cfg: ReverseProxyConfig) -> dict[str, Any]:
    """Serialize non-secret proxy config fields for control-FD JSON (never includes cap_secret)."""
    override_doc: dict[str, Any] | None = None
    if cfg.upstream_override is not None:
        override_doc = {
            "transport": cfg.upstream_override.transport,
            "endpoint": cfg.upstream_override.endpoint,
            "host_header": cfg.upstream_override.host_header,
            "cap_header_name": cfg.upstream_override.cap_header_name,
        }
    return {
        "upstream_base_url": cfg.upstream_base_url,
        "provider_prefixes": list(cfg.provider_prefixes),
        "blocked_agent_path_prefixes": list(cfg.blocked_agent_path_prefixes),
        "capability_header": cfg.capability_header,
        "auth_mode": cfg.auth_mode,
        "auth_inject_header": cfg.auth_inject_header,
        "auth_inject_prefix": cfg.auth_inject_prefix,
        "swap_mode": cfg.swap_mode,
        "prefix_wire_headers": [[k, v] for k, v in cfg.prefix_wire_headers],
        "prefix_inject_headers": [[p, h, v] for p, h, v in cfg.prefix_inject_headers],
        "extra_headers": [[k, v] for k, v in cfg.extra_headers],
        "captured_proxy": cfg.captured_proxy,
        "ca_bundle_path": cfg.ca_bundle_path,
        "connect_timeout_ms": _seconds_to_ms(cfg.connect_timeout),
        "write_timeout_ms": _seconds_to_ms(cfg.write_timeout),
        "pool_timeout_ms": _seconds_to_ms(cfg.pool_timeout),
        "stream_idle_timeout_ms": _seconds_to_ms(cfg.stream_idle_timeout),
        "epoch_file": str(cfg.epoch_file) if cfg.epoch_file is not None else None,
        "epoch_poll_interval_ms": _seconds_to_ms(cfg.epoch_poll_interval),
        "upstream_override": override_doc,
        "listen_uds_path": str(cfg.listen_uds_path) if cfg.listen_uds_path is not None else None,
        "uds_only": bool(cfg.uds_only),
        "uds_expected_host": cfg.uds_expected_host,
        "driver": cfg.driver,
        "rpm_policy": cfg.rpm_policy.to_dict() if cfg.rpm_policy is not None else None,
        "ledger_path": str(cfg.ledger.path) if cfg.ledger is not None else None,
        "hop_index": cfg.hop_index,
        "gateway_id": cfg.gateway_id,
        "launch_id": cfg.launch_id,
        "profile_name": cfg.profile_name,
        "slot_tag": cfg.slot_tag,
        "harness_name": cfg.harness_name,
    }


def deserialize_proxy_config(
    data: Mapping[str, Any],
    *,
    upstream_cap_secret: str | None = None,
    csk_home: Path | None = None,
) -> ReverseProxyConfig:
    extra_raw = data.get("extra_headers", ())
    extra_pairs: list[tuple[str, str]] = []
    if isinstance(extra_raw, Mapping):
        for k, v in extra_raw.items():
            extra_pairs.append((str(k), str(v)))
    elif isinstance(extra_raw, list):
        for item in extra_raw:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise GatewaySidecarError("sidecar_invalid_config")
            extra_pairs.append((str(item[0]), str(item[1])))
    auth_mode_raw = str(data.get("auth_mode", "oauth_device"))
    if auth_mode_raw not in ("oauth_device", "static_secret", "none"):
        raise GatewaySidecarError("sidecar_invalid_config")
    auth_mode_lit: ProxyAuthMode = (
        "static_secret"
        if auth_mode_raw == "static_secret"
        else ("none" if auth_mode_raw == "none" else "oauth_device")
    )
    swap_mode_raw = str(data.get("swap_mode", "passthrough"))
    if swap_mode_raw not in ("passthrough", "brokered_placeholder"):
        raise GatewaySidecarError("sidecar_invalid_config")
    swap_mode_lit: SwapMode = (
        "brokered_placeholder" if swap_mode_raw == "brokered_placeholder" else "passthrough"
    )
    wire_hdrs_raw = data.get("prefix_wire_headers", ())
    wire_hdrs: list[tuple[str, str]] = []
    if isinstance(wire_hdrs_raw, Mapping):
        for k, v in wire_hdrs_raw.items():
            wire_hdrs.append((str(k), str(v)))
    elif isinstance(wire_hdrs_raw, list):
        for item in wire_hdrs_raw:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise GatewaySidecarError("sidecar_invalid_config")
            wire_hdrs.append((str(item[0]), str(item[1])))
    inj_hdrs_raw = data.get("prefix_inject_headers", ())
    inj_hdrs: list[tuple[str, str, str]] = []
    if isinstance(inj_hdrs_raw, list):
        for item in inj_hdrs_raw:
            if not isinstance(item, (list, tuple)) or len(item) != 3:
                raise GatewaySidecarError("sidecar_invalid_config")
            inj_hdrs.append((str(item[0]), str(item[1]), str(item[2])))
    override_raw = data.get("upstream_override")
    override_cfg: UpstreamOverride | None = None
    if override_raw is not None:
        if not isinstance(override_raw, Mapping):
            raise GatewaySidecarError("sidecar_invalid_config")
        if "cap_secret" in override_raw and override_raw["cap_secret"] is not None:
            raise GatewaySidecarError("sidecar_secret_channel_error")
        tr_raw = str(override_raw.get("transport", ""))
        if tr_raw not in ("uds", "loopback_http"):
            raise GatewaySidecarError("sidecar_invalid_config")
        tr_lit: UpstreamTransportMode = "uds" if tr_raw == "uds" else "loopback_http"
        override_cfg = UpstreamOverride(
            transport=tr_lit,
            endpoint=str(override_raw["endpoint"]),
            host_header=str(override_raw.get("host_header", "localhost")),
            cap_header_name=str(override_raw.get("cap_header_name", DEFAULT_CAPABILITY_HEADER)),
            cap_secret=upstream_cap_secret,
        )
    raw_base_url = data.get("upstream_base_url")
    upstream_base_url = str(raw_base_url) if raw_base_url is not None else None
    epoch_raw = data.get("epoch_file")
    listen_uds_raw = data.get("listen_uds_path")
    listen_uds_path = Path(str(listen_uds_raw)) if listen_uds_raw else None
    if listen_uds_path is not None and len(str(listen_uds_path).encode("utf-8")) > 96:
        raise GatewaySidecarError("gateway_uds_path_too_long")
    uds_only_raw = data.get("uds_only", False)
    if not isinstance(uds_only_raw, bool):
        raise GatewaySidecarError("sidecar_invalid_config")
    driver_raw = str(data.get("driver", "managed-gateway"))
    if driver_raw not in ("managed-gateway", "static-secret-gateway", "policy-proxy"):
        raise GatewaySidecarError("sidecar_invalid_config")
    driver_lit: gateway_config.GatewayDriver = (
        "static-secret-gateway"
        if driver_raw == "static-secret-gateway"
        else ("policy-proxy" if driver_raw == "policy-proxy" else "managed-gateway")
    )
    rpm_raw = data.get("rpm_policy")
    rpm_policy: gateway_config.GatewayRpmPolicy | None = None
    if rpm_raw is not None:
        try:
            rpm_policy = gateway_config.parse_rpm_policy(rpm_raw, context="sidecar.proxy_config.rpm_policy")
        except gateway_config.GatewayConfigError as exc:
            raise GatewaySidecarError("sidecar_invalid_config") from exc
    ledger_raw = data.get("ledger_path")
    ledger_obj: gateway_ledger.GatewayUsageLedger | None = None
    if isinstance(ledger_raw, str) and ledger_raw:
        ledger_obj = gateway_ledger.GatewayUsageLedger(Path(ledger_raw), csk_home=csk_home)
    hop_index_raw = data.get("hop_index", 0)
    if isinstance(hop_index_raw, bool) or not isinstance(hop_index_raw, int) or hop_index_raw < 0:
        raise GatewaySidecarError("sidecar_invalid_config")

    def _opt_meta_str(key: str) -> str | None:
        val = data.get(key)
        if val is None:
            return None
        if not isinstance(val, str):
            raise GatewaySidecarError("sidecar_invalid_config")
        return val or None

    return ReverseProxyConfig(
        upstream_base_url=upstream_base_url,
        provider_prefixes=tuple(str(p) for p in data["provider_prefixes"]),
        blocked_agent_path_prefixes=tuple(
            str(p) for p in data.get("blocked_agent_path_prefixes", ())
        ),
        capability_header=str(data.get("capability_header", DEFAULT_CAPABILITY_HEADER)),
        auth_mode=auth_mode_lit,
        auth_inject_header=str(data.get("auth_inject_header", DEFAULT_AUTH_INJECT_HEADER)),
        auth_inject_prefix=str(data.get("auth_inject_prefix", DEFAULT_AUTH_INJECT_PREFIX)),
        swap_mode=swap_mode_lit,
        prefix_wire_headers=tuple(wire_hdrs),
        prefix_inject_headers=tuple(inj_hdrs),
        extra_headers=tuple(extra_pairs),
        captured_proxy=str(data["captured_proxy"]) if data.get("captured_proxy") else None,
        ca_bundle_path=str(data["ca_bundle_path"]) if data.get("ca_bundle_path") else None,
        connect_timeout=_read_duration_seconds(data, "connect_timeout_ms", "connect_timeout", 15.0),
        write_timeout=_read_duration_seconds(data, "write_timeout_ms", "write_timeout", 60.0),
        pool_timeout=_read_duration_seconds(data, "pool_timeout_ms", "pool_timeout", 15.0),
        stream_idle_timeout=_read_duration_seconds(
            data, "stream_idle_timeout_ms", "stream_idle_timeout", float(DEFAULT_STREAM_IDLE_TIMEOUT)
        ),
        epoch_file=Path(str(epoch_raw)) if epoch_raw else None,
        epoch_poll_interval=_read_duration_seconds(data, "epoch_poll_interval_ms", "epoch_poll_interval", 0.25),
        upstream_override=override_cfg,
        listen_uds_path=listen_uds_path,
        uds_only=uds_only_raw,
        uds_expected_host=str(data.get("uds_expected_host", "localhost")),
        driver=driver_lit,
        rpm_policy=rpm_policy,
        ledger=ledger_obj,
        hop_index=hop_index_raw,
        gateway_id=_opt_meta_str("gateway_id"),
        launch_id=_opt_meta_str("launch_id"),
        profile_name=_opt_meta_str("profile_name"),
        slot_tag=_opt_meta_str("slot_tag"),
        harness_name=_opt_meta_str("harness_name"),
    )


def serialize_connect_config(cfg: ConnectRelayConfig) -> dict[str, Any]:
    broker_dict: dict[str, Any] | None = None
    if cfg.broker is not None:
        broker_dict = {
            "broker_url": cfg.broker.broker_url,
            "auth_username": cfg.broker.auth_username,
            "zone_header": cfg.broker.zone_header,
            "expected_zone": cfg.broker.expected_zone,
            "require_zone_echo": cfg.broker.require_zone_echo,
            "ca_bundle_path": cfg.broker.ca_bundle_path,
        }
    return {
        "broker": broker_dict,
        "blocked_hosts": list(cfg.blocked_hosts),
        "run_allowed_hosts": list(cfg.run_allowed_hosts),
        "gui_connect_allowed_hosts": list(cfg.gui_connect_allowed_hosts),
        "unlisted_hosts": cfg.unlisted_hosts,
        "auth_mode": cfg.auth_mode,
        "captured_proxy": cfg.captured_proxy,
        "ca_bundle_path": cfg.ca_bundle_path,
        "client_hello_timeout_ms": _seconds_to_ms(cfg.client_hello_timeout),
        "header_timeout_ms": _seconds_to_ms(cfg.header_timeout),
        "dial_timeout_ms": _seconds_to_ms(cfg.dial_timeout),
        "epoch_file": str(cfg.epoch_file) if cfg.epoch_file is not None else None,
        "epoch_poll_interval_ms": _seconds_to_ms(cfg.epoch_poll_interval),
    }


def deserialize_connect_config(data: Mapping[str, Any]) -> ConnectRelayConfig:
    broker_raw = data.get("broker")
    broker_cfg: ConnectBrokerConfig | None = None
    if isinstance(broker_raw, Mapping):
        broker_cfg = ConnectBrokerConfig(
            broker_url=str(broker_raw["broker_url"]),
            auth_username=str(broker_raw.get("auth_username", "csk-gateway")),
            zone_header=(
                str(broker_raw["zone_header"]) if broker_raw.get("zone_header") else None
            ),
            expected_zone=(
                str(broker_raw["expected_zone"])
                if broker_raw.get("expected_zone") is not None
                else None
            ),
            require_zone_echo=bool(broker_raw.get("require_zone_echo", True)),
            ca_bundle_path=(
                str(broker_raw["ca_bundle_path"]) if broker_raw.get("ca_bundle_path") else None
            ),
        )
    unlisted_raw = str(data.get("unlisted_hosts", "refuse"))
    if unlisted_raw not in ("refuse", "upstream"):
        raise GatewaySidecarError("sidecar_invalid_config")
    unlisted_lit: Literal["refuse", "upstream"] = (
        "upstream" if unlisted_raw == "upstream" else "refuse"
    )
    auth_mode_raw = str(data.get("auth_mode", "capability"))
    if auth_mode_raw not in ("capability", "peer_uid"):
        raise GatewaySidecarError("sidecar_invalid_config")
    auth_mode_lit: Literal["capability", "peer_uid"] = (
        "peer_uid" if auth_mode_raw == "peer_uid" else "capability"
    )
    epoch_raw = data.get("epoch_file")
    return ConnectRelayConfig(
        broker=broker_cfg,
        blocked_hosts=tuple(str(h) for h in data.get("blocked_hosts", ())),
        run_allowed_hosts=tuple(str(h) for h in data.get("run_allowed_hosts", ())),
        gui_connect_allowed_hosts=tuple(str(h) for h in data.get("gui_connect_allowed_hosts", ())),
        unlisted_hosts=unlisted_lit,
        auth_mode=auth_mode_lit,
        captured_proxy=str(data["captured_proxy"]) if data.get("captured_proxy") else None,
        ca_bundle_path=str(data["ca_bundle_path"]) if data.get("ca_bundle_path") else None,
        client_hello_timeout=_read_duration_seconds(data, "client_hello_timeout_ms", "client_hello_timeout", 10.0),
        header_timeout=_read_duration_seconds(data, "header_timeout_ms", "header_timeout", 15.0),
        dial_timeout=_read_duration_seconds(data, "dial_timeout_ms", "dial_timeout", 15.0),
        epoch_file=Path(str(epoch_raw)) if epoch_raw else None,
        epoch_poll_interval=_read_duration_seconds(data, "epoch_poll_interval_ms", "epoch_poll_interval", 0.25),
    )


# ---------------------------------------------------------------------------
# Sidecar Server State & RPC Dispatcher
# ---------------------------------------------------------------------------


@dataclass
class _ManagedSession:
    session_id: str
    gateway_id: str
    idempotency_token: str = field(repr=False)
    fingerprint: str
    proxy_server: ReverseProxyServer
    connect_server: ConnectRelayServer | None
    token_provider: TokenProvider
    state: Literal["acquired", "bound", "released"]
    custody_tier: str = gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID
    holder_pid: int | None = None
    holder_incarnation: dict[str, Any] | None = None
    rollback_task: asyncio.Task[None] | None = field(default=None, repr=False)

    def to_non_secret_session_payload(
        self,
        *,
        secret_channel_descriptors: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Strictly non-secret session metadata for Acquire / Bind JSON responses.

        NEVER serializes ``proxy_cap``, ``connect_cap``, ``connect_url``, or ``placeholders``.
        """
        uds_path = getattr(self.proxy_server, "uds_path", None)
        swap_mode = getattr(self.proxy_server, "swap_mode", "passthrough")
        wire_headers = getattr(self.proxy_server, "placeholder_wire_headers", {})
        payload: dict[str, Any] = {
            "session_id": self.session_id,
            "gateway_id": self.gateway_id,
            "idempotency_token": self.idempotency_token,
            "holder_pid": self.holder_pid,
            "proxy_port": self.proxy_server.port,
            "proxy_url": self.proxy_server.base_url,
            "uds_path": str(uds_path) if uds_path is not None else None,
            "capability_header": self.proxy_server.capability_header,
            "connect_port": self.connect_server.port if self.connect_server else None,
            "connect_auth_mode": (
                self.connect_server.auth_mode if self.connect_server else "none"
            ),
            "custody_tier": self.custody_tier,
            "swap_mode": swap_mode,
            "placeholder_wire_headers": dict(wire_headers),
            "sidecar_pid": os.getpid(),
            "state": self.state,
        }
        if secret_channel_descriptors is not None:
            payload["secret_channel_descriptors"] = list(secret_channel_descriptors)
        return payload

    def to_acquire_payload(self) -> dict[str, Any]:
        """Strictly non-secret Acquire session metadata (secrets travel exclusively over OS secret channel)."""
        return self.to_non_secret_session_payload(secret_channel_descriptors=[])

    def to_secret_payload_bytes(self) -> bytes:
        """Serialize secret capabilities and placeholders exclusively for the OS secret channel."""
        placeholders = getattr(self.proxy_server, "placeholders", {})
        doc: dict[str, Any] = {
            "format": SECRET_CHANNEL_FORMAT,
            "session_id": self.session_id,
            "proxy_cap": self.proxy_server.capability,
            "connect_cap": (
                self.connect_server.capability
                if self.connect_server and self.connect_server.auth_mode == "capability"
                else None
            ),
            "connect_url": self.connect_server.proxy_url if self.connect_server else None,
            "placeholders": dict(placeholders),
        }
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_inspect_payload(self) -> dict[str, Any]:
        """Non-secret inspection record (never exposes capabilities or tokens)."""
        uds_path = getattr(self.proxy_server, "uds_path", None)
        swap_mode = getattr(self.proxy_server, "swap_mode", "passthrough")
        return {
            "session_id": self.session_id,
            "gateway_id": self.gateway_id,
            "holder_pid": self.holder_pid,
            "proxy_port": self.proxy_server.port if self.state != "released" else None,
            "proxy_url": self.proxy_server.base_url if self.state != "released" else None,
            "uds_path": str(uds_path) if uds_path is not None and self.state != "released" else None,
            "capability_header": self.proxy_server.capability_header,
            "connect_port": (
                self.connect_server.port
                if self.connect_server and self.state != "released"
                else None
            ),
            "connect_auth_mode": (
                self.connect_server.auth_mode if self.connect_server else "none"
            ),
            "custody_tier": self.custody_tier,
            "swap_mode": swap_mode,
            "sidecar_pid": os.getpid(),
            "state": self.state,
            "revoked": self.proxy_server.revoked
            or (self.connect_server.revoked if self.connect_server else False),
        }


def _compute_acquire_fingerprint(req: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        {
            "gateway_id": req.get("gateway_id"),
            "holder_pid": req.get("holder_pid"),
            "require_bind": bool(req.get("require_bind", False)),
            "proxy_config": req.get("proxy_config"),
            "connect_config": req.get("connect_config"),
            "csk_home": req.get("csk_home"),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class _CustodyGateway:
    """Gateway profile + posture resolved from the effective (system + user) config."""

    profile: gateway_config.GatewayProfile
    posture: str
    min_custody_tier: str | None = None


_NOT_PRELOADED: Any = object()


def _config_error_code(exc: BaseException) -> str:
    match = _CONFIG_ERROR_CODE_RE.match(str(exc))
    return match.group(1) if match else "gateway_config_invalid"


def _extract_min_custody_tier(global_cfg: Any) -> str | None:
    tier = getattr(global_cfg, "security_min_custody_tier", None)
    return str(tier) if isinstance(tier, str) and tier else None


def _resolve_config_path_for_home(csk_home: Path | None) -> Path | None:
    env_cfg_raw = os.environ.get("CSK_CONFIG")
    if csk_home is None:
        return Path(env_cfg_raw).expanduser() if env_cfg_raw else None
    home_expanded = csk_home.expanduser()
    default_cfg = home_expanded / "config.json"
    if env_cfg_raw:
        env_cfg = Path(env_cfg_raw).expanduser()
        default_user_home = (Path.home() / ".cocoaskills").expanduser()
        if (
            not os.path.lexists(default_cfg)
            or os.path.realpath(env_cfg.parent) == os.path.realpath(home_expanded)
            or os.path.realpath(home_expanded) == os.path.realpath(default_user_home)
        ):
            return env_cfg
    return default_cfg


def _load_custody_gateway(csk_home: Path, gateway_id: str) -> _CustodyGateway | None:
    """Resolve ``gateway_id`` from effective config (blocking file I/O; run off-loop).

    Calls ``config.load_config(cfg_path, quiet=True)`` even when the user
    ``config.json`` is absent so system-policy-only gateways work on fresh machines.
    Untrusted System Policy / malformed config errors are PROPAGATED (never
    silently downgraded to an unauthenticated provider).
    """
    cfg_path = _resolve_config_path_for_home(csk_home)
    try:
        global_cfg = config.load_config(cfg_path, quiet=True)
    except config.ConfigError as exc:
        raise GatewaySidecarError(_config_error_code(exc)) from exc
    except OSError as exc:
        raise GatewaySidecarError("gateway_config_invalid") from exc
    try:
        profiles, aliases = gateway_config.load_gateways_from_config(global_cfg)
        profile = gateway_config.resolve_gateway_reference(gateway_id, profiles, aliases)
    except config.ConfigError as exc:
        raise GatewaySidecarError(_config_error_code(exc)) from exc
    except gateway_config.GatewayConfigError as exc:
        if exc.code == "gateway_unknown":
            return None
        raise GatewaySidecarError(exc.code) from exc
    return _CustodyGateway(
        profile=profile,
        posture=global_cfg.security_posture,
        min_custody_tier=_extract_min_custody_tier(global_cfg),
    )


def _custody_manager(
    csk_home: Path,
    loaded: _CustodyGateway,
    *,
    proxy_url: str | None,
) -> gateway_auth.GatewayTokenManager:
    manager = gateway_auth.GatewayTokenManager(
        csk_home,
        loaded.profile,
        posture=loaded.posture,
        proxy_url=proxy_url,
        min_custody_tier=loaded.min_custody_tier,
    )
    manager.start_revocation_watcher()
    return manager


def _build_token_provider_from_request(
    req: Mapping[str, Any],
    proxy_cfg: ReverseProxyConfig,
    *,
    custody: Any = _NOT_PRELOADED,
) -> TokenProvider:
    static_token = req.get("static_token")
    initial_epoch_raw = req.get("initial_epoch")
    initial_epoch: int | None = None
    if initial_epoch_raw is not None:
        if isinstance(initial_epoch_raw, bool) or not isinstance(initial_epoch_raw, int) or initial_epoch_raw < 0:
            raise GatewaySidecarError("sidecar_invalid_request")
        initial_epoch = initial_epoch_raw
    if isinstance(static_token, str) and static_token:
        return StaticTokenProvider(
            static_token,
            epoch_file=proxy_cfg.epoch_file,
            initial_epoch=initial_epoch,
        )

    # Integration path with gateway_config + gateway_auth custody manager when present.
    csk_home_raw = req.get("csk_home")
    gateway_id = str(req.get("gateway_id", ""))
    if csk_home_raw and gateway_id:
        csk_home = Path(str(csk_home_raw))
        loaded = (
            _load_custody_gateway(csk_home, gateway_id)
            if custody is _NOT_PRELOADED
            else custody
        )
        if loaded is not None:
            return _custody_manager(csk_home, loaded, proxy_url=proxy_cfg.captured_proxy)

    if proxy_cfg.auth_mode == "none":
        return StaticTokenProvider(
            "",
            epoch_file=proxy_cfg.epoch_file,
            initial_epoch=initial_epoch,
            allow_empty=True,
        )

    raise GatewaySidecarError("sidecar_token_provider_unavailable")


def _try_build_custody_token_provider(
    csk_home: Path,
    gateway_id: str,
    *,
    proxy_url: str | None = None,
) -> TokenProvider | None:
    """Build a GatewayTokenManager backed by gateway_config + gateway_auth custody.

    ``proxy_url`` is the pre-captured host proxy, so IdP refresh traffic follows the
    same egress path as the session. ``ConfigError`` (e.g. ``system_config_untrusted``)
    propagates as ``GatewaySidecarError``.
    """
    loaded = _load_custody_gateway(csk_home, gateway_id)
    if loaded is None:
        return None
    return _custody_manager(csk_home, loaded, proxy_url=proxy_url)


async def _stop_provider_watcher(provider: Any) -> None:
    stop_watcher = getattr(provider, "stop_revocation_watcher", None)
    if callable(stop_watcher):
        with contextlib.suppress(Exception):
            await stop_watcher()


async def verify_pre_spawn_auth(provider: Any, auth_mode: str) -> None:
    """Refuse a session BEFORE any listener binds unless custody tier & auth are live.

    Checks ``min_custody_tier`` FIRST (so ``custody_tier_insufficient`` exit 3 is never
    masked by revocation or missing-login exit 1), then checks revocation and verifies
    non-empty credentials (supporting both primary and prefix-only ``static_secret``).
    """
    min_tier = getattr(provider, "_min_custody_tier", None)
    if min_tier is not None:
        provider_tier = str(
            getattr(provider, "custody_tier", gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID)
        )
        try:
            gateway_keychain.check_custody_tier(provider_tier, min_tier)
        except gateway_keychain.GatewayKeychainError as exc:
            raise GatewaySidecarError(exc.code) from exc

    if auth_mode == "none":
        return

    verify_live = getattr(provider, "verify_auth_live", None)
    if callable(verify_live):
        try:
            await verify_live()
            return
        except GatewayProxyError as exc:
            code = exc.code
        except (gateway_auth.GatewayAuthError, gateway_keychain.GatewayKeychainError) as exc:
            code = exc.code
        except Exception:
            code = "gateway_token_unavailable"
        raise GatewaySidecarError("gateway_login_required" if code in _LOGIN_REQUIRED_CODES else code)

    acheck = getattr(provider, "acheck_revoked", None)
    if callable(acheck):
        try:
            revoked = bool(await acheck())
        except Exception as exc:
            raise GatewaySidecarError("gateway_login_required") from exc
    else:
        revoked = _provider_is_revoked(provider)
    if revoked:
        raise GatewaySidecarError("gateway_login_required")

    code = "gateway_token_unavailable"
    try:
        token = await provider.get_access_token()
    except GatewayProxyError as exc:
        code = exc.code
    except (gateway_auth.GatewayAuthError, gateway_keychain.GatewayKeychainError) as exc:
        code = exc.code
    except Exception:
        code = "gateway_token_unavailable"
    else:
        if isinstance(token, str) and token:
            return
        code = "gateway_token_unavailable"
    if auth_mode == "static_secret" and code in _LOGIN_REQUIRED_CODES:
        all_getter = getattr(provider, "get_all_active_secrets", None)
        if callable(all_getter):
            with contextlib.suppress(Exception):
                if tuple(all_getter()):
                    return
    raise GatewaySidecarError("gateway_login_required" if code in _LOGIN_REQUIRED_CODES else code)


class GatewaySidecarServer:
    """Async RPC coordinator managing fenced gateway sessions."""

    def __init__(self, *, liveness_interval: float = DEFAULT_LIVENESS_INTERVAL) -> None:
        self._liveness_interval = max(0.05, liveness_interval)
        self._sessions: dict[str, _ManagedSession] = {}
        self._by_idempotency: dict[str, str] = {}
        # Bounded replay windows: released session ids and released idempotency
        # tokens (token -> (fingerprint, session_id)) are retained so a replayed
        # Acquire can never resurrect a released session.
        self._released_ids: OrderedDict[str, None] = OrderedDict()
        self._released_idempotency: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._shutdown_event = asyncio.Event()
        self._control_closed = False
        self._lock = asyncio.Lock()

    @property
    def active_session_count(self) -> int:
        return sum(1 for s in self._sessions.values() if s.state != "released")

    def _remember_released(self, session: _ManagedSession) -> None:
        self._released_ids[session.session_id] = None
        self._released_ids.move_to_end(session.session_id)
        while len(self._released_ids) > MAX_IDEMPOTENCY_REPLAY_ENTRIES:
            self._released_ids.popitem(last=False)
        self._released_idempotency[session.idempotency_token] = (
            session.fingerprint,
            session.session_id,
        )
        self._released_idempotency.move_to_end(session.idempotency_token)
        while len(self._released_idempotency) > MAX_IDEMPOTENCY_REPLAY_ENTRIES:
            self._released_idempotency.popitem(last=False)

    async def _teardown_session(self, session: _ManagedSession) -> None:
        if session.rollback_task is not None and not session.rollback_task.done():
            session.rollback_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await session.rollback_task
        session.rollback_task = None
        session.state = "released"
        self._remember_released(session)
        await session.proxy_server.stop()
        if session.connect_server is not None:
            await session.connect_server.stop()
        await _stop_provider_watcher(session.token_provider)

    async def _schedule_rollback(self, session_id: str, timeout: float) -> None:
        try:
            await asyncio.sleep(timeout)
        except asyncio.CancelledError:
            return
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is not None and session.state == "acquired":
                await self._teardown_session(session)
                self._sessions.pop(session_id, None)
                self._by_idempotency.pop(session.idempotency_token, None)
                if self._control_closed and self.active_session_count == 0:
                    self._shutdown_event.set()

    async def handle_request(self, req: Mapping[str, Any]) -> dict[str, Any]:
        """Dispatch an in-process RPC returning strictly non-secret JSON (zero capabilities/placeholders)."""
        sanitized_req: Mapping[str, Any] = req
        inproc_secrets: dict[str, Any] | None = None
        if "static_token" in req:
            req_copy = dict(req)
            tok_val = req_copy.pop("static_token")
            sanitized_req = req_copy
            if isinstance(tok_val, str) and tok_val:
                inproc_secrets = {"static_token": tok_val}
        resp, _ = await self.handle_request_with_secrets(sanitized_req, incoming_secrets=inproc_secrets)
        return resp

    async def handle_request_with_secrets(
        self,
        req: Mapping[str, Any],
        *,
        incoming_secrets: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bytes | None]:
        """Dispatch an RPC returning ``(non_secret_json_response, secret_channel_payload_or_none)``."""
        if any(k in req for k in _WIRE_FORBIDDEN_SECRET_KEYS):
            return {"ok": False, "error": "sidecar_secret_channel_error"}, None
        op = req.get("op")
        if not isinstance(op, str):
            return {"ok": False, "error": "sidecar_invalid_op"}, None

        try:
            if op == "Acquire":
                return await self._op_acquire(req, incoming_secrets=incoming_secrets)
            if op == "Bind":
                return await self._op_bind(req), None
            if op == "Inspect":
                return await self._op_inspect(req), None
            if op == "Release":
                return await self._op_release(req), None
            if op == "Revoke":
                return await self._op_revoke(req), None
            if op == "Shutdown":
                return await self._op_shutdown(), None
            return {"ok": False, "error": "sidecar_unknown_op"}, None
        except GatewaySidecarError as exc:
            return {"ok": False, "error": exc.code}, None
        except (KeyError, TypeError, ValueError):
            return {"ok": False, "error": "sidecar_invalid_request"}, None

    async def _op_acquire(
        self,
        req: Mapping[str, Any],
        *,
        incoming_secrets: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bytes]:
        idem = req.get("idempotency_token")
        gateway_id = req.get("gateway_id")
        if not isinstance(idem, str) or not idem.strip():
            raise GatewaySidecarError("sidecar_idempotency_token_required")
        if not isinstance(gateway_id, str) or not gateway_id.strip():
            raise GatewaySidecarError("sidecar_gateway_id_required")

        fingerprint = _compute_acquire_fingerprint(req)

        async with self._lock:
            existing_id = self._by_idempotency.get(idem)
            if existing_id is not None and existing_id in self._sessions:
                existing = self._sessions[existing_id]
                if existing.fingerprint != fingerprint:
                    raise GatewaySidecarError("sidecar_idempotency_conflict")
                return (
                    {
                        "ok": True,
                        "changed": False,
                        "session": existing.to_non_secret_session_payload(
                            secret_channel_descriptors=[],
                        ),
                        "secret_channel_descriptors": [],
                    },
                    existing.to_secret_payload_bytes(),
                )
            released = self._released_idempotency.get(idem)
            if released is not None:
                if released[0] != fingerprint:
                    raise GatewaySidecarError("sidecar_idempotency_conflict")
                raise GatewaySidecarError("sidecar_session_released")

            proxy_raw = req.get("proxy_config")
            if not isinstance(proxy_raw, Mapping):
                raise GatewaySidecarError("sidecar_invalid_config")
            raw_up_cap = (
                incoming_secrets.get("upstream_cap_secret")
                if isinstance(incoming_secrets, Mapping)
                else None
            )
            upstream_cap_secret = (
                str(raw_up_cap) if isinstance(raw_up_cap, str) and raw_up_cap else None
            )
            csk_home_for_cfg = Path(str(req["csk_home"])) if req.get("csk_home") else None
            proxy_cfg = deserialize_proxy_config(
                proxy_raw,
                upstream_cap_secret=upstream_cap_secret,
                csk_home=csk_home_for_cfg,
            )

            connect_raw = req.get("connect_config")
            connect_cfg: ConnectRelayConfig | None = None
            if connect_raw is not None:
                if not isinstance(connect_raw, Mapping):
                    raise GatewaySidecarError("sidecar_invalid_config")
                connect_cfg = deserialize_connect_config(connect_raw)

            require_bind = bool(req.get("require_bind", False))
            holder_pid_raw = req.get("holder_pid")
            holder_pid: int | None = None
            holder_inc: dict[str, Any] | None = None
            if holder_pid_raw is not None:
                if type(holder_pid_raw) is not int or holder_pid_raw <= 0:
                    raise GatewaySidecarError("sidecar_invalid_holder_pid")
                holder_pid = holder_pid_raw

            if not require_bind and holder_pid is not None:
                holder_inc = await asyncio.to_thread(capture_holder_incarnation, holder_pid)
                if holder_inc is None:
                    raise GatewaySidecarError("sidecar_holder_dead")

            bind_timeout = _read_duration_seconds(
                req,
                "bind_timeout_ms",
                "bind_timeout_seconds",
                DEFAULT_BIND_TIMEOUT_SECONDS,
                min_seconds=0.05,
                max_seconds=300.0,
            )

            if any(k in req for k in _WIRE_FORBIDDEN_SECRET_KEYS):
                raise GatewaySidecarError("sidecar_secret_channel_error")
            incoming_static = (
                incoming_secrets.get("static_token")
                if isinstance(incoming_secrets, Mapping)
                else None
            )
            static_token = (
                incoming_static
                if isinstance(incoming_static, str) and incoming_static
                else None
            )
            req_for_provider: Mapping[str, Any] = req
            if static_token is not None:
                merged_req = dict(req)
                merged_req["static_token"] = static_token
                req_for_provider = merged_req

            csk_home_raw = req.get("csk_home")
            loaded_custody: _CustodyGateway | None = None
            cfg_target_home = Path(str(csk_home_raw)) if csk_home_raw else None
            cfg_target_path = _resolve_config_path_for_home(cfg_target_home)
            try:
                csk_cfg = await asyncio.to_thread(config.load_config, cfg_target_path, quiet=True)
            except config.ConfigError as exc:
                raise GatewaySidecarError(_config_error_code(exc)) from exc
            except OSError as exc:
                raise GatewaySidecarError("gateway_config_invalid") from exc
            min_tier = _extract_min_custody_tier(csk_cfg)
            if min_tier is not None:
                try:
                    gateway_keychain.check_custody_tier(
                        gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID, min_tier
                    )
                except gateway_keychain.GatewayKeychainError as exc:
                    raise GatewaySidecarError(exc.code) from exc
            if csk_home_raw and static_token is None and gateway_id:
                loaded_custody = await asyncio.to_thread(
                    _load_custody_gateway, Path(str(csk_home_raw)), gateway_id
                )
            if loaded_custody is not None:
                token_provider = _build_token_provider_from_request(
                    req_for_provider, proxy_cfg, custody=loaded_custody
                )
            else:
                token_provider = _build_token_provider_from_request(req_for_provider, proxy_cfg)

            # Mandatory pre-spawn auth: no listener is bound and no session is
            # returned unless custody is live (not revoked, token obtainable).
            try:
                await verify_pre_spawn_auth(token_provider, proxy_cfg.auth_mode)
            except BaseException:
                await _stop_provider_watcher(token_provider)
                raise

            proxy_server = ReverseProxyServer(proxy_cfg, token_provider)
            connect_server = (
                ConnectRelayServer(connect_cfg, token_provider) if connect_cfg is not None else None
            )

            try:
                await proxy_server.start()
                if connect_server is not None:
                    await connect_server.start()
            except BaseException:
                await proxy_server.stop()
                if connect_server is not None:
                    await connect_server.stop()
                await _stop_provider_watcher(token_provider)
                raise

            session_id = "gw-" + uuid.uuid4().hex
            state: Literal["acquired", "bound", "released"] = (
                "bound" if (not require_bind and holder_inc is not None) else "acquired"
            )
            provider_tier = str(
                getattr(
                    token_provider,
                    "custody_tier",
                    gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID,
                )
            )
            managed = _ManagedSession(
                session_id=session_id,
                gateway_id=gateway_id,
                idempotency_token=idem,
                fingerprint=fingerprint,
                proxy_server=proxy_server,
                connect_server=connect_server,
                token_provider=token_provider,
                state=state,
                custody_tier=provider_tier,
                holder_pid=holder_pid if state == "bound" else None,
                holder_incarnation=holder_inc if state == "bound" else None,
            )
            if state == "acquired":
                managed.rollback_task = asyncio.create_task(
                    self._schedule_rollback(session_id, bind_timeout)
                )

            self._sessions[session_id] = managed
            self._by_idempotency[idem] = session_id
            return (
                {
                    "ok": True,
                    "changed": True,
                    "session": managed.to_non_secret_session_payload(
                        secret_channel_descriptors=[],
                    ),
                    "secret_channel_descriptors": [],
                },
                managed.to_secret_payload_bytes(),
            )

    async def _op_bind(self, req: Mapping[str, Any]) -> dict[str, Any]:
        session_id = req.get("session_id")
        holder_pid = req.get("holder_pid")
        if not isinstance(session_id, str) or type(holder_pid) is not int or holder_pid <= 0:
            raise GatewaySidecarError("sidecar_invalid_request")

        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None or session.state == "released":
                raise GatewaySidecarError("sidecar_session_unknown")
            if session.state == "bound":
                if session.holder_pid == holder_pid:
                    if session.holder_incarnation is not None and not await asyncio.to_thread(
                        is_holder_alive, session.holder_incarnation
                    ):
                        await self._teardown_session(session)
                        self._sessions.pop(session_id, None)
                        self._by_idempotency.pop(session.idempotency_token, None)
                        raise GatewaySidecarError("sidecar_holder_dead")
                    return {
                        "ok": True,
                        "changed": False,
                        "session": session.to_non_secret_session_payload(),
                    }
                raise GatewaySidecarError("sidecar_holder_mismatch")

            inc = await asyncio.to_thread(capture_holder_incarnation, holder_pid)
            if inc is None:
                await self._teardown_session(session)
                self._sessions.pop(session_id, None)
                self._by_idempotency.pop(session.idempotency_token, None)
                raise GatewaySidecarError("sidecar_holder_dead")

            if session.rollback_task is not None and not session.rollback_task.done():
                session.rollback_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await session.rollback_task
            session.rollback_task = None
            session.holder_pid = holder_pid
            session.holder_incarnation = inc
            session.state = "bound"
            return {
                "ok": True,
                "changed": True,
                "session": session.to_non_secret_session_payload(),
            }

    async def _op_inspect(self, req: Mapping[str, Any]) -> dict[str, Any]:
        session_id = req.get("session_id")
        async with self._lock:
            if session_id is not None:
                if not isinstance(session_id, str):
                    raise GatewaySidecarError("sidecar_invalid_request")
                session = self._sessions.get(session_id)
                if session is None:
                    return {
                        "ok": True,
                        "session": None,
                        "released": session_id in self._released_ids,
                        "sidecar_pid": os.getpid(),
                    }
                return {
                    "ok": True,
                    "session": session.to_inspect_payload(),
                    "sidecar_pid": os.getpid(),
                }
            return {
                "ok": True,
                "sessions": [s.to_inspect_payload() for s in self._sessions.values()],
                "sidecar_pid": os.getpid(),
            }

    async def _op_release(self, req: Mapping[str, Any]) -> dict[str, Any]:
        session_id = req.get("session_id")
        async with self._lock:
            if session_id is not None:
                if not isinstance(session_id, str):
                    raise GatewaySidecarError("sidecar_invalid_request")
                session = self._sessions.pop(session_id, None)
                if session is None:
                    return {
                        "ok": True,
                        "released": False,
                        "already_released": session_id in self._released_ids,
                    }
                self._by_idempotency.pop(session.idempotency_token, None)
                await self._teardown_session(session)
                return {"ok": True, "released": True, "already_released": False}

            released_any = bool(self._sessions)
            for sid, session in list(self._sessions.items()):
                self._sessions.pop(sid, None)
                self._by_idempotency.pop(session.idempotency_token, None)
                await self._teardown_session(session)
            return {"ok": True, "released": released_any, "already_released": not released_any}

    async def _op_revoke(self, req: Mapping[str, Any]) -> dict[str, Any]:
        session_id = req.get("session_id")
        async with self._lock:
            targets: list[_ManagedSession] = []
            if session_id is not None:
                if not isinstance(session_id, str):
                    raise GatewaySidecarError("sidecar_invalid_request")
                s = self._sessions.get(session_id)
                if s is not None:
                    targets.append(s)
            else:
                targets = list(self._sessions.values())
            for session in targets:
                session.proxy_server.revoke()
                if session.connect_server is not None:
                    session.connect_server.revoke()
            return {"ok": True, "revoked_count": len(targets)}

    async def _op_shutdown(self) -> dict[str, Any]:
        async with self._lock:
            for sid, session in list(self._sessions.items()):
                self._sessions.pop(sid, None)
                self._by_idempotency.pop(session.idempotency_token, None)
                await self._teardown_session(session)
            self._shutdown_event.set()
        return {"ok": True}

    async def on_control_eof(self) -> None:
        """Roll back any unbound sessions on control FD EOF; exit if none remain."""
        async with self._lock:
            self._control_closed = True
            for sid, session in list(self._sessions.items()):
                if session.state == "acquired":
                    self._sessions.pop(sid, None)
                    self._by_idempotency.pop(session.idempotency_token, None)
                    await self._teardown_session(session)
            if self.active_session_count == 0:
                self._shutdown_event.set()

    async def watch_holders_loop(self) -> None:
        """Watch verified holder_pid liveness for all bound sessions.

        Kernel process inspection runs off the event loop and outside the session
        lock; teardown re-checks that the session is still the same bound record.
        """
        while not self._shutdown_event.is_set():
            await asyncio.sleep(self._liveness_interval)
            async with self._lock:
                watched = [
                    (sid, session, dict(session.holder_incarnation))
                    for sid, session in self._sessions.items()
                    if session.state == "bound" and session.holder_incarnation is not None
                ]
            dead: list[tuple[str, _ManagedSession]] = []
            for sid, session, inc in watched:
                if not await asyncio.to_thread(is_holder_alive, inc):
                    dead.append((sid, session))
            async with self._lock:
                for sid, session in dead:
                    if self._sessions.get(sid) is session and session.state == "bound":
                        self._sessions.pop(sid, None)
                        self._by_idempotency.pop(session.idempotency_token, None)
                        await self._teardown_session(session)
                if self._control_closed and self.active_session_count == 0:
                    self._shutdown_event.set()

    async def shutdown_all(self) -> None:
        async with self._lock:
            for sid, session in list(self._sessions.items()):
                self._sessions.pop(sid, None)
                self._by_idempotency.pop(session.idempotency_token, None)
                await self._teardown_session(session)
            self._shutdown_event.set()


def _attach_secret_descriptors(
    resp: dict[str, Any],
    descriptors: list[dict[str, Any]],
) -> None:
    resp["secret_channel_descriptors"] = list(descriptors)
    sess = resp.get("session")
    if isinstance(sess, dict):
        sess["secret_channel_descriptors"] = list(descriptors)


async def _run_control_loop_socket(
    server: GatewaySidecarServer,
    sock: socket.socket,
) -> None:
    """Line-oriented JSON RPC loop over POSIX AF_UNIX socket with SCM_RIGHTS secret FDs."""
    sock.setblocking(False)
    cmsg_space_fn: Any = getattr(socket, "CMSG_SPACE", None)
    ancbufsize = (
        int(cmsg_space_fn(array.array("i").itemsize * _MAX_SCM_FDS))
        if callable(cmsg_space_fn)
        else 0
    )
    buf = bytearray()
    discarding_oversized = False
    pending_fds: list[int] = []
    try:
        while not server._shutdown_event.is_set():
            line: bytes | None = None
            oversized = False
            frame_fds: list[int] = []

            while line is None:
                nl_idx = buf.find(b"\n")
                if nl_idx != -1:
                    if discarding_oversized:
                        del buf[: nl_idx + 1]
                        discarding_oversized = False
                        _close_fds(pending_fds)
                        oversized = True
                        line = b""
                    else:
                        line = bytes(buf[: nl_idx + 1])
                        del buf[: nl_idx + 1]
                        frame_fds = list(pending_fds)
                        pending_fds.clear()
                        if len(line) > MAX_CONTROL_LINE_BYTES:
                            _close_fds(frame_fds)
                            oversized = True
                    break

                if not discarding_oversized and len(buf) > MAX_CONTROL_LINE_BYTES:
                    discarding_oversized = True
                    buf.clear()
                    _close_fds(pending_fds)

                try:
                    chunk, new_fds = await _async_recvmsg(sock, 65_536, ancbufsize)
                except GatewaySidecarError:
                    _close_fds(pending_fds)
                    line = None
                    break
                except (OSError, ConnectionError):
                    chunk, new_fds = b"", []
                if not chunk:
                    _close_fds(new_fds)
                    _close_fds(pending_fds)
                    line = None
                    break
                if discarding_oversized:
                    _close_fds(new_fds)
                    chunk_nl = chunk.find(b"\n")
                    if chunk_nl != -1:
                        discarding_oversized = False
                        if chunk_nl + 1 < len(chunk):
                            buf.extend(chunk[chunk_nl + 1 :])
                        oversized = True
                        line = b""
                        break
                else:
                    pending_fds.extend(new_fds)
                    buf.extend(chunk)

            if line is None:
                break

            secret_payload: bytes | None = None
            try:
                if oversized or len(line) > MAX_CONTROL_LINE_BYTES:
                    resp: dict[str, Any] = {"ok": False, "error": "sidecar_message_too_large"}
                else:
                    try:
                        req = json.loads(
                            line.decode("utf-8"),
                            parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("invalid json constant")),
                        )
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                        resp = {"ok": False, "error": "sidecar_malformed_json"}
                    else:
                        if not isinstance(req, dict):
                            resp = {"ok": False, "error": "sidecar_malformed_json"}
                        elif any(k in req for k in _WIRE_FORBIDDEN_SECRET_KEYS):
                            resp = {"ok": False, "error": "sidecar_secret_channel_error"}
                        else:
                            incoming_secrets: dict[str, Any] | None = None
                            req_chan = req.get("request_secret_channel")
                            if req_chan is not None:
                                if not isinstance(req_chan, Mapping) or req_chan.get("kind") != "scm_rights_fd":
                                    resp = {"ok": False, "error": "sidecar_secret_channel_error"}
                                    incoming_secrets = None
                                elif len(frame_fds) != 1:
                                    resp = {"ok": False, "error": "sidecar_secret_channel_error"}
                                    incoming_secrets = None
                                else:
                                    in_fd = frame_fds.pop(0)
                                    try:
                                        incoming_secrets = _read_secret_payload_fd(in_fd)
                                    except GatewaySidecarError as exc:
                                        resp = {"ok": False, "error": exc.code}
                                        incoming_secrets = None
                                    else:
                                        try:
                                            resp, secret_payload = await server.handle_request_with_secrets(
                                                req,
                                                incoming_secrets=incoming_secrets,
                                            )
                                        except OSError:
                                            resp = {"ok": False, "error": "sidecar_bind_error"}
                                            secret_payload = None
                            elif frame_fds:
                                resp = {"ok": False, "error": "sidecar_secret_channel_error"}
                            else:
                                try:
                                    resp, secret_payload = await server.handle_request_with_secrets(req)
                                except OSError:
                                    resp = {"ok": False, "error": "sidecar_bind_error"}
                                    secret_payload = None
            finally:
                _close_fds(frame_fds)

            send_fds: list[int] = []
            try:
                if secret_payload is not None and resp.get("ok"):
                    sec_fd = _create_secret_payload_fd(secret_payload)
                    send_fds.append(sec_fd)
                    descriptors = [
                        {
                            "kind": "scm_rights_fd",
                            "format": SECRET_CHANNEL_FORMAT,
                            "fields": list(SECRET_CHANNEL_FIELDS),
                        }
                    ]
                    _attach_secret_descriptors(resp, descriptors)
                out = (json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8")
                await _async_send_with_fds(sock, out, send_fds)
            except (OSError, ConnectionError, GatewaySidecarError):
                break
            finally:
                _close_fds(send_fds)

            if server._shutdown_event.is_set():
                break
    finally:
        _close_fds(pending_fds)
        with contextlib.suppress(Exception):
            sock.close()
        await server.on_control_eof()


def _write_stdout_frame(stdout_buf: Any, out: bytes) -> None:
    stdout_buf.write(out)
    stdout_buf.flush()


async def _run_control_loop_stdio(server: GatewaySidecarServer) -> None:
    """Line-oriented control loop over stdin/stdout (Windows with private single-use named pipe).

    Both the blocking read and the blocking write run in the default executor.
    """
    loop = asyncio.get_running_loop()
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer
    try:
        while not server._shutdown_event.is_set():
            line = await loop.run_in_executor(None, stdin_buf.readline, MAX_CONTROL_LINE_BYTES + 1)
            if not line:
                break
            secret_payload: bytes | None = None
            if len(line) > MAX_CONTROL_LINE_BYTES:
                if not line.endswith(b"\n"):
                    while True:
                        discard = await loop.run_in_executor(None, stdin_buf.readline, MAX_CONTROL_LINE_BYTES)
                        if not discard or discard.endswith(b"\n"):
                            break
                resp: dict[str, Any] = {"ok": False, "error": "sidecar_message_too_large"}
            else:
                try:
                    req = json.loads(
                        line.decode("utf-8"),
                        parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("invalid json constant")),
                    )
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    resp = {"ok": False, "error": "sidecar_malformed_json"}
                else:
                    if not isinstance(req, dict):
                        resp = {"ok": False, "error": "sidecar_malformed_json"}
                    elif any(k in req for k in _WIRE_FORBIDDEN_SECRET_KEYS):
                        resp = {"ok": False, "error": "sidecar_secret_channel_error"}
                    else:
                        incoming_secrets: dict[str, Any] | None = None
                        req_chan = req.get("request_secret_channel")
                        if req_chan is not None:
                            if not isinstance(req_chan, Mapping) or req_chan.get("kind") != "named_pipe":
                                resp = {"ok": False, "error": "sidecar_secret_channel_error"}
                            else:
                                pipe_name = str(req_chan.get("pipe_name", ""))
                                try:
                                    incoming_secrets = await asyncio.to_thread(
                                        _read_windows_secret_pipe, pipe_name
                                    )
                                except GatewaySidecarError as exc:
                                    resp = {"ok": False, "error": exc.code}
                                else:
                                    try:
                                        resp, secret_payload = await server.handle_request_with_secrets(
                                            req,
                                            incoming_secrets=incoming_secrets,
                                        )
                                    except OSError:
                                        resp = {"ok": False, "error": "sidecar_bind_error"}
                                        secret_payload = None
                        else:
                            try:
                                resp, secret_payload = await server.handle_request_with_secrets(req)
                            except OSError:
                                resp = {"ok": False, "error": "sidecar_bind_error"}
                                secret_payload = None
            if secret_payload is not None and resp.get("ok"):
                try:
                    pipe_name = await asyncio.to_thread(_create_windows_secret_pipe, secret_payload)
                except GatewaySidecarError as exc:
                    if resp.get("changed") and isinstance(resp.get("session"), Mapping):
                        leaked_sid = resp["session"].get("session_id")
                        if isinstance(leaked_sid, str) and leaked_sid:
                            with contextlib.suppress(Exception):
                                await server._op_release({"session_id": leaked_sid})
                    resp = {"ok": False, "error": exc.code}
                else:
                    descriptors = [
                        {
                            "kind": "named_pipe",
                            "format": SECRET_CHANNEL_FORMAT,
                            "pipe_name": pipe_name,
                            "fields": list(SECRET_CHANNEL_FIELDS),
                        }
                    ]
                    _attach_secret_descriptors(resp, descriptors)
            out = (json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8")
            try:
                await loop.run_in_executor(None, _write_stdout_frame, stdout_buf, out)
            except OSError:
                break
            if server._shutdown_event.is_set():
                break
    finally:
        await server.on_control_eof()


async def _serve_sidecar(
    *,
    control_fd: int | None,
    use_stdio: bool,
    liveness_interval: float,
) -> int:
    server = GatewaySidecarServer(liveness_interval=liveness_interval)
    loop = asyncio.get_running_loop()

    def _request_stop() -> None:
        loop.create_task(server.shutdown_all())

    if os.name == "posix":
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.add_signal_handler(sig, _request_stop)

    watcher_task = asyncio.create_task(server.watch_holders_loop())
    control_task: asyncio.Task[None]
    if use_stdio:
        control_task = asyncio.create_task(_run_control_loop_stdio(server))
    else:
        assert control_fd is not None
        with contextlib.suppress(OSError):
            os.set_inheritable(control_fd, False)
        st = os.fstat(control_fd)
        if not stat.S_ISSOCK(st.st_mode):
            watcher_task.cancel()
            raise GatewaySidecarError("sidecar_control_fd_not_socket")
        sock = socket.socket(fileno=control_fd)
        control_task = asyncio.create_task(_run_control_loop_socket(server, sock))

    try:
        await server._shutdown_event.wait()
    finally:
        await server.shutdown_all()
        for task in (control_task, watcher_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(control_task, watcher_task, return_exceptions=True)
    return 0


# ---------------------------------------------------------------------------
# Python Client API (for station runtimes and managed desktop GUI hosts)
# ---------------------------------------------------------------------------


class GatewaySidecarClient:
    """Synchronous client spawning and controlling a fenced gateway_sidecar process."""

    def __init__(
        self,
        *,
        python_executable: str | None = None,
        liveness_interval: float = DEFAULT_LIVENESS_INTERVAL,
        rpc_timeout: float = DEFAULT_RPC_TIMEOUT_SECONDS,
    ) -> None:
        self._python = python_executable or sys.executable
        self._liveness_interval = liveness_interval
        self._rpc_timeout = rpc_timeout
        self._proc: subprocess.Popen[bytes] | None = None
        self._sock: socket.socket | None = None
        self._recv_buf = bytearray()
        self._use_stdio = os.name == "nt"
        self._argv: list[str] = []
        # Locally held secrets received strictly over private OS secret channels
        # (never sent back or received in Bind / Inspect JSON).
        self._session_secrets: dict[str, dict[str, Any]] = {}
        self._pending_outgoing_secrets: Mapping[str, Any] | None = None
        self._last_secret_doc: dict[str, Any] | None = None
        self.last_raw_response_line: bytes | None = None

    @property
    def sidecar_pid(self) -> int:
        if self._proc is None:
            raise GatewaySidecarError("sidecar_not_started")
        return int(self._proc.pid)

    @property
    def argv(self) -> tuple[str, ...]:
        return tuple(self._argv)

    def start(self) -> None:
        if self._proc is not None:
            return
        test_sys_cfg_override = False
        raw_sys_cfg = os.environ.get("CSK_SYSTEM_CONFIG")
        if config.is_system_config_test_mode() and raw_sys_cfg and os.path.lexists(raw_sys_cfg):
            if sys.platform == "win32":
                test_sys_cfg_override = True
            else:
                with contextlib.suppress(OSError):
                    test_sys_cfg_override = os.lstat(raw_sys_cfg).st_uid != 0
        entry_argv = (
            [
                self._python,
                "-I",
                "-c",
                (
                    "import sys; from csk import config, gateway_sidecar; "
                    "config.set_system_config_test_mode(True); "
                    "raise SystemExit(gateway_sidecar.main(sys.argv[2:]))"
                ),
                "csk.gateway_sidecar",
            ]
            if test_sys_cfg_override
            else [self._python, "-I", "-m", "csk.gateway_sidecar"]
        )
        if sys.platform != "win32" and not self._use_stdio:
            af_unix = getattr(socket, "AF_UNIX")
            parent_sock, child_sock = socket.socketpair(af_unix, socket.SOCK_STREAM)
            child_fd = child_sock.fileno()
            os.set_inheritable(child_fd, True)
            cmd = [
                *entry_argv,
                "--control-fd",
                str(child_fd),
                "--liveness-interval",
                str(self._liveness_interval),
            ]
            self._argv = list(cmd)
            try:
                self._proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    pass_fds=(child_fd,),
                    close_fds=True,
                )
            except BaseException:
                parent_sock.close()
                child_sock.close()
                raise
            finally:
                child_sock.close()
            parent_sock.settimeout(self._rpc_timeout)
            self._sock = parent_sock
            self._recv_buf.clear()
        else:
            cmd = [
                *entry_argv,
                "--control-stdio",
                "--liveness-interval",
                str(self._liveness_interval),
            ]
            self._argv = list(cmd)
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )

    def _send_socket_request(self, raw: bytes, send_fds: list[int]) -> tuple[bytes, list[int]]:
        assert self._sock is not None
        sendmsg_fn: Any = getattr(self._sock, "sendmsg", None)
        recvmsg_fn: Any = getattr(self._sock, "recvmsg", None)
        scm_rights = getattr(socket, "SCM_RIGHTS", None)
        cmsg_space_fn: Any = getattr(socket, "CMSG_SPACE", None)
        ancbufsize = (
            int(cmsg_space_fn(array.array("i").itemsize * _MAX_SCM_FDS))
            if callable(cmsg_space_fn)
            else 0
        )
        recv_flags = int(getattr(socket, "MSG_CMSG_CLOEXEC", 0))

        if send_fds and sendmsg_fn is not None and scm_rights is not None:
            anc = [(socket.SOL_SOCKET, int(scm_rights), array.array("i", send_fds))]
            view = memoryview(raw)
            sent = int(sendmsg_fn([view], anc))
            if sent <= 0:
                raise OSError("short sendmsg on control socket")
            if sent < len(raw):
                self._sock.sendall(view[sent:])
        else:
            self._sock.sendall(raw)

        received_fds: list[int] = []
        try:
            while True:
                nl_idx = self._recv_buf.find(b"\n")
                if nl_idx != -1:
                    line = bytes(self._recv_buf[: nl_idx + 1])
                    del self._recv_buf[: nl_idx + 1]
                    return line, received_fds
                if len(self._recv_buf) > MAX_CONTROL_LINE_BYTES:
                    raise GatewaySidecarError("sidecar_protocol_error")
                if recvmsg_fn is not None and ancbufsize > 0:
                    chunk, ancdata, msg_flags, _addr = recvmsg_fn(65_536, ancbufsize, recv_flags)
                    new_fds = _extract_scm_rights_fds(ancdata)
                    msg_ctrunc = int(getattr(socket, "MSG_CTRUNC", 0))
                    if msg_ctrunc and (int(msg_flags) & msg_ctrunc):
                        _close_fds(new_fds)
                        raise GatewaySidecarError("sidecar_secret_channel_error")
                    received_fds.extend(new_fds)
                else:
                    chunk = self._sock.recv(65_536)
                if not chunk:
                    return b"", received_fds
                self._recv_buf.extend(chunk)
        except BaseException:
            _close_fds(received_fds)
            raise

    def _rpc_with_secrets(
        self,
        payload: Mapping[str, Any],
        *,
        outgoing_secrets: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        if self._proc is None:
            self.start()
        req_doc: dict[str, Any] = dict(payload)
        send_fds: list[int] = []
        received_fds: list[int] = []
        try:
            if outgoing_secrets:
                sec_bytes = json.dumps(
                    dict(outgoing_secrets),
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                if not self._use_stdio:
                    send_fds.append(_create_secret_payload_fd(sec_bytes))
                    req_doc["request_secret_channel"] = {
                        "kind": "scm_rights_fd",
                        "format": SECRET_CHANNEL_FORMAT,
                    }
                else:
                    pipe_name = _create_windows_secret_pipe(sec_bytes)
                    req_doc["request_secret_channel"] = {
                        "kind": "named_pipe",
                        "format": SECRET_CHANNEL_FORMAT,
                        "pipe_name": pipe_name,
                    }

            raw = (json.dumps(req_doc, separators=(",", ":")) + "\n").encode("utf-8")
            try:
                if not self._use_stdio:
                    line, received_fds = self._send_socket_request(raw, send_fds)
                else:
                    assert self._proc is not None and self._proc.stdin and self._proc.stdout
                    self._proc.stdin.write(raw)
                    self._proc.stdin.flush()
                    line = self._proc.stdout.readline(MAX_CONTROL_LINE_BYTES + 1)
                    if len(line) > MAX_CONTROL_LINE_BYTES:
                        drain = line
                        while drain and not drain.endswith(b"\n"):
                            drain = self._proc.stdout.readline(MAX_CONTROL_LINE_BYTES)
                        raise GatewaySidecarError("sidecar_protocol_error")
            except OSError as exc:
                raise GatewaySidecarError("sidecar_control_io_error") from exc
            finally:
                _close_fds(send_fds)

            self.last_raw_response_line = line
            if not line:
                raise GatewaySidecarError("sidecar_exited_unexpectedly")
            try:
                resp = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GatewaySidecarError("sidecar_protocol_error") from exc
            if not isinstance(resp, dict):
                raise GatewaySidecarError("sidecar_protocol_error")
            if not resp.get("ok"):
                raise GatewaySidecarError(str(resp.get("error", "sidecar_error")))

            secret_doc: dict[str, Any] | None = None
            descriptors = resp.get("secret_channel_descriptors")
            if isinstance(descriptors, list) and descriptors:
                desc = descriptors[0]
                if isinstance(desc, Mapping):
                    kind = desc.get("kind")
                    if kind == "scm_rights_fd":
                        if not received_fds:
                            raise GatewaySidecarError("sidecar_secret_channel_error")
                        sec_fd = received_fds.pop(0)
                        secret_doc = _read_secret_payload_fd(sec_fd)
                    elif kind == "named_pipe":
                        pipe_name = str(desc.get("pipe_name", ""))
                        secret_doc = _read_windows_secret_pipe(pipe_name)
                    else:
                        raise GatewaySidecarError("sidecar_secret_channel_error")
            return resp, secret_doc
        finally:
            _close_fds(send_fds)
            _close_fds(received_fds)

    def _rpc(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        outgoing = self._pending_outgoing_secrets
        self._pending_outgoing_secrets = None
        resp, secret_doc = self._rpc_with_secrets(payload, outgoing_secrets=outgoing)
        self._last_secret_doc = secret_doc
        return resp

    def acquire(
        self,
        *,
        gateway_id: str,
        proxy_config: ReverseProxyConfig,
        idempotency_token: str | None = None,
        holder_pid: int | None = None,
        require_bind: bool = False,
        bind_timeout_seconds: float = DEFAULT_BIND_TIMEOUT_SECONDS,
        connect_config: ConnectRelayConfig | None = None,
        csk_home: Path | None = None,
        static_token: str | None = None,
        initial_epoch: int | None = None,
    ) -> GatewaySession:
        token = idempotency_token or uuid.uuid4().hex
        req: dict[str, Any] = {
            "op": "Acquire",
            "idempotency_token": token,
            "gateway_id": gateway_id,
            "holder_pid": holder_pid,
            "require_bind": require_bind,
            "bind_timeout_ms": _seconds_to_ms(bind_timeout_seconds),
            "proxy_config": serialize_proxy_config(proxy_config),
            "connect_config": (
                serialize_connect_config(connect_config) if connect_config is not None else None
            ),
            "csk_home": str(csk_home) if csk_home is not None else None,
            "initial_epoch": initial_epoch,
        }
        outgoing_secrets: dict[str, Any] = {}
        if static_token:
            outgoing_secrets["static_token"] = static_token
        if (
            proxy_config.upstream_override is not None
            and proxy_config.upstream_override.cap_secret
        ):
            outgoing_secrets["upstream_cap_secret"] = proxy_config.upstream_override.cap_secret

        self._last_secret_doc = None
        self._pending_outgoing_secrets = outgoing_secrets or None
        try:
            resp = self._rpc(req)
        finally:
            self._pending_outgoing_secrets = None
        secret_doc = self._last_secret_doc
        self._last_secret_doc = None
        if secret_doc is None:
            raise GatewaySidecarError("sidecar_secret_channel_error")
        session = GatewaySession.from_wire(resp["session"], secrets=secret_doc)
        self._session_secrets[session.session_id] = dict(secret_doc)
        return session

    def acquire_for_profile(
        self,
        profile: gateway_config.GatewayProfile,
        *,
        csk_home: Path,
        posture: str = "permissive",
        idempotency_token: str | None = None,
        holder_pid: int | None = None,
        require_bind: bool = False,
        bind_timeout_seconds: float = DEFAULT_BIND_TIMEOUT_SECONDS,
        include_connect_relay: bool = True,
        connect_auth_mode: Literal["capability", "peer_uid"] = "capability",
        captured_proxy: str | None = None,
        static_token: str | None = None,
        upstream_override: UpstreamOverride | None = None,
        listen_uds_path: Path | None = None,
        swap_mode: SwapMode | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
        hop_index: int = 0,
        launch_id: str | None = None,
        profile_name: str | None = None,
        slot_tag: str | None = None,
        harness_name: str | None = None,
    ) -> GatewaySession:
        """Convenience wrapper building :p1 and optional :p2 configs from a GatewayProfile."""
        epoch_file = csk_home / "state" / "gateways" / f"{profile.id}.epoch"
        proxy_cfg = ReverseProxyConfig.from_gateway_profile(
            profile,
            captured_proxy=captured_proxy,
            epoch_file=epoch_file,
            upstream_override=upstream_override,
            listen_uds_path=listen_uds_path,
            swap_mode=swap_mode,
            prefix_wire_headers=prefix_wire_headers,
            csk_home=csk_home,
            hop_index=hop_index,
            gateway_id=profile.id,
            launch_id=launch_id,
            profile_name=profile_name,
            slot_tag=slot_tag,
            harness_name=harness_name,
        )
        connect_cfg: ConnectRelayConfig | None = None
        if include_connect_relay and profile.connect_relay is not None:
            connect_cfg = ConnectRelayConfig.from_gateway_profile(
                profile,
                posture=posture,
                auth_mode=connect_auth_mode,
                captured_proxy=captured_proxy,
                epoch_file=epoch_file,
            )
        return self.acquire(
            gateway_id=profile.id,
            proxy_config=proxy_cfg,
            idempotency_token=idempotency_token,
            holder_pid=holder_pid,
            require_bind=require_bind,
            bind_timeout_seconds=bind_timeout_seconds,
            connect_config=connect_cfg,
            csk_home=csk_home,
            static_token=static_token,
        )

    def bind(self, session_id: str, holder_pid: int) -> GatewaySession:
        resp = self._rpc({"op": "Bind", "session_id": session_id, "holder_pid": holder_pid})
        cached_secrets = self._session_secrets.get(session_id)
        return GatewaySession.from_wire(resp["session"], secrets=cached_secrets)

    def inspect(self, session_id: str | None = None) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "Inspect"}
        if session_id is not None:
            req["session_id"] = session_id
        return self._rpc(req)

    def release(self, session_id: str | None = None) -> bool:
        req: dict[str, Any] = {"op": "Release"}
        if session_id is not None:
            req["session_id"] = session_id
        resp = self._rpc(req)
        if session_id is not None:
            self._session_secrets.pop(session_id, None)
        else:
            self._session_secrets.clear()
        return bool(resp.get("released", False))

    def revoke(self, session_id: str | None = None) -> int:
        req: dict[str, Any] = {"op": "Revoke"}
        if session_id is not None:
            req["session_id"] = session_id
        resp = self._rpc(req)
        return int(resp.get("revoked_count", 0))

    def detach(self) -> None:
        """Close the control FD without requesting Shutdown (lets bound holders keep running)."""
        if self._sock is not None:
            with contextlib.suppress(Exception):
                self._sock.close()
            self._sock = None
        self._recv_buf.clear()
        if self._use_stdio and self._proc is not None:
            if self._proc.stdin is not None:
                with contextlib.suppress(Exception):
                    self._proc.stdin.close()
            if self._proc.stdout is not None:
                with contextlib.suppress(Exception):
                    self._proc.stdout.close()

    def wait_exit(self, *, timeout: float = 10.0) -> int:
        if self._proc is None:
            return 0
        rc = self._proc.wait(timeout=timeout)
        if self._proc.stderr is not None:
            with contextlib.suppress(Exception):
                self._proc.stderr.close()
        return int(rc)

    def close(self, *, shutdown: bool = True) -> None:
        if shutdown and self._proc is not None and self._proc.poll() is None:
            with contextlib.suppress(Exception):
                self._rpc({"op": "Shutdown"})
        self._session_secrets.clear()
        self.detach()
        if self._proc is not None:
            try:
                self._proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=3.0)
            if self._proc.stderr is not None:
                with contextlib.suppress(Exception):
                    self._proc.stderr.close()
            self._proc = None

    def __enter__(self) -> GatewaySidecarClient:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close(shutdown=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="csk.gateway_sidecar",
        description="Fenced per-session gateway reverse-proxy and CONNECT relay sidecar.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--control-fd", type=int, default=None, help="Inherited control socket FD")
    group.add_argument(
        "--control-stdio",
        action="store_true",
        help="Use stdin/stdout JSON-line control channel",
    )
    parser.add_argument(
        "--liveness-interval",
        type=float,
        default=DEFAULT_LIVENESS_INTERVAL,
        help="Holder PID liveness polling interval in seconds",
    )
    args = parser.parse_args(argv)
    return asyncio.run(
        _serve_sidecar(
            control_fd=args.control_fd,
            use_stdio=bool(args.control_stdio),
            liveness_interval=float(args.liveness_interval),
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
