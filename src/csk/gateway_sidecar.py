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
import signal
import socket
import stat
import subprocess
import sys
from typing import Any, Literal
import uuid

from . import agent_process_lease, config, gateway_auth, gateway_config, gateway_keychain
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
    ReverseProxyConfig,
    ReverseProxyServer,
    StaticTokenProvider,
    TokenProvider,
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

    @property
    def proxy_headers(self) -> dict[str, str]:
        return {self.capability_header: self.proxy_cap}

    @classmethod
    def from_wire(cls, payload: Mapping[str, Any]) -> GatewaySession:
        return cls(
            session_id=str(payload["session_id"]),
            gateway_id=str(payload["gateway_id"]),
            idempotency_token=str(payload["idempotency_token"]),
            holder_pid=int(payload["holder_pid"]) if payload.get("holder_pid") is not None else None,
            proxy_port=int(payload["proxy_port"]),
            proxy_url=str(payload["proxy_url"]),
            capability_header=str(payload["capability_header"]),
            proxy_cap=str(payload["proxy_cap"]),
            connect_port=(
                int(payload["connect_port"]) if payload.get("connect_port") is not None else None
            ),
            connect_url=(
                str(payload["connect_url"]) if payload.get("connect_url") is not None else None
            ),
            connect_cap=(
                str(payload["connect_cap"]) if payload.get("connect_cap") is not None else None
            ),
            connect_auth_mode=str(payload.get("connect_auth_mode", "capability")),
            sidecar_pid=int(payload["sidecar_pid"]),
            state=str(payload["state"]),
        )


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
    try:
        kernel32 = win_dll("kernel32", use_last_error=True)
    except OSError:
        return None
    # Explicit 64-bit prototypes on a private WinDLL handle (no HANDLE truncation).
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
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
    # PROCESS_QUERY_LIMITED_INFORMATION (0x1000)
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        exit_code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return None
        if exit_code.value != 259:  # STILL_ACTIVE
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
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise GatewaySidecarError("sidecar_invalid_config")
    return int(round(value * 1000))


def _read_duration_seconds(
    data: Mapping[str, Any],
    ms_key: str,
    sec_key: str,
    default_seconds: float,
) -> float:
    if ms_key in data and data[ms_key] is not None:
        raw_ms = data[ms_key]
        if isinstance(raw_ms, bool) or not isinstance(raw_ms, int) or raw_ms < 0:
            raise GatewaySidecarError("sidecar_invalid_config")
        return raw_ms / 1000.0
    if sec_key in data and data[sec_key] is not None:
        raw_sec = data[sec_key]
        if (
            isinstance(raw_sec, bool)
            or not isinstance(raw_sec, (int, float))
            or not math.isfinite(raw_sec)
            or raw_sec < 0
        ):
            raise GatewaySidecarError("sidecar_invalid_config")
        return float(raw_sec)
    return default_seconds


def serialize_proxy_config(cfg: ReverseProxyConfig) -> dict[str, Any]:
    return {
        "upstream_base_url": cfg.upstream_base_url,
        "provider_prefixes": list(cfg.provider_prefixes),
        "blocked_agent_path_prefixes": list(cfg.blocked_agent_path_prefixes),
        "capability_header": cfg.capability_header,
        "auth_mode": cfg.auth_mode,
        "auth_inject_header": cfg.auth_inject_header,
        "auth_inject_prefix": cfg.auth_inject_prefix,
        "extra_headers": [[k, v] for k, v in cfg.extra_headers],
        "captured_proxy": cfg.captured_proxy,
        "ca_bundle_path": cfg.ca_bundle_path,
        "connect_timeout_ms": _seconds_to_ms(cfg.connect_timeout),
        "write_timeout_ms": _seconds_to_ms(cfg.write_timeout),
        "pool_timeout_ms": _seconds_to_ms(cfg.pool_timeout),
        "stream_idle_timeout_ms": _seconds_to_ms(cfg.stream_idle_timeout),
        "epoch_file": str(cfg.epoch_file) if cfg.epoch_file is not None else None,
        "epoch_poll_interval_ms": _seconds_to_ms(cfg.epoch_poll_interval),
    }


def deserialize_proxy_config(data: Mapping[str, Any]) -> ReverseProxyConfig:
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
    if auth_mode_raw not in ("oauth_device", "none"):
        raise GatewaySidecarError("sidecar_invalid_config")
    auth_mode_lit: Literal["oauth_device", "none"] = (
        "none" if auth_mode_raw == "none" else "oauth_device"
    )
    epoch_raw = data.get("epoch_file")
    return ReverseProxyConfig(
        upstream_base_url=str(data["upstream_base_url"]),
        provider_prefixes=tuple(str(p) for p in data["provider_prefixes"]),
        blocked_agent_path_prefixes=tuple(
            str(p) for p in data.get("blocked_agent_path_prefixes", ())
        ),
        capability_header=str(data.get("capability_header", DEFAULT_CAPABILITY_HEADER)),
        auth_mode=auth_mode_lit,
        auth_inject_header=str(data.get("auth_inject_header", DEFAULT_AUTH_INJECT_HEADER)),
        auth_inject_prefix=str(data.get("auth_inject_prefix", DEFAULT_AUTH_INJECT_PREFIX)),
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
    holder_pid: int | None = None
    holder_incarnation: dict[str, Any] | None = None
    rollback_task: asyncio.Task[None] | None = field(default=None, repr=False)

    def to_acquire_payload(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "gateway_id": self.gateway_id,
            "idempotency_token": self.idempotency_token,
            "holder_pid": self.holder_pid,
            "proxy_port": self.proxy_server.port,
            "proxy_url": self.proxy_server.base_url,
            "capability_header": self.proxy_server.capability_header,
            "proxy_cap": self.proxy_server.capability,
            "connect_port": self.connect_server.port if self.connect_server else None,
            "connect_url": self.connect_server.proxy_url if self.connect_server else None,
            "connect_cap": (
                self.connect_server.capability
                if self.connect_server and self.connect_server.auth_mode == "capability"
                else None
            ),
            "connect_auth_mode": (
                self.connect_server.auth_mode if self.connect_server else "none"
            ),
            "sidecar_pid": os.getpid(),
            "state": self.state,
        }

    def to_inspect_payload(self) -> dict[str, Any]:
        """Non-secret inspection record (never exposes capabilities or tokens)."""
        return {
            "session_id": self.session_id,
            "gateway_id": self.gateway_id,
            "holder_pid": self.holder_pid,
            "proxy_port": self.proxy_server.port if self.state != "released" else None,
            "proxy_url": self.proxy_server.base_url if self.state != "released" else None,
            "capability_header": self.proxy_server.capability_header,
            "connect_port": (
                self.connect_server.port
                if self.connect_server and self.state != "released"
                else None
            ),
            "connect_auth_mode": (
                self.connect_server.auth_mode if self.connect_server else "none"
            ),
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


_NOT_PRELOADED: Any = object()


def _config_error_code(exc: BaseException) -> str:
    match = _CONFIG_ERROR_CODE_RE.match(str(exc))
    return match.group(1) if match else "gateway_config_invalid"


def _load_custody_gateway(csk_home: Path, gateway_id: str) -> _CustodyGateway | None:
    """Resolve ``gateway_id`` from effective config (blocking file I/O; run off-loop).

    Calls ``config.load_config(cfg_path, quiet=True)`` even when the user
    ``config.json`` is absent so system-policy-only gateways work on fresh machines.
    Untrusted System Policy / malformed config errors are PROPAGATED (never
    silently downgraded to an unauthenticated provider).
    """
    cfg_path = csk_home / "config.json"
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
    return _CustodyGateway(profile=profile, posture=global_cfg.security_posture)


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
    initial_epoch = int(initial_epoch_raw) if initial_epoch_raw is not None else None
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
    """Refuse a session BEFORE any listener binds unless custody is live.

    For authenticated gateways this checks revocation (``acheck_revoked`` off the
    event loop when available) and acquires an access token. Login-state failures
    are reported uniformly as ``gateway_login_required``; infrastructure failures
    (e.g. ``gateway_unreachable``) keep their own code.
    """
    if auth_mode == "none":
        return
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

    code: str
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
        op = req.get("op")
        if not isinstance(op, str):
            return {"ok": False, "error": "sidecar_invalid_op"}

        try:
            if op == "Acquire":
                return await self._op_acquire(req)
            if op == "Bind":
                return await self._op_bind(req)
            if op == "Inspect":
                return await self._op_inspect(req)
            if op == "Release":
                return await self._op_release(req)
            if op == "Revoke":
                return await self._op_revoke(req)
            if op == "Shutdown":
                return await self._op_shutdown()
            return {"ok": False, "error": "sidecar_unknown_op"}
        except GatewaySidecarError as exc:
            return {"ok": False, "error": exc.code}
        except (KeyError, TypeError, ValueError):
            return {"ok": False, "error": "sidecar_invalid_request"}

    async def _op_acquire(self, req: Mapping[str, Any]) -> dict[str, Any]:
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
                return {
                    "ok": True,
                    "changed": False,
                    "session": existing.to_acquire_payload(),
                }
            released = self._released_idempotency.get(idem)
            if released is not None:
                if released[0] != fingerprint:
                    raise GatewaySidecarError("sidecar_idempotency_conflict")
                raise GatewaySidecarError("sidecar_session_released")

            proxy_raw = req.get("proxy_config")
            if not isinstance(proxy_raw, Mapping):
                raise GatewaySidecarError("sidecar_invalid_config")
            proxy_cfg = deserialize_proxy_config(proxy_raw)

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

            static_token = req.get("static_token")
            csk_home_raw = req.get("csk_home")
            if not (isinstance(static_token, str) and static_token) and csk_home_raw and gateway_id:
                custody = await asyncio.to_thread(
                    _load_custody_gateway, Path(str(csk_home_raw)), gateway_id
                )
                token_provider = _build_token_provider_from_request(
                    req, proxy_cfg, custody=custody
                )
            else:
                token_provider = _build_token_provider_from_request(req, proxy_cfg)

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
            managed = _ManagedSession(
                session_id=session_id,
                gateway_id=gateway_id,
                idempotency_token=idem,
                fingerprint=fingerprint,
                proxy_server=proxy_server,
                connect_server=connect_server,
                token_provider=token_provider,
                state=state,
                holder_pid=holder_pid if state == "bound" else None,
                holder_incarnation=holder_inc if state == "bound" else None,
            )
            if state == "acquired":
                bind_timeout = _read_duration_seconds(
                    req,
                    "bind_timeout_ms",
                    "bind_timeout_seconds",
                    DEFAULT_BIND_TIMEOUT_SECONDS,
                )
                if bind_timeout > 0:
                    managed.rollback_task = asyncio.create_task(
                        self._schedule_rollback(session_id, bind_timeout)
                    )

            self._sessions[session_id] = managed
            self._by_idempotency[idem] = session_id
            return {
                "ok": True,
                "changed": True,
                "session": managed.to_acquire_payload(),
            }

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
                    return {"ok": True, "changed": False, "session": session.to_acquire_payload()}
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
            return {"ok": True, "changed": True, "session": session.to_acquire_payload()}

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


async def _run_control_loop_socket(
    server: GatewaySidecarServer,
    sock: socket.socket,
) -> None:
    sock.setblocking(False)
    reader, writer = await asyncio.open_connection(sock=sock, limit=CONTROL_READER_LIMIT)
    try:
        while not server._shutdown_event.is_set():
            oversized = False
            try:
                line = await reader.readline()
            except ValueError:
                # Frame exceeded the reader limit; asyncio already discarded it.
                oversized = True
                line = b""
            except (OSError, ConnectionError):
                break
            if not line and not oversized:
                break
            if oversized or len(line) > MAX_CONTROL_LINE_BYTES:
                resp: dict[str, Any] = {"ok": False, "error": "sidecar_message_too_large"}
            else:
                try:
                    req = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    resp = {"ok": False, "error": "sidecar_malformed_json"}
                else:
                    if not isinstance(req, dict):
                        resp = {"ok": False, "error": "sidecar_malformed_json"}
                    else:
                        resp = await server.handle_request(req)
            out = (json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8")
            try:
                writer.write(out)
                await writer.drain()
            except (OSError, ConnectionError):
                break
            if server._shutdown_event.is_set():
                break
    finally:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()
        await server.on_control_eof()


def _write_stdout_frame(stdout_buf: Any, out: bytes) -> None:
    stdout_buf.write(out)
    stdout_buf.flush()


async def _run_control_loop_stdio(server: GatewaySidecarServer) -> None:
    """Line-oriented control loop over stdin/stdout (Windows fallback).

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
            if len(line) > MAX_CONTROL_LINE_BYTES:
                resp: dict[str, Any] = {"ok": False, "error": "sidecar_message_too_large"}
            else:
                try:
                    req = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    resp = {"ok": False, "error": "sidecar_malformed_json"}
                else:
                    if not isinstance(req, dict):
                        resp = {"ok": False, "error": "sidecar_malformed_json"}
                    else:
                        resp = await server.handle_request(req)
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
        self._sock_rfile: Any = None
        self._use_stdio = os.name == "nt"
        self._argv: list[str] = []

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
        if sys.platform != "win32" and not self._use_stdio:
            parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            child_fd = child_sock.fileno()
            os.set_inheritable(child_fd, True)
            cmd = [
                self._python,
                "-I",
                "-m",
                "csk.gateway_sidecar",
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
            self._sock_rfile = parent_sock.makefile("rb")
        else:
            cmd = [
                self._python,
                "-I",
                "-m",
                "csk.gateway_sidecar",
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

    def _rpc(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if self._proc is None:
            self.start()
        raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            if not self._use_stdio:
                assert self._sock is not None and self._sock_rfile is not None
                self._sock.sendall(raw)
                line = self._sock_rfile.readline(MAX_CONTROL_LINE_BYTES + 1)
            else:
                assert self._proc is not None and self._proc.stdin and self._proc.stdout
                self._proc.stdin.write(raw)
                self._proc.stdin.flush()
                line = self._proc.stdout.readline(MAX_CONTROL_LINE_BYTES + 1)
        except OSError as exc:
            raise GatewaySidecarError("sidecar_control_io_error") from exc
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
            "static_token": static_token,
            "initial_epoch": initial_epoch,
        }
        resp = self._rpc(req)
        return GatewaySession.from_wire(resp["session"])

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
    ) -> GatewaySession:
        """Convenience wrapper building :p1 and optional :p2 configs from a GatewayProfile."""
        epoch_file = csk_home / "state" / "gateways" / f"{profile.id}.epoch"
        proxy_cfg = ReverseProxyConfig.from_gateway_profile(
            profile,
            captured_proxy=captured_proxy,
            epoch_file=epoch_file,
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
        return GatewaySession.from_wire(resp["session"])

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
        return bool(resp.get("released", False))

    def revoke(self, session_id: str | None = None) -> int:
        req: dict[str, Any] = {"op": "Revoke"}
        if session_id is not None:
            req["session_id"] = session_id
        resp = self._rpc(req)
        return int(resp.get("revoked_count", 0))

    def detach(self) -> None:
        """Close the control FD without requesting Shutdown (lets bound holders keep running)."""
        if self._sock_rfile is not None:
            with contextlib.suppress(Exception):
                self._sock_rfile.close()
            self._sock_rfile = None
        if self._sock is not None:
            with contextlib.suppress(Exception):
                self._sock.close()
            self._sock = None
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
