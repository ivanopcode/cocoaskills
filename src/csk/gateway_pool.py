"""Fenced ``shared_pool`` gateway sidecar daemon, private control RPC, and client API.

Entrypoint:
    python -I -m csk.gateway_pool --csk-home <dir> --target <gateway_or_chain_id>

Security and lifecycle invariants:
  - Cross-process startup/shutdown lock at ``locks/gateway-pools/<id>.lock``
    (``O_NOFOLLOW | O_CLOEXEC``, ``0600``, never unlinked).
  - Private ``0700`` control UDS at ``<csk_home>/run/gateway-pools/<id>.sock``
    (with short-path <= 96B fallback if ``csk_home`` is deeply nested); every
    connection verifies peer UID via ``SO_PEERCRED`` (Linux) or ``LOCAL_PEERCRED``
    (macOS). On Windows, uses an owner-only DACL named pipe (``D:P(A;;GA;;;OW)``).
  - Supports pooling either a single ``shared_pool`` gateway OR a ``shared_pool``
    chain (all hops managed inside the fenced pool process, with multi-session
    capability isolation on ``hop_0`` and across hops).
  - Control JSON responses NEVER serialize ``proxy_cap``, ``connect_cap``,
    ``connect_url``, or ``placeholders``: secrets travel exclusively over a
    private OS secret-channel FD (``SCM_RIGHTS`` on POSIX; single-use owner-DACL
    named pipe on Windows).
  - Per-session isolation: ``Release(session_id)`` and the kernel-incarnation
    holder watchdog revoke ONLY that holder's ``cap_i`` without disturbing sibling
    sessions.
  - Immediate revocation cascade: an ``.epoch`` bump on ANY gateway in the pool
    or chain IMMEDIATELY revokes ALL active ``cap_i`` and terminates all live
    streams across all sessions.
  - ``Stop(force=False)`` refuses ``lease_conflict``
    (``reason_code="gateway_pool_holders_active"``) while any live holder exists;
    ``Stop(force=True)`` revokes all active caps/streams and shuts down cleanly.
"""
from __future__ import annotations

import argparse
import array
import asyncio
from collections import OrderedDict
from collections.abc import Mapping, Sequence
import contextlib
import ctypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Literal
import uuid

import httpx

from . import (
    config,
    gateway_chain,
    gateway_config,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
    identifiers,
    locking,
    model_backend,
    protocol_json,
)
from .gateway_chain import (
    MAX_UDS_PATH_BYTES,
    GatewayChainError,
    GatewayChainSession,
    GatewayChainSupervisor,
    compute_chain_digest_sha256,
    validate_gateway_chain,
    verify_chain_digest,
)
from .gateway_config import (
    GatewayConfigError,
    GatewayProfile,
    enforce_min_custody_tier,
    load_gateway_chains_from_config,
    load_gateways_from_config,
    resolve_gateway_reference,
)
from .gateway_keychain import CUSTODY_TIER_TIER1_SAME_UID, _ensure_private_dir
from .gateway_sidecar import (
    DEFAULT_BIND_TIMEOUT_SECONDS,
    MAX_CONTROL_LINE_BYTES,
    MAX_IDEMPOTENCY_REPLAY_ENTRIES,
    SECRET_CHANNEL_FIELDS,
    SECRET_CHANNEL_FORMAT,
    GatewaySession,
    GatewaySidecarError,
    _attach_secret_descriptors,
    _async_recvmsg,
    _async_send_with_fds,
    _close_fds,
    _create_secret_payload_fd,
    _create_windows_secret_pipe,
    _extract_scm_rights_fds,
    _read_duration_seconds,
    _read_secret_payload_fd,
    _read_windows_secret_pipe,
    _seconds_to_ms,
    capture_holder_incarnation,
    is_holder_alive,
)


POOL_STATE_SCHEMA_VERSION = 1
DEFAULT_POOL_LOCK_TIMEOUT_SECONDS = 30.0
DEFAULT_POOL_READY_TIMEOUT_SECONDS = 15.0
DEFAULT_POOL_RPC_TIMEOUT_SECONDS = 15.0
DEFAULT_POOL_LIVENESS_INTERVAL = 0.2
DEFAULT_POOL_WATCHDOG_INTERVAL = 0.1
_MAX_SCM_FDS = 8
_MAX_STATE_BYTES = 262_144


class GatewayPoolError(GatewayConfigError):
    """Typed refusal raised by the fenced ``shared_pool`` sidecar or client."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        reason_code: str | None = None,
        active_holder_count: int | None = None,
        session_ids: tuple[str, ...] = (),
    ) -> None:
        super().__init__(code, detail)
        self.reason_code = reason_code or code
        self.active_holder_count = active_holder_count
        self.session_ids = session_ids


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Paths, Locking, Ownership Verification & Peer-UID Checks
# ---------------------------------------------------------------------------


def _validate_pool_id(pool_id: str) -> str:
    if not isinstance(pool_id, str) or not identifiers.is_valid_identifier(pool_id):
        raise GatewayPoolError(
            "gateway_config_invalid",
            f"invalid gateway pool identifier {pool_id!r}",
            reason_code="gateway_config_invalid",
        )
    return pool_id


def pool_lock_path(csk_home: Path, pool_id: str) -> Path:
    """Return the stable, never-unlinked lock path ``locks/gateway-pools/<id>.lock``."""
    valid = _validate_pool_id(pool_id)
    return csk_home / "locks" / "gateway-pools" / f"{valid}.lock"


def pool_state_path(csk_home: Path, pool_id: str) -> Path:
    """Return the non-secret pool state file ``state/gateway-pools/<id>.json``."""
    valid = _validate_pool_id(pool_id)
    return csk_home / "state" / "gateway-pools" / f"{valid}.json"


def pool_preferred_socket_path(csk_home: Path, pool_id: str) -> Path:
    """Return the canonical POSIX control socket path ``<csk_home>/run/gateway-pools/<id>.sock``."""
    valid = _validate_pool_id(pool_id)
    return csk_home / "run" / "gateway-pools" / f"{valid}.sock"


def pool_windows_pipe_name(csk_home: Path, pool_id: str) -> str:
    """Return deterministic private Windows named pipe path for ``(csk_home, pool_id)``."""
    valid = _validate_pool_id(pool_id)
    key = hashlib.sha256(f"{os.path.abspath(str(csk_home))}:{valid}".encode("utf-8")).hexdigest()[:24]
    return f"\\\\.\\pipe\\csk-gwpool-{key}"


def pool_control_socket_path(csk_home: Path, pool_id: str, *, create_dir: bool = False) -> Path:
    """Return a private ``0700`` POSIX UDS path <= 96 UTF-8 bytes for ``pool_id``.

    Uses ``<csk_home>/run/gateway-pools/<id>.sock`` whenever it fits within
    ``MAX_UDS_PATH_BYTES``, falling back to a deterministic private ``0700`` short
    path under ``/tmp`` when ``csk_home`` is deeply nested.
    """
    preferred = pool_preferred_socket_path(csk_home, pool_id)
    if len(str(preferred).encode("utf-8")) <= MAX_UDS_PATH_BYTES:
        if create_dir:
            _ensure_private_dir(csk_home / "run", create=True, strict_0700=True)
            _ensure_private_dir(preferred.parent, create=True, strict_0700=True)
        return preferred

    home_hash = hashlib.sha256(os.path.abspath(str(csk_home)).encode("utf-8")).hexdigest()[:12]
    id_hash = hashlib.sha256(pool_id.encode("utf-8")).hexdigest()[:12]
    tmp_root = Path(os.path.realpath("/tmp")) if Path("/tmp").is_dir() else Path(os.path.realpath(tempfile.gettempdir()))
    short_dir = tmp_root / f"csk-gp-{home_hash}"
    short_sock = short_dir / f"{id_hash}.sock"
    if len(str(short_sock).encode("utf-8")) > MAX_UDS_PATH_BYTES:
        raise GatewayPoolError(
            "gateway_config_invalid",
            f"pool control socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
            reason_code="gateway_config_invalid",
        )
    if create_dir:
        _ensure_private_dir(short_dir, create=True, strict_0700=True)
    return short_sock


def verify_pool_socket_ownership(socket_path: Path) -> None:
    """Verify POSIX pool control socket is a non-symlink ``0700`` socket owned by current UID."""
    if sys.platform == "win32":
        return
    if len(str(socket_path).encode("utf-8")) > MAX_UDS_PATH_BYTES:
        raise GatewayPoolError(
            "gateway_custody_mismatch",
            f"pool control socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
            reason_code="gateway_custody_mismatch",
        )
    parent = socket_path.parent
    try:
        pinfo = parent.lstat()
    except OSError as exc:
        raise GatewayPoolError(
            "gateway_unreachable",
            f"cannot stat pool socket parent {parent}: {exc}",
            reason_code="gateway_unreachable",
        ) from exc
    if stat.S_ISLNK(pinfo.st_mode) or not stat.S_ISDIR(pinfo.st_mode):
        raise GatewayPoolError(
            "gateway_custody_mismatch",
            f"pool socket parent must be a real directory: {parent}",
            reason_code="gateway_custody_mismatch",
        )
    geteuid = getattr(os, "geteuid", None)
    expected_uid = int(geteuid()) if callable(geteuid) else None
    if expected_uid is not None:
        if pinfo.st_uid != expected_uid:
            raise GatewayPoolError(
                "gateway_custody_mismatch",
                f"pool socket parent owner mismatch: {parent}",
                reason_code="gateway_custody_mismatch",
            )
        if pinfo.st_mode & 0o077:
            raise GatewayPoolError(
                "gateway_custody_mismatch",
                f"pool socket parent must be 0700: {parent}",
                reason_code="gateway_custody_mismatch",
            )

    try:
        sinfo = socket_path.lstat()
    except OSError as exc:
        raise GatewayPoolError(
            "gateway_unreachable",
            f"pool control socket missing at {socket_path}: {exc}",
            reason_code="gateway_unreachable",
        ) from exc
    if stat.S_ISLNK(sinfo.st_mode) or not stat.S_ISSOCK(sinfo.st_mode):
        raise GatewayPoolError(
            "gateway_custody_mismatch",
            f"pool control endpoint is not a Unix domain socket: {socket_path}",
            reason_code="gateway_custody_mismatch",
        )
    if expected_uid is not None:
        if sinfo.st_uid != expected_uid:
            raise GatewayPoolError(
                "gateway_custody_mismatch",
                f"pool socket owner mismatch: {socket_path}",
                reason_code="gateway_custody_mismatch",
            )
        if sinfo.st_mode & 0o077:
            raise GatewayPoolError(
                "gateway_custody_mismatch",
                f"pool socket permissions too permissive: {socket_path}",
                reason_code="gateway_custody_mismatch",
            )


def verify_control_peer_uid(sock: socket.socket) -> bool:
    """Verify same-UID peer ownership on a POSIX AF_UNIX socket via SO_PEERCRED / LOCAL_PEERCRED."""
    if sys.platform == "win32":
        return True
    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid):
        return True
    expected_uid = int(geteuid())
    try:
        if sys.platform.startswith("linux"):
            so_peercred = getattr(socket, "SO_PEERCRED", None)
            if so_peercred is None:
                return False
            raw = sock.getsockopt(socket.SOL_SOCKET, int(so_peercred), struct.calcsize("3i"))
            _, peer_uid, _ = struct.unpack("3i", raw)
            return int(peer_uid) == expected_uid
        if sys.platform == "darwin":
            # SOL_LOCAL (0) / LOCAL_PEERCRED (0x001): struct xucred { u_int cr_version; uid_t cr_uid; ... }
            raw = sock.getsockopt(0, 0x001, 76)
            if len(raw) < 8:
                return False
            _, peer_uid = struct.unpack("II", raw[:8])
            return int(peer_uid) == expected_uid
    except OSError:
        return False
    return False


class GatewayPoolLock:
    """Orthogonal cross-process file lock at ``locks/gateway-pools/<id>.lock``."""

    def __init__(
        self,
        csk_home: Path,
        pool_id: str,
        *,
        timeout_seconds: float = DEFAULT_POOL_LOCK_TIMEOUT_SECONDS,
    ) -> None:
        self.csk_home = csk_home
        self.pool_id = _validate_pool_id(pool_id)
        self.path = pool_lock_path(csk_home, self.pool_id)
        self.timeout_seconds = timeout_seconds
        self._fd: int | None = None

    def acquire(self) -> None:
        if self._fd is not None:
            raise GatewayPoolError(
                "gateway_lock_conflict",
                f"gateway pool lock already held for {self.pool_id!r}",
                reason_code="gateway_lock_conflict",
            )
        locks_root = self.csk_home / "locks"
        pools_locks_dir = locks_root / "gateway-pools"
        try:
            _ensure_private_dir(locks_root, create=True, strict_0700=False)
            _ensure_private_dir(pools_locks_dir, create=True, strict_0700=True)
        except Exception as exc:
            raise GatewayPoolError(
                "gateway_custody_mismatch",
                f"untrusted pool lock directory: {exc}",
                reason_code="gateway_custody_mismatch",
            ) from exc

        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise GatewayPoolError(
                    "gateway_custody_mismatch",
                    f"pool lock file must not be a symlink: {self.path}",
                    reason_code="gateway_custody_mismatch",
                ) from exc
            raise GatewayPoolError(
                "gateway_lock_conflict",
                f"cannot open pool lock {self.path}: {exc}",
                reason_code="gateway_lock_conflict",
            ) from exc

        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise GatewayPoolError(
                    "gateway_custody_mismatch",
                    f"pool lock is not a regular file: {self.path}",
                    reason_code="gateway_custody_mismatch",
                )
            if sys.platform != "win32":
                geteuid = getattr(os, "geteuid", None)
                if callable(geteuid) and info.st_uid != int(geteuid()):
                    raise GatewayPoolError(
                        "gateway_custody_mismatch",
                        f"pool lock owner mismatch: {self.path}",
                        reason_code="gateway_custody_mismatch",
                    )
                if info.st_mode & 0o077:
                    os.fchmod(fd, 0o600)

            deadline = time.monotonic() + max(0.0, self.timeout_seconds)
            while True:
                if locking._try_file_lock(fd):
                    self._fd = fd
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GatewayPoolError(
                        "gateway_lock_timeout",
                        f"timed out after {self.timeout_seconds:.1f}s waiting for pool lock {self.pool_id!r}",
                        reason_code="gateway_lock_timeout",
                    )
                time.sleep(min(remaining, random.uniform(0.01, 0.03)))
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            locking._unlock_file(fd)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    def __enter__(self) -> GatewayPoolLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.release()


def _write_state_file_atomic(path: Path, doc: Mapping[str, Any]) -> None:
    _ensure_private_dir(path.parent.parent, create=True, strict_0700=False)
    _ensure_private_dir(path.parent, create=True, strict_0700=True)
    if os.path.lexists(path) and path.is_symlink():
        raise GatewayPoolError(
            "gateway_custody_mismatch",
            f"pool state file must not be a symlink: {path}",
            reason_code="gateway_custody_mismatch",
        )
    raw = (json.dumps(dict(doc), indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write writing pool state")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
        if sys.platform != "win32":
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _read_state_file_readonly(path: Path) -> dict[str, Any] | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        if sys.platform != "win32":
            geteuid = getattr(os, "geteuid", None)
            if callable(geteuid) and info.st_uid != int(geteuid()):
                return None
        raw = os.read(fd, _MAX_STATE_BYTES + 1)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    if len(raw) > _MAX_STATE_BYTES:
        return None
    try:
        doc = protocol_json.loads(raw)
    except (protocol_json.ProtocolJSONError, UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


# ---------------------------------------------------------------------------
# Pool Target Resolution (Single Gateway OR Chain)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ResolvedPoolTarget:
    """Resolved gateway or chain managed by a ``shared_pool`` sidecar."""

    pool_id: str
    is_chain: bool
    hops: tuple[GatewayProfile, ...]
    chain_digest_sha256: str
    posture: str
    min_custody_tier: str | None = None

    @property
    def lifecycle_is_shared_pool(self) -> bool:
        return any(hop.lifecycle == "shared_pool" for hop in self.hops)


def is_shared_pool_hops(hops: Sequence[GatewayProfile]) -> bool:
    """Return True if a gateway or any hop in a chain uses ``lifecycle == 'shared_pool'``."""
    return any(hop.lifecycle == "shared_pool" for hop in hops)


def resolve_pool_target(
    csk_home: Path,
    target_id: str,
    *,
    cfg: config.GlobalConfig | None = None,
) -> ResolvedPoolTarget:
    """Resolve ``target_id`` (gateway ID, alias, or chain ID) and enforce custody policy."""
    if cfg is None:
        cfg_path = config.config_path()
        target_cfg_path = (
            cfg_path
            if cfg_path.parent == csk_home
            else (csk_home / "config.json" if (csk_home / "config.json").exists() else cfg_path)
        )
        cfg = config.load_config(target_cfg_path, quiet=True)
    profiles, aliases = load_gateways_from_config(cfg)
    chains = load_gateway_chains_from_config(
        cfg,
        profiles=profiles,
        aliases=aliases,
        require_hop_targets=True,
    )
    if target_id in chains:
        chain_cfg = chains[target_id]
        hops = validate_gateway_chain(
            chain_cfg,
            profiles,
            aliases,
            min_custody_tier=cfg.security_min_custody_tier,
        )
        return ResolvedPoolTarget(
            pool_id=chain_cfg.id,
            is_chain=True,
            hops=hops,
            chain_digest_sha256=compute_chain_digest_sha256(hops),
            posture=cfg.security_posture,
            min_custody_tier=cfg.security_min_custody_tier,
        )

    profile = resolve_gateway_reference(target_id, profiles, aliases)
    if profile.driver == "policy-proxy" or profile.url is None:
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"standalone policy-proxy {profile.id!r} requires a downstream egress hop in a gateway chain",
            reason_code="gateway_chain_invalid",
        )
    enforce_min_custody_tier(
        cfg.security_min_custody_tier,
        actual_tier=profile.custody_tier,
        context=f"gateway {profile.id!r}",
    )
    hops = (profile,)
    return ResolvedPoolTarget(
        pool_id=profile.id,
        is_chain=False,
        hops=hops,
        chain_digest_sha256=compute_chain_digest_sha256(hops),
        posture=cfg.security_posture,
        min_custody_tier=cfg.security_min_custody_tier,
    )


# ---------------------------------------------------------------------------
# Fenced Pool Server (Multi-Session Control Socket + Watchdogs)
# ---------------------------------------------------------------------------


@dataclass
class _PoolHolder:
    session_id: str
    idempotency_token: str = field(repr=False)
    fingerprint: str
    proxy_cap: str = field(repr=False)
    placeholders: dict[str, str] = field(default_factory=dict, repr=False)
    placeholder_wire_headers: dict[str, str] = field(default_factory=dict)
    swap_mode: str = "passthrough"
    state: Literal["acquired", "bound", "released"] = "acquired"
    holder_pid: int | None = None
    holder_incarnation: dict[str, Any] | None = None
    session_metadata: dict[str, Any] = field(default_factory=dict)
    rollback_task: asyncio.Task[None] | None = field(default=None, repr=False)

    def to_non_secret_session_payload(
        self,
        *,
        pool_id: str,
        chain_session: GatewayChainSession,
        secret_channel_descriptors: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Strictly non-secret session metadata (NEVER includes caps or placeholders)."""
        base = chain_session.session
        payload: dict[str, Any] = {
            "session_id": self.session_id,
            "gateway_id": pool_id,
            "idempotency_token": self.idempotency_token,
            "holder_pid": self.holder_pid,
            "proxy_port": base.proxy_port,
            "proxy_url": base.proxy_url,
            "uds_path": str(base.uds_path) if base.uds_path is not None else None,
            "capability_header": base.capability_header,
            "connect_port": base.connect_port,
            "connect_auth_mode": base.connect_auth_mode,
            "custody_tier": base.custody_tier,
            "swap_mode": self.swap_mode,
            "placeholder_wire_headers": dict(self.placeholder_wire_headers),
            "sidecar_pid": os.getpid(),
            "state": self.state,
            "chain_digest_sha256": chain_session.chain_digest_sha256,
            "session_metadata": dict(self.session_metadata),
        }
        if secret_channel_descriptors is not None:
            payload["secret_channel_descriptors"] = list(secret_channel_descriptors)
        return payload

    def to_secret_payload_bytes(self, *, chain_session: GatewayChainSession) -> bytes:
        base = chain_session.session
        doc: dict[str, Any] = {
            "format": SECRET_CHANNEL_FORMAT,
            "session_id": self.session_id,
            "proxy_cap": self.proxy_cap,
            "connect_cap": base.connect_cap if base.connect_auth_mode == "capability" else None,
            "connect_url": base.connect_url,
            "placeholders": dict(self.placeholders),
        }
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _pool_acquire_fingerprint(req: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        {
            "holder_pid": req.get("holder_pid"),
            "require_bind": bool(req.get("require_bind", False)),
            "session_metadata": req.get("session_metadata"),
            "prefix_wire_headers": req.get("prefix_wire_headers"),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class GatewayPoolServer:
    """Async fenced ``shared_pool`` sidecar managing a single gateway or composable chain."""

    def __init__(
        self,
        *,
        csk_home: Path,
        pool_id: str,
        hops: tuple[GatewayProfile, ...],
        posture: str = "permissive",
        min_custody_tier: str | None = None,
        captured_proxy: str | None = None,
        env_id: str | None = None,
        control_socket_path: Path | None = None,
        token_providers: Mapping[str, gateway_proxy.TokenProvider] | None = None,
        httpx_transports: Mapping[str, httpx.AsyncBaseTransport] | None = None,
        static_tokens: Mapping[str, str] | None = None,
        liveness_interval: float = DEFAULT_POOL_LIVENESS_INTERVAL,
        watchdog_interval: float = DEFAULT_POOL_WATCHDOG_INTERVAL,
        use_uds: bool | None = None,
    ) -> None:
        self._csk_home = csk_home
        self._pool_id = _validate_pool_id(pool_id)
        self._hops = hops
        self._posture = posture
        self._min_custody_tier = min_custody_tier
        self._captured_proxy = captured_proxy
        self._env_id = env_id
        self._token_providers = dict(token_providers) if token_providers else None
        self._httpx_transports = dict(httpx_transports) if httpx_transports else None
        self._static_tokens = dict(static_tokens) if static_tokens else None
        self._liveness_interval = max(0.05, float(liveness_interval))
        self._watchdog_interval = max(0.02, float(watchdog_interval))
        self._use_uds = use_uds

        self._control_socket_path: Path | None = control_socket_path
        self._windows_pipe_name: str | None = (
            pool_windows_pipe_name(csk_home, self._pool_id) if sys.platform == "win32" else None
        )
        self._chain_supervisor: GatewayChainSupervisor | None = None
        self._chain_session: GatewayChainSession | None = None
        self._control_sock: socket.socket | None = None
        self._accept_task: asyncio.Task[None] | None = None
        self._win_pipe_thread: threading.Thread | None = None
        self._watcher_task: asyncio.Task[None] | None = None
        self._conn_tasks: set[asyncio.Task[Any]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

        self._holders: dict[str, _PoolHolder] = {}
        self._by_idempotency: dict[str, str] = {}
        self._released_ids: OrderedDict[str, None] = OrderedDict()
        self._released_idempotency: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._lock = asyncio.Lock()
        self._shutdown_event = asyncio.Event()
        self._revoked = False
        self._started = False
        self._closed = False
        self._started_at: str = _utc_now()
        self._self_incarnation: dict[str, Any] | None = capture_holder_incarnation(os.getpid())

    @property
    def pool_id(self) -> str:
        return self._pool_id

    @property
    def control_endpoint(self) -> str:
        if sys.platform == "win32":
            assert self._windows_pipe_name is not None
            return self._windows_pipe_name
        assert self._control_socket_path is not None
        return str(self._control_socket_path)

    @property
    def chain_digest_sha256(self) -> str:
        if self._chain_session is not None:
            return self._chain_session.chain_digest_sha256
        return compute_chain_digest_sha256(self._hops)

    @property
    def chain_session(self) -> GatewayChainSession | None:
        return self._chain_session

    @property
    def shutdown_event(self) -> asyncio.Event:
        return self._shutdown_event

    def _on_chain_broken(self, _reason: str) -> None:
        """Triggered immediately when ANY hop suffers .epoch revocation or breaks."""
        self._revoked = True
        for holder in list(self._holders.values()):
            holder.state = "released"
            if holder.rollback_task is not None and not holder.rollback_task.done():
                holder.rollback_task.cancel()
        self._holders.clear()
        self._by_idempotency.clear()
        self._shutdown_event.set()

    async def start(self) -> dict[str, Any]:
        """Start the underlying gateway/chain hops, private control socket, and watchdogs."""
        if self._started:
            return self.status_payload()
        self._loop = asyncio.get_running_loop()

        sup = GatewayChainSupervisor(
            chain_id=self._pool_id,
            csk_home=self._csk_home,
            hops=self._hops,
            posture=self._posture,
            min_custody_tier=self._min_custody_tier,
            captured_proxy=self._captured_proxy,
            holder_pid=os.getpid(),
            env_id=self._env_id,
            mode="in_process",
            token_providers=self._token_providers,
            httpx_transports=self._httpx_transports,
            static_tokens=self._static_tokens,
            use_uds=self._use_uds,
            watchdog_interval=self._watchdog_interval,
            on_broken=self._on_chain_broken,
        )
        chain_session = await sup.acquire()
        self._chain_supervisor = sup
        self._chain_session = chain_session

        # Revoke unleased default capabilities across ALL hops so ONLY explicitly acquired
        # per-session (cap_0_i -> ... -> cap_k_i) entries are admitted by the pool!
        for st in sup._acquired_by_idx.values():
            if st.proxy_server is not None:
                st.proxy_server.revoke_session("default")

        try:
            if sys.platform != "win32":
                sock_path = (
                    self._control_socket_path
                    if self._control_socket_path is not None
                    else pool_control_socket_path(self._csk_home, self._pool_id, create_dir=True)
                )
                _ensure_private_dir(sock_path.parent, create=True, strict_0700=True)
                if len(str(sock_path).encode("utf-8")) > MAX_UDS_PATH_BYTES:
                    raise GatewayPoolError(
                        "gateway_config_invalid",
                        f"pool control socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
                        reason_code="gateway_config_invalid",
                    )
                if os.path.lexists(sock_path):
                    sock_stat = sock_path.lstat()
                    if stat.S_ISLNK(sock_stat.st_mode) or not stat.S_ISSOCK(sock_stat.st_mode):
                        raise GatewayPoolError(
                            "gateway_custody_mismatch",
                            f"refusing to replace non-socket control path: {sock_path}",
                            reason_code="gateway_custody_mismatch",
                        )
                    sock_path.unlink()
                af_unix = getattr(socket, "AF_UNIX")
                srv_sock = socket.socket(af_unix, socket.SOCK_STREAM)
                try:
                    srv_sock.bind(str(sock_path))
                    os.chmod(sock_path, 0o700)
                    srv_sock.listen(64)
                    srv_sock.setblocking(False)
                except BaseException:
                    with contextlib.suppress(OSError):
                        srv_sock.close()
                    with contextlib.suppress(OSError):
                        sock_path.unlink(missing_ok=True)
                    raise
                self._control_socket_path = sock_path
                self._control_sock = srv_sock
                self._accept_task = asyncio.create_task(self._accept_unix_loop(srv_sock))
            else:
                self._start_windows_control_pipe_thread()

            self._started = True
            self._started_at = _utc_now()
            self._watcher_task = asyncio.create_task(self._watch_holders_loop())
            self._write_state_file()
            return self.status_payload()
        except BaseException:
            await self.stop()
            raise

    def _write_state_file(self) -> None:
        assert self._chain_session is not None
        base = self._chain_session.session
        state_doc: dict[str, Any] = {
            "schema_version": POOL_STATE_SCHEMA_VERSION,
            "pool_id": self._pool_id,
            "pid": os.getpid(),
            "incarnation": self._self_incarnation,
            "control_kind": "named_pipe" if sys.platform == "win32" else "uds",
            "control_endpoint": self.control_endpoint,
            "proxy_port": base.proxy_port,
            "proxy_url": base.proxy_url,
            "connect_port": base.connect_port,
            "custody_tier": base.custody_tier,
            "chain_digest_sha256": self._chain_session.chain_digest_sha256,
            "hops": [h.id for h in self._hops],
            "started_at": self._started_at,
        }
        _write_state_file_atomic(pool_state_path(self._csk_home, self._pool_id), state_doc)

    def _remove_state_file_if_owned(self) -> None:
        st_path = pool_state_path(self._csk_home, self._pool_id)
        existing = _read_state_file_readonly(st_path)
        if existing is not None and existing.get("pid") == os.getpid():
            with contextlib.suppress(OSError):
                st_path.unlink(missing_ok=True)

    async def stop(self) -> None:
        """Shut down control socket, watchdogs, and all underlying hops cleanly."""
        if self._closed:
            return
        self._closed = True
        self._shutdown_event.set()

        if self._accept_task is not None and not self._accept_task.done():
            self._accept_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._accept_task
        self._accept_task = None

        if self._watcher_task is not None and not self._watcher_task.done():
            self._watcher_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._watcher_task
        self._watcher_task = None

        if self._control_sock is not None:
            with contextlib.suppress(OSError):
                self._control_sock.close()
            self._control_sock = None

        for task in list(self._conn_tasks):
            if not task.done():
                task.cancel()
        if self._conn_tasks:
            await asyncio.gather(*list(self._conn_tasks), return_exceptions=True)
            self._conn_tasks.clear()

        for holder in list(self._holders.values()):
            if holder.rollback_task is not None and not holder.rollback_task.done():
                holder.rollback_task.cancel()
        self._holders.clear()
        self._by_idempotency.clear()

        if self._chain_supervisor is not None:
            with contextlib.suppress(Exception):
                await self._chain_supervisor.release()
            self._chain_supervisor = None

        if self._control_socket_path is not None and sys.platform != "win32":
            with contextlib.suppress(OSError):
                if os.path.lexists(self._control_socket_path) and stat.S_ISSOCK(
                    self._control_socket_path.lstat().st_mode
                ):
                    self._control_socket_path.unlink(missing_ok=True)

        self._remove_state_file_if_owned()

    def _remember_released(self, holder: _PoolHolder) -> None:
        self._released_ids[holder.session_id] = None
        self._released_ids.move_to_end(holder.session_id)
        while len(self._released_ids) > MAX_IDEMPOTENCY_REPLAY_ENTRIES:
            self._released_ids.popitem(last=False)
        self._released_idempotency[holder.idempotency_token] = (
            holder.fingerprint,
            holder.session_id,
        )
        self._released_idempotency.move_to_end(holder.idempotency_token)
        while len(self._released_idempotency) > MAX_IDEMPOTENCY_REPLAY_ENTRIES:
            self._released_idempotency.popitem(last=False)

    def _revoke_holder_locked(self, holder: _PoolHolder) -> None:
        if holder.rollback_task is not None and not holder.rollback_task.done():
            holder.rollback_task.cancel()
        holder.rollback_task = None
        holder.state = "released"
        self._remember_released(holder)
        if self._chain_supervisor is not None:
            self._chain_supervisor.revoke_pool_session(holder.session_id)

    async def _schedule_bind_rollback(self, session_id: str, timeout: float) -> None:
        try:
            await asyncio.sleep(timeout)
        except asyncio.CancelledError:
            return
        async with self._lock:
            holder = self._holders.get(session_id)
            if holder is not None and holder.state == "acquired":
                self._holders.pop(session_id, None)
                self._by_idempotency.pop(holder.idempotency_token, None)
                self._revoke_holder_locked(holder)

    async def _prune_dead_holders_locked(self) -> None:
        watched = [
            (sid, h, dict(h.holder_incarnation))
            for sid, h in self._holders.items()
            if h.state == "bound" and h.holder_incarnation is not None
        ]
        for sid, holder, inc in watched:
            alive = await asyncio.to_thread(is_holder_alive, inc)
            if not alive and self._holders.get(sid) is holder and holder.state == "bound":
                self._holders.pop(sid, None)
                self._by_idempotency.pop(holder.idempotency_token, None)
                self._revoke_holder_locked(holder)

    async def _watch_holders_loop(self) -> None:
        while not self._shutdown_event.is_set():
            await asyncio.sleep(self._liveness_interval)
            if self._shutdown_event.is_set():
                return
            async with self._lock:
                watched = [
                    (sid, h, dict(h.holder_incarnation))
                    for sid, h in self._holders.items()
                    if h.state == "bound" and h.holder_incarnation is not None
                ]
            dead: list[tuple[str, _PoolHolder]] = []
            for sid, holder, inc in watched:
                if not await asyncio.to_thread(is_holder_alive, inc):
                    dead.append((sid, holder))
            if dead:
                async with self._lock:
                    for sid, holder in dead:
                        if self._holders.get(sid) is holder and holder.state == "bound":
                            self._holders.pop(sid, None)
                            self._by_idempotency.pop(holder.idempotency_token, None)
                            self._revoke_holder_locked(holder)

    def status_payload(self) -> dict[str, Any]:
        """Return strictly non-secret live status record."""
        base = self._chain_session.session if self._chain_session is not None else None
        active = [h for h in self._holders.values() if h.state != "released"]
        return {
            "ok": True,
            "running": self._started and not self._closed and not self._revoked,
            "pool_id": self._pool_id,
            "pid": os.getpid(),
            "incarnation": self._self_incarnation,
            "custody_tier": base.custody_tier if base is not None else CUSTODY_TIER_TIER1_SAME_UID,
            "active_holder_count": len(active),
            "session_ids": [h.session_id for h in active],
            "holders": [
                {
                    "session_id": h.session_id,
                    "holder_pid": h.holder_pid,
                    "state": h.state,
                    "session_metadata": dict(h.session_metadata),
                }
                for h in active
            ],
            "endpoints": {
                "control_socket": self.control_endpoint,
                "proxy_url": base.proxy_url if base is not None else None,
                "proxy_port": base.proxy_port if base is not None else None,
                "connect_port": base.connect_port if base is not None else None,
            },
            "chain_digest_sha256": self.chain_digest_sha256,
            "hops": [h.id for h in self._hops],
            "revoked": self._revoked
            or (self._chain_supervisor.is_broken if self._chain_supervisor is not None else False),
        }

    async def handle_request_with_secrets(
        self,
        req: Mapping[str, Any],
    ) -> tuple[dict[str, Any], bytes | None]:
        op = req.get("op")
        if not isinstance(op, str):
            return {"ok": False, "error": "sidecar_invalid_op"}, None
        try:
            if op == "Acquire":
                return await self._op_acquire(req)
            if op == "Bind":
                return await self._op_bind(req), None
            if op == "Release":
                return await self._op_release(req), None
            if op == "Status":
                async with self._lock:
                    await self._prune_dead_holders_locked()
                    return self.status_payload(), None
            if op == "Stop":
                return await self._op_stop(req), None
            return {"ok": False, "error": "sidecar_unknown_op"}, None
        except GatewayPoolError as exc:
            err_doc: dict[str, Any] = {
                "ok": False,
                "error": exc.code,
                "reason_code": exc.reason_code,
            }
            if exc.active_holder_count is not None:
                err_doc["active_holder_count"] = exc.active_holder_count
            if exc.session_ids:
                err_doc["session_ids"] = list(exc.session_ids)
            return err_doc, None
        except (GatewayChainError, GatewayConfigError, GatewaySidecarError) as exc:
            return {
                "ok": False,
                "error": exc.code,
                "reason_code": getattr(exc, "reason_code", exc.code),
            }, None
        except (KeyError, TypeError, ValueError):
            return {"ok": False, "error": "sidecar_invalid_request"}, None

    async def _op_acquire(self, req: Mapping[str, Any]) -> tuple[dict[str, Any], bytes]:
        if self._revoked or self._shutdown_event.is_set() or self._chain_supervisor is None or self._chain_session is None:
            raise GatewayPoolError(
                "gateway_session_revoked",
                f"gateway pool {self._pool_id!r} has been revoked or stopped",
                reason_code="gateway_session_revoked",
            )
        if self._chain_supervisor.is_broken:
            raise GatewayPoolError(
                "gateway_chain_broken",
                f"gateway pool {self._pool_id!r} chain is broken",
                reason_code="gateway_chain_broken",
            )

        idem = req.get("idempotency_token")
        if not isinstance(idem, str) or not idem.strip():
            idem = uuid.uuid4().hex
        fingerprint = _pool_acquire_fingerprint(req)

        async with self._lock:
            existing_sid = self._by_idempotency.get(idem)
            if existing_sid is not None and existing_sid in self._holders:
                existing = self._holders[existing_sid]
                if existing.fingerprint != fingerprint:
                    raise GatewayPoolError(
                        "sidecar_idempotency_conflict",
                        "idempotency token reused with different parameters",
                    )
                return (
                    {
                        "ok": True,
                        "changed": False,
                        "session": existing.to_non_secret_session_payload(
                            pool_id=self._pool_id,
                            chain_session=self._chain_session,
                            secret_channel_descriptors=[],
                        ),
                        "secret_channel_descriptors": [],
                    },
                    existing.to_secret_payload_bytes(chain_session=self._chain_session),
                )
            released = self._released_idempotency.get(idem)
            if released is not None:
                if released[0] != fingerprint:
                    raise GatewayPoolError("sidecar_idempotency_conflict", "idempotency conflict")
                raise GatewayPoolError("sidecar_session_released", "session already released")

            require_bind = bool(req.get("require_bind", False))
            holder_pid_raw = req.get("holder_pid")
            holder_pid: int | None = None
            holder_inc: dict[str, Any] | None = None
            if holder_pid_raw is not None:
                if type(holder_pid_raw) is not int or holder_pid_raw <= 0:
                    raise GatewayPoolError("sidecar_invalid_holder_pid", "invalid holder_pid")
                holder_pid = holder_pid_raw

            req_inc = req.get("incarnation")
            if not require_bind and holder_pid is not None:
                live_inc = await asyncio.to_thread(capture_holder_incarnation, holder_pid)
                if live_inc is None:
                    raise GatewayPoolError("sidecar_holder_dead", f"holder pid {holder_pid} is not alive")
                if isinstance(req_inc, Mapping) and dict(req_inc) != live_inc:
                    raise GatewayPoolError("sidecar_holder_mismatch", "holder incarnation mismatch")
                holder_inc = live_inc

            raw_meta = req.get("session_metadata")
            session_metadata: dict[str, Any] = (
                {str(k): v for k, v in raw_meta.items() if isinstance(k, str)}
                if isinstance(raw_meta, Mapping)
                else {}
            )
            raw_wire = req.get("prefix_wire_headers")
            prefix_wire: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_wire.items()}
                if isinstance(raw_wire, Mapping)
                else None
            )

            session_id = "gw-pool-" + uuid.uuid4().hex
            meta_for_proxy = dict(session_metadata)
            meta_for_proxy.setdefault("session_id", session_id)
            cap_i, placeholders, wire_hdrs, swap_mode = self._chain_supervisor.register_pool_session(
                session_id,
                prefix_wire_headers=prefix_wire,
                telemetry_metadata=meta_for_proxy,
            )

            state: Literal["acquired", "bound", "released"] = (
                "bound" if (not require_bind and holder_inc is not None) else "acquired"
            )
            holder = _PoolHolder(
                session_id=session_id,
                idempotency_token=idem,
                fingerprint=fingerprint,
                proxy_cap=cap_i,
                placeholders=placeholders,
                placeholder_wire_headers=wire_hdrs,
                swap_mode=swap_mode,
                state=state,
                holder_pid=holder_pid if state == "bound" else None,
                holder_incarnation=holder_inc if state == "bound" else None,
                session_metadata=session_metadata,
            )
            if state == "acquired":
                bind_timeout = _read_duration_seconds(
                    req,
                    "bind_timeout_ms",
                    "bind_timeout_seconds",
                    DEFAULT_BIND_TIMEOUT_SECONDS,
                )
                if bind_timeout > 0:
                    holder.rollback_task = asyncio.create_task(
                        self._schedule_bind_rollback(session_id, bind_timeout)
                    )

            self._holders[session_id] = holder
            self._by_idempotency[idem] = session_id
            return (
                {
                    "ok": True,
                    "changed": True,
                    "session": holder.to_non_secret_session_payload(
                        pool_id=self._pool_id,
                        chain_session=self._chain_session,
                        secret_channel_descriptors=[],
                    ),
                    "secret_channel_descriptors": [],
                },
                holder.to_secret_payload_bytes(chain_session=self._chain_session),
            )

    async def _op_bind(self, req: Mapping[str, Any]) -> dict[str, Any]:
        assert self._chain_session is not None
        session_id = req.get("session_id")
        holder_pid = req.get("holder_pid")
        if not isinstance(session_id, str) or type(holder_pid) is not int or holder_pid <= 0:
            raise GatewayPoolError("sidecar_invalid_request", "Bind requires session_id and holder_pid")

        async with self._lock:
            holder = self._holders.get(session_id)
            if holder is None or holder.state == "released":
                raise GatewayPoolError("sidecar_session_unknown", f"unknown session {session_id!r}")
            if holder.state == "bound":
                if holder.holder_pid == holder_pid:
                    return {
                        "ok": True,
                        "changed": False,
                        "session": holder.to_non_secret_session_payload(
                            pool_id=self._pool_id,
                            chain_session=self._chain_session,
                        ),
                    }
                raise GatewayPoolError("sidecar_holder_mismatch", "session already bound to another holder")

            live_inc = await asyncio.to_thread(capture_holder_incarnation, holder_pid)
            if live_inc is None:
                self._holders.pop(session_id, None)
                self._by_idempotency.pop(holder.idempotency_token, None)
                self._revoke_holder_locked(holder)
                raise GatewayPoolError("sidecar_holder_dead", f"holder pid {holder_pid} is not alive")

            req_inc = req.get("incarnation")
            if isinstance(req_inc, Mapping) and dict(req_inc) != live_inc:
                self._holders.pop(session_id, None)
                self._by_idempotency.pop(holder.idempotency_token, None)
                self._revoke_holder_locked(holder)
                raise GatewayPoolError("sidecar_holder_mismatch", "holder incarnation mismatch")

            raw_meta = req.get("session_metadata")
            if isinstance(raw_meta, Mapping):
                holder.session_metadata.update(
                    {str(k): v for k, v in raw_meta.items() if isinstance(k, str)}
                )
                if self._chain_supervisor is not None:
                    meta = holder.session_metadata
                    for st in self._chain_supervisor._acquired_by_idx.values():
                        if st.proxy_server is not None:
                            entry = st.proxy_server._sessions.get(session_id)
                            if entry is not None:
                                if isinstance(meta.get("launch_id"), str) and meta["launch_id"]:
                                    entry.launch_id = meta["launch_id"]
                                raw_prof = meta.get("profile") or meta.get("profile_name")
                                if isinstance(raw_prof, str) and raw_prof:
                                    entry.profile_name = raw_prof
                                if isinstance(meta.get("slot_tag"), str) and meta["slot_tag"]:
                                    entry.slot_tag = meta["slot_tag"]
                                raw_har = meta.get("harness") or meta.get("harness_name")
                                if isinstance(raw_har, str) and raw_har:
                                    entry.harness_name = raw_har

            if holder.rollback_task is not None and not holder.rollback_task.done():
                holder.rollback_task.cancel()
            holder.rollback_task = None
            holder.holder_pid = holder_pid
            holder.holder_incarnation = live_inc
            holder.state = "bound"
            return {
                "ok": True,
                "changed": True,
                "session": holder.to_non_secret_session_payload(
                    pool_id=self._pool_id,
                    chain_session=self._chain_session,
                ),
            }

    async def _op_release(self, req: Mapping[str, Any]) -> dict[str, Any]:
        session_id = req.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            raise GatewayPoolError("sidecar_invalid_request", "Release requires session_id")
        async with self._lock:
            holder = self._holders.pop(session_id, None)
            if holder is None:
                return {
                    "ok": True,
                    "released": False,
                    "already_released": session_id in self._released_ids,
                }
            self._by_idempotency.pop(holder.idempotency_token, None)
            self._revoke_holder_locked(holder)
            return {"ok": True, "released": True, "already_released": False}

    async def _op_stop(self, req: Mapping[str, Any]) -> dict[str, Any]:
        force = bool(req.get("force", False))
        async with self._lock:
            await self._prune_dead_holders_locked()
            active = [h for h in self._holders.values() if h.state != "released"]
            if active and not force:
                raise GatewayPoolError(
                    "lease_conflict",
                    f"gateway_pool_holders_active: gateway pool {self._pool_id!r} still has {len(active)} active holder(s); pass --force to stop",
                    reason_code="gateway_pool_holders_active",
                    active_holder_count=len(active),
                    session_ids=tuple(h.session_id for h in active),
                )
            revoked_count = len(active)
            for sid, holder in list(self._holders.items()):
                self._holders.pop(sid, None)
                self._by_idempotency.pop(holder.idempotency_token, None)
                self._revoke_holder_locked(holder)
            if self._chain_supervisor is not None:
                await self._chain_supervisor.revoke_all(reason="pool_stopped")
            self._shutdown_event.set()
            return {
                "ok": True,
                "stopped": True,
                "pool_id": self._pool_id,
                "revoked_sessions": revoked_count,
            }

    # ------------------------------------------------------------------
    # POSIX AF_UNIX Control Loop (SO_PEERCRED / LOCAL_PEERCRED + SCM_RIGHTS)
    # ------------------------------------------------------------------

    async def _accept_unix_loop(self, srv_sock: socket.socket) -> None:
        loop = asyncio.get_running_loop()
        while not self._shutdown_event.is_set():
            try:
                client_sock, _ = await loop.sock_accept(srv_sock)
            except asyncio.CancelledError:
                return
            except OSError:
                if self._shutdown_event.is_set():
                    return
                await asyncio.sleep(0.02)
                continue
            task = asyncio.create_task(self._handle_unix_client(client_sock))
            self._conn_tasks.add(task)
            task.add_done_callback(self._conn_tasks.discard)

    async def _handle_unix_client(self, sock: socket.socket) -> None:
        sock.setblocking(False)
        cmsg_space_fn: Any = getattr(socket, "CMSG_SPACE", None)
        ancbufsize = (
            int(cmsg_space_fn(array.array("i").itemsize * _MAX_SCM_FDS))
            if callable(cmsg_space_fn)
            else 0
        )
        pending_fds: list[int] = []
        buf = bytearray()
        try:
            if not verify_control_peer_uid(sock):
                out = (
                    json.dumps(
                        {"ok": False, "error": "gateway_peer_uid_mismatch"},
                        separators=(",", ":"),
                    )
                    + "\n"
                ).encode("utf-8")
                with contextlib.suppress(OSError, ConnectionError):
                    await _async_send_with_fds(sock, out, [])
                return

            while True:
                line: bytes | None = None
                while line is None:
                    nl_idx = buf.find(b"\n")
                    if nl_idx != -1:
                        line = bytes(buf[: nl_idx + 1])
                        del buf[: nl_idx + 1]
                        _close_fds(pending_fds)
                        break
                    if len(buf) > MAX_CONTROL_LINE_BYTES:
                        _close_fds(pending_fds)
                        out = (
                            json.dumps(
                                {"ok": False, "error": "sidecar_message_too_large"},
                                separators=(",", ":"),
                            )
                            + "\n"
                        ).encode("utf-8")
                        await _async_send_with_fds(sock, out, [])
                        return
                    try:
                        chunk, new_fds = await _async_recvmsg(sock, 65_536, ancbufsize)
                    except (OSError, ConnectionError):
                        chunk, new_fds = b"", []
                    if not chunk:
                        _close_fds(new_fds)
                        _close_fds(pending_fds)
                        return
                    pending_fds.extend(new_fds)
                    buf.extend(chunk)

                secret_payload: bytes | None = None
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
                            resp, secret_payload = await self.handle_request_with_secrets(req)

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
                    return
                finally:
                    _close_fds(send_fds)

                if self._shutdown_event.is_set():
                    return
        finally:
            _close_fds(pending_fds)
            with contextlib.suppress(OSError):
                sock.close()

    # ------------------------------------------------------------------
    # Windows Owner-Only DACL Named Pipe Control Loop
    # ------------------------------------------------------------------

    def _start_windows_control_pipe_thread(self) -> None:
        if sys.platform != "win32":
            return
        assert self._windows_pipe_name is not None
        assert self._loop is not None
        pipe_name = self._windows_pipe_name
        loop = self._loop

        def _serve_windows_pipes() -> None:
            from ctypes import wintypes

            win_dll: Any = getattr(ctypes, "WinDLL")
            kernel32: Any = win_dll("kernel32", use_last_error=True)
            advapi32: Any = win_dll("advapi32", use_last_error=True)

            class _SecurityAttributes(ctypes.Structure):
                _fields_ = [
                    ("nLength", wintypes.DWORD),
                    ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL),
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
            kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            kernel32.ConnectNamedPipe.restype = wintypes.BOOL
            kernel32.ReadFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.c_void_p,
            ]
            kernel32.ReadFile.restype = wintypes.BOOL
            kernel32.WriteFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.c_void_p,
            ]
            kernel32.WriteFile.restype = wintypes.BOOL
            kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
            kernel32.FlushFileBuffers.restype = wintypes.BOOL
            kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
            kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            invalid_handle = ctypes.c_void_p(-1).value
            while not self._shutdown_event.is_set() and not self._closed:
                sd_ptr = ctypes.c_void_p(0)
                ok = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    "D:P(A;;GA;;;OW)", 1, ctypes.byref(sd_ptr), None
                )
                if not ok or not sd_ptr.value:
                    return
                sa = _SecurityAttributes()
                sa.nLength = ctypes.sizeof(_SecurityAttributes)
                sa.lpSecurityDescriptor = sd_ptr.value
                sa.bInheritHandle = False
                try:
                    # PIPE_ACCESS_DUPLEX (0x3), PIPE_TYPE_BYTE | PIPE_WAIT (0x0), PIPE_UNLIMITED_INSTANCES (255)
                    handle = kernel32.CreateNamedPipeW(
                        pipe_name, 0x00000003, 0x00000000, 255, 65_536, 65_536, 5000, ctypes.byref(sa)
                    )
                finally:
                    kernel32.LocalFree(sd_ptr)
                if not handle or handle == invalid_handle:
                    time.sleep(0.05)
                    continue

                try:
                    connected = bool(kernel32.ConnectNamedPipe(handle, None))
                    if not connected:
                        err = int(getattr(ctypes, "get_last_error")())
                        if err != 535:
                            continue
                    raw_buf = bytearray()
                    read_chunk = ctypes.create_string_buffer(65_536)
                    bytes_read = wintypes.DWORD(0)
                    while b"\n" not in raw_buf and len(raw_buf) <= MAX_CONTROL_LINE_BYTES:
                        if not kernel32.ReadFile(handle, read_chunk, 65_536, ctypes.byref(bytes_read), None):
                            break
                        if bytes_read.value == 0:
                            break
                        raw_buf.extend(read_chunk.raw[: bytes_read.value])
                    if not raw_buf:
                        continue
                    line = bytes(raw_buf.split(b"\n", 1)[0])
                    try:
                        req = json.loads(line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        resp: dict[str, Any] = {"ok": False, "error": "sidecar_malformed_json"}
                        secret_payload: bytes | None = None
                    else:
                        if not isinstance(req, dict):
                            resp = {"ok": False, "error": "sidecar_malformed_json"}
                            secret_payload = None
                        else:
                            fut = asyncio.run_coroutine_threadsafe(
                                self.handle_request_with_secrets(req),
                                loop,
                            )
                            resp, secret_payload = fut.result(timeout=DEFAULT_POOL_RPC_TIMEOUT_SECONDS)
                    if secret_payload is not None and resp.get("ok"):
                        sec_pipe = _create_windows_secret_pipe(secret_payload)
                        descriptors = [
                            {
                                "kind": "named_pipe",
                                "format": SECRET_CHANNEL_FORMAT,
                                "pipe_name": sec_pipe,
                                "fields": list(SECRET_CHANNEL_FIELDS),
                            }
                        ]
                        _attach_secret_descriptors(resp, descriptors)
                    out = (json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8")
                    written = wintypes.DWORD(0)
                    wbuf = ctypes.create_string_buffer(out, len(out))
                    kernel32.WriteFile(handle, wbuf, len(out), ctypes.byref(written), None)
                    kernel32.FlushFileBuffers(handle)
                    kernel32.DisconnectNamedPipe(handle)
                finally:
                    kernel32.CloseHandle(handle)

        self._win_pipe_thread = threading.Thread(
            target=_serve_windows_pipes,
            name=f"csk-gwpool-pipe-{self._pool_id}",
            daemon=True,
        )
        self._win_pipe_thread.start()


# ---------------------------------------------------------------------------
# Private Control RPC Client
# ---------------------------------------------------------------------------


class GatewayPoolClient:
    """Synchronous client communicating with a fenced ``shared_pool`` control socket."""

    def __init__(
        self,
        control_endpoint: str | Path,
        *,
        rpc_timeout: float = DEFAULT_POOL_RPC_TIMEOUT_SECONDS,
    ) -> None:
        self._endpoint = str(control_endpoint)
        self._rpc_timeout = float(rpc_timeout)
        self._session_secrets: dict[str, dict[str, Any]] = {}
        self.last_raw_response_line: bytes | None = None

    def _rpc(
        self,
        payload: Mapping[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        raw_req = (json.dumps(dict(payload), separators=(",", ":")) + "\n").encode("utf-8")
        received_fds: list[int] = []
        if sys.platform != "win32":
            sock_path = Path(self._endpoint)
            verify_pool_socket_ownership(sock_path)
            af_unix = getattr(socket, "AF_UNIX")
            sock = socket.socket(af_unix, socket.SOCK_STREAM)
            try:
                sock.settimeout(self._rpc_timeout)
                sock.connect(str(sock_path))
                sock.sendall(raw_req)
                recvmsg_fn: Any = getattr(sock, "recvmsg", None)
                cmsg_space_fn: Any = getattr(socket, "CMSG_SPACE", None)
                ancbufsize = (
                    int(cmsg_space_fn(array.array("i").itemsize * _MAX_SCM_FDS))
                    if callable(cmsg_space_fn)
                    else 0
                )
                recv_flags = int(getattr(socket, "MSG_CMSG_CLOEXEC", 0))
                buf = bytearray()
                while True:
                    nl_idx = buf.find(b"\n")
                    if nl_idx != -1:
                        line = bytes(buf[: nl_idx + 1])
                        break
                    if len(buf) > MAX_CONTROL_LINE_BYTES:
                        raise GatewayPoolError("sidecar_protocol_error", "oversized control response")
                    if recvmsg_fn is not None and ancbufsize > 0:
                        chunk, ancdata, _msg_flags, _addr = recvmsg_fn(65_536, ancbufsize, recv_flags)
                        received_fds.extend(_extract_scm_rights_fds(ancdata))
                    else:
                        chunk = sock.recv(65_536)
                    if not chunk:
                        line = bytes(buf)
                        break
                    buf.extend(chunk)
            except GatewayPoolError:
                _close_fds(received_fds)
                raise
            except OSError as exc:
                _close_fds(received_fds)
                raise GatewayPoolError(
                    "gateway_unreachable",
                    f"failed to communicate with gateway pool socket: {exc}",
                    reason_code="gateway_unreachable",
                ) from exc
            finally:
                with contextlib.suppress(OSError):
                    sock.close()
        else:
            try:
                with open(self._endpoint, "r+b", buffering=0) as handle:
                    handle.write(raw_req)
                    line = handle.readline(MAX_CONTROL_LINE_BYTES + 1)
            except OSError as exc:
                raise GatewayPoolError(
                    "gateway_unreachable",
                    f"failed to communicate with gateway pool pipe: {exc}",
                    reason_code="gateway_unreachable",
                ) from exc

        try:
            self.last_raw_response_line = line
            if not line:
                raise GatewayPoolError("gateway_unreachable", "empty response from gateway pool")
            try:
                resp = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GatewayPoolError("sidecar_protocol_error", "malformed JSON from gateway pool") from exc
            if not isinstance(resp, dict):
                raise GatewayPoolError("sidecar_protocol_error", "invalid response from gateway pool")
            if not resp.get("ok"):
                err_code = str(resp.get("error", "sidecar_error"))
                reason_code = str(resp.get("reason_code", err_code))
                raw_count = resp.get("active_holder_count")
                raw_sids = resp.get("session_ids")
                raise GatewayPoolError(
                    err_code,
                    f"{err_code} ({reason_code})",
                    reason_code=reason_code,
                    active_holder_count=int(raw_count) if isinstance(raw_count, int) else None,
                    session_ids=tuple(str(s) for s in raw_sids) if isinstance(raw_sids, list) else (),
                )

            secret_doc: dict[str, Any] | None = None
            descriptors = resp.get("secret_channel_descriptors")
            if isinstance(descriptors, list) and descriptors:
                desc = descriptors[0]
                if isinstance(desc, Mapping):
                    kind = desc.get("kind")
                    if kind == "scm_rights_fd":
                        if not received_fds:
                            raise GatewayPoolError("sidecar_secret_channel_error", "missing secret FD")
                        sec_fd = received_fds.pop(0)
                        secret_doc = _read_secret_payload_fd(sec_fd)
                    elif kind == "named_pipe":
                        sec_pipe = str(desc.get("pipe_name", ""))
                        secret_doc = _read_windows_secret_pipe(sec_pipe)
                    else:
                        raise GatewayPoolError("sidecar_secret_channel_error", f"unknown secret channel {kind!r}")
            return resp, secret_doc
        finally:
            _close_fds(received_fds)

    def acquire(
        self,
        *,
        idempotency_token: str | None = None,
        holder_pid: int | None = None,
        incarnation: Mapping[str, Any] | None = None,
        require_bind: bool = False,
        bind_timeout_seconds: float = DEFAULT_BIND_TIMEOUT_SECONDS,
        session_metadata: Mapping[str, Any] | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
    ) -> GatewaySession:
        req: dict[str, Any] = {
            "op": "Acquire",
            "idempotency_token": idempotency_token or uuid.uuid4().hex,
            "holder_pid": holder_pid,
            "incarnation": dict(incarnation) if incarnation is not None else None,
            "require_bind": require_bind,
            "bind_timeout_ms": _seconds_to_ms(bind_timeout_seconds),
            "session_metadata": dict(session_metadata) if session_metadata is not None else {},
            "prefix_wire_headers": dict(prefix_wire_headers) if prefix_wire_headers is not None else None,
        }
        resp, secret_doc = self._rpc(req)
        if secret_doc is None:
            raise GatewayPoolError("sidecar_secret_channel_error", "missing secret payload from pool Acquire")
        session = GatewaySession.from_wire(resp["session"], secrets=secret_doc)
        self._session_secrets[session.session_id] = dict(secret_doc)
        return session

    def bind(
        self,
        session_id: str,
        holder_pid: int,
        *,
        incarnation: Mapping[str, Any] | None = None,
        session_metadata: Mapping[str, Any] | None = None,
    ) -> GatewaySession:
        eff_inc = (
            dict(incarnation)
            if incarnation is not None
            else capture_holder_incarnation(holder_pid)
        )
        req: dict[str, Any] = {
            "op": "Bind",
            "session_id": session_id,
            "holder_pid": holder_pid,
            "incarnation": eff_inc,
            "session_metadata": dict(session_metadata) if session_metadata is not None else None,
        }
        resp, _ = self._rpc(req)
        cached = self._session_secrets.get(session_id)
        return GatewaySession.from_wire(resp["session"], secrets=cached)

    def acquire_and_bind(
        self,
        *,
        holder_pid: int | None = None,
        incarnation: Mapping[str, Any] | None = None,
        session_metadata: Mapping[str, Any] | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
    ) -> GatewaySession:
        pid = holder_pid if holder_pid is not None else os.getpid()
        inc = dict(incarnation) if incarnation is not None else capture_holder_incarnation(pid)
        sess = self.acquire(
            require_bind=True,
            session_metadata=session_metadata,
            prefix_wire_headers=prefix_wire_headers,
        )
        try:
            return self.bind(
                sess.session_id,
                pid,
                incarnation=inc,
                session_metadata=session_metadata,
            )
        except BaseException:
            with contextlib.suppress(Exception):
                self.release(sess.session_id)
            raise

    def release(self, session_id: str) -> bool:
        resp, _ = self._rpc({"op": "Release", "session_id": session_id})
        self._session_secrets.pop(session_id, None)
        return bool(resp.get("released", False))

    def status(self) -> dict[str, Any]:
        resp, _ = self._rpc({"op": "Status"})
        return resp

    def stop(self, *, force: bool = False) -> dict[str, Any]:
        resp, _ = self._rpc({"op": "Stop", "force": bool(force)})
        return resp


# ---------------------------------------------------------------------------
# High-Level Lifecycle Functions (start_pool, ensure_pool_started, stop_pool, pool_status)
# ---------------------------------------------------------------------------


def _locate_control_endpoint_readonly(csk_home: Path, pool_id: str) -> tuple[str | None, dict[str, Any] | None]:
    """Return ``(endpoint_or_none, state_doc_or_none)`` without mutating the filesystem."""
    state_doc = _read_state_file_readonly(pool_state_path(csk_home, pool_id))
    if state_doc is not None:
        ep = state_doc.get("control_endpoint")
        if isinstance(ep, str) and ep:
            return ep, state_doc
    if sys.platform == "win32":
        return None, state_doc
    preferred = pool_preferred_socket_path(csk_home, pool_id)
    if os.path.lexists(preferred):
        return str(preferred), state_doc
    short_path = pool_control_socket_path(csk_home, pool_id, create_dir=False)
    if short_path != preferred and os.path.lexists(short_path):
        return str(short_path), state_doc
    return None, state_doc


def pool_status(
    csk_home: Path,
    target_id: str,
    *,
    cfg: config.GlobalConfig | None = None,
    rpc_timeout: float = 5.0,
) -> dict[str, Any]:
    """Read-only inspection of a fenced ``shared_pool`` sidecar (0 file/lock/config writes)."""
    pool_id = target_id
    try:
        resolved = resolve_pool_target(csk_home, target_id, cfg=cfg)
        pool_id = resolved.pool_id
    except (GatewayConfigError, config.ConfigError):
        if not identifiers.is_valid_identifier(target_id):
            raise GatewayPoolError(
                "gateway_unknown",
                f"unknown gateway or chain {target_id!r}",
                reason_code="gateway_unknown",
            )
        pool_id = target_id

    endpoint, state_doc = _locate_control_endpoint_readonly(csk_home, pool_id)
    if endpoint is None:
        return {
            "pool_id": pool_id,
            "running": False,
            "active_holder_count": 0,
            "session_ids": [],
            "endpoints": None,
            "pid": None,
            "custody_tier": None,
            "chain_digest_sha256": None,
        }

    # Verify PID incarnation if state file exists before connecting.
    if state_doc is not None and isinstance(state_doc.get("incarnation"), Mapping):
        if not is_holder_alive(state_doc["incarnation"]):
            return {
                "pool_id": pool_id,
                "running": False,
                "stale": True,
                "active_holder_count": 0,
                "session_ids": [],
                "endpoints": None,
                "pid": None,
                "custody_tier": state_doc.get("custody_tier"),
                "chain_digest_sha256": state_doc.get("chain_digest_sha256"),
            }

    try:
        client = GatewayPoolClient(endpoint, rpc_timeout=rpc_timeout)
        live = client.status()
        live.pop("ok", None)
        return live
    except GatewayPoolError:
        return {
            "pool_id": pool_id,
            "running": False,
            "stale": state_doc is not None,
            "active_holder_count": 0,
            "session_ids": [],
            "endpoints": None,
            "pid": None,
            "custody_tier": state_doc.get("custody_tier") if state_doc else None,
            "chain_digest_sha256": state_doc.get("chain_digest_sha256") if state_doc else None,
        }


def _cleanup_stale_pool_files(csk_home: Path, pool_id: str) -> None:
    st_path = pool_state_path(csk_home, pool_id)
    state_doc = _read_state_file_readonly(st_path)
    if sys.platform != "win32":
        candidates: list[Path] = [
            pool_preferred_socket_path(csk_home, pool_id),
            pool_control_socket_path(csk_home, pool_id, create_dir=False),
        ]
        if state_doc is not None and isinstance(state_doc.get("control_endpoint"), str):
            ep_path = Path(state_doc["control_endpoint"])
            if ep_path not in candidates:
                candidates.append(ep_path)
        for cand in candidates:
            with contextlib.suppress(OSError):
                if os.path.lexists(cand) and stat.S_ISSOCK(cand.lstat().st_mode):
                    cand.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        if os.path.lexists(st_path) and not st_path.is_symlink():
            st_path.unlink(missing_ok=True)


def _read_ready_pipe(read_fd: int, *, timeout: float) -> dict[str, Any] | None:
    deadline = time.monotonic() + max(0.1, timeout)
    chunks: list[bytes] = []
    set_blocking = getattr(os, "set_blocking", None)
    if callable(set_blocking):
        with contextlib.suppress(OSError):
            set_blocking(read_fd, False)
    while True:
        try:
            data = os.read(read_fd, 8192)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.02)
        except OSError:
            return None
    raw = b"".join(chunks).strip()
    if not raw:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return doc if isinstance(doc, dict) else None


def start_pool(
    csk_home: Path,
    target_id: str,
    *,
    cfg: config.GlobalConfig | None = None,
    expected_chain_digest: str | None = None,
    python_executable: str | None = None,
    ready_timeout: float = DEFAULT_POOL_READY_TIMEOUT_SECONDS,
    liveness_interval: float = DEFAULT_POOL_LIVENESS_INTERVAL,
    watchdog_interval: float = DEFAULT_POOL_WATCHDOG_INTERVAL,
) -> dict[str, Any]:
    """Idempotently start the fenced ``shared_pool`` daemon for ``target_id``.

    Acquires ``locks/gateway-pools/<id>.lock``, returns existing live status if
    already running (verifying pinned ``chain_digest_sha256``), or spawns a detached
    ``python -I -m csk.gateway_pool`` process and waits for readiness.
    """
    resolved = resolve_pool_target(csk_home, target_id, cfg=cfg)
    if expected_chain_digest is not None:
        verify_chain_digest(expected_chain_digest, resolved.hops)

    with GatewayPoolLock(csk_home, resolved.pool_id):
        existing = pool_status(csk_home, resolved.pool_id, cfg=cfg)
        if existing.get("running"):
            live_digest = existing.get("chain_digest_sha256")
            if isinstance(live_digest, str) and live_digest:
                verify_chain_digest(live_digest, resolved.hops)
            result = dict(existing)
            result["started"] = False
            result["already_running"] = True
            return result

        _cleanup_stale_pool_files(csk_home, resolved.pool_id)

        py_exe = python_executable or sys.executable
        child_env = dict(os.environ)
        if "CSK_CONFIG" not in child_env:
            child_env["CSK_CONFIG"] = str(csk_home / "config.json")

        if sys.platform != "win32":
            r_fd, w_fd = os.pipe()
            os.set_inheritable(r_fd, False)
            os.set_inheritable(w_fd, True)
            cmd = [
                py_exe,
                "-I",
                "-m",
                "csk.gateway_pool",
                "--csk-home",
                str(csk_home),
                "--target",
                resolved.pool_id,
                "--ready-fd",
                str(w_fd),
                "--liveness-interval",
                str(liveness_interval),
                "--watchdog-interval",
                str(watchdog_interval),
            ]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=child_env,
                    start_new_session=True,
                    pass_fds=(w_fd,),
                    close_fds=True,
                )
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(r_fd)
                with contextlib.suppress(OSError):
                    os.close(w_fd)
                raise
            finally:
                with contextlib.suppress(OSError):
                    os.close(w_fd)
            try:
                ready_doc = _read_ready_pipe(r_fd, timeout=ready_timeout)
            finally:
                with contextlib.suppress(OSError):
                    os.close(r_fd)
        else:
            cmd = [
                py_exe,
                "-I",
                "-m",
                "csk.gateway_pool",
                "--csk-home",
                str(csk_home),
                "--target",
                resolved.pool_id,
                "--ready-stdout",
                "--liveness-interval",
                str(liveness_interval),
                "--watchdog-interval",
                str(watchdog_interval),
            ]
            creationflags = (
                int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
                | int(getattr(subprocess, "DETACHED_PROCESS", 0))
            )
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=child_env,
                creationflags=creationflags,
                close_fds=True,
            )
            ready_doc = None
            if proc.stdout is not None:
                try:
                    raw_line = proc.stdout.readline(MAX_CONTROL_LINE_BYTES + 1)
                    if raw_line:
                        parsed = json.loads(raw_line.decode("utf-8"))
                        if isinstance(parsed, dict):
                            ready_doc = parsed
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    ready_doc = None
                finally:
                    with contextlib.suppress(OSError):
                        proc.stdout.close()

        if ready_doc is None:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
            raise GatewayPoolError(
                "gateway_unreachable",
                f"timed out starting gateway pool {resolved.pool_id!r}",
                reason_code="gateway_unreachable",
            )
        if not ready_doc.get("ok"):
            err_code = str(ready_doc.get("error", "gateway_unreachable"))
            reason = str(ready_doc.get("reason_code", err_code))
            detail = str(ready_doc.get("detail", err_code))
            if err_code in {"launch_digest_mismatch", "gateway_chain_invalid", "gateway_chain_cycle", "gateway_chain_broken"}:
                raise GatewayChainError(err_code, detail, reason_code=reason)
            raise GatewayPoolError(err_code, detail, reason_code=reason)

        status = ready_doc.get("status")
        if isinstance(status, dict):
            result = dict(status)
        else:
            result = pool_status(csk_home, resolved.pool_id, cfg=cfg)
        result["started"] = True
        result["already_running"] = False
        return result


def ensure_pool_started(
    csk_home: Path,
    target_id: str,
    *,
    cfg: config.GlobalConfig | None = None,
    expected_chain_digest: str | None = None,
    python_executable: str | None = None,
    ready_timeout: float = DEFAULT_POOL_READY_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Ensure the fenced ``shared_pool`` daemon for ``target_id`` is running (auto-start on ``csk run``)."""
    return start_pool(
        csk_home,
        target_id,
        cfg=cfg,
        expected_chain_digest=expected_chain_digest,
        python_executable=python_executable,
        ready_timeout=ready_timeout,
    )


def stop_pool(
    csk_home: Path,
    target_id: str,
    *,
    force: bool = False,
    cfg: config.GlobalConfig | None = None,
    rpc_timeout: float = 10.0,
) -> dict[str, Any]:
    """Stop a running ``shared_pool`` daemon (refusing ``gateway_pool_holders_active`` unless ``force=True``)."""
    pool_id = target_id
    try:
        resolved = resolve_pool_target(csk_home, target_id, cfg=cfg)
        pool_id = resolved.pool_id
    except (GatewayConfigError, config.ConfigError):
        if not identifiers.is_valid_identifier(target_id):
            raise GatewayPoolError(
                "gateway_unknown",
                f"unknown gateway or chain {target_id!r}",
                reason_code="gateway_unknown",
            )
        pool_id = target_id

    with GatewayPoolLock(csk_home, pool_id):
        endpoint, state_doc = _locate_control_endpoint_readonly(csk_home, pool_id)
        if endpoint is None:
            _cleanup_stale_pool_files(csk_home, pool_id)
            return {
                "pool_id": pool_id,
                "stopped": False,
                "already_stopped": True,
                "revoked_sessions": 0,
            }

        pid_to_wait: int | None = None
        inc_to_wait: Mapping[str, Any] | None = None
        if state_doc is not None:
            raw_pid = state_doc.get("pid")
            if type(raw_pid) is int and raw_pid > 0:
                pid_to_wait = raw_pid
            if isinstance(state_doc.get("incarnation"), Mapping):
                inc_to_wait = state_doc["incarnation"]

        client = GatewayPoolClient(endpoint, rpc_timeout=rpc_timeout)
        try:
            resp = client.stop(force=force)
        except GatewayPoolError as exc:
            if exc.code == "gateway_unreachable":
                _cleanup_stale_pool_files(csk_home, pool_id)
                return {
                    "pool_id": pool_id,
                    "stopped": False,
                    "already_stopped": True,
                    "revoked_sessions": 0,
                }
            raise

        # Wait briefly for the pool daemon process to exit cleanly.
        if inc_to_wait is not None:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if not is_holder_alive(inc_to_wait):
                    break
                time.sleep(0.03)
            if force and pid_to_wait is not None and is_holder_alive(inc_to_wait):
                with contextlib.suppress(OSError):
                    os.kill(pid_to_wait, signal.SIGTERM)
                sig_deadline = time.monotonic() + 2.0
                while time.monotonic() < sig_deadline and is_holder_alive(inc_to_wait):
                    time.sleep(0.03)

        _cleanup_stale_pool_files(csk_home, pool_id)
        return {
            "pool_id": pool_id,
            "stopped": bool(resp.get("stopped", True)),
            "already_stopped": False,
            "revoked_sessions": int(resp.get("revoked_sessions", 0)),
        }


class PooledGatewaySession:
    """Synchronous context manager auto-starting and acquiring a session from a ``shared_pool``."""

    def __init__(
        self,
        csk_home: Path,
        target_id: str,
        *,
        cfg: config.GlobalConfig | None = None,
        expected_chain_digest: str | None = None,
        holder_pid: int | None = None,
        session_metadata: Mapping[str, Any] | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
    ) -> None:
        self._csk_home = csk_home
        self._target_id = target_id
        self._cfg = cfg
        self._expected_chain_digest = expected_chain_digest
        self._holder_pid = holder_pid if holder_pid is not None else os.getpid()
        self._session_metadata = dict(session_metadata) if session_metadata is not None else {}
        self._prefix_wire_headers = dict(prefix_wire_headers) if prefix_wire_headers is not None else None
        self._client: GatewayPoolClient | None = None
        self._session: GatewaySession | None = None
        self._released = False

    def acquire(self) -> GatewaySession:
        status = ensure_pool_started(
            self._csk_home,
            self._target_id,
            cfg=self._cfg,
            expected_chain_digest=self._expected_chain_digest,
        )
        endpoints = status.get("endpoints")
        control_ep = endpoints.get("control_socket") if isinstance(endpoints, Mapping) else None
        if not isinstance(control_ep, str) or not control_ep:
            raise GatewayPoolError(
                "gateway_unreachable",
                f"gateway pool {self._target_id!r} reported no control endpoint",
                reason_code="gateway_unreachable",
            )
        client = GatewayPoolClient(control_ep)
        sess = client.acquire_and_bind(
            holder_pid=self._holder_pid,
            session_metadata=self._session_metadata,
            prefix_wire_headers=self._prefix_wire_headers,
        )
        self._client = client
        self._session = sess
        self._released = False
        return sess

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        if self._client is not None and self._session is not None:
            with contextlib.suppress(Exception):
                self._client.release(self._session.session_id)
        self._session = None

    def __enter__(self) -> GatewaySession:
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.release()


# ---------------------------------------------------------------------------
# Subprocess Daemon Main Entrypoint (python -I -m csk.gateway_pool)
# ---------------------------------------------------------------------------


def _emit_ready_signal(
    payload: Mapping[str, Any],
    *,
    ready_fd: int | None,
    ready_stdout: bool,
) -> None:
    raw = (json.dumps(dict(payload), separators=(",", ":")) + "\n").encode("utf-8")
    if ready_fd is not None:
        try:
            view = memoryview(raw)
            written = 0
            while written < len(raw):
                n = os.write(ready_fd, view[written:])
                if n <= 0:
                    break
                written += n
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                os.close(ready_fd)
    elif ready_stdout:
        with contextlib.suppress(OSError):
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()


async def _serve_pool_daemon(
    *,
    csk_home: Path,
    target_id: str,
    ready_fd: int | None,
    ready_stdout: bool,
    liveness_interval: float,
    watchdog_interval: float,
) -> int:
    server: GatewayPoolServer | None = None
    ready_sent = False
    try:
        resolved = resolve_pool_target(csk_home, target_id)
        captured_proxy = gateway_config.capture_host_proxy_url(os.environ)
        server = GatewayPoolServer(
            csk_home=csk_home,
            pool_id=resolved.pool_id,
            hops=resolved.hops,
            posture=resolved.posture,
            min_custody_tier=resolved.min_custody_tier,
            captured_proxy=captured_proxy,
            liveness_interval=liveness_interval,
            watchdog_interval=watchdog_interval,
        )
        loop = asyncio.get_running_loop()

        def _request_stop() -> None:
            if server is not None:
                server.shutdown_event.set()

        if os.name == "posix":
            for sig in (signal.SIGTERM, signal.SIGINT):
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.add_signal_handler(sig, _request_stop)

        status = await server.start()
        _emit_ready_signal({"ok": True, "status": status}, ready_fd=ready_fd, ready_stdout=ready_stdout)
        ready_sent = True
        await server.shutdown_event.wait()
        return 0
    except BaseException as exc:
        if not ready_sent:
            code = getattr(exc, "code", None)
            if not isinstance(code, str) or not code:
                code = "gateway_unreachable"
            reason = getattr(exc, "reason_code", code)
            _emit_ready_signal(
                {"ok": False, "error": code, "reason_code": reason, "detail": str(exc)},
                ready_fd=ready_fd,
                ready_stdout=ready_stdout,
            )
        return 1
    finally:
        if server is not None:
            with contextlib.suppress(Exception):
                await server.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="csk.gateway_pool",
        description="Fenced shared_pool gateway/chain sidecar daemon.",
    )
    parser.add_argument("--csk-home", required=True, help="CSK home directory")
    parser.add_argument("--target", required=True, help="Gateway or chain identifier")
    parser.add_argument("--ready-fd", type=int, default=None, help="Inherited readiness notification FD")
    parser.add_argument("--ready-stdout", action="store_true", help="Emit one-line readiness JSON to stdout")
    parser.add_argument(
        "--liveness-interval",
        type=float,
        default=DEFAULT_POOL_LIVENESS_INTERVAL,
        help="Holder PID incarnation poll interval in seconds",
    )
    parser.add_argument(
        "--watchdog-interval",
        type=float,
        default=DEFAULT_POOL_WATCHDOG_INTERVAL,
        help="Chain and .epoch watchdog poll interval in seconds",
    )
    args = parser.parse_args(argv)
    return asyncio.run(
        _serve_pool_daemon(
            csk_home=Path(args.csk_home),
            target_id=str(args.target),
            ready_fd=args.ready_fd,
            ready_stdout=bool(args.ready_stdout),
            liveness_interval=float(args.liveness_interval),
            watchdog_interval=float(args.watchdog_interval),
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
