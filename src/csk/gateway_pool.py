"""Fenced ``shared_pool`` gateway sidecar daemon, private control RPC, and client API.

Entrypoint:
    python -I -m csk.gateway_pool --csk-home <dir> --target <gateway_or_chain_id>

Security and lifecycle invariants:
  - Cross-process startup/shutdown lock at ``locks/gateway-pools/<id>.lock``
    (``O_NOFOLLOW | O_CLOEXEC``, ``0600``, never unlinked).
  - Private ``0700`` control UDS at ``<csk_home>/run/gateway-pools/<id>.sock``
    (with short-path <= 96B fallback if ``csk_home`` is deeply nested); every
    connection verifies peer UID via ``SO_PEERCRED`` (Linux) or ``LOCAL_PEERCRED``
    (macOS). On Windows, uses an owner-only named pipe with explicit TokenUser SID DACL.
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
from typing import TYPE_CHECKING, Any, Literal
import uuid

if TYPE_CHECKING:
    import httpx

from . import (
    agent_config,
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
_MAX_SESSION_METADATA_BYTES = 4_096
_MAX_CONCURRENT_CONTROL_CONNS = 64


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


def _validated_xdg_runtime_dir() -> Path | None:
    if sys.platform == "win32":
        return None
    raw = os.environ.get("XDG_RUNTIME_DIR")
    if not raw or not os.path.isabs(raw):
        return None
    candidate = Path(raw)
    try:
        info = candidate.lstat()
    except OSError:
        return None
    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid):
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return None
    if info.st_uid != int(geteuid()) or (info.st_mode & 0o077):
        return None
    return candidate


def _is_trusted_pool_socket_path(csk_home: Path, pool_id: str, candidate: Path) -> bool:
    """Return True only when ``candidate`` lies in a trusted pool runtime directory."""
    if sys.platform == "win32":
        return False
    if candidate.suffix != ".sock":
        return False
    pref_dir = pool_preferred_socket_path(csk_home, pool_id).parent
    if not candidate.parent.is_symlink():
        try:
            if Path(os.path.realpath(candidate.parent)) == Path(os.path.realpath(pref_dir)):
                return True
        except OSError:
            pass
    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid):
        return False
    euid = int(geteuid())
    parent = candidate.parent
    if not parent.name.startswith(f"csk-gp-{euid}-"):
        return False
    try:
        pinfo = parent.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(pinfo.st_mode) or not stat.S_ISDIR(pinfo.st_mode):
        return False
    if pinfo.st_uid != euid or (pinfo.st_mode & 0o077):
        return False
    allowed_roots: list[Path] = []
    xdg = _validated_xdg_runtime_dir()
    if xdg is not None:
        allowed_roots.append(xdg)
        try:
            allowed_roots.append(Path(os.path.realpath(xdg)))
        except OSError:
            pass
    if Path("/tmp").is_dir():
        allowed_roots.append(Path(os.path.realpath("/tmp")))
    allowed_roots.append(Path(os.path.realpath(tempfile.gettempdir())))
    try:
        grand_st = parent.parent.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(grand_st.st_mode) and grand_st.st_uid != 0:
        return False
    try:
        parent_grand = Path(os.path.realpath(parent.parent))
    except OSError:
        return False
    return parent_grand in allowed_roots


def pool_control_socket_path(csk_home: Path, pool_id: str, *, create_dir: bool = False) -> Path:
    """Return a private ``0700`` POSIX UDS path <= 96 UTF-8 bytes for ``pool_id``.

    Uses ``<csk_home>/run/gateway-pools/<id>.sock`` whenever it fits within
    ``MAX_UDS_PATH_BYTES``, falling back to ``$XDG_RUNTIME_DIR`` or an
    unpredictable ``mkdtemp(prefix=f"csk-gp-{euid}-")`` directory when
    ``csk_home`` is deeply nested.
    """
    preferred = pool_preferred_socket_path(csk_home, pool_id)
    if len(str(preferred).encode("utf-8")) <= MAX_UDS_PATH_BYTES:
        if create_dir:
            _ensure_private_dir(csk_home / "run", create=True, strict_0700=True)
            _ensure_private_dir(preferred.parent, create=True, strict_0700=True)
        return preferred

    geteuid = getattr(os, "geteuid", None)
    euid = int(geteuid()) if callable(geteuid) else 0
    home_hash = hashlib.sha256(os.path.abspath(str(csk_home)).encode("utf-8")).hexdigest()[:10]
    id_hash = hashlib.sha256(pool_id.encode("utf-8")).hexdigest()[:12]

    xdg = _validated_xdg_runtime_dir()
    if xdg is not None:
        xdg_dir = xdg / f"csk-gp-{euid}-{home_hash}"
        xdg_sock = xdg_dir / f"{id_hash}.sock"
        if len(str(xdg_sock).encode("utf-8")) <= MAX_UDS_PATH_BYTES:
            if create_dir:
                _ensure_private_dir(xdg_dir, create=True, strict_0700=True)
            return xdg_sock

    tmp_root = Path(os.path.realpath("/tmp")) if Path("/tmp").is_dir() else Path(os.path.realpath(tempfile.gettempdir()))
    if create_dir:
        prefix = f"csk-gp-{euid}-"
        probe_sock = tmp_root / f"{prefix}xxxxxxxx" / f"{id_hash}.sock"
        if len(str(probe_sock).encode("utf-8")) > MAX_UDS_PATH_BYTES:
            raise GatewayPoolError(
                "gateway_config_invalid",
                f"pool control socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
                reason_code="gateway_config_invalid",
            )
        created_dir = Path(tempfile.mkdtemp(prefix=prefix, dir=str(tmp_root)))
        if sys.platform != "win32":
            os.chmod(created_dir, 0o700)
        _ensure_private_dir(created_dir, create=False, strict_0700=True)
        short_sock = created_dir / f"{id_hash}.sock"
        if len(str(short_sock).encode("utf-8")) > MAX_UDS_PATH_BYTES:
            with contextlib.suppress(OSError):
                created_dir.rmdir()
            raise GatewayPoolError(
                "gateway_config_invalid",
                f"pool control socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
                reason_code="gateway_config_invalid",
            )
        return short_sock

    state_doc = _read_state_file_readonly(pool_state_path(csk_home, pool_id))
    if state_doc is not None and isinstance(state_doc.get("control_endpoint"), str):
        ep = Path(state_doc["control_endpoint"])
        if _is_trusted_pool_socket_path(csk_home, pool_id, ep):
            return ep

    short_dir = tmp_root / f"csk-gp-{euid}-{home_hash}"
    short_sock = short_dir / f"{id_hash}.sock"
    if len(str(short_sock).encode("utf-8")) > MAX_UDS_PATH_BYTES:
        raise GatewayPoolError(
            "gateway_config_invalid",
            f"pool control socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
            reason_code="gateway_config_invalid",
        )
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
        return False
    expected_uid = int(geteuid())
    try:
        if sys.platform.startswith("linux"):
            so_peercred = getattr(socket, "SO_PEERCRED", None)
            if so_peercred is None:
                return False
            raw = sock.getsockopt(socket.SOL_SOCKET, int(so_peercred), struct.calcsize("iII"))
            _, peer_uid, _ = struct.unpack("iII", raw)
            return int(peer_uid) == expected_uid
        if sys.platform == "darwin":
            # SOL_LOCAL (0) / LOCAL_PEERCRED (0x001): struct xucred { u_int cr_version; uid_t cr_uid; ... }
            raw = sock.getsockopt(0, 0x001, 76)
            if len(raw) < 8:
                return False
            cr_version, peer_uid = struct.unpack("II", raw[:8])
            return int(cr_version) == 0 and int(peer_uid) == expected_uid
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
    """Resolve ``target_id`` (gateway ID, alias, or chain ID) and enforce custody & origin policy."""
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
    locks = set(agent_config.system_locks())
    if "network.route" in locks and cfg.network.route == "direct":
        raise GatewayConfigError(
            "policy_widening_forbidden",
            "System Policy locks network.route='direct'; cannot start a gateway pool",
        )
    locked_target_id: str | None = None
    if "network.gateway" in locks and cfg.network.gateway is not None:
        if cfg.network.gateway in chains:
            locked_target_id = chains[cfg.network.gateway].id
        else:
            locked_target_id = resolve_gateway_reference(cfg.network.gateway, profiles, aliases).id

    if target_id in chains:
        chain_cfg = chains[target_id]
        if locked_target_id is not None and chain_cfg.id != locked_target_id:
            raise GatewayConfigError(
                "policy_widening_forbidden",
                f"System Policy locks network.gateway to {locked_target_id!r}; cannot start pool {chain_cfg.id!r}",
            )
        hops = validate_gateway_chain(
            chain_cfg,
            profiles,
            aliases,
            min_custody_tier=cfg.security_min_custody_tier,
        )
        for hop in hops:
            gateway_config.check_allowed_origins(
                hop,
                cfg.network.allowed_gateway_origins,
                context=f"gateway chain {chain_cfg.id!r}",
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
    if locked_target_id is not None and profile.id != locked_target_id:
        raise GatewayConfigError(
            "policy_widening_forbidden",
            f"System Policy locks network.gateway to {locked_target_id!r}; cannot start pool {profile.id!r}",
        )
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
    gateway_config.check_allowed_origins(
        profile,
        cfg.network.allowed_gateway_origins,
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
    connect_cap: str | None = field(default=None, repr=False)
    connect_url: str | None = field(default=None, repr=False)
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
            "connect_cap": self.connect_cap if base.connect_auth_mode == "capability" else None,
            "connect_url": self.connect_url if base.connect_port is not None else None,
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
        self._control_socket_inode: tuple[int, int] | None = None
        self._owned_temp_socket_dir: Path | None = None
        self._windows_pipe_name: str | None = (
            pool_windows_pipe_name(csk_home, self._pool_id) if sys.platform == "win32" else None
        )
        self._chain_supervisor: GatewayChainSupervisor | None = None
        self._chain_session: GatewayChainSession | None = None
        self._control_sock: socket.socket | None = None
        self._accept_task: asyncio.Task[None] | None = None
        self._win_pipe_thread: threading.Thread | None = None
        self._win_pipe_stop_event: Any = None
        self._win_pipe_stop_lock: threading.Lock = threading.Lock()
        self._watcher_task: asyncio.Task[None] | None = None
        self._conn_tasks: set[asyncio.Task[Any]] = set()
        self._conn_semaphore: asyncio.Semaphore = asyncio.Semaphore(_MAX_CONCURRENT_CONTROL_CONNS)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_requested: bool = False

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

    async def _handle_chain_broken_locked(self) -> None:
        async with self._lock:
            self._revoked = True
            for holder in list(self._holders.values()):
                holder.state = "released"
                if holder.rollback_task is not None and not holder.rollback_task.done():
                    holder.rollback_task.cancel()
            self._holders.clear()
            self._by_idempotency.clear()
            if not self._stop_requested:
                self._shutdown_event.set()

    def _on_chain_broken(self, _reason: str) -> None:
        """Triggered immediately when ANY hop suffers .epoch revocation or breaks."""
        self._revoked = True
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(
                lambda: asyncio.create_task(self._handle_chain_broken_locked())
            )
            return
        for holder in list(self._holders.values()):
            holder.state = "released"
            if holder.rollback_task is not None and not holder.rollback_task.done():
                holder.rollback_task.cancel()
        self._holders.clear()
        self._by_idempotency.clear()
        if not self._stop_requested:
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

        # Revoke unleased default capabilities across ALL hops (:p1 and :p2) so ONLY
        # explicitly acquired per-session entries are admitted by the pool.
        for st in sup._acquired_by_idx.values():
            if st.proxy_server is not None:
                st.proxy_server.revoke_session("default")
            if st.connect_server is not None:
                st.connect_server.revoke_session("default")

        try:
            if sys.platform != "win32":
                explicit_sock = self._control_socket_path
                sock_path = (
                    explicit_sock
                    if explicit_sock is not None
                    else pool_control_socket_path(self._csk_home, self._pool_id, create_dir=True)
                )
                if explicit_sock is None and sock_path.parent != pool_preferred_socket_path(self._csk_home, self._pool_id).parent:
                    self._owned_temp_socket_dir = sock_path.parent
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
                    bound_st = sock_path.lstat()
                    self._control_socket_inode = (int(bound_st.st_dev), int(bound_st.st_ino))
                    srv_sock.listen(64)
                    srv_sock.setblocking(False)
                except BaseException:
                    with contextlib.suppress(OSError):
                        srv_sock.close()
                    if self._control_socket_inode is not None:
                        with contextlib.suppress(OSError):
                            if os.path.lexists(sock_path):
                                cur_st = sock_path.lstat()
                                if (
                                    stat.S_ISSOCK(cur_st.st_mode)
                                    and (int(cur_st.st_dev), int(cur_st.st_ino))
                                    == self._control_socket_inode
                                ):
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

        if sys.platform == "win32":
            from ctypes import wintypes

            with self._win_pipe_stop_lock:
                win_stop_ev = self._win_pipe_stop_event
                if win_stop_ev is not None:
                    try:
                        win_dll: Any = getattr(ctypes, "WinDLL")
                        kernel32: Any = win_dll("kernel32", use_last_error=True)
                        kernel32.SetEvent.argtypes = [wintypes.HANDLE]
                        kernel32.SetEvent.restype = wintypes.BOOL
                        kernel32.SetEvent(win_stop_ev)
                    except Exception:
                        pass
            win_thread = self._win_pipe_thread
            if win_thread is not None and win_thread.is_alive():
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(win_thread.join, 5.0)
            self._win_pipe_thread = None

        if self._chain_supervisor is not None:
            with contextlib.suppress(Exception):
                await self._chain_supervisor.release()
            self._chain_supervisor = None

        if self._control_socket_path is not None and sys.platform != "win32":
            with contextlib.suppress(OSError):
                if os.path.lexists(self._control_socket_path):
                    cur_st = self._control_socket_path.lstat()
                    if stat.S_ISSOCK(cur_st.st_mode) and (
                        self._control_socket_inode is not None
                        and (int(cur_st.st_dev), int(cur_st.st_ino)) == self._control_socket_inode
                    ):
                        self._control_socket_path.unlink(missing_ok=True)
        if self._owned_temp_socket_dir is not None and sys.platform != "win32":
            with contextlib.suppress(OSError):
                self._owned_temp_socket_dir.rmdir()
            self._owned_temp_socket_dir = None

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
            "running": self._started and not self._closed and not self._revoked and not self._stop_requested,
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
            or self._stop_requested
            or (self._chain_supervisor.is_broken if self._chain_supervisor is not None else False),
        }

    async def handle_request_with_secrets(
        self,
        req: Mapping[str, Any],
        *,
        defer_shutdown: bool = False,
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
                return await self._op_stop(req, defer_shutdown=defer_shutdown), None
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
        if (
            self._revoked
            or self._stop_requested
            or self._shutdown_event.is_set()
            or self._chain_supervisor is None
            or self._chain_session is None
        ):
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
            if (
                self._revoked
                or self._stop_requested
                or self._shutdown_event.is_set()
                or self._chain_supervisor is None
                or self._chain_session is None
            ):
                raise GatewayPoolError(
                    "gateway_session_revoked",
                    f"gateway pool {self._pool_id!r} has been revoked or stopped",
                    reason_code="gateway_session_revoked",
                )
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
            try:
                meta_encoded = json.dumps(session_metadata, separators=(",", ":")).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise GatewayPoolError("sidecar_invalid_request", "invalid session_metadata") from exc
            if len(meta_encoded) > _MAX_SESSION_METADATA_BYTES:
                raise GatewayPoolError("sidecar_invalid_request", "session_metadata exceeds size limit")
            raw_wire = req.get("prefix_wire_headers")
            prefix_wire: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_wire.items()}
                if isinstance(raw_wire, Mapping)
                else None
            )

            state: Literal["acquired", "bound", "released"] = (
                "bound" if (not require_bind and holder_inc is not None) else "acquired"
            )
            bind_timeout = _read_duration_seconds(
                req,
                "bind_timeout_ms",
                "bind_timeout_seconds",
                DEFAULT_BIND_TIMEOUT_SECONDS,
                min_seconds=0.05,
                max_seconds=300.0,
            )

            if (
                self._revoked
                or self._stop_requested
                or self._shutdown_event.is_set()
                or self._chain_supervisor is None
                or self._chain_session is None
            ):
                raise GatewayPoolError(
                    "gateway_session_revoked",
                    f"gateway pool {self._pool_id!r} has been revoked or stopped",
                    reason_code="gateway_session_revoked",
                )

            session_id = "gw-pool-" + uuid.uuid4().hex
            meta_for_proxy = dict(session_metadata)
            meta_for_proxy.setdefault("session_id", session_id)
            cap_i, placeholders, wire_hdrs, swap_mode = self._chain_supervisor.register_pool_session(
                session_id,
                prefix_wire_headers=prefix_wire,
                telemetry_metadata=meta_for_proxy,
            )
            try:
                connect_cap_i, connect_url_i = self._chain_supervisor.register_pool_connect_session(
                    session_id
                )
            except BaseException:
                self._chain_supervisor.revoke_pool_session(session_id)
                raise

            holder = _PoolHolder(
                session_id=session_id,
                idempotency_token=idem,
                fingerprint=fingerprint,
                proxy_cap=cap_i,
                connect_cap=connect_cap_i,
                connect_url=connect_url_i,
                placeholders=placeholders,
                placeholder_wire_headers=wire_hdrs,
                swap_mode=swap_mode,
                state=state,
                holder_pid=holder_pid if state == "bound" else None,
                holder_incarnation=holder_inc if state == "bound" else None,
                session_metadata=session_metadata,
            )
            if state == "acquired":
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
            if self._revoked or self._stop_requested or self._shutdown_event.is_set():
                raise GatewayPoolError(
                    "gateway_session_revoked",
                    f"gateway pool {self._pool_id!r} has been revoked or stopped",
                    reason_code="gateway_session_revoked",
                )
            holder = self._holders.get(session_id)
            if holder is None or holder.state == "released":
                raise GatewayPoolError("sidecar_session_unknown", f"unknown session {session_id!r}")
            req_inc = req.get("incarnation")
            if holder.state == "bound":
                if holder.holder_pid == holder_pid:
                    if isinstance(req_inc, Mapping) and holder.holder_incarnation is not None:
                        if dict(req_inc) != holder.holder_incarnation:
                            raise GatewayPoolError("sidecar_holder_mismatch", "holder incarnation mismatch")
                    if holder.holder_incarnation is not None:
                        still_alive = await asyncio.to_thread(is_holder_alive, holder.holder_incarnation)
                        if (
                            self._revoked
                            or self._stop_requested
                            or self._shutdown_event.is_set()
                            or self._holders.get(session_id) is not holder
                            or holder.state != "bound"
                        ):
                            raise GatewayPoolError(
                                "gateway_session_revoked",
                                f"gateway pool {self._pool_id!r} session revoked during Bind",
                                reason_code="gateway_session_revoked",
                            )
                        if not still_alive:
                            self._holders.pop(session_id, None)
                            self._by_idempotency.pop(holder.idempotency_token, None)
                            self._revoke_holder_locked(holder)
                            raise GatewayPoolError("sidecar_holder_dead", f"holder pid {holder_pid} is not alive")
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
            if (
                self._revoked
                or self._stop_requested
                or self._shutdown_event.is_set()
                or self._holders.get(session_id) is not holder
                or holder.state != "acquired"
            ):
                raise GatewayPoolError(
                    "gateway_session_revoked",
                    f"gateway pool {self._pool_id!r} session revoked during Bind",
                    reason_code="gateway_session_revoked",
                )
            if live_inc is None:
                self._holders.pop(session_id, None)
                self._by_idempotency.pop(holder.idempotency_token, None)
                self._revoke_holder_locked(holder)
                raise GatewayPoolError("sidecar_holder_dead", f"holder pid {holder_pid} is not alive")

            if isinstance(req_inc, Mapping) and dict(req_inc) != live_inc:
                self._holders.pop(session_id, None)
                self._by_idempotency.pop(holder.idempotency_token, None)
                self._revoke_holder_locked(holder)
                raise GatewayPoolError("sidecar_holder_mismatch", "holder incarnation mismatch")

            raw_meta = req.get("session_metadata")
            if isinstance(raw_meta, Mapping):
                merged_meta = dict(holder.session_metadata)
                merged_meta.update({str(k): v for k, v in raw_meta.items() if isinstance(k, str)})
                try:
                    merged_bytes = json.dumps(merged_meta, separators=(",", ":")).encode("utf-8")
                except (TypeError, ValueError) as exc:
                    raise GatewayPoolError("sidecar_invalid_request", "invalid session_metadata") from exc
                if len(merged_bytes) > _MAX_SESSION_METADATA_BYTES:
                    raise GatewayPoolError("sidecar_invalid_request", "session_metadata exceeds size limit")
                holder.session_metadata = merged_meta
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

    async def _op_stop(self, req: Mapping[str, Any], *, defer_shutdown: bool = False) -> dict[str, Any]:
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
            self._revoked = True
            self._stop_requested = True
            if self._chain_supervisor is not None:
                await self._chain_supervisor.revoke_all(reason="pool_stopped")
            if not defer_shutdown:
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
        while not self._shutdown_event.is_set() and not self._stop_requested:
            try:
                await self._conn_semaphore.acquire()
            except asyncio.CancelledError:
                return
            try:
                client_sock, _ = await loop.sock_accept(srv_sock)
            except asyncio.CancelledError:
                self._conn_semaphore.release()
                return
            except OSError:
                self._conn_semaphore.release()
                if self._shutdown_event.is_set() or self._stop_requested:
                    return
                await asyncio.sleep(0.02)
                continue
            try:
                task = asyncio.create_task(self._handle_unix_client(client_sock))
            except BaseException:
                self._conn_semaphore.release()
                with contextlib.suppress(OSError):
                    client_sock.close()
                raise
            self._conn_tasks.add(task)
            task.add_done_callback(self._conn_tasks.discard)

    async def _handle_unix_client(self, sock: socket.socket) -> None:
        sock.setblocking(False)
        # Pool server never accepts incoming SCM_RIGHTS FDs from clients; pass ancbufsize=0
        # so peer clients cannot exhaust daemon FD tables.
        buf = bytearray()
        did_stop = False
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
                        break
                    if len(buf) > MAX_CONTROL_LINE_BYTES:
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
                        chunk, new_fds = await asyncio.wait_for(
                            _async_recvmsg(sock, 65_536, 0),
                            timeout=DEFAULT_POOL_RPC_TIMEOUT_SECONDS,
                        )
                    except (asyncio.TimeoutError, OSError, ConnectionError):
                        chunk, new_fds = b"", []
                    if new_fds:
                        _close_fds(new_fds)
                    if not chunk:
                        return
                    buf.extend(chunk)

                secret_payload: bytes | None = None
                oversized = len(line) > MAX_CONTROL_LINE_BYTES
                if oversized:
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
                        else:
                            resp, secret_payload = await self.handle_request_with_secrets(
                                req,
                                defer_shutdown=True,
                            )
                            if req.get("op") == "Stop" and resp.get("ok") and resp.get("stopped"):
                                did_stop = True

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

                if oversized:
                    return
                if did_stop:
                    self._shutdown_event.set()
                    return
                if self._shutdown_event.is_set():
                    return
        finally:
            if did_stop:
                self._shutdown_event.set()
            with contextlib.suppress(OSError):
                sock.close()
            self._conn_semaphore.release()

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
        ready_ev = threading.Event()
        startup_error: list[str] = []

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
            kernel32.SetEvent.argtypes = [wintypes.HANDLE]
            kernel32.SetEvent.restype = wintypes.BOOL
            kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            kernel32.WaitForSingleObject.restype = wintypes.DWORD
            kernel32.WaitForMultipleObjects.argtypes = [
                wintypes.DWORD,
                ctypes.POINTER(wintypes.HANDLE),
                wintypes.BOOL,
                wintypes.DWORD,
            ]
            kernel32.WaitForMultipleObjects.restype = wintypes.DWORD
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
            kernel32.ReadFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(_Overlapped),
            ]
            kernel32.ReadFile.restype = wintypes.BOOL
            kernel32.WriteFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(_Overlapped),
            ]
            kernel32.WriteFile.restype = wintypes.BOOL
            kernel32.GetNamedPipeClientProcessId.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.ULONG),
            ]
            kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
            kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            try:
                user_sid = gateway_sidecar._windows_current_user_sid_str()
            except Exception:
                startup_error.append("gateway_custody_mismatch")
                ready_ev.set()
                return
            if not user_sid:
                startup_error.append("gateway_custody_mismatch")
                ready_ev.set()
                return
            # Pre-allocate a fixed bounded handle pool of size `pool_size` with
            # nMaxInstances=pool_size under explicit TokenUser SID DACL (0x0012019F =
            # FILE_GENERIC_READ | FILE_GENERIC_WRITE). Holding all `pool_size` handles
            # permanently open from startup eliminates any free pipe-instance slots for
            # squatters while permitting up to `pool_size` concurrent same-user clients.
            sddl = f"D:P(A;;0x0012019F;;;{user_sid})"
            invalid_handle = ctypes.c_void_p(-1).value
            pipe_reject_remote = 0x00000008
            first_pipe_instance_flag = 0x00080000
            overlapped_flag = 0x40000000
            pool_size = max(1, min(16, _MAX_CONCURRENT_CONTROL_CONNS))
            rpc_timeout_s = max(1.0, float(DEFAULT_POOL_RPC_TIMEOUT_SECONDS))
            stop_ev = kernel32.CreateEventW(None, True, False, None)
            if not stop_ev:
                startup_error.append("sidecar_bind_error")
                ready_ev.set()
                return
            with self._win_pipe_stop_lock:
                self._win_pipe_stop_event = stop_ev

            def _create_instance(first: bool) -> Any:
                sd_ptr = ctypes.c_void_p(0)
                ok = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl, 1, ctypes.byref(sd_ptr), None
                )
                if not ok or not sd_ptr.value:
                    return None
                sa = _SecurityAttributes()
                sa.nLength = ctypes.sizeof(_SecurityAttributes)
                sa.lpSecurityDescriptor = sd_ptr.value
                sa.bInheritHandle = False
                open_mode = 0x00000003 | overlapped_flag | (first_pipe_instance_flag if first else 0)
                try:
                    h = kernel32.CreateNamedPipeW(
                        pipe_name, open_mode, pipe_reject_remote, pool_size, 65_536, 65_536, 5000, ctypes.byref(sa)
                    )
                finally:
                    kernel32.LocalFree(sd_ptr)
                if not h or h == invalid_handle:
                    return None
                return h

            pipe_handles: list[Any] = []
            for idx in range(pool_size):
                h = _create_instance(first=(idx == 0))
                if h is None:
                    for existing_h in pipe_handles:
                        kernel32.CloseHandle(existing_h)
                    with self._win_pipe_stop_lock:
                        self._win_pipe_stop_event = None
                    kernel32.CloseHandle(stop_ev)
                    startup_error.append("gateway_custody_mismatch" if idx == 0 else "sidecar_bind_error")
                    ready_ev.set()
                    loop.call_soon_threadsafe(self._shutdown_event.set)
                    return
                pipe_handles.append(h)

            def _handle_connected_client(client_handle: Any, io_ev: Any) -> bool:
                did_stop = False
                deadline = time.monotonic() + rpc_timeout_s
                io_wait_handles = (wintypes.HANDLE * 2)(io_ev, stop_ev)
                try:
                    if not gateway_sidecar._windows_verify_pipe_peer_sid(
                        kernel32, client_handle, is_server=True, expected_sid=user_sid
                    ):
                        return False
                    raw_buf = bytearray()
                    read_chunk = ctypes.create_string_buffer(65_536)
                    while b"\n" not in raw_buf and len(raw_buf) <= MAX_CONTROL_LINE_BYTES:
                        rem_ms = int((deadline - time.monotonic()) * 1000.0)
                        if rem_ms <= 0:
                            return False
                        kernel32.ResetEvent(io_ev)
                        bytes_read = wintypes.DWORD(0)
                        r_ov = _Overlapped()
                        r_ov.hEvent = io_ev
                        r_ok = bool(
                            kernel32.ReadFile(
                                client_handle, read_chunk, 65_536, None, ctypes.byref(r_ov)
                            )
                        )
                        if not r_ok:
                            r_err = int(getattr(ctypes, "get_last_error")())
                            if r_err == 997:
                                wait_r = int(
                                    kernel32.WaitForMultipleObjects(2, io_wait_handles, False, rem_ms)
                                )
                                if wait_r != 0:
                                    kernel32.CancelIoEx(client_handle, ctypes.byref(r_ov))
                                    drain = wintypes.DWORD(0)
                                    kernel32.GetOverlappedResult(
                                        client_handle, ctypes.byref(r_ov), ctypes.byref(drain), True
                                    )
                                    return False
                            else:
                                break
                        if not kernel32.GetOverlappedResult(
                            client_handle, ctypes.byref(r_ov), ctypes.byref(bytes_read), False
                        ):
                            break
                        if bytes_read.value == 0:
                            break
                        raw_buf.extend(read_chunk.raw[: bytes_read.value])
                    if not raw_buf:
                        return False
                    line = bytes(raw_buf.split(b"\n", 1)[0])
                    if len(line) > MAX_CONTROL_LINE_BYTES:
                        resp: dict[str, Any] = {"ok": False, "error": "sidecar_message_too_large"}
                        secret_payload: bytes | None = None
                    else:
                        try:
                            req = json.loads(
                                line.decode("utf-8"),
                                parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("invalid json constant")),
                            )
                        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                            resp = {"ok": False, "error": "sidecar_malformed_json"}
                            secret_payload = None
                        else:
                            if not isinstance(req, dict):
                                resp = {"ok": False, "error": "sidecar_malformed_json"}
                                secret_payload = None
                            else:
                                fut = asyncio.run_coroutine_threadsafe(
                                    self.handle_request_with_secrets(req, defer_shutdown=True),
                                    loop,
                                )
                                resp, secret_payload = fut.result(timeout=rpc_timeout_s)
                                if req.get("op") == "Stop" and resp.get("ok") and resp.get("stopped"):
                                    did_stop = True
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
                    total_written = 0
                    while total_written < len(out):
                        rem_ms = int((deadline - time.monotonic()) * 1000.0)
                        if rem_ms <= 0:
                            break
                        kernel32.ResetEvent(io_ev)
                        chunk = out[total_written:]
                        written = wintypes.DWORD(0)
                        wbuf = ctypes.create_string_buffer(chunk, len(chunk))
                        w_ov = _Overlapped()
                        w_ov.hEvent = io_ev
                        w_ok = bool(
                            kernel32.WriteFile(
                                client_handle, wbuf, len(chunk), None, ctypes.byref(w_ov)
                            )
                        )
                        if not w_ok:
                            w_err = int(getattr(ctypes, "get_last_error")())
                            if w_err == 997:
                                wait_w = int(
                                    kernel32.WaitForMultipleObjects(2, io_wait_handles, False, rem_ms)
                                )
                                if wait_w != 0:
                                    kernel32.CancelIoEx(client_handle, ctypes.byref(w_ov))
                                    drain_w = wintypes.DWORD(0)
                                    kernel32.GetOverlappedResult(
                                        client_handle, ctypes.byref(w_ov), ctypes.byref(drain_w), True
                                    )
                                    break
                            else:
                                break
                        if not kernel32.GetOverlappedResult(
                            client_handle, ctypes.byref(w_ov), ctypes.byref(written), False
                        ):
                            break
                        if written.value == 0:
                            break
                        total_written += int(written.value)
                    if total_written > 0:
                        # Bounded overlapped EOF drain (replaces unbounded synchronous FlushFileBuffers)
                        # so a stalled client cannot block DisconnectNamedPipe or shutdown indefinitely.
                        drain_ms = min(2000, max(100, int((deadline - time.monotonic()) * 1000.0)))
                        kernel32.ResetEvent(io_ev)
                        eof_buf = ctypes.create_string_buffer(1)
                        eof_ov = _Overlapped()
                        eof_ov.hEvent = io_ev
                        eof_ok = bool(
                            kernel32.ReadFile(client_handle, eof_buf, 1, None, ctypes.byref(eof_ov))
                        )
                        if not eof_ok:
                            eof_err = int(getattr(ctypes, "get_last_error")())
                            if eof_err == 997:
                                wait_e = int(
                                    kernel32.WaitForMultipleObjects(2, io_wait_handles, False, drain_ms)
                                )
                                if wait_e != 0:
                                    kernel32.CancelIoEx(client_handle, ctypes.byref(eof_ov))
                                eof_n = wintypes.DWORD(0)
                                kernel32.GetOverlappedResult(
                                    client_handle, ctypes.byref(eof_ov), ctypes.byref(eof_n), True
                                )
                except Exception:
                    pass
                return did_stop

            def _win_pipe_worker(pipe_handle: Any) -> None:
                connect_ev = kernel32.CreateEventW(None, True, False, None)
                io_ev = kernel32.CreateEventW(None, True, False, None)
                try:
                    if not connect_ev or not io_ev:
                        return
                    wait_handles = (wintypes.HANDLE * 2)(connect_ev, stop_ev)
                    while not self._shutdown_event.is_set() and not self._stop_requested and not self._closed:
                        kernel32.ResetEvent(connect_ev)
                        c_ov = _Overlapped()
                        c_ov.hEvent = connect_ev
                        connected = bool(kernel32.ConnectNamedPipe(pipe_handle, ctypes.byref(c_ov)))
                        if not connected:
                            err = int(getattr(ctypes, "get_last_error")())
                            if err == 997:
                                accept_ok = False
                                should_exit = False
                                while True:
                                    wait_res = int(kernel32.WaitForMultipleObjects(2, wait_handles, False, 500))
                                    if wait_res == 0:
                                        dummy = wintypes.DWORD(0)
                                        accept_ok = bool(
                                            kernel32.GetOverlappedResult(
                                                pipe_handle, ctypes.byref(c_ov), ctypes.byref(dummy), False
                                            )
                                        )
                                        break
                                    if wait_res == 258:  # WAIT_TIMEOUT
                                        if (
                                            not self._shutdown_event.is_set()
                                            and not self._stop_requested
                                            and not self._closed
                                        ):
                                            continue
                                    kernel32.CancelIoEx(pipe_handle, ctypes.byref(c_ov))
                                    drain_c = wintypes.DWORD(0)
                                    if kernel32.GetOverlappedResult(
                                        pipe_handle, ctypes.byref(c_ov), ctypes.byref(drain_c), True
                                    ):
                                        kernel32.DisconnectNamedPipe(pipe_handle)
                                    should_exit = (
                                        wait_res == 1
                                        or self._shutdown_event.is_set()
                                        or self._stop_requested
                                        or self._closed
                                    )
                                    break
                                if should_exit:
                                    break
                                if not accept_ok:
                                    continue
                            elif err != 535:
                                kernel32.DisconnectNamedPipe(pipe_handle)
                                time.sleep(0.02)
                                continue
                        did_stop = False
                        try:
                            did_stop = _handle_connected_client(pipe_handle, io_ev)
                        finally:
                            kernel32.DisconnectNamedPipe(pipe_handle)
                        if did_stop:
                            with self._win_pipe_stop_lock:
                                if self._win_pipe_stop_event is not None:
                                    kernel32.SetEvent(self._win_pipe_stop_event)
                            loop.call_soon_threadsafe(self._shutdown_event.set)
                            break
                finally:
                    if connect_ev:
                        kernel32.CloseHandle(connect_ev)
                    if io_ev:
                        kernel32.CloseHandle(io_ev)

            worker_threads: list[threading.Thread] = []
            started_handles: list[Any] = []
            try:
                for idx, h in enumerate(pipe_handles):
                    wt = threading.Thread(
                        target=_win_pipe_worker,
                        args=(h,),
                        name=f"csk-gwpool-pipe-{self._pool_id}-{idx}",
                        daemon=True,
                    )
                    wt.start()
                    started_handles.append(h)
                    worker_threads.append(wt)
                ready_ev.set()
                while not self._shutdown_event.is_set() and not self._closed:
                    if int(kernel32.WaitForSingleObject(stop_ev, 200)) == 0:
                        break
            except BaseException:
                for unstarted_h in pipe_handles[len(started_handles) :]:
                    kernel32.CloseHandle(unstarted_h)
                raise
            finally:
                with self._win_pipe_stop_lock:
                    if self._win_pipe_stop_event is not None:
                        kernel32.SetEvent(self._win_pipe_stop_event)
                # Pipe handle ownership stays in `_serve_windows_pipes` so every
                # `h_active` is guaranteed open while `CancelIoEx` executes.
                for h_active in started_handles:
                    with contextlib.suppress(Exception):
                        kernel32.CancelIoEx(h_active, None)
                join_deadline = time.monotonic() + 5.0
                for wt in worker_threads:
                    wt.join(timeout=max(0.0, join_deadline - time.monotonic()))
                for wt, h_active in zip(worker_threads, started_handles):
                    if not wt.is_alive():
                        with contextlib.suppress(Exception):
                            kernel32.CloseHandle(h_active)
                with self._win_pipe_stop_lock:
                    self._win_pipe_stop_event = None
                if all(not wt.is_alive() for wt in worker_threads):
                    kernel32.CloseHandle(stop_ev)

        self._win_pipe_thread = threading.Thread(
            target=_serve_windows_pipes,
            name=f"csk-gwpool-pipe-{self._pool_id}",
            daemon=True,
        )
        self._win_pipe_thread.start()
        ready_ev.wait(timeout=5.0)
        if startup_error or not ready_ev.is_set():
            err_code = startup_error[0] if startup_error else "sidecar_bind_error"
            raise GatewayPoolError(
                err_code,
                f"failed to bind exclusive Windows gateway pool named pipe {pipe_name!r}",
                reason_code=err_code,
            )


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
                if not verify_control_peer_uid(sock):
                    raise GatewayPoolError(
                        "gateway_custody_mismatch",
                        f"pool control server peer UID mismatch: {sock_path}",
                        reason_code="gateway_custody_mismatch",
                    )
                sock.sendall(raw_req)
                recvmsg_fn: Any = getattr(sock, "recvmsg", None)
                cmsg_space_fn: Any = getattr(socket, "CMSG_SPACE", None)
                ancbufsize = (
                    int(cmsg_space_fn(array.array("i").itemsize * _MAX_SCM_FDS))
                    if callable(cmsg_space_fn)
                    else 0
                )
                recv_flags = int(getattr(socket, "MSG_CMSG_CLOEXEC", 0))
                msg_ctrunc = int(getattr(socket, "MSG_CTRUNC", 0))
                buf = bytearray()
                while True:
                    nl_idx = buf.find(b"\n")
                    if nl_idx != -1:
                        line = bytes(buf[: nl_idx + 1])
                        break
                    if len(buf) > MAX_CONTROL_LINE_BYTES:
                        raise GatewayPoolError("sidecar_protocol_error", "oversized control response")
                    if recvmsg_fn is not None and ancbufsize > 0:
                        chunk, ancdata, msg_flags, _addr = recvmsg_fn(65_536, ancbufsize, recv_flags)
                        if msg_ctrunc and (int(msg_flags) & msg_ctrunc):
                            _close_fds(_extract_scm_rights_fds(ancdata))
                            raise GatewayPoolError(
                                "sidecar_secret_channel_error",
                                "truncated ancillary control message from gateway pool",
                            )
                        received_fds.extend(_extract_scm_rights_fds(ancdata))
                    else:
                        chunk = sock.recv(65_536)
                    if not chunk:
                        line = bytes(buf)
                        break
                    buf.extend(chunk)
            except OSError as exc:
                _close_fds(received_fds)
                raise GatewayPoolError(
                    "gateway_unreachable",
                    f"failed to communicate with gateway pool socket: {exc}",
                    reason_code="gateway_unreachable",
                ) from exc
            except BaseException:
                _close_fds(received_fds)
                raise
            finally:
                with contextlib.suppress(OSError):
                    sock.close()
        else:
            from ctypes import wintypes

            win_dll: Any = getattr(ctypes, "WinDLL")
            kernel32: Any = win_dll("kernel32", use_last_error=True)

            class _ClientOverlapped(ctypes.Structure):
                _fields_ = [
                    ("Internal", ctypes.c_size_t),
                    ("InternalHigh", ctypes.c_size_t),
                    ("Offset", wintypes.DWORD),
                    ("OffsetHigh", wintypes.DWORD),
                    ("hEvent", wintypes.HANDLE),
                ]

            kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
            kernel32.WaitNamedPipeW.restype = wintypes.BOOL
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
            kernel32.GetOverlappedResult.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_ClientOverlapped),
                ctypes.POINTER(wintypes.DWORD),
                wintypes.BOOL,
            ]
            kernel32.GetOverlappedResult.restype = wintypes.BOOL
            kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ClientOverlapped)]
            kernel32.CancelIoEx.restype = wintypes.BOOL
            kernel32.ReadFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(_ClientOverlapped),
            ]
            kernel32.ReadFile.restype = wintypes.BOOL
            kernel32.WriteFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(_ClientOverlapped),
            ]
            kernel32.WriteFile.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            expected_sid = gateway_sidecar._windows_current_user_sid_str()
            if not expected_sid:
                raise GatewayPoolError(
                    "gateway_custody_mismatch",
                    "unable to determine current Windows user SID for pool pipe verification",
                    reason_code="gateway_custody_mismatch",
                )
            invalid_handle = ctypes.c_void_p(-1).value
            generic_rw = 0x80000000 | 0x40000000
            open_existing = 3
            flags_attr = 0x40000000 | 0x00100000  # FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS
            deadline = time.monotonic() + max(0.5, self._rpc_timeout)
            h_pipe: Any = None
            while True:
                h_pipe = kernel32.CreateFileW(
                    self._endpoint, generic_rw, 0, None, open_existing, flags_attr, None
                )
                if h_pipe and h_pipe != invalid_handle:
                    break
                winerr = int(getattr(ctypes, "get_last_error")())
                remaining_ms = int((deadline - time.monotonic()) * 1000.0)
                if winerr == 231 and remaining_ms > 0:  # ERROR_PIPE_BUSY
                    kernel32.WaitNamedPipeW(self._endpoint, min(500, remaining_ms))
                    continue
                if winerr == 2 and remaining_ms > 0:  # transient ERROR_FILE_NOT_FOUND
                    time.sleep(min(0.05, remaining_ms / 1000.0))
                    continue
                raise GatewayPoolError(
                    "gateway_unreachable",
                    f"failed to open gateway pool pipe (winerror={winerr})",
                    reason_code="gateway_unreachable",
                )

            io_ev = kernel32.CreateEventW(None, True, False, None)
            line = b""
            try:
                if not io_ev:
                    raise GatewayPoolError("gateway_unreachable", "failed to create overlapped event")
                if not gateway_sidecar._windows_verify_pipe_peer_sid(
                    kernel32,
                    h_pipe,
                    is_server=False,
                    expected_sid=expected_sid,
                ):
                    raise GatewayPoolError(
                        "gateway_custody_mismatch",
                        "Windows gateway pool named pipe server SID mismatch",
                        reason_code="gateway_custody_mismatch",
                    )
                total_written = 0
                while total_written < len(raw_req):
                    rem_ms = int((deadline - time.monotonic()) * 1000.0)
                    if rem_ms <= 0:
                        raise GatewayPoolError("gateway_unreachable", "timed out writing gateway pool request")
                    kernel32.ResetEvent(io_ev)
                    chunk = raw_req[total_written:]
                    wbuf = ctypes.create_string_buffer(chunk, len(chunk))
                    written = wintypes.DWORD(0)
                    w_ov = _ClientOverlapped()
                    w_ov.hEvent = io_ev
                    w_ok = bool(kernel32.WriteFile(h_pipe, wbuf, len(chunk), None, ctypes.byref(w_ov)))
                    if not w_ok:
                        w_err = int(getattr(ctypes, "get_last_error")())
                        if w_err == 997:
                            wait_w = int(kernel32.WaitForSingleObject(io_ev, rem_ms))
                            if wait_w != 0:
                                kernel32.CancelIoEx(h_pipe, ctypes.byref(w_ov))
                                drain_w = wintypes.DWORD(0)
                                kernel32.GetOverlappedResult(h_pipe, ctypes.byref(w_ov), ctypes.byref(drain_w), True)
                                raise GatewayPoolError("gateway_unreachable", "timed out writing gateway pool request")
                        else:
                            raise GatewayPoolError("gateway_unreachable", f"pool pipe write failed (winerror={w_err})")
                    if not kernel32.GetOverlappedResult(h_pipe, ctypes.byref(w_ov), ctypes.byref(written), False):
                        raise GatewayPoolError("gateway_unreachable", "pool pipe overlapped write result failed")
                    if written.value == 0:
                        raise GatewayPoolError("gateway_unreachable", "short write on gateway pool pipe")
                    total_written += int(written.value)

                buf = bytearray()
                rbuf = ctypes.create_string_buffer(65_536)
                while True:
                    nl_idx = buf.find(b"\n")
                    if nl_idx != -1:
                        line = bytes(buf[: nl_idx + 1])
                        break
                    if len(buf) > MAX_CONTROL_LINE_BYTES:
                        raise GatewayPoolError("sidecar_protocol_error", "oversized control response")
                    rem_ms = int((deadline - time.monotonic()) * 1000.0)
                    if rem_ms <= 0:
                        raise GatewayPoolError("gateway_unreachable", "timed out reading gateway pool response")
                    kernel32.ResetEvent(io_ev)
                    bytes_read = wintypes.DWORD(0)
                    r_ov = _ClientOverlapped()
                    r_ov.hEvent = io_ev
                    r_ok = bool(kernel32.ReadFile(h_pipe, rbuf, 65_536, None, ctypes.byref(r_ov)))
                    if not r_ok:
                        r_err = int(getattr(ctypes, "get_last_error")())
                        if r_err == 997:
                            wait_r = int(kernel32.WaitForSingleObject(io_ev, rem_ms))
                            if wait_r != 0:
                                kernel32.CancelIoEx(h_pipe, ctypes.byref(r_ov))
                                drain_r = wintypes.DWORD(0)
                                kernel32.GetOverlappedResult(h_pipe, ctypes.byref(r_ov), ctypes.byref(drain_r), True)
                                raise GatewayPoolError("gateway_unreachable", "timed out reading gateway pool response")
                        elif r_err == 109:  # ERROR_BROKEN_PIPE
                            line = bytes(buf)
                            break
                        else:
                            raise GatewayPoolError("gateway_unreachable", f"pool pipe read failed (winerror={r_err})")
                    if not kernel32.GetOverlappedResult(h_pipe, ctypes.byref(r_ov), ctypes.byref(bytes_read), False):
                        r_err2 = int(getattr(ctypes, "get_last_error")())
                        if r_err2 == 109:  # ERROR_BROKEN_PIPE (clean EOF)
                            line = bytes(buf)
                            break
                        raise GatewayPoolError(
                            "gateway_unreachable",
                            f"pool pipe overlapped read result failed (winerror={r_err2})",
                            reason_code="gateway_unreachable",
                        )
                    if bytes_read.value == 0:
                        line = bytes(buf)
                        break
                    buf.extend(rbuf.raw[: bytes_read.value])
            finally:
                if io_ev:
                    kernel32.CloseHandle(io_ev)
                kernel32.CloseHandle(h_pipe)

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
        self._last_session_chain_digest: str | None = (
            str(resp["session"].get("chain_digest_sha256"))
            if isinstance(resp.get("session"), Mapping)
            and isinstance(resp["session"].get("chain_digest_sha256"), str)
            else None
        )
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
    resolved: ResolvedPoolTarget | None = None
    policy_error: tuple[str, str] | None = None
    try:
        resolved = resolve_pool_target(csk_home, target_id, cfg=cfg)
        pool_id = resolved.pool_id
    except (GatewayConfigError, config.ConfigError) as exc:
        if isinstance(exc, GatewayConfigError) and exc.code == "custody_tier_insufficient":
            policy_error = (exc.code, str(exc))
        if not identifiers.is_valid_identifier(target_id):
            raise GatewayPoolError(
                "gateway_unknown",
                f"unknown gateway or chain {target_id!r}",
                reason_code="gateway_unknown",
            )
        pool_id = target_id

    def _attach_policy_error(doc: dict[str, Any]) -> dict[str, Any]:
        if policy_error is not None:
            doc["reason_code"] = policy_error[0]
            doc["error"] = policy_error[1]
        return doc

    default_tier = (
        resolved.hops[0].custody_tier
        if (resolved is not None and resolved.hops)
        else CUSTODY_TIER_TIER1_SAME_UID
    )
    endpoint, state_doc = _locate_control_endpoint_readonly(csk_home, pool_id)
    if endpoint is None:
        return _attach_policy_error({
            "pool_id": pool_id,
            "running": False,
            "active_holder_count": 0,
            "session_ids": [],
            "endpoints": None,
            "pid": None,
            "custody_tier": default_tier,
            "chain_digest_sha256": resolved.chain_digest_sha256 if resolved is not None else None,
        })

    # Verify PID incarnation if state file exists before connecting.
    if state_doc is not None and isinstance(state_doc.get("incarnation"), Mapping):
        if not is_holder_alive(state_doc["incarnation"]):
            return _attach_policy_error({
                "pool_id": pool_id,
                "running": False,
                "stale": True,
                "active_holder_count": 0,
                "session_ids": [],
                "endpoints": None,
                "pid": None,
                "custody_tier": state_doc.get("custody_tier"),
                "chain_digest_sha256": state_doc.get("chain_digest_sha256"),
            })

    try:
        client = GatewayPoolClient(endpoint, rpc_timeout=rpc_timeout)
        live = client.status()
        live.pop("ok", None)
        return _attach_policy_error(live)
    except GatewayPoolError:
        return _attach_policy_error({
            "pool_id": pool_id,
            "running": False,
            "stale": state_doc is not None,
            "active_holder_count": 0,
            "session_ids": [],
            "endpoints": None,
            "pid": None,
            "custody_tier": state_doc.get("custody_tier") if state_doc else None,
            "chain_digest_sha256": state_doc.get("chain_digest_sha256") if state_doc else None,
        })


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
            if _is_trusted_pool_socket_path(csk_home, pool_id, ep_path) and ep_path not in candidates:
                candidates.append(ep_path)
        for cand in candidates:
            if not _is_trusted_pool_socket_path(csk_home, pool_id, cand):
                continue
            with contextlib.suppress(OSError):
                if os.path.lexists(cand) and stat.S_ISSOCK(cand.lstat().st_mode):
                    cand.unlink(missing_ok=True)
                    if cand.parent != pool_preferred_socket_path(csk_home, pool_id).parent:
                        with contextlib.suppress(OSError):
                            cand.parent.rmdir()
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


def _normalize_chain_digest(digest: str) -> str:
    return digest.strip().lower().removeprefix("sha256:")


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
    pinned_digest = (
        _normalize_chain_digest(expected_chain_digest)
        if expected_chain_digest is not None
        else _normalize_chain_digest(resolved.chain_digest_sha256)
    )
    verify_chain_digest(pinned_digest, resolved.hops)

    with GatewayPoolLock(csk_home, resolved.pool_id):
        existing = pool_status(csk_home, resolved.pool_id, cfg=cfg)
        if existing.get("running"):
            live_digest = existing.get("chain_digest_sha256")
            if not isinstance(live_digest, str) or not live_digest:
                raise GatewayChainError(
                    "launch_digest_mismatch",
                    f"running gateway pool {resolved.pool_id!r} reported no chain_digest_sha256",
                    reason_code="launch_digest_mismatch",
                )
            verify_chain_digest(live_digest, resolved.hops)
            if _normalize_chain_digest(live_digest) != pinned_digest:
                raise GatewayChainError(
                    "launch_digest_mismatch",
                    f"running gateway pool {resolved.pool_id!r} digest mismatch",
                    reason_code="launch_digest_mismatch",
                )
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
                "--expected-chain-digest",
                pinned_digest,
                "--ready-fd",
                str(w_fd),
                "--liveness-interval",
                str(liveness_interval),
                "--watchdog-interval",
                str(watchdog_interval),
            ]
            w_closed = False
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
                if not w_closed:
                    w_closed = True
                    with contextlib.suppress(OSError):
                        os.close(w_fd)
                raise
            finally:
                if not w_closed:
                    w_closed = True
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
                "--expected-chain-digest",
                pinned_digest,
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
            win_stdout_stream: Any = None
            win_reader_t: threading.Thread | None = None
            if proc.stdout is not None:
                win_stdout_stream = proc.stdout
                win_ready_holder: list[dict[str, Any] | None] = []

                def _read_win_ready() -> None:
                    try:
                        raw_line = win_stdout_stream.readline(MAX_CONTROL_LINE_BYTES + 1)
                        if raw_line:
                            parsed = json.loads(raw_line.decode("utf-8"))
                            if isinstance(parsed, dict):
                                win_ready_holder.append(parsed)
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                        pass

                win_reader_t = threading.Thread(target=_read_win_ready, daemon=True)
                win_reader_t.start()
                win_reader_t.join(timeout=max(0.1, ready_timeout))
                if win_ready_holder:
                    ready_doc = win_ready_holder[0]
                    with contextlib.suppress(OSError):
                        win_stdout_stream.close()
                    win_stdout_stream = None

        if ready_doc is None:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=2.0)
            if sys.platform == "win32":
                if win_reader_t is not None and win_reader_t.is_alive():
                    win_reader_t.join(timeout=2.0)
                if win_stdout_stream is not None:
                    with contextlib.suppress(OSError):
                        win_stdout_stream.close()
            _cleanup_stale_pool_files(csk_home, resolved.pool_id)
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
        ready_digest = result.get("chain_digest_sha256")
        if not isinstance(ready_digest, str) or _normalize_chain_digest(ready_digest) != pinned_digest:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=2.0)
            _cleanup_stale_pool_files(csk_home, resolved.pool_id)
            raise GatewayChainError(
                "launch_digest_mismatch",
                f"started gateway pool {resolved.pool_id!r} chain digest mismatch",
                reason_code="launch_digest_mismatch",
            )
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
        expected_digest = (
            _normalize_chain_digest(self._expected_chain_digest)
            if self._expected_chain_digest is not None
            else (
                _normalize_chain_digest(status["chain_digest_sha256"])
                if isinstance(status.get("chain_digest_sha256"), str)
                else None
            )
        )
        actual_digest = getattr(client, "_last_session_chain_digest", None)
        if expected_digest is not None and (
            not isinstance(actual_digest, str)
            or _normalize_chain_digest(actual_digest) != expected_digest
        ):
            with contextlib.suppress(Exception):
                client.release(sess.session_id)
            raise GatewayChainError(
                "launch_digest_mismatch",
                f"gateway pool {self._target_id!r} session chain digest mismatch",
                reason_code="launch_digest_mismatch",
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
    expected_chain_digest: str | None,
    ready_fd: int | None,
    ready_stdout: bool,
    liveness_interval: float,
    watchdog_interval: float,
) -> int:
    server: GatewayPoolServer | None = None
    ready_sent = False
    try:
        resolved = resolve_pool_target(csk_home, target_id)
        if expected_chain_digest is not None:
            verify_chain_digest(expected_chain_digest, resolved.hops)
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
    parser.add_argument(
        "--expected-chain-digest",
        default=None,
        help="Optional pinned SHA-256 chain digest that must match before startup",
    )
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
            expected_chain_digest=args.expected_chain_digest,
            ready_fd=args.ready_fd,
            ready_stdout=bool(args.ready_stdout),
            liveness_interval=float(args.liveness_interval),
            watchdog_interval=float(args.watchdog_interval),
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
