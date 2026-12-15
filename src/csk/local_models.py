"""Local model registry, policy boundary, lifecycle runtime, loopback proxy, and CLI.

Design and security invariants:
- Profiles are persisted atomically (temp + fsync + os.replace) in ``0600``
  ``~/.cocoaskills/local-models.json`` (with optional custody-verified system
  admin-pinned profiles beside the system policy file).
- Policy boundary:
  - Effective ``allow_local_models`` is ``False`` whenever
    ``network.sensitive_egress == True`` UNLESS live System Policy explicitly sets
    ``network.allow_local_models = True`` (and ``True`` by default otherwise in
    ``standard``/``permissive`` unless disabled).
  - Under ``network.sensitive_egress == True``, ONLY admin-pinned local engines
    and admin-allowlisted attached endpoints are admitted (arbitrary user
    ``attached``/``custom`` forwarders are refused ``policy_widening_forbidden``).
  - Honest Tier 1 containment label emitted in CLI, status, doctor, and JSON:
    ``"no cloud model fallback (cooperative)"``.
- Loopback ``X-Csk-Cap`` HTTP fronting proxy (``LocalModelProxyServer``):
  - Fronts short-path ``<= 96B`` ``0700`` UDS (POSIX) or ``127.0.0.1:<ephemeral>``
    (Windows) over ``127.0.0.1:0`` with a 64-hex CSPRNG capability token, exact
    ``Host`` enforcement, constant-time ``X-Csk-Cap`` check, anti-browser and
    upgrade header refusal, and upstream Bearer key injection (never exposing the
    engine API key to the harness).
- Three lifecycle modes:
  - ``attached``: validates strictly ``127.0.0.1`` / ``::1`` / UDS, requires
    operator acknowledgement or admin pin, and NEVER terminates attached PIDs.
  - ``managed_per_session``: spawns a private compiled engine on short-path UDS
    + ``0600`` ``--api-key-file`` + ``--offline`` + ``--no-webui`` +
    ``--no-slots``, registers a per-session GC root, and terminates cleanly on exit.
  - ``managed_shared``: single elected starter under orthogonal cross-process
    lock (``locks/local-models/<id>.lock``, ``O_NOFOLLOW | O_CLOEXEC``) with
    monotonic ``instance_generation``, kernel-incarnation holder leases,
    dead-holder crash reaper, atomic ``acquire <-> drain`` state machine, socket
    ownership verification before attach, and ``stop`` refusing
    ``local_model_holders_active`` while live holders exist unless ``--force``.
- Complete 5-root GC protection on ``remove --purge-blobs``:
  1. Installed local-model profiles (``local-models.json`` + system profiles)
  2. Active ``managed_shared`` engine state/leases
  3. Active ``managed_per_session`` engine records
  4. In-progress staging installs (``models/staging/``)
  5. Pending publication journals (``models/journals/``)
"""
from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Collection, Mapping, Sequence
import contextlib
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Literal
import unicodedata
import urllib.parse
import uuid


from . import (
    agent_process_lease,
    catalog,
    config,
    gateway_connect,
    gateway_proxy,
    identifiers,
    locking,
    model_backend,
    model_engines,
    model_fetchers,
    model_hardware,
    protocol_json,
    transactions,
)
from .exit_codes import EXIT_OK, is_non_interactive
from .gateway_keychain import _ensure_private_dir
from .terminal import terminal_text

TIER1_CONTAINMENT_LABEL = "no cloud model fallback (cooperative)"

LOCAL_MODELS_FILENAME = "local-models.json"
LOCAL_MODELS_SCHEMA_VERSION = 1
SHARED_STATE_SCHEMA_VERSION = 1
SESSION_STATE_SCHEMA_VERSION = 1

DEFAULT_LOCAL_MODEL_LOCK_TIMEOUT_SECONDS = 30.0
DEFAULT_ENGINE_READY_TIMEOUT_SECONDS = 20.0
MAX_UDS_PATH_BYTES = 96
_MAX_REGISTRY_BYTES = 4 * 1024 * 1024
_MAX_STATE_BYTES = 1 * 1024 * 1024

SYSTEM_LOCAL_MODELS_ENV = "CSK_SYSTEM_LOCAL_MODELS"

LifecycleMode = Literal["managed_shared", "managed_per_session", "attached"]
SharedEngineState = Literal["running", "draining", "stopped"]

SUPPORTED_ENGINES: frozenset[str] = frozenset(
    {"llama.cpp", "strata", "mlx-lm", "vllm", "ollama", "custom"}
)
MANAGED_ENGINES: frozenset[str] = frozenset(
    {"llama.cpp", "strata", "mlx-lm", "vllm", "ollama"}
)
SUPPORTED_LIFECYCLES: frozenset[str] = frozenset(
    {"managed_shared", "managed_per_session", "attached"}
)
SUPPORTED_DIALECTS: frozenset[str] = frozenset(
    {"anthropic", "openai_responses", "openai_chat", "openai_completions", "antigravity"}
)
DEFAULT_DIALECTS: tuple[str, ...] = (
    "openai_responses",
    "openai_chat",
    "anthropic",
)
DEFAULT_DIALECT_PREFIXES: dict[str, str] = {
    "openai_responses": "/v1",
    "openai_chat": "/v1",
    "openai_completions": "/v1",
    "anthropic": "",
}
_RESERVED_LOCAL_MODEL_IDS: frozenset[str] = frozenset(
    {"direct", "inherit", "auto", "none", "default", "system", "_registry", "_all"}
)
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX64_SEARCH_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])")

IncarnationFn = Callable[[int], dict[str, Any] | None]
SpawnEngineFn = Callable[
    [Sequence[str], Mapping[str, str], "LocalModelProfile", Path | None, str | None],
    subprocess.Popen[bytes],
]
ReadinessFn = Callable[[Path | None, str | None, str | None, float], bool]


class LocalModelError(ValueError):
    """Typed local-model registry/policy/lifecycle refusal carrying a stable machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# Low-level helpers (timestamps, atomic 0600 files, validation)
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _has_control_or_newline(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"}
        for ch in value
    )


def _validate_model_id(raw: Any, *, code: str = "local_model_config_invalid") -> str:
    if not isinstance(raw, str) or not identifiers.is_valid_identifier(raw):
        raise LocalModelError(code, f"invalid local model identifier {raw!r}")
    if raw.lower() in _RESERVED_LOCAL_MODEL_IDS:
        raise LocalModelError(code, f"local model identifier {raw!r} is reserved")
    return raw


_LOCAL_MODEL_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "engine",
        "lifecycle",
        "weights_path",
        "weights_sha256",
        "bundle_sha256",
        "blob_digests",
        "extra_model_files",
        "executable",
        "executable_closure_sha256",
        "runtime_params",
        "launch_params",
        "operator_extra_args",
        "extra_args",
        "dialects",
        "dialect_prefixes",
        "served_model_id",
        "model_id",
        "attached_endpoint",
        "endpoint",
        "readiness_probe",
        "idle_shutdown_seconds",
        "no_cloud_fallback",
        "admin_pinned",
        "source_catalog",
        "source_model",
        "quant",
        "quantization",
        "preset",
        "launch_preset",
        "operator_acknowledged",
    }
)

LOCAL_MODEL_PROFILE_V2_TYPE = "curator-local-model-profile/2"
LOCAL_MODEL_PROFILE_V2_DRIVER = "local-loopback-backend"
_LOCAL_MODEL_PROFILE_V2_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "schema_version",
        "model_profile_id",
        "driver",
        "engine",
        "lifecycle_mode",
        "executable",
        "executable_closure_sha256",
        "weights_path",
        "weights_sha256",
        "extra_model_files",
        "runtime_params",
        "served_model_id",
        "dialects",
        "attached_endpoint",
        "readiness_probe",
        "idle_shutdown_seconds",
        "no_cloud_fallback",
        "extensions",
    }
)
_LOCAL_MODEL_PROFILE_V2_TRIGGER_KEYS: frozenset[str] = frozenset(
    {"type", "schema_version", "model_profile_id", "driver", "lifecycle_mode"}
)
_V2_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}$")
_V2_SERVED_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_V2_READINESS_PATH_RE = re.compile(r"^(/[A-Za-z0-9._~-]+)+$")
_V2_EXTENSION_KEY_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+/[a-z0-9][a-z0-9._-]{0,63}$")
_V2_DIALECTS: frozenset[str] = frozenset({"openai_chat", "openai_responses", "anthropic"})
_V2_CACHE_TYPES: frozenset[str] = frozenset({"f16", "q8_0", "q4_0", "q4_1", "iq4_nl", "q5_0", "q5_1"})
_V2_REASONING_FORMATS: frozenset[str] = frozenset({"none", "deepseek", "deepseek-legacy", "auto"})
_V2_RUNTIME_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "ctx_size",
        "gpu_layers",
        "flash_attn",
        "cache_type_k",
        "cache_type_v",
        "parallel",
        "temperature_milli",
        "jinja",
        "reasoning_format",
        "operator_extra_args",
    }
)
_MAX_UINT53 = (1 << 53) - 1


def _normalize_sha256_hex(raw: Any, *, field_name: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise LocalModelError("local_model_config_invalid", f"{field_name} must be a 64-hex SHA-256 digest")
    if "\x00" in raw or _has_control_or_newline(raw):
        raise LocalModelError("local_model_config_invalid", f"{field_name} must not contain control characters")
    candidate = raw.strip()
    for prefix in (f"{model_fetchers.BUNDLE_DIGEST_SCHEME}:", "sha256:"):
        if candidate.startswith(prefix):
            candidate = candidate[len(prefix) :]
            break
    if not _HEX64_RE.fullmatch(candidate):
        raise LocalModelError("local_model_config_invalid", f"{field_name} must be a 64-hex SHA-256 digest")
    return candidate.lower()


def _normalize_bundle_sha256(raw: Any, *, field_name: str) -> str:
    return f"sha256:{_normalize_sha256_hex(raw, field_name=field_name)}"


def _atomic_write_0600(path: Path, payload: bytes) -> None:
    """Atomically write ``payload`` to ``path`` with ``0600`` mode and symlink refusal."""
    parent = path.parent
    try:
        _ensure_private_dir(parent, create=True, strict_0700=True)
    except Exception as exc:
        raise LocalModelError("local_model_store_untrusted", f"untrusted directory {parent}: {exc}") from exc

    if os.path.lexists(path):
        try:
            info = path.lstat()
        except OSError as exc:
            raise LocalModelError("local_model_store_untrusted", f"cannot stat {path}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise LocalModelError("local_model_store_untrusted", f"refusing to overwrite non-regular file {path}")

    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=parent)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32" and os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        with contextlib.suppress(OSError):
            transactions._sync_directory(parent)
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _read_private_regular_bytes(path: Path, *, max_bytes: int, require_0600: bool = False) -> bytes:
    """Read a regular non-symlink file with bounded size and POSIX permission hygiene."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise LocalModelError("local_model_store_untrusted", f"cannot stat {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise LocalModelError("local_model_store_untrusted", f"refusing non-regular or symlink file {path}")
    if sys.platform != "win32" and os.name == "posix":
        if info.st_uid != os.geteuid():
            raise LocalModelError("local_model_store_untrusted", f"owner mismatch on {path}")
        mask = 0o077 if require_0600 else 0o022
        if info.st_mode & mask:
            raise LocalModelError("local_model_store_untrusted", f"unsafe permissions on {path}")
    if info.st_size > max_bytes:
        raise LocalModelError("local_model_store_untrusted", f"file exceeds size limit ({max_bytes}): {path}")
    try:
        data = protocol_json.read_bytes(path, follow_symlinks=False)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LocalModelError("local_model_store_untrusted", f"symlink refused at {path}") from exc
        raise LocalModelError("local_model_store_untrusted", f"cannot read {path}: {exc}") from exc
    if len(data) > max_bytes:
        raise LocalModelError("local_model_store_untrusted", f"file exceeds size limit ({max_bytes}): {path}")
    return data


def _sha256_regular_file(path: Path) -> tuple[str, int]:
    """Compute ``(sha256_hex64, byte_size)`` of an existing regular file safely."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LocalModelError("local_model_store_untrusted", f"refusing symlink weights path {path}") from exc
        raise LocalModelError("local_model_config_invalid", f"cannot open file {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise LocalModelError("local_model_config_invalid", f"path must be a regular file: {path}")
        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                total += len(chunk)
        return hasher.hexdigest(), total
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


# ---------------------------------------------------------------------------
# Paths (registry, CAS blobs, staging, journals, runtime state, locks)
# ---------------------------------------------------------------------------


def local_models_path(csk_home: Path) -> Path:
    return csk_home / LOCAL_MODELS_FILENAME


def system_local_models_path() -> Path:
    override = os.environ.get(SYSTEM_LOCAL_MODELS_ENV)
    if override:
        return Path(override).expanduser()
    return config.system_config_path().parent / LOCAL_MODELS_FILENAME


def models_root_dir(csk_home: Path) -> Path:
    return csk_home / "models"


def cas_blobs_dir(csk_home: Path) -> Path:
    return models_root_dir(csk_home) / "blobs" / "sha256"


def cas_blob_path(csk_home: Path, sha256_hex: str) -> Path:
    norm = _normalize_sha256_hex(sha256_hex, field_name="sha256")
    return cas_blobs_dir(csk_home) / norm


def models_staging_dir(csk_home: Path) -> Path:
    return models_root_dir(csk_home) / "staging"


def models_journals_dir(csk_home: Path) -> Path:
    return models_root_dir(csk_home) / "journals"


def shared_state_dir(csk_home: Path) -> Path:
    return csk_home / "state" / "local-models" / "shared"


def shared_state_path(csk_home: Path, model_id: str) -> Path:
    valid = _validate_model_id(model_id)
    return shared_state_dir(csk_home) / f"{valid}.json"


def sessions_state_dir(csk_home: Path) -> Path:
    return csk_home / "state" / "local-models" / "sessions"


def session_state_path(csk_home: Path, session_id: str) -> Path:
    if not identifiers.is_valid_identifier(session_id):
        raise LocalModelError("local_model_config_invalid", f"invalid session_id {session_id!r}")
    return sessions_state_dir(csk_home) / f"{session_id}.json"


def local_model_lock_path(csk_home: Path, lock_name: str) -> Path:
    if lock_name != "_registry":
        _validate_model_id(lock_name)
    return csk_home / "locks" / "local-models" / f"{lock_name}.lock"


# ---------------------------------------------------------------------------
# Orthogonal Cross-Process Lock (locks/local-models/<id>.lock)
# ---------------------------------------------------------------------------


class LocalModelLock:
    """Orthogonal cross-process file lock at ``locks/local-models/<id>.lock``.

    - Opened with ``O_NOFOLLOW | O_CLOEXEC`` and mode ``0600``.
    - Never unlinked (preserves stable inode across competing processes).
    - Bounded timeout (default 30s) raising ``local_model_lock_conflict``.
    """

    def __init__(
        self,
        csk_home: Path,
        lock_name: str,
        *,
        timeout_seconds: float = DEFAULT_LOCAL_MODEL_LOCK_TIMEOUT_SECONDS,
    ) -> None:
        self.csk_home = csk_home
        self.lock_name = lock_name
        self.path = local_model_lock_path(csk_home, lock_name)
        self.timeout_seconds = timeout_seconds
        self._fd: int | None = None

    def acquire(self) -> None:
        if self._fd is not None:
            raise LocalModelError("local_model_lock_conflict", f"lock already held for {self.lock_name!r}")
        locks_root = self.csk_home / "locks"
        lm_locks_dir = locks_root / "local-models"
        try:
            _ensure_private_dir(locks_root, create=True, strict_0700=False)
            _ensure_private_dir(lm_locks_dir, create=True, strict_0700=True)
        except Exception as exc:
            raise LocalModelError("local_model_custody_mismatch", str(exc)) from exc

        flags = os.O_RDWR | os.O_CREAT
        flags |= getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise LocalModelError(
                    "local_model_custody_mismatch",
                    f"local-model lock file must not be a symlink: {self.path}",
                ) from exc
            raise LocalModelError(
                "local_model_lock_conflict",
                f"cannot open local-model lock {self.path}: {exc}",
            ) from exc

        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise LocalModelError(
                    "local_model_custody_mismatch",
                    f"local-model lock is not a regular file: {self.path}",
                )
            if sys.platform != "win32" and os.name == "posix":
                if info.st_uid != os.geteuid():
                    raise LocalModelError(
                        "local_model_custody_mismatch",
                        f"local-model lock owner mismatch: {self.path}",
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
                    raise LocalModelError(
                        "local_model_lock_conflict",
                        f"timed out after {self.timeout_seconds:.1f}s waiting for local-model lock {self.lock_name!r}",
                    )
                time.sleep(min(remaining, random.uniform(0.005, 0.02)))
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

    def __enter__(self) -> LocalModelLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.release()


# ---------------------------------------------------------------------------
# Endpoint Validation (attached mode: strictly 127.0.0.1 / ::1 / UDS)
# ---------------------------------------------------------------------------


def _validate_uds_socket_path(raw_path: str) -> str:
    if (
        not raw_path
        or not raw_path.startswith("/")
        or raw_path == "/"
        or raw_path.endswith("/")
        or "\\" in raw_path
        or "%" in raw_path
        or "\x00" in raw_path
        or _has_control_or_newline(raw_path)
    ):
        raise LocalModelError("local_model_endpoint_invalid", f"invalid unix socket path {raw_path!r}")
    segments = raw_path.split("/")[1:]
    if any(seg in {"", ".", ".."} for seg in segments):
        raise LocalModelError("local_model_endpoint_invalid", f"invalid unix socket path {raw_path!r}")
    if len(raw_path.encode("utf-8")) > MAX_UDS_PATH_BYTES:
        raise LocalModelError(
            "local_model_endpoint_invalid",
            f"unix socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes",
        )
    return raw_path


def validate_attached_endpoint(raw_url: Any) -> tuple[str, Path | None]:
    """Validate an ``attached`` endpoint strictly as ``127.0.0.1``, ``::1``, or UDS.

    Accepts canonical bare POSIX UDS paths (``<= 96`` UTF-8 bytes, no ``..``
    traversal) as well as ``unix:///...`` and loopback ``http(s)://127.0.0.1:<port>``
    / ``http(s)://[::1]:<port>``. Returns ``(normalized_endpoint, uds_path_or_none)``.
    Refuses ALL non-loopback hosts, DNS names, embedded credentials, queries,
    fragments, oversized UDS paths, and control characters with
    ``local_model_endpoint_invalid``.
    """
    if not isinstance(raw_url, str) or not raw_url.strip() or len(raw_url) > 2048:
        raise LocalModelError("local_model_endpoint_invalid", "attached endpoint must be a non-empty string")
    url = raw_url.strip()
    if _has_control_or_newline(url):
        raise LocalModelError("local_model_endpoint_invalid", "attached endpoint must not contain control characters")

    if url.startswith("/"):
        clean_uds = _validate_uds_socket_path(url)
        return clean_uds, Path(clean_uds)

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None:
        raise LocalModelError("local_model_endpoint_invalid", "attached endpoint must not embed credentials")
    if parsed.query or parsed.fragment:
        raise LocalModelError("local_model_endpoint_invalid", "attached endpoint must not contain query or fragment")

    if scheme == "unix":
        if parsed.netloc not in {"", "localhost"}:
            raise LocalModelError("local_model_endpoint_invalid", "unix:// endpoint must reference a local path only")
        raw_path = urllib.parse.unquote(parsed.path)
        clean_uds = _validate_uds_socket_path(raw_path)
        return f"unix://{clean_uds}", Path(clean_uds)

    if scheme not in {"http", "https"}:
        raise LocalModelError(
            "local_model_endpoint_invalid",
            f"attached endpoint scheme must be http, https, or unix (got {scheme!r})",
        )
    host = parsed.hostname
    if not host:
        raise LocalModelError("local_model_endpoint_invalid", "attached endpoint requires an explicit loopback IP")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise LocalModelError(
            "local_model_endpoint_invalid",
            f"attached endpoint host {host!r} is forbidden; only literal 127.0.0.1, ::1, or unix:// UDS are permitted",
        ) from exc
    if addr not in {ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1")}:
        raise LocalModelError(
            "local_model_endpoint_invalid",
            f"attached endpoint IP {str(addr)!r} is non-loopback; only 127.0.0.1 or ::1 are permitted",
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise LocalModelError("local_model_endpoint_invalid", "attached endpoint has an invalid port") from exc
    if port is None or not (1 <= port <= 65535):
        raise LocalModelError("local_model_endpoint_invalid", "attached endpoint requires an explicit port (1..65535)")

    clean_path = parsed.path.rstrip("/")
    if "\\" in clean_path or "//" in clean_path or any(seg in {".", ".."} for seg in clean_path.split("/")):
        raise LocalModelError("local_model_endpoint_invalid", f"ambiguous path in attached endpoint {url!r}")
    authority = f"[{addr}]:{port}" if addr.version == 6 else f"{addr}:{port}"
    normalized = f"{scheme}://{authority}{clean_path}"
    return normalized, None


def _validate_extra_model_files(
    raw: Any,
    *,
    context: str,
    allow_none: bool = True,
) -> tuple[dict[str, Any], ...]:
    if raw is None:
        if not allow_none:
            raise LocalModelError("local_model_config_invalid", f"{context}.extra_model_files: null is not permitted")
        return ()
    if not isinstance(raw, list) or len(raw) > 64:
        raise LocalModelError("local_model_config_invalid", f"{context}.extra_model_files: must be a list (max 64)")
    seen_paths: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        ictx = f"{context}.extra_model_files[{idx}]"
        if not isinstance(item, Mapping):
            raise LocalModelError("local_model_config_invalid", f"{ictx}: must be an object")
        keys = set(item.keys())
        if keys != {"rel_path", "bytes", "sha256"}:
            raise LocalModelError(
                "local_model_config_invalid",
                f"{ictx}: must declare exact keys rel_path, bytes, sha256",
            )
        raw_rel = item["rel_path"]
        try:
            rel_path = model_fetchers.validate_rel_posix_path(raw_rel, code="model_manifest_invalid")
        except model_fetchers.ModelFetcherError as exc:
            raise LocalModelError("local_model_config_invalid", f"{ictx}.rel_path: {exc}") from exc
        if len(rel_path) > 512:
            raise LocalModelError("local_model_config_invalid", f"{ictx}.rel_path: exceeds 512 chars")
        if rel_path in seen_paths:
            raise LocalModelError(
                "local_model_config_invalid",
                f"{context}.extra_model_files: duplicate rel_path {rel_path!r}",
            )
        seen_paths.add(rel_path)
        raw_bytes = item["bytes"]
        if isinstance(raw_bytes, bool) or not isinstance(raw_bytes, int) or not (1 <= raw_bytes <= _MAX_UINT53):
            raise LocalModelError(
                "local_model_config_invalid",
                f"{ictx}.bytes: must be an integer between 1 and {_MAX_UINT53}",
            )
        raw_sha = item["sha256"]
        if not isinstance(raw_sha, str) or _V2_HEX64_LOWER_RE.fullmatch(raw_sha) is None:
            raise LocalModelError("local_model_config_invalid", f"{ictx}.sha256: must be lowercase 64-hex SHA-256")
        normalized.append({"rel_path": rel_path, "bytes": raw_bytes, "sha256": raw_sha})
    return tuple(normalized)


def _validate_readiness_probe(
    raw: Any,
    *,
    context: str,
    allow_none: bool = True,
) -> dict[str, Any] | None:
    if raw is None:
        if not allow_none:
            raise LocalModelError("local_model_config_invalid", f"{context}.readiness_probe: null is not permitted")
        return None
    if not isinstance(raw, Mapping):
        raise LocalModelError("local_model_config_invalid", f"{context}.readiness_probe: must be an object")
    if set(raw.keys()) != {"path", "timeout_seconds"}:
        raise LocalModelError(
            "local_model_config_invalid",
            f"{context}.readiness_probe: must declare exact keys path and timeout_seconds",
        )
    path = raw["path"]
    if (
        not isinstance(path, str)
        or not path
        or len(path) > 128
        or _has_control_or_newline(path)
        or _V2_READINESS_PATH_RE.fullmatch(path) is None
        or any(seg in {".", ".."} for seg in path.split("/")[1:])
    ):
        raise LocalModelError("local_model_config_invalid", f"{context}.readiness_probe.path: invalid probe path {path!r}")
    timeout = raw["timeout_seconds"]
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (1 <= timeout <= 600):
        raise LocalModelError(
            "local_model_config_invalid",
            f"{context}.readiness_probe.timeout_seconds: must be an integer between 1 and 600",
        )
    return {"path": path, "timeout_seconds": timeout}


def _validate_v2_extension_value(value: Any, *, context: str, depth: int = 0) -> None:
    if depth > 16:
        raise LocalModelError("local_model_config_invalid", f"{context}: extension exceeds max nesting depth")
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if not (0 <= value <= _MAX_UINT53):
            raise LocalModelError("local_model_config_invalid", f"{context}: integer out of safe uint53 range")
        return
    if isinstance(value, str):
        if len(value) > 4096 or _has_control_or_newline(value):
            raise LocalModelError("local_model_config_invalid", f"{context}: invalid extension string")
        return
    if isinstance(value, list):
        if len(value) > 64:
            raise LocalModelError("local_model_config_invalid", f"{context}: extension array exceeds 64 items")
        for item in value:
            _validate_v2_extension_value(item, context=context, depth=depth + 1)
        return
    if isinstance(value, Mapping):
        if len(value) > 32:
            raise LocalModelError("local_model_config_invalid", f"{context}: extension object exceeds 32 keys")
        for k, v in value.items():
            if not isinstance(k, str) or _has_control_or_newline(k):
                raise LocalModelError("local_model_config_invalid", f"{context}: invalid extension key")
            _validate_v2_extension_value(v, context=f"{context}.{k}", depth=depth + 1)
        return
    raise LocalModelError("local_model_config_invalid", f"{context}: unsupported extension value type")


def _validate_v2_extensions(
    raw: Any,
    *,
    context: str,
    allow_none: bool = True,
) -> None:
    if raw is None:
        if not allow_none:
            raise LocalModelError("local_model_config_invalid", f"{context}.extensions: null is not permitted")
        return
    if not isinstance(raw, Mapping):
        raise LocalModelError("local_model_config_invalid", f"{context}.extensions: must be an object")
    unknown = sorted(set(raw.keys()) - {"critical", "non_critical"})
    if unknown:
        raise LocalModelError("local_model_config_invalid", f"{context}.extensions: unsupported field(s): {', '.join(unknown)}")
    if "critical" in raw:
        critical = raw["critical"]
        if not isinstance(critical, Mapping):
            raise LocalModelError("local_model_config_invalid", f"{context}.extensions.critical: must be an object")
        if critical:
            raise LocalModelError(
                "local_model_config_invalid",
                f"{context}.extensions.critical: unsupported critical extension(s): {', '.join(sorted(map(str, critical.keys())))}",
            )
    if "non_critical" in raw:
        non_critical = raw["non_critical"]
        if not isinstance(non_critical, Mapping) or len(non_critical) > 32:
            raise LocalModelError("local_model_config_invalid", f"{context}.extensions.non_critical: must be an object (max 32)")
        for ek, ev in non_critical.items():
            if not isinstance(ek, str) or len(ek) > 256 or _V2_EXTENSION_KEY_RE.fullmatch(ek) is None:
                raise LocalModelError("local_model_config_invalid", f"{context}.extensions.non_critical: invalid key {ek!r}")
            if not isinstance(ev, Mapping) or len(ev) > 32:
                raise LocalModelError("local_model_config_invalid", f"{context}.extensions.non_critical.{ek}: must be an object")
            _validate_v2_extension_value(ev, context=f"{context}.extensions.non_critical.{ek}")


def _validate_v2_runtime_params(
    raw: Any,
    *,
    context: str,
    allow_none: bool = True,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    if raw is None:
        if not allow_none:
            raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params: null is not permitted")
        return {}, ()
    if not isinstance(raw, Mapping):
        raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params: must be an object")
    for k, v in raw.items():
        if not isinstance(k, str):
            raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params: keys must be strings")
        if v is None:
            raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params.{k}: null is not permitted")
    unknown = sorted(set(raw.keys()) - _V2_RUNTIME_PARAM_KEYS)
    if unknown:
        raise LocalModelError(
            "local_model_config_invalid",
            f"{context}.runtime_params: unsupported field(s): {', '.join(unknown)}",
        )
    extra_args: list[str] = []
    if "operator_extra_args" in raw:
        raw_extra = raw["operator_extra_args"]
        if not isinstance(raw_extra, list) or len(raw_extra) > 32:
            raise LocalModelError(
                "local_model_config_invalid",
                f"{context}.runtime_params.operator_extra_args: must be a list (max 32)",
            )
        for item in raw_extra:
            if not isinstance(item, str) or not (1 <= len(item) <= 128) or _has_control_or_newline(item):
                raise LocalModelError(
                    "local_model_config_invalid",
                    f"{context}.runtime_params.operator_extra_args: invalid argument entry",
                )
            extra_args.append(item)

    preset_raw: dict[str, Any] = {k: v for k, v in raw.items() if k != "operator_extra_args"}
    if "ctx_size" in preset_raw:
        cs = preset_raw["ctx_size"]
        if isinstance(cs, bool) or not isinstance(cs, int) or not (256 <= cs <= 1_048_576):
            raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params.ctx_size: out of range [256, 1048576]")
    if "gpu_layers" in preset_raw:
        gl = preset_raw["gpu_layers"]
        if isinstance(gl, bool) or not isinstance(gl, int) or not (0 <= gl <= 999):
            raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params.gpu_layers: out of range [0, 999]")
    for ck in ("cache_type_k", "cache_type_v"):
        if ck in preset_raw and (not isinstance(preset_raw[ck], str) or preset_raw[ck] not in _V2_CACHE_TYPES):
            raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params.{ck}: unsupported cache type")
    if "reasoning_format" in preset_raw and (
        not isinstance(preset_raw["reasoning_format"], str) or preset_raw["reasoning_format"] not in _V2_REASONING_FORMATS
    ):
        raise LocalModelError("local_model_config_invalid", f"{context}.runtime_params.reasoning_format: unsupported format")

    if preset_raw:
        try:
            validated_runtime = model_engines.parse_launch_preset(
                preset_raw,
                context=f"{context}.runtime_params",
            ).to_dict()
        except model_engines.ModelEngineError as exc:
            raise LocalModelError("local_model_config_invalid", str(exc)) from exc
    else:
        validated_runtime = {}
    return validated_runtime, tuple(extra_args)


# ---------------------------------------------------------------------------
# LocalModelProfile Dataclass & Atomic Registry Store
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LocalModelProfile:
    """Registered local model profile stored in ``~/.cocoaskills/local-models.json``."""

    id: str
    engine: str
    lifecycle: LifecycleMode = "managed_shared"
    weights_path: str | None = None
    weights_sha256: str | None = None
    bundle_sha256: str | None = None
    blob_digests: tuple[str, ...] = ()
    executable: str | None = None
    executable_closure_sha256: str | None = None
    runtime_params: dict[str, Any] = field(default_factory=dict)
    operator_extra_args: tuple[str, ...] = ()
    dialects: tuple[str, ...] = DEFAULT_DIALECTS
    dialect_prefixes: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_DIALECT_PREFIXES))
    served_model_id: str | None = None
    attached_endpoint: str | None = None
    admin_pinned: bool = False
    source_catalog: str | None = None
    source_model: str | None = None
    quant: str | None = None
    preset: str | None = None
    operator_acknowledged: bool = False
    source_layer: Literal["user", "system"] = "user"
    extra_model_files: tuple[dict[str, Any], ...] = ()
    readiness_probe: dict[str, Any] | None = None
    idle_shutdown_seconds: int | None = None
    no_cloud_fallback: bool = True

    def __post_init__(self) -> None:
        _validate_model_id(self.id)
        if self.engine not in SUPPORTED_ENGINES:
            raise LocalModelError("local_model_config_invalid", f"unsupported engine {self.engine!r}")
        if self.lifecycle not in SUPPORTED_LIFECYCLES:
            raise LocalModelError("local_model_config_invalid", f"unsupported lifecycle {self.lifecycle!r}")
        if not self.dialects:
            raise LocalModelError("local_model_config_invalid", "dialects must be non-empty")
        for dialect in self.dialects:
            if dialect not in SUPPORTED_DIALECTS:
                raise LocalModelError("local_model_config_invalid", f"unsupported dialect {dialect!r}")
        if self.weights_sha256 is not None:
            _normalize_sha256_hex(self.weights_sha256, field_name="weights_sha256")
        if self.bundle_sha256 is not None:
            object.__setattr__(
                self,
                "bundle_sha256",
                _normalize_bundle_sha256(self.bundle_sha256, field_name="bundle_sha256"),
            )
        for digest in self.blob_digests:
            _normalize_sha256_hex(digest, field_name="blob_digests")
        if self.executable_closure_sha256 is not None:
            _normalize_sha256_hex(self.executable_closure_sha256, field_name="executable_closure_sha256")
        if self.lifecycle == "attached":
            if not self.attached_endpoint:
                raise LocalModelError("local_model_config_invalid", "attached lifecycle requires attached_endpoint")
            validate_attached_endpoint(self.attached_endpoint)
        else:
            if not self.weights_path or not self.executable:
                raise LocalModelError(
                    "local_model_config_invalid",
                    f"{self.lifecycle} lifecycle requires weights_path and executable",
                )
        for arg in self.operator_extra_args:
            if not isinstance(arg, str) or not arg or _has_control_or_newline(arg):
                raise LocalModelError("local_model_config_invalid", "operator_extra_args must be clean strings")

    @property
    def effective_served_model_id(self) -> str:
        return self.served_model_id or self.id

    def all_referenced_digests(self) -> set[str]:
        digests: set[str] = set()
        if self.weights_sha256:
            digests.add(_normalize_sha256_hex(self.weights_sha256, field_name="weights_sha256"))
        if self.bundle_sha256:
            digests.add(_normalize_sha256_hex(self.bundle_sha256, field_name="bundle_sha256"))
        for item in self.blob_digests:
            digests.add(_normalize_sha256_hex(item, field_name="blob_digests"))
        for extra_file in self.extra_model_files:
            sha = extra_file.get("sha256")
            if isinstance(sha, str):
                digests.add(_normalize_sha256_hex(sha, field_name="extra_model_files"))
        return digests

    def to_dict(self, *, include_source_layer: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "engine": self.engine,
            "lifecycle": self.lifecycle,
            "weights_path": self.weights_path,
            "weights_sha256": self.weights_sha256,
            "bundle_sha256": self.bundle_sha256,
            "blob_digests": list(self.blob_digests),
            "executable": self.executable,
            "executable_closure_sha256": self.executable_closure_sha256,
            "runtime_params": dict(self.runtime_params),
            "operator_extra_args": list(self.operator_extra_args),
            "dialects": list(self.dialects),
            "dialect_prefixes": dict(self.dialect_prefixes),
            "served_model_id": self.served_model_id,
            "attached_endpoint": self.attached_endpoint,
            "admin_pinned": self.admin_pinned,
            "source_catalog": self.source_catalog,
            "source_model": self.source_model,
            "quant": self.quant,
            "preset": self.preset,
            "operator_acknowledged": self.operator_acknowledged,
        }
        if self.extra_model_files:
            out["extra_model_files"] = [dict(item) for item in self.extra_model_files]
        if self.readiness_probe is not None:
            out["readiness_probe"] = dict(self.readiness_probe)
        if self.idle_shutdown_seconds is not None:
            out["idle_shutdown_seconds"] = self.idle_shutdown_seconds
        if not self.no_cloud_fallback:
            out["no_cloud_fallback"] = False
        if include_source_layer:
            out["source_layer"] = self.source_layer
        return out

    @classmethod
    def _from_v2_wire_dict(
        cls,
        valid_id: str,
        raw: Mapping[str, Any],
        *,
        source_layer: Literal["user", "system"],
    ) -> LocalModelProfile:
        unknown_keys = sorted(set(raw.keys()) - _LOCAL_MODEL_PROFILE_V2_KEYS)
        if unknown_keys:
            raise LocalModelError(
                "local_model_config_invalid",
                f"profile {valid_id!r}: unsupported field(s): {', '.join(unknown_keys)}",
            )
        if raw.get("type") != LOCAL_MODEL_PROFILE_V2_TYPE:
            raise LocalModelError(
                "local_model_config_invalid",
                f"profile {valid_id!r}: type must be {LOCAL_MODEL_PROFILE_V2_TYPE!r}",
            )
        sv = raw.get("schema_version")
        if not isinstance(sv, int) or isinstance(sv, bool) or sv != 2:
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: schema_version must be integer 2")
        declared_id = raw.get("model_profile_id")
        if not isinstance(declared_id, str) or _validate_model_id(declared_id) != valid_id:
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: model_profile_id mismatch")
        if raw.get("driver") != LOCAL_MODEL_PROFILE_V2_DRIVER:
            raise LocalModelError(
                "local_model_config_invalid",
                f"profile {valid_id!r}: driver must be {LOCAL_MODEL_PROFILE_V2_DRIVER!r}",
            )
        engine = raw.get("engine")
        if not isinstance(engine, str) or engine not in SUPPORTED_ENGINES:
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: invalid engine {engine!r}")
        lifecycle_raw = raw.get("lifecycle_mode")
        if not isinstance(lifecycle_raw, str) or lifecycle_raw not in SUPPORTED_LIFECYCLES:
            raise LocalModelError(
                "local_model_config_invalid",
                f"profile {valid_id!r}: invalid lifecycle_mode {lifecycle_raw!r}",
            )
        lifecycle: LifecycleMode = lifecycle_raw  # type: ignore[assignment]

        served_model_id = raw.get("served_model_id")
        if (
            not isinstance(served_model_id, str)
            or _has_control_or_newline(served_model_id)
            or _V2_SERVED_MODEL_ID_RE.fullmatch(served_model_id) is None
        ):
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: invalid served_model_id")

        raw_dialects = raw.get("dialects")
        if (
            not isinstance(raw_dialects, list)
            or not (1 <= len(raw_dialects) <= 8)
            or not all(isinstance(d, str) and d in _V2_DIALECTS for d in raw_dialects)
            or len(set(raw_dialects)) != len(raw_dialects)
        ):
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: invalid dialects")
        dialects = tuple(raw_dialects)

        no_cloud = raw.get("no_cloud_fallback")
        if not isinstance(no_cloud, bool):
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: no_cloud_fallback must be boolean")

        def _nullable_str(key: str, *, max_len: int) -> str | None:
            v = raw.get(key)
            if v is None:
                return None
            if not isinstance(v, str) or not (1 <= len(v) <= max_len) or _has_control_or_newline(v):
                raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}.{key}: invalid string")
            return v

        def _nullable_hex64(key: str) -> str | None:
            v = raw.get(key)
            if v is None:
                return None
            if not isinstance(v, str) or _V2_HEX64_LOWER_RE.fullmatch(v) is None:
                raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}.{key}: must be lowercase 64-hex SHA-256")
            return v

        executable = _nullable_str("executable", max_len=1024)
        executable_closure_sha = _nullable_hex64("executable_closure_sha256")
        weights_path = _nullable_str("weights_path", max_len=1024)
        weights_sha = _nullable_hex64("weights_sha256")
        raw_attached = _nullable_str("attached_endpoint", max_len=512)
        attached_endpoint: str | None = None
        if raw_attached is not None:
            attached_endpoint, _ = validate_attached_endpoint(raw_attached)

        if lifecycle == "attached":
            if attached_endpoint is None:
                raise LocalModelError(
                    "local_model_config_invalid",
                    f"profile {valid_id!r}: attached lifecycle_mode requires attached_endpoint",
                )
        else:
            if executable is None or weights_path is None or weights_sha is None:
                raise LocalModelError(
                    "local_model_config_invalid",
                    f"profile {valid_id!r}: {lifecycle} lifecycle_mode requires executable, weights_path, and weights_sha256",
                )

        extra_model_files = (
            _validate_extra_model_files(raw["extra_model_files"], context=valid_id, allow_none=False)
            if "extra_model_files" in raw
            else ()
        )
        blob_digests = tuple(dict.fromkeys(item["sha256"] for item in extra_model_files))
        readiness_probe = (
            _validate_readiness_probe(raw["readiness_probe"], context=valid_id, allow_none=False)
            if "readiness_probe" in raw
            else None
        )

        idle_shutdown_seconds: int | None = None
        if "idle_shutdown_seconds" in raw:
            idle_raw = raw["idle_shutdown_seconds"]
            if isinstance(idle_raw, bool) or not isinstance(idle_raw, int) or not (1 <= idle_raw <= 86400):
                raise LocalModelError(
                    "local_model_config_invalid",
                    f"profile {valid_id!r}.idle_shutdown_seconds: must be an integer between 1 and 86400",
                )
            idle_shutdown_seconds = idle_raw

        validated_runtime, extra_args = (
            _validate_v2_runtime_params(raw["runtime_params"], context=valid_id, allow_none=False)
            if "runtime_params" in raw
            else ({}, ())
        )
        if "extensions" in raw:
            _validate_v2_extensions(raw["extensions"], context=valid_id, allow_none=False)

        admin_pinned = source_layer == "system"
        return cls(
            id=valid_id,
            engine=engine,
            lifecycle=lifecycle,
            weights_path=weights_path,
            weights_sha256=weights_sha,
            blob_digests=blob_digests,
            executable=executable,
            executable_closure_sha256=executable_closure_sha,
            runtime_params=validated_runtime,
            operator_extra_args=extra_args,
            dialects=dialects,
            dialect_prefixes=dict(DEFAULT_DIALECT_PREFIXES),
            served_model_id=served_model_id,
            attached_endpoint=attached_endpoint,
            admin_pinned=admin_pinned,
            operator_acknowledged=admin_pinned,
            source_layer=source_layer,
            extra_model_files=extra_model_files,
            readiness_probe=readiness_probe,
            idle_shutdown_seconds=idle_shutdown_seconds,
            no_cloud_fallback=no_cloud,
        )

    @classmethod
    def from_dict(
        cls,
        model_id: str,
        raw: Any,
        *,
        source_layer: Literal["user", "system"] = "user",
    ) -> LocalModelProfile:
        valid_id = _validate_model_id(model_id)
        if not isinstance(raw, Mapping):
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r} must be a JSON object")
        for raw_key in raw.keys():
            if not isinstance(raw_key, str):
                raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: keys must be strings")
        if any(k in raw for k in _LOCAL_MODEL_PROFILE_V2_TRIGGER_KEYS):
            return cls._from_v2_wire_dict(valid_id, raw, source_layer=source_layer)
        unknown_keys = sorted(set(raw.keys()) - _LOCAL_MODEL_PROFILE_KEYS)
        if unknown_keys:
            raise LocalModelError(
                "local_model_config_invalid",
                f"profile {valid_id!r}: unsupported field(s): {', '.join(unknown_keys)}",
            )
        declared_id = raw.get("id")
        if declared_id is not None and declared_id != valid_id:
            raise LocalModelError("local_model_config_invalid", f"profile id mismatch for {valid_id!r}")

        engine = raw.get("engine")
        if not isinstance(engine, str) or engine not in SUPPORTED_ENGINES:
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: invalid engine {engine!r}")
        lifecycle_raw = raw.get("lifecycle", "managed_shared")
        if not isinstance(lifecycle_raw, str) or lifecycle_raw not in SUPPORTED_LIFECYCLES:
            raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}: invalid lifecycle {lifecycle_raw!r}")
        lifecycle: LifecycleMode = lifecycle_raw  # type: ignore[assignment]

        def _opt_str(key: str) -> str | None:
            v = raw.get(key)
            if v is None:
                return None
            if not isinstance(v, str) or not v or len(v) > 4096 or _has_control_or_newline(v):
                raise LocalModelError("local_model_config_invalid", f"profile {valid_id!r}.{key}: invalid string")
            return v

        def _opt_aliased_str(primary: str, alias: str) -> str | None:
            p_val = _opt_str(primary)
            a_val = _opt_str(alias)
            if p_val is not None and a_val is not None and p_val != a_val:
                raise LocalModelError(
                    "local_model_config_invalid",
                    f"profile {valid_id!r}: conflicting {primary} and {alias} values",
                )
            return p_val if p_val is not None else a_val

        weights_sha = _opt_str("weights_sha256")
        if weights_sha is not None:
            weights_sha = _normalize_sha256_hex(weights_sha, field_name=f"{valid_id}.weights_sha256")
        bundle_sha = _opt_str("bundle_sha256")
        if bundle_sha is not None:
            bundle_sha = _normalize_bundle_sha256(bundle_sha, field_name=f"{valid_id}.bundle_sha256")
        closure_sha = _opt_str("executable_closure_sha256")
        if closure_sha is not None:
            closure_sha = _normalize_sha256_hex(closure_sha, field_name=f"{valid_id}.executable_closure_sha256")

        raw_blobs = raw.get("blob_digests", [])
        if not isinstance(raw_blobs, list):
            raise LocalModelError("local_model_config_invalid", f"{valid_id}.blob_digests must be a list")
        blob_digests = tuple(
            dict.fromkeys(_normalize_sha256_hex(item, field_name=f"{valid_id}.blob_digests") for item in raw_blobs)
        )

        rp_primary = raw.get("runtime_params")
        rp_alias = raw.get("launch_params")
        if rp_primary is not None and not isinstance(rp_primary, Mapping):
            raise LocalModelError("local_model_config_invalid", f"{valid_id}.runtime_params must be an object")
        if rp_alias is not None and not isinstance(rp_alias, Mapping):
            raise LocalModelError("local_model_config_invalid", f"{valid_id}.launch_params must be an object")
        if rp_primary is not None and rp_alias is not None and dict(rp_primary) != dict(rp_alias):
            raise LocalModelError(
                "local_model_config_invalid",
                f"profile {valid_id!r}: conflicting runtime_params and launch_params values",
            )
        raw_runtime_map: Mapping[str, Any] = rp_primary if rp_primary is not None else (rp_alias if rp_alias is not None else {})
        if raw_runtime_map:
            for rp_k, rp_v in raw_runtime_map.items():
                if rp_v is None:
                    raise LocalModelError(
                        "local_model_config_invalid",
                        f"{valid_id}.runtime_params.{rp_k}: null is not permitted",
                    )
            try:
                validated_runtime = model_engines.parse_launch_preset(
                    raw_runtime_map,
                    context=f"{valid_id}.runtime_params",
                ).to_dict()
            except model_engines.ModelEngineError as exc:
                raise LocalModelError("local_model_config_invalid", str(exc)) from exc
        else:
            validated_runtime = {}

        ex_primary = raw.get("operator_extra_args")
        ex_alias = raw.get("extra_args")
        for ex_key, ex_val in (("operator_extra_args", ex_primary), ("extra_args", ex_alias)):
            if ex_val is not None and (
                not isinstance(ex_val, list)
                or not all(isinstance(item, str) and item and not _has_control_or_newline(item) for item in ex_val)
            ):
                raise LocalModelError("local_model_config_invalid", f"{valid_id}.{ex_key} must be a string list")
        if ex_primary is not None and ex_alias is not None and list(ex_primary) != list(ex_alias):
            raise LocalModelError(
                "local_model_config_invalid",
                f"profile {valid_id!r}: conflicting operator_extra_args and extra_args values",
            )
        raw_extra: list[str] = list(ex_primary if ex_primary is not None else (ex_alias if ex_alias is not None else ()))

        raw_dialects = raw.get("dialects")
        if raw_dialects is None:
            dialects = DEFAULT_DIALECTS
        else:
            if not isinstance(raw_dialects, list) or not raw_dialects or not all(
                isinstance(d, str) and d in SUPPORTED_DIALECTS for d in raw_dialects
            ):
                raise LocalModelError("local_model_config_invalid", f"{valid_id}.dialects must be valid dialect names")
            dialects = tuple(dict.fromkeys(raw_dialects))

        raw_prefixes = raw.get("dialect_prefixes")
        if raw_prefixes is None:
            dialect_prefixes = dict(DEFAULT_DIALECT_PREFIXES)
        else:
            if not isinstance(raw_prefixes, Mapping):
                raise LocalModelError("local_model_config_invalid", f"{valid_id}.dialect_prefixes must be an object")
            dialect_prefixes = {}
            for dk, dv in raw_prefixes.items():
                if (
                    not isinstance(dk, str)
                    or dk not in SUPPORTED_DIALECTS
                    or not isinstance(dv, str)
                    or _has_control_or_newline(dv)
                ):
                    raise LocalModelError("local_model_config_invalid", f"{valid_id}.dialect_prefixes invalid entry")
                dialect_prefixes[dk] = dv

        attached_endpoint = _opt_aliased_str("attached_endpoint", "endpoint")
        if attached_endpoint is not None:
            attached_endpoint, _ = validate_attached_endpoint(attached_endpoint)

        raw_admin_pinned = raw.get("admin_pinned")
        if raw_admin_pinned is not None and not isinstance(raw_admin_pinned, bool):
            raise LocalModelError("local_model_config_invalid", f"{valid_id}.admin_pinned must be boolean")
        # SECURITY INVARIANT: user-layer local-models.json can NEVER grant admin_pinned=True.
        # Only custody-verified System Policy local-models.json sets admin_pinned=True.
        admin_pinned = source_layer == "system"
        op_ack_raw = raw.get("operator_acknowledged", False)
        if not isinstance(op_ack_raw, bool):
            raise LocalModelError("local_model_config_invalid", f"{valid_id}.operator_acknowledged must be boolean")

        extra_model_files = (
            _validate_extra_model_files(raw["extra_model_files"], context=valid_id, allow_none=False)
            if "extra_model_files" in raw
            else ()
        )
        readiness_probe = (
            _validate_readiness_probe(raw["readiness_probe"], context=valid_id, allow_none=False)
            if "readiness_probe" in raw
            else None
        )
        idle_shutdown_seconds: int | None = None
        if "idle_shutdown_seconds" in raw:
            idle_raw = raw["idle_shutdown_seconds"]
            if isinstance(idle_raw, bool) or not isinstance(idle_raw, int) or not (1 <= idle_raw <= 86400):
                raise LocalModelError(
                    "local_model_config_invalid",
                    f"{valid_id}.idle_shutdown_seconds: must be an integer between 1 and 86400",
                )
            idle_shutdown_seconds = idle_raw
        no_cloud_raw = raw.get("no_cloud_fallback", True)
        if not isinstance(no_cloud_raw, bool):
            raise LocalModelError("local_model_config_invalid", f"{valid_id}.no_cloud_fallback must be boolean")

        return cls(
            id=valid_id,
            engine=engine,
            lifecycle=lifecycle,
            weights_path=_opt_str("weights_path"),
            weights_sha256=weights_sha,
            bundle_sha256=bundle_sha,
            blob_digests=blob_digests,
            executable=_opt_str("executable"),
            executable_closure_sha256=closure_sha,
            runtime_params=validated_runtime,
            operator_extra_args=tuple(raw_extra),
            dialects=dialects,
            dialect_prefixes=dialect_prefixes,
            served_model_id=_opt_aliased_str("served_model_id", "model_id"),
            attached_endpoint=attached_endpoint,
            admin_pinned=admin_pinned,
            source_catalog=_opt_str("source_catalog"),
            source_model=_opt_str("source_model"),
            quant=_opt_aliased_str("quant", "quantization"),
            preset=_opt_aliased_str("preset", "launch_preset"),
            operator_acknowledged=op_ack_raw or admin_pinned,
            source_layer=source_layer,
            extra_model_files=extra_model_files,
            readiness_probe=readiness_probe,
            idle_shutdown_seconds=idle_shutdown_seconds,
            no_cloud_fallback=no_cloud_raw,
        )


def _parse_registry_bytes(
    raw_bytes: bytes,
    *,
    source_layer: Literal["user", "system"],
) -> dict[str, LocalModelProfile]:
    try:
        doc = protocol_json.loads(raw_bytes)
    except protocol_json.ProtocolJSONError as exc:
        raise LocalModelError("local_model_store_untrusted", f"corrupt local-models.json: {exc}") from exc
    if not isinstance(doc, dict):
        raise LocalModelError("local_model_store_untrusted", "local-models.json must be a JSON object")
    unknown_top = sorted(set(doc.keys()) - {"schema_version", "models"})
    if unknown_top:
        raise LocalModelError(
            "local_model_store_untrusted",
            f"local-models.json contains unsupported top-level field(s): {', '.join(unknown_top)}",
        )
    sv = doc.get("schema_version")
    if not isinstance(sv, int) or isinstance(sv, bool) or sv != LOCAL_MODELS_SCHEMA_VERSION:
        raise LocalModelError(
            "local_model_store_untrusted",
            f"unsupported local-models.json schema_version {sv!r}",
        )
    raw_models = doc.get("models", {})
    if not isinstance(raw_models, dict):
        raise LocalModelError("local_model_store_untrusted", "local-models.json#models must be an object")
    out: dict[str, LocalModelProfile] = {}
    for mid, raw_prof in raw_models.items():
        prof = LocalModelProfile.from_dict(mid, raw_prof, source_layer=source_layer)
        out[prof.id] = prof
    return out


def load_system_local_models() -> dict[str, LocalModelProfile]:
    """Load optional custody-verified System Policy admin-pinned local models."""
    sys_path = system_local_models_path()
    if os.environ.get(SYSTEM_LOCAL_MODELS_ENV) and config._default_system_config_installed() and not config.is_system_config_test_mode():
        raise LocalModelError(
            "policy_widening_forbidden",
            "CSK_SYSTEM_LOCAL_MODELS override is refused while system policy is installed",
        )
    try:
        raw_bytes = config.read_system_config_bytes(sys_path)
    except FileNotFoundError:
        return {}
    except config.ConfigError as exc:
        raise LocalModelError("policy_widening_forbidden", str(exc)) from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LocalModelError("policy_widening_forbidden", f"system local-models must not be a symlink: {sys_path}") from exc
        raise LocalModelError("local_model_store_untrusted", f"cannot read system local-models: {exc}") from exc
    if len(raw_bytes) > _MAX_REGISTRY_BYTES:
        raise LocalModelError("local_model_store_untrusted", f"system local-models exceeds size limit: {sys_path}")
    return _parse_registry_bytes(raw_bytes, source_layer="system")


def load_user_local_models(csk_home: Path) -> dict[str, LocalModelProfile]:
    """Load user-layer ``~/.cocoaskills/local-models.json`` strictly offline."""
    path = local_models_path(csk_home)
    try:
        raw_bytes = _read_private_regular_bytes(path, max_bytes=_MAX_REGISTRY_BYTES)
    except FileNotFoundError:
        return {}
    return _parse_registry_bytes(raw_bytes, source_layer="user")


def load_local_models(csk_home: Path) -> dict[str, LocalModelProfile]:
    """Load effective local models (system admin-pinned profiles override user layer)."""
    system_models = load_system_local_models()
    user_models = load_user_local_models(csk_home)
    merged = dict(user_models)
    merged.update(system_models)
    return merged


def save_user_local_models(
    csk_home: Path,
    profiles: Mapping[str, LocalModelProfile],
) -> None:
    """Atomically persist user-layer profiles to ``0600`` ``local-models.json``."""
    serialized_models: dict[str, Any] = {}
    for mid in sorted(profiles.keys()):
        prof = profiles[mid]
        if prof.source_layer == "system":
            continue
        entry = prof.to_dict(include_source_layer=False)
        entry["admin_pinned"] = False
        serialized_models[mid] = entry
    payload = (
        json.dumps(
            {
                "schema_version": LOCAL_MODELS_SCHEMA_VERSION,
                "models": serialized_models,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    _atomic_write_0600(local_models_path(csk_home), payload)


def get_local_model_profile(csk_home: Path, model_id: str) -> LocalModelProfile:
    """Lookup one registered local model profile or raise ``local_model_unknown``."""
    valid_id = _validate_model_id(model_id, code="local_model_unknown")
    profiles = load_local_models(csk_home)
    profile = profiles.get(valid_id)
    if profile is None:
        raise LocalModelError("local_model_unknown", f"unknown local model {valid_id!r}")
    return profile


def has_configured_local_models_offline(csk_home: Path, cfg: config.GlobalConfig | None = None) -> bool:
    """Strictly read-only probe for whether local models are configured on this machine."""
    if os.path.lexists(local_models_path(csk_home)):
        return True
    try:
        if os.path.lexists(system_local_models_path()):
            return True
    except OSError:
        return True
    if cfg is not None:
        for proj in cfg.projects.values():
            if isinstance(proj.backend, str) and proj.backend.startswith("local:"):
                return True
    return False


# ---------------------------------------------------------------------------
# Policy Boundary Enforcement
# ---------------------------------------------------------------------------


def _read_live_system_network() -> tuple[dict[str, Any], set[str]]:
    sys_path = config.system_config_path()
    try:
        config.verify_system_config_custody(sys_path)
        sys_doc = config._read_config_object(sys_path, "system")
    except config.ConfigError as exc:
        raise LocalModelError("policy_widening_forbidden", str(exc)) from exc
    if sys_doc is None:
        return {}, set()
    sys_net = sys_doc.get("network")
    locks_raw = sys_doc.get("locked", [])
    locks = set(locks_raw) if isinstance(locks_raw, list) else set()
    return (dict(sys_net) if isinstance(sys_net, dict) else {}), locks


def _has_locked_system_gateway_policy(
    live_sys_net: Mapping[str, Any],
    live_sys_locks: Collection[str],
) -> bool:
    """Return True iff live System Policy locks a gateway route or gateway target."""
    route_locked = "network.route" in live_sys_locks and live_sys_net.get("route") in {"gateway", "proxy"}
    raw_gw = live_sys_net.get("gateway")
    gateway_locked = (
        "network.gateway" in live_sys_locks
        and isinstance(raw_gw, str)
        and bool(raw_gw.strip())
        and raw_gw.strip() != "direct"
    )
    return bool(route_locked or gateway_locked)


def effective_allow_local_models(
    cfg: config.GlobalConfig,
    *,
    sys_net: Mapping[str, Any] | None = None,
    sys_locks: Collection[str] | None = None,
) -> bool:
    """Compute effective ``network.allow_local_models`` enforcing ``sensitive_egress`` and locked gateway policy.

    - Whenever ``network.sensitive_egress == True`` OR live System Policy locks
      ``network.route = "gateway"`` / ``network.gateway``, effective ``allow_local_models``
      is ``False`` UNLESS live System Policy explicitly sets
      ``network.allow_local_models = True``.
    - If ``network.allow_local_models == False`` (in user or system config), returns ``False``.
    - Otherwise returns ``True`` by default in ``standard``/``permissive``.
    """
    if sys_net is None or sys_locks is None:
        live_sys_net, live_sys_locks = _read_live_system_network()
    else:
        live_sys_net, live_sys_locks = dict(sys_net), set(sys_locks)

    if live_sys_net.get("allow_local_models") is False:
        return False
    if cfg.network.allow_local_models is False:
        return False

    sensitive = bool(cfg.network.sensitive_egress or live_sys_net.get("sensitive_egress") is True)
    gateway_locked = _has_locked_system_gateway_policy(live_sys_net, live_sys_locks)
    if sensitive or gateway_locked:
        return live_sys_net.get("allow_local_models") is True

    return True


def enforce_local_models_enabled(
    cfg: config.GlobalConfig,
    *,
    sys_net: Mapping[str, Any] | None = None,
    sys_locks: Collection[str] | None = None,
) -> bool:
    """Refuse ``policy_widening_forbidden`` when local models are disallowed.

    Returns ``True`` when strict System Policy admin-pinning enforcement is active
    (``sensitive_egress == True`` or live System Policy locks ``network.route == "gateway"``
    or ``network.gateway``).
    """
    if sys_net is None or sys_locks is None:
        live_sys_net, live_sys_locks = _read_live_system_network()
    else:
        live_sys_net, live_sys_locks = dict(sys_net), set(sys_locks)

    sensitive = bool(cfg.network.sensitive_egress or live_sys_net.get("sensitive_egress") is True)
    gateway_locked = _has_locked_system_gateway_policy(live_sys_net, live_sys_locks)
    if not effective_allow_local_models(cfg, sys_net=live_sys_net, sys_locks=live_sys_locks):
        if sensitive:
            raise LocalModelError(
                "policy_widening_forbidden",
                "local models are disabled while network.sensitive_egress=true "
                "(requires explicit System Policy network.allow_local_models=true)",
            )
        if gateway_locked:
            raise LocalModelError(
                "policy_widening_forbidden",
                "local models are disabled while System Policy locks a managed gateway route "
                "(requires explicit System Policy network.allow_local_models=true)",
            )
        raise LocalModelError(
            "policy_widening_forbidden",
            "local models are disabled by network.allow_local_models=false",
        )
    return bool(sensitive or gateway_locked)


def enforce_local_model_policy(
    cfg: config.GlobalConfig,
    profile: LocalModelProfile,
    *,
    sys_net: Mapping[str, Any] | None = None,
    sys_locks: Collection[str] | None = None,
    require_attached_ack: bool = True,
) -> None:
    """Enforce full policy boundaries for one ``LocalModelProfile``."""
    if sys_net is None or sys_locks is None:
        live_sys_net, live_sys_locks = _read_live_system_network()
    else:
        live_sys_net, live_sys_locks = dict(sys_net), set(sys_locks)

    strict_policy = enforce_local_models_enabled(cfg, sys_net=live_sys_net, sys_locks=live_sys_locks)
    sensitive = bool(cfg.network.sensitive_egress or live_sys_net.get("sensitive_egress") is True)

    if strict_policy:
        if not profile.admin_pinned:
            if profile.lifecycle == "attached" or profile.engine == "custom":
                raise LocalModelError(
                    "policy_widening_forbidden",
                    f"unapproved {profile.lifecycle}/{profile.engine} local model {profile.id!r} "
                    "is forbidden under sensitive_egress or locked System Policy gateway routing; "
                    "only admin-pinned local engines or admin-allowlisted attached endpoints are permitted",
                )
            raise LocalModelError(
                "policy_widening_forbidden",
                f"local model {profile.id!r} is not admin-pinned and cannot run under sensitive_egress "
                "or locked System Policy gateway routing",
            )
        if profile.operator_extra_args:
            raise LocalModelError(
                "policy_widening_forbidden",
                "operator_extra_args are forbidden under sensitive_egress or locked System Policy gateway routing",
            )

    if cfg.security_posture == "hardened" and profile.operator_extra_args:
        raise LocalModelError(
            "policy_widening_forbidden",
            "operator_extra_args are forbidden in hardened posture",
        )

    if (
        profile.lifecycle != "attached"
        and (cfg.security_posture == "hardened" or sensitive)
        and profile.engine in model_engines.HARDENED_REFUSED_TCP_ENGINES
    ):
        raise LocalModelError(
            "local_model_engine_unsupported",
            f"managed loopback TCP engine {profile.engine!r} is refused in hardened posture or under sensitive_egress; "
            "use llama.cpp or strata",
        )

    if profile.lifecycle == "attached":
        validate_attached_endpoint(profile.attached_endpoint)
        if (
            require_attached_ack
            and not profile.admin_pinned
            and not profile.operator_acknowledged
        ):
            raise LocalModelError(
                "local_model_ack_required",
                f"attached local model {profile.id!r} requires explicit operator acknowledgement (--ack-attached)",
            )


# ---------------------------------------------------------------------------
# Kernel Process Incarnation, Short-Path UDS, Socket Ownership & Termination
# ---------------------------------------------------------------------------


_WIN_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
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


def _set_win32_sig(dll: Any, name: str, argtypes: list[Any], restype: Any) -> None:
    fn = getattr(dll, name, None)
    if fn is not None:
        with contextlib.suppress(AttributeError, TypeError):
            fn.argtypes = argtypes
            fn.restype = restype


def _configure_win32_incarnation_apis(windll: Any) -> None:
    """Declare explicit 64-bit Win32 ABI signatures for process incarnation and boot ID."""
    kernel32 = getattr(windll, "kernel32", None)
    if kernel32 is not None:
        _set_win32_sig(
            kernel32,
            "OpenProcess",
            [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD],
            wintypes.HANDLE,
        )
        _set_win32_sig(
            kernel32,
            "GetExitCodeProcess",
            [wintypes.HANDLE, ctypes.c_void_p],
            wintypes.BOOL,
        )
        _set_win32_sig(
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
        _set_win32_sig(kernel32, "CloseHandle", [wintypes.HANDLE], wintypes.BOOL)
        _set_win32_sig(kernel32, "GetTickCount64", [], ctypes.c_uint64)
    ntdll = getattr(windll, "ntdll", None)
    if ntdll is not None:
        _set_win32_sig(
            ntdll,
            "NtQuerySystemInformation",
            [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p],
            ctypes.c_int32,
        )


def _derive_windows_boot_id(windll: Any) -> str | None:
    """Derive a stable per-boot UUID from Windows kernel boot time."""
    _configure_win32_incarnation_apis(windll)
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
    return None


def _windows_process_incarnation(pid: int) -> dict[str, Any] | None:
    """Cross-platform Windows process incarnation via ``OpenProcess`` + ``GetProcessTimes``."""
    if sys.platform != "win32":
        return None
    windll = getattr(ctypes, "windll", None)
    kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
    if kernel32 is None:
        return None
    _configure_win32_incarnation_apis(windll)
    boot_id = _derive_windows_boot_id(windll)
    if not boot_id:
        return None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle or handle == _WIN_INVALID_HANDLE_VALUE:
        return None
    try:
        exit_code = ctypes.c_uint32(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) or exit_code.value != 259:
            return None
        creation = ctypes.c_uint64(0)
        exit_t = ctypes.c_uint64(0)
        kernel_t = ctypes.c_uint64(0)
        user_t = ctypes.c_uint64(0)
        ok = kernel32.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_t),
            ctypes.byref(kernel_t),
            ctypes.byref(user_t),
        )
        if not ok:
            return None
        return {
            "pid": int(pid),
            "uid": 0,
            "boot_id": boot_id,
            "start_time": {"kind": "win32-filetime", "creation": str(creation.value)},
        }
    finally:
        with contextlib.suppress(Exception):
            kernel32.CloseHandle(handle)


def capture_process_incarnation(pid: int) -> dict[str, Any] | None:
    """Capture a kernel-bound process incarnation record ``{pid, uid, boot_id, start_time}``."""
    if type(pid) is not int or not (0 < pid <= 2147483647):
        return None
    if sys.platform in {"linux", "darwin"}:
        try:
            return agent_process_lease.incarnation(pid)
        except ValueError as exc:
            raise LocalModelError("local_model_store_untrusted", f"cannot inspect process {pid}: {exc}") from exc
    if sys.platform == "win32":
        return _windows_process_incarnation(pid)
    return None


def is_incarnation_alive(
    record: Mapping[str, Any] | None,
    *,
    incarnation_fn: IncarnationFn | None = None,
) -> bool:
    """Return True iff the exact kernel process incarnation in ``record`` is still alive."""
    if not isinstance(record, Mapping):
        return False
    pid = record.get("pid")
    if type(pid) is not int or pid <= 0:
        return False
    observer = capture_process_incarnation if incarnation_fn is None else incarnation_fn
    observed = observer(pid)
    if observed is None:
        return False
    return (
        observed.get("pid") == record.get("pid")
        and observed.get("uid") == record.get("uid")
        and observed.get("boot_id") == record.get("boot_id")
        and observed.get("start_time") == record.get("start_time")
    )


def verify_uds_socket_ownership(socket_path: Path) -> None:
    """Verify UDS socket length, non-symlink ``0700`` parent ownership, socket ownership, and ``0o077`` mode."""
    if len(str(socket_path).encode("utf-8")) > MAX_UDS_PATH_BYTES:
        raise LocalModelError(
            "local_model_custody_mismatch",
            f"UDS socket path exceeds {MAX_UDS_PATH_BYTES} UTF-8 bytes: {socket_path}",
        )
    parent = socket_path.parent
    try:
        pinfo = parent.lstat()
    except OSError as exc:
        raise LocalModelError("local_model_custody_mismatch", f"cannot stat socket dir {parent}: {exc}") from exc
    if stat.S_ISLNK(pinfo.st_mode) or not stat.S_ISDIR(pinfo.st_mode):
        raise LocalModelError("local_model_custody_mismatch", f"socket parent must be a real directory: {parent}")
    if sys.platform != "win32" and os.name == "posix":
        if pinfo.st_uid != os.geteuid():
            raise LocalModelError("local_model_custody_mismatch", f"socket parent owner mismatch: {parent}")
        if pinfo.st_mode & 0o077:
            raise LocalModelError("local_model_custody_mismatch", f"socket parent must be 0700: {parent}")

    try:
        sinfo = socket_path.lstat()
    except OSError as exc:
        raise LocalModelError("local_model_engine_unavailable", f"socket missing at {socket_path}: {exc}") from exc
    if stat.S_ISLNK(sinfo.st_mode) or not stat.S_ISSOCK(sinfo.st_mode):
        raise LocalModelError("local_model_custody_mismatch", f"path is not a real Unix socket: {socket_path}")
    if sys.platform != "win32" and os.name == "posix":
        if sinfo.st_uid != os.geteuid():
            raise LocalModelError("local_model_custody_mismatch", f"socket owner mismatch: {socket_path}")
        if sinfo.st_mode & 0o077:
            raise LocalModelError(
                "local_model_custody_mismatch",
                f"socket permissions too permissive ({oct(stat.S_IMODE(sinfo.st_mode))}): {socket_path}",
            )


def _linux_proc_ipv6_loopback_hex() -> str:
    """Format IPv6 ``::1`` as Linux ``/proc/net/tcp6`` prints it (four host-endian u32 words)."""
    import struct as _struct

    words = _struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, "::1"))
    return "".join(f"{w:08X}" for w in words)


def _linux_lookup_tcp_listener_uid_inode(port: int, *, ipv6: bool = False) -> tuple[int, int] | None:
    """Inspect Linux ``/proc/net/tcp`` (or ``tcp6``) for a loopback ``LISTEN`` socket ``(uid, inode)``."""
    proc_path = Path("/proc/net/tcp6" if ipv6 else "/proc/net/tcp")
    if ipv6:
        want_local = f"{_linux_proc_ipv6_loopback_hex()}:{port:04X}"
    else:
        import struct as _struct

        loopback_host_order = _struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
        want_local = f"{loopback_host_order:08X}:{port:04X}"
    try:
        text = proc_path.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        if parts[1].upper() == want_local and parts[3].upper() == "0A":
            try:
                uid, inode = int(parts[7]), int(parts[9])
            except ValueError:
                return None
            if inode > 0:
                return uid, inode
    return None


def _linux_lookup_tcp6_established_uid_inode(server_port: int, client_port: int) -> tuple[int, int] | None:
    """Inspect Linux ``/proc/net/tcp6`` for an ESTABLISHED ``[::1]`` server socket ``(uid, inode)``."""
    loopback_hex = _linux_proc_ipv6_loopback_hex()
    want_local = f"{loopback_hex}:{server_port:04X}"
    want_rem = f"{loopback_hex}:{client_port:04X}"
    try:
        text = Path("/proc/net/tcp6").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        if parts[1].upper() == want_local and parts[2].upper() == want_rem and parts[3].upper() != "06":
            try:
                uid, inode = int(parts[7]), int(parts[9])
            except ValueError:
                return None
            if inode > 0:
                return uid, inode
    return None


def verify_loopback_tcp_listener_ownership(
    tcp_endpoint: str,
    *,
    expected_pid: int | None = None,
    timeout: float = 1.0,
) -> None:
    """Verify loopback TCP listener UID (and owning PID tree when ``expected_pid`` is given) via OS TCP tables."""
    norm_url, uds_path = validate_attached_endpoint(tcp_endpoint)
    if uds_path is not None:
        verify_uds_socket_ownership(uds_path)
        return
    parsed = urllib.parse.urlsplit(norm_url)
    host = parsed.hostname
    port = parsed.port
    if not host or port is None:
        raise LocalModelError("local_model_endpoint_invalid", f"invalid loopback TCP endpoint: {tcp_endpoint!r}")
    addr = ipaddress.ip_address(host)
    is_v6 = addr.version == 6

    try:
        conn = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise LocalModelError(
            "local_model_engine_unavailable",
            f"cannot connect to loopback TCP endpoint {norm_url}: {exc}",
        ) from exc

    try:
        client_port = int(conn.getsockname()[1])
        server_port = int(port)
        deadline = time.monotonic() + min(0.6, max(0.15, timeout))
        while True:
            if is_v6:
                if sys.platform.startswith("linux"):
                    cur_uid = os.getuid()
                    info = _linux_lookup_tcp6_established_uid_inode(server_port, client_port)
                    if info is None:
                        info = _linux_lookup_tcp_listener_uid_inode(server_port, ipv6=True)
                    if info is not None:
                        uid, inode = info
                        if uid == cur_uid:
                            if expected_pid is None:
                                return
                            tree = gateway_connect._linux_collect_child_tree(expected_pid, cur_uid)
                            if any(gateway_connect._linux_pid_owns_inode(p, inode) for p in tree):
                                return
                else:
                    raise LocalModelError(
                        "local_model_custody_mismatch",
                        f"cannot verify IPv6 loopback TCP listener ownership on {sys.platform}: {norm_url}",
                    )
            else:
                same_user = False
                foreign_uid_observed = False
                if sys.platform.startswith("linux") or sys.platform == "darwin":
                    try:
                        peer_uid = gateway_connect.lookup_loopback_peer_uid(server_port, client_port)
                    except gateway_connect.BrowserProxyUnsupportedError as exc:
                        raise LocalModelError(
                            "local_model_custody_mismatch",
                            f"cannot verify loopback TCP listener ownership on {norm_url}: {exc}",
                        ) from exc
                    if peer_uid is not None:
                        if peer_uid == os.getuid():
                            same_user = True
                        else:
                            foreign_uid_observed = True
                    elif sys.platform == "darwin":
                        # As on Linux: the server may close the probe connection before the
                        # lookup, so verify the persistent LISTEN socket UID (and the owning
                        # engine process tree when csk manages the engine).
                        try:
                            listen_uid = gateway_connect._darwin_lookup_listener_uid(server_port)
                            listener_in_tree = (
                                listen_uid == os.getuid()
                                and expected_pid is not None
                                and gateway_connect._darwin_verify_child_tree_peer(
                                    server_port, 0, expected_pid, os.getuid(), listener=True
                                )
                            )
                        except gateway_connect.BrowserProxyUnsupportedError as exc:
                            raise LocalModelError(
                                "local_model_custody_mismatch",
                                f"cannot verify loopback TCP listener ownership on {norm_url}: {exc}",
                            ) from exc
                        if listen_uid is not None:
                            if listen_uid != os.getuid():
                                foreign_uid_observed = True
                            elif expected_pid is None or listener_in_tree:
                                return
                    elif sys.platform.startswith("linux"):
                        # If the server closed the probe socket into TIME_WAIT before lookup,
                        # verify the persistent LISTEN socket UID (and owning PID tree if managed).
                        listen_info = _linux_lookup_tcp_listener_uid_inode(server_port, ipv6=False)
                        if listen_info is not None:
                            if listen_info[0] != os.getuid():
                                foreign_uid_observed = True
                            elif expected_pid is None:
                                return
                            else:
                                tree = gateway_connect._linux_collect_child_tree(expected_pid, os.getuid())
                                if any(gateway_connect._linux_pid_owns_inode(p, listen_info[1]) for p in tree):
                                    return
                else:
                    try:
                        same_user = gateway_connect.is_loopback_peer_same_user(server_port, client_port)
                    except gateway_connect.BrowserProxyUnsupportedError as exc:
                        raise LocalModelError(
                            "local_model_custody_mismatch",
                            f"cannot verify loopback TCP listener ownership on {norm_url}: {exc}",
                        ) from exc

                if foreign_uid_observed:
                    break

                if same_user:
                    if expected_pid is None:
                        return
                    try:
                        in_tree = gateway_connect.verify_peer_in_child_tree(server_port, client_port, expected_pid)
                    except gateway_connect.BrowserProxyUnsupportedError as exc:
                        raise LocalModelError(
                            "local_model_custody_mismatch",
                            f"cannot verify loopback TCP listener PID on {norm_url}: {exc}",
                        ) from exc
                    if in_tree:
                        return
                    # On macOS, also check the LISTEN socket in the engine tree to avoid racing accept().
                    if sys.platform == "darwin":
                        try:
                            if gateway_connect._darwin_verify_child_tree_peer(
                                server_port, 0, expected_pid, os.getuid(), listener=True
                            ):
                                return
                        except gateway_connect.BrowserProxyUnsupportedError as exc:
                            raise LocalModelError(
                                "local_model_custody_mismatch",
                                f"cannot verify loopback TCP listener PID on {norm_url}: {exc}",
                            ) from exc
                    # On Linux, also check the LISTEN socket inode directly to avoid racing accept().
                    if sys.platform.startswith("linux"):
                        listen_info = _linux_lookup_tcp_listener_uid_inode(server_port, ipv6=False)
                        if listen_info is not None and listen_info[0] == os.getuid():
                            tree = gateway_connect._linux_collect_child_tree(expected_pid, os.getuid())
                            if any(gateway_connect._linux_pid_owns_inode(p, listen_info[1]) for p in tree):
                                return

            if time.monotonic() >= deadline:
                break
            time.sleep(0.02)

        if expected_pid is not None:
            raise LocalModelError(
                "local_model_custody_mismatch",
                f"loopback TCP listener at {norm_url} does not belong to expected engine process {expected_pid}",
            )
        raise LocalModelError(
            "local_model_custody_mismatch",
            f"loopback TCP listener at {norm_url} is not owned by the current user",
        )
    finally:
        with contextlib.suppress(OSError):
            conn.close()


def _try_reap_child_nonblocking(pid: int) -> None:
    """Reap a direct child process non-blockingly on POSIX so exited children do not linger as zombies."""
    if os.name != "posix" or pid <= 0 or pid == os.getpid():
        return
    waitpid = getattr(os, "waitpid", None)
    wnohang = getattr(os, "WNOHANG", None)
    if waitpid is None or wnohang is None:
        return
    with contextlib.suppress(ChildProcessError, OSError):
        waitpid(pid, wnohang)


def _terminate_verified_process(
    process_record: Mapping[str, Any] | None,
    *,
    grace_seconds: float = 3.0,
    incarnation_fn: IncarnationFn | None = None,
) -> bool:
    """Safely terminate a managed engine ONLY after verifying exact kernel incarnation."""
    if not isinstance(process_record, Mapping):
        return False
    raw_pid = process_record.get("pid")
    if type(raw_pid) is int and raw_pid > 0:
        _try_reap_child_nonblocking(raw_pid)
    if not is_incarnation_alive(process_record, incarnation_fn=incarnation_fn):
        return False
    pid = int(process_record["pid"])
    if sys.platform != "win32" and os.name == "posix" and process_record.get("uid") != os.geteuid():
        raise LocalModelError("local_model_custody_mismatch", f"refusing to signal process owned by another uid ({pid})")

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        _try_reap_child_nonblocking(pid)
        return True
    except OSError:
        return False

    deadline = time.monotonic() + max(0.1, grace_seconds)
    while time.monotonic() < deadline:
        _try_reap_child_nonblocking(pid)
        if not is_incarnation_alive(process_record, incarnation_fn=incarnation_fn):
            _try_reap_child_nonblocking(pid)
            return True
        time.sleep(0.03)

    # Still alive with the exact same verified incarnation -> force kill.
    _try_reap_child_nonblocking(pid)
    if is_incarnation_alive(process_record, incarnation_fn=incarnation_fn):
        kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
        with contextlib.suppress(ProcessLookupError, OSError):
            os.kill(pid, kill_sig)
        end = time.monotonic() + 1.0
        while time.monotonic() < end:
            _try_reap_child_nonblocking(pid)
            if not is_incarnation_alive(process_record, incarnation_fn=incarnation_fn):
                break
            time.sleep(0.02)
    _try_reap_child_nonblocking(pid)
    return True


def _cleanup_runtime_files(socket_path: str | None, api_key_file: str | None) -> None:
    for raw in (socket_path, api_key_file):
        if not raw:
            continue
        p = Path(raw)
        try:
            info = p.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode):
            continue
        if sys.platform != "win32" and os.name == "posix" and info.st_uid != os.geteuid():
            continue
        with contextlib.suppress(OSError):
            p.unlink(missing_ok=True)


def _probe_engine_endpoint_ready(
    socket_path: Path | None,
    tcp_endpoint: str | None,
    api_key: str | None,
    timeout_seconds: float,
) -> bool:
    """Poll UDS or loopback HTTP endpoint until connectable within ``timeout_seconds``."""
    del api_key
    deadline = time.monotonic() + max(0.1, timeout_seconds)
    while True:
        if socket_path is not None:
            if hasattr(socket, "AF_UNIX") and os.path.lexists(socket_path):
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                try:
                    sock.connect(str(socket_path))
                    return True
                except OSError:
                    pass
                finally:
                    sock.close()
        elif tcp_endpoint is not None:
            parsed = urllib.parse.urlsplit(tcp_endpoint)
            if parsed.hostname and parsed.port:
                try:
                    with socket.create_connection((parsed.hostname, parsed.port), timeout=0.5):
                        return True
                except OSError:
                    pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


# ---------------------------------------------------------------------------
# Loopback X-Csk-Cap HTTP Fronting Proxy (LocalModelProxyServer)
# ---------------------------------------------------------------------------


class _LocalModelReverseProxyServer(gateway_proxy.ReverseProxyServer):
    """Reverse-proxy specialization for local engines that strips client ``x-api-key`` and ``authorization``."""

    def _build_upstream_headers(
        self,
        validated_headers: list[tuple[bytes, bytes]],
        request_token: str,
        *,
        is_chunked_request: bool,
    ) -> list[tuple[bytes, bytes]]:
        stripped = [
            (name, val)
            for name, val in validated_headers
            if name.lower() not in {b"x-api-key", b"authorization"}
        ]
        return super()._build_upstream_headers(
            stripped,
            request_token,
            is_chunked_request=is_chunked_request,
        )


class LocalModelProxyServer:
    """Per-session loopback ``127.0.0.1:0`` ``X-Csk-Cap`` HTTP guard fronting a local engine.

    Wraps ``gateway_proxy.ReverseProxyServer`` inside a dedicated daemon asyncio
    thread so synchronous callers (``agent_run.py``, CLI, tests) can start/stop it
    cleanly while enforcing:
      - Exact ``Host == 127.0.0.1:<port>``
      - Constant-time 64-hex CSPRNG ``X-Csk-Cap`` header (stripped before engine hop)
      - Refusal of ``Origin`` / ``Referer`` / ``Sec-Fetch-Site`` / ``Upgrade``
      - Upstream forwarding to POSIX UDS (``httpx.AsyncHTTPTransport(uds=...)``) or
        loopback HTTP (``127.0.0.1:<port>`` / ``[::1]:<port>``)
      - Injection of the engine's ``--api-key-file`` Bearer key on upstream requests
        with KMP streaming redaction so the engine key never leaks to the harness.
    """

    def __init__(
        self,
        *,
        uds_path: Path | None = None,
        upstream_url: str | None = None,
        engine_api_key: str | None = None,
        capability_header: str = gateway_proxy.DEFAULT_CAPABILITY_HEADER,
        stream_idle_timeout: float = gateway_proxy.DEFAULT_STREAM_IDLE_TIMEOUT,
    ) -> None:
        if (uds_path is None) == (upstream_url is None):
            raise LocalModelError(
                "local_model_config_invalid",
                "LocalModelProxyServer requires exactly one of uds_path or upstream_url",
            )
        self._uds_path = uds_path
        if upstream_url is not None:
            norm_url, parsed_uds = validate_attached_endpoint(upstream_url)
            if parsed_uds is not None:
                self._uds_path = parsed_uds
                self._upstream_url = "http://localhost"
            else:
                self._upstream_url = norm_url
        else:
            self._upstream_url = "http://localhost"

        self._engine_api_key = engine_api_key or ""
        self._capability_header = capability_header
        self._stream_idle_timeout = stream_idle_timeout

        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._startup_error: BaseException | None = None
        self._port: int = 0
        self._capability: str = ""

    @property
    def port(self) -> int:
        if self._port <= 0:
            raise RuntimeError("LocalModelProxyServer is not started")
        return self._port

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def capability(self) -> str:
        if not self._capability:
            raise RuntimeError("LocalModelProxyServer is not started")
        return self._capability

    @property
    def capability_header(self) -> str:
        return self._capability_header

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._serve())
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            finally:
                loop.close()
                self._loop = None

    async def _serve(self) -> None:
        import httpx
        stop_event = asyncio.Event()
        self._stop_event = stop_event
        server: gateway_proxy.ReverseProxyServer | None = None
        try:
            if self._uds_path is not None:
                transport = httpx.AsyncHTTPTransport(uds=str(self._uds_path), trust_env=False)
            else:
                transport = httpx.AsyncHTTPTransport(trust_env=False)

            has_key = bool(self._engine_api_key)
            token_provider = gateway_proxy.StaticTokenProvider(
                self._engine_api_key,
                allow_empty=not has_key,
            )
            proxy_cfg = gateway_proxy.ReverseProxyConfig(
                upstream_base_url=self._upstream_url,
                provider_prefixes=("/",),
                capability_header=self._capability_header,
                auth_mode="oauth_device" if has_key else "none",
                auth_inject_header="Authorization",
                auth_inject_prefix="Bearer ",
                stream_idle_timeout=self._stream_idle_timeout,
                httpx_transport=transport,
            )
            server = _LocalModelReverseProxyServer(proxy_cfg, token_provider)
            await server.start()
            self._port = server.port
            self._capability = server.capability
            self._ready.set()
            await stop_event.wait()
        except BaseException as exc:
            if not self._ready.is_set():
                self._startup_error = exc
                self._ready.set()
        finally:
            if server is not None:
                with contextlib.suppress(Exception):
                    await server.stop()

    def start(self, *, timeout: float = 10.0) -> LocalModelProxyServer:
        if self._thread is not None:
            return self
        self._ready.clear()
        self._startup_error = None
        self._thread = threading.Thread(
            target=self._run_loop,
            name="csk-local-model-proxy",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=timeout):
            self.stop()
            raise LocalModelError("local_model_engine_unavailable", "timed out starting local-model loopback proxy")
        if self._startup_error is not None:
            err = self._startup_error
            self.stop()
            if isinstance(err, LocalModelError):
                raise err
            raise LocalModelError("local_model_engine_unavailable", str(err)) from err
        return self

    def stop(self, *, timeout: float = 5.0) -> None:
        loop = self._loop
        stop_ev = self._stop_event
        if loop is not None and stop_ev is not None and not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(stop_ev.set)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        self._port = 0
        self._capability = ""

    def __enter__(self) -> LocalModelProxyServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.stop()


# ---------------------------------------------------------------------------
# Engine Compilation & Fetcher Adapters (integrated with model_engines & model_fetchers)
# ---------------------------------------------------------------------------


def _compile_engine_launch(
    profile: LocalModelProfile,
    *,
    csk_home: Path,
    instance_id: str,
    posture: str,
    sensitive_egress: bool,
    api_key_file: Path | None,
    api_key: str | None = None,
) -> model_engines.CompiledEngineCommand:
    """Compile a hardened engine command + scrubbed env via ``model_engines.compile_engine_command``."""
    if not profile.executable or not profile.weights_path:
        raise LocalModelError("local_model_config_invalid", "managed engine requires executable and weights_path")
    if posture == "hardened" and not profile.executable_closure_sha256:
        raise LocalModelError(
            "local_model_closure_mismatch",
            f"local model {profile.id!r} requires executable_closure_sha256 in hardened posture",
        )
    allow_owner_custody = not (posture == "hardened" and profile.admin_pinned)
    preset_arg: Any = profile.runtime_params if profile.runtime_params else profile.preset
    return model_engines.compile_engine_command(
        engine=profile.engine,
        executable=profile.executable,
        weights_path=profile.weights_path,
        served_model_id=profile.effective_served_model_id,
        csk_home=csk_home,
        instance_id=instance_id,
        preset=preset_arg,
        operator_extra_args=profile.operator_extra_args,
        api_key_file=api_key_file,
        api_key=api_key,
        posture=posture,
        sensitive_egress=sensitive_egress,
        expected_closure_sha256=profile.executable_closure_sha256,
        allow_owner_custody=allow_owner_custody,
        create_dirs=True,
    )


def _default_spawn_engine(
    argv: Sequence[str],
    env: Mapping[str, str],
    profile: LocalModelProfile,
    socket_path: Path | None,
    tcp_endpoint: str | None,
) -> subprocess.Popen[bytes]:
    del socket_path, tcp_endpoint
    popen_kwargs: dict[str, Any] = {
        "env": dict(env),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "posix":
        popen_kwargs["umask"] = 0o077
        if profile.lifecycle == "managed_shared":
            popen_kwargs["start_new_session"] = True
    try:
        return subprocess.Popen(list(argv), **popen_kwargs)
    except FileNotFoundError as exc:
        raise LocalModelError(
            "local_model_engine_missing",
            f"local model engine executable not found: {argv[0]}",
        ) from exc
    except OSError as exc:
        raise LocalModelError(
            "local_model_engine_unavailable",
            f"failed to spawn local model engine {argv[0]}: {exc}",
        ) from exc


# ---------------------------------------------------------------------------
# Managed Shared & Per-Session State Persistence + Dead-Holder Crash Reaper
# ---------------------------------------------------------------------------


def _read_shared_state(csk_home: Path, model_id: str) -> dict[str, Any] | None:
    path = shared_state_path(csk_home, model_id)
    try:
        raw = _read_private_regular_bytes(path, max_bytes=_MAX_STATE_BYTES)
    except FileNotFoundError:
        return None
    try:
        doc = protocol_json.loads(raw)
    except protocol_json.ProtocolJSONError as exc:
        raise LocalModelError("local_model_store_untrusted", f"corrupt shared state for {model_id!r}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema_version") != SHARED_STATE_SCHEMA_VERSION:
        raise LocalModelError("local_model_store_untrusted", f"invalid shared state for {model_id!r}")
    return dict(doc)


def _write_shared_state(csk_home: Path, model_id: str, doc: Mapping[str, Any]) -> None:
    payload = (json.dumps(dict(doc), indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_0600(shared_state_path(csk_home, model_id), payload)


def _write_session_state(csk_home: Path, session_id: str, doc: Mapping[str, Any]) -> None:
    payload = (json.dumps(dict(doc), indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_0600(session_state_path(csk_home, session_id), payload)


def _reap_shared_state_in_place(
    state: dict[str, Any],
    *,
    incarnation_fn: IncarnationFn | None = None,
) -> tuple[bool, list[str]]:
    """Reap dead holders and dead engine incarnations from ``state``.

    Returns ``(mutated, reaped_holder_ids)``.
    """
    mutated = False
    reaped: list[str] = []

    raw_holders = state.get("holders")
    holders: dict[str, Any] = dict(raw_holders) if isinstance(raw_holders, dict) else {}
    for hid, hrec in list(holders.items()):
        if not is_incarnation_alive(hrec, incarnation_fn=incarnation_fn):
            holders.pop(hid, None)
            reaped.append(hid)
            mutated = True
    if mutated:
        state["holders"] = holders

    if state.get("state") in {"running", "draining"}:
        eng_proc = state.get("engine_process")
        if not is_incarnation_alive(eng_proc, incarnation_fn=incarnation_fn):
            _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
            state["state"] = "stopped"
            state["engine_process"] = None
            state["socket_path"] = None
            state["api_key_file"] = None
            state["endpoint"] = None
            state["holders"] = {}
            state["keep_alive"] = False
            state["updated_at"] = _utc_now()
            mutated = True

    return mutated, reaped


def _read_engine_api_key(api_key_file: str | None) -> str:
    if not api_key_file:
        return ""
    raw = _read_private_regular_bytes(Path(api_key_file), max_bytes=4096, require_0600=True)
    return raw.decode("utf-8").strip()


def _pick_ephemeral_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _compute_shared_launch_fingerprint(
    profile: LocalModelProfile,
    *,
    posture: str,
    sensitive_egress: bool,
) -> str:
    """Compute a deterministic SHA-256 fingerprint covering ``(policy, argv, posture)`` for ``managed_shared`` reuse."""
    preset_arg: Any = profile.runtime_params if profile.runtime_params else profile.preset
    parsed_preset = model_engines.parse_launch_preset(preset_arg, context=f"{profile.engine}.launch_preset")
    validated_extra = model_engines.validate_operator_extra_args(
        profile.operator_extra_args,
        engine=profile.engine,
        posture=posture,
        sensitive_egress=sensitive_egress,
    )
    exe_stat: dict[str, Any] | None = None
    if profile.executable:
        try:
            st = Path(profile.executable).expanduser().stat()
            exe_stat = {
                "size": str(int(st.st_size)),
                "mtime_ns": str(int(st.st_mtime_ns)),
                "ino": str(int(st.st_ino)),
            }
        except OSError:
            exe_stat = None
    payload = {
        "schema_version": 1,
        "posture": posture,
        "sensitive_egress": bool(sensitive_egress),
        "admin_pinned": bool(profile.admin_pinned),
        "engine": profile.engine,
        "executable": profile.executable,
        "executable_stat": exe_stat,
        "executable_closure_sha256": profile.executable_closure_sha256,
        "weights_path": profile.weights_path,
        "weights_sha256": profile.weights_sha256,
        "bundle_sha256": profile.bundle_sha256,
        "served_model_id": profile.effective_served_model_id,
        "preset": parsed_preset.to_dict(),
        "operator_extra_args": list(validated_extra),
    }
    return hashlib.sha256(protocol_json.canonical_bytes(payload)).hexdigest()


def _spawn_managed_engine_instance(
    csk_home: Path,
    profile: LocalModelProfile,
    *,
    posture: str,
    sensitive_egress: bool,
    spawn_fn: SpawnEngineFn | None = None,
    readiness_fn: ReadinessFn | None = None,
    incarnation_fn: IncarnationFn | None = None,
    ready_timeout_seconds: float = DEFAULT_ENGINE_READY_TIMEOUT_SECONDS,
) -> tuple[dict[str, Any], Path | None, str, Path | None, str]:
    """Spawn one hardened engine instance and wait until its socket/port is ready.

    Returns ``(engine_process_incarnation, socket_path_or_none, endpoint_str, api_key_file_or_none, api_key)``.
    """
    instance_id = f"{profile.id}-{secrets.token_hex(6)}"
    uses_api_key = profile.engine in {"llama.cpp", "strata", "vllm"}
    api_key_file: Path | None = None
    api_key = ""

    if uses_api_key:
        keys_dir = csk_home / "models" / "keys"
        _ensure_private_dir(csk_home / "models", create=True, strict_0700=True)
        _ensure_private_dir(keys_dir, create=True, strict_0700=True)
        api_key_file = keys_dir / f"{secrets.token_hex(8)}.key"
        api_key = secrets.token_hex(32)
        _atomic_write_0600(api_key_file, (api_key + "\n").encode("ascii"))

    socket_path: Path | None = None
    tcp_endpoint: str | None = None
    try:
        compiled = _compile_engine_launch(
            profile,
            csk_home=csk_home,
            instance_id=instance_id,
            posture=posture,
            sensitive_egress=sensitive_egress,
            api_key_file=api_key_file,
            api_key=(api_key if uses_api_key else None),
        )
        socket_path = compiled.uds_path
        if compiled.endpoint_kind == "uds" and socket_path is not None:
            endpoint = f"unix://{socket_path}"
        else:
            host = compiled.bind_host or "127.0.0.1"
            port = compiled.bind_port or _pick_ephemeral_loopback_port()
            tcp_endpoint = f"http://{host}:{port}"
            endpoint = tcp_endpoint

        spawner = _default_spawn_engine if spawn_fn is None else spawn_fn
        proc = spawner(compiled.argv, compiled.env, profile, socket_path, tcp_endpoint)
    except BaseException:
        _cleanup_runtime_files(
            str(socket_path) if socket_path else None,
            str(api_key_file) if api_key_file else None,
        )
        raise

    probe = _probe_engine_endpoint_ready if readiness_fn is None else readiness_fn
    observer = capture_process_incarnation if incarnation_fn is None else incarnation_fn
    try:
        deadline = time.monotonic() + max(0.2, ready_timeout_seconds)
        ready = False
        while True:
            if proc.poll() is not None:
                raise LocalModelError(
                    "local_model_engine_unavailable",
                    f"local model engine {profile.engine!r} exited early with code {proc.returncode}",
                )
            remaining = deadline - time.monotonic()
            if probe(socket_path, tcp_endpoint, api_key, min(0.25, max(0.05, remaining))):
                ready = True
                break
            if remaining <= 0:
                break
        if not ready:
            raise LocalModelError(
                "local_model_engine_unavailable",
                f"timed out waiting for local model engine {profile.id!r} to become ready",
            )
        if socket_path is not None:
            model_engines.verify_uds_socket_custody(socket_path)
            verify_uds_socket_ownership(socket_path)
        elif tcp_endpoint is not None and readiness_fn is None:
            verify_loopback_tcp_listener_ownership(tcp_endpoint, expected_pid=int(proc.pid))
        eng_incarnation = observer(int(proc.pid))
        if eng_incarnation is None:
            raise LocalModelError(
                "local_model_engine_unavailable",
                f"local model engine process {proc.pid} vanished during startup",
            )
        return eng_incarnation, socket_path, endpoint, api_key_file, api_key
    except BaseException:
        with contextlib.suppress(OSError):
            proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except Exception:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=1.0)
        _cleanup_runtime_files(
            str(socket_path) if socket_path else None,
            str(api_key_file) if api_key_file else None,
        )
        raise


# ---------------------------------------------------------------------------
# Lease, Session, Start, Drain, Stop, and Status Operations
# ---------------------------------------------------------------------------


def _format_holder_pids(holders: Mapping[str, Any]) -> str:
    """Format sorted active holder PIDs for operator diagnostics."""
    pids: list[int] = []
    for entry in holders.values():
        if not isinstance(entry, Mapping):
            continue
        raw_pid = entry.get("pid")
        if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
            pids.append(raw_pid)
    unique = sorted(set(pids))
    if not unique:
        return ""
    return f" (holder pids: {', '.join(str(p) for p in unique)})"


@dataclass
class LocalModelLease:
    """Active handle to a managed_shared, managed_per_session, or attached local model."""

    csk_home: Path
    profile: LocalModelProfile
    lifecycle: LifecycleMode
    endpoint: str
    socket_path: Path | None
    api_key: str = field(repr=False)
    holder_id: str | None = None
    instance_generation: int = 0
    session_id: str | None = None
    spawned: bool = False
    engine_process: dict[str, Any] | None = None
    api_key_file: Path | None = None
    _incarnation_fn: IncarnationFn | None = field(default=None, repr=False)
    _released: bool = field(default=False, repr=False)

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        release_local_model_lease(self)

    def __enter__(self) -> LocalModelLease:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.release()


def build_local_model_binding(
    profile: LocalModelProfile,
    *,
    proxy: LocalModelProxyServer | None = None,
    session_dir: Path | None = None,
    offline: bool = False,
) -> model_backend.LocalModelBinding:
    """Construct a ``model_backend.LocalModelBinding`` from a profile + active proxy (or offline)."""
    wire_api: model_backend.LocalWireApi = (
        "responses" if "openai_responses" in profile.dialects else "chat"
    )
    served = profile.effective_served_model_id
    raw_ctx = profile.runtime_params.get("ctx_size")
    ctx_window = int(raw_ctx) if isinstance(raw_ctx, int) and not isinstance(raw_ctx, bool) and raw_ctx > 0 else None
    raw_max_tok = profile.runtime_params.get("max_tokens")
    max_tokens = (
        int(raw_max_tok) if isinstance(raw_max_tok, int) and not isinstance(raw_max_tok, bool) and raw_max_tok > 0 else None
    )
    if offline or proxy is None:
        return model_backend.LocalModelBinding(
            model_id=served,
            proxy_port=0,
            proxy_cap="",
            dialects=profile.dialects,
            dialect_prefixes=dict(profile.dialect_prefixes),
            wire_api=wire_api,
            anthropic_model=served,
            anthropic_opus_model=served,
            anthropic_sonnet_model=served,
            anthropic_haiku_model=served,
            anthropic_small_fast_model=served,
            subagent_model=served,
            context_window=ctx_window,
            max_tokens=max_tokens,
            session_dir=session_dir,
            offline=True,
            admin_pinned=profile.admin_pinned,
        )
    return model_backend.LocalModelBinding(
        model_id=served,
        proxy_port=proxy.port,
        proxy_cap=proxy.capability,
        capability_header=proxy.capability_header,
        dialects=profile.dialects,
        dialect_prefixes=dict(profile.dialect_prefixes),
        wire_api=wire_api,
        anthropic_model=served,
        anthropic_opus_model=served,
        anthropic_sonnet_model=served,
        anthropic_haiku_model=served,
        anthropic_small_fast_model=served,
        subagent_model=served,
        context_window=ctx_window,
        max_tokens=max_tokens,
        session_dir=session_dir,
        offline=False,
        admin_pinned=profile.admin_pinned,
    )


@dataclass
class LocalModelSession:
    """Live per-run session combining ``LocalModelLease`` + ``LocalModelProxyServer`` + ``LocalModelBinding``."""

    profile: LocalModelProfile
    lease: LocalModelLease
    proxy: LocalModelProxyServer
    binding: model_backend.LocalModelBinding
    _closed: bool = field(default=False, repr=False)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        first_exc: BaseException | None = None
        try:
            self.proxy.stop()
        except BaseException as exc:
            first_exc = exc
        try:
            self.lease.release()
        except BaseException as exc:
            if first_exc is None:
                first_exc = exc
        if first_exc is not None:
            raise first_exc

    def __enter__(self) -> LocalModelSession:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.close()


def acquire_local_model_lease(
    csk_home: Path,
    profile: LocalModelProfile,
    cfg: config.GlobalConfig,
    *,
    holder_pid: int | None = None,
    keep_alive: bool = False,
    wait_if_draining_seconds: float = 0.0,
    spawn_fn: SpawnEngineFn | None = None,
    readiness_fn: ReadinessFn | None = None,
    incarnation_fn: IncarnationFn | None = None,
    ready_timeout_seconds: float = DEFAULT_ENGINE_READY_TIMEOUT_SECONDS,
) -> LocalModelLease:
    """Acquire a lease for ``attached``, ``managed_per_session``, or ``managed_shared``."""
    enforce_local_model_policy(cfg, profile)
    sensitive = bool(cfg.network.sensitive_egress)
    observer = capture_process_incarnation if incarnation_fn is None else incarnation_fn
    effective_holder_pid = os.getpid() if holder_pid is None else holder_pid

    # 1. Attached mode: validate strictly loopback/UDS, verify listener UID/socket custody, never spawn or terminate.
    if profile.lifecycle == "attached":
        assert profile.attached_endpoint is not None
        norm_url, uds_path = validate_attached_endpoint(profile.attached_endpoint)
        if uds_path is not None:
            verify_uds_socket_ownership(uds_path)
        else:
            verify_loopback_tcp_listener_ownership(norm_url, expected_pid=None)
        return LocalModelLease(
            csk_home=csk_home,
            profile=profile,
            lifecycle="attached",
            endpoint=norm_url,
            socket_path=uds_path,
            api_key="",
            spawned=False,
            _incarnation_fn=incarnation_fn,
        )

    # 2. Managed per-session mode: register Root 3 session record under _registry lock BEFORE spawning engine.
    if profile.lifecycle == "managed_per_session":
        holder_inc = observer(effective_holder_pid)
        if holder_inc is None:
            raise LocalModelError("local_model_store_untrusted", f"cannot inspect holder process {effective_holder_pid}")
        session_id = f"sess-{secrets.token_hex(12)}"
        started_at = _utc_now()
        sess_doc: dict[str, Any] = {
            "schema_version": SESSION_STATE_SCHEMA_VERSION,
            "session_id": session_id,
            "model_id": profile.id,
            "engine": profile.engine,
            "state": "starting",
            "endpoint": None,
            "socket_path": None,
            "api_key_file": None,
            "engine_process": None,
            "holder_process": holder_inc,
            "weights_sha256": profile.weights_sha256,
            "bundle_sha256": profile.bundle_sha256,
            "blob_digests": sorted(profile.all_referenced_digests()),
            "started_at": started_at,
        }
        with LocalModelLock(csk_home, "_registry"):
            if profile.weights_path and not os.path.lexists(profile.weights_path):
                raise LocalModelError(
                    "local_model_engine_unavailable",
                    f"weights file missing before per-session launch: {profile.weights_path}",
                )
            _write_session_state(csk_home, session_id, sess_doc)

        eng_inc: dict[str, Any] | None = None
        sock_path: Path | None = None
        key_file: Path | None = None
        try:
            eng_inc, sock_path, endpoint, key_file, api_key = _spawn_managed_engine_instance(
                csk_home,
                profile,
                posture=cfg.security_posture,
                sensitive_egress=sensitive,
                spawn_fn=spawn_fn,
                readiness_fn=readiness_fn,
                incarnation_fn=incarnation_fn,
                ready_timeout_seconds=ready_timeout_seconds,
            )
            sess_doc["state"] = "running"
            sess_doc["endpoint"] = endpoint
            sess_doc["socket_path"] = str(sock_path) if sock_path else None
            sess_doc["api_key_file"] = str(key_file) if key_file else None
            sess_doc["engine_process"] = eng_inc
            _write_session_state(csk_home, session_id, sess_doc)
        except BaseException:
            if eng_inc is not None:
                _terminate_verified_process(eng_inc, incarnation_fn=incarnation_fn)
            _cleanup_runtime_files(
                str(sock_path) if sock_path else None,
                str(key_file) if key_file else None,
            )
            with contextlib.suppress(OSError):
                session_state_path(csk_home, session_id).unlink(missing_ok=True)
            raise
        return LocalModelLease(
            csk_home=csk_home,
            profile=profile,
            lifecycle="managed_per_session",
            endpoint=endpoint,
            socket_path=sock_path,
            api_key=api_key,
            session_id=session_id,
            spawned=True,
            engine_process=eng_inc,
            api_key_file=key_file,
            _incarnation_fn=incarnation_fn,
        )

    # 3. Managed shared mode: single elected starter + atomic acquire <-> drain under flock.
    expected_fp = _compute_shared_launch_fingerprint(
        profile,
        posture=cfg.security_posture,
        sensitive_egress=sensitive,
    )
    drain_deadline = time.monotonic() + max(0.0, wait_if_draining_seconds)
    while True:
        with LocalModelLock(csk_home, profile.id):
            state = _read_shared_state(csk_home, profile.id)
            prev_gen = 0
            if state is not None:
                prev_gen = int(state.get("instance_generation", 0))
                mutated, _ = _reap_shared_state_in_place(state, incarnation_fn=incarnation_fn)
                if mutated:
                    _write_shared_state(csk_home, profile.id, state)

            if state is not None and state.get("state") == "draining":
                live_holders = state.get("holders", {})
                if isinstance(live_holders, dict) and live_holders:
                    if time.monotonic() < drain_deadline:
                        pass  # release lock and retry after short sleep
                    else:
                        raise LocalModelError(
                            "local_model_draining",
                            f"local model {profile.id!r} (generation {prev_gen}) is draining "
                            f"with {len(live_holders)} active holder(s); new attaches are blocked until drained",
                        )
                else:
                    # Drain completed (all holders released or reaped) -> stop old generation cleanly.
                    _terminate_verified_process(state.get("engine_process"), incarnation_fn=incarnation_fn)
                    _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
                    state["state"] = "stopped"
                    state["engine_process"] = None
                    state["socket_path"] = None
                    state["api_key_file"] = None
                    state["endpoint"] = None
                    state["holders"] = {}
                    state["keep_alive"] = False
                    state["updated_at"] = _utc_now()
                    _write_shared_state(csk_home, profile.id, state)

            if state is not None and state.get("state") == "running":
                # Enforce (policy, argv, posture) launch fingerprint before reusing a running shared engine.
                if state.get("launch_fingerprint") != expected_fp:
                    live_holders = state.get("holders", {})
                    if isinstance(live_holders, dict) and live_holders:
                        pids_note = _format_holder_pids(live_holders)
                        raise LocalModelError(
                            "local_model_holders_active",
                            f"running managed_shared local model {profile.id!r} has a different "
                            f"(policy, argv, posture) configuration with {len(live_holders)} active holder(s)"
                            f"{pids_note}; stop it before relaunching",
                        )
                    _terminate_verified_process(state.get("engine_process"), incarnation_fn=incarnation_fn)
                    _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
                    state["state"] = "stopped"
                    state["engine_process"] = None
                    state["socket_path"] = None
                    state["api_key_file"] = None
                    state["endpoint"] = None
                    state["holders"] = {}
                    state["keep_alive"] = False
                    state["launch_fingerprint"] = None
                    state["updated_at"] = _utc_now()
                    _write_shared_state(csk_home, profile.id, state)

            if state is not None and state.get("state") == "draining":
                # Waiting for draining holders to release outside lock.
                pass
            elif state is not None and state.get("state") == "running":
                # Verify live engine incarnation + socket/TCP ownership before attaching!
                sock_raw = state.get("socket_path")
                sock_path = Path(sock_raw) if isinstance(sock_raw, str) and sock_raw else None
                endpoint = str(state.get("endpoint") or "")
                key_raw = state.get("api_key_file")
                key_path = Path(key_raw) if isinstance(key_raw, str) and key_raw else None
                if sock_path is not None:
                    verify_uds_socket_ownership(sock_path)
                elif endpoint.startswith(("http://", "https://")) and readiness_fn is None:
                    eng_proc = state.get("engine_process")
                    eng_pid = int(eng_proc["pid"]) if isinstance(eng_proc, Mapping) and isinstance(eng_proc.get("pid"), int) else None
                    verify_loopback_tcp_listener_ownership(endpoint, expected_pid=eng_pid)
                api_key = _read_engine_api_key(key_raw if isinstance(key_raw, str) else None)
                holder_inc = observer(effective_holder_pid)
                if holder_inc is None:
                    raise LocalModelError(
                        "local_model_store_untrusted",
                        f"cannot inspect holder process {effective_holder_pid}",
                    )
                holder_id = f"h-{secrets.token_hex(12)}"
                holders = dict(state.get("holders") or {})
                holders[holder_id] = {
                    "holder_id": holder_id,
                    **holder_inc,
                    "acquired_at": _utc_now(),
                }
                state["holders"] = holders
                if keep_alive:
                    state["keep_alive"] = True
                state["updated_at"] = _utc_now()
                _write_shared_state(csk_home, profile.id, state)
                return LocalModelLease(
                    csk_home=csk_home,
                    profile=profile,
                    lifecycle="managed_shared",
                    endpoint=endpoint,
                    socket_path=sock_path,
                    api_key=api_key,
                    holder_id=holder_id,
                    instance_generation=int(state["instance_generation"]),
                    spawned=False,
                    engine_process=dict(state["engine_process"]) if isinstance(state.get("engine_process"), dict) else None,
                    api_key_file=key_path,
                    _incarnation_fn=incarnation_fn,
                )
            else:
                # Elected starter: spawn fresh instance_generation = prev_gen + 1.
                holder_inc = observer(effective_holder_pid)
                if holder_inc is None:
                    raise LocalModelError(
                        "local_model_store_untrusted",
                        f"cannot inspect holder process {effective_holder_pid}",
                    )
                eng_inc, sock_path, endpoint, key_file, api_key = _spawn_managed_engine_instance(
                    csk_home,
                    profile,
                    posture=cfg.security_posture,
                    sensitive_egress=sensitive,
                    spawn_fn=spawn_fn,
                    readiness_fn=readiness_fn,
                    incarnation_fn=incarnation_fn,
                    ready_timeout_seconds=ready_timeout_seconds,
                )
                new_gen = prev_gen + 1
                holder_id = f"h-{secrets.token_hex(12)}"
                now = _utc_now()
                new_state: dict[str, Any] = {
                    "schema_version": SHARED_STATE_SCHEMA_VERSION,
                    "model_id": profile.id,
                    "instance_generation": new_gen,
                    "state": "running",
                    "engine": profile.engine,
                    "endpoint": endpoint,
                    "socket_path": str(sock_path) if sock_path else None,
                    "api_key_file": str(key_file) if key_file else None,
                    "engine_process": eng_inc,
                    "launch_fingerprint": expected_fp,
                    "weights_sha256": profile.weights_sha256,
                    "bundle_sha256": profile.bundle_sha256,
                    "blob_digests": sorted(profile.all_referenced_digests()),
                    "keep_alive": bool(keep_alive),
                    "started_at": now,
                    "updated_at": now,
                    "holders": {
                        holder_id: {
                            "holder_id": holder_id,
                            **holder_inc,
                            "acquired_at": now,
                        }
                    },
                }
                try:
                    _write_shared_state(csk_home, profile.id, new_state)
                except BaseException:
                    _terminate_verified_process(eng_inc, incarnation_fn=incarnation_fn)
                    _cleanup_runtime_files(
                        str(sock_path) if sock_path else None,
                        str(key_file) if key_file else None,
                    )
                    raise
                return LocalModelLease(
                    csk_home=csk_home,
                    profile=profile,
                    lifecycle="managed_shared",
                    endpoint=endpoint,
                    socket_path=sock_path,
                    api_key=api_key,
                    holder_id=holder_id,
                    instance_generation=new_gen,
                    spawned=True,
                    engine_process=eng_inc,
                    api_key_file=key_file,
                    _incarnation_fn=incarnation_fn,
                )

        # Released lock while waiting on draining instance; sleep briefly and retry.
        time.sleep(min(0.05, max(0.005, drain_deadline - time.monotonic())))


def release_local_model_lease(lease: LocalModelLease) -> None:
    """Release an acquired ``LocalModelLease`` cleanly."""
    if lease.lifecycle == "attached":
        return

    if lease.lifecycle == "managed_per_session":
        _terminate_verified_process(lease.engine_process, incarnation_fn=lease._incarnation_fn)
        _cleanup_runtime_files(
            str(lease.socket_path) if lease.socket_path else None,
            str(lease.api_key_file) if lease.api_key_file else None,
        )
        if lease.session_id:
            with contextlib.suppress(OSError):
                session_state_path(lease.csk_home, lease.session_id).unlink(missing_ok=True)
        return

    with LocalModelLock(lease.csk_home, lease.profile.id):
        state = _read_shared_state(lease.csk_home, lease.profile.id)
        if state is None:
            return
        if int(state.get("instance_generation", 0)) != lease.instance_generation:
            return
        holders = dict(state.get("holders") or {})
        if lease.holder_id:
            holders.pop(lease.holder_id, None)
        state["holders"] = holders
        _reap_shared_state_in_place(state, incarnation_fn=lease._incarnation_fn)

        remaining = state.get("holders", {})
        has_live = isinstance(remaining, dict) and bool(remaining)
        cur_state = state.get("state")
        if cur_state == "draining" and not has_live:
            _terminate_verified_process(state.get("engine_process"), incarnation_fn=lease._incarnation_fn)
            _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
            state["state"] = "stopped"
            state["engine_process"] = None
            state["socket_path"] = None
            state["api_key_file"] = None
            state["endpoint"] = None
            state["holders"] = {}
            state["keep_alive"] = False
        elif cur_state == "running" and not has_live and not bool(state.get("keep_alive", False)):
            state["state"] = "draining"
            _write_shared_state(lease.csk_home, lease.profile.id, state)
            _terminate_verified_process(state.get("engine_process"), incarnation_fn=lease._incarnation_fn)
            _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
            state["state"] = "stopped"
            state["engine_process"] = None
            state["socket_path"] = None
            state["api_key_file"] = None
            state["endpoint"] = None
            state["holders"] = {}
        state["updated_at"] = _utc_now()
        _write_shared_state(lease.csk_home, lease.profile.id, state)


def start_shared_local_model(
    csk_home: Path,
    profile: LocalModelProfile,
    cfg: config.GlobalConfig,
    *,
    spawn_fn: SpawnEngineFn | None = None,
    readiness_fn: ReadinessFn | None = None,
    incarnation_fn: IncarnationFn | None = None,
    ready_timeout_seconds: float = DEFAULT_ENGINE_READY_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Start (or verify already running) a ``managed_shared`` engine with ``keep_alive=True``."""
    enforce_local_model_policy(cfg, profile)
    if profile.lifecycle == "attached":
        assert profile.attached_endpoint is not None
        norm_url, uds_path = validate_attached_endpoint(profile.attached_endpoint)
        if uds_path is not None:
            verify_uds_socket_ownership(uds_path)
        else:
            verify_loopback_tcp_listener_ownership(norm_url, expected_pid=None)
        return {
            "id": profile.id,
            "lifecycle": "attached",
            "state": "attached",
            "endpoint": norm_url,
            "spawned": False,
            "containment": TIER1_CONTAINMENT_LABEL,
        }
    if profile.lifecycle == "managed_per_session":
        raise LocalModelError(
            "local_model_config_invalid",
            f"local model {profile.id!r} uses lifecycle 'managed_per_session' and starts automatically per 'csk run'",
        )

    sensitive = bool(cfg.network.sensitive_egress)
    expected_fp = _compute_shared_launch_fingerprint(
        profile,
        posture=cfg.security_posture,
        sensitive_egress=sensitive,
    )
    with LocalModelLock(csk_home, profile.id):
        state = _read_shared_state(csk_home, profile.id)
        prev_gen = 0
        if state is not None:
            prev_gen = int(state.get("instance_generation", 0))
            mutated, _ = _reap_shared_state_in_place(state, incarnation_fn=incarnation_fn)
            if mutated:
                _write_shared_state(csk_home, profile.id, state)

        if state is not None and state.get("state") == "draining":
            holders = state.get("holders", {})
            if isinstance(holders, dict) and holders:
                raise LocalModelError(
                    "local_model_draining",
                    f"local model {profile.id!r} is draining with {len(holders)} active holder(s)",
                )
            _terminate_verified_process(state.get("engine_process"), incarnation_fn=incarnation_fn)
            _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
            state["state"] = "stopped"
            state["engine_process"] = None
            state["socket_path"] = None
            state["api_key_file"] = None
            state["endpoint"] = None
            state["holders"] = {}

        if state is not None and state.get("state") == "running":
            if state.get("launch_fingerprint") != expected_fp:
                holders = state.get("holders", {})
                if isinstance(holders, dict) and holders:
                    pids_note = _format_holder_pids(holders)
                    raise LocalModelError(
                        "local_model_holders_active",
                        f"running managed_shared local model {profile.id!r} has a different "
                        f"(policy, argv, posture) configuration with {len(holders)} active holder(s)"
                        f"{pids_note}; stop it before relaunching",
                    )
                _terminate_verified_process(state.get("engine_process"), incarnation_fn=incarnation_fn)
                _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
                state["state"] = "stopped"
                state["engine_process"] = None
                state["socket_path"] = None
                state["api_key_file"] = None
                state["endpoint"] = None
                state["holders"] = {}
                state["keep_alive"] = False
                state["launch_fingerprint"] = None
                state["updated_at"] = _utc_now()
                _write_shared_state(csk_home, profile.id, state)

        if state is not None and state.get("state") == "running":
            sock_raw = state.get("socket_path")
            ep_raw = str(state.get("endpoint") or "")
            if isinstance(sock_raw, str) and sock_raw:
                verify_uds_socket_ownership(Path(sock_raw))
            elif ep_raw.startswith(("http://", "https://")) and readiness_fn is None:
                eng_proc = state.get("engine_process")
                eng_pid = int(eng_proc["pid"]) if isinstance(eng_proc, Mapping) and isinstance(eng_proc.get("pid"), int) else None
                verify_loopback_tcp_listener_ownership(ep_raw, expected_pid=eng_pid)
            state["keep_alive"] = True
            state["updated_at"] = _utc_now()
            _write_shared_state(csk_home, profile.id, state)
            return {
                "id": profile.id,
                "lifecycle": "managed_shared",
                "state": "running",
                "instance_generation": int(state["instance_generation"]),
                "endpoint": state.get("endpoint"),
                "socket_path": state.get("socket_path"),
                "live_holders": len(state.get("holders", {})),
                "spawned": False,
                "containment": TIER1_CONTAINMENT_LABEL,
            }

        eng_inc, sock_path, endpoint, key_file, _ = _spawn_managed_engine_instance(
            csk_home,
            profile,
            posture=cfg.security_posture,
            sensitive_egress=sensitive,
            spawn_fn=spawn_fn,
            readiness_fn=readiness_fn,
            incarnation_fn=incarnation_fn,
            ready_timeout_seconds=ready_timeout_seconds,
        )
        new_gen = prev_gen + 1
        now = _utc_now()
        new_state: dict[str, Any] = {
            "schema_version": SHARED_STATE_SCHEMA_VERSION,
            "model_id": profile.id,
            "instance_generation": new_gen,
            "state": "running",
            "engine": profile.engine,
            "endpoint": endpoint,
            "socket_path": str(sock_path) if sock_path else None,
            "api_key_file": str(key_file) if key_file else None,
            "engine_process": eng_inc,
            "launch_fingerprint": expected_fp,
            "weights_sha256": profile.weights_sha256,
            "bundle_sha256": profile.bundle_sha256,
            "blob_digests": sorted(profile.all_referenced_digests()),
            "keep_alive": True,
            "started_at": now,
            "updated_at": now,
            "holders": {},
        }
        try:
            _write_shared_state(csk_home, profile.id, new_state)
        except BaseException:
            _terminate_verified_process(eng_inc, incarnation_fn=incarnation_fn)
            _cleanup_runtime_files(
                str(sock_path) if sock_path else None,
                str(key_file) if key_file else None,
            )
            raise
        return {
            "id": profile.id,
            "lifecycle": "managed_shared",
            "state": "running",
            "instance_generation": new_gen,
            "endpoint": endpoint,
            "socket_path": str(sock_path) if sock_path else None,
            "live_holders": 0,
            "spawned": True,
            "containment": TIER1_CONTAINMENT_LABEL,
        }


def drain_shared_local_model(
    csk_home: Path,
    model_id: str,
    *,
    incarnation_fn: IncarnationFn | None = None,
) -> dict[str, Any]:
    """Atomically transition a ``managed_shared`` engine from ``running`` to ``draining`` (or ``stopped``)."""
    valid_id = _validate_model_id(model_id, code="local_model_unknown")
    with LocalModelLock(csk_home, valid_id):
        state = _read_shared_state(csk_home, valid_id)
        if state is None or state.get("state") == "stopped":
            return {
                "id": valid_id,
                "state": "stopped",
                "instance_generation": int(state.get("instance_generation", 0)) if state else 0,
                "live_holders": 0,
                "reaped_holders": [],
            }
        _, reaped = _reap_shared_state_in_place(state, incarnation_fn=incarnation_fn)
        if state.get("state") == "stopped":
            _write_shared_state(csk_home, valid_id, state)
            return {
                "id": valid_id,
                "state": "stopped",
                "instance_generation": int(state.get("instance_generation", 0)),
                "live_holders": 0,
                "reaped_holders": reaped,
            }
        holders = state.get("holders", {})
        live_count = len(holders) if isinstance(holders, dict) else 0
        state["keep_alive"] = False
        if live_count > 0:
            state["state"] = "draining"
            state["updated_at"] = _utc_now()
            _write_shared_state(csk_home, valid_id, state)
            return {
                "id": valid_id,
                "state": "draining",
                "instance_generation": int(state.get("instance_generation", 0)),
                "live_holders": live_count,
                "reaped_holders": reaped,
            }
        _terminate_verified_process(state.get("engine_process"), incarnation_fn=incarnation_fn)
        _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
        state["state"] = "stopped"
        state["engine_process"] = None
        state["socket_path"] = None
        state["api_key_file"] = None
        state["endpoint"] = None
        state["holders"] = {}
        state["updated_at"] = _utc_now()
        _write_shared_state(csk_home, valid_id, state)
        return {
            "id": valid_id,
            "state": "stopped",
            "instance_generation": int(state.get("instance_generation", 0)),
            "live_holders": 0,
            "reaped_holders": reaped,
        }


def stop_shared_local_model(
    csk_home: Path,
    profile: LocalModelProfile,
    *,
    force: bool = False,
    incarnation_fn: IncarnationFn | None = None,
) -> dict[str, Any]:
    """Stop a ``managed_shared`` local model; refuses ``local_model_holders_active`` if live holders exist.

    NEVER terminates attached endpoints or unverified/reused PIDs.
    """
    if profile.lifecycle == "attached":
        return {
            "id": profile.id,
            "lifecycle": "attached",
            "stopped": False,
            "state": "attached",
            "note": "attached endpoint is externally managed and was not terminated",
            "containment": TIER1_CONTAINMENT_LABEL,
        }
    if profile.lifecycle == "managed_per_session":
        return {
            "id": profile.id,
            "lifecycle": "managed_per_session",
            "stopped": False,
            "state": "per_session",
            "note": "managed_per_session engines are terminated automatically on session exit",
            "containment": TIER1_CONTAINMENT_LABEL,
        }

    with LocalModelLock(csk_home, profile.id):
        state = _read_shared_state(csk_home, profile.id)
        if state is None:
            return {
                "id": profile.id,
                "lifecycle": "managed_shared",
                "stopped": False,
                "state": "stopped",
                "instance_generation": 0,
                "live_holders": 0,
                "reaped_holders": [],
                "containment": TIER1_CONTAINMENT_LABEL,
            }
        mutated, reaped = _reap_shared_state_in_place(state, incarnation_fn=incarnation_fn)
        if state.get("state") == "stopped":
            if mutated:
                _write_shared_state(csk_home, profile.id, state)
            return {
                "id": profile.id,
                "lifecycle": "managed_shared",
                "stopped": False,
                "state": "stopped",
                "instance_generation": int(state.get("instance_generation", 0)),
                "live_holders": 0,
                "reaped_holders": reaped,
                "containment": TIER1_CONTAINMENT_LABEL,
            }

        holders = state.get("holders", {})
        live_count = len(holders) if isinstance(holders, dict) else 0
        if live_count > 0 and not force:
            if mutated:
                _write_shared_state(csk_home, profile.id, state)
            pids_note = _format_holder_pids(holders) if isinstance(holders, Mapping) else ""
            raise LocalModelError(
                "local_model_holders_active",
                f"local model {profile.id!r} has {live_count} active holder(s){pids_note}; pass --force to terminate",
            )

        terminated = _terminate_verified_process(state.get("engine_process"), incarnation_fn=incarnation_fn)
        _cleanup_runtime_files(state.get("socket_path"), state.get("api_key_file"))
        state["state"] = "stopped"
        state["engine_process"] = None
        state["socket_path"] = None
        state["api_key_file"] = None
        state["endpoint"] = None
        state["holders"] = {}
        state["keep_alive"] = False
        state["updated_at"] = _utc_now()
        _write_shared_state(csk_home, profile.id, state)
        return {
            "id": profile.id,
            "lifecycle": "managed_shared",
            "stopped": True,
            "forced": bool(force and live_count > 0),
            "terminated_process": terminated,
            "state": "stopped",
            "instance_generation": int(state.get("instance_generation", 0)),
            "live_holders": 0,
            "previous_holders": live_count,
            "reaped_holders": reaped,
            "containment": TIER1_CONTAINMENT_LABEL,
        }


def open_local_model_session(
    csk_home: Path,
    model_id: str,
    cfg: config.GlobalConfig,
    *,
    session_dir: Path | None = None,
    holder_pid: int | None = None,
    wait_if_draining_seconds: float = 0.0,
    spawn_fn: SpawnEngineFn | None = None,
    readiness_fn: ReadinessFn | None = None,
    incarnation_fn: IncarnationFn | None = None,
    ready_timeout_seconds: float = DEFAULT_ENGINE_READY_TIMEOUT_SECONDS,
) -> LocalModelSession:
    """Acquire ``LocalModelLease``, start ``LocalModelProxyServer``, and build ``LocalModelBinding``."""
    profile = get_local_model_profile(csk_home, model_id)
    lease = acquire_local_model_lease(
        csk_home,
        profile,
        cfg,
        holder_pid=holder_pid,
        keep_alive=False,
        wait_if_draining_seconds=wait_if_draining_seconds,
        spawn_fn=spawn_fn,
        readiness_fn=readiness_fn,
        incarnation_fn=incarnation_fn,
        ready_timeout_seconds=ready_timeout_seconds,
    )
    proxy: LocalModelProxyServer | None = None
    try:
        if lease.socket_path is not None:
            proxy = LocalModelProxyServer(
                uds_path=lease.socket_path,
                engine_api_key=lease.api_key or None,
            )
        else:
            proxy = LocalModelProxyServer(
                upstream_url=lease.endpoint,
                engine_api_key=lease.api_key or None,
            )
        proxy.start()
        binding = build_local_model_binding(
            profile,
            proxy=proxy,
            session_dir=session_dir,
            offline=False,
        )
        return LocalModelSession(
            profile=profile,
            lease=lease,
            proxy=proxy,
            binding=binding,
        )
    except BaseException:
        if proxy is not None:
            with contextlib.suppress(Exception):
                proxy.stop()
        with contextlib.suppress(Exception):
            lease.release()
        raise


def inspect_local_model_status(
    csk_home: Path,
    profile: LocalModelProfile,
    *,
    incarnation_fn: IncarnationFn | None = None,
) -> dict[str, Any]:
    """Strictly read-only status snapshot for one ``LocalModelProfile`` (0 writes)."""
    base: dict[str, Any] = {
        "id": profile.id,
        "engine": profile.engine,
        "lifecycle": profile.lifecycle,
        "admin_pinned": profile.admin_pinned,
        "source_layer": profile.source_layer,
        "dialects": list(profile.dialects),
        "preset": profile.preset,
        "quant": profile.quant,
        "containment": TIER1_CONTAINMENT_LABEL,
    }
    if profile.lifecycle == "attached":
        base.update(
            {
                "state": "attached",
                "endpoint": profile.attached_endpoint,
                "instance_generation": 0,
                "live_holders": 0,
                "stale_holders": 0,
            }
        )
        return base

    if profile.lifecycle == "managed_per_session":
        active_sessions = 0
        sdir = sessions_state_dir(csk_home)
        if sdir.is_dir() and not sdir.is_symlink():
            for entry in sorted(sdir.iterdir()):
                if entry.suffix != ".json":
                    continue
                try:
                    raw = _read_private_regular_bytes(entry, max_bytes=_MAX_STATE_BYTES)
                    doc = protocol_json.loads(raw)
                except (FileNotFoundError, LocalModelError, protocol_json.ProtocolJSONError):
                    continue
                if isinstance(doc, dict) and doc.get("model_id") == profile.id:
                    if is_incarnation_alive(doc.get("engine_process"), incarnation_fn=incarnation_fn):
                        active_sessions += 1
        base.update(
            {
                "state": "active" if active_sessions > 0 else "stopped",
                "active_sessions": active_sessions,
                "instance_generation": 0,
                "live_holders": active_sessions,
                "stale_holders": 0,
            }
        )
        return base

    state = _read_shared_state(csk_home, profile.id)
    if state is None:
        base.update(
            {
                "state": "stopped",
                "instance_generation": 0,
                "endpoint": None,
                "socket_path": None,
                "live_holders": 0,
                "stale_holders": 0,
                "engine_alive": False,
            }
        )
        return base

    engine_alive = is_incarnation_alive(state.get("engine_process"), incarnation_fn=incarnation_fn)
    holders = state.get("holders", {})
    live_holders = 0
    stale_holders = 0
    if isinstance(holders, dict):
        for hrec in holders.values():
            if is_incarnation_alive(hrec, incarnation_fn=incarnation_fn):
                live_holders += 1
            else:
                stale_holders += 1

    reported_state = str(state.get("state") or "stopped")
    if reported_state in {"running", "draining"} and not engine_alive:
        reported_state = "stopped"
        live_holders = 0

    base.update(
        {
            "state": reported_state,
            "instance_generation": int(state.get("instance_generation", 0)),
            "endpoint": state.get("endpoint") if engine_alive else None,
            "socket_path": state.get("socket_path") if engine_alive else None,
            "live_holders": live_holders,
            "stale_holders": stale_holders,
            "engine_alive": engine_alive,
            "keep_alive": bool(state.get("keep_alive", False)),
        }
    )
    return base


# ---------------------------------------------------------------------------
# Complete 5-Root GC Protection for --purge-blobs
# ---------------------------------------------------------------------------


def _extract_digests_from_object(obj: Any) -> set[str]:
    """Recursively extract all 64-hex SHA-256 digests referenced in a JSON object."""
    found: set[str] = set()
    if isinstance(obj, str):
        stripped = obj.strip()
        if stripped.startswith("sha256:"):
            stripped = stripped[len("sha256:") :]
        if _HEX64_RE.fullmatch(stripped):
            found.add(stripped.lower())
        else:
            for match in _HEX64_SEARCH_RE.findall(stripped):
                found.add(match.lower())
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            found.update(_extract_digests_from_object(k))
            found.update(_extract_digests_from_object(v))
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            found.update(_extract_digests_from_object(item))
    return found


def _scan_dir_for_gc_digests(root_dir: Path, *, root_prefix: str) -> dict[str, set[str]]:
    """Scan ``models/staging/`` or ``models/journals/`` metadata fail-closed for referenced SHA-256 digests.

    Reads small ``<stage_id>.json`` metadata and journal JSON files ONLY (never
    hashing multi-GB ``.part`` or binary weight files while holding the
    ``_registry`` lock) and tolerates ``FileNotFoundError`` cleanly when a
    concurrent staging directory or journal finishes and tears down mid-scan.
    """
    protected: dict[str, set[str]] = {}
    if not os.path.lexists(root_dir):
        return protected
    try:
        info = root_dir.lstat()
    except FileNotFoundError:
        return protected
    except OSError as exc:
        raise LocalModelError("local_model_gc_uncertain", f"cannot inspect GC root {root_dir}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise LocalModelError("local_model_gc_uncertain", f"untrusted GC root {root_dir}")

    try:
        entries = sorted(root_dir.iterdir())
    except FileNotFoundError:
        return protected
    except OSError as exc:
        raise LocalModelError("local_model_gc_uncertain", f"cannot list GC root {root_dir}: {exc}") from exc

    def _read_gc_json_file(fpath: Path) -> set[str]:
        try:
            finfo = fpath.lstat()
        except FileNotFoundError:
            return set()
        except OSError as exc:
            raise LocalModelError("local_model_gc_uncertain", f"cannot stat {fpath}: {exc}") from exc
        if stat.S_ISLNK(finfo.st_mode):
            raise LocalModelError("local_model_gc_uncertain", f"symlink refused inside GC root: {fpath}")
        if not stat.S_ISREG(finfo.st_mode):
            return set()
        if finfo.st_size > _MAX_STATE_BYTES:
            raise LocalModelError("local_model_gc_uncertain", f"GC metadata file exceeds size limit: {fpath}")
        try:
            raw = protocol_json.read_bytes(fpath, follow_symlinks=False)
        except FileNotFoundError:
            return set()
        except OSError as exc:
            raise LocalModelError("local_model_gc_uncertain", f"unreadable GC metadata {fpath}: {exc}") from exc
        try:
            parsed = protocol_json.loads(raw)
        except protocol_json.ProtocolJSONError as exc:
            raise LocalModelError("local_model_gc_uncertain", f"corrupt GC metadata {fpath}: {exc}") from exc
        return _extract_digests_from_object(parsed)

    for entry in entries:
        label = f"{root_prefix}:{entry.name}"
        try:
            einfo = entry.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise LocalModelError("local_model_gc_uncertain", f"cannot stat GC entry {entry}: {exc}") from exc
        if stat.S_ISLNK(einfo.st_mode):
            raise LocalModelError("local_model_gc_uncertain", f"symlink refused inside GC root: {entry}")

        digests = set(_HEX64_SEARCH_RE.findall(entry.name))
        if stat.S_ISREG(einfo.st_mode):
            if entry.suffix == ".json":
                digests.update(_read_gc_json_file(entry))
        elif stat.S_ISDIR(einfo.st_mode):
            # When the standard sibling <stage_id>.json metadata file exists, its digests
            # are read directly from that JSON file without walking/hashing staged .part files.
            sibling_meta = root_dir / f"{entry.name}.json"
            if os.path.lexists(sibling_meta):
                digests.update(_read_gc_json_file(sibling_meta))
            else:
                # Fallback for subdirectories without a sibling metadata file: inspect only
                # small .json metadata files and filename hex64 tokens (never hash .part/weights).
                for root_s, dirs, files in os.walk(entry, followlinks=False):
                    rp = Path(root_s)
                    for dname in dirs:
                        digests.update(_HEX64_SEARCH_RE.findall(dname))
                        dpath = rp / dname
                        try:
                            if stat.S_ISLNK(dpath.lstat().st_mode):
                                raise LocalModelError("local_model_gc_uncertain", f"symlink refused inside GC root: {dpath}")
                        except FileNotFoundError:
                            continue
                    for fname in files:
                        digests.update(_HEX64_SEARCH_RE.findall(fname))
                        if fname.endswith(".json"):
                            digests.update(_read_gc_json_file(rp / fname))

        for d in digests:
            protected.setdefault(d.lower(), set()).add(label)
    return protected


def collect_gc_protected_blobs(
    csk_home: Path,
    *,
    incarnation_fn: IncarnationFn | None = None,
) -> dict[str, set[str]]:
    """Collect all CAS SHA-256 digests protected by ALL 5 GC roots.

    Roots:
      1. Installed local-model profiles (``local-models.json`` + system profiles)
      2. Active ``managed_shared`` engine leases/state (``state/local-models/shared/``)
      3. Active ``managed_per_session`` engine records (``state/local-models/sessions/``)
      4. In-progress staging installs (``models/staging/``)
      5. Pending publication journals (``models/journals/``)
    """
    protected: dict[str, set[str]] = {}

    def _add(digest: str, root_label: str) -> None:
        norm = digest.lower()
        if _HEX64_RE.fullmatch(norm):
            protected.setdefault(norm, set()).add(root_label)

    # Root 1: Installed local-model profiles (user + system).
    for mid, prof in load_local_models(csk_home).items():
        for digest in prof.all_referenced_digests():
            _add(digest, f"installed_profile:{mid}")

    # Root 2: Active managed_shared engine state / leases.
    s_shared = shared_state_dir(csk_home)
    if os.path.lexists(s_shared):
        sinfo = s_shared.lstat()
        if stat.S_ISLNK(sinfo.st_mode) or not stat.S_ISDIR(sinfo.st_mode):
            raise LocalModelError("local_model_gc_uncertain", f"untrusted shared state dir {s_shared}")
        for entry in sorted(s_shared.iterdir()):
            if entry.suffix != ".json":
                continue
            try:
                raw = _read_private_regular_bytes(entry, max_bytes=_MAX_STATE_BYTES)
            except FileNotFoundError:
                continue
            try:
                doc = protocol_json.loads(raw)
            except protocol_json.ProtocolJSONError as exc:
                raise LocalModelError("local_model_gc_uncertain", f"corrupt shared state {entry}: {exc}") from exc
            if not isinstance(doc, dict):
                raise LocalModelError("local_model_gc_uncertain", f"invalid shared state {entry}")
            eng_alive = is_incarnation_alive(doc.get("engine_process"), incarnation_fn=incarnation_fn)
            holders = doc.get("holders", {})
            any_holder_alive = isinstance(holders, dict) and any(
                is_incarnation_alive(h, incarnation_fn=incarnation_fn) for h in holders.values()
            )
            if doc.get("state") != "stopped" or eng_alive or any_holder_alive:
                label = f"managed_shared:{doc.get('model_id') or entry.stem}"
                for d in _extract_digests_from_object(
                    {
                        "weights_sha256": doc.get("weights_sha256"),
                        "bundle_sha256": doc.get("bundle_sha256"),
                        "blob_digests": doc.get("blob_digests"),
                    }
                ):
                    _add(d, label)

    # Root 3: Active managed_per_session engine records.
    s_sess = sessions_state_dir(csk_home)
    if os.path.lexists(s_sess):
        sinfo = s_sess.lstat()
        if stat.S_ISLNK(sinfo.st_mode) or not stat.S_ISDIR(sinfo.st_mode):
            raise LocalModelError("local_model_gc_uncertain", f"untrusted sessions state dir {s_sess}")
        for entry in sorted(s_sess.iterdir()):
            if entry.suffix != ".json":
                continue
            try:
                raw = _read_private_regular_bytes(entry, max_bytes=_MAX_STATE_BYTES)
            except FileNotFoundError:
                continue
            try:
                doc = protocol_json.loads(raw)
            except protocol_json.ProtocolJSONError as exc:
                raise LocalModelError("local_model_gc_uncertain", f"corrupt session state {entry}: {exc}") from exc
            if not isinstance(doc, dict):
                raise LocalModelError("local_model_gc_uncertain", f"invalid session state {entry}")
            eng_alive = is_incarnation_alive(doc.get("engine_process"), incarnation_fn=incarnation_fn)
            holder_alive = is_incarnation_alive(doc.get("holder_process"), incarnation_fn=incarnation_fn)
            if eng_alive or holder_alive:
                label = f"managed_per_session:{doc.get('session_id') or entry.stem}"
                for d in _extract_digests_from_object(
                    {
                        "weights_sha256": doc.get("weights_sha256"),
                        "bundle_sha256": doc.get("bundle_sha256"),
                        "blob_digests": doc.get("blob_digests"),
                    }
                ):
                    _add(d, label)

    # Root 4: In-progress staging installs (models/staging/).
    for d, labels in _scan_dir_for_gc_digests(models_staging_dir(csk_home), root_prefix="staging").items():
        protected.setdefault(d, set()).update(labels)

    # Root 5: Pending publication journals (models/journals/).
    for d, labels in _scan_dir_for_gc_digests(models_journals_dir(csk_home), root_prefix="journal").items():
        protected.setdefault(d, set()).update(labels)

    # Defense-in-depth: union with model_fetchers staging/journal index.
    for d in model_fetchers.collect_staging_and_journal_digests(csk_home):
        if d not in protected:
            protected.setdefault(d, set()).add("staging_or_journal")

    return protected


def purge_unreferenced_blobs(
    csk_home: Path,
    *,
    candidate_digests: Collection[str] | None = None,
    incarnation_fn: IncarnationFn | None = None,
    lock_held: bool = False,
) -> dict[str, Any]:
    """Delete unreferenced CAS blobs under ``models/blobs/sha256/`` protecting ALL 5 GC roots."""

    def _run_gc() -> dict[str, Any]:
        protected = collect_gc_protected_blobs(csk_home, incarnation_fn=incarnation_fn)
        blobs_root = cas_blobs_dir(csk_home)
        purged: list[str] = []
        preserved: dict[str, list[str]] = {}

        if not os.path.lexists(blobs_root):
            if candidate_digests:
                for cand in sorted({c.lower() for c in candidate_digests}):
                    if cand in protected:
                        preserved[cand] = sorted(protected[cand])
            return {"purged": purged, "preserved": preserved}

        binfo = blobs_root.lstat()
        if stat.S_ISLNK(binfo.st_mode) or not stat.S_ISDIR(binfo.st_mode):
            raise LocalModelError("local_model_store_untrusted", f"blobs directory must not be a symlink: {blobs_root}")

        if candidate_digests is not None:
            targets = sorted({_normalize_sha256_hex(d, field_name="candidate_digest") for d in candidate_digests})
        else:
            targets = sorted(
                entry.name.lower()
                for entry in blobs_root.iterdir()
                if _HEX64_RE.fullmatch(entry.name)
            )

        for digest in targets:
            if digest in protected:
                preserved[digest] = sorted(protected[digest])
                continue
            bpath = blobs_root / digest
            if not os.path.lexists(bpath):
                continue
            info = bpath.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise LocalModelError("local_model_store_untrusted", f"refusing to unlink non-regular blob {bpath}")
            bpath.unlink()
            purged.append(digest)

        return {"purged": purged, "preserved": preserved}

    if lock_held:
        return _run_gc()
    with LocalModelLock(csk_home, "_registry"):
        return _run_gc()


# ---------------------------------------------------------------------------
# Registry Mutations (add, install, remove) & Offline Catalog Search/Recommend
# ---------------------------------------------------------------------------


def search_catalog_models(
    cfg: config.GlobalConfig,
    csk_home: Path,
    *,
    query: str | None = None,
    catalog_name: str | None = None,
) -> list[dict[str, Any]]:
    """Search cached catalog snapshots offline for local model entries (0 network, 0 writes)."""
    records = catalog.load_catalog_records(cfg)
    if catalog_name is not None:
        if catalog_name not in records:
            raise catalog.CatalogError("catalog_unknown", f"unknown catalog {catalog_name!r}")
        target_names = [catalog_name]
    else:
        target_names = sorted(records.keys())

    needle = (query or "").strip().lower()
    results: list[dict[str, Any]] = []
    for cname in target_names:
        try:
            manifest = catalog.load_catalog_manifest(csk_home, cname, posture=cfg.security_posture)
        except catalog.CatalogError:
            if catalog_name is not None:
                raise
            continue
        for mid, entry in sorted(manifest.models.items()):
            haystack_parts = [
                mid,
                cname,
                entry.family,
                entry.description,
                entry.quantization or "",
                entry.architecture or "",
                *entry.engines,
                *entry.tags,
                *entry.capabilities,
                *entry.modalities,
            ]
            haystack = " ".join(haystack_parts).lower()
            if needle and needle not in haystack:
                continue
            quants: list[str] = []
            for art in entry.artifacts:
                q = art.get("quantization") or art.get("quant")
                if isinstance(q, str) and q and q not in quants:
                    quants.append(q)
            if not quants and entry.quantization:
                quants.append(entry.quantization)
            results.append(
                {
                    "ref": f"{cname}/{mid}",
                    "catalog": cname,
                    "id": mid,
                    "family": entry.family,
                    "description": entry.description,
                    "params_billions": entry.params_billions,
                    "quantizations": quants,
                    "engines": list(entry.engines),
                    "presets": sorted(entry.launch_presets.keys()),
                    "tags": list(entry.tags),
                }
            )
    return results


def recommend_catalog_model(
    cfg: config.GlobalConfig,
    csk_home: Path,
    ref: str,
    *,
    hardware: model_hardware.HardwareProfile | None = None,
) -> model_hardware.ModelRecommendationReport:
    """Offline hardware probe + ranked fit estimates for ``<catalog>/<model>`` (0 network, 0 writes)."""
    resolved = catalog.resolve_catalog_entry(cfg, csk_home, ref, kind="model")
    assert isinstance(resolved.entry, catalog.CatalogModelEntry)
    hw = hardware if hardware is not None else model_hardware.probe_hardware()
    return model_hardware.recommend_model_variants(hw, resolved.entry)


def _select_catalog_artifact(
    entry: catalog.CatalogModelEntry,
    quant: str | None,
) -> tuple[dict[str, Any], str]:
    if not entry.artifacts:
        raise LocalModelError(
            "local_model_config_invalid",
            f"catalog model {entry.catalog}/{entry.id} declares no downloadable artifacts",
        )
    wanted = quant.strip().lower() if isinstance(quant, str) and quant.strip() else None
    if wanted is None:
        first = dict(entry.artifacts[0])
        inferred = str(first.get("quantization") or first.get("quant") or entry.quantization or "default").lower()
        return first, inferred
    for art in entry.artifacts:
        art_q = str(art.get("quantization") or art.get("quant") or "").strip().lower()
        if art_q == wanted:
            return dict(art), wanted
    raise LocalModelError(
        "local_model_config_invalid",
        f"catalog model {entry.catalog}/{entry.id} has no artifact for quantization {quant!r}",
    )


def _verify_existing_cas_blob(
    csk_home: Path,
    expected_sha256: str,
    expected_size: int | None = None,
) -> Path | None:
    """Return verified CAS blob path iff it exists, is regular/non-symlink/nlink==1, and matches SHA-256."""
    norm = _normalize_sha256_hex(expected_sha256, field_name="expected_sha256")
    bpath = cas_blob_path(csk_home, norm)
    try:
        info = bpath.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise LocalModelError("local_model_store_untrusted", f"corrupt or linked CAS blob at {bpath}")
    if expected_size is not None and info.st_size != expected_size:
        raise LocalModelError(
            "model_digest_mismatch",
            f"CAS blob size mismatch for {norm}: expected {expected_size}, got {info.st_size}",
        )
    actual_sha, _ = _sha256_regular_file(bpath)
    if actual_sha != norm:
        raise LocalModelError(
            "model_digest_mismatch",
            f"CAS blob digest mismatch for {norm}: computed {actual_sha}",
        )
    return bpath


def validate_harness_local_model_compatibility(ident: str, profile: LocalModelProfile) -> None:
    """Validate harness/dialect compatibility before spawning a managed engine."""
    if ident == "muse":
        raise model_backend.ModelBackendError(
            "local_model_harness_unsupported",
            "muse is not supported under a managed local-model backend",
        )
    if ident == "claude_code" and "anthropic" not in profile.dialects:
        raise model_backend.ModelBackendError(
            "local_model_dialect_unsupported",
            f"local model {profile.id!r} does not advertise 'anthropic' dialect for claude_code",
        )
    if ident == "codex_cli" and "openai_responses" not in profile.dialects:
        raise model_backend.ModelBackendError(
            "local_model_dialect_unsupported",
            "codex_cli requires local model dialect 'openai_responses' with wire_api='responses'",
        )
    if ident in {"opencode", "pi"} and not (
        {"openai_chat", "openai_completions", "openai_responses", "anthropic"} & set(profile.dialects)
    ):
        raise model_backend.ModelBackendError(
            "local_model_dialect_unsupported",
            f"local model {profile.id!r} exposes no {ident}-compatible dialect",
        )
    if ident == "antigravity" and "antigravity" not in profile.dialects:
        raise model_backend.ModelBackendError(
            "local_model_dialect_unsupported",
            f"local model {profile.id!r} does not advertise an 'antigravity' dialect",
        )


def _fetch_artifact_via_fetcher(
    cfg: config.GlobalConfig,
    csk_home: Path,
    artifact: Mapping[str, Any],
    *,
    fetcher_name: str | None = None,
    custom_fetcher: model_fetchers.ModelFetcher | None = None,
    fetch_policy: model_fetchers.FetchPolicy | None = None,
) -> model_fetchers.FetchedBlobResult:
    """Fetch (or reuse from CAS) an artifact via ``model_fetchers.fetch_model_artifact``."""
    spec = model_fetchers.parse_catalog_artifact(artifact, default_fetcher=fetcher_name)
    policy = fetch_policy if fetch_policy is not None else model_fetchers.FetchPolicy.from_config(cfg)
    return model_fetchers.fetch_model_artifact(
        spec,
        csk_home=csk_home,
        policy=policy,
        fetcher=custom_fetcher,
        reuse_cas=True,
        keep_journal=True,
    )


def _resolve_engine_executable(
    engine: str,
    explicit_executable: str | None,
    *,
    csk_home: Path,
    posture: str,
) -> tuple[str, str | None]:
    """Validate executable custody and materialize a verified closure copy in hardened posture."""
    candidate = explicit_executable
    if not candidate:
        default_bin = model_engines.default_binary_for_engine(engine)
        candidate = shutil.which(default_bin)
    if not candidate:
        raise LocalModelError(
            "local_model_engine_missing",
            f"executable for engine {engine!r} not found; supply --executable <path>",
        )
    exe_path = Path(candidate).expanduser()
    if not exe_path.is_absolute():
        resolved = shutil.which(candidate)
        if not resolved:
            raise LocalModelError("local_model_engine_missing", f"engine executable not found: {candidate!r}")
        exe_path = Path(resolved)

    closure = model_engines.prepare_executable_closure(
        exe_path,
        csk_home=csk_home,
        posture=posture,
        create_dirs=(posture == "hardened"),
    )
    return str(closure.launch_executable), (closure.closure_sha256 if posture == "hardened" else None)


def _verify_cas_blob_present_under_lock(csk_home: Path, digest: str) -> None:
    """Fast custody/existence re-verification of a CAS blob under the ``_registry`` lock."""
    bpath = cas_blob_path(csk_home, digest)
    try:
        info = bpath.lstat()
    except FileNotFoundError as exc:
        raise LocalModelError(
            "local_model_store_untrusted",
            f"CAS blob {digest} vanished before profile registration: {bpath}",
        ) from exc
    except OSError as exc:
        raise LocalModelError("local_model_store_untrusted", f"cannot stat CAS blob {bpath}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise LocalModelError("local_model_store_untrusted", f"corrupt or linked CAS blob at {bpath}")
    if sys.platform != "win32" and os.name == "posix" and info.st_uid != os.geteuid():
        raise LocalModelError("local_model_store_untrusted", f"CAS blob owner mismatch at {bpath}")


def _write_cas_reuse_journal(csk_home: Path, digests: Collection[str], *, bundle_sha256: str | None = None) -> Path:
    """Emit a Root 5 publication journal protecting reused CAS digests until profile registration."""
    jdir = models_journals_dir(csk_home)
    _ensure_private_dir(models_root_dir(csk_home), create=True, strict_0700=True)
    _ensure_private_dir(jdir, create=True, strict_0700=True)
    stage_id = f"reuse-{secrets.token_hex(12)}"
    jpath = jdir / f"{stage_id}.json"
    doc = {
        "stage_id": stage_id,
        "status": "reusing",
        "created_at": _utc_now(),
        "bundle_sha256": bundle_sha256,
        "digests": sorted({_normalize_sha256_hex(d, field_name="digest") for d in digests}),
    }
    _atomic_write_0600(jpath, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return jpath


def install_catalog_model(
    cfg: config.GlobalConfig,
    csk_home: Path,
    ref: str,
    *,
    quant: str | None = None,
    preset: str | None = None,
    fetcher: str | None = None,
    engine: str | None = None,
    executable: str | None = None,
    profile_id: str | None = None,
    lifecycle: LifecycleMode = "managed_shared",
    dialects: Sequence[str] | None = None,
    custom_fetcher: model_fetchers.ModelFetcher | None = None,
    fetch_policy: model_fetchers.FetchPolicy | None = None,
    fetch_fn: Callable[..., tuple[Path, str, str | None, tuple[str, ...]]] | None = None,
) -> tuple[LocalModelProfile, bool]:
    """Install a catalog model into CAS + ``local-models.json``, reusing existing CAS blobs with 0 re-download.

    Returns ``(profile, reused_cas_blob)``.
    """
    strict_policy = enforce_local_models_enabled(cfg)
    if strict_policy:
        raise LocalModelError(
            "policy_widening_forbidden",
            "user-level local model installs are forbidden under sensitive_egress or locked System Policy gateway routing "
            "(only admin-pinned System Policy models are admitted)",
        )
    if lifecycle not in {"managed_shared", "managed_per_session"}:
        raise LocalModelError(
            "local_model_config_invalid",
            "install lifecycle must be managed_shared or managed_per_session",
        )

    resolved = catalog.resolve_catalog_entry(cfg, csk_home, ref, kind="model")
    assert isinstance(resolved.entry, catalog.CatalogModelEntry)
    entry = resolved.entry

    chosen_engine = engine or (entry.engines[0] if entry.engines else "llama.cpp")
    if chosen_engine not in MANAGED_ENGINES:
        raise LocalModelError("local_model_config_invalid", f"unsupported managed engine {chosen_engine!r}")
    if entry.engines and chosen_engine not in entry.engines:
        raise LocalModelError(
            "local_model_config_invalid",
            f"model {resolved.ref} does not support engine {chosen_engine!r} (supported: {', '.join(entry.engines)})",
        )
    if (
        (cfg.security_posture == "hardened" or cfg.network.sensitive_egress)
        and chosen_engine in model_engines.HARDENED_REFUSED_TCP_ENGINES
    ):
        raise LocalModelError(
            "local_model_engine_unsupported",
            f"managed loopback TCP engine {chosen_engine!r} is refused in hardened posture or under sensitive_egress; "
            "use llama.cpp or strata",
        )

    artifact, chosen_quant = _select_catalog_artifact(entry, quant)

    chosen_preset = preset
    preset_params: dict[str, Any] = {}
    if entry.launch_presets:
        if chosen_preset is None:
            chosen_preset = "medium_ctx" if "medium_ctx" in entry.launch_presets else sorted(entry.launch_presets)[0]
        if chosen_preset not in entry.launch_presets:
            raise LocalModelError(
                "local_model_config_invalid",
                f"model {resolved.ref} has no launch preset {chosen_preset!r} "
                f"(available: {', '.join(sorted(entry.launch_presets))})",
            )
        preset_params = dict(entry.launch_presets[chosen_preset])
    elif chosen_preset is not None:
        if chosen_preset not in model_engines.DEFAULT_LAUNCH_PRESETS:
            raise LocalModelError("local_model_config_invalid", f"unknown preset {chosen_preset!r}")
        preset_params = model_engines.DEFAULT_LAUNCH_PRESETS[chosen_preset].to_dict()
        if chosen_preset == "max_context" and entry.context_length:
            preset_params["ctx_size"] = entry.context_length
    else:
        chosen_preset = "medium_ctx"
        preset_params = model_engines.DEFAULT_LAUNCH_PRESETS["medium_ctx"].to_dict()
        if entry.context_length and preset_params.get("ctx_size", 16384) > entry.context_length:
            preset_params["ctx_size"] = entry.context_length

    # Validate closed typed launch_presets via model_engines (zero executable/extra_args/shell).
    validated_preset = model_engines.parse_launch_preset(
        preset_params,
        context=f"{resolved.ref}.launch_presets.{chosen_preset}",
    )
    preset_params = validated_preset.to_dict()

    target_id = profile_id or (f"{entry.id}-{chosen_preset}" if chosen_preset else entry.id)
    target_id = _validate_model_id(target_id)
    if target_id in load_system_local_models():
        raise LocalModelError(
            "policy_widening_forbidden",
            f"local model {target_id!r} is admin-pinned by system policy and cannot be overwritten",
        )

    exe_path_str, closure_sha = _resolve_engine_executable(
        chosen_engine,
        executable,
        csk_home=csk_home,
        posture=cfg.security_posture,
    )

    reused_cas = False
    weights_path: Path
    weights_sha: str
    bundle_sha: str | None = None
    blob_digests: tuple[str, ...]
    journal_path: Path | None = None

    try:
        if fetch_fn is not None:
            expected_sha = artifact.get("sha256") or artifact.get("expected_sha256")
            expected_size_raw = artifact.get("expected_size") if "expected_size" in artifact else artifact.get("size")
            expected_size = (
                int(expected_size_raw)
                if isinstance(expected_size_raw, int) and not isinstance(expected_size_raw, bool) and expected_size_raw > 0
                else None
            )
            norm_expected = (
                _normalize_sha256_hex(str(expected_sha), field_name="artifact.sha256")
                if isinstance(expected_sha, str) and expected_sha
                else None
            )
            if norm_expected is not None and os.path.lexists(cas_blob_path(csk_home, norm_expected)):
                journal_path = _write_cas_reuse_journal(csk_home, (norm_expected,))
            existing_cas = (
                _verify_existing_cas_blob(csk_home, norm_expected, expected_size=expected_size)
                if norm_expected is not None
                else None
            )
            if existing_cas is not None and norm_expected is not None:
                reused_cas = True
                weights_path = existing_cas
                weights_sha = norm_expected
                blob_digests = (weights_sha,)
            else:
                model_fetchers.cleanup_publication_journal(journal_path)
                journal_path = None
                weights_path, weights_sha, bundle_sha, blob_digests = fetch_fn(
                    cfg,
                    csk_home,
                    artifact,
                    fetcher_name=fetcher,
                )
        else:
            fetched = _fetch_artifact_via_fetcher(
                cfg,
                csk_home,
                artifact,
                fetcher_name=fetcher,
                custom_fetcher=custom_fetcher,
                fetch_policy=fetch_policy,
            )
            reused_cas = fetched.reused_from_cas
            weights_path = fetched.primary_blob_path
            weights_sha = fetched.primary_sha256
            bundle_sha = fetched.bundle_sha256
            blob_digests = fetched.blob_digests
            journal_path = fetched.journal_path

        chosen_dialects = (
            tuple(dict.fromkeys(dialects))
            if dialects
            else model_engines.supported_dialects_for_engine(chosen_engine)
        )
        profile = LocalModelProfile(
            id=target_id,
            engine=chosen_engine,
            lifecycle=lifecycle,
            weights_path=str(weights_path),
            weights_sha256=weights_sha,
            bundle_sha256=bundle_sha,
            blob_digests=tuple(dict.fromkeys((*blob_digests, weights_sha))),
            executable=exe_path_str,
            executable_closure_sha256=closure_sha,
            runtime_params=preset_params,
            operator_extra_args=(),
            dialects=chosen_dialects,
            served_model_id=entry.id,
            attached_endpoint=None,
            admin_pinned=False,
            source_catalog=resolved.catalog,
            source_model=entry.id,
            quant=chosen_quant,
            preset=chosen_preset,
            operator_acknowledged=True,
            source_layer="user",
        )

        with LocalModelLock(csk_home, "_registry"):
            sys_models = load_system_local_models()
            if target_id in sys_models:
                raise LocalModelError(
                    "policy_widening_forbidden",
                    f"local model {target_id!r} is admin-pinned by system policy and cannot be overwritten",
                )
            if reused_cas or weights_path.parent == cas_blobs_dir(csk_home):
                for digest in profile.blob_digests:
                    _verify_cas_blob_present_under_lock(csk_home, digest)
            user_models = load_user_local_models(csk_home)
            user_models[profile.id] = profile
            save_user_local_models(csk_home, user_models)
    finally:
        model_fetchers.cleanup_publication_journal(journal_path)

    return profile, reused_cas


def add_local_model(
    cfg: config.GlobalConfig,
    csk_home: Path,
    model_id: str,
    *,
    engine: str,
    weights: str | None = None,
    executable: str | None = None,
    attached_url: str | None = None,
    dialects: Sequence[str] | None = None,
    lifecycle: str | None = None,
    preset: str | None = None,
    runtime_params: Mapping[str, Any] | None = None,
    extra_args: Sequence[str] = (),
    served_model_id: str | None = None,
    ack_attached: bool = False,
) -> LocalModelProfile:
    """Register a user-supplied local model or attached loopback/UDS endpoint."""
    valid_id = _validate_model_id(model_id)
    if engine not in SUPPORTED_ENGINES:
        raise LocalModelError("local_model_config_invalid", f"unsupported engine {engine!r}")

    has_attached = attached_url is not None
    has_managed = weights is not None or executable is not None
    if has_attached and has_managed:
        raise LocalModelError(
            "local_model_config_invalid",
            "specify either --attached-url OR (--weights and --executable), not both",
        )
    if not has_attached and not (weights and executable):
        raise LocalModelError(
            "local_model_config_invalid",
            "csk local-model add requires either --attached-url or both --weights and --executable",
        )

    eff_lifecycle: LifecycleMode
    if has_attached:
        if lifecycle is not None and lifecycle != "attached":
            raise LocalModelError("local_model_config_invalid", "--attached-url requires lifecycle 'attached'")
        eff_lifecycle = "attached"
        norm_ep: str | None
        norm_ep, _ = validate_attached_endpoint(attached_url)
        weights_str: str | None = None
        weights_sha: str | None = None
        blob_digests: tuple[str, ...] = ()
        raw_exe_str: str | None = None
    else:
        if lifecycle is None:
            eff_lifecycle = "managed_shared"
        elif lifecycle in {"managed_shared", "managed_per_session"}:
            eff_lifecycle = lifecycle  # type: ignore[assignment]
        else:
            raise LocalModelError("local_model_config_invalid", f"invalid managed lifecycle {lifecycle!r}")
        if engine == "custom":
            raise LocalModelError(
                "local_model_config_invalid",
                "custom engine is only permitted with --attached-url",
            )
        assert weights is not None and executable is not None
        norm_ep = None
        wpath = Path(weights).expanduser()
        if not wpath.exists() or not wpath.is_file():
            raise LocalModelError("local_model_config_invalid", f"weights file does not exist: {wpath}")
        wreal = wpath.resolve(strict=True)
        weights_sha, _ = _sha256_regular_file(wreal)
        weights_str = str(wreal)
        blob_digests = (weights_sha,)
        raw_exe_str = executable

    extra_tuple = tuple(extra_args)
    if extra_tuple and engine != "custom":
        extra_tuple = model_engines.validate_operator_extra_args(
            extra_tuple,
            engine=engine,
            posture=cfg.security_posture,
            sensitive_egress=bool(cfg.network.sensitive_egress),
        )

    validated_runtime: dict[str, Any] = {}
    if runtime_params:
        validated_runtime = model_engines.parse_launch_preset(runtime_params).to_dict()

    chosen_dialects = (
        tuple(dict.fromkeys(dialects))
        if dialects
        else (
            model_engines.supported_dialects_for_engine(engine)
            if engine in MANAGED_ENGINES
            else DEFAULT_DIALECTS
        )
    )

    prelim_profile = LocalModelProfile(
        id=valid_id,
        engine=engine,
        lifecycle=eff_lifecycle,
        weights_path=weights_str,
        weights_sha256=weights_sha,
        bundle_sha256=None,
        blob_digests=blob_digests,
        executable=raw_exe_str,
        executable_closure_sha256=None,
        runtime_params=validated_runtime,
        operator_extra_args=extra_tuple,
        dialects=chosen_dialects,
        served_model_id=served_model_id,
        attached_endpoint=norm_ep,
        admin_pinned=False,
        preset=preset,
        operator_acknowledged=bool(ack_attached or not has_attached),
        source_layer="user",
    )

    # Enforce policy boundaries & system-pin collision BEFORE copying any hardened binary closure!
    enforce_local_model_policy(cfg, prelim_profile, require_attached_ack=True)
    if valid_id in load_system_local_models():
        raise LocalModelError(
            "policy_widening_forbidden",
            f"local model {valid_id!r} is admin-pinned by system policy and cannot be modified",
        )

    exe_str: str | None = None
    closure_sha: str | None = None
    if not has_attached:
        assert executable is not None
        exe_str, closure_sha = _resolve_engine_executable(
            engine,
            executable,
            csk_home=csk_home,
            posture=cfg.security_posture,
        )

    profile = LocalModelProfile(
        id=valid_id,
        engine=engine,
        lifecycle=eff_lifecycle,
        weights_path=weights_str,
        weights_sha256=weights_sha,
        bundle_sha256=None,
        blob_digests=blob_digests,
        executable=exe_str,
        executable_closure_sha256=closure_sha,
        runtime_params=validated_runtime,
        operator_extra_args=extra_tuple,
        dialects=chosen_dialects,
        served_model_id=served_model_id,
        attached_endpoint=norm_ep,
        admin_pinned=False,
        preset=preset,
        operator_acknowledged=bool(ack_attached or not has_attached),
        source_layer="user",
    )

    with LocalModelLock(csk_home, "_registry"):
        sys_models = load_system_local_models()
        if valid_id in sys_models:
            raise LocalModelError(
                "policy_widening_forbidden",
                f"local model {valid_id!r} is admin-pinned by system policy and cannot be modified",
            )
        user_models = load_user_local_models(csk_home)
        user_models[profile.id] = profile
        save_user_local_models(csk_home, user_models)

    return profile


def remove_local_model(
    csk_home: Path,
    model_id: str,
    *,
    purge_blobs: bool = False,
    force: bool = False,
    incarnation_fn: IncarnationFn | None = None,
) -> dict[str, Any]:
    """Remove a user local model profile and optionally GC unreferenced CAS blobs across all 5 roots."""
    valid_id = _validate_model_id(model_id, code="local_model_unknown")
    with LocalModelLock(csk_home, "_registry"):
        sys_models = load_system_local_models()
        if valid_id in sys_models:
            raise LocalModelError(
                "policy_widening_forbidden",
                f"local model {valid_id!r} is admin-pinned by system policy and cannot be removed",
            )
        user_models = load_user_local_models(csk_home)
        profile = user_models.get(valid_id)
        if profile is None:
            raise LocalModelError("local_model_unknown", f"unknown local model {valid_id!r}")

        stop_report: dict[str, Any] | None = None
        if profile.lifecycle == "managed_shared":
            stop_report = stop_shared_local_model(
                csk_home,
                profile,
                force=force,
                incarnation_fn=incarnation_fn,
            )

        candidate_digests = profile.all_referenced_digests()
        user_models.pop(valid_id, None)
        save_user_local_models(csk_home, user_models)

        gc_report: dict[str, Any] = {"purged": [], "preserved": {}}
        if purge_blobs:
            gc_report = purge_unreferenced_blobs(
                csk_home,
                candidate_digests=candidate_digests,
                incarnation_fn=incarnation_fn,
                lock_held=True,
            )

    return {
        "removed": valid_id,
        "stopped": bool(stop_report and stop_report.get("stopped")),
        "purge_blobs": bool(purge_blobs),
        "purged_blobs": gc_report["purged"],
        "preserved_blobs": gc_report["preserved"],
    }


# ---------------------------------------------------------------------------
# Offline Read-Only Doctor Integration
# ---------------------------------------------------------------------------


def collect_local_models_doctor_summary(
    cfg: config.GlobalConfig,
    csk_home: Path,
    *,
    incarnation_fn: IncarnationFn | None = None,
) -> dict[str, Any]:
    """Collect strictly offline, read-only health rows for ``csk doctor``."""
    sys_net, sys_locks = _read_live_system_network()
    allowed = effective_allow_local_models(cfg, sys_net=sys_net, sys_locks=sys_locks)
    sensitive = bool(cfg.network.sensitive_egress or sys_net.get("sensitive_egress") is True)
    profiles = load_local_models(csk_home)

    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = []

    for mid, prof in sorted(profiles.items()):
        st = inspect_local_model_status(csk_home, prof, incarnation_fn=incarnation_fn)
        policy_ok = True
        issue: str | None = None
        try:
            enforce_local_model_policy(cfg, prof, sys_net=sys_net, sys_locks=sys_locks, require_attached_ack=False)
        except LocalModelError as exc:
            policy_ok = False
            issue = exc.code
            warnings.append(f"{mid}: {exc.code}")

        weights_present = True
        executable_present = True
        if prof.lifecycle != "attached":
            if prof.weights_path and not Path(prof.weights_path).is_file():
                weights_present = False
                issue = issue or "weights_missing"
                warnings.append(f"{mid}: weights missing")
            if prof.executable and not Path(prof.executable).is_file():
                executable_present = False
                issue = issue or "executable_missing"
                warnings.append(f"{mid}: executable missing")

        rows.append(
            {
                "id": mid,
                "engine": prof.engine,
                "lifecycle": prof.lifecycle,
                "admin_pinned": prof.admin_pinned,
                "state": st["state"],
                "live_holders": st["live_holders"],
                "stale_holders": st.get("stale_holders", 0),
                "policy_allowed": policy_ok,
                "weights_present": weights_present,
                "executable_present": executable_present,
                "issue": issue,
            }
        )

    if errors:
        status_label = "error"
        detail: str | None = "; ".join(errors)
    elif warnings:
        status_label = "warn"
        detail = "; ".join(warnings)
    else:
        status_label = "ok"
        detail = None

    return {
        "name": "local_models",
        "status": status_label,
        "allow_local_models": allowed,
        "sensitive_egress": sensitive,
        "containment": TIER1_CONTAINMENT_LABEL,
        "count": len(rows),
        "models": rows,
        **({"detail": detail} if detail else {}),
    }


# ---------------------------------------------------------------------------
# CLI Registration & Dispatch (`csk local-model ...`)
# ---------------------------------------------------------------------------


def register_local_model(subparsers: Any) -> None:
    """Register the cross-platform ``csk local-model`` subcommand group on the root CLI parser."""
    lm = subparsers.add_parser(
        "local-model",
        help="Search, recommend, install, and manage local model backends.",
    )
    ops = lm.add_subparsers(dest="local_model_command", required=True)

    # csk local-model search
    srch = ops.add_parser("search", help="Search cached catalogs offline for local models.")
    srch.add_argument("query", nargs="?", default=None, help="optional substring filter")
    srch.add_argument("--catalog", dest="catalog_name", default=None, metavar="NAME", help="filter by catalog name")
    srch.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model recommend
    rec = ops.add_parser("recommend", help="Probe host hardware offline and rank model variants.")
    rec.add_argument("target", metavar="CATALOG/MODEL", help="catalog model reference (<catalog>/<model>)")
    rec.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model install
    inst = ops.add_parser("install", help="Install a catalog model into the local CAS model store.")
    inst.add_argument("target", metavar="CATALOG/MODEL", help="catalog model reference (<catalog>/<model>)")
    inst.add_argument("--quant", default=None, metavar="Q", help="quantization variant (e.g. q4_k_m)")
    inst.add_argument(
        "--preset",
        choices=("low_mem", "medium_ctx", "max_context"),
        default=None,
        help="closed launch preset",
    )
    inst.add_argument(
        "--fetcher",
        choices=("https", "huggingface", "bittorrent", "local_file"),
        default=None,
        help="confined model fetcher",
    )
    inst.add_argument(
        "--engine",
        choices=("llama.cpp", "strata", "mlx-lm", "vllm", "ollama"),
        default=None,
        help="target local inference engine",
    )
    inst.add_argument("--executable", default=None, metavar="PATH", help="path to local engine binary")
    inst.add_argument("--as", dest="alias_id", default=None, metavar="ID", help="local profile identifier")
    inst.add_argument(
        "--lifecycle",
        choices=("managed_shared", "managed_per_session"),
        default="managed_shared",
        help="managed engine lifecycle mode",
    )
    inst.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model add
    add = ops.add_parser("add", help="Register a local model binary/weights or attached loopback/UDS endpoint.")
    add.add_argument("id", help="portable local model profile identifier")
    add.add_argument(
        "--engine",
        required=True,
        choices=("llama.cpp", "strata", "mlx-lm", "vllm", "ollama", "custom"),
        help="inference engine type",
    )
    add.add_argument("--weights", default=None, metavar="PATH", help="path to local model weights")
    add.add_argument("--executable", default=None, metavar="PATH", help="path to engine executable")
    add.add_argument("--attached-url", default=None, metavar="URL", help="attached loopback (127.0.0.1/::1) or unix:// endpoint")
    add.add_argument(
        "--dialect",
        dest="dialects",
        action="append",
        choices=("anthropic", "openai_responses", "openai_chat", "openai_completions", "antigravity"),
        default=[],
        help="advertised API dialect (repeatable)",
    )
    add.add_argument(
        "--lifecycle",
        choices=("managed_shared", "managed_per_session", "attached"),
        default=None,
        help="engine lifecycle mode",
    )
    add.add_argument("--preset", default=None, metavar="NAME", help="optional preset label")
    add.add_argument(
        "--extra-arg",
        dest="extra_args",
        action="append",
        default=[],
        metavar="ARG",
        help="allowlisted benign operator engine argument (repeatable; forbidden in hardened/sensitive_egress)",
    )
    add.add_argument("--served-model-id", default=None, metavar="NAME", help="model identifier sent to harnesses")
    add.add_argument("--ack-attached", action="store_true", help="explicitly acknowledge attached local endpoint")
    add.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model list
    lst = ops.add_parser("list", help="List registered local models (offline, read-only).")
    lst.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model show
    show = ops.add_parser("show", help="Show one registered local model profile (offline, read-only).")
    show.add_argument("id", help="local model profile identifier")
    show.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model start
    start = ops.add_parser("start", help="Start a managed_shared local model engine.")
    start.add_argument("id", help="local model profile identifier")
    start.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model stop
    stop = ops.add_parser("stop", help="Stop a managed_shared local model engine.")
    stop.add_argument("id", help="local model profile identifier")
    stop.add_argument("--force", action="store_true", help="terminate engine even while active holders exist")
    stop.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model status
    st = ops.add_parser("status", help="Show local model runtime status (offline, read-only).")
    st.add_argument("id", nargs="?", default=None, help="optional local model profile identifier")
    st.add_argument("--json", action="store_true", help="print machine-readable JSON")

    # csk local-model remove
    rem = ops.add_parser("remove", help="Remove a user local model profile (and optionally purge unreferenced blobs).")
    rem.add_argument("id", help="local model profile identifier")
    rem.add_argument("--purge-blobs", action="store_true", help="delete CAS blobs not referenced by any of the 5 GC roots")
    rem.add_argument("--force", action="store_true", help="force stop active managed_shared holders before removal")
    rem.add_argument("--json", action="store_true", help="print machine-readable JSON")


def _cmd_search(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    results = search_catalog_models(
        cfg,
        csk_home,
        query=getattr(args, "query", None),
        catalog_name=getattr(args, "catalog_name", None),
    )
    if getattr(args, "json", False):
        print(json.dumps({"models": results, "containment": TIER1_CONTAINMENT_LABEL}, indent=2, sort_keys=True))
    elif not results:
        print("No matching catalog models found.")
    else:
        for row in results:
            quants = ",".join(row["quantizations"]) or "default"
            engines = ",".join(row["engines"]) or "any"
            desc = f" — {terminal_text(row['description'])}" if row["description"] else ""
            print(
                f"{terminal_text(row['ref'])}  engines=[{terminal_text(engines)}]  "
                f"quants=[{terminal_text(quants)}]{desc}"
            )
    return EXIT_OK


def _cmd_recommend(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    report = recommend_catalog_model(cfg, csk_home, args.target)
    payload = report.to_dict()
    payload["containment"] = TIER1_CONTAINMENT_LABEL
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        hw = report.hardware
        print(f"Model: {terminal_text(report.catalog)}/{terminal_text(report.model_id)}")
        print(f"Note: {terminal_text(report.estimate_note)} | containment: {TIER1_CONTAINMENT_LABEL}")
        ram_str = f"{hw.total_ram_gb:.1f} GiB" if hw.total_ram_gb is not None else "unknown"
        vram_str = f"{hw.total_vram_gb:.1f} GiB" if hw.total_vram_gb is not None else "none"
        print(f"Hardware: {terminal_text(hw.platform)}/{terminal_text(hw.arch)} RAM={ram_str} VRAM={vram_str}")
        for rec in report.recommendations:
            print(
                f"  [{terminal_text(rec.fit)}] quant={terminal_text(rec.quantization)} "
                f"preset={terminal_text(rec.preset)} est={rec.estimated_memory_gb:.2f}GiB "
                f"({terminal_text(rec.offload_strategy)}) — {terminal_text(rec.reason)}"
            )
    return EXIT_OK


def _cmd_install(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    profile, reused = install_catalog_model(
        cfg,
        csk_home,
        args.target,
        quant=getattr(args, "quant", None),
        preset=getattr(args, "preset", None),
        fetcher=getattr(args, "fetcher", None),
        engine=getattr(args, "engine", None),
        executable=getattr(args, "executable", None),
        profile_id=getattr(args, "alias_id", None),
        lifecycle=getattr(args, "lifecycle", "managed_shared"),
    )
    payload = {
        "model": profile.to_dict(include_source_layer=True),
        "reused_cas_blob": reused,
        "containment": TIER1_CONTAINMENT_LABEL,
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        reuse_note = " (reused verified CAS blob)" if reused else ""
        print(
            f"Installed local model {terminal_text(profile.id)} "
            f"(engine={terminal_text(profile.engine)}, preset={terminal_text(profile.preset or 'default')})"
            f"{reuse_note}"
        )
        print(f"Containment: {TIER1_CONTAINMENT_LABEL}")
    return EXIT_OK


def _cmd_add(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    ack = bool(getattr(args, "ack_attached", False))
    if (
        getattr(args, "attached_url", None) is not None
        and not ack
        and not is_non_interactive(args, require_stderr_tty=True)
    ):
        try:
            ans = input(
                f"Acknowledge attached local endpoint {terminal_text(args.attached_url)} "
                f"({TIER1_CONTAINMENT_LABEL})? [y/N]: "
            )
        except EOFError:
            ans = ""
        ack = ans.strip().lower() in {"y", "yes"}

    profile = add_local_model(
        cfg,
        csk_home,
        args.id,
        engine=args.engine,
        weights=getattr(args, "weights", None),
        executable=getattr(args, "executable", None),
        attached_url=getattr(args, "attached_url", None),
        dialects=list(getattr(args, "dialects", []) or []),
        lifecycle=getattr(args, "lifecycle", None),
        preset=getattr(args, "preset", None),
        extra_args=list(getattr(args, "extra_args", []) or []),
        served_model_id=getattr(args, "served_model_id", None),
        ack_attached=ack,
    )
    payload = {
        "model": profile.to_dict(include_source_layer=True),
        "containment": TIER1_CONTAINMENT_LABEL,
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            f"Added local model {terminal_text(profile.id)} "
            f"(engine={terminal_text(profile.engine)}, lifecycle={terminal_text(profile.lifecycle)})"
        )
        print(f"Containment: {TIER1_CONTAINMENT_LABEL}")
    return EXIT_OK


def _cmd_list(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    profiles = load_local_models(csk_home)
    rows: list[dict[str, Any]] = []
    for mid, prof in sorted(profiles.items()):
        st = inspect_local_model_status(csk_home, prof)
        rows.append(
            {
                **prof.to_dict(include_source_layer=True),
                "state": st["state"],
                "live_holders": st["live_holders"],
            }
        )
    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "models": rows,
                    "allow_local_models": effective_allow_local_models(cfg),
                    "containment": TIER1_CONTAINMENT_LABEL,
                },
                indent=2,
                sort_keys=True,
            )
        )
    elif not rows:
        print(f"No local models configured. ({TIER1_CONTAINMENT_LABEL})")
    else:
        for row in rows:
            flags = [row["engine"], row["lifecycle"], row["state"]]
            if row["admin_pinned"]:
                flags.append("admin-pinned")
            if row.get("preset"):
                flags.append(f"preset={row['preset']}")
            print(f"{terminal_text(row['id'])}  ({terminal_text(', '.join(flags))})")
        print(f"Containment: {TIER1_CONTAINMENT_LABEL}")
    return EXIT_OK


def _cmd_show(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    prof = get_local_model_profile(csk_home, args.id)
    st = inspect_local_model_status(csk_home, prof)
    payload = {
        "model": prof.to_dict(include_source_layer=True),
        "status": st,
        "containment": TIER1_CONTAINMENT_LABEL,
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Local Model: {terminal_text(prof.id)}")
        print(f"Engine: {terminal_text(prof.engine)} (lifecycle={terminal_text(prof.lifecycle)})")
        print(f"Admin pinned: {'yes' if prof.admin_pinned else 'no'}")
        print(f"Dialects: {terminal_text(', '.join(prof.dialects))}")
        if prof.weights_path:
            print(f"Weights: {terminal_text(prof.weights_path)}")
        if prof.weights_sha256:
            print(f"Weights SHA-256: {terminal_text(prof.weights_sha256)}")
        if prof.executable:
            print(f"Executable: {terminal_text(prof.executable)}")
        if prof.attached_endpoint:
            print(f"Attached endpoint: {terminal_text(prof.attached_endpoint)}")
        if prof.preset:
            print(f"Preset: {terminal_text(prof.preset)}")
        print(f"State: {terminal_text(st['state'])} (holders={st['live_holders']})")
        print(f"Containment: {TIER1_CONTAINMENT_LABEL}")
    return EXIT_OK


def _cmd_start(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    prof = get_local_model_profile(csk_home, args.id)
    result = start_shared_local_model(csk_home, prof, cfg)
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        action = "Started" if result.get("spawned") else "Running"
        print(
            f"{action} local model {terminal_text(prof.id)} "
            f"(state={terminal_text(str(result.get('state')))}, "
            f"endpoint={terminal_text(str(result.get('endpoint') or ''))})"
        )
        print(f"Containment: {TIER1_CONTAINMENT_LABEL}")
    return EXIT_OK


def _cmd_stop(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    prof = get_local_model_profile(csk_home, args.id)
    result = stop_shared_local_model(csk_home, prof, force=bool(getattr(args, "force", False)))
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        if result.get("note"):
            print(f"{terminal_text(prof.id)}: {terminal_text(str(result['note']))}")
        elif result.get("stopped"):
            print(f"Stopped local model {terminal_text(prof.id)}")
        else:
            print(f"Local model {terminal_text(prof.id)} is already stopped")
    return EXIT_OK


def _cmd_status(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    cfg = config.load_config(cfg_path, quiet=True)
    target_id = getattr(args, "id", None)
    if target_id is not None:
        targets = [get_local_model_profile(csk_home, target_id)]
    else:
        targets = [p for _, p in sorted(load_local_models(csk_home).items())]
    rows = [inspect_local_model_status(csk_home, prof) for prof in targets]
    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "models": rows,
                    "allow_local_models": effective_allow_local_models(cfg),
                    "containment": TIER1_CONTAINMENT_LABEL,
                },
                indent=2,
                sort_keys=True,
            )
        )
    elif not rows:
        print(f"No local models configured. ({TIER1_CONTAINMENT_LABEL})")
    else:
        for row in rows:
            print(
                f"{terminal_text(row['id'])}  state={terminal_text(row['state'])}  "
                f"lifecycle={terminal_text(row['lifecycle'])}  "
                f"gen={row.get('instance_generation', 0)}  holders={row.get('live_holders', 0)}"
            )
        print(f"Containment: {TIER1_CONTAINMENT_LABEL}")
    return EXIT_OK


def _cmd_remove(args: argparse.Namespace) -> int:
    cfg_path = config.config_path()
    csk_home = cfg_path.parent
    result = remove_local_model(
        csk_home,
        args.id,
        purge_blobs=bool(getattr(args, "purge_blobs", False)),
        force=bool(getattr(args, "force", False)),
    )
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        suffix = ""
        if result["purge_blobs"]:
            suffix = (
                f" (purged={len(result['purged_blobs'])}, "
                f"preserved={len(result['preserved_blobs'])})"
            )
        print(f"Removed local model {terminal_text(result['removed'])}{suffix}")
    return EXIT_OK


def dispatch_local_model(args: argparse.Namespace) -> int:
    """Dispatch parsed ``csk local-model <subcommand>`` invocations."""
    action = getattr(args, "local_model_command", None)
    if action == "search":
        return _cmd_search(args)
    if action == "recommend":
        return _cmd_recommend(args)
    if action == "install":
        return _cmd_install(args)
    if action == "add":
        return _cmd_add(args)
    if action == "list":
        return _cmd_list(args)
    if action == "show":
        return _cmd_show(args)
    if action == "start":
        return _cmd_start(args)
    if action == "stop":
        return _cmd_stop(args)
    if action == "status":
        return _cmd_status(args)
    if action == "remove":
        return _cmd_remove(args)
    raise ValueError(f"usage: unknown local-model command: {action}")
