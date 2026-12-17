"""Strictly metadata-only JSONL usage ledger and streaming token extractors.

Security and privacy invariants:
- Persists ONLY structured numeric/identifier metadata (`GatewayUsageRecord`);
  prompts, completions, headers, cookies, query strings, and credentials are
  never buffered, stored, or serialized.
- Refuses symlinks and path escapes outside ``csk_home`` along every relative
  path component, enforces ``0700`` parent directories and ``0600`` regular
  files opened with ``O_NOFOLLOW`` + ``O_APPEND``.
- Incrementally extracts token usage counters from both non-streaming JSON and
  Server-Sent Events (``text/event-stream``) responses in strictly bounded
  memory without buffering completion or prompt text.
"""
from __future__ import annotations

from collections.abc import Mapping
import contextlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import errno
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
from typing import Any
from urllib.parse import unquote

from . import gateway_config, identifiers


DEFAULT_LEDGER_REL_PATH = gateway_config.DEFAULT_TELEMETRY_SINK_PATH
LEDGER_SCHEMA_VERSION = 1
VALID_USAGE_GROUP_BY: tuple[str, ...] = ("model", "profile", "slot", "gateway")

MAX_MODEL_EXTRACT_BYTES = 1_048_576  # 1 MiB ceiling for top-level request model parsing
MAX_USAGE_OBJECT_BYTES = 8_192       # Hard bound for capturing a single JSON "usage" object
MAX_MODEL_VALUE_BYTES = 1_024        # Hard bound for capturing a single JSON "model" value (supports \uXXXX escapes)
MAX_JSON_KEY_BYTES = 64              # Keys longer than this are skipped without buffering
MAX_JSON_STACK_DEPTH = 64
MAX_LEDGER_LINE_BYTES = 4_096

_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
_PATH_MODEL_RE = re.compile(r"(?:^|/)models/([^/:?#]+)")
_REFUSAL_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_META_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$")
_RELATIVE_SINCE_RE = re.compile(r"^([1-9][0-9]{0,5})([smhdw])$")
_DATE_ONLY_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

LEDGER_RECORD_FIELDS: tuple[str, ...] = (
    "ts_utc",
    "schema_version",
    "session_id",
    "launch_id",
    "profile",
    "slot_tag",
    "harness",
    "gateway_id",
    "hop_index",
    "model",
    "http_status",
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
    "latency_ms",
    "rate_limited",
    "refusal_code",
)

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def _lock_for_path(path: Path) -> threading.Lock:
    key = str(path.resolve(strict=False))
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[key] = lock
        return lock


class GatewayLedgerError(ValueError):
    """Typed refusal raised for unsafe ledger paths, invalid queries, or I/O failures."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def utc_now_iso(now_utc: datetime | None = None) -> str:
    """Format a UTC timestamp as compact ISO-8601 with millisecond precision."""
    dt = datetime.now(timezone.utc) if now_utc is None else now_utc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    ms = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def sanitize_model_name(value: Any) -> str | None:
    """Sanitize a model identifier to a bounded single-line token, else ``None``."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or len(stripped) > 128:
        return None
    if _MODEL_ID_RE.fullmatch(stripped) is None:
        return None
    return stripped


def sanitize_refusal_code(value: Any) -> str | None:
    """Sanitize a machine refusal code to a bounded single-line identifier."""
    if value is None:
        return None
    if not isinstance(value, str):
        return "gateway_error"
    stripped = value.strip()
    if not stripped:
        return None
    if _REFUSAL_CODE_RE.fullmatch(stripped) is not None:
        return stripped
    return "gateway_error"


def _sanitize_meta_id(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or len(stripped) > 128:
        return None
    if _META_ID_RE.fullmatch(stripped) is None:
        return None
    return stripped


def _coerce_non_negative_int(value: Any, *, field_name: str, allow_none: bool = False) -> int | None:
    if value is None:
        if allow_none:
            return None
        raise GatewayLedgerError("gateway_ledger_invalid_record", f"{field_name}: integer required")
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise GatewayLedgerError(
            "gateway_ledger_invalid_record",
            f"{field_name}: must be a non-negative integer",
        )
    return value


def _is_windows_reparse_point(info: os.stat_result) -> bool:
    attrs = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def _check_not_symlink_stat(path: Path, info: os.stat_result) -> None:
    if stat.S_ISLNK(info.st_mode) or (sys.platform == "win32" and _is_windows_reparse_point(info)):
        raise GatewayLedgerError(
            "gateway_ledger_unsafe_path",
            f"symlink refused along ledger path: {path}",
        )


def _check_owner_posix(path: Path, info: os.stat_result) -> None:
    if sys.platform == "win32":
        return
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid) and info.st_uid != int(geteuid()):
        raise GatewayLedgerError(
            "gateway_ledger_unsafe_path",
            f"ledger path owner mismatch: {path}",
        )


def resolve_ledger_path(
    csk_home: Path,
    sink: gateway_config.GatewayTelemetrySink | None,
) -> Path:
    """Resolve and validate the metadata ledger path strictly beneath ``csk_home``.

    Refuses symlinks along ``csk_home`` and every relative component, non-directory
    intermediate components, non-regular target files, and any path escape outside
    ``csk_home``.
    """
    home = Path(csk_home)
    if os.path.lexists(home):
        home_info = home.lstat()
        _check_not_symlink_stat(home, home_info)
        if not stat.S_ISDIR(home_info.st_mode):
            raise GatewayLedgerError(
                "gateway_ledger_unsafe_path",
                f"csk_home must be a directory: {home}",
            )

    rel_str = sink.effective_relative_path() if sink is not None else DEFAULT_LEDGER_REL_PATH
    try:
        validated_rel = gateway_config.validate_telemetry_sink_path(
            rel_str,
            context="telemetry_sink.path",
        )
    except gateway_config.GatewayConfigError as exc:
        raise GatewayLedgerError("gateway_ledger_unsafe_path", exc.detail) from exc

    parts = validated_rel.split("/")
    if not parts or any(not identifiers.is_portable_component(p) for p in parts):
        raise GatewayLedgerError(
            "gateway_ledger_unsafe_path",
            f"unsafe ledger relative path: {validated_rel!r}",
        )

    current = home
    for idx, part in enumerate(parts):
        current = current / part
        is_last = idx == len(parts) - 1
        if os.path.lexists(current):
            info = current.lstat()
            _check_not_symlink_stat(current, info)
            if is_last:
                if not stat.S_ISREG(info.st_mode):
                    raise GatewayLedgerError(
                        "gateway_ledger_unsafe_path",
                        f"ledger target must be a regular file: {current}",
                    )
            else:
                if not stat.S_ISDIR(info.st_mode):
                    raise GatewayLedgerError(
                        "gateway_ledger_unsafe_path",
                        f"ledger parent component must be a directory: {current}",
                    )

    home_resolved = home.resolve(strict=False)
    target_resolved = current.resolve(strict=False)
    if target_resolved == home_resolved or not target_resolved.is_relative_to(home_resolved):
        raise GatewayLedgerError(
            "gateway_ledger_unsafe_path",
            f"ledger path escapes csk_home: {current}",
        )
    return current


@dataclass(frozen=True, slots=True)
class GatewayUsageRecord:
    """Closed metadata-only usage record persisted as one JSONL line."""

    ts_utc: str
    schema_version: int = LEDGER_SCHEMA_VERSION
    session_id: str | None = None
    launch_id: str | None = None
    profile: str | None = None
    slot_tag: str | None = None
    harness: str | None = None
    gateway_id: str | None = None
    hop_index: int = 0
    model: str | None = None
    http_status: int = 0
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    latency_ms: int = 0
    rate_limited: bool = False
    refusal_code: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.ts_utc, str)
            or not self.ts_utc
            or len(self.ts_utc) > 64
            or "\n" in self.ts_utc
            or "\r" in self.ts_utc
        ):
            raise GatewayLedgerError("gateway_ledger_invalid_record", "ts_utc must be a valid ISO-8601 UTC string")
        try:
            _parse_iso_utc(self.ts_utc)
        except GatewayLedgerError:
            raise
        if isinstance(self.schema_version, bool) or self.schema_version != LEDGER_SCHEMA_VERSION:
            raise GatewayLedgerError(
                "gateway_ledger_invalid_record",
                f"schema_version must be {LEDGER_SCHEMA_VERSION}",
            )
        object.__setattr__(self, "session_id", _sanitize_meta_id(self.session_id))
        object.__setattr__(self, "launch_id", _sanitize_meta_id(self.launch_id))
        object.__setattr__(self, "profile", _sanitize_meta_id(self.profile))
        object.__setattr__(self, "slot_tag", _sanitize_meta_id(self.slot_tag))
        object.__setattr__(self, "harness", _sanitize_meta_id(self.harness))
        object.__setattr__(self, "gateway_id", _sanitize_meta_id(self.gateway_id))
        hop_val = _coerce_non_negative_int(self.hop_index, field_name="hop_index", allow_none=False)
        assert hop_val is not None
        object.__setattr__(self, "hop_index", hop_val)
        object.__setattr__(self, "model", sanitize_model_name(self.model))
        status_val = _coerce_non_negative_int(self.http_status, field_name="http_status", allow_none=False)
        assert status_val is not None
        if status_val > 599:
            raise GatewayLedgerError("gateway_ledger_invalid_record", "http_status out of range")
        object.__setattr__(self, "http_status", status_val)
        object.__setattr__(
            self,
            "input_tokens",
            _coerce_non_negative_int(self.input_tokens, field_name="input_tokens", allow_none=True),
        )
        object.__setattr__(
            self,
            "output_tokens",
            _coerce_non_negative_int(self.output_tokens, field_name="output_tokens", allow_none=True),
        )
        object.__setattr__(
            self,
            "cache_read_tokens",
            _coerce_non_negative_int(self.cache_read_tokens, field_name="cache_read_tokens", allow_none=True),
        )
        object.__setattr__(
            self,
            "cache_write_tokens",
            _coerce_non_negative_int(self.cache_write_tokens, field_name="cache_write_tokens", allow_none=True),
        )
        lat_val = _coerce_non_negative_int(self.latency_ms, field_name="latency_ms", allow_none=False)
        assert lat_val is not None
        object.__setattr__(self, "latency_ms", lat_val)
        if not isinstance(self.rate_limited, bool):
            raise GatewayLedgerError("gateway_ledger_invalid_record", "rate_limited must be a boolean")
        object.__setattr__(self, "refusal_code", sanitize_refusal_code(self.refusal_code))

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts_utc": self.ts_utc,
            "schema_version": self.schema_version,
            "session_id": self.session_id,
            "launch_id": self.launch_id,
            "profile": self.profile,
            "slot_tag": self.slot_tag,
            "harness": self.harness,
            "gateway_id": self.gateway_id,
            "hop_index": self.hop_index,
            "model": self.model,
            "http_status": self.http_status,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "latency_ms": self.latency_ms,
            "rate_limited": self.rate_limited,
            "refusal_code": self.refusal_code,
        }

    def to_json_line(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=True)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> GatewayUsageRecord:
        if not isinstance(raw, Mapping):
            raise GatewayLedgerError("gateway_ledger_invalid_record", "record must be a JSON object")
        unknown = set(raw.keys()) - set(LEDGER_RECORD_FIELDS)
        if unknown:
            raise GatewayLedgerError(
                "gateway_ledger_invalid_record",
                f"unexpected record fields: {', '.join(sorted(str(k) for k in unknown))}",
            )
        raw_ts = raw.get("ts_utc")
        if not isinstance(raw_ts, str):
            raise GatewayLedgerError("gateway_ledger_invalid_record", "ts_utc must be a string")
        return cls(
            ts_utc=raw_ts,
            schema_version=raw.get("schema_version", LEDGER_SCHEMA_VERSION),
            session_id=raw.get("session_id"),
            launch_id=raw.get("launch_id"),
            profile=raw.get("profile"),
            slot_tag=raw.get("slot_tag"),
            harness=raw.get("harness"),
            gateway_id=raw.get("gateway_id"),
            hop_index=raw.get("hop_index", 0),
            model=raw.get("model"),
            http_status=raw.get("http_status", 0),
            input_tokens=raw.get("input_tokens"),
            output_tokens=raw.get("output_tokens"),
            cache_read_tokens=raw.get("cache_read_tokens"),
            cache_write_tokens=raw.get("cache_write_tokens"),
            latency_ms=raw.get("latency_ms", 0),
            rate_limited=raw.get("rate_limited", False),
            refusal_code=raw.get("refusal_code"),
        )


def _open_dir_nofollow_posix(path: Path, *, dir_fd: int | None = None, name: str | None = None) -> int:
    flags = (
        os.O_RDONLY
        | int(getattr(os, "O_DIRECTORY", 0))
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_CLOEXEC", 0))
    )
    target: str | Path = name if (dir_fd is not None and name is not None) else path
    try:
        fd = os.open(target, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(target, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
            raise GatewayLedgerError(
                "gateway_ledger_unsafe_path",
                f"symlink or non-directory refused along ledger path: {path}",
            ) from exc
        raise GatewayLedgerError(
            "gateway_ledger_io_error",
            f"unable to open ledger parent directory: {exc.strerror or exc}",
        ) from exc
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):
        os.close(fd)
        raise GatewayLedgerError(
            "gateway_ledger_unsafe_path",
            f"ledger parent component must be a directory: {path}",
        )
    return fd


def _check_private_dir_mode_posix(path: Path, info: os.stat_result) -> None:
    if sys.platform == "win32":
        return
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise GatewayLedgerError(
            "gateway_ledger_unsafe_path",
            f"ledger parent directory must not be group/world accessible: {path}",
        )


def _acquire_file_lock(fd: int) -> None:
    if sys.platform != "win32":
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
        return
    import msvcrt

    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    except OSError as exc:
        raise GatewayLedgerError(
            "gateway_ledger_io_error",
            f"unable to lock ledger file: {exc.strerror or exc}",
        ) from exc


def _release_file_lock(fd: int) -> None:
    if sys.platform != "win32":
        import fcntl

        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        return
    import msvcrt

    with contextlib.suppress(OSError):
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


def _clear_nonblock_posix(fd: int) -> None:
    if sys.platform == "win32":
        return
    nonblock = int(getattr(os, "O_NONBLOCK", 0))
    if not nonblock:
        return
    import fcntl

    cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if cur_flags & nonblock:
        fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~nonblock)


def _walk_standalone_dir_nofollow_posix(target: Path) -> int:
    """Open an existing standalone directory via component-wise ``O_NOFOLLOW`` from anchor.

    Refuses attacker-controlled user-owned symlink ancestors while permitting
    root-owned OS-standard root symlinks (e.g. macOS ``/var -> /private/var``).
    """
    abs_target = Path(os.path.abspath(os.fspath(target)))
    parts = abs_target.parts
    if not parts:
        return _open_dir_nofollow_posix(abs_target)
    cur_path = Path(parts[0])
    cur_fd = _open_dir_nofollow_posix(cur_path)
    try:
        for part in parts[1:]:
            cur_path = cur_path / part
            try:
                next_fd = _open_dir_nofollow_posix(cur_path, dir_fd=cur_fd, name=part)
            except GatewayLedgerError:
                # Allow root-owned top-level OS symlinks (e.g. macOS /var, /tmp) ONLY.
                try:
                    st_link = cur_path.lstat()
                except OSError as stat_exc:
                    raise GatewayLedgerError(
                        "gateway_ledger_unsafe_path",
                        f"unable to stat ledger ancestor {cur_path}: {stat_exc.strerror or stat_exc}",
                    ) from stat_exc
                if (
                    stat.S_ISLNK(st_link.st_mode)
                    and st_link.st_uid == 0
                    and len(cur_path.parts) == 2
                    and part in {"tmp", "var", "etc"}
                ):
                    resolved_dir = Path(os.path.realpath(cur_path))
                    next_fd = _open_dir_nofollow_posix(resolved_dir)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _ensure_private_parent_dirs(path: Path, *, csk_home: Path | None) -> int | None:
    """Create missing parent dirs at ``0700`` while refusing any symlink component.

    On POSIX, returns an open ``O_DIRECTORY | O_NOFOLLOW`` descriptor for
    ``path.parent`` so callers can open the ledger file atomically via ``dir_fd``.
    """
    parent = path.parent
    if csk_home is not None:
        home = Path(csk_home)
        if not os.path.lexists(home):
            try:
                home.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError as exc:
                raise GatewayLedgerError(
                    "gateway_ledger_io_error",
                    f"unable to create csk_home: {exc.strerror or exc}",
                ) from exc
            if sys.platform != "win32":
                with contextlib.suppress(OSError):
                    os.chmod(home, 0o700)
        h_info = home.lstat()
        _check_not_symlink_stat(home, h_info)
        if not stat.S_ISDIR(h_info.st_mode):
            raise GatewayLedgerError("gateway_ledger_unsafe_path", f"csk_home is not a directory: {home}")
        _check_owner_posix(home, h_info)

        try:
            rel_parts = parent.relative_to(home).parts
        except ValueError as exc:
            raise GatewayLedgerError(
                "gateway_ledger_unsafe_path",
                f"ledger path escapes csk_home: {path}",
            ) from exc

        if sys.platform != "win32":
            cur_fd = _open_dir_nofollow_posix(home)
            try:
                cur_info = os.fstat(cur_fd)
                _check_owner_posix(home, cur_info)
                cur = home
                for part in rel_parts:
                    cur = cur / part
                    created = False
                    try:
                        os.mkdir(part, 0o700, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        created = False
                    except OSError as exc:
                        raise GatewayLedgerError(
                            "gateway_ledger_io_error",
                            f"unable to create ledger parent directory {cur}: {exc.strerror or exc}",
                        ) from exc
                    next_fd = _open_dir_nofollow_posix(cur, dir_fd=cur_fd, name=part)
                    os.close(cur_fd)
                    cur_fd = next_fd
                    info = os.fstat(cur_fd)
                    _check_owner_posix(cur, info)
                    if created:
                        fchmod = getattr(os, "fchmod", None)
                        if callable(fchmod) and stat.S_IMODE(info.st_mode) != 0o700:
                            fchmod(cur_fd, 0o700)
                    else:
                        _check_private_dir_mode_posix(cur, info)
                resolved_home = home.resolve(strict=False)
                resolved_parent = parent.resolve(strict=False)
                if resolved_parent != resolved_home and not resolved_parent.is_relative_to(resolved_home):
                    raise GatewayLedgerError(
                        "gateway_ledger_unsafe_path",
                        f"ledger parent escapes csk_home: {parent}",
                    )
                return cur_fd
            except BaseException:
                os.close(cur_fd)
                raise

        cur = home
        for part in rel_parts:
            cur = cur / part
            if os.path.lexists(cur):
                info = cur.lstat()
                _check_not_symlink_stat(cur, info)
                if not stat.S_ISDIR(info.st_mode):
                    raise GatewayLedgerError(
                        "gateway_ledger_unsafe_path",
                        f"ledger parent component must be a directory: {cur}",
                    )
            else:
                try:
                    os.mkdir(cur, 0o700)
                except FileExistsError:
                    info = cur.lstat()
                    _check_not_symlink_stat(cur, info)
                    if not stat.S_ISDIR(info.st_mode):
                        raise GatewayLedgerError(
                            "gateway_ledger_unsafe_path",
                            f"ledger parent component must be a directory: {cur}",
                        )
        resolved_home = home.resolve(strict=False)
        resolved_parent = parent.resolve(strict=False)
        if resolved_parent != resolved_home and not resolved_parent.is_relative_to(resolved_home):
            raise GatewayLedgerError(
                "gateway_ledger_unsafe_path",
                f"ledger parent escapes csk_home: {parent}",
            )
        return None

    # Standalone mode without explicit csk_home: find deepest existing ancestor,
    # refuse symlinks there, and create any missing child directories at 0700.
    to_create: list[Path] = []
    probe = parent
    while not os.path.lexists(probe):
        to_create.append(probe)
        next_probe = probe.parent
        if next_probe == probe:
            break
        probe = next_probe

    if os.path.lexists(probe):
        info = probe.lstat()
        is_trusted_os_root_link = (
            sys.platform != "win32"
            and stat.S_ISLNK(info.st_mode)
            and info.st_uid == 0
            and len(probe.parts) == 2
            and probe.name in {"tmp", "var", "etc"}
        )
        if not is_trusted_os_root_link:
            _check_not_symlink_stat(probe, info)
            if not stat.S_ISDIR(info.st_mode):
                raise GatewayLedgerError(
                    "gateway_ledger_unsafe_path",
                    f"ledger parent must be a directory: {probe}",
                )

    if sys.platform != "win32":
        cur_fd = _walk_standalone_dir_nofollow_posix(probe)
        try:
            cur = probe
            for directory in reversed(to_create):
                part = directory.name
                cur = cur / part
                created = False
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    created = False
                except OSError as exc:
                    raise GatewayLedgerError(
                        "gateway_ledger_io_error",
                        f"unable to create ledger parent directory {cur}: {exc.strerror or exc}",
                    ) from exc
                next_fd = _open_dir_nofollow_posix(cur, dir_fd=cur_fd, name=part)
                os.close(cur_fd)
                cur_fd = next_fd
                info = os.fstat(cur_fd)
                _check_owner_posix(cur, info)
                if created:
                    fchmod = getattr(os, "fchmod", None)
                    if callable(fchmod) and stat.S_IMODE(info.st_mode) != 0o700:
                        fchmod(cur_fd, 0o700)
            p_info = os.fstat(cur_fd)
            _check_owner_posix(parent, p_info)
            _check_private_dir_mode_posix(parent, p_info)
            return cur_fd
        except BaseException:
            os.close(cur_fd)
            raise

    # Windows standalone: refuse symlinks and junctions on all existing ancestors.
    abs_parent = Path(os.path.abspath(os.fspath(parent)))
    cur_w = Path(abs_parent.anchor) if abs_parent.anchor else Path(".")
    for part in abs_parent.parts[1:]:
        cur_w = cur_w / part
        if not os.path.lexists(cur_w):
            break
        w_info = cur_w.lstat()
        _check_not_symlink_stat(cur_w, w_info)
        is_junc = getattr(os.path, "isjunction", None)
        if callable(is_junc) and is_junc(cur_w):
            raise GatewayLedgerError(
                "gateway_ledger_unsafe_path",
                f"junction refused in ledger path: {cur_w}",
            )

    for directory in reversed(to_create):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass

    p_info = parent.lstat()
    _check_not_symlink_stat(parent, p_info)
    if not stat.S_ISDIR(p_info.st_mode):
        raise GatewayLedgerError(
            "gateway_ledger_unsafe_path",
            f"ledger parent must be a directory: {parent}",
        )
    return None


class GatewayUsageLedger:
    """Thread-safe, symlink-refusing, ``0600`` atomic JSONL metadata ledger."""

    def __init__(self, path: Path, *, csk_home: Path | None = None) -> None:
        self._path = Path(path)
        self._csk_home = Path(csk_home) if csk_home is not None else None
        self._lock = _lock_for_path(self._path)

    @classmethod
    def from_config(
        cls,
        csk_home: Path,
        sink: gateway_config.GatewayTelemetrySink | None,
    ) -> GatewayUsageLedger | None:
        """Instantiate a ledger when ``sink`` is enabled, or return ``None``."""
        if sink is None or not sink.enabled:
            return None
        resolved = resolve_ledger_path(csk_home, sink)
        return cls(resolved, csk_home=csk_home)

    @property
    def path(self) -> Path:
        return self._path

    def append(self, record: GatewayUsageRecord) -> None:
        """Atomically append one compact metadata-only JSONL record under lock."""
        if not isinstance(record, GatewayUsageRecord):
            raise GatewayLedgerError("gateway_ledger_invalid_record", "record must be a GatewayUsageRecord")
        line_bytes = (record.to_json_line() + "\n").encode("ascii")
        if len(line_bytes) > MAX_LEDGER_LINE_BYTES:
            raise GatewayLedgerError("gateway_ledger_invalid_record", "serialized ledger record exceeds bound")

        with self._lock:
            parent_fd = _ensure_private_parent_dirs(self._path, csk_home=self._csk_home)
            try:
                flags = (
                    os.O_CREAT
                    | os.O_APPEND
                    | os.O_WRONLY
                    | int(getattr(os, "O_NOFOLLOW", 0))
                    | int(getattr(os, "O_CLOEXEC", 0))
                    | int(getattr(os, "O_NONBLOCK", 0))
                    | int(getattr(os, "O_BINARY", 0))
                )
                try:
                    if parent_fd is not None:
                        fd = os.open(self._path.name, flags, 0o600, dir_fd=parent_fd)
                    else:
                        if os.path.lexists(self._path):
                            pre_info = self._path.lstat()
                            _check_not_symlink_stat(self._path, pre_info)
                            if not stat.S_ISREG(pre_info.st_mode):
                                raise GatewayLedgerError(
                                    "gateway_ledger_unsafe_path",
                                    f"ledger target must be a regular file: {self._path}",
                                )
                        fd = os.open(self._path, flags, 0o600)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.EMLINK):
                        raise GatewayLedgerError(
                            "gateway_ledger_unsafe_path",
                            f"symlink refused when opening ledger file: {self._path}",
                        ) from exc
                    if exc.errno in (errno.EISDIR, errno.ENXIO):
                        raise GatewayLedgerError(
                            "gateway_ledger_unsafe_path",
                            f"ledger target must be a regular file: {self._path}",
                        ) from exc
                    raise GatewayLedgerError(
                        "gateway_ledger_io_error",
                        f"unable to open ledger file: {exc.strerror or exc}",
                    ) from exc

                try:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode):
                        raise GatewayLedgerError(
                            "gateway_ledger_unsafe_path",
                            f"ledger file must be a regular file: {self._path}",
                        )
                    _clear_nonblock_posix(fd)
                    if info.st_nlink > 1:
                        raise GatewayLedgerError(
                            "gateway_ledger_unsafe_path",
                            f"hard-linked ledger file refused: {self._path}",
                        )
                    _check_owner_posix(self._path, info)
                    if sys.platform != "win32":
                        fchmod = getattr(os, "fchmod", None)
                        if callable(fchmod) and stat.S_IMODE(info.st_mode) != 0o600:
                            fchmod(fd, 0o600)
                    _acquire_file_lock(fd)
                    try:
                        view = memoryview(line_bytes)
                        written = 0
                        while written < len(line_bytes):
                            n = os.write(fd, view[written:])
                            if n <= 0:
                                raise GatewayLedgerError("gateway_ledger_io_error", "short write to ledger file")
                            written += n
                    finally:
                        _release_file_lock(fd)
                finally:
                    os.close(fd)
            finally:
                if parent_fd is not None:
                    os.close(parent_fd)


# ---------------------------------------------------------------------------
# Request Model Extraction (Top-Level JSON "model" Only + URL Path Fallback)
# ---------------------------------------------------------------------------


def extract_request_model_with_status(
    body: bytes,
    *,
    allow_partial: bool = False,
) -> tuple[str | None, bool]:
    """Extract top-level ``"model"`` plus whether a conflicting/invalid ``"model"`` key was seen.

    Returns ``(model, model_ambiguous)`` where ``model_ambiguous`` is ``True``
    when one or more top-level ``"model"`` keys were present in the JSON object
    but conflicted (duplicate keys with different values) or had a non-string /
    oversized / invalid value.
    """
    if not body:
        return None, False
    if not allow_partial and len(body) > MAX_MODEL_EXTRACT_BYTES:
        return None, False
    view = body[:MAX_MODEL_EXTRACT_BYTES]
    if view.startswith(b"\xef\xbb\xbf"):
        view = view[3:]
    stripped = view.lstrip(b" \t\r\n")
    if not stripped.startswith(b"{"):
        return None, False
    scanner = _StreamingJsonUsageScanner(root_model_only=True)
    scanner.feed(stripped)
    truncated = (len(body) > MAX_MODEL_EXTRACT_BYTES) or (allow_partial and not scanner._root_closed)
    unclosed_model = False
    if scanner._capturing_model:
        unclosed_model = True
    elif scanner._overflow_depth == 0 and scanner._stack and scanner._is_allowed_metadata_scope():
        top = scanner._stack[-1]
        if top[0] == "{" and top[3] == "model" and top[2] in ("expect_colon", "expect_value"):
            unclosed_model = True
        elif truncated and scanner._capturing_key and not scanner._key_overflow:
            partial_key = bytes(scanner._key_buf)
            if b"\\" in partial_key or b"model".startswith(partial_key):
                unclosed_model = True
    if unclosed_model:
        return None, True
    return scanner.model, bool(scanner._model_seen and scanner.model is None)


def extract_request_model(body: bytes, *, allow_partial: bool = False) -> str | None:
    """Extract and sanitize only the top-level ``"model"`` string from a JSON request body.

    Uses the bounded byte-level JSON scanner so arbitrary-length integers or
    deeply nested payloads never trigger Python ``json.loads`` DoS errors, and
    never retains prompts or message bodies. When ``allow_partial=True``, scans
    up to ``MAX_MODEL_EXTRACT_BYTES`` from a streaming prefix of larger bodies.
    """
    model, _ambiguous = extract_request_model_with_status(body, allow_partial=allow_partial)
    return model


def extract_model_from_path_with_status(raw_path: str) -> tuple[str | None, bool]:
    """Extract and sanitize a model identifier from URL paths such as ``/v1beta/models/<id>:generateContent``.

    Returns ``(model, path_model_ambiguous)`` where ``path_model_ambiguous`` is ``True``
    when multiple ``models/`` segments (including overlapping ``models/models/<id>``),
    case-variant ``MODELS/<id>``, or invalid/empty model identifiers follow ``models/``.
    """
    if not raw_path or not isinstance(raw_path, str):
        return None, False
    path_only = raw_path.split("?", 1)[0]
    try:
        decoded = unquote(path_only)
    except Exception:
        decoded = path_only
    raw_segs = decoded.split("/")
    model_indices: list[int] = []
    for idx, seg in enumerate(raw_segs):
        if seg.lower() != "models":
            continue
        # Trailing `/models` or `/models/` (e.g. OpenAI list-models endpoint) has no model ID.
        if idx == len(raw_segs) - 1:
            if model_indices:
                return None, True
            continue
        if idx == len(raw_segs) - 2 and raw_segs[idx + 1] == "":
            if model_indices:
                return None, True
            continue
        model_indices.append(idx)
    if not model_indices:
        return None, False
    if len(model_indices) > 1:
        return None, True
    idx = model_indices[0]
    if raw_segs[idx] != "models":
        return None, True
    candidate_seg = raw_segs[idx + 1]
    if not candidate_seg:
        return None, True
    model_part = candidate_seg.split(":", 1)[0]
    if model_part.lower() == "models":
        return None, True
    sanitized = sanitize_model_name(model_part)
    if sanitized is None:
        return None, True
    return sanitized, False


def extract_model_from_path(raw_path: str) -> str | None:
    """Extract and sanitize a model identifier from URL paths such as ``/v1beta/models/<id>:generateContent``."""
    model, _ambiguous = extract_model_from_path_with_status(raw_path)
    return model


# ---------------------------------------------------------------------------
# Streaming & Non-Streaming Usage Extractor (Zero Completion Text Buffering)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UsageSnapshot:
    """Extracted token usage counters and optional model from an upstream response."""

    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    model: str | None = None


def _strict_non_neg_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


class _StreamingJsonUsageScanner:
    """Bounded-memory byte-level JSON scanner that extracts ONLY usage counters & model.

    Scans arbitrary chunk splits without ever buffering prompt/completion text
    or arbitrary string values. Only captures:
      - JSON objects keyed by ``"usage"`` or ``"usageMetadata"`` at root,
        ``message``, or ``response`` object depth (max 8 KiB);
      - JSON string values keyed by ``"model"`` at root, ``message``, or
        ``response`` object depth (max 256 B).
    """

    def __init__(self, *, root_model_only: bool = False) -> None:
        self._root_model_only = bool(root_model_only)
        self.input_tokens: int | None = None
        self.output_tokens: int | None = None
        self.cache_read_tokens: int | None = None
        self.cache_write_tokens: int | None = None
        self.model: str | None = None
        self._reset_document_state()

    def _reset_document_state(self) -> None:
        # Each frame: [kind ("{" or "["), parent_key (str | None), state, last_key (str | None)]
        self._stack: list[list[Any]] = []
        self._overflow_depth: int = 0
        self._root_closed: bool = False
        self._in_string: bool = False
        self._escape: bool = False
        self._in_primitive: bool = False
        self._capturing_key: bool = False
        self._key_buf = bytearray()
        self._key_overflow: bool = False

        self._capturing_model: bool = False
        self._model_buf = bytearray()
        self._model_overflow: bool = False
        self._model_seen: bool = False

        self._capturing_usage: bool = False
        self._usage_depth: int = 0
        self._usage_in_string: bool = False
        self._usage_escape: bool = False
        self._usage_buf = bytearray()
        self._usage_overflow: bool = False

    def reset_for_next_document(self) -> None:
        """Reset parser state between SSE ``data:`` JSON lines while preserving counters."""
        self._reset_document_state()

    def _is_allowed_metadata_scope(self) -> bool:
        if self._overflow_depth > 0:
            return False
        if len(self._stack) == 1 and self._stack[0][0] == "{":
            return True
        if self._root_model_only:
            return False
        if (
            len(self._stack) == 2
            and self._stack[0][0] == "{"
            and self._stack[1][0] == "{"
            and self._stack[1][1] in ("message", "response")
        ):
            return True
        return False

    def _apply_usage_dict(self, doc: Any) -> None:
        if not isinstance(doc, dict):
            return
        # Input tokens (Anthropic input_tokens, OpenAI prompt_tokens/input_tokens, Gemini promptTokenCount)
        for key in ("input_tokens", "prompt_tokens", "promptTokenCount"):
            val = _strict_non_neg_int(doc.get(key))
            if val is not None:
                self.input_tokens = val
                break

        # Output tokens (Anthropic output_tokens, OpenAI completion_tokens/output_tokens, Gemini candidatesTokenCount)
        for key in ("output_tokens", "completion_tokens", "candidatesTokenCount"):
            val = _strict_non_neg_int(doc.get(key))
            if val is not None:
                self.output_tokens = val
                break

        # Cache read tokens (Anthropic cache_read_input_tokens, OpenAI details.cached_tokens, Gemini cachedContentTokenCount)
        cache_read: int | None = None
        for key in ("cache_read_input_tokens", "cache_read_tokens", "cachedContentTokenCount"):
            val = _strict_non_neg_int(doc.get(key))
            if val is not None:
                cache_read = val
                break
        if cache_read is None:
            for details_key in ("prompt_tokens_details", "input_tokens_details"):
                details = doc.get(details_key)
                if isinstance(details, dict):
                    val = _strict_non_neg_int(details.get("cached_tokens"))
                    if val is not None:
                        cache_read = val
                        break
        if cache_read is not None:
            self.cache_read_tokens = cache_read

        # Cache write tokens (Anthropic cache_creation_input_tokens)
        for key in ("cache_creation_input_tokens", "cache_write_tokens"):
            val = _strict_non_neg_int(doc.get(key))
            if val is not None:
                self.cache_write_tokens = val
                break

    def _finish_usage_capture(self) -> None:
        if not self._usage_overflow and self._usage_buf:
            try:
                parsed = json.loads(self._usage_buf.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                parsed = None
            if isinstance(parsed, dict):
                self._apply_usage_dict(parsed)
        self._usage_buf.clear()
        self._usage_overflow = False
        self._capturing_usage = False
        self._usage_depth = 0
        self._usage_in_string = False
        self._usage_escape = False
        if self._stack:
            self._stack[-1][2] = "after_value"

    def _finish_model_capture(self) -> None:
        parsed: Any = None
        if not self._model_overflow and self._model_buf:
            try:
                parsed = json.loads(self._model_buf.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                parsed = None
        sanitized = sanitize_model_name(parsed)
        if self._root_model_only:
            if sanitized is not None:
                if self._model_seen and self.model != sanitized:
                    # Conflicting duplicate "model" keys must fail closed (avoid parser differentials).
                    self.model = None
                elif not self._model_seen:
                    self.model = sanitized
            else:
                # Duplicate/overflowing/invalid "model" key must overwrite any earlier decoy.
                self.model = None
            self._model_seen = True
        elif sanitized is not None:
            self.model = sanitized
        self._model_buf.clear()
        self._model_overflow = False
        self._capturing_model = False

    def feed(self, data: bytes) -> None:
        for b in data:
            if self._root_closed:
                return
            # 1. Fast path while capturing a bounded "usage" JSON object.
            if self._capturing_usage:
                if not self._usage_overflow:
                    if len(self._usage_buf) < MAX_USAGE_OBJECT_BYTES:
                        self._usage_buf.append(b)
                    else:
                        self._usage_overflow = True
                        self._usage_buf.clear()
                if self._usage_in_string:
                    if self._usage_escape:
                        self._usage_escape = False
                    elif b == 0x5C:  # '\\'
                        self._usage_escape = True
                    elif b == 0x22:  # '"'
                        self._usage_in_string = False
                else:
                    if b == 0x22:  # '"'
                        self._usage_in_string = True
                    elif b == 0x7B:  # '{'
                        self._usage_depth += 1
                    elif b == 0x7D:  # '}'
                        self._usage_depth -= 1
                        if self._usage_depth == 0:
                            self._finish_usage_capture()
                continue

            # 2. Fast path while scanning inside any JSON string literal.
            if self._in_string:
                if self._capturing_key:
                    if self._escape:
                        self._escape = False
                        if not self._key_overflow:
                            if len(self._key_buf) < MAX_JSON_KEY_BYTES:
                                self._key_buf.append(b)
                            else:
                                self._key_overflow = True
                    elif b == 0x5C:  # '\\'
                        self._escape = True
                        if not self._key_overflow:
                            if len(self._key_buf) < MAX_JSON_KEY_BYTES:
                                self._key_buf.append(b)
                            else:
                                self._key_overflow = True
                    elif b == 0x22:  # '"'
                        self._in_string = False
                        self._capturing_key = False
                        key_name: str | None = None
                        if not self._key_overflow:
                            try:
                                if b"\\" in self._key_buf:
                                    decoded_key = json.loads(b'"' + bytes(self._key_buf) + b'"')
                                    key_name = decoded_key if isinstance(decoded_key, str) else None
                                else:
                                    key_name = self._key_buf.decode("ascii")
                            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                                key_name = None
                        self._key_buf.clear()
                        self._key_overflow = False
                        if self._stack and self._overflow_depth == 0:
                            self._stack[-1][3] = key_name
                            self._stack[-1][2] = "expect_colon"
                    else:
                        if not self._key_overflow:
                            if len(self._key_buf) < MAX_JSON_KEY_BYTES:
                                self._key_buf.append(b)
                            else:
                                self._key_overflow = True
                    continue

                if self._capturing_model:
                    if not self._model_overflow:
                        if len(self._model_buf) < MAX_MODEL_VALUE_BYTES:
                            self._model_buf.append(b)
                        else:
                            self._model_overflow = True
                            self._model_buf.clear()
                    if self._escape:
                        self._escape = False
                    elif b == 0x5C:  # '\\'
                        self._escape = True
                    elif b == 0x22:  # '"'
                        self._in_string = False
                        self._finish_model_capture()
                        if self._stack and self._overflow_depth == 0:
                            self._stack[-1][2] = "after_value"
                    continue

                # Non-captured string (e.g. completion text / prompts): discard immediately!
                if self._escape:
                    self._escape = False
                elif b == 0x5C:  # '\\'
                    self._escape = True
                elif b == 0x22:  # '"'
                    self._in_string = False
                    if self._stack and self._overflow_depth == 0:
                        self._stack[-1][2] = "after_value"
                continue

            # 3. Structural scanning outside strings.
            if b in (0x20, 0x09, 0x0A, 0x0D):  # whitespace
                if self._in_primitive:
                    self._in_primitive = False
                    if self._stack and self._overflow_depth == 0:
                        self._stack[-1][2] = "after_value"
                continue

            if self._in_primitive:
                if b in (0x2C, 0x7D, 0x5D):  # ',' '}' ']'
                    self._in_primitive = False
                    if self._stack and self._overflow_depth == 0:
                        self._stack[-1][2] = "after_value"
                else:
                    continue

            if b == 0x7B:  # '{'
                if self._overflow_depth > 0:
                    self._overflow_depth += 1
                    continue
                if self._stack:
                    top = self._stack[-1]
                    if (
                        self._root_model_only
                        and top[0] == "{"
                        and top[2] == "expect_value"
                        and top[3] == "model"
                        and self._is_allowed_metadata_scope()
                    ):
                        self.model = None
                        self._model_seen = True
                    if (
                        not self._root_model_only
                        and top[0] == "{"
                        and top[2] == "expect_value"
                        and top[3] in ("usage", "usageMetadata")
                        and self._is_allowed_metadata_scope()
                    ):
                        self._capturing_usage = True
                        self._usage_depth = 1
                        self._usage_in_string = False
                        self._usage_escape = False
                        self._usage_overflow = False
                        self._usage_buf.clear()
                        self._usage_buf.append(0x7B)
                        continue
                    parent_key = top[3] if top[0] == "{" else None
                else:
                    parent_key = None
                if len(self._stack) >= MAX_JSON_STACK_DEPTH:
                    self._overflow_depth = 1
                else:
                    self._stack.append(["{", parent_key, "expect_key", None])
                continue

            if b == 0x5B:  # '['
                if self._overflow_depth > 0:
                    self._overflow_depth += 1
                    continue
                if (
                    self._root_model_only
                    and self._stack
                    and self._stack[-1][0] == "{"
                    and self._stack[-1][2] == "expect_value"
                    and self._stack[-1][3] == "model"
                    and self._is_allowed_metadata_scope()
                ):
                    self.model = None
                    self._model_seen = True
                parent_key = self._stack[-1][3] if (self._stack and self._stack[-1][0] == "{") else None
                if len(self._stack) >= MAX_JSON_STACK_DEPTH:
                    self._overflow_depth = 1
                else:
                    self._stack.append(["[", parent_key, "expect_value", None])
                continue

            if b == 0x7D or b == 0x5D:  # '}' or ']'
                if self._overflow_depth > 0:
                    self._overflow_depth -= 1
                    if self._overflow_depth == 0 and self._stack:
                        self._stack[-1][2] = "after_value"
                    continue
                if self._stack:
                    self._stack.pop()
                    if self._stack:
                        self._stack[-1][2] = "after_value"
                    else:
                        self._root_closed = True
                continue

            if b == 0x3A:  # ':'
                if self._overflow_depth == 0 and self._stack and self._stack[-1][0] == "{":
                    if self._stack[-1][2] == "expect_colon":
                        self._stack[-1][2] = "expect_value"
                continue

            if b == 0x2C:  # ','
                if self._overflow_depth == 0 and self._stack:
                    top = self._stack[-1]
                    if top[0] == "{":
                        top[2] = "expect_key"
                        top[3] = None
                    else:
                        top[2] = "expect_value"
                continue

            if b == 0x22:  # '"'
                self._in_string = True
                self._escape = False
                if self._overflow_depth == 0 and self._stack:
                    top = self._stack[-1]
                    if top[0] == "{" and top[2] == "expect_key":
                        self._capturing_key = True
                        self._key_buf.clear()
                        self._key_overflow = False
                    elif (
                        top[0] == "{"
                        and top[2] == "expect_value"
                        and top[3] == "model"
                        and self._is_allowed_metadata_scope()
                    ):
                        self._capturing_model = True
                        self._model_buf.clear()
                        self._model_buf.append(0x22)
                        self._model_overflow = False
                continue

            # Primitive value token (number, true, false, null).
            if (
                self._root_model_only
                and self._overflow_depth == 0
                and self._stack
                and self._stack[-1][0] == "{"
                and self._stack[-1][2] == "expect_value"
                and self._stack[-1][3] == "model"
                and self._is_allowed_metadata_scope()
            ):
                self.model = None
                self._model_seen = True
            self._in_primitive = True

    def snapshot(self) -> UsageSnapshot:
        return UsageSnapshot(
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cache_read_tokens=self.cache_read_tokens,
            cache_write_tokens=self.cache_write_tokens,
            model=self.model,
        )


class UsageStreamInspector:
    """Incremental chunk-fed parser for non-streaming JSON and SSE responses.

    Extracts token usage metadata across Anthropic (``message_start`` +
    ``message_delta``) and OpenAI (Chat Completions & Responses API) formats
    without buffering prompt or completion text.
    """

    def __init__(self, content_type: str | None = None) -> None:
        self._scanner = _StreamingJsonUsageScanner()
        ct_lower = (content_type or "").split(";", 1)[0].strip().lower()
        if ct_lower == "text/event-stream":
            self._mode: str | None = "sse"
        elif ct_lower == "application/json" or ct_lower.endswith("+json"):
            self._mode = "json"
        else:
            self._mode = None

        # Bounded auto-detect prefix (max 8 bytes) when content_type is omitted.
        self._detect_buf = bytearray()
        # SSE line-prefix state (max 5 bytes; never buffers completion payload).
        self._sse_state: str = "line_start"  # "line_start" | "data" | "skip"
        self._sse_prefix_buf = bytearray()
        self._finalized: bool = False

    @property
    def input_tokens(self) -> int | None:
        return self._scanner.input_tokens

    @property
    def output_tokens(self) -> int | None:
        return self._scanner.output_tokens

    @property
    def cache_read_tokens(self) -> int | None:
        return self._scanner.cache_read_tokens

    @property
    def cache_write_tokens(self) -> int | None:
        return self._scanner.cache_write_tokens

    @property
    def model(self) -> str | None:
        return self._scanner.model

    def _feed_sse(self, chunk: bytes) -> None:
        pos = 0
        n = len(chunk)
        while pos < n:
            if self._sse_state == "line_start":
                b = chunk[pos]
                pos += 1
                if b in (0x0A, 0x0D):  # empty line
                    self._sse_prefix_buf.clear()
                    self._scanner.reset_for_next_document()
                    continue
                self._sse_prefix_buf.append(b)
                if not b"data:".startswith(self._sse_prefix_buf):
                    self._sse_prefix_buf.clear()
                    self._sse_state = "skip"
                elif len(self._sse_prefix_buf) == 5:
                    self._sse_prefix_buf.clear()
                    self._sse_state = "data"
                    self._scanner.reset_for_next_document()
                continue

            if self._sse_state == "skip":
                nl = chunk.find(b"\n", pos)
                cr = chunk.find(b"\r", pos)
                if nl == -1 and cr == -1:
                    return
                end = nl if cr == -1 else (cr if nl == -1 else min(nl, cr))
                pos = end + 1
                self._sse_state = "line_start"
                continue

            # self._sse_state == "data": stream payload directly into JSON scanner!
            nl = chunk.find(b"\n", pos)
            cr = chunk.find(b"\r", pos)
            if nl == -1 and cr == -1:
                self._scanner.feed(chunk[pos:])
                return
            end = nl if cr == -1 else (cr if nl == -1 else min(nl, cr))
            if end > pos:
                self._scanner.feed(chunk[pos:end])
            self._scanner.reset_for_next_document()
            pos = end + 1
            self._sse_state = "line_start"

    def feed(self, chunk: bytes) -> None:
        """Feed the next response body chunk incrementally."""
        if not chunk or self._finalized:
            return
        if self._mode is None:
            for idx, b in enumerate(chunk):
                if not self._detect_buf and b in (0x20, 0x09, 0x0A, 0x0D):
                    continue
                if b == 0x7B:  # '{'
                    self._mode = "json"
                    rem = bytes(self._detect_buf) + chunk[idx:]
                    self._detect_buf.clear()
                    self._scanner.feed(rem)
                    return
                self._mode = "sse"
                rem = bytes(self._detect_buf) + chunk[idx:]
                self._detect_buf.clear()
                self._feed_sse(rem)
                return
            return

        if self._mode == "json":
            self._scanner.feed(chunk)
        else:
            self._feed_sse(chunk)

    def finalize(self) -> UsageSnapshot:
        """Finalize stream inspection and return the extracted ``UsageSnapshot``."""
        if not self._finalized:
            self._finalized = True
            self._detect_buf.clear()
            self._sse_prefix_buf.clear()
            self._scanner.reset_for_next_document()
        return self._scanner.snapshot()


# ---------------------------------------------------------------------------
# Usage Query & Aggregation (`csk gateway usage`)
# ---------------------------------------------------------------------------


def _parse_iso_utc(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise GatewayLedgerError(
            "gateway_ledger_invalid_query",
            f"invalid ISO-8601 timestamp: {raw!r}",
        ) from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_since_utc(
    since: str,
    *,
    now_utc: datetime | None = None,
) -> datetime:
    """Parse ``--since`` filter (``24h``, ``7d``, ``YYYY-MM-DD``, or ISO-8601) into UTC."""
    if not isinstance(since, str) or not since.strip():
        raise GatewayLedgerError("gateway_ledger_invalid_query", "since must be a non-empty string")
    raw = since.strip()
    base = datetime.now(timezone.utc) if now_utc is None else now_utc
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    else:
        base = base.astimezone(timezone.utc)

    rel_match = _RELATIVE_SINCE_RE.fullmatch(raw)
    if rel_match is not None:
        amount = int(rel_match.group(1))
        unit = rel_match.group(2)
        if unit == "s":
            return base - timedelta(seconds=amount)
        if unit == "m":
            return base - timedelta(minutes=amount)
        if unit == "h":
            return base - timedelta(hours=amount)
        if unit == "d":
            return base - timedelta(days=amount)
        if unit == "w":
            return base - timedelta(weeks=amount)

    if _DATE_ONLY_RE.fullmatch(raw) is not None:
        try:
            year_s, month_s, day_s = raw.split("-")
            return datetime(int(year_s), int(month_s), int(day_s), tzinfo=timezone.utc)
        except ValueError as exc:
            raise GatewayLedgerError(
                "gateway_ledger_invalid_query",
                f"invalid calendar date for --since: {raw!r}",
            ) from exc

    return _parse_iso_utc(raw)


def _group_key_for_record(record: GatewayUsageRecord, group_by: str) -> str:
    if group_by == "model":
        return record.model if record.model is not None else "(unknown)"
    if group_by == "profile":
        return record.profile if record.profile is not None else "(unknown)"
    if group_by == "slot":
        return record.slot_tag if record.slot_tag is not None else "(none)"
    if group_by == "gateway":
        return record.gateway_id if record.gateway_id is not None else "(unknown)"
    raise GatewayLedgerError(
        "gateway_ledger_invalid_query",
        f"unsupported group_by {group_by!r}; expected one of: {', '.join(VALID_USAGE_GROUP_BY)}",
    )


def _empty_bucket(key: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if key is not None:
        out["key"] = key
    out.update(
        {
            "requests": 0,
            "rate_limited": 0,
            "refused": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "cache_write_tokens": 0,
        }
    )
    return out


def _accumulate_record(bucket: dict[str, Any], rec: GatewayUsageRecord) -> None:
    bucket["requests"] += 1
    if rec.rate_limited:
        bucket["rate_limited"] += 1
    if rec.refusal_code is not None:
        bucket["refused"] += 1
    if rec.input_tokens is not None:
        bucket["input_tokens"] += rec.input_tokens
    if rec.output_tokens is not None:
        bucket["output_tokens"] += rec.output_tokens
    if rec.cache_read_tokens is not None:
        bucket["cache_read_tokens"] += rec.cache_read_tokens
    if rec.cache_write_tokens is not None:
        bucket["cache_write_tokens"] += rec.cache_write_tokens


def _open_ledger_for_read_posix(path: Path, *, csk_home: Path | None) -> int | None:
    """Safely open an existing ledger file read-only via ``dir_fd`` + ``O_NOFOLLOW``.

    Returns ``None`` if the file (or any parent directory) does not exist yet.
    Refuses symlinks, hardlinks, owner mismatches, and group/world-accessible
    relative directories beneath ``csk_home``.
    """
    parent = path.parent
    parent_fd: int | None = None
    if csk_home is not None:
        home = Path(csk_home)
        if not os.path.lexists(home):
            return None
        home_info = home.lstat()
        _check_not_symlink_stat(home, home_info)
        if not stat.S_ISDIR(home_info.st_mode):
            raise GatewayLedgerError("gateway_ledger_unsafe_path", f"csk_home is not a directory: {home}")
        _check_owner_posix(home, home_info)
        try:
            rel_parts = parent.relative_to(home).parts
        except ValueError as exc:
            raise GatewayLedgerError(
                "gateway_ledger_unsafe_path",
                f"ledger path escapes csk_home: {path}",
            ) from exc
        cur_fd = _open_dir_nofollow_posix(home)
        try:
            cur = home
            for part in rel_parts:
                cur = cur / part
                if not os.path.lexists(cur):
                    os.close(cur_fd)
                    return None
                next_fd = _open_dir_nofollow_posix(cur, dir_fd=cur_fd, name=part)
                os.close(cur_fd)
                cur_fd = next_fd
                info = os.fstat(cur_fd)
                _check_owner_posix(cur, info)
                _check_private_dir_mode_posix(cur, info)
            parent_fd = cur_fd
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(cur_fd)
            raise
    else:
        if not os.path.lexists(parent):
            return None
        p_info = parent.lstat()
        _check_not_symlink_stat(parent, p_info)
        if not stat.S_ISDIR(p_info.st_mode):
            raise GatewayLedgerError(
                "gateway_ledger_unsafe_path",
                f"ledger parent must be a directory: {parent}",
            )
        parent_fd = _walk_standalone_dir_nofollow_posix(parent)

    try:
        if csk_home is None:
            p_stat = os.fstat(parent_fd)
            _check_owner_posix(parent, p_stat)
            _check_private_dir_mode_posix(parent, p_stat)
        flags = (
            os.O_RDONLY
            | int(getattr(os, "O_NOFOLLOW", 0))
            | int(getattr(os, "O_CLOEXEC", 0))
            | int(getattr(os, "O_NONBLOCK", 0))
            | int(getattr(os, "O_BINARY", 0))
        )
        try:
            fd = os.open(path.name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise GatewayLedgerError(
                    "gateway_ledger_unsafe_path",
                    f"symlink refused when reading ledger file: {path}",
                ) from exc
            raise GatewayLedgerError(
                "gateway_ledger_io_error",
                f"unable to open ledger file: {exc.strerror or exc}",
            ) from exc
        return fd
    finally:
        if parent_fd is not None:
            os.close(parent_fd)


def query_usage(
    ledger_path: Path,
    *,
    since: str | None = None,
    group_by: str = "model",
    now_utc: datetime | None = None,
    csk_home: Path | None = None,
) -> dict[str, Any]:
    """Aggregate usage counts and integer token sums from a JSONL ledger file.

    Supports ``since`` (``24h``, ``7d``, ``YYYY-MM-DD``, or ISO-8601) and
    ``group_by`` (``model``, ``profile``, ``slot``, or ``gateway``). Refuses
    symlinks, hardlinks, owner mismatches, and non-regular files via
    ``dir_fd`` + ``O_NOFOLLOW`` + ``fstat``, reads bounded lines, and recovers
    leniently from malformed or non-UTF-8 lines.
    """
    if group_by not in VALID_USAGE_GROUP_BY:
        raise GatewayLedgerError(
            "gateway_ledger_invalid_query",
            f"unsupported group_by {group_by!r}; expected one of: {', '.join(VALID_USAGE_GROUP_BY)}",
        )
    cutoff: datetime | None = (
        parse_since_utc(since, now_utc=now_utc) if since is not None else None
    )
    path = Path(ledger_path)
    totals = _empty_bucket()
    buckets: dict[str, dict[str, Any]] = {}
    skipped_malformed = 0

    fd: int | None = None
    if sys.platform != "win32":
        fd = _open_ledger_for_read_posix(path, csk_home=csk_home)
    else:
        abs_parent_w = Path(os.path.abspath(os.fspath(path.parent)))
        cur_w = Path(abs_parent_w.anchor) if abs_parent_w.anchor else Path(".")
        is_junc = getattr(os.path, "isjunction", None)
        for part in abs_parent_w.parts[1:]:
            cur_w = cur_w / part
            if not os.path.lexists(cur_w):
                break
            w_st = cur_w.lstat()
            _check_not_symlink_stat(cur_w, w_st)
            if callable(is_junc) and is_junc(cur_w):
                raise GatewayLedgerError(
                    "gateway_ledger_unsafe_path",
                    f"junction refused in ledger path: {cur_w}",
                )
        if os.path.lexists(path.parent):
            p_info = path.parent.lstat()
            _check_not_symlink_stat(path.parent, p_info)
            if not stat.S_ISDIR(p_info.st_mode):
                raise GatewayLedgerError(
                    "gateway_ledger_unsafe_path",
                    f"ledger parent must be a directory: {path.parent}",
                )
        if os.path.lexists(path):
            pre_info = path.lstat()
            _check_not_symlink_stat(path, pre_info)
            if not stat.S_ISREG(pre_info.st_mode):
                raise GatewayLedgerError(
                    "gateway_ledger_unsafe_path",
                    f"ledger file must be a regular file: {path}",
                )
            flags = (
                os.O_RDONLY
                | int(getattr(os, "O_NOFOLLOW", 0))
                | int(getattr(os, "O_CLOEXEC", 0))
                | int(getattr(os, "O_BINARY", 0))
            )
            try:
                fd = os.open(path, flags)
            except FileNotFoundError:
                fd = None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EMLINK):
                    raise GatewayLedgerError(
                        "gateway_ledger_unsafe_path",
                        f"symlink refused when reading ledger file: {path}",
                    ) from exc
                raise GatewayLedgerError(
                    "gateway_ledger_io_error",
                    f"unable to open ledger file: {exc.strerror or exc}",
                ) from exc

    if fd is not None:
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise GatewayLedgerError(
                    "gateway_ledger_unsafe_path",
                    f"ledger file must be a regular file: {path}",
                )
            _clear_nonblock_posix(fd)
            if info.st_nlink > 1:
                raise GatewayLedgerError(
                    "gateway_ledger_unsafe_path",
                    f"hard-linked ledger file refused: {path}",
                )
            _check_owner_posix(path, info)
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                max_read = MAX_LEDGER_LINE_BYTES + 2
                while True:
                    raw_bytes = handle.readline(max_read)
                    if not raw_bytes:
                        break
                    if len(raw_bytes) > MAX_LEDGER_LINE_BYTES and not raw_bytes.endswith(b"\n"):
                        # Drain remainder of oversized line without buffering it in RAM.
                        while True:
                            drain = handle.readline(max_read)
                            if not drain or drain.endswith(b"\n"):
                                break
                        skipped_malformed += 1
                        continue
                    stripped_bytes = raw_bytes.strip()
                    if not stripped_bytes:
                        continue
                    try:
                        line = stripped_bytes.decode("utf-8", errors="strict")
                        parsed = json.loads(line)
                        rec = GatewayUsageRecord.from_dict(parsed)
                        rec_ts = _parse_iso_utc(rec.ts_utc)
                    except (UnicodeDecodeError, json.JSONDecodeError, GatewayLedgerError, TypeError, ValueError):
                        skipped_malformed += 1
                        continue
                    if cutoff is not None and rec_ts < cutoff:
                        continue
                    gkey = _group_key_for_record(rec, group_by)
                    gbucket = buckets.get(gkey)
                    if gbucket is None:
                        gbucket = _empty_bucket(gkey)
                        buckets[gkey] = gbucket
                    _accumulate_record(gbucket, rec)
                    _accumulate_record(totals, rec)
        finally:
            if fd >= 0:
                os.close(fd)

    groups = [buckets[k] for k in sorted(buckets)]
    return {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "ledger_path": str(path),
        "since": since,
        "since_utc": utc_now_iso(cutoff) if cutoff is not None else None,
        "group_by": group_by,
        "totals": totals,
        "groups": groups,
        "skipped_malformed_lines": skipped_malformed,
    }
