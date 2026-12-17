"""SafeName profile slots, 4-mode slot auth policy, and safe slot lifecycle custody.

Storage layout (strictly zero ``@`` and zero ``~`` characters on disk):
  - Slot root: ``<csk_home>/environments/slots/<root_profile>/<slot_tag>/``
  - Slot metadata: ``<csk_home>/environments/slots/<root_profile>/<slot_tag>/slot.json`` (0600)
  - Slot managed home:
      - ``<csk_home>/environments/slots/<root_profile>/<slot_tag>/<env_id>``
      - ``<csk_home>/environments/slots/<root_profile>/<slot_tag>/opencode/opencode`` (for ``opencode``)
  - Slot ownership / leases:
      - ``<csk_home>/environments/slot-ownership/<root_profile>/<slot_tag>/<env_id>/lease``

CLI sugar ``<root_profile>@<slot_tag>`` is parsed strictly at ingress via
:func:`parse_profile_ref` into ``(root_profile, slot_tag)`` and is never written
into filesystem paths or policy keys.
"""
from __future__ import annotations

from collections.abc import Iterator
import contextlib
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys
from typing import Any, Literal

from . import protocol_json
from .agent_env_adapters import ADAPTERS, HARNESS_ALIASES, check_native_path, file_metadata, native_path
from .identifiers import is_valid_identifier

SLOT_METADATA_SCHEMA_VERSION = 1
SLOT_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
EPHEMERAL_SLOT_TAG_RE = re.compile(r"^tmp-[0-9a-f]{12}$")

SlotAuthMode = Literal[
    "brokered_placeholder",
    "none",
    "copy_api_token",
    "symlink_subscription",
]

VALID_SLOT_AUTH_MODES: tuple[SlotAuthMode, ...] = (
    "brokered_placeholder",
    "none",
    "copy_api_token",
    "symlink_subscription",
)

SYMLINK_SUBSCRIPTION_HARNESSES: frozenset[str] = frozenset(
    {"codex_cli", "opencode", "pi"}
)
COPY_API_TOKEN_FORBIDDEN_HARNESSES: frozenset[str] = frozenset({"claude_code"})

_MAX_SLOT_METADATA_BYTES = 64 * 1024
_MAX_AUTH_COPY_BYTES = 2 * 1024 * 1024

# Relative credential file paths inside a managed home for non-opencode harnesses.
_MANAGED_HOME_AUTH_REL: dict[str, str] = {
    "codex_cli": "auth.json",
    "pi": "auth.json",
    "muse": "config/muse/auth.json",
    "antigravity": "antigravity-cli/antigravity-oauth-token",
}
# Relative credential file paths inside native host config directories when differing from managed homes.
_NATIVE_HOME_AUTH_REL: dict[str, str] = {
    "muse": "auth.json",
}


class ProfileSlotError(ValueError):
    """Typed refusal for invalid slot refs, unsupported auth modes, or custody errors."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        reason_code: str | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.reason_code = reason_code
        super().__init__(f"{code}: {detail}" if detail else code)


@contextlib.contextmanager
def _slot_io_errors(code: str, operation: str) -> Iterator[None]:
    """Translate residual OS errors after operation-specific recovery and absence checks."""
    try:
        yield
    except OSError as exc:
        raise ProfileSlotError(code, f"{operation}: {exc}") from exc


@contextlib.contextmanager
def _closing_fd(fd: int) -> Iterator[None]:
    """Close exactly once. A secondary close failure must not mask a primary error."""
    try:
        yield
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    else:
        os.close(fd)


@dataclass(frozen=True)
class SlotMetadata:
    """Serialized contents of ``slot.json`` (schema_version 1)."""

    schema_version: int
    root_profile: str
    slot_tag: str
    track_parent: bool
    ephemeral: bool
    slot_auth_mode: SlotAuthMode
    created_at_utc: str
    pinned_lock_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "schema_version": self.schema_version,
            "root_profile": self.root_profile,
            "slot_tag": self.slot_tag,
            "track_parent": self.track_parent,
            "ephemeral": self.ephemeral,
            "slot_auth_mode": self.slot_auth_mode,
            "created_at_utc": self.created_at_utc,
        }
        if self.pinned_lock_sha256 is not None:
            doc["pinned_lock_sha256"] = self.pinned_lock_sha256
        return doc


@dataclass(frozen=True)
class SlotInfo:
    """Runtime view of a profile slot including live lease probe state."""

    root_profile: str
    slot_tag: str
    path: Path
    metadata_path: Path
    track_parent: bool
    ephemeral: bool
    slot_auth_mode: SlotAuthMode
    created_at_utc: str
    leased: bool
    leased_harnesses: tuple[str, ...] = ()

    @property
    def ref(self) -> str:
        return f"{self.root_profile}@{self.slot_tag}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_profile": self.root_profile,
            "slot_tag": self.slot_tag,
            "ref": self.ref,
            "path": str(self.path),
            "metadata_path": str(self.metadata_path),
            "track_parent": self.track_parent,
            "ephemeral": self.ephemeral,
            "slot_auth_mode": self.slot_auth_mode,
            "created_at_utc": self.created_at_utc,
            "leased": self.leased,
            "leased_harnesses": list(self.leased_harnesses),
        }


def _utc_now_iso(now_utc: datetime | None = None) -> str:
    dt = datetime.now(timezone.utc) if now_utc is None else now_utc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    ms = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def is_valid_slot_tag(slot_tag: str) -> bool:
    """Return True if ``slot_tag`` is a strict SafeName slot identifier."""
    if not isinstance(slot_tag, str):
        return False
    if SLOT_TAG_RE.fullmatch(slot_tag) is None:
        return False
    if ".." in slot_tag or "@" in slot_tag or "~" in slot_tag:
        return False
    return is_valid_identifier(slot_tag)


def validate_slot_tag(slot_tag: str) -> str:
    """Validate ``slot_tag`` as a strict SafeName identifier or raise ``ProfileSlotError``."""
    if not isinstance(slot_tag, str) or not is_valid_slot_tag(slot_tag):
        raise ProfileSlotError(
            "slot_tag_invalid",
            f"invalid slot tag {slot_tag!r}; must match {SLOT_TAG_RE.pattern!r} without '..', '@', '~', or path separators",
        )
    return slot_tag


def validate_root_profile(root_profile: str) -> str:
    """Validate ``root_profile`` as a safe unslotted profile identifier."""
    if (
        not isinstance(root_profile, str)
        or not root_profile
        or "@" in root_profile
        or "~" in root_profile
        or ".." in root_profile
        or not is_valid_identifier(root_profile)
    ):
        raise ProfileSlotError(
            "profile_name_invalid",
            f"invalid root profile name {root_profile!r}",
        )
    return root_profile


def parse_profile_ref(
    raw: str,
    *,
    explicit_slot: str | None = None,
) -> tuple[str, str | None]:
    """Parse CLI ingress profile syntax ``<root_profile>[@<slot_tag>]`` with optional ``--slot``.

    Refuses multiple ``@`` separators, empty root/tag parts, invalid SafeName
    characters (``@``, ``~``, slashes, uppercase in tags, ``..``), and conflicts
    between an inline ``@<tag>`` and a differing ``explicit_slot``.
    """
    if not isinstance(raw, str) or not raw:
        raise ProfileSlotError(
            "profile_name_invalid",
            "profile reference must be a non-empty string",
        )
    if "@" in raw:
        if raw.count("@") > 1:
            raise ProfileSlotError(
                "slot_ref_invalid",
                f"profile reference must contain at most one '@': {raw!r}",
            )
        root_part, inline_tag = raw.split("@", 1)
        if not root_part:
            raise ProfileSlotError(
                "profile_name_invalid",
                f"missing root profile name before '@' in {raw!r}",
            )
        if not inline_tag:
            raise ProfileSlotError(
                "slot_tag_invalid",
                f"missing slot tag after '@' in {raw!r}",
            )
        root_profile = validate_root_profile(root_part)
        parsed_tag: str | None = validate_slot_tag(inline_tag)
    else:
        root_profile = validate_root_profile(raw)
        parsed_tag = None

    if explicit_slot is not None:
        validated_explicit = validate_slot_tag(explicit_slot)
        if parsed_tag is not None and parsed_tag != validated_explicit:
            raise ProfileSlotError(
                "slot_ref_conflict",
                f"conflicting slot tags for profile {root_profile!r}: {parsed_tag!r} vs {validated_explicit!r}",
            )
        parsed_tag = validated_explicit

    return root_profile, parsed_tag


def generate_ephemeral_slot_tag() -> str:
    """Mint a unique SafeName ephemeral slot tag of the form ``tmp-<12hex>``."""
    return "tmp-" + secrets.token_hex(6)


def is_ephemeral_slot_tag(slot_tag: str) -> bool:
    """Return True if ``slot_tag`` matches the generated ``tmp-<12hex>`` pattern."""
    return isinstance(slot_tag, str) and EPHEMERAL_SLOT_TAG_RE.fullmatch(slot_tag) is not None


def _canonicalize_harness(harness: str) -> str:
    if not isinstance(harness, str) or not harness:
        raise ProfileSlotError("slot_auth_mode_unsupported", f"unsupported harness {harness!r}")
    return HARNESS_ALIASES.get(harness, harness)


def validate_slot_auth_mode(
    mode: str,
    harness: str | None = None,
    *,
    sandboxed_bypass: bool = False,
    tier2_sandbox: bool = False,
) -> SlotAuthMode:
    """Validate 4-mode ``slot_auth_mode`` against harness qualification and sandbox posture.

    Rules (fail closed with ``ProfileSlotError("slot_auth_mode_unsupported", ...)``, exit 3):
      - ``symlink_subscription``: qualified ONLY for ``codex_cli``, ``opencode``, ``pi``
        (and their short aliases); unconditionally refused for ``claude_code`` or any
        other harness.
      - ``copy_api_token``: unconditionally refused when ``sandboxed_bypass=True`` and
        unconditionally refused for ``claude_code``.
      - ``brokered_placeholder`` and ``none``: allowed across all harnesses.
    """
    if not isinstance(mode, str) or mode not in VALID_SLOT_AUTH_MODES:
        raise ProfileSlotError(
            "slot_auth_mode_unsupported",
            f"unsupported slot_auth_mode {mode!r}; expected one of {', '.join(VALID_SLOT_AUTH_MODES)}",
        )

    canonical_harness: str | None = None
    if harness is not None:
        canonical_harness = _canonicalize_harness(harness)

    if mode == "symlink_subscription":
        if tier2_sandbox:
            raise ProfileSlotError(
                "slot_auth_mode_unsupported",
                "slot_auth_mode 'symlink_subscription' is not supported under Tier 2 OS sandboxing",
            )
        if canonical_harness is not None and canonical_harness not in SYMLINK_SUBSCRIPTION_HARNESSES:
            raise ProfileSlotError(
                "slot_auth_mode_unsupported",
                f"slot_auth_mode 'symlink_subscription' is not supported for harness {canonical_harness!r}; "
                f"qualified harnesses are {', '.join(sorted(SYMLINK_SUBSCRIPTION_HARNESSES))}",
            )
    elif mode == "copy_api_token":
        if sandboxed_bypass:
            raise ProfileSlotError(
                "slot_auth_mode_unsupported",
                "slot_auth_mode 'copy_api_token' is forbidden under sandboxed_bypass",
            )
        if canonical_harness is not None and canonical_harness in COPY_API_TOKEN_FORBIDDEN_HARNESSES:
            raise ProfileSlotError(
                "slot_auth_mode_unsupported",
                f"slot_auth_mode 'copy_api_token' is not supported for harness {canonical_harness!r}",
            )

    if mode == "brokered_placeholder":
        return "brokered_placeholder"
    if mode == "none":
        return "none"
    if mode == "copy_api_token":
        return "copy_api_token"
    if mode == "symlink_subscription":
        return "symlink_subscription"
    raise ProfileSlotError(
        "slot_auth_mode_unsupported",
        f"unsupported slot_auth_mode {mode!r}; expected one of {', '.join(VALID_SLOT_AUTH_MODES)}",
    )


# ---------------------------------------------------------------------------
# Canonical zero-@ / zero-~ storage paths
# ---------------------------------------------------------------------------


def slots_root(csk_home: Path) -> Path:
    return Path(csk_home) / "environments" / "slots"


def slot_ownership_root(csk_home: Path) -> Path:
    return Path(csk_home) / "environments" / "slot-ownership"


def slot_dir(csk_home: Path, root_profile: str, slot_tag: str) -> Path:
    root = validate_root_profile(root_profile)
    tag = validate_slot_tag(slot_tag)
    return slots_root(csk_home) / root / tag


def slot_metadata_path(csk_home: Path, root_profile: str, slot_tag: str) -> Path:
    return slot_dir(csk_home, root_profile, slot_tag) / "slot.json"


def _resolve_env_id(env_id: str, harness: str | None = None) -> str:
    resolved = HARNESS_ALIASES.get(env_id, env_id) if isinstance(env_id, str) else ""
    if harness is not None:
        resolved_harness = HARNESS_ALIASES.get(harness, harness)
        if resolved and resolved != resolved_harness:
            raise ProfileSlotError(
                "slot_ref_conflict",
                f"conflicting harness identifiers: {env_id!r} vs {harness!r}",
            )
        resolved = resolved_harness
    if resolved not in ADAPTERS:
        raise ValueError("environment_unsupported")
    return resolved


def slot_managed_home(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
    env_id: str,
    *,
    harness: str | None = None,
) -> Path:
    """Return the canonical managed home path for a profile slot and harness."""
    resolved_env = _resolve_env_id(env_id, harness=harness)
    base = slot_dir(csk_home, root_profile, slot_tag) / resolved_env
    return base / "opencode" if resolved_env == "opencode" else base


def slot_state_dir(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
    env_id: str,
) -> Path:
    """Return the canonical ownership state directory for a profile slot and harness."""
    root = validate_root_profile(root_profile)
    tag = validate_slot_tag(slot_tag)
    resolved_env = _resolve_env_id(env_id)
    return slot_ownership_root(csk_home) / root / tag / resolved_env


def slot_lease_path(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
    env_id: str,
) -> Path:
    """Return the canonical flock lease file path for a profile slot and harness."""
    return slot_state_dir(csk_home, root_profile, slot_tag, env_id) / "lease"


# ---------------------------------------------------------------------------
# Symlink-safe directory verification & 0600 O_NOFOLLOW metadata I/O
# ---------------------------------------------------------------------------


def _ensure_trusted_dir_chain(root: Path, target: Path, *, create: bool = False) -> bool:
    """Verify every directory component from ``root`` to ``target`` without following symlinks.

    Returns True if ``target`` exists after the check, False if absent and ``create=False``.
    """
    root_path = Path(root)
    target_path = Path(target)
    if not root_path.is_absolute() or not target_path.is_relative_to(root_path) or ".." in target_path.parts:
        raise ProfileSlotError("slot_store_untrusted", f"path escapes csk_home boundary: {target_path}")

    current = root_path
    rel_parts = target_path.relative_to(root_path).parts
    for part in ("", *rel_parts):
        if part:
            current = current / part
        try:
            info = file_metadata(current)
            if info is None:
                if not create:
                    return False
                current.mkdir(mode=0o700)
                if sys.platform != "win32":
                    os.chmod(current, 0o700)
                info = current.lstat()
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect or create slot store directory {current}: {exc}",
            ) from exc
        if _is_symlink_or_reparse(info):
            raise ProfileSlotError("slot_store_untrusted", f"refusing symlink directory component: {current}")
        if not stat.S_ISDIR(info.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"expected directory component: {current}")
        if sys.platform != "win32":
            if info.st_uid != os.geteuid():
                raise ProfileSlotError("slot_store_untrusted", f"directory not owned by current user: {current}")
            if info.st_mode & 0o022:
                raise ProfileSlotError("slot_store_untrusted", f"directory has unsafe group/other write bits: {current}")
    return True


@_slot_io_errors("slot_store_untrusted", "unable to write or publish slot file")
def _write_private_bytes_atomic(csk_home: Path, dest: Path, payload: bytes) -> None:
    """Atomically write ``payload`` to ``dest`` with 0600 permissions and ``O_NOFOLLOW``."""
    _ensure_trusted_dir_chain(csk_home, dest.parent, create=True)
    try:
        existing = file_metadata(dest)
    except OSError as exc:
        raise ProfileSlotError("slot_store_untrusted", f"unable to inspect target {dest}: {exc}") from exc
    if existing is not None:
        if _is_symlink_or_reparse(existing) or not stat.S_ISREG(existing.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"refusing to replace non-regular target: {dest}")

    tmp_path = dest.parent / f".{dest.name}.tmp-{os.getpid()}-{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if sys.platform != "win32":
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except OSError as exc:
        raise ProfileSlotError("slot_store_untrusted", f"unable to create temporary slot file {dest}: {exc}") from exc
    try:
        with _closing_fd(fd):
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            if sys.platform != "win32":
                os.fchmod(fd, 0o600)
            os.fsync(fd)
        again = file_metadata(dest)
        if again is not None and (_is_symlink_or_reparse(again) or not stat.S_ISREG(again.st_mode)):
            raise ProfileSlotError("slot_store_untrusted", f"refusing to replace non-regular target: {dest}")
        os.replace(tmp_path, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


@_slot_io_errors("slot_store_untrusted", "unable to read private slot file")
def _read_private_regular_bytes(path: Path, *, max_bytes: int, require_private_mode: bool = True) -> bytes | None:
    """Read a regular file strictly without following symlinks and verifying ownership/mode."""
    pre_info: os.stat_result | None = None
    if sys.platform == "win32":
        try:
            pre_info = file_metadata(path)
        except OSError as exc:
            raise ProfileSlotError("slot_store_untrusted", f"cannot inspect file {path}: {exc}") from exc
        if pre_info is None:
            return None
        if _is_symlink_or_reparse(pre_info):
            raise ProfileSlotError("slot_store_untrusted", f"refusing symlink or reparse file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if sys.platform != "win32":
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ProfileSlotError("slot_store_untrusted", f"refusing symlink file: {path}") from exc
        raise ProfileSlotError("slot_store_untrusted", f"cannot open file {path}: {exc}") from exc

    with _closing_fd(fd):
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"expected regular file: {path}")
        if sys.platform == "win32":
            if pre_info is not None and not os.path.samestat(pre_info, info):
                raise ProfileSlotError("slot_store_untrusted", f"file changed during open: {path}")
            if info.st_nlink > 1:
                raise ProfileSlotError("slot_store_untrusted", f"refusing multi-linked file: {path}")
        else:
            if info.st_uid != os.geteuid():
                raise ProfileSlotError("slot_store_untrusted", f"file not owned by current user: {path}")
            if info.st_nlink != 1:
                raise ProfileSlotError("slot_store_untrusted", f"refusing multi-linked file: {path}")
            if require_private_mode and (info.st_mode & 0o077):
                raise ProfileSlotError("slot_store_untrusted", f"file permissions must be 0600 or stricter: {path}")
        if info.st_size > max_bytes:
            raise ProfileSlotError("slot_metadata_invalid", f"file exceeds size limit ({max_bytes} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ProfileSlotError("slot_metadata_invalid", f"file exceeds size limit ({max_bytes} bytes): {path}")
            chunks.append(chunk)
        return b"".join(chunks)


def write_slot_metadata(csk_home: Path, meta: SlotMetadata) -> Path:
    """Write ``slot.json`` atomically with ``0600`` mode and ``O_NOFOLLOW``."""
    validate_root_profile(meta.root_profile)
    validate_slot_tag(meta.slot_tag)
    validate_slot_auth_mode(meta.slot_auth_mode)
    if meta.schema_version != SLOT_METADATA_SCHEMA_VERSION:
        raise ProfileSlotError(
            "slot_metadata_invalid",
            f"unsupported slot metadata schema_version: {meta.schema_version!r}",
        )
    if meta.ephemeral != is_ephemeral_slot_tag(meta.slot_tag):
        raise ProfileSlotError(
            "slot_metadata_invalid",
            f"slot ephemeral={meta.ephemeral!r} disagrees with slot_tag {meta.slot_tag!r}",
        )
    dest = slot_metadata_path(csk_home, meta.root_profile, meta.slot_tag)
    raw = protocol_json.canonical_bytes(meta.to_dict()) + b"\n"
    _write_private_bytes_atomic(csk_home, dest, raw)
    return dest


def read_slot_metadata(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
) -> SlotMetadata | None:
    """Read and validate ``slot.json`` for ``(root_profile, slot_tag)``, or None if absent."""
    root = validate_root_profile(root_profile)
    tag = validate_slot_tag(slot_tag)
    meta_path = slot_metadata_path(csk_home, root, tag)
    if not _ensure_trusted_dir_chain(csk_home, meta_path.parent, create=False):
        return None
    raw = _read_private_regular_bytes(meta_path, max_bytes=_MAX_SLOT_METADATA_BYTES)
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProfileSlotError("slot_metadata_invalid", f"corrupt slot metadata {meta_path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ProfileSlotError("slot_metadata_invalid", f"slot metadata must be a JSON object: {meta_path}")
    required_keys = {
        "schema_version",
        "root_profile",
        "slot_tag",
        "track_parent",
        "ephemeral",
        "slot_auth_mode",
        "created_at_utc",
    }
    optional_keys = {"pinned_lock_sha256"}
    doc_keys = set(doc.keys())
    if not required_keys.issubset(doc_keys) or not doc_keys.issubset(required_keys | optional_keys):
        raise ProfileSlotError("slot_metadata_invalid", f"unexpected keys in slot metadata: {meta_path}")
    if type(doc["schema_version"]) is not int or doc["schema_version"] != SLOT_METADATA_SCHEMA_VERSION:
        raise ProfileSlotError("slot_metadata_invalid", f"unsupported schema_version in {meta_path}")
    if doc["root_profile"] != root or doc["slot_tag"] != tag:
        raise ProfileSlotError(
            "slot_metadata_invalid",
            f"slot metadata identity mismatch in {meta_path}",
        )
    if type(doc["track_parent"]) is not bool or type(doc["ephemeral"]) is not bool:
        raise ProfileSlotError("slot_metadata_invalid", f"boolean fields required in {meta_path}")
    if doc["ephemeral"] != is_ephemeral_slot_tag(tag):
        raise ProfileSlotError(
            "slot_metadata_invalid",
            f"slot ephemeral flag ({doc['ephemeral']}) disagrees with slot_tag {tag!r} in {meta_path}",
        )
    mode = validate_slot_auth_mode(doc["slot_auth_mode"])
    created_at = doc["created_at_utc"]
    if not isinstance(created_at, str) or not created_at.strip():
        raise ProfileSlotError("slot_metadata_invalid", f"invalid created_at_utc in {meta_path}")
    pinned_sha: str | None = None
    if "pinned_lock_sha256" in doc and doc["pinned_lock_sha256"] is not None:
        raw_sha = doc["pinned_lock_sha256"]
        if not isinstance(raw_sha, str) or re.fullmatch(r"[0-9a-f]{64}", raw_sha) is None:
            raise ProfileSlotError("slot_metadata_invalid", f"invalid pinned_lock_sha256 in {meta_path}")
        pinned_sha = raw_sha
    return SlotMetadata(
        schema_version=SLOT_METADATA_SCHEMA_VERSION,
        root_profile=root,
        slot_tag=tag,
        track_parent=doc["track_parent"],
        ephemeral=doc["ephemeral"],
        slot_auth_mode=mode,
        created_at_utc=created_at,
        pinned_lock_sha256=pinned_sha,
    )


def slot_exists(csk_home: Path, root_profile: str, slot_tag: str) -> bool:
    """Return True if a valid ``slot.json`` exists for ``(root_profile, slot_tag)``."""
    return read_slot_metadata(csk_home, root_profile, slot_tag) is not None


# ---------------------------------------------------------------------------
# Auth source resolution & safe auth preparation for fork_slot
# ---------------------------------------------------------------------------


def _is_benign_ds_store(path: Path, info: os.stat_result) -> bool:
    return path.name == ".DS_Store" and stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)


def _is_windows_reparse_point(info: os.stat_result) -> bool:
    attrs = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def _is_symlink_or_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or (sys.platform == "win32" and _is_windows_reparse_point(info))


@_slot_io_errors("slot_auth_source_untrusted", "unable to inspect auth directory")
def _is_symlink_free_dir(path: Path) -> bool:
    info = file_metadata(path)
    if info is None or _is_symlink_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
        return False
    if sys.platform != "win32":
        if info.st_uid != os.geteuid() or (info.st_mode & 0o022):
            return False
    return True


def _check_ancestor_owner_and_mode_posix(path: Path, st: os.stat_result, euid: int) -> None:
    """Verify a POSIX directory ancestor is owned by ``euid`` (or root) without unsafe group/world write."""
    if st.st_uid == 0 and ((st.st_mode & 0o022) == 0 or bool(st.st_mode & stat.S_ISVTX)):
        return
    if st.st_uid == euid:
        if (st.st_mode & 0o022) != 0:
            raise ProfileSlotError(
                "slot_auth_source_untrusted",
                f"auth source ancestor directory has unsafe permissions: {path}",
            )
        return
    raise ProfileSlotError(
        "slot_auth_source_untrusted",
        f"auth source ancestor directory has unsafe owner or permissions: {path}",
    )


@_slot_io_errors("slot_auth_source_untrusted", "unable to inspect auth ancestor")
def _walk_auth_parent_dir_posix(
    target_dir: Path,
    *,
    trusted_root: Path | None,
) -> int | None:
    """Walk every directory component from ``trusted_root`` (or anchor) to ``target_dir`` with ``O_NOFOLLOW``.

    Returns an open ``O_DIRECTORY | O_NOFOLLOW`` descriptor for ``target_dir``,
    ``None`` if any component does not exist, or raises ``slot_auth_source_untrusted``
    if ANY intermediate directory component is a symlink (including grandparent dirs).
    """
    if sys.platform == "win32":
        return None
    open_dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    abs_target = Path(os.path.abspath(os.fspath(target_dir)))
    strict_root: Path | None = None
    if trusted_root is not None:
        abs_root = Path(os.path.abspath(os.fspath(trusted_root)))
        if abs_target == abs_root or abs_target.is_relative_to(abs_root):
            strict_root = abs_root
    if strict_root is not None:
        cur_path = strict_root
        rel_parts = abs_target.relative_to(strict_root).parts
        allow_os_root_symlinks = False
    else:
        parts = abs_target.parts
        if not parts:
            return None
        cur_path = Path(parts[0])
        rel_parts = parts[1:]
        allow_os_root_symlinks = True

    try:
        cur_fd = os.open(cur_path, open_dir_flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ProfileSlotError(
                "slot_auth_source_untrusted",
                f"refusing symlink or non-directory ancestor along auth source: {cur_path}",
            ) from exc
        raise ProfileSlotError(
            "slot_auth_source_untrusted",
            f"unable to open auth ancestor {cur_path}: {exc}",
        ) from exc

    found = True
    try:
        euid = os.geteuid()
        if strict_root is not None:
            root_st = os.fstat(cur_fd)
            if root_st.st_uid != euid or (root_st.st_mode & 0o022):
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"auth source root directory has unsafe owner or permissions: {cur_path}",
                )
        for part in rel_parts:
            cur_path = cur_path / part
            try:
                next_fd = os.open(part, open_dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                found = False
                break
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    found = False
                    break
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    # On macOS allow ONLY root-owned OS top-level symlinks (/var, /tmp) outside strict_root.
                    if allow_os_root_symlinks and len(cur_path.parts) == 2 and part in {"tmp", "var", "etc"}:
                        link_info = file_metadata(cur_path)
                        if (
                            link_info is not None
                            and stat.S_ISLNK(link_info.st_mode)
                            and link_info.st_uid == 0
                        ):
                            resolved = Path(os.path.realpath(cur_path))
                            next_fd = os.open(resolved, open_dir_flags)
                        else:
                            raise ProfileSlotError(
                                "slot_auth_source_untrusted",
                                f"refusing symlink ancestor along auth source: {cur_path}",
                            ) from exc
                    else:
                        raise ProfileSlotError(
                            "slot_auth_source_untrusted",
                            f"refusing symlink ancestor along auth source: {cur_path}",
                        ) from exc
                else:
                    raise ProfileSlotError(
                        "slot_auth_source_untrusted",
                        f"unable to open auth ancestor {cur_path}: {exc}",
                    ) from exc
            old_fd = cur_fd
            cur_fd = next_fd
            os.close(old_fd)
            step_st = os.fstat(cur_fd)
            if strict_root is not None:
                if step_st.st_uid != euid or (step_st.st_mode & 0o022):
                    raise ProfileSlotError(
                        "slot_auth_source_untrusted",
                        f"auth source ancestor directory has unsafe owner or permissions: {cur_path}",
                    )
            else:
                _check_ancestor_owner_and_mode_posix(cur_path, step_st, euid)
        if found:
            leaf_dir_st = os.fstat(cur_fd)
            if leaf_dir_st.st_uid != euid or (leaf_dir_st.st_mode & 0o022):
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"auth source parent directory has unsafe owner or permissions: {cur_path}",
                )
            return cur_fd
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(cur_fd)
        raise
    os.close(cur_fd)
    return None


@_slot_io_errors("slot_auth_source_untrusted", "unable to read auth source")
def _read_fd_bounded(fd: int, *, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ProfileSlotError("slot_metadata_invalid", f"file exceeds size limit ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


@_slot_io_errors("slot_auth_source_untrusted", "unable to verify auth source")
def _open_verified_regular_auth_fd(
    path: Path,
    *,
    trusted_root: Path | None = None,
    allowed_symlink_target: Path | None = None,
    allowed_target_root: Path | None = None,
) -> tuple[int, Path] | None:
    """Open and verify a regular private auth file without following untrusted symlinks or symlink ancestors.

    Walks EVERY ancestor directory from ``trusted_root`` (or filesystem anchor) down to
    ``path.parent`` via ``O_NOFOLLOW`` so grandparent symlinks inside agent-writable homes
    always fail closed with ``slot_auth_source_untrusted``. Returns ``(open_fd, verified_path)``
    so copy operations can read from the exact verified descriptor without TOCTOU races.
    """
    if sys.platform == "win32":
        abs_target = Path(os.path.abspath(os.fspath(path.parent)))
        start = (
            Path(os.path.abspath(os.fspath(trusted_root)))
            if (trusted_root is not None and abs_target.is_relative_to(Path(os.path.abspath(os.fspath(trusted_root)))))
            else Path(abs_target.anchor)
        )
        cur = start
        for part in ("", *abs_target.relative_to(start).parts):
            if part:
                cur = cur / part
            try:
                pinfo = file_metadata(cur)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"unable to inspect auth ancestor {cur}: {exc}",
                ) from exc
            if pinfo is None:
                return None
            if _is_symlink_or_reparse(pinfo):
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"refusing symlink or reparse ancestor along auth source: {cur}",
                )
            if not stat.S_ISDIR(pinfo.st_mode):
                return None
        try:
            info = file_metadata(path)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_auth_source_untrusted",
                f"unable to inspect auth source file {path}: {exc}",
            ) from exc
        if info is None:
            return None
        if _is_symlink_or_reparse(info):
            if allowed_symlink_target is None:
                raise ProfileSlotError("slot_auth_source_untrusted", f"refusing untrusted symlink auth file: {path}")
            try:
                raw_link = os.readlink(path)
            except OSError as exc:
                raise ProfileSlotError("slot_auth_source_untrusted", f"unreadable symlink auth file {path}: {exc}") from exc
            link_path = Path(raw_link)
            if not link_path.is_absolute() or ".." in link_path.parts or link_path != allowed_symlink_target:
                raise ProfileSlotError("slot_auth_source_untrusted", f"auth symlink escapes verified native target: {path}")
            return _open_verified_regular_auth_fd(
                link_path,
                trusted_root=allowed_target_root,
                allowed_symlink_target=None,
            )
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ProfileSlotError(
                "slot_auth_source_untrusted",
                f"unreadable auth source file {path}: {exc}",
            ) from exc
        try:
            try:
                finfo = os.fstat(fd)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"unable to stat auth source file {path}: {exc}",
                ) from exc
            if (
                not stat.S_ISREG(finfo.st_mode)
                or finfo.st_nlink != 1
                or not os.path.samestat(info, finfo)
            ):
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"auth source must be a regular unlinked file: {path}",
                )
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        return fd, path

    parent_fd = _walk_auth_parent_dir_posix(path.parent, trusted_root=trusted_root)
    if parent_fd is None:
        return None
    opened: tuple[int, Path] | None = None
    primary_error = False
    try:
        try:
            leaf_info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ProfileSlotError(
                "slot_auth_source_untrusted",
                f"unable to stat auth source file {path}: {exc}",
            ) from exc
        if stat.S_ISLNK(leaf_info.st_mode):
            if allowed_symlink_target is None:
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"refusing to follow untrusted symlink auth file: {path}",
                )
            try:
                raw_link = os.readlink(path.name, dir_fd=parent_fd)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"unreadable symlink auth file {path}: {exc}",
                ) from exc
            link_path = Path(raw_link)
            if not link_path.is_absolute() or ".." in link_path.parts or link_path != allowed_symlink_target:
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"refusing to follow auth symlink outside verified native target: {path}",
                )
            opened = _open_verified_regular_auth_fd(
                link_path,
                trusted_root=allowed_target_root,
                allowed_symlink_target=None,
            )
            return opened
        if not stat.S_ISREG(leaf_info.st_mode):
            raise ProfileSlotError(
                "slot_auth_source_untrusted",
                f"auth source is not a regular file: {path}",
            )
        open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(path.name, open_flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"refusing symlink auth file: {path}",
                ) from exc
            raise ProfileSlotError(
                "slot_auth_source_untrusted",
                f"unable to open auth source file {path}: {exc}",
            ) from exc
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or (info.st_mode & 0o077)
            ):
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"auth source file has unsafe type, ownership, link count, or permissions: {path}",
                )
            import fcntl

            cur_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            if cur_flags & os.O_NONBLOCK:
                fcntl.fcntl(fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        opened = fd, path
        return opened
    except BaseException:
        primary_error = True
        raise
    finally:
        try:
            os.close(parent_fd)
        except OSError as exc:
            # A failed parent close cancels the return, so we still own the child.
            if opened is not None:
                with contextlib.suppress(OSError):
                    os.close(opened[0])
            if not primary_error:
                raise ProfileSlotError(
                    "slot_auth_source_untrusted",
                    f"unable to close auth source parent directory {path.parent}: {exc}",
                ) from exc


@_slot_io_errors("slot_auth_source_untrusted", "unable to close auth source")
def _verify_regular_auth_file(
    path: Path,
    *,
    trusted_root: Path | None = None,
    allowed_symlink_target: Path | None = None,
    allowed_target_root: Path | None = None,
) -> Path | None:
    """Return verified auth file path without following arbitrary symlinks or symlink ancestors."""
    opened = _open_verified_regular_auth_fd(
        path,
        trusted_root=trusted_root,
        allowed_symlink_target=allowed_symlink_target,
        allowed_target_root=allowed_target_root,
    )
    if opened is None:
        return None
    fd, verified_path = opened
    os.close(fd)
    return verified_path


def _root_managed_home(csk_home: Path, root_profile: str, env_id: str) -> Path:
    base = Path(csk_home) / "environments" / "homes" / root_profile / env_id
    return base / "opencode" if env_id == "opencode" else base


@_slot_io_errors("slot_auth_source_untrusted", "unable to inspect XDG data directory")
def _validated_xdg_data_home(*, csk_home: Path | None = None) -> Path | None:
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        if not os.path.isabs(xdg_data):
            return None
        candidate = Path(xdg_data)
        if str(candidate) != xdg_data or ".." in candidate.parts:
            return None
        if not _is_symlink_free_dir(candidate):
            return None
        if csk_home is not None:
            real_cand = Path(os.path.realpath(candidate))
            real_home = Path(os.path.realpath(csk_home))
            if (
                real_cand == real_home
                or real_cand.is_relative_to(real_home)
                or real_home.is_relative_to(real_cand)
            ):
                return None
        cur = candidate.anchor
        if cur:
            probe = Path(cur)
            for part in candidate.parts[1:]:
                probe = probe / part
                pinfo = file_metadata(probe)
                if pinfo is None:
                    return None
                if _is_symlink_or_reparse(pinfo):
                    if (
                        sys.platform != "win32"
                        and pinfo.st_uid == 0
                        and len(probe.parts) == 2
                        and part in {"tmp", "var", "etc"}
                    ):
                        continue
                    return None
                if not stat.S_ISDIR(pinfo.st_mode):
                    return None
                if sys.platform != "win32":
                    try:
                        _check_ancestor_owner_and_mode_posix(probe, pinfo, os.geteuid())
                    except ProfileSlotError:
                        return None
        return candidate
    home_dir = Path.home()
    if not home_dir.is_absolute() or ".." in home_dir.parts:
        return None
    local_dir = home_dir / ".local"
    if not _is_symlink_free_dir(local_dir):
        return None
    default_data = local_dir / "share"
    if not default_data.is_absolute() or ".." in default_data.parts:
        return None
    if not _is_symlink_free_dir(default_data):
        return None
    if csk_home is not None:
        real_cand = Path(os.path.realpath(default_data))
        real_home = Path(os.path.realpath(csk_home))
        if (
            real_cand == real_home
            or real_cand.is_relative_to(real_home)
            or real_home.is_relative_to(real_cand)
        ):
            return None
    cur_def = default_data.anchor
    if cur_def:
        probe_def = Path(cur_def)
        for part in default_data.parts[1:]:
            probe_def = probe_def / part
            pinfo = file_metadata(probe_def)
            if pinfo is None:
                return None
            if _is_symlink_or_reparse(pinfo):
                if (
                    sys.platform != "win32"
                    and pinfo.st_uid == 0
                    and len(probe_def.parts) == 2
                    and part in {"tmp", "var", "etc"}
                ):
                    continue
                return None
            if not stat.S_ISDIR(pinfo.st_mode):
                return None
            if sys.platform != "win32":
                try:
                    _check_ancestor_owner_and_mode_posix(probe_def, pinfo, os.geteuid())
                except ProfileSlotError:
                    return None
    return default_data


def _opencode_parent_auth_candidates(
    csk_home: Path,
    root_profile: str,
    *,
    allow_native_fallback: bool = True,
) -> list[tuple[Path, Path | None, Path | None, Path | None]]:
    managed_ownership = (
        Path(csk_home)
        / "environments"
        / "ownership"
        / root_profile
        / "opencode"
        / "xdg-data"
        / "opencode"
        / "auth.json"
    )
    managed_home_xdg = (
        _root_managed_home(csk_home, root_profile, "opencode")
        / ".csk-xdg-data"
        / "opencode"
        / "auth.json"
    )
    native_auth: Path | None = None
    native_root: Path | None = None
    if allow_native_fallback:
        native_data = _validated_xdg_data_home(csk_home=csk_home)
        if native_data is not None and _is_symlink_free_dir(native_data / "opencode"):
            native_auth = native_data / "opencode" / "auth.json"
            native_root = native_data
    candidates: list[tuple[Path, Path | None, Path | None, Path | None]] = [
        (managed_ownership, Path(csk_home), native_auth, native_root),
        (managed_home_xdg, Path(csk_home), native_auth, native_root),
    ]
    if native_auth is not None:
        candidates.append((native_auth, native_root, None, None))
    return candidates


@_slot_io_errors("slot_auth_source_untrusted", "unable to inspect native auth directory")
def _validated_native_auth_dir(
    canonical: str,
    *,
    csk_home: Path,
    native_source: Path | None = None,
) -> Path | None:
    """Return validated native auth root directory for ``canonical``, refusing csk_home/symlink escapes."""
    native_dir = native_source if native_source is not None else native_path(canonical)
    try:
        check_native_path(canonical, native_dir)
    except ValueError:
        return None
    if not _is_symlink_free_dir(native_dir):
        return None
    real_cand = Path(os.path.realpath(native_dir))
    real_home = Path(os.path.realpath(csk_home))
    if (
        real_cand == real_home
        or real_cand.is_relative_to(real_home)
        or real_home.is_relative_to(real_cand)
    ):
        return None
    cur = native_dir.anchor
    if cur:
        probe = Path(cur)
        for part in native_dir.parts[1:]:
            probe = probe / part
            pinfo = file_metadata(probe)
            if pinfo is None:
                return None
            if _is_symlink_or_reparse(pinfo):
                if (
                    sys.platform != "win32"
                    and pinfo.st_uid == 0
                    and len(probe.parts) == 2
                    and part in {"tmp", "var", "etc"}
                ):
                    continue
                return None
            if not stat.S_ISDIR(pinfo.st_mode):
                return None
            if sys.platform != "win32":
                try:
                    _check_ancestor_owner_and_mode_posix(probe, pinfo, os.geteuid())
                except ProfileSlotError:
                    return None
    return native_dir


def resolve_subscription_auth_source(
    csk_home: Path,
    root_profile: str,
    env_id: str,
    *,
    native_source: Path | None = None,
    allow_native_fallback: bool = True,
) -> Path | None:
    """Locate a verified parent subscription auth file for a qualified harness."""
    root = validate_root_profile(root_profile)
    canonical = _resolve_env_id(env_id)
    if canonical not in SYMLINK_SUBSCRIPTION_HARNESSES:
        raise ProfileSlotError(
            "slot_auth_mode_unsupported",
            f"slot_auth_mode 'symlink_subscription' is not supported for harness {canonical!r}",
        )
    if canonical == "opencode":
        for candidate, cand_root, allowed_target, target_root in _opencode_parent_auth_candidates(
            csk_home,
            root,
            allow_native_fallback=allow_native_fallback,
        ):
            verified = _verify_regular_auth_file(
                candidate,
                trusted_root=cand_root,
                allowed_symlink_target=allowed_target,
                allowed_target_root=target_root,
            )
            if verified is not None:
                return verified
        return None

    rel = _MANAGED_HOME_AUTH_REL[canonical]
    native_rel = _NATIVE_HOME_AUTH_REL.get(canonical, rel)
    native_dir: Path | None = None
    trusted_native_auth: Path | None = None
    if allow_native_fallback:
        native_dir = _validated_native_auth_dir(canonical, csk_home=csk_home, native_source=native_source)
        if native_dir is not None:
            trusted_native_auth = native_dir / native_rel
    parent_candidate = _root_managed_home(csk_home, root, canonical) / rel
    verified = _verify_regular_auth_file(
        parent_candidate,
        trusted_root=Path(csk_home),
        allowed_symlink_target=trusted_native_auth,
        allowed_target_root=native_dir if trusted_native_auth is not None else None,
    )
    if verified is not None:
        return verified
    if trusted_native_auth is not None:
        return _verify_regular_auth_file(
            trusted_native_auth,
            trusted_root=native_dir,
            allowed_symlink_target=None,
        )
    return None


def _open_copy_auth_source_fd(
    csk_home: Path,
    root_profile: str,
    env_id: str,
    *,
    allow_native_fallback: bool = True,
) -> tuple[int, Path] | None:
    canonical = _resolve_env_id(env_id)
    if canonical in COPY_API_TOKEN_FORBIDDEN_HARNESSES:
        raise ProfileSlotError(
            "slot_auth_mode_unsupported",
            f"slot_auth_mode 'copy_api_token' is not supported for harness {canonical!r}",
        )
    if canonical == "opencode":
        for candidate, cand_root, allowed_target, target_root in _opencode_parent_auth_candidates(
            csk_home,
            root_profile,
            allow_native_fallback=allow_native_fallback,
        ):
            opened = _open_verified_regular_auth_fd(
                candidate,
                trusted_root=cand_root,
                allowed_symlink_target=allowed_target,
                allowed_target_root=target_root,
            )
            if opened is not None:
                return opened
        return None
    rel = _MANAGED_HOME_AUTH_REL.get(canonical)
    if rel is None:
        return None
    native_rel = _NATIVE_HOME_AUTH_REL.get(canonical, rel)
    native_dir: Path | None = None
    trusted_native_auth: Path | None = None
    if allow_native_fallback:
        native_dir = _validated_native_auth_dir(canonical, csk_home=csk_home)
        if native_dir is not None:
            trusted_native_auth = native_dir / native_rel
    parent_home = _root_managed_home(csk_home, root_profile, canonical)
    opened = _open_verified_regular_auth_fd(
        parent_home / rel,
        trusted_root=Path(csk_home),
        allowed_symlink_target=trusted_native_auth,
        allowed_target_root=native_dir if trusted_native_auth is not None else None,
    )
    if opened is not None:
        return opened
    if trusted_native_auth is not None:
        return _open_verified_regular_auth_fd(
            trusted_native_auth,
            trusted_root=native_dir,
            allowed_symlink_target=None,
        )
    return None


@_slot_io_errors("slot_auth_source_untrusted", "unable to close copy source")
def _resolve_copy_auth_source(
    csk_home: Path,
    root_profile: str,
    env_id: str,
    *,
    allow_native_fallback: bool = True,
) -> Path | None:
    opened = _open_copy_auth_source_fd(
        csk_home,
        root_profile,
        env_id,
        allow_native_fallback=allow_native_fallback,
    )
    if opened is None:
        return None
    fd, path = opened
    os.close(fd)
    return path


def slot_opencode_xdg_data_dir(csk_home: Path, root_profile: str, slot_tag: str) -> Path:
    """Return the single unified isolated ``XDG_DATA_HOME`` for a slotted ``opencode`` home."""
    return slot_managed_home(csk_home, root_profile, slot_tag, "opencode") / ".csk-xdg-data"


def _slot_auth_destination(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
    env_id: str,
) -> Path | None:
    canonical = _resolve_env_id(env_id)
    if canonical == "opencode":
        return slot_opencode_xdg_data_dir(csk_home, root_profile, slot_tag) / "opencode" / "auth.json"
    rel = _MANAGED_HOME_AUTH_REL.get(canonical)
    if rel is None:
        return None
    return slot_managed_home(csk_home, root_profile, slot_tag, canonical) / rel


@_slot_io_errors("slot_auth_source_untrusted", "unable to prepare slot auth files")
def _prepare_slot_auth_files(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
    auth_mode: SlotAuthMode,
    *,
    harness: str | None = None,
    isolated_harnesses: frozenset[str] = frozenset(),
) -> None:
    """Prepare slot credential files safely according to ``auth_mode``.

    ``brokered_placeholder`` and ``none`` never copy or symlink host/parent secrets.
    ``claude_code`` is never touched by ``copy_api_token`` or ``symlink_subscription``.
    """
    if auth_mode in {"none", "brokered_placeholder"}:
        return

    if auth_mode == "symlink_subscription":
        targets: tuple[str, ...] = (
            (_resolve_env_id(harness),) if harness is not None else tuple(sorted(SYMLINK_SUBSCRIPTION_HARNESSES))
        )
        for env_id in targets:
            if env_id in isolated_harnesses:
                if harness is not None:
                    raise ProfileSlotError(
                        "policy_widening_forbidden",
                        f"slot_auth_mode 'symlink_subscription' is forbidden when environments.isolation.{root_profile}.{env_id}='isolated'",
                    )
                continue
            source = resolve_subscription_auth_source(
                csk_home,
                root_profile,
                env_id,
                allow_native_fallback=(env_id not in isolated_harnesses),
            )
            if source is None:
                continue
            dest = _slot_auth_destination(csk_home, root_profile, slot_tag, env_id)
            if dest is None:
                continue
            _ensure_trusted_dir_chain(csk_home, dest.parent, create=True)
            try:
                existing = file_metadata(dest)
                if existing is not None:
                    if stat.S_ISLNK(existing.st_mode) and Path(os.readlink(dest)) == source:
                        continue
                    raise ProfileSlotError(
                        "slot_auth_conflict",
                        f"destination auth path already exists and differs: {dest}",
                    )
                os.symlink(source, dest)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to link subscription auth file {dest}: {exc}",
                ) from exc
        return

    if auth_mode == "copy_api_token":
        if harness is not None:
            copy_targets: tuple[str, ...] = (_resolve_env_id(harness),)
        else:
            copy_targets = tuple(
                env_id
                for env_id in sorted(ADAPTERS)
                if env_id not in COPY_API_TOKEN_FORBIDDEN_HARNESSES
            )
        for env_id in copy_targets:
            opened = _open_copy_auth_source_fd(
                csk_home,
                root_profile,
                env_id,
                allow_native_fallback=(env_id not in isolated_harnesses),
            )
            if opened is None:
                continue
            src_fd, _src_path = opened
            with _closing_fd(src_fd):
                dest = _slot_auth_destination(csk_home, root_profile, slot_tag, env_id)
                if dest is None:
                    continue
                data = _read_fd_bounded(src_fd, max_bytes=_MAX_AUTH_COPY_BYTES)
            _write_private_bytes_atomic(csk_home, dest, data)


# ---------------------------------------------------------------------------
# Lease discovery & live non-blocking flock probes
# ---------------------------------------------------------------------------


def iter_profile_slot_state_dirs(
    csk_home: Path,
    root_profile: str,
) -> list[tuple[str, str, Path]]:
    """Return all ``(slot_tag, env_id, state_dir)`` entries under ``slot-ownership/<root_profile>``."""
    root = validate_root_profile(root_profile)
    profile_own_dir = slot_ownership_root(csk_home) / root
    if not _ensure_trusted_dir_chain(csk_home, profile_own_dir, create=False):
        return []
    entries: list[tuple[str, str, Path]] = []
    try:
        tag_dirs = sorted(profile_own_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"unable to list slot ownership store {profile_own_dir}: {exc}",
        ) from exc
    for tag_dir in tag_dirs:
        try:
            tag_info = file_metadata(tag_dir)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect slot ownership entry {tag_dir}: {exc}",
            ) from exc
        if tag_info is None or _is_benign_ds_store(tag_dir, tag_info):
            continue
        if _is_symlink_or_reparse(tag_info) or not stat.S_ISDIR(tag_info.st_mode):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unexpected non-directory in slot ownership store: {tag_dir}",
            )
        validate_slot_tag(tag_dir.name)
        _ensure_trusted_dir_chain(csk_home, tag_dir, create=False)
        try:
            env_dirs = sorted(tag_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to list slot ownership directory {tag_dir}: {exc}",
            ) from exc
        for env_dir in env_dirs:
            try:
                env_info = file_metadata(env_dir)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to inspect slot ownership entry {env_dir}: {exc}",
                ) from exc
            if env_info is None or _is_benign_ds_store(env_dir, env_info):
                continue
            if _is_symlink_or_reparse(env_info) or not stat.S_ISDIR(env_info.st_mode):
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unexpected non-directory in slot ownership store: {env_dir}",
                )
            _ensure_trusted_dir_chain(csk_home, env_dir, create=False)
            entries.append((tag_dir.name, env_dir.name, env_dir))
    return entries


def iter_profile_slot_lease_paths(csk_home: Path, root_profile: str) -> list[Path]:
    """Return every existing lease file path under ``slot-ownership/<root_profile>/*/*/lease``."""
    lease_paths: list[Path] = []
    for _slot_tag, _env_id, state_dir in iter_profile_slot_state_dirs(csk_home, root_profile):
        candidate = state_dir / "lease"
        try:
            info = file_metadata(candidate)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect slot lease path {candidate}: {exc}",
            ) from exc
        if info is None:
            continue
        if _is_symlink_or_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"slot lease path is not a regular file: {candidate}",
            )
        lease_paths.append(candidate)
    return lease_paths


@_slot_io_errors("slot_store_untrusted", "unable to acquire slot state lock")
def _try_acquire_slot_state_lock(
    csk_home: Path,
    state_dir: Path,
) -> tuple[bool, int | None]:
    """Probe and optionally hold a non-blocking exclusive lock on one slot state directory.

    Returns ``(is_busy, open_fd_or_none)``. Caller MUST close ``open_fd`` if not None.
    """
    _ensure_trusted_dir_chain(csk_home, state_dir, create=False)
    try:
        gui_meta = file_metadata(state_dir / "gui-holder")
        res_meta = file_metadata(state_dir / "station-reservation")
    except OSError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"unable to inspect slot state directory {state_dir}: {exc}",
        ) from exc
    if gui_meta is not None:
        return True, None
    if res_meta is not None:
        return True, None
    if sys.platform != "win32":
        from .agent_process_lease import observed

        try:
            _, active = observed(csk_home, state_dir)
        except ValueError:
            return True, None
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect slot process lease in {state_dir}: {exc}",
            ) from exc
        if active:
            return True, None

    lease_file = state_dir / "lease"
    if sys.platform == "win32":
        import msvcrt

        try:
            info = file_metadata(lease_file)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect slot lease file {lease_file}: {exc}",
            ) from exc
        if info is None:
            return False, None
        if _is_symlink_or_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"untrusted slot lease file: {lease_file}")
        try:
            fd = os.open(lease_file, os.O_RDWR | getattr(os, "O_BINARY", 0))
        except FileNotFoundError:
            return False, None
        except OSError:
            return True, None
        busy = False
        try:
            finfo = os.fstat(fd)
            if (
                not stat.S_ISREG(finfo.st_mode)
                or finfo.st_nlink != 1
                or not os.path.samestat(info, finfo)
            ):
                raise ProfileSlotError("slot_store_untrusted", f"untrusted slot lease file: {lease_file}")
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                busy = True
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        if busy:
            os.close(fd)
            return True, None
        return False, fd

    import fcntl

    try:
        fd = os.open(lease_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ProfileSlotError("slot_store_untrusted", f"refusing symlink lease: {lease_file}") from exc
        return True, None

    busy = False
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or (info.st_mode & 0o077)
        ):
            raise ProfileSlotError("slot_store_untrusted", f"untrusted slot lease file: {lease_file}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if isinstance(exc, BlockingIOError) or exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                busy = True
            else:
                raise
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    if busy:
        os.close(fd)
        return True, None
    return False, fd


@_slot_io_errors("slot_store_untrusted", "unable to probe slot lease state")
def probe_slot_leased_harnesses(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
) -> tuple[str, ...]:
    """Return sorted harness IDs currently holding a live lease on ``(root_profile, slot_tag)``."""
    root = validate_root_profile(root_profile)
    tag = validate_slot_tag(slot_tag)
    tag_own_dir = slot_ownership_root(csk_home) / root / tag
    if not _ensure_trusted_dir_chain(csk_home, tag_own_dir, create=False):
        return ()
    leased: list[str] = []
    try:
        env_dirs = sorted(tag_own_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"unable to inspect slot ownership directory {tag_own_dir}: {exc}",
        ) from exc
    for env_dir in env_dirs:
        try:
            info = file_metadata(env_dir)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect slot ownership entry {env_dir}: {exc}",
            ) from exc
        if info is None or _is_benign_ds_store(env_dir, info):
            continue
        if _is_symlink_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unexpected non-directory in slot ownership store: {env_dir}",
            )
        busy, fd = _try_acquire_slot_state_lock(csk_home, env_dir)
        if fd is not None:
            os.close(fd)
        if busy:
            leased.append(env_dir.name)
    return tuple(leased)


def is_slot_leased(csk_home: Path, root_profile: str, slot_tag: str) -> bool:
    """Return True if any harness currently holds a live lease on ``(root_profile, slot_tag)``."""
    return bool(probe_slot_leased_harnesses(csk_home, root_profile, slot_tag))


# ---------------------------------------------------------------------------
# Public slot lifecycle operations: fork_slot, list_slots, prune_slots, GC
# ---------------------------------------------------------------------------


def fork_slot(
    csk_home: Path,
    root_profile: str,
    *,
    slot_tag: str | None = None,
    auth_mode: str = "none",
    ephemeral: bool = False,
    track_parent: bool = True,
    harness: str | None = None,
    allow_slot_cloning: bool | None = None,
    sandboxed_bypass: bool | None = None,
    isolated_harnesses: frozenset[str] | None = None,
    exist_ok: bool = False,
    tier2_sandbox: bool = False,
) -> SlotInfo:
    """Create a SafeName profile slot with ``0600`` ``slot.json`` and validated auth wiring."""
    if allow_slot_cloning is False:
        raise ProfileSlotError(
            "policy_widening_forbidden",
            "slot cloning is disabled by policy (environments.allow_slot_cloning=false)",
            reason_code="slot_cloning_disabled",
        )

    root = validate_root_profile(root_profile)
    # Always load effective config (including System Policy) fail-closed so programmatic callers
    # cannot bypass environments.allow_slot_cloning, environments.isolation, or sandboxed_bypass.
    from . import agent_config, config
    from .exit_codes import extract_error_code

    cfg_path = config.config_path()
    target_cfg = cfg_path if cfg_path.parent == Path(csk_home) else Path(csk_home) / "config.json"
    try:
        eff_cfg = config.load_config(target_cfg, quiet=True)
    except config.ConfigError as exc:
        code = extract_error_code(exc) or "config_invalid"
        raise ProfileSlotError(code, str(exc)) from exc
    if not eff_cfg.allow_slot_cloning:
        raise ProfileSlotError(
            "policy_widening_forbidden",
            "slot cloning is disabled by policy (environments.allow_slot_cloning=false)",
            reason_code="slot_cloning_disabled",
        )
    knobs = eff_cfg.agent_policy()
    prof_iso = agent_config.lookup_profile_map(knobs.get("isolation"), root)
    cfg_isolated = (
        frozenset(h for h, v in prof_iso.items() if isinstance(h, str) and v == "isolated")
        if isinstance(prof_iso, dict)
        else frozenset()
    )
    eff_isolated = cfg_isolated | (isolated_harnesses or frozenset())

    raw_perm = agent_config.lookup_profile_map(eff_cfg.environments.get("permissions"), root)
    perm_floor = agent_config.profile_permission_floor(root, eff_cfg)
    eff_perm = raw_perm if isinstance(raw_perm, str) else None
    if perm_floor is not None and (
        eff_perm is None or agent_config.permission_rank(eff_perm) < agent_config.permission_rank(perm_floor)
    ):
        eff_perm = perm_floor
    raw_sb_cfg = agent_config.lookup_profile_map(eff_cfg.environments_sandbox, root)
    raw_sb_env = agent_config.lookup_profile_map(eff_cfg.environments.get("sandbox"), root)
    sb_floor = agent_config.profile_sandbox_floor(root)
    root_sb_enabled = bool(
        (raw_sb_cfg is not None and getattr(raw_sb_cfg, "enabled", False) is True)
        or (isinstance(raw_sb_env, dict) and raw_sb_env.get("enabled") is True)
        or (sb_floor is not None and bool(sb_floor[0]))
    )
    eff_sandboxed_bypass = (
        bool(sandboxed_bypass)
        or (eff_perm == "sandboxed_bypass")
        or ((root_sb_enabled or bool(eff_cfg.sandbox_required_for_bypass)) and eff_perm == "yolo")
    )
    eff_tier2_sandbox = bool(tier2_sandbox) or root_sb_enabled

    if slot_tag is None:
        if ephemeral:
            tag = generate_ephemeral_slot_tag()
        else:
            raise ProfileSlotError(
                "slot_tag_invalid",
                "slot_tag is required for non-ephemeral slots",
            )
    else:
        tag = validate_slot_tag(slot_tag)
        if not ephemeral and is_ephemeral_slot_tag(tag):
            raise ProfileSlotError(
                "slot_tag_invalid",
                f"slot tag {tag!r} uses the reserved ephemeral tmp-* prefix without ephemeral=True",
            )
        if ephemeral and not is_ephemeral_slot_tag(tag):
            raise ProfileSlotError(
                "slot_tag_invalid",
                f"ephemeral slot tag {tag!r} must match the ephemeral tmp-<12hex> format",
            )

    validated_mode = validate_slot_auth_mode(
        auth_mode,
        harness=harness,
        sandboxed_bypass=eff_sandboxed_bypass,
    )
    if validated_mode == "symlink_subscription":
        target_set = (
            {_resolve_env_id(harness)} if harness is not None else set(SYMLINK_SUBSCRIPTION_HARNESSES)
        )
        if target_set and target_set.issubset(eff_isolated):
            raise ProfileSlotError(
                "policy_widening_forbidden",
                f"slot_auth_mode 'symlink_subscription' is forbidden by environments.isolation='isolated' for profile {root!r}",
            )
    if eff_tier2_sandbox:
        validate_slot_auth_mode(
            validated_mode,
            harness=harness,
            sandboxed_bypass=eff_sandboxed_bypass,
            tier2_sandbox=True,
        )

    existing = read_slot_metadata(csk_home, root, tag)
    if existing is not None:
        if not exist_ok:
            raise ProfileSlotError(
                "slot_already_exists",
                f"slot {root}@{tag} already exists",
            )
        validate_slot_auth_mode(
            existing.slot_auth_mode,
            harness=harness,
            sandboxed_bypass=eff_sandboxed_bypass,
        )
        if existing.slot_auth_mode == "symlink_subscription":
            ex_targets = (
                {_resolve_env_id(harness)} if harness is not None else set(SYMLINK_SUBSCRIPTION_HARNESSES)
            )
            if ex_targets and ex_targets.issubset(eff_isolated):
                raise ProfileSlotError(
                    "policy_widening_forbidden",
                    f"slot_auth_mode 'symlink_subscription' is forbidden by environments.isolation='isolated' for profile {root!r}",
                )
        if eff_tier2_sandbox:
            validate_slot_auth_mode(
                existing.slot_auth_mode,
                harness=harness,
                sandboxed_bypass=eff_sandboxed_bypass,
                tier2_sandbox=True,
            )
        leased_harnesses = probe_slot_leased_harnesses(csk_home, root, tag)
        return SlotInfo(
            root_profile=existing.root_profile,
            slot_tag=existing.slot_tag,
            path=slot_dir(csk_home, root, tag),
            metadata_path=slot_metadata_path(csk_home, root, tag),
            track_parent=existing.track_parent,
            ephemeral=existing.ephemeral,
            slot_auth_mode=existing.slot_auth_mode,
            created_at_utc=existing.created_at_utc,
            leased=bool(leased_harnesses),
            leased_harnesses=leased_harnesses,
        )

    target_dir = slot_dir(csk_home, root, tag)
    try:
        existing_dir_info = file_metadata(target_dir)
    except OSError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"unable to inspect slot directory {target_dir}: {exc}",
        ) from exc
    if existing_dir_info is not None:
        raise ProfileSlotError(
            "slot_metadata_missing",
            f"slot directory already exists without valid slot.json: {target_dir}",
        )

    pinned_lock_sha: str | None = None
    if not track_parent:
        from .agent_profiles import load_profile

        parent_prof = load_profile(Path(csk_home), root)
        raw_pin = parent_prof.get("pin") if isinstance(parent_prof, dict) else None
        if isinstance(raw_pin, str) and raw_pin.startswith("sha256:"):
            cand_sha = raw_pin.removeprefix("sha256:")
            if re.fullmatch(r"[0-9a-f]{64}", cand_sha) is not None:
                pinned_lock_sha = cand_sha
        if pinned_lock_sha is None:
            raise ProfileSlotError(
                "slot_pinned_generation_unavailable",
                f"cannot pin generation for non-tracking slot {root}@{tag}: parent profile pin unavailable",
            )

    _ensure_trusted_dir_chain(csk_home, target_dir, create=True)

    meta = SlotMetadata(
        schema_version=SLOT_METADATA_SCHEMA_VERSION,
        root_profile=root,
        slot_tag=tag,
        track_parent=bool(track_parent),
        ephemeral=bool(ephemeral),
        slot_auth_mode=validated_mode,
        created_at_utc=_utc_now_iso(),
        pinned_lock_sha256=pinned_lock_sha,
    )
    try:
        meta_path = write_slot_metadata(csk_home, meta)
        _prepare_slot_auth_files(
            csk_home,
            root,
            tag,
            validated_mode,
            harness=harness,
            isolated_harnesses=eff_isolated,
        )
        leased_harnesses = probe_slot_leased_harnesses(csk_home, root, tag)
    except BaseException:
        try:
            _safe_rmtree_under_csk_home(csk_home, target_dir)
        except Exception:
            if sys.platform != "win32":
                try:
                    pfd, rdev, rmnt = _open_trusted_dir_fd_posix(csk_home, target_dir.parent)
                    try:
                        _rmtree_dir_fd_posix(pfd, target_dir.name, rdev, os.geteuid(), root_mnt_id=rmnt)
                    finally:
                        os.close(pfd)
                except Exception:
                    pass
        raise

    return SlotInfo(
        root_profile=meta.root_profile,
        slot_tag=meta.slot_tag,
        path=target_dir,
        metadata_path=meta_path,
        track_parent=meta.track_parent,
        ephemeral=meta.ephemeral,
        slot_auth_mode=meta.slot_auth_mode,
        created_at_utc=meta.created_at_utc,
        leased=bool(leased_harnesses),
        leased_harnesses=leased_harnesses,
    )


def iter_orphan_slot_dirs(
    csk_home: Path,
    root_profile: str | None = None,
) -> list[Path]:
    """Return slot directories under ``environments/slots`` that lack a valid ``slot.json``."""
    base = slots_root(csk_home)
    if not _ensure_trusted_dir_chain(csk_home, base, create=False):
        return []
    if root_profile is not None:
        profile_dirs = [base / validate_root_profile(root_profile)]
    else:
        try:
            profile_dirs = sorted(base.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to list slots root {base}: {exc}",
            ) from exc
    orphans: list[Path] = []
    for pdir in profile_dirs:
        try:
            pinfo = file_metadata(pdir)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect slot profile directory {pdir}: {exc}",
            ) from exc
        if pinfo is None or _is_benign_ds_store(pdir, pinfo):
            continue
        if _is_symlink_or_reparse(pinfo) or not stat.S_ISDIR(pinfo.st_mode):
            continue
        try:
            prof_name = validate_root_profile(pdir.name)
        except ProfileSlotError:
            orphans.append(pdir)
            continue
        _ensure_trusted_dir_chain(csk_home, pdir, create=False)
        try:
            tag_dirs_orphan = sorted(pdir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to list slot profile directory {pdir}: {exc}",
            ) from exc
        for tag_dir in tag_dirs_orphan:
            try:
                tinfo = file_metadata(tag_dir)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to inspect slot directory {tag_dir}: {exc}",
                ) from exc
            if tinfo is None or _is_benign_ds_store(tag_dir, tinfo):
                continue
            if _is_symlink_or_reparse(tinfo) or not stat.S_ISDIR(tinfo.st_mode):
                orphans.append(tag_dir)
                continue
            try:
                tag_name = validate_slot_tag(tag_dir.name)
                meta = read_slot_metadata(csk_home, prof_name, tag_name)
            except ProfileSlotError:
                orphans.append(tag_dir)
                continue
            if meta is None:
                orphans.append(tag_dir)
    return orphans


def list_slots(
    csk_home: Path,
    root_profile: str | None = None,
    *,
    skip_corrupt: bool = False,
    warnings: list[str] | None = None,
) -> list[SlotInfo]:
    """List persisted profile slots (optionally filtered by ``root_profile``) with live lease probes."""
    base = slots_root(csk_home)
    if not _ensure_trusted_dir_chain(csk_home, base, create=False):
        return []

    if root_profile is not None:
        validated_root = validate_root_profile(root_profile)
        profile_dirs = [base / validated_root]
    else:
        try:
            profile_dirs = sorted(base.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            if skip_corrupt:
                if warnings is not None:
                    warnings.append(f"unable to list slots root {base}: {exc}")
                return []
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to list slots root {base}: {exc}",
            ) from exc

    results: list[SlotInfo] = []
    for pdir in profile_dirs:
        try:
            pinfo = file_metadata(pdir)
        except OSError as exc:
            if skip_corrupt:
                if warnings is not None:
                    warnings.append(f"unable to inspect slot profile directory {pdir}: {exc}")
                continue
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to inspect slot profile directory {pdir}: {exc}",
            ) from exc
        if pinfo is None or _is_benign_ds_store(pdir, pinfo):
            continue
        if _is_symlink_or_reparse(pinfo) or not stat.S_ISDIR(pinfo.st_mode):
            if skip_corrupt:
                if warnings is not None:
                    warnings.append(f"skipping untrusted slot profile entry: {pdir}")
                continue
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unexpected non-directory in slots root: {pdir}",
            )
        try:
            prof_name = validate_root_profile(pdir.name)
            _ensure_trusted_dir_chain(csk_home, pdir, create=False)
            tag_dirs = sorted(pdir.iterdir(), key=lambda p: p.name)
        except (ProfileSlotError, OSError) as exc:
            if skip_corrupt:
                if warnings is not None:
                    warnings.append(f"skipping untrusted slot profile dir {pdir}: {exc}")
                continue
            if isinstance(exc, ProfileSlotError):
                raise
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to list slot profile directory {pdir}: {exc}",
            ) from exc
        for tag_dir in tag_dirs:
            try:
                tinfo = file_metadata(tag_dir)
            except OSError as exc:
                if skip_corrupt:
                    if warnings is not None:
                        warnings.append(f"unable to inspect slot entry {tag_dir}: {exc}")
                    continue
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to inspect slot entry {tag_dir}: {exc}",
                ) from exc
            if tinfo is None or _is_benign_ds_store(tag_dir, tinfo):
                continue
            if _is_symlink_or_reparse(tinfo) or not stat.S_ISDIR(tinfo.st_mode):
                if skip_corrupt:
                    if warnings is not None:
                        warnings.append(f"skipping untrusted slot entry: {tag_dir}")
                    continue
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unexpected non-directory in profile slots directory: {tag_dir}",
                )
            try:
                tag_name = validate_slot_tag(tag_dir.name)
                meta = read_slot_metadata(csk_home, prof_name, tag_name)
                if meta is None:
                    if warnings is not None:
                        warnings.append(f"slot directory missing slot.json: {tag_dir}")
                    continue
                leased_harnesses = probe_slot_leased_harnesses(csk_home, prof_name, tag_name)
            except (ProfileSlotError, OSError) as exc:
                if skip_corrupt:
                    if warnings is not None:
                        warnings.append(f"skipping corrupt slot {tag_dir}: {exc}")
                    continue
                if isinstance(exc, ProfileSlotError):
                    raise
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to inspect slot {tag_dir}: {exc}",
                ) from exc
            results.append(
                SlotInfo(
                    root_profile=meta.root_profile,
                    slot_tag=meta.slot_tag,
                    path=tag_dir,
                    metadata_path=tag_dir / "slot.json",
                    track_parent=meta.track_parent,
                    ephemeral=meta.ephemeral,
                    slot_auth_mode=meta.slot_auth_mode,
                    created_at_utc=meta.created_at_utc,
                    leased=bool(leased_harnesses),
                    leased_harnesses=leased_harnesses,
                )
            )
    results.sort(key=lambda item: (item.root_profile, item.slot_tag))
    return results


def _fd_mnt_id_linux(fd: int) -> int | None:
    """Return Linux mount ID for ``fd`` via ``/proc/self/fdinfo/<fd>``, or ``None`` if unavailable."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        text = Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="ascii", errors="ignore")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("mnt_id:"):
            raw = line.split(":", 1)[1].strip()
            try:
                return int(raw)
            except ValueError:
                return None
    return None


_MAX_RMTREE_OPEN_FDS = 16


def _open_trusted_subdir_for_rm_posix(
    parent_fd: int,
    name: str,
    info: os.stat_result,
    root_dev: int,
    euid: int,
    *,
    root_mnt_id: int | None = None,
) -> int:
    """Open and widen ``name`` under ``parent_fd`` without following symlinks, verifying dev/uid/mnt_id."""
    if sys.platform == "win32":
        raise ProfileSlotError("slot_store_untrusted", "POSIX dir_fd removal unavailable on Windows")
    if info.st_uid != euid:
        raise ProfileSlotError("slot_store_untrusted", f"refusing directory not owned by current user: {name}")
    open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            fd = os.open(name, open_flags, dir_fd=parent_fd)
        except PermissionError as exc:
            if sys.platform.startswith("linux") and hasattr(os, "O_PATH"):
                pfd = os.open(
                    name,
                    int(getattr(os, "O_PATH")) | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=parent_fd,
                )
                with _closing_fd(pfd):
                    pinfo = os.fstat(pfd)
                    if not os.path.samestat(info, pinfo) or pinfo.st_uid != euid:
                        raise ProfileSlotError("slot_store_untrusted", f"directory changed during removal: {name}")
                    if root_mnt_id is not None:
                        pmnt = _fd_mnt_id_linux(pfd)
                        if pmnt is None or pmnt != root_mnt_id:
                            raise ProfileSlotError("slot_store_untrusted", f"refusing cross-mount removal: {name}")
                    if pinfo.st_dev != root_dev:
                        raise ProfileSlotError("slot_store_untrusted", f"refusing cross-device removal: {name}")
                    os.chmod(f"/proc/self/fd/{pfd}", 0o700)
            elif sys.platform == "darwin":
                os.chmod(name, 0o700, dir_fd=parent_fd, follow_symlinks=False)
            else:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to widen directory for removal {name}: {exc}",
                ) from exc
            fd = os.open(name, open_flags, dir_fd=parent_fd)
    except OSError as exc:
        raise ProfileSlotError("slot_store_untrusted", f"unable to open directory for removal {name}: {exc}") from exc
    try:
        try:
            finfo = os.fstat(fd)
        except OSError as exc:
            raise ProfileSlotError("slot_store_untrusted", f"unable to stat directory during removal {name}: {exc}") from exc
        if not os.path.samestat(info, finfo) or finfo.st_dev != root_dev or finfo.st_uid != euid:
            raise ProfileSlotError("slot_store_untrusted", f"directory identity mismatch during removal: {name}")
        if root_mnt_id is not None:
            fmnt = _fd_mnt_id_linux(fd)
            if fmnt is None or fmnt != root_mnt_id:
                raise ProfileSlotError("slot_store_untrusted", f"refusing cross-mount removal: {name}")
        if (finfo.st_mode & 0o700) != 0o700:
            try:
                os.fchmod(fd, 0o700)
            except OSError as exc:
                raise ProfileSlotError("slot_store_untrusted", f"unable to widen directory mode during removal {name}: {exc}") from exc
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def _rmtree_dir_fd_posix(
    parent_fd: int,
    name: str,
    root_dev: int,
    euid: int,
    *,
    root_mnt_id: int | None = None,
) -> None:
    """Iteratively delete ``name`` under ``parent_fd`` using bounded ``dir_fd`` FDs + ``O_NOFOLLOW`` + ``fchmod``."""
    if sys.platform == "win32":
        raise ProfileSlotError("slot_store_untrusted", "POSIX dir_fd removal unavailable on Windows")
    root_info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if root_info.st_dev != root_dev:
        raise ProfileSlotError("slot_store_untrusted", f"refusing cross-device removal: {name}")
    if not stat.S_ISDIR(root_info.st_mode):
        after = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not os.path.samestat(root_info, after):
            raise ProfileSlotError("slot_store_untrusted", f"entry swapped before unlink: {name}")
        os.unlink(name, dir_fd=parent_fd)
        return

    root_dir_fd = _open_trusted_subdir_for_rm_posix(
        parent_fd, name, root_info, root_dev, euid, root_mnt_id=root_mnt_id
    )
    window: list[tuple[tuple[str, ...], int]] = []
    expected_inos: dict[tuple[str, ...], int] = {}

    def _evict_from_window(target_parts: tuple[str, ...]) -> None:
        while window and (
            len(window[-1][0]) > len(target_parts)
            or target_parts[: len(window[-1][0])] != window[-1][0]
        ):
            _old_p, old_fd = window.pop()
            os.close(old_fd)

    def _open_rel(target_parts: tuple[str, ...]) -> int:
        if not target_parts:
            return root_dir_fd
        _evict_from_window(target_parts)
        if window:
            cur_parts, cur_fd = window[-1]
        else:
            cur_parts, cur_fd = (), root_dir_fd
        for seg in target_parts[len(cur_parts) :]:
            sinfo = os.stat(seg, dir_fd=cur_fd, follow_symlinks=False)
            if sinfo.st_dev != root_dev or not stat.S_ISDIR(sinfo.st_mode):
                raise ProfileSlotError("slot_store_untrusted", f"refusing unexpected entry during removal: {seg}")
            next_parts = (*cur_parts, seg)
            prev_ino = expected_inos.get(next_parts)
            if prev_ino is not None and sinfo.st_ino != prev_ino:
                raise ProfileSlotError("slot_store_untrusted", f"directory swapped during removal: {seg}")
            cfd = _open_trusted_subdir_for_rm_posix(
                cur_fd, seg, sinfo, root_dev, euid, root_mnt_id=root_mnt_id
            )
            expected_inos[next_parts] = sinfo.st_ino
            window.append((next_parts, cfd))
            if len(window) > _MAX_RMTREE_OPEN_FDS:
                _ev_p, ev_fd = window.pop(0)
                os.close(ev_fd)
            cur_parts, cur_fd = next_parts, cfd
        return cur_fd

    try:
        # Iterative post-order stack: (rel_parts, children_done, expected_stat_for_rmdir)
        stack: list[tuple[tuple[str, ...], bool, os.stat_result | None]] = [((), False, None)]
        while stack:
            rel_parts, children_done, expected_st = stack.pop()
            if children_done:
                if not rel_parts:
                    continue
                leaf = rel_parts[-1]
                p_parts = rel_parts[:-1]
                # Close leaf FD from window if currently cached before rmdir.
                _evict_from_window(p_parts)
                pfd = _open_rel(p_parts)
                after_st = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
                if expected_st is not None and not os.path.samestat(expected_st, after_st):
                    raise ProfileSlotError("slot_store_untrusted", f"directory swapped before rmdir: {leaf}")
                if after_st.st_dev != root_dev or after_st.st_uid != euid or not stat.S_ISDIR(after_st.st_mode):
                    raise ProfileSlotError("slot_store_untrusted", f"untrusted directory before rmdir: {leaf}")
                os.rmdir(leaf, dir_fd=pfd)
                expected_inos.pop(rel_parts, None)
                continue

            cur_fd = _open_rel(rel_parts)
            child_dirs: list[tuple[tuple[str, ...], os.stat_result]] = []
            for child in os.listdir(cur_fd):
                cinfo = os.stat(child, dir_fd=cur_fd, follow_symlinks=False)
                if cinfo.st_dev != root_dev:
                    raise ProfileSlotError("slot_store_untrusted", f"refusing cross-device removal: {child}")
                if stat.S_ISDIR(cinfo.st_mode):
                    if cinfo.st_uid != euid:
                        raise ProfileSlotError(
                            "slot_store_untrusted", f"refusing directory not owned by current user: {child}"
                        )
                    c_parts = (*rel_parts, child)
                    expected_inos[c_parts] = cinfo.st_ino
                    child_dirs.append((c_parts, cinfo))
                else:
                    after_f = os.stat(child, dir_fd=cur_fd, follow_symlinks=False)
                    if not os.path.samestat(cinfo, after_f):
                        raise ProfileSlotError("slot_store_untrusted", f"entry swapped before unlink: {child}")
                    os.unlink(child, dir_fd=cur_fd)
            if rel_parts:
                stack.append((rel_parts, True, expected_st))
            for c_parts, cinfo in reversed(child_dirs):
                stack.append((c_parts, False, cinfo))
    finally:
        while window:
            _wp, wfd = window.pop()
            with contextlib.suppress(OSError):
                os.close(wfd)
        with contextlib.suppress(OSError):
            os.close(root_dir_fd)

    after_root = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not os.path.samestat(root_info, after_root):
        raise ProfileSlotError("slot_store_untrusted", f"directory swapped before rmdir: {name}")
    os.rmdir(name, dir_fd=parent_fd)


def _rmtree_windows_no_reparse(target: Path) -> None:
    """Iteratively remove ``target`` on Windows refusing NTFS directory reparse points while unlinking file symlinks."""
    stack: list[tuple[Path, bool]] = [(target, False)]
    while stack:
        cur, children_done = stack.pop()
        info = file_metadata(cur)
        if info is None:
            continue
        is_dir_attr = bool(
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_DIRECTORY", 0x10)
        )
        if _is_symlink_or_reparse(info):
            if stat.S_ISDIR(info.st_mode) or is_dir_attr:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"refusing Windows directory reparse point during removal: {cur}",
                )
            cur.unlink()
            continue
        if stat.S_ISDIR(info.st_mode):
            if children_done:
                with contextlib.suppress(OSError):
                    os.chmod(cur, stat.S_IWRITE | stat.S_IREAD)
                cur.rmdir()
            else:
                with contextlib.suppress(OSError):
                    os.chmod(cur, stat.S_IWRITE | stat.S_IREAD)
                stack.append((cur, True))
                for child in list(cur.iterdir()):
                    stack.append((child, False))
        else:
            with contextlib.suppress(OSError):
                os.chmod(cur, stat.S_IWRITE | stat.S_IREAD)
            cur.unlink()


def slot_trash_root(csk_home: Path) -> Path:
    """Private sibling trash directory outside ``environments/slots/`` for atomic detach."""
    return Path(csk_home) / "environments" / ".slot-trash"


@_slot_io_errors("slot_store_untrusted", "unable to open trusted directory")
def _open_trusted_dir_fd_posix(
    csk_home: Path,
    target_dir: Path,
    *,
    strict_0700: bool = False,
) -> tuple[int, int, int | None]:
    """Open ``target_dir`` by walking component-by-component via ``dir_fd`` anchored at ``csk_home``."""
    if sys.platform == "win32":
        raise ProfileSlotError("slot_store_untrusted", "POSIX dir_fd walk unavailable on Windows")
    euid = os.geteuid()
    home_abs = Path(os.path.abspath(os.fspath(csk_home)))
    target_abs = Path(os.path.abspath(os.fspath(target_dir)))
    try:
        rel = target_abs.relative_to(home_abs)
    except ValueError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"target directory escapes csk_home: {target_dir}",
        ) from exc
    open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        cur_fd = os.open(home_abs, open_flags)
    except OSError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"unable to open trusted csk_home root {csk_home}: {exc}",
        ) from exc
    try:
        root_st = os.fstat(cur_fd)
        if (
            not stat.S_ISDIR(root_st.st_mode)
            or root_st.st_uid != euid
            or (root_st.st_mode & 0o022) != 0
        ):
            raise ProfileSlotError("slot_store_untrusted", f"untrusted csk_home root: {csk_home}")
        root_dev = root_st.st_dev
        root_mnt_id = _fd_mnt_id_linux(cur_fd)
        if sys.platform.startswith("linux") and root_mnt_id is None:
            raise ProfileSlotError("slot_store_untrusted", f"unable to determine Linux mount id for {csk_home}")
        for part in rel.parts:
            try:
                next_fd = os.open(part, open_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to open trusted component under csk_home ({part}): {exc}",
                ) from exc
            old_fd = cur_fd
            cur_fd = next_fd
            os.close(old_fd)
            st = os.fstat(cur_fd)
            if (
                not stat.S_ISDIR(st.st_mode)
                or st.st_uid != euid
                or st.st_dev != root_dev
                or (st.st_mode & 0o022) != 0
            ):
                raise ProfileSlotError("slot_store_untrusted", f"untrusted ancestor under csk_home: {part}")
            if sys.platform.startswith("linux"):
                fmnt = _fd_mnt_id_linux(cur_fd)
                if fmnt is None or fmnt != root_mnt_id:
                    raise ProfileSlotError("slot_store_untrusted", f"cross-mount ancestor under csk_home: {part}")
        if strict_0700:
            leaf_st = os.fstat(cur_fd)
            if (leaf_st.st_mode & 0o077) != 0:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"private slot directory has unsafe group/other permissions: {target_dir}",
                )
        return cur_fd, root_dev, root_mnt_id
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(cur_fd)
        raise


@_slot_io_errors("slot_store_untrusted", "unable to prepare slot trash directory")
def _ensure_slot_trash_fd_posix(csk_home: Path) -> tuple[int, int, int | None]:
    """Create (via ``dir_fd``) and open private ``0o700`` ``environments/.slot-trash/`` without path TOCTOU."""
    if sys.platform == "win32":
        raise ProfileSlotError("slot_store_untrusted", "POSIX dir_fd trash unavailable on Windows")
    euid = os.geteuid()
    env_dir = Path(csk_home) / "environments"
    _ensure_trusted_dir_chain(csk_home, env_dir, create=True)
    env_fd, env_dev, env_mnt_id = _open_trusted_dir_fd_posix(csk_home, env_dir)
    open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    trash_fd: int | None = None
    try:
        with _closing_fd(env_fd):
            try:
                os.mkdir(".slot-trash", 0o700, dir_fd=env_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to create slot trash directory {slot_trash_root(csk_home)}: {exc}",
                ) from exc
            try:
                trash_fd = os.open(".slot-trash", open_flags, dir_fd=env_fd)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to open slot trash directory {slot_trash_root(csk_home)}: {exc}",
                ) from exc

        tst = os.fstat(trash_fd)
        if (
            not stat.S_ISDIR(tst.st_mode)
            or tst.st_uid != euid
            or tst.st_dev != env_dev
            or (tst.st_mode & 0o077) != 0
        ):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"untrusted slot trash directory: {slot_trash_root(csk_home)}",
            )
        if sys.platform.startswith("linux"):
            tmnt = _fd_mnt_id_linux(trash_fd)
            if tmnt is None or tmnt != env_mnt_id:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"slot trash directory is on a different mount: {slot_trash_root(csk_home)}",
                )
        if (tst.st_mode & 0o700) != 0o700:
            try:
                os.fchmod(trash_fd, 0o700)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to secure slot trash directory {slot_trash_root(csk_home)}: {exc}",
                ) from exc
        return trash_fd, env_dev, env_mnt_id
    except BaseException:
        if trash_fd is not None:
            with contextlib.suppress(OSError):
                os.close(trash_fd)
        raise


@_slot_io_errors("slot_store_untrusted", "unable to widen directory before detach")
def _widen_dir_entry_for_removal_posix(
    parent_fd: int,
    name: str,
    info: os.stat_result,
    root_dev: int,
    euid: int,
    root_mnt_id: int | None,
) -> None:
    """Safely ensure an owned directory about to be detached has owner ``0o700`` without following symlinks."""
    if sys.platform == "win32":
        return
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != euid or (info.st_mode & 0o700) == 0o700:
        return
    new_mode = stat.S_IMODE(info.st_mode) | 0o700
    open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            tfd = os.open(name, open_flags, dir_fd=parent_fd)
        except PermissionError as exc:
            if sys.platform.startswith("linux") and hasattr(os, "O_PATH"):
                pfd = os.open(
                    name,
                    int(getattr(os, "O_PATH")) | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=parent_fd,
                )
                with _closing_fd(pfd):
                    pinfo = os.fstat(pfd)
                    if not os.path.samestat(info, pinfo) or pinfo.st_dev != root_dev or pinfo.st_uid != euid:
                        raise ProfileSlotError("slot_store_untrusted", f"directory changed before detach: {name}")
                    if root_mnt_id is not None:
                        pmnt = _fd_mnt_id_linux(pfd)
                        if pmnt is None or pmnt != root_mnt_id:
                            raise ProfileSlotError("slot_store_untrusted", f"refusing cross-mount detach: {name}")
                    os.chmod(f"/proc/self/fd/{pfd}", new_mode)
            elif sys.platform == "darwin":
                os.chmod(name, new_mode, dir_fd=parent_fd, follow_symlinks=False)
            else:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to widen directory before detach {name}: {exc}",
                ) from exc
            return
    except OSError as exc:
        raise ProfileSlotError("slot_store_untrusted", f"unable to inspect directory before detach {name}: {exc}") from exc
    with _closing_fd(tfd):
        try:
            tinfo = os.fstat(tfd)
        except OSError as exc:
            raise ProfileSlotError("slot_store_untrusted", f"unable to stat directory before detach {name}: {exc}") from exc
        if not os.path.samestat(info, tinfo) or tinfo.st_dev != root_dev or tinfo.st_uid != euid:
            raise ProfileSlotError("slot_store_untrusted", f"directory changed before detach: {name}")
        if root_mnt_id is not None:
            tmnt = _fd_mnt_id_linux(tfd)
            if tmnt is None or tmnt != root_mnt_id:
                raise ProfileSlotError("slot_store_untrusted", f"refusing cross-mount detach: {name}")
        try:
            os.fchmod(tfd, new_mode)
        except OSError as exc:
            raise ProfileSlotError("slot_store_untrusted", f"unable to widen directory before detach {name}: {exc}") from exc


@_slot_io_errors("slot_store_untrusted", "unable to detach or remove slot directory")
def _safe_rmtree_under_csk_home(csk_home: Path, target: Path) -> None:
    """Safely remove a verified directory subtree under ``csk_home`` without following symlinks."""
    if Path(os.path.abspath(os.fspath(target))) == Path(os.path.abspath(os.fspath(csk_home))):
        raise ProfileSlotError("slot_store_untrusted", "refusing to delete csk_home root")
    if not _ensure_trusted_dir_chain(csk_home, target, create=False):
        return
    trash_dir = slot_trash_root(csk_home)
    target_parent_abs = Path(os.path.abspath(os.fspath(target.parent)))
    trash_abs = Path(os.path.abspath(os.fspath(trash_dir)))
    if sys.platform != "win32":
        euid = os.geteuid()
        parent_fd, root_dev, root_mnt_id = _open_trusted_dir_fd_posix(
            csk_home,
            target.parent,
            strict_0700=(target_parent_abs == trash_abs),
        )
        trash_fd: int | None = None
        parent_restore_mode: int | None = None
        primary_error = False
        try:
            parent_st = os.fstat(parent_fd)
            if parent_st.st_uid == euid and (parent_st.st_mode & 0o700) != 0o700:
                parent_restore_mode = stat.S_IMODE(parent_st.st_mode)
                try:
                    os.fchmod(parent_fd, parent_restore_mode | 0o700)
                except OSError as exc:
                    parent_restore_mode = None
                    raise ProfileSlotError(
                        "slot_store_untrusted",
                        f"unable to widen parent directory permissions for {target}: {exc}",
                    ) from exc
            try:
                tinfo = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if tinfo.st_dev != root_dev or stat.S_ISLNK(tinfo.st_mode):
                raise ProfileSlotError("slot_store_untrusted", f"refusing unsafe target during removal: {target}")
            if stat.S_ISDIR(tinfo.st_mode) and tinfo.st_uid != euid:
                raise ProfileSlotError("slot_store_untrusted", f"refusing target not owned by current user: {target}")
            if target_parent_abs == trash_abs:
                _rmtree_dir_fd_posix(parent_fd, target.name, root_dev, euid, root_mnt_id=root_mnt_id)
                return
            trash_fd, trash_dev, trash_mnt_id = _ensure_slot_trash_fd_posix(csk_home)
            if trash_dev != root_dev or (
                root_mnt_id is not None and (trash_mnt_id is None or trash_mnt_id != root_mnt_id)
            ):
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"slot trash directory is on a different mount: {trash_dir}",
                )
            _widen_dir_entry_for_removal_posix(parent_fd, target.name, tinfo, root_dev, euid, root_mnt_id)
            detach_name = f".csk-rm-{secrets.token_hex(6)}"
            try:
                os.rename(target.name, detach_name, src_dir_fd=parent_fd, dst_dir_fd=trash_fd)
            except OSError as exc:
                if exc.errno in (errno.EXDEV, errno.EBUSY, errno.EACCES, errno.EPERM):
                    raise ProfileSlotError(
                        "slot_store_untrusted",
                        f"refusing cross-mount, busy, or inaccessible target during removal: {target}",
                    ) from exc
                raise
            _rmtree_dir_fd_posix(trash_fd, detach_name, root_dev, euid, root_mnt_id=root_mnt_id)
        except BaseException:
            primary_error = True
            raise
        finally:
            close_error: OSError | None = None
            if trash_fd is not None:
                try:
                    os.close(trash_fd)
                except OSError as exc:
                    if not primary_error:
                        close_error = exc
            if parent_restore_mode is not None:
                with contextlib.suppress(OSError):
                    os.fchmod(parent_fd, parent_restore_mode)
            try:
                os.close(parent_fd)
            except OSError as exc:
                if not primary_error and close_error is None:
                    close_error = exc
            if not primary_error and close_error is not None:
                raise close_error
        return

    tinfo = file_metadata(target)
    if tinfo is None:
        return
    if _is_symlink_or_reparse(tinfo):
        raise ProfileSlotError("slot_store_untrusted", f"refusing unsafe target during removal: {target}")
    if target_parent_abs == trash_abs:
        _rmtree_windows_no_reparse(target)
        return
    _ensure_trusted_dir_chain(csk_home, trash_dir, create=True)
    detach_path = trash_dir / f".csk-rm-{secrets.token_hex(6)}"
    try:
        os.rename(target, detach_path)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno in (errno.EXDEV, errno.EBUSY):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"refusing cross-mount or busy target during removal: {target}",
            ) from exc
        raise
    _rmtree_windows_no_reparse(detach_path)


@_slot_io_errors("slot_store_untrusted", "unable to sweep slot trash")
def sweep_slot_trash(
    csk_home: Path,
    *,
    dry_run: bool = False,
) -> tuple[int, list[str]]:
    """Sweep any abandoned detached entries under ``environments/.slot-trash/`` (caller holds ManagerHomeLock)."""
    trash_dir = slot_trash_root(csk_home)
    try:
        trash_meta = file_metadata(trash_dir)
    except OSError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"unable to inspect slot trash directory {trash_dir}: {exc}",
        ) from exc
    if trash_meta is None:
        return 0, []
    if not _ensure_trusted_dir_chain(csk_home, trash_dir, create=False):
        return 0, []
    swept = 0
    errors: list[str] = []
    if sys.platform != "win32":
        euid = os.geteuid()
        try:
            trash_fd, root_dev, _root_mnt_id = _open_trusted_dir_fd_posix(
                csk_home,
                trash_dir,
                strict_0700=True,
            )
        except OSError as exc:
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unable to open slot trash directory {trash_dir}: {exc}",
            ) from exc
        with _closing_fd(trash_fd):
            try:
                names = sorted(os.listdir(trash_fd))
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to list slot trash directory {trash_dir}: {exc}",
                ) from exc
            if dry_run:
                for name in names:
                    try:
                        info = os.stat(name, dir_fd=trash_fd, follow_symlinks=False)
                    except OSError as exc:
                        errors.append(f"unreadable slot trash entry {trash_dir / name}: {exc}")
                        continue
                    if (
                        stat.S_ISLNK(info.st_mode)
                        or not stat.S_ISDIR(info.st_mode)
                        or info.st_dev != root_dev
                        or info.st_uid != euid
                        or (info.st_mode & 0o022) != 0
                    ):
                        errors.append(f"untrusted slot trash entry {trash_dir / name}")
                    else:
                        swept += 1
                return swept, errors
        for name in names:
            entry = trash_dir / name
            try:
                _safe_rmtree_under_csk_home(csk_home, entry)
                swept += 1
            except (ProfileSlotError, OSError) as exc:
                errors.append(f"failed to sweep slot trash entry {entry}: {exc}")
        if not errors:
            try:
                env_fd, _env_dev, _env_mnt = _open_trusted_dir_fd_posix(csk_home, Path(csk_home) / "environments")
                with _closing_fd(env_fd):
                    os.rmdir(".slot-trash", dir_fd=env_fd)
            except (OSError, ProfileSlotError):
                pass
        return swept, errors

    try:
        win_entries = sorted(trash_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        raise ProfileSlotError(
            "slot_store_untrusted",
            f"unable to list slot trash directory {trash_dir}: {exc}",
        ) from exc
    for entry in win_entries:
        if dry_run:
            try:
                einfo = file_metadata(entry)
            except OSError as exc:
                errors.append(f"unreadable slot trash entry {entry}: {exc}")
                continue
            if einfo is None or _is_symlink_or_reparse(einfo) or not stat.S_ISDIR(einfo.st_mode):
                errors.append(f"untrusted slot trash entry {entry}")
            else:
                swept += 1
            continue
        try:
            _safe_rmtree_under_csk_home(csk_home, entry)
            swept += 1
        except (ProfileSlotError, OSError) as exc:
            errors.append(f"failed to sweep slot trash entry {entry}: {exc}")
    if not dry_run and not errors:
        with contextlib.suppress(OSError):
            trash_dir.rmdir()
    return swept, errors


@_slot_io_errors("slot_store_untrusted", "unable to prune profile slot")
def _prune_single_slot_locked(
    csk_home: Path,
    info: SlotInfo,
    *,
    dry_run: bool = False,
) -> tuple[bool, tuple[str, ...]]:
    """Verify idleness across all lease files (holding LOCK_EX|LOCK_NB during deletion) and remove slot.

    Returns ``(pruned, busy_harnesses)``.
    """
    tag_own_dir = slot_ownership_root(csk_home) / info.root_profile / info.slot_tag
    held_fds: list[int] = []
    busy_harnesses: list[str] = []
    try:
        if _ensure_trusted_dir_chain(csk_home, tag_own_dir, create=False):
            try:
                own_env_dirs = sorted(tag_own_dir.iterdir(), key=lambda p: p.name)
            except OSError as exc:
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to list slot ownership store {tag_own_dir}: {exc}",
                ) from exc
            for env_dir in own_env_dirs:
                try:
                    einfo = file_metadata(env_dir)
                except OSError as exc:
                    raise ProfileSlotError(
                        "slot_store_untrusted",
                        f"unable to inspect slot ownership entry {env_dir}: {exc}",
                    ) from exc
                if einfo is None or _is_benign_ds_store(env_dir, einfo):
                    continue
                if _is_symlink_or_reparse(einfo) or not stat.S_ISDIR(einfo.st_mode):
                    raise ProfileSlotError(
                        "slot_store_untrusted",
                        f"unexpected non-directory in slot ownership store: {env_dir}",
                    )
                busy, fd = _try_acquire_slot_state_lock(csk_home, env_dir)
                if fd is not None:
                    held_fds.append(fd)
                if busy:
                    busy_harnesses.append(env_dir.name)
        if busy_harnesses:
            return False, tuple(busy_harnesses)
        if dry_run:
            return True, ()

        # On Windows open file descriptors block unlink/rmtree; on POSIX keeping
        # the exclusive flock held until unlink finishes closes the TOCTOU window.
        if sys.platform == "win32":
            while held_fds:
                os.close(held_fds.pop(0))

        _safe_rmtree_under_csk_home(csk_home, info.path)
        _safe_rmtree_under_csk_home(csk_home, tag_own_dir)

        # Clean up empty parent profile directories opportunistically.
        for parent in (info.path.parent, tag_own_dir.parent):
            try:
                if parent.is_dir() and not any(parent.iterdir()):
                    parent.rmdir()
            except OSError:
                pass
        return True, ()
    finally:
        for fd in held_fds:
            try:
                os.close(fd)
            except OSError:
                pass


def prune_slots(
    csk_home: Path,
    root_profile: str | None = None,
    *,
    all_idle: bool = False,
    ephemeral_only: bool = True,
    dry_run: bool = False,
    locked: Any | None = None,
    skip_corrupt: bool = False,
) -> dict[str, Any]:
    """Prune idle profile slots while strictly preserving every live leased slot.

    When ``all_idle=True``, both persistent and ephemeral idle slots are eligible.
    Otherwise when ``ephemeral_only=True`` (default), only idle ephemeral slots
    are pruned and persistent slots are preserved.
    """
    include_persistent = bool(all_idle or not ephemeral_only)
    lock_cm: Any
    if locked is not None:
        from .locking import LockOrderError, ManagerHomeLock, canonical_manager_home_identity

        if not isinstance(locked, ManagerHomeLock):
            raise TypeError("prune_slots locked witness must be a ManagerHomeLock")
        locked.assert_held()
        if locked.home_identity != canonical_manager_home_identity(csk_home):
            raise LockOrderError("lock_home_mismatch")
        lock_cm = nullcontext()
    elif dry_run:
        lock_cm = nullcontext()
    else:
        from .locking import ManagerHomeLock

        lock_cm = ManagerHomeLock(csk_home)

    warnings: list[str] = []
    errors: list[str] = []
    pruned: list[dict[str, Any]] = []
    skipped_leased: list[dict[str, Any]] = []
    skipped_persistent: list[dict[str, Any]] = []

    with lock_cm:
        list_warnings: list[str] = []
        slots = list_slots(
            csk_home,
            root_profile=root_profile,
            skip_corrupt=skip_corrupt,
            warnings=list_warnings,
        )
        if list_warnings:
            warnings.extend(list_warnings)
            errors.extend(list_warnings)

        try:
            _swept, trash_errors = sweep_slot_trash(csk_home, dry_run=dry_run)
            if trash_errors:
                if not skip_corrupt:
                    raise ProfileSlotError("slot_store_untrusted", trash_errors[0])
                warnings.extend(trash_errors)
                errors.extend(trash_errors)
        except (ProfileSlotError, OSError) as exc:
            if skip_corrupt:
                msg = f"failed to sweep slot trash: {exc}"
                warnings.append(msg)
                errors.append(msg)
            elif isinstance(exc, ProfileSlotError):
                raise
            else:
                raise ProfileSlotError("slot_store_untrusted", f"failed to sweep slot trash: {exc}") from exc

        for info in slots:
            if not include_persistent and not info.ephemeral:
                skipped_persistent.append(
                    {
                        "root_profile": info.root_profile,
                        "slot_tag": info.slot_tag,
                        "ref": info.ref,
                    }
                )
                continue
            try:
                did_prune, busy = _prune_single_slot_locked(csk_home, info, dry_run=dry_run)
            except (ProfileSlotError, OSError) as exc:
                if skip_corrupt:
                    msg = f"skipping slot {info.ref} during prune: {exc}"
                    warnings.append(msg)
                    errors.append(msg)
                    continue
                if isinstance(exc, ProfileSlotError):
                    raise
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unable to prune slot {info.ref}: {exc}",
                ) from exc
            if did_prune:
                pruned.append(
                    {
                        "root_profile": info.root_profile,
                        "slot_tag": info.slot_tag,
                        "ref": info.ref,
                        "ephemeral": info.ephemeral,
                        "path": str(info.path),
                    }
                )
            else:
                skipped_leased.append(
                    {
                        "root_profile": info.root_profile,
                        "slot_tag": info.slot_tag,
                        "ref": info.ref,
                        "ephemeral": info.ephemeral,
                        "leased_harnesses": list(busy),
                    }
                )

    result: dict[str, Any] = {
        "pruned": pruned,
        "skipped_leased": skipped_leased,
        "skipped_persistent": skipped_persistent,
        "pruned_count": len(pruned),
        "dry_run": bool(dry_run),
    }
    if warnings:
        result["warnings"] = warnings
    if errors:
        result["errors"] = errors
    return result


def prune_idle_ephemeral_slots(
    csk_home: Path,
    *,
    dry_run: bool = False,
    locked: Any | None = None,
    skip_corrupt: bool = False,
    warnings_out: list[str] | None = None,
    errors_out: list[str] | None = None,
) -> list[dict[str, str]]:
    """Prune all idle ephemeral slots under ``csk_home`` (safe GC hook for ``csk gc``)."""
    result = prune_slots(
        csk_home,
        root_profile=None,
        all_idle=False,
        ephemeral_only=True,
        dry_run=dry_run,
        locked=locked,
        skip_corrupt=skip_corrupt,
    )
    if warnings_out is not None and isinstance(result.get("warnings"), list):
        warnings_out.extend(str(w) for w in result["warnings"])
    if errors_out is not None and isinstance(result.get("errors"), list):
        errors_out.extend(str(e) for e in result["errors"])
    return [
        {
            "root_profile": str(item["root_profile"]),
            "slot_tag": str(item["slot_tag"]),
            "ref": str(item["ref"]),
            "path": str(item["path"]),
        }
        for item in result["pruned"]
    ]
