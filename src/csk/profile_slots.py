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
from .agent_env_adapters import ADAPTERS, HARNESS_ALIASES, file_metadata, native_path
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "root_profile": self.root_profile,
            "slot_tag": self.slot_tag,
            "track_parent": self.track_parent,
            "ephemeral": self.ephemeral,
            "slot_auth_mode": self.slot_auth_mode,
            "created_at_utc": self.created_at_utc,
        }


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
        info = file_metadata(current)
        if info is None:
            if not create:
                return False
            current.mkdir(mode=0o700)
            if sys.platform != "win32":
                os.chmod(current, 0o700)
            info = current.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"refusing symlink directory component: {current}")
        if not stat.S_ISDIR(info.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"expected directory component: {current}")
        if sys.platform != "win32":
            if info.st_uid != os.geteuid():
                raise ProfileSlotError("slot_store_untrusted", f"directory not owned by current user: {current}")
            if info.st_mode & 0o022:
                raise ProfileSlotError("slot_store_untrusted", f"directory has unsafe group/other write bits: {current}")
    return True


def _write_private_bytes_atomic(csk_home: Path, dest: Path, payload: bytes) -> None:
    """Atomically write ``payload`` to ``dest`` with 0600 permissions and ``O_NOFOLLOW``."""
    _ensure_trusted_dir_chain(csk_home, dest.parent, create=True)
    existing = file_metadata(dest)
    if existing is not None:
        if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"refusing to replace non-regular target: {dest}")

    tmp_path = dest.parent / f".{dest.name}.tmp-{os.getpid()}-{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if sys.platform != "win32":
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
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
    except Exception:
        os.close(fd)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    else:
        os.close(fd)

    try:
        again = file_metadata(dest)
        if again is not None and (stat.S_ISLNK(again.st_mode) or not stat.S_ISREG(again.st_mode)):
            raise ProfileSlotError("slot_store_untrusted", f"refusing to replace non-regular target: {dest}")
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _read_private_regular_bytes(path: Path, *, max_bytes: int, require_private_mode: bool = True) -> bytes | None:
    """Read a regular file strictly without following symlinks and verifying ownership/mode."""
    flags = os.O_RDONLY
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

    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProfileSlotError("slot_store_untrusted", f"expected regular file: {path}")
        if sys.platform != "win32":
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
    finally:
        os.close(fd)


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
    expected_keys = {
        "schema_version",
        "root_profile",
        "slot_tag",
        "track_parent",
        "ephemeral",
        "slot_auth_mode",
        "created_at_utc",
    }
    if set(doc.keys()) != expected_keys:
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
    mode = validate_slot_auth_mode(doc["slot_auth_mode"])
    created_at = doc["created_at_utc"]
    if not isinstance(created_at, str) or not created_at.strip():
        raise ProfileSlotError("slot_metadata_invalid", f"invalid created_at_utc in {meta_path}")
    return SlotMetadata(
        schema_version=SLOT_METADATA_SCHEMA_VERSION,
        root_profile=root,
        slot_tag=tag,
        track_parent=doc["track_parent"],
        ephemeral=doc["ephemeral"],
        slot_auth_mode=mode,
        created_at_utc=created_at,
    )


def slot_exists(csk_home: Path, root_profile: str, slot_tag: str) -> bool:
    """Return True if a valid ``slot.json`` exists for ``(root_profile, slot_tag)``."""
    return read_slot_metadata(csk_home, root_profile, slot_tag) is not None


# ---------------------------------------------------------------------------
# Auth source resolution & safe auth preparation for fork_slot
# ---------------------------------------------------------------------------


def _verify_regular_auth_file(path: Path) -> Path | None:
    """Return ``path`` if it exists as a verified private regular file, resolving 1 symlink if needed."""
    info = file_metadata(path)
    if info is None:
        return None
    target = path
    if stat.S_ISLNK(info.st_mode):
        link_raw = Path(os.readlink(path))
        target = link_raw if link_raw.is_absolute() else (path.parent / link_raw).resolve()
        info = file_metadata(target)
        if info is None or stat.S_ISLNK(info.st_mode):
            return None
    if not stat.S_ISREG(info.st_mode):
        return None
    if sys.platform != "win32":
        if info.st_uid != os.geteuid() or info.st_nlink != 1 or (info.st_mode & 0o077):
            return None
    return target


def _root_managed_home(csk_home: Path, root_profile: str, env_id: str) -> Path:
    base = Path(csk_home) / "environments" / "homes" / root_profile / env_id
    return base / "opencode" if env_id == "opencode" else base


def _opencode_parent_auth_candidates(csk_home: Path, root_profile: str) -> list[Path]:
    candidates = [
        Path(csk_home) / "environments" / "ownership" / root_profile / "opencode" / "xdg-data" / "opencode" / "auth.json",
    ]
    xdg_data = os.environ.get("XDG_DATA_HOME")
    native_data = Path(xdg_data) if xdg_data else (Path.home() / ".local" / "share")
    candidates.append(native_data / "opencode" / "auth.json")
    return candidates


def resolve_subscription_auth_source(
    csk_home: Path,
    root_profile: str,
    env_id: str,
    *,
    native_source: Path | None = None,
) -> Path | None:
    """Locate a verified parent subscription auth file for a qualified harness."""
    root = validate_root_profile(root_profile)
    canonical = _resolve_env_id(env_id)
    if canonical not in SYMLINK_SUBSCRIPTION_HARNESSES:
        raise ProfileSlotError(
            "slot_auth_mode_unsupported",
            f"slot_auth_mode 'symlink_subscription' is not supported for harness {canonical!r}",
        )
    candidates: list[Path] = []
    if canonical == "opencode":
        candidates.extend(_opencode_parent_auth_candidates(csk_home, root))
    else:
        rel = _MANAGED_HOME_AUTH_REL[canonical]
        candidates.append(_root_managed_home(csk_home, root, canonical) / rel)
        native_dir = native_source if native_source is not None else native_path(canonical)
        candidates.append(native_dir / rel)

    for candidate in candidates:
        verified = _verify_regular_auth_file(candidate)
        if verified is not None:
            return verified
    return None


def _resolve_copy_auth_source(
    csk_home: Path,
    root_profile: str,
    env_id: str,
) -> Path | None:
    canonical = _resolve_env_id(env_id)
    if canonical in COPY_API_TOKEN_FORBIDDEN_HARNESSES:
        raise ProfileSlotError(
            "slot_auth_mode_unsupported",
            f"slot_auth_mode 'copy_api_token' is not supported for harness {canonical!r}",
        )
    if canonical == "opencode":
        for candidate in _opencode_parent_auth_candidates(csk_home, root_profile):
            verified = _verify_regular_auth_file(candidate)
            if verified is not None:
                return verified
        return None
    rel = _MANAGED_HOME_AUTH_REL.get(canonical)
    if rel is None:
        return None
    parent_home = _root_managed_home(csk_home, root_profile, canonical)
    verified = _verify_regular_auth_file(parent_home / rel)
    if verified is not None:
        return verified
    return _verify_regular_auth_file(native_path(canonical) / rel)


def _slot_auth_destination(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
    env_id: str,
) -> Path | None:
    canonical = _resolve_env_id(env_id)
    if canonical == "opencode":
        return slot_state_dir(csk_home, root_profile, slot_tag, "opencode") / "xdg-data" / "opencode" / "auth.json"
    rel = _MANAGED_HOME_AUTH_REL.get(canonical)
    if rel is None:
        return None
    return slot_managed_home(csk_home, root_profile, slot_tag, canonical) / rel


def _prepare_slot_auth_files(
    csk_home: Path,
    root_profile: str,
    slot_tag: str,
    auth_mode: SlotAuthMode,
    *,
    harness: str | None = None,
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
            source = resolve_subscription_auth_source(csk_home, root_profile, env_id)
            if source is None:
                continue
            dest = _slot_auth_destination(csk_home, root_profile, slot_tag, env_id)
            if dest is None:
                continue
            _ensure_trusted_dir_chain(csk_home, dest.parent, create=True)
            existing = file_metadata(dest)
            if existing is not None:
                if stat.S_ISLNK(existing.st_mode) and Path(os.readlink(dest)) == source:
                    continue
                raise ProfileSlotError(
                    "slot_auth_conflict",
                    f"destination auth path already exists and differs: {dest}",
                )
            os.symlink(source, dest)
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
            source = _resolve_copy_auth_source(csk_home, root_profile, env_id)
            if source is None:
                continue
            dest = _slot_auth_destination(csk_home, root_profile, slot_tag, env_id)
            if dest is None:
                continue
            data = _read_private_regular_bytes(source, max_bytes=_MAX_AUTH_COPY_BYTES)
            if data is None:
                continue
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
    for tag_dir in sorted(profile_own_dir.iterdir(), key=lambda p: p.name):
        tag_info = file_metadata(tag_dir)
        if tag_info is None:
            continue
        if stat.S_ISLNK(tag_info.st_mode) or not stat.S_ISDIR(tag_info.st_mode):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unexpected non-directory in slot ownership store: {tag_dir}",
            )
        validate_slot_tag(tag_dir.name)
        _ensure_trusted_dir_chain(csk_home, tag_dir, create=False)
        for env_dir in sorted(tag_dir.iterdir(), key=lambda p: p.name):
            env_info = file_metadata(env_dir)
            if env_info is None:
                continue
            if stat.S_ISLNK(env_info.st_mode) or not stat.S_ISDIR(env_info.st_mode):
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
        info = file_metadata(candidate)
        if info is None:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"slot lease path is not a regular file: {candidate}",
            )
        lease_paths.append(candidate)
    return lease_paths


def _try_acquire_slot_state_lock(
    csk_home: Path,
    state_dir: Path,
) -> tuple[bool, int | None]:
    """Probe and optionally hold a non-blocking exclusive lock on one slot state directory.

    Returns ``(is_busy, open_fd_or_none)``. Caller MUST close ``open_fd`` if not None.
    """
    _ensure_trusted_dir_chain(csk_home, state_dir, create=False)
    if file_metadata(state_dir / "gui-holder") is not None:
        return True, None
    if file_metadata(state_dir / "station-reservation") is not None:
        return True, None
    if sys.platform != "win32":
        from .agent_process_lease import observed

        try:
            _, active = observed(csk_home, state_dir)
        except ValueError:
            return True, None
        if active:
            return True, None

    lease_file = state_dir / "lease"
    if sys.platform == "win32":
        return False, None

    import fcntl

    try:
        fd = os.open(lease_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ProfileSlotError("slot_store_untrusted", f"refusing symlink lease: {lease_file}") from exc
        return True, None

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
        except BlockingIOError:
            os.close(fd)
            return True, None
    except Exception:
        os.close(fd)
        raise
    return False, fd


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
    for env_dir in sorted(tag_own_dir.iterdir(), key=lambda p: p.name):
        info = file_metadata(env_dir)
        if info is None:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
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
    allow_slot_cloning: bool = True,
    sandboxed_bypass: bool = False,
    exist_ok: bool = False,
) -> SlotInfo:
    """Create a SafeName profile slot with ``0600`` ``slot.json`` and validated auth wiring."""
    if not allow_slot_cloning:
        raise ProfileSlotError(
            "policy_widening_forbidden",
            "slot cloning is disabled by policy (environments.allow_slot_cloning=false)",
            reason_code="slot_cloning_disabled",
        )

    root = validate_root_profile(root_profile)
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

    validated_mode = validate_slot_auth_mode(
        auth_mode,
        harness=harness,
        sandboxed_bypass=sandboxed_bypass,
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
            sandboxed_bypass=sandboxed_bypass,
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
    _ensure_trusted_dir_chain(csk_home, target_dir, create=True)

    meta = SlotMetadata(
        schema_version=SLOT_METADATA_SCHEMA_VERSION,
        root_profile=root,
        slot_tag=tag,
        track_parent=bool(track_parent),
        ephemeral=bool(ephemeral),
        slot_auth_mode=validated_mode,
        created_at_utc=_utc_now_iso(),
    )
    meta_path = write_slot_metadata(csk_home, meta)
    _prepare_slot_auth_files(csk_home, root, tag, validated_mode, harness=harness)

    leased_harnesses = probe_slot_leased_harnesses(csk_home, root, tag)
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


def list_slots(
    csk_home: Path,
    root_profile: str | None = None,
) -> list[SlotInfo]:
    """List persisted profile slots (optionally filtered by ``root_profile``) with live lease probes."""
    base = slots_root(csk_home)
    if not _ensure_trusted_dir_chain(csk_home, base, create=False):
        return []

    if root_profile is not None:
        validated_root = validate_root_profile(root_profile)
        profile_dirs = [base / validated_root]
    else:
        profile_dirs = sorted(base.iterdir(), key=lambda p: p.name)

    results: list[SlotInfo] = []
    for pdir in profile_dirs:
        pinfo = file_metadata(pdir)
        if pinfo is None:
            continue
        if stat.S_ISLNK(pinfo.st_mode) or not stat.S_ISDIR(pinfo.st_mode):
            raise ProfileSlotError(
                "slot_store_untrusted",
                f"unexpected non-directory in slots root: {pdir}",
            )
        prof_name = validate_root_profile(pdir.name)
        _ensure_trusted_dir_chain(csk_home, pdir, create=False)
        for tag_dir in sorted(pdir.iterdir(), key=lambda p: p.name):
            tinfo = file_metadata(tag_dir)
            if tinfo is None:
                continue
            if stat.S_ISLNK(tinfo.st_mode) or not stat.S_ISDIR(tinfo.st_mode):
                raise ProfileSlotError(
                    "slot_store_untrusted",
                    f"unexpected non-directory in profile slots directory: {tag_dir}",
                )
            tag_name = validate_slot_tag(tag_dir.name)
            meta = read_slot_metadata(csk_home, prof_name, tag_name)
            if meta is None:
                continue
            leased_harnesses = probe_slot_leased_harnesses(csk_home, prof_name, tag_name)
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


def _safe_rmtree_under_csk_home(csk_home: Path, target: Path) -> None:
    """Safely remove a verified directory subtree under ``csk_home`` without following symlinks."""
    if not _ensure_trusted_dir_chain(csk_home, target, create=False):
        return
    if sys.platform != "win32":
        for dirpath, dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
            d = Path(dirpath)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
            for name in list(dirnames):
                child = d / name
                cinfo = file_metadata(child)
                if cinfo is not None and stat.S_ISLNK(cinfo.st_mode):
                    dirnames.remove(name)
                    child.unlink()
            for name in filenames:
                child = d / name
                cinfo = file_metadata(child)
                if cinfo is not None and not stat.S_ISLNK(cinfo.st_mode):
                    try:
                        os.chmod(child, 0o600)
                    except OSError:
                        pass
    shutil.rmtree(target)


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
            for env_dir in sorted(tag_own_dir.iterdir(), key=lambda p: p.name):
                einfo = file_metadata(env_dir)
                if einfo is None:
                    continue
                if stat.S_ISLNK(einfo.st_mode) or not stat.S_ISDIR(einfo.st_mode):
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
            for fd in held_fds:
                os.close(fd)
            held_fds.clear()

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
) -> dict[str, Any]:
    """Prune idle profile slots while strictly preserving every live leased slot.

    When ``all_idle=True``, both persistent and ephemeral idle slots are eligible.
    Otherwise when ``ephemeral_only=True`` (default), only idle ephemeral slots
    are pruned and persistent slots are preserved.
    """
    include_persistent = bool(all_idle or not ephemeral_only)
    slots = list_slots(csk_home, root_profile=root_profile)

    pruned: list[dict[str, Any]] = []
    skipped_leased: list[dict[str, Any]] = []
    skipped_persistent: list[dict[str, Any]] = []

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
        did_prune, busy = _prune_single_slot_locked(csk_home, info, dry_run=dry_run)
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

    return {
        "pruned": pruned,
        "skipped_leased": skipped_leased,
        "skipped_persistent": skipped_persistent,
        "pruned_count": len(pruned),
        "dry_run": bool(dry_run),
    }


def prune_idle_ephemeral_slots(
    csk_home: Path,
    *,
    dry_run: bool = False,
) -> list[dict[str, str]]:
    """Prune all idle ephemeral slots under ``csk_home`` (safe GC hook for ``csk gc``)."""
    result = prune_slots(
        csk_home,
        root_profile=None,
        all_idle=False,
        ephemeral_only=True,
        dry_run=dry_run,
    )
    return [
        {
            "root_profile": str(item["root_profile"]),
            "slot_tag": str(item["slot_tag"]),
            "ref": str(item["ref"]),
            "path": str(item["path"]),
        }
        for item in result["pruned"]
    ]
