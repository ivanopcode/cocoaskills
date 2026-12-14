"""Confined pluggable model fetchers, zero-trust 0700 staging, and CAS blob store.

Security invariants:
- Pre-flight disk quota check runs BEFORE fetching or writing any bytes and
  deletes staging unconditionally on quota exceeded (``model_quota_exceeded``).
- Every staged relative path is validated as strict ``RelPosixPath`` (no
  absolute paths, ``..``, ``.``, backslashes, drive letters, empty segments,
  NUL, or control characters).
- Zero-trust ``0700`` staging verification walks without following symlinks,
  opens each file with ``O_NOFOLLOW``, enforces ``S_ISREG`` + ``st_nlink == 1``
  (rejecting hardlinks), rejects any extraneous file or directory, verifies
  exact byte length and exact SHA-256 (never trusting BitTorrent v1 SHA-1
  infohash alone), and verifies ``curator-model-bundle-sha256/2`` sorted
  strictly ascending by UTF-8 bytes of canonical ``rel_path`` (refusing
  duplicate ``rel_path`` deterministically).
- On ANY verification failure, staging and temporary CAS files are deleted
  completely before raising.
- On success, blobs are promoted atomically (temp + ``0600`` + ``fsync`` +
  ``os.replace`` + dir sync) into ``~/.cocoaskills/models/blobs/sha256/<hex64>``
  with staging/journal metadata compatible with 5-root GC.
- Built-in confined fetchers:
  - ``https``: ``Range`` resume, ``httpx`` with ``trust_env=False`` and
    ``follow_redirects=False``, manual bounded redirects checking EVERY hop
    against ``allowed_model_hosts`` and anti-SSRF IP/DNS rules.
  - ``huggingface``: requires pinned 40-hex commit SHA, strips
    ``Authorization`` strictly on ANY cross-origin redirect, enforces
    anti-SSRF + ``allowed_model_hosts`` on every hop.
  - ``local_file``: strictly confined to ``local_file_allowed_roots[]`` with
    ``O_NOFOLLOW`` + ``S_ISREG``.
  - ``bittorrent`` (opt-in ``aria2c``): strictly refused when
    ``sensitive_egress=True`` or ``"bittorrent"`` not in
    ``allowed_model_fetchers``; requires explicit ``https://`` trackers
    (refusing trackerless magnets and ``http://``/``udp://`` trackers with
    ``model_fetcher_tracker_required``); validates every tracker against
    ``allowed_model_hosts`` + anti-SSRF before spawning hardened ``aria2c``
    argv with zero ``shell=True``; post-verifies via full SHA-256 gate.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import functools
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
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
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable
import unicodedata
import urllib.parse

if TYPE_CHECKING:
    import httpcore
    import httpx

from . import config, gateway_config, gateway_connect, identifiers, transactions
from .gateway_keychain import jcs_canonicalize

BUNDLE_DIGEST_SCHEME = "curator-model-bundle-sha256/2"
_MAX_SAFE_INT = (1 << 53) - 1
DEFAULT_MODEL_QUOTA_BYTES = 64 * 1024 * 1024 * 1024  # 64 GiB
MAX_HTTP_REDIRECTS = 5
MAX_TORRENT_META_BYTES = 16 * 1024 * 1024  # 16 MiB
_CHUNK_BYTES = 256 * 1024

BUILTIN_FETCHER_NAMES: frozenset[str] = frozenset({"https", "huggingface", "local_file", "bittorrent"})
DEFAULT_ALLOWED_FETCHERS: tuple[str, ...] = ("https", "huggingface", "local_file")

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_COMMIT40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HF_RESOLVE_PATH_RE = re.compile(r"^/([^/]+/[^/]+)/resolve/([^/]+)/(.+)$")
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")
_ASCII_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BENCODE_INT_RE = re.compile(rb"(?:0|-?[1-9][0-9]*)")
_BENCODE_LEN_RE = re.compile(rb"(?:0|[1-9][0-9]*)")
_MAX_BENCODE_DEPTH = 64
_ARIA2C_QUOTA_POLL_INTERVAL = 0.025
_WINDOWS_RESERVED_BASENAMES: frozenset[str] = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"{prefix}{n}" for prefix in ("com", "lpt") for n in range(1, 10)}
)

DnsResolverSync = Callable[[str, int], list[str]]
SubprocessRunner = Callable[[Sequence[str], Mapping[str, str], float], subprocess.CompletedProcess[str]]
PortPicker = Callable[[], int]
WhichFn = Callable[[str], str | None]


class ModelFetcherError(ValueError):
    """Typed refusal raised by model fetchers, staging verification, or CAS promotion."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# Path, Digest & Bundle Canonicalization Primitives
# ---------------------------------------------------------------------------

def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"}
        for ch in value
    )


def validate_rel_posix_path(raw: Any, *, code: str = "model_staging_unsafe") -> str:
    """Strictly validate a canonical ``RelPosixPath`` without normalizing traversal segments.

    Rejects empty strings, absolute paths, leading/trailing slashes, backslashes,
    colon/drive prefixes, NUL/control characters, non-NFC Unicode strings, empty
    segments (``//``), ``.`` and ``..`` segments, Windows reserved device names,
    and segments ending with a space or dot.
    """
    if not isinstance(raw, str) or not raw:
        raise ModelFetcherError(code, "relative path must be a non-empty string")
    if "\x00" in raw or _has_control_chars(raw):
        raise ModelFetcherError(code, f"control or NUL character forbidden in relative path: {raw!r}")
    if len(raw.encode("utf-8")) > 4096:
        raise ModelFetcherError(code, "relative path exceeds 4096 UTF-8 bytes")
    if unicodedata.normalize("NFC", raw) != raw:
        raise ModelFetcherError(code, f"non-NFC Unicode path forbidden in RelPosixPath: {raw!r}")
    if "\\" in raw:
        raise ModelFetcherError(code, f"backslash forbidden in RelPosixPath: {raw!r}")
    if raw.startswith("/") or raw.endswith("/"):
        raise ModelFetcherError(code, f"leading or trailing slash forbidden in RelPosixPath: {raw!r}")
    if ":" in raw:
        raise ModelFetcherError(code, f"colon/drive prefix forbidden in RelPosixPath: {raw!r}")

    segments = raw.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."}:
            raise ModelFetcherError(code, f"invalid path segment {seg!r} in RelPosixPath {raw!r}")
        if seg.endswith((" ", ".")):
            raise ModelFetcherError(code, f"non-portable trailing dot/space in segment {seg!r}")
        basename = seg.split(".", 1)[0].casefold()
        if basename in _WINDOWS_RESERVED_BASENAMES:
            raise ModelFetcherError(code, f"reserved device name forbidden in RelPosixPath: {seg!r}")
    return raw


def normalize_sha256(raw: Any, *, code: str = "model_manifest_invalid") -> str:
    """Validate and normalize a SHA-256 hex digest to 64 lowercase hex characters."""
    if not isinstance(raw, str) or not raw:
        raise ModelFetcherError(code, "SHA-256 digest must be a 64-character hex string")
    if "\x00" in raw or _has_control_chars(raw):
        raise ModelFetcherError(code, f"control character forbidden in SHA-256 digest: {raw!r}")
    candidate = raw.strip()
    for prefix in (f"{BUNDLE_DIGEST_SCHEME}:", "sha256:"):
        if candidate.startswith(prefix):
            candidate = candidate[len(prefix) :]
            break
    if not _HEX64_RE.fullmatch(candidate):
        raise ModelFetcherError(code, f"invalid SHA-256 hex digest: {raw!r}")
    return candidate.lower()


def normalize_bundle_sha256(raw: Any, *, code: str = "model_manifest_invalid") -> str:
    """Validate and normalize a bundle SHA-256 digest to canonical ``sha256:<hex64>``."""
    return f"sha256:{normalize_sha256(raw, code=code)}"


def _validate_nonneg_int(raw: Any, *, field_name: str, code: str = "model_manifest_invalid") -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0 or raw > _MAX_SAFE_INT:
        raise ModelFetcherError(
            code,
            f"{field_name} must be an integer between 0 and {_MAX_SAFE_INT}",
        )
    return raw


def _validate_positive_safe_int(raw: Any, *, field_name: str, code: str = "model_manifest_invalid") -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1 or raw > _MAX_SAFE_INT:
        raise ModelFetcherError(
            code,
            f"{field_name} must be an integer between 1 and {_MAX_SAFE_INT}",
        )
    return raw


# ---------------------------------------------------------------------------
# Spec, Policy, and Result Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FetchFileSpec:
    """One expected file inside a single-file or multi-file model artifact."""

    rel_path: str
    expected_size: int
    expected_sha256: str
    url: str | None = None
    hf_filename: str | None = None
    torrent_file_index: int | None = None

    def __post_init__(self) -> None:
        canonical_rel = validate_rel_posix_path(self.rel_path, code="model_manifest_invalid")
        size = _validate_positive_safe_int(self.expected_size, field_name="expected_size")
        digest = normalize_sha256(self.expected_sha256, code="model_manifest_invalid")
        if self.torrent_file_index is not None:
            if isinstance(self.torrent_file_index, bool) or not isinstance(self.torrent_file_index, int) or self.torrent_file_index < 1:
                raise ModelFetcherError("model_manifest_invalid", "torrent_file_index must be a positive 1-based integer")
        if self.hf_filename is not None:
            validate_rel_posix_path(self.hf_filename, code="model_manifest_invalid")
        object.__setattr__(self, "rel_path", canonical_rel)
        object.__setattr__(self, "expected_size", size)
        object.__setattr__(self, "expected_sha256", digest)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rel_path": self.rel_path,
            "expected_size": self.expected_size,
            "expected_sha256": self.expected_sha256,
        }
        if self.url is not None:
            out["url"] = self.url
        if self.hf_filename is not None:
            out["hf_filename"] = self.hf_filename
        if self.torrent_file_index is not None:
            out["torrent_file_index"] = self.torrent_file_index
        return out


@dataclass(frozen=True)
class FetchArtifactSpec:
    """Specification for fetching a single-file model or multi-file model bundle."""

    fetcher: str
    source: str
    rel_path: str | None = None
    expected_size: int | None = None
    expected_sha256: str | None = None
    files: tuple[FetchFileSpec, ...] = ()
    bundle_sha256: str | None = None
    revision: str | None = None
    hf_repo: str | None = None
    auth_token: str | None = field(default=None, repr=False)
    trackers: tuple[str, ...] = ()
    torrent_path: str | None = None
    artifact_id: str | None = None
    quantization: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.fetcher, str) or not self.fetcher.strip():
            raise ModelFetcherError("model_manifest_invalid", "fetcher name must be a non-empty string")
        norm_fetcher = self.fetcher.strip().lower()
        if not identifiers.is_valid_identifier(norm_fetcher):
            raise ModelFetcherError("model_manifest_invalid", f"invalid fetcher identifier: {self.fetcher!r}")
        if not isinstance(self.source, str) or not self.source.strip() or _has_control_chars(self.source):
            raise ModelFetcherError("model_manifest_invalid", "artifact source must be a clean non-empty string")

        resolved_files: tuple[FetchFileSpec, ...]
        if self.files:
            resolved_files = tuple(self.files)
        else:
            if self.rel_path is None or self.expected_size is None or self.expected_sha256 is None:
                raise ModelFetcherError(
                    "model_manifest_invalid",
                    "artifact spec must declare either files[] or (rel_path, expected_size, expected_sha256)",
                )
            resolved_files = (
                FetchFileSpec(
                    rel_path=self.rel_path,
                    expected_size=self.expected_size,
                    expected_sha256=self.expected_sha256,
                ),
            )

        # Deterministically refuse duplicate rel_path entries across the bundle.
        seen_rels: set[str] = set()
        for fspec in resolved_files:
            if fspec.rel_path in seen_rels:
                raise ModelFetcherError(
                    "model_manifest_invalid",
                    f"duplicate rel_path in artifact bundle: {fspec.rel_path!r}",
                )
            seen_rels.add(fspec.rel_path)

        norm_bundle: str | None = None
        if self.bundle_sha256 is not None:
            norm_bundle = normalize_bundle_sha256(self.bundle_sha256, code="model_manifest_invalid")

        object.__setattr__(self, "fetcher", norm_fetcher)
        object.__setattr__(self, "files", resolved_files)
        object.__setattr__(self, "bundle_sha256", norm_bundle)
        object.__setattr__(self, "trackers", tuple(self.trackers))
        if len(resolved_files) == 1:
            object.__setattr__(self, "rel_path", resolved_files[0].rel_path)
            object.__setattr__(self, "expected_size", resolved_files[0].expected_size)
            object.__setattr__(self, "expected_sha256", resolved_files[0].expected_sha256)

    @classmethod
    def single(
        cls,
        *,
        fetcher: str,
        source: str,
        rel_path: str,
        expected_size: int,
        expected_sha256: str,
        bundle_sha256: str | None = None,
        revision: str | None = None,
        hf_repo: str | None = None,
        auth_token: str | None = None,
        trackers: Sequence[str] = (),
        torrent_path: str | None = None,
        artifact_id: str | None = None,
        quantization: str | None = None,
    ) -> FetchArtifactSpec:
        return cls(
            fetcher=fetcher,
            source=source,
            rel_path=rel_path,
            expected_size=expected_size,
            expected_sha256=expected_sha256,
            bundle_sha256=bundle_sha256,
            revision=revision,
            hf_repo=hf_repo,
            auth_token=auth_token,
            trackers=tuple(trackers),
            torrent_path=torrent_path,
            artifact_id=artifact_id,
            quantization=quantization,
        )

    @property
    def total_expected_size(self) -> int:
        return sum(f.expected_size for f in self.files)

    @property
    def is_bundle(self) -> bool:
        return len(self.files) > 1 or self.bundle_sha256 is not None


@dataclass(frozen=True)
class FetchPolicy:
    """Effective security and quota policy governing model artifact fetching."""

    sensitive_egress: bool = False
    allowed_model_fetchers: tuple[str, ...] = config.DEFAULT_ALLOWED_MODEL_FETCHERS
    # ``None`` is unrestricted; an explicit empty tuple admits no remote host.
    allowed_model_hosts: tuple[str, ...] | None = None
    local_file_allowed_roots: tuple[str, ...] = ()
    quota_bytes: int | None = DEFAULT_MODEL_QUOTA_BYTES
    ca_bundle_path: str | None = None
    allow_http_resume: bool = True
    max_redirects: int = MAX_HTTP_REDIRECTS
    timeout_seconds: float = 60.0
    allow_external_plugins: bool = False

    def __post_init__(self) -> None:
        norm_fetchers = tuple(f.strip().lower() for f in self.allowed_model_fetchers if f and f.strip())
        object.__setattr__(self, "allowed_model_fetchers", norm_fetchers)
        if self.allowed_model_hosts is not None:
            object.__setattr__(self, "allowed_model_hosts", tuple(self.allowed_model_hosts))
        object.__setattr__(self, "local_file_allowed_roots", tuple(self.local_file_allowed_roots))
        if self.quota_bytes is not None and (isinstance(self.quota_bytes, bool) or self.quota_bytes < 0):
            raise ModelFetcherError("model_manifest_invalid", "quota_bytes must be a non-negative integer or None")
        if isinstance(self.max_redirects, bool) or self.max_redirects < 0 or self.max_redirects > 20:
            raise ModelFetcherError("model_manifest_invalid", "max_redirects must be between 0 and 20")

    @classmethod
    def from_config(
        cls,
        cfg: config.GlobalConfig,
        *,
        quota_bytes: int | None = DEFAULT_MODEL_QUOTA_BYTES,
        ca_bundle_path: str | None = None,
    ) -> FetchPolicy:
        effective_ca = ca_bundle_path if ca_bundle_path is not None else cfg.git.https_ca_bundle
        return cls(
            sensitive_egress=bool(cfg.network.sensitive_egress),
            allowed_model_fetchers=tuple(cfg.network.allowed_model_fetchers),
            allowed_model_hosts=(
                None if cfg.network.allowed_model_hosts is None else tuple(cfg.network.allowed_model_hosts)
            ),
            local_file_allowed_roots=tuple(cfg.network.local_file_allowed_roots),
            quota_bytes=quota_bytes,
            ca_bundle_path=effective_ca,
        )


@dataclass(frozen=True)
class PromotedBlob:
    """One verified content-addressed model blob stored in CAS."""

    rel_path: str
    sha256: str
    size: int
    blob_path: Path
    reused_from_cas: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "sha256": self.sha256,
            "size": self.size,
            "blob_path": str(self.blob_path),
            "reused_from_cas": self.reused_from_cas,
        }


@dataclass(frozen=True)
class FetchedBlobResult:
    """Verified, CAS-promoted result returned by ``fetch_model_artifact``."""

    fetcher: str
    source: str
    blobs: tuple[PromotedBlob, ...]
    primary_blob_path: Path
    primary_sha256: str
    total_bytes: int
    bundle_sha256: str
    bundle_scheme: str = BUNDLE_DIGEST_SCHEME
    reused_from_cas: bool = False
    staging_cleaned: bool = True
    journal_path: Path | None = None

    @property
    def blob_digests(self) -> tuple[str, ...]:
        return tuple(sorted({b.sha256 for b in self.blobs}))

    def to_dict(self) -> dict[str, Any]:
        return {
            "fetcher": self.fetcher,
            "source": self.source,
            "primary_blob_path": str(self.primary_blob_path),
            "primary_sha256": self.primary_sha256,
            "total_bytes": self.total_bytes,
            "bundle_sha256": self.bundle_sha256,
            "bundle_scheme": self.bundle_scheme,
            "reused_from_cas": self.reused_from_cas,
            "staging_cleaned": self.staging_cleaned,
            "blobs": [b.to_dict() for b in self.blobs],
        }


def compute_bundle_sha256(
    entries: Iterable[tuple[str, int, str] | FetchFileSpec | PromotedBlob | Mapping[str, Any]],
) -> str:
    """Compute deterministic ``curator-model-bundle-sha256/2`` digest (``sha256:<hex64>``).

    Entries are validated as canonical NFC ``RelPosixPath`` (no C0 control
    characters), checked for positive IEEE-754 safe integer byte sizes
    (``1 <= bytes <= 2^53 - 1``), checked for duplicates (refusing duplicate
    ``rel_path`` with ``model_manifest_invalid``), and sorted **strictly
    ascending by UTF-8 bytes of canonical ``rel_path``** so the digest is
    invariant under any input permutation.
    """
    if not isinstance(entries, Iterable) or isinstance(entries, (str, bytes, bytearray, Mapping)):
        raise ModelFetcherError("model_manifest_invalid", "bundle entries must be a sequence of file entries")
    normalized: list[tuple[str, int, str]] = []
    seen: set[str] = set()
    for item in entries:
        if isinstance(item, FetchFileSpec):
            raw_rel: Any = item.rel_path
            raw_size: Any = item.expected_size
            raw_digest: Any = item.expected_sha256
        elif isinstance(item, PromotedBlob):
            raw_rel = item.rel_path
            raw_size = item.size
            raw_digest = item.sha256
        elif isinstance(item, Mapping):
            raw_rel = item.get("rel_path")
            raw_size = item.get("bytes") if "bytes" in item else item.get("size", item.get("expected_size"))
            raw_digest = item.get("sha256") if "sha256" in item else item.get("expected_sha256")
        elif isinstance(item, (tuple, list)) and len(item) == 3:
            raw_rel, raw_size, raw_digest = item
        else:
            raise ModelFetcherError(
                "model_manifest_invalid",
                f"bundle entry must be a mapping, file spec, or 3-tuple (got {type(item).__name__})",
            )
        rel = validate_rel_posix_path(raw_rel, code="model_manifest_invalid")
        size = _validate_positive_safe_int(raw_size, field_name="bytes", code="model_manifest_invalid")
        digest = normalize_sha256(raw_digest, code="model_manifest_invalid")
        if rel in seen:
            raise ModelFetcherError("model_manifest_invalid", f"duplicate rel_path in bundle: {rel!r}")
        seen.add(rel)
        normalized.append((rel, size, digest))

    if not normalized:
        raise ModelFetcherError("model_manifest_invalid", "bundle must contain at least one file entry")

    normalized.sort(key=lambda entry: entry[0].encode("utf-8"))
    canonical_entries = [
        {"rel_path": rel, "bytes": size, "sha256": digest}
        for rel, size, digest in normalized
    ]
    return (
        "sha256:"
        + hashlib.sha256(
            f"{BUNDLE_DIGEST_SCHEME}\x00".encode("utf-8") + jcs_canonicalize(canonical_entries)
        ).hexdigest()
    )


def parse_catalog_artifact(
    raw: Mapping[str, Any],
    *,
    default_fetcher: str | None = None,
    auth_token: str | None = None,
) -> FetchArtifactSpec:
    """Parse one ``CatalogModelEntry.artifacts[]`` dict into a validated ``FetchArtifactSpec``."""
    if not isinstance(raw, Mapping):
        raise ModelFetcherError("model_manifest_invalid", "catalog artifact entry must be an object")

    source_raw = (
        raw.get("source")
        or raw.get("url")
        or raw.get("magnet")
        or raw.get("torrent_path")
        or raw.get("path")
        or raw.get("hf_repo")
        or raw.get("repo")
    )
    if not isinstance(source_raw, str) or not source_raw.strip():
        raise ModelFetcherError("model_manifest_invalid", "catalog artifact missing source/url/magnet/path")
    source = source_raw.strip()

    fetcher_raw = (
        default_fetcher
        if isinstance(default_fetcher, str) and default_fetcher.strip()
        else raw.get("fetcher")
    )
    if not isinstance(fetcher_raw, str) or not fetcher_raw.strip():
        low_src = source.lower()
        if low_src.startswith("magnet:") or low_src.endswith(".torrent"):
            fetcher_name = "bittorrent"
        elif low_src.startswith("https://huggingface.co/") or low_src.startswith("hf://"):
            fetcher_name = "huggingface"
        elif low_src.startswith("https://"):
            fetcher_name = "https"
        else:
            fetcher_name = "local_file"
    else:
        fetcher_name = fetcher_raw.strip().lower()

    raw_files = raw.get("files")
    parsed_files: list[FetchFileSpec] = []
    if isinstance(raw_files, list) and raw_files:
        for item in raw_files:
            if not isinstance(item, Mapping):
                raise ModelFetcherError("model_manifest_invalid", "artifact files[] entries must be objects")
            rp = item.get("rel_path") or item.get("filename") or item.get("path")
            sz = item.get("expected_size") if "expected_size" in item else item.get("size")
            sha = item.get("expected_sha256") if "expected_sha256" in item else item.get("sha256")
            t_idx = item.get("torrent_file_index")
            parsed_files.append(
                FetchFileSpec(
                    rel_path=str(rp) if isinstance(rp, str) else "",
                    expected_size=sz,  # type: ignore[arg-type]
                    expected_sha256=str(sha) if isinstance(sha, str) else "",
                    url=str(item["url"]) if isinstance(item.get("url"), str) else None,
                    hf_filename=str(item["hf_filename"]) if isinstance(item.get("hf_filename"), str) else None,
                    torrent_file_index=t_idx if isinstance(t_idx, int) and not isinstance(t_idx, bool) else None,
                )
            )

    trackers_raw = raw.get("trackers", ())
    trackers: tuple[str, ...] = (
        tuple(str(t) for t in trackers_raw if isinstance(t, str) and t.strip())
        if isinstance(trackers_raw, (list, tuple))
        else ()
    )

    bundle_sha = raw.get("bundle_sha256")
    revision = raw.get("revision") or raw.get("commit")
    hf_repo = raw.get("hf_repo") or raw.get("repo")
    torrent_path = raw.get("torrent_path")
    quant = raw.get("quantization") or raw.get("quant")
    art_id = raw.get("id") or raw.get("artifact_id")

    if parsed_files:
        return FetchArtifactSpec(
            fetcher=fetcher_name,
            source=source,
            files=tuple(parsed_files),
            bundle_sha256=str(bundle_sha) if isinstance(bundle_sha, str) else None,
            revision=str(revision) if isinstance(revision, str) else None,
            hf_repo=str(hf_repo) if isinstance(hf_repo, str) else None,
            auth_token=auth_token,
            trackers=trackers,
            torrent_path=str(torrent_path) if isinstance(torrent_path, str) else None,
            artifact_id=str(art_id) if isinstance(art_id, str) else None,
            quantization=str(quant) if isinstance(quant, str) else None,
        )

    rp_single = raw.get("rel_path") or raw.get("filename") or raw.get("file")
    sz_single = raw.get("expected_size") if "expected_size" in raw else raw.get("size")
    sha_single = raw.get("expected_sha256") if "expected_sha256" in raw else raw.get("sha256")
    return FetchArtifactSpec.single(
        fetcher=fetcher_name,
        source=source,
        rel_path=str(rp_single) if isinstance(rp_single, str) else "",
        expected_size=sz_single,  # type: ignore[arg-type]
        expected_sha256=str(sha_single) if isinstance(sha_single, str) else "",
        bundle_sha256=str(bundle_sha) if isinstance(bundle_sha, str) else None,
        revision=str(revision) if isinstance(revision, str) else None,
        hf_repo=str(hf_repo) if isinstance(hf_repo, str) else None,
        auth_token=auth_token,
        trackers=trackers,
        torrent_path=str(torrent_path) if isinstance(torrent_path, str) else None,
        artifact_id=str(art_id) if isinstance(art_id, str) else None,
        quantization=str(quant) if isinstance(quant, str) else None,
    )


# ---------------------------------------------------------------------------
# Filesystem & Security Helpers (0700 dirs, O_NOFOLLOW, Anti-SSRF)
# ---------------------------------------------------------------------------

def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_URL_CREDENTIAL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/]+)@")


def _scrub_url_credentials(text: str) -> str:
    """Replace embedded ``user:pass@`` URL credentials with ``[REDACTED]@``."""
    return _URL_CREDENTIAL_RE.sub(r"\1[REDACTED]@", text)


def _ensure_private_dir(path: Path, *, create: bool = True, strict_0700: bool = True) -> Path:
    """Create (optional) and verify a non-symlink owner-only ``0700`` directory."""
    if not os.path.lexists(path):
        if not create:
            raise ModelFetcherError("model_staging_unsafe", f"directory does not exist: {path}")
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(path, 0o700)
    try:
        info = path.lstat()
    except OSError as exc:
        raise ModelFetcherError("model_staging_unsafe", f"cannot stat directory {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0)) or not stat.S_ISDIR(info.st_mode):
        raise ModelFetcherError("model_staging_unsafe", f"directory must be a real non-symlink directory: {path}")
    if sys.platform != "win32":
        if info.st_uid != os.geteuid():
            raise ModelFetcherError("model_staging_unsafe", f"directory owner mismatch: {path}")
        forbidden_bits = 0o077 if strict_0700 else 0o022
        if info.st_mode & forbidden_bits:
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"directory permissions too permissive ({oct(stat.S_IMODE(info.st_mode))}): {path}",
            )
    return path


def _open_readonly_nofollow(path: Path, *, error_code: str = "model_staging_unsafe") -> tuple[int, os.stat_result]:
    """Open a regular file read-only with ``O_NOFOLLOW`` and verify ``S_ISREG`` via ``fstat``."""
    try:
        linfo = path.lstat()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ModelFetcherError(error_code, f"cannot inspect {path}: {exc}") from exc
    if stat.S_ISLNK(linfo.st_mode) or bool(getattr(linfo, "st_reparse_tag", 0)):
        raise ModelFetcherError(error_code, f"symlink refused: {path}")
    if not stat.S_ISREG(linfo.st_mode):
        raise ModelFetcherError(error_code, f"non-regular file refused: {path}")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NONBLOCK"):
        # Avoid blocking if a FIFO was raced in before open.
        flags |= os.O_NONBLOCK

    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ModelFetcherError(error_code, f"symlink refused on open: {path}") from exc
        raise ModelFetcherError(error_code, f"cannot open {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ModelFetcherError(error_code, f"non-regular file refused after open: {path}")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _rmtree_safe(root: Path) -> None:
    """Unconditionally remove a staging directory tree without following symlinks."""
    if not os.path.lexists(root):
        return
    try:
        info = root.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            root.unlink(missing_ok=True)
            return
    except OSError:
        return

    try:
        if os.name == "posix":
            os.chmod(root, 0o700)
    except OSError:
        pass
    try:
        entries = list(os.scandir(root))
    except OSError:
        entries = []
    for entry in entries:
        child = Path(entry.path)
        if entry.is_symlink():
            try:
                child.unlink(missing_ok=True)
            except OSError:
                pass
        elif entry.is_dir(follow_symlinks=False):
            _rmtree_safe(child)
        else:
            try:
                if os.name == "posix":
                    os.chmod(child, 0o600)
            except OSError:
                pass
            try:
                child.unlink(missing_ok=True)
            except OSError:
                pass
    try:
        root.rmdir()
    except OSError:
        pass


def _atomic_write_json_0600(path: Path, doc: Mapping[str, Any]) -> None:
    _ensure_private_dir(path.parent, create=True, strict_0700=True)
    payload = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        transactions._sync_directory(path.parent)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def _default_dns_resolver(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ModelFetcherError("model_fetcher_network_error", f"DNS resolution failed for {host!r}: {exc}") from exc
    ips: list[str] = []
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        ip = str(sockaddr[0])
        # Strip IPv6 scope ID if present.
        if "%" in ip:
            ip = ip.split("%", 1)[0]
        if ip not in ips:
            ips.append(ip)
    return ips


def _normalize_remote_hostname(host_raw: str, *, url: str) -> str:
    """Validate and normalize a remote URL hostname (IP literal or strict ASCII IDNA)."""
    safe_url = _scrub_url_credentials(url)
    if not host_raw or "\\" in host_raw or any(ch.isspace() for ch in host_raw) or _has_control_chars(host_raw):
        raise ModelFetcherError("model_manifest_invalid", f"invalid hostname in URL {safe_url!r}")
    stripped = host_raw.rstrip(".")
    if not stripped:
        raise ModelFetcherError("model_manifest_invalid", f"empty hostname in URL {safe_url!r}")
    # Accept valid IP literals as-is (anti-SSRF checks run immediately afterwards).
    try:
        ip_obj = ipaddress.ip_address(stripped)
        return str(ip_obj)
    except ValueError:
        pass
    # Reject shorthand/integer/hex/octal IPv4 numeric host forms (e.g. 16843009, 0x01010101, 01.01.01.01, 1.1).
    if gateway_config._is_ip_or_numeric_host(stripped):
        raise ModelFetcherError(
            "model_fetcher_ssrf_blocked",
            f"numeric or IP-literal hostname {stripped!r} in URL {safe_url!r} is blocked by anti-SSRF policy",
        )
    if stripped.startswith(".") or ".." in stripped:
        raise ModelFetcherError("model_manifest_invalid", f"malformed hostname in URL {safe_url!r}")
    try:
        ascii_host = stripped.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ModelFetcherError("model_manifest_invalid", f"non-IDNA hostname in URL {safe_url!r}: {exc}") from exc
    if not ascii_host or len(ascii_host) > 253:
        raise ModelFetcherError("model_manifest_invalid", f"invalid hostname length in URL {safe_url!r}")
    if gateway_config._is_ip_or_numeric_host(ascii_host):
        raise ModelFetcherError(
            "model_fetcher_ssrf_blocked",
            f"numeric or IP-literal hostname {ascii_host!r} in URL {safe_url!r} is blocked by anti-SSRF policy",
        )
    labels = ascii_host.split(".")
    for label in labels:
        if not _ASCII_HOST_LABEL_RE.fullmatch(label):
            raise ModelFetcherError("model_manifest_invalid", f"invalid hostname label {label!r} in URL {safe_url!r}")
    return ascii_host


def _url_origin(parsed: urllib.parse.SplitResult) -> tuple[str, str, int]:
    scheme = parsed.scheme.lower()
    host_raw = (parsed.hostname or "").rstrip(".")
    host = host_raw.lower()
    if host_raw:
        try:
            host = str(ipaddress.ip_address(host_raw))
        except ValueError:
            try:
                host = host_raw.encode("idna").decode("ascii").lower()
            except UnicodeError:
                host = host_raw.lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return scheme, host, port


def validate_remote_url(
    url: str,
    *,
    policy: FetchPolicy,
    dns_resolver: DnsResolverSync | None = None,
    non_https_code: str = "model_fetcher_disallowed",
) -> tuple[urllib.parse.SplitResult, tuple[str, ...]]:
    """Validate an ``https://`` URL against anti-SSRF IP/DNS rules and ``allowed_model_hosts``.

    Returns ``(parsed_url, resolved_ips)`` so callers can pin TCP connections to the
    exact vetted IP addresses and prevent DNS-rebinding SSRF.
    """
    if not isinstance(url, str) or not url or _has_control_chars(url) or any(ch.isspace() for ch in url):
        safe_raw = _scrub_url_credentials(url) if isinstance(url, str) else url
        raise ModelFetcherError("model_manifest_invalid", f"malformed remote URL: {safe_raw!r}")
    safe_url = _scrub_url_credentials(url)
    if "\\" in url:
        raise ModelFetcherError("model_manifest_invalid", f"backslash forbidden in remote URL: {safe_url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None:
        raise ModelFetcherError("model_fetcher_disallowed", "userinfo credentials in remote URL are forbidden")
    if parsed.fragment:
        raise ModelFetcherError("model_manifest_invalid", "fragment forbidden in remote model URL")

    host_raw = parsed.hostname
    if not host_raw:
        raise ModelFetcherError("model_manifest_invalid", f"remote URL missing hostname: {safe_url!r}")
    host = _normalize_remote_hostname(host_raw, url=safe_url)

    # Check SSRF host / IP literals BEFORE scheme check so redirects to
    # http://127.0.0.1/... or https://169.254.169.254/... deterministically
    # report model_fetcher_ssrf_blocked.
    if gateway_connect.is_ssrf_blocked_hostname(host):
        raise ModelFetcherError(
            "model_fetcher_ssrf_blocked",
            f"remote host {host!r} is blocked by anti-SSRF policy",
        )

    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise ModelFetcherError(
            non_https_code,
            f"only https:// remote URLs are permitted (got scheme {scheme!r})",
        )

    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise ModelFetcherError("model_manifest_invalid", f"invalid port in URL {safe_url!r}") from exc
    if not (1 <= port <= 65535):
        raise ModelFetcherError("model_manifest_invalid", f"invalid port {port} in URL {safe_url!r}")

    if policy.allowed_model_hosts is not None:
        if not any(gateway_config.host_matches_rule(host, rule) for rule in policy.allowed_model_hosts):
            raise ModelFetcherError(
                "model_fetcher_host_disallowed",
                f"host {host!r} is not permitted by network.allowed_model_hosts",
            )

    resolver = dns_resolver if dns_resolver is not None else _default_dns_resolver
    resolved_ips = resolver(host, port)
    if not resolved_ips:
        raise ModelFetcherError("model_fetcher_network_error", f"DNS returned no addresses for {host!r}")
    vetted_ips: list[str] = []
    for raw_ip in resolved_ips:
        ip_str = str(raw_ip).split("%", 1)[0].strip()
        if not ip_str or gateway_connect.is_ssrf_blocked_ip(ip_str):
            raise ModelFetcherError(
                "model_fetcher_ssrf_blocked",
                f"host {host!r} resolved to blocked non-public IP {raw_ip!r}",
            )
        if ip_str not in vetted_ips:
            vetted_ips.append(ip_str)
    return parsed, tuple(vetted_ips)


def assert_fetcher_allowed(fetcher_name: str, policy: FetchPolicy) -> None:
    """Enforce fetcher policy admission (opt-in BitTorrent, sensitive_egress, allowlists)."""
    name = fetcher_name.strip().lower()
    if name == "bittorrent":
        if policy.sensitive_egress:
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                "bittorrent fetcher is strictly forbidden when network.sensitive_egress is enabled",
            )
        if "bittorrent" not in policy.allowed_model_fetchers:
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                "bittorrent fetcher is opt-in and must be listed in network.allowed_model_fetchers",
            )
        return

    # The allowlist is always enforced: an explicit empty list admits no fetcher.
    if name not in policy.allowed_model_fetchers:
        if name not in BUILTIN_FETCHER_NAMES:
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                f"external fetcher plugin {name!r} requires explicit allowlisting",
            )
        raise ModelFetcherError(
            "model_fetcher_disallowed",
            f"fetcher {name!r} is not listed in network.allowed_model_fetchers",
        )


# ---------------------------------------------------------------------------
# CAS Model Store, Pre-Flight Quota & Zero-Trust 0700 Staging Gate
# ---------------------------------------------------------------------------

def models_root_for_home(csk_home: Path) -> Path:
    return csk_home / "models"


def blobs_dir_for_home(csk_home: Path) -> Path:
    return csk_home / "models" / "blobs" / "sha256"


def staging_root_for_home(csk_home: Path) -> Path:
    return csk_home / "models" / "staging"


def journals_dir_for_home(csk_home: Path) -> Path:
    return csk_home / "models" / "journals"


def collect_staging_and_journal_digests(csk_home: Path) -> set[str]:
    """Collect all SHA-256 digests referenced by active staging or pending publication journals.

    Used by the 5-root garbage collector to guarantee in-flight installs and pending
    publication journals are never purged while running.
    """
    protected: set[str] = set()
    for folder in (staging_root_for_home(csk_home), journals_dir_for_home(csk_home)):
        if not os.path.lexists(folder):
            continue
        try:
            st = folder.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
        except OSError:
            continue
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink() or not entry.name.endswith(".json"):
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
                raw = Path(entry.path).read_bytes()
                doc = json.loads(raw.decode("utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(doc, Mapping):
                continue
            digests = doc.get("digests")
            if isinstance(digests, list):
                for d in digests:
                    if isinstance(d, str) and _HEX64_RE.fullmatch(d):
                        protected.add(d.lower())
    return protected


def cleanup_publication_journal(journal_path: Path | None) -> None:
    """Remove a pending publication journal after profile commit."""
    if journal_path is None:
        return
    try:
        journal_path.unlink(missing_ok=True)
    except OSError:
        pass


class ModelCasStore:
    """Content-addressed model blob store (`~/.cocoaskills/models/blobs/sha256/<hex64>`)."""

    def __init__(self, csk_home: Path) -> None:
        self.csk_home = Path(csk_home)
        self.models_root = models_root_for_home(self.csk_home)
        self.blobs_dir = blobs_dir_for_home(self.csk_home)
        self.staging_root = staging_root_for_home(self.csk_home)
        self.journals_dir = journals_dir_for_home(self.csk_home)

    def ensure_layout(self) -> None:
        _ensure_private_dir(self.csk_home, create=True, strict_0700=False)
        _ensure_private_dir(self.models_root, create=True, strict_0700=True)
        _ensure_private_dir(self.models_root / "blobs", create=True, strict_0700=True)
        _ensure_private_dir(self.blobs_dir, create=True, strict_0700=True)
        _ensure_private_dir(self.staging_root, create=True, strict_0700=True)
        _ensure_private_dir(self.journals_dir, create=True, strict_0700=True)

    def blob_path(self, sha256_hex: str) -> Path:
        digest = normalize_sha256(sha256_hex)
        return self.blobs_dir / digest

    def current_cas_bytes(self) -> int:
        """Compute total byte size of all verified regular blobs currently stored in CAS."""
        if not os.path.lexists(self.blobs_dir):
            return 0
        total = 0
        try:
            for entry in os.scandir(self.blobs_dir):
                if entry.is_symlink():
                    continue
                if not _HEX64_RE.fullmatch(entry.name):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode):
                        total += st.st_size
                except OSError:
                    continue
        except OSError:
            return 0
        return total

    def verify_existing_blob(self, sha256_hex: str, expected_size: int) -> Path | None:
        """Return verified CAS blob path if present and intact, else ``None``."""
        digest = normalize_sha256(sha256_hex)
        path = self.blobs_dir / digest
        if not os.path.lexists(path):
            return None
        try:
            fd, st = _open_readonly_nofollow(path, error_code="model_staging_unsafe")
        except (FileNotFoundError, ModelFetcherError):
            return None
        try:
            if st.st_nlink != 1 or st.st_size != expected_size:
                return None
            if sys.platform != "win32" and st.st_uid != os.geteuid():
                return None
            hasher = hashlib.sha256()
            read_total = 0
            while True:
                chunk = os.read(fd, _CHUNK_BYTES)
                if not chunk:
                    break
                read_total += len(chunk)
                if read_total > expected_size:
                    return None
                hasher.update(chunk)
            if read_total != expected_size:
                return None
            if not hmac.compare_digest(hasher.hexdigest(), digest):
                return None
            return path
        finally:
            os.close(fd)

    def lookup_verified_artifact(
        self,
        spec: FetchArtifactSpec,
        *,
        keep_journal: bool = False,
    ) -> FetchedBlobResult | None:
        """Return a reused ``FetchedBlobResult`` if ALL files in ``spec`` are already verified in CAS.

        When ``keep_journal=True``, writes a Root 5 publication journal BEFORE
        verifying the blobs (unlinking it on miss/error) so concurrent GC cannot
        reclaim the reused blobs before the caller records them under lock.
        """
        for fspec in spec.files:
            if not os.path.lexists(self.blobs_dir / fspec.expected_sha256):
                return None

        expected_bundle = compute_bundle_sha256(spec.files)
        if spec.bundle_sha256 is not None and not hmac.compare_digest(expected_bundle, spec.bundle_sha256):
            raise ModelFetcherError(
                "model_digest_mismatch",
                f"bundle digest mismatch: expected {spec.bundle_sha256}, computed {expected_bundle}",
            )

        journal_path: Path | None = None
        if keep_journal:
            self.ensure_layout()
            reuse_id = f"reuse-{secrets.token_hex(12)}"
            journal_path = self.journals_dir / f"{reuse_id}.json"
            _atomic_write_json_0600(
                journal_path,
                {
                    "stage_id": reuse_id,
                    "status": "reusing",
                    "created_at": _utc_now(),
                    "bundle_sha256": expected_bundle,
                    "digests": sorted({f.expected_sha256 for f in spec.files}),
                },
            )

        try:
            promoted: list[PromotedBlob] = []
            for fspec in spec.files:
                verified_path = self.verify_existing_blob(fspec.expected_sha256, fspec.expected_size)
                if verified_path is None:
                    cleanup_publication_journal(journal_path)
                    return None
                promoted.append(
                    PromotedBlob(
                        rel_path=fspec.rel_path,
                        sha256=fspec.expected_sha256,
                        size=fspec.expected_size,
                        blob_path=verified_path,
                        reused_from_cas=True,
                    )
                )

            bundle_digest = compute_bundle_sha256(promoted)
            if spec.bundle_sha256 is not None and not hmac.compare_digest(bundle_digest, spec.bundle_sha256):
                raise ModelFetcherError(
                    "model_digest_mismatch",
                    f"bundle digest mismatch: expected {spec.bundle_sha256}, computed {bundle_digest}",
                )
            return FetchedBlobResult(
                fetcher=spec.fetcher,
                source=spec.source,
                blobs=tuple(promoted),
                primary_blob_path=promoted[0].blob_path,
                primary_sha256=promoted[0].sha256,
                total_bytes=sum(b.size for b in promoted),
                bundle_sha256=bundle_digest,
                reused_from_cas=True,
                staging_cleaned=True,
                journal_path=journal_path,
            )
        except BaseException:
            cleanup_publication_journal(journal_path)
            raise

    def check_disk_quota(
        self,
        required_bytes: int,
        policy: FetchPolicy,
        *,
        free_bytes_override: int | None = None,
    ) -> None:
        """Pre-flight quota and free-space check executed BEFORE fetching or writing."""
        if required_bytes < 0:
            raise ModelFetcherError("model_manifest_invalid", "required_bytes must be non-negative")
        if policy.quota_bytes is not None:
            existing = self.current_cas_bytes()
            if existing + required_bytes > policy.quota_bytes:
                raise ModelFetcherError(
                    "model_quota_exceeded",
                    f"artifact requires {required_bytes} bytes (existing CAS {existing} bytes), "
                    f"exceeding model quota of {policy.quota_bytes} bytes",
                )
        if free_bytes_override is not None:
            free_bytes = free_bytes_override
        else:
            probe_dir = self.models_root if self.models_root.exists() else self.csk_home
            while not probe_dir.exists() and probe_dir.parent != probe_dir:
                probe_dir = probe_dir.parent
            try:
                free_bytes = shutil.disk_usage(probe_dir).free
            except OSError:
                return
        if required_bytes > free_bytes:
            raise ModelFetcherError(
                "model_quota_exceeded",
                f"artifact requires {required_bytes} bytes, exceeding free disk space ({free_bytes} bytes)",
            )

    def create_staging_dir(self, spec: FetchArtifactSpec) -> tuple[str, Path, Path]:
        """Create an isolated ``0700`` staging dir and its active-install GC marker."""
        self.ensure_layout()
        stage_id = f"stg-{secrets.token_hex(12)}"
        stage_dir = self.staging_root / stage_id
        stage_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
        if os.name == "posix":
            os.chmod(stage_dir, 0o700)
        _ensure_private_dir(stage_dir, create=False, strict_0700=True)
        meta_path = self.staging_root / f"{stage_id}.json"
        _atomic_write_json_0600(
            meta_path,
            {
                "stage_id": stage_id,
                "status": "staging",
                "created_at": _utc_now(),
                "digests": sorted({f.expected_sha256 for f in spec.files}),
            },
        )
        return stage_id, stage_dir, meta_path

    def verify_and_promote_staging(
        self,
        staging_dir: Path,
        spec: FetchArtifactSpec,
        *,
        policy: FetchPolicy | None = None,
        stage_id: str | None = None,
        staging_meta_path: Path | None = None,
        keep_journal: bool = False,
    ) -> FetchedBlobResult:
        """Zero-trust verification of ``0700`` staging directory and atomic CAS promotion.

        Deletes ``staging_dir`` (and any temporary CAS files) unconditionally on
        ANY verification failure before raising.
        """
        self.ensure_layout()
        tmp_blob_paths: list[tuple[Path, Path, FetchFileSpec]] = []
        journal_path: Path | None = None
        effective_stage_id = stage_id or f"pub-{secrets.token_hex(12)}"

        try:
            _ensure_private_dir(staging_dir, create=False, strict_0700=True)

            expected_by_rel: dict[str, FetchFileSpec] = {}
            allowed_ancestors: set[str] = set()
            for fspec in spec.files:
                rel = validate_rel_posix_path(fspec.rel_path, code="model_staging_unsafe")
                if rel in expected_by_rel:
                    raise ModelFetcherError("model_manifest_invalid", f"duplicate rel_path: {rel!r}")
                expected_by_rel[rel] = fspec
                parts = rel.split("/")
                for idx in range(1, len(parts)):
                    allowed_ancestors.add("/".join(parts[:idx]))

            discovered_files: dict[str, Path] = {}

            def _scan_dir(current_dir: Path, rel_prefix: str) -> None:
                try:
                    entries = sorted(os.scandir(current_dir), key=lambda e: e.name)
                except OSError as exc:
                    raise ModelFetcherError("model_staging_unsafe", f"cannot scan staging dir: {exc}") from exc
                for entry in entries:
                    if entry.is_symlink():
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"symlink refused inside staging directory: {entry.name!r}",
                        )
                    entry_rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
                    validate_rel_posix_path(entry_rel, code="model_staging_unsafe")
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"cannot stat staging entry {entry_rel!r}: {exc}",
                        ) from exc
                    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0)):
                        raise ModelFetcherError("model_staging_unsafe", f"symlink refused in staging: {entry_rel!r}")
                    if stat.S_ISDIR(st.st_mode):
                        if entry_rel not in allowed_ancestors:
                            raise ModelFetcherError(
                                "model_staging_unsafe",
                                f"extraneous directory in staging: {entry_rel!r}",
                            )
                        if sys.platform != "win32" and st.st_uid != os.geteuid():
                            raise ModelFetcherError(
                                "model_staging_unsafe",
                                f"staging subdirectory owner mismatch: {entry_rel!r}",
                            )
                        _scan_dir(Path(entry.path), entry_rel)
                    else:
                        if entry_rel not in expected_by_rel:
                            raise ModelFetcherError(
                                "model_staging_unsafe",
                                f"extraneous file in staging: {entry_rel!r}",
                            )
                        discovered_files[entry_rel] = Path(entry.path)

            _scan_dir(staging_dir, "")

            missing = sorted(set(expected_by_rel.keys()) - set(discovered_files.keys()))
            if missing:
                raise ModelFetcherError(
                    "model_staging_unsafe",
                    f"expected file(s) missing from staging: {', '.join(missing)}",
                )

            # Single-pass TOCTOU-free O_NOFOLLOW verification + staged copy to CAS temp files.
            verified_entries: list[tuple[str, int, str]] = []
            cumulative_bytes = 0
            existing_cas = self.current_cas_bytes() if (policy is not None and policy.quota_bytes is not None) else 0

            for rel_path in sorted(expected_by_rel.keys(), key=lambda s: s.encode("utf-8")):
                fspec = expected_by_rel[rel_path]
                staged_path = discovered_files[rel_path]
                fd, st = _open_readonly_nofollow(staged_path, error_code="model_staging_unsafe")
                tmp_path: Path | None = None
                try:
                    if st.st_nlink != 1:
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"hardlinked staged file refused (st_nlink={st.st_nlink}): {rel_path!r}",
                        )
                    if sys.platform != "win32" and st.st_uid != os.geteuid():
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"staged file owner mismatch: {rel_path!r}",
                        )

                    # Stream-copy from open O_NOFOLLOW fd into private CAS temp file while computing SHA-256.
                    tmp_fd, tmp_name = tempfile.mkstemp(
                        prefix=f".blob-{fspec.expected_sha256[:12]}-",
                        suffix=".tmp",
                        dir=self.blobs_dir,
                    )
                    tmp_path = Path(tmp_name)
                    hasher = hashlib.sha256()
                    actual_size = 0
                    try:
                        if sys.platform != "win32":
                            os.fchmod(tmp_fd, 0o600)
                        with os.fdopen(tmp_fd, "wb") as out_handle:
                            tmp_fd = -1
                            while True:
                                chunk = os.read(fd, _CHUNK_BYTES)
                                if not chunk:
                                    break
                                actual_size += len(chunk)
                                cumulative_bytes += len(chunk)
                                if (
                                    policy is not None
                                    and policy.quota_bytes is not None
                                    and existing_cas + cumulative_bytes > policy.quota_bytes
                                ):
                                    raise ModelFetcherError(
                                        "model_quota_exceeded",
                                        f"staged data exceeded quota ({policy.quota_bytes} bytes)",
                                    )
                                if actual_size > fspec.expected_size:
                                    raise ModelFetcherError(
                                        "model_digest_mismatch",
                                        f"staged file {rel_path!r} exceeds expected size {fspec.expected_size}",
                                    )
                                hasher.update(chunk)
                                out_handle.write(chunk)
                            out_handle.flush()
                            os.fsync(out_handle.fileno())
                    finally:
                        if tmp_fd >= 0:
                            os.close(tmp_fd)

                    if actual_size != fspec.expected_size:
                        raise ModelFetcherError(
                            "model_digest_mismatch",
                            f"staged file {rel_path!r} size mismatch: expected {fspec.expected_size}, got {actual_size}",
                        )
                    actual_sha256 = hasher.hexdigest()
                    if not hmac.compare_digest(actual_sha256, fspec.expected_sha256):
                        raise ModelFetcherError(
                            "model_digest_mismatch",
                            f"SHA-256 mismatch for {rel_path!r}: expected {fspec.expected_sha256}, got {actual_sha256}",
                        )
                    dest_path = self.blobs_dir / actual_sha256
                    tmp_blob_paths.append((tmp_path, dest_path, fspec))
                    tmp_path = None
                    verified_entries.append((rel_path, actual_size, actual_sha256))
                finally:
                    os.close(fd)
                    if tmp_path is not None:
                        tmp_path.unlink(missing_ok=True)

            # Verify bundle SHA-256 BEFORE promoting ANY blob into CAS.
            computed_bundle = compute_bundle_sha256(verified_entries)
            if spec.bundle_sha256 is not None and not hmac.compare_digest(computed_bundle, spec.bundle_sha256):
                raise ModelFetcherError(
                    "model_digest_mismatch",
                    f"bundle digest mismatch: expected {spec.bundle_sha256}, got {computed_bundle}",
                )

            # Write pending publication journal (5-root GC root #5) BEFORE atomic rename.
            journal_path = self.journals_dir / f"{effective_stage_id}.json"
            _atomic_write_json_0600(
                journal_path,
                {
                    "stage_id": effective_stage_id,
                    "status": "promoting",
                    "created_at": _utc_now(),
                    "bundle_sha256": computed_bundle,
                    "digests": sorted({fspec.expected_sha256 for _, _, fspec in tmp_blob_paths}),
                },
            )

            # Atomically promote every verified blob into CAS.
            promoted_by_rel: dict[str, PromotedBlob] = {}
            for tmp_file, dest_path, fspec in tmp_blob_paths:
                reused = False
                if os.path.lexists(dest_path) and self.verify_existing_blob(fspec.expected_sha256, fspec.expected_size) is not None:
                    try:
                        os.replace(tmp_file, dest_path)
                    except PermissionError:
                        # On Windows an active reader may hold dest_path open; it was already verified above.
                        tmp_file.unlink(missing_ok=True)
                    reused = True
                else:
                    os.replace(tmp_file, dest_path)
                promoted_by_rel[fspec.rel_path] = PromotedBlob(
                    rel_path=fspec.rel_path,
                    sha256=fspec.expected_sha256,
                    size=fspec.expected_size,
                    blob_path=dest_path,
                    reused_from_cas=reused,
                )
            transactions._sync_directory(self.blobs_dir)
            tmp_blob_paths.clear()

            # Preserve spec.files ordering in returned tuple.
            ordered_blobs = tuple(promoted_by_rel[f.rel_path] for f in spec.files)
            return FetchedBlobResult(
                fetcher=spec.fetcher,
                source=spec.source,
                blobs=ordered_blobs,
                primary_blob_path=ordered_blobs[0].blob_path,
                primary_sha256=ordered_blobs[0].sha256,
                total_bytes=sum(b.size for b in ordered_blobs),
                bundle_sha256=computed_bundle,
                reused_from_cas=all(b.reused_from_cas for b in ordered_blobs),
                staging_cleaned=True,
                journal_path=journal_path if keep_journal else None,
            )
        except BaseException:
            for tmp_file, _dest, _fspec in tmp_blob_paths:
                try:
                    tmp_file.unlink(missing_ok=True)
                except OSError:
                    pass
            cleanup_publication_journal(journal_path)
            raise
        finally:
            _rmtree_safe(staging_dir)
            if staging_meta_path is not None:
                try:
                    staging_meta_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if not keep_journal and journal_path is not None:
                cleanup_publication_journal(journal_path)


# ---------------------------------------------------------------------------
# Confined Fetcher Protocol & Implementations
# ---------------------------------------------------------------------------

@runtime_checkable
class ModelFetcher(Protocol):
    """Protocol implemented by built-in and external model fetchers."""

    name: str

    def fetch(self, spec: FetchArtifactSpec, staging_dir: Path, policy: FetchPolicy) -> None:
        """Populate ``staging_dir`` with the file(s) declared in ``spec``."""
        ...


def _prepare_staged_target(staging_dir: Path, rel_path: str) -> Path:
    canonical = validate_rel_posix_path(rel_path, code="model_staging_unsafe")
    target = staging_dir.joinpath(*canonical.split("/"))
    parent = target.parent
    if parent != staging_dir:
        # Walk and create intermediate directories as 0700 without following symlinks.
        cur = staging_dir
        for part in canonical.split("/")[:-1]:
            cur = cur / part
            if not os.path.lexists(cur):
                cur.mkdir(mode=0o700, parents=False, exist_ok=False)
                if os.name == "posix":
                    os.chmod(cur, 0o700)
            _ensure_private_dir(cur, create=False, strict_0700=True)
    return target


@functools.lru_cache(maxsize=1)
def _pinned_ip_classes() -> tuple[type[Any], type[Any]]:
    """Return the pinned-IP network backend and transport classes.

    Both classes subclass httpcore and httpx types. Defining them on first use
    keeps those third-party packages out of every process that only imports
    csk, such as the go-v1 build worker, whose trusted code base admits the
    standard library and the csk package alone.
    """
    import httpcore
    import httpx

    class _PinnedIpNetworkBackend(httpcore.SyncBackend):
        """Custom ``httpcore`` network backend dialing ONLY vetted public IP addresses.

        Preserves the original hostname for TLS SNI certificate validation and HTTP
        ``Host`` headers while preventing DNS-rebinding SSRF between
        ``validate_remote_url()`` and TCP connect.
        """

        def __init__(self) -> None:
            super().__init__()
            self._pinned: dict[tuple[str, int], tuple[str, ...]] = {}

        def set_hop(self, host: str, port: int, resolved_ips: Sequence[str]) -> None:
            norm_host = host.lower().rstrip(".")
            self._pinned = {(norm_host, port): tuple(resolved_ips)}

        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Iterable[Any] | None = None,
        ) -> httpcore.NetworkStream:
            norm_host = host.lower().rstrip(".")
            ips = self._pinned.get((norm_host, port))
            if not ips:
                raise ModelFetcherError(
                    "model_fetcher_ssrf_blocked",
                    f"refusing unvetted TCP connection to {host!r}:{port}",
                )
            last_exc: Exception | None = None
            for ip_str in ips:
                if gateway_connect.is_ssrf_blocked_ip(ip_str):
                    raise ModelFetcherError(
                        "model_fetcher_ssrf_blocked",
                        f"refusing TCP connection to blocked IP {ip_str!r} for {host!r}",
                    )
                try:
                    stream = super().connect_tcp(
                        ip_str,
                        port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except Exception as exc:
                    last_exc = exc
                    continue
                server_addr = stream.get_extra_info("server_addr")
                peer_ip: str | None = None
                if isinstance(server_addr, tuple) and server_addr and isinstance(server_addr[0], str):
                    peer_ip = server_addr[0].split("%", 1)[0]
                if peer_ip is None or gateway_connect.is_ssrf_blocked_ip(peer_ip):
                    try:
                        stream.close()
                    except Exception:
                        pass
                    raise ModelFetcherError(
                        "model_fetcher_ssrf_blocked",
                        f"connected peer address {server_addr!r} for {host!r} is blocked by anti-SSRF policy",
                    )
                return stream
            if last_exc is not None:
                raise last_exc
            raise ModelFetcherError(
                "model_fetcher_network_error",
                f"unable to connect to any vetted IP for {host!r}:{port}",
            )


    class _PinnedIpHTTPTransport(httpx.HTTPTransport):
        """``httpx.HTTPTransport`` backed by ``_PinnedIpNetworkBackend`` (zero keepalive reuse)."""

        def __init__(self, *, verify: Any, network_backend: httpcore.NetworkBackend) -> None:
            super().__init__(verify=verify, trust_env=False, http1=True, http2=False)
            ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
            self._pool.close()
            self._pool = httpcore.ConnectionPool(
                ssl_context=ssl_context,
                max_keepalive_connections=0,
                http1=True,
                http2=False,
                network_backend=network_backend,
            )

    return _PinnedIpNetworkBackend, _PinnedIpHTTPTransport


def __getattr__(name: str) -> Any:
    """Resolve the historical pinned-IP class names on first access."""
    if name == "_PinnedIpNetworkBackend":
        return _pinned_ip_classes()[0]
    if name == "_PinnedIpHTTPTransport":
        return _pinned_ip_classes()[1]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _verify_response_server_addr(response: httpx.Response) -> None:
    """Defense-in-depth check of ``network_stream.get_extra_info('server_addr')``."""
    net_stream = response.extensions.get("network_stream")
    if net_stream is None or not hasattr(net_stream, "get_extra_info"):
        return
    server_addr = net_stream.get_extra_info("server_addr")
    if isinstance(server_addr, tuple) and server_addr and isinstance(server_addr[0], str):
        peer_ip = server_addr[0].split("%", 1)[0]
        if gateway_connect.is_ssrf_blocked_ip(peer_ip):
            raise ModelFetcherError(
                "model_fetcher_ssrf_blocked",
                f"remote peer address {peer_ip!r} is blocked by anti-SSRF policy",
            )


def _stream_http_file(
    *,
    initial_url: str,
    target_path: Path,
    expected_size: int,
    policy: FetchPolicy,
    initial_headers: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    dns_resolver: DnsResolverSync | None = None,
    strip_auth_on_cross_origin: bool = True,
) -> None:
    """Download one HTTPS file with pinned-IP dialing, manual redirect checks, anti-SSRF, and Range resume."""
    import httpx
    parsed_initial, initial_ips = validate_remote_url(initial_url, policy=policy, dns_resolver=dns_resolver)
    initial_origin = _url_origin(parsed_initial)

    part_path = target_path.parent / f".{target_path.name}.part"
    resume_offset = 0
    if policy.allow_http_resume and os.path.lexists(part_path):
        try:
            st = part_path.lstat()
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and 0 < st.st_size < expected_size:
                resume_offset = st.st_size
            else:
                part_path.unlink(missing_ok=True)
        except OSError:
            resume_offset = 0

    pinned_backend: Any = None
    active_transport: httpx.BaseTransport
    if transport is None:
        ssl_ctx = gateway_config.build_gateway_ssl_context(ca_bundle_path=policy.ca_bundle_path)
        backend_class, transport_class = _pinned_ip_classes()
        pinned_backend = backend_class()
        pinned_backend.set_hop(initial_origin[1], initial_origin[2], initial_ips)
        active_transport = transport_class(verify=ssl_ctx, network_backend=pinned_backend)
    else:
        active_transport = transport

    timeout = httpx.Timeout(
        connect=min(15.0, policy.timeout_seconds),
        read=policy.timeout_seconds,
        write=30.0,
        pool=15.0,
    )

    current_url = initial_url
    current_headers: dict[str, str] = {str(k): str(v) for k, v in (initial_headers or {}).items()}
    if resume_offset > 0:
        current_headers["Range"] = f"bytes={resume_offset}-"

    with httpx.Client(
        trust_env=False,
        follow_redirects=False,
        timeout=timeout,
        transport=active_transport,
        cookies=gateway_config.NullCookieJar(),
    ) as client:
        for hop in range(policy.max_redirects + 1):
            try:
                with client.stream("GET", current_url, headers=current_headers) as response:
                    _verify_response_server_addr(response)
                    status = response.status_code
                    if status in {301, 302, 303, 307, 308}:
                        if hop >= policy.max_redirects:
                            raise ModelFetcherError(
                                "model_fetcher_network_error",
                                f"exceeded maximum HTTP redirects ({policy.max_redirects})",
                            )
                        location = response.headers.get("location")
                        if not location:
                            raise ModelFetcherError(
                                "model_fetcher_network_error",
                                f"redirect {status} missing Location header",
                            )
                        next_url = urllib.parse.urljoin(current_url, location.strip())
                        parsed_next, next_ips = validate_remote_url(
                            next_url, policy=policy, dns_resolver=dns_resolver
                        )
                        next_origin = _url_origin(parsed_next)
                        if pinned_backend is not None:
                            pinned_backend.set_hop(next_origin[1], next_origin[2], next_ips)
                        if strip_auth_on_cross_origin and next_origin != initial_origin:
                            # Strip sensitive credentials strictly on ANY cross-origin redirect!
                            for hkey in list(current_headers.keys()):
                                if hkey.lower() in {"authorization", "proxy-authorization", "cookie"}:
                                    del current_headers[hkey]
                        current_url = next_url
                        continue

                    if status == 206 and resume_offset > 0:
                        cr = response.headers.get("content-range", "")
                        m_cr = _CONTENT_RANGE_RE.match(cr.strip())
                        if not m_cr or int(m_cr.group(1)) != resume_offset:
                            raise ModelFetcherError(
                                "model_fetcher_network_error",
                                f"invalid Content-Range header on resume: {cr!r}",
                            )
                        write_mode = "ab"
                        written = resume_offset
                    elif status == 200:
                        write_mode = "wb"
                        written = 0
                    else:
                        raise ModelFetcherError(
                            "model_fetcher_network_error",
                            f"unexpected HTTP status {status} fetching {current_url}",
                        )

                    content_len_hdr = response.headers.get("content-length")
                    if content_len_hdr is not None and content_len_hdr.strip().isdigit():
                        declared_body = int(content_len_hdr.strip())
                        if written + declared_body > expected_size:
                            raise ModelFetcherError(
                                "model_digest_mismatch",
                                f"remote Content-Length ({written + declared_body}) exceeds expected size ({expected_size})",
                            )

                    with open(part_path, write_mode) as handle:
                        if sys.platform != "win32":
                            os.fchmod(handle.fileno(), 0o600)
                        for chunk in response.iter_bytes(chunk_size=_CHUNK_BYTES):
                            if not chunk:
                                continue
                            written += len(chunk)
                            if policy.quota_bytes is not None and written > policy.quota_bytes:
                                raise ModelFetcherError(
                                    "model_quota_exceeded",
                                    f"download stream exceeded quota ({policy.quota_bytes} bytes)",
                                )
                            if written > expected_size:
                                raise ModelFetcherError(
                                    "model_digest_mismatch",
                                    f"download stream exceeded expected size ({expected_size} bytes)",
                                )
                            handle.write(chunk)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(part_path, target_path)
                    return
            except ModelFetcherError:
                raise
            except httpx.HTTPError as exc:
                safe_err = _scrub_url_credentials(str(exc))
                raise ModelFetcherError("model_fetcher_network_error", f"HTTP fetch failed: {safe_err}") from exc


class HttpsFetcher:
    """Confined HTTPS fetcher with Range resume, anti-SSRF, and manual redirect checking."""

    name: str = "https"

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        dns_resolver: DnsResolverSync | None = None,
    ) -> None:
        self._transport = transport
        self._dns_resolver = dns_resolver

    def fetch(self, spec: FetchArtifactSpec, staging_dir: Path, policy: FetchPolicy) -> None:
        assert_fetcher_allowed(self.name, policy)
        source_trimmed = spec.source.strip()
        source_origin = (
            _url_origin(urllib.parse.urlsplit(source_trimmed))
            if source_trimmed.lower().startswith("https://")
            else None
        )
        for fspec in spec.files:
            if fspec.url:
                file_url = fspec.url
            elif len(spec.files) == 1:
                file_url = spec.source
            else:
                base = spec.source if spec.source.endswith("/") else f"{spec.source}/"
                file_url = urllib.parse.urljoin(base, fspec.rel_path)
            headers: dict[str, str] = {"User-Agent": "csk-model-fetcher/1"}
            if spec.auth_token:
                file_origin = _url_origin(urllib.parse.urlsplit(file_url))
                if source_origin is None or file_origin == source_origin:
                    headers["Authorization"] = f"Bearer {spec.auth_token}"
            target = _prepare_staged_target(staging_dir, fspec.rel_path)
            _stream_http_file(
                initial_url=file_url,
                target_path=target,
                expected_size=fspec.expected_size,
                policy=policy,
                initial_headers=headers,
                transport=self._transport,
                dns_resolver=self._dns_resolver,
                strip_auth_on_cross_origin=True,
            )


class HuggingFaceFetcher:
    """Confined HuggingFace fetcher requiring pinned 40-hex commit SHAs and cross-origin Bearer stripping."""

    name: str = "huggingface"

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        dns_resolver: DnsResolverSync | None = None,
    ) -> None:
        self._transport = transport
        self._dns_resolver = dns_resolver

    @staticmethod
    def _validate_hf_url_structure(raw_url: str, parsed: urllib.parse.SplitResult) -> None:
        safe_url = _scrub_url_credentials(raw_url)
        if "\\" in raw_url or "\\" in parsed.path:
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"backslash forbidden in HuggingFace URL: {safe_url!r}",
            )
        if "?" in raw_url or parsed.query:
            raise ModelFetcherError(
                "model_manifest_invalid",
                f"query string forbidden in HuggingFace URL: {safe_url!r}",
            )
        if "#" in raw_url or parsed.fragment:
            raise ModelFetcherError(
                "model_manifest_invalid",
                f"fragment forbidden in HuggingFace URL: {safe_url!r}",
            )
        low_path = parsed.path.lower()
        if any(tok in low_path for tok in ("%2e", "%2f", "%5c", "%00")):
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"encoded path traversal forbidden in HuggingFace URL: {safe_url!r}",
            )
        if not parsed.path.startswith("/"):
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"malformed HuggingFace URL path: {safe_url!r}",
            )
        segments = parsed.path[1:].split("/")
        if any(seg in {"", ".", ".."} for seg in segments):
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"dot or empty segment forbidden in HuggingFace URL path: {safe_url!r}",
            )

    @staticmethod
    def _validate_hf_subpath(raw_subpath: str) -> str:
        validate_rel_posix_path(raw_subpath, code="model_staging_unsafe")
        unquoted = urllib.parse.unquote(raw_subpath)
        validate_rel_posix_path(unquoted, code="model_staging_unsafe")
        return raw_subpath

    @staticmethod
    def _expected_source_origin(spec: FetchArtifactSpec) -> tuple[str, str, int]:
        source = spec.source.strip()
        if source.lower().startswith("https://"):
            return _url_origin(urllib.parse.urlsplit(source))
        return ("https", "huggingface.co", 443)

    @classmethod
    def resolve_pinned_file_url(cls, spec: FetchArtifactSpec, fspec: FetchFileSpec) -> str:
        """Resolve a pinned ``https://huggingface.co/.../resolve/<40-hex>/...`` URL."""
        source = spec.source.strip()
        revision = spec.revision.strip() if isinstance(spec.revision, str) and spec.revision.strip() else None

        if fspec.url:
            raw_furl = fspec.url.strip()
            parsed = urllib.parse.urlsplit(raw_furl)
            cls._validate_hf_url_structure(raw_furl, parsed)
            m = _HF_RESOLVE_PATH_RE.match(parsed.path)
            if not m:
                raise ModelFetcherError(
                    "model_fetcher_commit_required",
                    f"HuggingFace URL must use pinned /resolve/<40-hex-commit>/... path: {_scrub_url_credentials(fspec.url)!r}",
                )
            repo_slug, url_rev, url_rel = m.group(1), m.group(2), m.group(3)
            validate_rel_posix_path(repo_slug, code="model_staging_unsafe")
            if not _COMMIT40_RE.fullmatch(url_rev):
                raise ModelFetcherError(
                    "model_fetcher_commit_required",
                    f"HuggingFace revision must be a pinned 40-hex commit SHA (got {url_rev!r})",
                )
            if revision is not None and revision.lower() != url_rev.lower():
                raise ModelFetcherError(
                    "model_fetcher_commit_required",
                    f"HuggingFace URL commit {url_rev!r} disagrees with spec revision {revision!r}",
                )
            cls._validate_hf_subpath(url_rel)
            return raw_furl

        if source.lower().startswith("https://"):
            parsed = urllib.parse.urlsplit(source)
            cls._validate_hf_url_structure(source, parsed)
            m = _HF_RESOLVE_PATH_RE.match(parsed.path)
            if m:
                repo_slug, url_rev, url_rel = m.group(1), m.group(2), m.group(3)
                validate_rel_posix_path(repo_slug, code="model_staging_unsafe")
                if not _COMMIT40_RE.fullmatch(url_rev):
                    raise ModelFetcherError(
                        "model_fetcher_commit_required",
                        f"HuggingFace revision must be a pinned 40-hex commit SHA (refused mutable ref {url_rev!r})",
                    )
                if revision is not None and revision.lower() != url_rev.lower():
                    raise ModelFetcherError(
                        "model_fetcher_commit_required",
                        f"HuggingFace URL commit {url_rev!r} disagrees with spec revision {revision!r}",
                    )
                cls._validate_hf_subpath(url_rel)
                if len(spec.files) == 1 and fspec.hf_filename is None:
                    return source
                hf_path = cls._validate_hf_subpath(fspec.hf_filename or fspec.rel_path)
                origin = f"{parsed.scheme}://{parsed.netloc}"
                return f"{origin}/{repo_slug}/resolve/{url_rev}/{hf_path}"
            # Repo root URL e.g. https://huggingface.co/org/model
            repo_parts = [p for p in parsed.path.split("/") if p]
            if len(repo_parts) != 2:
                raise ModelFetcherError(
                    "model_fetcher_commit_required",
                    f"cannot determine HuggingFace repo/commit from {_scrub_url_credentials(source)!r}",
                )
            validate_rel_posix_path(f"{repo_parts[0]}/{repo_parts[1]}", code="model_staging_unsafe")
            if revision is None or not _COMMIT40_RE.fullmatch(revision):
                raise ModelFetcherError(
                    "model_fetcher_commit_required",
                    f"HuggingFace fetch requires a pinned 40-hex commit SHA (got {revision!r})",
                )
            hf_path = cls._validate_hf_subpath(fspec.hf_filename or fspec.rel_path)
            return f"{parsed.scheme}://{parsed.netloc}/{repo_parts[0]}/{repo_parts[1]}/resolve/{revision}/{hf_path}"

        # Repo slug or hf://org/model
        raw_repo_source = spec.hf_repo if spec.hf_repo else source
        scrubbed_repo_source = _scrub_url_credentials(raw_repo_source)
        safe_repo = (
            scrubbed_repo_source[len("hf://") :]
            if scrubbed_repo_source.lower().startswith("hf://")
            else scrubbed_repo_source
        )
        repo = (
            spec.hf_repo
            if spec.hf_repo
            else (source[len("hf://") :] if source.lower().startswith("hf://") else source)
        )
        if "@" in repo or any(ch in repo for ch in ("?", "#", "\\")) or any(
            tok in repo.lower() for tok in ("%2e", "%2f", "%5c", "%00")
        ):
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"unsafe HuggingFace repository identifier: {safe_repo!r}",
            )
        repo_clean = repo.strip("/")
        if len(repo_clean.split("/")) != 2 or _has_control_chars(repo_clean):
            raise ModelFetcherError(
                "model_manifest_invalid",
                f"invalid HuggingFace repository identifier: {safe_repo!r}",
            )
        validate_rel_posix_path(repo_clean, code="model_staging_unsafe")
        if revision is None or not _COMMIT40_RE.fullmatch(revision):
            raise ModelFetcherError(
                "model_fetcher_commit_required",
                f"HuggingFace fetch requires a pinned 40-hex commit SHA (got {revision!r})",
            )
        hf_path = cls._validate_hf_subpath(fspec.hf_filename or fspec.rel_path)
        return f"https://huggingface.co/{repo_clean}/resolve/{revision}/{hf_path}"

    def fetch(self, spec: FetchArtifactSpec, staging_dir: Path, policy: FetchPolicy) -> None:
        assert_fetcher_allowed(self.name, policy)
        source_origin = self._expected_source_origin(spec)
        for fspec in spec.files:
            url = self.resolve_pinned_file_url(spec, fspec)
            file_origin = _url_origin(urllib.parse.urlsplit(url))
            headers: dict[str, str] = {"User-Agent": "csk-model-fetcher/1"}
            if spec.auth_token and file_origin == source_origin:
                headers["Authorization"] = f"Bearer {spec.auth_token}"
            target = _prepare_staged_target(staging_dir, fspec.rel_path)
            _stream_http_file(
                initial_url=url,
                target_path=target,
                expected_size=fspec.expected_size,
                policy=policy,
                initial_headers=headers,
                transport=self._transport,
                dns_resolver=self._dns_resolver,
                strip_auth_on_cross_origin=True,
            )


class LocalFileFetcher:
    """Confined local-file fetcher restricted strictly to ``local_file_allowed_roots[]``."""

    name: str = "local_file"

    @staticmethod
    def _expand_lexical_path(candidate: Path | str, *, require_absolute: bool = False) -> Path:
        raw_str = str(candidate)
        if not raw_str or "\x00" in raw_str or _has_control_chars(raw_str):
            raise ModelFetcherError("model_staging_unsafe", f"invalid local model path: {candidate!r}")
        if ".." in raw_str.replace("\\", "/").split("/"):
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"parent traversal '..' forbidden in local model path: {candidate!r}",
            )
        expanded = Path(raw_str).expanduser()
        if ".." in expanded.parts or ".." in str(expanded).replace("\\", "/").split("/"):
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"parent traversal '..' forbidden in local model path: {candidate!r}",
            )
        if require_absolute and not expanded.is_absolute():
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"local_file_allowed_roots entry must be an absolute path: {candidate!r}",
            )
        return expanded if expanded.is_absolute() else (Path.cwd() / expanded)

    @staticmethod
    def _is_filesystem_root(raw_root: str, expanded: Path) -> bool:
        return expanded == expanded.parent or config.is_bare_filesystem_root(raw_root)

    @classmethod
    def _verify_allowed_root_ancestors(
        cls,
        root_path: Path,
        *,
        allow_missing: bool,
    ) -> tuple[Path | None, os.stat_result | None]:
        """Walk ``root_path`` ancestors refusing bare roots, non-root intermediate symlinks, and reparse points."""
        if cls._is_filesystem_root(os.fspath(root_path), root_path):
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                f"filesystem or drive root is forbidden in local_file_allowed_roots: {root_path}",
            )
        if not root_path.is_absolute():
            raise ModelFetcherError(
                "model_staging_unsafe",
                f"local_file_allowed_roots entry must be an absolute path: {root_path}",
            )

        if os.name == "posix":
            raw_root = os.fspath(root_path)
            if not raw_root.startswith("/"):
                raise ModelFetcherError(
                    "model_staging_unsafe",
                    f"local_file_allowed_roots entry must be an absolute path: {root_path}",
                )
            cur = Path("/")
            remaining = [part for part in raw_root.split("/") if part and part != "."]
            if not remaining:
                raise ModelFetcherError(
                    "model_fetcher_disallowed",
                    f"filesystem or drive root is forbidden in local_file_allowed_roots: {root_path}",
                )
            hops = 0
            last_info: os.stat_result | None = None
            while remaining:
                part = remaining.pop(0)
                if not part or part == ".":
                    continue
                if part == "..":
                    cur = cur.parent
                    continue
                cand = cur / part
                is_leaf = not any(p not in {"", "."} for p in remaining)
                try:
                    info = cand.lstat()
                except FileNotFoundError as exc:
                    if allow_missing:
                        return None, None
                    raise ModelFetcherError(
                        "model_fetcher_io_error",
                        f"local allowed root not found: {root_path}",
                    ) from exc
                except OSError as exc:
                    raise ModelFetcherError(
                        "model_fetcher_io_error",
                        f"cannot inspect local allowed root {cand}: {exc}",
                    ) from exc
                if bool(getattr(info, "st_reparse_tag", 0)):
                    raise ModelFetcherError(
                        "model_staging_unsafe",
                        f"reparse point refused in local_file_allowed_roots: {cand}",
                    )
                if stat.S_ISLNK(info.st_mode):
                    if is_leaf:
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"symlink refused for local_file_allowed_roots entry: {cand}",
                        )
                    if getattr(info, "st_uid", None) != 0:
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"non-root symlink refused in local_file_allowed_roots ancestor: {cand}",
                        )
                    hops += 1
                    if hops > 40:
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"too many symlink hops inspecting local_file_allowed_roots: {root_path}",
                        )
                    try:
                        target = os.readlink(cand)
                    except OSError as exc:
                        raise ModelFetcherError(
                            "model_fetcher_io_error",
                            f"cannot read ancestor symlink {cand}: {exc}",
                        ) from exc
                    target_parts = [p for p in target.split("/") if p]
                    if target.startswith("/"):
                        cur = Path("/")
                    remaining = target_parts + remaining
                    continue
                if not stat.S_ISDIR(info.st_mode):
                    raise ModelFetcherError(
                        "model_staging_unsafe",
                        f"non-directory refused in local_file_allowed_roots: {cand}",
                    )
                cur = cand
                last_info = info
            if cur == cur.parent:
                raise ModelFetcherError(
                    "model_fetcher_disallowed",
                    f"filesystem or drive root is forbidden in local_file_allowed_roots: {root_path}",
                )
            return cur, last_info

        chain = [anc for anc in reversed(root_path.parents) if anc != anc.parent] + [root_path]
        last_info_win: os.stat_result | None = None
        for anc in chain:
            try:
                info_win = anc.lstat()
            except FileNotFoundError as exc:
                if allow_missing:
                    return None, None
                raise ModelFetcherError(
                    "model_fetcher_io_error",
                    f"local allowed root not found: {root_path}",
                ) from exc
            except OSError as exc:
                raise ModelFetcherError(
                    "model_fetcher_io_error",
                    f"cannot inspect local allowed root {anc}: {exc}",
                ) from exc
            if stat.S_ISLNK(info_win.st_mode) or bool(getattr(info_win, "st_reparse_tag", 0)):
                raise ModelFetcherError(
                    "model_staging_unsafe",
                    f"symlink or reparse point refused in local_file_allowed_roots: {anc}",
                )
            if not stat.S_ISDIR(info_win.st_mode):
                raise ModelFetcherError(
                    "model_staging_unsafe",
                    f"non-directory refused in local_file_allowed_roots: {anc}",
                )
            last_info_win = info_win
        return root_path, last_info_win

    @classmethod
    def _match_allowed_root(
        cls,
        candidate: Path | str,
        allowed_roots: Sequence[str],
    ) -> tuple[Path, tuple[str, ...]]:
        if not allowed_roots:
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                "local_file fetcher requires network.local_file_allowed_roots to be configured",
            )
        cand_abs = cls._expand_lexical_path(candidate)

        # Inspect EVERY configured allowed root (rejecting bare roots, non-root intermediate
        # symlinks, symlinked leaves, and reparse points) BEFORE matching.
        checked_roots: list[tuple[Path, Path | None]] = []
        for raw_root in allowed_roots:
            if not isinstance(raw_root, str) or not raw_root.strip():
                raise ModelFetcherError(
                    "model_fetcher_disallowed",
                    f"invalid empty local_file_allowed_roots entry: {raw_root!r}",
                )
            if config.is_bare_filesystem_root(raw_root):
                raise ModelFetcherError(
                    "model_fetcher_disallowed",
                    f"filesystem or drive root is forbidden in local_file_allowed_roots: {raw_root!r}",
                )
            root_expanded = cls._expand_lexical_path(raw_root, require_absolute=True)
            if cls._is_filesystem_root(raw_root, root_expanded):
                raise ModelFetcherError(
                    "model_fetcher_disallowed",
                    f"filesystem or drive root is forbidden in local_file_allowed_roots: {raw_root!r}",
                )
            verified_root, _ = cls._verify_allowed_root_ancestors(root_expanded, allow_missing=True)
            checked_roots.append((root_expanded, verified_root))

        for root_expanded, verified_root in checked_roots:
            rel: Path | None = None
            matched_root: Path | None = None
            try:
                rel = cand_abs.relative_to(root_expanded)
                matched_root = root_expanded
            except ValueError:
                if verified_root is not None and verified_root != root_expanded:
                    try:
                        rel = cand_abs.relative_to(verified_root)
                        matched_root = verified_root
                    except ValueError:
                        rel = None
            if rel is None or matched_root is None:
                continue
            parts = tuple(p for p in rel.parts if p and p != ".")
            if any(p == ".." for p in parts):
                raise ModelFetcherError(
                    "model_staging_unsafe",
                    f"parent traversal '..' forbidden under local_file_allowed_roots: {candidate!r}",
                )
            return matched_root, parts

        raise ModelFetcherError(
            "model_fetcher_disallowed",
            f"local model path {candidate} is outside network.local_file_allowed_roots",
        )

    @classmethod
    def _find_allowed_root(cls, candidate: Path, allowed_roots: Sequence[str]) -> Path:
        root_path, parts = cls._match_allowed_root(candidate, allowed_roots)
        cur = root_path
        for part in parts:
            cur = cur / part
            try:
                info = cur.lstat()
            except FileNotFoundError as exc:
                raise ModelFetcherError("model_fetcher_io_error", f"local model file not found: {cur}") from exc
            except OSError as exc:
                raise ModelFetcherError("model_fetcher_io_error", f"cannot inspect local file {cur}: {exc}") from exc
            if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0)):
                raise ModelFetcherError(
                    "model_staging_unsafe",
                    f"symlink refused inside local_file_allowed_roots: {cur}",
                )
        return root_path

    @staticmethod
    def _open_under_dir_fd_posix(
        base_fd: int,
        rel_parts: Sequence[str],
        *,
        display_path: Path,
        allow_dir: bool = False,
        close_base_fd: bool = False,
    ) -> tuple[int, os.stat_result]:
        """Walk ``rel_parts`` from ``base_fd`` using ``dir_fd + O_NOFOLLOW | O_DIRECTORY``."""
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
        leaf_flags = (
            os.O_RDONLY
            | nofollow_flag
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )

        cur_fd = base_fd
        owns_cur_fd = close_base_fd
        try:
            if not rel_parts:
                st = os.fstat(cur_fd)
                if not stat.S_ISDIR(st.st_mode) or not allow_dir:
                    raise ModelFetcherError("model_staging_unsafe", f"non-regular file refused: {display_path}")
                if not owns_cur_fd:
                    dup_fd = os.dup(cur_fd)
                    return dup_fd, st
                owns_cur_fd = False
                return cur_fd, st

            for part in rel_parts[:-1]:
                if part in {"", ".", ".."} or "/" in part or "\\" in part:
                    raise ModelFetcherError("model_staging_unsafe", f"invalid path segment {part!r}: {display_path}")
                try:
                    next_fd = os.open(part, dir_flags | nofollow_flag, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ENOENT:
                        raise ModelFetcherError("model_fetcher_io_error", f"local model file not found: {display_path}") from exc
                    if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"symlink or non-directory refused inside local_file_allowed_roots: {display_path}",
                        ) from exc
                    raise ModelFetcherError("model_fetcher_io_error", f"cannot traverse local path {display_path}: {exc}") from exc
                if owns_cur_fd:
                    os.close(cur_fd)
                cur_fd = next_fd
                owns_cur_fd = True

            leaf = rel_parts[-1]
            if leaf in {"", ".", ".."} or "/" in leaf or "\\" in leaf:
                raise ModelFetcherError("model_staging_unsafe", f"invalid path segment {leaf!r}: {display_path}")
            try:
                leaf_fd = os.open(leaf, leaf_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    raise ModelFetcherError("model_fetcher_io_error", f"local model file not found: {display_path}") from exc
                if exc.errno == errno.ELOOP:
                    raise ModelFetcherError(
                        "model_staging_unsafe",
                        f"symlink refused inside local_file_allowed_roots: {display_path}",
                    ) from exc
                raise ModelFetcherError("model_fetcher_io_error", f"cannot open local file {display_path}: {exc}") from exc

            try:
                st = os.fstat(leaf_fd)
                if stat.S_ISREG(st.st_mode):
                    if st.st_nlink != 1:
                        raise ModelFetcherError(
                            "model_staging_unsafe",
                            f"hardlinked local file refused (st_nlink={st.st_nlink}): {display_path}",
                        )
                    return leaf_fd, st
                if allow_dir and stat.S_ISDIR(st.st_mode):
                    return leaf_fd, st
                raise ModelFetcherError("model_staging_unsafe", f"non-regular local file refused: {display_path}")
            except BaseException:
                os.close(leaf_fd)
                raise
        finally:
            if owns_cur_fd:
                os.close(cur_fd)

    @classmethod
    def open_confined_path(
        cls,
        candidate: Path | str,
        allowed_roots: Sequence[str],
        *,
        allow_dir: bool = False,
    ) -> tuple[int, os.stat_result, Path]:
        """Open a confined local path via ``dir_fd + O_NOFOLLOW`` (POSIX) or guarded ``lstat`` (Windows)."""
        root_path, parts = cls._match_allowed_root(candidate, allowed_roots)
        verified_root, verified_info = cls._verify_allowed_root_ancestors(root_path, allow_missing=False)
        assert verified_root is not None
        display_path = verified_root.joinpath(*parts) if parts else verified_root

        if os.name == "posix" and os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY"):
            root_flags = (
                os.O_RDONLY
                | os.O_DIRECTORY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                root_fd = os.open(verified_root, root_flags)
            except FileNotFoundError as exc:
                raise ModelFetcherError("model_fetcher_io_error", f"local allowed root not found: {verified_root}") from exc
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                    raise ModelFetcherError(
                        "model_staging_unsafe",
                        f"symlink or non-directory refused for local allowed root: {verified_root}",
                    ) from exc
                raise ModelFetcherError("model_fetcher_io_error", f"cannot open local allowed root {verified_root}: {exc}") from exc
            if (
                verified_info is not None
                and hasattr(verified_info, "st_ino")
                and hasattr(verified_info, "st_dev")
            ):
                opened_info = os.fstat(root_fd)
                if not os.path.samestat(opened_info, verified_info):
                    os.close(root_fd)
                    raise ModelFetcherError(
                        "model_staging_unsafe",
                        f"local allowed root changed during ancestor verification: {verified_root}",
                    )
            fd, st = cls._open_under_dir_fd_posix(
                root_fd,
                parts,
                display_path=display_path,
                allow_dir=allow_dir,
                close_base_fd=True,
            )
            return fd, st, display_path

        # Cross-platform Windows fallback (no dir_fd / O_DIRECTORY): ancestors + leaf already verified above.
        cur = verified_root
        for idx, part in enumerate(parts):
            cur = cur / part
            try:
                info = cur.lstat()
            except FileNotFoundError as exc:
                raise ModelFetcherError("model_fetcher_io_error", f"local model file not found: {cur}") from exc
            except OSError as exc:
                raise ModelFetcherError("model_fetcher_io_error", f"cannot inspect local file {cur}: {exc}") from exc
            if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0)):
                raise ModelFetcherError("model_staging_unsafe", f"symlink refused inside local_file_allowed_roots: {cur}")
            if idx < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise ModelFetcherError("model_staging_unsafe", f"non-directory parent refused: {cur}")

        try:
            leaf_info = display_path.lstat()
        except FileNotFoundError as exc:
            raise ModelFetcherError("model_fetcher_io_error", f"local model file not found: {display_path}") from exc
        except OSError as exc:
            raise ModelFetcherError("model_fetcher_io_error", f"cannot inspect local file {display_path}: {exc}") from exc
        if stat.S_ISLNK(leaf_info.st_mode) or bool(getattr(leaf_info, "st_reparse_tag", 0)):
            raise ModelFetcherError("model_staging_unsafe", f"symlink refused inside local_file_allowed_roots: {display_path}")
        if allow_dir and stat.S_ISDIR(leaf_info.st_mode):
            return -1, leaf_info, display_path
        fd, st = _open_readonly_nofollow(display_path, error_code="model_staging_unsafe")
        try:
            if not stat.S_ISREG(st.st_mode):
                raise ModelFetcherError("model_staging_unsafe", f"non-regular local file refused: {display_path}")
            if st.st_nlink != 1:
                raise ModelFetcherError(
                    "model_staging_unsafe",
                    f"hardlinked local file refused (st_nlink={st.st_nlink}): {display_path}",
                )
            return fd, st, display_path
        except BaseException:
            os.close(fd)
            raise

    @staticmethod
    def _copy_fd_to_staged(
        fd: int,
        st: os.stat_result,
        *,
        display_path: Path,
        fspec: FetchFileSpec,
        staging_dir: Path,
        policy: FetchPolicy,
        cumulative_copied: int,
    ) -> int:
        if st.st_size > fspec.expected_size:
            raise ModelFetcherError(
                "model_digest_mismatch",
                f"local source {display_path} size ({st.st_size}) exceeds expected size ({fspec.expected_size})",
            )
        target = _prepare_staged_target(staging_dir, fspec.rel_path)
        copied = 0
        total_copied = cumulative_copied
        with open(target, "wb") as out:
            if sys.platform != "win32":
                os.fchmod(out.fileno(), 0o600)
            while True:
                chunk = os.read(fd, _CHUNK_BYTES)
                if not chunk:
                    break
                copied += len(chunk)
                total_copied += len(chunk)
                if policy.quota_bytes is not None and total_copied > policy.quota_bytes:
                    raise ModelFetcherError(
                        "model_quota_exceeded",
                        f"local copy exceeded quota ({policy.quota_bytes} bytes)",
                    )
                if copied > fspec.expected_size:
                    raise ModelFetcherError(
                        "model_digest_mismatch",
                        f"local source {display_path} grew beyond expected size ({fspec.expected_size})",
                    )
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        return total_copied

    def fetch(self, spec: FetchArtifactSpec, staging_dir: Path, policy: FetchPolicy) -> None:
        assert_fetcher_allowed(self.name, policy)
        src_fd, src_st, src_display = self.open_confined_path(
            spec.source,
            policy.local_file_allowed_roots,
            allow_dir=True,
        )
        try:
            if stat.S_ISREG(src_st.st_mode):
                if len(spec.files) != 1:
                    raise ModelFetcherError(
                        "model_manifest_invalid",
                        "multi-file bundle requires a local source directory, got a single file",
                    )
                self._copy_fd_to_staged(
                    src_fd,
                    src_st,
                    display_path=src_display,
                    fspec=spec.files[0],
                    staging_dir=staging_dir,
                    policy=policy,
                    cumulative_copied=0,
                )
            elif stat.S_ISDIR(src_st.st_mode):
                cumulative = 0
                for fspec in spec.files:
                    rel_parts = tuple(fspec.rel_path.split("/"))
                    file_display = src_display.joinpath(*rel_parts)
                    if src_fd >= 0 and os.name == "posix" and os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY"):
                        file_fd, file_st = self._open_under_dir_fd_posix(
                            src_fd,
                            rel_parts,
                            display_path=file_display,
                            allow_dir=False,
                            close_base_fd=False,
                        )
                    else:
                        file_fd, file_st, file_display = self.open_confined_path(
                            file_display,
                            policy.local_file_allowed_roots,
                            allow_dir=False,
                        )
                    try:
                        cumulative = self._copy_fd_to_staged(
                            file_fd,
                            file_st,
                            display_path=file_display,
                            fspec=fspec,
                            staging_dir=staging_dir,
                            policy=policy,
                            cumulative_copied=cumulative,
                        )
                    finally:
                        os.close(file_fd)
            else:
                raise ModelFetcherError("model_staging_unsafe", f"unsupported local source file type: {src_display}")
        finally:
            if src_fd >= 0:
                os.close(src_fd)


# ---------------------------------------------------------------------------
# Pure-Python Strict Bencode Decoder & Confined Opt-In BitTorrent Fetcher
# ---------------------------------------------------------------------------

def _bdecode(data: bytes) -> Any:
    """Decode strict BEP 3 bencoded bytes (ascending unique dict keys, canonical ints, depth <= 64)."""
    length = len(data)

    def _parse(pos: int, depth: int) -> tuple[Any, int]:
        if depth > _MAX_BENCODE_DEPTH:
            raise ModelFetcherError(
                "model_manifest_invalid",
                f"bencode nesting depth exceeds maximum ({_MAX_BENCODE_DEPTH})",
            )
        if pos >= length:
            raise ModelFetcherError("model_manifest_invalid", "truncated bencode payload")
        token = data[pos : pos + 1]
        if token == b"i":
            end = data.find(b"e", pos + 1)
            if end < 0:
                raise ModelFetcherError("model_manifest_invalid", "unterminated bencode integer")
            raw_num = data[pos + 1 : end]
            if not _BENCODE_INT_RE.fullmatch(raw_num):
                raise ModelFetcherError("model_manifest_invalid", "non-canonical bencode integer")
            try:
                return int(raw_num.decode("ascii")), end + 1
            except ValueError as exc:
                raise ModelFetcherError("model_manifest_invalid", "bencode integer exceeds digit limit") from exc
        if token == b"l":
            if depth + 1 > _MAX_BENCODE_DEPTH:
                raise ModelFetcherError(
                    "model_manifest_invalid",
                    f"bencode nesting depth exceeds maximum ({_MAX_BENCODE_DEPTH})",
                )
            pos += 1
            items: list[Any] = []
            while pos < length and data[pos : pos + 1] != b"e":
                val, pos = _parse(pos, depth + 1)
                items.append(val)
            if pos >= length:
                raise ModelFetcherError("model_manifest_invalid", "unterminated bencode list")
            return items, pos + 1
        if token == b"d":
            if depth + 1 > _MAX_BENCODE_DEPTH:
                raise ModelFetcherError(
                    "model_manifest_invalid",
                    f"bencode nesting depth exceeds maximum ({_MAX_BENCODE_DEPTH})",
                )
            pos += 1
            mapping: dict[bytes, Any] = {}
            prev_key: bytes | None = None
            while pos < length and data[pos : pos + 1] != b"e":
                if not (b"0" <= data[pos : pos + 1] <= b"9"):
                    raise ModelFetcherError("model_manifest_invalid", "bencode dict key must be a byte string")
                key, pos = _parse(pos, depth + 1)
                if not isinstance(key, bytes):
                    raise ModelFetcherError("model_manifest_invalid", "bencode dict key must be bytes")
                if prev_key is not None:
                    if key == prev_key:
                        raise ModelFetcherError("model_manifest_invalid", "duplicate key in bencode dict")
                    if key < prev_key:
                        raise ModelFetcherError("model_manifest_invalid", "unsorted keys in bencode dict")
                prev_key = key
                val, pos = _parse(pos, depth + 1)
                mapping[key] = val
            if pos >= length:
                raise ModelFetcherError("model_manifest_invalid", "unterminated bencode dict")
            return mapping, pos + 1
        if b"0" <= token <= b"9":
            colon = data.find(b":", pos)
            if colon < 0:
                raise ModelFetcherError("model_manifest_invalid", "malformed bencode byte string")
            raw_len = data[pos:colon]
            if not _BENCODE_LEN_RE.fullmatch(raw_len):
                raise ModelFetcherError("model_manifest_invalid", "non-canonical bencode string length")
            try:
                slen = int(raw_len.decode("ascii"))
            except ValueError as exc:
                raise ModelFetcherError("model_manifest_invalid", "bencode string length exceeds digit limit") from exc
            if colon + 1 + slen > length:
                raise ModelFetcherError("model_manifest_invalid", "bencode string out of bounds")
            start = colon + 1
            return data[start : start + slen], start + slen
        raise ModelFetcherError("model_manifest_invalid", f"unexpected bencode token at offset {pos}")

    value, end_pos = _parse(0, 0)
    if end_pos != length:
        raise ModelFetcherError("model_manifest_invalid", "trailing bytes in bencode payload")
    return value


_ALLOWED_MAGNET_PARAM_BASES: frozenset[str] = frozenset({"xt", "dn", "tr", "xl", "kt"})
_FORBIDDEN_TORRENT_WEBSEED_KEYS: tuple[bytes, ...] = (b"url-list", b"httpseeds")
_FORBIDDEN_TORRENT_ROOT_KEYS: tuple[bytes, ...] = (b"url-list", b"httpseeds", b"nodes", b"piece layers")
_FORBIDDEN_TORRENT_INFO_KEYS: tuple[bytes, ...] = (b"url-list", b"httpseeds", b"nodes", b"file tree")


def _decode_torrent_utf8(raw: bytes, *, field_name: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ModelFetcherError(
            "model_manifest_invalid",
            f"torrent {field_name} is not valid UTF-8",
        ) from exc


def _extract_magnet_trackers(magnet_uri: str) -> list[str]:
    parsed = urllib.parse.urlsplit(magnet_uri)
    if parsed.scheme.lower() != "magnet":
        raise ModelFetcherError(
            "model_manifest_invalid",
            f"expected magnet: URI, got {_scrub_url_credentials(magnet_uri)!r}",
        )
    if parsed.fragment:
        raise ModelFetcherError("model_manifest_invalid", "fragment forbidden in magnet URI")
    trackers: list[str] = []
    for raw_key, raw_val in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        key_low = raw_key.strip().lower()
        base_key = key_low.split(".", 1)[0]
        if base_key in {"ws", "xs", "as"} or key_low == "x.pe":
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                f"WebSeed/exact-source/direct-peer magnet parameter {raw_key!r} is forbidden",
            )
        if base_key not in _ALLOWED_MAGNET_PARAM_BASES:
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                f"unsupported magnet parameter {raw_key!r} is forbidden",
            )
        if base_key == "xt":
            val_low = raw_val.strip().lower()
            if val_low.startswith("urn:btmh:") or not val_low.startswith("urn:btih:"):
                raise ModelFetcherError(
                    "model_fetcher_disallowed",
                    "BitTorrent v2 / non-btih magnet xt parameter is forbidden (only BEP 3 urn:btih is supported)",
                )
        if base_key == "tr":
            val = raw_val.strip()
            if not val:
                raise ModelFetcherError("model_fetcher_tracker_required", "empty magnet &tr= tracker parameter")
            if val not in trackers:
                trackers.append(val)
    return trackers


def _read_bounded_fd(fd: int, *, max_bytes: int, error_msg: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, _CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ModelFetcherError("model_manifest_invalid", error_msg)
        chunks.append(chunk)
    return b"".join(chunks)


def _validate_torrent_path_list(
    raw_parts: Any,
    *,
    field_name: str,
    root_name: str,
) -> str:
    if not isinstance(raw_parts, list) or not raw_parts:
        raise ModelFetcherError("model_manifest_invalid", f"torrent {field_name} must be a non-empty list")
    parts: list[str] = []
    for elem in raw_parts:
        if not isinstance(elem, bytes):
            raise ModelFetcherError("model_manifest_invalid", f"torrent {field_name} element must be bytes")
        parts.append(_decode_torrent_utf8(elem, field_name=field_name))
    rel_joined = "/".join(parts)
    validate_rel_posix_path(rel_joined, code="model_staging_unsafe")
    if root_name and not rel_joined.startswith(root_name + "/"):
        full_rel = f"{root_name}/{rel_joined}"
    else:
        full_rel = rel_joined
    validate_rel_posix_path(full_rel, code="model_staging_unsafe")
    return full_rel


def _parse_torrent_bytes(raw: bytes) -> tuple[list[str], list[tuple[str, int]]]:
    """Validate strict BEP 3 ``.torrent`` bytes and return ``(trackers, [(rel_path, length), ...])``."""
    doc = _bdecode(raw)
    if not isinstance(doc, dict):
        raise ModelFetcherError("model_manifest_invalid", "torrent root must be a bencode dict")

    # Strictly forbid WebSeed (url-list/httpseeds), DHT bootstrap nodes, and v2 piece layers!
    for forbidden_key in _FORBIDDEN_TORRENT_ROOT_KEYS:
        if forbidden_key in doc:
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                f"forbidden field {forbidden_key.decode('ascii')!r} in .torrent metadata",
            )

    trackers: list[str] = []
    announce = doc.get(b"announce")
    if isinstance(announce, bytes) and announce:
        trackers.append(_decode_torrent_utf8(announce, field_name="announce").strip())
    announce_list = doc.get(b"announce-list")
    if isinstance(announce_list, list):
        for tier in announce_list:
            if not isinstance(tier, list):
                continue
            for item in tier:
                if isinstance(item, bytes) and item:
                    t_str = _decode_torrent_utf8(item, field_name="announce-list").strip()
                    if t_str and t_str not in trackers:
                        trackers.append(t_str)

    info = doc.get(b"info")
    if not isinstance(info, dict):
        raise ModelFetcherError("model_manifest_invalid", "torrent metadata missing info dict")

    for forbidden_key in _FORBIDDEN_TORRENT_INFO_KEYS:
        if forbidden_key in info:
            raise ModelFetcherError(
                "model_fetcher_disallowed",
                f"forbidden field {forbidden_key.decode('ascii')!r} in .torrent info metadata",
            )
    meta_ver = info.get(b"meta version")
    if meta_ver is not None and meta_ver != 1:
        raise ModelFetcherError(
            "model_fetcher_disallowed",
            f"BitTorrent meta version {meta_ver!r} is unsupported",
        )

    raw_name = info.get(b"name")
    root_name = ""
    if raw_name is not None:
        if not isinstance(raw_name, bytes) or not raw_name:
            raise ModelFetcherError("model_manifest_invalid", "torrent info.name must be non-empty bytes")
        root_name = _decode_torrent_utf8(raw_name, field_name="info.name")
        validate_rel_posix_path(root_name, code="model_staging_unsafe")

    root_name_utf8 = ""
    if b"name.utf-8" in info:
        raw_name_utf8 = info[b"name.utf-8"]
        if not isinstance(raw_name_utf8, bytes) or not raw_name_utf8:
            raise ModelFetcherError("model_manifest_invalid", "torrent info.name.utf-8 must be non-empty bytes")
        root_name_utf8 = _decode_torrent_utf8(raw_name_utf8, field_name="info.name.utf-8")
        validate_rel_posix_path(root_name_utf8, code="model_staging_unsafe")

    file_entries: list[tuple[str, int]] = []
    if b"files" in info:
        raw_files = info.get(b"files")
        if not isinstance(raw_files, list) or not raw_files:
            raise ModelFetcherError("model_manifest_invalid", "torrent info.files must be a non-empty list")
        for entry in raw_files:
            if not isinstance(entry, dict):
                raise ModelFetcherError("model_manifest_invalid", "torrent info.files entries must be dicts")
            attr = entry.get(b"attr")
            if isinstance(attr, bytes) and b"l" in attr:
                raise ModelFetcherError("model_staging_unsafe", "symlink entry refused in torrent info.files")
            declared_len = _validate_nonneg_int(
                entry.get(b"length"),
                field_name="info.files[].length",
                code="model_manifest_invalid",
            )
            full_rel = _validate_torrent_path_list(
                entry.get(b"path"),
                field_name="info.files[].path",
                root_name=root_name,
            )
            if root_name_utf8:
                _validate_torrent_path_list(
                    entry.get(b"path"),
                    field_name="info.files[].path",
                    root_name=root_name_utf8,
                )
            if b"path.utf-8" in entry:
                _validate_torrent_path_list(
                    entry.get(b"path.utf-8"),
                    field_name="info.files[].path.utf-8",
                    root_name=(root_name_utf8 or root_name),
                )
            file_entries.append((full_rel, declared_len))
    else:
        if not root_name:
            raise ModelFetcherError("model_manifest_invalid", "single-file torrent missing info.name")
        declared_len = _validate_nonneg_int(
            info.get(b"length"),
            field_name="info.length",
            code="model_manifest_invalid",
        )
        file_entries.append((root_name, declared_len))

    return trackers, file_entries


def _parse_torrent_file(torrent_path: Path) -> tuple[list[str], list[str]]:
    """Return ``(trackers, file_rel_paths)`` from a ``.torrent`` file opened with ``O_NOFOLLOW``."""
    fd, st = _open_readonly_nofollow(torrent_path, error_code="model_staging_unsafe")
    try:
        if st.st_size > MAX_TORRENT_META_BYTES:
            raise ModelFetcherError("model_manifest_invalid", "torrent metadata exceeds 16 MiB limit")
        raw = _read_bounded_fd(
            fd,
            max_bytes=MAX_TORRENT_META_BYTES,
            error_msg="torrent metadata exceeds 16 MiB limit",
        )
    finally:
        os.close(fd)
    trackers, file_entries = _parse_torrent_bytes(raw)
    return trackers, [rel for rel, _sz in file_entries]


def _pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _scrubbed_aria2c_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in ("PATH", "LANG", "LC_ALL", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "WINDIR"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    return env


def _measure_dir_bytes_safe(root: Path) -> int:
    """Recursively measure total regular-file bytes under ``root`` without following symlinks."""
    if not os.path.lexists(root):
        return 0
    total = 0
    stack: list[Path] = [root]
    while stack:
        cur = stack.pop()
        try:
            entries = list(os.scandir(cur))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(Path(entry.path))
                elif stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                continue
    return total


def _kill_process_tree(proc: subprocess.Popen[Any]) -> None:
    """Terminate an active child subprocess (and its POSIX process group) fail-closed."""
    try:
        if sys.platform != "win32":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                proc.kill()
        else:
            proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5.0)
    except (OSError, subprocess.TimeoutExpired):
        pass


def build_aria2c_argv(
    *,
    aria2c_bin: str,
    staging_dir: Path,
    source_arg: str,
    ephemeral_port: int,
    select_file: str,
    ca_bundle_path: str | None = None,
) -> list[str]:
    """Build fixed hardened ``aria2c`` argv (zero ``shell=True``, DHT/PEX/LPD/RPC/netrc/metalink disabled)."""
    if not source_arg or source_arg.startswith("-") or _has_control_chars(source_arg):
        raise ModelFetcherError(
            "model_manifest_invalid",
            f"unsafe BitTorrent source argument: {_scrub_url_credentials(source_arg)!r}",
        )
    if not select_file or not re.fullmatch(r"[0-9]+(?:,[0-9]+)*", select_file):
        raise ModelFetcherError("model_manifest_invalid", f"invalid --select-file indices: {select_file!r}")
    if not (1 <= ephemeral_port <= 65535):
        raise ModelFetcherError("model_manifest_invalid", f"invalid ephemeral listen port: {ephemeral_port}")

    argv = [
        aria2c_bin,
        "--no-conf",
        "--no-netrc=true",
        "--seed-time=0",
        "--enable-dht=false",
        "--enable-dht6=false",
        "--enable-peer-exchange=false",
        "--bt-enable-lpd=false",
        "--enable-rpc=false",
        "--bt-save-metadata=false",
        "--allow-overwrite=false",
        "--auto-file-renaming=false",
        "--follow-torrent=mem",
        "--follow-metalink=false",
        f"--listen-port={ephemeral_port}",
        "--dir",
        str(staging_dir),
        f"--select-file={select_file}",
    ]
    if ca_bundle_path:
        argv.append(f"--ca-certificate={ca_bundle_path}")
    argv.append("--")
    argv.append(source_arg)
    return argv


class BitTorrentFetcher:
    """Opt-in confined ``aria2c`` BitTorrent fetcher.

    Strictly refused under ``sensitive_egress=True`` or unless ``"bittorrent"``
    is explicitly listed in ``allowed_model_fetchers``. Requires explicit
    ``https://`` trackers validated against ``allowed_model_hosts`` + anti-SSRF
    BEFORE spawning ``aria2c`` with DHT/PEX/LPD/RPC/netrc/metalink disabled.
    Confines local ``.torrent`` paths to ``local_file_allowed_roots[]`` and
    monitors staging disk usage during download, killing ``aria2c`` and wiping
    staging immediately if ``quota_bytes`` is exceeded.
    """

    name: str = "bittorrent"

    def __init__(
        self,
        *,
        aria2c_bin: str | None = None,
        dns_resolver: DnsResolverSync | None = None,
        runner: SubprocessRunner | None = None,
        which_fn: WhichFn | None = None,
        port_picker: PortPicker | None = None,
    ) -> None:
        self._aria2c_bin = aria2c_bin
        self._dns_resolver = dns_resolver
        self._runner = runner
        self._which_fn = which_fn or shutil.which
        self._port_picker = port_picker or _pick_ephemeral_port

    def _run_monitored_popen(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        *,
        staging_dir: Path,
        policy: FetchPolicy,
    ) -> None:
        try:
            proc = subprocess.Popen(
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                env=dict(env),
                start_new_session=(os.name == "posix"),
            )
        except OSError as exc:
            raise ModelFetcherError("model_fetcher_unavailable", f"failed to spawn aria2c: {exc}") from exc

        deadline = time.monotonic() + float(policy.timeout_seconds)
        try:
            while proc.poll() is None:
                if policy.quota_bytes is not None:
                    staged_bytes = _measure_dir_bytes_safe(staging_dir)
                    if staged_bytes > policy.quota_bytes:
                        _kill_process_tree(proc)
                        _rmtree_safe(staging_dir)
                        raise ModelFetcherError(
                            "model_quota_exceeded",
                            f"aria2c staging data ({staged_bytes} bytes) exceeded quota ({policy.quota_bytes} bytes)",
                        )
                if time.monotonic() >= deadline:
                    _kill_process_tree(proc)
                    _rmtree_safe(staging_dir)
                    raise ModelFetcherError("model_fetcher_network_error", "aria2c timed out")
                time.sleep(_ARIA2C_QUOTA_POLL_INTERVAL)

            if policy.quota_bytes is not None:
                staged_bytes = _measure_dir_bytes_safe(staging_dir)
                if staged_bytes > policy.quota_bytes:
                    _rmtree_safe(staging_dir)
                    raise ModelFetcherError(
                        "model_quota_exceeded",
                        f"aria2c staging data ({staged_bytes} bytes) exceeded quota ({policy.quota_bytes} bytes)",
                    )
            if proc.returncode != 0:
                raise ModelFetcherError(
                    "model_fetcher_network_error",
                    f"aria2c exited with status {proc.returncode}",
                )
        except BaseException:
            if proc.poll() is None:
                _kill_process_tree(proc)
            raise

    def _validate_and_prepare(
        self,
        spec: FetchArtifactSpec,
        staging_dir: Path,
        policy: FetchPolicy,
    ) -> tuple[list[str], Path | None]:
        # 1. Policy admission FIRST (0 subprocesses spawned, 0 sockets bound!).
        assert_fetcher_allowed(self.name, policy)

        # 2. Extract trackers, validate .torrent metadata, and compute --select-file indices.
        is_magnet = spec.source.lower().startswith("magnet:")
        embedded_trackers: list[str] = []
        source_arg: str
        select_indices: list[int] = []
        temp_meta_dir: Path | None = None

        try:
            if is_magnet:
                source_arg = spec.source
                embedded_trackers = _extract_magnet_trackers(spec.source)
                if not embedded_trackers:
                    raise ModelFetcherError(
                        "model_fetcher_tracker_required",
                        "magnet URI must include at least one explicit https:// &tr= tracker (trackerless magnets are refused)",
                    )
                if len(spec.files) == 1:
                    select_indices = [spec.files[0].torrent_file_index or 1]
                else:
                    if not all(f.torrent_file_index is not None for f in spec.files):
                        raise ModelFetcherError(
                            "model_manifest_invalid",
                            "multi-file magnet requires explicit torrent_file_index on every file or a .torrent file",
                        )
                    select_indices = sorted(int(f.torrent_file_index) for f in spec.files if f.torrent_file_index is not None)
            else:
                t_path = Path(spec.torrent_path or spec.source)
                # Confine local .torrent path to local_file_allowed_roots[] and open TOCTOU-free!
                LocalFileFetcher._find_allowed_root(t_path, policy.local_file_allowed_roots)
                t_fd, t_st, _t_display = LocalFileFetcher.open_confined_path(
                    t_path,
                    policy.local_file_allowed_roots,
                    allow_dir=False,
                )
                try:
                    if t_st.st_size > MAX_TORRENT_META_BYTES:
                        raise ModelFetcherError("model_manifest_invalid", "torrent metadata exceeds 16 MiB limit")
                    raw_torrent = _read_bounded_fd(
                        t_fd,
                        max_bytes=MAX_TORRENT_META_BYTES,
                        error_msg="torrent metadata exceeds 16 MiB limit",
                    )
                finally:
                    os.close(t_fd)

                embedded_trackers, torrent_entries = _parse_torrent_bytes(raw_torrent)
                if not embedded_trackers:
                    raise ModelFetcherError(
                        "model_fetcher_tracker_required",
                        ".torrent metadata must include at least one explicit https:// announce tracker",
                    )

                torrent_files = [rel for rel, _sz in torrent_entries]
                matched_pairs: list[tuple[int, FetchFileSpec]] = []
                if all(f.torrent_file_index is not None for f in spec.files):
                    for fspec in spec.files:
                        assert fspec.torrent_file_index is not None
                        idx = int(fspec.torrent_file_index)
                        if not (1 <= idx <= len(torrent_entries)):
                            raise ModelFetcherError(
                                "model_manifest_invalid",
                                f"torrent_file_index {idx} out of range (1..{len(torrent_entries)})",
                            )
                        matched_pairs.append((idx, fspec))
                else:
                    index_by_rel = {rel: idx + 1 for idx, rel in enumerate(torrent_files)}
                    for fspec in spec.files:
                        if fspec.rel_path in index_by_rel:
                            matched_pairs.append((index_by_rel[fspec.rel_path], fspec))
                        else:
                            matched = [
                                idx + 1
                                for idx, rel in enumerate(torrent_files)
                                if rel == fspec.rel_path or rel.endswith("/" + fspec.rel_path)
                            ]
                            if len(matched) == 1:
                                matched_pairs.append((matched[0], fspec))
                            else:
                                raise ModelFetcherError(
                                    "model_manifest_invalid",
                                    f"expected file {fspec.rel_path!r} not uniquely matched in .torrent metadata",
                                )

                # Validate declared info.length / files[].length against quota_bytes & expected_size pre-spawn!
                selected_declared_total = 0
                for idx, fspec in matched_pairs:
                    declared_len = torrent_entries[idx - 1][1]
                    selected_declared_total += declared_len
                    if policy.quota_bytes is not None and (
                        declared_len > policy.quota_bytes or selected_declared_total > policy.quota_bytes
                    ):
                        raise ModelFetcherError(
                            "model_quota_exceeded",
                            f".torrent declared size ({selected_declared_total} bytes) exceeds quota ({policy.quota_bytes} bytes)",
                        )
                    if declared_len != fspec.expected_size:
                        raise ModelFetcherError(
                            "model_digest_mismatch",
                            f".torrent declared size ({declared_len}) for {fspec.rel_path!r} "
                            f"does not match expected size ({fspec.expected_size})",
                        )
                select_indices = sorted({idx for idx, _fspec in matched_pairs})

                # Write exact validated .torrent bytes to a private 0600 temp file passed to aria2c!
                temp_meta_dir = Path(tempfile.mkdtemp(prefix="csk-bt-meta-"))
                if os.name == "posix":
                    os.chmod(temp_meta_dir, 0o700)
                private_torrent = temp_meta_dir / "validated.torrent"
                t_out_flags = (
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_BINARY", 0)
                )
                out_fd = os.open(private_torrent, t_out_flags, 0o600)
                try:
                    if sys.platform != "win32":
                        os.fchmod(out_fd, 0o600)
                    with os.fdopen(out_fd, "wb") as handle:
                        out_fd = -1
                        handle.write(raw_torrent)
                        handle.flush()
                        os.fsync(handle.fileno())
                finally:
                    if out_fd >= 0:
                        os.close(out_fd)
                source_arg = str(private_torrent)

            trackers: list[str] = list(embedded_trackers)
            for t in spec.trackers:
                if t and t not in trackers:
                    trackers.append(t)

            # 3. Require explicit https:// trackers (refuse trackerless magnets & http/udp trackers!).
            if not trackers:
                raise ModelFetcherError(
                    "model_fetcher_tracker_required",
                    "BitTorrent fetch requires at least one explicit https:// tracker (trackerless magnets are refused)",
                )
            for tracker in trackers:
                parsed_t = urllib.parse.urlsplit(tracker)
                if parsed_t.scheme.lower() != "https":
                    raise ModelFetcherError(
                        "model_fetcher_tracker_required",
                        f"only https:// BitTorrent trackers are permitted (refused {_scrub_url_credentials(tracker)!r})",
                    )
                # Validate tracker host against allowed_model_hosts + anti-SSRF BEFORE spawning aria2c!
                validate_remote_url(
                    tracker,
                    policy=policy,
                    dns_resolver=self._dns_resolver,
                    non_https_code="model_fetcher_tracker_required",
                )

            aria2c_path = self._aria2c_bin or self._which_fn("aria2c")
            if not aria2c_path:
                raise ModelFetcherError(
                    "model_fetcher_unavailable",
                    "aria2c binary not found on PATH for opt-in BitTorrent fetcher",
                )
            port = self._port_picker()
            select_spec = ",".join(str(i) for i in select_indices)
            argv = build_aria2c_argv(
                aria2c_bin=aria2c_path,
                staging_dir=staging_dir,
                source_arg=source_arg,
                ephemeral_port=port,
                select_file=select_spec,
                ca_bundle_path=policy.ca_bundle_path,
            )
            return argv, temp_meta_dir
        except BaseException:
            if temp_meta_dir is not None:
                _rmtree_safe(temp_meta_dir)
            raise

    def _validate_and_build_argv(
        self,
        spec: FetchArtifactSpec,
        staging_dir: Path,
        policy: FetchPolicy,
    ) -> list[str]:
        argv, temp_meta_dir = self._validate_and_prepare(spec, staging_dir, policy)
        if temp_meta_dir is not None:
            _rmtree_safe(temp_meta_dir)
        return argv

    def fetch(self, spec: FetchArtifactSpec, staging_dir: Path, policy: FetchPolicy) -> None:
        argv, temp_meta_dir = self._validate_and_prepare(spec, staging_dir, policy)
        try:
            env = _scrubbed_aria2c_env()
            if self._runner is not None:
                try:
                    proc = self._runner(argv, env, policy.timeout_seconds)
                except OSError as exc:
                    raise ModelFetcherError("model_fetcher_unavailable", f"failed to spawn aria2c: {exc}") from exc
                except subprocess.TimeoutExpired as exc:
                    raise ModelFetcherError("model_fetcher_network_error", f"aria2c timed out: {exc}") from exc
                if policy.quota_bytes is not None:
                    staged_bytes = _measure_dir_bytes_safe(staging_dir)
                    if staged_bytes > policy.quota_bytes:
                        _rmtree_safe(staging_dir)
                        raise ModelFetcherError(
                            "model_quota_exceeded",
                            f"aria2c staging data ({staged_bytes} bytes) exceeded quota ({policy.quota_bytes} bytes)",
                        )
                if proc.returncode != 0:
                    raise ModelFetcherError(
                        "model_fetcher_network_error",
                        f"aria2c exited with status {proc.returncode}",
                    )
            else:
                self._run_monitored_popen(argv, env, staging_dir=staging_dir, policy=policy)
        finally:
            if temp_meta_dir is not None:
                _rmtree_safe(temp_meta_dir)


class ExternalPluginFetcher:
    """Confined external fetcher plugin hook whose output is still zero-trust verified."""

    def __init__(
        self,
        name: str,
        handler: Callable[[FetchArtifactSpec, Path, FetchPolicy], None],
    ) -> None:
        norm = name.strip().lower()
        if not identifiers.is_valid_identifier(norm):
            raise ModelFetcherError("model_manifest_invalid", f"invalid plugin fetcher name: {name!r}")
        if norm in BUILTIN_FETCHER_NAMES:
            raise ModelFetcherError(
                "model_manifest_invalid",
                f"external plugin cannot shadow built-in fetcher {norm!r}",
            )
        self.name = norm
        self._handler = handler

    def fetch(self, spec: FetchArtifactSpec, staging_dir: Path, policy: FetchPolicy) -> None:
        assert_fetcher_allowed(self.name, policy)
        self._handler(spec, staging_dir, policy)


# ---------------------------------------------------------------------------
# Pluggable Fetcher Registry & Top-Level Orchestrator
# ---------------------------------------------------------------------------

_REGISTRY_LOCK = threading.Lock()
_FETCHER_REGISTRY: dict[str, ModelFetcher] = {
    "https": HttpsFetcher(),
    "huggingface": HuggingFaceFetcher(),
    "local_file": LocalFileFetcher(),
    "bittorrent": BitTorrentFetcher(),
}


def register_fetcher_plugin(
    name: str,
    fetcher: ModelFetcher | Callable[[FetchArtifactSpec, Path, FetchPolicy], None],
    *,
    overwrite: bool = False,
) -> None:
    """Register an external model fetcher plugin (never overriding built-in fetchers)."""
    norm = name.strip().lower()
    if not identifiers.is_valid_identifier(norm):
        raise ModelFetcherError("model_manifest_invalid", f"invalid plugin fetcher name: {name!r}")
    if norm in BUILTIN_FETCHER_NAMES:
        raise ModelFetcherError(
            "model_manifest_invalid",
            f"cannot override built-in fetcher {norm!r}",
        )
    wrapped: ModelFetcher
    if isinstance(fetcher, ModelFetcher):
        wrapped = fetcher
    else:
        wrapped = ExternalPluginFetcher(norm, fetcher)

    with _REGISTRY_LOCK:
        if norm in _FETCHER_REGISTRY and not overwrite:
            raise ModelFetcherError("model_manifest_invalid", f"fetcher plugin {norm!r} is already registered")
        _FETCHER_REGISTRY[norm] = wrapped


def unregister_fetcher_plugin(name: str) -> bool:
    """Remove a previously registered external fetcher plugin (refuses built-ins)."""
    norm = name.strip().lower()
    if norm in BUILTIN_FETCHER_NAMES:
        raise ModelFetcherError("model_manifest_invalid", f"cannot unregister built-in fetcher {norm!r}")
    with _REGISTRY_LOCK:
        return _FETCHER_REGISTRY.pop(norm, None) is not None


def get_fetcher(name: str) -> ModelFetcher:
    """Resolve a registered built-in or external fetcher by name."""
    norm = name.strip().lower()
    with _REGISTRY_LOCK:
        found = _FETCHER_REGISTRY.get(norm)
    if found is None:
        raise ModelFetcherError("model_fetcher_unknown", f"unknown model fetcher: {name!r}")
    return found


def list_fetchers() -> tuple[str, ...]:
    with _REGISTRY_LOCK:
        return tuple(sorted(_FETCHER_REGISTRY.keys()))


def fetch_model_artifact(
    spec: FetchArtifactSpec,
    *,
    csk_home: Path,
    policy: FetchPolicy,
    fetcher: ModelFetcher | None = None,
    reuse_cas: bool = True,
    keep_journal: bool = False,
    free_bytes_override: int | None = None,
) -> FetchedBlobResult:
    """Fetch, zero-trust verify, and atomically promote a model artifact into CAS.

    Flow:
    1. Enforce fetcher policy admission (``assert_fetcher_allowed``).
    2. If ``reuse_cas=True``, check CAS for already-verified blobs (0 re-download!).
    3. Run pre-flight disk quota & free-space check BEFORE fetching/writing.
    4. Create isolated ``0700`` staging dir + GC marker, invoke fetcher, then run
       ``verify_and_promote_staging`` (deleting staging unconditionally on any
       error or completion).
    """
    assert_fetcher_allowed(spec.fetcher, policy)
    store = ModelCasStore(csk_home)

    if reuse_cas:
        cached = store.lookup_verified_artifact(spec, keep_journal=keep_journal)
        if cached is not None:
            return cached

    # Pre-flight disk quota check BEFORE fetching or writing any bytes!
    store.ensure_layout()
    store.check_disk_quota(
        spec.total_expected_size,
        policy,
        free_bytes_override=free_bytes_override,
    )

    active_fetcher = fetcher if fetcher is not None else get_fetcher(spec.fetcher)
    stage_id, staging_dir, meta_path = store.create_staging_dir(spec)
    try:
        active_fetcher.fetch(spec, staging_dir, policy)
        return store.verify_and_promote_staging(
            staging_dir,
            spec,
            policy=policy,
            stage_id=stage_id,
            staging_meta_path=meta_path,
            keep_journal=keep_journal,
        )
    except BaseException:
        _rmtree_safe(staging_dir)
        try:
            meta_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


__all__ = [
    "BUILTIN_FETCHER_NAMES",
    "BUNDLE_DIGEST_SCHEME",
    "DEFAULT_ALLOWED_FETCHERS",
    "DEFAULT_MODEL_QUOTA_BYTES",
    "MAX_HTTP_REDIRECTS",
    "BitTorrentFetcher",
    "ExternalPluginFetcher",
    "FetchArtifactSpec",
    "FetchFileSpec",
    "FetchPolicy",
    "FetchedBlobResult",
    "HttpsFetcher",
    "HuggingFaceFetcher",
    "LocalFileFetcher",
    "ModelCasStore",
    "ModelFetcher",
    "ModelFetcherError",
    "PromotedBlob",
    "assert_fetcher_allowed",
    "blobs_dir_for_home",
    "build_aria2c_argv",
    "cleanup_publication_journal",
    "collect_staging_and_journal_digests",
    "compute_bundle_sha256",
    "fetch_model_artifact",
    "get_fetcher",
    "journals_dir_for_home",
    "list_fetchers",
    "models_root_for_home",
    "normalize_bundle_sha256",
    "normalize_sha256",
    "parse_catalog_artifact",
    "register_fetcher_plugin",
    "staging_root_for_home",
    "unregister_fetcher_plugin",
    "validate_rel_posix_path",
    "validate_remote_url",
]
