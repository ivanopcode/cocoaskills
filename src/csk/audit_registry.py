from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import http.client
import json
import os
import re
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable

from . import _ed25519, protocol_json
from .config import RegistryConfig
from .identifiers import is_valid_identifier
from .source_identity import is_canonical_source_identity


# Advisory lookup cache lifetime and the window a stale cache stays usable
# while a registry is unreachable.
DEFAULT_CACHE_TTL_SECONDS = 3600
DEFAULT_OFFLINE_GRACE_SECONDS = 7 * 24 * 3600
# A snapshot older than this is stale, which defends against a registry that
# freezes its view to hide a newer revocation.
DEFAULT_SNAPSHOT_MAX_AGE_SECONDS = 7 * 24 * 3600
DEFAULT_SNAPSHOT_CLOCK_SKEW_SECONDS = 5 * 60
MAX_SAFE_INTEGER = protocol_json.MAX_SAFE_INTEGER
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_PAGE_SIZE = 1000
MAX_RECORDS_PER_QUERY = 10_000
MAX_HTTP_ATTEMPTS = 3
GET_TOTAL_DEADLINE_SECONDS = 30
POST_TOTAL_DEADLINE_SECONDS = 45
SNAPSHOT_STATE_CATALOG = "known-registries.json"
SNAPSHOT_STATE_NAME_RE = re.compile(r"snapshot-[0-9a-f]{16}\.json")


class _RejectRegistryRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        return None


_REGISTRY_OPENER = urllib.request.build_opener(_RejectRegistryRedirect())


# Client side of the audit registry (RFC 0008). This module verifies signed
# audit records against out-of-band pinned keys and combines results from
# several trusted registries under a deny-wins rule. It performs no network
# access itself; a fetch callable supplies raw record payloads, so the network
# transport and the trust logic stay separate and testable.

STATUS_AUDITED = "audited"
STATUS_REVOKED = "revoked"
STATUS_DEPRECATED = "deprecated"
STATUS_PENDING = "pending"
_STATUSES = {STATUS_AUDITED, STATUS_REVOKED, STATUS_DEPRECATED, STATUS_PENDING}

# Result of combining every trusted registry.
RESULT_REVOKED = "revoked"
RESULT_AUDITED = "audited"
RESULT_DEPRECATED = "deprecated"
RESULT_UNKNOWN = "unknown"


class RegistryError(Exception):
    pass


def retry_permitted(method: str, outcome: str, idempotency_key: bool) -> bool:
    """Return whether the production profile permits retrying this request."""
    if outcome not in {"network_error", "429", "503"}:
        return False
    if method == "GET":
        return True
    return method == "POST" and idempotency_key


def load_protocol_json(raw: bytes | str) -> Any:
    """Decode the protocol JSON subset without losing signed-value precision."""
    try:
        return protocol_json.loads_canonical(raw)
    except protocol_json.ProtocolJSONError as exc:
        raise RegistryError(f"registry returned invalid JSON: {exc}") from exc


@dataclass(frozen=True)
class Record:
    name: str
    source_identity: str
    commit: str
    content_sha256: str
    status: str
    audit: dict[str, Any]
    raw: dict[str, Any]

    @property
    def key_id(self) -> str | None:
        sig = self.raw.get("sig")
        return sig.get("key_id") if isinstance(sig, dict) else None


@dataclass(frozen=True)
class Attestation:
    registry: str
    status: str
    key_id: str | None
    record: dict[str, Any]


@dataclass(frozen=True)
class Resolution:
    result: str
    attestation: Attestation | None
    warnings: tuple[str, ...] = ()
    unreachable_urls: frozenset[str] = frozenset()


# fetch(url, source_identity, commit, content_sha256) -> list of raw record dicts
FetchFn = Callable[[str, str, str, str], list[dict[str, Any]]]


def parse_record(payload: dict[str, Any]) -> Record:
    if not isinstance(payload, dict):
        raise RegistryError("audit record must be a JSON object")
    allowed = {
        "schema_version",
        "name",
        "source_identity",
        "commit",
        "content_sha256",
        "status",
        "audit",
        "endorsements",
        "sig",
    }
    unknown = set(payload) - allowed
    if unknown:
        raise RegistryError(f"audit record has unknown fields: {', '.join(sorted(unknown))}")
    if payload.get("schema_version", 1) != 1:
        raise RegistryError("audit record schema_version must be 1")
    for key in ("name", "source_identity", "commit", "content_sha256", "status"):
        if not isinstance(payload.get(key), str) or not payload[key]:
            raise RegistryError(f"audit record requires a non-empty string {key!r}")
    if not is_valid_identifier(payload["name"]):
        raise RegistryError("audit record name is not a portable identifier")
    if len(payload["source_identity"]) > 4096 or not is_canonical_source_identity(payload["source_identity"]):
        raise RegistryError("audit record source_identity is not canonical")
    if re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", payload["commit"]) is None:
        raise RegistryError("audit record commit must be a full lowercase object id")
    if re.fullmatch(r"sha256:[0-9a-f]{64}", payload["content_sha256"]) is None:
        raise RegistryError("audit record content_sha256 is malformed")
    if payload["status"] not in _STATUSES:
        raise RegistryError(f"audit record status {payload['status']!r} is not recognized")
    audit = payload.get("audit", {})
    if not isinstance(audit, dict):
        raise RegistryError("audit record field 'audit' must be an object")
    if not isinstance(payload.get("sig"), dict):
        raise RegistryError("audit record requires a signature envelope")
    _signature_envelope(payload["sig"])
    endorsements = payload.get("endorsements", [])
    if not isinstance(endorsements, list) or any(
        not isinstance(item, dict)
        or set(item) != {"endorser", "sig"}
        or not isinstance(item.get("endorser"), str)
        or not item["endorser"]
        or not isinstance(item.get("sig"), dict)
        for item in endorsements
    ):
        raise RegistryError("audit record endorsements are malformed")
    for endorsement in endorsements:
        _signature_envelope(endorsement["sig"])
    _validate_ccj(payload)
    return Record(
        name=payload["name"],
        source_identity=payload["source_identity"],
        commit=payload["commit"],
        content_sha256=payload["content_sha256"],
        status=payload["status"],
        audit=audit,
        raw=payload,
    )


def canonical_bytes(record: dict[str, Any]) -> bytes:
    """Return Curator Canonical JSON 1 bytes for a signed object."""
    body = {key: value for key, value in record.items() if key != "sig"}
    try:
        return protocol_json.canonical_bytes(body)
    except protocol_json.ProtocolJSONError as exc:
        raise RegistryError(str(exc)) from exc


def _validate_ccj(value: Any) -> None:
    try:
        protocol_json.validate_canonical(value)
    except protocol_json.ProtocolJSONError as exc:
        raise RegistryError(str(exc)) from exc


def parse_public_key(value: str) -> bytes:
    """Decode a pinned key of the form 'ed25519:<base64>' into 32 raw bytes."""
    text = value.strip()
    if text.startswith("ed25519:"):
        text = text[len("ed25519:") :]
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RegistryError(f"invalid public key encoding: {value!r}") from exc
    if len(raw) != 32:
        raise RegistryError(f"ed25519 public key must be 32 bytes, got {len(raw)}")
    if base64.b64encode(raw).decode("ascii") != text:
        raise RegistryError("ed25519 public key must use canonical padded base64")
    return raw


def _signature_envelope(value: Any) -> tuple[str, bytes]:
    if not isinstance(value, dict) or set(value) != {"algorithm", "key_id", "signature"}:
        raise RegistryError("signature envelope has invalid fields")
    key_id = value.get("key_id")
    encoded = value.get("signature")
    if value.get("algorithm") != "ed25519" or not isinstance(key_id, str) or not isinstance(encoded, str):
        raise RegistryError("signature envelope is malformed")
    if re.fullmatch(r"[0-9a-f]{16}", key_id) is None:
        raise RegistryError("signature key_id must be 16 lowercase hexadecimal characters")
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RegistryError("signature is not canonical base64") from exc
    if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != encoded:
        raise RegistryError("signature must be canonical padded base64 for 64 bytes")
    return key_id, signature


def verify_record(record: Record, pinned_keys: tuple[str, ...]) -> bool:
    """Verify the record signature against any pinned key for its registry."""
    sig = record.raw.get("sig")
    if not isinstance(sig, dict):
        return False
    try:
        key_id, signature = _signature_envelope(sig)
    except RegistryError:
        return False
    try:
        message = canonical_bytes(record.raw)
    except RegistryError:
        return False
    for key in pinned_keys:
        try:
            public_key = parse_public_key(key)
        except RegistryError:
            continue
        if hashlib.sha256(public_key).hexdigest()[:16] != key_id:
            continue
        if _ed25519.verify(public_key, message, signature):
            return True
    return False


def _record_matches(record: Record, source_identity: str, commit: str, content_sha256: str) -> bool:
    if record.content_sha256 == content_sha256:
        return True
    return record.source_identity == source_identity and record.commit == commit


def resolve(
    registries: tuple[RegistryConfig, ...],
    *,
    source_identity: str,
    commit: str,
    content_sha256: str,
    fetch: FetchFn,
) -> Resolution:
    """Combine verified records from every trusted registry (deny-wins).

    A revocation from any registry wins. Otherwise a valid audited record
    authorizes. Otherwise the artifact is unknown. Records that fail signature
    verification are ignored with a warning.
    """
    warnings: list[str] = []
    unreachable: set[str] = set()
    revoked: Attestation | None = None
    audited: Attestation | None = None
    deprecated: Attestation | None = None
    for registry in registries:
        if not registry.public_keys:
            warnings.append(f"registry {registry.name} has no pinned keys; its records are not trusted")
            continue
        try:
            payloads = fetch(registry.url, source_identity, commit, content_sha256)
        except RegistryError as exc:
            unreachable.add(registry.url)
            warnings.append(f"registry {registry.name} unavailable: {exc}")
            continue
        stale_urls: Any = getattr(fetch, "stale_urls", set())
        if isinstance(stale_urls, set) and registry.url in stale_urls:
            unreachable.add(registry.url)
            warnings.append(f"registry {registry.name} records came from a stale offline cache")
        for payload in payloads:
            try:
                record = parse_record(payload)
            except RegistryError as exc:
                warnings.append(f"registry {registry.name} returned a malformed record: {exc}")
                continue
            if not _record_matches(record, source_identity, commit, content_sha256):
                continue
            if not verify_record(record, registry.public_keys):
                warnings.append(
                    f"registry {registry.name} record for {record.name} failed signature verification"
                )
                continue
            attestation = Attestation(
                registry=registry.name,
                status=record.status,
                key_id=record.key_id,
                record=record.raw,
            )
            if record.status == STATUS_REVOKED and revoked is None:
                revoked = attestation
            if record.status == STATUS_AUDITED and audited is None:
                audited = attestation
            elif record.status == STATUS_DEPRECATED and deprecated is None:
                deprecated = attestation
    for result, evidence in (
        (RESULT_REVOKED, revoked), (RESULT_AUDITED, audited), (RESULT_DEPRECATED, deprecated)
    ):
        if evidence is not None:
            return Resolution(result, evidence, tuple(warnings), frozenset(unreachable))
    return Resolution(RESULT_UNKNOWN, None, tuple(warnings), frozenset(unreachable))


def verify_snapshot(snapshot: dict[str, Any], pinned_keys: tuple[str, ...]) -> bool:
    sig = snapshot.get("sig")
    try:
        key_id, signature = _signature_envelope(sig)
    except RegistryError:
        return False
    try:
        message = canonical_bytes(snapshot)
    except RegistryError:
        return False
    for key in pinned_keys:
        try:
            public_key = parse_public_key(key)
        except RegistryError:
            continue
        if hashlib.sha256(public_key).hexdigest()[:16] != key_id:
            continue
        if _ed25519.verify(public_key, message, signature):
            return True
    return False


def _validate_snapshot_shape(snapshot: dict[str, Any]) -> tuple[int, int, str, str]:
    required = {"schema_version", "merkle_root", "log_size", "head", "version", "created_at", "sig"}
    if set(snapshot) != required:
        raise RegistryError("snapshot fields are malformed")
    schema_version = snapshot.get("schema_version")
    version = snapshot.get("version")
    log_size = snapshot.get("log_size")
    head = snapshot.get("head")
    merkle_root = snapshot.get("merkle_root")
    if not isinstance(schema_version, int) or isinstance(schema_version, bool) or schema_version != 1:
        raise RegistryError("snapshot schema_version must be 1")
    if (
        not isinstance(version, int)
        or isinstance(version, bool)
        or not 0 <= version <= MAX_SAFE_INTEGER
        or not isinstance(log_size, int)
        or isinstance(log_size, bool)
        or not 0 <= log_size <= version
        or not isinstance(head, str)
        or re.fullmatch(r"[0-9a-f]{64}", head) is None
        or not isinstance(merkle_root, str)
        or re.fullmatch(r"[0-9a-f]{64}", merkle_root) is None
        or _parse_iso8601(snapshot.get("created_at")) is None
    ):
        raise RegistryError("snapshot fields are malformed")
    _signature_envelope(snapshot.get("sig"))
    _validate_ccj(snapshot)
    return version, log_size, head, merkle_root


def _parse_iso8601(value: Any) -> float | None:
    if not isinstance(value, str) or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value) is None:
        return None
    text = value.replace("Z", "+00:00")
    try:
        from datetime import datetime

        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def check_snapshots(
    registries: tuple[RegistryConfig, ...],
    cache_dir: Path,
    *,
    fetch_snapshot: Callable[[str], dict[str, Any]],
    now: float,
    max_age_seconds: int = DEFAULT_SNAPSHOT_MAX_AGE_SECONDS,
    clock_skew_seconds: int = DEFAULT_SNAPSHOT_CLOCK_SKEW_SECONDS,
    read_only: bool = False,
) -> tuple[set[str], list[str]]:
    """Verify each registry snapshot; return the URLs to treat as tampered.

    A registry is excluded when its snapshot signature does not verify, its
    version moved backward (rollback), or its reachable snapshot is older than
    the maximum age (freeze). An unreachable snapshot warns but does not
    exclude the registry, because per-record signatures and deny-wins
    revocation still protect the install. The highest accepted version is
    persisted per registry, so a later rollback is detected across runs.
    ``read_only`` validates existing state and the reachable snapshot but
    neither creates nor advances rollback state.
    """
    unavailable: set[str] = set()
    warnings: list[str] = []
    try:
        if read_only:
            state_directory_exists = _validate_read_only_state_directory(
                cache_dir
            )
        else:
            cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            cache_dir.chmod(0o700)
            state_directory_exists = True
    except (OSError, RegistryError) as exc:
        for registry in registries:
            if registry.public_keys:
                unavailable.add(registry.url)
                warnings.append(
                    f"registry {registry.name} rollback state directory is unavailable: {exc}"
                )
        return unavailable, warnings
    try:
        known_states = (
            _load_snapshot_state_catalog(
                cache_dir,
                create_if_missing=not read_only,
            )
            if state_directory_exists
            else set()
        )
    except RegistryError as exc:
        for registry in registries:
            if registry.public_keys:
                unavailable.add(registry.url)
                warnings.append(
                    f"registry {registry.name} rollback state catalog is unavailable: {exc}"
                )
        return unavailable, warnings
    for registry in registries:
        if not registry.public_keys:
            continue
        state_name = f"snapshot-{hashlib.sha256(registry.url.encode()).hexdigest()[:16]}.json"
        state_file = cache_dir / state_name
        try:
            state, state_exists = _read_snapshot_state(state_file)
        except RegistryError as exc:
            warnings.append(f"registry {registry.name} rollback state is unreadable: {exc}")
            unavailable.add(registry.url)
            continue
        if not state_exists and state_name in known_states:
            warnings.append(
                f"registry {registry.name} rollback state is missing after prior use"
            )
            unavailable.add(registry.url)
            continue
        try:
            snapshot = fetch_snapshot(registry.url)
        except RegistryError as exc:
            warnings.append(f"registry {registry.name} snapshot unavailable: {exc}")
            continue
        try:
            version, log_size, head, merkle_root = _validate_snapshot_shape(snapshot)
        except RegistryError as exc:
            warnings.append(f"registry {registry.name} snapshot is malformed: {exc}")
            unavailable.add(registry.url)
            continue
        if not verify_snapshot(snapshot, registry.public_keys):
            warnings.append(f"registry {registry.name} snapshot signature failed verification")
            unavailable.add(registry.url)
            continue
        highest = state["highest_version"]
        if version < highest:
            warnings.append(f"registry {registry.name} snapshot version moved backward; possible rollback")
            unavailable.add(registry.url)
            continue
        if version == highest and state.get("head") and (
            state["head"] != head
            or state.get("merkle_root") != merkle_root
            or state.get("log_size") != log_size
        ):
            warnings.append(f"registry {registry.name} snapshot changed without advancing version; possible equivocation")
            unavailable.add(registry.url)
            continue
        created = _parse_iso8601(snapshot.get("created_at"))
        if created is None or now - created > max_age_seconds:
            warnings.append(f"registry {registry.name} snapshot is stale")
            unavailable.add(registry.url)
            continue
        if created > now + clock_skew_seconds:
            warnings.append(f"registry {registry.name} snapshot timestamp is too far in the future")
            unavailable.add(registry.url)
            continue
        if read_only:
            continue
        try:
            _write_snapshot_state(
                state_file,
                {"highest_version": version, "head": head, "merkle_root": merkle_root, "log_size": log_size},
            )
        except RegistryError as exc:
            warnings.append(f"registry {registry.name} rollback state could not be persisted: {exc}")
            unavailable.add(registry.url)
            continue
        if state_name not in known_states:
            known_states.add(state_name)
            try:
                _write_snapshot_state_catalog(cache_dir, known_states)
            except RegistryError as exc:
                warnings.append(
                    f"registry {registry.name} rollback state catalog could not be persisted: {exc}"
                )
                unavailable.add(registry.url)
    return unavailable, warnings


def _read_snapshot_state(path: Path) -> tuple[dict[str, Any], bool]:
    try:
        payload = _read_protected_state_file(path)
        if payload is None:
            return {"highest_version": 0}, False
        data = load_protocol_json(payload)
        if not isinstance(data, dict):
            raise ValueError("invalid snapshot state")
        if set(data) - {"highest_version", "head", "merkle_root", "log_size"}:
            raise ValueError("unknown snapshot state field")
        highest = data["highest_version"]
        if not isinstance(highest, int) or isinstance(highest, bool) or highest < 0:
            raise ValueError("invalid highest version")
        state: dict[str, Any] = {"highest_version": highest}
        for key in ("head", "merkle_root"):
            value = data.get(key)
            if value is not None:
                if not isinstance(value, str):
                    raise ValueError(f"invalid snapshot state {key}")
                if re.fullmatch(r"[0-9a-f]{64}", value) is None:
                    raise ValueError(f"invalid snapshot state {key}")
                state[key] = value
        log_size = data.get("log_size")
        if log_size is not None:
            if not isinstance(log_size, int) or isinstance(log_size, bool) or log_size < 0:
                raise ValueError("invalid snapshot state log_size")
            if log_size > highest:
                raise ValueError("snapshot state log_size exceeds version")
            state["log_size"] = log_size
        if ("head" in state) != ("merkle_root" in state) or (
            "head" not in state and "log_size" in state
        ):
            raise ValueError("snapshot state identity is incomplete")
        return state, True
    except (TypeError, ValueError, KeyError, OSError, RegistryError) as exc:
        raise RegistryError(str(exc)) from exc


def _write_snapshot_state(path: Path, state: dict[str, Any]) -> None:
    payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _write_protected_state_file(path, payload)


def _read_protected_state_file(path: Path) -> bytes | None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RegistryError(str(exc)) from exc
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise RegistryError("security state is not a regular file")
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise RegistryError("security state permissions are too broad")
    try:
        return _read_regular_file_noatime(path, metadata)
    except OSError as exc:
        raise RegistryError(str(exc)) from exc


def _write_protected_state_file(path: Path, payload: bytes) -> None:
    descriptor = -1
    temporary: Path | None = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(prefix=".registry-state-", dir=path.parent)
        temporary = Path(temporary_name)
        temporary.chmod(0o600)
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_directory(path.parent)
    except OSError as exc:
        raise RegistryError(str(exc)) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _sync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _load_snapshot_state_catalog(
    state_dir: Path,
    *,
    create_if_missing: bool = True,
) -> set[str]:
    catalog_path = state_dir / SNAPSHOT_STATE_CATALOG
    payload = _read_protected_state_file(catalog_path)
    if payload is None:
        try:
            has_state = any(
                entry.is_file() and SNAPSHOT_STATE_NAME_RE.fullmatch(entry.name)
                for entry in state_dir.iterdir()
            )
        except OSError as exc:
            raise RegistryError(str(exc)) from exc
        if has_state:
            raise RegistryError("catalog is missing while rollback state exists")
        known: set[str] = set()
        if create_if_missing:
            _write_snapshot_state_catalog(state_dir, known)
        return known
    try:
        value = load_protocol_json(payload)
        if not isinstance(value, dict) or set(value) != {"schema_version", "states"}:
            raise ValueError("invalid rollback state catalog")
        if (
            not isinstance(value["schema_version"], int)
            or isinstance(value["schema_version"], bool)
            or value["schema_version"] != 1
            or not isinstance(value["states"], list)
        ):
            raise ValueError("unsupported rollback state catalog schema")
        known = set()
        for name in value["states"]:
            if (
                not isinstance(name, str)
                or SNAPSHOT_STATE_NAME_RE.fullmatch(name) is None
                or name in known
            ):
                raise ValueError("rollback state catalog contains an invalid entry")
            known.add(name)
        return known
    except (RegistryError, TypeError, ValueError, KeyError) as exc:
        raise RegistryError(str(exc)) from exc


def _write_snapshot_state_catalog(state_dir: Path, known: set[str]) -> None:
    payload = json.dumps(
        {"schema_version": 1, "states": sorted(known)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    _write_protected_state_file(state_dir / SNAPSHOT_STATE_CATALOG, payload)


def migrate_snapshot_states(legacy_dir: Path, state_dir: Path) -> None:
    """Move legacy rollback state out of the disposable response cache."""
    try:
        state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_dir.chmod(0o700)
        entries = list(legacy_dir.iterdir()) if legacy_dir.is_dir() else []
    except OSError as exc:
        raise RegistryError(str(exc)) from exc
    for legacy in entries:
        if (
            legacy.is_symlink()
            or not legacy.is_file()
            or SNAPSHOT_STATE_NAME_RE.fullmatch(legacy.name) is None
        ):
            continue
        try:
            legacy.chmod(0o600)
        except OSError as exc:
            raise RegistryError(str(exc)) from exc
        legacy_state, legacy_exists = _read_snapshot_state(legacy)
        if not legacy_exists:
            raise RegistryError(f"legacy rollback state {legacy.name} disappeared during migration")
        target = state_dir / legacy.name
        target_state, target_exists = _read_snapshot_state(target)
        if target_exists:
            same_version_conflict = (
                target_state["highest_version"] == legacy_state["highest_version"]
                and _snapshot_states_conflict(target_state, legacy_state)
            )
            if target_state["highest_version"] < legacy_state["highest_version"] or same_version_conflict:
                raise RegistryError(f"rollback state {legacy.name} conflicts with legacy state")
            try:
                legacy.unlink()
                _sync_directory(legacy_dir)
            except OSError as exc:
                raise RegistryError(str(exc)) from exc
            continue
        try:
            legacy.replace(target)
            _sync_directory(state_dir)
            _sync_directory(legacy_dir)
        except OSError as exc:
            raise RegistryError(str(exc)) from exc
    _rebuild_snapshot_state_catalog(state_dir)


def _rebuild_snapshot_state_catalog(state_dir: Path) -> None:
    catalog_path = state_dir / SNAPSHOT_STATE_CATALOG
    if _read_protected_state_file(catalog_path) is None:
        known: set[str] = set()
    else:
        known = _load_snapshot_state_catalog(state_dir)
    try:
        entries = list(state_dir.iterdir())
    except OSError as exc:
        raise RegistryError(str(exc)) from exc
    for entry in entries:
        if not entry.is_file() or SNAPSHOT_STATE_NAME_RE.fullmatch(entry.name) is None:
            continue
        _, exists = _read_snapshot_state(entry)
        if not exists:
            raise RegistryError(f"rollback state {entry.name} disappeared during migration")
        known.add(entry.name)
    _write_snapshot_state_catalog(state_dir, known)


def _snapshot_states_conflict(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return any(left.get(field) != right.get(field) for field in ("head", "merkle_root", "log_size"))


def http_get_snapshot(url: str) -> dict[str, Any]:
    endpoint = f"{url.rstrip('/')}/v1/snapshot"
    request = urllib.request.Request(endpoint, headers={"Accept": "application/json"})
    data = _request_json(request, timeout=10, label="snapshot")
    if not isinstance(data, dict):
        raise RegistryError("snapshot must be a JSON object")
    return data


def make_http_fetch(
    cache_dir: Path,
    *,
    ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
    grace_seconds: int = DEFAULT_OFFLINE_GRACE_SECONDS,
    now: float | None = None,
    read_only: bool = False,
) -> FetchFn:
    """Build a fetch callable that queries /v1/records with an on-disk cache.

    A fresh cache entry is served without a network call. A stale entry is
    refreshed; when the registry is unreachable the stale entry is reused
    within the offline grace window, otherwise RegistryError is raised.
    ``read_only`` may consume an existing cache but never creates or refreshes
    it.
    """
    return _HTTPFetch(
        cache_dir,
        ttl_seconds,
        grace_seconds,
        now,
        read_only=read_only,
    )


class _HTTPFetch:
    def __init__(
        self,
        cache_dir: Path,
        ttl_seconds: int,
        grace_seconds: int,
        now: float | None,
        *,
        read_only: bool,
    ):
        self.cache_dir = cache_dir
        self.ttl_seconds = ttl_seconds
        self.grace_seconds = grace_seconds
        self.fixed_now = now
        self.read_only = read_only
        self.stale_urls: set[str] = set()
        if not read_only:
            cache_dir.mkdir(parents=True, exist_ok=True)

    def __call__(self, url: str, source_identity: str, commit: str, content_sha256: str) -> list[dict[str, Any]]:
        clock = time.time() if self.fixed_now is None else self.fixed_now
        query = urllib.parse.urlencode(
            {
                "source_identity": source_identity,
                "commit": commit,
                "content_sha256": content_sha256,
                "limit": MAX_PAGE_SIZE,
            }
        )
        endpoint = f"{url.rstrip('/')}/v1/records?{query}"
        digest = hashlib.sha256(endpoint.encode("utf-8")).hexdigest()[:16]
        cache_file = self.cache_dir / f"records-{digest}.json"
        cached = _read_cache(cache_file)
        if cached is not None and clock - cached[0] < self.ttl_seconds:
            self.stale_urls.discard(url)
            return cached[1]
        try:
            payloads = _http_get_records(endpoint)
        except RegistryError:
            if cached is not None and clock - cached[0] < self.grace_seconds:
                self.stale_urls.add(url)
                return cached[1]
            raise
        self.stale_urls.discard(url)
        if not self.read_only:
            _write_cache(cache_file, clock, payloads)
        return payloads


def _http_get_records(endpoint: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    while True:
        page_url = _url_with_cursor(endpoint, cursor)
        request = urllib.request.Request(page_url, headers={"Accept": "application/json"})
        data = _request_json(request, timeout=10, label="records")
        if not isinstance(data, dict) or set(data) != {"records", "next_cursor"}:
            raise RegistryError("registry records response requires only 'records' and 'next_cursor'")
        page = data["records"]
        next_cursor = data["next_cursor"]
        if not isinstance(page, list) or len(page) > MAX_PAGE_SIZE:
            raise RegistryError("registry 'records' must be a list of at most 1000 records")
        if next_cursor is not None and (not isinstance(next_cursor, str) or not next_cursor or len(next_cursor) > 4096):
            raise RegistryError("registry 'next_cursor' must be null or a non-empty string")
        for item in page:
            if not isinstance(item, dict):
                raise RegistryError("registry record page contains a non-object")
            records.append(item)
            if len(records) > MAX_RECORDS_PER_QUERY:
                raise RegistryError("registry record query exceeded the 10000-record limit")
        if next_cursor is None:
            return records
        if next_cursor in seen_cursors:
            raise RegistryError("registry repeated a pagination cursor")
        seen_cursors.add(next_cursor)
        cursor = next_cursor


def _url_with_cursor(endpoint: str, cursor: str | None) -> str:
    split = urllib.parse.urlsplit(endpoint)
    query = [(key, value) for key, value in urllib.parse.parse_qsl(split.query) if key != "cursor"]
    if cursor is not None:
        query.append(("cursor", cursor))
    return urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, urllib.parse.urlencode(query), split.fragment))


def _request_json(request: urllib.request.Request, *, timeout: int, label: str) -> Any:
    method = request.get_method()
    has_idempotency_key = any(
        name.lower() == "idempotency-key" and bool(value) for name, value in request.header_items()
    )
    total_seconds = POST_TOTAL_DEADLINE_SECONDS if method == "POST" else GET_TOTAL_DEADLINE_SECONDS
    deadline = time.monotonic() + total_seconds
    last_error = RegistryError(f"registry request failed for {label}")
    for attempt in range(MAX_HTTP_ATTEMPTS):
        outcome = ""
        retry_headers: Any = None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise last_error
        try:
            with _open_registry_request(request, timeout=min(float(timeout), remaining)) as response:
                status = getattr(response, "status", 200)
                headers = getattr(response, "headers", None)
                if not isinstance(status, int) or not 200 <= status < 300:
                    outcome = str(status)
                    retry_headers = headers
                    last_error = RegistryError(f"registry returned HTTP {status} for {label}")
                else:
                    content_type = headers.get("Content-Type", "") if headers is not None else ""
                    if content_type.split(";", 1)[0].strip().lower() != "application/json":
                        raise RegistryError(f"registry returned unsupported Content-Type for {label}")
                    body = protocol_json._read_bounded(response, MAX_RESPONSE_BYTES)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise RegistryError(f"registry {label} response exceeds 16 MiB")
                    return load_protocol_json(body)
        except urllib.error.HTTPError as exc:
            outcome = str(exc.code)
            retry_headers = exc.headers
            last_error = RegistryError(f"registry returned HTTP {exc.code} for {label}")
            exc.close()
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            outcome = "network_error"
            last_error = RegistryError(str(exc))

        if attempt + 1 >= MAX_HTTP_ATTEMPTS or not retry_permitted(
            method, outcome, has_idempotency_key
        ):
            raise last_error
        delay = _retry_delay(retry_headers, attempt)
        if time.monotonic() + delay >= deadline:
            raise last_error
        time.sleep(delay)
    raise last_error


def _open_registry_request(request: urllib.request.Request, *, timeout: float) -> Any:
    return _REGISTRY_OPENER.open(request, timeout=timeout)  # noqa: S310 - operator-configured registry


def _retry_delay(headers: Any, attempt: int) -> float:
    raw = headers.get("Retry-After", "") if headers is not None else ""
    value = raw.strip() if isinstance(raw, str) else ""
    if value:
        try:
            seconds = int(value)
        except ValueError:
            try:
                when = parsedate_to_datetime(value)
                return max(0.0, float(when.timestamp() - time.time()))
            except (TypeError, ValueError, OverflowError):
                pass
        else:
            if seconds >= 0:
                return float(seconds)
    return 0.1 * float(1 << attempt)


def http_publish_record(base_url: str, token: str, record_json: bytes) -> dict[str, Any]:
    """Validate and submit one signed record with the protocol idempotency key."""
    payload = load_protocol_json(record_json)
    if not isinstance(payload, dict):
        raise RegistryError("record must be a JSON object")
    parse_record(payload)
    canonical = canonical_bytes(payload)
    endpoint = f"{base_url.rstrip('/')}/v1/records"
    request = urllib.request.Request(
        endpoint,
        data=record_json,
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": hashlib.sha256(canonical).hexdigest(),
        },
    )
    response = _request_json(request, timeout=15, label="record submission")
    if (
        not isinstance(response, dict)
        or set(response) != {"seq", "entry_hash"}
        or not isinstance(response.get("seq"), int)
        or isinstance(response.get("seq"), bool)
        or not 1 <= response["seq"] <= MAX_SAFE_INTEGER
        or not isinstance(response.get("entry_hash"), str)
        or re.fullmatch(r"[0-9a-f]{64}", response["entry_hash"]) is None
    ):
        raise RegistryError("registry returned a malformed submission response")
    return response


def _read_cache(path: Path) -> tuple[float, list[dict[str, Any]]] | None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        return None
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        return None
    try:
        data = protocol_json.loads_compatible(
            _read_regular_file_noatime(path, metadata).decode("utf-8")
        )
        fetched_at = float(data["fetched_at"])
        records = data["records"]
    except (UnicodeDecodeError, ValueError, KeyError, OSError):
        return None
    if not isinstance(records, list):
        return None
    if any(not isinstance(item, dict) for item in records):
        return None
    return fetched_at, records


def _write_cache(path: Path, fetched_at: float, records: list[dict[str, Any]]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(
            json.dumps({"fetched_at": fetched_at, "records": records}, separators=(",", ":")),
            encoding="utf-8",
        )
        temporary.replace(path)
    except OSError:
        temporary.unlink(missing_ok=True)


def _validate_read_only_state_directory(path: Path) -> bool:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False
    if path.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
        raise RegistryError("rollback state path is not a regular directory")
    if os.name != "nt":
        if stat.S_IMODE(metadata.st_mode) & 0o077:
            raise RegistryError(
                "rollback state directory permissions are too broad"
            )
        effective_uid = getattr(os, "geteuid", lambda: metadata.st_uid)()
        if metadata.st_uid != effective_uid:
            raise RegistryError(
                "rollback state directory owner does not match the effective user"
            )
    return True


def _read_regular_file_noatime(
    path: Path,
    expected: os.stat_result,
) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOATIME", 0)
    )
    descriptor = -1
    try:
        try:
            descriptor = protocol_json._open_regular(os.fspath(path), flags)
        except OSError as exc:
            noatime = getattr(os, "O_NOATIME", 0)
            if (
                not noatime
                or not flags & noatime
                or exc.errno
                not in {errno.EPERM, errno.EACCES, errno.EINVAL, errno.ENOTSUP}
            ):
                raise
            descriptor = protocol_json._open_regular(os.fspath(path), flags & ~noatime)
        opened = os.fstat(descriptor)
        if opened.st_size > protocol_json.MAX_INPUT_BYTES:
            raise protocol_json.ProtocolJSONSizeError("JSON input exceeds maximum size")
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino)
            != (expected.st_dev, expected.st_ino)
            or opened.st_size != expected.st_size
        ):
            raise OSError("file changed while opening")
        remaining = opened.st_size
        chunks: list[bytes] = []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise OSError("file changed while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise OSError("file changed while reading")
        after = os.fstat(descriptor)
        if (
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            != (
                opened.st_dev,
                opened.st_ino,
                opened.st_size,
                opened.st_mtime_ns,
            )
        ):
            raise OSError("file changed while reading")
        return b"".join(chunks)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
