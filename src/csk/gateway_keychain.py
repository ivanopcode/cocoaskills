"""Gateway credential custody, RFC 8785 JCS slot keys, .epoch tombstones, and OS secret stores.

Security invariants:
- Canonical slot key is ``SHA256(JCS([id, normalized_base_url, normalized_broker_url_or_empty,
  normalized_issuer, client_id]))`` per RFC 8785.
- Non-secret ``state/gateways/<id>.epoch`` (``0600``, atomic temp+fsync+rename) tracks
  ``{epoch, login_generation, revoked}`` and is bumped BEFORE OS Keychain deletion.
- Any disagreement between ``.epoch`` and OS secret store fails closed.
- Zero secrets are ever placed in subprocess ``argv`` (macOS ``Security.framework`` via ``ctypes``,
  Windows ``advapi32.dll`` with immutable generation-tagged chunked manifests >2,000B + SHA-256,
  Linux ``secret-tool`` via stdin + documented Tier 1 ``0600`` file fallback refused in hardened).
"""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
import contextlib
import ctypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Protocol, runtime_checkable

from . import identifiers, protocol_json, transactions
from .gateway_config import GatewayProfile, normalize_gateway_url

EPOCH_SCHEMA_VERSION = 1
DEFAULT_KEYCHAIN_SERVICE = "csk.gateway"

STATIC_SECRET_PAYLOAD_KIND = "static_secret"
CUSTODY_TIER_TIER1_SAME_UID = "tier1_same_uid_scripting"
CUSTODY_TIER_TIER2_APP_BOUND = "tier2_app_bound_keychain"
CUSTODY_TIER_TIER3_HARDWARE = "tier3_hardware_non_exportable"
CUSTODY_TIER_RANK: dict[str, int] = {
    CUSTODY_TIER_TIER1_SAME_UID: 1,
    CUSTODY_TIER_TIER2_APP_BOUND: 2,
    CUSTODY_TIER_TIER3_HARDWARE: 3,
}


def check_custody_tier(actual_tier: str, min_custody_tier: str | None) -> None:
    """Fail closed with ``custody_tier_insufficient`` if ``actual_tier`` is below ``min_custody_tier``."""
    if not min_custody_tier:
        return
    actual_rank = CUSTODY_TIER_RANK.get(actual_tier)
    required_rank = CUSTODY_TIER_RANK.get(min_custody_tier)
    if actual_rank is None or required_rank is None or actual_rank < required_rank:
        raise GatewayKeychainError(
            "custody_tier_insufficient",
            f"custody tier {actual_tier!r} does not satisfy required minimum {min_custody_tier!r}",
        )

WINDOWS_CRED_MAX_BLOB_BYTES = 2560
WINDOWS_CHUNK_THRESHOLD_BYTES = 2000
WINDOWS_CHUNK_SIZE_BYTES = 1800
WINDOWS_MANIFEST_FORMAT = "csk-wincred-manifest/1"

_MAX_SECRET_PAYLOAD_BYTES = 256 * 1024  # 256 KiB hard ceiling for serialized OAuth session


class GatewayKeychainError(ValueError):
    """Typed gateway credential custody / secret-store error carrying a stable machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# RFC 8785 JSON Canonicalization Scheme (JCS) & Canonical Slot Key
# ---------------------------------------------------------------------------

def _jcs_escape_string(value: str) -> str:
    out = ['"']
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise GatewayKeychainError("gateway_custody_mismatch", "lone Unicode surrogate forbidden in JCS")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(value: float) -> str:
    """Format a finite IEEE-754 float per RFC 8785 Section 3.2.2.3 (ES6 Number.toString)."""
    if not math.isfinite(value):
        raise GatewayKeychainError("gateway_custody_mismatch", "non-finite float forbidden in JCS")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) <= (1 << 53):
        return str(int(value))

    sign = "-" if value < 0 else ""
    raw = repr(abs(value)).lower()
    if "e" in raw:
        mantissa_str, exp_str = raw.split("e", 1)
        exp = int(exp_str)
    else:
        mantissa_str = raw
        exp = 0
    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".", 1)
        digits = int_part + frac_part
        decimal_pos = len(int_part) + exp
    else:
        digits = mantissa_str
        decimal_pos = len(mantissa_str) + exp

    stripped_lead = digits.lstrip("0")
    decimal_pos -= len(digits) - len(stripped_lead)
    digits = stripped_lead.rstrip("0")
    k = len(digits)
    n = decimal_pos

    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        mant = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
        exp_val = n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        body = f"{mant}e{exp_sign}{abs(exp_val)}"
    return sign + body


def _jcs_encode(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _jcs_format_float(value)
    if isinstance(value, str):
        return _jcs_escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda pair: pair[0].encode("utf-16-be"))
        parts: list[str] = []
        for k, v in items:
            if not isinstance(k, str):
                raise GatewayKeychainError("gateway_custody_mismatch", "JCS object keys must be strings")
            parts.append(f"{_jcs_escape_string(k)}:{_jcs_encode(v)}")
        return "{" + ",".join(parts) + "}"
    raise GatewayKeychainError("gateway_custody_mismatch", f"unsupported JCS type: {type(value).__name__}")


def jcs_canonicalize(value: Any) -> bytes:
    """Serialize ``value`` according to RFC 8785 JCS and return UTF-8 bytes."""
    return _jcs_encode(value).encode("utf-8")


def compute_slot_key(
    gateway_id: str,
    base_url: str | None,
    broker_url: str | None,
    issuer: str,
    client_id: str,
) -> str:
    """Compute canonical RFC 8785 JCS slot key:

    ``SHA256(JCS([id, normalized_base_url, normalized_broker_url_or_empty, normalized_issuer, client_id]))``.
    """
    norm_base = normalize_gateway_url(base_url, field_name="url") if base_url else ""
    norm_broker = normalize_gateway_url(broker_url, field_name="connect_relay.broker_url") if broker_url else ""
    norm_issuer = normalize_gateway_url(issuer, field_name="auth.issuer") if issuer else ""
    canonical = jcs_canonicalize([gateway_id, norm_base, norm_broker, norm_issuer, client_id])
    return hashlib.sha256(canonical).hexdigest()


def slot_key_for_gateway(gateway: GatewayProfile) -> str:
    """Compute the canonical Keychain slot key for a validated ``GatewayProfile``."""
    broker_url = gateway.connect_relay.broker_url if gateway.connect_relay is not None else None
    return compute_slot_key(
        gateway.id,
        gateway.url,
        broker_url,
        gateway.auth.issuer,
        gateway.auth.client_id,
    )


def keychain_service_for_gateway(gateway: GatewayProfile) -> str:
    """Return the OS secret store service identifier for ``gateway``."""
    if gateway.keychain_namespace:
        return f"{DEFAULT_KEYCHAIN_SERVICE}.{gateway.keychain_namespace}"
    return DEFAULT_KEYCHAIN_SERVICE


def keychain_account_for_slot(slot_key: str) -> str:
    """Return the non-secret OS secret store account key for ``slot_key``."""
    return f"slot:{slot_key}"


# ---------------------------------------------------------------------------
# Custody Data Models
# ---------------------------------------------------------------------------

def _utc_now_iso(now: float | None = None) -> str:
    ts = time.time() if now is None else now
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _coerce_int_seconds(value: Any, *, code: str, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GatewayKeychainError(code, f"malformed integer timestamp field {field_name}")
    if isinstance(value, float) and not math.isfinite(value):
        raise GatewayKeychainError(code, f"non-finite timestamp field {field_name}")
    return int(value)


@dataclass(frozen=True)
class GatewayEpochState:
    """Non-secret custody state stored in ``state/gateways/<id>.epoch``."""

    gateway_id: str
    slot_key: str
    epoch: int
    login_generation: int
    revoked: bool
    updated_at: str
    logged_in_at: str | None = None
    expires_at: int | None = None
    storage_tier: str = "os_keychain"
    bound_account_id: str | None = None
    schema_version: int = EPOCH_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.expires_at is not None:
            object.__setattr__(
                self,
                "expires_at",
                _coerce_int_seconds(self.expires_at, code="gateway_custody_mismatch", field_name="expires_at"),
            )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "gateway_id": self.gateway_id,
            "slot_key": self.slot_key,
            "epoch": self.epoch,
            "login_generation": self.login_generation,
            "revoked": self.revoked,
            "updated_at": self.updated_at,
            "logged_in_at": self.logged_in_at,
            "expires_at": int(self.expires_at) if self.expires_at is not None else None,
            "storage_tier": self.storage_tier,
        }
        if self.bound_account_id is not None:
            out["bound_account_id"] = self.bound_account_id
        return out

    @classmethod
    def from_dict(cls, raw: Any) -> GatewayEpochState:
        if not isinstance(raw, dict):
            raise GatewayKeychainError("gateway_custody_mismatch", "epoch record must be a JSON object")
        sv = raw.get("schema_version")
        if type(sv) is not int or sv != EPOCH_SCHEMA_VERSION:
            raise GatewayKeychainError("gateway_custody_mismatch", "unsupported epoch schema_version")
        gw_id = raw.get("gateway_id")
        slot_key = raw.get("slot_key")
        epoch = raw.get("epoch")
        login_gen = raw.get("login_generation")
        revoked = raw.get("revoked")
        updated_at = raw.get("updated_at")
        logged_in_at = raw.get("logged_in_at")
        expires_at = raw.get("expires_at")
        storage_tier = raw.get("storage_tier", "os_keychain")
        bound_account_id = raw.get("bound_account_id")
        if (
            not isinstance(gw_id, str)
            or not identifiers.is_valid_identifier(gw_id)
            or not isinstance(slot_key, str)
            or len(slot_key) != 64
            or type(epoch) is not int
            or epoch < 0
            or type(login_gen) is not int
            or login_gen < 0
            or not isinstance(revoked, bool)
            or not isinstance(updated_at, str)
            or not updated_at
            or (logged_in_at is not None and not isinstance(logged_in_at, str))
            or (
                expires_at is not None
                and (
                    isinstance(expires_at, bool)
                    or not isinstance(expires_at, (int, float))
                    or (isinstance(expires_at, float) and not math.isfinite(expires_at))
                )
            )
            or not isinstance(storage_tier, str)
            or (bound_account_id is not None and (not isinstance(bound_account_id, str) or not bound_account_id))
        ):
            raise GatewayKeychainError("gateway_custody_mismatch", "malformed epoch record fields")
        return cls(
            gateway_id=gw_id,
            slot_key=slot_key,
            epoch=epoch,
            login_generation=login_gen,
            revoked=revoked,
            updated_at=updated_at,
            logged_in_at=logged_in_at,
            expires_at=int(expires_at) if expires_at is not None else None,
            storage_tier=storage_tier,
            bound_account_id=bound_account_id,
            schema_version=sv,
        )


def compute_bound_account_id(secret: GatewaySessionSecret) -> str:
    """Compute a non-secret SHA-256 fingerprint of a session's bound OAuth identity."""
    canonical = jcs_canonicalize(
        [
            secret.subject or "",
            secret.issuer or "",
            secret.audience or "",
            sorted(secret.granted_scopes),
        ]
    )
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class GatewaySessionSecret:
    """Secret OAuth token payload stored strictly in the OS secret store.

    ``__repr__`` redacts token material so tracebacks and logs never leak secrets.
    """

    slot_key: str
    gateway_id: str
    epoch: int
    login_generation: int
    access_token: str
    refresh_token: str | None
    token_type: str
    expires_at: int
    issued_at: int
    subject: str
    issuer: str
    audience: str | None = None
    granted_scopes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.expires_at is not None:
            object.__setattr__(
                self,
                "expires_at",
                _coerce_int_seconds(self.expires_at, code="gateway_keychain_corrupt", field_name="expires_at"),
            )
        object.__setattr__(
            self,
            "issued_at",
            _coerce_int_seconds(self.issued_at, code="gateway_keychain_corrupt", field_name="issued_at"),
        )

    def __repr__(self) -> str:
        return (
            f"GatewaySessionSecret(gateway_id={self.gateway_id!r}, epoch={self.epoch}, "
            f"login_generation={self.login_generation}, subject={self.subject!r}, "
            f"expires_at={self.expires_at!r}, access_token='<redacted>', "
            f"refresh_token={'<redacted>' if self.refresh_token else None})"
        )

    def is_expired(self, now: float | None = None, *, leeway_seconds: float = 60.0) -> bool:
        if self.expires_at is None:
            return False
        current = time.time() if now is None else now
        return current >= (self.expires_at - leeway_seconds)

    def to_payload_bytes(self) -> bytes:
        doc = {
            "schema_version": 1,
            "slot_key": self.slot_key,
            "gateway_id": self.gateway_id,
            "epoch": self.epoch,
            "login_generation": self.login_generation,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "token_type": self.token_type,
            "expires_at": int(self.expires_at) if self.expires_at is not None else None,
            "issued_at": int(self.issued_at),
            "subject": self.subject,
            "issuer": self.issuer,
            "audience": self.audience,
            "granted_scopes": list(self.granted_scopes),
        }
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(raw) > _MAX_SECRET_PAYLOAD_BYTES:
            raise GatewayKeychainError("gateway_keychain_corrupt", "secret payload exceeds maximum size")
        return raw

    @classmethod
    def from_payload_bytes(cls, raw: bytes) -> GatewaySessionSecret:
        if len(raw) > _MAX_SECRET_PAYLOAD_BYTES:
            raise GatewayKeychainError("gateway_keychain_corrupt", "secret payload exceeds maximum size")
        try:
            doc = protocol_json.loads(raw)
        except protocol_json.ProtocolJSONError as exc:
            raise GatewayKeychainError("gateway_keychain_corrupt", "invalid JSON in secret store") from exc
        if not isinstance(doc, dict) or doc.get("schema_version") != 1:
            raise GatewayKeychainError("gateway_keychain_corrupt", "unsupported secret payload schema")
        try:
            slot_key = doc["slot_key"]
            gw_id = doc["gateway_id"]
            epoch = doc["epoch"]
            login_gen = doc["login_generation"]
            access_token = doc["access_token"]
            refresh_token = doc.get("refresh_token")
            token_type = doc.get("token_type", "Bearer")
            expires_at = doc["expires_at"]
            issued_at = doc["issued_at"]
            subject = doc["subject"]
            issuer = doc["issuer"]
            audience = doc.get("audience")
            granted_scopes = doc.get("granted_scopes", [])
        except KeyError as exc:
            raise GatewayKeychainError("gateway_keychain_corrupt", "missing required secret payload field") from exc
        if (
            not isinstance(slot_key, str)
            or len(slot_key) != 64
            or not isinstance(gw_id, str)
            or type(epoch) is not int
            or epoch < 0
            or type(login_gen) is not int
            or login_gen < 0
            or not isinstance(access_token, str)
            or not access_token
            or (refresh_token is not None and not isinstance(refresh_token, str))
            or not isinstance(token_type, str)
            or isinstance(expires_at, bool)
            or not isinstance(expires_at, (int, float))
            or (isinstance(expires_at, float) and not math.isfinite(expires_at))
            or isinstance(issued_at, bool)
            or not isinstance(issued_at, (int, float))
            or (isinstance(issued_at, float) and not math.isfinite(issued_at))
            or not isinstance(subject, str)
            or not subject
            or not isinstance(issuer, str)
            or (audience is not None and not isinstance(audience, str))
            or not isinstance(granted_scopes, list)
            or not all(isinstance(s, str) for s in granted_scopes)
        ):
            raise GatewayKeychainError("gateway_keychain_corrupt", "malformed secret payload field types")
        return cls(
            slot_key=slot_key,
            gateway_id=gw_id,
            epoch=epoch,
            login_generation=login_gen,
            access_token=access_token,
            refresh_token=refresh_token,
            token_type=token_type,
            expires_at=int(expires_at),
            issued_at=int(issued_at),
            subject=subject,
            issuer=issuer,
            audience=audience,
            granted_scopes=tuple(granted_scopes),
        )


def _validate_static_secret_value(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        raise GatewayKeychainError("gateway_keychain_corrupt", f"{field_name} must be a non-empty string")
    if len(value) > 65_536 or len(value.encode("utf-8")) > 65_536:
        raise GatewayKeychainError("gateway_keychain_corrupt", f"{field_name} exceeds maximum length")
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in value):
        raise GatewayKeychainError(
            "gateway_keychain_corrupt",
            f"{field_name} must contain only single-line printable ASCII characters",
        )
    return value


def _normalize_static_secret_prefix(prefix: Any) -> str:
    if not isinstance(prefix, str) or not prefix:
        raise GatewayKeychainError(
            "gateway_keychain_corrupt",
            f"static secret key/prefix must be a non-empty string: {prefix!r}",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in prefix):
        raise GatewayKeychainError(
            "gateway_keychain_corrupt",
            f"static secret key/prefix contains invalid characters: {prefix!r}",
        )
    if prefix.startswith("/"):
        return "/" if prefix == "/" else "/" + prefix.strip("/")
    if not identifiers.is_valid_identifier(prefix):
        raise GatewayKeychainError(
            "gateway_keychain_corrupt",
            f"static secret key must be a '/' path prefix or valid identifier: {prefix!r}",
        )
    return prefix


@dataclass(frozen=True)
class GatewayStaticSecret:
    """Static secret payload stored strictly in the OS secret store under the canonical JCS slot.

    Supports both a primary static secret and an optional per-prefix secret map.
    ``__repr__`` redacts all secret material so tracebacks and logs never leak secrets.
    """

    slot_key: str
    gateway_id: str
    epoch: int
    login_generation: int
    secret: str = ""
    prefix_secrets: dict[str, str] = field(default_factory=dict)
    updated_at: int = 0
    custody_tier: str = CUSTODY_TIER_TIER1_SAME_UID

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "updated_at",
            _coerce_int_seconds(self.updated_at, code="gateway_keychain_corrupt", field_name="updated_at"),
        )
        if not isinstance(self.secret, str):
            raise GatewayKeychainError("gateway_keychain_corrupt", "static secret must be a string")
        if self.secret:
            _validate_static_secret_value(self.secret, field_name="secret")
        if not isinstance(self.prefix_secrets, Mapping):
            raise GatewayKeychainError("gateway_keychain_corrupt", "prefix_secrets must be a mapping")
        cleaned_prefixes: dict[str, str] = {}
        for raw_prefix, raw_val in self.prefix_secrets.items():
            norm_prefix = _normalize_static_secret_prefix(raw_prefix)
            cleaned_val = _validate_static_secret_value(raw_val, field_name=f"prefix_secrets[{norm_prefix!r}]")
            cleaned_prefixes[norm_prefix] = cleaned_val
        object.__setattr__(self, "prefix_secrets", cleaned_prefixes)
        if not self.secret and not cleaned_prefixes:
            raise GatewayKeychainError(
                "gateway_keychain_corrupt",
                "static secret record must contain a primary secret or at least one prefix secret",
            )
        if not isinstance(self.custody_tier, str) or not self.custody_tier:
            raise GatewayKeychainError("gateway_keychain_corrupt", "custody_tier must be a non-empty string")

    def __repr__(self) -> str:
        prefixes = sorted(self.prefix_secrets.keys())
        return (
            f"GatewayStaticSecret(gateway_id={self.gateway_id!r}, epoch={self.epoch}, "
            f"login_generation={self.login_generation}, custody_tier={self.custody_tier!r}, "
            f"has_primary={bool(self.secret)}, prefixes={prefixes!r}, secret='<redacted>')"
        )

    def secret_for_prefix(
        self,
        provider_prefix: str | None = None,
        *,
        secret_key: str | None = None,
    ) -> str | None:
        """Return the real secret bound to ``provider_prefix`` / ``secret_key``, falling back to primary."""
        if provider_prefix is not None:
            norm = _normalize_static_secret_prefix(provider_prefix)
            if norm in self.prefix_secrets:
                return self.prefix_secrets[norm]
        if secret_key is not None:
            norm_key = _normalize_static_secret_prefix(secret_key)
            if norm_key in self.prefix_secrets:
                return self.prefix_secrets[norm_key]
        return self.secret if self.secret else None

    def all_secrets(self) -> tuple[str, ...]:
        """Return a deterministic deduplicated tuple of all active secrets in this record."""
        seen: set[str] = set()
        ordered: list[str] = []
        if self.secret and self.secret not in seen:
            seen.add(self.secret)
            ordered.append(self.secret)
        for prefix in sorted(self.prefix_secrets):
            val = self.prefix_secrets[prefix]
            if val and val not in seen:
                seen.add(val)
                ordered.append(val)
        return tuple(ordered)

    def to_payload_bytes(self) -> bytes:
        doc: dict[str, Any] = {
            "schema_version": 1,
            "kind": STATIC_SECRET_PAYLOAD_KIND,
            "slot_key": self.slot_key,
            "gateway_id": self.gateway_id,
            "epoch": self.epoch,
            "login_generation": self.login_generation,
            "secret": self.secret,
            "prefix_secrets": dict(sorted(self.prefix_secrets.items())),
            "updated_at": int(self.updated_at),
            "custody_tier": self.custody_tier,
        }
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(raw) > _MAX_SECRET_PAYLOAD_BYTES:
            raise GatewayKeychainError("gateway_keychain_corrupt", "static secret payload exceeds maximum size")
        return raw

    @classmethod
    def from_payload_bytes(cls, raw: bytes) -> GatewayStaticSecret:
        if len(raw) > _MAX_SECRET_PAYLOAD_BYTES:
            raise GatewayKeychainError("gateway_keychain_corrupt", "static secret payload exceeds maximum size")
        try:
            doc = protocol_json.loads(raw)
        except protocol_json.ProtocolJSONError as exc:
            raise GatewayKeychainError("gateway_keychain_corrupt", "invalid JSON in secret store") from exc
        if (
            not isinstance(doc, dict)
            or doc.get("schema_version") != 1
            or doc.get("kind") != STATIC_SECRET_PAYLOAD_KIND
        ):
            raise GatewayKeychainError("gateway_keychain_corrupt", "unsupported static secret payload schema")
        try:
            slot_key = doc["slot_key"]
            gw_id = doc["gateway_id"]
            epoch = doc["epoch"]
            login_gen = doc["login_generation"]
            secret_val = doc.get("secret", "")
            prefix_secrets_raw = doc.get("prefix_secrets", {})
            updated_at = doc.get("updated_at", 0)
            custody_tier = doc.get("custody_tier", CUSTODY_TIER_TIER1_SAME_UID)
        except KeyError as exc:
            raise GatewayKeychainError(
                "gateway_keychain_corrupt",
                "missing required static secret payload field",
            ) from exc
        if (
            not isinstance(slot_key, str)
            or len(slot_key) != 64
            or not isinstance(gw_id, str)
            or type(epoch) is not int
            or epoch < 0
            or type(login_gen) is not int
            or login_gen < 0
            or not isinstance(secret_val, str)
            or not isinstance(prefix_secrets_raw, dict)
            or isinstance(updated_at, bool)
            or not isinstance(updated_at, (int, float))
            or (isinstance(updated_at, float) and not math.isfinite(updated_at))
            or not isinstance(custody_tier, str)
            or not custody_tier
        ):
            raise GatewayKeychainError("gateway_keychain_corrupt", "malformed static secret payload field types")
        return cls(
            slot_key=slot_key,
            gateway_id=gw_id,
            epoch=epoch,
            login_generation=login_gen,
            secret=secret_val,
            prefix_secrets=prefix_secrets_raw,
            updated_at=int(updated_at),
            custody_tier=custody_tier,
        )


@dataclass(frozen=True)
class GatewayCustodyMetadata:
    """Strictly non-secret offline custody inspection summary for CLI status & doctor."""

    gateway_id: str
    slot_key_prefix: str
    authenticated: bool
    revoked: bool
    epoch: int
    login_generation: int
    storage_tier: str
    logged_in_at: str | None
    updated_at: str | None
    expires_at: int | None
    age_seconds: int | None
    expired: bool
    healthy: bool
    issue: str | None = None
    custody_tier: str = CUSTODY_TIER_TIER1_SAME_UID

    def __post_init__(self) -> None:
        if self.expires_at is not None:
            object.__setattr__(
                self,
                "expires_at",
                _coerce_int_seconds(self.expires_at, code="gateway_custody_mismatch", field_name="expires_at"),
            )
        if self.age_seconds is not None:
            object.__setattr__(
                self,
                "age_seconds",
                max(
                    0,
                    _coerce_int_seconds(self.age_seconds, code="gateway_custody_mismatch", field_name="age_seconds"),
                ),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "gateway_id": self.gateway_id,
            "slot_key_prefix": self.slot_key_prefix,
            "authenticated": self.authenticated,
            "revoked": self.revoked,
            "epoch": self.epoch,
            "login_generation": self.login_generation,
            "storage_tier": self.storage_tier,
            "custody_tier": self.custody_tier,
            "logged_in_at": self.logged_in_at,
            "updated_at": self.updated_at,
            "expires_at": int(self.expires_at) if self.expires_at is not None else None,
            "age_seconds": int(self.age_seconds) if self.age_seconds is not None else None,
            "expired": self.expired,
            "healthy": self.healthy,
            "issue": self.issue,
        }


# ---------------------------------------------------------------------------
# Secret Store Backend Protocol & Platform Implementations
# ---------------------------------------------------------------------------

@runtime_checkable
class SecretStoreBackend(Protocol):
    """Cross-platform secret storage backend contract (zero argv secrets)."""

    @property
    def tier(self) -> str:
        """Non-secret storage tier label (e.g. ``os_keychain``, ``tier1_file``)."""
        ...

    def get(self, service: str, account: str) -> bytes | None:
        ...

    def set(self, service: str, account: str, payload: bytes) -> None:
        ...

    def delete(self, service: str, account: str) -> bool:
        ...


class InMemorySecretBackend:
    """Deterministic in-memory secret backend for unit/integration tests."""

    def __init__(self, *, tier: str = "os_keychain") -> None:
        self._tier = tier
        self._items: dict[tuple[str, str], bytes] = {}
        self.events: list[tuple[str, str, str]] = []

    @property
    def tier(self) -> str:
        return self._tier

    def get(self, service: str, account: str) -> bytes | None:
        self.events.append(("get", service, account))
        return self._items.get((service, account))

    def set(self, service: str, account: str, payload: bytes) -> None:
        self.events.append(("set", service, account))
        self._items[(service, account)] = bytes(payload)

    def delete(self, service: str, account: str) -> bool:
        self.events.append(("delete", service, account))
        return self._items.pop((service, account), None) is not None


SubprocessRunner = Callable[..., subprocess.CompletedProcess[bytes]]


def _default_subprocess_runner(
    argv: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        argv,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _validate_store_label(value: str, name: str) -> str:
    if (
        not value
        or len(value) > 256
        or any(ch in value for ch in ('"', "'", "\\", "\n", "\r", "\0"))
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise GatewayKeychainError("gateway_keychain_corrupt", f"invalid keychain {name}")
    return value


ERR_SEC_SUCCESS = 0
ERR_SEC_AUTH_FAILED = -25293
ERR_SEC_DUPLICATE_ITEM = -25299
ERR_SEC_ITEM_NOT_FOUND = -25300
ERR_SEC_INTERACTION_NOT_ALLOWED = -25308
K_CF_STRING_ENCODING_UTF8 = 0x08000100


@runtime_checkable
class MacOSSecurityFrameworkAPI(Protocol):
    """Injectable ctypes interface for macOS CoreFoundation + Security.framework."""

    kCFTypeDictionaryKeyCallBacks: int
    kCFTypeDictionaryValueCallBacks: int
    kCFBooleanTrue: int
    kSecClass: int
    kSecClassGenericPassword: int
    kSecAttrService: int
    kSecAttrAccount: int
    kSecValueData: int
    kSecReturnData: int
    kSecMatchLimit: int
    kSecMatchLimitOne: int

    def CFStringCreateWithBytes(
        self, alloc: Any, data: bytes, num_bytes: int, encoding: int, is_ext: bool
    ) -> int | None: ...

    def CFDataCreate(self, alloc: Any, data: bytes, length: int) -> int | None: ...

    def CFDataGetLength(self, cf_data: int) -> int: ...

    def CFDataGetBytePtr(self, cf_data: int) -> int | None: ...

    def CFDictionaryCreateMutable(
        self, alloc: Any, capacity: int, key_cb: int, val_cb: int
    ) -> int | None: ...

    def CFDictionarySetValue(self, cf_dict: int, key: int, value: int) -> None: ...

    def CFRelease(self, cf_ref: int) -> None: ...

    def SecItemAdd(self, attributes: int, result: Any) -> int: ...

    def SecItemCopyMatching(self, query: int, result: Any) -> int: ...

    def SecItemUpdate(self, query: int, attributes_to_update: int) -> int: ...

    def SecItemDelete(self, query: int) -> int: ...

    def read_bytes(self, ptr: int, length: int) -> bytes: ...


class CtypesMacOSSecurityFrameworkAPI:
    """Native macOS CoreFoundation + Security.framework ``ctypes`` bindings."""

    def __init__(self) -> None:
        if sys.platform != "darwin":
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                "macOS Security.framework is only available on macOS",
            )
        try:
            cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        except OSError as exc:
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                f"failed to load macOS Security.framework: {exc}",
            ) from exc

        self._cf = cf
        self._sec = sec

        cf.CFStringCreateWithBytes.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_ssize_t,
            ctypes.c_uint32,
            ctypes.c_bool,
        ]
        cf.CFStringCreateWithBytes.restype = ctypes.c_void_p

        cf.CFDataCreate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ssize_t]
        cf.CFDataCreate.restype = ctypes.c_void_p

        cf.CFDataGetLength.argtypes = [ctypes.c_void_p]
        cf.CFDataGetLength.restype = ctypes.c_ssize_t

        cf.CFDataGetBytePtr.argtypes = [ctypes.c_void_p]
        cf.CFDataGetBytePtr.restype = ctypes.c_void_p

        cf.CFDictionaryCreateMutable.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ssize_t,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        cf.CFDictionaryCreateMutable.restype = ctypes.c_void_p

        cf.CFDictionarySetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        cf.CFDictionarySetValue.restype = None

        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cf.CFRelease.restype = None

        sec.SecItemAdd.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        sec.SecItemAdd.restype = ctypes.c_int32

        sec.SecItemCopyMatching.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        sec.SecItemCopyMatching.restype = ctypes.c_int32

        sec.SecItemUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        sec.SecItemUpdate.restype = ctypes.c_int32

        sec.SecItemDelete.argtypes = [ctypes.c_void_p]
        sec.SecItemDelete.restype = ctypes.c_int32

        self.kCFTypeDictionaryKeyCallBacks = ctypes.addressof(
            ctypes.c_byte.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
        )
        self.kCFTypeDictionaryValueCallBacks = ctypes.addressof(
            ctypes.c_byte.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
        )
        self.kCFBooleanTrue = int(ctypes.c_void_p.in_dll(cf, "kCFBooleanTrue").value or 0)
        self.kSecClass = int(ctypes.c_void_p.in_dll(sec, "kSecClass").value or 0)
        self.kSecClassGenericPassword = int(
            ctypes.c_void_p.in_dll(sec, "kSecClassGenericPassword").value or 0
        )
        self.kSecAttrService = int(ctypes.c_void_p.in_dll(sec, "kSecAttrService").value or 0)
        self.kSecAttrAccount = int(ctypes.c_void_p.in_dll(sec, "kSecAttrAccount").value or 0)
        self.kSecValueData = int(ctypes.c_void_p.in_dll(sec, "kSecValueData").value or 0)
        self.kSecReturnData = int(ctypes.c_void_p.in_dll(sec, "kSecReturnData").value or 0)
        self.kSecMatchLimit = int(ctypes.c_void_p.in_dll(sec, "kSecMatchLimit").value or 0)
        self.kSecMatchLimitOne = int(ctypes.c_void_p.in_dll(sec, "kSecMatchLimitOne").value or 0)

        self.CFStringCreateWithBytes = cf.CFStringCreateWithBytes
        self.CFDataCreate = cf.CFDataCreate
        self.CFDataGetLength = cf.CFDataGetLength
        self.CFDataGetBytePtr = cf.CFDataGetBytePtr
        self.CFDictionaryCreateMutable = cf.CFDictionaryCreateMutable
        self.CFDictionarySetValue = cf.CFDictionarySetValue
        self.CFRelease = cf.CFRelease
        self.SecItemAdd = sec.SecItemAdd
        self.SecItemCopyMatching = sec.SecItemCopyMatching
        self.SecItemUpdate = sec.SecItemUpdate
        self.SecItemDelete = sec.SecItemDelete

    def read_bytes(self, ptr: int, length: int) -> bytes:
        if length <= 0 or not ptr:
            return b""
        return ctypes.string_at(ptr, length)


class MacOSKeychainBackend:
    """Native macOS Keychain backend using ``Security.framework`` via ``ctypes``.

    Directly invokes ``SecItemAdd`` / ``SecItemCopyMatching`` / ``SecItemUpdate`` /
    ``SecItemDelete`` with zero subprocess spawning, zero ``argv`` secrets, and clean
    support for payloads larger than 4,096 bytes. ``errSecInteractionNotAllowed``
    (-25308) and ``errSecAuthFailed`` (-25293) map deterministically to
    ``gateway_keychain_locked``; any non-zero status other than ``errSecItemNotFound``
    (-25300) fails closed.
    """

    def __init__(
        self,
        *,
        api: MacOSSecurityFrameworkAPI | None = None,
    ) -> None:
        self._api: MacOSSecurityFrameworkAPI | None = api

    def _get_api(self) -> MacOSSecurityFrameworkAPI:
        if self._api is None:
            self._api = CtypesMacOSSecurityFrameworkAPI()
        return self._api

    @property
    def tier(self) -> str:
        return "os_keychain"

    @staticmethod
    def _raise_osstatus(op: str, status: int) -> None:
        if status in {ERR_SEC_INTERACTION_NOT_ALLOWED, ERR_SEC_AUTH_FAILED}:
            raise GatewayKeychainError(
                "gateway_keychain_locked",
                f"macOS Keychain is locked or authentication failed (OSStatus {status}); unlock keychain first",
            )
        raise GatewayKeychainError(
            "gateway_keychain_unavailable",
            f"macOS Security.framework {op} failed (OSStatus {status})",
        )

    def _make_cf_string(self, api: MacOSSecurityFrameworkAPI, text: str, owned: list[int]) -> int:
        raw = text.encode("utf-8")
        ref = api.CFStringCreateWithBytes(None, raw, len(raw), K_CF_STRING_ENCODING_UTF8, False)
        if not ref:
            raise GatewayKeychainError("gateway_keychain_unavailable", "CFStringCreateWithBytes returned NULL")
        ref_int = int(ref)
        owned.append(ref_int)
        return ref_int

    def _make_cf_data(self, api: MacOSSecurityFrameworkAPI, payload: bytes, owned: list[int]) -> int:
        ref = api.CFDataCreate(None, payload, len(payload))
        if not ref:
            raise GatewayKeychainError("gateway_keychain_unavailable", "CFDataCreate returned NULL")
        ref_int = int(ref)
        owned.append(ref_int)
        return ref_int

    def _make_cf_dict(
        self,
        api: MacOSSecurityFrameworkAPI,
        items: list[tuple[int, int]],
        owned: list[int],
    ) -> int:
        ref = api.CFDictionaryCreateMutable(
            None,
            len(items),
            api.kCFTypeDictionaryKeyCallBacks,
            api.kCFTypeDictionaryValueCallBacks,
        )
        if not ref:
            raise GatewayKeychainError("gateway_keychain_unavailable", "CFDictionaryCreateMutable returned NULL")
        ref_int = int(ref)
        owned.append(ref_int)
        for key, val in items:
            api.CFDictionarySetValue(ref_int, key, val)
        return ref_int

    @staticmethod
    def _release_all(api: MacOSSecurityFrameworkAPI, refs: list[int]) -> None:
        for ref in reversed(refs):
            if ref:
                try:
                    api.CFRelease(ref)
                except Exception:
                    pass

    def get(self, service: str, account: str) -> bytes | None:
        svc = _validate_store_label(service, "service")
        acct = _validate_store_label(account, "account")
        api = self._get_api()
        owned: list[int] = []
        try:
            svc_cf = self._make_cf_string(api, svc, owned)
            acct_cf = self._make_cf_string(api, acct, owned)
            query = self._make_cf_dict(
                api,
                [
                    (api.kSecClass, api.kSecClassGenericPassword),
                    (api.kSecAttrService, svc_cf),
                    (api.kSecAttrAccount, acct_cf),
                    (api.kSecReturnData, api.kCFBooleanTrue),
                    (api.kSecMatchLimit, api.kSecMatchLimitOne),
                ],
                owned,
            )
            result_ref = ctypes.c_void_p(0)
            status = int(api.SecItemCopyMatching(query, ctypes.byref(result_ref)))
            if status == ERR_SEC_ITEM_NOT_FOUND:
                return None
            if status != ERR_SEC_SUCCESS:
                self._raise_osstatus("SecItemCopyMatching", status)
            data_ref = int(result_ref.value or 0)
            if not data_ref:
                return None
            owned.append(data_ref)
            length = int(api.CFDataGetLength(data_ref))
            if length < 0 or length > _MAX_SECRET_PAYLOAD_BYTES:
                raise GatewayKeychainError(
                    "gateway_keychain_corrupt",
                    f"macOS Keychain returned invalid payload length {length}",
                )
            if length == 0:
                return b""
            ptr = api.CFDataGetBytePtr(data_ref)
            if not ptr:
                raise GatewayKeychainError(
                    "gateway_keychain_corrupt",
                    "macOS Keychain CFDataGetBytePtr returned NULL for non-empty payload",
                )
            return api.read_bytes(int(ptr), length)
        finally:
            self._release_all(api, owned)

    def set(self, service: str, account: str, payload: bytes) -> None:
        svc = _validate_store_label(service, "service")
        acct = _validate_store_label(account, "account")
        if len(payload) > _MAX_SECRET_PAYLOAD_BYTES:
            raise GatewayKeychainError("gateway_keychain_corrupt", "secret payload exceeds maximum size")
        api = self._get_api()
        owned: list[int] = []
        try:
            svc_cf = self._make_cf_string(api, svc, owned)
            acct_cf = self._make_cf_string(api, acct, owned)
            data_cf = self._make_cf_data(api, payload, owned)
            attrs = self._make_cf_dict(
                api,
                [
                    (api.kSecClass, api.kSecClassGenericPassword),
                    (api.kSecAttrService, svc_cf),
                    (api.kSecAttrAccount, acct_cf),
                    (api.kSecValueData, data_cf),
                ],
                owned,
            )
            status = int(api.SecItemAdd(attrs, None))
            if status == ERR_SEC_DUPLICATE_ITEM:
                query = self._make_cf_dict(
                    api,
                    [
                        (api.kSecClass, api.kSecClassGenericPassword),
                        (api.kSecAttrService, svc_cf),
                        (api.kSecAttrAccount, acct_cf),
                    ],
                    owned,
                )
                update = self._make_cf_dict(
                    api,
                    [(api.kSecValueData, data_cf)],
                    owned,
                )
                status = int(api.SecItemUpdate(query, update))
                if status == ERR_SEC_ITEM_NOT_FOUND:
                    status = int(api.SecItemAdd(attrs, None))
            if status != ERR_SEC_SUCCESS:
                self._raise_osstatus("SecItemAdd/SecItemUpdate", status)
        finally:
            self._release_all(api, owned)

    def delete(self, service: str, account: str) -> bool:
        svc = _validate_store_label(service, "service")
        acct = _validate_store_label(account, "account")
        api = self._get_api()
        owned: list[int] = []
        try:
            svc_cf = self._make_cf_string(api, svc, owned)
            acct_cf = self._make_cf_string(api, acct, owned)
            query = self._make_cf_dict(
                api,
                [
                    (api.kSecClass, api.kSecClassGenericPassword),
                    (api.kSecAttrService, svc_cf),
                    (api.kSecAttrAccount, acct_cf),
                ],
                owned,
            )
            status = int(api.SecItemDelete(query))
            if status == ERR_SEC_SUCCESS:
                return True
            if status == ERR_SEC_ITEM_NOT_FOUND:
                return False
            self._raise_osstatus("SecItemDelete", status)
            return False  # pragma: no cover
        finally:
            self._release_all(api, owned)


# ---------------------------------------------------------------------------
# Windows Credential Manager (advapi32.dll) with Immutable Generation-Tagged
# Chunked Manifests (>2,000B + SHA-256)
# ---------------------------------------------------------------------------

@runtime_checkable
class WindowsRawCredStore(Protocol):
    """Low-level target blob interface mirroring Win32 CredReadW/CredWriteW/CredDeleteW."""

    def read(self, target_name: str) -> bytes | None:
        ...

    def write(self, target_name: str, blob: bytes, *, username: str) -> None:
        ...

    def delete(self, target_name: str) -> bool:
        ...


class InMemoryWindowsRawCredStore:
    """Testable cross-platform Win32 Credential Manager simulator enforcing the 2,560B limit."""

    def __init__(self, *, max_blob_bytes: int = WINDOWS_CRED_MAX_BLOB_BYTES) -> None:
        self.max_blob_bytes = max_blob_bytes
        self.targets: dict[str, bytes] = {}
        self.call_log: list[tuple[str, str, int]] = []
        self.fail_on_write_target: Callable[[str, int], bool] | None = None

    def read(self, target_name: str) -> bytes | None:
        data = self.targets.get(target_name)
        self.call_log.append(("read", target_name, len(data) if data is not None else -1))
        return data

    def write(self, target_name: str, blob: bytes, *, username: str) -> None:
        del username
        if len(blob) > self.max_blob_bytes:
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                f"Windows credential blob size {len(blob)} exceeds {self.max_blob_bytes}B limit",
            )
        if self.fail_on_write_target is not None and self.fail_on_write_target(target_name, len(blob)):
            raise GatewayKeychainError("gateway_keychain_unavailable", f"injected write failure on {target_name}")
        self.targets[target_name] = bytes(blob)
        self.call_log.append(("write", target_name, len(blob)))

    def delete(self, target_name: str) -> bool:
        existed = self.targets.pop(target_name, None) is not None
        self.call_log.append(("delete", target_name, 1 if existed else 0))
        return existed


class _WinFileTime(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _WinCredentialW(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", _WinFileTime),
        ("CredentialBlobSize", ctypes.c_uint32),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", ctypes.c_uint32),
        ("AttributeCount", ctypes.c_uint32),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


class Advapi32RawCredStore:
    """Native Windows ``advapi32.dll`` ``CredReadW``/``CredWriteW``/``CredDeleteW`` store."""

    _CRED_TYPE_GENERIC = 1
    _CRED_PERSIST_LOCAL_MACHINE = 2
    _ERROR_NOT_FOUND = 1168

    def __init__(self) -> None:
        if os.name != "nt":
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                "Advapi32RawCredStore is only available on Windows",
            )
        win_dll: Any = getattr(ctypes, "WinDLL")
        self._advapi32: Any = win_dll("advapi32", use_last_error=True)
        self._cred_read = self._advapi32.CredReadW
        self._cred_read.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.POINTER(_WinCredentialW)),
        ]
        self._cred_read.restype = ctypes.c_int

        self._cred_write = self._advapi32.CredWriteW
        self._cred_write.argtypes = [ctypes.POINTER(_WinCredentialW), ctypes.c_uint32]
        self._cred_write.restype = ctypes.c_int

        self._cred_delete = self._advapi32.CredDeleteW
        self._cred_delete.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        self._cred_delete.restype = ctypes.c_int

        self._cred_free = self._advapi32.CredFree
        self._cred_free.argtypes = [ctypes.c_void_p]
        self._cred_free.restype = None

    def read(self, target_name: str) -> bytes | None:
        get_last_error: Any = getattr(ctypes, "get_last_error")
        cred_ptr = ctypes.POINTER(_WinCredentialW)()
        ok = self._cred_read(target_name, self._CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr))
        if not ok:
            err = int(get_last_error())
            if err == self._ERROR_NOT_FOUND:
                return None
            raise GatewayKeychainError("gateway_keychain_unavailable", f"CredReadW failed (error {err})")
        try:
            cred = cred_ptr.contents
            size = int(cred.CredentialBlobSize)
            if size == 0 or not cred.CredentialBlob:
                return b""
            return bytes(ctypes.string_at(cred.CredentialBlob, size))
        finally:
            self._cred_free(cred_ptr)

    def write(self, target_name: str, blob: bytes, *, username: str) -> None:
        get_last_error: Any = getattr(ctypes, "get_last_error")
        if len(blob) > WINDOWS_CRED_MAX_BLOB_BYTES:
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                f"Windows credential blob size {len(blob)} exceeds {WINDOWS_CRED_MAX_BLOB_BYTES}B limit",
            )
        buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        cred = _WinCredentialW()
        cred.Flags = 0
        cred.Type = self._CRED_TYPE_GENERIC
        cred.TargetName = target_name
        cred.Comment = None
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        cred.Persist = self._CRED_PERSIST_LOCAL_MACHINE
        cred.AttributeCount = 0
        cred.Attributes = None
        cred.TargetAlias = None
        cred.UserName = username
        ok = self._cred_write(ctypes.byref(cred), 0)
        if not ok:
            err = int(get_last_error())
            raise GatewayKeychainError("gateway_keychain_unavailable", f"CredWriteW failed (error {err})")

    def delete(self, target_name: str) -> bool:
        get_last_error: Any = getattr(ctypes, "get_last_error")
        ok = self._cred_delete(target_name, self._CRED_TYPE_GENERIC, 0)
        if not ok:
            err = int(get_last_error())
            if err == self._ERROR_NOT_FOUND:
                return False
            raise GatewayKeychainError("gateway_keychain_unavailable", f"CredDeleteW failed (error {err})")
        return True


class WindowsChunkedCredentialBackend:
    """Windows Credential Manager backend with immutable generation-tagged chunked manifests.

    Payloads exceeding ``chunk_threshold_bytes`` (default 2,000B) are split into immutable
    chunks tagged with a fresh CSPRNG generation ID (each strictly <= ``chunk_size_bytes`` < 2,560B)
    and integrity-protected by SHA-256 in the manifest:
      1. Commit ALL new chunks under ``new_generation`` first (leaving old chunks untouched).
      2. Atomically swap the manifest target to point to ``new_generation`` + SHA-256.
      3. Strictly AFTER manifest commit, delete old generation chunks.
    """

    def __init__(
        self,
        raw_store: WindowsRawCredStore | None = None,
        *,
        chunk_threshold_bytes: int = WINDOWS_CHUNK_THRESHOLD_BYTES,
        chunk_size_bytes: int = WINDOWS_CHUNK_SIZE_BYTES,
    ) -> None:
        if chunk_size_bytes <= 0 or chunk_size_bytes > WINDOWS_CRED_MAX_BLOB_BYTES:
            raise ValueError("chunk_size_bytes must be in 1..2560")
        self._raw = Advapi32RawCredStore() if raw_store is None else raw_store
        self._threshold = chunk_threshold_bytes
        self._chunk_size = chunk_size_bytes

    @property
    def tier(self) -> str:
        return "os_keychain"

    @staticmethod
    def manifest_target(service: str, account: str) -> str:
        return f"csk:{_validate_store_label(service, 'service')}:{_validate_store_label(account, 'account')}"

    @staticmethod
    def chunk_target(manifest_name: str, generation: str, index: int) -> str:
        return f"{manifest_name}:g:{generation}:c:{index}"

    def _parse_manifest(self, raw_bytes: bytes) -> dict[str, Any]:
        try:
            doc = protocol_json.loads(raw_bytes)
        except protocol_json.ProtocolJSONError as exc:
            raise GatewayKeychainError("gateway_keychain_corrupt", "invalid Windows credential manifest JSON") from exc
        if not isinstance(doc, dict) or doc.get("format") != WINDOWS_MANIFEST_FORMAT:
            raise GatewayKeychainError("gateway_keychain_corrupt", "unrecognized Windows credential manifest format")
        return doc

    def get(self, service: str, account: str) -> bytes | None:
        m_target = self.manifest_target(service, account)
        raw_manifest = self._raw.read(m_target)
        if raw_manifest is None:
            return None
        manifest = self._parse_manifest(raw_manifest)
        mode = manifest.get("mode")
        expected_sha = manifest.get("sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise GatewayKeychainError("gateway_keychain_corrupt", "manifest missing valid sha256")

        if mode == "inline":
            b64 = manifest.get("data_b64")
            if not isinstance(b64, str):
                raise GatewayKeychainError("gateway_keychain_corrupt", "inline manifest missing data_b64")
            try:
                payload = base64.b64decode(b64.encode("ascii"), validate=True)
            except ValueError as exc:
                raise GatewayKeychainError("gateway_keychain_corrupt", "inline manifest corrupt base64") from exc
        elif mode == "chunked":
            generation = manifest.get("generation")
            chunk_count = manifest.get("chunk_count")
            total_bytes = manifest.get("total_bytes")
            if (
                not isinstance(generation, str)
                or not generation
                or type(chunk_count) is not int
                or chunk_count <= 0
                or chunk_count > 256
                or type(total_bytes) is not int
                or total_bytes <= 0
            ):
                raise GatewayKeychainError("gateway_keychain_corrupt", "chunked manifest metadata invalid")
            chunks: list[bytes] = []
            for idx in range(chunk_count):
                c_target = self.chunk_target(m_target, generation, idx)
                chunk = self._raw.read(c_target)
                if chunk is None:
                    raise GatewayKeychainError(
                        "gateway_keychain_corrupt",
                        f"missing chunk {idx}/{chunk_count} for generation {generation}",
                    )
                chunks.append(chunk)
            payload = b"".join(chunks)
            if len(payload) != total_bytes:
                raise GatewayKeychainError("gateway_keychain_corrupt", "chunked payload length mismatch")
        else:
            raise GatewayKeychainError("gateway_keychain_corrupt", f"unsupported manifest mode {mode!r}")

        actual_sha = hashlib.sha256(payload).hexdigest()
        if actual_sha != expected_sha:
            raise GatewayKeychainError("gateway_keychain_corrupt", "Windows credential SHA-256 mismatch")
        return payload

    def set(self, service: str, account: str, payload: bytes) -> None:
        m_target = self.manifest_target(service, account)

        # Capture previous generation metadata BEFORE touching anything.
        old_generation: str | None = None
        old_chunk_count = 0
        existing_raw = self._raw.read(m_target)
        if existing_raw is not None:
            try:
                old_manifest = self._parse_manifest(existing_raw)
                if old_manifest.get("mode") == "chunked":
                    og = old_manifest.get("generation")
                    oc = old_manifest.get("chunk_count")
                    if isinstance(og, str) and type(oc) is int and oc > 0:
                        old_generation = og
                        old_chunk_count = oc
            except GatewayKeychainError:
                pass

        new_generation = secrets.token_hex(8)
        digest = hashlib.sha256(payload).hexdigest()

        inline_bytes: bytes | None = None
        if len(payload) <= self._threshold:
            inline_doc = {
                "format": WINDOWS_MANIFEST_FORMAT,
                "mode": "inline",
                "generation": new_generation,
                "total_bytes": len(payload),
                "sha256": digest,
                "data_b64": base64.b64encode(payload).decode("ascii"),
            }
            candidate = json.dumps(inline_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(candidate) <= self._threshold and len(candidate) <= WINDOWS_CRED_MAX_BLOB_BYTES:
                inline_bytes = candidate

        if inline_bytes is not None:
            self._raw.write(m_target, inline_bytes, username=account)
        else:
            slices = [
                payload[offset : offset + self._chunk_size]
                for offset in range(0, len(payload), self._chunk_size)
            ]
            written_targets: list[str] = []
            try:
                # 1. Commit ALL new immutable chunks BEFORE swapping the manifest.
                for idx, chunk in enumerate(slices):
                    c_target = self.chunk_target(m_target, new_generation, idx)
                    self._raw.write(c_target, chunk, username=account)
                    written_targets.append(c_target)
                # 2. Atomically swap the manifest to point to the new generation.
                manifest_doc = {
                    "format": WINDOWS_MANIFEST_FORMAT,
                    "mode": "chunked",
                    "generation": new_generation,
                    "chunk_count": len(slices),
                    "total_bytes": len(payload),
                    "sha256": digest,
                }
                manifest_bytes = json.dumps(manifest_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
                self._raw.write(m_target, manifest_bytes, username=account)
            except BaseException:
                # Roll back ONLY the uncommitted new chunks; old generation stays intact.
                for orphan in written_targets:
                    try:
                        self._raw.delete(orphan)
                    except Exception:
                        pass
                raise

        # 3. Strictly AFTER manifest commit, delete old generation chunks (best-effort).
        if old_generation is not None and old_generation != new_generation:
            for idx in range(old_chunk_count):
                try:
                    self._raw.delete(self.chunk_target(m_target, old_generation, idx))
                except Exception:
                    pass

    def delete(self, service: str, account: str) -> bool:
        m_target = self.manifest_target(service, account)
        old_generation: str | None = None
        old_chunk_count = 0
        existing_raw = self._raw.read(m_target)
        if existing_raw is not None:
            try:
                manifest = self._parse_manifest(existing_raw)
                if manifest.get("mode") == "chunked":
                    og = manifest.get("generation")
                    oc = manifest.get("chunk_count")
                    if isinstance(og, str) and type(oc) is int and oc > 0:
                        old_generation = og
                        old_chunk_count = oc
            except GatewayKeychainError:
                pass
        existed = self._raw.delete(m_target)
        if old_generation is not None:
            for idx in range(old_chunk_count):
                try:
                    self._raw.delete(self.chunk_target(m_target, old_generation, idx))
                except Exception:
                    pass
        return existed


# ---------------------------------------------------------------------------
# Linux secret-tool (stdin) + Documented Tier 1 0600 File Fallback
# ---------------------------------------------------------------------------

class LinuxSecretToolBackend:
    """Linux Secret Service backend using ``secret-tool`` strictly via ``stdin`` (zero argv secrets)."""

    def __init__(
        self,
        *,
        secret_tool_bin: str | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._bin = secret_tool_bin
        self._runner = _default_subprocess_runner if runner is None else runner

    @property
    def tier(self) -> str:
        return "os_keychain"

    def _resolve_bin(self) -> str:
        exe = self._bin or shutil.which("secret-tool")
        if not exe:
            raise GatewayKeychainError("gateway_keychain_unavailable", "secret-tool is not installed")
        return exe

    def _run(self, argv: list[str], *, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        try:
            proc = self._runner(argv, input_bytes=input_bytes, timeout=15.0)
        except FileNotFoundError as exc:
            raise GatewayKeychainError("gateway_keychain_unavailable", "secret-tool binary not found") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise GatewayKeychainError("gateway_keychain_unavailable", f"secret-tool failed: {exc}") from exc
        err_lower = proc.stderr.decode("utf-8", errors="replace").lower()
        if any(marker in err_lower for marker in ("is locked", "cannot unlock", "prompt dismissed", "collection is locked")):
            raise GatewayKeychainError(
                "gateway_keychain_locked",
                "Linux Secret Service keyring is locked; unlock keyring first",
            )
        if proc.returncode != 0 and any(
            marker in err_lower
            for marker in (
                "cannot autolaunch d-bus",
                "no such interface",
                "org.freedesktop.secrets",
                "dbus",
                "serviceunknown",
                "cannot connect",
                "failed to execute child process",
            )
        ):
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                "Linux Secret Service D-Bus daemon is unavailable",
            )
        return proc

    def get(self, service: str, account: str) -> bytes | None:
        exe = self._resolve_bin()
        svc = _validate_store_label(service, "service")
        acct = _validate_store_label(account, "account")
        proc = self._run([exe, "lookup", "service", svc, "account", acct])
        if proc.returncode != 0:
            if not proc.stderr.strip():
                return None
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                f"secret-tool lookup failed (exit {proc.returncode})",
            )
        encoded = proc.stdout.strip()
        if not encoded:
            return None
        try:
            return base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise GatewayKeychainError("gateway_keychain_corrupt", "corrupt base64 payload in secret-tool") from exc

    def set(self, service: str, account: str, payload: bytes) -> None:
        exe = self._resolve_bin()
        svc = _validate_store_label(service, "service")
        acct = _validate_store_label(account, "account")
        b64_bytes = base64.b64encode(payload)
        proc = self._run(
            [exe, "store", f"--label=csk gateway {acct}", "service", svc, "account", acct],
            input_bytes=b64_bytes,
        )
        if proc.returncode != 0:
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                f"secret-tool store failed (exit {proc.returncode})",
            )

    def delete(self, service: str, account: str) -> bool:
        exe = self._resolve_bin()
        svc = _validate_store_label(service, "service")
        acct = _validate_store_label(account, "account")
        proc = self._run([exe, "clear", "service", svc, "account", acct])
        if proc.returncode != 0:
            if not proc.stderr.strip():
                return False
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                f"secret-tool clear failed (exit {proc.returncode})",
            )
        return True


def _ensure_private_dir(path: Path, *, create: bool, strict_0700: bool = True) -> bool:
    """Verify (and optionally create) a real non-symlink private directory without symlink races.

    Walks every ancestor component with ``O_NOFOLLOW`` on POSIX (allowing only
    root-owned top-level OS symlinks ``/tmp``, ``/var``, ``/etc``) and refuses
    symlinks/junctions on Windows so neither existing nor newly created
    directories can traverse an untrusted symlink ancestor.
    """
    abs_path = Path(os.path.abspath(os.fspath(path)))
    if sys.platform != "win32" and os.name == "posix":
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        parts = abs_path.parts
        if not parts:
            raise GatewayKeychainError("gateway_custody_mismatch", f"invalid private state directory: {path}")
        cur_path = Path(parts[0])
        try:
            cur_fd = os.open(os.fspath(cur_path), open_flags)
        except OSError as exc:
            raise GatewayKeychainError(
                "gateway_custody_mismatch",
                f"private state root directory cannot be opened safely: {cur_path}",
            ) from exc
        created_leaf = False
        try:
            for idx, part in enumerate(parts[1:]):
                is_last = idx == len(parts) - 2
                cur_path = cur_path / part
                created_this = False
                try:
                    next_fd = os.open(part, open_flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    if not create:
                        return False
                    try:
                        os.mkdir(part, 0o700, dir_fd=cur_fd)
                        created_this = True
                    except FileExistsError:
                        created_this = False
                    except OSError as exc:
                        raise GatewayKeychainError(
                            "gateway_custody_mismatch",
                            f"failed to create private state directory {cur_path}: {exc.strerror or exc}",
                        ) from exc
                    try:
                        next_fd = os.open(part, open_flags, dir_fd=cur_fd)
                    except OSError as exc:
                        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                            raise GatewayKeychainError(
                                "gateway_custody_mismatch",
                                f"private state directory component must not be a symlink: {cur_path}",
                            ) from exc
                        raise GatewayKeychainError(
                            "gateway_custody_mismatch",
                            f"private state directory cannot be opened safely: {cur_path}",
                        ) from exc
                    if created_this:
                        with contextlib.suppress(OSError):
                            os.fchmod(next_fd, 0o700)
                        if is_last:
                            created_leaf = True
                except OSError as exc:
                    if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                        # Permit only root-owned top-level OS symlinks (e.g. macOS /tmp, /var, /etc).
                        try:
                            link_st = cur_path.lstat()
                        except OSError as st_exc:
                            raise GatewayKeychainError(
                                "gateway_custody_mismatch",
                                f"private state directory component must not be a symlink: {cur_path}",
                            ) from st_exc
                        if (
                            not is_last
                            and stat.S_ISLNK(link_st.st_mode)
                            and link_st.st_uid == 0
                            and len(cur_path.parts) == 2
                            and part in {"tmp", "var", "etc"}
                        ):
                            resolved_dir = Path(os.path.realpath(cur_path))
                            try:
                                next_fd = os.open(os.fspath(resolved_dir), open_flags)
                            except OSError as res_exc:
                                raise GatewayKeychainError(
                                    "gateway_custody_mismatch",
                                    f"private state directory cannot be opened safely: {cur_path}",
                                ) from res_exc
                        else:
                            raise GatewayKeychainError(
                                "gateway_custody_mismatch",
                                f"private state directory component must not be a symlink: {cur_path}",
                            ) from exc
                    else:
                        raise GatewayKeychainError(
                            "gateway_custody_mismatch",
                            f"private state directory cannot be opened safely: {cur_path}",
                        ) from exc
                os.close(cur_fd)
                cur_fd = next_fd

            info = os.fstat(cur_fd)
            if not stat.S_ISDIR(info.st_mode):
                raise GatewayKeychainError(
                    "gateway_custody_mismatch",
                    f"private state directory must be a directory: {path}",
                )
            if info.st_uid != os.geteuid():
                raise GatewayKeychainError("gateway_custody_mismatch", f"private state directory owner mismatch: {path}")
            if created_leaf and (info.st_mode & 0o077):
                os.fchmod(cur_fd, 0o700)
                info = os.fstat(cur_fd)
            forbidden_bits = 0o077 if strict_0700 else 0o022
            if info.st_mode & forbidden_bits:
                raise GatewayKeychainError(
                    "gateway_custody_mismatch",
                    f"private state directory permissions too permissive ({oct(stat.S_IMODE(info.st_mode))}): {path}",
                )
            return True
        finally:
            os.close(cur_fd)

    # Windows: walk ancestors checking for symlinks/junctions before creating missing dirs.
    is_junc = getattr(os.path, "isjunction", None)
    cur_w = Path(abs_path.anchor) if abs_path.anchor else Path(".")
    for part in abs_path.parts[1:]:
        cur_w = cur_w / part
        if os.path.lexists(cur_w):
            st_w = cur_w.lstat()
            if stat.S_ISLNK(st_w.st_mode) or (callable(is_junc) and is_junc(cur_w)) or not stat.S_ISDIR(st_w.st_mode):
                raise GatewayKeychainError(
                    "gateway_custody_mismatch",
                    f"private state directory component must not be a symlink: {cur_w}",
                )
        else:
            if not create:
                return False
            try:
                os.mkdir(cur_w, 0o700)
            except FileExistsError:
                st_w = cur_w.lstat()
                if stat.S_ISLNK(st_w.st_mode) or (callable(is_junc) and is_junc(cur_w)) or not stat.S_ISDIR(st_w.st_mode):
                    raise GatewayKeychainError(
                        "gateway_custody_mismatch",
                        f"private state directory component must not be a symlink: {cur_w}",
                    )
    info = abs_path.lstat()
    if stat.S_ISLNK(info.st_mode) or (callable(is_junc) and is_junc(abs_path)) or not stat.S_ISDIR(info.st_mode):
        raise GatewayKeychainError("gateway_custody_mismatch", f"private state directory must not be a symlink: {path}")
    return True


# Windows refuses to replace a file while another handle holds it open without
# FILE_SHARE_DELETE, and every Python reader opens files that way. A running
# gateway relay reads its ``.epoch`` file every poll interval in a worker
# thread, so ``csk gateway login`` can land inside such a read; antivirus
# scanners and the search indexer hold fresh files the same way. Each of these
# holders closes its handle within milliseconds, so the replace is retried for
# a bounded time and then fails as before.
_IS_WINDOWS = sys.platform == "win32"
_WINDOWS_REPLACE_RETRY_WINERRORS = frozenset({5, 32})  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
_WINDOWS_REPLACE_RETRY_SECONDS = 2.0
_WINDOWS_REPLACE_RETRY_MAX_DELAY = 0.05


def _replace_waiting_for_windows_readers(source: Path, target: Path) -> None:
    """``os.replace`` that waits out a transient Windows holder of ``target``."""
    if not _IS_WINDOWS:
        os.replace(source, target)
        return
    deadline = time.monotonic() + _WINDOWS_REPLACE_RETRY_SECONDS
    delay = 0.005
    while True:
        try:
            os.replace(source, target)
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in _WINDOWS_REPLACE_RETRY_WINERRORS:
                raise
            if time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, _WINDOWS_REPLACE_RETRY_MAX_DELAY)


def _write_file_0600_atomic(path: Path, data: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".gw-", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace_waiting_for_windows_readers(tmp_path, path)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
    try:
        transactions._sync_directory(path.parent)
    except OSError:
        pass


class Tier1FileSecretBackend:
    """Documented Tier 1 Linux file fallback: ``0600`` file in ``0700`` ``lstat``-verified directory.

    STRICTLY REFUSED whenever ``posture == "hardened"``.
    """

    def __init__(self, csk_home: Path, *, posture: str = "permissive") -> None:
        self._csk_home = csk_home
        self._posture = posture

    @property
    def tier(self) -> str:
        return "tier1_file"

    def _require_allowed(self) -> None:
        if self._posture == "hardened":
            raise GatewayKeychainError(
                "gateway_keychain_unavailable",
                "Tier 1 file secret fallback is refused in hardened posture; configure an OS secret store",
            )

    def _secrets_dir(self, *, create: bool) -> Path | None:
        state_dir = self._csk_home / "state"
        gateways_dir = state_dir / "gateways"
        secrets_dir = gateways_dir / "secrets"
        if not create and not os.path.lexists(secrets_dir):
            return None
        _ensure_private_dir(state_dir, create=create, strict_0700=False)
        _ensure_private_dir(gateways_dir, create=create, strict_0700=True)
        if not _ensure_private_dir(secrets_dir, create=create, strict_0700=True):
            return None
        return secrets_dir

    @staticmethod
    def _file_name(service: str, account: str) -> str:
        digest = hashlib.sha256(f"{service}\0{account}".encode("utf-8")).hexdigest()
        return f"{digest}.secret"

    def _verify_secret_file(self, path: Path) -> None:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise GatewayKeychainError("gateway_custody_mismatch", f"secret file must be a regular file: {path}")
        if sys.platform != "win32" and os.name == "posix":
            if info.st_uid != os.geteuid():
                raise GatewayKeychainError("gateway_custody_mismatch", f"secret file owner mismatch: {path}")
            if info.st_mode & 0o077:
                raise GatewayKeychainError(
                    "gateway_custody_mismatch",
                    f"secret file permissions must be 0600, got {oct(stat.S_IMODE(info.st_mode))}",
                )
            if info.st_nlink != 1:
                raise GatewayKeychainError("gateway_custody_mismatch", f"secret file must not be hard-linked: {path}")

    def get(self, service: str, account: str) -> bytes | None:
        self._require_allowed()
        directory = self._secrets_dir(create=False)
        if directory is None:
            return None
        path = directory / self._file_name(service, account)
        if not os.path.lexists(path):
            return None
        self._verify_secret_file(path)
        try:
            return protocol_json.read_bytes(path, maximum=_MAX_SECRET_PAYLOAD_BYTES, follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise GatewayKeychainError("gateway_custody_mismatch", "symlink secret file refused") from exc
            raise GatewayKeychainError("gateway_keychain_unavailable", f"cannot read secret file: {exc}") from exc

    def set(self, service: str, account: str, payload: bytes) -> None:
        self._require_allowed()
        directory = self._secrets_dir(create=True)
        assert directory is not None
        path = directory / self._file_name(service, account)
        if os.path.lexists(path):
            self._verify_secret_file(path)
        _write_file_0600_atomic(path, payload)

    def delete(self, service: str, account: str) -> bool:
        self._require_allowed()
        directory = self._secrets_dir(create=False)
        if directory is None:
            return False
        path = directory / self._file_name(service, account)
        if not os.path.lexists(path):
            return False
        self._verify_secret_file(path)
        try:
            path.unlink()
            return True
        except FileNotFoundError:
            return False


class LinuxCompositeSecretBackend:
    """Linux secret backend preferring ``secret-tool`` and falling back to Tier 1 file if not hardened."""

    def __init__(
        self,
        csk_home: Path,
        *,
        posture: str = "permissive",
        secret_tool: LinuxSecretToolBackend | None = None,
        file_fallback: Tier1FileSecretBackend | None = None,
    ) -> None:
        self._posture = posture
        self._secret_tool = LinuxSecretToolBackend() if secret_tool is None else secret_tool
        self._file = Tier1FileSecretBackend(csk_home, posture=posture) if file_fallback is None else file_fallback
        self._last_tier = "os_keychain"

    @property
    def tier(self) -> str:
        return self._last_tier

    def get(self, service: str, account: str) -> bytes | None:
        try:
            result = self._secret_tool.get(service, account)
            self._last_tier = self._secret_tool.tier
            return result
        except GatewayKeychainError as exc:
            if exc.code != "gateway_keychain_unavailable" or self._posture == "hardened":
                raise
        result = self._file.get(service, account)
        self._last_tier = self._file.tier
        return result

    def set(self, service: str, account: str, payload: bytes) -> None:
        try:
            self._secret_tool.set(service, account, payload)
            self._last_tier = self._secret_tool.tier
            return
        except GatewayKeychainError as exc:
            if exc.code != "gateway_keychain_unavailable" or self._posture == "hardened":
                raise
        self._file.set(service, account, payload)
        self._last_tier = self._file.tier

    def delete(self, service: str, account: str) -> bool:
        deleted = False
        try:
            deleted = self._secret_tool.delete(service, account)
            self._last_tier = self._secret_tool.tier
        except GatewayKeychainError as exc:
            if exc.code != "gateway_keychain_unavailable" or self._posture == "hardened":
                raise
        if self._posture != "hardened":
            try:
                if self._file.delete(service, account):
                    deleted = True
            except GatewayKeychainError:
                pass
        return deleted


def default_secret_backend(csk_home: Path, *, posture: str = "permissive") -> SecretStoreBackend:
    """Return the default OS secret store backend for the current platform and posture."""
    if sys.platform == "darwin":
        return MacOSKeychainBackend()
    if os.name == "nt":
        return WindowsChunkedCredentialBackend(Advapi32RawCredStore())
    return LinuxCompositeSecretBackend(csk_home, posture=posture)


# ---------------------------------------------------------------------------
# Unified GatewayCredentialStore (.epoch + OS Secret Store Custody Facade)
# ---------------------------------------------------------------------------

class GatewayCredentialStore:
    """Coordinates ``state/gateways/<id>.epoch`` tombstones with the OS secret store."""

    def __init__(
        self,
        csk_home: Path,
        backend: SecretStoreBackend | None = None,
        *,
        posture: str = "permissive",
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.csk_home = csk_home
        self.posture = posture
        self.backend: SecretStoreBackend = (
            default_secret_backend(csk_home, posture=posture) if backend is None else backend
        )
        self._clock = time.time if clock is None else clock

    def epoch_dir(self) -> Path:
        return self.csk_home / "state" / "gateways"

    def epoch_path(self, gateway_id: str) -> Path:
        if not identifiers.is_valid_identifier(gateway_id):
            raise GatewayKeychainError("gateway_custody_mismatch", f"invalid gateway_id {gateway_id!r}")
        return self.epoch_dir() / f"{gateway_id}.epoch"

    def read_epoch(self, gateway_id: str) -> GatewayEpochState | None:
        """Strictly read-only ``.epoch`` read (zero writes, ``O_NOFOLLOW``, directory custody checked)."""
        path = self.epoch_path(gateway_id)
        state_root = self.csk_home / "state"
        gateways_dir = self.epoch_dir()
        if os.path.lexists(state_root):
            _ensure_private_dir(state_root, create=False, strict_0700=False)
        if not os.path.lexists(gateways_dir):
            return None
        _ensure_private_dir(gateways_dir, create=False, strict_0700=True)

        max_epoch_bytes = 64 * 1024
        transient_errnos = {errno.EAGAIN, getattr(errno, "EWOULDBLOCK", errno.EAGAIN), errno.EINTR}
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

        raw: bytes | None = None
        last_transient: OSError | None = None
        for attempt in range(3):
            fd = -1
            try:
                if os.name == "nt" and path.is_symlink():
                    raise GatewayKeychainError("gateway_custody_mismatch", f"epoch file must not be a symlink: {path}")
                fd = os.open(path, open_flags)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise GatewayKeychainError("gateway_custody_mismatch", f"epoch file must be a regular file: {path}")
                if sys.platform != "win32":
                    if info.st_uid != os.geteuid():
                        raise GatewayKeychainError("gateway_custody_mismatch", f"epoch file owner mismatch: {path}")
                    if info.st_mode & 0o077:
                        raise GatewayKeychainError(
                            "gateway_custody_mismatch",
                            f"epoch file permissions must be 0600, got {oct(stat.S_IMODE(info.st_mode))}",
                        )
                if info.st_size > max_epoch_bytes:
                    raise GatewayKeychainError("gateway_custody_mismatch", "epoch file exceeds maximum size")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 8192)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_epoch_bytes:
                        raise GatewayKeychainError("gateway_custody_mismatch", "epoch file exceeds maximum size")
                    chunks.append(chunk)
                raw = b"".join(chunks)
                break
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise GatewayKeychainError("gateway_custody_mismatch", "symlink epoch file refused") from exc
                if exc.errno in transient_errnos:
                    last_transient = exc
                    if attempt < 2:
                        time.sleep(0.005)
                        continue
                    raise GatewayKeychainError(
                        "gateway_epoch_transient",
                        f"transient error reading epoch file: {exc}",
                    ) from exc
                raise GatewayKeychainError("gateway_custody_mismatch", f"cannot read epoch file: {exc}") from exc
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        if raw is None:
            raise GatewayKeychainError(
                "gateway_epoch_transient",
                f"transient error reading epoch file: {last_transient}",
            )
        try:
            doc = protocol_json.loads(raw)
        except protocol_json.ProtocolJSONError as exc:
            raise GatewayKeychainError("gateway_custody_mismatch", "corrupt epoch JSON") from exc
        state = GatewayEpochState.from_dict(doc)
        if state.gateway_id != gateway_id:
            raise GatewayKeychainError("gateway_custody_mismatch", "epoch gateway_id mismatch")
        return state

    def write_epoch_atomic(self, state: GatewayEpochState) -> None:
        """Atomically write ``state/gateways/<id>.epoch`` with mode ``0600`` and fsync."""
        state_root = self.csk_home / "state"
        gateways_dir = self.epoch_dir()
        _ensure_private_dir(state_root, create=True, strict_0700=False)
        _ensure_private_dir(gateways_dir, create=True, strict_0700=True)
        path = self.epoch_path(state.gateway_id)
        if os.path.lexists(path):
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise GatewayKeychainError("gateway_custody_mismatch", f"refusing to overwrite non-regular epoch file: {path}")
        payload = (json.dumps(state.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_file_0600_atomic(path, payload)

    def load_session(self, gateway: GatewayProfile) -> GatewaySessionSecret:
        """Load and cross-check ``.epoch`` against the OS secret store, failing closed on disagreement."""
        expected_slot = slot_key_for_gateway(gateway)
        service = keychain_service_for_gateway(gateway)
        account = keychain_account_for_slot(expected_slot)

        epoch_state = self.read_epoch(gateway.id)
        if epoch_state is not None and epoch_state.revoked:
            raise GatewayKeychainError(
                "gateway_session_revoked",
                f"gateway {gateway.id!r} session is revoked (epoch {epoch_state.epoch}); run csk gateway login",
            )

        raw_secret = self.backend.get(service, account)
        if epoch_state is None:
            if raw_secret is not None:
                raise GatewayKeychainError(
                    "gateway_custody_mismatch",
                    f"OS secret store contains credentials for {gateway.id!r} without matching .epoch custody state",
                )
            raise GatewayKeychainError(
                "gateway_not_authenticated",
                f"gateway {gateway.id!r} is not authenticated; run csk gateway login {gateway.id}",
            )

        if epoch_state.slot_key != expected_slot:
            raise GatewayKeychainError(
                "gateway_custody_mismatch",
                f"gateway {gateway.id!r} configuration identity changed since login; re-authenticate",
            )
        if raw_secret is None:
            raise GatewayKeychainError(
                "gateway_custody_mismatch",
                f"gateway {gateway.id!r} .epoch expects active session (epoch {epoch_state.epoch}) but OS store is empty",
            )

        secret = GatewaySessionSecret.from_payload_bytes(raw_secret)
        if (
            secret.gateway_id != gateway.id
            or secret.slot_key != expected_slot
            or secret.epoch != epoch_state.epoch
            or secret.login_generation != epoch_state.login_generation
        ):
            raise GatewayKeychainError(
                "gateway_custody_mismatch",
                f"gateway {gateway.id!r} .epoch (epoch={epoch_state.epoch}, gen={epoch_state.login_generation}) "
                f"disagrees with OS secret store (epoch={secret.epoch}, gen={secret.login_generation})",
            )
        return secret

    def commit_login(self, gateway: GatewayProfile, secret: GatewaySessionSecret) -> GatewayEpochState:
        """Persist a newly authenticated session to OS secret store and ``.epoch``.

        Writes the OS secret store payload tagged with ``(epoch, login_generation)`` first,
        then atomically publishes ``.epoch`` (``revoked=False``). A crash between steps leaves
        ``.epoch`` at the prior value so readers fail closed on disagreement or revocation.
        """
        expected_slot = slot_key_for_gateway(gateway)
        if secret.gateway_id != gateway.id or secret.slot_key != expected_slot:
            raise GatewayKeychainError("gateway_custody_mismatch", "secret slot does not match gateway")
        service = keychain_service_for_gateway(gateway)
        account = keychain_account_for_slot(expected_slot)
        self.backend.set(service, account, secret.to_payload_bytes())
        now_iso = _utc_now_iso(self._clock())
        epoch_state = GatewayEpochState(
            gateway_id=gateway.id,
            slot_key=expected_slot,
            epoch=secret.epoch,
            login_generation=secret.login_generation,
            revoked=False,
            updated_at=now_iso,
            logged_in_at=now_iso,
            expires_at=secret.expires_at,
            storage_tier=self.backend.tier,
            bound_account_id=compute_bound_account_id(secret),
        )
        self.write_epoch_atomic(epoch_state)
        return epoch_state

    def commit_refresh(
        self,
        gateway: GatewayProfile,
        secret: GatewaySessionSecret,
        expected_epoch: GatewayEpochState,
    ) -> GatewayEpochState:
        """Commit refreshed token material within the same ``(epoch, login_generation)``."""
        expected_slot = slot_key_for_gateway(gateway)
        if (
            secret.gateway_id != gateway.id
            or secret.slot_key != expected_slot
            or secret.epoch != expected_epoch.epoch
            or secret.login_generation != expected_epoch.login_generation
        ):
            raise GatewayKeychainError("gateway_custody_mismatch", "refresh secret epoch/generation mismatch")
        service = keychain_service_for_gateway(gateway)
        account = keychain_account_for_slot(expected_slot)
        self.backend.set(service, account, secret.to_payload_bytes())
        updated = GatewayEpochState(
            gateway_id=gateway.id,
            slot_key=expected_slot,
            epoch=expected_epoch.epoch,
            login_generation=expected_epoch.login_generation,
            revoked=False,
            updated_at=_utc_now_iso(self._clock()),
            logged_in_at=expected_epoch.logged_in_at,
            expires_at=secret.expires_at,
            storage_tier=self.backend.tier,
            bound_account_id=compute_bound_account_id(secret),
        )
        self.write_epoch_atomic(updated)
        return updated

    def revoke_and_delete(
        self,
        gateway: GatewayProfile,
        *,
        expected_login_generation: int | None = None,
        expected_refresh_token: str | None = None,
    ) -> tuple[GatewayEpochState, bool]:
        """Atomically bump ``.epoch`` tombstone BEFORE deleting the OS Keychain entry.

        If ``expected_login_generation`` is provided and the current ``.epoch`` already has a
        newer/different ``login_generation`` (or is already revoked), performs NO mutation (CAS)
        and returns ``(current_epoch, False)`` so a stale failure writer can never clobber a
        newer login.

        If ``expected_refresh_token`` is also provided, additionally verifies that the current
        OS Keychain entry still holds that exact ``refresh_token`` so a stale failure writer
        within the SAME ``login_generation`` can never clobber a refresh token already rotated
        by another worker.

        Otherwise writes the bumped ``revoked=True`` ``.epoch`` tombstone FIRST, then deletes
        the OS Keychain secret, returning ``(tombstone_epoch, True)``.
        """
        expected_slot = slot_key_for_gateway(gateway)
        service = keychain_service_for_gateway(gateway)
        prev = self.read_epoch(gateway.id)
        if expected_login_generation is not None:
            if prev is None or prev.revoked or prev.login_generation != expected_login_generation:
                fallback = prev or GatewayEpochState(
                    gateway_id=gateway.id,
                    slot_key=expected_slot,
                    epoch=0,
                    login_generation=0,
                    revoked=True,
                    updated_at=_utc_now_iso(self._clock()),
                    storage_tier=self.backend.tier,
                )
                return fallback, False
        if expected_refresh_token is not None:
            if prev is None or prev.revoked:
                fallback = prev or GatewayEpochState(
                    gateway_id=gateway.id,
                    slot_key=expected_slot,
                    epoch=0,
                    login_generation=0,
                    revoked=True,
                    updated_at=_utc_now_iso(self._clock()),
                    storage_tier=self.backend.tier,
                )
                return fallback, False
            raw_current = self.backend.get(service, keychain_account_for_slot(expected_slot))
            if raw_current is None:
                return prev, False
            current_secret = GatewaySessionSecret.from_payload_bytes(raw_current)
            if (
                current_secret.refresh_token is None
                or not hmac.compare_digest(current_secret.refresh_token, expected_refresh_token)
            ):
                return prev, False

        prev_epoch = prev.epoch if prev is not None else 0
        prev_gen = prev.login_generation if prev is not None else 0
        tombstone = GatewayEpochState(
            gateway_id=gateway.id,
            slot_key=expected_slot,
            epoch=prev_epoch + 1,
            login_generation=prev_gen,
            revoked=True,
            updated_at=_utc_now_iso(self._clock()),
            logged_in_at=prev.logged_in_at if prev is not None else None,
            expires_at=None,
            storage_tier=prev.storage_tier if prev is not None else self.backend.tier,
        )
        # Step 1 (CRITICAL): Bump .epoch tombstone BEFORE OS Keychain deletion.
        self.write_epoch_atomic(tombstone)

        # Step 2: Delete OS Keychain entry for current slot (and previous slot if it changed).
        self.backend.delete(service, keychain_account_for_slot(expected_slot))
        if prev is not None and prev.slot_key != expected_slot:
            try:
                self.backend.delete(service, keychain_account_for_slot(prev.slot_key))
            except GatewayKeychainError:
                pass
        return tombstone, True

    def store_static_secret(
        self,
        gateway: GatewayProfile,
        secret: str = "",
        *,
        prefix_secrets: Mapping[str, str] | None = None,
    ) -> GatewayEpochState:
        """Persist a static secret (and optional per-prefix secrets) under the canonical JCS slot.

        When rotating an already-active secret, bumps ``.epoch`` with a ``revoked=True``
        tombstone BEFORE replacing the secret and advancing ``(epoch, login_generation)``
        so every live proxy stream bound to the prior secret terminates immediately.
        """
        expected_slot = slot_key_for_gateway(gateway)
        service = keychain_service_for_gateway(gateway)
        account = keychain_account_for_slot(expected_slot)
        now = self._clock()
        now_iso = _utc_now_iso(now)

        # Validate secret inputs AND serialized 256 KiB payload ceiling BEFORE modifying any custody state.
        prefix_map = dict(prefix_secrets) if prefix_secrets is not None else {}
        prev = self.read_epoch(gateway.id)
        if prev is not None and not prev.revoked:
            new_epoch = prev.epoch + 2
            new_gen = prev.login_generation + 1
        else:
            prev_epoch = prev.epoch if prev is not None else 0
            prev_gen = prev.login_generation if prev is not None else 0
            new_epoch = prev_epoch + 1
            new_gen = prev_gen + 1

        record = GatewayStaticSecret(
            slot_key=expected_slot,
            gateway_id=gateway.id,
            epoch=new_epoch,
            login_generation=new_gen,
            secret=secret,
            prefix_secrets=prefix_map,
            updated_at=int(now),
            custody_tier=CUSTODY_TIER_TIER1_SAME_UID,
        )
        payload_bytes = record.to_payload_bytes()

        if prev is not None and not prev.revoked:
            # Bump .epoch tombstone BEFORE rotating so active streams terminate immediately
            # AND cumulative revocation count (epoch - login_generation) increases by 1.
            tombstone = GatewayEpochState(
                gateway_id=gateway.id,
                slot_key=expected_slot,
                epoch=prev.epoch + 1,
                login_generation=prev.login_generation,
                revoked=True,
                updated_at=now_iso,
                logged_in_at=prev.logged_in_at,
                expires_at=None,
                storage_tier=prev.storage_tier,
            )
            self.write_epoch_atomic(tombstone)
            if prev.slot_key != expected_slot:
                try:
                    self.backend.delete(service, keychain_account_for_slot(prev.slot_key))
                except GatewayKeychainError:
                    pass

        self.backend.set(service, account, payload_bytes)
        published = GatewayEpochState(
            gateway_id=gateway.id,
            slot_key=expected_slot,
            epoch=new_epoch,
            login_generation=new_gen,
            revoked=False,
            updated_at=now_iso,
            logged_in_at=now_iso,
            expires_at=None,
            storage_tier=self.backend.tier,
        )
        self.write_epoch_atomic(published)
        return published

    def load_static_secret(self, gateway: GatewayProfile) -> GatewayStaticSecret:
        """Load and cross-check a static secret record against ``.epoch``, failing closed on disagreement."""
        expected_slot = slot_key_for_gateway(gateway)
        service = keychain_service_for_gateway(gateway)
        account = keychain_account_for_slot(expected_slot)

        epoch_state = self.read_epoch(gateway.id)
        if epoch_state is not None and epoch_state.revoked:
            raise GatewayKeychainError(
                "gateway_session_revoked",
                f"gateway {gateway.id!r} static secret is revoked (epoch {epoch_state.epoch}); run csk gateway set-secret {gateway.id}",
            )

        raw_secret = self.backend.get(service, account)
        if epoch_state is None:
            if raw_secret is not None:
                raise GatewayKeychainError(
                    "gateway_custody_mismatch",
                    f"OS secret store contains credentials for {gateway.id!r} without matching .epoch custody state",
                )
            raise GatewayKeychainError(
                "gateway_not_authenticated",
                f"gateway {gateway.id!r} has no stored secret; run csk gateway set-secret {gateway.id}",
            )

        if epoch_state.slot_key != expected_slot:
            raise GatewayKeychainError(
                "gateway_custody_mismatch",
                f"gateway {gateway.id!r} configuration identity changed since secret was stored; re-run csk gateway set-secret",
            )
        if raw_secret is None:
            raise GatewayKeychainError(
                "gateway_custody_mismatch",
                f"gateway {gateway.id!r} .epoch expects active secret (epoch {epoch_state.epoch}) but OS store is empty",
            )

        record = GatewayStaticSecret.from_payload_bytes(raw_secret)
        if (
            record.gateway_id != gateway.id
            or record.slot_key != expected_slot
            or record.epoch != epoch_state.epoch
            or record.login_generation != epoch_state.login_generation
        ):
            raise GatewayKeychainError(
                "gateway_custody_mismatch",
                f"gateway {gateway.id!r} .epoch (epoch={epoch_state.epoch}, gen={epoch_state.login_generation}) "
                f"disagrees with OS secret store (epoch={record.epoch}, gen={record.login_generation})",
            )
        return record

    def delete_static_secret(self, gateway: GatewayProfile) -> tuple[GatewayEpochState, bool]:
        """Bump ``.epoch`` tombstone BEFORE deleting the static secret from the OS secret store."""
        return self.revoke_and_delete(gateway)

    def inspect_metadata_offline(
        self,
        gateway: GatewayProfile,
        *,
        check_backend: bool = False,
    ) -> GatewayCustodyMetadata:
        """Strictly offline, read-only, secret-free metadata inspection for status & doctor.

        Reads ONLY ``state/gateways/<id>.epoch`` by default (zero writes, zero network,
        never triggers interactive OS keychain prompts). When ``check_backend=True``, also
        verifies OS secret store consistency without returning any secret tokens.
        """
        expected_slot = slot_key_for_gateway(gateway)
        slot_prefix = expected_slot[:12]
        now = self._clock()
        try:
            epoch_state = self.read_epoch(gateway.id)
        except GatewayKeychainError as exc:
            return GatewayCustodyMetadata(
                gateway_id=gateway.id,
                slot_key_prefix=slot_prefix,
                authenticated=False,
                revoked=False,
                epoch=0,
                login_generation=0,
                storage_tier="unknown",
                logged_in_at=None,
                updated_at=None,
                expires_at=None,
                age_seconds=None,
                expired=False,
                healthy=False,
                issue=str(exc),
            )

        if epoch_state is None:
            if check_backend:
                try:
                    raw = self.backend.get(
                        keychain_service_for_gateway(gateway),
                        keychain_account_for_slot(expected_slot),
                    )
                    if raw is not None:
                        return GatewayCustodyMetadata(
                            gateway_id=gateway.id,
                            slot_key_prefix=slot_prefix,
                            authenticated=False,
                            revoked=False,
                            epoch=0,
                            login_generation=0,
                            storage_tier=self.backend.tier,
                            logged_in_at=None,
                            updated_at=None,
                            expires_at=None,
                            age_seconds=None,
                            expired=False,
                            healthy=False,
                            issue="gateway_custody_mismatch: secret store populated without .epoch file",
                        )
                except GatewayKeychainError as exc:
                    return GatewayCustodyMetadata(
                        gateway_id=gateway.id,
                        slot_key_prefix=slot_prefix,
                        authenticated=False,
                        revoked=False,
                        epoch=0,
                        login_generation=0,
                        storage_tier=self.backend.tier,
                        logged_in_at=None,
                        updated_at=None,
                        expires_at=None,
                        age_seconds=None,
                        expired=False,
                        healthy=False,
                        issue=str(exc),
                    )
            return GatewayCustodyMetadata(
                gateway_id=gateway.id,
                slot_key_prefix=slot_prefix,
                authenticated=False,
                revoked=False,
                epoch=0,
                login_generation=0,
                storage_tier=self.backend.tier,
                logged_in_at=None,
                updated_at=None,
                expires_at=None,
                age_seconds=None,
                expired=False,
                healthy=True,
                issue=None,
            )

        age_seconds: int | None = None
        if epoch_state.logged_in_at:
            try:
                logged_dt = datetime.strptime(epoch_state.logged_in_at, "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                )
                age_seconds = max(0, int(now - logged_dt.timestamp()))
            except ValueError:
                age_seconds = None

        expired = bool(epoch_state.expires_at is not None and now >= epoch_state.expires_at)
        issue: str | None = None
        healthy = True
        if epoch_state.revoked:
            issue = "revoked"
        elif epoch_state.slot_key != expected_slot:
            healthy = False
            issue = "gateway_custody_mismatch: gateway identity changed since login"
        elif check_backend:
            try:
                if gateway.auth.mode == "static_secret":
                    self.load_static_secret(gateway)
                else:
                    self.load_session(gateway)
            except GatewayKeychainError as exc:
                healthy = False
                issue = str(exc)

        authenticated = (not epoch_state.revoked) and (epoch_state.slot_key == expected_slot) and healthy
        return GatewayCustodyMetadata(
            gateway_id=gateway.id,
            slot_key_prefix=slot_prefix,
            authenticated=authenticated,
            revoked=epoch_state.revoked,
            epoch=epoch_state.epoch,
            login_generation=epoch_state.login_generation,
            storage_tier=epoch_state.storage_tier,
            logged_in_at=epoch_state.logged_in_at,
            updated_at=epoch_state.updated_at,
            expires_at=epoch_state.expires_at,
            age_seconds=age_seconds,
            expired=expired,
            healthy=healthy,
            issue=issue,
            custody_tier=CUSTODY_TIER_TIER1_SAME_UID,
        )


def store_static_secret(
    csk_home: Path,
    gateway: GatewayProfile,
    secret: str = "",
    *,
    prefix_secrets: Mapping[str, str] | None = None,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
) -> GatewayEpochState:
    """Store (or rotate, bumping ``.epoch`` first) a static secret for ``gateway``."""
    active_store = GatewayCredentialStore(csk_home, posture=posture) if store is None else store
    return active_store.store_static_secret(gateway, secret, prefix_secrets=prefix_secrets)


def load_static_secret(
    csk_home: Path,
    gateway: GatewayProfile,
    *,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
) -> GatewayStaticSecret:
    """Load and cross-check the stored static secret for ``gateway``."""
    active_store = GatewayCredentialStore(csk_home, posture=posture) if store is None else store
    return active_store.load_static_secret(gateway)


def delete_static_secret(
    csk_home: Path,
    gateway: GatewayProfile,
    *,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
) -> tuple[GatewayEpochState, bool]:
    """Bump ``.epoch`` tombstone BEFORE deleting the static secret for ``gateway``."""
    active_store = GatewayCredentialStore(csk_home, posture=posture) if store is None else store
    return active_store.delete_static_secret(gateway)
