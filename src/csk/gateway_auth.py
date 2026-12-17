"""Gateway cross-process locking, RFC 8628 Device Flow, health probes, and single-flight refresher.

Security invariants:
- Orthogonal cross-process lock at ``locks/gateways/<id>.lock`` (``O_NOFOLLOW | O_CLOEXEC``,
  never unlinked, 30s timeout) acquired OFF the ``asyncio`` event loop via ``asyncio.to_thread``.
- RFC 8628 Device Authorization Flow runs OUTSIDE the lock: captures expected ``(epoch,
  login_generation)`` before interactive flow, verifies ``health_probe`` (HTTP 200 + JSON
  ``body[field] == expected_zone``, redirects disabled, ``truststore`` + ``ca_bundle_path``),
  and commits under lock ONLY if no newer logout/epoch superseded it.
- Double-checked single-flight token refresher (``GatewayTokenManager``) serializes
  single-use ``refresh_token`` rotation across processes, applies ``login_generation`` CAS
  on refresh failure so a stale failure writer never clobbers a newer login, verifies bound
  ``(subject, issuer, audience, granted_scopes)`` on every reload (``gateway_account_changed``),
  never revokes the corporate grant on downstream provider ``401``, and invokes revocation
  observers so active reverse-proxy streams and CONNECT tunnels close promptly.
"""
from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
import errno
import inspect
import json
import math
import os
from pathlib import Path
import random
import re
import stat
import sys
import threading
import time
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    import httpx

from . import identifiers, locking, protocol_json
from .gateway_config import (
    GatewayProfile,
    NullCookieJar,
    build_gateway_ssl_context,
    build_httpx_proxy,
    normalize_gateway_url,
)
from .gateway_keychain import (
    CUSTODY_TIER_TIER1_SAME_UID,
    GatewayCredentialStore,
    GatewayEpochState,
    GatewayKeychainError,
    GatewaySessionSecret,
    GatewayStaticSecret,
    _ensure_private_dir,
    check_custody_tier,
    compute_bound_account_id,
    slot_key_for_gateway,
)

DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS = 30.0
DEFAULT_REFRESH_LEEWAY_SECONDS = 60.0
DEFAULT_EPOCH_POLL_INTERVAL_SECONDS = 0.25

_PERMANENT_OAUTH_REFRESH_ERRORS: frozenset[str] = frozenset(
    {
        "invalid_grant",
        "unauthorized_client",
        "access_denied",
    }
)


_URL_CREDENTIAL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/]+)@")


def _scrub_url_credentials(text: str) -> str:
    """Replace embedded ``user:pass@`` URL credentials with ``[REDACTED]@``."""
    return _URL_CREDENTIAL_RE.sub(r"\1[REDACTED]@", text)


class GatewayAuthError(ValueError):
    """Typed gateway authentication/lock/probe error carrying a stable machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# Orthogonal Cross-Process Gateway Lock (locks/gateways/<id>.lock)
# ---------------------------------------------------------------------------

def gateway_lock_path(csk_home: Path, gateway_id: str) -> Path:
    """Return the stable, never-unlinked lock file path ``locks/gateways/<id>.lock``."""
    if not identifiers.is_valid_identifier(gateway_id):
        raise GatewayAuthError("gateway_config_invalid", f"invalid gateway_id {gateway_id!r}")
    return csk_home / "locks" / "gateways" / f"{gateway_id}.lock"


class GatewayLock:
    """Orthogonal cross-process file lock at ``locks/gateways/<id>.lock``.

    - Strictly orthogonal to ``locking.py``'s Project/Build/ManagerHome lock hierarchy.
    - Opened with ``O_NOFOLLOW | O_CLOEXEC`` and mode ``0600``.
    - Never unlinked (preserves stable inode across competing processes).
    - Bounded timeout (default 30s) raising ``gateway_lock_timeout``.
    """

    def __init__(
        self,
        csk_home: Path,
        gateway_id: str,
        *,
        timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
        lock_filename: str | None = None,
    ) -> None:
        self.csk_home = csk_home
        self.gateway_id = gateway_id
        if lock_filename is not None:
            if not identifiers.is_valid_identifier(gateway_id):
                raise GatewayAuthError("gateway_config_invalid", f"invalid gateway_id {gateway_id!r}")
            self.path = csk_home / "locks" / "gateways" / lock_filename
        else:
            self.path = gateway_lock_path(csk_home, gateway_id)
        self.timeout_seconds = timeout_seconds
        self._fd: int | None = None

    def acquire(self, *, cancel: threading.Event | None = None) -> None:
        if self._fd is not None:
            raise GatewayAuthError("gateway_lock_conflict", f"gateway lock already held for {self.gateway_id}")
        if cancel is not None and cancel.is_set():
            raise GatewayAuthError(
                "gateway_lock_cancelled",
                f"cancelled before acquiring gateway lock {self.gateway_id!r}",
            )
        locks_root = self.csk_home / "locks"
        gateways_locks_dir = locks_root / "gateways"
        try:
            _ensure_private_dir(locks_root, create=True, strict_0700=False)
            _ensure_private_dir(gateways_locks_dir, create=True, strict_0700=True)
        except GatewayKeychainError as exc:
            raise GatewayAuthError("gateway_custody_mismatch", str(exc)) from exc

        flags = os.O_RDWR | os.O_CREAT
        flags |= getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise GatewayAuthError(
                    "gateway_custody_mismatch",
                    f"gateway lock file must not be a symlink: {self.path}",
                ) from exc
            raise GatewayAuthError("gateway_lock_conflict", f"cannot open gateway lock {self.path}: {exc}") from exc

        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise GatewayAuthError("gateway_custody_mismatch", f"gateway lock is not a regular file: {self.path}")
            if sys.platform != "win32":
                if info.st_uid != os.geteuid():
                    raise GatewayAuthError("gateway_custody_mismatch", f"gateway lock owner mismatch: {self.path}")
                if info.st_mode & 0o077:
                    os.fchmod(fd, 0o600)

            deadline = time.monotonic() + max(0.0, self.timeout_seconds)
            while True:
                if cancel is not None and cancel.is_set():
                    raise GatewayAuthError(
                        "gateway_lock_cancelled",
                        f"cancelled while waiting for gateway lock {self.gateway_id!r}",
                    )
                if locking._try_file_lock(fd):
                    if cancel is not None and cancel.is_set():
                        try:
                            locking._unlock_file(fd)
                        except OSError:
                            pass
                        raise GatewayAuthError(
                            "gateway_lock_cancelled",
                            f"cancelled while acquiring gateway lock {self.gateway_id!r}",
                        )
                    self._fd = fd
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GatewayAuthError(
                        "gateway_lock_timeout",
                        f"timed out after {self.timeout_seconds:.1f}s waiting for gateway lock {self.gateway_id!r}",
                    )
                sleep_for = min(remaining, random.uniform(0.01, 0.03))
                if cancel is not None:
                    if cancel.wait(sleep_for):
                        raise GatewayAuthError(
                            "gateway_lock_cancelled",
                            f"cancelled while waiting for gateway lock {self.gateway_id!r}",
                        )
                else:
                    time.sleep(sleep_for)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            locking._unlock_file(fd)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> GatewayLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.release()


@asynccontextmanager
async def async_gateway_lock(
    csk_home: Path,
    gateway_id: str,
    *,
    timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
    lock_filename: str | None = None,
) -> AsyncIterator[GatewayLock]:
    """Acquire and release ``GatewayLock`` strictly OFF the ``asyncio`` event loop (cancel-safe)."""
    lock = GatewayLock(
        csk_home,
        gateway_id,
        timeout_seconds=timeout_seconds,
        lock_filename=lock_filename,
    )
    cancel = threading.Event()
    acq_task = asyncio.create_task(asyncio.to_thread(lock.acquire, cancel=cancel))
    try:
        await acq_task
    except BaseException:
        cancel.set()
        try:
            await asyncio.shield(acq_task)
        except BaseException:
            pass
        if lock._fd is not None:
            await asyncio.to_thread(lock.release)
        raise
    try:
        yield lock
    finally:
        await asyncio.shield(asyncio.to_thread(lock.release))


# ---------------------------------------------------------------------------
# Bound Identity & Claim Extraction
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BoundIdentity:
    """Immutable session identity pinned on first load and verified on every reload."""

    subject: str
    issuer: str
    audience: str | None
    granted_scopes: frozenset[str]


def _decode_jwt_payload_unverified(token: str) -> dict[str, Any]:
    """Best-effort decode of a JWT payload segment for identity/claim extraction (no crypto trust)."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode((payload_b64 + padding).encode("ascii"))
        parsed = protocol_json.loads(raw)
    except (ValueError, protocol_json.ProtocolJSONError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _parse_scopes(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        tokens = [tok for tok in raw.split() if tok]
        return tuple(sorted(set(tokens)))
    if isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        return tuple(sorted({item for item in raw if item}))
    return ()


def _extract_and_verify_token_claims(
    gateway: GatewayProfile,
    token_doc: dict[str, Any],
    *,
    fallback_subject: str | None = None,
    fallback_audience: str | None = None,
    fallback_scopes: tuple[str, ...] = (),
) -> tuple[str, str, str | None, tuple[str, ...]]:
    """Extract and validate ``(subject, issuer, audience, granted_scopes)`` from an OAuth response.

    Supports both JWT tokens and RFC 6749 opaque access tokens (carrying forward bound
    claims via ``fallback_subject`` / ``fallback_audience`` / ``fallback_scopes`` on refresh
    without fabricating synthetic claims when the IdP omits ``aud``).
    """
    id_claims = _decode_jwt_payload_unverified(token_doc["id_token"]) if isinstance(token_doc.get("id_token"), str) else {}
    at_claims = _decode_jwt_payload_unverified(token_doc["access_token"]) if isinstance(token_doc.get("access_token"), str) else {}

    subject: str | None = None
    for candidate in (
        token_doc.get("sub"),
        token_doc.get("account_id"),
        id_claims.get("sub"),
        id_claims.get("account_id"),
        at_claims.get("sub"),
        at_claims.get("account_id"),
        fallback_subject,
    ):
        if isinstance(candidate, str) and candidate.strip():
            subject = candidate.strip()
            break
    if not subject:
        raise GatewayAuthError(
            "gateway_account_changed",
            "token response is missing a bound subject/account_id claim",
        )
    if gateway.auth.expected_subject is not None and subject != gateway.auth.expected_subject:
        raise GatewayAuthError(
            "gateway_account_changed",
            f"authenticated subject {subject!r} does not match expected_subject {gateway.auth.expected_subject!r}",
        )

    raw_iss: str | None = None
    for candidate in (token_doc.get("iss"), id_claims.get("iss"), at_claims.get("iss")):
        if isinstance(candidate, str) and candidate.strip():
            raw_iss = candidate.strip()
            break
    expected_issuer = gateway.auth.issuer
    if raw_iss is not None:
        try:
            norm_iss = normalize_gateway_url(raw_iss.rstrip("/"), field_name="token.iss")
        except ValueError as exc:
            raise GatewayAuthError("gateway_account_changed", f"malformed token issuer: {exc}") from exc
        if expected_issuer and norm_iss != expected_issuer:
            raise GatewayAuthError(
                "gateway_account_changed",
                f"token issuer {norm_iss!r} does not match configured issuer {expected_issuer!r}",
            )
        issuer = norm_iss
    else:
        issuer = expected_issuer

    raw_aud: Any = None
    for candidate in (token_doc.get("aud"), id_claims.get("aud"), at_claims.get("aud")):
        if candidate is not None:
            raw_aud = candidate
            break
    audience: str | None = None
    if isinstance(raw_aud, str) and raw_aud:
        aud_list = [raw_aud]
        audience = raw_aud
    elif isinstance(raw_aud, list) and all(isinstance(a, str) and a for a in raw_aud) and raw_aud:
        aud_list = list(raw_aud)
        audience = gateway.auth.audience if gateway.auth.audience in aud_list else aud_list[0]
    else:
        aud_list = []
        audience = fallback_audience

    if gateway.auth.audience is not None:
        if aud_list:
            if gateway.auth.audience not in aud_list:
                raise GatewayAuthError(
                    "gateway_account_changed",
                    f"token audience {aud_list!r} does not include configured audience {gateway.auth.audience!r}",
                )
        elif audience != gateway.auth.audience:
            raise GatewayAuthError(
                "gateway_account_changed",
                f"token response is missing configured audience {gateway.auth.audience!r}",
            )

    granted_scopes: tuple[str, ...] = ()
    for candidate in (token_doc.get("scope"), id_claims.get("scope"), at_claims.get("scope"), at_claims.get("scp")):
        parsed = _parse_scopes(candidate)
        if parsed:
            granted_scopes = parsed
            break
    if not granted_scopes:
        granted_scopes = fallback_scopes or tuple(sorted(set(gateway.auth.scopes)))

    if gateway.auth.scopes:
        missing = sorted(set(gateway.auth.scopes) - set(granted_scopes))
        if missing:
            raise GatewayAuthError(
                "gateway_account_changed",
                f"token is missing required scope(s): {', '.join(missing)}",
            )

    return subject, issuer, audience, granted_scopes


def verify_bound_identity(expected: BoundIdentity, secret: GatewaySessionSecret) -> None:
    """Verify reloaded session secret preserves bound ``(subject, issuer, audience, granted_scopes)``."""
    if secret.subject != expected.subject:
        raise GatewayAuthError(
            "gateway_account_changed",
            f"gateway account subject changed from {expected.subject!r} to {secret.subject!r}",
        )
    if secret.issuer != expected.issuer:
        raise GatewayAuthError(
            "gateway_account_changed",
            f"gateway token issuer changed from {expected.issuer!r} to {secret.issuer!r}",
        )
    if secret.audience != expected.audience:
        raise GatewayAuthError(
            "gateway_account_changed",
            f"gateway token audience changed from {expected.audience!r} to {secret.audience!r}",
        )
    if frozenset(secret.granted_scopes) != expected.granted_scopes:
        raise GatewayAuthError(
            "gateway_account_changed",
            "gateway token granted_scopes changed across session reload",
        )


# ---------------------------------------------------------------------------
# HTTP Client Factory & Zone / Health Probe
# ---------------------------------------------------------------------------

def _build_gateway_async_client(
    gateway: GatewayProfile,
    *,
    proxy_url: str | None = None,
    timeout_seconds: float = 15.0,
) -> httpx.AsyncClient:
    import httpx
    ssl_ctx = build_gateway_ssl_context(gateway.ca_bundle_path)
    effective_proxy = proxy_url if proxy_url is not None else gateway.upstream_proxy
    proxy_arg = build_httpx_proxy(effective_proxy, ssl_ctx)
    return httpx.AsyncClient(
        trust_env=False,
        proxy=proxy_arg,
        verify=ssl_ctx,
        follow_redirects=False,
        timeout=httpx.Timeout(timeout_seconds),
        cookies=NullCookieJar(),
    )


def _extract_dotted_field(body: dict[str, Any], field_path: str) -> tuple[bool, Any]:
    if field_path in body:
        return True, body[field_path]
    current: Any = body
    for part in field_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


@dataclass(frozen=True)
class HealthProbeResult:
    """Non-secret result of a gateway health/zone probe."""

    ok: bool
    skipped: bool = False
    status_code: int | None = None
    url: str | None = None
    field: str | None = None
    expected_zone: str | None = None
    observed_zone: str | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "skipped": self.skipped,
            "status_code": self.status_code,
            "url": self.url,
            "field": self.field,
            "expected_zone": self.expected_zone,
            "observed_zone": self.observed_zone,
            "detail": self.detail,
        }


async def verify_health_probe(
    gateway: GatewayProfile,
    access_token: str | None = None,
    *,
    client: httpx.AsyncClient | None = None,
    proxy_url: str | None = None,
) -> HealthProbeResult:
    """Verify ``gateway.health_probe`` (HTTP 200 + JSON ``body[field] == expected_zone``).

    Redirects are strictly disabled (3xx with ``Location`` raises ``gateway_redirect_refused``).
    Uses ``truststore`` + ``ca_bundle_path`` when creating its own ``httpx.AsyncClient``.
    """
    import httpx
    probe = gateway.health_probe
    if probe is None:
        return HealthProbeResult(ok=True, skipped=True, detail="no health_probe configured")
    if not gateway.url:
        raise GatewayAuthError("gateway_config_invalid", f"gateway {gateway.id!r} has no upstream URL for health_probe")

    probe_url = f"{gateway.url}{probe.path}"
    headers: dict[str, str] = {"Accept": "application/json", "Accept-Encoding": "identity"}
    headers.update(gateway.extra_headers)
    if access_token is not None:
        headers[gateway.auth.inject_header] = gateway.auth.format_header_value(access_token)

    owns_client = client is None
    active_client = (
        _build_gateway_async_client(gateway, proxy_url=proxy_url, timeout_seconds=probe.timeout_seconds)
        if client is None
        else client
    )
    try:
        try:
            response = await active_client.get(probe_url, headers=headers, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise GatewayAuthError(
                "gateway_health_probe_failed",
                f"health probe request to {_scrub_url_credentials(probe_url)} failed: {_scrub_url_credentials(str(exc))}",
            ) from exc
    finally:
        if owns_client:
            await active_client.aclose()

    if 300 <= response.status_code < 400 and "location" in response.headers:
        raise GatewayAuthError(
            "gateway_redirect_refused",
            f"health probe received redirect HTTP {response.status_code} (redirects are forbidden)",
        )
    if response.status_code != 200:
        raise GatewayAuthError(
            "gateway_health_probe_failed",
            f"health probe returned HTTP {response.status_code} (expected 200)",
        )
    try:
        body = protocol_json.loads(response.content)
    except protocol_json.ProtocolJSONError as exc:
        raise GatewayAuthError("gateway_health_probe_failed", "health probe body is not valid JSON") from exc
    if not isinstance(body, dict):
        raise GatewayAuthError("gateway_health_probe_failed", "health probe body must be a JSON object")

    found, actual = _extract_dotted_field(body, probe.field)
    if not found or not isinstance(actual, str) or actual != probe.expected_zone:
        raise GatewayAuthError(
            "gateway_health_probe_failed",
            f"health probe zone mismatch for field {probe.field!r}: expected {probe.expected_zone!r}, got {actual!r}",
        )
    return HealthProbeResult(
        ok=True,
        skipped=False,
        status_code=response.status_code,
        url=probe_url,
        field=probe.field,
        expected_zone=probe.expected_zone,
        observed_zone=actual,
    )


def verify_health_probe_sync(
    gateway: GatewayProfile,
    access_token: str | None = None,
    *,
    proxy_url: str | None = None,
) -> HealthProbeResult:
    """Synchronous wrapper around :func:`verify_health_probe` for CLI commands."""
    return asyncio.run(verify_health_probe(gateway, access_token, proxy_url=proxy_url))


# ---------------------------------------------------------------------------
# OIDC Discovery & RFC 8628 Device Authorization Flow
# ---------------------------------------------------------------------------

async def _resolve_oauth_endpoints(
    gateway: GatewayProfile,
    client: httpx.AsyncClient,
) -> tuple[str, str]:
    """Resolve ``(device_authorization_endpoint, token_endpoint)`` from config or OIDC discovery."""
    import httpx
    dev_ep = gateway.auth.device_authorization_endpoint
    tok_ep = gateway.auth.token_endpoint
    if dev_ep and tok_ep:
        return dev_ep, tok_ep
    if not gateway.auth.issuer:
        raise GatewayAuthError("gateway_config_invalid", "OAuth issuer is required for endpoint discovery")
    disc_url = f"{gateway.auth.issuer}/.well-known/openid-configuration"
    try:
        resp = await client.get(
            disc_url,
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        raise GatewayAuthError(
            "gateway_unreachable",
            f"OIDC discovery failed: {_scrub_url_credentials(str(exc))}",
        ) from exc
    if 300 <= resp.status_code < 400 and "location" in resp.headers:
        raise GatewayAuthError("gateway_redirect_refused", "OIDC discovery returned a redirect (forbidden)")
    if resp.status_code != 200:
        raise GatewayAuthError("gateway_unreachable", f"OIDC discovery returned HTTP {resp.status_code}")
    try:
        doc = protocol_json.loads(resp.content)
    except protocol_json.ProtocolJSONError as exc:
        raise GatewayAuthError("gateway_unreachable", "OIDC discovery returned invalid JSON") from exc
    if not isinstance(doc, dict):
        raise GatewayAuthError("gateway_unreachable", "OIDC discovery response must be a JSON object")

    raw_dev = dev_ep or doc.get("device_authorization_endpoint")
    raw_tok = tok_ep or doc.get("token_endpoint")
    if not isinstance(raw_dev, str) or not isinstance(raw_tok, str):
        raise GatewayAuthError(
            "gateway_config_invalid",
            "OIDC discovery is missing device_authorization_endpoint or token_endpoint",
        )
    return (
        normalize_gateway_url(raw_dev, field_name="device_authorization_endpoint"),
        normalize_gateway_url(raw_tok, field_name="token_endpoint"),
    )


async def _resolve_token_endpoint(
    gateway: GatewayProfile,
    client: httpx.AsyncClient,
) -> str:
    if gateway.auth.token_endpoint:
        return gateway.auth.token_endpoint
    _, tok_ep = await _resolve_oauth_endpoints(gateway, client)
    return tok_ep


@dataclass(frozen=True)
class DeviceCodePrompt:
    """Operator-visible RFC 8628 prompt data (NEVER contains ``device_code``)."""

    verification_uri: str
    verification_uri_complete: str | None
    user_code: str
    expires_in: int
    interval: int


@dataclass(frozen=True)
class LoginResult:
    """Strictly non-secret result of a completed gateway login."""

    gateway_id: str
    epoch_state: GatewayEpochState
    subject: str
    issuer: str
    audience: str | None
    granted_scopes: tuple[str, ...]
    health_probe: HealthProbeResult

    def to_dict(self) -> dict[str, Any]:
        return {
            "gateway_id": self.gateway_id,
            "epoch": self.epoch_state.epoch,
            "login_generation": self.epoch_state.login_generation,
            "revoked": self.epoch_state.revoked,
            "logged_in_at": self.epoch_state.logged_in_at,
            "expires_at": int(self.epoch_state.expires_at) if self.epoch_state.expires_at is not None else None,
            "storage_tier": self.epoch_state.storage_tier,
            "subject": self.subject,
            "issuer": self.issuer,
            "audience": self.audience,
            "granted_scopes": list(self.granted_scopes),
            "health_probe": self.health_probe.to_dict(),
        }


def _enforce_effective_min_custody_tier(
    csk_home: Path,
    min_custody_tier: str | None = None,
) -> None:
    """Resolve effective ``security.min_custody_tier`` (including System Policy) and enforce the stricter floor."""
    from . import config as _csk_config
    from . import gateway_sidecar as _csk_sidecar

    cfg_path = _csk_sidecar._resolve_config_path_for_home(csk_home)
    try:
        eff_cfg = _csk_config.load_config(cfg_path, quiet=True)
    except _csk_config.ConfigError as exc:
        from .exit_codes import extract_error_code

        code = extract_error_code(exc) or "gateway_config_invalid"
        raise GatewayAuthError(code, str(exc)) from exc
    except OSError as exc:
        raise GatewayAuthError("gateway_config_invalid", str(exc)) from exc
    raw_cfg_tier = getattr(eff_cfg, "security_min_custody_tier", None)
    if isinstance(raw_cfg_tier, str) and raw_cfg_tier:
        try:
            check_custody_tier(CUSTODY_TIER_TIER1_SAME_UID, raw_cfg_tier)
        except GatewayKeychainError as exc:
            raise GatewayAuthError(exc.code, exc.detail) from exc
    if min_custody_tier is not None:
        if not isinstance(min_custody_tier, str) or not min_custody_tier.strip():
            raise GatewayAuthError("custody_tier_invalid", "min_custody_tier must be a non-empty string")
        try:
            check_custody_tier(CUSTODY_TIER_TIER1_SAME_UID, min_custody_tier)
        except GatewayKeychainError as exc:
            raise GatewayAuthError(exc.code, exc.detail) from exc


async def login_device_flow(
    csk_home: Path,
    gateway: GatewayProfile,
    *,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
    min_custody_tier: str | None = None,
    on_prompt: Callable[[DeviceCodePrompt], Any] | None = None,
    client: httpx.AsyncClient | None = None,
    proxy_url: str | None = None,
    lock_timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
    poll_sleep: Callable[[float], Any] | None = None,
    clock: Callable[[], float] | None = None,
    max_wait_seconds: float | None = None,
) -> LoginResult:
    """Execute RFC 8628 Device Flow OUTSIDE the lock, verify probe, and CAS-commit under lock.

    Stale login safety: captures ``(epoch, login_generation)`` BEFORE starting the interactive
    flow. When committing under ``GatewayLock``, if any concurrent logout or newer login
    advanced ``.epoch``, the commit is REFUSED with ``gateway_epoch_changed``.
    """
    import httpx
    if gateway.auth.mode != "oauth_device":
        raise GatewayAuthError(
            "gateway_config_invalid",
            f"gateway {gateway.id!r} auth.mode={gateway.auth.mode!r} does not support device login",
        )
    now_fn = time.time if clock is None else clock
    active_store = GatewayCredentialStore(csk_home, posture=posture, clock=now_fn) if store is None else store
    await asyncio.to_thread(_enforce_effective_min_custody_tier, csk_home, min_custody_tier)
    sleep_fn = asyncio.sleep if poll_sleep is None else poll_sleep

    # Step 1 (OUTSIDE lock): capture expected baseline (epoch, login_generation).
    baseline = await asyncio.to_thread(active_store.read_epoch, gateway.id)
    expected_epoch_num = baseline.epoch if baseline is not None else 0
    expected_login_gen = baseline.login_generation if baseline is not None else 0

    owns_client = client is None
    active_client = _build_gateway_async_client(gateway, proxy_url=proxy_url) if client is None else client
    try:
        device_ep, token_ep = await _resolve_oauth_endpoints(gateway, active_client)

        # Step 2 (OUTSIDE lock): initiate RFC 8628 device authorization.
        req_form: dict[str, str] = {"client_id": gateway.auth.client_id}
        if gateway.auth.scopes:
            req_form["scope"] = " ".join(gateway.auth.scopes)
        if gateway.auth.audience:
            req_form["audience"] = gateway.auth.audience

        try:
            dev_resp = await active_client.post(
                device_ep,
                data=req_form,
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            raise GatewayAuthError(
                "gateway_unreachable",
                f"device authorization request failed: {_scrub_url_credentials(str(exc))}",
            ) from exc
        if 300 <= dev_resp.status_code < 400 and "location" in dev_resp.headers:
            raise GatewayAuthError("gateway_redirect_refused", "device authorization endpoint returned redirect")
        if dev_resp.status_code != 200:
            raise GatewayAuthError(
                "gateway_login_failed",
                f"device authorization endpoint returned HTTP {dev_resp.status_code}",
            )
        try:
            dev_doc = protocol_json.loads(dev_resp.content)
        except protocol_json.ProtocolJSONError as exc:
            raise GatewayAuthError("gateway_login_failed", "device authorization response is not valid JSON") from exc
        if not isinstance(dev_doc, dict):
            raise GatewayAuthError("gateway_login_failed", "device authorization response must be a JSON object")

        device_code = dev_doc.get("device_code")
        user_code = dev_doc.get("user_code")
        verification_uri = dev_doc.get("verification_uri")
        verification_uri_complete = dev_doc.get("verification_uri_complete")
        expires_in_raw = dev_doc.get("expires_in", 600)
        interval_raw = dev_doc.get("interval", 5)
        if (
            not isinstance(device_code, str)
            or not device_code
            or not isinstance(user_code, str)
            or not user_code
            or not isinstance(verification_uri, str)
            or not verification_uri
            or isinstance(expires_in_raw, bool)
            or not isinstance(expires_in_raw, int)
            or expires_in_raw <= 0
            or isinstance(interval_raw, bool)
            or not isinstance(interval_raw, int)
            or interval_raw < 0
        ):
            raise GatewayAuthError("gateway_login_failed", "malformed RFC 8628 device authorization response")

        prompt = DeviceCodePrompt(
            verification_uri=verification_uri,
            verification_uri_complete=verification_uri_complete if isinstance(verification_uri_complete, str) else None,
            user_code=user_code,
            expires_in=expires_in_raw,
            interval=max(1, interval_raw) if interval_raw > 0 else 0,
        )
        if on_prompt is not None:
            maybe_awaitable = on_prompt(prompt)
            if inspect.isawaitable(maybe_awaitable):
                await maybe_awaitable

        # Step 3 (OUTSIDE lock): poll token_endpoint until authorized.
        effective_timeout = float(expires_in_raw)
        if max_wait_seconds is not None:
            effective_timeout = min(effective_timeout, max_wait_seconds)
        deadline = time.monotonic() + effective_timeout
        poll_interval = float(interval_raw)
        token_doc: dict[str, Any] | None = None

        while True:
            try:
                tok_resp = await active_client.post(
                    token_ep,
                    data={
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                        "device_code": device_code,
                        "client_id": gateway.auth.client_id,
                    },
                    headers={"Accept": "application/json", "Accept-Encoding": "identity"},
                    follow_redirects=False,
                )
            except httpx.HTTPError as exc:
                raise GatewayAuthError(
                    "gateway_unreachable",
                    f"token poll request failed: {_scrub_url_credentials(str(exc))}",
                ) from exc
            if 300 <= tok_resp.status_code < 400 and "location" in tok_resp.headers:
                raise GatewayAuthError("gateway_redirect_refused", "token endpoint returned redirect")

            try:
                parsed = protocol_json.loads(tok_resp.content)
            except protocol_json.ProtocolJSONError as exc:
                raise GatewayAuthError("gateway_login_failed", "token endpoint returned invalid JSON") from exc
            if not isinstance(parsed, dict):
                raise GatewayAuthError("gateway_login_failed", "token endpoint response must be a JSON object")

            if tok_resp.status_code == 200 and isinstance(parsed.get("access_token"), str) and parsed["access_token"]:
                token_doc = parsed
                break

            err_code = str(parsed.get("error", ""))
            if err_code == "authorization_pending":
                pass
            elif err_code == "slow_down":
                poll_interval += 5.0
            elif err_code in {"expired_token", "access_denied"}:
                raise GatewayAuthError("gateway_login_failed", f"device authorization ended with {err_code}")
            else:
                raise GatewayAuthError(
                    "gateway_login_failed",
                    f"token endpoint refused request (HTTP {tok_resp.status_code}, error={err_code or 'unknown'})",
                )

            if time.monotonic() >= deadline:
                raise GatewayAuthError("gateway_login_failed", "device authorization timed out")
            wait_sec = min(poll_interval, max(0.0, deadline - time.monotonic()))
            maybe = sleep_fn(wait_sec)
            if inspect.isawaitable(maybe):
                await maybe

        assert token_doc is not None
        access_token = str(token_doc["access_token"])
        refresh_token_raw = token_doc.get("refresh_token")
        refresh_token = str(refresh_token_raw) if isinstance(refresh_token_raw, str) and refresh_token_raw else None
        token_type = str(token_doc.get("token_type", "Bearer"))
        expires_in_val = token_doc.get("expires_in", 3600)
        if (
            isinstance(expires_in_val, bool)
            or not isinstance(expires_in_val, (int, float))
            or (isinstance(expires_in_val, float) and not math.isfinite(expires_in_val))
            or expires_in_val <= 0
        ):
            raise GatewayAuthError("gateway_login_failed", "token response has invalid expires_in")
        issued_at = int(now_fn())
        expires_at = issued_at + int(expires_in_val)

        # Step 4: verify identity claims & verify health_probe BEFORE committing!
        subject, issuer, audience, granted_scopes = _extract_and_verify_token_claims(gateway, token_doc)
        probe_result = await verify_health_probe(
            gateway,
            access_token,
            client=active_client,
            proxy_url=proxy_url,
        )
    finally:
        if owns_client:
            await active_client.aclose()

    # Step 5: Acquire GatewayLock OFF the event loop and CAS-commit ONLY if no newer epoch/logout superseded us.
    slot_key = slot_key_for_gateway(gateway)
    async with async_gateway_lock(csk_home, gateway.id, timeout_seconds=lock_timeout_seconds):
        current = await asyncio.to_thread(active_store.read_epoch, gateway.id)
        curr_epoch_num = current.epoch if current is not None else 0
        curr_login_gen = current.login_generation if current is not None else 0
        if curr_epoch_num != expected_epoch_num or curr_login_gen != expected_login_gen:
            raise GatewayAuthError(
                "gateway_epoch_changed",
                f"gateway {gateway.id!r} custody state changed during interactive login "
                f"(expected epoch={expected_epoch_num}/gen={expected_login_gen}, "
                f"observed epoch={curr_epoch_num}/gen={curr_login_gen}); refusing stale login commit",
            )
        new_epoch = curr_epoch_num + 1
        new_login_gen = curr_login_gen + 1
        secret = GatewaySessionSecret(
            slot_key=slot_key,
            gateway_id=gateway.id,
            epoch=new_epoch,
            login_generation=new_login_gen,
            access_token=access_token,
            refresh_token=refresh_token,
            token_type=token_type,
            expires_at=expires_at,
            issued_at=issued_at,
            subject=subject,
            issuer=issuer,
            audience=audience,
            granted_scopes=granted_scopes,
        )
        committed_epoch = await asyncio.to_thread(active_store.commit_login, gateway, secret)

    return LoginResult(
        gateway_id=gateway.id,
        epoch_state=committed_epoch,
        subject=subject,
        issuer=issuer,
        audience=audience,
        granted_scopes=granted_scopes,
        health_probe=probe_result,
    )


def login_device_flow_sync(
    csk_home: Path,
    gateway: GatewayProfile,
    *,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
    min_custody_tier: str | None = None,
    on_prompt: Callable[[DeviceCodePrompt], Any] | None = None,
    proxy_url: str | None = None,
    lock_timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
    max_wait_seconds: float | None = None,
) -> LoginResult:
    """Synchronous wrapper around :func:`login_device_flow` for CLI commands."""
    return asyncio.run(
        login_device_flow(
            csk_home,
            gateway,
            store=store,
            posture=posture,
            min_custody_tier=min_custody_tier,
            on_prompt=on_prompt,
            proxy_url=proxy_url,
            lock_timeout_seconds=lock_timeout_seconds,
            max_wait_seconds=max_wait_seconds,
        )
    )


def logout_gateway(
    csk_home: Path,
    gateway: GatewayProfile,
    *,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
    lock_timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
) -> GatewayEpochState:
    """Revoke ``gateway`` custody under lock: bumps ``.epoch`` tombstone BEFORE Keychain deletion."""
    active_store = GatewayCredentialStore(csk_home, posture=posture) if store is None else store
    with GatewayLock(csk_home, gateway.id, timeout_seconds=lock_timeout_seconds):
        tombstone, _ = active_store.revoke_and_delete(gateway)
        return tombstone


async def async_logout_gateway(
    csk_home: Path,
    gateway: GatewayProfile,
    *,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
    lock_timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
) -> GatewayEpochState:
    """Async variant of :func:`logout_gateway` acquiring the cross-process lock OFF the event loop."""
    active_store = GatewayCredentialStore(csk_home, posture=posture) if store is None else store
    async with async_gateway_lock(csk_home, gateway.id, timeout_seconds=lock_timeout_seconds):
        tombstone, _ = await asyncio.to_thread(active_store.revoke_and_delete, gateway)
        return tombstone


def set_static_secret(
    csk_home: Path,
    gateway: GatewayProfile,
    secret: str = "",
    *,
    prefix_secrets: Mapping[str, str] | None = None,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
    min_custody_tier: str | None = None,
    lock_timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
) -> GatewayEpochState:
    """Store or rotate a static secret under ``GatewayLock`` (bumping ``.epoch`` on rotation)."""
    if gateway.auth.mode != "static_secret":
        raise GatewayAuthError(
            "gateway_config_invalid",
            f"gateway {gateway.id!r} auth.mode={gateway.auth.mode!r} does not support static_secret",
        )
    _enforce_effective_min_custody_tier(csk_home, min_custody_tier)
    active_store = GatewayCredentialStore(csk_home, posture=posture) if store is None else store
    with GatewayLock(csk_home, gateway.id, timeout_seconds=lock_timeout_seconds):
        return active_store.store_static_secret(gateway, secret, prefix_secrets=prefix_secrets)


async def async_set_static_secret(
    csk_home: Path,
    gateway: GatewayProfile,
    secret: str = "",
    *,
    prefix_secrets: Mapping[str, str] | None = None,
    store: GatewayCredentialStore | None = None,
    posture: str = "permissive",
    min_custody_tier: str | None = None,
    lock_timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
) -> GatewayEpochState:
    """Async variant of :func:`set_static_secret` acquiring ``GatewayLock`` OFF the event loop."""
    if gateway.auth.mode != "static_secret":
        raise GatewayAuthError(
            "gateway_config_invalid",
            f"gateway {gateway.id!r} auth.mode={gateway.auth.mode!r} does not support static_secret",
        )
    await asyncio.to_thread(_enforce_effective_min_custody_tier, csk_home, min_custody_tier)
    active_store = GatewayCredentialStore(csk_home, posture=posture) if store is None else store
    async with async_gateway_lock(csk_home, gateway.id, timeout_seconds=lock_timeout_seconds):
        return await asyncio.to_thread(
            active_store.store_static_secret,
            gateway,
            secret,
            prefix_secrets=prefix_secrets,
        )


# ---------------------------------------------------------------------------
# Double-Checked Single-Flight Token Manager & Revocation Observer
# ---------------------------------------------------------------------------

RevocationCallback = Callable[[str], Any]


class GatewayTokenManager:
    """Double-checked single-flight OAuth token manager with active revocation observers.

    Primary integration point for reverse-proxy (``:p1``), CONNECT relay (``:p2``/``:p2b``),
    and sidecar workers:
    - ``await manager.get_access_token()`` returns a valid, non-revoked access token,
      coalescing concurrent refreshes both within the process and across processes via
      ``locks/gateways/<id>.lock`` (acquired OFF the asyncio event loop).
    - ``manager.check_revoked()`` / ``await manager.acheck_revoked()`` inspects ``.epoch``
      and triggers all registered revocation callbacks to close active tunnels / abort streams.
    - ``manager.add_revocation_listener(cb)`` registers sync or async revocation observers.
    - ``manager.start_revocation_watcher()`` polls ``.epoch`` in the background so idle open
      tunnels are closed promptly on external ``csk gateway logout`` / ``remove``.
    - ``manager.report_upstream_status(401, source="provider")`` guarantees a downstream
      provider ``401`` NEVER revokes the corporate gateway grant.
    """

    def __init__(
        self,
        csk_home: Path,
        gateway: GatewayProfile,
        *,
        store: GatewayCredentialStore | None = None,
        posture: str = "permissive",
        refresh_leeway_seconds: float = DEFAULT_REFRESH_LEEWAY_SECONDS,
        lock_timeout_seconds: float = DEFAULT_GATEWAY_LOCK_TIMEOUT_SECONDS,
        proxy_url: str | None = None,
        http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
        clock: Callable[[], float] | None = None,
        epoch_poll_interval_seconds: float = DEFAULT_EPOCH_POLL_INTERVAL_SECONDS,
        min_custody_tier: str | None = None,
    ) -> None:
        self.csk_home = csk_home
        self.gateway = gateway
        self.posture = posture
        self._clock = time.time if clock is None else clock
        self.store = (
            GatewayCredentialStore(csk_home, posture=posture, clock=self._clock)
            if store is None
            else store
        )
        self.refresh_leeway_seconds = refresh_leeway_seconds
        self.lock_timeout_seconds = lock_timeout_seconds
        self.proxy_url = proxy_url
        self._http_client_factory = http_client_factory
        self.epoch_poll_interval_seconds = epoch_poll_interval_seconds
        self._min_custody_tier = min_custody_tier

        self._inproc_lock = asyncio.Lock()
        self._cached_secret: GatewaySessionSecret | None = None
        self._cached_static: GatewayStaticSecret | None = None
        self._bound_identity: BoundIdentity | None = None
        self._bound_account_id: str | None = None
        self._bound_epoch_account_seen = False
        self._bound_epoch: int | None = None
        self._bound_login_generation: int | None = None
        self._revoked = False
        self._revocation_reason: str | None = None
        self._listeners: list[RevocationCallback] = []
        self._listeners_fired = False
        self._watcher_task: asyncio.Task[None] | None = None
        self._pending_refresh_tasks: set[asyncio.Task[str]] = set()
        self._slot_key = slot_key_for_gateway(gateway)

    @property
    def custody_tier(self) -> str:
        """Honest credential custody tier label for this manager."""
        return CUSTODY_TIER_TIER1_SAME_UID

    def get_all_active_secrets(self) -> tuple[str, ...]:
        """Return all real secret strings currently held by this manager for streaming redaction."""
        if self._cached_static is not None:
            return self._cached_static.all_secrets()
        if self._cached_secret is not None:
            out: list[str] = []
            if self._cached_secret.access_token:
                out.append(self._cached_secret.access_token)
            if (
                self._cached_secret.refresh_token
                and self._cached_secret.refresh_token not in out
            ):
                out.append(self._cached_secret.refresh_token)
            return tuple(out)
        return ()

    @property
    def is_revoked(self) -> bool:
        return self._revoked

    @property
    def revocation_reason(self) -> str | None:
        return self._revocation_reason

    @property
    def bound_identity(self) -> BoundIdentity | None:
        return self._bound_identity

    @property
    def bound_epoch(self) -> int | None:
        return self._bound_epoch

    @property
    def bound_login_generation(self) -> int | None:
        return self._bound_login_generation

    def current_epoch_state(self) -> GatewayEpochState | None:
        """Read-only inspection of current ``.epoch`` state."""
        return self.store.read_epoch(self.gateway.id)

    def add_revocation_listener(self, callback: RevocationCallback) -> Callable[[], None]:
        """Register a sync or async callback ``callback(reason: str)`` fired upon revocation.

        Returns an unsubscribe callable. If the manager is already revoked, schedules/invokes
        the callback immediately.
        """
        self._listeners.append(callback)
        if self._revoked:
            self._invoke_single_listener(callback, self._revocation_reason or "gateway_session_revoked")

        def _unsubscribe() -> None:
            try:
                self._listeners.remove(callback)
            except ValueError:
                pass

        return _unsubscribe

    def _invoke_single_listener(self, callback: RevocationCallback, reason: str) -> None:
        try:
            result = callback(reason)
        except Exception:
            return
        if inspect.isawaitable(result):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
            loop.create_task(self._await_listener(result))

    @staticmethod
    async def _await_listener(awaitable: Any) -> None:
        try:
            await awaitable
        except Exception:
            pass

    def _trigger_revocation(self, reason: str) -> None:
        self._revoked = True
        self._revocation_reason = reason
        self._cached_secret = None
        self._cached_static = None
        if self._listeners_fired:
            return
        self._listeners_fired = True
        for cb in list(self._listeners):
            self._invoke_single_listener(cb, reason)

    async def _atrigger_revocation(self, reason: str) -> None:
        self._revoked = True
        self._revocation_reason = reason
        self._cached_secret = None
        self._cached_static = None
        if self._listeners_fired:
            return
        self._listeners_fired = True
        for cb in list(self._listeners):
            try:
                result = cb(reason)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                pass

    def _evaluate_epoch_revocation(self) -> tuple[bool, str | None, GatewayEpochState | None]:
        if self._revoked:
            return True, self._revocation_reason or "gateway_session_revoked", None
        transient_errnos = {errno.EAGAIN, getattr(errno, "EWOULDBLOCK", errno.EAGAIN), errno.EINTR}
        try:
            epoch_state = self.store.read_epoch(self.gateway.id)
        except OSError as exc:
            if exc.errno in transient_errnos:
                return False, None, None
            return True, "gateway_custody_mismatch", None
        except GatewayKeychainError as exc:
            if exc.code == "gateway_epoch_transient":
                return False, None, None
            return True, exc.code, None
        if epoch_state is None:
            if (
                self._cached_secret is not None
                or self._cached_static is not None
                or self._bound_identity is not None
                or self._bound_epoch is not None
            ):
                return True, "gateway_session_revoked", None
            return False, None, None
        if epoch_state.revoked:
            return True, "gateway_session_revoked", epoch_state
        if epoch_state.slot_key != self._slot_key:
            return True, "gateway_custody_mismatch", epoch_state
        curr_acct = epoch_state.bound_account_id
        if self._bound_epoch is None or self._bound_login_generation is None:
            self._bound_epoch = epoch_state.epoch
            self._bound_login_generation = epoch_state.login_generation
            if self._bound_account_id is not None:
                if curr_acct is not None:
                    if curr_acct != self._bound_account_id:
                        return True, "gateway_account_changed", epoch_state
                    self._bound_epoch_account_seen = True
                elif self._bound_epoch_account_seen:
                    return True, "gateway_account_changed", epoch_state
            elif curr_acct is not None:
                self._bound_account_id = curr_acct
                self._bound_epoch_account_seen = True
        else:
            bound_revocations = self._bound_epoch - self._bound_login_generation
            curr_revocations = epoch_state.epoch - epoch_state.login_generation
            if (
                epoch_state.epoch < self._bound_epoch
                or epoch_state.login_generation < self._bound_login_generation
                or curr_revocations != bound_revocations
            ):
                return True, "gateway_session_revoked", epoch_state
            advanced = (
                epoch_state.epoch != self._bound_epoch
                or epoch_state.login_generation != self._bound_login_generation
            )
            if self._bound_account_id is not None:
                if curr_acct is not None:
                    if curr_acct != self._bound_account_id:
                        return True, "gateway_account_changed", epoch_state
                    self._bound_epoch_account_seen = True
                elif self._bound_epoch_account_seen:
                    return True, "gateway_account_changed", epoch_state
            elif curr_acct is not None:
                if advanced:
                    return True, "gateway_account_changed", epoch_state
                self._bound_account_id = curr_acct
                self._bound_epoch_account_seen = True
        return False, None, epoch_state

    def check_revoked(self) -> bool:
        """Synchronously check ``.epoch`` for revocation and fire observers if revoked."""
        revoked, reason, _ = self._evaluate_epoch_revocation()
        if revoked:
            self._trigger_revocation(reason or "gateway_session_revoked")
            return True
        return False

    async def acheck_revoked(self) -> bool:
        """Asynchronously check ``.epoch`` for revocation (off event loop) and fire observers."""
        revoked, reason, _ = await asyncio.to_thread(self._evaluate_epoch_revocation)
        if revoked:
            await self._atrigger_revocation(reason or "gateway_session_revoked")
            return True
        return False

    def start_revocation_watcher(self) -> asyncio.Task[None]:
        """Start background polling of ``.epoch`` to notify listeners promptly when revoked."""
        if self._watcher_task is not None and not self._watcher_task.done():
            return self._watcher_task

        async def _watch() -> None:
            while not self._revoked:
                if await self.acheck_revoked():
                    return
                await asyncio.sleep(self.epoch_poll_interval_seconds)

        self._watcher_task = asyncio.create_task(_watch(), name=f"csk-gw-epoch-watch-{self.gateway.id}")
        return self._watcher_task

    async def stop_revocation_watcher(self) -> None:
        task = self._watcher_task
        self._watcher_task = None
        self._cached_secret = None
        self._cached_static = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def __aenter__(self) -> GatewayTokenManager:
        self.start_revocation_watcher()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        await self.stop_revocation_watcher()

    def report_upstream_status(
        self,
        status_code: int,
        *,
        source: Literal["provider", "gateway"] = "provider",
    ) -> None:
        """Record an upstream HTTP status without revoking corporate grant on provider 401.

        A downstream model provider returning ``401`` (e.g. bad provider API key or
        provider-side session error) MUST NEVER revoke the corporate gateway OAuth grant
        or touch ``.epoch`` / OS Keychain.
        """
        del status_code, source
        return None

    def _bind_or_verify_identity(self, secret: GatewaySessionSecret) -> None:
        if self.gateway.auth.expected_subject is not None and secret.subject != self.gateway.auth.expected_subject:
            raise GatewayAuthError(
                "gateway_account_changed",
                f"gateway subject {secret.subject!r} mismatches expected_subject {self.gateway.auth.expected_subject!r}",
            )
        if self.gateway.auth.issuer and secret.issuer != self.gateway.auth.issuer:
            raise GatewayAuthError(
                "gateway_account_changed",
                f"gateway issuer {secret.issuer!r} mismatches configured issuer {self.gateway.auth.issuer!r}",
            )
        if self.gateway.auth.audience and secret.audience != self.gateway.auth.audience:
            raise GatewayAuthError(
                "gateway_account_changed",
                f"gateway audience {secret.audience!r} mismatches configured audience {self.gateway.auth.audience!r}",
            )
        if self.gateway.auth.scopes and not set(self.gateway.auth.scopes).issubset(set(secret.granted_scopes)):
            raise GatewayAuthError(
                "gateway_account_changed",
                "gateway session is missing required configured scopes",
            )
        acct_id = compute_bound_account_id(secret)
        if self._bound_account_id is not None and acct_id != self._bound_account_id:
            raise GatewayAuthError(
                "gateway_account_changed",
                "gateway session bound account does not match pinned epoch account",
            )
        if self._bound_identity is None:
            self._bound_identity = BoundIdentity(
                subject=secret.subject,
                issuer=secret.issuer,
                audience=secret.audience,
                granted_scopes=frozenset(secret.granted_scopes),
            )
        else:
            verify_bound_identity(self._bound_identity, secret)
        self._bound_account_id = acct_id

    def _is_secret_usable(
        self,
        secret: GatewaySessionSecret,
        *,
        force_refresh: bool,
        failed_token: str | None,
    ) -> bool:
        if secret.is_expired(self._clock(), leeway_seconds=self.refresh_leeway_seconds):
            return False
        if force_refresh:
            if failed_token is not None and secret.access_token != failed_token:
                return True
            return False
        return True

    def _make_client(self) -> httpx.AsyncClient:
        if self._http_client_factory is not None:
            return self._http_client_factory()
        return _build_gateway_async_client(self.gateway, proxy_url=self.proxy_url)

    def _resolve_static_token(
        self,
        record: GatewayStaticSecret,
        provider_prefix: str | None,
    ) -> str:
        provider_key: str | None = None
        if provider_prefix is not None:
            for prov_name, pfx in self.gateway.provider_prefixes.items():
                if pfx == provider_prefix:
                    provider_key = prov_name
                    break
        sec_key = self.gateway.auth.secret_key_for_prefix(
            provider_prefix,
            provider_key=provider_key,
        )
        val = record.secret_for_prefix(provider_prefix, secret_key=sec_key)
        if not val:
            raise GatewayAuthError(
                "gateway_token_unavailable",
                f"gateway {self.gateway.id!r} has no static secret bound for prefix {provider_prefix!r}",
            )
        return val

    async def _load_static_secret_record(self) -> GatewayStaticSecret:
        revoked, reason, epoch_state = await asyncio.to_thread(self._evaluate_epoch_revocation)
        if revoked:
            await self._atrigger_revocation(reason or "gateway_session_revoked")
            raise GatewayAuthError(reason or "gateway_session_revoked", "gateway session is revoked")

        cached = self._cached_static
        if (
            cached is not None
            and epoch_state is not None
            and cached.epoch == epoch_state.epoch
            and cached.login_generation == epoch_state.login_generation
        ):
            return cached

        async with self._inproc_lock:
            revoked, reason, epoch_state = await asyncio.to_thread(self._evaluate_epoch_revocation)
            if revoked:
                await self._atrigger_revocation(reason or "gateway_session_revoked")
                raise GatewayAuthError(reason or "gateway_session_revoked", "gateway session is revoked")

            cached = self._cached_static
            if (
                cached is not None
                and epoch_state is not None
                and cached.epoch == epoch_state.epoch
                and cached.login_generation == epoch_state.login_generation
            ):
                return cached

            async with async_gateway_lock(
                self.csk_home,
                self.gateway.id,
                timeout_seconds=self.lock_timeout_seconds,
            ):
                revoked, reason, _ = await asyncio.to_thread(self._evaluate_epoch_revocation)
                if revoked:
                    await self._atrigger_revocation(reason or "gateway_session_revoked")
                    raise GatewayAuthError(reason or "gateway_session_revoked", "gateway session is revoked")
                try:
                    disk_static = await asyncio.to_thread(self.store.load_static_secret, self.gateway)
                except GatewayKeychainError as exc:
                    if exc.code in {"gateway_session_revoked", "gateway_custody_mismatch"}:
                        await self._atrigger_revocation(exc.code)
                    raise GatewayAuthError(exc.code, exc.detail) from exc
                self._cached_static = disk_static
                self._bound_epoch = disk_static.epoch
                self._bound_login_generation = disk_static.login_generation
                return disk_static

    async def _get_static_secret_token(self, provider_prefix: str | None = None) -> str:
        record = await self._load_static_secret_record()
        return self._resolve_static_token(record, provider_prefix)

    async def verify_auth_live(self) -> None:
        """Verify custody tier floor, live epoch, and non-empty credentials (including prefix-only static secrets)."""
        await asyncio.to_thread(_enforce_effective_min_custody_tier, self.csk_home, self._min_custody_tier)
        if self.gateway.auth.mode == "none":
            return
        if await self.acheck_revoked():
            raise GatewayAuthError("gateway_session_revoked", "gateway session is revoked")
        if self.gateway.auth.mode == "static_secret":
            record = await self._load_static_secret_record()
            if not record.all_secrets():
                raise GatewayAuthError(
                    "gateway_token_unavailable",
                    f"gateway {self.gateway.id!r} has no static secret stored",
                )
            return
        token = await self.get_access_token()
        if not token:
            raise GatewayAuthError("gateway_token_unavailable", "gateway access token unavailable")

    async def get_secret_for_prefix(self, provider_prefix: str | None = None) -> str:
        """Return the real credential bound to ``provider_prefix``."""
        return await self.get_access_token(provider_prefix=provider_prefix)

    async def get_access_token(
        self,
        *,
        force_refresh: bool = False,
        failed_token: str | None = None,
        provider_prefix: str | None = None,
    ) -> str:
        """Return a valid corporate gateway access token with double-checked single-flight refresh.

        - If ``gateway.auth.mode == "none"``, returns ``""``.
        - If ``gateway.auth.mode == "static_secret"``, reads from keychain and enforces ``.epoch`` revocation.
        - Verifies ``.epoch`` revocation first.
        - Coalesces concurrent refreshes in-process and cross-process via ``GatewayLock``
          (acquired OFF the event loop).
        - Re-reads OS Keychain inside the cross-process lock so parallel workers hitting
          single-use ``refresh_token`` rotation perform only ONE IdP refresh.
        - Verifies bound ``(subject, issuer, audience, granted_scopes)`` on every reload.
        """
        await asyncio.to_thread(_enforce_effective_min_custody_tier, self.csk_home, self._min_custody_tier)
        if self.gateway.auth.mode == "none":
            return ""
        if self.gateway.auth.mode == "static_secret":
            return await self._get_static_secret_token(provider_prefix=provider_prefix)

        # Fast path (lock-free): verify .epoch is not revoked and cached token is still fresh.
        revoked, reason, epoch_state = await asyncio.to_thread(self._evaluate_epoch_revocation)
        if revoked:
            await self._atrigger_revocation(reason or "gateway_session_revoked")
            raise GatewayAuthError(reason or "gateway_session_revoked", "gateway session is revoked")

        cached = self._cached_secret
        if (
            cached is not None
            and epoch_state is not None
            and cached.epoch == epoch_state.epoch
            and cached.login_generation == epoch_state.login_generation
            and self._is_secret_usable(cached, force_refresh=force_refresh, failed_token=failed_token)
        ):
            return cached.access_token

        # In-process single-flight gate.
        async with self._inproc_lock:
            revoked, reason, epoch_state = await asyncio.to_thread(self._evaluate_epoch_revocation)
            if revoked:
                await self._atrigger_revocation(reason or "gateway_session_revoked")
                raise GatewayAuthError(reason or "gateway_session_revoked", "gateway session is revoked")

            cached = self._cached_secret
            if (
                cached is not None
                and epoch_state is not None
                and cached.epoch == epoch_state.epoch
                and cached.login_generation == epoch_state.login_generation
                and self._is_secret_usable(cached, force_refresh=force_refresh, failed_token=failed_token)
            ):
                return cached.access_token

            # Step 1: Brief read-only check under GatewayLock (zero network I/O held under lock).
            async with async_gateway_lock(
                self.csk_home,
                self.gateway.id,
                timeout_seconds=self.lock_timeout_seconds,
            ):
                disk_secret, _ = await self._load_and_verify_under_lock()
                if self._is_secret_usable(disk_secret, force_refresh=force_refresh, failed_token=failed_token):
                    self._cached_secret = disk_secret
                    self._bound_epoch = disk_secret.epoch
                    self._bound_login_generation = disk_secret.login_generation
                    return disk_secret.access_token

            # Step 2: Refresh is needed. Serialize refresh flights across OS processes via an
            # orthogonal refresh lock (locks/gateways/<id>.refresh.lock) while releasing
            # GatewayLock across the IdP HTTP round-trip so csk gateway logout is never starved.
            refresh_lock = GatewayLock(
                self.csk_home,
                self.gateway.id,
                timeout_seconds=self.lock_timeout_seconds,
                lock_filename=f"{self.gateway.id}.refresh.lock",
            )
            cancel_ev = threading.Event()
            acq_task = asyncio.create_task(asyncio.to_thread(refresh_lock.acquire, cancel=cancel_ev))
            try:
                await acq_task
            except BaseException:
                cancel_ev.set()
                try:
                    await asyncio.shield(acq_task)
                except BaseException:
                    pass
                if refresh_lock._fd is not None:
                    await asyncio.to_thread(refresh_lock.release)
                raise

            async def _single_flight_refresh() -> str:
                try:
                    # Double-check under brief GatewayLock: another process may have already rotated.
                    async with async_gateway_lock(
                        self.csk_home,
                        self.gateway.id,
                        timeout_seconds=self.lock_timeout_seconds,
                    ):
                        fresh_secret, fresh_epoch = await self._load_and_verify_under_lock()
                        if self._is_secret_usable(
                            fresh_secret,
                            force_refresh=force_refresh,
                            failed_token=failed_token,
                        ):
                            self._cached_secret = fresh_secret
                            self._bound_epoch = fresh_secret.epoch
                            self._bound_login_generation = fresh_secret.login_generation
                            return fresh_secret.access_token
                        if not fresh_secret.refresh_token:
                            raise GatewayAuthError(
                                "gateway_token_expired",
                                f"gateway {self.gateway.id!r} access token expired and no refresh_token is stored",
                            )
                        captured_secret = fresh_secret
                        captured_epoch = fresh_epoch

                    return await self._exchange_and_commit_refresh(
                        disk_secret=captured_secret,
                        current_epoch=captured_epoch,
                    )
                finally:
                    await asyncio.to_thread(refresh_lock.release)

            # Shield /token exchange + commit_refresh so caller cancellation cannot drop a
            # newly rotated single-use refresh_token.
            refresh_task = asyncio.create_task(_single_flight_refresh())
            self._pending_refresh_tasks.add(refresh_task)

            def _cleanup_refresh_task(done_task: asyncio.Task[str]) -> None:
                self._pending_refresh_tasks.discard(done_task)
                if not done_task.cancelled():
                    _ = done_task.exception()

            refresh_task.add_done_callback(_cleanup_refresh_task)
            return await asyncio.shield(refresh_task)

    async def _load_and_verify_under_lock(self) -> tuple[GatewaySessionSecret, GatewayEpochState]:
        """Verify ``.epoch`` and load + bind/verify ``GatewaySessionSecret`` under ``GatewayLock``."""
        revoked, reason, current_epoch = await asyncio.to_thread(self._evaluate_epoch_revocation)
        if revoked:
            await self._atrigger_revocation(reason or "gateway_session_revoked")
            raise GatewayAuthError(reason or "gateway_session_revoked", "gateway session is revoked")

        try:
            disk_secret = await asyncio.to_thread(self.store.load_session, self.gateway)
        except GatewayKeychainError as exc:
            if exc.code in {"gateway_session_revoked", "gateway_custody_mismatch"}:
                await self._atrigger_revocation(exc.code)
            raise GatewayAuthError(exc.code, exc.detail) from exc

        try:
            self._bind_or_verify_identity(disk_secret)
        except GatewayAuthError as exc:
            await self._atrigger_revocation(exc.code)
            raise

        if current_epoch is None:
            current_epoch = await asyncio.to_thread(self.store.read_epoch, self.gateway.id)
        if current_epoch is None:
            await self._atrigger_revocation("gateway_session_revoked")
            raise GatewayAuthError("gateway_session_revoked", "gateway epoch file disappeared")
        return disk_secret, current_epoch

    async def _exchange_and_commit_refresh(
        self,
        *,
        disk_secret: GatewaySessionSecret,
        current_epoch: GatewayEpochState,
    ) -> str:
        """Perform IdP refresh HTTP I/O OUTSIDE ``GatewayLock``, then re-acquire lock to commit."""
        import httpx
        assert disk_secret.refresh_token is not None
        captured_login_gen = current_epoch.login_generation
        captured_refresh_token = disk_secret.refresh_token
        client = self._make_client()
        try:
            token_ep = await _resolve_token_endpoint(self.gateway, client)
            refresh_form: dict[str, str] = {
                "grant_type": "refresh_token",
                "refresh_token": captured_refresh_token,
                "client_id": self.gateway.auth.client_id,
            }
            if self.gateway.auth.scopes:
                refresh_form["scope"] = " ".join(self.gateway.auth.scopes)
            if self.gateway.auth.audience:
                refresh_form["audience"] = self.gateway.auth.audience

            try:
                resp = await client.post(
                    token_ep,
                    data=refresh_form,
                    headers={"Accept": "application/json", "Accept-Encoding": "identity"},
                    follow_redirects=False,
                )
            except httpx.HTTPError as exc:
                # Transient network error NEVER revokes corporate grant.
                raise GatewayAuthError(
                    "gateway_unreachable",
                    f"token refresh request failed: {_scrub_url_credentials(str(exc))}",
                ) from exc
        finally:
            await client.aclose()

        if 300 <= resp.status_code < 400 and "location" in resp.headers:
            raise GatewayAuthError("gateway_redirect_refused", "token refresh endpoint returned redirect")

        try:
            parsed = protocol_json.loads(resp.content)
        except protocol_json.ProtocolJSONError as exc:
            if resp.status_code >= 500:
                raise GatewayAuthError("gateway_unreachable", f"token refresh HTTP {resp.status_code}") from exc
            raise GatewayAuthError("gateway_refresh_failed", "token refresh returned invalid JSON") from exc
        if not isinstance(parsed, dict):
            raise GatewayAuthError("gateway_refresh_failed", "token refresh response must be a JSON object")

        if resp.status_code != 200 or not isinstance(parsed.get("access_token"), str) or not parsed["access_token"]:
            oauth_error = str(parsed.get("error", ""))
            if resp.status_code in {400, 401} and oauth_error in _PERMANENT_OAUTH_REFRESH_ERRORS:
                # Apply (login_generation, refresh_token) CAS under GatewayLock so neither a
                # newer login nor a same-generation rotated refresh_token is ever clobbered!
                async with async_gateway_lock(
                    self.csk_home,
                    self.gateway.id,
                    timeout_seconds=self.lock_timeout_seconds,
                ):
                    _, revoked_now = await asyncio.to_thread(
                        self.store.revoke_and_delete,
                        self.gateway,
                        expected_login_generation=captured_login_gen,
                        expected_refresh_token=captured_refresh_token,
                    )
                if revoked_now:
                    await self._atrigger_revocation("gateway_session_revoked")
                    raise GatewayAuthError(
                        "gateway_session_revoked",
                        f"refresh grant rejected by identity provider ({oauth_error}); run csk gateway login",
                    )
                raise GatewayAuthError(
                    "gateway_epoch_changed",
                    f"stale refresh failure ({oauth_error}) ignored because a newer login or rotated token superseded generation {captured_login_gen}",
                )
            if resp.status_code >= 500:
                raise GatewayAuthError("gateway_unreachable", f"identity provider returned HTTP {resp.status_code}")
            raise GatewayAuthError(
                "gateway_refresh_failed",
                f"token refresh refused (HTTP {resp.status_code}, error={oauth_error or 'unknown'})",
            )

        new_access = str(parsed["access_token"])
        raw_new_refresh = parsed.get("refresh_token")
        new_refresh = (
            str(raw_new_refresh)
            if isinstance(raw_new_refresh, str) and raw_new_refresh
            else disk_secret.refresh_token
        )
        token_type = str(parsed.get("token_type", disk_secret.token_type))
        expires_in_val = parsed.get("expires_in", 3600)
        if (
            isinstance(expires_in_val, bool)
            or not isinstance(expires_in_val, (int, float))
            or (isinstance(expires_in_val, float) and not math.isfinite(expires_in_val))
            or expires_in_val <= 0
        ):
            raise GatewayAuthError("gateway_refresh_failed", "token refresh response has invalid expires_in")
        issued_at = int(self._clock())
        expires_at = issued_at + int(expires_in_val)

        try:
            subject, issuer, audience, granted_scopes = _extract_and_verify_token_claims(
                self.gateway,
                parsed,
                fallback_subject=disk_secret.subject,
                fallback_audience=disk_secret.audience,
                fallback_scopes=disk_secret.granted_scopes,
            )
            new_secret = GatewaySessionSecret(
                slot_key=self._slot_key,
                gateway_id=self.gateway.id,
                epoch=current_epoch.epoch,
                login_generation=current_epoch.login_generation,
                access_token=new_access,
                refresh_token=new_refresh,
                token_type=token_type,
                expires_at=expires_at,
                issued_at=issued_at,
                subject=subject,
                issuer=issuer,
                audience=audience,
                granted_scopes=granted_scopes,
            )
            self._bind_or_verify_identity(new_secret)
        except GatewayAuthError as exc:
            await self._atrigger_revocation(exc.code)
            raise

        # Re-acquire GatewayLock and re-verify .epoch hasn't been revoked or superseded before committing.
        async with async_gateway_lock(
            self.csk_home,
            self.gateway.id,
            timeout_seconds=self.lock_timeout_seconds,
        ):
            latest_epoch = await asyncio.to_thread(self.store.read_epoch, self.gateway.id)
            if (
                latest_epoch is None
                or latest_epoch.revoked
                or latest_epoch.epoch != current_epoch.epoch
                or latest_epoch.login_generation != captured_login_gen
            ):
                await self._atrigger_revocation("gateway_session_revoked")
                raise GatewayAuthError(
                    "gateway_epoch_changed",
                    "gateway custody state changed during refresh; refusing stale write",
                )
            await asyncio.to_thread(self.store.commit_refresh, self.gateway, new_secret, latest_epoch)

        self._cached_secret = new_secret
        self._bound_epoch = new_secret.epoch
        self._bound_login_generation = new_secret.login_generation
        return new_secret.access_token

    async def handle_refresh_failure(
        self,
        *,
        expected_login_generation: int,
        oauth_error: str,
        expected_refresh_token: str | None = None,
    ) -> bool:
        """Apply ``(login_generation, refresh_token)`` CAS for an out-of-band/stale refresh failure.

        Revokes ``.epoch`` + Keychain ONLY when ``oauth_error`` is a permanent grant error,
        the current ``.epoch.login_generation`` still equals ``expected_login_generation``,
        and (if provided) the stored ``refresh_token`` still matches ``expected_refresh_token``.
        Returns ``True`` if revocation was committed, ``False`` if ignored (stale or non-permanent).
        """
        if oauth_error not in _PERMANENT_OAUTH_REFRESH_ERRORS:
            return False
        async with async_gateway_lock(
            self.csk_home,
            self.gateway.id,
            timeout_seconds=self.lock_timeout_seconds,
        ):
            _, committed = await asyncio.to_thread(
                self.store.revoke_and_delete,
                self.gateway,
                expected_login_generation=expected_login_generation,
                expected_refresh_token=expected_refresh_token,
            )
        if committed:
            await self._atrigger_revocation("gateway_session_revoked")
        return committed
