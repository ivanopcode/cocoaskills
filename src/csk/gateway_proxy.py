"""Per-session loopback reverse proxy (:p1) for managed corporate gateways.

Implements the six-stage request/response security pipeline:
  1. Bounded 64 KiB raw HTTP header pre-scan + h11>=0.16 parsing.
  2. Exact Host, capability header, and anti-browser / upgrade enforcement.
  3. Canonical path hygiene and strict full-segment prefix matching.
  4. Uncompressed request body gate (Content-Encoding / Transfer-Encoding).
  5. Per-request token acquisition, revocation check, and header hygiene.
  6. Upstream forwarding (trust_env=False, follow_redirects=False), redirect and
     encoded-response refusal, stream-idle watchdog, active revocation abort,
     and bounded-holdback KMP token redaction.
"""
from __future__ import annotations

import asyncio
import base64
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator, Mapping
import contextlib
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import struct
import sys
import time
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable
import urllib.parse

if TYPE_CHECKING:
    import h11
    import httpx

from . import gateway_auth, gateway_config, gateway_keychain, gateway_ledger


DEFAULT_CAPABILITY_HEADER = "X-Csk-Cap"
DEFAULT_AUTH_INJECT_HEADER = "x-gateway-token"
DEFAULT_AUTH_INJECT_PREFIX = "Bearer "
MAX_REQUEST_HEADER_BYTES = 65_536
MAX_EPOCH_FILE_BYTES = 65_536
MAX_UDS_SOCKET_PATH_BYTES = 96
DEFAULT_MAX_HEADER_COUNT = 200
DEFAULT_CONNECT_TIMEOUT = 15.0
DEFAULT_WRITE_TIMEOUT = 60.0
DEFAULT_POOL_TIMEOUT = 15.0
DEFAULT_STREAM_IDLE_TIMEOUT = 300.0
DEFAULT_REQUEST_HEADER_TIMEOUT = 15.0
DEFAULT_REQUEST_BODY_IDLE_TIMEOUT = 60.0
DEFAULT_EPOCH_POLL_INTERVAL = 0.25

ProxyAuthMode = Literal["oauth_device", "static_secret", "none"]
SwapMode = Literal["passthrough", "brokered_placeholder"]
UpstreamTransportMode = Literal["uds", "loopback_http"]

PLACEHOLDER_PREFIX = "csk-ph-"
_ALLOWED_METHODS: frozenset[bytes] = frozenset({b"GET", b"HEAD", b"POST"})
# Client-held provider credentials forwarded verbatim on :p1 in passthrough mode
# (corporate credentials travel in the configured inject header, which never collides with these names).
CLIENT_PROVIDER_AUTH_HEADERS: frozenset[bytes] = frozenset(
    {b"authorization", b"x-api-key", b"chatgpt-account-id"}
)
# Native vendor auth headers unconditionally stripped in brokered_placeholder mode
# BEFORE injecting ONLY the real credential bound to the exact matched provider prefix.
BROKERED_STRIP_AUTH_HEADERS: frozenset[bytes] = frozenset(
    {b"authorization", b"x-api-key", b"chatgpt-account-id", b"x-goog-api-key", b"api-key"}
)
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_FIXED_HOP_BY_HOP_HEADERS: frozenset[bytes] = frozenset(
    {
        b"connection",
        b"keep-alive",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"trailers",
        b"transfer-encoding",
        b"upgrade",
    }
)
_ANTI_BROWSER_FORBIDDEN_HEADERS: frozenset[bytes] = frozenset(
    {
        b"origin",
        b"referer",
        b"sec-fetch-site",
    }
)
# RFC 9110 tchar: "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." /
# "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA
_TCHAR_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_DIGITS_RE = re.compile(rb"^[0-9]+$")
_HEX_PAIR_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
_HTTP_VERSION_RE = re.compile(rb"^HTTP/1\.[01]$")
_SUPPORTED_HTTP_VERSION = b"HTTP/1.1"
_TRANSIENT_EPOCH_ERRNOS: frozenset[int] = frozenset(
    {errno.EAGAIN, errno.EINTR, errno.EBUSY, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)}
)
_REQUEST_ROUTE_CONTEXT: ContextVar[tuple[str | None, str | None]] = ContextVar(
    "_csk_gateway_proxy_route_context",
    default=(None, None),
)
_REQUEST_UPSTREAM_CAP_CONTEXT: ContextVar[str | None] = ContextVar(
    "_csk_gateway_proxy_upstream_cap_context",
    default=None,
)


# Shared no-op cookie storage (upstream ``Set-Cookie`` is never stored or replayed).
NullCookieJar = gateway_config.NullCookieJar
DisabledCookies = gateway_config.DisabledCookies


def build_upstream_async_client(
    *,
    ssl_context: ssl.SSLContext,
    proxy_url: str | None,
    timeout: httpx.Timeout,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Build the hardened upstream ``httpx.AsyncClient`` used by the reverse proxy.

    - ``trust_env=False`` and ``follow_redirects=False``;
    - cookie storage disabled (upstream ``Set-Cookie`` is never replayed);
    - ``https://`` upstream proxies keep the gateway ``ssl_context`` (truststore +
      ``ca_bundle_path``) for the proxy TLS handshake as well.
    """
    import httpx
    if transport is not None:
        return httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
            cookies=NullCookieJar(),
            transport=transport,
        )
    if proxy_url and urllib.parse.urlsplit(proxy_url).scheme.lower() not in ("http", "https"):
        raise GatewayProxyError("gateway_upstream_proxy_invalid", status=502)
    proxy = gateway_config.build_httpx_proxy(proxy_url, ssl_context)
    return httpx.AsyncClient(
        trust_env=False,
        proxy=proxy,
        verify=ssl_context,
        follow_redirects=False,
        timeout=timeout,
        cookies=NullCookieJar(),
    )


class GatewayProxyError(RuntimeError):
    """Typed gateway proxy refusal carrying stable machine-readable code."""

    def __init__(
        self,
        code: str,
        *,
        status: int = 502,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.retry_after = retry_after


class GatewayRevokedError(GatewayProxyError):
    """Raised when the corporate gateway session has been revoked."""

    def __init__(self, code: str = "gateway_session_revoked") -> None:
        super().__init__(code, status=401)


class GatewayTokenUnavailableError(GatewayProxyError):
    """Raised when an upstream access token cannot currently be acquired."""

    def __init__(self, code: str = "gateway_token_unavailable") -> None:
        super().__init__(code, status=503)


@runtime_checkable
class TokenProvider(Protocol):
    """Protocol implemented by token custody managers (e.g. GatewayTokenManager)."""

    async def get_access_token(self) -> str:
        """Return a valid corporate access token, verifying revocation first."""


def _provider_is_revoked(provider: Any) -> bool:
    """Inspect revocation across GatewayTokenManager and lightweight TokenProviders."""
    check_fn = getattr(provider, "check_revoked", None)
    if callable(check_fn):
        return bool(check_fn())
    is_rev = getattr(provider, "is_revoked", False)
    if callable(is_rev):
        return bool(is_rev())
    return bool(is_rev)


def _subscribe_revocation(
    provider: Any,
    on_revoke: Callable[[], None],
) -> Callable[[], None] | None:
    """Subscribe ``on_revoke`` to GatewayTokenManager or lightweight TokenProviders."""
    add_listener = getattr(provider, "add_revocation_listener", None)
    if callable(add_listener):
        def _listener(_reason: str) -> None:
            on_revoke()

        unsub = add_listener(_listener)
        return unsub if callable(unsub) else None
    register_cb = getattr(provider, "register_revocation_callback", None)
    if callable(register_cb):
        register_cb(on_revoke)
        unregister_cb = getattr(provider, "unregister_revocation_callback", None)
        if callable(unregister_cb):
            return lambda: unregister_cb(on_revoke)
    return None


def _is_revocation_error_code(code: str) -> bool:
    return code in {
        "gateway_session_revoked",
        "gateway_custody_mismatch",
        "gateway_account_changed",
        "gateway_epoch_changed",
    }


class _TransientEpochRead(Exception):
    """Raised when an ``.epoch`` read hit a transient errno and should be retried."""


_EPOCH_ABSENT: Any = object()
_EPOCH_INVALID: Any = object()


def _read_epoch_document(epoch_file: Path) -> Any:
    """Read ``.epoch`` with ``O_NOFOLLOW``; return dict, ``_EPOCH_ABSENT`` or ``_EPOCH_INVALID``.

    Raises :class:`_TransientEpochRead` on transient errno values (``EAGAIN``, ``EINTR``)
    so callers retry instead of permanently latching revocation.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(epoch_file, flags)
    except FileNotFoundError:
        return _EPOCH_ABSENT
    except OSError as exc:
        if exc.errno in _TRANSIENT_EPOCH_ERRNOS:
            raise _TransientEpochRead(str(exc)) from exc
        return _EPOCH_INVALID
    try:
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return _EPOCH_INVALID
            raw = os.read(fd, MAX_EPOCH_FILE_BYTES + 1)
        except OSError as exc:
            if exc.errno in _TRANSIENT_EPOCH_ERRNOS:
                raise _TransientEpochRead(str(exc)) from exc
            return _EPOCH_INVALID
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    if len(raw) > MAX_EPOCH_FILE_BYTES:
        return _EPOCH_INVALID
    try:
        data = json.loads(
            raw.decode("utf-8"),
            parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("invalid json constant")),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return _EPOCH_INVALID
    if not isinstance(data, dict):
        return _EPOCH_INVALID
    return data


def _epoch_flag_revoked(data: dict[str, Any]) -> bool:
    """Return True if ``revoked`` is True or non-boolean (fail closed)."""
    if "revoked" not in data:
        return False
    raw = data["revoked"]
    if not isinstance(raw, bool):
        return True
    return raw


def read_epoch_revoked(epoch_file: Path) -> bool:
    """Inspect a non-secret gateway ``.epoch`` file; fail closed if unreadable/revoked.

    A missing file is not, by itself, a revocation signal here (no login state has
    been pinned); use :class:`EpochPin` to detect deletion of a previously observed
    ``.epoch`` file.
    """
    try:
        data = _read_epoch_document(epoch_file)
    except _TransientEpochRead:
        return False
    if data is _EPOCH_ABSENT:
        return False
    if data is _EPOCH_INVALID:
        return True
    return _epoch_flag_revoked(data)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class EpochPin:
    """Pins the ``(epoch, login_generation)`` observed at session start.

    Aligned with ``GatewayTokenManager``: :meth:`is_revoked` reports revocation
    when the ``.epoch`` file:
      - is marked ``revoked``;
      - rolls back ``epoch`` or ``login_generation``;
      - changes the cumulative revocation count ``epoch - login_generation``
        (catching logout + re-login even within a single poll interval);
      - disappears after having been observed (deleted custody state);
      - becomes unreadable / malformed / a non-regular file.

    Monotonic same-revocation-count advances (``(e + k, g + k)`` with
    ``revoked=False``) are permitted so out-of-band same-account re-login can
    heal the session while ``GatewayTokenManager`` verifies bound identity on
    reload. Transient read errors (``EAGAIN``/``EINTR``) never latch revocation.
    """

    def __init__(self, epoch_file: Path) -> None:
        self.epoch_file = epoch_file
        self._pinned: tuple[Any, Any] | None = None
        self._last_observed: tuple[Any, Any] | None = None
        self._pending_observed: tuple[Any, Any] | None = None
        self._pinned_account_id: str | None = None
        self._pinned_account_seen = False
        self._seen = False
        self._latched = False

    def confirm_observed(self) -> None:
        """Advance the confirmed observation watermark after caller re-verification succeeds."""
        if self._pending_observed is not None:
            self._last_observed = self._pending_observed
            self._pending_observed = None

    @property
    def pinned(self) -> tuple[Any, Any] | None:
        return self._pinned

    def prime(self) -> bool:
        """Capture the initial pin; return True if already revoked."""
        return self.is_revoked()

    def check_status(self) -> tuple[bool, bool]:
        """Inspect ``.epoch`` and return ``(is_revoked, generation_advanced)``.

        Reports revocation if ``bound_account_id`` changes across a re-login
        without logout, and sets ``generation_advanced=True`` whenever
        ``(epoch, login_generation)`` advances monotonically so callers can
        immediately re-verify bound identity with the token provider.
        """
        if self._latched:
            return True, False
        try:
            data = _read_epoch_document(self.epoch_file)
        except _TransientEpochRead:
            return False, False
        if data is _EPOCH_ABSENT:
            if self._seen:
                self._latched = True
            return self._latched, False
        if data is _EPOCH_INVALID or _epoch_flag_revoked(data):
            self._latched = True
            return True, False
        curr_epoch = data.get("epoch")
        curr_gen = data.get("login_generation")
        curr_acct = data.get("bound_account_id")
        if (
            isinstance(curr_epoch, bool)
            or not isinstance(curr_epoch, int)
            or curr_epoch < 0
            or (
                curr_gen is not None
                and (isinstance(curr_gen, bool) or not isinstance(curr_gen, int) or curr_gen < 0)
            )
            or (curr_acct is not None and (not isinstance(curr_acct, str) or not curr_acct))
        ):
            self._latched = True
            return True, False
        current = (curr_epoch, curr_gen)
        if not self._seen:
            self._seen = True
            self._pinned = current
            self._last_observed = current
            self._pinned_account_id = curr_acct
            self._pinned_account_seen = curr_acct is not None
            return False, False
        assert self._pinned is not None
        pin_epoch, pin_gen = self._pinned
        if (
            _is_strict_int(pin_epoch)
            and _is_strict_int(pin_gen)
            and _is_strict_int(curr_epoch)
            and curr_gen is not None
            and _is_strict_int(curr_gen)
        ):
            if (
                curr_epoch < pin_epoch
                or curr_gen < pin_gen
                or (curr_epoch - curr_gen) != (pin_epoch - pin_gen)
            ):
                self._latched = True
                return True, False
        elif (type(curr_epoch), curr_epoch, type(curr_gen), curr_gen) != (
            type(pin_epoch),
            pin_epoch,
            type(pin_gen),
            pin_gen,
        ):
            self._latched = True
            return True, False

        if self._pinned_account_seen:
            if curr_acct != self._pinned_account_id:
                self._latched = True
                return True, False
        elif curr_acct is not None:
            if current != self._pinned:
                self._latched = True
                return True, False
            self._pinned_account_id = curr_acct
            self._pinned_account_seen = True

        advanced = self._last_observed is not None and current != self._last_observed
        if self._pinned_account_seen:
            # bound_account_id was verified directly against the pinned account.
            self._last_observed = current
            self._pending_observed = None
        elif advanced:
            # Legacy .epoch without bound_account_id: defer advancing _last_observed
            # until the caller confirms re-verification via confirm_observed().
            self._pending_observed = current
        return False, advanced

    def is_revoked(self) -> bool:
        revoked, _ = self.check_status()
        return revoked


class StaticTokenProvider:
    """In-memory / epoch-aware token provider for standalone and test operation."""

    def __init__(
        self,
        token: str,
        *,
        epoch_file: Path | None = None,
        initial_epoch: int | None = None,
        allow_empty: bool = False,
        prefix_secrets: Mapping[str, str] | None = None,
    ) -> None:
        self._token = token
        self._epoch_file = epoch_file
        self._initial_epoch = initial_epoch
        self._allow_empty = allow_empty
        self._prefix_secrets: dict[str, str] = (
            {_normalize_prefix(k): str(v) for k, v in prefix_secrets.items()}
            if prefix_secrets
            else {}
        )
        self._revoked = False
        self._callbacks: list[Callable[[], Any]] = []

    def set_token(self, token: str) -> None:
        self._token = token

    def set_prefix_secret(self, prefix: str, secret: str) -> None:
        self._prefix_secrets[_normalize_prefix(prefix)] = secret

    def get_all_active_secrets(self) -> tuple[str, ...]:
        seen: set[str] = set()
        out: list[str] = []
        if self._token and self._token not in seen:
            seen.add(self._token)
            out.append(self._token)
        for prefix in sorted(self._prefix_secrets):
            val = self._prefix_secrets[prefix]
            if val and val not in seen:
                seen.add(val)
                out.append(val)
        return tuple(out)

    def register_revocation_callback(self, callback: Callable[[], Any]) -> None:
        if callback not in self._callbacks:
            self._callbacks.append(callback)

    def unregister_revocation_callback(self, callback: Callable[[], Any]) -> None:
        with contextlib.suppress(ValueError):
            self._callbacks.remove(callback)

    def revoke(self) -> None:
        self._revoked = True
        for cb in list(self._callbacks):
            with contextlib.suppress(Exception):
                cb()

    def _epoch_signaled_revoke(self) -> bool:
        if self._epoch_file is None:
            return False
        try:
            data = _read_epoch_document(self._epoch_file)
        except _TransientEpochRead:
            return False
        if data is _EPOCH_ABSENT:
            # A pinned session whose custody state was deleted is revoked.
            return self._initial_epoch is not None
        if data is _EPOCH_INVALID:
            return True
        if _epoch_flag_revoked(data):
            return True
        epoch_val = data.get("epoch")
        if isinstance(epoch_val, bool) or not isinstance(epoch_val, int) or epoch_val < 0:
            return True
        login_gen = data.get("login_generation")
        if login_gen is not None and (
            isinstance(login_gen, bool) or not isinstance(login_gen, int) or login_gen < 0
        ):
            return True
        if self._initial_epoch is not None and epoch_val != self._initial_epoch:
            return True
        return False

    def is_revoked(self) -> bool:
        if self._revoked or self._epoch_signaled_revoke():
            self._revoked = True
            return True
        return False

    async def get_secret_for_prefix(self, provider_prefix: str | None = None) -> str:
        return await self.get_access_token(provider_prefix=provider_prefix)

    async def get_access_token(self, *, provider_prefix: str | None = None) -> str:
        if self.is_revoked():
            raise GatewayRevokedError("gateway_session_revoked")
        if provider_prefix is not None:
            norm = _normalize_prefix(provider_prefix)
            if norm in self._prefix_secrets:
                val = self._prefix_secrets[norm]
                if val:
                    return val
        if not self._token and not self._allow_empty:
            raise GatewayTokenUnavailableError("gateway_token_unavailable")
        return self._token


class CallableTokenProvider:
    """Adapts an async or sync token getter + revocation check to TokenProvider."""

    def __init__(
        self,
        getter: Callable[[], str | Awaitable[str]],
        *,
        revoked_checker: Callable[[], bool] | None = None,
    ) -> None:
        self._getter = getter
        self._revoked_checker = revoked_checker
        self._revoked = False
        self._last_token = ""
        self._callbacks: list[Callable[[], Any]] = []

    def get_all_active_secrets(self) -> tuple[str, ...]:
        return (self._last_token,) if self._last_token else ()

    def register_revocation_callback(self, callback: Callable[[], Any]) -> None:
        if callback not in self._callbacks:
            self._callbacks.append(callback)

    def unregister_revocation_callback(self, callback: Callable[[], Any]) -> None:
        with contextlib.suppress(ValueError):
            self._callbacks.remove(callback)

    def revoke(self) -> None:
        self._revoked = True
        self._last_token = ""
        for cb in list(self._callbacks):
            with contextlib.suppress(Exception):
                cb()

    def is_revoked(self) -> bool:
        if self._revoked:
            return True
        if self._revoked_checker is not None and self._revoked_checker():
            self._revoked = True
            return True
        return False

    async def get_access_token(self) -> str:
        if self.is_revoked():
            raise GatewayRevokedError("gateway_session_revoked")
        res = self._getter()
        token = await res if isinstance(res, Awaitable) else res
        if self.is_revoked():
            raise GatewayRevokedError("gateway_session_revoked")
        if not token:
            raise GatewayTokenUnavailableError("gateway_token_unavailable")
        self._last_token = token
        return token


class _ByteRedactor(Protocol):
    @property
    def holdback_len(self) -> int: ...
    def feed(self, chunk: bytes) -> bytes: ...
    def finalize(self) -> bytes: ...
    def reset(self) -> None: ...
    def redact_bytes(self, data: bytes) -> bytes: ...


class StreamingKMPRedactor:
    """Streaming KMP prefix-matching redactor with bounded holdback.

    Invariant: after every ``feed(chunk)`` call, the number of buffered
    (held-back) bytes ``holdback_len`` is strictly ``<= len(needle) - 1``, and
    non-matching bytes are flushed immediately without waiting for subsequent
    chunks.
    """

    def __init__(
        self,
        secret: bytes | str,
        *,
        replacement: bytes = b"[REDACTED]",
    ) -> None:
        needle = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if not needle:
            raise ValueError("redactor secret must be non-empty")
        self._needle = needle
        self._first_byte = needle[0:1]
        self._needle_len = len(needle)
        self._replacement = replacement
        self._lps = self._build_lps(needle)
        self._matched = 0

    @staticmethod
    def _build_lps(needle: bytes) -> list[int]:
        length = len(needle)
        lps = [0] * length
        prefix_len = 0
        i = 1
        while i < length:
            if needle[i] == needle[prefix_len]:
                prefix_len += 1
                lps[i] = prefix_len
                i += 1
            elif prefix_len > 0:
                prefix_len = lps[prefix_len - 1]
            else:
                lps[i] = 0
                i += 1
        return lps

    @property
    def needle_len(self) -> int:
        return self._needle_len

    @property
    def holdback_len(self) -> int:
        """Current number of held-back bytes (strictly <= len(needle) - 1)."""
        return self._matched

    def feed(self, chunk: bytes) -> bytes:
        """Process ``chunk`` and emit all bytes guaranteed not to complete a match."""
        if not chunk:
            return b""
        needle = self._needle
        needle_len = self._needle_len
        lps = self._lps
        first_byte = self._first_byte
        replacement = self._replacement
        matched = self._matched
        out = bytearray()

        pos = 0
        chunk_len = len(chunk)
        while pos < chunk_len:
            if matched == 0:
                idx = chunk.find(first_byte, pos)
                if idx == -1:
                    out.extend(chunk[pos:])
                    break
                if idx > pos:
                    out.extend(chunk[pos:idx])
                pos = idx
            b = chunk[pos]
            pos += 1
            while matched > 0 and b != needle[matched]:
                next_matched = lps[matched - 1]
                out.extend(needle[: matched - next_matched])
                matched = next_matched
            if b == needle[matched]:
                matched += 1
                if matched == needle_len:
                    out.extend(replacement)
                    matched = 0
            else:
                out.append(b)

        self._matched = matched
        return bytes(out)

    def finalize(self) -> bytes:
        """Flush any remaining partial-prefix bytes on clean EOF and reset state."""
        if self._matched == 0:
            return b""
        tail = self._needle[: self._matched]
        self._matched = 0
        return tail

    def reset(self) -> None:
        """Discard any held-back partial match (e.g. on aborted/revoked stream)."""
        self._matched = 0

    def redact_bytes(self, data: bytes) -> bytes:
        """One-shot redaction of a complete byte sequence without mutating stream state."""
        clone = StreamingKMPRedactor(self._needle, replacement=self._replacement)
        head = clone.feed(data)
        tail = clone.finalize()
        return head + tail


_PCT_HEX_RE = re.compile(r"%[0-9A-F]{2}")
_MAX_VARIANTS_PER_SECRET = 128
_MAX_TOTAL_SECRET_VARIANTS = 512
_MAX_NON_PRIORITY_BYTES = 131072


def _json_encoder_forms(base: str, *, primary: bool) -> Iterator[str]:
    """Generate one encoder at a time so a budget stop avoids building the remaining matrix."""
    lower = base.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e")
    if primary:
        yield lower
    upper = base.replace("&", r"\u0026").replace("<", r"\u003C").replace(">", r"\u003E")
    if primary:
        # Go, System.Text.Json, Gson and PHP with all four JSON_HEX flags.
        yield (upper.replace("+", r"\u002B").replace("'", r"\u0027")
               .replace(r"\"", r"\u0022").replace("`", r"\u0060"))
        yield lower.replace("=", r"\u003d").replace("'", r"\u0027")
        yield upper.replace("'", r"\u0027").replace(r"\"", r"\u0022")
        return

    yield lower.replace("'", r"\u0027").replace(r"\"", r"\u0022")
    yield upper
    yield upper.replace("+", r"\u002B").replace("'", r"\u0027")
    yield lower.replace("+", r"\u002b").replace("'", r"\u0027")
    yield (lower.replace("+", r"\u002b").replace("'", r"\u0027")
           .replace(r"\"", r"\u0022").replace("`", r"\u0060"))
    yield upper.replace("=", r"\u003D").replace("'", r"\u0027")
    if "&" in base and ("<" in base or ">" in base):
        yield base.replace("<", r"\u003c").replace(">", r"\u003e")
        yield base.replace("<", r"\u003C").replace(">", r"\u003E")
        yield base.replace("&", r"\u0026")
    for special, eq, plus in ((lower, r"\u003d", r"\u002b"), (upper, r"\u003D", r"\u002B")):
        yield (special.replace("=", eq).replace("+", plus).replace("'", r"\u0027")
               .replace(r"\"", r"\u0022").replace("`", r"\u0060"))


def _iter_entry_tier1_variants(bases: list[tuple[str, str]], *, primary: bool) -> Iterator[bytes]:
    """Process UTF-8 before ASCII escapes, keeping each slash pair together."""
    for base_str, encoding in bases:
        for form in _json_encoder_forms(base_str, primary=primary):
            if form == base_str:
                continue  # Both base slash forms are already priority variants.
            yield form.encode(encoding)
            if "/" in form:
                yield form.replace("/", r"\/").encode(encoding)


def _iter_entry_tier2_variants(bases: list[tuple[str, str]]) -> Iterator[bytes]:
    """Yield secondary \\u002f/\\u002F slash escapes and single-char partials for <=256B secrets."""
    for base_str, encoding in bases:
        if "/" in base_str:
            yield base_str.replace("/", r"\u002f").encode(encoding)
            yield base_str.replace("/", r"\u002F").encode(encoding)
    for base_str, encoding in bases:
        if "/" not in base_str:
            continue
        for primary in (True, False):
            for cand in _json_encoder_forms(base_str, primary=primary):
                if "/" in cand:
                    yield cand.replace("/", r"\u002f").encode(encoding)
                    yield cand.replace("/", r"\u002F").encode(encoding)
    if not bases:
        return
    base_str, encoding = bases[0]
    if not (any(ch in base_str for ch in ("=", "+", "'", "`")) or r"\"" in base_str):
        return
    special_lower = (
        base_str.replace("&", r"\u0026")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
    )
    special_upper = (
        base_str.replace("&", r"\u0026")
        .replace("<", r"\u003C")
        .replace(">", r"\u003E")
    )

    def _yield_slashes(cand: str) -> Iterator[bytes]:
        yield cand.encode(encoding)
        if "/" in cand:
            yield cand.replace("/", r"\/").encode(encoding)
            yield cand.replace("/", r"\u002f").encode(encoding)
            yield cand.replace("/", r"\u002F").encode(encoding)

    eq_lower = (
        base_str.replace("=", r"\u003d")
        .replace("+", r"\u002b")
        .replace("'", r"\u0027")
        .replace(r"\"", r"\u0022")
        .replace("`", r"\u0060")
    )
    eq_upper = (
        base_str.replace("=", r"\u003D")
        .replace("+", r"\u002B")
        .replace("'", r"\u0027")
        .replace(r"\"", r"\u0022")
        .replace("`", r"\u0060")
    )
    yield from _yield_slashes(eq_lower)
    if eq_upper != eq_lower:
        yield from _yield_slashes(eq_upper)
    for ch, lo, hi in (
        ("=", r"\u003d", r"\u003D"),
        ("+", r"\u002b", r"\u002B"),
        ("'", r"\u0027", r"\u0027"),
        (r"\"", r"\u0022", r"\u0022"),
        ("`", r"\u0060", r"\u0060"),
    ):
        if ch in base_str:
            for base_variant in (base_str, special_lower, special_upper):
                v_lo = base_variant.replace(ch, lo)
                v_hi = base_variant.replace(ch, hi)
                yield from _yield_slashes(v_lo)
                if v_hi != v_lo:
                    yield from _yield_slashes(v_hi)


@dataclass
class _VariantStream:
    minimum: int
    values: Iterator[bytes]
    deferred: bytes | None = None


def expand_secret_variants(secret_values: Iterable[str | bytes]) -> tuple[bytes, ...]:
    """Expand raw secret values into all byte forms redacted simultaneously.

    For each non-empty secret, emits:
      - raw UTF-8 bytes;
      - bearer-stripped token bytes if prefixed with ``Bearer `` (case-insensitive);
      - URL-encoded forms (``quote(..., safe="")``, ``quote_plus``, and lowercase hex);
      - base64 and URL-safe base64 encodings;
      - fair round-robin bounded JSON-escaped forms (standard, Go/Gson/System.Text.Json/PHP).
    """
    seen: set[bytes] = set()
    ordered: list[bytes] = []
    # Only the scheme is case-insensitive. Keep all original bytes (including
    # prefixed encodings), but charge them to the same underlying token.
    grouped: dict[bytes, dict[bytes, None]] = {}
    for secret in secret_values:
        raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if not raw:
            continue
        token = raw[7:] if len(raw) > 7 and raw[:7].lower() == b"bearer " else raw
        grouped.setdefault(token, {token: None})[raw] = None
    groups = list(grouped.values())

    group_counts: list[int] = [0] * len(groups)
    group_bytes: list[int] = [0] * len(groups)
    non_priority_bytes = 0

    def _add_priority(g_idx: int, item: bytes) -> None:
        if not item or item in seen:
            return
        if len(ordered) >= _MAX_TOTAL_SECRET_VARIANTS or group_counts[g_idx] >= _MAX_VARIANTS_PER_SECRET:
            raise GatewayProxyError("gateway_redaction_capacity_exceeded")
        seen.add(item)
        ordered.append(item)
        group_counts[g_idx] += 1

    # Reserve canonical UTF-8 output for short tokens. Optional variants share
    # the remaining budget without favoring the first input in a chain.
    group_canonical: list[list[_VariantStream]] = [[] for _ in groups]
    group_alternates: list[list[_VariantStream]] = [[] for _ in groups]
    group_tier1_gens: list[list[_VariantStream]] = [[] for _ in groups]
    group_tier2_gens: list[list[_VariantStream]] = [[] for _ in groups]

    # Tier 0 (priority=True, never dropped): raw, base64, URL, and base JSON across ALL secrets.
    for g_idx, entries in enumerate(groups):
        for index, raw in enumerate(entries):
            try:
                text: str | None = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = None
            _add_priority(g_idx, raw)
            b64 = base64.b64encode(raw)
            _add_priority(g_idx, b64)
            _add_priority(g_idx, b64.rstrip(b"="))
            b64u = base64.urlsafe_b64encode(raw)
            _add_priority(g_idx, b64u)
            _add_priority(g_idx, b64u.rstrip(b"="))

            if text is not None:
                q_strict = urllib.parse.quote(text, safe="")
                _add_priority(g_idx, q_strict.encode("ascii"))
                q_strict_lower = _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), q_strict)
                _add_priority(g_idx, q_strict_lower.encode("ascii"))
                q_slash = urllib.parse.quote(text, safe="/")
                _add_priority(g_idx, q_slash.encode("ascii"))
                q_slash_lower = _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), q_slash)
                _add_priority(g_idx, q_slash_lower.encode("ascii"))
                q_plus = urllib.parse.quote_plus(text)
                _add_priority(g_idx, q_plus.encode("ascii"))
                q_plus_lower = _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), q_plus)
                _add_priority(g_idx, q_plus_lower.encode("ascii"))

                json_escaped_str = json.dumps(text, ensure_ascii=False)[1:-1]
                json_escaped_ascii_str = json.dumps(text, ensure_ascii=True)[1:-1]
                json_escaped_ascii_upper = re.sub(
                    r"\\u[0-9a-f]{4}",
                    lambda m: r"\u" + m.group(0)[2:].upper(),
                    json_escaped_ascii_str,
                )
                bases: list[tuple[str, str]] = [(json_escaped_str, "utf-8")]
                if json_escaped_ascii_str != json_escaped_str:
                    bases.append((json_escaped_ascii_str, "ascii"))
                if (
                    json_escaped_ascii_upper != json_escaped_ascii_str
                    and json_escaped_ascii_upper != json_escaped_str
                ):
                    bases.append((json_escaped_ascii_upper, "ascii"))
                for j_str, j_enc in bases:
                    j_bytes = j_str.encode(j_enc)
                    _add_priority(g_idx, j_bytes)
                    if "/" in j_str:
                        _add_priority(g_idx, j_str.replace("/", r"\/").encode(j_enc))

                raw_len = len(raw)
                base_min = min(len(j_str.encode(j_enc)) for j_str, j_enc in bases)
                # Finish the bare UTF-8 encoders of every group before redundant
                # prefixed or alternate-case encodings can consume their share.
                pending = bases
                if index == 0:
                    canonical = _iter_entry_tier1_variants(bases[:1], primary=True)
                    if raw_len <= 256:
                        for item in canonical:
                            if item in seen:
                                continue
                            if non_priority_bytes + len(item) > _MAX_NON_PRIORITY_BYTES:
                                raise GatewayProxyError("gateway_redaction_capacity_exceeded")
                            _add_priority(g_idx, item)
                            group_bytes[g_idx] += len(item)
                            non_priority_bytes += len(item)
                    else:
                        group_canonical[g_idx].append(_VariantStream(base_min, canonical))
                    # Alternate UTF-8 spellings share a round with ASCII forms.
                    group_alternates[g_idx].append(
                        _VariantStream(base_min, _iter_entry_tier1_variants(bases[:1], primary=False))
                    )
                    pending = bases[1:]
                if pending:
                    group_alternates[g_idx].append(
                        _VariantStream(base_min, _iter_entry_tier1_variants(pending, primary=True))
                    )
                    group_tier1_gens[g_idx].append(
                        _VariantStream(base_min, _iter_entry_tier1_variants(pending, primary=False))
                    )
                if raw_len <= 256:
                    group_tier2_gens[g_idx].append(_VariantStream(base_min, _iter_entry_tier2_variants(bases)))
            else:
                q_bytes = urllib.parse.quote_from_bytes(raw, safe=b"")
                _add_priority(g_idx, q_bytes.encode("ascii"))
                q_bytes_lower = _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), q_bytes)
                _add_priority(g_idx, q_bytes_lower.encode("ascii"))
                q_bytes_slash = urllib.parse.quote_from_bytes(raw, safe=b"/")
                _add_priority(g_idx, q_bytes_slash.encode("ascii"))
                q_bytes_slash_lower = _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), q_bytes_slash)
                _add_priority(g_idx, q_bytes_slash_lower.encode("ascii"))

    fair_group_byte_budget = max(1, _MAX_NON_PRIORITY_BYTES // max(1, len(groups)))

    def _drain_round_robin(
        tier_gens: list[list[_VariantStream]],
        *,
        per_group_byte_cap: int | None,
    ) -> None:
        nonlocal non_priority_bytes
        if len(ordered) >= _MAX_TOTAL_SECRET_VARIANTS:
            return
        cursors: list[int] = [0] * len(tier_gens)
        while len(ordered) < _MAX_TOTAL_SECRET_VARIANTS:
            progress = False
            # Reclaim unused capacity in order of bytes already charged.
            for g_idx in sorted(range(len(tier_gens)), key=group_bytes.__getitem__):
                entry_gens = tier_gens[g_idx]
                if len(ordered) >= _MAX_TOTAL_SECRET_VARIANTS:
                    return
                if not entry_gens or group_counts[g_idx] >= _MAX_VARIANTS_PER_SECRET:
                    entry_gens.clear()
                    continue
                if per_group_byte_cap is not None and group_bytes[g_idx] >= per_group_byte_cap:
                    continue
                emitted = False
                tried_entries = 0
                while entry_gens and not emitted and tried_entries < len(entry_gens):
                    c_idx = cursors[g_idx] % len(entry_gens)
                    slot = entry_gens[c_idx]
                    min_len = slot.minimum
                    if non_priority_bytes + min_len > _MAX_NON_PRIORITY_BYTES:
                        entry_gens.pop(c_idx)
                        continue
                    if per_group_byte_cap is not None and group_bytes[g_idx] + min_len > per_group_byte_cap:
                        cursors[g_idx] = (c_idx + 1) % len(entry_gens)
                        tried_entries += 1
                        continue
                    oversized_skips = 0
                    while True:
                        if slot.deferred is not None:
                            cand = slot.deferred
                            slot.deferred = None
                        else:
                            try:
                                cand = next(slot.values)
                            except StopIteration:
                                entry_gens.pop(c_idx)
                                break
                        if not cand or cand in seen:
                            continue
                        if non_priority_bytes + len(cand) > _MAX_NON_PRIORITY_BYTES:
                            oversized_skips += 1
                            if oversized_skips >= 2:
                                entry_gens.pop(c_idx)
                                break
                            continue
                        if per_group_byte_cap is not None and group_bytes[g_idx] + len(cand) > per_group_byte_cap:
                            # Defer oversized candidate for the reclaim pass without burning other groups' fair budget.
                            slot.deferred = cand
                            cursors[g_idx] = (c_idx + 1) % len(entry_gens)
                            tried_entries += 1
                            break
                        seen.add(cand)
                        ordered.append(cand)
                        group_counts[g_idx] += 1
                        group_bytes[g_idx] += len(cand)
                        non_priority_bytes += len(cand)
                        cursors[g_idx] = (c_idx + 1) % len(entry_gens)
                        emitted = True
                        progress = True
                        break
            if not progress:
                break

    for tier in (group_canonical, group_alternates, group_tier1_gens, group_tier2_gens):
        _drain_round_robin(tier, per_group_byte_cap=fair_group_byte_budget)
        _drain_round_robin(tier, per_group_byte_cap=None)
    return tuple(ordered)


@dataclass(frozen=True)
class _CompiledMultiSecretAutomaton:
    needle_count: int
    max_needle_len: int
    transitions: tuple[dict[int, int], ...]
    fail: tuple[int, ...]
    depths: tuple[int, ...]
    extensible_depths: tuple[int, ...]
    match_lens: tuple[int, ...]
    single_first_byte: bytes | None
    first_byte_re: re.Pattern[bytes] | None


def _digest_needles(needles: tuple[bytes, ...]) -> bytes:
    h = hashlib.sha256()
    for n in needles:
        h.update(f"{len(n)}:".encode("ascii"))
        h.update(n)
        h.update(b"\x00")
    return h.digest()


def _compile_multi_secret_automaton(needles: tuple[bytes, ...]) -> _CompiledMultiSecretAutomaton:
    max_needle_len = max(len(n) for n in needles)
    transitions: list[dict[int, int]] = [{}]
    depths: list[int] = [0]
    match_lens: list[int] = [0]

    for needle in needles:
        state = 0
        for byte_val in needle:
            nxt = transitions[state].get(byte_val)
            if nxt is None:
                nxt = len(transitions)
                transitions[state][byte_val] = nxt
                transitions.append({})
                depths.append(depths[state] + 1)
                match_lens.append(0)
            state = nxt
        if len(needle) > match_lens[state]:
            match_lens[state] = len(needle)

    fail: list[int] = [0] * len(transitions)
    bfs_order: list[int] = [0]
    queue: deque[int] = deque()
    for nxt in transitions[0].values():
        fail[nxt] = 0
        queue.append(nxt)

    while queue:
        u = queue.popleft()
        bfs_order.append(u)
        for byte_val, v in transitions[u].items():
            queue.append(v)
            f = fail[u]
            while f != 0 and byte_val not in transitions[f]:
                f = fail[f]
            fail[v] = transitions[f].get(byte_val, 0)
            if match_lens[fail[v]] > match_lens[v]:
                match_lens[v] = match_lens[fail[v]]

    # Longest suffix at each state that can still extend to a longer needle in the trie.
    # Strictly <= max_needle_len - 1 because any state at depth == max_needle_len is a leaf.
    extensible_depths: list[int] = [0] * len(transitions)
    for u in bfs_order:
        if u == 0:
            extensible_depths[u] = 0
        elif transitions[u]:
            extensible_depths[u] = depths[u]
        else:
            extensible_depths[u] = extensible_depths[fail[u]]

    first_bytes = bytes(sorted(transitions[0].keys()))
    single_first_byte: bytes | None = first_bytes if len(first_bytes) == 1 else None
    first_byte_re: re.Pattern[bytes] | None = (
        None
        if single_first_byte is not None
        else re.compile(b"[" + re.escape(first_bytes) + b"]")
    )
    return _CompiledMultiSecretAutomaton(
        needle_count=len(needles),
        max_needle_len=max_needle_len,
        transitions=tuple(transitions),
        fail=tuple(fail),
        depths=tuple(depths),
        extensible_depths=tuple(extensible_depths),
        match_lens=tuple(match_lens),
        single_first_byte=single_first_byte,
        first_byte_re=first_byte_re,
    )


class MultiSecretStreamingRedactor:
    """Multi-pattern streaming failure-automaton (Aho-Corasick / multi-KMP) redactor.

    Redacts every secret needle simultaneously across arbitrary response chunk
    boundaries without leaking suffixes on prefix-sharing, nested, or overlapping
    secrets, while maintaining mathematically bounded holdback:

        ``0 <= holdback_len <= max(len(needle) for needle in needles) - 1``

    Non-matching bytes are emitted immediately without waiting for subsequent chunks.
    """

    def __init__(
        self,
        needles: Iterable[bytes | str],
        *,
        replacement: bytes = b"[REDACTED]",
        automaton_cache: dict[bytes, _CompiledMultiSecretAutomaton] | None = None,
    ) -> None:
        deduped: list[bytes] = []
        seen: set[bytes] = set()
        for item in needles:
            raw = item.encode("utf-8") if isinstance(item, str) else bytes(item)
            if raw and raw not in seen:
                seen.add(raw)
                deduped.append(raw)
        if not deduped:
            raise ValueError("redactor requires at least one non-empty secret needle")

        needles_key = tuple(sorted(deduped))
        if automaton_cache is not None:
            cache_digest = _digest_needles(needles_key)
            compiled = automaton_cache.get(cache_digest)
            if compiled is None:
                compiled = _compile_multi_secret_automaton(needles_key)
                automaton_cache.clear()
                automaton_cache[cache_digest] = compiled
        else:
            compiled = _compile_multi_secret_automaton(needles_key)
        self._compiled: _CompiledMultiSecretAutomaton = compiled
        self._needle_count: int = compiled.needle_count
        self._max_needle_len: int = compiled.max_needle_len
        self._replacement: bytes = replacement
        self._transitions: tuple[dict[int, int], ...] = compiled.transitions
        self._fail: tuple[int, ...] = compiled.fail
        self._depths: tuple[int, ...] = compiled.depths
        self._extensible_depths: tuple[int, ...] = compiled.extensible_depths
        self._match_lens: tuple[int, ...] = compiled.match_lens
        self._single_first_byte: bytes | None = compiled.single_first_byte
        self._first_byte_re: re.Pattern[bytes] | None = compiled.first_byte_re

        self._state: int = 0
        self._pending: bytearray = bytearray()
        self._buf_start: int = 0
        self._pos: int = 0
        self._intervals: list[list[int]] = []
        self._active_redaction_end: int = 0

    @classmethod
    def from_secrets(
        cls,
        secret_values: Iterable[str | bytes],
        *,
        replacement: bytes = b"[REDACTED]",
        expand_variants: bool = True,
        extra_needles: Iterable[bytes] = (),
        automaton_cache: dict[bytes, _CompiledMultiSecretAutomaton] | None = None,
    ) -> MultiSecretStreamingRedactor | None:
        """Build a redactor for all provided secrets (expanding variants when requested)."""
        if expand_variants:
            needles_list = list(expand_secret_variants(secret_values))
        else:
            needles_list = [
                s.encode("utf-8") if isinstance(s, str) else bytes(s)
                for s in secret_values
                if s
            ]
        if extra_needles:
            seen_needles = set(needles_list)
            for pat in extra_needles:
                if pat and pat not in seen_needles:
                    seen_needles.add(pat)
                    needles_list.append(pat)
        if not needles_list:
            return None
        return cls(tuple(needles_list), replacement=replacement, automaton_cache=automaton_cache)

    @property
    def max_needle_len(self) -> int:
        return self._max_needle_len

    @property
    def needle_count(self) -> int:
        return self._needle_count

    @property
    def holdback_len(self) -> int:
        """Current number of held-back bytes (strictly <= max_needle_len - 1)."""
        return len(self._pending)

    @staticmethod
    def _record_interval(
        intervals: list[list[int]],
        active_redaction_end: int,
        start: int,
        end: int,
    ) -> int:
        if end <= active_redaction_end:
            return active_redaction_end
        if start < active_redaction_end:
            active_redaction_end = end
            while intervals and intervals[0][0] < active_redaction_end:
                if intervals[0][1] > active_redaction_end:
                    active_redaction_end = intervals[0][1]
                intervals.pop(0)
            return active_redaction_end
        while intervals and intervals[-1][1] > start:
            prev_s, prev_e = intervals.pop()
            if prev_s < start:
                start = prev_s
            if prev_e > end:
                end = prev_e
        if start < active_redaction_end:
            if end > active_redaction_end:
                active_redaction_end = end
            return active_redaction_end
        intervals.append([start, end])
        return active_redaction_end

    def _flush_up_to(
        self,
        out: bytearray,
        buf: bytearray,
        buf_start: int,
        intervals: list[list[int]],
        active_redaction_end: int,
        limit: int,
    ) -> tuple[int, int]:
        if limit <= buf_start:
            return buf_start, active_redaction_end
        cursor = buf_start
        if cursor < active_redaction_end:
            cursor = min(limit, active_redaction_end)
        while intervals and intervals[0][0] < limit:
            iv_s, iv_e = intervals[0]
            if iv_e <= cursor:
                intervals.pop(0)
                continue
            if iv_s > cursor:
                out.extend(buf[cursor - buf_start : iv_s - buf_start])
                cursor = iv_s
            out.extend(self._replacement)
            intervals.pop(0)
            if iv_e > active_redaction_end:
                active_redaction_end = iv_e
            cursor = min(limit, active_redaction_end)
        if cursor < limit:
            out.extend(buf[cursor - buf_start : limit - buf_start])
        drop = limit - buf_start
        del buf[:drop]
        return limit, active_redaction_end

    def _process_stream(
        self,
        chunk: bytes,
        state: int,
        buf: bytearray,
        buf_start: int,
        stream_pos: int,
        intervals: list[list[int]],
        active_redaction_end: int,
    ) -> tuple[bytes, int, int, int, int]:
        if not chunk:
            return b"", state, buf_start, stream_pos, active_redaction_end
        transitions = self._transitions
        fail = self._fail
        extensible = self._extensible_depths
        match_lens = self._match_lens
        single_first = self._single_first_byte
        first_re = self._first_byte_re
        out = bytearray()

        idx_in_chunk = 0
        chunk_len = len(chunk)
        while idx_in_chunk < chunk_len:
            if state == 0 and not buf and not intervals and stream_pos >= active_redaction_end:
                if single_first is not None:
                    found = chunk.find(single_first, idx_in_chunk)
                else:
                    assert first_re is not None
                    m = first_re.search(chunk, idx_in_chunk)
                    found = m.start() if m is not None else -1
                if found == -1:
                    span = chunk_len - idx_in_chunk
                    out.extend(chunk[idx_in_chunk:])
                    stream_pos += span
                    buf_start = stream_pos
                    break
                if found > idx_in_chunk:
                    span = found - idx_in_chunk
                    out.extend(chunk[idx_in_chunk:found])
                    stream_pos += span
                    buf_start = stream_pos
                idx_in_chunk = found

            b = chunk[idx_in_chunk]
            idx_in_chunk += 1
            buf.append(b)
            stream_pos += 1

            while state != 0 and b not in transitions[state]:
                state = fail[state]
            nxt = transitions[state].get(b)
            if nxt is not None:
                state = nxt
                mlen = match_lens[state]
                if mlen > 0:
                    active_redaction_end = self._record_interval(
                        intervals,
                        active_redaction_end,
                        stream_pos - mlen,
                        stream_pos,
                    )

            safe_end = stream_pos - extensible[state]
            if safe_end > buf_start:
                buf_start, active_redaction_end = self._flush_up_to(
                    out, buf, buf_start, intervals, active_redaction_end, safe_end
                )

        return bytes(out), state, buf_start, stream_pos, active_redaction_end

    def feed(self, chunk: bytes) -> bytes:
        """Process ``chunk`` and emit all bytes guaranteed not to complete a match."""
        (
            emitted,
            self._state,
            self._buf_start,
            self._pos,
            self._active_redaction_end,
        ) = self._process_stream(
            chunk,
            self._state,
            self._pending,
            self._buf_start,
            self._pos,
            self._intervals,
            self._active_redaction_end,
        )
        return emitted

    def finalize(self) -> bytes:
        """Flush any remaining held-back partial prefix bytes on clean EOF and reset."""
        out = bytearray()
        if self._pending or self._intervals:
            self._flush_up_to(
                out,
                self._pending,
                self._buf_start,
                self._intervals,
                self._active_redaction_end,
                self._pos,
            )
        self.reset()
        return bytes(out)

    def reset(self) -> None:
        """Discard any held-back partial match (e.g. on aborted/revoked stream)."""
        self._pending.clear()
        self._intervals.clear()
        self._state = 0
        self._buf_start = 0
        self._pos = 0
        self._active_redaction_end = 0

    def redact_bytes(self, data: bytes) -> bytes:
        """Stateless one-shot redaction of ``data`` without mutating stream state."""
        if not data:
            return b""
        local_buf = bytearray()
        local_intervals: list[list[int]] = []
        head, _, buf_start, stream_pos, active_end = self._process_stream(
            data, 0, local_buf, 0, 0, local_intervals, 0
        )
        tail = bytearray()
        if local_buf or local_intervals:
            self._flush_up_to(tail, local_buf, buf_start, local_intervals, active_end, stream_pos)
        return head + bytes(tail) if tail else head


def build_ssl_context(*, ca_bundle_path: str | Path | None = None) -> ssl.SSLContext:
    """Build a TLS 1.2+ SSL context via gateway_config (truststore + optional CA bundle)."""
    return gateway_config.build_gateway_ssl_context(ca_bundle_path=ca_bundle_path)


def _normalize_prefix(prefix: str) -> str:
    if not prefix or not prefix.startswith("/"):
        raise ValueError(f"gateway_config_invalid: path prefix must start with '/': {prefix!r}")
    if prefix == "/":
        return "/"
    return "/" + prefix.strip("/")


def _matches_segment_prefix(path: str, prefix: str, *, case_insensitive: bool = False) -> bool:
    """Match ``path`` against ``prefix`` strictly on full path segment boundaries.

    ``case_insensitive=True`` lowercases both sides; used for blocked prefixes so
    case variants (``/ADMIN``) of a blocked path can never slip through.
    """
    norm = _normalize_prefix(prefix)
    if case_insensitive:
        norm = norm.lower()
        path = path.lower()
    if norm == "/":
        return path.startswith("/")
    return path == norm or path.startswith(norm + "/")


def validate_request_target(raw_target: bytes) -> tuple[str, str | None, str]:
    """Validate origin-form request-target and reject ambiguous paths.

    Returns ``(raw_path, raw_query, unquoted_path)``.
    Raises ``GatewayProxyError('gateway_ambiguous_path', status=400)`` on any
    ambiguous, malformed, traversal, or control-character input.
    """
    if not raw_target or not raw_target.startswith(b"/"):
        raise GatewayProxyError("gateway_ambiguous_path", status=400)
    try:
        target = raw_target.decode("ascii")
    except UnicodeDecodeError as exc:
        raise GatewayProxyError("gateway_ambiguous_path", status=400) from exc

    # Reject fragments and ASCII control/NUL chars anywhere in target (path or query).
    if "#" in target:
        raise GatewayProxyError("gateway_ambiguous_path", status=400)
    for ch in target:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise GatewayProxyError("gateway_ambiguous_path", status=400)

    if "?" in target:
        raw_path, raw_query = target.split("?", 1)
    else:
        raw_path, raw_query = target, None

    # Reject backslashes, double slashes, and path parameter semicolons.
    if "\\" in raw_path or "//" in raw_path or ";" in raw_path:
        raise GatewayProxyError("gateway_ambiguous_path", status=400)

    # Validate every percent-encoding sequence in raw_path and reject encoded
    # slashes (%2f), backslashes (%5c), semicolons (%3b), NUL/control bytes.
    i = 0
    path_len = len(raw_path)
    while i < path_len:
        if raw_path[i] == "%":
            if i + 2 >= path_len:
                raise GatewayProxyError("gateway_ambiguous_path", status=400)
            hex_pair = raw_path[i + 1 : i + 3]
            if not _HEX_PAIR_RE.fullmatch(hex_pair):
                raise GatewayProxyError("gateway_ambiguous_path", status=400)
            byte_val = int(hex_pair, 16)
            if (
                byte_val < 0x20
                or byte_val == 0x7F
                or byte_val in (0x2F, 0x5C, 0x3B, 0x25)  # '/', '\\', ';', '%' (double-encoding)
            ):
                raise GatewayProxyError("gateway_ambiguous_path", status=400)
            i += 3
        else:
            i += 1

    # Check every path segment (decoded once, case-insensitive percent-encoding)
    # against dot segments '.', '..', and embedded ';'.
    segments = raw_path.split("/")[1:]
    decoded_segments: list[str] = []
    for seg in segments:
        decoded = urllib.parse.unquote(seg)
        if decoded in (".", ".."):
            raise GatewayProxyError("gateway_ambiguous_path", status=400)
        if ";" in decoded or "/" in decoded or "\\" in decoded:
            raise GatewayProxyError("gateway_ambiguous_path", status=400)
        for ch in decoded:
            code = ord(ch)
            if code < 0x20 or code == 0x7F:
                raise GatewayProxyError("gateway_ambiguous_path", status=400)
        decoded_segments.append(decoded)

    unquoted_path = "/" + "/".join(decoded_segments)
    return raw_path, raw_query, unquoted_path


def _split_csv_tokens(values: Iterable[bytes]) -> list[str]:
    """Split comma-separated HTTP header token lists (lowercased ASCII)."""
    tokens: list[str] = []
    for raw_val in values:
        text = raw_val.decode("latin-1")
        for part in text.split(","):
            tokens.append(part.strip().lower())
    return tokens


def _validate_content_encoding(values: list[bytes], *, error_code: str, status: int) -> None:
    if not values:
        return
    tokens = _split_csv_tokens(values)
    if tokens != ["identity"]:
        raise GatewayProxyError(error_code, status=status)


def _validate_request_transfer_encoding(values: list[bytes]) -> None:
    if not values:
        return
    tokens = _split_csv_tokens(values)
    if tokens != ["chunked"]:
        raise GatewayProxyError("guardrail_unreadable", status=403)


def prescan_raw_request_headers(
    header_block: bytes,
    *,
    max_header_bytes: int = MAX_REQUEST_HEADER_BYTES,
    max_header_count: int = DEFAULT_MAX_HEADER_COUNT,
) -> None:
    """Stage 1 raw pre-scan of the HTTP header block BEFORE feeding h11.

    ``header_block`` is the bytes strictly preceding the ``\\r\\n\\r\\n``
    terminator. Rejects:
      - header block + terminator > max_header_bytes (64 KiB)
      - NUL bytes
      - bare ``\\n`` or bare ``\\r``
      - obs-fold (``\\r\\n `` or ``\\r\\n\\t``)
      - malformed header names / whitespace before ``:``
      - duplicate ``Content-Length`` (even identical values)
      - invalid ``Content-Length`` values (e.g. comma-separated or non-digit)
      - combined ``Content-Length`` + ``Transfer-Encoding``
      - duplicate ``Host``
    """
    if len(header_block) + 4 > max_header_bytes:
        raise GatewayProxyError("gateway_headers_too_large", status=400)
    if not header_block:
        raise GatewayProxyError("gateway_malformed_request", status=400)
    if b"\x00" in header_block:
        raise GatewayProxyError("gateway_malformed_request", status=400)

    # Reject any bare LF or bare CR in the header section.
    idx = 0
    block_len = len(header_block)
    while idx < block_len:
        ch = header_block[idx]
        if ch == 0x0A:  # '\n' without preceding '\r'
            raise GatewayProxyError("gateway_malformed_request", status=400)
        if ch == 0x0D:  # '\r' must be immediately followed by '\n'
            if idx + 1 >= block_len or header_block[idx + 1] != 0x0A:
                raise GatewayProxyError("gateway_malformed_request", status=400)
            idx += 2
            continue
        idx += 1

    lines = header_block.split(b"\r\n")
    request_line = lines[0]
    parts = request_line.split(b" ")
    if len(parts) != 3 or not parts[0] or not parts[1] or not _HTTP_VERSION_RE.fullmatch(parts[2]):
        raise GatewayProxyError("gateway_malformed_request", status=400)
    if parts[2] != _SUPPORTED_HTTP_VERSION:
        # HTTP/1.0 lacks chunked framing and Host semantics required by the pipeline.
        raise GatewayProxyError("gateway_http_version_unsupported", status=505)

    header_lines = lines[1:]
    if len(header_lines) > max_header_count:
        raise GatewayProxyError("gateway_headers_too_large", status=400)

    cl_count = 0
    has_te = False
    host_count = 0
    for line in header_lines:
        if not line:
            raise GatewayProxyError("gateway_malformed_request", status=400)
        # Reject obs-fold (\r\n SP or \r\n HTAB)
        if line[0] in (0x20, 0x09):
            raise GatewayProxyError("gateway_obs_fold_rejected", status=400)
        colon = line.find(b":")
        if colon <= 0:
            raise GatewayProxyError("gateway_malformed_request", status=400)
        name = line[:colon]
        value = line[colon + 1 :]
        if not _TCHAR_RE.fullmatch(name):
            raise GatewayProxyError("gateway_malformed_request", status=400)
        # Reject control bytes other than HTAB inside header values.
        for b in value:
            if (b < 0x20 and b != 0x09) or b == 0x7F:
                raise GatewayProxyError("gateway_malformed_request", status=400)
        lname = name.lower()
        if lname == b"content-length":
            cl_count += 1
            if cl_count > 1:
                raise GatewayProxyError("gateway_duplicate_content_length", status=400)
            stripped = value.strip(b" \t")
            if not _DIGITS_RE.fullmatch(stripped):
                raise GatewayProxyError("gateway_invalid_content_length", status=400)
        elif lname == b"transfer-encoding":
            has_te = True
        elif lname == b"host":
            host_count += 1
            if host_count > 1:
                raise GatewayProxyError("gateway_duplicate_host", status=400)

    if cl_count > 0 and has_te:
        raise GatewayProxyError("gateway_cl_te_conflict", status=400)


def _default_wire_header_for_prefix(
    prefix: str,
    *,
    provider_name: str | None = None,
    auth_inject_header: str = DEFAULT_AUTH_INJECT_HEADER,
) -> str:
    """Choose the default expected wire auth header for a provider route in brokered_placeholder mode."""
    name = (provider_name or "").strip().lower()
    if name == "anthropic":
        return "x-api-key"
    if name in ("gemini", "google"):
        return "x-goog-api-key"
    if name in ("openai", "openrouter"):
        return "authorization"
    norm = _normalize_prefix(prefix).lower()
    segments = [seg for seg in norm.split("/") if seg]
    if "anthropic" in segments:
        return "x-api-key"
    if "gemini" in segments or "google" in segments:
        return "x-goog-api-key"
    if "openai" in segments or "openrouter" in segments:
        return "authorization"
    inject_lower = auth_inject_header.lower()
    if inject_lower in {"authorization", "x-api-key", "x-goog-api-key"}:
        return inject_lower
    return "authorization"


def mint_brokered_placeholder() -> str:
    """Mint a fresh 256-bit CSPRNG brokered placeholder (``csk-ph-<64hex>``)."""
    return f"{PLACEHOLDER_PREFIX}{secrets.token_hex(32)}"


def _verify_uds_peer_uid(writer: asyncio.StreamWriter) -> bool:
    """Verify same-UID peer ownership on a POSIX AF_UNIX connection (fail closed)."""
    if sys.platform == "win32":
        return True
    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid):
        return False
    expected_uid = int(geteuid())
    sock = writer.get_extra_info("socket")
    if sock is None:
        return False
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


@dataclass(frozen=True, slots=True)
class RpmAcquireResult:
    """Outcome of a single RPM token-bucket acquisition attempt."""

    allowed: bool
    retry_after_seconds: int = 0
    effective_rpm: int = 0
    bucket_key: str = "__global__"
    waited_ms: int = 0
    reason: str | None = None
    acquired_keys: tuple[str, ...] = ()


@dataclass
class _RpmWaiter:
    seq: int = 0
    turn_event: asyncio.Event = field(default_factory=asyncio.Event)


@dataclass
class _RpmBucket:
    tokens: float
    last_refill: float
    waiters: deque[_RpmWaiter] = field(default_factory=deque)


class GatewayRpmLimiter:
    """Async FIFO token-bucket RPM limiter with IANA timezone windows & per-model limits.

    Precedence:
      1. ``per_model_rpm[model]`` (dedicated per-model bucket)
      2. First active local wall-clock window in ``ZoneInfo(policy.tz)`` (global bucket)
      3. ``default_rpm`` (global bucket)

    Supports overnight wrap windows (``start > end``, e.g. ``23:00`` to ``07:00``),
    deterministic clock injection for tests, immediate ``refuse_429`` with
    ``Retry-After``, and strict FIFO ``queue`` up to ``max_queue_wait_ms``.
    """

    def __init__(
        self,
        policy: gateway_config.GatewayRpmPolicy,
        *,
        wall_clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        burst_capacity: int | None = None,
        max_queue_depth: int = 256,
    ) -> None:
        if burst_capacity is not None and (isinstance(burst_capacity, bool) or burst_capacity < 1):
            raise ValueError("burst_capacity must be a positive integer")
        if isinstance(max_queue_depth, bool) or not isinstance(max_queue_depth, int) or max_queue_depth < 1:
            raise ValueError("max_queue_depth must be a positive integer")
        self._policy = policy
        self._tz = gateway_config.resolve_iana_timezone(policy.tz)
        self._wall_clock: Callable[[], datetime] = (
            wall_clock if wall_clock is not None else (lambda: datetime.now(timezone.utc))
        )
        self._monotonic_clock: Callable[[], float] = (
            monotonic_clock if monotonic_clock is not None else time.monotonic
        )
        self._sleep = sleep
        self._burst_capacity = burst_capacity
        self._max_queue_depth = max_queue_depth
        self._buckets: dict[str, _RpmBucket] = {}
        self._fallback_waiters: deque[_RpmWaiter] = deque()
        self._next_seq: int = 0
        self._closed = False
        self._closed_event = asyncio.Event()

    def refund_acquired(self, result: RpmAcquireResult) -> None:
        """Refund 1 token per acquired bucket when a subsequent limiter refuses or cancels."""
        if not result.allowed:
            return
        keys = result.acquired_keys or (result.bucket_key,)
        global_rpm = self._current_global_rpm()
        for bkey in keys:
            bucket = self._buckets.get(bkey)
            if bucket is None:
                continue
            if bkey.startswith("model:"):
                brpm = self._policy.per_model_rpm.get(bkey.removeprefix("model:"), global_rpm)
            else:
                brpm = global_rpm
            cap = self._capacity_for_rpm(brpm)
            bucket.tokens = min(cap, bucket.tokens + 1.0)
            if bucket.waiters:
                bucket.waiters[0].turn_event.set()
        if self._fallback_waiters:
            self._fallback_waiters[0].turn_event.set()

    @property
    def policy(self) -> gateway_config.GatewayRpmPolicy:
        return self._policy

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        """Close the limiter immediately and release all queued waiters with refusal."""
        if self._closed:
            return
        self._closed = True
        self._closed_event.set()
        for bucket in list(self._buckets.values()):
            for waiter in list(bucket.waiters):
                waiter.turn_event.set()
        for waiter in list(self._fallback_waiters):
            waiter.turn_event.set()

    def _current_global_rpm(self) -> int:
        now_wall = self._wall_clock()
        if now_wall.tzinfo is None:
            now_wall = now_wall.replace(tzinfo=timezone.utc)
        local_dt = now_wall.astimezone(self._tz)
        minute_of_day = local_dt.hour * 60 + local_dt.minute
        global_rpm = self._policy.default_rpm
        for win in self._policy.windows:
            if win.matches_minute(minute_of_day):
                global_rpm = win.rpm
                break
        return global_rpm

    def _fallback_target_buckets(self) -> list[tuple[str, int]]:
        global_rpm = self._current_global_rpm()
        targets: list[tuple[str, int]] = [("__global__", global_rpm)]
        for cand_model, cand_rpm in sorted(self._policy.per_model_rpm.items()):
            targets.append((f"model:{cand_model}", cand_rpm))
        return targets

    def resolve_limit(
        self,
        *,
        model: str | None = None,
        fallback_strictest_per_model: bool = False,
    ) -> tuple[str, int]:
        """Return ``(bucket_key, effective_rpm)`` for ``model`` at current wall clock."""
        if model is not None and model in self._policy.per_model_rpm:
            return f"model:{model}", self._policy.per_model_rpm[model]
        global_rpm = self._current_global_rpm()
        if model is None and fallback_strictest_per_model and self._policy.per_model_rpm:
            targets = self._fallback_target_buckets()
            now_mono = self._monotonic_clock()
            strictest_key, strictest_rpm = min(targets, key=lambda item: item[1])
            chosen_key = strictest_key
            chosen_rpm = strictest_rpm
            chosen_tokens: float | None = None
            for bkey, brpm in targets:
                bucket = self._buckets.get(bkey)
                if bucket is None:
                    avail = self._capacity_for_rpm(brpm)
                else:
                    cap = self._capacity_for_rpm(brpm)
                    elapsed = max(0.0, now_mono - bucket.last_refill)
                    avail = min(cap, bucket.tokens + (elapsed * (brpm / 60.0)))
                if avail < 1.0 and (chosen_tokens is None or avail < chosen_tokens):
                    chosen_key = bkey
                    chosen_rpm = brpm
                    chosen_tokens = avail
            return chosen_key, chosen_rpm
        return "__global__", global_rpm

    def _seconds_until_next_window_boundary(self) -> float | None:
        if not self._policy.windows:
            return None
        now_wall = self._wall_clock()
        if now_wall.tzinfo is None:
            now_wall = now_wall.replace(tzinfo=timezone.utc)
        local_dt = now_wall.astimezone(self._tz)
        rem = 60.0 - (local_dt.second + (local_dt.microsecond / 1_000_000.0))
        return max(0.05, rem)

    def effective_rpm(self, *, model: str | None = None) -> int:
        """Return the effective RPM limit for ``model`` at current wall clock."""
        _, rpm = self.resolve_limit(model=model)
        return rpm

    def _capacity_for_rpm(self, rpm: int) -> float:
        if self._burst_capacity is not None:
            return float(min(self._burst_capacity, rpm))
        return float(rpm)

    def _refill_bucket(self, bucket: _RpmBucket, *, now_mono: float, rpm: int) -> float:
        rate = rpm / 60.0
        capacity = self._capacity_for_rpm(rpm)
        elapsed = max(0.0, now_mono - bucket.last_refill)
        bucket.tokens = min(capacity, bucket.tokens + (elapsed * rate))
        bucket.last_refill = now_mono
        return rate

    async def _sleep_or_interrupt(
        self,
        duration: float,
        *,
        turn_event: asyncio.Event | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> str:
        """Wait for ``duration``, ``turn_event``, or close/cancel.

        Returns one of ``"cancelled"``, ``"turn"``, or ``"elapsed"``.
        """
        if self._closed or self._closed_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
            return "cancelled"
        if turn_event is not None and turn_event.is_set():
            return "turn"
        if duration <= 0:
            return "elapsed"

        async def _run_sleep() -> None:
            if self._sleep is not None:
                await self._sleep(duration)
            else:
                await asyncio.sleep(duration)

        sleep_task: asyncio.Task[None] = asyncio.create_task(_run_sleep())
        closed_task: asyncio.Task[bool] = asyncio.create_task(self._closed_event.wait())
        wait_set: set[asyncio.Task[Any]] = {sleep_task, closed_task}
        turn_task: asyncio.Task[bool] | None = None
        if turn_event is not None:
            turn_task = asyncio.create_task(turn_event.wait())
            wait_set.add(turn_task)
        cancel_task: asyncio.Task[bool] | None = None
        if cancel_event is not None:
            cancel_task = asyncio.create_task(cancel_event.wait())
            wait_set.add(cancel_task)
        try:
            done, pending = await asyncio.wait(wait_set, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            for p in pending:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await p
            if (
                closed_task in done
                or (cancel_task is not None and cancel_task in done)
                or self._closed
                or self._closed_event.is_set()
                or (cancel_event is not None and cancel_event.is_set())
            ):
                return "cancelled"
            if turn_task is not None and turn_task in done:
                return "turn"
            if sleep_task in done:
                sleep_task.result()
            return "elapsed"
        except BaseException:
            for t in wait_set:
                if not t.done():
                    t.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await t
            raise

    async def _acquire_all_buckets_atomic(
        self,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> RpmAcquireResult:
        """Atomically require and debit 1 token across __global__ and all per_model_rpm buckets."""
        start_mono = self._monotonic_clock()

        def _evaluate(
            now_mono: float,
            *,
            extra_fallback_ahead: int = 0,
            waiter_seq: int | None = None,
        ) -> tuple[bool, list[tuple[str, int, _RpmBucket]], str, int, float]:
            targets = self._fallback_target_buckets()
            resolved: list[tuple[str, int, _RpmBucket]] = []
            strictest_key, strictest_rpm = min(targets, key=lambda item: item[1])
            all_ready = True
            max_wait = 0.0
            bottleneck_key = strictest_key
            bottleneck_rpm = strictest_rpm
            for bkey, brpm in targets:
                bucket = self._buckets.get(bkey)
                if bucket is None:
                    bucket = _RpmBucket(tokens=self._capacity_for_rpm(brpm), last_refill=now_mono)
                    self._buckets[bkey] = bucket
                rate = self._refill_bucket(bucket, now_mono=now_mono, rpm=brpm)
                resolved.append((bkey, brpm, bucket))
                ahead_in_bucket = (
                    len(bucket.waiters)
                    if waiter_seq is None
                    else sum(1 for w in bucket.waiters if w.seq < waiter_seq)
                )
                if ahead_in_bucket > 0 or bucket.tokens + 1e-9 < 1.0:
                    all_ready = False
                    needed_tokens = max(
                        0.0,
                        1.0 + float(ahead_in_bucket + extra_fallback_ahead) - bucket.tokens,
                    )
                    wait_s = max(needed_tokens / rate, 0.01 if ahead_in_bucket > 0 else 0.0)
                    if wait_s > max_wait:
                        max_wait = wait_s
                        bottleneck_key = bkey
                        bottleneck_rpm = brpm
            return all_ready, resolved, bottleneck_key, bottleneck_rpm, max_wait

        if self._closed or (cancel_event is not None and cancel_event.is_set()):
            bkey, brpm = self.resolve_limit(model=None, fallback_strictest_per_model=True)
            return RpmAcquireResult(
                allowed=False,
                retry_after_seconds=max(1, math.ceil(60.0 / brpm)),
                effective_rpm=brpm,
                bucket_key=bkey,
                waited_ms=0,
                reason="rpm_closed",
            )

        all_ready, resolved, bottleneck_key, bottleneck_rpm, max_wait = _evaluate(start_mono)
        if not self._fallback_waiters and all_ready:
            acquired: list[str] = []
            for bkey_i, _brpm, bucket in resolved:
                bucket.tokens = max(0.0, bucket.tokens - 1.0)
                acquired.append(bkey_i)
            return RpmAcquireResult(
                allowed=True,
                retry_after_seconds=0,
                effective_rpm=bottleneck_rpm,
                bucket_key=bottleneck_key,
                waited_ms=0,
                acquired_keys=tuple(acquired),
            )

        if self._policy.on_limit == "refuse_429" or self._policy.max_queue_wait_ms == 0:
            _, _, bottleneck_key, bottleneck_rpm, max_wait = _evaluate(
                start_mono, extra_fallback_ahead=len(self._fallback_waiters)
            )
            return RpmAcquireResult(
                allowed=False,
                retry_after_seconds=max(1, math.ceil(max_wait)),
                effective_rpm=bottleneck_rpm,
                bucket_key=bottleneck_key,
                waited_ms=0,
                reason="rpm_refused",
            )

        if len(self._fallback_waiters) >= self._max_queue_depth:
            _, _, bottleneck_key, bottleneck_rpm, max_wait = _evaluate(
                start_mono, extra_fallback_ahead=len(self._fallback_waiters)
            )
            return RpmAcquireResult(
                allowed=False,
                retry_after_seconds=max(1, math.ceil(max_wait)),
                effective_rpm=bottleneck_rpm,
                bucket_key=bottleneck_key,
                waited_ms=0,
                reason="rpm_queue_full",
            )

        deadline = start_mono + (self._policy.max_queue_wait_ms / 1000.0)
        self._next_seq += 1
        waiter = _RpmWaiter(seq=self._next_seq)
        self._fallback_waiters.append(waiter)
        try:
            while True:
                now_mono = self._monotonic_clock()
                if self._closed or (cancel_event is not None and cancel_event.is_set()):
                    _, _, bottleneck_key, bottleneck_rpm, max_wait = _evaluate(now_mono, waiter_seq=waiter.seq)
                    return RpmAcquireResult(
                        allowed=False,
                        retry_after_seconds=max(1, math.ceil(max(max_wait, 60.0 / bottleneck_rpm))),
                        effective_rpm=bottleneck_rpm,
                        bucket_key=bottleneck_key,
                        waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                        reason="rpm_closed",
                    )

                if self._fallback_waiters[0] is not waiter:
                    remaining = deadline - now_mono
                    if remaining <= 1e-9:
                        ahead = 0
                        for w in self._fallback_waiters:
                            if w is waiter:
                                break
                            ahead += 1
                        _, _, bottleneck_key, bottleneck_rpm, max_wait = _evaluate(
                            now_mono, extra_fallback_ahead=ahead, waiter_seq=waiter.seq
                        )
                        return RpmAcquireResult(
                            allowed=False,
                            retry_after_seconds=max(1, math.ceil(max_wait)),
                            effective_rpm=bottleneck_rpm,
                            bucket_key=bottleneck_key,
                            waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                            reason="rpm_queue_timeout",
                        )
                    outcome = await self._sleep_or_interrupt(
                        remaining,
                        turn_event=waiter.turn_event,
                        cancel_event=cancel_event,
                    )
                    if outcome == "cancelled":
                        continue
                    waiter.turn_event.clear()
                    continue

                all_ready, resolved, bottleneck_key, bottleneck_rpm, max_wait = _evaluate(
                    now_mono, waiter_seq=waiter.seq
                )
                if all_ready:
                    acquired = []
                    for bkey_i, _brpm, bucket in resolved:
                        bucket.tokens = max(0.0, bucket.tokens - 1.0)
                        acquired.append(bkey_i)
                    return RpmAcquireResult(
                        allowed=True,
                        retry_after_seconds=0,
                        effective_rpm=bottleneck_rpm,
                        bucket_key=bottleneck_key,
                        waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                        acquired_keys=tuple(acquired),
                    )

                remaining = deadline - now_mono
                if remaining <= 1e-9:
                    return RpmAcquireResult(
                        allowed=False,
                        retry_after_seconds=max(1, math.ceil(max_wait)),
                        effective_rpm=bottleneck_rpm,
                        bucket_key=bottleneck_key,
                        waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                        reason="rpm_queue_timeout",
                    )
                sleep_duration = min(max(0.01, max_wait), remaining)
                win_cap = self._seconds_until_next_window_boundary()
                if win_cap is not None:
                    sleep_duration = min(sleep_duration, win_cap)
                waiter.turn_event.clear()
                outcome = await self._sleep_or_interrupt(
                    sleep_duration,
                    turn_event=waiter.turn_event,
                    cancel_event=cancel_event,
                )
                waiter.turn_event.clear()
                if outcome == "cancelled":
                    continue
        finally:
            was_head = bool(self._fallback_waiters) and self._fallback_waiters[0] is waiter
            with contextlib.suppress(ValueError):
                self._fallback_waiters.remove(waiter)
            if was_head and self._fallback_waiters:
                self._fallback_waiters[0].turn_event.set()
            for bucket_w in self._buckets.values():
                if bucket_w.waiters:
                    bucket_w.waiters[0].turn_event.set()

    async def acquire(
        self,
        *,
        model: str | None = None,
        cancel_event: asyncio.Event | None = None,
        fallback_strictest_per_model: bool = False,
    ) -> RpmAcquireResult:
        """Acquire one request token according to ``policy`` (refuse or FIFO queue)."""
        if model is None and fallback_strictest_per_model and self._policy.per_model_rpm:
            return await self._acquire_all_buckets_atomic(cancel_event=cancel_event)
        key, rpm = self.resolve_limit(
            model=model,
            fallback_strictest_per_model=fallback_strictest_per_model,
        )
        rate = rpm / 60.0
        if self._closed or (cancel_event is not None and cancel_event.is_set()):
            return RpmAcquireResult(
                allowed=False,
                retry_after_seconds=max(1, math.ceil(1.0 / rate)),
                effective_rpm=rpm,
                bucket_key=key,
                waited_ms=0,
                reason="rpm_closed",
            )

        start_mono = self._monotonic_clock()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _RpmBucket(tokens=self._capacity_for_rpm(rpm), last_refill=start_mono)
            self._buckets[key] = bucket

        rate = self._refill_bucket(bucket, now_mono=start_mono, rpm=rpm)
        if not bucket.waiters and not self._fallback_waiters and bucket.tokens + 1e-9 >= 1.0:
            bucket.tokens = max(0.0, bucket.tokens - 1.0)
            return RpmAcquireResult(
                allowed=True,
                retry_after_seconds=0,
                effective_rpm=rpm,
                bucket_key=key,
                waited_ms=0,
                acquired_keys=(key,),
            )

        if self._policy.on_limit == "refuse_429" or self._policy.max_queue_wait_ms == 0:
            needed_tokens = max(0.0, 1.0 + float(len(bucket.waiters) + len(self._fallback_waiters)) - bucket.tokens)
            retry_after = max(1, math.ceil(needed_tokens / rate))
            return RpmAcquireResult(
                allowed=False,
                retry_after_seconds=retry_after,
                effective_rpm=rpm,
                bucket_key=key,
                waited_ms=0,
                reason="rpm_refused",
            )

        if len(bucket.waiters) >= self._max_queue_depth:
            needed_tokens = max(0.0, 1.0 + float(len(bucket.waiters) + len(self._fallback_waiters)) - bucket.tokens)
            retry_after = max(1, math.ceil(needed_tokens / rate))
            return RpmAcquireResult(
                allowed=False,
                retry_after_seconds=retry_after,
                effective_rpm=rpm,
                bucket_key=key,
                waited_ms=0,
                reason="rpm_queue_full",
            )

        deadline = start_mono + (self._policy.max_queue_wait_ms / 1000.0)
        self._next_seq += 1
        waiter = _RpmWaiter(seq=self._next_seq)
        bucket.waiters.append(waiter)
        try:
            while True:
                if self._closed or (cancel_event is not None and cancel_event.is_set()):
                    now_mono = self._monotonic_clock()
                    _, cur_rpm = self.resolve_limit(
                        model=model,
                        fallback_strictest_per_model=fallback_strictest_per_model,
                    )
                    cur_rate = self._refill_bucket(bucket, now_mono=now_mono, rpm=cur_rpm)
                    retry_after = max(1, math.ceil(max(1.0 - bucket.tokens, 1.0) / cur_rate))
                    return RpmAcquireResult(
                        allowed=False,
                        retry_after_seconds=retry_after,
                        effective_rpm=cur_rpm,
                        bucket_key=key,
                        waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                        reason="rpm_closed",
                    )

                if bucket.waiters[0] is not waiter:
                    now_mono = self._monotonic_clock()
                    remaining = deadline - now_mono
                    if remaining <= 1e-9:
                        _, cur_rpm = self.resolve_limit(
                            model=model,
                            fallback_strictest_per_model=fallback_strictest_per_model,
                        )
                        cur_rate = self._refill_bucket(bucket, now_mono=now_mono, rpm=cur_rpm)
                        ahead = 0
                        for w in bucket.waiters:
                            if w is waiter:
                                break
                            ahead += 1
                        needed_tokens = max(0.0, 1.0 + float(ahead) - bucket.tokens)
                        return RpmAcquireResult(
                            allowed=False,
                            retry_after_seconds=max(1, math.ceil(needed_tokens / cur_rate)),
                            effective_rpm=cur_rpm,
                            bucket_key=key,
                            waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                            reason="rpm_queue_timeout",
                        )
                    outcome = await self._sleep_or_interrupt(
                        remaining,
                        turn_event=waiter.turn_event,
                        cancel_event=cancel_event,
                    )
                    if outcome == "cancelled":
                        continue
                    waiter.turn_event.clear()
                    continue

                # FIFO head: yield only to earlier-arrived fallback waiters, then claim one token.
                now_mono = self._monotonic_clock()
                _, cur_rpm = self.resolve_limit(
                    model=model,
                    fallback_strictest_per_model=fallback_strictest_per_model,
                )
                cur_rate = self._refill_bucket(bucket, now_mono=now_mono, rpm=cur_rpm)
                fallback_ahead = sum(1 for fw in self._fallback_waiters if fw.seq < waiter.seq)
                if fallback_ahead == 0 and bucket.tokens + 1e-9 >= 1.0:
                    bucket.tokens = max(0.0, bucket.tokens - 1.0)
                    return RpmAcquireResult(
                        allowed=True,
                        retry_after_seconds=0,
                        effective_rpm=cur_rpm,
                        bucket_key=key,
                        waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                        acquired_keys=(key,),
                    )

                needed_wait = max(
                    0.0,
                    (1.0 + float(fallback_ahead) - bucket.tokens) / cur_rate,
                )
                if fallback_ahead > 0 and needed_wait < 0.01:
                    needed_wait = 0.01
                remaining = deadline - now_mono
                if remaining <= 1e-9:
                    return RpmAcquireResult(
                        allowed=False,
                        retry_after_seconds=max(1, math.ceil(needed_wait)),
                        effective_rpm=cur_rpm,
                        bucket_key=key,
                        waited_ms=max(0, int(round((now_mono - start_mono) * 1000.0))),
                        reason="rpm_queue_timeout",
                    )

                sleep_duration = min(needed_wait, remaining)
                if key == "__global__":
                    win_cap = self._seconds_until_next_window_boundary()
                    if win_cap is not None:
                        sleep_duration = min(sleep_duration, win_cap)

                waiter.turn_event.clear()
                outcome = await self._sleep_or_interrupt(
                    sleep_duration,
                    turn_event=waiter.turn_event,
                    cancel_event=cancel_event,
                )
                waiter.turn_event.clear()
                if outcome == "cancelled":
                    continue
        finally:
            was_head = bool(bucket.waiters) and bucket.waiters[0] is waiter
            with contextlib.suppress(ValueError):
                bucket.waiters.remove(waiter)
            if was_head and bucket.waiters:
                bucket.waiters[0].turn_event.set()
            if self._fallback_waiters:
                self._fallback_waiters[0].turn_event.set()


@dataclass(frozen=True)
class UpstreamOverride:
    """Explicit next-hop upstream transport override for chained gateways (UDS or loopback HTTP)."""

    transport: UpstreamTransportMode
    endpoint: str
    host_header: str = "localhost"
    cap_header_name: str = DEFAULT_CAPABILITY_HEADER
    cap_secret: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.transport not in ("uds", "loopback_http"):
            raise ValueError(f"gateway_config_invalid: unsupported upstream_override transport {self.transport!r}")
        if not isinstance(self.endpoint, str) or not self.endpoint or any(ord(c) < 0x20 or ord(c) == 0x7F for c in self.endpoint):
            raise ValueError("gateway_config_invalid: upstream_override.endpoint must be a non-empty string")
        if self.transport == "loopback_http":
            parsed = urllib.parse.urlsplit(self.endpoint)
            if (
                parsed.scheme != "http"
                or parsed.hostname not in ("127.0.0.1", "localhost")
                or parsed.port is None
                or self.endpoint.endswith("/")
                or parsed.query
                or parsed.fragment
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise ValueError(
                    "gateway_config_invalid: loopback_http upstream_override.endpoint must be http://127.0.0.1:<port>"
                )
        if (
            not isinstance(self.host_header, str)
            or not self.host_header
            or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in self.host_header)
        ):
            raise ValueError("gateway_config_invalid: invalid upstream_override.host_header")
        if not _TCHAR_RE.fullmatch(self.cap_header_name.encode("ascii")):
            raise ValueError("gateway_config_invalid: invalid upstream_override.cap_header_name")
        if self.cap_secret is not None:
            if not isinstance(self.cap_secret, str) or not self.cap_secret or any(
                ord(c) < 0x20 or ord(c) >= 0x7F for c in self.cap_secret
            ):
                raise ValueError("gateway_config_invalid: invalid upstream_override.cap_secret")


@dataclass(frozen=True)
class ReverseProxyConfig:
    """Configuration for a per-session or pooled loopback/UDS reverse proxy (:p1)."""

    upstream_base_url: str | None
    provider_prefixes: tuple[str, ...]
    blocked_agent_path_prefixes: tuple[str, ...] = ()
    capability_header: str = DEFAULT_CAPABILITY_HEADER
    auth_mode: ProxyAuthMode = "oauth_device"
    auth_inject_header: str = DEFAULT_AUTH_INJECT_HEADER
    auth_inject_prefix: str = DEFAULT_AUTH_INJECT_PREFIX
    swap_mode: SwapMode = "passthrough"
    prefix_wire_headers: tuple[tuple[str, str], ...] = ()
    prefix_inject_headers: tuple[tuple[str, str, str], ...] = ()
    extra_headers: tuple[tuple[str, str], ...] = ()
    captured_proxy: str | None = field(default=None, repr=False)
    ca_bundle_path: str | None = None
    ssl_context: ssl.SSLContext | None = None
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    write_timeout: float = DEFAULT_WRITE_TIMEOUT
    pool_timeout: float = DEFAULT_POOL_TIMEOUT
    stream_idle_timeout: float = DEFAULT_STREAM_IDLE_TIMEOUT
    request_header_timeout: float = DEFAULT_REQUEST_HEADER_TIMEOUT
    request_body_idle_timeout: float = DEFAULT_REQUEST_BODY_IDLE_TIMEOUT
    max_header_bytes: int = MAX_REQUEST_HEADER_BYTES
    max_header_count: int = DEFAULT_MAX_HEADER_COUNT
    epoch_file: Path | None = None
    epoch_poll_interval: float = DEFAULT_EPOCH_POLL_INTERVAL
    upstream_override: UpstreamOverride | None = None
    listen_uds_path: Path | None = None
    uds_only: bool = False
    uds_expected_host: str = "localhost"
    capability_token: str | None = field(default=None, repr=False)
    httpx_transport: httpx.AsyncBaseTransport | None = field(default=None, compare=False, repr=False)
    driver: gateway_config.GatewayDriver = "managed-gateway"
    rpm_policy: gateway_config.GatewayRpmPolicy | None = None
    ledger: gateway_ledger.GatewayUsageLedger | None = field(default=None, compare=False, repr=False)
    hop_index: int = 0
    gateway_id: str | None = None
    launch_id: str | None = None
    profile_name: str | None = None
    slot_tag: str | None = None
    harness_name: str | None = None

    def __post_init__(self) -> None:
        if self.driver not in ("managed-gateway", "static-secret-gateway", "policy-proxy"):
            raise ValueError(f"gateway_config_invalid: unsupported driver {self.driver!r}")
        if isinstance(self.hop_index, bool) or not isinstance(self.hop_index, int) or self.hop_index < 0:
            raise ValueError("gateway_config_invalid: hop_index must be a non-negative integer")
        if self.upstream_base_url is None and self.upstream_override is None:
            raise ValueError("gateway_config_invalid: upstream_base_url or upstream_override is required")
        if self.upstream_base_url is not None:
            parsed = urllib.parse.urlsplit(self.upstream_base_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("gateway_config_invalid: upstream_base_url must be http(s) with host")
            if self.upstream_base_url.endswith("/"):
                raise ValueError("gateway_config_invalid: upstream_base_url must not have a trailing slash")
            if parsed.query or parsed.fragment:
                raise ValueError("gateway_config_invalid: upstream_base_url must not contain query or fragment")
        if self.auth_mode not in ("oauth_device", "static_secret", "none"):
            raise ValueError(f"gateway_config_invalid: unsupported auth_mode {self.auth_mode!r}")
        if self.swap_mode not in ("passthrough", "brokered_placeholder"):
            raise ValueError(f"gateway_config_invalid: unsupported swap_mode {self.swap_mode!r}")
        if not _TCHAR_RE.fullmatch(self.capability_header.encode("ascii")):
            raise ValueError("gateway_config_invalid: invalid capability_header")
        if not _TCHAR_RE.fullmatch(self.auth_inject_header.encode("ascii")):
            raise ValueError("gateway_config_invalid: invalid auth_inject_header")
        for prefix in self.provider_prefixes:
            _normalize_prefix(prefix)
        for prefix in self.blocked_agent_path_prefixes:
            _normalize_prefix(prefix)
        for pfx, hdr in self.prefix_wire_headers:
            _normalize_prefix(pfx)
            if not _TCHAR_RE.fullmatch(hdr.encode("ascii")):
                raise ValueError(f"gateway_config_invalid: invalid prefix_wire_header {hdr!r}")
        for pfx, inj_hdr, _inj_pfx in self.prefix_inject_headers:
            _normalize_prefix(pfx)
            if not _TCHAR_RE.fullmatch(inj_hdr.encode("ascii")):
                raise ValueError(f"gateway_config_invalid: invalid prefix_inject_header {inj_hdr!r}")
        if self.uds_only and self.listen_uds_path is None:
            raise ValueError("gateway_config_invalid: uds_only requires listen_uds_path")
        if (
            not isinstance(self.uds_expected_host, str)
            or not self.uds_expected_host
            or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in self.uds_expected_host)
        ):
            raise ValueError("gateway_config_invalid: invalid uds_expected_host")
        if self.capability_token is not None:
            if not isinstance(self.capability_token, str) or not self.capability_token or any(
                ord(c) < 0x20 or ord(c) >= 0x7F for c in self.capability_token
            ):
                raise ValueError("gateway_config_invalid: invalid capability_token")

    @classmethod
    def from_gateway_profile(
        cls,
        profile: gateway_config.GatewayProfile,
        *,
        captured_proxy: str | None = None,
        epoch_file: Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        httpx_transport: httpx.AsyncBaseTransport | None = None,
        upstream_override: UpstreamOverride | None = None,
        listen_uds_path: Path | None = None,
        uds_only: bool = False,
        swap_mode: SwapMode | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
        prefix_inject_headers: Mapping[str, tuple[str, str]] | None = None,
        capability_token: str | None = None,
        rpm_policy: gateway_config.GatewayRpmPolicy | None = None,
        ledger: gateway_ledger.GatewayUsageLedger | None = None,
        csk_home: Path | None = None,
        hop_index: int = 0,
        gateway_id: str | None = None,
        launch_id: str | None = None,
        profile_name: str | None = None,
        slot_tag: str | None = None,
        harness_name: str | None = None,
    ) -> ReverseProxyConfig:
        """Build a ReverseProxyConfig directly from a validated GatewayProfile."""
        effective_proxy = captured_proxy if captured_proxy is not None else profile.upstream_proxy
        raw_auth_mode = str(profile.auth.mode)
        auth_mode_lit: ProxyAuthMode = (
            "static_secret"
            if raw_auth_mode == "static_secret"
            else ("none" if raw_auth_mode == "none" else "oauth_device")
        )
        raw_swap_mode = str(swap_mode if swap_mode is not None else profile.auth.swap_mode)
        swap_mode_lit: SwapMode = (
            "brokered_placeholder" if raw_swap_mode == "brokered_placeholder" else "passthrough"
        )
        wire_map: dict[str, str] = {}
        inj_map: dict[str, tuple[str, str]] = {}
        for prov_name, pfx in profile.provider_prefixes.items():
            norm_pfx = _normalize_prefix(pfx)
            eff_hdr, eff_pfx = profile.auth.effective_header_for_prefix(
                norm_pfx,
                provider_key=prov_name,
            )
            inj_map[norm_pfx] = (eff_hdr, eff_pfx)
            wire_map[norm_pfx] = _default_wire_header_for_prefix(
                norm_pfx,
                provider_name=prov_name,
                auth_inject_header=eff_hdr,
            )
        for cfg_pfx in profile.auth.prefix_headers:
            if cfg_pfx.startswith("/"):
                norm_pfx = _normalize_prefix(cfg_pfx)
                eff_hdr, eff_pfx = profile.auth.effective_header_for_prefix(norm_pfx)
                inj_map.setdefault(norm_pfx, (eff_hdr, eff_pfx))
                wire_map.setdefault(
                    norm_pfx,
                    _default_wire_header_for_prefix(norm_pfx, auth_inject_header=eff_hdr),
                )
        if prefix_wire_headers is not None:
            for pfx, hdr in prefix_wire_headers.items():
                wire_map[_normalize_prefix(pfx)] = hdr.lower()
        if prefix_inject_headers is not None:
            for pfx, (hdr, pfx_val) in prefix_inject_headers.items():
                inj_map[_normalize_prefix(pfx)] = (hdr, pfx_val)
        inj_tuples = tuple((pfx, hdr, pfx_val) for pfx, (hdr, pfx_val) in sorted(inj_map.items()))
        effective_rpm = rpm_policy if rpm_policy is not None else profile.rpm_policy
        effective_ledger = ledger
        if effective_ledger is None and csk_home is not None:
            effective_ledger = gateway_ledger.GatewayUsageLedger.from_config(
                csk_home,
                profile.telemetry_sink,
            )
        return cls(
            upstream_base_url=profile.url,
            provider_prefixes=tuple(profile.provider_prefixes.values()),
            blocked_agent_path_prefixes=profile.blocked_agent_path_prefixes,
            capability_header=profile.capability_header,
            auth_mode=auth_mode_lit,
            auth_inject_header=profile.auth.inject_header,
            auth_inject_prefix=profile.auth.inject_prefix,
            swap_mode=swap_mode_lit,
            prefix_wire_headers=tuple(sorted(wire_map.items())),
            prefix_inject_headers=inj_tuples,
            extra_headers=tuple(sorted(profile.extra_headers.items())),
            captured_proxy=effective_proxy,
            ca_bundle_path=profile.ca_bundle_path,
            ssl_context=ssl_context,
            stream_idle_timeout=profile.stream_idle_timeout_seconds,
            max_header_bytes=profile.max_header_bytes,
            epoch_file=epoch_file,
            upstream_override=upstream_override,
            listen_uds_path=listen_uds_path,
            uds_only=uds_only,
            capability_token=capability_token,
            httpx_transport=httpx_transport,
            driver=profile.driver,
            rpm_policy=effective_rpm,
            ledger=effective_ledger,
            hop_index=hop_index,
            gateway_id=gateway_id if gateway_id is not None else profile.id,
            launch_id=launch_id,
            profile_name=profile_name,
            slot_tag=slot_tag,
            harness_name=harness_name,
        )

    @classmethod
    def from_mapping(
        cls,
        *,
        upstream_base_url: str | None,
        provider_prefixes: Iterable[str],
        blocked_agent_path_prefixes: Iterable[str] = (),
        capability_header: str = DEFAULT_CAPABILITY_HEADER,
        auth_mode: ProxyAuthMode = "oauth_device",
        auth_inject_header: str = DEFAULT_AUTH_INJECT_HEADER,
        auth_inject_prefix: str = DEFAULT_AUTH_INJECT_PREFIX,
        swap_mode: SwapMode = "passthrough",
        prefix_wire_headers: Mapping[str, str] | None = None,
        prefix_inject_headers: Mapping[str, tuple[str, str]] | None = None,
        extra_headers: Mapping[str, str] | None = None,
        captured_proxy: str | None = None,
        ca_bundle_path: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        stream_idle_timeout: float = DEFAULT_STREAM_IDLE_TIMEOUT,
        epoch_file: Path | None = None,
        upstream_override: UpstreamOverride | None = None,
        listen_uds_path: Path | None = None,
        uds_only: bool = False,
        capability_token: str | None = None,
        httpx_transport: httpx.AsyncBaseTransport | None = None,
        driver: gateway_config.GatewayDriver = "managed-gateway",
        rpm_policy: gateway_config.GatewayRpmPolicy | None = None,
        ledger: gateway_ledger.GatewayUsageLedger | None = None,
        hop_index: int = 0,
        gateway_id: str | None = None,
        launch_id: str | None = None,
        profile_name: str | None = None,
        slot_tag: str | None = None,
        harness_name: str | None = None,
    ) -> ReverseProxyConfig:
        wire_tuples = (
            tuple((_normalize_prefix(str(k)), str(v).lower()) for k, v in sorted(prefix_wire_headers.items()))
            if prefix_wire_headers
            else ()
        )
        inj_tuples = (
            tuple(
                (_normalize_prefix(str(k)), str(v[0]), str(v[1]))
                for k, v in sorted(prefix_inject_headers.items())
            )
            if prefix_inject_headers
            else ()
        )
        return cls(
            upstream_base_url=upstream_base_url,
            provider_prefixes=tuple(provider_prefixes),
            blocked_agent_path_prefixes=tuple(blocked_agent_path_prefixes),
            capability_header=capability_header,
            auth_mode=auth_mode,
            auth_inject_header=auth_inject_header,
            auth_inject_prefix=auth_inject_prefix,
            swap_mode=swap_mode,
            prefix_wire_headers=wire_tuples,
            prefix_inject_headers=inj_tuples,
            extra_headers=tuple((str(k), str(v)) for k, v in (extra_headers or {}).items()),
            captured_proxy=captured_proxy,
            ca_bundle_path=ca_bundle_path,
            ssl_context=ssl_context,
            stream_idle_timeout=stream_idle_timeout,
            epoch_file=epoch_file,
            upstream_override=upstream_override,
            listen_uds_path=listen_uds_path,
            uds_only=uds_only,
            capability_token=capability_token,
            httpx_transport=httpx_transport,
            driver=driver,
            rpm_policy=rpm_policy,
            ledger=ledger,
            hop_index=hop_index,
            gateway_id=gateway_id,
            launch_id=launch_id,
            profile_name=profile_name,
            slot_tag=slot_tag,
            harness_name=harness_name,
        )


@dataclass
class SessionCapEntry:
    """Per-session capability, prefix-bound placeholders, and telemetry/RPM binding."""

    session_id: str
    cap: str = field(repr=False)
    placeholders: dict[str, str] = field(default_factory=dict, repr=False)
    expected_wire_headers: dict[str, str] = field(default_factory=dict)
    upstream_cap_secret: str | None = field(default=None, repr=False)
    rpm_policy: gateway_config.GatewayRpmPolicy | None = None
    ledger: gateway_ledger.GatewayUsageLedger | None = field(default=None, compare=False, repr=False)
    hop_index: int = 0
    gateway_id: str | None = None
    launch_id: str | None = None
    profile_name: str | None = None
    slot_tag: str | None = None
    harness_name: str | None = None
    revoked_event: asyncio.Event = field(default_factory=asyncio.Event, repr=False, compare=False)
    active_tasks: set[asyncio.Task[Any]] = field(default_factory=set, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.cap, str) or not self.cap or any(
            ord(c) < 0x20 or ord(c) >= 0x7F for c in self.cap
        ):
            raise ValueError("gateway_config_invalid: invalid session cap")
        if isinstance(self.hop_index, bool) or not isinstance(self.hop_index, int) or self.hop_index < 0:
            raise ValueError("gateway_config_invalid: hop_index must be a non-negative integer")
        if self.upstream_cap_secret is not None:
            if not isinstance(self.upstream_cap_secret, str) or not self.upstream_cap_secret or any(
                ord(c) < 0x20 or ord(c) >= 0x7F for c in self.upstream_cap_secret
            ):
                raise ValueError("gateway_config_invalid: invalid session upstream_cap_secret")

    @property
    def cap_bytes(self) -> bytes:
        return self.cap.encode("ascii")


def _format_error_response(
    status: int,
    code: str,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> bytes:
    reason = {
        400: b"Bad Request",
        401: b"Unauthorized",
        403: b"Forbidden",
        404: b"Not Found",
        405: b"Method Not Allowed",
        429: b"Too Many Requests",
        502: b"Bad Gateway",
        503: b"Service Unavailable",
        504: b"Gateway Timeout",
        505: b"HTTP Version Not Supported",
    }.get(status, b"Error")
    body = json.dumps({"error": code}, separators=(",", ":")).encode("ascii")
    lines = [
        f"HTTP/1.1 {status} ".encode("ascii") + reason,
        b"Content-Type: application/json",
        f"Content-Length: {len(body)}".encode("ascii"),
        b"Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers:
            lines.append(k + b": " + v)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


class ReverseProxyServer:
    """Per-session or multi-session loopback (+ optional UDS) reverse-proxy (:p1)."""

    def __init__(
        self,
        config: ReverseProxyConfig,
        token_provider: TokenProvider | None = None,
        *,
        rpm_limiter: GatewayRpmLimiter | None = None,
    ) -> None:
        self._config = config
        if token_provider is None:
            if config.auth_mode != "none":
                raise ValueError("token_provider is required when auth_mode != 'none'")
            token_provider = StaticTokenProvider("", allow_empty=True)
        self._token_provider: TokenProvider = token_provider
        self._rpm_limiter: GatewayRpmLimiter | None = (
            rpm_limiter
            if rpm_limiter is not None
            else (GatewayRpmLimiter(config.rpm_policy) if config.rpm_policy is not None else None)
        )
        self._session_rpm_limiters: dict[str, GatewayRpmLimiter] = {}
        self._cap_header_lower = config.capability_header.lower().encode("ascii")
        self._auth_header_lower = config.auth_inject_header.lower().encode("ascii")
        self._extra_header_names_lower: frozenset[bytes] = frozenset(
            k.lower().encode("ascii") for k, _ in config.extra_headers
        )
        self._normalized_prefixes: tuple[str, ...] = tuple(
            _normalize_prefix(p) for p in config.provider_prefixes
        )
        self._configured_wire_headers: dict[str, str] = {
            _normalize_prefix(p): h.lower() for p, h in config.prefix_wire_headers
        }
        self._configured_inject_headers: dict[str, tuple[str, str]] = {
            _normalize_prefix(p): (h, pfx) for p, h, pfx in config.prefix_inject_headers
        }
        self._all_configured_inject_headers_lower: frozenset[bytes] = frozenset(
            {self._auth_header_lower}
            | {h.lower().encode("ascii") for h, _ in self._configured_inject_headers.values()}
        )

        if config.upstream_override is not None:
            override = config.upstream_override
            if override.transport == "uds":
                self._upstream_origin = f"http://{override.host_header}"
                self._upstream_base_path = ""
            else:
                parsed = urllib.parse.urlsplit(override.endpoint)
                self._upstream_origin = f"{parsed.scheme}://{parsed.netloc}"
                self._upstream_base_path = parsed.path.rstrip("/")
        else:
            assert config.upstream_base_url is not None
            parsed = urllib.parse.urlsplit(config.upstream_base_url)
            self._upstream_origin = f"{parsed.scheme}://{parsed.netloc}"
            self._upstream_base_path = parsed.path.rstrip("/")

        self._sessions: dict[str, SessionCapEntry] = {}
        default_entry = self.register_session(
            "default",
            cap=config.capability_token,
        )
        self._default_session_id = default_entry.session_id
        self._capability = default_entry.cap
        self._cap_bytes = default_entry.cap_bytes

        self._server: asyncio.AbstractServer | None = None
        self._uds_server: asyncio.AbstractServer | None = None
        self._uds_path: Path | None = config.listen_uds_path
        self._uds_inode: tuple[int, int] | None = None
        self._expected_uds_host_bytes: bytes = config.uds_expected_host.encode("ascii")
        self._client: httpx.AsyncClient | None = None
        self._port: int = 0
        self._expected_host_bytes: bytes = b""
        self._revoked_event = asyncio.Event()
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._rpm_queued_tasks: set[asyncio.Task[Any]] = set()
        self._epoch_watcher_task: asyncio.Task[None] | None = None
        self._epoch_pin: EpochPin | None = (
            EpochPin(config.epoch_file) if config.epoch_file is not None else None
        )
        self._unsubscribe_revocation: Callable[[], None] | None = None
        self._automaton_cache: dict[bytes, _CompiledMultiSecretAutomaton] = {}
        self._closed = False

    def _effective_route_prefixes(self) -> tuple[str, ...]:
        if self._normalized_prefixes:
            return self._normalized_prefixes
        if self._config.swap_mode == "brokered_placeholder":
            return ("/",)
        if self._config.driver == "policy-proxy" and self._config.upstream_override is not None:
            return ("/",)
        return ()

    def _mint_session_placeholders(
        self,
        *,
        prefix_wire_headers: Mapping[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str]]:
        if self._config.swap_mode != "brokered_placeholder":
            return {}, {}
        overrides = (
            {_normalize_prefix(k): v.lower() for k, v in prefix_wire_headers.items()}
            if prefix_wire_headers
            else {}
        )
        placeholders: dict[str, str] = {}
        wire_headers: dict[str, str] = {}
        for prefix in self._effective_route_prefixes():
            wire_hdr = (
                overrides.get(prefix)
                or self._configured_wire_headers.get(prefix)
                or _default_wire_header_for_prefix(
                    prefix,
                    auth_inject_header=self._config.auth_inject_header,
                )
            )
            placeholders[prefix] = mint_brokered_placeholder()
            wire_headers[prefix] = wire_hdr
        return placeholders, wire_headers

    def register_session(
        self,
        session_id: str,
        *,
        cap: str | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
        upstream_cap_secret: str | None = None,
        rpm_policy: gateway_config.GatewayRpmPolicy | None = None,
        ledger: gateway_ledger.GatewayUsageLedger | None = None,
        hop_index: int | None = None,
        gateway_id: str | None = None,
        launch_id: str | None = None,
        profile_name: str | None = None,
        profile: str | None = None,
        slot_tag: str | None = None,
        harness_name: str | None = None,
        harness: str | None = None,
    ) -> SessionCapEntry:
        """Register a session capability, optional prefix placeholders, and telemetry/RPM binding."""
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        cap_val = cap if cap is not None else secrets.token_hex(32)
        placeholders, wire_headers = self._mint_session_placeholders(
            prefix_wire_headers=prefix_wire_headers,
        )
        eff_profile = (
            profile_name
            if profile_name is not None
            else (profile if profile is not None else self._config.profile_name)
        )
        eff_harness = (
            harness_name
            if harness_name is not None
            else (harness if harness is not None else self._config.harness_name)
        )
        entry = SessionCapEntry(
            session_id=session_id,
            cap=cap_val,
            placeholders=placeholders,
            expected_wire_headers=wire_headers,
            upstream_cap_secret=upstream_cap_secret,
            rpm_policy=rpm_policy,
            ledger=ledger if ledger is not None else self._config.ledger,
            hop_index=hop_index if hop_index is not None else self._config.hop_index,
            gateway_id=gateway_id if gateway_id is not None else self._config.gateway_id,
            launch_id=launch_id if launch_id is not None else self._config.launch_id,
            profile_name=eff_profile,
            slot_tag=slot_tag if slot_tag is not None else self._config.slot_tag,
            harness_name=eff_harness,
        )
        old_limiter = self._session_rpm_limiters.pop(session_id, None)
        if old_limiter is not None:
            old_limiter.close()
        if rpm_policy is not None:
            self._session_rpm_limiters[session_id] = GatewayRpmLimiter(rpm_policy)
        if session_id in self._sessions:
            self._automaton_cache.clear()
        self._sessions[session_id] = entry
        return entry

    def revoke_session(self, session_id: str) -> bool:
        """Revoke one session capability and cancel only its in-flight streams."""
        self._automaton_cache.clear()
        entry = self._sessions.pop(session_id, None)
        sess_limiter = self._session_rpm_limiters.pop(session_id, None)
        if sess_limiter is not None:
            sess_limiter.close()
        if entry is None:
            return False
        if not entry.revoked_event.is_set():
            entry.revoked_event.set()
        for task in list(entry.active_tasks):
            if not task.done() and task not in self._rpm_queued_tasks:
                task.cancel()
        return True

    def revoke_all_sessions(self) -> int:
        """Revoke all registered session capabilities and abort all their streams."""
        self._automaton_cache.clear()
        entries = list(self._sessions.values())
        self._sessions.clear()
        for sess_limiter in list(self._session_rpm_limiters.values()):
            sess_limiter.close()
        self._session_rpm_limiters.clear()
        for entry in entries:
            if not entry.revoked_event.is_set():
                entry.revoked_event.set()
            for task in list(entry.active_tasks):
                if not task.done():
                    task.cancel()
        return len(entries)

    @property
    def rpm_limiter(self) -> GatewayRpmLimiter | None:
        return self._rpm_limiter

    @property
    def ledger(self) -> gateway_ledger.GatewayUsageLedger | None:
        return self._config.ledger

    @property
    def port(self) -> int:
        if self._server is None and self._uds_server is None:
            raise RuntimeError("reverse proxy server is not started")
        return self._port

    @property
    def base_url(self) -> str:
        if self._server is None and self._uds_server is None:
            raise RuntimeError("reverse proxy server is not started")
        if self._config.uds_only and self._port == 0:
            return f"http://{self._config.uds_expected_host}"
        return f"http://127.0.0.1:{self._port}"

    @property
    def uds_path(self) -> Path | None:
        return self._uds_path if self._uds_server is not None else None

    @property
    def capability(self) -> str:
        return self._capability

    @property
    def capability_header(self) -> str:
        return self._config.capability_header

    @property
    def swap_mode(self) -> SwapMode:
        return self._config.swap_mode

    @property
    def placeholders(self) -> dict[str, str]:
        entry = self._sessions.get(self._default_session_id)
        return dict(entry.placeholders) if entry is not None else {}

    @property
    def placeholder_wire_headers(self) -> dict[str, str]:
        entry = self._sessions.get(self._default_session_id)
        return dict(entry.expected_wire_headers) if entry is not None else {}

    @property
    def revoked(self) -> bool:
        return self._revoked_event.is_set() or _provider_is_revoked(self._token_provider)

    def revoke(self) -> None:
        """Immediately signal server-wide revocation, aborting all in-flight streams."""
        self._automaton_cache.clear()
        if not self._revoked_event.is_set():
            self._revoked_event.set()
        if self._rpm_limiter is not None:
            self._rpm_limiter.close()
        for sess_limiter in list(self._session_rpm_limiters.values()):
            sess_limiter.close()
        for entry in list(self._sessions.values()):
            if not entry.revoked_event.is_set():
                entry.revoked_event.set()
            for task in list(entry.active_tasks):
                if not task.done() and task not in self._rpm_queued_tasks:
                    task.cancel()
        for task in list(self._active_tasks):
            if not task.done() and task not in self._rpm_queued_tasks:
                task.cancel()

    async def start(self) -> None:
        import httpx

        if self._server is not None or self._uds_server is not None:
            return
        timeout = httpx.Timeout(
            connect=self._config.connect_timeout,
            read=None,
            write=self._config.write_timeout,
            pool=self._config.pool_timeout,
        )
        if self._config.httpx_transport is not None:
            self._client = build_upstream_async_client(
                ssl_context=ssl.create_default_context(),
                proxy_url=None,
                timeout=timeout,
                transport=self._config.httpx_transport,
            )
        elif self._config.upstream_override is not None:
            override = self._config.upstream_override
            if override.transport == "uds":
                if sys.platform == "win32":
                    raise GatewayProxyError("gateway_uds_unsupported", status=500)
                uds_transport = httpx.AsyncHTTPTransport(uds=override.endpoint)
                self._client = build_upstream_async_client(
                    ssl_context=ssl.create_default_context(),
                    proxy_url=None,
                    timeout=timeout,
                    transport=uds_transport,
                )
            else:
                self._client = build_upstream_async_client(
                    ssl_context=ssl.create_default_context(),
                    proxy_url=None,
                    timeout=timeout,
                )
        else:
            ssl_ctx = self._config.ssl_context or build_ssl_context(
                ca_bundle_path=self._config.ca_bundle_path
            )
            self._client = build_upstream_async_client(
                ssl_context=ssl_ctx,
                proxy_url=self._config.captured_proxy,
                timeout=timeout,
            )

        if self._epoch_pin is not None:
            pin = self._epoch_pin
            if await asyncio.to_thread(pin.prime):
                self._revoked_event.set()

        if not self._config.uds_only:
            self._server = await asyncio.start_server(
                self._on_client_connected,
                host="127.0.0.1",
                port=0,
            )
            sockets = self._server.sockets
            if not sockets:
                await self.stop()
                raise RuntimeError("failed to bind loopback reverse-proxy socket")
            self._port = int(sockets[0].getsockname()[1])
            self._expected_host_bytes = f"127.0.0.1:{self._port}".encode("ascii")

        if self._config.listen_uds_path is not None:
            await self._start_uds_listener(self._config.listen_uds_path)

        self._unsubscribe_revocation = _subscribe_revocation(self._token_provider, self.revoke)

        if self._config.epoch_file is not None:
            self._epoch_watcher_task = asyncio.create_task(self._watch_epoch_file())

    async def _start_uds_listener(self, uds_path: Path) -> None:
        if sys.platform == "win32" or not hasattr(socket, "AF_UNIX") or not hasattr(asyncio, "start_unix_server"):
            await self.stop()
            raise GatewayProxyError("gateway_uds_unsupported", status=500)
        uds_path_bytes = str(uds_path).encode("utf-8")
        if len(uds_path_bytes) > MAX_UDS_SOCKET_PATH_BYTES:
            await self.stop()
            raise GatewayProxyError("gateway_uds_path_too_long", status=500)
        try:
            gateway_keychain._ensure_private_dir(uds_path.parent, create=True, strict_0700=True)
            if os.path.lexists(uds_path):
                st = uds_path.lstat()
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
                    raise GatewayProxyError("gateway_uds_path_unsafe", status=500)
                uds_path.unlink()
        except BaseException:
            await self.stop()
            raise
        af_unix = getattr(socket, "AF_UNIX")
        uds_sock = socket.socket(af_unix, socket.SOCK_STREAM)
        try:
            uds_sock.bind(str(uds_path))
            os.chmod(uds_path, 0o700)
            bound_st = uds_path.lstat()
            self._uds_inode = (int(bound_st.st_dev), int(bound_st.st_ino))
            uds_sock.listen(128)
            uds_sock.setblocking(False)
            start_unix: Any = getattr(asyncio, "start_unix_server")
            self._uds_server = await start_unix(self._on_uds_client_connected, sock=uds_sock)
            self._uds_path = uds_path
        except BaseException:
            with contextlib.suppress(OSError):
                uds_sock.close()
            if self._uds_inode is not None:
                with contextlib.suppress(OSError):
                    if os.path.lexists(uds_path):
                        cur_st = uds_path.lstat()
                        if stat.S_ISSOCK(cur_st.st_mode) and (int(cur_st.st_dev), int(cur_st.st_ino)) == self._uds_inode:
                            uds_path.unlink(missing_ok=True)
            await self.stop()
            raise

    async def stop(self) -> None:
        if self._closed:
            return
        self._closed = True

        if self._unsubscribe_revocation is not None:
            with contextlib.suppress(Exception):
                self._unsubscribe_revocation()
            self._unsubscribe_revocation = None

        if self._epoch_watcher_task is not None:
            self._epoch_watcher_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._epoch_watcher_task
            self._epoch_watcher_task = None

        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None

        if self._uds_server is not None:
            self._uds_server.close()
            with contextlib.suppress(Exception):
                await self._uds_server.wait_closed()
            self._uds_server = None
        if self._uds_path is not None and self._uds_inode is not None:
            with contextlib.suppress(OSError):
                if os.path.lexists(self._uds_path):
                    cur_st = self._uds_path.lstat()
                    if (
                        stat.S_ISSOCK(cur_st.st_mode)
                        and (int(cur_st.st_dev), int(cur_st.st_ino)) == self._uds_inode
                    ):
                        self._uds_path.unlink(missing_ok=True)

        self._automaton_cache.clear()
        if self._rpm_limiter is not None:
            self._rpm_limiter.close()
        self.revoke_all_sessions()
        for task in list(self._active_tasks):
            if not task.done():
                task.cancel()
        if self._active_tasks:
            await asyncio.gather(*list(self._active_tasks), return_exceptions=True)
            self._active_tasks.clear()

        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> ReverseProxyServer:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()

    async def _reverify_provider_after_epoch_advance(self, pin: EpochPin | None = None) -> bool:
        """Re-verify bound account identity with the token provider after monotonic re-login."""
        if self._config.auth_mode == "none":
            if pin is not None:
                pin.confirm_observed()
            return True
        try:
            verify_live = getattr(self._token_provider, "verify_auth_live", None)
            if callable(verify_live):
                await verify_live()
            else:
                await self._token_provider.get_access_token()
        except GatewayRevokedError:
            return False
        except (gateway_auth.GatewayAuthError, gateway_keychain.GatewayKeychainError) as exc:
            if _is_revocation_error_code(exc.code) or _provider_is_revoked(self._token_provider):
                return False
            # Transient error: do not revoke, but leave EpochPin unconfirmed so next poll retries.
            return True
        except Exception:
            if _provider_is_revoked(self._token_provider):
                return False
            return True
        if _provider_is_revoked(self._token_provider):
            return False
        self._automaton_cache.clear()
        if pin is not None:
            pin.confirm_observed()
        return True

    async def _watch_epoch_file(self) -> None:
        assert self._epoch_pin is not None
        pin = self._epoch_pin
        interval = max(0.05, self._config.epoch_poll_interval)
        while not self._closed and not self._revoked_event.is_set():
            if _provider_is_revoked(self._token_provider):
                self.revoke()
                return
            revoked, advanced = await asyncio.to_thread(pin.check_status)
            if revoked:
                self.revoke()
                return
            if advanced and not await self._reverify_provider_after_epoch_advance(pin):
                self.revoke()
                return
            await asyncio.sleep(interval)

    def _on_client_connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_connection(reader, writer, via_uds=False))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    def _on_uds_client_connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_connection(reader, writer, via_uds=True))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _read_bounded_request_head(
        self,
        reader: asyncio.StreamReader,
    ) -> tuple[bytes, bytes]:
        """Read raw bytes until ``\\r\\n\\r\\n`` while enforcing 64 KiB + bare-LF bounds.

        Returns ``(header_block_without_terminator, full_buffer_read)``.
        """
        max_bytes = self._config.max_header_bytes
        buf = bytearray()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._config.request_header_timeout

        while True:
            end_idx = buf.find(b"\r\n\r\n")
            if end_idx != -1:
                if end_idx + 4 > max_bytes:
                    raise GatewayProxyError("gateway_headers_too_large", status=400)
                return bytes(buf[:end_idx]), bytes(buf)

            # Fail fast on bare LF inside the still-incomplete header section.
            lf_idx = buf.find(b"\n")
            while lf_idx != -1:
                if lf_idx == 0 or buf[lf_idx - 1] != 0x0D:
                    raise GatewayProxyError("gateway_malformed_request", status=400)
                lf_idx = buf.find(b"\n", lf_idx + 1)

            if len(buf) > max_bytes:
                raise GatewayProxyError("gateway_headers_too_large", status=400)

            remaining = deadline - loop.time()
            if remaining <= 0:
                raise GatewayProxyError("gateway_request_timeout", status=400)
            try:
                chunk = await asyncio.wait_for(reader.read(8192), timeout=remaining)
            except asyncio.TimeoutError as exc:
                raise GatewayProxyError("gateway_request_timeout", status=400) from exc
            if not chunk:
                raise GatewayProxyError("gateway_malformed_request", status=400)
            buf.extend(chunk)

    async def _send_error_and_close(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        code: str,
        *,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        with contextlib.suppress(OSError, ConnectionError):
            writer.write(_format_error_response(status, code, extra_headers=extra_headers))
            await writer.drain()

    def _parse_prescanned_request_for_te_gate(
        self,
        header_block: bytes,
    ) -> tuple[bytes, bytes, list[tuple[bytes, bytes]]] | None:
        """Extract raw request tuple when Stage 1 passed but h11 rejected Transfer-Encoding."""
        lines = header_block.split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(parts) != 3 or not _HTTP_VERSION_RE.fullmatch(parts[2]):
            return None
        headers: list[tuple[bytes, bytes]] = []
        te_values: list[bytes] = []
        for line in lines[1:]:
            name, _, val = line.partition(b":")
            stripped_val = val.strip(b" \t")
            headers.append((name, stripped_val))
            if name.lower() == b"transfer-encoding":
                te_values.append(stripped_val)
        if not te_values or _split_csv_tokens(te_values) == ["chunked"]:
            return None
        return parts[0], parts[1], headers

    def _match_session_capability(self, provided_cap: bytes) -> SessionCapEntry | None:
        """Constant-time lookup across registered sessions without early short-circuit."""
        matched: SessionCapEntry | None = None
        for entry in list(self._sessions.values()):
            is_match = hmac.compare_digest(provided_cap, entry.cap_bytes)
            if is_match and matched is None:
                matched = entry
        return matched

    def _match_provider_prefix(
        self,
        raw_path: str,
        *,
        case_insensitive: bool = False,
    ) -> str | None:
        """Return the longest full-segment matching provider prefix, or None."""
        routes = self._effective_route_prefixes()
        best: str | None = None
        for prefix in routes:
            if _matches_segment_prefix(raw_path, prefix, case_insensitive=case_insensitive):
                if best is None or len(prefix) > len(best):
                    best = prefix
        return best

    @staticmethod
    def _verify_brokered_placeholder(
        raw_headers: list[tuple[bytes, bytes]],
        *,
        expected_wire_header: str,
        expected_placeholder: str,
    ) -> None:
        """Verify exact expected_wire_header carries exact prefix-bound placeholder (constant-time)."""
        expected_hdr_lower = expected_wire_header.lower().encode("ascii")
        expected_ph_bytes = expected_placeholder.encode("ascii")
        matching_vals = [val for name, val in raw_headers if name.lower() == expected_hdr_lower]
        if len(matching_vals) != 1:
            raise GatewayProxyError("gateway_placeholder_invalid", status=403)
        raw_val = matching_vals[0].strip(b" \t")
        if expected_hdr_lower == b"authorization":
            parts = raw_val.split(b" ", 1)
            if len(parts) != 2 or parts[0].lower() != b"bearer":
                raise GatewayProxyError("gateway_placeholder_invalid", status=403)
            if not hmac.compare_digest(parts[1], expected_ph_bytes):
                raise GatewayProxyError("gateway_placeholder_invalid", status=403)
        else:
            if not hmac.compare_digest(raw_val, expected_ph_bytes):
                raise GatewayProxyError("gateway_placeholder_invalid", status=403)

    def _validate_stage2_and_stage4(
        self,
        method: bytes,
        target: bytes,
        raw_headers: list[tuple[bytes, bytes]],
        *,
        expected_host: bytes | None = None,
    ) -> tuple[list[tuple[bytes, bytes]], SessionCapEntry, str]:
        """Validate Stage 1 post-parse, Stage 2 (Host/Cap/Anti-Browser), Stage 3 (Path/Placeholder), and Stage 4.

        Returns ``(validated_headers_without_cap, matched_session, matched_prefix)``.
        """
        cl_count = 0
        has_te = False
        host_values: list[bytes] = []
        cap_values: list[bytes] = []
        ce_values: list[bytes] = []
        te_values: list[bytes] = []
        connection_values: list[bytes] = []
        has_forbidden_browser = False
        has_upgrade = False

        filtered: list[tuple[bytes, bytes]] = []
        for raw_name, raw_val in raw_headers:
            lname = raw_name.lower()
            if lname == b"content-length":
                cl_count += 1
            elif lname == b"transfer-encoding":
                has_te = True
                te_values.append(raw_val)
            elif lname == b"content-encoding":
                ce_values.append(raw_val)
            elif lname == b"host":
                host_values.append(raw_val)
            elif lname == b"connection":
                connection_values.append(raw_val)
            elif lname == b"upgrade":
                has_upgrade = True
            elif lname in _ANTI_BROWSER_FORBIDDEN_HEADERS:
                has_forbidden_browser = True

            if lname == self._cap_header_lower:
                cap_values.append(raw_val)
                # Strip capability header immediately so it never escapes Stage 2.
                continue

            filtered.append((raw_name, raw_val))

        # Defense-in-depth post-parse smuggling guard.
        if cl_count > 1 or (cl_count > 0 and has_te):
            raise GatewayProxyError("gateway_cl_te_conflict", status=400)

        # Method & origin-form enforcement (deterministic 403, nothing forwarded).
        if method not in _ALLOWED_METHODS:
            raise GatewayProxyError("gateway_method_not_allowed", status=403)
        if not target.startswith(b"/"):
            raise GatewayProxyError("gateway_origin_form_required", status=403)

        # Stage 2: Exact single Host == 127.0.0.1:<p1> (TCP) or localhost (UDS).
        host_target = self._expected_host_bytes if expected_host is None else expected_host
        if len(host_values) != 1:
            raise GatewayProxyError("gateway_host_mismatch", status=403)
        if not hmac.compare_digest(host_values[0].strip(), host_target):
            raise GatewayProxyError("gateway_host_mismatch", status=403)

        # Stage 2: Anti-browser and protocol-upgrade refusal.
        # Note: Sec-Fetch-Mode is explicitly permitted (Node fetch() sends it).
        if has_forbidden_browser:
            raise GatewayProxyError("gateway_browser_header_forbidden", status=403)
        conn_tokens = set(_split_csv_tokens(connection_values))
        if has_upgrade or "upgrade" in conn_tokens:
            raise GatewayProxyError("gateway_upgrade_forbidden", status=403)

        # Stage 2: Exact single capability header (constant-time lookup in session table).
        if len(cap_values) != 1:
            raise GatewayProxyError("gateway_cap_invalid", status=403)
        matched_session = self._match_session_capability(cap_values[0].strip())
        if matched_session is None:
            raise GatewayProxyError("gateway_cap_invalid", status=403)

        # Stage 3: Canonical path hygiene + blocked prefixes + provider prefix match.
        raw_path, _raw_query, unquoted_path = validate_request_target(target)
        joined_path = f"{self._upstream_base_path}{raw_path}"
        unquoted_joined_path = f"{self._upstream_base_path}{unquoted_path}"

        for blocked in self._config.blocked_agent_path_prefixes:
            if (
                _matches_segment_prefix(raw_path, blocked, case_insensitive=True)
                or _matches_segment_prefix(unquoted_path, blocked, case_insensitive=True)
                or _matches_segment_prefix(joined_path, blocked, case_insensitive=True)
                or _matches_segment_prefix(unquoted_joined_path, blocked, case_insensitive=True)
            ):
                raise GatewayProxyError("gateway_path_blocked", status=403)

        # Match provider_prefixes strictly against agent-facing raw_path on full
        # segment boundaries (never widened by upstream_base_url's base_path), and
        # fail closed on percent-encoding or case-folding route confusion.
        matched_prefix = self._match_provider_prefix(raw_path)
        matched_unquoted = self._match_provider_prefix(unquoted_path)
        matched_unquoted_ci = self._match_provider_prefix(unquoted_path, case_insensitive=True)
        matched_raw_ci = self._match_provider_prefix(raw_path, case_insensitive=True)
        if matched_prefix is None:
            if (
                matched_unquoted is not None
                or matched_unquoted_ci is not None
                or matched_raw_ci is not None
            ):
                raise GatewayProxyError("gateway_ambiguous_path", status=400)
            raise GatewayProxyError("gateway_path_not_allowed", status=404)
        if (
            matched_unquoted != matched_prefix
            or matched_unquoted_ci != matched_prefix
            or matched_raw_ci != matched_prefix
        ):
            raise GatewayProxyError("gateway_ambiguous_path", status=400)
        if matched_prefix != "/":
            prefix_seg_count = len(matched_prefix.strip("/").split("/"))
            raw_prefix_segs = raw_path.lstrip("/").split("/")[:prefix_seg_count]
            if any("%" in seg for seg in raw_prefix_segs):
                raise GatewayProxyError("gateway_ambiguous_path", status=400)

        # Stage 3b: Prefix-bound brokered placeholder verification (constant-time, fail-closed 403).
        if self._config.swap_mode == "brokered_placeholder":
            expected_ph = matched_session.placeholders.get(matched_prefix)
            expected_wire = matched_session.expected_wire_headers.get(matched_prefix)
            if not expected_ph or not expected_wire:
                raise GatewayProxyError("gateway_placeholder_invalid", status=403)
            self._verify_brokered_placeholder(
                filtered,
                expected_wire_header=expected_wire,
                expected_placeholder=expected_ph,
            )

        # Stage 4: Uncompressed body gate (0 bytes forwarded on refusal).
        _validate_content_encoding(ce_values, error_code="guardrail_unreadable", status=403)
        _validate_request_transfer_encoding(te_values)

        return filtered, matched_session, matched_prefix

    def _build_upstream_headers(
        self,
        validated_headers: list[tuple[bytes, bytes]],
        request_token: str,
        *,
        is_chunked_request: bool,
    ) -> list[tuple[bytes, bytes]]:
        """Stage 5 header hygiene: strip hop-by-hop/forwarding/corp headers and inject auth.

        In ``passthrough`` mode, client provider credentials (``Authorization``,
        ``X-Api-Key``, ``Chatgpt-Account-Id``) pass through unchanged while any client
        copy of the corporate inject header or extra headers is stripped and replaced.
        In ``brokered_placeholder`` mode, ALL native vendor auth headers
        (``Authorization``, ``X-Api-Key``, ``Chatgpt-Account-Id``, ``x-goog-api-key``)
        and ``X-Csk-Cap`` are unconditionally stripped before injecting ONLY the real
        credential bound to the matched provider prefix.
        """
        matched_prefix, expected_wire_header = _REQUEST_ROUTE_CONTEXT.get()
        upstream_cap_secret = _REQUEST_UPSTREAM_CAP_CONTEXT.get()
        conn_nominated: set[bytes] = set()
        for raw_name, raw_val in validated_headers:
            if raw_name.lower() == b"connection":
                for tok in _split_csv_tokens([raw_val]):
                    if tok:
                        conn_nominated.add(tok.encode("latin-1"))

        inject_header = self._config.auth_inject_header
        inject_prefix = self._config.auth_inject_prefix
        if matched_prefix is not None and matched_prefix in self._configured_inject_headers:
            inject_header, inject_prefix = self._configured_inject_headers[matched_prefix]
        inject_header_lower = inject_header.lower().encode("ascii")
        expected_wire_lower = (
            expected_wire_header.lower().encode("ascii") if expected_wire_header else None
        )
        override = self._config.upstream_override
        override_cap_lower = (
            override.cap_header_name.lower().encode("ascii") if override is not None else None
        )
        strip_vendor_auth = self._config.swap_mode == "brokered_placeholder"
        skip_auth_strip = (
            self._config.driver == "policy-proxy" and self._config.auth_mode == "none"
        )

        out: list[tuple[bytes, bytes]] = []
        for raw_name, raw_val in validated_headers:
            lname = raw_name.lower()
            if lname in _FIXED_HOP_BY_HOP_HEADERS:
                continue
            if lname in conn_nominated:
                continue
            if lname == b"host":
                continue
            if lname == self._cap_header_lower:
                continue
            if not skip_auth_strip and (
                lname in self._all_configured_inject_headers_lower or lname == inject_header_lower
            ):
                continue
            if override_cap_lower is not None and lname == override_cap_lower:
                continue
            if strip_vendor_auth and (
                lname in BROKERED_STRIP_AUTH_HEADERS
                or (expected_wire_lower is not None and lname == expected_wire_lower)
            ):
                continue
            if lname in self._extra_header_names_lower:
                continue
            if lname.startswith(b"proxy-"):
                continue
            if lname.startswith(b"x-forwarded-") or lname == b"forwarded":
                continue
            if lname == b"accept-encoding":
                continue
            if is_chunked_request and lname == b"content-length":
                continue
            out.append((raw_name, raw_val))

        if self._config.auth_mode != "none" and request_token:
            auth_val = f"{inject_prefix}{request_token}".encode("utf-8")
            out.append((inject_header.encode("ascii"), auth_val))
        effective_override_cap = (
            upstream_cap_secret
            if upstream_cap_secret is not None
            else (override.cap_secret if override is not None else None)
        )
        if override is not None and effective_override_cap:
            out.append((override.cap_header_name.encode("ascii"), effective_override_cap.encode("ascii")))
        for k, v in self._config.extra_headers:
            out.append((k.encode("ascii"), v.encode("utf-8")))
        out.append((b"Accept-Encoding", b"identity"))
        return out

    async def _iter_request_body(
        self,
        conn: h11.Connection,
        reader: asyncio.StreamReader,
    ) -> AsyncIterator[bytes]:
        import h11
        while True:
            event = conn.next_event()
            if isinstance(event, h11.Data):
                if event.data:
                    yield bytes(event.data)
            elif isinstance(event, h11.EndOfMessage):
                return
            elif event is h11.NEED_DATA:
                chunk = await asyncio.wait_for(
                    reader.read(65_536),
                    timeout=self._config.request_body_idle_timeout,
                )
                conn.receive_data(chunk)
            else:
                raise GatewayProxyError("gateway_malformed_request", status=400)

    async def _peek_request_body_for_model(
        self,
        conn: h11.Connection,
        reader: asyncio.StreamReader,
    ) -> tuple[bytes, bool, str | None, bool]:
        """Read up to ``MAX_MODEL_EXTRACT_BYTES`` transiently to extract top-level ``model``."""
        import h11

        buf = bytearray()
        max_bytes = gateway_ledger.MAX_MODEL_EXTRACT_BYTES
        while True:
            event = conn.next_event()
            if isinstance(event, h11.Data):
                if event.data:
                    buf.extend(event.data)
                    if len(buf) > max_bytes:
                        raw = bytes(buf)
                        buf.clear()
                        m, amb = gateway_ledger.extract_request_model_with_status(raw, allow_partial=True)
                        return raw, False, m, amb
            elif isinstance(event, h11.EndOfMessage):
                raw = bytes(buf)
                buf.clear()
                m, amb = gateway_ledger.extract_request_model_with_status(raw)
                return raw, True, m, amb
            elif event is h11.NEED_DATA:
                chunk = await asyncio.wait_for(
                    reader.read(65_536),
                    timeout=self._config.request_body_idle_timeout,
                )
                conn.receive_data(chunk)
            else:
                raise GatewayProxyError("gateway_malformed_request", status=400)

    async def _replay_request_body(
        self,
        prefetched: bytes,
        *,
        eof_reached: bool,
        conn: h11.Connection,
        reader: asyncio.StreamReader,
    ) -> AsyncIterator[bytes]:
        if prefetched:
            yield prefetched
        if not eof_reached:
            async for chunk in self._iter_request_body(conn, reader):
                yield chunk

    def _build_downstream_response_headers(
        self,
        upstream_resp: httpx.Response,
        redactor: _ByteRedactor | None,
        *,
        has_body: bool,
        http_version: bytes,
    ) -> list[tuple[bytes, bytes]]:
        raw_items = list(upstream_resp.headers.raw)
        conn_nominated: set[bytes] = set()
        for raw_name, raw_val in raw_items:
            if raw_name.lower() == b"connection":
                for tok in _split_csv_tokens([raw_val]):
                    if tok:
                        conn_nominated.add(tok.encode("latin-1"))

        out: list[tuple[bytes, bytes]] = []
        for raw_name, raw_val in raw_items:
            lname = raw_name.lower()
            if lname in _FIXED_HOP_BY_HOP_HEADERS or lname in conn_nominated:
                continue
            if has_body and lname == b"content-length":
                continue
            if redactor is not None:
                redacted_name = redactor.redact_bytes(raw_name)
                if not _TCHAR_RE.fullmatch(redacted_name):
                    raise GatewayProxyError("gateway_unreadable_response", status=502)
                redacted_val = redactor.redact_bytes(raw_val)
            else:
                redacted_name = raw_name
                redacted_val = raw_val
            out.append((redacted_name, redacted_val))

        if has_body and http_version == b"1.1":
            out.append((b"Transfer-Encoding", b"chunked"))
        out.append((b"Connection", b"close"))
        return out

    async def _next_raw_chunk_with_guards(
        self,
        raw_iter: AsyncIterator[bytes],
        *,
        session_entry: SessionCapEntry | None = None,
    ) -> tuple[bool, bytes]:
        """Await the next upstream chunk with stream-idle watchdog and revocation race.

        Returns ``(eof, chunk)``.
        Raises ``GatewayRevokedError`` if revoked while awaiting, or
        ``asyncio.TimeoutError`` if stream idle timeout elapses.
        """
        if self.revoked or (session_entry is not None and session_entry.revoked_event.is_set()):
            raise GatewayRevokedError("gateway_session_revoked")

        async def _pull_next() -> bytes:
            return await anext(raw_iter)

        next_task: asyncio.Task[bytes] = asyncio.create_task(_pull_next())
        rev_task: asyncio.Task[bool] = asyncio.create_task(self._revoked_event.wait())
        sess_rev_task: asyncio.Task[bool] | None = (
            asyncio.create_task(session_entry.revoked_event.wait())
            if session_entry is not None
            else None
        )
        wait_set: set[asyncio.Task[Any]] = {next_task, rev_task}
        if sess_rev_task is not None:
            wait_set.add(sess_rev_task)
        try:
            done, pending = await asyncio.wait(
                wait_set,
                timeout=self._config.stream_idle_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for p in pending:
                p.cancel()
            for p in pending:
                with contextlib.suppress(asyncio.CancelledError, StopAsyncIteration, Exception):
                    await p

            if not done:
                raise asyncio.TimeoutError("upstream stream idle timeout")
            if (
                rev_task in done
                or (sess_rev_task is not None and sess_rev_task in done)
                or self.revoked
                or (session_entry is not None and session_entry.revoked_event.is_set())
            ):
                raise GatewayRevokedError("gateway_session_revoked")
            try:
                chunk = next_task.result()
            except StopAsyncIteration:
                return True, b""
            return False, chunk
        except BaseException:
            for t in wait_set:
                if not t.done():
                    t.cancel()
                    with contextlib.suppress(asyncio.CancelledError, StopAsyncIteration, Exception):
                        await t
            raise

    async def _acquire_token_for_prefix(self, matched_prefix: str) -> str:
        prefix_getter = getattr(self._token_provider, "get_secret_for_prefix", None)
        if callable(prefix_getter):
            token = str(await prefix_getter(matched_prefix))
        else:
            token = await self._token_provider.get_access_token()
        return token

    def _collect_redaction_secrets(
        self,
        request_token: str,
        *,
        extra_secrets: Iterable[str] = (),
    ) -> tuple[str, ...]:
        secrets_list: list[str] = []

        def _append_secret(val: str) -> None:
            if val and val not in secrets_list:
                secrets_list.append(val)

        if request_token:
            _append_secret(request_token)
        all_getter = getattr(self._token_provider, "get_all_active_secrets", None)
        if callable(all_getter):
            with contextlib.suppress(Exception):
                for item in all_getter():
                    if isinstance(item, str) and item:
                        _append_secret(item)
        if self._config.upstream_override is not None and self._config.upstream_override.cap_secret:
            _append_secret(self._config.upstream_override.cap_secret)
        current_upstream_cap = _REQUEST_UPSTREAM_CAP_CONTEXT.get()
        if current_upstream_cap:
            _append_secret(current_upstream_cap)
        for sec in extra_secrets:
            if isinstance(sec, str) and sec:
                _append_secret(sec)
        return tuple(secrets_list)

    def _collect_prefixed_encoded_needles(self, raw_secrets: Iterable[str]) -> tuple[bytes, ...]:
        """Single-encode ``inject_prefix + secret`` without adding the raw literal or double-encoding."""
        inject_prefixes: set[str] = set()
        if self._config.auth_inject_prefix:
            inject_prefixes.add(self._config.auth_inject_prefix)
        for _hdr, pfx in self._configured_inject_headers.values():
            if pfx:
                inject_prefixes.add(pfx)
        if not inject_prefixes or not raw_secrets:
            return ()
        needles: list[bytes] = []
        seen: set[bytes] = set()

        def _add(b: bytes) -> None:
            if b and b not in seen:
                seen.add(b)
                needles.append(b)

        for base_sec in raw_secrets:
            for pfx in inject_prefixes:
                combined = f"{pfx}{base_sec}"
                combined_raw = combined.encode("utf-8")
                _add(base64.b64encode(combined_raw))
                _add(base64.b64encode(combined_raw).rstrip(b"="))
                _add(base64.urlsafe_b64encode(combined_raw))
                _add(base64.urlsafe_b64encode(combined_raw).rstrip(b"="))
                q_all = urllib.parse.quote(combined, safe="")
                _add(q_all.encode("ascii"))
                _add(_PCT_HEX_RE.sub(lambda m: m.group(0).lower(), q_all).encode("ascii"))
                q_plus = urllib.parse.quote_plus(combined)
                _add(q_plus.encode("ascii"))
                _add(_PCT_HEX_RE.sub(lambda m: m.group(0).lower(), q_plus).encode("ascii"))
        return tuple(needles)

    @staticmethod
    def _should_peek_json_body(
        raw_headers: list[tuple[bytes, bytes]],
        cl_header: bytes | None,
        *,
        force_for_per_model: bool = False,
    ) -> bool:
        if cl_header is not None:
            try:
                cl_len = int(cl_header)
            except ValueError:
                return False
            if cl_len <= 0:
                return False
            if not force_for_per_model and cl_len > gateway_ledger.MAX_MODEL_EXTRACT_BYTES:
                return False
        if force_for_per_model:
            return True
        ct_vals = [
            v.decode("latin-1").split(";", 1)[0].strip().lower()
            for k, v in raw_headers
            if k.lower() == b"content-type"
        ]
        if not ct_vals:
            return True
        return any(ct == "application/json" or ct.endswith("+json") or ct == "text/plain" for ct in ct_vals)

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        via_uds: bool = False,
    ) -> None:
        import h11
        import httpx

        req_start = time.monotonic()
        matched_session: SessionCapEntry | None = None
        current_task = asyncio.current_task()
        expected_host = self._expected_uds_host_bytes if via_uds else self._expected_host_bytes
        request_model: str | None = None
        ledger_emitted = False
        response_headers_sent = False

        async def _emit_usage_record(
            *,
            http_status: int,
            usage: gateway_ledger.UsageSnapshot | None = None,
            rate_limited: bool = False,
            refusal_code: str | None = None,
            sync: bool = False,
        ) -> None:
            nonlocal ledger_emitted
            if ledger_emitted:
                return
            target_ledger = (
                matched_session.ledger
                if (matched_session is not None and matched_session.ledger is not None)
                else self._config.ledger
            )
            if target_ledger is None:
                return
            ledger_emitted = True
            snap = usage if usage is not None else gateway_ledger.UsageSnapshot()
            record = gateway_ledger.GatewayUsageRecord(
                ts_utc=gateway_ledger.utc_now_iso(),
                schema_version=gateway_ledger.LEDGER_SCHEMA_VERSION,
                session_id=matched_session.session_id if matched_session is not None else None,
                launch_id=(
                    matched_session.launch_id
                    if matched_session is not None
                    else self._config.launch_id
                ),
                profile=(
                    matched_session.profile_name
                    if matched_session is not None
                    else self._config.profile_name
                ),
                slot_tag=(
                    matched_session.slot_tag
                    if matched_session is not None
                    else self._config.slot_tag
                ),
                harness=(
                    matched_session.harness_name
                    if matched_session is not None
                    else self._config.harness_name
                ),
                gateway_id=(
                    matched_session.gateway_id
                    if (matched_session is not None and matched_session.gateway_id is not None)
                    else self._config.gateway_id
                ),
                hop_index=(
                    matched_session.hop_index
                    if matched_session is not None
                    else self._config.hop_index
                ),
                model=request_model or snap.model,
                http_status=http_status,
                input_tokens=snap.input_tokens,
                output_tokens=snap.output_tokens,
                cache_read_tokens=snap.cache_read_tokens,
                cache_write_tokens=snap.cache_write_tokens,
                latency_ms=max(0, int(round((time.monotonic() - req_start) * 1000.0))),
                rate_limited=bool(rate_limited or http_status == 429),
                refusal_code=refusal_code,
            )
            with contextlib.suppress(gateway_ledger.GatewayLedgerError, OSError):
                if sync:
                    target_ledger.append(record)
                else:
                    await asyncio.to_thread(target_ledger.append, record)

        try:
            if via_uds and not _verify_uds_peer_uid(writer):
                raise GatewayProxyError("gateway_peer_uid_mismatch", status=403)

            # Stage 1: bounded 64 KiB raw pre-scan BEFORE h11.
            header_block, full_buf = await self._read_bounded_request_head(reader)
            prescan_raw_request_headers(
                header_block,
                max_header_bytes=self._config.max_header_bytes,
                max_header_count=self._config.max_header_count,
            )

            conn = h11.Connection(
                h11.SERVER,
                max_incomplete_event_size=self._config.max_header_bytes,
            )
            conn.receive_data(full_buf)
            try:
                event = conn.next_event()
            except h11.RemoteProtocolError as exc:
                # h11 rejects non-chunked Transfer-Encoding (e.g. "gzip, chunked") as
                # RemoteProtocolError, whereas Stage 4 requires deterministic 403
                # guardrail_unreadable (after Stage 2/3 checks) with 0 bytes forwarded.
                raw_req = self._parse_prescanned_request_for_te_gate(header_block)
                if raw_req is not None:
                    self._validate_stage2_and_stage4(*raw_req, expected_host=expected_host)
                raise GatewayProxyError("gateway_malformed_request", status=400) from exc
            if not isinstance(event, h11.Request):
                raise GatewayProxyError("gateway_malformed_request", status=400)

            raw_req_headers = list(event.headers.raw_items())
            # Stages 2, 3, and 4 (strictly before token acquisition or upstream dial).
            validated_headers, matched_session, matched_prefix = self._validate_stage2_and_stage4(
                event.method,
                event.target,
                raw_req_headers,
                expected_host=expected_host,
            )
            if current_task is not None:
                matched_session.active_tasks.add(current_task)

            raw_path, raw_query, _ = validate_request_target(event.target)
            upstream_url = f"{self._upstream_origin}{self._upstream_base_path}{raw_path}"
            if raw_query is not None:
                upstream_url = f"{upstream_url}?{raw_query}"

            # Stage 5a: fail fast if already revoked before body peek or RPM queue.
            if self.revoked or matched_session.revoked_event.is_set():
                raise GatewayRevokedError("gateway_session_revoked")

            has_te = any(k.lower() == b"transfer-encoding" for k, _ in raw_req_headers)
            cl_header = next(
                (v.strip() for k, v in raw_req_headers if k.lower() == b"content-length"),
                None,
            )
            has_req_body = has_te or (cl_header is not None and int(cl_header) > 0)

            active_ledger = (
                matched_session.ledger
                if matched_session.ledger is not None
                else self._config.ledger
            )
            session_limiter = self._session_rpm_limiters.get(matched_session.session_id)
            active_limiters: list[GatewayRpmLimiter] = []
            if self._rpm_limiter is not None:
                active_limiters.append(self._rpm_limiter)
            if session_limiter is not None and session_limiter is not self._rpm_limiter:
                active_limiters.append(session_limiter)

            has_per_model_rpm = any(bool(lim.policy.per_model_rpm) for lim in active_limiters)
            prefetched_body: bytes | None = None
            prefetched_eof = False
            body_model: str | None = None
            body_model_ambiguous = False
            if (
                has_req_body
                and (active_ledger is not None or active_limiters)
                and self._should_peek_json_body(
                    raw_req_headers,
                    cl_header,
                    force_for_per_model=has_per_model_rpm,
                )
            ):
                (
                    prefetched_body,
                    prefetched_eof,
                    body_model,
                    body_model_ambiguous,
                ) = await self._peek_request_body_for_model(
                    conn,
                    reader,
                )
            if active_ledger is not None or active_limiters:
                path_model, path_model_ambiguous = (
                    gateway_ledger.extract_model_from_path_with_status(raw_path)
                )
            else:
                path_model, path_model_ambiguous = None, False
            if path_model_ambiguous:
                raise GatewayProxyError("gateway_ambiguous_model", status=400)
            norm_body_model = (
                body_model.removeprefix("models/")
                if (path_model is not None and body_model is not None and body_model.startswith("models/"))
                else body_model
            )
            if path_model is not None and body_model_ambiguous:
                raise GatewayProxyError("gateway_ambiguous_model", status=400)
            if path_model is not None and norm_body_model is not None and path_model != norm_body_model:
                raise GatewayProxyError("gateway_ambiguous_model", status=400)
            body_truncated = prefetched_body is not None and not prefetched_eof
            if body_truncated:
                # A >1 MiB body may carry a trailing duplicate "model" key; never trust a prefix decoy
                # for either RPM enforcement or usage ledger attribution.
                body_model = None
                norm_body_model = None
            request_model = path_model if path_model is not None else body_model
            body_truncated_under_per_model = body_truncated and has_per_model_rpm
            rpm_model: str | None = None if body_truncated_under_per_model else request_model

            # Stage 5b: Declarative RPM token bucket (before token acquisition or upstream dial).
            if active_limiters:
                if current_task is not None:
                    self._rpm_queued_tasks.add(current_task)
                acquired_limiters: list[tuple[GatewayRpmLimiter, RpmAcquireResult]] = []
                try:
                    for limiter in active_limiters:
                        rpm_res = await limiter.acquire(
                            model=rpm_model,
                            cancel_event=matched_session.revoked_event,
                            fallback_strictest_per_model=(
                                (has_req_body or body_truncated_under_per_model)
                                and bool(limiter.policy.per_model_rpm)
                            ),
                        )
                        if not rpm_res.allowed:
                            if (
                                rpm_res.reason == "rpm_closed"
                                or self.revoked
                                or matched_session.revoked_event.is_set()
                            ):
                                raise GatewayRevokedError("gateway_session_revoked")
                            raise GatewayProxyError(
                                "gateway_rpm_limited",
                                status=429,
                                retry_after=max(1, rpm_res.retry_after_seconds),
                            )
                        acquired_limiters.append((limiter, rpm_res))
                except BaseException:
                    while acquired_limiters:
                        prev_lim, prev_res = acquired_limiters.pop()
                        with contextlib.suppress(Exception):
                            prev_lim.refund_acquired(prev_res)
                    raise
                finally:
                    if current_task is not None:
                        self._rpm_queued_tasks.discard(current_task)

            # Stage 5c: verify revocation & acquire exact per-request access token.
            if self.revoked or matched_session.revoked_event.is_set():
                raise GatewayRevokedError("gateway_session_revoked")
            try:
                request_token = (
                    ""
                    if self._config.auth_mode == "none"
                    else await self._acquire_token_for_prefix(matched_prefix)
                )
            except GatewayProxyError:
                raise
            except (gateway_auth.GatewayAuthError, gateway_keychain.GatewayKeychainError) as exc:
                if _is_revocation_error_code(exc.code) or self.revoked:
                    self.revoke()
                    raise GatewayRevokedError(exc.code) from exc
                raise GatewayTokenUnavailableError(exc.code) from exc
            except Exception as exc:
                if self.revoked:
                    raise GatewayRevokedError("gateway_session_revoked") from exc
                raise GatewayTokenUnavailableError("gateway_token_unavailable") from exc
            if self._config.auth_mode != "none" and not request_token:
                raise GatewayTokenUnavailableError("gateway_token_unavailable")
            if self.revoked or matched_session.revoked_event.is_set():
                raise GatewayRevokedError("gateway_session_revoked")

            route_ctx_token = _REQUEST_ROUTE_CONTEXT.set(
                (matched_prefix, matched_session.expected_wire_headers.get(matched_prefix))
            )
            upstream_cap_token = _REQUEST_UPSTREAM_CAP_CONTEXT.set(
                matched_session.upstream_cap_secret
            )
            try:
                upstream_headers = self._build_upstream_headers(
                    validated_headers,
                    request_token,
                    is_chunked_request=has_te,
                )
            finally:
                _REQUEST_UPSTREAM_CAP_CONTEXT.reset(upstream_cap_token)
                _REQUEST_ROUTE_CONTEXT.reset(route_ctx_token)
            req_content: AsyncIterator[bytes] | None
            if not has_req_body:
                req_content = None
            elif prefetched_body is not None:
                req_content = self._replay_request_body(
                    prefetched_body,
                    eof_reached=prefetched_eof,
                    conn=conn,
                    reader=reader,
                )
                prefetched_body = None
            else:
                req_content = self._iter_request_body(conn, reader)

            # Stage 6: Upstream forwarding + redirect/encoded refusal + Multi-Secret KMP redactor.
            assert self._client is not None
            extra_redaction = (
                (matched_session.upstream_cap_secret,)
                if matched_session.upstream_cap_secret
                else ()
            )
            raw_redaction_secrets = self._collect_redaction_secrets(
                request_token, extra_secrets=extra_redaction
            )
            redactor: _ByteRedactor | None = MultiSecretStreamingRedactor.from_secrets(
                raw_redaction_secrets,
                expand_variants=True,
                extra_needles=self._collect_prefixed_encoded_needles(raw_redaction_secrets),
                automaton_cache=self._automaton_cache,
            )
            response_headers_sent = False

            usage_inspector: gateway_ledger.UsageStreamInspector | None = None
            upstream_status: int | None = None
            try:
                async with self._client.stream(
                    event.method.decode("ascii"),
                    upstream_url,
                    headers=upstream_headers,
                    content=req_content,
                ) as upstream_resp:
                    status = upstream_resp.status_code
                    upstream_status = status
                    # Downstream provider 401 MUST NEVER revoke the corporate grant.
                    report_status = getattr(self._token_provider, "report_upstream_status", None)
                    if callable(report_status):
                        with contextlib.suppress(Exception):
                            report_status(status, source="provider")
                    # Refuse redirects (301/302/303/307/308, or 300 with Location).
                    # 304 Not Modified passes through cleanly.
                    if status in _REDIRECT_STATUS_CODES or (
                        status == 300 and "location" in upstream_resp.headers
                    ):
                        await _emit_usage_record(
                            http_status=502,
                            refusal_code="gateway_redirect_refused",
                        )
                        await self._send_error_and_close(writer, 502, "gateway_redirect_refused")
                        return

                    # Refuse encoded upstream responses (Content-Encoding != absent/'identity',
                    # or non-chunked Transfer-Encoding).
                    upstream_ce = [
                        v for k, v in upstream_resp.headers.raw if k.lower() == b"content-encoding"
                    ]
                    upstream_te = [
                        v for k, v in upstream_resp.headers.raw if k.lower() == b"transfer-encoding"
                    ]
                    try:
                        _validate_content_encoding(
                            upstream_ce,
                            error_code="gateway_unreadable_response",
                            status=502,
                        )
                        if upstream_te:
                            te_tokens = _split_csv_tokens(upstream_te)
                            if te_tokens != ["chunked"]:
                                raise GatewayProxyError("gateway_unreadable_response", status=502)
                    except GatewayProxyError as exc:
                        await _emit_usage_record(
                            http_status=exc.status,
                            refusal_code=exc.code,
                        )
                        await self._send_error_and_close(writer, exc.status, exc.code)
                        return

                    has_resp_body = (
                        event.method != b"HEAD"
                        and status not in (204, 304)
                        and not (100 <= status < 200)
                    )
                    resp_headers = self._build_downstream_response_headers(
                        upstream_resp,
                        redactor,
                        has_body=has_resp_body,
                        http_version=event.http_version,
                    )
                    usage_inspector = (
                        gateway_ledger.UsageStreamInspector(
                            content_type=upstream_resp.headers.get("content-type"),
                        )
                        if active_ledger is not None
                        else None
                    )

                    # Send response head through h11 (client-facing framing).
                    writer.write(
                        conn.send(
                            h11.Response(
                                status_code=status,
                                headers=resp_headers,
                                http_version=event.http_version,
                            )
                        )
                    )
                    response_headers_sent = True
                    await writer.drain()

                    if not has_resp_body:
                        await _emit_usage_record(
                            http_status=status,
                            rate_limited=(status == 429),
                        )
                        writer.write(conn.send(h11.EndOfMessage()))
                        await writer.drain()
                        return

                    raw_iter = upstream_resp.aiter_raw()
                    try:
                        while True:
                            eof, chunk = await self._next_raw_chunk_with_guards(
                                raw_iter,
                                session_entry=matched_session,
                            )
                            if eof:
                                break
                            if self.revoked or matched_session.revoked_event.is_set():
                                if redactor is not None:
                                    redactor.reset()
                                snap = usage_inspector.finalize() if usage_inspector is not None else None
                                await _emit_usage_record(
                                    http_status=status,
                                    usage=snap,
                                    refusal_code="gateway_session_revoked",
                                    sync=True,
                                )
                                return
                            emitted = redactor.feed(chunk) if redactor is not None else chunk
                            if emitted:
                                if usage_inspector is not None:
                                    usage_inspector.feed(emitted)
                                writer.write(conn.send(h11.Data(data=emitted)))
                                await writer.drain()
                    except GatewayRevokedError:
                        if redactor is not None:
                            redactor.reset()
                        snap = usage_inspector.finalize() if usage_inspector is not None else None
                        await _emit_usage_record(
                            http_status=status,
                            usage=snap,
                            refusal_code="gateway_session_revoked",
                            sync=True,
                        )
                        return
                    except asyncio.TimeoutError:
                        if redactor is not None:
                            redactor.reset()
                        snap = usage_inspector.finalize() if usage_inspector is not None else None
                        await _emit_usage_record(
                            http_status=status,
                            usage=snap,
                            refusal_code="gateway_stream_idle_timeout",
                            sync=True,
                        )
                        return
                    except asyncio.CancelledError:
                        # Abort without sending a clean EOF chunk so the client sees truncation.
                        if redactor is not None:
                            redactor.reset()
                        snap = usage_inspector.finalize() if usage_inspector is not None else None
                        await _emit_usage_record(
                            http_status=status,
                            usage=snap,
                            refusal_code="gateway_stream_aborted",
                            sync=True,
                        )
                        return

                    if self.revoked or matched_session.revoked_event.is_set():
                        if redactor is not None:
                            redactor.reset()
                        snap = usage_inspector.finalize() if usage_inspector is not None else None
                        await _emit_usage_record(
                            http_status=status,
                            usage=snap,
                            refusal_code="gateway_session_revoked",
                            sync=True,
                        )
                        return

                    tail = redactor.finalize() if redactor is not None else b""
                    if tail:
                        if usage_inspector is not None:
                            usage_inspector.feed(tail)
                        writer.write(conn.send(h11.Data(data=tail)))
                    snap = usage_inspector.finalize() if usage_inspector is not None else None
                    await _emit_usage_record(
                        http_status=status,
                        usage=snap,
                        rate_limited=(status == 429),
                    )
                    writer.write(conn.send(h11.EndOfMessage()))
                    await writer.drain()
            except httpx.HTTPError:
                if redactor is not None:
                    redactor.reset()
                snap = usage_inspector.finalize() if usage_inspector is not None else None
                await _emit_usage_record(
                    http_status=upstream_status if (response_headers_sent and upstream_status is not None) else 502,
                    usage=snap,
                    refusal_code="gateway_upstream_error",
                    sync=response_headers_sent,
                )
                if not response_headers_sent:
                    await self._send_error_and_close(writer, 502, "gateway_upstream_error")
                return

        except GatewayProxyError as exc:
            extra_headers: list[tuple[bytes, bytes]] = []
            if exc.code == "gateway_method_not_allowed":
                extra_headers.append((b"Allow", b"GET, HEAD, POST"))
            if exc.retry_after is not None:
                extra_headers.append((b"Retry-After", str(max(1, exc.retry_after)).encode("ascii")))
            elif exc.status == 429:
                extra_headers.append((b"Retry-After", b"1"))
            await _emit_usage_record(
                http_status=exc.status,
                rate_limited=(exc.status == 429),
                refusal_code=exc.code,
            )
            await self._send_error_and_close(
                writer,
                exc.status,
                exc.code,
                extra_headers=extra_headers or None,
            )
        except asyncio.CancelledError:
            raise
        except (OSError, ConnectionError, h11.LocalProtocolError, h11.RemoteProtocolError):
            if not response_headers_sent:
                await _emit_usage_record(
                    http_status=400,
                    refusal_code="gateway_malformed_request",
                )
                with contextlib.suppress(Exception):
                    await self._send_error_and_close(writer, 400, "gateway_malformed_request")
        finally:
            if current_task is not None:
                self._rpm_queued_tasks.discard(current_task)
            if matched_session is not None and current_task is not None:
                matched_session.active_tasks.discard(current_task)
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
