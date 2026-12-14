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
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
import contextlib
from dataclasses import dataclass, field
import errno
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable
import urllib.parse

if TYPE_CHECKING:
    import h11
    import httpx

from . import gateway_auth, gateway_config, gateway_keychain


DEFAULT_CAPABILITY_HEADER = "X-Csk-Cap"
DEFAULT_AUTH_INJECT_HEADER = "x-gateway-token"
DEFAULT_AUTH_INJECT_PREFIX = "Bearer "
MAX_REQUEST_HEADER_BYTES = 65_536
MAX_EPOCH_FILE_BYTES = 65_536
DEFAULT_MAX_HEADER_COUNT = 200
DEFAULT_CONNECT_TIMEOUT = 15.0
DEFAULT_WRITE_TIMEOUT = 60.0
DEFAULT_POOL_TIMEOUT = 15.0
DEFAULT_STREAM_IDLE_TIMEOUT = 300.0
DEFAULT_REQUEST_HEADER_TIMEOUT = 15.0
DEFAULT_REQUEST_BODY_IDLE_TIMEOUT = 60.0
DEFAULT_EPOCH_POLL_INTERVAL = 0.25

_ALLOWED_METHODS: frozenset[bytes] = frozenset({b"GET", b"HEAD", b"POST"})
# Client-held provider credentials forwarded verbatim on :p1 (corporate credentials
# travel in the configured inject header, which never collides with these names).
CLIENT_PROVIDER_AUTH_HEADERS: frozenset[bytes] = frozenset(
    {b"authorization", b"x-api-key", b"chatgpt-account-id"}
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

    def __init__(self, code: str, *, status: int = 502) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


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
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _EPOCH_INVALID
    if not isinstance(data, dict):
        return _EPOCH_INVALID
    return data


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
    return bool(data.get("revoked", False))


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
        if data is _EPOCH_INVALID or bool(data.get("revoked", False)):
            self._latched = True
            return True, False
        curr_epoch = data.get("epoch")
        curr_gen = data.get("login_generation")
        curr_acct = data.get("bound_account_id")
        if (
            isinstance(curr_epoch, bool)
            or isinstance(curr_gen, bool)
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
    ) -> None:
        self._token = token
        self._epoch_file = epoch_file
        self._initial_epoch = initial_epoch
        self._allow_empty = allow_empty
        self._revoked = False
        self._callbacks: list[Callable[[], Any]] = []

    def set_token(self, token: str) -> None:
        self._token = token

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
        if bool(data.get("revoked", False)):
            return True
        if self._initial_epoch is not None:
            epoch_val = data.get("epoch")
            if not isinstance(epoch_val, int) or epoch_val != self._initial_epoch:
                return True
        return False

    def is_revoked(self) -> bool:
        if self._revoked or self._epoch_signaled_revoke():
            self._revoked = True
            return True
        return False

    async def get_access_token(self) -> str:
        if self.is_revoked():
            raise GatewayRevokedError("gateway_session_revoked")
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
        self._callbacks: list[Callable[[], Any]] = []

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
        return token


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


@dataclass(frozen=True)
class ReverseProxyConfig:
    """Configuration for a per-session loopback reverse proxy (:p1)."""

    upstream_base_url: str
    provider_prefixes: tuple[str, ...]
    blocked_agent_path_prefixes: tuple[str, ...] = ()
    capability_header: str = DEFAULT_CAPABILITY_HEADER
    auth_mode: Literal["oauth_device", "none"] = "oauth_device"
    auth_inject_header: str = DEFAULT_AUTH_INJECT_HEADER
    auth_inject_prefix: str = DEFAULT_AUTH_INJECT_PREFIX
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
    httpx_transport: httpx.AsyncBaseTransport | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        parsed = urllib.parse.urlsplit(self.upstream_base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("gateway_config_invalid: upstream_base_url must be http(s) with host")
        if self.upstream_base_url.endswith("/"):
            raise ValueError("gateway_config_invalid: upstream_base_url must not have a trailing slash")
        if parsed.query or parsed.fragment:
            raise ValueError("gateway_config_invalid: upstream_base_url must not contain query or fragment")
        if not _TCHAR_RE.fullmatch(self.capability_header.encode("ascii")):
            raise ValueError("gateway_config_invalid: invalid capability_header")
        if not _TCHAR_RE.fullmatch(self.auth_inject_header.encode("ascii")):
            raise ValueError("gateway_config_invalid: invalid auth_inject_header")
        for prefix in self.provider_prefixes:
            _normalize_prefix(prefix)
        for prefix in self.blocked_agent_path_prefixes:
            _normalize_prefix(prefix)

    @classmethod
    def from_gateway_profile(
        cls,
        profile: gateway_config.GatewayProfile,
        *,
        captured_proxy: str | None = None,
        epoch_file: Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        httpx_transport: httpx.AsyncBaseTransport | None = None,
    ) -> ReverseProxyConfig:
        """Build a ReverseProxyConfig directly from a validated GatewayProfile."""
        effective_proxy = captured_proxy if captured_proxy is not None else profile.upstream_proxy
        return cls(
            upstream_base_url=profile.url,
            provider_prefixes=tuple(profile.provider_prefixes.values()),
            blocked_agent_path_prefixes=profile.blocked_agent_path_prefixes,
            capability_header=profile.capability_header,
            auth_mode=profile.auth.mode,
            auth_inject_header=profile.auth.inject_header,
            auth_inject_prefix=profile.auth.inject_prefix,
            extra_headers=tuple(sorted(profile.extra_headers.items())),
            captured_proxy=effective_proxy,
            ca_bundle_path=profile.ca_bundle_path,
            ssl_context=ssl_context,
            stream_idle_timeout=profile.stream_idle_timeout_seconds,
            max_header_bytes=profile.max_header_bytes,
            epoch_file=epoch_file,
            httpx_transport=httpx_transport,
        )

    @classmethod
    def from_mapping(
        cls,
        *,
        upstream_base_url: str,
        provider_prefixes: Iterable[str],
        blocked_agent_path_prefixes: Iterable[str] = (),
        capability_header: str = DEFAULT_CAPABILITY_HEADER,
        auth_inject_header: str = DEFAULT_AUTH_INJECT_HEADER,
        auth_inject_prefix: str = DEFAULT_AUTH_INJECT_PREFIX,
        extra_headers: Mapping[str, str] | None = None,
        captured_proxy: str | None = None,
        ca_bundle_path: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        stream_idle_timeout: float = DEFAULT_STREAM_IDLE_TIMEOUT,
        epoch_file: Path | None = None,
        httpx_transport: httpx.AsyncBaseTransport | None = None,
    ) -> ReverseProxyConfig:
        return cls(
            upstream_base_url=upstream_base_url,
            provider_prefixes=tuple(provider_prefixes),
            blocked_agent_path_prefixes=tuple(blocked_agent_path_prefixes),
            capability_header=capability_header,
            auth_inject_header=auth_inject_header,
            auth_inject_prefix=auth_inject_prefix,
            extra_headers=tuple((str(k), str(v)) for k, v in (extra_headers or {}).items()),
            captured_proxy=captured_proxy,
            ca_bundle_path=ca_bundle_path,
            ssl_context=ssl_context,
            stream_idle_timeout=stream_idle_timeout,
            epoch_file=epoch_file,
            httpx_transport=httpx_transport,
        )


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
    """Per-session loopback reverse-proxy bound to 127.0.0.1:0."""

    def __init__(
        self,
        config: ReverseProxyConfig,
        token_provider: TokenProvider,
    ) -> None:
        self._config = config
        self._token_provider = token_provider
        self._capability = secrets.token_hex(32)
        self._cap_bytes = self._capability.encode("ascii")
        self._cap_header_lower = config.capability_header.lower().encode("ascii")
        self._auth_header_lower = config.auth_inject_header.lower().encode("ascii")
        self._extra_header_names_lower: frozenset[bytes] = frozenset(
            k.lower().encode("ascii") for k, _ in config.extra_headers
        )

        parsed = urllib.parse.urlsplit(config.upstream_base_url)
        self._upstream_origin = f"{parsed.scheme}://{parsed.netloc}"
        self._upstream_base_path = parsed.path.rstrip("/")

        self._server: asyncio.AbstractServer | None = None
        self._client: httpx.AsyncClient | None = None
        self._port: int = 0
        self._expected_host_bytes: bytes = b""
        self._revoked_event = asyncio.Event()
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._epoch_watcher_task: asyncio.Task[None] | None = None
        self._epoch_pin: EpochPin | None = (
            EpochPin(config.epoch_file) if config.epoch_file is not None else None
        )
        self._unsubscribe_revocation: Callable[[], None] | None = None
        self._closed = False

    @property
    def port(self) -> int:
        if self._port <= 0:
            raise RuntimeError("reverse proxy server is not started")
        return self._port

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def capability(self) -> str:
        return self._capability

    @property
    def capability_header(self) -> str:
        return self._config.capability_header

    @property
    def revoked(self) -> bool:
        return self._revoked_event.is_set() or _provider_is_revoked(self._token_provider)

    def revoke(self) -> None:
        """Immediately signal revocation, aborting all in-flight streams."""
        if not self._revoked_event.is_set():
            self._revoked_event.set()
        for task in list(self._active_tasks):
            if not task.done():
                task.cancel()

    async def start(self) -> None:
        import httpx
        if self._server is not None:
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

        self._unsubscribe_revocation = _subscribe_revocation(self._token_provider, self.revoke)

        if self._config.epoch_file is not None:
            self._epoch_watcher_task = asyncio.create_task(self._watch_epoch_file())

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
        task = asyncio.create_task(self._handle_connection(reader, writer))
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

    def _validate_stage2_and_stage4(
        self,
        method: bytes,
        target: bytes,
        raw_headers: list[tuple[bytes, bytes]],
    ) -> list[tuple[bytes, bytes]]:
        """Validate Stage 1 post-parse, Stage 2 (Host/Cap/Anti-Browser), and Stage 4.

        Returns validated raw headers with the capability header already stripped.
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

        # Stage 2: Exact single Host == 127.0.0.1:<p1>.
        if len(host_values) != 1:
            raise GatewayProxyError("gateway_host_mismatch", status=403)
        if not hmac.compare_digest(host_values[0].strip(), self._expected_host_bytes):
            raise GatewayProxyError("gateway_host_mismatch", status=403)

        # Stage 2: Anti-browser and protocol-upgrade refusal.
        # Note: Sec-Fetch-Mode is explicitly permitted (Node fetch() sends it).
        if has_forbidden_browser:
            raise GatewayProxyError("gateway_browser_header_forbidden", status=403)
        conn_tokens = set(_split_csv_tokens(connection_values))
        if has_upgrade or "upgrade" in conn_tokens:
            raise GatewayProxyError("gateway_upgrade_forbidden", status=403)

        # Stage 2: Exact single capability header (constant-time).
        if len(cap_values) != 1 or not hmac.compare_digest(cap_values[0].strip(), self._cap_bytes):
            raise GatewayProxyError("gateway_cap_invalid", status=403)

        # Stage 3: Canonical path hygiene + blocked prefixes + provider prefix match.
        raw_path, raw_query, unquoted_path = validate_request_target(target)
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
        # segment boundaries (never widened by upstream_base_url's base_path).
        allowed = any(
            _matches_segment_prefix(raw_path, prefix)
            for prefix in self._config.provider_prefixes
        )
        if not allowed:
            raise GatewayProxyError("gateway_path_not_allowed", status=404)

        # Stage 4: Uncompressed body gate (0 bytes forwarded on refusal).
        _validate_content_encoding(ce_values, error_code="guardrail_unreadable", status=403)
        _validate_request_transfer_encoding(te_values)

        return filtered

    def _build_upstream_headers(
        self,
        validated_headers: list[tuple[bytes, bytes]],
        request_token: str,
        *,
        is_chunked_request: bool,
    ) -> list[tuple[bytes, bytes]]:
        """Stage 5 header hygiene: strip hop-by-hop/forwarding/corp headers and inject auth.

        Client provider credentials (``Authorization``, ``X-Api-Key``,
        ``Chatgpt-Account-Id``) pass through unchanged; only a client copy of the
        configured corporate inject header or of a corporate extra header is
        stripped (and replaced by the sidecar's own value).
        """
        conn_nominated: set[bytes] = set()
        for raw_name, raw_val in validated_headers:
            if raw_name.lower() == b"connection":
                for tok in _split_csv_tokens([raw_val]):
                    if tok:
                        conn_nominated.add(tok.encode("latin-1"))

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
            if lname == self._auth_header_lower:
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
            auth_val = f"{self._config.auth_inject_prefix}{request_token}".encode("utf-8")
            out.append((self._config.auth_inject_header.encode("ascii"), auth_val))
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

    def _build_downstream_response_headers(
        self,
        upstream_resp: httpx.Response,
        redactor: StreamingKMPRedactor | None,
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
    ) -> tuple[bool, bytes]:
        """Await the next upstream chunk with stream-idle watchdog and revocation race.

        Returns ``(eof, chunk)``.
        Raises ``GatewayRevokedError`` if revoked while awaiting, or
        ``asyncio.TimeoutError`` if stream idle timeout elapses.
        """
        if self.revoked:
            raise GatewayRevokedError("gateway_session_revoked")

        async def _pull_next() -> bytes:
            return await anext(raw_iter)

        next_task: asyncio.Task[bytes] = asyncio.create_task(_pull_next())
        rev_task: asyncio.Task[bool] = asyncio.create_task(self._revoked_event.wait())
        try:
            done, pending = await asyncio.wait(
                {next_task, rev_task},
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
            if rev_task in done or self.revoked:
                raise GatewayRevokedError("gateway_session_revoked")
            try:
                chunk = next_task.result()
            except StopAsyncIteration:
                return True, b""
            return False, chunk
        except BaseException:
            for t in (next_task, rev_task):
                if not t.done():
                    t.cancel()
                    with contextlib.suppress(asyncio.CancelledError, StopAsyncIteration, Exception):
                        await t
            raise

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        import h11
        import httpx
        try:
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
                    self._validate_stage2_and_stage4(*raw_req)
                raise GatewayProxyError("gateway_malformed_request", status=400) from exc
            if not isinstance(event, h11.Request):
                raise GatewayProxyError("gateway_malformed_request", status=400)

            # Stages 2, 3, and 4 (strictly before token acquisition or upstream dial).
            validated_headers = self._validate_stage2_and_stage4(
                event.method,
                event.target,
                list(event.headers.raw_items()),
            )
            raw_path, raw_query, _ = validate_request_target(event.target)
            upstream_url = f"{self._upstream_origin}{self._upstream_base_path}{raw_path}"
            if raw_query is not None:
                upstream_url = f"{upstream_url}?{raw_query}"

            # Stage 5: verify revocation & acquire exact per-request access token.
            if self.revoked:
                raise GatewayRevokedError("gateway_session_revoked")
            try:
                request_token = await self._token_provider.get_access_token()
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
            if self.revoked:
                raise GatewayRevokedError("gateway_session_revoked")

            has_te = any(k.lower() == b"transfer-encoding" for k, _ in event.headers.raw_items())
            cl_header = next(
                (v.strip() for k, v in event.headers.raw_items() if k.lower() == b"content-length"),
                None,
            )
            has_req_body = has_te or (cl_header is not None and int(cl_header) > 0)

            upstream_headers = self._build_upstream_headers(
                validated_headers,
                request_token,
                is_chunked_request=has_te,
            )
            req_content: AsyncIterator[bytes] | None = (
                self._iter_request_body(conn, reader) if has_req_body else None
            )

            # Stage 6: Upstream forwarding + redirect/encoded refusal + KMP redactor.
            assert self._client is not None
            redactor: StreamingKMPRedactor | None = (
                StreamingKMPRedactor(request_token.encode("utf-8")) if request_token else None
            )
            response_headers_sent = False

            try:
                async with self._client.stream(
                    event.method.decode("ascii"),
                    upstream_url,
                    headers=upstream_headers,
                    content=req_content,
                ) as upstream_resp:
                    status = upstream_resp.status_code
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
                        await self._send_error_and_close(writer, 502, "gateway_redirect_refused")
                        return

                    # Refuse encoded upstream responses (Content-Encoding != absent/'identity').
                    upstream_ce = [
                        v for k, v in upstream_resp.headers.raw if k.lower() == b"content-encoding"
                    ]
                    try:
                        _validate_content_encoding(
                            upstream_ce,
                            error_code="gateway_unreadable_response",
                            status=502,
                        )
                    except GatewayProxyError as exc:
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
                        writer.write(conn.send(h11.EndOfMessage()))
                        await writer.drain()
                        return

                    raw_iter = upstream_resp.aiter_raw()
                    try:
                        while True:
                            eof, chunk = await self._next_raw_chunk_with_guards(raw_iter)
                            if eof:
                                break
                            if self.revoked:
                                if redactor is not None:
                                    redactor.reset()
                                return
                            emitted = redactor.feed(chunk) if redactor is not None else chunk
                            if emitted:
                                writer.write(conn.send(h11.Data(data=emitted)))
                                await writer.drain()
                    except (GatewayRevokedError, asyncio.TimeoutError, asyncio.CancelledError):
                        # Abort without sending a clean EOF chunk so the client sees truncation.
                        if redactor is not None:
                            redactor.reset()
                        return

                    if self.revoked:
                        if redactor is not None:
                            redactor.reset()
                        return

                    tail = redactor.finalize() if redactor is not None else b""
                    if tail:
                        writer.write(conn.send(h11.Data(data=tail)))
                    writer.write(conn.send(h11.EndOfMessage()))
                    await writer.drain()
            except httpx.HTTPError:
                if redactor is not None:
                    redactor.reset()
                if not response_headers_sent:
                    await self._send_error_and_close(writer, 502, "gateway_upstream_error")
                return

        except GatewayProxyError as exc:
            extra = (
                [(b"Allow", b"GET, HEAD, POST")]
                if exc.code == "gateway_method_not_allowed"
                else None
            )
            await self._send_error_and_close(writer, exc.status, exc.code, extra_headers=extra)
        except asyncio.CancelledError:
            raise
        except (OSError, ConnectionError, h11.LocalProtocolError, h11.RemoteProtocolError):
            with contextlib.suppress(Exception):
                await self._send_error_and_close(writer, 400, "gateway_malformed_request")
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
