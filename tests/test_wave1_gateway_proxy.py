"""Wave 1 security & protocol tests for gateway_proxy (:p1), gateway_connect (:p2/:p2b), and gateway_sidecar.

Covers deterministic single-verdict tests with positive controls for:
  - N6: Host/Origin/Referer/Sec-Fetch-Site/Upgrade vs Node Sec-Fetch-Mode: cors,
        CL.TE, identical duplicate CL, obs-fold, bare LF, >64 KiB headers.
  - N7a: :p1 403, :p2 407, :p2b unauthorized sibling PID 403.
  - N7b: 0 occurrences of cap1/cap2/JWT in sidecar argv and /proc/<pid>/cmdline.
  - N8: Content-Encoding gzip / identity,gzip / Transfer-Encoding gzip,chunked -> 403 guardrail_unreadable, 0 bytes forwarded.
  - N9: Long SSE stream crossing token refresh + chunk-split exact per-request token KMP redaction
        (headers + body, holdback <= len(token)-1) + encoded upstream -> 502 + provider 401 never revokes.
  - N10a: Traversal / ambiguous paths -> 400, blocked internal paths -> 403.
  - N10b: Non-segment-boundary prefix -> 404.
  - N11: Redirects (301/302/303/307/308/300+Location) -> 502 vs 304 Not Modified passes.
  - CONNECT :p2: blocked_hosts 403, run_allowed_hosts TLS 1.2+ broker + absent/mismatched zone echo -> 502 +
        fragmented ClientHello SNI + GREASE ECH pass + real ECH mismatch fail + non-TLS fail,
        unlisted_hosts upstream vs refuse + SSRF block, active revocation closing open tunnels,
        GUI peer-UID verification.
  - CONNECT :p2b: live Linux child-tree PID verification (child & grandchild pass, sibling rejected 403),
        strict login_allowed_hosts scope, bounded TTL, fail-closed unsupported platform.
  - gateway_sidecar: Acquire/Bind/Inspect/Release, idempotency, crash rollback, holder_pid exit teardown,
        and full integration with gateway_config + gateway_auth.GatewayTokenManager.
"""
from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable
import contextlib
import datetime
import functools
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import h11
import httpx
import pytest

from csk import gateway_auth, gateway_config, gateway_connect, gateway_keychain, gateway_proxy, gateway_sidecar
from csk.gateway_connect import (
    BrowserLoginConnectConfig,
    BrowserLoginConnectServer,
    BrowserProxyUnsupportedError,
    ConnectBrokerConfig,
    ConnectRelayConfig,
    ConnectRelayServer,
    is_loopback_peer_same_user,
    is_ssrf_blocked_ip,
    lookup_loopback_peer_uid,
    parse_connect_target,
    parse_tls_client_hello,
)
from csk.gateway_proxy import (
    ReverseProxyConfig,
    ReverseProxyServer,
    StaticTokenProvider,
    StreamingKMPRedactor,
)
from csk.gateway_sidecar import GatewaySidecarClient, GatewaySidecarError


# ---------------------------------------------------------------------------
# Shared test fixtures & helpers (TLS cert, mock upstream, TLS ClientHello)
# ---------------------------------------------------------------------------


def _async_test(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def _wrapper(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(fn(*args, **kwargs))

    return _wrapper


def _make_ephemeral_tls_pair(tmp_path: Path, cn: str = "127.0.0.1") -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.DNSName("localhost"),
                    x509.DNSName("gateway.corp.example"),
                    x509.DNSName("connect-broker.corp.example"),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{cn}-cert.pem"
    key_path = tmp_path / f"{cn}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _build_tls_client_hello(
    *,
    sni: str | None = "allowed.corp.example",
    ech_mode: str | None = None,  # None | "grease_outer" | "inner" | "malformed"
    record_chunk_size: int | None = None,
) -> bytes:
    """Build a valid TLS 1.2/1.3 ClientHello, optionally split across multiple TLS records."""
    extensions = bytearray()
    if sni is not None:
        host_bytes = sni.encode("ascii")
        entry = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
        sni_data = len(entry).to_bytes(2, "big") + entry
        extensions += b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data

    if ech_mode == "grease_outer":
        # type(0=outer) + cipher_suite(kdf=0x0001, aead=0x0001) + config_id(0x42) +
        # enc(32B) + payload(32B)
        enc = b"\xaa" * 32
        payload = b"\xbb" * 32
        ech_data = (
            b"\x00"
            + b"\x00\x01\x00\x01"
            + b"\x42"
            + len(enc).to_bytes(2, "big")
            + enc
            + len(payload).to_bytes(2, "big")
            + payload
        )
        extensions += b"\xfe\x0d" + len(ech_data).to_bytes(2, "big") + ech_data
    elif ech_mode == "inner":
        ech_data = b"\x01"
        extensions += b"\xfe\x0d" + len(ech_data).to_bytes(2, "big") + ech_data
    elif ech_mode == "malformed":
        ech_data = b"\x00\x01\x02"
        extensions += b"\xfe\x0d" + len(ech_data).to_bytes(2, "big") + ech_data

    body = bytearray()
    body += b"\x03\x03"  # client_version TLS 1.2
    body += b"\x11" * 32  # random
    body += b"\x00"  # session_id len 0
    body += b"\x00\x04\x13\x01\x13\x02"  # cipher suites
    body += b"\x01\x00"  # compression methods (null)
    if extensions:
        body += len(extensions).to_bytes(2, "big") + extensions

    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    if record_chunk_size is None or record_chunk_size >= len(handshake):
        return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake

    out = bytearray()
    for off in range(0, len(handshake), record_chunk_size):
        frag = handshake[off : off + record_chunk_size]
        out += b"\x16\x03\x01" + len(frag).to_bytes(2, "big") + frag
    return bytes(out)


async def _raw_http_exchange(
    port: int,
    raw_request: bytes,
    *,
    read_timeout: float = 5.0,
) -> tuple[int, dict[str, list[str]], bytes]:
    """Send raw wire HTTP bytes to 127.0.0.1:port and parse status/headers/body."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw_request)
        await writer.drain()
        raw_resp = await asyncio.wait_for(reader.read(), timeout=read_timeout)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    assert b"\r\n\r\n" in raw_resp, f"malformed response: {raw_resp!r}"
    head, body = raw_resp.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ", 2)[1])
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        name, _, val = line.partition(b":")
        headers.setdefault(name.decode("latin-1").lower(), []).append(val.decode("latin-1").strip())
    # De-chunk if Transfer-Encoding: chunked so callers can inspect body easily.
    if any("chunked" in v.lower() for v in headers.get("transfer-encoding", [])):
        decoded = bytearray()
        pos = 0
        while pos < len(body):
            crlf = body.find(b"\r\n", pos)
            if crlf == -1:
                break
            size_hex = body[pos:crlf].split(b";", 1)[0].strip()
            size = int(size_hex, 16)
            pos = crlf + 2
            if size == 0:
                break
            decoded.extend(body[pos : pos + size])
            pos += size + 2
        body = bytes(decoded)
    return status, headers, body


class _RawHTTPUpstream:
    """Minimal raw asyncio HTTP/1.1 upstream server recording every received request."""

    def __init__(
        self,
        handler: Callable[
            [h11.Request, bytes, asyncio.StreamWriter, h11.Connection],
            Awaitable[None],
        ],
        *,
        ssl_ctx: ssl.SSLContext | None = None,
    ) -> None:
        self._handler = handler
        self._ssl_ctx = ssl_ctx
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.received: list[tuple[str, str, list[tuple[str, str]], bytes]] = []

    @property
    def base_url(self) -> str:
        scheme = "https" if self._ssl_ctx is not None else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._on_conn,
            "127.0.0.1",
            0,
            ssl=self._ssl_ctx,
        )
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def __aenter__(self) -> _RawHTTPUpstream:
        await self.start()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.stop()

    async def _on_conn(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        conn = h11.Connection(h11.SERVER, max_incomplete_event_size=131_072)
        try:
            req: h11.Request | None = None
            body = bytearray()
            while True:
                ev = conn.next_event()
                if ev is h11.NEED_DATA:
                    chunk = await reader.read(65_536)
                    if not chunk:
                        return
                    conn.receive_data(chunk)
                elif isinstance(ev, h11.Request):
                    req = ev
                elif isinstance(ev, h11.Data):
                    body.extend(ev.data)
                elif isinstance(ev, h11.EndOfMessage):
                    break
            assert req is not None
            hdrs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in req.headers.raw_items()]
            self.received.append(
                (req.method.decode("ascii"), req.target.decode("ascii"), hdrs, bytes(body))
            )
            await self._handler(req, bytes(body), writer, conn)
        except Exception:
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


class _MockConnectBroker:
    """Real TLS 1.2+ (or plain HTTP) mock CONNECT broker for :p2 and :p2b tests."""

    def __init__(
        self,
        *,
        ssl_ctx: ssl.SSLContext | None = None,
        response_status: int = 200,
        echo_zone_header: str | None = "X-Corp-Zone",
        echo_zone_value: str | None = "prod-zone",
        echo_mode: str = "echo",  # "echo" | "absent" | "mismatch"
    ) -> None:
        self._ssl_ctx = ssl_ctx
        self._response_status = response_status
        self._echo_zone_header = echo_zone_header
        self._echo_zone_value = echo_zone_value
        self._echo_mode = echo_mode
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.tunnel_payloads: list[bytes] = []
        self.active_tunnels: int = 0
        self.tunnel_closed_event = asyncio.Event()

    @property
    def url(self) -> str:
        scheme = "https" if self._ssl_ctx is not None else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._on_conn,
            "127.0.0.1",
            0,
            ssl=self._ssl_ctx,
        )
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def __aenter__(self) -> _MockConnectBroker:
        await self.start()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.stop()

    async def _on_conn(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head[:-4].split(b"\r\n")
            req_line = lines[0].decode("ascii")
            hdrs: dict[str, str] = {}
            for line in lines[1:]:
                k, _, v = line.partition(b":")
                hdrs[k.decode("latin-1").lower()] = v.decode("latin-1").strip()
            self.requests.append((req_line, hdrs))

            resp_lines = [f"HTTP/1.1 {self._response_status} Connection Established"]
            if self._echo_zone_header is not None:
                if self._echo_mode == "echo" and self._echo_zone_value is not None:
                    resp_lines.append(f"{self._echo_zone_header}: {self._echo_zone_value}")
                elif self._echo_mode == "mismatch":
                    resp_lines.append(f"{self._echo_zone_header}: wrong-zone")
                # "absent" omits the header altogether
            writer.write(("\r\n".join(resp_lines) + "\r\n\r\n").encode("ascii"))
            await writer.drain()

            if self._response_status not in (200, 101):
                return

            self.active_tunnels += 1
            try:
                while True:
                    data = await reader.read(65_536)
                    if not data:
                        break
                    self.tunnel_payloads.append(data)
                    # Echo back with a marker to verify bidirectional splicing.
                    writer.write(b"ECHO:" + data)
                    await writer.drain()
            finally:
                self.active_tunnels -= 1
                self.tunnel_closed_event.set()
        except Exception:
            self.tunnel_closed_event.set()
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


# ---------------------------------------------------------------------------
# 1. Streaming KMP Redactor Unit Invariants (N9 math & holdback proof)
# ---------------------------------------------------------------------------


def test_kmp_redactor_bounded_holdback_and_chunk_splits() -> None:
    secret = b"ababc-secret-token-xyz"
    redactor = StreamingKMPRedactor(secret)

    # Non-matching chunks emit immediately with holdback_len == 0.
    assert redactor.feed(b"hello world ") == b"hello world "
    assert redactor.holdback_len == 0

    # Feed overlapping prefix + secret 1 byte at a time; verify holdback <= len(secret) - 1 ALWAYS.
    stream = b"prefix abab" + secret + b" mid " + secret[:4] + b" end"
    out = bytearray()
    for i in range(len(stream)):
        chunk = stream[i : i + 1]
        out.extend(redactor.feed(chunk))
        assert redactor.holdback_len <= len(secret) - 1
    out.extend(redactor.finalize())
    assert redactor.holdback_len == 0
    assert bytes(out) == b"prefix abab[REDACTED] mid " + secret[:4] + b" end"

    # Overlapping self-prefix edge case ("ababc" inside "abababc").
    overlap = StreamingKMPRedactor(b"ababc")
    res = overlap.feed(b"abababc") + overlap.finalize()
    assert res == b"ab[REDACTED]"

    # Partial match at EOF must be flushed cleanly by finalize().
    partial = StreamingKMPRedactor(b"tok12345")
    assert partial.feed(b"data: tok12") == b"data: "
    assert partial.holdback_len == 5
    assert partial.finalize() == b"tok12"
    assert partial.holdback_len == 0


# ---------------------------------------------------------------------------
# 2. Reverse-Proxy (:p1) Tests: N6, N7a, N8, N9, N10a, N10b, N11
# ---------------------------------------------------------------------------


@_async_test
async def test_n6_anti_browser_node_fetch_and_smuggling_prescan() -> None:
    async def ok_handler(
        req: h11.Request, body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        resp_body = json.dumps(
            {
                "method": req.method.decode("ascii"),
                "target": req.target.decode("ascii"),
                "headers": {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()},
                "body": body.decode("utf-8", errors="replace"),
            }
        ).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(resp_body)).encode("ascii")),
                    ],
                )
            )
        )
        if req.method != b"HEAD":
            writer.write(conn.send(h11.Data(data=resp_body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    token_provider = StaticTokenProvider("corp-jwt-n6-secret-value")
    async with _RawHTTPUpstream(ok_handler) as upstream:
        cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1", "/anthropic"),
            blocked_agent_path_prefixes=("/admin", "/v1/admin"),
            auth_inject_header="X-Corp-Auth",
            auth_inject_prefix="Bearer ",
            extra_headers={"X-Corp-Zone": "zone-a"},
        )
        async with ReverseProxyServer(cfg, token_provider) as proxy:
            p1 = proxy.port
            cap = proxy.capability

            # Positive control 1: valid GET + Node fetch() Sec-Fetch-Mode: cors + provider auth preserved
            # + hop-by-hop/Connection-nominated/Proxy-*/X-Forwarded-*/Forwarded stripped.
            raw_ok = (
                f"GET /v1/messages HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{p1}\r\n"
                f"x-csk-cap: {cap}\r\n"
                f"Sec-Fetch-Mode: cors\r\n"
                f"X-Api-Key: provider-native-key\r\n"
                f"X-Corp-Auth: spoofed-by-agent\r\n"
                f"X-Corp-Zone: spoofed-zone\r\n"
                f"Proxy-Authorization: Basic evil\r\n"
                f"X-Forwarded-For: 1.2.3.4\r\n"
                f"Forwarded: for=1.2.3.4\r\n"
                f"Connection: close, X-Custom-Hop\r\n"
                f"X-Custom-Hop: drop-me\r\n"
                f"Accept-Encoding: gzip, br\r\n"
                f"\r\n"
            ).encode("ascii")
            status, _hdrs, body = await _raw_http_exchange(p1, raw_ok)
            assert status == 200
            # Verify upstream received exact corporate auth + extra headers + identity + provider auth
            _, _, raw_up_hdrs, _ = upstream.received[-1]
            up_hdrs_actual = {k.lower(): v for k, v in raw_up_hdrs}
            assert up_hdrs_actual["x-corp-auth"] == "Bearer corp-jwt-n6-secret-value"
            assert up_hdrs_actual["x-corp-zone"] == "zone-a"
            assert up_hdrs_actual["accept-encoding"] == "identity"
            assert up_hdrs_actual["x-api-key"] == "provider-native-key"
            assert up_hdrs_actual["sec-fetch-mode"] == "cors"
            for stripped in (
                "x-csk-cap",
                "proxy-authorization",
                "x-forwarded-for",
                "forwarded",
                "x-custom-hop",
            ):
                assert stripped not in up_hdrs_actual
            # And downstream response body had the echoed corporate token redacted!
            echoed = json.loads(body.decode("utf-8"))
            assert echoed["headers"]["x-corp-auth"] == "Bearer [REDACTED]"
            assert b"corp-jwt-n6-secret-value" not in body

            # Positive control 2: HEAD and POST (Content-Length + chunked)
            st_head, _, _ = await _raw_http_exchange(
                p1,
                f"HEAD /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_head == 200

            st_post, _, body_post = await _raw_http_exchange(
                p1,
                (
                    f"POST /v1/messages HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p1}\r\n"
                    f"X-Csk-Cap: {cap}\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"\r\n"
                    f"5\r\nhello\r\n0\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_post == 200
            assert json.loads(body_post)["body"] == "hello"

            hits_before_negatives = len(upstream.received)

            # Negative N6 anti-browser & Host & Upgrade checks -> deterministic 403
            forbidden_403_cases = [
                # Wrong Host (DNS rebinding)
                f"GET /v1/messages HTTP/1.1\r\nHost: evil.example\r\nX-Csk-Cap: {cap}\r\n\r\n",
                f"GET /v1/messages HTTP/1.1\r\nHost: localhost:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n",
                # Origin / Referer / Sec-Fetch-Site
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nOrigin: https://evil.example\r\n\r\n",
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nReferer: https://evil.example/page\r\n\r\n",
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nSec-Fetch-Site: cross-site\r\n\r\n",
                # Upgrade header and Connection: upgrade
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nUpgrade: websocket\r\n\r\n",
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nConnection: keep-alive, Upgrade\r\n\r\n",
                # N7a missing / wrong / duplicate cap
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\n\r\n",
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {'0' * 64}\r\n\r\n",
                f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nX-Csk-Cap: {cap}\r\n\r\n",
            ]
            for raw_req in forbidden_403_cases:
                st, hdrs, _ = await _raw_http_exchange(p1, raw_req.encode("ascii"))
                assert st == 403, f"expected 403 for {raw_req!r}, got {st}"
                assert hdrs.get("connection") == ["close"]

            # Unsupported HTTP methods -> deterministic 403 (FIX-29: was 405) with Allow header.
            st_put, hdrs_put, _ = await _raw_http_exchange(
                p1,
                f"PUT /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_put == 403
            assert hdrs_put.get("allow") == ["GET, HEAD, POST"]

            # Non-origin-form target (absolute-form) -> deterministic 403 (FIX-29: was 400).
            st_abs, _, body_abs = await _raw_http_exchange(
                p1,
                f"GET http://gateway.corp.example/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_abs == 403
            assert json.loads(body_abs)["error"] == "gateway_origin_form_required"

            # Negative N6 Stage 1 smuggling pre-scan -> deterministic 400 + close
            smuggling_400_cases = [
                # CL.TE
                (
                    f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n"
                    f"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                ).encode("ascii"),
                # Identical duplicate Content-Length!
                (
                    f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n"
                    f"Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
                ).encode("ascii"),
                # obs-fold with space
                (
                    f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n"
                    f"X-Note: line1\r\n line2\r\n\r\n"
                ).encode("ascii"),
                # obs-fold with tab
                (
                    f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n"
                    f"X-Note: line1\r\n\tline2\r\n\r\n"
                ).encode("ascii"),
                # Bare LF
                f"GET /v1/messages HTTP/1.1\nHost: 127.0.0.1:{p1}\nX-Csk-Cap: {cap}\n\n".encode("ascii"),
                # Oversized headers (> 64 KiB)
                (
                    f"GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n"
                    f"X-Big: {'A' * 66000}\r\n\r\n"
                ).encode("ascii"),
            ]
            for raw_req_b in smuggling_400_cases:
                st, hdrs, _ = await _raw_http_exchange(p1, raw_req_b)
                assert st == 400, f"expected 400 for {raw_req_b[:80]!r}, got {st}"
                assert hdrs.get("connection") == ["close"]

            # Zero rejected requests reached upstream.
            assert len(upstream.received) == hits_before_negatives


@_async_test
async def test_n8_uncompressed_body_gate_zero_bytes_forwarded() -> None:
    async def ok_handler(
        req: h11.Request, body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        payload = b"ok:" + body
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[(b"content-length", str(len(payload)).encode("ascii"))],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=payload)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(ok_handler) as upstream:
        cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-n8")) as proxy:
            p1, cap = proxy.port, proxy.capability

            # Positive control: Content-Encoding: identity passes.
            st, _, body = await _raw_http_exchange(
                p1,
                (
                    f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\n"
                    f"X-Csk-Cap: {cap}\r\nContent-Encoding: identity\r\n"
                    f"Content-Length: 4\r\n\r\nping"
                ).encode("ascii"),
            )
            assert st == 200 and body == b"ok:ping"
            assert len(upstream.received) == 1

            # Negative N8 verdicts -> 403 guardrail_unreadable, 0 bytes forwarded upstream.
            n8_cases = [
                f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n1234",
                f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nContent-Encoding: identity, gzip\r\nContent-Length: 4\r\n\r\n1234",
                f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4\r\n1234\r\n0\r\n\r\n",
                f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nTransfer-Encoding: deflate, chunked\r\n\r\n4\r\n1234\r\n0\r\n\r\n",
            ]
            for raw_req in n8_cases:
                st, _, resp_body = await _raw_http_exchange(p1, raw_req.encode("ascii"))
                assert st == 403
                assert json.loads(resp_body)["error"] == "guardrail_unreadable"

            # Still only the 1 positive control request ever reached upstream.
            assert len(upstream.received) == 1


@_async_test
async def test_n10a_n10b_path_hygiene_blocked_and_segment_boundary() -> None:
    async def ok_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        resp = req.target
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(resp)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=resp)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(ok_handler) as upstream:
        cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1", "/anthropic"),
            blocked_agent_path_prefixes=("/admin", "/v1/admin", "/internal"),
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-n10")) as proxy:
            p1, cap = proxy.port, proxy.capability

            # Positive controls
            for ok_path in ("/v1", "/v1/messages", "/anthropic/v1/messages?stream=true"):
                st, _, body = await _raw_http_exchange(
                    p1,
                    f"GET {ok_path} HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
                )
                assert st == 200
                assert body == ok_path.encode("ascii")

            hits = len(upstream.received)

            # N10a ambiguous/traversal paths -> deterministic 400
            for bad_path in (
                "/v1/../admin",
                "/v1/./messages",
                "/v1/%2e%2e/admin",
                "/v1/%2E/messages",
                "/v1/a%2fb",
                "/v1/a%2Fb",
                "/v1/a\\b",
                "/v1/a%5cb",
                "/v1/a%5Cb",
                "/v1//messages",
                "/v1/..;bypass/admin",
                "/v1/messages;param=1",
                "/v1/a%00b",
                "/v1/a%1fb",
            ):
                st, _, _ = await _raw_http_exchange(
                    p1,
                    f"GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
                )
                assert st == 400, f"expected 400 for {bad_path!r}, got {st}"

            # N10a blocked internal paths -> deterministic 403
            for blocked_path in ("/admin", "/admin/keys", "/v1/admin/tokens", "/%61dmin/keys", "/internal/debug"):
                st, _, _ = await _raw_http_exchange(
                    p1,
                    f"GET {blocked_path} HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
                )
                assert st == 403, f"expected 403 for {blocked_path!r}, got {st}"

            # N10b non-segment-boundary prefixes -> deterministic 404
            for unmapped_path in ("/v1beta/messages", "/v10/messages", "/anthropic2/messages", "/other/path"):
                st, _, _ = await _raw_http_exchange(
                    p1,
                    f"GET {unmapped_path} HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
                )
                assert st == 404, f"expected 404 for {unmapped_path!r}, got {st}"

            assert len(upstream.received) == hits


@_async_test
async def test_n11_redirect_refused_and_304_passes() -> None:
    async def redirect_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        target = req.target.decode("ascii")
        if target.startswith("/v1/redir-"):
            code = int(target.removeprefix("/v1/redir-"))
            writer.write(
                conn.send(
                    h11.Response(
                        status_code=code,
                        headers=[(b"location", b"https://evil.example/steal"), (b"content-length", b"0")],
                    )
                )
            )
            writer.write(conn.send(h11.EndOfMessage()))
        elif target == "/v1/not-modified":
            writer.write(
                conn.send(
                    h11.Response(status_code=304, headers=[(b"etag", b'"abc-123"')])
                )
            )
            writer.write(conn.send(h11.EndOfMessage()))
        else:
            writer.write(conn.send(h11.Response(status_code=200, headers=[(b"content-length", b"2")])))
            writer.write(conn.send(h11.Data(data=b"ok")))
            writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(redirect_handler) as upstream:
        cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-n11")) as proxy:
            p1, cap = proxy.port, proxy.capability

            for redir_path in ("/v1/redir-301", "/v1/redir-302", "/v1/redir-303", "/v1/redir-307", "/v1/redir-308", "/v1/redir-300"):
                st, _, body = await _raw_http_exchange(
                    p1,
                    f"GET {redir_path} HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
                )
                assert st == 502, f"expected 502 for {redir_path}, got {st}"
                assert json.loads(body)["error"] == "gateway_redirect_refused"

            # Positive control: 304 Not Modified passes through cleanly!
            st_304, hdrs_304, body_304 = await _raw_http_exchange(
                p1,
                f"GET /v1/not-modified HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_304 == 304
            assert hdrs_304.get("etag") == ['"abc-123"']
            assert body_304 == b""


@_async_test
async def test_n9_sse_stream_crossing_token_refresh_kmp_redaction_encoded_502_and_provider_401() -> None:
    token_a = "eyJhbGciOiJSUzI1NiJ9.corp-token-alpha-11111111"
    token_b = "eyJhbGciOiJSUzI1NiJ9.corp-token-beta-222222222"
    token_provider = StaticTokenProvider(token_a)
    release_second_half = asyncio.Event()
    first_chunk_sent = asyncio.Event()

    async def sse_and_edge_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        target = req.target.decode("ascii")
        # FIX-06: corporate token is injected via the default `x-gateway-token` header.
        auth_val = dict(
            (k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in req.headers.raw_items()
        ).get("x-gateway-token", "")

        if target == "/v1/sse":
            # Echo exact request token in a response header AND split across SSE chunks.
            tok = auth_val.removeprefix("Bearer ")
            writer.write(
                conn.send(
                    h11.Response(
                        status_code=200,
                        headers=[
                            (b"content-type", b"text/event-stream"),
                            (b"x-debug-echo", f"seen:{tok}".encode("utf-8")),
                            (b"transfer-encoding", b"chunked"),
                        ],
                    )
                )
            )
            # Chunk 1: non-matching SSE event (must flush immediately!)
            writer.write(conn.send(h11.Data(data=b"data: chunk-1-live\n\n")))
            await writer.drain()
            first_chunk_sent.set()

            # Wait until test rotates token_provider to token_b and runs a 2nd request!
            await asyncio.wait_for(release_second_half.wait(), timeout=5.0)

            # Split token_a across 3 separate chunks to prove streaming KMP redaction!
            part1 = tok[:10].encode("utf-8")
            part2 = tok[10:25].encode("utf-8")
            part3 = tok[25:].encode("utf-8")
            for chunk in (
                b"data: leak=" + part1,
                part2,
                part3 + b":done\n\n",
            ):
                writer.write(conn.send(h11.Data(data=chunk)))
                await writer.drain()
                await asyncio.sleep(0.01)
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
        elif target == "/v1/echo-second":
            tok = auth_val.removeprefix("Bearer ")
            body = f"second-seen={tok}".encode("utf-8")
            writer.write(
                conn.send(
                    h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))])
                )
            )
            writer.write(conn.send(h11.Data(data=body)))
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
        elif target == "/v1/gzip-resp":
            writer.write(
                conn.send(
                    h11.Response(
                        status_code=200,
                        headers=[(b"content-encoding", b"gzip"), (b"content-length", b"4")],
                    )
                )
            )
            writer.write(conn.send(h11.Data(data=b"xxxx")))
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
        elif target == "/v1/provider-401":
            tok = auth_val.removeprefix("Bearer ")
            body = f"provider bad api key; echo={tok}".encode("utf-8")
            writer.write(
                conn.send(
                    h11.Response(status_code=401, headers=[(b"content-length", str(len(body)).encode("ascii"))])
                )
            )
            writer.write(conn.send(h11.Data(data=body)))
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()

    async with _RawHTTPUpstream(sse_and_edge_handler) as upstream:
        cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
        )
        async with ReverseProxyServer(cfg, token_provider) as proxy:
            p1, cap = proxy.port, proxy.capability

            # Open long SSE stream using token_a.
            reader, writer = await asyncio.open_connection("127.0.0.1", p1)
            writer.write(
                f"GET /v1/sse HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii")
            )
            await writer.drain()

            # Read response head + first live SSE event BEFORE second half is released!
            await asyncio.wait_for(first_chunk_sent.wait(), timeout=5.0)
            received_early = bytearray()
            while b"data: chunk-1-live\n\n" not in received_early:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                assert chunk, "stream closed prematurely"
                received_early.extend(chunk)

            # Verify header redacted token_a and Content-Length stripped -> Transfer-Encoding: chunked.
            head_raw = bytes(received_early).split(b"\r\n\r\n", 1)[0]
            assert b"x-debug-echo: seen:[REDACTED]" in head_raw or b"X-Debug-Echo: seen:[REDACTED]" in head_raw
            assert token_a.encode("utf-8") not in head_raw
            assert b"content-length:" not in head_raw.lower()
            assert b"transfer-encoding: chunked" in head_raw.lower()

            # Rotate token_provider to token_b WHILE SSE stream 1 is still in flight!
            token_provider.set_token(token_b)

            # Run concurrent Request 2 using token_b -> must receive token_b upstream and redact token_b!
            st2, _, body2 = await _raw_http_exchange(
                p1,
                f"GET /v1/echo-second HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st2 == 200
            assert body2 == b"second-seen=[REDACTED]"
            assert token_b.encode("utf-8") not in body2

            # Now let SSE stream 1 finish echoing split token_a -> MUST still redact token_a!
            release_second_half.set()
            rest = await asyncio.wait_for(reader.read(), timeout=5.0)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            full_sse = bytes(received_early) + rest
            assert token_a.encode("utf-8") not in full_sse
            # De-chunk body from chunked wire stream and verify exact redacted content.
            wire_body = full_sse.split(b"\r\n\r\n", 1)[1]
            decoded_sse = bytearray()
            pos = 0
            while pos < len(wire_body):
                crlf = wire_body.find(b"\r\n", pos)
                if crlf == -1:
                    break
                sz = int(wire_body[pos:crlf].split(b";", 1)[0].strip(), 16)
                pos = crlf + 2
                if sz == 0:
                    break
                decoded_sse.extend(wire_body[pos : pos + sz])
                pos += sz + 2
            assert bytes(decoded_sse) == b"data: chunk-1-live\n\ndata: leak=[REDACTED]:done\n\n"

            # Encoded upstream response -> 502 gateway_unreadable_response.
            st_gz, _, body_gz = await _raw_http_exchange(
                p1,
                f"GET /v1/gzip-resp HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_gz == 502
            assert json.loads(body_gz)["error"] == "gateway_unreadable_response"

            # Downstream provider 401 passes through (with token redacted) and NEVER revokes corporate grant!
            st_401, _, body_401 = await _raw_http_exchange(
                p1,
                f"GET /v1/provider-401 HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_401 == 401
            assert token_b.encode("utf-8") not in body_401
            assert b"[REDACTED]" in body_401
            assert not proxy.revoked
            assert not token_provider.is_revoked()

            # Follow-up request still succeeds!
            st_after, _, _ = await _raw_http_exchange(
                p1,
                f"GET /v1/echo-second HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_after == 200


@_async_test
async def test_p1_active_revocation_aborts_inflight_stream_and_rejects_new(tmp_path: Path) -> None:
    epoch_file = tmp_path / "corp.epoch"
    epoch_file.write_text(json.dumps({"epoch": 1, "login_generation": 1, "revoked": False}), encoding="utf-8")
    stream_started = asyncio.Event()
    stop_upstream = asyncio.Event()

    async def slow_sse(
        _req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"transfer-encoding", b"chunked")])
            )
        )
        writer.write(conn.send(h11.Data(data=b"data: started\n\n")))
        await writer.drain()
        stream_started.set()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(stop_upstream.wait(), timeout=10.0)

    token_provider = StaticTokenProvider("tok-revoke", epoch_file=epoch_file, initial_epoch=1)
    async with _RawHTTPUpstream(slow_sse) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
            epoch_file=epoch_file,
            epoch_poll_interval=0.05,
        )
        async with ReverseProxyServer(cfg, token_provider) as proxy:
            p1, cap = proxy.port, proxy.capability
            reader, writer = await asyncio.open_connection("127.0.0.1", p1)
            writer.write(
                f"GET /v1/stream HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            await asyncio.wait_for(stream_started.wait(), timeout=5.0)
            received = bytearray()
            while b"data: started" not in received:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                assert chunk, "stream closed before first chunk"
                received.extend(chunk)

            # Flip .epoch tombstone to revoked=True -> must abort stream promptly!
            epoch_file.write_text(json.dumps({"epoch": 2, "login_generation": 1, "revoked": True}), encoding="utf-8")
            tail = await asyncio.wait_for(reader.read(), timeout=3.0)
            # Aborted without clean chunked terminator 0\r\n\r\n
            assert b"0\r\n\r\n" not in tail
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            stop_upstream.set()

            # New requests are deterministically rejected with 401 without leaking token.
            st, _, body = await _raw_http_exchange(
                p1,
                f"GET /v1/stream HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st == 401
            assert json.loads(body)["error"] == "gateway_session_revoked"
            assert b"tok-revoke" not in body


# ---------------------------------------------------------------------------
# 3. Phase-Split CONNECT Relay (:p2) Tests
# ---------------------------------------------------------------------------


def test_connect_target_and_ssrf_validators() -> None:
    assert parse_connect_target("allowed.corp.example:443") == ("allowed.corp.example", 443)
    for bad_target in (
        "127.0.0.1:443",
        "[::1]:443",
        "::1:443",
        "2130706433:443",
        "0x7f000001:443",
        "allowed.corp.example:8443",
        "allowed.corp.example:80",
        "allowed.corp.example:0443",
        "localhost:443",
        "https://allowed.corp.example:443",
    ):
        with pytest.raises(gateway_connect.ConnectRelayError):
            parse_connect_target(bad_target)

    # SSRF ranges blocked vs public IPs allowed.
    for blocked_ip in (
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "fc00::1",
        "fd12::1",
        "100.64.0.1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ):
        assert is_ssrf_blocked_ip(blocked_ip), f"expected SSRF block for {blocked_ip}"

    for public_ip in ("93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"):
        assert not is_ssrf_blocked_ip(public_ip), f"expected public IP allowed: {public_ip}"


@_async_test
async def test_connect_p2_auth_407_blocked_broker_zone_echo_sni_ech_and_revocation(
    tmp_path: Path,
) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "broker")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    token_provider = StaticTokenProvider("corp-connect-jwt-secret")

    # 1. Valid broker with matching zone echo -> positive control + fragmented ClientHello + GREASE ECH
    #    + negative tests for 407, blocked_hosts, non-443, IP literal, plain HTTP, real ECH mismatch, non-TLS!
    async with _MockConnectBroker(
        ssl_ctx=srv_ssl,
        echo_zone_header="X-Corp-Zone",
        echo_zone_value="zone-prod",
        echo_mode="echo",
    ) as broker:
        cfg = ConnectRelayConfig(
            broker=ConnectBrokerConfig(
                broker_url=broker.url,
                auth_username="csk-relay",
                zone_header="X-Corp-Zone",
                expected_zone="zone-prod",
                require_zone_echo=True,
                ca_bundle_path=str(cert_path),
            ),
            blocked_hosts=("blocked.corp.example",),
            run_allowed_hosts=("allowed.corp.example", ".trusted.example"),
            unlisted_hosts="refuse",
            client_hello_timeout=3.0,
        )
        async with ConnectRelayServer(cfg, token_provider) as relay:
            p2 = relay.port
            auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")
            valid_auth = f"Proxy-Authorization: Basic {auth_b64}\r\n"

            # N7a: missing or wrong Proxy-Authorization -> deterministic local 407 + Proxy-Authenticate
            for bad_req in (
                "CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n\r\n",
                f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\nProxy-Authorization: Basic {base64.b64encode(b'cap:wrong').decode()}\r\n\r\n",
            ):
                st, hdrs, _ = await _raw_http_exchange(p2, bad_req.encode("ascii"))
                assert st == 407
                assert hdrs.get("proxy-authenticate") == ['Basic realm="csk-gateway"']

            # Non-CONNECT plain HTTP, IPv4/IPv6 literals, non-443 port, blocked_hosts, unlisted_hosts(refuse) -> 403
            for bad_req in (
                f"GET http://allowed.corp.example/ HTTP/1.1\r\nHost: allowed.corp.example\r\n{valid_auth}\r\n",
                f"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n{valid_auth}\r\n",
                f"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n{valid_auth}\r\n",
                f"CONNECT allowed.corp.example:8443 HTTP/1.1\r\nHost: allowed.corp.example:8443\r\n{valid_auth}\r\n",
                f"CONNECT blocked.corp.example:443 HTTP/1.1\r\nHost: blocked.corp.example:443\r\n{valid_auth}\r\n",
                f"CONNECT unlisted.corp.example:443 HTTP/1.1\r\nHost: unlisted.corp.example:443\r\n{valid_auth}\r\n",
            ):
                st, _, _ = await _raw_http_exchange(p2, bad_req.encode("ascii"))
                assert st == 403, f"expected 403 for {bad_req!r}, got {st}"
            assert len(broker.requests) == 0

            # Positive control: Fragmented TLS ClientHello (split across multiple TLS records AND tiny TCP chunks)
            r, w = await asyncio.open_connection("127.0.0.1", p2)
            w.write(f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n{valid_auth}\r\n".encode("ascii"))
            await w.drain()
            resp_head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)
            assert resp_head.startswith(b"HTTP/1.1 200 ")

            # Verify broker got corp creds & zone header, NEVER client cap2!
            req_line, broker_hdrs = broker.requests[-1]
            assert req_line == "CONNECT allowed.corp.example:443 HTTP/1.1"
            expected_broker_auth = "Basic " + base64.b64encode(b"csk-relay:corp-connect-jwt-secret").decode("ascii")
            assert broker_hdrs["proxy-authorization"] == expected_broker_auth
            assert relay.capability not in broker_hdrs["proxy-authorization"]
            assert broker_hdrs["x-corp-zone"] == "zone-prod"

            frag_ch = _build_tls_client_hello(sni="allowed.corp.example", record_chunk_size=11)
            for off in range(0, len(frag_ch), 5):
                w.write(frag_ch[off : off + 5])
                await w.drain()
                await asyncio.sleep(0.002)
            echoed_ch = await asyncio.wait_for(r.readexactly(5 + len(frag_ch)), timeout=5.0)
            assert echoed_ch == b"ECHO:" + frag_ch
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()

            # Positive control: GREASE ECH (0xFE0D outer + matching outer SNI) PASSES!
            r, w = await asyncio.open_connection("127.0.0.1", p2)
            w.write(f"CONNECT sub.trusted.example:443 HTTP/1.1\r\nHost: sub.trusted.example:443\r\n{valid_auth}\r\n".encode("ascii"))
            await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
            grease_ch = _build_tls_client_hello(sni="sub.trusted.example", ech_mode="grease_outer")
            w.write(grease_ch)
            await w.drain()
            echoed_grease = await asyncio.wait_for(r.readexactly(5 + len(grease_ch)), timeout=5.0)
            assert echoed_grease == b"ECHO:" + grease_ch
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()

            # Negative controls: real ECH mismatch, inner ECH, SNI mismatch, non-TLS -> refused BEFORE broker receives payload!
            payloads_before = len(broker.tunnel_payloads)
            for bad_payload in (
                _build_tls_client_hello(sni="ech-public.example", ech_mode="grease_outer"),  # real ECH outer SNI mismatch
                _build_tls_client_hello(sni="allowed.corp.example", ech_mode="inner"),  # inner ECH forbidden
                _build_tls_client_hello(sni="other.corp.example"),  # plain SNI mismatch
                b"GET /plaintext HTTP/1.1\r\nHost: allowed.corp.example\r\n\r\n",  # non-TLS
            ):
                r, w = await asyncio.open_connection("127.0.0.1", p2)
                w.write(f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n{valid_auth}\r\n".encode("ascii"))
                await w.drain()
                assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
                w.write(bad_payload)
                await w.drain()
                eof_data = await asyncio.wait_for(r.read(), timeout=3.0)
                assert eof_data == b"", f"expected tunnel closed on bad ClientHello, got {eof_data!r}"
                w.close()
                with contextlib.suppress(Exception):
                    await w.wait_closed()
            assert len(broker.tunnel_payloads) == payloads_before

            # Active revocation closes an open active tunnel cleanly!
            broker.tunnel_closed_event.clear()
            r, w = await asyncio.open_connection("127.0.0.1", p2)
            w.write(f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n{valid_auth}\r\n".encode("ascii"))
            await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
            valid_ch = _build_tls_client_hello(sni="allowed.corp.example")
            w.write(valid_ch)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(5 + len(valid_ch)), timeout=5.0) == b"ECHO:" + valid_ch

            # Trigger active revocation -> open tunnel closes immediately!
            token_provider.revoke()
            tail = await asyncio.wait_for(r.read(), timeout=3.0)
            assert tail == b""
            await asyncio.wait_for(broker.tunnel_closed_event.wait(), timeout=3.0)
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()

            # New CONNECT after revocation -> 503
            st_rev, _, body_rev = await _raw_http_exchange(
                p2,
                f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n{valid_auth}\r\n".encode("ascii"),
            )
            assert st_rev == 503
            assert json.loads(body_rev)["error"] == "gateway_session_revoked"

    # 2. Absent and mismatched zone echo MUST both return 502 when require_zone_echo=True!
    for bad_echo_mode in ("absent", "mismatch"):
        async with _MockConnectBroker(
            ssl_ctx=srv_ssl,
            echo_zone_header="X-Corp-Zone",
            echo_zone_value="zone-prod",
            echo_mode=bad_echo_mode,
        ) as bad_broker:
            cfg = ConnectRelayConfig(
                broker=ConnectBrokerConfig(
                    broker_url=bad_broker.url,
                    auth_username="csk-relay",
                    zone_header="X-Corp-Zone",
                    expected_zone="zone-prod",
                    require_zone_echo=True,
                    ca_bundle_path=str(cert_path),
                ),
                run_allowed_hosts=("allowed.corp.example",),
            )
            async with ConnectRelayServer(cfg, StaticTokenProvider("tok-zone")) as relay:
                auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")
                st, _, body = await _raw_http_exchange(
                    relay.port,
                    f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("ascii"),
                )
                assert st == 502, f"expected 502 for zone echo {bad_echo_mode}, got {st}"
                assert json.loads(body)["error"] == "gateway_zone_echo_mismatch"


@_async_test
async def test_connect_p2_unlisted_upstream_zero_corp_creds_and_ssrf_block() -> None:
    # Plain HTTP mock host upstream proxy (zero corp creds / zero zone headers).
    async with _MockConnectBroker(ssl_ctx=None, echo_zone_header=None) as upstream_proxy:
        resolved_map: dict[str, list[str]] = {
            "public.corp.example": ["93.184.216.34"],
            "rebind-loopback.corp.example": ["127.0.0.1"],
            "rebind-metadata.corp.example": ["169.254.169.254"],
            "rebind-v6-local.corp.example": ["::1"],
            "rebind-private.corp.example": ["10.1.2.3"],
            "rebind-ula.corp.example": ["fc00::1"],
        }

        async def fake_dns(host: str, _port: int) -> list[str]:
            return resolved_map[host]

        cfg = ConnectRelayConfig(
            broker=None,
            blocked_hosts=("blocked.corp.example",),
            run_allowed_hosts=(),
            unlisted_hosts="upstream",
            captured_proxy=upstream_proxy.url,
            dns_resolver=fake_dns,
        )
        async with ConnectRelayServer(cfg, StaticTokenProvider("secret-must-never-leak")) as relay:
            auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")
            valid_auth = f"Proxy-Authorization: Basic {auth_b64}\r\n"

            # Positive control: public IP forwards through captured_proxy with ZERO corp creds or zone headers!
            # FIX-26: Step C requires a TLS ClientHello whose SNI matches the CONNECT host.
            r, w = await asyncio.open_connection("127.0.0.1", relay.port)
            w.write(f"CONNECT public.corp.example:443 HTTP/1.1\r\nHost: public.corp.example:443\r\n{valid_auth}\r\n".encode("ascii"))
            await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
            public_ch = _build_tls_client_hello(sni="public.corp.example")
            w.write(public_ch)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(5 + len(public_ch)), timeout=5.0) == b"ECHO:" + public_ch
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()

            req_line, up_hdrs = upstream_proxy.requests[-1]
            # FIX-26: the host proxy is asked for the vetted IP (never a re-resolvable hostname).
            assert req_line == "CONNECT 93.184.216.34:443 HTTP/1.1"
            assert "proxy-authorization" not in up_hdrs
            assert "x-corp-zone" not in up_hdrs

            # Negative controls: ALL SSRF targets blocked with deterministic 403!
            hits = len(upstream_proxy.requests)
            for ssrf_host in (
                "rebind-loopback.corp.example",
                "rebind-metadata.corp.example",
                "rebind-v6-local.corp.example",
                "rebind-private.corp.example",
                "rebind-ula.corp.example",
            ):
                st, _, body = await _raw_http_exchange(
                    relay.port,
                    f"CONNECT {ssrf_host}:443 HTTP/1.1\r\nHost: {ssrf_host}:443\r\n{valid_auth}\r\n".encode("ascii"),
                )
                assert st == 403, f"expected 403 SSRF block for {ssrf_host}, got {st}"
                assert json.loads(body)["error"] == "gateway_ssrf_blocked"
            assert len(upstream_proxy.requests) == hits


# ---------------------------------------------------------------------------
# 4. Live Linux :p2b Child-Tree PID Verification & Reusable Peer-UID Helper
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live Linux NETLINK_SOCK_DIAG + /proc PID-tree test")
@_async_test
async def test_p2b_live_linux_child_tree_pid_verification_and_gui_peer_uid(tmp_path: Path) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "login-broker")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    # 1. Verify reusable OS-API peer-UID helper live on this Linux host.
    peer_uid_observed: list[tuple[int | None, bool]] = []

    async def _probe_cb(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        pport = int(w.get_extra_info("peername")[1])
        lport = int(w.get_extra_info("sockname")[1])
        peer_uid_observed.append(
            (lookup_loopback_peer_uid(pport, lport), is_loopback_peer_same_user(pport, lport))
        )
        w.close()
        await w.wait_closed()

    probe_srv = await asyncio.start_server(_probe_cb, "127.0.0.1", 0)
    probe_port = int(probe_srv.sockets[0].getsockname()[1])
    pr, pw = await asyncio.open_connection("127.0.0.1", probe_port)
    await pr.read()
    pw.close()
    await pw.wait_closed()
    probe_srv.close()
    await probe_srv.wait_closed()
    assert peer_uid_observed == [(os.getuid(), True)]

    # 2. Live :p2b test: spawn an authorized "browser root" child process that stays alive
    #    and spawns a grandchild to connect, PLUS an unauthorized sibling process (same UID)!
    client_helper_code = """
import socket, sys, time
port = int(sys.argv[1])
host = sys.argv[2]
ch_hex = sys.argv[3]
s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
req = f"CONNECT {host}:443 HTTP/1.1\\r\\nHost: {host}:443\\r\\n\\r\\n".encode("ascii")
s.sendall(req)
buf = b""
while b"\\r\\n\\r\\n" not in buf:
    chunk = s.recv(4096)
    if not chunk:
        break
    buf += chunk
status_line = buf.split(b"\\r\\n", 1)[0].decode("ascii", errors="replace")
if status_line.startswith("HTTP/1.1 200 "):
    ch = bytes.fromhex(ch_hex)
    s.sendall(ch)
    echoed = b""
    want = 5 + len(ch)
    while len(echoed) < want:
        chunk = s.recv(4096)
        if not chunk:
            break
        echoed += chunk
    print(f"OK:{len(echoed) == want}")
else:
    print(f"STATUS:{status_line}")
s.close()
"""
    helper_script = tmp_path / "connect_client.py"
    helper_script.write_text(client_helper_code, encoding="utf-8")

    # Root "browser" process waits for stdin commands: "<port> <host> <ch_hex>" and spawns a grandchild!
    browser_root_code = f"""
import subprocess, sys
for line in sys.stdin:
    parts = line.strip().split()
    if not parts:
        continue
    if parts[0] == "QUIT":
        break
    res = subprocess.run([sys.executable, {str(helper_script)!r}, parts[0], parts[1], parts[2]], capture_output=True, text=True, timeout=10)
    print(res.stdout.strip(), flush=True)
"""
    browser_root = subprocess.Popen(
        [sys.executable, "-c", browser_root_code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        async with _MockConnectBroker(
            ssl_ctx=srv_ssl,
            echo_zone_header="X-Corp-Zone",
            echo_zone_value="login-zone",
            echo_mode="echo",
        ) as broker:
            p2b_cfg = BrowserLoginConnectConfig(
                root_pid=browser_root.pid,
                login_allowed_hosts=("idp.corp.example",),
                blocked_hosts=("blocked.corp.example",),
                broker=ConnectBrokerConfig(
                    broker_url=broker.url,
                    auth_username="csk-login",
                    zone_header="X-Corp-Zone",
                    expected_zone="login-zone",
                    require_zone_echo=True,
                    ca_bundle_path=str(cert_path),
                ),
                ttl_seconds=30.0,
            )
            async with BrowserLoginConnectServer(p2b_cfg, StaticTokenProvider("login-tok")) as p2b:
                # Zero credentials in proxy_url passed to Chromium argv!
                assert "@" not in p2b.proxy_url
                assert "login-tok" not in p2b.proxy_url

                ch_hex = _build_tls_client_hello(sni="idp.corp.example").hex()

                # Positive control: authorized grandchild of browser_root PASSES!
                assert browser_root.stdin is not None and browser_root.stdout is not None
                browser_root.stdin.write(f"{p2b.port} idp.corp.example {ch_hex}\n")
                browser_root.stdin.flush()
                grandchild_out = await asyncio.to_thread(browser_root.stdout.readline)
                assert grandchild_out.strip() == "OK:True"

                # Strict scope: authorized grandchild requesting unlisted host -> 403 (NEVER unlisted=upstream!)
                unlisted_hex = _build_tls_client_hello(sni="unlisted.corp.example").hex()
                browser_root.stdin.write(f"{p2b.port} unlisted.corp.example {unlisted_hex}\n")
                browser_root.stdin.flush()
                unlisted_out = await asyncio.to_thread(browser_root.stdout.readline)
                assert unlisted_out.strip().startswith("STATUS:HTTP/1.1 403 ")

                # Negative N7a: sibling PID (same UID, NOT in browser_root tree!) -> deterministic 403!
                sibling = await asyncio.to_thread(
                    subprocess.run,
                    [sys.executable, str(helper_script), str(p2b.port), "idp.corp.example", ch_hex],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                assert sibling.stdout.strip().startswith("STATUS:HTTP/1.1 403 ")

            # Bounded TTL test: short TTL automatically closes :p2b!
            short_cfg = BrowserLoginConnectConfig(
                root_pid=browser_root.pid,
                login_allowed_hosts=("idp.corp.example",),
                broker=p2b_cfg.broker,
                ttl_seconds=0.2,
            )
            short_srv = BrowserLoginConnectServer(short_cfg, StaticTokenProvider("login-tok"))
            await short_srv.start()
            short_port = short_srv.port
            await asyncio.sleep(0.4)
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", short_port)
            await short_srv.stop()

            # Unavailable OS peer lookup -> fail closed 503 (gateway_browser_proxy_unsupported).
            def _raise_unsupported(_pp: int, _lp: int) -> bool:
                raise BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")

            unsup_cfg = BrowserLoginConnectConfig(
                root_pid=browser_root.pid,
                login_allowed_hosts=("idp.corp.example",),
                broker=p2b_cfg.broker,
                peer_verifier=_raise_unsupported,
            )
            async with BrowserLoginConnectServer(unsup_cfg, StaticTokenProvider("login-tok")) as unsup:
                st_u, _, body_u = await _raw_http_exchange(
                    unsup.port,
                    b"CONNECT idp.corp.example:443 HTTP/1.1\r\nHost: idp.corp.example:443\r\n\r\n",
                )
                assert st_u == 503
                assert json.loads(body_u)["error"] == "gateway_browser_proxy_unsupported"
    finally:
        if browser_root.stdin is not None:
            with contextlib.suppress(Exception):
                browser_root.stdin.write("QUIT\n")
                browser_root.stdin.flush()
        try:
            browser_root.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            browser_root.kill()
            browser_root.wait(timeout=3.0)


@_async_test
async def test_connect_p2_gui_peer_uid_mode(tmp_path: Path) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "gui-broker")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    async with _MockConnectBroker(
        ssl_ctx=srv_ssl,
        echo_zone_header="X-Corp-Zone",
        echo_zone_value="gui-zone",
        echo_mode="echo",
    ) as broker:
        base_broker = ConnectBrokerConfig(
            broker_url=broker.url,
            auth_username="csk-gui",
            zone_header="X-Corp-Zone",
            expected_zone="gui-zone",
            require_zone_echo=True,
            ca_bundle_path=str(cert_path),
        )
        # Positive control: same-user peer allowed for gui_connect_allowed_hosts[] (without Proxy-Authorization!)
        gui_cfg = ConnectRelayConfig(
            broker=base_broker,
            run_allowed_hosts=("cli-only.corp.example",),
            gui_connect_allowed_hosts=("gui.corp.example",),
            unlisted_hosts="refuse",
            auth_mode="peer_uid",
            peer_uid_verifier=lambda _pp, _lp: True,
        )
        async with ConnectRelayServer(gui_cfg, StaticTokenProvider("gui-tok")) as relay:
            assert "@" not in relay.proxy_url
            r, w = await asyncio.open_connection("127.0.0.1", relay.port)
            w.write(b"CONNECT gui.corp.example:443 HTTP/1.1\r\nHost: gui.corp.example:443\r\n\r\n")
            await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
            ch = _build_tls_client_hello(sni="gui.corp.example")
            w.write(ch)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(5 + len(ch)), timeout=5.0) == b"ECHO:" + ch
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()

            # CLI-only host is NOT allowed in GUI mode!
            st_cli, _, _ = await _raw_http_exchange(
                relay.port,
                b"CONNECT cli-only.corp.example:443 HTTP/1.1\r\nHost: cli-only.corp.example:443\r\n\r\n",
            )
            assert st_cli == 403

        # Negative control: peer UID mismatch -> 403!
        deny_cfg = ConnectRelayConfig(
            broker=base_broker,
            gui_connect_allowed_hosts=("gui.corp.example",),
            auth_mode="peer_uid",
            peer_uid_verifier=lambda _pp, _lp: False,
        )
        async with ConnectRelayServer(deny_cfg, StaticTokenProvider("gui-tok")) as deny_relay:
            st_deny, _, _ = await _raw_http_exchange(
                deny_relay.port,
                b"CONNECT gui.corp.example:443 HTTP/1.1\r\nHost: gui.corp.example:443\r\n\r\n",
            )
            assert st_deny == 403


# ---------------------------------------------------------------------------
# 5. Fenced Sidecar (gateway_sidecar.py) + N7b + Real Custody Integration
# ---------------------------------------------------------------------------


@_async_test
async def test_gateway_sidecar_acquire_idempotency_inspect_release_n7b_and_holder_exit(
    tmp_path: Path,
) -> None:
    jwt_secret = "eyJhbGciOiJSUzI1NiJ9.sidecar-jwt-secret-99999"

    async def ok_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        # FIX-06: default corporate inject header is `x-gateway-token`.
        payload = json.dumps({"ok": True, "auth": hdrs.get("x-gateway-token", "")}).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(payload)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=payload)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(ok_handler) as upstream:
        proxy_cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
        )
        connect_cfg = ConnectRelayConfig(
            blocked_hosts=("blocked.corp.example",),
            unlisted_hosts="refuse",
        )

        # 1. Acquire, idempotency, live proxying, N7b zero argv secrets, Inspect, Release.
        with GatewaySidecarClient(liveness_interval=0.1) as client:
            sess1 = await asyncio.to_thread(
                client.acquire,
                gateway_id="corp-gw",
                proxy_config=proxy_cfg,
                connect_config=connect_cfg,
                idempotency_token="idem-token-001",
                holder_pid=os.getpid(),
                static_token=jwt_secret,
            )
            assert sess1.state == "bound"
            assert sess1.proxy_port > 0
            assert sess1.connect_port is not None and sess1.connect_port > 0
            assert len(sess1.proxy_cap) == 64
            assert sess1.connect_cap is not None and len(sess1.connect_cap) == 64
            assert sess1.proxy_cap != sess1.connect_cap

            # N7b: 0 occurrences of cap1, cap2, or JWT in client.argv AND /proc/<sidecar_pid>/cmdline!
            argv_joined = " ".join(client.argv)
            for secret_val in (sess1.proxy_cap, sess1.connect_cap, jwt_secret):
                assert secret_val not in argv_joined
            if sys.platform.startswith("linux"):
                proc_cmdline = (Path("/proc") / str(sess1.sidecar_pid) / "cmdline").read_bytes().decode("utf-8", errors="replace")
                for secret_val in (sess1.proxy_cap, sess1.connect_cap, jwt_secret):
                    assert secret_val not in proc_cmdline

            # Idempotent Acquire returns exact same session!
            sess1_dup = await asyncio.to_thread(
                client.acquire,
                gateway_id="corp-gw",
                proxy_config=proxy_cfg,
                connect_config=connect_cfg,
                idempotency_token="idem-token-001",
                holder_pid=os.getpid(),
                static_token=jwt_secret,
            )
            assert sess1_dup == sess1

            # Conflicting Acquire with same idempotency_token refused!
            with pytest.raises(GatewaySidecarError) as exc_info:
                await asyncio.to_thread(
                    client.acquire,
                    gateway_id="different-gw",
                    proxy_config=proxy_cfg,
                    idempotency_token="idem-token-001",
                    holder_pid=os.getpid(),
                    static_token=jwt_secret,
                )
            assert exc_info.value.code == "sidecar_idempotency_conflict"

            # Live request through sidecar :p1 succeeds and redacts jwt_secret!
            st, _, body = await _raw_http_exchange(
                sess1.proxy_port,
                f"GET /v1/ping HTTP/1.1\r\nHost: 127.0.0.1:{sess1.proxy_port}\r\nX-Csk-Cap: {sess1.proxy_cap}\r\n\r\n".encode("ascii"),
            )
            assert st == 200
            assert jwt_secret.encode("utf-8") not in body
            assert b"[REDACTED]" in body

            # Inspect returns non-secret metadata (ZERO cap1/cap2/jwt_secret!)
            insp = await asyncio.to_thread(client.inspect, sess1.session_id)
            insp_json = json.dumps(insp)
            assert insp["session"]["state"] == "bound"
            assert insp["session"]["proxy_port"] == sess1.proxy_port
            for secret_val in (sess1.proxy_cap, sess1.connect_cap, jwt_secret):
                assert secret_val not in insp_json

            # Release tears down :p1 and :p2 and is idempotent!
            assert await asyncio.to_thread(client.release, sess1.session_id) is True
            assert await asyncio.to_thread(client.release, sess1.session_id) is False
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", sess1.proxy_port)

        # 2. Crash rollback: Acquire(require_bind=True) then caller disconnects without Bind -> sidecar rolls back and exits!
        crash_client = GatewaySidecarClient(liveness_interval=0.1)
        try:
            crash_client.start()
            unbound = await asyncio.to_thread(
                crash_client.acquire,
                gateway_id="corp-gw",
                proxy_config=proxy_cfg,
                require_bind=True,
                bind_timeout_seconds=30.0,
                static_token=jwt_secret,
            )
            assert unbound.state == "acquired"
            # Detach (close control FD without Bind, simulating caller crash)
            crash_client.detach()
            rc = await asyncio.to_thread(crash_client.wait_exit, timeout=5.0)
            assert rc == 0
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", unbound.proxy_port)
        finally:
            crash_client.close(shutdown=False)

        # 3. Verified holder_pid liveness: sidecar stays alive after detach while holder lives,
        #    then shuts down cleanly when holder exits!
        holder_proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        holder_client = GatewaySidecarClient(liveness_interval=0.1)
        try:
            holder_client.start()
            pre = await asyncio.to_thread(
                holder_client.acquire,
                gateway_id="corp-gw",
                proxy_config=proxy_cfg,
                require_bind=True,
                bind_timeout_seconds=10.0,
                static_token=jwt_secret,
            )
            bound = await asyncio.to_thread(holder_client.bind, pre.session_id, holder_proc.pid)
            assert bound.state == "bound"
            assert bound.holder_pid == holder_proc.pid
            # Detach launcher; sidecar MUST keep serving while holder_proc is alive!
            holder_client.detach()
            await asyncio.sleep(0.25)
            st_alive, _, _ = await _raw_http_exchange(
                bound.proxy_port,
                f"GET /v1/ping HTTP/1.1\r\nHost: 127.0.0.1:{bound.proxy_port}\r\nX-Csk-Cap: {bound.proxy_cap}\r\n\r\n".encode("ascii"),
            )
            assert st_alive == 200

            # Terminate holder -> sidecar detects holder_pid exit, tears down :p1, and exits 0!
            holder_proc.terminate()
            await asyncio.to_thread(holder_proc.wait, 5.0)
            rc = await asyncio.to_thread(holder_client.wait_exit, timeout=5.0)
            assert rc == 0
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", bound.proxy_port)
        finally:
            if holder_proc.poll() is None:
                holder_proc.kill()
                holder_proc.wait(timeout=3.0)
            holder_client.close(shutdown=False)


@_async_test
async def test_integration_with_gateway_config_and_gateway_token_manager(tmp_path: Path) -> None:
    """End-to-end integration of ReverseProxyServer + ConnectRelayServer with real GatewayTokenManager."""
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "corp-gw")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    async def ok_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        # FIX-06: corporate token travels in `x-gateway-token`, never `Authorization`.
        body = f"auth={hdrs.get('x-gateway-token', '')}".encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(ok_handler, ssl_ctx=srv_ssl) as upstream, _MockConnectBroker(
        ssl_ctx=srv_ssl,
        echo_zone_header="X-Corp-Zone",
        echo_zone_value="corp-prod",
        echo_mode="echo",
    ) as broker:
        profile = gateway_config.parse_gateway_profile(
            "corp",
            {
                "url": upstream.base_url,
                "auth": {
                    "mode": "oauth_device",
                    "issuer": "https://idp.corp.example",
                    "client_id": "curator-gateway-cli",
                    "scopes": ["gateway:use"],
                    "inject_header": "x-gateway-token",
                    "inject_prefix": "Bearer ",
                },
                "extra_headers": {"X-Corp-Tenant": "eng"},
                "provider_prefixes": {"anthropic": "/anthropic"},
                "blocked_agent_path_prefixes": ["/admin"],
                "ca_bundle_path": str(cert_path),
                "connect_relay": {
                    "broker_url": broker.url,
                    "auth_username": "csk",
                    "zone_header": "X-Corp-Zone",
                    "zone_value": "corp-prod",
                    "require_zone_echo": True,
                    "run_allowed_hosts": ["allowed.corp.example"],
                    "blocked_hosts": ["blocked.corp.example"],
                    "unlisted_hosts": "refuse",
                },
            },
        )
        csk_home = tmp_path / "csk-home"
        csk_home.mkdir(mode=0o700)
        backend = gateway_keychain.InMemorySecretBackend()
        store = gateway_keychain.GatewayCredentialStore(csk_home, backend=backend)
        now = time.time()
        secret = gateway_keychain.GatewaySessionSecret(
            slot_key=gateway_keychain.slot_key_for_gateway(profile),
            gateway_id=profile.id,
            epoch=1,
            login_generation=1,
            access_token="real-custody-access-token-abc123",
            refresh_token="real-refresh-token",
            token_type="Bearer",
            expires_at=now + 3600,
            issued_at=now,
            subject="user-1",
            issuer="https://idp.corp.example",
            audience=None,
            granted_scopes=("gateway:use",),
        )
        store.commit_login(profile, secret)

        async with gateway_auth.GatewayTokenManager(
            csk_home,
            profile,
            store=store,
            epoch_poll_interval_seconds=0.05,
        ) as token_mgr:
            p1_cfg = ReverseProxyConfig.from_gateway_profile(profile)
            p2_cfg = ConnectRelayConfig.from_gateway_profile(profile, posture="hardened")
            async with ReverseProxyServer(p1_cfg, token_mgr) as proxy, ConnectRelayServer(
                p2_cfg, token_mgr
            ) as relay:
                # 1. Request through :p1 uses real TLS + GatewayTokenManager + redacts token!
                st, _, body = await _raw_http_exchange(
                    proxy.port,
                    f"GET /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{proxy.port}\r\nX-Csk-Cap: {proxy.capability}\r\n\r\n".encode("ascii"),
                )
                assert st == 200
                assert b"real-custody-access-token-abc123" not in body
                assert body == b"auth=Bearer [REDACTED]"

                # 2. Tunnel through :p2 uses real TLS 1.2+ broker + GatewayTokenManager!
                auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")
                r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                w.write(
                    f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("ascii")
                )
                await w.drain()
                assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
                ch = _build_tls_client_hello(sni="allowed.corp.example")
                w.write(ch)
                await w.drain()
                assert await asyncio.wait_for(r.readexactly(5 + len(ch)), timeout=5.0) == b"ECHO:" + ch

                # 3. External logout revokes .epoch -> GatewayTokenManager fires listener ->
                #    BOTH :p1 and :p2 immediately revoke and close open tunnels!
                await gateway_auth.async_logout_gateway(csk_home, profile, store=store)
                tail = await asyncio.wait_for(r.read(), timeout=3.0)
                assert tail == b""
                w.close()
                with contextlib.suppress(Exception):
                    await w.wait_closed()

                st_rev, _, body_rev = await _raw_http_exchange(
                    proxy.port,
                    f"GET /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{proxy.port}\r\nX-Csk-Cap: {proxy.capability}\r\n\r\n".encode("ascii"),
                )
                assert st_rev == 401
                assert json.loads(body_rev)["error"] == "gateway_session_revoked"


@_async_test
async def test_p1_stream_idle_watchdog_base_path_join_and_64kib_boundary() -> None:
    stalled_release = asyncio.Event()

    async def handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        target = req.target.decode("ascii")
        if target == "/gw/v1/stall":
            writer.write(
                conn.send(h11.Response(status_code=200, headers=[(b"transfer-encoding", b"chunked")]))
            )
            writer.write(conn.send(h11.Data(data=b"data: hello\n\n")))
            await writer.drain()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stalled_release.wait(), timeout=5.0)
            return
        body = target.encode("ascii")
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(handler) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=f"{upstream.base_url}/gw",
            provider_prefixes=("/v1",),
            blocked_agent_path_prefixes=("/gw/v1/secret", "/admin"),
            stream_idle_timeout=0.25,
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-idle")) as proxy:
            p1, cap = proxy.port, proxy.capability

            # Non-empty upstream base_path joined once cleanly without double slashes.
            st_ok, _, body_ok = await _raw_http_exchange(
                p1,
                f"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_ok == 200
            assert body_ok == b"/gw/v1/models"

            # Blocked joined path refused with 403.
            st_blk, _, _ = await _raw_http_exchange(
                p1,
                f"GET /v1/secret/keys HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_blk == 403

            # Exact 64 KiB header boundary: 65536 bytes passes, 65537 bytes rejected 400!
            prefix = (
                f"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nX-Pad: "
            ).encode("ascii")
            suffix = b"\r\n\r\n"
            pad_exact = b"a" * (65_536 - len(prefix) - len(suffix))
            assert len(prefix + pad_exact + suffix) == 65_536
            st_64k, _, _ = await _raw_http_exchange(p1, prefix + pad_exact + suffix)
            assert st_64k == 200
            st_over, _, _ = await _raw_http_exchange(p1, prefix + pad_exact + b"b" + suffix)
            assert st_over == 400

            # Stream-idle watchdog aborts stalled SSE stream cleanly without fake EOF chunk!
            reader, writer = await asyncio.open_connection("127.0.0.1", p1)
            writer.write(
                f"GET /v1/stall HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=3.0)
            stalled_release.set()
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            assert b"data: hello\n\n" in raw
            assert b"0\r\n\r\n" not in raw


@_async_test
async def test_connect_p2_broker_via_captured_host_proxy_and_101_and_oversized_hello(
    tmp_path: Path,
) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "proxied-broker")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    # Minimal forwarding HTTP CONNECT proxy sitting between :p2 and the TLS broker!
    host_proxy_seen: list[str] = []

    async def host_proxy_handler(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        up_w: asyncio.StreamWriter | None = None
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            req_line = head.split(b"\r\n", 1)[0].decode("ascii")
            host_proxy_seen.append(req_line)
            target = req_line.split(" ")[1]
            thost, tport_s = target.rsplit(":", 1)
            up_r, up_w = await asyncio.open_connection(thost, int(tport_s))
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await gateway_connect._splice_bidirectional(reader, writer, up_r, up_w, asyncio.Event())
        except Exception:
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            if up_w is not None:
                up_w.close()
                with contextlib.suppress(Exception):
                    await up_w.wait_closed()

    host_proxy_srv = await asyncio.start_server(host_proxy_handler, "127.0.0.1", 0)
    host_proxy_port = int(host_proxy_srv.sockets[0].getsockname()[1])
    try:
        async with _MockConnectBroker(
            ssl_ctx=srv_ssl,
            # FIX-26: CONNECT tunnels are accepted on 200 only (101 is now refused;
            # see tests/test_remediation_b2_proxy.py for the 101 negative control).
            response_status=200,
            echo_zone_header="X-Corp-Zone",
            echo_zone_value="z1",
            echo_mode="echo",
        ) as broker:
            cfg = ConnectRelayConfig(
                broker=ConnectBrokerConfig(
                    broker_url=broker.url,
                    auth_username="csk",
                    zone_header="X-Corp-Zone",
                    expected_zone="z1",
                    require_zone_echo=True,
                    ca_bundle_path=str(cert_path),
                ),
                run_allowed_hosts=("allowed.corp.example",),
                captured_proxy=f"http://127.0.0.1:{host_proxy_port}",
            )
            async with ConnectRelayServer(cfg, StaticTokenProvider("tok-via-proxy")) as relay:
                auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")

                # Positive control: :p2 dials TLS broker through captured_proxy and accepts HTTP 200!
                r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                w.write(
                    f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("ascii")
                )
                await w.drain()
                assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
                ch = _build_tls_client_hello(sni="allowed.corp.example")
                w.write(ch)
                await w.drain()
                assert await asyncio.wait_for(r.readexactly(5 + len(ch)), timeout=5.0) == b"ECHO:" + ch
                w.close()
                with contextlib.suppress(Exception):
                    await w.wait_closed()

                assert host_proxy_seen
                assert f"127.0.0.1:{broker.port}" in host_proxy_seen[-1]

                # Oversized TLS ClientHello (>16 KiB) refused BEFORE forwarding!
                payloads_before = len(broker.tunnel_payloads)
                r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                w.write(
                    f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("ascii")
                )
                await w.drain()
                assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
                # Claim a 17000-byte ClientHello inside a valid TLS record header (>16 KiB limit).
                fake_huge = b"\x16\x03\x01" + (16_384).to_bytes(2, "big") + b"\x01" + (17_000).to_bytes(3, "big") + b"\x00" * 16_380
                w.write(fake_huge)
                await w.drain()
                assert await asyncio.wait_for(r.read(), timeout=3.0) == b""
                w.close()
                with contextlib.suppress(Exception):
                    await w.wait_closed()
                assert len(broker.tunnel_payloads) == payloads_before
    finally:
        host_proxy_srv.close()
        await host_proxy_srv.wait_closed()


@_async_test
async def test_gateway_sidecar_bind_timeout_rollback() -> None:
    async def ok_handler(
        _req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        writer.write(conn.send(h11.Response(status_code=200, headers=[(b"content-length", b"2")])))
        writer.write(conn.send(h11.Data(data=b"ok")))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(ok_handler) as upstream:
        proxy_cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
        )
        with GatewaySidecarClient(liveness_interval=0.1) as client:
            sess = await asyncio.to_thread(
                client.acquire,
                gateway_id="corp-gw",
                proxy_config=proxy_cfg,
                require_bind=True,
                bind_timeout_seconds=0.25,
                static_token="tok-timeout",
            )
            assert sess.state == "acquired"
            await asyncio.sleep(0.45)
            insp = await asyncio.to_thread(client.inspect, sess.session_id)
            assert insp["session"] is None
            assert insp["released"] is True
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", sess.proxy_port)


# ---------------------------------------------------------------------------
# 6. Verifier Audit Regression Tests (Findings 1-4)
# ---------------------------------------------------------------------------


@_async_test
async def test_p1_provider_prefixes_not_widened_by_upstream_base_path() -> None:
    """Finding 1: provider_prefixes must match agent-facing raw_path only, never joined_path."""
    async def ok_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        body = req.target
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(ok_handler) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=f"{upstream.base_url}/v1",
            provider_prefixes=("/v1",),
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-base-v1")) as proxy:
            p1, cap = proxy.port, proxy.capability

            # Positive control: agent-facing /v1/models matches provider_prefixes=("/v1",).
            st_ok, _, body_ok = await _raw_http_exchange(
                p1,
                f"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_ok == 200
            assert body_ok == b"/v1/v1/models"
            hits = len(upstream.received)

            # Negative regression: /secret-billing/keys has joined_path="/v1/secret-billing/keys",
            # which MUST NOT bypass provider_prefixes; returns deterministic 404 with 0 upstream hits.
            st_404, _, body_404 = await _raw_http_exchange(
                p1,
                f"GET /secret-billing/keys HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n".encode("ascii"),
            )
            assert st_404 == 404
            assert json.loads(body_404)["error"] == "gateway_path_not_allowed"
            assert len(upstream.received) == hits


def test_connect_broker_config_rejects_crlf_and_invalid_auth_username() -> None:
    """Finding 2: reject CRLF/controls in expected_zone and invalid auth_username."""
    # Positive control
    ok = ConnectBrokerConfig(
        broker_url="https://connect-broker.corp.example",
        auth_username="csk-relay",
        zone_header="X-Corp-Zone",
        expected_zone="zone-prod",
        require_zone_echo=True,
    )
    assert ok.auth_username == "csk-relay"
    assert ok.expected_zone == "zone-prod"

    # Negative: CRLF / control chars in expected_zone
    for bad_zone in ("zone\r\nX-Injected: evil", "zone\nnext", "zone\x00null", "zone\x7f"):
        with pytest.raises(ValueError, match="gateway_config_invalid"):
            ConnectBrokerConfig(
                broker_url="https://connect-broker.corp.example",
                zone_header="X-Corp-Zone",
                expected_zone=bad_zone,
                require_zone_echo=True,
            )
        with pytest.raises(ValueError, match="gateway_config_invalid"):
            gateway_sidecar.deserialize_connect_config(
                {
                    "broker": {
                        "broker_url": "https://connect-broker.corp.example",
                        "zone_header": "X-Corp-Zone",
                        "expected_zone": bad_zone,
                        "require_zone_echo": True,
                    }
                }
            )

    # Negative: empty, ':', whitespace, or CRLF/control chars in auth_username
    for bad_user in ("", "user:pass", "bad user", "bad\tuser", "bad\r\nuser", "bad\x00user"):
        with pytest.raises(ValueError, match="gateway_config_invalid"):
            ConnectBrokerConfig(
                broker_url="https://connect-broker.corp.example",
                auth_username=bad_user,
            )
        with pytest.raises(ValueError, match="gateway_config_invalid"):
            gateway_sidecar.deserialize_connect_config(
                {
                    "broker": {
                        "broker_url": "https://connect-broker.corp.example",
                        "auth_username": bad_user,
                    }
                }
            )


@_async_test
async def test_connect_p2_https_captured_proxy_uses_ca_bundle_path(tmp_path: Path) -> None:
    """Finding 3: https:// captured_proxy validates TLS using ca_bundle_path in Steps B and C."""
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "https-corp-proxy")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    https_proxy_seen: list[str] = []

    async def https_proxy_handler(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        up_w: asyncio.StreamWriter | None = None
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            req_line = head.split(b"\r\n", 1)[0].decode("ascii")
            https_proxy_seen.append(req_line)
            target = req_line.split(" ")[1]
            thost, tport_s = target.rsplit(":", 1)
            if thost == "127.0.0.1":
                up_r, up_w = await asyncio.open_connection(thost, int(tport_s))
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await gateway_connect._splice_bidirectional(reader, writer, up_r, up_w, asyncio.Event())
            else:
                # For Step C unlisted external target, echo directly after 200.
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                data = await reader.read(4096)
                if data:
                    writer.write(b"HTTPS-PROXY-ECHO:" + data)
                    await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            if up_w is not None:
                up_w.close()
                with contextlib.suppress(Exception):
                    await up_w.wait_closed()

    https_proxy_srv = await asyncio.start_server(
        https_proxy_handler, "127.0.0.1", 0, ssl=srv_ssl
    )
    https_proxy_port = int(https_proxy_srv.sockets[0].getsockname()[1])
    https_proxy_url = f"https://127.0.0.1:{https_proxy_port}"

    async def public_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    try:
        async with _MockConnectBroker(
            ssl_ctx=srv_ssl,
            echo_zone_header="X-Corp-Zone",
            echo_zone_value="z-https",
            echo_mode="echo",
        ) as broker:
            # Positive control 1 (Step B) & 2 (Step C) with ca_bundle_path threaded to https:// proxy.
            cfg = ConnectRelayConfig(
                broker=ConnectBrokerConfig(
                    broker_url=broker.url,
                    auth_username="csk",
                    zone_header="X-Corp-Zone",
                    expected_zone="z-https",
                    require_zone_echo=True,
                    ca_bundle_path=str(cert_path),
                ),
                run_allowed_hosts=("allowed.corp.example",),
                unlisted_hosts="upstream",
                captured_proxy=https_proxy_url,
                ca_bundle_path=str(cert_path),
                dns_resolver=public_dns,
            )
            async with ConnectRelayServer(cfg, StaticTokenProvider("tok-https-proxy")) as relay:
                auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")
                valid_auth = f"Proxy-Authorization: Basic {auth_b64}\r\n"

                # Step B: broker dialed via https:// captured_proxy using ca_bundle_path.
                r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                w.write(
                    f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n{valid_auth}\r\n".encode("ascii")
                )
                await w.drain()
                assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
                ch = _build_tls_client_hello(sni="allowed.corp.example")
                w.write(ch)
                await w.drain()
                assert await asyncio.wait_for(r.readexactly(5 + len(ch)), timeout=5.0) == b"ECHO:" + ch
                w.close()
                with contextlib.suppress(Exception):
                    await w.wait_closed()

                # Step C: unlisted host dialed via https:// captured_proxy using ca_bundle_path.
                # FIX-26: Step C forwards only a TLS ClientHello whose SNI matches the host.
                r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                w.write(
                    f"CONNECT unlisted.corp.example:443 HTTP/1.1\r\nHost: unlisted.corp.example:443\r\n{valid_auth}\r\n".encode("ascii")
                )
                await w.drain()
                assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)).startswith(b"HTTP/1.1 200 ")
                unlisted_ch = _build_tls_client_hello(sni="unlisted.corp.example")
                w.write(unlisted_ch)
                await w.drain()
                assert await asyncio.wait_for(r.readexactly(len(b"HTTPS-PROXY-ECHO:") + len(unlisted_ch)), timeout=5.0) == b"HTTPS-PROXY-ECHO:" + unlisted_ch
                w.close()
                with contextlib.suppress(Exception):
                    await w.wait_closed()

            # Negative control: without ca_bundle_path, untrusted https:// captured_proxy fails closed 502!
            no_ca_cfg = ConnectRelayConfig(
                broker=None,
                unlisted_hosts="upstream",
                captured_proxy=https_proxy_url,
                ca_bundle_path=None,
                dns_resolver=public_dns,
            )
            async with ConnectRelayServer(no_ca_cfg, None) as no_ca_relay:
                auth_b64 = base64.b64encode(f"cap:{no_ca_relay.capability}".encode("ascii")).decode("ascii")
                st_fail, _, _ = await _raw_http_exchange(
                    no_ca_relay.port,
                    f"CONNECT unlisted.corp.example:443 HTTP/1.1\r\nHost: unlisted.corp.example:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("ascii"),
                )
                assert st_fail == 502
    finally:
        https_proxy_srv.close()
        await https_proxy_srv.wait_closed()


@_async_test
async def test_sidecar_system_only_config_auth_none_watcher_cleanup_and_devnull_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 4: system-only gateway config, auth.mode='none', watcher cleanup on start fail, DEVNULL stderr."""
    # 4a: Fresh csk_home with NO user config.json; system config defines gateway 'sysgw'.
    fresh_home = tmp_path / "fresh-home"
    fresh_home.mkdir(mode=0o700)
    assert not (fresh_home / "config.json").exists()

    sys_cfg_path = tmp_path / "system-config.json"
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "network": {
                    "route": "gateway",
                    "gateway": "sysgw",
                    "gateways": {
                        "sysgw": {
                            "url": "https://gateway.corp.example",
                            "auth": {"mode": "none"},
                            "provider_prefixes": {"anthropic": "/anthropic"},
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
    mgr = gateway_sidecar._try_build_custody_token_provider(fresh_home, "sysgw")
    assert isinstance(mgr, gateway_auth.GatewayTokenManager)
    assert mgr.gateway.id == "sysgw"
    await mgr.stop_revocation_watcher()

    # 4b + 4d: Sidecar Acquire with auth_mode='none' (no static_token/csk_home) AND stderr=DEVNULL.
    async def ok_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        body = json.dumps(
            {
                "has_auth": "authorization" in hdrs,
                "has_gateway_token": "x-gateway-token" in hdrs,
            }
        ).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(ok_handler) as upstream:
        none_cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
            auth_mode="none",
        )
        with GatewaySidecarClient(liveness_interval=0.1) as client:
            assert client._proc is not None
            assert client._proc.stderr is None  # stderr=DEVNULL (never PIPE)
            sess = await asyncio.to_thread(
                client.acquire,
                gateway_id="no-auth-gw",
                proxy_config=none_cfg,
                holder_pid=os.getpid(),
            )
            st, _, body = await _raw_http_exchange(
                sess.proxy_port,
                (
                    f"GET /v1/ping HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{sess.proxy_port}\r\n"
                    f"X-Csk-Cap: {sess.proxy_cap}\r\n"
                    f"X-Gateway-Token: spoofed-client-token\r\n"
                    f"\r\n"
                ).encode("ascii"),
            )
            assert st == 200
            assert json.loads(body) == {"has_auth": False, "has_gateway_token": False}

    # 4c: Startup failure inside GatewaySidecarServer._op_acquire stops revocation watcher cleanly.
    stopped_watcher = False

    class _FakeWatcherProvider:
        async def get_access_token(self) -> str:
            return "tok"

        def is_revoked(self) -> bool:
            return False

        async def stop_revocation_watcher(self) -> None:
            nonlocal stopped_watcher
            stopped_watcher = True

    async def _boom_start(_self: ReverseProxyServer) -> None:
        raise OSError("simulated bind failure")

    srv = gateway_sidecar.GatewaySidecarServer()
    monkeypatch.setattr(
        gateway_sidecar, "_build_token_provider_from_request", lambda _r, _p: _FakeWatcherProvider()
    )
    monkeypatch.setattr(ReverseProxyServer, "start", _boom_start)
    with pytest.raises(OSError, match="simulated bind failure"):
        await srv.handle_request(
            {
                "op": "Acquire",
                "idempotency_token": "fail-start-1",
                "gateway_id": "corp",
                "holder_pid": os.getpid(),
                "proxy_config": gateway_sidecar.serialize_proxy_config(
                    ReverseProxyConfig(
                        upstream_base_url="https://gateway.corp.example",
                        provider_prefixes=("/v1",),
                    )
                ),
            }
        )
    assert stopped_watcher is True
