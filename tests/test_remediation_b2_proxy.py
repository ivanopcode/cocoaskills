"""Batch 2 remediation regression tests for :p1 (gateway_proxy), :p2/:p2b (gateway_connect)
and the fenced gateway sidecar (gateway_sidecar).

Every negative verdict has a positive control. Covered FIX items:
  - FIX-06: client Authorization / X-Api-Key / Chatgpt-Account-Id preserved on :p1;
            corporate token injected via default ``x-gateway-token``.
  - FIX-07: macOS ``net.inet.tcp.pcblist_n`` ABI (XSO_INPCB first, so_pcb pin, so_uid @ +64,
            trailing xinpgen, ENOMEM retry) on real binary layouts.
  - FIX-08: macOS ``proc_listchildpids`` returns a PID COUNT (not bytes).
  - FIX-12: mandatory sidecar pre-spawn auth / revocation (``gateway_login_required``).
  - FIX-21 (N9): upstream ``Set-Cookie`` is never replayed by :p1.
  - FIX-22 (N3): ``https://`` upstream proxy keeps ``ca_bundle_path`` / gateway SSL context.
  - FIX-23: ``.epoch`` pinning (re-login within poll window, deleted ``.epoch``) for :p1/:p2.
  - FIX-26: Step C SNI peek (mismatch / blocked-SNI fronting / non-TLS), resolve-once DNS
            rebinding protection, ``require_zone_echo`` default, 101 refusal, 503 on
            unreadable ``/proc/net/tcp``, TIME_WAIT / inode 0 ignored (Linux + Windows).
  - FIX-27: sidecar ``proxy_url`` propagation, ConfigError propagation, 256 KiB frames,
            bounded idempotency replay window.
  - FIX-29: case-insensitive blocked prefixes, ``%25`` refusal, HTTP/1.0 refusal, 403 on
            disallowed methods / non-origin-form, bracketed IPv6 CONNECT authorities.
  - FIX-30: explicit 64-bit Win32 ctypes prototypes (gateway_connect + gateway_sidecar).
"""
from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable
import contextlib
import ctypes
from dataclasses import replace as dc_replace
import datetime
import errno
import functools
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import struct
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

from csk import (
    config,
    gateway_auth,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
)
from csk.gateway_connect import (
    BrowserProxyUnsupportedError,
    ConnectBrokerConfig,
    ConnectRelayConfig,
    ConnectRelayServer,
)
from csk.gateway_proxy import (
    EpochPin,
    ReverseProxyConfig,
    ReverseProxyServer,
    StaticTokenProvider,
)
from csk.gateway_sidecar import GatewaySidecarError


# ---------------------------------------------------------------------------
# Self-contained helpers
# ---------------------------------------------------------------------------


def _async_test(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def _wrapper(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(fn(*args, **kwargs))

    return _wrapper


def _make_tls_pair(tmp_path: Path, name: str) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{name}-cert.pem"
    key_path = tmp_path / f"{name}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _server_ssl(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx


def _client_hello(sni: str | None) -> bytes:
    extensions = bytearray()
    if sni is not None:
        host_bytes = sni.encode("ascii")
        entry = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
        sni_data = len(entry).to_bytes(2, "big") + entry
        extensions += b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
    body = bytearray()
    body += b"\x03\x03" + b"\x22" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    if extensions:
        body += len(extensions).to_bytes(2, "big") + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


async def _raw_http(port: int, raw: bytes, *, timeout: float = 5.0) -> tuple[int, dict[str, list[str]], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw)
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(), timeout=timeout)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    head, _, body = resp.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ", 2)[1])
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        name, _, val = line.partition(b":")
        headers.setdefault(name.decode("latin-1").lower(), []).append(val.decode("latin-1").strip())
    if any("chunked" in v.lower() for v in headers.get("transfer-encoding", [])):
        decoded = bytearray()
        pos = 0
        while pos < len(body):
            crlf = body.find(b"\r\n", pos)
            if crlf == -1:
                break
            size = int(body[pos:crlf].split(b";", 1)[0], 16)
            pos = crlf + 2
            if size == 0:
                break
            decoded.extend(body[pos : pos + size])
            pos += size + 2
        body = bytes(decoded)
    return status, headers, body


class _Upstream:
    """Raw h11 upstream recording each request; handler returns (status, headers, body)."""

    def __init__(
        self,
        handler: Callable[[h11.Request, dict[str, str]], tuple[int, list[tuple[bytes, bytes]], bytes]],
        *,
        ssl_ctx: ssl.SSLContext | None = None,
    ) -> None:
        self._handler = handler
        self._ssl_ctx = ssl_ctx
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.received: list[tuple[str, str, dict[str, str]]] = []

    @property
    def base_url(self) -> str:
        return f"{'https' if self._ssl_ctx else 'http'}://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _Upstream:
        self._server = await asyncio.start_server(self._on_conn, "127.0.0.1", 0, ssl=self._ssl_ctx)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, *args: Any) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _on_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h11.Connection(h11.SERVER)
        try:
            req: h11.Request | None = None
            while True:
                ev = conn.next_event()
                if ev is h11.NEED_DATA:
                    chunk = await reader.read(65_536)
                    if not chunk:
                        return
                    conn.receive_data(chunk)
                elif isinstance(ev, h11.Request):
                    req = ev
                elif isinstance(ev, h11.EndOfMessage):
                    break
            assert req is not None
            hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
            self.received.append((req.method.decode(), req.target.decode(), hdrs))
            status, resp_headers, body = self._handler(req, hdrs)
            writer.write(
                conn.send(
                    h11.Response(
                        status_code=status,
                        headers=[
                            *resp_headers,
                            (b"content-length", str(len(body)).encode()),
                            (b"connection", b"close"),
                        ],
                    )
                )
            )
            writer.write(conn.send(h11.Data(data=body)))
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


class _ConnectEndpoint:
    """Plain/TLS CONNECT proxy or broker: records request lines, replies, echoes tunnel bytes."""

    def __init__(
        self,
        *,
        ssl_ctx: ssl.SSLContext | None = None,
        status: int = 200,
        zone_header: str | None = None,
        zone_value: str | None = None,
    ) -> None:
        self._ssl_ctx = ssl_ctx
        self._status = status
        self._zone_header = zone_header
        self._zone_value = zone_value
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.request_lines: list[str] = []
        self.payloads: list[bytes] = []

    @property
    def url(self) -> str:
        return f"{'https' if self._ssl_ctx else 'http'}://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _ConnectEndpoint:
        self._server = await asyncio.start_server(self._on_conn, "127.0.0.1", 0, ssl=self._ssl_ctx)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, *args: Any) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _on_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            self.request_lines.append(head.split(b"\r\n", 1)[0].decode("ascii"))
            lines = [f"HTTP/1.1 {self._status} Whatever"]
            if self._zone_header and self._zone_value:
                lines.append(f"{self._zone_header}: {self._zone_value}")
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
            await writer.drain()
            while True:
                data = await reader.read(65_536)
                if not data:
                    break
                self.payloads.append(data)
                writer.write(b"ECHO:" + data)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


def _cap_auth(relay: ConnectRelayServer) -> str:
    b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")
    return f"Proxy-Authorization: Basic {b64}\r\n"


def _get(p1: int, cap: str, path: str, extra: str = "", version: str = "HTTP/1.1", method: str = "GET") -> bytes:
    return f"{method} {path} {version}\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n{extra}\r\n".encode("ascii")


def _ok_handler(_req: h11.Request, hdrs: dict[str, str]) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    return 200, [(b"content-type", b"application/json")], json.dumps(hdrs).encode("utf-8")


# ---------------------------------------------------------------------------
# FIX-06: client provider credentials preserved; corporate token in x-gateway-token
# ---------------------------------------------------------------------------


def test_fix06_default_inject_header_is_x_gateway_token() -> None:
    cfg = ReverseProxyConfig(upstream_base_url="https://gateway.corp.example", provider_prefixes=("/v1",))
    assert cfg.auth_inject_header == "x-gateway-token"
    mapped = ReverseProxyConfig.from_mapping(upstream_base_url="https://gateway.corp.example", provider_prefixes=("/v1",))
    assert mapped.auth_inject_header == "x-gateway-token"
    wire = gateway_sidecar.serialize_proxy_config(cfg)
    del wire["auth_inject_header"]
    assert gateway_sidecar.deserialize_proxy_config(wire).auth_inject_header == "x-gateway-token"


@_async_test
async def test_fix06_client_provider_auth_headers_preserved_and_spoofed_corp_header_replaced() -> None:
    async with _Upstream(_ok_handler) as upstream:
        cfg = ReverseProxyConfig.from_mapping(upstream_base_url=upstream.base_url, provider_prefixes=("/v1",))
        async with ReverseProxyServer(cfg, StaticTokenProvider("corp-tok-fix06")) as proxy:
            st, _, body = await _raw_http(
                proxy.port,
                _get(
                    proxy.port,
                    proxy.capability,
                    "/v1/messages",
                    "Authorization: Bearer sk-provider-native\r\n"
                    "X-Api-Key: provider-api-key\r\n"
                    "Chatgpt-Account-Id: acct-123\r\n"
                    "x-gateway-token: spoofed-by-agent\r\n",
                ),
            )
            assert st == 200
            up = upstream.received[-1][2]
            # Client provider credentials pass through untouched.
            assert up["authorization"] == "Bearer sk-provider-native"
            assert up["x-api-key"] == "provider-api-key"
            assert up["chatgpt-account-id"] == "acct-123"
            # Corporate token replaces the agent-spoofed copy of the inject header.
            assert up["x-gateway-token"] == "Bearer corp-tok-fix06"
            assert b"corp-tok-fix06" not in body
            assert b"spoofed-by-agent" not in json.dumps(up).encode()


# ---------------------------------------------------------------------------
# FIX-21 / N9: disabled cookie jar
# ---------------------------------------------------------------------------


@_async_test
async def test_n9_fix21_upstream_set_cookie_never_replayed() -> None:
    def handler(req: h11.Request, _hdrs: dict[str, str]) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
        return 200, [(b"set-cookie", b"corp_session=SECRET-COOKIE; Path=/")], b"ok"

    async with _Upstream(handler) as upstream:
        # Positive control: a default httpx client DOES replay the cookie (test is sensitive).
        async with httpx.AsyncClient(trust_env=False) as plain:
            await plain.get(f"{upstream.base_url}/v1/a")
            await plain.get(f"{upstream.base_url}/v1/b")
        assert upstream.received[-1][2].get("cookie") == "corp_session=SECRET-COOKIE"

        cfg = ReverseProxyConfig.from_mapping(upstream_base_url=upstream.base_url, provider_prefixes=("/v1",))
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-n9")) as proxy:
            before = len(upstream.received)
            for path in ("/v1/first", "/v1/second", "/v1/third"):
                st, _, _ = await _raw_http(proxy.port, _get(proxy.port, proxy.capability, path))
                assert st == 200
            sent = upstream.received[before:]
            assert len(sent) == 3
            assert all("cookie" not in hdrs for _, _, hdrs in sent)
            assert proxy._client is not None
            assert len(list(proxy._client.cookies.jar)) == 0


def test_fix21_null_cookie_jar_survives_httpx_rewrap() -> None:
    client = gateway_proxy.build_upstream_async_client(
        ssl_context=ssl.create_default_context(), proxy_url=None, timeout=httpx.Timeout(5.0)
    )
    try:
        assert isinstance(client.cookies.jar, gateway_proxy.NullCookieJar)
        resp = httpx.Response(
            200,
            headers=[(b"set-cookie", b"a=b; Path=/")],
            request=httpx.Request("GET", "https://gateway.corp.example/v1"),
        )
        client.cookies.extract_cookies(resp)
        assert len(list(client.cookies.jar)) == 0
        disabled = gateway_proxy.DisabledCookies()
        disabled.set("x", "y")
        disabled["z"] = "w"
        disabled.extract_cookies(resp)
        assert len(list(disabled.jar)) == 0
    finally:
        asyncio.run(client.aclose())


# ---------------------------------------------------------------------------
# FIX-22 / N3: https:// upstream proxy keeps gateway SSL context
# ---------------------------------------------------------------------------


def test_n3_fix22_build_upstream_client_https_proxy_ssl_context_is_preserved() -> None:
    ctx = ssl.create_default_context()
    client = gateway_proxy.build_upstream_async_client(
        ssl_context=ctx, proxy_url="https://proxy.corp.example:8443", timeout=httpx.Timeout(5.0)
    )
    plain = gateway_proxy.build_upstream_async_client(
        ssl_context=ctx, proxy_url="http://proxy.corp.example:3128", timeout=httpx.Timeout(5.0)
    )
    try:
        target = httpx.URL("https://gateway.corp.example/v1")
        pool = client._transport_for_url(target)._pool  # type: ignore[attr-defined]
        assert pool._proxy_ssl_context is ctx
        assert pool._ssl_context is ctx
        plain_pool = plain._transport_for_url(target)._pool  # type: ignore[attr-defined]
        assert plain_pool._proxy_ssl_context is None
    finally:
        asyncio.run(client.aclose())
        asyncio.run(plain.aclose())
    with pytest.raises(gateway_proxy.GatewayProxyError):
        gateway_proxy.build_upstream_async_client(
            ssl_context=ctx, proxy_url="socks5://proxy.corp.example:1080", timeout=httpx.Timeout(5.0)
        )


@_async_test
async def test_n3_fix22_https_upstream_proxy_validated_with_ca_bundle_path(tmp_path: Path) -> None:
    cert_path, key_path = _make_tls_pair(tmp_path, "https-proxy")
    seen: list[str] = []

    async def proxy_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            seen.append(head.split(b"\r\n", 1)[0].decode("ascii"))
            body = b"via-https-proxy"
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(proxy_handler, "127.0.0.1", 0, ssl=_server_ssl(cert_path, key_path))
    proxy_url = f"https://127.0.0.1:{srv.sockets[0].getsockname()[1]}"
    try:
        # Positive control: ca_bundle_path trusted for the proxy TLS handshake.
        cfg = ReverseProxyConfig(
            upstream_base_url="http://gateway.corp.example",
            provider_prefixes=("/v1",),
            captured_proxy=proxy_url,
            ca_bundle_path=str(cert_path),
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-n3")) as proxy:
            st, _, body = await _raw_http(proxy.port, _get(proxy.port, proxy.capability, "/v1/ping"))
            assert st == 200
            assert body == b"via-https-proxy"
            assert seen and seen[-1].startswith("GET http://gateway.corp.example/v1/ping ")

        # Negative control: without the CA the proxy TLS handshake fails closed (502).
        hits = len(seen)
        no_ca = ReverseProxyConfig(
            upstream_base_url="http://gateway.corp.example",
            provider_prefixes=("/v1",),
            captured_proxy=proxy_url,
        )
        async with ReverseProxyServer(no_ca, StaticTokenProvider("tok-n3")) as proxy:
            st, _, body = await _raw_http(proxy.port, _get(proxy.port, proxy.capability, "/v1/ping"))
            assert st == 502
            assert json.loads(body)["error"] == "gateway_upstream_error"
        assert len(seen) == hits
    finally:
        srv.close()
        await srv.wait_closed()


# ---------------------------------------------------------------------------
# FIX-29: :p1 path / method / version hygiene
# ---------------------------------------------------------------------------


@_async_test
async def test_fix29_p1_case_insensitive_blocked_prefix_double_encoding_http10_and_403s() -> None:
    async with _Upstream(_ok_handler) as upstream:
        cfg = ReverseProxyConfig.from_mapping(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1", "/ADMIN", "/Admin"),
            blocked_agent_path_prefixes=("/admin", "/v1/Internal"),
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-fix29")) as proxy:
            p1, cap = proxy.port, proxy.capability
            # Positive controls.
            for ok_path in ("/v1/messages", "/v1/internalish", "/v1/a%41b"):
                st, _, _ = await _raw_http(p1, _get(p1, cap, ok_path))
                assert st == 200, ok_path
            hits = len(upstream.received)

            # Case variants of blocked prefixes -> 403.
            for blocked in ("/ADMIN/keys", "/Admin", "/aDmIn/x", "/v1/INTERNAL/debug", "/v1/%49nternal/x"):
                st, _, body = await _raw_http(p1, _get(p1, cap, blocked))
                assert st == 403, blocked
                assert json.loads(body)["error"] == "gateway_path_blocked"

            # %25 double-encoding -> 400.
            for dbl in ("/v1/%252e%252e/admin", "/v1/a%25b", "/v1/%252F"):
                st, _, body = await _raw_http(p1, _get(p1, cap, dbl))
                assert st == 400, dbl
                assert json.loads(body)["error"] == "gateway_ambiguous_path"

            # HTTP/1.0 refused before forwarding.
            st, _, body = await _raw_http(p1, _get(p1, cap, "/v1/messages", version="HTTP/1.0"))
            assert st == 505
            assert json.loads(body)["error"] == "gateway_http_version_unsupported"

            # Disallowed methods / non-origin-form -> 403.
            for method in ("PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"):
                st, hdrs, body = await _raw_http(p1, _get(p1, cap, "/v1/messages", method=method))
                assert st == 403, method
                assert json.loads(body)["error"] == "gateway_method_not_allowed"
                assert hdrs.get("allow") == ["GET, HEAD, POST"]
            st, _, body = await _raw_http(
                p1, _get(p1, cap, "gateway.corp.example:443", method="CONNECT")
            )
            assert st == 403
            st, _, body = await _raw_http(p1, _get(p1, cap, "*", method="GET"))
            assert st == 403
            assert json.loads(body)["error"] == "gateway_origin_form_required"
            assert len(upstream.received) == hits


def test_fix29_validate_request_target_rejects_percent25_only() -> None:
    assert gateway_proxy.validate_request_target(b"/v1/%61dmin")[2] == "/v1/admin"
    with pytest.raises(gateway_proxy.GatewayProxyError):
        gateway_proxy.validate_request_target(b"/v1/%25")
    assert gateway_proxy._matches_segment_prefix("/ADMIN/x", "/admin", case_insensitive=True)
    assert not gateway_proxy._matches_segment_prefix("/ADMIN/x", "/admin")
    assert not gateway_proxy._matches_segment_prefix("/administrator", "/admin", case_insensitive=True)


def test_fix29_connect_authority_brackets_ipv6() -> None:
    fmt = gateway_connect.format_connect_authority
    assert fmt("::1", 443) == "[::1]:443"
    assert fmt("2001:db8::1", 8443) == "[2001:db8::1]:8443"
    assert fmt("[2001:db8::1]", 443) == "[2001:db8::1]:443"
    assert fmt("93.184.216.34", 443) == "93.184.216.34:443"
    assert fmt("connect-broker.corp.example", 443) == "connect-broker.corp.example:443"


@_async_test
async def test_fix29_dial_via_http_proxy_brackets_ipv6_target() -> None:
    async with _ConnectEndpoint() as proxy:
        reader, writer = await gateway_connect._dial_via_http_proxy(proxy.url, "2001:db8::7", 443, timeout=5.0)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        await asyncio.sleep(0.05)
        assert proxy.request_lines[-1] == "CONNECT [2001:db8::7]:443 HTTP/1.1"
        # Positive control: DNS names stay unbracketed.
        _r, w2 = await gateway_connect._dial_via_http_proxy(proxy.url, "public.corp.example", 443, timeout=5.0)
        w2.close()
        with contextlib.suppress(Exception):
            await w2.wait_closed()
        await asyncio.sleep(0.05)
        assert proxy.request_lines[-1] == "CONNECT public.corp.example:443 HTTP/1.1"


def test_fix29_broker_expected_zone_must_be_printable_ascii() -> None:
    ok = ConnectBrokerConfig(
        broker_url="https://connect-broker.corp.example",
        zone_header="X-Corp-Zone",
        expected_zone="zone-prod 1",
    )
    assert ok.expected_zone == "zone-prod 1"
    for bad in ("zone-\u00e9", "zone\u200b", "z\u2028"):
        with pytest.raises(ValueError, match="gateway_config_invalid"):
            ConnectBrokerConfig(
                broker_url="https://connect-broker.corp.example",
                zone_header="X-Corp-Zone",
                expected_zone=bad,
            )


# ---------------------------------------------------------------------------
# FIX-26: zone echo default, 101 refusal, Step C SNI + DNS rebinding
# ---------------------------------------------------------------------------


def test_fix26_require_zone_echo_defaults_true_and_fails_closed() -> None:
    cfg = ConnectBrokerConfig(
        broker_url="https://connect-broker.corp.example",
        zone_header="X-Corp-Zone",
        expected_zone="prod",
    )
    assert cfg.require_zone_echo is True
    # Without zone metadata the default refuses; operators must opt out explicitly.
    with pytest.raises(ValueError, match="require_zone_echo"):
        ConnectBrokerConfig(broker_url="https://connect-broker.corp.example")
    opt_out = ConnectBrokerConfig(broker_url="https://connect-broker.corp.example", require_zone_echo=False)
    assert opt_out.require_zone_echo is False
    # Sidecar wire format defaults to True as well.
    parsed = gateway_sidecar.deserialize_connect_config(
        {
            "broker": {
                "broker_url": "https://connect-broker.corp.example",
                "zone_header": "X-Corp-Zone",
                "expected_zone": "prod",
            }
        }
    )
    assert parsed.broker is not None and parsed.broker.require_zone_echo is True


@_async_test
async def test_fix26_connect_broker_101_refused_200_accepted(tmp_path: Path) -> None:
    cert_path, key_path = _make_tls_pair(tmp_path, "broker-101")
    srv_ssl = _server_ssl(cert_path, key_path)
    for status, expect_ok in ((200, True), (101, False)):
        async with _ConnectEndpoint(
            ssl_ctx=srv_ssl, status=status, zone_header="X-Corp-Zone", zone_value="z"
        ) as broker:
            cfg = ConnectRelayConfig(
                broker=ConnectBrokerConfig(
                    broker_url=broker.url,
                    zone_header="X-Corp-Zone",
                    expected_zone="z",
                    ca_bundle_path=str(cert_path),
                ),
                run_allowed_hosts=("allowed.corp.example",),
            )
            async with ConnectRelayServer(cfg, StaticTokenProvider("tok-101")) as relay:
                req = f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n{_cap_auth(relay)}\r\n".encode()
                if expect_ok:
                    r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                    w.write(req)
                    await w.drain()
                    assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5.0)).startswith(b"HTTP/1.1 200 ")
                    ch = _client_hello("allowed.corp.example")
                    w.write(ch)
                    await w.drain()
                    assert await asyncio.wait_for(r.readexactly(5 + len(ch)), 5.0) == b"ECHO:" + ch
                    w.close()
                else:
                    st, _, body = await _raw_http(relay.port, req)
                    assert st == 502
                    assert json.loads(body)["error"] == "gateway_broker_rejected"
                    assert broker.payloads == []


@_async_test
async def test_fix26_step_c_sni_peek_blocks_mismatch_fronting_and_non_tls() -> None:
    async with _ConnectEndpoint() as host_proxy:
        async def dns(host: str, _port: int) -> list[str]:
            return {"public.corp.example": ["93.184.216.34"]}[host]

        cfg = ConnectRelayConfig(
            broker=None,
            blocked_hosts=("api.anthropic.com", ".chatgpt.com"),
            unlisted_hosts="upstream",
            captured_proxy=host_proxy.url,
            dns_resolver=dns,
            client_hello_timeout=2.0,
        )
        async with ConnectRelayServer(cfg, StaticTokenProvider("never-leaks")) as relay:
            connect = (
                f"CONNECT public.corp.example:443 HTTP/1.1\r\nHost: public.corp.example:443\r\n{_cap_auth(relay)}\r\n"
            ).encode()

            # Positive control: matching SNI tunnels through to the vetted IP.
            r, w = await asyncio.open_connection("127.0.0.1", relay.port)
            w.write(connect)
            await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5.0)).startswith(b"HTTP/1.1 200 ")
            good = _client_hello("public.corp.example")
            w.write(good)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(5 + len(good)), 5.0) == b"ECHO:" + good
            w.close()
            assert host_proxy.payloads == [good]

            # Negatives: SNI fronting to a blocked inference host, plain mismatch,
            # missing SNI, and non-TLS bytes -> tunnel closed, zero bytes forwarded.
            for bad in (
                _client_hello("api.anthropic.com"),
                _client_hello("files.chatgpt.com"),
                _client_hello("other.corp.example"),
                _client_hello(None),
                b"GET / HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n",
            ):
                r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                w.write(connect)
                await w.drain()
                assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5.0)).startswith(b"HTTP/1.1 200 ")
                w.write(bad)
                await w.drain()
                assert await asyncio.wait_for(r.read(), 5.0) == b""
                w.close()
            assert host_proxy.payloads == [good]


@_async_test
async def test_fix26_step_c_resolves_once_and_dials_vetted_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    answers = iter([["93.184.216.34"], ["127.0.0.1"], ["127.0.0.1"]])

    async def rebinding_dns(host: str, _port: int) -> list[str]:
        calls.append(host)
        return next(answers)

    async with _ConnectEndpoint() as host_proxy:
        cfg = ConnectRelayConfig(
            unlisted_hosts="upstream",
            captured_proxy=host_proxy.url,
            dns_resolver=rebinding_dns,
        )
        async with ConnectRelayServer(cfg, StaticTokenProvider("tok")) as relay:
            r, w = await asyncio.open_connection("127.0.0.1", relay.port)
            w.write(
                f"CONNECT rebind.corp.example:443 HTTP/1.1\r\nHost: rebind.corp.example:443\r\n{_cap_auth(relay)}\r\n".encode()
            )
            await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5.0)).startswith(b"HTTP/1.1 200 ")
            ch = _client_hello("rebind.corp.example")
            w.write(ch)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(5 + len(ch)), 5.0) == b"ECHO:" + ch
            w.close()
            # Exactly ONE resolution per CONNECT, and the proxy is asked for the vetted IP.
            assert calls == ["rebind.corp.example"]
            assert host_proxy.request_lines == ["CONNECT 93.184.216.34:443 HTTP/1.1"]

            # Negative control: the rebinding answer (loopback) is refused with 403.
            st, _, body = await _raw_http(
                relay.port,
                f"CONNECT rebind.corp.example:443 HTTP/1.1\r\nHost: rebind.corp.example:443\r\n{_cap_auth(relay)}\r\n".encode(),
            )
            assert st == 403
            assert json.loads(body)["error"] == "gateway_ssrf_blocked"
            assert len(host_proxy.request_lines) == 1

    # Direct path (no host proxy): dial the vetted IP, never the hostname.
    dialed: list[tuple[Any, Any]] = []

    async def fake_open_connection(host: Any, port: Any, **_kw: Any) -> Any:
        dialed.append((host, port))
        raise OSError("no network in tests")

    async def mixed_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    monkeypatch.setattr(gateway_connect.asyncio, "open_connection", fake_open_connection)
    relay2 = ConnectRelayServer(ConnectRelayConfig(unlisted_hosts="upstream", dns_resolver=mixed_dns))
    with pytest.raises(gateway_connect.ConnectRelayError) as exc_info:
        await relay2._dial_unlisted_upstream("direct.corp.example")
    assert exc_info.value.code == "gateway_upstream_unreachable"
    assert dialed == [("93.184.216.34", 443)]

    async def partial_private(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.5"]

    relay3 = ConnectRelayServer(ConnectRelayConfig(unlisted_hosts="upstream", dns_resolver=partial_private))
    with pytest.raises(gateway_connect.ConnectRelayError) as exc_info:
        await relay3._dial_unlisted_upstream("mixed.corp.example")
    assert exc_info.value.code == "gateway_ssrf_blocked"
    assert len(dialed) == 1


# ---------------------------------------------------------------------------
# FIX-26: Linux /proc/net/tcp + NETLINK_SOCK_DIAG hygiene
# ---------------------------------------------------------------------------


def _procfs_row(idx: int, peer_port: int, local_port: int, state: str, uid: int, inode: int) -> str:
    lo = f"{struct.unpack('=I', socket.inet_aton('127.0.0.1'))[0]:08X}"
    return (
        f"{idx:4d}: {lo}:{peer_port:04X} {lo}:{local_port:04X} {state} 00000000:00000000 "
        f"00:00000000 00000000 {uid:5d} 0 {inode} 1 0000000000000000 20 4 30 10 -1"
    )


def _patch_proc_net_tcp(monkeypatch: pytest.MonkeyPatch, content: str | BaseException) -> None:
    orig = Path.read_text

    def fake_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.as_posix() == "/proc/net/tcp":
            if isinstance(content, BaseException):
                raise content
            return content
        return orig(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fake_read_text)


def test_fix26_procfs_ignores_time_wait_and_inode_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    rows = [
        header,
        _procfs_row(0, 50000, 40000, "06", 0, 0),  # TIME_WAIT
        _procfs_row(1, 50000, 40000, "01", 1234, 0),  # inode 0 (orphaned)
        _procfs_row(2, 50000, 40000, "01", 1000, 98765),  # live ESTABLISHED
    ]
    _patch_proc_net_tcp(monkeypatch, "\n".join(rows) + "\n")
    assert gateway_connect._linux_lookup_tcp_procfs(50000, 40000) == (1000, 98765)
    _patch_proc_net_tcp(monkeypatch, "\n".join(rows[:3]) + "\n")
    assert gateway_connect._linux_lookup_tcp_procfs(50000, 40000) is None


def test_fix26_procfs_permission_error_is_503_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_proc_net_tcp(monkeypatch, PermissionError(errno.EACCES, "denied"))
    with pytest.raises(BrowserProxyUnsupportedError) as exc_info:
        gateway_connect._linux_lookup_tcp_procfs(50000, 40000)
    assert exc_info.value.status == 503

    def netlink_down(_pp: int, _lp: int) -> Any:
        raise OSError("netlink unavailable")

    monkeypatch.setattr(gateway_connect, "_linux_lookup_tcp_netlink", netlink_down)
    with pytest.raises(BrowserProxyUnsupportedError):
        gateway_connect._linux_lookup_loopback_uid_inode(50000, 40000)
    # Positive control: other OSErrors (e.g. ENOENT) are a plain "not found".
    _patch_proc_net_tcp(monkeypatch, FileNotFoundError(errno.ENOENT, "gone"))
    assert gateway_connect._linux_lookup_tcp_procfs(50000, 40000) is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux peer lookup dispatch")
@_async_test
async def test_fix26_gui_peer_uid_unreadable_proc_net_tcp_returns_503(monkeypatch: pytest.MonkeyPatch) -> None:
    def netlink_down(_pp: int, _lp: int) -> Any:
        raise OSError("netlink unavailable")

    monkeypatch.setattr(gateway_connect, "_linux_lookup_tcp_netlink", netlink_down)
    _patch_proc_net_tcp(monkeypatch, PermissionError(errno.EACCES, "denied"))
    cfg = ConnectRelayConfig(gui_connect_allowed_hosts=("gui.corp.example",), auth_mode="peer_uid")
    async with ConnectRelayServer(cfg, StaticTokenProvider("tok")) as relay:
        st, _, body = await _raw_http(
            relay.port, b"CONNECT gui.corp.example:443 HTTP/1.1\r\nHost: gui.corp.example:443\r\n\r\n"
        )
        assert st == 503
        assert json.loads(body)["error"] == "gateway_browser_proxy_unsupported"


class _FakeNetlinkSocket:
    def __init__(self, response: bytes, sent: list[bytes]) -> None:
        self._response = response
        self._sent = sent

    def settimeout(self, _t: float) -> None:
        return None

    def send(self, data: bytes) -> int:
        self._sent.append(data)
        return len(data)

    def recv(self, _n: int) -> bytes:
        return self._response

    def close(self) -> None:
        return None


def _netlink_response(state: int, uid: int, inode: int) -> bytes:
    msg = struct.pack("=BBBB", socket.AF_INET, state, 0, 0) + b"\x00" * 48 + struct.pack("=IIIII", 0, 0, 0, uid, inode)
    return struct.pack("=IHHII", 16 + len(msg), 20, 0, 1, 0) + msg


def test_fix26_netlink_ignores_time_wait_and_inode_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gateway_connect.socket, "AF_NETLINK", 16, raising=False)
    sent: list[bytes] = []
    for (state, uid, inode), expected in (
        ((1, 1000, 4242), (1000, 4242)),  # positive control: ESTABLISHED
        ((6, 1000, 4242), None),  # TIME_WAIT
        ((1, 1000, 0), None),  # inode 0
    ):
        resp = _netlink_response(state, uid, inode)
        monkeypatch.setattr(
            gateway_connect.socket, "socket", lambda *a, _r=resp, **k: _FakeNetlinkSocket(_r, sent)
        )
        assert gateway_connect._linux_lookup_tcp_netlink(50000, 40000) == expected
    states_mask = struct.unpack_from("=I", sent[0], 16 + 4)[0]
    assert states_mask & (1 << 6) == 0
    assert states_mask & (1 << 1) != 0


# ---------------------------------------------------------------------------
# FIX-07: macOS net.inet.tcp.pcblist_n binary ABI
# ---------------------------------------------------------------------------

_XINPCB_N_SIZE = 104  # sizeof(struct xinpcb_n) under #pragma pack(4)
_XSOCKET_N_SIZE = 104  # sizeof(struct xsocket_n) under #pragma pack(4)


def _roundup64(n: int) -> int:
    return (n + 7) & ~7


def _xinpgen(count: int) -> bytes:
    return struct.pack("=IIQQ", 24, count, 7, 9)


def _xinpcb_n(inpp: int, lport: int, fport: int, *, vflag: int = 0x1, laddr: str = "127.0.0.1", faddr: str = "127.0.0.1") -> bytes:
    buf = bytearray(_XINPCB_N_SIZE)
    struct.pack_into("=IIQ", buf, 0, _XINPCB_N_SIZE, 0x10, inpp)
    struct.pack_into("=HH", buf, 16, socket.htons(fport), socket.htons(lport))
    struct.pack_into("=Q", buf, 20, 0xDEAD0000BEEF)  # inp_ppcb
    struct.pack_into("=Q", buf, 28, 123)  # inp_gencnt
    buf[44] = vflag
    buf[45] = 64
    buf[46] = socket.IPPROTO_TCP
    buf[60:64] = socket.inet_aton(faddr)
    buf[76:80] = socket.inet_aton(laddr)
    return bytes(buf)


def _xsocket_n(so_pcb: int, uid: int, *, oobmark: int = 4242, pgid: int = 31337) -> bytes:
    buf = bytearray(_XSOCKET_N_SIZE)
    struct.pack_into("=IIQ", buf, 0, _XSOCKET_N_SIZE, 0x01, 0xFFFF8000AAAA0000)
    struct.pack_into("=h", buf, 16, socket.SOCK_STREAM)
    struct.pack_into("=Q", buf, 28, so_pcb)
    struct.pack_into("=ii", buf, 36, socket.IPPROTO_TCP, socket.AF_INET)
    struct.pack_into("=i", buf, 56, pgid)
    struct.pack_into("=I", buf, 60, oobmark)
    struct.pack_into("=I", buf, 64, uid)
    struct.pack_into("=i", buf, 68, 999)  # so_last_pid
    return bytes(buf)


def _aux(kind: int, size: int) -> bytes:
    buf = bytearray(size)
    struct.pack_into("=II", buf, 0, size, kind)
    return bytes(buf)


def _pcb_group(inpp: int, lport: int, fport: int, uid: int, **kw: Any) -> bytes:
    """Kernel order: XSO_INPCB, XSO_SOCKET, RCVBUF, SNDBUF, STATS, TCPCB (each ROUNDUP64)."""
    parts = [
        _xinpcb_n(inpp, lport, fport, **{k: v for k, v in kw.items() if k in ("vflag", "laddr", "faddr")}),
        _xsocket_n(kw.get("so_pcb", inpp), uid),
        _aux(0x02, 36),
        _aux(0x04, 36),
        _aux(0x08, 140),
        _aux(0x20, 196),
    ]
    return b"".join(p + b"\x00" * (_roundup64(len(p)) - len(p)) for p in parts)


def test_fix07_pcblist_n_xinpcb_first_so_uid_at_64() -> None:
    data = (
        _xinpgen(2)
        + _pcb_group(0x1111, 50001, 40000, uid=501)  # decoy (different peer port)
        + _pcb_group(0x2222, 50000, 40000, uid=777)  # the connection we look up
        + _xinpgen(2)
    )
    assert gateway_connect._parse_darwin_pcblist_n(data, 50000, 40000) == 777
    assert gateway_connect._parse_darwin_pcblist_n(data, 50001, 40000) == 501
    assert gateway_connect._parse_darwin_pcblist_n(data, 50002, 40000) is None


def test_fix07_pcblist_n_so_pcb_must_match_xi_inpp() -> None:
    data = _xinpgen(1) + _pcb_group(0x3333, 50000, 40000, uid=777, so_pcb=0x4444) + _xinpgen(1)
    assert gateway_connect._parse_darwin_pcblist_n(data, 50000, 40000) is None
    good = _xinpgen(1) + _pcb_group(0x3333, 50000, 40000, uid=777) + _xinpgen(1)
    assert gateway_connect._parse_darwin_pcblist_n(good, 50000, 40000) == 777


def test_fix07_pcblist_n_trailing_xinpgen_never_parsed_as_record() -> None:
    # Matched XSO_INPCB whose XSO_SOCKET is missing; the trailing xinpgen's count
    # field (1) equals XSO_SOCKET and must NOT be read as a socket record.
    inpcb = _xinpcb_n(0x5555, 50000, 40000)
    tail = struct.pack("=IIQQ", 24, 0x01, 0x5555, 777)
    data = _xinpgen(1) + inpcb + tail
    assert gateway_connect._parse_darwin_pcblist_n(data, 50000, 40000) is None
    # Truncated record (length past the buffer) also stops the walk.
    truncated = _xinpgen(1) + _pcb_group(0x6666, 50000, 40000, uid=777)[:150]
    assert gateway_connect._parse_darwin_pcblist_n(truncated, 50000, 40000) is None


def test_fix07_pcblist_n_ipv6_only_and_non_loopback_rejected() -> None:
    v6 = _xinpgen(1) + _pcb_group(0x7777, 50000, 40000, uid=777, vflag=0x2) + _xinpgen(1)
    assert gateway_connect._parse_darwin_pcblist_n(v6, 50000, 40000) is None
    remote = _xinpgen(1) + _pcb_group(0x8888, 50000, 40000, uid=777, faddr="10.0.0.9") + _xinpgen(1)
    assert gateway_connect._parse_darwin_pcblist_n(remote, 50000, 40000) is None



# Claim: the listener variant finds the IPv4 TCP listener on a port, bound to
# 127.0.0.1 or to 0.0.0.0, and ignores an established connection on the same
# local port, an IPv6-only PCB and a listener on another port.
def test_pcblist_n_listener_matches_only_the_ipv4_listener() -> None:
    data = (
        _xinpgen(4)
        + _pcb_group(0x1010, 50000, 40000, uid=501)  # established on the same local port
        + _pcb_group(0x2020, 50000, 0, uid=777, faddr="0.0.0.0")  # listener on 127.0.0.1
        + _pcb_group(0x3030, 50001, 0, uid=888, laddr="0.0.0.0", faddr="0.0.0.0")  # listener on any
        + _pcb_group(0x4040, 50002, 0, uid=999, vflag=0x2, faddr="0.0.0.0")  # IPv6-only listener
        + _xinpgen(4)
    )
    assert gateway_connect._parse_darwin_pcblist_n_listener(data, 50000) == 777
    assert gateway_connect._parse_darwin_pcblist_n_listener(data, 50001) == 888
    assert gateway_connect._parse_darwin_pcblist_n_listener(data, 50002) is None
    assert gateway_connect._parse_darwin_pcblist_n_listener(data, 50003) is None
    # Control: the connection lookup still matches only the established 4-tuple.
    assert gateway_connect._parse_darwin_pcblist_n(data, 50000, 40000) == 501
    assert gateway_connect._parse_darwin_pcblist_n(data, 50000, 0) is None


# Claim: on macOS the live listener lookup reports this process's UID for a
# loopback listener it owns, also after a probe connection to it has closed,
# and reports nothing for a port without a listener.
@pytest.mark.skipif(sys.platform != "darwin", reason="macOS pcblist_n")
def test_darwin_listener_uid_survives_a_closed_probe() -> None:
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        probe = socket.create_connection(("127.0.0.1", port))
        conn, _ = srv.accept()
        conn.close()
        probe.close()
        assert gateway_connect._darwin_lookup_listener_uid(port) == os.getuid()
    assert gateway_connect._darwin_lookup_listener_uid(port) is None



# Claim: on macOS the listener and connection lookups find the sockets of
# another process of the current user, which pcblist_n hides on recent macOS;
# a port nobody listens on stays unknown.
@pytest.mark.skipif(sys.platform != "darwin", reason="macOS libproc")
def test_darwin_lookups_find_another_process_of_the_current_user() -> None:
    import subprocess

    server = subprocess.Popen(
        [sys.executable, "-c",
         "import socket,time\n"
         "s=socket.socket();s.bind(('127.0.0.1',0));s.listen(4)\n"
         "print(s.getsockname()[1],flush=True)\n"
         "c,_=s.accept();time.sleep(30)"],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert server.stdout is not None
        port = int(server.stdout.readline())
        assert gateway_connect._darwin_lookup_listener_uid(port) == os.geteuid()
        with socket.create_connection(("127.0.0.1", port)) as client:
            client_port = client.getsockname()[1]
            deadline = time.monotonic() + 5
            uid = None
            while uid is None and time.monotonic() < deadline:
                uid = gateway_connect._darwin_lookup_peer_uid(port, client_port)
                time.sleep(0.02)
            assert uid == os.geteuid()
    finally:
        server.kill()
        server.wait(timeout=10)
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        free_port = unused.getsockname()[1]
    assert gateway_connect._darwin_lookup_listener_uid(free_port) is None

# Claim: on macOS the listener mode of the process-tree check accepts the
# engine process that owns the loopback listener and refuses another process.
@pytest.mark.skipif(sys.platform != "darwin", reason="macOS libproc")
def test_darwin_tree_check_finds_the_listener_owner() -> None:
    import subprocess

    owner = subprocess.Popen(
        [sys.executable, "-c",
         "import socket,sys,time\n"
         "s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1)\n"
         "print(s.getsockname()[1],flush=True);time.sleep(30)"],
        stdout=subprocess.PIPE, text=True,
    )
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert owner.stdout is not None
        port = int(owner.stdout.readline())
        uid = os.getuid()
        assert gateway_connect._darwin_verify_child_tree_peer(port, 0, owner.pid, uid, listener=True)
        assert not gateway_connect._darwin_verify_child_tree_peer(port, 0, other.pid, uid, listener=True)
        # Control: the connection mode does not mistake the listener for a connection.
        assert not gateway_connect._darwin_verify_child_tree_peer(port, 0, owner.pid, uid)
    finally:
        for child in (owner, other):
            child.kill()
            child.wait(timeout=10)

def _fake_sysctl(data_versions: list[bytes], fail_with: list[int]) -> tuple[Callable[[Any, Any], tuple[int, int]], list[str]]:
    log: list[str] = []
    state = {"version": 0, "fills": 0}

    def call(buf: Any, size: Any) -> tuple[int, int]:
        data = data_versions[min(state["version"], len(data_versions) - 1)]
        if buf is None:
            log.append("size")
            size.value = len(data)
            return 0, 0
        log.append("fill")
        idx = state["fills"]
        state["fills"] += 1
        if idx < len(fail_with):
            state["version"] += 1
            return -1, fail_with[idx]
        ctypes.memmove(buf, data, len(data))
        size.value = len(data)
        return 0, 0

    return call, log


def test_fix07_pcblist_n_enomem_retried_once() -> None:
    small = _xinpgen(1) + _pcb_group(0x1, 50001, 40000, uid=501) + _xinpgen(1)
    grown = _xinpgen(2) + _pcb_group(0x1, 50001, 40000, uid=501) + _pcb_group(0x2, 50000, 40000, uid=777) + _xinpgen(2)
    call, log = _fake_sysctl([small, grown], [errno.ENOMEM])
    assert gateway_connect._darwin_lookup_peer_uid(50000, 40000, sysctl_call=call) == 777
    assert log == ["size", "fill", "size", "fill"]

    call2, log2 = _fake_sysctl([small, grown], [errno.ENOMEM, errno.ENOMEM])
    with pytest.raises(BrowserProxyUnsupportedError):
        gateway_connect._darwin_lookup_peer_uid(50000, 40000, sysctl_call=call2)
    assert log2 == ["size", "fill", "size", "fill"]

    call3, _ = _fake_sysctl([small], [errno.EPERM])
    with pytest.raises(BrowserProxyUnsupportedError):
        gateway_connect._darwin_lookup_peer_uid(50000, 40000, sysctl_call=call3)


# ---------------------------------------------------------------------------
# FIX-08: macOS proc_listchildpids returns a PID COUNT
# ---------------------------------------------------------------------------


class _FakeFn:
    def __init__(self, impl: Callable[..., int]) -> None:
        self._impl = impl
        self.argtypes: Any = None
        self.restype: Any = None
        self.calls: list[tuple[Any, ...]] = []

    def __call__(self, *args: Any) -> int:
        self.calls.append(args)
        return self._impl(*args)


class _FakeLibproc:
    """Mimics real libproc: proc_listchildpids returns the NUMBER of PIDs."""

    def __init__(self, children: dict[int, list[int]], *, overreport: int = 0) -> None:
        self._children = children
        self._overreport = overreport
        self.proc_listchildpids = _FakeFn(self._listchildpids)
        self.proc_pidinfo = _FakeFn(lambda *a: 0)
        self.proc_pidfdinfo = _FakeFn(lambda *a: 0)
        self.proc_listpids = _FakeFn(lambda *a: 0)

    def _listchildpids(self, pid: int, buf: Any, size: int) -> int:
        kids = self._children.get(pid, [])
        if buf is None:
            return len(kids)
        cap = size // 4
        for i, k in enumerate(kids[:cap]):
            buf[i] = k
        return len(kids) + self._overreport


def test_fix08_proc_listchildpids_count_not_bytes() -> None:
    lib = _FakeLibproc({100: [101, 102, 103], 101: [104], 104: [105]})
    assert gateway_connect._darwin_list_child_pids(lib, 100) == [101, 102, 103]
    # Old `got // 4` logic would have yielded 0 children for got=3.
    assert 3 // 4 == 0
    sizing, fill = lib.proc_listchildpids.calls[0], lib.proc_listchildpids.calls[1]
    assert sizing[1] is None and sizing[2] == 0
    assert fill[2] == 4 * max(3 + 16, 64)

    uids = {100: 501, 101: 501, 102: 501, 103: 0, 104: 501, 105: 501}
    tree = gateway_connect._darwin_collect_child_tree(lib, 100, 501, uids.get)
    assert tree == {100, 101, 102, 104, 105}  # 103 (other uid) excluded
    assert gateway_connect._darwin_collect_child_tree(lib, 100, 999, uids.get) == set()


def test_fix08_proc_listchildpids_overreport_bounded_and_argtypes_declared() -> None:
    lib = _FakeLibproc({1: list(range(2, 72))}, overreport=500)
    kids = gateway_connect._darwin_list_child_pids(lib, 1)
    assert kids == list(range(2, 72))
    gateway_connect._darwin_bind_libproc(lib)
    assert lib.proc_listchildpids.argtypes == [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    assert lib.proc_listchildpids.restype is ctypes.c_int
    assert lib.proc_pidinfo.argtypes[2] is ctypes.c_uint64
    assert lib.proc_pidfdinfo.restype is ctypes.c_int
    assert lib.proc_listpids.argtypes == [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
    assert lib.proc_listpids.restype is ctypes.c_int


class _FakeListpids:
    """proc_listpids returns a BYTE count for both the sizing and the fill call."""

    def __init__(self, pids: list[int], *, overreport_bytes: int = 0) -> None:
        self.pids = pids
        self.overreport_bytes = overreport_bytes
        self.calls: list[tuple[int, int, int]] = []
        self.proc_listpids = _FakeFn(self._listpids)

    def _listpids(self, kind: int, info: int, buf: Any, size: int) -> int:
        self.calls.append((kind, info, size))
        if buf is None:
            return 4 * len(self.pids)
        for i, pid in enumerate(self.pids[: size // 4]):
            buf[i] = pid
        return 4 * len(self.pids) + self.overreport_bytes


# Claim: the current-user PID listing reads proc_listpids as a byte count,
# filters by the effective UID, skips empty slots and stays inside the buffer
# when the kernel over-reports.
def test_current_uid_pids_reads_a_byte_count_and_skips_empty_slots(monkeypatch: pytest.MonkeyPatch) -> None:
    # The listing itself is macOS-only; a fixed effective UID lets the parsing run on every host.
    monkeypatch.setattr(gateway_connect.os, "geteuid", lambda: 501, raising=False)
    lib = _FakeListpids([0, 41, 42, 0, 43], overreport_bytes=4096)
    assert gateway_connect._darwin_current_uid_pids(lib) == [41, 42, 43]
    sizing, fill = lib.calls
    assert sizing == (gateway_connect._PROC_UID_ONLY, 501, 0)
    assert fill[2] == 4 * (5 + 64)


# ---------------------------------------------------------------------------
# FIX-30: explicit 64-bit Win32 prototypes (exercised with fake WinDLLs)
# ---------------------------------------------------------------------------


class _FakeWinFn:
    def __init__(self, impl: Callable[..., Any]) -> None:
        self._impl = impl
        self.argtypes: Any = None
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._impl(*args)


class _FakeWinDLL:
    registry: dict[str, _FakeWinDLL] = {}
    impls: dict[str, dict[str, Callable[..., Any]]] = {}

    def __init__(self, name: str, use_last_error: bool = False) -> None:
        assert use_last_error is True
        self._name = name
        self._fns: dict[str, _FakeWinFn] = {}
        _FakeWinDLL.registry[name] = self

    def __getattr__(self, item: str) -> _FakeWinFn:
        if item.startswith("_"):
            raise AttributeError(item)
        fns = self.__dict__["_fns"]
        if item not in fns:
            impl = _FakeWinDLL.impls.get(self.__dict__["_name"], {}).get(item, lambda *a: 0)
            fns[item] = _FakeWinFn(impl)
        return fns[item]


def _tcp_table(rows: list[tuple[int, int, int, int]]) -> bytes:
    lo = struct.unpack("<I", socket.inet_aton("127.0.0.1"))[0]
    out = struct.pack("<I", len(rows))
    for state, lport, rport, pid in rows:
        out += struct.pack("<6I", state, lo, socket.htons(lport), lo, socket.htons(rport), pid)
    return out


def test_fix30_fix26_windows_tcp_table_prototypes_and_time_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    from ctypes import wintypes

    table = _tcp_table([(11, 50000, 40000, 111), (5, 50000, 40000, 0), (5, 50000, 40000, 222)])

    def get_table(buf: Any, size_ref: Any, *_rest: Any) -> int:
        size = size_ref._obj
        if buf is None:
            size.value = len(table)
            return 122  # ERROR_INSUFFICIENT_BUFFER
        ctypes.memmove(buf, table, len(table))
        size.value = len(table)
        return 0

    _FakeWinDLL.registry = {}
    _FakeWinDLL.impls = {"iphlpapi": {"GetExtendedTcpTable": get_table}}
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", _FakeWinDLL, raising=False)
    # TIME_WAIT (pid 111) and pid-0 rows are skipped; the live owner is returned.
    assert gateway_connect._windows_lookup_loopback_owner_pid(50000, 40000) == 222
    ip = _FakeWinDLL.registry["iphlpapi"]
    assert ip.GetExtendedTcpTable.restype is wintypes.DWORD
    assert ip.GetExtendedTcpTable.argtypes[0] is ctypes.c_void_p
    k32 = _FakeWinDLL.registry["kernel32"]
    assert k32.OpenProcess.restype is wintypes.HANDLE
    assert k32.CreateToolhelp32Snapshot.restype is wintypes.HANDLE
    assert k32.CloseHandle.argtypes == [wintypes.HANDLE]
    adv = _FakeWinDLL.registry["advapi32"]
    assert adv.OpenProcessToken.argtypes[0] is wintypes.HANDLE
    assert adv.GetTokenInformation.restype is wintypes.BOOL


def test_fix30_windows_snapshot_invalid_handle_compared_untruncated(monkeypatch: pytest.MonkeyPatch) -> None:
    invalid = ctypes.c_void_p(-1).value
    _FakeWinDLL.registry = {}
    _FakeWinDLL.impls = {"kernel32": {"CreateToolhelp32Snapshot": lambda *a: invalid}}
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", _FakeWinDLL, raising=False)
    with pytest.raises(BrowserProxyUnsupportedError):
        gateway_connect._windows_collect_child_tree(4242)

    # Positive control: a valid snapshot walks parent/child entries.
    entries = [(4242, 1), (4243, 4242), (4244, 4243), (9999, 1)]

    def first(_snap: Any, entry_ref: Any) -> int:
        entry = entry_ref._obj
        entry.th32ProcessID, entry.th32ParentProcessID = entries[0]
        state["i"] = 1
        return 1

    def nxt(_snap: Any, entry_ref: Any) -> int:
        if state["i"] >= len(entries):
            return 0
        entry = entry_ref._obj
        entry.th32ProcessID, entry.th32ParentProcessID = entries[state["i"]]
        state["i"] += 1
        return 1

    state = {"i": 0}
    _FakeWinDLL.impls = {
        "kernel32": {
            "CreateToolhelp32Snapshot": lambda *a: 0x1234_5678_9ABC,
            "Process32FirstW": first,
            "Process32NextW": nxt,
        }
    }
    assert gateway_connect._windows_collect_child_tree(4242) == {4242, 4243, 4244}


def test_fix30_sidecar_windows_incarnation_prototypes(monkeypatch: pytest.MonkeyPatch) -> None:
    from ctypes import wintypes

    def get_exit(_h: Any, code_ref: Any) -> int:
        code_ref._obj.value = 259  # STILL_ACTIVE
        return 1

    def get_times(_h: Any, creation: Any, *_rest: Any) -> int:
        creation._obj.value = 133_000_000_000_000_000
        return 1

    _FakeWinDLL.registry = {}
    _FakeWinDLL.impls = {
        "kernel32": {
            "OpenProcess": lambda *a: 0x7FFF_0000_1234,
            "GetExitCodeProcess": get_exit,
            "WaitForSingleObject": lambda *a: 0x00000102,  # WAIT_TIMEOUT (still alive)
            "GetProcessTimes": get_times,
            "CloseHandle": lambda *a: 1,
        }
    }
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", _FakeWinDLL, raising=False)
    monkeypatch.setattr(gateway_sidecar, "_windows_current_user_sid_str", lambda: "S-1-5-21-1001")
    monkeypatch.setattr(gateway_sidecar, "_windows_process_token_sid_str", lambda _h: "S-1-5-21-1001")
    inc = gateway_sidecar._windows_process_incarnation(4242)
    assert inc == {
        "pid": 4242,
        "start_time": {"kind": "win32-creation-filetime", "ticks": "133000000000000000"},
    }
    k32 = _FakeWinDLL.registry["kernel32"]
    assert k32.OpenProcess.restype is wintypes.HANDLE
    assert k32.GetExitCodeProcess.argtypes[0] is wintypes.HANDLE
    assert k32.WaitForSingleObject.argtypes[0] is wintypes.HANDLE
    assert k32.CloseHandle.argtypes == [wintypes.HANDLE]
    assert k32.GetProcessTimes.restype is wintypes.BOOL
    # Mismatched owner SID fails closed (returns None).
    monkeypatch.setattr(gateway_sidecar, "_windows_process_token_sid_str", lambda _h: "S-1-5-21-9999")
    assert gateway_sidecar._windows_process_incarnation(4242) is None


# ---------------------------------------------------------------------------
# FIX-23: .epoch pinning for :p1 / :p2
# ---------------------------------------------------------------------------


def _write_epoch(path: Path, epoch: int, gen: int, revoked: bool = False) -> None:
    # Write through csk's own atomic writer, as `csk gateway login` does. A
    # truncate-and-write could hand a live relay's poll an empty file, which
    # the pin rightly treats as malformed custody and latches as revoked; the
    # writer also waits out the poll's Windows read handle before replacing.
    document = json.dumps({"epoch": epoch, "login_generation": gen, "revoked": revoked})
    gateway_keychain._write_file_0600_atomic(path, document.encode("utf-8"))


_WINDOWS_SHARING_WINERRORS = frozenset({5, 32})  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION


def _unlink_waiting_for_windows_readers(path: Path, *, timeout: float = 2.0) -> None:
    # A live relay reads `.epoch` in a worker thread every poll, and Windows
    # refuses to delete a file that such a read holds open. The read closes
    # within milliseconds, so retry only those two errors, and only briefly.
    deadline = time.monotonic() + timeout
    while True:
        try:
            path.unlink()
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in _WINDOWS_SHARING_WINERRORS or time.monotonic() >= deadline:
                raise
        time.sleep(0.005)


def _permission_error(winerror: int | None) -> PermissionError:
    exc = PermissionError(errno.EACCES, "simulated holder")
    if winerror is not None:
        exc.winerror = winerror  # set by Windows from the API error; absent on POSIX
    return exc


# Claim: the test-side delete waits out only the two Windows sharing errors a
# relay poll can cause, gives up at its deadline, and lets any other
# PermissionError through on the first attempt, so it cannot hide a real
# refusal. Simulated with a patched Path.unlink; real Windows handles are
# exercised by the relay tests below on the Windows CI lanes.
@pytest.mark.parametrize(
    ("winerror", "failures", "expect_deleted", "expect_attempts"),
    [
        (32, 3, True, 4),
        (5, 3, True, 4),
        (32, None, False, None),
        (None, 1, False, 1),
        (13, 1, False, 1),
    ],
)
def test_epoch_unlink_helper_retries_only_windows_sharing_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    winerror: int | None,
    failures: int | None,
    expect_deleted: bool,
    expect_attempts: int | None,
) -> None:
    target = tmp_path / "corp.epoch"
    target.write_text("{}", encoding="utf-8")
    real_unlink = Path.unlink
    attempts = {"n": 0}

    def held_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == target:
            attempts["n"] += 1
            if failures is None or attempts["n"] <= failures:
                raise _permission_error(winerror)
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", held_unlink)
    if expect_deleted:
        _unlink_waiting_for_windows_readers(target, timeout=2.0)
    else:
        with pytest.raises(PermissionError):
            _unlink_waiting_for_windows_readers(target, timeout=0.05)
    assert target.exists() is not expect_deleted
    if expect_attempts is not None:
        assert attempts["n"] == expect_attempts
    else:
        assert attempts["n"] > 1  # a held file was retried until the deadline


def test_fix23_epoch_pin_relogin_deletion_and_transient(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    epoch = tmp_path / "corp.epoch"
    _write_epoch(epoch, 3, 2)
    pin = EpochPin(epoch)
    assert pin.prime() is False
    assert pin.pinned == (3, 2)
    _write_epoch(epoch, 3, 2)  # rewrite, same state: positive control
    assert pin.is_revoked() is False
    # Monotonic same-revocation-count advance ((4-3)==(3-2)): out-of-band login heal allowed.
    _write_epoch(epoch, 4, 3)
    assert pin.is_revoked() is False
    # Logout + re-login inside one poll window ((5-3)=2 != (3-2)=1): immediately revoked.
    _write_epoch(epoch, 5, 3)
    assert pin.is_revoked() is True
    _write_epoch(epoch, 3, 2)
    assert pin.is_revoked() is True  # latched

    # Rollback ((3, 2) -> (2, 1), even with identical difference) revokes.
    _write_epoch(epoch, 3, 2)
    pin_rb = EpochPin(epoch)
    assert pin_rb.prime() is False
    _write_epoch(epoch, 2, 1)
    assert pin_rb.is_revoked() is True

    # Non-int / bool fallback revokes on mismatch.
    _write_epoch(epoch, 1, 1)
    pin_bool = EpochPin(epoch)
    assert pin_bool.prime() is False
    epoch.write_text(json.dumps({"epoch": True, "login_generation": 1, "revoked": False}), encoding="utf-8")
    assert pin_bool.is_revoked() is True

    _write_epoch(epoch, 3, 2)
    pin2 = EpochPin(epoch)
    assert pin2.prime() is False
    epoch.unlink()
    assert pin2.is_revoked() is True  # deleted custody state

    # Absent at start (unauthenticated gateway) stays unrevoked.
    pin3 = EpochPin(tmp_path / "missing.epoch")
    assert pin3.prime() is False and pin3.is_revoked() is False

    # Transient EAGAIN never latches revocation.
    _write_epoch(epoch, 1, 1)
    pin4 = EpochPin(epoch)
    assert pin4.prime() is False
    real_open = os.open
    fail_once = {"n": 1}

    def flaky_open(path: Any, flags: int, *args: Any) -> int:
        if str(path) == str(epoch) and fail_once["n"]:
            fail_once["n"] -= 1
            raise OSError(errno.EAGAIN, "try again")
        return real_open(path, flags, *args)

    monkeypatch.setattr(gateway_proxy.os, "open", flaky_open)
    assert pin4.is_revoked() is False
    assert pin4.is_revoked() is False
    assert gateway_proxy._is_revocation_error_code("gateway_epoch_changed")


@_async_test
async def test_fix23_p1_deleted_epoch_revokes_inflight_stream(tmp_path: Path) -> None:
    epoch = tmp_path / "corp.epoch"
    _write_epoch(epoch, 1, 1)
    started = asyncio.Event()
    release = asyncio.Event()

    async def on_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            await writer.drain()
            started.set()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(release.wait(), 10.0)
        finally:
            writer.close()

    srv = await asyncio.start_server(on_conn, "127.0.0.1", 0)
    try:
        cfg = ReverseProxyConfig(
            upstream_base_url=f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}",
            provider_prefixes=("/v1",),
            epoch_file=epoch,
            epoch_poll_interval=0.05,
        )
        # Provider deliberately NOT epoch-aware: revocation must come from the :p1 pin.
        async with ReverseProxyServer(cfg, StaticTokenProvider("tok-epoch")) as proxy:
            r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
            w.write(_get(proxy.port, proxy.capability, "/v1/stream"))
            await w.drain()
            await asyncio.wait_for(started.wait(), 5.0)
            got = bytearray()
            while b"hello" not in got:
                got.extend(await asyncio.wait_for(r.read(4096), 5.0))
            assert not proxy.revoked  # positive control while .epoch is intact
            _unlink_waiting_for_windows_readers(epoch)
            tail = await asyncio.wait_for(r.read(), 3.0)
            assert b"0\r\n\r\n" not in tail
            w.close()
            release.set()
            st, _, body = await _raw_http(proxy.port, _get(proxy.port, proxy.capability, "/v1/stream"))
            assert st == 401
            assert json.loads(body)["error"] == "gateway_session_revoked"
    finally:
        release.set()
        srv.close()
        await srv.wait_closed()


@_async_test
async def test_fix23_p2_relogin_within_poll_window_closes_open_tunnel(tmp_path: Path) -> None:
    epoch = tmp_path / "corp.epoch"
    _write_epoch(epoch, 1, 1)
    cert_path, key_path = _make_tls_pair(tmp_path, "broker-epoch")
    async with _ConnectEndpoint(
        ssl_ctx=_server_ssl(cert_path, key_path), zone_header="X-Corp-Zone", zone_value="z"
    ) as broker:
        cfg = ConnectRelayConfig(
            broker=ConnectBrokerConfig(
                broker_url=broker.url, zone_header="X-Corp-Zone", expected_zone="z", ca_bundle_path=str(cert_path)
            ),
            run_allowed_hosts=("allowed.corp.example",),
            epoch_file=epoch,
            epoch_poll_interval=0.05,
        )
        async with ConnectRelayServer(cfg, StaticTokenProvider("tok")) as relay:
            r, w = await asyncio.open_connection("127.0.0.1", relay.port)
            w.write(
                f"CONNECT allowed.corp.example:443 HTTP/1.1\r\nHost: allowed.corp.example:443\r\n{_cap_auth(relay)}\r\n".encode()
            )
            await w.drain()
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5.0)).startswith(b"HTTP/1.1 200 ")
            ch = _client_hello("allowed.corp.example")
            w.write(ch)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(5 + len(ch)), 5.0) == b"ECHO:" + ch
            _write_epoch(epoch, 1, 1)  # same state: tunnel stays open (positive control)
            await asyncio.sleep(0.2)
            assert not relay.revoked
            _write_epoch(epoch, 3, 2)  # logout + re-login, never marked revoked
            assert await asyncio.wait_for(r.read(), 3.0) == b""
            w.close()
            assert relay.revoked


@_async_test
async def test_fix23_p1_token_manager_same_account_heal_and_fast_logout_relogin(tmp_path: Path) -> None:
    cert_path, key_path = _make_tls_pair(tmp_path, "gw-heal")
    async with _Upstream(_ok_handler, ssl_ctx=_server_ssl(cert_path, key_path)) as upstream:
        gw = gateway_config.parse_gateway_profile(
            "corp",
            {
                "url": upstream.base_url,
                "auth": {
                    "mode": "oauth_device",
                    "issuer": "https://idp.corp.example",
                    "client_id": "csk-cli",
                    "scopes": ["gateway:use"],
                },
                "provider_prefixes": {"anthropic": "/anthropic"},
                "ca_bundle_path": str(cert_path),
            },
        )
        home = tmp_path / "csk-home"
        home.mkdir(mode=0o700)
        store = gateway_keychain.GatewayCredentialStore(home, backend=gateway_keychain.InMemorySecretBackend())
        slot_key = gateway_keychain.slot_key_for_gateway(gw)
        now = time.time()

        def _secret(epoch: int, gen: int, token: str) -> gateway_keychain.GatewaySessionSecret:
            return gateway_keychain.GatewaySessionSecret(
                slot_key=slot_key,
                gateway_id=gw.id,
                epoch=epoch,
                login_generation=gen,
                access_token=token,
                refresh_token=f"rt-{gen}",
                token_type="Bearer",
                expires_at=now + 3600,
                issued_at=now,
                subject="user-1",
                issuer="https://idp.corp.example",
                audience=None,
                granted_scopes=("gateway:use",),
            )

        store.commit_login(gw, _secret(1, 1, "at-1-initial"))
        async with gateway_auth.GatewayTokenManager(
            home, gw, store=store, epoch_poll_interval_seconds=0.05
        ) as mgr:
            cfg = dc_replace(
                ReverseProxyConfig.from_gateway_profile(gw, epoch_file=store.epoch_path(gw.id)),
                epoch_poll_interval=0.05,
            )
            async with ReverseProxyServer(cfg, mgr) as proxy:
                # 1. Baseline request uses initial token.
                st1, _, body1 = await _raw_http(
                    proxy.port, _get(proxy.port, proxy.capability, "/anthropic/v1/messages")
                )
                assert st1 == 200
                assert upstream.received[-1][2]["x-gateway-token"] == "Bearer at-1-initial"
                assert b"at-1-initial" not in body1

                # 2. Out-of-band same-account login heal: (1, 1) -> (2, 2), revoked=False.
                # Wait past multiple poll ticks; BOTH mgr and :p1 MUST stay alive and heal!
                store.commit_login(gw, _secret(2, 2, "at-2-healed"))
                await asyncio.sleep(0.2)
                assert mgr.is_revoked is False
                assert proxy.revoked is False

                st2, _, body2 = await _raw_http(
                    proxy.port, _get(proxy.port, proxy.capability, "/anthropic/v1/messages")
                )
                assert st2 == 200
                assert upstream.received[-1][2]["x-gateway-token"] == "Bearer at-2-healed"
                assert b"at-2-healed" not in body2

                # 3. Fast logout + re-login within one poll window: (2, 2) -> (4, 3), revoked=False.
                # Revocation count changed (0 -> 1), so :p1 MUST immediately revoke!
                store.commit_login(gw, _secret(4, 3, "at-3-after-logout"))
                for _ in range(40):
                    if proxy.revoked and mgr.is_revoked:
                        break
                    await asyncio.sleep(0.05)
                assert proxy.revoked is True
                assert mgr.is_revoked is True

                st3, _, body3 = await _raw_http(
                    proxy.port, _get(proxy.port, proxy.capability, "/anthropic/v1/messages")
                )
                assert st3 == 401
                assert json.loads(body3)["error"] == "gateway_session_revoked"
                assert b"at-3-after-logout" not in body3


# ---------------------------------------------------------------------------
# FIX-12: mandatory sidecar pre-spawn auth
# ---------------------------------------------------------------------------


class _FakeProvider:
    def __init__(self, *, revoked: bool = False, token: str = "tok", error: BaseException | None = None) -> None:
        self._revoked = revoked
        self._token = token
        self._error = error
        self.calls: list[str] = []
        self.watcher_stopped = False

    async def acheck_revoked(self) -> bool:
        self.calls.append("acheck_revoked")
        return self._revoked

    async def get_access_token(self) -> str:
        self.calls.append("get_access_token")
        if self._error is not None:
            raise self._error
        return self._token

    async def stop_revocation_watcher(self) -> None:
        self.watcher_stopped = True


@_async_test
async def test_fix12_verify_pre_spawn_auth_verdicts() -> None:
    ok = _FakeProvider()
    await gateway_sidecar.verify_pre_spawn_auth(ok, "oauth_device")
    assert ok.calls == ["acheck_revoked", "get_access_token"]

    none_mode = _FakeProvider(revoked=True)
    await gateway_sidecar.verify_pre_spawn_auth(none_mode, "none")
    assert none_mode.calls == []

    cases: list[tuple[_FakeProvider, str]] = [
        (_FakeProvider(revoked=True), "gateway_login_required"),
        (_FakeProvider(token=""), "gateway_login_required"),
        (_FakeProvider(error=gateway_auth.GatewayAuthError("gateway_not_authenticated")), "gateway_login_required"),
        (_FakeProvider(error=gateway_auth.GatewayAuthError("gateway_session_revoked")), "gateway_login_required"),
        (_FakeProvider(error=gateway_auth.GatewayAuthError("gateway_unreachable")), "gateway_unreachable"),
        (_FakeProvider(error=RuntimeError("boom")), "gateway_login_required"),
    ]
    for provider, code in cases:
        with pytest.raises(GatewaySidecarError) as exc_info:
            await gateway_sidecar.verify_pre_spawn_auth(provider, "oauth_device")
        assert exc_info.value.code == code
    assert cases[0][0].calls == ["acheck_revoked"]  # revoked: no token fetch


def _acquire_req(idem: str, proxy_cfg: ReverseProxyConfig, **extra: Any) -> dict[str, Any]:
    req: dict[str, Any] = {
        "op": "Acquire",
        "idempotency_token": idem,
        "gateway_id": "corp",
        "holder_pid": os.getpid(),
        "proxy_config": gateway_sidecar.serialize_proxy_config(proxy_cfg),
    }
    req.update(extra)
    return req


@_async_test
async def test_fix12_acquire_refuses_before_binding_listeners(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[str] = []
    real_start = ReverseProxyServer.start

    async def recording_start(self: ReverseProxyServer) -> None:
        started.append("p1")
        await real_start(self)

    monkeypatch.setattr(ReverseProxyServer, "start", recording_start)
    epoch = tmp_path / "corp.epoch"
    _write_epoch(epoch, 1, 1, revoked=True)
    cfg = ReverseProxyConfig(
        upstream_base_url="https://gateway.corp.example", provider_prefixes=("/v1",), epoch_file=epoch
    )
    srv = gateway_sidecar.GatewaySidecarServer()
    resp = await srv.handle_request(_acquire_req("idem-revoked", cfg, static_token="tok", initial_epoch=1))
    assert resp == {"ok": False, "error": "gateway_login_required"}
    assert started == []
    assert srv.active_session_count == 0

    fake = _FakeProvider(error=gateway_auth.GatewayAuthError("gateway_not_authenticated"))
    monkeypatch.setattr(gateway_sidecar, "_build_token_provider_from_request", lambda _r, _p: fake)
    resp = await srv.handle_request(_acquire_req("idem-nologin", cfg))
    assert resp == {"ok": False, "error": "gateway_login_required"}
    assert started == [] and fake.watcher_stopped

    # Positive control: live custody binds listeners and returns a session.
    monkeypatch.setattr(gateway_sidecar, "_build_token_provider_from_request", lambda _r, _p: _FakeProvider())
    _write_epoch(epoch, 1, 1)
    resp = await srv.handle_request(_acquire_req("idem-ok", cfg))
    assert resp["ok"] is True and started == ["p1"]
    await srv.shutdown_all()


def _write_system_gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, auth: dict[str, Any]) -> None:
    sys_cfg = tmp_path / "system-config.json"
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "network": {
                    "route": "gateway",
                    "gateway": "sysgw",
                    "gateways": {
                        "sysgw": {
                            "url": "https://gateway.corp.example",
                            "auth": auth,
                            "provider_prefixes": {"anthropic": "/anthropic"},
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))


@_async_test
async def test_fix12_fix27_real_custody_not_logged_in_refused_and_proxy_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_system_gateway(
        tmp_path,
        monkeypatch,
        {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "csk-cli",
            "scopes": ["gateway:use"],
        },
    )
    home = tmp_path / "home"
    home.mkdir(mode=0o700)

    # FIX-27: captured host proxy reaches GatewayTokenManager.
    mgr = gateway_sidecar._try_build_custody_token_provider(home, "sysgw", proxy_url="http://proxy.corp.example:3128")
    assert isinstance(mgr, gateway_auth.GatewayTokenManager)
    assert mgr.proxy_url == "http://proxy.corp.example:3128"
    await mgr.stop_revocation_watcher()
    cfg = ReverseProxyConfig(
        upstream_base_url="https://gateway.corp.example",
        provider_prefixes=("/anthropic",),
        captured_proxy="http://proxy.corp.example:3128",
    )
    via_req = gateway_sidecar._build_token_provider_from_request({"csk_home": str(home), "gateway_id": "sysgw"}, cfg)
    assert isinstance(via_req, gateway_auth.GatewayTokenManager)
    assert via_req.proxy_url == "http://proxy.corp.example:3128"
    await via_req.stop_revocation_watcher()

    # FIX-12: no login -> refused before any listener binds.
    srv = gateway_sidecar.GatewaySidecarServer()
    resp = await srv.handle_request(
        {
            "op": "Acquire",
            "idempotency_token": "idem-real",
            "gateway_id": "sysgw",
            "holder_pid": os.getpid(),
            "csk_home": str(home),
            "proxy_config": gateway_sidecar.serialize_proxy_config(cfg),
        }
    )
    assert resp == {"ok": False, "error": "gateway_login_required"}
    assert srv.active_session_count == 0


@_async_test
async def test_fix27_config_error_propagates_not_swallowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)

    def untrusted(*_a: Any, **_k: Any) -> Any:
        raise config.ConfigError("system_config_untrusted: System config must be owned by root: /x")

    monkeypatch.setattr(gateway_sidecar.config, "load_config", untrusted)
    with pytest.raises(GatewaySidecarError) as exc_info:
        gateway_sidecar._try_build_custody_token_provider(home, "sysgw")
    assert exc_info.value.code == "system_config_untrusted"

    # auth_mode="none" must NOT silently fall back to an unauthenticated provider.
    cfg = ReverseProxyConfig(upstream_base_url="https://gateway.corp.example", provider_prefixes=("/v1",), auth_mode="none")
    srv = gateway_sidecar.GatewaySidecarServer()
    resp = await srv.handle_request(
        {
            "op": "Acquire",
            "idempotency_token": "idem-cfg",
            "gateway_id": "sysgw",
            "holder_pid": os.getpid(),
            "csk_home": str(home),
            "proxy_config": gateway_sidecar.serialize_proxy_config(cfg),
        }
    )
    assert resp == {"ok": False, "error": "system_config_untrusted"}

    def malformed(*_a: Any, **_k: Any) -> Any:
        raise config.ConfigError("config.json is not valid JSON")

    monkeypatch.setattr(gateway_sidecar.config, "load_config", malformed)
    with pytest.raises(GatewaySidecarError) as exc_info:
        gateway_sidecar._try_build_custody_token_provider(home, "sysgw")
    assert exc_info.value.code == "gateway_config_invalid"

    # Positive control: an unknown gateway id (GatewayConfigError) still returns None.
    monkeypatch.undo()
    _write_system_gateway(tmp_path, monkeypatch, {"mode": "none"})
    assert gateway_sidecar._try_build_custody_token_provider(home, "unknown-gw") is None


# ---------------------------------------------------------------------------
# FIX-27: bounded idempotency replay window + 256 KiB control frames
# ---------------------------------------------------------------------------


@_async_test
async def test_fix27_idempotency_replay_window_never_resurrects(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = ReverseProxyConfig(upstream_base_url="https://gateway.corp.example", provider_prefixes=("/v1",))
    srv = gateway_sidecar.GatewaySidecarServer()
    first = await srv.handle_request(_acquire_req("idem-A", cfg, static_token="tok"))
    assert first["ok"] is True
    sid = first["session"]["session_id"]
    replay = await srv.handle_request(_acquire_req("idem-A", cfg, static_token="tok"))
    assert replay["ok"] is True and replay["changed"] is False  # live replay: same session
    assert (await srv.handle_request({"op": "Release", "session_id": sid}))["released"] is True

    after = await srv.handle_request(_acquire_req("idem-A", cfg, static_token="tok"))
    assert after == {"ok": False, "error": "sidecar_session_released"}
    conflict = await srv.handle_request(_acquire_req("idem-A", cfg, static_token="tok", gateway_id="other"))
    assert conflict == {"ok": False, "error": "sidecar_idempotency_conflict"}
    insp = await srv.handle_request({"op": "Inspect", "session_id": sid})
    assert insp["released"] is True
    fresh = await srv.handle_request(_acquire_req("idem-B", cfg, static_token="tok"))
    assert fresh["ok"] is True and fresh["session"]["session_id"] != sid

    # The window is bounded: the oldest entries are evicted.
    monkeypatch.setattr(gateway_sidecar, "MAX_IDEMPOTENCY_REPLAY_ENTRIES", 2)
    for name in ("idem-B", "idem-C", "idem-D"):
        r = await srv.handle_request(_acquire_req(name, cfg, static_token="tok"))
        if not r["ok"]:
            continue
        await srv.handle_request({"op": "Release", "session_id": r["session"]["session_id"]})
    assert len(srv._released_idempotency) == 2
    assert "idem-A" not in srv._released_idempotency
    assert len(srv._released_ids) == 2
    await srv.shutdown_all()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="socketpair control FD is POSIX-only")
@_async_test
async def test_fix27_control_frames_up_to_256kib_and_oversize_recovery() -> None:
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    srv = gateway_sidecar.GatewaySidecarServer()
    loop_task = asyncio.create_task(gateway_sidecar._run_control_loop_socket(srv, child))
    reader, writer = await asyncio.open_connection(sock=parent, limit=1 << 20)
    try:
        # 200 KiB frame (> asyncio's 64 KiB default limit) is served normally.
        big = json.dumps({"op": "Inspect", "pad": "x" * 200_000}).encode() + b"\n"
        writer.write(big)
        await writer.drain()
        resp = json.loads(await asyncio.wait_for(reader.readline(), 5.0))
        assert resp["ok"] is True and resp["sessions"] == []

        # Oversized frame is refused cleanly and the loop keeps serving.
        writer.write(b'{"op":"Inspect","pad":"' + b"y" * (gateway_sidecar.MAX_CONTROL_LINE_BYTES + 10) + b'"}\n')
        await writer.drain()
        resp = json.loads(await asyncio.wait_for(reader.readline(), 5.0))
        assert resp == {"ok": False, "error": "sidecar_message_too_large"}
        writer.write(b'{"op":"Inspect"}\n')
        await writer.drain()
        resp = json.loads(await asyncio.wait_for(reader.readline(), 5.0))
        assert resp["ok"] is True
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        await asyncio.wait_for(loop_task, 5.0)
