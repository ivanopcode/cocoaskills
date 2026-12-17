"""Deterministic security and contract tests for static secret custody,
prefix-bound brokered placeholder swap, multi-secret streaming KMP redaction,
UDS proxy transport/listener, multi-session capability isolation, and
FD secret-channel sidecar delivery.
"""
from __future__ import annotations

import array
import asyncio
import base64
import contextlib
import functools
import io
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import tempfile
from typing import Any
import urllib.parse

import h11
import pytest

from csk import cli, config, exit_codes, gateway_auth, gateway_config, gateway_keychain, gateway_proxy, gateway_sidecar
from csk.gateway_auth import GatewayAuthError, GatewayTokenManager
from csk.gateway_connect import ConnectRelayConfig
from csk.gateway_keychain import (
    CUSTODY_TIER_TIER1_SAME_UID,
    GatewayCredentialStore,
    GatewayKeychainError,
    GatewayStaticSecret,
    InMemorySecretBackend,
    Tier1FileSecretBackend,
)
from csk.gateway_proxy import (
    MultiSecretStreamingRedactor,
    ReverseProxyConfig,
    ReverseProxyServer,
    StaticTokenProvider,
    UpstreamOverride,
    expand_secret_variants,
)
from csk.gateway_sidecar import GatewaySidecarClient, GatewaySidecarError, GatewaySidecarServer


def _async_test(fn: Any) -> Any:
    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(fn(*args, **kwargs))

    return _wrapped


class _RawHTTPUpstream:
    """Minimal raw HTTP/1.1 upstream server built on h11 for deterministic proxy tests."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.received_count = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _RawHTTPUpstream:
        self._server = await asyncio.start_server(self._on_conn, host="127.0.0.1", port=0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _on_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h11.Connection(h11.SERVER)
        req: h11.Request | None = None
        body = bytearray()
        try:
            while True:
                event = conn.next_event()
                if isinstance(event, h11.Request):
                    req = event
                elif isinstance(event, h11.Data):
                    body.extend(event.data)
                elif isinstance(event, h11.EndOfMessage):
                    break
                elif event is h11.NEED_DATA:
                    chunk = await reader.read(65_536)
                    if not chunk:
                        return
                    conn.receive_data(chunk)
                else:
                    return
            assert req is not None
            self.received_count += 1
            await self._handler(req, bytes(body), writer, conn)
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()


async def _raw_tcp_http(port: int, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        return await _exchange_http_stream(reader, writer, raw_request)
    finally:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()


async def _raw_uds_http(uds_path: Path, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    open_unix: Any = getattr(asyncio, "open_unix_connection")
    reader, writer = await open_unix(str(uds_path))
    try:
        return await _exchange_http_stream(reader, writer, raw_request)
    finally:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()


async def _exchange_http_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    raw_request: bytes,
) -> tuple[int, dict[str, str], bytes]:
    writer.write(raw_request)
    await writer.drain()
    raw_resp = await asyncio.wait_for(reader.read(), timeout=10.0)
    head, _, rest = raw_resp.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        decoded = bytearray()
        pos = 0
        while pos < len(rest):
            crlf = rest.find(b"\r\n", pos)
            if crlf == -1:
                break
            sz = int(rest[pos:crlf].split(b";", 1)[0].strip(), 16)
            pos = crlf + 2
            if sz == 0:
                break
            decoded.extend(rest[pos : pos + sz])
            pos += sz + 2
        return status, headers, bytes(decoded)
    return status, headers, rest


def _static_gateway_profile(
    gateway_id: str = "static-gw",
    *,
    url: str = "https://static-gw.corp.example",
    swap_mode: str = "brokered_placeholder",
) -> gateway_config.GatewayProfile:
    return gateway_config.parse_gateway_profile(
        gateway_id,
        {
            "driver": "static-secret-gateway",
            "url": url,
            "auth": {
                "mode": "static_secret",
                "swap_mode": swap_mode,
                "inject_header": "x-api-key",
                "inject_prefix": "",
                "prefix_headers": {
                    "/anthropic": "x-api-key",
                    "/openai": "Authorization",
                    "/gemini": "x-goog-api-key",
                },
                "prefix_inject_prefixes": {
                    "/anthropic": "",
                    "/openai": "Bearer ",
                    "/gemini": "",
                },
            },
            "provider_prefixes": {
                "anthropic": "/anthropic",
                "openai": "/openai",
                "gemini": "/gemini",
            },
        },
    )


# ---------------------------------------------------------------------------
# 1. Static Secret Custody, Rotation/Logout .epoch Cascade & CLI set-secret
# ---------------------------------------------------------------------------


@_async_test
async def test_static_secret_custody_rotation_logout_epoch_cascade_and_tier_enforcement(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    gw = _static_gateway_profile("corp-static")

    # Instrument event ordering between .epoch writes and OS secret store operations.
    event_order: list[str] = []

    class _TracingBackend(InMemorySecretBackend):
        def set(self, service: str, account: str, payload: bytes) -> None:
            event_order.append("backend.set")
            super().set(service, account, payload)

        def delete(self, service: str, account: str) -> bool:
            event_order.append("backend.delete")
            return super().delete(service, account)

    backend = _TracingBackend()
    store = GatewayCredentialStore(csk_home, backend=backend)

    real_write_epoch = store.write_epoch_atomic

    def _tracing_write_epoch(state: gateway_keychain.GatewayEpochState) -> None:
        event_order.append(f"epoch.write(e={state.epoch},g={state.login_generation},rev={state.revoked})")
        real_write_epoch(state)

    store.write_epoch_atomic = _tracing_write_epoch  # type: ignore[method-assign]

    primary_v1 = "sk-primary-secret-v1-alpha"
    ant_v1 = "sk-ant-prefix-secret-v1-beta"
    oai_v1 = "sk-oai-prefix-secret-v1-gamma"

    # Initial store with primary + per-prefix secrets.
    ep1 = store.store_static_secret(
        gw,
        primary_v1,
        prefix_secrets={"/anthropic": ant_v1, "/openai": oai_v1},
    )
    assert ep1.epoch == 1
    assert ep1.login_generation == 1
    assert ep1.revoked is False

    loaded = store.load_static_secret(gw)
    assert isinstance(loaded, GatewayStaticSecret)
    assert loaded.secret_for_prefix("/anthropic") == ant_v1
    assert loaded.secret_for_prefix("/openai") == oai_v1
    assert loaded.secret_for_prefix("/gemini") == primary_v1
    assert set(loaded.all_secrets()) == {primary_v1, ant_v1, oai_v1}
    # __repr__ must never leak secret values.
    rec_repr = repr(loaded)
    for sec in (primary_v1, ant_v1, oai_v1):
        assert sec not in rec_repr
    assert "/anthropic" in rec_repr and CUSTODY_TIER_TIER1_SAME_UID in rec_repr

    # Offline metadata inspection with backend check succeeds and surfaces honest tier.
    meta = store.inspect_metadata_offline(gw, check_backend=True)
    assert meta.authenticated is True
    assert meta.healthy is True
    assert meta.custody_tier == CUSTODY_TIER_TIER1_SAME_UID
    assert meta.to_dict()["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID

    # Live GatewayTokenManager resolves per-prefix secrets, exposes all active secrets,
    # reports honest custody_tier, and revokes immediately when rotated!
    revoked_reasons: list[str] = []
    async with GatewayTokenManager(
        csk_home, gw, store=store, epoch_poll_interval_seconds=0.05
    ) as mgr:
        assert mgr.custody_tier == CUSTODY_TIER_TIER1_SAME_UID
        mgr.add_revocation_listener(lambda r: revoked_reasons.append(r))
        assert await mgr.get_access_token(provider_prefix="/anthropic") == ant_v1
        assert await mgr.get_access_token(provider_prefix="/openai") == oai_v1
        assert await mgr.get_access_token(provider_prefix="/gemini") == primary_v1
        assert set(mgr.get_all_active_secrets()) == {primary_v1, ant_v1, oai_v1}

        # Rotate static secret -> MUST bump .epoch tombstone BEFORE storing new secret!
        event_order.clear()
        primary_v2 = "sk-primary-secret-v2-rotated"
        ep2 = store.store_static_secret(gw, primary_v2)
        assert ep2.epoch == 3  # 1 -> 2 (revoked tombstone) -> 3 (active rotated)
        assert ep2.login_generation == 2
        assert ep2.revoked is False
        assert event_order == [
            "epoch.write(e=2,g=1,rev=True)",
            "backend.set",
            "epoch.write(e=3,g=2,rev=False)",
        ]

        # Live manager bound to generation 1 MUST detect cumulative revocation count change and revoke!
        for _ in range(40):
            if mgr.is_revoked:
                break
            await asyncio.sleep(0.05)
        assert mgr.is_revoked is True
        assert revoked_reasons
        assert mgr.get_all_active_secrets() == ()
        with pytest.raises(GatewayAuthError) as rev_exc:
            await mgr.get_access_token()
        assert rev_exc.value.code == "gateway_session_revoked"

    # Fresh manager sees rotated v2 secret cleanly.
    async with GatewayTokenManager(csk_home, gw, store=store) as mgr2:
        assert await mgr2.get_access_token() == primary_v2

    # delete_static_secret MUST bump .epoch tombstone strictly BEFORE backend.delete!
    event_order.clear()
    tomb, deleted = store.delete_static_secret(gw)
    assert deleted is True
    assert tomb.revoked is True
    assert tomb.epoch == 4
    assert event_order == [
        "epoch.write(e=4,g=2,rev=True)",
        "backend.delete",
    ]
    with pytest.raises(GatewayKeychainError) as del_exc:
        store.load_static_secret(gw)
    assert del_exc.value.code == "gateway_session_revoked"

    # System policy min_custody_tier > tier1_same_uid_scripting fails closed!
    store.store_static_secret(gw, "sk-tier-test-value")
    async with GatewayTokenManager(
        csk_home,
        gw,
        store=store,
        min_custody_tier="tier2_app_bound_keychain",
    ) as mgr_tier:
        with pytest.raises(GatewayAuthError) as tier_exc:
            await mgr_tier.get_access_token()
        assert tier_exc.value.code == "custody_tier_insufficient"
        assert exit_codes.classify_code(tier_exc.value.code) == exit_codes.EXIT_POLICY


def test_cli_gateway_set_secret_stdin_argv_refusal_tty_gate_and_status_show(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    cfg_path = csk_home / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 11,
                "skills_root": str(csk_home / "skills"),
                "projects": {},
                "network": {
                    "route": "gateway",
                    "gateway": "my-static",
                    "gateways": {
                        "my-static": {
                            "driver": "static-secret-gateway",
                            "url": "https://api-gw.corp.example",
                            "auth": {
                                "mode": "static_secret",
                                "swap_mode": "brokered_placeholder",
                                "inject_header": "x-api-key",
                                "inject_prefix": "",
                            },
                            "provider_prefixes": {
                                "anthropic": "/anthropic",
                                "openai": "/openai",
                            },
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    monkeypatch.setattr(
        gateway_keychain,
        "default_secret_backend",
        lambda home, posture="permissive": Tier1FileSecretBackend(home, posture=posture),
    )

    # 1. Secret flags in argv MUST be refused without echoing the secret!
    for flag in ("--secret", "--token", "--api-key", "--password", "--value"):
        leaked_val = "sk-never-echo-argv-9999"
        rc = cli.main(["gateway", "set-secret", "my-static", flag, leaked_val])
        captured = capsys.readouterr()
        assert rc == exit_codes.EXIT_CONFIG
        assert leaked_val not in captured.out
        assert leaked_val not in captured.err

    # 2. Non-TTY without --stdin MUST be refused cleanly.
    monkeypatch.setattr(sys, "stdin", io.StringIO("sk-ignored\n"))
    rc_notty = cli.main(["gateway", "set-secret", "my-static"])
    captured = capsys.readouterr()
    assert rc_notty == exit_codes.EXIT_USAGE
    assert "non_interactive_required" in captured.err

    # 3. --stdin with empty / whitespace-only / multi-line secret MUST be refused.
    for bad_input in ("", "   \n", "line1\nline2\n"):
        monkeypatch.setattr(sys, "stdin", io.StringIO(bad_input))
        rc_bad = cli.main(["gateway", "set-secret", "my-static", "--stdin"])
        captured = capsys.readouterr()
        assert rc_bad == exit_codes.EXIT_USAGE
        assert "line1" not in captured.err and "line2" not in captured.err

    # 4. --stdin with valid secret succeeds, emits zero secret, reports honest custody_tier.
    secret_v1 = "sk-cli-static-v1-secret"
    monkeypatch.setattr(sys, "stdin", io.StringIO(secret_v1 + "\n"))
    rc_ok = cli.main(["gateway", "set-secret", "my-static", "--stdin", "--json"])
    captured = capsys.readouterr()
    assert rc_ok == 0
    assert secret_v1 not in captured.out
    assert secret_v1 not in captured.err
    res1 = json.loads(captured.out)
    assert res1["gateway"] == "my-static"
    assert res1["epoch"] == 1
    assert res1["login_generation"] == 1
    assert res1["rotated"] is False
    assert res1["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID

    # 5. Rotation via --stdin bumps .epoch by +2 (revoked tombstone + new active).
    secret_v2 = "sk-cli-static-v2-rotated"
    monkeypatch.setattr(sys, "stdin", io.StringIO(secret_v2 + "\n"))
    rc_rot = cli.main(["gateway", "set-secret", "my-static", "--stdin", "--json"])
    captured = capsys.readouterr()
    assert rc_rot == 0
    assert secret_v2 not in captured.out
    res2 = json.loads(captured.out)
    assert res2["rotated"] is True
    assert res2["epoch"] == 3
    assert res2["login_generation"] == 2
    assert res2["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID

    # 6. Per-prefix secret via --stdin --prefix /anthropic preserves primary secret.
    ant_secret = "sk-ant-cli-prefix-secret"
    monkeypatch.setattr(sys, "stdin", io.StringIO(ant_secret + "\n"))
    rc_pfx = cli.main(["gateway", "set-secret", "my-static", "--stdin", "--prefix", "/anthropic", "--json"])
    captured = capsys.readouterr()
    assert rc_pfx == 0
    assert ant_secret not in captured.out
    store = GatewayCredentialStore(csk_home, backend=Tier1FileSecretBackend(csk_home))
    gw_cfg = config.load_config(cfg_path, quiet=True)
    profs, _ = gateway_config.load_gateways_from_config(gw_cfg)
    loaded_rec = store.load_static_secret(profs["my-static"])
    assert loaded_rec.secret == secret_v2
    assert loaded_rec.secret_for_prefix("/anthropic") == ant_secret

    # 7. `csk gateway status` and `csk gateway show` (JSON & text) surface honest custody_tier.
    assert cli.main(["gateway", "status", "my-static", "--json"]) == 0
    st_json = json.loads(capsys.readouterr().out)
    assert st_json["gateways"][0]["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID
    assert secret_v2 not in json.dumps(st_json) and ant_secret not in json.dumps(st_json)

    assert cli.main(["gateway", "status", "my-static"]) == 0
    st_text = capsys.readouterr().out
    assert CUSTODY_TIER_TIER1_SAME_UID in st_text

    assert cli.main(["gateway", "show", "my-static", "--json"]) == 0
    sh_json = json.loads(capsys.readouterr().out)
    assert sh_json["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID
    assert sh_json["custody"]["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID
    assert secret_v2 not in json.dumps(sh_json) and ant_secret not in json.dumps(sh_json)

    assert cli.main(["gateway", "show", "my-static"]) == 0
    sh_text = capsys.readouterr().out
    assert CUSTODY_TIER_TIER1_SAME_UID in sh_text


# ---------------------------------------------------------------------------
# 2. Prefix-Bound brokered_placeholder, Header Stripping & Multi-Secret KMP
# ---------------------------------------------------------------------------


@_async_test
async def test_brokered_placeholder_verification_cross_prefix_refusal_and_header_stripping() -> None:
    seen_requests: list[tuple[str, dict[str, str]]] = []

    async def echo_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        seen_requests.append((req.target.decode("ascii"), hdrs))
        payload = json.dumps({"target": req.target.decode("ascii"), "ok": True}).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=payload)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    real_ant = "sk-ant-real-key-0001"
    real_oai = "sk-oai-real-key-0002"
    real_gem = "AIza-gem-real-key-0003"
    provider = StaticTokenProvider(
        "",
        prefix_secrets={
            "/anthropic": real_ant,
            "/openai": real_oai,
            "/gemini": real_gem,
        },
    )

    async with _RawHTTPUpstream(echo_handler) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic", "/openai", "/gemini"),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=(
                ("/anthropic", "x-api-key"),
                ("/openai", "authorization"),
                ("/gemini", "x-goog-api-key"),
            ),
            prefix_inject_headers=(
                ("/anthropic", "x-api-key", ""),
                ("/openai", "Authorization", "Bearer "),
                ("/gemini", "x-goog-api-key", ""),
            ),
        )
        async with ReverseProxyServer(cfg, provider) as proxy:
            p1 = proxy.port
            cap = proxy.capability
            phs = proxy.placeholders
            assert set(phs.keys()) == {"/anthropic", "/openai", "/gemini"}
            for ph in phs.values():
                assert re.fullmatch(r"csk-ph-[0-9a-f]{64}", ph)
            assert len(set(phs.values())) == 3

            # Positive control 1: /anthropic with exact x-api-key placeholder + smuggled vendor headers.
            st, _, _ = await _raw_tcp_http(
                p1,
                (
                    f"POST /anthropic/v1/messages HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p1}\r\n"
                    f"X-Csk-Cap: {cap}\r\n"
                    f"X-Api-Key: {phs['/anthropic']}\r\n"
                    f"Authorization: Bearer smuggled-fake-token\r\n"
                    f"Chatgpt-Account-Id: acct-smuggled\r\n"
                    f"x-goog-api-key: smuggled-goog\r\n"
                    f"Content-Length: 2\r\n\r\n{{}}"
                ).encode("ascii"),
            )
            assert st == 200
            target, hdrs = seen_requests[-1]
            assert target == "/anthropic/v1/messages"
            assert hdrs.get("x-api-key") == real_ant
            assert "authorization" not in hdrs
            assert "chatgpt-account-id" not in hdrs
            assert "x-goog-api-key" not in hdrs
            assert "x-csk-cap" not in hdrs

            # Positive control 2: /openai with Bearer placeholder in Authorization.
            st, _, _ = await _raw_tcp_http(
                p1,
                (
                    f"POST /openai/v1/responses HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p1}\r\n"
                    f"X-Csk-Cap: {cap}\r\n"
                    f"Authorization: Bearer {phs['/openai']}\r\n"
                    f"X-Api-Key: smuggled-ant\r\n"
                    f"Content-Length: 2\r\n\r\n{{}}"
                ).encode("ascii"),
            )
            assert st == 200
            _, hdrs = seen_requests[-1]
            assert hdrs.get("authorization") == f"Bearer {real_oai}"
            assert "x-api-key" not in hdrs

            # Positive control 3: /gemini with raw placeholder in x-goog-api-key.
            st, _, _ = await _raw_tcp_http(
                p1,
                (
                    f"POST /gemini/v1/models HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p1}\r\n"
                    f"X-Csk-Cap: {cap}\r\n"
                    f"x-goog-api-key: {phs['/gemini']}\r\n"
                    f"Content-Length: 2\r\n\r\n{{}}"
                ).encode("ascii"),
            )
            assert st == 200
            _, hdrs = seen_requests[-1]
            assert hdrs.get("x-goog-api-key") == real_gem

            # Cross-prefix reuse, wrong wire header, missing/bad cap -> ALL 403 with 0 upstream calls!
            before_count = upstream.received_count
            bad_cases = [
                # Cross-prefix: openai placeholder sent to /anthropic
                f"GET /anthropic/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nX-Api-Key: {phs['/openai']}\r\n\r\n",
                # Cross-prefix: anthropic placeholder sent to /openai
                f"GET /openai/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nAuthorization: Bearer {phs['/anthropic']}\r\n\r\n",
                # Wrong format: raw placeholder without Bearer on Authorization
                f"GET /openai/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nAuthorization: {phs['/openai']}\r\n\r\n",
                # Wrong format: Bearer prefix on x-api-key
                f"GET /anthropic/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\nX-Api-Key: Bearer {phs['/anthropic']}\r\n\r\n",
                # Valid placeholder but missing X-Csk-Cap
                f"GET /anthropic/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Api-Key: {phs['/anthropic']}\r\n\r\n",
                # Valid X-Csk-Cap but missing placeholder header
                f"GET /anthropic/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{p1}\r\nX-Csk-Cap: {cap}\r\n\r\n",
            ]
            for raw_bad in bad_cases:
                st_bad, _, _ = await _raw_tcp_http(p1, raw_bad.encode("ascii"))
                assert st_bad == 403
            assert upstream.received_count == before_count

        # Passthrough mode preserves Dual-Auth Separation (client Authorization forwarded untouched).
        pass_cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/openai",),
            auth_mode="static_secret",
            swap_mode="passthrough",
            auth_inject_header="x-gateway-token",
            auth_inject_prefix="Bearer ",
        )
        async with ReverseProxyServer(pass_cfg, StaticTokenProvider("corp-static-tok")) as pass_proxy:
            st_p, _, _ = await _raw_tcp_http(
                pass_proxy.port,
                (
                    f"GET /openai/v1/models HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{pass_proxy.port}\r\n"
                    f"X-Csk-Cap: {pass_proxy.capability}\r\n"
                    f"Authorization: Bearer user-native-key\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_p == 200
            _, hdrs_p = seen_requests[-1]
            assert hdrs_p.get("authorization") == "Bearer user-native-key"
            assert hdrs_p.get("x-gateway-token") == "Bearer corp-static-tok"


@_async_test
async def test_multi_secret_kmp_streaming_redaction_chunk_boundaries_and_error_bodies() -> None:
    sec1 = "sk-ant+alpha/01=end"
    sec2 = "Bearer sk-oai+beta/02=end"
    sec2_bare = "sk-oai+beta/02=end"
    sec3 = "AIza-gem+gamma/03=end"

    # Unit proof: bounded holdback <= max(len(s)) - 1 across 1-byte chunks for ALL variants.
    redactor = MultiSecretStreamingRedactor.from_secrets([sec1, sec2, sec3], expand_variants=True)
    assert redactor is not None
    variants = expand_secret_variants([sec1, sec2, sec3])
    assert redactor.max_needle_len == max(len(v) for v in variants)

    sec1_url = urllib.parse.quote(sec1, safe="").encode("ascii")
    sec2_b64 = base64.b64encode(sec2_bare.encode("utf-8"))
    sec3_b64 = base64.b64encode(sec3.encode("utf-8"))

    stream_data = (
        b"start|"
        + sec1.encode("utf-8")
        + b"|url="
        + sec1_url
        + b"|bare="
        + sec2_bare.encode("utf-8")
        + b"|b64="
        + sec2_b64
        + b"|full="
        + sec2.encode("utf-8")
        + b"|g3="
        + sec3_b64
        + b"|tail"
    )
    out = bytearray()
    for i in range(len(stream_data)):
        out.extend(redactor.feed(stream_data[i : i + 1]))
        assert redactor.holdback_len <= redactor.max_needle_len - 1
    out.extend(redactor.finalize())
    assert redactor.holdback_len == 0
    result = bytes(out)
    for forbidden in (
        sec1.encode("utf-8"),
        sec1_url,
        sec2.encode("utf-8"),
        sec2_bare.encode("utf-8"),
        sec2_b64,
        sec3.encode("utf-8"),
        sec3_b64,
    ):
        assert forbidden not in result
    assert result.startswith(b"start|") and result.endswith(b"|tail")

    # End-to-end proxy test: ALL secrets held by proxy redacted across SSE chunks AND 500 error body!
    async def leaky_upstream(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        is_err = req.target == b"/anthropic/err"
        status_code = 500 if is_err else 200
        leak_payload = (
            b"raw1=" + sec1.encode()
            + b" url1=" + sec1_url
            + b" bare2=" + sec2_bare.encode()
            + b" b64_3=" + sec3_b64
        )
        writer.write(
            conn.send(
                h11.Response(
                    status_code=status_code,
                    headers=[
                        (b"transfer-encoding", b"chunked"),
                        (b"x-leak-hdr", sec2_b64),
                    ],
                )
            )
        )
        # Emit tiny 3-byte chunks so every secret spans multiple chunk boundaries.
        for idx in range(0, len(leak_payload), 3):
            writer.write(conn.send(h11.Data(data=leak_payload[idx : idx + 3])))
            await writer.drain()
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    provider = StaticTokenProvider(
        sec3,
        prefix_secrets={"/anthropic": sec1, "/openai": sec2},
    )
    async with _RawHTTPUpstream(leaky_upstream) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic", "/openai"),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=(("/anthropic", "x-api-key"), ("/openai", "authorization")),
        )
        async with ReverseProxyServer(cfg, provider) as proxy:
            for path, expected_status in (("/anthropic/sse", 200), ("/anthropic/err", 500)):
                st, hdrs, body = await _raw_tcp_http(
                    proxy.port,
                    (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy.port}\r\n"
                        f"X-Csk-Cap: {proxy.capability}\r\n"
                        f"X-Api-Key: {proxy.placeholders['/anthropic']}\r\n\r\n"
                    ).encode("ascii"),
                )
                assert st == expected_status
                assert hdrs.get("x-leak-hdr") == "[REDACTED]"
                for forbidden in (sec1.encode(), sec1_url, sec2_bare.encode(), sec3_b64):
                    assert forbidden not in body
                assert body.count(b"[REDACTED]") == 4


# ---------------------------------------------------------------------------
# 3. UDS Listener, UDS Upstream Override & Multi-Session Capability Table
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX UDS transport is POSIX-only")
@_async_test
async def test_uds_listener_uds_upstream_override_and_host_enforcement(tmp_path: Path) -> None:
    seen_upstream: list[dict[str, str]] = []

    async def upstream_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        seen_upstream.append(hdrs)
        # Echo back a benign body + attempt to echo hop1's real token.
        body = f"echo={hdrs.get('x-gateway-token', '')}".encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    with tempfile.TemporaryDirectory(prefix="csk-", dir="/tmp") as tmp_uds_dir:
        os.chmod(tmp_uds_dir, 0o700)
        uds_path = Path(tmp_uds_dir) / "hop1.sock"

        async with _RawHTTPUpstream(upstream_handler) as upstream:
            # Hop 1 listens on BOTH TCP loopback and 0700 UDS socket.
            hop1_cfg = ReverseProxyConfig(
                upstream_base_url=upstream.base_url,
                provider_prefixes=("/v1",),
                auth_mode="static_secret",
                listen_uds_path=uds_path,
            )
            async with ReverseProxyServer(hop1_cfg, StaticTokenProvider("real-egress-secret-1")) as hop1:
                assert hop1.uds_path == uds_path
                assert stat.S_IMODE(uds_path.lstat().st_mode) == 0o700

                # Direct UDS request with exact Host: localhost succeeds.
                st_ok, _, body_ok = await _raw_uds_http(
                    uds_path,
                    (
                        f"GET /v1/ping HTTP/1.1\r\n"
                        f"Host: localhost\r\n"
                        f"X-Csk-Cap: {hop1.capability}\r\n\r\n"
                    ).encode("ascii"),
                )
                assert st_ok == 200
                assert b"real-egress-secret-1" not in body_ok
                assert b"[REDACTED]" in body_ok

                # Direct UDS request with spoofed Host header is refused 403!
                for bad_host in ("evil.example", f"127.0.0.1:{hop1.port}", "localhost:80"):
                    st_bad, _, body_bad = await _raw_uds_http(
                        uds_path,
                        (
                            f"GET /v1/ping HTTP/1.1\r\n"
                            f"Host: {bad_host}\r\n"
                            f"X-Csk-Cap: {hop1.capability}\r\n\r\n"
                        ).encode("ascii"),
                    )
                    assert st_bad == 403
                    assert json.loads(body_bad)["error"] == "gateway_host_mismatch"

                # Hop 0 forwards to Hop 1 exclusively via UpstreamOverride(transport="uds")!
                hop0_cfg = ReverseProxyConfig(
                    upstream_base_url=None,
                    provider_prefixes=("/v1",),
                    auth_mode="none",
                    upstream_override=UpstreamOverride(
                        transport="uds",
                        endpoint=str(uds_path),
                        host_header="localhost",
                        cap_header_name="X-Csk-Cap",
                        cap_secret=hop1.capability,
                    ),
                )
                async with ReverseProxyServer(
                    hop0_cfg, StaticTokenProvider("", allow_empty=True)
                ) as hop0:
                    st_chain, _, body_chain = await _raw_tcp_http(
                        hop0.port,
                        (
                            f"GET /v1/chain-uds HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{hop0.port}\r\n"
                            f"X-Csk-Cap: {hop0.capability}\r\n\r\n"
                        ).encode("ascii"),
                    )
                    assert st_chain == 200
                    assert b"real-egress-secret-1" not in body_chain
                    assert seen_upstream[-1]["x-gateway-token"] == "Bearer real-egress-secret-1"

                # Loopback HTTP upstream_override also works cleanly (Windows/cross-platform chain path).
                hop0_http_cfg = ReverseProxyConfig(
                    upstream_base_url=None,
                    provider_prefixes=("/v1",),
                    auth_mode="none",
                    upstream_override=UpstreamOverride(
                        transport="loopback_http",
                        endpoint=hop1.base_url,
                        cap_header_name="X-Csk-Cap",
                        cap_secret=hop1.capability,
                    ),
                )
                async with ReverseProxyServer(
                    hop0_http_cfg, StaticTokenProvider("", allow_empty=True)
                ) as hop0_http:
                    st_http, _, _ = await _raw_tcp_http(
                        hop0_http.port,
                        (
                            f"GET /v1/chain-http HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{hop0_http.port}\r\n"
                            f"X-Csk-Cap: {hop0_http.capability}\r\n\r\n"
                        ).encode("ascii"),
                    )
                    assert st_http == 200

            # UDS socket file is unlinked cleanly on stop().
            assert not os.path.lexists(uds_path)


@_async_test
async def test_multi_session_capability_table_isolated_session_revocation() -> None:
    stream_started: dict[str, asyncio.Event] = {
        "a": asyncio.Event(),
        "b": asyncio.Event(),
    }
    release_b = asyncio.Event()

    async def sse_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        tag = "a" if req.target.endswith(b"/a") else "b"
        writer.write(
            conn.send(h11.Response(status_code=200, headers=[(b"transfer-encoding", b"chunked")]))
        )
        writer.write(conn.send(h11.Data(data=f"data: start-{tag}\n\n".encode("ascii"))))
        await writer.drain()
        stream_started[tag].set()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(release_b.wait(), timeout=5.0)
        writer.write(conn.send(h11.Data(data=f"data: end-{tag}\n\n".encode("ascii"))))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(sse_handler) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1",),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=(("/v1", "authorization"),),
        )
        async with ReverseProxyServer(cfg, StaticTokenProvider("shared-pool-secret")) as proxy:
            sess_a = proxy.register_session("sess-a")
            sess_b = proxy.register_session("sess-b")
            assert sess_a.cap != sess_b.cap
            assert sess_a.placeholders["/v1"] != sess_b.placeholders["/v1"]

            # Cross-session placeholder rejected 403.
            st_x, _, _ = await _raw_tcp_http(
                proxy.port,
                (
                    f"GET /v1/a HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{proxy.port}\r\n"
                    f"X-Csk-Cap: {sess_a.cap}\r\n"
                    f"Authorization: Bearer {sess_b.placeholders['/v1']}\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_x == 403

            # Open concurrent SSE streams for sess-a and sess-b.
            ra, wa = await asyncio.open_connection("127.0.0.1", proxy.port)
            rb, wb = await asyncio.open_connection("127.0.0.1", proxy.port)
            try:
                wa.write(
                    (
                        f"GET /v1/a HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy.port}\r\n"
                        f"X-Csk-Cap: {sess_a.cap}\r\n"
                        f"Authorization: Bearer {sess_a.placeholders['/v1']}\r\n\r\n"
                    ).encode("ascii")
                )
                wb.write(
                    (
                        f"GET /v1/b HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy.port}\r\n"
                        f"X-Csk-Cap: {sess_b.cap}\r\n"
                        f"Authorization: Bearer {sess_b.placeholders['/v1']}\r\n\r\n"
                    ).encode("ascii")
                )
                await wa.drain()
                await wb.drain()
                await asyncio.wait_for(stream_started["a"].wait(), timeout=5.0)
                await asyncio.wait_for(stream_started["b"].wait(), timeout=5.0)

                # Read initial live bytes on both streams.
                buf_a = bytearray()
                while b"start-a" not in buf_a:
                    buf_a.extend(await asyncio.wait_for(ra.read(4096), timeout=5.0))
                buf_b = bytearray()
                while b"start-b" not in buf_b:
                    buf_b.extend(await asyncio.wait_for(rb.read(4096), timeout=5.0))

                # Revoke ONLY sess-a -> sess-a aborts without EOF while sess-b finishes cleanly!
                assert proxy.revoke_session("sess-a") is True
                tail_a = await asyncio.wait_for(ra.read(), timeout=3.0)
                assert b"0\r\n\r\n" not in tail_a
                assert b"end-a" not in tail_a

                release_b.set()
                tail_b = await asyncio.wait_for(rb.read(), timeout=3.0)
                assert b"end-b" in tail_b
                assert b"0\r\n\r\n" in tail_b
            finally:
                for w in (wa, wb):
                    w.close()
                    with contextlib.suppress(Exception):
                        await w.wait_closed()

            # Revoked sess-a is refused 403 while sess-b continues working until revoke_all_sessions.
            st_a2, _, _ = await _raw_tcp_http(
                proxy.port,
                (
                    f"GET /v1/b HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{proxy.port}\r\n"
                    f"X-Csk-Cap: {sess_a.cap}\r\n"
                    f"Authorization: Bearer {sess_a.placeholders['/v1']}\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_a2 == 403
            assert proxy.revoke_all_sessions() >= 1
            st_b2, _, _ = await _raw_tcp_http(
                proxy.port,
                (
                    f"GET /v1/b HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{proxy.port}\r\n"
                    f"X-Csk-Cap: {sess_b.cap}\r\n"
                    f"Authorization: Bearer {sess_b.placeholders['/v1']}\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_b2 == 403


# ---------------------------------------------------------------------------
# 4. Zero Raw Capabilities in Control-FD JSON & SCM_RIGHTS FD Secret Channel
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    sys.platform == "win32" or not hasattr(socket, "AF_UNIX"),
    reason="SCM_RIGHTS FD channel is POSIX-only",
)
@_async_test
async def test_sidecar_acquire_zero_raw_caps_on_control_json_wire_and_scm_rights_delivery(
    tmp_path: Path,
) -> None:
    # Part A: Direct raw AF_UNIX socketpair wire capture verifying control-FD JSON has
    # ZERO plaintext proxy_cap, connect_cap, connect_url, or placeholders!
    with tempfile.TemporaryDirectory(prefix="csk-", dir="/tmp") as tmp_uds_dir:
        os.chmod(tmp_uds_dir, 0o700)
        uds_path = Path(tmp_uds_dir) / "sidecar-p1.sock"
        proxy_cfg = ReverseProxyConfig(
            upstream_base_url="https://gateway.corp.example",
            provider_prefixes=("/anthropic", "/openai"),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=(("/anthropic", "x-api-key"), ("/openai", "authorization")),
            listen_uds_path=uds_path,
        )
        connect_cfg = ConnectRelayConfig(
            blocked_hosts=("blocked.corp.example",),
            unlisted_hosts="refuse",
        )

        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        srv = GatewaySidecarServer()
        loop_task = asyncio.create_task(gateway_sidecar._run_control_loop_socket(srv, child))
        try:
            parent.settimeout(5.0)
            acquire_req = {
                "op": "Acquire",
                "idempotency_token": "idem-wire-capture-1",
                "gateway_id": "corp-gw",
                "holder_pid": os.getpid(),
                "proxy_config": gateway_sidecar.serialize_proxy_config(proxy_cfg),
                "connect_config": gateway_sidecar.serialize_connect_config(connect_cfg),
                "request_secret_channel": {
                    "kind": "scm_rights_fd",
                    "format": gateway_sidecar.SECRET_CHANNEL_FORMAT,
                },
            }
            sec_in_fd = gateway_sidecar._create_secret_payload_fd(
                json.dumps({"static_token": "real-secret-token-xyz"}).encode("utf-8")
            )
            try:
                parent.sendmsg(
                    [(json.dumps(acquire_req, separators=(",", ":")) + "\n").encode("utf-8")],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [sec_in_fd]))],
                )
            finally:
                os.close(sec_in_fd)

            # Capture exact raw control-FD JSON wire bytes AND ancillary SCM_RIGHTS FD!
            cmsg_space = socket.CMSG_SPACE(array.array("i").itemsize * 8)
            raw_buf = bytearray()
            received_fds: list[int] = []
            while b"\n" not in raw_buf:
                chunk, ancdata, _, _ = await asyncio.to_thread(parent.recvmsg, 65_536, cmsg_space)
                assert chunk
                raw_buf.extend(chunk)
                received_fds.extend(gateway_sidecar._extract_scm_rights_fds(ancdata))

            raw_json_line = bytes(raw_buf)
            assert len(received_fds) == 1
            secret_doc = gateway_sidecar._read_secret_payload_fd(received_fds[0])

            # Verify FD is closed immediately after single read.
            with pytest.raises(OSError):
                os.read(received_fds[0], 1)

            # Verify secret payload received over SCM_RIGHTS FD has exact caps and placeholders.
            proxy_cap = secret_doc["proxy_cap"]
            connect_cap = secret_doc["connect_cap"]
            connect_url = secret_doc["connect_url"]
            placeholders = secret_doc["placeholders"]
            assert len(proxy_cap) == 64
            assert len(connect_cap) == 64
            assert connect_cap in connect_url
            assert set(placeholders.keys()) == {"/anthropic", "/openai"}

            # CRITICAL ASSERTION: ZERO plaintext capabilities or placeholders on control-FD JSON wire!
            raw_text = raw_json_line.decode("utf-8")
            for secret_val in (proxy_cap, connect_cap, connect_url, *placeholders.values()):
                assert secret_val not in raw_text

            wire_resp = json.loads(raw_text)
            assert wire_resp["ok"] is True
            descriptors = wire_resp["secret_channel_descriptors"]
            assert len(descriptors) == 1
            assert descriptors[0]["kind"] == "scm_rights_fd"
            assert descriptors[0]["format"] == "json_v1"
            assert set(descriptors[0]["fields"]) >= {"proxy_cap", "connect_cap", "placeholders"}
            sess_wire = wire_resp["session"]
            for forbidden_key in ("proxy_cap", "connect_cap", "connect_url", "placeholders"):
                assert forbidden_key not in sess_wire
            assert sess_wire["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID
            assert sess_wire["uds_path"] == str(uds_path)
            assert sess_wire["swap_mode"] == "brokered_placeholder"

            # Inspect & Release also return strictly non-secret JSON and zero FDs.
            parent.sendall(
                (json.dumps({"op": "Inspect", "session_id": sess_wire["session_id"]}) + "\n").encode("utf-8")
            )
            insp_buf, insp_anc, _, _ = await asyncio.to_thread(parent.recvmsg, 65_536, cmsg_space)
            assert gateway_sidecar._extract_scm_rights_fds(insp_anc) == []
            insp_text = insp_buf.decode("utf-8")
            for secret_val in (proxy_cap, connect_cap, *placeholders.values()):
                assert secret_val not in insp_text
        finally:
            parent.close()
            await asyncio.wait_for(loop_task, timeout=5.0)
            await srv.shutdown_all()


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX UDS + SCM_RIGHTS subprocess test is POSIX-only")
@_async_test
async def test_sidecar_subprocess_end_to_end_brokered_placeholder_and_uds_chain(
    tmp_path: Path,
) -> None:
    real_secret = "sk-subproc-real-secret-777"

    async def upstream_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        body = json.dumps({"seen_key": hdrs.get("x-api-key", ""), "ok": True}).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))])
            )
        )
        writer.write(conn.send(h11.Data(data=body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    with tempfile.TemporaryDirectory(prefix="csk-", dir="/tmp") as tmp_uds_dir:
        os.chmod(tmp_uds_dir, 0o700)
        uds_path = Path(tmp_uds_dir) / "subproc-hop1.sock"
        async with _RawHTTPUpstream(upstream_handler) as upstream:
            hop1_cfg = ReverseProxyConfig(
                upstream_base_url=upstream.base_url,
                provider_prefixes=("/anthropic", "/openai"),
                auth_mode="static_secret",
                auth_inject_header="x-api-key",
                auth_inject_prefix="",
                swap_mode="brokered_placeholder",
                prefix_wire_headers=(("/anthropic", "x-api-key"), ("/openai", "authorization")),
                listen_uds_path=uds_path,
            )
            with GatewaySidecarClient(liveness_interval=0.1) as client:
                sess = await asyncio.to_thread(
                    client.acquire,
                    gateway_id="subproc-gw",
                    proxy_config=hop1_cfg,
                    require_bind=True,
                    bind_timeout_seconds=15.0,
                    static_token=real_secret,
                )
                assert sess.state == "acquired"
                assert sess.uds_path == uds_path
                assert sess.custody_tier == CUSTODY_TIER_TIER1_SAME_UID
                assert set(sess.placeholders.keys()) == {"/anthropic", "/openai"}

                # Verify zero plaintext cap or placeholders appeared on the control JSON wire!
                assert client.last_raw_response_line is not None
                wire_text = client.last_raw_response_line.decode("utf-8")
                for sec in (sess.proxy_cap, real_secret, *sess.placeholders.values()):
                    assert sec not in wire_text

                # Bind returns non-secret JSON on wire while client preserves session secrets.
                bound = await asyncio.to_thread(client.bind, sess.session_id, os.getpid())
                assert bound.state == "bound"
                assert bound.proxy_cap == sess.proxy_cap
                assert bound.placeholders == sess.placeholders
                assert client.last_raw_response_line is not None
                bind_wire = client.last_raw_response_line.decode("utf-8")
                for sec in (bound.proxy_cap, *bound.placeholders.values()):
                    assert sec not in bind_wire

                # Live request through spawned sidecar proxy verifies placeholder, injects real secret,
                # and redacts real secret from the echoed response body!
                st, _, body = await _raw_tcp_http(
                    bound.proxy_port,
                    (
                        f"GET /anthropic/v1/models HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{bound.proxy_port}\r\n"
                        f"X-Csk-Cap: {bound.proxy_cap}\r\n"
                        f"X-Api-Key: {bound.placeholders['/anthropic']}\r\n\r\n"
                    ).encode("ascii"),
                )
                assert st == 200
                assert real_secret.encode("utf-8") not in body
                assert b"[REDACTED]" in body

                # Spawn a second sidecar hop forwarding to hop1 over UDS via UpstreamOverride
                # with cap_secret delivered strictly over incoming SCM_RIGHTS FD!
                hop0_cfg = ReverseProxyConfig(
                    upstream_base_url=None,
                    provider_prefixes=("/anthropic",),
                    auth_mode="none",
                    upstream_override=UpstreamOverride(
                        transport="uds",
                        endpoint=str(uds_path),
                        host_header="localhost",
                        cap_header_name="X-Csk-Cap",
                        cap_secret=bound.proxy_cap,
                    ),
                )
                with GatewaySidecarClient(liveness_interval=0.1) as hop0_client:
                    sess0 = await asyncio.to_thread(
                        hop0_client.acquire,
                        gateway_id="hop0-policy",
                        proxy_config=hop0_cfg,
                        holder_pid=os.getpid(),
                    )
                    # Forward through hop0 -> UDS hop1 -> upstream!
                    st_hop0, _, body_hop0 = await _raw_tcp_http(
                        sess0.proxy_port,
                        (
                            f"GET /anthropic/v1/models HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{sess0.proxy_port}\r\n"
                            f"X-Csk-Cap: {sess0.proxy_cap}\r\n"
                            f"X-Api-Key: {bound.placeholders['/anthropic']}\r\n\r\n"
                        ).encode("ascii"),
                    )
                    assert st_hop0 == 200
                    assert real_secret.encode("utf-8") not in body_hop0
                    assert b"[REDACTED]" in body_hop0


@_async_test
async def test_sidecar_acquire_refuses_insufficient_min_custody_tier_before_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    sys_cfg = tmp_path / "system-config.json"
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 4,
                "security": {"min_custody_tier": "tier2_app_bound_keychain"},
                "locked": ["security.min_custody_tier"],
                "network": {
                    "route": "gateway",
                    "gateway": "tier-gw",
                    "gateways": {
                        "tier-gw": {
                            "driver": "static-secret-gateway",
                            "url": "https://gateway.corp.example",
                            "auth": {
                                "mode": "static_secret",
                                "swap_mode": "brokered_placeholder",
                                "inject_header": "x-api-key",
                                "inject_prefix": "",
                            },
                            "provider_prefixes": {"anthropic": "/anthropic"},
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))
    monkeypatch.setattr(
        gateway_keychain,
        "default_secret_backend",
        lambda home, posture="permissive": Tier1FileSecretBackend(home, posture=posture),
    )

    cfg_obj = config.load_config(csk_home / "config.json", quiet=True)
    profs, _ = gateway_config.load_gateways_from_config(cfg_obj)
    gw = profs["tier-gw"]
    GatewayCredentialStore(csk_home).store_static_secret(gw, "sk-tier1-secret")

    srv = GatewaySidecarServer()
    proxy_cfg = ReverseProxyConfig.from_gateway_profile(gw)
    resp = await srv.handle_request(
        {
            "op": "Acquire",
            "idempotency_token": "idem-tier-refuse",
            "gateway_id": "tier-gw",
            "holder_pid": os.getpid(),
            "csk_home": str(csk_home),
            "proxy_config": gateway_sidecar.serialize_proxy_config(proxy_cfg),
        }
    )
    assert resp == {"ok": False, "error": "custody_tier_insufficient"}
    assert srv.active_session_count == 0
    await srv.shutdown_all()


@_async_test
async def test_static_secret_rotation_aborts_live_proxy_sse_stream(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    stream_started = asyncio.Event()
    stop_upstream = asyncio.Event()

    async def slow_sse(
        _req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        writer.write(
            conn.send(h11.Response(status_code=200, headers=[(b"transfer-encoding", b"chunked")]))
        )
        writer.write(conn.send(h11.Data(data=b"data: alive-before-rotation\n\n")))
        await writer.drain()
        stream_started.set()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(stop_upstream.wait(), timeout=10.0)

    async with _RawHTTPUpstream(slow_sse) as upstream:
        gw = _static_gateway_profile("live-rot", url="https://static-rot.corp.example")
        store = GatewayCredentialStore(csk_home, backend=InMemorySecretBackend())
        store.store_static_secret(gw, "sk-live-v1")

        async with GatewayTokenManager(
            csk_home, gw, store=store, epoch_poll_interval_seconds=0.05
        ) as mgr:
            cfg = ReverseProxyConfig(
                upstream_base_url=upstream.base_url,
                provider_prefixes=("/anthropic",),
                auth_mode="static_secret",
                swap_mode="brokered_placeholder",
                prefix_wire_headers=(("/anthropic", "x-api-key"),),
                epoch_file=store.epoch_path(gw.id),
                epoch_poll_interval=0.05,
            )
            async with ReverseProxyServer(cfg, mgr) as proxy:
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
                writer.write(
                    (
                        f"GET /anthropic/v1/stream HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy.port}\r\n"
                        f"X-Csk-Cap: {proxy.capability}\r\n"
                        f"X-Api-Key: {proxy.placeholders['/anthropic']}\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()
                await asyncio.wait_for(stream_started.wait(), timeout=5.0)
                buf = bytearray()
                while b"alive-before-rotation" not in buf:
                    chunk = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                    assert chunk
                    buf.extend(chunk)

                # Rotating static secret bumps .epoch tombstone first -> aborts live SSE stream!
                store.store_static_secret(gw, "sk-live-v2")
                tail = await asyncio.wait_for(reader.read(), timeout=3.0)
                assert b"0\r\n\r\n" not in tail
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
                stop_upstream.set()

                # Follow-up request fails closed with 401 gateway_session_revoked.
                st, _, body = await _raw_tcp_http(
                    proxy.port,
                    (
                        f"GET /anthropic/v1/stream HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy.port}\r\n"
                        f"X-Csk-Cap: {proxy.capability}\r\n"
                        f"X-Api-Key: {proxy.placeholders['/anthropic']}\r\n\r\n"
                    ).encode("ascii"),
                )
                assert st == 401
                assert json.loads(body)["error"] == "gateway_session_revoked"


@_async_test
async def test_brokered_placeholder_default_root_route_and_longest_prefix_isolation() -> None:
    seen: list[tuple[str, dict[str, str]]] = []

    async def handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        seen.append((req.target.decode("ascii"), hdrs))
        body = b'{"ok":true}'
        writer.write(
            conn.send(h11.Response(status_code=200, headers=[(b"content-length", str(len(body)).encode("ascii"))]))
        )
        writer.write(conn.send(h11.Data(data=body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(handler) as upstream:
        # 1. Empty provider_prefixes mints default "/" placeholder route.
        root_cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=(),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            auth_inject_header="Authorization",
            auth_inject_prefix="Bearer ",
        )
        async with ReverseProxyServer(root_cfg, StaticTokenProvider("sk-root-real")) as root_proxy:
            assert set(root_proxy.placeholders.keys()) == {"/"}
            st_ok, _, _ = await _raw_tcp_http(
                root_proxy.port,
                (
                    f"GET /any/path HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{root_proxy.port}\r\n"
                    f"X-Csk-Cap: {root_proxy.capability}\r\n"
                    f"Authorization: Bearer {root_proxy.placeholders['/']}\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_ok == 200
            assert seen[-1][1].get("authorization") == "Bearer sk-root-real"

        # 2. Nested prefixes (/v1 vs /v1/anthropic): longest prefix wins and rejects parent placeholder.
        nested_cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/v1", "/v1/anthropic"),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=(("/v1", "authorization"), ("/v1/anthropic", "authorization")),
        )
        provider = StaticTokenProvider(
            "sk-parent",
            prefix_secrets={"/v1": "sk-v1-real", "/v1/anthropic": "sk-v1-ant-real"},
        )
        async with ReverseProxyServer(nested_cfg, provider) as nested_proxy:
            ph_parent = nested_proxy.placeholders["/v1"]
            ph_child = nested_proxy.placeholders["/v1/anthropic"]
            assert ph_parent != ph_child

            st_reject, _, _ = await _raw_tcp_http(
                nested_proxy.port,
                (
                    f"GET /v1/anthropic/messages HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{nested_proxy.port}\r\n"
                    f"X-Csk-Cap: {nested_proxy.capability}\r\n"
                    f"Authorization: Bearer {ph_parent}\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_reject == 403

            st_child, _, _ = await _raw_tcp_http(
                nested_proxy.port,
                (
                    f"GET /v1/anthropic/messages HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{nested_proxy.port}\r\n"
                    f"X-Csk-Cap: {nested_proxy.capability}\r\n"
                    f"Authorization: Bearer {ph_child}\r\n\r\n"
                ).encode("ascii"),
            )
            assert st_child == 200
            assert seen[-1][1].get("x-gateway-token") == "Bearer sk-v1-ant-real"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FD secret channel fallback test")
def test_secret_payload_fd_large_unlinked_tempfile_fallback() -> None:
    large_doc = {
        "format": "json_v1",
        "proxy_cap": "a" * 64,
        "placeholders": {f"/p{i}": f"csk-ph-{i:064x}" for i in range(600)},
    }
    raw = json.dumps(large_doc, separators=(",", ":")).encode("utf-8")
    assert len(raw) > 32_768
    fd = gateway_sidecar._create_secret_payload_fd(raw)
    parsed = gateway_sidecar._read_secret_payload_fd(fd)
    assert parsed == large_doc
    with pytest.raises(OSError):
        os.read(fd, 1)


def test_cli_set_secret_interactive_tty_and_min_custody_tier_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    cfg_path = csk_home / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 11,
                "skills_root": str(csk_home / "skills"),
                "projects": {},
                "network": {
                    "route": "gateway",
                    "gateway": "tty-gw",
                    "gateways": {
                        "tty-gw": {
                            "driver": "static-secret-gateway",
                            "url": "https://tty-gw.corp.example",
                            "auth": {
                                "mode": "static_secret",
                                "swap_mode": "brokered_placeholder",
                                "inject_header": "x-api-key",
                                "inject_prefix": "",
                            },
                            "provider_prefixes": {"anthropic": "/anthropic"},
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    for var in exit_codes.HEADLESS_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(
        gateway_keychain,
        "default_secret_backend",
        lambda home, posture="permissive": Tier1FileSecretBackend(home, posture=posture),
    )

    class _FakeTTY:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(sys, "stdin", _FakeTTY())
    monkeypatch.setattr(cli.gateway_cli, "is_non_interactive", lambda *_a, **_k: False)
    monkeypatch.setattr(cli.gateway_cli.getpass, "getpass", lambda _prompt: "sk-tty-secret-abc")

    rc = cli.main(["gateway", "set-secret", "tty-gw", "--json"])
    out = capsys.readouterr()
    assert rc == 0
    assert "sk-tty-secret-abc" not in out.out
    assert json.loads(out.out)["custody_tier"] == CUSTODY_TIER_TIER1_SAME_UID

    # System policy requiring tier2_app_bound_keychain refuses set-secret with exit code 3.
    sys_cfg = tmp_path / "system-config.json"
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 4,
                "security": {"min_custody_tier": "tier2_app_bound_keychain"},
                "locked": ["security.min_custody_tier"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))
    monkeypatch.setattr(sys, "stdin", io.StringIO("sk-blocked-by-tier\n"))
    rc_tier = cli.main(["gateway", "set-secret", "tty-gw", "--stdin"])
    out_tier = capsys.readouterr()
    assert rc_tier == exit_codes.EXIT_POLICY
    assert "custody_tier_insufficient" in out_tier.err
    assert "sk-blocked-by-tier" not in out_tier.err
