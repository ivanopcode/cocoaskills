"""Regression tests for Audit Iteration 2 Commit C polish and live HTTPS device login.

Covers explicit deterministic positive and negative controls for:
- Windows codex browser-proxy login profile resolution (effective_profile or 'default').
- DisabledCookies alias to NullCookieJar, Step C outer ECH (0xFE0D) rejection vs Step B
  GREASE ECH preservation, numeric/octal/hex/shorthand IP SSRF blocking, case-insensitive
  GatewayProfile.is_blocked_agent_path(), sidecar non-gateway_unknown GatewayConfigError
  propagation, macOS ERR_SEC_AUTH_FAILED (-25293) -> gateway_keychain_locked, secret-free
  repr() for captured_proxy and idempotency_token, model_fetchers URL credential scrubbing,
  and :p2 tunnel closure on different-account re-login without logout.
- load_system_local_models() via read_system_config_bytes(), multi-hop POSIX symlink
  ancestor walk, >4300-digit bencode ModelFetcherError wrapping, bare trailing '?'/'#' in
  HuggingFace URLs, BitTorrent v2 xt=urn:btmh: magnet refusal, bundle_sha256 in shared
  launch fingerprint, /proc/net/tcp6 ::1 host-endian unpack, Codex local proxy/key scrubbing,
  U+007F escaping in TOML dump, tightened fallback Windows argv[0] splitting, and explicit
  Win64 ctypes argtypes/restype in locking.py and model_hardware.py.
- Docs system-config-v3 example validation against system-config-v3.schema.json.
- Live local HTTPS login_device_flow(..., client=None) with real TLS verification.
"""
from __future__ import annotations

import asyncio
import base64
import ctypes
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import struct
import sys
import threading
import tomllib
from types import SimpleNamespace
from typing import Any
import urllib.parse

import httpx
import pytest

from csk import (
    agent_config,
    agent_login,
    config,
    gateway_auth,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
    local_models,
    locking,
    model_backend,
    model_fetchers,
    model_hardware,
    station_gui,
    station_gui_observer,
)
from test_wave5_desktop_gui import _generate_self_signed_ca_and_server


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sample_gateway_dict() -> dict[str, Any]:
    return {
        "url": "https://gateway.corp.example",
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example/oauth2/default",
            "client_id": "csk-gateway-cli",
        },
        "provider_prefixes": {
            "anthropic": "/v1/anthropic",
            "openai": "/v1/openai",
        },
        "blocked_agent_path_prefixes": ["/admin", "/oauth/token"],
        "connect_relay": {
            "broker_url": "https://connect-broker.corp.example",
            "zone_header": "X-Corp-Zone",
            "zone_value": "restricted",
            "require_zone_echo": True,
            "login_allowed_hosts": ["auth.openai.com"],
            "run_allowed_hosts": ["broker.corp.example"],
            "blocked_hosts": ["api.openai.com"],
            "unlisted_hosts": "upstream",
        },
    }


def _build_tls_client_hello(sni: str, *, include_ech: bool = False) -> bytes:
    """Build a minimal valid TLS record containing a ClientHello with SNI and optional ECH (0xFE0D)."""
    host_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    exts = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    if include_ech:
        # RFC 9849 outer ECHClientHello:
        # uint8 type(0) + HpkeSymmetricCipherSuite(4) + uint8 config_id +
        # uint16 enc_len(0) + uint16 payload_len(16) + payload(16)
        ech_body = b"\x00" + b"\x00\x01\x00\x01" + b"\x01" + b"\x00\x00" + b"\x00\x10" + b"\xaa" * 16
        exts += struct.pack("!HH", 0xFE0D, len(ech_body)) + ech_body

    body = bytearray()
    body += b"\x03\x03"  # client_version TLS 1.2
    body += b"\x11" * 32  # random
    body += b"\x00"  # session_id_len
    body += struct.pack("!HH", 2, 0x1301)  # cipher_suites
    body += b"\x01\x00"  # compression_methods
    body += struct.pack("!H", len(exts)) + exts

    hs = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _make_jwt(payload: dict[str, Any]) -> str:
    def _b64(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64({'alg': 'RS256', 'typ': 'JWT'})}.{_b64(payload)}.sig"


class _InMemorySecretBackend:
    tier = "os_keychain"

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], bytes] = {}

    def get(self, service: str, account: str) -> bytes | None:
        return self._items.get((service, account))

    def set(self, service: str, account: str, secret: bytes) -> None:
        self._items[(service, account)] = secret

    def delete(self, service: str, account: str) -> None:
        self._items.pop((service, account), None)


# ---------------------------------------------------------------------------
# Windows codex --browser-proxy effective_profile resolution
# ---------------------------------------------------------------------------


def test_windows_codex_gateway_login_uses_effective_profile_or_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows _gateway_login resolves scoped_current -> current_profile -> 'default' (and honors explicit profile)."""
    csk_home = tmp_path / "csk"
    csk_home.mkdir(mode=0o700)
    gw = gateway_config.parse_gateway_profile("corp", _sample_gateway_dict())
    captured_homes: list[Path] = []

    class _StopAfterHomeCheck(RuntimeError):
        pass

    class _FakeBridge:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            del args, kwargs

        def start(self) -> None:
            raise _StopAfterHomeCheck()

        def stop(self) -> None:
            return None

    monkeypatch.setattr(agent_login, "_LoginGatewayBridge", _FakeBridge)
    monkeypatch.setattr(agent_login, "_current_platform", lambda: "win32")
    monkeypatch.setattr(agent_login, "_resolve_trusted_executable", lambda *_a, **_kw: tmp_path / "codex.exe")
    for conflict_var in ("OPENAI_API_KEY", "CODEX_API_KEY"):
        monkeypatch.delenv(conflict_var, raising=False)
    route = gateway_config.ResolvedNetworkRoute(
        route="gateway",
        gateway_id="corp",
        gateway=gw,
        source="user",
        locked=False,
        posture="permissive",
        sensitive_egress=False,
    )

    def _run_case(*, scoped_current: dict[str, str], current_profile: str | None, explicit_profile: str | None) -> Path:
        captured_homes.clear()
        cfg = SimpleNamespace(
            security_posture="permissive",
            agent_policy=lambda: {
                "scoped_current": dict(scoped_current),
                "current_profile": current_profile,
            },
        )
        orig_mkdir = Path.mkdir

        def _spy_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
            if self.name == "codex_cli" and self.parent.parent.name == "homes":
                captured_homes.append(self)
            return orig_mkdir(self, *args, **kwargs)

        monkeypatch.setattr(Path, "mkdir", _spy_mkdir)
        with pytest.raises(_StopAfterHomeCheck):
            agent_login._gateway_login(
                csk_home,
                cfg,  # type: ignore[arg-type]
                route,
                "codex_cli",
                explicit_profile,
            )
        unique_homes = sorted(set(captured_homes))
        assert len(unique_homes) == 1
        return unique_homes[0]

    # 1. Scoped current profile for codex_cli wins when profile=None.
    h_scoped = _run_case(scoped_current={"codex_cli": "work"}, current_profile="team", explicit_profile=None)
    assert h_scoped == csk_home / "environments" / "homes" / "work" / "codex_cli"

    # 2. Global current_profile used when no scoped_current entry exists.
    h_cur = _run_case(scoped_current={}, current_profile="team", explicit_profile=None)
    assert h_cur == csk_home / "environments" / "homes" / "team" / "codex_cli"

    # 3. Fallback to "default" when neither scoped_current nor current_profile is set.
    h_def = _run_case(scoped_current={}, current_profile=None, explicit_profile=None)
    assert h_def == csk_home / "environments" / "homes" / "default" / "codex_cli"

    # 4. Explicit profile parameter overrides both.
    h_exp = _run_case(scoped_current={"codex_cli": "work"}, current_profile="team", explicit_profile="custom")
    assert h_exp == csk_home / "environments" / "homes" / "custom" / "codex_cli"


# ---------------------------------------------------------------------------
# Gateway, Keychain, Sidecar & SSRF polish
# ---------------------------------------------------------------------------


def test_disabled_cookies_is_null_cookie_jar_and_drops_set_cookie() -> None:
    assert gateway_config.DisabledCookies is gateway_config.NullCookieJar

    jar = gateway_config.DisabledCookies()
    assert jar.jar is jar
    jar.set("sid", "secret", domain="gateway.corp.example")
    jar.update({"other": "val"})
    jar["third"] = "val"
    assert len(jar) == 0

    seen_cookie_headers: list[str | None] = []

    class _CookieSettingTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            seen_cookie_headers.append(request.headers.get("cookie"))
            return httpx.Response(
                200,
                headers={"Set-Cookie": "session=must-never-persist; Path=/; HttpOnly"},
                json={"ok": True},
            )

    with httpx.Client(transport=_CookieSettingTransport(), cookies=gateway_config.DisabledCookies()) as client:
        assert isinstance(client._cookies.jar, gateway_config.NullCookieJar)
        assert client.get("https://gateway.corp.example/a").status_code == 200
        assert client.get("https://gateway.corp.example/b").status_code == 200
    assert seen_cookie_headers == [None, None]


def test_step_c_outer_ech_rejected_while_step_b_grease_ech_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Unit check on peek_client_hello(reject_ech=True vs False).
    async def _run_peek(raw_hello: bytes, *, reject_ech: bool) -> gateway_connect.ClientHelloInfo:
        reader = asyncio.StreamReader()
        reader.feed_data(raw_hello)
        reader.feed_eof()
        _, info = await gateway_connect.peek_client_hello(reader, "docs.example", reject_ech=reject_ech)
        return info

    hello_with_ech = _build_tls_client_hello("docs.example", include_ech=True)
    hello_plain = _build_tls_client_hello("docs.example", include_ech=False)

    # Positive control: reject_ech=False (Step B) preserves GREASE ECH cleanly.
    info_b = asyncio.run(_run_peek(hello_with_ech, reject_ech=False))
    assert info_b.has_ech is True and info_b.sni == "docs.example"

    # Negative control: reject_ech=True (Step C) refuses outer ECH (0xFE0D) with gateway_ech_mismatch!
    with pytest.raises(gateway_connect.ConnectRelayError) as exc_ech:
        asyncio.run(_run_peek(hello_with_ech, reject_ech=True))
    assert exc_ech.value.code == "gateway_ech_mismatch"

    # Positive control: reject_ech=True admits plain TLS ClientHello without ECH.
    info_c_ok = asyncio.run(_run_peek(hello_plain, reject_ech=True))
    assert info_c_ok.has_ech is False and info_c_ok.sni == "docs.example"

    # 2. Live ConnectRelayServer test proving Step C closes tunnel on 0xFE0D without dialing upstream,
    #    while plain Step C AND Step B with GREASE ECH both succeed!
    async def _run_live() -> None:
        upstream_received: list[bytes] = []
        broker_received: list[bytes] = []

        async def _upstream_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                chunk = await asyncio.wait_for(r.read(4096), timeout=2.0)
                if chunk:
                    upstream_received.append(chunk)
                    w.write(b"UPSTREAM_OK")
                    await w.drain()
            finally:
                w.close()
                await w.wait_closed()

        async def _broker_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                chunk = await asyncio.wait_for(r.read(4096), timeout=2.0)
                broker_received.append(chunk)
                w.write(b"BROKER_OK")
                await w.drain()
            finally:
                w.close()
                await w.wait_closed()

        up_srv = await asyncio.start_server(_upstream_handler, "127.0.0.1", 0)
        br_srv = await asyncio.start_server(_broker_handler, "127.0.0.1", 0)
        up_port = up_srv.sockets[0].getsockname()[1]
        br_port = br_srv.sockets[0].getsockname()[1]

        async def _fake_dns(_host: str, _port: int) -> list[str]:
            return ["93.184.216.34"]

        async def _fake_broker_dial(*_a: Any, **_kw: Any) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", br_port)

        monkeypatch.setattr(gateway_connect, "_dial_broker_tunnel", _fake_broker_dial)

        cfg = gateway_connect.ConnectRelayConfig(
            broker=gateway_connect.ConnectBrokerConfig(
                broker_url="https://connect-broker.corp.example",
                zone_header="X-Corp-Zone",
                expected_zone="restricted",
                require_zone_echo=True,
            ),
            blocked_hosts=("api.openai.com",),
            run_allowed_hosts=("broker.corp.example",),
            unlisted_hosts="upstream",
            auth_mode="capability",
            dns_resolver=_fake_dns,
        )
        relay = gateway_connect.ConnectRelayServer(
            cfg,
            token_provider=gateway_proxy.StaticTokenProvider("tok-step-b"),
        )

        async def _fake_unlisted_dial(_host: str, _vetted_ips: list[str] | None = None) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", up_port)

        relay._dial_unlisted_upstream = _fake_unlisted_dial  # type: ignore[method-assign]
        async with up_srv, br_srv, relay:
            auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")

            async def _connect_and_send(target_host: str, payload: bytes) -> bytes:
                r, w = await asyncio.open_connection("127.0.0.1", relay.port)
                try:
                    w.write(
                        f"CONNECT {target_host}:443 HTTP/1.1\r\n"
                        f"Host: {target_host}:443\r\n"
                        f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("ascii")
                    )
                    await w.drain()
                    resp = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=2.0)
                    assert resp.startswith(b"HTTP/1.1 200")
                    w.write(payload)
                    await w.drain()
                    return await asyncio.wait_for(r.read(4096), timeout=2.0)
                finally:
                    w.close()
                    await w.wait_closed()

            # Step C negative control: outer ECH (0xFE0D) closes tunnel before dialing upstream!
            res_ech = await _connect_and_send("docs.example", hello_with_ech)
            assert res_ech == b""
            assert upstream_received == []

            # Step C positive control: plain ClientHello without ECH forwards to upstream.
            res_plain = await _connect_and_send("docs.example", hello_plain)
            assert res_plain == b"UPSTREAM_OK"
            assert upstream_received == [hello_plain]

            # Step B positive control: GREASE ECH (0xFE0D) is preserved to corporate broker!
            broker_hello = _build_tls_client_hello("broker.corp.example", include_ech=True)
            res_broker = await _connect_and_send("broker.corp.example", broker_hello)
            assert res_broker == b"BROKER_OK"
            assert broker_received == [broker_hello]

    asyncio.run(_run_live())


@pytest.mark.parametrize(
    "obfuscated_ip",
    [
        "16843009",
        "0x01010101",
        "01.01.01.01",
        "1.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
    ],
)
def test_numeric_octal_hex_shorthand_ips_blocked_in_ssrf_and_fetchers(obfuscated_ip: str) -> None:
    assert gateway_connect.is_ssrf_blocked_hostname(obfuscated_ip) is True
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_norm:
        model_fetchers._normalize_remote_hostname(obfuscated_ip, url=f"https://{obfuscated_ip}/m.gguf")
    assert exc_norm.value.code == "model_fetcher_ssrf_blocked"

    # Positive control: standard public DNS hostname is allowed by both helpers.
    assert gateway_connect.is_ssrf_blocked_hostname("huggingface.co") is False
    assert model_fetchers._normalize_remote_hostname("huggingface.co", url="https://huggingface.co/m.gguf") == "huggingface.co"


def test_gateway_profile_is_blocked_agent_path_case_insensitive() -> None:
    gw = gateway_config.parse_gateway_profile("corp", _sample_gateway_dict())
    for blocked in ("/admin", "/ADMIN", "/Admin/users", "/OAUTH/Token", "/oauth/TOKEN/refresh"):
        assert gw.is_blocked_agent_path(blocked) is True, blocked
    for allowed in ("/v1/anthropic/messages", "/administrator", "/oauth/tokeninfo"):
        assert gw.is_blocked_agent_path(allowed) is False, allowed


def test_sidecar_load_custody_gateway_propagates_non_unknown_config_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home = tmp_path / "csk"
    csk_home.mkdir(mode=0o700)
    (csk_home / "config.json").write_text(
        json.dumps(
            {
                "schema_version": 10,
                "skills_root": str(csk_home / "skills"),
                "projects": {},
                "network": {"route": "direct", "gateways": {}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_CONFIG", str(csk_home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))

    # Positive control: gateway_unknown still returns None cleanly.
    assert gateway_sidecar._load_custody_gateway(csk_home, "does-not-exist") is None

    # Negative control: non-gateway_unknown GatewayConfigError propagates as GatewaySidecarError!
    def _raise_bad_cfg(*_a: Any, **_kw: Any) -> Any:
        raise gateway_config.GatewayConfigError("gateway_config_invalid", "corrupted gateway profile")

    monkeypatch.setattr(gateway_config, "resolve_gateway_reference", _raise_bad_cfg)
    with pytest.raises(gateway_sidecar.GatewaySidecarError) as exc_sc:
        gateway_sidecar._load_custody_gateway(csk_home, "broken-gw")
    assert exc_sc.value.code == "gateway_config_invalid"


def test_macos_err_sec_auth_failed_maps_to_gateway_keychain_locked() -> None:
    assert gateway_keychain.ERR_SEC_AUTH_FAILED == -25293

    with pytest.raises(gateway_keychain.GatewayKeychainError) as exc_auth:
        gateway_keychain.MacOSKeychainBackend._raise_osstatus("get", gateway_keychain.ERR_SEC_AUTH_FAILED)
    assert exc_auth.value.code == "gateway_keychain_locked"

    with pytest.raises(gateway_keychain.GatewayKeychainError) as exc_other:
        gateway_keychain.MacOSKeychainBackend._raise_osstatus("get", -25291)
    assert exc_other.value.code == "gateway_keychain_unavailable"


def test_repr_hides_captured_proxy_userinfo_and_idempotency_token_and_fetchers_scrub_urls() -> None:
    secret_proxy = "http://alice:proxy-super-secret@proxy.corp.example:3128"
    p_cfg = gateway_proxy.ReverseProxyConfig(
        upstream_base_url="https://gateway.corp.example",
        provider_prefixes=("/v1",),
        captured_proxy=secret_proxy,
    )
    c_cfg = gateway_connect.ConnectRelayConfig(captured_proxy=secret_proxy)
    b_cfg = gateway_connect.BrowserLoginConnectConfig(
        root_pid=os.getpid(),
        login_allowed_hosts=("auth.openai.com",),
        broker=gateway_connect.ConnectBrokerConfig(
            broker_url="https://connect-broker.corp.example",
            zone_header="X-Corp-Zone",
            expected_zone="restricted",
            require_zone_echo=True,
        ),
        captured_proxy=secret_proxy,
    )
    for obj in (p_cfg, c_cfg, b_cfg):
        text = repr(obj)
        assert "proxy-super-secret" not in text
        assert "alice:" not in text

    dummy_proxy = SimpleNamespace(port=41001, base_url="http://127.0.0.1:41001", capability_header="X-Csk-Cap", capability="c", revoked=False)
    ms = gateway_sidecar._ManagedSession(
        session_id="sess-99",
        gateway_id="corp",
        idempotency_token="idem-secret-token-xyz",
        fingerprint="fp",
        proxy_server=dummy_proxy,  # type: ignore[arg-type]
        connect_server=None,
        token_provider=gateway_proxy.StaticTokenProvider("tok"),
        state="bound",
    )
    assert "idem-secret-token-xyz" not in repr(ms)
    assert "idempotency_token" not in ms.to_inspect_payload()
    assert ms.to_acquire_payload()["idempotency_token"] == "idem-secret-token-xyz"

    # model_fetchers scrubs URL userinfo in malformed URL & HF structure errors.
    policy = model_fetchers.FetchPolicy(
        allowed_model_fetchers=("https", "huggingface"),
        allowed_model_hosts=("huggingface.co",),
    )
    for bad_url in (
        "https://alice:fetch-secret-1@bad host/model.gguf",
        "https://alice:fetch-secret-1@huggingface.co\\evil/model.gguf",
    ):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_u:
            model_fetchers.validate_remote_url(bad_url, policy=policy)
        assert "fetch-secret-1" not in str(exc_u.value)
        assert "alice:" not in str(exc_u.value)

    hf_bad = "https://bob:hf-secret-2@huggingface.co/org/repo/resolve/main/model.gguf?raw=1"
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_hf:
        model_fetchers.HuggingFaceFetcher._validate_hf_url_structure(hf_bad, urllib.parse.urlsplit(hf_bad))
    assert "hf-secret-2" not in str(exc_hf.value)
    assert "bob:" not in str(exc_hf.value)
    assert "[REDACTED]" in str(exc_hf.value)


def test_p2_closes_active_tunnel_on_different_account_relogin_without_logout(tmp_path: Path) -> None:
    """EpochPin.check_status() + live :p2 ConnectRelayServer close active tunnels when bound_account_id changes."""
    csk_home = tmp_path / "csk"
    csk_home.mkdir(mode=0o700)
    gw = gateway_config.parse_gateway_profile("corp", _sample_gateway_dict())
    store = gateway_keychain.GatewayCredentialStore(csk_home, backend=_InMemorySecretBackend())
    slot_key = gateway_keychain.slot_key_for_gateway(gw)

    def _commit(epoch: int, gen: int, subject: str, tok: str) -> gateway_keychain.GatewayEpochState:
        sec = gateway_keychain.GatewaySessionSecret(
            slot_key=slot_key,
            gateway_id=gw.id,
            epoch=epoch,
            login_generation=gen,
            access_token=tok,
            refresh_token=None,
            token_type="Bearer",
            expires_at=4102444800,
            issued_at=1700000000,
            subject=subject,
            issuer=gw.auth.issuer or "https://idp.corp.example/oauth2/default",
        )
        return store.commit_login(gw, sec)

    ep1 = _commit(1, 1, "alice@corp.example", "tok-alice-1")
    epoch_file = store.epoch_path(gw.id)
    assert ep1.bound_account_id is not None

    # 1. Unit verification of EpochPin.check_status().
    pin = gateway_proxy.EpochPin(epoch_file)
    assert pin.check_status() == (False, False)
    # Same-account re-login without logout advances generation cleanly without revoking.
    _commit(2, 2, "alice@corp.example", "tok-alice-2")
    assert pin.check_status() == (False, True)
    # Different-account re-login without logout changes bound_account_id -> revoked!
    _commit(3, 3, "bob@corp.example", "tok-bob-3")
    assert pin.check_status() == (True, False)

    # 2. Live :p2 ConnectRelayServer keeps open tunnel on same-account re-login, then closes on different account!
    _commit(4, 4, "alice@corp.example", "tok-alice-4")

    async def _run_live_p2() -> None:
        async def _echo_upstream(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await r.read(4096)
                    if not chunk:
                        break
                    w.write(chunk)
                    await w.drain()
            finally:
                w.close()
                await w.wait_closed()

        up_srv = await asyncio.start_server(_echo_upstream, "127.0.0.1", 0)
        up_port = up_srv.sockets[0].getsockname()[1]

        async def _fake_dns(_h: str, _p: int) -> list[str]:
            return ["93.184.216.34"]

        cfg = gateway_connect.ConnectRelayConfig(
            broker=None,
            blocked_hosts=("api.openai.com",),
            unlisted_hosts="upstream",
            auth_mode="capability",
            epoch_file=epoch_file,
            epoch_poll_interval=0.05,
            dns_resolver=_fake_dns,
        )
        relay = gateway_connect.ConnectRelayServer(
            cfg,
            token_provider=gateway_proxy.StaticTokenProvider("tok-alice-4"),
        )

        async def _fake_dial(_h: str, _vetted: list[str] | None = None) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", up_port)

        relay._dial_unlisted_upstream = _fake_dial  # type: ignore[method-assign]
        async with up_srv, relay:
            auth_b64 = base64.b64encode(f"cap:{relay.capability}".encode("ascii")).decode("ascii")
            r, w = await asyncio.open_connection("127.0.0.1", relay.port)
            try:
                w.write(
                    f"CONNECT docs.example:443 HTTP/1.1\r\n"
                    f"Host: docs.example:443\r\n"
                    f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("ascii")
                )
                await w.drain()
                resp = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=2.0)
                assert resp.startswith(b"HTTP/1.1 200")
                hello = _build_tls_client_hello("docs.example", include_ech=False)
                w.write(hello)
                await w.drain()
                assert await asyncio.wait_for(r.readexactly(len(hello)), timeout=2.0) == hello

                # Positive control: same-account monotonic re-login keeps open :p2 tunnel alive!
                _commit(5, 5, "alice@corp.example", "tok-alice-5")
                await asyncio.sleep(0.15)
                assert relay.revoked is False
                w.write(b"PING-SAME-ACCOUNT")
                await w.drain()
                assert await asyncio.wait_for(r.readexactly(len(b"PING-SAME-ACCOUNT")), timeout=2.0) == b"PING-SAME-ACCOUNT"

                # Negative control: different-account re-login without logout revokes & closes tunnel!
                _commit(6, 6, "bob@corp.example", "tok-bob-6")
                eof = await asyncio.wait_for(r.read(64), timeout=2.0)
                assert eof == b""
                assert relay.revoked is True
            finally:
                w.close()
                await w.wait_closed()

    asyncio.run(_run_live_p2())


# ---------------------------------------------------------------------------
# Fetcher, Custody, Local-Model, TOML, Windows argv & Win64 ctypes polish
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX system config symlink custody checks")
def test_load_system_local_models_uses_read_system_config_bytes_and_refuses_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sys_dir = tmp_path / "sys"
    sys_dir.mkdir(mode=0o700)
    sys_lm = sys_dir / "local-models.json"
    sys_lm.write_text(json.dumps({"schema_version": 1, "models": {}}), encoding="utf-8")
    os.chmod(sys_lm, 0o600)

    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))
    monkeypatch.setenv("CSK_SYSTEM_LOCAL_MODELS", str(sys_lm))

    calls: list[Path] = []
    real_read = config.read_system_config_bytes

    def _spy_read(path: Path) -> bytes:
        calls.append(path)
        return real_read(path)

    monkeypatch.setattr(config, "read_system_config_bytes", _spy_read)
    assert local_models.load_system_local_models() == {}
    assert calls == [sys_lm]

    # Negative control: symlink at CSK_SYSTEM_LOCAL_MODELS fails closed!
    real_target = tmp_path / "real-lm.json"
    real_target.write_text(json.dumps({"schema_version": 1, "models": {}}), encoding="utf-8")
    os.chmod(real_target, 0o600)
    sys_lm.unlink()
    sys_lm.symlink_to(real_target)
    with pytest.raises(local_models.LocalModelError) as exc_sym:
        local_models.load_system_local_models()
    assert exc_sym.value.code == "policy_widening_forbidden"


@pytest.mark.skipif(os.name != "posix", reason="POSIX multi-hop symlink ancestor walk")
def test_verify_posix_system_config_ancestors_multi_hop_symlink_walk(tmp_path: Path) -> None:
    base = tmp_path.resolve()
    # Build a 3-hop symlink chain: hop1 -> hop2 -> hop3 -> real_parent, with leaf dir real_parent/conf
    real_parent = base / "real_parent"
    conf_dir = real_parent / "conf"
    conf_dir.mkdir(parents=True, mode=0o700)
    os.chmod(real_parent, 0o700)

    mid_dir = base / "mid_holder"
    mid_dir.mkdir(mode=0o700)
    hop3 = mid_dir / "hop3"
    hop3.symlink_to(real_parent)
    hop2 = base / "hop2"
    hop2.symlink_to(hop3)
    hop1 = base / "hop1"
    hop1.symlink_to(hop2)

    # 1. Positive control: 3-hop chain with private dirs passes when owner_ok=True.
    config._verify_posix_system_config_ancestors(hop1 / "conf", owner_ok=True)

    # 2. Negative control: world-writable intermediate directory in the middle of the hop chain fails closed!
    os.chmod(mid_dir, 0o777)
    try:
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config._verify_posix_system_config_ancestors(hop1 / "conf", owner_ok=True)
    finally:
        os.chmod(mid_dir, 0o700)

    # 3. Negative control: owner_ok=False rejects non-root intermediate symlink!
    if os.geteuid() != 0:
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config._verify_posix_system_config_ancestors(hop1 / "conf", owner_ok=False)

    # 4. Negative control: leaf directory itself being a symlink fails closed!
    leaf_sym = base / "leaf-link"
    leaf_sym.symlink_to(conf_dir)
    with pytest.raises(config.ConfigError, match="must not be a symlink"):
        config._verify_posix_system_config_ancestors(leaf_sym, owner_ok=True)

    # 5. Negative control: circular symlink loop (>40 hops) fails closed deterministically!
    loop_a = base / "loop_a"
    loop_b = base / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    with pytest.raises(config.ConfigError, match="too many symlink hops"):
        config._verify_posix_system_config_ancestors(loop_a / "conf", owner_ok=True)


def test_bencode_oversized_digits_hf_trailing_query_and_btmh_v2_magnet_refused() -> None:
    # 1. >4300-digit bencode integer & string length wrap ValueError -> ModelFetcherError("model_manifest_invalid").
    assert model_fetchers._bdecode(b"i42e") == 42
    assert model_fetchers._bdecode(b"4:spam") == b"spam"
    for huge in (b"i" + b"9" * 4500 + b"e", b"9" * 4500 + b":a"):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_b:
            model_fetchers._bdecode(huge)
        assert exc_b.value.code == "model_manifest_invalid"

    # 2. Bare trailing '?' and '#' refused in HuggingFaceFetcher._validate_hf_url_structure.
    ok_hf = "https://huggingface.co/org/repo/resolve/main/model.gguf"
    model_fetchers.HuggingFaceFetcher._validate_hf_url_structure(ok_hf, urllib.parse.urlsplit(ok_hf))
    for bad_hf in (ok_hf + "?", ok_hf + "#"):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_hf:
            model_fetchers.HuggingFaceFetcher._validate_hf_url_structure(bad_hf, urllib.parse.urlsplit(bad_hf))
        assert exc_hf.value.code == "model_manifest_invalid"

    # 3. BitTorrent v2 xt=urn:btmh: (and non-btih) magnet refused; BEP 3 urn:btih accepted.
    ok_mag = f"magnet:?xt=urn:btih:{'a' * 40}&tr=https://tracker.corp.example/announce"
    assert model_fetchers._extract_magnet_trackers(ok_mag) == ["https://tracker.corp.example/announce"]
    for bad_mag in (
        f"magnet:?xt=urn:btmh:1220{'b' * 64}&tr=https://tracker.corp.example/announce",
        f"magnet:?xt=urn:sha1:{'c' * 32}&tr=https://tracker.corp.example/announce",
    ):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_mag:
            model_fetchers._extract_magnet_trackers(bad_mag)
        assert exc_mag.value.code == "model_fetcher_disallowed"


def test_shared_fingerprint_includes_bundle_sha256_and_tcp6_loopback_unpack(tmp_path: Path) -> None:
    weights = tmp_path / "m.gguf"
    weights.write_bytes(b"gguf")
    exe = tmp_path / "llama-server"
    exe.write_bytes(b"#!/bin/sh\n")
    cfg = config.parse_config(
        {"schema_version": 10, "skills_root": str(tmp_path / "skills"), "projects": {}},
        tmp_path / "config.json",
    )
    p1 = local_models.LocalModelProfile(
        id="m1",
        engine="llama.cpp",
        lifecycle="managed_shared",
        weights_path=str(weights),
        weights_sha256="1" * 64,
        bundle_sha256=f"sha256:{'a' * 64}",
        executable=str(exe),
    )
    p2 = local_models.LocalModelProfile(
        id="m1",
        engine="llama.cpp",
        lifecycle="managed_shared",
        weights_path=str(weights),
        weights_sha256="1" * 64,
        bundle_sha256=f"sha256:{'b' * 64}",
        executable=str(exe),
    )
    fp1 = local_models._compute_shared_launch_fingerprint(p1, posture="standard", sensitive_egress=False)
    fp2 = local_models._compute_shared_launch_fingerprint(p2, posture="standard", sensitive_egress=False)
    assert fp1 != fp2
    assert local_models._compute_shared_launch_fingerprint(p1, posture="standard", sensitive_egress=False) == fp1

    expected_tcp6 = (
        "00000000000000000000000001000000"
        if sys.byteorder == "little"
        else "00000000000000000000000000000001"
    )
    assert local_models._linux_proc_ipv6_loopback_hex() == expected_tcp6
    assert len(expected_tcp6) == 32


def test_codex_local_pops_proxy_and_key_vars_and_toml_escapes_del_and_win_argv0() -> None:
    # 1. Codex local branch pops ambient OpenAI/Codex key vars AND non-NO_PROXY proxy vars.
    local_binding = model_backend.LocalModelBinding(
        model_id="qwen-local",
        proxy_port=44123,
        proxy_cap="c" * 64,
        wire_api="responses",
    )
    dirty_env = {
        "HOME": "/tmp/codex-home",
        "OPENAI_API_KEY": "sk-secret",
        "CODEX_API_KEY": "sk-codex",
        "OPENAI_BASE_URL": "https://evil.invalid",
        "CHATGPT_BASE_URL": "https://evil.invalid",
        "OPENAI_ORG_ID": "org-1",
        "OPENAI_PROJECT": "proj-1",
        "AZURE_OPENAI_API_KEY": "az-key",
        "AZURE_OPENAI_BASE_URL": "https://az.invalid",
        "HTTP_PROXY": "http://proxy.invalid:8080",
        "HTTPS_PROXY": "http://proxy.invalid:8080",
        "http_proxy": "http://proxy.invalid:8080",
        "https_proxy": "http://proxy.invalid:8080",
        "ALL_PROXY": "socks5://proxy.invalid:1080",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    adapted = model_backend.bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "exec"],
        dirty_env,
        local_binding=local_binding,
        codex_help_probe=lambda _exe: "",
    )
    for scrubbed in (
        "OPENAI_API_KEY",
        "CODEX_API_KEY",
        "OPENAI_BASE_URL",
        "CHATGPT_BASE_URL",
        "OPENAI_ORG_ID",
        "OPENAI_PROJECT",
        "AZURE_OPENAI_API_KEY",
        "AZURE_OPENAI_BASE_URL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
    ):
        assert scrubbed not in adapted.env, scrubbed
        assert scrubbed in adapted.unset_env, scrubbed
    assert "127.0.0.1" in adapted.env["NO_PROXY"] and "localhost" in adapted.env["NO_PROXY"]
    assert adapted.env[model_backend.CSK_LOCAL_MODEL_KEY_ENV] == model_backend.LOCAL_MODEL_DUMMY_AUTH_TOKEN

    # 2. _dump_toml_document escapes U+007F (DEL) in both keys and string values and round-trips via tomllib.
    doc = {"del\x7fkey": "val\x7fwith-del", "plain": "ok"}
    dumped = station_gui._dump_toml_document(doc).decode("utf-8")
    assert "\x7f" not in dumped
    assert "\\u007f" in dumped
    assert tomllib.loads(dumped) == doc

    # 3. Tightened _split_windows_cmdline_rules argv[0] handles leading whitespace and embedded/adjacent quotes.
    split = station_gui_observer._split_windows_cmdline_rules
    assert split('   "C:\\Program Files\\Codex\\app.exe" --proxy-server=http://127.0.0.1:4321') == [
        "C:\\Program Files\\Codex\\app.exe",
        "--proxy-server=http://127.0.0.1:4321",
    ]
    assert split('C:\\"Program Files"\\app.exe--proxy-server=http://127.0.0.1:4321') == [
        "C:\\Program Files\\app.exe--proxy-server=http://127.0.0.1:4321",
    ]
    assert split('"C:\\app.exe"--proxy-server=http://127.0.0.1:4321') == [
        "C:\\app.exe--proxy-server=http://127.0.0.1:4321",
    ]


def test_win64_ctypes_argtypes_and_restype_in_locking_and_model_hardware(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _SpyFn:
        def __init__(self, impl: Any) -> None:
            self._impl = impl
            self.argtypes: Any = None
            self.restype: Any = None
            self.calls: list[tuple[Any, ...]] = []

        def __call__(self, *args: Any) -> Any:
            self.calls.append(args)
            return self._impl(*args)

    # 1. locking._pid_alive configures OpenProcess, GetExitCodeProcess, CloseHandle argtypes/restype.
    open_proc = _SpyFn(lambda _acc, _inh, _pid: 0x100000001)

    def _get_exit(_handle: int, p_code: Any) -> int:
        p_code._obj.value = 259  # STILL_ACTIVE
        return 1

    get_exit = _SpyFn(_get_exit)
    close_handle = _SpyFn(lambda _h: 1)

    def _global_mem(p_status: Any) -> int:
        p_status._obj.ullTotalPhys = 32 * 1024**3
        p_status._obj.ullAvailPhys = 24 * 1024**3
        return 1

    global_mem = _SpyFn(_global_mem)
    fake_kernel32 = SimpleNamespace(
        OpenProcess=open_proc,
        GetExitCodeProcess=get_exit,
        CloseHandle=close_handle,
        GlobalMemoryStatusEx=global_mem,
    )
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: fake_kernel32, raising=False)

    assert locking._pid_alive(4242) is True
    assert open_proc.argtypes is not None and len(open_proc.argtypes) == 3
    assert open_proc.restype is not None
    assert get_exit.argtypes is not None and len(get_exit.argtypes) == 2
    assert get_exit.restype is not None
    assert close_handle.argtypes is not None and len(close_handle.argtypes) == 1
    assert close_handle.restype is not None
    assert close_handle.calls == [(0x100000001,)]

    # 2. model_hardware._probe_windows_memory configures GlobalMemoryStatusEx argtypes/restype.
    total_ram, avail_ram = model_hardware._probe_windows_memory()
    assert total_ram == 32 * 1024**3
    assert avail_ram == 24 * 1024**3
    assert global_mem.argtypes is not None and len(global_mem.argtypes) == 1
    assert global_mem.restype is not None


# ---------------------------------------------------------------------------
# Docs system-config-v3 example validates against system-config-v3.schema.json
# ---------------------------------------------------------------------------


def test_docs_system_config_v3_example_validates_against_schema() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    guide = (repo_root / "docs" / "network-gateway-and-models.md").read_text(encoding="utf-8")

    assert '"security_posture": "permissive"' not in guide
    assert "csk gateway alias <name> [<slot>] [--remove]" in guide
    assert "environment_login_unsupported" in guide
    assert "harness_login_unsupported" not in guide

    blocks = re.findall(r"```json\s*\n(.*?)\n```", guide, flags=re.DOTALL)
    v3_docs = [json.loads(b) for b in blocks if '"schema_version": 3' in b]
    assert len(v3_docs) >= 1
    for doc in v3_docs:
        agent_config.validate_wire("system-config-v3", doc)


# ---------------------------------------------------------------------------
# N3: Live local HTTPS login_device_flow(..., client=None)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX live HTTPS device flow test")
def test_n3_live_local_https_login_device_flow_with_client_none(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise login_device_flow(..., client=None) over real loopback HTTPS with CA validation & NullCookieJar."""
    ca_cert, srv_cert, srv_key = _generate_self_signed_ca_and_server(tmp_path, dns_name="127.0.0.1")

    state: dict[str, Any] = {
        "poll_count": 0,
        "cookies_seen": [],
        "health_token": None,
        "port": 0,
    }

    class _OAuthHttpsHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, doc: dict[str, Any], *, set_cookie: bool = False) -> None:
            raw = json.dumps(doc).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if set_cookie:
                self.send_header("Set-Cookie", "idp_session=must-not-stick; Path=/; HttpOnly")
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 0:
                self.rfile.read(length)
            state["cookies_seen"].append((self.path, self.headers.get("Cookie")))
            issuer = f"https://127.0.0.1:{state['port']}/oauth2"
            if self.path == "/oauth2/device":
                self._send_json(
                    200,
                    {
                        "device_code": "dev-code-live-123",
                        "user_code": "ABCD-EFGH",
                        "verification_uri": f"{issuer}/verify",
                        "expires_in": 120,
                        "interval": 0,
                    },
                    set_cookie=True,
                )
                return
            if self.path == "/oauth2/token":
                state["poll_count"] += 1
                if state["poll_count"] == 1:
                    self._send_json(400, {"error": "authorization_pending"})
                    return
                access_jwt = _make_jwt(
                    {
                        "sub": "alice@corp.example",
                        "iss": issuer,
                        "aud": "csk-gateway",
                        "scope": "gateway:use",
                    }
                )
                self._send_json(
                    200,
                    {
                        "access_token": access_jwt,
                        "refresh_token": "refresh-live-456",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": "gateway:use",
                    },
                    set_cookie=True,
                )
                return
            self._send_json(404, {"error": "not_found"})

        def do_GET(self) -> None:
            state["cookies_seen"].append((self.path, self.headers.get("Cookie")))
            if self.path == "/health":
                state["health_token"] = self.headers.get("X-Gateway-Token")
                self._send_json(200, {"zone": "restricted"})
                return
            self._send_json(404, {"error": "not_found"})

    class _ThreadedHTTPS(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = _ThreadedHTTPS(("127.0.0.1", 0), _OAuthHttpsHandler)
    port = srv.server_address[1]
    state["port"] = port
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
    srv.socket = tls_ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()

    try:
        base_url = f"https://127.0.0.1:{port}"
        issuer = f"{base_url}/oauth2"
        gw_trusted = gateway_config.GatewayProfile(
            id="live-https-gw",
            url=base_url,
            auth=gateway_config.GatewayAuthConfig(
                mode="oauth_device",
                issuer=issuer,
                client_id="csk-live-cli",
                scopes=("gateway:use",),
                audience="csk-gateway",
                device_authorization_endpoint=f"{issuer}/device",
                token_endpoint=f"{issuer}/token",
            ),
            provider_prefixes={"anthropic": "/v1/anthropic"},
            ca_bundle_path=str(ca_cert),
            health_probe=gateway_config.GatewayHealthProbeConfig(
                path="/health",
                field="zone",
                expected_zone="restricted",
            ),
        )
        csk_home = tmp_path / "csk-home"
        csk_home.mkdir(mode=0o700)
        store = gateway_keychain.GatewayCredentialStore(csk_home, backend=_InMemorySecretBackend())
        prompts: list[gateway_auth.DeviceCodePrompt] = []

        # 1. Positive control: client=None uses real TLS + ca_bundle_path, polls pending -> 200,
        #    verifies /health zone with injected token, drops Set-Cookie, and commits custody!
        result = asyncio.run(
            gateway_auth.login_device_flow(
                csk_home,
                gw_trusted,
                store=store,
                client=None,
                on_prompt=prompts.append,
                poll_sleep=lambda _s: None,
            )
        )
        assert result.gateway_id == "live-https-gw"
        assert result.subject == "alice@corp.example"
        assert result.issuer == issuer
        assert result.audience == "csk-gateway"
        assert result.health_probe.ok is True
        assert result.epoch_state.epoch == 1
        assert result.epoch_state.bound_account_id is not None
        assert len(prompts) == 1 and prompts[0].user_code == "ABCD-EFGH"
        assert state["poll_count"] == 2
        assert state["health_token"] is not None and state["health_token"].startswith("Bearer ")
        # NullCookieJar must NEVER echo Set-Cookie values back on subsequent requests!
        assert all(cookie is None for _, cookie in state["cookies_seen"]), state["cookies_seen"]

        # 2. Negative control: without ca_bundle_path (even with poisoned ambient SSL_CERT_FILE),
        #    live HTTPS client=None MUST fail closed on untrusted CA!
        monkeypatch.setenv("SSL_CERT_FILE", str(ca_cert))
        gw_untrusted = gateway_config.GatewayProfile(
            id="live-https-untrusted",
            url=base_url,
            auth=gw_trusted.auth,
            provider_prefixes={"anthropic": "/v1/anthropic"},
            ca_bundle_path=None,
            health_probe=gw_trusted.health_probe,
        )
        with pytest.raises(gateway_auth.GatewayAuthError) as exc_tls:
            asyncio.run(
                gateway_auth.login_device_flow(
                    csk_home,
                    gw_untrusted,
                    store=store,
                    client=None,
                    poll_sleep=lambda _s: None,
                )
            )
        assert exc_tls.value.code == "gateway_unreachable"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)
