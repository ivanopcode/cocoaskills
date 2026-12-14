"""Batch 2 remediation regression tests (Custody, Gateway Config, Auth, CLI).

Deterministic single-verdict tests with positive controls covering:
- FIX-05: allowed_gateway_origins[] enforced on BOTH profile.origin AND connect_relay.broker_url
- FIX-06: DEFAULT_AUTH_HEADER="x-gateway-token" + symmetric forbidden headers
- FIX-12: GatewayTokenManager clears _cached_secret on stop_revocation_watcher()
- FIX-21: Disabled httpx cookie jar (NullCookieJar / DisabledCookies) in gateway_auth & model_fetchers
- FIX-22: https:// upstream proxy wrapped with httpx.Proxy(..., ssl_context=ssl_ctx)
- FIX-23: fallback_audience + RFC 6749 opaque AT, unconditional issuer check, same-gen stale RT CAS,
          N4 same-account out-of-band login heal, logout+re-login within 250ms & deleted .epoch
          revocation, EAGAIN retry, state/gateways dir custody, asyncio.shield, lock liveness
- FIX-24: Native macOS Security.framework ctypes backend (>4096 B round-trip + error mapping)
- FIX-25: Cancel-safe GatewayLock.acquire(cancel=...) without leaked fds/locks
- FIX-26: Default CLI blocked_hosts[] union + run_allowed_hosts disjointness + GUI separation +
          default require_zone_echo=True
- FIX-28: User-layer ca_bundle_path forbidden in hardened posture (System Policy allowed)
- FIX-29: gateway sync --from-file (live lock validation before logout, diff, TTY consent,
          keychain_namespace change), gateway remove --force / gateway_in_use, gateway alias
          <name> <slot> [--remove], secret argv refusal on --extra-header/--auth-prefix,
          gateway login --no-browser, case-insensitive ID collisions, network.gateway="direct"
          clean error, allow_wildcard_star=False, expanded PSL & numeric IPs, duplicate
          provider_prefixes, trailing-dot host_matches_rule, NO_PROXY ::1, printable ASCII header values
"""
from __future__ import annotations

import asyncio
import base64
import ctypes
import datetime
import errno
import json
import os
from pathlib import Path
import ssl
import stat
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
import pytest

from csk import catalog, cli, config, gateway_auth, gateway_config, gateway_keychain, model_fetchers
from csk.gateway_auth import (
    GatewayAuthError,
    GatewayLock,
    GatewayTokenManager,
    async_gateway_lock,
    login_device_flow,
    logout_gateway,
)
from csk.gateway_config import (
    DEFAULT_AUTH_HEADER,
    DEFAULT_AUTH_PREFIX,
    DEFAULT_CLI_BLOCKED_HOSTS,
    DisabledCookies,
    FORBIDDEN_HEADER_NAMES,
    GatewayConfigError,
    NullCookieJar,
    build_httpx_proxy,
    build_no_proxy_value,
    check_allowed_origins,
    host_matches_rule,
    load_gateways_from_config,
    normalize_gateway_url,
    parse_connect_relay_config,
    parse_gateway_profile,
    resolve_network_route,
    validate_gateway_layer,
    validate_header_name,
    validate_header_value,
    validate_psl_host_rule,
)
from csk.gateway_keychain import (
    ERR_SEC_AUTH_FAILED,
    ERR_SEC_DUPLICATE_ITEM,
    ERR_SEC_INTERACTION_NOT_ALLOWED,
    ERR_SEC_ITEM_NOT_FOUND,
    ERR_SEC_SUCCESS,
    GatewayCredentialStore,
    GatewayKeychainError,
    GatewaySessionSecret,
    InMemorySecretBackend,
    MacOSKeychainBackend,
    slot_key_for_gateway,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _gw_dict(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "url": "https://gateway.corp.example",
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "curator-gateway-cli",
            "device_authorization_endpoint": "https://idp.corp.example/oauth/device/code",
            "token_endpoint": "https://idp.corp.example/oauth/token",
            "scopes": ["openid", "gateway:run"],
            "inject_header": "x-gateway-token",
            "inject_prefix": "Bearer ",
        },
        "extra_headers": {"X-Corp-Tenant": "eng"},
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
        },
        "connect_relay": {
            "broker_url": "https://connect-broker.corp.example/relay",
            "auth_username": "csk",
            "zone_header": "X-Gateway-Zone",
            "zone_value": "corp-prod",
            "require_zone_echo": True,
            "login_allowed_hosts": ["idp.corp.example"],
            "run_allowed_hosts": ["registry.corp.example"],
            "blocked_hosts": ["idp.corp.example"],
            "gui_connect_allowed_hosts": ["api.anthropic.com", "chatgpt.com"],
            "internal_no_proxy_suffixes": [".internal.corp.example"],
            "unlisted_hosts": "refuse",
        },
    }
    doc.update(overrides)
    return doc


def _make_jwt(claims: dict[str, Any]) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode("ascii")
    return f"{hdr}.{body}.sig"


def _make_secret(
    gw: gateway_config.GatewayProfile,
    *,
    epoch: int = 1,
    login_generation: int = 1,
    access_token: str = "opaque-at-1",
    refresh_token: str | None = "rt-1",
    expires_at: float | None = None,
    subject: str = "alice@corp.example",
    issuer: str | None = None,
    audience: str | None = None,
    granted_scopes: tuple[str, ...] = ("gateway:run", "openid"),
) -> GatewaySessionSecret:
    now = time.time()
    return GatewaySessionSecret(
        slot_key=slot_key_for_gateway(gw),
        gateway_id=gw.id,
        epoch=epoch,
        login_generation=login_generation,
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="Bearer",
        expires_at=(now + 3600.0) if expires_at is None else expires_at,
        issued_at=now,
        subject=subject,
        issuer=gw.auth.issuer if issuer is None else issuer,
        audience=audience,
        granted_scopes=granted_scopes,
    )


def _generate_ca_pem(tmp_path: Path, name: str = "corp-ca.pem") -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CSK Test CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    out = tmp_path / name
    out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return out


class _FakeMacOSSecurityAPI:
    """Cross-platform ctypes-compatible Security.framework + CoreFoundation test stub."""

    kCFTypeDictionaryKeyCallBacks = 1
    kCFTypeDictionaryValueCallBacks = 2
    kCFBooleanTrue = 3
    kSecClass = 10
    kSecClassGenericPassword = 11
    kSecAttrService = 12
    kSecAttrAccount = 13
    kSecValueData = 14
    kSecReturnData = 15
    kSecMatchLimit = 16
    kSecMatchLimitOne = 17

    def __init__(self, *, forced_status: int | None = None) -> None:
        self._next_handle = 100
        self._handles: dict[int, Any] = {}
        self.live_handles: set[int] = set()
        self.items: dict[tuple[str, str], bytes] = {}
        self.forced_status = forced_status
        self.calls: list[str] = []
        self.simulate_delete_before_update = False

    def _alloc(self, obj: Any) -> int:
        h = self._next_handle
        self._next_handle += 1
        self._handles[h] = obj
        self.live_handles.add(h)
        return h

    def CFStringCreateWithBytes(
        self, alloc: Any, data: bytes, num_bytes: int, encoding: int, is_ext: bool
    ) -> int:
        del alloc, encoding, is_ext
        return self._alloc(data[:num_bytes].decode("utf-8"))

    def CFDataCreate(self, alloc: Any, data: bytes, length: int) -> int:
        del alloc
        return self._alloc(bytes(data[:length]))

    def CFDataGetLength(self, cf_data: int) -> int:
        return len(self._handles[cf_data])

    def CFDataGetBytePtr(self, cf_data: int) -> int:
        return cf_data

    def CFDictionaryCreateMutable(self, alloc: Any, capacity: int, key_cb: int, val_cb: int) -> int:
        del alloc, capacity, key_cb, val_cb
        return self._alloc({})

    def CFDictionarySetValue(self, cf_dict: int, key: int, value: int) -> None:
        self._handles[cf_dict][key] = value

    def CFRelease(self, cf_ref: int) -> None:
        self.live_handles.discard(cf_ref)

    def read_bytes(self, ptr: int, length: int) -> bytes:
        return bytes(self._handles[ptr][:length])

    def _key(self, ref: int) -> tuple[str, str]:
        d = self._handles[ref]
        assert d[self.kSecClass] == self.kSecClassGenericPassword
        return str(self._handles[d[self.kSecAttrService]]), str(self._handles[d[self.kSecAttrAccount]])

    def SecItemAdd(self, attributes: int, result: Any) -> int:
        del result
        self.calls.append("SecItemAdd")
        if self.forced_status is not None:
            return self.forced_status
        key = self._key(attributes)
        if key in self.items:
            return ERR_SEC_DUPLICATE_ITEM
        data_ref = self._handles[attributes][self.kSecValueData]
        self.items[key] = bytes(self._handles[data_ref])
        return ERR_SEC_SUCCESS

    def SecItemUpdate(self, query: int, attributes_to_update: int) -> int:
        self.calls.append("SecItemUpdate")
        if self.forced_status is not None:
            return self.forced_status
        key = self._key(query)
        if self.simulate_delete_before_update:
            self.simulate_delete_before_update = False
            self.items.pop(key, None)
            return ERR_SEC_ITEM_NOT_FOUND
        if key not in self.items:
            return ERR_SEC_ITEM_NOT_FOUND
        data_ref = self._handles[attributes_to_update][self.kSecValueData]
        self.items[key] = bytes(self._handles[data_ref])
        return ERR_SEC_SUCCESS

    def SecItemCopyMatching(self, query: int, result: Any) -> int:
        self.calls.append("SecItemCopyMatching")
        if self.forced_status is not None:
            return self.forced_status
        key = self._key(query)
        data = self.items.get(key)
        if data is None:
            return ERR_SEC_ITEM_NOT_FOUND
        out_handle = self._alloc(bytes(data))
        ctypes.cast(result, ctypes.POINTER(ctypes.c_void_p)).contents.value = out_handle
        return ERR_SEC_SUCCESS

    def SecItemDelete(self, query: int) -> int:
        self.calls.append("SecItemDelete")
        if self.forced_status is not None:
            return self.forced_status
        key = self._key(query)
        if self.items.pop(key, None) is None:
            return ERR_SEC_ITEM_NOT_FOUND
        return ERR_SEC_SUCCESS


# ---------------------------------------------------------------------------
# FIX-05: allowed_gateway_origins[] enforced on BOTH profile.origin AND broker_url
# ---------------------------------------------------------------------------

def test_fix05_broker_url_origin_enforced_across_config_cli_and_catalog(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    prof = parse_gateway_profile("corp", _gw_dict())
    assert prof.origin == "https://gateway.corp.example"
    assert prof.connect_broker_origin == "https://connect-broker.corp.example"

    # Positive control: both gateway and broker origins listed -> passes everywhere.
    both_allowed = ["https://gateway.corp.example", "https://connect-broker.corp.example"]
    check_allowed_origins(prof, both_allowed)

    # Negative control: gateway origin listed, broker_url origin UNLISTED -> refused!
    gw_only_allowed = ["https://gateway.corp.example"]
    with pytest.raises(GatewayConfigError) as exc:
        check_allowed_origins(prof, gw_only_allowed)
    assert exc.value.code == "policy_widening_forbidden"
    assert "broker_url" in str(exc.value)

    # resolve_network_route also enforces broker_url origin!
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_path = tmp_path / "sys.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    cfg_doc = {
        "schema_version": 10,
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
        "network": {
            "route": "gateway",
            "gateway": "corp",
            "allowed_gateway_origins": gw_only_allowed,
            "gateways": {"corp": _gw_dict()},
        },
    }
    cfg_restricted = config.parse_config(cfg_doc, cfg_path)
    with pytest.raises(GatewayConfigError) as exc:
        resolve_network_route(cfg_restricted, system_locks=())
    assert exc.value.code == "policy_widening_forbidden"

    # CLI gateway add refuses unlisted broker_url origin!
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {"allowed_gateway_origins": gw_only_allowed},
            }
        ),
        encoding="utf-8",
    )
    rc_add = cli.main(
        [
            "gateway",
            "add",
            "corp",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
            "--broker-url",
            "https://rogue-broker.attacker.example",
            "--zone-header",
            "X-Zone",
            "--zone-value",
            "prod",
        ]
    )
    assert rc_add == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err

    # CLI gateway sync --from-file refuses unlisted broker_url origin!
    assert cli.main(
        [
            "gateway",
            "add",
            "corp",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
        ]
    ) == cli.EXIT_OK
    capsys.readouterr()
    sync_file = tmp_path / "sync-unlisted-broker.json"
    sync_file.write_text(json.dumps(_gw_dict()), encoding="utf-8")
    rc_sync = cli.main(["gateway", "sync", "corp", "--from-file", str(sync_file)])
    assert rc_sync == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err

    # Catalog template validator & slot resolution enforce broker_url origin!
    tpl_raw = _gw_dict()
    tpl = catalog.validate_gateway_template(
        "corp",
        tpl_raw,
        catalog_name="corp-cat",
        allowed_origins=both_allowed,
    )
    assert tpl.profile.connect_broker_origin == "https://connect-broker.corp.example"

    with pytest.raises(catalog.CatalogError) as cexc:
        catalog.validate_gateway_template(
            "corp",
            tpl_raw,
            catalog_name="corp-cat",
            allowed_origins=gw_only_allowed,
        )
    assert cexc.value.code == "policy_widening_forbidden"

    # Catalog resolve_gateway_slot Step 3a (--bind-gateway) refuses unlisted broker_url!
    with pytest.raises(catalog.CatalogError) as cexc2:
        catalog.resolve_gateway_slot(
            cfg_restricted,
            home,
            catalog_id="corp-cat",
            profile_name="dev",
            slot="primary",
            bind_gateways={"primary": "corp"},
        )
    assert cexc2.value.code == "policy_widening_forbidden"


# ---------------------------------------------------------------------------
# FIX-06: Default x-gateway-token + symmetric forbidden headers
# ---------------------------------------------------------------------------

def test_fix06_default_auth_header_and_symmetric_forbidden_headers() -> None:
    assert DEFAULT_AUTH_HEADER == "x-gateway-token"
    assert DEFAULT_AUTH_PREFIX == "Bearer "
    assert not hasattr(gateway_config, "FORBIDDEN_EXTRA_ONLY_HEADERS")
    for h in ("authorization", "x-api-key", "chatgpt-account-id"):
        assert h in FORBIDDEN_HEADER_NAMES

    # Positive control: omitted inject_header defaults to x-gateway-token
    raw_minimal = {
        "url": "https://gateway.corp.example",
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "curator-gateway-cli",
        },
    }
    prof = parse_gateway_profile("corp", raw_minimal)
    assert prof.auth.inject_header == "x-gateway-token"
    assert prof.auth.inject_prefix == "Bearer "
    assert validate_header_name("X-Gateway-Token", context="auth") == "X-Gateway-Token"

    # Negative controls: symmetric refusal on BOTH auth.inject_header and extra_headers
    for forbidden in ("Authorization", "authorization", "X-Api-Key", "x-api-key", "Chatgpt-Account-Id", "CHATGPT-ACCOUNT-ID"):
        bad_auth = _gw_dict()
        bad_auth["auth"]["inject_header"] = forbidden
        with pytest.raises(GatewayConfigError) as exc:
            parse_gateway_profile("corp", bad_auth)
        assert exc.value.code == "gateway_config_invalid", forbidden

        bad_extra = _gw_dict()
        bad_extra["extra_headers"] = {forbidden: "value"}
        with pytest.raises(GatewayConfigError) as exc:
            parse_gateway_profile("corp", bad_extra)
        assert exc.value.code == "gateway_config_invalid", forbidden


# ---------------------------------------------------------------------------
# FIX-12: GatewayTokenManager clears _cached_secret on stop_revocation_watcher
# ---------------------------------------------------------------------------

def test_fix12_stop_revocation_watcher_clears_cached_secret(tmp_path: Path) -> None:
    gw = parse_gateway_profile("corp", _gw_dict())
    store = GatewayCredentialStore(tmp_path, backend=InMemorySecretBackend())
    store.commit_login(gw, _make_secret(gw, access_token="cached-at-1"))
    mgr = GatewayTokenManager(tmp_path, gw, store=store, epoch_poll_interval_seconds=0.05)

    async def _run() -> None:
        assert await mgr.get_access_token() == "cached-at-1"
        assert mgr._cached_secret is not None
        mgr.start_revocation_watcher()
        await mgr.stop_revocation_watcher()
        assert mgr._cached_secret is None

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# FIX-21: Disabled httpx cookie jar in gateway_auth & model_fetchers
# ---------------------------------------------------------------------------

def test_fix21_httpx_cookie_jar_disabled_in_gateway_auth_and_model_fetchers(tmp_path: Path) -> None:
    # Direct NullCookieJar / DisabledCookies checks
    jar = NullCookieJar()
    dc = DisabledCookies()
    dc.set("sid", "secret-cookie")
    dc.update({"other": "val"})
    assert len(jar) == 0
    assert len(dc) == 0

    # gateway_auth._build_gateway_async_client uses NullCookieJar and never stores/sends cookies
    gw = parse_gateway_profile("corp", _gw_dict())
    client = gateway_auth._build_gateway_async_client(gw)
    try:
        assert isinstance(client.cookies.jar, NullCookieJar)
    finally:
        asyncio.run(client.aclose())

    seen_cookies: list[str | None] = []

    def _cookie_handler(request: httpx.Request) -> httpx.Response:
        seen_cookies.append(request.headers.get("cookie"))
        return httpx.Response(
            200,
            json={"ok": True},
            headers={"Set-Cookie": "corp_session=super-secret-cookie; Path=/; HttpOnly"},
        )

    async def _exercise_async_client() -> None:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_cookie_handler),
            cookies=NullCookieJar(),
            trust_env=False,
        ) as c:
            await c.get("https://gateway.corp.example/step1")
            await c.get("https://gateway.corp.example/step2")
            assert len(c.cookies.jar) == 0

    asyncio.run(_exercise_async_client())
    assert seen_cookies == [None, None]

    # model_fetchers._download_url_to_part disables cookies across redirect hops!
    fetcher_cookies: list[str | None] = []
    payload = b"verified-model-weights"

    def _fetcher_handler(request: httpx.Request) -> httpx.Response:
        fetcher_cookies.append(request.headers.get("cookie"))
        if str(request.url).endswith("/start"):
            return httpx.Response(
                302,
                headers={
                    "Location": "https://models.corp.example/final.gguf",
                    "Set-Cookie": "cdn_track=leak-me; Path=/",
                },
            )
        return httpx.Response(200, content=payload)

    policy = model_fetchers.FetchPolicy(
        allowed_model_fetchers=("https",),
        allowed_model_hosts=("models.corp.example",),
    )
    target = tmp_path / "weights.gguf"
    model_fetchers._stream_http_file(
        initial_url="https://models.corp.example/start",
        target_path=target,
        expected_size=len(payload),
        policy=policy,
        transport=httpx.MockTransport(_fetcher_handler),
        dns_resolver=lambda host, port: ["93.184.216.34"],
    )
    assert fetcher_cookies == [None, None]
    assert target.read_bytes() == payload


# ---------------------------------------------------------------------------
# FIX-22: https:// upstream proxy preserves ssl_context in gateway_auth
# ---------------------------------------------------------------------------

def test_fix22_gateway_auth_https_proxy_preserves_ssl_context(tmp_path: Path) -> None:
    ca_pem = _generate_ca_pem(tmp_path)
    ssl_ctx = gateway_config.build_gateway_ssl_context(ca_pem)

    # Positive control: https:// proxy wrapped in httpx.Proxy with exact ssl_context
    wrapped = build_httpx_proxy("https://proxy.corp.example:8443", ssl_ctx)
    assert isinstance(wrapped, httpx.Proxy)
    assert wrapped.ssl_context is ssl_ctx

    # Plain http:// proxy passes through unchanged; None stays None
    assert build_httpx_proxy("http://proxy.corp.example:8080", ssl_ctx) == "http://proxy.corp.example:8080"
    assert build_httpx_proxy(None, ssl_ctx) is None

    # _build_gateway_async_client wires ssl_context into the AsyncClient HTTPS proxy transport
    gw = parse_gateway_profile("corp", _gw_dict(ca_bundle_path=str(ca_pem)))
    client = gateway_auth._build_gateway_async_client(gw, proxy_url="https://proxy.corp.example:8443")
    try:
        mount_transports = list(client._mounts.values())
        assert len(mount_transports) == 1
        pool = getattr(mount_transports[0], "_pool", None)
        assert pool is not None
        proxy_ssl = getattr(pool, "_proxy_ssl_context", None)
        target_ssl = getattr(pool, "_ssl_context", None)
        assert isinstance(proxy_ssl, ssl.SSLContext)
        assert proxy_ssl is target_ssl
        assert proxy_ssl.verify_mode == ssl.CERT_REQUIRED
    finally:
        asyncio.run(client.aclose())


# ---------------------------------------------------------------------------
# FIX-23: Opaque AT, fallback_audience, unconditional issuer, same-gen RT CAS,
#         N4 out-of-band heal, logout+re-login revocation, EAGAIN, shield, liveness
# ---------------------------------------------------------------------------

def test_fix23_n5_rfc6749_opaque_at_fallback_audience_and_unconditional_issuer(tmp_path: Path) -> None:
    # 1. Gateway with audience=None: login receives id_token with aud="client-aud" + opaque AT;
    #    refresh returns RFC 6749 opaque AT with NO id_token, NO sub, NO aud, NO iss, NO scope.
    doc_no_cfg_aud = _gw_dict()
    doc_no_cfg_aud["auth"].pop("audience", None)
    gw_no_aud = parse_gateway_profile("corp", doc_no_cfg_aud)
    store = GatewayCredentialStore(tmp_path, backend=InMemorySecretBackend())

    def _login_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/device/code"):
            return httpx.Response(
                200,
                json={
                    "device_code": "dc-1",
                    "user_code": "CODE-1",
                    "verification_uri": "https://idp.corp.example/verify",
                    "expires_in": 300,
                    "interval": 0,
                },
            )
        return httpx.Response(
            200,
            json={
                "access_token": "rfc6749-opaque-access-token-v1",
                "refresh_token": "rt-opaque-1",
                "token_type": "Bearer",
                "expires_in": 10,
                "scope": "openid gateway:run",
                "id_token": _make_jwt(
                    {"sub": "alice@corp.example", "iss": "https://idp.corp.example", "aud": "client-aud"}
                ),
            },
        )

    async def _run_opaque_flow() -> str:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_login_handler)) as c:
            res = await login_device_flow(
                tmp_path,
                gw_no_aud,
                store=store,
                client=c,
                poll_sleep=lambda _s: None,
                clock=lambda: 1000.0,
            )
            assert res.audience == "client-aud"

        def _refresh_opaque(request: httpx.Request) -> httpx.Response:
            del request
            # Pure RFC 6749 §6 opaque access token refresh response (zero JWT/sub/aud/iss/scope)
            return httpx.Response(
                200,
                json={
                    "access_token": "rfc6749-opaque-access-token-v2",
                    "refresh_token": "rt-opaque-2",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )

        mgr = GatewayTokenManager(
            tmp_path,
            gw_no_aud,
            store=store,
            http_client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_refresh_opaque)),
            clock=lambda: 1020.0,
        )
        return await mgr.get_access_token()

    assert asyncio.run(_run_opaque_flow()) == "rfc6749-opaque-access-token-v2"
    refreshed_secret = store.load_session(gw_no_aud)
    assert refreshed_secret.audience == "client-aud"
    assert refreshed_secret.refresh_token == "rt-opaque-2"

    # 2. Do NOT fabricate synthetic audience when IdP omits aud!
    doc_with_aud = _gw_dict()
    doc_with_aud["auth"]["audience"] = "https://gateway.corp.example"
    gw_with_aud = parse_gateway_profile("corp-aud", doc_with_aud)
    with pytest.raises(GatewayAuthError) as exc:
        gateway_auth._extract_and_verify_token_claims(
            gw_with_aud,
            {
                "access_token": "opaque-no-aud",
                "sub": "alice@corp.example",
                "scope": "openid gateway:run",
            },
        )
    assert exc.value.code == "gateway_account_changed"

    # When gateway.auth.audience is None and IdP omits aud, returned audience is None (not fabricated).
    sub, iss, aud, scopes = gateway_auth._extract_and_verify_token_claims(
        gw_no_aud,
        {
            "access_token": "opaque-no-aud",
            "sub": "alice@corp.example",
            "scope": "openid gateway:run",
        },
    )
    assert (sub, iss, aud) == ("alice@corp.example", "https://idp.corp.example", None)
    assert set(scopes) == {"openid", "gateway:run"}

    # 3. Unconditional issuer check: empty secret.issuer MUST fail closed when gateway.auth.issuer is set!
    mgr_iss = GatewayTokenManager(tmp_path, gw_no_aud, store=store)
    empty_iss_secret = _make_secret(gw_no_aud, issuer="")
    with pytest.raises(GatewayAuthError) as exc_iss:
        mgr_iss._bind_or_verify_identity(empty_iss_secret)
    assert exc_iss.value.code == "gateway_account_changed"


def test_fix23_n5_same_generation_stale_refresh_token_cas(tmp_path: Path) -> None:
    gw = parse_gateway_profile("corp", _gw_dict())
    store = GatewayCredentialStore(tmp_path, backend=InMemorySecretBackend())
    # Another worker already rotated rt-1 -> rt-2 within the SAME login_generation=1!
    store.commit_login(gw, _make_secret(gw, epoch=1, login_generation=1, access_token="at-2", refresh_token="rt-2"))
    mgr = GatewayTokenManager(tmp_path, gw, store=store)

    # Stale worker failing on rt-1 in gen=1 MUST NOT revoke rt-2!
    stale = asyncio.run(
        mgr.handle_refresh_failure(
            expected_login_generation=1,
            expected_refresh_token="rt-1",
            oauth_error="invalid_grant",
        )
    )
    assert stale is False
    ep = store.read_epoch(gw.id)
    assert ep is not None and ep.revoked is False and ep.epoch == 1
    assert store.load_session(gw).refresh_token == "rt-2"

    # Positive control: matching (gen=1, rt-2) DOES revoke!
    matched = asyncio.run(
        mgr.handle_refresh_failure(
            expected_login_generation=1,
            expected_refresh_token="rt-2",
            oauth_error="invalid_grant",
        )
    )
    assert matched is True
    ep2 = store.read_epoch(gw.id)
    assert ep2 is not None and ep2.revoked is True and ep2.epoch == 2


def test_fix23_n4_same_account_out_of_band_heal_and_fast_logout_relogin_revocation(tmp_path: Path) -> None:
    gw = parse_gateway_profile("corp", _gw_dict())
    store = GatewayCredentialStore(tmp_path, backend=InMemorySecretBackend())
    store.commit_login(gw, _make_secret(gw, epoch=1, login_generation=1, access_token="at-1", subject="alice@corp.example"))

    # 1. N4 same-account out-of-band login heal (without logout: epoch 1->2, gen 1->2)
    mgr = GatewayTokenManager(tmp_path, gw, store=store, epoch_poll_interval_seconds=0.05)
    assert asyncio.run(mgr.get_access_token()) == "at-1"
    assert (mgr.bound_epoch, mgr.bound_login_generation) == (1, 1)

    store.commit_login(gw, _make_secret(gw, epoch=2, login_generation=2, access_token="at-2-healed", subject="alice@corp.example"))
    assert mgr.check_revoked() is False
    assert asyncio.run(mgr.get_access_token()) == "at-2-healed"
    assert (mgr.bound_epoch, mgr.bound_login_generation) == (2, 2)

    # 2. Logout + re-login within the 250ms poll window (epoch 2->3 revoked, then 3->4 gen 2->3 active):
    #    revocation count jumped (4-3=1 != 2-2=0) -> MUST trigger immediate revocation!
    revoked_reasons: list[str] = []
    mgr.add_revocation_listener(revoked_reasons.append)
    logout_gateway(tmp_path, gw, store=store)  # epoch=3, gen=2, revoked=True
    store.commit_login(gw, _make_secret(gw, epoch=4, login_generation=3, access_token="at-relogin", subject="alice@corp.example"))
    assert mgr.check_revoked() is True
    assert revoked_reasons == ["gateway_session_revoked"]
    with pytest.raises(GatewayAuthError) as exc:
        asyncio.run(mgr.get_access_token())
    assert exc.value.code == "gateway_session_revoked"

    # 3. Deleted .epoch file after pinning MUST immediately trigger revocation!
    mgr_del = GatewayTokenManager(tmp_path, gw, store=store, epoch_poll_interval_seconds=0.05)
    assert mgr_del.check_revoked() is False  # pins (epoch=4, gen=3)
    store.epoch_path(gw.id).unlink()
    assert mgr_del.check_revoked() is True
    assert mgr_del.revocation_reason == "gateway_session_revoked"


def test_fix23_epoch_eagain_retry_and_state_dir_custody(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gw = parse_gateway_profile("corp", _gw_dict())
    store = GatewayCredentialStore(tmp_path, backend=InMemorySecretBackend())
    store.commit_login(gw, _make_secret(gw, access_token="at-live"))
    mgr = GatewayTokenManager(tmp_path, gw, store=store)
    assert asyncio.run(mgr.get_access_token()) == "at-live"

    # Transient EAGAIN on .epoch read MUST NOT permanently latch _revoked=True!
    orig_read = store.read_epoch
    calls = {"n": 0}

    def _flaky_read(gw_id: str) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(errno.EAGAIN, "temporarily unavailable")
        return orig_read(gw_id)

    monkeypatch.setattr(store, "read_epoch", _flaky_read)
    assert mgr.check_revoked() is False
    assert mgr.is_revoked is False
    assert mgr.check_revoked() is False
    assert asyncio.run(mgr.get_access_token()) == "at-live"
    monkeypatch.setattr(store, "read_epoch", orig_read)

    # POSIX: permissive mode on state/gateways fails closed on read_epoch!
    if os.name == "posix":
        gw_dir = store.epoch_dir()
        os.chmod(gw_dir, 0o755)
        try:
            with pytest.raises(GatewayKeychainError) as exc:
                store.read_epoch(gw.id)
            assert exc.value.code == "gateway_custody_mismatch"
        finally:
            os.chmod(gw_dir, 0o700)


def test_fix23_refresh_liveness_outside_lock_and_asyncio_shield(tmp_path: Path) -> None:
    gw = parse_gateway_profile("corp", _gw_dict())
    store = GatewayCredentialStore(tmp_path, backend=InMemorySecretBackend())
    store.commit_login(
        gw,
        _make_secret(
            gw,
            epoch=1,
            login_generation=1,
            access_token="at-expired",
            refresh_token="rt-1",
            expires_at=time.time() - 120.0,
        ),
    )

    # 1. Stalled IdP refresh MUST NOT starve concurrent logout_gateway (GatewayLock released during HTTP)!
    async def _run_liveness() -> None:
        idp_entered = asyncio.Event()
        idp_release = asyncio.Event()

        class _StalledTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                del request
                idp_entered.set()
                await idp_release.wait()
                return httpx.Response(
                    200,
                    json={
                        "access_token": "at-stale-after-logout",
                        "refresh_token": "rt-stale",
                        "expires_in": 3600,
                    },
                )

        mgr = GatewayTokenManager(
            tmp_path,
            gw,
            store=store,
            http_client_factory=lambda: httpx.AsyncClient(transport=_StalledTransport()),
        )
        refresh_task = asyncio.create_task(mgr.get_access_token())
        await asyncio.wait_for(idp_entered.wait(), timeout=2.0)

        # Acquire GatewayLock via logout_gateway WHILE refresh HTTP is stalled!
        t0 = time.monotonic()
        tombstone = await asyncio.to_thread(logout_gateway, tmp_path, gw, store=store, lock_timeout_seconds=1.0)
        elapsed = time.monotonic() - t0
        assert tombstone.revoked is True and tombstone.epoch == 2
        assert elapsed < 0.8

        idp_release.set()
        with pytest.raises(GatewayAuthError) as exc:
            await refresh_task
        assert exc.value.code == "gateway_epoch_changed"
        assert store.read_epoch(gw.id).revoked is True  # type: ignore[union-attr]

    asyncio.run(_run_liveness())

    # 2. asyncio.shield preserves rotated single-use refresh_token if caller is cancelled mid-exchange!
    store.commit_login(
        gw,
        _make_secret(
            gw,
            epoch=3,
            login_generation=2,
            access_token="at-expired-2",
            refresh_token="rt-single-use",
            expires_at=time.time() - 120.0,
        ),
    )

    async def _run_shield() -> None:
        idp_entered = asyncio.Event()
        idp_release = asyncio.Event()

        class _SlowSuccessTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                del request
                idp_entered.set()
                await idp_release.wait()
                return httpx.Response(
                    200,
                    json={
                        "access_token": "at-shielded-ok",
                        "refresh_token": "rt-shielded-preserved",
                        "expires_in": 3600,
                    },
                )

        mgr = GatewayTokenManager(
            tmp_path,
            gw,
            store=store,
            http_client_factory=lambda: httpx.AsyncClient(transport=_SlowSuccessTransport()),
        )
        caller = asyncio.create_task(mgr.get_access_token())
        await asyncio.wait_for(idp_entered.wait(), timeout=2.0)
        caller.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller

        # Release IdP and let shielded commit finish persisting the rotated refresh_token!
        idp_release.set()
        for pending in list(mgr._pending_refresh_tasks):
            await asyncio.wait_for(pending, timeout=2.0)

        saved = store.load_session(gw)
        assert saved.access_token == "at-shielded-ok"
        assert saved.refresh_token == "rt-shielded-preserved"

    asyncio.run(_run_shield())


# ---------------------------------------------------------------------------
# FIX-24: Native macOS Security.framework ctypes backend (>4096 B + error mapping)
# ---------------------------------------------------------------------------

def test_fix24_macos_security_framework_large_payload_and_errors() -> None:
    api = _FakeMacOSSecurityAPI()
    backend = MacOSKeychainBackend(api=api)

    # Large >4096 B payload (12 KiB with arbitrary bytes) round-trips cleanly!
    large_payload = json.dumps(
        {
            "access_token": "jwt-" + ("A" * 6000),
            "refresh_token": "rt-" + ("B" * 6000),
        }
    ).encode("utf-8")
    assert len(large_payload) > 12000

    backend.set("csk.gateway", "slot:large", large_payload)
    assert backend.get("csk.gateway", "slot:large") == large_payload
    assert api.live_handles == set()

    # Overwrite triggers errSecDuplicateItem -> SecItemUpdate cleanly!
    large_v2 = large_payload + b"-updated"
    backend.set("csk.gateway", "slot:large", large_v2)
    assert "SecItemUpdate" in api.calls
    assert backend.get("csk.gateway", "slot:large") == large_v2

    # Concurrent delete between SecItemAdd(duplicate) and SecItemUpdate(not found) retries Add cleanly!
    api.simulate_delete_before_update = True
    large_v3 = large_payload + b"-retried"
    backend.set("csk.gateway", "slot:large", large_v3)
    assert backend.get("csk.gateway", "slot:large") == large_v3

    # Delete removes item; second delete returns False (errSecItemNotFound -> False)
    assert backend.delete("csk.gateway", "slot:large") is True
    assert backend.delete("csk.gateway", "slot:large") is False
    assert backend.get("csk.gateway", "slot:large") is None
    assert api.live_handles == set()

    # errSecInteractionNotAllowed (-25308) -> gateway_keychain_locked
    locked = MacOSKeychainBackend(api=_FakeMacOSSecurityAPI(forced_status=ERR_SEC_INTERACTION_NOT_ALLOWED))
    for op in (
        lambda: locked.get("csk.gateway", "slot:x"),
        lambda: locked.set("csk.gateway", "slot:x", b"secret"),
        lambda: locked.delete("csk.gateway", "slot:x"),
    ):
        with pytest.raises(GatewayKeychainError) as exc:
            op()
        assert exc.value.code == "gateway_keychain_locked"

    # errSecAuthFailed (-25293) maps deterministically to gateway_keychain_locked!
    auth_failed = MacOSKeychainBackend(api=_FakeMacOSSecurityAPI(forced_status=ERR_SEC_AUTH_FAILED))
    for op in (
        lambda: auth_failed.get("csk.gateway", "slot:x"),
        lambda: auth_failed.set("csk.gateway", "slot:x", b"secret"),
        lambda: auth_failed.delete("csk.gateway", "slot:x"),
    ):
        with pytest.raises(GatewayKeychainError) as exc:
            op()
        assert exc.value.code == "gateway_keychain_locked"

    # Other non--25300 OSStatus errors (e.g. errSecNotAvailable -25291) fail closed as unavailable!
    failed = MacOSKeychainBackend(api=_FakeMacOSSecurityAPI(forced_status=-25291))
    for op in (
        lambda: failed.get("csk.gateway", "slot:x"),
        lambda: failed.set("csk.gateway", "slot:x", b"secret"),
        lambda: failed.delete("csk.gateway", "slot:x"),
    ):
        with pytest.raises(GatewayKeychainError) as exc:
            op()
        assert exc.value.code == "gateway_keychain_unavailable"


# ---------------------------------------------------------------------------
# FIX-25: Cancel-safe GatewayLock.acquire(cancel=...)
# ---------------------------------------------------------------------------

def test_fix25_cancel_safe_gateway_lock_no_fd_leak(tmp_path: Path) -> None:
    # 1. Pre-cancelled event refuses immediately without acquiring lock
    pre_cancel = threading.Event()
    pre_cancel.set()
    lock = GatewayLock(tmp_path, "corp", timeout_seconds=5.0)
    with pytest.raises(GatewayAuthError) as exc:
        lock.acquire(cancel=pre_cancel)
    assert exc.value.code == "gateway_lock_cancelled"
    assert lock._fd is None

    # 2. Cancelling async_gateway_lock while contended releases cleanly so subsequent lock succeeds
    async def _run_cancel() -> None:
        holder = GatewayLock(tmp_path, "corp", timeout_seconds=2.0)
        holder.acquire()
        entered = False

        async def _waiter() -> None:
            nonlocal entered
            async with async_gateway_lock(tmp_path, "corp", timeout_seconds=5.0):
                entered = True

        waiter = asyncio.create_task(_waiter())
        await asyncio.sleep(0.05)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert entered is False
        holder.release()

        # Proof no worker thread leaked the lock: immediate re-acquisition succeeds!
        async with async_gateway_lock(tmp_path, "corp", timeout_seconds=0.5):
            pass

    asyncio.run(_run_cancel())


# ---------------------------------------------------------------------------
# FIX-26: Default CLI blocked_hosts[] union + GUI separation + require_zone_echo=True
# ---------------------------------------------------------------------------

def test_fix26_cli_blocked_hosts_union_disjoint_run_and_default_zone_echo() -> None:
    # Even when blocked_hosts is omitted, canonical inference/upload hosts are unioned in!
    cr = parse_connect_relay_config(
        {
            "broker_url": "https://connect-broker.corp.example",
            "zone_header": "X-Zone",
            "zone_value": "prod",
            "login_allowed_hosts": ["chatgpt.com", "idp.corp.example"],
            "run_allowed_hosts": ["registry.corp.example"],
            "gui_connect_allowed_hosts": ["api.anthropic.com", "chatgpt.com"],
        }
    )
    assert cr.require_zone_echo is True
    for host in DEFAULT_CLI_BLOCKED_HOSTS:
        assert host in cr.blocked_hosts

    # Overlapping run_allowed_hosts with canonical CLI blocked hosts MUST fail at parse time!
    for bad_run_host in ("api.anthropic.com", "api.openai.com", "chatgpt.com", "files.chatgpt.com", ".chatgpt.com"):
        with pytest.raises(GatewayConfigError) as exc:
            parse_connect_relay_config(
                {
                    "broker_url": "https://connect-broker.corp.example",
                    "zone_header": "X-Zone",
                    "zone_value": "prod",
                    "run_allowed_hosts": [bad_run_host],
                }
            )
        assert exc.value.code == "gateway_config_invalid", bad_run_host

    # Default require_zone_echo=True refuses missing zone_header/zone_value unless explicitly False
    with pytest.raises(GatewayConfigError) as exc:
        parse_connect_relay_config({"broker_url": "https://connect-broker.corp.example"})
    assert exc.value.code == "gateway_config_invalid"


# ---------------------------------------------------------------------------
# FIX-28: User-layer ca_bundle_path forbidden in hardened posture
# ---------------------------------------------------------------------------

def test_fix28_user_layer_ca_bundle_forbidden_in_hardened(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ca_pem = _generate_ca_pem(tmp_path)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_path = tmp_path / "system-config.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    # Positive control 1: permissive/standard allows user ca_bundle_path
    p_std = parse_gateway_profile("corp", _gw_dict(ca_bundle_path=str(ca_pem)), posture="permissive")
    assert p_std.ca_bundle_path == str(ca_pem)

    # Positive control 2: System Policy ca_bundle_path allowed in hardened posture
    p_sys = parse_gateway_profile(
        "corp",
        _gw_dict(ca_bundle_path=str(ca_pem)),
        posture="hardened",
        from_system_policy=True,
    )
    assert p_sys.ca_bundle_path == str(ca_pem)

    # Negative control 1: user-layer parse_gateway_profile in hardened -> policy_widening_forbidden
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", _gw_dict(ca_bundle_path=str(ca_pem)), posture="hardened")
    assert exc.value.code == "policy_widening_forbidden"

    # Negative control 2: CLI `gateway add --ca-bundle` under hardened -> EXIT_POLICY
    sys_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "security_posture": "hardened",
                "locked": ["security_posture"],
                "network": {
                    "allowed_gateway_origins": [
                        "https://gateway.corp.example",
                        "https://connect-broker.corp.example",
                    ],
                    "gateways": {
                        "sys-gw": _gw_dict(ca_bundle_path=str(ca_pem)),
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    # System Policy gateway with ca_bundle_path loads cleanly under hardened!
    eff_cfg = config.load_config(cfg_path, quiet=True)
    loaded_profiles, _ = load_gateways_from_config(eff_cfg)
    assert loaded_profiles["sys-gw"].ca_bundle_path == str(ca_pem)

    rc_add = cli.main(
        [
            "gateway",
            "add",
            "user-gw",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
            "--ca-bundle",
            str(ca_pem),
        ]
    )
    assert rc_add == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err

    # Negative control 3: hand-edited user config with ca_bundle_path in hardened -> refused on load!
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {
                    "gateways": {
                        "user-gw": {
                            "url": "https://gateway.corp.example",
                            "auth": {"mode": "none"},
                            "ca_bundle_path": str(ca_pem),
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    cfg_with_user_ca = config.load_config(cfg_path, quiet=True)
    with pytest.raises(GatewayConfigError) as exc_load:
        load_gateways_from_config(cfg_with_user_ca)
    assert exc_load.value.code == "policy_widening_forbidden"


# ---------------------------------------------------------------------------
# FIX-29: Gateway CLI contract + gateway_config.py hygiene
# ---------------------------------------------------------------------------

def test_fix29_gateway_sync_from_file_consent_diff_lock_order_and_namespace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_path = tmp_path / "sys.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    assert cli.main(
        [
            "gateway",
            "add",
            "corp",
            "--url",
            "https://gateway.corp.example",
            "--issuer",
            "https://idp.corp.example",
            "--client-id",
            "curator-gateway-cli",
        ]
    ) == cli.EXIT_OK
    capsys.readouterr()

    # Seed active custody session
    cfg = config.load_config(cfg_path, quiet=True)
    orig_prof = parse_gateway_profile("corp", cfg.network.gateways["corp"])
    backend = gateway_keychain.Tier1FileSecretBackend(home, posture="permissive")
    store = GatewayCredentialStore(home, backend=backend, posture="permissive")
    store.commit_login(orig_prof, _make_secret(orig_prof, epoch=1, login_generation=1, access_token="at-active"))
    monkeypatch.setattr(gateway_keychain, "default_secret_backend", lambda csk_home, *, posture="permissive": backend)

    # Sync file changing ONLY keychain_namespace
    ns_file = tmp_path / "sync-ns.json"
    ns_doc = orig_prof.to_dict()
    ns_doc["keychain_namespace"] = "alt_ns"
    ns_file.write_text(json.dumps(ns_doc), encoding="utf-8")

    # 1. --non-interactive without --confirm-gateway-digest MUST refuse EXIT_POLICY without revoking custody!
    rc_ni = cli.main(["--non-interactive", "gateway", "sync", "corp", "--from-file", str(ns_file)])
    assert rc_ni == cli.EXIT_POLICY
    assert "gateway_consent_required" in capsys.readouterr().err
    assert store.read_epoch("corp").revoked is False  # type: ignore[union-attr]

    # 2. Interactive TTY confirmation prints diff (render_gateway_template_diff); 'n' declines without revoking!
    import sys as _sys

    monkeypatch.setattr(_sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(_sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(_sys.stderr, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    rc_decline = cli.main(["gateway", "sync", "corp", "--from-file", str(ns_file)])
    assert rc_decline == cli.EXIT_POLICY
    err_decline = capsys.readouterr().err
    assert "keychain_namespace" in err_decline
    assert "gateway_consent_declined" in err_decline
    assert store.read_epoch("corp").revoked is False  # type: ignore[union-attr]

    # 3. Invalid sync (alias colliding with another gateway) refuses BEFORE calling logout_gateway!
    assert cli.main(["gateway", "add", "other", "--url", "https://other.corp.example", "--auth-mode", "none"]) == cli.EXIT_OK
    capsys.readouterr()
    bad_sync_file = tmp_path / "bad-sync.json"
    bad_doc = orig_prof.to_dict()
    bad_doc["url"] = "https://gateway-v2.corp.example"
    bad_doc["aliases"] = ["other"]  # collides with existing gateway 'other'!
    bad_sync_file.write_text(json.dumps(bad_doc), encoding="utf-8")
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    rc_collide = cli.main(["gateway", "sync", "corp", "--from-file", str(bad_sync_file)])
    assert rc_collide == cli.EXIT_POLICY
    capsys.readouterr()
    # Custody MUST STILL BE INTACT because validation ran before logout_gateway!
    assert store.read_epoch("corp").revoked is False  # type: ignore[union-attr]
    assert store.load_session(orig_prof).access_token == "at-active"

    # 4. Positive control: confirming namespace change revokes old namespace & bumps .epoch!
    rc_ok = cli.main(["gateway", "sync", "corp", "--from-file", str(ns_file), "--json"])
    assert rc_ok == cli.EXIT_OK
    res_ok = json.loads(capsys.readouterr().out)["synced"][0]
    assert res_ok["changed"] is True
    assert res_ok["slot_changed"] is True
    assert res_ok["namespace_changed"] is True
    ep_after = store.read_epoch("corp")
    assert ep_after is not None and ep_after.revoked is True and ep_after.epoch == 2


def test_fix29_gateway_remove_in_use_and_force(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_path = tmp_path / "sys.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {
                    "api": {"path": str(tmp_path / "repo-api"), "gateway": "proj-gw"},
                },
                "network": {
                    "gateway": "def-gw",
                    "gateway_bindings": {"backend": "bind-gw"},
                    "gateways": {
                        "def-gw": {"url": "https://def.corp.example", "auth": {"mode": "none"}},
                        "proj-gw": {"url": "https://proj.corp.example", "auth": {"mode": "none"}},
                        "bind-gw": {"url": "https://bind.corp.example", "auth": {"mode": "none"}},
                        "unused-gw": {"url": "https://unused.corp.example", "auth": {"mode": "none"}},
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    # Unused gateway removes cleanly without --force (positive control)
    assert cli.main(["gateway", "remove", "unused-gw", "--json"]) == cli.EXIT_OK
    capsys.readouterr()

    # Referenced gateways refuse gateway_in_use without --force
    for gw_name, expected_ref in (
        ("def-gw", "network.gateway"),
        ("proj-gw", "projects.api.gateway"),
        ("bind-gw", "network.gateway_bindings.backend"),
    ):
        rc = cli.main(["gateway", "remove", gw_name])
        assert rc == cli.EXIT_POLICY
        err = capsys.readouterr().err
        assert "gateway_in_use" in err and expected_ref in err

    # With --force, each removes cleanly and clears dangling references
    for gw_name in ("def-gw", "proj-gw", "bind-gw"):
        assert cli.main(["gateway", "remove", gw_name, "--force", "--json"]) == cli.EXIT_OK
        capsys.readouterr()

    final_cfg = config.load_config(cfg_path, quiet=True)
    assert final_cfg.network.gateways == {}
    assert final_cfg.network.gateway is None
    assert final_cfg.network.gateway_bindings == {}
    assert final_cfg.projects["api"].gateway is None


def test_fix29_cli_alias_canonical_syntax_secret_argv_refusal_and_login_no_browser(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_path = tmp_path / "sys.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    assert cli.main(
        [
            "gateway",
            "add",
            "corp",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
        ]
    ) == cli.EXIT_OK
    capsys.readouterr()

    # Canonical `gateway alias <name> <slot>` and `gateway alias <name> <slot> --remove`
    assert cli.main(["gateway", "alias", "corp", "primary", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out) == {"alias": "primary", "target": "corp"}

    assert cli.main(["gateway", "alias", "corp", "primary", "--remove", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out) == {"alias": "primary", "removed": True}

    # Secret-bearing --extra-header and --auth-prefix tokens refused WITHOUT echoing secrets!
    secret_cases = [
        (["--extra-header", "X-Custom=Bearer secret-bearer-999"], "secret-bearer-999"),
        (["--extra-header", "X-Custom=sk-ant-api03-supersecret123456"], "sk-ant-api03-supersecret123456"),
        (["--extra-header", "X-Api-Secret=top-secret-val"], "top-secret-val"),
        (["--auth-prefix", "Bearer leaked-prefix-token-777"], "leaked-prefix-token-777"),
        (["--auth-prefix", "sk-live-secret12345678"], "sk-live-secret12345678"),
    ]
    for extra_flags, secret_text in secret_cases:
        rc = cli.main(
            [
                "gateway",
                "add",
                "bad-secret",
                "--url",
                "https://gateway.corp.example",
                "--auth-mode",
                "none",
                *extra_flags,
            ]
        )
        assert rc == cli.EXIT_POLICY, extra_flags
        captured = capsys.readouterr()
        assert secret_text not in captured.out and secret_text not in captured.err

    # `gateway login --no-browser` flag parsed cleanly
    parser = cli.build_parser()
    parsed = parser.parse_args(["gateway", "login", "corp", "--no-browser"])
    assert parsed.no_browser is True and parsed.name == "corp"


def test_fix29_gateway_config_hygiene(tmp_path: Path) -> None:
    # 1. Case-insensitive gateway ID collision (APFS safety)
    with pytest.raises(GatewayConfigError) as exc:
        validate_gateway_layer(
            {
                "Corp": {"url": "https://a.corp.example", "auth": {"mode": "none"}},
                "corp": {"url": "https://b.corp.example", "auth": {"mode": "none"}},
            }
        )
    assert exc.value.code == "gateway_config_invalid"

    # 2. Clean GatewayConfigError (never AssertionError!) on network.gateway="direct"
    cfg_direct_gw = config.parse_config(
        {
            "schema_version": 10,
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            "network": {"route": "gateway", "gateway": "direct"},
        },
        tmp_path / "config.json",
    )
    with pytest.raises(GatewayConfigError) as exc_direct:
        resolve_network_route(cfg_direct_gw, system_locks=())
    assert exc_direct.value.code == "gateway_config_invalid"

    # 3. allow_wildcard_star=False in parse_connect_relay_config
    for field in ("login_allowed_hosts", "run_allowed_hosts", "blocked_hosts", "gui_connect_allowed_hosts"):
        with pytest.raises(GatewayConfigError) as exc_star:
            parse_connect_relay_config(
                {
                    "broker_url": "https://connect-broker.corp.example",
                    "zone_header": "X-Zone",
                    "zone_value": "prod",
                    field: ["*.corp.example"],
                }
            )
        assert exc_star.value.code == "gateway_config_invalid", field

    # 4. Expanded PSL & numeric IP shorthand rejection
    for bad_host in (
        "127.1",
        "0x7f000001",
        "0177.0.0.1",
        "127.0x1",
        "2130706433",
        ".azureedge.net",
        ".r2.cloudflarestorage.com",
        ".tokyo.jp",
        ".uk.com",
        "us-east-1.lambda-url.amazonaws.com",
    ):
        with pytest.raises(GatewayConfigError) as exc_host:
            validate_psl_host_rule(bad_host, context="test")
        assert exc_host.value.code == "gateway_config_invalid", bad_host

    for bad_num_url in ("https://127.1", "https://0x7f000001", "https://0177.0.0.1", "https://2130706433"):
        with pytest.raises(GatewayConfigError) as exc_url:
            normalize_gateway_url(bad_num_url)
        assert exc_url.value.code == "gateway_config_invalid", bad_num_url

    # 5. Duplicate provider_prefixes rejected
    dup_pref = _gw_dict(provider_prefixes={"anthropic": "/v1", "openai": "/v1"})
    with pytest.raises(GatewayConfigError) as exc_dup:
        parse_gateway_profile("corp", dup_pref)
    assert exc_dup.value.code == "gateway_config_invalid"

    # 6. Trailing dot normalization in host_matches_rule
    assert host_matches_rule("API.Corp.Example.", ".corp.example.") is True
    assert host_matches_rule("api.corp.example.", "api.corp.example.") is True
    assert host_matches_rule(".", ".") is False

    # 7. NO_PROXY emits ::1 without brackets
    no_proxy = build_no_proxy_value([".internal.corp.example"])
    assert no_proxy == "127.0.0.1,localhost,::1,.internal.corp.example"
    assert "[::1]" not in no_proxy

    # 8. Printable ASCII enforcement in validate_header_value
    assert validate_header_value("Bearer ", context="test") == "Bearer "
    for bad_val in ("caf\u00e9", "val\twith-tab", "val\u00a0nbsp", "bad\x7fdel"):
        with pytest.raises(GatewayConfigError) as exc_hv:
            validate_header_value(bad_val, context="test")
        assert exc_hv.value.code == "gateway_config_invalid", bad_val
