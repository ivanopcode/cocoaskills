"""Wave 1 deterministic tests for gateway config, custody/keychain, auth/refresh, CLI, and offline doctor.

Covers N3, N4, N5 (including 5 parallel OS worker processes hitting single-use refresh_token
rotation, stale failure writer CAS, and Windows >2,560B immutable chunked manifests),
PSL/symmetric-header/trailing-slash/disjoint-list/monotonic-precedence validation,
interactive-TTY harness selection, TLS CA synthesis, `csk gateway *`, and offline `doctor`.
"""
from __future__ import annotations

import asyncio
import base64
from dataclasses import replace
import datetime
import hashlib
import http.server
import json
import multiprocessing
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
import pytest

from csk import cli, config, doctor, gateway_auth, gateway_cli, gateway_config, gateway_keychain
from csk.gateway_auth import (
    BoundIdentity,
    GatewayAuthError,
    GatewayLock,
    GatewayTokenManager,
    async_gateway_lock,
    login_device_flow,
    logout_gateway,
    verify_health_probe,
)
from csk.gateway_config import (
    GatewayConfigError,
    GatewayProfile,
    build_gateway_ssl_context,
    build_no_proxy_value,
    map_profile_providers,
    normalize_gateway_url,
    parse_gateway_profile,
    resolve_harness_selector,
    resolve_network_route,
    synthesize_combined_ca_bundle,
    validate_gateway_layer,
    validate_header_name,
    validate_psl_host_rule,
)
from csk.gateway_keychain import (
    GatewayCredentialStore,
    GatewayEpochState,
    GatewayKeychainError,
    GatewaySessionSecret,
    InMemorySecretBackend,
    InMemoryWindowsRawCredStore,
    LinuxCompositeSecretBackend,
    LinuxSecretToolBackend,
    MacOSKeychainBackend,
    Tier1FileSecretBackend,
    WINDOWS_CRED_MAX_BLOB_BYTES,
    WindowsChunkedCredentialBackend,
    compute_slot_key,
    jcs_canonicalize,
    slot_key_for_gateway,
)


# ---------------------------------------------------------------------------
# Helpers & Fixtures
# ---------------------------------------------------------------------------

def _sample_gateway_dict(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "url": "https://gateway.corp.example",
        "aliases": ["corp-gw"],
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "curator-gateway-cli",
            "device_authorization_endpoint": "https://idp.corp.example/oauth/device/code",
            "token_endpoint": "https://idp.corp.example/oauth/token",
            "audience": "https://gateway.corp.example",
            "scopes": ["openid", "gateway:run"],
            "inject_header": "x-gateway-token",
            "inject_prefix": "Bearer ",
        },
        "extra_headers": {"X-Corp-Tenant": "eng"},
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
        },
        "blocked_agent_path_prefixes": ["/admin", "/internal/tokens"],
        "health_probe": {
            "path": "/health",
            "field": "zone",
            "expected_zone": "corp-prod",
        },
        "connect_relay": {
            "broker_url": "https://connect-broker.corp.example",
            "auth_username": "csk",
            "zone_header": "X-Gateway-Zone",
            "zone_value": "corp-prod",
            "require_zone_echo": True,
            "login_allowed_hosts": ["idp.corp.example", ".auth.corp.example"],
            "run_allowed_hosts": ["registry.corp.example", ".pkg.corp.example"],
            "blocked_hosts": ["api.openai.com", "api.anthropic.com", "idp.corp.example"],
            "gui_connect_allowed_hosts": ["idp.corp.example"],
            "internal_no_proxy_suffixes": [".internal.corp.example"],
            "unlisted_hosts": "refuse",
        },
    }
    doc.update(overrides)
    return doc


def _sample_gateway(gw_id: str = "corp", **overrides: Any) -> GatewayProfile:
    return parse_gateway_profile(gw_id, _sample_gateway_dict(**overrides))


def _make_jwt(claims: dict[str, Any]) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode("ascii")
    return f"{hdr}.{body}.sig"


def _make_secret(
    gw: GatewayProfile,
    *,
    epoch: int = 1,
    login_generation: int = 1,
    access_token: str = "at-initial-secret",
    refresh_token: str | None = "rt-initial-secret",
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
        audience=gw.auth.audience if audience is None else audience,
        granted_scopes=granted_scopes,
    )


def _generate_self_signed_ca_and_leaf(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Generate an ephemeral test CA cert + localhost server cert/key for TLS verification tests."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CSK Test Corp Root CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    import ipaddress

    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_subject)
        .issuer_name(ca_subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")), x509.DNSName("localhost")]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = tmp_path / "corp-ca.pem"
    leaf_pem = tmp_path / "leaf-cert.pem"
    leaf_key_pem = tmp_path / "leaf-key.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_pem.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    leaf_key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, leaf_pem, leaf_key_pem


class _FakeTTY:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


# ---------------------------------------------------------------------------
# 1. Gateway Configuration Validation, PSL, Headers, Precedence & Resolvers
# ---------------------------------------------------------------------------

def test_gateway_url_normalization_and_trailing_slash_refusal() -> None:
    # Positive controls
    assert normalize_gateway_url("https://GATEWAY.CORP.EXAMPLE:443") == "https://gateway.corp.example"
    assert normalize_gateway_url("https://gateway.corp.example:8443/api/v1") == "https://gateway.corp.example:8443/api/v1"

    bad_urls = [
        "https://gateway.corp.example/",
        "https://gateway.corp.example/api/",
        "http://gateway.corp.example",
        "https://user:pass@gateway.corp.example",
        "https://gateway.corp.example/api?foo=1",
        "https://gateway.corp.example/api#frag",
        "https://gateway.corp.example/api%2fv1",
        "https://gateway.corp.example/a\\b",
        "https://gateway.corp.example/a/../b",
        "https://gateway.corp.example/a;b",
    ]
    for bad in bad_urls:
        with pytest.raises(GatewayConfigError) as exc:
            normalize_gateway_url(bad)
        assert exc.value.code == "gateway_config_invalid", bad


def test_psl_host_rules_and_disjoint_sets() -> None:
    # Positive controls
    assert validate_psl_host_rule("IDP.Corp.Example", context="test") == "idp.corp.example"
    assert validate_psl_host_rule(".corp.example", context="test") == ".corp.example"
    assert validate_psl_host_rule("myorg.github.io", context="test") == "myorg.github.io"
    assert validate_psl_host_rule("app.us-east-1.compute.amazonaws.com", context="test") == "app.us-east-1.compute.amazonaws.com"

    # Negative: bare TLDs, ICANN eTLDs, cloud multi-tenant PSL suffixes, IP literals, wildcards
    bad_rules = [
        "com",
        ".com",
        "localhost",
        "co.uk",
        ".co.uk",
        ".com.au",
        "github.io",
        ".github.io",
        ".amazonaws.com",
        "us-east-1.compute.amazonaws.com",
        "127.0.0.1",
        "::1",
        "[::1]",
        "idp.corp.example:443",
        "https://idp.corp.example",
        "*",
        "*.com",
        "*.corp.example",  # allow_wildcard_star=False by default
        "idp.corp.example.",
    ]
    for bad in bad_rules:
        with pytest.raises(GatewayConfigError) as exc:
            validate_psl_host_rule(bad, context="test")
        assert exc.value.code == "gateway_config_invalid", bad

    # Disjointness: run_allowed_hosts vs blocked_hosts (both exact and suffix overlap!)
    gw_ok = _sample_gateway()
    assert gw_ok.connect_relay is not None

    overlapping_run_blocked = _sample_gateway_dict()
    overlapping_run_blocked["connect_relay"]["run_allowed_hosts"] = ["api.corp.example"]
    overlapping_run_blocked["connect_relay"]["blocked_hosts"] = [".corp.example"]
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", overlapping_run_blocked)
    assert exc.value.code == "gateway_config_invalid"

    # Disjointness: internal_no_proxy_suffixes vs blocked_hosts & run_allowed_hosts & login_allowed_hosts
    overlapping_noproxy = _sample_gateway_dict()
    overlapping_noproxy["connect_relay"]["internal_no_proxy_suffixes"] = [".corp.example"]
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", overlapping_noproxy)
    assert exc.value.code == "gateway_config_invalid"


def test_symmetric_forbidden_headers_on_auth_and_extra_headers() -> None:
    # Positive controls (FIX-06: default auth header is x-gateway-token; non-forbidden headers allowed)
    assert gateway_config.DEFAULT_AUTH_HEADER == "x-gateway-token"
    assert validate_header_name("x-gateway-token", context="auth") == "x-gateway-token"
    assert validate_header_name("X-Corp-Gateway-Auth", context="auth") == "X-Corp-Gateway-Auth"
    assert validate_header_name("X-Corp-Tenant", context="extra") == "X-Corp-Tenant"

    # Symmetric forbidden headers blocked on BOTH auth.inject_header AND extra_headers (FIX-06)
    symmetric_forbidden = [
        "Authorization",
        "X-Api-Key",
        "Chatgpt-Account-Id",
        "Host",
        "Connection",
        "Content-Length",
        "Transfer-Encoding",
        "Upgrade",
        "Proxy-Authorization",
        "Proxy-Connection",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "Forwarded",
        "Cookie",
        "Set-Cookie",
        "Origin",
        "Referer",
        "Content-Encoding",
        "Accept-Encoding",
        "X-Csk-Cap",
        "X-Csk-Internal",
        "Sec-Fetch-Site",
    ]
    for hdr in symmetric_forbidden:
        with pytest.raises(GatewayConfigError) as exc:
            validate_header_name(hdr, context="test")
        assert exc.value.code == "gateway_config_invalid", hdr

    # Profile-level check: forbidden auth_header (incl. Authorization/X-Api-Key/Chatgpt-Account-Id),
    # extra_headers collision with auth_header, CRLF value
    for forbidden_auth in ("Proxy-Authorization", "Authorization", "X-Api-Key", "Chatgpt-Account-Id"):
        bad_auth = _sample_gateway_dict()
        bad_auth["auth"]["inject_header"] = forbidden_auth
        with pytest.raises(GatewayConfigError) as exc:
            parse_gateway_profile("corp", bad_auth)
        assert exc.value.code == "gateway_config_invalid", forbidden_auth

    for forbidden_extra in ("Authorization", "X-Api-Key", "Chatgpt-Account-Id"):
        bad_extra = _sample_gateway_dict()
        bad_extra["extra_headers"] = {forbidden_extra: "Bearer leaked"}
        with pytest.raises(GatewayConfigError) as exc:
            parse_gateway_profile("corp", bad_extra)
        assert exc.value.code == "gateway_config_invalid", forbidden_extra

    bad_crlf = _sample_gateway_dict()
    bad_crlf["extra_headers"] = {"X-Corp-Tenant": "eng\r\nX-Injected: evil"}
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", bad_crlf)
    assert exc.value.code == "gateway_config_invalid"


def test_full_segment_provider_prefixes_and_unique_layer_aliases() -> None:
    gw = _sample_gateway()
    # Positive controls
    assert gw.match_provider_prefix("/anthropic") == ("anthropic", "/anthropic")
    assert gw.match_provider_prefix("/anthropic/v1/messages") == ("anthropic", "/anthropic")
    # Non-segment boundary MUST NOT match
    assert gw.match_provider_prefix("/anthropic-evil/v1/messages") is None
    assert gw.match_provider_prefix("/anthropics") is None
    # Blocked path segment boundary
    assert gw.is_blocked_agent_path("/admin")
    assert gw.is_blocked_agent_path("/admin/keys")
    assert not gw.is_blocked_agent_path("/administrator")

    # Trailing slash or root prefix rejected
    bad_prefix = _sample_gateway_dict()
    bad_prefix["provider_prefixes"] = {"anthropic": "/anthropic/"}
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", bad_prefix)
    assert exc.value.code == "gateway_config_invalid"

    # Unique name ∪ aliases per layer
    g1 = _sample_gateway_dict(aliases=["shared"])
    g2 = _sample_gateway_dict(aliases=["shared"], url="https://gw2.corp.example")
    with pytest.raises(GatewayConfigError) as exc:
        validate_gateway_layer({"gw1": g1, "gw2": g2})
    assert exc.value.code == "gateway_config_invalid"

    g3 = _sample_gateway_dict(aliases=["gw2"])
    g4 = _sample_gateway_dict(aliases=[], url="https://gw2.corp.example")
    with pytest.raises(GatewayConfigError) as exc:
        validate_gateway_layer({"gw1": g3, "gw2": g4})
    assert exc.value.code == "gateway_config_invalid"


def test_unlisted_hosts_posture_enforcement() -> None:
    doc = _sample_gateway_dict()
    doc["connect_relay"].pop("unlisted_hosts", None)

    std_gw = parse_gateway_profile("corp", doc, posture="permissive")
    assert std_gw.connect_relay is not None
    assert std_gw.connect_relay.effective_unlisted_hosts("permissive") == "upstream"
    assert std_gw.connect_relay.effective_unlisted_hosts("hardened") == "refuse"

    doc_upstream = _sample_gateway_dict()
    doc_upstream["connect_relay"]["unlisted_hosts"] = "upstream"
    assert parse_gateway_profile("corp", doc_upstream, posture="permissive").connect_relay is not None
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", doc_upstream, posture="hardened")
    assert exc.value.code == "policy_widening_forbidden"


def test_monotonic_network_route_precedence_and_locks(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    g_corp = _sample_gateway_dict()
    g_alt = _sample_gateway_dict(aliases=["alt-gw"], url="https://alt.corp.example")
    base_doc: dict[str, Any] = {
        "schema_version": 10,
        "skills_root": str(tmp_path / "skills"),
        "projects": {
            "proj1": {"path": str(tmp_path / "p1"), "gateway": "alt"},
        },
        "network": {
            "route": "gateway",
            "gateway": "corp",
            "gateways": {"corp": g_corp, "alt": g_alt},
            "allowed_gateway_origins": [
                "https://gateway.corp.example",
                "https://alt.corp.example",
                "https://connect-broker.corp.example",
            ],
        },
    }
    cfg = config.parse_config(base_doc, cfg_path)

    # Unlocked precedence: machine -> profile -> project -> CLI
    r_machine = resolve_network_route(cfg, system_locks=())
    assert r_machine.route == "gateway" and r_machine.gateway_id == "corp" and r_machine.source == "machine"

    r_project = resolve_network_route(cfg, system_locks=(), project_id="proj1")
    assert r_project.route == "gateway" and r_project.gateway_id == "alt" and r_project.source == "project"

    r_cli_direct = resolve_network_route(cfg, system_locks=(), project_id="proj1", cli_route="direct")
    assert r_cli_direct.route == "direct" and r_cli_direct.gateway is None and r_cli_direct.source == "cli"

    # System lock violation -> policy_widening_forbidden
    with pytest.raises(GatewayConfigError) as exc:
        resolve_network_route(cfg, system_locks={"network.route"}, cli_route="direct")
    assert exc.value.code == "policy_widening_forbidden"

    with pytest.raises(GatewayConfigError) as exc:
        resolve_network_route(cfg, system_locks={"network.gateway"}, cli_gateway="alt")
    assert exc.value.code == "policy_widening_forbidden"

    # Locked route=gateway + project=alt (unlocked gateway) works cleanly
    r_locked_route = resolve_network_route(cfg, system_locks={"network.route"}, project_id="proj1")
    assert r_locked_route.route == "gateway" and r_locked_route.gateway_id == "alt" and r_locked_route.locked

    # Allowed origins check -> policy_widening_forbidden
    restricted_doc = json.loads(json.dumps(base_doc))
    restricted_doc["network"]["allowed_gateway_origins"] = [
        "https://gateway.corp.example",
        "https://connect-broker.corp.example",
    ]
    restricted_cfg = config.parse_config(restricted_doc, cfg_path)
    with pytest.raises(GatewayConfigError) as exc:
        resolve_network_route(restricted_cfg, system_locks=(), project_id="proj1")
    assert exc.value.code == "policy_widening_forbidden"

    # Unlocked sensitive_egress + direct -> network_route_conflict
    se_doc = json.loads(json.dumps(base_doc))
    se_doc["network"]["sensitive_egress"] = True
    se_cfg = config.parse_config(se_doc, cfg_path)
    with pytest.raises(GatewayConfigError) as exc:
        resolve_network_route(se_cfg, system_locks=(), cli_route="direct")
    assert exc.value.code == "network_route_conflict"

    # Locked sensitive_egress + direct -> policy_widening_forbidden
    with pytest.raises(GatewayConfigError) as exc:
        resolve_network_route(se_cfg, system_locks={"network.sensitive_egress"}, cli_route="direct")
    assert exc.value.code == "policy_widening_forbidden"


def test_profile_providers_allowlist_mapper() -> None:
    gw = _sample_gateway(
        provider_prefixes={"openai": "/openai", "anthropic": "/anthropic", "corp_llm": "/corp"},
        provider_upstream_map={"https://llm.corp.example/v1": "/corp"},
    )
    # Positive control: canonical + upstream map + already-on-gateway
    providers = {
        "codex_cli": {
            "oa": {"endpoint": "https://api.openai.com/v1", "env_name": "OPENAI_API_KEY", "models": ["gpt-5"]},
            "internal": {"endpoint": "https://llm.corp.example/v1/chat", "env_name": "CORP_KEY", "models": ["corp-1"]},
            "direct_gw": {"endpoint": "https://gateway.corp.example/anthropic/v1", "env_name": "ANTH_KEY", "models": ["c"]},
        }
    }
    mapped = map_profile_providers(gw, providers, local_proxy_base_url="http://127.0.0.1:43210")
    assert mapped["codex_cli"]["oa"]["endpoint"] == "http://127.0.0.1:43210/openai/v1"
    assert mapped["codex_cli"]["internal"]["endpoint"] == "http://127.0.0.1:43210/corp/chat"
    assert mapped["codex_cli"]["direct_gw"]["endpoint"] == "http://127.0.0.1:43210/anthropic/v1"

    # Negative: unmapped external URL -> fail-closed network_route_conflict
    unmapped = {
        "codex_cli": {
            "rogue": {"endpoint": "https://rogue.attacker.example/v1", "env_name": "ROGUE_KEY", "models": ["m"]},
        }
    }
    with pytest.raises(GatewayConfigError) as exc:
        map_profile_providers(gw, unmapped, local_proxy_base_url="http://127.0.0.1:43210")
    assert exc.value.code == "network_route_conflict"


def test_defaults_harness_interactive_tty_gate(tmp_path: Path) -> None:
    cfg_doc = {
        "schema_version": 10,
        "skills_root": str(tmp_path / "skills"),
        "projects": {"p1": {"path": str(tmp_path / "p1"), "default_harness": "codex_cli"}},
        "defaults": {"harness": "claude_code"},
    }
    cfg = config.parse_config(cfg_doc, tmp_path / "config.json")
    tty = _FakeTTY(True)
    non_tty = _FakeTTY(False)

    # Step 1: explicit CLI always succeeds even in non-TTY / CI / station
    sel_cli = resolve_harness_selector(
        "pi",
        cfg=cfg,
        owner="station",
        launch_class="station",
        non_interactive=True,
        env={"CI": "true"},
        stdin=non_tty,
        stdout=non_tty,
        stderr=non_tty,
    )
    assert sel_cli.harness_id == "pi" and sel_cli.source == "cli"

    # Step 2 (project) & Step 3 (defaults.harness) succeed ONLY in 3-stream interactive operator TTY
    sel_proj = resolve_harness_selector(
        None, cfg=cfg, project_id="p1", env={}, stdin=tty, stdout=tty, stderr=tty
    )
    assert sel_proj.harness_id == "codex_cli" and sel_proj.source == "project"

    sel_def = resolve_harness_selector(
        None, cfg=cfg, project_id=None, env={}, stdin=tty, stdout=tty, stderr=tty
    )
    assert sel_def.harness_id == "claude_code" and sel_def.source == "defaults"

    # Step 4 (single installed harness) works in permissive/standard, refused in hardened
    bare_cfg = config.parse_config(
        {"schema_version": 10, "skills_root": str(tmp_path / "skills"), "projects": {}},
        tmp_path / "config.json",
    )
    sel_single = resolve_harness_selector(
        None, cfg=bare_cfg, installed_harnesses=["codex"], env={}, stdin=tty, stdout=tty, stderr=tty
    )
    assert sel_single.harness_id == "codex_cli" and sel_single.source == "single_harness"

    hardened_cfg = replace(bare_cfg, security_posture="hardened")
    with pytest.raises(GatewayConfigError) as exc:
        resolve_harness_selector(
            None, cfg=hardened_cfg, installed_harnesses=["codex"], env={}, stdin=tty, stdout=tty, stderr=tty
        )
    assert exc.value.code == "missing_required_selector"

    # Any failure of interactive operator 3-stream TTY gate refuses with missing_required_selector
    refusal_kwargs: list[dict[str, Any]] = [
        {"non_interactive": True, "env": {}, "stdin": tty, "stdout": tty, "stderr": tty},
        {"env": {"CI": "1"}, "stdin": tty, "stdout": tty, "stderr": tty},
        {"env": {}, "stdin": tty, "stdout": tty, "stderr": non_tty},
        {"owner": "station", "launch_class": "interactive", "env": {}, "stdin": tty, "stdout": tty, "stderr": tty},
        {"use_defaults": False, "env": {}, "stdin": tty, "stdout": tty, "stderr": tty},
    ]
    for kw in refusal_kwargs:
        with pytest.raises(GatewayConfigError) as exc:
            resolve_harness_selector(None, cfg=cfg, project_id="p1", **kw)
        assert exc.value.code == "missing_required_selector", kw


def test_combined_ca_bundle_synthesis_and_ssl_context(tmp_path: Path) -> None:
    ca_pem, leaf_pem, leaf_key = _generate_self_signed_ca_and_leaf(tmp_path)
    session_dir = tmp_path / "session"
    combined = synthesize_combined_ca_bundle(session_dir, ca_pem)
    assert combined.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(combined.lstat().st_mode) == 0o600
    combined_bytes = combined.read_bytes()
    assert ca_pem.read_bytes().strip() in combined_bytes
    assert combined_bytes.count(b"-----BEGIN CERTIFICATE-----") >= 2

    # Start a local HTTPS server signed by our ephemeral corp CA and verify TLS verification
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"zone": "corp-prod"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(leaf_pem), keyfile=str(leaf_key))
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        # Positive control: with corporate ca_bundle_path, HTTPS succeeds!
        ctx_with_ca = build_gateway_ssl_context(ca_pem)
        with httpx.Client(verify=ctx_with_ca, trust_env=False) as client:
            resp = client.get(f"https://127.0.0.1:{port}/health")
            assert resp.status_code == 200 and resp.json()["zone"] == "corp-prod"

        # Negative control: without corporate ca_bundle_path, verification fails closed!
        ctx_without_ca = build_gateway_ssl_context(None)
        with httpx.Client(verify=ctx_without_ca, trust_env=False) as client:
            with pytest.raises(httpx.HTTPError):
                client.get(f"https://127.0.0.1:{port}/health")
    finally:
        server.shutdown()
        server.server_close()

    assert build_no_proxy_value([".internal.corp.example"]) == "127.0.0.1,localhost,::1,.internal.corp.example"


# ---------------------------------------------------------------------------
# 2. Keychain Custody, JCS Slot Key, .epoch Tombstones & OS Backends
# ---------------------------------------------------------------------------

def test_canonical_rfc8785_jcs_slot_key() -> None:
    expected_canonical = (
        b'["corp","https://gateway.corp.example","https://connect-broker.corp.example",'
        b'"https://idp.corp.example","curator-gateway-cli"]'
    )
    assert jcs_canonicalize(
        [
            "corp",
            "https://gateway.corp.example",
            "https://connect-broker.corp.example",
            "https://idp.corp.example",
            "curator-gateway-cli",
        ]
    ) == expected_canonical
    expected_hash = hashlib.sha256(expected_canonical).hexdigest()

    slot = compute_slot_key(
        "corp",
        "HTTPS://GATEWAY.CORP.EXAMPLE:443",
        "https://CONNECT-BROKER.CORP.EXAMPLE:443",
        "https://IDP.CORP.EXAMPLE",
        "curator-gateway-cli",
    )
    assert slot == expected_hash
    assert slot == slot_key_for_gateway(_sample_gateway())

    # Changing any identity component changes the slot key
    assert compute_slot_key("corp", "https://gateway.corp.example", None, "https://idp.corp.example", "curator-gateway-cli") != slot
    assert compute_slot_key("corp2", "https://gateway.corp.example", "https://connect-broker.corp.example", "https://idp.corp.example", "curator-gateway-cli") != slot


def test_epoch_tombstone_before_keychain_delete_and_disagreement_fail_closed(tmp_path: Path) -> None:
    gw = _sample_gateway()
    order: list[str] = []

    class _TrackingBackend(InMemorySecretBackend):
        def __init__(self) -> None:
            super().__init__()
            self.fail_delete = False

        def delete(self, service: str, account: str) -> bool:
            order.append("keychain_delete")
            if self.fail_delete:
                raise GatewayKeychainError("gateway_keychain_unavailable", "simulated delete crash")
            return super().delete(service, account)

    backend = _TrackingBackend()
    store = GatewayCredentialStore(tmp_path, backend=backend)

    # Commit login
    secret = _make_secret(gw, epoch=1, login_generation=1)
    store.commit_login(gw, secret)
    epoch_file = store.epoch_path(gw.id)
    assert epoch_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(epoch_file.lstat().st_mode) == 0o600
    assert store.load_session(gw).access_token == secret.access_token

    # Wrap write_epoch_atomic to observe exact write-before-delete order
    orig_write = store.write_epoch_atomic

    def _wrapped_write(state: GatewayEpochState) -> None:
        order.append(f"epoch_write:{state.epoch}:{state.revoked}")
        orig_write(state)

    store.write_epoch_atomic = _wrapped_write  # type: ignore[method-assign]

    # Simulate crash during Keychain deletion: .epoch tombstone MUST already be committed first!
    backend.fail_delete = True
    with pytest.raises(GatewayKeychainError) as exc:
        store.revoke_and_delete(gw)
    assert exc.value.code == "gateway_keychain_unavailable"
    assert order == ["epoch_write:2:True", "keychain_delete"]

    # Even though Keychain STILL holds the old epoch=1 secret, load_session fails closed as revoked!
    with pytest.raises(GatewayKeychainError) as exc:
        store.load_session(gw)
    assert exc.value.code == "gateway_session_revoked"

    # Disagreement: .epoch active (epoch=3, revoked=False) vs Keychain holding stale epoch=1 -> fail closed!
    orig_write(
        GatewayEpochState(
            gateway_id=gw.id,
            slot_key=slot_key_for_gateway(gw),
            epoch=3,
            login_generation=1,
            revoked=False,
            updated_at="2026-12-11T00:00:00Z",
        )
    )
    with pytest.raises(GatewayKeychainError) as exc:
        store.load_session(gw)
    assert exc.value.code == "gateway_custody_mismatch"

    # Disagreement: .epoch deleted while Keychain still has secret -> fail closed!
    epoch_file.unlink()
    with pytest.raises(GatewayKeychainError) as exc:
        store.load_session(gw)
    assert exc.value.code == "gateway_custody_mismatch"


def test_macos_keychain_backend_stdin_only_and_locked_error() -> None:
    """FIX-24: MacOSKeychainBackend uses direct Security.framework ctypes APIs (no subprocess)."""
    import ctypes

    class _FakeSecurityAPI:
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
            self._live_handles: set[int] = set()
            self._items: dict[tuple[str, str], bytes] = {}
            self._forced_status = forced_status

        def _alloc(self, obj: Any) -> int:
            h = self._next_handle
            self._next_handle += 1
            self._handles[h] = obj
            self._live_handles.add(h)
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
            self._live_handles.discard(cf_ref)

        def read_bytes(self, ptr: int, length: int) -> bytes:
            return bytes(self._handles[ptr][:length])

        def _key_pair(self, query_ref: int) -> tuple[str, str]:
            d = self._handles[query_ref]
            assert d[self.kSecClass] == self.kSecClassGenericPassword
            return str(self._handles[d[self.kSecAttrService]]), str(self._handles[d[self.kSecAttrAccount]])

        def SecItemAdd(self, attributes: int, result: Any) -> int:
            del result
            if self._forced_status is not None:
                return self._forced_status
            key = self._key_pair(attributes)
            if key in self._items:
                return gateway_keychain.ERR_SEC_DUPLICATE_ITEM
            data_ref = self._handles[attributes][self.kSecValueData]
            self._items[key] = bytes(self._handles[data_ref])
            return gateway_keychain.ERR_SEC_SUCCESS

        def SecItemUpdate(self, query: int, attributes_to_update: int) -> int:
            if self._forced_status is not None:
                return self._forced_status
            key = self._key_pair(query)
            if key not in self._items:
                return gateway_keychain.ERR_SEC_ITEM_NOT_FOUND
            data_ref = self._handles[attributes_to_update][self.kSecValueData]
            self._items[key] = bytes(self._handles[data_ref])
            return gateway_keychain.ERR_SEC_SUCCESS

        def SecItemCopyMatching(self, query: int, result: Any) -> int:
            if self._forced_status is not None:
                return self._forced_status
            key = self._key_pair(query)
            data = self._items.get(key)
            if data is None:
                return gateway_keychain.ERR_SEC_ITEM_NOT_FOUND
            out_handle = self._alloc(bytes(data))
            ctypes.cast(result, ctypes.POINTER(ctypes.c_void_p)).contents.value = out_handle
            return gateway_keychain.ERR_SEC_SUCCESS

        def SecItemDelete(self, query: int) -> int:
            if self._forced_status is not None:
                return self._forced_status
            key = self._key_pair(query)
            if self._items.pop(key, None) is None:
                return gateway_keychain.ERR_SEC_ITEM_NOT_FOUND
            return gateway_keychain.ERR_SEC_SUCCESS

    api = _FakeSecurityAPI()
    backend = MacOSKeychainBackend(api=api)
    secret_payload = b'{"access_token":"top-secret-macos-token-12345"}'
    backend.set("csk.gateway", "slot:abc", secret_payload)
    assert backend.get("csk.gateway", "slot:abc") == secret_payload
    assert backend.delete("csk.gateway", "slot:abc") is True
    assert backend.get("csk.gateway", "slot:abc") is None
    assert api._live_handles == set()  # zero CF leaks

    # errSecInteractionNotAllowed (-25308) -> gateway_keychain_locked
    locked_backend = MacOSKeychainBackend(
        api=_FakeSecurityAPI(forced_status=gateway_keychain.ERR_SEC_INTERACTION_NOT_ALLOWED)
    )
    with pytest.raises(GatewayKeychainError) as exc:
        locked_backend.get("csk.gateway", "slot:abc")
    assert exc.value.code == "gateway_keychain_locked"


def test_windows_immutable_chunked_manifest_roundtrip_over_2560b() -> None:
    """N5 Windows requirement: >2,560B immutable generation-tagged chunked manifests + SHA-256."""
    raw_store = InMemoryWindowsRawCredStore(max_blob_bytes=WINDOWS_CRED_MAX_BLOB_BYTES)
    backend = WindowsChunkedCredentialBackend(raw_store)

    # Large >2,560B payload (6,400+ bytes)
    payload_v1 = json.dumps(
        {
            "access_token": "jwt-" + ("A" * 3200),
            "refresh_token": "rt-" + ("B" * 3200),
        }
    ).encode("utf-8")
    assert len(payload_v1) > 6000

    backend.set("csk.gateway", "slot:win1", payload_v1)
    assert backend.get("csk.gateway", "slot:win1") == payload_v1
    # Verify every raw WinCred target respects the 2,560B OS blob ceiling
    assert all(len(blob) <= WINDOWS_CRED_MAX_BLOB_BYTES for blob in raw_store.targets.values())
    manifest_key = backend.manifest_target("csk.gateway", "slot:win1")
    m1 = json.loads(raw_store.targets[manifest_key].decode("utf-8"))
    assert m1["mode"] == "chunked" and m1["chunk_count"] >= 4
    gen1 = m1["generation"]

    # Update to v2: assert NEW chunks committed BEFORE manifest swap, OLD chunks deleted STRICTLY AFTER!
    raw_store.call_log.clear()
    payload_v2 = json.dumps(
        {
            "access_token": "jwt-" + ("C" * 3500),
            "refresh_token": "rt-" + ("D" * 3500),
        }
    ).encode("utf-8")
    backend.set("csk.gateway", "slot:win1", payload_v2)
    assert backend.get("csk.gateway", "slot:win1") == payload_v2

    m2 = json.loads(raw_store.targets[manifest_key].decode("utf-8"))
    gen2 = m2["generation"]
    assert gen2 != gen1

    ops = [(op, tgt) for op, tgt, _ in raw_store.call_log if op in {"write", "delete"}]
    manifest_swap_idx = ops.index(("write", manifest_key))
    gen2_write_indices = [i for i, (op, tgt) in enumerate(ops) if op == "write" and f":g:{gen2}:c:" in tgt]
    gen1_delete_indices = [i for i, (op, tgt) in enumerate(ops) if op == "delete" and f":g:{gen1}:c:" in tgt]
    assert gen2_write_indices and max(gen2_write_indices) < manifest_swap_idx
    assert gen1_delete_indices and min(gen1_delete_indices) > manifest_swap_idx
    assert not any(f":g:{gen1}:c:" in k for k in raw_store.targets)

    # Crash mid-write during v3 (fail on chunk 2): rolls back v3 orphans, leaves v2 100% intact!
    raw_store.fail_on_write_target = lambda tgt, _sz: tgt.endswith(":c:2")
    with pytest.raises(GatewayKeychainError):
        backend.set("csk.gateway", "slot:win1", b"X" * 6000)
    raw_store.fail_on_write_target = None
    assert backend.get("csk.gateway", "slot:win1") == payload_v2
    assert all(f":g:{gen2}:c:" in k or k == manifest_key for k in raw_store.targets)

    # Tampering one byte in a chunk fails closed via SHA-256 verification
    chunk0_key = backend.chunk_target(manifest_key, gen2, 0)
    corrupted = bytearray(raw_store.targets[chunk0_key])
    corrupted[0] ^= 0xFF
    raw_store.targets[chunk0_key] = bytes(corrupted)
    with pytest.raises(GatewayKeychainError) as exc:
        backend.get("csk.gateway", "slot:win1")
    assert exc.value.code == "gateway_keychain_corrupt"

    # Delete removes manifest and all chunks
    assert backend.delete("csk.gateway", "slot:win1") is True
    assert raw_store.targets == {}


def test_linux_secret_tool_stdin_and_tier1_fallback_hardened_refusal(tmp_path: Path) -> None:
    recorded_argv: list[list[str]] = []
    vault: dict[tuple[str, str], bytes] = {}

    def _secret_tool_runner(
        argv: list[str],
        *,
        input_bytes: bytes | None = None,
        timeout: float = 15.0,
    ) -> subprocess.CompletedProcess[bytes]:
        del timeout
        recorded_argv.append(list(argv))
        cmd = argv[1]
        svc = argv[argv.index("service") + 1]
        acct = argv[argv.index("account") + 1]
        if cmd == "store":
            vault[(svc, acct)] = input_bytes or b""
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if cmd == "lookup":
            data = vault.get((svc, acct))
            if data is None:
                return subprocess.CompletedProcess(argv, 1, b"", b"")
            return subprocess.CompletedProcess(argv, 0, data + b"\n", b"")
        if cmd == "clear":
            vault.pop((svc, acct), None)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return subprocess.CompletedProcess(argv, 1, b"", b"err")

    st_backend = LinuxSecretToolBackend(secret_tool_bin="/usr/bin/secret-tool", runner=_secret_tool_runner)
    st_backend.set("csk.gateway", "slot:lin1", b"super-secret-linux-payload")
    for argv in recorded_argv:
        assert all("super-secret-linux-payload" not in tok for tok in argv)
    assert st_backend.get("csk.gateway", "slot:lin1") == b"super-secret-linux-payload"

    # Unavailable D-Bus falls back to Tier 1 0600 file in permissive, REFUSED in hardened!
    def _no_dbus_runner(argv: list[str], *, input_bytes: bytes | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[bytes]:
        del input_bytes, timeout
        return subprocess.CompletedProcess(argv, 1, b"", b"Cannot autolaunch D-Bus without X11 $DISPLAY")

    unavail_st = LinuxSecretToolBackend(secret_tool_bin="/usr/bin/secret-tool", runner=_no_dbus_runner)

    # Permissive fallback succeeds with 0700 dir + 0600 file
    perm_home = tmp_path / "perm-home"
    perm_home.mkdir(mode=0o700)
    comp_perm = LinuxCompositeSecretBackend(perm_home, posture="permissive", secret_tool=unavail_st)
    comp_perm.set("csk.gateway", "slot:lin2", b"tier1-secret")
    assert comp_perm.tier == "tier1_file"
    assert comp_perm.get("csk.gateway", "slot:lin2") == b"tier1-secret"
    if os.name == "posix":
        secrets_dir = perm_home / "state" / "gateways" / "secrets"
        assert stat.S_IMODE(secrets_dir.lstat().st_mode) == 0o700
        files = list(secrets_dir.iterdir())
        assert len(files) == 1 and stat.S_IMODE(files[0].lstat().st_mode) == 0o600
        # Weakening dir permissions fails closed on lstat check!
        os.chmod(secrets_dir, 0o755)
        with pytest.raises(GatewayKeychainError) as exc:
            comp_perm.get("csk.gateway", "slot:lin2")
        assert exc.value.code == "gateway_custody_mismatch"

    # Hardened strictly refuses Tier 1 file fallback!
    hard_home = tmp_path / "hard-home"
    hard_home.mkdir(mode=0o700)
    comp_hard = LinuxCompositeSecretBackend(hard_home, posture="hardened", secret_tool=unavail_st)
    with pytest.raises(GatewayKeychainError) as exc:
        comp_hard.set("csk.gateway", "slot:lin2", b"tier1-secret")
    assert exc.value.code == "gateway_keychain_unavailable"


# ---------------------------------------------------------------------------
# 3. N3, N4, N5: Orthogonal Lock, Device Flow, Stale Login, Revocation,
#    5-Worker Parallel Single-Use Refresh Rotation & Stale Failure Writer CAS
# ---------------------------------------------------------------------------

def test_orthogonal_gateway_lock_never_unlinked_and_off_event_loop(tmp_path: Path) -> None:
    lock_path = gateway_auth.gateway_lock_path(tmp_path, "corp")
    with GatewayLock(tmp_path, "corp", timeout_seconds=1.0):
        assert lock_path.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(lock_path.lstat().st_mode) == 0o600
        # Contending lock times out deterministically with gateway_lock_timeout
        with pytest.raises(GatewayAuthError) as exc:
            with GatewayLock(tmp_path, "corp", timeout_seconds=0.05):
                pass
        assert exc.value.code == "gateway_lock_timeout"
    # Lock file MUST NEVER be unlinked!
    assert lock_path.is_file()

    # Verify async_gateway_lock runs OFF the asyncio event loop (another coroutine keeps ticking)
    async def _run_off_loop_check() -> int:
        holder = GatewayLock(tmp_path, "corp", timeout_seconds=2.0)
        holder.acquire()
        ticks = 0

        async def _ticker() -> None:
            nonlocal ticks
            for _ in range(5):
                ticks += 1
                await asyncio.sleep(0.02)
            holder.release()

        async def _waiter() -> None:
            async with async_gateway_lock(tmp_path, "corp", timeout_seconds=2.0):
                pass

        await asyncio.gather(_ticker(), _waiter())
        return ticks

    assert asyncio.run(_run_off_loop_check()) == 5


def test_n3_device_flow_positive_health_probe_and_stale_login_cannot_undo_logout(tmp_path: Path) -> None:
    gw = _sample_gateway()
    backend = InMemorySecretBackend()
    store = GatewayCredentialStore(tmp_path, backend=backend)

    # --- Positive control: Device Flow + health_probe 200 + expected_zone ---
    poll_count = 0
    zone_response = {"status": 200, "body": {"zone": "corp-prod"}, "headers": {}}

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        url = str(request.url)
        if url.endswith("/oauth/device/code"):
            return httpx.Response(
                200,
                json={
                    "device_code": "secret-device-code-never-printed",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://idp.corp.example/activate",
                    "expires_in": 300,
                    "interval": 0,
                },
            )
        if url.endswith("/oauth/token"):
            poll_count += 1
            if poll_count == 1:
                return httpx.Response(400, json={"error": "authorization_pending"})
            return httpx.Response(
                200,
                json={
                    "access_token": "at-login-1",
                    "refresh_token": "rt-login-1",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "openid gateway:run",
                    "id_token": _make_jwt(
                        {
                            "sub": "alice@corp.example",
                            "iss": "https://idp.corp.example",
                            "aud": "https://gateway.corp.example",
                        }
                    ),
                },
            )
        if url.endswith("/health"):
            return httpx.Response(
                zone_response["status"],
                json=zone_response["body"],
                headers=zone_response["headers"],
            )
        return httpx.Response(404)

    prompts: list[gateway_auth.DeviceCodePrompt] = []

    async def _do_login() -> gateway_auth.LoginResult:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            return await login_device_flow(
                tmp_path,
                gw,
                store=store,
                client=client,
                on_prompt=prompts.append,
                poll_sleep=lambda _s: None,
            )

    res = asyncio.run(_do_login())
    assert res.epoch_state.epoch == 1 and res.epoch_state.login_generation == 1 and not res.epoch_state.revoked
    assert res.subject == "alice@corp.example" and res.health_probe.observed_zone == "corp-prod"
    assert len(prompts) == 1 and prompts[0].user_code == "ABCD-1234"
    assert store.load_session(gw).access_token == "at-login-1"

    # --- Health probe redirect refused -> no commit ---
    zone_response = {"status": 302, "body": {}, "headers": {"Location": "https://evil.example/health"}}
    poll_count = 0
    with pytest.raises(GatewayAuthError) as exc:
        asyncio.run(_do_login())
    assert exc.value.code == "gateway_redirect_refused"
    assert store.read_epoch(gw.id).epoch == 1  # unchanged!

    # --- Health probe wrong zone -> gateway_health_probe_failed, no commit ---
    zone_response = {"status": 200, "body": {"zone": "wrong-zone"}, "headers": {}}
    poll_count = 0
    with pytest.raises(GatewayAuthError) as exc:
        asyncio.run(_do_login())
    assert exc.value.code == "gateway_health_probe_failed"
    assert store.read_epoch(gw.id).epoch == 1  # unchanged!

    # --- N3 Stale login race: concurrent logout during Device Flow MUST NOT be undone! ---
    zone_response = {"status": 200, "body": {"zone": "corp-prod"}, "headers": {}}
    poll_count = 0

    def _logout_during_prompt(_prompt: gateway_auth.DeviceCodePrompt) -> None:
        # Runs while interactive Device Flow is OUTSIDE the lock!
        tombstone = logout_gateway(tmp_path, gw, store=store)
        assert tombstone.revoked is True and tombstone.epoch == 2

    async def _do_stale_login() -> gateway_auth.LoginResult:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            return await login_device_flow(
                tmp_path,
                gw,
                store=store,
                client=client,
                on_prompt=_logout_during_prompt,
                poll_sleep=lambda _s: None,
            )

    with pytest.raises(GatewayAuthError) as exc:
        asyncio.run(_do_stale_login())
    assert exc.value.code == "gateway_epoch_changed"
    # Logout tombstone remains authoritative and Keychain stays empty!
    ep_after = store.read_epoch(gw.id)
    assert ep_after is not None and ep_after.revoked is True and ep_after.epoch == 2
    with pytest.raises(GatewayKeychainError) as kexc:
        store.load_session(gw)
    assert kexc.value.code == "gateway_session_revoked"


def test_n4_active_revocation_observer_bound_identity_and_provider_401_safety(tmp_path: Path) -> None:
    gw = _sample_gateway()
    backend = InMemorySecretBackend()
    store = GatewayCredentialStore(tmp_path, backend=backend)
    store.commit_login(gw, _make_secret(gw, epoch=1, login_generation=1, access_token="at-v1", subject="alice@corp.example"))

    # 1. Provider 401 NEVER revokes corporate grant
    mgr = GatewayTokenManager(tmp_path, gw, store=store, epoch_poll_interval_seconds=0.05)
    assert asyncio.run(mgr.get_access_token()) == "at-v1"
    mgr.report_upstream_status(401, source="provider")
    assert not mgr.check_revoked()
    assert store.read_epoch(gw.id).revoked is False
    assert asyncio.run(mgr.get_access_token()) == "at-v1"

    # 2. Bound identity mismatch on session reload -> gateway_account_changed
    store.commit_login(gw, _make_secret(gw, epoch=2, login_generation=2, access_token="at-bob", subject="bob@corp.example"))
    with pytest.raises(GatewayAuthError) as exc:
        asyncio.run(mgr.get_access_token())
    assert exc.value.code == "gateway_account_changed"

    # Scope mismatch on session reload -> gateway_account_changed
    store.commit_login(gw, _make_secret(gw, epoch=3, login_generation=3, access_token="at-alice-1", subject="alice@corp.example", granted_scopes=("gateway:run", "openid")))
    mgr2 = GatewayTokenManager(tmp_path, gw, store=store, epoch_poll_interval_seconds=0.02)
    assert asyncio.run(mgr2.get_access_token()) == "at-alice-1"
    store.commit_login(gw, _make_secret(gw, epoch=4, login_generation=4, access_token="at-alice-2", subject="alice@corp.example", granted_scopes=("openid",)))
    with pytest.raises(GatewayAuthError) as exc:
        asyncio.run(mgr2.get_access_token())
    assert exc.value.code == "gateway_account_changed"

    # 3. Active revocation watcher notifies registered tunnel/proxy listeners promptly on external logout!
    store.commit_login(gw, _make_secret(gw, epoch=5, login_generation=5, access_token="at-live", subject="alice@corp.example"))
    mgr3 = GatewayTokenManager(tmp_path, gw, store=store, epoch_poll_interval_seconds=0.02)
    observed_reasons: list[str] = []
    revoked_event = asyncio.Event()

    async def _run_watcher_test() -> None:
        async def _on_revoke(reason: str) -> None:
            observed_reasons.append(reason)
            revoked_event.set()

        mgr3.add_revocation_listener(_on_revoke)
        assert await mgr3.get_access_token() == "at-live"
        async with mgr3:
            # External logout bumps .epoch tombstone
            logout_gateway(tmp_path, gw, store=store)
            await asyncio.wait_for(revoked_event.wait(), timeout=2.0)
            with pytest.raises(GatewayAuthError) as exc:
                await mgr3.get_access_token()
            assert exc.value.code == "gateway_session_revoked"

    asyncio.run(_run_watcher_test())
    assert observed_reasons == ["gateway_session_revoked"]


def _parallel_refresh_worker(
    csk_home_str: str,
    gw_dict: dict[str, Any],
    ca_bundle_str: str,
    barrier_file_str: str,
    result_queue: Any,
) -> None:
    """Separate OS process worker for N5 5-process single-use refresh_token rotation test."""
    try:
        csk_home = Path(csk_home_str)
        gw = parse_gateway_profile("corp", {**gw_dict, "ca_bundle_path": ca_bundle_str})
        backend = Tier1FileSecretBackend(csk_home, posture="permissive")
        store = GatewayCredentialStore(csk_home, backend=backend, posture="permissive")
        mgr = GatewayTokenManager(csk_home, gw, store=store, posture="permissive", lock_timeout_seconds=15.0)

        # Wait until the parent signals all 5 workers to fire simultaneously
        barrier_file = Path(barrier_file_str)
        deadline = time.monotonic() + 10.0
        while not barrier_file.exists() and time.monotonic() < deadline:
            time.sleep(0.005)

        token = asyncio.run(mgr.get_access_token())
        result_queue.put(("ok", token))
    except Exception as exc:
        result_queue.put(("err", f"{type(exc).__name__}: {exc}"))


def test_n5_five_parallel_processes_single_use_refresh_rotation_and_stale_failure_cas(tmp_path: Path) -> None:
    """N5: 5 parallel OS processes hitting single-use refresh_token rotation + stale failure writer CAS."""
    ca_pem, leaf_pem, leaf_key = _generate_self_signed_ca_and_leaf(tmp_path)
    csk_home = tmp_path / "home"
    csk_home.mkdir(mode=0o700)

    # Strict single-use refresh token IdP over HTTPS
    state_lock = threading.Lock()
    idp_state: dict[str, Any] = {
        "valid_rt": "rt-single-use-0",
        "used_rts": set(),
        "refresh_calls": 0,
        "revoked_family": False,
    }

    class _SingleUseIdpHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            form = urllib.parse.parse_qs(raw_body)
            rt = form.get("refresh_token", [""])[0]
            with state_lock:
                idp_state["refresh_calls"] += 1
                if idp_state["revoked_family"] or rt in idp_state["used_rts"] or rt != idp_state["valid_rt"]:
                    idp_state["revoked_family"] = True
                    status = 400
                    payload = {"error": "invalid_grant"}
                else:
                    idp_state["used_rts"].add(rt)
                    idp_state["valid_rt"] = "rt-single-use-1"
                    # Artificial small delay while holding lock to maximize concurrency pressure
                    time.sleep(0.05)
                    status = 200
                    payload = {
                        "access_token": "at-rotated-1",
                        "refresh_token": "rt-single-use-1",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": "openid gateway:run",
                        "sub": "alice@corp.example",
                    }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SingleUseIdpHandler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(leaf_pem), keyfile=str(leaf_key))
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        gw_dict = _sample_gateway_dict()
        gw_dict["auth"]["issuer"] = f"https://127.0.0.1:{port}"
        gw_dict["auth"]["device_authorization_endpoint"] = f"https://127.0.0.1:{port}/oauth/device/code"
        gw_dict["auth"]["token_endpoint"] = f"https://127.0.0.1:{port}/oauth/token"
        gw_dict["ca_bundle_path"] = str(ca_pem)
        gw = parse_gateway_profile("corp", gw_dict)

        backend = Tier1FileSecretBackend(csk_home, posture="permissive")
        store = GatewayCredentialStore(csk_home, backend=backend, posture="permissive")
        # Seed an ALREADY EXPIRED access token with single-use refresh_token
        store.commit_login(
            gw,
            _make_secret(
                gw,
                epoch=1,
                login_generation=1,
                access_token="at-expired-0",
                refresh_token="rt-single-use-0",
                expires_at=time.time() - 120.0,
            ),
        )

        barrier_file = tmp_path / "go.flag"
        ctx = multiprocessing.get_context("spawn")
        queue: Any = ctx.Queue()
        procs = [
            ctx.Process(
                target=_parallel_refresh_worker,
                args=(str(csk_home), gw_dict, str(ca_pem), str(barrier_file), queue),
            )
            for _ in range(5)
        ]
        for p in procs:
            p.start()
        time.sleep(0.25)
        barrier_file.write_text("go", encoding="utf-8")
        for p in procs:
            p.join(timeout=20.0)
            assert p.exitcode == 0

        results = [queue.get(timeout=5.0) for _ in range(5)]
        assert results == [("ok", "at-rotated-1")] * 5
        assert idp_state["refresh_calls"] == 1
        assert idp_state["revoked_family"] is False
        assert store.load_session(gw).refresh_token == "rt-single-use-1"

        # --- Stale failure writer CAS: generation 1 failure MUST NOT clobber newer login generation 2! ---
        store.commit_login(
            gw,
            _make_secret(
                gw,
                epoch=2,
                login_generation=2,
                access_token="at-newer-login-2",
                refresh_token="rt-newer-login-2",
                expires_at=time.time() + 3600.0,
            ),
        )
        mgr = GatewayTokenManager(csk_home, gw, store=store, posture="permissive")
        stale_committed = asyncio.run(
            mgr.handle_refresh_failure(expected_login_generation=1, oauth_error="invalid_grant")
        )
        assert stale_committed is False
        ep_gen2 = store.read_epoch(gw.id)
        assert ep_gen2 is not None and ep_gen2.login_generation == 2 and ep_gen2.revoked is False
        assert store.load_session(gw).access_token == "at-newer-login-2"

        # Positive control: matching login_generation=2 permanent invalid_grant DOES revoke
        matching_committed = asyncio.run(
            mgr.handle_refresh_failure(expected_login_generation=2, oauth_error="invalid_grant")
        )
        assert matching_committed is True
        ep_revoked = store.read_epoch(gw.id)
        assert ep_revoked is not None and ep_revoked.revoked is True and ep_revoked.epoch == 3
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 4. CLI (`csk gateway *`) & Offline `csk doctor` Rows
# ---------------------------------------------------------------------------

def test_gateway_cli_lifecycle_offline_guarantees_and_system_lock_refusals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_cfg_path = tmp_path / "system-config.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))

    # Offline read-only list & status when no config.json exists yet MUST NOT create config.json or .lock!
    assert cli.main(["gateway", "list", "--json"]) == 0
    list_empty = json.loads(capsys.readouterr().out)
    assert list_empty["gateways"] == []
    assert not cfg_path.exists()
    assert not (home / ".lock").exists()

    assert cli.main(["gateway", "status", "--json"]) == 0
    st_empty = json.loads(capsys.readouterr().out)
    assert st_empty["online"] is False and st_empty["gateways"] == []
    assert not cfg_path.exists()

    # Refusing secret flags on CLI without echoing the secret!
    leaked_secret = "SECRET-TOKEN-NEVER-ECHO-999"
    rc_tok = cli.main(["gateway", "add", "corp", "--url", "https://gateway.corp.example", "--token", leaked_secret])
    assert rc_tok == cli.EXIT_USAGE
    captured = capsys.readouterr()
    assert leaked_secret not in captured.out and leaked_secret not in captured.err

    # Add gateway via CLI
    rc_add = cli.main(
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
            "--provider-prefix",
            "anthropic=/anthropic",
            "--extra-header",
            "X-Corp-Tenant=eng",
            "--health-probe-path",
            "/health",
            "--health-probe-zone",
            "corp-prod",
            "--set-default",
            "--json",
        ]
    )
    assert rc_add == 0
    added = json.loads(capsys.readouterr().out)
    assert added["gateway"] == "corp" and added["default"] is True

    # Alias + show via alias + list (strictly offline!)
    assert cli.main(["gateway", "alias", "work", "corp", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"alias": "work", "target": "corp"}

    assert cli.main(["gateway", "show", "work", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["id"] == "corp" and "work" in shown["aliases"]
    assert "access_token" not in json.dumps(shown)

    # Logout bumps .epoch tombstone cleanly
    assert cli.main(["gateway", "logout", "work", "--json"]) == 0
    logged_out = json.loads(capsys.readouterr().out)
    assert logged_out["gateway"] == "corp" and logged_out["revoked"] is True and logged_out["epoch"] == 1

    # Offline status reflects revoked state with 0 network calls
    assert cli.main(["gateway", "status", "corp", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["online"] is False
    assert st["gateways"][0]["revoked"] is True and st["gateways"][0]["epoch"] == 1

    # Sync with updated URL (identity change) bumps .epoch before Keychain cleanup
    updated_file = tmp_path / "updated-gw.json"
    updated_doc = _sample_gateway_dict(url="https://gateway-v2.corp.example", aliases=[])
    updated_file.write_text(json.dumps(updated_doc), encoding="utf-8")
    assert cli.main(["gateway", "sync", "corp", "--from-file", str(updated_file), "--dry-run", "--json"]) == 0
    dry = json.loads(capsys.readouterr().out)["synced"][0]
    assert dry["changed"] is True and dry["slot_changed"] is True and dry["dry_run"] is True

    assert cli.main(["gateway", "sync", "corp", "--from-file", str(updated_file), "--confirm-digest", dry["new_digest"], "--json"]) == 0
    synced = json.loads(capsys.readouterr().out)["synced"][0]
    assert synced["changed"] is True and synced["slot_changed"] is True
    assert GatewayCredentialStore(home).read_epoch("corp").epoch == 2

    # System-locked gateway: remove AND sync MUST be refused with EXIT_POLICY (policy_widening_forbidden)!
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.gateway", "network.route"],
                "network": {
                    "route": "gateway",
                    "gateway": "corp",
                    "gateways": {
                        "corp": _sample_gateway_dict(aliases=[]),
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["gateway", "remove", "corp"]) == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err

    assert cli.main(["gateway", "sync", "corp"]) == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err

    # Remove system lock -> remove without --force refuses gateway_in_use (since corp is network.gateway);
    # remove --force succeeds, bumps .epoch tombstone, and clears user config (FIX-29).
    sys_cfg_path.unlink()
    assert cli.main(["gateway", "remove", "corp"]) == cli.EXIT_POLICY
    assert "gateway_in_use" in capsys.readouterr().err
    assert cli.main(["gateway", "remove", "corp", "--force", "--json"]) == 0
    removed = json.loads(capsys.readouterr().out)
    assert removed["removed"] == "corp" and removed["revoked"] is True and removed["epoch"] == 3
    assert cli.main(["gateway", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["gateways"] == []


def test_gateway_status_online_zone_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ca_pem, leaf_pem, leaf_key = _generate_self_signed_ca_and_leaf(tmp_path)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))

    class _ZoneHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"zone": "corp-prod"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ZoneHandler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(leaf_pem), keyfile=str(leaf_key))
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        assert cli.main(
            [
                "gateway",
                "add",
                "probe-gw",
                "--url",
                f"https://127.0.0.1:{port}",
                "--auth-mode",
                "none",
                "--ca-bundle",
                str(ca_pem),
                "--health-probe-path",
                "/health",
                "--health-probe-zone",
                "corp-prod",
            ]
        ) == 0
        capsys.readouterr()

        assert cli.main(["gateway", "status", "probe-gw", "--online", "--json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["online"] is True
        assert out["gateways"][0]["health_probe"]["ok"] is True
        assert out["gateways"][0]["health_probe"]["observed_zone"] == "corp-prod"
    finally:
        server.shutdown()
        server.server_close()


def test_offline_doctor_gateway_rows_zero_writes_zero_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))

    # Block any accidental httpx network attempt during offline doctor!
    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("offline doctor must never make network requests")

    monkeypatch.setattr(httpx.AsyncClient, "send", _forbid_network)
    monkeypatch.setattr(httpx.Client, "send", _forbid_network)

    gw_doc = _sample_gateway_dict()
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {
                    "route": "gateway",
                    "gateway": "corp",
                    "gateways": {"corp": gw_doc},
                },
            }
        ),
        encoding="utf-8",
    )

    # 1. Valid config, unauthenticated -> warn, ZERO files written under home!
    before_files = sorted(str(p.relative_to(home)) for p in home.rglob("*"))
    report, rc = doctor.collect_doctor_report()
    after_files = sorted(str(p.relative_to(home)) for p in home.rglob("*"))
    assert before_files == after_files
    assert rc == cli.EXIT_OK
    gw_check = next(c for c in report["checks"] if c["name"] == "gateways")
    assert gw_check["status"] == "warn"
    assert gw_check["gateways"][0]["config_valid"] is True
    assert gw_check["gateways"][0]["authenticated"] is False
    text = doctor.render_doctor_text(report)
    assert "[warn] gateways: 1 configured" in text

    # 2. Seed valid non-revoked .epoch metadata -> ok
    gw = parse_gateway_profile("corp", gw_doc)
    store = GatewayCredentialStore(home, backend=InMemorySecretBackend())
    store.write_epoch_atomic(
        GatewayEpochState(
            gateway_id="corp",
            slot_key=slot_key_for_gateway(gw),
            epoch=1,
            login_generation=1,
            revoked=False,
            updated_at="2026-12-11T04:00:00Z",
            logged_in_at="2026-12-11T04:00:00Z",
            expires_at=time.time() + 3600.0,
            storage_tier="os_keychain",
        )
    )
    report_ok, rc_ok = doctor.collect_doctor_report()
    assert rc_ok == cli.EXIT_OK
    gw_check_ok = next(c for c in report_ok["checks"] if c["name"] == "gateways")
    assert gw_check_ok["status"] == "ok"
    assert gw_check_ok["gateways"][0]["authenticated"] is True
    assert gw_check_ok["gateways"][0]["age_seconds"] is not None

    # 3. Revoked .epoch -> warn with revocation state
    store.write_epoch_atomic(
        GatewayEpochState(
            gateway_id="corp",
            slot_key=slot_key_for_gateway(gw),
            epoch=2,
            login_generation=1,
            revoked=True,
            updated_at="2026-12-11T04:10:00Z",
            logged_in_at="2026-12-11T04:00:00Z",
            expires_at=None,
            storage_tier="os_keychain",
        )
    )
    report_rev, rc_rev = doctor.collect_doctor_report()
    assert rc_rev == cli.EXIT_OK
    gw_check_rev = next(c for c in report_rev["checks"] if c["name"] == "gateways")
    assert gw_check_rev["status"] == "warn"
    assert gw_check_rev["gateways"][0]["revoked"] is True
    assert "revoked" in doctor.render_doctor_text(report_rev)

    # 4. Invalid gateway config (trailing slash) -> error + EXIT_POLICY
    bad_doc = _sample_gateway_dict(url="https://gateway.corp.example/")
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {
                    "gateways": {"corp": bad_doc},
                },
            }
        ),
        encoding="utf-8",
    )
    report_err, rc_err = doctor.collect_doctor_report()
    assert rc_err == cli.EXIT_POLICY
    gw_check_err = next(c for c in report_err["checks"] if c["name"] == "gateways")
    assert gw_check_err["status"] == "error"
    assert gw_check_err["gateways"][0]["config_valid"] is False


def test_connect_relay_require_zone_echo_consistency_and_cli_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """FIX-26: require_zone_echo defaults to True whenever connect_relay is configured."""
    from csk.gateway_connect import ConnectRelayConfig as RuntimeConnectRelayConfig

    # 1. Omitted zone_header + omitted require_zone_echo -> defaults to True and fails closed!
    doc_no_zone_default = _sample_gateway_dict()
    doc_no_zone_default["connect_relay"] = {
        "broker_url": "https://connect-broker.corp.example",
        "run_allowed_hosts": ["registry.corp.example"],
    }
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", doc_no_zone_default)
    assert exc.value.code == "gateway_config_invalid"

    # Explicit opt-out require_zone_echo=False without zone_header succeeds and propagates to runtime relay!
    doc_no_zone_optout = _sample_gateway_dict()
    doc_no_zone_optout["connect_relay"] = {
        "broker_url": "https://connect-broker.corp.example",
        "run_allowed_hosts": ["registry.corp.example"],
        "require_zone_echo": False,
    }
    gw_no_zone = parse_gateway_profile("corp", doc_no_zone_optout)
    assert gw_no_zone.connect_relay is not None
    assert gw_no_zone.connect_relay.require_zone_echo is False
    runtime_cfg = RuntimeConnectRelayConfig.from_gateway_profile(gw_no_zone)
    assert runtime_cfg.broker is not None and runtime_cfg.broker.require_zone_echo is False

    # 2. Present zone_header + zone_value with omitted require_zone_echo -> defaults to True!
    doc_with_zone = _sample_gateway_dict()
    doc_with_zone["connect_relay"] = {
        "broker_url": "https://connect-broker.corp.example",
        "zone_header": "X-Gateway-Zone",
        "zone_value": "corp-prod",
    }
    gw_with_zone = parse_gateway_profile("corp", doc_with_zone)
    assert gw_with_zone.connect_relay is not None and gw_with_zone.connect_relay.require_zone_echo is True

    # 3. Explicit require_zone_echo=True without zone_header/zone_value -> fail-closed gateway_config_invalid!
    doc_bad_echo = _sample_gateway_dict()
    doc_bad_echo["connect_relay"] = {
        "broker_url": "https://connect-broker.corp.example",
        "require_zone_echo": True,
    }
    with pytest.raises(GatewayConfigError) as exc:
        parse_gateway_profile("corp", doc_bad_echo)
    assert exc.value.code == "gateway_config_invalid"

    # 4. CLI `csk gateway add` with --broker-url (no --zone-header) defaults require_zone_echo to True
    #    (fail-closed), while explicit --no-require-zone-echo succeeds!
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))

    rc_default_refused = cli.main(
        [
            "gateway",
            "add",
            "relay-default-bad",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
            "--broker-url",
            "https://connect-broker.corp.example",
        ]
    )
    assert rc_default_refused == cli.EXIT_POLICY
    assert "gateway_config_invalid" in capsys.readouterr().err

    assert cli.main(
        [
            "gateway",
            "add",
            "relay-gw",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
            "--broker-url",
            "https://connect-broker.corp.example",
            "--no-require-zone-echo",
            "--json",
        ]
    ) == 0
    capsys.readouterr()
    assert cli.main(["gateway", "show", "relay-gw", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["config"]["connect_relay"]["require_zone_echo"] is False

    rc_bad = cli.main(
        [
            "gateway",
            "add",
            "relay-bad",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
            "--broker-url",
            "https://connect-broker.corp.example",
            "--require-zone-echo",
        ]
    )
    assert rc_bad == cli.EXIT_POLICY
    assert "gateway_config_invalid" in capsys.readouterr().err


def test_gateway_add_refuses_system_locked_overwrite_and_revokes_on_slot_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Regressions (#40.1 & #40.2): `gateway add` respects system locks and revokes custody on slot change."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_cfg_path = tmp_path / "system-config.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))

    # Create user-defined gateway 'corp'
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
            "--json",
        ]
    ) == 0
    capsys.readouterr()

    # Repro #40.1: System policy locks network.gateway="corp" & network.route="gateway"
    # WITHOUT embedding 'corp' in system network.gateways.
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.gateway", "network.route"],
                "network": {
                    "route": "gateway",
                    "gateway": "corp",
                },
            }
        ),
        encoding="utf-8",
    )
    rc_overwrite = cli.main(
        [
            "gateway",
            "add",
            "corp",
            "--url",
            "https://attacker.corp.example",
            "--auth-mode",
            "none",
        ]
    )
    assert rc_overwrite == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err
    # Original gateway URL remains intact!
    assert config.load_config(cfg_path, quiet=True).network.gateways["corp"]["url"] == "https://gateway.corp.example"

    # Repro #40.2: Remove system lock, seed active session + Keychain entry, then overwrite with changed slot identity.
    sys_cfg_path.unlink()
    orig_gw = parse_gateway_profile("corp", config.load_config(cfg_path, quiet=True).network.gateways["corp"])
    backend = Tier1FileSecretBackend(home, posture="permissive")
    store = GatewayCredentialStore(home, backend=backend, posture="permissive")
    store.commit_login(orig_gw, _make_secret(orig_gw, epoch=1, login_generation=1, access_token="at-old-slot"))
    assert store.load_session(orig_gw).access_token == "at-old-slot"

    # Patch default backend so gateway_cli.logout_gateway deletes from the exact same Tier1 store deterministically
    monkeypatch.setattr(gateway_keychain, "default_secret_backend", lambda csk_home, *, posture="permissive": backend)

    # Positive control: updating non-identity field (--extra-header) keeps active session unrevoked!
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
            "--extra-header",
            "X-Corp-Team=platform",
            "--json",
        ]
    ) == 0
    same_slot_out = json.loads(capsys.readouterr().out)
    assert same_slot_out["slot_changed"] is False
    assert store.read_epoch("corp").revoked is False
    assert store.load_session(orig_gw).access_token == "at-old-slot"

    # Overwriting with changed URL (different slot key) MUST bump .epoch tombstone AND purge old Keychain secret!
    assert cli.main(
        [
            "gateway",
            "add",
            "corp",
            "--url",
            "https://gateway-v2.corp.example",
            "--issuer",
            "https://idp.corp.example",
            "--client-id",
            "curator-gateway-cli",
            "--json",
        ]
    ) == 0
    changed_slot_out = json.loads(capsys.readouterr().out)
    assert changed_slot_out["slot_changed"] is True
    ep_after = store.read_epoch("corp")
    assert ep_after is not None and ep_after.revoked is True and ep_after.epoch == 2
    assert backend.get(
        gateway_keychain.keychain_service_for_gateway(orig_gw),
        gateway_keychain.keychain_account_for_slot(slot_key_for_gateway(orig_gw)),
    ) is None
