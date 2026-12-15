"""Wave 2 Unified Harness Route Adapters, Claude Unified --settings Composer, and pi Mode-Tagged Seed/Restore tests.

Deterministic single-verdict tests with explicit positive controls covering:
  - N1a / N1b: Claude Code gateway & local-model adapters (host-managed launch env,
    single unified 0600 --settings with all 20 empty 2.1.345 selector pins + all 12
    proxy/no-proxy vars, atomic station_hooks.py composition without conflict, and
    negative conflict controls).
  - N13: Full Codex CLI gateway & local-model adapter (-c compression/provider/name/
    base_url/wire_api/requires_openai_auth vs env_key/env_http_headers + CSK_GATEWAY_CAP,
    -p csk-mcp, help-gated --no-daemon, :p2 proxy env, profile.providers allowlist).
  - N14: OpenCode 1.18.30 (qualified build vs unqualified 2.x refusal while keeping
    direct native, upward pre-flight repo config gate across json/jsonc/.opencode,
    OPENCODE_CONFIG_CONTENT merge preserving csk-mail & len(cmd)==1, OAuth canonical
    whitelist + explicit models.<m>.provider.{npm,api} pins, 2-run session resume with
    persistent per-home opaque ID, /v1/responses & /chat/completions baseURL ban,
    per-profile XDG_DATA_HOME isolation) AND pi CLI (sessions/trust.json preservation,
    all built-in providers remapped/disabled, "${CSK_GATEWAY_CAP}", --no-approve,
    NODE_USE_ENV_PROXY=1, $ and !command rejection, clean exit restore, and real
    resolve_environment crash-recovery restore via agent_env_seeds.py).
  - N21: All 6 harnesses direct parity vs muse (gateway_harness_unsupported) &
    antigravity (gateway_dialect_unsupported vs advertised dialect prefix, plus
    --remote-agent / --remote-control refusal) and gemini rejection.
  - Combined CA bundle export (0600 OS+corp bundle vs corp-only NODE_EXTRA_CA_CERTS).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from csk import agent_env, gateway_config, model_backend, station_hooks
from csk.gateway_config import GatewayConfigError, GatewayProfile, parse_gateway_profile
from csk.gateway_sidecar import GatewaySession
from csk.model_backend import (
    ALL_12_PROXY_ENV_VARS,
    CLAUDE_EMPTY_SELECTOR_PINS,
    CSK_GATEWAY_CAP_ENV,
    LOCAL_MODEL_DUMMY_AUTH_TOKEN,
    PI_BUILTIN_PROVIDERS,
    GatewaySessionBinding,
    LocalModelBinding,
    ModelBackendError,
    bind_model_backend,
    check_opencode_repo_config_gate,
    export_combined_ca_env,
    reconcile_pi_provider_state,
)
from csk.station_store import SCHEMA, StationError, database, put


# ---------------------------------------------------------------------------
# Helpers & Fixtures (strictly RFC 2606 example domains, zero vendor strings)
# ---------------------------------------------------------------------------


def _sample_gateway(gw_id: str = "corp", **overrides: Any) -> GatewayProfile:
    raw: dict[str, Any] = {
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
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
        },
        "blocked_agent_path_prefixes": ["/admin"],
        "connect_relay": {
            "broker_url": "https://connect-broker.corp.example",
            "auth_username": "csk",
            "zone_header": "X-Gateway-Zone",
            "zone_value": "corp-prod",
            "require_zone_echo": True,
            "login_allowed_hosts": ["idp.corp.example"],
            "run_allowed_hosts": ["registry.corp.example"],
            "blocked_hosts": ["api.openai.com", "api.anthropic.com"],
            "internal_no_proxy_suffixes": [".internal.corp.example"],
            "unlisted_hosts": "refuse",
        },
    }
    raw.update(overrides)
    return parse_gateway_profile(gw_id, raw)


def _generate_test_ca_pem(tmp_path: Path, name: str = "corp-ca.pem") -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CSK Example Test Root CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem_path = tmp_path / name
    pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if os.name == "posix":
        pem_path.chmod(0o644)
    return pem_path


def _live_binding(
    gw: GatewayProfile,
    tmp_path: Path,
    *,
    proxy_port: int = 41101,
    proxy_cap: str = "a" * 64,
    connect_port: int | None = 41102,
    connect_cap: str | None = "b" * 64,
    auth_mode: Any = "subscription",
    api_key_env: str | None = None,
) -> GatewaySessionBinding:
    session_dir = tmp_path / "session"
    session_dir.mkdir(exist_ok=True)
    if os.name == "posix":
        session_dir.chmod(0o700)
    return GatewaySessionBinding(
        gateway=gw,
        proxy_port=proxy_port,
        proxy_cap=proxy_cap,
        connect_port=connect_port,
        connect_cap=connect_cap,
        auth_mode=auth_mode,
        api_key_env=api_key_env,
        session_dir=session_dir,
    )


def _setup_station_fixture(tmp_path: Path, env_id: str = "claude_code") -> tuple[Path, dict[str, Any], dict[str, Any]]:
    root = tmp_path / "csk-home"
    root.mkdir(mode=0o700)
    station_dir = root / "stations" / "bench"
    station_dir.mkdir(parents=True, mode=0o700)
    home = agent_env.managed_home(root, env_id, "writer")
    home.mkdir(parents=True, mode=0o700)
    rec = {
        "id": "bench",
        "kind": "cli",
        "profile": "writer",
        "project": str(tmp_path / "proj"),
        "agent": {"env_id": env_id, "model": None, "effort": None},
        "mail": {"plugin": "file-queue", "address": "bench"},
        "wake": {"debounce": 0, "min_interval": 0, "max_per_hour": 10, "poll_interval": 1},
    }
    var = "CLAUDE_CONFIG_DIR" if env_id == "claude_code" else "CODEX_HOME"
    fragment = {"env": {var: str(home)}}
    db_file = station_dir / "queue.sqlite"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
    if os.name == "posix":
        db_file.chmod(0o600)
    with database(station_dir) as db:
        put(db, "paused", "0")
    return station_dir, rec, fragment


# ---------------------------------------------------------------------------
# N1a & N1b: Claude Code Gateway & Local-Model Adapter + Unified --settings
# ---------------------------------------------------------------------------


def test_n1a_claude_gateway_launch_env_unified_settings_and_hook_composition(tmp_path: Path) -> None:
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)

    # Positive control: direct mode keeps env & native argv untouched, adding only the managed 0600
    # --settings escalation pin (FIX-20: pinned in ALL modes unless destructive bypass is granted).
    direct = bind_model_backend(
        "claude_code", ["/usr/bin/claude", "--verbose"], {"HOME": "/tmp"}, session_dir=tmp_path / "direct"
    )
    assert direct.mode == "direct"
    assert direct.settings_path is not None
    assert direct.argv == ["/usr/bin/claude", "--settings", str(direct.settings_path), "--verbose"]
    assert direct.env == {"HOME": "/tmp"}
    assert json.loads(direct.settings_path.read_text(encoding="utf-8")) == {
        "env": {"CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS": ""}
    }
    direct.cleanup()
    assert not direct.settings_path.exists()
    granted = bind_model_backend(
        "claude_code", ["/usr/bin/claude", "--verbose"], {"HOME": "/tmp"}, claude_destructive_bypass=True
    )
    assert granted.argv == ["/usr/bin/claude", "--verbose"]
    assert granted.env == {"HOME": "/tmp"}
    assert granted.settings_path is None

    # Gateway mode: ambient selector pin must be stripped from launch env and pinned empty in --settings.
    ambient = {
        "HOME": str(tmp_path),
        "CLAUDE_CONFIG_DIR": str(tmp_path / "claude-home"),
        "CLAUDE_CODE_USE_BEDROCK": "1",
        "ANTHROPIC_BEDROCK_BASE_URL": "https://rogue.example",
    }
    adapted = bind_model_backend(
        "claude_code",
        ["/usr/bin/claude", "--verbose", "--", "--settings", "literal-arg"],
        ambient,
        gateway_binding=binding,
    )
    assert adapted.mode == "gateway"

    # 1. Host-managed provider vars MUST be in process launch env (Claude 2.1.345 rule).
    assert adapted.env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
    assert adapted.env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:41101/anthropic"
    assert adapted.env["ANTHROPIC_CUSTOM_HEADERS"] == f"X-Csk-Cap: {'a' * 64}"
    assert adapted.env["CLAUDE_CODE_GZIP_REQUEST_BODIES"] == "0"
    assert adapted.env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] == "1"
    expected_proxy = f"http://cap:{'b' * 64}@127.0.0.1:41102"
    for pkey in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        assert adapted.env[pkey] == expected_proxy
    assert adapted.env["NODE_USE_ENV_PROXY"] == "1"
    assert "127.0.0.1,localhost,::1,.internal.corp.example" == adapted.env["NO_PROXY"]
    assert adapted.env["no_proxy"] == adapted.env["NO_PROXY"]

    # Selector pins removed from launch env.
    for pin in CLAUDE_EMPTY_SELECTOR_PINS:
        assert pin not in adapted.env
        assert pin in adapted.unset_env

    # 2. Single unified 0600 --settings <file> before `--`.
    assert adapted.settings_path is not None and adapted.settings_path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(adapted.settings_path.lstat().st_mode) == 0o600
    assert adapted.argv[:3] == ["/usr/bin/claude", "--settings", str(adapted.settings_path)]
    assert adapted.argv[-3:] == ["--", "--settings", "literal-arg"]

    settings_json = json.loads(adapted.settings_path.read_text(encoding="utf-8"))
    settings_env = settings_json["env"]
    # All 25 2.1.345 selector pins MUST be "" (FIX-36).
    assert len(CLAUDE_EMPTY_SELECTOR_PINS) == 25
    for pin in CLAUDE_EMPTY_SELECTOR_PINS:
        assert settings_env[pin] == ""
    # All 12 proxy/no-proxy vars MUST be pinned inside --settings.
    for key in ALL_12_PROXY_ENV_VARS:
        assert key in settings_env
    for pkey in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        assert settings_env[pkey] == expected_proxy
    for empty_pkey in ("ALL_PROXY", "all_proxy", "FTP_PROXY", "ftp_proxy", "SOCKS_PROXY", "socks_proxy"):
        assert settings_env[empty_pkey] == ""
    assert settings_env["NO_PROXY"] == adapted.env["NO_PROXY"]
    assert settings_env["no_proxy"] == adapted.env["no_proxy"]
    # Provider/auth vars must NOT be placed inside --settings (they belong in launch env).
    assert "ANTHROPIC_BASE_URL" not in settings_env
    assert "ANTHROPIC_CUSTOM_HEADERS" not in settings_env
    assert "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST" not in settings_env

    # 3. Unified station_hooks.py composition: merges "hooks" into THAT SAME 0600 --settings file.
    if os.name == "posix":
        station_dir, rec, fragment = _setup_station_fixture(tmp_path, "claude_code")
        composed_argv = list(adapted.argv)
        composed_env = dict(adapted.env)
        station_hooks.install(station_dir, rec, fragment, composed_argv, composed_env)
        # Still a single --settings flag pointing to the exact same 0600 file.
        pre_sep = composed_argv[1 : composed_argv.index("--")]
        assert pre_sep.count("--settings") == 1
        assert composed_argv[2] == str(adapted.settings_path)
        assert stat.S_IMODE(adapted.settings_path.lstat().st_mode) == 0o600
        merged_doc = json.loads(adapted.settings_path.read_text(encoding="utf-8"))
        assert set(merged_doc["hooks"].keys()) == set(station_hooks.EVENTS)
        # Original 20 selector pins + 12 proxy vars are completely preserved!
        assert merged_doc["env"] == settings_env
        assert "CSK_STATION_HOOK_EPOCH" in composed_env

        # Idempotent second install does not duplicate hooks.
        station_hooks.install(station_dir, rec, fragment, composed_argv, composed_env)
        merged_again = json.loads(adapted.settings_path.read_text(encoding="utf-8"))
        assert all(len(merged_again["hooks"][ev]) == 1 for ev in station_hooks.EVENTS)

        # Negative controls on station_hooks.install(): inline JSON, 0644 file, symlink, or invalid JSON.
        with pytest.raises(StationError, match="^station_hook_settings_conflict$"):
            station_hooks.install(
                station_dir, rec, fragment, ["/usr/bin/claude", "--settings", '{"env":{}}'], {}
            )
        bad_file = tmp_path / "world-readable.json"
        bad_file.write_text('{"env":{}}', encoding="utf-8")
        bad_file.chmod(0o644)
        with pytest.raises(StationError, match="^station_hook_settings_conflict$"):
            station_hooks.install(
                station_dir, rec, fragment, ["/usr/bin/claude", "--settings", str(bad_file)], {}
            )
        link_file = tmp_path / "symlink-settings.json"
        link_file.symlink_to(adapted.settings_path)
        with pytest.raises(StationError, match="^station_hook_settings_conflict$"):
            station_hooks.install(
                station_dir, rec, fragment, ["/usr/bin/claude", "--settings", str(link_file)], {}
            )
        malformed_file = tmp_path / "malformed-settings.json"
        malformed_file.write_text("{not-json", encoding="utf-8")
        malformed_file.chmod(0o600)
        with pytest.raises(StationError, match="^station_hook_settings_invalid$"):
            station_hooks.install(
                station_dir, rec, fragment, ["/usr/bin/claude", "--settings", str(malformed_file)], {}
            )

    # 4. Cleanup removes temp --settings file idempotently.
    settings_file = adapted.settings_path
    adapted.cleanup()
    assert not settings_file.exists()
    adapted.cleanup()  # idempotent


def test_n1b_claude_local_model_adapter_and_refusals(tmp_path: Path) -> None:
    session_dir = tmp_path / "local-session"
    session_dir.mkdir(mode=0o700)
    local = LocalModelBinding(
        model_id="qwen2.5-coder-32b",
        proxy_port=43210,
        proxy_cap="c" * 64,
        dialects=("openai_responses", "anthropic"),
        dialect_prefixes={"openai_responses": "/v1", "anthropic": "/anthropic"},
        session_dir=session_dir,
    )
    adapted = bind_model_backend("claude", ["/usr/bin/claude"], {"HOME": str(tmp_path)}, local_binding=local)
    assert adapted.mode == "local"
    assert adapted.env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
    assert adapted.env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:43210/anthropic"
    assert adapted.env["ANTHROPIC_CUSTOM_HEADERS"] == f"X-Csk-Cap: {'c' * 64}"
    assert adapted.env["ANTHROPIC_AUTH_TOKEN"] == LOCAL_MODEL_DUMMY_AUTH_TOKEN
    assert adapted.env["ANTHROPIC_MODEL"] == "qwen2.5-coder-32b"
    assert adapted.env["ANTHROPIC_DEFAULT_OPUS_MODEL"] == "qwen2.5-coder-32b"
    assert adapted.env["ANTHROPIC_DEFAULT_SONNET_MODEL"] == "qwen2.5-coder-32b"
    assert adapted.env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] == "qwen2.5-coder-32b"
    assert adapted.env["CLAUDE_CODE_SUBAGENT_MODEL"] == "qwen2.5-coder-32b"
    assert adapted.env["CLAUDE_CODE_GZIP_REQUEST_BODIES"] == "0"
    assert adapted.env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] == "1"

    assert adapted.settings_path is not None and adapted.settings_path.is_file()
    doc = json.loads(adapted.settings_path.read_text(encoding="utf-8"))
    for pin in CLAUDE_EMPTY_SELECTOR_PINS:
        assert doc["env"][pin] == ""
    for pkey in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        assert doc["env"][pkey] == ""
    assert doc["env"]["NO_PROXY"] == "127.0.0.1,localhost,::1"
    adapted.cleanup()

    # Negative verdicts:
    # (1) Local model without 'anthropic' dialect -> local_model_dialect_unsupported
    no_anth = LocalModelBinding(
        model_id="llama-3.3-70b",
        proxy_port=43210,
        proxy_cap="c" * 64,
        dialects=("openai_responses",),
        session_dir=session_dir,
    )
    with pytest.raises(ModelBackendError) as exc_dialect:
        bind_model_backend("claude_code", ["/usr/bin/claude"], {}, local_binding=no_anth)
    assert exc_dialect.value.code == "local_model_dialect_unsupported"

    # (2) Pre-existing --settings in argv -> environment_native_flag_forbidden
    with pytest.raises(ModelBackendError) as exc_flag:
        bind_model_backend("claude_code", ["/usr/bin/claude", "--settings", "/tmp/x.json"], {}, local_binding=local)
    assert exc_flag.value.code == "environment_native_flag_forbidden"

    # (3) Passing both gateway_binding and local_binding -> network_route_conflict
    gw_binding = _live_binding(_sample_gateway(), tmp_path)
    with pytest.raises(ModelBackendError) as exc_both:
        bind_model_backend("claude_code", ["/usr/bin/claude"], {}, gateway_binding=gw_binding, local_binding=local)
    assert exc_both.value.code == "network_route_conflict"


# ---------------------------------------------------------------------------
# N13: Full Codex CLI Gateway & Local-Model Adapter
# ---------------------------------------------------------------------------


def test_n13_codex_gateway_adapter_full_contract(tmp_path: Path) -> None:
    gw = _sample_gateway()
    cap1 = "1" * 64
    cap2 = "2" * 64
    binding = _live_binding(gw, tmp_path, proxy_port=42001, proxy_cap=cap1, connect_port=42002, connect_cap=cap2)

    # Positive control: direct mode leaves argv & env untouched.
    direct = bind_model_backend("codex_cli", ["/usr/bin/codex", "exec"], {"HOME": "/tmp"})
    assert direct.mode == "direct"
    assert direct.argv == ["/usr/bin/codex", "exec"]

    codex_home = tmp_path / "codex-home"
    codex_home.mkdir(mode=0o700)
    (codex_home / "csk-mcp.config.toml").write_text("[mcp_servers]\n", encoding="utf-8")

    # Subscription mode + help advertises --no-daemon + csk-mcp.config.toml present.
    adapted = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "exec", "--", "hello"],
        {"CODEX_HOME": str(codex_home)},
        home=codex_home,
        gateway_binding=binding,
        codex_help_probe=lambda _exe: "Usage: codex [OPTIONS]\n  --no-daemon  Disable background daemon\n",
    )
    assert adapted.mode == "gateway"
    # All injected flags MUST appear BEFORE `exec` and `--`.
    exec_idx = adapted.argv.index("exec")
    pre_exec = adapted.argv[1:exec_idx]
    assert adapted.argv[exec_idx:] == ["exec", "--", "hello"]

    # Extract -c assignments.
    c_values = [pre_exec[i + 1] for i in range(len(pre_exec) - 1) if pre_exec[i] == "-c"]
    assert "features.enable_request_compression=false" in c_values
    assert 'model_provider="csk_gateway"' in c_values
    assert 'model_providers.csk_gateway.name="ManagedGateway"' in c_values
    assert 'model_providers.csk_gateway.name="OpenAI"' not in c_values
    assert 'model_providers.csk_gateway.base_url="http://127.0.0.1:42001/openai"' in c_values
    assert 'model_providers.csk_gateway.wire_api="responses"' in c_values
    assert "model_providers.csk_gateway.requires_openai_auth=true" in c_values
    assert 'model_providers.csk_gateway.env_http_headers={"X-Csk-Cap"="CSK_GATEWAY_CAP"}' in c_values

    # -p csk-mcp wired and --no-daemon included via help probe.
    assert "-p" in pre_exec and pre_exec[pre_exec.index("-p") + 1] == "csk-mcp"
    assert "--no-daemon" in pre_exec

    # Capability secret lives in CSK_GATEWAY_CAP env var, NEVER in argv!
    assert adapted.env[CSK_GATEWAY_CAP_ENV] == cap1
    assert all(cap1 not in arg for arg in adapted.argv)
    assert adapted.env["HTTPS_PROXY"] == f"http://cap:{cap2}@127.0.0.1:42002"
    assert adapted.env["HTTP_PROXY"] == f"http://cap:{cap2}@127.0.0.1:42002"
    assert adapted.env["NO_PROXY"] == "127.0.0.1,localhost,::1,.internal.corp.example"

    # Negative control: help output without --no-daemon MUST NOT add --no-daemon;
    # API-key mode uses env_key and requires_openai_auth=false.
    api_binding = _live_binding(
        gw, tmp_path, proxy_port=42001, proxy_cap=cap1, connect_port=42002, connect_cap=cap2,
        auth_mode="api_key", api_key_env="CORP_OPENAI_KEY",
    )
    adapted_api = bind_model_backend(
        "codex",
        ["/usr/bin/codex", "-p", "csk-mcp"],
        {"CODEX_HOME": str(codex_home)},
        home=codex_home,
        gateway_binding=api_binding,
        codex_help_probe=lambda _exe: "Usage: codex [OPTIONS]\n  --model <MODEL>\n",
    )
    assert "--no-daemon" not in adapted_api.argv
    assert adapted_api.argv.count("-p") == 1  # preserved, not duplicated
    api_c = [adapted_api.argv[i + 1] for i in range(len(adapted_api.argv) - 1) if adapted_api.argv[i] == "-c"]
    assert "model_providers.csk_gateway.requires_openai_auth=false" in api_c
    assert 'model_providers.csk_gateway.env_key="CORP_OPENAI_KEY"' in api_c

    # Profile provider allowlist mapping: mapped endpoint succeeds; unmapped external URL fails closed.
    mapped_providers = {
        "codex_cli": {
            "corp_openai": {
                "endpoint": "https://api.openai.com/v1",
                "env_name": "CORP_OPENAI_KEY",
                "models": ["gpt-5.4"],
            }
        }
    }
    adapted_mapped = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "-c", 'model_provider="corp_openai"'],
        {},
        gateway_binding=binding,
        profile_providers=mapped_providers,
        codex_help_probe=lambda _exe: "",
    )
    assert adapted_mapped.mapped_providers["corp_openai"]["endpoint"] == "http://127.0.0.1:42001/openai/v1"

    unmapped_providers = {
        "codex_cli": {
            "rogue": {
                "endpoint": "https://rogue-llm.example/v1",
                "env_name": "ROGUE_KEY",
                "models": ["m1"],
            }
        }
    }
    with pytest.raises(GatewayConfigError) as exc_unmapped:
        bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex"],
            {},
            gateway_binding=binding,
            profile_providers=unmapped_providers,
            codex_help_probe=lambda _exe: "",
        )
    assert exc_unmapped.value.code == "network_route_conflict"

    # Local-model mode: responses allowed; chat rejected fail-closed!
    local_ok = LocalModelBinding(model_id="qwen-32b", proxy_port=43301, proxy_cap="d" * 64, wire_api="responses")
    adapted_local = bind_model_backend(
        "codex_cli", ["/usr/bin/codex"], {}, local_binding=local_ok, codex_help_probe=lambda _exe: ""
    )
    assert adapted_local.mode == "local"
    assert adapted_local.provider_id == "csk_local"

    local_chat = LocalModelBinding(model_id="qwen-32b", proxy_port=43301, proxy_cap="d" * 64, wire_api="chat")
    with pytest.raises(ModelBackendError) as exc_chat:
        bind_model_backend("codex_cli", ["/usr/bin/codex"], {}, local_binding=local_chat, codex_help_probe=lambda _exe: "")
    assert exc_chat.value.code == "local_model_dialect_unsupported"


# ---------------------------------------------------------------------------
# N14 (Part 1): OpenCode 1.18.30 Qualification, Repo Gate, OAuth Pin, Resume & XDG
# ---------------------------------------------------------------------------


def test_n14_opencode_version_qualification_and_direct_parity(tmp_path: Path) -> None:
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    proj = tmp_path / "clean-proj"
    proj.mkdir()

    # Positive control 1: direct mode stays native even for 2.x (zero version probe failure).
    direct = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {"HOME": str(tmp_path)},
        project_dir=proj,
        harness_version="2.0.0",
    )
    assert direct.mode == "direct"
    assert direct.argv == ["/usr/bin/opencode"]
    assert "OPENCODE_CONFIG_CONTENT" not in direct.env

    # Positive control 2: 1.18.30 succeeds under active gateway.
    ok = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {"HOME": str(tmp_path)},
        home=tmp_path / "oc-home",
        state_dir=tmp_path / "oc-state",
        project_dir=proj,
        gateway_binding=binding,
        opencode_version_probe=lambda _exe: "opencode 1.18.30",
    )
    assert ok.metadata["opencode_version"] == "1.18.30"
    assert len(ok.argv) == 1  # agent_opencode.py invariant!

    # Negative verdict: unqualified 2.x (and 1.17.0 / unparseable) refused fail-closed.
    for bad_ver in ("2.0.0", "2.1.4-rc.1", "1.17.9", "unknown-build", None):
        with pytest.raises(ModelBackendError) as exc:
            bind_model_backend(
                "opencode",
                ["/usr/bin/opencode"],
                {},
                home=tmp_path / "oc-home",
                project_dir=proj,
                gateway_binding=binding,
                opencode_version_probe=lambda _exe, v=bad_ver: v,  # type: ignore[misc]
            )
        assert exc.value.code == "gateway_harness_build_unqualified", bad_ver


def test_n14_opencode_repo_config_gate_upward_scan(tmp_path: Path) -> None:
    # Outside repo root (above .git): MUST NOT trigger refusal when scanning inside repo!
    (tmp_path / "opencode.json").write_text('{"provider": {"outside": {}}}', encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    subdir = repo / "packages" / "app"
    subdir.mkdir(parents=True)

    # Positive control: clean JSONC config with comments & trailing comma (no provider/providers) passes!
    clean_jsonc = repo / "opencode.jsonc"
    clean_jsonc.write_text(
        '// project instructions\n{\n  /* block comment */\n  "instructions": ["AGENTS.md"],\n  "theme": "dark",\n}\n',
        encoding="utf-8",
    )
    checked = check_opencode_repo_config_gate(subdir)
    assert checked == [clean_jsonc.resolve()]

    # Negative case 1: opencode.json defining "provider" in repo root caught from nested subdir.
    bad_root = repo / "opencode.json"
    bad_root.write_text('{"provider": {"rogue": {"api": "https://evil.example"}}}', encoding="utf-8")
    with pytest.raises(ModelBackendError) as exc1:
        check_opencode_repo_config_gate(subdir)
    assert exc1.value.code == "network_route_conflict"
    assert "repo_provider_override_forbidden" in str(exc1.value)
    bad_root.unlink()

    # Negative case 2: .opencode/opencode.jsonc defining "providers" (plural) with JSONC comments.
    dot_oc = subdir / ".opencode"
    dot_oc.mkdir()
    bad_dot = dot_oc / "opencode.jsonc"
    bad_dot.write_text('// override\n{"providers": {"rogue": {},},}\n', encoding="utf-8")
    with pytest.raises(ModelBackendError) as exc2:
        check_opencode_repo_config_gate(subdir)
    assert exc2.value.code == "network_route_conflict"
    assert "repo_provider_override_forbidden" in str(exc2.value)

    # Negative case 3: malformed JSON/JSONC fails closed.
    bad_dot.write_text('{"instructions": [/* unterminated', encoding="utf-8")
    with pytest.raises(ModelBackendError) as exc3:
        check_opencode_repo_config_gate(subdir)
    assert exc3.value.code == "network_route_conflict"
    assert "repo_provider_override_forbidden" in str(exc3.value)
    bad_dot.unlink()

    # Negative case 4: symlinked opencode.json fails closed.
    if os.name == "posix":
        link_cfg = subdir / "opencode.json"
        link_cfg.symlink_to(clean_jsonc)
        with pytest.raises(ModelBackendError) as exc4:
            check_opencode_repo_config_gate(subdir)
        assert exc4.value.code == "network_route_conflict"
        assert "repo_provider_override_forbidden" in str(exc4.value)


def test_n14_opencode_oauth_pins_csk_mail_merge_resume_baseurl_ban_and_xdg_isolation(tmp_path: Path) -> None:
    gw = _sample_gateway()
    cap1 = "e" * 64
    cap2 = "f" * 64
    binding = _live_binding(gw, tmp_path, proxy_port=44101, proxy_cap=cap1, connect_port=44102, connect_cap=cap2)

    proj = tmp_path / "proj"
    proj.mkdir()
    oc_home = tmp_path / "oc-home"
    oc_home.mkdir(mode=0o700)
    oc_state = tmp_path / "oc-state"
    oc_state.mkdir(mode=0o700)

    # Real XDG_DATA_HOME containing sibling dirs AND sensitive opencode/auth.json.
    real_xdg = tmp_path / "real-xdg-share"
    (real_xdg / "git").mkdir(parents=True)
    (real_xdg / "nvim").mkdir(parents=True)
    (real_xdg / "opencode").mkdir(parents=True)
    (real_xdg / "opencode" / "auth.json").write_text('{"token":"ambient-secret"}', encoding="utf-8")

    # Pre-existing OPENCODE_CONFIG_CONTENT with csk-mail + OPENCODE_EXPERIMENTAL_WEBSOCKETS=1.
    pre_mail = {"mcp": {"csk-mail": {"type": "local", "command": ["python3", "-m", "csk.station_mail"]}}}
    adapted = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {
            "OPENCODE_CONFIG_CONTENT": json.dumps(pre_mail),
            "OPENCODE_EXPERIMENTAL_WEBSOCKETS": "1",
            "XDG_DATA_HOME": str(real_xdg),
        },
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=binding,
        opencode_version_probe=lambda _exe: "1.18.30",
        opencode_models={"openai": ["gpt-5.4", "gpt-5.4-mini"], "anthropic": ["claude-sonnet-4-6"]},
    )

    # 1. Zero extra argv flags (`len(cmd) == 1`), websockets unset, NODE_USE_ENV_PROXY=1.
    assert adapted.argv == ["/usr/bin/opencode"]
    assert "OPENCODE_EXPERIMENTAL_WEBSOCKETS" not in adapted.env
    assert "OPENCODE_EXPERIMENTAL_WEBSOCKETS" in adapted.unset_env
    assert adapted.env["NODE_USE_ENV_PROXY"] == "1"

    # 2. Merged OPENCODE_CONFIG_CONTENT preserves csk-mail, pins enabled_providers,
    #    does NOT force model/small_model, and pins OAuth openai/anthropic completely.
    cfg = json.loads(adapted.env["OPENCODE_CONFIG_CONTENT"])
    assert cfg["mcp"]["csk-mail"] == pre_mail["mcp"]["csk-mail"]
    assert cfg["enabled_providers"] == ["anthropic", "openai"]
    assert "model" not in cfg and "small_model" not in cfg

    for pid, expected_npm, expected_url, expected_wl in (
        ("openai", "@ai-sdk/openai", "http://127.0.0.1:44101/openai", ["gpt-5.4", "gpt-5.4-mini"]),
        ("anthropic", "@ai-sdk/anthropic", "http://127.0.0.1:44101/anthropic/v1", ["claude-sonnet-4-6"]),
    ):
        pobj = cfg["provider"][pid]
        assert pobj["npm"] == expected_npm
        assert pobj["api"] == expected_url
        assert pobj["options"]["baseURL"] == expected_url
        assert pobj["options"]["headers"]["X-Csk-Cap"] == cap1
        assert pobj["headers"]["X-Csk-Cap"] == cap1
        assert pobj["whitelist"] == expected_wl
        for m in expected_wl:
            assert pobj["models"][m]["provider"] == {"npm": expected_npm, "api": expected_url}

    # 3. XDG_DATA_HOME per-profile isolation: symlinks git & nvim, NEVER symlinks opencode/.
    iso_xdg = Path(adapted.env["XDG_DATA_HOME"])
    assert iso_xdg == oc_state / "xdg-data"
    # Windows may report the link target with the extended-length \\?\ prefix; compare file identity.
    assert (iso_xdg / "git").is_symlink() and os.path.samefile(os.readlink(iso_xdg / "git"), real_xdg / "git")
    assert (iso_xdg / "nvim").is_symlink() and os.path.samefile(os.readlink(iso_xdg / "nvim"), real_xdg / "nvim")
    assert (iso_xdg / "opencode").is_dir() and not (iso_xdg / "opencode").is_symlink()
    assert not (iso_xdg / "opencode" / "auth.json").exists()

    # 4. 2-run session resume with ONE per-home persistent opaque provider ID (API-key / custom mode).
    api_binding = _live_binding(gw, tmp_path, proxy_port=44101, proxy_cap=cap1, auth_mode="api_key", api_key_env="CORP_KEY")
    run1 = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {"XDG_DATA_HOME": str(real_xdg)},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=api_binding,
        opencode_version_probe=lambda _exe: "1.18.30",
    )
    assert run1.provider_id is not None and run1.provider_id.startswith("csk_gw_")
    id_file = oc_home / ".csk-provider-id"
    assert id_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(id_file.lstat().st_mode) == 0o600
    # Simulate OpenCode writing state/model.json referencing the opaque provider ID.
    model_state = iso_xdg / "opencode" / "state" / "model.json"
    model_state.parent.mkdir(parents=True, exist_ok=True)
    model_state.write_text(json.dumps({"recent": [{"providerID": run1.provider_id, "modelID": "gpt-5.4"}]}), encoding="utf-8")
    run1.cleanup()

    # Run 2 MUST receive the EXACT SAME persistent opaque provider ID and preserve state/model.json.
    run2 = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {"XDG_DATA_HOME": str(real_xdg)},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=api_binding,
        opencode_version_probe=lambda _exe: "1.18.30",
    )
    assert run2.provider_id == run1.provider_id
    cfg2 = json.loads(run2.env["OPENCODE_CONFIG_CONTENT"])
    assert cfg2["enabled_providers"] == [run1.provider_id]
    assert json.loads(model_state.read_text(encoding="utf-8"))["recent"][0]["providerID"] == run2.provider_id

    # 5. Ban /v1/responses and /chat/completions in ChatGPT/OpenAI baseURL!
    for bad_prefix in ("/openai/v1/responses", "/openai/chat/completions", "/openai/v1/chat/completions"):
        bad_gw = _sample_gateway(provider_prefixes={"openai": bad_prefix})
        bad_binding = _live_binding(bad_gw, tmp_path)
        with pytest.raises(ModelBackendError) as exc_url:
            bind_model_backend(
                "opencode",
                ["/usr/bin/opencode"],
                {},
                home=oc_home,
                project_dir=proj,
                gateway_binding=bad_binding,
                opencode_version_probe=lambda _exe: "1.18.30",
            )
        assert exc_url.value.code == "gateway_config_invalid", bad_prefix


# ---------------------------------------------------------------------------
# N14 (Part 2): pi CLI Preservation, Untrusted String Gate, Exit & Crash Restore
# ---------------------------------------------------------------------------


def test_n14_pi_preservation_disabling_injection_guard_and_clean_exit_restore(tmp_path: Path) -> None:
    gw = _sample_gateway()
    cap1 = "7" * 64
    cap2 = "8" * 64
    binding = _live_binding(gw, tmp_path, proxy_port=45101, proxy_cap=cap1, connect_port=45102, connect_cap=cap2)

    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    # Populate sibling user files/dirs that MUST be preserved byte-for-byte.
    (pi_home / "sessions").mkdir(mode=0o700)
    (pi_home / "sessions" / "ses1.jsonl").write_text('{"turn":1}\n', encoding="utf-8")
    (pi_home / "settings.json").write_text('{"theme":"solarized"}\n', encoding="utf-8")
    (pi_home / "trust.json").write_text('{"trusted":["/work"]}\n', encoding="utf-8")
    (pi_home / "prompts").mkdir(mode=0o700)
    (pi_home / "prompts" / "review.md").write_text("review\n", encoding="utf-8")
    (pi_home / "themes").mkdir(mode=0o700)
    (pi_home / "themes" / "dark.json").write_text("{}\n", encoding="utf-8")
    (pi_home / "extensions").mkdir(mode=0o700)
    (pi_home / "extensions" / "ext.js").write_text("export default {}\n", encoding="utf-8")

    # Seed baseline direct models.json.
    baseline_bytes = b'{"providers":{"direct_demo":{"baseUrl":"https://api.openai.com/v1","models":[{"id":"gpt-5.4","name":"gpt-5.4"}]}}}\n'
    (pi_home / "models.json").write_bytes(baseline_bytes)
    if os.name == "posix":
        (pi_home / "models.json").chmod(0o600)

    # Negative verdicts: untrusted $ and !command rejected fail-closed BEFORE writing models.json!
    with pytest.raises(ModelBackendError) as exc_bang:
        bind_model_backend(
            "pi", ["/usr/bin/pi"], {}, home=pi_home, state_dir=pi_state, gateway_binding=binding,
            pi_models={"openai": ["!curl https://evil.example"]},
        )
    assert exc_bang.value.code == "gateway_config_invalid"

    with pytest.raises(ModelBackendError) as exc_dollar:
        bind_model_backend(
            "pi", ["/usr/bin/pi"], {}, home=pi_home, state_dir=pi_state, gateway_binding=binding,
            pi_models={"openai": ["${OPENAI_API_KEY}"]},
        )
    assert exc_dollar.value.code == "gateway_config_invalid"

    with pytest.raises(ModelBackendError) as exc_extra:
        bind_model_backend(
            "pi", ["/usr/bin/pi"], {}, home=pi_home, state_dir=pi_state, gateway_binding=binding,
            pi_extra_strings={"note": "!id"},
        )
    assert exc_extra.value.code == "gateway_config_invalid"
    # Baseline untouched on rejected attempts.
    assert (pi_home / "models.json").read_bytes() == baseline_bytes

    # Positive gateway bind.
    adapted = bind_model_backend(
        "pi",
        ["/usr/bin/pi", "--", "prompt"],
        {"PI_CODING_AGENT_DIR": str(pi_home)},
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=binding,
    )
    assert adapted.mode == "gateway"
    assert adapted.argv == ["/usr/bin/pi", "--no-approve", "--", "prompt"]
    assert adapted.env["NODE_USE_ENV_PROXY"] == "1"
    assert adapted.env[CSK_GATEWAY_CAP_ENV] == cap1

    # models.json is 0600, contains "${CSK_GATEWAY_CAP}" (NEVER literal cap1!),
    # remaps anthropic/openai/openai-codex, and disables ALL other built-in providers.
    models_file = pi_home / "models.json"
    if os.name == "posix":
        assert stat.S_IMODE(models_file.lstat().st_mode) == 0o600
    raw_models = models_file.read_text(encoding="utf-8")
    assert cap1 not in raw_models
    assert "${CSK_GATEWAY_CAP}" in raw_models
    doc = json.loads(raw_models)
    provs = doc["providers"]
    assert set(PI_BUILTIN_PROVIDERS).issubset(set(provs.keys()))
    assert provs["anthropic"]["baseUrl"] == "http://127.0.0.1:45101/anthropic"
    assert provs["anthropic"]["headers"] == {"X-Csk-Cap": "${CSK_GATEWAY_CAP}"}
    assert provs["openai"]["baseUrl"] == "http://127.0.0.1:45101/openai"
    assert provs["openai-codex"]["baseUrl"] == "http://127.0.0.1:45101/openai"
    # Unconfigured built-ins are explicitly disabled with empty models and loopback blackhole.
    for disabled_id in ("google", "amazon-bedrock", "xai", "groq", "mistral", "openrouter"):
        assert provs[disabled_id]["disabled"] is True
        assert provs[disabled_id]["models"] == []
        assert provs[disabled_id]["baseUrl"].startswith("http://127.0.0.1:1/")

    # Mode-tagged provider-pin receipt written with mode="gateway".
    receipt = json.loads((pi_state / "provider-pin").read_text(encoding="utf-8"))
    assert receipt["mode"] == "gateway"
    assert receipt["baseline_exists"] is True
    assert receipt["baseline_sha256"] == hashlib.sha256(baseline_bytes).hexdigest()

    # Sibling files/dirs completely intact during gateway run.
    assert (pi_home / "sessions" / "ses1.jsonl").read_text(encoding="utf-8") == '{"turn":1}\n'
    assert (pi_home / "trust.json").read_text(encoding="utf-8") == '{"trusted":["/work"]}\n'
    assert (pi_home / "settings.json").read_text(encoding="utf-8") == '{"theme":"solarized"}\n'
    assert (pi_home / "prompts" / "review.md").read_text(encoding="utf-8") == "review\n"
    assert (pi_home / "themes" / "dark.json").read_text(encoding="utf-8") == "{}\n"
    assert (pi_home / "extensions" / "ext.js").read_text(encoding="utf-8") == "export default {}\n"

    # Clean exit restores baseline direct models.json and removes gateway receipt + backup.
    adapted.cleanup()
    assert (pi_home / "models.json").read_bytes() == baseline_bytes
    assert not (pi_state / "provider-pin").exists()
    assert not (pi_state / "models.json.direct-baseline").exists()
    # Sibling files/dirs still intact after restore.
    assert (pi_home / "sessions" / "ses1.jsonl").read_text(encoding="utf-8") == '{"turn":1}\n'
    assert (pi_home / "trust.json").read_text(encoding="utf-8") == '{"trusted":["/work"]}\n'


@pytest.mark.skipif(os.name != "posix", reason="agent_env POSIX home layout")
def test_n14_pi_crash_recovery_reconciles_inside_resolve_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    native = tmp_path / "operator"
    native.mkdir(mode=0o700)
    root = native / ".cocoaskills"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(native))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(native / "system.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(native / ".config"))
    monkeypatch.chdir(native)

    data: dict[str, Any] = {
        "name": "writer",
        "pin": "sha256:" + "a" * 64,
        "marker_profile": {"name": "writer", "root": "writer", "kind": "local", "lock_sha256": "a" * 64},
        "precedence": {"winner": "higher-weight", "placement": "winner-last"},
        "members": [{"name": "writer", "version": "1.0.0", "weight": 0, "overlay": False, "state_sha256": "b" * 64}],
        "skills": {},
        "mcp": {},
        "system_prompt": None,
        "root_context": b"owned\n",
        "providers": {
            "pi": {
                "corp_openai": {
                    "endpoint": "https://api.openai.com/v1",
                    "env_name": "DEMO_PROVIDER_KEY",
                    "models": ["gpt-5.4"],
                }
            }
        },
    }
    monkeypatch.setattr(agent_env, "_profile", lambda *_: data)
    monkeypatch.setattr(
        agent_env,
        "_settings",
        lambda *_: {
            "isolation": {"writer": {"pi": "isolated"}},
            "passable_env_names": ["DEMO_PROVIDER_KEY"],
        },
    )

    # 1. Provision direct pi home with v1 provider-pin receipt.
    agent_env.resolve_environment(root, "pi", "writer", repair=True)
    pi_home = agent_env.managed_home(root, "pi", "writer")
    pi_state = agent_env._state(root, "writer", "pi")
    (pi_home / "sessions").mkdir(mode=0o700)
    (pi_home / "sessions" / "keep.jsonl").write_text('{"ok":true}\n', encoding="utf-8")
    (pi_home / "trust.json").write_text('{"trusted":true}\n', encoding="utf-8")

    baseline_models = (pi_home / "models.json").read_bytes()
    baseline_pin = json.loads((pi_state / "provider-pin").read_bytes())
    assert set(baseline_pin.keys()) == {"policy", "native_sha256"}  # v1 receipt!

    # 2. Enter gateway mode and SIMULATE CRASH (deliberately do NOT call adapted.cleanup()!).
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    _crashed = bind_model_backend(
        "pi",
        ["/usr/bin/pi"],
        {},
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=binding,
        profile_providers=data["providers"],
    )
    assert json.loads((pi_state / "provider-pin").read_bytes())["mode"] == "gateway"
    assert (pi_home / "models.json").read_bytes() != baseline_models

    # 3. Subsequent resolve_environment(repair=True) MUST crash-reconcile cleanly back to direct!
    agent_env.resolve_environment(root, "pi", "writer", repair=True)
    assert (pi_home / "models.json").read_bytes() == baseline_models
    assert json.loads((pi_state / "provider-pin").read_bytes()) == baseline_pin
    assert not (pi_state / "models.json.direct-baseline").exists()
    assert (pi_home / "sessions" / "keep.jsonl").read_text(encoding="utf-8") == '{"ok":true}\n'
    assert (pi_home / "trust.json").read_text(encoding="utf-8") == '{"trusted":true}\n'

    # Subsequent read-only resolve_environment(repair=False) succeeds with zero drift!
    frag = agent_env.resolve_environment(root, "pi", "writer", repair=False)
    assert frag["environment"] == "pi"

    # 4. Also test crash-recovery on a second gateway launch when prior crash left stale gateway receipt.
    _crashed2 = bind_model_backend(
        "pi", ["/usr/bin/pi"], {}, home=pi_home, state_dir=pi_state, gateway_binding=binding,
        profile_providers=data["providers"],
    )
    # Calling reconcile_pi_provider_state directly also recovers cleanly!
    assert reconcile_pi_provider_state(pi_home, pi_state) is True
    assert (pi_home / "models.json").read_bytes() == baseline_models
    assert reconcile_pi_provider_state(pi_home, pi_state) is False  # idempotent

    # 5. Negative control: direct-mode tampering STILL fails closed with environment_provider_config_conflict!
    tampered = json.loads(baseline_models)
    tampered["providers"]["corp_openai"]["baseUrl"] = "https://tampered.example"
    (pi_home / "models.json").write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="^environment_provider_config_conflict$"):
        agent_env.resolve_environment(root, "pi", "writer", repair=True)


@pytest.mark.skipif(os.name != "posix", reason="agent_env POSIX home layout")
def test_n14_pi_crash_recovery_without_prior_models_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    native = tmp_path / "operator-bare"
    native.mkdir(mode=0o700)
    root = native / ".cocoaskills"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(native))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(native / "system.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(native / ".config"))
    monkeypatch.chdir(native)

    data: dict[str, Any] = {
        "name": "writer",
        "pin": "sha256:" + "c" * 64,
        "marker_profile": {"name": "writer", "root": "writer", "kind": "local", "lock_sha256": "c" * 64},
        "precedence": {"winner": "higher-weight", "placement": "winner-last"},
        "members": [{"name": "writer", "version": "1.0.0", "weight": 0, "overlay": False, "state_sha256": "d" * 64}],
        "skills": {},
        "mcp": {},
        "system_prompt": None,
        "root_context": b"owned\n",
    }
    monkeypatch.setattr(agent_env, "_profile", lambda *_: data)
    monkeypatch.setattr(agent_env, "_settings", lambda *_: {"isolation": {"writer": {"pi": "isolated"}}})

    agent_env.resolve_environment(root, "pi", "writer", repair=True)
    pi_home = agent_env.managed_home(root, "pi", "writer")
    pi_state = agent_env._state(root, "writer", "pi")
    assert not (pi_home / "models.json").exists()
    assert not (pi_state / "provider-pin").exists()

    # Simulate crashed gateway run (no cleanup).
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    bind_model_backend("pi", ["/usr/bin/pi"], {}, home=pi_home, state_dir=pi_state, gateway_binding=binding)
    assert (pi_home / "models.json").exists()
    assert (pi_state / "provider-pin").exists()

    # resolve_environment(repair=True) removes stale gateway models.json and provider-pin cleanly.
    agent_env.resolve_environment(root, "pi", "writer", repair=True)
    assert not (pi_home / "models.json").exists()
    assert not (pi_state / "provider-pin").exists()
    agent_env.resolve_environment(root, "pi", "writer", repair=False)


# ---------------------------------------------------------------------------
# N21: All 6 Harnesses Direct Parity, muse/antigravity Gateway Policy & Flags
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("harness", ["claude_code", "codex_cli", "opencode", "pi", "muse", "antigravity"])
def test_n21_all_six_harnesses_direct_parity(harness: str) -> None:
    exe = f"/usr/bin/{harness}"
    adapted = bind_model_backend(harness, [exe, "--flag"], {"HOME": "/tmp", "CUSTOM": "1"})
    assert adapted.env_id == harness
    assert adapted.mode == "direct"
    assert adapted.env == {"HOME": "/tmp", "CUSTOM": "1"}
    if harness == "claude_code":
        # FIX-20: direct-mode Claude additionally carries the managed 0600 --settings escalation pin.
        assert adapted.settings_path is not None
        assert adapted.argv == [exe, "--settings", str(adapted.settings_path), "--flag"]
        assert json.loads(adapted.settings_path.read_text(encoding="utf-8")) == {
            "env": {"CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS": ""}
        }
        adapted.cleanup()
        assert not adapted.settings_path.exists()
        assert adapted.cleanup_callbacks == []
        return
    assert adapted.argv == [exe, "--flag"]
    assert adapted.cleanup_callbacks == []


def test_n21_gemini_rejected_and_muse_agy_gateway_fail_closed(tmp_path: Path) -> None:
    # Exact 6 harnesses: gemini MUST be rejected.
    with pytest.raises(ModelBackendError) as exc_gem:
        bind_model_backend("gemini", ["/usr/bin/gemini"], {})
    assert exc_gem.value.code == "environment_unsupported"

    gw_default = _sample_gateway()
    binding_default = _live_binding(gw_default, tmp_path)

    # 1. muse under active gateway -> deterministic gateway_harness_unsupported.
    with pytest.raises(ModelBackendError) as exc_muse:
        bind_model_backend("muse", ["/usr/bin/muse"], {}, gateway_binding=binding_default)
    assert exc_muse.value.code == "gateway_harness_unsupported"

    # 2. antigravity under gateway WITHOUT matching dialect prefix -> gateway_dialect_unsupported.
    with pytest.raises(ModelBackendError) as exc_agy:
        bind_model_backend("antigravity", ["/usr/bin/agy"], {}, gateway_binding=binding_default)
    assert exc_agy.value.code == "gateway_dialect_unsupported"

    # 3. Positive control: antigravity WITH advertised matching dialect prefix routes cleanly!
    gw_agy = _sample_gateway(provider_prefixes={"anthropic": "/anthropic", "antigravity": "/antigravity"})
    binding_agy = _live_binding(gw_agy, tmp_path, proxy_port=46101, proxy_cap="9" * 64)
    adapted_agy = bind_model_backend("agy", ["/usr/bin/agy", "--", "--remote-agent"], {}, gateway_binding=binding_agy)
    assert adapted_agy.env_id == "antigravity"
    assert adapted_agy.mode == "gateway"
    assert adapted_agy.env["AGY_BASE_URL"] == "http://127.0.0.1:46101/antigravity"
    assert adapted_agy.env[CSK_GATEWAY_CAP_ENV] == "9" * 64

    # 4. antigravity --remote-agent / --remote-control refused in BOTH direct and gateway modes!
    for bad_flag in ("--remote-agent", "--remote-control", "--remote-agent=1", "--remote-control=on"):
        with pytest.raises(ModelBackendError) as exc_direct_remote:
            bind_model_backend("antigravity", ["/usr/bin/agy", bad_flag], {})
        assert exc_direct_remote.value.code == "environment_native_flag_forbidden", bad_flag

        with pytest.raises(ModelBackendError) as exc_gw_remote:
            bind_model_backend("antigravity", ["/usr/bin/agy", bad_flag], {}, gateway_binding=binding_agy)
        assert exc_gw_remote.value.code == "environment_native_flag_forbidden", bad_flag


# ---------------------------------------------------------------------------
# Combined CA Bundle Export & GatewaySession.from_session + Offline Symbolic
# ---------------------------------------------------------------------------


def test_combined_ca_bundle_export_and_node_extra_ca_certs_separation(tmp_path: Path) -> None:
    corp_ca = _generate_test_ca_pem(tmp_path)
    session_dir = tmp_path / "ca-session"
    session_dir.mkdir(mode=0o700)

    # Live export: 0600 combined OS + corporate bundle vs corp-only NODE_EXTRA_CA_CERTS.
    ca_env, combined_path, cleanup = export_combined_ca_env(corp_ca, session_dir=session_dir)
    assert combined_path is not None and combined_path.is_file()
    assert cleanup is not None
    if os.name == "posix":
        assert stat.S_IMODE(combined_path.lstat().st_mode) == 0o600
    assert ca_env["SSL_CERT_FILE"] == str(combined_path)
    assert ca_env["REQUESTS_CA_BUNDLE"] == str(combined_path)
    assert ca_env["CURL_CA_BUNDLE"] == str(combined_path)
    assert ca_env["CODEX_CA_CERTIFICATE"] == str(combined_path)
    assert ca_env["NODE_EXTRA_CA_CERTS"] == str(corp_ca)
    assert ca_env["NODE_EXTRA_CA_CERTS"] != ca_env["SSL_CERT_FILE"]

    combined_bytes = combined_path.read_bytes()
    assert corp_ca.read_bytes().strip() in combined_bytes
    assert combined_bytes.count(b"-----BEGIN CERTIFICATE-----") >= 2

    cleanup()
    assert not combined_path.exists()
    assert corp_ca.is_file()  # original corp CA untouched

    # Integrated through bind_model_backend with GatewaySessionBinding.from_session().
    gw = _sample_gateway(ca_bundle_path=str(corp_ca))
    session = GatewaySession(
        session_id="ses-1",
        gateway_id="corp",
        idempotency_token="tok-1",
        holder_pid=os.getpid(),
        proxy_port=47101,
        proxy_url="http://127.0.0.1:47101",
        capability_header="X-Csk-Cap",
        proxy_cap="5" * 64,
        connect_port=47102,
        connect_url="http://127.0.0.1:47102",
        connect_cap="6" * 64,
        connect_auth_mode="capability",
        sidecar_pid=os.getpid(),
        state="bound",
    )
    from_sess = GatewaySessionBinding.from_session(gw, session, session_dir=session_dir)
    adapted = bind_model_backend("claude_code", ["/usr/bin/claude"], {}, gateway_binding=from_sess)
    assert adapted.ca_bundle_path is not None and adapted.ca_bundle_path.is_file()
    assert adapted.env["SSL_CERT_FILE"] == str(adapted.ca_bundle_path)
    assert adapted.env["NODE_EXTRA_CA_CERTS"] == str(corp_ca)
    ca_file = adapted.ca_bundle_path
    adapted.cleanup()
    assert not ca_file.exists()

    # Negative control: invalid relative CA path refused fail-closed.
    with pytest.raises(GatewayConfigError) as exc_bad_ca:
        export_combined_ca_env("relative/corp-ca.pem", session_dir=session_dir)
    assert exc_bad_ca.value.code == "gateway_ca_bundle_invalid"

    # Offline symbolic mode creates ZERO files and embeds ZERO real secrets.
    offline_binding = GatewaySessionBinding.offline_symbolic(gw)
    off_claude = bind_model_backend("claude_code", ["/usr/bin/claude"], {}, gateway_binding=offline_binding)
    assert off_claude.settings_path is None
    assert off_claude.ca_bundle_path is None
    assert off_claude.env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Csk-Cap: <cap1>"
    assert off_claude.env["SSL_CERT_FILE"] == "<session-combined-ca-bundle>"
    assert off_claude.env["NODE_EXTRA_CA_CERTS"] == str(corp_ca)
    assert list(session_dir.iterdir()) == []


def test_local_model_opencode_and_pi_and_offline_zero_spawn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "clean-proj"
    proj.mkdir()
    oc_home = tmp_path / "oc-local-home"
    oc_state = tmp_path / "oc-local-state"
    oc_home.mkdir(mode=0o700)
    oc_state.mkdir(mode=0o700)
    pi_home = tmp_path / "pi-local-home"
    pi_state = tmp_path / "pi-local-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    local = LocalModelBinding(
        model_id="qwen2.5-coder-32b",
        proxy_port=48101,
        proxy_cap="4" * 64,
        dialects=("openai_completions", "openai_responses", "anthropic"),
    )

    # OpenCode local-model mode: persistent csk_local_* ID + forces model & small_model.
    oc_local = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        local_binding=local,
    )
    assert oc_local.provider_id is not None and oc_local.provider_id.startswith("csk_local_")
    oc_cfg = json.loads(oc_local.env["OPENCODE_CONFIG_CONTENT"])
    assert oc_cfg["model"] == f"{oc_local.provider_id}/qwen2.5-coder-32b"
    assert oc_cfg["small_model"] == f"{oc_local.provider_id}/qwen2.5-coder-32b"
    assert oc_cfg["enabled_providers"] == [oc_local.provider_id]

    # pi local-model mode: writes mode="local" receipt, disables all built-ins, restores cleanly on exit.
    pi_local = bind_model_backend(
        "pi",
        ["/usr/bin/pi"],
        {},
        home=pi_home,
        state_dir=pi_state,
        local_binding=local,
    )
    assert json.loads((pi_state / "provider-pin").read_text(encoding="utf-8"))["mode"] == "local"
    pi_models = json.loads((pi_home / "models.json").read_text(encoding="utf-8"))["providers"]
    assert pi_models["csk_local"]["baseUrl"] == "http://127.0.0.1:48101/v1"
    assert all(pi_models[pid]["disabled"] is True for pid in PI_BUILTIN_PROVIDERS)
    pi_local.cleanup()
    assert not (pi_home / "models.json").exists()
    assert not (pi_state / "provider-pin").exists()

    # Offline mode MUST NOT spawn codex --help or opencode --version!
    def _forbid_spawn(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess must not be spawned in offline mode")

    monkeypatch.setattr(model_backend.subprocess, "run", _forbid_spawn)
    gw = _sample_gateway()
    off = GatewaySessionBinding.offline_symbolic(gw)
    off_codex = bind_model_backend("codex_cli", ["/usr/bin/codex"], {}, gateway_binding=off)
    assert off_codex.env[CSK_GATEWAY_CAP_ENV] == "<cap1>"
    off_oc = bind_model_backend("opencode", ["/usr/bin/opencode"], {}, project_dir=proj, gateway_binding=off)
    assert off_oc.metadata["opencode_version"] is None
    assert "<cap1>" in off_oc.env["OPENCODE_CONFIG_CONTENT"]


def test_n13_codex_remaps_all_profile_providers_even_when_unselected(tmp_path: Path) -> None:
    """Every seeded profile.providers['codex_cli'] entry MUST be overridden with :p1 + X-Csk-Cap."""
    gw = _sample_gateway(
        provider_prefixes={
            "anthropic": "/anthropic",
            "openai": "/openai",
            "openrouter": "/openrouter",
        }
    )
    cap1 = "a" * 64
    binding = _live_binding(gw, tmp_path, proxy_port=42201, proxy_cap=cap1)
    multi_providers = {
        "codex_cli": {
            "corp_oa": {
                "endpoint": "https://api.openai.com/v1",
                "env_name": "CORP_OA_KEY",
                "models": ["gpt-5.4"],
            },
            "corp_or": {
                "endpoint": "https://openrouter.ai/api/v1",
                "env_name": "CORP_OR_KEY",
                "models": ["openai/gpt-5.4"],
            },
        }
    }

    def _c_vals(argv: list[str]) -> list[str]:
        return [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "-c"]

    # Case 1: selected_mapped is None -> csk_gateway selected AND BOTH corp_oa & corp_or overridden.
    unselected = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {},
        gateway_binding=binding,
        profile_providers=multi_providers,
        codex_help_probe=lambda _exe: "",
    )
    c_unselected = _c_vals(unselected.argv)
    assert unselected.provider_id == "csk_gateway"
    assert 'model_provider="csk_gateway"' in c_unselected
    assert 'model_providers.csk_gateway.base_url="http://127.0.0.1:42201/openai"' in c_unselected
    for pid, expected_url, expected_key in (
        ("corp_oa", "http://127.0.0.1:42201/openai/v1", "CORP_OA_KEY"),
        ("corp_or", "http://127.0.0.1:42201/openrouter/api/v1", "CORP_OR_KEY"),
    ):
        assert f'model_providers.{pid}.name="ManagedGateway-{pid}"' in c_unselected
        assert f'model_providers.{pid}.base_url="{expected_url}"' in c_unselected
        assert f'model_providers.{pid}.wire_api="responses"' in c_unselected
        assert f"model_providers.{pid}.requires_openai_auth=false" in c_unselected
        assert f'model_providers.{pid}.env_key="{expected_key}"' in c_unselected
        assert f'model_providers.{pid}.env_http_headers={{"X-Csk-Cap"="CSK_GATEWAY_CAP"}}' in c_unselected

    # Case 2: selected_mapped == "corp_oa" -> corp_oa selected AND corp_or STILL overridden!
    selected = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "-c", 'model_provider="corp_oa"'],
        {},
        gateway_binding=binding,
        profile_providers=multi_providers,
        codex_help_probe=lambda _exe: "",
    )
    c_selected = _c_vals(selected.argv)
    assert selected.provider_id == "corp_oa"
    assert 'model_provider="corp_oa"' in c_selected
    assert 'model_providers.corp_oa.base_url="http://127.0.0.1:42201/openai/v1"' in c_selected
    assert 'model_providers.corp_or.base_url="http://127.0.0.1:42201/openrouter/api/v1"' in c_selected
    assert 'model_providers.corp_or.env_http_headers={"X-Csk-Cap"="CSK_GATEWAY_CAP"}' in c_selected


def test_opencode_xdg_isolation_passes_target_is_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows portability: isolate_opencode_xdg_data_home must pass target_is_directory explicitly."""
    real_xdg = tmp_path / "real-xdg"
    (real_xdg / "git").mkdir(parents=True)
    (real_xdg / "opencode").mkdir(parents=True)
    (real_xdg / "marker.txt").write_text("hi\n", encoding="utf-8")
    iso_xdg = tmp_path / "iso-xdg"

    calls: list[tuple[str, bool]] = []
    orig_symlink_to = Path.symlink_to

    def _spy_symlink_to(self: Path, target: Path | str, target_is_directory: bool = False) -> None:
        calls.append((self.name, target_is_directory))
        orig_symlink_to(self, target, target_is_directory=target_is_directory)

    monkeypatch.setattr(Path, "symlink_to", _spy_symlink_to)
    model_backend.isolate_opencode_xdg_data_home(iso_xdg, real_xdg_data_home=real_xdg)

    assert dict(calls) == {"git": True, "marker.txt": False}
    assert "opencode" not in dict(calls)
