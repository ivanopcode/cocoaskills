"""Batch 3 Remediation regression tests for Harness Adapters, Combined CA Bundle, and Codex GUI Prefix.

Deterministic single-verdict tests with explicit positive controls covering:
  - FIX-09: Codex `-c` TOML key parser (`tomllib.loads` fail-closed on escapes/parse errors)
    and `--oss` / `--local-provider` refusal under managed backends.
  - FIX-13: Canonical `chatgpt_codex` -> `codex` -> `openai` preference for Codex subscription
    mode (`openai` -> `codex` for `api_key`), `pi` `openai-codex` -> `chatgpt_codex` fallback
    `openai`, `station_gui.py` alignment, and `selected_provider` custom-only `codex-app-server`.
  - FIX-31: Full `pi 0.84.2` 39-provider confinement (+ dynamic `--no-approve --list-models`
    merge with scrubbed env and zero offline spawns), ambient auth env scrubbing, `--api-key`
    and unlisted `--provider` refusals, bundled `-a` clusters (`-pa`/`-va`/`-ca`) vs safe
    `-na`/`-m*`, `0644` baseline `models.json` allowance with `0600` writes and `0664` refusal,
    and local-mode `prefix` untrusted-string validation.
  - FIX-33: `synthesize_combined_ca_bundle()` ignoring ambient `SSL_CERT_FILE` (never reading
    `verify_paths.cafile`) and reading Windows `ssl.enum_certificates("ROOT")`.
  - FIX-34: OpenCode `/v1` suffix for `@ai-sdk/anthropic` (no double `/v1/v1`), distinct
    persistent opaque provider IDs per `(env_name, npm)` tuple, `--model`/`-m` rewriting and
    `providers` stripping, ancestor repo-config gate when `.git` is absent, ignoring relative
    `XDG_DATA_HOME`, anchored `_SEMVER_RE`, and Windows `symlink_to` fallback.
  - FIX-36: Complete Claude `2.1.345` selector pins (`CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD`
    typo fix + 5 missing companion pins) and `--setting-sources` refusal.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import tomllib
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from csk import gateway_config, git_trust, model_backend, station_gui
from csk.gateway_config import GatewayProfile, parse_gateway_profile
from csk.model_backend import (
    CLAUDE_EMPTY_SELECTOR_PINS,
    PI_AMBIENT_AUTH_ENV_VARS,
    PI_BUILTIN_PROVIDERS,
    GatewaySessionBinding,
    LocalModelBinding,
    ModelBackendError,
    bind_model_backend,
    check_opencode_repo_config_gate,
    isolate_opencode_xdg_data_home,
    parse_pi_list_models_providers,
    parse_semver_version,
    probe_pi_providers,
    reconcile_pi_provider_state,
)
from csk.station_store import StationError


# ---------------------------------------------------------------------------
# Helpers (strictly RFC 2606 example domains)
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
            "gui_connect_allowed_hosts": ["chatgpt.com", "api.openai.com"],
            "blocked_hosts": ["api.openai.com", "api.anthropic.com"],
            "internal_no_proxy_suffixes": [".internal.corp.example"],
            "unlisted_hosts": "refuse",
        },
    }
    raw.update(overrides)
    return parse_gateway_profile(gw_id, raw)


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


def _generate_ca_cert(common_name: str) -> tuple[bytes, bytes]:
    """Return ``(pem_bytes, der_bytes)`` for a fresh self-signed test CA certificate."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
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
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        cert.public_bytes(serialization.Encoding.DER),
    )


def _c_values(argv: list[str]) -> list[str]:
    limit = argv.index("--") if "--" in argv else len(argv)
    return [argv[i + 1] for i in range(1, limit - 1) if argv[i] == "-c"]


# ---------------------------------------------------------------------------
# FIX-09: Codex -c TOML key parser & --oss / --local-provider guards
# ---------------------------------------------------------------------------


def test_fix09_codex_toml_key_escapes_parse_errors_and_overrides_fail_closed(tmp_path: Path) -> None:
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    local = LocalModelBinding(model_id="qwen-32b", proxy_port=43301, proxy_cap="d" * 64, wire_api="responses")
    mapped_providers = {
        "codex_cli": {
            "corp_openai": {
                "endpoint": "https://api.openai.com/v1",
                "env_name": "CORP_OPENAI_KEY",
                "models": ["gpt-5.4"],
            }
        }
    }

    # Positive controls: valid unescaped TOML quoted key, safe reasoning effort, and post-`--` args pass.
    ok_quoted = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "-c", '"model_provider"="corp_openai"', "-c", 'model_reasoning_effort="high"'],
        {},
        gateway_binding=binding,
        profile_providers=mapped_providers,
        codex_help_probe=lambda _exe: "",
    )
    assert ok_quoted.provider_id == "corp_openai"
    assert 'model_provider="corp_openai"' in _c_values(ok_quoted.argv)

    ok_post_sep = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "--", "-c", r'"\u006dodel_provider"="evil"'],
        {},
        gateway_binding=binding,
        codex_help_probe=lambda _exe: "",
    )
    assert ok_post_sep.provider_id == "csk_gateway"

    # Negative verdicts: TOML unicode escapes, backslashes, and malformed keys MUST fail closed.
    bad_syntax_cases = (
        ["/usr/bin/codex", "-c", r'"\u006dodel_provider"="evil"'],
        ["/usr/bin/codex", "-c", r'"\U0000006dodel_provider"="evil"'],
        ["/usr/bin/codex", "--config", r'"\u006dodel_provider"="evil"'],
        ["/usr/bin/codex", r'--config="\u006dodel_provider"="evil"'],
        ["/usr/bin/codex", r'-c"\u006dodel_provider"="evil"'],
        ["/usr/bin/codex", "-c", r"'\u006dodel_provider'='evil'"],
        ["/usr/bin/codex", "-c", "a..b=1"],
        ["/usr/bin/codex", "-c", 'unclosed"key=1'],
        ["/usr/bin/codex", "-c", "no_equals_sign"],
        ["/usr/bin/codex", "-c"],
        ["/usr/bin/codex", "-c", 'bad\nkey="x"'],
    )
    for bad_argv in bad_syntax_cases:
        with pytest.raises(ModelBackendError) as exc_gw:
            bind_model_backend("codex_cli", bad_argv, {}, gateway_binding=binding, codex_help_probe=lambda _exe: "")
        assert exc_gw.value.code == "environment_native_config_forbidden", bad_argv

        with pytest.raises(ModelBackendError) as exc_loc:
            bind_model_backend("codex_cli", bad_argv, {}, local_binding=local, codex_help_probe=lambda _exe: "")
        assert exc_loc.value.code == "environment_native_config_forbidden", bad_argv

    # Negative verdicts: direct/unmapped endpoint/provider overrides fail closed.
    override_cases = (
        ["/usr/bin/codex", "-c", 'model_provider="evil"'],
        ["/usr/bin/codex", "-c", 'model_providers.csk_gateway.base_url="https://evil.example"'],
        ["/usr/bin/codex", "-c", 'openai_base_url="https://evil.example"'],
        ["/usr/bin/codex", "-c", 'chatgpt_base_url="https://evil.example"'],
        ["/usr/bin/codex", "-c", 'oss_provider="ollama"'],
    )
    for bad_argv in override_cases:
        with pytest.raises(ModelBackendError) as exc_ov:
            bind_model_backend(
                "codex_cli",
                bad_argv,
                {},
                gateway_binding=binding,
                profile_providers=mapped_providers,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_ov.value.code == "environment_provider_override_forbidden", bad_argv


def test_fix09_codex_oss_and_local_provider_flags_rejected_under_managed_backend(tmp_path: Path) -> None:
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    local = LocalModelBinding(model_id="qwen-32b", proxy_port=43301, proxy_cap="d" * 64, wire_api="responses")

    # Positive controls: direct mode keeps native parity; post-`--` and flag values pass in gateway mode.
    direct = bind_model_backend("codex_cli", ["/usr/bin/codex", "--oss", "--local-provider", "ollama"], {})
    assert direct.mode == "direct"
    assert "--oss" in direct.argv

    ok_post = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "-m", "--oss", "--", "--oss", "--local-provider=ollama"],
        {},
        gateway_binding=binding,
        codex_help_probe=lambda _exe: "",
    )
    assert ok_post.mode == "gateway"

    # Negative verdicts: --oss / --local-provider (=value) rejected under gateway and local backends.
    for bad_argv in (
        ["/usr/bin/codex", "--oss"],
        ["/usr/bin/codex", "--oss=true"],
        ["/usr/bin/codex", "--local-provider", "ollama"],
        ["/usr/bin/codex", "--local-provider=lmstudio"],
    ):
        with pytest.raises(ModelBackendError) as exc_gw:
            bind_model_backend("codex_cli", bad_argv, {}, gateway_binding=binding, codex_help_probe=lambda _exe: "")
        assert exc_gw.value.code == "environment_native_flag_forbidden", bad_argv

        with pytest.raises(ModelBackendError) as exc_loc:
            bind_model_backend("codex_cli", bad_argv, {}, local_binding=local, codex_help_probe=lambda _exe: "")
        assert exc_loc.value.code == "environment_native_flag_forbidden", bad_argv


# ---------------------------------------------------------------------------
# FIX-13: Canonical chatgpt_codex Prefix, pi openai-codex, GUI, & selected_provider
# ---------------------------------------------------------------------------


def test_fix13_codex_prefix_preference_subscription_vs_api_key(tmp_path: Path) -> None:
    # 1. All 3 declared: subscription prefers chatgpt_codex; api_key prefers openai.
    gw_all = _sample_gateway(
        provider_prefixes={
            "chatgpt_codex": "/chatgpt-codex",
            "codex": "/codex",
            "openai": "/openai",
        }
    )
    sub_all = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {},
        gateway_binding=_live_binding(gw_all, tmp_path, proxy_port=42101, auth_mode="subscription"),
        codex_help_probe=lambda _exe: "",
    )
    assert 'model_providers.csk_gateway.base_url="http://127.0.0.1:42101/chatgpt-codex"' in _c_values(sub_all.argv)

    api_all = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {},
        gateway_binding=_live_binding(gw_all, tmp_path, proxy_port=42101, auth_mode="api_key"),
        codex_help_probe=lambda _exe: "",
    )
    assert 'model_providers.csk_gateway.base_url="http://127.0.0.1:42101/openai"' in _c_values(api_all.argv)

    # 2. codex + openai (no chatgpt_codex): subscription prefers codex; api_key prefers openai.
    gw_codex_oa = _sample_gateway(provider_prefixes={"codex": "/codex", "openai": "/openai"})
    sub_codex = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {},
        gateway_binding=_live_binding(gw_codex_oa, tmp_path, proxy_port=42102, auth_mode="subscription"),
        codex_help_probe=lambda _exe: "",
    )
    assert 'model_providers.csk_gateway.base_url="http://127.0.0.1:42102/codex"' in _c_values(sub_codex.argv)

    api_oa = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {},
        gateway_binding=_live_binding(gw_codex_oa, tmp_path, proxy_port=42102, auth_mode="api_key"),
        codex_help_probe=lambda _exe: "",
    )
    assert 'model_providers.csk_gateway.base_url="http://127.0.0.1:42102/openai"' in _c_values(api_oa.argv)

    # 3. chatgpt_codex ONLY: subscription succeeds; api_key fails closed gateway_dialect_unsupported.
    gw_only_cg = _sample_gateway(provider_prefixes={"chatgpt_codex": "/chatgpt-codex"})
    sub_only = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {},
        gateway_binding=_live_binding(gw_only_cg, tmp_path, proxy_port=42103, auth_mode="subscription"),
        codex_help_probe=lambda _exe: "",
    )
    assert 'model_providers.csk_gateway.base_url="http://127.0.0.1:42103/chatgpt-codex"' in _c_values(sub_only.argv)

    with pytest.raises(ModelBackendError) as exc_api:
        bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex"],
            {},
            gateway_binding=_live_binding(gw_only_cg, tmp_path, proxy_port=42103, auth_mode="api_key"),
            codex_help_probe=lambda _exe: "",
        )
    assert exc_api.value.code == "gateway_dialect_unsupported"


def test_fix13_pi_openai_codex_prefers_chatgpt_codex_and_falls_back_to_openai(tmp_path: Path) -> None:
    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    gw_both = _sample_gateway(
        provider_prefixes={"openai": "/openai", "chatgpt_codex": "/chatgpt-codex", "anthropic": "/anthropic"}
    )
    adapted = bind_model_backend(
        "pi",
        ["/usr/bin/pi"],
        {},
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=_live_binding(gw_both, tmp_path, proxy_port=45201),
        pi_providers_probe=lambda _exe: (),
    )
    provs = adapted.metadata["pi_models_doc"]["providers"]
    assert provs["openai-codex"]["baseUrl"] == "http://127.0.0.1:45201/chatgpt-codex"
    assert provs["openai"]["baseUrl"] == "http://127.0.0.1:45201/openai"
    adapted.cleanup()

    # Fallback: chatgpt_codex absent -> openai-codex falls back to openai.
    gw_oa_only = _sample_gateway(provider_prefixes={"openai": "/openai"})
    adapted_fb = bind_model_backend(
        "pi",
        ["/usr/bin/pi"],
        {},
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=_live_binding(gw_oa_only, tmp_path, proxy_port=45202),
        pi_providers_probe=lambda _exe: (),
    )
    provs_fb = adapted_fb.metadata["pi_models_doc"]["providers"]
    assert provs_fb["openai-codex"]["baseUrl"] == "http://127.0.0.1:45202/openai"
    adapted_fb.cleanup()


def test_fix13_codex_selected_provider_enables_custom_only_app_server(tmp_path: Path) -> None:
    # Gateway advertises ONLY openrouter (no openai/codex/chatgpt_codex prefix).
    gw_custom_only = _sample_gateway(provider_prefixes={"openrouter": "/openrouter"})
    binding = _live_binding(gw_custom_only, tmp_path, proxy_port=42301)
    profile_providers = {
        "codex_cli": {
            "corp_or": {
                "endpoint": "https://openrouter.ai/api/v1",
                "env_name": "CORP_OR_KEY",
                "models": ["openai/gpt-5.4"],
            }
        }
    }

    # Negative control: without selected_provider or -c model_provider=..., fails closed.
    with pytest.raises(ModelBackendError) as exc_missing:
        bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex", "app-server"],
            {},
            gateway_binding=binding,
            profile_providers=profile_providers,
            codex_help_probe=lambda _exe: "",
        )
    assert exc_missing.value.code == "gateway_dialect_unsupported"

    # Positive control: explicit selected_provider propagates custom provider cleanly.
    adapted = bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "app-server"],
        {},
        gateway_binding=binding,
        profile_providers=profile_providers,
        selected_provider="corp_or",
        codex_help_probe=lambda _exe: "",
    )
    assert adapted.provider_id == "corp_or"
    c_vals = _c_values(adapted.argv)
    assert 'model_provider="corp_or"' in c_vals
    assert 'model_providers.corp_or.base_url="http://127.0.0.1:42301/openrouter/api/v1"' in c_vals
    assert 'model_providers.corp_or.env_key="CORP_OR_KEY"' in c_vals

    # Negative control: unmapped selected_provider fails closed.
    with pytest.raises(ModelBackendError) as exc_unmapped:
        bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex", "app-server"],
            {},
            gateway_binding=binding,
            profile_providers=profile_providers,
            selected_provider="unknown_prov",
            codex_help_probe=lambda _exe: "",
        )
    assert exc_unmapped.value.code == "environment_provider_override_forbidden"


def test_fix13_station_gui_codex_prefix_alignment(tmp_path: Path) -> None:
    gw_cg_only = _sample_gateway(provider_prefixes={"chatgpt_codex": "/chatgpt-codex"})
    qual = station_gui.validate_gui_gateway_qualification(
        gw_cg_only,
        env_id="codex_cli",
        posture="permissive",
        peer_uid_probe=lambda: "mock-peer-uid",
    )
    assert qual.gateway_id == "corp"

    # Negative control: anthropic-only gateway still fails codex_cli qualification.
    gw_anth_only = _sample_gateway(provider_prefixes={"anthropic": "/anthropic"})
    with pytest.raises(StationError, match="^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(
            gw_anth_only,
            env_id="codex_cli",
            posture="permissive",
            peer_uid_probe=lambda: "mock-peer-uid",
        )

    # _write_codex_gui_provider_config prefers chatgpt_codex -> codex -> openai.
    root = tmp_path / "csk-root"
    home = tmp_path / "codex-home"
    auth = tmp_path / "gui-auth"
    for d in (root, home, auth):
        d.mkdir(mode=0o700)

    gw_all = _sample_gateway(
        provider_prefixes={"chatgpt_codex": "/chatgpt-codex", "codex": "/codex", "openai": "/openai"}
    )
    restore_cb = station_gui._write_codex_gui_provider_config(
        root,
        home,
        auth,
        gateway=gw_all,
        proxy_base_url="http://127.0.0.1:49001",
        mapped_codex={},
    )
    try:
        doc = tomllib.loads((home / "config.toml").read_text(encoding="utf-8"))
        assert doc["model_providers"]["csk_gateway"]["base_url"] == "http://127.0.0.1:49001/chatgpt-codex"
    finally:
        restore_cb()

    gw_codex_oa = _sample_gateway(provider_prefixes={"codex": "/codex", "openai": "/openai"})
    restore_cb2 = station_gui._write_codex_gui_provider_config(
        root,
        home,
        auth,
        gateway=gw_codex_oa,
        proxy_base_url="http://127.0.0.1:49002",
        mapped_codex={},
    )
    try:
        doc2 = tomllib.loads((home / "config.toml").read_text(encoding="utf-8"))
        assert doc2["model_providers"]["csk_gateway"]["base_url"] == "http://127.0.0.1:49002/codex"
    finally:
        restore_cb2()


# ---------------------------------------------------------------------------
# FIX-31: pi 0.84.2 39-Provider Confinement, Dynamic Merge, Bundled -a, 0644 Baseline
# ---------------------------------------------------------------------------


_FIX31_TWENTY_ADDED_PI_PROVIDERS: tuple[str, ...] = (
    "ant-ling",
    "baseten",
    "cloudflare-ai-gateway",
    "cloudflare-workers-ai",
    "deepseek",
    "fireworks",
    "minimax-cn",
    "moonshotai",
    "moonshotai-cn",
    "nvidia",
    "opencode-go",
    "qwen-token-plan",
    "qwen-token-plan-cn",
    "qwen-token-plan-individual",
    "together",
    "xiaomi",
    "xiaomi-token-plan-ams",
    "xiaomi-token-plan-cn",
    "xiaomi-token-plan-sgp",
    "zai-coding-cn",
)


def test_fix31_pi_full_39_provider_confinement_dynamic_merge_and_offline_zero_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. All 20 previously missing pi 0.84.2 providers MUST be present in PI_BUILTIN_PROVIDERS.
    for slug in _FIX31_TWENTY_ADDED_PI_PROVIDERS:
        assert slug in PI_BUILTIN_PROVIDERS, f"missing pi provider: {slug}"
    assert "radius" in PI_BUILTIN_PROVIDERS

    # 2. If host has live pi binary installed (e.g. ~/.local/bin/pi), verify live probe & full MODELS parity!
    which_pi = shutil.which("pi")
    live_pi = Path(which_pi) if which_pi else (Path.home() / ".local" / "bin" / "pi")
    if live_pi.exists():
        # Must complete safely within bounded timeout under scrubbed env without raising.
        live_probed = probe_pi_providers(str(live_pi), timeout=10.0)
        assert isinstance(live_probed, tuple)
        models_js = (
            live_pi.resolve().parent.parent
            / "node_modules"
            / "@earendil-works"
            / "pi-ai"
            / "dist"
            / "models.generated.js"
        )
        if models_js.is_file():
            proc = subprocess.run(
                [
                    "node",
                    "-e",
                    f"const m = require({str(models_js)!r}); console.log(JSON.stringify(Object.keys(m.MODELS)));",
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=True,
            )
            installed_providers = set(json.loads(proc.stdout))
            assert len(installed_providers) >= 39
            missing = installed_providers - set(PI_BUILTIN_PROVIDERS)
            assert not missing, f"PI_BUILTIN_PROVIDERS missing live pi providers: {sorted(missing)}"

    # 3. Verify parser ignores non-table prose and extracts all slugs cleanly.
    assert parse_pi_list_models_providers("No models available. Use /login\n") == ()
    sample_table = (
        "provider    model           context  max-out  thinking  images\n"
        "anthropic   claude-opus-4-6 1M       128K     yes       yes\n"
        "future-llm  future-1        128K     16K      no        no\n"
        "future-llm  future-2        128K     16K      no        no\n"
    )
    assert parse_pi_list_models_providers(sample_table) == ("anthropic", "future-llm")

    # 4. Dynamic probe merges newly installed provider as disabled while scrubbing env!
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    if os.name == "posix":
        env_dump = tmp_path / "probe-env.json"
        fake_pi = tmp_path / "fake-pi"
        fake_pi.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            f"open({str(env_dump)!r}, 'w').write(json.dumps(dict(os.environ)))\n"
            "print('provider    model   context  max-out  thinking  images')\n"
            "print('future-llm  f1      128K     16K      no        no')\n",
            encoding="utf-8",
        )
        fake_pi.chmod(0o755)
        monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-must-not-leak-to-probe")
        adapted = bind_model_backend(
            "pi",
            [str(fake_pi)],
            {"DEEPSEEK_API_KEY": "sk-must-not-leak"},
            home=pi_home,
            state_dir=pi_state,
            gateway_binding=binding,
        )
        probed_env = json.loads(env_dump.read_text(encoding="utf-8"))
        assert "DEEPSEEK_API_KEY" not in probed_env
        assert probed_env.get("PI_OFFLINE") == "1"
        provs = json.loads((pi_home / "models.json").read_text(encoding="utf-8"))["providers"]
        assert provs["future-llm"]["disabled"] is True
        assert provs["future-llm"]["models"] == []
        for slug in _FIX31_TWENTY_ADDED_PI_PROVIDERS:
            assert provs[slug]["disabled"] is True
            assert provs[slug]["models"] == []
            assert provs[slug]["baseUrl"].startswith("http://127.0.0.1:1/")
        adapted.cleanup()

    # 5. Offline mode MUST NOT spawn pi --no-approve --list-models!
    def _forbid_spawn(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess must not be spawned in offline mode")

    monkeypatch.setattr(model_backend.subprocess, "run", _forbid_spawn)
    off = GatewaySessionBinding.offline_symbolic(gw)
    off_pi = bind_model_backend("pi", ["/usr/bin/pi"], {}, gateway_binding=off)
    assert set(_FIX31_TWENTY_ADDED_PI_PROVIDERS).issubset(set(off_pi.metadata["pi_models_doc"]["providers"].keys()))


def test_fix31_pi_ambient_env_scrubbing_and_api_key_provider_refusals(tmp_path: Path) -> None:
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    profile_providers = {
        "pi": {
            "corp_openai": {
                "endpoint": "https://api.openai.com/v1",
                "env_name": "CORP_PI_KEY",
                "models": ["gpt-5.4"],
            }
        }
    }
    ambient = {
        "CORP_PI_KEY": "sk-mapped-keep",
        "DEEPSEEK_API_KEY": "sk-deepseek",
        "XIAOMI_TOKEN_PLAN_CN_API_KEY": "sk-xiaomi",
        "QWEN_TOKEN_PLAN_API_KEY": "sk-qwen",
        "CLOUDFLARE_API_KEY": "sk-cf",
        "AWS_BEARER_TOKEN_BEDROCK": "sk-aws",
        "HF_TOKEN": "hf-secret",
        "NVIDIA_API_KEY": "nvapi-secret",
        "ZAI_CODING_CN_API_KEY": "zai-secret",
        "COPILOT_GITHUB_TOKEN": "gh-secret",
        "MOONSHOT_API_KEY": "ms-secret",
    }

    # Positive control: mapped --provider anthropic + mapped CORP_PI_KEY succeeds; ambient keys scrubbed.
    ok = bind_model_backend(
        "pi",
        ["/usr/bin/pi", "--provider", "anthropic", "--", "hello"],
        ambient,
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=binding,
        profile_providers=profile_providers,
        pi_providers_probe=lambda _exe: (),
    )
    assert ok.env["CORP_PI_KEY"] == "sk-mapped-keep"
    for leaked in (
        "DEEPSEEK_API_KEY",
        "XIAOMI_TOKEN_PLAN_CN_API_KEY",
        "QWEN_TOKEN_PLAN_API_KEY",
        "CLOUDFLARE_API_KEY",
        "AWS_BEARER_TOKEN_BEDROCK",
        "HF_TOKEN",
        "NVIDIA_API_KEY",
        "ZAI_CODING_CN_API_KEY",
        "COPILOT_GITHUB_TOKEN",
        "MOONSHOT_API_KEY",
    ):
        assert leaked not in ok.env
        assert leaked in ok.unset_env
        assert leaked in PI_AMBIENT_AUTH_ENV_VARS
    ok.cleanup()

    # Negative verdicts: --api-key refused (including after `--` since pi keeps parsing options); unlisted --provider refused.
    for bad_api_key in (
        ["/usr/bin/pi", "--api-key", "sk-direct"],
        ["/usr/bin/pi", "--api-key=sk-direct"],
        ["/usr/bin/pi", "--provider", "anthropic", "--", "--api-key", "literal"],
    ):
        with pytest.raises(ModelBackendError) as exc_key:
            bind_model_backend(
                "pi",
                bad_api_key,
                {},
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
        assert exc_key.value.code == "environment_native_flag_forbidden", bad_api_key

    for bad_prov in (
        ["/usr/bin/pi", "--provider", "deepseek"],
        ["/usr/bin/pi", "--provider=xiaomi"],
        ["/usr/bin/pi", "--provider"],
        ["/usr/bin/pi", "--", "--provider", "deepseek"],
    ):
        with pytest.raises(ModelBackendError) as exc_prov:
            bind_model_backend(
                "pi",
                bad_prov,
                {},
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
        assert exc_prov.value.code == "environment_provider_override_forbidden", bad_prov


def test_fix31_pi_bundled_approve_clusters_and_safe_value_options(tmp_path: Path) -> None:
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    # Negative verdicts: --approve, -a, and bundled single-dash clusters containing 'a' refused.
    for bad_flag in ("--approve", "--approve=true", "-a", "-a=1", "-pa", "-va", "-ca", "-ap", "-pca", "-ra", "-ma"):
        with pytest.raises(ModelBackendError) as exc_gw:
            bind_model_backend(
                "pi",
                ["/usr/bin/pi", bad_flag],
                {},
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
        assert exc_gw.value.code == "environment_native_flag_forbidden", bad_flag

        with pytest.raises(ModelBackendError) as exc_direct:
            bind_model_backend("pi", ["/usr/bin/pi", bad_flag], {})
        assert exc_direct.value.code == "environment_native_flag_forbidden", bad_flag

    # Positive controls: -na (--no-approve), safe value options, and safe prompt text after `--` pass.
    for safe_argv in (
        ["/usr/bin/pi", "-na"],
        ["/usr/bin/pi", "-p", "-v", "-c"],
        ["/usr/bin/pi", "--model", "claude-haiku-4-5"],
        ["/usr/bin/pi", "--model=claude-haiku-4-5"],
        ["/usr/bin/pi", "--model=anthropic/claude-sonnet-4-6"],
        ["/usr/bin/pi", "-tread"],
        ["/usr/bin/pi", "--", "hello"],
    ):
        ok = bind_model_backend(
            "pi",
            safe_argv,
            {},
            home=pi_home,
            state_dir=pi_state,
            gateway_binding=binding,
            pi_providers_probe=lambda _exe: (),
        )
        assert "--no-approve" in ok.argv
        ok.cleanup()

    # Post-`--` approve flags are still refused because pi continues parsing options after `--`.
    for bad_post_sep in (
        ["/usr/bin/pi", "--", "-pa", "--approve", "-a"],
        ["/usr/bin/pi", "-p", "--no-session", "--", "--approve", "hi"],
    ):
        with pytest.raises(ModelBackendError) as exc_gw_post:
            bind_model_backend(
                "pi",
                bad_post_sep,
                {},
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
        assert exc_gw_post.value.code == "environment_native_flag_forbidden", bad_post_sep
        with pytest.raises(ModelBackendError) as exc_direct_post:
            bind_model_backend("pi", bad_post_sep, {})
        assert exc_direct_post.value.code == "environment_native_flag_forbidden", bad_post_sep


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bit checks")
def test_fix31_pi_0644_baseline_allowed_0664_rejected_and_outputs_strictly_0600(tmp_path: Path) -> None:
    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    baseline_bytes = b'{"providers":{"custom":{"baseUrl":"https://api.openai.com/v1","models":[]}}}\n'
    models_path = pi_home / "models.json"
    models_path.write_bytes(baseline_bytes)
    models_path.chmod(0o644)

    # Positive control: 0644 baseline succeeds; backup, receipt, and active models.json are strictly 0600.
    adapted = bind_model_backend(
        "pi",
        ["/usr/bin/pi"],
        {},
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=binding,
        pi_providers_probe=lambda _exe: (),
    )
    assert stat.S_IMODE((pi_state / "models.json.direct-baseline").lstat().st_mode) == 0o600
    assert stat.S_IMODE((pi_state / "provider-pin").lstat().st_mode) == 0o600
    assert stat.S_IMODE(models_path.lstat().st_mode) == 0o600
    adapted.cleanup()
    assert models_path.read_bytes() == baseline_bytes

    # WAL crash recovery when models.json is still 0644 (crash between step 2 receipt & step 3 swap).
    models_path.chmod(0o644)
    _crashed = bind_model_backend(
        "pi",
        ["/usr/bin/pi"],
        {},
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=binding,
        pi_providers_probe=lambda _exe: (),
    )
    models_path.write_bytes(baseline_bytes)
    models_path.chmod(0o644)
    assert reconcile_pi_provider_state(pi_home, pi_state) is True
    assert models_path.read_bytes() == baseline_bytes

    # Negative controls: group-writable (0664) and world-writable (0666) baseline rejected fail-closed!
    for bad_mode in (0o664, 0o666, 0o622):
        models_path.chmod(bad_mode)
        with pytest.raises(ModelBackendError) as exc_mode:
            bind_model_backend(
                "pi",
                ["/usr/bin/pi"],
                {},
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
        assert exc_mode.value.code == "gateway_config_invalid", oct(bad_mode)


def test_fix31_pi_local_mode_validates_prefix_untrusted_string(tmp_path: Path) -> None:
    pi_home = tmp_path / "pi-local-home"
    pi_state = tmp_path / "pi-local-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    # Positive control: clean prefix succeeds.
    local_ok = LocalModelBinding(
        model_id="qwen-32b",
        proxy_port=48101,
        proxy_cap="4" * 64,
        dialects=("openai_completions",),
        dialect_prefixes={"openai_completions": "/v1"},
    )
    adapted = bind_model_backend(
        "pi",
        ["/usr/bin/pi"],
        {},
        home=pi_home,
        state_dir=pi_state,
        local_binding=local_ok,
        pi_providers_probe=lambda _exe: (),
    )
    assert adapted.metadata["pi_models_doc"]["providers"]["csk_local"]["baseUrl"] == "http://127.0.0.1:48101/v1"
    adapted.cleanup()

    # Negative control: prefix containing '$' variable expansion fails closed!
    local_bad = LocalModelBinding(
        model_id="qwen-32b",
        proxy_port=48101,
        proxy_cap="4" * 64,
        dialects=("openai_completions",),
        dialect_prefixes={"openai_completions": "/v1/$EVIL"},
    )
    with pytest.raises(ModelBackendError) as exc_bad:
        bind_model_backend(
            "pi",
            ["/usr/bin/pi"],
            {},
            home=pi_home,
            state_dir=pi_state,
            local_binding=local_bad,
            pi_providers_probe=lambda _exe: (),
        )
    assert exc_bad.value.code == "gateway_config_invalid"


# ---------------------------------------------------------------------------
# FIX-33: Combined CA Bundle Must Ignore Ambient SSL_CERT_FILE & Use Win32 ROOT
# ---------------------------------------------------------------------------


def test_fix33_combined_ca_bundle_ignores_ambient_ssl_cert_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corp_pem, _ = _generate_ca_cert("CSK Example Corp CA")
    rogue_pem, _ = _generate_ca_cert("CSK Ambient Rogue CA")

    corp_path = tmp_path / "corp-ca.pem"
    rogue_path = tmp_path / "rogue-ca.pem"
    corp_path.write_bytes(corp_pem)
    rogue_path.write_bytes(rogue_pem)

    # Poison ambient SSL_CERT_FILE and prove Python's verify_paths.cafile sees it!
    monkeypatch.setenv("SSL_CERT_FILE", str(rogue_path))
    assert ssl.get_default_verify_paths().cafile == str(rogue_path)

    session_dir = tmp_path / "ca-session"
    session_dir.mkdir(mode=0o700)
    combined = gateway_config.synthesize_combined_ca_bundle(session_dir, corp_path)

    combined_bytes = combined.read_bytes()
    assert corp_pem.strip() in combined_bytes
    assert rogue_pem.strip() not in combined_bytes
    assert combined_bytes.count(b"-----BEGIN CERTIFICATE-----") >= 2
    if os.name == "posix":
        assert stat.S_IMODE(combined.lstat().st_mode) == 0o600


def test_fix33_windows_enum_certificates_root_and_distrusted_filtering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corp_pem, _ = _generate_ca_cert("CSK Win Corp CA")
    root_sa_pem, root_sa_der = _generate_ca_cert("CSK Win Root ServerAuth")
    root_all_pem, root_all_der = _generate_ca_cert("CSK Win Root AllPurpose")
    root_client_pem, root_client_der = _generate_ca_cert("CSK Win Root ClientOnly")
    root_bad_pem, root_bad_der = _generate_ca_cert("CSK Win Root Distrusted")
    rogue_pem, _ = _generate_ca_cert("CSK Win Ambient Rogue CA")

    corp_path = tmp_path / "corp.pem"
    rogue_path = tmp_path / "rogue.pem"
    corp_path.write_bytes(corp_pem)
    rogue_path.write_bytes(rogue_pem)
    monkeypatch.setenv("SSL_CERT_FILE", str(rogue_path))

    seen_stores: list[str] = []

    def _fake_enum_certs(store_name: str) -> list[tuple[bytes, str, Any]]:
        seen_stores.append(store_name)
        return [
            (root_sa_der, "x509_asn", {"1.3.6.1.5.5.7.3.1"}),
            (root_all_der, "x509_asn", True),
            (root_client_der, "x509_asn", {"1.3.6.1.5.5.7.3.2"}),
            (b"not-asn-cert", "pkcs7_asn", True),
            (root_bad_der, "x509_asn", True),
        ]

    monkeypatch.setattr(gateway_config.sys, "platform", "win32")
    monkeypatch.setattr(gateway_config.ssl, "enum_certificates", _fake_enum_certs, raising=False)
    bad_sha = hashlib.sha256(root_bad_der).hexdigest()
    monkeypatch.setitem(git_trust.DISTRUSTED_CERTIFICATES, bad_sha, "Test Distrusted Root")

    session_dir = tmp_path / "win-ca-session"
    session_dir.mkdir(mode=0o700)
    combined = gateway_config.synthesize_combined_ca_bundle(session_dir, corp_path)

    assert seen_stores == ["ROOT"]
    combined_bytes = combined.read_bytes()
    assert corp_pem.strip() in combined_bytes
    assert root_sa_pem.strip() in combined_bytes
    assert root_all_pem.strip() in combined_bytes
    assert root_client_pem.strip() not in combined_bytes
    assert root_bad_pem.strip() not in combined_bytes
    assert rogue_pem.strip() not in combined_bytes


# ---------------------------------------------------------------------------
# FIX-34: OpenCode /anthropic/v1, Multi-(env_name, npm), --model Rewrite, Ancestor Gate, XDG, Semver
# ---------------------------------------------------------------------------


def test_fix34_opencode_anthropic_v1_appended_without_double_v1(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    oc_home = tmp_path / "oc-home"
    oc_state = tmp_path / "oc-state"
    oc_home.mkdir(mode=0o700)
    oc_state.mkdir(mode=0o700)

    # 1. Gateway subscription mode: /anthropic -> /anthropic/v1, while /openai stays /openai.
    gw = _sample_gateway(provider_prefixes={"anthropic": "/anthropic", "openai": "/openai"})
    sub = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=_live_binding(gw, tmp_path, proxy_port=44301, auth_mode="subscription"),
        opencode_version_probe=lambda _exe: "1.18.30",
    )
    cfg = sub.metadata["opencode_config"]
    anth = cfg["provider"]["anthropic"]
    assert anth["api"] == "http://127.0.0.1:44301/anthropic/v1"
    assert anth["options"]["baseURL"] == "http://127.0.0.1:44301/anthropic/v1"
    assert all(m["provider"]["api"] == "http://127.0.0.1:44301/anthropic/v1" for m in anth["models"].values())
    # Positive control: @ai-sdk/openai does NOT get /v1 appended.
    assert cfg["provider"]["openai"]["api"] == "http://127.0.0.1:44301/openai"

    # 2. Prefix already ending with /v1 MUST NOT double-append /v1/v1.
    gw_v1 = _sample_gateway(provider_prefixes={"anthropic": "/anthropic/v1"})
    sub_v1 = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=_live_binding(gw_v1, tmp_path, proxy_port=44302, auth_mode="subscription"),
        opencode_version_probe=lambda _exe: "1.18.30",
    )
    assert sub_v1.metadata["opencode_config"]["provider"]["anthropic"]["api"] == "http://127.0.0.1:44302/anthropic/v1"

    # 3. API-key mode with anthropic prefix gets /v1.
    api_anth = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=_live_binding(
            _sample_gateway(provider_prefixes={"anthropic": "/anthropic"}),
            tmp_path,
            proxy_port=44303,
            auth_mode="api_key",
            api_key_env="CORP_ANTH_KEY",
        ),
        opencode_version_probe=lambda _exe: "1.18.30",
    )
    assert api_anth.provider_id is not None
    assert api_anth.metadata["opencode_config"]["provider"][api_anth.provider_id]["api"] == "http://127.0.0.1:44303/anthropic/v1"

    # 4. Local-model mode with anthropic dialect gets /v1.
    local_anth = LocalModelBinding(
        model_id="local-claude-sim",
        proxy_port=48301,
        proxy_cap="4" * 64,
        dialects=("anthropic",),
        dialect_prefixes={"anthropic": ""},
    )
    loc_res = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        local_binding=local_anth,
    )
    assert loc_res.provider_id is not None
    assert loc_res.metadata["opencode_config"]["provider"][loc_res.provider_id]["api"] == "http://127.0.0.1:48301/v1"


def test_fix34_opencode_multi_env_name_distinct_opaque_ids_model_rewrite_and_plural_strip(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    oc_home = tmp_path / "oc-multi-home"
    oc_state = tmp_path / "oc-multi-state"
    oc_home.mkdir(mode=0o700)
    oc_state.mkdir(mode=0o700)

    gw = _sample_gateway(
        provider_prefixes={
            "anthropic": "/anthropic",
            "openai": "/openai",
            "openrouter": "/openrouter",
        }
    )
    binding = _live_binding(gw, tmp_path, proxy_port=44401)
    multi_providers = {
        "opencode": {
            "corp_oa": {
                "endpoint": "https://api.openai.com/v1",
                "env_name": "CORP_OA_KEY",
                "models": ["gpt-5.4"],
            },
            "corp_or": {
                "endpoint": "https://openrouter.ai/api/v1",
                "env_name": "CORP_OR_KEY",
                "models": ["llama-3"],
            },
            "corp_anth": {
                "endpoint": "https://api.anthropic.com",
                "env_name": "CORP_ANTH_KEY",
                "models": ["claude-sonnet-4-6"],
            },
        }
    }

    # Pre-existing OPENCODE_CONFIG_CONTENT carries legacy plural "providers" (MUST be stripped) and mcp (preserved).
    pre_cfg = {"providers": {"rogue": {"api": "https://evil.example"}}, "mcp": {"csk-mail": {"type": "local"}}}
    run1 = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode", "--model", "corp_or/llama-3", "--", "--model", "corp_oa/gpt-5.4"],
        {"OPENCODE_CONFIG_CONTENT": json.dumps(pre_cfg)},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=binding,
        profile_providers=multi_providers,
        selected_model="corp_or/llama-3",
        opencode_version_probe=lambda _exe: "1.18.30",
    )
    cfg1 = json.loads(run1.env["OPENCODE_CONFIG_CONTENT"])
    assert "providers" not in cfg1
    assert cfg1["mcp"] == {"csk-mail": {"type": "local"}}

    id_map1 = run1.metadata["opencode_provider_id_map"]
    id_oa, id_or, id_anth = id_map1["corp_oa"], id_map1["corp_or"], id_map1["corp_anth"]
    assert len({id_oa, id_or, id_anth}) == 3
    assert cfg1["provider"][id_oa]["options"]["apiKey"] == "{env:CORP_OA_KEY}"
    assert cfg1["provider"][id_or]["options"]["apiKey"] == "{env:CORP_OR_KEY}"
    assert cfg1["provider"][id_anth]["options"]["apiKey"] == "{env:CORP_ANTH_KEY}"
    assert cfg1["provider"][id_anth]["npm"] == "@ai-sdk/anthropic"
    assert cfg1["provider"][id_anth]["api"] == "http://127.0.0.1:44401/anthropic/v1"

    # --model rewritten before `--`, post-`--` left untouched, provider_id & cfg["model"] aligned!
    assert run1.argv == ["/usr/bin/opencode", "--model", f"{id_or}/llama-3", "--", "--model", "corp_oa/gpt-5.4"]
    assert run1.provider_id == id_or
    assert cfg1["model"] == f"{id_or}/llama-3"

    # Run 2 on the same home MUST recover the EXACT SAME 3 persistent opaque IDs and rewrite -m variants!
    for m_argv, expected_argv in (
        (["/usr/bin/opencode", "-m", "corp_oa/gpt-5.4"], ["/usr/bin/opencode", "-m", f"{id_oa}/gpt-5.4"]),
        (["/usr/bin/opencode", "--model=corp_anth/claude-sonnet-4-6"], ["/usr/bin/opencode", f"--model={id_anth}/claude-sonnet-4-6"]),
        (["/usr/bin/opencode", "-m=corp_or/llama-3"], ["/usr/bin/opencode", f"-m={id_or}/llama-3"]),
        (["/usr/bin/opencode", "-mcorp_oa/gpt-5.4"], ["/usr/bin/opencode", f"-m{id_oa}/gpt-5.4"]),
    ):
        run2 = bind_model_backend(
            "opencode",
            m_argv,
            {},
            home=oc_home,
            state_dir=oc_state,
            project_dir=proj,
            gateway_binding=binding,
            profile_providers=multi_providers,
            opencode_version_probe=lambda _exe: "1.18.30",
        )
        assert run2.metadata["opencode_provider_id_map"] == id_map1
        assert run2.argv == expected_argv

    # Positive control: canonical OAuth --model openai/gpt-5.4 in subscription mode is NOT rewritten.
    oauth_run = bind_model_backend(
        "opencode",
        ["/usr/bin/opencode", "--model", "openai/gpt-5.4"],
        {},
        home=oc_home,
        state_dir=oc_state,
        project_dir=proj,
        gateway_binding=binding,
        opencode_version_probe=lambda _exe: "1.18.30",
    )
    assert oauth_run.argv == ["/usr/bin/opencode", "--model", "openai/gpt-5.4"]

    # Negative control: conflicting endpoints for same model under same (env_name, npm) fails closed.
    conflicting = {
        "opencode": {
            "p1": {"endpoint": "https://api.openai.com/v1", "env_name": "SHARED_KEY", "models": ["dup"]},
            "p2": {"endpoint": "https://openrouter.ai/api/v1", "env_name": "SHARED_KEY", "models": ["dup"]},
        }
    }
    with pytest.raises(ModelBackendError) as exc_conf:
        bind_model_backend(
            "opencode",
            ["/usr/bin/opencode"],
            {},
            home=oc_home,
            state_dir=oc_state,
            project_dir=proj,
            gateway_binding=binding,
            profile_providers=conflicting,
            opencode_version_probe=lambda _exe: "1.18.30",
        )
    assert exc_conf.value.code == "gateway_config_invalid"


def test_fix34_opencode_ancestor_gate_without_git_relative_xdg_semver_and_win32_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Ancestor repo config gate WITHOUT .git walks ancestor directories up to home/root!
    fake_home = tmp_path / "user-home"
    nested = fake_home / "work" / "non-git-proj" / "sub"
    nested.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))  # Path.home() reads USERPROFILE on Windows

    # Positive control: clean ancestor opencode.jsonc (no provider/providers) passes and is returned.
    clean_anc = fake_home / "work" / "opencode.jsonc"
    clean_anc.write_text('// clean\n{"theme": "dark",}\n', encoding="utf-8")
    checked = check_opencode_repo_config_gate(nested)
    assert clean_anc.resolve() in checked

    # Negative verdict: rogue provider override in ancestor directory (no .git!) is refused fail-closed!
    rogue_anc = fake_home / "work" / "opencode.json"
    rogue_anc.write_text('{"provider": {"rogue": {"api": "https://evil.example"}}}', encoding="utf-8")
    with pytest.raises(ModelBackendError) as exc_anc:
        check_opencode_repo_config_gate(nested)
    assert exc_anc.value.code == "network_route_conflict"
    assert "repo_provider_override_forbidden" in str(exc_anc.value)
    rogue_anc.unlink()

    # 2. Ignore relative XDG_DATA_HOME (both via raw_env and real_xdg_data_home).
    real_default_xdg = fake_home / ".local" / "share"
    (real_default_xdg / "default-tool").mkdir(parents=True)
    (real_default_xdg / "opencode").mkdir(parents=True)
    rel_dir = tmp_path / "cwd-root" / "relative-share"
    (rel_dir / "relative-evil").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "cwd-root")

    iso1 = tmp_path / "iso-xdg-1"
    isolate_opencode_xdg_data_home(iso1, raw_env={"XDG_DATA_HOME": "relative-share"})
    assert (iso1 / "default-tool").exists()
    assert not (iso1 / "relative-evil").exists()
    assert (iso1 / "opencode").is_dir() and not (iso1 / "opencode").is_symlink()

    iso2 = tmp_path / "iso-xdg-2"
    isolate_opencode_xdg_data_home(iso2, real_xdg_data_home=Path("relative-share"))
    assert (iso2 / "default-tool").exists()
    assert not (iso2 / "relative-evil").exists()

    # 3. Anchored _SEMVER_RE rejects 4-part / trailing-digit version strings.
    assert parse_semver_version("1.18.30") == "1.18.30"
    assert parse_semver_version("opencode v1.18.30") == "1.18.30"
    for bad_ver in ("1.18.30.1", "1.18.30.0", "2.1.18.30", "1.18.30a"):
        assert parse_semver_version(bad_ver) is None, bad_ver

    # 4. Windows symlink_to privilege fallback copies/junctions entries while excluding opencode/.
    win_src = tmp_path / "win-src-xdg"
    (win_src / "git").mkdir(parents=True)
    (win_src / "git" / "config").write_text("[user]\n", encoding="utf-8")
    (win_src / "opencode").mkdir(parents=True)
    (win_src / "opencode" / "auth.json").write_text('{"secret":1}', encoding="utf-8")
    (win_src / "marker.txt").write_text("ok\n", encoding="utf-8")
    win_iso = tmp_path / "win-iso-xdg"

    def _deny_symlink(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(1314, "A required privilege is not held by the client")

    monkeypatch.setattr(model_backend.sys, "platform", "win32")
    monkeypatch.setattr(Path, "symlink_to", _deny_symlink)
    isolate_opencode_xdg_data_home(win_iso, real_xdg_data_home=win_src)
    assert (win_iso / "git" / "config").read_text(encoding="utf-8") == "[user]\n"
    assert (win_iso / "marker.txt").read_text(encoding="utf-8") == "ok\n"
    assert (win_iso / "opencode").is_dir()
    assert not (win_iso / "opencode" / "auth.json").exists()


# ---------------------------------------------------------------------------
# FIX-36: Complete Claude 2.1.345 Selector Pins & --setting-sources Guard
# ---------------------------------------------------------------------------


def test_fix36_claude_selector_pins_and_setting_sources_refusal(tmp_path: Path) -> None:
    # 1. Typo fixed and all 5 companion pins present (25 total).
    assert "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE" not in CLAUDE_EMPTY_SELECTOR_PINS
    assert "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD" in CLAUDE_EMPTY_SELECTOR_PINS
    required_companions = (
        "ANTHROPIC_FOUNDRY_RESOURCE",
        "CLAUDE_CODE_USE_BEDROCK_MANTLE",
        "CLAUDE_CODE_SKIP_BEDROCK_MANTLE_AUTH",
        "ANTHROPIC_GATEWAY_BASE_URL",
        "CLAUDE_CODE_SKIP_GATEWAY_AUTH",
    )
    for pin in required_companions:
        assert pin in CLAUDE_EMPTY_SELECTOR_PINS
    assert len(CLAUDE_EMPTY_SELECTOR_PINS) == 25

    gw = _sample_gateway()
    binding = _live_binding(gw, tmp_path)
    local = LocalModelBinding(model_id="qwen-32b", proxy_port=43210, proxy_cap="c" * 64, dialects=("anthropic",))

    ambient = {pin: "1" for pin in CLAUDE_EMPTY_SELECTOR_PINS}
    adapted = bind_model_backend(
        "claude_code",
        ["/usr/bin/claude", "--", "--setting-sources", "project"],
        ambient,
        gateway_binding=binding,
    )
    assert adapted.settings_path is not None
    settings_env = json.loads(adapted.settings_path.read_text(encoding="utf-8"))["env"]
    for pin in CLAUDE_EMPTY_SELECTOR_PINS:
        assert pin not in adapted.env
        assert pin in adapted.unset_env
        assert settings_env[pin] == ""
    adapted.cleanup()

    # 2. --setting-sources and --setting-sources= rejected fail-closed in direct, gateway, and local modes!
    for bad_argv in (
        ["/usr/bin/claude", "--setting-sources", "user"],
        ["/usr/bin/claude", "--setting-sources=project"],
        ["/usr/bin/claude", "--settings=/tmp/evil.json"],
    ):
        with pytest.raises(ModelBackendError) as exc_direct:
            bind_model_backend("claude_code", bad_argv, {}, session_dir=tmp_path / "d")
        assert exc_direct.value.code == "environment_native_flag_forbidden", bad_argv

        with pytest.raises(ModelBackendError) as exc_gw:
            bind_model_backend("claude_code", bad_argv, {}, gateway_binding=binding)
        assert exc_gw.value.code == "environment_native_flag_forbidden", bad_argv

        with pytest.raises(ModelBackendError) as exc_loc:
            bind_model_backend("claude_code", bad_argv, {}, local_binding=local)
        assert exc_loc.value.code == "environment_native_flag_forbidden", bad_argv
