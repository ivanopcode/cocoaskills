"""Regression tests for Batch 5 remediation: FIX-48, FIX-49, and FIX-50.

Covers:
- FIX-48: Full Rev 2.8 schema & wire parity (openai_chat dialect + openai_completions alias,
  LaunchPresetParams reasoning_format/min_memory_gb, CatalogModelEntry closed parse-time
  preset validation + curator-catalog/2 fields, integer seconds with zero floats in gateway/
  catalog/config JSON, top-level lockable network.internal_no_proxy_suffixes + route="proxy",
  manager-config-v10 preservation of git/builds/build_ssh/build_https/experimental,
  launch-defaults-v2 nullable model/effort, and Windows 0x0C deny-ACE fix).
- FIX-49: Closed CLI error taxonomy for GatewaySidecarError/ConnectRelayError/GatewayProxyError,
  gui_/host_/sidecar_ prefixes, station.handle() classification + legacy compat,
  local_model_holders_active -> exit 4 with holder PIDs, local_model_unavailable /
  gateway_upstream_unreachable / gateway_login_required -> exit 1, gateway_slot_unbound -> exit 3,
  is_non_interactive() stderr.isatty() enforcement, URL user:pass@ scrubbing on httpx.HTTPError,
  and secret-free dataclass repr() across session/binding/fetcher/lease types.
- FIX-50 + #169: csk --help epilog completeness + reserved project aliases, and Codex
  cross-surface crash-recovery hook in bind_model_backend().
"""
from __future__ import annotations

import argparse
import asyncio
import ctypes
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from csk import (
    agent_cli,
    agent_config,
    catalog,
    cli,
    config,
    exit_codes,
    gateway_auth,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
    launch_defaults,
    local_models,
    model_backend,
    model_engines,
    model_fetchers,
    model_hardware,
    station,
    station_gui,
)
from csk.station_store import StationError


class _FakeStream:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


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
        "health_probe": {
            "path": "/health",
            "field": "zone",
            "expected_zone": "restricted",
        },
        "connect_relay": {
            "broker_url": "https://connect-broker.corp.example",
            "zone_header": "X-Corp-Zone",
            "zone_value": "restricted",
            "require_zone_echo": True,
            "run_allowed_hosts": ["git.corp.example"],
            "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
        },
    }


# ---------------------------------------------------------------------------
# FIX-48: Schema & Wire Parity
# ---------------------------------------------------------------------------


def test_fix48_openai_chat_dialect_and_alias_parity(tmp_path: Path) -> None:
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf-bytes")
    exe = tmp_path / "llama-server"
    exe.write_bytes(b"#!/bin/sh\nexit 0\n")
    if os.name == "posix":
        exe.chmod(0o755)

    # Positive control: openai_chat accepted directly and via from_dict, keeping openai_completions alias.
    chat_prof = local_models.LocalModelProfile.from_dict(
        "chat-only",
        {
            "engine": "llama.cpp",
            "lifecycle": "managed_shared",
            "weights_path": str(weights),
            "executable": str(exe),
            "dialects": ["openai_chat"],
            "dialect_prefixes": {"openai_chat": "/v1/chat"},
        },
    )
    assert chat_prof.dialects == ("openai_chat",)
    assert chat_prof.dialect_prefixes["openai_chat"] == "/v1/chat"
    local_models.validate_harness_local_model_compatibility("opencode", chat_prof)
    local_models.validate_harness_local_model_compatibility("pi", chat_prof)

    # Alias openai_completions remains fully supported.
    comp_prof = local_models.LocalModelProfile.from_dict(
        "comp-only",
        {
            "engine": "llama.cpp",
            "lifecycle": "managed_shared",
            "weights_path": str(weights),
            "executable": str(exe),
            "dialects": ["openai_completions"],
        },
    )
    assert comp_prof.dialects == ("openai_completions",)
    local_models.validate_harness_local_model_compatibility("opencode", comp_prof)
    local_models.validate_harness_local_model_compatibility("pi", comp_prof)

    # Both opencode and pi adapters bind openai_chat cleanly.
    binding = model_backend.LocalModelBinding(
        model_id="chat-only",
        proxy_port=43210,
        proxy_cap="a" * 64,
        dialects=("openai_chat",),
        dialect_prefixes={"openai_chat": "/v1/chat"},
        offline=True,
    )
    oc = model_backend.bind_model_backend(
        "opencode",
        ["opencode", "run"],
        {},
        home=tmp_path / "oc-home",
        local_binding=binding,
        offline=True,
    )
    oc_cfg = json.loads(oc.env["OPENCODE_CONFIG_CONTENT"])
    prov_entry = next(iter(oc_cfg["provider"].values()))
    assert prov_entry["api"].endswith("/v1/chat")

    pi_adapted = model_backend.bind_model_backend(
        "pi",
        ["pi", "--prompt", "hi"],
        {},
        home=tmp_path / "pi-home",
        state_dir=tmp_path / "pi-state",
        local_binding=binding,
        offline=True,
    )
    assert pi_adapted.mode == "local"

    # CLI parser accepts --dialect openai_chat.
    parser = cli.build_parser()
    ns = parser.parse_args(
        [
            "local-model",
            "add",
            "chat-cli",
            "--engine",
            "llama.cpp",
            "--weights",
            str(weights),
            "--executable",
            str(exe),
            "--dialect",
            "openai_chat",
        ]
    )
    assert ns.dialects == ["openai_chat"]

    # Negative controls: codex_cli still refuses openai_chat-only; unknown dialect fails closed.
    with pytest.raises(model_backend.ModelBackendError) as exc_codex:
        local_models.validate_harness_local_model_compatibility("codex_cli", chat_prof)
    assert exc_codex.value.code == "local_model_dialect_unsupported"

    with pytest.raises(local_models.LocalModelError) as exc_bad:
        local_models.LocalModelProfile.from_dict(
            "bad-dialect",
            {
                "engine": "llama.cpp",
                "lifecycle": "managed_shared",
                "weights_path": str(weights),
                "executable": str(exe),
                "dialects": ["unknown_wire_dialect"],
            },
        )
    assert exc_bad.value.code == "local_model_config_invalid"


def test_fix48_launch_preset_reasoning_format_and_min_memory_gb(tmp_path: Path) -> None:
    # Positive control: reasoning_format + min_memory_gb accepted, serialized, and compiled cleanly.
    preset = model_engines.parse_launch_preset(
        {
            "ctx_size": 8192,
            "reasoning_format": "deepseek",
            "min_memory_gb": 16,
        }
    )
    assert preset.reasoning_format == "deepseek"
    assert preset.min_memory_gb == 16
    assert preset.to_dict() == {
        "ctx_size": 8192,
        "min_memory_gb": 16,
        "reasoning_format": "deepseek",
    }

    weights = tmp_path / "w.gguf"
    weights.write_bytes(b"weights")
    exe = tmp_path / "llama-server"
    exe.write_bytes(b"#!/bin/sh\nexit 0\n")
    if os.name == "posix":
        exe.chmod(0o755)
    key_file = tmp_path / "api.key"
    key_file.write_text("k" * 32, encoding="utf-8")
    if os.name == "posix":
        key_file.chmod(0o600)

    compiled = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=exe,
        weights_path=weights,
        served_model_id="demo-model",
        preset=preset,
        csk_home=tmp_path / "home",
        instance_id="demo-1",
        api_key_file=key_file,
        posture="permissive",
    )
    idx = compiled.argv.index("--reasoning-format")
    assert compiled.argv[idx + 1] == "deepseek"
    assert all("min-memory" not in tok and "min_memory" not in tok for tok in compiled.argv)

    # Negative controls: malformed reasoning_format or non-int/out-of-range min_memory_gb fail closed.
    for bad_payload in (
        {"reasoning_format": "--inject"},
        {"reasoning_format": "bad value"},
        {"reasoning_format": ""},
        {"reasoning_format": 42},
        {"min_memory_gb": 0},
        {"min_memory_gb": -4},
        {"min_memory_gb": True},
        {"min_memory_gb": 16.5},
    ):
        with pytest.raises(model_engines.ModelEngineError) as exc_info:
            model_engines.parse_launch_preset(bad_payload)
        assert exc_info.value.code == "local_model_preset_invalid", bad_payload


def test_fix48_catalog_launch_presets_closed_validation_and_v2_fields() -> None:
    # Positive control: curator-catalog/2 manifest with v2 fields and valid closed launch_presets.
    v2_doc: dict[str, Any] = {
        "schema": "curator-catalog/2",
        "id": "corp-v2",
        "description": "Curator v2 catalog",
        "profiles": {
            "eng": {
                "git": "https://git.corp.example/ai/profile-eng.git",
                "tag": "v2.0.0",
                "recommended_launch_params": {
                    "model": "claude-sonnet-4-5",
                    "effort": "high",
                },
            }
        },
        "models": {
            "qwen-32b": {
                "family": "qwen2.5",
                "engines": ["llama.cpp"],
                "dialects": ["openai_responses", "openai_chat", "anthropic"],
                "dialect_prefixes": {"openai_chat": "/v1"},
                "variants": [
                    {"quantization": "q4_k_m", "rel_path": "qwen-q4.gguf"},
                ],
                "quants": {
                    "q4_k_m": {"min_memory_gb": 24},
                },
                "launch_presets": {
                    "reasoning": {
                        "ctx_size": 16384,
                        "reasoning_format": "deepseek",
                        "min_memory_gb": 24,
                        "flash_attn": "on",
                    }
                },
                "recommended_launch_params": {
                    "preset": "reasoning",
                },
            }
        },
        "gateway_templates": {
            "corp-gw": _sample_gateway_dict(),
        },
    }
    manifest = catalog.parse_catalog_manifest(v2_doc, catalog_name="corp-v2")
    assert manifest.schema == "curator-catalog/2"
    assert manifest.schema_version == 2
    assert manifest.profiles["eng"].recommended_launch_params == {
        "model": "claude-sonnet-4-5",
        "effort": "high",
    }
    model = manifest.models["qwen-32b"]
    assert model.dialects == ("openai_responses", "openai_chat", "anthropic")
    assert model.dialect_prefixes == {"openai_chat": "/v1"}
    assert model.variants == ({"quantization": "q4_k_m", "rel_path": "qwen-q4.gguf"},)
    assert model.quants == {"q4_k_m": {"min_memory_gb": 24}}
    assert model.launch_presets["reasoning"]["reasoning_format"] == "deepseek"
    assert model.launch_presets["reasoning"]["min_memory_gb"] == 24
    assert manifest.to_dict()["schema"] == "curator-catalog/2"

    # Negative controls: unknown/invalid preset fields are refused at catalog parse time!
    for bad_preset in (
        {"unknown_arbitrary_key": 123},
        {"ctx_size": "not-an-int"},
        {"reasoning_format": "--evil"},
        {"min_memory_gb": 0},
        {"flash_attn": "bogus"},
    ):
        bad_doc = json.loads(json.dumps(v2_doc))
        bad_doc["models"]["qwen-32b"]["launch_presets"]["bad"] = bad_preset
        with pytest.raises(catalog.CatalogError) as exc_p:
            catalog.parse_catalog_manifest(bad_doc, catalog_name="corp-v2")
        assert exc_p.value.code == "catalog_manifest_invalid", bad_preset

    # Negative control: mismatched schema / schema_version fails closed.
    bad_ver = json.loads(json.dumps(v2_doc))
    bad_ver["schema_version"] = 1
    with pytest.raises(catalog.CatalogError) as exc_v:
        catalog.parse_catalog_manifest(bad_ver, catalog_name="corp-v2")
    assert exc_v.value.code == "catalog_manifest_invalid"

    # Negative control: privilege-escalating key in recommended_launch_params fails closed.
    bad_rec = json.loads(json.dumps(v2_doc))
    bad_rec["profiles"]["eng"]["recommended_launch_params"] = {"allow_destructive_bypass": True}
    with pytest.raises(catalog.CatalogError) as exc_r:
        catalog.parse_catalog_manifest(bad_rec, catalog_name="corp-v2")
    assert exc_r.value.code == "catalog_manifest_invalid"


def _assert_no_floats(obj: Any, path: str = "$") -> None:
    """Recursively assert that zero Python float values appear anywhere in a serialized payload."""
    assert not isinstance(obj, float), f"unexpected float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert not isinstance(k, float), f"unexpected float key at {path}: {k!r}"
            _assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_floats(item, f"{path}[{idx}]")


def test_fix48_integer_seconds_zero_floats_in_gateway_catalog_config_json(tmp_path: Path) -> None:
    # Positive control: gateway, catalog, config, hardware, keychain, and sidecar JSON emit ZERO floats!
    gw_raw = _sample_gateway_dict()
    gw_raw["stream_idle_timeout_seconds"] = 180
    gw = gateway_config.parse_gateway_profile("corp", gw_raw)
    assert type(gw.stream_idle_timeout_seconds) is int
    assert gw.health_probe is not None and type(gw.health_probe.timeout_seconds) is int
    gw_dict = gw.to_dict()
    assert type(gw_dict["stream_idle_timeout_seconds"]) is int
    assert type(gw_dict["health_probe"]["timeout_seconds"]) is int
    _assert_no_floats(gw_dict, "gateway.to_dict")
    _assert_no_floats(json.loads(json.dumps(gw_dict)), "gateway.json")

    tpl = catalog.validate_gateway_template("corp", gw_raw, catalog_name="corp")
    assert type(tpl.raw_canonical["health_probe"]["timeout_seconds"]) is int
    _assert_no_floats(tpl.to_dict(), "catalog_template.to_dict")
    _assert_no_floats(json.loads(json.dumps(tpl.to_dict())), "catalog_template.json")
    manifest = catalog.parse_catalog_manifest(
        {
            "schema": "curator-catalog/2",
            "id": "corp",
            "gateway_templates": {"corp": gw_raw},
        },
        catalog_name="corp",
    )
    _assert_no_floats(manifest.to_dict(), "catalog_manifest.to_dict")
    _assert_no_floats(json.loads(json.dumps(manifest.to_dict())), "catalog_manifest.json")

    cfg_doc = {
        "schema_version": 10,
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
        "network": {
            "route": "gateway",
            "gateway": "corp",
            "gateways": {"corp": gw_dict},
        },
    }
    parsed_cfg = config.parse_config(cfg_doc, tmp_path / "config.json")
    ser = config.validate_config(parsed_cfg)
    _assert_no_floats(ser, "config.validate_config")
    _assert_no_floats(json.loads(json.dumps(ser)), "config.json")

    # Hardware serialized payloads (GpuDevice, HardwareProfile, ModelVariantRecommendation).
    gpu = model_hardware.GpuDevice(
        name="RTX-Demo",
        vendor="nvidia",
        vram_bytes=24 * 1024**3,
        vram_free_bytes=20 * 1024**3,
        unified_memory=False,
    )
    hw = model_hardware.HardwareProfile(
        platform="linux",
        arch="x86_64",
        cpu_cores_logical=16,
        cpu_cores_physical=8,
        total_ram_bytes=64 * 1024**3,
        available_ram_bytes=48 * 1024**3,
        gpus=(gpu,),
        total_vram_bytes=24 * 1024**3,
        available_vram_bytes=20 * 1024**3,
        probe_sources=("proc_meminfo",),
    )
    rec = model_hardware.ModelVariantRecommendation(
        model_id="qwen-32b",
        catalog="corp",
        quantization="q4_k_m",
        preset="default",
        engine="llama.cpp",
        fit="fits",
        estimated_memory_bytes=18 * 1024**3,
        available_memory_bytes=20 * 1024**3,
        memory_ratio=0.9,
        context_length=8192,
        weights_bytes=16 * 1024**3,
        kv_cache_bytes=1 * 1024**3,
        runtime_overhead_bytes=1 * 1024**3,
        offload_strategy="gpu_full",
        reason="fits in VRAM",
    )
    for label, payload in (
        ("hardware.gpu", gpu.to_dict()),
        ("hardware.profile", hw.to_dict()),
        ("hardware.recommendation", rec.to_dict()),
    ):
        _assert_no_floats(payload, label)
        _assert_no_floats(json.loads(json.dumps(payload)), f"{label}.json")

    # Keychain serialized payloads (GatewayEpochState + GatewaySessionSecret).
    epoch_state = gateway_keychain.GatewayEpochState(
        gateway_id="corp",
        slot_key="a" * 64,
        epoch=3,
        login_generation=2,
        revoked=False,
        updated_at="2026-12-12T00:00:00Z",
        logged_in_at="2026-12-12T00:00:00Z",
        expires_at=1797033600,
        storage_tier="os_keychain",
    )
    secret_rec = gateway_keychain.GatewaySessionSecret(
        slot_key="a" * 64,
        gateway_id="corp",
        epoch=3,
        login_generation=2,
        access_token="tok-access-zero-float",
        refresh_token="tok-refresh-zero-float",
        token_type="Bearer",
        expires_at=1797033600,
        issued_at=1797030000,
        subject="alice@corp.example",
        issuer="https://idp.corp.example/oauth2/default",
    )
    _assert_no_floats(epoch_state.to_dict(), "keychain.epoch_state")
    _assert_no_floats(json.loads(json.dumps(epoch_state.to_dict())), "keychain.epoch_state.json")
    _assert_no_floats(json.loads(secret_rec.to_payload_bytes().decode("utf-8")), "keychain.secret_payload")

    # Sidecar serialized payloads (serialize_proxy_config + serialize_connect_config).
    proxy_ser = gateway_sidecar.serialize_proxy_config(
        gateway_proxy.ReverseProxyConfig(
            upstream_base_url="https://gateway.corp.example",
            provider_prefixes=("/v1/anthropic",),
            connect_timeout=15.0,
            write_timeout=60.0,
            pool_timeout=15.0,
            stream_idle_timeout=180.0,
            epoch_poll_interval=0.25,
        )
    )
    connect_ser = gateway_sidecar.serialize_connect_config(
        gateway_connect.ConnectRelayConfig(
            broker=gateway_connect.ConnectBrokerConfig(
                broker_url="https://connect-broker.corp.example",
                zone_header="X-Corp-Zone",
                expected_zone="restricted",
                require_zone_echo=True,
            ),
            blocked_hosts=("api.openai.com",),
            run_allowed_hosts=("git.corp.example",),
            client_hello_timeout=10.0,
            header_timeout=15.0,
            dial_timeout=15.0,
            epoch_poll_interval=0.25,
        )
    )
    for label, payload in (
        ("sidecar.proxy_cfg", proxy_ser),
        ("sidecar.connect_cfg", connect_ser),
    ):
        _assert_no_floats(payload, label)
        _assert_no_floats(json.loads(json.dumps(payload)), f"{label}.json")

    # Negative controls: fractional floats and booleans refused for seconds fields.
    for bad_hp_timeout in (10.5, True, 0):
        bad_gw = _sample_gateway_dict()
        bad_gw["health_probe"]["timeout_seconds"] = bad_hp_timeout
        with pytest.raises(gateway_config.GatewayConfigError) as exc_hp:
            gateway_config.parse_gateway_profile("corp", bad_gw)
        assert exc_hp.value.code == "gateway_config_invalid"

    for bad_idle in (300.5, False, 1):
        bad_gw = _sample_gateway_dict()
        bad_gw["stream_idle_timeout_seconds"] = bad_idle
        with pytest.raises(gateway_config.GatewayConfigError) as exc_idle:
            gateway_config.parse_gateway_profile("corp", bad_gw)
        assert exc_idle.value.code == "gateway_config_invalid"


def test_fix48_schema_v10_internal_no_proxy_proxy_route_and_legacy_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Positive control: manager-config-v10 preserves git, builds, build_ssh, build_https, experimental,
    # plus top-level network.internal_no_proxy_suffixes and network.route="proxy".
    full_v10: dict[str, Any] = {
        "schema_version": 10,
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
        "git": {"https_ca_bundle": "/etc/ssl/certs/corp-ca.pem"},
        "builds": {"go_future_families": "refuse"},
        "build_ssh": {
            "git.corp.example": {"identity": "~/.ssh/id_ed25519"},
        },
        "build_https": {
            "git.corp.example/team": {"token": "keyring", "username": "oauth2"},
        },
        "experimental": {"skillfile_sources": True},
        "network": {
            "route": "proxy",
            "gateway": "corp",
            "internal_no_proxy_suffixes": [".internal.corp.example"],
            "gateways": {
                "corp": _sample_gateway_dict(),
            },
        },
    }
    agent_config.validate_wire("manager-config-v10", full_v10)
    cfg = config.parse_config(full_v10, tmp_path / "config.json")
    assert cfg.network.route == "proxy"
    assert cfg.network.internal_no_proxy_suffixes == (".internal.corp.example",)
    serialized = config.validate_config(cfg)
    agent_config.validate_wire("manager-config-v10", serialized)
    assert serialized["network"]["route"] == "proxy"
    assert serialized["network"]["internal_no_proxy_suffixes"] == [".internal.corp.example"]

    # resolve_network_route treats route="proxy" as active gateway/proxy routing and propagates NO_PROXY suffixes.
    resolved = gateway_config.resolve_network_route(cfg, system_locks=set())
    assert resolved.route == "gateway"
    assert resolved.gateway_id == "corp"
    assert ".internal.corp.example" in resolved.internal_no_proxy_suffixes
    assert resolved.gateway is not None

    # Runtime NO_PROXY wiring: resolved top-level internal_no_proxy_suffixes reaches CLI adapters AND GUI proxy flags.
    gw_binding = model_backend.GatewaySessionBinding(
        gateway=resolved.gateway,
        proxy_port=41001,
        proxy_cap="a" * 64,
        connect_port=41002,
        connect_cap="b" * 64,
        internal_no_proxy_suffixes=resolved.internal_no_proxy_suffixes,
    )
    adapted_cli = model_backend.bind_model_backend(
        "claude_code",
        ["/usr/bin/claude"],
        {},
        gateway_binding=gw_binding,
        offline=True,
    )
    assert ".internal.corp.example" in adapted_cli.env["NO_PROXY"].split(",")
    assert ".internal.corp.example" in adapted_cli.env["no_proxy"].split(",")
    gui_env = station_gui._build_gui_peer_uid_proxy_env(
        41002,
        internal_no_proxy_suffixes=resolved.internal_no_proxy_suffixes,
    )
    assert ".internal.corp.example" in gui_env["NO_PROXY"].split(",")
    chromium_args = station_gui.build_chromium_proxy_args(
        41002,
        internal_no_proxy_suffixes=resolved.internal_no_proxy_suffixes,
    )
    assert any(".internal.corp.example" in a for a in chromium_args)

    # System Policy locking network.route="proxy" and network.internal_no_proxy_suffixes enforces fail-closed locks.
    sys_doc = {
        "schema_version": 3,
        "locked": ["network.route", "network.internal_no_proxy_suffixes"],
        "network": {
            "route": "proxy",
            "gateway": "corp",
            "internal_no_proxy_suffixes": [".corp.example"],
            "gateways": {"corp": _sample_gateway_dict()},
        },
    }
    agent_config.validate_wire("system-config-v3", sys_doc)
    merged_narrow = agent_config.merge_system(
        sys_doc,
        {
            "schema_version": 10,
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            "network": {
                "route": "proxy",
                "internal_no_proxy_suffixes": [".sub.corp.example"],
            },
        },
        tmp_path / "sys.json",
        quiet=True,
    )
    assert merged_narrow["network"]["internal_no_proxy_suffixes"] == [".sub.corp.example"]

    # Negative controls: widening locked internal_no_proxy_suffixes or overriding locked route="proxy" with direct fails closed.
    with pytest.raises(config.ConfigError, match="policy_widening_forbidden"):
        agent_config.merge_system(
            sys_doc,
            {
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {"internal_no_proxy_suffixes": [".evil.example"]},
            },
            tmp_path / "sys.json",
            quiet=True,
        )

    with pytest.raises(gateway_config.GatewayConfigError) as exc_direct:
        gateway_config.resolve_network_route(cfg, system_locks={"network.route"}, cli_route="direct")
    assert exc_direct.value.code == "policy_widening_forbidden"

    # Negative control: route="proxy" with no gateway configured fails closed.
    no_gw_cfg = config.parse_config(
        {
            "schema_version": 10,
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            "network": {"route": "proxy"},
        },
        tmp_path / "config-nogw.json",
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_nogw:
        gateway_config.resolve_network_route(no_gw_cfg, system_locks=set())
    assert exc_nogw.value.code == "network_route_conflict"

    # Negative control: top-level internal_no_proxy_suffixes overlapping blocked_hosts fails closed
    # BOTH when unlocked AND when sys_gw_locked=True (including bare-domain suffix equivalence!).
    for bad_suffix in ("api.openai.com", "openai.com"):
        overlap_doc = json.loads(json.dumps(full_v10))
        overlap_doc["network"]["internal_no_proxy_suffixes"] = [bad_suffix]
        overlap_cfg = config.parse_config(overlap_doc, tmp_path / "config-overlap.json")
        for locks in (set(), {"network.gateway"}):
            with pytest.raises(gateway_config.GatewayConfigError) as exc_ov:
                gateway_config.resolve_network_route(overlap_cfg, system_locks=locks)
            assert exc_ov.value.code == "gateway_config_invalid", (bad_suffix, locks)


def test_fix48_config_cli_internal_no_proxy_suffixes_and_proxy_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    sys_path = tmp_path / "absent-sys.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    # Positive control: set via JSON array, read via get/effective, update via CSV, set route=proxy, unset cleanly.
    assert cli.main(["config", "set", "network.internal_no_proxy_suffixes", '[".internal.corp.example"]']) == 0
    capsys.readouterr()
    assert cli.main(["config", "get", "network.internal_no_proxy_suffixes", "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got["value"] == [".internal.corp.example"]

    assert cli.main(["config", "set", "network.internal_no_proxy_suffixes", ".internal.corp.example,.lab.corp.example"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "set", "network.route", "proxy"]) == 0
    capsys.readouterr()

    assert cli.main(["config", "effective", "--json"]) == 0
    eff = json.loads(capsys.readouterr().out)
    assert eff["values"]["network"]["internal_no_proxy_suffixes"] == [".internal.corp.example", ".lab.corp.example"]
    assert eff["values"]["network"]["route"] == "proxy"
    assert eff["sources"]["network.internal_no_proxy_suffixes"] == "user"

    assert cli.main(["config", "unset", "network.internal_no_proxy_suffixes"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "get", "network.internal_no_proxy_suffixes", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["value"] == []

    # Negative control: locked network.internal_no_proxy_suffixes refuses CLI config set with policy_widening_forbidden.
    sys_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.internal_no_proxy_suffixes"],
                "network": {"internal_no_proxy_suffixes": [".corp.example"]},
            }
        ),
        encoding="utf-8",
    )
    rc_locked = cli.main(["config", "set", "network.internal_no_proxy_suffixes", '[".evil.example"]'])
    err_locked = capsys.readouterr().err
    assert rc_locked == exit_codes.EXIT_POLICY == 3, (rc_locked, err_locked)
    assert "policy_widening_forbidden" in err_locked


def test_fix48_launch_defaults_v2_nullable_model_and_effort(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    doc = {
        "schema_version": 2,
        "defaults": {
            "claude_code": {
                "model": None,
                "effort": None,
                "permissions": "prompt",
            },
            "codex_cli": {
                "model": "gpt-5",
                "effort": "high",
            },
        },
        "profiles": {},
        "projects": {},
    }
    # Positive control: both JSON schema and Python loader accept null model & effort.
    agent_config.validate_wire("launch-defaults-v2", doc)
    ld_path = home / launch_defaults.LAUNCH_DEFAULTS_FILENAME
    ld_path.write_text(json.dumps(doc), encoding="utf-8")
    store = launch_defaults.load_launch_defaults(home)
    assert store.defaults["claude_code"].model is None
    assert store.defaults["claude_code"].effort is None
    assert store.defaults["codex_cli"].model == "gpt-5"
    assert store.defaults["codex_cli"].effort == "high"

    # Negative controls: empty string or bad characters still refused by both schema and loader.
    for bad_field, bad_val in (("model", ""), ("effort", "bad value")):
        bad_doc = json.loads(json.dumps(doc))
        bad_doc["defaults"]["claude_code"][bad_field] = bad_val
        with pytest.raises(config.ConfigError):
            agent_config.validate_wire("launch-defaults-v2", bad_doc)
        ld_path.write_text(json.dumps(bad_doc), encoding="utf-8")
        with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_ld:
            launch_defaults.load_launch_defaults(home)
        assert exc_ld.value.code == "defaults_config_invalid"


def test_fix48_windows_deny_ace_type_0x0c_vs_0x0d(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify _windows_owner_and_writers treats 0x0C (ACCESS_DENIED_CALLBACK_OBJECT) as deny and rejects 0x0D."""

    class _FakeACL(ctypes.Structure):
        _fields_ = [
            ("AclRevision", ctypes.c_ubyte),
            ("Sbz1", ctypes.c_ubyte),
            ("AclSize", ctypes.c_ushort),
            ("AceCount", ctypes.c_ushort),
            ("Sbz2", ctypes.c_ushort),
        ]

    class _FakeACE(ctypes.Structure):
        _fields_ = [
            ("AceType", ctypes.c_ubyte),
            ("AceFlags", ctypes.c_ubyte),
            ("AceSize", ctypes.c_ushort),
            ("Mask", ctypes.c_uint32),
        ]

    def _run_with_ace_type(ace_type: int) -> tuple[str, tuple[str, ...]]:
        acl_buf = _FakeACL(AclRevision=2, AclSize=16, AceCount=1)
        ace_buf = _FakeACE(AceType=ace_type, AceFlags=0, AceSize=8, Mask=0xFFFFFFFF)
        owner_sid_buf = ctypes.create_unicode_buffer("S-1-5-18")
        owner_marker = ctypes.c_uint64(1)

        def _get_named_security_info(_name, _obj_type, _info, p_owner, _p_grp, p_dacl, _p_sacl, p_sd):
            p_owner._obj.value = ctypes.addressof(owner_marker)
            p_dacl._obj.value = ctypes.addressof(acl_buf)
            p_sd._obj.value = 0
            return 0

        def _convert_sid(_sid, p_out):
            p_out._obj.value = ctypes.addressof(owner_sid_buf)
            return 1

        def _get_ace(_dacl, _index, p_ace):
            p_ace._obj.value = ctypes.addressof(ace_buf)
            return 1

        def _local_free(_ptr):
            return 0

        fake_advapi = SimpleNamespace(
            GetNamedSecurityInfoW=_get_named_security_info,
            ConvertSidToStringSidW=_convert_sid,
            GetAce=_get_ace,
        )
        fake_kernel = SimpleNamespace(LocalFree=_local_free)

        def _fake_win_dll(name: str, **_kwargs: Any) -> Any:
            return fake_advapi if "advapi32" in name.lower() else fake_kernel

        monkeypatch.setattr(ctypes, "WinDLL", _fake_win_dll, raising=False)
        return config._windows_owner_and_writers(tmp_path / "sys.json")

    # Positive control: 0x0C (ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE) is skipped cleanly as a deny ACE.
    owner_sid, writers = _run_with_ace_type(0x0C)
    assert owner_sid == "S-1-5-18"
    assert writers == ()

    # Negative control: 0x0D (audit-callback ACE) fails closed as unsupported DACL entry type 13.
    with pytest.raises(config.ConfigError, match="unsupported DACL entry type 13"):
        _run_with_ace_type(0x0D)


# ---------------------------------------------------------------------------
# FIX-49: Closed CLI Error Taxonomy, Redaction & TTY Parity
# ---------------------------------------------------------------------------


def test_fix49_cli_and_agent_cli_classify_gateway_runtime_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cases = [
        (gateway_sidecar.GatewaySidecarError("gateway_login_required"), exit_codes.EXIT_IO, "gateway_login_required"),
        (gateway_sidecar.GatewaySidecarError("sidecar_idempotency_conflict"), exit_codes.EXIT_POLICY, "sidecar_idempotency_conflict"),
        (gateway_connect.ConnectRelayError("gateway_upstream_unreachable", status=502), exit_codes.EXIT_IO, "gateway_upstream_unreachable"),
        (gateway_connect.ConnectRelayError("gateway_browser_proxy_unsupported", status=503), exit_codes.EXIT_POLICY, "gateway_browser_proxy_unsupported"),
        (gateway_proxy.GatewayProxyError("gateway_redirect_refused", status=502), exit_codes.EXIT_POLICY, "gateway_redirect_refused"),
    ]

    for err, expected_exit, expected_code in cases:
        def _boom_cli(_args: Any, _err: BaseException = err) -> int:
            raise _err

        monkeypatch.setattr(cli, "_dispatch", _boom_cli)
        rc = cli.main(["doctor"])
        captured = capsys.readouterr()
        assert rc == expected_exit, (err, rc, captured.err)
        assert captured.err.strip().startswith(expected_code), captured.err
        assert "Traceback" not in captured.err

        def _boom_agent(_args: Any, _err: BaseException = err) -> int:
            raise _err

        monkeypatch.setattr(agent_cli, "dispatch_parsed", _boom_agent)
        rc_agent = agent_cli.main(["station", "list"])
        captured_agent = capsys.readouterr()
        assert rc_agent == expected_exit, (err, rc_agent, captured_agent.err)
        assert captured_agent.err.strip().startswith(expected_code), captured_agent.err
        assert "Traceback" not in captured_agent.err


def test_fix49_exit_codes_prefixes_and_aligned_mappings() -> None:
    # New gui_, host_, sidecar_ prefixes recognized and classified deterministically.
    for code, expected in (
        ("gui_projection_drift", exit_codes.EXIT_POLICY),
        ("gui_process_observation_unknown", exit_codes.EXIT_POLICY),
        ("host_bundle_untrusted", exit_codes.EXIT_POLICY),
        ("sidecar_holder_mismatch", exit_codes.EXIT_POLICY),
        ("sidecar_control_io_error", exit_codes.EXIT_IO),
        ("sidecar_exited_unexpectedly", exit_codes.EXIT_IO),
        ("local_model_holders_active", exit_codes.EXIT_LOCK),
        ("local_model_unavailable", exit_codes.EXIT_IO),
        ("gateway_upstream_unreachable", exit_codes.EXIT_IO),
        ("gateway_login_required", exit_codes.EXIT_IO),
        ("gateway_slot_unbound", exit_codes.EXIT_POLICY),
    ):
        assert exit_codes.extract_error_code(ValueError(f"{code}: detail")) == code
        assert exit_codes.classify_code(code) == expected, (code, expected)


def test_fix49_station_handle_classifies_new_errors_and_preserves_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CSK_CONFIG", str(tmp_path / "config.json"))
    ns = argparse.Namespace(station_command="status", id="demo")

    classified_cases = [
        (StationError("gateway_gui_unsupported"), exit_codes.EXIT_POLICY, "gateway_gui_unsupported"),
        (StationError("gui_projection_drift"), exit_codes.EXIT_POLICY, "gui_projection_drift"),
        (StationError("host_bundle_untrusted"), exit_codes.EXIT_POLICY, "host_bundle_untrusted"),
        (StationError("local_model_holders_active"), exit_codes.EXIT_LOCK, "local_model_holders_active"),
        (gateway_sidecar.GatewaySidecarError("gateway_login_required"), exit_codes.EXIT_IO, "gateway_login_required"),
        (gateway_connect.ConnectRelayError("gateway_upstream_unreachable", status=502), exit_codes.EXIT_IO, "gateway_upstream_unreachable"),
        # Legacy station_* / environment_home_leased preserve exit 1 for v1 station compatibility.
        (StationError("station_selector_invalid"), 1, "station_selector_invalid"),
        (StationError("environment_home_leased"), 1, "environment_home_leased"),
    ]
    for err, expected_exit, expected_error in classified_cases:
        def _raise_err(_home: Path, _args: Any, _err: BaseException = err) -> Any:
            raise _err

        monkeypatch.setattr(station, "run", _raise_err)
        rc = station.handle(ns)
        captured = capsys.readouterr()
        assert rc == expected_exit, (err, rc, captured.err)
        payload = json.loads(captured.err)
        assert payload == {"ok": False, "error": expected_error}


def test_fix49_local_model_holders_active_includes_pids_and_exits_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    cfg_doc = {
        "schema_version": 10,
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
    }
    cfg_path.write_text(json.dumps(cfg_doc), encoding="utf-8")
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))

    weights = tmp_path / "demo.gguf"
    weights.write_bytes(b"gguf-data")
    exe = tmp_path / "llama-server"
    exe.write_bytes(b"#!/bin/sh\nexit 0\n")
    if os.name == "posix":
        exe.chmod(0o755)

    prof = local_models.LocalModelProfile(
        id="shared-demo",
        engine="llama.cpp",
        lifecycle="managed_shared",
        weights_path=str(weights),
        executable=str(exe),
    )
    local_models.save_user_local_models(home, {"shared-demo": prof})

    # Seed a running managed_shared state with live holder PIDs (current pid + second live pid).
    my_pid = os.getpid()
    my_inc = local_models.capture_process_incarnation(my_pid)
    assert my_inc is not None
    state = {
        "schema_version": local_models.SHARED_STATE_SCHEMA_VERSION,
        "model_id": "shared-demo",
        "instance_generation": 1,
        "state": "running",
        "engine": "llama.cpp",
        "endpoint": "http://127.0.0.1:49999",
        "socket_path": None,
        "api_key_file": None,
        "engine_process": dict(my_inc),
        "launch_fingerprint": "fp-test",
        "keep_alive": False,
        "holders": {
            "h-1": {"holder_id": "h-1", **my_inc, "pid": my_pid, "acquired_at": "2026-12-12T00:00:00Z"},
        },
    }
    local_models._write_shared_state(home, "shared-demo", state)

    # Negative control: stop without --force fails closed with exit 4 and includes active holder PID!
    rc = cli.main(["local-model", "stop", "shared-demo"])
    captured = capsys.readouterr()
    assert rc == exit_codes.EXIT_LOCK == 4, (rc, captured.err)
    assert captured.err.startswith("local_model_holders_active:")
    assert str(my_pid) in captured.err

    # Also verify direct API error includes multiple sorted holder PIDs when multiple holders are active.
    state["holders"]["h-2"] = {"holder_id": "h-2", **my_inc, "pid": 999988, "acquired_at": "2026-12-12T00:00:00Z"}
    local_models._write_shared_state(home, "shared-demo", state)
    with pytest.raises(local_models.LocalModelError) as exc_stop:
        local_models.stop_shared_local_model(
            home,
            prof,
            force=False,
            incarnation_fn=lambda pid: {**my_inc, "pid": pid},
        )
    assert exc_stop.value.code == "local_model_holders_active"
    assert str(my_pid) in str(exc_stop.value) and "999988" in str(exc_stop.value)

    # Positive control: force=True terminates cleanly even with active holders.
    monkeypatch.setattr(local_models, "_terminate_verified_process", lambda *_a, **_k: True)
    res = local_models.stop_shared_local_model(
        home,
        prof,
        force=True,
        incarnation_fn=lambda pid: {**my_inc, "pid": pid},
    )
    assert res["stopped"] is True
    assert res["forced"] is True


def test_fix49_is_non_interactive_checks_stderr_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    clean_env: dict[str, str] = {}
    # Positive control: all 3 explicit streams are TTYs -> interactive (False).
    assert exit_codes.is_non_interactive(
        env=clean_env,
        stdin=_FakeStream(True),
        stdout=_FakeStream(True),
        stderr=_FakeStream(True),
    ) is False

    # Negative control: stderr non-TTY (explicit argument) -> non-interactive (True)!
    assert exit_codes.is_non_interactive(
        env=clean_env,
        stdin=_FakeStream(True),
        stdout=_FakeStream(True),
        stderr=_FakeStream(False),
    ) is True

    # Negative control: sys.stderr explicitly patched to non-TTY stream with require_stderr_tty=True -> True!
    monkeypatch.setattr(sys, "stdin", _FakeStream(True))
    monkeypatch.setattr(sys, "stdout", _FakeStream(True))
    monkeypatch.setattr(sys, "stderr", _FakeStream(False))
    assert exit_codes.is_non_interactive(env=clean_env, require_stderr_tty=True) is True
    # Default 2-stream mode (direct login compatibility) allows non-TTY stderr when stdin & stdout are TTYs.
    assert exit_codes.is_non_interactive(env=clean_env) is False

    # Positive control: sys.stderr explicitly patched to TTY stream -> interactive (False)!
    monkeypatch.setattr(sys, "stderr", _FakeStream(True))
    assert exit_codes.is_non_interactive(env=clean_env, require_stderr_tty=True) is False

    # Real POSIX PTY integration control: real TTY stdin+stdout with piped stderr -> non-interactive (True)
    # under require_stderr_tty=True; all three attached to real PTY -> interactive (False).
    if os.name == "posix":
        import pty
        import subprocess

        master, slave = pty.openpty()
        try:
            env_clean = {k: v for k, v in os.environ.items() if k not in exit_codes.HEADLESS_ENV_VARS}
            env_clean["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            probe_code = (
                "import sys; from csk.exit_codes import is_non_interactive; "
                "sys.exit(10 if is_non_interactive(require_stderr_tty=True) else 20)"
            )
            proc_piped_err = subprocess.run(
                [sys.executable, "-c", probe_code],
                stdin=slave,
                stdout=slave,
                stderr=subprocess.PIPE,
                env=env_clean,
                check=False,
            )
            assert proc_piped_err.returncode == 10
            proc_all_tty = subprocess.run(
                [sys.executable, "-c", probe_code],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                env=env_clean,
                check=False,
            )
            assert proc_all_tty.returncode == 20
        finally:
            os.close(master)
            os.close(slave)


def test_fix49_url_credential_scrubbing_and_secret_dataclass_repr(tmp_path: Path) -> None:
    # 1. gateway_auth scrubs user:pass@ from httpx.HTTPError strings.
    gw = gateway_config.parse_gateway_profile("corp", _sample_gateway_dict())

    class _LeakTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(
                "Proxy connection failed via https://alice:top-secret-pw@proxy.corp.example:8443/connect"
            )

    async def _run_probe() -> None:
        async with httpx.AsyncClient(transport=_LeakTransport()) as client:
            await gateway_auth.verify_health_probe(gw, client=client)

    with pytest.raises(gateway_auth.GatewayAuthError) as exc_probe:
        asyncio.run(_run_probe())
    assert exc_probe.value.code == "gateway_health_probe_failed"
    assert "top-secret-pw" not in str(exc_probe.value)
    assert "alice:" not in str(exc_probe.value)
    assert "https://[REDACTED]@proxy.corp.example:8443/connect" in str(exc_probe.value)

    # 2. model_fetchers scrubs user:pass@ from httpx.HTTPError strings.
    class _SyncLeakTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(
                "Dial failed via https://bob:fetcher-secret-pw@models.corp.example/weights.gguf"
            )

    fetcher = model_fetchers.HttpsFetcher(
        transport=_SyncLeakTransport(),
        dns_resolver=lambda _host, _port: ["93.184.216.34"],
    )
    spec = model_fetchers.FetchArtifactSpec.single(
        fetcher="https",
        source="https://models.corp.example/weights.gguf",
        rel_path="weights.gguf",
        expected_size=16,
        expected_sha256="a" * 64,
        auth_token="hf_secret_token_99999",
    )
    policy = model_fetchers.FetchPolicy(
        allowed_model_fetchers=("https",),
        allowed_model_hosts=("models.corp.example",),
    )
    staging = tmp_path / "stage"
    staging.mkdir(mode=0o700)
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_fetch:
        fetcher.fetch(spec, staging, policy)
    assert exc_fetch.value.code == "model_fetcher_network_error"
    assert "fetcher-secret-pw" not in str(exc_fetch.value)
    assert "bob:" not in str(exc_fetch.value)
    assert "https://[REDACTED]@models.corp.example/weights.gguf" in str(exc_fetch.value)

    # 3. Secret-free __repr__ on all 5 sensitive dataclasses (+ positive controls that non-secret IDs remain visible).
    assert "hf_secret_token_99999" not in repr(spec)
    assert "models.corp.example" in repr(spec)

    sess = gateway_sidecar.GatewaySession(
        session_id="sess-1",
        gateway_id="corp",
        idempotency_token="idem-secret-token-123",
        holder_pid=1234,
        proxy_port=40001,
        proxy_url="http://127.0.0.1:40001",
        capability_header="X-Csk-Cap",
        proxy_cap="cap1-secret-deadbeef",
        connect_port=40002,
        connect_url="http://cap:cap2-secret-cafebabe@127.0.0.1:40002",
        connect_cap="cap2-secret-cafebabe",
        connect_auth_mode="capability",
        sidecar_pid=5678,
        state="bound",
    )
    sess_repr = repr(sess)
    assert "cap1-secret-deadbeef" not in sess_repr
    assert "cap2-secret-cafebabe" not in sess_repr
    assert "idem-secret-token-123" not in sess_repr
    assert "corp" in sess_repr and "sess-1" in sess_repr

    gw_binding = model_backend.GatewaySessionBinding(
        gateway=gw,
        proxy_port=40001,
        proxy_cap="gw-cap1-secret-111",
        connect_port=40002,
        connect_cap="gw-cap2-secret-222",
    )
    gw_binding_repr = repr(gw_binding)
    assert "gw-cap1-secret-111" not in gw_binding_repr
    assert "gw-cap2-secret-222" not in gw_binding_repr
    assert "40001" in gw_binding_repr

    lm_binding = model_backend.LocalModelBinding(
        model_id="coder-local",
        proxy_port=41001,
        proxy_cap="lm-cap-secret-333",
    )
    lm_binding_repr = repr(lm_binding)
    assert "lm-cap-secret-333" not in lm_binding_repr
    assert "coder-local" in lm_binding_repr

    weights = tmp_path / "m.gguf"
    weights.write_bytes(b"data")
    exe = tmp_path / "llama-server"
    exe.write_bytes(b"#!/bin/sh\n")
    prof = local_models.LocalModelProfile(
        id="coder-local",
        engine="llama.cpp",
        lifecycle="managed_shared",
        weights_path=str(weights),
        executable=str(exe),
    )
    lease = local_models.LocalModelLease(
        csk_home=tmp_path,
        profile=prof,
        lifecycle="managed_shared",
        endpoint="http://127.0.0.1:41002",
        socket_path=None,
        api_key="engine-api-key-secret-444",
    )
    lease_repr = repr(lease)
    assert "engine-api-key-secret-444" not in lease_repr
    assert "coder-local" in lease_repr


# ---------------------------------------------------------------------------
# FIX-50 + #169: Help Epilog, Reserved Aliases & Codex Crash-Recovery Hook
# ---------------------------------------------------------------------------


def test_fix50_help_epilog_and_reserved_project_aliases() -> None:
    help_text = cli.build_parser().format_help()
    assert "csk gateway <cmd>" in help_text
    assert "csk catalog <cmd>" in help_text
    assert "csk local-model <cmd>" in help_text
    assert "csk project <cmd>      init, add, set," in help_text
    for reserved in ("gateway", "catalog", "local-model"):
        assert reserved in cli._RESERVED_PROJECT_ALIASES


def test_fix47_model_backend_codex_crash_recovery_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Path, Path]] = []

    def _fake_reconcile(home: Path, authority: Path) -> bool:
        calls.append((home, authority))
        return True

    monkeypatch.setattr(station_gui, "reconcile_codex_gui_provider_state", _fake_reconcile)
    home = tmp_path / "codex-home"
    state = tmp_path / "codex-state"
    home.mkdir()
    state.mkdir()

    # Positive control: live codex_cli direct bind invokes reconcile_codex_gui_provider_state.
    res = model_backend.bind_model_backend(
        "codex_cli",
        ["codex", "exec", "hi"],
        {},
        home=home,
        state_dir=state,
        offline=False,
    )
    assert res.mode == "direct"
    assert calls == [(home, state)]

    # Offline (--check) skips crash-recovery file mutation.
    calls.clear()
    model_backend.bind_model_backend(
        "codex_cli",
        ["codex", "exec", "hi"],
        {},
        home=home,
        state_dir=state,
        offline=True,
    )
    assert calls == []

    # Negative control: StationError from reconcile translates cleanly to ModelBackendError.
    def _fail_reconcile(_home: Path, _authority: Path) -> bool:
        raise StationError("gui_config_untrusted")

    monkeypatch.setattr(station_gui, "reconcile_codex_gui_provider_state", _fail_reconcile)
    with pytest.raises(model_backend.ModelBackendError) as exc_rec:
        model_backend.bind_model_backend(
            "codex_cli",
            ["codex", "exec", "hi"],
            {},
            home=home,
            state_dir=state,
            offline=False,
        )
    assert exc_rec.value.code == "environment_provider_config_conflict"
    assert "gui_config_untrusted" in str(exc_rec.value)
