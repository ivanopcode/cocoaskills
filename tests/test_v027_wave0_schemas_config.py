"""Tests for v0.27.0 versioned schemas, gateway config types, system policy locks, and exit codes."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

from csk import agent_config, cli, config, exit_codes, gateway_config

REPO_ROOT = Path(__file__).resolve().parents[1]

FROZEN_SCHEMA_SHA256: dict[str, str] = {
    "src/csk/agent_schemas/v1/system-config-v2.schema.json": (
        "e8b584dddda5c1a118ff62b1c8b0aff29e6b86285f7661fffa7b085c980993dd"
    ),
    "src/csk/agent_schemas/network-gateway-v1/system-config-v3.schema.json": (
        "c46f5ef70dd72b5893e98faf0ccdf8c9d88cc5720ce1503ab9bceef07c733ad2"
    ),
    "src/csk/agent_schemas/network-gateway-v1/manager-config-v10.schema.json": (
        "53aac7d1c559eb6237bd35046220009b2501b5328648413ba5982d469a597c6e"
    ),
    "src/csk/agent_schemas/network-gateway-v1/launch-defaults-v2.schema.json": (
        "173a9795b8e164e604304abe442ea5c4febe6599e6d44fbc2095b943d5e7ab7d"
    ),
}


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    (tmp_path / "user-home").mkdir(mode=0o700, exist_ok=True)
    return home


def _write_system_v4(doc: dict[str, object]) -> Path:
    path = Path(os.environ["CSK_SYSTEM_CONFIG"])
    path.write_text(json.dumps({"schema_version": 4, **doc}), encoding="utf-8")
    if os.name == "posix":
        path.chmod(0o600)
    return path


def _write_user_v11(home: Path, **sections: object) -> Path:
    path = home / "config.json"
    doc: dict[str, object] = {
        "schema_version": 11,
        "skills_root": str(home / "skills"),
        "projects": {},
    }
    doc.update(sections)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 1. Byte-frozen legacy schemas & schema discovery
# ---------------------------------------------------------------------------


def test_frozen_legacy_schemas_sha256_unchanged() -> None:
    for rel_path, expected_sha in FROZEN_SCHEMA_SHA256.items():
        raw = (REPO_ROOT / rel_path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha, rel_path
        git_show = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "show", f"80a4f542:{rel_path}"],
            capture_output=True,
            check=False,
        )
        if git_show.returncode == 0:
            assert raw == git_show.stdout, rel_path


def test_schema_discovery_and_cli_validate_v11_and_sys_v4(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["schema", "list", "--json"]) == cli.EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    assert 10 in listed["manifests"]["config"]
    assert 11 in listed["manifests"]["config"]
    for name in (
        "manager-config-v10",
        "manager-config-v11",
        "system-config-v2",
        "system-config-v3",
        "system-config-v4",
        "launch-defaults-v2",
    ):
        assert name in listed["wire_schemas"], name
        assert cli.main(["schema", "show", name]) == cli.EXIT_OK
        assert json.loads(capsys.readouterr().out)["$schema"]

    valid_v11 = tmp_path / "valid-v11.json"
    valid_v11.write_text(
        json.dumps(
            {
                "schema_version": 11,
                "skills_root": str(isolated_home / "skills"),
                "projects": {
                    "app": {
                        "path": str(tmp_path / "app"),
                        "sandbox": {
                            "enabled": True,
                            "workspace_isolation": "clone_or_cow",
                            "allow_destructive_bypass_in_sandbox": False,
                        },
                    }
                },
                "environments": {
                    "permissions": {"corp": "sandboxed_bypass", "dev": "yolo", "prod": "native"},
                    "sandbox": {
                        "corp": {
                            "enabled": True,
                            "workspace_isolation": "ro_git_hooks",
                            "allow_destructive_bypass_in_sandbox": False,
                        }
                    },
                    "allow_slot_cloning": True,
                },
                "network": {
                    "gateways": {
                        "policy-hop": {
                            "driver": "policy-proxy",
                            "upstream_base_url": None,
                            "rpm_policy": {
                                "default_rpm": 60,
                                "tz": "America/New_York",
                                "windows": [
                                    {"name": "overnight", "start": "22:00", "end": "06:00", "rpm": 120}
                                ],
                                "per_model_rpm": {"claude-sonnet": 30},
                                "on_limit": "queue",
                                "max_queue_wait_ms": 5000,
                            },
                            "telemetry_sink": {
                                "enabled": True,
                                "path": "telemetry/gateway-usage.jsonl",
                            },
                        },
                        "api-gw": {
                            "driver": "static-secret-gateway",
                            "url": "https://api.anthropic.com",
                            "auth": {
                                "mode": "static_secret",
                                "swap_mode": "brokered_placeholder",
                                "auth_header": "x-api-key",
                            },
                            "lifecycle": "shared_pool",
                        },
                    },
                    "chains": {
                        "corp-chain": {
                            "hops": ["policy-hop", "api-gw"],
                            "description": "Rate-limited static secret egress",
                        }
                    },
                },
                "permissions": {
                    "allow_destructive_bypass": False,
                    "allow_destructive_bypass_in_sandbox": False,
                },
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["env", "config", "validate", "manager-config-v11", str(valid_v11)]) == cli.EXIT_OK
    capsys.readouterr()

    # Legacy v10 schema refuses v11-only additions.
    v10_doc = {
        "schema_version": 10,
        "skills_root": str(isolated_home / "skills"),
        "projects": {},
        "environments": {"permissions": {"corp": "sandboxed_bypass"}},
    }
    with pytest.raises(config.ConfigError, match="manager-config-v10_invalid"):
        agent_config.validate_wire("manager-config-v10", v10_doc)

    # environments.profiles is intentionally not part of manager-config-v11.
    bad_profiles_doc = {
        "schema_version": 11,
        "skills_root": str(isolated_home / "skills"),
        "projects": {},
        "environments": {"profiles": {"corp": {"permissions": "native"}}},
    }
    with pytest.raises(config.ConfigError, match="manager-config-v11_invalid"):
        agent_config.validate_wire("manager-config-v11", bad_profiles_doc)

    valid_sys_v4 = tmp_path / "valid-sys-v4.json"
    valid_sys_v4.write_text(
        json.dumps(
            {
                "schema_version": 4,
                "locked": [
                    "security.min_custody_tier",
                    "sandbox.required_for_bypass",
                    "permissions.allow_destructive_bypass_in_sandbox",
                    "environments.sandbox",
                    "environments.allow_slot_cloning",
                    "environments.permissions.corp",
                    "network.chains",
                ],
                "security": {"min_custody_tier": "tier2_app_bound_keychain"},
                "sandbox": {"required_for_bypass": True},
                "permissions": {"allow_destructive_bypass_in_sandbox": False},
                "environments": {
                    "permissions": {"corp": "sandboxed_bypass"},
                    "sandbox": {
                        "corp": {
                            "enabled": True,
                            "workspace_isolation": "clone_or_cow",
                            "allow_destructive_bypass_in_sandbox": False,
                        }
                    },
                    "allow_slot_cloning": False,
                },
                "network": {
                    "gateways": {
                        "egress": {"url": "https://gateway.corp.example"},
                    },
                    "chains": {
                        "corp-chain": {"hops": ["egress"]},
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["env", "config", "validate", "system-config-v4", str(valid_sys_v4)]) == cli.EXIT_OK
    capsys.readouterr()

    # Uppercase and per-profile sandbox lock keys aligned with common.schema.json#/$defs/identifier are accepted.
    valid_upper_sys_v4 = tmp_path / "valid-upper-sys-v4.json"
    valid_upper_sys_v4.write_text(
        json.dumps(
            {
                "schema_version": 4,
                "locked": ["environments.permissions.WorkProfile", "environments.sandbox.WorkProfile"],
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["env", "config", "validate", "system-config-v4", str(valid_upper_sys_v4)]) == cli.EXIT_OK
    capsys.readouterr()

    # Invalid lock keys (e.g. slot syntax, leading dot, Windows reserved name) are rejected by system-config-v4.
    for bad_lock in (
        "environments.permissions.dev@slot",
        "environments.permissions..bad",
        "environments.permissions.CON",
        "environments.sandbox.dev@slot",
    ):
        invalid_sys_v4 = tmp_path / "invalid-sys-v4.json"
        invalid_sys_v4.write_text(
            json.dumps({"schema_version": 4, "locked": [bad_lock]}),
            encoding="utf-8",
        )
        assert cli.main(["env", "config", "validate", "system-config-v4", str(invalid_sys_v4)]) == cli.EXIT_POLICY
        capsys.readouterr()


def test_schema_v11_round_trip_and_future_version_refusal(isolated_home: Path, tmp_path: Path) -> None:
    proj_dir = tmp_path / "repo"
    proj_dir.mkdir()
    cfg_path = isolated_home / "config.json"

    doc = {
        "schema_version": 11,
        "skills_root": str(isolated_home / "skills"),
        "security": {"min_custody_tier": "tier1_same_uid_scripting"},
        "sandbox": {"required_for_bypass": True},
        "permissions": {
            "allow_destructive_bypass": False,
            "allow_destructive_bypass_in_sandbox": True,
        },
        "environments": {
            "permissions": {"corp": "sandboxed_bypass"},
            "sandbox": {
                "corp": {
                    "enabled": True,
                    "workspace_isolation": "clone_or_cow",
                    "allow_destructive_bypass_in_sandbox": True,
                }
            },
            "allow_slot_cloning": False,
        },
        "network": {
            "gateway": "corp-chain",
            "gateways": {
                "policy-hop": {"driver": "policy-proxy", "url": None},
                "corp-egress": {
                    "driver": "static-secret-gateway",
                    "url": "https://api.corp.example",
                    "auth": {
                        "mode": "static_secret",
                        "swap_mode": "brokered_placeholder",
                        "auth_header": "Authorization",
                    },
                    "lifecycle": "shared_pool",
                },
            },
            "chains": {
                "corp-chain": {
                    "hops": ["policy-hop", "corp-egress"],
                    "description": "Primary corporate chain",
                }
            },
        },
        "projects": {
            "demo": {
                "path": str(proj_dir),
                "default_profile": "corp",
                "sandbox": {
                    "enabled": True,
                    "workspace_isolation": "clone_or_cow",
                    "allow_destructive_bypass_in_sandbox": True,
                },
            }
        },
    }
    parsed = config.parse_config(doc, cfg_path)
    assert parsed.schema_version == 11
    assert parsed.security_min_custody_tier == "tier1_same_uid_scripting"
    assert parsed.sandbox_required_for_bypass is True
    assert parsed.allow_slot_cloning is False
    assert parsed.permissions.allow_destructive_bypass_in_sandbox is True
    assert parsed.environments_sandbox["corp"].workspace_isolation == "clone_or_cow"
    assert parsed.projects["demo"].sandbox is not None
    assert parsed.projects["demo"].sandbox.enabled is True
    assert "corp-chain" in parsed.network.chains
    assert parsed.network.chains["corp-chain"].hops == ("policy-hop", "corp-egress")

    config.save_config(parsed)
    reloaded = config.load_config(cfg_path, quiet=True)
    assert reloaded.schema_version == 11
    assert reloaded.security_min_custody_tier == "tier1_same_uid_scripting"
    assert reloaded.sandbox_required_for_bypass is True
    assert reloaded.allow_slot_cloning is False
    assert reloaded.environments_sandbox == parsed.environments_sandbox
    assert reloaded.projects["demo"].sandbox == parsed.projects["demo"].sandbox
    assert reloaded.network.chains == parsed.network.chains

    # Unsupported future manager schema version (12) and system schema version (5).
    with pytest.raises(config.ConfigError, match="requires a newer csk"):
        config.parse_config({"schema_version": 12, "skills_root": "/tmp/s", "projects": {}}, cfg_path)
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(json.dumps({"schema_version": 5}), encoding="utf-8")
    with pytest.raises(config.ConfigError, match="requires a newer csk"):
        config.load_config(cfg_path, quiet=True)
    sys_cfg.unlink()

    # Schema-11-only fields refused on schema 10.
    for v11_patch in (
        {"security": {"min_custody_tier": "tier2_app_bound_keychain"}},
        {"sandbox": {"required_for_bypass": True}},
        {"network": {"chains": {"c1": {"hops": ["gw1"]}}}},
        {"permissions": {"allow_destructive_bypass_in_sandbox": True}},
        {"projects": {"demo": {"path": str(proj_dir), "sandbox": {"enabled": True}}}},
    ):
        with pytest.raises(config.ConfigError, match="requires configuration schema 11"):
            config.parse_config(
                {"schema_version": 10, "skills_root": str(isolated_home / "skills"), "projects": {}, **v11_patch},
                cfg_path,
            )


# ---------------------------------------------------------------------------
# 2. policy-proxy null URL rules & standalone refusal
# ---------------------------------------------------------------------------


def test_policy_proxy_null_url_rules_and_standalone_refusal(isolated_home: Path) -> None:
    # Positive control: policy-proxy accepts null url / upstream_base_url / omitted url.
    for raw in (
        {"driver": "policy-proxy"},
        {"driver": "policy-proxy", "url": None},
        {"driver": "policy-proxy", "upstream_base_url": None},
    ):
        prof = gateway_config.parse_gateway_profile("pol", raw)
        assert prof.driver == "policy-proxy"
        assert prof.url is None
        assert prof.upstream_base_url is None
        assert prof.origin is None
        agent_config.validate_wire(
            "manager-config-v11",
            {
                "schema_version": 11,
                "skills_root": "/tmp/s",
                "projects": {},
                "network": {"gateways": {"pol": raw}},
            },
        )

    # Negative controls: managed-gateway and static-secret-gateway refuse null / missing URL
    # in BOTH JSON schema AND runtime parser.
    for bad_raw in (
        {"url": None},
        {"upstream_base_url": None},
        {"driver": "managed-gateway", "url": None},
        {"driver": "managed-gateway", "upstream_base_url": None},
        {"driver": "managed-gateway"},
        {"driver": "static-secret-gateway", "url": None},
        {"driver": "static-secret-gateway", "upstream_base_url": None},
        {"driver": "static-secret-gateway"},
    ):
        with pytest.raises(config.ConfigError, match="manager-config-v11_invalid"):
            agent_config.validate_wire(
                "manager-config-v11",
                {
                    "schema_version": 11,
                    "skills_root": "/tmp/s",
                    "projects": {},
                    "network": {"gateways": {"bad": bad_raw}},
                },
            )
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.parse_gateway_profile("bad", bad_raw)
        assert exc_info.value.code == "gateway_config_invalid"

    # Conflicting url vs upstream_base_url rejected.
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.parse_gateway_profile(
            "conflict",
            {"url": "https://a.corp.example", "upstream_base_url": "https://b.corp.example"},
        )
    assert exc_info.value.code == "gateway_config_invalid"

    # Standalone policy-proxy resolved as active gateway -> gateway_chain_invalid.
    cfg_standalone = config.parse_config(
        {
            "schema_version": 11,
            "skills_root": str(isolated_home / "skills"),
            "projects": {},
            "network": {
                "route": "gateway",
                "gateway": "pol",
                "gateways": {
                    "pol": {"driver": "policy-proxy", "url": None},
                    "egress": {"url": "https://gateway.corp.example"},
                },
            },
        },
        isolated_home / "config.json",
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.resolve_network_route(cfg_standalone, system_locks=())
    assert exc_info.value.code == "gateway_chain_invalid"

    # Positive control: policy-proxy followed by egress hop in a chain resolves cleanly.
    cfg_chained = config.parse_config(
        {
            "schema_version": 11,
            "skills_root": str(isolated_home / "skills"),
            "projects": {},
            "network": {
                "route": "gateway",
                "gateway": "pol-chain",
                "gateways": {
                    "pol": {"driver": "policy-proxy", "url": None},
                    "egress": {"url": "https://gateway.corp.example"},
                },
                "chains": {
                    "pol-chain": {"hops": ["pol", "egress"]},
                },
            },
        },
        isolated_home / "config.json",
    )
    resolved = gateway_config.resolve_network_route(cfg_chained, system_locks=())
    assert resolved.route == "gateway"
    assert resolved.chain_id == "pol-chain"
    assert resolved.gateway is not None and resolved.gateway.id == "egress"
    assert [hop.id for hop in resolved.chain_gateways] == ["pol", "egress"]

    # Chain whose final hop is policy-proxy -> gateway_chain_invalid.
    cfg_bad_tail = config.parse_config(
        {
            "schema_version": 11,
            "skills_root": str(isolated_home / "skills"),
            "projects": {},
            "network": {
                "route": "gateway",
                "gateway": "bad-tail",
                "gateways": {
                    "pol": {"driver": "policy-proxy", "url": None},
                    "egress": {"url": "https://gateway.corp.example"},
                },
                "chains": {
                    "bad-tail": {"hops": ["egress", "pol"]},
                },
            },
        },
        isolated_home / "config.json",
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.resolve_network_route(cfg_bad_tail, system_locks=())
    assert exc_info.value.code == "gateway_chain_invalid"


# ---------------------------------------------------------------------------
# 3. rpm_policy (IANA tz & overnight windows) & telemetry_sink path safety
# ---------------------------------------------------------------------------


def test_rpm_policy_zoneinfo_and_overnight_windows() -> None:
    # UTC overnight windows and precedence work even when OS/tzdata zoneinfo files are absent.
    utc_policy = gateway_config.parse_rpm_policy(
        {
            "default_rpm": 30,
            "tz": "UTC",
            "windows": [
                {"name": "business", "start": "09:00", "end": "17:00", "rpm": 20},
                {"name": "overnight", "start": "22:00", "end": "06:00", "rpm": 100},
            ],
            "per_model_rpm": {"claude-opus": 10},
            "on_limit": "queue",
            "max_queue_wait_ms": 15000,
        }
    )
    assert utc_policy.windows[1].wraps_midnight is True
    assert utc_policy.windows[0].wraps_midnight is False
    assert utc_policy.effective_rpm(now_utc=datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)) == 20
    assert utc_policy.effective_rpm(now_utc=datetime(2026, 1, 15, 23, 30, tzinfo=timezone.utc)) == 100
    assert utc_policy.effective_rpm(now_utc=datetime(2026, 1, 15, 2, 15, tzinfo=timezone.utc)) == 100
    assert utc_policy.effective_rpm(now_utc=datetime(2026, 1, 15, 6, 0, tzinfo=timezone.utc)) == 30
    assert utc_policy.effective_rpm(now_utc=datetime(2026, 1, 15, 18, 0, tzinfo=timezone.utc)) == 30
    assert (
        utc_policy.effective_rpm(
            now_utc=datetime(2026, 1, 15, 23, 30, tzinfo=timezone.utc),
            model="claude-opus",
        )
        == 10
    )

    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        ZoneInfo("America/New_York")
        has_ny_tz = True
    except ZoneInfoNotFoundError:
        has_ny_tz = False

    if has_ny_tz:
        policy = gateway_config.parse_rpm_policy(
            {
                "default_rpm": 30,
                "tz": "America/New_York",
                "windows": [
                    {"name": "business", "start": "09:00", "end": "17:00", "rpm": 20},
                    {"name": "overnight", "start": "22:00", "end": "06:00", "rpm": 100},
                ],
                "per_model_rpm": {"claude-opus": 10},
                "on_limit": "queue",
                "max_queue_wait_ms": 15000,
            }
        )
        assert policy.windows[1].wraps_midnight is True
        assert policy.windows[0].wraps_midnight is False

        # Winter EST = UTC-5:
        # 15:00 UTC == 10:00 EST -> business window (20 rpm)
        assert policy.effective_rpm(now_utc=datetime(2026, 1, 15, 15, 0, tzinfo=timezone.utc)) == 20
        # 04:30 UTC == 23:30 EST -> overnight window (100 rpm)
        assert policy.effective_rpm(now_utc=datetime(2026, 1, 15, 4, 30, tzinfo=timezone.utc)) == 100
        # 07:15 UTC == 02:15 EST -> overnight window past midnight (100 rpm)
        assert policy.effective_rpm(now_utc=datetime(2026, 1, 15, 7, 15, tzinfo=timezone.utc)) == 100
        # 11:00 UTC == 06:00 EST -> end boundary is exclusive -> default_rpm (30)
        assert policy.effective_rpm(now_utc=datetime(2026, 1, 15, 11, 0, tzinfo=timezone.utc)) == 30
        # 23:00 UTC == 18:00 EST -> outside all windows -> default_rpm (30)
        assert policy.effective_rpm(now_utc=datetime(2026, 1, 15, 23, 0, tzinfo=timezone.utc)) == 30
        # per_model_rpm takes highest precedence over active window and default_rpm
        assert (
            policy.effective_rpm(
                now_utc=datetime(2026, 1, 15, 4, 30, tzinfo=timezone.utc),
                model="claude-opus",
            )
            == 10
        )

    # Invalid timezone rejected.
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.parse_rpm_policy({"default_rpm": 10, "tz": "Not/A_Real_Zone"})
    assert exc_info.value.code == "gateway_config_invalid"

    # Invalid HH:MM formats, non-positive RPM, negative queue wait, unknown keys rejected.
    for bad_policy in (
        {"default_rpm": 0},
        {"default_rpm": True},
        {"default_rpm": 10, "on_limit": "drop"},
        {"default_rpm": 10, "max_queue_wait_ms": -1},
        {"default_rpm": 10, "per_model_rpm": {"m": 0}},
        {"default_rpm": 10, "windows": [{"name": "bad", "start": "24:00", "end": "06:00", "rpm": 10}]},
        {"default_rpm": 10, "windows": [{"name": "bad", "start": "9:00", "end": "17:00", "rpm": 10}]},
        {"default_rpm": 10, "windows": [{"name": "bad", "start": "09:00", "end": "17:60", "rpm": 10}]},
        {"default_rpm": 10, "windows": [{"name": "bad", "start": "09:00", "end": "17:00", "rpm": 0}]},
        {"default_rpm": 10, "extra_field": 1},
    ):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.parse_rpm_policy(bad_policy)
        assert exc_info.value.code == "gateway_config_invalid", bad_policy


def test_rpm_policy_utc_fallback_when_zoneinfo_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    from zoneinfo import ZoneInfoNotFoundError

    def _raise_missing(key: str) -> Any:
        raise ZoneInfoNotFoundError(key)

    monkeypatch.setattr(gateway_config, "ZoneInfo", _raise_missing)
    for utc_alias in ("UTC", "Etc/UTC", "Etc/GMT", "GMT"):
        assert gateway_config.resolve_iana_timezone(utc_alias) is timezone.utc
    policy = gateway_config.parse_rpm_policy({"default_rpm": 15, "tz": "UTC"})
    assert policy.effective_rpm(now_utc=datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)) == 15
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.parse_rpm_policy({"default_rpm": 15, "tz": "America/New_York"})
    assert exc_info.value.code == "gateway_config_invalid"


def test_telemetry_sink_path_safety() -> None:
    default_sink = gateway_config.parse_telemetry_sink({"enabled": True})
    assert default_sink.enabled is True
    assert default_sink.path is None
    assert default_sink.effective_relative_path() == gateway_config.DEFAULT_TELEMETRY_SINK_PATH

    custom_sink = gateway_config.parse_telemetry_sink(
        {"enabled": True, "path": "telemetry/team-usage.jsonl"}
    )
    assert custom_sink.effective_relative_path() == "telemetry/team-usage.jsonl"

    for unsafe_path in (
        "/etc/passwd",
        "/tmp/gateway-usage.jsonl",
        "../escape.jsonl",
        "telemetry/../../escape.jsonl",
        "./telemetry/usage.jsonl",
        "~/telemetry/usage.jsonl",
        "telemetry\\usage.jsonl",
        "C:/telemetry/usage.jsonl",
        "telemetry/usage/",
        "telemetry//usage.jsonl",
        "telemetry/con.jsonl",
        "",
    ):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.parse_telemetry_sink({"enabled": True, "path": unsafe_path})
        assert exc_info.value.code == "gateway_config_invalid", unsafe_path
        with pytest.raises(config.ConfigError, match="manager-config-v11_invalid"):
            agent_config.validate_wire(
                "manager-config-v11",
                {
                    "schema_version": 11,
                    "skills_root": "/tmp/s",
                    "projects": {},
                    "network": {
                        "gateways": {
                            "gw": {
                                "url": "https://gateway.corp.example",
                                "telemetry_sink": {"enabled": True, "path": unsafe_path},
                            }
                        }
                    },
                },
            )


# ---------------------------------------------------------------------------
# 4. swap_mode (passthrough vs brokered_placeholder) & static_secret
# ---------------------------------------------------------------------------


def test_swap_mode_passthrough_vs_brokered_placeholder_and_static_secret() -> None:
    # passthrough (default) keeps strict Dual-Auth Separation: vendor headers forbidden.
    for forbidden_vendor in ("Authorization", "X-Api-Key", "x-goog-api-key", "Chatgpt-Account-Id"):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.parse_gateway_profile(
                "corp",
                {
                    "url": "https://gateway.corp.example",
                    "auth": {
                        "mode": "static_secret",
                        "swap_mode": "passthrough",
                        "auth_header": forbidden_vendor,
                    },
                },
            )
        assert exc_info.value.code == "gateway_config_invalid", forbidden_vendor

    # brokered_placeholder permits Authorization, X-Api-Key, x-goog-api-key on auth_header & prefix_headers.
    prof = gateway_config.parse_gateway_profile(
        "multi-vendor",
        {
            "driver": "static-secret-gateway",
            "url": "https://router.corp.example",
            "provider_prefixes": {
                "anthropic": "/anthropic",
                "openai": "/openai",
                "gemini": "/gemini",
            },
            "auth": {
                "mode": "static_secret",
                "swap_mode": "brokered_placeholder",
                "auth_header": "Authorization",
                "prefix_headers": {
                    "/anthropic": "X-Api-Key",
                    "/gemini": "x-goog-api-key",
                },
                "prefix_secret_keys": {
                    "/anthropic": "anthropic_key",
                    "/openai": "openai_key",
                },
            },
            "lifecycle": "shared_pool",
        },
    )
    assert prof.driver == "static-secret-gateway"
    assert prof.lifecycle == "shared_pool"
    assert prof.auth.mode == "static_secret"
    assert prof.auth.swap_mode == "brokered_placeholder"
    assert prof.auth.inject_header == "Authorization"
    assert prof.auth.inject_prefix == "Bearer "
    assert prof.auth.effective_header_for_prefix("/anthropic") == ("X-Api-Key", "")
    assert prof.auth.effective_header_for_prefix("/gemini") == ("x-goog-api-key", "")
    assert prof.auth.effective_header_for_prefix("/openai") == ("Authorization", "Bearer ")
    assert prof.auth.secret_key_for_prefix("/anthropic", provider_key="anthropic") == "anthropic_key"
    assert prof.auth.format_header_value("sec123", prefix="/anthropic") == "sec123"
    assert prof.auth.format_header_value("sec123", prefix="/openai") == "Bearer sec123"

    # Default inject_prefix for direct X-Api-Key brokered_placeholder is "".
    anthropic_gw = gateway_config.parse_gateway_profile(
        "anth",
        {
            "driver": "static-secret-gateway",
            "url": "https://api.anthropic.com",
            "auth": {"swap_mode": "brokered_placeholder", "auth_header": "X-Api-Key"},
        },
    )
    assert anthropic_gw.auth.mode == "static_secret"
    assert anthropic_gw.auth.inject_header == "X-Api-Key"
    assert anthropic_gw.auth.inject_prefix == ""

    # Even in brokered_placeholder, transport/capability/session headers stay strictly forbidden,
    # and extra_headers NEVER permits vendor auth headers.
    for still_forbidden in ("Host", "Connection", "Cookie", "X-Csk-Cap", "X-Csk-Internal", "Proxy-Authorization", "Chatgpt-Account-Id"):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.parse_gateway_profile(
                "bad-hdr",
                {
                    "url": "https://api.corp.example",
                    "auth": {
                        "mode": "static_secret",
                        "swap_mode": "brokered_placeholder",
                        "auth_header": still_forbidden,
                    },
                },
            )
        assert exc_info.value.code == "gateway_config_invalid", still_forbidden

    for extra_vendor in ("Authorization", "X-Api-Key", "x-goog-api-key"):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.parse_gateway_profile(
                "bad-extra",
                {
                    "url": "https://api.corp.example",
                    "auth": {
                        "mode": "static_secret",
                        "swap_mode": "brokered_placeholder",
                        "auth_header": "Authorization",
                    },
                    "extra_headers": {extra_vendor: "nope"},
                },
            )
        assert exc_info.value.code == "gateway_config_invalid", extra_vendor

    # static-secret-gateway rejects oauth_device.
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.parse_gateway_profile(
            "bad-driver-auth",
            {
                "driver": "static-secret-gateway",
                "url": "https://api.corp.example",
                "auth": {
                    "mode": "oauth_device",
                    "issuer": "https://idp.corp.example",
                    "client_id": "cid",
                },
            },
        )
    assert exc_info.value.code == "gateway_config_invalid"


# ---------------------------------------------------------------------------
# 5. Chain ID collisions & chain cycle/constraint validation
# ---------------------------------------------------------------------------


def test_chain_id_collision_and_cycle_refusals(isolated_home: Path) -> None:
    base_gateways = {
        "gw-one": {"url": "https://one.corp.example", "aliases": ["inline-one"]},
        "gw-two": {"url": "https://two.corp.example"},
    }

    # Chain ID colliding with gateway ID, top-level alias, or inline alias (case-insensitive) -> gateway_chain_invalid.
    for colliding_chain_id in ("gw-one", "GW-ONE", "top-alias", "TOP-ALIAS", "inline-one", "INLINE-ONE"):
        with pytest.raises(config.ConfigError, match="^gateway_chain_invalid"):
            config.parse_config(
                {
                    "schema_version": 11,
                    "skills_root": str(isolated_home / "skills"),
                    "projects": {},
                    "network": {
                        "gateways": base_gateways,
                        "gateway_aliases": {"top-alias": "gw-two"},
                        "chains": {
                            colliding_chain_id: {"hops": ["gw-one", "gw-two"]},
                        },
                    },
                },
                isolated_home / "config.json",
            )

    profiles, aliases = gateway_config.validate_gateway_layer(
        base_gateways,
        {"top-alias": "gw-two"},
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.validate_gateway_chains(
            {"top-alias": {"hops": ["gw-one"]}},
            profiles,
            aliases,
        )
    assert exc_info.value.code == "gateway_chain_invalid"

    # Duplicate canonical hop via alias -> gateway_chain_cycle.
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.validate_gateway_chains(
            {"loop": {"hops": ["gw-one", "inline-one"]}},
            profiles,
            aliases,
        )
    assert exc_info.value.code == "gateway_chain_cycle"

    # More than 4 hops or 0 hops -> gateway_chain_invalid.
    for bad_hops in ([], ["a", "b", "c", "d", "e"]):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.parse_gateway_chain_config("bad-len", {"hops": bad_hops})
        assert exc_info.value.code == "gateway_chain_invalid"

    # At most one hop with connect_relay.
    cr = {
        "broker_url": "https://broker.corp.example",
        "zone_header": "X-Zone",
        "zone_value": "corp",
    }
    cr_profiles, cr_aliases = gateway_config.validate_gateway_layer(
        {
            "cr1": {"url": "https://a.corp.example", "connect_relay": cr},
            "cr2": {"url": "https://b.corp.example", "connect_relay": cr},
        }
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.validate_gateway_chains(
            {"double-cr": {"hops": ["cr1", "cr2"]}},
            cr_profiles,
            cr_aliases,
        )
    assert exc_info.value.code == "gateway_chain_invalid"


# ---------------------------------------------------------------------------
# 6. Per-profile & global environments.permissions monotone locks (sys-v4)
# ---------------------------------------------------------------------------


def test_per_profile_environments_permissions_monotone_locks(isolated_home: Path) -> None:
    assert agent_config.PERMISSION_RANK["yolo"] < agent_config.PERMISSION_RANK["sandboxed_bypass"]
    assert agent_config.PERMISSION_RANK["sandboxed_bypass"] < agent_config.PERMISSION_RANK["native"]

    # Lock ONLY corp to sandboxed_bypass (dev remains unlocked).
    _write_system_v4(
        {
            "locked": ["environments.permissions.corp"],
            "environments": {"permissions": {"corp": "sandboxed_bypass"}},
        }
    )

    # Positive control: equal mode on corp + yolo on unlocked dev succeeds.
    _write_user_v11(
        isolated_home,
        environments={"permissions": {"corp": "sandboxed_bypass", "dev": "yolo"}},
    )
    cfg = config.load_config(isolated_home / "config.json", quiet=True)
    assert cfg.environments["permissions"] == {"corp": "sandboxed_bypass", "dev": "yolo"}

    # Positive control: user narrows corp to MORE restrictive "native" -> preserved.
    _write_user_v11(
        isolated_home,
        environments={"permissions": {"corp": "native", "dev": "yolo"}},
    )
    cfg_narrowed = config.load_config(isolated_home / "config.json", quiet=True)
    assert cfg_narrowed.environments["permissions"]["corp"] == "native"
    assert cfg_narrowed.environments["permissions"]["dev"] == "yolo"

    # Negative control: user widens corp to "yolo" -> policy_widening_forbidden.
    _write_user_v11(
        isolated_home,
        environments={"permissions": {"corp": "yolo"}},
    )
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        config.load_config(isolated_home / "config.json", quiet=True)

    # Slot references resolve strictly against root_profile.
    assert agent_config.profile_permission_floor("corp") == "sandboxed_bypass"
    assert agent_config.profile_permission_floor("corp@slot-a") == "sandboxed_bypass"
    assert agent_config.profile_permission_floor("dev") is None
    assert agent_config.is_profile_permissions_locked_native("corp") is False
    agent_config.enforce_profile_permission_lock("corp@slot-a", "sandboxed_bypass")
    agent_config.enforce_profile_permission_lock("corp@slot-a", "native")
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        agent_config.enforce_profile_permission_lock("corp@slot-a", "yolo")

    # Lock corp to native -> sandboxed_bypass and yolo both refused; dev stays unlocked.
    _write_system_v4(
        {
            "locked": ["environments.permissions.corp"],
            "environments": {"permissions": {"corp": "native"}},
        }
    )
    assert agent_config.is_profile_permissions_locked_native("corp") is True
    assert agent_config.is_profile_permissions_locked_native("corp@slot-b") is True
    assert agent_config.is_profile_permissions_locked_native("dev") is False
    for bad_mode in ("sandboxed_bypass", "yolo"):
        _write_user_v11(isolated_home, environments={"permissions": {"corp": bad_mode}})
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            config.load_config(isolated_home / "config.json", quiet=True)

    # Global environments.permissions lock in sys-v4 with corp=sandboxed_bypass:
    # corp can narrow to native, cannot widen to yolo; unlisted dev defaults to native floor.
    _write_system_v4(
        {
            "locked": ["environments.permissions"],
            "environments": {"permissions": {"corp": "sandboxed_bypass"}},
        }
    )
    _write_user_v11(isolated_home, environments={"permissions": {"corp": "native", "dev": "native"}})
    assert config.load_config(isolated_home / "config.json", quiet=True).environments["permissions"]["corp"] == "native"
    _write_user_v11(isolated_home, environments={"permissions": {"dev": "sandboxed_bypass"}})
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        config.load_config(isolated_home / "config.json", quiet=True)

    # Missing value for per-profile lock fails closed.
    _write_system_v4(
        {
            "locked": ["environments.permissions.corp"],
            "environments": {"permissions": {}},
        }
    )
    _write_user_v11(isolated_home)
    with pytest.raises(config.ConfigError, match="^system_environment_lock_missing_value"):
        config.load_config(isolated_home / "config.json", quiet=True)


# ---------------------------------------------------------------------------
# 7. allow_destructive_bypass_in_sandbox (hardened ban & false_wins) & v4 locks
# ---------------------------------------------------------------------------


def test_destructive_bypass_in_sandbox_hardened_ban_and_false_wins(
    isolated_home: Path,
    tmp_path: Path,
) -> None:
    proj_dir = tmp_path / "repo"
    proj_dir.mkdir()
    cfg_path = isolated_home / "config.json"

    # Hardened posture unconditionally refuses explicit allow_destructive_bypass_in_sandbox=true
    # at top-level permissions, environments.sandbox, or projects.<id>.sandbox.
    for hardened_doc in (
        {
            "security_posture": "hardened",
            "permissions": {"allow_destructive_bypass_in_sandbox": True},
        },
        {
            "security_posture": "hardened",
            "environments": {
                "sandbox": {
                    "corp": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": True,
                    }
                }
            },
        },
        {
            "security_posture": "hardened",
            "projects": {
                "demo": {
                    "path": str(proj_dir),
                    "sandbox": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": True,
                    },
                }
            },
        },
    ):
        _write_user_v11(isolated_home, **hardened_doc)
        with pytest.raises(config.ConfigError, match="^destructive_bypass_forbidden_in_hardened"):
            config.load_config(cfg_path, quiet=True)

    # System hardened posture also refuses user opt-in.
    _write_system_v4({"security_posture": "hardened"})
    _write_user_v11(isolated_home, permissions={"allow_destructive_bypass_in_sandbox": True})
    with pytest.raises(config.ConfigError, match="^destructive_bypass_forbidden_in_hardened"):
        config.load_config(cfg_path, quiet=True)
    Path(os.environ["CSK_SYSTEM_CONFIG"]).unlink()

    # false_wins intersection across machine, profile, and project layers (permissive posture).
    _write_user_v11(
        isolated_home,
        permissions={"allow_destructive_bypass_in_sandbox": True},
        environments={
            "sandbox": {
                "optin": {
                    "enabled": True,
                    "workspace_isolation": "clone_or_cow",
                    "allow_destructive_bypass_in_sandbox": True,
                },
                "denied": {
                    "enabled": True,
                    "workspace_isolation": "clone_or_cow",
                    "allow_destructive_bypass_in_sandbox": False,
                },
            }
        },
        projects={
            "p_yes": {
                "path": str(proj_dir),
                "sandbox": {
                    "enabled": True,
                    "workspace_isolation": "clone_or_cow",
                    "allow_destructive_bypass_in_sandbox": True,
                },
            },
            "p_no": {
                "path": str(proj_dir),
                "sandbox": {
                    "enabled": True,
                    "workspace_isolation": "clone_or_cow",
                    "allow_destructive_bypass_in_sandbox": False,
                },
            },
        },
    )
    eff = config.load_config(cfg_path, quiet=True)
    assert config.effective_allow_destructive_bypass_in_sandbox(eff, profile="optin", project_id="p_yes") is True
    assert config.effective_allow_destructive_bypass_in_sandbox(eff, profile="optin@slot1", project_id="p_yes") is True
    assert config.effective_allow_destructive_bypass_in_sandbox(eff, profile="denied", project_id="p_yes") is False
    assert config.effective_allow_destructive_bypass_in_sandbox(eff, profile="optin", project_id="p_no") is False

    # Unlocked system false_wins overrides user true.
    _write_system_v4({"permissions": {"allow_destructive_bypass_in_sandbox": False}})
    eff_sys_false = config.load_config(cfg_path, quiet=True)
    assert eff_sys_false.permissions.allow_destructive_bypass_in_sandbox is False
    assert config.effective_allow_destructive_bypass_in_sandbox(eff_sys_false, profile="optin", project_id="p_yes") is False

    # Locked system false refuses user true with policy_widening_forbidden.
    _write_system_v4(
        {
            "locked": ["permissions.allow_destructive_bypass_in_sandbox"],
            "permissions": {"allow_destructive_bypass_in_sandbox": False},
        }
    )
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        config.load_config(cfg_path, quiet=True)


def test_min_custody_tier_and_v4_system_locks_and_non_leakage(
    isolated_home: Path,
    tmp_path: Path,
) -> None:
    proj_dir = tmp_path / "repo"
    proj_dir.mkdir()
    cfg_path = isolated_home / "config.json"

    # Direct custody tier enforcement helper.
    gateway_config.enforce_min_custody_tier(None)
    gateway_config.enforce_min_custody_tier(gateway_config.CUSTODY_TIER_TIER1)
    for stricter_tier in (gateway_config.CUSTODY_TIER_TIER2, gateway_config.CUSTODY_TIER_TIER3):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.enforce_min_custody_tier(stricter_tier)
        assert exc_info.value.code == "custody_tier_insufficient"

    # System-config-v4 locking security, sandbox, allow_slot_cloning, environments.sandbox, network.chains.
    _write_system_v4(
        {
            "locked": [
                "security.min_custody_tier",
                "sandbox.required_for_bypass",
                "environments.allow_slot_cloning",
                "environments.sandbox",
                "network.chains",
            ],
            "security": {"min_custody_tier": "tier2_app_bound_keychain"},
            "sandbox": {"required_for_bypass": True},
            "environments": {
                "allow_slot_cloning": False,
                "sandbox": {
                    "corp": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
            },
            "network": {
                "gateways": {"corp-gw": {"url": "https://gateway.corp.example"}},
                "chains": {"corp-chain": {"hops": ["corp-gw"]}},
            },
        }
    )

    # Schema-1 user config inherits v4 system policy cleanly and never leaks v4 sections on save.
    cfg_path.write_text(
        json.dumps({"schema_version": 1, "skills_root": str(isolated_home / "skills"), "projects": {}}),
        encoding="utf-8",
    )
    eff = config.load_config(cfg_path, quiet=True)
    assert eff.security_min_custody_tier == "tier2_app_bound_keychain"
    assert eff.sandbox_required_for_bypass is True
    assert eff.allow_slot_cloning is False
    assert eff.environments_sandbox["corp"].enabled is True
    assert eff.environments_sandbox["corp"].workspace_isolation == "clone_or_cow"
    assert "corp-chain" in eff.network.chains
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.enforce_min_custody_tier(eff.security_min_custody_tier)
    assert exc_info.value.code == "custody_tier_insufficient"

    config.save_config(replace(eff, preferred_locale="en"))
    raw_disk = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert raw_disk["schema_version"] == 1
    assert not {"security", "sandbox", "network", "environments"}.intersection(raw_disk)

    # Narrowing min_custody_tier further to tier3 succeeds.
    _write_user_v11(isolated_home, security={"min_custody_tier": "tier3_hardware_non_exportable"})
    assert config.load_config(cfg_path, quiet=True).security_min_custody_tier == "tier3_hardware_non_exportable"

    # Every widening attempt against locked v4 keys raises policy_widening_forbidden.
    for widening_patch in (
        {"security": {"min_custody_tier": "tier1_same_uid_scripting"}},
        {"security": {"min_custody_tier": None}},
        {"sandbox": {"required_for_bypass": False}},
        {"environments": {"allow_slot_cloning": True}},
        {"environments": {"sandbox": {"corp": {"enabled": False, "workspace_isolation": "clone_or_cow"}}}},
        {"environments": {"sandbox": {"corp": {"enabled": True, "workspace_isolation": "ro_git_hooks"}}}},
        {"environments": {"sandbox": {"corp": {"enabled": True, "workspace_isolation": "clone_or_cow", "allow_destructive_bypass_in_sandbox": True}}}},
        {
            "projects": {
                "app": {
                    "path": str(proj_dir),
                    "default_profile": "corp",
                    "sandbox": {"enabled": False, "workspace_isolation": "ro_git_hooks"},
                }
            }
        },
        {"network": {"chains": {"user-chain": {"hops": ["corp-gw"]}}}},
        {"network": {"gateways": {"corp-chain": {"url": "https://rogue.example"}}}},
    ):
        _write_user_v11(isolated_home, **widening_patch)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            config.load_config(cfg_path, quiet=True)


# ---------------------------------------------------------------------------
# 8. Exit code registration for all v0.27.0 machine codes
# ---------------------------------------------------------------------------


def test_v027_exit_code_classification() -> None:
    expected: dict[str, int] = {
        "custody_tier_insufficient": exit_codes.EXIT_POLICY,
        "gateway_chain_invalid": exit_codes.EXIT_POLICY,
        "gateway_chain_cycle": exit_codes.EXIT_POLICY,
        "gateway_chain_binding_mismatch": exit_codes.EXIT_DRIFT,
        "launch_digest_mismatch": exit_codes.EXIT_DRIFT,
        "gateway_chain_broken": exit_codes.EXIT_LOCK,
        "gateway_pool_holders_active": exit_codes.EXIT_LOCK,
        "slot_auth_mode_unsupported": exit_codes.EXIT_POLICY,
        "sandbox_required_for_bypass": exit_codes.EXIT_POLICY,
        "destructive_bypass_forbidden_in_hardened": exit_codes.EXIT_POLICY,
        "containment_unavailable": exit_codes.EXIT_POLICY,
    }
    for code, exit_code in expected.items():
        assert exit_codes.classify_code(code) == exit_code, code
        assert exit_codes.extract_error_code(ValueError(f"{code}: detail")) == code
        assert exit_codes.classify_exception(ValueError(f"{code}: detail")) == (exit_code, code)
