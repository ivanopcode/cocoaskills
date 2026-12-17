"""Regression guards for option scanning, runtime route floors, harness restrictions, login URLs, and headless fast-exit."""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import textwrap
import time
import tomllib
from typing import Any

import pytest

from csk import (
    agent_config,
    agent_env,
    agent_env_seeds,
    agent_login,
    agent_models,
    agent_process_lease,
    agent_run,
    cli,
    config,
    gateway_config,
    model_backend,
    station_hooks,
    station_runtime,
    station_store,
)


def _write_exec(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(body), encoding="utf-8")
    path.chmod(0o755)
    return path


def _sample_gateway_dict(gw_id: str = "corp-gw") -> dict[str, Any]:
    return {
        "url": "https://gw.corp.example",
        "auth": {"mode": "none"},
        "provider_prefixes": {
            "anthropic": "/v1/anthropic",
            "openai": "/v1/openai",
            "chatgpt_codex": "/v1/chatgpt",
            "openrouter": "/v1/openrouter",
            "antigravity": "/v1/agy",
        },
        "connect_relay": {
            "broker_url": "https://connect-broker.corp.example",
            "auth_username": "csk",
            "login_allowed_hosts": ["idp.corp.example"],
            "run_allowed_hosts": ["api.github.com"],
            "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
            "unlisted_hosts": "refuse",
            "require_zone_echo": True,
            "zone_header": "X-Corp-Zone",
            "zone_value": "eng-dev",
        },
    }


def _sample_gateway_profile(gw_id: str = "corp-gw") -> gateway_config.GatewayProfile:
    return gateway_config.parse_gateway_profile(gw_id, _sample_gateway_dict(gw_id))


def _live_binding(gw: gateway_config.GatewayProfile, tmp_path: Path) -> model_backend.GatewaySessionBinding:
    sdir = tmp_path / "gw-session"
    sdir.mkdir(parents=True, exist_ok=True)
    os.chmod(sdir, 0o700)
    return model_backend.GatewaySessionBinding(
        gateway=gw,
        proxy_port=43211,
        proxy_cap="a" * 64,
        connect_port=43212,
        connect_cap="b" * 64,
        session_dir=sdir,
    )


def _setup_isolated_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    harnesses: tuple[str, ...] = ("codex", "claude", "pi", "opencode", "agy"),
    network_cfg: dict[str, Any] | None = None,
    projects: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    base = tmp_path.resolve()
    home = base / "user-home"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    mgr = base / "csk-home"
    mgr.mkdir(mode=0o700, parents=True, exist_ok=True)
    bin_dir = base / "bin"
    bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for exe_name in ("claude", "codex", "pi", "opencode", "agy", "muse"):
        _write_exec(bin_dir, exe_name, "import sys\nsys.exit(0)\n")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CSK_CONFIG", str(mgr / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(base / "absent-system.json"))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', os.defpath)}")

    src = base / "role-dev"
    src.mkdir(exist_ok=True)
    (src / "agent-context.json").write_text(
        json.dumps({"schema_version": 1, "name": "dev", "version": "1.0.0"}),
        encoding="utf-8",
    )
    assert cli.main(["profile", "install", str(src)]) == 0
    for short in harnesses:
        assert cli.main(["env", "repair", "--harness", short, "--profile", "dev"]) == 0

    if network_cfg is not None or projects is not None:
        cfg_file = mgr / "config.json"
        if cfg_file.exists():
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
        else:
            data = {
                "schema_version": config.LATEST_SCHEMA_VERSION,
                "skills_root": str(mgr / "skills"),
                "projects": {},
            }
        data["schema_version"] = config.LATEST_SCHEMA_VERSION
        data.setdefault("skills_root", str(mgr / "skills"))
        if projects is not None:
            data["projects"] = projects
        else:
            data.setdefault("projects", {})
        if network_cfg is not None:
            data["network"] = network_cfg
        cfg_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return mgr, bin_dir


# ---------------------------------------------------------------------------
# 1. Option-scanner bypass closures (pi, clustered short flags, Claude, OpenCode)
# ---------------------------------------------------------------------------


def test_pi_never_stops_at_double_dash_and_approve_flag_parsing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "-m" not in model_backend._PI_VALUE_SHORT_FLAGS
    assert model_backend.split_harness_options("pi", ["-p", "--no-session", "--", "--approve", "hi"]) == (
        ["-p", "--no-session", "--", "--approve", "hi"],
        [],
    )
    assert model_backend.split_harness_options("pi", ["--", "-pa=1"]) == (["--", "-pa=1"], [])

    # _pi_token_is_approve_flag splits on '=' before inspecting short-flag clusters.
    for bad_tok in ("-a", "-a=1", "--approve", "--approve=true", "-pa", "-pa=1", "-va=1"):
        assert model_backend._pi_token_is_approve_flag(bad_tok) is True, bad_tok
    for ok_tok in ("-p", "-p=a", "-na", "-na=1", "-nalpha", "-nalpha=1", "-talpha", "-ealpha", "-xtalpha"):
        assert model_backend._pi_token_is_approve_flag(ok_tok) is False, ok_tok

    if os.name != "posix":
        return

    mgr, _ = _setup_isolated_env(
        tmp_path,
        monkeypatch,
        harnesses=("pi",),
        network_cfg={"route": "gateway", "gateway": "corp-gw", "gateways": {"corp-gw": _sample_gateway_dict()}},
    )
    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path)
    pi_frag = agent_env.resolve_environment(mgr, "pi", "dev", repair=False)
    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    for bad_args, expected_code in (
        (["-p", "--no-session", "--", "--approve", "hi"], "environment_native_flag_forbidden"),
        (["-p", "--no-session", "--", "-a", "hi"], "environment_native_flag_forbidden"),
        (["-p", "--no-session", "--", "-pa=1", "hi"], "environment_native_flag_forbidden"),
        (["-m", "-a"], "environment_native_flag_forbidden"),
        (["--", "--api-key", "sk-evil"], "environment_native_flag_forbidden"),
        (["--", "--provider", "evil"], "environment_provider_override_forbidden"),
    ):
        with pytest.raises(ValueError, match=f"^{expected_code}$"):
            agent_run.plan(mgr, pi_frag, native_args=bad_args, offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_info:
            model_backend.bind_model_backend(
                "pi",
                ["/usr/bin/pi", *bad_args],
                {},
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
        assert exc_info.value.code == expected_code, bad_args

    # Positive control: safe pi arguments with '--' and '-nalpha' succeed.
    ok_plan = agent_run.plan(mgr, pi_frag, native_args=["-p", "--no-session", "-nalpha", "--", "hello"], offline=True)
    assert "-nalpha" in ok_plan.argv


def test_claude_clustered_short_flags_and_value_flags_scanner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_claude_flags = {
        "--teammate-mode",
        "--resume",
        "-r",
        "--debug",
        "-d",
        "--worktree",
        "-w",
        "--from-pr",
        "--name",
        "-n",
    }
    assert expected_claude_flags <= model_backend._CLAUDE_VALUE_FLAGS

    # Clustered value short flags and unknown short flags/clusters consume '--' (fail closed).
    for smuggled in (
        ["-pn", "--", "--permission-mode", "bypassPermissions", "hi"],
        ["-pr", "--", "--permission-mode", "bypassPermissions"],
        ["-pd", "--", "--permission-mode", "bypassPermissions"],
        ["-pw", "--", "--permission-mode", "bypassPermissions"],
        ["-np", "--", "--permission-mode", "bypassPermissions"],
        ["-x", "--", "--permission-mode", "bypassPermissions"],
        ["-px", "--", "--permission-mode", "bypassPermissions"],
        ["-pn", "-n", "-m", "--", "--permission-mode", "bypassPermissions"],
        ["--debug", "--model", "--", "--permission-mode", "bypassPermissions"],
        ["-pd", "--model", "--", "--permission-mode", "bypassPermissions"],
        ["--teammate-mode", "--", "--permission-mode", "bypassPermissions"],
        ["--resume", "--", "--permission-mode", "bypassPermissions"],
        ["-r", "--", "--permission-mode", "bypassPermissions"],
        ["--debug", "--", "--permission-mode", "bypassPermissions"],
        ["-d", "--", "--permission-mode", "bypassPermissions"],
        ["--worktree", "--", "--permission-mode", "bypassPermissions"],
        ["-w", "--", "--permission-mode", "bypassPermissions"],
        ["--from-pr", "--", "--permission-mode", "bypassPermissions"],
        ["--name", "--", "--permission-mode", "bypassPermissions"],
        ["-n", "--", "--permission-mode", "bypassPermissions"],
    ):
        opts, post = model_backend.split_harness_options("claude_code", smuggled)
        assert opts == smuggled and post == [], smuggled

    # Positive controls: known boolean short flags and completed clusters still terminate at '--'.
    assert model_backend.split_harness_options("claude_code", ["-p", "--", "--settings", "lit"]) == (
        ["-p"],
        ["--", "--settings", "lit"],
    )
    assert model_backend.split_harness_options("claude_code", ["-pc", "--", "--settings", "lit"]) == (
        ["-pc"],
        ["--", "--settings", "lit"],
    )
    assert model_backend.split_harness_options("claude_code", ["-pn", "my-session", "--", "--settings", "lit"]) == (
        ["-pn", "my-session"],
        ["--", "--settings", "lit"],
    )

    if os.name != "posix":
        return

    mgr, _ = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("claude",))
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    locked_claude = {**claude_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}

    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.plan(
            mgr,
            locked_claude,
            native_args=["-pn", "--", "--permission-mode", "bypassPermissions", "hi"],
            offline=True,
        )
    with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
        agent_run.plan(mgr, claude_frag, native_args=["-pn", "--", "--settings", "/tmp/evil.json"], offline=True)
    with pytest.raises(model_backend.ModelBackendError) as exc_mb:
        model_backend.bind_model_backend(
            "claude_code",
            ["/usr/bin/claude", "-pn", "--", "--settings", "/tmp/evil.json"],
            {},
            offline=True,
        )
    assert exc_mb.value.code == "environment_native_flag_forbidden"

    # Positive control: known boolean cluster '-pc' before '--' allows literal prompt text.
    ok_plan = agent_run.plan(mgr, locked_claude, native_args=["-pc", "--", "--permission-mode", "bypassPermissions"], offline=True)
    assert list(ok_plan.argv[-3:]) == ["--", "--permission-mode", "bypassPermissions"]


def test_opencode_boolean_c_and_value_flags_scanner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "-c" not in model_backend._OPENCODE_VALUE_FLAGS
    assert {
        "-p",
        "--password",
        "-u",
        "--username",
        "--prompt",
        "--mdns-domain",
        "--cors",
        "--replay-limit",
    } <= model_backend._OPENCODE_VALUE_FLAGS

    # `-c` is boolean (`--continue`), so `opencode run -c -m prov/m` extracts and rewrites `-m`.
    models = model_backend._extract_opencode_argv_models(["/usr/bin/opencode", "run", "-c", "-m", "corp_oa/gpt-5.4"])
    assert models == ["corp_oa/gpt-5.4"]
    rewritten, opaque = model_backend._rewrite_opencode_argv_model(
        ["/usr/bin/opencode", "run", "-c", "-m", "corp_oa/gpt-5.4"],
        {"corp_oa": "csk_gw_0123456789abcdef"},
    )
    assert opaque == "csk_gw_0123456789abcdef"
    assert rewritten == ["/usr/bin/opencode", "run", "-c", "-m", "csk_gw_0123456789abcdef/gpt-5.4"]

    # Clustered `-cm` also extracts and rewrites the model argument.
    rewritten_cluster, opaque_cluster = model_backend._rewrite_opencode_argv_model(
        ["/usr/bin/opencode", "run", "-cm", "corp_oa/gpt-5.4"],
        {"corp_oa": "csk_gw_0123456789abcdef"},
    )
    assert opaque_cluster == "csk_gw_0123456789abcdef"
    assert rewritten_cluster == ["/usr/bin/opencode", "run", "-cm", "csk_gw_0123456789abcdef/gpt-5.4"]

    # Value flags and clusters consume '--' so `--auto` cannot be smuggled past `--`.
    for smuggled in (
        ["run", "-cm", "--", "--auto"],
        ["run", "-cs", "--", "--auto"],
        ["run", "-cf", "--", "--auto"],
        ["run", "-cp", "--", "--auto"],
        ["run", "-cu", "--", "--auto"],
        ["run", "-p", "--", "--auto"],
        ["run", "--password", "--", "--auto"],
        ["run", "-u", "--", "--auto"],
        ["run", "--username", "--", "--auto"],
        ["run", "--prompt", "--", "--auto"],
        ["run", "--mdns-domain", "--", "--auto"],
        ["run", "--cors", "--", "--auto"],
        ["run", "--replay-limit", "--", "--auto"],
        ["run", "-x", "--", "--auto"],
    ):
        opts, post = model_backend.split_harness_options("opencode", smuggled)
        assert opts == smuggled and post == [], smuggled

    # Positive control: boolean `-c` before `--` still stops at `--`.
    assert model_backend.split_harness_options("opencode", ["run", "-c", "--", "--auto"]) == (
        ["run", "-c"],
        ["--", "--auto"],
    )

    if os.name != "posix":
        return

    mgr, _ = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("opencode",))
    oc_frag = agent_env.resolve_environment(mgr, "opencode", "dev", repair=False)
    with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
        agent_run.plan(mgr, oc_frag, native_args=["run", "-cm", "--", "--auto"], offline=True)
    ok_plan = agent_run.plan(mgr, oc_frag, native_args=["run", "-c", "--", "--auto"], offline=True)
    assert list(ok_plan.argv[-2:]) == ["--", "--auto"]


def test_agent_models_and_station_hooks_use_split_harness_options() -> None:
    assert (
        agent_models._option(["--title", "--", "--model", "corp_oa/gpt-5.4"], ("--model", "-m"), env_id="opencode")
        == "corp_oa/gpt-5.4"
    )
    assert (
        agent_models._option(["-c", "-m", "corp_oa/gpt-5.4"], ("--model", "-m"), env_id="opencode")
        == "corp_oa/gpt-5.4"
    )
    assert (
        agent_models._option(["-pn", "--", "--model", "claude-opus-4-6"], ("--model", "-m"), env_id="claude_code")
        == "claude-opus-4-6"
    )
    assert (
        agent_models._option(["-p", "--no-session", "--", "--model", "gpt-5.4"], ("--model", "-m"), env_id="pi")
        == "gpt-5.4"
    )
    assert (
        agent_models._option(["--verbose", "--", "--model", "lit"], ("--model", "-m"), env_id="claude_code") is None
    )
    assert (
        agent_models._codex_model_provider_setting(["-m", "--", "-c", 'model_provider="evil"'])
        == 'model_provider="evil"'
    )
    assert (
        agent_models._codex_model_provider_setting(["--model", "gpt-5.4", "--", "-c", 'model_provider="lit"']) is None
    )

    assert station_hooks._find_claude_settings_args(
        ["claude", "-pn", "--", "--settings", "/abs/managed.json"]
    ) == ["/abs/managed.json"]
    assert station_hooks._find_claude_settings_args(
        ["claude", "--name", "--", "--settings", "/abs/managed.json"]
    ) == ["/abs/managed.json"]
    assert station_hooks._find_claude_settings_args(
        ["claude", "--verbose", "--", "--settings", "literal"]
    ) == []


# ---------------------------------------------------------------------------
# 2. Runtime route floor wiring & "proxy" alias parity
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
@pytest.mark.parametrize("floor_value", ["gateway", "proxy"])
def test_runtime_system_route_floor_enforced_without_locks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    floor_value: str,
) -> None:
    proj_dir = tmp_path / "repo"
    proj_dir.mkdir()
    mgr, _ = _setup_isolated_env(
        tmp_path,
        monkeypatch,
        harnesses=("claude",),
        network_cfg={"gateways": {"corp-gw": _sample_gateway_dict()}},
        projects={"demo": {"path": str(proj_dir), "agents": [], "gateway": "direct"}},
    )
    base_cfg = config.load_config(mgr / "config.json", quiet=True)
    # No system locks at all — enforcement comes purely from system_route_floor!
    assert not agent_config.system_locks()

    floored_with_gw = dataclasses.replace(
        base_cfg,
        network=dataclasses.replace(
            base_cfg.network,
            route=floor_value,
            gateway="corp-gw",
            system_route_floor=floor_value,
        ),
    )
    floored_empty_gw = dataclasses.replace(
        base_cfg,
        network=dataclasses.replace(
            base_cfg.network,
            route=floor_value,
            gateway=None,
            gateways={},
            system_route_floor=floor_value,
        ),
    )

    # 1. agent_run._resolve_effective_network_route refuses direct/auto overrides with or without gateways.
    for test_cfg in (floored_with_gw, floored_empty_gw):
        direct_calls: tuple[tuple[str, dict[str, Any]], ...] = (
            ("cli_gateway=direct", {"cli_gateway": "direct"}),
            ("cli_route=direct", {"cli_route": "direct"}),
            ("cli_route=auto", {"cli_route": "auto"}),
            ("profile_gateway=direct", {"profile_gateway": "direct"}),
            ("project_id=demo", {"project_id": "demo"}),
        )
        for label, call_kw in direct_calls:
            with pytest.raises(gateway_config.GatewayConfigError) as exc_run:
                agent_run._resolve_effective_network_route(test_cfg, **call_kw)
            assert exc_run.value.code == "policy_widening_forbidden", (floor_value, label)

    # _resolve_active_gateway ignores lower-layer direct overrides under system_route_floor.
    assert agent_run._resolve_active_gateway(floored_with_gw, project_id="demo", profile_gateway="direct") is True

    # Positive control: non-direct resolution succeeds cleanly for both "gateway" and "proxy" floors.
    resolved = agent_run._resolve_effective_network_route(floored_with_gw)
    assert resolved.route == "gateway"
    assert resolved.gateway_id == "corp-gw"

    # 2. agent_login.login() enforces policy_widening_forbidden on cli_gateway="direct" and profile_gateway="direct".
    monkeypatch.setattr(agent_login, "is_non_interactive", lambda **_kw: False)
    monkeypatch.setattr(config, "load_config", lambda *_a, **_kw: floored_with_gw)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_login_cli:
        agent_login.login(mgr, "claude", profile="dev", gateway="direct")
    assert exc_login_cli.value.code == "policy_widening_forbidden"

    monkeypatch.setattr(agent_login, "load_profile", lambda *_a, **_kw: {"gateway": "direct"})
    with pytest.raises(gateway_config.GatewayConfigError) as exc_login_prof:
        agent_login.login(mgr, "claude", profile="dev")
    assert exc_login_prof.value.code == "policy_widening_forbidden"

    # 3. station_runtime.resolve_station_network_route() enforces policy_widening_forbidden on profile/project direct.
    monkeypatch.setattr(station_runtime, "_load_station_machine_config", lambda *_a, **_kw: floored_with_gw)
    monkeypatch.setattr(station_runtime, "load_profile", lambda *_a, **_kw: {"gateway": "direct"})
    rec_profile = {"profile": "dev", "project": str(tmp_path / "other"), "agent": {"env_id": "claude_code"}}
    with pytest.raises(gateway_config.GatewayConfigError) as exc_st_prof:
        station_runtime.resolve_station_network_route(mgr, rec_profile)
    assert exc_st_prof.value.code == "policy_widening_forbidden"

    monkeypatch.setattr(station_runtime, "load_profile", lambda *_a, **_kw: {})
    rec_proj = {"profile": "dev", "project": str(proj_dir), "agent": {"env_id": "claude_code"}}
    with pytest.raises(gateway_config.GatewayConfigError) as exc_st_proj:
        station_runtime.resolve_station_network_route(mgr, rec_proj)
    assert exc_st_proj.value.code == "policy_widening_forbidden"


# ---------------------------------------------------------------------------
# 3. Codex 0.177+ & Claude 2.1.346 residual guards
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_codex_dotted_keys_subcommands_flags_and_claude_remote_control(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _ = _setup_isolated_env(
        tmp_path,
        monkeypatch,
        harnesses=("codex", "claude"),
        network_cfg={"route": "gateway", "gateway": "corp-gw", "gateways": {"corp-gw": _sample_gateway_dict()}},
    )
    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path)
    local = model_backend.LocalModelBinding(
        model_id="qwen-32b",
        proxy_port=43305,
        proxy_cap="c" * 64,
        wire_api="responses",
    )
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=False)
    locked_codex = {**codex_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)

    # 3a. Dotted keys under approval_policy / sandbox_mode rejected everywhere.
    dotted_cases = (
        ["-c", 'approval_policy.reject="never"'],
        ["-c", "approval_policy.reject=true"],
        ["-c", '"approval_policy"."reject"="never"'],
        ["-c", 'sandbox_mode.type="danger-full-access"'],
        ["-c", "sandbox_mode.network_access=true"],
    )
    for bad_args in dotted_cases:
        with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_args, cli_gateway="direct", offline=True)
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.plan(mgr, locked_codex, native_args=bad_args, cli_gateway="direct", offline=True)
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run._mode(locked_codex, None, None, bad_args)
        with pytest.raises(model_backend.ModelBackendError) as exc_mb:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", *bad_args],
                {},
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_mb.value.code == "environment_native_config_forbidden", bad_args

    # Positive control: non-dotted safe values still work.
    ok_codex = agent_run.plan(
        mgr,
        locked_codex,
        native_args=["-c", 'approval_policy="on-request"', "-c", 'sandbox_mode="workspace-write"'],
        cli_gateway="direct",
        offline=True,
    )
    assert 'approval_policy="on-request"' in ok_codex.argv

    # 3b. Subcommand aliases {"e", "review", "fork", "agents"} place --no-daemon before subcommand.
    assert {"e", "review", "fork", "agents"} <= model_backend._CODEX_SUBCOMMANDS
    for subcmd in ("e", "review", "fork", "agents"):
        adapted = model_backend.bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex", subcmd, "--skip-git-repo-check", "hi"],
            {},
            gateway_binding=binding,
            codex_help_probe=lambda _exe: "      --no-daemon\n",
        )
        assert "--no-daemon" in adapted.argv
        assert adapted.argv.index("--no-daemon") < adapted.argv.index(subcmd), adapted.argv
        adapted.cleanup()

    adapted_with_leading = model_backend.bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "-m", "gpt-5.4", "e", "--skip-git-repo-check", "hi"],
        {},
        gateway_binding=binding,
        codex_help_probe=lambda _exe: "      --no-daemon\n",
    )
    assert adapted_with_leading.argv.index("--no-daemon") < adapted_with_leading.argv.index("e")
    adapted_with_leading.cleanup()

    # 3c. Codex remote-control / exec-server and Claude --remote-control blocked (detached AND managed).
    for subcmd_args in (
        ["remote-control"],
        ["exec-server"],
        ["-m", "gpt-5.4", "remote-control"],
        ["-m", "--", "exec-server"],
    ):
        ns = argparse.Namespace(
            harness="codex",
            profile="dev",
            model=None,
            effort=None,
            permissions=None,
            native_args=subcmd_args,
            system_prompt=True,
            mcp=True,
            no_defaults=True,
            station=None,
            cwd=str(tmp_path),
            check=True,
            json=False,
            extra_env=[],
            gateway="direct",
            backend=None,
            allow_destructive_bypass=False,
        )
        with pytest.raises(ValueError, match=r"^environment_detached_lease_unverified$"):
            agent_run.run(ns)
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=subcmd_args, cli_gateway="direct", offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_sub_gw:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", *subcmd_args],
                {},
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_sub_gw.value.code == "environment_native_flag_forbidden", subcmd_args
        with pytest.raises(model_backend.ModelBackendError) as exc_sub_loc:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", *subcmd_args],
                {},
                local_binding=local,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_sub_loc.value.code == "environment_native_flag_forbidden", subcmd_args

    # Positive control: prompt mentioning remote-control/exec-server after `exec` or `--` is allowed.
    ok_exec = agent_run.plan(mgr, codex_frag, native_args=["exec", "explain remote-control"], offline=True)
    assert list(ok_exec.argv[-2:]) == ["exec", "explain remote-control"]
    ok_sep = agent_run.plan(mgr, codex_frag, native_args=["--", "exec-server"], offline=True)
    assert list(ok_sep.argv[-2:]) == ["--", "exec-server"]

    for claude_rc_args in (["--remote-control"], ["--remote-control=sess"], ["-pn", "--", "--remote-control"]):
        ns_cl = argparse.Namespace(
            harness="claude",
            profile="dev",
            model=None,
            effort=None,
            permissions=None,
            native_args=claude_rc_args,
            system_prompt=True,
            mcp=True,
            no_defaults=True,
            station=None,
            cwd=str(tmp_path),
            check=True,
            json=False,
            extra_env=[],
            gateway="direct",
            backend=None,
            allow_destructive_bypass=False,
        )
        with pytest.raises(ValueError, match=r"^environment_detached_lease_unverified$"):
            agent_run.run(ns_cl)
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, claude_frag, native_args=claude_rc_args, cli_gateway="direct", offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_cl_dir:
            model_backend.bind_model_backend(
                "claude_code",
                ["/usr/bin/claude", *claude_rc_args],
                {},
                offline=True,
            )
        assert exc_cl_dir.value.code == "environment_native_flag_forbidden", claude_rc_args
        with pytest.raises(model_backend.ModelBackendError) as exc_cl_gw:
            model_backend.bind_model_backend(
                "claude_code",
                ["/usr/bin/claude", *claude_rc_args],
                {},
                gateway_binding=binding,
                offline=True,
            )
        assert exc_cl_gw.value.code == "environment_native_flag_forbidden", claude_rc_args

    # Positive control: `--remote-control` after unconsumed `--` is literal prompt data.
    ok_cl_lit = agent_run.plan(
        mgr,
        claude_frag,
        native_args=["--verbose", "--", "--remote-control"],
        cli_gateway="direct",
        offline=True,
    )
    assert list(ok_cl_lit.argv[-2:]) == ["--", "--remote-control"]

    # 3d. --ignore-user-config and --ignore-rules blocked under managed backends; --trust blocked when locked.
    for managed_flag in ("--ignore-user-config", "--ignore-rules"):
        assert managed_flag in model_backend._CODEX_MANAGED_FORBIDDEN_FLAGS
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=["exec", managed_flag], offline=True)
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=["exec", managed_flag], local_binding=local, offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_ign_gw:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", "exec", managed_flag],
                {},
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_ign_gw.value.code == "environment_native_flag_forbidden", managed_flag
        with pytest.raises(model_backend.ModelBackendError) as exc_ign_loc:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", "exec", managed_flag],
                {},
                local_binding=local,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_ign_loc.value.code == "environment_native_flag_forbidden", managed_flag

    # Positive control: direct unlocked mode permits --ignore-rules and --trust.
    ok_direct_rules = agent_run.plan(
        mgr,
        codex_frag,
        native_args=["exec", "--ignore-rules", "--trust"],
        cli_gateway="direct",
        offline=True,
    )
    assert "--ignore-rules" in ok_direct_rules.argv and "--trust" in ok_direct_rules.argv

    for trust_args in (["--trust"], ["--trust=true"], ["exec", "--trust"], ["-m", "--", "--trust"]):
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.plan(mgr, locked_codex, native_args=trust_args, cli_gateway="direct", offline=True)
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run._mode(locked_codex, None, None, trust_args)

    # 3e. --enable / --disable blocked unconditionally (even direct, unlocked, permissive, no providers).
    for feat_args in (["--enable", "foo"], ["--enable=foo"], ["--disable", "bar"], ["--disable=bar"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=feat_args, cli_gateway="direct", offline=True)

    # 3f. --remote / --remote-auth-token-env / --cloud / --env gated on active_gateway|has_providers|hardened|effective_locked.
    gated_cases = (
        ["--remote", "ws://127.0.0.1:9999"],
        ["--remote-auth-token-env", "MY_TOKEN"],
        ["--cloud"],
        ["--env", "env_123"],
    )
    for gated_args in gated_cases:
        # Allowed when all four conditions are False.
        agent_run._check_native_overrides(
            "codex_cli",
            codex_frag,
            gated_args,
            [],
            system_prompt=False,
            has_providers=False,
            hardened=False,
            active_gateway=False,
            locked_perms=False,
        )
        # Refused when ANY one of the four is True.
        for trigger in (
            {"active_gateway": True},
            {"has_providers": True},
            {"hardened": True},
            {"locked_perms": True},
        ):
            opts: dict[str, Any] = {
                "system_prompt": False,
                "has_providers": False,
                "hardened": False,
                "active_gateway": False,
                "locked_perms": False,
            }
            opts.update(trigger)
            with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
                agent_run._check_native_overrides("codex_cli", codex_frag, gated_args, [], **opts)

    # 3g. --approve-for-me and --dangerously-bypass-hook-trust mirrored in _CODEX_MANAGED_FORBIDDEN_FLAGS.
    assert "--approve-for-me" in model_backend._CODEX_MANAGED_FORBIDDEN_FLAGS
    assert "--dangerously-bypass-hook-trust" in model_backend._CODEX_MANAGED_FORBIDDEN_FLAGS
    for bypass_flag in ("--approve-for-me", "--dangerously-bypass-hook-trust"):
        with pytest.raises(model_backend.ModelBackendError) as exc_bp_gw:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", bypass_flag],
                {},
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_bp_gw.value.code == "environment_native_flag_forbidden", bypass_flag
        with pytest.raises(model_backend.ModelBackendError) as exc_bp_loc:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", bypass_flag],
                {},
                local_binding=local,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_bp_loc.value.code == "environment_native_flag_forbidden", bypass_flag


# ---------------------------------------------------------------------------
# 4. Login URL trailing-dot and wildcard xn-- punycode guards
# ---------------------------------------------------------------------------


def test_validate_login_browser_url_trailing_dot_and_punycode_wildcard_guard() -> None:
    # Trailing dot explicitly rejected even if host would otherwise be allowed.
    for trailing_dot_url in (
        "https://idp.corp.example./oauth/authorize",
        "https://idp.corp.example.:443/oauth/authorize",
    ):
        with pytest.raises(ValueError, match=r"^gateway_browser_url_invalid$"):
            agent_login.validate_login_browser_url(
                trailing_dot_url,
                login_allowed_hosts=("idp.corp.example", ".corp.example"),
            )

    # Labels starting with xn-- are NEVER admitted via wildcard suffix rules.
    for wildcard_rules in ((".corp.example",), ("*.corp.example",), (".xn--corp-9fa.example",)):
        for puny_url in (
            "https://xn--80ak6aa92e.corp.example/login",
            "https://sub.xn--corp-9fa.example/login",
        ):
            with pytest.raises(ValueError, match=r"^gateway_login_host_not_allowed$"):
                agent_login.validate_login_browser_url(puny_url, login_allowed_hosts=wildcard_rules)

    # Blocked xn-- host still reports gateway_host_blocked when not exact-allowed.
    with pytest.raises(ValueError, match=r"^gateway_host_blocked$"):
        agent_login.validate_login_browser_url(
            "https://xn--80ak6aa92e.corp.example/login",
            login_allowed_hosts=(".corp.example",),
            blocked_hosts=(".corp.example",),
        )

    # Positive control: exact verbatim entry in login_allowed_hosts admits the punycode host.
    exact_url = "https://xn--idp-9fa.corp.example/oauth/authorize"
    assert (
        agent_login.validate_login_browser_url(
            exact_url,
            login_allowed_hosts=("xn--idp-9fa.corp.example",),
        )
        == exact_url
    )


# ---------------------------------------------------------------------------
# 5. TOML U+007F escape & Headless.deliver() fast-exit bounded stdout drain
# ---------------------------------------------------------------------------


def test_agent_env_seeds_toml_escapes_del_character() -> None:
    doc = {
        "key\x7f": "val\x7f",
        "section": {
            "nested\x7fkey": "hello\x7fworld",
            "items": ["a\x7fb"],
        },
    }
    rendered = agent_env_seeds.dumps_toml(doc)
    assert "\x7f" not in rendered
    assert "\\u007f" in rendered
    parsed = tomllib.loads(rendered)
    assert parsed == doc


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipes and process groups required")
def test_headless_fast_exit_kills_grandchild_and_drains_stdout_without_blocking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Direct unit check: _drain_stdout_bounded never blocks when write end remains open.
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, b"partial-data")
        t0 = time.monotonic()
        with os.fdopen(r_fd, "rb", buffering=0) as r_stream:
            drained = station_runtime._drain_stdout_bounded(r_stream, max_bytes=1024, timeout=0.15)
        elapsed = time.monotonic() - t0
        assert drained == b"partial-data"
        assert elapsed < 1.5
    finally:
        os.close(w_fd)

    # 2. Full Headless.deliver() fast-exit PoC: child spawns a long-lived grandchild holding
    #    stdout open and exits immediately; deliver() must kill the process group, drain
    #    the receipt without hanging, and leave the grandchild dead.
    mgr, bin_dir = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("claude",))
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    proj = tmp_path / "proj"
    proj.mkdir()
    git_env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    subprocess.run(["git", "init", "-q", str(proj)], env=git_env, check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(proj),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@corp.example",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "init",
        ],
        env=git_env,
        check=True,
    )
    assert (
        cli.main(
            [
                "station",
                "create",
                "st-gc",
                "--agent",
                "claude_code",
                "--kind",
                "cli",
                "--runtime",
                "headless-resume",
                "--project",
                str(proj),
                "--profile",
                "dev",
                "--mail",
                "none",
            ]
        )
        == 0
    )
    st_dir = mgr / "stations" / "st-gc"
    rec = station_store.load(st_dir)
    pid_file = tmp_path / "grandchild.pid"
    res_file = agent_env._state(mgr, "dev", "claude_code") / "station-reservation"

    _write_exec(
        bin_dir,
        "claude",
        f"""
        import json, subprocess, sys
        gc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=sys.stdout,
            stderr=subprocess.DEVNULL,
        )
        with open({str(pid_file)!r}, "w", encoding="utf-8") as fh:
            fh.write(str(gc.pid))
        print(json.dumps({{"type": "result", "subtype": "success", "is_error": False, "session_id": "sess-gc-ok"}}), flush=True)
        sys.exit(0)
        """,
    )

    def _wait_child_exit_and_raise(root: Path, fragment: dict[str, Any], pid: int, *_a: Any, **_kw: Any) -> None:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if pid_file.exists():
                stat_path = Path("/proc") / str(pid) / "stat"
                if not stat_path.exists():
                    break
                tail = stat_path.read_bytes().rpartition(b")")[2].split()
                if tail and tail[0] in (b"Z", b"X", b"x"):
                    break
            time.sleep(0.01)
        raise ValueError("environment_lease_release_unconfirmed")

    gc_pid: int | None = None
    try:
        with agent_env.home_lease(mgr, "claude_code", "dev") as lease_fd:
            headless = station_runtime.Headless(rec, claude_frag, st_dir, lease_fd)
            monkeypatch.setattr(agent_process_lease, "bind_process", _wait_child_exit_and_raise)
            t_start = time.monotonic()
            sid = headless.deliver("hello", "next_turn", None)
            duration = time.monotonic() - t_start
            assert sid == "sess-gc-ok"
            assert duration < 4.0
            assert not res_file.exists()
            assert headless.status() == "idle"
        assert pid_file.exists()
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Confirm the grandchild process was terminated by Headless._terminate().
        alive = True
        for _ in range(20):
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        assert not alive, f"grandchild pid {gc_pid} survived fast-exit termination"
    finally:
        if gc_pid is not None:
            try:
                os.kill(gc_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
