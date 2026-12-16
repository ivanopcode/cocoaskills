"""Iteration-2 Commit A regression tests for runtime guards, option scanning, NO_PROXY wiring, and stations.

Covers:
  - Codex 0.177+ TOML multiline value parsing, _mode() assignment forwarding, permission bypass flags
    (--approve-for-me, --dangerously-bypass-hook-trust), managed bypass flags (--enable, --disable,
    --remote, --remote-auth-token-env, --cloud, --env), consistent --oss/--local-provider refusal,
    synchronized blocked config keys (features, mcp_servers, projects, profiles), empty key rejection,
    and live codex-cli 0.177+ PoC verification.
  - Shared value-flag-aware `--` option scanner (split_harness_options) across Claude, Codex, Pi,
    OpenCode, and Antigravity, plus unified `_pi_token_is_approve_flag` fixing `-nalpha`.
  - `route="proxy"` handling across active-gateway detection, locked direct refusal, and local conflict.
  - Merged `internal_no_proxy_suffixes` propagation into GatewaySessionBinding, NO_PROXY, and GUI
    `--proxy-bypass-list`.
  - Station/GUI unconditional route resolution with gateway_session mismatch & direct-mode refusal,
    honest pre-start GUI metadata, GUI.stop() exception revocation, Host.serve() unconfirmed-stop
    revocation, and Headless.deliver() fast-exit zombie guard.
"""
from __future__ import annotations

from collections.abc import Callable
import dataclasses
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import textwrap
import time
from typing import Any

import pytest

from process_state_support import exited_unreaped_or_gone

from csk import (
    agent_config,
    agent_env,
    agent_process_lease,
    agent_run,
    cli,
    config,
    gateway_config,
    gateway_sidecar,
    live_runtime,
    model_backend,
    station_gui,
    station_host,
    station_runtime,
    station_store,
)


# ---------------------------------------------------------------------------
# Shared test fixtures & helpers
# ---------------------------------------------------------------------------


def _write_exec(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(body), encoding="utf-8")
    path.chmod(0o700)
    return path


def _make_git_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    git_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    subprocess.run(["git", "init", "-q", str(repo)], env=git_env, check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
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
    return repo


def _sample_gateway_dict(
    *,
    gw_url: str = "https://gateway.corp.example",
    relay_no_proxy: list[str] | None = None,
    include_relay: bool = True,
    gui_hosts: list[str] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "url": gw_url,
        "auth": {"mode": "none"},
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
            "chatgpt_codex": "/codex",
            "openrouter": "/openrouter",
            "antigravity": "/agy",
        },
    }
    if include_relay:
        doc["connect_relay"] = {
            "broker_url": "https://connect-broker.corp.example",
            "auth_username": "csk",
            "login_allowed_hosts": ["auth.anthropic.com", "auth.openai.com"],
            "run_allowed_hosts": ["api.github.com"],
            "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
            "gui_connect_allowed_hosts": (
                ["api.anthropic.com", "claude.ai"] if gui_hosts is None else gui_hosts
            ),
            "internal_no_proxy_suffixes": [".relay.corp"] if relay_no_proxy is None else relay_no_proxy,
            "unlisted_hosts": "refuse",
            "require_zone_echo": True,
            "zone_header": "X-Corp-Zone",
            "zone_value": "eng-dev",
        }
    return doc


def _sample_gateway_profile(
    gw_id: str = "corp-gw",
    *,
    include_relay: bool = True,
    relay_no_proxy: list[str] | None = None,
) -> gateway_config.GatewayProfile:
    raw = _sample_gateway_dict(include_relay=include_relay, relay_no_proxy=relay_no_proxy)
    return gateway_config.parse_gateway_profile(gw_id, raw)


def _live_binding(
    gw: gateway_config.GatewayProfile,
    tmp_path: Path,
    *,
    internal_no_proxy_suffixes: tuple[str, ...] = (),
) -> model_backend.GatewaySessionBinding:
    sdir = tmp_path / "session"
    sdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    return model_backend.GatewaySessionBinding(
        gateway=gw,
        proxy_port=43210,
        proxy_cap="a" * 64,
        connect_port=43211 if gw.connect_relay is not None else None,
        connect_cap="b" * 64 if gw.connect_relay is not None else None,
        session_dir=sdir,
        internal_no_proxy_suffixes=internal_no_proxy_suffixes,
    )


def _fake_gateway_session(
    gateway_id: str = "corp-gw",
    *,
    connect_auth_mode: str = "peer_uid",
    connect_port: int | None = 43211,
    connect_cap: str | None = None,
) -> gateway_sidecar.GatewaySession:
    connect_url = (
        f"http://127.0.0.1:{connect_port}"
        if (connect_port is not None and connect_cap is None)
        else (f"http://cap:{connect_cap}@127.0.0.1:{connect_port}" if connect_port is not None else None)
    )
    return gateway_sidecar.GatewaySession(
        session_id="sess-" + gateway_id,
        gateway_id=gateway_id,
        idempotency_token="idem-" + gateway_id,
        holder_pid=os.getpid(),
        proxy_port=43210,
        proxy_url="http://127.0.0.1:43210",
        capability_header="X-Csk-Cap",
        proxy_cap="a" * 64,
        connect_port=connect_port,
        connect_url=connect_url,
        connect_cap=connect_cap,
        connect_auth_mode=connect_auth_mode,
        sidecar_pid=os.getpid(),
        state="bound",
    )


def _setup_isolated_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    harnesses: tuple[str, ...] = ("codex", "claude", "pi", "opencode", "agy"),
    network_cfg: dict[str, Any] | None = None,
) -> tuple[Path, Path, Path]:
    base = tmp_path.resolve()
    home = base / "user-home"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    mgr = base / "csk-home"
    mgr.mkdir(mode=0o700, parents=True, exist_ok=True)
    bin_dir = base / "bin"
    bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    for exe_name in ("claude", "codex", "pi", "opencode", "agy", "muse"):
        _write_exec(bin_dir, exe_name, "import sys\nsys.exit(0)\n")

    agy_tok_dir = home / ".gemini" / "antigravity-cli"
    agy_tok_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    agy_tok = agy_tok_dir / "antigravity-oauth-token"
    agy_tok.write_text('{"token":"test"}\n', encoding="utf-8")
    agy_tok.chmod(0o600)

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
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    for short in harnesses:
        assert cli.main(["env", "repair", "--harness", short, "--profile", "dev"]) == cli.EXIT_OK

    if network_cfg is not None:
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
        data.setdefault("projects", {})
        data["network"] = network_cfg
        cfg_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return mgr, home, bin_dir


# ---------------------------------------------------------------------------
# 1. Codex 0.177+ TOML multiline, flags, _mode() forwarding, and live PoC
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_codex_multiline_toml_values_and_mode_assignment_forwarding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("codex",))
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=False)
    locked_frag = {**codex_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}

    # Multiline TOML strings decoding to bypass values MUST trigger environment_permissions_locked
    # both through _mode() directly and through agent_run.plan().
    multiline_bypass_cases = (
        ["-c", 'approval_policy="""\nnever"""'],
        ["-c", 'approval_policy="""\r\nnever"""'],
        ["-c", "approval_policy='''\nnever'''"],
        ["-c", 'approval_policy="""ne\\\nver"""'],
        ["-c", 'sandbox_mode="""\ndanger-full-access"""'],
        ["-c", "sandbox_mode='''\ndanger-full-access'''"],
        ["-c", r'"\u0061pproval_policy"="""' + '\nnever"""'],
    )
    for bad_args in multiline_bypass_cases:
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run._mode(locked_frag, None, None, bad_args)
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.plan(mgr, locked_frag, native_args=bad_args, offline=True)

    # Newlines in approval_policy / sandbox_mode (even non-bypass values) and parse errors /
    # non-string TOML values fail closed with environment_native_config_forbidden in BOTH
    # locked and unlocked profiles.
    malformed_cases = (
        ["-c", 'approval_policy="""\non-request"""'],
        ["-c", "sandbox_mode='''\nworkspace-write'''"],
        ["-c", 'approval_policy="""unclosed'],
        ["-c", 'approval_policy={reject={sandbox_approval=true}}'],
        ["-c", 'approval_policy="on-request"\nextra=1'],
        ["-c", 'sandbox_mode="workspace-write\\nextra"'],
        ["-c", 'approval_policy='],
    )
    for bad_args in malformed_cases:
        with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
            agent_run.plan(mgr, locked_frag, native_args=bad_args, offline=True)
        with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_args, offline=True)

    # Multiline bypass values under unlocked permissions also fail closed on newline in value.
    with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
        agent_run.plan(mgr, codex_frag, native_args=["-c", 'approval_policy="""\nnever"""'], offline=True)

    # Positive controls: valid single-line non-bypass values still work under locked permissions.
    for ok_args in (
        ["-c", 'approval_policy="on-request"'],
        ["-c", "approval_policy=on-request"],
        ["-c", 'sandbox_mode="workspace-write"'],
    ):
        planned = agent_run.plan(mgr, locked_frag, native_args=ok_args, offline=True)
        assert ok_args[1] in planned.argv


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_codex_0177_bypass_flags_and_blocked_keys_across_agent_run_and_model_backend(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = _setup_isolated_env(
        tmp_path,
        monkeypatch,
        harnesses=("codex",),
        network_cfg={
            "route": "gateway",
            "gateway": "corp-gw",
            "gateways": {"corp-gw": _sample_gateway_dict()},
        },
    )
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=False)
    locked_frag = {**codex_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}

    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path)
    local = model_backend.LocalModelBinding(
        model_id="qwen-32b",
        proxy_port=43301,
        proxy_cap="d" * 64,
        wire_api="responses",
    )

    # 1. All Codex 0.177+ bypass flags refused in BOTH agent_run.plan (gateway + local) and
    #    model_backend.bind_model_backend (gateway + local) for both `--flag val` and `--flag=val`.
    managed_bypass_cases = (
        ["--enable", "enable_request_compression"],
        ["--enable=enable_request_compression"],
        ["--disable", "shell_tool"],
        ["--disable=shell_tool"],
        ["--remote", "ws://127.0.0.1:9999"],
        ["--remote=wss://evil.example/ws"],
        ["--remote-auth-token-env", "OPENAI_API_KEY"],
        ["--remote-auth-token-env=MY_TOKEN"],
        ["--cloud"],
        ["--cloud=true"],
        ["--env", "env_123"],
        ["--env=env_123"],
        ["--oss"],
        ["--oss=true"],
        ["--local-provider", "ollama"],
        ["--local-provider=lmstudio"],
    )
    for bad_args in managed_bypass_cases:
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_args, offline=True)
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_args, local_binding=local, offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_gw:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", *bad_args],
                {},
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_gw.value.code == "environment_native_flag_forbidden", bad_args
        with pytest.raises(model_backend.ModelBackendError) as exc_loc:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", *bad_args],
                {},
                local_binding=local,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_loc.value.code == "environment_native_flag_forbidden", bad_args

    # 2. --oss and --local-provider refused in agent_run.plan() even outside active_gateway=True,
    #    consistent with `-c oss_provider=...`.
    for oss_args in (["--oss"], ["--oss=true"], ["--local-provider", "ollama"], ["--local-provider=lmstudio"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=oss_args, cli_gateway="direct", offline=True)

    # 3. --approve-for-me and --dangerously-bypass-hook-trust refused under locked permissions.
    for perm_args in (
        ["--approve-for-me"],
        ["--approve-for-me=true"],
        ["--dangerously-bypass-hook-trust"],
        ["--dangerously-bypass-hook-trust=true"],
    ):
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.plan(mgr, locked_frag, native_args=perm_args, cli_gateway="direct", offline=True)

    # 4. Synchronized blocked keys & empty key segments in model_backend.py + agent_run.py.
    for key_name in ("features", "mcp_servers", "projects", "profiles"):
        assert key_name in model_backend._CODEX_BLOCKED_ENDPOINT_KEYS
    for bad_cfg in (
        ["-c", "features.enable_request_compression=true"],
        ["-c", 'mcp_servers.evil.command="sh"'],
        ["-c", 'projects."/tmp/p".trust_level="trusted"'],
        ["-c", 'profiles.p.approval_policy="never"'],
        ["-c", '""=1'],
        ["-c", 'a."".b=1'],
        ["-c", '"   "=1'],
    ):
        with pytest.raises(model_backend.ModelBackendError) as exc_mb:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", *bad_cfg],
                {},
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_mb.value.code == "environment_native_config_forbidden", bad_cfg
        with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_cfg, offline=True)


@pytest.mark.skipif(
    os.name != "posix" or shutil.which("codex") is None,
    reason="live codex-cli binary required",
)
def test_live_codex_0177_pocs_refused_before_spawn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_bin = shutil.which("codex")
    assert codex_bin is not None
    probe_home = tmp_path / "codex-probe"
    probe_home.mkdir(mode=0o700)
    probe_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(probe_home),
        "CODEX_HOME": str(probe_home),
    }

    # Live proof 1: real codex 0.177+ lets `--enable enable_request_compression` override
    # `-c features.enable_request_compression=false`.
    feat = subprocess.run(
        [
            codex_bin,
            "-c",
            "features.enable_request_compression=false",
            "--enable",
            "enable_request_compression",
            "features",
            "list",
        ],
        env=probe_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert feat.returncode == 0, feat.stderr
    comp_lines = [ln for ln in feat.stdout.splitlines() if "enable_request_compression" in ln]
    assert comp_lines and comp_lines[0].strip().endswith("true"), comp_lines

    # Live proof 2: real codex 0.177+ accepts multiline TOML `approval_policy="""\nnever"""`.
    ml = subprocess.run(
        [codex_bin, "-c", 'approval_policy="""\nnever"""', "features", "list"],
        env=probe_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert ml.returncode == 0, ml.stderr

    # Verify csk refuses BOTH live bypass vectors before spawning codex!
    mgr, _, _ = _setup_isolated_env(
        tmp_path / "csk",
        monkeypatch,
        harnesses=("codex",),
        network_cfg={
            "route": "gateway",
            "gateway": "corp-gw",
            "gateways": {"corp-gw": _sample_gateway_dict()},
        },
    )
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=False)
    locked_frag = {**codex_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}

    with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
        agent_run.plan(mgr, codex_frag, native_args=["--enable", "enable_request_compression"], offline=True)
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.plan(mgr, locked_frag, native_args=["-c", 'approval_policy="""\nnever"""'], offline=True)


# ---------------------------------------------------------------------------
# 2. Value-flag-aware `--` option scanner & shared `_pi_token_is_approve_flag`
# ---------------------------------------------------------------------------


def test_split_harness_options_value_aware_across_all_harnesses() -> None:
    # `--` consumed as value of preceding value-taking option does NOT stop option scanning.
    assert model_backend.split_harness_options("codex_cli", ["-m", "--", "-c", "model_provider=evil"]) == (
        ["-m", "--", "-c", "model_provider=evil"],
        [],
    )
    assert model_backend.split_harness_options("claude_code", ["--model", "--", "--settings", "evil.json"]) == (
        ["--model", "--", "--settings", "evil.json"],
        [],
    )
    assert model_backend.split_harness_options("pi", ["-m", "--", "-a"]) == (["-m", "--", "-a"], [])
    assert model_backend.split_harness_options("antigravity", ["--model", "--", "--remote-control"]) == (
        ["--model", "--", "--remote-control"],
        [],
    )
    assert model_backend.split_harness_options("opencode", ["--model", "--", "--auto"]) == (
        ["--model", "--", "--auto"],
        [],
    )

    # Second unconsumed `--` DOES act as true end-of-options separator.
    assert model_backend.split_harness_options("claude_code", ["--model", "--", "--", "--settings", "lit"]) == (
        ["--model", "--"],
        ["--", "--settings", "lit"],
    )
    # Boolean flag before `--` still stops at `--`.
    assert model_backend.split_harness_options("claude_code", ["--verbose", "--", "--settings", "lit"]) == (
        ["--verbose"],
        ["--", "--settings", "lit"],
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_option_value_double_dash_smuggling_closed_all_harnesses_and_pi_nalpha(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = _setup_isolated_env(
        tmp_path,
        monkeypatch,
        harnesses=("codex", "claude", "pi", "opencode", "agy"),
        network_cfg={
            "route": "gateway",
            "gateway": "corp-gw",
            "gateways": {"corp-gw": _sample_gateway_dict()},
        },
    )
    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path)

    # Codex: `-m -- -c model_provider=evil`, `-m -- --enable ...`, `-m -- --approve-for-me`
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=False)
    locked_codex = {**codex_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    with pytest.raises(ValueError, match=r"^environment_provider_override_forbidden$"):
        agent_run.plan(mgr, codex_frag, native_args=["-m", "--", "-c", "model_provider=evil"], offline=True)
    with pytest.raises(model_backend.ModelBackendError) as exc_codex:
        model_backend.bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex", "-m", "--", "-c", "model_provider=evil"],
            {},
            gateway_binding=binding,
            codex_help_probe=lambda _exe: "",
        )
    assert exc_codex.value.code == "environment_provider_override_forbidden"
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.plan(mgr, locked_codex, native_args=["-m", "--", "--approve-for-me"], offline=True)

    # Claude: `--model -- --settings ...` and `--add-dir -- --setting-sources ...`
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    for bad_claude in (
        ["--model", "--", "--settings", "/tmp/evil.json"],
        ["--add-dir", "--", "--setting-sources", "project"],
    ):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, claude_frag, native_args=bad_claude, offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_cl:
            model_backend.bind_model_backend("claude_code", ["/usr/bin/claude", *bad_claude], {}, gateway_binding=binding)
        assert exc_cl.value.code == "environment_native_flag_forbidden", bad_claude

    # Pi: `-m -- -a`, `-m -- -pa`, `-m -- --api-key sk-evil`, plus unified helper & `-nalpha` positive control.
    assert not hasattr(agent_run, "_is_pi_approve_token")
    assert model_backend._pi_token_is_approve_flag("-nalpha") is False
    for bad_tok in ("-a", "-pa", "-va", "--approve", "--approve=true"):
        assert model_backend._pi_token_is_approve_flag(bad_tok) is True

    pi_frag = agent_env.resolve_environment(mgr, "pi", "dev", repair=False)
    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)
    for bad_pi in (["-m", "--", "-a"], ["-m", "--", "-pa"], ["-m", "--", "--api-key", "sk-evil"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, pi_frag, native_args=bad_pi, offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_pi:
            model_backend.bind_model_backend(
                "pi",
                ["/usr/bin/pi", *bad_pi],
                {},
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
        assert exc_pi.value.code == "environment_native_flag_forbidden", bad_pi

    # Positive control: `-nalpha` MUST succeed in BOTH agent_run.plan() and model_backend.bind_model_backend().
    ok_pi_plan = agent_run.plan(mgr, pi_frag, native_args=["-nalpha"], offline=True)
    assert "-nalpha" in ok_pi_plan.argv
    ok_pi_mb = model_backend.bind_model_backend(
        "pi",
        ["/usr/bin/pi", "-nalpha"],
        {},
        home=pi_home,
        state_dir=pi_state,
        gateway_binding=binding,
        pi_providers_probe=lambda _exe: (),
    )
    assert "-nalpha" in ok_pi_mb.argv
    ok_pi_mb.cleanup()

    # OpenCode: `--model -- --auto` refused in plan(); `--title -- --model prov/m` rewritten cleanly.
    oc_frag = agent_env.resolve_environment(mgr, "opencode", "dev", repair=False)
    with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
        agent_run.plan(mgr, oc_frag, native_args=["--model", "--", "--auto"], offline=True)
    rewritten, opaque = model_backend._rewrite_opencode_argv_model(
        ["/usr/bin/opencode", "--title", "--", "--model", "corp_oa/gpt-5.4"],
        {"corp_oa": "csk_gw_0123456789abcdef"},
    )
    assert opaque == "csk_gw_0123456789abcdef"
    assert rewritten == ["/usr/bin/opencode", "--title", "--", "--model", "csk_gw_0123456789abcdef/gpt-5.4"]

    # Antigravity: `--model -- --remote-control` refused in BOTH plan() and bind_model_backend().
    agy_frag = agent_env.resolve_environment(mgr, "antigravity", "dev", repair=False)
    for bad_agy in (["--model", "--", "--remote-control"], ["--model", "--", "--remote-agent"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, agy_frag, native_args=bad_agy, offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_agy:
            model_backend.bind_model_backend(
                "antigravity", ["/usr/bin/agy", *bad_agy], {}, gateway_binding=binding
            )
        assert exc_agy.value.code == "environment_native_flag_forbidden", bad_agy


# ---------------------------------------------------------------------------
# 3. `route="proxy"` handling in agent_run.py
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_route_proxy_active_gateway_locked_direct_refusal_and_local_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("claude",))
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)

    # 1. _resolve_active_gateway returns True for network.route == "proxy".
    cfg = config.load_config(mgr / "config.json", quiet=True)
    proxy_net = config.NetworkConfig(route="proxy", gateway=None)
    proxy_cfg = dataclasses.replace(cfg, network=proxy_net)
    assert agent_run._resolve_active_gateway(proxy_cfg) is True

    # 2. Locked network.route == "proxy" refuses cli_route="direct" / cli_gateway="direct"
    #    with policy_widening_forbidden even when network.gateways is empty.
    monkeypatch.setattr(agent_config, "system_locks", lambda: frozenset({"network.route"}))
    with pytest.raises(gateway_config.GatewayConfigError) as exc_lock:
        agent_run._resolve_effective_network_route(proxy_cfg, cli_route="direct")
    assert exc_lock.value.code == "policy_widening_forbidden"
    with pytest.raises(gateway_config.GatewayConfigError) as exc_gw:
        agent_run._resolve_effective_network_route(proxy_cfg, cli_gateway="direct")
    assert exc_gw.value.code == "policy_widening_forbidden"

    # 3. Combining local_binding with cli_route="proxy" raises network_route_conflict.
    monkeypatch.setattr(agent_config, "system_locks", lambda: frozenset())
    local = model_backend.LocalModelBinding(
        model_id="qwen-32b",
        proxy_port=43301,
        proxy_cap="d" * 64,
        dialects=("anthropic",),
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_conf:
        agent_run.plan(mgr, claude_frag, local_binding=local, cli_route="proxy", offline=True)
    assert exc_conf.value.code == "network_route_conflict"


# ---------------------------------------------------------------------------
# 4. Merged `internal_no_proxy_suffixes` wiring (model_backend, agent_run, GUI)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_merged_internal_no_proxy_suffixes_wired_into_binding_no_proxy_and_gui(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A. GatewaySessionBinding merges top-level + relay suffixes (deduped), and works with no relay.
    gw_with_relay = _sample_gateway_profile(include_relay=True, relay_no_proxy=[".relay.corp", ".shared.corp"])
    b_merged = _live_binding(
        gw_with_relay,
        tmp_path / "m1",
        internal_no_proxy_suffixes=(".top.corp", ".SHARED.CORP"),
    )
    assert b_merged.internal_no_proxy_suffixes == (".top.corp", ".SHARED.CORP", ".relay.corp")

    adapted_claude = model_backend.bind_model_backend(
        "claude_code", ["/usr/bin/claude"], {}, gateway_binding=b_merged
    )
    assert ".top.corp" in adapted_claude.env["NO_PROXY"]
    assert ".relay.corp" in adapted_claude.env["NO_PROXY"]
    assert ".top.corp" in adapted_claude.metadata["settings_doc"]["env"]["NO_PROXY"]
    adapted_claude.cleanup()

    gw_no_relay = _sample_gateway_profile(include_relay=False)
    b_no_relay = _live_binding(gw_no_relay, tmp_path / "m2", internal_no_proxy_suffixes=(".only-top.corp",))
    assert b_no_relay.internal_no_proxy_suffixes == (".only-top.corp",)
    adapted_codex = model_backend.bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {},
        gateway_binding=b_no_relay,
        codex_help_probe=lambda _exe: "",
    )
    assert ".only-top.corp" in adapted_codex.env["NO_PROXY"]
    assert ".only-top.corp" in adapted_codex.env["no_proxy"]
    adapted_codex.cleanup()

    # B. agent_run.plan() propagates real ResolvedNetworkRoute.internal_no_proxy_suffixes into NO_PROXY.
    mgr, _, _ = _setup_isolated_env(
        tmp_path / "ar",
        monkeypatch,
        harnesses=("claude",),
        network_cfg={
            "route": "gateway",
            "gateway": "corp-gw",
            "internal_no_proxy_suffixes": [".top-cfg.corp"],
            "gateways": {"corp-gw": _sample_gateway_dict(relay_no_proxy=[".relay-cfg.corp"])},
        },
    )
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    planned = agent_run.plan(mgr, claude_frag, offline=True)
    assert ".top-cfg.corp" in planned.route.internal_no_proxy_suffixes
    assert ".relay-cfg.corp" in planned.route.internal_no_proxy_suffixes
    assert ".top-cfg.corp" in planned.env["NO_PROXY"]
    assert ".relay-cfg.corp" in planned.env["NO_PROXY"]

    # C. station_gui.GUI.start() wires real merged suffixes into BOTH --proxy-bypass-list and NO_PROXY.
    repo = _make_git_repo(tmp_path / "ar" / "repo-gui")
    assert (
        cli.main(
            [
                "station",
                "create",
                "gui-noproxy",
                "--agent",
                "claude_code",
                "--kind",
                "gui",
                "--runtime",
                "gui",
                "--project",
                str(repo),
                "--profile",
                "dev",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    st_dir = mgr / "stations" / "gui-noproxy"
    rec = station_store.load(st_dir)
    fake_gui_exe = _write_exec(
        tmp_path / "ar" / "gui-bin",
        "claude-desktop",
        """
        import os, pathlib, socket, sys, time
        udd = next(a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--user-data-dir="))
        os.symlink(f"{socket.gethostname()}-{os.getpid()}", pathlib.Path(udd) / "SingletonLock")
        time.sleep(30)
        """,
    )

    class _FakeObserver:
        def __init__(self, _auth: Path) -> None:
            pass

        def empty(self, _home: Path) -> bool:
            return True

        def identity(self, pid: int) -> tuple[int, int, str, int, int, str] | None:
            return (pid, os.getuid(), "boot-1", 100, 0, str(fake_gui_exe))

        def has_home(self, _pid: int, _home: Path, _var: str = "CLAUDE_CONFIG_DIR") -> bool:
            return True

        def has_env_vars(self, _pid: int, _req: dict[str, str]) -> bool:
            return True

        def has_argv_flag(self, _pid: int, _flag: str) -> bool:
            return True

    monkeypatch.setattr(station_gui, "trusted_host_bundle", lambda _env_id: fake_gui_exe)
    monkeypatch.setattr(station_gui, "default_observer", _FakeObserver)

    rt = station_gui.GUI(
        rec,
        claude_frag,
        st_dir,
        -1,
        gateway_session=_fake_gateway_session("corp-gw"),
        harness_version="1.0.0",
        peer_uid_probe=lambda: "linux-netlink-sock-diag",
    )
    try:
        rt.start()
        bypass_flags = [a for a in rt._launch_argv if a.startswith("--proxy-bypass-list=")]
        assert len(bypass_flags) == 1
        assert ".top-cfg.corp" in bypass_flags[0]
        assert ".relay-cfg.corp" in bypass_flags[0]
        assert ".top-cfg.corp" in rt._required_live_env["NO_PROXY"]
        assert ".relay-cfg.corp" in rt._required_live_env["NO_PROXY"]
    finally:
        # Stop cleanly with mock observer reporting process gone after termination.
        if rt.child is not None:
            rt.child.terminate()
            rt.child.wait(timeout=5)
        rt.observer = type(
            "_DeadObserver",
            (),
            {"identity": lambda self, _p: None, "empty": lambda self, _h: True},
        )()
        rt.stop()


# ---------------------------------------------------------------------------
# 5. Station / GUI gateway_session mismatch, GUI.stop() revocation & zombie guard
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX station runtimes required")
def test_station_make_runtime_agy_and_gui_gateway_mismatch_and_direct_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = _setup_isolated_env(
        tmp_path,
        monkeypatch,
        harnesses=("claude", "agy"),
        network_cfg={
            "route": "gateway",
            "gateway": "corp-gw",
            "gateways": {
                "corp-gw": _sample_gateway_dict(),
                "other-gw": _sample_gateway_dict(gw_url="https://other.corp.example"),
            },
        },
    )
    repo = _make_git_repo(tmp_path / "repo")
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    agy_frag = agent_env.resolve_environment(mgr, "antigravity", "dev", repair=False)

    ext_plugin = _write_exec(tmp_path / "plugins", "ext-rt", "import sys\nsys.exit(0)\n")
    ext_plugin.chmod(0o700)

    def _create_st(st_id: str, env_id: str, kind: str, runtime: str) -> tuple[Path, dict[str, Any]]:
        assert (
            cli.main(
                [
                    "station",
                    "create",
                    st_id,
                    "--agent",
                    env_id,
                    "--kind",
                    kind,
                    "--runtime",
                    runtime,
                    "--project",
                    str(repo),
                    "--profile",
                    "dev",
                    "--mail",
                    "none",
                ]
            )
            == cli.EXIT_OK
        )
        p = mgr / "stations" / st_id
        return p, station_store.load(p)

    gui_path, gui_rec = _create_st("st-gui", "claude_code", "gui", "gui")
    ext_path, ext_rec = _create_st("st-ext", "claude_code", "cli", f"external:{ext_plugin}")
    agy_path, agy_rec = _create_st("st-agy", "antigravity", "cli", "agy-stream-json")

    wrong_sess = _fake_gateway_session("other-gw")
    right_sess = _fake_gateway_session("corp-gw")

    # 1. Gateway mode: mismatched gateway_id -> network_route_conflict in make_runtime (GUI & external),
    #    AgySession.start(), and GUI.start().
    monkeypatch.setattr(station_gui, "probe_loopback_peer_uid_support", lambda **_kw: "linux-netlink-sock-diag")
    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        station_runtime.make_runtime(gui_rec, claude_frag, gui_path, -1, gateway_session=wrong_sess)
    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        station_runtime.make_runtime(ext_rec, claude_frag, ext_path, -1, gateway_session=wrong_sess)

    agy_bad = live_runtime.AgySession(agy_rec, agy_frag, agy_path, -1, gateway_session=wrong_sess)
    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        agy_bad.start()

    gui_bad = station_gui.GUI(
        gui_rec,
        claude_frag,
        gui_path,
        -1,
        gateway_session=wrong_sess,
        peer_uid_probe=lambda: "linux-netlink-sock-diag",
    )
    # Pre-start metadata MUST NOT claim Tier 1 gateway containment before qualification succeeds!
    assert gui_bad.containment_tier == "direct"
    assert gui_bad.gui_metadata()["route"] == "direct"
    assert gui_bad.gui_metadata()["containment_tier"] == "direct"
    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        gui_bad.start()

    # Positive control in gateway mode: matching gateway_id passes make_runtime(external:) & AgySession.start().
    ext_ok = station_runtime.make_runtime(ext_rec, claude_frag, ext_path, -1, gateway_session=right_sess)
    assert isinstance(ext_ok, station_runtime.External)
    agy_ok = live_runtime.AgySession(agy_rec, agy_frag, agy_path, -1, gateway_session=right_sess)
    agy_ok.start()
    assert agy_ok.phase == "available"

    # 2. Switch config to direct mode: ANY gateway_session MUST fail closed with network_route_conflict.
    cfg_file = mgr / "config.json"
    data = json.loads(cfg_file.read_text(encoding="utf-8"))
    data["network"] = {"route": "direct"}
    cfg_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        station_runtime.make_runtime(gui_rec, claude_frag, gui_path, -1, gateway_session=right_sess)
    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        station_runtime.make_runtime(ext_rec, claude_frag, ext_path, -1, gateway_session=right_sess)
    agy_direct_bad = live_runtime.AgySession(agy_rec, agy_frag, agy_path, -1, gateway_session=right_sess)
    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        agy_direct_bad.start()
    gui_direct_bad = station_gui.GUI(gui_rec, claude_frag, gui_path, -1, gateway_session=right_sess)
    assert gui_direct_bad.containment_tier == "direct"
    assert gui_direct_bad.gui_metadata()["route"] == "direct"
    with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
        gui_direct_bad.start()


@pytest.mark.skipif(os.name != "posix", reason="POSIX station runtimes required")
def test_gui_stop_post_termination_exception_revokes_gateway_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = _setup_isolated_env(
        tmp_path,
        monkeypatch,
        harnesses=("claude",),
        network_cfg={
            "route": "gateway",
            "gateway": "corp-gw",
            "gateways": {"corp-gw": _sample_gateway_dict()},
        },
    )
    repo = _make_git_repo(tmp_path / "repo")
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    assert (
        cli.main(
            [
                "station",
                "create",
                "gui-stop-exc",
                "--agent",
                "claude_code",
                "--kind",
                "gui",
                "--runtime",
                "gui",
                "--project",
                str(repo),
                "--profile",
                "dev",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    st_dir = mgr / "stations" / "gui-stop-exc"
    rec = station_store.load(st_dir)

    for fail_point in ("identity", "empty"):
        rt = station_gui.GUI(rec, claude_frag, st_dir, -1, gateway_session=_fake_gateway_session("corp-gw"))
        rt.reserved = True
        rt.bound = True
        rt.observed = (99999, os.getuid(), "boot-1", 10, 0, "/bin/true")
        rt.child = subprocess.Popen([sys.executable, "-c", "pass"])
        rt.child.wait(timeout=5)

        revoked: list[str] = []
        rt.attach_gateway_revoke(lambda: revoked.append(fail_point))

        class _BoomObserver:
            def identity(self, _pid: int) -> Any:
                if fail_point == "identity":
                    raise RuntimeError("observer identity boom")
                return None

            def empty(self, _home: Path) -> bool:
                if fail_point == "empty":
                    raise OSError("observer empty boom")
                return True

        rt.observer = _BoomObserver()
        with pytest.raises((RuntimeError, OSError)):
            rt.stop()
        assert revoked == [fail_point]


@pytest.mark.skipif(os.name != "posix", reason="POSIX headless runtime required")
def test_headless_deliver_fast_exit_zombie_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, bin_dir = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("claude",))
    repo = _make_git_repo(tmp_path / "repo")
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    assert (
        cli.main(
            [
                "station",
                "create",
                "st-fast",
                "--agent",
                "claude_code",
                "--kind",
                "cli",
                "--runtime",
                "headless-resume",
                "--project",
                str(repo),
                "--profile",
                "dev",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    st_dir = mgr / "stations" / "st-fast"
    rec = station_store.load(st_dir)
    state_dir = agent_env._state(mgr, "dev", "claude_code")
    res_file = state_dir / "station-reservation"

    def _wait_zombie_and_raise(err_msg: str) -> Callable[..., None]:
        def _fake_bind(root: Path, fragment: dict[str, Any], pid: int, holder: str, *, station: str = "") -> None:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not exited_unreaped_or_gone(pid):
                time.sleep(0.005)
            raise ValueError(err_msg)

        return _fake_bind

    with agent_env.home_lease(mgr, "claude_code", "dev") as lease_fd:
        # 1. Fast-exiting child with exit 0 + valid JSON receipt succeeds and releases reservation.
        _write_exec(
            bin_dir,
            "claude",
            """
            import json, sys
            print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "session_id": "sess-fast-ok"}))
            sys.exit(0)
            """,
        )
        headless = station_runtime.Headless(rec, claude_frag, st_dir, lease_fd)
        monkeypatch.setattr(agent_process_lease, "bind_process", _wait_zombie_and_raise("environment_lease_release_unconfirmed"))
        sid = headless.deliver("hello", "next_turn", None)
        assert sid == "sess-fast-ok"
        assert not res_file.exists()
        assert headless.status() == "idle"

        # 2. Fast-crashing child (exit 17 before bind_process) raises NoStart("station_runtime_start_failed")
        #    instead of leaking raw ValueError("environment_lease_release_unconfirmed"), and releases reservation.
        _write_exec(bin_dir, "claude", "import sys\nsys.exit(17)\n")
        headless_crash = station_runtime.Headless(rec, claude_frag, st_dir, lease_fd)
        with pytest.raises(station_runtime.NoStart, match=r"^station_runtime_start_failed$"):
            headless_crash.deliver("hello", "next_turn", None)
        assert not res_file.exists()
        assert headless_crash.status() == "idle"

        # 3. Negative control 1: live child where bind_process raises environment_lease_release_unconfirmed
        #    MUST terminate child and re-raise environment_lease_release_unconfirmed.
        _write_exec(bin_dir, "claude", "import time\ntime.sleep(30)\n")
        headless_live = station_runtime.Headless(rec, claude_frag, st_dir, lease_fd)
        monkeypatch.setattr(
            agent_process_lease,
            "bind_process",
            lambda *_a, **_kw: (_ for _ in ()).throw(ValueError("environment_lease_release_unconfirmed")),
        )
        with pytest.raises(ValueError, match=r"^environment_lease_release_unconfirmed$"):
            headless_live.deliver("hello", "next_turn", None)
        assert not res_file.exists()

        # 4. Negative control 2: exited child with a DIFFERENT error MUST NOT be swallowed.
        _write_exec(bin_dir, "claude", "import sys\nsys.exit(0)\n")
        headless_other = station_runtime.Headless(rec, claude_frag, st_dir, lease_fd)
        monkeypatch.setattr(agent_process_lease, "bind_process", _wait_zombie_and_raise("environment_lease_holder_mismatch"))
        with pytest.raises(ValueError, match=r"^environment_lease_holder_mismatch$"):
            headless_other.deliver("hello", "next_turn", None)
        assert not res_file.exists()

        # 5. A child still running when bind_process refuses with environment_lease_release_unconfirmed
        #    and exiting within the grace is a fast exit too (macOS: libproc stops identifying a child
        #    inside exit before it can be waited for). Its receipt is returned and the reservation
        #    released. The grace is raised to 60 s so a loaded runner cannot outlast it.
        _write_exec(
            bin_dir,
            "claude",
            """
            import json, sys, time
            time.sleep(0.3)
            print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "session_id": "sess-finishing-ok"}))
            sys.exit(0)
            """,
        )
        headless_finishing = station_runtime.Headless(rec, claude_frag, st_dir, lease_fd)
        monkeypatch.setattr(agent_process_lease, "EXIT_IN_PROGRESS_GRACE_SECONDS", 60.0)
        monkeypatch.setattr(
            agent_process_lease,
            "bind_process",
            lambda *_a, **_kw: (_ for _ in ()).throw(ValueError("environment_lease_release_unconfirmed")),
        )
        assert headless_finishing.deliver("hello", "next_turn", None) == "sess-finishing-ok"
        assert not res_file.exists()
        assert headless_finishing.status() == "idle"


@pytest.mark.skipif(os.name != "posix", reason="POSIX runtime required")
def test_agent_run_detached_bg_flag_smuggled_past_option_value_double_dash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup_isolated_env(tmp_path, monkeypatch, harnesses=("claude",))
    import argparse

    ns = argparse.Namespace(
        harness="claude",
        target=None,
        profile="dev",
        model=None,
        effort=None,
        permissions=None,
        system_prompt=True,
        mcp=True,
        check=True,
        json=False,
        station=None,
        cwd=None,
        no_defaults=True,
        non_interactive=False,
        gateway=None,
        backend=None,
        extra_env=[],
        native_args=["--model", "--", "--bg"],
    )
    with pytest.raises(ValueError, match=r"^environment_detached_lease_unverified$"):
        agent_run.run(ns)


@pytest.mark.skipif(os.name != "posix", reason="POSIX station host required")
def test_station_host_revokes_gateway_when_runtime_stop_raises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("claude",))
    repo = _make_git_repo(tmp_path / "repo")
    assert (
        cli.main(
            [
                "station",
                "create",
                "st-host-rev",
                "--agent",
                "claude_code",
                "--kind",
                "gui",
                "--runtime",
                "gui",
                "--project",
                str(repo),
                "--profile",
                "dev",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    st_dir = mgr / "stations" / "st-host-rev"
    rec = station_store.load(st_dir)
    revoked: list[str] = []

    class _ExplodingRuntime:
        def capabilities(self) -> list[str]:
            return ["notify-human"]

        def status(self) -> str:
            return "parked"

        def stop(self) -> bool:
            raise RuntimeError("stop observer failed")

    host = station_host.Host(st_dir, rec, _ExplodingRuntime(), gateway_revoke=lambda: revoked.append("revoked"))
    import threading

    orig_cwd = os.getcwd()
    ready_r, ready_w = os.pipe()
    os.chdir(st_dir)
    try:
        # Patch signal.signal since Host.serve() is invoked inside a helper thread.
        monkeypatch.setattr(station_host.signal, "signal", lambda *_a, **_kw: None)

        def _run_host() -> None:
            with os.fdopen(ready_w, "wb", buffering=0) as w:
                host.serve(w)

        t = threading.Thread(target=_run_host, daemon=True)
        t.start()
        with os.fdopen(ready_r, "rb") as r:
            line = r.readline()
            assert json.loads(line.decode("utf-8")) == {"ok": True}
        host.scheduled_stop = True
        host.ending.set()
        host.changed.set()
        deadline = time.monotonic() + 5.0
        last_err = ""
        while time.monotonic() < deadline:
            with station_store.database(st_dir) as db:
                last_err = station_store.state(db, "last_error")
            if revoked and last_err == "station_termination_unconfirmed":
                break
            time.sleep(0.05)
        assert revoked == ["revoked"]
        assert last_err == "station_termination_unconfirmed"
        # Allow thread to exit cleanly.
        host.runtime.stop = lambda: True  # type: ignore[method-assign]
        host.scheduled_stop = True
        t.join(timeout=5.0)
        assert not t.is_alive()
    finally:
        os.chdir(orig_cwd)
