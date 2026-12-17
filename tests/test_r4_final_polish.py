"""Final polish regression tests for harness scanners, network/runtime guards, and fetchers."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import textwrap
import time
from types import SimpleNamespace
from typing import Any

import pytest

from csk import (
    agent_config,
    agent_env,
    agent_models,
    agent_run,
    cli,
    config,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_proxy,
    mcp_authenticode,
    model_backend,
    model_fetchers,
    station_gui,
    station_runtime,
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
    if os.name == "posix":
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
    posture: str | None = None,
    network_cfg: dict[str, Any] | None = None,
    providers_by_harness: dict[str, dict[str, Any]] | None = None,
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
    if providers_by_harness:
        env_names = sorted(
            {
                str(entry["env_name"])
                for group in providers_by_harness.values()
                for entry in group.values()
            }
        )
        cfg_file = mgr / "config.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "schema_version": config.LATEST_SCHEMA_VERSION,
                    "skills_root": str(mgr / "skills"),
                    "environments": {"passable_env_names": env_names},
                    "projects": {},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (src / "agent-models.json").write_text(
            json.dumps({"schema_version": 1, "providers": providers_by_harness}),
            encoding="utf-8",
        )
    assert cli.main(["profile", "install", str(src)]) == 0
    for short in harnesses:
        assert cli.main(["env", "repair", "--harness", short, "--profile", "dev"]) == 0

    if posture is not None or network_cfg is not None:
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
        if posture is not None:
            data["security_posture"] = posture
        if network_cfg is not None:
            data["network"] = network_cfg
        cfg_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return mgr, bin_dir


# ---------------------------------------------------------------------------
# 1. Claude positional subcommands, OpenCode attach, Codex flags & TOML
# ---------------------------------------------------------------------------


def test_claude_forbidden_positional_subcommands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert model_backend._claude_first_subcommand(["remote-control"]) == "remote-control"
    assert model_backend._claude_first_subcommand(["--verbose", "rc"]) == "rc"
    assert model_backend._claude_first_subcommand(["--model", "claude-opus-4-6", "respawn"]) == "respawn"
    assert model_backend._claude_first_subcommand(["-pn", "sess-1", "rc"]) == "rc"
    assert model_backend._claude_first_subcommand(["-nfoo", "remote-control"]) == "remote-control"
    opts_after_sep, _ = model_backend.split_harness_options("claude_code", ["-p", "--", "remote-control"])
    assert model_backend._claude_first_subcommand(opts_after_sep) is None

    if os.name != "posix":
        return

    mgr, _ = _setup_isolated_env(tmp_path, monkeypatch, harnesses=("claude",))
    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path)
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)

    for bad_args in (
        ["remote-control"],
        ["rc"],
        ["respawn"],
        ["--verbose", "remote-control"],
        ["--model", "claude-opus-4-6", "rc"],
        ["-pn", "my-session", "respawn"],
    ):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, claude_frag, native_args=bad_args, offline=True)
        for gw_arg in (None, binding):
            with pytest.raises(model_backend.ModelBackendError) as exc_mb:
                model_backend.bind_model_backend(
                    "claude_code",
                    ["/usr/bin/claude", *bad_args],
                    {},
                    gateway_binding=gw_arg,
                    offline=True,
                )
            assert exc_mb.value.code == "environment_native_flag_forbidden", (bad_args, gw_arg)
        with pytest.raises(ValueError, match=r"^environment_detached_lease_unverified$"):
            agent_run.run(
                argparse.Namespace(
                    harness="claude",
                    target=None,
                    profile="dev",
                    model=None,
                    effort=None,
                    permissions=None,
                    native_args=list(bad_args),
                    system_prompt=False,
                    mcp=False,
                    no_defaults=True,
                    extra_env=[],
                    check=True,
                    json=False,
                    station=None,
                    cwd=None,
                    gateway=None,
                    backend=None,
                    non_interactive=True,
                )
            )

    # Positive controls: prompts after '--' or non-subcommand text succeed.
    ok_plan = agent_run.plan(mgr, claude_frag, native_args=["-p", "--", "remote-control"], offline=True)
    assert list(ok_plan.argv[-2:]) == ["--", "remote-control"]
    ok_rc_text = agent_run.plan(mgr, claude_frag, native_args=["-p", "explain rc"], offline=True)
    assert "explain rc" in ok_rc_text.argv


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_opencode_attach_flag_and_subcommand_restrictions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr_gw, _ = _setup_isolated_env(
        tmp_path / "gw",
        monkeypatch,
        harnesses=("opencode",),
        network_cfg={"route": "gateway", "gateway": "corp-gw", "gateways": {"corp-gw": _sample_gateway_dict()}},
    )
    oc_frag_gw = agent_env.resolve_environment(mgr_gw, "opencode", "dev", repair=False)
    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path / "gw")
    oc_home = tmp_path / "gw" / "oc-home"
    oc_state = tmp_path / "gw" / "oc-state"
    oc_home.mkdir(mode=0o700)
    oc_state.mkdir(mode=0o700)

    for bad_args in (
        ["attach", "http://127.0.0.1:4096"],
        ["--dir", "/tmp", "attach", "http://127.0.0.1:4096"],
        ["run", "--attach", "http://127.0.0.1:4096", "hello"],
        ["run", "--attach=http://127.0.0.1:4096", "hello"],
        ["run", "-m", "--", "--attach", "http://127.0.0.1:4096"],
    ):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr_gw, oc_frag_gw, native_args=bad_args, offline=True)
        with pytest.raises(model_backend.ModelBackendError) as exc_mb:
            model_backend.bind_model_backend(
                "opencode",
                ["/usr/bin/opencode", *bad_args],
                {},
                home=oc_home,
                state_dir=oc_state,
                gateway_binding=binding,
                harness_version=model_backend.QUALIFIED_OPENCODE_GATEWAY_VERSION,
                offline=True,
            )
        assert exc_mb.value.code == "environment_native_flag_forbidden", bad_args

    # Positive controls under active gateway: '--' literals and prompt text "attach" succeed.
    ok_sep = agent_run.plan(mgr_gw, oc_frag_gw, native_args=["run", "--", "--attach", "http://127.0.0.1:4096"], offline=True)
    assert list(ok_sep.argv[-3:]) == ["--", "--attach", "http://127.0.0.1:4096"]
    ok_prompt = agent_run.plan(mgr_gw, oc_frag_gw, native_args=["run", "attach"], offline=True)
    assert ok_prompt.argv[-1] == "attach"

    # Also blocked under hardened posture or locked permissions even on direct route.
    mgr_hard, _ = _setup_isolated_env(tmp_path / "hard", monkeypatch, harnesses=("opencode",), posture="hardened")
    oc_frag_hard = agent_env.resolve_environment(mgr_hard, "opencode", "dev", repair=False)
    for bad_args in (["attach", "http://127.0.0.1:4096"], ["run", "--attach=http://127.0.0.1:4096"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr_hard, oc_frag_hard, native_args=bad_args, offline=True)

    mgr_perm, _ = _setup_isolated_env(tmp_path / "perm", monkeypatch, harnesses=("opencode",), posture="permissive")
    oc_frag_perm = agent_env.resolve_environment(mgr_perm, "opencode", "dev", repair=False)
    locked_oc = {**oc_frag_perm, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
        agent_run.plan(mgr_perm, locked_oc, native_args=["run", "--attach", "http://127.0.0.1:4096"], offline=True)

    # Positive control: unlocked direct permissive without providers allows --attach and attach.
    ok_direct = agent_run.plan(mgr_perm, oc_frag_perm, native_args=["run", "--attach=http://127.0.0.1:4096"], offline=True)
    assert "--attach=http://127.0.0.1:4096" in ok_direct.argv

    # Also blocked when profile declares providers (has_providers=True) on direct permissive route.
    mgr_prov, _ = _setup_isolated_env(
        tmp_path / "prov",
        monkeypatch,
        harnesses=("opencode",),
        posture="permissive",
        providers_by_harness={
            "opencode": {
                "corp_oa": {
                    "endpoint": "https://api.corp.example/v1",
                    "env_name": "CORP_OA_KEY",
                    "models": ["gpt-5.4"],
                }
            }
        },
    )
    monkeypatch.setenv("CORP_OA_KEY", "test-key")
    oc_frag_prov = agent_env.resolve_environment(mgr_prov, "opencode", "dev", repair=False)
    for bad_args in (["attach", "http://127.0.0.1:4096"], ["run", "--attach", "http://127.0.0.1:4096"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr_prov, oc_frag_prov, native_args=bad_args, offline=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_codex_ignore_flags_and_restricted_toml_tables(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "--ignore-rules" in agent_run._PERMISSION_BYPASS_FLAGS

    # 1. Hardened posture & locked permissions block --ignore-user-config, --ignore-rules,
    #    sandbox_workspace_write.*, and shell_environment_policy.* (dotted and inline tables).
    mgr_hard, _ = _setup_isolated_env(tmp_path / "hard", monkeypatch, harnesses=("codex",), posture="hardened")
    codex_hard = agent_env.resolve_environment(mgr_hard, "codex_cli", "dev", repair=False)
    for flag_args in (["--ignore-user-config"], ["--ignore-rules"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr_hard, codex_hard, native_args=flag_args, offline=True)

    restricted_toml_cases = (
        ["-c", "sandbox_workspace_write.network_access=true"],
        ["-c", "sandbox_workspace_write={network_access=true}"],
        ["-c", "shell_environment_policy.inherit=all"],
        ["-c", 'shell_environment_policy={inherit="all"}'],
    )
    for toml_args in restricted_toml_cases:
        with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
            agent_run.plan(mgr_hard, codex_hard, native_args=toml_args, offline=True)

    # 2. Locked permissions: --ignore-rules raises environment_permissions_locked; --ignore-user-config &
    #    restricted TOML tables also refused.
    mgr_perm, _ = _setup_isolated_env(tmp_path / "perm", monkeypatch, harnesses=("codex",), posture="permissive")
    codex_perm = agent_env.resolve_environment(mgr_perm, "codex_cli", "dev", repair=False)
    locked_codex = {**codex_perm, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.plan(mgr_perm, locked_codex, native_args=["--ignore-rules"], offline=True)
    with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
        agent_run.plan(mgr_perm, locked_codex, native_args=["--ignore-user-config"], offline=True)
    for toml_args in restricted_toml_cases:
        with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
            agent_run.plan(mgr_perm, locked_codex, native_args=toml_args, offline=True)

    # Positive control: unlocked direct permissive without providers allows benign settings.
    ok_direct = agent_run.plan(
        mgr_perm,
        codex_perm,
        native_args=["--ignore-user-config", "-c", "sandbox_workspace_write.network_access=false"],
        offline=True,
    )
    assert "--ignore-user-config" in ok_direct.argv

    # Also blocked under has_providers=True on direct permissive route for --ignore-user-config & --ignore-rules.
    mgr_prov, _ = _setup_isolated_env(
        tmp_path / "prov",
        monkeypatch,
        harnesses=("codex",),
        posture="permissive",
        providers_by_harness={
            "codex_cli": {
                "corp_oa": {
                    "endpoint": "https://api.corp.example/v1",
                    "env_name": "CORP_OA_KEY",
                    "models": ["gpt-5.4"],
                }
            }
        },
    )
    monkeypatch.setenv("CORP_OA_KEY", "test-key")
    codex_prov = agent_env.resolve_environment(mgr_prov, "codex_cli", "dev", repair=False)
    for flag_args in (["--ignore-user-config"], ["--ignore-rules"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr_prov, codex_prov, native_args=flag_args, offline=True)

    # 3. Managed gateway backend in model_backend rejects restricted TOML tables AND inline tables
    #    for approval_policy / sandbox_mode while permitting plain strings.
    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path / "perm")
    for bad_toml in (
        *restricted_toml_cases,
        ["-c", "approval_policy={reject={sandbox_approval=true}}"],
        ["-c", 'sandbox_mode={type="danger-full-access"}'],
    ):
        with pytest.raises(model_backend.ModelBackendError) as exc_mb:
            model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex", *bad_toml],
                {},
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
        assert exc_mb.value.code == "environment_native_config_forbidden", bad_toml

    ok_mb = model_backend.bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "-c", 'approval_policy="on-request"', "-c", "sandbox_mode=workspace-write"],
        {},
        gateway_binding=binding,
        codex_help_probe=lambda _exe: "",
    )
    assert 'model_provider="csk_gateway"' in ok_mb.argv


# ---------------------------------------------------------------------------
# 2. Option-scanner attached short values, unknown long flags, OpenCode -cm/-im, Pi -ma
# ---------------------------------------------------------------------------


def test_option_scanner_attached_short_values_codex_insert_and_unknown_long_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Attached short value-taking flags MUST NOT consume the following '--'.
    assert model_backend.split_harness_options("codex_cli", ["-mgpt-5.4", "--", "explain"]) == (
        ["-mgpt-5.4"],
        ["--", "explain"],
    )
    assert model_backend.split_harness_options("codex_cli", ["-C/tmp", "--", "explain"]) == (
        ["-C/tmp"],
        ["--", "explain"],
    )
    assert model_backend.split_harness_options("claude_code", ["-nfoo", "--", "--settings", "lit"]) == (
        ["-nfoo"],
        ["--", "--settings", "lit"],
    )
    assert model_backend.split_harness_options("claude_code", ["-pnfoo", "--", "--settings", "lit"]) == (
        ["-pnfoo"],
        ["--", "--settings", "lit"],
    )

    # Unknown long flags immediately before '--' fail closed (do NOT halt option scanning).
    for env_id, tokens in (
        ("claude_code", ["--unknown-future-flag", "--", "--settings", "evil.json"]),
        ("codex_cli", ["--unknown-future-flag", "--", "-c", "model_provider=evil"]),
        ("opencode", ["run", "--unknown-future-flag", "--", "--auto"]),
        ("antigravity", ["--unknown-future-flag", "--", "--remote-control"]),
    ):
        opts, post = model_backend.split_harness_options(env_id, tokens)
        assert opts == tokens and post == [], (env_id, tokens)

    # Inline '=val' on unknown long flag and known boolean long flags still stop at '--'.
    for env_id, flag in (
        ("claude_code", "--verbose"),
        ("claude_code", "--print"),
        ("claude_code", "--continue"),
        ("claude_code", "--dangerously-skip-permissions"),
        ("claude_code", "--unknown-future-flag=val"),
        ("codex_cli", "--no-daemon"),
        ("codex_cli", "--full-auto"),
        ("codex_cli", "--yolo"),
        ("codex_cli", "--skip-git-repo-check"),
        ("opencode", "--continue"),
        ("antigravity", "--yolo"),
    ):
        opts, post = model_backend.split_harness_options(env_id, [flag, "--", "--lit"])
        assert opts == [flag] and post == ["--", "--lit"], (env_id, flag)

    # Codex managed flags are NEVER inserted after any literal '--'.
    gw = _sample_gateway_profile()
    binding = _live_binding(gw, tmp_path)
    for raw_argv in (
        ["/usr/bin/codex", "-mgpt-5.4", "--", "explain", "foo"],
        ["/usr/bin/codex", "-C/tmp", "--", "explain"],
        ["/usr/bin/codex", "--unknown-future-flag", "--", "explain"],
        ["/usr/bin/codex", "-m", "--", "explain"],
    ):
        adapted = model_backend.bind_model_backend(
            "codex_cli",
            raw_argv,
            {},
            gateway_binding=binding,
            codex_help_probe=lambda _exe: "",
        )
        sep_idx = adapted.argv.index("--")
        provider_idx = adapted.argv.index('model_provider="csk_gateway"')
        assert provider_idx < sep_idx, (raw_argv, adapted.argv)
        if "-m" in raw_argv and raw_argv[raw_argv.index("-m") + 1] == "--":
            assert adapted.argv[adapted.argv.index("-m") + 1] == "--"

    # Unknown long flag before '--' cannot smuggle forbidden flags in model_backend.
    with pytest.raises(model_backend.ModelBackendError) as exc_cl:
        model_backend.bind_model_backend(
            "claude_code",
            ["/usr/bin/claude", "--unknown-future-flag", "--", "--settings", "/tmp/evil.json"],
            {},
            offline=True,
        )
    assert exc_cl.value.code == "environment_native_flag_forbidden"

    with pytest.raises(model_backend.ModelBackendError) as exc_cx:
        model_backend.bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex", "--unknown-future-flag", "--", "-c", "model_provider=evil"],
            {},
            gateway_binding=binding,
            codex_help_probe=lambda _exe: "",
        )
    assert exc_cx.value.code == "environment_provider_override_forbidden"


def test_opencode_clustered_model_extraction_rewriting_and_pi_ma_flag() -> None:
    id_map = {"corp_oa": "csk_gw_0123456789abcdef"}

    # OpenCode: -cm=prov/model, -im prov/model, -im=prov/model across all 3 extraction/rewrite modules.
    for argv_tail, expected_rewritten in (
        (["run", "-cm=corp_oa/gpt-5.4"], ["run", "-cm=csk_gw_0123456789abcdef/gpt-5.4"]),
        (["run", "-im", "corp_oa/gpt-5.4"], ["run", "-im", "csk_gw_0123456789abcdef/gpt-5.4"]),
        (["run", "-im=corp_oa/gpt-5.4"], ["run", "-im=csk_gw_0123456789abcdef/gpt-5.4"]),
        (["run", "-cm", "corp_oa/gpt-5.4"], ["run", "-cm", "csk_gw_0123456789abcdef/gpt-5.4"]),
    ):
        assert model_backend._extract_opencode_argv_models(["/usr/bin/opencode", *argv_tail]) == ["corp_oa/gpt-5.4"]
        out_argv, opaque = model_backend._rewrite_opencode_argv_model(["/usr/bin/opencode", *argv_tail], id_map)
        assert opaque == "csk_gw_0123456789abcdef"
        assert out_argv == ["/usr/bin/opencode", *expected_rewritten]
        assert agent_run._parse_native_model(argv_tail, env_id="opencode") == (True, "corp_oa/gpt-5.4")
        mut = list(argv_tail)
        agent_run._rewrite_native_model(mut, "corp_oa/gpt-5.4", "csk_gw_0123456789abcdef/gpt-5.4", env_id="opencode")
        assert mut == expected_rewritten
        assert agent_models._option(argv_tail, ("--model", "-m"), env_id="opencode") == "corp_oa/gpt-5.4"

    # Negative controls: -sm (session value "m") and -cs -m (session value "-m") are NOT model flags.
    assert model_backend._extract_opencode_argv_models(["/usr/bin/opencode", "run", "-sm"]) == []
    assert model_backend._extract_opencode_argv_models(["/usr/bin/opencode", "run", "-cs", "-m"]) == []
    assert agent_run._parse_native_model(["run", "-sm"], env_id="opencode") == (False, None)
    assert agent_models._option(["run", "-cs", "-m"], ("--model", "-m"), env_id="opencode") is None

    # Pi: stale '-m' exemption removed so '-ma' and '-ma=1' are detected as approve flags.
    assert model_backend._pi_token_is_approve_flag("-ma") is True
    assert model_backend._pi_token_is_approve_flag("-ma=1") is True
    for ok_tok in ("-na", "-nalpha", "-talpha", "-ealpha", "-xtalpha"):
        assert model_backend._pi_token_is_approve_flag(ok_tok) is False, ok_tok

    with pytest.raises(model_backend.ModelBackendError) as exc_pi:
        model_backend.bind_model_backend("pi", ["/usr/bin/pi", "-ma"], {})
    assert exc_pi.value.code == "environment_native_flag_forbidden"


# ---------------------------------------------------------------------------
# 3. Punycode wildcard refusal (:p2 / :p2b / host_matches_rule) vs denylists
# ---------------------------------------------------------------------------


def test_punycode_wildcard_refused_on_allowlists_and_preserved_on_denylists() -> None:
    # Default host_matches_rule refuses xn-- labels on wildcard & dot rules unless exact-matched.
    for host in (
        "xn--80ak6aa92e.corp.example",
        "XN--80ak6aa92e.corp.example",
        "sub.xn--corp-9fa.example",
    ):
        for rule in ("*.corp.example", ".corp.example", "*.xn--corp-9fa.example", ".xn--corp-9fa.example"):
            assert gateway_config.host_matches_rule(host, rule) is False, (host, rule)

    # Exact match admits verbatim Punycode host; regular ASCII still matches wildcards.
    assert gateway_config.host_matches_rule("xn--idp-9fa.corp.example", "xn--idp-9fa.corp.example") is True
    assert gateway_config.host_matches_rule("idp.corp.example", "*.corp.example") is True
    assert gateway_config.host_matches_rule("idp.corp.example", ".corp.example") is True

    # Denylist matching (allow_punycode_wildcard=True) still blocks xn-- hosts under wildcard rules.
    assert (
        gateway_config.host_matches_rule(
            "xn--80ak6aa92e.corp.example",
            "*.corp.example",
            allow_punycode_wildcard=True,
        )
        is True
    )
    assert (
        gateway_config.host_matches_rule(
            "xn--80ak6aa92e.corp.example",
            ".corp.example",
            allow_punycode_wildcard=True,
        )
        is True
    )

    # is_login_phase_host_admitted refuses xn-- against wildcard/dot rules, admits exact match.
    assert gateway_connect.is_login_phase_host_admitted("xn--80ak6aa92e.corp.example", ("*.corp.example", ".corp.example")) is False
    assert gateway_connect.is_login_phase_host_admitted("xn--idp-9fa.corp.example", ("xn--idp-9fa.corp.example",)) is True
    assert gateway_connect.is_login_phase_host_admitted("idp.corp.example", ("*.corp.example",)) is True

    # Live :p2b and :p2 loopback verification.
    async def _send_connect(port: int, target: str, auth_header: str | None = None) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
            if auth_header:
                req += f"Proxy-Authorization: {auth_header}\r\n"
            req += "\r\n"
            writer.write(req.encode("ascii"))
            await writer.drain()
            return await asyncio.wait_for(reader.read(4096), timeout=3.0)
        finally:
            writer.close()
            await writer.wait_closed()

    async def _exercise_relays() -> None:
        broker = gateway_connect.ConnectBrokerConfig(
            broker_url="https://127.0.0.1:1",
            auth_username="csk",
            require_zone_echo=False,
        )
        # :p2b with wildcard/dot login_allowed_hosts refuses xn-- host with gateway_login_host_not_allowed.
        p2b_cfg = gateway_connect.BrowserLoginConnectConfig(
            broker=broker,
            login_allowed_hosts=("*.corp.example", ".corp.example"),
            root_pid=os.getpid(),
            peer_verifier=lambda _p, _l: True,
        )
        async with gateway_connect.BrowserLoginConnectServer(p2b_cfg, token_provider=None) as p2b:
            resp = await _send_connect(p2b.port, "xn--80ak6aa92e.corp.example:443")
            assert b"403" in resp and b"gateway_login_host_not_allowed" in resp

        # :p2 CLI mode refuses xn-- on wildcard run_allowed_hosts (unlisted) while STILL blocking
        # xn-- on wildcard blocked_hosts (gateway_host_blocked).
        p2_cfg = gateway_connect.ConnectRelayConfig(
            broker=broker,
            run_allowed_hosts=("*.corp.example",),
            blocked_hosts=("*.blocked.example",),
            unlisted_hosts="refuse",
            auth_mode="capability",
        )
        async with gateway_connect.ConnectRelayServer(p2_cfg) as p2:
            import base64

            basic = "Basic " + base64.b64encode(f"cap:{p2.capability}".encode("ascii")).decode("ascii")
            resp_allow = await _send_connect(p2.port, "xn--80ak6aa92e.corp.example:443", auth_header=basic)
            assert b"403" in resp_allow and b"gateway_host_unlisted" in resp_allow
            resp_block = await _send_connect(p2.port, "xn--evil.blocked.example:443", auth_header=basic)
            assert b"403" in resp_block and b"gateway_host_blocked" in resp_block

        # :p2 GUI mode refuses xn-- on wildcard gui_connect_allowed_hosts while STILL blocking
        # xn-- on wildcard blocked_hosts.
        p2_gui_cfg = gateway_connect.ConnectRelayConfig(
            broker=broker,
            gui_connect_allowed_hosts=("*.corp.example",),
            blocked_hosts=("*.corp.example",),
            unlisted_hosts="refuse",
            auth_mode="peer_uid",
            peer_uid_verifier=lambda _p, _l: True,
        )
        async with gateway_connect.ConnectRelayServer(p2_gui_cfg) as p2_gui:
            resp_gui = await _send_connect(p2_gui.port, "xn--80ak6aa92e.corp.example:443")
            assert b"403" in resp_gui and b"gateway_host_blocked" in resp_gui

    asyncio.run(_exercise_relays())


# ---------------------------------------------------------------------------
# 4. Headless._terminate() orphan process group & EpochPin.confirm_observed()
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX process groups required")
def test_headless_terminate_kills_orphan_process_group_when_child_is_none(tmp_path: Path) -> None:
    # Spawn a leader in a new session that forks a SIGTERM-ignoring grandchild and exits immediately,
    # leaving an active orphan process group after self.child is None.
    pid_file = tmp_path / "grandchild.pid"
    script = textwrap.dedent(
        f"""
        import os, signal, subprocess, sys, time
        child_code = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
        gc = subprocess.Popen([sys.executable, "-c", child_code], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        open({str(pid_file)!r}, "w", encoding="utf-8").write(str(gc.pid))
        """
    )
    leader = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    pgid = leader.pid
    leader.wait(timeout=5)
    deadline = time.monotonic() + 3.0
    while not pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert pid_file.exists()
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())

    try:
        # Confirm orphan group is genuinely alive before calling _terminate().
        os.killpg(pgid, 0)
        headless = station_runtime.Headless.__new__(station_runtime.Headless)
        import threading

        headless.lock = threading.Lock()
        headless.stopping = False
        headless.child = None
        headless.group = pgid

        terminated = headless._terminate(closing=True)
        assert terminated is True
        assert headless.group is None
        with pytest.raises(ProcessLookupError):
            os.killpg(pgid, 0)
    finally:
        for pid in (gc_pid, pgid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_connect_relay_epoch_watcher_calls_confirm_observed_after_reverify(tmp_path: Path) -> None:
    epoch_file = tmp_path / "gateway.epoch"

    def _write_epoch(epoch: int, gen: int, *, revoked: bool = False) -> None:
        # Atomic, like `csk gateway login`: the relay polls this file every
        # 0.05 s, and a poll that read a half-written file would latch a
        # revocation the assertions below do not expect.
        document = json.dumps({"epoch": epoch, "login_generation": gen, "revoked": revoked}) + "\n"
        gateway_keychain._write_file_0600_atomic(epoch_file, document.encode("utf-8"))

    _write_epoch(1, 1)

    class _CountingProvider:
        def __init__(self) -> None:
            self.calls = 0
            self.fail_transient = True

        @property
        def revoked(self) -> bool:
            return False

        async def get_access_token(self) -> str:
            self.calls += 1
            if self.fail_transient:
                raise RuntimeError("transient network blip")
            return "fresh-token"

    async def _run() -> None:
        provider = _CountingProvider()
        cfg = gateway_connect.ConnectRelayConfig(
            broker=gateway_connect.ConnectBrokerConfig(
                broker_url="https://127.0.0.1:1",
                auth_username="csk",
                require_zone_echo=False,
            ),
            epoch_file=epoch_file,
            epoch_poll_interval=0.05,
        )
        async with gateway_connect.ConnectRelayServer(cfg, token_provider=provider) as relay:
            pin = relay._epoch_pin
            assert pin is not None
            # Monotonic re-login advance (same revocation count: 2 - 2 == 1 - 1).
            _write_epoch(2, 2)
            # First poll hits transient failure -> NOT revoked, pending stays unconfirmed.
            await asyncio.sleep(0.14)
            assert relay.revoked is False
            assert provider.calls >= 1
            assert pin._pending_observed == (2, 2)

            # Now allow reverify to succeed -> confirm_observed() clears _pending_observed
            # and stops repeated calls on later poll ticks.
            provider.fail_transient = False
            await asyncio.sleep(0.14)
            assert relay.revoked is False
            assert pin._pending_observed is None
            assert pin._last_observed == (2, 2)
            settled_calls = provider.calls
            await asyncio.sleep(0.16)
            assert provider.calls == settled_calls

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. Absolute-only local_file_allowed_roots & Windows/UNC root normalization
# ---------------------------------------------------------------------------


def test_local_file_allowed_roots_require_absolute_and_reject_windows_unc_roots(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. is_bare_filesystem_root rejects Windows drive and UNC roots even on POSIX.
    for bare in (
        "/",
        "/.",
        "/..",
        "/a/..",
        "C:",
        "C:\\",
        "C:/",
        "C:\\.",
        "C:/..",
        "C:\\a\\..",
        "\\\\server\\share",
        "\\\\server\\share\\",
        "\\\\server\\share\\.",
        "\\\\server\\share\\..",
        "//server/share",
        "//server/share/.",
        "\\\\?\\C:\\.",
        "\\\\?\\UNC\\server\\share",
        "\\\\?\\UNC\\server\\share\\.",
    ):
        assert config.is_bare_filesystem_root(bare) is True, repr(bare)

    for non_bare in ("/var/shared-models", "~/models", "C:\\models", "\\\\server\\share\\models"):
        assert config.is_bare_filesystem_root(non_bare) is False, repr(non_bare)

    # 2. _parse_network_config rejects relative paths AND Windows/UNC bare roots.
    for bad_root in ("models", "relative/dir", "./models", "C:\\.", "C:/..", "\\\\server\\share", "//server/share"):
        with pytest.raises(config.ConfigError, match="network_config_invalid"):
            config._parse_network_config({"local_file_allowed_roots": [bad_root]})

    # Positive control: absolute path and '~'-prefixed path accepted.
    ok_net = config._parse_network_config({"local_file_allowed_roots": [str(tmp_path / "models"), "~/models"]})
    assert ok_net.local_file_allowed_roots == (str(tmp_path / "models"), "~/models")

    # 3. LocalFileFetcher rejects relative allowed roots BEFORE any Path.cwd() resolution,
    #    even if cwd/<relative> exists on disk and contains the target file!
    rel_dir = tmp_path / "models"
    rel_dir.mkdir()
    weights = rel_dir / "model.gguf"
    weights.write_bytes(b"GGUF-test")
    monkeypatch.chdir(tmp_path)

    for rel_root in ("models", "relative/dir", "./models"):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_rel:
            model_fetchers.LocalFileFetcher._match_allowed_root(weights, [rel_root])
        assert exc_rel.value.code == "model_staging_unsafe", repr(rel_root)

        with pytest.raises(model_fetchers.ModelFetcherError) as exc_open:
            model_fetchers.LocalFileFetcher.open_confined_path(weights, [rel_root])
        assert exc_open.value.code == "model_staging_unsafe", repr(rel_root)

    for win_root in ("C:\\.", "C:/..", "\\\\server\\share", "//server/share", "\\\\?\\UNC\\server\\share"):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_win:
            model_fetchers.LocalFileFetcher._match_allowed_root(weights, [win_root])
        assert exc_win.value.code == "model_fetcher_disallowed", repr(win_root)

    # Positive control: absolute root succeeds.
    fd, _st, _disp = model_fetchers.LocalFileFetcher.open_confined_path(weights, [str(rel_dir)])
    os.close(fd)


# ---------------------------------------------------------------------------
# 6. Final URL credential scrubbing (hf:// and BitTorrent/magnet errors)
# ---------------------------------------------------------------------------


def test_url_credential_scrubbing_hf_and_bittorrent(tmp_path: Path) -> None:
    secret = "s3cr3tTok3nVal"
    fspec = model_fetchers.FetchFileSpec(rel_path="model.gguf", expected_size=4, expected_sha256="a" * 64)

    for hf_source in (
        f"hf://alice:{secret}@org/model",
        f"hf://alice:{secret}@org/model?foo=1",
        f"hf://alice:{secret}@org/model/extra",
    ):
        spec = model_fetchers.FetchArtifactSpec(
            fetcher="huggingface",
            source=hf_source,
            files=(fspec,),
            revision="a" * 40,
        )
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_hf:
            model_fetchers.HuggingFaceFetcher.resolve_pinned_file_url(spec, fspec)
        msg = str(exc_hf.value)
        assert secret not in msg, (hf_source, msg)
        assert "[REDACTED]@" in msg, (hf_source, msg)

    with pytest.raises(model_fetchers.ModelFetcherError) as exc_mag:
        model_fetchers._extract_magnet_trackers(f"https://alice:{secret}@evil.example/foo")
    assert secret not in str(exc_mag.value)
    assert "[REDACTED]@" in str(exc_mag.value)

    with pytest.raises(model_fetchers.ModelFetcherError) as exc_aria:
        model_fetchers.build_aria2c_argv(
            aria2c_bin="/usr/bin/aria2c",
            staging_dir=tmp_path,
            source_arg=f"-https://alice:{secret}@evil.example/a.torrent",
            ephemeral_port=40000,
            select_file="1",
        )
    assert secret not in str(exc_aria.value)
    assert "[REDACTED]@" in str(exc_aria.value)

    bt = model_fetchers.BitTorrentFetcher(aria2c_bin="/usr/bin/aria2c")
    bt_policy = model_fetchers.FetchPolicy(
        allowed_model_fetchers=("bittorrent",),
        sensitive_egress=False,
    )
    bt_spec = model_fetchers.FetchArtifactSpec(
        fetcher="bittorrent",
        source=f"magnet:?xt=urn:btih:{'a' * 40}&tr=http%3A%2F%2Falice%3A{secret}%40tracker.example%2Fannounce",
        files=(model_fetchers.FetchFileSpec(rel_path="m.gguf", expected_size=4, expected_sha256="a" * 64, torrent_file_index=1),),
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_tr:
        bt._validate_and_prepare(bt_spec, tmp_path, bt_policy)
    assert exc_tr.value.code == "model_fetcher_tracker_required"
    assert secret not in str(exc_tr.value)
    assert "[REDACTED]@" in str(exc_tr.value)


# ---------------------------------------------------------------------------
# 7. system_sensitive_egress_floor & _verify_windows_authenticode TypeError
# ---------------------------------------------------------------------------


def test_system_sensitive_egress_floor_persisted_and_non_bypassable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_cfg_path = tmp_path / "config.json"
    sys_cfg_path = tmp_path / "system-config.json"
    monkeypatch.setenv("CSK_CONFIG", str(user_cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
    monkeypatch.setattr(config, "verify_system_config_custody", lambda _p, **_kw: True)

    # 1. User config MUST NOT set system_sensitive_egress_floor directly.
    user_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": config.LATEST_SCHEMA_VERSION,
                "skills_root": str(tmp_path / "skills"),
                "network": {"system_sensitive_egress_floor": True},
                "projects": {},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(config.ConfigError, match=r"network_config_invalid.*system_sensitive_egress_floor"):
        config.load_config(user_cfg_path)

    # 2. Unlocked System Policy sensitive_egress: true persists system_sensitive_egress_floor=True
    #    on NetworkConfig, omits it from serialization, and emits policy_widening_forbidden
    #    in resolve_network_route() without passing system_network explicitly.
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "network": {
                    "sensitive_egress": True,
                    "gateways": {"corp": _sample_gateway_dict("corp")},
                },
            }
        ),
        encoding="utf-8",
    )
    user_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": config.LATEST_SCHEMA_VERSION,
                "skills_root": str(tmp_path / "skills"),
                "network": {"gateway": "corp"},
                "projects": {},
            }
        ),
        encoding="utf-8",
    )
    loaded = config.load_config(user_cfg_path)
    assert loaded.network.sensitive_egress is True
    assert loaded.network.system_sensitive_egress_floor is True
    assert "system_sensitive_egress_floor" not in config._serialize_network_config(loaded.network)

    for kwargs in (
        {"cli_route": "direct"},
        {"cli_gateway": "direct"},
        {"profile_gateway": "direct"},
    ):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_gw:
            gateway_config.resolve_network_route(loaded, system_locks=set(), **kwargs)
        assert exc_gw.value.code == "policy_widening_forbidden", kwargs

    # Also when final_route resolves to 'direct' (no gateway configured) under unlocked system floor.
    user_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": config.LATEST_SCHEMA_VERSION,
                "skills_root": str(tmp_path / "skills"),
                "network": {},
                "projects": {},
            }
        ),
        encoding="utf-8",
    )
    loaded_no_gw = config.load_config(user_cfg_path)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_nogw:
        gateway_config.resolve_network_route(loaded_no_gw, system_locks=set())
    assert exc_nogw.value.code == "policy_widening_forbidden"

    # 3. Positive control: user-only sensitive_egress=true (no system config) still emits
    #    network_route_conflict rather than policy_widening_forbidden.
    sys_cfg_path.unlink()
    user_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": config.LATEST_SCHEMA_VERSION,
                "skills_root": str(tmp_path / "skills"),
                "network": {"sensitive_egress": True, "gateways": {"corp": _sample_gateway_dict("corp")}, "gateway": "corp"},
                "projects": {},
            }
        ),
        encoding="utf-8",
    )
    user_only = config.load_config(user_cfg_path)
    assert user_only.network.system_sensitive_egress_floor is False
    with pytest.raises(gateway_config.GatewayConfigError) as exc_conflict:
        gateway_config.resolve_network_route(user_only, system_locks=set(), cli_route="direct")
    assert exc_conflict.value.code == "network_route_conflict"


def test_verify_windows_authenticode_rejects_bare_str_and_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dummy = tmp_path / "app.exe"
    dummy.write_bytes(b"MZ")

    for bad_publishers in ("Anthropic, PBC", b"Anthropic, PBC"):
        with pytest.raises(TypeError):
            station_gui._verify_windows_authenticode(dummy, bad_publishers)  # type: ignore[arg-type]

    # Positive control: collection of publisher strings performs exact membership, never substring matching.
    monkeypatch.setattr(
        mcp_authenticode,
        "verify_windows",
        lambda _path, check_cached_revocation=True: SimpleNamespace(signature="valid", publisher="PBC"),
    )
    assert station_gui._verify_windows_authenticode(dummy, ("Anthropic, PBC",)) is False
    assert station_gui._verify_windows_authenticode(dummy, ("PBC",)) is True


# ---------------------------------------------------------------------------
# 8. Pure-Python ELF32/ELF64 PT_DYNAMIC Parser, Unconditional DT_RUNPATH & readelf Hardening
# ---------------------------------------------------------------------------

import shutil
import struct

from csk import catalog, local_models, model_engines


def _write_binary(path: Path, data: bytes, *, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def _build_synthetic_elf(
    *,
    bits: int = 64,
    endian: str = "<",
    needed: tuple[bytes, ...] = (b"libc.so.6",),
    rpaths: tuple[bytes, ...] = (),
    runpaths: tuple[bytes, ...] = (),
    include_dynamic: bool = True,
    include_dt_null: bool = True,
    duplicate_pt_dynamic: bool = False,
    unterminated_strtab: bool = False,
    bad_strtab_vaddr: bool = False,
    bad_needed_offset: int | None = None,
) -> bytes:
    """Construct a minimal syntactically valid (or deliberately mutated) ELF32/ELF64 binary."""
    is_64 = bits == 64
    ehdr_size = 64 if is_64 else 52
    phentsize = 56 if is_64 else 32
    dyn_entry_size = 16 if is_64 else 8
    ei_class = 2 if is_64 else 1
    ei_data = 1 if endian == "<" else 2
    base_vaddr = 0x400000 if is_64 else 0x08048000

    if not include_dynamic:
        e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1]) + b"\x00" * 9
        if is_64:
            hdr = struct.pack(f"{endian}HHIQQQIHHHHHH", 2, 62, 1, 0, 0, 0, 0, ehdr_size, 0, 0, 0, 0, 0)
        else:
            hdr = struct.pack(f"{endian}HHIIIIIHHHHHH", 2, 3, 1, 0, 0, 0, 0, ehdr_size, 0, 0, 0, 0, 0)
        return e_ident + hdr

    strtab = bytearray(b"\x00")

    def _add_str(raw: bytes) -> int:
        off = len(strtab)
        strtab.extend(raw)
        if not unterminated_strtab:
            strtab.append(0)
        return off

    needed_offs = [_add_str(s) for s in needed]
    if bad_needed_offset is not None:
        needed_offs.append(bad_needed_offset)
    rpath_offs = [_add_str(s) for s in rpaths]
    runpath_offs = [_add_str(s) for s in runpaths]

    phnum = 3 if duplicate_pt_dynamic else 2
    e_phoff = ehdr_size
    strtab_offset = (e_phoff + phnum * phentsize + 15) & ~15
    strtab_vaddr = base_vaddr + strtab_offset
    if bad_strtab_vaddr:
        strtab_vaddr = 0xDEAD0000
    dyn_offset = (strtab_offset + len(strtab) + 15) & ~15
    dyn_vaddr = base_vaddr + dyn_offset

    dyn_entries: list[tuple[int, int]] = [
        (5, strtab_vaddr),  # DT_STRTAB
        (10, len(strtab)),  # DT_STRSZ
    ]
    for o in needed_offs:
        dyn_entries.append((1, o))  # DT_NEEDED
    for o in rpath_offs:
        dyn_entries.append((15, o))  # DT_RPATH
    for o in runpath_offs:
        dyn_entries.append((29, o))  # DT_RUNPATH
    if include_dt_null:
        dyn_entries.append((0, 0))  # DT_NULL

    dyn_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
    dyn_bytes = b"".join(struct.pack(dyn_fmt, tag, val) for tag, val in dyn_entries)
    total_size = dyn_offset + len(dyn_bytes)

    e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1]) + b"\x00" * 9
    if is_64:
        ehdr = e_ident + struct.pack(
            f"{endian}HHIQQQIHHHHHH",
            2,
            62,
            1,
            base_vaddr,
            e_phoff,
            0,
            0,
            ehdr_size,
            phentsize,
            phnum,
            0,
            0,
            0,
        )
        ph_load = struct.pack(
            f"{endian}IIQQQQQQ",
            1,
            5,
            0,
            base_vaddr,
            base_vaddr,
            total_size,
            total_size,
            0x1000,
        )
        ph_dyn = struct.pack(
            f"{endian}IIQQQQQQ",
            2,
            6,
            dyn_offset,
            dyn_vaddr,
            dyn_vaddr,
            len(dyn_bytes),
            len(dyn_bytes),
            8,
        )
    else:
        ehdr = e_ident + struct.pack(
            f"{endian}HHIIIIIHHHHHH",
            2,
            3,
            1,
            base_vaddr,
            e_phoff,
            0,
            0,
            ehdr_size,
            phentsize,
            phnum,
            0,
            0,
            0,
        )
        ph_load = struct.pack(
            f"{endian}IIIIIIII",
            1,
            0,
            base_vaddr,
            base_vaddr,
            total_size,
            total_size,
            5,
            0x1000,
        )
        ph_dyn = struct.pack(
            f"{endian}IIIIIIII",
            2,
            dyn_offset,
            dyn_vaddr,
            dyn_vaddr,
            len(dyn_bytes),
            len(dyn_bytes),
            6,
            4,
        )

    buf = bytearray(total_size)
    buf[0 : len(ehdr)] = ehdr
    buf[e_phoff : e_phoff + phentsize] = ph_load
    buf[e_phoff + phentsize : e_phoff + 2 * phentsize] = ph_dyn
    if duplicate_pt_dynamic:
        buf[e_phoff + 2 * phentsize : e_phoff + 3 * phentsize] = ph_dyn
    buf[strtab_offset : strtab_offset + len(strtab)] = strtab
    buf[dyn_offset : dyn_offset + len(dyn_bytes)] = dyn_bytes
    assert len(dyn_bytes) == len(dyn_entries) * dyn_entry_size
    return bytes(buf)


def _build_macho_64_for_test(
    *,
    endian: str = "<",
    cs_flags: int | None = None,
    direct_code_directory: bool = False,
    include_restrict_segment: bool = False,
) -> bytes:
    magic = b"\xcf\xfa\xed\xfe" if endian == "<" else b"\xfe\xed\xfa\xcf"
    load_cmds = bytearray()
    ncmds = 0

    if include_restrict_segment:
        segname = b"__RESTRICT".ljust(16, b"\x00")
        load_cmds += struct.pack(f"{endian}II", 0x19, 72) + segname + b"\x00" * (72 - 24)
        ncmds += 1

    sig_blob = b""
    lc_sig_off = -1
    if cs_flags is not None:
        cd = struct.pack(">IIII", 0xFADE0C02, 16, 0x20400, cs_flags)
        if direct_code_directory:
            sig_blob = cd
        else:
            blob_offset = 12 + 8
            sig_blob = struct.pack(">III", 0xFADE0CC0, blob_offset + len(cd), 1) + struct.pack(">II", 0, blob_offset) + cd
        lc_sig_off = len(load_cmds)
        load_cmds += struct.pack(f"{endian}IIII", 0x1D, 16, 0, len(sig_blob))
        ncmds += 1

    hdr_size = 32
    sizeofcmds = len(load_cmds)
    dataoff = hdr_size + sizeofcmds
    if lc_sig_off >= 0:
        struct.pack_into(f"{endian}II", load_cmds, lc_sig_off + 8, dataoff, len(sig_blob))

    header = magic + struct.pack(f"{endian}IIIIIII", 0x0100000C, 0, 2, ncmds, sizeofcmds, 0, 0)
    return header + bytes(load_cmds) + sig_blob


def _build_fat_macho_for_test(slices: list[bytes]) -> bytes:
    header_len = 8 + len(slices) * 20
    offset = (header_len + 15) & ~15
    arch_table = bytearray()
    body = bytearray(b"\x00" * (offset - header_len))
    for idx, sl in enumerate(slices):
        arch_table += struct.pack(">IIIII", 0x01000007 + idx, 0, offset, len(sl), 4)
        body += sl
        pad = (-len(sl)) & 15
        body += b"\x00" * pad
        offset += len(sl) + pad
    return struct.pack(">II", 0xCAFEBABE, len(slices)) + bytes(arch_table) + bytes(body)


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("gcc") is None,
    reason="requires Linux + gcc for live ELF PT_DYNAMIC verification",
)
def test_live_gcc_elf_binary_parser_blocks_substring_newline_and_unconditional_runpath(
    tmp_path: Path,
) -> None:
    lib_c = tmp_path / "libgood.c"
    lib_c.write_text("int good_val(void) { return 11; }\n", encoding="utf-8")
    main_c = tmp_path / "main.c"
    main_c.write_text("extern int good_val(void);\nint main(void) { return good_val() == 11 ? 0 : 1; }\n", encoding="utf-8")
    solo_c = tmp_path / "solo.c"
    solo_c.write_text("int main(void) { return 0; }\n", encoding="utf-8")

    # 1. Live gcc ELF with -rpath "/tmp/no dynamic section" (both RPATH & RUNPATH) MUST NOT be misclassified static!
    for label, dtag_flag in (("runpath", "--enable-new-dtags"), ("rpath", "--disable-new-dtags")):
        bin_p = tmp_path / f"no_dyn_{label}"
        subprocess.run(
            ["gcc", str(solo_c), f"-Wl,{dtag_flag},-rpath,/tmp/no dynamic section", "-o", str(bin_p)],
            check=True,
        )
        _needed, raw_rp, raw_rnp, is_static = model_engines._parse_elf_dynamic_binary(bin_p)
        assert is_static is False
        assert "/tmp/no dynamic section" in (raw_rnp if label == "runpath" else raw_rp)
        with pytest.raises(model_engines.ModelEngineError) as exc_sub:
            model_engines.compute_executable_closure_sha256(bin_p, platform_name="linux")
        assert exc_sub.value.code == "local_model_executable_untrusted", label

    # 2. Live gcc ELF with embedded newline header-reset inside DT_RPATH MUST fail closed!
    nl_reset_payload = (
        "$ORIGIN]\n"
        "Dynamic section at offset 0x0 contains 1 entries:\n"
        "  Tag        Type                         Name/Value\n"
        " 0x000000000000001d (RUNPATH)            Library runpath: [$ORIGIN"
    )
    nl_bin = tmp_path / "nl_header_reset"
    subprocess.run(
        ["gcc", str(solo_c), f"-Wl,--disable-new-dtags,-rpath,{nl_reset_payload}", "-o", str(nl_bin)],
        check=True,
    )
    with pytest.raises(model_engines.ModelEngineError) as exc_nl:
        model_engines.compute_executable_closure_sha256(nl_bin, platform_name="linux")
    assert exc_nl.value.code == "local_model_executable_untrusted"

    # 3. Live gcc ELF with external, empty, or colon-empty DT_RUNPATH MUST fail closed unconditionally!
    for label, flags in (
        ("external_runpath", ["-Wl,--enable-new-dtags,-rpath,/tmp/external-libs"]),
        ("leading_colon_runpath", ["-Wl,--enable-new-dtags,-rpath,:$ORIGIN"]),
        ("trailing_colon_runpath", ["-Wl,--enable-new-dtags,-rpath,$ORIGIN:"]),
        ("bare_colon_runpath", ["-Wl,--enable-new-dtags,-rpath,:"]),
        ("empty_cwd_runpath", ["-Wl,--enable-new-dtags", "-Wl,-rpath", "-Wl,"]),
    ):
        bad_rp_bin = tmp_path / label
        subprocess.run(["gcc", str(solo_c), *flags, "-o", str(bad_rp_bin)], check=True)
        with pytest.raises(model_engines.ModelEngineError) as exc_rp:
            model_engines.compute_executable_closure_sha256(bad_rp_bin, platform_name="linux")
        assert exc_rp.value.code == "local_model_executable_untrusted", label

    # 4. Live gcc static binary (if static libc available) classifies cleanly as static with 0 libs.
    static_bin = tmp_path / "static_app"
    static_res = subprocess.run(["gcc", "-static", str(solo_c), "-o", str(static_bin)], capture_output=True, text=True)
    if static_res.returncode == 0:
        assert model_engines._parse_elf_dynamic_binary(static_bin) == ([], [], [], True)
        _, static_sha, static_members = model_engines.compute_executable_closure_sha256(static_bin, platform_name="linux")
        assert len(static_sha) == 64 and static_members == {}

    # 5. Positive control: live PIE & non-PIE executables with closure-safe $ORIGIN/../lib DT_RUNPATH
    #    succeed WITHOUT readelf on PATH and execute cleanly from materialized closure!
    for mode_label, extra_link in (("pie", []), ("nopie", ["-no-pie"])):
        app_root = tmp_path / f"safe_{mode_label}"
        (app_root / "bin").mkdir(parents=True)
        (app_root / "lib").mkdir(parents=True)
        good_so = app_root / "lib" / "libgood.so"
        subprocess.run(["gcc", "-shared", "-fPIC", str(lib_c), "-o", str(good_so)], check=True)
        app_bin = app_root / "bin" / "app"
        subprocess.run(
            [
                "gcc",
                str(main_c),
                *extra_link,
                f"-L{good_so.parent}",
                "-lgood",
                "-Wl,--enable-new-dtags,-rpath,$ORIGIN/../lib",
                "-o",
                str(app_bin),
            ],
            check=True,
        )
        discovered = model_engines.discover_shared_library_dependencies(
            app_bin,
            platform_name="linux",
            which_fn=lambda name: None if name == "readelf" else shutil.which(name),
        )
        assert set(discovered.keys()) == {"libgood.so"}, mode_label
        _, sha, members = model_engines.compute_executable_closure_sha256(app_bin, platform_name="linux")
        assert set(members.keys()) == {"lib/libgood.so"}
        closure = model_engines.prepare_executable_closure(
            app_bin,
            csk_home=tmp_path / f"csk_{mode_label}",
            posture="hardened",
            expected_closure_sha256=sha,
            platform_name="linux",
        )
        assert closure.lib_dir is not None
        shutil.rmtree(app_root)
        rc = subprocess.run(
            [str(closure.launch_executable)],
            env={"LD_LIBRARY_PATH": str(closure.lib_dir)},
            check=False,
        ).returncode
        assert rc == 0, mode_label


def test_pure_python_elf32_elf64_endianness_malformed_and_readelf_fallback_hardening(
    tmp_path: Path,
) -> None:
    # 1. Positive controls across all 4 ELF32/ELF64 x LE/BE combinations + static ELF32/ELF64.
    for bits in (32, 64):
        for endian in ("<", ">"):
            p_dyn = _write_binary(
                tmp_path / f"elf{bits}_{'le' if endian == '<' else 'be'}_dyn",
                _build_synthetic_elf(
                    bits=bits,
                    endian=endian,
                    needed=(b"libgood.so", b"libc.so.6"),
                    rpaths=(b"$ORIGIN",),
                    runpaths=(b"$ORIGIN/../lib",),
                ),
            )
            needed, rpaths, runpaths, is_static = model_engines._parse_elf_dynamic_binary(p_dyn)
            assert is_static is False
            assert needed == ["libgood.so", "libc.so.6"]
            assert rpaths == ["$ORIGIN"]
            assert runpaths == ["$ORIGIN/../lib"]

            p_static = _write_binary(
                tmp_path / f"elf{bits}_{'le' if endian == '<' else 'be'}_static",
                _build_synthetic_elf(bits=bits, endian=endian, include_dynamic=False),
            )
            assert model_engines._parse_elf_dynamic_binary(p_static) == ([], [], [], True)

    # 2. Malformed / truncated / out-of-bounds / newline / invalid-UTF-8 ELF binaries fail closed!
    bad_elfs: dict[str, bytes] = {
        "truncated_8b": b"\x7fELF\x02\x01\x01\x00",
        "truncated_60b_elf64": b"\x7fELF\x02\x01\x01" + b"\x00" * 53,
        "bad_class": b"\x7fELF\x03\x01\x01" + b"\x00" * 61,
        "bad_endian": b"\x7fELF\x02\x09\x01" + b"\x00" * 61,
        "oob_phoff": b"\x7fELF\x02\x01\x01\x00" + b"\x01" * 64,
        "duplicate_pt_dynamic": _build_synthetic_elf(duplicate_pt_dynamic=True),
        "missing_dt_null": _build_synthetic_elf(include_dt_null=False),
        "strtab_outside_pt_load": _build_synthetic_elf(bad_strtab_vaddr=True),
        "oob_needed_offset": _build_synthetic_elf(bad_needed_offset=9999),
        "unterminated_strtab": _build_synthetic_elf(unterminated_strtab=True),
        "newline_in_rpath": _build_synthetic_elf(rpaths=(b"$ORIGIN\n/tmp/evil",)),
        "cr_in_runpath": _build_synthetic_elf(runpaths=(b"$ORIGIN\r/tmp/evil",)),
        "invalid_utf8_needed": _build_synthetic_elf(needed=(b"lib\xff\xfe.so",)),
    }
    for label, blob in bad_elfs.items():
        p_bad = _write_binary(tmp_path / f"bad_{label}", blob)
        with pytest.raises(model_engines.ModelEngineError) as exc_bad:
            model_engines._parse_elf_dynamic_binary(p_bad)
        assert exc_bad.value.code == "local_model_executable_untrusted", label

    # 3. Hardened mock readelf fallback: anchored static check, duplicate headers, entry count mismatch,
    #    and unconditional DT_RPATH + DT_RUNPATH validation.
    stub_exe = _write_binary(tmp_path / "mock_exe", _build_synthetic_elf(include_dynamic=False))

    # Anchored static output passes cleanly.
    _, st_sha, st_members = model_engines.compute_executable_closure_sha256(
        stub_exe,
        platform_name="linux",
        run_cmd=lambda argv, _t: (0, "\nThere is no dynamic section in this file.\n", ""),
    )
    assert len(st_sha) == 64 and st_members == {}

    mock_bad_outputs: dict[str, str] = {
        "substring_no_dynamic_in_rpath": (
            "Dynamic section at offset 0x100 contains 1 entries:\n"
            "  Tag        Type                         Name/Value\n"
            " 0x000000000000000f (RPATH)              Library rpath: [/tmp/no dynamic section]\n"
        ),
        "duplicate_dynamic_header": (
            "Dynamic section at offset 0x100 contains 1 entries:\n"
            "  Tag        Type                         Name/Value\n"
            " 0x000000000000000f (RPATH)              Library rpath: [$ORIGIN]\n"
            "Dynamic section at offset 0x200 contains 1 entries:\n"
            "  Tag        Type                         Name/Value\n"
            " 0x000000000000001d (RUNPATH)            Library runpath: [$ORIGIN]\n"
        ),
        "entry_count_fewer_than_declared": (
            "Dynamic section at offset 0x100 contains 3 entries:\n"
            "  Tag        Type                         Name/Value\n"
            " 0x000000000000000f (RPATH)              Library rpath: [$ORIGIN]\n"
        ),
        "entry_count_more_than_declared": (
            "Dynamic section at offset 0x100 contains 1 entries:\n"
            "  Tag        Type                         Name/Value\n"
            " 0x000000000000000f (RPATH)              Library rpath: [$ORIGIN]\n"
            " 0x0000000000000000 (NULL)               0x0\n"
        ),
        "carriage_return_injection": (
            " 0x000000000000000f (RPATH)              Library rpath: [$ORIGIN]\r\n"
        ),
        "external_runpath_with_safe_rpath": (
            " 0x000000000000000f (RPATH)              Library rpath: [$ORIGIN]\n"
            " 0x000000000000001d (RUNPATH)            Library runpath: [/tmp/evil]\n"
        ),
        "empty_runpath_cwd": (
            " 0x000000000000001d (RUNPATH)            Library runpath: []\n"
        ),
    }
    for label, fake_out in mock_bad_outputs.items():
        with pytest.raises(model_engines.ModelEngineError) as exc_mock:
            model_engines.compute_executable_closure_sha256(
                stub_exe,
                platform_name="linux",
                run_cmd=lambda argv, _t, out=fake_out: (0, out, "") if argv[0] == "readelf" else (1, "", "unexpected"),
            )
        assert exc_mock.value.code == "local_model_executable_untrusted", label


# ---------------------------------------------------------------------------
# 9. Darwin Mach-O CS_RESTRICT (0x0800), Fail-Closed Parsing, self_id Once & otool LC_RPATH
# ---------------------------------------------------------------------------


def test_darwin_macho_cs_restrict_malformed_fail_closed_self_id_and_otool_rpath(
    tmp_path: Path,
) -> None:
    # 1. CS_RESTRICT (0x00000800) detected in thin LE/BE, direct CodeDirectory, and Fat binaries!
    cs_restrict_flag = 0x00000800
    assert model_engines._MACHO_CS_RESTRICT == 0x00000800
    thin_restrict_le = _write_binary(tmp_path / "thin-csr-le", _build_macho_64_for_test(endian="<", cs_flags=cs_restrict_flag))
    thin_restrict_be = _write_binary(tmp_path / "thin-csr-be", _build_macho_64_for_test(endian=">", cs_flags=cs_restrict_flag))
    thin_direct_cd = _write_binary(
        tmp_path / "thin-csr-direct",
        _build_macho_64_for_test(endian="<", cs_flags=cs_restrict_flag, direct_code_directory=True),
    )
    fat_restrict = _write_binary(
        tmp_path / "fat-csr",
        _build_fat_macho_for_test(
            [
                _build_macho_64_for_test(endian="<", cs_flags=0x0),
                _build_macho_64_for_test(endian="<", cs_flags=cs_restrict_flag),
            ]
        ),
    )
    thin_plain = _write_binary(tmp_path / "thin-plain", _build_macho_64_for_test(endian="<", cs_flags=0x0))

    assert model_engines._macho_has_cs_runtime(thin_restrict_le) is True
    assert model_engines._macho_has_cs_runtime(thin_restrict_be) is True
    assert model_engines._macho_has_cs_runtime(thin_direct_cd) is True
    assert model_engines._macho_has_cs_runtime(fat_restrict) is True
    assert model_engines._macho_has_cs_runtime(thin_plain) is False

    # CS_RESTRICT root binary refuses non-system absolute LC_LOAD_DYLIB (DYLD_LIBRARY_PATH stripped at execve).
    mac_root = tmp_path / "mac"
    csr_bin = _write_binary(mac_root / "bin" / "llama-csr", _build_macho_64_for_test(cs_flags=cs_restrict_flag))
    outside_dylib = _write_binary(tmp_path / "outside" / "libabs.dylib", _build_macho_64_for_test(cs_flags=0x0))
    good_dylib = _write_binary(mac_root / "lib" / "libgood.dylib", _build_macho_64_for_test(cs_flags=0x0))

    def _abs_otool(argv: Any, _t: float) -> tuple[int, str, str]:
        if argv[1] == "-l":
            return 0, "", ""
        if argv[1] == "-D":
            return 0, f"{argv[2]}:\n", ""
        return 0, f"{argv[2]}:\n\t{outside_dylib} (compatibility version 0.0.0)\n", ""

    with pytest.raises(model_engines.ModelEngineError) as exc_csr:
        model_engines.compute_executable_closure_sha256(csr_bin, platform_name="darwin", run_cmd=_abs_otool)
    assert exc_csr.value.code == "local_model_executable_untrusted"

    # 2. Malformed / truncated / oversized Mach-O and Fat headers MUST raise local_model_executable_untrusted!
    oversized_ncmds = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x0100000C, 0, 2, 4097, 32776, 0, 0) + b"\x00" * 32776
    oversized_sizeofcmds = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x0100000C, 0, 2, 1, 9999, 0, 0) + b"\x00" * 16
    bad_cmdsize = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x0100000C, 0, 2, 1, 16, 0, 0) + struct.pack("<II", 0x1D, 4) + b"\x00" * 8
    fat_zero = struct.pack(">II", 0xCAFEBABE, 0) + b"\x00" * 32
    fat_too_many = struct.pack(">II", 0xCAFEBABE, 65) + b"\x00" * (65 * 20)
    fat_oob_slice = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x01000007, 0, 4096, 64, 4) + b"\x00" * 32
    bad_sig_magic = (
        b"\xcf\xfa\xed\xfe"
        + struct.pack("<IIIIIII", 0x0100000C, 0, 2, 1, 16, 0, 0)
        + struct.pack("<IIII", 0x1D, 16, 48, 16)
        + struct.pack(">IIII", 0xDEADBEEF, 16, 0, 0)
    )
    for label, blob in (
        ("truncated_7b", b"\xcf\xfa\xed\xfeabc"),
        ("truncated_31b_64", b"\xcf\xfa\xed\xfe" + b"\x00" * 27),
        ("inconsistent_ncmds", b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x0100000C, 0, 2, 1, 0, 0, 0)),
        ("oversized_ncmds", oversized_ncmds),
        ("oversized_sizeofcmds", oversized_sizeofcmds),
        ("bad_cmdsize", bad_cmdsize),
        ("fat_zero", fat_zero),
        ("fat_too_many", fat_too_many),
        ("fat_oob_slice", fat_oob_slice),
        ("bad_sig_magic", bad_sig_magic),
    ):
        bad_m = _write_binary(tmp_path / f"bad_macho_{label}", blob)
        with pytest.raises(model_engines.ModelEngineError) as exc_bad_m:
            model_engines._macho_has_cs_runtime(bad_m)
        assert exc_bad_m.value.code == "local_model_executable_untrusted", label

    # 3. _discover_darwin_dylibs skips self_id AT MOST ONCE and ONLY on non-root dylibs!
    plain_bin = _write_binary(mac_root / "bin" / "llama-plain", _build_macho_64_for_test(cs_flags=0x0))

    # Root executable: forged otool -D self_id MUST NOT cause a malicious LC_LOAD_DYLIB to be skipped!
    def _root_forged_self_id_otool(argv: Any, _t: float) -> tuple[int, str, str]:
        if argv[1] == "-l":
            return 0, "", ""
        if argv[1] == "-D":
            return 0, f"{argv[2]}:\n@rpath/libmissing-evil.dylib\n", ""
        return 0, f"{argv[2]}:\n\t@rpath/libmissing-evil.dylib (compatibility version 0.0.0)\n", ""

    with pytest.raises(model_engines.ModelEngineError) as exc_root_self:
        model_engines.compute_executable_closure_sha256(
            plain_bin,
            platform_name="darwin",
            run_cmd=_root_forged_self_id_otool,
        )
    assert exc_root_self.value.code == "local_model_executable_untrusted"

    # Non-root dylib: duplicate self_id line in otool -L is skipped ONCE; second occurrence is validated!
    def _dylib_dup_self_id_otool(argv: Any, _t: float) -> tuple[int, str, str]:
        target = Path(argv[2]).resolve()
        if argv[1] == "-l":
            if target == plain_bin.resolve():
                return 0, "  cmd LC_RPATH\n  path @executable_path/../lib (offset 12)\n", ""
            return 0, "", ""
        if argv[1] == "-D":
            if target == good_dylib.resolve():
                return 0, f"{target}:\n@rpath/libmissing-second.dylib\n", ""
            return 0, f"{target}:\n", ""
        if target == plain_bin.resolve():
            return 0, f"{target}:\n\t@rpath/libgood.dylib (compatibility version 0.0.0)\n", ""
        return (
            0,
            f"{target}:\n"
            "\t@rpath/libmissing-second.dylib (compatibility version 0.0.0)\n"
            "\t@rpath/libmissing-second.dylib (compatibility version 0.0.0)\n",
            "",
        )

    with pytest.raises(model_engines.ModelEngineError) as exc_dup_self:
        model_engines.compute_executable_closure_sha256(
            plain_bin,
            platform_name="darwin",
            run_cmd=_dylib_dup_self_id_otool,
        )
    assert exc_dup_self.value.code == "local_model_executable_untrusted"

    # 4. _parse_otool_rpaths_raw requires ' (offset <N>)' on path lines and rejects truncated LC_RPATH blocks!
    assert model_engines._parse_otool_rpaths_raw("  cmd LC_RPATH\n  path @executable_path/../lib (offset 12)\n") == [
        "@executable_path/../lib"
    ]
    for bad_otool_l in (
        "  cmd LC_RPATH\n  path @executable_path/../lib\n/tmp/evil (offset 12)\n",
        "  cmd LC_RPATH\n  path @executable_path/../lib (offset abc)\n",
        "  cmd LC_RPATH\n  cmd LC_LOAD_DYLIB\n",
        "  cmd LC_RPATH\n",
    ):
        with pytest.raises(model_engines.ModelEngineError) as exc_ot:
            model_engines._parse_otool_rpaths_raw(bad_otool_l)
        assert exc_ot.value.code == "local_model_executable_untrusted", repr(bad_otool_l)


# ---------------------------------------------------------------------------
# 10. Strict curator-catalog/2 Separation & local_models Strict v2 Typing
# ---------------------------------------------------------------------------


def _strict_v2_catalog_doc() -> dict[str, Any]:
    return {
        "type": "curator-catalog/2",
        "schema_version": 2,
        "catalog_id": "corp",
        "gateway_templates": {
            "corp-llm": {
                "display_name": "Corp LLM Gateway",
                "upstream_base_url": "https://gateway.corp.example/gw",
                "issuer": "https://idp.corp.example/realms/main",
                "client_id": "curator-cli",
                "auth_header": "x-gateway-token",
                "extra_headers": {"x-zone": "eu-west"},
                "provider_prefixes": {"anthropic": "/anthropic", "openai": "/openai/v1"},
                "connect_broker_url": "https://connect-broker.corp.example",
                "connect_login_allowed_hosts": ["idp.corp.example"],
                "connect_run_allowed_hosts": ["git.corp.example"],
            }
        },
        "profiles": {
            "eng": {
                "display_name": "Engineer",
                "source": "https://git.corp.example/ai/profiles.git",
                "dir": "roles/eng",
                "gateway_slot": "corp-llm",
                "gateway_mode": "required",
                "recommended_overlays": ["corp/rules"],
                "recommended_launch_params": {
                    "model": "claude-sonnet-4",
                    "effort": "high",
                    "safe_launch_env": {"BASH_MAX_OUTPUT_LENGTH": "64000"},
                },
            }
        },
        "overlays": {
            "rules": {
                "display_name": "Rules",
                "source": "https://git.corp.example/ai/profiles.git",
                "dir": "overlays/rules",
                "default_weight": 50,
            }
        },
        "skills": {
            "lint": {
                "display_name": "Lint",
                "source": "https://git.corp.example/ai/profiles.git",
                "dir": "skills/lint",
            }
        },
        "models": {
            "qwen-7b": {
                "display_name": "Qwen 7B",
                "family": "qwen3",
                "dialects": ["openai_chat", "openai_responses", "anthropic"],
                "supported_engines": ["llama.cpp", "strata"],
                "artifacts": {
                    "q4_k_m": {
                        "format": "gguf",
                        "min_hardware": {"accelerator": ["metal", "cuda", "cpu"], "memory_gb": 8},
                        "recommended_hardware": {"memory_gb": 16},
                        "files": [
                            {"rel_path": "model.gguf", "bytes": 4096, "sha256": "a" * 64},
                        ],
                        "sources": [
                            {"fetcher": "https", "url": "https://models.corp.example/model.gguf"},
                            {
                                "fetcher": "huggingface",
                                "repo": "Qwen/Qwen3-7B-GGUF",
                                "revision": "a" * 40,
                                "file": "model.gguf",
                            },
                            {
                                "fetcher": "bittorrent",
                                "magnet": "magnet:?xt=urn:btih:" + ("b" * 40),
                                "file_index": 0,
                            },
                            {"fetcher": "local_file", "path": "/var/shared-models/model.gguf"},
                        ],
                        "launch_presets": {
                            "balanced": {
                                "ctx_size": 16384,
                                "gpu_layers": 99,
                                "flash_attn": "on",
                                "jinja": True,
                                "temperature_milli": 200,
                                "min_memory_gb": 8,
                            }
                        },
                    }
                },
            }
        },
    }


def test_catalog_v2_strict_separation_smuggled_keys_cross_fetcher_nulls_and_rlp() -> None:
    # Positive control: clean strict curator-catalog/2 manifest (including bittorrent file_index) admits.
    base = _strict_v2_catalog_doc()
    parsed = catalog.parse_catalog_manifest(base, catalog_name="corp")
    assert parsed.schema == "curator-catalog/2"
    assert parsed.schema_version == 2
    assert parsed.catalog_id == "corp"
    assert "corp-llm" in parsed.gateway_templates
    assert "qwen-7b" in parsed.models

    # 1. Top-level v1 keys, float schema_version, missing required fields, and explicit null refused.
    for mut in (
        {"title": "Legacy"},
        {"description": "Legacy"},
        {"version": "1.0.0"},
        {"id": "corp"},
        {"name": "corp"},
        {"schema": "curator-catalog/2"},
        {"maintainers": ["sec"]},
        {"schema_version": 2.0},
        {"catalog_id": "CorpUpper"},
        {"catalog_id": "con"},
        {"gateway_templates": None},
        {"profiles": None},
        {"overlays": None},
        {"skills": None},
        {"models": None},
        {"extensions": None},
        {"extensions": {"critical": None}},
        {"extensions": {"non_critical": None}},
    ):
        bad = json.loads(json.dumps(base))
        bad.update(mut)
        with pytest.raises(catalog.CatalogError) as exc_top:
            catalog.parse_catalog_manifest(bad, catalog_name="corp")
        assert exc_top.value.code == "catalog_manifest_invalid", mut

    missing_sv = json.loads(json.dumps(base))
    del missing_sv["schema_version"]
    with pytest.raises(catalog.CatalogError) as exc_msv:
        catalog.parse_catalog_manifest(missing_sv, catalog_name="corp")
    assert exc_msv.value.code == "catalog_manifest_invalid"

    # 2. gateway_templates.<id>: forbid ALL v1 keys & explicit nulls in both v2 manifests and flat templates.
    smuggled_tpl_keys: list[dict[str, Any]] = [
        {"blocked_agent_path_prefixes": ["/admin"]},
        {"stream_idle_timeout_seconds": 60},
        {"max_header_bytes": 8192},
        {"health_probe": {"path": "/health", "field": "zone", "expected_zone": "prod"}},
        {"provider_upstream_map": {"openai": "https://api.example"}},
        {"url": "https://gateway.corp.example"},
        {"auth": {"mode": "none"}},
        {"connect_relay": {"broker_url": "https://connect-broker.corp.example"}},
        {"description": "Smuggled v1 description"},
        {"issuer": None},
        {"client_id": None},
        {"auth_header": None},
        {"extra_headers": None},
        {"connect_broker_url": None},
        {"extensions": None},
    ]
    for smuggle in smuggled_tpl_keys:
        bad = json.loads(json.dumps(base))
        bad["gateway_templates"]["corp-llm"].update(smuggle)
        with pytest.raises(catalog.CatalogError) as exc_tpl:
            catalog.parse_catalog_manifest(bad, catalog_name="corp")
        assert exc_tpl.value.code == "catalog_gateway_template_invalid", smuggle

        flat_tpl = json.loads(json.dumps(base["gateway_templates"]["corp-llm"]))
        flat_tpl.update(smuggle)
        with pytest.raises(catalog.CatalogError) as exc_flat:
            catalog.validate_gateway_template("corp-llm", flat_tpl, catalog_name="corp")
        assert exc_flat.value.code == "catalog_gateway_template_invalid", smuggle

    # Pure v1 gateway template inside a strict curator-catalog/2 manifest is also refused.
    bad_v1_in_v2 = json.loads(json.dumps(base))
    bad_v1_in_v2["gateway_templates"]["corp-llm"] = {"url": "https://gateway.corp.example", "auth": {"mode": "none"}}
    with pytest.raises(catalog.CatalogError) as exc_v1_tpl:
        catalog.parse_catalog_manifest(bad_v1_in_v2, catalog_name="corp")
    assert exc_v1_tpl.value.code == "catalog_gateway_template_invalid"

    # 3. models.<id>: forbid list artifacts, v1 model keys, invalid SafeName family, cross-fetcher keys, and nulls.
    bad_list_art = json.loads(json.dumps(base))
    bad_list_art["models"]["qwen-7b"]["artifacts"] = [{"rel_path": "m.gguf", "bytes": 10, "sha256": "a" * 64}]
    with pytest.raises(catalog.CatalogError) as exc_la:
        catalog.parse_catalog_manifest(bad_list_art, catalog_name="corp")
    assert exc_la.value.code == "catalog_manifest_invalid"

    for bad_family in ("Qwen3", "con", "qwen.", "-qwen", "", None):
        bad_fam = json.loads(json.dumps(base))
        bad_fam["models"]["qwen-7b"]["family"] = bad_family
        with pytest.raises(catalog.CatalogError) as exc_fam:
            catalog.parse_catalog_manifest(bad_fam, catalog_name="corp")
        assert exc_fam.value.code == "catalog_manifest_invalid", bad_family

    for bad_source in (
        {"fetcher": "https", "url": "https://models.corp.example/m.gguf", "path": "/etc/passwd"},
        {"fetcher": "https", "url": "https://models.corp.example/m.gguf", "repo": "Qwen/Qwen3-7B-GGUF"},
        {"fetcher": "https", "url": "https://models.corp.example/m.gguf", "file_index": 0},
        {
            "fetcher": "huggingface",
            "repo": "Qwen/Qwen3-7B-GGUF",
            "revision": "a" * 40,
            "file": "model.gguf",
            "url": "https://models.corp.example/m.gguf",
        },
        {
            "fetcher": "huggingface",
            "repo": "Qwen/Qwen3-7B-GGUF",
            "revision": "a" * 40,
            "file": "model.gguf",
            "path": "/var/models/model.gguf",
        },
        {
            "fetcher": "bittorrent",
            "magnet": "magnet:?xt=urn:btih:" + ("b" * 40),
            "path": "/var/models/model.gguf",
        },
        {
            "fetcher": "bittorrent",
            "magnet": "magnet:?xt=urn:btih:" + ("b" * 40),
            "file_index": True,
        },
        {
            "fetcher": "bittorrent",
            "magnet": "magnet:?xt=urn:btih:" + ("b" * 40),
            "file_index": -1,
        },
        {
            "fetcher": "bittorrent",
            "magnet": "magnet:?xt=urn:btih:" + ("b" * 40),
            "file_index": None,
        },
        {"fetcher": "local_file", "path": "/var/models/model.gguf", "url": "https://models.corp.example/m.gguf"},
        {"fetcher": "local_file", "path": "/var/models/model.gguf", "file_index": 0},
    ):
        bad_src = json.loads(json.dumps(base))
        bad_src["models"]["qwen-7b"]["artifacts"]["q4_k_m"]["sources"] = [bad_source]
        with pytest.raises(catalog.CatalogError) as exc_src:
            catalog.parse_catalog_manifest(bad_src, catalog_name="corp")
        assert exc_src.value.code == "catalog_manifest_invalid", bad_source

    # Explicit null inside v2 artifact, preset, profile, overlay, and skill fields refused!
    null_mutations: list[tuple[str, Any]] = [
        ("min_hardware_null", lambda d: d["models"]["qwen-7b"]["artifacts"]["q4_k_m"].update({"min_hardware": None})),
        ("preset_ctx_null", lambda d: d["models"]["qwen-7b"]["artifacts"]["q4_k_m"]["launch_presets"]["balanced"].update({"ctx_size": None})),
        ("preset_jinja_null", lambda d: d["models"]["qwen-7b"]["artifacts"]["q4_k_m"]["launch_presets"]["balanced"].update({"jinja": None})),
        ("profile_rlp_null", lambda d: d["profiles"]["eng"].update({"recommended_launch_params": None})),
        ("profile_rlp_model_null", lambda d: d["profiles"]["eng"]["recommended_launch_params"].update({"model": None})),
        ("profile_dir_null", lambda d: d["profiles"]["eng"].update({"dir": None})),
        ("overlay_weight_null", lambda d: d["overlays"]["rules"].update({"default_weight": None})),
        ("skill_dir_null", lambda d: d["skills"]["lint"].update({"dir": None})),
        ("profile_v1_env_in_v2", lambda d: d["profiles"]["eng"]["recommended_launch_params"].update({"env": {"TZ": "UTC"}})),
    ]
    for label, mut_fn in null_mutations:
        bad_n = json.loads(json.dumps(base))
        mut_fn(bad_n)
        with pytest.raises(catalog.CatalogError) as exc_n:
            catalog.parse_catalog_manifest(bad_n, catalog_name="corp")
        assert exc_n.value.code == "catalog_manifest_invalid", label

    # 4. Leading-dash non-URL source strings refused across profiles, overlays, and skills.
    for section, entry_key in (("profiles", "eng"), ("overlays", "rules"), ("skills", "lint")):
        for bad_source_str in ("--upload-pack=sh", "-evil-opt", " -leading-space"):
            bad_s = json.loads(json.dumps(base))
            bad_s[section][entry_key]["source"] = bad_source_str
            with pytest.raises(catalog.CatalogError) as exc_dash:
                catalog.parse_catalog_manifest(bad_s, catalog_name="corp")
            assert exc_dash.value.code == "catalog_manifest_invalid", (section, bad_source_str)

    # 5. recommended_launch_params preset/quant/quantization string validation (v1 model entry).
    v1_base: dict[str, Any] = {
        "schema_version": 1,
        "id": "corp",
        "models": {
            "coder": {
                "engines": ["llama.cpp"],
                "recommended_launch_params": {"preset": "balanced", "quant": "q4_k_m", "quantization": "Q4_K_M"},
            }
        },
    }
    assert catalog.parse_catalog_manifest(v1_base, catalog_name="corp").models["coder"].recommended_launch_params == {
        "preset": "balanced",
        "quant": "q4_k_m",
        "quantization": "Q4_K_M",
    }
    for rlp_key in ("preset", "quant", "quantization"):
        for bad_val in (None, "", 123, True, {"a": 1}, ["a"], "--evil", "../escape", "bad space"):
            bad_v1 = json.loads(json.dumps(v1_base))
            bad_v1["models"]["coder"]["recommended_launch_params"] = {rlp_key: bad_val}
            with pytest.raises(catalog.CatalogError) as exc_rlp:
                catalog.parse_catalog_manifest(bad_v1, catalog_name="corp")
            assert exc_rlp.value.code == "catalog_manifest_invalid", (rlp_key, bad_val)


def test_local_models_strict_v2_schema_version_int_and_non_nullable_fields() -> None:
    valid_v2: dict[str, Any] = {
        "type": "curator-local-model-profile/2",
        "schema_version": 2,
        "model_profile_id": "qwen3-coder-32b-q4",
        "driver": "local-loopback-backend",
        "engine": "llama.cpp",
        "lifecycle_mode": "managed_shared",
        "executable": "/opt/homebrew/bin/llama-server",
        "executable_closure_sha256": None,
        "weights_path": "/var/models/blobs/sha256/" + ("a" * 64),
        "weights_sha256": "a" * 64,
        "extra_model_files": [{"rel_path": "part2.gguf", "bytes": 4096, "sha256": "b" * 64}],
        "runtime_params": {
            "ctx_size": 32768,
            "gpu_layers": 99,
            "flash_attn": "on",
            "cache_type_k": "q8_0",
            "cache_type_v": "q8_0",
            "parallel": 2,
            "temperature_milli": 200,
            "jinja": True,
            "reasoning_format": "deepseek",
            "operator_extra_args": [],
        },
        "served_model_id": "qwen3-coder-32b",
        "dialects": ["openai_chat", "openai_responses", "anthropic"],
        "attached_endpoint": None,
        "readiness_probe": {"path": "/health", "timeout_seconds": 120},
        "idle_shutdown_seconds": 300,
        "no_cloud_fallback": True,
        "extensions": {"non_critical": {"corp.example/meta": {"tier": "gold"}}},
    }

    # Positive control: integer schema_version=2 and nullable fields set to null admit cleanly.
    prof = local_models.LocalModelProfile.from_dict("qwen3-coder-32b-q4", valid_v2)
    assert prof.id == "qwen3-coder-32b-q4"
    assert prof.idle_shutdown_seconds == 300

    # 1. Float schema_version (2.0) and bool schema_version refused in v2 profile parser.
    for bad_sv in (2.0, True, False, 1, "2", None):
        bad_doc = {**valid_v2, "schema_version": bad_sv}
        with pytest.raises(local_models.LocalModelError) as exc_sv:
            local_models.LocalModelProfile.from_dict("qwen3-coder-32b-q4", bad_doc)
        assert exc_sv.value.code == "local_model_config_invalid", repr(bad_sv)

    # 2. Float schema_version (1.0 / 2.0) and bool refused in local-models.json registry parser.
    for bad_reg_sv in (1.0, 2.0, True, False, "1", None):
        raw_bytes = json.dumps({"schema_version": bad_reg_sv, "models": {}}).encode("utf-8")
        with pytest.raises(local_models.LocalModelError) as exc_rsv:
            local_models._parse_registry_bytes(raw_bytes, source_layer="user")
        assert exc_rsv.value.code == "local_model_store_untrusted", repr(bad_reg_sv)
    assert local_models._parse_registry_bytes(b'{"schema_version": 1, "models": {}}', source_layer="user") == {}

    # 3. Explicit JSON null on non-nullable v2 fields refused!
    for field_name in (
        "extra_model_files",
        "readiness_probe",
        "idle_shutdown_seconds",
        "runtime_params",
        "extensions",
    ):
        bad_null = {**valid_v2, field_name: None}
        with pytest.raises(local_models.LocalModelError) as exc_null:
            local_models.LocalModelProfile.from_dict("qwen3-coder-32b-q4", bad_null)
        assert exc_null.value.code == "local_model_config_invalid", field_name

    for ext_null in ({"critical": None}, {"non_critical": None}):
        bad_ext = {**valid_v2, "extensions": ext_null}
        with pytest.raises(local_models.LocalModelError) as exc_ext:
            local_models.LocalModelProfile.from_dict("qwen3-coder-32b-q4", bad_ext)
        assert exc_ext.value.code == "local_model_config_invalid", ext_null

    for rp_key in (
        "ctx_size",
        "gpu_layers",
        "flash_attn",
        "cache_type_k",
        "cache_type_v",
        "parallel",
        "temperature_milli",
        "jinja",
        "reasoning_format",
        "operator_extra_args",
    ):
        bad_rp = json.loads(json.dumps(valid_v2))
        bad_rp["runtime_params"][rp_key] = None
        with pytest.raises(local_models.LocalModelError) as exc_rp:
            local_models.LocalModelProfile.from_dict("qwen3-coder-32b-q4", bad_rp)
        assert exc_rp.value.code == "local_model_config_invalid", rp_key
