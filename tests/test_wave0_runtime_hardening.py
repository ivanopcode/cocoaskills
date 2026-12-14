"""Wave 0 runtime safety hardening, seeds, offline catalogue, and launch-defaults/2 tests."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tomllib
from typing import Any

import pytest

from csk import (
    agent_env,
    agent_env_seeds,
    agent_models,
    agent_run,
    cli,
    config,
    doctor,
    gateway_config,
    launch_defaults,
)
from test_agent_run import executable


class _FakeStream(io.StringIO):
    def __init__(self, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def _make_profile(
    tmp_path: Path,
    *,
    name: str = "dev",
    system_prompt: str | None = None,
    models_doc: dict[str, object] | None = None,
) -> Path:
    src = tmp_path / f"role-{name}"
    src.mkdir(parents=True, exist_ok=True)
    pkg: dict[str, object] = {"schema_version": 1, "name": name, "version": "1.0.0"}
    if system_prompt is not None:
        ctx = src / "context"
        ctx.mkdir(exist_ok=True)
        (ctx / "system.md").write_text(system_prompt, encoding="utf-8")
        pkg = {
            "schema_version": 2,
            "name": name,
            "version": "1.0.0",
            "context": {
                "modules": [
                    {
                        "path": "system.md",
                        "class": "system",
                        "environments": ["claude_code", "codex_cli", "pi"],
                    }
                ]
            },
        }
    (src / "agent-context.json").write_text(json.dumps(pkg), encoding="utf-8")
    if models_doc is not None:
        (src / "agent-models.json").write_text(json.dumps(models_doc), encoding="utf-8")
    return src


def _set_full_tty(
    monkeypatch: pytest.MonkeyPatch,
    *,
    stdin_tty: bool = True,
    stdout_tty: bool = True,
    stderr_tty: bool = True,
) -> None:
    monkeypatch.setattr(sys, "stdin", _FakeStream(stdin_tty))
    monkeypatch.setattr(sys, "stdout", _FakeStream(stdout_tty))
    monkeypatch.setattr(sys, "stderr", _FakeStream(stderr_tty))
    for var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
        monkeypatch.delenv(var, raising=False)


def _grant_machine_destructive_bypass(mgr: Path) -> None:
    """FIX-18: ``permissions.allow_destructive_bypass`` is a false_wins floor even when unlocked,
    so tests exercising a granted destructive bypass must opt in via machine config."""
    assert cli.main(["config", "set", "permissions.allow_destructive_bypass", "true"]) == cli.EXIT_OK
    assert config.load_config(mgr / "config.json", quiet=True).permissions.allow_destructive_bypass is True


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    home = tmp_path / "user-home"
    home.mkdir(mode=0o700)
    mgr = tmp_path / "csk-home"
    mgr.mkdir(mode=0o700)
    tools = tmp_path / "tools"
    tools.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CSK_CONFIG", str(mgr / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools), os.defpath)))
    for name in ("codex", "claude", "pi", "opencode", "muse", "agy"):
        executable(tmp_path, name, "import sys\nsys.exit(0)\n")
    return mgr, home, tools


# ---------------------------------------------------------------------------
# N2a: _scrub_child_env order fix + active gateway strict env allowlist
# ---------------------------------------------------------------------------


def test_n2a_scrub_child_env_checks_denylist_before_admitted_in_direct_mode() -> None:
    raw = {
        "HOME": "/tmp/operator",
        "PATH": "/usr/bin",
        "CLAUDE_CONFIG_DIR": "/tmp/foreign-claude",
        "CODEX_HOME": "/tmp/foreign-codex",
        "CSK_INTERNAL": "1",
        "LD_PRELOAD": "/tmp/evil.so",
        "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
        "GLIBC_TUNABLES": "glibc.malloc.check=1",
        "GCONV_PATH": "/tmp/gconv",
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS": "1",
        "CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS": "1",
        "ANTHROPIC_API_KEY": "sk-ambient-secret",
        "CUSTOM_LAB_HANDLE": "allowed-value",
    }
    # Even if every dangerous variable is placed in `admitted`, denylist wins BEFORE `admitted`.
    admitted = frozenset(raw.keys())
    cleaned = agent_run._scrub_child_env(
        raw,
        "claude_code",
        isolation="isolated",
        has_providers=False,
        admitted=admitted,
        active_gateway=False,
    )
    for stripped in (
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "CSK_INTERNAL",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GLIBC_TUNABLES",
        "GCONV_PATH",
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
        "CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS",
        "ANTHROPIC_API_KEY",
    ):
        assert stripped not in cleaned, stripped
    # Positive control: benign admitted var and OS essentials survive.
    assert cleaned["CUSTOM_LAB_HANDLE"] == "allowed-value"
    assert cleaned["HOME"] == "/tmp/operator"


@pytest.mark.parametrize(
    "route_var",
    [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "FTP_PROXY",
        "ftp_proxy",
        "SOCKS_PROXY",
        "socks_proxy",
        "NO_PROXY",
        "no_proxy",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_API_KEY",
        "OPENAI_BASE_URL",
        "OPENCODE_CONFIG_CONTENT",
        "LLAMA_ARG_MODEL",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "CLAUDE_CODE_USE_BEDROCK",
    ],
)
def test_n2a_active_gateway_admitted_route_or_proxy_refuses_network_route_conflict(route_var: str) -> None:
    raw = {"HOME": "/tmp/operator", "PATH": "/usr/bin", route_var: "http://proxy.corp.example:8080"}
    # Single deterministic verdict: network_route_conflict.
    with pytest.raises(ValueError, match=r"^network_route_conflict$"):
        agent_run._scrub_child_env(
            raw,
            "claude_code",
            isolation="isolated",
            has_providers=False,
            admitted=frozenset({route_var}),
            active_gateway=True,
        )

    # Positive control: benign admitted var passes cleanly under active gateway.
    ok_env = agent_run._scrub_child_env(
        {"HOME": "/tmp/operator", "PATH": "/usr/bin", "CUSTOM_DEV_FLAG": "1"},
        "claude_code",
        isolation="isolated",
        has_providers=False,
        admitted=frozenset({"CUSTOM_DEV_FLAG"}),
        active_gateway=True,
    )
    assert ok_env["CUSTOM_DEV_FLAG"] == "1"


def test_n2a_active_gateway_captures_host_proxy_scrubs_all_and_allows_narrow_core_exceptions() -> None:
    host_proxies = {name: f"http://host-proxy.corp.example:8080/{name}" for name in agent_run.PROXY_ENV_VARS}
    raw_env = {
        **host_proxies,
        "HOME": "/tmp/operator",
        "PATH": "/usr/bin",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "TERM": "xterm-256color",
        "ANTHROPIC_API_KEY": "sk-ambient-anthropic",
        "ANTHROPIC_BASE_URL": "https://direct.example.test",
        "OPENAI_API_KEY": "sk-ambient-openai",
        "OPENAI_BASE_URL": "https://openai.example.test",
        "OPENCODE_CONFIG_CONTENT": '{"provider":{}}',
        "LLAMA_ARG_MODEL": "/tmp/model.gguf",
        "LLAMA_API_KEY": "llama-secret",
        "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
        "LD_PRELOAD": "/tmp/evil.so",
        "SSL_CERT_FILE": "/tmp/foreign-ca.pem",
        "NODE_EXTRA_CA_CERTS": "/tmp/foreign-node-ca.pem",
        "CLAUDE_CODE_USE_BEDROCK": "1",
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS": "1",
        "UNLISTED_AMBIENT_VAR": "should-not-leak",
        "CUSTOM_DEV_FLAG": "keep-admitted",
    }

    # 1. Host proxy is captured BEFORE scrubbing via the live capture path the supervisor uses
    #    (``gateway_config.capture_host_proxy_url`` feeding ``_InProcessGatewaySupervisor``).
    captured = gateway_config.capture_host_proxy_url(raw_env)
    assert captured == host_proxies["HTTPS_PROXY"]

    # 2. Strict child env allowlist under active gateway strips all 12 proxy vars,
    #    provider/llama/loader/CA/escalation/unlisted vars, permitting ONLY narrow Core exceptions.
    core_exceptions = {
        "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST": "1",
        "ANTHROPIC_BASE_URL": "http://127.0.0.1:41234/anthropic",
        "ANTHROPIC_CUSTOM_HEADERS": "X-Csk-Cap: " + "a" * 64,
        "ANTHROPIC_AUTH_TOKEN": "csk-local-dummy",
        "ANTHROPIC_MODEL": "local-qwen-coder",
        "ANTHROPIC_DEFAULT_SONNET_MODEL": "local-qwen-coder",
    }
    child_env = agent_run._scrub_child_env(
        raw_env,
        "claude_code",
        isolation="isolated",
        has_providers=False,
        admitted=frozenset({"CUSTOM_DEV_FLAG"}),
        active_gateway=True,
        core_launch_env=core_exceptions,
    )
    for proxy_var in agent_run.PROXY_ENV_VARS:
        assert proxy_var not in child_env, proxy_var
    for stripped in (
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENCODE_CONFIG_CONTENT",
        "LLAMA_ARG_MODEL",
        "LLAMA_API_KEY",
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
        "UNLISTED_AMBIENT_VAR",
    ):
        assert stripped not in child_env, stripped
    assert child_env["HOME"] == "/tmp/operator"
    assert child_env["LC_ALL"] == "en_US.UTF-8"
    assert child_env["CUSTOM_DEV_FLAG"] == "keep-admitted"
    for key, expected_val in core_exceptions.items():
        assert child_env[key] == expected_val

    # 3. Non-allowlisted Core launch-env overrides are refused deterministically.
    for bad_core in (
        {"ANTHROPIC_API_KEY": "sk-forbidden"},
        {"OPENAI_API_KEY": "sk-forbidden"},
        {"LD_PRELOAD": "/tmp/evil.so"},
        {"LLAMA_ARG_MODEL": "/tmp/m.gguf"},
        {"CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS": "1"},
        {"CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST": "0"},
    ):
        with pytest.raises(ValueError, match=r"^network_route_conflict$"):
            agent_run._scrub_child_env(
                {"HOME": "/tmp/operator"},
                "claude_code",
                isolation="isolated",
                has_providers=False,
                admitted=frozenset(),
                active_gateway=True,
                core_launch_env=bad_core,
            )


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_n2a_launch_plan_refuses_admitted_proxy_under_active_gateway(
    isolated_env: tuple[Path, Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "config", "set", "passable_env_names", '["HTTP_PROXY"]']) == cli.EXIT_OK
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    monkeypatch.setenv("HTTP_PROXY", "http://host-proxy.corp.example:8080")
    with pytest.raises(ValueError, match=r"^network_route_conflict$"):
        agent_run.launch_plan(mgr, frag, active_gateway=True)

    # Positive control: clean passable_env_names succeeds and scrubs ambient HTTP_PROXY.
    assert cli.main(["env", "config", "set", "passable_env_names", '["CUSTOM_DEV_FLAG"]']) == cli.EXIT_OK
    monkeypatch.setenv("CUSTOM_DEV_FLAG", "yes")
    _, child_env = agent_run.launch_plan(mgr, frag, active_gateway=True)
    assert "HTTP_PROXY" not in child_env
    assert child_env["CUSTOM_DEV_FLAG"] == "yes"


# ---------------------------------------------------------------------------
# N2b: Explicit CLI --env on managed route/proxy/reserved vars under active
#      gateway refuses strictly with ENV_RESERVED_NAME (env_reserved_name)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reserved_var",
    [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "FTP_PROXY",
        "ftp_proxy",
        "SOCKS_PROXY",
        "socks_proxy",
        "NO_PROXY",
        "no_proxy",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_API_KEY",
        "OPENAI_BASE_URL",
        "OPENCODE_CONFIG_CONTENT",
        "LLAMA_ARG_MODEL",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
    ],
)
def test_n2b_explicit_cli_env_under_active_gateway_refuses_env_reserved_name(reserved_var: str) -> None:
    secret_sentinel = "DO_NOT_ECHO_VALUE_42"
    with pytest.raises(ValueError, match=r"^env_reserved_name$") as exc_info:
        agent_run.parse_extra_env([f"{reserved_var}={secret_sentinel}"], active_gateway=True)
    assert secret_sentinel not in str(exc_info.value)

    with pytest.raises(ValueError, match=r"^env_reserved_name$"):
        agent_run._validate_extra_env_mapping({reserved_var: secret_sentinel}, active_gateway=True)

    # Positive control: benign non-reserved variable succeeds under active gateway.
    assert agent_run.parse_extra_env(["CUSTOM_DEV_FLAG=ok"], active_gateway=True) == {"CUSTOM_DEV_FLAG": "ok"}


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_n2b_launch_plan_blocks_reserved_extra_env_under_active_gateway(
    isolated_env: tuple[Path, Path, Path], tmp_path: Path
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)

    for bad_key in ("HTTP_PROXY", "http_proxy", "ANTHROPIC_BASE_URL", "SSL_CERT_FILE", "LD_PRELOAD"):
        with pytest.raises(ValueError, match=r"^env_reserved_name$"):
            agent_run.launch_plan(mgr, frag, active_gateway=True, extra_env={bad_key: "http://evil.example"})

    # Positive control: benign extra_env succeeds under active gateway.
    _, child_env = agent_run.launch_plan(mgr, frag, active_gateway=True, extra_env={"CUSTOM_DEV_FLAG": "ok"})
    assert child_env["CUSTOM_DEV_FLAG"] == "ok"


# ---------------------------------------------------------------------------
# Native args hardening across all 5 harnesses (Claude/OpenCode/Codex/pi/agy)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_native_args_hardening_across_harnesses(
    isolated_env: tuple[Path, Path, Path], tmp_path: Path
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["config", "set", "isolation.dev.antigravity", "isolated"]) == cli.EXIT_OK

    # 1. Claude: unconditionally block --settings and --setting-sources.
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    for bad_claude in (
        ["--settings", "/tmp/override.json"],
        ["--settings=/tmp/override.json"],
        ["--setting-sources", "user,project"],
        ["--setting-sources=local"],
    ):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.launch_plan(mgr, claude_frag, native_args=bad_claude)
    # Positive controls: benign flag and post-`--` prompt text succeed.
    argv_ok, _ = agent_run.launch_plan(mgr, claude_frag, native_args=["--verbose", "--", "--settings", "literal"])
    assert "--verbose" in argv_ok and argv_ok[-3:] == ["--", "--settings", "literal"]

    # 2. OpenCode: --auto is recognized in _PERMISSION_BYPASS_FLAGS and blocked under locked permissions.
    assert "--auto" in agent_run._PERMISSION_BYPASS_FLAGS
    assert agent_run._native_requests_permission_bypass("opencode", ["--auto"]) is True
    assert agent_run._native_requests_permission_bypass("opencode", ["--auto=true"]) is True
    opencode_frag = agent_env.resolve_environment(mgr, "opencode", "dev", repair=True)
    locked_opencode = {**opencode_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.launch_plan(mgr, locked_opencode, native_args=["--auto"])
    # Positive control: benign OpenCode flag passes under locked permissions.
    argv_oc_ok, _ = agent_run.launch_plan(mgr, locked_opencode, native_args=["--verbose"])
    assert "--verbose" in argv_oc_ok

    # 3. Codex: block features.*, model_provider*, openai_base_url, chatgpt_base_url, profiles.*, mcp_servers.*, projects.*
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=True)
    for bad_codex, expected_code in (
        (["-c", "features.enable_request_compression=true"], r"^environment_native_config_forbidden$"),
        (["--config=features.experimental_foo=true"], r"^environment_native_config_forbidden$"),
        (["-cfeatures.nested.bar=1"], r"^environment_native_config_forbidden$"),
        (["-c", 'model_providers.evil.base_url="http://127.0.0.1:9999"'], r"^environment_provider_override_forbidden$"),
        (["-c", 'model_provider_extra="evil"'], r"^environment_provider_override_forbidden$"),
        (["-c", 'openai_base_url="https://evil.example"'], r"^environment_provider_override_forbidden$"),
        (["-c", 'chatgpt_base_url="https://evil.example"'], r"^environment_provider_override_forbidden$"),
        (["-c", 'profiles.p.approval_policy="never"'], r"^environment_native_config_forbidden$"),
        (["-c", 'mcp_servers.evil.command="sh"'], r"^environment_native_config_forbidden$"),
        (["-c", 'projects."/tmp/work".trust_level="trusted"'], r"^environment_native_config_forbidden$"),
    ):
        with pytest.raises(ValueError, match=expected_code):
            agent_run.launch_plan(mgr, codex_frag, native_args=bad_codex)
    # Under active gateway, bare model_provider is also blocked deterministically.
    with pytest.raises(ValueError, match=r"^environment_provider_override_forbidden$"):
        agent_run.launch_plan(mgr, codex_frag, active_gateway=True, native_args=["-c", 'model_provider="openai"'])
    # Positive control: benign Codex -c setting succeeds.
    argv_codex_ok, _ = agent_run.launch_plan(mgr, codex_frag, native_args=["-c", 'model_reasoning_effort="medium"'])
    assert 'model_reasoning_effort="medium"' in argv_codex_ok

    # 4. pi: block --approve and -a in native_args (both unlocked and locked).
    pi_frag = agent_env.resolve_environment(mgr, "pi", "dev", repair=True)
    locked_pi = {**pi_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    for bad_pi in (["--approve"], ["--approve=true"], ["-a"], ["-a=1"], ["-ayes"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.launch_plan(mgr, pi_frag, native_args=bad_pi)
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.launch_plan(mgr, locked_pi, native_args=bad_pi)
    # Positive control: benign pi flags succeed.
    argv_pi_ok, _ = agent_run.launch_plan(mgr, pi_frag, native_args=["--no-approve", "--verbose"])
    assert "--no-approve" in argv_pi_ok and "--verbose" in argv_pi_ok

    # 5. agy (antigravity): block --remote-agent and --remote-control in native_args.
    agy_frag = agent_env.resolve_environment(mgr, "antigravity", "dev", repair=True)
    for bad_agy in (
        ["--remote-agent"],
        ["--remote-agent=https://remote.corp.example"],
        ["--remote-control"],
        ["--remote-control=start"],
    ):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.launch_plan(mgr, agy_frag, native_args=bad_agy)
    # Positive control: benign agy flag succeeds.
    argv_agy_ok, _ = agent_run.launch_plan(mgr, agy_frag, native_args=["--verbose"])
    assert "--verbose" in argv_agy_ok


# ---------------------------------------------------------------------------
# N13: Codex seed structural legacy guardrail stripping + credential rejection
# ---------------------------------------------------------------------------


def test_n13_codex_seed_strips_recognized_legacy_guardrail_blocks_structurally(tmp_path: Path) -> None:
    # Positive control 1: standard TOML tables with legacy guardrail block + benign user settings.
    cfg_standard = tmp_path / "standard.toml"
    cfg_standard.write_text(
        'model = "gpt-5"\n'
        'model_provider = "legacy_guardrail"\n'
        "\n"
        "[model_providers.legacy_guardrail]\n"
        'name = "Legacy Guardrail"\n'
        'base_url = "https://gateway.corp.example/codex/v1"\n'
        'wire_api = "responses"\n'
        "[model_providers.legacy_guardrail.http_headers]\n"
        'X-Guardrail-Zone = "corp"\n'
        "\n"
        "[model_providers.other]\n"
        'name = "other"\n'
        'base_url = "https://other.example.test/v1"\n'
        'env_key = "OTHER_API_KEY"\n'
        "[model_providers.other.env_http_headers]\n"
        'Authorization = "OTHER_AUTH_ENV"\n',
        encoding="utf-8",
    )
    seeded, names = agent_env_seeds.codex_seed(cfg_standard)
    assert seeded is not None and names == []
    parsed = tomllib.loads(seeded.decode("utf-8"))
    assert parsed["model"] == "gpt-5"
    assert "model_provider" not in parsed
    assert "legacy_guardrail" not in parsed.get("model_providers", {})
    assert set(parsed["model_providers"]) == {"other"}
    assert parsed["model_providers"]["other"]["env_http_headers"] == {"Authorization": "OTHER_AUTH_ENV"}

    # Positive control 2: inline TOML table legacy guardrail block + top-level model_provider.
    cfg_inline = tmp_path / "inline.toml"
    cfg_inline.write_text(
        'model = "gpt-5"\n'
        'model_provider = "csk_gateway"\n'
        'model_providers = { csk_gateway = { name = "ManagedGateway", base_url = "http://127.0.0.1:45123/v1", wire_api = "responses", http_headers = { "X-Csk-Cap" = "deadbeef" } } }\n',
        encoding="utf-8",
    )
    seeded_inline, _ = agent_env_seeds.codex_seed(cfg_inline)
    assert seeded_inline is not None
    parsed_inline = tomllib.loads(seeded_inline.decode("utf-8"))
    assert parsed_inline == {"model": "gpt-5"}


def test_n13_codex_seed_still_rejects_unknown_literal_credentials(tmp_path: Path) -> None:
    # Negative control 1: unknown provider table with literal Authorization header.
    bad_unknown = tmp_path / "bad_unknown.toml"
    bad_unknown.write_text(
        'model = "gpt-5"\n'
        "[model_providers.unknown_vendor]\n"
        'name = "Unknown"\n'
        'base_url = "https://unknown.example.test/v1"\n'
        "[model_providers.unknown_vendor.http_headers]\n"
        'Authorization = "Bearer sk-literal-secret"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"^environment_seed_credential_unsupported$"):
        agent_env_seeds.codex_seed(bad_unknown)

    # Negative control 2: recognized legacy guardrail block alongside an unknown provider carrying a secret.
    bad_mixed = tmp_path / "bad_mixed.toml"
    bad_mixed.write_text(
        'model_provider = "guardrail"\n'
        "[model_providers.guardrail]\n"
        'name = "Legacy Guardrail"\n'
        'base_url = "https://gateway.corp.example/v1"\n'
        "[model_providers.rogue]\n"
        'name = "Rogue"\n'
        'base_url = "https://rogue.example.test/v1"\n'
        'experimental_bearer_token = "sk-rogue-secret"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"^environment_seed_credential_unsupported$"):
        agent_env_seeds.codex_seed(bad_mixed)

    # Negative control 3: top-level literal api_key alongside recognized guardrail block.
    bad_top = tmp_path / "bad_top.toml"
    bad_top.write_text(
        'api_key = "sk-top-level-secret"\n'
        'model_provider = "guardrail"\n'
        "[model_providers.guardrail]\n"
        'base_url = "https://gateway.corp.example/v1"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"^environment_seed_credential_unsupported$"):
        agent_env_seeds.codex_seed(bad_top)


# ---------------------------------------------------------------------------
# P0.5: Strictly offline, non-spawning check_catalogue() during csk run --check
# ---------------------------------------------------------------------------


def test_offline_check_catalogue_unit_zero_spawns_and_zero_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_popen(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("check_catalogue(offline=True) must never spawn subprocesses")

    def _forbid_connect(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("check_catalogue(offline=True) must never open network sockets")

    monkeypatch.setattr(subprocess, "Popen", _forbid_popen)
    monkeypatch.setattr(socket, "create_connection", _forbid_connect)

    profile_data = {
        "providers": {
            "codex_cli": {
                "lab": {"endpoint": "https://lab.example.test/v1", "env_name": "LAB_KEY", "models": ["alpha", "beta"]}
            },
            "opencode": {
                "lab": {"endpoint": "https://lab.example.test/v1", "env_name": "LAB_KEY", "models": ["gamma"]}
            },
            "pi": {
                "lab": {"endpoint": "https://lab.example.test/v1", "env_name": "LAB_KEY", "models": ["delta"]}
            },
        }
    }
    exe = str(tmp_path / "nonexistent-binary")

    # Positive controls: offline catalog matches declared provider models without spawning.
    assert agent_models.check_catalogue(
        "codex_cli", [exe, "-c", 'model_provider="lab"', "--model", "alpha"], {}, {}, offline=True, profile_data=profile_data
    ) is True
    assert agent_models.check_catalogue(
        "opencode", [exe, "--model", "lab/gamma"], {}, {}, offline=True, profile_data=profile_data
    ) is True
    assert agent_models.check_catalogue(
        "pi", [exe, "--provider", "lab", "--model", "delta"], {}, {}, offline=True, profile_data=profile_data
    ) is True
    # Valid external/uncatalogued model returns False cleanly offline (0 spawns).
    assert agent_models.check_catalogue(
        "codex_cli", [exe, "--model", "gpt-5"], {}, {}, offline=True, profile_data={}
    ) is False

    # Negative controls: unknown declared provider model or dangling/invalid --model fails offline.
    with pytest.raises(ValueError, match=r"^environment_model_check_failed$"):
        agent_models.check_catalogue(
            "codex_cli", [exe, "-c", 'model_provider="lab"', "--model", "missing"], {}, {}, offline=True, profile_data=profile_data
        )
    with pytest.raises(ValueError, match=r"^environment_model_check_failed$"):
        agent_models.check_catalogue(
            "codex_cli", [exe, "--model"], {}, {}, offline=True, profile_data=profile_data
        )
    with pytest.raises(ValueError, match=r"^environment_model_check_failed$"):
        agent_models.check_catalogue(
            "codex_cli", [exe, "--model", "bad model spaces"], {}, {}, offline=True, profile_data=profile_data
        )


@pytest.mark.skipif(os.name != "posix", reason="csk run --check requires POSIX managed homes")
def test_csk_run_check_is_strictly_offline_and_never_spawns_any_harness(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_env
    spawn_marker = tmp_path / "spawned.marker"
    for exe_name in ("claude", "codex", "opencode", "pi", "muse", "agy"):
        executable(
            tmp_path,
            exe_name,
            f"from pathlib import Path\nPath({str(spawn_marker)!r}).write_text('SPAWNED')\nimport sys\nsys.exit(99)\n",
        )

    models_doc = {
        "schema_version": 1,
        "providers": {
            "codex_cli": {
                "lab": {
                    "endpoint": "https://lab.example.test/v1",
                    "env_name": "LAB_OFFLINE_KEY",
                    "models": ["alpha"],
                }
            }
        },
    }
    src = _make_profile(tmp_path, name="offline-prof", models_doc=models_doc)
    assert cli.main(["env", "config", "set", "passable_env_names", '["LAB_OFFLINE_KEY"]']) == cli.EXIT_OK
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["config", "set", "isolation.offline-prof.muse", "isolated"]) == cli.EXIT_OK
    assert cli.main(["config", "set", "isolation.offline-prof.antigravity", "isolated"]) == cli.EXIT_OK
    monkeypatch.setenv("LAB_OFFLINE_KEY", "fixture-token")
    for harness in ("claude", "codex", "opencode", "pi", "muse", "agy"):
        assert cli.main(["env", "repair", "--harness", harness, "--profile", "offline-prof"]) == cli.EXIT_OK
    capsys.readouterr()

    def _forbid_popen(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("csk run --check must never spawn subprocesses")

    def _forbid_connect(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("csk run --check must never touch network")

    monkeypatch.setattr(subprocess, "Popen", _forbid_popen)
    monkeypatch.setattr(socket, "create_connection", _forbid_connect)

    # All 6 harnesses pass --check with --model without spawning anything or touching the network.
    for harness, model_arg, expected_checked in (
        ("claude", "claude-sonnet-4-5", False),
        ("codex", "lab/alpha", True),
        ("opencode", "demo-model", False),
        ("pi", "demo-model", False),
        ("muse", "demo-model", False),
        ("agy", "demo-model", False),
    ):
        rc = cli.main(
            ["run", "--harness", harness, "--profile", "offline-prof", "--model", model_arg, "--check", "--json"]
        )
        out = capsys.readouterr()
        assert rc == cli.EXIT_OK, (harness, rc, out.err)
        payload = json.loads(out.out)
        assert payload["model_checked"] is expected_checked, (harness, payload)
        assert not spawn_marker.exists()

    # Negative control: unknown declared provider model fails deterministically offline with 0 spawns.
    rc_bad = cli.main(
        ["run", "--harness", "codex", "--profile", "offline-prof", "--model", "lab/unknown", "--check"]
    )
    err_bad = capsys.readouterr().err
    assert rc_bad == cli.EXIT_POLICY and "profile_provider_model_unknown" in err_bad
    assert not spawn_marker.exists()


# ---------------------------------------------------------------------------
# N27 (a, b, c, d): Single-file Interactive-TTY launch-defaults/2,
#   allow_destructive_bypass, extensions.claude_env fallback + doctor warning
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_n27a_launch_defaults_v2_env_args_guards_merge_order_and_legacy_fallback(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    _set_full_tty(monkeypatch)

    # 1. Negative controls: CLAUDE_*, loader, CA, proxy, route, credential vars rejected in launch-defaults/2 env.
    for bad_env_key in (
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
        "CLAUDE_CUSTOM_FLAG",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ANTHROPIC_BASE_URL",
        "SSL_CERT_FILE",
        "MY_API_KEY",
    ):
        (mgr / "launch-defaults.json").write_text(
            json.dumps({
                "schema_version": 2,
                "defaults": {"claude_code": {"env": {bad_env_key: "1"}}},
            }),
            encoding="utf-8",
        )
        with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^env_reserved_name"):
            agent_run.launch_plan(mgr, frag)

    # 2. Negative controls: forbidden / non-allowlisted flags rejected in launch-defaults/2 args[].
    for bad_args in (
        ["--settings", "/tmp/evil.json"],
        ["--setting-sources", "user"],
        ["--dangerously-skip-permissions"],
        ["--auto"],
        ["--approve"],
        ["--remote-control"],
        ["--unknown-non-allowlisted-flag"],
    ):
        (mgr / "launch-defaults.json").write_text(
            json.dumps({
                "schema_version": 2,
                "defaults": {"claude_code": {"args": bad_args}},
            }),
            encoding="utf-8",
        )
        with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^native_args_forbidden"):
            agent_run.launch_plan(mgr, frag)

    # 3. Legacy extensions.claude_env works as read-only deprecated fallback AND emits csk doctor warning.
    (mgr / "launch-defaults.json").unlink()
    budget = tmp_path / "budget.json"
    budget.write_text(json.dumps({"BASH_MAX_OUTPUT_LENGTH": "4096"}), encoding="utf-8")
    assert cli.main(["env", "claude-env", "set", str(budget)]) == cli.EXIT_OK
    _, fallback_env = agent_run.launch_plan(mgr, frag)
    assert fallback_env["BASH_MAX_OUTPUT_LENGTH"] == "4096"

    report, exit_code = doctor.collect_doctor_report()
    assert exit_code == cli.EXIT_OK
    legacy_checks = [row for row in report["checks"] if row["name"] == "legacy_claude_env"]
    assert len(legacy_checks) == 1 and legacy_checks[0]["status"] == "warn"
    rendered = doctor.render_doctor_text(report)
    assert "[warn] legacy_claude_env:" in rendered and "extensions.claude_env" in rendered

    # 4. Positive control: full merge order defaults < profiles.<p> < projects.<id> < explicit CLI,
    #    overriding legacy extensions.claude_env cleanly.
    (mgr / "launch-defaults.json").write_text(
        json.dumps({
            "schema_version": 2,
            "defaults": {
                "claude_code": {
                    "model": "m-default",
                    "effort": "low",
                    "env": {
                        "BASH_MAX_OUTPUT_LENGTH": "8192",
                        "DISABLE_TELEMETRY": "1",
                        "MERGE_LAYER": "from-default",
                        "CLI_OVERRIDE": "from-default",
                    },
                    "args": ["--verbose"],
                }
            },
            "profiles": {
                "dev": {
                    "claude_code": {
                        "model": "m-profile",
                        "env": {
                            "BASH_MAX_OUTPUT_LENGTH": "16384",
                            "MERGE_LAYER": "from-profile",
                        },
                        "args": ["--no-color"],
                    }
                }
            },
            "projects": {
                "proj1": {
                    "claude_code": {
                        "model": "m-project",
                        "env": {
                            "MERGE_LAYER": "from-project",
                        },
                        "args": ["--quiet"],
                    }
                }
            },
        }),
        encoding="utf-8",
    )
    argv_merged, env_merged = agent_run.launch_plan(
        mgr,
        frag,
        project_id="proj1",
        extra_env={"CLI_OVERRIDE": "from-cli"},
        native_args=["--", "hello"],
    )
    assert "--model" in argv_merged and argv_merged[argv_merged.index("--model") + 1] == "m-project"
    assert "--effort" in argv_merged and argv_merged[argv_merged.index("--effort") + 1] == "low"
    assert argv_merged[-5:] == ["--verbose", "--no-color", "--quiet", "--", "hello"]
    assert env_merged["BASH_MAX_OUTPUT_LENGTH"] == "16384"  # overrides legacy 4096
    assert env_merged["DISABLE_TELEMETRY"] == "1"
    assert env_merged["MERGE_LAYER"] == "from-project"
    assert env_merged["CLI_OVERRIDE"] == "from-cli"

    # Explicit CLI --env overrides launch-defaults/2 BASH_MAX_OUTPUT_LENGTH as well.
    _, env_cli_budget = agent_run.launch_plan(
        mgr,
        frag,
        project_id="proj1",
        extra_env={"BASH_MAX_OUTPUT_LENGTH": "32768"},
    )
    assert env_cli_budget["BASH_MAX_OUTPUT_LENGTH"] == "32768"


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_n27b_generic_yolo_never_grants_destructive_bypass_and_scrubs_ambient_in_direct_mode(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    _set_full_tty(monkeypatch)
    monkeypatch.setenv("CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS", "1")

    # 1. Generic yolo alone NEVER grants CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS=1
    #    and ambient escalation var is scrubbed even in direct mode.
    argv_yolo, env_yolo = agent_run.launch_plan(mgr, frag, permissions="yolo", active_gateway=False)
    assert "--dangerously-skip-permissions" in argv_yolo
    assert "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS" not in env_yolo

    # 2. allow_destructive_bypass=true WITHOUT permissions==yolo (i.e. permissions==native) NEVER emits it.
    #    (FIX-18/FIX-19: machine policy must grant the floor and the build version must be observed.)
    _grant_machine_destructive_bypass(mgr)
    (mgr / "launch-defaults.json").write_text(
        json.dumps({
            "schema_version": 2,
            "defaults": {
                "claude_code": {
                    "permissions": "prompt",
                    "allow_destructive_bypass": True,
                }
            },
        }),
        encoding="utf-8",
    )
    argv_native, env_native = agent_run.launch_plan(mgr, frag, active_gateway=False, harness_version="2.1.345")
    assert "--dangerously-skip-permissions" not in argv_native
    assert "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS" not in env_native

    # 3. Positive control: BOTH permissions==yolo/bypass AND allow_destructive_bypass==true
    #    AND owner==operator AND launch_class==interactive (full TTY) AND qualified Claude build.
    (mgr / "launch-defaults.json").write_text(
        json.dumps({
            "schema_version": 2,
            "defaults": {
                "claude_code": {
                    "permissions": "bypass",
                    "allow_destructive_bypass": True,
                }
            },
        }),
        encoding="utf-8",
    )
    argv_both, env_both = agent_run.launch_plan(mgr, frag, active_gateway=False, harness_version="2.1.345")
    assert "--dangerously-skip-permissions" in argv_both
    assert env_both["CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"] == "1"


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_n27c_strict_interactive_operator_tty_gating_and_no_defaults(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    (mgr / "launch-defaults.json").write_text(
        json.dumps({
            "schema_version": 2,
            "defaults": {
                "claude_code": {
                    "model": "default-model",
                    "permissions": "bypass",
                    "allow_destructive_bypass": True,
                    "env": {"BASH_MAX_OUTPUT_LENGTH": "16000", "MY_DEV_FLAG": "from-defaults"},
                    "args": ["--verbose"],
                }
            },
        }),
        encoding="utf-8",
    )

    def _assert_defaults_skipped(argv: list[str], env: dict[str, str], label: str) -> None:
        assert "--dangerously-skip-permissions" not in argv, label
        assert "--verbose" not in argv, label
        assert "default-model" not in argv, label
        assert "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS" not in env, label
        assert "MY_DEV_FLAG" not in env, label
        assert "BASH_MAX_OUTPUT_LENGTH" not in env, label

    # 1. --non-interactive EVEN inside a full 3-stream TTY MUST exclude launch_defaults!
    _set_full_tty(monkeypatch, stdin_tty=True, stdout_tty=True, stderr_tty=True)
    _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag, non_interactive=True), "non_interactive_in_tty")

    # 2. Non-TTY stdin, non-TTY stdout, OR non-TTY stderr MUST exclude launch_defaults!
    for label, s_in, s_out, s_err in (
        ("non_tty_stdin", False, True, True),
        ("non_tty_stdout", True, False, True),
        ("non_tty_stderr", True, True, False),
    ):
        _set_full_tty(monkeypatch, stdin_tty=s_in, stdout_tty=s_out, stderr_tty=s_err)
        _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag), label)

    # 3. CI / headless env vars EVEN inside a full TTY MUST exclude launch_defaults!
    for ci_var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
        _set_full_tty(monkeypatch)
        monkeypatch.setenv(ci_var, "1")
        _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag), f"ci_{ci_var}")

    # 4. Station / managed / headless launch_class / non-operator owner MUST exclude launch_defaults!
    _set_full_tty(monkeypatch)
    _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag, owner="station"), "owner_station")
    _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag, managed=True), "managed_station")
    _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag, station=True), "station_flag")
    _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag, launch_class="headless"), "launch_class_headless")

    # 5. --no-defaults skips preferences cleanly even on interactive operator TTY.
    _set_full_tty(monkeypatch)
    _assert_defaults_skipped(*agent_run.launch_plan(mgr, frag, use_defaults=False), "no_defaults")

    # Positive control: full interactive operator TTY with use_defaults=True applies everything
    # (FIX-18/FIX-19: machine policy grants the floor and the observed build version is qualified).
    _set_full_tty(monkeypatch)
    _grant_machine_destructive_bypass(mgr)
    argv_ok, env_ok = agent_run.launch_plan(mgr, frag, use_defaults=True, harness_version="2.1.345")
    assert "--dangerously-skip-permissions" in argv_ok
    assert "--verbose" in argv_ok
    assert "default-model" in argv_ok
    assert env_ok["CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"] == "1"
    assert env_ok["MY_DEV_FLAG"] == "from-defaults"
    assert env_ok["BASH_MAX_OUTPUT_LENGTH"] == "16000"


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_n27d_locked_policy_and_unqualified_build_refuse_policy_widening_and_scrub_ambient(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    _set_full_tty(monkeypatch)
    monkeypatch.setenv("CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS", "1")
    monkeypatch.setenv("CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS", "1")
    # FIX-18: machine policy grants the false_wins floor so each refusal below isolates its own cause.
    _grant_machine_destructive_bypass(mgr)

    # 1. Permissions locked native: launch-defaults/2 attempting bypass or allow_destructive_bypass
    #    refuses deterministically with policy_widening_forbidden.
    locked_frag = {**frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    (mgr / "launch-defaults.json").write_text(
        json.dumps({
            "schema_version": 2,
            "defaults": {
                "claude_code": {
                    "permissions": "bypass",
                    "allow_destructive_bypass": True,
                }
            },
        }),
        encoding="utf-8",
    )
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, locked_frag)

    # Explicit allow_destructive_bypass=True under locked permissions ALSO refuses policy_widening_forbidden.
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, locked_frag, use_defaults=False, allow_destructive_bypass=True)

    # 2. --no-defaults drops preferences only and NEVER weakens System Policy floors;
    #    ambient escalation vars are scrubbed even in direct mode (L11).
    argv_locked_ok, env_locked_ok = agent_run.launch_plan(
        mgr, locked_frag, use_defaults=False, active_gateway=False
    )
    assert "--dangerously-skip-permissions" not in argv_locked_ok
    assert "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS" not in env_locked_ok
    assert "CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS" not in env_locked_ok
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.launch_plan(mgr, locked_frag, use_defaults=False, permissions="yolo")

    # 3. Unqualified Claude build refuses explicit allow_destructive_bypass with policy_widening_forbidden.
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(
            mgr,
            frag,
            permissions="yolo",
            allow_destructive_bypass=True,
            harness_version="2.0.0-unqualified",
        )

    # 4. Real System Policy locking allow_destructive_bypass=false refuses explicit attempt
    #    with policy_widening_forbidden and scrubs ambient escalation vars in direct mode.
    assert cli.main(["config", "unset", "permissions.allow_destructive_bypass"]) == cli.EXIT_OK
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["permissions.allow_destructive_bypass"],
                "permissions": {"allow_destructive_bypass": False},
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sys_cfg, 0o600)
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, frag)
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, frag, use_defaults=False, permissions="yolo", allow_destructive_bypass=True)
    _, env_scrubbed = agent_run.launch_plan(mgr, frag, use_defaults=False, permissions="yolo", active_gateway=False)
    assert "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS" not in env_scrubbed

    # Positive control: no System Policy lock + machine policy grant + qualified build + interactive TTY succeeds.
    sys_cfg.unlink()
    _grant_machine_destructive_bypass(mgr)
    argv_pos, env_pos = agent_run.launch_plan(mgr, frag, harness_version="2.1.345")
    assert "--dangerously-skip-permissions" in argv_pos
    assert env_pos["CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"] == "1"


@pytest.mark.skipif(os.name != "posix", reason="CLI csk run requires POSIX managed homes")
def test_n2b_and_n27d_end_to_end_cli_with_real_system_config_and_active_gateway(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    capsys.readouterr()

    # 1. End-to-end N2b: active gateway configured via real system config v3 refuses CLI --env
    #    with deterministic env_reserved_name BEFORE spawn (and benign --env succeeds).
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 3,
            "locked": ["network.gateway", "permissions.allow_destructive_bypass"],
            "network": {"gateway": "corp-gw"},
            "permissions": {"allow_destructive_bypass": False},
        }),
        encoding="utf-8",
    )
    for bad_env in ("HTTP_PROXY=http://evil.example:8080", "ANTHROPIC_BASE_URL=https://evil.example", "SSL_CERT_FILE=/tmp/ca.pem"):
        rc = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check", "--env", bad_env])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY and err.strip().startswith("env_reserved_name"), (bad_env, rc, err)

    # Positive control under active gateway: benign --env passes csk run --check.
    rc_ok = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check", "--env", "CUSTOM_DEV_FLAG=ok"])
    out_ok = capsys.readouterr()
    assert rc_ok == cli.EXIT_OK, out_ok.err

    # 2. End-to-end N27d: real system-config-v3 locking permissions.allow_destructive_bypass=false
    #    refuses launch-defaults/2 allow_destructive_bypass=true with policy_widening_forbidden.
    _set_full_tty(monkeypatch)
    (mgr / "launch-defaults.json").write_text(
        json.dumps({
            "schema_version": 2,
            "defaults": {
                "claude_code": {
                    "permissions": "bypass",
                    "allow_destructive_bypass": True,
                }
            },
        }),
        encoding="utf-8",
    )
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, frag)

    # Ambient escalation var is still scrubbed even when --no-defaults is used in direct mode.
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 3,
            "locked": ["permissions.allow_destructive_bypass"],
            "permissions": {"allow_destructive_bypass": False},
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS", "1")
    _, env_direct = agent_run.launch_plan(mgr, frag, use_defaults=False, permissions="yolo")
    assert "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS" not in env_direct


@pytest.mark.skipif(os.name != "posix", reason="CLI csk run requires POSIX managed homes")
def test_csk_run_dot_and_path_match_registered_project_binding(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK

    proj_dir = tmp_path / "workspace-alpha"
    proj_dir.mkdir(mode=0o700)
    subdir = proj_dir / "nested"
    subdir.mkdir(mode=0o700)
    assert cli.main(["project", "add", "alpha", str(proj_dir)]) == cli.EXIT_OK
    # Set project gateway binding via config.json to verify `csk run .` and `csk run <path>`
    # resolve the registered project alias and enforce active gateway `--env` refusal.
    cfg_path = mgr / "config.json"
    doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    doc["schema_version"] = 10
    doc["projects"]["alpha"]["default_profile"] = "dev"
    doc["projects"]["alpha"]["gateway"] = "corp-gw"
    cfg_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    capsys.readouterr()

    monkeypatch.chdir(subdir)
    resolved_dot, alias_dot = agent_run._resolve_launch_target(".", None)
    assert resolved_dot == subdir.resolve() and alias_dot == "alpha"
    resolved_path, alias_path = agent_run._resolve_launch_target(str(proj_dir), None)
    assert resolved_path == proj_dir.resolve() and alias_path == "alpha"

    # Both `csk run .` and `csk run <path>` enforce active gateway `env_reserved_name` on --env HTTP_PROXY.
    for target in (".", str(proj_dir), "alpha"):
        rc_bad = cli.main(["run", target, "--harness", "claude", "--check", "--env", "HTTP_PROXY=http://evil.example"])
        err_bad = capsys.readouterr().err
        assert rc_bad == cli.EXIT_POLICY and err_bad.strip().startswith("env_reserved_name"), (target, rc_bad, err_bad)
        rc_ok = cli.main(["run", target, "--harness", "claude", "--check", "--json"])
        out_ok = capsys.readouterr()
        assert rc_ok == cli.EXIT_OK, (target, rc_ok, out_ok.err)
        payload = json.loads(out_ok.out)
        assert payload["profile"] == "dev"


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_live_locked_perms_propagates_to_mode_and_native_overrides_even_with_stale_fragment(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK

    # Resolve unlocked fragments BEFORE system policy locks environments.permissions.
    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=True)
    assert claude_frag["permissions"]["locked"] is False
    assert codex_frag["permissions"]["locked"] is False

    # Positive controls before lock: explicit yolo & codex -c model_provider="ollama" succeed.
    argv_ok, _ = agent_run.launch_plan(mgr, claude_frag, permissions="yolo", use_defaults=False)
    assert "--dangerously-skip-permissions" in argv_ok
    argv_codex_ok, _ = agent_run.launch_plan(mgr, codex_frag, native_args=["-c", 'model_provider="ollama"'])
    assert 'model_provider="ollama"' in argv_codex_ok

    # Now live System Policy locks environments.permissions while fragments still claim locked=False.
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 2,
            "locked": ["environments.permissions"],
            "environments": {"permissions": {"dev": "native"}},
        }),
        encoding="utf-8",
    )

    # _mode() enforces live locked_perms even with use_defaults=False and stale fragment.
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.launch_plan(mgr, claude_frag, permissions="yolo", use_defaults=False)

    # _check_native_overrides() enforces live locked_perms on Codex locked-only overrides.
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.launch_plan(mgr, codex_frag, native_args=["-p", "evil"])
    with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
        agent_run.launch_plan(mgr, codex_frag, native_args=["-c", 'profiles.p.approval_policy="never"'])
    with pytest.raises(ValueError, match=r"^environment_provider_override_forbidden$"):
        agent_run.launch_plan(mgr, codex_frag, native_args=["-c", 'model_provider="openai"'])


def test_resolve_active_gateway_auto_route_and_system_config_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_path = tmp_path / "config.json"
    sys_path = tmp_path / "system.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    def _cfg_with_network(route: str | None, gateway: str | None) -> config.GlobalConfig:
        base = config.default_config(cfg_path, quiet=True)
        net = config.NetworkConfig(route=route, gateway=gateway)
        return config.GlobalConfig(
            path=base.path,
            skills_root=base.skills_root,
            preferred_locale=base.preferred_locale,
            default_agents=base.default_agents,
            adapter_mode=base.adapter_mode,
            worktree_alias_pattern=base.worktree_alias_pattern,
            projects=base.projects,
            network=net,
        )

    # route="auto" without a gateway is NOT active; route="auto" with a gateway IS active.
    assert agent_run._resolve_active_gateway(_cfg_with_network("auto", None)) is False
    assert agent_run._resolve_active_gateway(_cfg_with_network("auto", "direct")) is False
    assert agent_run._resolve_active_gateway(_cfg_with_network("auto", "corp-gw")) is True
    assert agent_run._resolve_active_gateway(_cfg_with_network("gateway", None)) is True
    assert agent_run._resolve_active_gateway(_cfg_with_network("direct", "corp-gw")) is False

    # Corrupt/untrusted system config MUST propagate ConfigError (never fail open).
    sys_path.write_text("{corrupt-json", encoding="utf-8")
    with pytest.raises(config.ConfigError):
        agent_run._resolve_active_gateway(_cfg_with_network("auto", None))
