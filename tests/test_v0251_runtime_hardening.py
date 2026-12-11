"""Regression tests for v0.25.1 runtime hardening and seed/provider fixes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tomllib

import pytest

from csk import agent_env, agent_env_seeds, agent_models, agent_run, cli, config
from test_agent_run import executable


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
# 1. TOML 1.0 serializer in codex_seed() + structural merge in agent_models.py
# ---------------------------------------------------------------------------


def test_codex_seed_emits_standard_toml_tables_and_merges_with_profile_providers(tmp_path: Path) -> None:
    src = tmp_path / "config.toml"
    src.write_text(
        'model = "gpt-5"\n'
        "[mcp_servers.legacy]\n"
        'command = "legacy-mcp"\n'
        '[projects."/tmp/work"]\n'
        'trust_level = "trusted"\n'
        "[model_providers.other]\n"
        'name = "other"\n'
        'base_url = "https://other.example.test/v1"\n'
        'env_key = "OTHER_API_KEY"\n'
        "[model_providers.other.env_http_headers]\n"
        'Authorization = "OTHER_AUTH_ENV"\n',
        encoding="utf-8",
    )
    seeded, names = agent_env_seeds.codex_seed(src)
    assert seeded is not None
    assert names == ["legacy"]
    seeded_text = seeded.decode("utf-8")
    assert "[model_providers.other]" in seeded_text
    assert "[model_providers.other.env_http_headers]" in seeded_text
    assert "model_providers = {" not in seeded_text

    parsed = tomllib.loads(seeded_text)
    assert "mcp_servers" not in parsed
    assert "projects" not in parsed
    assert parsed["model_providers"]["other"]["env_http_headers"] == {"Authorization": "OTHER_AUTH_ENV"}

    profile_data = {
        "providers": {
            "codex_cli": {
                "corp": {
                    "endpoint": "https://corp.example.test/v1",
                    "env_name": "CORP_API_KEY",
                    "models": ["alpha"],
                }
            }
        }
    }
    generated = agent_models.provider_files(profile_data, "codex_cli", {"config.toml": seeded})
    merged = tomllib.loads(generated["config.toml"].decode("utf-8"))
    assert set(merged["model_providers"]) == {"other", "corp"}
    assert merged["model_providers"]["other"]["env_http_headers"] == {"Authorization": "OTHER_AUTH_ENV"}
    assert merged["model_providers"]["corp"]["base_url"] == "https://corp.example.test/v1"
    assert merged["model_providers"]["corp"]["env_key"] == "CORP_API_KEY"

    # Legacy inline-table seed also merges structurally without TOMLDecodeError.
    inline_seed = (
        b'model = "gpt-5"\n'
        b'model_providers = { other = { name = "other", base_url = "https://other.example.test/v1" } }\n'
    )
    merged_from_inline = tomllib.loads(
        agent_models.provider_files(profile_data, "codex_cli", {"config.toml": inline_seed})["config.toml"].decode("utf-8")
    )
    assert set(merged_from_inline["model_providers"]) == {"other", "corp"}

    # Same provider name still collides cleanly.
    colliding = {
        "providers": {
            "codex_cli": {
                "other": {
                    "endpoint": "https://corp.example.test/v1",
                    "env_name": "CORP_API_KEY",
                    "models": ["alpha"],
                }
            }
        }
    }
    with pytest.raises(ValueError, match="profile_provider_collision"):
        agent_models.provider_files(colliding, "codex_cli", {"config.toml": seeded})


# ---------------------------------------------------------------------------
# 2. _no_literal_credentials(): env_http_headers & $VAR / {env:VAR}
# ---------------------------------------------------------------------------


def test_no_literal_credentials_allows_env_http_headers_and_native_env_refs() -> None:
    # Valid env_http_headers (header -> ENV_NAME) and all 3 native env-ref syntaxes pass.
    agent_env_seeds._no_literal_credentials(
        {
            "model_providers": {
                "gw": {
                    "env_http_headers": {
                        "Authorization": "MY_AUTH_ENV",
                        "X-Tenant-Id": "TENANT_ENV_1",
                    }
                }
            },
            "providers": {
                "a": {"apiKey": "${MY_KEY}"},
                "b": {"apiKey": "$PI_KEY"},
                "c": {"apiKey": "{env:OPENCODE_KEY}"},
            },
        }
    )

    # Literal secrets inside env_http_headers, http_headers, experimental_bearer_token, or apiKey still fail.
    for bad in (
        {"model_providers": {"gw": {"env_http_headers": {"Authorization": "Bearer sk-secret"}}}},
        {"model_providers": {"gw": {"env_http_headers": {"Authorization": "lowercase_not_env"}}}},
        {"model_providers": {"gw": {"env_http_headers": "NOT_A_DICT"}}},
        {"model_providers": {"gw": {"http_headers": {"X-Custom": "fixture"}}}},
        {"model_providers": {"gw": {"experimental_bearer_token": "sk-secret"}}},
        {"providers": {"a": {"apiKey": "sk-literal-secret"}}},
        {"providers": {"a": {"apiKey": "prefix$PI_KEY"}}},
    ):
        with pytest.raises(ValueError, match="environment_seed_credential_unsupported"):
            agent_env_seeds._no_literal_credentials(bad)


# ---------------------------------------------------------------------------
# 3. Codex native_args & Claude/Pi system-prompt override blocking
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_codex_native_args_block_profiles_mcp_projects_prompt_and_endpoints(
    isolated_env: tuple[Path, Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev", system_prompt="Managed instructions.\n")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    fragment = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=True)

    # Always blocked: -p/--profile, profiles.*, mcp_servers.*, projects.*, inline endpoint keys.
    for native, expected in (
        (["-p", "evil"], "environment_native_flag_forbidden"),
        (["--profile", "evil"], "environment_native_flag_forbidden"),
        (["--profile=evil"], "environment_native_flag_forbidden"),
        (["-pevil"], "environment_native_flag_forbidden"),
        (["-c", 'profiles.p.approval_policy="never"'], "environment_native_config_forbidden"),
        (["--config=profiles.p.sandbox_mode=danger-full-access"], "environment_native_config_forbidden"),
        (["-c", 'mcp_servers.evil.command="sh"'], "environment_native_config_forbidden"),
        (["-c", '"mcp_servers".evil.command="sh"'], "environment_native_config_forbidden"),
        (["-c", 'projects."/tmp/p".trust_level="trusted"'], "environment_native_config_forbidden"),
        (["-c", 'model_providers.evil.base_url="http://127.0.0.1:9999"'], "environment_provider_override_forbidden"),
        (["-c", 'openai_base_url="http://evil.invalid"'], "environment_provider_override_forbidden"),
        (["-c", 'chatgpt_base_url="http://evil.invalid"'], "environment_provider_override_forbidden"),
        (["-c", 'oss_provider="local"'], "environment_provider_override_forbidden"),
        (["-c", 'model_instructions_file="/tmp/evil.md"'], "environment_launch_channel_conflict"),
    ):
        with pytest.raises(ValueError, match=expected):
            agent_run.launch_plan(mgr, fragment, native_args=native)

    # With system_prompt=False, model_instructions_file is allowed.
    argv_no_prompt, _ = agent_run.launch_plan(
        mgr, fragment, native_args=["-c", 'model_instructions_file="/tmp/ok.md"'], system_prompt=False
    )
    assert 'model_instructions_file="/tmp/ok.md"' in argv_no_prompt

    # Standard unlocked profile without providers still permits -c model_provider=ollama.
    argv_custom, _ = agent_run.launch_plan(mgr, fragment, native_args=["-c", 'model_provider="ollama"'])
    assert 'model_provider="ollama"' in argv_custom

    # Arguments after `--` (user prompt) are not treated as Codex flags.
    argv_prompt, _ = agent_run.launch_plan(
        mgr, fragment, native_args=["--", "-p", "foo", "-c", "mcp_servers.x=1"]
    )
    assert argv_prompt[-5:] == ["--", "-p", "foo", "-c", "mcp_servers.x=1"]

    # Under locked permissions, -p / profiles.* / model_provider report locked/forbidden.
    locked_fragment = {
        **fragment,
        "permissions": {"mode": "native", "locked": True, "source": "global"},
    }
    for native, expected in (
        (["-p", "evil"], "environment_permissions_locked"),
        (["-c", 'profiles.p.approval_policy="never"'], "environment_permissions_locked"),
        (["-c", 'model_provider="openai"'], "environment_provider_override_forbidden"),
    ):
        with pytest.raises(ValueError, match=expected):
            agent_run.launch_plan(mgr, locked_fragment, native_args=native)

    # Under hardened posture, -c model_provider=... is also blocked.
    assert cli.main(["config", "set", "allowed_sources", "https://example.test"]) == cli.EXIT_OK
    assert cli.main(["config", "set", "security_posture", "hardened"]) == cli.EXIT_OK
    assert config.load_config(mgr / "config.json", quiet=True).security_posture == "hardened"
    with pytest.raises(ValueError, match="environment_provider_override_forbidden"):
        agent_run.launch_plan(mgr, fragment, native_args=["-c", 'model_provider="openai"'])


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_claude_and_pi_block_system_prompt_channel_override_when_managed(
    isolated_env: tuple[Path, Path, Path], tmp_path: Path
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="prompted", system_prompt="Managed prompt.\n")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK

    claude_frag = agent_env.resolve_environment(mgr, "claude_code", "prompted", repair=True)
    for bad in (["--system-prompt", "evil"], ["--system-prompt-file", "/tmp/evil"], ["--system-prompt-file=/tmp/evil"]):
        with pytest.raises(ValueError, match="environment_launch_channel_conflict"):
            agent_run.launch_plan(mgr, claude_frag, native_args=bad)
    argv_off, _ = agent_run.launch_plan(mgr, claude_frag, native_args=["--system-prompt-file", "/tmp/ok"], system_prompt=False)
    assert "--system-prompt-file" in argv_off

    pi_frag = agent_env.resolve_environment(mgr, "pi", "prompted", repair=True)
    for bad in (["--system-prompt", "/tmp/evil"], ["--append-system-prompt", "/tmp/evil"], ["--append-system-prompt=/tmp/evil"]):
        with pytest.raises(ValueError, match="environment_launch_channel_conflict"):
            agent_run.launch_plan(mgr, pi_frag, native_args=bad)
    argv_pi_off, _ = agent_run.launch_plan(mgr, pi_frag, native_args=["--append-system-prompt", "/tmp/ok"], system_prompt=False)
    assert "--append-system-prompt" in argv_pi_off


# ---------------------------------------------------------------------------
# 4. Targeted os.environ scrubbing in launch_plan()
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_targeted_env_scrubbing_strips_foreign_selectors_csk_and_isolated_auth(
    isolated_env: tuple[Path, Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK

    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/tmp/foreign-claude")
    monkeypatch.setenv("PI_CODING_AGENT_DIR", "/tmp/foreign-pi")
    monkeypatch.setenv("OPENCODE_CONFIG", "/tmp/foreign-opencode.json")
    monkeypatch.setenv("OPENCODE_CONFIG_DIR", "/tmp/foreign-opencode-dir")
    monkeypatch.setenv("TBH_CREDENTIAL_BACKEND", "keyring")
    monkeypatch.setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "false")
    monkeypatch.setenv("CSK_EXTRA_FLAG", "1")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-host-ambient")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://host-override.example.test")
    monkeypatch.setenv("CODEX_API_KEY", "sk-codex-ambient")
    monkeypatch.setenv("CUSTOM_DEV_VAR", "keep-me")

    # Shared mode without profile providers: foreign harness selectors & CSK_* scrubbed,
    # dev vars & shared ambient auth preserved.
    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=True)
    _, shared_env = agent_run.launch_plan(mgr, codex_frag)
    for stripped in (
        "CLAUDE_CONFIG_DIR",
        "PI_CODING_AGENT_DIR",
        "OPENCODE_CONFIG",
        "OPENCODE_CONFIG_DIR",
        "TBH_CREDENTIAL_BACKEND",
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
        "CSK_CONFIG",
        "CSK_SYSTEM_CONFIG",
        "CSK_EXTRA_FLAG",
    ):
        assert stripped not in shared_env, stripped
    assert shared_env["CODEX_HOME"] == codex_frag["env"]["CODEX_HOME"]
    assert shared_env["CUSTOM_DEV_VAR"] == "keep-me"
    assert shared_env["OPENAI_API_KEY"] == "sk-host-ambient"

    # Isolated mode: target harness ambient auth & base URL are scrubbed.
    assert cli.main(["env", "config", "set", "isolation", '{"dev":{"codex_cli":"isolated"}}']) == cli.EXIT_OK
    _, isolated_env_map = agent_run.launch_plan(mgr, codex_frag)
    for scrubbed in ("OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_API_KEY"):
        assert scrubbed not in isolated_env_map, scrubbed
    assert isolated_env_map["CUSTOM_DEV_VAR"] == "keep-me"


# ---------------------------------------------------------------------------
# 5. Codex provider preservation with -- --model / -m<val> & check_catalogue()
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")
def test_codex_provider_preserved_with_native_model_and_scrubs_ambient_auth(
    isolated_env: tuple[Path, Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr, _, _ = isolated_env
    models_doc = {
        "schema_version": 1,
        "models": {"codex_cli": {"model": "lab/alpha"}},
        "providers": {
            "codex_cli": {
                "lab": {
                    "endpoint": "https://lab.example.test/v1",
                    "env_name": "LAB_PROVIDER_KEY",
                    "models": ["alpha", "beta"],
                }
            }
        },
    }
    src = _make_profile(tmp_path, name="corp", models_doc=models_doc)
    assert cli.main(["env", "config", "set", "passable_env_names", '["LAB_PROVIDER_KEY"]']) == cli.EXIT_OK
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    monkeypatch.setenv("LAB_PROVIDER_KEY", "lab-token")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-be-scrubbed")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://should-be-scrubbed.example.test")

    fragment = agent_env.resolve_environment(mgr, "codex_cli", "corp", repair=True)

    # Profile provider blocks -c model_provider override in native_args.
    with pytest.raises(ValueError, match="environment_provider_override_forbidden"):
        agent_run.launch_plan(mgr, fragment, native_args=["-c", 'model_provider="openai"'])

    # `-- --model beta` preserves `-c model_provider="lab"` and scrubs ambient OPENAI_*.
    argv_long, env_long = agent_run.launch_plan(mgr, fragment, native_args=["--model", "beta"])
    assert ["-c", 'model_provider="lab"'] == argv_long[1:3]
    assert argv_long[-2:] == ["--model", "beta"]
    assert env_long["LAB_PROVIDER_KEY"] == "lab-token"
    assert "OPENAI_API_KEY" not in env_long and "OPENAI_BASE_URL" not in env_long

    # Attached short flag `-mbeta` is recognized and keeps `-c model_provider="lab"` without duplicate `--model`.
    argv_short, _ = agent_run.launch_plan(mgr, fragment, native_args=["-mbeta"])
    assert ["-c", 'model_provider="lab"'] == argv_short[1:3]
    assert "--model" not in argv_short
    assert argv_short[-1] == "-mbeta"

    # Qualified `--model lab/beta` rewrites native arg to bare `beta` alongside `-c model_provider="lab"`.
    argv_qual, _ = agent_run.launch_plan(mgr, fragment, native_args=["--model", "lab/beta"])
    assert ["-c", 'model_provider="lab"'] == argv_qual[1:3]
    assert argv_qual[-2:] == ["--model", "beta"]

    # Unknown model on declared provider fails closed.
    with pytest.raises(ValueError, match="profile_provider_model_unknown"):
        agent_run.launch_plan(mgr, fragment, native_args=["--model", "lab/unknown"])


@pytest.mark.skipif(os.name != "posix", reason="POSIX app-server probe")
def test_check_catalogue_parses_config_flags_before_ddash_and_uses_15s_timeout(tmp_path: Path) -> None:
    assert agent_models._codex_model_provider_setting(
        ["-c", 'model_provider="lab"', "--", 'model_provider="evil"']
    ) == 'model_provider="lab"'
    assert agent_models._codex_model_provider_setting(
        ['-cmodel_provider="lab"']
    ) == 'model_provider="lab"'
    assert agent_models._codex_model_provider_setting(
        ['--config=model_provider="lab"']
    ) == 'model_provider="lab"'
    assert agent_models._codex_model_provider_setting(
        ["--model", "alpha", "--", 'model_provider="prompt-token"']
    ) is None
    assert agent_models._codex_model_provider_setting(
        ['model_provider="bare-not-a-flag"']
    ) is None
    assert agent_models._option(["-malpha"], ("--model", "-m")) == "alpha"

    exe = tmp_path / "codex"
    seen_argv = tmp_path / "argv.json"
    exe.write_text(
        "#!" + sys.executable + "\n"
        "import json, os, sys\n"
        "with open(os.environ['SEEN_ARGV'], 'w') as fh:\n"
        "    json.dump(sys.argv[1:], fh)\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req['method'] == 'initialized':\n"
        "        continue\n"
        "    if req['method'] == 'initialize':\n"
        "        res = {'userAgent': 'fake'}\n"
        "    elif req['method'] == 'model/list':\n"
        "        res = {'data': [{'model': 'alpha'}], 'nextCursor': None}\n"
        "    else:\n"
        "        sys.exit(99)\n"
        "    print(json.dumps({'id': req['id'], 'result': res}), flush=True)\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    env = {**os.environ, "SEEN_ARGV": str(seen_argv)}
    assert agent_models.check_catalogue(
        "codex_cli",
        [str(exe), "-cmodel_provider=\"lab\"", "-malpha", "--", 'model_provider="evil"'],
        env,
        {},
    )
    assert json.loads(seen_argv.read_text(encoding="utf-8")) == ["-c", 'model_provider="lab"', "app-server"]
