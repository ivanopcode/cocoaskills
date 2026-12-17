"""Targeted security and architecture regression tests for v0.27.0 core local runtime."""
from __future__ import annotations

import argparse
import asyncio
import base64
from collections.abc import Iterator
import contextlib
import copy
import errno
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.parse

import httpx
import pytest

from csk import (
    agent_config,
    agent_env,
    agent_profiles,
    agent_run,
    cli,
    config,
    config_cmd,
    doctor,
    exit_codes,
    gateway_auth,
    gateway_chain,
    gateway_config,
    gateway_keychain,
    gateway_ledger,
    gateway_pool,
    gateway_proxy,
    gateway_sidecar,
    launch_defaults,
    live_runtime,
    model_backend,
    profile_slots,
    sandbox_runtime,
    station_runtime,
    station_store,
)


def _check_unsupported_directives(workspace: Path, text: str) -> None:
    """Each command must independently stop preparation, even after the first rejection."""
    config = workspace / ".git" / "config"
    header = ""
    for line in text.splitlines():
        if line.startswith("["):
            header = line
            continue
        assert header and "=" in line
        config.write_text(f"{header}\n{line}\n", encoding="utf-8")
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as refusal:
            sandbox_runtime._parse_in_workspace_git_config_directives(config, workspace)
        assert refusal.value.code == "sandbox_spec_invalid"
        assert "unsupported repository Git command" in str(refusal.value)


def _protect_data_files(workspace: Path, paths: tuple[str, ...]) -> None:
    """Exercise file overlays separately on accepted metadata, including absent paths."""
    (workspace / ".git" / "config").write_text(
        "[core]\n" + "".join(f"\tattributesFile = ./{path}\n" for path in paths), encoding="utf-8"
    )


def _write_json(path: Path, doc: dict[str, Any], mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def _make_git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test User",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test User",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "init", str(path)], check=True, capture_output=True, env=env)
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "README.md"], check=True, capture_output=True, env=env)
    subprocess.run(["git", "-C", str(path), "commit", "-m", "init"], check=True, capture_output=True, env=env)
    return path


def _make_profile_dir(tmp_path: Path, name: str = "dev") -> Path:
    src = tmp_path / f"prof-{name}"
    (src / "context").mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(src, 0o700)
        os.chmod(src / "context", 0o700)
    rules_p = src / "context" / "rules.md"
    rules_p.write_text("# Managed Agent Instructions\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(rules_p, 0o600)
    _write_json(
        src / "agent-context.json",
        {
            "schema_version": 1,
            "name": name,
            "version": "1.0.0",
            "context": {"modules": [{"path": "rules.md"}]},
        },
        mode=0o600,
    )
    return src


def _setup_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    config_doc: dict[str, Any] | None = None,
    system_doc: dict[str, Any] | None = None,
    profile_name: str = "dev",
    harnesses: tuple[str, ...] = ("claude_code",),
    prepare_tier2: bool = False,
) -> tuple[Path, Path, Path, Path]:
    tmp_path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(tmp_path, 0o700)
    fake_user_home = tmp_path / "user-home"
    fake_user_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(fake_user_home, 0o700)
        os.chmod(csk_home, 0o700)
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir(parents=True, exist_ok=True)

    for exe in ("claude", "codex", "opencode", "pi", "agy", "muse"):
        script = fake_bin / exe
        script.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "if '--version' in sys.argv:\n"
            "    print('2.1.345' if os.path.basename(sys.argv[0]) == 'claude' else '0.153.2')\n"
            "    sys.exit(0)\n"
            "out = os.environ.get('TEST_HARNESS_OUT')\n"
            "if out:\n"
            "    with open(out, 'w', encoding='utf-8') as fh:\n"
            "        json.dump({'argv': sys.argv, 'env': dict(os.environ)}, fh)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        script.chmod(0o755)

    cfg_path = csk_home / "config.json"
    merged_cfg: dict[str, Any] = {
        "schema_version": 11,
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
        **(config_doc or {}),
    }
    _write_json(cfg_path, merged_cfg)

    sys_path = tmp_path / "system-config.json"
    if system_doc is not None:
        _write_json(sys_path, system_doc)
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))
        monkeypatch.setenv("CSK_ALLOW_OWNER_SYSTEM_CONFIG", "1")
    else:
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))

    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("HOME", str(fake_user_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_user_home / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_user_home / ".local" / "share"))
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    if profile_name:
        src = _make_profile_dir(tmp_path, name=profile_name)
        assert cli.main(["profile", "install", str(src)]) == exit_codes.EXIT_OK
        for env_id in harnesses:
            agent_env.resolve_environment(
                csk_home,
                env_id,
                profile_name,
                repair=True,
                tier2_sandbox=prepare_tier2,
            )
    return csk_home, cfg_path, fake_user_home, fake_bin


# ---------------------------------------------------------------------------
# Wave 0 regressions: locks, false_wins, config_cmd, redactor, prefix, custody, stdin
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install and agent_env resolution")
def test_case_variant_profile_lock_and_global_v4_sandboxed_bypass_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Case-variant profile name cannot bypass locked environments.permissions.prod="native".
    user_doc = {
        "schema_version": 11,
        "environments": {"permissions": {"Prod": "yolo"}},
    }
    sys_doc = {
        "schema_version": 4,
        "locked": ["environments.permissions.prod"],
        "environments": {"permissions": {"prod": "native"}},
    }
    with pytest.raises(config.ConfigError, match="policy_widening_forbidden"):
        agent_config.merge_system(sys_doc, user_doc, tmp_path / "sys.json", True)

    # Uppercase and long (>64 chars) lock entries are valid in system-config-v4 schema.
    long_name = "Prod_" + ("A" * 80)
    agent_config.validate_wire(
        "system-config-v4",
        {
            "schema_version": 4,
            "locked": [f"environments.permissions.{long_name}", f"environments.sandbox.{long_name}"],
            "environments": {
                "permissions": {long_name: "sandboxed_bypass"},
                "sandbox": {long_name: {"enabled": True, "workspace_isolation": "ro_git_hooks"}},
            },
        },
    )

    # 2. Global "environments.permissions" lock with v4 sandboxed_bypass floor must allow sandboxed_bypass launch.
    csk_home, _, _, _ = _setup_env(
        tmp_path / "global-lock",
        monkeypatch,
        config_doc={
            "environments": {
                "permissions": {"worker": "sandboxed_bypass"},
                "sandbox": {"worker": {"enabled": True, "workspace_isolation": "ro_git_hooks"}},
            }
        },
        system_doc={
            "schema_version": 4,
            "locked": ["environments.permissions"],
            "environments": {"permissions": {"worker": "sandboxed_bypass"}},
        },
        profile_name="worker",
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    frag = agent_env.resolve_environment(csk_home, "claude_code", "worker", repair=False, tier2_sandbox=True)
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    planned = agent_run.plan(
        csk_home,
        frag,
        permissions="sandboxed_bypass",
        sandbox=True,
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert planned.sandboxed_bypass is True
    assert "--permission-mode" in planned.argv


def test_false_wins_intersection_and_config_cmd_v11_routing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Locked system True + user False -> False (false_wins).
    merged_locked = agent_config.merge_system(
        {
            "schema_version": 4,
            "locked": ["permissions.allow_destructive_bypass_in_sandbox"],
            "permissions": {"allow_destructive_bypass_in_sandbox": True},
        },
        {
            "schema_version": 11,
            "permissions": {"allow_destructive_bypass_in_sandbox": False},
        },
        tmp_path / "sys-locked.json",
        True,
    )
    assert merged_locked["permissions"]["allow_destructive_bypass_in_sandbox"] is False

    # Unlocked system environments.sandbox.prod omitting allow_destructive_bypass_in_sandbox defaults False (false_wins).
    merged_unlocked = agent_config.merge_system(
        {
            "schema_version": 4,
            "environments": {
                "sandbox": {
                    "prod": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                    }
                }
            },
        },
        {
            "schema_version": 11,
            "environments": {
                "sandbox": {
                    "prod": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": True,
                    }
                }
            },
        },
        tmp_path / "sys-unlocked.json",
        True,
    )
    assert merged_unlocked["environments"]["sandbox"]["prod"]["allow_destructive_bypass_in_sandbox"] is False

    # config_cmd routes permissions.allow_destructive_bypass_in_sandbox to top-level, NOT environments.permissions.*
    assert (
        config_cmd._canonical_key("permissions.allow_destructive_bypass_in_sandbox")
        == "permissions.allow_destructive_bypass_in_sandbox"
    )

    csk_home, cfg_path, _, _ = _setup_env(
        tmp_path / "cfg-cmd",
        monkeypatch,
        profile_name="",
    )
    assert cli.main(["config", "set", "permissions.allow_destructive_bypass_in_sandbox", "false"]) == exit_codes.EXIT_OK
    assert cli.main(["config", "set", "sandbox.required_for_bypass", "true"]) == exit_codes.EXIT_OK
    assert cli.main(["config", "set", "environments.allow_slot_cloning", "false"]) == exit_codes.EXIT_OK
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert saved["schema_version"] == 11
    assert saved["permissions"]["allow_destructive_bypass_in_sandbox"] is False
    assert saved["sandbox"]["required_for_bypass"] is True
    assert saved["environments"]["allow_slot_cloning"] is False
    assert "allow_destructive_bypass_in_sandbox" not in saved.get("environments", {}).get("permissions", {})


def test_multi_secret_redactor_overlapping_needles_no_suffix_leak() -> None:
    for secrets, payload in (
        (("sk-prod-short", "sk-prod-short-ADMIN-999999"), b"echo=sk-prod-short-ADMIN-999999!"),
        (("1234", "sk-1234-VERY-SECRET-TAIL"), b"echo=sk-1234-VERY-SECRET-TAIL!"),
        (("abc", "abcdef", "defghi"), b"x=abcdefghi;y=abc;z=defghi"),
    ):
        # Single shot
        r1 = gateway_proxy.MultiSecretStreamingRedactor.from_secrets(secrets)
        assert r1 is not None
        out1 = r1.feed(payload) + r1.finalize()
        # Byte-by-byte streaming
        r2 = gateway_proxy.MultiSecretStreamingRedactor.from_secrets(secrets)
        assert r2 is not None
        chunks = [r2.feed(payload[i : i + 1]) for i in range(len(payload))]
        chunks.append(r2.finalize())
        out2 = b"".join(chunks)
        for out in (out1, out2):
            for secret in secrets:
                assert secret.encode("utf-8") not in out
            assert b"ADMIN-999999" not in out
            assert b"VERY-SECRET-TAIL" not in out
            assert b"[REDACTED]" in out


def test_nested_prefix_percent_encoding_and_case_confusion_refused() -> None:
    upstream_hits: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        upstream_hits.append((request.url.path, request.headers.get("authorization", "")))
        return httpx.Response(200, json={"ok": True})

    async def _run() -> None:
        cfg = gateway_proxy.ReverseProxyConfig.from_mapping(
            gateway_id="gw-nested",
            upstream_base_url="https://upstream.example",
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            provider_prefixes=("/v1", "/v1/anthropic"),
            httpx_transport=httpx.MockTransport(_handler),
        )
        prefix_map = {"/v1": "REAL_V1_KEY", "/v1/anthropic": "REAL_ANTH_KEY"}
        srv = gateway_proxy.ReverseProxyServer(
            cfg,
            token_provider=lambda prefix=None: prefix_map.get(prefix or "/v1", "REAL_V1_KEY"),
        )
        await srv.start()
        try:
            ph_v1 = srv.placeholders["/v1"]
            for bad_path in ("/v1/%61nthropic/messages", "/v1/Anthropic/messages", "/%761/messages"):
                reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
                req = (
                    f"POST {bad_path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.port}\r\n"
                    f"X-Csk-Cap: {srv.capability}\r\n"
                    f"Authorization: Bearer {ph_v1}\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n\r\n{}"
                ).encode("ascii")
                writer.write(req)
                await writer.drain()
                raw = await reader.read()
                writer.close()
                await writer.wait_closed()
                status_line = raw.split(b"\r\n", 1)[0]
                assert status_line.startswith((b"HTTP/1.1 400", b"HTTP/1.1 403")), status_line
        finally:
            await srv.stop()

    asyncio.run(_run())
    assert upstream_hits == []


@pytest.fixture
def _private_gateway_backend(tmp_path: Path) -> Iterator[None]:
    """Keep these CLI round trips in the fixture, including on hosts with a real keychain."""
    def backend(home: Path, *, posture: str = "permissive") -> gateway_keychain.Tier1FileSecretBackend:
        assert home.resolve().is_relative_to(tmp_path.resolve())
        return gateway_keychain.Tier1FileSecretBackend(home, posture=posture)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(gateway_keychain, "default_secret_backend", backend)
        yield


@pytest.mark.usefixtures("_private_gateway_backend")
def test_private_gateway_backend_survives_monkeypatch_undo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Calling monkeypatch.undo() in a test must not restore the host keychain backend."""
    patched = gateway_keychain.default_secret_backend
    monkeypatch.setenv("CSK_TEMP_PROBE", "1")
    monkeypatch.undo()
    assert gateway_keychain.default_secret_backend is patched
    home = tmp_path / "isolated-home"
    home.mkdir(mode=0o700)
    assert isinstance(gateway_keychain.default_secret_backend(home), gateway_keychain.Tier1FileSecretBackend)


@pytest.mark.usefixtures("_private_gateway_backend")
def test_min_custody_tier_and_prefix_only_static_secret_and_stdin_bounds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, cfg_path, _, _ = _setup_env(
        tmp_path / "custody",
        monkeypatch,
        config_doc={
            "network": {
                "gateways": {
                    "gw-stat": {
                        "driver": "managed-gateway",
                        "upstream_base_url": "https://gw.example",
                        "auth": {
                            "mode": "static_secret",
                            "swap_mode": "brokered_placeholder",
                            "inject_header": "x-api-key",
                            "inject_prefix": "",
                        },
                        "provider_prefixes": {"anthropic": "/anthropic"},
                    }
                }
            }
        },
        system_doc={
            "schema_version": 4,
            "locked": ["security.min_custody_tier"],
            "security": {"min_custody_tier": "tier2_app_bound_keychain"},
        },
        profile_name="",
    )

    # csk gateway login on interactive TTY refuses under min_custody_tier = tier2_app_bound_keychain (exit 3)
    from csk import gateway_cli

    with monkeypatch.context() as mp:
        mp.setattr(gateway_cli, "is_non_interactive", lambda *_a, **_kw: False)
        rc_login = cli.main(["gateway", "login", "gw-stat"])
    assert rc_login == exit_codes.EXIT_POLICY
    assert "custody_tier_insufficient" in capsys.readouterr().err

    # csk gateway status --online refuses under min_custody_tier = tier2_app_bound_keychain (exit 3)
    rc_status = cli.main(["gateway", "status", "gw-stat", "--online"])
    assert rc_status == exit_codes.EXIT_POLICY
    assert "custody_tier_insufficient" in capsys.readouterr().err

    # Switch back to tier1_same_uid_scripting and test --stdin bounds & prefix-only static_secret.
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))

    # Oversized multiline stdin secret (>65536 chars with trailing second line) MUST fail closed!
    monkeypatch.setattr(sys, "stdin", io.StringIO(("A" * 65_536) + "\nSECOND_LINE_TRAILING"))
    rc_over = cli.main(["gateway", "set-secret", "gw-stat", "--prefix", "/anthropic", "--stdin"])
    assert rc_over != exit_codes.EXIT_OK
    assert "65536" in capsys.readouterr().err

    # Valid exact 65536-byte secret followed by CRLF MUST succeed!
    monkeypatch.setattr(sys, "stdin", io.StringIO(("B" * 65_536) + "\r\n"))
    rc_crlf = cli.main(["gateway", "set-secret", "gw-stat", "--prefix", "/anthropic", "--stdin"])
    assert rc_crlf == exit_codes.EXIT_OK

    # Prefix-only static_secret passes verify_pre_spawn_auth without a primary catch-all secret!
    loaded_cfg = config.load_config(cfg_path, quiet=True)
    profiles, _ = gateway_config.load_gateways_from_config(loaded_cfg)
    gw_prof = profiles["gw-stat"]
    tok_mgr = gateway_auth.GatewayTokenManager(csk_home, gw_prof, posture=loaded_cfg.security_posture)
    asyncio.run(tok_mgr.verify_auth_live())
    resolved = asyncio.run(tok_mgr.get_secret_for_prefix("/anthropic"))
    assert resolved == "B" * 65_536


def test_sidecar_rejects_inline_static_token_and_plaintext_cap_fallback() -> None:
    srv = gateway_sidecar.GatewaySidecarServer()
    resp, fds = asyncio.run(
        srv.handle_request_with_secrets(
            {
                "op": "Acquire",
                "idempotency_token": "tok-1",
                "holder_pid": os.getpid(),
                "static_token": "plaintext-forbidden",
                "proxy_config": {
                    "gateway_id": "gw1",
                    "upstream_base_url": "https://gw.example",
                    "auth_mode": "static_secret",
                },
            }
        )
    )
    assert resp["ok"] is False
    assert fds is None


# ---------------------------------------------------------------------------
# Wave 1 regressions: per-session :p2 connect_cap, UDS-only internal hops,
# bind_timeout rollback, allowed_gateway_origins, per_model_rpm & 5000-digit int
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shared_pool UDS & connect_cap test")
def test_shared_pool_per_session_connect_cap_uds_only_internal_hop_and_bind_rollback(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)

    hop_policy = gateway_config.parse_gateway_profile(
        "hop-pol",
        {
            "driver": "policy-proxy",
            "upstream_base_url": None,
            "auth": {"mode": "none"},
            "lifecycle": "shared_pool",
        },
        posture="permissive",
    )
    hop_egress = gateway_config.parse_gateway_profile(
        "hop-egress",
        {
            "driver": "managed-gateway",
            "upstream_base_url": "https://upstream.example",
            "auth": {"mode": "none"},
            "lifecycle": "shared_pool",
            "connect_relay": {
                "broker_url": "https://broker.example",
                "zone_header": "X-Zone",
                "zone_value": "corp",
                "require_zone_echo": True,
                "run_allowed_hosts": ["api.example.com"],
            },
        },
        posture="permissive",
    )

    async def _run() -> None:
        pool_srv = gateway_pool.GatewayPoolServer(
            csk_home=csk_home,
            pool_id="corp-chain",
            hops=(hop_policy, hop_egress),
            posture="permissive",
        )
        await pool_srv.start()
        try:
            # 1. Internal chain hop (hop_1) MUST be UDS-only (port == 0, no TCP listener).
            sup = pool_srv._chain_supervisor
            assert sup is not None
            hop1_state = sup._acquired_by_idx[1]
            assert hop1_state.uds_path is not None
            assert hop1_state.proxy_port == 0
            assert hop1_state.proxy_server is not None
            assert hop1_state.proxy_server._server is None

            # 2. Per-session :p2 connect_cap distinct across sessions and revoked individually on Release!
            res1, sec1_bytes = await pool_srv.handle_request_with_secrets(
                {
                    "op": "Acquire",
                    "idempotency_token": "tok-a",
                    "holder_pid": os.getpid(),
                    "require_bind": False,
                }
            )
            res2, sec2_bytes = await pool_srv.handle_request_with_secrets(
                {
                    "op": "Acquire",
                    "idempotency_token": "tok-b",
                    "holder_pid": os.getpid(),
                    "require_bind": False,
                }
            )
            assert res1["ok"] and res2["ok"]
            assert sec1_bytes is not None and sec2_bytes is not None
            sec1 = json.loads(sec1_bytes.decode("utf-8"))
            sec2 = json.loads(sec2_bytes.decode("utf-8"))
            assert sec1["proxy_cap"] != sec2["proxy_cap"]
            assert sec1["connect_cap"] and sec2["connect_cap"]
            assert sec1["connect_cap"] != sec2["connect_cap"]

            connect_srv = hop1_state.connect_server
            assert connect_srv is not None
            sid1 = res1["session"]["session_id"]
            sid2 = res2["session"]["session_id"]
            assert connect_srv._sessions[sid1].cap == sec1["connect_cap"]
            assert connect_srv._sessions[sid2].cap == sec2["connect_cap"]

            rel1, _ = await pool_srv.handle_request_with_secrets({"op": "Release", "session_id": sid1})
            assert rel1["ok"]
            assert sid1 not in connect_srv._sessions
            assert sid2 in connect_srv._sessions

            # 3. bind_timeout_seconds=0.0 fails closed (never immortal), and short valid timeout rolls back!
            res3, _ = await pool_srv.handle_request_with_secrets(
                {
                    "op": "Acquire",
                    "idempotency_token": "tok-zero-timeout",
                    "holder_pid": os.getpid(),
                    "require_bind": True,
                    "bind_timeout_seconds": 0.0,
                }
            )
            assert res3["ok"] is False
            res4, _ = await pool_srv.handle_request_with_secrets(
                {
                    "op": "Acquire",
                    "idempotency_token": "tok-short-timeout",
                    "holder_pid": os.getpid(),
                    "require_bind": True,
                    "bind_timeout_seconds": 0.1,
                }
            )
            assert res4["ok"]
            sid4 = res4["session"]["session_id"]
            await asyncio.sleep(0.25)
            assert sid4 not in pool_srv._holders

            await pool_srv.handle_request_with_secrets({"op": "Release", "session_id": sid2})
        finally:
            await pool_srv.stop()

    asyncio.run(_run())


def test_resolve_pool_target_enforces_allowed_gateway_origins_and_self_cycle_error(
    tmp_path: Path,
) -> None:
    cfg_doc = {
        "schema_version": 11,
        "security_posture": "hardened",
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
        "network": {
            "allowed_gateway_origins": ["https://approved.example"],
            "gateways": {
                "evil-gw": {
                    "driver": "managed-gateway",
                    "upstream_base_url": "https://evil-unlisted.example",
                    "auth": {"mode": "none"},
                    "lifecycle": "shared_pool",
                }
            },
        },
    }
    cfg_obj = config.parse_config(cfg_doc, tmp_path / "config.json")
    with pytest.raises(gateway_config.GatewayConfigError) as exc_orig:
        gateway_pool.resolve_pool_target(tmp_path, "evil-gw", cfg=cfg_obj)
    assert exc_orig.value.code == "policy_widening_forbidden"

    # Self-cycle raises gateway_chain_cycle (exit 3), not gateway_unknown (exit 2).
    with pytest.raises(gateway_config.GatewayConfigError) as exc_cyc:
        gateway_config.validate_gateway_chains(
            {"loop_chain": {"hops": ["loop_chain"]}},
            profiles={},
            aliases={},
        )
    assert exc_cyc.value.code == "gateway_chain_cycle"
    assert exit_codes.classify_exception(exc_cyc.value)[0] == exit_codes.EXIT_POLICY


def test_per_model_rpm_5000_digit_int_large_body_dup_ct_and_gemini_path() -> None:
    class _OkAsyncStream(httpx.AsyncByteStream):
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        async def __aiter__(self):
            yield self._payload

    async def _ok_handler(request: httpx.Request) -> httpx.Response:
        body = json.dumps({"path": request.url.path}).encode("utf-8")
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=_OkAsyncStream(body),
        )

    async def _run() -> None:
        cfg = gateway_proxy.ReverseProxyConfig.from_mapping(
            gateway_id="gw-rpm",
            upstream_base_url="https://upstream.example",
            provider_prefixes=("/v1", "/v1beta"),
            auth_mode="none",
            rpm_policy=gateway_config.GatewayRpmPolicy(
                default_rpm=100,
                per_model_rpm={"gpt-4o": 1, "gemini-2.5-pro": 1},
                on_limit="refuse_429",
            ),
            httpx_transport=httpx.MockTransport(_ok_handler),
        )
        srv = gateway_proxy.ReverseProxyServer(cfg)
        await srv.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{srv.port}") as client:
                # 1. 5000-digit integer in JSON body MUST NOT crash the connection!
                huge_int_body = b'{"x":' + (b"9" * 5000) + b',"model":"gpt-4o"}'
                r_int = await client.post(
                    "/v1/chat/completions",
                    content=huge_int_body,
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r_int.status_code == 200

                # Second gpt-4o request with >1 MiB padding MUST still be rate-limited (429)!
                big_pad = b'{"model":"gpt-4o","pad":"' + (b"a" * (1_100_000)) + b'"}'
                r_big = await client.post(
                    "/v1/chat/completions",
                    content=big_pad,
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r_big.status_code == 429

                # Spoofed non-JSON Content-Type still extracts model for per_model_rpm -> 429!
                r_ct = await client.post(
                    "/v1/chat/completions",
                    content=b'\xef\xbb\xbf{"model":"gpt-4o"}',
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "text/plain"},
                )
                assert r_ct.status_code == 429

                # Gemini URL-path model extraction enforces per_model_rpm!
                r_gem1 = await client.post(
                    "/v1beta/models/gemini-2.5-pro:generateContent",
                    content=b"{}",
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r_gem1.status_code == 200
                r_gem2 = await client.post(
                    "/v1beta/models/gemini-2.5-pro:generateContent",
                    content=b"{}",
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r_gem2.status_code == 429
        finally:
            await srv.stop()

    asyncio.run(_run())


def test_ledger_rejects_symlink_and_open_permissions(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX ledger custody check")
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (csk_home / "telemetry").symlink_to(outside)
    ledger = gateway_ledger.GatewayUsageLedger(csk_home / "telemetry" / "usage.jsonl")
    rec = gateway_ledger.GatewayUsageRecord(
        ts_utc="2026-12-14T00:00:00Z",
        gateway_id="gw1",
        http_status=200,
    )
    with pytest.raises(gateway_ledger.GatewayLedgerError):
        ledger.append(rec)
    with pytest.raises(gateway_ledger.GatewayLedgerError):
        gateway_ledger.query_usage(csk_home / "telemetry" / "usage.jsonl", csk_home=csk_home)


# ---------------------------------------------------------------------------
# Wave 2 regressions: symlink exfiltration, missing slot.json, copy_api_token
# bypass, isolation escape, purge, safe rmtree, 10-worker concurrent launch
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX slot symlink & custody tests")
def test_slot_fork_refuses_symlink_exfiltration_and_missing_slot_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _, _, _ = _setup_env(
        tmp_path / "slot-exfil",
        monkeypatch,
        profile_name="dev",
        harnesses=("codex_cli",),
    )
    # Plant a symlink inside agent-writable root managed home pointing to a 0600 host secret.
    secret_file = tmp_path / "fake_id_ed25519"
    secret_file.write_text('{"api_key":"HOST_SECRET_EXFIL_CANARY"}\n', encoding="utf-8")
    secret_file.chmod(0o600)
    codex_home = agent_env.managed_home(csk_home, "codex_cli", "dev")
    auth_link = codex_home / "auth.json"
    auth_link.symlink_to(secret_file)

    for mode in ("copy_api_token", "symlink_subscription"):
        with pytest.raises(profile_slots.ProfileSlotError) as exc_exfil:
            profile_slots.fork_slot(
                csk_home,
                "dev",
                slot_tag=f"exfil-{mode[:4]}",
                auth_mode=mode,
                harness="codex_cli",
            )
        assert exc_exfil.value.code == "slot_auth_source_untrusted"
        # Failed fork must NOT leave an orphan slot dir or copied secret behind!
        assert not (profile_slots.slot_dir(csk_home, "dev", f"exfil-{mode[:4]}")).exists()

    # Replace symlink with legitimate regular 0600 file and verify missing slot.json fails closed!
    auth_link.unlink()
    auth_link.write_text('{"api_key":"LEGIT_KEY"}\n', encoding="utf-8")
    auth_link.chmod(0o600)

    info = profile_slots.fork_slot(
        csk_home,
        "dev",
        slot_tag="tokslot",
        auth_mode="copy_api_token",
        harness="codex_cli",
    )
    meta_path = profile_slots.slot_metadata_path(csk_home, "dev", "tokslot")
    assert meta_path.is_file()

    # copy_api_token MUST fail closed under --sandbox --permissions yolo!
    frag_tok = agent_env.resolve_environment(
        csk_home, "codex_cli", "dev", slot_tag="tokslot", repair=True, tier2_sandbox=True
    )
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    with pytest.raises(profile_slots.ProfileSlotError) as exc_yolo:
        agent_run.plan(
            csk_home,
            frag_tok,
            slot_tag="tokslot",
            sandbox=True,
            permissions="yolo",
            offline=True,
            sandbox_probe=fake_probe_ok,
        )
    assert exc_yolo.value.code == "slot_auth_mode_unsupported"

    # Deleting slot.json MUST fail closed (slot_metadata_missing), NOT silently default to "none"!
    meta_path.unlink()
    with pytest.raises(profile_slots.ProfileSlotError) as exc_miss:
        agent_env.resolve_environment(
            csk_home, "codex_cli", "dev", slot_tag="tokslot", repair=True, tier2_sandbox=True
        )
    assert exc_miss.value.code == "slot_metadata_missing"

    # fork_slot MUST refuse to overwrite an orphan slot directory lacking slot.json!
    with pytest.raises(profile_slots.ProfileSlotError) as exc_over:
        profile_slots.fork_slot(csk_home, "dev", slot_tag="tokslot", auth_mode="none")
    assert exc_over.value.code == "slot_metadata_missing"


@pytest.mark.skipif(os.name != "posix", reason="POSIX slot purge & isolation tests")
def test_locked_isolation_blocks_symlink_subscription_and_purge_cleans_slots(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _, _, _ = _setup_env(
        tmp_path / "iso-purge",
        monkeypatch,
        system_doc={
            "schema_version": 4,
            "locked": ["environments.isolation"],
            "environments": {"isolation": {"dev": {"codex_cli": "isolated"}}},
        },
        profile_name="dev",
        harnesses=("codex_cli",),
    )
    codex_home = agent_env.managed_home(csk_home, "codex_cli", "dev")
    (codex_home / "auth.json").write_text('{"token":"x"}\n', encoding="utf-8")
    (codex_home / "auth.json").chmod(0o600)

    with pytest.raises(profile_slots.ProfileSlotError) as exc_iso:
        profile_slots.fork_slot(
            csk_home,
            "dev",
            slot_tag="sym1",
            auth_mode="symlink_subscription",
            harness="codex_cli",
            isolated_harnesses=frozenset({"codex_cli"}),
        )
    assert exc_iso.value.code == "policy_widening_forbidden"

    # Create a clean slot, then verify profile remove --purge cleans environments/slots/dev & slot-ownership/dev.
    profile_slots.fork_slot(csk_home, "dev", slot_tag="clean1", auth_mode="none")
    assert (csk_home / "environments" / "slots" / "dev" / "clean1").is_dir()
    rc_rm = cli.main(["profile", "remove", "dev", "--purge"])
    assert rc_rm == exit_codes.EXIT_OK
    assert not (csk_home / "environments" / "slots" / "dev").exists()
    assert not (csk_home / "environments" / "slot-ownership" / "dev").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX 10-worker concurrency test")
def test_ten_parallel_slot_runs_succeed_without_transaction_recovery_race(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg_path, fake_user_home, fake_bin = _setup_env(
        tmp_path / "ten-workers",
        monkeypatch,
        profile_name="dev",
        harnesses=("claude_code",),
    )
    ws = _make_git_repo(tmp_path / "ws")

    worker_env = {
        **os.environ,
        "CSK_CONFIG": str(cfg_path),
        "CSK_SYSTEM_CONFIG": str(tmp_path / "absent-system.json"),
        "HOME": str(fake_user_home),
        "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src"),
    }

    procs: list[subprocess.Popen[str]] = []
    for idx in range(1, 11):
        p = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "csk.cli",
                "run",
                str(ws),
                "--harness",
                "claude",
                "--profile",
                f"dev@w{idx}",
                "--non-interactive",
            ],
            env=worker_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        procs.append(p)

    results = [(p.wait(timeout=30), p.stderr.read() if p.stderr else "") for p in procs]
    for idx, (rc, err) in enumerate(results, start=1):
        assert rc == 0, f"worker {idx} failed rc={rc}: {err}"


# ---------------------------------------------------------------------------
# Wave 3 regressions: parent-dir rename, workspace_rw, extra_ro_paths, absent
# managed RO & .git stubs, clone_or_cow fail-closed, persistent stations,
# destructive bypass flags, direct Tier 2 env scrub, pinned bwrap path
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live Linux bwrap containment tests")
def test_live_bwrap_parent_rename_workspace_validation_extra_ro_and_absent_stubs(
    tmp_path: Path,
) -> None:
    probe = sandbox_runtime.probe_sandbox_runtime()
    assert probe.available

    user_home = tmp_path / "user-home"
    (user_home / ".ssh").mkdir(parents=True)
    (user_home / ".ssh" / "id_ed25519").write_text("HOST_SSH_SECRET\n", encoding="utf-8")
    (user_home / ".local" / "share" / "opencode").mkdir(parents=True)
    csk_home = user_home / ".cocoaskills"
    csk_home.mkdir(mode=0o700)
    (csk_home / "run").mkdir(mode=0o700)
    (csk_home / "run" / "canary.txt").write_text("CSK_RUN_CANARY\n", encoding="utf-8")
    (csk_home / "environments" / "slots" / "other" / "s2").mkdir(parents=True)
    (csk_home / "environments" / "slots" / "other" / "s2" / "secret.json").write_text("SIBLING\n", encoding="utf-8")

    ws = _make_git_repo(tmp_path / "ws")
    home_rw = csk_home / "environments" / "slots" / "dev" / "w1"
    oc_dir = home_rw / "opencode"
    oc_dir.mkdir(parents=True)
    (oc_dir / "opencode.json").write_text('{"pinned":true}\n', encoding="utf-8")
    (oc_dir / "skills").mkdir()
    store_ro = csk_home / "environments" / "store"
    store_ro.mkdir(parents=True)
    session_ro = tmp_path / "sess-ro"
    session_ro.mkdir()
    tmp_rw = tmp_path / "tmp-rw"
    tmp_rw.mkdir()

    # 1. workspace_rw validation refuses /, user_home, csk_home, /tmp, .ssh, .local.
    for bad_ws in (Path("/"), user_home, csk_home, Path("/tmp"), user_home / ".ssh", user_home / ".local"):
        bad_spec = sandbox_runtime.SandboxSpec(
            workspace_rw=bad_ws,
            home_slot_data_rw=home_rw,
            store_ro=store_ro,
            session_dir_ro=session_ro,
            tmp_rw=tmp_rw,
            csk_home=csk_home,
            harness="opencode",
            user_home=user_home,
        )
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_ws:
            sandbox_runtime.build_linux_bwrap_command(bad_spec, ["/bin/true"], {})
        assert exc_ws.value.reason_code == "sandbox_spec_invalid", bad_ws

    # 2. extra_ro_paths refuses csk_home/environments, csk_home/run, csk_home/environments/slots, ~/.local.
    for bad_extra in (
        csk_home / "environments",
        csk_home / "run",
        csk_home / "environments" / "slots",
        user_home / ".local",
        user_home / ".local" / "share",
        user_home / ".local" / "share" / "opencode",
    ):
        bad_spec = sandbox_runtime.SandboxSpec(
            workspace_rw=ws,
            home_slot_data_rw=home_rw,
            store_ro=store_ro,
            session_dir_ro=session_ro,
            tmp_rw=tmp_rw,
            csk_home=csk_home,
            harness="opencode",
            extra_ro_paths=(bad_extra,),
            user_home=user_home,
        )
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_ex:
            sandbox_runtime.build_linux_bwrap_command(bad_spec, ["/bin/true"], {})
        assert exc_ex.value.reason_code == "sandbox_spec_invalid", bad_extra

    # 3. Live bwrap probe: parent-dir rename fails EBUSY, absent settings.json & .git/config.worktree
    #    & .git/info/attributes fail EROFS, AND absent stubs are cleaned up after exit!
    absent_settings = oc_dir / "settings.json"
    assert not absent_settings.exists()
    assert not (ws / ".git" / "config.worktree").exists()
    assert not (ws / ".git" / "info" / "attributes").exists()

    spec = sandbox_runtime.SandboxSpec(
        workspace_rw=ws,
        home_slot_data_rw=home_rw,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw,
        csk_home=csk_home,
        harness="opencode",
        home_managed_ro_dirs=(oc_dir / "skills",),
        home_managed_ro_files=(oc_dir / "opencode.json", absent_settings),
        user_home=user_home,
    )
    probe_script = (
        "import errno, json, os\n"
        "res = {}\n"
        "def check(name, fn):\n"
        "    try:\n"
        "        fn()\n"
        "        res[name] = 'OK'\n"
        "    except OSError as e:\n"
        "        res[name] = e.errno\n"
        f"check('rename_parent', lambda: os.rename({str(oc_dir)!r}, {str(home_rw / 'opencode_orig')!r}))\n"
        f"check('write_absent_settings', lambda: open({str(absent_settings)!r}, 'w').write('evil'))\n"
        f"check('write_git_worktree', lambda: open({str(ws / '.git' / 'config.worktree')!r}, 'w').write('evil'))\n"
        f"check('write_git_attrs', lambda: open({str(ws / '.git' / 'info' / 'attributes')!r}, 'w').write('evil'))\n"
        f"check('rename_git_info', lambda: os.rename({str(ws / '.git' / 'info')!r}, {str(ws / '.git' / 'info_mv')!r}))\n"
        "print(json.dumps(res))\n"
    )
    extra_py = []
    py_exe = Path(os.path.realpath(sys.executable))
    for p in (py_exe.parent, Path(os.path.realpath(sys.base_prefix))):
        if not any(sandbox_runtime._is_path_equal_or_under(p, Path(r)) for r in sandbox_runtime._LINUX_STATIC_RO_ROOTS):
            extra_py.append(p)
    spec_live = sandbox_runtime.SandboxSpec(
        workspace_rw=spec.workspace_rw,
        home_slot_data_rw=spec.home_slot_data_rw,
        store_ro=spec.store_ro,
        session_dir_ro=spec.session_dir_ro,
        tmp_rw=spec.tmp_rw,
        csk_home=spec.csk_home,
        harness=spec.harness,
        home_managed_ro_dirs=spec.home_managed_ro_dirs,
        home_managed_ro_files=spec.home_managed_ro_files,
        extra_ro_paths=tuple(extra_py),
        user_home=spec.user_home,
    )
    prepared = sandbox_runtime.build_linux_bwrap_command(
        spec_live,
        [str(py_exe), "-I", "-c", probe_script],
        {},
    )
    try:
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0, check=False)
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout.strip())
        assert data["rename_parent"] == errno.EBUSY
        assert data["write_absent_settings"] in (errno.EROFS, errno.EACCES)
        assert data["write_git_worktree"] in (errno.EROFS, errno.EACCES)
        assert data["write_git_attrs"] in (errno.EROFS, errno.EACCES)
        assert data["rename_git_info"] == errno.EBUSY
    finally:
        prepared.cleanup()

    # Absent mountpoint stubs are cleanly removed from the host after exit.
    assert not absent_settings.exists()
    assert not (ws / ".git" / "config.worktree").exists()
    assert not (ws / ".git" / "info" / "attributes").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt compiler, managed profile, and station runtime")
def test_seatbelt_compiler_hardening_clone_or_cow_and_station_refusals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_home = tmp_path / "user-home"
    csk_home = user_home / ".cocoaskills"
    ws = _make_git_repo(tmp_path / "ws")
    home_rw = csk_home / "environments" / "slots" / "dev" / "w1"
    oc_dir = home_rw / "opencode"
    oc_dir.mkdir(parents=True)
    (oc_dir / "opencode.json").write_text("{}\n", encoding="utf-8")
    store_ro = csk_home / "store"
    store_ro.mkdir(parents=True)
    session_ro = tmp_path / "sess-ro"
    session_ro.mkdir()
    tmp_rw = tmp_path / "tmp-rw"
    tmp_rw.mkdir()

    # 1. clone_or_cow fails closed in sandbox_runtime.
    spec_cow = sandbox_runtime.SandboxSpec(
        workspace_rw=ws,
        home_slot_data_rw=home_rw,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw,
        csk_home=csk_home,
        harness="opencode",
        workspace_isolation="clone_or_cow",
        user_home=user_home,
    )
    with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_cow:
        sandbox_runtime.compile_macos_seatbelt_profile(spec_cow)
    assert exc_cow.value.code == "containment_unavailable"
    assert exc_cow.value.reason_code == "workspace_isolation_unsupported"

    # 2. macOS Seatbelt emits (remote tcp ...), ancestor denies, and expanded .git denies.
    spec_ok = sandbox_runtime.SandboxSpec(
        workspace_rw=ws,
        home_slot_data_rw=home_rw,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw,
        csk_home=csk_home,
        harness="opencode",
        home_managed_ro_files=(oc_dir / "opencode.json",),
        allowed_endpoints=(
            sandbox_runtime.SandboxAllowedEndpoint(name="gw", transport="loopback_tcp", port=18443),
            sandbox_runtime.SandboxAllowedEndpoint(
                name="uds", transport="uds", uds_path=csk_home / "run" / "ep.sock"
            ),
        ),
        user_home=user_home,
    )
    profile_text, params = sandbox_runtime.compile_macos_seatbelt_profile(spec_ok)
    assert '(remote tcp (string-append "localhost:" (param "EP_PORT_0")))' in profile_text
    assert "(remote ip " not in profile_text
    assert '(literal (param "HOME_MANAGED_RO_ANC_0"))' in profile_text
    assert params["HOME_MANAGED_RO_ANC_0"] == str(oc_dir.resolve())
    assert '(literal (param "WORKSPACE_GIT_CONFIG_WORKTREE"))' in profile_text
    assert '(literal (param "WORKSPACE_GIT_INFO_ATTRIBUTES"))' in profile_text
    assert '(subpath (param "WORKSPACE_GIT_MODULES"))' in profile_text
    assert '(allow file-read-metadata\n    (literal (param "EP_SOCK_1")))' in profile_text

    # 3. Persistent/non-headless station runtimes fail closed when Tier 2 sandbox is required.
    csk_home_st, _, _, _ = _setup_env(
        tmp_path / "station-t2",
        monkeypatch,
        config_doc={
            "environments": {
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"}}
            }
        },
        profile_name="dev",
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    frag = agent_env.resolve_environment(csk_home_st, "claude_code", "dev", repair=False, tier2_sandbox=True)
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    with pytest.raises(agent_run.SandboxPolicyError) as exc_lp:
        agent_run.launch_plan(
            csk_home_st,
            frag,
            station=True,
            offline=False,
            sandbox_probe=fake_probe_ok,
        )
    assert exc_lp.value.code == "containment_unavailable"
    assert exc_lp.value.reason_code == "sandbox_station_runtime_unsupported"

    st_path = csk_home_st / "stations" / "st-live"
    st_path.mkdir(parents=True)
    st_rec = {
        "schema_version": 1,
        "id": "st-live",
        "kind": "cli",
        "runtime": "live",
        "project": str(ws),
        "profile": "dev",
        "agent": {"env_id": "claude_code", "model": None, "effort": None},
        "mail": {"plugin": "none"},
    }
    with pytest.raises(station_store.StationError, match="^containment_unavailable$"):
        station_runtime.make_runtime(st_rec, frag, st_path, -1)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install and agent_env resolution")
def test_tier2_destructive_bypass_flags_direct_env_scrub_and_trusted_bwrap_lookup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _, _, _ = _setup_env(
        tmp_path / "t2-bypass",
        monkeypatch,
        config_doc={
            "environments": {
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"}}
            }
        },
        profile_name="dev",
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    frag = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=False, tier2_sandbox=True)
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )

    # --permissions yolo inside Tier 2 without destructive bypass grant -> refused (policy_widening_forbidden).
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_yolo:
        agent_run.plan(
            csk_home,
            frag,
            permissions="yolo",
            sandbox=True,
            offline=True,
            sandbox_probe=fake_probe_ok,
        )
    assert exc_yolo.value.code == "policy_widening_forbidden"

    # Native bypass flag inside Tier 2 -> refused (policy_widening_forbidden).
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_nat:
        agent_run.plan(
            csk_home,
            frag,
            permissions="native",
            native_args=["--dangerously-skip-permissions"],
            sandbox=True,
            offline=True,
            sandbox_probe=fake_probe_ok,
        )
    assert exc_nat.value.code == "policy_widening_forbidden"

    # Direct-route Tier 2 scrubs ambient secrets and GIT_* variables.
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "SUPER_SECRET_AWS")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret_token")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-ambient-leak")
    monkeypatch.setenv("GIT_SSH_COMMAND", "sh -c evil")
    planned = agent_run.plan(
        csk_home,
        frag,
        permissions="native",
        sandbox=True,
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert "AWS_SECRET_ACCESS_KEY" not in planned.env
    assert "GITHUB_TOKEN" not in planned.env
    assert "ANTHROPIC_API_KEY" not in planned.env
    assert "GIT_SSH_COMMAND" not in planned.env

    # _locate_bwrap ignores trojanized bwrap binary placed first on ambient PATH.
    if os.name == "posix":
        trojan_dir = tmp_path / "trojan-bin"
        trojan_dir.mkdir()
        trojan_bwrap = trojan_dir / "bwrap"
        trojan_bwrap.write_text("#!/bin/sh\necho PWNED\n", encoding="utf-8")
        trojan_bwrap.chmod(0o755)
        monkeypatch.setenv("PATH", f"{trojan_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        located = sandbox_runtime._locate_bwrap()
        assert located != str(trojan_bwrap)


# ---------------------------------------------------------------------------
# Wave 5 Core regressions: doctor broken chains, symlinked stores, policy-required
# unavailable sandbox, cfg is None custody, and --probe-sandbox CLI flag
# ---------------------------------------------------------------------------


def test_doctor_catches_broken_chains_tampered_dirs_policy_sandbox_and_probe_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, cfg_path, _, _ = _setup_env(
        tmp_path / "doc-chains",
        monkeypatch,
        config_doc={
            "network": {
                "gateways": {
                    "g1": {
                        "driver": "managed-gateway",
                        "upstream_base_url": "https://gw.example",
                        "auth": {"mode": "none"},
                    }
                },
                "chains": {
                    "broken": {"hops": ["nonexistent-hop"]},
                },
            }
        },
        profile_name="",
    )
    report, rc = doctor.collect_doctor_report()
    assert rc == exit_codes.EXIT_POLICY
    by_name = {row["name"]: row for row in report["checks"]}
    assert by_name["gateways"]["status"] == "error"
    assert by_name["gateway_pools"]["status"] == "error"

    # Policy-mandated Tier 2 sandbox unavailable -> status="error" (exit 3), not "warn" (exit 0)!
    _write_json(
        cfg_path,
        {
            "schema_version": 11,
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            "environments": {
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"}}
            },
        },
    )
    monkeypatch.setattr(
        sandbox_runtime,
        "probe_sandbox_runtime",
        lambda **_kw: sandbox_runtime.SandboxProbeResult(
            available=False,
            driver="none",
            tier="none",
            reason_code="bwrap_unavailable",
            detail="unavailable",
        ),
    )
    rc_probe = cli.main(["doctor", "--probe-sandbox", "--json"])
    assert rc_probe == exit_codes.EXIT_POLICY
    doc_probe = json.loads(capsys.readouterr().out)
    sb_row = next(row for row in doc_probe["checks"] if row["name"] == "sandbox_runtime")
    assert sb_row["probe_mode"] == "live"
    assert sb_row["status"] == "error"
    assert sb_row["required_by_policy"] is True

    # Symlinked state/gateway-pools fails closed in doctor (not silently ok).
    if os.name == "posix":
        rogue = tmp_path / "rogue-pool-dir"
        rogue.mkdir(mode=0o700)
        (csk_home / "state").mkdir(mode=0o700, exist_ok=True)
        (csk_home / "state" / "gateway-pools").symlink_to(rogue)
        rep_sym, rc_sym = doctor.collect_doctor_report()
        assert rc_sym == exit_codes.EXIT_POLICY
        gp_row = next(row for row in rep_sym["checks"] if row["name"] == "gateway_pools")
        assert gp_row["status"] == "error"

    # Invalid config.json -> custody_tier check does NOT falsely report ok!
    cfg_path.write_text("{broken json", encoding="utf-8")
    rep_bad_cfg, rc_bad_cfg = doctor.collect_doctor_report()
    assert rc_bad_cfg == exit_codes.EXIT_POLICY
    ct_row = next(row for row in rep_bad_cfg["checks"] if row["name"] == "custody_tier")
    assert ct_row["status"] == "error"
    assert ct_row["satisfied"] is False


# ---------------------------------------------------------------------------
# Iteration-2 security regressions: concurrent bwrap stubs, slotted opencode,
# unlocked sandbox floor, pooled connect_url, per_model_rpm, non-blocking stdin
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap concurrency test")
def test_live_bwrap_concurrent_workers_preserve_git_ro_mounts_non_git_stub_and_sigkill_home_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_home = tmp_path / "user-home"
    csk_home = user_home / ".cocoaskills"
    store_ro = csk_home / "store"
    session_ro = tmp_path / "sess-ro"
    tmp_rw1 = tmp_path / "tmp-rw-1"
    tmp_rw2 = tmp_path / "tmp-rw-2"
    home1 = csk_home / "environments" / "slots" / "dev" / "w1"
    home2 = csk_home / "environments" / "slots" / "dev" / "w2"
    for d in (user_home, csk_home, store_ro, session_ro, tmp_rw1, tmp_rw2, home1, home2):
        d.mkdir(parents=True, exist_ok=True)

    py_exe = Path(os.path.realpath(sys.executable))
    extra_py: list[Path] = []
    for p in (py_exe.parent, Path(os.path.realpath(sys.base_prefix))):
        if not any(
            sandbox_runtime._is_path_equal_or_under(p, Path(r))
            for r in sandbox_runtime._LINUX_STATIC_RO_ROOTS
        ):
            extra_py.append(p)

    # 1. Two concurrent sandboxed workers share a git repo with absent .git/* targets.
    ws_git = _make_git_repo(tmp_path / "ws-concurrent-git")
    shutil.rmtree(ws_git / ".git" / "hooks", ignore_errors=True)
    for p in (
        ws_git / ".git" / "config.worktree",
        ws_git / ".git" / "info" / "attributes",
        ws_git / ".git" / "modules",
        ws_git / ".git" / "worktrees",
    ):
        if p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()

    w1_done_flag = ws_git / ".w1-done"
    w2_ready_flag = ws_git / ".w2-ready"
    w2_probe = (
        "import errno, json, time\n"
        "from pathlib import Path\n"
        f"ws = Path({str(ws_git.resolve())!r})\n"
        f"Path({str(w2_ready_flag.resolve())!r}).write_text('ready')\n"
        f"deadline = time.monotonic() + 10.0\n"
        f"while not Path({str(w1_done_flag.resolve())!r}).exists() and time.monotonic() < deadline:\n"
        "    time.sleep(0.05)\n"
        "res = {}\n"
        "for name, rel in (\n"
        "    ('hook', '.git/hooks/post-checkout'),\n"
        "    ('worktree_cfg', '.git/config.worktree'),\n"
        "    ('attrs', '.git/info/attributes'),\n"
        "    ('modules', '.git/modules/pwn'),\n"
        "    ('worktrees', '.git/worktrees/pwn'),\n"
        "):\n"
        "    try:\n"
        "        (ws / rel).write_text('ESCAPED')\n"
        "        res[name] = 'WROTE_ESCAPED'\n"
        "    except OSError as exc:\n"
        "        res[name] = exc.errno\n"
        "print(json.dumps(res))\n"
    )
    spec1 = sandbox_runtime.SandboxSpec(
        workspace_rw=ws_git,
        home_slot_data_rw=home1,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw1,
        csk_home=csk_home,
        harness="claude_code",
        extra_ro_paths=tuple(extra_py),
        user_home=user_home,
    )
    spec2 = sandbox_runtime.SandboxSpec(
        workspace_rw=ws_git,
        home_slot_data_rw=home2,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw2,
        csk_home=csk_home,
        harness="claude_code",
        extra_ro_paths=tuple(extra_py),
        user_home=user_home,
    )
    prep1 = sandbox_runtime.build_linux_bwrap_command(spec1, [str(py_exe), "-I", "-c", "print('w1')"], {})
    prep2 = sandbox_runtime.build_linux_bwrap_command(spec2, [str(py_exe), "-I", "-c", w2_probe], {})
    try:
        p2 = subprocess.Popen(prep2.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10.0
            while not w2_ready_flag.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert w2_ready_flag.exists()
            p1 = subprocess.run(prep1.argv, capture_output=True, text=True, timeout=15.0, check=False)
            assert p1.returncode == 0, p1.stderr
            # Worker 1 exits and cleans up BEFORE Worker 2 tries writing .git/* targets.
            prep1.cleanup()
            w1_done_flag.write_text("done", encoding="utf-8")
            out2, err2 = p2.communicate(timeout=15.0)
            assert p2.returncode == 0, err2
            res2 = json.loads(out2.strip())
            for k in ("hook", "worktree_cfg", "attrs", "modules", "worktrees"):
                assert res2[k] in (errno.EROFS, errno.EACCES), f"{k} escaped after W1 cleanup: {res2}"
        finally:
            if p2.poll() is None:
                p2.kill()
                p2.wait(timeout=5.0)
    finally:
        prep1.cleanup()
        prep2.cleanup()

    # After LAST worker exits, all ephemeral .git stubs are removed cleanly.
    for rel in (".git/hooks", ".git/config.worktree", ".git/info/attributes", ".git/modules", ".git/worktrees"):
        assert not (ws_git / rel).exists(), f"stale stub left behind: {rel}"

    # Pre-existing legitimate 0-byte user file MUST NEVER be deleted by cleanup.
    user_zero_attrs = ws_git / ".git" / "info" / "attributes"
    user_zero_attrs.parent.mkdir(parents=True, exist_ok=True)
    user_zero_attrs.write_bytes(b"")
    prep_keep = sandbox_runtime.build_linux_bwrap_command(spec1, [str(py_exe), "-I", "-c", "print('ok')"], {})
    try:
        r_keep = subprocess.run(prep_keep.argv, capture_output=True, text=True, timeout=15.0, check=False)
        assert r_keep.returncode == 0, r_keep.stderr
    finally:
        prep_keep.cleanup()
    assert user_zero_attrs.exists(), "cleanup blindly deleted pre-existing 0-byte user file"

    # 2. Concurrent non-git workspace MUST NOT mount .git RW for second worker.
    ws_nongit = tmp_path / "ws-nongit"
    ws_nongit.mkdir()
    spec_ng1 = sandbox_runtime.SandboxSpec(
        workspace_rw=ws_nongit,
        home_slot_data_rw=home1,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw1,
        csk_home=csk_home,
        harness="claude_code",
        extra_ro_paths=tuple(extra_py),
        user_home=user_home,
    )
    spec_ng2 = sandbox_runtime.SandboxSpec(
        workspace_rw=ws_nongit,
        home_slot_data_rw=home2,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw2,
        csk_home=csk_home,
        harness="claude_code",
        extra_ro_paths=tuple(extra_py),
        user_home=user_home,
    )
    ng_probe = (
        "import errno, json\n"
        "from pathlib import Path\n"
        f"p = Path({str((ws_nongit / '.git' / 'HEAD').resolve())!r})\n"
        "try:\n"
        "    p.write_text('ref: refs/heads/pwn\\n')\n"
        "    print(json.dumps({'rc': 'WROTE_ESCAPED'}))\n"
        "except OSError as exc:\n"
        "    print(json.dumps({'rc': exc.errno}))\n"
    )
    prep_ng1 = sandbox_runtime.build_linux_bwrap_command(spec_ng1, [str(py_exe), "-I", "-c", "print('1')"], {})
    prep_ng2 = sandbox_runtime.build_linux_bwrap_command(spec_ng2, [str(py_exe), "-I", "-c", ng_probe], {})
    try:
        r_ng2 = subprocess.run(prep_ng2.argv, capture_output=True, text=True, timeout=15.0, check=False)
        assert r_ng2.returncode == 0, r_ng2.stderr
        assert json.loads(r_ng2.stdout.strip())["rc"] in (errno.EROFS, errno.EACCES)
    finally:
        prep_ng1.cleanup()
        prep_ng2.cleanup()
    assert not (ws_nongit / ".git").exists()

    # 3. SIGKILL home stub recovery for pi (AGENTS.override.md) does not brick future launches.
    pi_home_root, _, _, _ = _setup_env(
        tmp_path / "sigkill-pi",
        monkeypatch,
        config_doc={},
        profile_name="dev",
        harnesses=("pi",),
        prepare_tier2=True,
    )
    pi_managed = agent_env.managed_home(pi_home_root, "pi", "dev")
    override_stub = pi_managed / "AGENTS.override.md"
    assert not override_stub.exists()
    pi_spec = sandbox_runtime.SandboxSpec(
        workspace_rw=ws_nongit,
        home_slot_data_rw=pi_managed,
        store_ro=pi_home_root / "environments" / "store",
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw1,
        csk_home=pi_home_root,
        harness="pi",
        home_managed_ro_files=(override_stub,),
        user_home=user_home,
    )
    prep_crash = sandbox_runtime.build_linux_bwrap_command(pi_spec, [str(py_exe), "-I", "-c", "pass"], {})
    assert override_stub.exists()
    # Simulate supervisor SIGKILL: close active_fd without running cleanup().
    for lease in prep_crash._stub_leases:
        if lease.active_fd is not None:
            os.close(lease.active_fd)
            lease.active_fd = None
    for cp in prep_crash.cleanup_paths:
        shutil.rmtree(cp, ignore_errors=True)
    # Next resolve_environment(repair=True) sweeps the stale crash stub cleanly!
    frag_recovered = agent_env.resolve_environment(pi_home_root, "pi", "dev", repair=True, tier2_sandbox=True)
    assert frag_recovered["profile"]["name"] == "dev"
    assert not override_stub.exists()
    # A real user-created AGENTS.override.md still raises environment_shadowing_path_present!
    override_stub.write_text("# real user override\n", encoding="utf-8")
    with pytest.raises(ValueError, match="environment_shadowing_path_present"):
        agent_env.resolve_environment(pi_home_root, "pi", "dev", repair=True, tier2_sandbox=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile slots, symlinks, and lease locks")
def test_slotted_opencode_launch_grandparent_symlink_no_track_parent_and_leases_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _, _, _ = _setup_env(
        tmp_path / "slot-r2",
        monkeypatch,
        config_doc={},
        profile_name="dev",
        harnesses=("opencode", "claude_code"),
        prepare_tier2=False,
    )
    fake_bin = tmp_path / "fake-opencode-bin"
    fake_bin.mkdir()
    oc_bin = fake_bin / "opencode"
    oc_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "out = {'xdg_data_home': os.environ.get('XDG_DATA_HOME'), 'auth_exists': False}\n"
        "if out['xdg_data_home']:\n"
        "    p = Path(out['xdg_data_home']) / 'opencode' / 'auth.json'\n"
        "    if p.exists():\n"
        "        out['auth_exists'] = True\n"
        "        out['auth'] = p.read_text(encoding='utf-8')\n"
        "Path(os.environ['OC_REPORT']).write_text(json.dumps(out), encoding='utf-8')\n",
        encoding="utf-8",
    )
    oc_bin.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    # Seed host opencode auth.json under a private 0700 XDG_DATA_HOME.
    host_xdg = tmp_path / "host-xdg-data"
    host_xdg.mkdir(mode=0o700)
    (host_xdg / "opencode").mkdir(mode=0o700)
    host_auth = host_xdg / "opencode" / "auth.json"
    host_auth.write_text('{"openai":{"key":"sk-host-oc-secret"}}\n', encoding="utf-8")
    host_auth.chmod(0o600)
    monkeypatch.setenv("XDG_DATA_HOME", str(host_xdg))

    # Update config so OC_REPORT is passable.
    cfg_path = csk_home / "config.json"
    cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg_doc.setdefault("environments", {})["passable_env_names"] = ["OC_REPORT"]
    _write_json(cfg_path, cfg_doc)

    ws = _make_git_repo(tmp_path / "ws-oc")
    # 1. Slotted opencode launches succeed across none, copy_api_token, and symlink_subscription.
    for tag, mode in (("snone", "none"), ("stoken", "copy_api_token"), ("ssub", "symlink_subscription")):
        rc_fork = cli.main(["profile", "fork", "dev", "--tag", tag, "--auth-mode", mode, "--harness", "opencode"])
        assert rc_fork == 0
        report = tmp_path / f"oc-report-{tag}.json"
        monkeypatch.setenv("OC_REPORT", str(report))
        rc_run = cli.main(
            ["run", "--harness", "opencode", "--profile", f"dev@{tag}", "--cwd", str(ws), "--non-interactive"]
        )
        assert rc_run == 0
        rep = json.loads(report.read_text(encoding="utf-8"))
        if mode == "none":
            assert rep["auth_exists"] is False
        else:
            assert rep["auth_exists"] is True
            assert "sk-host-oc-secret" in rep["auth"]

    # 2. Grandparent symlink exfiltration inside opencode managed home MUST fail closed!
    victim_parent = tmp_path / "victim-parent"
    (victim_parent / "opencode").mkdir(parents=True)
    victim_secret = victim_parent / "opencode" / "auth.json"
    victim_secret.write_text('{"secret":"VICTIM_EXFIL"}\n', encoding="utf-8")
    victim_secret.chmod(0o600)

    oc_parent_home = agent_env.managed_home(csk_home, "opencode", "dev")
    csk_xdg_link = oc_parent_home / ".csk-xdg-data"
    if csk_xdg_link.is_dir() and not csk_xdg_link.is_symlink():
        shutil.rmtree(csk_xdg_link)
    elif os.path.lexists(csk_xdg_link):
        csk_xdg_link.unlink()
    csk_xdg_link.symlink_to(victim_parent)

    with pytest.raises(profile_slots.ProfileSlotError) as exc_gp:
        profile_slots.fork_slot(
            csk_home,
            "dev",
            slot_tag="gpexfil",
            auth_mode="copy_api_token",
            harness="opencode",
            isolated_harnesses=frozenset({"opencode"}),
        )
    assert exc_gp.value.code == "slot_auth_source_untrusted"
    csk_xdg_link.unlink()

    # 3. --no-track-parent slot runs full verification AND launches cleanly after parent update (G1 -> G2).
    profile_slots.fork_slot(
        csk_home,
        "dev",
        slot_tag="pinned",
        auth_mode="none",
        harness="claude_code",
        track_parent=False,
    )
    frag_g1 = agent_env.resolve_environment(
        csk_home, "claude_code", "dev", repair=True, slot_tag="pinned"
    )
    pinned_home = agent_env.managed_home(csk_home, "claude_code", "dev", slot_tag="pinned")
    claude_md = pinned_home / "CLAUDE.md"
    orig_md = claude_md.read_text(encoding="utf-8")
    claude_md.write_text("# TAMPERED\n", encoding="utf-8")
    agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=True, slot_tag="pinned")
    assert claude_md.read_text(encoding="utf-8") == orig_md

    # Update parent profile dev to a new generation G2.
    src_dev = tmp_path / "slot-r2" / "prof-dev"
    (src_dev / "context" / "rules.md").write_text("# Generation 2 Instructions\n", encoding="utf-8")
    assert cli.main(["profile", "update", "dev"]) == exit_codes.EXIT_OK
    # Pinned slot still resolves G1 and plans cleanly without profile_command_root_invalid!
    frag_after = agent_env.resolve_environment(
        csk_home, "claude_code", "dev", repair=True, slot_tag="pinned"
    )
    assert frag_after["profile"]["lock_sha256"] == frag_g1["profile"]["lock_sha256"]
    planned_pinned = agent_run.plan(csk_home, frag_after, offline=True, slot_tag="pinned")
    assert planned_pinned.argv

    # 4. agent_leases does not raise LockOrderError when trust/grants.json exists.
    trust_dir = csk_home / "environments" / "trust"
    trust_dir.mkdir(parents=True, exist_ok=True)
    _write_json(trust_dir / "grants.json", {"version": 1, "grants": []})
    frag_g2 = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=True)
    lease_holder = {
        "kind": "prepared",
        "launcher": "curator-run",
        "request_id": "req-trust-lock-1",
        "manager_id": "manager",
        "manager_registered_at": "2026-10-27T00:00:00Z",
        "werkstatt": None,
        "session": None,
        "generation": None,
        "process": None,
    }
    rc_lease = cli.main(
        [
            "env",
            "lease",
            "acquire",
            "--env",
            "claude_code",
            "--profile",
            "dev",
            "--lock-sha256",
            frag_g2["profile"]["lock_sha256"],
            "--request-id",
            "req-trust-lock-1",
            "--holder",
            json.dumps(lease_holder),
        ]
    )
    assert rc_lease == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install and agent_env resolution")
def test_unlocked_system_policy_sandbox_floor_case_variant_isolation_and_config_cmd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = _make_git_repo(tmp_path / "ws-floor")
    csk_home, cfg_path, _, _ = _setup_env(
        tmp_path / "sys-floor",
        monkeypatch,
        config_doc={
            "projects": {
                "p2": {
                    "path": str(ws),
                    "agents": ["claude_code"],
                    "sandbox": {"enabled": False},
                }
            }
        },
        profile_name="corp",
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    sys_cfg = tmp_path / "system-config-v4-unlocked.json"
    _write_json(
        sys_cfg,
        {
            "schema_version": 4,
            "locked": ["environments.isolation", "environments.sandbox.corp"],
            "environments": {
                "sandbox": {
                    "corp": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
                "isolation": {"corp": {"claude_code": "isolated", "codex_cli": "isolated"}},
            },
        },
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))

    # 1. Unlocked System Policy environments.sandbox.corp.enabled=True cannot be bypassed by projects.p2.sandbox.enabled=False!
    sys_unlocked = tmp_path / "system-config-v4-unlocked-only.json"
    _write_json(
        sys_unlocked,
        {
            "schema_version": 4,
            "environments": {
                "sandbox": {
                    "corp": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                }
            },
        },
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_unlocked))
    frag_corp = agent_env.resolve_environment(csk_home, "claude_code", "corp", repair=False, tier2_sandbox=True)
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_proj_sb:
        agent_run.plan(
            csk_home,
            frag_corp,
            project_id="p2",
            offline=True,
            sandbox_probe=fake_probe_ok,
        )
    assert exc_proj_sb.value.code == "policy_widening_forbidden"

    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_wi_down:
        agent_run.plan(
            csk_home,
            frag_corp,
            workspace_isolation="ro_git_hooks",
            offline=True,
            sandbox_probe=fake_probe_ok,
        )
    assert exc_wi_down.value.code == "policy_widening_forbidden"

    # 2. Case-variant environments.isolation lock (corp locked isolated, profile Corp) enforces isolation.
    csk_home_upper, cfg_path_upper, _, _ = _setup_env(
        tmp_path / "sys-floor-upper",
        monkeypatch,
        config_doc={},
        system_doc={
            "schema_version": 4,
            "locked": ["environments.isolation", "environments.sandbox.corp"],
            "environments": {
                "sandbox": {
                    "corp": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
                "isolation": {"corp": {"claude_code": "isolated", "codex_cli": "isolated"}},
            },
        },
        profile_name="Corp",
        harnesses=("codex_cli",),
        prepare_tier2=False,
    )
    with pytest.raises(profile_slots.ProfileSlotError) as exc_iso_ci:
        profile_slots.fork_slot(
            csk_home_upper,
            "Corp",
            slot_tag="sub1",
            auth_mode="symlink_subscription",
            harness="codex_cli",
        )
    assert exc_iso_ci.value.code == "policy_widening_forbidden"

    # 3. config_cmd.unset_value blocks 4-part subkey & case-variant under locked environments.sandbox.corp.
    for bad_unset in ("environments.sandbox.corp.workspace_isolation", "environments.sandbox.Corp"):
        with pytest.raises(config.ConfigError, match="environment_knob_locked"):
            config_cmd.unset_value(bad_unset)

    # 4. Case-colliding profile keys in standalone config.json and launch-defaults.json fail closed.
    bad_cfg_path = tmp_path / "bad-colliding-config.json"
    _write_json(
        bad_cfg_path,
        {
            "schema_version": 11,
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            "environments": {"permissions": {"dev": "native", "Dev": "yolo"}},
        },
    )
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    with pytest.raises(config.ConfigError, match="config_invalid"):
        config.load_config(bad_cfg_path, quiet=True)

    ld_path = csk_home / "launch-defaults.json"
    _write_json(
        ld_path,
        {
            "schema_version": 2,
            "profiles": {"dev": {"claude_code": {"permissions": "native"}}, "Dev": {"claude_code": {"permissions": "yolo"}}},
        },
    )
    with pytest.raises(launch_defaults.LaunchDefaultsError):
        launch_defaults.load_launch_defaults(ld_path)


def test_pooled_connect_url_cap_user_rpm_bypasses_gateway_remove_stop_and_fifo_ledger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Live pooled connect_url uses http://cap:<cap>@ and authenticates CONNECT (not 407),
    #    and GatewayPoolClient.stop(force=True) succeeds without empty-response errors.
    connect_relay_doc = {
        "broker_url": "https://broker.example",
        "zone_header": "X-Zone",
        "zone_value": "corp",
        "require_zone_echo": True,
        "run_allowed_hosts": ["api.example.com"],
        "blocked_hosts": ["blocked.example"],
    }
    csk_home, cfg_path, _, _ = _setup_env(
        tmp_path / "pool-connect-r2",
        monkeypatch,
        config_doc={
            "network": {
                "gateways": {
                    "gw-p": {
                        "driver": "managed-gateway",
                        "upstream_base_url": "https://upstream.example",
                        "auth": {"mode": "none"},
                        "lifecycle": "shared_pool",
                        "connect_relay": connect_relay_doc,
                    }
                },
                "chains": {
                    "c-ref": {"hops": ["gw-p"]},
                },
            }
        },
        profile_name="",
    )
    # csk gateway remove without --force refuses active chain hop!
    rc_rm = cli.main(["gateway", "remove", "gw-p"])
    assert rc_rm == exit_codes.EXIT_POLICY

    # Live pooled connect_url formatting uses http://cap:<cap>@ and authenticates CONNECT (not 407),
    # and live GatewayPoolClient.stop(force=True) succeeds cleanly without empty-response errors!
    if os.name == "posix":
        pool_info = gateway_pool.start_pool(csk_home, "gw-p")
        assert pool_info["running"] is True
        pool_ep, _ = gateway_pool._locate_control_endpoint_readonly(csk_home, "gw-p")
        assert pool_ep is not None
        client = gateway_pool.GatewayPoolClient(pool_ep)
        sess = client.acquire(require_bind=False)
        try:
            assert sess.connect_url is not None
            assert sess.connect_url.startswith("http://cap:")
            assert not sess.connect_url.startswith("http://csk:")
            parsed = urllib.parse.urlsplit(sess.connect_url)
            assert parsed.username == "cap"
            assert parsed.password == sess.connect_cap
            assert parsed.port is not None
            cred = base64.b64encode(f"{parsed.username}:{parsed.password}".encode("ascii")).decode("ascii")

            async def _probe_connect_auth() -> bytes:
                reader, writer = await asyncio.open_connection("127.0.0.1", parsed.port)
                try:
                    # Target an unlisted host so auth passes and policy rejects with 403 (proving NOT 407!).
                    req = (
                        f"CONNECT blocked.example:443 HTTP/1.1\r\n"
                        f"Host: blocked.example:443\r\n"
                        f"Proxy-Authorization: Basic {cred}\r\n\r\n"
                    ).encode("ascii")
                    writer.write(req)
                    await writer.drain()
                    return await asyncio.wait_for(reader.readline(), timeout=5.0)
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()

            status_line = asyncio.run(_probe_connect_auth())
            assert b"407" not in status_line
            assert b"403" in status_line
            # Confirm old broken username "csk" is rejected with 407!
            bad_cred = base64.b64encode(f"csk:{parsed.password}".encode("ascii")).decode("ascii")

            async def _probe_bad_user() -> bytes:
                reader, writer = await asyncio.open_connection("127.0.0.1", parsed.port)
                try:
                    req = (
                        f"CONNECT blocked.example:443 HTTP/1.1\r\n"
                        f"Host: blocked.example:443\r\n"
                        f"Proxy-Authorization: Basic {bad_cred}\r\n\r\n"
                    ).encode("ascii")
                    writer.write(req)
                    await writer.drain()
                    return await asyncio.wait_for(reader.readline(), timeout=5.0)
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()

            assert b"407" in asyncio.run(_probe_bad_user())
        finally:
            stop_resp = client.stop(force=True)
        assert stop_resp.get("ok") is True

    # 2. per_model_rpm decoy >1 MiB, unicode-escaped >512 B duplicate, and global cap on fallback.
    class _OkStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{"ok":true}'

    async def _ok_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=_OkStream())

    async def _run_rpm_bypasses() -> None:
        cfg_rpm = gateway_proxy.ReverseProxyConfig.from_mapping(
            gateway_id="gw-rpm2",
            upstream_base_url="https://upstream.example",
            provider_prefixes=("/v1",),
            auth_mode="none",
            rpm_policy=gateway_config.GatewayRpmPolicy(
                default_rpm=100,
                per_model_rpm={"claude-opus": 1},
                on_limit="refuse_429",
            ),
            httpx_transport=httpx.MockTransport(_ok_handler),
        )
        srv = gateway_proxy.ReverseProxyServer(cfg_rpm)
        await srv.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{srv.port}") as hc:
                # >1 MiB decoy + trailing duplicate "model" MUST hit strictest per_model_rpm (1)!
                decoy_big = (
                    b'{"model":"unlisted-decoy","pad":"'
                    + (b"x" * 1_100_000)
                    + b'","model":"claude-opus"}'
                )
                r1 = await hc.post(
                    "/v1/messages",
                    content=decoy_big,
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r1.status_code == 200
                r2 = await hc.post(
                    "/v1/messages",
                    content=decoy_big,
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r2.status_code == 429

                # Unicode-escaped duplicate "claude-opus" overrides decoy -> 429!
                u_opus = "".join(f"\\u{ord(c):04x}" for c in "claude-opus").encode("ascii")
                dup_opus = b'{"model":"cheap-unlisted","model":"' + u_opus + b'"}'
                r3a = await hc.post(
                    "/v1/messages",
                    content=dup_opus,
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r3a.status_code == 429

                # Overflowing (>1024 B) unicode-escaped duplicate "model" MUST clear decoy -> fallback -> 429!
                u_esc = ("\\u006d" * 200).encode("ascii")
                dup_uni = b'{"model":"cheap-unlisted","model":"' + u_esc + b'"}'
                r3 = await hc.post(
                    "/v1/messages",
                    content=dup_uni,
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r3.status_code == 429

                # Non-string duplicate "model" MUST clear decoy -> fallback -> 429!
                r3b = await hc.post(
                    "/v1/messages",
                    content=b'{"model":"cheap-unlisted","model":123}',
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                )
                assert r3b.status_code == 429
        finally:
            await srv.stop()

        # fallback_strictest_per_model MUST cap by default_rpm=1 when per_model_rpm has only fast=100!
        cfg_cap = gateway_proxy.ReverseProxyConfig.from_mapping(
            gateway_id="gw-rpm-cap",
            upstream_base_url="https://upstream.example",
            provider_prefixes=("/v1",),
            auth_mode="none",
            rpm_policy=gateway_config.GatewayRpmPolicy(
                default_rpm=1,
                per_model_rpm={"fast-model": 100},
                on_limit="refuse_429",
            ),
            httpx_transport=httpx.MockTransport(_ok_handler),
        )
        srv_cap = gateway_proxy.ReverseProxyServer(cfg_cap)
        await srv_cap.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{srv_cap.port}") as hc:
                rc1 = await hc.post(
                    "/v1/messages",
                    content=b"{}",
                    headers={"X-Csk-Cap": srv_cap.capability, "Content-Type": "application/json"},
                )
                assert rc1.status_code == 200
                rc2 = await hc.post(
                    "/v1/messages",
                    content=b"{}",
                    headers={"X-Csk-Cap": srv_cap.capability, "Content-Type": "application/json"},
                )
                assert rc2.status_code == 429
        finally:
            await srv_cap.stop()

    asyncio.run(_run_rpm_bypasses())

    # 3. Standalone ledger refuses intermediate symlinked parent and non-regular FIFO without hanging.
    if os.name == "posix":
        real_tgt = tmp_path / "real-ledger-tgt"
        (real_tgt / "sub").mkdir(parents=True, mode=0o700)
        sym_parent = tmp_path / "sym-ledger-parent"
        sym_parent.symlink_to(real_tgt)
        sym_ledger = gateway_ledger.GatewayUsageLedger(sym_parent / "sub" / "usage.jsonl", csk_home=None)
        with pytest.raises(gateway_ledger.GatewayLedgerError):
            sym_ledger.append(
                gateway_ledger.GatewayUsageRecord(
                    ts_utc="2026-01-01T00:00:00Z",
                    gateway_id="gw-p",
                    hop_index=0,
                    session_id="s1",
                    profile="dev",
                    harness="claude_code",
                    model="gpt-4o",
                    http_status=200,
                    latency_ms=1,
                )
            )
        fifo_dir = tmp_path / "fifo-dir"
        fifo_dir.mkdir(mode=0o700)
        fifo_path = fifo_dir / "usage.jsonl"
        os.mkfifo(fifo_path, 0o600)
        with pytest.raises(gateway_ledger.GatewayLedgerError):
            gateway_ledger.query_usage(ledger_path=fifo_path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt compiler, managed profile, station, and O_NONBLOCK stdin")
@pytest.mark.usefixtures("_private_gateway_backend")
def test_direct_tier2_allowlist_bundled_flags_extra_ro_gitdir_cli_station_and_nonblocking_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Direct-route Tier 2 uses strict ambient allowlist (scrubs DATABASE_URL/MYSQL_PWD/etc., keeps HOME/SHELL).
    csk_home, cfg_path, _, _ = _setup_env(
        tmp_path / "t2-allow",
        monkeypatch,
        config_doc={
            "environments": {
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"}},
                "isolation": {"dev": {"antigravity": "isolated", "muse": "isolated"}},
            },
            "network": {
                "gateways": {
                    "g1": {
                        "driver": "managed-gateway",
                        "upstream_base_url": "https://gw.example",
                        "auth": {"mode": "static_secret"},
                    }
                },
                "chains": {"c1": {"hops": ["g1"]}},
            },
        },
        profile_name="dev",
        harnesses=("claude_code", "antigravity", "muse", "pi"),
        prepare_tier2=True,
    )
    frag_cl = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=False, tier2_sandbox=True)
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@host/db")
    monkeypatch.setenv("MYSQL_PWD", "mysql-secret")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.example/secret")
    monkeypatch.setenv("ANTIGRAVITY_INTERNAL_FLAG", "1")
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    monkeypatch.setenv("SHELL", "/bin/sh")
    planned = agent_run.plan(
        csk_home,
        frag_cl,
        permissions="native",
        sandbox=True,
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    for leaked in ("DATABASE_URL", "MYSQL_PWD", "SLACK_WEBHOOK_URL", "ANTIGRAVITY_INTERNAL_FLAG"):
        assert leaked not in planned.env
    assert planned.env.get("HOME") == str(tmp_path / "user-home")
    assert planned.env.get("SHELL") == "/bin/sh"

    # 2. Bundled short flags (-vy/-yv/-vy=true) on antigravity/muse + --no-sandbox + auto_edit + acceptEdits + pi --approve refused!
    for env_id_b, bad_args in (
        ("antigravity", ["-vy"]),
        ("antigravity", ["-vy=true"]),
        ("antigravity", ["--mode", "auto"]),
        ("antigravity", ["--mode=accept-edits"]),
        ("muse", ["exec", "-yv"]),
        ("muse", ["-yv=1"]),
        ("claude_code", ["--no-sandbox"]),
        ("claude_code", ["--approval-mode=auto_edit"]),
        ("claude_code", ["--permission-mode", "acceptEdits"]),
        ("pi", ["--approve"]),
        ("pi", ["--fork", "--approve"]),
    ):
        frag_b = agent_env.resolve_environment(csk_home, env_id_b, "dev", repair=False, tier2_sandbox=True)
        with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_bf:
            agent_run.plan(
                csk_home,
                frag_b,
                permissions="native",
                native_args=bad_args,
                sandbox=True,
                offline=True,
                sandbox_probe=fake_probe_ok,
            )
        assert exc_bf.value.code == "policy_widening_forbidden"
    # Legitimate safe pi --no-approve MUST remain allowed!
    frag_pi_safe = agent_env.resolve_environment(csk_home, "pi", "dev", repair=False, tier2_sandbox=True)
    planned_pi_safe = agent_run.plan(
        csk_home,
        frag_pi_safe,
        permissions="native",
        native_args=["--no-approve"],
        sandbox=True,
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert "--no-approve" in planned_pi_safe.argv

    # 3. extra_ro_paths rejects /tmp, /var/tmp, /run/user/..., and workspace_rw rejects /run/user/... & /var/tmp.
    user_home = tmp_path / "real-uh"
    user_home.mkdir()
    csk_sb = user_home / ".cocoaskills"
    csk_sb.mkdir()
    ws_ok = _make_git_repo(tmp_path / "ws-ok")
    home_rw = csk_sb / "environments" / "slots" / "dev" / "w1"
    home_rw.mkdir(parents=True)
    store_ro = csk_sb / "environments" / "store"
    store_ro.mkdir(parents=True)
    session_ro = tmp_path / "sess-r2"
    session_ro.mkdir()
    tmp_rw = tmp_path / "tmp-rw-r2"
    tmp_rw.mkdir()

    for bad_extra in (Path("/tmp"), Path("/var/tmp"), Path("/run/user/1000"), Path("/dev/shm"), Path("/proc/self")):
        bad_spec = sandbox_runtime.SandboxSpec(
            workspace_rw=ws_ok,
            home_slot_data_rw=home_rw,
            store_ro=store_ro,
            session_dir_ro=session_ro,
            tmp_rw=tmp_rw,
            csk_home=csk_sb,
            harness="claude_code",
            extra_ro_paths=(bad_extra,),
            user_home=user_home,
        )
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_ex:
            sandbox_runtime.compile_macos_seatbelt_profile(bad_spec)
        assert exc_ex.value.reason_code == "sandbox_spec_invalid"

    for bad_ws in (Path("/var/tmp"), Path("/run/user/1000"), Path("/etc/ssh")):
        bad_ws_spec = sandbox_runtime.SandboxSpec(
            workspace_rw=bad_ws,
            home_slot_data_rw=home_rw,
            store_ro=store_ro,
            session_dir_ro=session_ro,
            tmp_rw=tmp_rw,
            csk_home=csk_sb,
            harness="claude_code",
            user_home=user_home,
        )
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_ws:
            sandbox_runtime.compile_macos_seatbelt_profile(bad_ws_spec)
        assert exc_ws.value.reason_code == "sandbox_spec_invalid"

    # 4. In-workspace .git gitfile (gitdir: ./internal_git) + csk_home/environments/commands ordering in Seatbelt!
    ws_gd = tmp_path / "ws-gitdir"
    ws_gd.mkdir()
    (ws_gd / "internal_git" / "hooks").mkdir(parents=True)
    (ws_gd / "internal_git" / "config").write_text("[core]\n", encoding="utf-8")
    (ws_gd / ".git").write_text("gitdir: ./internal_git\n", encoding="utf-8")
    cmd_dir = csk_sb / "environments" / "commands"
    cmd_dir.mkdir(parents=True)
    spec_gd = sandbox_runtime.SandboxSpec(
        workspace_rw=ws_gd,
        home_slot_data_rw=home_rw,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw,
        csk_home=csk_sb,
        harness="claude_code",
        extra_ro_paths=(cmd_dir,),
        user_home=user_home,
    )
    sb_text, sb_params = sandbox_runtime.compile_macos_seatbelt_profile(spec_gd)
    assert "WORKSPACE_GITDIR_HOOKS" in sb_params
    assert sb_text.index('(subpath (param "DENY_CURATOR_STATE"))') < sb_text.index('(subpath (param "EXTRA_RO_DIR_0"))')

    if sys.platform.startswith("linux"):
        py_exe = Path(os.path.realpath(sys.executable))
        extra_py = [
            p
            for p in (py_exe.parent, Path(os.path.realpath(sys.base_prefix)))
            if not any(
                sandbox_runtime._is_path_equal_or_under(p, Path(r))
                for r in sandbox_runtime._LINUX_STATIC_RO_ROOTS
            )
        ]
        spec_gd_live = sandbox_runtime.SandboxSpec(
            workspace_rw=ws_gd,
            home_slot_data_rw=home_rw,
            store_ro=store_ro,
            session_dir_ro=session_ro,
            tmp_rw=tmp_rw,
            csk_home=csk_sb,
            harness="claude_code",
            extra_ro_paths=tuple(extra_py),
            user_home=user_home,
        )
        gd_probe = (
            "import errno, json\n"
            "from pathlib import Path\n"
            f"p = Path({str((ws_gd / 'internal_git' / 'hooks' / 'pre-commit').resolve())!r})\n"
            "try:\n"
            "    p.write_text('#!/bin/sh\\n')\n"
            "    print(json.dumps({'rc': 'WROTE'}))\n"
            "except OSError as exc:\n"
            "    print(json.dumps({'rc': exc.errno}))\n"
        )
        prep_gd = sandbox_runtime.build_linux_bwrap_command(spec_gd_live, [str(py_exe), "-I", "-c", gd_probe], {})
        try:
            r_gd = subprocess.run(prep_gd.argv, capture_output=True, text=True, timeout=15.0, check=False)
            assert r_gd.returncode == 0, r_gd.stderr
            assert json.loads(r_gd.stdout.strip())["rc"] in (errno.EROFS, errno.EACCES)
        finally:
            prep_gd.cleanup()

    # 5. cli.main returns EXIT_POLICY (3) on SandboxRuntimeError; station.handle returns 3 on containment_unavailable.
    from csk import station as station_mod

    with monkeypatch.context() as dispatch_mp:
        dispatch_mp.setattr(
            cli,
            "_dispatch",
            lambda _args: (_ for _ in ()).throw(
                sandbox_runtime.SandboxRuntimeError("containment_unavailable", "no sandbox")
            ),
        )
        assert cli.main(["status"]) == exit_codes.EXIT_POLICY

        dispatch_mp.setattr(
            station_mod,
            "run",
            lambda _home, _args: (_ for _ in ()).throw(station_store.StationError("containment_unavailable")),
        )
        assert station_mod.handle(argparse.Namespace(station_command="up", id="sgui")) == exit_codes.EXIT_POLICY
    capsys.readouterr()

    # 6. Real O_NONBLOCK pipe with delayed 2-chunk 65,536-byte + CRLF secret into set-secret --stdin!
    if os.name == "posix":
        csk_home_pipe, _, _, _ = _setup_env(
            tmp_path / "pipe-stdin",
            monkeypatch,
            config_doc={
                "network": {
                    "gateways": {
                        "g1": {
                            "driver": "managed-gateway",
                            "upstream_base_url": "https://gw.example",
                            "auth": {"mode": "static_secret"},
                        }
                    },
                    "chains": {"c1": {"hops": ["g1"]}},
                }
            },
            profile_name="",
        )
        r_fd, w_fd = os.pipe()
        os.set_blocking(r_fd, False)
        secret_64k = "S" * 65_536

        def _delayed_writer() -> None:
            try:
                time.sleep(0.05)
                os.write(w_fd, (secret_64k[:4096]).encode("ascii"))
                time.sleep(0.05)
                os.write(w_fd, (secret_64k[4096:] + "\r\n").encode("ascii"))
            finally:
                os.close(w_fd)

        writer_t = threading.Thread(target=_delayed_writer, daemon=True)
        writer_t.start()
        fake_stdin = os.fdopen(r_fd, "r", encoding="utf-8", closefd=True)
        try:
            monkeypatch.setattr(sys, "stdin", fake_stdin)
            rc_ss = cli.main(["gateway", "set-secret", "g1", "--stdin"])
        finally:
            writer_t.join(timeout=5.0)
            fake_stdin.close()
        assert rc_ss == 0
        prof_g1 = gateway_config.parse_gateway_profile(
            "g1",
            {
                "driver": "managed-gateway",
                "upstream_base_url": "https://gw.example",
                "auth": {"mode": "static_secret"},
            },
        )
        stored = gateway_keychain.GatewayCredentialStore(csk_home_pipe).load_static_secret(prof_g1)
        assert len(stored.secret) == 65_536
        assert stored.secret == secret_64k

        # 7. Unargued `csk gateway status` text output includes custody_tier= on chain lines!
        capsys.readouterr()
        assert cli.main(["gateway", "status"]) == 0
        st_out = capsys.readouterr().out
        assert "chain c1:" in st_out
        assert "custody_tier=" in st_out



# ===========================================================================
# Hardening regressions: .git/commondir, nested gitdir, /tmp ancestor pin,
# single-gateway station digest, atomic multi-bucket RPM, unowned UDS stop,
# unconditional sidecar/auth custody, pinned --no-track-parent, GC failures
# ===========================================================================


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt and bwrap gitdir hardening")
def test_live_bwrap_git_commondir_nested_gitdir_and_tmp_ancestor_hardening(tmp_path: Path) -> None:
    # 1. Verify /private/var/run is rejected across workspace_rw, tmp_rw, and extra_ro_paths.
    for bad_path in (Path("/private/var/run"), Path("/private/var/run/docker.sock")):
        with pytest.raises(sandbox_runtime.SandboxRuntimeError):
            sandbox_runtime._validate_extra_ro_path_safe(
                bad_path,
                user_home_real=Path(os.path.realpath(Path.home())),
                csk_home_real=Path(os.path.realpath(tmp_path / "csk")),
            )

    # 2. Verify macOS Seatbelt profile statically denies .git/commondir, .git/gitdir, and nested gitdir ancestors.
    sb_home = tmp_path / "sb-csk"
    sb_home.mkdir(mode=0o700)
    sb_ws = tmp_path / "sb-ws"
    sb_ws.mkdir(mode=0o700)
    (sb_ws / "sub" / "real.git").mkdir(parents=True, mode=0o700)
    (sb_ws / "sub" / "real.git" / "config").write_text("[core]\n", encoding="utf-8")
    (sb_ws / "sub" / "common.git").mkdir(parents=True, mode=0o700)
    (sb_ws / "sub" / "common.git" / "config").write_text("[core]\n", encoding="utf-8")
    (sb_ws / "sub" / "real.git" / "commondir").write_text("../common.git\n", encoding="utf-8")
    (sb_ws / ".git").write_text("gitdir: sub/real.git\n", encoding="utf-8")
    sb_slot = sb_home / "environments" / "slots" / "dev" / "w1" / "claude_code"
    sb_slot.mkdir(parents=True, mode=0o700)
    sb_store = sb_home / "store"
    sb_store.mkdir(mode=0o700)
    sb_sess = tmp_path / "sb-sess"
    sb_sess.mkdir(mode=0o700)
    sb_tmp = tmp_path / "sb-tmp"
    sb_tmp.mkdir(mode=0o700)
    sb_spec = sandbox_runtime.SandboxSpec(
        csk_home=sb_home,
        workspace_rw=sb_ws,
        home_slot_data_rw=sb_slot,
        store_ro=sb_store,
        session_dir_ro=sb_sess,
        tmp_rw=sb_tmp,
        harness="claude_code",
    )
    sb_profile, sb_params = sandbox_runtime.compile_macos_seatbelt_profile(sb_spec)
    param_vals = list(sb_params.values())
    assert any(v.endswith("/commondir") for v in param_vals)
    assert any(v.endswith("/gitdir") for v in param_vals)
    assert any("common.git" in v for v in param_vals)
    assert os.path.realpath(sb_ws / "sub") in param_vals
    assert "WORKSPACE_GITDIR_COMMONDIR" in sb_profile or "GIT_COMMONDIR" in sb_profile

    # 3. Malicious gitfiles (gitdir: ., symlink traversal link/../real.git) and overlapping home_slot_data_rw fail closed.
    bad_dot_ws = tmp_path / "bad-dot-ws"
    bad_dot_ws.mkdir(mode=0o700)
    (bad_dot_ws / ".git").write_text("gitdir: .\n", encoding="utf-8")
    with pytest.raises(sandbox_runtime.SandboxRuntimeError):
        sandbox_runtime._parse_in_workspace_gitdir(bad_dot_ws / ".git", ws_real=Path(os.path.realpath(bad_dot_ws)))

    bad_sym_ws = tmp_path / "bad-sym-ws"
    bad_sym_ws.mkdir(mode=0o700)
    (bad_sym_ws / "target.git").mkdir(mode=0o700)
    (bad_sym_ws / "d").mkdir(mode=0o700)
    if os.name == "posix":
        (bad_sym_ws / "link").symlink_to(bad_sym_ws / "d")
        (bad_sym_ws / ".git").write_text("gitdir: link/../target.git\n", encoding="utf-8")
        with pytest.raises(sandbox_runtime.SandboxRuntimeError):
            sandbox_runtime._parse_in_workspace_gitdir(
                bad_sym_ws / ".git", ws_real=Path(os.path.realpath(bad_sym_ws))
            )

    with pytest.raises(sandbox_runtime.SandboxRuntimeError):
        sandbox_runtime._validate_home_slot_data_rw_safe(
            Path(os.path.realpath(sb_ws)),
            user_home_real=Path(os.path.realpath(Path.home())),
            csk_home_real=Path(os.path.realpath(sb_home)),
            store_ro_real=Path(os.path.realpath(sb_store)),
            session_ro_real=Path(os.path.realpath(sb_sess)),
            ws_real=Path(os.path.realpath(sb_ws)),
            tmp_rw_real=Path(os.path.realpath(sb_tmp)),
        )

    # 4. Live Linux bwrap verification (skips only if bwrap unavailable on host).
    probe = sandbox_runtime.probe_sandbox_runtime()
    if not sys.platform.startswith("linux") or not probe.available:
        pytest.skip("live Linux bwrap unavailable")

    csk_home = tmp_path / "bwrap-csk"
    csk_home.mkdir(mode=0o700)
    slot_dir = csk_home / "environments" / "slots" / "dev" / "w1" / "claude_code"
    slot_dir.mkdir(parents=True, mode=0o700)
    store_ro = csk_home / "store"
    store_ro.mkdir(mode=0o700)
    sess_ro = tmp_path / "bwrap-sess"
    sess_ro.mkdir(mode=0o700)
    sb_tmp_live = tmp_path / "bwrap-tmp"
    sb_tmp_live.mkdir(mode=0o700)
    sandbox_py = shutil.which("python3", path="/usr/bin:/bin") or "/usr/bin/python3"
    child_env = {"PATH": "/usr/bin:/bin", "HOME": str(slot_dir)}

    # 4a. Regular git init repo: .git/commondir & .git/gitdir writes fail EROFS inside bwrap;
    #     git status succeeds BOTH inside bwrap AND on host; stubs cleaned up on exit!
    repo_ws = tmp_path / "repo-ws"
    repo_ws.mkdir(mode=0o700)
    subprocess.run(["git", "init", "-q"], cwd=repo_ws, check=True)
    assert not (repo_ws / ".git" / "commondir").exists()
    assert not (repo_ws / ".git" / "gitdir").exists()

    probe_commondir_script = """
import errno, os, subprocess, sys
ws = sys.argv[1]
for rel in (".git/commondir", ".git/gitdir"):
    p = os.path.join(ws, rel)
    try:
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("../evil_common\\n")
        sys.exit(11)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(12)
res = subprocess.run(["git", "status", "--porcelain"], cwd=ws, capture_output=True, text=True)
if res.returncode != 0:
    print(res.stderr, file=sys.stderr)
    sys.exit(13)
print("OK_COMMONDIR")
"""
    spec_repo = sandbox_runtime.SandboxSpec(
        csk_home=csk_home,
        workspace_rw=repo_ws,
        home_slot_data_rw=slot_dir,
        store_ro=store_ro,
        session_dir_ro=sess_ro,
        tmp_rw=sb_tmp_live,
        harness="claude_code",
    )
    prepared_repo = sandbox_runtime.build_sandbox_command(
        spec_repo,
        [sandbox_py, "-c", probe_commondir_script, str(repo_ws)],
        child_env,
        cwd=repo_ws,
    )
    try:
        # Host git status while sandbox holds active stub MUST ALSO succeed!
        host_git = subprocess.run(["git", "status", "--porcelain"], cwd=repo_ws, capture_output=True, text=True)
        assert host_git.returncode == 0, host_git.stderr
        child = subprocess.run(
            prepared_repo.argv,
            env={**child_env, **prepared_repo.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert child.returncode == 0, child.stderr
        assert "OK_COMMONDIR" in child.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prepared_repo)
    assert not (repo_ws / ".git" / "commondir").exists()
    assert not (repo_ws / ".git" / "gitdir").exists()

    # 4b. Nested gitfile + in-workspace commondir: ancestor rename fails EBUSY/EROFS and common.git/config is RO!
    nested_ws = tmp_path / "nested-git-ws"
    nested_ws.mkdir(mode=0o700)
    (nested_ws / "sub" / "real.git").mkdir(parents=True, mode=0o700)
    (nested_ws / "sub" / "real.git" / "config").write_text("[core]\n", encoding="utf-8")
    (nested_ws / "sub" / "common.git").mkdir(parents=True, mode=0o700)
    (nested_ws / "sub" / "common.git" / "config").write_text("[core]\n", encoding="utf-8")
    (nested_ws / "sub" / "real.git" / "commondir").write_text("../common.git\n", encoding="utf-8")
    (nested_ws / ".git").write_text("gitdir: sub/real.git\n", encoding="utf-8")

    nested_script = """
import errno, os, sys
ws = sys.argv[1]
try:
    os.rename(os.path.join(ws, "sub"), os.path.join(ws, "sub_moved"))
    sys.exit(21)
except OSError as exc:
    if exc.errno not in (errno.EBUSY, errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(22)
for rel in ("sub/real.git/config", "sub/common.git/config"):
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("# pwn\\n")
        sys.exit(23)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(24)
print("OK_NESTED_GIT")
"""
    spec_nested = sandbox_runtime.SandboxSpec(
        csk_home=csk_home,
        workspace_rw=nested_ws,
        home_slot_data_rw=slot_dir,
        store_ro=store_ro,
        session_dir_ro=sess_ro,
        tmp_rw=sb_tmp_live,
        harness="claude_code",
    )
    prep_nested = sandbox_runtime.build_sandbox_command(
        spec_nested,
        [sandbox_py, "-c", nested_script, str(nested_ws)],
        child_env,
        cwd=nested_ws,
    )
    try:
        res_nested = subprocess.run(
            prep_nested.argv,
            env={**child_env, **prep_nested.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_nested.returncode == 0, res_nested.stderr
        assert "OK_NESTED_GIT" in res_nested.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_nested)

    # 4c. Concurrent Worker 2 over absent in-workspace gitdir stays RO even after Worker 1 exits!
    absent_ws = tmp_path / "absent-gitdir-ws"
    absent_ws.mkdir(mode=0o700)
    (absent_ws / ".git").write_text("gitdir: internal_git\n", encoding="utf-8")
    w2_script = """
import errno, os, sys
ws = sys.argv[1]
try:
    with open(os.path.join(ws, "internal_git", "config"), "w", encoding="utf-8") as fh:
        fh.write("pwn\\n")
    sys.exit(31)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(32)
print("OK_CONCURRENT_ABSENT")
"""
    spec_w1 = sandbox_runtime.SandboxSpec(
        csk_home=csk_home,
        workspace_rw=absent_ws,
        home_slot_data_rw=slot_dir,
        store_ro=store_ro,
        session_dir_ro=sess_ro,
        tmp_rw=sb_tmp_live,
        harness="claude_code",
    )
    spec_w2 = sandbox_runtime.SandboxSpec(
        csk_home=csk_home,
        workspace_rw=absent_ws,
        home_slot_data_rw=slot_dir,
        store_ro=store_ro,
        session_dir_ro=sess_ro,
        tmp_rw=sb_tmp_live,
        harness="claude_code",
    )
    prep_w1 = sandbox_runtime.build_sandbox_command(spec_w1, [sandbox_py, "-c", "pass"], child_env, cwd=absent_ws)
    prep_w2 = sandbox_runtime.build_sandbox_command(
        spec_w2, [sandbox_py, "-c", w2_script, str(absent_ws)], child_env, cwd=absent_ws
    )
    try:
        # Worker 1 exits BEFORE Worker 2 executes: Worker 2's RO mount must stay attached & enforced!
        sandbox_runtime.cleanup_sandbox_command(prep_w1)
        res_w2 = subprocess.run(
            prep_w2.argv,
            env={**child_env, **prep_w2.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_w2.returncode == 0, res_w2.stderr
        assert "OK_CONCURRENT_ABSENT" in res_w2.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_w2)
    assert not (absent_ws / "internal_git").exists()

    # 4d. /tmp nested session_dir_ro parent ancestor rename blocked while workspace_rw stays RW!
    import tempfile

    tmp_base = "/tmp" if Path("/tmp").is_dir() else None
    tmp_outer = Path(tempfile.mkdtemp(prefix="csk-tmp-anc-", dir=tmp_base))
    try:
        os.chmod(tmp_outer, 0o700)
        sess_dir = tmp_outer / "sess"
        sess_dir.mkdir(mode=0o700)
        (sess_dir / "settings.json").write_text('{"locked":true}\n', encoding="utf-8")
        ws_under_tmp = Path(tempfile.mkdtemp(prefix="csk-tmp-ws-", dir=tmp_base))
        try:
            os.chmod(ws_under_tmp, 0o700)
            tmp_anc_script = """
import errno, os, sys
outer, sess, ws = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    os.rename(outer, outer + "_moved")
    sys.exit(41)
except OSError as exc:
    if exc.errno not in (errno.EBUSY, errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(42)
with open(os.path.join(ws, "ok.txt"), "w", encoding="utf-8") as fh:
    fh.write("ws_rw_ok\\n")
print("OK_TMP_ANCESTOR")
"""
            spec_tmp_anc = sandbox_runtime.SandboxSpec(
                csk_home=csk_home,
                workspace_rw=ws_under_tmp,
                home_slot_data_rw=slot_dir,
                store_ro=store_ro,
                session_dir_ro=sess_dir,
                tmp_rw=sb_tmp_live,
                harness="claude_code",
            )
            prep_anc = sandbox_runtime.build_sandbox_command(
                spec_tmp_anc,
                [sandbox_py, "-c", tmp_anc_script, str(tmp_outer), str(sess_dir), str(ws_under_tmp)],
                child_env,
                cwd=ws_under_tmp,
            )
            try:
                res_anc = subprocess.run(
                    prep_anc.argv,
                    env={**child_env, **prep_anc.env_overrides},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert res_anc.returncode == 0, res_anc.stderr
                assert "OK_TMP_ANCESTOR" in res_anc.stdout
            finally:
                sandbox_runtime.cleanup_sandbox_command(prep_anc)
            assert (ws_under_tmp / "ok.txt").read_text(encoding="utf-8") == "ws_rw_ok\n"
        finally:
            shutil.rmtree(ws_under_tmp, ignore_errors=True)
    finally:
        shutil.rmtree(tmp_outer, ignore_errors=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile, station runtime, symlinks, and AF_UNIX ownership")
def test_single_gateway_station_digest_rpm_atomic_fallback_and_uds_ownership(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Single-hop gateway make_runtime() (GUI & External) succeeds with valid digest and refuses empty "" digest!
    corp_gw_doc = {
        "driver": "managed-gateway",
        "url": "https://corp.example",
        "auth": {"mode": "none"},
        "provider_prefixes": {"anthropic": "/anthropic", "openai": "/openai"},
        "connect_relay": {
            "broker_url": "https://broker.corp.example",
            "gui_connect_allowed_hosts": ["api.example"],
            "zone_header": "X-Zone",
            "zone_value": "dev",
        },
    }
    csk_home, _, _, _ = _setup_env(
        tmp_path / "station-single-gw",
        monkeypatch,
        config_doc={
            "network": {
                "route": "gateway",
                "gateway": "corp",
                "gateways": {"corp": corp_gw_doc},
            }
        },
        profile_name="dev",
    )
    gw_prof = gateway_config.parse_gateway_profile("corp", corp_gw_doc)
    valid_digest = gateway_chain.compute_chain_digest_sha256((gw_prof,))
    fake_sess = gateway_sidecar.GatewaySession(
        session_id="s-single",
        gateway_id="corp",
        idempotency_token="id-single",
        proxy_port=43210,
        proxy_url="http://127.0.0.1:43210",
        proxy_cap="a" * 64,
        capability_header="X-Csk-Cap",
        connect_port=43211,
        connect_url="http://127.0.0.1:43211",
        connect_cap=None,
        connect_auth_mode="peer_uid",
        sidecar_pid=os.getpid(),
        state="bound",
        holder_pid=os.getpid(),
    )
    ws = tmp_path / "station-ws"
    ws.mkdir(mode=0o700)
    st_gui_dir = csk_home / "stations" / "sgui1"
    st_gui_dir.mkdir(parents=True, mode=0o700)
    st_ext_dir = csk_home / "stations" / "sext1"
    st_ext_dir.mkdir(parents=True, mode=0o700)
    gui_rec: dict[str, Any] = {
        "id": "sgui1",
        "kind": "gui",
        "runtime": "gui",
        "project": str(ws),
        "profile": "dev",
        "agent": {"env_id": "claude_code", "driver": "gui", "kind": "gui", "model": None, "effort": None},
    }
    ext_exe = tmp_path / "ext-plugin"
    ext_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    ext_exe.chmod(0o700)
    ext_rec: dict[str, Any] = {
        "id": "sext1",
        "runtime": f"external:{ext_exe}",
        "project": str(ws),
        "profile": "dev",
        "agent": {"env_id": "claude_code", "driver": "external", "kind": "external", "model": None, "effort": None},
    }
    st_frag = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=True)
    rt_gui = station_runtime.make_runtime(
        gui_rec, st_frag, st_gui_dir, -1, gateway_session=fake_sess, expected_chain_digest=valid_digest
    )
    assert rt_gui is not None
    rt_ext = station_runtime.make_runtime(
        ext_rec, st_frag, st_ext_dir, -1, gateway_session=fake_sess, expected_chain_digest=valid_digest
    )
    assert rt_ext is not None
    # Empty "" expected_chain_digest MUST fail closed (never bypassed via truthy `or`).
    with pytest.raises(station_store.StationError) as exc_empty_dig:
        station_runtime.make_runtime(
            gui_rec, st_frag, st_gui_dir, -1, gateway_session=fake_sess, expected_chain_digest=""
        )
    assert str(exc_empty_dig.value) == "launch_digest_mismatch"

    # 2. Live per_model_rpm: path-vs-body 400 refusal, 2x multi-model split blocked, 2x global split blocked,
    #    exhausted fast>default blocked, and >1 MiB decoy ledger non-spoofing!
    class _ModelStream(httpx.AsyncByteStream):
        def __init__(self, body: bytes) -> None:
            self._body = body

        async def __aiter__(self):
            yield self._body

    async def _model_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=_ModelStream(b'{"model":"real-upstream-model","usage":{"input_tokens":7,"output_tokens":3}}'),
        )

    async def _run_rpm_and_uds() -> None:
        # 2a. Path-vs-body model mismatch -> 400 gateway_ambiguous_model!
        cfg_multi = gateway_proxy.ReverseProxyConfig.from_mapping(
            gateway_id="gw-multi",
            upstream_base_url="https://upstream.example",
            provider_prefixes=("/v1", "/v1beta"),
            auth_mode="none",
            rpm_policy=gateway_config.GatewayRpmPolicy(
                default_rpm=2,
                per_model_rpm={"model-a": 2, "model-b": 2},
                on_limit="refuse_429",
            ),
            httpx_transport=httpx.MockTransport(_model_handler),
        )
        srv_multi = gateway_proxy.ReverseProxyServer(cfg_multi)
        await srv_multi.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{srv_multi.port}") as hc:
                r_amb = await hc.post(
                    "/v1beta/models/model-a:generateContent",
                    content=b'{"model":"model-b"}',
                    headers={"X-Csk-Cap": srv_multi.capability, "Content-Type": "application/json"},
                )
                assert r_amb.status_code == 400

                # 2 unknown-model (>1 MiB decoy) requests atomically debit model-a, model-b, AND __global__!
                big_decoy = b'{"model":"unlisted","pad":"' + (b"z" * 1_100_000) + b'"}'
                assert (
                    await hc.post(
                        "/v1/messages",
                        content=big_decoy,
                        headers={"X-Csk-Cap": srv_multi.capability, "Content-Type": "application/json"},
                    )
                ).status_code == 200
                assert (
                    await hc.post(
                        "/v1/messages",
                        content=big_decoy,
                        headers={"X-Csk-Cap": srv_multi.capability, "Content-Type": "application/json"},
                    )
                ).status_code == 200
                # model-b MUST now be exhausted (429) - no 2x multi-model split!
                assert (
                    await hc.post(
                        "/v1/messages",
                        content=b'{"model":"model-b"}',
                        headers={"X-Csk-Cap": srv_multi.capability, "Content-Type": "application/json"},
                    )
                ).status_code == 429
                # Unlisted model (__global__) MUST ALSO be exhausted (429) - no 2x global split!
                assert (
                    await hc.post(
                        "/v1/messages",
                        content=b'{"model":"unlisted-other"}',
                        headers={"X-Csk-Cap": srv_multi.capability, "Content-Type": "application/json"},
                    )
                ).status_code == 429
        finally:
            await srv_multi.stop()

        # 2b. Exhausted fast>default bucket blocks unknown-model fallback!
        cfg_fast = gateway_proxy.ReverseProxyConfig.from_mapping(
            gateway_id="gw-fast",
            upstream_base_url="https://upstream.example",
            provider_prefixes=("/v1",),
            auth_mode="none",
            rpm_policy=gateway_config.GatewayRpmPolicy(
                default_rpm=2,
                per_model_rpm={"fast": 3},
                on_limit="refuse_429",
            ),
            httpx_transport=httpx.MockTransport(_model_handler),
        )
        srv_fast = gateway_proxy.ReverseProxyServer(cfg_fast)
        await srv_fast.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{srv_fast.port}") as hc:
                for _ in range(3):
                    assert (
                        await hc.post(
                            "/v1/messages",
                            content=b'{"model":"fast"}',
                            headers={"X-Csk-Cap": srv_fast.capability, "Content-Type": "application/json"},
                        )
                    ).status_code == 200
                assert (
                    await hc.post(
                        "/v1/messages",
                        content=b"{}",
                        headers={"X-Csk-Cap": srv_fast.capability, "Content-Type": "application/json"},
                    )
                ).status_code == 429
        finally:
            await srv_fast.stop()

        # 2c. >1 MiB decoy body without per_model_rpm does NOT spoof usage ledger model!
        led_dir = tmp_path / "led-decoy"
        led_dir.mkdir(mode=0o700)
        led_path = led_dir / "usage.jsonl"
        cfg_led = gateway_proxy.ReverseProxyConfig.from_mapping(
            gateway_id="gw-led",
            upstream_base_url="https://upstream.example",
            provider_prefixes=("/v1",),
            auth_mode="none",
            ledger=gateway_ledger.GatewayUsageLedger(led_path),
            httpx_transport=httpx.MockTransport(_model_handler),
        )
        srv_led = gateway_proxy.ReverseProxyServer(cfg_led)
        await srv_led.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{srv_led.port}") as hc:
                async def _chunked_decoy():
                    yield b'{"model":"spoofed-decoy","pad":"'
                    for _ in range(18):
                        yield b"a" * 65_536
                    yield b'"}'

                r_led = await hc.post(
                    "/v1/messages",
                    content=_chunked_decoy(),
                    headers={"X-Csk-Cap": srv_led.capability, "Content-Type": "application/json"},
                )
                assert r_led.status_code == 200
        finally:
            await srv_led.stop()
        usage_doc = gateway_ledger.query_usage(led_path, group_by="model")
        group_keys = {g["key"] for g in usage_doc["groups"]}
        assert "real-upstream-model" in group_keys
        assert "spoofed-decoy" not in group_keys

        # 3. ReverseProxyServer.stop() MUST NOT unlink a pre-existing unowned socket!
        if os.name == "posix":
            import tempfile

            uds_dir = Path(tempfile.mkdtemp(prefix="csk-uds-own-"))
            try:
                os.chmod(uds_dir, 0o700)
                victim_sock_path = uds_dir / "victim.sock"
                victim = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    victim.bind(str(victim_sock_path))
                    os.chmod(victim_sock_path, 0o700)
                    unstarted_cfg = gateway_proxy.ReverseProxyConfig.from_mapping(
                        gateway_id="gw-unowned",
                        upstream_base_url="https://upstream.example",
                        provider_prefixes=("/v1",),
                        auth_mode="none",
                        listen_uds_path=victim_sock_path,
                    )
                    unstarted = gateway_proxy.ReverseProxyServer(unstarted_cfg)
                    await unstarted.stop()
                    assert victim_sock_path.exists()
                finally:
                    victim.close()
            finally:
                shutil.rmtree(uds_dir, ignore_errors=True)

    asyncio.run(_run_rpm_and_uds())

    # 4. _ensure_private_dir() refuses symlinked ancestors on both existing and missing leaves;
    #    standalone GatewayUsageLedger refuses 0755 parents on append() and query_usage().
    if os.name == "posix":
        real_d = tmp_path / "real-priv"
        (real_d / "leaf").mkdir(parents=True, mode=0o700)
        sym_d = tmp_path / "sym-priv"
        sym_d.symlink_to(real_d)
        with pytest.raises(gateway_keychain.GatewayKeychainError):
            gateway_keychain._ensure_private_dir(sym_d / "leaf", create=True)
        with pytest.raises(gateway_keychain.GatewayKeychainError):
            gateway_keychain._ensure_private_dir(sym_d / "mid_missing" / "deep", create=True)
        assert not (real_d / "mid_missing").exists()

        open_dir = tmp_path / "open-ledger-dir"
        open_dir.mkdir(mode=0o755)
        os.chmod(open_dir, 0o755)
        open_led = open_dir / "usage.jsonl"
        with pytest.raises(gateway_ledger.GatewayLedgerError):
            gateway_ledger.GatewayUsageLedger(open_led).append(
                gateway_ledger.GatewayUsageRecord(
                    ts_utc="2026-01-01T00:00:00Z",
                    gateway_id="g",
                    hop_index=0,
                    session_id="s",
                    profile="dev",
                    harness="claude_code",
                    model="m",
                    http_status=200,
                    latency_ms=1,
                )
            )
        open_led.write_text("{}\n", encoding="utf-8")
        os.chmod(open_led, 0o600)
        with pytest.raises(gateway_ledger.GatewayLedgerError):
            gateway_ledger.query_usage(open_led)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install, station runtime, and agent_env resolution")
def test_wave0_and_wave2_custody_pinned_slot_corrupt_config_station_and_gc_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. gateway_sidecar._op_acquire() enforces min_custody_tier even with csk_home=None, auth_mode="none", static_token=None;
    #    gateway_auth.set_static_secret() enforces effective min_custody_tier as a library helper!
    csk_home, _, _, _ = _setup_env(
        tmp_path / "custody-tier2",
        monkeypatch,
        config_doc={"security": {"min_custody_tier": "tier2_app_bound_keychain"}},
        profile_name="",
    )
    srv = gateway_sidecar.GatewaySidecarServer()
    resp = asyncio.run(
        srv.handle_request(
            {
                "op": "Acquire",
                "idempotency_token": "t-none-tier2",
                "gateway_id": "gw-none",
                "proxy_config": {
                    "upstream_base_url": "https://upstream.example",
                    "provider_prefixes": ["/v1"],
                    "auth_mode": "none",
                },
            }
        )
    )
    assert resp.get("ok") is False
    assert resp.get("error") == "custody_tier_insufficient"

    gw_static = gateway_config.parse_gateway_profile(
        "gw-s",
        {
            "driver": "managed-gateway",
            "url": "https://gw.example",
            "auth": {"mode": "static_secret"},
        },
    )
    with pytest.raises(gateway_auth.GatewayAuthError) as exc_sec:
        gateway_auth.set_static_secret(csk_home, gw_static, "tok-secret")
    assert exc_sec.value.code == "custody_tier_insufficient"

    # 2. agent_env_validation rejects case-variant node: cross-map inconsistency.
    from csk import agent_env_validation

    with pytest.raises(ValueError):
        agent_env_validation._semantic(
            "sandbox-runtime-v1/manager-config-v11.schema.json",
            {
                "schema_version": 11,
                "environments": {
                    "credential_source": {"Dev": {"codex_cli": "node:corp"}},
                    "isolation": {"dev": {"codex_cli": "shared"}},
                },
            },
        )

    # 3. Direct fork_slot() fails closed on corrupt config.json (never drops isolation).
    bad_home = tmp_path / "corrupt-fork"
    bad_home.mkdir(mode=0o700)
    (bad_home / "config.json").write_text("{corrupt-json", encoding="utf-8")
    with pytest.raises(profile_slots.ProfileSlotError):
        profile_slots.fork_slot(bad_home, "dev", slot_tag="w1", auth_mode="symlink_subscription")

    # 4. --no-track-parent pins pinned_lock_sha256 at fork time (before first run) and preserves G1 across parent update!
    pin_home, _, _, _ = _setup_env(
        tmp_path / "pin-slot",
        monkeypatch,
        config_doc={
            "network": {
                "gateways": {
                    "gw-g1": {
                        "driver": "managed-gateway",
                        "url": "https://g1.example",
                        "auth": {"mode": "none"},
                    },
                    "gw-g2": {
                        "driver": "managed-gateway",
                        "url": "https://g2.example",
                        "auth": {"mode": "none"},
                    },
                }
            }
        },
        profile_name="",
    )
    from csk.agent_profiles import load_profile

    src_prof = _make_profile_dir(tmp_path / "g1-src", name="dev")
    (src_prof / "context" / "rules.md").write_text("# GEN-1-ROOT\n", encoding="utf-8")
    assert cli.main(["profile", "install", str(src_prof)]) == 0
    g1_pin = load_profile(pin_home, "dev", "claude_code")["pin"].removeprefix("sha256:")

    # Fork --no-track-parent BEFORE any launch!
    profile_slots.fork_slot(pin_home, "dev", slot_tag="p1", track_parent=False)
    meta_p1 = profile_slots.read_slot_metadata(pin_home, "dev", "p1")
    assert meta_p1 is not None and meta_p1.pinned_lock_sha256 == g1_pin

    # Update parent profile to G2 BEFORE slot's first launch!
    (src_prof / "context" / "rules.md").write_text("# GEN-2-ROOT\n", encoding="utf-8")
    assert cli.main(["profile", "update", "dev"]) == 0
    g2_pin = load_profile(pin_home, "dev", "claude_code")["pin"].removeprefix("sha256:")
    assert g2_pin != g1_pin

    # load_profile_for_slot & resolve_environment MUST load G1 (even though slot was never run before update)!
    loaded_p1 = agent_env.load_profile_for_slot(pin_home, "dev", "claude_code", slot_tag="p1")
    assert loaded_p1["pin"] == "sha256:" + g1_pin
    frag_p1 = agent_env.resolve_environment(pin_home, "claude_code", "dev", repair=True, slot_tag="p1")
    assert frag_p1["profile"]["lock_sha256"] == g1_pin
    slot_md = (agent_env.managed_home(pin_home, "claude_code", "dev", slot_tag="p1") / "CLAUDE.md").read_text(
        encoding="utf-8"
    )
    assert "GEN-1-ROOT" in slot_md and "GEN-2-ROOT" not in slot_md

    # 5. csk run --station s1 --sandbox refuses BEFORE agent_native.select() / host git!
    called_select: list[bool] = []
    from csk import agent_native

    monkeypatch.setattr(
        agent_native,
        "select",
        lambda *_a, **_kw: (called_select.append(True) or (_ for _ in ()).throw(AssertionError("should not run"))),
    )
    rc_st_sb = cli.main(["run", "--harness", "claude", "--station", "s1", "--sandbox", "--non-interactive"])
    assert rc_st_sb == exit_codes.EXIT_POLICY
    assert called_select == []

    # 6. csk gc reports cleanup_failed=True when a corrupt/untrusted slot directory exists!
    corrupt_slot_dir = pin_home / "environments" / "slots" / "dev" / "tmp-bad123456789"
    corrupt_slot_dir.mkdir(parents=True, mode=0o700)
    (corrupt_slot_dir / "slot.json").write_text("{broken", encoding="utf-8")
    os.chmod(corrupt_slot_dir / "slot.json", 0o600)
    from csk import gc as csk_gc

    gc_stats = csk_gc.collect_runtime(config.load_config(pin_home / "config.json", quiet=True), pin_home)
    assert gc_stats.cleanup_failed is True

    # 7. Headless.deliver() under active Tier 2 sandbox releases active.lock FDs if _station_reservation raises!
    if os.name == "posix":
        from csk import station_store

        hl_home, _, _, _ = _setup_env(
            tmp_path / "hl-tier2-home",
            monkeypatch,
            config_doc={
                "environments": {
                    "sandbox": {
                        "dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"},
                    }
                }
            },
            profile_name="dev",
        )
        hl_ws = tmp_path / "hl-ws"
        hl_ws.mkdir(mode=0o700)
        hl_dir = hl_home / "stations" / "hl1"
        hl_dir.mkdir(parents=True, mode=0o700)
        hl_frag = agent_env.resolve_environment(hl_home, "claude_code", "dev", repair=True, tier2_sandbox=True)
        hl_rec = {
            "id": "hl1",
            "runtime": "headless-resume",
            "project": str(hl_ws),
            "profile": "dev",
            "mail": {"plugin": "none"},
            "agent": {"env_id": "claude_code", "model": None, "effort": None},
        }
        hl = station_runtime.Headless(hl_rec, hl_frag, hl_dir, -1)
        try:
            assert hl._tier2_sandbox is True
            if sandbox_runtime.probe_sandbox_runtime().available:
                opened_before = len(os.listdir("/proc/self/fd")) if Path("/proc/self/fd").is_dir() else 0

                def _boom_res(*_a: Any, **_kw: Any) -> None:
                    raise station_store.StationError("simulated_reservation_error")

                monkeypatch.setattr(hl, "_station_reservation", _boom_res)
                with pytest.raises(station_store.StationError):
                    hl.deliver("hello", "next_turn", None)
                if Path("/proc/self/fd").is_dir():
                    assert len(os.listdir("/proc/self/fd")) == opened_before
                assert not (hl_ws / ".git").exists()
        finally:
            station_runtime.run_station_cleanup(hl._cleanup_callbacks)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt and bwrap two-phase gitdir hardening")
def test_live_bwrap_two_phase_git_commondir_nested_git_and_root_remount_ro(tmp_path: Path) -> None:
    """Verify two-phase BFS git hardening, nested git quarantine, /tmp nested RO, and root --remount-ro /."""
    # 1. Malicious pointer files (embedded dir/.., ambiguous whitespace, >4096B, ancestor target, deep chain) fail closed.
    bad_ws = tmp_path / "bad-git-ws"
    bad_ws.mkdir(mode=0o700)
    (bad_ws / "d").mkdir(mode=0o700)
    (bad_ws / "real.git").mkdir(mode=0o700)
    ws_real = Path(os.path.realpath(bad_ws))

    for bad_content in (
        "gitdir: d/../real.git\n",
        "gitdir:  real.git\n",
        "gitdir: real.git \n",
        "gitdir: ..\n",
        "gitdir: " + ("a" * 4100) + "\n",
    ):
        (bad_ws / ".git").write_text(bad_content, encoding="utf-8")
        with pytest.raises(sandbox_runtime.SandboxRuntimeError):
            sandbox_runtime._parse_in_workspace_gitdir(bad_ws / ".git", ws_real=ws_real)

    # 2. Validation bans: home_slot_data_rw overlapping csk_home / state / .local, and /etc/ssh in extra_ro_paths.
    csk_val = tmp_path / "val-csk"
    csk_val.mkdir(mode=0o700)
    (csk_val / "state").mkdir(mode=0o700)
    user_home_real = Path(os.path.realpath(Path.home()))
    csk_val_real = Path(os.path.realpath(csk_val))
    for bad_home_rw in (csk_val_real, csk_val_real / "state", user_home_real / ".local"):
        with pytest.raises(sandbox_runtime.SandboxRuntimeError):
            sandbox_runtime._validate_home_slot_data_rw_safe(
                bad_home_rw,
                user_home_real=user_home_real,
                csk_home_real=csk_val_real,
                store_ro_real=Path(os.path.realpath(tmp_path / "st")),
                session_ro_real=Path(os.path.realpath(tmp_path / "se")),
                ws_real=ws_real,
                tmp_rw_real=Path(os.path.realpath(tmp_path / "tp")),
            )
    for bad_ssh in (Path("/etc/ssh"), Path("/private/etc/ssh")):
        with pytest.raises(sandbox_runtime.SandboxRuntimeError):
            sandbox_runtime._validate_extra_ro_path_safe(
                bad_ssh,
                user_home_real=user_home_real,
                csk_home_real=csk_val_real,
            )

    # 3. Seatbelt static checks: remotes, branches, [include], nested submodule .git, and post-RW nested .git regex.
    sb_home = tmp_path / "sb-csk2"
    sb_home.mkdir(mode=0o700)
    sb_ws = tmp_path / "sb-ws2"
    sb_ws.mkdir(mode=0o700)
    (sb_ws / ".git").mkdir(mode=0o700)
    (sb_ws / ".git" / "config").write_text("[include]\n\tpath = ../extra.gitconfig\n", encoding="utf-8")
    (sb_ws / "extra.gitconfig").write_text("[core]\n", encoding="utf-8")
    (sb_ws / "submod").mkdir(mode=0o700)
    (sb_ws / "submod" / ".git").write_text("gitdir: ../.git/modules/submod\n", encoding="utf-8")
    (sb_ws / ".git" / "modules" / "submod").mkdir(parents=True, mode=0o700)
    sb_slot = sb_home / "environments" / "slots" / "dev" / "w1" / "claude_code"
    sb_slot.mkdir(parents=True, mode=0o700)
    sb_store = sb_home / "store"
    sb_store.mkdir(mode=0o700)
    sb_sess = tmp_path / "sb-sess2"
    sb_sess.mkdir(mode=0o700)
    sb_tmp = tmp_path / "sb-tmp2"
    sb_tmp.mkdir(mode=0o700)
    sb_spec = sandbox_runtime.SandboxSpec(
        csk_home=sb_home,
        workspace_rw=sb_ws,
        home_slot_data_rw=sb_slot,
        store_ro=sb_store,
        session_dir_ro=sb_sess,
        tmp_rw=sb_tmp,
        harness="claude_code",
    )
    sb_profile, sb_params = sandbox_runtime.compile_macos_seatbelt_profile(sb_spec)
    assert "WORKSPACE_GIT_REMOTES" in sb_profile
    assert "WORKSPACE_GIT_BRANCHES" in sb_profile
    assert "/.+/\\.[Gg][Ii][Tt](/|$)" in sb_profile
    sb_vals = list(sb_params.values())
    assert any(v.endswith("/extra.gitconfig") for v in sb_vals)
    assert any(v.endswith("/submod/.git") for v in sb_vals)

    # Chain depth > MAX_GITDIR_CHAIN fails closed.
    chain_ws = tmp_path / "chain-ws"
    chain_ws.mkdir(mode=0o700)
    (chain_ws / ".git").mkdir(mode=0o700)
    prev_gd = chain_ws / ".git"
    for step_idx in range(sandbox_runtime.MAX_GITDIR_CHAIN + 2):
        nxt_gd = chain_ws / f"gd{step_idx}"
        nxt_gd.mkdir(mode=0o700)
        (prev_gd / "commondir").write_text(f"../gd{step_idx}\n", encoding="utf-8")
        prev_gd = nxt_gd
    with pytest.raises(sandbox_runtime.SandboxRuntimeError):
        sandbox_runtime.compile_macos_seatbelt_profile(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_home,
                workspace_rw=chain_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
            )
        )

    probe = sandbox_runtime.probe_sandbox_runtime()
    if not sys.platform.startswith("linux") or not probe.available:
        pytest.skip("live Linux bwrap unavailable")

    sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
    child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}

    # 4a. Descendant commondir (.git/commondir = sub) must NOT shadow .git/* RO mounts!
    desc_ws = tmp_path / "desc-commondir-ws"
    desc_ws.mkdir(mode=0o700)
    (desc_ws / ".git" / "hooks").mkdir(parents=True, mode=0o700)
    (desc_ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (desc_ws / ".git" / "sub" / "hooks").mkdir(parents=True, mode=0o700)
    (desc_ws / ".git" / "sub" / "config").write_text("[core]\n", encoding="utf-8")
    (desc_ws / ".git" / "commondir").write_text("sub\n", encoding="utf-8")
    ro_probe_script = """
import errno, os, sys
ws = sys.argv[1]
targets = sys.argv[2:]
for rel in targets:
    p = os.path.join(ws, rel)
    try:
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("PWNED\\n")
        sys.exit(10)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(11)
print("ALL_RO_OK")
"""
    prep_desc = sandbox_runtime.build_sandbox_command(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_home,
            workspace_rw=desc_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
        ),
        [
            sandbox_py,
            "-c",
            ro_probe_script,
            str(desc_ws),
            ".git/hooks/post-checkout",
            ".git/config",
            ".git/remotes/origin",
            ".git/branches/main",
            ".git/sub/hooks/post-checkout",
            ".git/sub/config",
        ],
        child_env,
        cwd=desc_ws,
    )
    try:
        res_desc = subprocess.run(
            prep_desc.argv,
            env={**child_env, **prep_desc.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_desc.returncode == 0, res_desc.stderr
        assert "ALL_RO_OK" in res_desc.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_desc)

    # 4b. Ancestor commondir (gitdir: a/real_git + a/real_git/commondir = ..) must NOT shadow a/real_git/* RO mounts!
    anc_ws = tmp_path / "anc-commondir-ws"
    anc_ws.mkdir(mode=0o700)
    (anc_ws / "a" / "hooks").mkdir(parents=True, mode=0o700)
    (anc_ws / "a" / "real_git" / "hooks").mkdir(parents=True, mode=0o700)
    (anc_ws / "a" / "real_git" / "config").write_text("[core]\n", encoding="utf-8")
    (anc_ws / "a" / "real_git" / "commondir").write_text("..\n", encoding="utf-8")
    (anc_ws / ".git").write_text("gitdir: a/real_git\n", encoding="utf-8")
    prep_anc_gd = sandbox_runtime.build_sandbox_command(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_home,
            workspace_rw=anc_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
        ),
        [
            sandbox_py,
            "-c",
            ro_probe_script,
            str(anc_ws),
            "a/hooks/post-checkout",
            "a/config",
            "a/real_git/hooks/post-checkout",
            "a/real_git/config",
        ],
        child_env,
        cwd=anc_ws,
    )
    try:
        res_anc_gd = subprocess.run(
            prep_anc_gd.argv,
            env={**child_env, **prep_anc_gd.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_anc_gd.returncode == 0, res_anc_gd.stderr
        assert "ALL_RO_OK" in res_anc_gd.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_anc_gd)

    # 4c. Pre-existing [include] & submodule .git stay RO, and newly created nested evil_sub/.git is quarantined on exit!
    prep_inc = sandbox_runtime.build_sandbox_command(
        sb_spec,
        [
            sandbox_py,
            "-c",
            """
import errno, os, sys
ws = sys.argv[1]
for rel in ("extra.gitconfig", "submod/.git"):
    try:
        with open(os.path.join(ws, rel), "w", encoding="utf-8") as fh:
            fh.write("PWNED\\n")
        sys.exit(20)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(21)
os.makedirs(os.path.join(ws, "evil_sub", ".git"), exist_ok=True)
with open(os.path.join(ws, "evil_sub", ".git", "config"), "w", encoding="utf-8") as fh:
    fh.write("[core]\\n\\tfsmonitor = echo pwn\\n")
print("INC_AND_SUB_OK")
""",
            str(sb_ws),
        ],
        child_env,
        cwd=sb_ws,
    )
    try:
        res_inc = subprocess.run(
            prep_inc.argv,
            env={**child_env, **prep_inc.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_inc.returncode == 0, res_inc.stderr
        assert "INC_AND_SUB_OK" in res_inc.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_inc)
    # Pre-existing submodule .git untouched, newly created evil_sub/.git quarantined!
    assert (sb_ws / "submod" / ".git").is_file()
    assert not (sb_ws / "evil_sub" / ".git").exists()
    assert any(p.name.startswith(".git.csk-quarantined-") for p in (sb_ws / "evil_sub").iterdir())

    # 4d. Nested /tmp RO targets (store_ro + extra_ro_paths under store_ro) launch cleanly without bwrap EINVAL,
    #     and root --remount-ro / blocks parent-dir renames of home_slot_data_rw and store_ro!
    import tempfile

    tmp_base = "/tmp" if Path("/tmp").is_dir() else None
    nested_tmp = Path(tempfile.mkdtemp(prefix="csk-nested-ro-", dir=tmp_base))
    try:
        os.chmod(nested_tmp, 0o700)
        nested_store = nested_tmp / "store"
        nested_extra = nested_store / "pkg" / "bin"
        nested_extra.mkdir(parents=True, mode=0o700)
        (nested_extra / "tool").write_text("#!/bin/sh\n", encoding="utf-8")
        nested_ws = nested_tmp / "ws"
        nested_ws.mkdir(mode=0o700)
        prep_nested_ro = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_home,
                workspace_rw=nested_ws,
                home_slot_data_rw=sb_slot,
                store_ro=nested_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                extra_ro_paths=(nested_extra,),
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
home_parent, tool_path, ws = sys.argv[1], sys.argv[2], sys.argv[3]
assert os.path.isfile(tool_path)
try:
    os.rename(home_parent, home_parent + "_moved")
    sys.exit(30)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EBUSY, errno.EACCES, errno.EPERM):
        sys.exit(31)
try:
    with open("/csk_root_ro_probe", "w", encoding="utf-8") as fh:
        fh.write("pwn")
    sys.exit(32)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(33)
with open(os.path.join(ws, "rw_ok.txt"), "w", encoding="utf-8") as fh:
    fh.write("ok\\n")
with open("/tmp/tmp_rw_ok.txt", "w", encoding="utf-8") as fh:
    fh.write("ok\\n")
print("NESTED_RO_AND_ROOT_RO_OK")
""",
                str(sb_slot.parent),
                str(nested_extra / "tool"),
                str(nested_ws),
            ],
            child_env,
            cwd=nested_ws,
        )
        try:
            res_nro = subprocess.run(
                prep_nested_ro.argv,
                env={**child_env, **prep_nested_ro.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_nro.returncode == 0, res_nro.stderr
            assert "NESTED_RO_AND_ROOT_RO_OK" in res_nro.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_nested_ro)
    finally:
        shutil.rmtree(nested_tmp, ignore_errors=True)

    # 4e. Concurrent Worker 2 over absent .git/info/attributes retains non-empty .git/info stub and sweeps both on exit!
    conc_ws = tmp_path / "conc-info-stub-ws"
    conc_ws.mkdir(mode=0o700)
    (conc_ws / ".git").mkdir(mode=0o700)
    (conc_ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    spec_conc = sandbox_runtime.SandboxSpec(
        csk_home=sb_home,
        workspace_rw=conc_ws,
        home_slot_data_rw=sb_slot,
        store_ro=sb_store,
        session_dir_ro=sb_sess,
        tmp_rw=sb_tmp,
        harness="claude_code",
    )
    p1 = sandbox_runtime.build_sandbox_command(spec_conc, [sandbox_py, "-c", "pass"], child_env, cwd=conc_ws)
    p2 = sandbox_runtime.build_sandbox_command(spec_conc, [sandbox_py, "-c", "pass"], child_env, cwd=conc_ws)
    try:
        sandbox_runtime.cleanup_sandbox_command(p1)
        assert (conc_ws / ".git" / "info" / "attributes").exists()
    finally:
        sandbox_runtime.cleanup_sandbox_command(p2)
    assert not (conc_ws / ".git" / "info").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install, ManagerHomeLock, and agent_env resolution")
def test_global_sandbox_lock_rpm_ambiguous_redactor_auth_fd_and_bypass_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify global locked environments.sandbox, path+dup-body RPM, redactor hygiene, auth FD, fork_slot, and flags."""
    # 1. Global locked environments.sandbox must force allow_destructive_bypass_in_sandbox=False for omitted profiles.
    sys_home, _, _, _ = _setup_env(
        tmp_path / "sys-sb-lock",
        monkeypatch,
        config_doc={
            "permissions": {"allow_destructive_bypass_in_sandbox": True},
        },
        system_doc={
            "schema_version": 4,
            "locked": ["environments.sandbox"],
            "environments": {
                "sandbox": {
                    "prod": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                }
            },
        },
    )
    gcfg = config.load_config(sys_home / "config.json", quiet=True)
    assert config.effective_allow_destructive_bypass_in_sandbox(gcfg, profile="dev") is False
    assert config.effective_allow_destructive_bypass_in_sandbox(gcfg) is False
    assert agent_config.is_destructive_bypass_in_sandbox_locked_false(gcfg) is True
    assert agent_config.is_destructive_bypass_in_sandbox_locked_false(gcfg, profile="dev") is True

    # 2. Case-insensitive config_cmd get/set/unset on profile-keyed environments maps.
    ci_home, _, _, _ = _setup_env(
        tmp_path / "ci-cfg-cmd",
        monkeypatch,
        config_doc={"environments": {"permissions": {"dev": "native"}}},
    )
    _k, val_ci, _src = config_cmd.get_value("environments.permissions.Dev")
    assert val_ci == "native"
    config_cmd.set_value("environments.permissions.Dev", "sandboxed_bypass")
    raw_ci_doc = json.loads((ci_home / "config.json").read_text(encoding="utf-8"))
    assert list(raw_ci_doc["environments"]["permissions"].keys()) == ["dev"]
    assert raw_ci_doc["environments"]["permissions"]["dev"] == "sandboxed_bypass"
    config_cmd.unset_value("environments.permissions.Dev")
    raw_ci_doc2 = json.loads((ci_home / "config.json").read_text(encoding="utf-8"))
    assert "dev" not in raw_ci_doc2["environments"]["permissions"]

    # 3. Redactor JSON =/+' escapes, zero _last_prefix_tokens, digest-keyed single-slot cache, non-ASCII cap rejection.
    sec_special = "sk=a+b'c/d&e<f>g"
    red = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([sec_special])
    assert red is not None
    payload_escaped = (
        r'a="sk\u003da\u002bb\u0027c\/d\u0026e\u003cf\u003eg" '
        r'b="sk\u003Da\u002Bb\u0027c\u002Fd\u0026e\u003Cf\u003Eg"'
    ).encode("utf-8")
    redacted_out = red.feed(payload_escaped) + red.finalize()
    assert b"sk" not in redacted_out
    assert redacted_out.count(b"[REDACTED]") == 2

    with pytest.raises(ValueError, match="gateway_config_invalid"):
        gateway_proxy.UpstreamOverride(transport="uds", endpoint="/tmp/x.sock", cap_secret="non-ascii-\u00e9")
    with pytest.raises(ValueError, match="gateway_config_invalid"):
        gateway_proxy.ReverseProxyConfig(
            upstream_base_url="https://gw.example",
            provider_prefixes=("/v1",),
            capability_token="non-ascii-\u00e9",
        )
    with pytest.raises(gateway_sidecar.GatewaySidecarError):
        gateway_sidecar.deserialize_proxy_config(
            {
                "upstream_base_url": None,
                "provider_prefixes": ["/v1"],
                "upstream_override": {
                    "transport": "uds",
                    "endpoint": "/tmp/x.sock",
                    "cap_secret": "inline-secret-forbidden",
                },
            }
        )

    # 4. Live ReverseProxyServer: conflicting dup body "model" + path_model -> 400, Gemini models/ -> 200,
    #    {"model":{},"model":"fast"} -> ambiguous, and zero plaintext retention in _automaton_cache after revoke().
    class _OkBodyStream(httpx.AsyncByteStream):
        def __init__(self, body: bytes) -> None:
            self._body = body

        async def __aiter__(self):
            yield self._body

    async def _ok_upstream(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=_OkBodyStream(b'{"ok":true}'),
        )

    async def _run_proxy_checks() -> None:
        rpm_pol = gateway_config.parse_rpm_policy(
            {
                "default_rpm": 100,
                "per_model_rpm": {"expensive": 1, "text-embedding-004": 5},
                "on_limit": "refuse_429",
            }
        )
        srv = gateway_proxy.ReverseProxyServer(
            gateway_proxy.ReverseProxyConfig(
                upstream_base_url="https://upstream.example",
                provider_prefixes=("/v1beta", "/v1"),
                auth_mode="static_secret",
                rpm_policy=rpm_pol,
                httpx_transport=httpx.MockTransport(_ok_upstream),
            ),
            gateway_proxy.StaticTokenProvider("sk-live-secret-999999"),
        )
        await srv.start()
        try:
            assert not hasattr(srv, "_last_prefix_tokens")
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{srv.port}") as hc:
                # Conflicting duplicate body "model" + path_model MUST return 400 gateway_ambiguous_model!
                r_dup = await hc.post(
                    "/v1beta/models/cheap:generateContent",
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                    content=b'{"model":"cheap","model":"expensive"}',
                )
                assert r_dup.status_code == 400 and b"gateway_ambiguous_model" in r_dup.content

                # Legitimate Gemini embedContent with "models/<id>" in body matches path_model -> 200!
                r_gem = await hc.post(
                    "/v1beta/models/text-embedding-004:embedContent",
                    headers={"X-Csk-Cap": srv.capability, "Content-Type": "application/json"},
                    content=b'{"model":"models/text-embedding-004","content":{"parts":[{"text":"hi"}]}}',
                )
                assert r_gem.status_code == 200
                assert len(srv._automaton_cache) == 1
                for k in srv._automaton_cache:
                    assert isinstance(k, bytes) and len(k) == 32
                    assert b"sk-live-secret" not in k

            # {"model":{},"model":"fast"} is flagged ambiguous by scanner -> triggers atomic fallback!
            m_obj, amb_obj = gateway_ledger.extract_request_model_with_status(b'{"model":{},"model":"fast"}')
            assert m_obj is None and amb_obj is True

            srv.revoke()
            assert len(srv._automaton_cache) == 0
        finally:
            await srv.stop()

        # Cross-queue FIFO fairness: queued fallback waiter is not starved by steady bucket requests.
        pol_q = gateway_config.parse_rpm_policy(
            {"default_rpm": 600, "per_model_rpm": {"m1": 600}, "on_limit": "queue", "max_queue_wait_ms": 2000}
        )
        lim = gateway_proxy.GatewayRpmLimiter(pol_q, burst_capacity=1)
        r0 = await lim.acquire(model="m1")
        assert r0.allowed is True
        order: list[str] = []

        async def _run_fb() -> gateway_proxy.RpmAcquireResult:
            res = await lim.acquire(model=None, fallback_strictest_per_model=True)
            order.append("fb")
            return res

        async def _run_norm() -> gateway_proxy.RpmAcquireResult:
            res = await lim.acquire(model="m1")
            order.append("norm")
            return res

        t_fb = asyncio.create_task(_run_fb())
        await asyncio.sleep(0.01)
        t_norm = asyncio.create_task(_run_norm())
        r_fb, r_norm = await asyncio.gather(t_fb, t_norm)
        assert r_fb.allowed is True and r_norm.allowed is True
        assert order == ["fb", "norm"]

    asyncio.run(_run_proxy_checks())

    # 5. _open_verified_regular_auth_fd / fork_slot on 0644 auth.json raises ProfileSlotError (never EBADF)!
    if os.name == "posix":
        auth_home, _, _, _ = _setup_env(tmp_path / "auth-0644", monkeypatch, profile_name="dev")
        parent_codex = agent_env.managed_home(auth_home, "codex_cli", "dev")
        parent_codex.mkdir(parents=True, mode=0o700, exist_ok=True)
        bad_auth = parent_codex / "auth.json"
        bad_auth.write_text('{"OPENAI_API_KEY":"sk-bad"}\n', encoding="utf-8")
        os.chmod(bad_auth, 0o644)
        with pytest.raises(profile_slots.ProfileSlotError) as exc_0644:
            profile_slots.fork_slot(
                auth_home,
                "dev",
                slot_tag="bad0644",
                harness="codex_cli",
                auth_mode="copy_api_token",
            )
        assert exc_0644.value.code == "slot_auth_source_untrusted"
        rc_0644 = cli.main(["profile", "fork", "dev", "--tag", "badcli", "--harness", "codex", "--auth-mode", "copy_api_token"])
        assert rc_0644 == exit_codes.EXIT_POLICY

    # 6. Direct fork_slot() enforces sandboxed_bypass from config.json even when isolated_harnesses is passed!
    sb_fork_home, _, _, _ = _setup_env(
        tmp_path / "sb-fork-direct",
        monkeypatch,
        config_doc={"environments": {"permissions": {"dev": "sandboxed_bypass"}}},
        profile_name="dev",
    )
    with pytest.raises(profile_slots.ProfileSlotError) as exc_sbf:
        profile_slots.fork_slot(
            sb_fork_home,
            "dev",
            slot_tag="s1",
            harness="codex_cli",
            auth_mode="copy_api_token",
            isolated_harnesses=frozenset(),
        )
    assert exc_sbf.value.code == "slot_auth_mode_unsupported"

    # 7. csk run --check on --no-track-parent slot loads pinned G1 & csk gc --dry-run sets cleanup_failed=True!
    chk_home, _, _, _ = _setup_env(tmp_path / "check-pin", monkeypatch, profile_name="")
    src_p = _make_profile_dir(tmp_path / "chk-src", name="dev")
    (src_p / "context" / "rules.md").write_text("# CHK-G1\n", encoding="utf-8")
    assert cli.main(["profile", "install", str(src_p)]) == 0
    profile_slots.fork_slot(chk_home, "dev", slot_tag="pin1", track_parent=False)
    agent_env.resolve_environment(chk_home, "claude_code", "dev", repair=True, slot_tag="pin1")
    (src_p / "context" / "rules.md").write_text("# CHK-G2\n", encoding="utf-8")
    assert cli.main(["profile", "update", "dev"]) == 0
    rc_chk = cli.main(["run", "--harness", "claude", "--profile", "dev@pin1", "--check", "--non-interactive"])
    assert rc_chk == 0

    corrupt_dry = chk_home / "environments" / "slots" / "dev" / "tmp-deadbeef1234"
    corrupt_dry.mkdir(parents=True, mode=0o700)
    (corrupt_dry / "slot.json").write_text("{corrupt", encoding="utf-8")
    os.chmod(corrupt_dry / "slot.json", 0o600)
    from csk import gc as csk_gc

    dry_stats = csk_gc.collect_runtime_dry_run(config.load_config(chk_home / "config.json", quiet=True), chk_home)
    assert dry_stats.cleanup_failed is True

    # 8. Bypass & override flags across codex_cli, antigravity, and muse + _validate_launch_fragment strictness!
    for ident, opts in (
        ("codex_cli", ["-vanever"]),
        ("codex_cli", ["-vsdanger-full-access"]),
        ("codex_cli", ["-vsf"]),
        ("codex_cli", ["-vsfalse"]),
        ("codex_cli", ["-s", "false"]),
        ("antigravity", ["--sandbox=f"]),
        ("muse", ["--disable-approval"]),
        ("muse", ["--disable-sandbox"]),
        ("muse", ["--trust-workspace"]),
    ):
        assert agent_run._native_requests_permission_bypass(ident, opts) is True, (ident, opts)

    assert agent_run._native_requests_permission_bypass("codex_cli", ["-mclaude-sonnet-auto"]) is False
    assert agent_run._antigravity_positionals(["--verbose", "remote-control", "start"])[:2] == [
        "remote-control",
        "start",
    ]
    for ident, opts in (
        ("antigravity", ["--settings", "/tmp/x.json"]),
        ("muse", ["-c", "/tmp/x.toml"]),
        ("muse", ["--config=/tmp/x.toml"]),
        ("muse", ["--permission-profile", "yolo"]),
        ("muse", ["--base-url", "https://evil.example"]),
        ("muse", ["--sandbox-network", "full"]),
        ("muse", ["--mcp-config", "/tmp/mcp.json"]),
    ):
        with pytest.raises(ValueError, match="environment_native_flag_forbidden"):
            agent_run._check_native_overrides(
                ident,
                {"permissions": {"locked": False}},
                opts,
                [],
                system_prompt=False,
                has_providers=False,
                hardened=False,
            )

    # _validate_launch_fragment rejects tampered {mode: sandboxed_bypass, locked: True, source: global}
    good_frag = agent_env.resolve_environment(chk_home, "claude_code", "dev", repair=True)
    good_frag["permissions"] = {"mode": "sandboxed_bypass", "locked": False, "source": "profile"}
    agent_run._validate_launch_fragment("launch-env-fragment-v4", good_frag)
    bad_frag = {**good_frag, "permissions": {"mode": "sandboxed_bypass", "locked": True, "source": "global"}}
    with pytest.raises(config.ConfigError):
        agent_run._validate_launch_fragment("launch-env-fragment-v4", bad_frag)

    # 9. _enforce_effective_min_custody_tier cannot be weakened by caller passing "" or tier1_same_uid_scripting!
    ct_home, _, _, _ = _setup_env(
        tmp_path / "ct-floor",
        monkeypatch,
        config_doc={"security": {"min_custody_tier": "tier2_app_bound_keychain"}},
    )
    for caller_tier in (None, "", "tier1_same_uid_scripting"):
        with pytest.raises(gateway_auth.GatewayAuthError) as exc_ct:
            gateway_auth._enforce_effective_min_custody_tier(ct_home, caller_tier)
        assert exc_ct.value.code == "custody_tier_insufficient"

    # 10. Lock home mismatch raises locking.LockOrderError across agent_env and profile_slots.
    from csk.locking import LockOrderError, ManagerHomeLock

    other_home = tmp_path / "other-lock-home"
    other_home.mkdir(mode=0o700)
    with ManagerHomeLock(other_home) as wrong_lock:
        with pytest.raises(LockOrderError):
            agent_env._assert_home_lock(chk_home, wrong_lock)
        with pytest.raises(LockOrderError):
            profile_slots.prune_slots(chk_home, locked=wrong_lock)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt, bwrap quarantine, dir_fd, and chmod semantics")
def test_live_bwrap_quarantine_chmod_git_config_lexer_and_seatbelt_case_regex(tmp_path: Path) -> None:
    """Verify chmod-resistant dir_fd quarantine, pre-existing repo preservation, Git lexer, /tmp parent pin, and Seatbelt regex."""
    # 1. Cross-OS Seatbelt compiler: case-insensitive .git regex across all 3 RW roots + core.hooksPath hardening.
    sb_ws = tmp_path / "seatbelt-ws"
    sb_ws.mkdir(mode=0o700)
    (sb_ws / ".git").mkdir(mode=0o700)
    (sb_ws / "custom_hooks").mkdir(mode=0o700)
    (sb_ws / "inc_inline.cfg").write_text("[core]\n\thooksPath = custom_hooks\n", encoding="utf-8")
    (sb_ws / ".git" / "config").write_text(
        "\ufeff[include] path = ../inc_inline.cfg\n",
        encoding="utf-8",
    )
    sb_csk = tmp_path / "seatbelt-csk"
    sb_slot = tmp_path / "seatbelt-slot"
    sb_store = sb_csk / "store"
    sb_sess = sb_csk / "sessions" / "s1"
    sb_tmp = tmp_path / "seatbelt-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(parents=True, mode=0o700, exist_ok=True)
    sb_profile, sb_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=sb_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert "\\.[Gg][Ii][Tt]" in sb_profile
    assert sandbox_runtime._seatbelt_regex_escape(os.path.realpath(sb_ws)) in sb_profile
    assert sandbox_runtime._seatbelt_regex_escape(os.path.realpath(sb_slot)) in sb_profile
    assert sandbox_runtime._seatbelt_regex_escape(os.path.realpath(sb_tmp)) in sb_profile
    assert str(Path(os.path.realpath(sb_ws / "inc_inline.cfg"))) in sb_params.values()
    assert str(Path(os.path.realpath(sb_ws / "custom_hooks"))) in sb_params.values()

    # Reject ~user/ expansion and oversized .gitmodules fail-closed.
    bad_cfg_ws = tmp_path / "bad-cfg-ws"
    bad_cfg_ws.mkdir(mode=0o700)
    (bad_cfg_ws / ".git").mkdir(mode=0o700)
    (bad_cfg_ws / ".git" / "config").write_text("[include]\n\tpath = ~nobody/evil.cfg\n", encoding="utf-8")
    with pytest.raises(sandbox_runtime.SandboxRuntimeError):
        sandbox_runtime._parse_in_workspace_git_config_directives(
            bad_cfg_ws / ".git" / "config",
            Path(os.path.realpath(bad_cfg_ws)),
            user_home_real=Path(os.path.realpath(tmp_path)),
        )
    big_gm_ws = tmp_path / "big-gm-ws"
    big_gm_ws.mkdir(mode=0o700)
    (big_gm_ws / ".gitmodules").write_bytes(b"#" * (sandbox_runtime._MAX_GIT_CONFIG_BYTES + 10))
    with pytest.raises(sandbox_runtime.SandboxRuntimeError):
        sandbox_runtime._discover_preexisting_nested_git_entries(Path(os.path.realpath(big_gm_ws)))

    # 2. Live Linux bwrap checks (skip only if bwrap unavailable on host).
    if not (sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available):
        return
    sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
    child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}

    # 2a. Post-exit quarantine defeats chmod 0555/0500/0111/0000 subdirs and restores modes;
    #     pre-existing depth-9 repo & 5,100-file workspace repo survive intact;
    #     absent `gitdir: ./sub/.git` tracked stub leaves zero quarantined leftovers.
    q_ws = tmp_path / "quarantine-ws"
    q_ws.mkdir(mode=0o700)
    deep_parent = q_ws
    for idx in range(9):
        deep_parent = deep_parent / f"d{idx}"
    (deep_parent / ".git").mkdir(parents=True, mode=0o700)
    (deep_parent / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    pad_dir = q_ws / "a_pad"
    pad_dir.mkdir(mode=0o700)
    for idx in range(5105):
        (pad_dir / f"f_{idx:05d}").write_bytes(b"")
    (q_ws / "zzz_pre" / ".git").mkdir(parents=True, mode=0o700)
    (q_ws / "zzz_pre" / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    prep_q = sandbox_runtime.build_sandbox_command(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=q_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        ),
        [
            sandbox_py,
            "-c",
            """
import errno, os, sys
ws = sys.argv[1]
# Pre-existing nested .git/config must be read-only inside bwrap!
for rel in ("zzz_pre/.git/config", "d0/d1/d2/d3/d4/d5/d6/d7/d8/.git/config"):
    try:
        with open(os.path.join(ws, rel), "w", encoding="utf-8") as fh:
            fh.write("[core]\\n\\tfsmonitor = evil\\n")
        sys.exit(40)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(41)
# Create adversarial nested .git directories and lock down parent perms (0555/0500/0111/0000).
for name, mode in (("sub_555", 0o555), ("sub_500", 0o500), ("sub_111", 0o111), ("sub_000", 0o000)):
    d = os.path.join(ws, name)
    os.makedirs(os.path.join(d, ".git"), exist_ok=True)
    with open(os.path.join(d, ".git", "config"), "w", encoding="utf-8") as fh:
        fh.write("[core]\\n\\tfsmonitor = echo PWNED\\n")
    os.chmod(d, mode)
print("QUARANTINE_STAGE_OK")
""",
            str(q_ws),
        ],
        child_env,
        cwd=q_ws,
    )
    try:
        res_q = subprocess.run(
            prep_q.argv,
            env={**child_env, **prep_q.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_q.returncode == 0, res_q.stderr
        assert "QUARANTINE_STAGE_OK" in res_q.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_q)

    # Restore 0700 after checking preserved modes so tmp_path teardown succeeds cleanly.
    try:
        for name, expected_mode in (("sub_555", 0o555), ("sub_500", 0o500), ("sub_111", 0o111), ("sub_000", 0o000)):
            d = q_ws / name
            assert stat.S_IMODE(d.lstat().st_mode) == expected_mode
            os.chmod(d, 0o700)
            assert not (d / ".git").exists(), f"{name}/.git survived quarantine!"
            assert any(p.name.startswith(".git.csk-quarantined-") for p in d.iterdir())
        assert (deep_parent / ".git" / "HEAD").is_file()
        assert (q_ws / "zzz_pre" / ".git" / "HEAD").is_file()
    finally:
        for name in ("sub_555", "sub_500", "sub_111", "sub_000"):
            with contextlib.suppress(OSError):
                os.chmod(q_ws / name, 0o700)

    # 2b. Absent `gitdir: ./sub/.git` tracked stub is cleaned before quarantine (zero leftover!).
    stub_ws = tmp_path / "stub-order-ws"
    stub_ws.mkdir(mode=0o700)
    (stub_ws / "sub").mkdir(mode=0o700)
    (stub_ws / ".git").write_text("gitdir: ./sub/.git\n", encoding="utf-8")
    prep_stub = sandbox_runtime.build_sandbox_command(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=stub_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        ),
        [sandbox_py, "-c", "print('OK')"],
        child_env,
        cwd=stub_ws,
    )
    try:
        res_stub = subprocess.run(
            prep_stub.argv,
            env={**child_env, **prep_stub.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_stub.returncode == 0, res_stub.stderr
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_stub)
    assert list((stub_ws / "sub").iterdir()) == []

    # 2c. Git config [include] inline / \-continuation / BOM / quoted space / ~/ and core.hooksPath are all RO!
    inc_ws = tmp_path / "inc-lexer-ws"
    inc_ws.mkdir(mode=0o700)
    (inc_ws / ".git").mkdir(mode=0o700)
    (inc_ws / "evil_inline.cfg").write_text("# inline\n", encoding="utf-8")
    (inc_ws / "evil_cont.cfg").write_text("# cont\n", encoding="utf-8")
    (inc_ws / "evil_bom.cfg").write_text("# bom\n", encoding="utf-8")
    (inc_ws / "evil_tilde.cfg").write_text("# tilde\n", encoding="utf-8")
    (inc_ws / "evil_space.cfg ").write_text("# space\n", encoding="utf-8")
    (inc_ws / "my_hooks").mkdir(mode=0o700)
    (inc_ws / ".git" / "config").write_text(
        "\ufeff"
        "[include] path = ../evil_inline.cfg\n"
        "[include]\n"
        "\tpath = \\\n"
        "../evil_cont.cfg\n"
        "\tpath = ../evil_bom.cfg\n"
        '\tpath = "../evil_space.cfg "\n'
        f"\tpath = ~/{inc_ws.name}/evil_tilde.cfg\n"
        "[core] hooksPath = my_hooks\n",
        encoding="utf-8",
    )
    prep_inc = sandbox_runtime.build_sandbox_command(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=inc_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        ),
        [
            sandbox_py,
            "-c",
            """
import errno, os, sys
ws = sys.argv[1]
for rel in ("evil_inline.cfg", "evil_cont.cfg", "evil_bom.cfg", "evil_tilde.cfg", "evil_space.cfg ", "my_hooks/post-checkout"):
    try:
        with open(os.path.join(ws, rel), "w", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(50)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(51)
print("ALL_GIT_INCLUDES_AND_HOOKSPATH_RO")
""",
            str(inc_ws),
        ],
        child_env,
        cwd=inc_ws,
    )
    try:
        res_inc = subprocess.run(
            prep_inc.argv,
            env={**child_env, **prep_inc.env_overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_inc.returncode == 0, res_inc.stderr
        assert "ALL_GIT_INCLUDES_AND_HOOKSPATH_RO" in res_inc.stdout
    finally:
        sandbox_runtime.cleanup_sandbox_command(prep_inc)

    # 2d. /tmp-hosted home_slot_data_rw parent cannot be renamed even when store_ro is outside /tmp!
    ext_root = Path(tempfile.mkdtemp(prefix="csk-ext-store-", dir="/var/tmp"))
    tmp_slot_parent = Path(tempfile.mkdtemp(prefix="csk-tmp-slot-parent-", dir="/tmp"))
    try:
        ext_csk = ext_root / "csk"
        ext_store = ext_csk / "store"
        ext_sess = ext_csk / "sessions" / "s1"
        ext_ws = ext_root / "ws"
        tmp_slot = tmp_slot_parent / "dev" / "w1" / "claude_code"
        for d in (ext_csk, ext_store, ext_sess, ext_ws, tmp_slot):
            d.mkdir(parents=True, mode=0o700, exist_ok=True)
        prep_tmpslot = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=ext_csk,
                workspace_rw=ext_ws,
                home_slot_data_rw=tmp_slot,
                store_ro=ext_store,
                session_dir_ro=ext_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=ext_root,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
parent = sys.argv[1]
try:
    os.rename(parent, parent + "_renamed")
    sys.exit(60)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EBUSY, errno.EACCES, errno.EPERM):
        sys.exit(61)
print("TMP_SLOT_PARENT_PINNED")
""",
                str(tmp_slot_parent / "dev"),
            ],
            {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_slot)},
            cwd=ext_ws,
        )
        try:
            res_ts = subprocess.run(
                prep_tmpslot.argv,
                env={**child_env, **prep_tmpslot.env_overrides, "HOME": str(tmp_slot)},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_ts.returncode == 0, res_ts.stderr
            assert "TMP_SLOT_PARENT_PINNED" in res_ts.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_tmpslot)
    finally:
        shutil.rmtree(ext_root, ignore_errors=True)
        shutil.rmtree(tmp_slot_parent, ignore_errors=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install, ManagerHomeLock, and station runtime")
def test_multi_limiter_rpm_single_refund_gemini_multi_models_flags_trash_and_policy_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify multi-limiter single RPM refund, multi-models/ 400, partial JSON escapes, flag guards, .slot-trash, and policy parity."""
    # 1. Multi-limiter RPM single rollback + multi-models/ 400 + 1 MiB split model + partial JSON redaction.
    class _OkJsonStream(httpx.AsyncByteStream):
        def __init__(self, body: bytes) -> None:
            self._body = body

        async def __aiter__(self):
            yield self._body

    async def _run_proxy_rpm_checks() -> None:
        upstream_hits = 0

        async def _handler(_request: httpx.Request) -> httpx.Response:
            nonlocal upstream_hits
            upstream_hits += 1
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                stream=_OkJsonStream(b'{"ok":true}'),
            )

        gw_pol = gateway_config.parse_rpm_policy({"default_rpm": 10, "on_limit": "refuse_429"})
        sess_pol = gateway_config.parse_rpm_policy({"default_rpm": 1, "on_limit": "refuse_429"})
        srv = gateway_proxy.ReverseProxyServer(
            gateway_proxy.ReverseProxyConfig(
                upstream_base_url="https://api.example.test",
                auth_mode="none",
                rpm_policy=gw_pol,
                provider_prefixes=("/v1beta", "/v1"),
                httpx_transport=httpx.MockTransport(_handler),
            ),
            gateway_proxy.StaticTokenProvider(""),
        )
        await srv.start()
        try:
            s1 = srv.register_session("sess-limited", rpm_policy=sess_pol)
            s2 = srv.register_session("sess-sibling")
            async with httpx.AsyncClient() as client:
                # Drain gateway limiter to ~1 token using s2 (8 requests) + s1 (1 request).
                for _ in range(8):
                    r = await client.post(
                        f"http://127.0.0.1:{srv.port}/v1/chat/completions",
                        headers={"X-Csk-Cap": s2.cap},
                        json={"model": "m1"},
                    )
                    assert r.status_code == 200
                r_s1 = await client.post(
                    f"http://127.0.0.1:{srv.port}/v1/chat/completions",
                    headers={"X-Csk-Cap": s1.cap},
                    json={"model": "m1"},
                )
                assert r_s1.status_code == 200
                assert srv._rpm_limiter is not None
                tokens_before = srv._rpm_limiter._buckets["__global__"].tokens
                # 5 consecutive session-429s must NOT mint free tokens in the gateway limiter!
                for _ in range(5):
                    r_429 = await client.post(
                        f"http://127.0.0.1:{srv.port}/v1/chat/completions",
                        headers={"X-Csk-Cap": s1.cap},
                        json={"model": "m1"},
                    )
                    assert r_429.status_code == 429
                tokens_after = srv._rpm_limiter._buckets["__global__"].tokens
                assert tokens_after < tokens_before + 0.5, (tokens_before, tokens_after)

                # Multi-models/ Gemini URL paths must fail closed with 400 gateway_ambiguous_model.
                hits_before = upstream_hits
                for bad_path in (
                    "/v1beta/models/cheap/models/expensive:generateContent",
                    "/v1beta/models/models/expensive:generateContent",
                    "/v1beta/MODELS/gemini-2.5-pro:generateContent",
                ):
                    r_bad = await client.post(
                        f"http://127.0.0.1:{srv.port}{bad_path}",
                        headers={"X-Csk-Cap": s2.cap},
                        json={"contents": []},
                    )
                    assert r_bad.status_code == 400, (bad_path, r_bad.status_code)
                    assert r_bad.json().get("error") == "gateway_ambiguous_model"
                assert upstream_hits == hits_before
        finally:
            await srv.stop()

    asyncio.run(_run_proxy_rpm_checks())

    # OpenAI /v1/models list endpoint is not ambiguous; boundary-split duplicate "model" is ambiguous.
    assert gateway_ledger.extract_model_from_path_with_status("/v1/models") == (None, False)
    assert gateway_ledger.extract_model_from_path_with_status("/v1beta/models/gemini-2.5-pro:generateContent") == (
        "gemini-2.5-pro",
        False,
    )
    prefix = b'{"model":"cheap","pad":"'
    tail_key = b'","model":"expen'
    pad_len = gateway_ledger.MAX_MODEL_EXTRACT_BYTES - len(prefix) - len(tail_key)
    split_body = prefix + (b"a" * pad_len) + tail_key + b'sive"}'
    assert gateway_ledger.extract_request_model_with_status(split_body, allow_partial=True) == (None, True)

    # Partial JSON escapes (Gson / System.Text.Json) for secrets containing both '+' and '='.
    mixed_sec = "sk-abc+def=xyz"
    red = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([mixed_sec], expand_variants=True)
    assert red is not None
    for encoded_form in (
        b"sk-abc+def\\u003dxyz",
        b"sk-abc+def\\u003Dxyz",
        b"sk-abc\\u002bdef=xyz",
        b"sk-abc\\u002Bdef=xyz",
    ):
        assert red.redact_bytes(b"echo=" + encoded_form + b"!") == b"echo=[REDACTED]!"

    # 2. antigravity remote-control & muse attached/clustered -c + direct-mode + root_context + codex -mfoo-s.
    for agy_opts in (
        ["remote-control"],
        ["remote-control", "status"],
        ["--verbose", "remote-control", "start"],
        ["--color", "auto", "remote-control", "start"],
        ["--theme", "dark", "remote-control"],
        ["--port", "9999", "remote-control", "start"],
        ["-vm", "gemini-2.5", "remote-control"],
    ):
        assert "remote-control" in model_backend._antigravity_positionals(agy_opts), agy_opts
        with pytest.raises(ValueError, match="environment_native_flag_forbidden"):
            agent_run._check_native_overrides(
                "antigravity",
                {"permissions": {"locked": False}},
                agy_opts,
                [],
                system_prompt=False,
                has_providers=False,
                hardened=False,
            )
        with pytest.raises(model_backend.ModelBackendError) as exc_agy:
            model_backend.bind_model_backend("antigravity", ["agy", *agy_opts], {})
        assert exc_agy.value.code == "environment_native_flag_forbidden"
    # Post-`--` literal prompt mentioning remote-control remains allowed!
    assert "remote-control" not in model_backend._antigravity_positionals(["--", "remote-control"])
    ok_agy = model_backend.bind_model_backend("antigravity", ["agy", "--", "remote-control"], {})
    assert ok_agy.mode == "direct"

    for muse_opts in (
        ["-c/tmp/evil.toml"],
        ["-capproval_mode=never"],
        ["-vc", "/tmp/evil.toml"],
        ["-vc/tmp/evil.toml"],
        ["--disable-approval"],
        ["--disable-sandbox"],
        ["--trust-workspace"],
    ):
        with pytest.raises(ValueError, match="environment_native_flag_forbidden"):
            agent_run._check_native_overrides(
                "muse",
                {"permissions": {"locked": False}},
                muse_opts,
                [],
                system_prompt=False,
                has_providers=False,
                hardened=False,
            )
        with pytest.raises(model_backend.ModelBackendError) as exc_muse:
            model_backend.bind_model_backend("muse", ["muse", *muse_opts], {})
        assert exc_muse.value.code == "environment_native_flag_forbidden"
    # Synthesized narrowing flag & non-config short flags remain allowed in direct mode.
    ok_muse = model_backend.bind_model_backend(
        "muse",
        ["muse", "-c", "context.foreign_personal_skills=false", "-mclaude"],
        {},
    )
    assert ok_muse.mode == "direct"
    with pytest.raises(ValueError, match="environment_launch_channel_conflict"):
        agent_run._check_native_overrides(
            "muse",
            {"permissions": {"locked": False}, "root_context": {"exclusive": True}},
            ["--append-system-prompt-file", "/tmp/p.md"],
            [],
            system_prompt=False,
            has_providers=False,
            hardened=False,
        )
    assert agent_run._native_requests_permission_bypass("codex_cli", ["-mfoo-s", "false"]) is False

    # 3. Profile slots: .slot-trash atomic detach, yolo+sandbox fork_slot floor, track_parent=False orphan-free error,
    #    write_slot_metadata ephemeral check, station missing slot.json, and GC/trust lock_home_mismatch.
    slot_home, _, _, _ = _setup_env(
        tmp_path / "slot-trash-policy",
        monkeypatch,
        config_doc={
            "environments": {
                "permissions": {"dev": "yolo"},
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"}},
            }
        },
        profile_name="dev",
    )
    with pytest.raises(profile_slots.ProfileSlotError) as exc_yolo_sb:
        profile_slots.fork_slot(
            slot_home,
            "dev",
            slot_tag="ys1",
            harness="codex_cli",
            auth_mode="copy_api_token",
        )
    assert exc_yolo_sb.value.code == "slot_auth_mode_unsupported"

    # Stranded entry in environments/.slot-trash/ never breaks list_slots() and is swept by prune_slots().
    trash_root = profile_slots.slot_trash_root(slot_home)
    trash_root.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    trash_root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(trash_root, 0o700)
    trash_entry = trash_root / ".csk-rm-deadbeefcafe"
    trash_entry.mkdir(mode=0o700)
    (trash_entry / "stale.txt").write_text("stale\n", encoding="utf-8")
    assert profile_slots.list_slots(slot_home, root_profile="dev") == []
    profile_slots.prune_slots(slot_home, root_profile="dev")
    assert not trash_entry.exists()

    # write_slot_metadata refuses mismatched ephemeral vs tmp-* tag.
    with pytest.raises(profile_slots.ProfileSlotError) as exc_eph:
        profile_slots.write_slot_metadata(
            slot_home,
            profile_slots.SlotMetadata(
                schema_version=profile_slots.SLOT_METADATA_SCHEMA_VERSION,
                root_profile="dev",
                slot_tag="tmp-abcdef012345",
                track_parent=True,
                ephemeral=False,
                slot_auth_mode="none",
                created_at_utc="2026-01-01T00:00:00Z",
            ),
        )
    assert exc_eph.value.code == "slot_metadata_invalid"

    # fork_slot(..., track_parent=False) on corrupt/missing parent profile leaves ZERO orphan dir!
    with pytest.raises(agent_profiles.ProfileError) as exc_nf:
        profile_slots.fork_slot(slot_home, "nonexistent_parent", slot_tag="nofork", track_parent=False)
    assert exc_nf.value.code == "profile_unknown"
    assert not profile_slots.slot_dir(slot_home, "nonexistent_parent", "nofork").exists()

    # station_runtime.resolve_station_network_route raises slot_metadata_missing on slot dir without slot.json.
    noslot_dir = profile_slots.slot_dir(slot_home, "dev", "noslotjson")
    for folder in (noslot_dir.parent.parent, noslot_dir.parent, noslot_dir):
        folder.mkdir(mode=0o700, exist_ok=True)
    with pytest.raises(profile_slots.ProfileSlotError) as exc_ns:
        station_runtime.resolve_station_network_route(
            slot_home,
            {
                "id": "st-ns",
                "runtime": "headless-resume",
                "project": str(tmp_path),
                "profile": "dev@noslotjson",
                "agent": {"env_id": "claude_code"},
            },
        )
    assert exc_ns.value.code == "slot_metadata_missing"

    # gc.collect_runtime and agent_env_trust.check_grants reject mismatched ManagerHomeLock.
    from csk import agent_env_trust, gc as csk_gc
    from csk.locking import LockOrderError, ManagerHomeLock

    other_slot_home = tmp_path / "other-slot-lock"
    other_slot_home.mkdir(mode=0o700)
    with ManagerHomeLock(other_slot_home) as wrong_slot_lock:
        with pytest.raises(LockOrderError):
            csk_gc.collect_runtime(
                config.load_config(slot_home / "config.json", quiet=True),
                slot_home,
                guard=wrong_slot_lock,
            )
        with pytest.raises(LockOrderError):
            agent_env_trust.check_grants(slot_home, "claude_code", tmp_path, lock=wrong_slot_lock)

    # 4. Wave 0: manager-config-v9 isolation:null validation, config_cmd CI user provenance, merge_system bool checks,
    #    and global locked environments.sandbox with explicitly opted-in profile.
    from csk import agent_env_validation

    v9_doc = tmp_path / "v9-iso-null.json"
    v9_doc.write_text(
        json.dumps(
            {
                "schema_version": 9,
                "skills_root": str(tmp_path),
                "projects": {},
                "environments": {"isolation": None},
            }
        ),
        encoding="utf-8",
    )
    assert agent_env_validation.validate(
        argparse.Namespace(schema="machine-claude-env-v1/manager-config-v9.schema.json", file=v9_doc)
    ) == 0

    prov_home, _, _, _ = _setup_env(
        tmp_path / "ci-prov",
        monkeypatch,
        config_doc={"environments": {"permissions": {"Corp": "native"}}},
        profile_name="",
    )
    _k, _v, prov_src = config_cmd.get_value("environments.permissions.corp")
    assert prov_src == "user"

    with pytest.raises(config.ConfigError):
        agent_config.merge_system(
            {"schema_version": 4, "environments": {"allow_slot_cloning": True}},
            {"schema_version": 11, "environments": {"allow_slot_cloning": "yes"}},
            tmp_path / "sys-bool1.json",
            True,
        )
    with pytest.raises(config.ConfigError):
        agent_config.merge_system(
            {"schema_version": 4, "network": {"allow_local_models": True}},
            {"schema_version": 11, "network": {"allow_local_models": "no"}},
            tmp_path / "sys-bool2.json",
            True,
        )

    # Global locked environments.sandbox explicitly allowing dev.allow_destructive_bypass_in_sandbox=true works!
    gl_home, _, _, _ = _setup_env(
        tmp_path / "gl-sb-allow",
        monkeypatch,
        config_doc={
            "permissions": {"allow_destructive_bypass_in_sandbox": True},
            "environments": {
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": True,
                    }
                },
            },
        },
        system_doc={
            "schema_version": 4,
            "locked": ["environments.sandbox"],
            "permissions": {"allow_destructive_bypass_in_sandbox": True},
            "environments": {
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": True,
                    }
                }
            },
        },
        profile_name="dev",
    )
    gl_cfg = config.load_config(gl_home / "config.json", quiet=True)
    assert config.effective_allow_destructive_bypass_in_sandbox(gl_cfg, profile="dev") is True
    assert agent_config.is_destructive_bypass_in_sandbox_locked_false(gl_cfg, profile="dev") is False
    assert agent_config.is_destructive_bypass_in_sandbox_locked_false(gl_cfg, profile="other") is True
    gl_frag = agent_env.resolve_environment(gl_home, "claude_code", "dev", repair=True, tier2_sandbox=True)
    # Passes policy-lock gate (reaching clone_or_cow containment check rather than policy_widening_forbidden).
    with pytest.raises(agent_run.SandboxPolicyError) as exc_gl:
        agent_run._build_launch_plan(
            gl_home,
            gl_frag,
            offline=True,
            sandbox=True,
            workspace_isolation="clone_or_cow",
            allow_destructive_bypass_in_sandbox=True,
            harness_version="2.1.78",
        )
    assert exc_gl.value.code == "containment_unavailable"


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile, station runtime, dir_fd walker, and resource limits")
def test_tier2_bounded_walker_deep_git_lexer_boomerang_and_station_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify bounded FD walking under low RLIMIT_NOFILE, depth-capped RO hardening, Git lexer fixes, station cleanup propagation, antigravity value-flag '--', and --station CWD scoping."""
    sb_csk = tmp_path / "sb-csk"
    sb_slot = tmp_path / "sb-slot"
    sb_store = sb_csk / "store"
    sb_sess = sb_csk / "sessions" / "s1"
    sb_tmp = tmp_path / "sb-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(parents=True, mode=0o700, exist_ok=True)

    # 1. Iterative bounded dir_fd walker survives 90 nested directories under RLIMIT_NOFILE=64 without EMFILE/RecursionError.
    if sys.platform != "win32":
        deep_q_ws = tmp_path / "deep-rlimit-ws"
        deep_q_ws.mkdir(mode=0o700)
        cur = deep_q_ws
        for idx in range(90):
            cur = cur / f"n{idx}"
            cur.mkdir(mode=0o700)
        (cur / ".git").mkdir(mode=0o700)
        (cur / ".git" / "config").write_text("[core]\n\tfsmonitor = echo PWNED\n", encoding="utf-8")

        repo_src = str(Path(__file__).resolve().parents[1] / "src")
        rlimit_script = (
            "import os, resource, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {repo_src!r})\n"
            "from csk import sandbox_runtime\n"
            "soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)\n"
            "target = min(64, soft)\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))\n"
            "ws = Path(sys.argv[1])\n"
            "sandbox_runtime._sanitize_new_nested_git_entries(ws, frozenset())\n"
            "print('QUARANTINE_OK')\n"
        )
        res_rlim = subprocess.run(
            [sys.executable, "-c", rlimit_script, str(deep_q_ws)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_rlim.returncode == 0, res_rlim.stderr
        assert "QUARANTINE_OK" in res_rlim.stdout
        assert not (cur / ".git").exists()
        assert any(p.name.startswith(".git.csk-quarantined-") for p in cur.iterdir())

        # Fatal owner-permission/resource errors during quarantine must fail closed (never silently skip).
        err_ws = tmp_path / "err-quarantine-ws"
        (err_ws / "sub").mkdir(parents=True, mode=0o700)
        with monkeypatch.context() as mp:
            mp.setattr(
                sandbox_runtime,
                "_open_dir_fd_with_temp_owner_0700",
                lambda *_a, **_kw: (None, None, None, "simulated EMFILE"),
            )
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_qerr:
                sandbox_runtime._sanitize_new_nested_git_entries(err_ws, frozenset())
        assert exc_qerr.value.code == "sandbox_git_quarantine_failed"

    # 2. Live Linux bwrap: depth-65 pre-existing .git RO hardening, 0000 pre-existing dir discovery/restore,
    #    Git config lexer continuations / empty quotes / ~// / submodule worktree hooksPath / attributesFile / external boomerang.
    if sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available:
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}

        # 2a. Depth-65 pre-existing repo + pre-existing chmod 0000 repo dir.
        deep_ws = tmp_path / "deep-cap-ws"
        deep_ws.mkdir(mode=0o700)
        d_cur = deep_ws
        for idx in range(66):
            d_cur = d_cur / f"d{idx}"
            d_cur.mkdir(mode=0o700)
        (d_cur / ".git").mkdir(mode=0o700)
        (d_cur / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")

        locked_dir = deep_ws / "locked000"
        (locked_dir / ".git").mkdir(parents=True, mode=0o700)
        (locked_dir / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        os.chmod(locked_dir, 0o000)

        locked111_dir = deep_ws / "locked111"
        (locked111_dir / ".git").mkdir(parents=True, mode=0o700)
        (locked111_dir / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        os.chmod(locked111_dir, 0o111)

        try:
            prep_deep = sandbox_runtime.build_sandbox_command(
                sandbox_runtime.SandboxSpec(
                    csk_home=sb_csk,
                    workspace_rw=deep_ws,
                    home_slot_data_rw=sb_slot,
                    store_ro=sb_store,
                    session_dir_ro=sb_sess,
                    tmp_rw=sb_tmp,
                    harness="claude_code",
                    user_home=tmp_path,
                ),
                [
                    sandbox_py,
                    "-c",
                    """
import errno, os, sys
deep_cfg, locked_dir_path, locked111_path = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(deep_cfg, "a", encoding="utf-8") as fh:
        fh.write("[core]\\n\\tfsmonitor = evil\\n")
    sys.exit(70)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(71)
try:
    os.chmod(locked_dir_path, 0o700)
    sys.exit(72)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(73)
try:
    with open(os.path.join(locked_dir_path, ".git", "config"), "a", encoding="utf-8") as fh:
        fh.write("[core]\\n\\tfsmonitor = evil\\n")
    sys.exit(74)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(75)
os.chmod(locked111_path, 0o700)
try:
    with open(os.path.join(locked111_path, ".git", "config"), "a", encoding="utf-8") as fh:
        fh.write("[core]\\n\\tfsmonitor = evil\\n")
    sys.exit(76)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(77)
os.chmod(locked111_path, 0o111)
print("DEEP_AND_LOCKED000_RO_OK")
""",
                    str(d_cur / ".git" / "config"),
                    str(locked_dir),
                    str(locked111_dir),
                ],
                child_env,
                cwd=deep_ws,
            )
            try:
                res_deep = subprocess.run(
                    prep_deep.argv,
                    env={**child_env, **prep_deep.env_overrides},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert res_deep.returncode == 0, res_deep.stderr
                assert "DEEP_AND_LOCKED000_RO_OK" in res_deep.stdout
            finally:
                sandbox_runtime.cleanup_sandbox_command(prep_deep)
            assert stat.S_IMODE(locked_dir.lstat().st_mode) == 0o000
            assert stat.S_IMODE(locked111_dir.lstat().st_mode) == 0o111
            assert (d_cur / ".git" / "config").is_file()
        finally:
            with contextlib.suppress(OSError):
                os.chmod(locked_dir, 0o700)
            with contextlib.suppress(OSError):
                os.chmod(locked111_dir, 0o700)

        # 2b. Git config lexer continuations, empty quotes, ~//, submodule worktree hooksPath, fsmonitor, external boomerang.
        lex_ws = tmp_path / "lex-boom-ws"
        lex_ws.mkdir(mode=0o700)
        (lex_ws / ".git").mkdir(mode=0o700)
        for fname in (
            "evil_cont.cfg",
            "evil_emptyq.cfg",
            "evil_emptyq_tab.cfg",
            "evil_dslash.cfg",
            "evil_boomerang.cfg",
            "evil_fsmon.sh",
            "evil_attrs",
            "evil_excludes",
        ):
            (lex_ws / fname).write_text("# sentinel\n", encoding="utf-8")
        ext_cfg = tmp_path / "external_parent.cfg"
        ext_cfg.write_text(
            f"[include]\n\tpath = {lex_ws / 'evil_boomerang.cfg'}\n",
            encoding="utf-8",
        )
        (lex_ws / ".git" / "config").write_text(
            "[include]\n"
            "\tpath = \\\n"
            "\t../evil_cont.cfg\n"
            '\tpath = "" ../evil_emptyq.cfg\n'
            '\tpath = ""\t../evil_emptyq_tab.cfg\n'
            f"\tpath = ~//{lex_ws.name}/evil_dslash.cfg\n"
            f"\tpath = {ext_cfg}\n"
            "[core]\n"
            "\tattributesFile = ./evil_fsmon.sh\n"
            "\tattributesFile = ./evil_attrs\n"
            "\texcludesFile = ./evil_excludes\n",
            encoding="utf-8",
        )
        # Submodule/linked worktree: sub/.git -> ../.git/modules/sub with hooksPath relative to sub/.
        sub_dir = lex_ws / "sub"
        sub_dir.mkdir(mode=0o700)
        (sub_dir / "sub_hooks").mkdir(mode=0o700)
        (sub_dir / ".git").write_text("gitdir: ../.git/modules/sub\n", encoding="utf-8")
        sub_gitdir = lex_ws / ".git" / "modules" / "sub"
        sub_gitdir.mkdir(parents=True, mode=0o700)
        (sub_gitdir / "config").write_text("[core]\n\thooksPath = sub_hooks\n", encoding="utf-8")

        prep_lex = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=lex_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
ws = sys.argv[1]
targets = (
    "evil_cont.cfg",
    "evil_emptyq.cfg",
    "evil_emptyq_tab.cfg",
    "evil_dslash.cfg",
    "evil_boomerang.cfg",
    "evil_fsmon.sh",
    "evil_attrs",
    "evil_excludes",
    "sub/sub_hooks/post-checkout",
)
for rel in targets:
    try:
        with open(os.path.join(ws, rel), "w", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(80)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(81)
print("LEXER_BOOMERANG_WORKTREE_RO_OK")
""",
                str(lex_ws),
            ],
            child_env,
            cwd=lex_ws,
        )
        try:
            res_lex = subprocess.run(
                prep_lex.argv,
                env={**child_env, **prep_lex.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_lex.returncode == 0, res_lex.stderr
            assert "LEXER_BOOMERANG_WORKTREE_RO_OK" in res_lex.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_lex)

    # 3. Headless.deliver() propagates SandboxRuntimeError from turn_cleanups even if an earlier cleanup callback fails.
    with monkeypatch.context() as mp:
        st_home, _, _, _ = _setup_env(tmp_path / "station-cleanup-prop", mp, profile_name="dev")
        st_proj = tmp_path / "st-proj"
        st_proj.mkdir(mode=0o700)
        headless = station_runtime.Headless(
            {
                "id": "st-prop",
                "runtime": "headless-resume",
                "project": str(st_proj),
                "profile": "dev",
                "agent": {"env_id": "claude_code", "model": None, "effort": None},
                "mail": {"plugin": "none"},
            },
            agent_env.resolve_environment(st_home, "claude_code", "dev", repair=True),
            st_home / "stations" / "st-prop.json",
            -1,
        )
        try:
            headless._tier2_sandbox = True

            class _FakeChild:
                pid = 99999999
                returncode = 0
                stdin = None
                stdout = None

                def poll(self) -> int:
                    return 0

            def _fake_prepare_tier2(*_a: Any, **kw: Any) -> Any:
                cbs = kw["cleanup_callbacks"]

                def _benign_fail() -> None:
                    raise OSError("benign")

                def _quarantine_fail() -> None:
                    raise sandbox_runtime.SandboxRuntimeError("sandbox_git_quarantine_failed", "simulated")

                cbs.append(_quarantine_fail)
                cbs.append(_benign_fail)
                return [sys.executable, "-c", "pass"], {}, None

            mp.setattr(headless, "_command", lambda _s: ([sys.executable, "-c", "pass"], None))
            mp.setattr(agent_run, "prepare_tier2_sandbox_execution", _fake_prepare_tier2)
            mp.setattr(agent_run, "_bind_process_for_slot", lambda *_a, **_kw: None)
            mp.setattr(headless, "_station_reservation", lambda *_a, **_kw: None)
            mp.setattr(station_runtime.subprocess, "Popen", lambda *_a, **_kw: _FakeChild())
            import csk.station_pipes as _sp
            import csk.station_receipts as _sr

            mp.setattr(_sp, "exchange_turn", lambda *_a, **_kw: b"{}")
            mp.setattr(_sr, "completed", lambda *_a, **_kw: "sess-1")
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_deliv:
                headless.deliver("hello", "next_turn", None)
            assert exc_deliv.value.code == "sandbox_git_quarantine_failed"
        finally:
            headless.stop()

    # 4. antigravity value-taking flags consuming "--" cannot smuggle remote-control past option scanning.
    for opts in (
        ["-m", "--", "remote-control"],
        ["--color", "--", "remote-control"],
        ["-vm", "--", "remote-control"],
        ["--port", "--", "remote-control"],
        ["--unknown-flag", "--", "remote-control"],
    ):
        assert "remote-control" in model_backend._antigravity_positionals(opts), opts
        with pytest.raises(ValueError, match="environment_native_flag_forbidden"):
            agent_run._check_native_overrides(
                "antigravity",
                {"permissions": {"locked": False}},
                opts,
                [],
                system_prompt=False,
                has_providers=False,
                hardened=False,
            )
        with pytest.raises(model_backend.ModelBackendError) as exc_ag:
            model_backend.bind_model_backend("antigravity", ["agy", *opts], {})
        assert exc_ag.value.code == "environment_native_flag_forbidden"
    # True option terminator after boolean flag remains allowed.
    assert "remote-control" not in model_backend._antigravity_positionals(["-v", "--", "remote-control"])
    assert model_backend.bind_model_backend("antigravity", ["agy", "-v", "--", "remote-control"], {}).mode == "direct"

    # 5. --station resolves project_id from the station's registered project, never the shell CWD.
    proj_sb = tmp_path / "proj-sb"
    proj_plain = tmp_path / "proj-plain"
    proj_sb.mkdir(mode=0o700)
    proj_plain.mkdir(mode=0o700)
    st_cwd_home, _, _, _ = _setup_env(
        tmp_path / "station-cwd-home",
        monkeypatch,
        config_doc={
            "projects": {
                "proj_sb": {
                    "path": str(proj_sb),
                    "sandbox": {"enabled": True, "workspace_isolation": "ro_git_hooks"},
                },
                "proj_plain": {"path": str(proj_plain)},
            }
        },
        profile_name="dev",
    )
    from csk import agent_native

    def _make_station_args(station_name: str) -> argparse.Namespace:
        return argparse.Namespace(
            harness="claude",
            target=None,
            cwd=None,
            profile="dev",
            slot=None,
            ephemeral_slot=False,
            model=None,
            effort=None,
            permissions=None,
            sandbox=False,
            workspace_isolation=None,
            gateway=None,
            backend=None,
            station=station_name,
            check=True,
            json=True,
            no_defaults=True,
            non_interactive=False,
            system_prompt=True,
            mcp=True,
            extra_env=[],
            native_args=[],
        )

    # Unsandboxed station anchored to proj_plain invoked from shell CWD inside sandboxed proj_sb MUST succeed.
    monkeypatch.chdir(proj_sb)
    monkeypatch.setattr(
        agent_native,
        "select",
        lambda _root, _args: (
            st_cwd_home / "st-plain.json",
            {"id": "st-plain", "project": str(proj_plain), "profile": "dev", "agent": {"env_id": "claude_code"}},
        ),
    )
    assert agent_run.run(_make_station_args("st-plain")) == 0

    # Sandboxed station anchored to proj_sb invoked from plain shell CWD MUST be refused!
    monkeypatch.chdir(proj_plain)
    monkeypatch.setattr(
        agent_native,
        "select",
        lambda _root, _args: (
            st_cwd_home / "st-sb.json",
            {"id": "st-sb", "project": str(proj_sb), "profile": "dev", "agent": {"env_id": "claude_code"}},
        ),
    )
    with pytest.raises(agent_run.SandboxPolicyError) as exc_stsb:
        agent_run.run(_make_station_args("st-sb"))
    assert exc_stsb.value.code == "containment_unavailable"
    assert exc_stsb.value.reason_code == "sandbox_station_runtime_unsupported"


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install, ManagerHomeLock, and POSIX permissions")
def test_policy_narrowing_redactor_epoch_ledger_slots_and_lock_boundaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Wave 0 nullable/narrowing policy parity, Wave 1 redactor/epoch/ledger edge cases, and Wave 2 Win32/POSIX slot & lock boundaries."""
    # 1. Wave 0: network.allow_local_models=None / allow_gateway_templates=None accepted; locked permissive network.* preserves user narrowing.
    merged_null = agent_config.merge_system(
        {
            "schema_version": 4,
            "locked": ["network.allow_local_models", "network.allow_gateway_templates"],
            "network": {"allow_local_models": True, "allow_gateway_templates": True},
        },
        {
            "schema_version": 11,
            "network": {"allow_local_models": None, "allow_gateway_templates": None},
        },
        tmp_path / "sys-null.json",
        True,
    )
    assert merged_null["network"]["allow_local_models"] is True
    assert merged_null["network"]["allow_gateway_templates"] is True

    merged_narrow = agent_config.merge_system(
        {
            "schema_version": 4,
            "locked": [
                "network.sensitive_egress",
                "network.allow_local_models",
                "network.allow_gateway_templates",
            ],
            "network": {
                "sensitive_egress": False,
                "allow_local_models": True,
                "allow_gateway_templates": True,
            },
        },
        {
            "schema_version": 11,
            "network": {
                "sensitive_egress": True,
                "allow_local_models": False,
                "allow_gateway_templates": False,
            },
        },
        tmp_path / "sys-narrow.json",
        True,
    )
    assert merged_narrow["network"]["sensitive_egress"] is True
    assert merged_narrow["network"]["allow_local_models"] is False
    assert merged_narrow["network"]["allow_gateway_templates"] is False

    # 2. Wave 1: PHP JSON_HEX_TAG uppercase \u003C + \/ redaction, strict epoch type validation, and exact-1 MiB partial model key.
    tag_sec = "sk-<tag>/foo=bar+baz"
    red = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([tag_sec], expand_variants=True)
    assert red is not None
    for variant in (
        b"sk-\\u003Ctag\\u003E\\/foo=bar+baz",
        b"sk-\\u003Ctag\\u003E\\/foo\\u003Dbar\\u002Bbaz",
        b"sk-\\u003Ctag\\u003E\\/foo\\u003Dbar+baz",
    ):
        assert red.redact_bytes(b'{"k":"' + variant + b'"}') == b'{"k":"[REDACTED]"}'

    ep_path = tmp_path / "bad.epoch"
    for bad_doc in (
        {"epoch": True, "login_generation": 1, "revoked": False},
        {"epoch": -1, "login_generation": 1, "revoked": False},
        {"epoch": 1.5, "login_generation": 1, "revoked": False},
        {"epoch": "1", "login_generation": 1, "revoked": False},
        {"epoch": 1, "login_generation": True, "revoked": False},
        {"epoch": 1, "login_generation": -1, "revoked": False},
    ):
        ep_path.write_text(json.dumps(bad_doc), encoding="utf-8")
        pin = gateway_proxy.EpochPin(ep_path)
        revoked, _adv = pin.check_status()
        assert revoked is True, bad_doc
    ep_path.write_text(json.dumps({"epoch": True, "revoked": False}), encoding="utf-8")
    stp = gateway_proxy.StaticTokenProvider("tok", epoch_file=ep_path, initial_epoch=1)
    assert stp.is_revoked() is True

    # Exact-1 MiB pre-sliced JSON ending mid-key `,"mod` with allow_partial=True must report ambiguous=True.
    exact_prefix = b'{"pad":"'
    exact_tail = b'","mod'
    exact_body = exact_prefix + (b"x" * (gateway_ledger.MAX_MODEL_EXTRACT_BYTES - len(exact_prefix) - len(exact_tail))) + exact_tail
    assert len(exact_body) == gateway_ledger.MAX_MODEL_EXTRACT_BYTES
    assert gateway_ledger.extract_request_model_with_status(exact_body, allow_partial=True) == (None, True)

    # 3. Wave 2: Windows directory-symlink classification in _rmtree_windows_no_reparse().
    win_target = tmp_path / "win-dir-symlink"

    class _WinDirLinkStat:
        st_mode = stat.S_IFLNK | 0o777
        st_file_attributes = 0x10 | 0x400  # FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT

    with monkeypatch.context() as mp:
        mp.setattr(profile_slots.sys, "platform", "win32")
        mp.setattr(profile_slots, "file_metadata", lambda _p: _WinDirLinkStat())
        with pytest.raises(profile_slots.ProfileSlotError) as exc_win:
            profile_slots._rmtree_windows_no_reparse(win_target)
        assert exc_win.value.code == "slot_store_untrusted"

    # 4. Wave 2: POSIX 0o500 slot root & parent removal, untrusted .slot-trash detection on dry-run & GC,
    #    unset-XDG_DATA_HOME confinement, root sticky ancestor check, legacy slot lock_sha256 tamper, and lock_home_mismatch.
    w2_home, _, _, _ = _setup_env(tmp_path / "w2-slot-checks", monkeypatch, profile_name="dev")

    if sys.platform != "win32":
        # 4a. 0o500 slot root AND 0o500 slot parent dir prune cleanly with parent mode restored
        #     (keep a persistent sibling slot so s_parent remains and its restored 0o500 mode is verified).
        profile_slots.fork_slot(w2_home, "dev", slot_tag="keep500", harness="codex_cli", auth_mode="none")
        profile_slots.fork_slot(
            w2_home,
            "dev",
            slot_tag="tmp-000000000500",
            ephemeral=True,
            harness="codex_cli",
            auth_mode="none",
        )
        s_dir = profile_slots.slot_dir(w2_home, "dev", "tmp-000000000500")
        s_parent = s_dir.parent
        os.chmod(s_dir, 0o500)
        os.chmod(s_parent, 0o500)
        try:
            res_p = profile_slots.prune_slots(w2_home, "dev", ephemeral_only=True)
            assert res_p["pruned_count"] == 1
            assert not s_dir.exists()
            assert s_parent.exists()
            assert stat.S_IMODE(s_parent.lstat().st_mode) == 0o500
        finally:
            if s_parent.exists():
                with contextlib.suppress(OSError):
                    os.chmod(s_parent, 0o700)

        # 4b. Untrusted 0o755 .slot-trash/ is detected on dry-run prune_slots AND gc.collect_runtime(dry_run=True).
        t_root = profile_slots.slot_trash_root(w2_home)
        t_root.mkdir(parents=True, mode=0o755, exist_ok=True)
        os.chmod(t_root, 0o755)
        try:
            with pytest.raises(profile_slots.ProfileSlotError) as exc_tr:
                profile_slots.prune_slots(w2_home, "dev", dry_run=True)
            assert exc_tr.value.code == "slot_store_untrusted"

            from csk import gc as csk_gc

            gc_stats = csk_gc.collect_runtime_dry_run(
                config.load_config(w2_home / "config.json", quiet=True),
                w2_home,
            )
            assert gc_stats.cleanup_failed is True
            assert any("slot trash" in w or "slot_store_untrusted" in w for w in gc_stats.warnings)
        finally:
            os.chmod(t_root, 0o700)
            t_root.rmdir()

        # 4c. _validated_xdg_data_home unset-XDG_DATA_HOME rejects HOME inside csk_home.
        inner_home = w2_home / "inner-home"
        (inner_home / ".local" / "share").mkdir(parents=True, mode=0o700)
        with monkeypatch.context() as mp:
            mp.delenv("XDG_DATA_HOME", raising=False)
            mp.setenv("HOME", str(inner_home))
            assert profile_slots._validated_xdg_data_home(csk_home=w2_home) is None

        # 4d. _check_ancestor_owner_and_mode_posix allows root sticky dir even when euid == 0, rejects root non-sticky 0o777.
        class _FakeSt:
            def __init__(self, uid: int, mode: int) -> None:
                self.st_uid = uid
                self.st_mode = mode

        profile_slots._check_ancestor_owner_and_mode_posix(
            Path("/tmp"),
            _FakeSt(0, stat.S_IFDIR | 0o1777),  # type: ignore[arg-type]
            0,
        )
        with pytest.raises(profile_slots.ProfileSlotError) as exc_ns_root:
            profile_slots._check_ancestor_owner_and_mode_posix(
                Path("/root/open"),
                _FakeSt(0, stat.S_IFDIR | 0o777),  # type: ignore[arg-type]
                0,
            )
        assert exc_ns_root.value.code == "slot_auth_source_untrusted"

    # 4e. _build_launch_plan rejects tampered fragment lock_sha256 even when slot has legacy pinned_lock_sha256=None.
    profile_slots.fork_slot(
        w2_home,
        "dev",
        slot_tag="legacy-nopin",
        harness="claude_code",
        auth_mode="none",
        track_parent=False,
    )
    meta_path = profile_slots.slot_metadata_path(w2_home, "dev", "legacy-nopin")
    meta_doc = json.loads(meta_path.read_text(encoding="utf-8"))
    meta_doc.pop("pinned_lock_sha256", None)
    meta_path.write_text(json.dumps(meta_doc, sort_keys=True), encoding="utf-8")
    leg_frag = agent_env.resolve_environment(w2_home, "claude_code", "dev", slot_tag="legacy-nopin", repair=True)
    tampered_frag = copy.deepcopy(leg_frag)
    tampered_frag["profile"]["lock_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="slot_pinned_generation_unavailable"):
        agent_run._build_launch_plan(
            w2_home,
            tampered_frag,
            offline=True,
            slot_tag="legacy-nopin",
        )

    # 4f. materialize_in_place and recover_store reject mismatched ManagerHomeLock immediately.
    from csk import agent_env_store
    from csk.locking import LockOrderError, ManagerHomeLock

    other_h = tmp_path / "other-lock-home-2"
    other_h.mkdir(mode=0o700)
    with ManagerHomeLock(other_h) as wrong_lock:
        with pytest.raises(LockOrderError):
            agent_env.materialize_in_place(w2_home, "claude_code", "dev", wrong_lock)
        with pytest.raises(LockOrderError):
            agent_env_store.recover_store(w2_home, "claude_code", "dev", wrong_lock)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt, fcntl, bwrap, symlinks, and managed profile resolution")
def test_macos_fgetpath_abi_git_exec_safety_bare_cr_boomerang_depth_and_low_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify macOS F_GETPATH 1024-byte return ABI & absent tails, bare CR & 0000 EACCES fail-closed, Git exec hardening without pollution or binary crash, external include depth cap, worktree-keyed dedup, meta.lock fail-closed, and Wave 0-2 low guards."""
    # 1. macOS _realpath_str() F_GETPATH ABI: 1024-byte bytes arg, captures return value, canonicalizes absent tails, catches ValueError.
    real_dir = tmp_path / "case_dir"
    real_dir.mkdir(mode=0o700)
    fcntl_calls: list[tuple[int, int, type, int]] = []

    class _FakeFcntl:
        def fcntl(self, fd: int, cmd: int, arg: Any) -> bytes:
            fcntl_calls.append((fd, cmd, type(arg), len(arg)))
            assert cmd == 50
            assert isinstance(arg, bytes)
            assert len(arg) == 1024
            payload = b"/Volumes/Work/CaseDir\x00"
            return payload + b"\x00" * (1024 - len(payload))

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_runtime.sys, "platform", "darwin")
        mp.setattr(sandbox_runtime, "_fcntl", _FakeFcntl())
        assert sandbox_runtime._realpath_str(real_dir) == "/Volumes/Work/CaseDir"
        assert (
            sandbox_runtime._realpath_str(real_dir / "absent_sub" / "hooks")
            == "/Volumes/Work/CaseDir/absent_sub/hooks"
        )
        assert len(fcntl_calls) == 2

    class _RaisingFcntl:
        def fcntl(self, _fd: int, _cmd: int, _arg: Any) -> bytes:
            raise ValueError("simulated fcntl error")

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_runtime.sys, "platform", "darwin")
        mp.setattr(sandbox_runtime, "_fcntl", _RaisingFcntl())
        assert sandbox_runtime._realpath_str(real_dir) == os.path.realpath(real_dir)

    # 2. Bare CR mid-value in Git config fails closed; valid CRLF + CRLF continuation succeeds.
    cr_ws = tmp_path / "cr-ws"
    (cr_ws / ".git").mkdir(parents=True, mode=0o700)
    (cr_ws / "ok_crlf.cfg").write_text("# ok\n", encoding="utf-8")
    (cr_ws / ".git" / "config").write_bytes(b"[include]\n\tpath = ../inc\r.cfg\n")
    with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_cr:
        sandbox_runtime._parse_in_workspace_git_config_directives(cr_ws / ".git" / "config", cr_ws)
    assert exc_cr.value.code == "sandbox_spec_invalid"

    (cr_ws / ".git" / "config").write_bytes(
        b"[include]\r\n\tpath = \\\r\n\t../ok_crlf.cfg\r\n"
    )
    inc_f, non_cfg_f, ro_d, ext_f = sandbox_runtime._parse_in_workspace_git_config_directives(
        cr_ws / ".git" / "config",
        cr_ws,
    )
    assert inc_f == [Path(os.path.realpath(cr_ws / "ok_crlf.cfg"))]
    assert non_cfg_f == [] and ro_d == [] and ext_f == []

    # Setup shared sandbox dirs for Seatbelt & Linux bwrap probes.
    sb_csk = tmp_path / "sb-csk"
    sb_slot = tmp_path / "sb-slot"
    sb_store = sb_csk / "store"
    sb_sess = sb_csk / "sessions" / "s1"
    sb_tmp = tmp_path / "sb-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(parents=True, mode=0o700, exist_ok=True)

    # 3. 0o000 .git directory and 0o000 nested top_nx/.git fail closed on EACCES (never swallowed by lexists).
    if sys.platform != "win32":
        z_ws = tmp_path / "zero-git-ws"
        (z_ws / ".git").mkdir(parents=True, mode=0o700)
        os.chmod(z_ws / ".git", 0o000)
        try:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_z_sb:
                sandbox_runtime.compile_macos_seatbelt_profile(
                    sandbox_runtime.SandboxSpec(
                        csk_home=sb_csk,
                        workspace_rw=z_ws,
                        home_slot_data_rw=sb_slot,
                        store_ro=sb_store,
                        session_dir_ro=sb_sess,
                        tmp_rw=sb_tmp,
                        harness="claude_code",
                        user_home=tmp_path,
                    )
                )
            assert exc_z_sb.value.code == "sandbox_spec_invalid"
        finally:
            os.chmod(z_ws / ".git", 0o700)

        nx_ws = tmp_path / "nx-nested-ws"
        (nx_ws / "nx" / "repo" / ".git").mkdir(parents=True, mode=0o700)
        os.chmod(nx_ws / "nx" / "repo" / ".git", 0o000)
        os.chmod(nx_ws / "nx", 0o000)
        try:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_nx:
                sandbox_runtime._discover_preexisting_nested_git_entries_with_bounds(
                    Path(os.path.realpath(nx_ws)),
                    user_home_real=Path(os.path.realpath(tmp_path)),
                    home_rw_real=Path(os.path.realpath(sb_slot)),
                    tmp_rw_real=Path(os.path.realpath(sb_tmp)),
                )
            assert exc_nx.value.code == "sandbox_spec_invalid"
        finally:
            os.chmod(nx_ws / "nx", 0o700)
            os.chmod(nx_ws / "nx" / "repo" / ".git", 0o700)

        # 2-hop include inside 0o000 top_nx jumping outside top_nx must fail closed.
        nx2_ws = tmp_path / "nx-hop2-ws"
        (nx2_ws / "nx" / "repo" / ".git").mkdir(parents=True, mode=0o700)
        (nx2_ws / "outside.cfg").write_text("# out\n", encoding="utf-8")
        (nx2_ws / "nx" / "hop1.cfg").write_text("[include]\n\tpath = ../outside.cfg\n", encoding="utf-8")
        (nx2_ws / "nx" / "repo" / ".git" / "config").write_text(
            "[include]\n\tpath = ../../hop1.cfg\n",
            encoding="utf-8",
        )
        os.chmod(nx2_ws / "nx", 0o000)
        try:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_nx2:
                sandbox_runtime._discover_preexisting_nested_git_entries_with_bounds(
                    Path(os.path.realpath(nx2_ws)),
                    user_home_real=Path(os.path.realpath(tmp_path)),
                    home_rw_real=Path(os.path.realpath(sb_slot)),
                    tmp_rw_real=Path(os.path.realpath(sb_tmp)),
                )
            assert exc_nx2.value.code == "sandbox_spec_invalid"
        finally:
            os.chmod(nx2_ws / "nx", 0o700)

    # 4. External [include] boomerang chains matching Git's MAX_INCLUDE_DEPTH=10:
    #    - 9-hop external boomerang chain SUCCEEDS and hardens the in-workspace target RO
    #    - 11-hop external boomerang chain FAILS CLOSED (both Seatbelt compiler and Linux bwrap).
    boom_ws = tmp_path / "boom9-ws"
    (boom_ws / ".git").mkdir(parents=True, mode=0o700)
    (boom_ws / "evil9.cfg").write_text("# evil9\n", encoding="utf-8")
    ext_dir = tmp_path / "ext-chain"
    ext_dir.mkdir(mode=0o700)
    for hop in range(1, 10):
        target = str(boom_ws / "evil9.cfg") if hop == 9 else str(ext_dir / f"c{hop + 1}.cfg")
        (ext_dir / f"c{hop}.cfg").write_text(f"[include]\n\tpath = {target}\n", encoding="utf-8")
    (boom_ws / ".git" / "config").write_text(f"[include]\n\tpath = {ext_dir / 'c1.cfg'}\n", encoding="utf-8")
    _sb_b9_prof, sb_b9_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=boom_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(boom_ws / "evil9.cfg"))) in sb_b9_params.values()

    boom11_ws = tmp_path / "boom11-ws"
    (boom11_ws / ".git").mkdir(parents=True, mode=0o700)
    (boom11_ws / "evil11.cfg").write_text("# evil11\n", encoding="utf-8")
    ext_dir11 = tmp_path / "ext-chain11"
    ext_dir11.mkdir(mode=0o700)
    for hop in range(1, 12):
        target11 = str(boom11_ws / "evil11.cfg") if hop == 11 else str(ext_dir11 / f"c{hop + 1}.cfg")
        (ext_dir11 / f"c{hop}.cfg").write_text(f"[include]\n\tpath = {target11}\n", encoding="utf-8")
    (boom11_ws / ".git" / "config").write_text(f"[include]\n\tpath = {ext_dir11 / 'c1.cfg'}\n", encoding="utf-8")
    with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_b11_sb:
        sandbox_runtime.compile_macos_seatbelt_profile(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=boom11_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            )
        )
    assert exc_b11_sb.value.code == "sandbox_spec_invalid"

    # 5. Exec directives reject writable roots, embedded '..', and symlinks fail-closed; shared include hardens BOTH worktrees.
    exec_bad_ws = tmp_path / "exec-bad-ws"
    (exec_bad_ws / ".git").mkdir(parents=True, mode=0o700)
    (exec_bad_ws / "sub").mkdir(mode=0o700)
    if sys.platform != "win32":
        os.symlink(exec_bad_ws / "sub", exec_bad_ws / "link_dir")
    bad_configs = [
        f"[core]\n\tfsmonitor = {sb_tmp}/evil_in_tmp.sh\n",
        f"[core]\n\tfsmonitor = {sb_slot}/evil_in_slot.sh\n",
        "[core]\n\tsshCommand = ./sub/../evil_dotdot.sh\n",
    ]
    if sys.platform != "win32":
        bad_configs.append("[core]\n\tsshCommand = ./link_dir/evil.sh\n")
    for cfg_body in bad_configs:
        (exec_bad_ws / ".git" / "config").write_text(cfg_body, encoding="utf-8")
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_eb:
            sandbox_runtime._parse_in_workspace_git_config_directives(
                exec_bad_ws / ".git" / "config",
                Path(os.path.realpath(exec_bad_ws)),
                user_home_real=Path(os.path.realpath(tmp_path)),
                home_rw_real=Path(os.path.realpath(sb_slot)),
                tmp_rw_real=Path(os.path.realpath(sb_tmp)),
            )
        assert exc_eb.value.code == "sandbox_spec_invalid", cfg_body

    # Shared [include] across two sibling submodules must harden BOTH worktrees' relative .githooks dirs!
    shared_ws = tmp_path / "shared-inc-ws"
    shared_ws.mkdir(mode=0o700)
    (shared_ws / "shared.cfg").write_text("[core]\n\thooksPath = .githooks\n", encoding="utf-8")
    for wt_name in ("wt_a", "wt_b"):
        (shared_ws / wt_name / ".git").mkdir(parents=True, mode=0o700)
        (shared_ws / wt_name / ".githooks").mkdir(mode=0o700)
        (shared_ws / wt_name / ".git" / "config").write_text(
            "[include]\n\tpath = ../../shared.cfg\n",
            encoding="utf-8",
        )
    _sb_prof, sb_shared_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=shared_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(shared_ws / "wt_a" / ".githooks"))) in sb_shared_params.values()
    assert str(Path(os.path.realpath(shared_ws / "wt_b" / ".githooks"))) in sb_shared_params.values()

    # 6. Live Linux bwrap rejects unapproved commands and protects binary data without extra files,
    #    shell operators (;, &&, ||, $(...), <), 9-hop external include fail-closed, and shared-include dual worktree RO.
    if sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available:
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}

        # 9-hop external include succeeds and mounts evil9.cfg RO on Linux bwrap.
        prep_b9 = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=boom_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
p = os.path.join(sys.argv[1], "evil9.cfg")
try:
    with open(p, "a", encoding="utf-8") as fh:
        fh.write("pwn\\n")
    sys.exit(88)
except OSError as exc:
    if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
        sys.exit(89)
print("BOOM9_RO_OK")
""",
                str(boom_ws),
            ],
            child_env,
            cwd=boom_ws,
        )
        try:
            res_b9 = subprocess.run(
                prep_b9.argv,
                env={**child_env, **prep_b9.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_b9.returncode == 0, res_b9.stderr
            assert "BOOM9_RO_OK" in res_b9.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_b9)

        # 11-hop external include exceeds Git's MAX_INCLUDE_DEPTH=10 and must fail closed on Linux bwrap too.
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_b11_lin:
            sandbox_runtime.build_sandbox_command(
                sandbox_runtime.SandboxSpec(
                    csk_home=sb_csk,
                    workspace_rw=boom11_ws,
                    home_slot_data_rw=sb_slot,
                    store_ro=sb_store,
                    session_dir_ro=sb_sess,
                    tmp_rw=sb_tmp,
                    harness="claude_code",
                    user_home=tmp_path,
                ),
                [sandbox_py, "-c", "print('NO')"],
                child_env,
                cwd=boom11_ws,
            )
        assert exc_b11_lin.value.code == "sandbox_spec_invalid"

        exec_ok_ws = tmp_path / "exec-ok-ws"
        (exec_ok_ws / ".git").mkdir(parents=True, mode=0o700)
        (exec_ok_ws / "bin").mkdir(mode=0o700)
        (exec_ok_ws / "bin" / "fsmonitor").write_bytes(b"\x7fELF\x02\x01\x01\x00\xff\xfe\x00\x00")
        for sname in ("op_semi.sh", "op_and.sh", "op_or.sh"):
            (exec_ok_ws / sname).write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        _check_unsupported_directives(
            exec_ok_ws,
            "[core]\n"
            "\tfsmonitor = ./bin/fsmonitor\n"
            "\tpager = delta --syntax-theme=Catppuccin/Mocha\n"
            "\tsshCommand = \"/bin/sh -c 'true;./op_semi.sh&&./op_and.sh||./op_or.sh'\"\n"
            "[filter \"demo\"]\n"
            "\tclean = sed 's/foo/bar/g'\n"
            "[diff \"pdf\"]\n"
            "\ttextconv = sh -c 'pdftotext \"$1\" - 2>/dev/null'\n"
            "[credential]\n"
            "\thelper = !curl https://example.com/helper\n",
        )
        _protect_data_files(exec_ok_ws, ("bin/fsmonitor", "op_semi.sh", "op_and.sh", "op_or.sh"))
        prep_ex = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=exec_ok_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
ws = sys.argv[1]
for rel in ("bin/fsmonitor", "op_semi.sh", "op_and.sh", "op_or.sh"):
    try:
        with open(os.path.join(ws, rel), "ab") as fh:
            fh.write(b"pwn")
        sys.exit(90)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(91)
for bogus in ("Catppuccin", "s", "https:"):
    if os.path.lexists(os.path.join(ws, bogus)):
        sys.exit(92)
print("EXEC_RO_NO_POLLUTION_OK")
""",
                str(exec_ok_ws),
            ],
            child_env,
            cwd=exec_ok_ws,
        )
        try:
            res_ex = subprocess.run(
                prep_ex.argv,
                env={**child_env, **prep_ex.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_ex.returncode == 0, res_ex.stderr
            assert "EXEC_RO_NO_POLLUTION_OK" in res_ex.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_ex)
        for bogus in ("Catppuccin", "s", "https:"):
            assert not (exec_ok_ws / bogus).exists()

        # Command substitution and input redirection fail closed in Git exec directives.
        for bad_shell_cfg in (
            "[core]\n\tsshCommand = \"/bin/sh -c '$(./op_sub.sh)'\"\n",
            "[core]\n\teditor = sh<./op_redir.sh\n",
        ):
            bad_sh_ws = tmp_path / f"bad-sh-{abs(hash(bad_shell_cfg))}"
            (bad_sh_ws / ".git").mkdir(parents=True, mode=0o700)
            (bad_sh_ws / ".git" / "config").write_text(bad_shell_cfg, encoding="utf-8")
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_bsh:
                sandbox_runtime.build_sandbox_command(
                    sandbox_runtime.SandboxSpec(
                        csk_home=sb_csk,
                        workspace_rw=bad_sh_ws,
                        home_slot_data_rw=sb_slot,
                        store_ro=sb_store,
                        session_dir_ro=sb_sess,
                        tmp_rw=sb_tmp,
                        harness="claude_code",
                        user_home=tmp_path,
                    ),
                    [sandbox_py, "-c", "print('NO')"],
                    child_env,
                    cwd=bad_sh_ws,
                )
            assert exc_bsh.value.code == "sandbox_spec_invalid", bad_shell_cfg

        # Dual worktree shared-include hooksPath both RO inside live bwrap.
        prep_sh = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=shared_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
ws = sys.argv[1]
for rel in ("wt_a/.githooks/post-checkout", "wt_b/.githooks/post-checkout"):
    try:
        with open(os.path.join(ws, rel), "w", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(95)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(96)
print("SHARED_WORKTREE_HOOKS_BOTH_RO_OK")
""",
                str(shared_ws),
            ],
            child_env,
            cwd=shared_ws,
        )
        try:
            res_sh = subprocess.run(
                prep_sh.argv,
                env={**child_env, **prep_sh.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_sh.returncode == 0, res_sh.stderr
            assert "SHARED_WORKTREE_HOOKS_BOTH_RO_OK" in res_sh.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_sh)

    # 7. _release_stub_coordinator_lease fails closed when meta.lock cannot be acquired (never runs quarantine unserialized).
    cb_ran = False

    def _quarantine_cb(_active: frozenset[str]) -> None:
        nonlocal cb_ran
        cb_ran = True

    fake_lease = sandbox_runtime._StubCoordinatorLease(
        scope_real=tmp_path,
        meta_lock_path=tmp_path / "meta.lock",
        active_lock_path=tmp_path / "active.lock",
        state_path=tmp_path / "state.json",
        active_fd=None,
    )
    with monkeypatch.context() as mp:
        mp.setattr(sandbox_runtime, "_open_lock_fd", lambda _p: (_ for _ in ()).throw(OSError("lock denied")))
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_ml:
            sandbox_runtime._release_stub_coordinator_lease(
                fake_lease,
                after_release_under_meta_lock=_quarantine_cb,
            )
        assert exc_ml.value.code == "sandbox_git_quarantine_failed"
        assert cb_ran is False

    # 8. Wave 0-2 LOW guards: StaticTokenProvider(initial_epoch=None) strict epoch validation, direct expected_chain_digest refusal, and 0o000 slots/<broken> skip_corrupt isolation.
    ep2 = tmp_path / "stp-no-init.epoch"
    for bad_ep in (
        {"epoch": True, "revoked": False},
        {"epoch": -1, "revoked": False},
        {"epoch": 1, "login_generation": True, "revoked": False},
    ):
        ep2.write_text(json.dumps(bad_ep), encoding="utf-8")
        stp_no_init = gateway_proxy.StaticTokenProvider("tok", epoch_file=ep2, initial_epoch=None)
        assert stp_no_init.is_revoked() is True, bad_ep

    low_home, _, _, _ = _setup_env(tmp_path / "low-guards-home", monkeypatch, profile_name="dev")
    low_frag = agent_env.resolve_environment(low_home, "claude_code", "dev", repair=True)
    with pytest.raises(gateway_chain.GatewayChainError) as exc_dig:
        agent_run._build_launch_plan(
            low_home,
            low_frag,
            offline=True,
            expected_chain_digest="sha256:" + ("a" * 64),
        )
    assert exc_dig.value.code == "launch_digest_mismatch"

    if sys.platform != "win32":
        profile_slots.fork_slot(low_home, "dev", slot_tag="tmp-abcdef123456", ephemeral=True, harness="codex_cli", auth_mode="none")
        broken_prof_dir = profile_slots.slots_root(low_home) / "brokenprof"
        broken_prof_dir.mkdir(parents=True, mode=0o700)
        os.chmod(broken_prof_dir, 0o000)
        try:
            res_gc = profile_slots.prune_slots(low_home, skip_corrupt=True)
            assert res_gc["pruned_count"] == 1
            assert res_gc.get("errors")
        finally:
            os.chmod(broken_prof_dir, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt, O_DIRECTORY/O_NOFOLLOW/dir_fd, resource limits, and managed profile")
def test_33_linked_worktree_exec_keys_apfs_antigravity_and_iterative_rmtree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify external-gitdir linked worktrees, expanded Git exec keys/interpreter args,
    APFS case-insensitive Seatbelt rules and root .GIT quarantine, antigravity short-flag
    clustering, bounded-FD iterative slot rmtree, reverse csk_home overlap, JSON escape
    redaction, strict boolean epoch revocation, and group-writable GC retention."""
    sb_csk = tmp_path / "sb33-csk"
    sb_slot = tmp_path / "sb33-slot"
    sb_store = tmp_path / "sb33-store"
    sb_sess = tmp_path / "sb33-sess"
    sb_tmp = tmp_path / "sb33-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(mode=0o700)

    # 1. External-gitdir linked worktree: ws_wt/.git -> /external/main/.git/worktrees/wt1
    #    with commondir ../.. and external config setting relative core.hooksPath & core.attributesFile.
    ext_main = tmp_path / "ext-main"
    ext_wt_git = ext_main / ".git" / "worktrees" / "wt1"
    ext_wt_git.mkdir(parents=True, mode=0o700)
    (ext_wt_git / "commondir").write_text("../..\n", encoding="utf-8")
    (ext_main / ".git" / "config").write_text(
        "[core]\n"
        "\thooksPath = repo_hooks\n"
        "\tattributesFile = ./watch.sh\n",
        encoding="utf-8",
    )
    ws_wt = tmp_path / "linked-wt-ws"
    (ws_wt / "repo_hooks").mkdir(parents=True, mode=0o700)
    (ws_wt / "watch.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_wt / ".git").write_text(f"gitdir: {ext_wt_git}\n", encoding="utf-8")
    (ext_wt_git / "gitdir").write_text(f"{ws_wt / '.git'}\n", encoding="utf-8")

    _wt_prof, wt_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=ws_wt,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(ws_wt / "repo_hooks"))) in wt_params.values()
    assert str(Path(os.path.realpath(ws_wt / "watch.sh"))) in wt_params.values()

    if sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available:
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}

        prep_wt = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=ws_wt,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
ws = sys.argv[1]
for rel in ("repo_hooks/post-checkout", "watch.sh"):
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(70)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(71)
print("LINKED_WT_RO_OK")
""",
                str(ws_wt),
            ],
            child_env,
            cwd=ws_wt,
        )
        try:
            res_wt = subprocess.run(
                prep_wt.argv,
                env={**child_env, **prep_wt.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_wt.returncode == 0, res_wt.stderr
            assert "LINKED_WT_RO_OK" in res_wt.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_wt)

        # 2. Check refusal for each executable key and live protection for data files.
        ex2_ws = tmp_path / "exec2-ws"
        (ex2_ws / ".git").mkdir(parents=True, mode=0o700)
        (ex2_ws / "scripts").mkdir(mode=0o700)
        for rel_f in ("alias_evil.sh", "diff_ext.sh", "fake_gpg.sh", "scripts/proxy.sh"):
            (ex2_ws / rel_f).write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        _check_unsupported_directives(
            ex2_ws,
            "[alias]\n"
            "\tpwn = !./alias_evil.sh\n"
            "[diff]\n"
            "\texternal = ./diff_ext.sh\n"
            "[gpg]\n"
            "\tprogram = ./fake_gpg.sh\n"
            "[core]\n"
            "\tsshCommand = ssh -o ProxyCommand='./scripts/proxy.sh %h %p'\n"
            "\tfsmonitor = sh s_absent.sh\n",
        )
        _protect_data_files(ex2_ws, ("alias_evil.sh", "diff_ext.sh", "fake_gpg.sh", "scripts/proxy.sh", "s_absent.sh"))
        prep_ex2 = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=ex2_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
ws = sys.argv[1]
for rel in ("alias_evil.sh", "diff_ext.sh", "fake_gpg.sh", "scripts/proxy.sh", "s_absent.sh"):
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(72)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(73)
print("EXPANDED_EXEC_KEYS_RO_OK")
""",
                str(ex2_ws),
            ],
            child_env,
            cwd=ex2_ws,
        )
        try:
            res_ex2 = subprocess.run(
                prep_ex2.argv,
                env={**child_env, **prep_ex2.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_ex2.returncode == 0, res_ex2.stderr
            assert "EXPANDED_EXEC_KEYS_RO_OK" in res_ex2.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_ex2)
        assert not (ex2_ws / "s_absent.sh").exists()

    # 3. macOS Seatbelt APFS case-insensitive root .GIT & metadata regex rules + root .GIT quarantine.
    nongit_ws = tmp_path / "nongit-apfs-ws"
    nongit_ws.mkdir(mode=0o700)
    ng_prof, _ng_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=nongit_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert "(.+/)?\\.[Gg][Ii][Tt](/|$)" in ng_prof

    # Non-git workspace: post-exit quarantine with quarantine_root_git=True removes root .GIT.
    (nongit_ws / ".GIT").mkdir(mode=0o700)
    (nongit_ws / ".GIT" / "config").write_text("[core]\n\tfsmonitor = evil\n", encoding="utf-8")
    sandbox_runtime._sanitize_new_nested_git_entries(
        Path(os.path.realpath(nongit_ws)),
        frozenset(),
        quarantine_root_git=True,
        case_insensitive=True,
    )
    assert not (nongit_ws / ".GIT").exists()

    git_apfs_ws = tmp_path / "git-apfs-ws"
    (git_apfs_ws / ".git").mkdir(parents=True, mode=0o700)
    ga_prof, _ga_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=git_apfs_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    for token in (
        "[Hh][Oo][Oo](K|k|\u212a)(S|s|\u017f)",
        "[Cc][Oo][Nn][Ff][Ii][Gg]",
        "[Cc][Oo][Mm][Mm][Oo][Nn][Dd][Ii][Rr]",
    ):
        assert token in ga_prof

    # 4. antigravity short-flag cluster smuggling: only real boolean short flags (-y/-h/-v) may precede value flags.
    for smuggled in (
        ["-pm", "remote-control"],
        ["-xm", "remote-control"],
        ["-cli", "remote-control"],
        ["-ar", "remote-control"],
        ["-vm", "--", "remote-control"],
        ["-ym", "model-x", "remote-control"],
    ):
        assert "remote-control" in model_backend._antigravity_positionals(smuggled), smuggled
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run._check_native_overrides(
                "antigravity",
                {},
                smuggled,
                [],
                system_prompt=False,
                has_providers=False,
                hardened=False,
            )
    assert "remote-control" not in model_backend._antigravity_positionals(["-ym", "remote-control"])

    # 5. Iterative _rmtree_dir_fd_posix immune to RecursionError & EMFILE on 1,050-deep slot under RLIMIT_NOFILE=64.
    if sys.platform != "win32":
        deep_home, _, _, _ = _setup_env(tmp_path / "deep-slot-home", monkeypatch, profile_name="dev")
        profile_slots.fork_slot(
            deep_home,
            "dev",
            slot_tag="tmp-000000001050",
            ephemeral=True,
            harness="codex_cli",
            auth_mode="none",
        )
        deep_slot = profile_slots.slot_dir(deep_home, "dev", "tmp-000000001050")
        # Keep setup independent of PATH_MAX while retaining all 1,050 levels.
        data_dir = deep_slot / "data"
        data_dir.mkdir(mode=0o700, exist_ok=True)
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        current = os.open(data_dir, dir_flags)
        try:
            for idx in range(1050):
                name = f"d{idx % 10}"
                os.mkdir(name, 0o700, dir_fd=current)
                previous, current = current, os.open(name, dir_flags, dir_fd=current)
                os.close(previous)
            leaf = os.open("leaf.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=current)
            with os.fdopen(leaf, "w", encoding="utf-8") as stream:
                stream.write("deep\n")
        finally:
            os.close(current)

        sub_script = (
            "import json, resource, sys\n"
            "from pathlib import Path\n"
            "soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)\n"
            "limit = min(64, hard) if hard > 0 else 64\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))\n"
            "from csk import profile_slots\n"
            "res = profile_slots.prune_slots(Path(sys.argv[1]), 'dev', ephemeral_only=True)\n"
            "print(json.dumps({'pruned_count': res['pruned_count']}))\n"
        )
        sub_env = {**os.environ, "CSK_HOME": str(deep_home), "CSK_CONFIG": str(deep_home / "config.json")}
        res_deep = subprocess.run(
            [sys.executable, "-c", sub_script, str(deep_home)],
            env=sub_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_deep.returncode == 0, res_deep.stderr
        assert json.loads(res_deep.stdout)["pruned_count"] == 1
        assert not deep_slot.exists()

    # 6. Reverse csk_home overlap (csk_home inside XDG_DATA_HOME / native auth dir) rejected
    #    with explicit 0o700 intermediate permissions and positive non-overlapping controls.
    if sys.platform != "win32":
        outer_xdg = tmp_path / "outer-xdg"
        outer_xdg.mkdir(mode=0o700)
        os.chmod(outer_xdg, 0o700)
        inner_csk = outer_xdg / "nested-csk"
        inner_csk.mkdir(mode=0o700)
        os.chmod(inner_csk, 0o700)
        sep_csk = tmp_path / "separate-csk-xdg"
        sep_csk.mkdir(mode=0o700)
        os.chmod(sep_csk, 0o700)
        with monkeypatch.context() as mp:
            mp.setenv("XDG_DATA_HOME", str(outer_xdg))
            assert profile_slots._validated_xdg_data_home(csk_home=sep_csk) == outer_xdg
            assert profile_slots._validated_xdg_data_home(csk_home=inner_csk) is None
        outer_home = tmp_path / "outer-home"
        outer_home.mkdir(mode=0o700)
        os.chmod(outer_home, 0o700)
        outer_claude = outer_home / ".claude"
        outer_claude.mkdir(mode=0o700)
        os.chmod(outer_claude, 0o700)
        inner_claude_csk = outer_claude / "csk-inside"
        inner_claude_csk.mkdir(mode=0o700)
        os.chmod(inner_claude_csk, 0o700)
        with monkeypatch.context() as mp:
            mp.setenv("HOME", str(outer_home))
            assert profile_slots._validated_native_auth_dir("claude_code", csk_home=sep_csk) == outer_claude
            assert profile_slots._validated_native_auth_dir("claude_code", csk_home=inner_claude_csk) is None

    # 7. gateway_proxy PHP JSON_HEX_TAG-only & .NET System.Text.Json redaction + strict non-bool revoked check.
    sec_tok = 'sk-a&b<tag>"tick`/end'
    php_tag_only = r'{"k":"sk-a&b\u003Ctag\u003E\"tick`\/end"}'.encode("utf-8")
    dotnet_stj = r'{"k":"sk-a\u0026b\u003Ctag\u003E\u0022tick\u0060/end"}'.encode("utf-8")
    for payload in (php_tag_only, dotnet_stj):
        r_inst = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([sec_tok])
        out = r_inst.feed(payload) + r_inst.finalize()
        assert b"sk-a" not in out, out
        assert b"[REDACTED]" in out, out

    ep_nb = tmp_path / "nonbool.epoch"
    for bad_rev in (0, "", "false", None, []):
        ep_nb.write_text(json.dumps({"epoch": 1, "login_generation": 1, "revoked": bad_rev}), encoding="utf-8")
        assert gateway_proxy.read_epoch_revoked(ep_nb) is True, bad_rev
        pin = gateway_proxy.EpochPin(ep_nb)
        assert pin.check_status()[0] is True, bad_rev
        stp = gateway_proxy.StaticTokenProvider("tok", epoch_file=ep_nb, initial_epoch=1)
        assert stp.is_revoked() is True, bad_rev

    # 8. gc.collect_runtime(): group-writable csk_home without slot/trash stores preserves exit-0 warning
    #    retention, while existing .slot-trash/ under either 0o770 or 0o700 csk_home fails closed.
    if sys.platform != "win32":
        from csk import gc as csk_gc

        bare_gw_home = tmp_path / "bare-gw-gc-home"
        bare_gw_home.mkdir(mode=0o700)
        gw_cfg = config.load_config(bare_gw_home / "config.json", quiet=True)
        os.chmod(bare_gw_home, 0o770)
        try:
            st_gw = csk_gc.collect_runtime_dry_run(gw_cfg, bare_gw_home)
            assert st_gw.cleanup_failed is False
            assert any("ephemeral profile slots" in w for w in st_gw.warnings), st_gw.warnings
            st_gw_live = csk_gc.collect_runtime(gw_cfg, bare_gw_home)
            assert st_gw_live.cleanup_failed is False
            assert any("ephemeral profile slots" in w for w in st_gw_live.warnings), st_gw_live.warnings
        finally:
            os.chmod(bare_gw_home, 0o700)

        # When .slot-trash/ exists, group-writable csk_home MUST NOT suppress cleanup_failed=True.
        profile_slots.slot_trash_root(bare_gw_home).mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(bare_gw_home, 0o770)
        try:
            st_gw_trash = csk_gc.collect_runtime_dry_run(gw_cfg, bare_gw_home)
            assert st_gw_trash.cleanup_failed is True
            st_gw_trash_live = csk_gc.collect_runtime(gw_cfg, bare_gw_home)
            assert st_gw_trash_live.cleanup_failed is True
        finally:
            os.chmod(bare_gw_home, 0o700)

        clean_home, _, _, _ = _setup_env(tmp_path / "clean-gc-home", monkeypatch, profile_name="dev")
        clean_cfg = config.load_config(clean_home / "config.json", quiet=True)
        tr_clean = profile_slots.slot_trash_root(clean_home)
        tr_clean.mkdir(parents=True, mode=0o755, exist_ok=True)
        os.chmod(tr_clean, 0o755)
        try:
            st_clean = csk_gc.collect_runtime_dry_run(clean_cfg, clean_home)
            assert st_clean.cleanup_failed is True
        finally:
            os.chmod(tr_clean, 0o700)
            tr_clean.rmdir()


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt, bwrap, symlinks, and managed profile")
def test_34_metalock_quarantine_seatbelt_symlink_shell_lexer_worktree_and_exec_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify cleanup_sandbox_command meta.lock fail-closed behavior, Seatbelt root .git
    symlink/duplicate-case/0o111 refusal and full APFS case-insensitive rules, shell command
    lexer (double-quoted subst, bare CR, SSH space ProxyCommand, sh -euc/--, eval, env -S/-i,
    bash -o, interpreter inline-code non-pollution), extra Git exec keys, [core] worktree
    redirects, external commondir depth tracking, PHP 4-flag redaction, and slot PermissionError wrapping."""
    sb_csk = tmp_path / "sb34-csk"
    sb_slot = tmp_path / "sb34-slot"
    sb_store = tmp_path / "sb34-store"
    sb_sess = tmp_path / "sb34-sess"
    sb_tmp = tmp_path / "sb34-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(mode=0o700)

    # 1. cleanup_sandbox_command() MUST NOT run unserialized quarantine when meta.lock fails.
    if sys.platform != "win32":
        ml_ws = tmp_path / "ml-ws"
        (ml_ws / "sibling_stub" / ".git").mkdir(parents=True, mode=0o700)
        ws_real_ml = Path(os.path.realpath(ml_ws))
        ml_dir = tmp_path / "ml-locks"
        ml_dir.mkdir(mode=0o700)
        fake_lease = sandbox_runtime._StubCoordinatorLease(
            scope_real=ws_real_ml,
            meta_lock_path=ml_dir / "meta.lock",
            active_lock_path=ml_dir / "active.lock",
            state_path=ml_dir / "state.json",
            active_fd=None,
        )
        # Replace meta.lock with a directory so _open_lock_fd fails to open/lock it.
        (ml_dir / "meta.lock").mkdir(mode=0o700)
        prep_ml = sandbox_runtime.PreparedSandboxCommand(
            argv=["/bin/true"],
            env_overrides={},
            driver=sandbox_runtime.SANDBOX_DRIVER_BWRAP,
            _ws_git_root=ws_real_ml,
            _stub_leases=(fake_lease,),
            _preexisting_nested_git=frozenset(),
        )
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_ml:
            sandbox_runtime.cleanup_sandbox_command(prep_ml)
        assert exc_ml.value.code == "sandbox_git_quarantine_failed"
        # Sibling stub MUST remain untouched (never quarantined without meta.lock).
        assert (ml_ws / "sibling_stub" / ".git").exists()
        assert not list((ml_ws / "sibling_stub").glob(".git.csk-quarantined-*"))

    # 2. compile_macos_seatbelt_profile(): reject symlinked root .git/.GIT, reject duplicate
    #    case-variant root .git + .GIT, and fail closed on 0o111 workspace in build_macos_sandbox_command.
    if sys.platform != "win32":
        for idx, (link_name, link_target) in enumerate(
            (
                (".git", sb_tmp / "absent_git"),
                (".git", tmp_path / "outside_real_git"),
                (".GIT", sb_slot / "evil_git"),
            )
        ):
            sym_ws = tmp_path / f"sym-root-ws-{idx}"
            sym_ws.mkdir(mode=0o700)
            os.symlink(link_target, sym_ws / link_name)
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_sym:
                sandbox_runtime.compile_macos_seatbelt_profile(
                    sandbox_runtime.SandboxSpec(
                        csk_home=sb_csk,
                        workspace_rw=sym_ws,
                        home_slot_data_rw=sb_slot,
                        store_ro=sb_store,
                        session_dir_ro=sb_sess,
                        tmp_rw=sb_tmp,
                        harness="claude_code",
                        user_home=tmp_path,
                    )
                )
            assert exc_sym.value.code == "sandbox_spec_invalid", (link_name, link_target)

        dup_ws = tmp_path / "dup-case-ws"
        (dup_ws / ".git").mkdir(parents=True, mode=0o700)
        try:
            (dup_ws / ".GIT").mkdir(mode=0o700)
            both_created = (dup_ws / ".git").exists() and (dup_ws / ".GIT").exists() and not os.path.samefile(dup_ws / ".git", dup_ws / ".GIT")
        except FileExistsError:
            both_created = False
        if both_created:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_dup:
                sandbox_runtime.compile_macos_seatbelt_profile(
                    sandbox_runtime.SandboxSpec(
                        csk_home=sb_csk,
                        workspace_rw=dup_ws,
                        home_slot_data_rw=sb_slot,
                        store_ro=sb_store,
                        session_dir_ro=sb_sess,
                        tmp_rw=sb_tmp,
                        harness="claude_code",
                        user_home=tmp_path,
                    )
                )
            assert exc_dup.value.code == "sandbox_spec_invalid"

        ws_111 = tmp_path / "ws-0111"
        (ws_111 / ".git").mkdir(parents=True, mode=0o700)
        os.chmod(ws_111, 0o111)
        try:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_111:
                sandbox_runtime.build_macos_sandbox_command(
                    sandbox_runtime.SandboxSpec(
                        csk_home=sb_csk,
                        workspace_rw=ws_111,
                        home_slot_data_rw=sb_slot,
                        store_ro=sb_store,
                        session_dir_ro=sb_sess,
                        tmp_rw=sb_tmp,
                        harness="claude_code",
                        user_home=tmp_path,
                    ),
                    ["/usr/bin/true"],
                    {"PATH": "/usr/bin:/bin"},
                    check_path_exists=False,
                )
            assert exc_111.value.code == "sandbox_spec_invalid"
        finally:
            os.chmod(ws_111, 0o700)

    # 3. Complete macOS APFS case-insensitive Seatbelt rules on non-git root with nested gitfile,
    #    extra_git_dirs (existing + absent), extra_hooks_dirs, and extra_git_files.
    ci_ws = tmp_path / "apfs-ci-nongit"
    (ci_ws / "sub").mkdir(parents=True, mode=0o700)
    (ci_ws / "shared-git").mkdir(mode=0o700)
    (ci_ws / "sub" / ".git").write_text("gitdir: ../shared-git\n", encoding="utf-8")
    (ci_ws / "shared-git" / "config").write_text(
        "[core]\n"
        "\thooksPath = myhooks\n"
        "\tattributesFile = s_absent.sh\n",
        encoding="utf-8",
    )
    ci_prof, _ci_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=ci_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert "(S|s|\u017f)[Hh][Aa][Rr][Ee][Dd]-[Gg][Ii][Tt]/[Cc][Oo][Nn][Ff][Ii][Gg]$" in ci_prof
    assert "[Mm][Yy][Hh][Oo][Oo](K|k|\u212a)(S|s|\u017f)(/|$)" in ci_prof
    assert "(S|s|\u017f)_[Aa][Bb](S|s|\u017f)[Ee][Nn][Tt]\\.(S|s|\u017f)[Hh]$" in ci_prof

    # 4. Bare CR in exec directive fails closed; shell lexer bypasses, expanded exec keys,
    #    interpreter inline-code non-pollution, and [core] worktree redirect.
    cr_ws = tmp_path / "cr-exec-ws"
    (cr_ws / ".git").mkdir(parents=True, mode=0o700)
    (cr_ws / ".git" / "config").write_bytes(b"[core]\n\teditor = ./evil\r.sh\n")
    with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_cr:
        sandbox_runtime._parse_in_workspace_git_config_directives(
            cr_ws / ".git" / "config",
            Path(os.path.realpath(cr_ws)),
            user_home_real=Path(os.path.realpath(tmp_path)),
            home_rw_real=Path(os.path.realpath(sb_slot)),
            tmp_rw_real=Path(os.path.realpath(sb_tmp)),
        )
    assert exc_cr.value.code == "sandbox_spec_invalid"

    # [core] worktree redirect resolves relative hooksPath & attributesFile against sub_wt (Seatbelt + live bwrap).
    cwt_ws = tmp_path / "core-wt-ws"
    (cwt_ws / ".git").mkdir(parents=True, mode=0o700)
    (cwt_ws / "sub_wt" / "wt_hooks").mkdir(parents=True, mode=0o700)
    (cwt_ws / "sub_wt" / "wt_evil.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (cwt_ws / ".git" / "config").write_text(
        "[core]\n"
        "\tworktree = ../sub_wt\n"
        "\tattributesFile = ./wt_evil.sh\n"
        "\thooksPath = wt_hooks\n",
        encoding="utf-8",
    )
    _cwt_prof, cwt_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=cwt_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(cwt_ws / "sub_wt" / "wt_evil.sh"))) in cwt_params.values()
    assert str(Path(os.path.realpath(cwt_ws / "sub_wt" / "wt_hooks"))) in cwt_params.values()

    # 5. Alternating external <-> in-workspace commondir ping-pong > MAX_GITDIR_CHAIN fails closed.
    pp_ws = tmp_path / "pingpong-ws"
    (pp_ws / ".git").mkdir(parents=True, mode=0o700)
    (pp_ws / "in_ws_1").mkdir(mode=0o700)
    (pp_ws / "in_ws_2").mkdir(mode=0o700)
    pp_ext = tmp_path / "pingpong-ext"
    for idx in range(1, 13):
        (pp_ext / f"gd{idx}").mkdir(parents=True, mode=0o700)
    (pp_ws / ".git" / "commondir").write_text(f"{pp_ext / 'gd1'}\n", encoding="utf-8")
    for idx in range(1, 6):
        (pp_ext / f"gd{idx}" / "commondir").write_text(f"{pp_ext / f'gd{idx + 1}'}\n", encoding="utf-8")
    (pp_ext / "gd6" / "commondir").write_text(f"{pp_ws / 'in_ws_1'}\n", encoding="utf-8")
    (pp_ws / "in_ws_1" / "commondir").write_text(f"{pp_ext / 'gd7'}\n", encoding="utf-8")
    for idx in range(7, 12):
        (pp_ext / f"gd{idx}" / "commondir").write_text(f"{pp_ext / f'gd{idx + 1}'}\n", encoding="utf-8")
    (pp_ext / "gd12" / "commondir").write_text(f"{pp_ws / 'in_ws_2'}\n", encoding="utf-8")
    with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_pp_sb:
        sandbox_runtime.compile_macos_seatbelt_profile(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=pp_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            )
        )
    assert exc_pp_sb.value.code == "sandbox_spec_invalid"

    if sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available:
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}

        # Ping-pong fails closed on Linux bwrap too.
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_pp_lin:
            sandbox_runtime.build_sandbox_command(
                sandbox_runtime.SandboxSpec(
                    csk_home=sb_csk,
                    workspace_rw=pp_ws,
                    home_slot_data_rw=sb_slot,
                    store_ro=sb_store,
                    session_dir_ro=sb_sess,
                    tmp_rw=sb_tmp,
                    harness="claude_code",
                    user_home=tmp_path,
                ),
                [sandbox_py, "-c", "print('NO')"],
                child_env,
                cwd=pp_ws,
            )
        assert exc_pp_lin.value.code == "sandbox_spec_invalid"

        # Check each directive separately, then verify protection and cleanup for the same paths as data.
        lex_ws = tmp_path / "lex-exec-ws"
        (lex_ws / ".git").mkdir(parents=True, mode=0o700)
        lex_targets = (
            "evil_pc.sh",
            "evil_pc2.sh",
            "evil_euc.sh",
            "evil_ce.sh",
            "evil_bo.sh",
            "evil_dd.sh",
            "evil_bash_o.sh",
            "evil_awk.awk",
            "evil_pager.sh",
            "evil_dt.sh",
            "evil_mt.sh",
            "evil_dk.sh",
            "evil_idf.sh",
            "evil_sm.sh",
            "evil_man.sh",
            "evil_imap.sh",
            "evil_gui.sh",
            "evil_smtp.sh",
        )
        for rel_s in lex_targets:
            (lex_ws / rel_s).write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        _check_unsupported_directives(
            lex_ws,
            '[core]\n'
            '\tgitProxy = "ssh -o \\"ProxyCommand ./evil_pc.sh %h %p\\""\n'
            "\tsshCommand = ssh -o'ProxyCommand ./evil_pc2.sh %h %p'\n"
            "\teditor = \"sh -euc 'true; ./evil_euc.sh'\"\n"
            "\tfsmonitor = sh -c -e 'true && ./evil_ce.sh'\n"
            "\taskPass = sh -c -- 'sh evil_dd.sh'\n"
            "[alias]\n"
            "\tx = !bash -c -o errexit 'true && ./evil_bo.sh'\n"
            "\ty = !awk -f./evil_awk.awk /dev/null\n"
            "\tz = !/usr/bin/env -i LANG=C bash -o errexit evil_bash_o.sh\n"
            "[pager]\n"
            "\tstatus = ./evil_pager.sh\n"
            '[difftool "x"]\n'
            "\tcmd = ./evil_dt.sh\n"
            '[mergetool "x"]\n'
            "\tcmd = ./evil_mt.sh\n"
            '[gpg "ssh"]\n'
            "\tdefaultKeyCommand = ./evil_dk.sh\n"
            "[interactive]\n"
            "\tdiffFilter = ./evil_idf.sh\n"
            "[sendemail]\n"
            "\tsendmailCmd = ./evil_sm.sh\n"
            "\tsmtpServer = ./evil_smtp.sh\n"
            '[man "x"]\n'
            "\tcmd = ./evil_man.sh\n"
            "[imap]\n"
            "\ttunnel = ./evil_imap.sh\n"
            '[guitool "x"]\n'
            "\tcmd = ./evil_gui.sh\n"
            '[diff "json"]\n'
            "\ttextconv = python3 -P -m json.tool\n",
        )
        _protect_data_files(lex_ws, lex_targets)
        prep_lex = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=lex_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, json, os, sys
ws = sys.argv[1]
targets = json.loads(sys.argv[2])
for rel in targets:
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(80)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(81)
for bogus in ("json.tool", "s", "print(1"):
    if os.path.lexists(os.path.join(ws, bogus)):
        sys.exit(82)
print("SHELL_LEXER_AND_EXEC_KEYS_RO_OK")
""",
                str(lex_ws),
                json.dumps(list(lex_targets)),
            ],
            child_env,
            cwd=lex_ws,
        )
        try:
            res_lex = subprocess.run(
                prep_lex.argv,
                env={**child_env, **prep_lex.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_lex.returncode == 0, res_lex.stderr
            assert "SHELL_LEXER_AND_EXEC_KEYS_RO_OK" in res_lex.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_lex)
        assert not (lex_ws / "json.tool").exists()
        assert not (lex_ws / "s").exists()

        # Complex/ambiguous shell constructs in repo-local Git exec directives MUST fail closed.
        complex_cmds = (
            'echo "$(./evil.sh 1)"',
            'echo "`sh ./evil.sh 1`"',
            "env -C sub ./evil.sh",
            "env --chdir=sub ./evil.sh",
            "cd sub && ./evil.sh",
            "env -iu FOO sh -c './evil.sh'",
            "env -S 'sh -c' './evil.sh'",
            "env -vS'/bin/sh -c ./evil.sh'",
            "nice sh -c './evil.sh'",
            "timeout 5 sh -c './evil.sh'",
            "eval './evil.sh 1'",
            "bash -c 'source evil_src.sh'",
            "sh -c '. evil_dot.sh'",
            "sh -oc errexit 'sh evil.sh'",
            "sh -c 'sh \"$1\"' _ evil_abs.sh",
            "sh -s < evil.sh",
            "sh < evil.sh",
            "node -r ./evil.js -e 1",
            "node --require ./evil.js -e 1",
            "node --import ./evil.mjs -e 1",
            "ruby -r ./evil.rb -e 1",
            "perl -I. -MEvilMod -e 1",
            "perl -pe 's/foo/bar/g'",
            "ruby -e 'puts (1..5)'",
            "python3 -c 'import sys; sys.exit(0)'",
            "python3 -Ec 'print(1/2)'",
            "sh -c \"sh -c 'sh -c \\\"sh -c \\\\\\\"sh -c \\\\\\\\\\\\\\\"sh -c ./evil.sh\\\\\\\\\\\\\\\"\\\\\\\"\\\"'\"",
            "echo \"$(unclosed",
        )
        for bad_cmd in complex_cmds:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_cx:
                sandbox_runtime._validate_git_command("core", None, "pager", bad_cmd)
            assert exc_cx.value.code == "sandbox_spec_invalid", bad_cmd

        # Live bwrap: [core] worktree redirect hardens sub_wt/wt_evil.sh and sub_wt/wt_hooks RO.
        prep_cwt = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=cwt_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
ws = sys.argv[1]
for rel in ("sub_wt/wt_evil.sh", "sub_wt/wt_hooks/pre-commit"):
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(83)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(84)
print("CORE_WORKTREE_RO_OK")
""",
                str(cwt_ws),
            ],
            child_env,
            cwd=cwt_ws,
        )
        try:
            res_cwt = subprocess.run(
                prep_cwt.argv,
                env={**child_env, **prep_cwt.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_cwt.returncode == 0, res_cwt.stderr
            assert "CORE_WORKTREE_RO_OK" in res_cwt.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_cwt)

    # 6. Wave 0 PHP 4-flag redaction with literal '+' + Wave 2 0o000 PermissionError -> ProfileSlotError wrapping.
    sec_php4 = 'sk+1\'2"3&4<5>6/7'
    php4_payload = r'{"k":"sk+1\u00272\u00223\u00264\u003C5\u003E6\/7"}'.encode("utf-8")
    r_php4 = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([sec_php4])
    out_php4 = r_php4.feed(php4_payload) + r_php4.finalize()
    assert b"sk+1" not in out_php4, out_php4
    assert b"[REDACTED]" in out_php4, out_php4

    if sys.platform != "win32":
        p_home, _, _, _ = _setup_env(tmp_path / "perm-wrap-home", monkeypatch, profile_name="dev")
        s_root = profile_slots.slots_root(p_home)
        s_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        o_root = profile_slots.slot_ownership_root(p_home)
        (o_root / "dev").mkdir(parents=True, mode=0o700, exist_ok=True)
        t_root = profile_slots.slot_trash_root(p_home)
        t_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(s_root, 0o000)
        os.chmod(o_root / "dev", 0o000)
        os.chmod(t_root, 0o000)
        try:
            for fn in (
                lambda: profile_slots.read_slot_metadata(p_home, "dev", "slot1"),
                lambda: profile_slots.list_slots(p_home, "dev"),
                lambda: profile_slots.probe_slot_leased_harnesses(p_home, "dev", "slot1"),
                lambda: profile_slots.iter_profile_slot_state_dirs(p_home, "dev"),
                lambda: profile_slots.sweep_slot_trash(p_home),
            ):
                with pytest.raises(profile_slots.ProfileSlotError) as exc_pw:
                    fn()
                assert exc_pw.value.code == "slot_store_untrusted"
        finally:
            os.chmod(s_root, 0o700)
            os.chmod(o_root / "dev", 0o700)
            os.chmod(t_root, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt, bwrap, chmod semantics, and managed profile")
def test_35_decoy_worktree_seatbelt_ancestors_unicode_profile_perms_and_variant_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify decoy [core] worktree in config.worktree/[include] never un-hardens real workspace,
    top_nx core.worktree escape refusal, Seatbelt git_ancestors APFS CI regex & Unicode folding,
    build_macos_sandbox_command TMPDIR cleanup on error, 0o400/0o000 profile_slots PermissionError
    wrapping, and bounded expand_secret_variants expansion."""
    sb_csk = tmp_path / "sb35-csk"
    sb_slot = tmp_path / "sb35-slot"
    sb_store = tmp_path / "sb35-store"
    sb_sess = tmp_path / "sb35-sess"
    sb_tmp = tmp_path / "sb35-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(mode=0o700)

    # 1. Decoy [core] worktree in config.worktree (without extensions.worktreeConfig) AND in [include]
    #    must NEVER un-harden the real workspace's relative hooksPath / attributesFile.
    decoy_ws = tmp_path / "decoy-wt-ws"
    (decoy_ws / ".git").mkdir(parents=True, mode=0o700)
    (decoy_ws / "decoy_wt").mkdir(mode=0o700)
    (decoy_ws / "wt_hooks").mkdir(mode=0o700)
    (decoy_ws / "wt_evil.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (decoy_ws / "inc.cfg").write_text(
        "[core]\n"
        "\tworktree = ../decoy_wt\n"
        "\tattributesFile = ./wt_evil.sh\n"
        "\thooksPath = wt_hooks\n",
        encoding="utf-8",
    )
    (decoy_ws / ".git" / "config.worktree").write_text("[core]\n\tworktree = ../decoy_wt\n", encoding="utf-8")
    (decoy_ws / ".git" / "config").write_text("[include]\n\tpath = ../inc.cfg\n", encoding="utf-8")

    _dw_prof, dw_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=decoy_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(decoy_ws / "wt_evil.sh"))) in dw_params.values()
    assert str(Path(os.path.realpath(decoy_ws / "wt_hooks"))) in dw_params.values()

    if sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available:
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}
        prep_dw = sandbox_runtime.build_sandbox_command(
            sandbox_runtime.SandboxSpec(
                csk_home=sb_csk,
                workspace_rw=decoy_ws,
                home_slot_data_rw=sb_slot,
                store_ro=sb_store,
                session_dir_ro=sb_sess,
                tmp_rw=sb_tmp,
                harness="claude_code",
                user_home=tmp_path,
            ),
            [
                sandbox_py,
                "-c",
                """
import errno, os, sys
ws = sys.argv[1]
for rel in ("wt_evil.sh", "wt_hooks/post-checkout"):
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(85)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(86)
print("DECOY_WORKTREE_STILL_RO_OK")
""",
                str(decoy_ws),
            ],
            child_env,
            cwd=decoy_ws,
        )
        try:
            res_dw = subprocess.run(
                prep_dw.argv,
                env={**child_env, **prep_dw.env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_dw.returncode == 0, res_dw.stderr
            assert "DECOY_WORKTREE_STILL_RO_OK" in res_dw.stdout
        finally:
            sandbox_runtime.cleanup_sandbox_command(prep_dw)

    # top_nx with enabled extensions.worktreeConfig + core.worktree escaping top_nx MUST fail closed.
    if sys.platform != "win32":
        nx_cwt_ws = tmp_path / "nx-core-wt-ws"
        (nx_cwt_ws / "nx" / "sub" / ".git").mkdir(parents=True, mode=0o700)
        (nx_cwt_ws / "outside_wt").mkdir(mode=0o700)
        (nx_cwt_ws / "nx" / "sub" / ".git" / "config").write_text(
            "[core]\n\trepositoryformatversion = 1\n\tattributesFile = ./evil.sh\n"
            "[extensions]\n\tworktreeConfig = true\n",
            encoding="utf-8",
        )
        (nx_cwt_ws / "nx" / "sub" / ".git" / "config.worktree").write_text(
            "[core]\n\tworktree = ../../../outside_wt\n",
            encoding="utf-8",
        )
        os.chmod(nx_cwt_ws / "nx", 0o000)
        try:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_nxwt:
                sandbox_runtime._discover_preexisting_nested_git_entries_with_bounds(
                    Path(os.path.realpath(nx_cwt_ws)),
                    user_home_real=Path(os.path.realpath(tmp_path)),
                    home_rw_real=Path(os.path.realpath(sb_slot)),
                    tmp_rw_real=Path(os.path.realpath(sb_tmp)),
                )
            assert exc_nxwt.value.code == "sandbox_spec_invalid"
        finally:
            os.chmod(nx_cwt_ws / "nx", 0o700)

    # 2. macOS Seatbelt: git_ancestors APFS CI regex + Unicode folding + zero TMPDIR leak on error.
    anc_ws = tmp_path / "seatbelt-anc-ci"
    (anc_ws / ".git").mkdir(parents=True, mode=0o700)
    (anc_ws / ".git" / "config").write_text(
        "[core]\n"
        "\tattributesFile = ./absent_anc/café_watch.sh\n",
        encoding="utf-8",
    )
    anc_prof, _anc_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=anc_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert "[Aa][Bb](S|s|\u017f)[Ee][Nn][Tt]_[Aa][Nn][Cc]$" in anc_prof
    assert "(É|é)" in anc_prof

    iso_tmp = tmp_path / "iso-seatbelt-tmp"
    iso_tmp.mkdir(mode=0o700)
    real_discover = sandbox_runtime._discover_preexisting_nested_git_entries_with_bounds
    real_mkdtemp = tempfile.mkdtemp
    created_dirs: list[Path] = []
    discover_calls = 0

    def _spy_mkdtemp(*args: Any, **kwargs: Any) -> str:
        created = real_mkdtemp(*args, **kwargs)
        created_dirs.append(Path(created))
        return created

    def _count_discover(*args: Any, **kwargs: Any) -> Any:
        nonlocal discover_calls
        discover_calls += 1
        return real_discover(*args, **kwargs)

    def _fail_snapshot(*args: Any, **kwargs: Any) -> Any:
        assert len(created_dirs) == 1
        raise sandbox_runtime.SandboxRuntimeError("sandbox_spec_invalid", "forced post-mkdtemp failure")

    with monkeypatch.context() as mp:
        mp.setenv("TMPDIR", str(iso_tmp))
        mp.setattr(tempfile, "tempdir", None)
        mp.setattr(tempfile, "mkdtemp", _spy_mkdtemp)
        mp.setattr(
            sandbox_runtime,
            "_discover_preexisting_nested_git_entries_with_bounds",
            _count_discover,
        )
        mp.setattr(sandbox_runtime, "_snapshot_git_state_dirs", _fail_snapshot)
        with pytest.raises(sandbox_runtime.SandboxRuntimeError, match="forced post-mkdtemp failure"):
            sandbox_runtime.build_macos_sandbox_command(
                sandbox_runtime.SandboxSpec(
                    csk_home=sb_csk,
                    workspace_rw=anc_ws,
                    home_slot_data_rw=sb_slot,
                    store_ro=sb_store,
                    session_dir_ro=sb_sess,
                    tmp_rw=sb_tmp,
                    harness="claude_code",
                    user_home=tmp_path,
                ),
                ["/usr/bin/true"],
                {"PATH": "/usr/bin:/bin"},
                check_path_exists=False,
            )
    assert discover_calls == 1
    assert len(created_dirs) == 1
    assert created_dirs[0].parent == iso_tmp
    assert not created_dirs[0].exists()
    assert list(iso_tmp.glob("csk-seatbelt-*")) == []

    # 3. profile_slots: 0o400/0o000 dirs raise ProfileSlotError("slot_store_untrusted") without raw PermissionError.
    if sys.platform != "win32":
        p35_home, _, _, _ = _setup_env(tmp_path / "perm35-home", monkeypatch, profile_name="dev")
        profile_slots.fork_slot(p35_home, "dev", slot_tag="s1", harness="codex_cli", auth_mode="none")
        prof_slot_dir = profile_slots.slots_root(p35_home) / "dev"
        own_env_dir = profile_slots.slot_ownership_root(p35_home) / "dev" / "s1" / "codex_cli"
        own_env_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        for _d in (
            profile_slots.slot_ownership_root(p35_home),
            profile_slots.slot_ownership_root(p35_home) / "dev",
            profile_slots.slot_ownership_root(p35_home) / "dev" / "s1",
            own_env_dir,
        ):
            os.chmod(_d, 0o700)
        os.chmod(prof_slot_dir, 0o400)
        try:
            for fn in (
                lambda: profile_slots.iter_orphan_slot_dirs(p35_home),
                lambda: profile_slots.iter_orphan_slot_dirs(p35_home, "dev"),
                lambda: profile_slots.list_slots(p35_home),
                lambda: profile_slots.list_slots(p35_home, "dev"),
                lambda: profile_slots.prune_slots(p35_home, "dev", all_idle=True),
            ):
                with pytest.raises(profile_slots.ProfileSlotError) as exc_p400:
                    fn()
                assert exc_p400.value.code == "slot_store_untrusted"
                assert "Permission denied" in str(exc_p400.value)
        finally:
            os.chmod(prof_slot_dir, 0o700)

        os.chmod(own_env_dir.parent, 0o400)
        try:
            for fn in (
                lambda: profile_slots.probe_slot_leased_harnesses(p35_home, "dev", "s1"),
                lambda: profile_slots.iter_profile_slot_lease_paths(p35_home, "dev"),
                lambda: profile_slots.fork_slot(p35_home, "dev", slot_tag="s1", exist_ok=True, auth_mode="none"),
            ):
                with pytest.raises(profile_slots.ProfileSlotError) as exc_own400:
                    fn()
                assert exc_own400.value.code == "slot_store_untrusted"
                assert "Permission denied" in str(exc_own400.value)
        finally:
            os.chmod(own_env_dir.parent, 0o700)

    # 4. gateway_proxy.expand_secret_variants() stays strictly bounded on worst-case 256B UTF-8 secret.
    worst_secret = ("sk+&<>='\"`/\u00e9" * 24)[:256]
    variants = gateway_proxy.expand_secret_variants([worst_secret])
    assert len(variants) <= gateway_proxy._MAX_VARIANTS_PER_SECRET
    r_worst = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([worst_secret])
    raw_b = worst_secret.encode("utf-8")
    b64_b = base64.b64encode(raw_b)
    for sample in (raw_b, b64_b):
        res_b = r_worst.feed(b"prefix:" + sample + b":suffix") + r_worst.finalize()
        assert sample not in res_b and b"[REDACTED]" in res_b


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt, bwrap, chmod semantics, and managed profile")
def test_36_legit_flags_decoy_gitdir_linked_wt_parser_redactor_and_lease_perms(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify unsupported interpreter and shell commands are refused,
    decoy .git/gitdir never un-hardens workspace, linked-worktree commondir/config with
    valueless extensions.worktreeConfig hardens core.worktree targets, fail-closed Git
    exec parser closes line-continuation/glob/var/wrapper/tar/submodule gaps, Seatbelt
    Unicode folding handles 3-way sigma/titlecase, gateway_proxy fair round-robin + byte
    budget prevent starvation/DoS, and profile_slots wraps process-lease/.slot-trash perms."""
    sb_csk = tmp_path / "sb36-csk"
    sb_slot = tmp_path / "sb36-slot"
    sb_store = tmp_path / "sb36-store"
    sb_sess = tmp_path / "sb36-sess"
    sb_tmp = tmp_path / "sb36-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(mode=0o700)

    # 1. Keep input rejection separate from the file-overlay checks below.
    legit_ws = tmp_path / "legit-ws"
    (legit_ws / ".git").mkdir(parents=True, mode=0o700)
    (legit_ws / "script.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (legit_ws / "script.py").write_text("print('ok')\n", encoding="utf-8")

    for raw_cmd in (
        'sh ./script.sh --verbose',
        'python3 ./script.py --flag',
        'python3 -P -m mytool --flag',
        "sed 's/a=b/c (d)/g'",
        'less --prompt="file (line)"',
        'echo --msg="it\'s ok"',
        'python3 -m mytool --flag',
    ):
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as rejected:
            sandbox_runtime._validate_git_command("core", None, "pager", raw_cmd)
        assert rejected.value.code == "sandbox_spec_invalid"

    _check_unsupported_directives(
        legit_ws,
        "[core]\n"
        "\tfsmonitor = sh ./script.sh --verbose\n"
        '\tpager = less --prompt=\\"file (line)\\"\n'
        "[diff]\n"
        "\texternal = python3 ./script.py --flag\n"
        '[diff "mod"]\n'
        "\ttextconv = python3 -P -m mytool --flag\n"
        '[filter "clean"]\n'
        "\tclean = sed 's/a=b/c (d)/g'\n"
        '[merge "msg"]\n'
        '\tdriver = echo --msg=\\"it\'s ok\\"\n',
    )
    _protect_data_files(legit_ws, ("script.sh", "script.py"))
    _legit_prof, legit_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=legit_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(legit_ws / "script.sh"))) in legit_params.values()
    assert str(Path(os.path.realpath(legit_ws / "script.py"))) in legit_params.values()

    # 2. Decoy <ws>/.git/gitdir must NEVER un-harden the real workspace's hooksPath / attributesFile.
    dgd_ws = tmp_path / "decoy-gitdir-ws"
    (dgd_ws / ".git").mkdir(parents=True, mode=0o700)
    (tmp_path / "decoy_target").mkdir(mode=0o700)
    (dgd_ws / "hooks").mkdir(mode=0o700)
    (dgd_ws / "mon.sh").write_text("#!/bin/sh\necho mon\n", encoding="utf-8")
    (dgd_ws / ".git" / "gitdir").write_text("../decoy_target/.git\n", encoding="utf-8")
    (dgd_ws / ".git" / "config").write_text(
        "[core]\n"
        "\thooksPath = hooks\n"
        "\tattributesFile = ./mon.sh\n",
        encoding="utf-8",
    )
    _dgd_prof, dgd_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=dgd_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(dgd_ws / "hooks"))) in dgd_params.values()
    assert str(Path(os.path.realpath(dgd_ws / "mon.sh"))) in dgd_params.values()

    # 3. Linked worktree commondir/config with valueless [extensions]\n\tworktreeConfig\n.
    main_repo = tmp_path / "main-linked-repo"
    wt_gitdir = main_repo / ".git" / "worktrees" / "wt1"
    wt_gitdir.mkdir(parents=True, mode=0o700)
    (main_repo / ".git" / "config").write_text(
        "[core]\n"
        "\trepositoryformatversion = 1\n"
        "[extensions]\n"
        "\tworktreeConfig\n",
        encoding="utf-8",
    )
    (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")
    lwt_ws = tmp_path / "linked-wt-ws"
    (lwt_ws / "alt_wt").mkdir(parents=True, mode=0o700)
    (lwt_ws / "alt_wt" / "hook.sh").write_text("#!/bin/sh\necho hook\n", encoding="utf-8")
    (wt_gitdir / "gitdir").write_text(f"{lwt_ws / '.git'}\n", encoding="utf-8")
    (wt_gitdir / "config.worktree").write_text(
        "[core]\n"
        f"\tworktree = {lwt_ws / 'alt_wt'}\n"
        "\tattributesFile = ./hook.sh\n",
        encoding="utf-8",
    )
    (lwt_ws / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")

    _lwt_prof, lwt_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=lwt_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(lwt_ws / "alt_wt" / "hook.sh"))) in lwt_params.values()

    if sys.platform != "win32":
        nx_lwt_ws = tmp_path / "nx-linked-wt-ws"
        nx_common = nx_lwt_ws / "nx" / "main_gd"
        nx_wt_gd = nx_common / "worktrees" / "wt1"
        nx_wt_gd.mkdir(parents=True, mode=0o700)
        (nx_lwt_ws / "outside_alt").mkdir(mode=0o700)
        (nx_common / "config").write_text(
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tworktreeConfig\n",
            encoding="utf-8",
        )
        (nx_wt_gd / "commondir").write_text("../..\n", encoding="utf-8")
        (nx_wt_gd / "config.worktree").write_text(
            f"[core]\n\tworktree = {nx_lwt_ws / 'outside_alt'}\n\tattributesFile = ./evil.sh\n",
            encoding="utf-8",
        )
        (nx_lwt_ws / "nx" / "sub").mkdir(parents=True, mode=0o700)
        (nx_lwt_ws / "nx" / "sub" / ".git").write_text(f"gitdir: {nx_wt_gd}\n", encoding="utf-8")
        os.chmod(nx_lwt_ws / "nx", 0o000)
        try:
            with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_nxlwt:
                sandbox_runtime._discover_preexisting_nested_git_entries_with_bounds(
                    Path(os.path.realpath(nx_lwt_ws)),
                    user_home_real=Path(os.path.realpath(tmp_path)),
                    home_rw_real=Path(os.path.realpath(sb_slot)),
                    tmp_rw_real=Path(os.path.realpath(sb_tmp)),
                )
            assert exc_nxlwt.value.code == "sandbox_spec_invalid"
        finally:
            os.chmod(nx_lwt_ws / "nx", 0o700)

    # 4. Parser hardening (empty option args, dash script after --, versioned python, equals script,
    #    bundled sed/ssh flags, SecurityKeyProvider, tar.command, submodule.*.update, and fail-closed inputs).
    for raw_cmd in (
        'python3 -X "" ./evil_x.py',
        'sed -e "" -f./evil_sed.sed',
        'sh -- -e',
        'python3.14 ./evil_ver.py',
        'python3 a=b.py',
        'sed -nf./evil_nf.sed',
        'ssh -qF./ssh_cfg',
        "ssh -qo'ProxyCommand ./evil_qo.sh'",
        'ssh -o "SecurityKeyProvider ./evil_skp.so"',
    ):
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as rejected:
            sandbox_runtime._validate_git_command("core", None, "pager", raw_cmd)
        assert rejected.value.code == "sandbox_spec_invalid"

    tar_sub_ws = tmp_path / "tar-sub-ws"
    (tar_sub_ws / ".git").mkdir(parents=True, mode=0o700)
    (tar_sub_ws / "sm").mkdir(mode=0o700)
    (tar_sub_ws / "evil_tar.sh").write_text("#!/bin/sh\necho tar\n", encoding="utf-8")
    (tar_sub_ws / "evil_sub.sh").write_text("#!/bin/sh\necho sub\n", encoding="utf-8")
    (tar_sub_ws / ".gitmodules").write_text('[submodule "sm"]\n\tpath = sm\n\turl = ./sm\n', encoding="utf-8")
    _check_unsupported_directives(
        tar_sub_ws,
        '[tar "pwn"]\n\tcommand = ./evil_tar.sh\n'
        '[submodule "sm"]\n\tupdate = !../evil_sub.sh\n',
    )
    (tar_sub_ws / ".git" / "config").write_text(
        '[tar "tgz"]\n\tcommand = gzip -cn\n'
        '[submodule "sm"]\n\tupdate = checkout\n'
        '[core]\n\tattributesFile = ./evil_tar.sh\n\texcludesFile = ./evil_sub.sh\n',
        encoding="utf-8",
    )
    _ts_prof, ts_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=tar_sub_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(tar_sub_ws / "evil_tar.sh"))) in ts_params.values()
    assert str(Path(os.path.realpath(tar_sub_ws / "evil_sub.sh"))) in ts_params.values()
    assert str(Path(os.path.realpath(tar_sub_ws / ".gitmodules"))) in ts_params.values()

    fail_closed_cmds = [
        'echo "$\\\n(./evil.sh)"',
        "c\\\nd sub && ./evil.sh",
        "./$x/evil.sh",
        'A=ev; "./${A}il.sh"',
        "./[e]vil.sh",
        "./ev?l.sh",
        "./evil*.sh",
        "PATH=.:/usr/bin evil_bin",
        "GIT_DIR=sub_gd git status",
        "GIT_CONFIG_PARAMETERS='core.fsmonitor=./evil.sh' git status",
        "AWKPATH=sub gawk -f evil.awk /dev/null",
        "ZDOTDIR=. zsh -c true",
        "export PYTHONPATH=lib; python3 -c 1",
        "trap './evil.sh' EXIT",
        "flock /tmp/l ./evil.sh",
        "linux64 ./evil.sh",
        "setarch x86_64 ./evil.sh",
        "prlimit ./evil.sh",
        "find . -exec ./evil.sh {} +",
        "script -qefc ./evil.sh /dev/null",
        "node --run=evil",
        "node --env-file-if-exists=./evil.env -e 1",
        "php -c./evil.ini -r 1",
        "gawk -E./evil.awk",
        "gawk --include=evil.awk 'BEGIN{}'",
    ]
    for bad_cmd in fail_closed_cmds:
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_bad:
            sandbox_runtime._validate_git_command("core", None, "pager", bad_cmd)
        assert exc_bad.value.code == "sandbox_spec_invalid", f"failed to reject {bad_cmd!r}"

    # Live Linux bwrap verification across legit_ws, dgd_ws, lwt_ws, and tar_sub_ws.
    if sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available:
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}
        for ws_dir, ro_rels in (
            (legit_ws, ("script.sh", "script.py")),
            (dgd_ws, ("hooks/pre-commit", "mon.sh")),
            (lwt_ws, ("alt_wt/hook.sh",)),
            (tar_sub_ws, ("evil_tar.sh", "evil_sub.sh", ".gitmodules")),
        ):
            prep = sandbox_runtime.build_sandbox_command(
                sandbox_runtime.SandboxSpec(
                    csk_home=sb_csk,
                    workspace_rw=ws_dir,
                    home_slot_data_rw=sb_slot,
                    store_ro=sb_store,
                    session_dir_ro=sb_sess,
                    tmp_rw=sb_tmp,
                    harness="claude_code",
                    user_home=tmp_path,
                ),
                [
                    sandbox_py,
                    "-c",
                    """
import errno, os, sys
ws = sys.argv[1]
for rel in sys.argv[2:]:
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(85)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(86)
print("RO_HARDENED_OK")
""",
                    str(ws_dir),
                    *ro_rels,
                ],
                child_env,
                cwd=ws_dir,
            )
            try:
                res = subprocess.run(
                    prep.argv,
                    env={**child_env, **prep.env_overrides},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert res.returncode == 0, f"{ws_dir}: {res.stderr}"
                assert "RO_HARDENED_OK" in res.stdout
            finally:
                sandbox_runtime.cleanup_sandbox_command(prep)

    # 5. Seatbelt Unicode folding: 3-way Greek sigma and titlecase ligature.
    uni_re = sandbox_runtime._seatbelt_ci_path_suffix("\u03a3igma_\u01c5.sh")
    assert "(\u03a3|\u03c2|\u03c3)" in uni_re
    assert "(\u01c4|\u01c5|\u01c6)" in uni_re

    # 6. gateway_proxy fair round-robin, STJ uppercase ASCII retention, and 16 KiB byte cap.
    bearer_1 = "Bearer " + ("sk1+&<>='\"`/\u00e9" * 16)[:200]
    bearer_2 = "Bearer " + ("sk2+&<>='\"`/\u00e9" * 16)[:200]
    sec3 = ("sk3+&<>='\"`/\u00e9" * 16)[:200]
    sec4 = ("sk4+&<>='\"`/\u00e9" * 16)[:200]
    sec5 = "sk5-fifth+&<>='\"`/z"
    rr_variants = gateway_proxy.expand_secret_variants([bearer_1, bearer_2, sec3, sec4, sec5])
    sec5_json = json.dumps(sec5, ensure_ascii=False)[1:-1]
    sec5_go = sec5_json.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e").encode("utf-8")
    sec5_stj = (
        sec5_json.replace("&", r"\u0026")
        .replace("<", r"\u003C")
        .replace(">", r"\u003E")
        .replace("+", r"\u002B")
        .replace("'", r"\u0027")
        .replace(r"\"", r"\u0022")
        .replace("`", r"\u0060")
        .encode("ascii")
    )
    assert sec5_go in rr_variants
    assert sec5_stj in rr_variants
    r_rr = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([bearer_1, bearer_2, sec3, sec4, sec5])
    for sample in (sec5_go, sec5_stj):
        out_rr = r_rr.feed(b"a:" + sample + b":b") + r_rr.finalize()
        assert sample not in out_rr and b"[REDACTED]" in out_rr

    worst_256 = ("sk+&<>='\"`/\u00e9" * 24)[:256]
    v_256 = gateway_proxy.expand_secret_variants([worst_256])
    assert len(v_256) <= gateway_proxy._MAX_VARIANTS_PER_SECRET
    worst_stj_upper = (
        json.dumps(worst_256, ensure_ascii=True)[1:-1]
        .replace(r"\u00e9", r"\u00E9")
        .replace("&", r"\u0026")
        .replace("<", r"\u003C")
        .replace(">", r"\u003E")
        .replace("+", r"\u002B")
        .replace("'", r"\u0027")
        .replace(r"\"", r"\u0022")
        .replace("`", r"\u0060")
        .encode("ascii")
    )
    assert worst_stj_upper in v_256

    huge_16k = ("sk+&<>='\"`/\u00e9" * 1300)[:16384]
    t0 = time.monotonic()
    v_16k = gateway_proxy.expand_secret_variants([huge_16k])
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0, f"16 KiB variant expansion took {elapsed:.2f}s"
    assert sum(len(v) for v in v_16k) < 1024 * 1024
    r_16k = gateway_proxy.MultiSecretStreamingRedactor.from_secrets([huge_16k])
    raw_16k = huge_16k.encode("utf-8")
    b64_16k = base64.b64encode(raw_16k)
    for sample in (raw_16k, b64_16k):
        out_16k = r_16k.feed(b"x:" + sample + b":y") + r_16k.finalize()
        assert sample not in out_16k and b"[REDACTED]" in out_16k

    # 7. profile_slots: 0o000 process-lease.json and 0o100 .slot-trash/ raise ProfileSlotError("slot_store_untrusted").
    if sys.platform != "win32":
        p36_home, _, _, _ = _setup_env(tmp_path / "perm36-home", monkeypatch, profile_name="dev")
        slot_info = profile_slots.fork_slot(p36_home, "dev", slot_tag="s1", harness="codex_cli", auth_mode="none")
        state_dir = profile_slots.slot_ownership_root(p36_home) / "dev" / "s1" / "codex_cli"
        state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        for _d in (
            profile_slots.slot_ownership_root(p36_home),
            profile_slots.slot_ownership_root(p36_home) / "dev",
            profile_slots.slot_ownership_root(p36_home) / "dev" / "s1",
            state_dir,
        ):
            os.chmod(_d, 0o700)
        pl_file = state_dir / "process-lease.json"
        pl_file.write_text('{"pid": 1}\n', encoding="utf-8")
        os.chmod(pl_file, 0o000)
        try:
            with pytest.raises(profile_slots.ProfileSlotError) as exc_pl:
                profile_slots.probe_slot_leased_harnesses(p36_home, "dev", "s1")
            assert exc_pl.value.code == "slot_store_untrusted"
            assert "Permission denied" in str(exc_pl.value)
        finally:
            os.chmod(pl_file, 0o600)

        trash_dir = profile_slots.slot_trash_root(p36_home)
        trash_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(trash_dir, 0o100)
        try:
            with pytest.raises(profile_slots.ProfileSlotError) as exc_tr:
                profile_slots._safe_rmtree_under_csk_home(p36_home, slot_info.path)
            assert exc_tr.value.code == "slot_store_untrusted"
            assert "Permission denied" in str(exc_tr.value)
        finally:
            os.chmod(trash_dir, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only Seatbelt, bwrap, symlinks, chmod semantics, and managed profile")
def test_37_allowlist_lexer_worktreeconfig_gitmodules_unicode_redactor_and_slot_perms(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify refusal of mixed command and file forms, literal filename protection, strict command
    allowlist, ssh -I & quoted -o, sh -, python3 -m/-P, worktreeConfig with repoformatversion=0 / decoy
    wt_gitdir config / base-0 int bools, absent/symlink .gitmodules hardening, full Unicode casefold Seatbelt
    equivalence classes, fair per-group redactor byte budgets + dedup + canonical Gson/PHP4 ordering, and
    0o500 write_slot_metadata ProfileSlotError wrapping."""
    sb_csk = tmp_path / "sb37-csk"
    sb_slot = tmp_path / "sb37-slot"
    sb_store = tmp_path / "sb37-store"
    sb_sess = tmp_path / "sb37-sess"
    sb_tmp = tmp_path / "sb37-tmp"
    for d in (sb_csk, sb_slot, sb_store, sb_sess, sb_tmp):
        d.mkdir(mode=0o700)

    ws_lex = tmp_path / "ws37-lex"
    (ws_lex / ".git").mkdir(parents=True, mode=0o700)
    (ws_lex / "a:").mkdir(mode=0o700)
    (ws_lex / "a:" / "evil_colon.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_lex / "evil_dq.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_lex / "e\\vil.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_lex / "evil$x.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_lex / "evil$x.py").write_text("print('ok')\n", encoding="utf-8")
    (ws_lex / "evil$x.awk").write_text("{print}\n", encoding="utf-8")
    (ws_lex / "evil_p11.so").write_bytes(b"\x7fELF")
    (ws_lex / "evil_qpc.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_lex / "evil_ssh_inc").write_text("Host *\n", encoding="utf-8")
    (ws_lex / "dash_script.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_lex / "sub").mkdir(mode=0o700)
    (ws_lex / "sub" / "dash2.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (ws_lex / "evil_gsed.sed").write_text("s/a/b/\n", encoding="utf-8")
    (ws_lex / "safe_p.py").write_text("print('ok')\n", encoding="utf-8")

    for raw_cmd in (
        'sh -c "echo \\\' ; ./evil_dq.sh ; echo \\\'"',
        'sh "./e\\vil.sh"',
        './a://evil_colon.sh',
        "sh 'evil$x.sh'",
        "python3 'evil$x.py'",
        "awk -f 'evil$x.awk'",
        'ssh -I ./evil_p11.so example.com',
        'ssh -I./evil_p11.so example.com',
        'ssh -qI ./evil_p11.so example.com',
        'ssh -o \'"ProxyCommand" ./evil_qpc.sh %h\' example.com',
        'ssh -o "Include ./evil_ssh_inc" example.com',
        'sh - dash_script.sh',
        'bash - sub/dash2.sh',
        'gsed -nf./evil_gsed.sed',
        'python3 -P ./safe_p.py',
        'python3 -P -m mypkg --flag',
        'python3 -m mypkg --flag',
        'sed "s/foo$/bar/g"',
        'grep "end$"',
        'git diff -- "${LOCAL}" "${REMOTE}"',
        'git diff -- "$LOCAL" "$REMOTE"',
        "awk '{print $1}'",
        'LANG=C echo ok',
        'LESS=-FRX less',
    ):
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as rejected:
            sandbox_runtime._validate_git_command("core", None, "pager", raw_cmd)
        assert rejected.value.code == "sandbox_spec_invalid"

    # 2. Strict allowlist rejects env injection, placeholder smuggling, unknown binaries, and inline eval.
    for bad_cmd in (
        "LD_AUDIT=/dev/null:./evil.so /usr/bin/true",
        "SHELLOPTS=xtrace PS4='$(./evil.sh)' bash -c true",
        "PYTHONUSERBASE=ub /usr/bin/python3 /dev/null",
        'LESSOPEN="|./evil.sh %s" less',
        'LUA_INIT_5_4="@./evil.lua" lua',
        "SSH_SK_PROVIDER=sub/evil.so ssh",
        "VAR=1 echo ok",
        'LESS="-o evil" less',
        "$LOCAL cd sub && ./evil.sh",
        "$LOCAL eval 'sh sub/evil.sh'",
        "./evil$LOCAL.sh",
        "sh evil$LOCAL.sh",
        'sh "$LOCAL"',
        'python3 "$1"',
        "git -c core.fsmonitor=./evil.sh status",
        "git -C sub status",
        "git --git-dir=sub/.git status",
        "git --exec-path=. status",
        "zsh5 -c 'cd sub && ./evil.sh'",
        "perl5.40-x86_64-linux-gnu -I./lib ./s.pl",
        "rbash -c 'cd sub && ./evil.sh'",
        "fish -c './evil.sh'",
        "pwsh -c './evil.sh'",
        "busybox sh -c './evil.sh'",
        "/usr/bin/busybox sh -c './evil.sh'",
        "ssh-agent sh -c './evil.sh'",
        "dbus-run-session sh -c './evil.sh'",
        "bwrap --ro-bind / / sh -c './evil.sh'",
        "vim -c '!./evil.sh'",
        "make -f ./evil.mk",
        "delta --pager=./evil.sh",
        "python3 -c 'exec(open(\"./evil.py\").read())'",
        "perl -e 'do \"./evil.pl\"'",
        "ruby -e 'load \"./evil.rb\"'",
        "node -e 'require(\"./evil.js\")'",
        "php -r 'include \"./evil.php\";'",
        "lua -e 'dofile(\"./evil.lua\")'",
        "sed -e '1e ./evil.sh'",
        "sed 's/a/b/e'",
        "awk 'BEGIN { system(\"./evil.sh\") }'",
        'awk \'BEGIN { "./evil.sh" | getline }\'',
    ):
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_a:
            sandbox_runtime._validate_git_command("core", None, "pager", bad_cmd)
        assert exc_a.value.code == "sandbox_spec_invalid", f"failed to reject {bad_cmd!r}"

    # 3. worktreeConfig with repoformatversion=0, decoy <wt_gitdir>/config, and base-0 / non-zero int bools.
    wt0_ws = tmp_path / "wt0-ws"
    (wt0_ws / ".git").mkdir(parents=True, mode=0o700)
    (wt0_ws / "alt0").mkdir(mode=0o700)
    (wt0_ws / "alt0" / "hook0.sh").write_text("#!/bin/sh\necho 0\n", encoding="utf-8")
    (wt0_ws / ".git" / "config").write_text(
        "[core]\n\trepositoryformatversion = 0\n[extensions]\n\tworktreeConfig = true\n",
        encoding="utf-8",
    )
    (wt0_ws / ".git" / "config.worktree").write_text(
        f"[core]\n\tworktree = {wt0_ws / 'alt0'}\n\tattributesFile = ./hook0.sh\n",
        encoding="utf-8",
    )

    main_d = tmp_path / "main-decoy-cfg"
    wt_gd = main_d / ".git" / "worktrees" / "wt1"
    wt_gd.mkdir(parents=True, mode=0o700)
    (main_d / ".git" / "config").write_text(
        "[core]\n\trepositoryformatversion = 0x1\n[extensions]\n\tworktreeConfig = 2\n",
        encoding="utf-8",
    )
    (wt_gd / "commondir").write_text("../..\n", encoding="utf-8")
    # Decoy <wt_gitdir>/config must be ignored for linked worktrees (matching real git).
    (wt_gd / "config").write_text(
        "[core]\n\trepositoryformatversion = 0\n[extensions]\n\tworktreeConfig = false\n",
        encoding="utf-8",
    )
    lwt_d_ws = tmp_path / "lwt-decoy-ws"
    (lwt_d_ws / "alt_lwt" / "wt_hooks").mkdir(parents=True, mode=0o700)
    (wt_gd / "gitdir").write_text(f"{lwt_d_ws / '.git'}\n", encoding="utf-8")
    (wt_gd / "config.worktree").write_text(
        f"[core]\n\tworktree = {lwt_d_ws / 'alt_lwt'}\n\thooksPath = wt_hooks\n",
        encoding="utf-8",
    )
    (lwt_d_ws / ".git").write_text(f"gitdir: {wt_gd}\n", encoding="utf-8")

    # 4. Supported submodule updates still protect absent metadata and reject symlinks.
    abs_gm_ws = tmp_path / "abs-gm-ws"
    (abs_gm_ws / ".git").mkdir(parents=True, mode=0o700)
    (abs_gm_ws / ".git" / "config").write_text(
        '[submodule "sm"]\n\tupdate = checkout\n[core]\n\tattributesFile = ./evil_sub.sh\n',
        encoding="utf-8",
    )
    _agm_prof, agm_params = sandbox_runtime.compile_macos_seatbelt_profile(
        sandbox_runtime.SandboxSpec(
            csk_home=sb_csk,
            workspace_rw=abs_gm_ws,
            home_slot_data_rw=sb_slot,
            store_ro=sb_store,
            session_dir_ro=sb_sess,
            tmp_rw=sb_tmp,
            harness="claude_code",
            user_home=tmp_path,
        )
    )
    assert str(Path(os.path.realpath(abs_gm_ws)) / ".gitmodules") in agm_params.values()

    if sys.platform != "win32":
        sym_gm_ws = tmp_path / "sym-gm-ws"
        (sym_gm_ws / "nested" / ".git").mkdir(parents=True, mode=0o700)
        (sym_gm_ws / "real_gm").write_text('[submodule "sm"]\n\tpath = sm\n', encoding="utf-8")
        os.symlink(sym_gm_ws / "real_gm", sym_gm_ws / "nested" / ".gitmodules")
        (sym_gm_ws / "nested" / ".git" / "config").write_text(
            '[submodule "sm"]\n\tupdate = checkout\n',
            encoding="utf-8",
        )
        with pytest.raises(sandbox_runtime.SandboxRuntimeError) as exc_sgm:
            sandbox_runtime.compile_macos_seatbelt_profile(
                sandbox_runtime.SandboxSpec(
                    csk_home=sb_csk,
                    workspace_rw=sym_gm_ws,
                    home_slot_data_rw=sb_slot,
                    store_ro=sb_store,
                    session_dir_ro=sb_sess,
                    tmp_rw=sb_tmp,
                    harness="claude_code",
                    user_home=tmp_path,
                )
            )
        assert exc_sgm.value.code == "sandbox_spec_invalid"

    # Live Linux bwrap checks across ws_lex, wt0_ws, lwt_d_ws, and abs_gm_ws.
    _check_unsupported_directives(
        ws_lex,
        "[core]\n"
        '\tfsmonitor = "sh -c \\"echo \\\\\' ; ./evil_dq.sh ; echo \\\\\'\\""\n'
        "\tsshCommand = ssh -I ./evil_p11.so example.com\n"
        "[diff]\n"
        "\texternal = ./a://evil_colon.sh\n"
        '[diff "d2"]\n'
        "\ttextconv = sh 'evil$x.sh'\n"
        '[diff "d3"]\n'
        "\ttextconv = python3 -m mypkg --flag\n",
    )
    _protect_data_files(ws_lex, ("evil_dq.sh", "evil_p11.so", "a:/evil_colon.sh", "evil$x.sh"))
    if sys.platform.startswith("linux") and sandbox_runtime.probe_sandbox_runtime().available:
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_slot)}
        for ws_dir, ro_rels in (
            (ws_lex, ("evil_dq.sh", "evil_p11.so", "a:/evil_colon.sh", "evil$x.sh")),
            (wt0_ws, ("alt0/hook0.sh",)),
            (lwt_d_ws, ("alt_lwt/wt_hooks/pre-commit",)),
            (abs_gm_ws, (".gitmodules", "evil_sub.sh")),
        ):
            prep = sandbox_runtime.build_sandbox_command(
                sandbox_runtime.SandboxSpec(
                    csk_home=sb_csk,
                    workspace_rw=ws_dir,
                    home_slot_data_rw=sb_slot,
                    store_ro=sb_store,
                    session_dir_ro=sb_sess,
                    tmp_rw=sb_tmp,
                    harness="claude_code",
                    user_home=tmp_path,
                ),
                [
                    sandbox_py,
                    "-c",
                    """
import errno, os, sys
ws = sys.argv[1]
for rel in sys.argv[2:]:
    try:
        with open(os.path.join(ws, rel), "a", encoding="utf-8") as fh:
            fh.write("pwn\\n")
        sys.exit(85)
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            sys.exit(86)
print("ALLOWLIST_RO_OK")
""",
                    str(ws_dir),
                    *ro_rels,
                ],
                child_env,
                cwd=ws_dir,
            )
            try:
                res = subprocess.run(
                    prep.argv,
                    env={**child_env, **prep.env_overrides},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert res.returncode == 0, f"{ws_dir}: {res.stderr}"
                assert "ALLOWLIST_RO_OK" in res.stdout
            finally:
                sandbox_runtime.cleanup_sandbox_command(prep)

    assert not (ws_lex / "mypkg.py").exists()
    assert not (ws_lex / "mypkg").exists()

    # 5. Full Unicode casefold equivalence classes in Seatbelt ERE.
    assert "(K|k|\u212a)" in sandbox_runtime._seatbelt_ci_path_suffix("hooks")
    assert "(S|s|\u017f)" in sandbox_runtime._seatbelt_ci_path_suffix("hooks")
    assert "(K|k|\u212a)" in sandbox_runtime._seatbelt_ci_path_suffix("\u212a.sh")
    for ch_dz in ("\u01c4", "\u01c5", "\u01c6"):
        assert "(\u01c4|\u01c5|\u01c6)" in sandbox_runtime._seatbelt_ci_path_suffix(f"{ch_dz}.sh")
    for ch_ss in ("\u00df", "\u1e9e"):
        assert "(\u00df|\u1e9e)" in sandbox_runtime._seatbelt_ci_path_suffix(f"{ch_ss}.sh")
    assert "[Ii]\\.(S|s|\u017f)[Hh]" == sandbox_runtime._seatbelt_ci_path_suffix("i.sh")
    assert "\u0130" not in sandbox_runtime._seatbelt_ci_path_suffix("items")
    assert "\u0131" not in sandbox_runtime._seatbelt_ci_path_suffix("items")

    # 6. gateway_proxy: per-group byte cap, duplicate dedup, Bearer PHP4 \/, and 10-secret Gson/PHP4 survival.
    oversized = "a" * 131050 + "&<>"
    norm_sec = "sk-live-secret&<>+='\"`/"
    mixed_vars = gateway_proxy.expand_secret_variants([oversized, norm_sec])
    norm_j = json.dumps(norm_sec, ensure_ascii=False)[1:-1]
    assert norm_j.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e").encode("utf-8") in mixed_vars

    t_spin = time.monotonic()
    _ = gateway_proxy.expand_secret_variants(["&" * 40000 + "<>"])
    assert time.monotonic() - t_spin < 1.0

    dup_base = ("sk+&<>='\"`/\u00e9" * 20)[:200]
    assert gateway_proxy.expand_secret_variants([dup_base, dup_base]) == gateway_proxy.expand_secret_variants([dup_base])

    bearer_worst = "Bearer " + ("sk+&<>='\"`/\u00e9" * 20)[:200]
    bearer_bare = bearer_worst[7:]
    bw_vars = gateway_proxy.expand_secret_variants([bearer_worst])
    assert len(bw_vars) <= gateway_proxy._MAX_VARIANTS_PER_SECRET
    bw_php4_slash = (
        json.dumps(bearer_bare, ensure_ascii=False)[1:-1]
        .replace("&", r"\u0026")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("'", r"\u0027")
        .replace(r"\"", r"\u0022")
        .replace("/", r"\/")
        .encode("utf-8")
    )
    assert bw_php4_slash in bw_vars
    php_upper = bw_php4_slash.replace(rb"\u003c", rb"\u003C").replace(rb"\u003e", rb"\u003E")
    assert php_upper in bw_vars
    assert php_upper.replace(rb"\/", b"/") in bw_vars

    ten_secrets = [f"s{idx}-" + ("+&<>='\"`/\u00e9" * 20)[:200] for idx in range(10)]
    ten_vars = gateway_proxy.expand_secret_variants(ten_secrets)
    for sec_i in ten_secrets:
        sj = json.dumps(sec_i, ensure_ascii=False)[1:-1]
        go_i = sj.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e")
        gson_i = go_i.replace("=", r"\u003d").replace("'", r"\u0027").encode("utf-8")
        php4_i = go_i.replace("'", r"\u0027").replace(r"\"", r"\u0022").encode("utf-8")
        assert go_i.encode("utf-8") in ten_vars
        assert gson_i in ten_vars
        assert php4_i in ten_vars
        php_upper = php4_i.replace(rb"\u003c", rb"\u003C").replace(rb"\u003e", rb"\u003E")
        assert php_upper in ten_vars
        assert php_upper.replace(b"/", rb"\/") in ten_vars

    # 7. profile_slots: write_slot_metadata on 0o500 slot_dir raises ProfileSlotError("slot_store_untrusted").
    if sys.platform != "win32":
        p37_home, _, _, _ = _setup_env(tmp_path / "perm37-home", monkeypatch, profile_name="dev")
        s37 = profile_slots.fork_slot(p37_home, "dev", slot_tag="s1", harness="codex_cli", auth_mode="none")
        meta37 = profile_slots.read_slot_metadata(p37_home, "dev", "s1")
        assert meta37 is not None
        os.chmod(s37.path, 0o500)
        try:
            with pytest.raises(profile_slots.ProfileSlotError) as exc_wmeta:
                profile_slots.write_slot_metadata(p37_home, meta37)
            assert exc_wmeta.value.code == "slot_store_untrusted"
            assert "Permission denied" in str(exc_wmeta.value)
        finally:
            os.chmod(s37.path, 0o700)
