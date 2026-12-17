"""CLI and runtime tests for SafeName profile slots, monotone policy, busy-home flow, and GC."""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import Any

import httpx
import pytest

from csk import (
    agent_env,
    agent_run,
    cli,
    config,
    exit_codes,
    gateway_config,
    gateway_keychain,
    gateway_ledger,
    gateway_proxy,
    profile_slots,
    station_runtime,
)
from csk.gateway_keychain import GatewayCredentialStore, Tier1FileSecretBackend
from csk.station_control import module_argv
from csk.station_store import StationError


def _make_role_package(
    path: Path,
    *,
    name: str = "dev",
    model: str | None = None,
    root_content: str | None = None,
) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)
    if root_content is not None:
        ctx = path / "context"
        ctx.mkdir(mode=0o700, parents=True, exist_ok=True)
        root_md = ctx / "root.md"
        root_md.write_text(root_content, encoding="utf-8")
        if os.name == "posix":
            os.chmod(ctx, 0o700)
            os.chmod(root_md, 0o600)
        pkg: dict[str, Any] = {
            "schema_version": 2,
            "name": name,
            "version": "1.0.0",
            "context": {"modules": [{"path": "root.md"}]},
        }
    else:
        pkg = {"schema_version": 1, "name": name, "version": "1.0.0"}
    ctx_json = path / "agent-context.json"
    ctx_json.write_text(json.dumps(pkg), encoding="utf-8")
    if os.name == "posix":
        os.chmod(ctx_json, 0o600)
    if model is not None:
        models_json = path / "agent-models.json"
        models_json.write_text(
            json.dumps({"schema_version": 1, "models": {"claude_code": {"model": model}}}),
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(models_json, 0o600)
    return path


def _make_executable(tools_dir: Path, name: str, code: str) -> Path:
    tools_dir.mkdir(parents=True, exist_ok=True)
    exe = tools_dir / name
    exe.write_text("#!" + sys.executable + "\n" + code, encoding="utf-8")
    exe.chmod(0o700)
    return exe


class _FakeTTYStream(io.StringIO):
    """Minimal StringIO reporting isatty() == True for deterministic interactive TTY tests."""

    def isatty(self) -> bool:
        return True


def _setup_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    config_doc: dict[str, Any] | None = None,
    system_doc: dict[str, Any] | None = None,
) -> tuple[Path, Path, Path, dict[str, str]]:
    user_home = tmp_path / "user"
    user_home.mkdir(mode=0o700, exist_ok=True)
    mgr = tmp_path / "manager"
    mgr.mkdir(mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(mgr, 0o700)
    tools = tmp_path / "tools"
    tools.mkdir(mode=0o700, exist_ok=True)

    cfg_path = mgr / "config.json"
    if config_doc is not None:
        full_cfg: dict[str, Any] = {
            "schema_version": 11,
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            **config_doc,
        }
        cfg_path.write_text(json.dumps(full_cfg), encoding="utf-8")
        cfg_path.chmod(0o600)

    sys_cfg_path = tmp_path / "system-config.json"
    if system_doc is not None:
        sys_cfg_path.write_text(json.dumps(system_doc), encoding="utf-8")
        sys_cfg_path.chmod(0o600)
        config.set_system_config_test_mode(True)

    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setenv("USERPROFILE", str(user_home))
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
    path_val = os.pathsep.join((str(tools), os.defpath))
    monkeypatch.setenv("PATH", path_val)
    monkeypatch.chdir(tmp_path)

    sub_env = {
        **os.environ,
        "HOME": str(user_home),
        "USERPROFILE": str(user_home),
        "CSK_CONFIG": str(cfg_path),
        "CSK_SYSTEM_CONFIG": str(sys_cfg_path),
        "PATH": path_val,
    }
    return mgr, tools, sys_cfg_path, sub_env


def _clear_headless_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in exit_codes.HEADLESS_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _mock_all_tty(monkeypatch: pytest.MonkeyPatch, stdin_text: str = "") -> tuple[_FakeTTYStream, _FakeTTYStream, _FakeTTYStream]:
    fake_in = _FakeTTYStream(stdin_text)
    fake_out = _FakeTTYStream()
    fake_err = _FakeTTYStream()
    monkeypatch.setattr(sys, "stdin", fake_in)
    monkeypatch.setattr(sys, "stdout", fake_out)
    monkeypatch.setattr(sys, "stderr", fake_err)
    return fake_in, fake_out, fake_err


@pytest.fixture(autouse=True)
def _restore_system_test_mode() -> Any:
    prev = config.set_system_config_test_mode(None)
    config.set_system_config_test_mode(prev)
    try:
        yield
    finally:
        config.set_system_config_test_mode(prev)


# ---------------------------------------------------------------------------
# 1. csk profile fork, slots, prune-slots CLI end-to-end
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="managed profile slots require POSIX")
def test_cli_profile_fork_slots_prune_slots_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _tools, _sys_path, _env = _setup_env(tmp_path, monkeypatch)
    role_src = _make_role_package(tmp_path / "role", name="dev")

    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()

    # Empty listing in both JSON and text forms.
    assert cli.main(["profile", "slots", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli.main(["profile", "slots"]) == 0
    assert "No profile slots found." in capsys.readouterr().out

    # Fork a persistent named slot with brokered_placeholder and --no-track-parent.
    rc = cli.main(
        [
            "profile",
            "fork",
            "dev",
            "--tag",
            "w1",
            "--auth-mode",
            "brokered_placeholder",
            "--no-track-parent",
            "--json",
        ]
    )
    assert rc == 0
    w1_doc = json.loads(capsys.readouterr().out)
    assert w1_doc["root_profile"] == "dev"
    assert w1_doc["slot_tag"] == "w1"
    assert w1_doc["ref"] == "dev@w1"
    assert w1_doc["slot_auth_mode"] == "brokered_placeholder"
    assert w1_doc["track_parent"] is False
    assert w1_doc["ephemeral"] is False
    assert w1_doc["leased"] is False
    assert "@" not in w1_doc["path"] and "~" not in w1_doc["path"]
    meta_mode = stat.S_IMODE(Path(w1_doc["metadata_path"]).lstat().st_mode)
    assert meta_mode == 0o600

    # Fork an ephemeral slot without --tag (auto-generates tmp-<12hex>).
    assert cli.main(["profile", "fork", "dev", "--ephemeral", "--json"]) == 0
    eph_doc = json.loads(capsys.readouterr().out)
    assert re.fullmatch(r"tmp-[0-9a-f]{12}", eph_doc["slot_tag"]) is not None
    assert eph_doc["ephemeral"] is True
    assert eph_doc["track_parent"] is True

    # Fork a second persistent slot in text mode.
    assert cli.main(["profile", "fork", "dev", "--tag", "w2"]) == 0
    fork_text = capsys.readouterr().out
    assert "forked dev@w2" in fork_text

    # Auth-mode refusals at CLI boundary (exit 3).
    rc_bad_sym = cli.main(
        ["profile", "fork", "dev", "--tag", "w3", "--auth-mode", "symlink_subscription", "--harness", "claude"]
    )
    err_sym = capsys.readouterr().err
    assert rc_bad_sym == exit_codes.EXIT_POLICY
    assert "slot_auth_mode_unsupported" in err_sym

    rc_bad_copy = cli.main(
        ["profile", "fork", "dev", "--tag", "w3", "--auth-mode", "copy_api_token", "--harness", "claude"]
    )
    err_copy = capsys.readouterr().err
    assert rc_bad_copy == exit_codes.EXIT_POLICY
    assert "slot_auth_mode_unsupported" in err_copy

    rc_bad_tag = cli.main(["profile", "fork", "dev", "--tag", "bad@tag"])
    err_tag = capsys.readouterr().err
    assert rc_bad_tag == exit_codes.EXIT_USAGE
    assert "slot_tag_invalid" in err_tag

    # Listing shows all 3 slots in JSON and text.
    assert cli.main(["profile", "slots", "dev", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [row["slot_tag"] for row in listed] == sorted(["w1", "w2", eph_doc["slot_tag"]])

    assert cli.main(["profile", "slots", "dev"]) == 0
    slots_text = capsys.readouterr().out
    assert "dev@w1" in slots_text and "dev@w2" in slots_text and eph_doc["ref"] in slots_text

    # Dry-run prune-slots (default ephemeral-only) predicts pruning only the ephemeral slot.
    assert cli.main(["profile", "prune-slots", "dev", "--dry-run", "--json"]) == 0
    dry_res = json.loads(capsys.readouterr().out)
    assert dry_res["dry_run"] is True
    assert dry_res["pruned_count"] == 1
    assert dry_res["pruned"][0]["slot_tag"] == eph_doc["slot_tag"]
    assert {row["slot_tag"] for row in dry_res["skipped_persistent"]} == {"w1", "w2"}
    assert profile_slots.slot_exists(mgr, "dev", eph_doc["slot_tag"])

    # Real --ephemeral-only removes only the ephemeral slot.
    assert cli.main(["profile", "prune-slots", "dev", "--ephemeral-only", "--json"]) == 0
    eph_res = json.loads(capsys.readouterr().out)
    assert eph_res["pruned_count"] == 1
    assert not profile_slots.slot_exists(mgr, "dev", eph_doc["slot_tag"])
    assert profile_slots.slot_exists(mgr, "dev", "w1")
    assert profile_slots.slot_exists(mgr, "dev", "w2")

    # Holding a live lease on w1 protects w1 even under --all-idle, while idle w2 is pruned.
    agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True, slot_tag="w1")
    with agent_env.home_lease(mgr, "claude_code", "dev", slot_tag="w1"):
        assert cli.main(["profile", "slots", "dev", "--json"]) == 0
        leased_rows = {row["slot_tag"]: row for row in json.loads(capsys.readouterr().out)}
        assert leased_rows["w1"]["leased"] is True
        assert leased_rows["w1"]["leased_harnesses"] == ["claude_code"]
        assert leased_rows["w2"]["leased"] is False

        assert cli.main(["profile", "prune-slots", "dev", "--all-idle", "--json"]) == 0
        prune_res = json.loads(capsys.readouterr().out)
        assert [row["slot_tag"] for row in prune_res["pruned"]] == ["w2"]
        assert [row["slot_tag"] for row in prune_res["skipped_leased"]] == ["w1"]
        assert profile_slots.slot_exists(mgr, "dev", "w1")
        assert not profile_slots.slot_exists(mgr, "dev", "w2")

    # After release, --all-idle prunes w1 as well (text mode).
    assert cli.main(["profile", "prune-slots", "dev", "--all-idle"]) == 0
    prune_text = capsys.readouterr().out
    assert "pruned 1 slot(s)" in prune_text
    assert "dev@w1" in prune_text
    assert cli.main(["profile", "slots", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


# ---------------------------------------------------------------------------
# 2. csk run --slot & profile@tag ingress sugar + conflict refusal + auto-fork
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="managed launches require POSIX")
def test_run_slot_flag_and_at_sugar_and_conflict_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, tools, _sys_path, _env = _setup_env(tmp_path, monkeypatch)
    role_src = _make_role_package(tmp_path / "role", name="dev")
    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()

    out_file = tmp_path / "child-out.json"
    _make_executable(
        tools,
        "claude",
        f"""import json, os, sys
from pathlib import Path
Path({str(out_file)!r}).write_text(json.dumps({{"home": os.environ["CLAUDE_CONFIG_DIR"], "argv": sys.argv[1:]}}))
""",
    )

    # 1. Explicit --slot w1 auto-forks w1 with auth_mode="none" and launches in slot home.
    assert cli.main(["run", "--harness", "claude", "--profile", "dev", "--slot", "w1"]) == 0
    capsys.readouterr()
    rec_w1 = json.loads(out_file.read_text(encoding="utf-8"))
    expected_w1 = str(profile_slots.slot_managed_home(mgr, "dev", "w1", "claude_code"))
    assert rec_w1["home"] == expected_w1
    assert "@" not in rec_w1["home"] and "~" not in rec_w1["home"]
    meta_w1 = profile_slots.read_slot_metadata(mgr, "dev", "w1")
    assert meta_w1 is not None
    assert meta_w1.slot_auth_mode == "none"
    assert meta_w1.ephemeral is False

    # 2. Inline profile@tag sugar auto-forks w2 cleanly.
    assert cli.main(["run", "--harness", "claude", "--profile", "dev@w2"]) == 0
    capsys.readouterr()
    rec_w2 = json.loads(out_file.read_text(encoding="utf-8"))
    expected_w2 = str(profile_slots.slot_managed_home(mgr, "dev", "w2", "claude_code"))
    assert rec_w2["home"] == expected_w2

    # 3. Matching profile@w1 + --slot w1 succeeds in --check --json and reports slot_tag.
    assert cli.main(["run", "--harness", "claude", "--profile", "dev@w1", "--slot", "w1", "--check", "--json"]) == 0
    check_doc = json.loads(capsys.readouterr().out)
    assert check_doc["profile"] == "dev"
    assert check_doc["slot_tag"] == "w1"

    # 4. Conflicting profile@w1 + --slot w2 fails closed (exit 3, slot_ref_conflict).
    rc_conflict = cli.main(["run", "--harness", "claude", "--profile", "dev@w1", "--slot", "w2", "--check"])
    err_conflict = capsys.readouterr().err
    assert rc_conflict == exit_codes.EXIT_POLICY
    assert "slot_ref_conflict" in err_conflict

    # 5. Invalid slot syntax is refused fail-closed at ingress.
    for bad_ref, expected_code in (
        ("dev@w1@w2", "slot_ref_invalid"),
        ("dev@~bad", "slot_tag_invalid"),
        ("dev@../escape", "slot_tag_invalid"),
    ):
        rc_bad = cli.main(["run", "--harness", "claude", "--profile", bad_ref, "--check"])
        err_bad = capsys.readouterr().err
        assert rc_bad == exit_codes.EXIT_USAGE, (bad_ref, rc_bad, err_bad)
        assert expected_code in err_bad


@pytest.mark.skipif(os.name != "posix", reason="managed launches require POSIX")
def test_run_slot_auto_fork_uses_brokered_placeholder_when_gateway_uses_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gw_doc = {
        "driver": "static-secret-gateway",
        "url": "https://api-gw.corp.example",
        "auth": {
            "mode": "static_secret",
            "swap_mode": "brokered_placeholder",
            "inject_header": "x-api-key",
            "inject_prefix": "",
        },
        "provider_prefixes": {"anthropic": "/anthropic"},
    }
    mgr, tools, _sys_path, _env = _setup_env(
        tmp_path,
        monkeypatch,
        config_doc={
            "network": {
                "route": "gateway",
                "gateway": "corp-ph",
                "gateways": {"corp-ph": gw_doc},
            }
        },
    )
    monkeypatch.setattr(
        gateway_keychain,
        "default_secret_backend",
        lambda home, posture="permissive": Tier1FileSecretBackend(home, posture=posture),
    )
    gw_profile = gateway_config.parse_gateway_profile("corp-ph", gw_doc)
    GatewayCredentialStore(mgr).store_static_secret(gw_profile, "sk-ant-real-brokered-secret")

    role_src = _make_role_package(tmp_path / "role", name="dev")
    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()

    out_file = tmp_path / "child-gw.json"
    _make_executable(
        tools,
        "claude",
        f"""import json, os
from pathlib import Path
Path({str(out_file)!r}).write_text(json.dumps({{
    "home": os.environ["CLAUDE_CONFIG_DIR"],
    "auth_token": os.environ.get("ANTHROPIC_AUTH_TOKEN"),
    "api_key": os.environ.get("ANTHROPIC_API_KEY"),
}}))
""",
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ambient-must-be-scrubbed")

    assert cli.main(["run", "--harness", "claude", "--profile", "dev@gw1"]) == 0
    capsys.readouterr()

    meta = profile_slots.read_slot_metadata(mgr, "dev", "gw1")
    assert meta is not None
    assert meta.slot_auth_mode == "brokered_placeholder"

    child_info = json.loads(out_file.read_text(encoding="utf-8"))
    assert child_info["home"] == str(profile_slots.slot_managed_home(mgr, "dev", "gw1", "claude_code"))
    assert isinstance(child_info["auth_token"], str) and child_info["auth_token"].startswith("csk-ph-")
    assert child_info["api_key"] is None


# ---------------------------------------------------------------------------
# 3. Monotone <root_profile> Policy Resolution & System Policy Lock Enforcement
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="managed launches require POSIX")
def test_monotone_root_profile_policy_and_system_lock_enforced_on_slots(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, tools, sys_cfg_path, _env = _setup_env(
        tmp_path,
        monkeypatch,
        config_doc={
            "network": {
                "gateways": {
                    "bound-gw": {
                        "url": "https://gateway.corp.example",
                        "auth": {"mode": "none"},
                        "provider_prefixes": {"anthropic": "/anthropic"},
                    }
                },
                "gateway_bindings": {"dev": "bound-gw"},
            }
        },
        system_doc={
            "schema_version": 4,
            "locked": ["environments.permissions.dev"],
            "environments": {"permissions": {"dev": "native"}},
        },
    )
    role_src = _make_role_package(
        tmp_path / "role",
        name="dev",
        model="claude-sonnet-profile-default",
        root_content="# Root profile policy context\n",
    )
    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()

    _make_executable(tools, "claude", "import sys; sys.exit(0)\n")

    # Fork and prepare slot dev@w1.
    assert cli.main(["profile", "fork", "dev", "--tag", "w1"]) == 0
    capsys.readouterr()
    frag_w1 = agent_env.prepare(mgr, "claude_code", "dev", slot_tag="w1")

    # Root-profile context, model, and gateway binding resolve strictly against 'dev' on slot dev@w1.
    slot_home = profile_slots.slot_managed_home(mgr, "dev", "w1", "claude_code")
    assert (slot_home / "CLAUDE.md").is_file()
    planned_w1 = agent_run.plan(mgr, frag_w1, offline=True, slot_tag="w1", cwd=tmp_path)
    assert planned_w1.slot_tag == "w1"
    assert "claude-sonnet-profile-default" in planned_w1.argv

    assert cli.main(["run", "--harness", "claude", "--profile", "dev@w1", "--check", "--json"]) == 0
    check_doc = json.loads(capsys.readouterr().out)
    assert check_doc["profile"] == "dev"
    assert check_doc["slot_tag"] == "w1"
    assert check_doc["gateway"] == "bound-gw"
    assert check_doc["route"] == "gateway"

    # System Policy lock "environments.permissions.dev" = "native" MUST block widening on dev@w1!
    for widening_argv in (
        ["run", "--harness", "claude", "--profile", "dev@w1", "--permissions", "yolo"],
        ["run", "--harness", "claude", "--profile", "dev@w1", "--permissions", "sandboxed_bypass"],
        ["run", "--harness", "claude", "--profile", "dev@w1", "--", "--dangerously-skip-permissions"],
    ):
        rc = cli.main(widening_argv)
        err = capsys.readouterr().err
        assert rc == exit_codes.EXIT_POLICY, (widening_argv, rc, err)
        assert "environment_permissions_locked" in err, (widening_argv, err)

    # Locking environments.permissions.dev = "sandboxed_bypass" also refuses yolo widening on dev@w1.
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 4,
                "locked": ["environments.permissions.dev"],
                "environments": {"permissions": {"dev": "sandboxed_bypass"}},
            }
        ),
        encoding="utf-8",
    )
    rc_floor = cli.main(["run", "--harness", "claude", "--profile", "dev@w1", "--permissions", "yolo", "--check"])
    err_floor = capsys.readouterr().err
    assert rc_floor == exit_codes.EXIT_POLICY
    assert "policy_widening_forbidden" in err_floor


# ---------------------------------------------------------------------------
# 4. Busy Home Flow: Headless Fail-Closed, Interactive TTY Prompt, & allow_slot_cloning=false
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="managed launches require POSIX")
def test_busy_home_headless_fails_closed_lease_conflict_home_busy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, tools, _sys_path, _env = _setup_env(tmp_path, monkeypatch)
    role_src = _make_role_package(tmp_path / "role", name="dev")
    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()
    _make_executable(tools, "claude", "import sys; sys.exit(0)\n")
    agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)

    prompt_calls = 0

    def _forbidden_prompt(_profile: str, _env_id: str) -> agent_run.BusyHomeDecision:
        nonlocal prompt_calls
        prompt_calls += 1
        return agent_run.BusyHomeDecision(action="named_slot", slot_tag="should-not-run")

    monkeypatch.setattr(agent_run, "_BUSY_HOME_PROMPT_CALLBACK", _forbidden_prompt)

    with agent_env.home_lease(mgr, "claude_code", "dev"):
        # Case 1: Non-TTY streams -> fail closed lease_conflict (reason_code=home_busy), exit 4.
        rc_notty = cli.main(["run", "--harness", "claude", "--profile", "dev"])
        err_notty = capsys.readouterr().err
        assert rc_notty == exit_codes.EXIT_LOCK
        assert "lease_conflict" in err_notty and "home_busy" in err_notty
        assert prompt_calls == 0

        # Direct call verifies typed reason_code attribute.
        parser = cli.build_parser()
        parsed_args = parser.parse_args(["run", "--harness", "claude", "--profile", "dev"])
        parsed_args.native_args = []
        with pytest.raises(profile_slots.ProfileSlotError) as exc_info:
            agent_run.run(parsed_args, busy_home_prompt=_forbidden_prompt)
        assert exc_info.value.code == "lease_conflict"
        assert exc_info.value.reason_code == "home_busy"
        assert prompt_calls == 0

        # Case 2: All 3 streams TTY + --non-interactive -> still fails closed without prompting.
        _clear_headless_env(monkeypatch)
        _in2, _out2, err2 = _mock_all_tty(monkeypatch)
        rc_ni = cli.main(["run", "--harness", "claude", "--profile", "dev", "--non-interactive"])
        err_ni = err2.getvalue()
        assert rc_ni == exit_codes.EXIT_LOCK
        assert "lease_conflict" in err_ni and "home_busy" in err_ni
        assert prompt_calls == 0

        # Case 3: All 3 streams TTY + CI=true -> still fails closed without prompting.
        _in3, _out3, err3 = _mock_all_tty(monkeypatch)
        monkeypatch.setenv("CI", "true")
        rc_ci = cli.main(["run", "--harness", "claude", "--profile", "dev"])
        err_ci = err3.getvalue()
        assert rc_ci == exit_codes.EXIT_LOCK
        assert "lease_conflict" in err_ci and "home_busy" in err_ci
        assert prompt_calls == 0

    assert profile_slots.list_slots(mgr, "dev") == []


@pytest.mark.skipif(os.name != "posix", reason="managed launches require POSIX")
def test_busy_home_interactive_tty_prompt_abort_named_and_ephemeral(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, tools, _sys_path, _env = _setup_env(tmp_path, monkeypatch)
    role_src = _make_role_package(tmp_path / "role", name="dev")
    assert cli.main(["profile", "install", str(role_src)]) == 0

    launched_homes: list[str] = []
    out_file = tmp_path / "tty-child.json"
    _make_executable(
        tools,
        "claude",
        f"""import json, os
from pathlib import Path
Path({str(out_file)!r}).write_text(json.dumps({{"home": os.environ["CLAUDE_CONFIG_DIR"]}}))
""",
    )
    agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)

    _clear_headless_env(monkeypatch)
    _mock_all_tty(monkeypatch)

    def _run_args() -> argparse.Namespace:
        parser = cli.build_parser()
        ns = parser.parse_args(["run", "--harness", "claude", "--profile", "dev"])
        ns.native_args = []
        return ns

    with agent_env.home_lease(mgr, "claude_code", "dev"):
        # 1. Explicit abort choice -> fails closed lease_conflict (reason_code="home_busy").
        with pytest.raises(profile_slots.ProfileSlotError) as exc_abort:
            agent_run.run(
                _run_args(),
                busy_home_prompt=lambda _p, _e: agent_run.BusyHomeDecision(action="abort"),
            )
        assert exc_abort.value.code == "lease_conflict"
        assert exc_abort.value.reason_code == "home_busy"
        assert profile_slots.list_slots(mgr, "dev") == []

        # 2. Named persistent slot choice -> forks persistent slot & launches in its managed home.
        rc_named = agent_run.run(
            _run_args(),
            busy_home_prompt=lambda _p, _e: agent_run.BusyHomeDecision(action="named_slot", slot_tag="work-2"),
        )
        assert rc_named == 0
        named_home = json.loads(out_file.read_text(encoding="utf-8"))["home"]
        assert named_home == str(profile_slots.slot_managed_home(mgr, "dev", "work-2", "claude_code"))
        launched_homes.append(named_home)
        named_meta = profile_slots.read_slot_metadata(mgr, "dev", "work-2")
        assert named_meta is not None and named_meta.ephemeral is False

        # 3. Ephemeral slot choice -> forks tmp-<12hex> ephemeral slot & launches cleanly.
        rc_eph = agent_run.run(
            _run_args(),
            busy_home_prompt=lambda _p, _e: agent_run.BusyHomeDecision(action="ephemeral_slot"),
        )
        assert rc_eph == 0
        eph_home = json.loads(out_file.read_text(encoding="utf-8"))["home"]
        launched_homes.append(eph_home)
        all_slots = profile_slots.list_slots(mgr, "dev")
        eph_slots = [s for s in all_slots if s.ephemeral]
        assert len(eph_slots) == 1
        assert re.fullmatch(r"tmp-[0-9a-f]{12}", eph_slots[0].slot_tag) is not None
        assert eph_home == str(profile_slots.slot_managed_home(mgr, "dev", eph_slots[0].slot_tag, "claude_code"))

    # 4. Exercise real _prompt_busy_home stdin/stderr text interactions directly.
    _mock_all_tty(monkeypatch, "1\n")
    assert agent_run._prompt_busy_home("dev", "claude_code") == agent_run.BusyHomeDecision(action="abort")

    _mock_all_tty(monkeypatch, "2\nw9\n")
    assert agent_run._prompt_busy_home("dev", "claude_code") == agent_run.BusyHomeDecision(
        action="named_slot", slot_tag="w9"
    )

    _mock_all_tty(monkeypatch, "3\n")
    assert agent_run._prompt_busy_home("dev", "claude_code") == agent_run.BusyHomeDecision(action="ephemeral_slot")

    _mock_all_tty(monkeypatch, "")
    assert agent_run._prompt_busy_home("dev", "claude_code") == agent_run.BusyHomeDecision(action="abort")


@pytest.mark.skipif(os.name != "posix", reason="managed launches require POSIX")
def test_allow_slot_cloning_false_fails_closed_without_prompting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, tools, _sys_path, _env = _setup_env(
        tmp_path,
        monkeypatch,
        system_doc={
            "schema_version": 4,
            "locked": ["environments.allow_slot_cloning"],
            "environments": {"allow_slot_cloning": False},
        },
    )
    role_src = _make_role_package(tmp_path / "role", name="dev")
    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()
    _make_executable(tools, "claude", "import sys; sys.exit(0)\n")
    agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)

    # 1. Explicit csk profile fork refuses policy_widening_forbidden (exit 3).
    rc_fork = cli.main(["profile", "fork", "dev", "--tag", "w1"])
    err_fork = capsys.readouterr().err
    assert rc_fork == exit_codes.EXIT_POLICY
    assert "policy_widening_forbidden" in err_fork

    # 2. Explicit uncreated slot on csk run refuses policy_widening_forbidden (exit 3).
    rc_run_slot = cli.main(["run", "--harness", "claude", "--profile", "dev@w1"])
    err_run_slot = capsys.readouterr().err
    assert rc_run_slot == exit_codes.EXIT_POLICY
    assert "policy_widening_forbidden" in err_run_slot

    # 3. Busy root home on interactive TTY MUST fail closed immediately WITHOUT invoking prompt!
    _clear_headless_env(monkeypatch)
    _mock_all_tty(monkeypatch)
    prompted = False

    def _never_prompt(_profile: str, _env_id: str) -> agent_run.BusyHomeDecision:
        nonlocal prompted
        prompted = True
        return agent_run.BusyHomeDecision(action="ephemeral_slot")

    parser = cli.build_parser()
    ns = parser.parse_args(["run", "--harness", "claude", "--profile", "dev"])
    ns.native_args = []

    with agent_env.home_lease(mgr, "claude_code", "dev"):
        with pytest.raises(profile_slots.ProfileSlotError) as exc_busy:
            agent_run.run(ns, busy_home_prompt=_never_prompt)
        assert exc_busy.value.code == "lease_conflict"
        assert exc_busy.value.reason_code == "home_busy"
        assert prompted is False


# ---------------------------------------------------------------------------
# 5. Concurrent Multi-Slot Runs & Distinct slot_tag Telemetry
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="concurrent POSIX flock leases required")
def test_concurrent_multi_slot_runs_and_distinct_slot_tag_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gw_doc = {
        "driver": "managed-gateway",
        "url": "https://gateway.corp.example",
        "auth": {"mode": "none"},
        "provider_prefixes": {"anthropic": "/anthropic"},
        "telemetry_sink": {"enabled": True},
    }
    mgr, tools, _sys_path, sub_env = _setup_env(
        tmp_path,
        monkeypatch,
        config_doc={
            "network": {
                "route": "gateway",
                "gateway": "corp-gw",
                "gateways": {"corp-gw": gw_doc},
            }
        },
    )
    role_src = _make_role_package(tmp_path / "role", name="dev")
    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()

    # Part A: 3 simultaneous OS subprocesses holding concurrent slot leases (w1, w2, w3).
    barrier = tmp_path / "release-subprocs"
    ready_dir = tmp_path / "ready-subprocs"
    ready_dir.mkdir()
    _make_executable(
        tools,
        "claude",
        f"""import json, os, time
from pathlib import Path
home = os.environ["CLAUDE_CONFIG_DIR"]
tag = Path(home).parent.name
(Path({str(ready_dir)!r}) / f"{{tag}}.json").write_text(json.dumps({{"home": home, "pid": os.getpid()}}))
while not Path({str(barrier)!r}).exists():
    time.sleep(0.02)
""",
    )

    procs: list[subprocess.Popen[str]] = []
    try:
        for tag in ("w1", "w2", "w3"):
            procs.append(
                subprocess.Popen(
                    module_argv("csk.__main__", "run", "--harness", "claude", "--profile", f"dev@{tag}"),
                    env=sub_env,
                    cwd=tmp_path,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            ready_files = {p.stem for p in ready_dir.glob("*.json")}
            if ready_files == {"w1", "w2", "w3"}:
                break
            if any(proc.poll() is not None for proc in procs):
                break
            time.sleep(0.03)
        assert {p.stem for p in ready_dir.glob("*.json")} == {"w1", "w2", "w3"}, [
            (p.returncode, p.stderr.read() if p.poll() is not None and p.stderr else "") for p in procs
        ]

        # All 3 slot homes are distinct and simultaneously leased; root profile idle check refuses.
        observed_homes = {
            tag: json.loads((ready_dir / f"{tag}.json").read_text(encoding="utf-8"))["home"]
            for tag in ("w1", "w2", "w3")
        }
        assert len(set(observed_homes.values())) == 3
        for tag, home_str in observed_homes.items():
            assert home_str == str(profile_slots.slot_managed_home(mgr, "dev", tag, "claude_code"))

        assert cli.main(["profile", "slots", "dev", "--json"]) == 0
        slot_states = {row["slot_tag"]: row for row in json.loads(capsys.readouterr().out)}
        assert set(slot_states) == {"w1", "w2", "w3"}
        for tag in ("w1", "w2", "w3"):
            assert slot_states[tag]["leased"] is True
            assert slot_states[tag]["leased_harnesses"] == ["claude_code"]

        with pytest.raises(ValueError, match="^environment_home_leased$"):
            agent_env.ensure_profile_idle(mgr, "dev")
    finally:
        barrier.touch()
        for proc in procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    for proc in procs:
        assert proc.returncode == 0, proc.stderr.read() if proc.stderr else ""

    # Once all 3 exit, ensure_profile_idle succeeds.
    agent_env.ensure_profile_idle(mgr, "dev")

    # Part B: 3 concurrent OS processes emitting distinct slot_tag telemetry through the gateway proxy.
    tel_barrier = tmp_path / "release-tel"
    tel_ready = tmp_path / "ready-tel"
    tel_ready.mkdir()
    _make_executable(
        tools,
        "claude",
        f"""import json, os, time, urllib.request
from pathlib import Path
base = os.environ["ANTHROPIC_BASE_URL"].rstrip("/")
hdrs = {{"Content-Type": "application/json"}}
raw_custom = os.environ.get("ANTHROPIC_CUSTOM_HEADERS", "")
for line in raw_custom.splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        hdrs[k.strip()] = v.strip()
req = urllib.request.Request(
    base + "/v1/messages",
    data=json.dumps({{"model": "claude-sonnet-4-6", "messages": []}}).encode("utf-8"),
    headers=hdrs,
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    assert resp.status == 200
    body = json.loads(resp.read().decode("utf-8"))
    assert body["id"] == "msg_slot_test"
tag = Path(os.environ["CLAUDE_CONFIG_DIR"]).parent.name
(Path({str(tel_ready)!r}) / f"{{tag}}.ok").write_text("ok")
while not Path({str(tel_barrier)!r}).exists():
    time.sleep(0.02)
""",
    )

    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    worker_driver = "\n".join(
        [
            "import json, sys, httpx",
            f"sys.path.insert(0, {src_dir!r})",
            "from csk import cli, gateway_proxy",
            "orig = gateway_proxy.build_upstream_async_client",
            "class _Stream(httpx.AsyncByteStream):",
            "    def __init__(self, payload):",
            "        self._payload = payload",
            "    async def __aiter__(self):",
            "        yield self._payload",
            "    async def aclose(self):",
            "        pass",
            "async def _mock(req):",
            "    await req.aread()",
            "    body = json.dumps({'id': 'msg_slot_test', 'model': 'claude-sonnet-4-6', 'usage': {'input_tokens': 12, 'output_tokens': 8}}).encode('utf-8')",
            "    return httpx.Response(200, headers={'content-type': 'application/json', 'content-length': str(len(body))}, stream=_Stream(body))",
            "def _patched(**kw):",
            "    kw['transport'] = httpx.MockTransport(_mock)",
            "    return orig(**kw)",
            "gateway_proxy.build_upstream_async_client = _patched",
            "raise SystemExit(cli.main(['run', '--harness', 'claude', '--profile', sys.argv[1]]))",
        ]
    )

    tel_procs: list[subprocess.Popen[str]] = []
    try:
        for tag in ("w1", "w2", "w3"):
            tel_procs.append(
                subprocess.Popen(
                    [sys.executable, "-I", "-c", worker_driver, f"dev@{tag}"],
                    env=sub_env,
                    cwd=tmp_path,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            )
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            if {p.stem for p in tel_ready.glob("*.ok")} == {"w1", "w2", "w3"}:
                break
            if any(p.poll() is not None for p in tel_procs):
                break
            time.sleep(0.03)
        assert {p.stem for p in tel_ready.glob("*.ok")} == {"w1", "w2", "w3"}, [
            (p.returncode, p.stderr.read() if p.poll() is not None and p.stderr else "") for p in tel_procs
        ]
    finally:
        tel_barrier.touch()
        for p in tel_procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)

    for p in tel_procs:
        assert p.returncode == 0, p.stderr.read() if p.stderr else ""

    ledger_path = mgr / "telemetry" / "gateway-usage.jsonl"
    records = [
        gateway_ledger.GatewayUsageRecord.from_dict(json.loads(line))
        for line in ledger_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(records) == 3
    assert {r.profile for r in records} == {"dev"}
    assert {r.slot_tag for r in records} == {"w1", "w2", "w3"}
    assert all(r.http_status == 200 and r.input_tokens == 12 and r.output_tokens == 8 for r in records)

    assert cli.main(["gateway", "usage", "--by", "slot", "--json"]) == 0
    usage_doc = json.loads(capsys.readouterr().out)
    groups = {row["key"]: row for row in usage_doc["groups"]}
    assert set(groups.keys()) == {"w1", "w2", "w3"}
    for tag in ("w1", "w2", "w3"):
        assert groups[tag]["requests"] == 1
        assert groups[tag]["input_tokens"] == 12


# ---------------------------------------------------------------------------
# 6. station_runtime.py Slot Wiring, Monotone Policy, Telemetry & GUI Refusal
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="station runtime requires POSIX")
def test_station_runtime_slot_routing_telemetry_and_gui_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _tools, _sys_path, _env = _setup_env(
        tmp_path,
        monkeypatch,
        config_doc={
            "network": {
                "gateways": {
                    "bound-gw": {
                        "url": "https://gateway.corp.example",
                        "auth": {"mode": "none"},
                        "provider_prefixes": {"anthropic": "/anthropic"},
                    }
                },
                "gateway_bindings": {"dev": "bound-gw"},
            }
        },
    )
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()

    # 1. Monotone root_profile gateway binding resolution for slotted station record.
    slotted_rec: dict[str, Any] = {
        "id": "st-slot",
        "kind": "cli",
        "runtime": "headless",
        "profile": "dev@w1",
        "project": str(proj_dir),
        "agent": {"env_id": "claude_code", "model": None, "effort": None},
        "mail": {"plugin": "none"},
    }
    route = station_runtime.resolve_station_network_route(mgr, slotted_rec)
    assert route.route == "gateway"
    assert route.gateway_id == "bound-gw"

    # 2. Conflicting inline profile@w1 + slot_tag="w2" is refused fail-closed.
    conflict_rec = {**slotted_rec, "slot_tag": "w2"}
    with pytest.raises(profile_slots.ProfileSlotError) as exc_conf:
        station_runtime.resolve_station_network_route(mgr, conflict_rec)
    assert exc_conf.value.code == "slot_ref_conflict"

    # 3. StationGatewayLease.acquire forwards parsed root_profile and slot_tag into sidecar telemetry.
    captured_acquire: dict[str, Any] = {}

    class _FakeSidecarClient:
        def acquire_for_profile(self, _profile: Any, **kwargs: Any) -> Any:
            captured_acquire.update(kwargs)
            return argparse.Namespace(session_id="sess-test", gateway_id="bound-gw")

        def revoke(self, _session_id: str | None = None) -> int:
            return 1

        def release(self, _session_id: str | None = None) -> bool:
            return True

        def close(self, *, shutdown: bool = True) -> None:
            del shutdown

    lease = station_runtime.StationGatewayLease.acquire(
        mgr,
        slotted_rec,
        client_factory=_FakeSidecarClient,  # type: ignore[arg-type]
    )
    assert lease is not None
    assert captured_acquire["profile_name"] == "dev"
    assert captured_acquire["slot_tag"] == "w1"
    lease.release()

    # 4. Desktop GUI stations unconditionally refuse slotted profile refs in acquire() and make_runtime().
    gui_rec: dict[str, Any] = {
        "id": "st-gui",
        "kind": "gui",
        "runtime": "gui",
        "profile": "dev@w1",
        "project": str(proj_dir),
        "agent": {"env_id": "claude_code", "model": None, "effort": None},
        "mail": {"plugin": "none"},
    }
    with pytest.raises(StationError, match="gui_profile_slot_unsupported"):
        station_runtime.StationGatewayLease.acquire(mgr, gui_rec)

    station_dir = mgr / "stations" / "st-gui"
    station_dir.mkdir(parents=True)
    with pytest.raises(StationError, match="gui_profile_slot_unsupported"):
        station_runtime.make_runtime(gui_rec, {"profile": {"name": "dev"}}, station_dir, -1)


# ---------------------------------------------------------------------------
# 7. csk gc Integration (Prunes Idle Ephemeral Slots, Preserves Live & Persistent)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="managed slots and POSIX flocks required")
def test_csk_gc_prunes_idle_ephemeral_slots_and_preserves_live_and_persistent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _tools, _sys_path, _env = _setup_env(
        tmp_path,
        monkeypatch,
        config_doc={},
    )
    role_src = _make_role_package(tmp_path / "role", name="dev")
    assert cli.main(["profile", "install", str(role_src)]) == 0
    capsys.readouterr()

    # Create 1 persistent slot (idle), 1 idle ephemeral slot, and 1 live leased ephemeral slot.
    assert cli.main(["profile", "fork", "dev", "--tag", "persist1"]) == 0
    assert cli.main(["profile", "fork", "dev", "--tag", "tmp-111111111111", "--ephemeral"]) == 0
    assert cli.main(["profile", "fork", "dev", "--tag", "tmp-222222222222", "--ephemeral"]) == 0
    capsys.readouterr()

    agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True, slot_tag="tmp-222222222222")

    with agent_env.home_lease(mgr, "claude_code", "dev", slot_tag="tmp-222222222222"):
        # Dry-run reports 1 idle ephemeral slot without deleting it.
        assert cli.main(["gc", "--dry-run", "--json"]) == 0
        dry_payload = json.loads(capsys.readouterr().out)
        assert dry_payload["ephemeral_slots_pruned"] == 1
        assert profile_slots.slot_exists(mgr, "dev", "tmp-111111111111")
        assert profile_slots.slot_exists(mgr, "dev", "tmp-222222222222")
        assert profile_slots.slot_exists(mgr, "dev", "persist1")

        # Real csk gc --json prunes ONLY idle tmp-111111111111 while keeping live ephemeral & persistent!
        assert cli.main(["gc", "--json"]) == 0
        real_payload = json.loads(capsys.readouterr().out)
        assert real_payload["ephemeral_slots_pruned"] == 1
        assert not profile_slots.slot_exists(mgr, "dev", "tmp-111111111111")
        assert profile_slots.slot_exists(mgr, "dev", "tmp-222222222222")
        assert profile_slots.slot_exists(mgr, "dev", "persist1")

    # After lease releases, text-mode csk gc prunes tmp-222222222222 and reports it in text output.
    assert cli.main(["gc"]) == 0
    gc_text_1 = capsys.readouterr().out
    assert "1 ephemeral slot(s)" in gc_text_1
    assert not profile_slots.slot_exists(mgr, "dev", "tmp-222222222222")
    assert profile_slots.slot_exists(mgr, "dev", "persist1")

    # Subsequent csk gc with 0 ephemeral slots preserves exact legacy golden text line.
    assert cli.main(["gc"]) == 0
    gc_text_2 = capsys.readouterr().out.strip()
    assert gc_text_2 == "gc: removed 0 runtime dir(s), 0 snapshot(s), 0 build(s), pruned 0 consumer(s)"
