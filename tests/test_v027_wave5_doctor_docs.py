"""Tests for csk doctor diagnostic rows and docs/sandbox-slots-and-chains.md."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from typing import Any

import pytest

from csk import (
    agent_config,
    cli,
    config,
    doctor,
    exit_codes,
    gateway_keychain,
    gateway_pool,
    profile_slots,
    sandbox_runtime,
)


def _isolate_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    cfg_path = csk_home / "config.json"
    sys_cfg_path = tmp_path / "absent-system.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
    return csk_home, cfg_path


def _find_check(report: dict[str, Any], name: str) -> dict[str, Any]:
    matches = [row for row in report["checks"] if row["name"] == name]
    assert len(matches) == 1, f"expected single check named {name!r}, got {matches!r}"
    found = matches[0]
    assert isinstance(found, dict)
    return found


# ---------------------------------------------------------------------------
# 1. custody_tier row (default + System Policy min_custody_tier enforcement)
# ---------------------------------------------------------------------------


def test_doctor_custody_tier_default_and_policy_floor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, _ = _isolate_home(tmp_path, monkeypatch)

    # Default empty home: reports tier1_same_uid_scripting, zero writes, EXIT_OK.
    before_files = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
    rc_json = cli.main(["doctor", "--json"])
    assert rc_json == exit_codes.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    after_files = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
    assert before_files == after_files

    custody = _find_check(payload, "custody_tier")
    assert custody["status"] == "ok"
    assert custody["custody_tier"] == gateway_keychain.CUSTODY_TIER_TIER1_SAME_UID
    assert custody["custody_tier"] == "tier1_same_uid_scripting"
    assert custody["min_custody_tier"] is None
    assert custody["satisfied"] is True

    rc_text = cli.main(["doctor"])
    assert rc_text == exit_codes.EXIT_OK
    text = capsys.readouterr().out
    assert "[ok] custody_tier: tier1_same_uid_scripting" in text
    assert "tier2_app_bound_keychain" not in text

    # System Policy requiring tier1_same_uid_scripting stays satisfied.
    sys_cfg = tmp_path / "system-tier1.json"
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 4,
                "locked": ["security.min_custody_tier"],
                "security": {"min_custody_tier": "tier1_same_uid_scripting"},
            }
        ),
        encoding="utf-8",
    )
    if os.name == "posix":
        sys_cfg.chmod(0o600)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))

    report_t1, rc_t1 = doctor.collect_doctor_report()
    assert rc_t1 == exit_codes.EXIT_OK
    c_t1 = _find_check(report_t1, "custody_tier")
    assert c_t1["status"] == "ok"
    assert c_t1["satisfied"] is True
    assert c_t1["min_custody_tier"] == "tier1_same_uid_scripting"

    # System Policy requiring tier2_app_bound_keychain or tier3_hardware_non_exportable fails closed!
    for required_tier in ("tier2_app_bound_keychain", "tier3_hardware_non_exportable"):
        sys_strict = tmp_path / f"system-{required_tier}.json"
        sys_strict.write_text(
            json.dumps(
                {
                    "schema_version": 4,
                    "locked": ["security.min_custody_tier"],
                    "security": {"min_custody_tier": required_tier},
                }
            ),
            encoding="utf-8",
        )
        if os.name == "posix":
            sys_strict.chmod(0o600)
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_strict))

        rc_fail_json = cli.main(["doctor", "--json"])
        assert rc_fail_json == exit_codes.EXIT_POLICY
        fail_doc = json.loads(capsys.readouterr().out)
        assert fail_doc["ok"] is False
        c_fail = _find_check(fail_doc, "custody_tier")
        assert c_fail["status"] == "error"
        assert c_fail["custody_tier"] == "tier1_same_uid_scripting"
        assert c_fail["min_custody_tier"] == required_tier
        assert c_fail["satisfied"] is False
        assert c_fail["reason_code"] == "custody_tier_insufficient"
        assert "custody_tier_insufficient" in c_fail["detail"]

        rc_fail_text = cli.main(["doctor"])
        assert rc_fail_text == exit_codes.EXIT_POLICY
        fail_text = capsys.readouterr().out
        assert "[error] custody_tier: tier1_same_uid_scripting" in fail_text
        assert f"min_custody_tier={required_tier}" in fail_text
        assert "custody_tier_insufficient" in fail_text


# ---------------------------------------------------------------------------
# 2. sandbox_runtime row (live probe + Windows & unavailable variants)
# ---------------------------------------------------------------------------


def test_doctor_sandbox_runtime_live_and_platform_variants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _isolate_home(tmp_path, monkeypatch)

    # 1. Default offline `csk doctor --json` and `csk doctor` are strictly zero-spawn (`probe_mode == "static"`).
    def _forbid_spawn(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("default offline csk doctor must not spawn subprocesses")

    with monkeypatch.context() as mp:
        mp.setattr(subprocess, "run", _forbid_spawn)
        mp.setattr(subprocess, "Popen", _forbid_spawn)

        rc_static = cli.main(["doctor", "--json"])
        assert rc_static == exit_codes.EXIT_OK
        doc_static = json.loads(capsys.readouterr().out)
        sb_static = _find_check(doc_static, "sandbox_runtime")
        assert sb_static["probe_mode"] == "static"
        assert isinstance(sb_static["available"], bool)
        assert sb_static["driver"] in {"bwrap", "sandbox-exec", "none"}
        assert sb_static["tier"] in {"tier2_os_sandbox", "none"}
        if sys.platform.startswith("linux") and shutil.which("bwrap"):
            assert sb_static["available"] is True
            assert sb_static["driver"] == "bwrap"
            assert sb_static["tier"] == "tier2_os_sandbox"
            assert sb_static["status"] == "ok"
            assert "csk doctor --all" in sb_static["detail"]
        elif sys.platform == "darwin":
            assert sb_static["available"] is True
            assert sb_static["driver"] == "sandbox-exec"
            assert sb_static["tier"] == "tier2_os_sandbox"
            assert sb_static["status"] == "ok"
        elif sys.platform == "win32":
            assert sb_static["available"] is False
            assert sb_static["driver"] == "none"
            assert sb_static["tier"] == "none"
            assert sb_static["reason_code"] == "sandbox_platform_unsupported"
            assert sb_static["status"] == "warn"

        rc_static_text = cli.main(["doctor"])
        assert rc_static_text == exit_codes.EXIT_OK
        text_static = capsys.readouterr().out
        assert "sandbox_runtime:" in text_static
        assert f"driver={sb_static['driver']}" in text_static
        assert f"tier={sb_static['tier']}" in text_static
        assert "probe=static" in text_static

        # Static Windows probe & disabled Linux unprivileged_userns_clone probe.
        win_static = doctor._probe_sandbox_runtime_static(platform_override="win32")
        assert win_static.available is False
        assert win_static.driver == "none"
        assert win_static.tier == "none"
        assert win_static.reason_code == "sandbox_platform_unsupported"

        mp.setattr(
            doctor,
            "_read_small_proc_sysctl",
            lambda p: "0" if str(p).endswith("unprivileged_userns_clone") else None,
        )
        mp.setattr(shutil, "which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
        linux_disabled = doctor._probe_sandbox_runtime_static(platform_override="linux")
        assert linux_disabled.available is False
        assert linux_disabled.driver == "none"
        assert linux_disabled.tier == "none"
        assert linux_disabled.reason_code == "bwrap_unavailable"

    # 2. Live kernel probe via `csk doctor --all --json` and `probe_sandbox=True` (`probe_mode == "live"`).
    rc_live = cli.main(["doctor", "--all", "--json"])
    assert rc_live == exit_codes.EXIT_OK
    doc_live = json.loads(capsys.readouterr().out)
    sb_live = _find_check(doc_live, "sandbox_runtime")
    assert sb_live["probe_mode"] == "live"
    assert isinstance(sb_live["available"], bool)
    assert sb_live["driver"] in {"bwrap", "sandbox-exec", "none"}
    assert sb_live["tier"] in {"tier2_os_sandbox", "none"}

    if sys.platform.startswith("linux") and shutil.which("bwrap"):
        assert sb_live["available"] is True
        assert sb_live["driver"] == "bwrap"
        assert sb_live["tier"] == "tier2_os_sandbox"
        assert sb_live["status"] == "ok"
        assert sb_live["reason_code"] is None
    elif sys.platform == "darwin":
        assert sb_live["available"] is True
        assert sb_live["driver"] == "sandbox-exec"
        assert sb_live["tier"] == "tier2_os_sandbox"
        assert sb_live["status"] == "ok"
    elif sys.platform == "win32":
        assert sb_live["available"] is False
        assert sb_live["driver"] == "none"
        assert sb_live["tier"] == "none"
        assert sb_live["reason_code"] == "sandbox_platform_unsupported"
        assert sb_live["status"] == "warn"

    rc_live_text = cli.main(["doctor", "--all"])
    assert rc_live_text == exit_codes.EXIT_OK
    text_live = capsys.readouterr().out
    assert "sandbox_runtime:" in text_live
    assert "probe=live" in text_live

    rep_flag, rc_flag = doctor.collect_doctor_report(include_all=False, probe_sandbox=True)
    assert rc_flag == exit_codes.EXIT_OK
    assert _find_check(rep_flag, "sandbox_runtime")["probe_mode"] == "live"

    # 3. Live Windows platform probe simulation (`probe_sandbox=True`).
    monkeypatch.setattr(
        sandbox_runtime,
        "probe_sandbox_runtime",
        lambda *, platform_override=None: sandbox_runtime.SandboxProbeResult(
            available=False,
            driver="none",
            tier="none",
            reason_code="sandbox_platform_unsupported",
            detail="Tier 2 OS sandbox is not supported on Windows",
        ),
    )
    rep_win, rc_win = doctor.collect_doctor_report(probe_sandbox=True)
    assert rc_win == exit_codes.EXIT_OK
    sb_win = _find_check(rep_win, "sandbox_runtime")
    assert sb_win["status"] == "warn"
    assert sb_win["probe_mode"] == "live"
    assert sb_win["available"] is False
    assert sb_win["driver"] == "none"
    assert sb_win["tier"] == "none"
    assert sb_win["reason_code"] == "sandbox_platform_unsupported"
    win_text = doctor.render_doctor_text(rep_win)
    assert "[warn] sandbox_runtime: unavailable" in win_text
    assert "probe=live" in win_text
    assert "reason=sandbox_platform_unsupported" in win_text

    # 4. Live unavailable bwrap / sandbox-exec driver simulation.
    for reason in ("bwrap_unavailable", "sandbox_exec_unavailable"):
        monkeypatch.setattr(
            sandbox_runtime,
            "probe_sandbox_runtime",
            lambda *, platform_override=None, _r=reason: sandbox_runtime.SandboxProbeResult(
                available=False,
                driver="none",
                tier="none",
                reason_code=_r,
                detail=f"{_r} probe failure",
            ),
        )
        rep_unavail, rc_unavail = doctor.collect_doctor_report(probe_sandbox=True)
        assert rc_unavail == exit_codes.EXIT_OK
        sb_unavail = _find_check(rep_unavail, "sandbox_runtime")
        assert sb_unavail["status"] == "warn"
        assert sb_unavail["probe_mode"] == "live"
        assert sb_unavail["available"] is False
        assert sb_unavail["tier"] == "none"
        assert sb_unavail["reason_code"] == reason
        assert f"reason={reason}" in doctor.render_doctor_text(rep_unavail)


# ---------------------------------------------------------------------------
# 3. gateway_pools row (idle + configured stopped + live running pool)
# ---------------------------------------------------------------------------


def test_doctor_gateway_pools_empty_idle_and_zero_sockets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _ = _isolate_home(tmp_path, monkeypatch)

    # With no pools configured or present on disk, doctor opens zero sockets and writes zero files.
    def _forbid_socket(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("doctor must not open sockets when no pools exist")

    monkeypatch.setattr(socket, "socket", _forbid_socket)
    before = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
    report, rc = doctor.collect_doctor_report()
    after = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))

    assert rc == exit_codes.EXIT_OK
    assert before == after
    pools_check = _find_check(report, "gateway_pools")
    assert pools_check["status"] == "ok"
    assert pools_check["count"] == 0
    assert pools_check["running_count"] == 0
    assert pools_check["running_pids"] == []
    assert pools_check["active_holders"] == 0
    assert pools_check["pools"] == []
    assert "[ok] gateway_pools: 0 configured/running (running=0, holders=0)" in doctor.render_doctor_text(report)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX background pool sidecar lifecycle test")
def test_doctor_gateway_pools_stopped_and_live_pool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, cfg_path = _isolate_home(tmp_path, monkeypatch)
    cfg_doc = {
        "schema_version": 11,
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
        "network": {
            "gateways": {
                "pol": {
                    "driver": "policy-proxy",
                    "upstream_base_url": None,
                    "auth": {"mode": "none"},
                    "lifecycle": "shared_pool",
                    "telemetry_sink": {"enabled": True},
                },
                "egress": {
                    "driver": "managed-gateway",
                    "upstream_base_url": "https://gateway.corp.example",
                    "auth": {"mode": "none"},
                    "lifecycle": "shared_pool",
                    "provider_prefixes": {"anthropic": "/anthropic"},
                },
            },
            "chains": {
                "corp-chain": {
                    "hops": ["pol", "egress"],
                    "description": "Policy proxy fronting egress gateway",
                }
            },
        },
    }
    cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

    # 1. Idle (stopped) state: doctor reports configured pools without starting them or writing files!
    before_files = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
    assert cli.main(["doctor", "--json"]) == exit_codes.EXIT_OK
    idle_doc = json.loads(capsys.readouterr().out)
    after_files = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
    assert before_files == after_files
    assert not (csk_home / "locks").exists()
    assert not (csk_home / "run").exists()

    idle_pools = _find_check(idle_doc, "gateway_pools")
    assert idle_pools["status"] == "ok"
    assert idle_pools["running_count"] == 0
    assert idle_pools["running_pids"] == []
    assert idle_pools["active_holders"] == 0
    by_id = {row["pool_id"]: row for row in idle_pools["pools"]}
    assert "corp-chain" in by_id
    assert "egress" in by_id
    assert "pol" not in by_id  # standalone policy-proxy is not a standalone pool target
    assert by_id["corp-chain"]["running"] is False
    assert by_id["corp-chain"]["custody_tier"] == "tier1_same_uid_scripting"
    assert isinstance(by_id["corp-chain"]["chain_digest_sha256"], str)
    assert len(by_id["corp-chain"]["chain_digest_sha256"]) == 64

    assert cli.main(["doctor"]) == exit_codes.EXIT_OK
    idle_text = capsys.readouterr().out
    assert "corp-chain: stopped" in idle_text

    # 2. Live started shared_pool chain with one active holder.
    loaded_cfg = config.load_config(cfg_path, quiet=True)
    try:
        started = gateway_pool.start_pool(csk_home, "corp-chain", cfg=loaded_cfg)
        assert started["running"] is True
        pool_pid = started["pid"]
        assert isinstance(pool_pid, int)

        ctrl_ep = started["endpoints"]["control_socket"]
        pool_client = gateway_pool.GatewayPoolClient(ctrl_ep)
        held = pool_client.acquire_and_bind(
            holder_pid=os.getpid(),
            session_metadata={"profile": "dev", "slot_tag": "w1", "harness": "claude_code"},
        )
        assert held.proxy_cap

        assert cli.main(["doctor", "--json"]) == exit_codes.EXIT_OK
        live_doc = json.loads(capsys.readouterr().out)
        live_pools = _find_check(live_doc, "gateway_pools")
        assert live_pools["status"] == "ok"
        assert live_pools["running_count"] == 1
        assert live_pools["running_pids"] == [pool_pid]
        assert live_pools["active_holders"] == 1

        chain_row = next(row for row in live_pools["pools"] if row["pool_id"] == "corp-chain")
        assert chain_row["running"] is True
        assert chain_row["pid"] == pool_pid
        assert chain_row["active_holder_count"] == 1
        assert chain_row["chain_digest_sha256"] == started["chain_digest_sha256"]
        assert chain_row["custody_tier"] == "tier1_same_uid_scripting"

        assert cli.main(["doctor"]) == exit_codes.EXIT_OK
        live_text = capsys.readouterr().out
        assert f"corp-chain: running (pid={pool_pid}, holders=1, custody_tier=tier1_same_uid_scripting" in live_text
        assert f"chain_digest={started['chain_digest_sha256'][:16]}" in live_text
    finally:
        gateway_pool.stop_pool(csk_home, "corp-chain", force=True, cfg=loaded_cfg)

    # 3. Stale state file (dead PID) produces a read-only warning without deleting or starting anything.
    stale_dir = csk_home / "state" / "gateway-pools"
    stale_dir.mkdir(parents=True, exist_ok=True)
    stale_file = stale_dir / "stale-pool.json"
    stale_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "pool_id": "stale-pool",
                "pid": 99999999,
                "incarnation": {"pid": 99999999, "start_ticks": 1, "boot_id": "stale-boot"},
                "control_endpoint": str(csk_home / "run" / "gateway-pools" / "stale-pool.sock"),
                "custody_tier": "tier1_same_uid_scripting",
                "chain_digest_sha256": "a" * 64,
            }
        ),
        encoding="utf-8",
    )
    rep_stale, rc_stale = doctor.collect_doctor_report()
    assert rc_stale == exit_codes.EXIT_OK
    stale_check = _find_check(rep_stale, "gateway_pools")
    assert stale_check["status"] == "warn"
    stale_row = next(row for row in stale_check["pools"] if row["pool_id"] == "stale-pool")
    assert stale_row["running"] is False
    assert stale_row["stale"] is True
    assert stale_file.is_file()  # strictly read-only
    assert "stale-pool: stale" in doctor.render_doctor_text(rep_stale)


# ---------------------------------------------------------------------------
# 4. profile_slots row (empty + leased + persistent + ephemeral + tamper)
# ---------------------------------------------------------------------------


def test_doctor_profile_slots_inventory_and_lease_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, _ = _isolate_home(tmp_path, monkeypatch)

    # Empty home: zero slots, zero writes.
    before = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
    rep_empty, rc_empty = doctor.collect_doctor_report()
    after = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
    assert rc_empty == exit_codes.EXIT_OK
    assert before == after
    empty_slots = _find_check(rep_empty, "profile_slots")
    assert empty_slots["status"] == "ok"
    assert empty_slots["total_count"] == 0
    assert empty_slots["leased_count"] == 0
    assert empty_slots["idle_ephemeral_count"] == 0
    assert empty_slots["auth_modes"] == {}
    assert empty_slots["slots"] == []
    assert "[ok] profile_slots: 0 total, 0 leased, 0 idle ephemeral (auth_modes=none)" in doctor.render_doctor_text(
        rep_empty
    )

    # Fork 3 slots: 1 persistent (to be leased), 1 persistent idle, 1 ephemeral idle.
    slot_leased = profile_slots.fork_slot(
        csk_home,
        "dev",
        slot_tag="worker-1",
        auth_mode="brokered_placeholder",
        ephemeral=False,
    )
    slot_idle = profile_slots.fork_slot(
        csk_home,
        "dev",
        slot_tag="worker-2",
        auth_mode="none",
        ephemeral=False,
    )
    slot_eph = profile_slots.fork_slot(
        csk_home,
        "dev",
        auth_mode="brokered_placeholder",
        ephemeral=True,
    )
    assert slot_leased.ref == "dev@worker-1"
    assert slot_idle.ref == "dev@worker-2"
    assert slot_eph.ephemeral is True

    # Hold a live exclusive lease on dev@worker-1 (POSIX flock).
    lease_fd: int | None = None
    expected_leased = 0
    if sys.platform != "win32":
        import fcntl

        lease_path = profile_slots.slot_lease_path(csk_home, "dev", "worker-1", "claude_code")
        lease_path.parent.mkdir(parents=True, exist_ok=True)
        for ancestor in (
            csk_home / "environments",
            csk_home / "environments" / "slot-ownership",
            csk_home / "environments" / "slot-ownership" / "dev",
            csk_home / "environments" / "slot-ownership" / "dev" / "worker-1",
            lease_path.parent,
        ):
            os.chmod(ancestor, 0o700)
        lease_fd = os.open(lease_path, os.O_RDWR | os.O_CREAT, 0o600)
        os.chmod(lease_path, 0o600)
        fcntl.flock(lease_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        expected_leased = 1

    try:
        before_snap = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
        assert cli.main(["doctor", "--json"]) == exit_codes.EXIT_OK
        doc = json.loads(capsys.readouterr().out)
        after_snap = sorted(str(p.relative_to(csk_home)) for p in csk_home.rglob("*"))
        assert before_snap == after_snap

        ps = _find_check(doc, "profile_slots")
        assert ps["status"] == "ok"
        assert ps["total_count"] == 3
        assert ps["leased_count"] == expected_leased
        assert ps["idle_ephemeral_count"] == 1
        assert ps["auth_modes"] == {"brokered_placeholder": 2, "none": 1}

        assert cli.main(["doctor"]) == exit_codes.EXIT_OK
        text = capsys.readouterr().out
        assert (
            f"[ok] profile_slots: 3 total, {expected_leased} leased, 1 idle ephemeral "
            "(auth_modes=brokered_placeholder=2, none=1)"
        ) in text
        if expected_leased == 1:
            assert "dev@worker-1: leased(claude_code)" in text
        assert f"{slot_eph.ref}: idle (auth_mode=brokered_placeholder, ephemeral=yes)" in text
    finally:
        if lease_fd is not None:
            os.close(lease_fd)

    # Symlink tampering under environments/slots fails closed in doctor with EXIT_POLICY.
    if os.name == "posix":
        rogue_target = tmp_path / "rogue-slot-dir"
        rogue_target.mkdir()
        (profile_slots.slots_root(csk_home) / "rogue").symlink_to(rogue_target)
        rep_err, rc_err = doctor.collect_doctor_report()
        assert rc_err == exit_codes.EXIT_POLICY
        ps_err = _find_check(rep_err, "profile_slots")
        assert ps_err["status"] == "error"
        assert "slot_store_untrusted" in ps_err["detail"]


# ---------------------------------------------------------------------------
# 5. Documentation completeness, schema validation of examples, & OSS hygiene
# ---------------------------------------------------------------------------


def test_docs_sandbox_slots_and_chains_coverage_examples_and_oss_hygiene() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    doc_path = repo_root / "docs" / "sandbox-slots-and-chains.md"
    assert doc_path.is_file(), f"missing documentation file: {doc_path}"
    content = doc_path.read_text(encoding="utf-8")
    assert len(content) > 2000

    # Key CLI commands, custody disclosures, and architecture invariants must be documented.
    required_terms = (
        "csk gateway set-secret",
        "--stdin",
        "tier1_same_uid_scripting",
        "security.min_custody_tier",
        "custody_tier_insufficient",
        "passthrough",
        "brokered_placeholder",
        "SCM_RIGHTS",
        "ANTHROPIC_AUTH_TOKEN",
        "CSK_GATEWAY_PLACEHOLDER_KEY",
        "gateway_chain",
        "policy-proxy",
        "upstream_base_url",
        "chain_digest_sha256",
        "shared_pool",
        "csk gateway start",
        "csk gateway stop",
        "csk gateway status",
        "csk gateway usage",
        "rpm_policy",
        "telemetry_sink",
        "environments/slots/",
        "csk profile fork",
        "csk profile slots",
        "csk profile prune-slots",
        "slot_auth_mode",
        "symlink_subscription",
        "copy_api_token",
        "csk gc",
        "sandbox-exec",
        "bwrap",
        "PR_SET_DUMPABLE=0",
        "sandbox_platform_unsupported",
        "home_lease",
        "sandboxed_bypass",
        "allow_destructive_bypass_in_sandbox",
        "destructive_bypass_forbidden_in_hardened",
        "csk doctor",
        "csk doctor --all",
        "probe_mode",
        "custody_tier",
        "sandbox_runtime",
        "gateway_pools",
        "profile_slots",
    )
    for term in required_terms:
        assert term in content, f"expected documented term {term!r} in {doc_path}"

    # Validate every JSON code example in the guide against the live schemas.
    json_blocks = re.findall(r"```json\s*\n(.*?)\n```", content, flags=re.DOTALL)
    assert len(json_blocks) >= 3, "expected manager-config-v11 and system-config-v4 JSON examples"
    validated_v11 = 0
    validated_v4 = 0
    for block in json_blocks:
        parsed = json.loads(block)
        ver = parsed.get("schema_version")
        if ver == 11:
            agent_config.validate_wire("manager-config-v11", parsed)
            cfg_obj = config.parse_config(parsed, Path("/tmp/doc-example.json"))
            assert cfg_obj.schema_version == 11
            validated_v11 += 1
        elif ver == 4:
            agent_config.validate_wire("system-config-v4", parsed)
            validated_v4 += 1
    assert validated_v11 >= 1, "expected at least one schema 11 example"
    assert validated_v4 >= 2, "expected at least two system-config-v4 examples"

    # Strict public OSS hygiene regex scan (0 internal spec/fix IDs, 0 personal paths, 0 em/en dashes).
    spec_id_pattern = re.compile(
        r"\b(?:" + "AR" + "CH|" + "PR-" + "NGTW|" + "F" + "IX|" + "D" + "EC|" + "SP" + "EC)-[A-Za-z0-9_-]+\b"
    )
    wave_pattern = re.compile(r"\b" + "Wa" + r"ve\s+\d+\b", flags=re.IGNORECASE)
    short_ticket_pattern = re.compile(r"\b[BRHM]-[1-9]\d*\b")
    personal_path_pattern = re.compile(r"/(?:Users|" + "ho" + r"me)/[A-Za-z0-9._-]+")
    secret_pattern = re.compile(r"\b(?:sk-ant-|sk-proj-|ghp_|AKIA)[A-Za-z0-9_-]{8,}\b")

    for target_path in (doc_path, repo_root / "src" / "csk" / "doctor.py"):
        text = target_path.read_text(encoding="utf-8")
        assert spec_id_pattern.findall(text) == [], f"internal ID leak in {target_path}"
        assert wave_pattern.findall(text) == [], f"internal milestone label in {target_path}"
        assert short_ticket_pattern.findall(text) == [], f"short ticket ID leak in {target_path}"
        assert personal_path_pattern.findall(text) == [], f"personal path leak in {target_path}"
        assert secret_pattern.findall(text) == [], f"secret-like token in {target_path}"

    # Prose style check: zero em-dashes or en-dashes in documentation.
    assert "\u2014" not in content
    assert "\u2013" not in content
