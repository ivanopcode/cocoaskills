"""Integration tests for Tier 2 OS sandbox runtime, outside-sandbox lease custody, and sandboxed_bypass."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any

import httpx
import pytest

from csk import (
    agent_env,
    agent_profiles,
    agent_run,
    cli,
    config,
    exit_codes,
    gateway_config,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
    launch_defaults,
    model_backend,
    profile_slots,
    sandbox_runtime,
    station_runtime,
)


def _write_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_git_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test User",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test User",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "initial"], check=True, env=env)
    return repo


def _setup_sandbox_test_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    config_doc: dict[str, Any] | None = None,
    system_doc: dict[str, Any] | None = None,
    harnesses: tuple[str, ...] = ("claude_code", "codex_cli", "opencode", "pi"),
    harness_scripts: dict[str, str] | None = None,
    profile_name: str = "dev",
    prepare_homes: bool = True,
    prepare_tier2: bool = False,
) -> tuple[Path, Path, Path, Path]:
    """Create isolated csk_home, fake user HOME, fake harness binaries, and an installed profile."""
    fake_user_home = tmp_path / "user-home"
    fake_user_home.mkdir(parents=True, exist_ok=True)
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    skills_root = csk_home / "skills"
    skills_root.mkdir(parents=True, exist_ok=True)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir(parents=True, exist_ok=True)

    exe_names = {
        "claude_code": "claude",
        "codex_cli": "codex",
        "opencode": "opencode",
        "pi": "pi",
    }
    default_versions = {
        "claude_code": "2.1.345 (Claude Code)",
        "codex_cli": "codex-cli 0.153.2",
        "opencode": "1.18.30",
        "pi": "0.84.2",
    }
    for env_id in harnesses:
        exe_name = exe_names[env_id]
        if harness_scripts and env_id in harness_scripts:
            body = harness_scripts[env_id]
        else:
            ver = default_versions[env_id]
            body = (
                f"#!{sys.executable}\n"
                "import sys\n"
                "if '--version' in sys.argv or '-v' in sys.argv:\n"
                f"    print({ver!r})\n"
                "    sys.exit(0)\n"
                "sys.exit(0)\n"
            )
        _write_executable(fake_bin / exe_name, body)

    cfg_path = csk_home / "config.json"
    install_cfg: dict[str, Any] = {
        "schema_version": 11,
        "skills_root": str(skills_root),
        "projects": {},
        "environments": {"current_profile": profile_name},
    }
    cfg_path.write_text(json.dumps(install_cfg, indent=2) + "\n", encoding="utf-8")
    cfg_path.chmod(0o600)

    monkeypatch.setenv("HOME", str(fake_user_home))
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_user_home / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_user_home / ".local" / "share"))
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    monkeypatch.delenv("CSK_ALLOW_OWNER_SYSTEM_CONFIG", raising=False)

    src_dir = tmp_path / f"profile-src-{profile_name}"
    (src_dir / "context").mkdir(mode=0o700, parents=True, exist_ok=True)
    (src_dir / "context" / "rules.md").write_text("# Managed Agent Instructions\n", encoding="utf-8")
    ctx_manifest = {
        "schema_version": 1,
        "name": profile_name,
        "version": "1.0.0",
        "context": {"modules": [{"path": "rules.md"}]},
    }
    (src_dir / "agent-context.json").write_text(json.dumps(ctx_manifest, indent=2) + "\n", encoding="utf-8")

    rc_install = cli.main(["profile", "install", str(src_dir)])
    assert rc_install == exit_codes.EXIT_OK

    merged_cfg: dict[str, Any] = {
        "schema_version": 11,
        "skills_root": str(skills_root),
        "projects": {},
        "environments": {"current_profile": profile_name},
    }
    if config_doc:
        for k, v in config_doc.items():
            if k == "environments" and isinstance(v, dict):
                merged_cfg["environments"] = {**merged_cfg["environments"], **v}
            else:
                merged_cfg[k] = v
    cfg_path.write_text(json.dumps(merged_cfg, indent=2) + "\n", encoding="utf-8")
    cfg_path.chmod(0o600)

    if system_doc is not None:
        sys_dir = tmp_path / "sys-policy"
        sys_dir.mkdir(mode=0o700, exist_ok=True)
        sys_path = sys_dir / "system-config.json"
        sys_path.write_text(json.dumps(system_doc, indent=2) + "\n", encoding="utf-8")
        sys_path.chmod(0o600)
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))
        monkeypatch.setenv("CSK_ALLOW_OWNER_SYSTEM_CONFIG", "1")

    if prepare_homes:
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
# 1. Live Tier 2 bwrap outside-sandbox O_RDWR home_lease custody
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live bwrap FD custody test requires Linux")
def test_live_bwrap_zero_inherited_lease_fd_and_outside_supervisor_custody(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = sandbox_runtime.probe_sandbox_runtime()
    assert probe.available, f"bwrap must be available on Linux test host: {probe.detail}"

    ws = _make_git_repo(tmp_path / "workspace")
    fd_report_sb = ws / "fd-report-sandbox.json"
    fd_report_plain = ws / "fd-report-plain.json"
    ready_flag = ws / "child-ready.flag"
    release_flag = ws / "child-release.flag"

    child_script = f"""#!{sys.executable}
import json
import os
import sys
import time
from pathlib import Path

mode_report = Path(os.environ["TEST_SB_FD_REPORT"])
ready_path = Path(os.environ.get("TEST_SB_READY_FLAG", ""))
release_path = Path(os.environ.get("TEST_SB_RELEASE_FLAG", ""))

fds = []
for entry in sorted(os.listdir("/proc/self/fd")):
    if not entry.isdigit():
        continue
    fd_num = int(entry)
    try:
        target = os.readlink(f"/proc/self/fd/{{fd_num}}")
    except OSError:
        continue
    flags_oct = None
    try:
        for line in Path(f"/proc/self/fdinfo/{{fd_num}}").read_text(encoding="utf-8").splitlines():
            if line.startswith("flags:"):
                flags_oct = int(line.split(":", 1)[1].strip(), 8)
                break
    except OSError:
        pass
    fds.append({{"fd": fd_num, "target": target, "flags": flags_oct}})

mode_report.write_text(json.dumps({{"fds": fds, "argv": sys.argv}}), encoding="utf-8")

if ready_path and str(ready_path) != ".":
    ready_path.write_text("ready\\n", encoding="utf-8")
    deadline = time.monotonic() + 10.0
    while not release_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
"""

    csk_home, _, _, _ = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "environments": {
                "current_profile": "dev",
                "passable_env_names": [
                    "TEST_SB_FD_REPORT",
                    "TEST_SB_READY_FLAG",
                    "TEST_SB_RELEASE_FLAG",
                ],
            }
        },
        harnesses=("claude_code",),
        harness_scripts={"claude_code": child_script},
        prepare_tier2=True,
    )

    # A. Tier 2 sandboxed run: child inspects /proc/self/fd while supervisor holds O_RDWR home_lease outside!
    monkeypatch.setenv("TEST_SB_FD_REPORT", str(fd_report_sb))
    monkeypatch.setenv("TEST_SB_READY_FLAG", str(ready_flag))
    monkeypatch.setenv("TEST_SB_RELEASE_FLAG", str(release_flag))

    supervisor_lease_held_during_run: list[bool] = []
    observer_err: list[BaseException] = []

    def _observe_outside_lease() -> None:
        try:
            deadline = time.monotonic() + 10.0
            while not ready_flag.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert ready_flag.exists(), "sandboxed child did not signal readiness"
            try:
                agent_env.ensure_profile_idle(csk_home, "dev")
                supervisor_lease_held_during_run.append(False)
            except ValueError as exc:
                supervisor_lease_held_during_run.append(str(exc) == "environment_home_leased")
        except BaseException as exc:
            observer_err.append(exc)
        finally:
            release_flag.write_text("go\n", encoding="utf-8")

    observer = threading.Thread(target=_observe_outside_lease, daemon=True)
    observer.start()
    rc_sb = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev", "--sandbox"])
    observer.join(timeout=10.0)

    assert not observer_err, f"observer failed: {observer_err}"
    assert rc_sb == 0
    assert supervisor_lease_held_during_run == [True], (
        "outside-sandbox supervisor must hold exclusive home_lease during sandboxed child execution"
    )
    # Lease is cleanly released after sandboxed child exits.
    agent_env.ensure_profile_idle(csk_home, "dev")

    sb_data = json.loads(fd_report_sb.read_text(encoding="utf-8"))
    for fd_info in sb_data["fds"]:
        target = str(fd_info["target"])
        assert "ownership" not in target and "/lease" not in target, (
            f"Tier 2 sandboxed child MUST NOT inherit csk lease FD: {fd_info}"
        )
        if int(fd_info["fd"]) > 2 and fd_info["flags"] is not None:
            accmode = int(fd_info["flags"]) & os.O_ACCMODE
            # Note: /proc/self/fd directory listing FD opened by os.listdir is O_RDONLY.
            assert accmode != os.O_RDWR or not target.startswith(str(csk_home)), (
                f"unexpected inherited O_RDWR csk FD inside Tier 2 sandbox: {fd_info}"
            )

    # B. Positive control: non-Tier-2 run preserves existing pass_fds lease inheritance!
    monkeypatch.setenv("TEST_SB_FD_REPORT", str(fd_report_plain))
    monkeypatch.delenv("TEST_SB_READY_FLAG", raising=False)
    monkeypatch.delenv("TEST_SB_RELEASE_FLAG", raising=False)

    rc_plain = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev"])
    assert rc_plain == 0
    plain_data = json.loads(fd_report_plain.read_text(encoding="utf-8"))
    lease_fds = [
        f
        for f in plain_data["fds"]
        if str(f["target"]).endswith("/ownership/dev/claude_code/lease")
        and f["flags"] is not None
        and (int(f["flags"]) & os.O_ACCMODE) == os.O_RDWR
    ]
    assert len(lease_fds) == 1, f"non-Tier-2 run must keep inherited O_RDWR home_lease FD: {plain_data['fds']}"


# ---------------------------------------------------------------------------
# 2. Disable _xdg_seeds (~/.config/gh) and opencode ~/.local/share/* symlinks in Tier 2
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks required")
def test_tier2_disables_xdg_seeds_and_opencode_local_share_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _, fake_user_home, _ = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        harnesses=("opencode",),
        prepare_homes=False,
    )

    # Populate host ~/.config/gh, ~/.config/git, and ~/.local/share/host-creds.
    host_gh = fake_user_home / ".config" / "gh"
    host_gh.mkdir(parents=True, exist_ok=True)
    (host_gh / "hosts.yml").write_text("github.com:\n  oauth_token: host-token\n", encoding="utf-8")

    host_share = fake_user_home / ".local" / "share"
    host_secret_dir = host_share / "host-tool-secrets"
    host_secret_dir.mkdir(parents=True, exist_ok=True)
    (host_secret_dir / "secret.txt").write_text("host-share-secret\n", encoding="utf-8")

    oc_home = agent_env.managed_home(csk_home, "opencode", "dev")

    # Non-Tier-2 creates ~/.config/gh symlink in managed XDG_CONFIG_HOME.
    agent_env.resolve_environment(csk_home, "opencode", "dev", repair=True, tier2_sandbox=False)
    gh_link = oc_home.parent / "gh"
    assert gh_link.is_symlink()
    assert Path(os.readlink(gh_link)) == host_gh

    # Switching to tier2_sandbox=True removes owned host seed symlinks and leaves seed_links empty.
    agent_env.resolve_environment(csk_home, "opencode", "dev", repair=True, tier2_sandbox=True)
    assert not os.path.lexists(gh_link)
    marker = json.loads((oc_home / ".agent-environment.json").read_text(encoding="utf-8"))
    assert marker["seed_links"] == []

    # Fresh slot with tier2_sandbox=True never creates any _xdg_seeds symlinks.
    profile_slots.fork_slot(csk_home, "dev", slot_tag="sb-slot", auth_mode="none")
    agent_env.prepare(csk_home, "opencode", "dev", slot_tag="sb-slot", repair=True, tier2_sandbox=True)
    slot_oc_home = agent_env.managed_home(csk_home, "opencode", "dev", slot_tag="sb-slot")
    assert not os.path.lexists(slot_oc_home.parent / "gh")

    # Non-Tier-2 isolate_opencode_xdg_data_home symlinks ~/.local/share/* entries.
    iso_dir = tmp_path / "iso-xdg-data"
    model_backend.isolate_opencode_xdg_data_home(
        iso_dir,
        real_xdg_data_home=host_share,
        tier2_sandbox=False,
    )
    assert (iso_dir / "host-tool-secrets").is_symlink()

    # Tier 2 disables host ~/.local/share/* symlinks and prunes any preexisting symlinks.
    model_backend.isolate_opencode_xdg_data_home(
        iso_dir,
        real_xdg_data_home=host_share,
        tier2_sandbox=True,
    )
    assert not os.path.lexists(iso_dir / "host-tool-secrets")
    assert (iso_dir / "opencode").is_dir() and not (iso_dir / "opencode").is_symlink()

    # Direct bind_model_backend with tier2_sandbox=True keeps XDG_DATA_HOME inside managed home with zero symlinks.
    state_dir = agent_env._state(csk_home, "dev", "opencode")
    adapted = model_backend.bind_model_backend(
        "opencode",
        ["/usr/bin/opencode"],
        {"XDG_CONFIG_HOME": str(oc_home.parent)},
        home=oc_home,
        state_dir=state_dir,
        real_xdg_data_home=host_share,
        tier2_sandbox=True,
        sandboxed_bypass=True,
    )
    assert len(adapted.argv) == 1
    xdg_data = Path(adapted.env["XDG_DATA_HOME"])
    assert xdg_data.is_relative_to(oc_home), "Tier 2 opencode XDG_DATA_HOME must stay inside managed home"
    assert not any(p.is_symlink() for p in xdg_data.iterdir())
    oc_cfg = json.loads(adapted.env["OPENCODE_CONFIG_CONTENT"])
    assert oc_cfg["permission"] == {"*": "allow"}


# ---------------------------------------------------------------------------
# 3. sandboxed_bypass flag mapping across all 4 harnesses (with & without destructive bypass)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_sandboxed_bypass_flag_mapping_all_four_harnesses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True,
        driver="bwrap",
        tier="tier2_os_sandbox",
        detail="mocked tier2",
    )

    # Headless non-TTY environment (CI=1) must resolve environments.sandbox & sandboxed_bypass strictly from config.json.
    monkeypatch.setenv("CI", "1")
    csk_home, cfg_path, _, _ = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "security_posture": "permissive",
            "environments": {
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
            },
        },
        harnesses=("claude_code", "codex_cli", "opencode", "pi"),
        prepare_tier2=True,
    )
    # Verify TTY-only launch-defaults.json is ignored in headless non-TTY mode while config.json applies.
    (csk_home / "launch-defaults.json").write_text(
        json.dumps({"schema_version": 2, "defaults": {"claude_code": {"permissions": "native"}}}),
        encoding="utf-8",
    )

    # A. Standard sandboxed_bypass (allow_destructive_bypass_in_sandbox = False):
    # 1. claude_code -> --permission-mode bypassPermissions (NEVER --dangerously-skip-permissions)
    frag_claude = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=False, tier2_sandbox=True)
    plan_claude = agent_run.plan(
        csk_home,
        frag_claude,
        non_interactive=True,
        offline=True,
        harness_version="2.1.345",
        sandbox_probe=fake_probe_ok,
    )
    assert plan_claude.sandbox_tier == "tier2_os_sandbox"
    assert plan_claude.sandbox_driver == "bwrap"
    assert plan_claude.workspace_isolation == "ro_git_hooks"
    assert plan_claude.sandboxed_bypass is True
    assert plan_claude.destructive_bypass_in_sandbox is False
    assert "--permission-mode" in plan_claude.argv
    idx_pm = plan_claude.argv.index("--permission-mode")
    assert plan_claude.argv[idx_pm + 1] == "bypassPermissions"
    assert "--dangerously-skip-permissions" not in plan_claude.argv
    assert agent_run.DESTRUCTIVE_BYPASS_ENV not in plan_claude.env

    # 2. codex_cli -> --ask-for-approval never --sandbox workspace-write (NEVER --dangerously-bypass-approvals-and-sandbox)
    frag_codex = agent_env.resolve_environment(csk_home, "codex_cli", "dev", repair=False, tier2_sandbox=True)
    plan_codex = agent_run.plan(
        csk_home,
        frag_codex,
        non_interactive=True,
        offline=True,
        harness_version="0.153.2",
        sandbox_probe=fake_probe_ok,
    )
    assert "--ask-for-approval" in plan_codex.argv
    assert plan_codex.argv[plan_codex.argv.index("--ask-for-approval") + 1] == "never"
    assert "--sandbox" in plan_codex.argv
    assert plan_codex.argv[plan_codex.argv.index("--sandbox") + 1] == "workspace-write"
    assert "--dangerously-bypass-approvals-and-sandbox" not in plan_codex.argv

    # 3. opencode -> len(cmd) == 1, auto-approve permission in OPENCODE_CONFIG_CONTENT, zero host symlinks
    frag_oc = agent_env.resolve_environment(csk_home, "opencode", "dev", repair=False, tier2_sandbox=True)
    plan_oc = agent_run.plan(
        csk_home,
        frag_oc,
        non_interactive=True,
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert len(plan_oc.argv) == 1
    oc_cfg = json.loads(plan_oc.env["OPENCODE_CONFIG_CONTENT"])
    assert oc_cfg["permission"] == {"*": "allow"}

    # 4. pi -> --no-approve
    frag_pi = agent_env.resolve_environment(csk_home, "pi", "dev", repair=False, tier2_sandbox=True)
    plan_pi = agent_run.plan(
        csk_home,
        frag_pi,
        non_interactive=True,
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert plan_pi.argv.count("--no-approve") == 1

    # B. Opt in to allow_destructive_bypass_in_sandbox WITH ro_git_hooks -> MUST NOT escalate!
    cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg_data["permissions"] = {"allow_destructive_bypass_in_sandbox": True}
    cfg_data["environments"]["sandbox"]["dev"]["allow_destructive_bypass_in_sandbox"] = True
    cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")

    plan_claude_ro = agent_run.plan(
        csk_home,
        frag_claude,
        non_interactive=True,
        offline=True,
        harness_version="2.1.345",
        sandbox_probe=fake_probe_ok,
    )
    assert plan_claude_ro.destructive_bypass_in_sandbox is False
    assert "--permission-mode" in plan_claude_ro.argv
    assert "--dangerously-skip-permissions" not in plan_claude_ro.argv
    assert agent_run.DESTRUCTIVE_BYPASS_ENV not in plan_claude_ro.env

    plan_codex_ro = agent_run.plan(
        csk_home,
        frag_codex,
        non_interactive=True,
        offline=True,
        harness_version="0.153.2",
        sandbox_probe=fake_probe_ok,
    )
    assert plan_codex_ro.destructive_bypass_in_sandbox is False
    assert "--dangerously-bypass-approvals-and-sandbox" not in plan_codex_ro.argv

    # Explicit request without clone_or_cow -> policy_widening_forbidden (exit 3)
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_ro:
        agent_run.plan(
            csk_home,
            frag_claude,
            allow_destructive_bypass_in_sandbox=True,
            harness_version="2.1.345",
            offline=True,
            sandbox_probe=fake_probe_ok,
        )
    assert exc_ro.value.code == "policy_widening_forbidden"
    assert exit_codes.classify_exception(exc_ro.value)[0] == exit_codes.EXIT_POLICY

    # C. Upgrade workspace_isolation to clone_or_cow -> destructive bypass in sandbox granted for qualified builds!
    cfg_data["environments"]["sandbox"]["dev"]["workspace_isolation"] = "clone_or_cow"
    cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")

    plan_claude_cow = agent_run.plan(
        csk_home,
        frag_claude,
        non_interactive=True,
        offline=True,
        harness_version="2.1.345",
        sandbox_probe=fake_probe_ok,
    )
    assert plan_claude_cow.workspace_isolation == "clone_or_cow"
    assert plan_claude_cow.destructive_bypass_in_sandbox is True
    assert "--dangerously-skip-permissions" in plan_claude_cow.argv
    assert "--permission-mode" not in plan_claude_cow.argv
    assert plan_claude_cow.env.get(agent_run.DESTRUCTIVE_BYPASS_ENV) == "1"

    # Unqualified Claude version does NOT get destructive bypass!
    plan_claude_unqual = agent_run.plan(
        csk_home,
        frag_claude,
        non_interactive=True,
        offline=True,
        harness_version="2.0.0",
        sandbox_probe=fake_probe_ok,
    )
    assert plan_claude_unqual.destructive_bypass_in_sandbox is False
    assert "--permission-mode" in plan_claude_unqual.argv
    assert "--dangerously-skip-permissions" not in plan_claude_unqual.argv
    assert agent_run.DESTRUCTIVE_BYPASS_ENV not in plan_claude_unqual.env

    # Qualified Codex build with clone_or_cow + false_wins opt-in gets --dangerously-bypass-approvals-and-sandbox!
    plan_codex_cow = agent_run.plan(
        csk_home,
        frag_codex,
        non_interactive=True,
        offline=True,
        harness_version="0.153.2",
        sandbox_probe=fake_probe_ok,
    )
    assert plan_codex_cow.destructive_bypass_in_sandbox is True
    assert "--dangerously-bypass-approvals-and-sandbox" in plan_codex_cow.argv
    assert "--ask-for-approval" not in plan_codex_cow.argv


# ---------------------------------------------------------------------------
# 4. Fail-closed refusals: unavailable Tier 2, hardened ban, System Policy locks
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_sandbox_policy_refusals_and_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_probe_unavailable = lambda: sandbox_runtime.SandboxProbeResult(
        available=False,
        driver="none",
        tier="none",
        reason_code="bwrap_unavailable",
        detail="bubblewrap unavailable in test",
    )

    csk_home, _, _, _ = _setup_sandbox_test_home(
        tmp_path / "unavail",
        monkeypatch,
        config_doc={
            "environments": {
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"}},
            }
        },
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    monkeypatch.setattr(sandbox_runtime, "probe_sandbox_runtime", lambda **_kw: fake_probe_unavailable())

    # Tier 2 unavailable + sandboxed_bypass -> sandbox_required_for_bypass (exit 3)
    rc_bypass = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"])
    assert rc_bypass == exit_codes.EXIT_POLICY
    assert "sandbox_required_for_bypass" in capsys.readouterr().err

    # Tier 2 unavailable + --sandbox in native mode -> containment_unavailable (exit 3)
    rc_native_sb = cli.main(
        ["run", "--harness", "claude", "--profile", "dev", "--permissions", "native", "--sandbox", "--check"]
    )
    assert rc_native_sb == exit_codes.EXIT_POLICY
    assert "containment_unavailable" in capsys.readouterr().err

    # Tier 2 unavailable + sandbox.required_for_bypass=True + yolo -> sandbox_required_for_bypass (exit 3)
    _setup_sandbox_test_home(
        tmp_path / "req-bypass-unavail",
        monkeypatch,
        config_doc={"sandbox": {"required_for_bypass": True}},
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    rc_yolo_sb = cli.main(
        ["run", "--harness", "claude", "--profile", "dev", "--sandbox", "--permissions", "yolo", "--check"]
    )
    assert rc_yolo_sb == exit_codes.EXIT_POLICY
    assert "sandbox_required_for_bypass" in capsys.readouterr().err

    # Hardened posture unconditionally bans allow_destructive_bypass_in_sandbox (exit 3)
    fake_probe_ok = lambda **_kw: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    monkeypatch.setattr(sandbox_runtime, "probe_sandbox_runtime", fake_probe_ok)
    hardened_home, _, _, _ = _setup_sandbox_test_home(
        tmp_path / "hardened-case",
        monkeypatch,
        config_doc={
            "security_posture": "hardened",
            "environments": {
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "clone_or_cow"}},
            },
        },
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    frag_hard = agent_env.resolve_environment(hardened_home, "claude_code", "dev", repair=False, tier2_sandbox=True)
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_hard:
        agent_run.plan(
            hardened_home,
            frag_hard,
            sandbox=True,
            workspace_isolation="clone_or_cow",
            allow_destructive_bypass_in_sandbox=True,
            harness_version="2.1.345",
            offline=True,
        )
    assert exc_hard.value.code == "destructive_bypass_forbidden_in_hardened"
    assert exit_codes.classify_exception(exc_hard.value)[0] == exit_codes.EXIT_POLICY

    # System Policy lock on environments.sandbox (clone_or_cow) cannot be weakened by CLI --workspace-isolation ro_git_hooks!
    _setup_sandbox_test_home(
        tmp_path / "locked-sb",
        monkeypatch,
        config_doc={
            "environments": {
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "clone_or_cow"}},
            }
        },
        system_doc={
            "schema_version": 4,
            "locked": [
                "environments.sandbox",
                "permissions.allow_destructive_bypass_in_sandbox",
            ],
            "permissions": {"allow_destructive_bypass_in_sandbox": False},
            "environments": {
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                }
            },
        },
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    rc_weaken = cli.main(
        [
            "run",
            "--harness",
            "claude",
            "--profile",
            "dev",
            "--sandbox",
            "--workspace-isolation",
            "ro_git_hooks",
            "--check",
        ]
    )
    assert rc_weaken == exit_codes.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 5. csk run --check --json metadata & macOS Seatbelt allowed_endpoints compilation
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_check_json_surfaces_sandbox_metadata_and_macos_seatbelt_endpoints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_probe_ok = lambda **_kw: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    monkeypatch.setattr(sandbox_runtime, "probe_sandbox_runtime", fake_probe_ok)

    ws = _make_git_repo(tmp_path / "ws-meta")
    csk_home, _, fake_user_home, fake_bin = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "environments": {
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
            }
        },
        harnesses=("claude_code",),
        prepare_tier2=True,
    )

    capsys.readouterr()
    rc = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev", "--check", "--json"])
    assert rc == exit_codes.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["sandbox_tier"] == "tier2_os_sandbox"
    assert payload["sandbox_driver"] == "bwrap"
    assert payload["workspace_isolation"] == "clone_or_cow"
    assert payload["sandboxed_bypass"] is True

    # Verify macOS Seatbelt profile compilation via prepare_tier2_sandbox_execution with a gateway endpoint.
    monkeypatch.setattr(
        sandbox_runtime,
        "probe_sandbox_runtime",
        lambda *, platform_override=None: sandbox_runtime.SandboxProbeResult(
            available=True,
            driver="sandbox-exec" if platform_override == "darwin" else "bwrap",
            tier="tier2_os_sandbox",
            detail="ok",
        ),
    )
    home_claude = agent_env.managed_home(csk_home, "claude_code", "dev")
    (home_claude / "settings.json").write_text("{}\n", encoding="utf-8")
    fake_gw_session = gateway_sidecar.GatewaySession(
        session_id="sess-mac",
        gateway_id="gw1",
        idempotency_token="tok-1",
        holder_pid=os.getpid(),
        proxy_port=43210,
        proxy_url="http://127.0.0.1:43210",
        capability_header="X-Csk-Cap",
        proxy_cap="cap-secret",
        connect_port=43211,
        connect_url="http://127.0.0.1:43211",
        connect_cap="conn-cap",
        connect_auth_mode="capability",
        sidecar_pid=os.getpid(),
        state="bound",
    )
    cleanups: list[Any] = []
    try:
        argv, env_out, prepared = agent_run.prepare_tier2_sandbox_execution(
            csk_home,
            env_id="claude_code",
            home=home_claude,
            workspace_dir=ws,
            child_argv=[str(fake_bin / "claude")],
            child_env={"PATH": str(fake_bin)},
            workspace_isolation="clone_or_cow",
            gateway_session=fake_gw_session,
            cleanup_callbacks=cleanups,
            cwd=ws,
            platform_override="darwin",
            user_home=fake_user_home,
        )
        assert prepared.driver == "sandbox-exec"
        assert prepared.seatbelt_profile_path is not None
        sb_text = prepared.seatbelt_profile_path.read_text(encoding="utf-8")
        assert '(allow network-outbound (remote ip (string-append "localhost:" (param "EP_PORT_0"))))' in sb_text
        assert '(allow network-outbound (remote ip (string-append "localhost:" (param "EP_PORT_1"))))' in sb_text
        assert "-D" in argv
        assert "EP_PORT_0=43210" in argv
        assert "EP_PORT_1=43211" in argv
        assert env_out["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert env_out["GIT_CONFIG_NOSYSTEM"] == "1"
        assert any(arg.endswith("/CLAUDE.md") for arg in argv)
        assert any(arg.endswith("/settings.json") for arg in argv)
        assert any(arg.endswith("/skills") for arg in argv)
    finally:
        agent_run._run_cleanup_callbacks(cleanups)


# ---------------------------------------------------------------------------
# 6. Live end-to-end Tier 2 bwrap -> PR_SET_DUMPABLE=0 forwarder -> UDS -> ReverseProxyServer
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live bwrap gateway E2E test requires Linux")
def test_live_bwrap_end_to_end_brokered_placeholder_static_secret_gateway(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = sandbox_runtime.probe_sandbox_runtime()
    assert probe.available, f"bwrap must be available on Linux test host: {probe.detail}"

    real_secret = "sk-ant-live-sandbox-secret-9f8e7d6c5b4a3210fedcba9876543210"
    received_requests: list[dict[str, Any]] = []

    class _BytesStream(httpx.AsyncByteStream):
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        async def __aiter__(self):  # type: ignore[no-untyped-def]
            yield self._payload

        async def aclose(self) -> None:
            return None

    async def _mock_upstream(request: httpx.Request) -> httpx.Response:
        await request.aread()
        received_requests.append(
            {
                "url": str(request.url),
                "path": request.url.path,
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": request.content.decode("utf-8", errors="replace"),
            }
        )
        # Echo the real secret back in the response body to prove KMP redaction inside ReverseProxyServer!
        resp = json.dumps({"ok": True, "echo": f"upstream-saw-{real_secret}"}).encode("utf-8")
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": str(len(resp))},
            stream=_BytesStream(resp),
        )

    orig_build_client = gateway_proxy.build_upstream_async_client

    def _patched_build_client(**kw: Any) -> httpx.AsyncClient:
        kw["transport"] = httpx.MockTransport(_mock_upstream)
        return orig_build_client(**kw)

    monkeypatch.setattr(gateway_proxy, "build_upstream_async_client", _patched_build_client)

    # Also open a host loopback TCP listener that is NOT in allowed_endpoints to prove --unshare-all blocks it.
    blocked_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocked_srv.bind(("127.0.0.1", 0))
    blocked_srv.listen(4)
    blocked_port = int(blocked_srv.getsockname()[1])

    try:
        ws = _make_git_repo(tmp_path / "ws-e2e")
        result_path = ws / "e2e-result.json"

        fake_claude_script = f"""#!{sys.executable}
import json
import os
import socket
import sys
import urllib.request
from pathlib import Path

if "--version" in sys.argv:
    print("2.1.345 (Claude Code)")
    sys.exit(0)

out_path = Path(os.environ["TEST_SB_E2E_OUT"])
real_secret_probe = {real_secret!r}
blocked_port = {blocked_port}

# 1. Confirm real secret never entered env, argv, or managed home files.
secret_leaked_env = any(real_secret_probe in k or real_secret_probe in v for k, v in os.environ.items())
secret_leaked_argv = any(real_secret_probe in a for a in sys.argv)
claude_dir = Path(os.environ["CLAUDE_CONFIG_DIR"])
secret_leaked_home = False
for p in claude_dir.rglob("*"):
    if p.is_file():
        try:
            if real_secret_probe in p.read_text(encoding="utf-8", errors="ignore"):
                secret_leaked_home = True
        except OSError:
            pass

# 2. Confirm zero inherited csk lease FDs.
leaked_lease_fds = []
for entry in os.listdir("/proc/self/fd"):
    if not entry.isdigit():
        continue
    try:
        target = os.readlink(f"/proc/self/fd/{{entry}}")
    except OSError:
        continue
    if "ownership" in target or target.endswith("/lease"):
        leaked_lease_fds.append(target)

# 3. Confirm managed CLAUDE.md and .git/config are read-only inside Tier 2 sandbox.
claude_md_ro = False
try:
    (claude_dir / "CLAUDE.md").write_text("tampered", encoding="utf-8")
except OSError:
    claude_md_ro = True

git_cfg_ro = False
try:
    (Path.cwd() / ".git" / "config").write_text("tampered", encoding="utf-8")
except OSError:
    git_cfg_ro = True

# 4. Confirm direct egress to host port outside allowed_endpoints fails inside --unshare-all netns!
direct_host_blocked = False
try:
    s = socket.create_connection(("127.0.0.1", blocked_port), timeout=1.0)
    s.close()
except OSError:
    direct_host_blocked = True

# 5. Send real HTTP request through in-netns forwarder -> /run/curator/endpoints/gateway.sock -> ReverseProxyServer!
base_url = os.environ["ANTHROPIC_BASE_URL"].rstrip("/")
placeholder = os.environ["ANTHROPIC_AUTH_TOKEN"]
custom_hdr_raw = os.environ["ANTHROPIC_CUSTOM_HEADERS"]
cap_name, cap_val = [part.strip() for part in custom_hdr_raw.split(":", 1)]

req = urllib.request.Request(
    base_url + "/v1/messages",
    data=json.dumps({{"model": "claude-sonnet-4-5", "messages": []}}).encode("utf-8"),
    method="POST",
    headers={{
        "Content-Type": "application/json",
        "Authorization": f"Bearer {{placeholder}}",
        cap_name: cap_val,
    }},
)
with urllib.request.urlopen(req, timeout=5.0) as resp:
    status = resp.status
    body_text = resp.read().decode("utf-8", errors="replace")

out_path.write_text(
    json.dumps(
        {{
            "argv": sys.argv,
            "placeholder_prefix_ok": placeholder.startswith("csk-ph-"),
            "anthropic_api_key_absent": "ANTHROPIC_API_KEY" not in os.environ,
            "secret_leaked_env": secret_leaked_env,
            "secret_leaked_argv": secret_leaked_argv,
            "secret_leaked_home": secret_leaked_home,
            "leaked_lease_fds": leaked_lease_fds,
            "claude_md_ro": claude_md_ro,
            "git_cfg_ro": git_cfg_ro,
            "direct_host_blocked": direct_host_blocked,
            "http_status": status,
            "response_body": body_text,
            "real_secret_in_response": real_secret_probe in body_text,
        }}
    ),
    encoding="utf-8",
)
"""

        csk_home, _, _, _ = _setup_sandbox_test_home(
            tmp_path,
            monkeypatch,
            config_doc={
                "security_posture": "permissive",
                "environments": {
                    "current_profile": "dev",
                    "permissions": {"dev": "sandboxed_bypass"},
                    "sandbox": {
                        "dev": {
                            "enabled": True,
                            "workspace_isolation": "ro_git_hooks",
                            "allow_destructive_bypass_in_sandbox": False,
                        }
                    },
                    "passable_env_names": ["TEST_SB_E2E_OUT"],
                },
                "network": {
                    "route": "gateway",
                    "gateway": "corp-static",
                    "gateways": {
                        "corp-static": {
                            "driver": "static-secret-gateway",
                            "upstream_base_url": "https://api.example.test",
                            "provider_prefixes": {"anthropic": "/anthropic"},
                            "auth": {
                                "mode": "static_secret",
                                "swap_mode": "brokered_placeholder",
                                "inject_header": "x-api-key",
                                "inject_prefix": "",
                            },
                        }
                    },
                },
            },
            harnesses=("claude_code",),
            harness_scripts={"claude_code": fake_claude_script},
            prepare_tier2=True,
        )

        # Store static secret in isolated csk_home credential store.
        cfg_loaded = config.load_config(quiet=True)
        parsed_gw = gateway_config.parse_gateway_profile(
            "corp-static",
            cfg_loaded.network.gateways["corp-static"],
        )
        gateway_keychain.store_static_secret(csk_home, parsed_gw, real_secret, posture="permissive")

        monkeypatch.setenv("TEST_SB_E2E_OUT", str(result_path))
        monkeypatch.setenv("CI", "1")
        rc = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev", "--non-interactive"])
        assert rc == 0

        res = json.loads(result_path.read_text(encoding="utf-8"))
        assert "--permission-mode" in res["argv"]
        assert "bypassPermissions" in res["argv"]
        assert "--dangerously-skip-permissions" not in res["argv"]
        assert res["placeholder_prefix_ok"] is True
        assert res["anthropic_api_key_absent"] is True
        assert res["secret_leaked_env"] is False
        assert res["secret_leaked_argv"] is False
        assert res["secret_leaked_home"] is False
        assert res["leaked_lease_fds"] == []
        assert res["claude_md_ro"] is True
        assert res["git_cfg_ro"] is True
        assert res["direct_host_blocked"] is True
        assert res["http_status"] == 200
        assert res["real_secret_in_response"] is False, "KMP must redact real secret before reaching sandbox"

        assert len(received_requests) == 1
        up_req = received_requests[0]
        assert up_req["path"] == "/anthropic/v1/messages"
        assert up_req["headers"].get("x-api-key") == real_secret
        assert "x-csk-cap" not in up_req["headers"]
        assert "csk-ph-" not in json.dumps(up_req["headers"])
    finally:
        blocked_srv.close()


# ---------------------------------------------------------------------------
# 7. Headless station under Tier 2 sandbox holds lease outside sandbox
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live bwrap headless station test requires Linux")
def test_headless_station_tier2_sandbox_holds_lease_outside_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = sandbox_runtime.probe_sandbox_runtime()
    assert probe.available

    ws = _make_git_repo(tmp_path / "ws-station")
    station_report = ws / "station-fd-report.json"

    fake_claude_headless = f"""#!{sys.executable}
import json
import os
import sys
from pathlib import Path

_ = sys.stdin.read()
leaked = []
for entry in os.listdir("/proc/self/fd"):
    if not entry.isdigit():
        continue
    try:
        target = os.readlink(f"/proc/self/fd/{{entry}}")
    except OSError:
        continue
    if "ownership" in target or target.endswith("/lease"):
        leaked.append(target)

Path({str(station_report)!r}).write_text(
    json.dumps({{"argv": sys.argv, "leaked_lease_fds": leaked}}),
    encoding="utf-8",
)
print(json.dumps({{"type": "result", "subtype": "success", "is_error": False, "session_id": "sess-1", "result": "ok"}}))
"""

    csk_home, _, _, _ = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "environments": {
                "current_profile": "dev",
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
            }
        },
        harnesses=("claude_code",),
        harness_scripts={"claude_code": fake_claude_headless},
        prepare_tier2=True,
    )

    station_dir = csk_home / "stations" / "st-sb"
    station_dir.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "id": "st-sb",
        "kind": "headless",
        "runtime": "headless",
        "project": str(ws),
        "profile": "dev",
        "agent": {"env_id": "claude_code", "model": None, "effort": None},
        "mail": {"plugin": "none"},
        "authorized_senders": [],
    }
    frag = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=False, tier2_sandbox=True)
    with agent_env.home_lease(csk_home, "claude_code", "dev", tier2_sandbox=True) as lease_fd:
        rt = station_runtime.Headless(record, frag, station_dir, lease_fd)
        try:
            assert rt._tier2_sandbox is True
            sid = rt.deliver("hello station", "next_turn", None)
            assert sid == "sess-1"
        finally:
            rt.stop()

    report = json.loads(station_report.read_text(encoding="utf-8"))
    assert report["leaked_lease_fds"] == []
    assert "--permission-mode" in report["argv"]
    assert "bypassPermissions" in report["argv"]
    assert "--dangerously-skip-permissions" not in report["argv"]


# ---------------------------------------------------------------------------
# 8. false_wins matrix & projects.<id>.sandbox override precedence
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_false_wins_and_project_sandbox_override_precedence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_probe_ok = lambda: sandbox_runtime.SandboxProbeResult(
        available=True, driver="bwrap", tier="tier2_os_sandbox", detail="ok"
    )
    proj_dir = _make_git_repo(tmp_path / "demo-project")

    csk_home, cfg_path, _, _ = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "security_posture": "permissive",
            "permissions": {"allow_destructive_bypass_in_sandbox": True},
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
            "environments": {
                "current_profile": "dev",
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": False,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": True,
                    }
                },
            },
        },
        harnesses=("claude_code",),
        prepare_tier2=True,
    )
    frag = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=False, tier2_sandbox=True)

    # Project sandbox enables Tier 2 + clone_or_cow + destructive bypass when all layers agree.
    plan_proj = agent_run.plan(
        csk_home,
        frag,
        project_id="demo",
        cwd=proj_dir,
        harness_version="2.1.345",
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert plan_proj.sandbox_tier == "tier2_os_sandbox"
    assert plan_proj.workspace_isolation == "clone_or_cow"
    assert plan_proj.destructive_bypass_in_sandbox is True
    assert "--dangerously-skip-permissions" in plan_proj.argv

    # false_wins: flipping project allow_destructive_bypass_in_sandbox=False disables escalation.
    doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    doc["projects"]["demo"]["sandbox"]["allow_destructive_bypass_in_sandbox"] = False
    cfg_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    plan_proj_false = agent_run.plan(
        csk_home,
        frag,
        project_id="demo",
        cwd=proj_dir,
        harness_version="2.1.345",
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert plan_proj_false.destructive_bypass_in_sandbox is False
    assert "--permission-mode" in plan_proj_false.argv
    assert "--dangerously-skip-permissions" not in plan_proj_false.argv

    # false_wins: flipping profile allow_destructive_bypass_in_sandbox=False disables escalation even if project=True.
    doc["projects"]["demo"]["sandbox"]["allow_destructive_bypass_in_sandbox"] = True
    doc["environments"]["sandbox"]["dev"]["allow_destructive_bypass_in_sandbox"] = False
    cfg_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    plan_prof_false = agent_run.plan(
        csk_home,
        frag,
        project_id="demo",
        cwd=proj_dir,
        harness_version="2.1.345",
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert plan_prof_false.destructive_bypass_in_sandbox is False
    assert "--permission-mode" in plan_prof_false.argv

    # false_wins: flipping machine permissions.allow_destructive_bypass_in_sandbox=False disables escalation.
    doc["environments"]["sandbox"]["dev"]["allow_destructive_bypass_in_sandbox"] = True
    doc["permissions"]["allow_destructive_bypass_in_sandbox"] = False
    cfg_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    plan_mach_false = agent_run.plan(
        csk_home,
        frag,
        project_id="demo",
        cwd=proj_dir,
        harness_version="2.1.345",
        offline=True,
        sandbox_probe=fake_probe_ok,
    )
    assert plan_mach_false.destructive_bypass_in_sandbox is False
    assert "--permission-mode" in plan_mach_false.argv


# ---------------------------------------------------------------------------
# 9. Live bwrap verification for opencode & pi managed RO surfaces
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live bwrap opencode/pi test requires Linux")
def test_live_bwrap_opencode_and_pi_managed_ro_surfaces(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = sandbox_runtime.probe_sandbox_runtime()
    assert probe.available

    ws = _make_git_repo(tmp_path / "ws-oc-pi")
    oc_report = ws / "oc-report.json"
    pi_report = ws / "pi-report.json"

    fake_opencode = f"""#!{sys.executable}
import json
import os
import sys
from pathlib import Path

if "--version" in sys.argv:
    print("1.18.30")
    sys.exit(0)

xdg_cfg = Path(os.environ["XDG_CONFIG_HOME"])
xdg_data = Path(os.environ["XDG_DATA_HOME"])
oc_cfg = json.loads(os.environ["OPENCODE_CONFIG_CONTENT"])

# XDG_DATA_HOME/opencode must be writable inside sandbox and have zero host symlinks.
(xdg_data / "opencode" / "session.tmp").write_text("ok", encoding="utf-8")
symlinks_in_data = [p.name for p in xdg_data.iterdir() if p.is_symlink()]
gh_seed_present = os.path.lexists(xdg_cfg / "gh")

agents_ro = False
try:
    (xdg_cfg / "opencode" / "AGENTS.md").write_text("tamper", encoding="utf-8")
except OSError:
    agents_ro = True

marker_ro = False
try:
    (xdg_cfg / "opencode" / ".agent-environment.json").write_text("tamper", encoding="utf-8")
except OSError:
    marker_ro = True

Path({str(oc_report)!r}).write_text(
    json.dumps(
        {{
            "argv_len": len(sys.argv),
            "permission": oc_cfg.get("permission"),
            "symlinks_in_data": symlinks_in_data,
            "gh_seed_present": gh_seed_present,
            "agents_ro": agents_ro,
            "marker_ro": marker_ro,
        }}
    ),
    encoding="utf-8",
)
"""

    fake_pi = f"""#!{sys.executable}
import json
import os
import sys
from pathlib import Path

if "--list-models" in sys.argv:
    print("provider  model")
    print("anthropic claude-sonnet-4-5")
    sys.exit(0)

pi_dir = Path(os.environ["PI_CODING_AGENT_DIR"])
models_path = pi_dir / "models.json"
models_text = models_path.read_text(encoding="utf-8")
models_ro = False
try:
    models_path.write_text("tamper", encoding="utf-8")
except OSError:
    models_ro = True

leaked_fds = []
for entry in os.listdir("/proc/self/fd"):
    if not entry.isdigit():
        continue
    try:
        target = os.readlink(f"/proc/self/fd/{{entry}}")
    except OSError:
        continue
    if "ownership" in target or target.endswith("/lease"):
        leaked_fds.append(target)

Path({str(pi_report)!r}).write_text(
    json.dumps(
        {{
            "argv": sys.argv,
            "models_has_placeholder": "csk-ph-" in models_text,
            "models_ro": models_ro,
            "leaked_fds": leaked_fds,
        }}
    ),
    encoding="utf-8",
)
"""

    csk_home, _, fake_user_home, _ = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "security_posture": "permissive",
            "environments": {
                "current_profile": "dev",
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
            },
            "network": {
                "route": "gateway",
                "gateway": "pi-gw",
                "gateways": {
                    "pi-gw": {
                        "driver": "static-secret-gateway",
                        "upstream_base_url": "https://api.example.test",
                        "provider_prefixes": {"anthropic": "/anthropic"},
                        "auth": {
                            "mode": "static_secret",
                            "swap_mode": "brokered_placeholder",
                            "inject_header": "x-api-key",
                            "inject_prefix": "",
                        },
                    }
                },
            },
        },
        harnesses=("opencode", "pi"),
        harness_scripts={"opencode": fake_opencode, "pi": fake_pi},
        prepare_tier2=True,
    )

    # Plant host ~/.config/gh and ~/.local/share/secret-app BEFORE live runs!
    (fake_user_home / ".config" / "gh").mkdir(parents=True, exist_ok=True)
    (fake_user_home / ".config" / "gh" / "hosts.yml").write_text("token: host\n", encoding="utf-8")
    (fake_user_home / ".local" / "share" / "secret-app").mkdir(parents=True, exist_ok=True)
    (fake_user_home / ".local" / "share" / "secret-app" / "key").write_text("host\n", encoding="utf-8")

    cfg_loaded = config.load_config(quiet=True)
    parsed_gw = gateway_config.parse_gateway_profile("pi-gw", cfg_loaded.network.gateways["pi-gw"])
    gateway_keychain.store_static_secret(csk_home, parsed_gw, "sk-real-pi-secret", posture="permissive")

    # Live OpenCode run (direct route) under Tier 2 + sandboxed_bypass
    rc_oc = cli.main(["run", str(ws), "--harness", "opencode", "--profile", "dev", "--gateway", "direct"])
    assert rc_oc == 0
    oc_data = json.loads(oc_report.read_text(encoding="utf-8"))
    assert oc_data["argv_len"] == 1
    assert oc_data["permission"] == {"*": "allow"}
    assert oc_data["symlinks_in_data"] == []
    assert oc_data["gh_seed_present"] is False
    assert oc_data["agents_ro"] is True
    assert oc_data["marker_ro"] is True

    # Live pi run (gateway brokered_placeholder) under Tier 2 + sandboxed_bypass
    rc_pi = cli.main(["run", str(ws), "--harness", "pi", "--profile", "dev"])
    assert rc_pi == 0
    pi_data = json.loads(pi_report.read_text(encoding="utf-8"))
    assert pi_data["argv"].count("--no-approve") == 1
    assert pi_data["models_has_placeholder"] is True
    assert pi_data["models_ro"] is True
    assert pi_data["leaked_fds"] == []


# ---------------------------------------------------------------------------
# 10. Live bwrap with slotted profile holds slot lease outside sandbox
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live bwrap slotted profile test requires Linux")
def test_live_bwrap_slotted_profile_zero_inherited_lease_fd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = sandbox_runtime.probe_sandbox_runtime()
    assert probe.available

    ws = _make_git_repo(tmp_path / "ws-slot")
    report_path = ws / "slot-fd-report.json"

    fake_claude = f"""#!{sys.executable}
import json
import os
import sys
from pathlib import Path

leaked = []
for entry in os.listdir("/proc/self/fd"):
    if not entry.isdigit():
        continue
    try:
        target = os.readlink(f"/proc/self/fd/{{entry}}")
    except OSError:
        continue
    if "ownership" in target or target.endswith("/lease"):
        leaked.append(target)

Path({str(report_path)!r}).write_text(
    json.dumps({{"argv": sys.argv, "claude_dir": os.environ["CLAUDE_CONFIG_DIR"], "leaked": leaked}}),
    encoding="utf-8",
)
"""

    csk_home, _, _, _ = _setup_sandbox_test_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "environments": {
                "current_profile": "dev",
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {"dev": {"enabled": True, "workspace_isolation": "ro_git_hooks"}},
            }
        },
        harnesses=("claude_code",),
        harness_scripts={"claude_code": fake_claude},
        prepare_tier2=True,
    )

    rc = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev@w1"])
    assert rc == 0
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["leaked"] == []
    assert "/slots/dev/w1/claude_code" in data["claude_dir"]
    assert "--permission-mode" in data["argv"]
    assert "bypassPermissions" in data["argv"]
    # Slot lease cleanly released after exit.
    agent_env.ensure_profile_idle(csk_home, "dev")
