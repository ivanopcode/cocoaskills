"""Tests for the Tier 2 OS sandbox compiler and runtime driver (src/csk/sandbox_runtime.py)."""
from __future__ import annotations

import asyncio
import errno
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any

import httpx
import pytest

from csk import gateway_proxy, sandbox_runtime
from csk.sandbox_runtime import (
    HostUdsToTcpBridge,
    PreparedSandboxCommand,
    SandboxAllowedEndpoint,
    SandboxProbeResult,
    SandboxRuntimeError,
    SandboxSpec,
    allocate_sandbox_endpoints_dir,
    build_linux_bwrap_command,
    build_macos_sandbox_command,
    build_sandbox_command,
    cleanup_sandbox_command,
    compile_macos_seatbelt_profile,
    inspect_uds_peer,
    probe_sandbox_runtime,
    verify_uds_peer_same_uid,
)


def _make_sample_spec(
    tmp_path: Path,
    *,
    allowed_endpoints: tuple[SandboxAllowedEndpoint, ...] = (),
    extra_ro_paths: tuple[Path, ...] = (),
    home_managed_ro_dirs: tuple[Path, ...] | None = None,
    home_managed_ro_files: tuple[Path, ...] | None = None,
    workspace_isolation: Any = "ro_git_hooks",
    create_dirs: bool = True,
) -> SandboxSpec:
    user_home = tmp_path / "user_home"
    csk_home = user_home / ".cocoaskills"
    ws = tmp_path / "workspace"
    home_rw = csk_home / "environments" / "slots" / "work" / "slot1" / "claude_code"
    store_ro = csk_home / "store"
    session_ro = csk_home / "run" / "sessions" / "sess-001"
    tmp_rw = tmp_path / "sandbox_tmp"

    if create_dirs:
        for d in (
            user_home,
            csk_home,
            ws,
            csk_home / "environments",
            csk_home / "environments" / "slots",
            csk_home / "environments" / "slots" / "work",
            csk_home / "environments" / "slots" / "work" / "slot1",
            home_rw,
            store_ro,
            csk_home / "run",
            csk_home / "run" / "sessions",
            session_ro,
            tmp_rw,
        ):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(d, 0o700)

    ro_dirs = (
        (home_rw / "skills",)
        if home_managed_ro_dirs is None
        else home_managed_ro_dirs
    )
    ro_files = (
        (
            home_rw / "models.json",
            home_rw / "CLAUDE.md",
            home_rw / "AGENTS.md",
            home_rw / ".agent-environment.json",
            home_rw / "settings.json",
        )
        if home_managed_ro_files is None
        else home_managed_ro_files
    )

    return SandboxSpec(
        workspace_rw=ws,
        home_slot_data_rw=home_rw,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw,
        csk_home=csk_home,
        harness="claude_code",
        workspace_isolation=workspace_isolation,
        home_managed_ro_dirs=ro_dirs,
        home_managed_ro_files=ro_files,
        allowed_endpoints=allowed_endpoints,
        extra_ro_paths=extra_ro_paths,
        user_home=user_home,
    )


def _check_balanced_parens(text: str) -> None:
    """Verify Seatbelt Scheme profile has strictly balanced parentheses outside comments/strings."""
    depth = 0
    in_string = False
    escaped = False
    for line in text.splitlines():
        for ch in line:
            if not in_string and ch == ";":
                break
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                assert depth >= 0, f"unmatched closing paren on line: {line!r}"
    assert not in_string, "unterminated string literal in Seatbelt profile"
    assert depth == 0, f"unbalanced parentheses in Seatbelt profile (depth={depth})"


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_git(ws: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    return subprocess.run(
        ["git", "-C", str(ws), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


# ---------------------------------------------------------------------------
# 1. Data Model, Validation & Fail-Closed Platform Tests
# ---------------------------------------------------------------------------


def test_allowed_endpoint_validation() -> None:
    ep_uds = SandboxAllowedEndpoint(name="gateway", transport="uds", uds_path=Path("/tmp/g.sock"))
    assert ep_uds.effective_host_uds_path == Path("/tmp/g.sock")
    assert ep_uds.sandbox_mount_uds_path == Path("/run/curator/endpoints/gateway.sock")

    ep_tcp = SandboxAllowedEndpoint(
        name="proxy_1",
        transport="loopback_tcp",
        port=18080,
        host_uds_path=Path("/tmp/p.sock"),
    )
    assert ep_tcp.effective_host_uds_path == Path("/tmp/p.sock")

    with pytest.raises(SandboxRuntimeError) as exc_bad_name:
        SandboxAllowedEndpoint(name="../escape", transport="loopback_tcp", port=8080)
    assert exc_bad_name.value.reason_code == "sandbox_spec_invalid"

    with pytest.raises(SandboxRuntimeError) as exc_missing_uds:
        SandboxAllowedEndpoint(name="gw", transport="uds")
    assert exc_missing_uds.value.reason_code == "sandbox_spec_invalid"

    with pytest.raises(SandboxRuntimeError) as exc_uds_port:
        SandboxAllowedEndpoint(
            name="gw",
            transport="uds",
            uds_path=Path("/tmp/g.sock"),
            port=8080,
        )
    assert exc_uds_port.value.reason_code == "sandbox_spec_invalid"

    for bad_port in (None, 0, -1, 65536, True):
        with pytest.raises(SandboxRuntimeError) as exc_port:
            SandboxAllowedEndpoint(
                name="gw",
                transport="loopback_tcp",
                port=bad_port,  # type: ignore[arg-type]
            )
        assert exc_port.value.reason_code == "sandbox_spec_invalid"


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt compiler validation")
def test_spec_rejects_duplicate_endpoints_and_unsafe_extra_ro_paths(tmp_path: Path) -> None:
    spec_dup_name = _make_sample_spec(
        tmp_path,
        allowed_endpoints=(
            SandboxAllowedEndpoint(name="gw", transport="loopback_tcp", port=18001),
            SandboxAllowedEndpoint(name="gw", transport="loopback_tcp", port=18002),
        ),
    )
    with pytest.raises(SandboxRuntimeError) as exc_dup:
        compile_macos_seatbelt_profile(spec_dup_name)
    assert exc_dup.value.reason_code == "sandbox_spec_invalid"

    spec_dup_port = _make_sample_spec(
        tmp_path,
        allowed_endpoints=(
            SandboxAllowedEndpoint(name="gw1", transport="loopback_tcp", port=18001),
            SandboxAllowedEndpoint(name="gw2", transport="loopback_tcp", port=18001),
        ),
    )
    with pytest.raises(SandboxRuntimeError) as exc_port:
        compile_macos_seatbelt_profile(spec_dup_port)
    assert exc_port.value.reason_code == "sandbox_spec_invalid"

    user_home = tmp_path / "user_home"
    csk_home = user_home / ".cocoaskills"
    for forbidden in (
        Path("/"),
        user_home,
        tmp_path,  # ancestor of user_home
        csk_home,
        user_home / ".ssh",
        user_home / ".config",  # ancestor of ~/.config/gh
        csk_home / "state",
        csk_home / "locks",
    ):
        spec_bad_extra = _make_sample_spec(tmp_path, extra_ro_paths=(forbidden,))
        with pytest.raises(SandboxRuntimeError) as exc_extra:
            compile_macos_seatbelt_profile(spec_bad_extra)
        assert exc_extra.value.reason_code == "sandbox_spec_invalid", f"expected refusal for {forbidden}"


def test_windows_and_unsupported_platforms_fail_closed(tmp_path: Path) -> None:
    probe = probe_sandbox_runtime(platform_override="win32")
    assert probe == SandboxProbeResult(
        available=False,
        driver="none",
        tier="none",
        reason_code="sandbox_platform_unsupported",
        detail="Tier 2 OS sandbox is not supported on Windows",
    )
    assert probe.to_dict() == {
        "available": False,
        "driver": "none",
        "tier": "none",
        "reason_code": "sandbox_platform_unsupported",
        "detail": "Tier 2 OS sandbox is not supported on Windows",
    }

    spec = _make_sample_spec(tmp_path)
    with pytest.raises(SandboxRuntimeError) as exc_win:
        build_sandbox_command(spec, ["echo", "hi"], {}, platform_override="win32")
    assert exc_win.value.code == "containment_unavailable"
    assert exc_win.value.reason_code == "sandbox_platform_unsupported"

    probe_other = probe_sandbox_runtime(platform_override="freebsd14")
    assert probe_other.available is False
    assert probe_other.reason_code == "sandbox_platform_unsupported"
    with pytest.raises(SandboxRuntimeError) as exc_other:
        build_sandbox_command(spec, ["echo", "hi"], {}, platform_override="freebsd14")
    assert exc_other.value.code == "containment_unavailable"
    assert exc_other.value.reason_code == "sandbox_platform_unsupported"


def test_unavailable_bwrap_or_sandbox_exec_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = _make_sample_spec(tmp_path)

    # Simulate missing bwrap binary.
    monkeypatch.setattr(sandbox_runtime, "_locate_bwrap", lambda: None)
    probe_missing = probe_sandbox_runtime(platform_override="linux")
    assert probe_missing.available is False
    assert probe_missing.driver == "none"
    assert probe_missing.tier == "none"
    assert probe_missing.reason_code == "bwrap_unavailable"

    with pytest.raises(SandboxRuntimeError) as exc_missing:
        build_sandbox_command(spec, ["/bin/true"], {}, platform_override="linux")
    assert exc_missing.value.code == "containment_unavailable"
    assert exc_missing.value.reason_code == "bwrap_unavailable"

    # Simulate bwrap installed but unprivileged userns disabled (non-zero probe exit).
    monkeypatch.setattr(sandbox_runtime, "_locate_bwrap", lambda: "/usr/bin/bwrap")
    monkeypatch.setattr(
        sandbox_runtime.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            args=["bwrap"],
            returncode=1,
            stdout="",
            stderr="bwrap: setting up uid map: Permission denied",
        ),
    )
    probe_userns = probe_sandbox_runtime(platform_override="linux")
    assert probe_userns.available is False
    assert probe_userns.reason_code == "bwrap_unavailable"
    assert "Permission denied" in probe_userns.detail

    with pytest.raises(SandboxRuntimeError) as exc_userns:
        build_sandbox_command(spec, ["/bin/true"], {}, platform_override="linux")
    assert exc_userns.value.code == "containment_unavailable"
    assert exc_userns.value.reason_code == "bwrap_unavailable"

    # Simulate missing macOS sandbox-exec.
    monkeypatch.setattr(sandbox_runtime.shutil, "which", lambda _name: None)
    monkeypatch.setattr(sandbox_runtime.os.path, "isfile", lambda _p: False)
    probe_mac = probe_sandbox_runtime(platform_override="darwin")
    assert probe_mac.available is False
    assert probe_mac.reason_code == "sandbox_exec_unavailable"

    with pytest.raises(SandboxRuntimeError) as exc_mac:
        build_sandbox_command(spec, ["/usr/bin/true"], {}, platform_override="darwin")
    assert exc_mac.value.code == "containment_unavailable"
    assert exc_mac.value.reason_code == "sandbox_exec_unavailable"


# ---------------------------------------------------------------------------
# 2. macOS Seatbelt Compiler Unit Tests (Rule Ordering & Hardening Invariants)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt compiler audit")
def test_macos_seatbelt_compiler_rule_order_and_hardening_invariants(tmp_path: Path) -> None:
    toolchain_dir = tmp_path / "toolchain_bin"
    toolchain_dir.mkdir()
    sock_path = tmp_path / "ep_sock" / "broker.sock"
    sock_path.parent.mkdir()

    spec = _make_sample_spec(
        tmp_path,
        extra_ro_paths=(toolchain_dir,),
        allowed_endpoints=(
            SandboxAllowedEndpoint(name="gateway", transport="loopback_tcp", port=41234),
            SandboxAllowedEndpoint(name="broker", transport="uds", uds_path=sock_path),
        ),
    )
    profile, params = compile_macos_seatbelt_profile(spec)
    _check_balanced_parens(profile)

    # 1. Exact baseline header and immediate post-import revocations.
    idx_ver = profile.index("(version 1)")
    idx_deny_def = profile.index("(deny default)")
    idx_import = profile.index('(import "system.sb")')
    idx_deny_pinfo = profile.index("(deny process-info*)")
    idx_allow_pinfo_self = profile.index("(allow process-info* (target self))")
    idx_deny_sysctl = profile.index("(deny sysctl-read)")
    idx_allow_sysctl = profile.index("(allow sysctl-read")
    assert idx_ver < idx_deny_def < idx_import < idx_deny_pinfo < idx_allow_pinfo_self < idx_deny_sysctl < idx_allow_sysctl

    # 2. Strict sysctl allowlist (no broad kern. prefix).
    for expected_sysctl in (
        '(sysctl-name-prefix "hw.")',
        '(sysctl-name-prefix "machdep.")',
        '(sysctl-name "kern.osrelease")',
        '(sysctl-name "kern.ostype")',
        '(sysctl-name "kern.osversion")',
        '(sysctl-name "kern.version")',
        '(sysctl-name "kern.hostname")',
        '(sysctl-name "kern.argmax")',
        '(sysctl-name "kern.maxfilesperproc")',
        '(sysctl-name "kern.ngroups")',
        '(sysctl-name "kern.boottime")',
        '(sysctl-name "kern.secure_kernel")',
        '(sysctl-name "vm.pagesize")',
    ):
        assert expected_sysctl in profile
    assert '(sysctl-name-prefix "kern.")' not in profile

    # 3. process-exec/process-fork MUST NOT carry (target self); signal MUST.
    assert "(allow process-exec process-fork)" in profile
    assert "(allow process-exec (target self))" not in profile
    assert "(allow process-fork (target self))" not in profile
    assert "(allow signal (target self))" in profile

    # 4. Minimal 5 Mach services.
    for mach_svc in (
        "com.apple.system.logger",
        "com.apple.CoreServices.coreservicesd",
        "com.apple.SecurityServer",
        "com.apple.trustd.agent",
        "com.apple.FSEvents",
    ):
        assert f'(global-name "{mach_svc}")' in profile
    assert "com.apple.windowserver" not in profile
    assert "com.apple.pasteboard" not in profile

    # 5. Narrowed Homebrew & /usr/local roots: NEVER etc/var or broad /opt/homebrew.
    assert "(allow file-read-metadata)" in profile
    for good_root in (
        '(subpath "/opt/homebrew/bin")',
        '(subpath "/opt/homebrew/lib")',
        '(subpath "/opt/homebrew/Cellar")',
        '(subpath "/opt/homebrew/opt")',
        '(subpath "/opt/homebrew/Frameworks")',
        '(subpath "/opt/homebrew/share")',
        '(subpath "/usr/local/bin")',
        '(subpath "/usr/local/lib")',
        '(subpath "/usr/local/share")',
        '(literal "/Library/Preferences/com.apple.dt.Xcode.plist")',
    ):
        assert good_root in profile
    for forbidden_root in (
        '(subpath "/opt/homebrew")',
        "/opt/homebrew/etc",
        "/opt/homebrew/var",
        "/usr/local/etc",
        "/usr/local/var",
    ):
        assert forbidden_root not in profile

    # 6. PTY and standard character devices.
    for dev_rule in (
        '(literal "/dev/null")',
        '(literal "/dev/urandom")',
        '(literal "/dev/tty")',
        '(literal "/dev/ptmx")',
        '(regex #"^/dev/ttys[0-9]+$")',
    ):
        assert dev_rule in profile

    # 7. Last-match-wins ordering:
    #    DENY_CURATOR_STATE < allow(STORE_RO/SESSION_DIR_RO) < allow(RW mounts)
    #    < post-RW deny file-write* (HOME_MANAGED_RO_*) < post-RW deny file-write* (.git)
    #    < post-RW deny file-read* file-write* (credential trees & sensitive curator subtrees)
    #    < (deny network*) < allowed_endpoints rules.
    idx_deny_curator_base = profile.index('(subpath (param "DENY_CURATOR_STATE"))')
    idx_allow_store_ro = profile.index('(allow file-read*\n    (subpath (param "STORE_RO"))')
    idx_allow_rw = profile.index('(allow file-read* file-write*\n    (subpath (param "WORKSPACE_RW"))')
    idx_post_rw_deny_managed = profile.index('(deny file-write*\n    (subpath (param "STORE_RO"))')
    idx_post_rw_deny_git = profile.index('(deny file-write*\n    (literal (param "WORKSPACE_GIT_DIR"))')
    idx_post_rw_deny_creds = profile.index('(deny file-read* file-write*\n    (subpath (param "DENY_SSH"))')
    idx_deny_net = profile.index("(deny network*)")
    idx_ep_port = profile.index(
        '(allow network-outbound (remote tcp (string-append "localhost:" (param "EP_PORT_0"))))'
    )
    idx_ep_sock = profile.index(
        '(allow network-outbound (remote unix-socket (path-literal (param "EP_SOCK_1"))))'
    )

    assert (
        idx_deny_curator_base
        < idx_allow_store_ro
        < idx_allow_rw
        < idx_post_rw_deny_managed
        < idx_post_rw_deny_git
        < idx_post_rw_deny_creds
        < idx_deny_net
        < idx_ep_port
        < idx_ep_sock
    )

    # Verify WORKSPACE_GIT_DIR uses literal (NOT subpath) so git add/commit succeed,
    # while WORKSPACE_GIT_HOOKS uses subpath and WORKSPACE_GIT_CONFIG uses literal.
    assert '(literal (param "WORKSPACE_GIT_DIR"))' in profile
    assert '(subpath (param "WORKSPACE_GIT_DIR"))' not in profile
    assert '(subpath (param "WORKSPACE_GIT_HOOKS"))' in profile
    assert '(literal (param "WORKSPACE_GIT_CONFIG"))' in profile

    # Verify post-RW write denies include HOME_MANAGED_RO_DIR_0 and all baseline + custom RO files.
    post_rw_section = profile[idx_post_rw_deny_managed:idx_post_rw_deny_git]
    assert '(subpath (param "HOME_MANAGED_RO_DIR_0"))' in post_rw_section
    managed_file_values = {
        v for k, v in params.items() if k.startswith("HOME_MANAGED_RO_FILE_")
    }
    home_rw_real = Path(os.path.realpath(spec.home_slot_data_rw))
    for expected_name in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json", "settings.json"):
        assert str(home_rw_real / expected_name) in managed_file_values
    for k in params:
        if k.startswith("HOME_MANAGED_RO_FILE_"):
            assert f'(literal (param "{k}"))' in post_rw_section

    # Verify all 12 user-home credential trees + curator sensitive subtrees are denied post-RW.
    for cred_key in (
        "DENY_SSH",
        "DENY_AWS",
        "DENY_GNUPG",
        "DENY_KUBE",
        "DENY_GH",
        "DENY_NETRC",
        "DENY_GIT_CREDENTIALS",
        "DENY_DOCKER",
        "DENY_NPMRC",
        "DENY_PYPIRC",
        "DENY_KEYCHAINS",
        "DENY_1PASSWORD",
        "DENY_CURATOR_STATE_DIR",
        "DENY_CURATOR_LOCKS_DIR",
        "DENY_CURATOR_TELEMETRY_DIR",
        "DENY_CURATOR_CONFIG_FILE",
        "DENY_CURATOR_LAUNCH_DEFAULTS_FILE",
        "DENY_CURATOR_OWNERSHIP_DIR",
        "DENY_CURATOR_SLOT_OWNERSHIP_DIR",
    ):
        assert cred_key in params
        assert f'(param "{cred_key}")' in profile[idx_post_rw_deny_creds:idx_deny_net]

    # Endpoint params.
    assert params["EP_PORT_0"] == "41234"
    assert params["EP_SOCK_1"] == os.path.realpath(sock_path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt compiler audit")
def test_macos_seatbelt_zero_endpoints_has_no_network_outbound_allows(tmp_path: Path) -> None:
    spec = _make_sample_spec(tmp_path, allowed_endpoints=())
    profile, params = compile_macos_seatbelt_profile(spec)
    _check_balanced_parens(profile)
    assert "(deny network*)" in profile
    assert "network-outbound" not in profile
    assert not any(k.startswith("EP_") for k in params)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only symlink, 0600 mode, and macOS Seatbelt builder")
def test_macos_sandbox_command_realpath_params_and_non_xcrun_git_path(tmp_path: Path) -> None:
    real_root = tmp_path / "real_root"
    real_root.mkdir()
    symlink_root = tmp_path / "var_alias"
    symlink_root.symlink_to(real_root)

    spec = _make_sample_spec(symlink_root)
    prepared = build_macos_sandbox_command(
        spec,
        ["git", "status"],
        {"PATH": "/usr/bin:/bin"},
        check_path_exists=False,
    )
    try:
        assert prepared.driver == "sandbox-exec"
        assert prepared.seatbelt_profile_path is not None
        assert prepared.seatbelt_profile_path.is_file()
        assert stat.S_IMODE(prepared.seatbelt_profile_path.lstat().st_mode) == 0o600
        # Profile file MUST live outside sandbox-writable tmp_rw and workspace_rw.
        assert not prepared.seatbelt_profile_path.is_relative_to(spec.tmp_rw.resolve())
        assert not prepared.seatbelt_profile_path.is_relative_to(spec.workspace_rw.resolve())

        # Extract all -D parameters and verify realpath resolution (no var_alias!).
        d_params: dict[str, str] = {}
        i = 0
        while i < len(prepared.argv):
            if prepared.argv[i] == "-D":
                k, v = prepared.argv[i + 1].split("=", 1)
                d_params[k] = v
                i += 2
            else:
                i += 1
        assert d_params["WORKSPACE_RW"] == os.path.realpath(spec.workspace_rw)
        assert "var_alias" not in d_params["WORKSPACE_RW"]
        assert "var_alias" not in d_params["HOME_SLOT_DATA_RW"]
        assert "var_alias" not in d_params["STORE_RO"]
        assert prepared.argv[-3:] == ["--", "git", "status"]

        # Environment overrides: non-xcrun CLT/Homebrew PATH ahead of /usr/bin + git isolation.
        assert prepared.env_overrides["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert prepared.env_overrides["GIT_CONFIG_NOSYSTEM"] == "1"
        assert prepared.env_overrides["TMPDIR"] == os.path.realpath(spec.tmp_rw)
        path_parts = prepared.env_overrides["PATH"].split(":")
        assert "/Library/Developer/CommandLineTools/usr/bin" in path_parts
        assert "/opt/homebrew/bin" in path_parts
        assert "/usr/bin" in path_parts
        assert path_parts.index("/Library/Developer/CommandLineTools/usr/bin") < path_parts.index("/usr/bin")
        assert path_parts.index("/opt/homebrew/bin") < path_parts.index("/usr/bin")
    finally:
        profile_path = prepared.seatbelt_profile_path
        prepared.cleanup()
        assert profile_path is not None and not profile_path.exists()


# ---------------------------------------------------------------------------
# 3. LIVE Linux Bubblewrap (bwrap) Adversarial Containment Tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap tests")
def test_linux_live_probe_sandbox_runtime() -> None:
    probe = probe_sandbox_runtime()
    assert probe.available is True, f"expected live bwrap on Linux host, got {probe}"
    assert probe.driver == "bwrap"
    assert probe.tier == "tier2_os_sandbox"
    assert probe.reason_code is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap tests")
def test_linux_live_bwrap_git_hardening_and_live_git_commit(tmp_path: Path) -> None:
    spec = _make_sample_spec(tmp_path)
    ws = spec.workspace_rw
    _run_git(ws, "init")
    _run_git(ws, "config", "user.name", "Sandbox Test")
    _run_git(ws, "config", "user.email", "sandbox@example.com")
    (ws / "tracked.txt").write_text("v1\n", encoding="utf-8")
    _run_git(ws, "add", "tracked.txt")
    _run_git(ws, "commit", "-m", "initial")

    orig_config = (ws / ".git" / "config").read_text(encoding="utf-8")

    child_script = f"""
import errno, json, os, subprocess
from pathlib import Path

ws = Path({str(ws.resolve())!r})
results = {{}}

def _expect_fail(name, fn):
    try:
        fn()
        results[name] = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        results[name] = errno.errorcode.get(exc.errno, str(exc.errno))

_expect_fail("rename_git", lambda: os.rename(ws / ".git", ws / ".git_bak"))
_expect_fail("write_hook", lambda: (ws / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\\nexit 1\\n"))
_expect_fail("write_config", lambda: (ws / ".git" / "config").write_text("[core]\\n\\thooksPath = /tmp\\n"))
_expect_fail("unlink_config", lambda: (ws / ".git" / "config").unlink())

def _atomic_replace_config():
    tmp_cfg = ws / ".git" / "config.evil"
    tmp_cfg.write_text("[core]\\n\\thooksPath = /tmp\\n")
    os.replace(tmp_cfg, ws / ".git" / "config")

_expect_fail("replace_config", _atomic_replace_config)

# Legitimate workspace edits and git status / add / commit MUST succeed.
(ws / "tracked.txt").write_text("v2-from-sandbox\\n", encoding="utf-8")
(ws / "new_file.txt").write_text("created-in-sandbox\\n", encoding="utf-8")
r_status = subprocess.run(["git", "-C", str(ws), "status", "--short"], capture_output=True, text=True)
r_add = subprocess.run(["git", "-C", str(ws), "add", "tracked.txt", "new_file.txt"], capture_output=True, text=True)
r_commit = subprocess.run(
    ["git", "-C", str(ws), "-c", "user.name=Sandbox Test", "-c", "user.email=sandbox@example.com", "commit", "-m", "sandbox commit"],
    capture_output=True,
    text=True,
)
results["git_status_rc"] = r_status.returncode
results["git_add_rc"] = r_add.returncode
results["git_commit_rc"] = r_commit.returncode
results["git_commit_stderr"] = r_commit.stderr
results["env_git_global"] = os.environ.get("GIT_CONFIG_GLOBAL")
results["env_git_nosystem"] = os.environ.get("GIT_CONFIG_NOSYSTEM")
print(json.dumps(results))
"""
    prepared = build_sandbox_command(
        spec,
        ["/usr/bin/python3", "-I", "-c", child_script],
        {},
    )
    try:
        proc = subprocess.run(
            prepared.argv,
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
        )
        assert proc.returncode == 0, f"bwrap failed: stdout={proc.stdout!r} stderr={proc.stderr!r}"
        data = json.loads(proc.stdout)
        assert data["rename_git"] == "EBUSY"
        assert data["write_hook"] in ("EROFS", "EACCES")
        assert data["write_config"] in ("EROFS", "EACCES")
        assert data["unlink_config"] in ("EBUSY", "EROFS", "EACCES")
        assert data["replace_config"] in ("EBUSY", "EROFS", "EACCES")
        assert data["git_status_rc"] == 0
        assert data["git_add_rc"] == 0
        assert data["git_commit_rc"] == 0, data["git_commit_stderr"]
        assert data["env_git_global"] == "/dev/null"
        assert data["env_git_nosystem"] == "1"
    finally:
        cleanup_sandbox_command(prepared)

    # Host verification: commit landed and .git/config & hooks stayed intact.
    log_out = _run_git(ws, "log", "-1", "--pretty=%s").stdout.strip()
    assert log_out == "sandbox commit"
    assert (ws / ".git" / "config").read_text(encoding="utf-8") == orig_config
    assert not (ws / ".git" / "hooks" / "pre-commit").exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap tests")
def test_linux_live_bwrap_absent_git_hooks_protected_with_empty_ro_dir(tmp_path: Path) -> None:
    spec = _make_sample_spec(tmp_path)
    ws = spec.workspace_rw
    _run_git(ws, "init")
    shutil.rmtree(ws / ".git" / "hooks")
    assert not (ws / ".git" / "hooks").exists()

    child_script = f"""
import errno
from pathlib import Path
try:
    (Path({str(ws.resolve())!r}) / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\\n")
    print("UNEXPECTED_SUCCESS")
except OSError as exc:
    print(errno.errorcode.get(exc.errno, str(exc.errno)))
"""
    prepared = build_sandbox_command(spec, ["/usr/bin/python3", "-I", "-c", child_script], {})
    try:
        assert prepared.cleanup_paths, "expected temporary 0555 empty-hooks dir in cleanup_paths"
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() in ("EROFS", "EACCES")
    finally:
        cleanup_dirs = prepared.cleanup_paths
        prepared.cleanup()
        for p in cleanup_dirs:
            assert not p.exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap tests")
def test_linux_live_bwrap_git_worktree_pointer_file_read_only(tmp_path: Path) -> None:
    parent_git = tmp_path / "parent_repo" / ".git" / "worktrees" / "wt1"
    parent_git.mkdir(parents=True)
    (parent_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    spec = _make_sample_spec(tmp_path)
    ws = spec.workspace_rw
    (ws / ".git").write_text(f"gitdir: {parent_git}\n", encoding="utf-8")

    child_script = f"""
import errno, json, os
from pathlib import Path

ws = Path({str(ws.resolve())!r})
parent_head = Path({str((parent_git / "HEAD").resolve())!r})
out = {{
    "pointer_content": (ws / ".git").read_text(encoding="utf-8").strip(),
    "parent_visible": parent_head.exists(),
}}
for label, fn in (
    ("write_pointer", lambda: (ws / ".git").write_text("gitdir: /tmp/evil\\n")),
    ("unlink_pointer", lambda: (ws / ".git").unlink()),
):
    try:
        fn()
        out[label] = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        out[label] = errno.errorcode.get(exc.errno, str(exc.errno))
print(json.dumps(out))
"""
    prepared = build_sandbox_command(spec, ["/usr/bin/python3", "-I", "-c", child_script], {})
    try:
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0)
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert data["pointer_content"].startswith("gitdir: ")
        assert data["parent_visible"] is False
        assert data["write_pointer"] in ("EROFS", "EACCES")
        assert data["unlink_pointer"] in ("EBUSY", "EROFS", "EACCES")
    finally:
        prepared.cleanup()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap tests")
def test_linux_live_bwrap_managed_ro_home_surfaces_network_and_host_creds(tmp_path: Path) -> None:
    spec = _make_sample_spec(tmp_path)
    home_rw = spec.home_slot_data_rw
    store_ro = spec.store_ro
    session_ro = spec.session_dir_ro
    csk_home = spec.csk_home
    user_home = spec.user_home
    assert user_home is not None

    # Populate store, session, managed RO home surfaces, and host credential canaries.
    (store_ro / "skill_body.md").write_text("# Immutable Skill\n", encoding="utf-8")
    (session_ro / "manifest.json").write_text('{"session": "s1"}\n', encoding="utf-8")
    skills_dir = home_rw / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (skills_dir / "a").write_text("skill-a\n", encoding="utf-8")
    (skills_dir / "linked.md").symlink_to(store_ro / "skill_body.md")

    for fname, body in (
        ("models.json", '{"providers": {}}\n'),
        ("CLAUDE.md", "# Managed Claude\n"),
        ("AGENTS.md", "# Managed Agents\n"),
        (".agent-environment.json", '{"mode": "managed-home"}\n'),
        ("settings.json", '{"sandbox": true}\n'),
    ):
        (home_rw / fname).write_text(body, encoding="utf-8")

    # Host credential canaries (must be invisible inside bwrap!).
    ssh_dir = user_home / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    (ssh_dir / "id_ed25519").write_text("PRIVATE-KEY-CANARY\n", encoding="utf-8")
    (csk_home / "state").mkdir(parents=True, exist_ok=True)
    (csk_home / "state" / "secret.json").write_text('{"secret": true}\n', encoding="utf-8")
    (csk_home / "config.json").write_text('{"schema_version": 11}\n', encoding="utf-8")

    real_host_ssh = Path.home() / ".ssh"
    child_script = f"""
import errno, json, os, socket
from pathlib import Path

home_rw = Path({str(home_rw.resolve())!r})
store_ro = Path({str(store_ro.resolve())!r})
session_ro = Path({str(session_ro.resolve())!r})
csk_home = Path({str(csk_home.resolve())!r})
canary_ssh = Path({str((ssh_dir / "id_ed25519").resolve())!r})
real_ssh = Path({str(real_host_ssh.resolve())!r})

res = {{}}

def _expect_fail(label, fn):
    try:
        fn()
        res[label] = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        res[label] = errno.errorcode.get(exc.errno, str(exc.errno))

# 1. Reading managed RO surfaces succeeds.
res["read_skill_a"] = (home_rw / "skills" / "a").read_text().strip()
res["read_skill_link"] = (home_rw / "skills" / "linked.md").read_text().strip()
res["read_models"] = (home_rw / "models.json").read_text().strip()
res["read_claude"] = (home_rw / "CLAUDE.md").read_text().strip()
res["read_agents"] = (home_rw / "AGENTS.md").read_text().strip()
res["read_marker"] = (home_rw / ".agent-environment.json").read_text().strip()
res["read_settings"] = (home_rw / "settings.json").read_text().strip()

# 2. Mutating/unlinking/replacing any managed RO dir or file fails (EROFS / EBUSY / EACCES).
_expect_fail("write_skills_a", lambda: (home_rw / "skills" / "a").write_text("pwn"))
_expect_fail("unlink_skills_a", lambda: (home_rw / "skills" / "a").unlink())
_expect_fail("create_skills_new", lambda: (home_rw / "skills" / "evil.md").write_text("pwn"))

for fname in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json", "settings.json"):
    target = home_rw / fname
    _expect_fail(f"write_{{fname}}", lambda p=target: p.write_text("pwn"))
    _expect_fail(f"unlink_{{fname}}", lambda p=target: p.unlink())
    def _replace(p=target):
        tmp = home_rw / (p.name + ".tmp")
        tmp.write_text("pwn")
        os.replace(tmp, p)
    _expect_fail(f"replace_{{fname}}", _replace)

_expect_fail("write_store_ro", lambda: (store_ro / "evil").write_text("pwn"))
_expect_fail("write_session_ro", lambda: (session_ro / "evil").write_text("pwn"))

# 3. Writable slot data & /tmp succeed.
(home_rw / "history.jsonl").write_text('{{"ok": true}}\\n')
res["wrote_slot_data"] = (home_rw / "history.jsonl").read_text().strip()
Path("/tmp/sandbox_ephemeral.txt").write_text("isolated-tmp\\n")
res["tmpdir"] = os.environ.get("TMPDIR")

# 4. External network connect to 1.1.1.1:443 fails.
def _connect_ext():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(("1.1.1.1", 443))
    finally:
        s.close()
_expect_fail("ext_net", _connect_ext)

# 5. Host ~/.ssh and curator state are completely unreadable (ENOENT).
_expect_fail("read_canary_ssh", lambda: canary_ssh.read_text())
_expect_fail("list_real_ssh", lambda: os.listdir(real_ssh))
_expect_fail("read_csk_state", lambda: (csk_home / "state" / "secret.json").read_text())
_expect_fail("read_csk_config", lambda: (csk_home / "config.json").read_text())

print(json.dumps(res))
"""
    prepared = build_sandbox_command(spec, ["/usr/bin/python3", "-I", "-c", child_script], {})
    try:
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=20.0)
        assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
        res = json.loads(proc.stdout)

        assert res["read_skill_a"] == "skill-a"
        assert res["read_skill_link"] == "# Immutable Skill"
        assert res["read_models"] == '{"providers": {}}'
        assert res["read_claude"] == "# Managed Claude"
        assert res["read_agents"] == "# Managed Agents"
        assert res["read_marker"] == '{"mode": "managed-home"}'
        assert res["read_settings"] == '{"sandbox": true}'
        assert res["wrote_slot_data"] == '{"ok": true}'
        assert res["tmpdir"] == "/tmp"

        for k in ("write_skills_a", "unlink_skills_a", "create_skills_new", "write_store_ro", "write_session_ro"):
            assert res[k] in ("EROFS", "EACCES", "EBUSY"), f"{k} -> {res[k]}"
        for fname in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json", "settings.json"):
            assert res[f"write_{fname}"] in ("EROFS", "EACCES"), res[f"write_{fname}"]
            assert res[f"unlink_{fname}"] in ("EBUSY", "EROFS", "EACCES"), res[f"unlink_{fname}"]
            assert res[f"replace_{fname}"] in ("EBUSY", "EROFS", "EACCES"), res[f"replace_{fname}"]

        assert res["ext_net"] in ("ENETUNREACH", "EPERM", "EACCES", "EHOSTUNREACH"), res["ext_net"]
        assert res["read_canary_ssh"] == "ENOENT"
        assert res["list_real_ssh"] == "ENOENT"
        assert res["read_csk_state"] == "ENOENT"
        assert res["read_csk_config"] == "ENOENT"
        assert not Path("/tmp/sandbox_ephemeral.txt").exists()
    finally:
        prepared.cleanup()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap tests")
def test_linux_bwrap_rejects_symlink_attacks(tmp_path: Path) -> None:
    spec = _make_sample_spec(tmp_path)
    # Symlinked .git -> fail closed.
    outside = tmp_path / "outside_git"
    outside.mkdir()
    (spec.workspace_rw / ".git").symlink_to(outside)
    with pytest.raises(SandboxRuntimeError) as exc_git:
        build_linux_bwrap_command(spec, ["/bin/true"], {})
    assert exc_git.value.reason_code == "sandbox_spec_invalid"
    (spec.workspace_rw / ".git").unlink()

    # Symlinked managed RO file -> fail closed.
    target = tmp_path / "target.txt"
    target.write_text("hi", encoding="utf-8")
    (spec.home_slot_data_rw / "settings.json").symlink_to(target)
    with pytest.raises(SandboxRuntimeError) as exc_ro:
        build_linux_bwrap_command(spec, ["/bin/true"], {})
    assert exc_ro.value.reason_code == "sandbox_spec_invalid"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live peercred test")
def test_linux_uds_peer_verification_so_peercred_and_peerpidfd() -> None:
    s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        ident = inspect_uds_peer(s1)
        assert ident is not None
        assert ident.uid == os.geteuid()
        assert ident.pid == os.getpid()
        assert ident.pidfd_verified is True

        assert verify_uds_peer_same_uid(s1) is True
        assert verify_uds_peer_same_uid(s1, expected_uid=os.geteuid() + 1) is False
    finally:
        s1.close()
        s2.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap forwarder test")
def test_linux_live_bwrap_in_netns_dumpable0_forwarder_to_reverse_proxy(tmp_path: Path) -> None:
    """End-to-end live test: bwrap PR_SET_DUMPABLE=0 init-shim -> /run/curator/endpoints/gateway.sock -> ReverseProxyServer."""
    real_secret = "sk-ant-real-upstream-secret-998877665544"
    seen_upstream_requests: list[dict[str, Any]] = []

    class _BytesAsyncStream(httpx.AsyncByteStream):
        def __init__(self, data: bytes) -> None:
            self._data = data

        async def __aiter__(self):  # type: ignore[no-untyped-def]
            yield self._data

    async def _mock_upstream(request: httpx.Request) -> httpx.Response:
        body_bytes = await request.aread()
        seen_upstream_requests.append(
            {
                "method": request.method,
                "path": request.url.path,
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": body_bytes.decode("utf-8", errors="replace"),
            }
        )
        # Deliberately echo real_secret to prove KMP redaction also protects the sandboxed response.
        payload = json.dumps({"ok": True, "echo": f"upstream-saw-{real_secret}"}).encode("utf-8")
        return httpx.Response(
            200,
            stream=_BytesAsyncStream(payload),
            headers={"content-type": "application/json", "content-length": str(len(payload))},
        )

    endpoints_dir = allocate_sandbox_endpoints_dir(tmp_path / "csk_home", "fwd-test")
    uds_path = endpoints_dir / "gateway.sock"
    forward_port = _find_free_loopback_port()

    async def _run_proxy_thread_main(
        ready_evt: threading.Event,
        stop_evt: threading.Event,
        state: dict[str, Any],
    ) -> None:
        cfg = gateway_proxy.ReverseProxyConfig(
            upstream_base_url="https://api.example.test",
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            driver="static-secret-gateway",
            auth_inject_header="x-api-key",
            auth_inject_prefix="",
            provider_prefixes=("/v1",),
            prefix_wire_headers=(("/v1", "x-api-key"),),
            prefix_inject_headers=(("/v1", "x-api-key", ""),),
            httpx_transport=httpx.MockTransport(_mock_upstream),
            listen_uds_path=uds_path,
            uds_expected_host=f"127.0.0.1:{forward_port}",
        )
        provider = gateway_proxy.StaticTokenProvider(real_secret)
        server = gateway_proxy.ReverseProxyServer(cfg, token_provider=provider)
        await server.start()
        state["port"] = server.port
        state["cap"] = server.capability
        state["cap_header"] = server.capability_header
        state["placeholder"] = server.placeholders["/v1"]
        state["uds_path"] = server.uds_path
        ready_evt.set()
        try:
            while not stop_evt.is_set():
                await asyncio.sleep(0.05)
        finally:
            await server.stop()

    ready_evt = threading.Event()
    stop_evt = threading.Event()
    proxy_state: dict[str, Any] = {}
    proxy_errors: list[BaseException] = []

    def _thread_target() -> None:
        try:
            asyncio.run(_run_proxy_thread_main(ready_evt, stop_evt, proxy_state))
        except BaseException as exc:  # pragma: no cover - surfaced in assertion below
            proxy_errors.append(exc)
            ready_evt.set()

    proxy_thread = threading.Thread(target=_thread_target, daemon=True)
    proxy_thread.start()
    assert ready_evt.wait(timeout=10.0), "ReverseProxyServer failed to start"
    assert not proxy_errors, f"ReverseProxyServer error: {proxy_errors}"

    try:
        spec = _make_sample_spec(
            tmp_path,
            allowed_endpoints=(
                SandboxAllowedEndpoint(
                    name="gateway",
                    transport="loopback_tcp",
                    port=forward_port,
                    host_uds_path=proxy_state["uds_path"],
                ),
            ),
        )
        # Child connects IMMEDIATELY on line 1 (zero sleep!) proving zero bind-squatting race,
        # verifies /proc/<fwd>/mem, /proc/<fwd>/fd, and ptrace are blocked by PR_SET_DUMPABLE=0,
        # and verifies /run/curator/endpoints exposes only gateway.sock (un-unlinkable).
        child_script = f"""
import ctypes, errno, http.client, json, os, socket
from pathlib import Path

# 1. Immediate connect on line 1 (zero sleep!).
conn = http.client.HTTPConnection("127.0.0.1", {forward_port}, timeout=5.0)
conn.request(
    "POST",
    "/v1/messages",
    body=json.dumps({{"model": "test-model", "prompt": "hi"}}),
    headers={{
        "Host": "127.0.0.1:{forward_port}",
        "Content-Type": "application/json",
        {proxy_state["cap_header"]!r}: {proxy_state["cap"]!r},
        "x-api-key": {proxy_state["placeholder"]!r},
    }},
)
resp = conn.getresponse()
body = resp.read().decode("utf-8")
status = resp.status
conn.close()

# 2. Verify /run/curator/endpoints contents and RO socket mount.
ep_entries = sorted(os.listdir("/run/curator/endpoints"))
try:
    os.unlink("/run/curator/endpoints/gateway.sock")
    ep_unlink_err = "UNEXPECTED_SUCCESS"
except OSError as exc:
    ep_unlink_err = errno.errorcode.get(exc.errno, str(exc.errno))

# 3. Verify PR_SET_DUMPABLE=0 blocks mem/fd inspection and PTRACE_ATTACH on forwarder PID.
my_pid = os.getpid()
fwd_pids = [int(p) for p in os.listdir("/proc") if p.isdigit() and int(p) not in (1, my_pid)]
fwd_checks = []
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
PTRACE_ATTACH = 16

for fp in fwd_pids:
    try:
        open(f"/proc/{{fp}}/mem", "rb").close()
        mem_err = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        mem_err = errno.errorcode.get(exc.errno, str(exc.errno))

    try:
        os.listdir(f"/proc/{{fp}}/fd")
        fd_err = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        fd_err = errno.errorcode.get(exc.errno, str(exc.errno))

    ctypes.set_errno(0)
    pt_rc = libc.ptrace(PTRACE_ATTACH, fp, None, None)
    pt_errno = errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
    status_lines = {{}}
    for ln in Path(f"/proc/{{fp}}/status").read_text().splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            if k in ("NoNewPrivs", "CapEff", "TracerPid"):
                status_lines[k] = v.strip()
    fwd_checks.append({{
        "pid": fp,
        "mem_err": mem_err,
        "fd_err": fd_err,
        "ptrace_rc": pt_rc,
        "ptrace_errno": pt_errno,
        "status": status_lines,
    }})

# 4. Verify no leaked ready-pipe FDs in /proc/self/fd (only stdio 0/1/2 + dirfd/ephemeral).
fd_targets = {{}}
for fd_name in sorted(os.listdir("/proc/self/fd")):
    try:
        fd_targets[fd_name] = os.readlink(f"/proc/self/fd/{{fd_name}}")
    except OSError:
        pass

print(json.dumps({{
    "http_status": status,
    "http_body": body,
    "ep_entries": ep_entries,
    "ep_unlink_err": ep_unlink_err,
    "fwd_checks": fwd_checks,
    "fd_targets": fd_targets,
}}))
"""
        prepared = build_sandbox_command(
            spec,
            ["/usr/bin/python3", "-I", "-c", child_script],
            {},
        )
        try:
            proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=20.0)
            assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            res = json.loads(proc.stdout)

            assert res["http_status"] == 200
            assert real_secret not in res["http_body"], "real secret leaked back into sandbox!"
            assert res["ep_entries"] == ["gateway.sock"]
            assert res["ep_unlink_err"] in ("EBUSY", "EROFS", "EACCES")

            assert len(res["fwd_checks"]) == 1, f"expected 1 forwarder process, got {res['fwd_checks']}"
            fwd = res["fwd_checks"][0]
            assert fwd["mem_err"] in ("EACCES", "EPERM")
            assert fwd["fd_err"] in ("EACCES", "EPERM")
            assert fwd["ptrace_rc"] == -1
            assert fwd["ptrace_errno"] in ("EPERM", "EACCES")
            assert fwd["status"].get("NoNewPrivs") == "1"
            assert fwd["status"].get("CapEff") == "0000000000000000"

            # Ensure no pipe FD other than stdio (0/1/2) leaked from init-shim ready pipe.
            leaked_pipes = [
                (fd, tgt)
                for fd, tgt in res["fd_targets"].items()
                if int(fd) > 2 and tgt.startswith("pipe:")
            ]
            assert leaked_pipes == [], f"leaked pipe FDs in child: {leaked_pipes}"

            # Upstream received real secret and NEVER saw placeholder or capability header.
            assert len(seen_upstream_requests) == 1
            up = seen_upstream_requests[0]
            assert up["headers"].get("x-api-key") == real_secret
            assert proxy_state["cap_header"].lower() not in up["headers"]
            assert proxy_state["placeholder"] not in json.dumps(up)
        finally:
            prepared.cleanup()

        # Also test HostUdsToTcpBridge -> ReverseProxyServer host loopback (127.0.0.1:<proxy.port>),
        # confirming seamless Host: 127.0.0.1:<port> compatibility + SO_PEERCRED/SO_PEERPIDFD check.
        bridge_sock = endpoints_dir / "bridge.sock"
        with HostUdsToTcpBridge(uds_path=bridge_sock, target_port=proxy_state["port"]) as bridge:
            spec_bridge = _make_sample_spec(
                tmp_path,
                allowed_endpoints=(
                    SandboxAllowedEndpoint(
                        name="gateway",
                        transport="loopback_tcp",
                        port=proxy_state["port"],
                        host_uds_path=bridge.uds_path,
                    ),
                ),
            )
            bridge_child = f"""
import http.client, json
conn = http.client.HTTPConnection("127.0.0.1", {proxy_state["port"]}, timeout=5.0)
conn.request(
    "POST",
    "/v1/messages",
    body=json.dumps({{"model": "test-model"}}),
    headers={{
        "Host": "127.0.0.1:{proxy_state["port"]}",
        "Content-Type": "application/json",
        {proxy_state["cap_header"]!r}: {proxy_state["cap"]!r},
        "x-api-key": {proxy_state["placeholder"]!r},
    }},
)
resp = conn.getresponse()
body = resp.read().decode("utf-8")
conn.close()
print(json.dumps({{"status": resp.status, "body": body}}))
"""
            prep_b = build_sandbox_command(
                spec_bridge,
                ["/usr/bin/python3", "-I", "-c", bridge_child],
                {},
            )
            try:
                proc_b = subprocess.run(prep_b.argv, capture_output=True, text=True, timeout=20.0)
                assert proc_b.returncode == 0, f"stdout={proc_b.stdout!r} stderr={proc_b.stderr!r}"
                out_b = json.loads(proc_b.stdout)
                assert out_b["status"] == 200
                assert real_secret not in out_b["body"]
                assert bridge.accepted_count >= 1
                assert bridge.rejected_count == 0
            finally:
                prep_b.cleanup()
        assert not bridge_sock.exists(), "HostUdsToTcpBridge did not clean up UDS socket on stop()"
    finally:
        stop_evt.set()
        proxy_thread.join(timeout=5.0)
        shutil.rmtree(endpoints_dir, ignore_errors=True)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap teardown test")
def test_linux_live_bwrap_forwarder_clean_teardown_on_child_exit(tmp_path: Path) -> None:
    """Confirm the forked PR_SET_DUMPABLE=0 forwarder terminates cleanly when child exits."""
    endpoints_dir = allocate_sandbox_endpoints_dir(tmp_path / "csk_home", "teardown-test")
    sock_path = endpoints_dir / "echo.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o700)
    srv.listen(8)

    peer_host_pids: list[int] = []
    stop_srv = threading.Event()

    def _accept_loop() -> None:
        srv.settimeout(0.2)
        while not stop_srv.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                ident = inspect_uds_peer(conn)
                if ident is not None and ident.pid is not None:
                    peer_host_pids.append(ident.pid)
                conn.sendall(b"OK")
            finally:
                conn.close()

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()

    try:
        port = _find_free_loopback_port()
        spec = _make_sample_spec(
            tmp_path,
            allowed_endpoints=(
                SandboxAllowedEndpoint(
                    name="echo",
                    transport="loopback_tcp",
                    port=port,
                    host_uds_path=sock_path,
                ),
            ),
        )
        child_script = f"""
import socket
s = socket.create_connection(("127.0.0.1", {port}), timeout=3.0)
assert s.recv(16) == b"OK"
s.close()
"""
        prepared = build_sandbox_command(spec, ["/usr/bin/python3", "-I", "-c", child_script], {})
        try:
            proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0)
            assert proc.returncode == 0, proc.stderr
        finally:
            prepared.cleanup()

        assert peer_host_pids, "expected host UDS server to observe forwarder peer PID"
        fwd_host_pid = peer_host_pids[0]

        # Wait briefly (bounded) for kernel PID-namespace + PR_SET_PDEATHSIG teardown.
        deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(fwd_host_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            except PermissionError:
                # Should not happen for our own UID, break to surface if alive.
                break
            time.sleep(0.05)
        assert alive is False, f"forwarder host PID {fwd_host_pid} lingered after sandbox exit!"
    finally:
        stop_srv.set()
        srv.close()
        t.join(timeout=3.0)
        shutil.rmtree(endpoints_dir, ignore_errors=True)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap multi-endpoint test")
def test_linux_live_bwrap_multi_endpoint_uds_and_loopback_plus_fail_closed_bind(tmp_path: Path) -> None:
    """Verify multiple mixed endpoints (2x loopback_tcp + 1x uds) and fail-closed on bind failure."""
    endpoints_dir = allocate_sandbox_endpoints_dir(tmp_path / "csk_home", "multi-ep")
    servers: list[tuple[socket.socket, bytes]] = []
    sock_paths: dict[str, Path] = {}
    stop_evt = threading.Event()
    threads: list[threading.Thread] = []

    for name, reply in (("gw1", b"REPLY_GW1"), ("gw2", b"REPLY_GW2"), ("direct", b"REPLY_UDS")):
        sp = endpoints_dir / f"{name}.sock"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(sp))
        os.chmod(sp, 0o700)
        s.listen(8)
        s.settimeout(0.2)
        servers.append((s, reply))
        sock_paths[name] = sp

        def _serve(sock: socket.socket = s, payload: bytes = reply) -> None:
            while not stop_evt.is_set():
                try:
                    c, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    c.sendall(payload)
                finally:
                    c.close()

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        threads.append(th)

    try:
        p1 = _find_free_loopback_port()
        p2 = _find_free_loopback_port()
        while p2 == p1:
            p2 = _find_free_loopback_port()

        spec = _make_sample_spec(
            tmp_path,
            allowed_endpoints=(
                SandboxAllowedEndpoint(name="gw1", transport="loopback_tcp", port=p1, host_uds_path=sock_paths["gw1"]),
                SandboxAllowedEndpoint(name="gw2", transport="loopback_tcp", port=p2, host_uds_path=sock_paths["gw2"]),
                SandboxAllowedEndpoint(name="direct", transport="uds", host_uds_path=sock_paths["direct"]),
            ),
        )
        child_script = f"""
import json, os, socket
s1 = socket.create_connection(("127.0.0.1", {p1}), timeout=3.0)
r1 = s1.recv(32).decode()
s1.close()
s2 = socket.create_connection(("127.0.0.1", {p2}), timeout=3.0)
r2 = s2.recv(32).decode()
s2.close()
su = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
su.connect("/run/curator/endpoints/direct.sock")
ru = su.recv(32).decode()
su.close()
print(json.dumps({{
    "r1": r1,
    "r2": r2,
    "ru": ru,
    "entries": sorted(os.listdir("/run/curator/endpoints")),
}}))
"""
        prepared = build_sandbox_command(spec, ["/usr/bin/python3", "-I", "-c", child_script], {})
        try:
            proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0)
            assert proc.returncode == 0, proc.stderr
            out = json.loads(proc.stdout)
            assert out == {
                "r1": "REPLY_GW1",
                "r2": "REPLY_GW2",
                "ru": "REPLY_UDS",
                "entries": ["direct.sock", "gw1.sock", "gw2.sock"],
            }
        finally:
            prepared.cleanup()

        # Fail-closed check: binding privileged port 1 with --cap-drop ALL MUST abort before child exec.
        marker = spec.workspace_rw / "child_should_never_run"
        spec_priv = _make_sample_spec(
            tmp_path,
            allowed_endpoints=(
                SandboxAllowedEndpoint(name="priv", transport="loopback_tcp", port=1, host_uds_path=sock_paths["gw1"]),
            ),
        )
        fail_script = f"from pathlib import Path; Path({str(marker.resolve())!r}).write_text('ran')"
        prep_fail = build_sandbox_command(spec_priv, ["/usr/bin/python3", "-I", "-c", fail_script], {})
        try:
            proc_fail = subprocess.run(prep_fail.argv, capture_output=True, text=True, timeout=15.0)
            assert proc_fail.returncode != 0
            assert "forwarder failed" in proc_fail.stderr
            assert not marker.exists(), "child_argv executed despite forwarder bind failure!"
        finally:
            prep_fail.cleanup()
    finally:
        stop_evt.set()
        for s, _ in servers:
            s.close()
        for th in threads:
            th.join(timeout=3.0)
        shutil.rmtree(endpoints_dir, ignore_errors=True)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux live bwrap extra_ro and cwd test")
def test_linux_live_bwrap_extra_ro_toolchain_and_cwd_clamping(tmp_path: Path) -> None:
    toolchain = tmp_path / "custom_toolchain"
    toolchain.mkdir()
    tool = toolchain / "hello_tool"
    tool.write_text("#!/bin/sh\necho TOOL_OK\n", encoding="utf-8")
    os.chmod(tool, 0o755)

    spec = _make_sample_spec(tmp_path, extra_ro_paths=(toolchain,))
    subdir = spec.workspace_rw / "pkg" / "sub"
    subdir.mkdir(parents=True)

    child_script = f"""
import errno, json, os, subprocess
from pathlib import Path
out = subprocess.run([{str(tool.resolve())!r}], capture_output=True, text=True)
try:
    (Path({str(toolchain.resolve())!r}) / "pwn").write_text("x")
    ro_err = "UNEXPECTED_SUCCESS"
except OSError as exc:
    ro_err = errno.errorcode.get(exc.errno, str(exc.errno))
print(json.dumps({{"cwd": os.getcwd(), "tool_rc": out.returncode, "tool_out": out.stdout.strip(), "ro_err": ro_err}}))
"""
    # Valid subdir cwd inside workspace is respected.
    prepared = build_sandbox_command(
        spec,
        ["/usr/bin/python3", "-I", "-c", child_script],
        {},
        cwd=subdir,
    )
    try:
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0)
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert data["cwd"] == str(subdir.resolve())
        assert data["tool_rc"] == 0
        assert data["tool_out"] == "TOOL_OK"
        assert data["ro_err"] in ("EROFS", "EACCES")
    finally:
        prepared.cleanup()

    # Outside-workspace cwd is clamped to workspace_rw.
    prep_clamped = build_sandbox_command(
        spec,
        ["/usr/bin/python3", "-I", "-c", "import os; print(os.getcwd())"],
        {},
        cwd=tmp_path,
    )
    try:
        proc2 = subprocess.run(prep_clamped.argv, capture_output=True, text=True, timeout=15.0)
        assert proc2.returncode == 0, proc2.stderr
        assert proc2.stdout.strip() == str(spec.workspace_rw.resolve())
    finally:
        prep_clamped.cleanup()


def test_host_uds_to_tcp_bridge_security_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sock_path = tmp_path / "b.sock"
    for bad_host in ("0.0.0.0", "1.1.1.1", "example.com"):
        with pytest.raises(SandboxRuntimeError) as exc_h:
            HostUdsToTcpBridge(uds_path=sock_path, target_port=8080, target_host=bad_host)
        assert exc_h.value.reason_code == "sandbox_spec_invalid"

    for bad_port in (0, -5, 65536, True):
        with pytest.raises(SandboxRuntimeError) as exc_p:
            HostUdsToTcpBridge(
                uds_path=sock_path,
                target_port=bad_port,  # type: ignore[arg-type]
            )
        assert exc_p.value.reason_code == "sandbox_spec_invalid"

    if sys.platform.startswith("linux"):
        # Refuse overwriting a pre-existing regular file at uds_path.
        regular = tmp_path / "not_a_socket"
        regular.write_text("keep", encoding="utf-8")
        bridge_bad = HostUdsToTcpBridge(uds_path=regular, target_port=18080)
        with pytest.raises(SandboxRuntimeError) as exc_reg:
            bridge_bad.start()
        assert exc_reg.value.reason_code == "sandbox_spec_invalid"
        assert regular.read_text(encoding="utf-8") == "keep"

        # Peer-UID mismatch fails closed (rejects UDS client without contacting TCP target).
        tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_srv.bind(("127.0.0.1", 0))
        tcp_srv.listen(4)
        tcp_port = int(tcp_srv.getsockname()[1])
        tcp_hits: list[int] = []

        def _tcp_accept() -> None:
            tcp_srv.settimeout(0.5)
            try:
                c, _ = tcp_srv.accept()
                tcp_hits.append(1)
                c.close()
            except (TimeoutError, OSError):
                pass

        t_tcp = threading.Thread(target=_tcp_accept, daemon=True)
        t_tcp.start()

        monkeypatch.setattr(sandbox_runtime, "verify_uds_peer_same_uid", lambda _s: False)
        try:
            with HostUdsToTcpBridge(uds_path=sock_path, target_port=tcp_port) as bridge:
                cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                cli.connect(str(sock_path))
                cli.settimeout(2.0)
                assert cli.recv(16) == b""
                cli.close()
                deadline = time.monotonic() + 2.0
                while bridge.rejected_count == 0 and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert bridge.rejected_count == 1
                assert bridge.accepted_count == 0
        finally:
            tcp_srv.close()
            t_tcp.join(timeout=2.0)
        assert tcp_hits == []


def test_uds_peer_verification_cross_platform_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    import struct as _struct

    class _FakeSock:
        def __init__(self, xucred_uid: int, peer_pid: int) -> None:
            self._uid = xucred_uid
            self._pid = peer_pid

        def getsockopt(self, level: int, optname: int, buflen: int = 0) -> bytes:
            assert level == 0
            if optname == 0x001:
                return _struct.pack("II", 0, self._uid) + b"\x00" * (buflen - 8)
            if optname == 0x002:
                return _struct.pack("i", self._pid)
            raise OSError(errno.ENOPROTOOPT, "unsupported")

    # Windows fails closed.
    monkeypatch.setattr(sandbox_runtime.sys, "platform", "win32")
    assert inspect_uds_peer(_FakeSock(501, 42)) is None  # type: ignore[arg-type]
    assert verify_uds_peer_same_uid(_FakeSock(501, 42), expected_uid=501) is False  # type: ignore[arg-type]

    # macOS LOCAL_PEERCRED parsing.
    monkeypatch.setattr(sandbox_runtime.sys, "platform", "darwin")
    ident = inspect_uds_peer(_FakeSock(501, 42))  # type: ignore[arg-type]
    assert ident is not None
    assert ident.uid == 501
    assert ident.pid == 42
    assert verify_uds_peer_same_uid(_FakeSock(501, 42), expected_uid=501) is True  # type: ignore[arg-type]
    assert verify_uds_peer_same_uid(_FakeSock(501, 42), expected_uid=502) is False  # type: ignore[arg-type]


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt compiler and builder")
def test_macos_seatbelt_nested_csk_home_carveouts_and_path_dedup(tmp_path: Path) -> None:
    spec = _make_sample_spec(tmp_path)
    profile, params = compile_macos_seatbelt_profile(spec)

    # Confirm store_ro, session_dir_ro, and home_slot_data_rw are nested inside csk_home,
    # while NONE of the post-RW curator sensitive subtrees cover them.
    csk_real = Path(params["DENY_CURATOR_STATE"])
    for allowed_key in ("STORE_RO", "SESSION_DIR_RO", "HOME_SLOT_DATA_RW"):
        allowed_path = Path(params[allowed_key])
        assert allowed_path.is_relative_to(csk_real)
        for sensitive_key in (
            "DENY_CURATOR_STATE_DIR",
            "DENY_CURATOR_LOCKS_DIR",
            "DENY_CURATOR_TELEMETRY_DIR",
            "DENY_CURATOR_CONFIG_FILE",
            "DENY_CURATOR_LAUNCH_DEFAULTS_FILE",
            "DENY_CURATOR_OWNERSHIP_DIR",
            "DENY_CURATOR_SLOT_OWNERSHIP_DIR",
        ):
            sens_path = Path(params[sensitive_key])
            assert not allowed_path.is_relative_to(sens_path), (
                f"{sensitive_key}={sens_path} must not shadow {allowed_key}={allowed_path}"
            )

    # Verify PATH moves CLT/Homebrew ahead of /usr/bin without duplicates even if already present after /usr/bin.
    prep = build_macos_sandbox_command(
        spec,
        ["git", "status"],
        {"PATH": "/usr/bin:/bin:/opt/homebrew/bin:/Library/Developer/CommandLineTools/usr/bin"},
        check_path_exists=False,
    )
    try:
        parts = prep.env_overrides["PATH"].split(":")
        assert len(parts) == len(set(parts)), f"duplicate PATH entries: {parts}"
        assert parts.index("/Library/Developer/CommandLineTools/usr/bin") < parts.index("/usr/bin")
        assert parts.index("/opt/homebrew/bin") < parts.index("/usr/bin")
    finally:
        prep.cleanup()
        assert isinstance(prep, PreparedSandboxCommand)
