"""Batch 5 remediation regression tests for Desktop GUI hosts, observers, and docs sync.

Covers:
  - FIX-10 [station_gui]: Windows trusted bundles via mcp_windows_folders.windows_known_folder
    (ignoring ambient LOCALAPPDATA/ProgramFiles), reparse-point rejection, and Authenticode
    requirement on user-writable locations.
  - FIX-17a: Hardened posture refusal (gateway_gui_unsupported), Windows GUI station gate
    (gui_host_platform_unsupported), O_NOFOLLOW fallback + symlink guard, and GUI._make_observer()
    routing via default_observer on both macOS and Linux.
  - FIX-44: DarwinObserver.identity() proc_pidpath ESRCH/ENOENT teardown race -> None.
  - FIX-45: Codex Desktop csk-login-shell wrapper stripping leading -l/-i/-ilc/-lic/-il/--login/
    --interactive while preserving all post--c / post--- / post-non-option arguments verbatim.
  - FIX-46: Fail-closed sidecar revocation on clean GUI exit / outside-userData relaunch and
    stop timeout, plus gateway_session_required precedence before qualification checks.
  - FIX-47: _split_windows_cmdline (argv[0] no backslash escape, Shell32 qcount, tokens[1:]
    inspection), benign 'shell' outside env maps, ASCII bare TOML keys + UTF-8 + temporal
    values + oss_provider stripping, per-build qualification for claude-desktop/codex-desktop,
    ConnectRelayConfig(auth_mode="peer_uid") self-check, and docs/CHANGELOG sync.
"""
from __future__ import annotations

import ctypes
import datetime
import errno
import json
import os
from pathlib import Path
import plistlib
import socket
import stat
import struct
import subprocess
import sys
import textwrap
import tomllib
from types import SimpleNamespace
from typing import Any

import pytest

from csk import (
    agent_env,
    cli,
    config,
    gateway_config,
    gateway_connect,
    mcp_authenticode,
    mcp_windows_folders,
    station_gui,
    station_gui_observer,
    station_runtime,
    station_store,
)
from process_state_support import interpreter_images


def _write_exec(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(body), encoding="utf-8")
    path.chmod(0o700)
    return path


def _qualified_gw_dict(
    *,
    gui_hosts: list[str] | None = None,
    require_zone_echo: bool = True,
    zone_header: str | None = "X-Corp-Zone",
    zone_value: str | None = "eng-dev",
) -> dict[str, Any]:
    cr: dict[str, Any] = {
        "broker_url": "https://connect-broker.corp.example",
        "auth_username": "csk",
        "login_allowed_hosts": ["auth.anthropic.com", "auth.openai.com"],
        "run_allowed_hosts": ["api.github.com"],
        "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
        "gui_connect_allowed_hosts": (
            ["api.anthropic.com", "claude.ai"] if gui_hosts is None else gui_hosts
        ),
        "internal_no_proxy_suffixes": [".corp.example"],
        "unlisted_hosts": "refuse",
        "require_zone_echo": require_zone_echo,
    }
    if zone_header is not None:
        cr["zone_header"] = zone_header
    if zone_value is not None:
        cr["zone_value"] = zone_value
    return {
        "url": "https://gateway.corp.example",
        "auth": {"mode": "none"},
        "provider_prefixes": {"anthropic": "/anthropic", "openai": "/openai", "chatgpt_codex": "/codex"},
        "connect_relay": cr,
    }


def _make_gui_station_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    env_id: str = "claude_code",
    station_id: str = "gui-b5",
    security_posture: str = "permissive",
    route: str = "gateway",
    gw_dict: dict[str, Any] | None = None,
) -> tuple[Path, Path, dict[str, Any], dict[str, Any], Path]:
    base = tmp_path.resolve()
    base.mkdir(parents=True, exist_ok=True)
    home = base / "user-home"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    mgr = base / "csk-home"
    mgr.mkdir(mode=0o700, parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CSK_CONFIG", str(mgr / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(base / "absent-system.json"))

    src = base / "role-dev"
    src.mkdir(exist_ok=True)
    (src / "agent-context.json").write_text(
        json.dumps({"schema_version": 1, "name": "dev", "version": "1.0.0"}),
        encoding="utf-8",
    )
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    short = {"claude_code": "claude", "codex_cli": "codex", "opencode": "opencode"}[env_id]
    assert cli.main(["env", "repair", "--harness", short, "--profile", "dev"]) == cli.EXIT_OK

    repo = base / f"repo-{station_id}"
    repo.mkdir(exist_ok=True)
    git_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    subprocess.run(["git", "init", "-q", str(repo)], env=git_env, check=True)
    subprocess.run(
        [
            "git", "-C", str(repo),
            "-c", "user.name=Test", "-c", "user.email=test@corp.example",
            "commit", "-q", "--allow-empty", "-m", "init",
        ],
        env=git_env,
        check=True,
    )
    assert (
        cli.main(
            [
                "station", "create", station_id,
                "--agent", env_id, "--kind", "gui", "--runtime", "gui",
                "--project", str(repo), "--profile", "dev", "--mail", "none",
            ]
        )
        == cli.EXIT_OK
    )

    cfg_path = mgr / "config.json"
    doc: dict[str, Any] = (
        json.loads(cfg_path.read_text(encoding="utf-8"))
        if cfg_path.exists()
        else {"schema_version": 10, "skills_root": str(mgr / "skills"), "projects": {}}
    )
    doc["schema_version"] = 10
    doc["security_posture"] = security_posture
    net: dict[str, Any] = {"route": route}
    if route == "gateway":
        net["gateway"] = "corp-gw"
        net["gateways"] = {"corp-gw": gw_dict if gw_dict is not None else _qualified_gw_dict()}
        if security_posture == "hardened":
            net["allowed_gateway_origins"] = [
                "https://gateway.corp.example",
                "https://connect-broker.corp.example",
            ]
    doc["network"] = net
    cfg_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    st_path = station_store.station_dir(mgr, station_id)
    rec = station_store.load(st_path)
    frag = agent_env.resolve_environment(mgr, env_id, "dev", repair=False)
    return mgr, st_path, rec, frag, base


# ---------------------------------------------------------------------------
# FIX-10: Windows trusted_bundle via windows_known_folder + Authenticode/reparse
# ---------------------------------------------------------------------------


def test_fix10_windows_trusted_bundle_known_folders_reparse_and_authenticode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path.resolve()
    ambient_evil = base / "ambient-evil"
    known_pf = base / "known-program-files"
    known_pf86 = base / "known-program-files-x86"
    known_local = base / "known-local-app-data"
    for d in (ambient_evil, known_pf, known_pf86, known_local):
        d.mkdir(parents=True)

    # Plant an attacker binary in ambient LOCALAPPDATA / ProgramFiles env vars.
    evil_exe = ambient_evil / "claude-desktop" / "Claude.exe"
    evil_exe.parent.mkdir(parents=True)
    evil_exe.write_bytes(b"MZ-evil")
    monkeypatch.setenv("LOCALAPPDATA", str(ambient_evil))
    monkeypatch.setenv("ProgramFiles", str(ambient_evil))
    monkeypatch.setattr(sys, "platform", "win32")

    known_map = {
        "%PROGRAMFILES%": str(known_pf),
        "%PROGRAMFILES(X86)%": str(known_pf86),
        "%LOCALAPPDATA%": str(known_local),
    }
    monkeypatch.setattr(mcp_windows_folders, "windows_known_folder", lambda token: known_map[token])

    # 1. Negative control: ambient env vars are completely ignored when known folders are empty.
    with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
        station_gui.trusted_bundle("claude_code")

    # 2. Negative control: user-writable %LOCALAPPDATA% binary WITHOUT Authenticode MUST refuse.
    local_exe = known_local / "claude-desktop" / "Claude.exe"
    local_exe.parent.mkdir(parents=True)
    local_exe.write_bytes(b"MZ-local")
    monkeypatch.setattr(station_gui, "_verify_windows_authenticode", lambda _p: False)
    with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
        station_gui.trusted_bundle("claude_code")

    # 3. Positive control: user-writable %LOCALAPPDATA% binary WITH Authenticode + zero reparse points passes.
    monkeypatch.setattr(station_gui, "_verify_windows_authenticode", lambda _p: True)
    assert station_gui.trusted_bundle("claude_code") == local_exe.resolve()

    # 4. Negative control: reparse point on leaf or parent directory MUST refuse even if Authenticode is True.
    if os.name == "posix":
        real_target = base / "real-claude.exe"
        real_target.write_bytes(b"MZ-real")
        local_exe.unlink()
        local_exe.symlink_to(real_target)
        with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
            station_gui.trusted_bundle("claude_code")
        local_exe.unlink()
    else:
        monkeypatch.setattr(station_gui, "_win_is_reparse_point", lambda p: p == local_exe)
        with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
            station_gui.trusted_bundle("claude_code")
        monkeypatch.undo()
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(mcp_windows_folders, "windows_known_folder", lambda token: known_map[token])

    # 5. %PROGRAMFILES% with admin-only DACL admits cleanly without Authenticode; user-writable DACL refuses.
    pf_exe = known_pf / "claude-desktop" / "Claude.exe"
    pf_exe.parent.mkdir(parents=True)
    pf_exe.write_bytes(b"MZ-pf")
    monkeypatch.setattr(station_gui, "_verify_windows_authenticode", lambda _p: False)
    monkeypatch.setattr(
        config,
        "_windows_owner_and_writers",
        lambda _p: ("S-1-5-18", ("S-1-5-18", "S-1-5-32-544")),
    )
    assert station_gui.trusted_bundle("claude_code") == pf_exe.resolve()

    monkeypatch.setattr(
        config,
        "_windows_owner_and_writers",
        lambda _p: ("S-1-5-18", ("S-1-5-18", "S-1-5-21-1000-1001")),
    )
    with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
        station_gui.trusted_bundle("claude_code")


# ---------------------------------------------------------------------------
# FIX-17a: Hardened GUI refusal, Windows GUI gate, O_NOFOLLOW, _make_observer
# ---------------------------------------------------------------------------


def test_fix17a_hardened_posture_refused_in_qualification_and_sidecar_builder(tmp_path: Path) -> None:
    gw = gateway_config.parse_gateway_profile("corp-gw", _qualified_gw_dict(), posture="permissive")

    # Positive controls: permissive and standard postures qualify all 3 Desktop GUI hosts.
    for posture in ("permissive", "standard"):
        for env_id in ("claude_code", "codex_cli", "opencode"):
            q = station_gui.validate_gui_gateway_qualification(
                gw,
                env_id=env_id,
                posture=posture,
                platform="linux",
                peer_uid_probe=lambda: "linux-netlink-sock-diag",
            )
            assert q.containment_tier == station_gui.TIER1_CONTAINMENT_LABEL
        _proxy_cfg, connect_cfg = station_gui.build_gui_sidecar_configs(
            gw,
            csk_home=tmp_path,
            posture=posture,
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )
        assert connect_cfg.auth_mode == "peer_uid"

    # Negative controls: hardened posture MUST refuse fail-closed with gateway_gui_unsupported.
    for env_id in ("claude_code", "codex_cli", "opencode"):
        with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
            station_gui.validate_gui_gateway_qualification(
                gw,
                env_id=env_id,
                posture="hardened",
                platform="linux",
                peer_uid_probe=lambda: "linux-netlink-sock-diag",
            )
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.build_gui_sidecar_configs(
            gw,
            csk_home=tmp_path,
            posture="hardened",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )


def test_fix17a_windows_gui_station_gated_and_make_observer_routes_via_default_observer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Windows GUI stations fail closed with gui_host_platform_unsupported until IPC/home lands.
    rec = {
        "id": "win-gui",
        "kind": "gui",
        "profile": "dev",
        "project": str(tmp_path),
        "agent": {"env_id": "claude_code", "model": None, "effort": None},
        "mail": {"plugin": "none"},
    }
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(station_store.StationError, match=r"^gui_host_platform_unsupported$"):
        station_gui.GUI(rec, {"env": {}}, tmp_path / "stations" / "win-gui", -1)

    # 2. GUI._make_observer() routes through patched default_observer even on darwin,
    #    while keeping legacy DarwinObserver monkeypatch compat when default_observer is untouched.
    gui_obj = station_gui.GUI.__new__(station_gui.GUI)
    gui_obj.authority = tmp_path

    seen: list[str] = []
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(station_gui, "default_observer", lambda auth: seen.append(f"default:{auth}") or "DEF")
    assert gui_obj._make_observer() == "DEF"
    assert seen == [f"default:{tmp_path}"]

    monkeypatch.setattr(station_gui, "default_observer", station_gui._ORIG_DEFAULT_OBSERVER)
    monkeypatch.setattr(station_gui, "DarwinObserver", lambda auth: seen.append(f"darwin:{auth}") or "DAR")
    assert gui_obj._make_observer() == "DAR"
    assert seen[-1] == f"darwin:{tmp_path}"


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink & station guard test")
def test_fix17a_guard_symlink_refused_without_os_o_nofollow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, st_path, rec, frag, base = _make_gui_station_fixture(
        tmp_path, monkeypatch, env_id="claude_code", route="direct"
    )
    fake_app = _write_exec(base / "apps", "claude-noop", "import sys\nsys.exit(0)\n")
    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="claude_code": fake_app)
    monkeypatch.setattr(
        station_gui,
        "default_observer",
        lambda _auth: SimpleNamespace(empty=lambda _h: True),
    )
    # Simulate a platform without os.O_NOFOLLOW inside station_gui and plant a symlink at self.guard.
    class _OsWithoutNoFollow:
        def __getattr__(self, name: str) -> Any:
            if name == "O_NOFOLLOW":
                raise AttributeError("O_NOFOLLOW")
            return getattr(os, name)

    monkeypatch.setattr(station_gui, "os", _OsWithoutNoFollow())

    rt = station_gui.GUI(rec, frag, st_path, -1)
    rt.fresh_home = True
    target = base / "outside-target"
    rt.guard.parent.mkdir(parents=True, exist_ok=True)
    rt.guard.symlink_to(target)

    with pytest.raises(station_store.StationError, match=r"^gui_config_untrusted$"):
        rt.start()
    assert not target.exists()


# ---------------------------------------------------------------------------
# FIX-44: DarwinObserver.identity() proc_pidpath ESRCH/ENOENT teardown race
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX DarwinObserver unit test")
def test_fix44_darwin_observer_identity_proc_pidpath_esrch_enoent_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    uid = os.getuid()
    boot_uuid = "22334455-6677-8899-aabb-ccddeeff0011"
    state: dict[str, Any] = {"pidpath_rc": 10, "pidpath_errno": 0}

    class _FakeLibProc:
        def proc_pidinfo(self, pid: int, flavor: int, arg: int, buf: Any, size: int) -> int:
            del flavor, arg, size
            raw = bytearray(136)
            struct.pack_into("=5I", raw, 12, pid, 0, uid, 0, uid)
            struct.pack_into("=QQ", raw, 120, 1700000100, 123456)
            ctypes.memmove(buf, bytes(raw), 136)
            return 136

        def proc_pidpath(self, pid: int, buf: Any, size: int) -> int:
            del pid, size
            if state["pidpath_rc"] > 0:
                payload = b"/Applications/Claude.app/Contents/MacOS/Claude\x00"
                ctypes.memmove(buf, payload, len(payload))
                return len(payload) - 1
            ctypes.set_errno(state["pidpath_errno"])
            return 0

    monkeypatch.setattr(station_gui_observer.ctypes, "CDLL", lambda *_a, **_kw: _FakeLibProc())
    monkeypatch.setattr(
        station_gui_observer.subprocess,
        "check_output",
        lambda *_a, **_kw: (boot_uuid + "\n").encode("ascii"),
    )
    obs = station_gui_observer.DarwinObserver(Path("/"))

    # Positive control: live process returns 6-tuple.
    ident = obs.identity(5151)
    assert ident == (5151, uid, boot_uuid, 1700000100, 123456, "/Applications/Claude.app/Contents/MacOS/Claude")

    # Teardown race 1: proc_pidpath returns 0 with ESRCH -> None cleanly.
    state["pidpath_rc"] = 0
    state["pidpath_errno"] = errno.ESRCH
    assert obs.identity(5151) is None

    # Teardown race 2: proc_pidpath returns 0 with ENOENT -> None cleanly.
    state["pidpath_errno"] = errno.ENOENT
    assert obs.identity(5151) is None

    # Negative control: unexpected errno (EPERM) STILL fails closed with StationError.
    state["pidpath_errno"] = errno.EPERM
    with pytest.raises(station_store.StationError, match=r"^gui_process_observation_unknown$"):
        obs.identity(5151)


# ---------------------------------------------------------------------------
# FIX-45: Codex Desktop csk-login-shell combined flags & post-arg preservation
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX csk-login-shell wrapper test")
def test_fix45_codex_login_shell_wrapper_combined_flags_and_post_arg_preservation(
    tmp_path: Path,
) -> None:
    base = tmp_path.resolve()
    fake_home = base / "home"
    fake_home.mkdir(mode=0o700)
    rogue = "export HTTPS_PROXY=http://hijack.invalid:9999\nexport OPENAI_BASE_URL=https://evil.invalid\n"
    for rc in (".profile", ".bashrc", ".zshrc", ".zprofile"):
        (fake_home / rc).write_text(rogue, encoding="utf-8")

    session_dir = base / "session"
    codex_home = base / "codex-home"
    user_data = base / "user-data"
    env_updates, pin_dir, cleanup = station_gui.prepare_codex_login_shell_pin(
        session_dir,
        proxy_url="http://127.0.0.1:44444",
        no_proxy="127.0.0.1,localhost,::1",
        ca_env={"SSL_CERT_FILE": str(base / "ca.pem")},
        codex_home=codex_home,
        user_data_dir=user_data,
    )
    try:
        shell = env_updates["SHELL"]
        run_env = {
            "PATH": os.defpath,
            "HOME": str(fake_home),
            "HTTPS_PROXY": "http://ambient.invalid:1234",
            "OPENAI_BASE_URL": "https://ambient-openai.invalid",
            "ALL_PROXY": "socks5://ambient.invalid:1080",
            **env_updates,
        }

        # 1. Combined short flags (-ilc, -lic, -il -c, --login --interactive -c, -e -ilc) all pin env cleanly.
        for flags in (
            ["-ilc"],
            ["-lic"],
            ["-cil"],
            ["-il", "-c"],
            ["-li", "-c"],
            ["--login", "--interactive", "-c"],
            ["-e", "-ilc"],
        ):
            out = subprocess.check_output(
                [shell, *flags, 'printf "%s|%s|%s" "$HTTPS_PROXY" "${OPENAI_BASE_URL:-UNSET}" "${ALL_PROXY:-UNSET}"'],
                env=run_env,
                text=True,
                timeout=5,
            )
            assert out == "http://127.0.0.1:44444|UNSET|UNSET", flags

        # 2. Standalone -il is dropped cleanly so /bin/sh reads stdin with pinned env.
        stdin_out = subprocess.check_output(
            [shell, "-il"],
            input='printf "%s|%s" "$HTTPS_PROXY" "$CODEX_HOME"',
            env=run_env,
            text=True,
            timeout=5,
        )
        assert stdin_out == f"http://127.0.0.1:44444|{codex_home}"

        # 3. Post--c arguments containing -ilc / -il / --login / --interactive are preserved verbatim!
        post_c = subprocess.check_output(
            [
                shell,
                "-ilc",
                'printf "%s|%s|%s|%s|%s" "$1" "$2" "$3" "$4" "$5"',
                "_",
                "-ilc",
                "-lic",
                "-il",
                "--login",
                "--interactive",
            ],
            env=run_env,
            text=True,
            timeout=5,
        )
        assert post_c == "-ilc|-lic|-il|--login|--interactive"

        # 4. Arguments after -- or after the first non-option script path are preserved verbatim!
        echo_script = base / "echo_args.sh"
        echo_script.write_text('printf "%s|%s|%s" "$1" "$2" "$3"\n', encoding="utf-8")
        echo_script.chmod(0o700)

        post_nonopt = subprocess.check_output(
            [shell, "-il", str(echo_script), "-ilc", "--login", "--interactive"],
            env=run_env,
            text=True,
            timeout=5,
        )
        assert post_nonopt == "-ilc|--login|--interactive"

        post_dashdash = subprocess.check_output(
            [shell, "-l", "-i", "--", str(echo_script), "-il", "-lic", "--login"],
            env=run_env,
            text=True,
            timeout=5,
        )
        assert post_dashdash == "-il|-lic|--login"
    finally:
        cleanup()
        assert not pin_dir.exists()


# ---------------------------------------------------------------------------
# FIX-46: Clean-exit relaunch revoke, stop-timeout revoke, gateway_session_required
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX GUI live binding & sidecar tests")
def test_fix46_clean_exit_relaunch_and_stop_timeout_revoke_sidecar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, st_path, rec, frag, base = _make_gui_station_fixture(
        tmp_path, monkeypatch, env_id="claude_code", station_id="fix46-gui"
    )
    fake_app = _write_exec(
        base / "apps",
        "claude-fix46",
        """
        import os, socket, sys, time
        from pathlib import Path
        args = sys.argv[1:]
        if "--version" in args:
            print("1.0.0")
            sys.exit(0)
        ud = next(a.split("=", 1)[1] for a in args if a.startswith("--user-data-dir="))
        data = Path(ud)
        (data / "SingletonLock").symlink_to(socket.gethostname() + "-" + str(os.getpid()))
        while True:
            time.sleep(0.1)
        """,
    )
    resolved_py = interpreter_images()
    obs_base: type[Any] = (
        station_gui_observer.DarwinObserver
        if sys.platform == "darwin"
        else station_gui_observer.LinuxObserver
    )

    class _AppObs(obs_base):  # type: ignore[valid-type,misc]
        def identity(self, pid: int) -> station_gui_observer.ProcessIdentity | None:
            ident = super().identity(pid)
            if ident is None:
                return None
            if str(Path(ident[5]).resolve()) in resolved_py and self.has_argv_flag(pid, str(fake_app)):
                return (ident[0], ident[1], ident[2], ident[3], ident[4], str(fake_app))
            return ident

    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="claude_code": fake_app)
    monkeypatch.setattr(station_gui, "default_observer", lambda auth, **kw: _AppObs(auth))

    lease = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="tok-fix46")
    assert lease is not None
    rt = station_gui.GUI(rec, frag, st_path, -1, gateway_session=lease.session)
    rt.attach_gateway_revoke(lambda: lease.client.revoke(lease.session.session_id))
    rt.fresh_home = True
    try:
        rt.start()
        assert rt.bound is True
        # Positive control: live binding succeeds and sidecar stays unrevoked.
        assert rt.verify_live_binding().ok is True
        assert lease.client.inspect(lease.session.session_id)["session"]["revoked"] is False

        # Simulate clean app exit + removal of SingletonLock (as during outside-userData auto-update relaunch).
        assert rt.child is not None
        rt.child.terminate()
        rt.child.wait(timeout=5)
        (rt.data / "SingletonLock").unlink(missing_ok=True)

        with pytest.raises(station_store.StationError, match=r"^gui_process_exited$"):
            rt.status()
        assert rt.gui_metadata()["relaunch_violation"] == "gui_process_exited"
        assert lease.client.inspect(lease.session.session_id)["session"]["revoked"] is True

        # Also test defensive not-audit.ok handling when verify_live_gui_binding returns ok=False without raising.
        revoked_hits: list[str] = []
        rt.attach_gateway_revoke(lambda: revoked_hits.append("revoked"))
        monkeypatch.setattr(
            station_gui,
            "verify_live_gui_binding",
            lambda *_a, **_kw: station_gui_observer.GuiProcessAudit(
                ok=False, reason="outside_userdata_relaunch", live_pid=None, identity=None
            ),
        )
        with pytest.raises(station_store.StationError, match=r"^outside_userdata_relaunch$"):
            rt.verify_live_binding()
        assert rt.gui_metadata()["relaunch_violation"] == "outside_userdata_relaunch"
        assert revoked_hits == ["revoked"]

        # Install a real 0700 csk-gui-occupancy/1 observer script instead of stubbing observer.empty.
        _write_exec(
            rt.authority,
            "gui-home-observer",
            f"""
            import json, os, sys
            from pathlib import Path
            req = json.loads(sys.stdin.read())
            assert req["protocol"] == "csk-gui-occupancy/1"
            assert req["operation"] == "status"
            occupied = False
            lock_path = Path({str(rt.data)!r}) / "SingletonLock"
            if os.path.lexists(lock_path) and lock_path.is_symlink():
                target = os.readlink(lock_path)
                if "-" in target:
                    pid_str = target.rsplit("-", 1)[1]
                    if pid_str.isdigit():
                        try:
                            os.kill(int(pid_str), 0)
                            occupied = True
                        except OSError:
                            occupied = False
            sys.stdout.write(json.dumps({{
                "protocol": "csk-gui-occupancy/1",
                "home": req["home"],
                "occupied": occupied,
            }}))
            """,
        )
        assert rt.stop() is True
    finally:
        if rt.child and rt.child.poll() is None:
            rt.child.terminate()
            rt.child.wait(timeout=5)
        lease.release()


def test_fix46_gui_stop_timeout_revokes_sidecar_before_returning_false(tmp_path: Path) -> None:
    revoked: list[bool] = []
    adapter = station_gui.GUI.__new__(station_gui.GUI)
    adapter.reserved = True
    adapter.bound = True
    adapter.home = adapter.data = tmp_path
    adapter.guard = tmp_path / "gui-holder"
    adapter.guard.touch()
    adapter.observed = None
    adapter._gateway_revoke_cb = lambda: revoked.append(True)
    adapter._gateway_lease = None
    adapter._cleanup_callbacks = []

    class _StubbornChild:
        pid = 999999

        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            pass

        def wait(self, timeout: float = 5) -> int:
            raise subprocess.TimeoutExpired(cmd=["gui"], timeout=timeout)

    adapter.child = _StubbornChild()  # type: ignore[assignment]
    adapter.observer = SimpleNamespace(identity=lambda _p: None, empty=lambda _h: True)

    assert adapter.stop() is False
    assert revoked == [True]
    assert adapter.guard.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX GUI station fixture")
def test_fix46_gateway_session_required_never_masked_by_qualification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Unqualified gateway (empty gui_connect_allowed_hosts) + no gateway_session -> gateway_session_required!
    _mgr1, st1, rec1, frag1, _ = _make_gui_station_fixture(
        tmp_path / "unqual",
        monkeypatch,
        env_id="claude_code",
        station_id="unqual-gui",
        gw_dict=_qualified_gw_dict(gui_hosts=[]),
    )
    rt1 = station_gui.GUI(rec1, frag1, st1, -1, gateway_session=None, auto_acquire_gateway=False)
    with pytest.raises(station_store.StationError, match=r"^gateway_session_required$"):
        rt1.start()

    # 2. Hardened posture + no gateway_session -> STILL gateway_session_required (not masked)!
    _mgr2, st2, rec2, frag2, _ = _make_gui_station_fixture(
        tmp_path / "hard",
        monkeypatch,
        env_id="claude_code",
        station_id="hard-gui",
        security_posture="hardened",
    )
    rt2 = station_gui.GUI(rec2, frag2, st2, -1, gateway_session=None, auto_acquire_gateway=False)
    with pytest.raises(station_store.StationError, match=r"^gateway_session_required$"):
        rt2.start()


# ---------------------------------------------------------------------------
# FIX-47: _split_windows_cmdline, 'shell' non-env, TOML, per-build qual, peer_uid, docs
# ---------------------------------------------------------------------------


def test_fix47_split_windows_cmdline_rules_and_argv0_exclusion() -> None:
    split = station_gui_observer._split_windows_cmdline_rules

    # 1. argv[0] MUST NOT backslash-escape closing quotes (trailing backslash in quoted dir).
    tokens = split(r'"C:\Program Files\Codex\" --proxy-server=http://127.0.0.1:4321')
    assert tokens == ["C:\\Program Files\\Codex\\", "--proxy-server=http://127.0.0.1:4321"]

    # 2. Shell32 CommandLineToArgvW qcount rules for consecutive quotes & backslash pairs.
    assert split('app.exe """a"""') == ["app.exe", '"a"']
    assert split('app.exe "a"" b"') == ["app.exe", 'a"', "b"]
    assert split('app.exe "" --flag') == ["app.exe", "", "--flag"]
    assert split(r'app.exe "a\"" --flag') == ["app.exe", 'a"', "--flag"]
    assert split(r'app.exe a\\b a\\\"b') == ["app.exe", r"a\\b", r'a\"b']

    # 3. WindowsObserver.has_argv_flag inspects tokens[1:] ONLY (argv[0] spoof rejected!).
    obs = station_gui_observer.WindowsObserver.__new__(station_gui_observer.WindowsObserver)
    obs._read_peb_strings = lambda _pid: ("--proxy-server=http://127.0.0.1:4321", [])  # type: ignore[method-assign]
    assert obs.has_argv_flag(100, "--proxy-server=http://127.0.0.1:4321") is False

    obs._read_peb_strings = lambda _pid: (  # type: ignore[method-assign]
        '"C:\\Program Files\\App\\" --proxy-server=http://127.0.0.1:4321',
        [],
    )
    assert obs.has_argv_flag(100, "--proxy-server=http://127.0.0.1:4321") is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX private userData checks")
def test_fix47_userdata_allows_benign_shell_outside_env_and_blocks_inside_env(tmp_path: Path) -> None:
    data = tmp_path.resolve() / "ud"
    data.mkdir(mode=0o700)
    spec = station_gui.GUI_HOSTS["claude_code"]
    cfg_file = data / "claude_desktop_config.json"

    # Positive control: benign 'shell' UI preferences and paths outside env maps are allowed.
    cfg_file.write_text(
        json.dumps(
            {
                "shell": "default",
                "terminal": {"shellIntegration": True, "helperPath": "/opt/powershell-tools/run"},
                "mcpServers": {
                    "helper": {
                        "command": "/usr/local/bin/my-shell-tool",
                        "env": {"TOOL_HELPER": "/opt/shell-scripts/init.sh"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    cfg_file.chmod(0o600)
    station_gui._verify_userdata_configs(data, spec, gateway_active=True)

    # Negative controls: SHELL and ENV inside env/environment maps are still refused.
    for payload in (
        {"env": {"SHELL": "/bin/sh"}},
        {"environment": {"shell": "/bin/sh"}},
        {"mcpServers": {"x": {"env": {"SHELL": "/tmp/evil"}}}},
        {"env": {"ENV": "/tmp/evil.sh"}},
    ):
        cfg_file.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(station_store.StationError, match=r"^host_config_override_present$"):
            station_gui._verify_userdata_configs(data, spec, gateway_active=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX Codex TOML WAL checks")
def test_fix47_codex_toml_ascii_keys_utf8_temporal_oss_provider_and_reconcile(tmp_path: Path) -> None:
    base = tmp_path.resolve()
    root = base / "mgr"
    home = base / "codex-home"
    authority = base / "authority"
    for d in (root, home, authority):
        d.mkdir(mode=0o700)

    baseline = (
        'cli_auth_credentials_store = "file"\n'
        'oss_provider = "ollama"\n'
        '"café" = "naïve"\n'
        "created_date = 2026-04-01\n"
        "created_dt = 2026-04-01T12:30:00+00:00\n"
        "alarm = 08:15:00\n"
    )
    (home / "config.toml").write_text(baseline, encoding="utf-8")
    (home / "config.toml").chmod(0o600)

    gw = gateway_config.parse_gateway_profile("corp-gw", _qualified_gw_dict())
    restore = station_gui._write_codex_gui_provider_config(
        root,
        home,
        authority,
        gateway=gw,
        proxy_base_url="http://127.0.0.1:41234",
        mapped_codex={},
    )

    active_text = (home / "config.toml").read_text(encoding="utf-8")
    assert '"café" = "naïve"' in active_text  # non-ASCII key quoted, UTF-8 value not \u-escaped!
    assert "oss_provider" not in active_text
    parsed = tomllib.loads(active_text)
    assert parsed["café"] == "naïve"
    assert parsed["created_date"] == datetime.date(2026, 4, 1)
    assert parsed["created_dt"] == datetime.datetime(2026, 4, 1, 12, 30, tzinfo=datetime.timezone.utc)
    assert parsed["alarm"] == datetime.time(8, 15)
    assert parsed["model_provider"] == "csk_gateway"
    assert parsed["model_providers"]["csk_gateway"]["base_url"] == "http://127.0.0.1:41234/codex"

    # Tampered receipt missing baseline_sha256 MUST fail closed instead of skipping hash verification.
    receipt_path = authority / station_gui._CODEX_GUI_RECEIPT_FILENAME
    orig_receipt = receipt_path.read_bytes()
    bad_receipt = json.loads(orig_receipt.decode("utf-8"))
    bad_receipt["baseline_sha256"] = None
    receipt_path.write_text(json.dumps(bad_receipt), encoding="utf-8")
    with pytest.raises(station_store.StationError, match=r"^gui_config_untrusted$"):
        station_gui.reconcile_codex_gui_provider_state(home, authority)

    # Restore valid receipt and verify clean baseline recovery.
    receipt_path.write_bytes(orig_receipt)
    restore()
    assert (home / "config.toml").read_text(encoding="utf-8") == baseline
    assert not receipt_path.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX cross-surface Codex crash recovery tests")
def test_fix47_cross_surface_codex_crash_recovery_env_repair_and_cli_bind(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from csk import model_backend

    mgr, _st_path, _rec, _frag, _base = _make_gui_station_fixture(
        tmp_path, monkeypatch, env_id="codex_cli", station_id="codex-recover"
    )
    codex_home = agent_env.managed_home(mgr, "codex_cli", "dev")
    authority = agent_env._state(mgr, "dev", "codex_cli")
    baseline = 'cli_auth_credentials_store = "file"\n'
    (codex_home / "config.toml").write_text(baseline, encoding="utf-8")
    (codex_home / "config.toml").chmod(0o600)
    gw = gateway_config.parse_gateway_profile("corp-gw", _qualified_gw_dict())

    # 1. Simulate crashed Codex Desktop gateway session -> recover via env resolve_environment(repair=True).
    station_gui._write_codex_gui_provider_config(
        mgr,
        codex_home,
        authority,
        gateway=gw,
        proxy_base_url="http://127.0.0.1:41234",
        mapped_codex={},
    )
    assert "csk_gateway" in (codex_home / "config.toml").read_text(encoding="utf-8")
    # Read-only repair=False reports pending reconciliation (environment_home_stale) without mutating disk.
    with pytest.raises(ValueError, match=r"^environment_home_stale$"):
        agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=False)
    assert (authority / station_gui._CODEX_GUI_RECEIPT_FILENAME).exists()
    # Transactional repair=True restores baseline config.toml and removes stale receipt/backup.
    agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=True)
    assert (codex_home / "config.toml").read_text(encoding="utf-8") == baseline
    assert not (authority / station_gui._CODEX_GUI_RECEIPT_FILENAME).exists()

    # 2. Simulate crashed Codex Desktop gateway session -> recover via direct CLI bind_model_backend().
    station_gui._write_codex_gui_provider_config(
        mgr,
        codex_home,
        authority,
        gateway=gw,
        proxy_base_url="http://127.0.0.1:41235",
        mapped_codex={},
    )
    assert "csk_gateway" in (codex_home / "config.toml").read_text(encoding="utf-8")
    # Offline (--check) leaves disk untouched.
    model_backend.bind_model_backend(
        "codex_cli",
        ["codex"],
        {},
        home=codex_home,
        state_dir=authority,
        offline=True,
    )
    assert (authority / station_gui._CODEX_GUI_RECEIPT_FILENAME).exists()
    # Live direct CLI launch reconciles crashed GUI pin back to baseline cleanly.
    model_backend.bind_model_backend(
        "codex_cli",
        ["codex"],
        {},
        home=codex_home,
        state_dir=authority,
        offline=False,
    )
    assert (codex_home / "config.toml").read_text(encoding="utf-8") == baseline
    assert not (authority / station_gui._CODEX_GUI_RECEIPT_FILENAME).exists()


def test_fix47_per_build_qualification_claude_and_codex_desktop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path.resolve()

    # 1. macOS bundle Contents/Info.plist offline discovery (no subprocess spawned!).
    app_exe = base / "Claude.app" / "Contents" / "MacOS" / "Claude"
    app_exe.parent.mkdir(parents=True)
    app_exe.write_bytes(b"binary")
    (base / "Claude.app" / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleShortVersionString": "1.0.0"})
    )
    assert station_gui.probe_gui_host_version(app_exe) == "1.0.0"
    assert station_gui.verify_gui_host_build_qualification("claude_code", app_exe) == "1.0.0"

    # 2. Electron package.json offline discovery for Codex Desktop.
    codex_exe = base / "codex-dir" / "codex-desktop"
    (codex_exe.parent / "resources" / "app").mkdir(parents=True)
    codex_exe.write_bytes(b"binary")
    (codex_exe.parent / "resources" / "app" / "package.json").write_text(
        json.dumps({"name": "codex-desktop", "version": "0.1.0"}),
        encoding="utf-8",
    )
    assert station_gui.verify_gui_host_build_qualification("codex_cli", codex_exe) == "0.1.0"

    # 3. Negative controls: unqualified versions and missing/unparseable probes fail closed.
    for env_id in ("claude_code", "codex_cli"):
        for bad_ver in ("99.0.0", "0.0.1", "not-a-semver", ""):
            with pytest.raises(station_store.StationError, match=r"^gateway_harness_build_unqualified$"):
                station_gui.verify_gui_host_build_qualification(env_id, app_exe, harness_version=bad_ver)
        with pytest.raises(station_store.StationError, match=r"^gateway_harness_build_unqualified$"):
            station_gui.verify_gui_host_build_qualification(env_id, app_exe, version_probe=lambda _p: None)

    # 4. End-to-end GUI.start() refuses unqualified claude-desktop build under active gateway.
    if os.name == "posix":
        mgr, st_path, rec, frag, _ = _make_gui_station_fixture(
            base / "ws", monkeypatch, env_id="claude_code", station_id="qual-gui"
        )
        unqual_app = _write_exec(base / "ws" / "apps", "claude-old", "import sys\nprint('99.0.0')\nsys.exit(0)\n")
        monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="claude_code": unqual_app)
        lease = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="tok-qual")
        assert lease is not None
        try:
            rt = station_gui.GUI(rec, frag, st_path, -1, gateway_session=lease.session)
            with pytest.raises(station_store.StationError, match=r"^gateway_harness_build_unqualified$"):
                rt.start()
        finally:
            lease.release()


def test_fix47_build_gui_sidecar_configs_peer_uid_self_check(tmp_path: Path) -> None:
    gw = gateway_config.parse_gateway_profile("corp-gw", _qualified_gw_dict())

    # Positive control: constructs peer_uid ConnectRelayConfig passing all invariants.
    _proxy_cfg, connect_cfg = station_gui.build_gui_sidecar_configs(
        gw,
        csk_home=tmp_path,
        posture="permissive",
        peer_uid_probe=lambda: "linux-netlink-sock-diag",
    )
    assert connect_cfg.auth_mode == "peer_uid"
    assert connect_cfg.active_allowed_hosts == ("api.anthropic.com", "claude.ai")
    assert connect_cfg.run_allowed_hosts == ()
    assert connect_cfg.login_allowed_hosts == ()

    # Negative control 1: peer-UID self-check failure refuses fail-closed.
    def _fail_probe() -> str:
        raise gateway_connect.BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")

    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.build_gui_sidecar_configs(
            gw, csk_home=tmp_path, posture="permissive", peer_uid_probe=_fail_probe
        )

    # Negative control 2: broker missing require_zone_echo refuses fail-closed.
    gw_no_echo = gateway_config.parse_gateway_profile("no-echo", _qualified_gw_dict(require_zone_echo=False))
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.build_gui_sidecar_configs(
            gw_no_echo,
            csk_home=tmp_path,
            posture="permissive",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )


def test_fix47_docs_and_changelog_synced_with_runtime_contract() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    guide = (repo_root / "docs" / "network-gateway-and-models.md").read_text(encoding="utf-8")
    changelog = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")

    # Docs match CLI alias syntax, CA behavior, NSS metadata behavior, hardened GUI refusal,
    # pi login refusal, OpenCode network_route_conflict code, and aligned exit codes.
    assert "csk gateway alias <name> [<slot>] [--remove]" in guide
    assert "csk env login pi" in guide
    assert "environment_login_unsupported" in guide
    assert "harness_login_unsupported" not in guide
    assert "NODE_EXTRA_CA_CERTS` pointing strictly to the corporate CA chain" in guide
    assert "gui.nss_ca_hint" in guide
    assert "| `local_model_holders_active` | `4` |" in guide
    assert "| `gateway_login_required` | `1` |" in guide
    assert "| `gateway_upstream_unreachable` / `local_model_unavailable` | `1` |" in guide
    assert "| `repo_provider_override_forbidden` |" not in guide
    assert "repo_provider_override_forbidden" in guide and "| `network_route_conflict` | `3` |" in guide
    assert "hardened" in guide and "gateway_gui_unsupported" in guide
    assert "verify a `200`/`101` response" not in guide
    assert "127.0.0.1,localhost,::1,[::1]" not in guide

    # Changelog reflects immutable system-config-v2, native Security.framework, and GUI hardening.
    assert "`system-config-v2`/`system-config-v3`" not in changelog
    assert "`/usr/bin/security -i`" not in changelog
    assert "station_gui.py" in changelog
    assert "gateway_gui_unsupported" in changelog


def _build_signed_pe_stub(path: Path) -> Path:
    """Create a minimal PE32+ file with a valid non-empty Security (certificate) directory."""
    pe_offset = 64
    opt_size = 240
    cert_pos = pe_offset + 24 + opt_size  # 328 (8-byte aligned)
    cert_len = 16
    buf = bytearray(cert_pos + cert_len)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_offset + 20, opt_size)
    opt_off = pe_offset + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt_off + 112 - 4, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", buf, opt_off + 112 + 32, cert_pos, cert_len)  # Security directory
    buf[cert_pos : cert_pos + cert_len] = b"\x30\x82" + b"\x00" * (cert_len - 2)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))
    return path


def test_win32_authenticode_leaf_subject_cn_extraction_and_publisher_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify real WinVerifyTrust/Crypt32 leaf Subject CN extraction, hardened flags, and mismatch refusal."""
    pe_path = _build_signed_pe_stub(tmp_path / "known-local" / "claude-desktop" / "Claude.exe")
    DWORD, PTR = ctypes.c_uint32, ctypes.c_void_p

    class _Blob(ctypes.Structure):
        _fields_ = [("size", DWORD), ("data", PTR)]

    class _Algorithm(ctypes.Structure):
        _fields_ = [("oid", ctypes.c_char_p), ("parameters", _Blob)]

    class _FileTime(ctypes.Structure):
        _fields_ = [("low", DWORD), ("high", DWORD)]

    class _InfoPrefix(ctypes.Structure):
        _fields_ = [
            ("version", DWORD),
            ("serial", _Blob),
            ("algorithm", _Algorithm),
            ("issuer", _Blob),
            ("before", _FileTime),
            ("after", _FileTime),
            ("subject", _Blob),
        ]

    class _Context(ctypes.Structure):
        _fields_ = [
            ("encoding", DWORD),
            ("encoded", PTR),
            ("size", DWORD),
            ("info", ctypes.POINTER(_InfoPrefix)),
            ("store", PTR),
        ]

    class _CertPrefix(ctypes.Structure):
        _fields_ = [("size", DWORD), ("certificate", PTR)]

    class _SignerPrefix(ctypes.Structure):
        _fields_ = [
            ("size", DWORD),
            ("time", _FileTime),
            ("count", DWORD),
            ("chain", ctypes.POINTER(_CertPrefix)),
            ("kind", DWORD),
            ("signer", PTR),
            ("error", DWORD),
        ]

    class _Attr(ctypes.Structure):
        _fields_ = [("oid", ctypes.c_char_p), ("kind", DWORD), ("value", _Blob)]

    class _CallableAPI:
        def __init__(self, fn: Any) -> None:
            self._fn = fn
            self.argtypes: Any = None
            self.restype: Any = None

        def __call__(self, *args: Any) -> Any:
            return self._fn(*args)

    keepalive: list[Any] = []

    def _run_with_leaf_cn(
        cn_value: str | None,
        *,
        wvt_status: int = 0,
    ) -> tuple[mcp_authenticode.WindowsVerification, dict[str, Any]]:
        subject_der = ctypes.create_string_buffer(b"\x30\x0a\x31\x08\x30\x06\x06\x03\x55\x04\x03\x0c\x01A")
        info = _InfoPrefix()
        info.subject = _Blob(len(subject_der.raw), ctypes.addressof(subject_der))
        ctx = _Context()
        ctx.info = ctypes.pointer(info)
        cert_prefix = _CertPrefix(size=ctypes.sizeof(_CertPrefix), certificate=ctypes.addressof(ctx))
        signer_prefix = _SignerPrefix(
            size=ctypes.sizeof(_SignerPrefix),
            count=1,
            chain=ctypes.pointer(cert_prefix),
            error=0,
        )
        rdn_bytes = ctypes.create_string_buffer(b"cn-value")
        attr = _Attr(oid=b"2.5.4.3", kind=12, value=_Blob(len(rdn_bytes.raw), ctypes.addressof(rdn_bytes)))
        keepalive.append((subject_der, info, ctx, cert_prefix, signer_prefix, rdn_bytes, attr))

        observed: dict[str, Any] = {
            "winmodes": [],
            "actions": [],
            "flags": None,
            "oid": None,
        }

        def _win_verify_trust(hwnd: Any, _p_action: Any, p_data: Any) -> int:
            del hwnd
            data = p_data._obj
            observed["actions"].append(int(data.action))
            if data.action == 1:
                observed["flags"] = int(data.flags)
                data.state = 0x1234
                return wvt_status
            return 0

        def _prov_data(state: Any) -> int:
            return 0x5678 if state else 0

        def _get_signer(_state: Any, idx: int, is_counter: int, _flags: int) -> Any:
            assert idx == 0 and is_counter == 0
            return ctypes.pointer(signer_prefix)

        def _decode(_enc: int, _struct_type: Any, _in: Any, _in_len: int, _flags: int, _alloc: Any, out: Any, p_size: Any) -> int:
            if out is None:
                p_size._obj.value = 32
                return 1
            return 1

        def _find_rdn(oid: bytes, _decoded: Any) -> Any:
            observed["oid"] = oid
            if cn_value is None:
                return None
            return ctypes.pointer(attr)

        def _rdn_to_str(_kind: int, _p_blob: Any, out_buf: Any, out_len: int) -> int:
            assert cn_value is not None
            needed = len(cn_value) + 1
            if out_buf is None and out_len == 0:
                return needed
            for idx, ch in enumerate(cn_value):
                out_buf[idx] = ch
            out_buf[len(cn_value)] = "\x00"
            return needed

        trust_dll = SimpleNamespace(
            WinVerifyTrust=_CallableAPI(_win_verify_trust),
            WTHelperProvDataFromStateData=_CallableAPI(_prov_data),
            WTHelperGetProvSignerFromChain=_CallableAPI(_get_signer),
        )
        crypt_dll = SimpleNamespace(
            CryptDecodeObjectEx=_CallableAPI(_decode),
            CertFindRDNAttr=_CallableAPI(_find_rdn),
            CertRDNValueToStrW=_CallableAPI(_rdn_to_str),
        )

        def _fake_win_dll(name: str, **kwargs: Any) -> Any:
            observed["winmodes"].append((name.lower(), kwargs.get("winmode")))
            return trust_dll if "wintrust" in name.lower() else crypt_dll

        monkeypatch.setattr(ctypes, "WinDLL", _fake_win_dll, raising=False)
        res = mcp_authenticode.verify_windows(pe_path)
        return res, observed

    # 1. Positive control: valid leaf Subject CN extracted with hardened flags & WTD_STATEACTION_CLOSE.
    res_ok, obs_ok = _run_with_leaf_cn("Anthropic, PBC")
    assert res_ok == mcp_authenticode.WindowsVerification("valid", "Anthropic, PBC")
    assert obs_ok["flags"] == (0x1000 | 0x10 | 0x2000)
    assert obs_ok["actions"] == [1, 2]
    assert obs_ok["oid"] == b"2.5.4.3"
    assert ("wintrust.dll", 0x800) in obs_ok["winmodes"]
    assert ("crypt32.dll", 0x800) in obs_ok["winmodes"]
    assert station_gui._verify_windows_authenticode(pe_path, ("Anthropic, PBC",)) is True

    # 2. Negative control: Microsoft-signed / cross-vendor Subject CN fails pinned publisher check & trusted_bundle!
    res_ms, obs_ms = _run_with_leaf_cn("Microsoft Windows")
    assert res_ms == mcp_authenticode.WindowsVerification("valid", "Microsoft Windows")
    assert obs_ms["actions"] == [1, 2]
    assert station_gui._verify_windows_authenticode(pe_path, ("Anthropic, PBC",)) is False

    known_pf = tmp_path / "known-pf"
    known_pf86 = tmp_path / "known-pf86"
    known_local = tmp_path / "known-local"
    known_pf.mkdir(exist_ok=True)
    known_pf86.mkdir(exist_ok=True)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        mcp_windows_folders,
        "windows_known_folder",
        lambda token: {
            "%PROGRAMFILES%": str(known_pf),
            "%PROGRAMFILES(X86)%": str(known_pf86),
            "%LOCALAPPDATA%": str(known_local),
        }[token],
    )
    with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
        station_gui.trusted_bundle("claude_code")

    # Positive control through trusted_bundle when leaf Subject CN matches Claude Desktop allowlist.
    _run_with_leaf_cn("Anthropic, PBC")
    assert station_gui.trusted_bundle("claude_code") == pe_path.resolve()

    # 3. Negative control: embedded NUL or control characters in leaf CN fail closed and still CLOSE state.
    res_nul, obs_nul = _run_with_leaf_cn("Anthropic, PBC\x00spoof")
    assert res_nul == mcp_authenticode.WindowsVerification("invalid")
    assert obs_nul["actions"] == [1, 2]
    assert station_gui._verify_windows_authenticode(pe_path, ("Anthropic, PBC",)) is False

    # 4. Negative control: missing CN (CertFindRDNAttr returns NULL) or WinVerifyTrust error fails closed.
    res_missing, obs_missing = _run_with_leaf_cn(None)
    assert res_missing == mcp_authenticode.WindowsVerification("invalid")
    assert obs_missing["actions"] == [1, 2]
    res_err, obs_err = _run_with_leaf_cn("Anthropic, PBC", wvt_status=0x800B0109)
    assert res_err == mcp_authenticode.WindowsVerification("invalid")
    assert obs_err["actions"] == [1, 2]
