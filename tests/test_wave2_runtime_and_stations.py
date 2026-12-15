"""Wave 2 foreground supervised runtime, defaults.harness, plan vs launch_plan, and all 4 station callers.

Deterministic single-verdict tests with positive controls covering:
  - N15: Claude station hooks + gateway unified 0600 --settings composition (no
         station_hook_settings_conflict), all 4 detached station callers
         (Headless, LiveSession/AgySession, OpenCodeServer, MuseSession)
         acquiring fenced gateway_sidecar and failing closed gateway_session_required
         without one, station_host lifecycle, and Wave A GUI refusal (gateway_gui_unsupported).
  - N16: profile.providers allowlist mapping (mapped vs unmapped network_route_conflict),
         --gateway direct under unlocked sensitive_egress (network_route_conflict) vs
         locked System Policy (policy_widening_forbidden), overlay composition preserving
         gateway binding, and defaults.harness interactive TTY cascade vs non-TTY refusal
         (missing_required_selector).
  - N19: secret hygiene scan across homes/temp/argv/stdout/stderr/doctor/--check/--json
         (0 tokens) + 0 sockets / 0 network calls / 0 harness spawns on offline --check.
  - N20: foreground supervised main-thread Popen verifying child inherits SIG_DFL for
         SIGINT/SIGQUIT (never SIG_IGN), single SIGINT delivery & KeyboardInterrupt,
         SIGTERM forwarding, home_lease + native.lock pass_fds inheritance, process-lease
         bound to child.pid, Linux setpriv pdeathsig (including hardened fail-closed),
         and Windows Job Object + CTRL_C_EVENT helpers.
"""
from __future__ import annotations

import ctypes
from http.server import BaseHTTPRequestHandler
import io
import json
import os
from pathlib import Path
import shlex
import signal
import socket
from socketserver import TCPServer
import stat
import subprocess
import sys
import textwrap
import threading
import time
from typing import Any

import httpx
import pytest

from csk import (
    agent_env,
    agent_native,
    agent_opencode,
    agent_run,
    cli,
    config,
    doctor,
    gateway_config,
    gateway_proxy,
    gateway_sidecar,
    live_muse,
    live_runtime,
    model_backend,
    station_host,
    station_runtime,
    station_store,
)
from csk.station_control import module_argv


class _FakeStream(io.StringIO):
    def __init__(self, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def _set_stdio_tty(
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


def _make_profile(
    tmp_path: Path,
    *,
    name: str = "dev",
    models_doc: dict[str, Any] | None = None,
) -> Path:
    src = tmp_path / f"role-{name}"
    src.mkdir(parents=True, exist_ok=True)
    (src / "agent-context.json").write_text(
        json.dumps({"schema_version": 1, "name": name, "version": "1.0.0"}),
        encoding="utf-8",
    )
    if models_doc is not None:
        (src / "agent-models.json").write_text(json.dumps(models_doc), encoding="utf-8")
    return src


def _sample_gateway_dict(
    *,
    url: str = "https://gateway.corp.example",
    auth_mode: str = "none",
    include_connect_relay: bool = True,
    provider_prefixes: dict[str, str] | None = None,
    provider_upstream_map: dict[str, str] | None = None,
    ca_bundle_path: str | None = None,
) -> dict[str, Any]:
    gw: dict[str, Any] = {
        "url": url,
        "provider_prefixes": provider_prefixes
        or {
            "anthropic": "/anthropic",
            "openai": "/openai",
            "openrouter": "/openrouter",
        },
    }
    if auth_mode == "oauth_device":
        gw["auth"] = {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "curator-gateway-cli",
            "inject_header": "x-gateway-token",
            "inject_prefix": "Bearer ",
        }
    else:
        gw["auth"] = {"mode": "none"}
    if include_connect_relay:
        gw["connect_relay"] = {
            "broker_url": "https://connect-broker.corp.example",
            "auth_username": "csk",
            "zone_header": "X-Corp-Zone",
            "zone_value": "eng-dev",
            "require_zone_echo": True,
            "login_allowed_hosts": ["auth.anthropic.com", "auth.openai.com"],
            "run_allowed_hosts": ["api.github.com"],
            "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
            "internal_no_proxy_suffixes": [".corp.example"],
        }
    if provider_upstream_map:
        gw["provider_upstream_map"] = provider_upstream_map
    if ca_bundle_path is not None:
        gw["ca_bundle_path"] = ca_bundle_path
    return gw


def _write_network_config(
    mgr: Path,
    *,
    route: str | None = "gateway",
    gateway: str | None = "corp-gw",
    gateways: dict[str, dict[str, Any]] | None = None,
    sensitive_egress: bool = False,
    defaults_harness: str | None = None,
    security_posture: str = "permissive",
) -> None:
    cfg_path = mgr / "config.json"
    if cfg_path.exists():
        doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    else:
        doc = {
            "schema_version": 10,
            "skills_root": str(mgr / "skills"),
            "projects": {},
        }
    doc["schema_version"] = 10
    doc["security_posture"] = security_posture
    net: dict[str, Any] = dict(doc.get("network", {}))
    if route is not None:
        net["route"] = route
    else:
        net.pop("route", None)
    if gateway is not None:
        net["gateway"] = gateway
    else:
        net.pop("gateway", None)
    if gateways is not None:
        net["gateways"] = gateways
    elif "gateways" not in net:
        net["gateways"] = {"corp-gw": _sample_gateway_dict()}
    net["sensitive_egress"] = sensitive_egress
    doc["network"] = net
    if defaults_harness is not None:
        doc["defaults"] = {"harness": defaults_harness}
    else:
        doc.pop("defaults", None)
    cfg_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    home = tmp_path / "user-home"
    home.mkdir(mode=0o700)
    mgr = tmp_path / "csk-home"
    mgr.mkdir(mode=0o700)
    tools = tmp_path / "tools"
    tools.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CSK_CONFIG", str(mgr / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools), os.defpath)))
    for exe_name in ("claude", "codex", "opencode", "pi", "muse", "agy"):
        if exe_name == "opencode":
            _write_exec(
                tools,
                exe_name,
                """
                import sys
                if "--version" in sys.argv[1:]:
                    print("1.18.30")
                    sys.exit(0)
                sys.exit(0)
                """,
            )
        else:
            _write_exec(tools, exe_name, "import sys\nsys.exit(0)\n")
    return mgr, home, tools


# ---------------------------------------------------------------------------
# N15: Claude station hooks + unified 0600 --settings & all 4 station callers
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="station native binding requires POSIX")
def test_n15_claude_station_hooks_compose_with_gateway_unified_settings_and_cleanup(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK

    repo = _make_git_repo(tmp_path / "station-repo")
    assert (
        cli.main(
            [
                "station",
                "create",
                "bench",
                "--agent",
                "claude_code",
                "--project",
                str(repo),
                "--profile",
                "dev",
                "--mail",
                "file-queue",
                "--debounce",
                "0",
                "--min-interval",
                "0",
            ]
        )
        == cli.EXIT_OK
    )
    station_path = station_store.station_dir(mgr, "bench")
    with station_store.database(station_path) as db:
        station_store.enqueue(db, "m1", "UNTRUSTED-MAIL-BODY", "next_turn", "file-queue", "peer")

    _write_network_config(mgr, route="gateway", gateway="corp-gw")
    receipt_file = tmp_path / "claude-observed.json"

    _write_exec(
        tools,
        "claude",
        f"""
        import json, os, shlex, stat, subprocess, sys
        from pathlib import Path
        args = sys.argv[1:]
        settings_indices = [i for i, a in enumerate(args) if a == "--settings" or a.startswith("--settings=")]
        assert len(settings_indices) == 1, args
        settings_path = Path(args[settings_indices[0] + 1])
        info = settings_path.lstat()
        settings_doc = json.loads(settings_path.read_text(encoding="utf-8"))
        hook_cmd = settings_doc["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        hook_proc = subprocess.run(
            shlex.split(hook_cmd),
            input=b'{{"hook_event_name":"SessionStart"}}',
            capture_output=True,
            check=True,
        )
        Path({str(receipt_file)!r}).write_text(json.dumps({{
            "settings_path": str(settings_path),
            "settings_mode": stat.S_IMODE(info.st_mode),
            "settings_doc": settings_doc,
            "managed_by_host": os.environ.get("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"),
            "anthropic_base_url": os.environ.get("ANTHROPIC_BASE_URL"),
            "anthropic_custom_headers": os.environ.get("ANTHROPIC_CUSTOM_HEADERS"),
            "has_mcp_config": "--mcp-config" in args,
            "hook_output": json.loads(hook_proc.stdout.decode("utf-8")),
            "station_id": os.environ.get("CSK_STATION_ID"),
        }}), encoding="utf-8")
        """,
    )

    rc = cli.main(["run", "--harness", "claude", "--station", "bench"])
    assert rc == 0
    observed = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert observed["settings_mode"] == 0o600
    assert observed["managed_by_host"] == "1"
    assert observed["anthropic_base_url"].startswith("http://127.0.0.1:")
    assert observed["anthropic_base_url"].endswith("/anthropic")
    assert observed["anthropic_custom_headers"].startswith("X-Csk-Cap: ")
    assert observed["has_mcp_config"] is True
    assert observed["station_id"] == "bench"

    # Single unified 0600 --settings contains BOTH station hooks AND gateway selector/12-proxy pins.
    settings_doc = observed["settings_doc"]
    assert set(settings_doc["hooks"].keys()) == {"SessionStart", "UserPromptSubmit", "Stop"}
    for pin_key in model_backend.CLAUDE_EMPTY_SELECTOR_PINS:
        assert settings_doc["env"][pin_key] == ""
    for proxy_key in model_backend.ALL_12_PROXY_ENV_VARS:
        assert proxy_key in settings_doc["env"]

    # Hook callback succeeded while native.lock was inherited via pass_fds and never leaked body.
    hook_ctx = observed["hook_output"]["hookSpecificOutput"]["additionalContext"]
    assert "1 new station mailbox" in hook_ctx
    assert "UNTRUSTED-MAIL-BODY" not in hook_ctx

    # Cleanup callback unlinked the temp unified --settings file on exit.
    assert not Path(observed["settings_path"]).exists()

    # Negative control: operator native_args --settings is refused deterministically.
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
        agent_run.plan(mgr, frag, native_args=["--settings", "/tmp/evil.json"], offline=True)


@pytest.mark.skipif(os.name != "posix", reason="detached station runtimes require POSIX")
def test_n15_all_four_station_callers_fail_closed_and_use_fenced_sidecar(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    repo = _make_git_repo(tmp_path / "stations-project")

    _write_network_config(mgr, route="gateway", gateway="corp-gw")
    assert (
        cli.main(["env", "config", "set", "isolation", '{"dev":{"muse":"isolated","antigravity":"isolated"}}'])
        == cli.EXIT_OK
    )
    # Ensure isolated homes exist for all harnesses tested.
    for harness in ("claude", "codex", "opencode", "muse", "agy"):
        assert cli.main(["env", "repair", "--harness", harness, "--profile", "dev"]) == cli.EXIT_OK

    def _create_station(sid: str, env_id: str, runtime: str, mail: str = "file-queue") -> tuple[Path, dict[str, Any], dict[str, Any]]:
        assert (
            cli.main(
                [
                    "station",
                    "create",
                    sid,
                    "--agent",
                    env_id,
                    "--project",
                    str(repo),
                    "--profile",
                    "dev",
                    "--runtime",
                    runtime,
                    "--mail",
                    mail,
                ]
            )
            == cli.EXIT_OK
        )
        spath = station_store.station_dir(mgr, sid)
        rec = station_store.load(spath)
        frag = agent_env.resolve_environment(mgr, env_id, "dev", repair=False)
        return spath, rec, frag

    # 1. station_runtime.Headless (claude_code)
    h_path, h_rec, h_frag = _create_station("st-headless", "claude_code", "headless-resume")
    with agent_env.home_lease(mgr, "claude_code", "dev") as lease_fd:
        # Negative test: active gateway without GatewaySession MUST fail closed gateway_session_required.
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            station_runtime.Headless(h_rec, h_frag, h_path, lease_fd)
        assert exc_info.value.code == "gateway_session_required"

        # Positive control: acquires fenced gateway_sidecar (python -I -m csk.gateway_sidecar).
        headless = station_runtime.Headless(h_rec, h_frag, h_path, lease_fd, auto_acquire_gateway=True)
        try:
            assert headless.gateway_session is not None
            assert headless._gateway_lease is not None
            assert "-I" in headless._gateway_lease.client.argv
            assert "csk.gateway_sidecar" in headless._gateway_lease.client.argv
            assert headless.env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
            assert headless.env["ANTHROPIC_BASE_URL"] == f"{headless.gateway_session.proxy_url}/anthropic"
            assert "--settings" in headless.base
            settings_file = Path(headless.base[headless.base.index("--settings") + 1])
            assert settings_file.is_file()
            sidecar_client = headless._gateway_lease.client
            sid = headless.gateway_session.session_id
            inspected = sidecar_client.inspect(sid)
            assert inspected["session"]["state"] == "bound"
        finally:
            assert headless.stop() is True
        # Cleanup callback removed temp --settings file and sidecar lease was released.
        assert not settings_file.exists()
        assert headless._gateway_lease is None

    # 2. live_runtime.LiveSession (codex_cli) + AgySession (antigravity)
    l_path, l_rec, l_frag = _create_station("st-live", "codex_cli", "codex-app-server")
    with agent_env.home_lease(mgr, "codex_cli", "dev") as lease_fd:
        live_no_gw = live_runtime.LiveSession(l_rec, l_frag, l_path, lease_fd)
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            live_no_gw._launch(None)
        assert exc_info.value.code == "gateway_session_required"

        # Positive control with fenced sidecar via StationGatewayLease.
        gw_lease = station_runtime.StationGatewayLease.acquire(mgr, l_rec)
        assert gw_lease is not None
        try:
            live_ok = live_runtime.LiveSession(
                l_rec, l_frag, l_path, lease_fd, gateway_session=gw_lease.session
            )
            captured_popen: dict[str, Any] = {}
            orig_popen = live_runtime.subprocess.Popen

            class _StopAfterCapture(RuntimeError):
                pass

            def _capture_popen(cmd: Any, **kwargs: Any) -> Any:
                if "app-server" not in list(cmd):
                    return orig_popen(cmd, **kwargs)
                captured_popen["cmd"] = list(cmd)
                captured_popen["env"] = dict(kwargs["env"])
                raise _StopAfterCapture("captured")

            live_runtime.subprocess.Popen = _capture_popen  # type: ignore[assignment]
            try:
                with pytest.raises(_StopAfterCapture):
                    live_ok._launch(None)
            finally:
                live_runtime.subprocess.Popen = orig_popen  # type: ignore[assignment]
                live_ok.stop()

            assert 'model_provider="csk_gateway"' in captured_popen["cmd"]
            assert captured_popen["env"]["CSK_GATEWAY_CAP"] == gw_lease.session.proxy_cap
            assert captured_popen["env"]["HTTPS_PROXY"].startswith("http://cap:")
        finally:
            gw_lease.release()

    # AgySession fails closed gateway_session_required on start() without session.
    a_path, a_rec, a_frag = _create_station("st-agy", "antigravity", "agy-stream-json", mail="none")
    with agent_env.home_lease(mgr, "antigravity", "dev") as lease_fd:
        agy_no_gw = live_runtime.AgySession(a_rec, a_frag, a_path, lease_fd)
        with pytest.raises(station_store.StationError, match=r"^gateway_session_required$"):
            agy_no_gw.start()

    # 3. agent_opencode.OpenCodeServer (opencode-server)
    oc_path, oc_rec, oc_frag = _create_station("st-opencode", "opencode", "opencode-server", mail="file-queue")
    with agent_env.home_lease(mgr, "opencode", "dev") as lease_fd:
        # Negative test: fails closed without GatewaySession.
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            agent_opencode.OpenCodeServer(oc_rec, oc_frag, oc_path, lease_fd)
        assert exc_info.value.code == "gateway_session_required"

        # Positive control: acquires fenced sidecar, preserves len(cmd)==1, NO --standalone, merges csk-mail!
        server = agent_opencode.OpenCodeServer(oc_rec, oc_frag, oc_path, lease_fd, auto_acquire_gateway=True)
        try:
            assert server.gateway_session is not None
            assert server.cmd[1:] == ["serve", "--hostname", "127.0.0.1", "--port", "0"]
            assert "--standalone" not in server.cmd
            oc_cfg = json.loads(server.env["OPENCODE_CONFIG_CONTENT"])
            assert "csk-mail" in oc_cfg["mcp"]
            assert "openai" in oc_cfg["provider"]
            assert "anthropic" in oc_cfg["provider"]
            assert oc_cfg["provider"]["openai"]["api"] == f"{server.gateway_session.proxy_url}/openai"
            assert oc_cfg["provider"]["openai"]["headers"]["X-Csk-Cap"] == server.gateway_session.proxy_cap
            assert "OPENCODE_EXPERIMENTAL_WEBSOCKETS" not in server.env
        finally:
            assert server.stop() is True
        assert server._gateway_lease is None

    # 4. live_muse.MuseSession (muse-msp)
    m_path, m_rec, m_frag = _create_station("st-muse", "muse", "muse-msp", mail="none")
    with agent_env.home_lease(mgr, "muse", "dev") as lease_fd:
        # Negative test 1: without GatewaySession -> fails closed gateway_session_required.
        muse_no_gw = live_muse.MuseSession(m_rec, m_frag, m_path, lease_fd)
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            muse_no_gw._launch(None)
        assert exc_info.value.code == "gateway_session_required"

        # Negative test 2: WITH fenced GatewaySession -> fails closed gateway_harness_unsupported (Wave A deny).
        gw_lease = station_runtime.StationGatewayLease.acquire(mgr, m_rec)
        assert gw_lease is not None
        try:
            muse_with_gw = live_muse.MuseSession(
                m_rec, m_frag, m_path, lease_fd, gateway_session=gw_lease.session
            )
            with pytest.raises(model_backend.ModelBackendError) as mb_exc:
                muse_with_gw._launch(None)
            assert mb_exc.value.code == "gateway_harness_unsupported"
            muse_with_gw.stop()
        finally:
            gw_lease.release()


@pytest.mark.skipif(os.name != "posix", reason="station host requires POSIX")
def test_n15_station_host_sidecar_lifecycle_and_wave_a_gui_refusal(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    repo = _make_git_repo(tmp_path / "gui-repo")

    _write_network_config(mgr, route="gateway", gateway="corp-gw")

    # Wave A Desktop GUI refusal: gui station under active gateway MUST refuse gateway_gui_unsupported.
    assert (
        cli.main(
            [
                "station",
                "create",
                "gui-st",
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
    gui_path = station_store.station_dir(mgr, "gui-st")
    gui_rec = station_store.load(gui_path)
    gui_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)

    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_runtime.StationGatewayLease.acquire(mgr, gui_rec)
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_runtime.make_runtime(gui_rec, gui_frag, gui_path, -1)
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_host.serve(gui_path, io.BytesIO())

    # Station host acquires fenced sidecar for CLI station and releases it on startup error.
    assert (
        cli.main(
            [
                "station",
                "create",
                "cli-st",
                "--agent",
                "claude_code",
                "--project",
                str(repo),
                "--profile",
                "dev",
                "--runtime",
                "headless-resume",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    cli_path = station_store.station_dir(mgr, "cli-st")
    observed_sidecar: dict[str, Any] = {}
    orig_acquire = station_runtime.StationGatewayLease.acquire

    def _spy_acquire(cls: type[station_runtime.StationGatewayLease], *args: Any, **kwargs: Any) -> Any:
        lease = orig_acquire(*args, **kwargs)
        observed_sidecar["lease"] = lease
        return lease

    class _FakeRunner:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            observed_sidecar["passed_session"] = kwargs.get("gateway_session")

        def start(self) -> None:
            raise station_store.StationError("simulated_start_failure")

        def stop(self) -> bool:
            return True

    monkeypatch.setattr(station_runtime.StationGatewayLease, "acquire", classmethod(_spy_acquire))
    monkeypatch.setattr(station_host, "make_runtime", lambda *a, **kw: _FakeRunner(*a, **kw))
    with pytest.raises(station_store.StationError, match=r"^simulated_start_failure$"):
        station_host.serve(cli_path, io.BytesIO())

    assert observed_sidecar["lease"] is not None
    assert observed_sidecar["passed_session"] == observed_sidecar["lease"].session
    # Sidecar lease was released cleanly even when runner.start() failed.
    assert observed_sidecar["lease"]._released is True

    # Positive control: gui station in direct mode does NOT raise gateway_gui_unsupported.
    _write_network_config(mgr, route="direct", gateway=None, sensitive_egress=False)
    assert station_runtime.StationGatewayLease.acquire(mgr, gui_rec) is None


# ---------------------------------------------------------------------------
# N16: profile.providers mapping, --gateway direct locks vs sensitive_egress,
#      overlay composition, and defaults.harness interactive TTY cascade
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="launch planning requires POSIX managed homes")
def test_n16_profile_providers_mapped_vs_unmapped_network_route_conflict(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_env
    mapped_src = _make_profile(
        tmp_path,
        name="mapped-prof",
        models_doc={
            "schema_version": 1,
            "providers": {
                "codex_cli": {
                    "corp": {
                        "endpoint": "https://api.openai.com/v1",
                        "env_name": "CORP_PROVIDER_KEY",
                        "models": ["gpt-5.4"],
                    }
                }
            },
        },
    )
    unmapped_src = _make_profile(
        tmp_path,
        name="unmapped-prof",
        models_doc={
            "schema_version": 1,
            "providers": {
                "codex_cli": {
                    "rogue": {
                        "endpoint": "https://rogue.external.example/v1",
                        "env_name": "CORP_PROVIDER_KEY",
                        "models": ["rogue-1"],
                    }
                }
            },
        },
    )
    assert cli.main(["profile", "install", str(mapped_src)]) == cli.EXIT_OK
    assert cli.main(["profile", "install", str(unmapped_src)]) == cli.EXIT_OK
    assert cli.main(["env", "config", "set", "passable_env_names", '["CORP_PROVIDER_KEY"]']) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "codex", "--profile", "mapped-prof"]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "codex", "--profile", "unmapped-prof"]) == cli.EXIT_OK
    capsys.readouterr()

    _write_network_config(mgr, route="gateway", gateway="corp-gw")
    monkeypatch.setenv("CORP_PROVIDER_KEY", "provider-secret-value")

    # Negative test: unmapped external provider URL fails closed deterministically with network_route_conflict.
    rc_bad = cli.main(["run", "--harness", "codex", "--profile", "unmapped-prof", "--check"])
    err_bad = capsys.readouterr().err
    assert rc_bad == cli.EXIT_POLICY
    assert err_bad.strip().splitlines()[-1].startswith("network_route_conflict")

    unmapped_frag = agent_env.resolve_environment(mgr, "codex_cli", "unmapped-prof", repair=False)
    fake_session = gateway_sidecar.GatewaySession(
        session_id="gw-test-1",
        gateway_id="corp-gw",
        idempotency_token="idem-1",
        holder_pid=os.getpid(),
        proxy_port=45123,
        proxy_url="http://127.0.0.1:45123",
        capability_header="X-Csk-Cap",
        proxy_cap="a" * 64,
        connect_port=None,
        connect_url=None,
        connect_cap=None,
        connect_auth_mode="none",
        sidecar_pid=os.getpid(),
        state="bound",
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        agent_run.launch_plan(mgr, unmapped_frag, gateway_session=fake_session)
    assert exc_info.value.code == "network_route_conflict"

    # Positive control: mapped canonical OpenAI URL succeeds in both --check and live launch_plan().
    rc_ok = cli.main(["run", "--harness", "codex", "--profile", "mapped-prof", "--check", "--json"])
    out_ok = capsys.readouterr()
    assert rc_ok == cli.EXIT_OK, out_ok.err
    payload = json.loads(out_ok.out)
    assert payload["route"] == "gateway"
    assert payload["symbolic_binding"]["mapped_providers"] == ["corp"]

    mapped_frag = agent_env.resolve_environment(mgr, "codex_cli", "mapped-prof", repair=False)
    argv_live, env_live = agent_run.launch_plan(
        mgr,
        mapped_frag,
        gateway_session=fake_session,
        codex_help_probe=lambda _exe: "",
    )
    assert any('model_providers.corp.base_url="http://127.0.0.1:45123/openai/v1"' == tok for tok in argv_live)
    assert env_live["CORP_PROVIDER_KEY"] == "provider-secret-value"
    assert env_live["CSK_GATEWAY_CAP"] == "a" * 64


@pytest.mark.skipif(os.name != "posix", reason="launch planning requires POSIX managed homes")
def test_n16_gateway_direct_sensitive_egress_vs_system_policy_lock(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    capsys.readouterr()

    # 1. Unlocked sensitive_egress=true + --gateway direct -> network_route_conflict.
    _write_network_config(mgr, route="gateway", gateway="corp-gw", sensitive_egress=True)
    rc_sens = cli.main(["run", "--harness", "claude", "--profile", "dev", "--gateway", "direct", "--check"])
    err_sens = capsys.readouterr().err
    assert rc_sens == cli.EXIT_POLICY
    assert err_sens.strip().startswith("network_route_conflict")

    # 2. Locked System Policy (network.gateway) + --gateway direct -> policy_widening_forbidden.
    _write_network_config(mgr, route="gateway", gateway="corp-gw", sensitive_egress=False)
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.gateway", "network.route"],
                "network": {
                    "route": "gateway",
                    "gateway": "corp-gw",
                    "gateways": {
                        "corp-gw": _sample_gateway_dict(),
                        "other-gw": _sample_gateway_dict(url="https://other.corp.example"),
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    rc_lock_direct = cli.main(["run", "--harness", "claude", "--profile", "dev", "--gateway", "direct", "--check"])
    err_lock_direct = capsys.readouterr().err
    assert rc_lock_direct == cli.EXIT_POLICY
    assert err_lock_direct.strip().startswith("policy_widening_forbidden")

    # Locked System Policy + switching to another gateway -> policy_widening_forbidden.
    rc_lock_other = cli.main(["run", "--harness", "claude", "--profile", "dev", "--gateway", "other-gw", "--check"])
    err_lock_other = capsys.readouterr().err
    assert rc_lock_other == cli.EXIT_POLICY
    assert err_lock_other.strip().startswith("policy_widening_forbidden")

    # 3. Positive control: unlocked, sensitive_egress=false -> --gateway direct succeeds.
    sys_cfg.unlink()
    _write_network_config(mgr, route="gateway", gateway="corp-gw", sensitive_egress=False)
    rc_ok = cli.main(["run", "--harness", "claude", "--profile", "dev", "--gateway", "direct", "--check", "--json"])
    out_ok = capsys.readouterr()
    assert rc_ok == cli.EXIT_OK, out_ok.err
    assert json.loads(out_ok.out)["route"] == "direct"


@pytest.mark.skipif(os.name != "posix", reason="overlay composition requires POSIX managed homes")
def test_n16_overlay_composition_preserves_gateway_binding(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_env
    base_src = _make_profile(tmp_path, name="base-gw")
    overlay_src = tmp_path / "overlay-pkg"
    overlay_src.mkdir()
    (overlay_src / "context").mkdir()
    (overlay_src / "context" / "overlay.md").write_text("Overlay rules.\n", encoding="utf-8")
    (overlay_src / "agent-context.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "name": "extra-ov",
                "version": "1.0.0",
                "context": {
                    "modules": [
                        {
                            "path": "overlay.md",
                            "class": "system",
                            "environments": ["claude_code"],
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )

    assert cli.main(["profile", "install", str(base_src)]) == cli.EXIT_OK
    assert cli.main(["profile", "compose", "add", "base-gw", str(overlay_src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "base-gw"]) == cli.EXIT_OK
    capsys.readouterr()

    _write_network_config(mgr, route="gateway", gateway="corp-gw")
    rc = cli.main(["run", "--harness", "claude", "--profile", "base-gw", "--check", "--json"])
    out = capsys.readouterr()
    assert rc == cli.EXIT_OK, out.err
    payload = json.loads(out.out)
    assert payload["profile"] == "base-gw"
    assert payload["route"] == "gateway"
    assert payload["gateway"] == "corp-gw"

    # Live realization with overlay preserves BOTH system prompt overlay AND full gateway binding.
    frag = agent_env.resolve_environment(mgr, "claude_code", "base-gw", repair=False)
    gw_session = gateway_sidecar.GatewaySession(
        session_id="gw-ov-1",
        gateway_id="corp-gw",
        idempotency_token="idem-ov",
        holder_pid=os.getpid(),
        proxy_port=45999,
        proxy_url="http://127.0.0.1:45999",
        capability_header="X-Csk-Cap",
        proxy_cap="b" * 64,
        connect_port=45998,
        connect_url="http://127.0.0.1:45998",
        connect_cap="c" * 64,
        connect_auth_mode="capability",
        sidecar_pid=os.getpid(),
        state="bound",
    )
    cleanups: list[Any] = []
    try:
        argv, env = agent_run.launch_plan(mgr, frag, gateway_session=gw_session, cleanup_callbacks=cleanups)
        assert "--append-system-prompt-file" in argv
        assert "--settings" in argv
        assert env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
        assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:45999/anthropic"
    finally:
        agent_run._run_cleanup_callbacks(cleanups)


@pytest.mark.skipif(os.name != "posix", reason="CLI csk run requires POSIX managed homes")
def test_n16_defaults_harness_interactive_tty_cascade_vs_non_tty_refusal(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    for h in ("claude", "codex", "pi"):
        assert cli.main(["env", "repair", "--harness", h, "--profile", "dev"]) == cli.EXIT_OK
    proj = tmp_path / "proj-alpha"
    proj.mkdir(mode=0o700)
    assert cli.main(["project", "add", "alpha", str(proj)]) == cli.EXIT_OK
    assert cli.main(["project", "set", "alpha", "--profile", "dev", "--harness", "codex"]) == cli.EXIT_OK
    capsys.readouterr()

    # Configure defaults.harness = "pi" while project alpha has default_harness = "codex".
    _write_network_config(mgr, route="direct", gateway=None, gateways={}, defaults_harness="pi")

    def _run_with_tty(
        argv: list[str],
        *,
        stdin_tty: bool,
        stdout_tty: bool,
        stderr_tty: bool,
        ci_val: str | None = None,
    ) -> tuple[int, str, str]:
        _set_stdio_tty(monkeypatch, stdin_tty=stdin_tty, stdout_tty=stdout_tty, stderr_tty=stderr_tty)
        if ci_val is not None:
            monkeypatch.setenv("CI", ci_val)
        rc_val = cli.main(argv)
        out_stream = sys.stdout
        err_stream = sys.stderr
        assert isinstance(out_stream, _FakeStream) and isinstance(err_stream, _FakeStream)
        return rc_val, out_stream.getvalue(), err_stream.getvalue()

    # 1. Negative tests: ANY non-TTY stream, CI env, --non-interactive, or --no-defaults
    #    MUST refuse deterministically with missing_required_selector (EXIT_USAGE).
    for label, s_in, s_out, s_err, extra_flags, ci_val in (
        ("non_tty_stdin", False, True, True, [], None),
        ("non_tty_stdout", True, False, True, [], None),
        ("non_tty_stderr", True, True, False, [], None),
        ("ci_env_in_tty", True, True, True, [], "1"),
        ("non_interactive_in_tty", True, True, True, ["--non-interactive"], None),
        ("no_defaults_in_tty", True, True, True, ["--no-defaults"], None),
    ):
        rc, _, err = _run_with_tty(
            ["run", "alpha", "--check", *extra_flags],
            stdin_tty=s_in,
            stdout_tty=s_out,
            stderr_tty=s_err,
            ci_val=ci_val,
        )
        assert rc == cli.EXIT_USAGE, (label, rc, err)
        assert err.strip().startswith("missing_required_selector"), (label, err)

    # Positive control: explicit --harness works even in non-TTY + CI!
    rc_cli, out_cli, err_cli = _run_with_tty(
        ["run", "alpha", "--harness", "claude", "--check", "--json"],
        stdin_tty=False,
        stdout_tty=False,
        stderr_tty=False,
        ci_val="1",
    )
    assert rc_cli == cli.EXIT_OK, err_cli
    assert json.loads(out_cli)["environment"] == "claude_code"

    # 2. Interactive operator TTY Step 2: project.default_harness ("codex") beats defaults.harness ("pi").
    rc_proj, out_proj, err_proj = _run_with_tty(
        ["run", "alpha", "--check", "--json"],
        stdin_tty=True,
        stdout_tty=True,
        stderr_tty=True,
    )
    assert rc_proj == cli.EXIT_OK, err_proj
    assert json.loads(out_proj)["environment"] == "codex_cli"

    # 3. Interactive operator TTY Step 3: defaults.harness ("pi") when outside project alpha.
    other_dir = tmp_path / "unregistered"
    other_dir.mkdir(mode=0o700)
    monkeypatch.chdir(other_dir)
    rc_def, out_def, err_def = _run_with_tty(
        ["run", "--profile", "dev", "--check", "--json"],
        stdin_tty=True,
        stdout_tty=True,
        stderr_tty=True,
    )
    assert rc_def == cli.EXIT_OK, err_def
    assert json.loads(out_def)["environment"] == "pi"

    # 4. Interactive operator TTY Step 4: single installed harness in PATH works in standard/permissive
    #    posture, and is REFUSED in hardened posture or when multiple harnesses exist in PATH.
    _write_network_config(mgr, route="direct", gateway=None, gateways={}, defaults_harness=None, security_posture="permissive")
    # Multiple harnesses currently in tools -> refused missing_required_selector.
    rc_multi, _, err_multi = _run_with_tty(
        ["run", "--profile", "dev", "--check"],
        stdin_tty=True,
        stdout_tty=True,
        stderr_tty=True,
    )
    assert rc_multi == cli.EXIT_USAGE
    assert err_multi.strip().startswith("missing_required_selector")

    # Narrow PATH to ONLY a single supported harness (`pi`) -> succeeds in permissive posture!
    solo_tools = tmp_path / "solo-tools"
    _write_exec(solo_tools, "pi", "import sys\nsys.exit(0)\n")
    monkeypatch.setenv("PATH", str(solo_tools))
    rc_solo, out_solo, err_solo = _run_with_tty(
        ["run", "--profile", "dev", "--check", "--json"],
        stdin_tty=True,
        stdout_tty=True,
        stderr_tty=True,
    )
    assert rc_solo == cli.EXIT_OK, err_solo
    assert json.loads(out_solo)["environment"] == "pi"

    # In hardened posture, Step 4 single-harness fallback is REFUSED with missing_required_selector!
    _write_network_config(mgr, route="direct", gateway=None, gateways={}, defaults_harness=None, security_posture="hardened")
    rc_hard, _, err_hard = _run_with_tty(
        ["run", "--profile", "dev", "--check"],
        stdin_tty=True,
        stdout_tty=True,
        stderr_tty=True,
    )
    assert rc_hard == cli.EXIT_USAGE
    assert err_hard.strip().startswith("missing_required_selector")


# ---------------------------------------------------------------------------
# N19: Secret hygiene scan & 0-socket / 0-network / 0-spawn offline --check
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="CLI csk run requires POSIX managed homes")
def test_n19_offline_check_zero_sockets_zero_network_zero_spawns_and_zero_secrets(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    for harness in ("claude", "codex", "opencode", "pi"):
        assert cli.main(["env", "repair", "--harness", harness, "--profile", "dev"]) == cli.EXIT_OK
    capsys.readouterr()

    # Configure oauth_device gateway with connect_relay and write a non-secret .epoch file.
    _write_network_config(
        mgr,
        route="gateway",
        gateway="corp-gw",
        gateways={"corp-gw": _sample_gateway_dict(auth_mode="oauth_device", include_connect_relay=True)},
    )
    sentinel_access = "csk_sentinel_access_secret_ZXQ9981"
    sentinel_refresh = "csk_sentinel_refresh_secret_PLM4420"
    monkeypatch.setenv("ANTHROPIC_API_KEY", sentinel_access)
    monkeypatch.setenv("OPENAI_API_KEY", sentinel_refresh)

    # Plant tripwires: ANY socket, network call, or subprocess spawn during --check fails immediately!
    def _forbid_socket(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("offline --check must NOT open any socket")

    def _forbid_spawn(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("offline --check must NOT spawn any subprocess")

    def _forbid_http(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("offline --check must NOT make any HTTP call")

    monkeypatch.setattr(socket, "socket", _forbid_socket)
    monkeypatch.setattr(subprocess, "Popen", _forbid_spawn)
    monkeypatch.setattr(subprocess, "run", _forbid_spawn)
    monkeypatch.setattr(httpx, "Client", _forbid_http)
    monkeypatch.setattr(httpx, "AsyncClient", _forbid_http)

    for harness in ("claude", "codex", "opencode", "pi"):
        rc = cli.main(["run", "--harness", harness, "--profile", "dev", "--check", "--json"])
        captured = capsys.readouterr()
        assert rc == cli.EXIT_OK, (harness, captured.err)
        assert sentinel_access not in captured.out and sentinel_access not in captured.err
        assert sentinel_refresh not in captured.out and sentinel_refresh not in captured.err
        payload = json.loads(captured.out)
        assert payload["route"] == "gateway"
        assert payload["gateway"] == "corp-gw"
        assert payload["symbolic_binding"]["proxy_url"] == "http://127.0.0.1:<p1>"

        # Also inspect agent_run.plan() directly for zero leaked secrets or real ports.
        frag = agent_env.resolve_environment(mgr, payload["environment"], "dev", repair=False)
        planned = agent_run.plan(mgr, frag, offline=True)
        dumped = json.dumps({"argv": list(planned.argv), "env": planned.env})
        assert sentinel_access not in dumped
        assert sentinel_refresh not in dumped

    # Offline doctor check also leaks 0 tokens and makes 0 sockets/spawns.
    rc_doc = cli.main(["doctor", "--json"])
    doc_out = capsys.readouterr()
    assert rc_doc == cli.EXIT_OK, doc_out.err
    assert json.loads(doc_out.out)["ok"] is True
    assert sentinel_access not in doc_out.out and sentinel_refresh not in doc_out.out

    # Scan managed homes and manager root for any leaked sentinel secret.
    for path in mgr.rglob("*"):
        if path.is_file() and not path.is_symlink():
            blob = path.read_bytes()
            assert sentinel_access.encode() not in blob, path
            assert sentinel_refresh.encode() not in blob, path


@pytest.mark.skipif(os.name != "posix", reason="live foreground proxy requires POSIX")
def test_n19_live_run_injects_token_upstream_with_zero_child_or_disk_leaks(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK

    sentinel_corp_token = "csk_corp_upstream_only_tok_771199"
    upstream_seen: dict[str, Any] = {}

    class _UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return None

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            upstream_seen["path"] = self.path
            upstream_seen["auth"] = self.headers.get("X-Gateway-Token")
            upstream_seen["cap"] = self.headers.get("X-Csk-Cap")
            upstream_seen["body"] = body.decode("utf-8")
            # Echo back token inside response to verify streaming redactor scrubs it!
            reply = json.dumps({"ok": True, "echo": sentinel_corp_token}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    server = TCPServer(("127.0.0.1", 0), _UpstreamHandler)
    up_port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        _write_network_config(
            mgr,
            route="gateway",
            gateway="corp-gw",
            gateways={
                "corp-gw": _sample_gateway_dict(
                    url="https://gateway.corp.example",
                    auth_mode="oauth_device",
                    include_connect_relay=False,
                )
            },
        )
        # Patch ReverseProxyConfig.from_gateway_profile to point upstream at local HTTP test server
        # and inject StaticTokenProvider carrying the sentinel token (never exposed to child!).
        orig_from_profile = gateway_proxy.ReverseProxyConfig.from_gateway_profile

        def _local_from_profile(cls: Any, profile: Any, **kwargs: Any) -> Any:
            cfg = orig_from_profile(profile, **kwargs)
            return gateway_proxy.ReverseProxyConfig(
                upstream_base_url=f"http://127.0.0.1:{up_port}",
                provider_prefixes=cfg.provider_prefixes,
                blocked_agent_path_prefixes=cfg.blocked_agent_path_prefixes,
                capability_header=cfg.capability_header,
                auth_mode="oauth_device",
                auth_inject_header="x-gateway-token",
                auth_inject_prefix="Bearer ",
                extra_headers=cfg.extra_headers,
                epoch_file=cfg.epoch_file,
            )

        monkeypatch.setattr(
            gateway_proxy.ReverseProxyConfig, "from_gateway_profile", classmethod(_local_from_profile)
        )
        orig_sup_init = agent_run._InProcessGatewaySupervisor.__init__

        def _inject_token_sup(self: Any, *args: Any, **kwargs: Any) -> None:
            kwargs["token_provider"] = gateway_proxy.StaticTokenProvider(sentinel_corp_token)
            orig_sup_init(self, *args, **kwargs)

        monkeypatch.setattr(agent_run._InProcessGatewaySupervisor, "__init__", _inject_token_sup)

        child_out = tmp_path / "child-report.json"
        _write_exec(
            tools,
            "claude",
            f"""
            import json, os, sys, urllib.request
            from pathlib import Path
            base = os.environ["ANTHROPIC_BASE_URL"]
            hdr_name, _, hdr_val = os.environ["ANTHROPIC_CUSTOM_HEADERS"].partition(":")
            req = urllib.request.Request(
                base + "/v1/messages",
                data=b'{{"hello":"world"}}',
                headers={{hdr_name.strip(): hdr_val.strip(), "Content-Type": "application/json"}},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = resp.read().decode("utf-8")
            settings_path = sys.argv[sys.argv.index("--settings") + 1]
            settings_text = Path(settings_path).read_text(encoding="utf-8")
            Path({str(child_out)!r}).write_text(json.dumps({{
                "argv": sys.argv,
                "env": dict(os.environ),
                "settings_path": settings_path,
                "settings_text": settings_text,
                "response_body": body,
            }}), encoding="utf-8")
            """,
        )

        rc = cli.main(["run", "--harness", "claude", "--profile", "dev"])
        assert rc == 0

        # Positive control: upstream received injected corporate token and NEVER received X-Csk-Cap!
        assert upstream_seen["path"] == "/anthropic/v1/messages"
        assert upstream_seen["auth"] == f"Bearer {sentinel_corp_token}"
        assert upstream_seen["cap"] is None

        # Zero leaks in child argv, env, --settings, response body (KMP redacted!), or managed homes.
        report_text = child_out.read_text(encoding="utf-8")
        assert sentinel_corp_token not in report_text
        report = json.loads(report_text)
        assert "[REDACTED]" in report["response_body"]
        assert not Path(report["settings_path"]).exists()
        for path in mgr.rglob("*"):
            if path.is_file() and not path.is_symlink():
                assert sentinel_corp_token.encode() not in path.read_bytes(), path
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# N20: Foreground supervised main-thread Popen, SIG_DFL, single SIGINT,
#      pass_fds (home_lease + native.lock), process-lease -> child.pid,
#      Linux setpriv & Windows Job Object
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal disposition and process groups")
def test_n20_foreground_supervised_popen_sig_dfl_single_sigint_and_sigterm(
    tmp_path: Path,
) -> None:
    # Run inside a fresh child session so sending SIGINT to the process group never touches pytest!
    child_script = tmp_path / "child.py"
    child_script.write_text(
        textwrap.dedent(
            """
            import json, os, signal, sys, time
            from pathlib import Path

            sigint_before = signal.getsignal(signal.SIGINT)
            sigquit_before = signal.getsignal(signal.SIGQUIT)
            count = 0
            kb_caught = False

            # Confirm SIG_DFL was inherited from OS (Python installs default_int_handler iff OS
            # SIGINT was SIG_DFL; if OS SIGINT were SIG_IGN, Python leaves signal.getsignal(SIGINT) == SIG_IGN!).
            assert sigint_before is signal.default_int_handler, repr(sigint_before)
            assert sigquit_before == signal.SIG_DFL, repr(sigquit_before)

            try:
                # Report readiness inside the try block: the driver sends SIGINT as
                # soon as it sees the file, and it must land in this handler.
                Path(sys.argv[1]).write_text("ready", encoding="utf-8")
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    time.sleep(0.05)
            except KeyboardInterrupt:
                kb_caught = True
                count += 1
                # Give a brief window to prove NO duplicate second SIGINT is delivered!
                time.sleep(0.15)

            Path(sys.argv[2]).write_text(json.dumps({
                "pid": os.getpid(),
                "pgrp": os.getpgrp(),
                "sigint_was_default": sigint_before is signal.default_int_handler,
                "sigquit_was_sig_dfl": sigquit_before == signal.SIG_DFL,
                "keyboard_interrupt_caught": kb_caught,
                "sigint_count": count,
            }), encoding="utf-8")
            sys.exit(42)
            """
        ),
        encoding="utf-8",
    )

    term_script = tmp_path / "term-child.py"
    term_script.write_text(
        textwrap.dedent(
            """
            import sys, time
            from pathlib import Path
            Path(sys.argv[1]).write_text("ready", encoding="utf-8")
            time.sleep(10)
            """
        ),
        encoding="utf-8",
    )

    driver = tmp_path / "driver.py"
    result_file = tmp_path / "n20-result.json"
    driver.write_text(
        textwrap.dedent(
            f"""
            import json, os, signal, sys, threading, time
            from pathlib import Path
            from csk import agent_run

            tmp = Path({str(tmp_path)!r})
            ready = tmp / "child-ready"
            obs = tmp / "child-obs.json"
            cleaned = []

            def _send_pgroup_sigint() -> None:
                deadline = time.monotonic() + 5.0
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                # Simulate TTY Ctrl-C delivering SIGINT to the entire foreground process group.
                os.killpg(os.getpgrp(), signal.SIGINT)

            prev_int = signal.getsignal(signal.SIGINT)
            prev_quit = signal.getsignal(signal.SIGQUIT)
            prev_term = signal.getsignal(signal.SIGTERM)
            sender = threading.Thread(target=_send_pgroup_sigint, daemon=True)
            sender.start()

            spawned_pids = []
            rc = agent_run._run_supervised_foreground(
                [sys.executable, {str(child_script)!r}, str(ready), str(obs)],
                os.environ,
                cwd=tmp,
                on_spawn=lambda pid: spawned_pids.append(pid),
                cleanup_callbacks=[lambda: cleaned.append("ran")],
            )
            sender.join(timeout=3)

            # Also verify SIGTERM forwarding returns exact 128 + SIGTERM (143).
            term_ready = tmp / "term-ready"

            def _send_parent_sigterm() -> None:
                deadline = time.monotonic() + 5.0
                while not term_ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                os.kill(os.getpid(), signal.SIGTERM)

            t_sender = threading.Thread(target=_send_parent_sigterm, daemon=True)
            t_sender.start()
            rc_term = agent_run._run_supervised_foreground(
                [sys.executable, {str(term_script)!r}, str(term_ready)],
                os.environ,
                cwd=tmp,
            )
            t_sender.join(timeout=3)

            child_obs = json.loads(obs.read_text(encoding="utf-8"))
            Path({str(result_file)!r}).write_text(json.dumps({{
                "parent_pid": os.getpid(),
                "parent_pgrp": os.getpgrp(),
                "spawned_pids": spawned_pids,
                "rc": rc,
                "rc_term": rc_term,
                "cleaned": cleaned,
                "handlers_restored": (
                    signal.getsignal(signal.SIGINT) == prev_int
                    and signal.getsignal(signal.SIGQUIT) == prev_quit
                    and signal.getsignal(signal.SIGTERM) == prev_term
                ),
                "child": child_obs,
            }}), encoding="utf-8")
            """
        ),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(driver)],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        start_new_session=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    data = json.loads(result_file.read_text(encoding="utf-8"))

    # Child ran in the EXACT same foreground process group (NO start_new_session / tcsetpgrp).
    assert data["child"]["pgrp"] == data["parent_pgrp"]
    assert data["spawned_pids"] == [data["child"]["pid"]]
    assert data["child"]["pid"] != data["parent_pid"]
    # Child inherited SIG_DFL for SIGINT and SIGQUIT (never SIG_IGN!).
    assert data["child"]["sigint_was_default"] is True
    assert data["child"]["sigquit_was_sig_dfl"] is True
    # Single SIGINT delivery triggered KeyboardInterrupt cleanly without killing supervisor.
    assert data["child"]["keyboard_interrupt_caught"] is True
    assert data["child"]["sigint_count"] == 1
    assert data["rc"] == 42
    # Cleanup ran and original signal handlers were restored.
    assert data["cleaned"] == ["ran"]
    assert data["handlers_restored"] is True
    # SIGTERM forwarded to child returned exact 128 + SIGTERM.
    assert data["rc_term"] == 128 + int(signal.SIGTERM)


@pytest.mark.skipif(os.name != "posix", reason="pass_fds and process-lease require POSIX")
def test_n20_pass_fds_home_lease_native_lock_and_process_lease_child_pid(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    repo = _make_git_repo(tmp_path / "lease-repo")
    assert (
        cli.main(
            [
                "station",
                "create",
                "lease-st",
                "--agent",
                "claude_code",
                "--project",
                str(repo),
                "--profile",
                "dev",
                "--mail",
                "file-queue",
            ]
        )
        == cli.EXIT_OK
    )
    _write_network_config(mgr, route="gateway", gateway="corp-gw")

    state_dir = agent_env._state(mgr, "dev", "claude_code")
    home_lease_path = state_dir / "lease"
    process_lease_path = state_dir / "process-lease.json"
    native_lock_path = station_store.station_dir(mgr, "lease-st") / "native.lock"
    child_receipt = tmp_path / "lease-child.json"

    _write_exec(
        tools,
        "claude",
        f"""
        import fcntl, json, os, time
        from pathlib import Path

        home_lease_path = Path({str(home_lease_path)!r})
        native_lock_path = Path({str(native_lock_path)!r})
        proc_lease_path = Path({str(process_lease_path)!r})

        # Wait briefly for parent supervisor on_spawn -> bind_process(child.pid) to commit.
        deadline = time.monotonic() + 5.0
        bound_pid = None
        bound_holder = None
        while time.monotonic() < deadline:
            if proc_lease_path.exists():
                doc = json.loads(proc_lease_path.read_text(encoding="utf-8"))
                rec = doc["record"]
                if rec["process"]["pid"] == os.getpid():
                    bound_pid = rec["process"]["pid"]
                    bound_holder = rec["holder"]
                    break
            time.sleep(0.02)

        # Verify inherited FDs include both home_lease and native.lock (matching device+inode).
        home_stat = home_lease_path.stat()
        native_stat = native_lock_path.stat()
        inherited_home = False
        inherited_native = False
        for fd in range(3, 256):
            try:
                st = os.fstat(fd)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == (home_stat.st_dev, home_stat.st_ino):
                inherited_home = True
            if (st.st_dev, st.st_ino) == (native_stat.st_dev, native_stat.st_ino):
                inherited_native = True

        # Verify both flock locks are actively held (non-blocking LOCK_EX from fresh opener fails).
        def _is_locked(p: Path) -> bool:
            fd = os.open(p, os.O_RDWR)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return False
                except BlockingIOError:
                    return True
            finally:
                os.close(fd)

        Path({str(child_receipt)!r}).write_text(json.dumps({{
            "child_pid": os.getpid(),
            "parent_pid": os.getppid(),
            "bound_pid": bound_pid,
            "bound_holder": bound_holder,
            "inherited_home_lease_fd": inherited_home,
            "inherited_native_lock_fd": inherited_native,
            "home_locked": _is_locked(home_lease_path),
            "native_locked": _is_locked(native_lock_path),
        }}), encoding="utf-8")
        """,
    )

    rc = cli.main(["run", "--harness", "claude", "--station", "lease-st"])
    assert rc == 0

    data = json.loads(child_receipt.read_text(encoding="utf-8"))
    assert data["child_pid"] != data["parent_pid"]
    assert data["bound_pid"] == data["child_pid"]
    assert data["bound_holder"] == "csk-run"
    assert data["inherited_home_lease_fd"] is True
    assert data["inherited_native_lock_fd"] is True
    assert data["home_locked"] is True
    assert data["native_locked"] is True

    # After child exits, locks are released and offline --check succeeds immediately.
    assert cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"]) == cli.EXIT_OK


def test_n20_linux_pdeathsig_setpriv_and_windows_job_object_helpers() -> None:
    # 1. Linux setpriv wrapping + fallback vs hardened fail-closed.
    wrapped = agent_run._wrap_linux_pdeathsig(
        ["/usr/bin/claude", "--verbose"],
        posture="hardened",
        setpriv_path="/usr/bin/setpriv",
        platform_name="linux",
    )
    assert wrapped == ["/usr/bin/setpriv", "--pdeathsig", "SIGTERM", "--", "/usr/bin/claude", "--verbose"]

    fallback = agent_run._wrap_linux_pdeathsig(
        ["/usr/bin/claude"],
        posture="permissive",
        setpriv_path=None,
        platform_name="linux",
    )
    assert fallback[0] == sys.executable
    assert fallback[1:3] == ["-I", "-c"]
    assert fallback[-1] == "/usr/bin/claude"
    assert (
        agent_run._wrap_linux_pdeathsig(
            ["/usr/bin/claude"],
            posture="permissive",
            setpriv_path=None,
            exec_shim_python=None,
            platform_name="linux",
        )
        == ["/usr/bin/claude"]
    )

    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        agent_run._wrap_linux_pdeathsig(
            ["/usr/bin/claude"],
            posture="hardened",
            setpriv_path=None,
            platform_name="linux",
        )
    assert exc_info.value.code == "gateway_pdeathsig_unavailable"

    # Non-Linux platforms never wrap with setpriv.
    assert (
        agent_run._wrap_linux_pdeathsig(
            ["/usr/local/bin/claude"],
            posture="hardened",
            setpriv_path=None,
            platform_name="darwin",
        )
        == ["/usr/local/bin/claude"]
    )

    # 2. Windows Job Object (KILL_ON_JOB_CLOSE) + CTRL_C_EVENT helper unit test.
    calls: list[tuple[str, Any]] = []

    class _FakeKernel32:
        def CreateJobObjectW(self, attrs: Any, name: Any) -> int:
            calls.append(("CreateJobObjectW", (attrs, name)))
            return 9001

        def SetInformationJobObject(self, handle: int, info_class: int, ptr: Any, size: int) -> int:
            info = ctypes.cast(ptr, ctypes.POINTER(agent_run._WinExtendedLimitInfo)).contents
            calls.append(
                (
                    "SetInformationJobObject",
                    (handle, info_class, info.BasicLimitInformation.LimitFlags, size),
                )
            )
            return 1

        def AssignProcessToJobObject(self, job_handle: int, proc_handle: int) -> int:
            calls.append(("AssignProcessToJobObject", (job_handle, proc_handle)))
            return 1

        def CloseHandle(self, handle: int) -> int:
            calls.append(("CloseHandle", handle))
            return 1

        def SetConsoleCtrlHandler(self, handler: Any, add: bool) -> int:
            calls.append(("SetConsoleCtrlHandler", (handler, add)))
            return 1

    fake_k32 = _FakeKernel32()
    with agent_run._WindowsJobObject(kernel32=fake_k32) as job:
        assert job.handle == 9001
        assert job.assign(777) is True
    assert agent_run._windows_set_ctrl_c_ignore(True, kernel32=fake_k32) is True
    assert agent_run._windows_set_ctrl_c_ignore(False, kernel32=fake_k32) is True

    assert calls[0] == ("CreateJobObjectW", (None, None))
    assert calls[1][0] == "SetInformationJobObject"
    assert calls[1][1][0] == 9001
    assert calls[1][1][1] == agent_run._WIN_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION
    assert calls[1][1][2] == agent_run._WIN_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    assert calls[2] == ("AssignProcessToJobObject", (9001, 777))
    assert calls[3] == ("CloseHandle", 9001)
    assert calls[4] == ("SetConsoleCtrlHandler", (None, True))
    assert calls[5] == ("SetConsoleCtrlHandler", (None, False))


@pytest.mark.skipif(os.name != "posix", reason="agent_native.bind requires POSIX")
def test_agent_native_bind_yields_inheritable_lock_fd(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    repo = _make_git_repo(tmp_path / "native-bind-repo")
    assert (
        cli.main(
            [
                "station",
                "create",
                "nb-st",
                "--agent",
                "claude_code",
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
    spath = station_store.station_dir(mgr, "nb-st")
    rec = station_store.load(spath)
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    argv = ["/usr/bin/claude"]
    env = dict(frag["env"])
    with agent_native.bind(spath, rec, frag, argv, env) as native_fd:
        assert isinstance(native_fd, int) and native_fd >= 0
        assert os.get_inheritable(native_fd) is True
        st = os.fstat(native_fd)
        lock_st = (spath / "native.lock").stat()
        assert (st.st_dev, st.st_ino) == (lock_st.st_dev, lock_st.st_ino)


@pytest.mark.skipif(os.name != "posix", reason="pi live supervised launch requires POSIX")
def test_n20_pi_live_foreground_run_restores_direct_baseline_on_exit(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "pi", "--profile", "dev"]) == cli.EXIT_OK
    pi_home = agent_env.managed_home(mgr, "pi", "dev")
    state_dir = agent_env._state(mgr, "dev", "pi")

    # Seed operator baseline direct models.json plus preserved user state (sessions/, trust.json).
    baseline_bytes = b'{"providers":{"direct-user":{"baseUrl":"https://api.openai.com/v1","models":[]}}}\n'
    (pi_home / "models.json").write_bytes(baseline_bytes)
    (pi_home / "models.json").chmod(0o600)
    (pi_home / "sessions").mkdir(mode=0o700, exist_ok=True)
    (pi_home / "sessions" / "s1.json").write_text('{"id":"s1"}', encoding="utf-8")
    (pi_home / "trust.json").write_text('{"trusted":true}', encoding="utf-8")

    _write_network_config(mgr, route="gateway", gateway="corp-gw")
    observed_file = tmp_path / "pi-observed.json"
    _write_exec(
        tools,
        "pi",
        f"""
        import json, os, stat, sys
        from pathlib import Path
        pi_dir = Path(os.environ["PI_CODING_AGENT_DIR"])
        models_file = pi_dir / "models.json"
        models_doc = json.loads(models_file.read_text(encoding="utf-8"))
        Path({str(observed_file)!r}).write_text(json.dumps({{
            "argv": sys.argv[1:],
            "mode": stat.S_IMODE(models_file.lstat().st_mode),
            "anthropic_base": models_doc["providers"]["anthropic"]["baseUrl"],
            "anthropic_hdr": models_doc["providers"]["anthropic"]["headers"],
            "disabled_google": models_doc["providers"]["google"]["disabled"],
            "cap": os.environ.get("CSK_GATEWAY_CAP"),
            "node_use_env_proxy": os.environ.get("NODE_USE_ENV_PROXY"),
            "session_preserved": (pi_dir / "sessions" / "s1.json").read_text(encoding="utf-8"),
            "trust_preserved": (pi_dir / "trust.json").read_text(encoding="utf-8"),
        }}), encoding="utf-8")
        sys.exit(23)
        """,
    )

    rc = cli.main(["run", "--harness", "pi", "--profile", "dev"])
    assert rc == 23

    obs = json.loads(observed_file.read_text(encoding="utf-8"))
    assert "--no-approve" in obs["argv"]
    assert obs["mode"] == 0o600
    assert obs["anthropic_base"].startswith("http://127.0.0.1:")
    assert obs["anthropic_base"].endswith("/anthropic")
    assert obs["anthropic_hdr"] == {"X-Csk-Cap": "${CSK_GATEWAY_CAP}"}
    assert obs["disabled_google"] is True
    assert isinstance(obs["cap"], str) and len(obs["cap"]) == 64
    assert obs["node_use_env_proxy"] == "1"
    assert obs["session_preserved"] == '{"id":"s1"}'
    assert obs["trust_preserved"] == '{"trusted":true}'

    # Cleanup callback unconditionally restored baseline direct models.json even on exit code 23!
    assert (pi_home / "models.json").read_bytes() == baseline_bytes
    assert not (state_dir / model_backend.PI_BASELINE_BACKUP_FILENAME).exists()
    assert (pi_home / "sessions" / "s1.json").read_text(encoding="utf-8") == '{"id":"s1"}'
    assert (pi_home / "trust.json").read_text(encoding="utf-8") == '{"trusted":true}'


@pytest.mark.skipif(os.name != "posix", reason="revoked epoch foreground check requires POSIX")
def test_n19_revoked_epoch_refuses_live_gateway_run_before_spawn(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, tools = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    capsys.readouterr()

    _write_network_config(
        mgr,
        route="gateway",
        gateway="corp-gw",
        gateways={"corp-gw": _sample_gateway_dict(auth_mode="oauth_device")},
    )
    epoch_dir = mgr / "state" / "gateways"
    epoch_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    epoch_file = epoch_dir / "corp-gw.epoch"
    epoch_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "gateway_id": "corp-gw",
                "slot_key": "0" * 64,
                "epoch": 2,
                "login_generation": 1,
                "revoked": True,
                "updated_at": 1700000000.0,
            }
        ),
        encoding="utf-8",
    )
    epoch_file.chmod(0o600)

    spawn_marker = tmp_path / "should-not-spawn"
    _write_exec(
        tools,
        "claude",
        f"from pathlib import Path\nPath({str(spawn_marker)!r}).write_text('ran')\n",
    )

    rc = cli.main(["run", "--harness", "claude", "--profile", "dev"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_POLICY
    assert err.strip().startswith("gateway_session_revoked")
    assert not spawn_marker.exists()


@pytest.mark.skipif(os.name != "posix", reason="CLI csk run requires POSIX managed homes")
def test_n16_local_backend_does_not_start_gateway_supervisor_or_open_sockets(
    isolated_env: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    proj = tmp_path / "local-proj"
    proj.mkdir(mode=0o700)
    assert cli.main(["project", "add", "locproj", str(proj)]) == cli.EXIT_OK
    assert cli.main(["project", "set", "locproj", "--profile", "dev", "--backend", "local:qwen"]) == cli.EXIT_OK
    capsys.readouterr()

    # Configure a gateway with a revoked .epoch file so starting _InProcessGatewaySupervisor
    # would immediately fail with gateway_session_revoked (or open sockets).
    _write_network_config(
        mgr,
        route="gateway",
        gateway="corp-gw",
        gateways={"corp-gw": _sample_gateway_dict(auth_mode="oauth_device")},
        sensitive_egress=True,
    )
    epoch_dir = mgr / "state" / "gateways"
    epoch_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    epoch_file = epoch_dir / "corp-gw.epoch"
    epoch_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "gateway_id": "corp-gw",
                "slot_key": "0" * 64,
                "epoch": 2,
                "login_generation": 1,
                "revoked": True,
                "updated_at": 1700000000.0,
            }
        ),
        encoding="utf-8",
    )
    epoch_file.chmod(0o600)

    def _forbid_supervisor_start(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("_InProcessGatewaySupervisor must NOT start when local backend is active")

    def _forbid_socket(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("local backend refusal must NOT open sockets")

    # 1. Under sensitive_egress=true (allow_local_models unset), BOTH --backend and project.backend
    #    refuse deterministically with policy_widening_forbidden (0 supervisor starts, 0 sockets).
    with monkeypatch.context() as patch:
        patch.setattr(agent_run._InProcessGatewaySupervisor, "start", _forbid_supervisor_start)
        patch.setattr(socket, "socket", _forbid_socket)

        rc_cli = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", "local:qwen"])
        err_cli = capsys.readouterr().err
        assert rc_cli == cli.EXIT_POLICY
        assert err_cli.strip().startswith("policy_widening_forbidden"), err_cli

        rc_proj = cli.main(["run", "locproj", "--harness", "claude"])
        err_proj = capsys.readouterr().err
        assert rc_proj == cli.EXIT_POLICY
        assert err_proj.strip().startswith("policy_widening_forbidden"), err_proj

    # 2. When sensitive_egress=false (local models allowed), BOTH --backend and project.backend
    #    refuse deterministically with local_model_unknown (NOT gateway_session_revoked; 0 sockets).
    _write_network_config(
        mgr,
        route="gateway",
        gateway="corp-gw",
        gateways={"corp-gw": _sample_gateway_dict(auth_mode="oauth_device")},
        sensitive_egress=False,
    )
    with monkeypatch.context() as patch:
        patch.setattr(agent_run._InProcessGatewaySupervisor, "start", _forbid_supervisor_start)
        patch.setattr(socket, "socket", _forbid_socket)

        rc_cli2 = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", "local:qwen"])
        err_cli2 = capsys.readouterr().err
        assert rc_cli2 == cli.EXIT_USAGE
        assert err_cli2.strip().startswith("local_model_unknown"), err_cli2

        rc_proj2 = cli.main(["run", "locproj", "--harness", "claude"])
        err_proj2 = capsys.readouterr().err
        assert rc_proj2 == cli.EXIT_USAGE
        assert err_proj2.strip().startswith("local_model_unknown"), err_proj2

    # 3. Positive control: without --backend (and outside locproj), gateway supervisor DOES start
    #    and refuses deterministically with gateway_session_revoked.
    rc_pos = cli.main(["run", "--harness", "claude", "--profile", "dev"])
    err_pos = capsys.readouterr().err
    assert rc_pos == cli.EXIT_POLICY
    assert err_pos.strip().startswith("gateway_session_revoked"), err_pos
