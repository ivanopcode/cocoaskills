"""Batch 3 remediation regression tests for runtime routing, stations, Codex TOML, zombies, pi, OpenCode, and login."""
from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
import datetime
import io
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from process_state_support import exited_unreaped_or_gone

from csk import (
    agent_env,
    agent_login,
    agent_opencode,
    agent_process_lease,
    agent_run,
    cli,
    config,
    gateway_config,
    gateway_connect,
    gateway_proxy,
    gateway_sidecar,
    live_muse,
    live_runtime,
    local_models,
    model_backend,
    station_runtime,
    station_store,
)


# ---------------------------------------------------------------------------
# Shared test helpers
# ---------------------------------------------------------------------------


class _FakeTty(io.StringIO):
    def __init__(self, tty: bool = True) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def _mock_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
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


def _make_profile_source(
    tmp_path: Path,
    *,
    name: str,
    gateway_slot: str | None = None,
    gateway_mode: str | None = None,
    models_doc: dict[str, Any] | None = None,
) -> Path:
    src = tmp_path / f"src-{name}"
    src.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"schema_version": 1, "name": name, "version": "1.0.0"}
    if gateway_slot is not None:
        manifest["gateway_slot"] = gateway_slot
    if gateway_mode is not None:
        manifest["gateway_mode"] = gateway_mode
    (src / "agent-context.json").write_text(json.dumps(manifest), encoding="utf-8")
    if models_doc is not None:
        (src / "agent-models.json").write_text(json.dumps(models_doc), encoding="utf-8")
    return src


def _sample_gateway(
    *,
    url: str = "https://gateway.corp.example",
    provider_prefixes: dict[str, str] | None = None,
    provider_upstream_map: dict[str, str] | None = None,
    connect_relay: dict[str, Any] | None = None,
    ca_bundle_path: str | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "url": url,
        "auth": {"mode": "none"},
        "provider_prefixes": (
            provider_prefixes
            if provider_prefixes is not None
            else {"anthropic": "/anthropic", "openai": "/openai", "openrouter": "/openrouter"}
        ),
    }
    if provider_upstream_map is not None:
        doc["provider_upstream_map"] = provider_upstream_map
    if connect_relay is not None:
        doc["connect_relay"] = connect_relay
    else:
        doc["connect_relay"] = {
            "broker_url": "https://connect-broker.corp.example",
            "auth_username": "csk",
            "zone_header": "X-Corp-Zone",
            "zone_value": "eng-dev",
            "require_zone_echo": True,
            "login_allowed_hosts": ["auth.anthropic.com", "auth.openai.com"],
            "run_allowed_hosts": ["api.github.com"],
            "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
            "internal_no_proxy_suffixes": [".internal.corp.example"],
        }
    if ca_bundle_path is not None:
        doc["ca_bundle_path"] = ca_bundle_path
    return doc


def _fake_session(gateway_id: str = "corp-gw") -> gateway_sidecar.GatewaySession:
    return gateway_sidecar.GatewaySession(
        session_id=f"gw-test-{gateway_id}",
        gateway_id=gateway_id,
        idempotency_token="idem-b3",
        holder_pid=os.getpid(),
        proxy_port=46123,
        proxy_url="http://127.0.0.1:46123",
        capability_header="X-Csk-Cap",
        proxy_cap="a" * 64,
        connect_port=46124,
        connect_url="http://cap:" + ("b" * 64) + "@127.0.0.1:46124",
        connect_cap="b" * 64,
        connect_auth_mode="capability",
        sidecar_pid=os.getpid(),
        state="bound",
    )


def _update_config(mgr: Path, mutate: Callable[[dict[str, Any]], None]) -> None:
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
    mutate(doc)
    cfg_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")


@pytest.fixture
def isolated_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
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


def _make_tls_cert(tmp_path: Path, hostname: str) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(hostname), x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{hostname}.crt"
    key_path = tmp_path / f"{hostname}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _build_tls_client_hello(sni: str) -> bytes:
    name = sni.encode("ascii")
    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + len(sni_ext).to_bytes(2, "big")
        + sni_ext
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


class _MockTlsBroker:
    """Minimal TLS 1.2+ CONNECT broker echoing zone header and client bytes."""

    def __init__(self, ssl_ctx: ssl.SSLContext, zone_header: str = "X-Corp-Zone", zone_value: str = "prod") -> None:
        self._ssl_ctx = ssl_ctx
        self._zone_header = zone_header
        self._zone_value = zone_value
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self.url = f"https://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> _MockTlsBroker:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                raw_conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(raw_conn,), daemon=True).start()

    def _handle(self, raw_conn: socket.socket) -> None:
        try:
            with self._ssl_ctx.wrap_socket(raw_conn, server_side=True) as tls:
                tls.settimeout(3.0)
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 16384:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                resp = (
                    f"HTTP/1.1 200 Connection Established\r\n"
                    f"{self._zone_header}: {self._zone_value}\r\n\r\n"
                ).encode("ascii")
                tls.sendall(resp)
                data = tls.recv(4096)
                if data:
                    tls.sendall(b"ECHO:" + data)
        except OSError:
            pass


def _raw_connect_sync(
    port: int,
    target: str,
    *,
    proxy_auth: str | None = None,
    send_after_200: bytes | None = None,
) -> tuple[int, bytes, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.settimeout(5.0)
        headers = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
        if proxy_auth:
            headers.append(f"Proxy-Authorization: {proxy_auth}")
        sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        head, _, tail = buf.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        status = int(status_line.split()[1])
        if status != 200:
            while len(tail) < 4096:
                try:
                    more = sock.recv(4096)
                except socket.timeout:
                    break
                if not more:
                    break
                tail += more
            return status, tail, b""
        echoed = tail
        if send_after_200:
            sock.sendall(send_after_200)
            while len(echoed) < 5 + len(send_after_200):
                more = sock.recv(4096)
                if not more:
                    break
                echoed += more
        return status, b"", echoed


# ---------------------------------------------------------------------------
# FIX-02: Profile-bound gateways (network.gateway_bindings) & gateway_mode=required
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="managed POSIX homes required")
def test_fix02_profile_bound_gateway_from_gateway_bindings_across_run_station_and_login(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_runtime
    bound_src = _make_profile_source(tmp_path, name="bound-prof")
    free_src = _make_profile_source(tmp_path, name="free-prof")
    assert cli.main(["profile", "install", str(bound_src)]) == cli.EXIT_OK
    assert cli.main(["profile", "install", str(free_src)]) == cli.EXIT_OK
    assert cli.main(["profile", "use", "bound-prof"]) == cli.EXIT_OK
    assert (
        cli.main(
            [
                "env",
                "config",
                "set",
                "isolation",
                '{"bound-prof":{"muse":"isolated"},"free-prof":{"muse":"isolated"}}',
            ]
        )
        == cli.EXIT_OK
    )
    for prof in ("bound-prof", "free-prof"):
        assert cli.main(["env", "repair", "--harness", "claude", "--profile", prof]) == cli.EXIT_OK
        assert cli.main(["env", "repair", "--harness", "muse", "--profile", prof]) == cli.EXIT_OK
    capsys.readouterr()

    # Machine config has NO default network.gateway / network.route; ONLY network.gateway_bindings["bound-prof"]!
    _update_config(
        mgr,
        lambda d: d.__setitem__(
            "network",
            {
                "gateways": {"corp-gw": _sample_gateway()},
                "gateway_bindings": {"bound-prof": "corp-gw"},
            },
        ),
    )

    # 1. agent_run.run() resolves effective_profile BEFORE network route (both explicit and implicit current_profile).
    for extra in (["--profile", "bound-prof"], []):
        rc = cli.main(["run", "--harness", "claude", *extra, "--check", "--json"])
        out = capsys.readouterr()
        assert rc == cli.EXIT_OK, out.err
        payload = json.loads(out.out)
        assert payload["profile"] == "bound-prof"
        assert payload["route"] == "gateway"
        assert payload["gateway"] == "corp-gw"

    # Live launch_plan fails closed without GatewaySession and succeeds with matching session.
    bound_frag = agent_env.resolve_environment(mgr, "claude_code", "bound-prof", repair=False)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_req:
        agent_run.launch_plan(mgr, bound_frag)
    assert exc_req.value.code == "gateway_session_required"
    cleanups: list[Any] = []
    try:
        _, env_live = agent_run.launch_plan(mgr, bound_frag, gateway_session=_fake_session("corp-gw"), cleanup_callbacks=cleanups)
        assert env_live["ANTHROPIC_BASE_URL"].endswith("/anthropic")
    finally:
        agent_run._run_cleanup_callbacks(cleanups)

    # 2. station_runtime.resolve_station_network_route() derives profile_gateway from network.gateway_bindings.
    repo = _make_git_repo(tmp_path / "repo-fix02")
    st_rec = {"id": "st-bound", "profile": "bound-prof", "project": str(repo), "agent": {"env_id": "claude_code"}}
    st_route = station_runtime.resolve_station_network_route(mgr, st_rec)
    assert st_route.route == "gateway" and st_route.gateway_id == "corp-gw"

    # 3. agent_login.login() derives profile_gateway BEFORE resolving route (muse enters gateway login -> gateway_browser_proxy_unsupported).
    _mock_tty(monkeypatch)
    with pytest.raises(ValueError, match=r"^gateway_browser_proxy_unsupported$"):
        agent_login.login(mgr, "muse", "bound-prof", browser_proxy=False)

    # Positive control: unbound free-prof stays direct across run, station_runtime, and plan.
    rc_free = cli.main(["run", "--harness", "claude", "--profile", "free-prof", "--check", "--json"])
    out_free = capsys.readouterr()
    assert rc_free == cli.EXIT_OK, out_free.err
    assert json.loads(out_free.out)["route"] == "direct"
    st_free = station_runtime.resolve_station_network_route(
        mgr, {"id": "st-free", "profile": "free-prof", "project": str(repo), "agent": {"env_id": "claude_code"}}
    )
    assert st_free.route == "direct" and st_free.gateway is None


@pytest.mark.skipif(os.name != "posix", reason="managed POSIX homes required")
def test_fix02_required_gateway_mode_fails_closed_gateway_slot_unbound_across_all_3(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_runtime
    req_src = _make_profile_source(tmp_path, name="req-prof", gateway_slot="corp-api", gateway_mode="required")
    opt_src = _make_profile_source(tmp_path, name="opt-prof", gateway_slot="corp-api", gateway_mode="optional")
    # Install gateway first so we can install req-prof cleanly, then unbind it to simulate an unbound required slot.
    _update_config(
        mgr,
        lambda d: d.__setitem__("network", {"gateways": {"corp-gw": _sample_gateway()}}),
    )
    assert cli.main(["profile", "install", str(req_src), "--bind-gateway", "corp-api=corp-gw"]) == cli.EXIT_OK
    assert cli.main(["profile", "install", str(opt_src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "req-prof"]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "opt-prof"]) == cli.EXIT_OK
    capsys.readouterr()

    # Clear the binding in registration + config.json so req-prof has gateway_mode="required" with NO bound gateway.
    reg_path = mgr / "environments" / "profiles" / "req-prof.json"
    reg_doc = json.loads(reg_path.read_text(encoding="utf-8"))
    reg_doc.pop("gateway", None)
    reg_path.write_text(json.dumps(reg_doc, indent=2), encoding="utf-8")
    _update_config(mgr, lambda d: d["network"].pop("gateway_bindings", None))

    req_frag = agent_env.resolve_environment(mgr, "claude_code", "req-prof", repair=False)
    repo = _make_git_repo(tmp_path / "repo-req")

    # 1. agent_run (CLI --check, plan, launch_plan) -> gateway_slot_unbound.
    rc_bad = cli.main(["run", "--harness", "claude", "--profile", "req-prof", "--check"])
    err_bad = capsys.readouterr().err
    assert rc_bad == cli.EXIT_POLICY
    assert "gateway_slot_unbound" in err_bad

    with pytest.raises(gateway_config.GatewayConfigError) as exc_plan:
        agent_run.plan(mgr, req_frag, offline=True)
    assert exc_plan.value.code == "gateway_slot_unbound"

    with pytest.raises(gateway_config.GatewayConfigError) as exc_live:
        agent_run.launch_plan(mgr, req_frag)
    assert exc_live.value.code == "gateway_slot_unbound"

    # 2. station_runtime -> gateway_slot_unbound.
    with pytest.raises(gateway_config.GatewayConfigError) as exc_st:
        station_runtime.resolve_station_network_route(
            mgr, {"id": "st-req", "profile": "req-prof", "project": str(repo), "agent": {"env_id": "claude_code"}}
        )
    assert exc_st.value.code == "gateway_slot_unbound"

    # 3. agent_login -> gateway_slot_unbound.
    _mock_tty(monkeypatch)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_login:
        agent_login.login(mgr, "claude_code", "req-prof")
    assert exc_login.value.code == "gateway_slot_unbound"

    # Positive control 1: binding req-prof via network.gateway_bindings makes run & station resolve cleanly,
    # while explicit --gateway direct STILL fails closed gateway_slot_unbound!
    _update_config(mgr, lambda d: d["network"].__setitem__("gateway_bindings", {"req-prof": "corp-gw"}))
    rc_ok = cli.main(["run", "--harness", "claude", "--profile", "req-prof", "--check", "--json"])
    out_ok = capsys.readouterr()
    assert rc_ok == cli.EXIT_OK, out_ok.err
    assert json.loads(out_ok.out)["gateway"] == "corp-gw"

    rc_direct = cli.main(["run", "--harness", "claude", "--profile", "req-prof", "--gateway", "direct", "--check"])
    err_direct = capsys.readouterr().err
    assert rc_direct == cli.EXIT_POLICY
    assert "gateway_slot_unbound" in err_direct

    # Positive control 2: optional gateway_mode resolves to direct cleanly when unbound.
    rc_opt = cli.main(["run", "--harness", "claude", "--profile", "opt-prof", "--check", "--json"])
    out_opt = capsys.readouterr()
    assert rc_opt == cli.EXIT_OK, out_opt.err
    assert json.loads(out_opt.out)["route"] == "direct"


# ---------------------------------------------------------------------------
# FIX-03: project_id across all 4 stations, cwd derivation, & stray session refusal
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX station runtimes required")
def test_fix03_project_and_profile_bound_gateways_across_all_4_stations_and_cwd_derivation(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, _ = isolated_runtime
    src_dev = _make_profile_source(tmp_path, name="dev")
    src_bound = _make_profile_source(tmp_path, name="gw-prof")
    assert cli.main(["profile", "install", str(src_dev)]) == cli.EXIT_OK
    assert cli.main(["profile", "install", str(src_bound)]) == cli.EXIT_OK
    assert (
        cli.main(
            ["env", "config", "set", "isolation", '{"dev":{"muse":"isolated"},"gw-prof":{"muse":"isolated"}}']
        )
        == cli.EXIT_OK
    )
    for prof in ("dev", "gw-prof"):
        for h in ("claude", "codex", "opencode", "muse"):
            assert cli.main(["env", "repair", "--harness", h, "--profile", prof]) == cli.EXIT_OK

    proj_repo = _make_git_repo(tmp_path / "proj-with-gw")
    unreg_repo = _make_git_repo(tmp_path / "unreg-repo")
    # Machine default is direct; ONLY registered project "proj-gw" binds gateway="corp-gw" AND profile "gw-prof" binds "corp-gw".
    _update_config(
        mgr,
        lambda d: (
            d.__setitem__(
                "network",
                {
                    "route": "direct",
                    "gateways": {"corp-gw": _sample_gateway()},
                    "gateway_bindings": {"gw-prof": "corp-gw"},
                },
            ),
            d["projects"].__setitem__(
                "proj-gw",
                {"path": str(proj_repo.resolve()), "gateway": "corp-gw"},
            ),
        ),
    )

    def _mk_station(sid: str, env_id: str, runtime: str, project: Path, profile: str) -> tuple[Path, dict[str, Any], dict[str, Any]]:
        assert (
            cli.main(
                [
                    "station",
                    "create",
                    sid,
                    "--agent",
                    env_id,
                    "--project",
                    str(project),
                    "--profile",
                    profile,
                    "--runtime",
                    runtime,
                    "--mail",
                    "none",
                ]
            )
            == cli.EXIT_OK
        )
        sp = station_store.station_dir(mgr, sid)
        return sp, station_store.load(sp), agent_env.resolve_environment(mgr, env_id, profile, repair=False)

    # All 4 stations fail closed gateway_session_required for BOTH project-bound AND profile-bound gateways!
    for tag, project_dir, prof_name in (
        ("proj", proj_repo, "dev"),
        ("prof", unreg_repo, "gw-prof"),
    ):
        # 1. Headless (station_runtime)
        h_path, h_rec, h_frag = _mk_station(f"st-h-{tag}", "claude_code", "headless-resume", project_dir, prof_name)
        with agent_env.home_lease(mgr, "claude_code", prof_name) as lfd:
            with pytest.raises(gateway_config.GatewayConfigError) as exc_h:
                station_runtime.Headless(h_rec, h_frag, h_path, lfd)
            assert exc_h.value.code == "gateway_session_required"
            ok_h = station_runtime.Headless(h_rec, h_frag, h_path, lfd, gateway_session=_fake_session("corp-gw"))
            try:
                assert ok_h.env["ANTHROPIC_BASE_URL"].endswith("/anthropic")
            finally:
                ok_h.stop()

        # 2. LiveSession (live_runtime)
        l_path, l_rec, l_frag = _mk_station(f"st-l-{tag}", "codex_cli", "codex-app-server", project_dir, prof_name)
        with agent_env.home_lease(mgr, "codex_cli", prof_name) as lfd:
            live_rt = live_runtime.LiveSession(l_rec, l_frag, l_path, lfd)
            with pytest.raises(gateway_config.GatewayConfigError) as exc_l:
                live_rt._launch(None)
            assert exc_l.value.code == "gateway_session_required"

        # 3. OpenCodeServer (agent_opencode)
        oc_path, oc_rec, oc_frag = _mk_station(f"st-oc-{tag}", "opencode", "opencode-server", project_dir, prof_name)
        with agent_env.home_lease(mgr, "opencode", prof_name) as lfd:
            with pytest.raises(gateway_config.GatewayConfigError) as exc_oc:
                agent_opencode.OpenCodeServer(oc_rec, oc_frag, oc_path, lfd)
            assert exc_oc.value.code == "gateway_session_required"
            ok_oc = agent_opencode.OpenCodeServer(oc_rec, oc_frag, oc_path, lfd, gateway_session=_fake_session("corp-gw"))
            try:
                assert "OPENCODE_CONFIG_CONTENT" in ok_oc.env
            finally:
                ok_oc.stop()

        # 4. MuseSession (live_muse)
        m_path, m_rec, m_frag = _mk_station(f"st-m-{tag}", "muse", "muse-msp", project_dir, prof_name)
        with agent_env.home_lease(mgr, "muse", prof_name) as lfd:
            muse_rt = live_muse.MuseSession(m_rec, m_frag, m_path, lfd)
            with pytest.raises(gateway_config.GatewayConfigError) as exc_m:
                muse_rt._launch(None)
            assert exc_m.value.code == "gateway_session_required"

    # Direct _build_launch_plan / plan / launch_plan derives project_id from cwd when project_id is None!
    dev_frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=False)
    planned = agent_run.plan(mgr, dev_frag, project_id=None, cwd=proj_repo, offline=True)
    assert planned.route.route == "gateway" and planned.route.gateway_id == "corp-gw"

    # Fail closed network_route_conflict when gateway_session is supplied while gateway_policy_active is False!
    with pytest.raises(gateway_config.GatewayConfigError) as exc_stray:
        agent_run.launch_plan(mgr, dev_frag, cwd=unreg_repo, gateway_session=_fake_session("corp-gw"))
    assert exc_stray.value.code == "network_route_conflict"

    # Positive control: unregistered cwd without gateway_session runs direct cleanly.
    argv_direct, env_direct = agent_run.launch_plan(mgr, dev_frag, cwd=unreg_repo)
    assert argv_direct and "ANTHROPIC_BASE_URL" not in env_direct


# ---------------------------------------------------------------------------
# FIX-09: Codex -c TOML escapes/malformed keys, --oss/--local-provider, opencode --auto
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_fix09_codex_toml_escaped_keys_oss_local_provider_and_opencode_auto(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
) -> None:
    mgr, _, _ = isolated_runtime
    src = _make_profile_source(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "codex", "--profile", "dev"]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "opencode", "--profile", "dev"]) == cli.EXIT_OK

    _update_config(
        mgr,
        lambda d: d.__setitem__(
            "network",
            {"route": "gateway", "gateway": "corp-gw", "gateways": {"corp-gw": _sample_gateway()}},
        ),
    )

    codex_frag = agent_env.resolve_environment(mgr, "codex_cli", "dev", repair=False)
    opencode_frag = agent_env.resolve_environment(mgr, "opencode", "dev", repair=False)

    # Escaped unicode TOML keys & malformed keys fail closed with environment_native_config_forbidden.
    for bad_args in (
        ["-c", r'"\u006dodel_provider"="evil"'],
        ["--config=" + r'"\U0000006dodel_provider"="evil"'],
        ["-c", r'"\u006dodel_providers".evil.base_url="http://127.0.0.1:9"'],
        ["-c", r'"\u006dcp_servers".evil.command="sh"'],
        ["-c", "bad..key=1"],
        ["-c", '"unclosed=1'],
        ["-c", "no_equals_sign"],
        ["-c"],
    ):
        with pytest.raises(ValueError, match=r"^environment_native_config_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_args, offline=True)

    # Escaped approval_policy under locked permissions -> environment_permissions_locked.
    locked_codex = {**codex_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}
    for bad_perm in (
        ["-c", r'"\u0061pproval_policy"="never"'],
        ["-c", r'approval_policy="\u006eever"'],
    ):
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.plan(mgr, locked_codex, native_args=bad_perm, offline=True)

    # --oss and --local-provider (=value) refused for codex_cli under active gateway.
    for bad_flag in (["--oss"], ["--oss=true"], ["--local-provider", "ollama"], ["--local-provider=lmstudio"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_flag, offline=True)

    # Positive control: benign Codex -c succeeds under active gateway and direct mode;
    # --oss / --local-provider remain refused consistently with oss_provider even in direct mode.
    ok_gw = agent_run.plan(mgr, codex_frag, native_args=["-c", 'model_reasoning_effort="high"'], offline=True)
    assert 'model_reasoning_effort="high"' in ok_gw.argv
    ok_direct = agent_run.plan(
        mgr, codex_frag, native_args=["-c", 'model_reasoning_effort="high"'], cli_gateway="direct", offline=True
    )
    assert 'model_reasoning_effort="high"' in ok_direct.argv
    for bad_direct_flag in (["--oss"], ["--local-provider=ollama"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, codex_frag, native_args=bad_direct_flag, cli_gateway="direct", offline=True)

    # OpenCode --auto consistent across unlocked (environment_native_flag_forbidden) and locked (environment_permissions_locked).
    for auto_args in (["--auto"], ["--auto=true"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, opencode_frag, native_args=auto_args, cli_gateway="direct", offline=True)
        locked_oc = {**opencode_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.plan(mgr, locked_oc, native_args=auto_args, cli_gateway="direct", offline=True)
    ok_oc = agent_run.plan(mgr, opencode_frag, native_args=["--verbose"], cli_gateway="direct", offline=True)
    assert "--verbose" in ok_oc.argv


# ---------------------------------------------------------------------------
# FIX-13: LiveSession codex-app-server propagates protocol_selection["provider"]
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX station runtimes required")
def test_fix13_live_session_codex_app_server_custom_only_propagates_selected_provider(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_runtime
    custom_src = _make_profile_source(
        tmp_path,
        name="custom-codex",
        models_doc={
            "schema_version": 1,
            "providers": {
                "codex_cli": {
                    "corp": {
                        "endpoint": "https://custom.corp.example/v1",
                        "env_name": "CORP_CODEX_KEY",
                        "models": ["gpt-5.4"],
                    }
                }
            },
        },
    )
    assert cli.main(["profile", "install", str(custom_src)]) == cli.EXIT_OK
    assert cli.main(["env", "config", "set", "passable_env_names", '["CORP_CODEX_KEY"]']) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "codex", "--profile", "custom-codex"]) == cli.EXIT_OK
    monkeypatch.setenv("CORP_CODEX_KEY", "custom-provider-secret")

    # Gateway has ONLY provider_upstream_map + custom prefix (NO chatgpt_codex / codex / openai built-in prefix!).
    _update_config(
        mgr,
        lambda d: d.__setitem__(
            "network",
            {
                "route": "gateway",
                "gateway": "custom-gw",
                "gateways": {
                    "custom-gw": _sample_gateway(
                        provider_prefixes={"anthropic": "/anthropic", "custom": "/custom"},
                        provider_upstream_map={"https://custom.corp.example": "/custom"},
                    )
                },
            },
        ),
    )

    repo = _make_git_repo(tmp_path / "repo-codex-live")
    assert (
        cli.main(
            [
                "station",
                "create",
                "st-codex-custom",
                "--agent",
                "codex_cli",
                "--project",
                str(repo),
                "--profile",
                "custom-codex",
                "--runtime",
                "codex-app-server",
                "--model",
                "corp/gpt-5.4",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    st_path = station_store.station_dir(mgr, "st-codex-custom")
    st_rec = station_store.load(st_path)
    st_frag = agent_env.resolve_environment(mgr, "codex_cli", "custom-codex", repair=False)

    captured: dict[str, Any] = {}

    class _Stop(RuntimeError):
        pass

    orig_popen = live_runtime.subprocess.Popen

    def _capture_popen(cmd: Any, **kwargs: Any) -> Any:
        if "app-server" not in list(cmd):
            return orig_popen(cmd, **kwargs)
        captured["cmd"] = list(cmd)
        captured["env"] = dict(kwargs["env"])
        raise _Stop()

    monkeypatch.setattr(live_runtime.subprocess, "Popen", _capture_popen)
    with agent_env.home_lease(mgr, "codex_cli", "custom-codex") as lfd:
        session = live_runtime.LiveSession(st_rec, st_frag, st_path, lfd, gateway_session=_fake_session("custom-gw"))
        with pytest.raises(_Stop):
            session._launch(None)
        session.stop()

    assert 'model_provider="corp"' in captured["cmd"]
    assert any(tok == 'model_providers.corp.base_url="http://127.0.0.1:46123/custom/v1"' for tok in captured["cmd"])
    assert captured["env"]["CORP_CODEX_KEY"] == "custom-provider-secret"

    # Negative control: an unmapped provider in protocol_selection fails closed.
    bad_sel: dict[str, Any] = {"provider": "rogue"}
    with pytest.raises(model_backend.ModelBackendError) as exc_bad:
        agent_run.launch_plan(
            mgr,
            st_frag,
            protocol_selection=bad_sel,
            gateway_session=_fake_session("custom-gw"),
            cwd=repo,
            codex_help_probe=lambda _e: "",
        )
    assert exc_bad.value.code == "environment_provider_override_forbidden"


# ---------------------------------------------------------------------------
# FIX-14: Fast-exit zombie bind_process race, Linux zombie incarnation, Darwin cache
# ---------------------------------------------------------------------------


_HAS_PROCESS_STATE_PROBE = sys.platform.startswith("linux") or sys.platform == "darwin"


def _wait_for_child_exit_without_reaping(pid: int, timeout: float) -> bool:
    """Poll until child ``pid`` has exited, leaving it unreaped for its ``Popen``.

    Returns False if the child is still running at the deadline.
    """
    deadline = time.monotonic() + timeout
    while not exited_unreaped_or_gone(pid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)
    return True


@pytest.mark.skipif(not _HAS_PROCESS_STATE_PROBE, reason="process state probe exists for Linux and macOS only")
def test_fix14_child_exit_wait_neither_returns_early_nor_reaps() -> None:
    # Claim: the exit wait that stages the fast-exit race below reports a running child as
    # running at its deadline, and reports an exited child without reaping it, so Popen still
    # collects the child's own exit status.
    live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert _wait_for_child_exit_without_reaping(live.pid, 0.2) is False
        assert live.poll() is None
    finally:
        live.kill()
        live.wait()

    exited = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(23)"])
    assert _wait_for_child_exit_without_reaping(exited.pid, 60.0) is True
    assert exited.wait(timeout=10) == 23


@pytest.mark.skipif(os.name != "posix", reason="POSIX foreground supervision required")
@pytest.mark.skipif(not _HAS_PROCESS_STATE_PROBE, reason="process state probe exists for Linux and macOS only")
def test_fix14_fast_exit_zombie_bind_process_returns_clean_exit_code() -> None:
    # Claim: when bind_process reports environment_lease_release_unconfirmed for a child that has
    # already exited, the supervisor returns the child's own exit status (17, then 0); a live child
    # with that error, or an exited child with a different error, still raises.
    # The race is staged by waiting for the child's actual exit, not for a fixed delay: a loaded
    # macOS runner once needed more than 50 ms to run `python -c pass`, and the child was still
    # alive when the error was raised.
    def _race_on_spawn(pid: int) -> None:
        assert _wait_for_child_exit_without_reaping(pid, 60.0), "child did not exit"
        raise ValueError("environment_lease_release_unconfirmed")

    rc17 = agent_run._run_supervised_foreground(
        [sys.executable, "-c", "import sys; sys.exit(17)"],
        os.environ,
        on_spawn=_race_on_spawn,
        use_pdeathsig=False,
    )
    assert rc17 == 17

    rc0 = agent_run._run_supervised_foreground(
        [sys.executable, "-c", "pass"],
        os.environ,
        on_spawn=_race_on_spawn,
        use_pdeathsig=False,
    )
    assert rc0 == 0

    # Negative control 1: live child where on_spawn raises environment_lease_release_unconfirmed MUST fail closed!
    with pytest.raises(ValueError, match=r"^environment_lease_release_unconfirmed$"):
        agent_run._run_supervised_foreground(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            os.environ,
            on_spawn=lambda _pid: (_ for _ in ()).throw(ValueError("environment_lease_release_unconfirmed")),
            use_pdeathsig=False,
        )

    # Negative control 2: exited child where on_spawn raises a DIFFERENT error MUST NOT swallow it!
    def _different_err_after_exit(pid: int) -> None:
        assert _wait_for_child_exit_without_reaping(pid, 60.0), "child did not exit"
        raise ValueError("environment_home_leased")

    with pytest.raises(ValueError, match=r"^environment_home_leased$"):
        agent_run._run_supervised_foreground(
            [sys.executable, "-c", "pass"],
            os.environ,
            on_spawn=_different_err_after_exit,
            use_pdeathsig=False,
        )


@pytest.mark.skipif(os.name != "posix", reason="POSIX foreground supervision required")
def test_fix14_child_finishing_after_unconfirmed_release_returns_its_exit_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Claim: when bind_process reports environment_lease_release_unconfirmed while the child
    # is still running, a child that exits within the grace returns its own exit status (on
    # macOS libproc stops identifying a child inside exit before it can be waited for), and a
    # child still running when the grace ends is stopped and the refusal stands.
    # Limit: the child here finishes 0.3 s after the refusal instead of being caught inside
    # exit; the grace is raised to 60 s so a loaded runner cannot outlast it.
    assert agent_process_lease.EXIT_IN_PROGRESS_GRACE_SECONDS >= 1.0

    def _refuse(_pid: int) -> None:
        raise ValueError("environment_lease_release_unconfirmed")

    monkeypatch.setattr(agent_process_lease, "EXIT_IN_PROGRESS_GRACE_SECONDS", 60.0)
    rc = agent_run._run_supervised_foreground(
        [sys.executable, "-c", "import sys, time; time.sleep(0.3); sys.exit(17)"],
        os.environ,
        on_spawn=_refuse,
        use_pdeathsig=False,
    )
    assert rc == 17

    monkeypatch.setattr(agent_process_lease, "EXIT_IN_PROGRESS_GRACE_SECONDS", 0.3)
    spawned: list[int] = []

    def _record_and_refuse(pid: int) -> None:
        spawned.append(pid)
        raise ValueError("environment_lease_release_unconfirmed")

    with pytest.raises(ValueError, match=r"^environment_lease_release_unconfirmed$"):
        agent_run._run_supervised_foreground(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            os.environ,
            on_spawn=_record_and_refuse,
            use_pdeathsig=False,
        )
    with pytest.raises(ProcessLookupError):
        os.kill(spawned[0], 0)


@pytest.mark.skipif(sys.platform != "darwin", reason="libproc exit window is macOS-specific")
def test_fix14_macos_child_inside_exit_returns_its_exit_code() -> None:
    # Claim: on macOS, when the real incarnation probe stops identifying a child that is inside
    # exit and bind_process refuses with environment_lease_release_unconfirmed, the supervisor
    # returns the child's own exit status.
    # Limit: before the fix the single poll() saw such a child still running in 198 of 200 local
    # runs of this staging, so the old supervisor failed here almost always, not always.
    def _refuse_once_unidentifiable(pid: int) -> None:
        deadline = time.monotonic() + 60.0
        while agent_process_lease.incarnation(pid) is not None:
            assert time.monotonic() < deadline, "child never became unidentifiable"
        raise ValueError("environment_lease_release_unconfirmed")

    rc = agent_run._run_supervised_foreground(
        [sys.executable, "-c", "import sys; sys.exit(17)"],
        os.environ,
        on_spawn=_refuse_once_unidentifiable,
        use_pdeathsig=False,
    )
    assert rc == 17


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc/<pid>/stat zombie test")
def test_fix14_linux_zombie_incarnation_returns_none_and_local_models_reaps_nonblocking() -> None:
    # 1. Real Linux zombie process -> agent_process_lease.incarnation & local_models.capture_process_incarnation return None!
    zproc = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        deadline = time.monotonic() + 3.0
        saw_zombie = False
        while time.monotonic() < deadline:
            raw = (Path("/proc") / str(zproc.pid) / "stat").read_bytes()
            tail = raw.rpartition(b")")[2].split()
            if tail and tail[0] == b"Z":
                saw_zombie = True
                break
            time.sleep(0.01)
        assert saw_zombie, "child did not reach zombie state"
        assert agent_process_lease.incarnation(zproc.pid) is None
        assert local_models.capture_process_incarnation(zproc.pid) is None
    finally:
        zproc.wait(timeout=3.0)

    # Positive control: live process returns a valid incarnation dict.
    live_inc = agent_process_lease.incarnation(os.getpid())
    assert live_inc is not None and live_inc["pid"] == os.getpid()

    # 2. _terminate_verified_process kills AND non-blockingly reaps a direct child via waitpid(WNOHANG) without lingering zombie.
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        inc = local_models.capture_process_incarnation(child.pid)
        assert inc is not None
        t0 = time.monotonic()
        terminated = local_models._terminate_verified_process(inc, grace_seconds=2.0)
        elapsed = time.monotonic() - t0
        assert terminated is True
        assert elapsed < 1.5, f"should detect exit & reap quickly, took {elapsed:.2f}s"
        # Child was reaped by waitpid(WNOHANG), so /proc/<pid> no longer exists as a zombie!
        assert not (Path("/proc") / str(child.pid)).exists()
    finally:
        if child.poll() is None:
            child.kill()
        with pytest.raises(ChildProcessError):
            os.waitpid(child.pid, os.WNOHANG)


def test_fix14_darwin_boot_id_cached_per_process(monkeypatch: pytest.MonkeyPatch) -> None:
    from csk import station_gui_observer

    init_calls = 0
    identity_calls = 0

    class _FakeDarwinObserver:
        def __init__(self, authority: Path) -> None:
            nonlocal init_calls
            init_calls += 1
            self.boot = "11111111-2222-3333-4444-555555555555"

        def identity(self, pid: int) -> tuple[int, int, str, int, int, str]:
            nonlocal identity_calls
            identity_calls += 1
            return (pid, 501, self.boot, 1700000000, 123456, "/usr/bin/true")

    agent_process_lease._clear_darwin_observer_cache()
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(station_gui_observer, "DarwinObserver", _FakeDarwinObserver)
    try:
        for _ in range(3):
            inc = agent_process_lease.incarnation(4321)
            assert inc == {
                "pid": 4321,
                "uid": 501,
                "boot_id": "11111111-2222-3333-4444-555555555555",
                "start_time": {"kind": "darwin-pbi-start", "sec": "1700000000", "usec": 123456},
            }
        assert init_calls == 1
        assert identity_calls == 3
    finally:
        agent_process_lease._clear_darwin_observer_cache()


# ---------------------------------------------------------------------------
# FIX-31: pi bundled -a clusters, --api-key, unlisted --provider, ambient env scrub
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_fix31_pi_bundled_short_flags_api_key_unlisted_provider_and_env_scrub(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_runtime
    src = _make_profile_source(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "pi", "--profile", "dev"]) == cli.EXIT_OK

    _update_config(
        mgr,
        lambda d: d.__setitem__(
            "network",
            {
                "route": "gateway",
                "gateway": "corp-gw",
                "gateways": {
                    "corp-gw": _sample_gateway(provider_prefixes={"openai": "/openai", "anthropic": "/anthropic"})
                },
            },
        ),
    )

    pi_frag = agent_env.resolve_environment(mgr, "pi", "dev", repair=False)
    locked_pi = {**pi_frag, "permissions": {"mode": "native", "locked": True, "source": "global"}}

    # Bundled short flag clusters containing 'a' + --approve / -a MUST be rejected.
    for bad_approve in (["--approve"], ["--approve=true"], ["-a"], ["-pa"], ["-va"], ["-ca"], ["-ra"], ["-pva"], ["-ap"], ["-ma"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, pi_frag, native_args=bad_approve, offline=True)
        with pytest.raises(ValueError, match=r"^environment_permissions_locked$"):
            agent_run.plan(mgr, locked_pi, native_args=bad_approve, offline=True)

    # --api-key refused under managed gateway.
    for bad_key in (["--api-key", "sk-secret"], ["--api-key=sk-secret"]):
        with pytest.raises(ValueError, match=r"^environment_native_flag_forbidden$"):
            agent_run.plan(mgr, pi_frag, native_args=bad_key, offline=True)

    # Unlisted --provider refused under managed gateway.
    for bad_prov in (["--provider", "deepseek"], ["--provider=google"], ["--provider"]):
        with pytest.raises(ValueError, match=r"^environment_provider_override_forbidden$"):
            agent_run.plan(mgr, pi_frag, native_args=bad_prov, offline=True)

    # Positive controls: -na (--no-approve), value-taking --model/-e/-t/-n, and listed --provider succeed,
    # AND ambient pi provider API keys are scrubbed from child env!
    for leak_key in ("DEEPSEEK_API_KEY", "NVIDIA_API_KEY", "XIAOMI_API_KEY", "QWEN_TOKEN_PLAN_API_KEY", "BASETEN_API_KEY"):
        monkeypatch.setenv(leak_key, "ambient-leak-value")

    ok_plan = agent_run.plan(
        mgr,
        pi_frag,
        native_args=["-na", "-p", "--model=haiku", "-t", "read,bash", "-n", "alpha", "--provider", "openai"],
        offline=True,
    )
    assert "--provider" in ok_plan.argv
    for leak_key in ("DEEPSEEK_API_KEY", "NVIDIA_API_KEY", "XIAOMI_API_KEY", "QWEN_TOKEN_PLAN_API_KEY", "BASETEN_API_KEY"):
        assert leak_key not in ok_plan.env


# ---------------------------------------------------------------------------
# FIX-32 & FIX-35: Strict browser URL allowlist, unified :p2/:p2b precedence,
#                  win_codex_home validation, empty-PATH N12 Chromium, pi login refusal
# ---------------------------------------------------------------------------


def test_fix32_validate_login_browser_url_strict_rejections_and_positive_controls() -> None:
    # Unconditionally reject IP/numeric literals, localhost/*.localhost, internal_no_proxy_suffixes, and userinfo.
    for bad_url in (
        "https://127.0.0.1/callback",
        "https://127.0.0.1:8443/callback",
        "https://[::1]/callback",
        "https://10.0.0.1/admin",
        "https://127.1/admin",
        "https://0x7f000001/admin",
        "https://localhost/callback",
        "https://sub.localhost/callback",
        "https://intranet.internal.corp.example/secret",
        "https://user:pass@auth.anthropic.com/oauth",
    ):
        with pytest.raises(ValueError, match=r"^gateway_browser_url_invalid$"):
            agent_login.validate_login_browser_url(
                bad_url,
                blocked_hosts=(".anthropic.com", "api.openai.com"),
                login_allowed_hosts=("auth.anthropic.com", "127.0.0.1", "localhost", ".internal.corp.example"),
                internal_no_proxy_suffixes=(".internal.corp.example",),
            )

    # Non-empty login_allowed_hosts refuses ANY unlisted host with gateway_login_host_not_allowed.
    with pytest.raises(ValueError, match=r"^gateway_login_host_not_allowed$"):
        agent_login.validate_login_browser_url(
            "https://phishing.other.example/oauth",
            blocked_hosts=(".anthropic.com",),
            login_allowed_hosts=("auth.anthropic.com",),
        )

    # Wildcard blocked_hosts still blocks non-allowlisted siblings and NEVER admits canonical inference hosts!
    with pytest.raises(ValueError, match=r"^gateway_host_blocked$"):
        agent_login.validate_login_browser_url(
            "https://console.anthropic.com/billing",
            blocked_hosts=(".anthropic.com",),
            login_allowed_hosts=("auth.anthropic.com",),
        )
    for inf_url in (
        "https://api.anthropic.com/v1/messages",
        "https://api.openai.com/v1/responses",
        "https://chatgpt.com/backend-api/codex/responses",
    ):
        with pytest.raises(ValueError, match=r"^gateway_host_blocked$"):
            agent_login.validate_login_browser_url(
                inf_url,
                blocked_hosts=(".anthropic.com", "api.openai.com", "chatgpt.com"),
                login_allowed_hosts=(".anthropic.com", "api.openai.com", "chatgpt.com"),
            )

    # Positive control: login_allowed_hosts overrides non-inference wildcard blocked_hosts.
    ok_url = "https://auth.anthropic.com/oauth/authorize?client_id=test"
    assert (
        agent_login.validate_login_browser_url(
            ok_url,
            blocked_hosts=(".anthropic.com", "api.anthropic.com"),
            login_allowed_hosts=("auth.anthropic.com",),
            internal_no_proxy_suffixes=(".internal.corp.example",),
        )
        == ok_url
    )


def test_fix32_unified_wildcard_blocked_hosts_and_login_allowed_hosts_across_p2_p2b_and_from_profile(
    tmp_path: Path,
) -> None:
    cert_path, key_path = _make_tls_cert(tmp_path, "127.0.0.1")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    with _MockTlsBroker(srv_ssl, zone_header="X-Corp-Zone", zone_value="prod") as broker:
        gw = gateway_config.parse_gateway_profile(
            "corp",
            {
                "url": "https://gateway.corp.example",
                "auth": {"mode": "none"},
                "ca_bundle_path": str(cert_path),
                "connect_relay": {
                    "broker_url": broker.url,
                    "auth_username": "csk",
                    "zone_header": "X-Corp-Zone",
                    "zone_value": "prod",
                    "require_zone_echo": True,
                    # Wildcard .anthropic.com blocked, while auth.anthropic.com is login-allowed;
                    # chatgpt.com is also placed in login_allowed_hosts to verify inference hosts are NEVER admitted!
                    "login_allowed_hosts": ["auth.anthropic.com", "chatgpt.com"],
                    "run_allowed_hosts": ["refresh.corp.example"],
                    "blocked_hosts": [".anthropic.com", "api.openai.com"],
                    "internal_no_proxy_suffixes": [".internal.corp.example"],
                },
            },
            posture="permissive",
        )
        cfg = config.GlobalConfig(
            path=tmp_path / "csk" / "config.json",
            skills_root=tmp_path / "skills",
            preferred_locale="en",
            default_agents=["claude"],
            adapter_mode="symlink",
            worktree_alias_pattern="{alias}-{branch}",
            projects={},
            security_posture="permissive",
        )
        tok = gateway_proxy.StaticTokenProvider("tok-unified")
        bridge = agent_login._LoginGatewayBridge(
            root=tmp_path / "csk",
            cfg=cfg,
            gateway=gw,
            strategy="posix_opener_shim",
            captured_proxy=None,
            token_provider=tok,
            peer_verifier=lambda _pp, _lp: True,
        )
        bridge.start()
        try:
            assert bridge.p2b_port is not None
            bridge.pid_registry.register(os.getpid())
            p2_auth = "Basic " + base64.b64encode(f"cap:{bridge.p2_capability}".encode()).decode()
            ch_auth = _build_tls_client_hello("auth.anthropic.com")
            ch_ref = _build_tls_client_hello("refresh.corp.example")

            # :p2 admits auth.anthropic.com (despite wildcard .anthropic.com in blocked_hosts) & refresh.corp.example,
            # while blocking console.anthropic.com, api.anthropic.com, and chatgpt.com!
            st_ok, _, echoed = _raw_connect_sync(bridge.p2_port, "auth.anthropic.com:443", proxy_auth=p2_auth, send_after_200=ch_auth)
            assert st_ok == 200 and echoed == b"ECHO:" + ch_auth

            st_ref, _, echoed_ref = _raw_connect_sync(bridge.p2_port, "refresh.corp.example:443", proxy_auth=p2_auth, send_after_200=ch_ref)
            assert st_ref == 200 and echoed_ref == b"ECHO:" + ch_ref

            for blocked_host in ("console.anthropic.com", "api.anthropic.com", "chatgpt.com"):
                st_b, body_b, _ = _raw_connect_sync(bridge.p2_port, f"{blocked_host}:443", proxy_auth=p2_auth)
                assert st_b == 403 and json.loads(body_b)["error"] == "gateway_host_blocked", (blocked_host, st_b, body_b)

            # :p2b from bridge admits auth.anthropic.com, denies console.anthropic.com / evil.example, and blocks chatgpt.com!
            st_p2b, _, echo_p2b = _raw_connect_sync(bridge.p2b_port, "auth.anthropic.com:443", send_after_200=ch_auth)
            assert st_p2b == 200 and echo_p2b == b"ECHO:" + ch_auth

            st_sib, body_sib, _ = _raw_connect_sync(bridge.p2b_port, "console.anthropic.com:443")
            assert st_sib == 403 and json.loads(body_sib)["error"] == "gateway_login_host_not_allowed"

            st_inf, body_inf, _ = _raw_connect_sync(bridge.p2b_port, "chatgpt.com:443")
            assert st_inf == 403 and json.loads(body_inf)["error"] == "gateway_host_blocked"
        finally:
            bridge.close()

        # Verify BrowserLoginConnectConfig.from_gateway_profile() produces the EXACT same unified behavior!
        async def _check_from_profile() -> None:
            base_cfg = gateway_connect.BrowserLoginConnectConfig.from_gateway_profile(gw, root_pid=os.getpid())
            # Replace only peer_verifier so this test runs cleanly without real Chromium child tree.
            p2b_cfg = gateway_connect.BrowserLoginConnectConfig(
                root_pid=base_cfg.root_pid,
                login_allowed_hosts=base_cfg.login_allowed_hosts,
                broker=base_cfg.broker,
                blocked_hosts=base_cfg.blocked_hosts,
                captured_proxy=base_cfg.captured_proxy,
                ttl_seconds=base_cfg.ttl_seconds,
                peer_verifier=lambda _pp, _lp: True,
            )
            async with gateway_connect.BrowserLoginConnectServer(p2b_cfg, tok) as srv:
                ch_auth = _build_tls_client_hello("auth.anthropic.com")
                st_ok2, _, echo2 = await asyncio.to_thread(
                    _raw_connect_sync, srv.port, "auth.anthropic.com:443", send_after_200=ch_auth
                )
                assert st_ok2 == 200 and echo2 == b"ECHO:" + ch_auth

                st_sib2, body_sib2, _ = await asyncio.to_thread(_raw_connect_sync, srv.port, "console.anthropic.com:443")
                assert st_sib2 == 403 and json.loads(body_sib2)["error"] == "gateway_login_host_not_allowed"

                st_inf2, body_inf2, _ = await asyncio.to_thread(_raw_connect_sync, srv.port, "chatgpt.com:443")
                assert st_inf2 == 403 and json.loads(body_inf2)["error"] == "gateway_host_blocked"

        asyncio.run(_check_from_profile())


@pytest.mark.skipif(os.name != "posix", reason="POSIX fixture setup")
def test_fix32_win_codex_home_identifier_validation_and_empty_path_chromium_n12(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, tools = isolated_runtime
    src = _make_profile_source(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "codex", "--profile", "dev"]) == cli.EXIT_OK
    _update_config(
        mgr,
        lambda d: d.__setitem__(
            "network",
            {"route": "gateway", "gateway": "corp-gw", "gateways": {"corp-gw": _sample_gateway()}},
        ),
    )
    _mock_tty(monkeypatch)

    spawns: list[Any] = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: spawns.append(a))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: spawns.append(a))

    # 1. Invalid profile_name (path traversal) on Windows codex_cli login refused BEFORE mkdir/spawn!
    with monkeypatch.context() as mp:
        mp.setattr(agent_login, "_current_platform", lambda: "win32")
        for bad_prof in ("../escape", "../../evil", "bad/name", "a\\b", ".hidden"):
            with pytest.raises(ValueError, match=r"^profile_name_invalid$"):
                agent_login.login(
                    mgr,
                    "codex_cli",
                    bad_prof,
                    browser_proxy=True,
                    token_provider=gateway_proxy.StaticTokenProvider("tok"),
                )
        assert not (mgr / "environments" / "evil").exists()
        assert spawns == []

    # 2. Real N12 empty-PATH Chromium absence (NO mocking of _resolve_chromium_executable!).
    empty_tools = tmp_path / "tools-no-chromium"
    _write_exec(empty_tools, "claude", "import sys; sys.exit(99)\n")
    with monkeypatch.context() as mp:
        mp.setenv("PATH", str(empty_tools))
        mp.setattr(agent_login, "_DARWIN_CHROMIUM_APP_PATHS", ())
        mp.setattr(agent_login, "_probe_p2b_platform_support", lambda _plat: True)
        with pytest.raises(ValueError, match=r"^gateway_browser_proxy_unsupported$"):
            agent_login.login(
                mgr,
                "claude_code",
                "dev",
                browser_proxy=True,
                token_provider=gateway_proxy.StaticTokenProvider("tok"),
            )
    assert spawns == []

    # Positive control: placing a real executable chromium in PATH resolves via _resolve_chromium_executable!
    real_chromium = _write_exec(empty_tools, "chromium", "import sys; sys.exit(0)\n")
    with monkeypatch.context() as mp:
        mp.setenv("PATH", str(empty_tools))
        mp.setattr(agent_login, "_DARWIN_CHROMIUM_APP_PATHS", ())
        cfg = config.load_config(mgr / "config.json", quiet=True)
        resolved = agent_login._resolve_chromium_executable(mgr, cfg, platform="linux")
        assert resolved == real_chromium.resolve()


@pytest.mark.skipif(os.name != "posix", reason="POSIX fixture setup")
def test_fix35_pi_login_refused_fail_closed_with_operator_guidance(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, _ = isolated_runtime
    src = _make_profile_source(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "pi", "--profile", "dev"]) == cli.EXIT_OK
    capsys.readouterr()

    assert "pi" not in agent_login.POSIX_OPENER_SHIM_HARNESSES
    assert "pi" not in agent_login.DIRECT_LOGIN_SUPPORTED
    assert "pi" not in agent_login.LOGIN

    _mock_tty(monkeypatch)
    spawns: list[Any] = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: spawns.append(a))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: spawns.append(a))

    # Direct login -> refused fail-closed with operator guidance (0 spawns).
    rc_direct = cli.main(["env", "login", "pi", "--profile", "dev"])
    err_direct = capsys.readouterr().err
    assert rc_direct == cli.EXIT_USAGE
    assert "environment_login_unsupported" in err_direct
    assert "/login" in err_direct

    # Gateway --browser-proxy login -> refused fail-closed with operator guidance (0 spawns).
    _update_config(
        mgr,
        lambda d: d.__setitem__(
            "network",
            {"route": "gateway", "gateway": "corp-gw", "gateways": {"corp-gw": _sample_gateway()}},
        ),
    )
    rc_gw = cli.main(["env", "login", "pi", "--profile", "dev", "--browser-proxy"])
    err_gw = capsys.readouterr().err
    assert rc_gw == cli.EXIT_POLICY
    assert "gateway_browser_proxy_unsupported" in err_gw
    assert "/login" in err_gw
    assert spawns == []

    # Positive controls: claude_code and codex_cli remain qualified.
    assert agent_login.qualify_browser_proxy_path("claude_code", platform="linux", p2b_supported=True) == "posix_opener_shim"
    assert agent_login.qualify_browser_proxy_path("codex_cli", platform="win32") == "device_auth"


# ---------------------------------------------------------------------------
# FIX-34: OpenCode CLI --model/-m rewrite, OpenCodeServer provider_id & win32 stop
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_fix34_opencode_cli_model_rewrite_server_provider_id_and_win32_stop_guard(
    isolated_runtime: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_runtime
    oc_src = _make_profile_source(
        tmp_path,
        name="oc-prof",
        models_doc={
            "schema_version": 1,
            "providers": {
                "opencode": {
                    "corp": {
                        "endpoint": "https://api.openai.com/v1",
                        "env_name": "CORP_OC_KEY",
                        "models": ["gpt-5-mini"],
                    }
                }
            },
        },
    )
    assert cli.main(["profile", "install", str(oc_src)]) == cli.EXIT_OK
    assert cli.main(["env", "config", "set", "passable_env_names", '["CORP_OC_KEY"]']) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "opencode", "--profile", "oc-prof"]) == cli.EXIT_OK
    monkeypatch.setenv("CORP_OC_KEY", "oc-secret")

    _update_config(
        mgr,
        lambda d: d.__setitem__(
            "network",
            {"route": "gateway", "gateway": "corp-gw", "gateways": {"corp-gw": _sample_gateway()}},
        ),
    )

    repo = _make_git_repo(tmp_path / "repo-oc-fix34")
    oc_frag = agent_env.resolve_environment(mgr, "opencode", "oc-prof", repair=False)

    # 1. CLI launch rewrites --model / -m `<prov>/<m>` to `<opaque_id>/<m>` cleanly without double-rewriting.
    planned_cli = agent_run.plan(mgr, oc_frag, model="corp/gpt-5-mini", cwd=repo, offline=True)
    oc_cfg_cli = json.loads(planned_cli.env["OPENCODE_CONFIG_CONTENT"])
    corp_opaque_ids = [
        k
        for k, v in oc_cfg_cli["provider"].items()
        if k.startswith("csk_gw_") and v.get("options", {}).get("apiKey") == "{env:CORP_OC_KEY}"
    ]
    assert len(corp_opaque_ids) == 1
    opaque_id = corp_opaque_ids[0]
    assert f"{opaque_id}/gpt-5-mini" in planned_cli.argv
    assert "corp/gpt-5-mini" not in planned_cli.argv
    assert oc_cfg_cli["model"] == f"{opaque_id}/gpt-5-mini"

    # Native -m form also rewritten cleanly (check against its own offline opaque ID).
    planned_native = agent_run.plan(mgr, oc_frag, native_args=["-m", "corp/gpt-5-mini"], cwd=repo, offline=True)
    oc_cfg_native = json.loads(planned_native.env["OPENCODE_CONFIG_CONTENT"])
    native_corp_ids = [
        k
        for k, v in oc_cfg_native["provider"].items()
        if k.startswith("csk_gw_") and v.get("options", {}).get("apiKey") == "{env:CORP_OC_KEY}"
    ]
    assert len(native_corp_ids) == 1
    assert planned_native.argv[-2:] == ("-m", f"{native_corp_ids[0]}/gpt-5-mini")

    # 2. OpenCodeServer propagates adapted.provider_id & rewritten model into server.model (for deliver()) while keeping len(cmd)==1!
    assert (
        cli.main(
            [
                "station",
                "create",
                "st-oc-custom",
                "--agent",
                "opencode",
                "--project",
                str(repo),
                "--profile",
                "oc-prof",
                "--runtime",
                "opencode-server",
                "--model",
                "corp/gpt-5-mini",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    st_path = station_store.station_dir(mgr, "st-oc-custom")
    st_rec = station_store.load(st_path)
    with agent_env.home_lease(mgr, "opencode", "oc-prof") as lfd:
        server = agent_opencode.OpenCodeServer(st_rec, oc_frag, st_path, lfd, gateway_session=_fake_session("corp-gw"))
        try:
            assert server.cmd[1:] == ["serve", "--hostname", "127.0.0.1", "--port", "0"]
            assert server.provider_id is not None and server.provider_id.startswith("csk_gw_")
            assert server.model == {"providerID": server.provider_id, "modelID": "gpt-5-mini"}
            oc_cfg_srv = json.loads(server.env["OPENCODE_CONFIG_CONTENT"])
            assert oc_cfg_srv["provider"]["anthropic"]["api"].endswith("/anthropic/v1")
        finally:
            assert server.stop() is True

    # 3. Positive control: OpenCodeServer with OAuth subscription model anthropic/claude-sonnet-4-5 keeps providerID="anthropic".
    assert (
        cli.main(
            [
                "station",
                "create",
                "st-oc-oauth",
                "--agent",
                "opencode",
                "--project",
                str(repo),
                "--profile",
                "oc-prof",
                "--runtime",
                "opencode-server",
                "--model",
                "anthropic/claude-sonnet-4-5",
                "--mail",
                "none",
            ]
        )
        == cli.EXIT_OK
    )
    st_oauth_path = station_store.station_dir(mgr, "st-oc-oauth")
    st_oauth_rec = station_store.load(st_oauth_path)
    with agent_env.home_lease(mgr, "opencode", "oc-prof") as lfd:
        oauth_srv = agent_opencode.OpenCodeServer(st_oauth_rec, oc_frag, st_oauth_path, lfd, gateway_session=_fake_session("corp-gw"))
        try:
            assert oauth_srv.model == {"providerID": "anthropic", "modelID": "claude-sonnet-4-5"}
        finally:
            assert oauth_srv.stop() is True

    # 4. Windows OpenCodeServer.stop() guard: uses terminate()/kill(), NEVER os.killpg or signal.SIGKILL!
    class _FakeWinProc:
        def __init__(self) -> None:
            self.pid = 99999
            self.terminated = False
            self.returncode: int | None = None
            self.stdout = None

        def poll(self) -> int | None:
            return self.returncode

        def terminate(self) -> None:
            self.terminated = True
            self.returncode = 0

        def kill(self) -> None:
            self.returncode = 1

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            assert self.returncode is not None
            return self.returncode

    fake_srv = object.__new__(agent_opencode.OpenCodeServer)
    fake_srv.healthy = True
    fake_proc = _FakeWinProc()
    fake_srv.process = fake_proc  # type: ignore[assignment]
    fake_srv.drain = None
    fake_srv._cleanup_callbacks = []
    fake_srv._gateway_lease = None

    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setattr(os, "killpg", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("killpg forbidden on win32")), raising=False)
        assert fake_srv.stop() is True
    assert fake_proc.terminated is True
