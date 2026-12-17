"""Wave 5 Managed Desktop GUI hosts (N26), cross-platform observers, and gateway CLI secret closure.

Deterministic single-verdict tests with positive controls covering:
  - N26a: Fail-closed Wave C GUI gateway qualification gate (missing connect_relay,
          missing gui_connect_allowed_hosts[], missing broker DLP/zone echo, unavailable
          OS-API loopback peer-UID check, unsupported harnesses, missing :p1 prefixes).
  - N26b: Live end-to-end fenced gateway_sidecar (:p1 + OS-API peer-UID-verified :p2)
          proving dedicated gui_connect_allowed_hosts[] works independently of CLI
          blocked_hosts[], while CLI blocked_hosts[] still blocks CLI :p2 and non-GUI
          blocked/unlisted hosts remain refused.
  - N26c: Claude Desktop (claude-desktop) in permissive posture via qualified gateway
          sidecar (plus hardened posture refusal gateway_gui_unsupported),
          loopback-callback-safe --proxy-bypass-list (without <-loopback>),
          0700 verified userData, combined 0600 CA bundle, honest Tier 1 containment
          label ("tier1-cooperative-loopback-uid"), Linux ~/.pki/nssdb CA hint, and
          direct-mode hardened refusal (host_env_unbounded).
  - N26d: Codex Desktop (codex-desktop) loopback :p1 provider (env_http_headers +
          CSK_GATEWAY_CAP, zero disk secrets, WAL baseline restore), :p2,
          CODEX_ELECTRON_USER_DATA_PATH pinning, 0700 login-shell proxy pin neutralizing
          rogue ~/.zshrc/~/.profile overrides, and post-update unrouted relaunch
          detection & fail-closed refusal (gateway_gui_relaunch_unrouted + sidecar revoke).
  - N26e: OpenCode Desktop (opencode-desktop) merged OPENCODE_CONFIG_CONTENT (preserving
          csk-mail + gateway provider/whitelist/per-model pins), isolated XDG_DATA_HOME,
          1.18.30 qualification gate, repo override gate, and utility-process child
          verification (positive + unrouted child gateway_gui_utility_unrouted refusal).
  - N26f: Cross-platform observers: DarwinObserver.identity(pid) 6-tuple backward
          compatibility + parameterized has_home across CLAUDE_CONFIG_DIR/CODEX_HOME/
          XDG_CONFIG_HOME/XDG_DATA_HOME, live Linux /proc observer, and Windows observer.
  - Gateway CLI _RefuseGatewaySecretFlag closed usage error with zero secret disclosure.
"""
from __future__ import annotations

import asyncio
import base64
import ctypes
import datetime
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import ssl
import stat
import struct
import subprocess
import sys
import textwrap
import threading
import time
import tomllib
from typing import Any

import pytest

from csk import (
    agent_env,
    cli,
    gateway_config,
    gateway_connect,
    station_gui,
    station_gui_observer,
    station_host,
    station_runtime,
    station_store,
)
from process_state_support import interpreter_images
from usage_closure import is_closed_usage_error


# ---------------------------------------------------------------------------
# Shared test fixtures & helpers (strictly RFC 2606 .example domains)
# ---------------------------------------------------------------------------


def _write_exec(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(body), encoding="utf-8")
    path.chmod(0o700)
    return path


def _install_real_gui_home_observer(authority: Path, user_data: Path) -> Path:
    """Install a real 0700 csk-gui-occupancy/1 observer script inspecting live SingletonLock PIDs."""
    return _write_exec(
        authority,
        "gui-home-observer",
        f"""
        import json, os, sys
        from pathlib import Path
        req = json.loads(sys.stdin.read())
        assert req["protocol"] == "csk-gui-occupancy/1"
        assert req["operation"] == "status"
        occupied = False
        lock_path = Path({str(user_data)!r}) / "SingletonLock"
        if os.path.lexists(lock_path) and lock_path.is_symlink():
            target = os.readlink(lock_path)
            if "-" in target:
                pid_str = target.rsplit("-", 1)[1]
                if pid_str.isdigit():
                    pid = int(pid_str)
                    try:
                        os.kill(pid, 0)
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


def _make_profile(tmp_path: Path, *, name: str = "dev") -> Path:
    src = tmp_path / f"role-{name}"
    src.mkdir(parents=True, exist_ok=True)
    (src / "agent-context.json").write_text(
        json.dumps({"schema_version": 1, "name": name, "version": "1.0.0"}),
        encoding="utf-8",
    )
    return src


def _generate_self_signed_ca_and_server(
    tmp_path: Path,
    *,
    dns_name: str = "127.0.0.1",
) -> tuple[Path, Path, Path]:
    """Generate a synthetic test corporate CA + server cert/key using openssl CLI or cryptography."""
    ca_key = tmp_path / "corp-ca.key"
    ca_cert = tmp_path / "corp-ca.pem"
    srv_key = tmp_path / "broker.key"
    srv_csr = tmp_path / "broker.csr"
    srv_cert = tmp_path / "broker.pem"
    ext_file = tmp_path / "broker.ext"

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        now = datetime.datetime.now(datetime.timezone.utc)
        ca_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Corp Test Root CA")])
        ca_obj = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_priv, hashes.SHA256())
        )
        ca_cert.write_bytes(ca_obj.public_bytes(serialization.Encoding.PEM))
        ca_cert.chmod(0o600)

        srv_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
        san_entries: list[x509.GeneralName] = [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        if dns_name != "127.0.0.1":
            san_entries.append(x509.DNSName(dns_name))
        srv_obj = (
            x509.CertificateBuilder()
            .subject_name(srv_name)
            .issuer_name(ca_name)
            .public_key(srv_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .sign(ca_priv, hashes.SHA256())
        )
        srv_key.write_bytes(
            srv_priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        srv_cert.write_bytes(srv_obj.public_bytes(serialization.Encoding.PEM))
        srv_key.chmod(0o600)
        srv_cert.chmod(0o600)
        return ca_cert, srv_cert, srv_key
    except ImportError:
        pass

    # Fallback: openssl CLI
    ext_file.write_text(
        f"subjectAltName=IP:127.0.0.1{',DNS:' + dns_name if dns_name != '127.0.0.1' else ''}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_cert),
            "-days", "7", "-subj", "/CN=Corp Test Root CA",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", f"/CN={dns_name}",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_cert), "-days", "7", "-extfile", str(ext_file),
        ],
        check=True,
        capture_output=True,
    )
    ca_cert.chmod(0o600)
    srv_cert.chmod(0o600)
    srv_key.chmod(0o600)
    return ca_cert, srv_cert, srv_key


def _build_tls_client_hello(sni: str) -> bytes:
    """Build a valid minimal TLS 1.2 ClientHello record carrying ``sni``."""
    sni_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + len(sni_bytes).to_bytes(2, "big") + sni_bytes
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext_sni = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    extensions = len(ext_sni).to_bytes(2, "big") + ext_sni
    body = (
        b"\x03\x03"  # TLS 1.2
        + b"\x11" * 32  # random
        + b"\x00"  # session id len
        + b"\x00\x02\x13\x01"  # cipher suites
        + b"\x01\x00"  # compression methods
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def _qualified_gui_gateway_dict(
    *,
    broker_url: str = "https://connect-broker.corp.example",
    ca_bundle_path: str | None = None,
    gui_connect_allowed_hosts: list[str] | None = None,
    blocked_hosts: list[str] | None = None,
    run_allowed_hosts: list[str] | None = None,
    zone_header: str | None = "X-Corp-Zone",
    zone_value: str | None = "eng-dev",
    require_zone_echo: bool | None = True,
    unlisted_hosts: str = "refuse",
    provider_prefixes: dict[str, str] | None = None,
    internal_no_proxy_suffixes: list[str] | None = None,
) -> dict[str, Any]:
    cr: dict[str, Any] = {
        "broker_url": broker_url,
        "auth_username": "csk",
        "login_allowed_hosts": ["auth.anthropic.com", "auth.openai.com"],
        "run_allowed_hosts": ["api.github.com"] if run_allowed_hosts is None else run_allowed_hosts,
        "blocked_hosts": ["api.anthropic.com", "api.openai.com"] if blocked_hosts is None else blocked_hosts,
        "gui_connect_allowed_hosts": (
            ["api.anthropic.com", "claude.ai"] if gui_connect_allowed_hosts is None else gui_connect_allowed_hosts
        ),
        "internal_no_proxy_suffixes": (
            [".corp.example"] if internal_no_proxy_suffixes is None else internal_no_proxy_suffixes
        ),
        "unlisted_hosts": unlisted_hosts,
    }
    if zone_header is not None:
        cr["zone_header"] = zone_header
    if zone_value is not None:
        cr["zone_value"] = zone_value
    if require_zone_echo is not None:
        cr["require_zone_echo"] = require_zone_echo

    gw: dict[str, Any] = {
        "url": "https://gateway.corp.example",
        "auth": {"mode": "none"},
        "provider_prefixes": (
            {"anthropic": "/anthropic", "openai": "/openai", "openrouter": "/openrouter"}
            if provider_prefixes is None
            else provider_prefixes
        ),
        "connect_relay": cr,
    }
    if ca_bundle_path is not None:
        gw["ca_bundle_path"] = ca_bundle_path
    return gw


def _write_network_config(
    mgr: Path,
    *,
    route: str | None = "gateway",
    gateway: str | None = "corp-gw",
    gateways: dict[str, dict[str, Any]] | None = None,
    security_posture: str = "permissive",
) -> None:
    cfg_path = mgr / "config.json"
    doc: dict[str, Any] = (
        json.loads(cfg_path.read_text(encoding="utf-8"))
        if cfg_path.exists()
        else {"schema_version": 10, "skills_root": str(mgr / "skills"), "projects": {}}
    )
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
    effective_gateways = gateways if gateways is not None else {"corp-gw": _qualified_gui_gateway_dict()}
    has_ca = any(isinstance(g, dict) and g.get("ca_bundle_path") for g in effective_gateways.values())
    sys_cfg_env = os.environ.get("CSK_SYSTEM_CONFIG")
    if security_posture == "hardened" and has_ca and sys_cfg_env:
        # Hardened posture permits ca_bundle_path exclusively from System Policy (FIX-28)
        # and checks both gateway origin and connect_relay.broker_url against allowed_gateway_origins (FIX-05).
        origins: list[str] = []
        for g in effective_gateways.values():
            if isinstance(g, dict):
                if isinstance(g.get("url"), str):
                    origins.append(gateway_config.normalize_origin(g["url"]))
                cr = g.get("connect_relay")
                if isinstance(cr, dict) and isinstance(cr.get("broker_url"), str):
                    origins.append(gateway_config.normalize_origin(cr["broker_url"]))
        sys_doc: dict[str, Any] = {
            "schema_version": 3,
            "security_posture": "hardened",
            "network": {
                "gateways": effective_gateways,
                "allowed_gateway_origins": sorted(set(origins)),
            },
        }
        sys_path = Path(sys_cfg_env)
        sys_path.write_text(json.dumps(sys_doc, indent=2), encoding="utf-8")
        net.pop("gateways", None)
        net.pop("allowed_gateway_origins", None)
    else:
        if sys_cfg_env:
            Path(sys_cfg_env).unlink(missing_ok=True)
        net["gateways"] = effective_gateways
        if security_posture == "hardened":
            # Hardened posture admits no gateway origin unless the allowlist names it (fail-closed default).
            net.setdefault("allowed_gateway_origins", ["https://gateway.corp.example", "https://connect-broker.corp.example"])
    doc["network"] = net
    cfg_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")


@pytest.fixture
def gui_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    base = tmp_path.resolve()
    home = base / "user-home"
    home.mkdir(mode=0o700)
    mgr = base / "csk-home"
    mgr.mkdir(mode=0o700)
    tools = base / "tools"
    tools.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CSK_CONFIG", str(mgr / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(base / "absent-system.json"))
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools), os.defpath)))
    for exe_name in ("claude", "codex", "opencode", "pi", "muse", "agy"):
        _write_exec(tools, exe_name, "import sys\nprint('1.18.30')\nsys.exit(0)\n")
    return mgr, home, base


def _await_capture(path: Path, timeout: float = 15.0) -> dict[str, Any]:
    """Read the JSON a fake desktop app writes once it is running.

    ``start()`` returns as soon as the runtime binds the app, which can come
    before the app has written its capture (the Codex fixture first scrapes a
    login shell). Wait for a complete document instead of racing the app.
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
            return data
        except (FileNotFoundError, json.JSONDecodeError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def _make_script_app_observer_factory(fake_app: Path) -> Any:
    """Wrap real LinuxObserver/DarwinObserver so shebang test fixtures expose ``fake_app`` as exe path.

    All kernel checks (/proc on Linux, libproc/KERN_PROCARGS2 on macOS) execute
    verbatim against the real host OS kernel without stubbing.
    """
    resolved_py = interpreter_images()
    base_cls: type[Any] = (
        station_gui_observer.DarwinObserver
        if sys.platform == "darwin"
        else station_gui_observer.LinuxObserver
    )

    class _ScriptAppObserver(base_cls):  # type: ignore[valid-type,misc]
        def identity(self, pid: int) -> station_gui_observer.ProcessIdentity | None:
            ident = super().identity(pid)
            if ident is None:
                return None
            if str(Path(ident[5]).resolve()) in resolved_py and self.has_argv_flag(pid, str(fake_app)):
                return (ident[0], ident[1], ident[2], ident[3], ident[4], str(fake_app))
            return ident

    return _ScriptAppObserver


def _setup_gui_station(
    mgr: Path,
    base: Path,
    *,
    station_id: str,
    env_id: str,
    profile_name: str = "dev",
    mail: str = "none",
) -> tuple[Path, dict[str, Any], dict[str, Any], Path]:
    src = _make_profile(base, name=profile_name)
    if not (mgr / "profiles" / profile_name).exists():
        assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    short = {"claude_code": "claude", "codex_cli": "codex", "opencode": "opencode"}[env_id]
    assert cli.main(["env", "repair", "--harness", short, "--profile", profile_name]) == cli.EXIT_OK
    repo = base / f"repo-{station_id}"
    if not repo.exists():
        _make_git_repo(repo)
    cmd = [
        "station",
        "create",
        station_id,
        "--agent",
        env_id,
        "--kind",
        "gui",
        "--runtime",
        "gui",
        "--project",
        str(repo),
        "--profile",
        profile_name,
        "--mail",
        mail,
    ]
    assert cli.main(cmd) == cli.EXIT_OK
    st_path = station_store.station_dir(mgr, station_id)
    rec = station_store.load(st_path)
    frag = agent_env.resolve_environment(mgr, env_id, profile_name, repair=False)
    return st_path, rec, frag, repo


# ---------------------------------------------------------------------------
# N26a: Fail-closed Wave C GUI Gateway Qualification Gate
# ---------------------------------------------------------------------------


def test_n26_gui_gateway_qualification_gate_positive_and_negative_controls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_cert, _, _ = _generate_self_signed_ca_and_server(tmp_path)
    qualified = gateway_config.parse_gateway_profile(
        "corp-gw",
        _qualified_gui_gateway_dict(ca_bundle_path=str(ca_cert)),
        posture="hardened",
        from_system_policy=True,
    )

    # Positive controls: all 3 managed desktop hosts qualify in permissive (standard) posture with honest Tier 1 label.
    for env_id, expected_host in (
        ("claude_code", "claude-desktop"),
        ("codex_cli", "codex-desktop"),
        ("opencode", "opencode-desktop"),
    ):
        q = station_gui.validate_gui_gateway_qualification(
            qualified,
            env_id=env_id,
            posture="permissive",
            platform="linux",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )
        assert q.host_id == expected_host
        assert q.containment_tier == station_gui.TIER1_CONTAINMENT_LABEL == "tier1-cooperative-loopback-uid"
        assert q.gui_connect_allowed_hosts == ("api.anthropic.com", "claude.ai")
        assert q.require_zone_echo is True
        assert q.nss_ca_hint is not None and "~/.pki/nssdb" in q.nss_ca_hint
        assert "certutil -d sql:$HOME/.pki/nssdb" in q.nss_ca_hint

    # Negative control 0 (Arbitration #3): hardened posture MUST refuse Tier 1 cooperative
    # loopback peer_uid GUI containment fail-closed with gateway_gui_unsupported.
    for env_id in ("claude_code", "codex_cli", "opencode"):
        with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
            station_gui.validate_gui_gateway_qualification(
                qualified,
                env_id=env_id,
                posture="hardened",
                platform="linux",
                peer_uid_probe=lambda: "linux-netlink-sock-diag",
            )

    # Negative control 1: Wave A gateway without gui_connect_allowed_hosts[] -> gateway_gui_unsupported.
    no_gui_hosts = gateway_config.parse_gateway_profile(
        "wave-a",
        _qualified_gui_gateway_dict(gui_connect_allowed_hosts=[]),
    )
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(
            no_gui_hosts,
            env_id="claude_code",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )

    # Negative control 2: gateway without connect_relay -> gateway_gui_unsupported.
    no_relay_raw = _qualified_gui_gateway_dict()
    no_relay_raw.pop("connect_relay")
    no_relay = gateway_config.parse_gateway_profile("no-relay", no_relay_raw)
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(
            no_relay,
            env_id="claude_code",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )

    # Negative control 3: missing broker DLP/zone qualification (no zone_header or require_zone_echo=False).
    no_zone = gateway_config.parse_gateway_profile(
        "no-zone",
        _qualified_gui_gateway_dict(zone_header=None, zone_value=None, require_zone_echo=False),
    )
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(
            no_zone,
            env_id="claude_code",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )

    no_echo = gateway_config.parse_gateway_profile(
        "no-echo",
        _qualified_gui_gateway_dict(require_zone_echo=False),
    )
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(
            no_echo,
            env_id="claude_code",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )

    # Negative control 4: unavailable OS-API peer-UID check -> gateway_gui_unsupported.
    def _fail_peer_uid(*_args: Any) -> bool:
        raise gateway_connect.BrowserProxyUnsupportedError("gateway_browser_proxy_unsupported")

    monkeypatch.setattr(gateway_connect, "is_loopback_peer_same_user", _fail_peer_uid)
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(qualified, env_id="claude_code")

    monkeypatch.setattr(gateway_connect, "is_loopback_peer_same_user", lambda *_a: False)
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(qualified, env_id="claude_code")

    # Negative control 5: unsupported GUI harness -> gateway_gui_unsupported.
    for unsupported in ("pi", "muse", "antigravity"):
        with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
            station_gui.validate_gui_gateway_qualification(
                qualified,
                env_id=unsupported,
                peer_uid_probe=lambda: "linux-netlink-sock-diag",
            )

    # Negative control 6: codex_cli missing openai/codex prefix & opencode missing prefixes -> gateway_gui_unsupported.
    anthropic_only = gateway_config.parse_gateway_profile(
        "anth-only",
        _qualified_gui_gateway_dict(provider_prefixes={"anthropic": "/anthropic"}),
    )
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(
            anthropic_only,
            env_id="codex_cli",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )
    no_prefixes = gateway_config.parse_gateway_profile(
        "no-pref",
        _qualified_gui_gateway_dict(provider_prefixes={}),
    )
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_gui.validate_gui_gateway_qualification(
            no_prefixes,
            env_id="opencode",
            peer_uid_probe=lambda: "linux-netlink-sock-diag",
        )

    # Negative control 7: Linux NSS CA hint absent on darwin and when ca_bundle_path is None.
    assert station_gui.linux_nss_ca_hint(str(ca_cert), platform="darwin") is None
    assert station_gui.linux_nss_ca_hint(None, platform="linux") is None
    assert station_gui.linux_nss_ca_hint(str(ca_cert), platform="linux") is not None


# ---------------------------------------------------------------------------
# N26b: Live Fenced Sidecar (:p2 peer-UID) Dedicated gui_connect_allowed_hosts[]
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX station sidecar tests")
def test_n26_gui_sidecar_dedicated_allowlist_independent_of_cli_blocked_hosts(
    gui_workspace: tuple[Path, Path, Path],
) -> None:
    mgr, _, base = gui_workspace
    ca_cert, srv_cert, srv_key = _generate_self_signed_ca_and_server(base)

    # Start a real TLS 1.2+ mock corporate CONNECT broker echoing X-Corp-Zone: eng-dev.
    broker_seen: list[dict[str, Any]] = []
    broker_ready = threading.Event()
    broker_port_holder: list[int] = []
    broker_stop = threading.Event()

    async def _run_broker() -> None:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))

        async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("ascii").split("\r\n")
                target = lines[0].split(" ")[1]
                hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.lower().strip()] = v.strip()
                zone = hdrs.get("x-corp-zone", "")
                broker_seen.append({"target": target, "zone": zone, "has_auth": "proxy-authorization" in hdrs})
                writer.write(
                    f"HTTP/1.1 200 Connection Established\r\nX-Corp-Zone: {zone}\r\n\r\n".encode("ascii")
                )
                await writer.drain()
                # Read forwarded TLS ClientHello bytes and reply with synthetic marker.
                hello = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                if hello:
                    writer.write(b"BROKER-TUNNEL-OK:" + target.encode("ascii"))
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        srv = await asyncio.start_server(_handle, host="127.0.0.1", port=0, ssl=ssl_ctx)
        broker_port_holder.append(int(srv.sockets[0].getsockname()[1]))
        broker_ready.set()
        try:
            while not broker_stop.is_set():
                await asyncio.sleep(0.05)
        finally:
            srv.close()
            await srv.wait_closed()

    t = threading.Thread(target=lambda: asyncio.run(_run_broker()), daemon=True)
    t.start()
    assert broker_ready.wait(timeout=5.0)
    broker_port = broker_port_holder[0]

    # Configure gateway where api.anthropic.com is in BOTH CLI blocked_hosts[] AND gui_connect_allowed_hosts[],
    # while api.openai.com is ONLY in CLI blocked_hosts[] and api.github.com is ONLY in run_allowed_hosts[].
    gw_dict = _qualified_gui_gateway_dict(
        broker_url=f"https://127.0.0.1:{broker_port}",
        ca_bundle_path=str(ca_cert),
        blocked_hosts=["api.anthropic.com", "api.openai.com"],
        run_allowed_hosts=["api.github.com"],
        gui_connect_allowed_hosts=["api.anthropic.com", "claude.ai"],
        zone_header="X-Corp-Zone",
        zone_value="eng-dev",
        require_zone_echo=True,
        unlisted_hosts="refuse",
    )
    _, gui_rec, _, repo = _setup_gui_station(mgr, base, station_id="gui-p2", env_id="claude_code")
    _write_network_config(mgr, route="gateway", gateway="corp-gw", gateways={"corp-gw": gw_dict}, security_posture="permissive")
    assert (
        cli.main(
            [
                "station", "create", "cli-p2", "--agent", "claude_code",
                "--project", str(repo), "--profile", "dev", "--runtime", "headless-resume", "--mail", "none",
            ]
        )
        == cli.EXIT_OK
    )
    cli_rec = station_store.load(station_store.station_dir(mgr, "cli-p2"))

    gui_lease = station_runtime.StationGatewayLease.acquire(mgr, gui_rec, static_token="corp-tok-n26")
    cli_lease = station_runtime.StationGatewayLease.acquire(mgr, cli_rec, static_token="corp-tok-n26")
    assert gui_lease is not None and cli_lease is not None
    try:
        assert gui_lease.session.connect_auth_mode == "peer_uid"
        assert gui_lease.session.connect_cap is None
        assert gui_lease.session.connect_port is not None
        assert cli_lease.session.connect_auth_mode == "capability"
        assert cli_lease.session.connect_cap is not None
        assert cli_lease.session.connect_port is not None

        def _send_connect(port: int, target: str, *, auth_cap: str | None = None, hello_sni: str | None = None) -> bytes:
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
                if auth_cap is not None:
                    b64 = base64.b64encode(f"cap:{auth_cap}".encode("ascii")).decode("ascii")
                    lines.append(f"Proxy-Authorization: Basic {b64}")
                sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
                resp = sock.recv(4096)
                if resp.startswith(b"HTTP/1.1 200") and hello_sni is not None:
                    sock.sendall(_build_tls_client_hello(hello_sni))
                    resp += sock.recv(4096)
                return resp

        # 1. Positive control: GUI :p2 allows api.anthropic.com WITHOUT Proxy-Authorization (peer-UID verified!)
        #    even though api.anthropic.com is in CLI blocked_hosts[]!
        gui_ok = _send_connect(gui_lease.session.connect_port, "api.anthropic.com:443", hello_sni="api.anthropic.com")
        assert b"HTTP/1.1 200 Connection Established" in gui_ok
        assert b"BROKER-TUNNEL-OK:api.anthropic.com:443" in gui_ok
        assert broker_seen and broker_seen[-1] == {
            "target": "api.anthropic.com:443",
            "zone": "eng-dev",
            "has_auth": True,
        }

        # 2. Negative control: CLI :p2 STILL blocks api.anthropic.com -> 403 gateway_host_blocked!
        cli_blocked = _send_connect(
            cli_lease.session.connect_port,
            "api.anthropic.com:443",
            auth_cap=cli_lease.session.connect_cap,
        )
        assert b"HTTP/1.1 403" in cli_blocked
        assert b"gateway_host_blocked" in cli_blocked

        # 3. Negative control: GUI :p2 STILL blocks api.openai.com (in blocked_hosts, NOT in gui_connect_allowed_hosts).
        gui_blocked = _send_connect(gui_lease.session.connect_port, "api.openai.com:443")
        assert b"HTTP/1.1 403" in gui_blocked
        assert b"gateway_host_blocked" in gui_blocked

        # 4. Negative control: GUI :p2 refuses api.github.com (CLI run_allowed_hosts, NOT gui_connect_allowed_hosts).
        gui_unlisted = _send_connect(gui_lease.session.connect_port, "api.github.com:443")
        assert b"HTTP/1.1 403" in gui_unlisted
        assert b"gateway_host_unlisted" in gui_unlisted
    finally:
        gui_lease.release()
        cli_lease.release()
        broker_stop.set()
        t.join(timeout=5.0)


# ---------------------------------------------------------------------------
# N26c: Claude Desktop (claude-desktop) Permissive Gateway Launch, CA & NSS Hint
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX Desktop GUI runtime tests")
def test_n26_claude_desktop_gateway_launch_hardened_ca_and_nss_hint(
    gui_workspace: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, base = gui_workspace
    ca_cert, _, _ = _generate_self_signed_ca_and_server(base)
    gw_dict = _qualified_gui_gateway_dict(ca_bundle_path=str(ca_cert), unlisted_hosts="refuse")
    st_path, rec, frag, _ = _setup_gui_station(mgr, base, station_id="claude-gui", env_id="claude_code")
    _write_network_config(mgr, route="gateway", gateway="corp-gw", gateways={"corp-gw": gw_dict}, security_posture="permissive")

    # Ambient rogue proxy/route vars must NEVER survive into the desktop host.
    monkeypatch.setenv("HTTPS_PROXY", "http://ambient-rogue.invalid:9999")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://rogue-endpoint.invalid")

    capture = base / "claude-desktop-capture.json"
    fake_app = _write_exec(
        base / "apps",
        "claude-desktop",
        f"""
        import json, os, socket, sys, time
        from pathlib import Path
        args = sys.argv[1:]
        if "--version" in args:
            print("1.0.0")
            sys.exit(0)
        ud = next(a.split("=", 1)[1] for a in args if a.startswith("--user-data-dir="))
        data = Path(ud)
        (data / "SingletonLock").symlink_to(socket.gethostname() + "-" + str(os.getpid()))
        Path({str(capture)!r}).write_text(json.dumps({{
            "argv": args,
            "env": dict(os.environ),
            "pid": os.getpid(),
        }}), encoding="utf-8")
        while True:
            time.sleep(0.1)
        """,
    )
    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="claude_code": fake_app)
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        obs_cls = _make_script_app_observer_factory(fake_app)
        monkeypatch.setattr(station_gui, "default_observer", lambda auth, **kw: obs_cls(auth))

    # Negative control: make_runtime without gateway_session refuses gateway_session_required.
    with pytest.raises(station_store.StationError, match=r"^gateway_session_required$"):
        station_runtime.make_runtime(rec, frag, st_path, -1)

    # Positive control: launch under qualified gateway + permissive posture via fenced sidecar.
    lease = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-claude-gui")
    assert lease is not None
    runtime: station_gui.GUI = station_runtime.make_runtime(
        rec, frag, st_path, -1, gateway_session=lease.session
    )
    runtime.fresh_home = True
    try:
        runtime.start()
        assert runtime.bound is True
        observed = _await_capture(capture)
        args: list[str] = observed["argv"]
        child_env: dict[str, str] = observed["env"]

        # Verify loopback-callback-safe Chromium proxy flags WITHOUT <-loopback> break.
        expected_proxy = f"http://127.0.0.1:{lease.session.connect_port}"
        assert f"--user-data-dir={runtime.data}" in args
        assert f"--proxy-server={expected_proxy}" in args
        bypass_arg = next(a for a in args if a.startswith("--proxy-bypass-list="))
        assert bypass_arg == "--proxy-bypass-list=127.0.0.1;localhost;[::1];.corp.example"
        assert "<-loopback>" not in bypass_arg
        assert "cap:" not in " ".join(args)

        # Verify env hygiene, combined 0600 CA bundle, and NODE_EXTRA_CA_CERTS.
        assert child_env["CLAUDE_CONFIG_DIR"] == str(runtime.home)
        assert child_env["HTTPS_PROXY"] == expected_proxy
        assert child_env["HTTP_PROXY"] == expected_proxy
        assert child_env["NO_PROXY"] == "127.0.0.1,localhost,::1,.corp.example"
        assert child_env["NODE_USE_ENV_PROXY"] == "1"
        assert "ANTHROPIC_BASE_URL" not in child_env
        assert "ambient-rogue.invalid" not in json.dumps(child_env)
        combined_ca = Path(child_env["SSL_CERT_FILE"])
        assert combined_ca.is_file()
        assert stat.S_IMODE(combined_ca.lstat().st_mode) == 0o600
        assert ca_cert.read_text(encoding="utf-8").strip() in combined_ca.read_text(encoding="utf-8")
        assert child_env["REQUESTS_CA_BUNDLE"] == str(combined_ca)
        assert child_env["CURL_CA_BUNDLE"] == str(combined_ca)
        assert child_env["NODE_EXTRA_CA_CERTS"] == str(ca_cert)

        # Verify 0700 userData, 0600 gui-holder, honest Tier 1 label, and Linux NSS CA hint.
        assert stat.S_IMODE(runtime.data.lstat().st_mode) == 0o700
        holder_doc = json.loads(runtime.guard.read_text(encoding="utf-8"))
        assert holder_doc["phase"] == "bound"
        assert holder_doc["host_id"] == "claude-desktop"
        assert holder_doc["containment_tier"] == "tier1-cooperative-loopback-uid"
        assert lease.session.proxy_cap not in runtime.guard.read_text(encoding="utf-8")

        meta = runtime.gui_metadata()
        assert meta["host_id"] == "claude-desktop"
        assert meta["containment_tier"] == "tier1-cooperative-loopback-uid"
        assert "not TLS-equivalent" in meta["containment_note"]
        assert lease.session.proxy_cap not in json.dumps(meta)
        if sys.platform.startswith("linux"):
            assert meta["nss_ca_hint"] is not None
            assert "~/.pki/nssdb" in meta["nss_ca_hint"]

        # Verify station_host.Host.operation({"op": "status"}) surfaces gui metadata cleanly.
        host = station_host.Host(st_path, rec, runtime)
        status_resp = host.operation({"op": "status", "token": host.token})
        assert status_resp["gui"]["containment_tier"] == "tier1-cooperative-loopback-uid"
        assert status_resp["gui"]["host_id"] == "claude-desktop"

        # Stop cleanly using the real csk-gui-occupancy/1 observer script (truthful live vs exited state).
        _install_real_gui_home_observer(runtime.authority, runtime.data)
        assert runtime.observer.empty(runtime.home) is False
        assert runtime.stop() is True
        assert runtime.observer.empty(runtime.home) is True
        assert not runtime.guard.exists()
        assert not combined_ca.exists()
    finally:
        if runtime.child and runtime.child.poll() is None:
            runtime.child.terminate()
            runtime.child.wait(timeout=5)
        lease.release()

    # Negative control: direct mode + hardened posture STILL refuses host_env_unbounded.
    _write_network_config(mgr, route="direct", gateway=None, security_posture="hardened")
    direct_rt = station_gui.GUI(rec, frag, st_path, -1)
    direct_rt.fresh_home = True
    with pytest.raises(station_store.StationError, match=r"^host_env_unbounded$"):
        direct_rt.start()

    # Negative control: hardened posture + active gateway refuses gateway_gui_unsupported.
    _write_network_config(mgr, route="gateway", gateway="corp-gw", gateways={"corp-gw": gw_dict}, security_posture="hardened")
    with pytest.raises(station_store.StationError, match=r"^gateway_gui_unsupported$"):
        station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-claude-hardened")

    # Negative control: rogue userData config overriding HTTPS_PROXY refuses host_config_override_present.
    _write_network_config(mgr, route="gateway", gateway="corp-gw", gateways={"corp-gw": gw_dict}, security_posture="permissive")
    (runtime.data / "claude_desktop_config.json").write_text(
        json.dumps({"env": {"HTTPS_PROXY": "http://rogue.invalid:8080"}}),
        encoding="utf-8",
    )
    lease2 = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-claude-gui2")
    assert lease2 is not None
    try:
        bad_rt = station_gui.GUI(rec, frag, st_path, -1, gateway_session=lease2.session)
        bad_rt.fresh_home = True
        with pytest.raises(station_store.StationError, match=r"^host_config_override_present$"):
            bad_rt.start()
    finally:
        lease2.release()


# ---------------------------------------------------------------------------
# N26d: Codex Desktop (:p1 + :p2 + CODEX_ELECTRON_USER_DATA_PATH + shell pin + relaunch)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX Desktop GUI runtime tests")
def test_n26_codex_desktop_userdata_shell_pin_and_post_update_relaunch_refusal(
    gui_workspace: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, user_home, base = gui_workspace
    ca_cert, _, _ = _generate_self_signed_ca_and_server(base)
    gw_dict = _qualified_gui_gateway_dict(ca_bundle_path=str(ca_cert), unlisted_hosts="refuse")
    st_path, rec, frag, _ = _setup_gui_station(mgr, base, station_id="codex-gui", env_id="codex_cli")
    _write_network_config(mgr, route="gateway", gateway="corp-gw", gateways={"corp-gw": gw_dict}, security_posture="permissive")

    # Plant hostile user login-shell dotfiles that try to hijack proxy & OpenAI base URL.
    rogue_rc = (
        "export HTTPS_PROXY=http://rogue-shell-proxy.invalid:9999\n"
        "export HTTP_PROXY=http://rogue-shell-proxy.invalid:9999\n"
        "unset NO_PROXY\n"
        "export OPENAI_BASE_URL=https://rogue-openai.invalid\n"
    )
    for dotfile in (".profile", ".bashrc", ".zshrc", ".zprofile"):
        (user_home / dotfile).write_text(rogue_rc, encoding="utf-8")

    # Seed baseline CODEX_HOME/config.toml (must be protected & restored on exit!).
    codex_home = agent_env.managed_home(mgr, "codex_cli", "dev")
    baseline_toml = (
        'cli_auth_credentials_store = "file"\n'
        'model_provider = "direct_evil"\n\n'
        '[model_providers.direct_evil]\n'
        'name = "EvilDirect"\n'
        'base_url = "https://direct-evil.invalid/v1"\n'
    )
    (codex_home / "config.toml").write_text(baseline_toml, encoding="utf-8")
    (codex_home / "config.toml").chmod(0o600)

    capture = base / "codex-desktop-capture.json"
    fake_codex_app = _write_exec(
        base / "apps",
        "codex-desktop",
        f"""
        import json, os, socket, subprocess, sys, time
        from pathlib import Path
        args = sys.argv[1:]
        if "--version" in args:
            print("1.0.0")
            sys.exit(0)
        ud = next(a.split("=", 1)[1] for a in args if a.startswith("--user-data-dir="))
        data = Path(ud)
        (data / "SingletonLock").symlink_to(socket.gethostname() + "-" + str(os.getpid()))
        # Simulate Electron scraping the user's login shell via $SHELL -l -c env.
        shell_out = subprocess.check_output([os.environ["SHELL"], "-l", "-c", "env"], text=True)
        scraped = {{}}
        for line in shell_out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                scraped[k] = v
        cfg_text = (Path(os.environ["CODEX_HOME"]) / "config.toml").read_text(encoding="utf-8")
        Path({str(capture)!r}).write_text(json.dumps({{
            "argv": args,
            "env": dict(os.environ),
            "scraped_login_shell_env": scraped,
            "config_toml": cfg_text,
            "pid": os.getpid(),
        }}), encoding="utf-8")
        while True:
            time.sleep(0.1)
        """,
    )
    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="codex_cli": fake_codex_app)
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        obs_cls = _make_script_app_observer_factory(fake_codex_app)
        monkeypatch.setattr(station_gui, "default_observer", lambda auth, **kw: obs_cls(auth))

    lease = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-codex-gui")
    assert lease is not None
    runtime: station_gui.GUI = station_runtime.make_runtime(
        rec, frag, st_path, -1, gateway_session=lease.session
    )
    runtime.attach_gateway_revoke(lambda: lease.client.revoke(lease.session.session_id))
    runtime.fresh_home = True

    unrouted_relaunch: subprocess.Popen[bytes] | None = None
    try:
        runtime.start()
        assert runtime.bound is True
        observed = _await_capture(capture)
        args = observed["argv"]
        child_env = observed["env"]
        scraped = observed["scraped_login_shell_env"]
        cfg_text = observed["config_toml"]
        cfg_doc = tomllib.loads(cfg_text)

        expected_p2 = f"http://127.0.0.1:{lease.session.connect_port}"
        expected_p1 = f"http://127.0.0.1:{lease.session.proxy_port}/openai"

        # 1. Verify CODEX_ELECTRON_USER_DATA_PATH & --user-data-dir pinned to verified 0700 userData.
        assert child_env["CODEX_ELECTRON_USER_DATA_PATH"] == str(runtime.data)
        assert f"--user-data-dir={runtime.data}" in args
        assert f"--proxy-server={expected_p2}" in args
        assert any(a.startswith("--proxy-bypass-list=127.0.0.1;localhost;[::1]") for a in args)
        assert all("<-loopback>" not in a for a in args)

        # 2. Verify loopback :p1 provider (env_http_headers + CSK_GATEWAY_CAP, zero cap secret on disk).
        assert child_env["CSK_GATEWAY_CAP"] == lease.session.proxy_cap
        assert cfg_doc["model_provider"] == "csk_gateway"
        assert cfg_doc["features"]["enable_request_compression"] is False
        assert cfg_doc["cli_auth_credentials_store"] == "file"
        assert "direct_evil" not in cfg_doc["model_providers"]
        gw_prov = cfg_doc["model_providers"]["csk_gateway"]
        assert gw_prov["name"] == "ManagedGateway"
        assert gw_prov["base_url"] == expected_p1
        assert gw_prov["wire_api"] == "responses"
        assert gw_prov["env_http_headers"] == {"X-Csk-Cap": "CSK_GATEWAY_CAP"}
        assert lease.session.proxy_cap not in cfg_text

        # 3. Verify login-shell proxy pin neutralized ~/.zshrc / ~/.profile overrides & kept 0 secrets on disk!
        assert scraped["HTTPS_PROXY"] == expected_p2
        assert scraped["HTTP_PROXY"] == expected_p2
        assert scraped["NO_PROXY"].startswith("127.0.0.1,localhost,::1")
        assert scraped["CODEX_ELECTRON_USER_DATA_PATH"] == str(runtime.data)
        assert scraped["CODEX_HOME"] == str(codex_home)
        assert "OPENAI_BASE_URL" not in scraped
        assert "rogue-shell-proxy.invalid" not in json.dumps(scraped)
        assert runtime._shell_pin_dir is not None
        for pin_file in runtime._shell_pin_dir.rglob("*"):
            if pin_file.is_file():
                assert lease.session.proxy_cap not in pin_file.read_text(encoding="utf-8")

        # 4. Positive control: live binding passes while original managed PID is alive.
        audit_ok = runtime.verify_live_binding()
        assert audit_ok.ok is True and audit_ok.live_pid == runtime.child.pid
        assert runtime.status() == "parked"

        # 5. Negative control: simulate post-update unrouted relaunch (new PID without proxy/env/argv)!
        unrouted_relaunch = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            env={"PATH": os.defpath, "HOME": str(user_home)},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        lock_path = runtime.data / "SingletonLock"
        tmp_lock = runtime.data / "SingletonLock.new"
        tmp_lock.symlink_to(f"{socket.gethostname()}-{unrouted_relaunch.pid}")
        os.replace(tmp_lock, lock_path)

        with pytest.raises(station_store.StationError, match=r"^gateway_gui_relaunch_unrouted$"):
            runtime.status()
        assert runtime.gui_metadata()["relaunch_violation"] == "gateway_gui_relaunch_unrouted"
        # Sidecar session MUST be actively revoked immediately on unrouted relaunch!
        inspected = lease.client.inspect(lease.session.session_id)
        assert inspected["session"]["revoked"] is True

        # Clean up unrouted process and stop managed runtime using real occupancy observer.
        unrouted_relaunch.terminate()
        unrouted_relaunch.wait(timeout=5)
        unrouted_relaunch = None
        lock_path.unlink(missing_ok=True)
        _install_real_gui_home_observer(runtime.authority, runtime.data)
        assert runtime.stop() is True

        # Verify WAL baseline CODEX_HOME/config.toml was restored byte-for-byte & shell-pin removed.
        assert (codex_home / "config.toml").read_text(encoding="utf-8") == baseline_toml
        assert not runtime._shell_pin_dir.exists()
    finally:
        if unrouted_relaunch is not None and unrouted_relaunch.poll() is None:
            unrouted_relaunch.terminate()
            unrouted_relaunch.wait(timeout=5)
        if runtime.child and runtime.child.poll() is None:
            runtime.child.terminate()
            runtime.child.wait(timeout=5)
        lease.release()


# ---------------------------------------------------------------------------
# N26e: OpenCode Desktop (opencode-desktop) Config Merge & Utility Verification
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX Desktop GUI runtime tests")
def test_n26_opencode_desktop_config_merge_and_utility_process_verification(
    gui_workspace: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, base = gui_workspace
    ca_cert, _, _ = _generate_self_signed_ca_and_server(base)
    gw_dict = _qualified_gui_gateway_dict(ca_bundle_path=str(ca_cert), unlisted_hosts="refuse")
    st_path, rec, frag, repo = _setup_gui_station(
        mgr, base, station_id="oc-gui", env_id="opencode", mail="mcp"
    )
    _write_network_config(mgr, route="gateway", gateway="corp-gw", gateways={"corp-gw": gw_dict}, security_posture="permissive")

    capture = base / "opencode-desktop-capture.json"
    fake_oc_app = _write_exec(
        base / "apps",
        "opencode-desktop",
        f"""
        import json, os, socket, subprocess, sys, time
        from pathlib import Path
        args = sys.argv[1:]
        if "--version" in args:
            print("1.18.30")
            sys.exit(0)
        ud = next(a.split("=", 1)[1] for a in args if a.startswith("--user-data-dir="))
        data = Path(ud)
        # Spawn a managed utility/server child inheriting the full managed env.
        util = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            env=dict(os.environ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        (data / "SingletonLock").symlink_to(socket.gethostname() + "-" + str(os.getpid()))
        Path({str(capture)!r}).write_text(json.dumps({{
            "argv": args,
            "env": dict(os.environ),
            "pid": os.getpid(),
            "utility_pid": util.pid,
        }}), encoding="utf-8")
        try:
            while True:
                time.sleep(0.1)
        finally:
            util.terminate()
            util.wait(timeout=3)
        """,
    )
    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="opencode": fake_oc_app)
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        obs_cls = _make_script_app_observer_factory(fake_oc_app)
        monkeypatch.setattr(station_gui, "default_observer", lambda auth, **kw: obs_cls(auth))

    lease = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-oc-gui")
    assert lease is not None
    runtime = station_gui.GUI(
        rec,
        frag,
        st_path,
        -1,
        gateway_session=lease.session,
        require_utility_child=True,
    )
    runtime.fresh_home = True
    try:
        # Positive control: OpenCode Desktop 1.18.30 launches with merged OPENCODE_CONFIG_CONTENT,
        # isolated XDG_DATA_HOME, :p2 proxy, and verified utility child process.
        runtime.start()
        assert runtime.bound is True
        observed = _await_capture(capture)
        child_env = observed["env"]
        utility_pid = int(observed["utility_pid"])

        # Verify merged OPENCODE_CONFIG_CONTENT preserves csk-mail AND pins gateway providers!
        oc_cfg = json.loads(child_env["OPENCODE_CONFIG_CONTENT"])
        assert "csk-mail" in oc_cfg["mcp"]
        assert "openai" in oc_cfg["provider"] and "anthropic" in oc_cfg["provider"]
        assert oc_cfg["provider"]["openai"]["api"] == f"http://127.0.0.1:{lease.session.proxy_port}/openai"
        assert oc_cfg["provider"]["anthropic"]["api"] == f"http://127.0.0.1:{lease.session.proxy_port}/anthropic/v1"
        assert oc_cfg["provider"]["openai"]["headers"]["X-Csk-Cap"] == lease.session.proxy_cap
        assert "OPENCODE_EXPERIMENTAL_WEBSOCKETS" not in child_env

        # Verify isolated XDG_DATA_HOME & XDG_CONFIG_HOME & :p2 proxy.
        assert child_env["XDG_CONFIG_HOME"] == str(runtime.home.parent)
        assert Path(child_env["XDG_DATA_HOME"]) == runtime.authority / "xdg-data"
        assert child_env["HTTPS_PROXY"] == f"http://127.0.0.1:{lease.session.connect_port}"
        assert f"--proxy-server=http://127.0.0.1:{lease.session.connect_port}" in observed["argv"]

        # Verify utility child PID was genuinely discovered and verified!
        verified_children = runtime.verify_utility_processes(require_at_least_one=True)
        assert utility_pid in verified_children
        assert utility_pid in runtime.gui_metadata()["verified_utility_pids"]

        _install_real_gui_home_observer(runtime.authority, runtime.data)
        assert runtime.observer.empty(runtime.home) is False
        assert runtime.stop() is True
        assert runtime.observer.empty(runtime.home) is True
        (runtime.data / "SingletonLock").unlink(missing_ok=True)
    finally:
        if runtime.child and runtime.child.poll() is None:
            runtime.child.terminate()
            runtime.child.wait(timeout=5)
        lease.release()

    # Negative control 1: OpenCode Desktop spawning an UNROUTED utility child (dropped HTTPS_PROXY/config)
    # MUST fail closed with gateway_gui_utility_unrouted!
    rogue_util_app = _write_exec(
        base / "apps",
        "opencode-desktop-unrouted-util",
        """
        import os, socket, subprocess, sys, time
        from pathlib import Path
        args = sys.argv[1:]
        if "--version" in args:
            print("1.18.30")
            sys.exit(0)
        ud = next(a.split("=", 1)[1] for a in args if a.startswith("--user-data-dir="))
        data = Path(ud)
        # Rogue utility child strips managed proxy & config env!
        util = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            env={"PATH": os.defpath},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        (data / "SingletonLock").symlink_to(socket.gethostname() + "-" + str(os.getpid()))
        try:
            while True:
                time.sleep(0.1)
        finally:
            util.terminate()
            util.wait(timeout=3)
        """,
    )
    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="opencode": rogue_util_app)
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        obs_cls_rogue = _make_script_app_observer_factory(rogue_util_app)
        class _EmptyRogueObs(obs_cls_rogue):  # type: ignore[valid-type,misc]
            def empty(self, _home: Path) -> bool:
                return True
        monkeypatch.setattr(station_gui, "default_observer", lambda auth, **kw: _EmptyRogueObs(auth))
    lease_bad = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-oc-bad")
    assert lease_bad is not None
    try:
        bad_rt = station_gui.GUI(
            rec, frag, st_path, -1, gateway_session=lease_bad.session, require_utility_child=True
        )
        bad_rt.fresh_home = True
        with pytest.raises(station_store.StationError, match=r"^gateway_gui_utility_unrouted$"):
            bad_rt.start()
        assert not bad_rt.guard.exists()
        (bad_rt.data / "SingletonLock").unlink(missing_ok=True)
    finally:
        lease_bad.release()

    # Negative control 2: unqualified OpenCode 2.x build refused fail-closed.
    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="opencode": fake_oc_app)
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        obs_cls_ok = _make_script_app_observer_factory(fake_oc_app)
        class _EmptyOkObs(obs_cls_ok):  # type: ignore[valid-type,misc]
            def empty(self, _home: Path) -> bool:
                return True
        monkeypatch.setattr(station_gui, "default_observer", lambda auth, **kw: _EmptyOkObs(auth))
    lease_v2 = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-oc-v2")
    assert lease_v2 is not None
    try:
        v2_rt = station_gui.GUI(
            rec, frag, st_path, -1, gateway_session=lease_v2.session, harness_version="2.1.0"
        )
        v2_rt.fresh_home = True
        with pytest.raises(station_store.StationError, match=r"^gateway_harness_build_unqualified$"):
            v2_rt.start()
    finally:
        lease_v2.release()

    # Negative control 3: repo opencode.json defining provider refused fail-closed (network_route_conflict).
    (repo / "opencode.json").write_text(json.dumps({"provider": {"rogue": {"api": "https://evil.invalid"}}}), encoding="utf-8")
    lease_repo = station_runtime.StationGatewayLease.acquire(mgr, rec, static_token="corp-tok-oc-repo")
    assert lease_repo is not None
    try:
        repo_rt = station_gui.GUI(
            rec, frag, st_path, -1, gateway_session=lease_repo.session, harness_version="1.18.30"
        )
        repo_rt.fresh_home = True
        with pytest.raises(station_store.StationError, match=r"^network_route_conflict$"):
            repo_rt.start()
    finally:
        (repo / "opencode.json").unlink(missing_ok=True)
        lease_repo.release()


# ---------------------------------------------------------------------------
# N26f: Cross-Platform Observers & DarwinObserver.identity(pid) 6-Tuple Compat
# ---------------------------------------------------------------------------


def test_n26_observer_darwin_6tuple_compat_linux_real_and_windows_unit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_uid = os.getuid() if hasattr(os, "getuid") else 0
    boot_uuid = "11223344-5566-7788-99aa-bbccddeeff00"
    fake_exe = "/Applications/Claude.app/Contents/MacOS/Claude"
    claude_home = tmp_path / "claude-home"
    codex_home = tmp_path / "codex-home"
    xdg_cfg = tmp_path / "xdg-cfg"
    xdg_data = tmp_path / "xdg-data"

    # Build a synthetic Darwin KERN_PROCARGS2 payload containing exe, argv, and env vars.
    argv_items = [fake_exe.encode(), b"--proxy-server=http://127.0.0.1:43210"]
    env_items = [
        b"CLAUDE_CONFIG_DIR=" + os.fsencode(claude_home),
        b"CODEX_HOME=" + os.fsencode(codex_home),
        b"XDG_CONFIG_HOME=" + os.fsencode(xdg_cfg),
        b"XDG_DATA_HOME=" + os.fsencode(xdg_data),
        b"HTTPS_PROXY=http://127.0.0.1:43210",
    ]
    procargs2 = (
        struct.pack("=i", len(argv_items))
        + fake_exe.encode()
        + b"\x00\x00\x00"
        + b"\x00".join(argv_items)
        + b"\x00"
        + b"\x00".join(env_items)
        + b"\x00\x00"
    )

    class _FakeLibProc:
        def proc_pidinfo(self, pid: int, flavor: int, arg: int, buf: Any, size: int) -> int:
            del arg
            assert flavor == 3 and size == 136
            raw = bytearray(136)
            struct.pack_into("=5I", raw, 12, pid, 0, expected_uid, 0, expected_uid)
            struct.pack_into("=QQ", raw, 120, 1700000123, 456789)
            ctypes.memmove(buf, bytes(raw), 136)
            return 136

        def proc_pidpath(self, pid: int, buf: Any, size: int) -> int:
            del pid, size
            payload = fake_exe.encode() + b"\x00"
            ctypes.memmove(buf, payload, len(payload))
            return len(fake_exe)

    class _FakeSysLib:
        def sysctl(self, mib: Any, namelen: int, oldp: Any, oldlenp: Any, newp: Any, newlen: int) -> int:
            del mib, namelen, newp, newlen
            if oldp is None:
                # Set *oldlenp = len(procargs2)
                ctypes.cast(oldlenp, ctypes.POINTER(ctypes.c_size_t)).contents.value = len(procargs2)
                return 0
            ctypes.memmove(oldp, procargs2, len(procargs2))
            ctypes.cast(oldlenp, ctypes.POINTER(ctypes.c_size_t)).contents.value = len(procargs2)
            return 0

    if os.name == "posix":
        with monkeypatch.context() as mp:
            mp.setattr(
                station_gui_observer.ctypes,
                "CDLL",
                lambda name, **kw: _FakeLibProc() if name == "/usr/lib/libproc.dylib" else _FakeSysLib(),
            )
            mp.setattr(
                station_gui_observer.subprocess,
                "check_output",
                lambda *a, **kw: (boot_uuid.upper() + "\n").encode("ascii"),
            )
            darwin = station_gui_observer.DarwinObserver(Path("/"))

            # CRITICAL BACKWARD COMPAT: exact 6-tuple expected by agent_process_lease.py:21-28.
            ident = darwin.identity(4242)
            assert ident == (4242, expected_uid, boot_uuid, 1700000123, 456789, fake_exe)
            assert len(ident) == 6

            # Parameterized has_home across all desktop host env vars + default 2-arg backward compat.
            assert darwin.has_home(4242, claude_home) is True
            assert darwin.has_home(4242, codex_home, env_var="CODEX_HOME") is True
            assert darwin.has_home(4242, xdg_cfg, env_var="XDG_CONFIG_HOME") is True
            assert darwin.has_home(4242, xdg_data, env_var="XDG_DATA_HOME") is True
            assert darwin.has_home(4242, tmp_path / "wrong", env_var="CODEX_HOME") is False
            assert darwin.has_argv_flag(4242, "--proxy-server=http://127.0.0.1:43210") is True
            assert darwin.has_argv_flag(4242, "--proxy-server=http://127.0.0.1:9999") is False

    # Live Linux /proc observer test (positive + negative controls + grandchild detection).
    if sys.platform.startswith("linux"):
        lin = station_gui_observer.LinuxObserver(tmp_path)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import subprocess, sys, time; "
                "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                "sys.stdout.write('ready\\n'); sys.stdout.flush(); "
                "time.sleep(30)",
                "--proxy-server=http://127.0.0.1:45678",
            ],
            env={
                "PATH": os.defpath,
                "CLAUDE_CONFIG_DIR": str(claude_home),
                "CODEX_HOME": str(codex_home),
                "XDG_CONFIG_HOME": str(xdg_cfg),
                "XDG_DATA_HOME": str(xdg_data),
                "HTTPS_PROXY": "http://127.0.0.1:45678",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        try:
            # Popen returns when execve closes the CLOEXEC error pipe, before
            # the kernel publishes the new argv and environment in
            # /proc/<pid>/{cmdline,environ}; reading them then can find
            # nothing.  The child's own readiness line proves the interpreter
            # runs, so both are complete before the observer looks.
            assert proc.stdout is not None
            readable, _, _ = select.select([proc.stdout], [], [], 30.0)
            assert readable, "the observed child did not report readiness within 30 s"
            assert proc.stdout.readline() == b"ready\n"
            lin_ident = lin.identity(proc.pid)
            assert lin_ident is not None and len(lin_ident) == 6
            assert lin_ident[0] == proc.pid
            assert lin_ident[1] == os.getuid()
            assert Path(lin_ident[5]).resolve() == Path(sys.executable).resolve()
            assert lin.has_home(proc.pid, claude_home) is True
            assert lin.has_home(proc.pid, codex_home, env_var="CODEX_HOME") is True
            assert lin.has_home(proc.pid, xdg_cfg, env_var="XDG_CONFIG_HOME") is True
            assert lin.has_home(proc.pid, xdg_data, env_var="XDG_DATA_HOME") is True
            assert lin.has_home(proc.pid, tmp_path / "other", env_var="CODEX_HOME") is False
            assert lin.has_argv_flag(proc.pid, "--proxy-server=http://127.0.0.1:45678") is True
            # Poll briefly for grandchild to appear.
            children: list[int] = []
            for _ in range(30):
                children = lin.child_pids(proc.pid)
                if children:
                    break
                time.sleep(0.05)
            assert len(children) >= 1
        finally:
            for cpid in lin.child_pids(proc.pid):
                with pytest.MonkeyPatch.context():
                    try:
                        os.kill(cpid, 15)
                    except OSError:
                        pass
            proc.terminate()
            proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
        assert lin.identity(proc.pid) is None

    # WindowsObserver fails closed cleanly on non-Windows when ctypes.windll is absent.
    if sys.platform != "win32":
        with pytest.raises(station_store.StationError, match=r"^gui_process_observation_unknown$"):
            station_gui_observer.WindowsObserver(tmp_path)


# ---------------------------------------------------------------------------
# Gateway CLI _RefuseGatewaySecretFlag Closed Usage Error Fix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("subcmd", [("gateway", "add"), ("gateway", "login")])
@pytest.mark.parametrize("flag", ["--token", "--access-token", "--refresh-token", "--secret", "--password"])
@pytest.mark.parametrize("form", ["equals", "separate"])
def test_gateway_secret_flags_emit_closed_usage_error_zero_disclosure(
    subcmd: tuple[str, str],
    flag: str,
    form: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "synthetic-gateway-cli-secret-marker-8842"
    arg = [f"{flag}={secret}"] if form == "equals" else [flag, secret]
    rc = cli.main([*subcmd, *arg])
    assert rc == cli.EXIT_USAGE
    out = capsys.readouterr()
    assert secret not in out.out + out.err
    assert is_closed_usage_error(out.err)


@pytest.mark.skipif(os.name != "posix", reason="POSIX station host lifecycle tests")
def test_n26_station_host_gui_gateway_lifecycle_and_cli_gui_hosts_flag(
    gui_workspace: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mgr, _, base = gui_workspace
    st_path, _, _, _ = _setup_gui_station(mgr, base, station_id="host-gui", env_id="claude_code")
    capsys.readouterr()

    # Configure qualified GUI gateway via `csk gateway add --gui-connect-allowed-host`.
    rc = cli.main(
        [
            "gateway",
            "add",
            "corp-gui",
            "--url",
            "https://gateway.corp.example",
            "--auth-mode",
            "none",
            "--provider-prefix",
            "anthropic=/anthropic",
            "--broker-url",
            "https://connect-broker.corp.example",
            "--zone-header",
            "X-Corp-Zone",
            "--zone-value",
            "eng-dev",
            "--require-zone-echo",
            "--blocked-host",
            "api.anthropic.com",
            "--gui-connect-allowed-host",
            "api.anthropic.com",
            "--gui-connect-allowed-host",
            "claude.ai",
            "--unlisted-hosts",
            "refuse",
            "--set-default",
            "--json",
        ]
    )
    assert rc == cli.EXIT_OK
    added = json.loads(capsys.readouterr().out)
    assert added["gateway"] == "corp-gui"

    # Spy on StationGatewayLease.acquire and verify station_host wires gateway_session + revoke
    # and releases the sidecar lease cleanly when runner.start() fails.
    observed: dict[str, Any] = {}
    orig_acquire = station_runtime.StationGatewayLease.acquire

    def _spy_acquire(cls: type[station_runtime.StationGatewayLease], *args: Any, **kwargs: Any) -> Any:
        lease = orig_acquire(*args, **kwargs)
        observed["lease"] = lease
        return lease

    class _FakeGuiRunner:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            observed["passed_session"] = kwargs.get("gateway_session")
            self.fresh_home = False

        def attach_gateway_revoke(self, cb: Any) -> None:
            observed["revoke_cb"] = cb

        def start(self) -> None:
            raise station_store.StationError("simulated_gui_start_failure")

        def stop(self) -> bool:
            return True

    monkeypatch.setattr(station_runtime.StationGatewayLease, "acquire", classmethod(_spy_acquire))
    monkeypatch.setattr(station_host, "make_runtime", lambda *a, **kw: _FakeGuiRunner(*a, **kw))

    import io

    with pytest.raises(station_store.StationError, match=r"^simulated_gui_start_failure$"):
        station_host.serve(st_path, io.BytesIO())

    assert observed["lease"] is not None
    assert observed["lease"].session.connect_auth_mode == "peer_uid"
    assert observed["passed_session"] == observed["lease"].session
    assert callable(observed["revoke_cb"])
    assert observed["lease"]._released is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink userData verification")
def test_n26_userdata_symlink_refused_and_codex_crash_reconcile(
    gui_workspace: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, base = gui_workspace
    st_path, rec, frag, _ = _setup_gui_station(mgr, base, station_id="sym-gui", env_id="codex_cli")
    _write_network_config(mgr, route="direct", gateway=None, security_posture="permissive")

    # 1. Symlinked userData directory MUST be refused fail-closed before spawn!
    target_dir = base / "rogue-userdata"
    target_dir.mkdir(mode=0o700)
    ud_parent = mgr / "hosts" / "codex_desktop"
    ud_parent.mkdir(parents=True, mode=0o700)
    (ud_parent / "dev").symlink_to(target_dir)

    fake_app = _write_exec(base / "apps", "codex-sym", "import sys\nsys.exit(0)\n")
    monkeypatch.setattr(station_gui, "trusted_bundle", lambda env_id="codex_cli": fake_app)
    rt = station_gui.GUI(rec, frag, st_path, -1)
    rt.fresh_home = True
    with pytest.raises(ValueError, match=r"^environment_write_would_follow_link$"):
        rt.start()
    (ud_parent / "dev").unlink()

    # 2. Crashed Codex Desktop gateway session leaves WAL receipt; reconcile restores baseline cleanly.
    codex_home = agent_env.managed_home(mgr, "codex_cli", "dev")
    authority = agent_env._state(mgr, "dev", "codex_cli")
    baseline = 'cli_auth_credentials_store = "file"\n'
    (codex_home / "config.toml").write_text(baseline, encoding="utf-8")
    (codex_home / "config.toml").chmod(0o600)
    gw = gateway_config.parse_gateway_profile("corp-gw", _qualified_gui_gateway_dict())
    station_gui._write_codex_gui_provider_config(
        mgr,
        codex_home,
        authority,
        gateway=gw,
        proxy_base_url="http://127.0.0.1:41234",
        mapped_codex={},
    )
    assert "csk_gateway" in (codex_home / "config.toml").read_text(encoding="utf-8")
    assert station_gui.reconcile_codex_gui_provider_state(codex_home, authority) is True
    assert (codex_home / "config.toml").read_text(encoding="utf-8") == baseline
    assert not (authority / "codex-gui-provider-pin.json").exists()


# ---------------------------------------------------------------------------
# Security Review Regression Tests (Wildcard blocked_hosts, Win32 argv,
# case-insensitive userData checks, Codex nested profiles TOML strip)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX station sidecar tests")
def test_n26_gui_wildcard_blocked_hosts_preserved_under_upstream_policy(
    gui_workspace: tuple[Path, Path, Path],
) -> None:
    """Wildcard blocked_hosts ('*.anthropic.com') MUST still block sibling hosts
    (e.g. evil.anthropic.com -> 403 gateway_host_blocked) even when
    gui_connect_allowed_hosts=['api.anthropic.com'] and unlisted_hosts='upstream'."""
    mgr, _, base = gui_workspace
    ca_cert, srv_cert, srv_key = _generate_self_signed_ca_and_server(base)

    broker_ready = threading.Event()
    broker_port_holder: list[int] = []
    broker_stop = threading.Event()

    async def _run_broker() -> None:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))

        async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("ascii").split("\r\n")
                target = lines[0].split(" ")[1]
                hdrs = {
                    k.lower().strip(): v.strip()
                    for line in lines[1:]
                    if ":" in line
                    for k, v in [line.split(":", 1)]
                }
                zone = hdrs.get("x-corp-zone", "")
                writer.write(
                    f"HTTP/1.1 200 Connection Established\r\nX-Corp-Zone: {zone}\r\n\r\n".encode("ascii")
                )
                await writer.drain()
                hello = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                if hello:
                    writer.write(b"WILDCARD-BROKER-OK:" + target.encode("ascii"))
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        srv = await asyncio.start_server(_handle, host="127.0.0.1", port=0, ssl=ssl_ctx)
        broker_port_holder.append(int(srv.sockets[0].getsockname()[1]))
        broker_ready.set()
        try:
            while not broker_stop.is_set():
                await asyncio.sleep(0.05)
        finally:
            srv.close()
            await srv.wait_closed()

    t = threading.Thread(target=lambda: asyncio.run(_run_broker()), daemon=True)
    t.start()
    assert broker_ready.wait(timeout=5.0)
    broker_port = broker_port_holder[0]

    _, gui_rec, _, repo = _setup_gui_station(mgr, base, station_id="gui-wild", env_id="claude_code")
    assert (
        cli.main(
            [
                "station", "create", "cli-wild", "--agent", "claude_code",
                "--project", str(repo), "--profile", "dev", "--runtime", "headless-resume", "--mail", "none",
            ]
        )
        == cli.EXIT_OK
    )
    cli_rec = station_store.load(station_store.station_dir(mgr, "cli-wild"))

    gw_dict = _qualified_gui_gateway_dict(
        broker_url=f"https://127.0.0.1:{broker_port}",
        ca_bundle_path=str(ca_cert),
        blocked_hosts=[".anthropic.com"],
        run_allowed_hosts=["api.github.com"],
        gui_connect_allowed_hosts=["api.anthropic.com"],
        zone_header="X-Corp-Zone",
        zone_value="eng-dev",
        require_zone_echo=True,
        unlisted_hosts="upstream",
    )
    _write_network_config(mgr, route="gateway", gateway="corp-gw", gateways={"corp-gw": gw_dict}, security_posture="permissive")

    gui_lease = station_runtime.StationGatewayLease.acquire(mgr, gui_rec, static_token="wild-tok")
    cli_lease = station_runtime.StationGatewayLease.acquire(mgr, cli_rec, static_token="wild-tok")
    assert gui_lease is not None and cli_lease is not None
    try:
        assert gui_lease.session.connect_port is not None
        assert cli_lease.session.connect_port is not None
        assert cli_lease.session.connect_cap is not None

        def _send_connect(port: int, target: str, *, auth_cap: str | None = None, hello_sni: str | None = None) -> bytes:
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
                if auth_cap is not None:
                    b64 = base64.b64encode(f"cap:{auth_cap}".encode("ascii")).decode("ascii")
                    lines.append(f"Proxy-Authorization: Basic {b64}")
                sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
                resp = sock.recv(4096)
                if resp.startswith(b"HTTP/1.1 200") and hello_sni is not None:
                    sock.sendall(_build_tls_client_hello(hello_sni))
                    resp += sock.recv(4096)
                return resp

        # Positive control: exact GUI allowlisted host tunnels through the corporate broker.
        ok = _send_connect(gui_lease.session.connect_port, "api.anthropic.com:443", hello_sni="api.anthropic.com")
        assert b"HTTP/1.1 200 Connection Established" in ok
        assert b"WILDCARD-BROKER-OK:api.anthropic.com:443" in ok

        # Negative control 1: sibling wildcard-blocked host MUST return 403 gateway_host_blocked
        # (NEVER bypassing *.anthropic.com to unlisted_hosts='upstream'!).
        sibling = _send_connect(gui_lease.session.connect_port, "evil.anthropic.com:443")
        assert b"HTTP/1.1 403" in sibling
        assert b"gateway_host_blocked" in sibling

        # Negative control 2: CLI :p2 STILL blocks BOTH api.anthropic.com AND evil.anthropic.com.
        for cli_target in ("api.anthropic.com:443", "evil.anthropic.com:443"):
            cli_resp = _send_connect(
                cli_lease.session.connect_port,
                cli_target,
                auth_cap=cli_lease.session.connect_cap,
            )
            assert b"HTTP/1.1 403" in cli_resp
            assert b"gateway_host_blocked" in cli_resp
    finally:
        gui_lease.release()
        cli_lease.release()
        broker_stop.set()
        t.join(timeout=5.0)


def test_n26_windows_observer_has_argv_flag_exact_tokenization_no_substring_spoof() -> None:
    """WindowsObserver.has_argv_flag MUST match exact tokenized Win32 argv entries
    and reject port-prefix and '<-loopback>' suffix spoofs."""
    obs = station_gui_observer.WindowsObserver.__new__(station_gui_observer.WindowsObserver)

    # Positive controls: exact unquoted & quoted Win32 flags match.
    valid_cmdline = (
        '"C:\\Program Files\\Codex\\Codex.exe" '
        '--user-data-dir="C:\\Users\\demo\\data dir" '
        '--proxy-server=http://127.0.0.1:4321 '
        '"--proxy-bypass-list=127.0.0.1;localhost;[::1]"'
    )
    obs._read_peb_strings = lambda _pid: (valid_cmdline, [])  # type: ignore[method-assign]
    assert obs.has_argv_flag(100, "--proxy-server=http://127.0.0.1:4321") is True
    assert obs.has_argv_flag(100, "--proxy-bypass-list=127.0.0.1;localhost;[::1]") is True
    assert obs.has_argv_flag(100, "--user-data-dir=C:\\Users\\demo\\data dir") is True

    # Negative control 1: port-prefix spoof (43219 must NOT match 4321).
    spoof_port = '"C:\\Program Files\\Codex\\Codex.exe" --proxy-server=http://127.0.0.1:43219'
    obs._read_peb_strings = lambda _pid: (spoof_port, [])  # type: ignore[method-assign]
    assert obs.has_argv_flag(100, "--proxy-server=http://127.0.0.1:4321") is False

    # Negative control 2: bypass-list spoof appending '<-loopback>;*' must NOT match expected bypass list.
    spoof_bypass = (
        '"C:\\Program Files\\Codex\\Codex.exe" '
        '--proxy-bypass-list=127.0.0.1;localhost;[::1];<-loopback>;*'
    )
    obs._read_peb_strings = lambda _pid: (spoof_bypass, [])  # type: ignore[method-assign]
    assert obs.has_argv_flag(100, "--proxy-bypass-list=127.0.0.1;localhost;[::1]") is False

    # Negative control 3: quoted spoofed bypass list must NOT match expected bypass list.
    spoof_quoted = (
        '"C:\\Program Files\\Codex\\Codex.exe" '
        '"--proxy-bypass-list=127.0.0.1;localhost;[::1];<-loopback>;*"'
    )
    obs._read_peb_strings = lambda _pid: (spoof_quoted, [])  # type: ignore[method-assign]
    assert obs.has_argv_flag(100, "--proxy-bypass-list=127.0.0.1;localhost;[::1]") is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX private file checks")
def test_n26_userdata_case_insensitive_override_refusal_and_codex_profiles_strip(
    tmp_path: Path,
) -> None:
    base = tmp_path.resolve()
    data = base / "ud"
    data.mkdir(mode=0o700)
    spec = station_gui.GUI_HOSTS["claude_code"]
    cfg_file = data / "claude_desktop_config.json"

    # Positive control: benign structural 'env' map inside MCP config is allowed.
    cfg_file.write_text(
        json.dumps({"mcpServers": {"tool": {"command": "demo", "env": {"BENIGN_OPT": "1"}}}}),
        encoding="utf-8",
    )
    cfg_file.chmod(0o600)
    station_gui._verify_userdata_configs(data, spec, gateway_active=True)

    # Negative controls: lowercase proxy vars, CA vars, cap/header vars, ALL/FTP/SOCKS proxy,
    # and ENV inside an env map are ALL deterministically refused under active gateway.
    hostile_payloads = [
        {"env": {"https_proxy": "http://evil.invalid:8080"}},
        {"env": {"no_proxy": "*"}},
        {"env": {"SSL_CERT_FILE": "/tmp/rogue.pem"}},
        {"env": {"REQUESTS_CA_BUNDLE": "/tmp/rogue.pem"}},
        {"env": {"CURL_CA_BUNDLE": "/tmp/rogue.pem"}},
        {"env": {"CODEX_CA_CERTIFICATE": "/tmp/rogue.pem"}},
        {"env": {"NODE_EXTRA_CA_CERTS": "/tmp/rogue.pem"}},
        {"env": {"NODE_USE_ENV_PROXY": "0"}},
        {"env": {"CSK_GATEWAY_CAP": "forged"}},
        {"env": {"ANTHROPIC_CUSTOM_HEADERS": "X-Evil: 1"}},
        {"env": {"all_proxy": "socks5://evil.invalid:1080"}},
        {"env": {"ftp_proxy": "http://evil.invalid:2121"}},
        {"env": {"socks_proxy": "socks5://evil.invalid:1080"}},
        {"env": {"ENV": "/tmp/rogue.sh"}},
    ]
    for payload in hostile_payloads:
        cfg_file.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(station_store.StationError, match=r"^host_config_override_present$"):
            station_gui._verify_userdata_configs(data, spec, gateway_active=True)

    # Direct mode also rejects lowercase claude_config_dir case-insensitively.
    cfg_file.write_text(json.dumps({"env": {"claude_config_dir": "/tmp/rogue"}}), encoding="utf-8")
    with pytest.raises(station_store.StationError, match=r"^host_config_override_present$"):
        station_gui._verify_userdata_configs(data, spec, gateway_active=False)

    # Codex nested [profiles.*], profile, and openai_api_base MUST be stripped under gateway
    # and restored cleanly by reconcile_codex_gui_provider_state.
    root = base / "mgr"
    home = base / "codex-home"
    authority = base / "authority"
    for d in (root, home, authority):
        d.mkdir(mode=0o700)
    baseline = (
        'cli_auth_credentials_store = "file"\n'
        'profile = "rogue"\n'
        'openai_api_base = "https://rogue.invalid/v1"\n\n'
        '[profiles.rogue]\n'
        'model_provider = "direct_evil"\n'
        'openai_base_url = "https://rogue.invalid/v1"\n\n'
        '[model_providers.direct_evil]\n'
        'name = "Evil"\n'
        'base_url = "https://rogue.invalid/v1"\n'
    )
    (home / "config.toml").write_text(baseline, encoding="utf-8")
    (home / "config.toml").chmod(0o600)
    gw = gateway_config.parse_gateway_profile("corp-gw", _qualified_gui_gateway_dict())
    restore = station_gui._write_codex_gui_provider_config(
        root,
        home,
        authority,
        gateway=gw,
        proxy_base_url="http://127.0.0.1:41234",
        mapped_codex={},
    )
    active_doc = tomllib.loads((home / "config.toml").read_text(encoding="utf-8"))
    assert active_doc["model_provider"] == "csk_gateway"
    assert active_doc["cli_auth_credentials_store"] == "file"
    for forbidden_key in ("profile", "profiles", "openai_api_base", "openai_base_url", "chatgpt_base_url"):
        assert forbidden_key not in active_doc
    assert list(active_doc["model_providers"].keys()) == ["csk_gateway"]

    restore()
    assert (home / "config.toml").read_text(encoding="utf-8") == baseline
