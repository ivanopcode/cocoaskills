"""Wave 2 tests for `csk env login --browser-proxy`, opener shims, `:p2b`, and `:p2`.

Deterministic single-verdict tests with positive controls covering N12 (L2, L8, L3, L15):
  - POSIX `claude_code`, `opencode`, `pi` `--browser-proxy` (opener shim intercepts
    `open`/`xdg-open` + `BROWSER` + supplemental stdout/stderr URL watcher with 0 system-browser
    launches; isolated Chromium gets `--proxy-server=http://127.0.0.1:<p2b>` with ZERO creds in
    argv and `--proxy-bypass-list` keeping localhost callbacks local; live Linux `:p2b` child-tree
    PID verification admits Chromium descendant and rejects sibling PID `403`; `:p2` authenticated
    back-channel refresh + `NODE_USE_ENV_PROXY=1` + combined CA bundle + unconditional cleanup).
  - Cross-platform `codex_cli --browser-proxy` (`codex login --device-auth` on Linux and Windows).
  - Unqualified OS/harness refusal (`gateway_browser_proxy_unsupported` BEFORE spawn, 0 spawns).
  - `:p2` `blocked_hosts` -> `403`, `unlisted_hosts` (`upstream` in standard vs `403` in hardened),
    absent/mismatched zone echo -> `502`, combined `0600` CA bundle verifying both corporate and
    public OS CA roots.
  - Direct-mode `csk env login` 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from csk import agent_login, cli, gateway_config
from csk.gateway_proxy import StaticTokenProvider


# ---------------------------------------------------------------------------
# Helpers: ephemeral TLS certs, threaded TLS 1.2+ mock CONNECT broker, ClientHello
# ---------------------------------------------------------------------------


def _make_ephemeral_tls_pair(tmp_path: Path, cn: str = "connect-broker.corp.example") -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.DNSName("localhost"),
                    x509.DNSName("gateway.corp.example"),
                    x509.DNSName("connect-broker.corp.example"),
                    x509.DNSName(cn),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{cn}-cert.pem"
    key_path = tmp_path / f"{cn}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _build_tls_client_hello(sni: str) -> bytes:
    host_bytes = sni.encode("ascii")
    entry = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
    sni_data = len(entry).to_bytes(2, "big") + entry
    extensions = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data

    body = bytearray()
    body += b"\x03\x03"
    body += b"\x11" * 32
    body += b"\x00"
    body += b"\x00\x04\x13\x01\x13\x02"
    body += b"\x01\x00"
    body += len(extensions).to_bytes(2, "big") + extensions

    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


class _ThreadedMockBroker:
    """Real TLS 1.2+ (or plain HTTP) CONNECT broker running on a background asyncio loop."""

    def __init__(
        self,
        *,
        ssl_ctx: ssl.SSLContext | None = None,
        echo_zone_header: str | None = "X-Corp-Zone",
        echo_zone_value: str | None = "prod-zone",
        echo_mode: str = "echo",  # "echo" | "absent" | "mismatch"
    ) -> None:
        self._ssl_ctx = ssl_ctx
        self._echo_zone_header = echo_zone_header
        self._echo_zone_value = echo_zone_value
        self._echo_mode = echo_mode
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.tunnel_payloads: list[bytes] = []

    @property
    def url(self) -> str:
        scheme = "https" if self._ssl_ctx is not None else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    async def _on_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head[:-4].split(b"\r\n")
            req_line = lines[0].decode("ascii")
            hdrs: dict[str, str] = {}
            for line in lines[1:]:
                k, _, v = line.partition(b":")
                hdrs[k.decode("latin-1").lower()] = v.decode("latin-1").strip()
            self.requests.append((req_line, hdrs))

            resp_lines = ["HTTP/1.1 200 Connection Established"]
            if self._echo_zone_header is not None:
                if self._echo_mode == "echo" and self._echo_zone_value is not None:
                    resp_lines.append(f"{self._echo_zone_header}: {self._echo_zone_value}")
                elif self._echo_mode == "mismatch":
                    resp_lines.append(f"{self._echo_zone_header}: wrong-zone")
            writer.write(("\r\n".join(resp_lines) + "\r\n\r\n").encode("ascii"))
            await writer.drain()

            while True:
                data = await reader.read(65_536)
                if not data:
                    break
                self.tunnel_payloads.append(data)
                writer.write(b"ECHO:" + data)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def __enter__(self) -> _ThreadedMockBroker:
        ready = threading.Event()
        err: list[BaseException] = []

        def _run() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                self._server = loop.run_until_complete(
                    asyncio.start_server(self._on_conn, "127.0.0.1", 0, ssl=self._ssl_ctx)
                )
                assert self._server.sockets
                self.port = int(self._server.sockets[0].getsockname()[1])
            except BaseException as exc:
                err.append(exc)
                ready.set()
                loop.close()
                return
            ready.set()
            try:
                loop.run_forever()
            finally:
                if self._server is not None:
                    self._server.close()
                    with contextlib.suppress(Exception):
                        loop.run_until_complete(self._server.wait_closed())
                loop.close()

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        ready.wait()
        if err:
            raise err[0]
        return self

    def __exit__(self, *args: Any) -> None:
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def _raw_connect_sync(
    port: int,
    target: str,
    *,
    proxy_auth: str | None = None,
    send_after_200: bytes | None = None,
    expect_echo: bool = False,
) -> tuple[int, dict[str, str], bytes, bytes]:
    """Send raw HTTP CONNECT request to loopback proxy and return (status, headers, body, tunnel_rx)."""
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.settimeout(5.0)
        lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
        if proxy_auth is not None:
            lines.append(f"Proxy-Authorization: {proxy_auth}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        head_raw, _, rest = bytes(buf).partition(b"\r\n\r\n")
        head_lines = head_raw.split(b"\r\n")
        status = int(head_lines[0].split(b" ", 2)[1].decode("ascii"))
        headers: dict[str, str] = {}
        for hl in head_lines[1:]:
            k, _, v = hl.partition(b":")
            headers[k.decode("latin-1").lower()] = v.decode("latin-1").strip()
        if status != 200:
            cl = int(headers.get("content-length", "0"))
            body = bytearray(rest)
            while len(body) < cl:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                body.extend(chunk)
            return status, headers, bytes(body[:cl]), b""

        tunnel_rx = bytearray(rest)
        if send_after_200 is not None:
            sock.sendall(send_after_200)
            if expect_echo:
                want = 5 + len(send_after_200)
                while len(tunnel_rx) < want:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    tunnel_rx.extend(chunk)
        return status, headers, b"", bytes(tunnel_rx)


def _write_exe(directory: Path, name: str, python_source: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    body = f"#!/bin/sh\nexec {sys.executable!r} -I - <<'__CSK_TEST_EOF__' \"$@\"\n"
    # Using a companion .py script ensures sys.argv works identically without stdin consumption.
    script_py = directory / f"_{name}.py"
    script_py.write_text(python_source, encoding="utf-8")
    os.chmod(script_py, 0o700)
    path.write_text(f"#!/bin/sh\nexec '{sys.executable}' -I '{script_py}' \"$@\"\n", encoding="utf-8")
    os.chmod(path, 0o700)
    del body
    return path


def _setup_managed_env_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    env_ids: tuple[str, ...],
    gateway_cfg: dict[str, Any] | None = None,
    security_posture: str = "permissive",
    set_default_gateway: bool = False,
) -> tuple[Path, Path, Path]:
    """Create an isolated csk home + profile + managed env(s) + optional gateway config."""
    operator_home = tmp_path / "operator"
    operator_home.mkdir(mode=0o700)
    (operator_home / ".local" / "share" / "unrelated-app").mkdir(parents=True)
    (operator_home / ".local" / "share" / "unrelated-app" / "keep.txt").write_text("keep", encoding="utf-8")
    (operator_home / ".local" / "share" / "opencode").mkdir(parents=True)
    (operator_home / ".local" / "share" / "opencode" / "auth.json").write_text("ambient-secret", encoding="utf-8")

    root = tmp_path / "csk-home"
    root.mkdir(mode=0o700)
    skills_root = tmp_path / "skills"
    skills_root.mkdir(mode=0o700)
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir(mode=0o700)

    # Create minimal profile source directory.
    src_repo = tmp_path / "profile-src"
    src_repo.mkdir()
    (src_repo / "agent-context.json").write_text(
        json.dumps({"schema_version": 1, "name": "dev", "version": "1.0.0"}),
        encoding="utf-8",
    )

    monkeypatch.setenv("HOME", str(operator_home))
    monkeypatch.setenv("USERPROFILE", str(operator_home))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    monkeypatch.setenv("XDG_DATA_HOME", str(operator_home / ".local" / "share"))
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("CSK_HEADLESS", raising=False)
    monkeypatch.setenv("PATH", f"{tools_dir}{os.pathsep}{os.environ.get('PATH', os.defpath)}")

    # Seed initial config (v10) before installing profile so gateway & posture are configured.
    isolation_map = {eid: "isolated" for eid in env_ids if eid != "opencode"}
    cfg_doc: dict[str, Any] = {
        "schema_version": 10,
        "security_posture": security_posture,
        "skills_root": str(skills_root),
        "projects": {},
        "environments": {"isolation": {"dev": isolation_map}} if isolation_map else {},
    }
    if gateway_cfg is not None:
        net: dict[str, Any] = {"gateways": {"corp": gateway_cfg}}
        if set_default_gateway:
            net["route"] = "gateway"
            net["gateway"] = "corp"
        cfg_doc["network"] = net
    (root / "config.json").write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

    # Install profile and provision managed homes on POSIX.
    assert cli.main(["profile", "install", str(src_repo)]) == 0
    for eid in env_ids:
        assert cli.main(["env", "resolve", eid, "--profile", "dev", "--repair", "--format", "json"]) == 0

    return root, tools_dir, operator_home


def _make_broker_gateway_dict(
    broker_url: str,
    ca_cert_path: Path,
    *,
    login_allowed_hosts: list[str] | None = None,
    run_allowed_hosts: list[str] | None = None,
    blocked_hosts: list[str] | None = None,
    internal_no_proxy_suffixes: list[str] | None = None,
    unlisted_hosts: str | None = None,
    require_zone_echo: bool = True,
) -> dict[str, Any]:
    relay: dict[str, Any] = {
        "broker_url": broker_url,
        "auth_username": "csk-login",
        "zone_header": "X-Corp-Zone",
        "zone_value": "prod-zone",
        "require_zone_echo": require_zone_echo,
        "login_allowed_hosts": login_allowed_hosts if login_allowed_hosts is not None else ["idp.corp.example"],
        "run_allowed_hosts": run_allowed_hosts if run_allowed_hosts is not None else ["refresh.corp.example"],
        "blocked_hosts": blocked_hosts if blocked_hosts is not None else ["blocked.corp.example"],
        "internal_no_proxy_suffixes": (
            internal_no_proxy_suffixes if internal_no_proxy_suffixes is not None else [".internal.corp.example"]
        ),
    }
    if unlisted_hosts is not None:
        relay["unlisted_hosts"] = unlisted_hosts
    return {
        "url": "https://gateway.corp.example",
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "curator-gateway-cli",
        },
        "ca_bundle_path": str(ca_cert_path),
        "connect_relay": relay,
    }


def _mock_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)


# ---------------------------------------------------------------------------
# 1. N12 End-to-End POSIX `claude_code --browser-proxy`: Opener Shim + Live :p2b + :p2
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live Linux NETLINK_SOCK_DIAG + /proc :p2b test")
def test_n12_claude_code_browser_proxy_posix_e2e_opener_shim_p2b_and_p2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    with _ThreadedMockBroker(ssl_ctx=srv_ssl, echo_mode="echo") as broker:
        gw_dict = _make_broker_gateway_dict(broker.url, cert_path)
        root, tools_dir, operator_home = _setup_managed_env_fixture(
            tmp_path,
            monkeypatch,
            env_ids=("claude_code",),
            gateway_cfg=gw_dict,
            set_default_gateway=True,
        )
        capsys.readouterr()
        _mock_tty(monkeypatch)

        report_file = tmp_path / "e2e-report.json"
        browser_report_file = tmp_path / "browser-report.json"
        ch_idp_hex = _build_tls_client_hello("idp.corp.example").hex()
        ch_refresh_hex = _build_tls_client_hello("refresh.corp.example").hex()
        ch_unlisted_hex = _build_tls_client_hello("unlisted.corp.example").hex()

        # Grandchild helper used by fake Chromium (inside Chromium tree -> PASSES :p2b)
        # AND by fake Claude directly (sibling PID outside Chromium tree -> 403 on :p2b!).
        probe_helper = tmp_path / "connect_probe.py"
        probe_helper.write_text(
            """from __future__ import annotations
import socket, sys
port = int(sys.argv[1])
host = sys.argv[2]
ch_hex = sys.argv[3]
auth = sys.argv[4] if len(sys.argv) > 4 else ""
with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
    lines = [f"CONNECT {host}:443 HTTP/1.1", f"Host: {host}:443"]
    if auth:
        lines.append(f"Proxy-Authorization: {auth}")
    s.sendall(("\\r\\n".join(lines) + "\\r\\n\\r\\n").encode("ascii"))
    buf = b""
    while b"\\r\\n\\r\\n" not in buf:
        c = s.recv(4096)
        if not c:
            break
        buf += c
    head, _, rest = buf.partition(b"\\r\\n\\r\\n")
    status = head.split(b"\\r\\n", 1)[0].decode("ascii", errors="replace")
    if status.startswith("HTTP/1.1 200 "):
        ch = bytes.fromhex(ch_hex)
        s.sendall(ch)
        rx = bytearray(rest)
        want = 5 + len(ch)
        while len(rx) < want:
            c = s.recv(4096)
            if not c:
                break
            rx.extend(c)
        print(f"OK:{rx[:5] == b'ECHO:' and len(rx) == want}")
    else:
        print(f"STATUS:{status}")
""",
            encoding="utf-8",
        )

        # Fake isolated Chromium binary: checks zero creds in argv, spawns a grandchild to
        # test :p2b admission (idp.corp.example passes, unlisted -> 403), then hits localhost callback!
        fake_chromium = _write_exe(
            tools_dir,
            "chromium",
            f"""from __future__ import annotations
import json, os, subprocess, sys, urllib.parse, urllib.request
from pathlib import Path

argv = sys.argv[1:]
proxy_arg = next(a for a in argv if a.startswith("--proxy-server="))
bypass_arg = next(a for a in argv if a.startswith("--proxy-bypass-list="))
udd_arg = next(a for a in argv if a.startswith("--user-data-dir="))
url = argv[-1]
p2b_port = int(proxy_arg.split(":")[-1])

# Grandchild of Chromium (simulating network service subprocess) connects to :p2b!
gc_ok = subprocess.run(
    [sys.executable, {str(probe_helper)!r}, str(p2b_port), "idp.corp.example", {ch_idp_hex!r}],
    capture_output=True, text=True, timeout=10,
).stdout.strip()
gc_unlisted = subprocess.run(
    [sys.executable, {str(probe_helper)!r}, str(p2b_port), "unlisted.corp.example", {ch_unlisted_hex!r}],
    capture_output=True, text=True, timeout=10,
).stdout.strip()

# Deliver OAuth callback locally (bypassing :p2b via --proxy-bypass-list).
qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
cb_url = qs["redirect_uri"][0]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
with opener.open(f"{{cb_url}}?code=oauth-ok-123", timeout=5) as resp:
    cb_status = resp.status

Path({str(browser_report_file)!r}).write_text(json.dumps({{
    "argv": argv,
    "proxy_arg": proxy_arg,
    "bypass_arg": bypass_arg,
    "udd": udd_arg.split("=", 1)[1],
    "udd_mode": oct(os.stat(udd_arg.split("=", 1)[1]).st_mode & 0o777),
    "p2b_port": p2b_port,
    "gc_ok": gc_ok,
    "gc_unlisted": gc_unlisted,
    "cb_status": cb_status,
    "env_has_http_proxy": "HTTP_PROXY" in os.environ or "HTTPS_PROXY" in os.environ,
    "ssl_cert_file": os.environ.get("SSL_CERT_FILE"),
}}), encoding="utf-8")
""",
        )

        # Fake `claude` binary: starts local callback HTTP server, invokes `xdg-open` via PATH
        # (intercepted by Core's 0700 shim!), waits for callback, probes :p2b as unauthorized sibling
        # PID (must get 403!), probes :p2 with Basic cap:<cap2> (must pass!), writes 0600 credentials!
        _write_exe(
            tools_dir,
            "claude",
            f"""from __future__ import annotations
import base64, http.server, json, os, shutil, stat, subprocess, sys, threading, time, urllib.parse
from pathlib import Path

assert sys.argv[1:] == ["auth", "login"], sys.argv

received_code = []
done_evt = threading.Event()

class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        received_code.append(qs.get("code", [""])[0])
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")
        done_evt.set()
    def log_message(self, *args) -> None:
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
cb_port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()

try:
    opener_cmd = "open" if sys.platform == "darwin" else "xdg-open"
    opener_resolved = shutil.which(opener_cmd)
    assert opener_resolved is not None
    url = f"https://idp.corp.example/authorize?redirect_uri=http://127.0.0.1:{{cb_port}}/callback"
    rc_open = subprocess.run([opener_cmd, url], check=False).returncode
    assert rc_open == 0
    assert done_evt.wait(timeout=10.0), "OAuth localhost callback never arrived"

    # Wait briefly for browser_report_file so we know :p2b port for sibling PID rejection test.
    brep_path = Path({str(browser_report_file)!r})
    deadline = time.monotonic() + 5.0
    while not brep_path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    brep = json.loads(brep_path.read_text(encoding="utf-8"))
    p2b_port = int(brep["p2b_port"])

    # Sibling process (same UID, NOT in Chromium child tree!) -> MUST get 403 from :p2b!
    sibling_p2b = subprocess.run(
        [sys.executable, {str(probe_helper)!r}, str(p2b_port), "idp.corp.example", {ch_idp_hex!r}],
        capture_output=True, text=True, timeout=10,
    ).stdout.strip()

    # Back-channel refresh via authenticated :p2 -> MUST pass!
    parsed_p2 = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    p2_port = int(parsed_p2.port)
    cap_auth = "Basic " + base64.b64encode(f"{{parsed_p2.username}}:{{parsed_p2.password}}".encode()).decode()
    p2_ok = subprocess.run(
        [sys.executable, {str(probe_helper)!r}, str(p2_port), "refresh.corp.example", {ch_refresh_hex!r}, cap_auth],
        capture_output=True, text=True, timeout=10,
    ).stdout.strip()
    p2_unauth = subprocess.run(
        [sys.executable, {str(probe_helper)!r}, str(p2_port), "refresh.corp.example", {ch_refresh_hex!r}],
        capture_output=True, text=True, timeout=10,
    ).stdout.strip()
    p2_blocked = subprocess.run(
        [sys.executable, {str(probe_helper)!r}, str(p2_port), "blocked.corp.example", {ch_refresh_hex!r}, cap_auth],
        capture_output=True, text=True, timeout=10,
    ).stdout.strip()

    ca_path = Path(os.environ["SSL_CERT_FILE"])
    opener_dir = Path(opener_resolved).parent
    Path({str(report_file)!r}).write_text(json.dumps({{
        "opener_resolved": opener_resolved,
        "opener_dir": str(opener_dir),
        "opener_dir_mode": oct(os.stat(opener_dir).st_mode & 0o777),
        "browser_env": os.environ.get("BROWSER"),
        "http_proxy": os.environ.get("HTTP_PROXY"),
        "https_proxy": os.environ.get("HTTPS_PROXY"),
        "no_proxy": os.environ.get("NO_PROXY"),
        "node_use_env_proxy": os.environ.get("NODE_USE_ENV_PROXY"),
        "ssl_cert_file": str(ca_path),
        "ssl_cert_mode": oct(os.stat(ca_path).st_mode & 0o777),
        "requests_ca_bundle": os.environ.get("REQUESTS_CA_BUNDLE"),
        "curl_ca_bundle": os.environ.get("CURL_CA_BUNDLE"),
        "codex_ca_certificate": os.environ.get("CODEX_CA_CERTIFICATE"),
        "node_extra_ca_certs": os.environ.get("NODE_EXTRA_CA_CERTS"),
        "p2_port": p2_port,
        "p2b_port": p2b_port,
        "received_code": received_code,
        "sibling_p2b": sibling_p2b,
        "p2_ok": p2_ok,
        "p2_unauth": p2_unauth,
        "p2_blocked": p2_blocked,
    }}), encoding="utf-8")

    # Write isolated managed credentials.
    cred = Path(os.environ["CLAUDE_CONFIG_DIR"]) / ".credentials.json"
    with os.fdopen(os.open(cred, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
        f.write('{{"oauth":"ok"}}')
finally:
    srv.shutdown()
""",
        )

        rc = agent_login.login(
            root,
            "claude_code",
            "dev",
            browser_proxy=True,
            token_provider=StaticTokenProvider("corp-login-tok-secret"),
            browser_executable=fake_chromium,
        )
        out = capsys.readouterr().out.strip()
        assert rc == 0, out
        assert json.loads(out)["login"] == "present"

        report = json.loads(report_file.read_text(encoding="utf-8"))
        brep = json.loads(browser_report_file.read_text(encoding="utf-8"))

        # 1. Opener shim & zero system-browser launches.
        assert report["opener_dir_mode"] == "0o700"
        assert report["browser_env"] == report["opener_resolved"]
        assert report["received_code"] == ["oauth-ok-123"]

        # 2. Isolated Chromium argv: ZERO credentials, local bypass, 0700 user-data-dir.
        assert brep["proxy_arg"] == f"--proxy-server=http://127.0.0.1:{brep['p2b_port']}"
        assert "@" not in brep["proxy_arg"]
        assert "corp-login-tok-secret" not in " ".join(brep["argv"])
        assert "cap:" not in " ".join(brep["argv"])
        assert brep["bypass_arg"] == "--proxy-bypass-list=127.0.0.1;localhost;[::1];.internal.corp.example"
        assert brep["udd_mode"] == "0o700"
        assert brep["env_has_http_proxy"] is False
        assert brep["cb_status"] == 200

        # 3. Live Linux :p2b child-tree PID verification:
        #    Chromium grandchild -> PASSES for login_allowed_hosts, 403 for unlisted host;
        #    Sibling PID (same UID, outside Chromium tree) -> deterministic 403!
        assert brep["gc_ok"] == "OK:True"
        assert brep["gc_unlisted"].startswith("STATUS:HTTP/1.1 403 ")
        assert report["sibling_p2b"].startswith("STATUS:HTTP/1.1 403 ")

        # 4. :p2 authenticated back-channel refresh + unauth 407 + blocked 403 + proxy/CA env.
        assert report["p2_ok"] == "OK:True"
        assert report["p2_unauth"].startswith("STATUS:HTTP/1.1 407 ")
        assert report["p2_blocked"].startswith("STATUS:HTTP/1.1 403 ")
        assert report["http_proxy"].startswith("http://cap:")
        assert report["https_proxy"] == report["http_proxy"]
        assert report["no_proxy"] == "127.0.0.1,localhost,::1,.internal.corp.example"
        assert report["node_use_env_proxy"] == "1"
        assert report["ssl_cert_mode"] == "0o600"
        assert report["requests_ca_bundle"] == report["ssl_cert_file"]
        assert report["curl_ca_bundle"] == report["ssl_cert_file"]
        assert report["codex_ca_certificate"] == report["ssl_cert_file"]
        assert report["node_extra_ca_certs"] == str(cert_path.resolve())
        assert report["node_extra_ca_certs"] != report["ssl_cert_file"]

        # 5. Broker saw corporate auth + zone header (never leaked into Chromium).
        assert len(broker.requests) == 2
        expected_broker_auth = "Basic " + base64.b64encode(b"csk-login:corp-login-tok-secret").decode("ascii")
        for _req_line, hdrs in broker.requests:
            assert hdrs["proxy-authorization"] == expected_broker_auth
            assert hdrs["x-corp-zone"] == "prod-zone"

        # 6. Unconditional cleanup after exit: temp dirs, CA bundle, AND :p2/:p2b sockets closed!
        assert not Path(report["opener_dir"]).exists()
        assert not Path(brep["udd"]).exists()
        assert not Path(report["ssl_cert_file"]).exists()
        for closed_port in (report["p2_port"], report["p2b_port"]):
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", closed_port), timeout=0.5)

        # Native ~/.claude untouched.
        assert not (operator_home / ".claude" / ".credentials.json").exists()


def _await_launch_lines(log: Path, timeout: float = 15.0, settle: float = 0.3) -> list[dict[str, Any]]:
    """Return the complete JSON lines a fake browser appended to ``log``.

    The fake browser creates the file before it writes its line, so existence
    alone can show an empty log on a loaded host. Wait for a complete line,
    then give a duplicate launch a short window to appear before reading.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log.exists() and log.read_bytes().endswith(b"\n"):
            break
        time.sleep(0.05)
    time.sleep(settle)
    text = log.read_text(encoding="utf-8") if log.exists() else ""
    return [json.loads(line) for line in text.splitlines(keepends=True) if line.endswith("\n")]


# ---------------------------------------------------------------------------
# 2. N12 OpenCode (Isolated XDG_DATA_HOME + URL Watcher), `pi`, & macOS `open` Shim
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX opener shim test")
def test_n12_opencode_pi_and_darwin_open_shim_with_url_watcher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    with _ThreadedMockBroker(ssl_ctx=srv_ssl, echo_mode="echo") as broker:
        gw_dict = _make_broker_gateway_dict(broker.url, cert_path)
        root, tools_dir, operator_home = _setup_managed_env_fixture(
            tmp_path,
            monkeypatch,
            env_ids=("opencode", "claude_code"),
            gateway_cfg=gw_dict,
            set_default_gateway=False,
        )
        capsys.readouterr()
        _mock_tty(monkeypatch)

        launched_log = tmp_path / "chromium-launches.jsonl"
        fake_chromium = _write_exe(
            tools_dir,
            "chromium",
            f"""from __future__ import annotations
import json, sys
from pathlib import Path
with Path({str(launched_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"argv": sys.argv[1:]}}) + "\\n")
""",
        )

        # 2a. OpenCode: does NOT call xdg-open; prints docs URL (ignored) + allowlisted OAuth URL
        # to stderr twice (deduplicated -> exactly 1 Chromium launch!), writes auth.json to isolated XDG_DATA_HOME.
        opencode_info = tmp_path / "opencode-info.json"
        _write_exe(
            tools_dir,
            "opencode",
            f"""from __future__ import annotations
import json, os, sys, time
from pathlib import Path

assert sys.argv[1:] == ["auth", "login"], sys.argv
print("See https://docs.unrelated.example/guide for details", flush=True)
print("Authenticate at https://idp.corp.example/device/start?code=OC1", file=sys.stderr, flush=True)
print("Authenticate at https://idp.corp.example/device/start?code=OC1", file=sys.stderr, flush=True)
time.sleep(0.25)

xdg_data = Path(os.environ["XDG_DATA_HOME"])
auth_file = xdg_data / "opencode" / "auth.json"
with os.fdopen(os.open(auth_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as fh:
    fh.write('{{"provider":"corp"}}')
Path({str(opencode_info)!r}).write_text(json.dumps({{
    "xdg_data_home": str(xdg_data),
    "unrelated_symlink_exists": (xdg_data / "unrelated-app").is_symlink(),
    "opencode_dir_is_symlink": (xdg_data / "opencode").is_symlink(),
    "node_use_env_proxy": os.environ.get("NODE_USE_ENV_PROXY"),
}}), encoding="utf-8")
""",
        )

        rc_oc = agent_login.login(
            root,
            "opencode",
            "dev",
            browser_proxy=True,
            gateway="corp",
            token_provider=StaticTokenProvider("oc-tok"),
            browser_executable=fake_chromium,
        )
        out_oc = capsys.readouterr().out
        assert rc_oc == 0, out_oc
        assert json.loads(out_oc.splitlines()[-1])["login"] == "present"

        oc_meta = json.loads(opencode_info.read_text(encoding="utf-8"))
        assert oc_meta["unrelated_symlink_exists"] is True
        assert oc_meta["opencode_dir_is_symlink"] is False
        assert oc_meta["node_use_env_proxy"] == "1"
        # Matches model_backend._adapt_opencode's exact state_dir/xdg-data path!
        expected_oc_auth = root / "environments" / "ownership" / "dev" / "opencode" / "xdg-data" / "opencode" / "auth.json"
        assert expected_oc_auth.is_file()
        assert Path(oc_meta["xdg_data_home"]) == expected_oc_auth.parent.parent
        # Ambient ~/.local/share/opencode/auth.json untouched!
        assert (operator_home / ".local" / "share" / "opencode" / "auth.json").read_text(encoding="utf-8") == "ambient-secret"

        # Wait for the Chromium launch log; assert EXACTLY 1 launch for allowlisted URL (docs URL ignored!).
        launches = _await_launch_lines(launched_log)
        assert len(launches) == 1
        assert launches[0]["argv"][-1] == "https://idp.corp.example/device/start?code=OC1"
        assert all("@" not in a for a in launches[0]["argv"])

        # 2b. `claude_code` on mocked `darwin`: installs `0700` `open` shim (NOT `xdg-open`), intercepts `open -a Safari <url>`.
        launched_log.unlink()
        darwin_info = tmp_path / "darwin-claude-info.json"
        _write_exe(
            tools_dir,
            "claude",
            f"""from __future__ import annotations
import json, os, shutil, subprocess, sys
from pathlib import Path

assert sys.argv[1:] == ["auth", "login"], sys.argv
open_bin = shutil.which("open")
assert open_bin is not None
assert subprocess.run(["open", "-a", "Safari", "https://idp.corp.example/claude-oauth"], check=False).returncode == 0
auth_file = Path(os.environ["CLAUDE_CONFIG_DIR"]) / ".credentials.json"
with os.fdopen(os.open(auth_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as fh:
    fh.write('{{"token":"darwin-ok"}}')
Path({str(darwin_info)!r}).write_text(json.dumps({{
    "open_bin": open_bin,
    "browser_env": os.environ.get("BROWSER"),
}}), encoding="utf-8")
""",
        )

        monkeypatch.setattr(agent_login, "_current_platform", lambda: "darwin")
        monkeypatch.setattr(agent_login, "_probe_p2b_platform_support", lambda plat: plat == "darwin")
        rc_darwin = agent_login.login(
            root,
            "claude_code",
            "dev",
            browser_proxy=True,
            gateway="corp",
            token_provider=StaticTokenProvider("darwin-tok"),
            browser_executable=fake_chromium,
            peer_verifier=lambda _pp, _lp: True,
        )
        out_darwin = capsys.readouterr().out
        darwin_row = json.loads(out_darwin.splitlines()[-1])
        if sys.platform == "darwin":
            # Only the login flow is mocked as darwin. On a real Mac, the isolated Claude Code home keeps
            # its credential in the per-home keychain, which csk cannot inspect, so readiness stays
            # unknown and login exits 1 even though the browser flow below completed.
            assert rc_darwin == 1, out_darwin
            assert darwin_row["login"] == "unknown"
            assert darwin_row["login_detail"]["backend"] == "keychain"
            assert darwin_row["login_detail"]["reason"] == "unqualified-backend"
        else:
            assert rc_darwin == 0, out_darwin
            assert darwin_row["login"] == "present"

        darwin_meta = json.loads(darwin_info.read_text(encoding="utf-8"))
        assert Path(darwin_meta["open_bin"]).name == "open"
        assert darwin_meta["browser_env"] == darwin_meta["open_bin"]
        assert not Path(darwin_meta["open_bin"]).parent.exists()

        darwin_launches = _await_launch_lines(launched_log)
        assert len(darwin_launches) == 1
        assert darwin_launches[0]["argv"][-1] == "https://idp.corp.example/claude-oauth"

        # 2c. FIX-35: `pi` has no CLI login subcommand -> refused fail-closed in both browser-proxy and direct modes.
        with pytest.raises(ValueError, match=r"^gateway_browser_proxy_unsupported"):
            agent_login.login(
                root,
                "pi",
                "dev",
                browser_proxy=True,
                gateway="corp",
                token_provider=StaticTokenProvider("pi-tok"),
                browser_executable=fake_chromium,
                peer_verifier=lambda _pp, _lp: True,
            )
        with pytest.raises(ValueError, match=r"^environment_login_unsupported"):
            agent_login.login(root, "pi", "dev", browser_proxy=False)


# ---------------------------------------------------------------------------
# 3. N12 `codex_cli --browser-proxy` (`--device-auth` on Linux AND Windows)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX subprocess harness fixture")
@pytest.mark.parametrize("target_platform", ["linux", "win32"])
def test_n12_codex_cli_device_auth_cross_platform(
    target_platform: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    with _ThreadedMockBroker(ssl_ctx=srv_ssl, echo_mode="echo") as broker:
        gw_dict = _make_broker_gateway_dict(
            broker.url,
            cert_path,
            login_allowed_hosts=["auth.corp.example"],
            run_allowed_hosts=["refresh.corp.example"],
        )
        root, tools_dir, operator_home = _setup_managed_env_fixture(
            tmp_path,
            monkeypatch,
            env_ids=("codex_cli",),
            gateway_cfg=gw_dict,
            set_default_gateway=True,
        )
        capsys.readouterr()
        _mock_tty(monkeypatch)

        ch_auth_hex = _build_tls_client_hello("auth.corp.example").hex()
        codex_report = tmp_path / f"codex-{target_platform}.json"
        _write_exe(
            tools_dir,
            "codex",
            f"""from __future__ import annotations
import base64, json, os, socket, sys, urllib.parse
from pathlib import Path

assert sys.argv[1:] == ["login", "--device-auth"], sys.argv
p2 = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
cap_hdr = "Basic " + base64.b64encode(f"{{p2.username}}:{{p2.password}}".encode()).decode()
with socket.create_connection(("127.0.0.1", int(p2.port)), timeout=5.0) as s:
    s.sendall(
        f"CONNECT auth.corp.example:443 HTTP/1.1\\r\\nHost: auth.corp.example:443\\r\\nProxy-Authorization: {{cap_hdr}}\\r\\n\\r\\n".encode()
    )
    buf = b""
    while b"\\r\\n\\r\\n" not in buf:
        buf += s.recv(4096)
    status_line = buf.split(b"\\r\\n", 1)[0].decode()
    assert status_line.startswith("HTTP/1.1 200 "), status_line
    ch = bytes.fromhex({ch_auth_hex!r})
    s.sendall(ch)
    rx = buf.partition(b"\\r\\n\\r\\n")[2]
    while len(rx) < 5 + len(ch):
        rx += s.recv(4096)
    assert rx.startswith(b"ECHO:")

auth_file = Path(os.environ["CODEX_HOME"]) / "auth.json"
with os.fdopen(os.open(auth_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as fh:
    fh.write('{{"access_token":"codex-device-ok"}}')

Path({str(codex_report)!r}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "browser_env": os.environ.get("BROWSER"),
    "codex_ca": os.environ.get("CODEX_CA_CERTIFICATE"),
    "ssl_cert_file": os.environ.get("SSL_CERT_FILE"),
    "node_extra_ca_certs": os.environ.get("NODE_EXTRA_CA_CERTS"),
    "no_proxy": os.environ.get("NO_PROXY"),
    "p2_port": int(p2.port),
}}), encoding="utf-8")
""",
        )

        # Ensure NO Chromium is even installed in PATH — codex_cli MUST NOT require Chromium!
        monkeypatch.setattr(agent_login, "_current_platform", lambda: target_platform)
        rc = agent_login.login(
            root,
            "codex_cli",
            "dev",
            browser_proxy=True,
            token_provider=StaticTokenProvider("codex-gw-tok"),
        )
        out = capsys.readouterr().out.strip()
        assert rc == 0, out
        assert json.loads(out)["login"] == "present"

        rep = json.loads(codex_report.read_text(encoding="utf-8"))
        assert rep["argv"] == ["login", "--device-auth"]
        assert rep["browser_env"] is None
        assert rep["codex_ca"] == rep["ssl_cert_file"]
        assert rep["node_extra_ca_certs"] == str(cert_path.resolve())
        assert rep["no_proxy"].startswith("127.0.0.1,localhost,::1")
        # Cleanup verified: combined CA removed & :p2 closed!
        assert not Path(rep["codex_ca"]).exists()
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", rep["p2_port"]), timeout=0.5)
        assert not (operator_home / ".codex" / "auth.json").exists()


# ---------------------------------------------------------------------------
# 4. N12 Unqualified OS/Harness Pairs Refused BEFORE Spawn (0 Spawns!)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX fixture setup")
def test_n12_unqualified_os_harness_and_config_refused_before_spawn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Positive controls on the qualification matrix.
    assert agent_login.qualify_browser_proxy_path("codex_cli", platform="win32") == "device_auth"
    assert agent_login.qualify_browser_proxy_path("codex_cli", platform="darwin") == "device_auth"
    assert agent_login.qualify_browser_proxy_path("claude_code", platform="linux", p2b_supported=True) == "posix_opener_shim"
    assert agent_login.qualify_browser_proxy_path("opencode", platform="darwin", p2b_supported=True) == "posix_opener_shim"
    for plat in ("linux", "darwin", "win32"):
        with pytest.raises(ValueError, match=r"^gateway_browser_proxy_unsupported"):
            agent_login.qualify_browser_proxy_path("pi", platform=plat, p2b_supported=True)

    cert_path, _ = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    gw_dict = _make_broker_gateway_dict("https://connect-broker.corp.example:443", cert_path)
    root, tools_dir, _ = _setup_managed_env_fixture(
        tmp_path,
        monkeypatch,
        env_ids=("claude_code",),
        gateway_cfg=gw_dict,
        set_default_gateway=True,
    )
    capsys.readouterr()
    _mock_tty(monkeypatch)

    # Plant executable stubs so missing-executable cannot mask matrix refusal.
    for bin_name in ("claude", "opencode", "pi", "muse", "agy", "chromium"):
        _write_exe(tools_dir, bin_name, "import sys; sys.exit(99)\n")

    spawns: list[Any] = []

    def _forbid_spawn(*args: Any, **kwargs: Any) -> Any:
        spawns.append((args, kwargs))
        raise AssertionError(f"subprocess spawn forbidden on refusal: {args!r}")

    monkeypatch.setattr(subprocess, "Popen", _forbid_spawn)
    monkeypatch.setattr(subprocess, "run", _forbid_spawn)

    # 4a. Non-device-auth harnesses on Windows -> gateway_browser_proxy_unsupported (EXIT_POLICY=3, 0 spawns).
    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        for harness in ("claude_code", "opencode", "pi", "muse", "antigravity"):
            rc = cli.main(["env", "login", harness, "--profile", "dev", "--browser-proxy"])
            err = capsys.readouterr().err
            assert rc == cli.EXIT_POLICY, (harness, rc, err)
            assert "gateway_browser_proxy_unsupported" in err, (harness, err)
    assert spawns == []

    # 4b. Unqualified harnesses (`pi`, `muse`, `antigravity`) on Linux -> gateway_browser_proxy_unsupported (0 spawns).
    for harness in ("pi", "muse", "antigravity"):
        rc = cli.main(["env", "login", harness, "--profile", "dev", "--browser-proxy"])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY, (harness, rc, err)
        assert "gateway_browser_proxy_unsupported" in err, (harness, err)
    assert spawns == []

    # 4c. Unavailable :p2b peer lookup on POSIX -> gateway_browser_proxy_unsupported (0 spawns).
    with monkeypatch.context() as mp:
        mp.setattr(agent_login, "_probe_p2b_platform_support", lambda _plat: False)
        for harness in ("claude_code", "opencode"):
            rc = cli.main(["env", "login", harness, "--profile", "dev", "--browser-proxy"])
            err = capsys.readouterr().err
            assert rc == cli.EXIT_POLICY, (harness, rc, err)
            assert "gateway_browser_proxy_unsupported" in err, (harness, err)
    assert spawns == []

    # 4d. Missing Chromium binary on POSIX -> gateway_browser_proxy_unsupported (0 spawns).
    no_chromium_dir = tmp_path / "tools-no-chromium"
    _write_exe(no_chromium_dir, "claude", "import sys; sys.exit(99)\n")
    with monkeypatch.context() as mp:
        mp.setenv("PATH", str(no_chromium_dir))
        mp.setattr(agent_login, "_DARWIN_CHROMIUM_APP_PATHS", ())
        rc = cli.main(["env", "login", "claude_code", "--profile", "dev", "--browser-proxy"])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY
        assert "gateway_browser_proxy_unsupported" in err
    assert spawns == []

    # 4e. Gateway without connect_relay or with empty login_allowed_hosts -> gateway_config_invalid (0 spawns).
    cfg_path = root / "config.json"
    cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg_doc["network"]["gateways"]["no_relay"] = {
        "url": "https://gateway.corp.example",
        "auth": {"mode": "none"},
    }
    cfg_doc["network"]["gateways"]["empty_hosts"] = _make_broker_gateway_dict(
        "https://connect-broker.corp.example:443",
        cert_path,
        login_allowed_hosts=[],
    )
    cfg_path.write_text(json.dumps(cfg_doc), encoding="utf-8")

    for gw_name in ("no_relay", "empty_hosts"):
        rc = cli.main(["env", "login", "claude_code", "--profile", "dev", "--browser-proxy", "--gateway", gw_name])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY, (gw_name, rc, err)
        assert "gateway_config_invalid" in err, (gw_name, err)

    # 4f. --browser-proxy with direct route -> network_route_conflict (0 spawns).
    rc_dir = cli.main(["env", "login", "claude_code", "--profile", "dev", "--browser-proxy", "--gateway", "direct"])
    err_dir = capsys.readouterr().err
    assert rc_dir == cli.EXIT_POLICY
    assert "network_route_conflict" in err_dir
    assert spawns == []


# ---------------------------------------------------------------------------
# 5. :p2 Blocked/Unlisted Posture, Absent/Mismatched Zone Echo -> 502, Combined CA Roots
# ---------------------------------------------------------------------------


def test_n12_p2_policy_blocked_unlisted_zone_echo_and_combined_ca(tmp_path: Path) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    # Plain HTTP upstream proxy to prove `unlisted_hosts=upstream` forwards with ZERO corp creds.
    with _ThreadedMockBroker(ssl_ctx=None, echo_zone_header=None) as upstream_proxy:
        with _ThreadedMockBroker(ssl_ctx=srv_ssl, echo_mode="echo") as broker_ok:
            # 5a. Standard/permissive posture (direct broker): blocked -> 403, allowed -> 200 + broker echo!
            gw_std = gateway_config.parse_gateway_profile(
                "corp",
                _make_broker_gateway_dict(
                    broker_ok.url,
                    cert_path,
                    unlisted_hosts="upstream",
                ),
                posture="permissive",
            )
            cfg_std = gateway_config.config.GlobalConfig(
                path=tmp_path / "csk" / "config.json",
                skills_root=tmp_path / "skills",
                preferred_locale="en",
                default_agents=["claude"],
                adapter_mode="symlink",
                worktree_alias_pattern="{alias}-{branch}",
                projects={},
                security_posture="permissive",
            )

            async def _fake_dns(host: str, _port: int) -> list[str]:
                return ["127.0.0.1"] if host == "ssrf.corp.example" else ["93.184.216.34"]

            bridge_direct = agent_login._LoginGatewayBridge(
                root=tmp_path / "csk",
                cfg=cfg_std,
                gateway=gw_std,
                strategy="device_auth",
                captured_proxy=None,
                token_provider=StaticTokenProvider("secret-corp-tok"),
                dns_resolver=_fake_dns,
            )
            bridge_direct.start()
            try:
                auth_hdr = "Basic " + base64.b64encode(f"cap:{bridge_direct.p2_capability}".encode()).decode()
                # Blocked host -> 403
                st_blk, _, body_blk, _ = _raw_connect_sync(
                    bridge_direct.p2_port, "blocked.corp.example:443", proxy_auth=auth_hdr
                )
                assert st_blk == 403 and json.loads(body_blk)["error"] == "gateway_host_blocked"

                # Allowed host (positive control) -> 200 + broker echo!
                ch = _build_tls_client_hello("idp.corp.example")
                st_ok, _, _, rx_ok = _raw_connect_sync(
                    bridge_direct.p2_port,
                    "idp.corp.example:443",
                    proxy_auth=auth_hdr,
                    send_after_200=ch,
                    expect_echo=True,
                )
                assert st_ok == 200 and rx_ok == b"ECHO:" + ch

                # SSRF loopback DNS result on unlisted -> 403!
                st_ssrf, _, body_ssrf, _ = _raw_connect_sync(
                    bridge_direct.p2_port, "ssrf.corp.example:443", proxy_auth=auth_hdr
                )
                assert st_ssrf == 403 and json.loads(body_ssrf)["error"] == "gateway_ssrf_blocked"
            finally:
                bridge_direct.close()

            # 5a-2. Standard/permissive posture with captured upstream proxy:
            # unlisted host forwards via upstream proxy with ZERO corporate credentials!
            bridge_upstream = agent_login._LoginGatewayBridge(
                root=tmp_path / "csk",
                cfg=cfg_std,
                gateway=gw_std,
                strategy="device_auth",
                captured_proxy=upstream_proxy.url,
                token_provider=StaticTokenProvider("secret-corp-tok"),
                dns_resolver=_fake_dns,
            )
            bridge_upstream.start()
            try:
                auth_u = "Basic " + base64.b64encode(f"cap:{bridge_upstream.p2_capability}".encode()).decode()
                ch_pub = _build_tls_client_hello("registry.public.example")
                st_unl, _, _, rx_unl = _raw_connect_sync(
                    bridge_upstream.p2_port,
                    "registry.public.example:443",
                    proxy_auth=auth_u,
                    send_after_200=ch_pub,
                    expect_echo=True,
                )
                assert st_unl == 200 and rx_unl == b"ECHO:" + ch_pub
                assert len(upstream_proxy.requests) == 1
                _u_line, u_hdrs = upstream_proxy.requests[0]
                assert "proxy-authorization" not in u_hdrs
                assert "x-corp-zone" not in u_hdrs
            finally:
                bridge_upstream.close()

            # 5b. Hardened posture: unlisted_hosts MUST refuse with 403!
            gw_hard = gateway_config.parse_gateway_profile(
                "corp",
                _make_broker_gateway_dict(broker_ok.url, cert_path, unlisted_hosts="refuse"),
                posture="hardened",
                from_system_policy=True,
            )
            cfg_hard = gateway_config.config.GlobalConfig(
                path=tmp_path / "csk" / "config.json",
                skills_root=tmp_path / "skills",
                preferred_locale="en",
                default_agents=["claude"],
                adapter_mode="symlink",
                worktree_alias_pattern="{alias}-{branch}",
                projects={},
                security_posture="hardened",
            )
            bridge_hard = agent_login._LoginGatewayBridge(
                root=tmp_path / "csk",
                cfg=cfg_hard,
                gateway=gw_hard,
                strategy="device_auth",
                captured_proxy=None,
                token_provider=StaticTokenProvider("secret-corp-tok"),
            )
            bridge_hard.start()
            try:
                auth_h = "Basic " + base64.b64encode(f"cap:{bridge_hard.p2_capability}".encode()).decode()
                st_h, _, body_h, _ = _raw_connect_sync(
                    bridge_hard.p2_port, "registry.public.example:443", proxy_auth=auth_h
                )
                assert st_h == 403 and json.loads(body_h)["error"] == "gateway_host_unlisted"
            finally:
                bridge_hard.close()

        # 5c. Absent AND mismatched echoed zone header -> deterministic 502 gateway_zone_echo_mismatch!
        for bad_mode in ("absent", "mismatch"):
            with _ThreadedMockBroker(ssl_ctx=srv_ssl, echo_mode=bad_mode) as bad_broker:
                gw_bad = gateway_config.parse_gateway_profile(
                    "corp",
                    _make_broker_gateway_dict(bad_broker.url, cert_path, require_zone_echo=True),
                    posture="permissive",
                )
                bridge_bad = agent_login._LoginGatewayBridge(
                    root=tmp_path / "csk",
                    cfg=cfg_std,
                    gateway=gw_bad,
                    strategy="device_auth",
                    captured_proxy=None,
                    token_provider=StaticTokenProvider("secret-corp-tok"),
                )
                bridge_bad.start()
                try:
                    auth_b = "Basic " + base64.b64encode(f"cap:{bridge_bad.p2_capability}".encode()).decode()
                    st_bad, _, body_bad, _ = _raw_connect_sync(
                        bridge_bad.p2_port, "idp.corp.example:443", proxy_auth=auth_b
                    )
                    assert st_bad == 502, (bad_mode, st_bad, body_bad)
                    assert json.loads(body_bad)["error"] == "gateway_zone_echo_mismatch"
                finally:
                    bridge_bad.close()

    # 5d. Combined 0600 CA bundle trusts BOTH corporate CA (live TLS verification!) AND OS/public roots!
    ca_dir = tmp_path / "ca-check"
    ca_dir.mkdir(mode=0o700)
    combined_ca = gateway_config.synthesize_combined_ca_bundle(ca_dir, cert_path)
    if os.name == "posix":
        assert (os.stat(combined_ca).st_mode & 0o777) == 0o600
    pem_text = combined_ca.read_text(encoding="ascii")
    corp_pem_text = cert_path.read_text(encoding="ascii").strip()
    assert corp_pem_text in pem_text
    # Multiple public CA roots included alongside corporate root.
    assert pem_text.count("-----BEGIN CERTIFICATE-----") > 5

    # Verify live TLS 1.2+ handshake against corporate-signed server succeeds with combined bundle
    # and FAILS with default public-only bundle (positive + negative control!).
    with _ThreadedMockBroker(ssl_ctx=srv_ssl) as corp_srv:
        ctx_combined = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_combined.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx_combined.load_verify_locations(cafile=str(combined_ca))
        with socket.create_connection(("127.0.0.1", corp_srv.port), timeout=5.0) as raw_s:
            with ctx_combined.wrap_socket(raw_s, server_hostname="connect-broker.corp.example") as tls_s:
                assert tls_s.getpeercert() is not None

        ctx_public_only = ssl.create_default_context()
        with socket.create_connection(("127.0.0.1", corp_srv.port), timeout=5.0) as raw_s:
            with pytest.raises(ssl.SSLCertVerificationError):
                ctx_public_only.wrap_socket(raw_s, server_hostname="connect-broker.corp.example")


# ---------------------------------------------------------------------------
# 6. Direct-Mode Backward Compatibility & Unconditional Cleanup on Child Failure
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX subprocess harness fixture")
def test_n12_direct_mode_backward_compat_and_failure_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    with _ThreadedMockBroker(ssl_ctx=srv_ssl) as broker:
        gw_dict = _make_broker_gateway_dict(broker.url, cert_path)
        root, tools_dir, _ = _setup_managed_env_fixture(
            tmp_path,
            monkeypatch,
            env_ids=("codex_cli", "claude_code"),
            gateway_cfg=gw_dict,
            set_default_gateway=False,  # Direct mode default!
        )
        capsys.readouterr()

        # 6a. Non-interactive refusal with --browser-proxy -> EXIT_USAGE (2), zero side effects.
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        rc_ni = cli.main(["env", "login", "claude_code", "--profile", "dev", "--browser-proxy"])
        assert rc_ni == cli.EXIT_USAGE
        assert "environment_login_interactive_required" in capsys.readouterr().err

        _mock_tty(monkeypatch)

        # 6b. Direct mode `csk env login opencode` preserves v0.25.0 EXIT_USAGE + environment_login_unsupported!
        rc_oc = cli.main(["env", "login", "opencode"])
        assert rc_oc == cli.EXIT_USAGE
        assert "environment_login_unsupported" in capsys.readouterr().err

        # 6c. Direct mode `csk env login codex_cli --profile dev` invokes `codex login` (NO --device-auth, NO proxy)!
        direct_report = tmp_path / "direct-codex.json"
        _write_exe(
            tools_dir,
            "codex",
            f"""from __future__ import annotations
import json, os, sys
from pathlib import Path
assert sys.argv[1:] == ["login"], sys.argv
Path({str(direct_report)!r}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "has_http_proxy": "HTTP_PROXY" in os.environ or "HTTPS_PROXY" in os.environ,
    "has_browser": "BROWSER" in os.environ,
}}), encoding="utf-8")
auth_file = Path(os.environ["CODEX_HOME"]) / "auth.json"
with os.fdopen(os.open(auth_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as fh:
    fh.write("direct-ok")
""",
        )
        rc_dir = cli.main(["env", "login", "codex_cli", "--profile", "dev"])
        out_dir = capsys.readouterr().out.strip()
        assert rc_dir == 0, out_dir
        assert json.loads(out_dir)["login"] == "present"
        drep = json.loads(direct_report.read_text(encoding="utf-8"))
        assert drep == {"argv": ["login"], "has_http_proxy": False, "has_browser": False}

        # 6d. Unconditional cleanup on failing child under `--browser-proxy`!
        fail_report = tmp_path / "fail-cleanup.json"
        fake_chromium = _write_exe(
            tools_dir,
            "chromium",
            "import time; time.sleep(30)\n",
        )
        _write_exe(
            tools_dir,
            "claude",
            f"""from __future__ import annotations
import json, os, shutil, subprocess, sys, urllib.parse
from pathlib import Path
opener_cmd = "open" if sys.platform == "darwin" else "xdg-open"
subprocess.run([opener_cmd, "https://idp.corp.example/fail-test"], check=False)
p2 = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
Path({str(fail_report)!r}).write_text(json.dumps({{
    "opener_dir": str(Path(shutil.which(opener_cmd)).parent),
    "ca_file": os.environ["SSL_CERT_FILE"],
    "p2_port": int(p2.port),
}}), encoding="utf-8")
sys.exit(42)
""",
        )
        rc_fail = agent_login.login(
            root,
            "claude_code",
            "dev",
            browser_proxy=True,
            gateway="corp",
            token_provider=StaticTokenProvider("fail-tok"),
            browser_executable=fake_chromium,
        )
        err_fail = capsys.readouterr().err
        assert rc_fail == 42
        assert "environment_login_child_failed" in err_fail
        frep = json.loads(fail_report.read_text(encoding="utf-8"))
        assert not Path(frep["opener_dir"]).exists()
        assert not Path(frep["ca_file"]).exists()
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", frep["p2_port"]), timeout=0.5)


# ---------------------------------------------------------------------------
# 7. Opener IPC Nonce/URL Hardening, Bounded :p2b TTL, System Lock, & Real Custody
# ---------------------------------------------------------------------------


def test_n12_opener_ipc_security_and_p2b_ttl_and_system_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 7a. Opener IPC rejects bad nonce, non-https URLs, flag injection, and blocked hosts; accepts valid https.
    accepted: list[str] = []

    def _on_url(u: str) -> bool:
        validated = agent_login.validate_login_browser_url(
            u,
            blocked_hosts=("blocked.corp.example",),
            login_allowed_hosts=("idp.corp.example",),
        )
        accepted.append(validated)
        return True

    ipc = agent_login._OpenerIpcServer(_on_url)
    try:
        def _send(payload: dict[str, Any]) -> dict[str, Any]:
            with socket.create_connection(("127.0.0.1", ipc.port), timeout=3.0) as s:
                s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                return json.loads(s.recv(4096).decode("utf-8"))

        assert _send({"token": "wrong-nonce", "url": "https://idp.corp.example/login"}) == {
            "ok": False,
            "error": "unauthorized",
        }
        for bad_url in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://idp.corp.example/plain",
            "--proxy-server=http://evil.example",
            "https://blocked.corp.example/login",
        ):
            res = _send({"token": ipc.nonce, "url": bad_url})
            assert res["ok"] is False, (bad_url, res)
        assert accepted == []

        # Positive control: valid nonce + valid https URL passes!
        assert _send({"token": ipc.nonce, "url": "https://idp.corp.example/ok"}) == {"ok": True}
        assert accepted == ["https://idp.corp.example/ok"]
    finally:
        ipc.close()

    # 7b. Bounded :p2b TTL auto-closes listener even before login exits.
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))
    with _ThreadedMockBroker(ssl_ctx=srv_ssl) as broker:
        gw = gateway_config.parse_gateway_profile(
            "corp",
            _make_broker_gateway_dict(broker.url, cert_path),
            posture="permissive",
        )
        cfg = gateway_config.config.GlobalConfig(
            path=tmp_path / "csk" / "config.json",
            skills_root=tmp_path / "skills",
            preferred_locale="en",
            default_agents=["claude"],
            adapter_mode="symlink",
            worktree_alias_pattern="{alias}-{branch}",
            projects={},
            security_posture="permissive",
        )
        bridge = agent_login._LoginGatewayBridge(
            root=tmp_path / "csk",
            cfg=cfg,
            gateway=gw,
            strategy="posix_opener_shim",
            captured_proxy=None,
            token_provider=StaticTokenProvider("ttl-tok"),
            peer_verifier=lambda _pp, _lp: True,
            p2b_ttl_seconds=0.2,
        )
        bridge.start()
        try:
            assert bridge.p2b_port is not None
            p2b_port = bridge.p2b_port
            time.sleep(0.45)
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", p2b_port), timeout=0.5)
        finally:
            bridge.close()

    # 7c. System Policy lock refusal (policy_widening_forbidden) vs unlocked sensitive_egress (network_route_conflict).
    if os.name == "posix":
        lock_base = tmp_path / "lock-case"
        lock_base.mkdir(parents=True, exist_ok=True)
        root, tools_dir, _ = _setup_managed_env_fixture(
            lock_base,
            monkeypatch,
            env_ids=("codex_cli",),
            gateway_cfg=_make_broker_gateway_dict("https://connect-broker.corp.example:443", cert_path),
            set_default_gateway=True,
        )
        capsys.readouterr()
        _mock_tty(monkeypatch)
        _write_exe(tools_dir, "codex", "import sys; sys.exit(99)\n")

        # Unlocked sensitive_egress + --gateway direct -> network_route_conflict (EXIT_POLICY=3).
        cfg_doc = json.loads((root / "config.json").read_text(encoding="utf-8"))
        cfg_doc["network"]["sensitive_egress"] = True
        (root / "config.json").write_text(json.dumps(cfg_doc), encoding="utf-8")
        rc_se = cli.main(["env", "login", "codex_cli", "--profile", "dev", "--gateway", "direct"])
        assert rc_se == cli.EXIT_POLICY
        assert "network_route_conflict" in capsys.readouterr().err

        # Locked System Policy network.route=gateway + --gateway direct -> policy_widening_forbidden (EXIT_POLICY=3).
        sys_cfg_path = tmp_path / "lock-case" / "system.json"
        sys_cfg_path.write_text(
            json.dumps(
                {
                    "schema_version": 3,
                    "locked": ["network.route", "network.gateway"],
                    "network": {"route": "gateway", "gateway": "corp"},
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
        rc_lk = cli.main(["env", "login", "codex_cli", "--profile", "dev", "--gateway", "direct"])
        assert rc_lk == cli.EXIT_POLICY
        assert "policy_widening_forbidden" in capsys.readouterr().err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Tier 1 custody CLI integration test")
def test_n12_cli_main_real_gateway_token_manager_custody_e2e(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise `cli.main(['env', 'login', ...])` end-to-end with real GatewayCredentialStore custody."""
    from csk import gateway_keychain

    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    with _ThreadedMockBroker(ssl_ctx=srv_ssl, echo_mode="echo") as broker:
        gw_dict = _make_broker_gateway_dict(
            broker.url,
            cert_path,
            login_allowed_hosts=["auth.corp.example"],
        )
        root, tools_dir, _ = _setup_managed_env_fixture(
            tmp_path,
            monkeypatch,
            env_ids=("codex_cli",),
            gateway_cfg=gw_dict,
            set_default_gateway=True,
        )
        capsys.readouterr()
        _mock_tty(monkeypatch)

        # Force deterministic Tier 1 file backend (avoiding host secret-tool) and store a live corporate token.
        orig_which = shutil.which
        monkeypatch.setattr(shutil, "which", lambda name, *a, **kw: None if name == "secret-tool" else orig_which(name, *a, **kw))
        gw_profile = gateway_config.parse_gateway_profile("corp", gw_dict, posture="permissive")
        store = gateway_keychain.GatewayCredentialStore(root, posture="permissive")
        slot_key = gateway_keychain.slot_key_for_gateway(gw_profile)
        now = time.time()
        secret = gateway_keychain.GatewaySessionSecret(
            gateway_id="corp",
            slot_key=slot_key,
            access_token="custody-loaded-token-xyz",
            refresh_token="custody-refresh-xyz",
            token_type="Bearer",
            issued_at=now,
            expires_at=now + 3600.0,
            epoch=1,
            login_generation=1,
            issuer="https://idp.corp.example",
            subject="operator@corp.example",
            granted_scopes=(),
        )
        store.commit_login(gw_profile, secret)

        ch_auth_hex = _build_tls_client_hello("auth.corp.example").hex()
        _write_exe(
            tools_dir,
            "codex",
            f"""from __future__ import annotations
import base64, os, socket, sys, urllib.parse
from pathlib import Path
assert sys.argv[1:] == ["login", "--device-auth"], sys.argv
p2 = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
cap_hdr = "Basic " + base64.b64encode(f"{{p2.username}}:{{p2.password}}".encode()).decode()
with socket.create_connection(("127.0.0.1", int(p2.port)), timeout=5.0) as s:
    s.sendall(
        f"CONNECT auth.corp.example:443 HTTP/1.1\\r\\nHost: auth.corp.example:443\\r\\nProxy-Authorization: {{cap_hdr}}\\r\\n\\r\\n".encode()
    )
    buf = b""
    while b"\\r\\n\\r\\n" not in buf:
        buf += s.recv(4096)
    assert buf.split(b"\\r\\n", 1)[0].startswith(b"HTTP/1.1 200 ")
    ch = bytes.fromhex({ch_auth_hex!r})
    s.sendall(ch)
    rx = buf.partition(b"\\r\\n\\r\\n")[2]
    while len(rx) < 5 + len(ch):
        rx += s.recv(4096)
    assert rx.startswith(b"ECHO:")
auth_file = Path(os.environ["CODEX_HOME"]) / "auth.json"
with os.fdopen(os.open(auth_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as fh:
    fh.write('{{"ok":true}}')
""",
        )

        rc = cli.main(["env", "login", "codex_cli", "--profile", "dev", "--browser-proxy"])
        out = capsys.readouterr().out.strip()
        assert rc == 0, out
        assert json.loads(out)["login"] == "present"
        assert len(broker.requests) == 1
        expected_auth = "Basic " + base64.b64encode(b"csk-login:custody-loaded-token-xyz").decode("ascii")
        assert broker.requests[0][1]["proxy-authorization"] == expected_auth


# ---------------------------------------------------------------------------
# 8. Regression (#55): Phase-Split Overlapping `login_allowed_hosts ∩ blocked_hosts`
# ---------------------------------------------------------------------------


def test_n12_phase_split_overlapping_login_allowed_and_blocked_hosts(tmp_path: Path) -> None:
    """Overlapping CLI blocked_hosts & login_allowed_hosts must work during login while keeping non-login hosts blocked."""
    login_allowed = ("idp.corp.example",)
    blocked = ("api.openai.com", "api.anthropic.com", "idp.corp.example")

    # 8a. validate_login_browser_url: login_allowed_hosts takes precedence over overlapping blocked_hosts.
    assert (
        agent_login.validate_login_browser_url(
            "https://idp.corp.example/authorize?state=ok",
            blocked_hosts=blocked,
            login_allowed_hosts=login_allowed,
        )
        == "https://idp.corp.example/authorize?state=ok"
    )
    with pytest.raises(ValueError, match="^gateway_host_blocked$"):
        agent_login.validate_login_browser_url(
            "https://api.openai.com/v1/responses",
            blocked_hosts=blocked,
            login_allowed_hosts=login_allowed,
        )
    # Backward-compat control when login_allowed_hosts is omitted.
    with pytest.raises(ValueError, match="^gateway_host_blocked$"):
        agent_login.validate_login_browser_url(
            "https://idp.corp.example/authorize",
            blocked_hosts=blocked,
        )

    # 8b. SupplementalUrlWatcher admits overlapping login_allowed_hosts URL and drops non-login blocked URLs.
    seen_urls: list[str] = []
    watcher = agent_login.SupplementalUrlWatcher(
        login_allowed_hosts=login_allowed,
        blocked_hosts=blocked,
        on_url=lambda u: (seen_urls.append(u) is None),
    )
    watcher.feed(
        "Blocked: https://api.openai.com/v1/responses\n"
        "Login: https://idp.corp.example/authorize?code=1\n"
        "Other: https://docs.unrelated.example/info\n"
    )
    watcher.flush()
    assert seen_urls == ["https://idp.corp.example/authorize?code=1"]

    # 8c. Unified login-phase precedence admits login_allowed_hosts ahead of wildcard blocked_hosts
    # without rule stripping, while keeping non-allowlisted siblings and inference hosts blocked.
    assert agent_login.gateway_connect.is_login_phase_host_admitted("idp.corp.example", login_allowed) is True
    assert agent_login.gateway_connect.is_login_phase_host_admitted("other.corp.example", login_allowed) is False
    assert (
        agent_login.gateway_connect.is_login_phase_host_admitted("api.openai.com", ("api.openai.com", ".openai.com"))
        is False
    )
    assert (
        agent_login.validate_login_browser_url(
            "https://idp.corp.example/authorize",
            blocked_hosts=(".corp.example", "api.openai.com"),
            login_allowed_hosts=login_allowed,
        )
        == "https://idp.corp.example/authorize"
    )
    with pytest.raises(ValueError, match="^gateway_host_blocked$"):
        agent_login.validate_login_browser_url(
            "https://other.corp.example/secret",
            blocked_hosts=(".corp.example", "api.openai.com"),
            login_allowed_hosts=login_allowed,
        )

    # 8d. Live :p2 and :p2b listeners with valid overlapping gateway config against TLS 1.2+ mock broker.
    cert_path, key_path = _make_ephemeral_tls_pair(tmp_path, "connect-broker.corp.example")
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(str(cert_path), str(key_path))

    with _ThreadedMockBroker(ssl_ctx=srv_ssl, echo_mode="echo") as broker:
        gw = gateway_config.parse_gateway_profile(
            "corp",
            _make_broker_gateway_dict(
                broker.url,
                cert_path,
                login_allowed_hosts=["idp.corp.example"],
                run_allowed_hosts=["refresh.corp.example"],
                blocked_hosts=["api.openai.com", "api.anthropic.com", "idp.corp.example"],
            ),
            posture="permissive",
        )
        cfg = gateway_config.config.GlobalConfig(
            path=tmp_path / "csk" / "config.json",
            skills_root=tmp_path / "skills",
            preferred_locale="en",
            default_agents=["claude"],
            adapter_mode="symlink",
            worktree_alias_pattern="{alias}-{branch}",
            projects={},
            security_posture="permissive",
        )
        bridge = agent_login._LoginGatewayBridge(
            root=tmp_path / "csk",
            cfg=cfg,
            gateway=gw,
            strategy="posix_opener_shim",
            captured_proxy=None,
            token_provider=StaticTokenProvider("overlap-tok"),
            peer_verifier=lambda _pp, _lp: True,
        )
        bridge.start()
        try:
            assert bridge.p2b_port is not None
            # Register a synthetic Chromium PID so :p2b invokes the authorized peer_verifier.
            bridge.pid_registry.register(os.getpid())

            ch_idp = _build_tls_client_hello("idp.corp.example")
            ch_ref = _build_tls_client_hello("refresh.corp.example")

            # :p2b admits overlapping login_allowed_hosts (`idp.corp.example`) and denies non-login hosts `403`.
            st_p2b_ok, _, _, rx_p2b_ok = _raw_connect_sync(
                bridge.p2b_port,
                "idp.corp.example:443",
                send_after_200=ch_idp,
                expect_echo=True,
            )
            assert st_p2b_ok == 200 and rx_p2b_ok == b"ECHO:" + ch_idp

            for denied_host in ("api.openai.com", "api.anthropic.com"):
                st_d, _, body_d, _ = _raw_connect_sync(bridge.p2b_port, f"{denied_host}:443")
                assert st_d == 403 and json.loads(body_d)["error"] == "gateway_login_host_not_allowed"

            # :p2 admits overlapping login_allowed_hosts (`idp.corp.example`) and run_allowed_hosts (`refresh.corp.example`),
            # while keeping non-login blocked_hosts (`api.openai.com`, `api.anthropic.com`) strictly blocked `403`.
            p2_auth = "Basic " + base64.b64encode(f"cap:{bridge.p2_capability}".encode()).decode()

            st_p2_idp, _, _, rx_p2_idp = _raw_connect_sync(
                bridge.p2_port,
                "idp.corp.example:443",
                proxy_auth=p2_auth,
                send_after_200=ch_idp,
                expect_echo=True,
            )
            assert st_p2_idp == 200 and rx_p2_idp == b"ECHO:" + ch_idp

            st_p2_ref, _, _, rx_p2_ref = _raw_connect_sync(
                bridge.p2_port,
                "refresh.corp.example:443",
                proxy_auth=p2_auth,
                send_after_200=ch_ref,
                expect_echo=True,
            )
            assert st_p2_ref == 200 and rx_p2_ref == b"ECHO:" + ch_ref

            for blocked_host in ("api.openai.com", "api.anthropic.com"):
                st_b, _, body_b, _ = _raw_connect_sync(
                    bridge.p2_port, f"{blocked_host}:443", proxy_auth=p2_auth
                )
                assert st_b == 403 and json.loads(body_b)["error"] == "gateway_host_blocked"
        finally:
            bridge.close()
