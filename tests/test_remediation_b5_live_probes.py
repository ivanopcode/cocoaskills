"""Batch 5 Live Host Binary & Integration Probes (Part 2 Exit Gate #6).

Real, non-tautological integration probes exercising live host binaries (when
present in ``PATH``) and real multi-process / kernel-inspected local servers
with zero external network connections:

  - **L12 (`pi` live):** Runs real ``pi --no-approve --list-models`` and verifies
    ``bind_model_backend("pi", ...)`` confines all 39+ live built-in providers,
    accepts a ``0644`` pre-existing baseline ``models.json``, blocks external
    egress on disabled providers, and restores baseline bytes verbatim on exit.
  - **L10 / N27 (`claude` live):** Runs ``probe_claude_version()`` against the
    real ``claude`` binary with scrubbed env, verifies real parsed semver, and
    checks deterministic qualification admission vs fail-closed refusal.
  - **N13 / FIX-09 (`codex` live):** Runs live ``codex --help`` compatibility
    probe + verifies Codex ``-c`` TOML Unicode-escaped key & ``--oss``/
    ``--local-provider`` refusal before spawn.
  - **L5 (live local mock IdP):** 5-process concurrent RFC 6749 opaque (non-JWT)
    access-token refresh race -> exact 1 ``/oauth/token`` refresh, 0 revocations.
  - **L2 / L8 (live Linux ``:p2b`` & strict login URL allowlist):** Real child +
    grandchild PID admission vs sibling PID ``403``, plus strict
    ``validate_login_browser_url()`` allowlist & loopback/internal refusals.
"""
from __future__ import annotations

import asyncio
import datetime
import http.server
import io
import ipaddress
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from csk import agent_env, agent_login, agent_run, cli, config, gateway_auth, gateway_config, launch_defaults, model_backend
from csk.gateway_connect import (
    BrowserLoginConnectConfig,
    BrowserLoginConnectServer,
    ConnectBrokerConfig,
    is_loopback_peer_same_user,
    lookup_loopback_peer_uid,
)
from csk.gateway_proxy import StaticTokenProvider
from csk.gateway_keychain import (
    GatewayCredentialStore,
    GatewaySessionSecret,
    Tier1FileSecretBackend,
    slot_key_for_gateway,
)


# ---------------------------------------------------------------------------
# Shared TLS & Mock Server Helpers (100% Loopback / Hermetic)
# ---------------------------------------------------------------------------


def _generate_self_signed_ca_and_leaf(tmp_path: Path) -> tuple[Path, Path, Path]:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csk-live-probe-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.DNSName("localhost"),
                    x509.DNSName("idp.corp.example"),
                    x509.DNSName("connect-broker.corp.example"),
                ]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = tmp_path / "probe-ca.pem"
    leaf_pem = tmp_path / "probe-leaf.pem"
    leaf_key_pem = tmp_path / "probe-leaf.key"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_pem.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    leaf_key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, leaf_pem, leaf_key_pem


def _build_tls_client_hello(sni: str) -> bytes:
    """Build a minimal valid TLS ClientHello carrying the given SNI hostname."""
    host_bytes = sni.encode("ascii")
    entry = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
    sni_data = len(entry).to_bytes(2, "big") + entry
    extensions = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data

    body = bytearray()
    body += b"\x03\x03"
    body += b"\x22" * 32
    body += b"\x00"
    body += b"\x00\x04\x13\x01\x13\x02"
    body += b"\x01\x00"
    body += len(extensions).to_bytes(2, "big") + extensions

    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


class _MockTlsConnectBroker:
    """Minimal local TLS CONNECT broker that echoes zone header + tunnel bytes."""

    def __init__(self, ssl_ctx: ssl.SSLContext, *, zone_header: str, zone_value: str) -> None:
        self._ssl_ctx = ssl_ctx
        self._zone_header = zone_header
        self._zone_value = zone_value
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.targets_seen: list[str] = []

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _MockTlsConnectBroker:
        self._server = await asyncio.start_server(
            self._handle_client,
            "127.0.0.1",
            0,
            ssl=self._ssl_ctx,
        )
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            req_line = raw.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = req_line.split(" ")
            if len(parts) < 2 or parts[0] != "CONNECT":
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            self.targets_seen.append(parts[1])
            resp = (
                f"HTTP/1.1 200 Connection Established\r\n"
                f"{self._zone_header}: {self._zone_value}\r\n"
                f"\r\n"
            ).encode("ascii")
            writer.write(resp)
            await writer.drain()

            data = await asyncio.wait_for(reader.read(4096), timeout=5.0)
            if data:
                writer.write(b"ECHO:" + data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# L12: Live `pi` Binary Confinement Probe
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("pi") is None, reason="pi CLI not installed on this host")
def test_l12_live_pi_confinement_39_providers_0644_baseline_and_restore(tmp_path: Path) -> None:
    """L12: Live `pi --no-approve --list-models` confirms 39+ providers confined, 0644 baseline & clean restore."""
    pi_bin = shutil.which("pi")
    assert pi_bin is not None

    # Verify live pi binary runs cleanly and reports a version string.
    ver_proc = subprocess.run(
        [pi_bin, "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert ver_proc.returncode == 0, ver_proc.stderr
    assert ver_proc.stdout.strip()

    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    # Seed pre-existing operator baseline models.json with 0644 permissions (FIX-31).
    baseline_bytes = (
        b'{"providers":{"operator-baseline":{"baseUrl":"https://api.openai.com/v1","models":[]}}}\n'
    )
    models_path = pi_home / "models.json"
    models_path.write_bytes(baseline_bytes)
    if os.name == "posix":
        os.chmod(models_path, 0o644)

    gw = gateway_config.parse_gateway_profile(
        "corp-gw",
        {
            "url": "https://gateway.corp.example",
            "auth": {"mode": "none"},
            "provider_prefixes": {"anthropic": "/anthropic"},
        },
    )
    binding = model_backend.GatewaySessionBinding(
        gateway=gw,
        proxy_port=45123,
        proxy_cap="a" * 64,
        connect_port=45124,
        connect_cap="b" * 64,
    )

    poisoned_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(tmp_path),
        "PI_CODING_AGENT_DIR": str(pi_home),
        "OPENAI_API_KEY": "sk-ambient-openai-must-be-scrubbed",
        "DEEPSEEK_API_KEY": "sk-ambient-deepseek-must-be-scrubbed",
        "GOOGLE_API_KEY": "ambient-google-must-be-scrubbed",
        "XAI_API_KEY": "ambient-xai-must-be-scrubbed",
        "GROQ_API_KEY": "ambient-groq-must-be-scrubbed",
    }

    # Negative controls BEFORE spawn: approve flags, --api-key, and unlisted --provider refused!
    for bad_args in (
        ["--approve"],
        ["-a"],
        ["-pa"],
        ["--api-key", "sk-inline-secret"],
        ["--provider", "deepseek"],
    ):
        with pytest.raises(model_backend.ModelBackendError):
            model_backend.bind_model_backend(
                "pi",
                [pi_bin, *bad_args],
                poisoned_env,
                gateway_binding=binding,
                home=pi_home,
                state_dir=pi_state,
            )

    # Positive control: bind_model_backend accepts 0644 baseline and writes 0600 confined models.json!
    adapted = model_backend.bind_model_backend(
        "pi",
        [pi_bin, "--list-models"],
        poisoned_env,
        gateway_binding=binding,
        home=pi_home,
        state_dir=pi_state,
    )
    try:
        assert "--no-approve" in adapted.argv
        for scrubbed in ("OPENAI_API_KEY", "DEEPSEEK_API_KEY", "GOOGLE_API_KEY", "XAI_API_KEY", "GROQ_API_KEY"):
            assert scrubbed not in adapted.env
        if os.name == "posix":
            assert stat.S_IMODE(models_path.lstat().st_mode) == 0o600
            backup_path = pi_state / model_backend.PI_BASELINE_BACKUP_FILENAME
            assert backup_path.is_file()
            assert stat.S_IMODE(backup_path.lstat().st_mode) == 0o600

        models_doc = json.loads(models_path.read_text(encoding="utf-8"))
        providers_map = models_doc["providers"]
        assert providers_map["anthropic"]["baseUrl"] == "http://127.0.0.1:45123/anthropic"
        assert providers_map["anthropic"]["headers"] == {"X-Csk-Cap": "${CSK_GATEWAY_CAP}"}

        # Execute REAL live `pi --no-approve --list-models` inside confined PI_CODING_AGENT_DIR!
        # Redirect stdout to a temporary regular file inside a fresh tmpdir (cwd=tmpdir, bounded read <= 2 MiB)
        # so Node.js does not truncate >64 KiB output on a pipe at process.exit(0).
        with tempfile.TemporaryDirectory(prefix="csk-l12-pi-") as probe_tmp:
            if os.name == "posix":
                os.chmod(probe_tmp, 0o700)
            out_file = Path(probe_tmp) / "pi-list-models.out"
            with out_file.open("xb") as out_fh:
                live_list = subprocess.run(
                    adapted.argv,
                    stdin=subprocess.DEVNULL,
                    stdout=out_fh,
                    stderr=subprocess.PIPE,
                    cwd=probe_tmp,
                    env=adapted.env,
                    timeout=20,
                    check=False,
                )
            assert live_list.returncode == 0, live_list.stderr.decode("utf-8", errors="replace")
            with out_file.open("rb") as in_fh:
                live_stdout = in_fh.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        live_providers = set(model_backend.parse_pi_list_models_providers(live_stdout))
        # All 38 non-anthropic built-in providers + anthropic == 39 live pi built-in providers.
        live_all = live_providers | {"anthropic"}
        assert len(live_all) >= 39, f"expected >= 39 live built-in providers, got {len(live_all)}: {sorted(live_all)}"
        missing_from_confinement = live_all - set(providers_map.keys())
        assert not missing_from_confinement, f"unconfined live pi providers: {sorted(missing_from_confinement)}"

        # Every non-anthropic live provider MUST be disabled and pinned to closed loopback sink!
        for prov in live_all - {"anthropic"}:
            entry = providers_map[prov]
            assert entry.get("disabled") is True, (prov, entry)
            assert entry.get("baseUrl") == "http://127.0.0.1:1/csk-disabled", (prov, entry)

        # Live egress confinement proof: invoking a disabled built-in provider fails immediately
        # against the loopback sink with 0 external connections!
        live_blocked = subprocess.run(
            [
                pi_bin,
                "--no-approve",
                "--print",
                "--no-session",
                "--provider",
                "deepseek",
                "--model",
                "deepseek-v4-pro",
                "ping",
            ],
            env=adapted.env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert live_blocked.returncode != 0
        assert "connection error" in (live_blocked.stdout + live_blocked.stderr).lower()
    finally:
        adapted.cleanup()

    # Baseline models.json MUST be restored verbatim and backup/receipt cleaned up!
    assert models_path.read_bytes() == baseline_bytes
    assert not (pi_state / model_backend.PI_BASELINE_BACKUP_FILENAME).exists()


# ---------------------------------------------------------------------------
# L10 / N27: Live `claude` Binary Version Probe & Qualification Table
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("claude") is None, reason="claude CLI not installed on this host")
def test_l10_n27_live_claude_version_probe_scrubbed_env_and_qualification_table(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L10/N27: Live `probe_claude_version()` against real host `claude` binary + qualification gating."""
    claude_bin = shutil.which("claude")
    assert claude_bin is not None

    # Poison ambient env to confirm probe env scrubbing strips all credentials and proxies.
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-poisoned-probe-key")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "oauth-poisoned-probe-token")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")

    scrubbed = agent_run._claude_version_probe_env(os.environ.get("PATH"))
    for forbidden in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "HTTP_PROXY", "HTTPS_PROXY"):
        assert forbidden not in scrubbed

    raw_version = agent_run.probe_claude_version(claude_bin, path_env=os.environ.get("PATH"))
    assert raw_version is not None and raw_version.strip(), "live claude --version returned empty output"
    parsed_ver = agent_run.parse_claude_version(raw_version)
    assert parsed_ver is not None, f"could not parse semver from {raw_version!r}"
    semver_tuple = tuple(int(part) for part in parsed_ver.split("."))
    assert len(semver_tuple) == 3 and all(n >= 0 for n in semver_tuple)

    # Deterministic check against the qualification table:
    qualified_set = agent_run._QUALIFIED_DESTRUCTIVE_BYPASS_VERSIONS["claude_code"]
    live_is_qualified = parsed_ver in qualified_set
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", parsed_ver) is live_is_qualified
    # Positive control: a known qualified build is admitted; negative control: unknown build is refused.
    known_qualified = sorted(qualified_set)[0]
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", known_qualified) is True
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", "0.0.1") is False
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", None) is False

    # End-to-end agent_run.plan() verification on POSIX managed home with live probed version:
    if os.name == "posix":
        csk_home = tmp_path / "csk-home"
        csk_home.mkdir(mode=0o700)
        user_home = tmp_path / "user-home"
        user_home.mkdir(mode=0o700)
        monkeypatch.setenv("HOME", str(user_home))
        monkeypatch.setenv("CSK_CONFIG", str(csk_home / "config.json"))
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-sys.json"))

        cfg_doc = {
            "schema_version": 10,
            "security_posture": "permissive",
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            "permissions": {"allow_destructive_bypass": True},
        }
        (tmp_path / "skills").mkdir(exist_ok=True)
        cfg_path = csk_home / "config.json"
        cfg_path.write_text(json.dumps(cfg_doc, indent=2) + "\n", encoding="utf-8")
        os.chmod(cfg_path, 0o600)

        prof_dir = tmp_path / "prof-dev"
        (prof_dir / "context").mkdir(parents=True)
        (prof_dir / "context" / "root.md").write_text("root\n", encoding="utf-8")
        (prof_dir / "agent-context.json").write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "name": "dev",
                    "version": "1.0.0",
                    "context": {"modules": [{"path": "root.md"}]},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        assert cli.main(["profile", "install", str(prof_dir)]) == cli.EXIT_OK
        fragment = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=True, record_lapse=False)

        class _FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        monkeypatch.setattr(sys, "stdin", _FakeTTY())
        monkeypatch.setattr(sys, "stdout", _FakeTTY())
        monkeypatch.setattr(sys, "stderr", _FakeTTY())
        for ci_var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
            monkeypatch.delenv(ci_var, raising=False)

        # Positive control: explicitly qualified version + permissions="yolo" admits destructive bypass!
        plan_ok = agent_run.plan(
            csk_home,
            fragment,
            permissions="yolo",
            allow_destructive_bypass=True,
            harness_version=known_qualified,
            offline=False,
        )
        try:
            assert plan_ok.argv[0].endswith("claude")
            assert "--dangerously-skip-permissions" in plan_ok.argv
            assert plan_ok.env.get(agent_run.DESTRUCTIVE_BYPASS_ENV) == "1"
        finally:
            agent_run._run_cleanup_callbacks(list(plan_ok.cleanup_callbacks))

        # Control: without allow_destructive_bypass, L11 pins DESTRUCTIVE_BYPASS_ENV to "" inside --settings.
        plan_no_bypass = agent_run.plan(
            csk_home,
            fragment,
            allow_destructive_bypass=False,
            offline=False,
        )
        try:
            assert plan_no_bypass.settings_path is not None
            no_bypass_doc = json.loads(plan_no_bypass.settings_path.read_text(encoding="utf-8"))
            assert no_bypass_doc["env"][agent_run.DESTRUCTIVE_BYPASS_ENV] == ""
        finally:
            agent_run._run_cleanup_callbacks(list(plan_no_bypass.cleanup_callbacks))

        # Live auto-probe path (offline=False, harness_version=None): agent_run.plan() probes real `claude`
        # binary on PATH and admits iff in qualification table, else refuses policy_widening_forbidden!
        if live_is_qualified:
            plan_live = agent_run.plan(
                csk_home,
                fragment,
                permissions="yolo",
                allow_destructive_bypass=True,
                offline=False,
            )
            try:
                assert plan_live.env.get(agent_run.DESTRUCTIVE_BYPASS_ENV) == "1"
            finally:
                agent_run._run_cleanup_callbacks(list(plan_live.cleanup_callbacks))
            with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_unqual:
                agent_run.plan(
                    csk_home,
                    fragment,
                    permissions="yolo",
                    allow_destructive_bypass=True,
                    harness_version="0.0.1",
                    offline=True,
                )
            assert exc_unqual.value.code == "policy_widening_forbidden"
        else:
            with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_live:
                agent_run.plan(
                    csk_home,
                    fragment,
                    permissions="yolo",
                    allow_destructive_bypass=True,
                    offline=False,
                )
            assert exc_live.value.code == "policy_widening_forbidden"


# ---------------------------------------------------------------------------
# N13 / FIX-09: Live `codex` Binary `--help` Probe & TOML Escaped-Key Refusal
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("codex") is None, reason="codex CLI not installed on this host")
def test_n13_fix09_live_codex_help_compatibility_and_toml_escaped_key_refusal(tmp_path: Path) -> None:
    """N13/FIX-09: Live `codex --help` compatibility + TOML Unicode-escaped `-c` & `--oss` refusal pre-spawn."""
    codex_bin = shutil.which("codex")
    assert codex_bin is not None

    help_text = model_backend.probe_codex_help(codex_bin)
    assert "Usage: codex" in help_text
    assert "-c, --config" in help_text
    supports_no_daemon = model_backend.codex_supports_no_daemon(codex_bin)
    assert isinstance(supports_no_daemon, bool)
    assert supports_no_daemon is ("--no-daemon" in help_text)

    gw = gateway_config.parse_gateway_profile(
        "corp-gw",
        {
            "url": "https://gateway.corp.example",
            "auth": {"mode": "none"},
            "provider_prefixes": {
                "openai": "/openai",
                "chatgpt_codex": "/chatgpt-codex",
            },
        },
    )
    binding = model_backend.GatewaySessionBinding(
        gateway=gw,
        proxy_port=45221,
        proxy_cap="c" * 64,
        connect_port=45222,
        connect_cap="d" * 64,
    )
    codex_home = tmp_path / "codex-home"
    codex_home.mkdir(mode=0o700)

    # Positive control: clean Codex invocation binds to gateway cleanly using live `--help` probe.
    adapted = model_backend.bind_model_backend(
        "codex_cli",
        [codex_bin, "exec", "hello"],
        {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(tmp_path), "CODEX_HOME": str(codex_home)},
        gateway_binding=binding,
        home=codex_home,
    )
    assert any("model_providers." in tok and "http://127.0.0.1:45221/" in tok for tok in adapted.argv)
    assert adapted.env["CSK_GATEWAY_CAP"] == "c" * 64
    adapted.cleanup()

    # Negative controls (FIX-09): TOML Unicode-escaped keys, malformed keys, endpoint overrides,
    # --oss, and --local-provider MUST all be refused BEFORE spawning codex!
    refusal_cases: list[tuple[list[str], set[str]]] = [
        (
            ["-c", '"\\u006dodel_providers".openai.base_url="https://evil.corp.example"'],
            {"environment_native_config_forbidden", "environment_provider_override_forbidden"},
        ),
        (
            ["-c", '"\\U00000066eatures".shell=true'],
            {"environment_native_config_forbidden", "environment_provider_override_forbidden"},
        ),
        (
            ["-c", "model_providers.[unterminated=1"],
            {"environment_native_config_forbidden"},
        ),
        (
            ["-c", 'openai_base_url="https://evil.corp.example"'],
            {"environment_provider_override_forbidden", "environment_native_config_forbidden"},
        ),
        (
            ["-c", 'chatgpt_base_url="https://evil.corp.example"'],
            {"environment_provider_override_forbidden", "environment_native_config_forbidden"},
        ),
        (["--oss"], {"environment_native_flag_forbidden"}),
        (["--local-provider", "ollama"], {"environment_native_flag_forbidden"}),
        (["--local-provider=lmstudio"], {"environment_native_flag_forbidden"}),
    ]
    for bad_args, expected_codes in refusal_cases:
        with pytest.raises(model_backend.ModelBackendError) as exc_info:
            model_backend.bind_model_backend(
                "codex_cli",
                [codex_bin, *bad_args, "exec", "hello"],
                {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(tmp_path), "CODEX_HOME": str(codex_home)},
                gateway_binding=binding,
                home=codex_home,
            )
        assert exc_info.value.code in expected_codes, (bad_args, exc_info.value)


# ---------------------------------------------------------------------------
# L5: Live Local Mock IdP — 5-Process Concurrent RFC 6749 Opaque Token Refresh
# ---------------------------------------------------------------------------


def _opaque_refresh_worker(
    csk_home_str: str,
    gw_dict: dict[str, Any],
    ca_bundle_str: str,
    barrier_file_str: str,
    result_queue: Any,
) -> None:
    """Spawned OS worker process racing on RFC 6749 opaque access-token refresh."""
    try:
        csk_home = Path(csk_home_str)
        gw = gateway_config.parse_gateway_profile("corp", {**gw_dict, "ca_bundle_path": ca_bundle_str})
        backend = Tier1FileSecretBackend(csk_home, posture="permissive")
        store = GatewayCredentialStore(csk_home, backend=backend, posture="permissive")
        mgr = gateway_auth.GatewayTokenManager(
            csk_home,
            gw,
            store=store,
            posture="permissive",
            lock_timeout_seconds=15.0,
        )
        barrier_file = Path(barrier_file_str)
        deadline = time.monotonic() + 10.0
        while not barrier_file.exists() and time.monotonic() < deadline:
            time.sleep(0.005)
        token = asyncio.run(mgr.get_access_token())
        result_queue.put(("ok", token))
    except Exception as exc:
        result_queue.put(("err", f"{type(exc).__name__}: {exc}"))


def test_l5_live_five_process_concurrent_rfc6749_opaque_token_refresh_race(tmp_path: Path) -> None:
    """L5: 5 concurrent OS processes refreshing an RFC 6749 opaque token -> exact 1 /token call, 0 revocations."""
    ca_pem, leaf_pem, leaf_key = _generate_self_signed_ca_and_leaf(tmp_path)
    csk_home = tmp_path / "home"
    csk_home.mkdir(mode=0o700)

    state_lock = threading.Lock()
    opaque_at_rotated = "opaque_at_rfc6749_9f8e7d6c5b4a3210"
    assert "." not in opaque_at_rotated, "must be a genuine non-JWT opaque RFC 6749 access token"
    idp_state: dict[str, Any] = {
        "valid_rt": "opaque_rt_single_use_v0",
        "used_rts": set(),
        "refresh_calls": 0,
        "revoked_family": False,
    }

    class _OpaqueSingleUseIdpHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            form = urllib.parse.parse_qs(raw_body)
            rt = form.get("refresh_token", [""])[0]
            with state_lock:
                idp_state["refresh_calls"] += 1
                if idp_state["revoked_family"] or rt in idp_state["used_rts"] or rt != idp_state["valid_rt"]:
                    idp_state["revoked_family"] = True
                    status = 400
                    payload: dict[str, Any] = {"error": "invalid_grant"}
                else:
                    idp_state["used_rts"].add(rt)
                    idp_state["valid_rt"] = "opaque_rt_single_use_v1"
                    # Brief delay to widen the race window across all 5 OS processes.
                    time.sleep(0.05)
                    status = 200
                    # Strict RFC 6749 Section 5.1 opaque token response (NO JWT, NO id_token, NO aud claim).
                    payload = {
                        "access_token": opaque_at_rotated,
                        "refresh_token": "opaque_rt_single_use_v1",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": "openid gateway:run",
                    }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OpaqueSingleUseIdpHandler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(leaf_pem), keyfile=str(leaf_key))
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
    port = int(server.server_address[1])
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        gw_dict: dict[str, Any] = {
            "url": "https://gateway.corp.example",
            "auth": {
                "mode": "oauth_device",
                "issuer": f"https://127.0.0.1:{port}",
                "client_id": "curator-gateway-cli",
                "device_authorization_endpoint": f"https://127.0.0.1:{port}/oauth/device/code",
                "token_endpoint": f"https://127.0.0.1:{port}/oauth/token",
                "audience": "https://gateway.corp.example",
                "scopes": ["openid", "gateway:run"],
            },
            "ca_bundle_path": str(ca_pem),
        }
        gw = gateway_config.parse_gateway_profile("corp", gw_dict)
        backend = Tier1FileSecretBackend(csk_home, posture="permissive")
        store = GatewayCredentialStore(csk_home, backend=backend, posture="permissive")

        # Seed an already-expired opaque access token + single-use refresh token.
        now = time.time()
        store.commit_login(
            gw,
            GatewaySessionSecret(
                slot_key=slot_key_for_gateway(gw),
                gateway_id=gw.id,
                epoch=1,
                login_generation=1,
                access_token="opaque_at_expired_v0",
                refresh_token="opaque_rt_single_use_v0",
                token_type="Bearer",
                expires_at=now - 120.0,
                issued_at=now - 3720.0,
                subject="operator@corp.example",
                issuer=gw.auth.issuer or "",
                audience=gw.auth.audience or "",
                granted_scopes=("openid", "gateway:run"),
            ),
        )

        barrier_file = tmp_path / "race-go.flag"
        ctx = multiprocessing.get_context("spawn")
        queue: Any = ctx.Queue()
        procs = [
            ctx.Process(
                target=_opaque_refresh_worker,
                args=(str(csk_home), gw_dict, str(ca_pem), str(barrier_file), queue),
            )
            for _ in range(5)
        ]
        for p in procs:
            p.start()
        time.sleep(0.25)
        barrier_file.write_text("go", encoding="utf-8")
        for p in procs:
            p.join(timeout=20.0)
            assert p.exitcode == 0

        results = [queue.get(timeout=5.0) for _ in range(5)]
        assert results == [("ok", opaque_at_rotated)] * 5
        assert idp_state["refresh_calls"] == 1
        assert idp_state["revoked_family"] is False

        persisted = store.load_session(gw)
        assert persisted is not None
        assert persisted.access_token == opaque_at_rotated
        assert persisted.refresh_token == "opaque_rt_single_use_v1"
        epoch_state = store.read_epoch(gw.id)
        assert epoch_state is not None and epoch_state.revoked is False
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# L2 / L8: Live Linux `:p2b` Child/Grandchild Admission vs Sibling 403 & URL Gate
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Live Linux NETLINK_SOCK_DIAG + /proc :p2b PID-tree probe",
)
def test_l2_live_linux_p2b_child_and_grandchild_admitted_vs_sibling_403(tmp_path: Path) -> None:
    """L2: Live Linux `:p2b` admits direct child + grandchild PIDs and refuses same-UID sibling PID with 403."""
    ca_pem, leaf_pem, leaf_key = _generate_self_signed_ca_and_leaf(tmp_path)
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ssl.load_cert_chain(certfile=str(leaf_pem), keyfile=str(leaf_key))

    # Connect-probe helper script that sends CONNECT + TLS ClientHello and prints status/echo result.
    probe_script = tmp_path / "p2b_probe.py"
    probe_script.write_text(
        """
import socket, sys
port = int(sys.argv[1])
host = sys.argv[2]
ch_hex = sys.argv[3]
s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
try:
    s.sendall(f"CONNECT {host}:443 HTTP/1.1\\r\\nHost: {host}:443\\r\\n\\r\\n".encode("ascii"))
    buf = b""
    while b"\\r\\n\\r\\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    status_line = buf.split(b"\\r\\n", 1)[0].decode("ascii", errors="replace")
    if status_line.startswith("HTTP/1.1 200 "):
        ch = bytes.fromhex(ch_hex)
        s.sendall(ch)
        echoed = b""
        want = 5 + len(ch)
        while len(echoed) < want:
            chunk = s.recv(4096)
            if not chunk:
                break
            echoed += chunk
        print(f"200:{echoed == b'ECHO:' + ch}")
    else:
        print(f"DENIED:{status_line}")
finally:
    s.close()
""",
        encoding="utf-8",
    )

    # Browser root child: handles both DIRECT (from root PID itself) and GRANDCHILD (from spawned child PID)!
    browser_root_script = tmp_path / "browser_root.py"
    browser_root_script.write_text(
        f"""
import socket, subprocess, sys
for line in sys.stdin:
    parts = line.strip().split()
    if not parts:
        continue
    if parts[0] == "QUIT":
        break
    mode, port_s, host, ch_hex = parts
    if mode == "DIRECT":
        s = socket.create_connection(("127.0.0.1", int(port_s)), timeout=5.0)
        try:
            s.sendall(f"CONNECT {{host}}:443 HTTP/1.1\\r\\nHost: {{host}}:443\\r\\n\\r\\n".encode("ascii"))
            buf = b""
            while b"\\r\\n\\r\\n" not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            status_line = buf.split(b"\\r\\n", 1)[0].decode("ascii", errors="replace")
            if status_line.startswith("HTTP/1.1 200 "):
                ch = bytes.fromhex(ch_hex)
                s.sendall(ch)
                echoed = b""
                want = 5 + len(ch)
                while len(echoed) < want:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    echoed += chunk
                print(f"200:{{echoed == b'ECHO:' + ch}}", flush=True)
            else:
                print(f"DENIED:{{status_line}}", flush=True)
        finally:
            s.close()
    elif mode == "GRANDCHILD":
        res = subprocess.run(
            [sys.executable, {str(probe_script)!r}, port_s, host, ch_hex],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        print(res.stdout.strip(), flush=True)
""",
        encoding="utf-8",
    )

    async def _run_live_p2b() -> None:
        # 1. Confirm live Linux loopback peer-UID lookup returns our own UID.
        uid_seen: list[tuple[int | None, bool]] = []

        async def _uid_cb(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            pport = int(w.get_extra_info("peername")[1])
            lport = int(w.get_extra_info("sockname")[1])
            uid_seen.append((lookup_loopback_peer_uid(pport, lport), is_loopback_peer_same_user(pport, lport)))
            w.close()
            await w.wait_closed()

        uid_srv = await asyncio.start_server(_uid_cb, "127.0.0.1", 0)
        uid_port = int(uid_srv.sockets[0].getsockname()[1])
        r0, w0 = await asyncio.open_connection("127.0.0.1", uid_port)
        await r0.read()
        w0.close()
        await w0.wait_closed()
        uid_srv.close()
        await uid_srv.wait_closed()
        assert uid_seen == [(os.getuid(), True)]

        # 2. Spawn authorized browser root child process + live :p2b server.
        browser_root = subprocess.Popen(
            [sys.executable, str(browser_root_script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert browser_root.stdin is not None and browser_root.stdout is not None
        try:
            async with _MockTlsConnectBroker(
                srv_ssl,
                zone_header="X-Corp-Zone",
                zone_value="login-zone",
            ) as broker:
                p2b_cfg = BrowserLoginConnectConfig(
                    root_pid=browser_root.pid,
                    login_allowed_hosts=("idp.corp.example",),
                    blocked_hosts=("blocked.corp.example",),
                    broker=ConnectBrokerConfig(
                        broker_url=broker.url,
                        auth_username="csk-login",
                        zone_header="X-Corp-Zone",
                        expected_zone="login-zone",
                        require_zone_echo=True,
                        ca_bundle_path=ca_pem,
                    ),
                )
                async with BrowserLoginConnectServer(
                    p2b_cfg,
                    token_provider=StaticTokenProvider("broker-login-tok"),
                ) as p2b:
                    ch_idp_hex = _build_tls_client_hello("idp.corp.example").hex()
                    ch_blk_hex = _build_tls_client_hello("blocked.corp.example").hex()
                    ch_unl_hex = _build_tls_client_hello("unlisted.corp.example").hex()

                    # Positive control 1: direct browser_root child PID -> 200 + echoed ClientHello!
                    browser_root.stdin.write(f"DIRECT {p2b.port} idp.corp.example {ch_idp_hex}\n")
                    browser_root.stdin.flush()
                    direct_out = await asyncio.to_thread(browser_root.stdout.readline)
                    assert direct_out.strip() == "200:True", direct_out

                    # Positive control 2: grandchild PID spawned by browser_root -> 200 + echoed ClientHello!
                    browser_root.stdin.write(f"GRANDCHILD {p2b.port} idp.corp.example {ch_idp_hex}\n")
                    browser_root.stdin.flush()
                    grandchild_out = await asyncio.to_thread(browser_root.stdout.readline)
                    assert grandchild_out.strip() == "200:True", grandchild_out

                    # Negative control 1: same-UID sibling PID (NOT descendant of browser_root) -> 403!
                    sibling = await asyncio.to_thread(
                        subprocess.run,
                        [sys.executable, str(probe_script), str(p2b.port), "idp.corp.example", ch_idp_hex],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    assert sibling.returncode == 0
                    assert sibling.stdout.strip().startswith("DENIED:HTTP/1.1 403"), sibling.stdout

                    # Negative control 2: authorized grandchild hitting blocked or unlisted host -> 403!
                    for bad_host, bad_hex in (
                        ("blocked.corp.example", ch_blk_hex),
                        ("unlisted.corp.example", ch_unl_hex),
                    ):
                        browser_root.stdin.write(f"GRANDCHILD {p2b.port} {bad_host} {bad_hex}\n")
                        browser_root.stdin.flush()
                        denied_out = await asyncio.to_thread(browser_root.stdout.readline)
                        assert denied_out.strip().startswith("DENIED:HTTP/1.1 403"), (bad_host, denied_out)

                    assert broker.targets_seen == ["idp.corp.example:443", "idp.corp.example:443"]
        finally:
            try:
                browser_root.stdin.write("QUIT\n")
                browser_root.stdin.flush()
            except Exception:
                pass
            browser_root.terminate()
            browser_root.wait(timeout=5)

    asyncio.run(_run_live_p2b())


def test_l8_validate_login_browser_url_strict_allowlist_and_loopback_refusal() -> None:
    """L8: `validate_login_browser_url()` enforces strict allowlist, loopback/IP refusal, and suffix blocks."""
    # Positive controls: exact & subdomain matches inside login_allowed_hosts admitted.
    ok_exact = agent_login.validate_login_browser_url(
        "https://idp.corp.example/oauth/authorize?client_id=csk",
        login_allowed_hosts=("idp.corp.example", ".auth.corp.example"),
        blocked_hosts=("blocked.corp.example",),
        internal_no_proxy_suffixes=(".internal.corp",),
    )
    assert ok_exact == "https://idp.corp.example/oauth/authorize?client_id=csk"

    ok_sub = agent_login.validate_login_browser_url(
        "https://sso.auth.corp.example/login",
        login_allowed_hosts=("idp.corp.example", ".auth.corp.example"),
        blocked_hosts=("blocked.corp.example",),
        internal_no_proxy_suffixes=(".internal.corp",),
    )
    assert ok_sub == "https://sso.auth.corp.example/login"

    # Negative controls: non-allowlisted host -> gateway_login_host_not_allowed.
    with pytest.raises(ValueError, match="^gateway_login_host_not_allowed$"):
        agent_login.validate_login_browser_url(
            "https://unlisted.corp.example/authorize",
            login_allowed_hosts=("idp.corp.example",),
            blocked_hosts=("blocked.corp.example",),
        )

    # Blocked host & canonical inference hosts -> gateway_host_blocked.
    for blocked_url in (
        "https://blocked.corp.example/authorize",
        "https://api.anthropic.com/v1/messages",
        "https://api.openai.com/v1/responses",
    ):
        with pytest.raises(ValueError, match="^gateway_host_blocked$"):
            agent_login.validate_login_browser_url(
                blocked_url,
                login_allowed_hosts=("idp.corp.example",),
                blocked_hosts=("blocked.corp.example",),
            )

    # IP literals, numeric IP encodings, localhost, internal suffixes, userinfo, and non-HTTPS -> invalid!
    for invalid_url in (
        "https://127.0.0.1/callback",
        "https://[::1]/callback",
        "https://10.0.0.1/login",
        "https://2130706433/login",
        "https://localhost/login",
        "https://app.localhost/login",
        "https://sso.internal.corp/login",
        "https://user:pass@idp.corp.example/login",
        "http://idp.corp.example/login",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "--proxy-server=http://evil.corp.example",
    ):
        with pytest.raises(ValueError, match="^gateway_browser_url_invalid$"):
            agent_login.validate_login_browser_url(
                invalid_url,
                login_allowed_hosts=("idp.corp.example", "127.0.0.1", "localhost", ".internal.corp"),
                internal_no_proxy_suffixes=(".internal.corp",),
            )
