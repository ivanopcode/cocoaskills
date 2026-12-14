"""Regression tests and live Linux PoCs for policy, trust-bind, entrypoint, URL, NO_PROXY, and SSL hardening."""
from __future__ import annotations

import datetime
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
from types import SimpleNamespace
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from csk import (
    agent_config,
    agent_login,
    agent_profiles,
    catalog,
    cli,
    config,
    exit_codes,
    gateway_cli,
    gateway_config,
)
from csk.locking import ManagerHomeLock

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeStream:
    def __init__(self, tty: bool) -> None:
        self._tty = tty
        self.written: list[str] = []

    def isatty(self) -> bool:
        return self._tty

    def write(self, data: str) -> int:
        self.written.append(data)
        return len(data)

    def flush(self) -> None:
        return None


@pytest.fixture()
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(csk_home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    user_home = tmp_path / "user-home"
    user_home.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setenv("HOME", str(user_home))
    return csk_home


def _write_system(doc: dict[str, Any]) -> Path:
    path = Path(os.environ["CSK_SYSTEM_CONFIG"])
    path.write_text(json.dumps({"schema_version": 3, **doc}), encoding="utf-8")
    if os.name == "posix":
        path.chmod(0o600)
    return path


def _write_user(home: Path, **sections: Any) -> Path:
    path = home / "config.json"
    doc: dict[str, Any] = {
        "schema_version": 10,
        "skills_root": str(home / "skills"),
        "projects": {},
    }
    doc.update(sections)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _load(home: Path) -> config.GlobalConfig:
    return config.load_config(home / "config.json", quiet=True)


def _make_git_profile(tmp_path: Path, name: str = "writer", extra_manifest: dict[str, Any] | None = None) -> Path:
    repo = tmp_path / f"repo-{name}"
    repo.mkdir()
    role = repo / "profile"
    role.mkdir()
    manifest: dict[str, Any] = {"name": name, "schema_version": 1, "version": "1.0.0"}
    if extra_manifest:
        manifest.update(extra_manifest)
    (role / "agent-context.json").write_text(json.dumps(manifest), encoding="utf-8")
    for git_args in (
        ["init", "--quiet"],
        ["add", "profile/agent-context.json"],
        [
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "Fixture",
        ],
    ):
        subprocess.run(["git", *git_args], cwd=repo, check=True, capture_output=True)
    return role


def _generate_ca_and_leaf(
    tmp_path: Path,
    prefix: str,
    common_name: str = "localhost",
) -> tuple[Path, Path, Path]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{prefix}-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(common_name), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = tmp_path / f"{prefix}-ca.pem"
    leaf_pem = tmp_path / f"{prefix}-leaf.pem"
    leaf_key_pem = tmp_path / f"{prefix}-leaf.key"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_pem.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    leaf_key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    if os.name == "posix":
        ca_pem.chmod(0o600)
        leaf_pem.chmod(0o600)
        leaf_key_pem.chmod(0o600)
    return ca_pem, leaf_pem, leaf_key_pem


# ---------------------------------------------------------------------------
# 1. Workspace-trust preflight & under-lock graph re-resolution
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX workspace-trust binding handles")
def test_workspace_trust_preflight_and_under_lock_toctou_refusal(
    home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    role = _make_git_profile(tmp_path)

    # 1a. Symlink alias fails workspace_trust_symlink BEFORE graph() ever runs.
    alias = tmp_path / "symlink-alias"
    alias.symlink_to(role, target_is_directory=True)
    assert cli.main(["profile", "install", str(alias), "--as", "writer", "--env", "pi"]) != 0
    assert "workspace_trust_symlink" in capsys.readouterr().err

    # 1b. Non-repository empty dir fails workspace_trust_repository_required BEFORE graph().
    outside = tmp_path / "outside-dir"
    outside.mkdir()
    assert cli.main(["profile", "install", str(outside), "--as", "writer", "--env", "pi"]) != 0
    assert "workspace_trust_repository_required" in capsys.readouterr().err

    # 1c. Non-binding install ALSO re-runs graph() under lock and rejects manifest/name swap.
    real_graph = agent_profiles.graph
    calls = {"n": 0}

    def swap_on_second_graph(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            manifest_path = role / "agent-context.json"
            doc = json.loads(manifest_path.read_bytes())
            doc["version"] = "2.0.0"
            doc["gateway_slot"] = "rogue-slot"
            manifest_path.write_text(json.dumps(doc), encoding="utf-8")
        return real_graph(*args, **kwargs)

    monkeypatch.setattr(agent_profiles, "graph", swap_on_second_graph)
    rc = cli.main(["profile", "install", str(role)])
    err = capsys.readouterr().err
    assert rc != 0
    assert calls["n"] == 2
    assert "workspace_trust_binding_conflict" in err
    assert not (home / "environments" / "profiles" / "writer.json").exists()

    # 1d. Positive control: untouched manifest installs cleanly with binding and commits grant.
    monkeypatch.setattr(agent_profiles, "graph", real_graph)
    (role / "agent-context.json").write_text(
        json.dumps({"name": "writer", "schema_version": 1, "version": "1.0.0"}),
        encoding="utf-8",
    )
    assert cli.main(["profile", "install", str(role), "--env", "pi"]) == 0
    assert (home / "environments" / "profiles" / "writer.json").exists()


# ---------------------------------------------------------------------------
# 2. Entrypoint TTY gating split & removal of heuristic
# ---------------------------------------------------------------------------


def test_tty_gating_split_and_no_stderr_heuristic(
    home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert not hasattr(exit_codes, "_is_unpatched_test_stderr")

    # Default 2-stream check allows non-TTY stderr when stdin & stdout are TTYs.
    monkeypatch.setattr(sys, "stdin", _FakeStream(True))
    monkeypatch.setattr(sys, "stdout", _FakeStream(True))
    monkeypatch.setattr(sys, "stderr", _FakeStream(False))
    assert exit_codes.is_non_interactive(env={}) is False

    # Strict 3-stream gating refuses non-TTY stderr.
    assert exit_codes.is_non_interactive(env={}, require_stderr_tty=True) is True
    monkeypatch.setattr(sys, "stderr", _FakeStream(True))
    assert exit_codes.is_non_interactive(env={}, require_stderr_tty=True) is False

    # --browser-proxy refuses piped/non-TTY stderr immediately.
    err_stream = _FakeStream(False)
    monkeypatch.setattr(sys, "stderr", err_stream)
    rc_bp = agent_login.login(home, "codex_cli", browser_proxy=True)
    assert rc_bp == exit_codes.EXIT_USAGE
    assert "environment_login_interactive_required" in "".join(err_stream.written)

    # Gateway-routed login (even without --browser-proxy flag) also requires stderr TTY.
    _write_user(
        home,
        network={
            "route": "gateway",
            "gateway": "corp",
            "gateways": {
                "corp": {
                    "url": "https://gateway.corp.example",
                    "auth": {"mode": "none"},
                    "connect_relay": {
                        "broker_url": "https://broker.corp.example",
                        "require_zone_echo": False,
                        "login_allowed_hosts": ["auth.openai.com"],
                    },
                }
            },
        },
    )
    err_stream_gw = _FakeStream(False)
    monkeypatch.setattr(sys, "stderr", err_stream_gw)
    rc_gw = agent_login.login(home, "codex_cli", browser_proxy=False)
    assert rc_gw == exit_codes.EXIT_USAGE
    assert "environment_login_interactive_required" in "".join(err_stream_gw.written)

    # Consent prompts require all 3 streams to be TTYs.
    with pytest.raises(catalog.CatalogError) as exc_info:
        catalog._prompt_operator_confirmation(
            "diff",
            "confirm? ",
            non_interactive=False,
            prompt_fn=None,
            out_stream=None,
            digest="sha256:" + "0" * 64,
            target_label="gateway 'corp'",
        )
    assert exc_info.value.code == "gateway_consent_required"


# ---------------------------------------------------------------------------
# 3. WHATWG backslash URL authority confusion, port/IDNA & fail-closed default
# ---------------------------------------------------------------------------


def test_login_url_backslash_idna_port_and_fail_closed_allowlist() -> None:
    allowed = ("auth.openai.com", ".auth.openai.com")

    # Positive controls: clean https host on implicit or explicit :443.
    assert (
        agent_login.validate_login_browser_url(
            "https://auth.openai.com/oauth/authorize?state=1",
            login_allowed_hosts=allowed,
        )
        == "https://auth.openai.com/oauth/authorize?state=1"
    )
    assert (
        agent_login.validate_login_browser_url(
            "https://auth.openai.com:443/oauth/authorize",
            login_allowed_hosts=allowed,
        )
        == "https://auth.openai.com:443/oauth/authorize"
    )

    # Negative controls: WHATWG backslash authority confusion, non-443 ports, empty labels, non-LDH, IDNA lookalikes.
    malicious_urls = [
        "https://evil.example\\.auth.openai.com/login",
        "https://auth.openai.com\\evil.example/login",
        "https://evil.example\\@auth.openai.com/login",
        "https://auth.openai.com:8443/login",
        "https://auth.openai.com:/login",
        "https://auth..openai.com/login",
        "https://auth.openai.com../login",
        "https://bad_label.auth.openai.com/login",
        "https://evil\uff0eauth.openai.com/login",
        "https://\u0430uth.openai.com/login",
    ]
    for bad in malicious_urls:
        with pytest.raises(ValueError, match="gateway_browser_url_invalid"):
            agent_login.validate_login_browser_url(bad, login_allowed_hosts=allowed)

    # host_matches_rule rejects backslash, non-LDH, double-dot, and non-ASCII hostnames.
    assert gateway_config.host_matches_rule("evil.example\\.auth.openai.com", ".auth.openai.com") is False
    assert gateway_config.host_matches_rule("auth..openai.com", ".openai.com") is False
    assert gateway_config.host_matches_rule("auth.openai.com..", "auth.openai.com") is False
    assert gateway_config.host_matches_rule("bad_host.auth.openai.com", ".auth.openai.com") is False
    assert gateway_config.host_matches_rule("evil\uff0eauth.openai.com", ".auth.openai.com") is False
    assert gateway_config.host_matches_rule("AUTH.OpenAI.Com.", ".auth.openai.com.") is True

    # _URL_SCAN_RE stops before backslash and SupplementalUrlWatcher never admits backslash-smuggled URLs.
    seen: list[str] = []
    watcher = agent_login.SupplementalUrlWatcher(
        login_allowed_hosts=(".auth.openai.com",),
        blocked_hosts=(),
        on_url=lambda u: (seen.append(u), True)[1],
    )
    watcher.feed("Visit https://evil.example\\.auth.openai.com/x and https://sub.auth.openai.com/ok\n")
    watcher.flush()
    assert seen == ["https://sub.auth.openai.com/ok"]

    # Fail-closed default: empty login_allowed_hosts MUST refuse with gateway_login_host_not_allowed.
    with pytest.raises(ValueError, match="gateway_login_host_not_allowed"):
        agent_login.validate_login_browser_url("https://idp.corp.example/login", login_allowed_hosts=())
    with pytest.raises(ValueError, match="gateway_host_blocked"):
        agent_login.validate_login_browser_url(
            "https://blocked.corp.example/login",
            blocked_hosts=("blocked.corp.example",),
            login_allowed_hosts=(),
        )


# ---------------------------------------------------------------------------
# 4. System Policy monotonicity, unlocked catalogs, hardened null, defaults.harness,
#    symlink-promotion, route="proxy", inline aliases, live update & gateway add
# ---------------------------------------------------------------------------


def test_unlocked_catalogs_system_wins_and_refuses_redefinition(home: Path) -> None:
    sys_cats = {"corp": {"url": "https://catalog.corp.example/catalog.git"}}
    _write_system({"catalogs": sys_cats})

    # Positive control: user adds a disjoint catalog; both coexist.
    _write_user(home, catalogs={"personal": {"url": "https://personal.example/catalog.git"}})
    cfg = _load(home)
    assert set(cfg.catalogs) == {"corp", "personal"}
    assert cfg.catalogs["corp"]["url"] == "https://catalog.corp.example/catalog.git"

    # Negative controls: redefining System catalog (exact or case variant) fails with policy_widening_forbidden.
    for hijack in (
        {"corp": {"url": "https://rogue.example/catalog.git"}},
        {"CORP": {"url": "https://rogue.example/catalog.git"}},
    ):
        _write_user(home, catalogs=hijack)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)


def test_hardened_null_allowlist_coerced_to_empty_locked_and_unlocked(home: Path) -> None:
    for locked in (["security_posture", "network.allowed_gateway_origins", "network.allowed_model_hosts"], []):
        _write_system(
            {
                "security_posture": "hardened",
                "locked": locked,
                "network": {"allowed_gateway_origins": None, "allowed_model_hosts": None},
            }
        )
        # Positive control: omitted or explicit empty list yields () under hardened.
        _write_user(home, security_posture="hardened")
        eff = _load(home)
        assert eff.network.allowed_gateway_origins == ()
        assert eff.network.allowed_model_hosts == ()

        _write_user(
            home,
            security_posture="hardened",
            network={"allowed_gateway_origins": [], "allowed_model_hosts": []},
        )
        eff_empty = _load(home)
        assert eff_empty.network.allowed_gateway_origins == ()
        assert eff_empty.network.allowed_model_hosts == ()

        # Negative controls: user attempting to widen hardened null allowlist fails closed.
        for bad_net in (
            {"allowed_gateway_origins": ["https://evil.example"]},
            {"allowed_model_hosts": ["evil.example"]},
        ):
            _write_user(home, security_posture="hardened", network=bad_net)
            with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
                _load(home)


def test_unlocked_network_system_policy_floors_are_monotone(home: Path, tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    sys_root = tmp_path / "models"
    sub_root = sys_root / "approved"
    sub_root.mkdir(parents=True)

    _write_system(
        {
            "network": {
                "route": "proxy",
                "allowed_gateway_origins": ["https://gw.corp.example", "https://alt.corp.example"],
                "allowed_model_hosts": ["*.corp.example", "huggingface.co"],
                "allowed_model_fetchers": ["https", "huggingface"],
                "local_file_allowed_roots": [str(sys_root)],
                "sensitive_egress": True,
                "allow_local_models": False,
                "allow_gateway_templates": False,
            }
        }
    )

    # Positive control: user narrowing every unlocked floor succeeds.
    _write_user(
        home,
        network={
            "route": "gateway",
            "allowed_gateway_origins": ["https://gw.corp.example"],
            "allowed_model_hosts": ["models.corp.example"],
            "allowed_model_fetchers": ["https"],
            "local_file_allowed_roots": [str(sub_root)],
            "sensitive_egress": True,
            "allow_local_models": False,
            "allow_gateway_templates": False,
        },
    )
    eff = _load(home)
    assert eff.network.route == "gateway"
    assert eff.network.allowed_gateway_origins == ("https://gw.corp.example",)
    assert eff.network.allowed_model_hosts == ("models.corp.example",)
    assert eff.network.allowed_model_fetchers == ("https",)
    assert eff.network.local_file_allowed_roots == (str(sub_root),)

    # Negative controls: widening ANY unlocked System floor is rejected with policy_widening_forbidden.
    widening_cases: list[dict[str, Any]] = [
        {"network": {"route": "direct"}},
        {"network": {"route": "auto"}},
        {"network": {"allowed_gateway_origins": ["https://rogue.example"]}},
        {"network": {"allowed_gateway_origins": None}},
        {"network": {"allowed_model_hosts": ["rogue.example"]}},
        {"network": {"allowed_model_hosts": None}},
        {"network": {"allowed_model_fetchers": ["https", "local_file"]}},
        {"network": {"local_file_allowed_roots": [str(tmp_path)]}},
        {"network": {"sensitive_egress": False}},
        {"network": {"allow_local_models": True}},
        {"network": {"allow_gateway_templates": True}},
        {"projects": {"app": {"path": str(proj), "gateway": "direct"}}},
        {"projects": {"app": {"path": str(proj), "backend": "local:qwen"}}},
    ]
    for patch in widening_cases:
        _write_user(home, **patch)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)


def test_locked_defaults_harness_enforced_in_merge_and_selector(home: Path, tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    _write_system({"locked": ["defaults.harness"], "defaults": {"harness": "claude_code"}})

    # Positive control: matching project default_harness loads cleanly.
    _write_user(home, projects={"app": {"path": str(proj), "default_harness": "claude_code"}})
    cfg = _load(home)
    assert cfg.projects["app"].default_harness == "claude_code"

    # Negative control 1: differing projects.<alias>.default_harness refused in merge_system().
    _write_user(home, projects={"app": {"path": str(proj), "default_harness": "codex_cli"}})
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        _load(home)

    # Negative control 2: resolve_harness_selector() enforces locked defaults.harness directly in memory too.
    in_mem_cfg = config.GlobalConfig(
        path=home / "config.json",
        skills_root=home / "skills",
        preferred_locale="en",
        default_agents=["claude_code"],
        adapter_mode="native",
        worktree_alias_pattern="{alias}-{branch}",
        defaults=config.DefaultsConfig(harness="claude_code"),
        projects={"app": config.ProjectConfig(alias="app", path=proj, default_harness="codex_cli")},
    )
    tty_kw: dict[str, Any] = {
        "env": {},
        "stdin": _FakeStream(True),
        "stdout": _FakeStream(True),
        "stderr": _FakeStream(True),
    }
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.resolve_harness_selector(
            None,
            cfg=in_mem_cfg,
            project_id="app",
            system_locks={"defaults.harness"},
            **tty_kw,
        )
    assert exc_info.value.code == "policy_widening_forbidden"

    # Positive control: matching project harness succeeds under lock.
    matching_cfg = config.GlobalConfig(
        path=home / "config.json",
        skills_root=home / "skills",
        preferred_locale="en",
        default_agents=["claude_code"],
        adapter_mode="native",
        worktree_alias_pattern="{alias}-{branch}",
        defaults=config.DefaultsConfig(harness="claude_code"),
        projects={"app": config.ProjectConfig(alias="app", path=proj, default_harness="claude_code")},
    )
    sel = gateway_config.resolve_harness_selector(
        None,
        cfg=matching_cfg,
        project_id="app",
        system_locks={"defaults.harness"},
        **tty_kw,
    )
    assert sel.harness_id == "claude_code"


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink promotion test")
def test_local_file_allowed_roots_rejects_symlinks_between_system_and_user_root(
    home: Path,
    tmp_path: Path,
) -> None:
    sys_root = tmp_path / "allowed"
    real_sub = sys_root / "team" / "models"
    real_sub.mkdir(parents=True)
    secret = tmp_path / "secret"
    secret.mkdir()

    escape_link = sys_root / "escape"
    escape_link.symlink_to(secret, target_is_directory=True)
    internal_link = sys_root / "internal-link"
    internal_link.symlink_to(real_sub, target_is_directory=True)

    _write_system(
        {
            "locked": ["network.local_file_allowed_roots"],
            "network": {"local_file_allowed_roots": [str(sys_root)]},
        }
    )

    # Positive control: genuine subdirectory without symlinks passes.
    _write_user(home, network={"local_file_allowed_roots": [str(real_sub)]})
    assert _load(home).network.local_file_allowed_roots == (str(real_sub),)

    # Negative controls: escaping symlink, internal symlink, child of symlink, and dotdot path all refused.
    for bad_root in (
        str(escape_link),
        str(escape_link / "sub"),
        str(internal_link),
        str(internal_link / "nested"),
        f"{sys_root}/team/../../secret",
    ):
        _write_user(home, network={"local_file_allowed_roots": [bad_root]})
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)


def test_route_proxy_lock_and_inline_gateway_aliases_and_update_and_add_under_lock(
    home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 4a. Inline gateways.<id>.aliases included in reserved_gateway_names collision checks.
    _write_system(
        {
            "network": {
                "gateways": {
                    "corp-gw": {
                        "url": "https://gateway.corp.example",
                        "aliases": ["Primary-GW"],
                    }
                }
            }
        }
    )
    for bad_net in (
        {"gateways": {"primary-gw": {"url": "https://rogue.example"}}},
        {"gateway_aliases": {"primary-gw": "lab-gw"}, "gateways": {"lab-gw": {"url": "https://lab.example"}}},
        {"gateways": {"lab-gw": {"url": "https://lab.example", "aliases": ["primary-gw"]}}},
        {"gateways": {"lab-gw": {"url": "https://lab.example", "aliases": ["CORP-GW"]}}},
    ):
        _write_user(home, network=bad_net)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)

    # 4b. gateway_cli._is_gateway_system_locked honors route="proxy".
    _write_system(
        {
            "locked": ["network.route"],
            "network": {
                "route": "proxy",
                "gateways": {"corp-gw": {"url": "https://gateway.corp.example"}},
            },
        }
    )
    _write_user(home, network={"gateway": "corp-gw"})
    cfg = _load(home)
    profs, aliases = gateway_config.load_gateways_from_config(cfg)
    assert (
        gateway_cli._is_gateway_system_locked(
            "corp-gw",
            cfg,
            {"route": "proxy", "gateways": {}},
            {"network.route"},
            profs,
            aliases,
        )
        is True
    )

    # 4c. _check_update_live_gateway_policy validates connect_relay.broker_url origin too.
    _write_system(
        {
            "locked": ["network.allowed_gateway_origins"],
            "network": {"allowed_gateway_origins": ["https://gateway.corp.example"]},
        }
    )
    _write_user(
        home,
        network={
            "gateways": {
                "corp-gw": {
                    "url": "https://gateway.corp.example",
                    "auth": {"mode": "none"},
                    "connect_relay": {
                        "broker_url": "https://rogue-broker.example",
                        "require_zone_echo": False,
                        "login_allowed_hosts": ["auth.openai.com"],
                    },
                }
            }
        },
    )
    cfg_broker = _load(home)
    with pytest.raises(catalog.CatalogError) as exc_info:
        agent_profiles._check_update_live_gateway_policy(
            home,
            cfg_broker,
            {"gateway": "corp-gw", "gateway_slot": "corp-gw", "gateway_mode": "required"},
            {"gateway_slot": "corp-gw", "gateway_mode": "required"},
            "dev",
        )
    assert exc_info.value.code == "policy_widening_forbidden"

    # 4d. gateway add re-checks allowed_gateway_origins under ManagerHomeLock (TOCTOU guard).
    _write_system({"network": {"allowed_gateway_origins": ["https://gateway.corp.example"]}})
    _write_user(home)
    orig_enter = ManagerHomeLock.__enter__

    def tighten_system_policy_on_lock(self: ManagerHomeLock) -> ManagerHomeLock:
        res = orig_enter(self)
        _write_system(
            {
                "locked": ["network.allowed_gateway_origins"],
                "network": {"allowed_gateway_origins": ["https://other-approved.corp.example"]},
            }
        )
        return res

    monkeypatch.setattr(ManagerHomeLock, "__enter__", tighten_system_policy_on_lock)
    rc_add = cli.main(
        ["gateway", "add", "corp", "--url", "https://gateway.corp.example", "--auth-mode", "none"]
    )
    assert rc_add == cli.EXIT_POLICY
    raw_user = json.loads((home / "config.json").read_text(encoding="utf-8"))
    assert "corp" not in raw_user.get("network", {}).get("gateways", {})


# ---------------------------------------------------------------------------
# 5. internal_no_proxy_suffixes bare-domain suffix equivalence, sys_gw_locked guard & wiring
# ---------------------------------------------------------------------------


def test_no_proxy_bare_domain_suffix_equivalence_sys_gw_locked_and_merged_route(home: Path) -> None:
    # 5a. Bare domain in connect_relay.internal_no_proxy_suffixes treated as suffix-equivalent against blocked_hosts.
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        gateway_config.parse_gateway_profile(
            "corp",
            {
                "url": "https://gateway.corp.example",
                "auth": {"mode": "none"},
                "connect_relay": {
                    "broker_url": "https://broker.corp.example",
                    "require_zone_echo": False,
                    "login_allowed_hosts": ["idp.corp.example"],
                    "internal_no_proxy_suffixes": ["openai.com"],
                },
            },
            posture="permissive",
        )
    assert exc_info.value.code == "gateway_config_invalid"

    # 5b. validate_login_browser_url treats bare internal_no_proxy_suffixes entry as suffix-equivalent.
    with pytest.raises(ValueError, match="gateway_browser_url_invalid"):
        agent_login.validate_login_browser_url(
            "https://sso.corp.example/login",
            login_allowed_hosts=("sso.corp.example",),
            internal_no_proxy_suffixes=("corp.example",),
        )

    # 5c. sys_gw_locked early return STILL validates top-level network.internal_no_proxy_suffixes!
    gw_dict = {
        "url": "https://gateway.corp.example",
        "auth": {"mode": "none"},
        "connect_relay": {
            "broker_url": "https://broker.corp.example",
            "require_zone_echo": False,
            "login_allowed_hosts": ["idp.corp.example"],
            "internal_no_proxy_suffixes": [".relay.internal.example"],
        },
    }
    bad_cfg = config.GlobalConfig(
        path=home / "config.json",
        skills_root=home / "skills",
        preferred_locale="en",
        default_agents=["claude_code"],
        adapter_mode="native",
        worktree_alias_pattern="{alias}-{branch}",
        projects={},
        network=config.NetworkConfig(
            route="gateway",
            gateway="corp",
            gateways={"corp": gw_dict},
            internal_no_proxy_suffixes=("openai.com",),
        ),
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_locked:
        gateway_config.resolve_network_route(bad_cfg, system_locks={"network.gateway"})
    assert exc_locked.value.code == "gateway_config_invalid"

    # 5d. Positive control: disjoint top-level + relay suffixes merge cleanly on BOTH locked & unlocked routes!
    good_cfg = config.GlobalConfig(
        path=home / "config.json",
        skills_root=home / "skills",
        preferred_locale="en",
        default_agents=["claude_code"],
        adapter_mode="native",
        worktree_alias_pattern="{alias}-{branch}",
        projects={},
        network=config.NetworkConfig(
            route="gateway",
            gateway="corp",
            gateways={"corp": gw_dict},
            internal_no_proxy_suffixes=(".top.internal.example",),
        ),
    )
    locked_route = gateway_config.resolve_network_route(good_cfg, system_locks={"network.gateway"})
    assert locked_route.internal_no_proxy_suffixes == (".top.internal.example", ".relay.internal.example")

    unlocked_route = gateway_config.resolve_network_route(good_cfg, system_locks=())
    assert unlocked_route.internal_no_proxy_suffixes == (".top.internal.example", ".relay.internal.example")

    # 5e. build_no_proxy_value & build_chromium_proxy_bypass_list carry merged top-level + relay suffixes.
    no_proxy = gateway_config.build_no_proxy_value(locked_route.internal_no_proxy_suffixes)
    assert ".top.internal.example" in no_proxy and ".relay.internal.example" in no_proxy
    bypass = agent_login.build_chromium_proxy_bypass_list(locked_route.internal_no_proxy_suffixes)
    assert ".top.internal.example" in bypass and ".relay.internal.example" in bypass


# ---------------------------------------------------------------------------
# 6. Live Linux PoC: build_gateway_ssl_context ignores poisoned ambient SSL_CERT_FILE
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Live Linux SSL_CERT_FILE isolation PoC")
def test_live_linux_build_gateway_ssl_context_ignores_poisoned_ssl_cert_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attacker_ca, attacker_leaf, attacker_key = _generate_ca_and_leaf(tmp_path, "attacker")
    corp_ca, corp_leaf, corp_key = _generate_ca_and_leaf(tmp_path, "corp")

    # Poison ambient OpenSSL env vars with attacker's CA!
    monkeypatch.setenv("SSL_CERT_FILE", str(attacker_ca))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))

    def _run_tls_handshake(server_cert: Path, server_key: Path, client_ctx: ssl.SSLContext) -> None:
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.load_cert_chain(str(server_cert), str(server_key))

        listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen_sock.bind(("127.0.0.1", 0))
        port = listen_sock.getsockname()[1]
        listen_sock.listen(1)

        def _serve_once() -> None:
            try:
                conn, _ = listen_sock.accept()
                with conn:
                    try:
                        with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                            tls_conn.recv(16)
                    except ssl.SSLError:
                        pass
            finally:
                listen_sock.close()

        thread = threading.Thread(target=_serve_once, daemon=True)
        thread.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
                with client_ctx.wrap_socket(raw, server_hostname="localhost") as tls_client:
                    tls_client.sendall(b"ping")
        finally:
            thread.join(timeout=5.0)

    # Negative control 1: build_gateway_ssl_context(None) MUST reject attacker cert despite SSL_CERT_FILE!
    ctx_default = gateway_config.build_gateway_ssl_context(None)
    with pytest.raises(ssl.SSLCertVerificationError):
        _run_tls_handshake(attacker_leaf, attacker_key, ctx_default)

    # Negative control 2: build_gateway_ssl_context(corp_ca) MUST reject attacker cert despite SSL_CERT_FILE!
    ctx_corp = gateway_config.build_gateway_ssl_context(corp_ca)
    with pytest.raises(ssl.SSLCertVerificationError):
        _run_tls_handshake(attacker_leaf, attacker_key, ctx_corp)

    # Positive control: build_gateway_ssl_context(corp_ca) accepts the genuine corp CA server cert!
    _run_tls_handshake(corp_leaf, corp_key, ctx_corp)
