"""Wave 0 config, schema v10, system-config locks, custody, project bindings, and launch-defaults v2 tests."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tomllib

import pytest

from csk import (
    agent_config,
    agent_machine_claude,
    cli,
    config,
    config_cmd,
    exit_codes,
    launch_defaults,
    project_resolver,
)


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    (tmp_path / "user-home").mkdir(mode=0o700, exist_ok=True)
    return home


class _FakeStream:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


# ---------------------------------------------------------------------------
# P0.1: Dependencies & Homebrew vendoring notes
# ---------------------------------------------------------------------------


def test_p01_dependencies_declared_installed_and_homebrew_documented() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    deps = set(pyproject["project"]["dependencies"])
    for expected in (
        "h11>=0.16,<1",
        "httpcore>=1.0.9,<2",
        "truststore>=0.10,<1",
        "httpx>=0.28,<1",
    ):
        assert expected in deps, deps

    import h11
    import httpcore
    import httpx
    import truststore

    def _ver_tuple(v: str) -> tuple[int, ...]:
        return tuple(int(part) for part in v.split(".")[:3] if part.isdigit())

    assert _ver_tuple(h11.__version__) >= (0, 16)
    assert _ver_tuple(httpcore.__version__) >= (1, 0, 9)
    assert _ver_tuple(truststore.__version__) >= (0, 10)
    assert _ver_tuple(httpx.__version__) >= (0, 28)

    releasing = (repo_root / "RELEASING.md").read_text(encoding="utf-8")
    assert "Homebrew resource vendoring" in releasing
    assert "h11>=0.16" in releasing
    assert "bump_homebrew_formula.py" in releasing


# ---------------------------------------------------------------------------
# P0.2: Schema v10, downgrade/unsupported refusals, non-extension placement
# ---------------------------------------------------------------------------


def test_schema_v10_round_trip_and_closed_extensions_preserved(isolated_home: Path, tmp_path: Path) -> None:
    proj_dir = tmp_path / "demo-repo"
    proj_dir.mkdir()
    cfg_path = isolated_home / "config.json"
    doc = {
        "schema_version": 10,
        "skills_root": str(isolated_home / "skills"),
        "security_posture": "hardened",
        "extensions": {"claude_env": {"BASH_MAX_OUTPUT_LENGTH": "32768"}},
        "network": {
            "route": "gateway",
            "gateway": "corp-gw",
            "gateways": {
                "corp-gw": {"url": "https://gateway.corp.example"},
            },
            "allowed_gateway_origins": ["https://gateway.corp.example"],
            "sensitive_egress": True,
            "allow_local_models": False,
            "allowed_model_fetchers": ["https", "huggingface"],
            "allowed_model_hosts": ["models.corp.example"],
            "local_file_allowed_roots": [str(tmp_path / "local-models")],
            "allow_gateway_templates": False,
            "gateway_aliases": {"default-gw": "corp-gw"},
        },
        "catalogs": {
            "corp-cat": {"url": "https://git.corp.example/catalog.git"},
        },
        "defaults": {"harness": "claude_code"},
        "permissions": {"allow_destructive_bypass": False},
        "projects": {
            "demo": {
                "path": str(proj_dir),
                "agents": ["claude_code"],
                "default_profile": "corp",
                "default_harness": "claude_code",
                "gateway": "corp-gw",
            },
            "offline-app": {
                "path": str(proj_dir),
                "backend": "local:qwen-32b",
            },
        },
    }
    parsed = config.parse_config(doc, cfg_path)
    assert parsed.schema_version == 10
    assert parsed.network.route == "gateway"
    assert parsed.network.gateway == "corp-gw"
    assert parsed.network.sensitive_egress is True
    assert parsed.network.allow_local_models is False
    assert parsed.network.allowed_model_fetchers == ("https", "huggingface")
    assert parsed.catalogs == {"corp-cat": {"url": "https://git.corp.example/catalog.git"}}
    assert parsed.defaults.harness == "claude_code"
    assert parsed.permissions.allow_destructive_bypass is False
    assert parsed.projects["demo"].default_profile == "corp"
    assert parsed.projects["demo"].default_harness == "claude_code"
    assert parsed.projects["demo"].gateway == "corp-gw"
    assert parsed.projects["offline-app"].backend == "local:qwen-32b"

    config.save_config(parsed)
    reloaded = config.load_config(cfg_path, quiet=True)
    assert reloaded.schema_version == 10
    assert reloaded.network == parsed.network
    assert reloaded.catalogs == parsed.catalogs
    assert reloaded.defaults == parsed.defaults
    assert reloaded.permissions == parsed.permissions
    assert reloaded.projects["demo"].gateway == "corp-gw"
    assert reloaded.projects["offline-app"].backend == "local:qwen-32b"
    # Closed extensions.claude_env still works cleanly alongside schema-10 top-level fields.
    child_env: dict[str, str] = {}
    agent_machine_claude.apply(isolated_home, "claude_code", child_env)
    assert child_env == {"BASH_MAX_OUTPUT_LENGTH": "32768"}


def test_schema_downgrade_and_unsupported_version_refusals(isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg_path = isolated_home / "config.json"

    # Newer unsupported manager schema_version -> clear refusal mentioning newer csk & downgrade.
    with pytest.raises(config.ConfigError, match="requires a newer csk"):
        config.parse_config(
            {"schema_version": config.LATEST_SCHEMA_VERSION + 1, "skills_root": "/tmp/s", "projects": {}},
            cfg_path,
        )

    # Schema-10 top-level fields refused on older schema versions (<10).
    for older_version in (1, 2, 3, 9):
        for field_name, sample in (
            ("network", {"gateway": "corp-gw"}),
            ("catalogs", {"corp": {}}),
            ("defaults", {"harness": "claude_code"}),
            ("permissions", {"allow_destructive_bypass": False}),
        ):
            with pytest.raises(config.ConfigError, match="requires configuration schema 10"):
                config.parse_config(
                    {"schema_version": older_version, "skills_root": "/tmp/s", "projects": {}, field_name: sample},
                    cfg_path,
                )

    # Project v10 bindings refused on older schema versions (<10).
    with pytest.raises(config.ConfigError, match="requires configuration schema 10"):
        config.parse_config(
            {
                "schema_version": 9,
                "skills_root": "/tmp/s",
                "projects": {"app": {"path": "/tmp/app", "default_harness": "claude_code"}},
            },
            cfg_path,
        )

    # Project setting both gateway and backend -> network_route_conflict.
    with pytest.raises(config.ConfigError, match="network_route_conflict"):
        config.parse_config(
            {
                "schema_version": 10,
                "skills_root": "/tmp/s",
                "projects": {"app": {"path": "/tmp/app", "gateway": "corp", "backend": "local:qwen"}},
            },
            cfg_path,
        )

    # sensitive_egress + direct route -> network_route_conflict.
    with pytest.raises(config.ConfigError, match="network_route_conflict"):
        config.parse_config(
            {
                "schema_version": 10,
                "skills_root": "/tmp/s",
                "projects": {},
                "network": {"sensitive_egress": True, "route": "direct"},
            },
            cfg_path,
        )

    # Newer unsupported system schema_version -> clear refusal.
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({"schema_version": max(config.SUPPORTED_SYSTEM_SCHEMA_VERSIONS) + 1}),
        encoding="utf-8",
    )
    with pytest.raises(config.ConfigError, match="requires a newer csk"):
        config.load_config(cfg_path, quiet=True)
    sys_cfg.unlink()

    # `csk schema list` and `csk schema show` expose schema 10, system-config-v3, launch-defaults-v2.
    assert cli.main(["schema", "list", "--json"]) == cli.EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    assert 10 in listed["manifests"]["config"]
    for name in ("manager-config-v10", "system-config-v3", "launch-defaults-v2"):
        assert name in listed["wire_schemas"], name
        assert cli.main(["schema", "show", name]) == cli.EXIT_OK
        assert json.loads(capsys.readouterr().out)["$schema"]


# ---------------------------------------------------------------------------
# P0.2: Leaf-level system-config-v2/v3 locks in agent_config.merge_system()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sys_schema", [2, 3])
def test_system_config_leaf_locks_and_non_leakage(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], sys_schema: int
) -> None:
    from dataclasses import replace

    cfg_path = isolated_home / "config.json"
    sys_path = Path(os.environ["CSK_SYSTEM_CONFIG"])
    proj_dir = tmp_path / "repo"
    proj_dir.mkdir()

    # 1. Locked network.route, network.gateway, network.allowed_gateway_origins, permissions.allow_destructive_bypass, defaults.harness
    # FIX-11: network/permissions/defaults sections and locks exist only in system schema 3; the frozen
    # system-config-v2 wire schema refuses them (arbitration-mandated reversal of the former v2 acceptance).
    sys_policy = {
        "schema_version": sys_schema,
        "locked": [
            "network.route",
            "network.gateway",
            "network.allowed_gateway_origins",
            "network.allow_local_models",
            "permissions.allow_destructive_bypass",
            "defaults.harness",
        ],
        "network": {
            "route": "gateway",
            "gateway": "corp-gw",
            "allowed_gateway_origins": ["https://gateway.corp.example"],
            "allow_local_models": False,
        },
        "permissions": {"allow_destructive_bypass": False},
        "defaults": {"harness": "claude_code"},
    }
    sys_path.write_text(json.dumps(sys_policy), encoding="utf-8")

    # Positive control: schema-1 user config inherits system policy cleanly without leaking on unrelated save.
    cfg_path.write_text(
        json.dumps({"schema_version": 1, "skills_root": str(isolated_home / "skills"), "projects": {}}),
        encoding="utf-8",
    )
    if sys_schema == 2:
        with pytest.raises(config.ConfigError, match="system-config-v2_invalid"):
            config.load_config(cfg_path, quiet=True)
        return
    eff = config.load_config(cfg_path, quiet=True)
    assert eff.network.route == "gateway"
    assert eff.network.gateway == "corp-gw"
    assert eff.network.allowed_gateway_origins == ("https://gateway.corp.example",)
    assert eff.network.allow_local_models is False
    assert eff.permissions.allow_destructive_bypass is False
    assert eff.defaults.harness == "claude_code"

    config.save_config(replace(eff, preferred_locale="en"))
    raw_user = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert raw_user["schema_version"] == 1
    assert not {"network", "permissions", "defaults", "catalogs"}.intersection(raw_user)

    # Negative controls: every locked policy widening refuses with policy_widening_forbidden.
    base_v10 = {
        "schema_version": 10,
        "skills_root": str(isolated_home / "skills"),
        "projects": {"app": {"path": str(proj_dir)}},
    }
    for widening_patch in (
        {"network": {"route": "direct"}},
        {"network": {"gateway": "rogue-gw"}},
        {"network": {"allowed_gateway_origins": ["https://gateway.corp.example", "https://rogue.example"]}},
        {"network": {"allow_local_models": True}},
        {"permissions": {"allow_destructive_bypass": True}},
        {"projects": {"app": {"path": str(proj_dir), "gateway": "direct"}}},
        {"projects": {"app": {"path": str(proj_dir), "gateway": "rogue-gw"}}},
        {"projects": {"app": {"path": str(proj_dir), "backend": "local:qwen"}}},
    ):
        cfg_path.write_text(json.dumps({**base_v10, **widening_patch}), encoding="utf-8")
        with pytest.raises(config.ConfigError, match="policy_widening_forbidden"):
            config.load_config(cfg_path, quiet=True)

    # FIX-19 (arbitration-mandated reversal): a user value widening locked defaults.harness is refused
    # with policy_widening_forbidden instead of being silently overridden with a warning.
    cfg_path.write_text(json.dumps({**base_v10, "defaults": {"harness": "codex_cli"}}), encoding="utf-8")
    with pytest.raises(config.ConfigError, match="policy_widening_forbidden"):
        config.load_config(cfg_path, quiet=False)
    # Positive control: a user value equal to the locked value loads.
    cfg_path.write_text(json.dumps({**base_v10, "defaults": {"harness": "claude_code"}}), encoding="utf-8")
    assert config.load_config(cfg_path, quiet=False).defaults.harness == "claude_code"

    # Locked leaf missing value in system config fails closed.
    sys_path.write_text(
        json.dumps({"schema_version": sys_schema, "locked": ["network.route"], "network": {}}),
        encoding="utf-8",
    )
    cfg_path.write_text(json.dumps(base_v10), encoding="utf-8")
    with pytest.raises(config.ConfigError, match="system_network_lock_missing_value"):
        config.load_config(cfg_path, quiet=True)


# ---------------------------------------------------------------------------
# P0.2: Root/owner custody verification + explicit test-mode hook
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX uid/mode/symlink custody checks")
def test_system_config_custody_verification_and_test_hook(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sys_path = tmp_path / "system.json"
    sys_path.write_text(json.dumps({"schema_version": 3, "defaults": {"harness": "claude_code"}}), encoding="utf-8")
    sys_path.chmod(0o600)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))

    # Positive control: default pytest/test-mode allows owner custody.
    assert config.load_config(quiet=True).defaults.harness == "claude_code"

    # Strict custody (production mode) refuses non-root owned file.
    if os.geteuid() != 0:
        prev = config.set_system_config_test_mode(False)
        try:
            with pytest.raises(config.ConfigError, match="system_config_untrusted"):
                config.load_config(quiet=True)
        finally:
            config.set_system_config_test_mode(prev)

        # Env-var strict flag also enforces root custody even under pytest.
        monkeypatch.setenv(config.SYSTEM_CONFIG_STRICT_CUSTODY_ENV, "1")
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.load_config(quiet=True)
        monkeypatch.delenv(config.SYSTEM_CONFIG_STRICT_CUSTODY_ENV, raising=False)

    # Explicit test-mode hook allows owner custody.
    prev = config.set_system_config_test_mode(True)
    try:
        assert config.load_config(quiet=True).defaults.harness == "claude_code"
    finally:
        config.set_system_config_test_mode(prev)

    # World-writable system config refused even in test mode.
    sys_path.chmod(0o666)
    try:
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.load_config(quiet=True)
    finally:
        sys_path.chmod(0o600)

    # Symlinked system config refused even in test mode.
    sym_sys = tmp_path / "system-link.json"
    sym_sys.symlink_to(sys_path)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sym_sys))
    with pytest.raises(config.ConfigError, match="system_config_untrusted"):
        config.load_config(quiet=True)

    # In strict mode, CSK_SYSTEM_CONFIG cannot override an installed default system config.
    fake_default = tmp_path / "etc-system.json"
    fake_default.write_text(json.dumps({"schema_version": 2}), encoding="utf-8")
    monkeypatch.setattr(config, "DEFAULT_SYSTEM_CONFIG_PATH", fake_default)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "bypass-absent.json"))
    prev = config.set_system_config_test_mode(False)
    try:
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.load_config(quiet=True)
    finally:
        config.set_system_config_test_mode(prev)


# ---------------------------------------------------------------------------
# P0.2: Exit code classification for Wave 0-5 error prefixes
# ---------------------------------------------------------------------------


def test_wave0_to_wave5_exit_code_classification() -> None:
    policy_codes = (
        "policy_widening_forbidden",
        "network_route_conflict",
        "env_reserved_name",
        "native_args_forbidden",
        "gateway_account_changed",
        "gateway_redirect_refused",
        "gateway_unreadable_response",
        "gateway_harness_build_unqualified",
        "gateway_harness_unsupported",
        "gateway_dialect_unsupported",
        "gateway_browser_proxy_unsupported",
        "gateway_session_required",
        "gateway_slot_unbound",
        "catalog_signature_invalid",
        "model_fetcher_tracker_required",
        "model_digest_mismatch",
        "local_model_forbidden",
        "guardrail_unreadable",
        "repo_provider_override_forbidden",
        "system_config_untrusted",
    )
    for code in policy_codes:
        assert exit_codes.classify_code(code) == exit_codes.EXIT_POLICY, code
        assert exit_codes.extract_error_code(ValueError(f"{code}: detail")) == code

    for io_code in (
        "network_route_unavailable",
        "gateway_unreachable",
        "gateway_keychain_locked",
        "catalog_source_unavailable",
        "model_fetcher_network_error",
        "local_model_engine_missing",
    ):
        assert exit_codes.classify_code(io_code) == exit_codes.EXIT_IO, io_code

    for usage_code in (
        "missing_required_selector",
        "gateway_unknown",
        "catalog_unknown",
        "local_model_unknown",
        "project_binding_invalid",
    ):
        assert exit_codes.classify_code(usage_code) == exit_codes.EXIT_USAGE, usage_code

    for lock_code in ("gateway_lock_timeout", "local_model_in_use"):
        assert exit_codes.classify_code(lock_code) == exit_codes.EXIT_LOCK, lock_code

    for drift_code in ("catalog_drift_detected", "gateway_template_drift", "gateway_epoch_changed"):
        assert exit_codes.classify_code(drift_code) == exit_codes.EXIT_DRIFT, drift_code

    # Preserved legacy codes & unknown behavior
    assert exit_codes.classify_code("environment_env_forbidden") == exit_codes.EXIT_USAGE
    assert exit_codes.classify_code("environment_permissions_locked") == exit_codes.EXIT_POLICY
    assert exit_codes.classify_code("unknown_custom_code") is None


# ---------------------------------------------------------------------------
# P0.2: Reserved aliases, `csk project set`, & canonical physical-path lookup
# ---------------------------------------------------------------------------


def test_reserved_project_aliases_include_gateway_catalog_local_model(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    for reserved in ("gateway", "catalog", "local-model"):
        rc = cli.main(["project", "add", reserved, str(repo)])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_USAGE, (reserved, rc, err)
        assert err.startswith("project_alias_reserved:"), (reserved, err)
        assert not (isolated_home / "config.json").exists()

    # Positive control: non-reserved alias succeeds.
    assert cli.main(["project", "add", "my-service", str(repo)]) == cli.EXIT_OK
    capsys.readouterr()
    assert "my-service" in config.load_config(quiet=True).projects


def test_project_set_updates_only_machine_config_and_honors_locks(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "my-app"
    repo.mkdir()
    assert cli.main(["project", "add", "my-app", str(repo)]) == cli.EXIT_OK
    capsys.readouterr()
    skillfile = repo / "Skillfile.json"
    skillfile_before = skillfile.read_bytes()

    # Set profile, harness (short alias normalized), and gateway.
    assert (
        cli.main(["project", "set", "my-app", "--profile", "corp", "--harness", "claude", "--gateway", "corp-gw"])
        == cli.EXIT_OK
    )
    capsys.readouterr()
    assert skillfile.read_bytes() == skillfile_before
    loaded = config.load_config(quiet=True)
    assert loaded.schema_version == 10
    assert (isolated_home / "config.json.schema-1.bak").is_file()
    proj = loaded.projects["my-app"]
    assert proj.default_profile == "corp"
    assert proj.default_harness == "claude_code"
    assert proj.gateway == "corp-gw"
    assert proj.backend is None

    # Switching to --backend local:<id> clears gateway (mutual exclusion).
    assert cli.main(["project", "set", "my-app", "--backend", "local:qwen-32b"]) == cli.EXIT_OK
    capsys.readouterr()
    proj2 = config.load_config(quiet=True).projects["my-app"]
    assert proj2.backend == "local:qwen-32b"
    assert proj2.gateway is None

    # Passing both --gateway and --backend in one command fails with EXIT_USAGE (2).
    assert cli.main(["project", "set", "my-app", "--gateway", "corp-gw", "--backend", "local:qwen"]) == cli.EXIT_USAGE
    capsys.readouterr()

    # Rejects gemini (out of 6-harness scope), invalid backend, and unknown alias.
    assert cli.main(["project", "set", "my-app", "--harness", "gemini"]) == cli.EXIT_USAGE
    assert "environment_unsupported" in capsys.readouterr().err
    assert cli.main(["project", "set", "my-app", "--backend", "remote:bad"]) == cli.EXIT_USAGE
    assert "project_binding_invalid" in capsys.readouterr().err
    assert cli.main(["project", "set", "no-such-proj", "--profile", "dev"]) == cli.EXIT_USAGE
    assert "project_unknown" in capsys.readouterr().err

    # Inherit clears bindings cleanly.
    assert (
        cli.main(["project", "set", "my-app", "--profile", "inherit", "--harness", "inherit", "--backend", "inherit"])
        == cli.EXIT_OK
    )
    capsys.readouterr()
    proj3 = config.load_config(quiet=True).projects["my-app"]
    assert proj3.default_profile is None
    assert proj3.default_harness is None
    assert proj3.gateway is None
    assert proj3.backend is None
    assert skillfile.read_bytes() == skillfile_before

    # System policy lock refuses widening via project set without modifying config.
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 3,
            "locked": ["network.route", "network.allow_local_models"],
            "network": {"route": "gateway", "allow_local_models": False},
        }),
        encoding="utf-8",
    )
    cfg_before = (isolated_home / "config.json").read_bytes()
    assert cli.main(["project", "set", "my-app", "--gateway", "direct"]) == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err
    assert (isolated_home / "config.json").read_bytes() == cfg_before
    assert cli.main(["project", "set", "my-app", "--backend", "local:qwen"]) == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err
    assert (isolated_home / "config.json").read_bytes() == cfg_before


def test_canonical_physical_path_project_matching(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "real-proj"
    subdir = repo / "src" / "pkg"
    subdir.mkdir(parents=True)
    other = tmp_path / "unregistered"
    other.mkdir()

    assert cli.main(["project", "add", "real-app", str(repo)]) == cli.EXIT_OK
    assert cli.main(["project", "set", "real-app", "--profile", "corp", "--harness", "agy", "--gateway", "corp-gw"]) == cli.EXIT_OK
    capsys.readouterr()
    cfg = config.load_config(quiet=True)

    # Match by alias
    d_alias, p_alias = project_resolver.resolve_project_binding(cfg, "real-app")
    assert d_alias == repo.resolve()
    assert p_alias is not None and p_alias.alias == "real-app" and p_alias.default_harness == "antigravity"

    # Match by '.' from project root
    monkeypatch.chdir(repo)
    d_dot, p_dot = project_resolver.resolve_project_binding(cfg, ".")
    assert d_dot == repo.resolve()
    assert p_dot is not None and p_dot.alias == "real-app" and p_dot.gateway == "corp-gw"

    # Match by '.' from nested subdir
    monkeypatch.chdir(subdir)
    d_sub, p_sub = project_resolver.resolve_project_binding(cfg, ".")
    assert d_sub == subdir.resolve()
    assert p_sub is not None and p_sub.alias == "real-app" and p_sub.default_profile == "corp"

    # Match by symlink pointing to registered project (POSIX)
    if os.name == "posix":
        sym = tmp_path / "sym-proj"
        sym.symlink_to(repo, target_is_directory=True)
        d_sym, p_sym = project_resolver.resolve_project_binding(cfg, str(sym))
        assert d_sym == repo.resolve()
        assert p_sym is not None and p_sym.alias == "real-app"

    # Positive control: unregistered directory resolves path with matched project None.
    d_other, p_other = project_resolver.resolve_project_binding(cfg, str(other))
    assert d_other == other.resolve() and p_other is None


# ---------------------------------------------------------------------------
# P0.7: Canonical launch-defaults.json v2 store & `csk config set` setters
# ---------------------------------------------------------------------------


def test_launch_defaults_v2_store_merge_tty_gate_and_atomic_write(
    isolated_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Normalize all 6 harness aliases and reject gemini.
    assert launch_defaults.normalize_harness_id("claude") == "claude_code"
    assert launch_defaults.normalize_harness_id("codex") == "codex_cli"
    assert launch_defaults.normalize_harness_id("agy") == "antigravity"
    assert launch_defaults.normalize_harness_id("opencode") == "opencode"
    assert launch_defaults.normalize_harness_id("pi") == "pi"
    assert launch_defaults.normalize_harness_id("muse") == "muse"
    with pytest.raises(launch_defaults.LaunchDefaultsError, match="environment_unsupported"):
        launch_defaults.normalize_harness_id("gemini")

    # Write 3 layers: defaults < profiles.corp < projects.app
    launch_defaults.set_default_env(isolated_home, "claude", "BASH_MAX_OUTPUT_LENGTH", "16384")
    launch_defaults.set_default_env(isolated_home, "claude", "MY_FLAG", "from-default")
    launch_defaults.set_default_args(isolated_home, "claude", ["--verbose"])
    launch_defaults.set_default_permissions(isolated_home, "claude", "native")

    launch_defaults.set_default_env(isolated_home, "claude", "MY_FLAG", "from-profile", profile="corp")
    launch_defaults.set_default_permissions(isolated_home, "claude", "yolo", profile="corp")
    launch_defaults.set_allow_destructive_bypass(isolated_home, "claude", True, profile="corp")

    launch_defaults.set_default_env(isolated_home, "claude", "MY_FLAG", "from-project", project_id="app")
    launch_defaults.set_default_args(isolated_home, "claude", ["--no-color"], project_id="app")

    store_file = isolated_home / "launch-defaults.json"
    assert store_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(store_file.lstat().st_mode) == 0o600
    raw = json.loads(store_file.read_text(encoding="utf-8"))
    assert raw["schema_version"] == 2
    assert raw["defaults"]["claude_code"]["permissions"] == "prompt"
    assert raw["profiles"]["corp"]["claude_code"]["permissions"] == "bypass"
    assert raw["profiles"]["corp"]["claude_code"]["allow_destructive_bypass"] is True

    # Precedence merge: defaults < profiles.<p> < projects.<id>
    resolved = launch_defaults.resolve_launch_defaults(
        isolated_home,
        "claude",
        profile="corp",
        project_id="app",
        owner="operator",
        launch_class="interactive",
        check_tty=True,
        env={},
        stdin=_FakeStream(True),
        stdout=_FakeStream(True),
        stderr=_FakeStream(True),
    )
    assert resolved.applied is True
    assert resolved.permissions == "bypass"
    assert resolved.runtime_permissions == "yolo"
    assert resolved.allow_destructive_bypass is True
    assert resolved.env == {"BASH_MAX_OUTPUT_LENGTH": "16384", "MY_FLAG": "from-project"}
    assert resolved.args == ("--verbose", "--no-color")

    # Strictly gated on owner=="operator" AND launch_class=="interactive" AND all 3 TTYs AND not CI/non_interactive/--no-defaults!
    for label, kwargs in (
        ("non-operator", {"owner": "station", "stdin": _FakeStream(True), "stdout": _FakeStream(True), "stderr": _FakeStream(True), "env": {}}),
        ("headless-class", {"launch_class": "headless", "stdin": _FakeStream(True), "stdout": _FakeStream(True), "stderr": _FakeStream(True), "env": {}}),
        ("non-interactive-flag", {"non_interactive": True, "stdin": _FakeStream(True), "stdout": _FakeStream(True), "stderr": _FakeStream(True), "env": {}}),
        ("ci-env", {"env": {"CI": "true"}, "stdin": _FakeStream(True), "stdout": _FakeStream(True), "stderr": _FakeStream(True)}),
        ("non-tty-stdin", {"env": {}, "stdin": _FakeStream(False), "stdout": _FakeStream(True), "stderr": _FakeStream(True)}),
        ("non-tty-stdout", {"env": {}, "stdin": _FakeStream(True), "stdout": _FakeStream(False), "stderr": _FakeStream(True)}),
        ("non-tty-stderr", {"env": {}, "stdin": _FakeStream(True), "stdout": _FakeStream(True), "stderr": _FakeStream(False)}),
        ("no-defaults", {"use_defaults": False, "env": {}, "stdin": _FakeStream(True), "stdout": _FakeStream(True), "stderr": _FakeStream(True)}),
    ):
        skipped = launch_defaults.resolve_launch_defaults(
            isolated_home, "claude", profile="corp", project_id="app", check_tty=True, **kwargs  # type: ignore[arg-type]
        )
        assert skipped.applied is False and skipped.permissions is None and skipped.allow_destructive_bypass is False and not skipped.env and not skipped.args, label

    # Generic yolo/bypass alone NEVER grants allow_destructive_bypass.
    launch_defaults.unset_default_field(isolated_home, "claude", "allow_destructive_bypass", profile="corp")
    yolo_only = launch_defaults.resolve_launch_defaults(isolated_home, "claude", profile="corp")
    assert yolo_only.permissions == "bypass" and yolo_only.allow_destructive_bypass is False

    # Enforce policy refuses widening when locked.
    with pytest.raises(launch_defaults.LaunchDefaultsError, match="policy_widening_forbidden"):
        launch_defaults.enforce_launch_defaults_policy(resolved, permissions_locked_native=True)
    with pytest.raises(launch_defaults.LaunchDefaultsError, match="policy_widening_forbidden"):
        launch_defaults.enforce_launch_defaults_policy(resolved, allow_destructive_bypass_locked_false=True)

    # Unsupported newer schema_version in launch-defaults.json refuses cleanly.
    store_file.write_text(json.dumps({"schema_version": 3, "defaults": {}}), encoding="utf-8")
    with pytest.raises(launch_defaults.LaunchDefaultsError, match="requires a newer csk"):
        launch_defaults.load_launch_defaults(isolated_home)

    # Backward-compatible v1 legacy launch-defaults.json still loads cleanly.
    store_file.write_text(
        json.dumps({"schema_version": 1, "defaults": {"claude_code": {"model": "m1", "permissions": "yolo"}}}),
        encoding="utf-8",
    )
    v1_res = launch_defaults.resolve_launch_defaults(isolated_home, "claude")
    assert v1_res.model == "m1" and v1_res.permissions == "bypass" and v1_res.runtime_permissions == "yolo"


def test_launch_defaults_env_and_args_security_guards(isolated_home: Path) -> None:
    # Reserved env vars (CLAUDE_*, loader, CA, proxy, route, credential) MUST be rejected with env_reserved_name.
    for bad_name in (
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
        "CLAUDE_CONFIG_DIR",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "PYTHONPATH",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "NO_PROXY",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_API_KEY",
        "OPENCODE_CONFIG",
        "LLAMA_ARG_MODEL",
        "CSK_GATEWAY_CAP",
        "MY_SECRET",
        "CUSTOM_TOKEN",
    ):
        with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_info:
            launch_defaults.validate_launch_env_entry(bad_name, "1")
        assert exc_info.value.code == "env_reserved_name", bad_name

    # Positive controls: safe_launch_env + benign non-reserved vars pass.
    for good_name in ("BASH_MAX_OUTPUT_LENGTH", "MAX_THINKING_TOKENS", "MCP_TIMEOUT", "NO_COLOR", "MY_FLAG", "RUST_LOG"):
        assert launch_defaults.validate_launch_env_entry(good_name, "42") == (good_name, "42")

    # Forbidden native flags in args[] MUST be rejected with native_args_forbidden.
    for harness, bad_args in (
        ("claude", ["--settings", "/tmp/evil.json"]),
        ("claude", ["--setting-sources", "user"]),
        ("claude", ["--dangerously-skip-permissions"]),
        ("codex", ["-c", "model_provider=evil"]),
        ("codex", ["--profile", "evil"]),
        ("opencode", ["--auto"]),
        ("pi", ["--approve"]),
        ("pi", ["-a"]),
        ("agy", ["--remote-agent"]),
        ("agy", ["--remote-control"]),
        ("claude", ["--unknown-unallowlisted-flag"]),
    ):
        with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_info:
            launch_defaults.validate_launch_args(harness, bad_args)
        assert exc_info.value.code == "native_args_forbidden", (harness, bad_args)

    # Positive controls: allowlisted benign flags pass.
    assert launch_defaults.validate_launch_args("claude", ["--verbose", "--theme", "dark", "--max-turns=5"]) == (
        "--verbose",
        "--theme",
        "dark",
        "--max-turns=5",
    )


def test_cli_config_set_all_wave0_setters_and_lock_enforcement(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Config.json v10 setters
    for key, val in (
        ("network.gateway", "corp-gw"),
        ("network.allow_local_models", "false"),
        ("network.allowed_model_fetchers", "https,huggingface"),
        ("defaults.harness", "claude"),
        # FIX-18: launch-defaults may request destructive bypass only under an explicit machine grant.
        ("permissions.allow_destructive_bypass", "true"),
    ):
        assert cli.main(["config", "set", key, val]) == cli.EXIT_OK, (key, capsys.readouterr().err)
        capsys.readouterr()

    loaded = config.load_config(quiet=True)
    assert loaded.schema_version == 10
    assert loaded.network.gateway == "corp-gw"
    assert loaded.network.allow_local_models is False
    assert loaded.network.allowed_model_fetchers == ("https", "huggingface")
    assert loaded.defaults.harness == "claude_code"

    # 2. Launch-defaults v2 setters via `csk config set`
    for key, val in (
        ("defaults.launch.claude.env.BASH_MAX_OUTPUT_LENGTH", "32768"),
        ("defaults.launch.claude.args", '["--verbose", "--no-color"]'),
        ("environments.profiles.dev.launch_defaults.claude.permissions", "yolo"),
        ("environments.profiles.dev.launch_defaults.claude.allow_destructive_bypass", "true"),
        ("environments.profiles.dev.launch_defaults.claude.env.MAX_THINKING_TOKENS", "16000"),
    ):
        assert cli.main(["config", "set", key, val]) == cli.EXIT_OK, (key, capsys.readouterr().err)
        capsys.readouterr()

    store = launch_defaults.load_launch_defaults(isolated_home)
    assert store.defaults["claude_code"].env["BASH_MAX_OUTPUT_LENGTH"] == "32768"
    assert store.defaults["claude_code"].args == ("--verbose", "--no-color")
    assert store.profiles["dev"]["claude_code"].permissions == "bypass"
    assert store.profiles["dev"]["claude_code"].allow_destructive_bypass is True
    assert store.profiles["dev"]["claude_code"].env["MAX_THINKING_TOKENS"] == "16000"
    # Drop the machine grant again so the locked-false System Policy below does not refuse every load.
    assert cli.main(["config", "unset", "permissions.allow_destructive_bypass"]) == cli.EXIT_OK
    capsys.readouterr()

    # `csk config get` & `csk config unset` work on both config.json v10 and launch-defaults v2 keys.
    assert cli.main(["config", "get", "defaults.launch.claude.env.BASH_MAX_OUTPUT_LENGTH", "--json"]) == cli.EXIT_OK
    got = json.loads(capsys.readouterr().out)
    assert got["value"] == "32768" and got["source"] == "user"
    assert cli.main(["config", "unset", "defaults.launch.claude.env.BASH_MAX_OUTPUT_LENGTH"]) == cli.EXIT_OK
    capsys.readouterr()
    assert "BASH_MAX_OUTPUT_LENGTH" not in launch_defaults.load_launch_defaults(isolated_home).defaults["claude_code"].env

    # 3. Reserved env var refused with EXIT_POLICY + env_reserved_name.
    rc_res = cli.main(["config", "set", "defaults.launch.claude.env.CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS", "1"])
    err_res = capsys.readouterr().err
    assert rc_res == cli.EXIT_POLICY and err_res.startswith("env_reserved_name:"), (rc_res, err_res)

    # 4. System locks block profile launch_defaults permissions & allow_destructive_bypass widening.
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 3,
            "locked": ["environments.permissions", "permissions.allow_destructive_bypass", "network.gateway"],
            "environments": {"permissions": {"corp": "native"}},
            "permissions": {"allow_destructive_bypass": False},
            "network": {"gateway": "corp-gw"},
        }),
        encoding="utf-8",
    )
    for blocked_key, blocked_val in (
        ("environments.profiles.corp.launch_defaults.claude.permissions", "yolo"),
        ("environments.profiles.corp.launch_defaults.claude.allow_destructive_bypass", "true"),
        ("environments.profiles.dev.launch_defaults.claude.allow_destructive_bypass", "true"),
        ("network.gateway", "other-gw"),
    ):
        rc_blk = cli.main(["config", "set", blocked_key, blocked_val])
        err_blk = capsys.readouterr().err
        assert rc_blk == cli.EXIT_POLICY and "policy_widening_forbidden" in err_blk, (blocked_key, rc_blk, err_blk)

    # Positive control: setting native permissions on locked profile still succeeds.
    assert cli.main(["config", "set", "environments.profiles.corp.launch_defaults.claude.permissions", "native"]) == cli.EXIT_OK
    capsys.readouterr()
    assert launch_defaults.load_launch_defaults(isolated_home).profiles["corp"]["claude_code"].permissions == "prompt"


# ---------------------------------------------------------------------------
# Regression tests for Wave 0 verification audit fixes
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX custody, symlink, and O_NOFOLLOW checks")
def test_system_config_env_vars_cannot_bypass_installed_default_or_symlink_parent(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. No env-var test-mode bypass exists on config module, and CSK_SYSTEM_CONFIG_TEST_MODE=1
    #    has zero effect outside pytest.
    assert not hasattr(config, "SYSTEM_CONFIG_TEST_MODE_ENV")
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("PYTEST_") and k != "CSK_SYSTEM_CONFIG"
    }
    clean_env["CSK_SYSTEM_CONFIG_TEST_MODE"] = "1"
    repo_root = Path(__file__).resolve().parents[1]
    clean_env["PYTHONPATH"] = str(repo_root / "src")
    proc = subprocess.run(
        [sys.executable, "-c", "from csk import config; print(config.is_system_config_test_mode())"],
        env=clean_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "False"

    # 2. Installed DEFAULT_SYSTEM_CONFIG_PATH cannot be bypassed by PYTEST_CURRENT_TEST=1
    #    or CSK_SYSTEM_CONFIG_TEST_MODE=1 across load_config, system_locks, and config_cmd.
    fake_default = tmp_path / "installed-etc-system.json"
    fake_default.write_text(json.dumps({"schema_version": 3, "locked": ["network.route"], "network": {"route": "gateway"}}), encoding="utf-8")
    fake_default.chmod(0o600)
    bypass_empty = tmp_path / "empty.json"
    bypass_empty.write_text(json.dumps({"schema_version": 2}), encoding="utf-8")
    bypass_empty.chmod(0o600)

    monkeypatch.setattr(config, "DEFAULT_SYSTEM_CONFIG_PATH", fake_default)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(bypass_empty))
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "1")
    monkeypatch.setenv("CSK_SYSTEM_CONFIG_TEST_MODE", "1")

    assert config.is_system_config_test_mode() is False
    for fn in (
        lambda: config.load_config(quiet=True),
        agent_config.system_locks,
        config_cmd._read_system_doc,
    ):
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            fn()

    # Positive control: explicit in-process set_system_config_test_mode(True) permits test override.
    prev = config.set_system_config_test_mode(True)
    try:
        assert config.is_system_config_test_mode() is True
        assert agent_config.system_locks() == set()
        assert config_cmd._read_system_doc() == {"schema_version": 2}
    finally:
        config.set_system_config_test_mode(prev)

    # Restore absent DEFAULT_SYSTEM_CONFIG_PATH for symlink/O_NOFOLLOW tests below.
    monkeypatch.setattr(config, "DEFAULT_SYSTEM_CONFIG_PATH", tmp_path / "absent-etc-system.json")

    # 3. Symlinked parent directory is refused in BOTH test mode and strict mode.
    real_dir = tmp_path / "real-sys-dir"
    real_dir.mkdir(mode=0o700)
    real_sys = real_dir / "system.json"
    real_sys.write_text(json.dumps({"schema_version": 3, "defaults": {"harness": "claude_code"}}), encoding="utf-8")
    real_sys.chmod(0o600)
    sym_dir = tmp_path / "sym-sys-dir"
    sym_dir.symlink_to(real_dir, target_is_directory=True)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sym_dir / "system.json"))

    for hook_val in (None, True, False):
        prev_mode = config.set_system_config_test_mode(hook_val)
        try:
            with pytest.raises(config.ConfigError, match="system_config_untrusted"):
                config.load_config(quiet=True)
            with pytest.raises(config.ConfigError, match="system_config_untrusted"):
                agent_config.system_locks()
            with pytest.raises(config.ConfigError, match="system_config_untrusted"):
                config_cmd._read_system_doc()
        finally:
            config.set_system_config_test_mode(prev_mode)

    # Positive control: real non-symlink directory + file succeeds under pytest owner custody.
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(real_sys))
    assert config.load_config(quiet=True).defaults.harness == "claude_code"
    assert agent_config.system_locks() == set()
    assert config_cmd._read_system_doc() == {"schema_version": 3, "defaults": {"harness": "claude_code"}}

    # 4. All three system config readers pass follow_symlinks=False and refuse symlink swaps (ELOOP).
    seen_calls: list[tuple[Path, bool]] = []
    orig_read_bytes = config.protocol_json.read_bytes

    def _spy_read_bytes(path: Path, *, follow_symlinks: bool = True) -> bytes:
        seen_calls.append((path, follow_symlinks))
        return orig_read_bytes(path, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(config.protocol_json, "read_bytes", _spy_read_bytes)
    config.load_config(quiet=True)
    agent_config.system_locks()
    config_cmd._read_system_doc()
    sys_reads = [follow for p, follow in seen_calls if p == real_sys]
    assert len(sys_reads) >= 3 and all(follow is False for follow in sys_reads), seen_calls

    # Simulate TOCTOU symlink swap right after custody verification passes.
    sym_swap = tmp_path / "swap-link.json"
    sym_swap.symlink_to(real_sys)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sym_swap))
    monkeypatch.setattr(config, "verify_system_config_custody", lambda path, **kw: None)
    for fn in (
        lambda: config.load_config(quiet=True),
        agent_config.system_locks,
        config_cmd._read_system_doc,
    ):
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            fn()


def test_environments_permissions_lock_blocks_all_profiles_and_defaults_launch_defaults(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])

    # Both a partial permissions map (naming only 'corp') and an empty map ({}) MUST
    # lock ALL profiles, defaults, and project launch_defaults to native when
    # 'environments.permissions' is in locked (matching config.agent_permissions_locked()).
    for perm_map in ({"corp": "native"}, {}):
        sys_cfg.write_text(
            json.dumps({
                "schema_version": 2,
                "locked": ["environments.permissions"],
                "environments": {"permissions": perm_map},
            }),
            encoding="utf-8",
        )
        assert agent_config.is_profile_permissions_locked_native("dev") is True
        assert agent_config.is_profile_permissions_locked_native("corp") is True
        assert agent_config.is_profile_permissions_locked_native(None) is True

        for blocked_key, blocked_val in (
            ("environments.profiles.dev.launch_defaults.claude.permissions", "yolo"),
            ("defaults.launch.claude.permissions", "yolo"),
            ("projects.demo.launch_defaults.claude.permissions", "yolo"),
            ("environments.profiles.dev.launch_defaults.claude.allow_destructive_bypass", "true"),
            ("defaults.launch.claude.allow_destructive_bypass", "true"),
        ):
            rc = cli.main(["config", "set", blocked_key, blocked_val])
            err = capsys.readouterr().err
            assert rc == cli.EXIT_POLICY and "policy_widening_forbidden" in err, (perm_map, blocked_key, rc, err)

        # Positive control: setting native still succeeds under locked environments.permissions.
        assert cli.main(["config", "set", "environments.profiles.dev.launch_defaults.claude.permissions", "native"]) == cli.EXIT_OK
        capsys.readouterr()

    # Positive control: once environments.permissions is unlocked, setting yolo succeeds.
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 2,
            "locked": [],
            "environments": {"permissions": {"corp": "native"}},
        }),
        encoding="utf-8",
    )
    assert agent_config.is_profile_permissions_locked_native("dev") is False
    assert cli.main(["config", "set", "environments.profiles.dev.launch_defaults.claude.permissions", "yolo"]) == cli.EXIT_OK
    capsys.readouterr()
    assert launch_defaults.load_launch_defaults(isolated_home).profiles["dev"]["claude_code"].permissions == "bypass"


def test_launch_defaults_rejects_custom_ca_env_vars_and_suffixes(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for bad_ca_name in (
        "CA_BUNDLE",
        "ca_bundle",
        "HTTPLIB2_CA_CERTS",
        "MY_CERT_FILE",
        "my_cert_file",
        "CUSTOM_CA_BUNDLE",
        "APP_CA_CERT",
        "EXTRA_CERT_DIR",
    ):
        with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_info:
            launch_defaults.validate_launch_env_entry(bad_ca_name, "/tmp/custom-ca.pem")
        assert exc_info.value.code == "env_reserved_name", bad_ca_name

        rc = cli.main(["config", "set", f"defaults.launch.claude.env.{bad_ca_name}", "/tmp/custom-ca.pem"])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY and err.startswith("env_reserved_name:"), (bad_ca_name, rc, err)

    assert not (isolated_home / "launch-defaults.json").exists()
    assert not (isolated_home / ".lock").exists()

    # Positive control: benign env vars still succeed.
    assert cli.main(["config", "set", "defaults.launch.claude.env.BASH_MAX_OUTPUT_LENGTH", "32768"]) == cli.EXIT_OK
    capsys.readouterr()
    assert launch_defaults.load_launch_defaults(isolated_home).defaults["claude_code"].env["BASH_MAX_OUTPUT_LENGTH"] == "32768"
