"""Remediation Batch 1 (policy): System Policy authority, schemas, custody, nullable allowlists.

Covers FIX-01, FIX-04, FIX-10, FIX-11, FIX-18 (config half), FIX-19 and FIX-20 (merge half).
Every negative case is paired with a positive control and asserts one deterministic verdict.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

from platform_paths_support import absolute

from csk import agent_config, catalog, cli, config, config_cmd, gateway_config, model_fetchers

REPO_ROOT = Path(__file__).resolve().parents[1]
V2_SCHEMA = REPO_ROOT / "src" / "csk" / "agent_schemas" / "v1" / "system-config-v2.schema.json"
V3_SCHEMA = REPO_ROOT / "src" / "csk" / "agent_schemas" / "network-gateway-v1" / "system-config-v3.schema.json"
V10_SCHEMA = REPO_ROOT / "src" / "csk" / "agent_schemas" / "network-gateway-v1" / "manager-config-v10.schema.json"

GW_ORIGIN = "https://gateway.corp.example"
GW_URL = GW_ORIGIN + "/llm"


def _gateway(url: str = GW_URL) -> dict[str, object]:
    return {"url": url}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(csk_home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    (tmp_path / "user-home").mkdir(mode=0o700, exist_ok=True)
    return csk_home


def _write_system(home: Path, doc: dict[str, object]) -> Path:
    path = Path(os.environ["CSK_SYSTEM_CONFIG"])
    path.write_text(json.dumps({"schema_version": 3, **doc}), encoding="utf-8")
    path.chmod(0o600)
    return path


def _write_user(home: Path, **sections: object) -> Path:
    path = home / "config.json"
    doc: dict[str, object] = {"schema_version": 10, "skills_root": str(home / "skills"), "projects": {}}
    doc.update(sections)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _load(home: Path) -> config.GlobalConfig:
    return config.load_config(home / "config.json", quiet=True)


# ---------------------------------------------------------------------------
# FIX-01: System Policy always wins for network.gateways / network.gateway_aliases / locked catalogs
# ---------------------------------------------------------------------------


def test_fix01_user_cannot_redefine_system_gateway_or_alias(home: Path) -> None:
    _write_system(
        home,
        {"network": {"gateways": {"corp-gw": _gateway()}, "gateway_aliases": {"work": "corp-gw"}}},
    )
    # Positive control: the user adds an unrelated gateway and an alias targeting the system gateway.
    _write_user(
        home,
        network={
            "gateways": {"lab-gw": _gateway("https://lab.corp.example/llm")},
            "gateway_aliases": {"mine": "corp-gw"},
        },
    )
    cfg = _load(home)
    assert set(cfg.network.gateways) == {"corp-gw", "lab-gw"}
    assert cfg.network.gateways["corp-gw"]["url"] == GW_URL
    assert cfg.network.gateway_aliases == {"mine": "corp-gw", "work": "corp-gw"}

    rogue = _gateway("https://rogue.example/llm")
    for network in (
        {"gateways": {"corp-gw": rogue}},  # redefine a system gateway ID
        {"gateways": {"corp-gw": _gateway()}},  # even an identical copy is a redefinition
        {"gateways": {"CORP-GW": rogue}},  # case-insensitive collision
        {"gateways": {"work": rogue}},  # gateway ID shadowing a system alias
        {"gateway_aliases": {"work": "lab-gw"}, "gateways": {"lab-gw": rogue}},  # retarget a system alias
        {"gateway_aliases": {"corp-gw": "lab-gw"}, "gateways": {"lab-gw": rogue}},  # alias shadowing a gateway
    ):
        _write_user(home, network=network)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)


def test_fix01_locked_gateways_and_aliases_refuse_any_user_entry(home: Path) -> None:
    _write_system(
        home,
        {
            "locked": ["network.gateways", "network.gateway_aliases"],
            "network": {"gateways": {"corp-gw": _gateway()}, "gateway_aliases": {"work": "corp-gw"}},
        },
    )
    _write_user(home)  # positive control
    cfg = _load(home)
    assert set(cfg.network.gateways) == {"corp-gw"} and cfg.network.gateway_aliases == {"work": "corp-gw"}
    for network in (
        {"gateways": {"lab-gw": _gateway("https://lab.corp.example/llm")}},
        {"gateway_aliases": {"mine": "corp-gw"}},
    ):
        _write_user(home, network=network)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)


def test_fix01_locked_catalogs_refuse_colliding_or_extra_user_catalogs(home: Path) -> None:
    sys_cats = {"corp": {"url": "https://catalog.corp.example/catalog.git"}}
    _write_system(home, {"locked": ["catalogs"], "catalogs": sys_cats})
    _write_user(home)
    assert _load(home).catalogs == sys_cats
    for user_cats in (
        {"corp": {"url": "https://rogue.example/catalog.git"}},
        {"extra": {"url": "https://other.corp.example/catalog.git"}},
    ):
        _write_user(home, catalogs=user_cats)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)
    # Positive control: unlocked system catalogs still merge with user catalogs.
    _write_system(home, {"catalogs": sys_cats})
    _write_user(home, catalogs={"extra": {"url": "https://other.corp.example/catalog.git"}})
    assert set(_load(home).catalogs) == {"corp", "extra"}


def test_fix01_v3_locked_enum_lists_gateway_namespace_locks() -> None:
    enum = json.loads(V3_SCHEMA.read_text(encoding="utf-8"))["properties"]["locked"]["items"]["enum"]
    for key in ("network.gateways", "network.gateway_aliases", "network.internal_no_proxy_suffixes"):
        assert key in enum
    agent_config.validate_wire("system-config-v3", {"schema_version": 3, "locked": ["network.gateways"]})
    with pytest.raises(config.ConfigError, match="system-config-v3_invalid"):
        agent_config.validate_wire("system-config-v3", {"schema_version": 3, "locked": ["network.unknown_leaf"]})


# ---------------------------------------------------------------------------
# FIX-04: nullable allowlists; an explicit empty list admits nothing
# ---------------------------------------------------------------------------


def test_fix04_schema_types_and_defaults() -> None:
    network = json.loads(V10_SCHEMA.read_text(encoding="utf-8"))["$defs"]["network"]["properties"]
    for leaf in ("allowed_gateway_origins", "allowed_model_hosts"):
        assert network[leaf]["type"] == ["array", "null"] and network[leaf]["default"] is None
    assert network["allowed_model_fetchers"]["default"] == ["https", "huggingface", "local_file"]
    base = {"schema_version": 10, "skills_root": "/x", "projects": {}}
    agent_config.validate_wire("manager-config-v10", {**base, "network": {"allowed_model_hosts": None}})
    agent_config.validate_wire("manager-config-v10", {**base, "network": {"allowed_gateway_origins": []}})


def test_fix04_config_defaults_null_vs_empty_and_hardened(home: Path) -> None:
    _write_user(home)
    cfg = _load(home)
    assert cfg.network.allowed_gateway_origins is None
    assert cfg.network.allowed_model_hosts is None
    assert cfg.network.allowed_model_fetchers == ("https", "huggingface", "local_file")

    _write_user(home, network={"allowed_gateway_origins": [], "allowed_model_hosts": [], "allowed_model_fetchers": []})
    cfg = _load(home)
    assert cfg.network.allowed_gateway_origins == ()
    assert cfg.network.allowed_model_hosts == ()
    assert cfg.network.allowed_model_fetchers == ()
    # Round trip keeps the explicit empty lists (they are policy, not absence).
    serialized = config._serialize_network_config(cfg.network)
    assert serialized["allowed_gateway_origins"] == [] and serialized["allowed_model_hosts"] == []
    assert serialized["allowed_model_fetchers"] == []

    _write_user(home, security_posture="hardened")
    hardened = _load(home)
    assert hardened.network.allowed_gateway_origins == ()
    assert hardened.network.allowed_model_hosts == ()


def _profile(origin: str = GW_ORIGIN) -> gateway_config.GatewayProfile:
    return gateway_config.parse_gateway_profile("corp-gw", _gateway(origin + "/llm"), posture="permissive")


def test_fix04_gateway_origin_checks_fail_closed_on_empty_list() -> None:
    profile = _profile()
    gateway_config.check_allowed_origins(profile, None)  # unrestricted
    gateway_config.check_allowed_origins(profile, (GW_ORIGIN,))  # listed
    for allowed in ((), ("https://other.corp.example",)):
        with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
            gateway_config.check_allowed_origins(profile, allowed)
        assert exc_info.value.code == "policy_widening_forbidden"


def test_fix04_catalog_origin_ceiling_null_empty_and_intersection(home: Path) -> None:
    _write_user(home)
    cfg = _load(home)
    assert catalog._effective_allowed_gateway_origins(cfg, {}) is None
    catalog._assert_origin_allowed(GW_ORIGIN, None, context="t")
    _write_user(home, network={"allowed_gateway_origins": []})
    empty_cfg = _load(home)
    assert catalog._effective_allowed_gateway_origins(empty_cfg, {}) == set()
    with pytest.raises(catalog.CatalogError) as exc_info:
        catalog._assert_origin_allowed(GW_ORIGIN, set(), context="t")
    assert exc_info.value.code == "policy_widening_forbidden"
    # A System list of [] admits nothing even when the user config is unrestricted.
    assert catalog._effective_allowed_gateway_origins(cfg, {"allowed_gateway_origins": []}) == set()
    # System and user lists intersect.
    _write_user(home, network={"allowed_gateway_origins": [GW_ORIGIN, "https://lab.corp.example"]})
    both = _load(home)
    sys_net = {"allowed_gateway_origins": [GW_ORIGIN]}
    assert catalog._effective_allowed_gateway_origins(both, sys_net) == {GW_ORIGIN}


def _no_dns(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


def test_fix04_model_hosts_and_fetchers_fail_closed_on_empty_list() -> None:
    url = "https://models.corp.example/w.gguf"
    model_fetchers.validate_remote_url(url, policy=model_fetchers.FetchPolicy(), dns_resolver=_no_dns)
    model_fetchers.validate_remote_url(
        url, policy=model_fetchers.FetchPolicy(allowed_model_hosts=("models.corp.example",)), dns_resolver=_no_dns
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_info:
        model_fetchers.validate_remote_url(
            url, policy=model_fetchers.FetchPolicy(allowed_model_hosts=()), dns_resolver=_no_dns
        )
    assert exc_info.value.code == "model_fetcher_host_disallowed"

    model_fetchers.assert_fetcher_allowed("https", model_fetchers.FetchPolicy())
    model_fetchers.assert_fetcher_allowed("local_file", model_fetchers.FetchPolicy())
    for name, policy in (
        ("https", model_fetchers.FetchPolicy(allowed_model_fetchers=())),
        ("huggingface", model_fetchers.FetchPolicy(allowed_model_fetchers=("https",))),
        ("bittorrent", model_fetchers.FetchPolicy()),
        ("custom-plugin", model_fetchers.FetchPolicy(allow_external_plugins=True)),
    ):
        with pytest.raises(model_fetchers.ModelFetcherError) as exc_info:
            model_fetchers.assert_fetcher_allowed(name, policy)
        assert exc_info.value.code == "model_fetcher_disallowed", name


def test_fix04_fetch_policy_from_config_preserves_null_and_empty(home: Path) -> None:
    _write_user(home)
    assert model_fetchers.FetchPolicy.from_config(_load(home)).allowed_model_hosts is None
    _write_user(home, network={"allowed_model_hosts": []})
    assert model_fetchers.FetchPolicy.from_config(_load(home)).allowed_model_hosts == ()


def test_fix04_cli_set_and_unset_nullable_allowlist(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["config", "set", "network.allowed_model_hosts", "[]"]) == cli.EXIT_OK
    assert _load(home).network.allowed_model_hosts == ()
    assert cli.main(["config", "set", "network.allowed_model_hosts", "null"]) == cli.EXIT_OK
    assert _load(home).network.allowed_model_hosts is None
    capsys.readouterr()
    assert cli.main(["config", "get", "network.allowed_gateway_origins", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["value"] is None


# ---------------------------------------------------------------------------
# FIX-10: system-config custody (test-mode gate, ancestor walk, fstat, Windows path)
# ---------------------------------------------------------------------------


def test_fix10_test_mode_never_trusts_pytest_current_test_env(tmp_path: Path) -> None:
    script = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "from csk import config;"
        "print(config.is_system_config_test_mode(), 'pytest' in sys.modules)"
    )
    env = {**os.environ, "PYTEST_CURRENT_TEST": "tests/x.py::t (call)", "CSK_SYSTEM_CONFIG_STRICT_CUSTODY": ""}
    proc = subprocess.run(
        [sys.executable, "-I", "-c", script, str(REPO_ROOT / "src")],
        env=env, capture_output=True, text=True, check=True, timeout=60,
    )
    assert proc.stdout.split() == ["False", "False"]
    # Positive control: in this pytest process (pytest imported) owner custody applies.
    assert "pytest" in sys.modules and config.is_system_config_test_mode() is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX ancestor ownership/mode walk")
def test_fix10_ancestor_walk_refuses_world_writable_ancestor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    outer = tmp_path / "outer"
    inner = outer / "inner"
    inner.mkdir(parents=True, mode=0o700)
    sys_file = inner / "system.json"
    sys_file.write_text(json.dumps({"schema_version": 3}), encoding="utf-8")
    sys_file.chmod(0o600)
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_file))
    assert config.verify_system_config_custody(sys_file) is True  # positive control
    outer.chmod(0o777)  # non-sticky world-writable grandparent
    try:
        with pytest.raises(config.ConfigError, match="world-writable"):
            config.verify_system_config_custody(sys_file)
        outer.chmod(0o1777)  # sticky world-writable is tolerated only in owner-custody test mode
        config.verify_system_config_custody(sys_file)
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.verify_system_config_custody(sys_file, allow_owner_custody=False)
    finally:
        outer.chmod(0o700)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="non-root POSIX strict custody")
def test_fix10_strict_mode_requires_root_owned_ancestors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sys_file = tmp_path / "system.json"
    sys_file.write_text(json.dumps({"schema_version": 3}), encoding="utf-8")
    sys_file.chmod(0o600)
    with pytest.raises(config.ConfigError, match="system_config_untrusted: System config must be owned by root"):
        config.verify_system_config_custody(sys_file, allow_owner_custody=False)
    # The top-down ancestor walk rejects world-writable /tmp AND user-owned directories in strict mode.
    with pytest.raises(config.ConfigError, match="system_config_untrusted"):
        config._verify_posix_system_config_ancestors(tmp_path, False)
    with monkeypatch.context() as mp:
        fake_stats = {
            Path("/"): os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 2, 0, 0, 0, 0, 0, 0)),
            Path("/opt"): os.stat_result((stat.S_IFDIR | 0o755, 2, 1, 2, 0, 0, 0, 0, 0, 0)),
            Path("/opt/csk-user-owned"): os.stat_result(
                (stat.S_IFDIR | 0o700, 3, 1, 2, os.geteuid(), os.getegid(), 0, 0, 0, 0)
            ),
        }
        mp.setattr(config.os, "lstat", lambda p: fake_stats[Path(p)])
        with pytest.raises(config.ConfigError, match="directory must be owned by root"):
            config._verify_posix_system_config_ancestors(Path("/opt/csk-user-owned"), False)
    # Positive control: the real root-owned chain to / is accepted in strict mode.
    config._verify_posix_system_config_ancestors(Path("/usr"), False)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink custody")
def test_fix10_ancestor_symlink_must_be_root_owned_in_strict_mode(tmp_path: Path) -> None:
    real = tmp_path / "real"
    (real / "conf").mkdir(parents=True, mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    # Owner-custody mode tolerates a user-owned link above the immediate parent.
    config._verify_posix_system_config_ancestors(link / "conf", True)
    if os.geteuid() != 0:
        # Strict mode refuses the user-owned chain (link or directory) before trusting the target.
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config._verify_posix_system_config_ancestors(link / "conf", False)
    # The immediate parent is never allowed to be a link.
    with pytest.raises(config.ConfigError, match="directory must not be a symlink"):
        config._verify_posix_system_config_ancestors(link, True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX inode swap")
def test_fix10_fstat_on_opened_descriptor_detects_swap(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sys_file = _write_system(home, {"defaults": {"harness": "claude_code"}})
    assert json.loads(config.read_system_config_bytes(sys_file)) == {
        "schema_version": 3,
        "defaults": {"harness": "claude_code"},
    }
    replacement = sys_file.with_name("replacement.json")
    replacement.write_text(json.dumps({"schema_version": 3, "defaults": {"harness": "codex_cli"}}), encoding="utf-8")
    replacement.chmod(0o600)
    real_open = os.open

    def swapping_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if Path(str(path)) == sys_file:
            os.replace(replacement, sys_file)  # swap after inspection, before open
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(config.os, "open", swapping_open)
    with pytest.raises(config.ConfigError, match="changed during custody verification"):
        config.read_system_config_bytes(sys_file)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_fix10_fstat_rejects_world_writable_descriptor(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sys_file = _write_system(home, {})
    real_fstat = os.fstat

    def widened_fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        values = list(info)
        values[0] = info.st_mode | 0o002
        return os.stat_result(values)

    config.read_system_config_bytes(sys_file)  # positive control
    monkeypatch.setattr(config.os, "fstat", widened_fstat)
    monkeypatch.setattr(config.os.path, "samestat", lambda a, b: True)
    with pytest.raises(config.ConfigError, match="must not be world-writable"):
        config.read_system_config_bytes(sys_file)


def test_fix10_windows_program_data_ignores_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import inspect

    source = inspect.getsource(config)
    assert 'os.environ.get("ProgramData"' not in source
    assert config._FOLDERID_PROGRAM_DATA == "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97"
    monkeypatch.setenv("ProgramData", str(Path("/attacker")))
    if os.name != "nt":
        # Without Win32 the resolver falls back to the fixed system default, never the environment.
        assert config._windows_program_data_folder() == Path(config._WINDOWS_PROGRAM_DATA_FALLBACK)
    else:
        assert "attacker" not in str(config._windows_program_data_folder())


def test_fix10_windows_acl_verifier_requires_admin_owner_and_no_user_writers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "config.json"
    users = "S-1-5-32-545"
    cases = {
        ("S-1-5-32-544", ("S-1-5-18", "S-1-5-32-544")): None,
        ("S-1-5-18", ()): None,
        ("S-1-5-21-1-2-3-1001", ("S-1-5-18",)): "must be owned by Administrators or SYSTEM",
        ("S-1-5-32-544", ("S-1-5-18", users)): "writable by a non-administrative principal",
    }
    for (owner, writers), expected in cases.items():
        monkeypatch.setattr(config, "_windows_owner_and_writers", lambda _p, o=owner, w=writers: (o, w))
        if expected is None:
            config._verify_windows_system_config_acl(target, "file")
        else:
            with pytest.raises(config.ConfigError, match=expected):
                config._verify_windows_system_config_acl(target, "file")


# ---------------------------------------------------------------------------
# FIX-11: frozen system-config-v2 wire schema
# ---------------------------------------------------------------------------


def test_fix11_v2_schema_matches_base_bytes_and_refuses_v3_sections(home: Path) -> None:
    base = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", "d64efe6:src/csk/agent_schemas/v1/system-config-v2.schema.json"],
        capture_output=True, check=False,
    )
    if base.returncode == 0:
        assert V2_SCHEMA.read_bytes() == base.stdout
    v2 = json.loads(V2_SCHEMA.read_text(encoding="utf-8"))
    assert "network" not in v2["properties"] and "network.route" not in v2["properties"]["locked"]["items"]["enum"]
    for doc in (
        {"schema_version": 2, "network": {"route": "gateway"}},
        {"schema_version": 2, "locked": ["defaults.harness"], "defaults": {"harness": "claude_code"}},
    ):
        Path(os.environ["CSK_SYSTEM_CONFIG"]).write_text(json.dumps(doc), encoding="utf-8")
        _write_user(home)
        with pytest.raises(config.ConfigError, match="^system-config-v2_invalid"):
            _load(home)
    # Positive controls: the same policy loads under schema 3; a pure v2 environments policy keeps schema 2.
    _write_system(home, {"locked": ["network.route"], "network": {"route": "gateway"}})
    assert _load(home).network.route == "gateway"
    Path(os.environ["CSK_SYSTEM_CONFIG"]).write_text(
        json.dumps({"schema_version": 2}), encoding="utf-8"
    )
    path = home / "config.json"
    path.write_text(json.dumps({"schema_version": 1, "skills_root": str(home / "skills"), "projects": {}}))
    assert config.load_config(path, quiet=True).schema_version == 2


# ---------------------------------------------------------------------------
# FIX-18 (config half): launch-defaults destructive bypass needs the machine grant
# ---------------------------------------------------------------------------


def test_fix18_config_set_launch_defaults_bypass_requires_machine_grant(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = "defaults.launch.claude.allow_destructive_bypass"
    rc = cli.main(["config", "set", key, "true"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_POLICY and err.startswith("policy_widening_forbidden"), err
    # Positive control: false is always permitted; true succeeds once the machine grants it.
    assert cli.main(["config", "set", key, "false"]) == cli.EXIT_OK
    assert cli.main(["config", "set", "permissions.allow_destructive_bypass", "true"]) == cli.EXIT_OK
    assert cli.main(["config", "set", key, "true"]) == cli.EXIT_OK
    capsys.readouterr()


def test_fix18_unlocked_system_false_wins_over_user_true(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write_user(home, permissions={"allow_destructive_bypass": True})
    assert config.effective_allow_destructive_bypass(_load(home)) is True  # positive control
    _write_system(home, {"permissions": {"allow_destructive_bypass": False}})
    cfg = _load(home)
    assert cfg.permissions.allow_destructive_bypass is False
    assert config.effective_allow_destructive_bypass(cfg) is False
    rc = cli.main(["config", "set", "defaults.launch.claude.allow_destructive_bypass", "true"])
    assert rc == cli.EXIT_POLICY and "policy_widening_forbidden" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# FIX-19: locked defaults.* / environments.permissions widening is refused, never overwritten
# ---------------------------------------------------------------------------


def test_fix19_locked_defaults_widening_refused(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write_system(home, {"locked": ["defaults.harness"], "defaults": {"harness": "claude_code"}})
    _write_user(home, defaults={"harness": "claude_code"})
    assert _load(home).defaults.harness == "claude_code"  # positive control: equal value
    _write_user(home, defaults={"harness": "codex_cli"})
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        config.load_config(home / "config.json", quiet=False)
    assert "is ignored" not in capsys.readouterr().err
    _write_user(home)
    rc = cli.main(["config", "set", "defaults.harness", "codex"])
    assert rc == cli.EXIT_POLICY and capsys.readouterr().err.startswith("policy_widening_forbidden")


def test_fix19_locked_environments_permissions_widening_refused(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_system(home, {"locked": ["environments.permissions"], "environments": {"permissions": {"corp": "native"}}})
    _write_user(home, environments={"permissions": {"dev": "native"}})
    assert _load(home).environments["permissions"] == {"corp": "native"}  # positive control
    _write_user(home, environments={"permissions": {"dev": "yolo"}})
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        _load(home)
    _write_user(home)
    rc = cli.main(["config", "set", "environments.permissions.dev", "yolo"])
    assert rc == cli.EXIT_POLICY and capsys.readouterr().err.startswith("policy_widening_forbidden")


# ---------------------------------------------------------------------------
# FIX-20 (merge half): intersect locked set-valued leaves; locked sensitive_egress vs direct
# ---------------------------------------------------------------------------


def test_fix20_locked_set_leaves_preserve_user_narrowing(home: Path) -> None:
    _write_system(
        home,
        {
            "locked": [
                "network.allowed_gateway_origins",
                "network.allowed_model_hosts",
                "network.allowed_model_fetchers",
                "network.local_file_allowed_roots",
            ],
            "network": {
                "allowed_gateway_origins": [GW_ORIGIN, "https://lab.corp.example"],
                "allowed_model_hosts": ["*.corp.example", "huggingface.co"],
                "allowed_model_fetchers": ["https", "huggingface"],
                "local_file_allowed_roots": [absolute("/srv/models")],
            },
        },
    )
    _write_user(home)
    cfg = _load(home)
    assert cfg.network.allowed_model_hosts == ("*.corp.example", "huggingface.co")
    _write_user(
        home,
        network={
            "allowed_gateway_origins": ["HTTPS://Gateway.Corp.Example:443"],
            "allowed_model_hosts": ["models.corp.example", "*.eu.corp.example"],
            "allowed_model_fetchers": ["HTTPS"],
            "local_file_allowed_roots": [absolute("/srv/models/team")],
        },
    )
    narrowed = _load(home)
    assert narrowed.network.allowed_gateway_origins == ("HTTPS://Gateway.Corp.Example:443",)
    assert narrowed.network.allowed_model_hosts == ("models.corp.example", "*.eu.corp.example")
    assert narrowed.network.allowed_model_fetchers == ("HTTPS",)
    assert narrowed.network.local_file_allowed_roots == (absolute("/srv/models/team"),)
    for widening in (
        {"allowed_gateway_origins": ["https://rogue.example"]},
        {"allowed_model_hosts": ["corp.example"]},
        {"allowed_model_hosts": ["*.example"]},
        {"allowed_model_hosts": None},
        {"allowed_model_fetchers": ["bittorrent"]},
        {"local_file_allowed_roots": [absolute("/srv")]},
        {"local_file_allowed_roots": [absolute("/srv/models/../other")]},
    ):
        _write_user(home, network=widening)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)


def test_fix20_locked_empty_and_null_system_allowlists(home: Path) -> None:
    _write_system(home, {"locked": ["network.allowed_model_hosts"], "network": {"allowed_model_hosts": []}})
    _write_user(home, network={"allowed_model_hosts": []})
    assert _load(home).network.allowed_model_hosts == ()
    _write_user(home, network={"allowed_model_hosts": ["models.corp.example"]})
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        _load(home)
    _write_system(home, {"locked": ["network.allowed_model_hosts"], "network": {"allowed_model_hosts": None}})
    assert _load(home).network.allowed_model_hosts == ("models.corp.example",)


def test_fix20_locked_sensitive_egress_vs_direct_is_policy_widening(home: Path) -> None:
    proj = home.parent / "repo"
    proj.mkdir()
    _write_system(home, {"locked": ["network.sensitive_egress"], "network": {"sensitive_egress": True}})
    _write_user(home, network={"route": "gateway"})
    assert _load(home).network.sensitive_egress is True  # positive control
    for sections in (
        {"network": {"route": "direct"}},
        {"projects": {"app": {"path": str(proj), "gateway": "direct"}}},
    ):
        _write_user(home, **sections)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            _load(home)
    # Unlocked System sensitive_egress is also a monotone floor -> policy_widening_forbidden.
    _write_system(home, {"network": {"sensitive_egress": True}})
    _write_user(home, network={"route": "direct"})
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        _load(home)
    # User-only sensitive_egress + direct without System floor keeps the route-conflict verdict.
    _write_system(home, {})
    _write_user(home, network={"sensitive_egress": True, "route": "direct"})
    with pytest.raises(config.ConfigError, match="^network_route_conflict"):
        _load(home)


def test_fix20_effective_report_handles_nullable_lists(home: Path) -> None:
    _write_user(home)
    report = config_cmd.effective_report()
    assert report["values"]["network"]["allowed_gateway_origins"] is None
    assert report["values"]["network"]["allowed_model_fetchers"] == ["https", "huggingface", "local_file"]
