"""Batch 4 remediation regression tests: catalogs, profiles, confined fetchers, and wire-exact digests.

Covers FIX-16, FIX-17b, FIX-37, FIX-38, FIX-39, FIX-40, FIX-41, and FIX-42
with explicit positive controls and adversarial negative controls.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from csk import agent_env, agent_profiles, agent_profiles_prepare, catalog, cli, config, installer, model_fetchers
from csk.exit_codes import EXIT_OK, EXIT_POLICY
from csk.locking import ManagerHomeLock
from csk.model_fetchers import (
    BitTorrentFetcher,
    FetchArtifactSpec,
    FetchFileSpec,
    FetchPolicy,
    HuggingFaceFetcher,
    HttpsFetcher,
    LocalFileFetcher,
    ModelCasStore,
    ModelFetcherError,
    _PinnedIpNetworkBackend,
    _bdecode,
    _stream_http_file,
    build_aria2c_argv,
    cleanup_publication_journal,
    collect_staging_and_journal_digests,
    compute_bundle_sha256,
    fetch_model_artifact,
    parse_catalog_artifact,
    validate_remote_url,
)

_POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions, symlinks, and hardlinks")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _public_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def _bencode(value: Any) -> bytes:
    if isinstance(value, int):
        return f"i{value}e".encode("ascii")
    if isinstance(value, bytes):
        return f"{len(value)}:".encode("ascii") + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return f"{len(raw)}:".encode("ascii") + raw
    if isinstance(value, list):
        return b"l" + b"".join(_bencode(v) for v in value) + b"e"
    if isinstance(value, dict):
        items = sorted(
            ((k.encode("utf-8") if isinstance(k, str) else k, v) for k, v in value.items()),
            key=lambda kv: kv[0],
        )
        return b"d" + b"".join(_bencode(k) + _bencode(v) for k, v in items) + b"e"
    raise TypeError(f"unsupported bencode type: {type(value)}")


def _run_git(cwd: Path, *args: str) -> str:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_")
    }
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _write_json(path: Path, doc: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def _make_local_profile_repo(
    repo_dir: Path,
    *,
    name: str,
    gateway_slot: str | None = None,
    gateway_mode: str | None = None,
) -> Path:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run_git(repo_dir, "init", "-q", "-b", "main")
    ctx_dir = repo_dir / "context"
    ctx_dir.mkdir(exist_ok=True)
    (ctx_dir / "root.md").write_text(f"# {name}\n", encoding="utf-8")
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "name": name,
        "version": "1.0.0",
        "context": {"modules": [{"path": "root.md"}]},
    }
    if gateway_slot is not None:
        manifest["gateway_slot"] = gateway_slot
    if gateway_mode is not None:
        manifest["gateway_mode"] = gateway_mode
    (repo_dir / "agent-context.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _run_git(repo_dir, "add", ".")
    _run_git(repo_dir, "commit", "-q", "-m", f"init {name}")
    return repo_dir


def _make_git_catalog_repo(
    repo_dir: Path,
    manifest: dict[str, Any],
    *,
    profiles: dict[str, dict[str, Any]] | None = None,
) -> Path:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run_git(repo_dir, "init", "-q", "-b", "main")
    (repo_dir / "catalog.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    for rel, pspec in (profiles or {}).items():
        pdir = repo_dir / rel
        pdir.mkdir(parents=True, exist_ok=True)
        ctx_dir = pdir / "context"
        ctx_dir.mkdir(exist_ok=True)
        (ctx_dir / "root.md").write_text(f"# {pspec['name']}\n", encoding="utf-8")
        pman: dict[str, Any] = {
            "schema_version": 2,
            "name": pspec["name"],
            "version": "1.0.0",
            "context": {"modules": [{"path": "root.md"}]},
        }
        pman.update(pspec.get("extra_manifest", {}))
        (pdir / "agent-context.json").write_text(json.dumps(pman, indent=2) + "\n", encoding="utf-8")
    _run_git(repo_dir, "add", ".")
    _run_git(repo_dir, "commit", "-q", "-m", "init catalog")
    return repo_dir


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    sys_cfg = tmp_path / "system" / "system-config.json"
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    (tmp_path / "user-home").mkdir(parents=True, exist_ok=True)
    _write_json(
        home / "config.json",
        {
            "schema_version": config.LATEST_SCHEMA_VERSION,
            "projects": {},
            "skills_root": str(home / "skills"),
            "default_agents": ["claude_code"],
        },
    )
    return home


# ===========================================================================
# FIX-17b: Registry posture runs BEFORE overlay gateway boundary validation
# ===========================================================================


def test_fix17b_registry_posture_precedes_overlay_gateway_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "mgr"
    cfg = config.default_config(home / "config.json")
    commit = "a" * 40
    member = SimpleNamespace(member={"name": "sample", "commit": commit})
    monkeypatch.setattr(agent_profiles, "graph", lambda *args: ([member], {}))

    def _refuse_outage(_cfg: Any, artifacts: Any) -> list[str]:
        assert artifacts == [f"sample@{commit}"]
        raise installer.InstallPostureError("registry_unreachable_during_install", "mirror offline")

    monkeypatch.setattr(installer, "update_registry_posture", _refuse_outage)
    with pytest.raises(agent_profiles.ProfileError) as exc_info:
        agent_profiles._resolve_and_finalize_lock(home, cfg, {}, None, updating=False)
    assert exc_info.value.code == "registry_unreachable_during_install"

    # Positive control: when registry posture succeeds, overlay gateway boundary IS enforced!
    root_pkg = SimpleNamespace(
        member={"kind": "context", "name": "root", "commit": commit},
        manifest={"schema_version": 1, "name": "root", "kind": "context"},
    )
    bad_overlay = SimpleNamespace(
        member={"kind": "context", "name": "ov", "overlay": True},
        manifest={"schema_version": 1, "name": "ov", "gateway_slot": "evil-gw"},
    )
    monkeypatch.setattr(agent_profiles, "graph", lambda *args: ([root_pkg, bad_overlay], {"root": "root", "members": []}))
    monkeypatch.setattr(installer, "update_registry_posture", lambda _cfg, _artifacts: [])
    with pytest.raises(agent_profiles.ProfileError) as exc_ov:
        agent_profiles._resolve_and_finalize_lock(home, cfg, {}, None, updating=False)
    assert exc_ov.value.code == "profile_overlay_gateway_forbidden"


# ===========================================================================
# FIX-16: Wire-exact curator-model-bundle-sha256/2 & curator-gateway-template/2
# ===========================================================================


def test_fix16_wire_exact_bundle_and_gateway_template_digests() -> None:
    # 1. curator-model-bundle-sha256/2 wire-exact vector (independently constructed JCS bytes).
    f_b = FetchFileSpec(rel_path="weights/shard.gguf", expected_size=8, expected_sha256="2" * 64)
    f_a = FetchFileSpec(rel_path="config.json", expected_size=4, expected_sha256="1" * 64)
    f_u = FetchFileSpec(rel_path="weights/vocab-\u00e9.json", expected_size=12, expected_sha256="3" * 64)

    actual = compute_bundle_sha256([f_u, f_b, f_a])
    # UTF-8 byte order: "config.json" < "weights/shard.gguf" < "weights/vocab-\xc3\xa9.json"
    # JCS key order inside each object: "bytes", "rel_path", "sha256"
    jcs_array = (
        '[{"bytes":4,"rel_path":"config.json","sha256":"' + ("1" * 64) + '"},'
        '{"bytes":8,"rel_path":"weights/shard.gguf","sha256":"' + ("2" * 64) + '"},'
        '{"bytes":12,"rel_path":"weights/vocab-\u00e9.json","sha256":"' + ("3" * 64) + '"}]'
    ).encode("utf-8")
    expected_bundle = "sha256:" + hashlib.sha256(b"curator-model-bundle-sha256/2\x00" + jcs_array).hexdigest()
    assert actual == expected_bundle
    assert compute_bundle_sha256([f_a, f_b, f_u]) == expected_bundle

    # Negative control: duplicate rel_path refused deterministically.
    with pytest.raises(ModelFetcherError) as e_dup:
        compute_bundle_sha256([f_a, FetchFileSpec(rel_path="config.json", expected_size=4, expected_sha256="9" * 64)])
    assert e_dup.value.code == "model_manifest_invalid"

    # 2. curator-gateway-template/2 wire-exact vector.
    tpl_obj = {"url": "https://gateway.corp.example", "auth": {"mode": "none"}}
    tpl_digest = catalog.compute_gateway_template_digest(tpl_obj)
    expected_tpl_jcs = b'{"auth":{"mode":"none"},"url":"https://gateway.corp.example"}'
    expected_tpl = "sha256:" + hashlib.sha256(b"curator-gateway-template/2\x00" + expected_tpl_jcs).hexdigest()
    legacy_unprefixed = "sha256:" + hashlib.sha256(expected_tpl_jcs).hexdigest()
    assert tpl_digest == expected_tpl
    assert tpl_digest != legacy_unprefixed


# ===========================================================================
# FIX-37: _install_with_binding prompts BEFORE lock and reloads cfg under lock
# ===========================================================================


@_POSIX_ONLY
def test_fix37_install_with_binding_prompts_before_lock_and_reloads_cfg(
    isolated_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    prof_repo = _make_local_profile_repo(
        tmp_path / "local-prof",
        name="bound-prof",
        gateway_slot="corp-gw",
        gateway_mode="required",
    )
    assert cli.main(["gateway", "add", "my-gw", "--url", "https://gateway.corp.example", "--auth-mode", "none"]) == EXIT_OK
    assert cli.main(["gateway", "alias", "corp-gw", "my-gw"]) == EXIT_OK
    capsys.readouterr()

    # Track whether ManagerHomeLock is currently held during resolve_gateway_slot calls!
    lock_depth = {"n": 0}
    orig_enter = ManagerHomeLock.__enter__
    orig_exit = ManagerHomeLock.__exit__

    def _tracked_enter(self: ManagerHomeLock) -> ManagerHomeLock:
        res = orig_enter(self)
        lock_depth["n"] += 1
        return res

    def _tracked_exit(self: ManagerHomeLock, *a: Any) -> Any:
        lock_depth["n"] = max(0, lock_depth["n"] - 1)
        return orig_exit(self, *a)

    monkeypatch.setattr(ManagerHomeLock, "__enter__", _tracked_enter)
    monkeypatch.setattr(ManagerHomeLock, "__exit__", _tracked_exit)

    resolve_calls: list[tuple[bool, bool, int]] = []
    orig_resolve = catalog.resolve_gateway_slot

    # Negative control: System Policy locks an incompatible gateway WHILE operator is at the prompt!
    sys_cfg_path = Path(os.environ["CSK_SYSTEM_CONFIG"])

    def _mid_prompt_lock_install(
        cfg: config.GlobalConfig,
        csk_home: Path,
        **kwargs: Any,
    ) -> catalog.GatewaySlotResolution:
        resolve_calls.append((bool(kwargs.get("commit")), bool(kwargs.get("lock_held")), lock_depth["n"]))
        if not kwargs.get("lock_held"):
            assert lock_depth["n"] == 0, "interactive slot resolution must run BEFORE ManagerHomeLock"

            def _prompt_that_races(_msg: str) -> str:
                _write_json(
                    sys_cfg_path,
                    {
                        "schema_version": 3,
                        "locked": ["network.route", "network.gateway"],
                        "network": {
                            "route": "gateway",
                            "gateway": "mdm-only",
                            "gateways": {
                                "mdm-only": {"url": "https://mdm.corp.example", "auth": {"mode": "none"}},
                            },
                        },
                    },
                )
                return "y"

            kwargs["prompt_fn"] = _prompt_that_races
        return orig_resolve(cfg, csk_home, **kwargs)

    monkeypatch.setattr(catalog, "resolve_gateway_slot", _mid_prompt_lock_install)
    rc_race = cli.main(["profile", "install", str(prof_repo), "--env", "claude_code"])
    err_race = capsys.readouterr().err
    assert rc_race == EXIT_POLICY
    assert "gateway_slot_incompatible" in err_race
    assert resolve_calls == [(False, False, 0), (False, True, 1)]
    assert not (isolated_home / "environments/profiles/bound-prof.json").exists()

    # Positive control: remove System Policy lock, confirm interactively -> commits cleanly!
    sys_cfg_path.unlink()
    resolve_calls.clear()

    def _clean_prompt_install(
        cfg: config.GlobalConfig,
        csk_home: Path,
        **kwargs: Any,
    ) -> catalog.GatewaySlotResolution:
        resolve_calls.append((bool(kwargs.get("commit")), bool(kwargs.get("lock_held")), lock_depth["n"]))
        if not kwargs.get("lock_held"):
            assert lock_depth["n"] == 0
            kwargs["prompt_fn"] = lambda _msg: "y"
        return orig_resolve(cfg, csk_home, **kwargs)

    monkeypatch.setattr(catalog, "resolve_gateway_slot", _clean_prompt_install)
    rc_ok = cli.main(["profile", "install", str(prof_repo), "--env", "claude_code", "--json"])
    out_ok = capsys.readouterr()
    assert rc_ok == EXIT_OK, out_ok.err
    assert resolve_calls == [(False, False, 0), (False, True, 1)]
    payload = json.loads(out_ok.out)
    assert payload["gateway"] == "my-gw"
    assert catalog.get_catalog_binding(isolated_home, "_direct", "bound-prof", "corp-gw") is not None
    assert config.load_config(isolated_home / "config.json", quiet=True).network.gateway_bindings["bound-prof"] == "my-gw"


# ===========================================================================
# FIX-38: Receipt cleanup, profile prepare, origin intersection, locked direct,
#         hardened local signers, Step 3b alias confirm, skill.directory, git guards
# ===========================================================================


@_POSIX_ONLY
def test_fix38_profile_remove_cleans_catalog_bindings_transactionally(
    isolated_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_git_catalog_repo(
        tmp_path / "cat",
        {
            "schema_version": 1,
            "id": "corp",
            "profiles": {
                "dev": {"path": "profiles/dev", "gateway_slot": "corp-gw", "gateway_mode": "required"},
            },
        },
        profiles={
            "profiles/dev": {
                "name": "dev",
                "extra_manifest": {"gateway_slot": "corp-gw", "gateway_mode": "required"},
            }
        },
    )
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    assert cli.main(["gateway", "add", "local-gw", "--url", "https://gateway.corp.example", "--auth-mode", "none"]) == EXIT_OK
    assert cli.main(["profile", "install", "corp/dev", "--as", "prof-a", "--bind-gateway", "corp-gw=local-gw"]) == EXIT_OK
    assert cli.main(["profile", "install", "corp/dev", "--as", "prof-b", "--bind-gateway", "corp-gw=local-gw"]) == EXIT_OK
    capsys.readouterr()

    assert catalog.get_catalog_binding(isolated_home, "corp", "prof-a", "corp-gw") is not None
    assert catalog.get_catalog_binding(isolated_home, "corp", "prof-b", "corp-gw") is not None

    # Negative control: if atomic publish_activation fails, receipt MUST NOT be removed!
    orig_pub = agent_env.publish_activation

    def _boom(*_a: Any, **_k: Any) -> None:
        raise ValueError("simulated_publish_abort")

    monkeypatch.setattr(agent_env, "publish_activation", _boom)
    assert cli.main(["profile", "remove", "prof-a"]) != EXIT_OK
    capsys.readouterr()
    assert catalog.get_catalog_binding(isolated_home, "corp", "prof-a", "corp-gw") is not None

    # Positive control: removing prof-a removes ONLY prof-a's receipt & gateway_bindings entry!
    monkeypatch.setattr(agent_env, "publish_activation", orig_pub)
    assert cli.main(["profile", "remove", "prof-a"]) == EXIT_OK
    capsys.readouterr()
    assert catalog.get_catalog_binding(isolated_home, "corp", "prof-a", "corp-gw") is None
    assert catalog.get_catalog_binding(isolated_home, "corp", "prof-b", "corp-gw") is not None
    reloaded_cfg = config.load_config(isolated_home / "config.json", quiet=True)
    assert "prof-a" not in reloaded_cfg.network.gateway_bindings
    assert reloaded_cfg.network.gateway_bindings["prof-b"] == "local-gw"


@_POSIX_ONLY
def test_fix38_prepare_routes_through_slot_di_and_publish_refuses_unbound_required(
    isolated_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    prof_repo = _make_local_profile_repo(
        tmp_path / "req-prof",
        name="req-prof",
        gateway_slot="corp-gw",
        gateway_mode="required",
    )
    cfg = config.load_config(isolated_home / "config.json", quiet=True)

    # Negative control 1: direct _publish() MUST refuse unbound required slot!
    with ManagerHomeLock(isolated_home) as lock:
        with pytest.raises(agent_profiles.ProfileError) as e_pub:
            agent_profiles._publish(isolated_home, cfg, {"path": str(prof_repo)}, None, [], held=lock)
        assert e_pub.value.code == "gateway_slot_unbound"
    assert not (isolated_home / "environments/profiles/req-prof.json").exists()

    # Negative control 2: interactive prepare() routes through resolve_gateway_slot and refuses unbound required slot!
    monkeypatch.setattr(agent_profiles_prepare, "is_non_interactive", lambda *_a, **_k: False)
    monkeypatch.setattr(catalog, "is_non_interactive", lambda *_a, **_k: False)
    prep_args = argparse.Namespace(source_or_name=str(prof_repo), non_interactive=False)
    with pytest.raises(catalog.CatalogError) as e_prep:
        agent_profiles_prepare.prepare(isolated_home, prep_args)
    assert e_prep.value.code == "gateway_slot_unbound"
    assert not (isolated_home / "environments/profiles/req-prof.json").exists()

    # Positive control: with operator alias confirmed, prepare() binds cleanly & writes receipt!
    assert cli.main(["gateway", "add", "my-gw", "--url", "https://gateway.corp.example", "--auth-mode", "none"]) == EXIT_OK
    assert cli.main(["gateway", "alias", "corp-gw", "my-gw"]) == EXIT_OK
    capsys.readouterr()
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    monkeypatch.setattr(agent_profiles_prepare, "_observation", lambda *_a, **_k: {
        "environment": "claude_code",
        "current": True,
        "login": "present",
        "next_action": "none",
    })
    rc = agent_profiles_prepare.prepare(isolated_home, prep_args)
    out = capsys.readouterr().out
    assert rc == 0, out
    loaded = agent_profiles.load_profile(isolated_home, "req-prof")
    assert loaded["gateway"] == "my-gw"
    assert catalog.get_catalog_binding(isolated_home, "_direct", "req-prof", "corp-gw") is not None


def test_fix38_origin_intersection_and_locked_direct_route(
    isolated_home: Path,
    tmp_path: Path,
) -> None:
    sys_cfg_path = Path(os.environ["CSK_SYSTEM_CONFIG"])

    # 1. Non-empty system & user allowed_gateway_origins intersect; disjoint -> empty set fails closed!
    _write_json(
        isolated_home / "config.json",
        {
            "schema_version": config.LATEST_SCHEMA_VERSION,
            "projects": {},
            "skills_root": str(isolated_home / "skills"),
            "network": {
                "allowed_gateway_origins": ["https://gw-b.corp.example"],
                "gateways": {
                    "gw-a": {"url": "https://gw-a.corp.example", "auth": {"mode": "none"}},
                    "gw-b": {"url": "https://gw-b.corp.example", "auth": {"mode": "none"}},
                },
            },
        },
    )
    _write_json(
        sys_cfg_path,
        {
            "schema_version": 3,
            "network": {"allowed_gateway_origins": ["https://gw-a.corp.example", "https://gw-b.corp.example"]},
        },
    )
    cfg = config.load_config(isolated_home / "config.json", quiet=True)
    # Positive control: gw-b is in intersection -> allowed.
    res_b = catalog.resolve_gateway_slot(
        cfg,
        isolated_home,
        catalog_id="_direct",
        profile_name="p1",
        slot="corp-gw",
        gateway_mode="required",
        bind_gateways={"corp-gw": "gw-b"},
        commit=False,
    )
    assert res_b.gateway_id == "gw-b"
    # Negative control 1: gw-a is excluded by user narrowing -> refused.
    with pytest.raises(catalog.CatalogError) as e_a:
        catalog.resolve_gateway_slot(
            cfg,
            isolated_home,
            catalog_id="_direct",
            profile_name="p1",
            slot="corp-gw",
            gateway_mode="required",
            bind_gateways={"corp-gw": "gw-a"},
            commit=False,
        )
    assert e_a.value.code == "policy_widening_forbidden"

    # Negative control 2: disjoint system vs user origins -> empty intersection fails closed on BOTH!
    _write_json(
        sys_cfg_path,
        {
            "schema_version": 3,
            "network": {"allowed_gateway_origins": ["https://gw-a.corp.example"]},
        },
    )
    for target in ("gw-a", "gw-b"):
        with pytest.raises(catalog.CatalogError) as e_disj:
            catalog.resolve_gateway_slot(
                cfg,
                isolated_home,
                catalog_id="_direct",
                profile_name="p1",
                slot="corp-gw",
                gateway_mode="required",
                bind_gateways={"corp-gw": target},
                commit=False,
            )
        assert e_disj.value.code == "policy_widening_forbidden"

    # 2. Locked network.route="direct" refuses Step 1 required slot & --bind-gateway, leaves optional unbound!
    _write_json(
        sys_cfg_path,
        {
            "schema_version": 3,
            "locked": ["network.route"],
            "network": {"route": "direct"},
        },
    )
    cfg_dir = config.load_config(isolated_home / "config.json", quiet=True)
    with pytest.raises(catalog.CatalogError) as e_req:
        catalog.resolve_gateway_slot(
            cfg_dir,
            isolated_home,
            catalog_id="_direct",
            profile_name="p-direct",
            slot="corp-gw",
            gateway_mode="required",
            commit=False,
        )
    assert e_req.value.code == "gateway_slot_incompatible"

    with pytest.raises(catalog.CatalogError) as e_bind:
        catalog.resolve_gateway_slot(
            cfg_dir,
            isolated_home,
            catalog_id="_direct",
            profile_name="p-direct",
            slot="corp-gw",
            gateway_mode="optional",
            bind_gateways={"corp-gw": "gw-b"},
            commit=False,
        )
    assert e_bind.value.code == "policy_widening_forbidden"

    res_opt = catalog.resolve_gateway_slot(
        cfg_dir,
        isolated_home,
        catalog_id="_direct",
        profile_name="p-direct",
        slot="corp-gw",
        gateway_mode="optional",
        commit=False,
    )
    assert res_opt.bound is False
    assert res_opt.source_kind == "unbound_optional"


def test_fix38_operator_alias_display_confirm_and_decline(
    isolated_home: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["gateway", "add", "my-gw", "--url", "https://gateway.corp.example", "--auth-mode", "none"]) == EXIT_OK
    assert cli.main(["gateway", "alias", "corp-gw", "my-gw"]) == EXIT_OK
    capsys.readouterr()
    cfg = config.load_config(isolated_home / "config.json", quiet=True)

    # Negative 1: non-interactive without digest refused.
    with pytest.raises(catalog.CatalogError) as e_ni:
        catalog.resolve_gateway_slot(
            cfg, isolated_home, catalog_id="_direct", profile_name="p-al", slot="corp-gw", non_interactive=True
        )
    assert e_ni.value.code == "gateway_consent_required"

    # Negative 2: interactive decline refuses without writing receipt.
    import io

    stream = io.StringIO()
    with pytest.raises(catalog.CatalogError) as e_dec:
        catalog.resolve_gateway_slot(
            cfg,
            isolated_home,
            catalog_id="_direct",
            profile_name="p-al",
            slot="corp-gw",
            prompt_fn=lambda _p: "n",
            out_stream=stream,
        )
    assert e_dec.value.code == "gateway_consent_declined"
    displayed = stream.getvalue()
    assert "corp-gw" in displayed and "my-gw" in displayed and "https://gateway.corp.example" in displayed
    assert catalog.get_catalog_binding(isolated_home, "_direct", "p-al", "corp-gw") is None

    # Negative 3: wrong confirm digest raises gateway_template_drift.
    with pytest.raises(catalog.CatalogError) as e_drift:
        catalog.resolve_gateway_slot(
            cfg,
            isolated_home,
            catalog_id="_direct",
            profile_name="p-al",
            slot="corp-gw",
            confirm_gateway_digest="sha256:" + ("0" * 64),
            non_interactive=True,
        )
    assert e_drift.value.code == "gateway_template_drift"

    # Positive control: interactive confirm "y" binds and persists receipt.
    prompts: list[str] = []
    res = catalog.resolve_gateway_slot(
        cfg,
        isolated_home,
        catalog_id="_direct",
        profile_name="p-al",
        slot="corp-gw",
        prompt_fn=lambda p: (prompts.append(p), "y")[1],
        out_stream=io.StringIO(),
    )
    assert res.bound is True and res.source_kind == "operator_alias" and res.gateway_id == "my-gw"
    assert prompts and "my-gw" in prompts[0]
    assert catalog.get_catalog_binding(isolated_home, "_direct", "p-al", "corp-gw") is not None


def test_fix38_catalog_skill_directory_fails_closed(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_git_catalog_repo(
        tmp_path / "skill-cat",
        {
            "schema_version": 1,
            "id": "corp",
            "skills": {
                "root-skill": {"git": "https://git.corp.example/skills/root.git", "tag": "v1.0.0"},
                "sub-skill": {
                    "git": "https://git.corp.example/skills/mono.git",
                    "tag": "v1.0.0",
                    "directory": "skills/linter",
                },
            },
        },
    )
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    capsys.readouterr()

    # Positive control: skill without subdirectory adds cleanly.
    assert cli.main(["global", "add", "corp/root-skill"]) == EXIT_OK
    capsys.readouterr()

    # Negative controls: skill with directory fails closed across global add, skill add, hybrid add!
    for argv in (
        ["global", "add", "corp/sub-skill"],
        ["skill", "add", "corp/sub-skill", "--global"],
        ["hybrid", "add", "corp/sub-skill", "--target", "claude_code"],
    ):
        rc = cli.main(argv)
        err = capsys.readouterr().err
        assert rc == EXIT_POLICY, argv
        assert "catalog_entry_unsupported" in err


def test_fix38_local_git_catalog_ref_cycle_depth_and_symlink_guards(
    isolated_home: Path,
    tmp_path: Path,
) -> None:
    repo = _make_git_catalog_repo(
        tmp_path / "good-cat",
        {"schema_version": 1, "id": "corp"},
    )
    cfg = config.load_config(isolated_home / "config.json", quiet=True)

    # Positive control: normal local git catalog fetches cleanly.
    snap, _, _, _, _ = catalog.fetch_catalog_snapshot(cfg, isolated_home, repo.as_uri())
    assert snap.commit

    # Negative 1: symref cycle -> CatalogError("catalog_source_invalid"), never RecursionError!
    cyc_repo = _make_git_catalog_repo(tmp_path / "cyc-cat", {"schema_version": 1, "id": "cyc"})
    (cyc_repo / ".git" / "refs" / "heads" / "a").write_text("ref: refs/heads/b\n", encoding="utf-8")
    (cyc_repo / ".git" / "refs" / "heads" / "b").write_text("ref: refs/heads/a\n", encoding="utf-8")
    (cyc_repo / ".git" / "HEAD").write_text("ref: refs/heads/a\n", encoding="utf-8")
    with pytest.raises(catalog.CatalogError) as e_cyc:
        catalog.fetch_catalog_snapshot(cfg, isolated_home, cyc_repo.as_uri())
    assert e_cyc.value.code == "catalog_source_invalid"

    # Negative 2: excessive symref chain depth > 16 -> CatalogError("catalog_source_invalid").
    deep_repo = _make_git_catalog_repo(tmp_path / "deep-cat", {"schema_version": 1, "id": "deep"})
    for idx in range(20):
        (deep_repo / ".git" / "refs" / "heads" / f"r{idx}").write_text(
            f"ref: refs/heads/r{idx + 1}\n", encoding="utf-8"
        )
    (deep_repo / ".git" / "HEAD").write_text("ref: refs/heads/r0\n", encoding="utf-8")
    with pytest.raises(catalog.CatalogError) as e_deep:
        catalog.fetch_catalog_snapshot(cfg, isolated_home, deep_repo.as_uri())
    assert e_deep.value.code == "catalog_source_invalid"

    # Negative 3 (POSIX): symlink inside .git/refs/heads or .tree-old backup refused!
    if os.name == "posix":
        sym_repo = _make_git_catalog_repo(tmp_path / "sym-cat", {"schema_version": 1, "id": "sym"})
        outside_ref = tmp_path / "outside-ref"
        outside_ref.write_text(snap.commit + "\n", encoding="utf-8")
        main_ref = sym_repo / ".git" / "refs" / "heads" / "main"
        main_ref.unlink()
        os.symlink(outside_ref, main_ref)
        with pytest.raises(catalog.CatalogError) as e_sym:
            catalog.fetch_catalog_snapshot(cfg, isolated_home, sym_repo.as_uri())
        assert e_sym.value.code == "catalog_source_invalid"

        # Symlinked .tree-old backup inside catalog store refused fail-closed!
        cdir = isolated_home / "catalogs" / "corp"
        cdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.symlink(tmp_path, cdir / ".tree-old")
        with pytest.raises(catalog.CatalogError) as e_bak:
            catalog._write_snapshot_tree_atomic(cdir, snap)
        assert e_bak.value.code == "catalog_store_untrusted"


# ===========================================================================
# FIX-39: DNS-rebinding IP pinning, host validation, --fetcher, HF hardening
# ===========================================================================


def test_fix39_validate_remote_url_returns_ips_and_pins_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = FetchPolicy(allowed_model_hosts=("models.corp.example", "xn--bcher-kva.example"))

    # Positive control: returns (parsed, resolved_ips) and normalizes IDNA!
    parsed, ips = validate_remote_url("https://models.corp.example/w.gguf", policy=policy, dns_resolver=_public_dns)
    assert parsed.hostname == "models.corp.example"
    assert ips == ("93.184.216.34",)

    _, idna_ips = validate_remote_url("https://b\u00fccher.example/w.gguf", policy=policy, dns_resolver=_public_dns)
    assert idna_ips == ("93.184.216.34",)

    # Negative controls: backslashes and non-IDNA/malformed hosts rejected.
    for bad_url in (
        "https://models.corp.example\\evil.gguf",
        "https://evil.com\\@models.corp.example/w.gguf",
        "https://bad_host.example/w.gguf",
        "https://foo..bar.example/w.gguf",
    ):
        with pytest.raises(ModelFetcherError) as e_bad:
            validate_remote_url(bad_url, policy=FetchPolicy(), dns_resolver=_public_dns)
        assert e_bad.value.code == "model_manifest_invalid"

    # Pinned-IP network backend dials vetted IP, preserves SNI host, and verifies server_addr!
    backend = _PinnedIpNetworkBackend()
    backend.set_hop("models.corp.example", 443, ["93.184.216.34"])

    dialed_targets: list[tuple[str, int]] = []

    class _FakeStream:
        def __init__(self, server_addr: tuple[str, int]) -> None:
            self._server_addr = server_addr
            self.closed = False

        def get_extra_info(self, info: str) -> Any:
            if info == "server_addr":
                return self._server_addr
            return None

        def close(self) -> None:
            self.closed = True

    fake_public_stream = _FakeStream(("93.184.216.34", 443))

    def _fake_super_connect(
        self: Any, host: str, port: int, **_kwargs: Any
    ) -> Any:
        dialed_targets.append((host, port))
        return fake_public_stream

    monkeypatch.setattr("httpcore.SyncBackend.connect_tcp", _fake_super_connect)
    stream = backend.connect_tcp("models.corp.example", 443)
    assert stream is fake_public_stream
    # Crucial: super().connect_tcp was dialed with the VETTED IP, NOT the hostname!
    assert dialed_targets == [("93.184.216.34", 443)]

    # Negative 1: unpinned host refused without dialing!
    with pytest.raises(ModelFetcherError) as e_unpinned:
        backend.connect_tcp("other.corp.example", 443)
    assert e_unpinned.value.code == "model_fetcher_ssrf_blocked"
    assert len(dialed_targets) == 1

    # Negative 2: connected peer server_addr is loopback/metadata -> closes stream & refuses SSRF!
    evil_stream = _FakeStream(("127.0.0.1", 443))
    monkeypatch.setattr("httpcore.SyncBackend.connect_tcp", lambda *_a, **_k: evil_stream)
    with pytest.raises(ModelFetcherError) as e_peer:
        backend.connect_tcp("models.corp.example", 443)
    assert e_peer.value.code == "model_fetcher_ssrf_blocked"
    assert evil_stream.closed is True

    # Negative 3: _stream_http_file also verifies response.extensions['network_stream'] server_addr!
    def _ssrf_ext_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b"ok",
            extensions={"network_stream": _FakeStream(("169.254.169.254", 443))},
        )

    with pytest.raises(ModelFetcherError) as e_ext:
        _stream_http_file(
            initial_url="https://models.corp.example/w.gguf",
            target_path=tmp_path / "w.gguf",
            expected_size=2,
            policy=policy,
            transport=httpx.MockTransport(_ssrf_ext_handler),
            dns_resolver=_public_dns,
        )
    assert e_ext.value.code == "model_fetcher_ssrf_blocked"


def test_fix39_parse_catalog_artifact_respects_explicit_fetcher() -> None:
    raw = {
        "fetcher": "bittorrent",
        "source": "https://models.corp.example/w.gguf",
        "rel_path": "w.gguf",
        "expected_size": 4,
        "expected_sha256": "a" * 64,
    }
    assert parse_catalog_artifact(raw).fetcher == "bittorrent"
    assert parse_catalog_artifact(raw, default_fetcher="https").fetcher == "https"


def test_fix39_hf_fetcher_rejects_queries_traversal_and_cross_origin_auth(tmp_path: Path) -> None:
    commit = "a" * 40
    payload = b"hf-model-bytes"
    sha = _sha256(payload)
    csk_home = tmp_path / "home"
    policy = FetchPolicy(allowed_model_hosts=("huggingface.co", "mirror.corp.example"))

    # Negative 1: queries, %2e/%2f/%5c, and dot-segments rejected!
    bad_urls = [
        (f"https://huggingface.co/org/model/resolve/{commit}/m.gguf?download=true", "model_manifest_invalid"),
        (f"https://huggingface.co/org/model/resolve/{commit}/%2e%2e/secret.gguf", "model_staging_unsafe"),
        (f"https://huggingface.co/org/model/resolve/{commit}/sub%2Ffile.gguf", "model_staging_unsafe"),
        (f"https://huggingface.co/org/model/resolve/{commit}/sub%5Cfile.gguf", "model_staging_unsafe"),
        (f"https://huggingface.co/org/model/resolve/{commit}/../secret.gguf", "model_staging_unsafe"),
        (f"https://huggingface.co/org/model/resolve/{commit}/./m.gguf", "model_staging_unsafe"),
        (f"https://huggingface.co/org/model/resolve/{commit}/CON", "model_staging_unsafe"),
    ]
    for bad_url, expected_code in bad_urls:
        spec = FetchArtifactSpec.single(
            fetcher="huggingface",
            source=bad_url,
            rel_path="m.gguf",
            expected_size=len(payload),
            expected_sha256=sha,
        )
        with pytest.raises(ModelFetcherError) as exc_info:
            HuggingFaceFetcher.resolve_pinned_file_url(spec, spec.files[0])
        assert exc_info.value.code == expected_code, bad_url

    # Cross-origin fspec.url MUST NOT receive auth_token; same-origin DOES receive auth_token!
    seen_auth: list[tuple[str, str | None]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append((str(request.url), request.headers.get("authorization")))
        return httpx.Response(200, content=payload)

    hf = HuggingFaceFetcher(transport=httpx.MockTransport(_handler), dns_resolver=_public_dns)
    bundle_spec = FetchArtifactSpec(
        fetcher="huggingface",
        source=f"https://huggingface.co/org/model",
        revision=commit,
        auth_token="hf_secret_123",
        files=(
            FetchFileSpec(
                rel_path="same.gguf",
                expected_size=len(payload),
                expected_sha256=sha,
                url=f"https://huggingface.co/org/model/resolve/{commit}/same.gguf",
            ),
            FetchFileSpec(
                rel_path="cross.gguf",
                expected_size=len(payload),
                expected_sha256=sha,
                url=f"https://mirror.corp.example/org/model/resolve/{commit}/cross.gguf",
            ),
        ),
    )
    res = fetch_model_artifact(bundle_spec, csk_home=csk_home, policy=policy, fetcher=hf)
    assert len(res.blobs) == 2
    assert seen_auth[0] == (f"https://huggingface.co/org/model/resolve/{commit}/same.gguf", "Bearer hf_secret_123")
    assert seen_auth[1] == (f"https://mirror.corp.example/org/model/resolve/{commit}/cross.gguf", None)


# ===========================================================================
# FIX-40: LocalFileFetcher dir_fd + O_NOFOLLOW confinement, hardlink & tilde
# ===========================================================================


def test_fix40_local_file_fetcher_confinement_tilde_dotdot_symlink_hardlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "u-home"
    allowed = fake_home / "models"
    nested = allowed / "bundle" / "sub"
    outside = tmp_path / "outside"
    nested.mkdir(parents=True)
    outside.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    if os.name == "nt":
        monkeypatch.setenv("USERPROFILE", str(fake_home))

    payload = b"confined-local-model-payload"
    good_file = nested / "weights.gguf"
    good_file.write_bytes(payload)
    outside_file = outside / "secret.gguf"
    outside_file.write_bytes(payload)
    csk_home = tmp_path / "csk"

    # Positive control: tilde expansion works consistently in BOTH source and local_file_allowed_roots!
    tilde_policy = FetchPolicy(local_file_allowed_roots=("~/models",))
    ok_spec = FetchArtifactSpec.single(
        fetcher="local_file",
        source="~/models/bundle/sub/weights.gguf",
        rel_path="weights.gguf",
        expected_size=len(payload),
        expected_sha256=_sha256(payload),
    )
    res = fetch_model_artifact(ok_spec, csk_home=csk_home, policy=tilde_policy)
    assert res.primary_blob_path.read_bytes() == payload

    # Negative 1: '..' traversal component refused with model_staging_unsafe!
    dotdot_spec = FetchArtifactSpec.single(
        fetcher="local_file",
        source=f"{allowed}/bundle/../bundle/sub/weights.gguf",
        rel_path="weights.gguf",
        expected_size=len(payload),
        expected_sha256=_sha256(payload),
    )
    with pytest.raises(ModelFetcherError) as e_dd:
        fetch_model_artifact(dotdot_spec, csk_home=csk_home, policy=tilde_policy, reuse_cas=False)
    assert e_dd.value.code == "model_staging_unsafe"

    if os.name == "posix":
        # Negative 2: intermediate directory symlink refused with model_staging_unsafe!
        sym_dir = allowed / "sym-escape"
        os.symlink(outside, sym_dir)
        sym_dir_spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source=str(sym_dir / "secret.gguf"),
            rel_path="weights.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_symdir:
            fetch_model_artifact(sym_dir_spec, csk_home=csk_home, policy=tilde_policy, reuse_cas=False)
        assert e_symdir.value.code == "model_staging_unsafe"

        # Negative 3: hardlinked file (st_nlink > 1) refused with model_staging_unsafe!
        hl_file = allowed / "hardlink.gguf"
        os.link(outside_file, hl_file)
        hl_spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source=str(hl_file),
            rel_path="weights.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_hl:
            fetch_model_artifact(hl_spec, csk_home=csk_home, policy=tilde_policy, reuse_cas=False)
        assert e_hl.value.code == "model_staging_unsafe"

        # Negative 4: non-regular FIFO refused with model_staging_unsafe!
        fifo_path = allowed / "pipe.gguf"
        os.mkfifo(fifo_path)
        fifo_spec = FetchArtifactSpec.single(
            fetcher="local_file",
            source=str(fifo_path),
            rel_path="weights.gguf",
            expected_size=len(payload),
            expected_sha256=_sha256(payload),
        )
        with pytest.raises(ModelFetcherError) as e_fifo:
            fetch_model_artifact(fifo_spec, csk_home=csk_home, policy=tilde_policy, reuse_cas=False)
        assert e_fifo.value.code == "model_staging_unsafe"


# ===========================================================================
# FIX-41: BitTorrentFetcher strict BEP 3, UTF-8/v2/length, confinement & quota kill
# ===========================================================================


def test_fix41_bdecode_strict_bep3() -> None:
    # Positive controls: canonical ints, sorted dict, nesting depth == 64.
    assert _bdecode(b"i0e") == 0
    assert _bdecode(b"i-42e") == -42
    assert _bdecode(b"d1:ai1e1:bi2ee") == {b"a": 1, b"b": 2}
    depth64 = (b"l" * 64) + (b"e" * 64)
    assert isinstance(_bdecode(depth64), list)

    # Negative controls: unsorted keys, duplicate keys, non-canonical ints/lengths, depth > 64.
    for bad_payload in (
        b"d1:bi1e1:ai2ee",  # unsorted keys
        b"d1:ai1e1:ai2ee",  # duplicate keys
        b"i-0e",
        b"i01e",
        b"i-01e",
        b"i+1e",
        b"01:a",
        (b"l" * 65) + (b"e" * 65),  # depth 65 > 64
    ):
        with pytest.raises(ModelFetcherError) as exc_info:
            _bdecode(bad_payload)
        assert exc_info.value.code == "model_manifest_invalid", bad_payload


def test_fix41_torrent_utf8_v2_nodes_lengths_confinement_and_private_copy(tmp_path: Path) -> None:
    csk_home = tmp_path / "home"
    allowed_dir = tmp_path / "torrents"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()
    payload = b"verified-torrent-payload"
    sha = _sha256(payload)
    seen_argvs: list[list[str]] = []
    seen_torrent_modes: list[int] = []

    def _fake_runner(argv: Any, _env: Any, _timeout: float) -> subprocess.CompletedProcess[str]:
        argv_list = list(argv)
        seen_argvs.append(argv_list)
        # Verify the private 0600 temp .torrent file passed after '--'!
        dash_idx = argv_list.index("--")
        src_arg = Path(argv_list[dash_idx + 1])
        assert src_arg.exists()
        if os.name == "posix":
            seen_torrent_modes.append(stat.S_IMODE(src_arg.lstat().st_mode))
        staging_dir = Path(argv_list[argv_list.index("--dir") + 1])
        (staging_dir / "model.gguf").write_bytes(payload)
        return subprocess.CompletedProcess(argv_list, 0, "", "")

    bt = BitTorrentFetcher(
        aria2c_bin="/usr/bin/aria2c",
        dns_resolver=_public_dns,
        runner=_fake_runner,
        port_picker=lambda: 54321,
    )
    policy = FetchPolicy(
        allowed_model_fetchers=("bittorrent",),
        allowed_model_hosts=("tracker.corp.example",),
        local_file_allowed_roots=(str(allowed_dir),),
        quota_bytes=1024,
    )

    def _write_torrent(path: Path, doc: dict[str, Any]) -> FetchArtifactSpec:
        path.write_bytes(_bencode(doc))
        return FetchArtifactSpec.single(
            fetcher="bittorrent",
            source=str(path),
            rel_path="model.gguf",
            expected_size=len(payload),
            expected_sha256=sha,
        )

    # Negative 1: name.utf-8 traversal -> model_staging_unsafe (0 spawns).
    spec_nutf8 = _write_torrent(
        allowed_dir / "nutf8.torrent",
        {
            "announce": "https://tracker.corp.example/announce",
            "info": {"name": "model.gguf", "name.utf-8": "../evil.gguf", "length": len(payload)},
        },
    )
    with pytest.raises(ModelFetcherError) as e1:
        fetch_model_artifact(spec_nutf8, csk_home=csk_home, policy=policy, fetcher=bt)
    assert e1.value.code == "model_staging_unsafe"

    # Negative 2: path.utf-8 traversal -> model_staging_unsafe (0 spawns).
    spec_putf8 = _write_torrent(
        allowed_dir / "putf8.torrent",
        {
            "announce": "https://tracker.corp.example/announce",
            "info": {
                "name": "bundle",
                "files": [
                    {"length": len(payload), "path": ["model.gguf"], "path.utf-8": ["..", "evil.gguf"]}
                ],
            },
        },
    )
    with pytest.raises(ModelFetcherError) as e2:
        fetch_model_artifact(spec_putf8, csk_home=csk_home, policy=policy, fetcher=bt)
    assert e2.value.code == "model_staging_unsafe"

    # Negative 3: v2 file tree & DHT nodes -> model_fetcher_disallowed (0 spawns).
    for idx, bad_doc in enumerate(
        (
            {
                "announce": "https://tracker.corp.example/announce",
                "info": {"name": "model.gguf", "meta version": 2, "file tree": {}, "length": len(payload)},
            },
            {
                "announce": "https://tracker.corp.example/announce",
                "nodes": [["127.0.0.1", 6881]],
                "info": {"name": "model.gguf", "length": len(payload)},
            },
        )
    ):
        spec_bad = _write_torrent(allowed_dir / f"v2-{idx}.torrent", bad_doc)
        with pytest.raises(ModelFetcherError) as e_v2:
            fetch_model_artifact(spec_bad, csk_home=csk_home, policy=policy, fetcher=bt)
        assert e_v2.value.code == "model_fetcher_disallowed"

    # Negative 4: declared info.length exceeding quota_bytes -> model_quota_exceeded pre-spawn!
    spec_q = _write_torrent(
        allowed_dir / "quota.torrent",
        {
            "announce": "https://tracker.corp.example/announce",
            "info": {"name": "model.gguf", "length": 4096},
        },
    )
    with pytest.raises(ModelFetcherError) as e_q:
        fetch_model_artifact(spec_q, csk_home=csk_home, policy=policy, fetcher=bt)
    assert e_q.value.code == "model_quota_exceeded"

    # Negative 5: declared info.length mismatching expected_size -> model_digest_mismatch pre-spawn!
    spec_len = _write_torrent(
        allowed_dir / "mismatch.torrent",
        {
            "announce": "https://tracker.corp.example/announce",
            "info": {"name": "model.gguf", "length": len(payload) + 10},
        },
    )
    with pytest.raises(ModelFetcherError) as e_len:
        fetch_model_artifact(spec_len, csk_home=csk_home, policy=policy, fetcher=bt)
    assert e_len.value.code == "model_digest_mismatch"

    # Negative 6: .torrent outside local_file_allowed_roots -> model_fetcher_disallowed!
    spec_out = _write_torrent(
        outside_dir / "outside.torrent",
        {
            "announce": "https://tracker.corp.example/announce",
            "info": {"name": "model.gguf", "length": len(payload)},
        },
    )
    with pytest.raises(ModelFetcherError) as e_out:
        fetch_model_artifact(spec_out, csk_home=csk_home, policy=policy, fetcher=bt)
    assert e_out.value.code == "model_fetcher_disallowed"
    assert seen_argvs == []

    # Positive control: valid .torrent passes private 0600 temp file after '--' and cleans up temp file!
    orig_torrent = allowed_dir / "good.torrent"
    spec_ok = _write_torrent(
        orig_torrent,
        {
            "announce": "https://tracker.corp.example/announce",
            "info": {"name": "model.gguf", "length": len(payload)},
        },
    )
    res = fetch_model_artifact(spec_ok, csk_home=csk_home, policy=policy, fetcher=bt)
    assert res.primary_blob_path.read_bytes() == payload
    assert len(seen_argvs) == 1
    argv = seen_argvs[0]
    assert "--no-netrc=true" in argv
    assert "--follow-metalink=false" in argv
    dash_idx = argv.index("--")
    passed_torrent = Path(argv[dash_idx + 1])
    assert passed_torrent != orig_torrent
    assert not passed_torrent.exists(), "private temp .torrent must be deleted after fetch()"
    if os.name == "posix":
        assert seen_torrent_modes == [0o600]


@_POSIX_ONLY
def test_fix41_monitored_popen_kills_and_wipes_on_quota_overrun(tmp_path: Path) -> None:
    csk_home = tmp_path / "home"
    payload = b"small-valid-bt-payload"
    sha = _sha256(payload)
    magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=https%3A%2F%2Ftracker.corp.example%2Fannounce"

    # Fake aria2c binary (real subprocess!) that writes 32 KiB into staging and hangs 30s.
    overrun_bin = tmp_path / "fake-aria2c-overrun"
    overrun_bin.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys, time\n"
        "d = pathlib.Path(sys.argv[sys.argv.index('--dir') + 1])\n"
        "(d / 'model.gguf').write_bytes(b'X' * 32768)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    os.chmod(overrun_bin, 0o755)

    bt_overrun = BitTorrentFetcher(
        aria2c_bin=str(overrun_bin),
        dns_resolver=_public_dns,
        port_picker=lambda: 54322,
    )
    spec = FetchArtifactSpec.single(
        fetcher="bittorrent",
        source=magnet,
        rel_path="model.gguf",
        expected_size=len(payload),
        expected_sha256=sha,
    )
    policy = FetchPolicy(
        allowed_model_fetchers=("bittorrent",),
        allowed_model_hosts=("tracker.corp.example",),
        quota_bytes=4096,
        timeout_seconds=15.0,
    )

    t0 = time.monotonic()
    with pytest.raises(ModelFetcherError) as exc_info:
        fetch_model_artifact(spec, csk_home=csk_home, policy=policy, fetcher=bt_overrun)
    elapsed = time.monotonic() - t0
    assert exc_info.value.code == "model_quota_exceeded"
    assert elapsed < 5.0, f"monitored Popen must kill overrun child promptly, took {elapsed:.2f}s"
    assert list((csk_home / "models" / "staging").iterdir()) == []

    # Positive control: real Popen subprocess writing exact payload succeeds cleanly!
    ok_bin = tmp_path / "fake-aria2c-ok"
    ok_bin.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys\n"
        "d = pathlib.Path(sys.argv[sys.argv.index('--dir') + 1])\n"
        f"(d / 'model.gguf').write_bytes({payload!r})\n",
        encoding="utf-8",
    )
    os.chmod(ok_bin, 0o755)
    bt_ok = BitTorrentFetcher(
        aria2c_bin=str(ok_bin),
        dns_resolver=_public_dns,
        port_picker=lambda: 54323,
    )
    res_ok = fetch_model_artifact(spec, csk_home=csk_home, policy=policy, fetcher=bt_ok)
    assert res_ok.primary_blob_path.read_bytes() == payload


# ===========================================================================
# FIX-42: CAS-reuse emits Root 5 publication journal when keep_journal=True
# ===========================================================================


def test_fix42_cas_reuse_emits_root5_journal_and_cleans_on_miss(tmp_path: Path) -> None:
    csk_home = tmp_path / "home"
    src_root = tmp_path / "src"
    src_root.mkdir()
    payload = b"cas-reuse-journal-payload"
    src_file = src_root / "m.gguf"
    src_file.write_bytes(payload)
    sha = _sha256(payload)
    spec = FetchArtifactSpec.single(
        fetcher="local_file",
        source=str(src_file),
        rel_path="m.gguf",
        expected_size=len(payload),
        expected_sha256=sha,
    )
    policy = FetchPolicy(local_file_allowed_roots=(str(src_root),))

    # First fetch populates CAS; journal cleaned up when keep_journal=False.
    res1 = fetch_model_artifact(spec, csk_home=csk_home, policy=policy, keep_journal=False)
    assert res1.reused_from_cas is False
    assert res1.journal_path is None
    assert list((csk_home / "models" / "journals").iterdir()) == []

    # Positive control: CAS reuse with keep_journal=True emits Root 5 journal protecting digest!
    class _NeverCalled:
        name = "local_file"

        def fetch(self, *_a: Any) -> None:
            raise AssertionError("fetcher must not be called on CAS hit")

    res2 = fetch_model_artifact(
        spec, csk_home=csk_home, policy=policy, fetcher=_NeverCalled(), reuse_cas=True, keep_journal=True
    )
    assert res2.reused_from_cas is True
    assert res2.journal_path is not None and res2.journal_path.exists()
    assert res2.journal_path.parent == csk_home / "models" / "journals"
    if os.name == "posix":
        assert stat.S_IMODE(res2.journal_path.lstat().st_mode) == 0o600
    jdoc = json.loads(res2.journal_path.read_text(encoding="utf-8"))
    assert jdoc["status"] == "reusing"
    assert jdoc["digests"] == [sha]
    assert sha in collect_staging_and_journal_digests(csk_home)
    cleanup_publication_journal(res2.journal_path)
    assert sha not in collect_staging_and_journal_digests(csk_home)

    # Negative control 1: keep_journal=False on CAS reuse emits no journal.
    res3 = fetch_model_artifact(
        spec, csk_home=csk_home, policy=policy, fetcher=_NeverCalled(), reuse_cas=True, keep_journal=False
    )
    assert res3.reused_from_cas is True
    assert res3.journal_path is None
    assert list((csk_home / "models" / "journals").iterdir()) == []

    # Negative control 2: tampered CAS blob misses cleanly and leaves zero stale reuse journals!
    store = ModelCasStore(csk_home)
    res1.primary_blob_path.write_bytes(b"X" * len(payload))
    assert store.lookup_verified_artifact(spec, keep_journal=True) is None
    assert list((csk_home / "models" / "journals").iterdir()) == []
