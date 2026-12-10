"""Round 2 audit regression tests for run, config, profiles, gc, schema, wire zip, and completion."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time
import zipfile

import pytest

from csk import (
    agent_env_validation,
    agent_run,
    cli,
    completion,
    config,
    gc,
    locking,
    snapshot,
    snapshot_retention as retention,
)
from test_agent_profiles import package
from test_agent_run import executable


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    (tmp_path / "user-home").mkdir(mode=0o700, exist_ok=True)
    return home


def _restore_tree_modes(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        d = Path(dirpath)
        try:
            d.chmod(0o700)
        except OSError:
            pass
        for name in dirnames:
            p = d / name
            if not p.is_symlink():
                try:
                    p.chmod(0o700)
                except OSError:
                    pass
        for name in filenames:
            p = d / name
            if not p.is_symlink():
                try:
                    p.chmod(0o600)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# R2-H1: environment-wire.zip workspace-trust-record-v1 includes "antigravity"
# ---------------------------------------------------------------------------

def test_r2_h1_wire_zip_workspace_trust_accepts_antigravity_and_matches_pin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    wire_path = repo_root / "src/csk/agent_schemas/environment-wire.zip"
    loose_path = repo_root / "src/csk/agent_schemas/workspace-trust-v1/workspace-trust-record-v1.schema.json"
    pin = json.loads((repo_root / "tests/fixtures/agent_vectors/PIN.json").read_text(encoding="utf-8"))

    assert hashlib.sha256(wire_path.read_bytes()).hexdigest() == pin["wire_sha256"]
    with zipfile.ZipFile(wire_path) as archive:
        zipped_bytes = archive.read("workspace-trust-v1/workspace-trust-record-v1.schema.json")
    assert zipped_bytes == loose_path.read_bytes().replace(b"\r\n", b"\n")
    schema_obj = json.loads(zipped_bytes)
    assert "antigravity" in schema_obj["properties"]["environment"]["enum"]

    grant = {
        "record": "workspace-trust-record-v1",
        "grant_id": "grant-agy-001",
        "environment": "antigravity",
        "path": "/tmp/example-workspace",
        "event": "explicit-grant",
        "operator": {"uid": "1000", "name": "operator"},
        "time": "2026-01-01T00:00:00Z",
        "reason": "verified workspace grant",
        "state": {
            "status": "active",
            "time": "2026-01-01T00:00:00Z",
            "reason": "verified workspace grant",
        },
        "state_history": [],
    }
    doc = tmp_path / "antigravity-grant.json"
    doc.write_text(json.dumps(grant), encoding="utf-8")
    agent_env_validation._contracts.cache_clear()
    agent_env_validation._validator.cache_clear()

    rc = cli.main(["env", "validate", "workspace-trust-v1/workspace-trust-record-v1.schema.json", str(doc)])
    captured = capsys.readouterr()
    assert rc == cli.EXIT_OK, captured.err

    bad_grant = {**grant, "environment": "unknown"}
    bad_doc = tmp_path / "bad-grant.json"
    bad_doc.write_text(json.dumps(bad_grant), encoding="utf-8")
    rc_bad = cli.main(["env", "validate", "workspace-trust-v1/workspace-trust-record-v1.schema.json", str(bad_doc)])
    err_bad = capsys.readouterr().err
    assert rc_bad == cli.EXIT_POLICY and "environment_document_invalid" in err_bad


# ---------------------------------------------------------------------------
# R2-H2: schema_cmd skips empty root parser key ""
# ---------------------------------------------------------------------------

def test_r2_h2_schema_list_and_show_omit_empty_phantom_command(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["schema", "list", "--json"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert "" not in payload["commands"]
    assert all(isinstance(cmd, str) and cmd for cmd in payload["commands"])
    assert "run" in payload["commands"] and "mcp" in payload["commands"]

    rc = cli.main(["schema", "show", "command:"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_USAGE and err.startswith("schema_unknown")
    assert list(isolated_home.iterdir()) == []


# ---------------------------------------------------------------------------
# R2-M3: locked permissions blocks Codex attached short flags, Claude dontAsk,
#        and -y for antigravity/muse
# ---------------------------------------------------------------------------

def test_r2_m3_native_permission_bypass_unit_checks() -> None:
    # Codex attached short flags
    assert agent_run._native_requests_permission_bypass("codex_cli", ["-anever"]) is True
    assert agent_run._native_requests_permission_bypass("codex_cli", ["-sdanger-full-access"]) is True
    assert agent_run._native_requests_permission_bypass("codex_cli", ["-a=never"]) is True
    assert agent_run._native_requests_permission_bypass("codex_cli", ["-s=danger-full-access"]) is True
    assert agent_run._native_requests_permission_bypass("codex_cli", ["-auntrusted"]) is False
    assert agent_run._native_requests_permission_bypass("codex_cli", ["-sread-only"]) is False

    # Claude --permission-mode dontAsk / =dontAsk
    assert agent_run._native_requests_permission_bypass("claude_code", ["--permission-mode", "dontAsk"]) is True
    assert agent_run._native_requests_permission_bypass("claude_code", ["--permission-mode=dontAsk"]) is True
    assert agent_run._native_requests_permission_bypass("claude_code", ["--permission-mode=dontask"]) is True
    assert agent_run._native_requests_permission_bypass("claude_code", ["--permission-mode", "plan"]) is False

    # -y for antigravity and muse (and not falsely blocking unrelated harness)
    assert agent_run._native_requests_permission_bypass("antigravity", ["-y"]) is True
    assert agent_run._native_requests_permission_bypass("muse", ["-y"]) is True
    assert agent_run._native_requests_permission_bypass("muse", ["exec", "-y"]) is True
    assert agent_run._native_requests_permission_bypass("claude_code", ["-y"]) is False


@pytest.mark.skipif(os.name != "posix", reason="managed launch_plan requires POSIX")
def test_r2_m3_locked_permissions_cli_rejects_new_bypass_forms(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools_dir), os.defpath)))
    for exe_name in ("claude", "codex", "muse", "agy"):
        executable(tmp_path, exe_name, "print('ok')\n")

    src = package(tmp_path / "role-r2m3", "locked-r2", b"Root.\n")
    assert cli.main(["profile", "install", str(src)]) == 0
    assert cli.main(["config", "set", "isolation.locked-r2.muse", "isolated"]) == 0
    assert cli.main(["config", "set", "isolation.locked-r2.antigravity", "isolated"]) == 0
    for harness in ("claude", "codex", "muse", "antigravity"):
        assert cli.main(["env", "repair", "--harness", harness, "--profile", "locked-r2"]) == 0
    capsys.readouterr()

    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 2,
            "locked": ["environments.permissions"],
            "environments": {"permissions": {"locked-r2": "native"}},
        }),
        encoding="utf-8",
    )

    for harness, native_args in (
        ("codex", ["-anever"]),
        ("codex", ["-sdanger-full-access"]),
        ("claude", ["--permission-mode", "dontAsk"]),
        ("claude", ["--permission-mode=dontAsk"]),
        ("antigravity", ["-y"]),
        ("muse", ["-y"]),
        ("muse", ["exec", "-y"]),
    ):
        rc = cli.main(["run", "--harness", harness, "--profile", "locked-r2", "--check", "--", *native_args])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY and "environment_permissions_locked" in err, (harness, native_args, rc, err)

    # Positive controls: non-bypass flags still succeed under locked native permissions.
    for harness, native_args in (
        ("codex", ["-auntrusted", "-sread-only"]),
        ("claude", ["--permission-mode", "plan"]),
    ):
        rc = cli.main(["run", "--harness", harness, "--profile", "locked-r2", "--check", "--", *native_args])
        out = capsys.readouterr()
        assert rc == cli.EXIT_OK, (harness, native_args, rc, out.err)


# ---------------------------------------------------------------------------
# R2-M4 & R2-L1: expanded --env denylist and Unicode Zl/Zp control rejection
# ---------------------------------------------------------------------------

def test_r2_m4_l1_forbidden_env_names_substrings_and_unicode_separators() -> None:
    forbidden = (
        "LESSCLOSE",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "SHINIT",
        "SOCKS_PROXY",
        "SOCKS5_PROXY",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        "BUN_TLS_REJECT_UNAUTHORIZED",
        "NETRC",
        "JDK_JAVA_OPTIONS",
        "RUSTFLAGS",
        "GODEBUG",
        "CGO_CFLAGS",
        "CC",
        "MAKEFLAGS",
        "OPENROUTER_BASE_URL",
        "OLLAMA_HOST",
        # Prefixes
        "BUN_INSTALL",
        "CGO_LDFLAGS",
        # Suffixes
        "CUSTOM_BASE_URL",
        "SERVICE_ENDPOINT",
        "CORP_PROXY",
        # Unseparated secret substrings
        "MYAPIKEY",
        "MYTOKEN",
        "APPSECRET",
        "DBPASSWORD",
        "USERPASSWD",
        "SSHPRIVATEKEY",
        "MYCREDENTIAL",
    )
    for name in forbidden:
        with pytest.raises(ValueError, match="environment_env_forbidden"):
            agent_run.parse_extra_env([f"{name}=sensitive_value"])

    # Benign names remain allowed
    allowed = agent_run.parse_extra_env([
        "MY_FLAG=1",
        "FOO=bar",
        "GOOD=ok",
        "CUSTOM_LAB_HANDLE=lab-42",
    ])
    assert allowed == {
        "MY_FLAG": "1",
        "FOO": "bar",
        "GOOD": "ok",
        "CUSTOM_LAB_HANDLE": "lab-42",
    }

    # R2-L1: Unicode line/paragraph separators (Zl \u2028, Zp \u2029) rejected
    for sep in ("\u2028", "\u2029"):
        with pytest.raises(ValueError, match="environment_env_invalid"):
            agent_run.parse_extra_env([f"MY_FLAG=before{sep}after"])


# ---------------------------------------------------------------------------
# R2-M5: dry-run vs real `csk gc` parity (a, b, c)
# ---------------------------------------------------------------------------

def test_r2_m5a_snapshot_unexpected_siblings_dry_run_matches_real_gc(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit = "1" * 40
    snap_dir = snapshot.snapshot_dir(isolated_home, "demo-src", commit)
    snap_dir.mkdir(parents=True)
    (snap_dir / "SKILL.md").write_text("# snap\n", encoding="utf-8")
    past = time.time() - 48 * 3600
    os.utime(snap_dir, (past, past))
    sibling = snap_dir.parent / "operator.txt"
    sibling.write_text("keep", encoding="utf-8")

    # Direct snapshot_retention.collect(dry_run=True) does not count protected path as removable and returns ok=False.
    report, ok = retention.collect(
        isolated_home,
        set(),
        set(),
        [],
        guard=None,
        policy=retention.Policy(),
        now_ns=time.time_ns(),
        dry_run=True,
    )
    assert ok is False
    assert report.totals["remove_entries"] == 0
    assert report.entries[0]["action"] == "retain"
    assert any("unexpected entries" in w for w in report.warnings)

    # CLI `csk gc --dry-run --json` matches real `csk gc` and writes no .lock.
    assert cli.main(["gc", "--dry-run", "--json"]) == cli.EXIT_OK
    dry = json.loads(capsys.readouterr().out)
    assert dry["snapshots_removed"] == 0
    assert dry["snapshot_sweep_complete"] is False
    assert dry["cleanup_failed"] is False
    assert any("unexpected entries" in w for w in dry["warnings"])
    assert not (isolated_home / ".lock").exists()
    assert snap_dir.is_dir() and sibling.is_file()

    # Real `csk gc` agrees on every metric and retains both snapshot and sibling.
    cfg = config.load_config(isolated_home / "config.json", quiet=True)
    real = gc.collect_runtime(cfg, isolated_home)
    assert real.snapshots_removed == 0
    assert real.snapshot_sweep_complete is False
    assert real.cleanup_failed is False
    assert snap_dir.is_dir() and sibling.is_file()

    # Positive control: removing the unexpected sibling makes dry-run and real both remove it.
    sibling.unlink()
    dry_clean = gc.collect_runtime_dry_run(cfg, isolated_home)
    assert dry_clean.snapshots_removed == 1 and dry_clean.snapshot_sweep_complete is True
    real_clean = gc.collect_runtime(cfg, isolated_home)
    assert real_clean.snapshots_removed == 1 and real_clean.snapshot_sweep_complete is True
    assert not snap_dir.exists()


def test_r2_m5b_runtime_validation_dry_run_matches_real_gc(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit = "2" * 40
    bin_name = "tool.cmd" if os.name == "nt" else "tool"
    rt = isolated_home / "runtime" / "my-tool" / commit
    (rt / "bin").mkdir(parents=True)
    (rt / "bin" / bin_name).write_text("#!/bin/sh\n", encoding="utf-8")

    # 1. Missing snapshot inventory -> RuntimeInventoryUnavailable -> cleanup_failed=True (rc=1), no .lock in dry-run.
    rc_dry = cli.main(["gc", "--dry-run", "--json"])
    dry_unavail = json.loads(capsys.readouterr().out)
    assert rc_dry == cli.EXIT_PARTIAL_FAIL
    assert dry_unavail["runtime_removed"] == 0
    assert dry_unavail["cleanup_failed"] is True
    assert any("runtime_inventory_unavailable" in w for w in dry_unavail["warnings"])
    assert any("snapshot sweep skipped" in w for w in dry_unavail["warnings"])
    assert not (isolated_home / ".lock").exists()

    # Real `csk gc` produces the exact same outcome.
    rc_real = cli.main(["gc"])
    real_err = capsys.readouterr().err
    assert rc_real == cli.EXIT_PARTIAL_FAIL
    assert "runtime_inventory_unavailable" in real_err
    assert rt.is_dir()

    # 2. Add matching snapshot + foreign entry in runtime -> RuntimeTreeModified -> policy retention (rc=0, cleanup_failed=False).
    snap_dir = snapshot.snapshot_dir(isolated_home, "my-tool", commit)
    (snap_dir / "scripts").mkdir(parents=True)
    (snap_dir / "csk-skill.json").write_text(
        json.dumps({
            "schema_version": 1,
            "commands": {"tool": {"type": "script", "unix_path": "scripts/tool", "win_path": "scripts/tool.cmd"}},
        }),
        encoding="utf-8",
    )
    (snap_dir / "scripts" / "tool").write_text("#!/bin/sh\n", encoding="utf-8")
    (snap_dir / "scripts" / "tool.cmd").write_text("@echo off\r\n", encoding="utf-8")
    foreign = rt / "foreign.txt"
    foreign.write_text("untracked", encoding="utf-8")
    (isolated_home / ".lock").unlink(missing_ok=True)

    rc_dry_mod = cli.main(["gc", "--dry-run", "--json"])
    dry_mod = json.loads(capsys.readouterr().out)
    assert rc_dry_mod == cli.EXIT_OK
    assert dry_mod["runtime_removed"] == 0
    assert dry_mod["cleanup_failed"] is False
    assert any("runtime_tree_modified" in w for w in dry_mod["warnings"])
    assert not (isolated_home / ".lock").exists()

    rc_real_mod = cli.main(["gc"])
    real_mod_err = capsys.readouterr().err
    assert rc_real_mod == cli.EXIT_OK and "runtime_tree_modified" in real_mod_err
    assert rt.is_dir()

    # 3. Positive control: removing foreign file lets both dry-run and real count/remove runtime_removed=1.
    foreign.unlink()
    (isolated_home / ".lock").unlink(missing_ok=True)
    rc_dry_ok = cli.main(["gc", "--dry-run", "--json"])
    dry_ok = json.loads(capsys.readouterr().out)
    assert rc_dry_ok == cli.EXIT_OK
    assert dry_ok["runtime_removed"] == 1
    assert dry_ok["cleanup_failed"] is False
    assert not (isolated_home / ".lock").exists()

    cfg = config.load_config(isolated_home / "config.json", quiet=True)
    real_ok = gc.collect_runtime(cfg, isolated_home)
    assert real_ok.runtime_removed == 1 and real_ok.cleanup_failed is False
    assert not rt.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX build cache sealing modes require POSIX")
def test_r2_m5c_local_builds_dry_run_enforces_sealed_mode_and_receipt(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk.builds.cache import CachePublication, make_publication_source_private
    from csk.builds.cache_posix import PosixBuildCache
    from csk.builds.metadata import (
        BuildArtifact,
        GoBuildInput,
        build_receipt,
        cache_key,
        canonical_receipt_bytes,
    )
    from csk.builds.source import BuildSourceIdentity
    from csk.builds.toolchain import GO_RELPATH, TOOLCHAIN_ALGORITHM, NativeTarget, ToolchainIdentity

    try:
        builds_root = isolated_home / "builds"
        ns_dir = builds_root / "go-v1"
        builds_root.mkdir(mode=0o700)
        ns_dir.mkdir(mode=0o700)
        past = time.time() - 48 * 3600

        # 1. Non-sealed entry (mode 0700 instead of 0500) must NOT be counted in dry-run or real GC.
        unsealed = ns_dir / ("a" * 64)
        unsealed.mkdir(mode=0o700)
        os.utime(unsealed, (past, past))

        # 2. Sealed entry (mode 0500) missing receipt must NOT be counted in dry-run or real GC.
        no_receipt = ns_dir / ("b" * 64)
        no_receipt.mkdir(mode=0o700)
        os.utime(no_receipt, (past, past))
        no_receipt.chmod(0o500)

        assert cli.main(["gc", "--dry-run", "--json"]) == cli.EXIT_OK
        dry_bad = json.loads(capsys.readouterr().out)
        assert dry_bad["builds_removed"] == 0
        assert len([w for w in dry_bad["warnings"] if "build cache retained uncertain entry" in w]) == 2
        assert not (isolated_home / ".lock").exists()
        assert not (isolated_home / ".builds-quarantine").exists()

        cfg = config.load_config(isolated_home / "config.json", quiet=True)
        real_bad = gc.collect_runtime(cfg, isolated_home)
        assert real_bad.builds_removed == 0
        assert unsealed.is_dir() and no_receipt.is_dir()

        # 3. Positive control: genuine sealed published entry older than grace IS counted in dry-run and removed by real GC.
        goos = "darwin" if platform.system() == "Darwin" else "linux"
        machine = platform.machine().lower()
        goarch, tuning = ("arm64", {"GOARM64": "v8.0"}) if machine in {"arm64", "aarch64"} else ("amd64", {"GOAMD64": "v1"})
        build_input = GoBuildInput(
            build_source=BuildSourceIdentity(
                algorithm="curator-build-source-v1",
                content_sha256="sha256:" + "d" * 64,
            ),
            build_root="build",
            command="demo-cmd",
            source_dir="build/cmd/demo-cmd",
            target=NativeTarget(goos=goos, goarch=goarch, tuning=tuning),
            toolchain=ToolchainIdentity(
                algorithm=TOOLCHAIN_ALGORITHM,
                content_sha256="sha256:" + "e" * 64,
                go_relpath=GO_RELPATH,
                go_version=f"go version go1.26.1 {goos}/{goarch}",
            ),
        )
        artifact_src = tmp_path / "demo-cmd-bin"
        artifact_bytes = b"#!/bin/sh\necho ok\n"
        artifact_src.write_bytes(artifact_bytes)
        make_publication_source_private(artifact_src)
        receipt = build_receipt(
            build_input,
            BuildArtifact(
                path=build_input.artifact_path,
                sha256="sha256:" + hashlib.sha256(artifact_bytes).hexdigest(),
                size=len(artifact_bytes),
            ),
        )
        cache = PosixBuildCache(isolated_home)
        with locking.ManagerHomeLock(isolated_home) as guard:
            cache.publish(
                CachePublication(
                    input=build_input,
                    receipt_bytes=canonical_receipt_bytes(receipt),
                    artifact_source=artifact_src,
                ),
                guard=guard,
            )
        published_dir = ns_dir / cache_key(build_input).removeprefix("sha256:")
        published_dir.chmod(0o700)
        os.utime(published_dir, (past, past))
        published_dir.chmod(0o500)
        (isolated_home / ".lock").unlink(missing_ok=True)
        shutil.rmtree(isolated_home / ".builds-quarantine", ignore_errors=True)

        assert cli.main(["gc", "--dry-run", "--json"]) == cli.EXIT_OK
        dry_good = json.loads(capsys.readouterr().out)
        assert dry_good["builds_removed"] == 1
        assert not (isolated_home / ".lock").exists()
        assert not (isolated_home / ".builds-quarantine").exists()
        assert published_dir.is_dir()

        real_good = gc.collect_runtime(cfg, isolated_home)
        assert real_good.builds_removed == 1
        assert not published_dir.exists()
        assert unsealed.is_dir() and no_receipt.is_dir()
    finally:
        _restore_tree_modes(isolated_home)


# ---------------------------------------------------------------------------
# R2-M6: config get/effective symlink safety & pre-lock validation on set/unset
# ---------------------------------------------------------------------------

def test_r2_m6_config_symlink_refusal_and_zero_lock_on_refused_set_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))

    if os.name == "posix":
        # Symlinked CSK_HOME refuses `config get` and `config effective` with rc=3 config_path_unsafe.
        real_dir = tmp_path / "real-home"
        real_dir.mkdir(mode=0o700)
        sym_home = tmp_path / "sym-home"
        sym_home.symlink_to(real_dir, target_is_directory=True)
        monkeypatch.setenv("CSK_CONFIG", str(sym_home / "config.json"))
        for argv in (["config", "get", "adapter_mode"], ["config", "effective", "--json"]):
            rc = cli.main(argv)
            err = capsys.readouterr().err
            assert rc == cli.EXIT_POLICY and "config_path_unsafe" in err, (argv, rc, err)

        # Symlinked config.json (both valid and broken) refuses `config get` and `config effective`.
        direct_home = tmp_path / "direct-home"
        direct_home.mkdir(mode=0o700)
        target_file = tmp_path / "outside.json"
        target_file.write_text('{"schema_version":1,"skills_root":"/tmp/s","projects":{}}', encoding="utf-8")
        sym_cfg = direct_home / "config.json"
        sym_cfg.symlink_to(target_file)
        monkeypatch.setenv("CSK_CONFIG", str(sym_cfg))
        for argv in (["config", "get", "adapter_mode"], ["config", "effective"]):
            rc = cli.main(argv)
            err = capsys.readouterr().err
            assert rc == cli.EXIT_POLICY and "config_path_unsafe" in err, (argv, rc, err)
        target_file.unlink()
        for argv in (["config", "get", "adapter_mode"], ["config", "effective"]):
            rc = cli.main(argv)
            err = capsys.readouterr().err
            assert rc == cli.EXIT_POLICY and "config_path_unsafe" in err, (argv, rc, err)

    # Refused scalar `config set` and missing-key `config unset` on empty CSK_HOME never create `.lock`.
    empty_home = tmp_path / "empty-home"
    empty_home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(empty_home / "config.json"))

    for argv in (
        ["config", "set", "adapter_mode", "not-a-valid-mode"],
        ["config", "set", "audit.mode", "bogus"],
        ["config", "set", "security_posture", "bogus"],
        ["config", "set", "builds.go_future_families", "bogus"],
    ):
        rc = cli.main(argv)
        capsys.readouterr()
        assert rc != cli.EXIT_OK, argv
        assert list(empty_home.iterdir()) == [], (argv, list(empty_home.iterdir()))

    for argv in (
        ["config", "unset", "preferred_locale"],
        ["config", "unset", "audit.mode"],
        ["config", "unset", "backup_retention"],
        ["config", "unset", "isolation.demo.claude_code"],
    ):
        rc = cli.main(argv)
        err = capsys.readouterr().err
        assert rc == cli.EXIT_USAGE and "config_key_not_found" in err, (argv, rc, err)
        assert list(empty_home.iterdir()) == [], (argv, list(empty_home.iterdir()))


# ---------------------------------------------------------------------------
# R2-L4: `profile rollback missing` refuses without creating .lock
# ---------------------------------------------------------------------------

@pytest.mark.skipif(os.name != "posix", reason="profiles require POSIX")
def test_r2_l4_profile_rollback_missing_creates_no_lock(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for argv in (
        ["profile", "rollback", "missing"],
        ["profile", "generations", "list", "missing"],
        ["profile", "generations", "rollback", "missing"],
    ):
        rc = cli.main(argv)
        err = capsys.readouterr().err
        assert rc == cli.EXIT_USAGE and "profile_unknown" in err, (argv, rc, err)
        assert not (isolated_home / ".lock").exists(), (argv, list(isolated_home.iterdir()))
        assert list(isolated_home.iterdir()) == []


# ---------------------------------------------------------------------------
# R2-L5: PowerShell completion skips leading global flags
# ---------------------------------------------------------------------------

def test_r2_l5_powershell_completion_skips_leading_global_flags() -> None:
    script = completion.generate_completion("powershell")
    assert "$argIndex" in script
    assert "IsNullOrEmpty($wordToComplete)" in script
    assert "-like '-*'" in script

    pwsh = shutil.which("pwsh")
    if pwsh is None:
        return
    probe = (
        script
        + "\n"
        + "$cases = @('csk ', 'csk --non-interactive ', 'csk --non-interactive project ', 'csk --non-interactive project st')\n"
        + "$out = @{}\n"
        + "foreach ($line in $cases) {\n"
        + "  $res = TabExpansion2 -inputScript $line -cursorColumn $line.Length\n"
        + "  $out[$line] = @($res.CompletionMatches | ForEach-Object { $_.CompletionText })\n"
        + "}\n"
        + "$out | ConvertTo-Json -Compress\n"
    )
    proc = subprocess.run([pwsh, "-NoProfile", "-Command", probe], capture_output=True, text=True, check=True, timeout=20)
    results = json.loads(proc.stdout)
    assert "project" in results["csk "]
    assert "project" in results["csk --non-interactive "]
    assert set(results["csk --non-interactive project "]) == set(completion.SUBCOMMANDS["project"])
    assert results["csk --non-interactive project st"] == ["status"]


# ---------------------------------------------------------------------------
# R3-L1 & R3-L5: tokenizer env vars, defense-in-depth env/mode blocks, bash/zsh completion
# ---------------------------------------------------------------------------

def test_r3_l1_tokenizer_env_allowed_and_extra_forbidden_vars_and_auto_mode_blocked() -> None:
    # Benign tokenizer variables remain allowed.
    parsed = agent_run.parse_extra_env(
        [
            "TOKENIZER_THREADS=4",
            "TOKENIZERS_PARALLELISM=false",
            "HF_TOKENIZER_CACHE=/tmp/tok",
        ]
    )
    assert parsed == {
        "TOKENIZER_THREADS": "4",
        "TOKENIZERS_PARALLELISM": "false",
        "HF_TOKENIZER_CACHE": "/tmp/tok",
    }

    # Secret/credential variants and extra dangerous vars are still blocked.
    for var in (
        "TOKENIZER_API_TOKEN",
        "TOKENIZER_SECRET",
        "CXX",
        "SUDO_ASKPASS",
        "KUBECONFIG",
        "DOCKER_HOST",
    ):
        with pytest.raises(ValueError, match="environment_env_forbidden"):
            agent_run.parse_extra_env([f"{var}=value"])

    # Claude --permission-mode auto / =auto blocked under locked permissions.
    assert agent_run._native_requests_permission_bypass("claude_code", ["--permission-mode", "auto"]) is True
    assert agent_run._native_requests_permission_bypass("claude_code", ["--permission-mode=auto"]) is True


def test_r3_l5_bash_and_zsh_completion_skip_leading_global_flags() -> None:
    bash_script = completion.generate_completion("bash")
    zsh_script = completion.generate_completion("zsh")
    bash = shutil.which("bash")
    if bash is not None:
        subprocess.run([bash, "-n"], input=bash_script, text=True, check=True, timeout=15)
        probe = (
            bash_script
            + "\nCOMP_WORDS=(csk --non-interactive project '')\nCOMP_CWORD=3\n_csk_completions\n"
            + 'printf "%s\\n" "${COMPREPLY[@]}"\n'
        )
        proc = subprocess.run([bash, "-c", probe], capture_output=True, text=True, check=True, timeout=15)
        assert set(proc.stdout.split()) == set(completion.SUBCOMMANDS["project"])

    zsh = shutil.which("zsh")
    if zsh is not None:
        subprocess.run([zsh, "-n"], input=zsh_script, text=True, check=True, timeout=15)
        assert 'while (( i < CURRENT )) && [[ "${words[$i]}" == -* ]]; do' in zsh_script
