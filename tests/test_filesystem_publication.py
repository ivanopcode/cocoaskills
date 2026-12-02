from __future__ import annotations

import errno
import json
import os
from pathlib import Path

import pytest

from conftest import make_project
from csk import gitignore_gate, global_install, locking, transactions
from csk.sources import publish
from csk.sources.errors import SourceError


def _link(alias: Path, target: Path, *, directory: bool = False) -> None:
    try:
        alias.symlink_to(target, target_is_directory=directory)
    except OSError as exc:
        pytest.skip(f"symlink unavailable: {exc}")


# U7-p1: repairs refuse a linked .gitignore and preserve both the link and its target.
def test_ignore_repair_refuses_link_and_preserves_preimage(tmp_path):
    policy = tmp_path / "policy"
    policy.write_bytes(b"local\n")
    entry = tmp_path / ".gitignore"
    _link(entry, policy)
    with pytest.raises(gitignore_gate.GitignoreError, match="linked .gitignore"):
        gitignore_gate.append_entries(entry, [".agents/"])
    assert entry.is_symlink() and policy.read_bytes() == b"local\n"
    entry.unlink()
    gitignore_gate.append_entries(entry, [".agents/"])
    assert entry.read_bytes() == b"# CocoaSkill\n.agents/\n"


# U7-p2: I/O failure differs from an absent .gitignore in discovery, planning and repair.
@pytest.mark.parametrize("surface", ["discovery", "plan", "repair"])
def test_ignore_read_failure_preserves_file(tmp_path, monkeypatch, surface):
    path = tmp_path / ".gitignore"
    path.write_bytes(b"# local\n")
    original = Path.lstat

    def denied(entry, *args, **kwargs):
        if Path(entry) == path:
            raise PermissionError(errno.EACCES, "policy denied", str(path))
        return original(entry, *args, **kwargs)

    monkeypatch.setattr(gitignore_gate, "missing_entries", lambda *_: [".agents/"])
    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", denied)
        with pytest.raises(gitignore_gate.GitignoreError, match="Cannot read"):
            if surface == "discovery":
                gitignore_gate.legacy_block(tmp_path)
            elif surface == "plan":
                gitignore_gate.plan_ignored(tmp_path, [".agents/"], fix=True)
            else:
                gitignore_gate.append_entries(path, [".agents/"])
    assert path.read_bytes() == b"# local\n"
    assert gitignore_gate.plan_ignored(tmp_path, [".agents/"], fix=True) == b"# local\n# CocoaSkill\n.agents/\n"


# U7-p3: a malformed unselected marker refuses the sweep and leaves unrelated projections intact.
def test_selective_retention_requires_readable_marker(tmp_path):
    child = tmp_path / "global/skills/other"
    child.mkdir(parents=True)
    marker = child / ".csk-install.json"
    marker.write_bytes(b"{")
    tool = tmp_path / "global/bin/tool"
    tool.parent.mkdir()
    tool.write_bytes(b"published")
    with pytest.raises(global_install.GlobalInstallError, match="Cannot read retained global marker"):
        global_install._collect_retained(tmp_path, ["selected"])
    assert tool.read_bytes() == b"published" and marker.read_bytes() == b"{"
    marker.unlink()
    assert global_install._collect_retained(tmp_path, ["selected"]).names == {"other"}


# U7-p4: an uncommitted preparation can clean private staging after its project disappears.
@pytest.mark.parametrize("explicit_rollback", [False, True])
@pytest.mark.parametrize("replace_common", [False, True])
def test_missing_project_does_not_wedge_preparing_journal(tmp_path, explicit_rollback, replace_common):
    home = tmp_path / "manager"
    repository = make_project(tmp_path)
    project = repository / "project"
    project.mkdir()
    live = gitignore_gate.ignore_path(project, "exclude")
    live.parent.mkdir(exist_ok=True)
    live.write_bytes(b"untouched")
    desired = tmp_path / "desired"
    desired.write_bytes(b"new")
    target = transactions.MutableTarget(
        "mcp-gitignore", "exclude", live, desired, transactions.digest_path(live),
        publication_recheck={
            "kind": "git-common-exclude", "project": str(project),
            "root": str(live.parent.parent),
            "root_identity": [[live.parent.parent.stat().st_dev, live.parent.parent.stat().st_ino]],
            "ancestors": [[live.parent.stat().st_dev, live.parent.stat().st_ino]],
            "expected_live": transactions.digest_path(live),
        },
    )
    class Interrupted(BaseException):
        pass

    def stop(point, item):
        if point == "before_staging_entry_create":
            raise Interrupted

    engine = transactions.TransactionEngine(home, fault_hook=stop, pre_write_hook=publish.make_publication_hook())
    plan = transactions.TransactionPlan("preparation", str(project), (target,))
    with locking.ManagerHomeLock(home) as lock:
        with pytest.raises(Interrupted):
            engine.prepare(lock, plan)
        journal_file, = engine.journal_root.glob("*.json")
        project.rmdir()
        original_metadata = live.parent.parent
        if replace_common:
            original_metadata.rename(repository / "preserved.git")
            (original_metadata / "info").mkdir(parents=True)
            live.write_bytes(b"foreign")
        def recover():
            if explicit_rollback:
                engine.rollback(lock, plan.transaction_id)
            else:
                engine.recover(lock)
        if replace_common:
            with pytest.raises(transactions.TransactionIncompleteError, match="Cannot prove the Git exclude staging boundary"):
                recover()
            assert journal_file.exists() and live.read_bytes() == b"foreign"
            assert (repository / "preserved.git/info/exclude").read_bytes() == b"untouched"
        else:
            recover()
            assert not journal_file.exists() and not project.exists()
            assert live.read_bytes() == b"untouched"


# U7-p5: a filesystem alias above an admitted project is safe; a linked destination parent still refuses.
def test_preflight_keeps_checks_inside_admitted_root(tmp_path):
    canonical = tmp_path / "real"
    (canonical / "project/owned").mkdir(parents=True)
    alias = tmp_path / "alias"
    _link(alias, canonical, directory=True)
    root = alias / "project"
    accepted = root / "owned/target"
    publish.preflight_live_parents((accepted,), roots=(root,))
    assert not accepted.exists()
    _link(root / "linked", canonical, directory=True)
    with pytest.raises(SourceError, match="without links") as exc:
        publish.preflight_live_parents((root / "linked/file",), roots=(root,))
    assert exc.value.code == "source_output_overlap" and not (canonical / "file").exists()


# U7-p6: reads, initialization and edits refuse a linked Skillfile; the external bytes remain intact.
@pytest.mark.parametrize("operation", ["read", "init", "add"])
def test_skillfile_link_refuses(tmp_path, operation):
    from csk import manifest
    other = tmp_path / "other"
    other.write_bytes(b'{"schema_version":1,"skills":[]}\n')
    path = tmp_path / "Skillfile.json"
    _link(path, other)
    with pytest.raises(manifest.ManifestError, match="Cannot read Skillfile"):
        if operation == "read":
            manifest.load_manifest(tmp_path)
        elif operation == "init":
            manifest.ensure_empty_manifest(tmp_path)
        else:
            manifest.add_skill_decl(tmp_path, name="demo", ref_kind="tag", ref="v1")
    assert path.is_symlink() and other.read_bytes() == b'{"schema_version":1,"skills":[]}\n'
    path.unlink()
    assert manifest.ensure_empty_manifest(tmp_path) == path and manifest.load_manifest(tmp_path) is not None


# U7-p7: failed atomic publication and a changed preimage preserve the latest complete declaration.
@pytest.mark.parametrize("fault", ["replace", "changed"])
def test_skillfile_edit_is_atomic(tmp_path, monkeypatch, fault):
    from csk import manifest
    path = manifest.ensure_empty_manifest(tmp_path)
    original = path.read_bytes()
    replacement = original.replace(b"[]", b"[ ]")
    with monkeypatch.context() as patch:
        if fault == "replace":
            def abort(*_):
                raise OSError("publication stopped")
            patch.setattr(os, "replace", abort)
            message = "publication stopped"
        else:
            sync = os.fsync
            def update(fd):
                sync(fd)
                path.write_bytes(replacement)
            patch.setattr(os, "fsync", update)
            message = "changed during editing"
        with pytest.raises(manifest.ManifestError, match=message):
            manifest.add_skill_decl(tmp_path, name="demo", ref_kind="tag", ref="v1")
    assert path.read_bytes() == (replacement if fault == "changed" else original)
    assert list(tmp_path.glob(".Skillfile.json.*")) == []
    manifest.add_skill_decl(tmp_path, name="demo", ref_kind="tag", ref="v1")
    assert manifest.load_manifest(tmp_path).skills[0].name == "demo"

# The registered path may contain a filesystem alias above its project on a real schema-3 install.
def test_schema3_install_with_aliased_registration(tmp_path, csk_home, skills_root, monkeypatch, capsys):
    from csk import cli, config
    from conftest import make_config, write_skillfile

    tree = tmp_path / "parent"
    tree.mkdir()
    project = make_project(tree)
    alias = tmp_path / "alias"
    _link(alias, tree, directory=True)
    cfg = make_config(csk_home, skills_root, alias / project.name, agents=["codex_cli"])
    config.save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    write_skillfile(project, {"schema_version": 3, "agents": ["codex_cli"], "skills": []})
    assert cli.main(["install", "app"]) == 0, capsys.readouterr()
    assert alias.is_symlink() and (project / "Skillfile.lock.json").is_file()


# U7-p3: through the CLI, a selective run refuses before changing a retained runtime or shim.
def test_selective_install_preserves_state_after_marker_error(monkeypatch, tmp_path, skills_root, csk_home, capsys):
    from csk import cli
    from conftest import make_config
    from test_global_install_selection import _make_command_skill, _save_config, _shim, _write_global_skillfile

    cfg = make_config(csk_home, skills_root, make_project(tmp_path), agents=["codex_cli"])
    _save_config(monkeypatch, cfg)
    _make_command_skill(skills_root, "kept", "kept-tool")
    _make_command_skill(skills_root, "selected", "selected-tool")
    _write_global_skillfile(csk_home, ["kept", "selected"])
    assert cli.main(["global", "install"]) == 0
    shim = _shim(csk_home, "kept-tool")
    original_shim = shim.read_bytes()
    marker = csk_home / "global/skills/kept/.csk-install.json"
    original_marker = marker.read_bytes()
    runtime = csk_home / "runtime/kept" / json.loads(original_marker)["commit"]
    marker.write_bytes(b"{")
    capsys.readouterr()
    assert cli.main(["global", "install", "--only", "selected"]) == 1
    result = capsys.readouterr()
    assert "Cannot read retained global marker" in result.err + result.out
    assert marker.read_bytes() == b"{" and runtime.is_dir() and shim.read_bytes() == original_shim
    marker.write_bytes(original_marker)
    assert cli.main(["global", "install", "--only", "selected"]) == 0
