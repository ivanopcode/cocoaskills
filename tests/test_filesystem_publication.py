from __future__ import annotations

import errno
import json
import os
import stat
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
            # R7: wide Windows volume serials are encoded as the product does.
            "root_identity": publish._identity_pairs_to_json(
                [(live.parent.parent.stat().st_dev, live.parent.parent.stat().st_ino)]),
            "ancestors": publish._identity_pairs_to_json([(live.parent.stat().st_dev, live.parent.stat().st_ino)]),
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


# Directory reparse points remain outside retained state and publication on Windows.
@pytest.mark.parametrize("site", ["retained-root", "retained-child", "publication-parent"])
def test_directory_reparse_refuses_without_writes(tmp_path, monkeypatch, site):
    from types import SimpleNamespace
    import stat

    scope = tmp_path / "global/skills"
    child = scope / "kept"
    child.mkdir(parents=True)
    flagged = scope if site == "retained-root" else child
    real_stat = Path.lstat
    def directory_reparse(path):
        info = real_stat(path)
        if path == flagged:
            return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return info
    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", directory_reparse)
        if site == "publication-parent":
            with pytest.raises(SourceError, match="without links") as failure:
                publish.preflight_live_parents((child / "target",), roots=(scope,))
            assert failure.value.code == "source_output_overlap"
        else:
            with pytest.raises(global_install.GlobalInstallError, match="Cannot inspect retained"):
                global_install._collect_retained(tmp_path, ["selected"])
    assert list(child.iterdir()) == []
    assert global_install._collect_retained(tmp_path, ["selected"]).names == {"kept"}


# U7-p10: a new project ignore file honors the caller's umask, and edits retain the old mode.
@pytest.mark.skipif(os.name == "nt", reason="POSIX mode contract")
@pytest.mark.parametrize("mask", [0o077, 0o002])
def test_ignore_create_mode_and_edit_mode(tmp_path, mask):
    import stat
    import subprocess
    import sys

    script = """
import os
import stat
from pathlib import Path
import sys
from csk import gitignore_gate
os.umask(int(sys.argv[2], 8))
gitignore_gate.append_entries(Path(sys.argv[1]), [sys.argv[3]])
"""
    path = tmp_path / ".gitignore"
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
    def append(entry):
        subprocess.run([sys.executable, "-c", script, str(path), oct(mask), entry],
                       cwd=tmp_path, env=env, check=True, timeout=20)
    append(".agents/")
    assert stat.S_IMODE(path.stat().st_mode) == 0o666 & ~mask
    path.chmod(0o640)
    append(".other/")
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert path.read_bytes() == b"# CocoaSkill\n.agents/\n.other/\n"


# U7-p11: a file blocking a parent path refuses discovery and repair, even for ambiguous ENOENT.
@pytest.mark.parametrize("ambiguous", [False, True])
def test_ignore_non_directory_ancestor_is_not_absence(tmp_path, monkeypatch, ambiguous):
    parent = tmp_path / "project"
    parent.write_bytes(b"occupied")
    root = parent / "nested"
    path = root / ".gitignore"
    original = Path.lstat

    def lstat(entry):
        if ambiguous and entry in (path, root):
            raise FileNotFoundError(errno.ENOENT, "path not found", str(entry))
        return original(entry)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", lstat)
        with pytest.raises(gitignore_gate.GitignoreError, match="Cannot read"):
            gitignore_gate.effective_mode(root, None)
        with pytest.raises(gitignore_gate.GitignoreError, match="Cannot read"):
            gitignore_gate.append_entries(path, [".agents/"])
    assert parent.read_bytes() == b"occupied"
    parent.unlink()
    assert gitignore_gate.effective_mode(root, None) == "exclude"
    root.mkdir(parents=True)
    gitignore_gate.append_entries(path, [".agents/"])
    assert gitignore_gate.effective_mode(root, None) == "gitignore"


# A concurrent initializer wins exclusive publication; both the winner and its permissions survive.
def test_skillfile_create_preserves_winner_and_permissions(tmp_path, monkeypatch):
    import stat
    from csk import manifest

    path = tmp_path / manifest.MANIFEST_NAME
    winner = b'{"schema_version":1,"skills":[{"name":"winner","tag":"v1"}]}\n'
    link = os.link

    def publish_first_then_link(source, target):
        path.write_bytes(winner)
        return link(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", publish_first_then_link)
        with pytest.raises(manifest.ManifestError, match="Cannot write Skillfile"):
            manifest.ensure_empty_manifest(tmp_path)
    assert path.read_bytes() == winner and not list(tmp_path.glob(".Skillfile.json.*"))
    mode = stat.S_IMODE(path.stat().st_mode)
    path.unlink()
    manifest.ensure_empty_manifest(tmp_path)
    assert stat.S_IMODE(path.stat().st_mode) == mode
    path.chmod(0o640)
    before = stat.S_IMODE(path.stat().st_mode)
    manifest.add_skill_decl(tmp_path, name="demo", ref_kind="tag", ref="v1")
    assert stat.S_IMODE(path.stat().st_mode) == before


# Both manager scopes refuse dangling and live Skillfile links and leave outside bytes unchanged.
@pytest.mark.parametrize("scope", ["global", "hybrid"])
@pytest.mark.parametrize("dangling", [True, False])
def test_scoped_declaration_links_refuse(tmp_path, scope, dangling):
    from csk import hybrid, manifest

    outside = tmp_path / "outside"
    expected = b'{"schema_version":1,"skills":[]}\n'
    if not dangling:
        outside.write_bytes(expected)
    home = tmp_path / "home"
    path = (global_install.global_skillfile(home) if scope == "global"
            else hybrid.hybrid_manifest_path(home))
    path.parent.mkdir(parents=True)
    _link(path, outside)
    if scope == "global":
        def edit():
            global_install.remove_decl(home, "demo")
    else:
        def edit():
            hybrid.add_hybrid_decl(home, name="demo", ref_kind="tag", ref="v1", git=None, targets=["app"])
    with pytest.raises(manifest.ManifestError, match="Cannot read Skillfile"):
        edit()
    assert path.is_symlink()
    if dangling:
        assert not outside.exists()
    else:
        assert outside.read_bytes() == expected
    path.unlink()
    if scope == "global":
        global_install.add_decl(home, name="demo", ref_kind="tag", ref="v1")
        edit()
        assert global_install.load_manifest(home).skills == []
    else:
        edit()
        assert [d.decl.name for d in hybrid.load_hybrid_decls(home)] == ["demo"]


# Overlapping CLI edits serialize the read/validate/replace sequence and publish both declarations.
def test_concurrent_project_edits_keep_both_declarations(tmp_path, csk_home, skills_root, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from conftest import make_config
    from csk import cli, config, manifest

    project = make_project(tmp_path)
    cfg = make_config(csk_home, skills_root, project, agents=["codex_cli"])
    config.save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    manifest.ensure_empty_manifest(project)
    first_edit, contended = Event(), Event()
    write_payload, try_lock = manifest._write_payload, locking._try_file_lock

    def pause_before_publish(path, data, expected):
        if [item["name"] for item in data["skills"]] == ["first"]:
            first_edit.set()
            assert contended.wait(10)
        return write_payload(path, data, expected)

    def observe_lock(fd):
        granted = try_lock(fd)
        if not granted:
            contended.set()
        return granted

    def add(name):
        return cli.main(["add", name, "--tag", "v1", "--project", "app"])

    monkeypatch.setattr(manifest, "_write_payload", pause_before_publish)
    monkeypatch.setattr(locking, "_try_file_lock", observe_lock)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(add, "first")
        assert first_edit.wait(10)
        second = pool.submit(add, "second")
        assert first.result() == cli.EXIT_OK and second.result() == cli.EXIT_OK
    assert [d.name for d in manifest.load_manifest(project).skills] == ["first", "second"]


# A blocked ancestor, including Windows-style ENOENT, cannot turn a managed declaration into an empty list.
@pytest.mark.parametrize("windows_enoent", [True, False])
def test_skillfile_blocking_ancestor_refuses(tmp_path, monkeypatch, windows_enoent):
    from csk import hybrid, manifest
    path = tmp_path / "manager" / "hybrid" / "Skillfile.json"
    blocked = tmp_path / "manager"
    blocked.write_bytes(b"owner")
    original = Path.stat
    def platform_stat(entry, *args, **kwargs):
        if windows_enoent and blocked in entry.parents:
            raise FileNotFoundError(errno.ENOENT, "path not found", str(entry))
        return original(entry, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", platform_stat)
        with pytest.raises(manifest.ManifestError, match="Cannot read Skillfile"):
            manifest._skillfile_present(path)
        with pytest.raises(manifest.ManifestError, match="Cannot read Skillfile"):
            hybrid.load_hybrid_decls(blocked)
    assert blocked.read_bytes() == b"owner"
    blocked.unlink()
    assert not manifest._skillfile_present(path) and hybrid.load_hybrid_decls(blocked) == []


def _publication_case(tmp_path, kind):
    from csk import gitignore_gate, manifest

    if kind == "manifest":
        path = manifest.ensure_empty_manifest(tmp_path)
        return path, lambda: manifest.add_skill_decl(tmp_path, name="added", ref_kind="tag", ref="v1"), manifest.ManifestError
    if kind == "gitignore":
        path = tmp_path / ".gitignore"
        path.write_bytes(b"old\n")
        return path, lambda: gitignore_gate.append_entries(path, ["new"]), gitignore_gate.GitignoreError
    path = tmp_path / ".git/info/exclude"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"old\n")
    return path, lambda: gitignore_gate.write_exclude(path, b"old\nnew\n"), gitignore_gate.ExcludeError


@pytest.mark.skipif(os.name != "posix", reason="POSIX uid and gid")
@pytest.mark.parametrize("kind", ["manifest", "gitignore", "exclude"])
@pytest.mark.parametrize("changed", ["owner", "group"])
@pytest.mark.parametrize("allowed", [True, False])
def test_project_replacement_preserves_ownership_or_refuses(tmp_path, monkeypatch, kind, changed, allowed):
    # An owner change is applied only to staging; denied ownership leaves live bytes/mode intact.
    from types import SimpleNamespace

    path, publish, error = _publication_case(tmp_path, kind)
    path.chmod(0o640)
    before = path.read_bytes()
    live = path.stat()
    original = transactions.preserve_replacement_owner
    observed = []
    assigned = []

    def check_staged(fd, uid, gid):
        observed.append((uid, gid))
        assert not os.path.samestat(os.fstat(fd), live)
        with monkeypatch.context() as patch:
            staged = SimpleNamespace(st_uid=uid + (changed == "owner"), st_gid=gid + (changed == "group"))
            patch.setattr(os, "fstat", lambda _: staged)

            def set_owner(staged_fd, staged_uid, staged_gid):
                assert staged_fd == fd
                assert (staged_uid, staged_gid) == ((uid, -1) if changed == "owner" else (-1, gid))
                assigned.append((uid, gid))
                if not allowed:
                    raise PermissionError("ownership cannot be preserved")

            patch.setattr(os, "fchown", set_owner)
            original(fd, uid, gid)

    monkeypatch.setattr(transactions, "preserve_replacement_owner", check_staged)
    entries = set(path.parent.iterdir())
    if allowed:
        publish()
        assert path.read_bytes() != before
    else:
        with pytest.raises(error, match="ownership cannot be preserved"):
            publish()
        assert path.read_bytes() == before
    after = path.stat()
    assert (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) == (live.st_uid, live.st_gid, 0o640)
    assert set(path.parent.iterdir()) == entries
    assert observed == assigned == [(live.st_uid, live.st_gid)]


@pytest.mark.parametrize("kind", ["manifest", "gitignore", "exclude"])
@pytest.mark.parametrize("fault", [True, False])
@pytest.mark.parametrize("creating", [True, False])
def test_project_parent_sync_follows_complete_publication(tmp_path, monkeypatch, kind, fault, creating):
    # A directory flush observes the complete new file; on flush refusal retries can inspect it.
    from csk import manifest

    path, publish, error = _publication_case(tmp_path, kind)
    if creating:
        path.unlink()
        if kind == "manifest":
            publish = lambda: manifest.ensure_empty_manifest(path.parent)
    before = None if creating else path.read_bytes()
    expected_entries = set(path.parent.iterdir()) | {path}
    observed = []

    def sync(directory):
        assert directory == path.parent
        assert set(directory.iterdir()) == expected_entries
        observed.append(path.read_bytes())
        if fault:
            raise OSError("flush unavailable")

    monkeypatch.setattr(transactions, "_sync_directory", sync)
    if fault:
        with pytest.raises(error, match="directory sync failed"):
            publish()
    else:
        publish()
    assert observed == [path.read_bytes()]
    assert observed[0] != before


def test_init_serializes_project_writes_before_exclude_lock(tmp_path, monkeypatch):
    # Two mutating initializers share their project lock, while config and status reads remain lazy.
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from threading import Event
    from csk import cli, gitignore_gate, manifest

    project = make_project(tmp_path, gitignore=False)
    machine = tmp_path / "fresh-home/config.json"
    monkeypatch.setenv("CSK_CONFIG", str(machine))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "no-system.json"))
    monkeypatch.chdir(project)
    assert cli.main(["config", "show"]) == cli.EXIT_OK
    cli.main(["status"])
    assert not machine.parent.exists()

    publishing = Event()
    contended = Event()
    proceed = Event()
    ensure = manifest.ensure_project_manifest
    try_lock = locking._try_file_lock
    exclude = gitignore_gate.exclude_file_lock

    def pause_first(root, *, alias, agents):
        if alias == "first":
            publishing.set()
            assert proceed.wait(12)
        return ensure(root, alias=alias, agents=agents)

    def try_contended(fd):
        acquired = try_lock(fd)
        if not acquired:
            contended.set()
        return acquired

    @contextmanager
    def checked_exclude(path):
        assert locking._STATE.projects and locking._STATE.home is None
        with exclude(path):
            yield

    monkeypatch.setattr(manifest, "ensure_project_manifest", pause_first)
    monkeypatch.setattr(locking, "_try_file_lock", try_contended)
    monkeypatch.setattr(gitignore_gate, "exclude_file_lock", checked_exclude)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(cli.main, ["init", "--alias", "first"])
        try:
            assert publishing.wait(6)
            second = pool.submit(cli.main, ["init", "--alias", "second"])
            assert contended.wait(6)
        finally:
            proceed.set()
        assert first.result(timeout=10) == second.result(timeout=10) == cli.EXIT_OK
    assert not machine.exists()
    assert json.loads((project / manifest.MANIFEST_NAME).read_bytes())["project"]["alias"] == "first"


@pytest.mark.parametrize("kind", ["manifest", "gitignore", "exclude"])
@pytest.mark.parametrize("change", [
    pytest.param("mode", marks=pytest.mark.skipif(os.name != "posix", reason="0644 to 0600 is a POSIX mode change")),
    "inode", "timestamps", "bytes",
])
def test_concurrent_project_file_revision_wins(tmp_path, monkeypatch, kind, change):
    # An external editor can change bytes or metadata during staging; the winning inode must survive intact.
    path, publish, error = _publication_case(tmp_path, kind)
    path.chmod(0o644)
    before = path.read_bytes()
    observations = []
    sync = os.fsync

    def update_live_during_stage(fd):
        if not observations and stat.S_ISREG(os.fstat(fd).st_mode):
            if change == "mode":
                path.chmod(0o600)
            elif change == "inode":
                other = path.with_name("external-edit")
                other.write_bytes(before)
                other.chmod(0o644)
                os.replace(other, path)
            elif change == "timestamps":
                metadata = path.stat()
                os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns - 2_000_000_000))
            else:
                if kind == "manifest":
                    path.write_bytes(before.replace(b'"skills": []', b'"skills": [ ]'))
                else:
                    path.write_bytes(before + b"external rule\n")
                assert path.read_bytes() != before
            observations.append((path.stat(), path.read_bytes()))
        sync(fd)

    siblings = set(path.parent.iterdir())
    with monkeypatch.context() as window:
        window.setattr(os, "fsync", update_live_during_stage)
        with pytest.raises(error, match="changed during"):
            publish()
    observed, winner = observations[0]
    saved = path.stat()
    assert os.path.samestat(saved, observed)
    assert saved.st_mode == observed.st_mode and saved.st_mtime_ns == observed.st_mtime_ns
    assert (saved.st_uid, saved.st_gid) == (observed.st_uid, observed.st_gid)
    assert path.read_bytes() == winner and set(path.parent.iterdir()) == siblings
    publish()
    assert path.read_bytes() != winner and stat.S_IMODE(path.stat().st_mode) == stat.S_IMODE(observed.st_mode)


def test_exclude_refuses_obsolete_plan_and_exclusive_creation_conflict(tmp_path, monkeypatch):
    # Neither stale plan bytes nor a newly appeared exclude gives authority to overwrite an external rule.
    path = tmp_path / ".git/info/exclude"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"new user rule\n")
    with pytest.raises(gitignore_gate.ExcludeError, match="changed during planning"):
        gitignore_gate.write_exclude(path, b"old\nmanaged\n", expected=b"old\n")
    assert path.read_bytes() == b"new user rule\n"
    path.unlink()
    link = os.link

    def winner_first(source, target):
        path.write_bytes(b"first writer\n")
        return link(source, target)

    with monkeypatch.context() as race:
        race.setattr(os, "link", winner_first)
        with pytest.raises(gitignore_gate.ExcludeError, match="Cannot publish Git info/exclude"):
            gitignore_gate.write_exclude(path, b"managed\n", expected=b"")
    assert path.read_bytes() == b"first writer\n" and set(path.parent.iterdir()) == {path}
    gitignore_gate.write_exclude(path, b"first writer\nmanaged\n", expected=b"first writer\n")
    assert path.read_bytes() == b"first writer\nmanaged\n"


@pytest.mark.parametrize("windows_rule", [False, True], ids=["posix-rule", "windows-rule"])
@pytest.mark.parametrize("field", ["device", "inode", "mode", "uid", "gid", "size", "mtime_ns", "ctime_ns"])
def test_project_replacement_witness_checks_every_attribute(tmp_path, monkeypatch, field, windows_rule):
    # An independently differing ownership, mode, identity or timestamp is enough to refuse the prior
    # generation. R4: under the Windows rule (transactions._HANDLE_CTIME_UNRELIABLE, on for os.name
    # "nt") st_ctime_ns alone is left out, because a path stat and a handle stat of one unchanged file
    # can disagree there; every other attribute still refuses. Both rules run on every platform.
    monkeypatch.setattr(transactions, "_HANDLE_CTIME_UNRELIABLE", windows_rule)
    path = tmp_path / "current"
    path.write_bytes(b"same bytes")
    current = transactions.FileRevision.from_stat(path.stat())
    assert current.still_at(path)
    stale = current._replace(**{field: getattr(current, field) + 1})
    assert stale.still_at(path) is (windows_rule and field == "ctime_ns")
    assert path.read_bytes() == b"same bytes"
