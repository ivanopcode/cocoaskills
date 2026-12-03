from __future__ import annotations

import json
import os
import shutil
import stat

import pytest

from conftest import make_config, make_project, make_skill_repo, write_skillfile

from csk import gc, installer


def test_runtime_gc_keeps_referenced_runtime_across_projects(tmp_path, skills_root, csk_home):
    project1 = make_project(tmp_path, "p1")
    project2 = make_project(tmp_path, "p2")
    make_skill_repo(
        skills_root,
        "skill-tool",
        {
            "csk-skill.json": json.dumps(
                {
                    "schema_version": 1,
                    "commands": {
                        "tool": {
                            "type": "script",
                            "unix_path": "scripts/tool",
                            "win_path": "scripts/tool.cmd",
                        }
                    },
                }
            ),
            "scripts/tool": "#!/bin/sh\n",
            "scripts/tool.cmd": "@echo off\r\n",
        },
        tag="v1",
    )
    write_skillfile(project1, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})
    write_skillfile(project2, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})
    cfg = make_config(csk_home, skills_root, project1)
    cfg = type(cfg)(
        path=cfg.path,
        skills_root=cfg.skills_root,
        preferred_locale=cfg.preferred_locale,
        default_agents=cfg.default_agents,
        adapter_mode=cfg.adapter_mode,
        worktree_alias_pattern=cfg.worktree_alias_pattern,
        projects={
            "p1": type(next(iter(cfg.projects.values())))(alias="p1", path=project1, agents=[]),
            "p2": type(next(iter(cfg.projects.values())))(alias="p2", path=project2, agents=[]),
        },
    )
    assert not installer.install(cfg)[0].errors
    runtime_root = csk_home / "runtime" / "skill-tool"
    assert any(runtime_root.iterdir())

    write_skillfile(project1, {"schema_version": 1, "skills": []})
    results = installer.install(cfg)
    assert all(not result.errors for result in results)
    assert any(runtime_root.iterdir())


def _two_project_config(csk_home, skills_root, project1, project2=None):
    from csk.config import GlobalConfig, ProjectConfig

    projects = {"p1": ProjectConfig(alias="p1", path=project1, agents=[])}
    if project2 is not None:
        projects["p2"] = ProjectConfig(alias="p2", path=project2, agents=[])
    return GlobalConfig(
        path=csk_home / "config.json",
        skills_root=skills_root,
        preferred_locale=None,
        default_agents=["codex_cli"],
        adapter_mode="auto",
        worktree_alias_pattern="[A-Z]+-[0-9]+",
        projects=projects,
    )


def _make_tool_repo(skills_root):
    make_skill_repo(
        skills_root,
        "skill-tool",
        {
            "csk-skill.json": json.dumps(
                {
                    "schema_version": 1,
                    "commands": {
                        "tool": {"type": "script", "unix_path": "scripts/tool", "win_path": "scripts/tool.cmd"}
                    },
                }
            ),
            "scripts/tool": "#!/bin/sh\n",
            "scripts/tool.cmd": "@echo off\r\n",
        },
        tag="v1",
    )


def _rmtree(path):
    def onerror(func, failing_path, _exc_info):
        os.chmod(failing_path, stat.S_IWRITE)
        func(failing_path)

    shutil.rmtree(path, onerror=onerror)


def test_runtime_gc_keeps_runtime_of_unregistered_consumer(tmp_path, skills_root, csk_home):
    project1 = make_project(tmp_path, "p1")
    project2 = make_project(tmp_path, "p2")
    _make_tool_repo(skills_root)
    write_skillfile(project1, {"schema_version": 1, "skills": []})
    write_skillfile(project2, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})

    # Install p2 the way 'csk install .' does: registered only in-memory.
    ephemeral = _two_project_config(csk_home, skills_root, project1, project2)
    assert not installer.install(ephemeral, alias="p2")[0].errors
    runtime_root = csk_home / "runtime" / "skill-tool"
    assert any(runtime_root.iterdir())

    # A later install from a config that only knows p1 must not collect
    # the runtime still referenced by p2's shims.
    persisted = _two_project_config(csk_home, skills_root, project1)
    assert not installer.install(persisted)[0].errors
    assert any(runtime_root.iterdir())


def test_runtime_gc_prunes_dead_consumers(tmp_path, skills_root, csk_home):
    from csk import consumers

    project1 = make_project(tmp_path, "p1")
    project2 = make_project(tmp_path, "p2")
    _make_tool_repo(skills_root)
    write_skillfile(project1, {"schema_version": 1, "skills": []})
    write_skillfile(project2, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})

    ephemeral = _two_project_config(csk_home, skills_root, project1, project2)
    assert not installer.install(ephemeral, alias="p2")[0].errors
    assert [path.name for path in consumers.load_consumers(csk_home)].count("p2") == 1

    _rmtree(project2)
    persisted = _two_project_config(csk_home, skills_root, project1)
    assert not installer.install(persisted)[0].errors

    runtime_root = csk_home / "runtime" / "skill-tool"
    assert not runtime_root.exists() or not any(runtime_root.iterdir())
    assert all(path.name != "p2" for path in consumers.load_consumers(csk_home))


def test_runtime_gc_prunes_consumer_without_markers(tmp_path, skills_root, csk_home):
    from csk import consumers

    project1 = make_project(tmp_path, "p1")
    project2 = make_project(tmp_path, "p2")
    _make_tool_repo(skills_root)
    write_skillfile(project1, {"schema_version": 1, "skills": []})
    write_skillfile(project2, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})

    ephemeral = _two_project_config(csk_home, skills_root, project1, project2)
    assert not installer.install(ephemeral, alias="p2")[0].errors

    shutil.rmtree(project2 / ".agents")
    persisted = _two_project_config(csk_home, skills_root, project1)
    assert not installer.install(persisted)[0].errors
    assert all(path.name != "p2" for path in consumers.load_consumers(csk_home))


def test_gc_sweeps_orphan_tmp_dirs_of_dead_processes(tmp_path, skills_root, csk_home):
    import os
    import subprocess
    import sys

    project1 = make_project(tmp_path, "p1")
    _make_tool_repo(skills_root)
    write_skillfile(project1, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})
    cfg = _two_project_config(csk_home, skills_root, project1)
    assert not installer.install(cfg)[0].errors

    proc = subprocess.run(
        [sys.executable, "-c", "import os; print(os.getpid())"],
        check=True,
        capture_output=True,
        text=True,
    )
    dead_pid = int(proc.stdout.strip())
    skills_dir = project1 / ".agents" / "skills"
    dead_tmp = skills_dir / f".skill-tool.tmp-{dead_pid}"
    dead_backup = skills_dir / f".skill-tool.backup-{dead_pid}"
    live_tmp = skills_dir / f".skill-tool.tmp-{os.getpid()}"
    for orphan in (dead_tmp, dead_backup, live_tmp):
        orphan.mkdir()
        (orphan / "junk.txt").write_text("x", encoding="utf-8")
    runtime_skill_dir = csk_home / "runtime" / "skill-tool"
    runtime_orphan = runtime_skill_dir / f".deadbeef.tmp-{dead_pid}"
    runtime_orphan.mkdir(parents=True)

    assert not installer.install(cfg)[0].errors

    assert not dead_tmp.exists()
    assert not dead_backup.exists()
    assert not runtime_orphan.exists()
    assert live_tmp.exists()  # owner is alive; not ours to delete
    assert (skills_dir / "skill-tool").exists()


def test_sweep_orphans_matches_legacy_and_indexed_runtime_names_only(
    monkeypatch,
    tmp_path,
):
    dead_pid = 424242
    live_pid = 434343
    directory = tmp_path / "orphans"
    directory.mkdir()
    dead_names = {
        f".tool.tmp-{dead_pid}",
        f".tool.backup-{dead_pid}",
        f".tool.tmp-{dead_pid}-0",
        f".tool.backup-{dead_pid}-19",
        f".commit.stale-{dead_pid}-7",
    }
    live_names = {
        f".tool.tmp-{live_pid}-0",
        f".tool.backup-{live_pid}",
        f".commit.stale-{live_pid}-2",
    }
    unrelated_names = {
        f".tool.tmp-{dead_pid}-suffix",
        f".tool.stale-{dead_pid}-01",
        f".tool.stale-{dead_pid}",
        f".tool.other-{dead_pid}-0",
        f"tool.tmp-{dead_pid}-0",
    }
    for name in dead_names | live_names | unrelated_names:
        (directory / name).mkdir()
    monkeypatch.setattr(gc, "_pid_alive", lambda pid: pid == live_pid)

    gc.sweep_orphans(directory)

    assert all(not (directory / name).exists() for name in dead_names)
    assert all((directory / name).exists() for name in live_names)
    assert all((directory / name).exists() for name in unrelated_names)


def test_snapshot_cache_gc_removes_unreferenced_keeps_referenced(tmp_path, skills_root, csk_home):
    from csk import gc as gc_mod

    project1 = make_project(tmp_path, "p1")
    _make_tool_repo(skills_root)
    write_skillfile(project1, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})
    cfg = _two_project_config(csk_home, skills_root, project1)
    assert not installer.install(cfg)[0].errors

    referenced = list((csk_home / "cache" / "skill-tool").iterdir())
    assert referenced  # install populated the snapshot cache

    stale = csk_home / "cache" / "skill-tool" / ("0" * 40) / "snapshot"
    stale.mkdir(parents=True)
    os.utime(stale, (1, 1))  # Outside the snapshot publication grace period.
    nested_stale = csk_home / "cache" / "internal" / "skill-x" / ("1" * 40) / "snapshot"
    nested_stale.mkdir(parents=True)
    os.utime(nested_stale, (1, 1))  # Outside the snapshot publication grace period.

    stats = gc_mod.collect_runtime(cfg, csk_home)

    assert stats.snapshots_removed == 2
    assert not stale.parent.exists()
    assert not (csk_home / "cache" / "internal").exists()  # empty parents removed
    assert all(path.exists() for path in referenced)


def test_successful_install_runs_snapshot_and_remaining_orphan_gc(
    tmp_path, skills_root, csk_home
):
    import subprocess
    import sys

    project = make_project(tmp_path)
    make_skill_repo(skills_root, "skill-a", tag="v1")
    write_skillfile(
        project,
        {
            "schema_version": 1,
            "skills": [{"name": "skill-a", "tag": "v1"}],
        },
    )
    cfg = make_config(csk_home, skills_root, project)
    assert not installer.install(cfg)[0].errors

    stale_snapshot = (
        csk_home / "cache" / "stale-source" / ("0" * 40) / "snapshot"
    )
    stale_snapshot.mkdir(parents=True)
    os.utime(stale_snapshot, (1, 1))  # Outside the snapshot publication grace period.
    process = subprocess.run(
        [sys.executable, "-c", "import os; print(os.getpid())"],
        check=True,
        capture_output=True,
        text=True,
    )
    dead_pid = int(process.stdout.strip())
    global_orphan = (
        csk_home / "global" / "skills" / f".skill.tmp-{dead_pid}"
    )
    runtime_orphan = (
        csk_home
        / "runtime"
        / "skill-a"
        / f".runtime.tmp-{dead_pid}"
    )
    global_orphan.mkdir(parents=True)
    runtime_orphan.mkdir(parents=True)

    result = installer.install(cfg)[0]

    assert not result.errors
    assert not stale_snapshot.parent.exists()
    assert not global_orphan.exists()
    assert not runtime_orphan.exists()


def test_cli_gc_command_reports_summary(monkeypatch, tmp_path, skills_root, csk_home, capsys):
    import json as json_mod

    from csk import cli

    project1 = make_project(tmp_path, "p1")
    write_skillfile(project1, {"schema_version": 1, "skills": []})
    cfg_path = csk_home / "config.json"
    cfg_path.write_text(
        json_mod.dumps(
            {
                "schema_version": 1,
                "skills_root": str(skills_root),
                "projects": {"p1": {"path": str(project1), "agents": ["codex_cli"]}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))

    assert cli.main(["gc"]) == 0
    out = capsys.readouterr().out
    assert "gc: removed" in out


def test_collect_snapshots_preserves_live_snapshot_containing_snapshot_dirs(
    tmp_path, skills_root, csk_home, monkeypatch, capsys
):
    # A live snapshot whose tree contains top-level snapshot/ and nested foo/snapshot/ survives _collect_snapshots, post-install GC, and public `csk gc`, while an unreferenced snapshot beside it is collected.
    from csk import cli

    # Function-level regression witness + positive control.
    live_snap = csk_home / "cache" / "src" / ("1" * 40) / "snapshot"
    (live_snap / "snapshot").mkdir(parents=True)
    (live_snap / "snapshot" / "a.txt").write_text("top-level", encoding="utf-8")
    (live_snap / "foo" / "snapshot").mkdir(parents=True)
    (live_snap / "foo" / "snapshot" / "b.txt").write_text("nested", encoding="utf-8")
    (live_snap / "SKILL.md").write_text("---\nname: src\n---\n", encoding="utf-8")

    stale_snap = csk_home / "cache" / "src" / ("2" * 40) / "snapshot"
    stale_snap.mkdir(parents=True)
    (stale_snap / "SKILL.md").write_text("---\nname: src\n---\n", encoding="utf-8")
    os.utime(stale_snap, (1, 1))

    warnings: list[str] = []
    removed = gc._collect_snapshots(csk_home, {("src", "1" * 40)}, warnings=warnings)
    assert removed == 1
    assert warnings == []
    assert (live_snap / "SKILL.md").is_file()
    assert (live_snap / "snapshot" / "a.txt").is_file()
    assert (live_snap / "foo" / "snapshot" / "b.txt").is_file()
    assert not stale_snap.parent.exists()

    # End-to-end witness through installer (post-install GC) and public `csk gc`.
    project = make_project(tmp_path, "snap-proj")
    make_skill_repo(
        skills_root,
        "skill-snap",
        {
            "csk-skill.json": json.dumps(
                {
                    "schema_version": 1,
                    "commands": {
                        "snaptool": {
                            "type": "script",
                            "unix_path": "scripts/tool",
                            "win_path": "scripts/tool.cmd",
                        }
                    },
                }
            ),
            "scripts/tool": "#!/bin/sh\n",
            "scripts/tool.cmd": "@echo off\r\n",
            "snapshot/data.txt": "inside top-level snapshot dir\n",
            "foo/snapshot/deep.txt": "inside nested snapshot dir\n",
        },
        tag="v1",
    )
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "skill-snap", "tag": "v1"}]})
    cfg_path = csk_home / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "skills_root": str(skills_root),
                "projects": {"snap-proj": {"path": str(project), "agents": ["codex_cli"]}},
            }
        ),
        encoding="utf-8",
    )
    cfg = make_config(csk_home, skills_root, project)
    assert not installer.install(cfg)[0].errors

    live_commits = list((csk_home / "cache" / "skill-snap").iterdir())
    assert len(live_commits) == 1
    installed_snap = live_commits[0] / "snapshot"
    assert (installed_snap / "snapshot" / "data.txt").is_file()
    assert (installed_snap / "foo" / "snapshot" / "deep.txt").is_file()

    extra_stale = csk_home / "cache" / "skill-snap" / ("0" * 40) / "snapshot"
    extra_stale.mkdir(parents=True)
    os.utime(extra_stale, (1, 1))  # Outside the snapshot publication grace period.

    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    assert cli.main(["gc"]) == 0
    _ = capsys.readouterr()
    assert (installed_snap / "SKILL.md").is_file()
    assert (installed_snap / "snapshot" / "data.txt").is_file()
    assert (installed_snap / "foo" / "snapshot" / "deep.txt").is_file()
    assert not extra_stale.parent.exists()


def test_collect_snapshots_retains_shallow_snapshot_dirs_with_warnings(
    tmp_path, skills_root, csk_home
):
    # Shallow `cache/snapshot` and `cache/<x>/snapshot` entries do not raise ValueError, are retained with warnings in stats.warnings, and do not block collecting valid unreferenced snapshots.
    top_level = csk_home / "cache" / "snapshot"
    top_level.mkdir(parents=True)
    (top_level / "keep.txt").write_text("top", encoding="utf-8")

    one_below = csk_home / "cache" / "onelevel" / "snapshot"
    one_below.mkdir(parents=True)
    (one_below / "keep.txt").write_text("one", encoding="utf-8")

    stale = csk_home / "cache" / "valid-source" / ("1" * 40) / "snapshot"
    stale.mkdir(parents=True)
    os.utime(stale, (1, 1))  # Outside the snapshot publication grace period.

    project = make_project(tmp_path, "shallow-proj")
    write_skillfile(project, {"schema_version": 1, "skills": []})
    cfg = _two_project_config(csk_home, skills_root, project)

    stats = gc.collect_runtime(cfg, csk_home)

    assert stats.snapshots_removed == 1
    assert not stale.parent.exists()
    assert (top_level / "keep.txt").is_file()
    assert (one_below / "keep.txt").is_file()
    assert any(str(top_level) in w for w in stats.warnings)
    assert any(str(one_below) in w for w in stats.warnings)


def test_collect_snapshots_retains_sources_with_snapshot_path_segment_with_warning(
    tmp_path, skills_root, csk_home
):
    # Sources whose path contains a `snapshot` segment (including host/snapshot/repo and deeper org/team/snapshot/repo) are retained with warnings, live sibling sources under the same host/org survive, and unreferenced sibling/normal snapshots are still collected.
    shallow_source = csk_home / "cache" / "snapshot" / "skill-a" / ("1" * 40) / "snapshot"
    shallow_source.mkdir(parents=True)
    (shallow_source / "SKILL.md").write_text("a", encoding="utf-8")

    host_snapshot_repo = csk_home / "cache" / "host" / "snapshot" / "repo" / ("2" * 40) / "snapshot"
    host_snapshot_repo.mkdir(parents=True)
    (host_snapshot_repo / "SKILL.md").write_text("b", encoding="utf-8")
    host_sibling_live = csk_home / "cache" / "host" / "other-repo" / ("2" * 40) / "snapshot"
    host_sibling_live.mkdir(parents=True)
    (host_sibling_live / "SKILL.md").write_text("live-sibling", encoding="utf-8")
    host_sibling_stale = csk_home / "cache" / "host" / "stale-repo" / ("6" * 40) / "snapshot"
    host_sibling_stale.mkdir(parents=True)
    os.utime(host_sibling_stale, (1, 1))  # Outside the snapshot publication grace period.

    deep_live = csk_home / "cache" / "org" / "team" / "snapshot" / ("3" * 40) / "snapshot"
    deep_live.mkdir(parents=True)
    (deep_live / "SKILL.md").write_text("c", encoding="utf-8")

    deep_with_sibling = csk_home / "cache" / "corp" / "eng" / "snapshot" / "repo" / "c4" / "snapshot"
    deep_with_sibling.mkdir(parents=True)
    (deep_with_sibling / "SKILL.md").write_text("d", encoding="utf-8")
    deep_sibling_live = csk_home / "cache" / "corp" / "eng" / "other-repo" / ("4" * 40) / "snapshot"
    deep_sibling_live.mkdir(parents=True)
    (deep_sibling_live / "SKILL.md").write_text("corp-live-sibling", encoding="utf-8")
    deep_sibling_stale = csk_home / "cache" / "corp" / "eng" / "stale-repo" / ("7" * 40) / "snapshot"
    deep_sibling_stale.mkdir(parents=True)
    os.utime(deep_sibling_stale, (1, 1))  # Outside the snapshot publication grace period.

    stale_normal = csk_home / "cache" / "normal-src" / ("5" * 40) / "snapshot"
    stale_normal.mkdir(parents=True)
    os.utime(stale_normal, (1, 1))  # Outside the snapshot publication grace period.

    warnings: list[str] = []
    removed = gc._collect_snapshots(
        csk_home,
        {
            ("host/other-repo", "2" * 40),
            ("org/team/snapshot", "3" * 40),
            ("corp/eng/other-repo", "4" * 40),
        },
        warnings=warnings,
    )

    assert removed == 3
    assert not host_sibling_stale.parent.exists()
    assert not deep_sibling_stale.parent.exists()
    assert not stale_normal.parent.exists()
    assert (shallow_source / "SKILL.md").is_file()
    assert (host_snapshot_repo / "SKILL.md").is_file()
    assert (host_sibling_live / "SKILL.md").is_file()
    assert (deep_live / "SKILL.md").is_file()
    assert (deep_with_sibling / "SKILL.md").is_file()
    assert (deep_sibling_live / "SKILL.md").is_file()
    assert len(warnings) == 4


def test_collect_snapshots_never_touches_or_prunes_registry_cache(csk_home):
    # The audit registry cache under cache/registry is skipped by snapshot enumeration and never deleted or pruned, even when it holds nested directories named snapshot, while a stale snapshot beside it is removed.
    registry_dir = csk_home / "cache" / "registry"
    (registry_dir / "nested" / ("1" * 40) / "snapshot").mkdir(parents=True)
    (registry_dir / "nested" / ("1" * 40) / "snapshot" / "data.json").write_text("{}", encoding="utf-8")
    (registry_dir / "records-abc.json").write_text("{}", encoding="utf-8")

    stale = csk_home / "cache" / "stale-src" / ("2" * 40) / "snapshot"
    stale.mkdir(parents=True)
    os.utime(stale, (1, 1))  # Outside the snapshot publication grace period.

    warnings: list[str] = []
    removed = gc._collect_snapshots(csk_home, set(), warnings=warnings)

    assert removed == 1
    assert warnings == []
    assert not stale.parent.exists()
    assert (registry_dir / "records-abc.json").is_file()
    assert (registry_dir / "nested" / ("1" * 40) / "snapshot" / "data.json").is_file()


def test_validate_legacy_runtime_ignores_nested_snapshot_content_decoy(tmp_path, csk_home):
    # Legacy runtime validation enumerates only top-level cache/<source>/<commit>/snapshot entries and never adopts a matching <commit>/snapshot directory nested inside another snapshot's content.
    from csk import published_trees

    manifest = json.dumps(
        {
            "schema_version": 1,
            "commands": {
                "tool": {
                    "type": "script",
                    "unix_path": "scripts/tool",
                    "win_path": "scripts/tool.cmd",
                }
            },
        }
    )
    bin_name = "tool.cmd" if os.name == "nt" else "tool"

    # Create decoy <commit>/snapshot trees nested inside other skill snapshots:
    # both under a 40-hex commit dir and under a non-hex commit dir with SKILL.md.
    other_hex_snap = csk_home / "cache" / "other-hex" / ("a" * 40) / "snapshot"
    decoy_hex = other_hex_snap / "c_target" / "snapshot"
    (decoy_hex / "scripts").mkdir(parents=True)
    (decoy_hex / "csk-skill.json").write_text(manifest, encoding="utf-8")
    (decoy_hex / "scripts" / "tool").write_text("#!/bin/sh\n", encoding="utf-8")
    (decoy_hex / "scripts" / "tool.cmd").write_text("@echo off\r\n", encoding="utf-8")

    other_snap = csk_home / "cache" / "other" / "c_other" / "snapshot"
    decoy = other_snap / "c_target" / "snapshot"
    (decoy / "scripts").mkdir(parents=True)
    (other_snap / "SKILL.md").write_text("---\nname: other\n---\n", encoding="utf-8")
    (decoy / "csk-skill.json").write_text(manifest, encoding="utf-8")
    (decoy / "scripts" / "tool").write_text("#!/bin/sh\n", encoding="utf-8")
    (decoy / "scripts" / "tool.cmd").write_text("@echo off\r\n", encoding="utf-8")

    runtime_entry = csk_home / "runtime" / "my-skill" / "c_target"
    (runtime_entry / "bin").mkdir(parents=True)
    (runtime_entry / "bin" / bin_name).write_text("#!/bin/sh\n", encoding="utf-8")

    # Negative case: with only the nested decoy present, validation must report missing inventory.
    try:
        published_trees.validate_legacy_runtime(runtime_entry, home=csk_home)
    except published_trees.RuntimeInventoryUnavailable:
        pass
    else:
        raise AssertionError("expected RuntimeInventoryUnavailable for nested decoy")

    # Positive control: adding the real cache/<source>/<commit>/snapshot allows validation to succeed.
    real_snap = csk_home / "cache" / "my-skill" / "c_target" / "snapshot"
    (real_snap / "scripts").mkdir(parents=True)
    (real_snap / "csk-skill.json").write_text(manifest, encoding="utf-8")
    (real_snap / "scripts" / "tool").write_text("#!/bin/sh\n", encoding="utf-8")
    (real_snap / "scripts" / "tool.cmd").write_text("@echo off\r\n", encoding="utf-8")
    published_trees.validate_legacy_runtime(runtime_entry, home=csk_home)


def test_collect_snapshots_retains_symlinked_snapshot_and_warns(tmp_path, csk_home):
    # A symlinked snapshot entry is retained with a warning and its target outside cache is untouched, while a real unreferenced snapshot beside it is removed.
    outside = tmp_path / "outside-target"
    outside.mkdir()
    marker = outside / "important.txt"
    marker.write_text("keep", encoding="utf-8")

    linked_commit = csk_home / "cache" / "linked-src" / "c1"
    linked_commit.mkdir(parents=True)
    (linked_commit / "snapshot").symlink_to(outside)

    real_stale = csk_home / "cache" / "real-src" / ("2" * 40) / "snapshot"
    real_stale.mkdir(parents=True)
    os.utime(real_stale, (1, 1))  # Outside the snapshot publication grace period.

    warnings: list[str] = []
    removed = gc._collect_snapshots(csk_home, set(), warnings=warnings)

    assert removed == 1
    assert not real_stale.parent.exists()
    assert marker.read_text(encoding="utf-8") == "keep"
    assert (linked_commit / "snapshot").is_symlink()
    assert any("not a real directory" in w for w in warnings)


def test_collect_snapshots_does_not_descend_into_staging_tmp_dirs(csk_home):
    # Interrupted `.snapshot-<commit>.tmp` staging directories containing a nested `snapshot/` tree are never descended into or treated as snapshot candidates, while a real unreferenced snapshot beside them is removed.
    orphan_tmp = csk_home / "cache" / "src" / "c1" / ".snapshot-c1.tmp"
    (orphan_tmp / "snapshot").mkdir(parents=True)
    (orphan_tmp / "snapshot" / "inside.txt").write_text("staging", encoding="utf-8")

    real_stale = csk_home / "cache" / "src" / ("2" * 40) / "snapshot"
    real_stale.mkdir(parents=True)
    os.utime(real_stale, (1, 1))  # Outside the snapshot publication grace period.

    warnings: list[str] = []
    removed = gc._collect_snapshots(csk_home, set(), warnings=warnings)

    assert removed == 1
    assert not real_stale.parent.exists()
    assert (orphan_tmp / "snapshot" / "inside.txt").is_file()
    assert any(str(orphan_tmp) in w for w in warnings)


def test_validate_legacy_runtime_and_install_succeed_with_ds_store_registry_skill_and_snapshot_segment(
    tmp_path, skills_root, csk_home
):
    # Legacy runtime lookup succeeds when a snapshot commit dir has a .DS_Store or extra sibling, when a skill is named `registry`, or when a source path contains a `snapshot` segment; GC also collects stale snapshots with .DS_Store cleanly.
    from csk import published_trees

    manifest = json.dumps(
        {
            "schema_version": 1,
            "commands": {
                "tool": {
                    "type": "script",
                    "unix_path": "scripts/tool",
                    "win_path": "scripts/tool.cmd",
                }
            },
        }
    )
    bin_name = "tool.cmd" if os.name == "nt" else "tool"

    def write_snap(snap_dir: Path) -> None:
        (snap_dir / "scripts").mkdir(parents=True)
        (snap_dir / "SKILL.md").write_text("---\nname: s\n---\n", encoding="utf-8")
        (snap_dir / "csk-skill.json").write_text(manifest, encoding="utf-8")
        (snap_dir / "scripts" / "tool").write_text("#!/bin/sh\n", encoding="utf-8")
        (snap_dir / "scripts" / "tool.cmd").write_text("@echo off\r\n", encoding="utf-8")

    def write_runtime(skill: str, commit: str) -> Path:
        rt = csk_home / "runtime" / skill / commit
        (rt / "bin").mkdir(parents=True)
        (rt / "bin" / bin_name).write_text("#!/bin/sh\n", encoding="utf-8")
        return rt

    # 1. Skill named `registry` (cache/registry/<commit>/snapshot) is found by read-only lookup.
    reg_commit = "1" * 40
    write_snap(csk_home / "cache" / "registry" / reg_commit / "snapshot")
    published_trees.validate_legacy_runtime(write_runtime("registry", reg_commit), home=csk_home)

    # 2. Sources with a `snapshot` segment at depth 0, 1, and 2 are found by read-only lookup.
    for idx, source_parts in enumerate(
        (
            ("snapshot", "skill-d0"),
            ("host", "snapshot", "repo"),
            ("org", "team", "snapshot"),
        ),
        start=2,
    ):
        cmt = str(idx) * 40
        write_snap(csk_home.joinpath("cache", *source_parts, cmt, "snapshot"))
        published_trees.validate_legacy_runtime(
            write_runtime(f"snap-seg-{idx}", cmt), home=csk_home
        )

    # 3. Snapshot with arbitrary unexpected sibling still passes read-only lookup.
    sib_commit = "5" * 40
    sib_snap = csk_home / "cache" / "with-sibling" / sib_commit / "snapshot"
    write_snap(sib_snap)
    (sib_snap.parent / "extra-note.txt").write_text("note", encoding="utf-8")
    published_trees.validate_legacy_runtime(write_runtime("with-sibling", sib_commit), home=csk_home)

    # 4. End-to-end install succeeds when a live legacy runtime snapshot has a `.DS_Store` sibling,
    #    and a stale snapshot containing `.DS_Store` is collected without warnings.
    project = make_project(tmp_path, "ds-store-proj")
    make_skill_repo(
        skills_root,
        "skill-ds",
        {
            "csk-skill.json": manifest,
            "scripts/tool": "#!/bin/sh\n",
            "scripts/tool.cmd": "@echo off\r\n",
        },
        tag="v1",
    )
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "skill-ds", "tag": "v1"}]})
    cfg = make_config(csk_home, skills_root, project)
    assert not installer.install(cfg)[0].errors

    live_commit_dir = next((csk_home / "cache" / "skill-ds").iterdir())
    (live_commit_dir / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")

    stale_ds = csk_home / "cache" / "stale-ds" / ("6" * 40) / "snapshot"
    stale_ds.mkdir(parents=True)
    os.utime(stale_ds, (1, 1))  # Outside the snapshot publication grace period.
    (stale_ds.parent / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")

    # Second install runs validate_legacy_store over every runtime generation AND post-install GC.
    result = installer.install(cfg)[0]
    assert not result.errors
    assert (live_commit_dir / "snapshot" / "SKILL.md").is_file()
    assert not stale_ds.parent.exists()

    # Direct GC positive control: stale snapshot with .DS_Store is removed with zero warnings.
    stale_ds2 = csk_home / "cache" / "stale-ds-2" / ("7" * 40) / "snapshot"
    stale_ds2.mkdir(parents=True)
    os.utime(stale_ds2, (1, 1))  # Outside the snapshot publication grace period.
    (stale_ds2.parent / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")
    warnings: list[str] = []
    removed = gc._collect_snapshots(csk_home, {("skill-ds", live_commit_dir.name)}, warnings=warnings)
    assert removed == 1
    assert not stale_ds2.parent.exists()
    assert not any("stale-ds-2" in w for w in warnings)


# A corrupt or unreadable registry cannot be replaced with just the current consumer.
@pytest.mark.parametrize("fault", ["syntax", "shape", "unreadable"])
def test_record_consumer_refuses_uncertain_registry(tmp_path, monkeypatch, fault):
    from csk import consumers, snapshot_retention

    home = tmp_path / "home"
    home.mkdir()
    registry = consumers.registry_path(home)
    first, second = tmp_path / "first", tmp_path / "second"
    consumers.record_consumer(home, first)
    good = registry.read_bytes()
    if fault == "unreadable":
        def denied(*args, **kwargs):
            raise PermissionError("unreadable test registry")
        monkeypatch.setattr(snapshot_retention, "read_reference", denied)
    else:
        registry.write_bytes(b"{" if fault == "syntax" else b'{"schema_version":1,"consumers":false}')
    before = registry.read_bytes()
    with pytest.raises(ValueError, match="consumers.json"):
        consumers.record_consumer(home, second)
    assert registry.read_bytes() == before
    monkeypatch.undo()
    registry.write_bytes(good)
    consumers.record_consumer(home, second)
    assert consumers.load_consumers(home) == [first, second]

# Refusing a damaged registry on reinstall protects already-published contexts and membership.
def test_install_preserves_context_when_consumer_registry_is_corrupt(tmp_path, skills_root, csk_home):
    project = make_project(tmp_path)
    make_skill_repo(skills_root, "one", tag="v1")
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "one", "tag": "v1"}]})
    config = make_config(csk_home, skills_root, project)
    assert not installer.install(config)[0].errors
    marker = project / ".agents/skills/one/.csk-install.json"
    installed = marker.read_bytes()
    registry = csk_home / "consumers.json"
    good = registry.read_bytes()
    registry.write_bytes(b"broken")
    write_skillfile(project, {"schema_version": 1, "skills": []})
    refused = installer.install(config)[0]
    assert any("consumers.json" in error for error in refused.errors)
    assert registry.read_bytes() == b"broken"
    assert marker.read_bytes() == installed
    registry.write_bytes(good)
    assert not installer.install(config)[0].errors
    assert not marker.exists()


def test_project_install_upgrades_legacy_consumer_registry(tmp_path, skills_root, csk_home):
    # A project install preserves complete pre-schema membership and republishes canonical v1.
    from csk import consumers

    other = make_project(tmp_path, "other")
    current = make_project(tmp_path, "current")
    make_skill_repo(skills_root, "one", tag="v1")
    for project in (other, current):
        write_skillfile(project, {"schema_version": 1, "skills": [{"name": "one", "tag": "v1"}]})
    assert not installer.install(make_config(csk_home, skills_root, other))[0].errors
    marker = other / ".agents/skills/one/.csk-install.json"
    original_marker = marker.read_bytes()
    registry = consumers.registry_path(csk_home)
    legacy = json.dumps({"consumers": [str(other.resolve()), str(other.resolve())]}).encode()
    registry.write_bytes(legacy)
    assert set(consumers.load_consumers(csk_home)) == {other.resolve()}
    assert registry.read_bytes() == legacy
    assert not installer.install(make_config(csk_home, skills_root, current))[0].errors
    assert json.loads(registry.read_bytes()) == {
        "schema_version": 1, "consumers": sorted(map(str, (other.resolve(), current.resolve()))),
    }
    assert marker.read_bytes() == original_marker


@pytest.mark.parametrize("value", [
    {"consumers": ["relative"]}, {"consumers": [""]}, {"consumers": [3]},
    {"consumers": [], "extra": 1}, {"consumers": [], "schema_version": True},
    {"consumers": [], "schema_version": 2},
])
def test_invalid_legacy_consumer_membership_is_repairable(tmp_path, value):
    # Old files still require complete absolute membership, and new schema versions stay closed.
    from csk import consumers

    registry = consumers.registry_path(tmp_path)
    original = json.dumps(value).encode()
    registry.write_bytes(original)
    with pytest.raises(ValueError, match="move the file aside"):
        consumers.record_consumer(tmp_path, tmp_path / "new")
    assert registry.read_bytes() == original
    registry.write_bytes(b'{"consumers":[]}')
    consumers.record_consumer(tmp_path, tmp_path / "new")
    assert consumers.load_consumers(tmp_path) == [(tmp_path / "new").resolve()]


# Y1: a registry that cannot be parsed names the exact file and a remedy csk supports (move it
# aside, reinstall each project, gc afterwards), never a backup that does not exist. The file is
# not changed, and following the remedy lets the next record succeed.
def test_malformed_registry_names_file_and_existing_remedy(tmp_path):
    from csk import consumers

    registry = consumers.registry_path(tmp_path)
    registry.write_bytes(b"{not json")
    with pytest.raises(ValueError) as refused:
        consumers.record_consumer(tmp_path, tmp_path / "new")
    message = str(refused.value)
    assert message.startswith(f"cannot verify consumer registry {registry}: cannot read file: ")
    assert f"move the file aside (for example to {registry}.damaged)" in message
    assert "rerun csk install in every project that uses this manager home" in message
    assert "Run csk gc only afterwards" in message and "backup" not in message
    assert registry.read_bytes() == b"{not json"
    registry.rename(registry.with_name("consumers.json.damaged"))
    consumers.record_consumer(tmp_path, tmp_path / "new")
    assert consumers.load_consumers(tmp_path) == [(tmp_path / "new").resolve()]


# Y1: directories above the manager home are walked, not the registry. A linked ancestor (a
# stable alias, as publication accepts) and an execute-only ancestor read the registry. A linked
# or unsearchable home is reported as unreachable, separately from a damaged file, and nothing is
# changed. Limit: the execute-only case needs O_SEARCH or O_PATH and a non-root user.
@pytest.mark.parametrize("layout", ["linked-ancestor", "search-only-ancestor", "linked-home", "unsearchable-ancestor"])
def test_registry_walk_failures_are_reported_apart_from_the_file(tmp_path, layout):
    from csk import consumers

    if layout.endswith("ancestor") and "search" in layout and hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root bypasses directory permissions")
    if layout == "search-only-ancestor" and not (getattr(os, "O_SEARCH", 0) or getattr(os, "O_PATH", 0)):
        pytest.skip("no search-only open on this platform")
    real = tmp_path / "real"
    home = real / "manager"
    home.mkdir(parents=True)
    consumers.record_consumer(home, tmp_path / "first")
    original = consumers.registry_path(home).read_bytes()
    try:
        if layout == "linked-ancestor":
            (tmp_path / "alias").symlink_to(real, target_is_directory=True)
            selected = tmp_path / "alias" / "manager"
        elif layout == "linked-home":
            (tmp_path / "manager-link").symlink_to(home, target_is_directory=True)
            selected = tmp_path / "manager-link"
        else:
            selected = home
    except OSError as exc:
        pytest.skip(f"symlink unavailable: {exc}")
    if layout == "search-only-ancestor":
        real.chmod(0o311)
    elif layout == "unsearchable-ancestor":
        real.chmod(0o000)
        try:
            (real / "manager").lstat()
        except PermissionError:
            pass
        else:
            # Windows chmod only toggles the read-only attribute, so the directory stays searchable
            # and the premise of this case does not hold there.
            real.chmod(0o755)
            pytest.skip("chmod cannot make a directory unsearchable on this platform")
    try:
        if layout in {"linked-ancestor", "search-only-ancestor"}:
            assert consumers.load_consumers(selected) == [(tmp_path / "first").resolve()]
            consumers.record_consumer(selected, tmp_path / "second")
            assert consumers.load_consumers(selected) == [
                (tmp_path / "first").resolve(), (tmp_path / "second").resolve(),
            ]
            return
        with pytest.raises(ValueError) as refused:
            consumers.load_consumers(selected)
    finally:
        real.chmod(0o755)
    message = str(refused.value)
    assert message.startswith(f"cannot reach consumer registry {consumers.registry_path(selected)}: ")
    assert "The registry was not read or changed" in message
    assert "make each one a real directory that this user can search" in message
    assert "move the file aside" not in message
    assert consumers.registry_path(home).read_bytes() == original


# Y1 end to end: a project install through a linked directory above the manager home reads the
# existing registry and records the second project instead of aborting the install.
def test_install_through_linked_ancestor_records_every_consumer(tmp_path, skills_root):
    from csk import consumers, locking

    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "alias").symlink_to(real, target_is_directory=True)
    locking.provision_new_manager_home(real / "manager")
    home = tmp_path / "alias" / "manager"
    make_skill_repo(skills_root, "one", tag="v1")
    installed = []
    for name in ("first", "second"):
        project = make_project(tmp_path, name)
        write_skillfile(project, {"schema_version": 1, "skills": [{"name": "one", "tag": "v1"}]})
        result = installer.install(make_config(home, skills_root, project))[0]
        assert not result.errors, result.errors
        installed.append(project.resolve())
    assert set(consumers.load_consumers(home)) == set(installed)


def test_replaced_registry_is_preserved_until_retry(tmp_path, monkeypatch):
    # An atomic replacement during the read cannot drop the winning writer's membership.
    from csk import consumers, snapshot_retention

    registry = consumers.registry_path(tmp_path)
    first, second, third = (tmp_path / name for name in ("a", "b", "c"))
    consumers.record_consumer(tmp_path, first)
    winning_bytes = consumers.encode_consumers([first, second])
    replacement = tmp_path / "next-registry"
    replacement.write_bytes(winning_bytes)
    original_reader = snapshot_retention.read_reference

    def replace_then_read(path, info):
        replacement.replace(path)
        return original_reader(path, info)

    with monkeypatch.context() as race:
        race.setattr(snapshot_retention, "read_reference", replace_then_read)
        with pytest.raises(ValueError, match="Retry after concurrent writes"):
            consumers.record_consumer(tmp_path, third)
    assert registry.read_bytes() == winning_bytes
    consumers.record_consumer(tmp_path, third)
    assert registry.read_bytes() == consumers.encode_consumers([first, second, third])
