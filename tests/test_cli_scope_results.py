from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import make_config, make_project, make_skill_repo, write_skillfile
from csk import cli, config, gc, gitignore_gate, global_install, hybrid, manifest
from csk.audit.source_policy import SourcePolicy


def test_status_attestation_refuses_incompatible_switches(tmp_path, monkeypatch, capsys):
    # The attestation action cannot silently ignore either a machine output request or a check.
    project = make_project(tmp_path)
    write_skillfile(project, {"schema_version": 1, "skills": []})
    cfg = make_config(tmp_path / "home", tmp_path / "skills", project)
    config.save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    for switch in ("--json", "--check"):
        assert cli.main(["status", "app", "--attest", switch]) == cli.EXIT_CONFIG
        assert "--attest cannot be combined" in capsys.readouterr().err
    assert cli.main(["status", "app", "--attest"]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["status", "app", "--check", "--json"]) == cli.EXIT_OK
    assert isinstance(json.loads(capsys.readouterr().out), list)


def test_relative_registered_project_survives_cwd_change(tmp_path, monkeypatch):
    # Registration resolves the operator's relative path at write time.
    project = make_project(tmp_path)
    cfg = replace(make_config(tmp_path / "home", tmp_path / "skills", project), projects={})
    config.save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    monkeypatch.chdir(tmp_path)
    assert cli.main(["project", "add", "app", "./project"]) == 0
    monkeypatch.chdir(cfg.path.parent)
    assert config.load_config().projects["app"].path == project.resolve()
    assert cli.main(["status", "app"]) == 0


def test_project_registration_refuses_unresolvable_path(tmp_path, monkeypatch, capsys):
    # A project link loop refuses before changing either the machine schema or the worktree.
    project = make_project(tmp_path)
    cfg = replace(make_config(tmp_path / "home", tmp_path / "skills", project), projects={})
    config.save_config(cfg)
    before = cfg.path.read_bytes()
    loop = tmp_path / "loop"
    try:
        loop.symlink_to(loop.name, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlink creation requires host support")
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    assert cli.main(["project", "add", "app", str(loop)]) == cli.EXIT_CONFIG
    error = capsys.readouterr().err
    assert "Cannot access project path" in error and str(loop) in error
    assert cfg.path.read_bytes() == before and loop.readlink() == Path(loop.name)
    assert not (project / "Skillfile.json").exists()
    loop.unlink()
    loop.symlink_to(project, target_is_directory=True)
    assert cli.main(["project", "add", "app", str(loop)]) == cli.EXIT_OK
    assert config.load_config().projects["app"].path == project.resolve()


@pytest.mark.parametrize("schema", [1, 2, 3])
def test_source_manifest_decl_refusal_is_atomic(tmp_path, schema):
    # A legacy add edits schema 1; source schemas keep every authored byte and explain selectors.
    data = {"schema_version": schema, "skills": []}
    path = tmp_path / "Skillfile.json"
    write_skillfile(tmp_path, data)
    before = path.read_bytes()
    if schema == 1:
        manifest.add_skill_decl(tmp_path, name="sample", ref_kind="tag", ref="v1")
        assert json.loads(path.read_bytes())["skills"] == [{"name": "sample", "tag": "v1"}]
    else:
        with pytest.raises(manifest.ManifestError, match="source selectors"):
            manifest.add_skill_decl(tmp_path, name="sample", ref_kind="tag", ref="v1")
        assert path.read_bytes() == before


def test_hybrid_exact_path_aliases_and_globs(tmp_path):
    # Exact targets normalize alternate spellings while glob and alias matches retain their own scope.
    project = tmp_path / "checkout"
    project.mkdir()
    other = tmp_path / "another"
    other.mkdir()
    home = tmp_path / "home"
    for spelling in (str(project) + "/", str(other / ".." / "checkout"), str(tmp_path / "check*"), "app"):
        hybrid.add_hybrid_decl(home, name="sample", ref_kind="tag", ref="v1", git=None, targets=[spelling])
        decl, = hybrid.load_hybrid_decls(home)
        assert hybrid.applies_to_project(decl, aliases=("app",), project_path=project)
        assert not hybrid.applies_to_project(decl, aliases=("alt",), project_path=other)
    # Previously stored spellings are resolved on read too.
    assert hybrid.applies_to_project(replace(decl, targets=(str(project) + "/",)), aliases=(), project_path=project)


def test_local_sources_stay_internal_under_public_default():
    # A name or local selector alone cannot authorize cloud egress; explicit public repositories still can.
    policy = SourcePolicy(default_class="public")
    for local in ("sample", "docs:subdir", "./local", "/local", None):
        assert policy.classify(local, None) == "internal"
    for git in ("file:///local/repo.git", "./checkout", "packages/local"):
        assert policy.classify("sample", git) == "internal"
    assert policy.classify("sample", "https://example.test/public/repo.git") == "public"


def test_exclude_validation_only_preserves_existing_block(tmp_path):
    # Read-only validation refuses a missing ignore rule and leaves the managed block byte-for-byte intact.
    project = make_project(tmp_path, gitignore=False)
    exclude = gitignore_gate.ignore_path(project, "exclude")
    exclude.parent.mkdir(exist_ok=True)
    exclude.write_bytes(b"# user\n")
    before = exclude.read_bytes()
    with pytest.raises(gitignore_gate.ExcludeError, match="Generated paths are not ignored"):
        gitignore_gate.ensure_ignored(project, ["dev.json"], fix=False, mode="exclude")
    assert exclude.read_bytes() == before
    gitignore_gate.ensure_ignored(project, [".agents/", "dev.json"], fix=True, mode="exclude")
    managed = exclude.read_bytes()
    gitignore_gate.ensure_ignored(project, ["dev.json"], fix=False, mode="exclude")
    assert exclude.read_bytes() == managed and b"/.agents/" in managed


def test_audit_all_reports_past_missing_scopes(tmp_path, monkeypatch, capsys):
    # A missing scope is reported and later healthy skills remain visible in machine output.
    home = tmp_path / "home"
    skills = tmp_path / "skills"
    skills.mkdir()
    project = make_project(tmp_path)
    make_skill_repo(skills, "sample", {}, tag="v1")
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "sample", "tag": "v1"}]})
    cfg = make_config(home, skills, project)
    missing = config.ProjectConfig("absent", tmp_path / "missing")
    cfg = replace(cfg, projects={"absent": missing, **cfg.projects})
    config.save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    assert cli.main(["audit", "--all", "--json"]) == cli.EXIT_CONFIG
    payload = json.loads(capsys.readouterr().out)
    assert [report["skill"] for report in payload["reports"]] == ["sample"]
    assert any("absent" in message for message in payload["errors"])
    assert any("Global Skillfile not found" in message for message in payload["errors"])


def test_gc_external_boundary_reports_warning_and_preserves_entry(tmp_path):
    # A foreign file survives the protected external-cache sweep and is reported on ordinary collection.
    home = tmp_path / "home"
    cfg = replace(make_config(home, tmp_path / "skills", tmp_path / "project"), projects={})
    config.save_config(cfg)
    from csk.build_repository_pipeline import EXTERNAL_ARTIFACT_NAMESPACES, DiskProtectedStore
    from csk.locking import ManagerHomeLock
    root = home / "external-builds"
    with ManagerHomeLock(home) as guard:
        assert not gc.collect_runtime(cfg, home, guard=guard).warnings
        DiskProtectedStore(root)._prepare(mutate=True)
        parent = root / EXTERNAL_ARTIFACT_NAMESPACES[0]
        parent.mkdir(mode=0o700, exist_ok=True)
        keep = parent / "operator.txt"
        keep.write_bytes(b"keep")
        stats = gc.collect_runtime(cfg, home, guard=guard)
        assert any("external build cache retained" in warning for warning in stats.warnings)
        assert keep.read_bytes() == b"keep"


def test_status_mixed_go_builds_plans_only_local_commands(tmp_path, monkeypatch):
    # Status runs local planning for the local command while retaining the external command in its output.
    from csk import snapshot, status
    from test_installer_transactions import _build_skill_files

    project = make_project(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    skills = tmp_path / "repos"
    skills.mkdir()
    cfg = make_config(home, skills, project)
    files = _build_skill_files("local")
    package = json.loads(files["agent-skill.json"])
    package.update(schema_version=7, build_repositories={
        "tools": {"git": "https://example.invalid/tools.git", "locked_commit": {"object_format": "sha1", "hex": "1" * 40}},
    })
    package["commands"]["external"] = {"type": "build", "driver": "go-repository-v1", "repository": "tools", "target": "external"}
    files["agent-skill.json"] = json.dumps(package)
    repo, commit = make_skill_repo(skills, "mixed", files, tag="v1")
    snapshot.get_snapshot(home, "mixed", repo, commit)
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "mixed", "tag": "v1"}]})
    captured = []
    plan = status.build_planner.provider_from_spec

    def observe(*args, active_commands, **kwargs):
        captured.append(tuple(sorted(active_commands)))
        return plan(*args, active_commands=active_commands, **kwargs)

    monkeypatch.setattr(status.build_planner, "provider_from_spec", observe)
    result, = status.collect_status(cfg, alias="app")
    assert captured == [("local",)]
    assert {item.command for item in result.builds} == {"local", "external"}


def test_install_dry_run_with_dev_substitution_preserves_exclude(tmp_path, monkeypatch):
    # A dry-run dev substitution leaves the whole existing exclude block and context untouched.
    project = make_project(tmp_path, gitignore=False)
    home = tmp_path / "home"
    skills = tmp_path / "skills"
    skills.mkdir()
    repo, _ = make_skill_repo(skills, "sample", {}, tag="v1")
    cfg = make_config(home, skills, project)
    config.save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    assert cli.main(["init", str(project)]) == 0
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "sample", "tag": "v1"}]})
    (project / "Skillfile.dev.json").write_text(json.dumps({"substitutions": {"sample": {"path": str(repo)}}}), encoding="utf-8")
    target = gitignore_gate.ignore_path(project, "exclude")
    before = target.read_bytes()
    assert b"/.agents/" in before
    assert cli.main(["install", "app", "--dry-run"]) == 0
    assert target.read_bytes() == before and not (project / ".agents" / "skills" / "sample").exists()
    assert cli.main(["install", "app"]) == 0
    assert (project / ".agents" / "skills" / "sample").is_dir()
    assert b"/.agents/" in target.read_bytes() and b"/Skillfile.dev.json" in target.read_bytes()


@pytest.mark.parametrize("bad_scope", ["project", "global"])
def test_all_retains_success_for_a_later_invalid_git_ref(tmp_path, monkeypatch, capsys, bad_scope):
    # A missing local tag in another scope must preserve the good project's machine-readable report.
    project = make_project(tmp_path / "first")
    home = tmp_path / "home"
    skills = tmp_path / "skills"
    skills.mkdir()
    make_skill_repo(skills, "sample", {}, tag="v1")
    cfg = make_config(home, skills, project)
    global_root = global_install.global_root(home)
    global_root.mkdir(parents=True)
    good = {"schema_version": 1, "skills": [{"name": "sample", "tag": "v1"}]}
    bad = {"schema_version": 1, "skills": [{"name": "sample", "tag": "absent"}]}
    write_skillfile(project, good)
    if bad_scope == "project":
        second = make_project(tmp_path / "second")
        write_skillfile(second, bad)
        cfg = replace(cfg, projects={**cfg.projects, "another": config.ProjectConfig("another", second)})
        write_skillfile(global_root, {"schema_version": 1, "skills": []})
    else:
        write_skillfile(global_root, bad)
    config.save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    assert cli.main(["audit", "--all", "--json"]) == cli.EXIT_CONFIG
    capture = capsys.readouterr()
    assert capture.out, capture.err
    data = json.loads(capture.out)
    assert [(r["scope"], r["skill"]) for r in data["reports"]] == [("app", "sample")]
    expected_scope = "another" if bad_scope == "project" else "global"
    assert len(data["errors"]) == 1
    assert data["errors"][0].startswith(expected_scope + ":")
    assert "absent" in data["errors"][0]
    # The same direct single-scope failure still uses its existing stderr/exit contract.
    flags = ["another"] if bad_scope == "project" else ["--global"]
    assert cli.main(["audit", *flags, "--json"]) == cli.EXIT_CONFIG
    direct = capsys.readouterr()
    assert direct.out == "" and "absent" in direct.err


def test_hybrid_add_resolves_bare_relative_targets_in_calling_directory(tmp_path, monkeypatch):
    # The add-time directory binds exact relative targets; aliases and globs retain their own scopes.
    home = tmp_path / "home"
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    project = tmp_path / "team/app"
    project.mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.chdir(tmp_path)
    for target in ("team/app", "./team/app", "team\\app", "team/app/"):
        assert cli.main(["hybrid", "add", "demo", "--tag", "v1", "--target", target]) == 0
        decl, = hybrid.load_hybrid_decls(home)
        assert decl.targets == (str(project.resolve()),)
        with monkeypatch.context() as moved:
            moved.chdir(other)
            assert hybrid.applies_to_project(decl, aliases=(), project_path=project)
            assert not hybrid.applies_to_project(decl, aliases=(), project_path=other)
    for spelling in ("My Project", ".hidden"):
        local = tmp_path / spelling
        local.mkdir()
        assert cli.main(["hybrid", "add", "demo", "--tag", "v1", "--target", spelling]) == 0
        decl, = hybrid.load_hybrid_decls(home)
        assert decl.targets == (str(local.resolve()),)
        assert hybrid.applies_to_project(decl, aliases=(), project_path=local)
    assert cli.main(["hybrid", "add", "demo", "--tag", "v1", "--target", "app", "--target", "*/one"]) == 0
    decl, = hybrid.load_hybrid_decls(home)
    assert decl.targets == ("app", "*/one")
    assert hybrid.applies_to_project(decl, aliases=("app",), project_path=other)
    assert not hybrid.applies_to_project(decl, aliases=(), project_path=project)

    manifest_path = hybrid.hybrid_manifest_path(home)
    before = manifest_path.read_bytes()
    resolve = Path.resolve

    def denied(path, *args, **kwargs):
        if path == Path("blocked/target"):
            raise PermissionError("target path is inaccessible")
        return resolve(path, *args, **kwargs)

    with monkeypatch.context() as denied_target:
        denied_target.setattr(Path, "resolve", denied)
        assert cli.main(["hybrid", "add", "demo", "--tag", "v2", "--target", "blocked/target"]) == cli.EXIT_CONFIG
    assert manifest_path.read_bytes() == before

    assert cli.main(["hybrid", "add", "demo", "--tag", "v2", "--target", ""]) == cli.EXIT_CONFIG
    assert manifest_path.read_bytes() == before
