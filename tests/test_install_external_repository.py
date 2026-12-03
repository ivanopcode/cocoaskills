from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import commit_all, init_git_repo, make_config, make_project, make_skill_repo, run, write_files, write_skillfile
from git_fixture_isolation import run_fixture_git
from test_install import _stub_trusted_toolchain

from csk import (
    build_repository_pipeline,
    cli,
    git_admission,
    global_install,
    install_marker,
    installer,
    status,
)
from csk.builds import cache_windows, go_v1
from csk.builds import toolchain as build_toolchain


pytestmark = pytest.mark.skipif(
    sys.platform not in {"darwin", "win32"},
    reason="go-repository-v1 is qualified only on macOS and Windows",
)


def _git_tool() -> git_admission.GitTool:
    executable_text = shutil.which("git")
    assert executable_text is not None
    executable = Path(executable_text).resolve(strict=True)
    version = run_fixture_git(["--version"], executable=executable).stdout.strip()
    exec_path = Path(
        run_fixture_git(["--exec-path"], executable=executable).stdout.strip()
    ).resolve(strict=True)
    return git_admission.GitTool(
        executable=executable,
        exec_path=exec_path,
        allowed_versions=(version,),
        askpass=Path(sys.executable).resolve(strict=True),
    )


def _external_repository(tmp_path: Path) -> tuple[Path, str]:
    repository = init_git_repo(tmp_path / "external-tool")
    write_files(
        repository,
        {
            "skill-build.json": json.dumps(
                {
                    "schema_version": 1,
                    "targets": {
                        "external-tool": {
                            "driver": "go-repository-v1",
                            "build_root": ".",
                            "source_dir": "cmd/external-tool",
                        }
                    },
                }
            ),
            "go.mod": "module example.test/external-tool\n\ngo 1.25\n",
            "cmd/external-tool/main.go": "package main\nfunc main() {}\n",
            # BUG-260807-1r5oz9: "README.md" separates from "cmd..." only under
            # Windows case folding, and "cmd.md" separates from "cmd/..." only
            # under Path component ordering, so this tree exercises both orders
            # the snapshot must not be read in.
            "README.md": "external tool\n",
            "cmd.md": "the cmd tree\n",
        },
    )
    commit = commit_all(repository, "external tool")
    # The operator transfers the source as a bundle and clones it, so admission
    # meets a packed object store, not the loose objects git init leaves here.
    run(
        [
            "git",
            "-c",
            "repack.updateServerInfo=false",
            "-c",
            "pack.writeReverseIndex=false",
            "repack",
            "-a",
            "-d",
            "--quiet",
        ],
        repository,
    )
    for child in list((repository / ".git").iterdir()):
        if child.name in {"HEAD", "config", "index", "objects", "refs", "packed-refs"}:
            continue
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()
    return repository, commit


def _skill_repository(
    skills_root: Path,
    commit: str,
    git: str = "https://example.test/external-tool.git",
) -> None:
    make_skill_repo(
        skills_root,
        "external-skill",
        {
            "agent-skill.json": json.dumps(
                {
                    "schema_version": 7,
                    "capabilities": {},
                    "build_repositories": {
                        "tools": {
                            "git": git,
                            "locked_commit": {
                                "object_format": "sha1",
                                "hex": commit,
                            },
                        }
                    },
                    "commands": {
                        "external-tool": {
                            "type": "build",
                            "driver": "go-repository-v1",
                            "repository": "tools",
                            "target": "external-tool",
                        }
                    },
                }
            )
        },
        tag="v1",
    )


@pytest.mark.parametrize(
    "winerror", [None, 2, 3],
    ids=["native", "windows-missing-file", "windows-missing-path"],
)
def test_cli_external_build_dry_run_matches_real_install_on_fresh_home(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    skills_root: Path,
    csk_home: Path,
    capsys: pytest.CaptureFixture[str],
    git_ca_bundle: Path,
    winerror: int | None,
) -> None:
    """BUG-260808-3vudh8: a missing Windows cache is not a corrupt repository."""
    project = make_project(tmp_path)
    external, commit = _external_repository(tmp_path)
    _skill_repository(skills_root, commit)
    write_skillfile(
        project,
        {
            "schema_version": 1,
            "agents": ["codex_cli"],
            "skills": [{"name": "external-skill", "tag": "v1"}],
        },
    )
    (project / "Skillfile.dev.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "substitutions": {},
                "build_repository_substitutions": {
                    "external-skill": {"tools": {"path": "../external-tool"}}
                },
            }
        ),
        encoding="utf-8",
    )
    with (project / ".gitignore").open("a", encoding="utf-8") as stream:
        stream.write("Skillfile.dev.json\n")
    cfg = make_config(csk_home, skills_root, project, agents=["codex_cli"])
    monkeypatch.setattr(cli.config, "load_config", lambda: cfg)
    monkeypatch.chdir(project)
    _stub_trusted_toolchain(monkeypatch)
    # Dry runs must hand the Go toolchain boundary a selection that never downloads;
    # the real install is the positive control that allows the managed download.
    download_allowed: list[bool] = []
    stub_session = build_toolchain.establish_toolchain

    def record_session(
        toolchain_config: build_toolchain.ToolchainConfig,
    ) -> object:
        download_allowed.append(toolchain_config.allow_toolchain_download)
        return stub_session(toolchain_config)

    monkeypatch.setattr(build_toolchain, "establish_toolchain", record_session)
    tool = _git_tool()
    monkeypatch.setattr(installer, "_external_git_tool", lambda *_args, **_kwargs: tool)

    admitted: list[str] = []
    real_admit = git_admission.admit_local

    def admit_local(path: Path, selected_tool: git_admission.GitTool) -> git_admission.Snapshot:
        assert path == external
        snapshot = real_admit(path, selected_tool)
        admitted.append(snapshot.digest)
        return snapshot

    monkeypatch.setattr(git_admission, "admit_local", admit_local)
    compiled: list[str] = []
    fake_build = go_v1.build

    def record_build(request: go_v1.BuildRequest) -> go_v1.BuildResult:
        compiled.append(request.command)
        return fake_build(request)

    monkeypatch.setattr(go_v1, "build", record_build)
    cache_root = csk_home / "external-builds"
    marker_path = project / ".agents/skills/external-skill/.csk-install.json"
    assert not cache_root.exists()
    if winerror is not None:
        # Route only an absent read-only cache root through the Windows
        # adapter. Existing paths and the real install retain native checks.
        protected_dir = build_repository_pipeline.DiskProtectedStore._protected_dir

        def windows_missing_dir(
            store: build_repository_pipeline.DiskProtectedStore, path: Path, *, create: bool
        ) -> None:
            if path == cache_root and not create and not path.exists():
                with monkeypatch.context() as win32:
                    win32.setattr(
                        cache_windows,
                        "_api",
                        lambda: SimpleNamespace(
                            kernel32=SimpleNamespace(CreateFileW=lambda *_args: None)
                        ),
                    )
                    win32.setattr(cache_windows, "_last_error", lambda: winerror)
                    win32.setattr(
                        cache_windows,
                        "_windows_error",
                        lambda error, *_args: OSError(error, "simulated Windows open failure"),
                    )
                    build_repository_pipeline._validate_windows_path(
                        path, directory=True
                    )
            protected_dir(store, path, create=create)

        monkeypatch.setattr(
            build_repository_pipeline.DiskProtectedStore,
            "_protected_dir",
            windows_missing_dir,
        )

    def invoke(*arguments: str) -> str:
        code = cli.main(["install", *arguments, "--verbose"])
        captured = capsys.readouterr()
        assert code == cli.EXIT_OK, (captured.out, captured.err)
        reports = [
            line.strip()
            for line in captured.out.splitlines()
            if "external build external-skill.external-tool:" in line
        ]
        assert len(reports) == 1, (captured.out, captured.err)
        return reports[0]

    dry_report = invoke("--dry-run")
    assert compiled == []
    assert not cache_root.exists()
    assert not marker_path.exists()
    assert download_allowed == [False]

    # Run the real install before comparing, so a false corrupt dry-run is
    # paired with the successful installation that exposed the original bug.
    install_report = invoke()
    assert compiled == ["external-tool"]
    assert marker_path.is_file()
    assert download_allowed == [False, True]
    assert dry_report == install_report
    assert ": would-preflight-and-build " in dry_report
    marker = install_marker.read_install_marker(marker_path.read_bytes())
    build = marker.builds["external-tool"]
    assert f"source={admitted[0]} cache={build.cache_key}" in dry_report

    cached_report = invoke("--dry-run")
    assert not any(download_allowed[2:])
    assert ": cache-hit " in cached_report
    assert cached_report.split("source=", 1)[1] == dry_report.split("source=", 1)[1]
    assert admitted == [admitted[0]] * 3
    assert compiled == ["external-tool"]


def test_project_external_build_install_offline_repair_activation_and_uninstall(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    skills_root: Path,
    csk_home: Path,
) -> None:
    project = make_project(tmp_path)
    external, commit = _external_repository(tmp_path)
    _skill_repository(skills_root, commit)
    write_skillfile(
        project,
        {
            "schema_version": 1,
            "agents": ["codex_cli"],
            "skills": [{"name": "external-skill", "tag": "v1"}],
        },
    )
    (project / "Skillfile.dev.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "substitutions": {},
                "build_repository_substitutions": {
                    "external-skill": {
                            "tools": {"path": "../external-tool"}
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with (project / ".gitignore").open("a", encoding="utf-8") as stream:
        stream.write("Skillfile.dev.json\n")
    commit_all(project, "external declaration")
    config = make_config(csk_home, skills_root, project, agents=["codex_cli"])
    _stub_trusted_toolchain(monkeypatch)
    tool = _git_tool()
    monkeypatch.setattr(installer, "_external_git_tool", lambda *_args, **_kwargs: tool)

    first = installer.install(config)[0]
    assert not first.errors
    marker_path = project / ".agents/skills/external-skill/.csk-install.json"
    marker = install_marker.read_install_marker(marker_path.read_bytes())
    assert isinstance(marker, install_marker.InstallMarkerV3)
    build = marker.builds["external-tool"]
    assert build.driver == "go-repository-v1"
    shim = project / ".agents/bin" / (
        "external-tool.cmd" if os.name == "nt" else "external-tool"
    )
    assert shim.is_file()
    assert str(csk_home / "external-builds" / "artifacts") in shim.read_text(
        encoding="utf-8"
    )
    current = status.collect_status(config)[0]
    assert current.clean, current
    assert len(current.builds) == 1
    assert current.builds[0].current

    monkeypatch.setattr(
        git_admission,
        "admit_local",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            git_admission.GitAdmissionError(
                git_admission.SOURCE_UNAVAILABLE, "offline"
            )
        ),
    )
    offline = installer.install(config)[0]
    assert not offline.errors
    assert any("cache-hit" in message for message in offline.messages)

    artifact = (
        csk_home
        / "external-builds/artifacts"
        / build.cache_key.removeprefix("sha256:")
        / ("artifact.exe" if os.name == "nt" else "artifact")
    )
    assert artifact.is_file()
    assert artifact.name in shim.read_text(encoding="utf-8")
    artifact.chmod(0o700)
    artifact.write_bytes(b"corrupt")
    corrupt = status.collect_status(config)[0]
    assert not corrupt.clean
    assert corrupt.builds[0].label == "corrupt-build-cache"
    monkeypatch.undo()
    _stub_trusted_toolchain(monkeypatch)
    monkeypatch.setattr(installer, "_external_git_tool", lambda *_args, **_kwargs: tool)
    repaired = installer.install(config)[0]
    assert not repaired.errors
    assert artifact.read_bytes() != b"corrupt"

    write_skillfile(
        project,
        {"schema_version": 1, "agents": ["codex_cli"], "skills": []},
    )
    removed = installer.install(config)[0]
    assert not removed.errors
    assert not shim.exists()


def test_global_external_build_uses_direct_managed_shim(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    skills_root: Path,
    csk_home: Path,
) -> None:
    project = make_project(tmp_path)
    external, commit = _external_repository(tmp_path)
    _skill_repository(skills_root, commit)
    config = make_config(csk_home, skills_root, project, agents=["codex_cli"])
    global_install.init(csk_home, default_agents=["codex_cli"])
    (global_install.global_skillfile(csk_home)).write_text(
        json.dumps(
            {
                "schema_version": 1,
                "agents": ["codex_cli"],
                "skills": [{"name": "external-skill", "tag": "v1"}],
            }
        ),
        encoding="utf-8",
    )
    snapshot = git_admission.admit_local(external, _git_tool())
    _stub_trusted_toolchain(monkeypatch)
    tool = _git_tool()
    monkeypatch.setattr(installer, "_external_git_tool", lambda *_args, **_kwargs: tool)
    monkeypatch.setattr(git_admission, "acquire_network", lambda *_args, **_kwargs: snapshot)

    result = global_install.install(config)
    assert not result.errors
    shim = global_install.global_bin_dir(csk_home) / (
        "external-tool.cmd" if os.name == "nt" else "external-tool"
    )
    assert shim.is_file()
    assert str(csk_home / "external-builds" / "artifacts") in shim.read_text(
        encoding="utf-8"
    )


@pytest.mark.skipif(
    shutil.which("ssh") is None,
    reason="the credential boundary is reached only once an operator ssh resolves",
)
def test_ssh_external_build_without_operator_credentials_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    skills_root: Path,
    csk_home: Path,
) -> None:
    """A private SSH build repository must not silently fall back to ambient state."""

    project = make_project(tmp_path)
    _external, commit = _external_repository(tmp_path)
    _skill_repository(
        skills_root, commit, git="git@gitlab.fixture.test:portals/external-tool.git"
    )
    write_skillfile(
        project,
        {
            "schema_version": 1,
            "agents": ["codex_cli"],
            "skills": [{"name": "external-skill", "tag": "v1"}],
        },
    )
    commit_all(project, "external declaration")
    config = make_config(csk_home, skills_root, project, agents=["codex_cli"])
    _stub_trusted_toolchain(monkeypatch)
    # The Go stub pins a fixture search path; git and ssh must still resolve so
    # the run reaches the credential boundary rather than tool discovery.
    monkeypatch.setattr(
        build_toolchain,
        "capture_operator_search_path",
        lambda: build_toolchain.OperatorSearchPath(
            tuple(os.environ.get("PATH", "").split(os.pathsep))
        ),
    )
    for name in (
        git_admission.OPERATOR_SSH_IDENTITY_ENV,
        git_admission.OPERATOR_SSH_AGENT_ENV,
    ):
        monkeypatch.delenv(name, raising=False)

    result = installer.install(config)[0]

    assert result.errors
    assert any(
        git_admission.SSH_CREDENTIAL_MISSING in error for error in result.errors
    ), result.errors
    shim = project / ".agents/bin" / (
        "external-tool.cmd" if os.name == "nt" else "external-tool"
    )
    assert not shim.exists()
    assert not (csk_home / "external-builds" / "artifacts").exists()
    assert not (project / ".agents/skills/external-skill/.csk-install.json").exists()
