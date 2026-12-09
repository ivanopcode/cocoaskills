from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from csk import deprecation, git_trust, locking
from csk.config import GlobalConfig, ProjectConfig

import git_session_isolation
from child_cli_environment import owned_cli_environment
from draft_sources_accounting import record as _record_draft_sources_outcome
from git_fixture_isolation import check_own_git_dir, discover_git_dir, run_fixture_git


# Each test models a fresh manager process. Within one test, retries, projects
# and later installs retain the same fail-closed build/acquisition state.
@pytest.fixture(autouse=True)
def isolated_acquisition_lifecycle() -> Iterator[None]:
    from csk import build_repository_pipeline

    # An independent patch context preserves body-monkeypatch teardown order.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(build_repository_pipeline, "_PASS_STATE",
                      build_repository_pipeline.AcquisitionPassState())
        yield


def run(cmd: list[str], cwd: Path, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    if cmd and Path(cmd[0]).name in ("git", "git.exe"):
        # Fixture git children run through the one shared runner: an ambient
        # GIT_DIR/GIT_WORK_TREE once redirected a fixture's config writes
        # into the enclosing checkout (BUG-261004-473myt). The caller's own
        # git path (cmd[0]) is the one executed, never a PATH lookup.
        proc = run_fixture_git(cmd[1:], cwd=cwd, check=False, executable=cmd[0])
        if check and proc.returncode != 0:
            raise AssertionError(
                f"{cmd} failed in {cwd}\nstdout={proc.stdout}\nstderr={proc.stderr}"
            )
        return proc
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise AssertionError(f"{cmd} failed in {cwd}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def assert_own_git_repo(path: Path) -> None:
    """Prove the discovered repository is this fixture's own before config writes.

    Backstop for a redirector the scrub in ``run`` does not know: every
    fixture init or clone that goes on to write git config calls this first.
    """
    check_own_git_dir(path, discover_git_dir(path))


def init_git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    run(["git", "init"], path)
    run(["git", "branch", "-M", "main"], path)
    assert_own_git_repo(path)
    run(["git", "config", "user.name", "Test User"], path)
    run(["git", "config", "user.email", "test@example.com"], path)
    return path


def commit_all(path: Path, message: str = "commit") -> str:
    run(["git", "add", "."], path)
    run(["git", "commit", "-m", message], path)
    return run(["git", "rev-parse", "HEAD"], path).stdout.strip()


def write_files(root: Path, files: dict[str, str | bytes]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")


@pytest.fixture
def skills_root(tmp_path: Path) -> Path:
    root = tmp_path / "skills"
    root.mkdir()
    return root


def _generated_git_ca() -> bytes:
    """Generate public CA bytes without persisting its private key."""
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Generated test root")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture(scope="session")
def incidental_git_ca(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Keep incidental Git operations independent of the host's CA package."""
    path = tmp_path_factory.mktemp("git-ca") / "ca.pem"
    path.write_bytes(_generated_git_ca())
    return path


@pytest.fixture
def git_ca_bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A mutable generated CA for explicit HTTPS trust contract tests."""
    path = tmp_path / "ca.pem"
    path.write_bytes(_generated_git_ca())
    monkeypatch.setenv("CSK_GIT_CA_BUNDLE", str(path))
    git_trust._VALIDATED.clear()
    return path


@pytest.fixture
def csk_home(tmp_path: Path) -> Path:
    home = tmp_path / ".cocoaskills"
    # Provision the way csk provisions its own home: a plain mkdir does not
    # give the home the private state the protected build cache requires on
    # Windows, where new objects belong to the token owner.
    locking.provision_new_manager_home(home)
    return home


def make_skill_repo(
    skills_root: Path,
    name: str,
    files: dict[str, str | bytes] | None = None,
    *,
    tag: str | None = None,
) -> tuple[Path, str]:
    repo = init_git_repo(skills_root / name)
    base = {
        "SKILL.md": "---\nname: test\n---\n\n# Test\n",
    }
    if files:
        base.update(files)
    write_files(repo, base)
    commit = commit_all(repo, "skill")
    if tag:
        run(["git", "tag", tag], repo)
    return repo, commit


def make_project(tmp_path: Path, name: str = "project", *, gitignore: bool = True) -> Path:
    project = init_git_repo(tmp_path / name)
    if gitignore:
        write_files(
            project,
            {
                ".gitignore": ".agents/\n.claude/skills/\n.codex/skills/\n.gemini/skills/\n.cursor/rules/\n",
            },
        )
        commit_all(project, "gitignore")
    return project


def write_skillfile(project: Path, data: dict) -> None:
    (project / "Skillfile.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def set_path_with_git_without_go(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    git_executable = shutil.which("git")
    if git_executable is None:
        raise AssertionError("test requires git on the original PATH")

    isolated_bin = tmp_path / "no-go-bin"
    isolated_bin.mkdir()
    native_git_name = Path(git_executable).name
    (isolated_bin / native_git_name).symlink_to(git_executable)
    monkeypatch.setenv("PATH", str(isolated_bin))

    if shutil.which("git") is None:
        raise AssertionError("isolated PATH must preserve git")
    if shutil.which("go") is not None:
        raise AssertionError("isolated PATH must exclude Go")


def make_config(csk_home: Path, skills_root: Path, project: Path, *, agents: list[str] | None = None) -> GlobalConfig:
    agents = agents or ["codex_cli", "claude_code", "cursor"]
    return GlobalConfig(
        path=csk_home / "config.json",
        skills_root=skills_root,
        preferred_locale="ru",
        default_agents=agents,
        adapter_mode="auto",
        worktree_alias_pattern="[A-Z]+-[0-9]+",
        projects={
            "app": ProjectConfig(alias="app", path=project, agents=agents),
        },
    )


@pytest.fixture(scope="session", autouse=True)
def _csk_git_session_isolation(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[None]:
    """Isolate the whole session's git environment and arm the tripwire.

    Session-level fix for BUG-261004-473myt: before any test runs, every
    ``GIT_*`` variable is removed from the pytest process and
    session-private git inputs are pinned, so every child process inherits
    them however it is spawned. The tripwire snapshots each repository
    enclosing the test run (and the session tmp root) and fails the session
    if any of them changes. Tests may still set their own explicit
    ``GIT_*`` for their fixture repositories.
    """
    try:
        with git_session_isolation.session_isolated(tmp_path_factory):
            yield
    except git_session_isolation.TripwireBreach as exc:
        pytest.fail(str(exc), pytrace=False)


@pytest.fixture(autouse=True)
def stable_env(tmp_path: Path, incidental_git_ca: Path) -> Iterator[None]:
    # Autouse setup precedes the body's monkeypatch fixture, whose teardown
    # must restore filesystem probes before owned scratch is removed. Keep our
    # environment patch separate; never undo the test's patches ourselves.
    with pytest.MonkeyPatch.context() as environment:
        deprecation.reset_for_tests()
        environment.delenv("CSK_CONFIG", raising=False)
        for headless_var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
            environment.delenv(headless_var, raising=False)
        environment.setenv("CSK_GIT_CA_BUNDLE", str(incidental_git_ca))
        environment.setenv("HOME", str(tmp_path / "home"))
        environment.setenv("USERPROFILE", str(tmp_path / "home"))
        # Child-only defaults leave parent tempfile caching and short-path
        # fixtures on the caller's original temp environment.
        with owned_cli_environment(tmp_path / "cli-tmp"):
            yield


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    """Feed the draft-sources category counts; a no-op for every other file.

    Scoped by node-id filename to ``test_draft_sources_conformance.py``:
    the accounting test at the end of that module needs per-test
    outcomes, which only a hook can see. A skip records as skipped in
    whatever phase raised it (a setup-phase skip is the canonical
    shape of a skip marker or a fixture-level skip); a setup failure
    records the test as failed without a body run; a teardown failure
    overwrites the call-phase outcome.
    """
    if not report.nodeid.split("::")[0].endswith("test_draft_sources_conformance.py"):
        return
    if report.when == "call":
        if report.passed:
            _record_draft_sources_outcome(report.nodeid, "passed")
        elif report.skipped:
            _record_draft_sources_outcome(report.nodeid, "skipped")
        else:
            _record_draft_sources_outcome(report.nodeid, "failed")
    elif report.skipped:
        _record_draft_sources_outcome(report.nodeid, "skipped")
    elif report.failed:
        _record_draft_sources_outcome(report.nodeid, "failed")


@pytest.fixture
def required_go_e2e_host(monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """Bind a required native E2E run to its installed manager and Go family."""
    manager_value = os.environ.get("CSK_GO_V1_MANAGER_EXECUTABLE")
    go_value = os.environ.get("CSK_GO_V1_GO_EXECUTABLE")
    required = os.environ.get("CSK_E2E_REQUIRED_PLATFORM")
    if not manager_value or not go_value:
        if required:
            pytest.fail(
                "required Go E2E host lacks CSK_GO_V1_MANAGER_EXECUTABLE or "
                "CSK_GO_V1_GO_EXECUTABLE"
            )
        pytest.skip("real Go E2E manager/toolchain inputs are not configured")
    manager_path = shutil.which(manager_value) or manager_value
    go_path = shutil.which(go_value) or go_value
    manager = Path(manager_path).resolve(strict=True)
    go = Path(go_path).resolve(strict=True)
    version = subprocess.run(
        [go, "version"],
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    expected_family = os.environ.get("CSK_E2E_GO_FAMILY", "1.27")
    version_parts = version.strip().split()
    reported_version = version_parts[2].removeprefix("go") if len(version_parts) >= 3 else ""
    reported_family = ".".join(reported_version.split(".")[:2])
    if reported_family != expected_family:
        pytest.fail(
            f"Go E2E requires the {expected_family} family, got {version.strip()!r}"
        )
    monkeypatch.setattr("sys.argv", [str(manager)])
    monkeypatch.setenv("PATH", os.pathsep.join((str(go.parent), os.environ.get("PATH", ""))))
    return manager, go
