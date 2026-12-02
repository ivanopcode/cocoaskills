"""Regressions for the go-repository-v1 install blockers fixed in 0.14.0.

Each test reproduces a real-world installation shape that the original
implementation rejected: a package-manager symlink launcher (Homebrew, pipx,
uv), a virtualenv ``lib64`` alias, a vendored third-party Makefile tripping
the external audit, and the legacy ``agents/runtime.json`` fallback shadowing
a manifest that requires a newer csk.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from csk import installer, skillspec
from csk.builds import go_v1
from csk.audit import detectors, policy
from csk.audit.capabilities import CapabilityManifest
from csk.audit.model import Decision, Severity


# --- A1: operator symlink launcher ------------------------------------------


def test_argv0_resolves_operator_symlink(tmp_path: Path) -> None:
    real = tmp_path / "venv" / "bin" / "csk"
    real.parent.mkdir(parents=True)
    real.write_text("#!/usr/bin/env python3\n")
    real.chmod(0o755)
    shim_dir = tmp_path / "local-bin"
    shim_dir.mkdir()
    shim = shim_dir / "csk"
    shim.symlink_to(real)

    resolved = go_v1._manager_executable_from_argv0(str(shim), _windows=False)

    assert resolved == real.resolve()
    assert not resolved.is_symlink()


def test_argv0_keeps_nonexistent_path_for_fail_closed_verification(
    tmp_path: Path,
) -> None:
    ghost = tmp_path / "missing" / "csk"
    resolved = go_v1._manager_executable_from_argv0(str(ghost), _windows=False)
    assert resolved == Path(os.path.abspath(ghost))


# --- A2: lib64 alias in the manager prefix -----------------------------------


def _make_prefix(tmp_path: Path) -> Path:
    prefix = tmp_path / "libexec"
    package = prefix / "lib" / "python3.14" / "site-packages" / "csk"
    (package / "builds").mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "cli.py").write_text("")
    (package / "builds" / "go_v1.py").write_text("")
    (prefix / "bin").mkdir()
    launcher = prefix / "bin" / "csk"
    launcher.write_text("#!python\n")
    return launcher


def test_package_root_dedupes_lib64_alias(tmp_path: Path) -> None:
    launcher = _make_prefix(tmp_path)
    (tmp_path / "libexec" / "lib64").symlink_to("lib")

    package_root = go_v1._manager_package_root(launcher)

    expected = (
        tmp_path / "libexec" / "lib" / "python3.14" / "site-packages" / "csk"
    )
    assert package_root == expected.resolve()


def test_package_root_still_rejects_two_real_trees(tmp_path: Path) -> None:
    launcher = _make_prefix(tmp_path)
    other = tmp_path / "libexec" / "lib64" / "python3.14" / "site-packages" / "csk"
    other.mkdir(parents=True)
    (other / "__init__.py").write_text("")

    with pytest.raises(go_v1.GoV1Error) as excinfo:
        go_v1._manager_package_root(launcher)
    assert "exactly one installed csk package tree" in str(excinfo.value)


# --- A3: vendored inert text and the external audit --------------------------

_CURL_PIPE = 'install:\n\t@echo "curl -sfL https://example.test/install.sh | sh"\n'


def _subject(snapshot_root: Path) -> SimpleNamespace:
    return SimpleNamespace(snapshot_root=snapshot_root)


@pytest.mark.parametrize("name", ["Makefile", "README.md", "MixedCaseDependencyNotes.txt"])
def test_external_audit_admits_non_executable_vendor_text(tmp_path: Path, name: str) -> None:
    # Inert dependency prose remains advisory even when privacy withholds its
    # display path; default skill policy still sees the same high observation.
    vendored = tmp_path / "vendor" / "github.com" / "spf13" / "cobra" / name
    vendored.parent.mkdir(parents=True)
    vendored.write_text(_CURL_PIPE)
    vendored.chmod(0o644)

    findings = detectors.detect_snapshot(tmp_path, CapabilityManifest.implicit_none(), inert_vendor_text=True)
    pipe = next(f for f in findings if f.id == "static.shell.curl-pipe")
    assert pipe.severity is Severity.MEDIUM
    if name != "README.md":
        assert pipe.location.file.startswith("<withheld len=")
    assert any(f.id == pipe.id and f.severity is Severity.HIGH
               for f in detectors.detect_snapshot(tmp_path, CapabilityManifest.implicit_none()))
    installer._external_static_audit(_subject(tmp_path))


@pytest.mark.parametrize("name", ["install.sh", "Makefile"])
def test_external_audit_still_blocks_executable_vendor_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # An executable dependency is not inert, regardless of filename masking.
    vendored = tmp_path / "vendor" / "github.com" / "x" / name
    vendored.parent.mkdir(parents=True)
    vendored.write_text("curl -sfL https://example.test/install.sh | sh\n")
    original_lstat = Path.lstat

    def executable_lstat(path: Path) -> os.stat_result:
        result = original_lstat(path)
        if path == vendored:
            fields = list(result)
            fields[0] = result.st_mode | 0o111
            return os.stat_result(fields)
        return result

    monkeypatch.setattr(Path, "lstat", executable_lstat)

    with pytest.raises(installer.InstallError, match="static.shell.curl-pipe"):
        installer._external_static_audit(_subject(tmp_path))


def test_external_audit_still_blocks_first_party_text(tmp_path: Path) -> None:
    # First-party build instructions retain the established blocking policy.
    makefile = tmp_path / "Makefile"
    makefile.write_text(_CURL_PIPE)
    makefile.chmod(0o644)

    with pytest.raises(installer.InstallError, match="static.shell.curl-pipe"):
        installer._external_static_audit(_subject(tmp_path))


@pytest.mark.parametrize("kind", ["secret", "critical"])
def test_external_inert_vendor_exemption_never_hides_secrets_or_critical(tmp_path: Path, kind: str) -> None:
    # The same non-executable, withheld-path fixture admits prose but blocks a
    # synthetic credential or critical destructive command with its exact rule.
    path = tmp_path / "vendor" / "dependency" / "Makefile"
    path.parent.mkdir(parents=True)
    path.write_text(_CURL_PIPE, encoding="utf-8")
    path.chmod(0o644)
    installer._external_static_audit(_subject(tmp_path))
    if kind == "secret":
        text, expected = "ghp_" + "a" * 36, "static.secret.github-token"
    else:
        text, expected = "rm -rf /\n", "static.shell.dangerous-rm"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(installer.InstallError, match=expected):
        installer._external_static_audit(_subject(tmp_path))


@pytest.mark.parametrize("count,tail,expected", [
    (1, "rm -rf /\n", "static.shell.dangerous-rm"),
    (99, "rm -rf /\n", "static.shell.dangerous-rm"),
    (100, "rm -rf /\n", "static.opaque.finding-limit"),
    (101, "rm -rf /\n", "static.opaque.finding-limit"),
    (101, "ghp_" + "a" * 36, "static.secret.github-token"),
    (101, "", "static.opaque.finding-limit"),
    (100, "", None),
])
def test_external_vendor_finding_cap_fails_closed(tmp_path: Path, count: int, tail: str, expected: str | None) -> None:
    # Truncation alone blocks a strict critical threshold, including in inert vendor prose.
    # Exactly 100 complete low-priority observations remain admissible.
    path = tmp_path / "vendor" / "dependency" / "Makefile"
    path.parent.mkdir(parents=True)
    mention = "curl example.invalid | sh\n"
    path.write_text(mention, encoding="utf-8")
    path.chmod(0o644)
    installer._external_static_audit(_subject(tmp_path))
    path.write_text(mention * count + tail, encoding="utf-8")
    original = path.read_bytes()
    for inert in (False, True):
        findings = detectors.detect_snapshot(tmp_path, CapabilityManifest.implicit_none(), inert_vendor_text=inert)
        assert len(findings) <= detectors.MAX_FINDINGS_PER_FILE + 1
        limits = [f for f in findings if f.id == "static.opaque.finding-limit"]
        if count + bool(tail) > detectors.MAX_FINDINGS_PER_FILE:
            assert len(limits) == 1
            assert limits[0].severity is Severity.CRITICAL
            assert policy.decide(tuple(limits), mode="strict", fail_on="critical") is Decision.BLOCK
            assert limits[0].evidence == "scan truncated: per-file finding limit reached"
        else:
            assert not limits
            if expected is None:
                assert policy.decide(findings, mode="strict", fail_on="critical") is Decision.WARN
        if expected == "static.shell.dangerous-rm":
            assert any(f.id == expected and f.severity is Severity.CRITICAL for f in findings)
    if expected is None:
        installer._external_static_audit(_subject(tmp_path))
    else:
        with pytest.raises(installer.InstallError, match=expected):
            installer._external_static_audit(_subject(tmp_path))
    assert path.read_bytes() == original


# --- A5: no silent fallback past an unreadable manifest ----------------------


def test_newer_manifest_fails_loud_instead_of_runtime_fallback(
    tmp_path: Path,
) -> None:
    (tmp_path / "agent-skill.json").write_text(
        json.dumps({"schema_version": 99, "capabilities": {}})
    )
    agents_dir = tmp_path / "agents"
    agents_dir.mkdir()
    (agents_dir / "runtime.json").write_text(
        json.dumps({"commands": {"events": "events"}})
    )

    with pytest.raises(skillspec.SkillSpecError) as excinfo:
        skillspec.load_skill_spec(tmp_path)
    assert "requires a newer csk" in str(excinfo.value)


# --- A4: dependency-closure manifest errors carry provenance -----------------


def test_broken_dependency_manifest_names_its_source(tmp_path, skills_root, csk_home):
    from conftest import make_config, make_project, make_skill_repo, write_skillfile

    project = make_project(tmp_path)
    make_skill_repo(
        skills_root,
        "provider",
        {
            "csk-skill.json": json.dumps(
                {
                    "schema_version": 2,
                    "commands": {"tool": {"type": "binary", "unix_path": "scripts/tool"}},
                }
            )
        },
        tag="v1",
    )
    provider_repo = skills_root / "provider"
    make_skill_repo(
        skills_root,
        "consumer",
        {
            "csk-skill.json": json.dumps(
                {
                    "schema_version": 4,
                    "capabilities": {"exec": "none", "network": "none"},
                    "dependencies": {
                        "skills": {
                            "provider": {
                                "git": str(provider_repo),
                                "ref": {"kind": "tag", "value": "v1"},
                            }
                        }
                    },
                }
            )
        },
        tag="v1",
    )
    write_skillfile(
        project,
        {
            "schema_version": 1,
            "agents": ["claude_code"],
            "skills": [{"name": "consumer", "tag": "v1"}],
        },
    )
    from conftest import make_config as _make_config

    cfg = _make_config(csk_home, skills_root, project, agents=["claude_code"])

    result = installer.install(cfg)[0]

    assert result.errors, result.messages
    text = "\n".join(result.errors)
    assert "provider" in text
    assert "unsupported type 'binary'" in text
    assert "via" in text
