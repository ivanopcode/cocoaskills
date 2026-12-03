from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from conftest import make_project
from csk import gitignore_gate


def test_gitignore_gate_blocks_missing_entries(tmp_path):
    project = make_project(tmp_path, gitignore=False)
    with pytest.raises(gitignore_gate.GitignoreError):
        gitignore_gate.ensure_ignored(project, [".agents/"])


def test_fix_gitignore_appends_missing_entries(tmp_path):
    project = make_project(tmp_path, gitignore=False)
    gitignore_gate.ensure_ignored(project, [".agents/", ".claude/skills/"], fix=True)
    text = (project / ".gitignore").read_text(encoding="utf-8")
    assert ".agents/" in text
    assert ".claude/skills/" in text



# m3: without hard links (exFAT, FAT, SMB, some FUSE; os.link raises ENOTSUP) a missing Git
# info/exclude or .gitignore is still created, with the staged bytes, by exclusive creation and no
# temporary file is left. A file that appears meanwhile still refuses and keeps the other writer's
# bytes, and any other link error refuses as before without creating the file.
@pytest.mark.parametrize("site", ["exclude", "gitignore"])
@pytest.mark.parametrize("case", ["unsupported", "raced", "other-error"])
def test_missing_ignore_file_created_without_hard_links(tmp_path, monkeypatch, site, case):
    import errno as errno_module

    from csk import gitignore_gate

    if site == "exclude":
        path = tmp_path / "info" / "exclude"
        path.parent.mkdir()
    else:
        path = tmp_path / ".gitignore"

    def link(source, destination, *args, **kwargs):
        if case == "raced":
            Path(destination).write_bytes(b"other writer\n")
        raise OSError(errno_module.EACCES if case == "other-error" else errno_module.ENOTSUP, "link")

    monkeypatch.setattr(gitignore_gate.os, "link", link)

    def publish():
        if site == "exclude":
            gitignore_gate.write_exclude(path, b"/generated\n", expected=b"")
        else:
            gitignore_gate.append_entries(path, ["/generated"])

    if case == "unsupported":
        publish()
        assert b"/generated" in path.read_bytes()
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) & 0o600 == 0o600
    else:
        with pytest.raises((gitignore_gate.ExcludeError, gitignore_gate.GitignoreError)):
            publish()
        if case == "raced":
            assert path.read_bytes() == b"other writer\n"
        else:
            assert not path.exists()
    assert sorted(p.name for p in path.parent.iterdir()) == [path.name] * path.exists()
