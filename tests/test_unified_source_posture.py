from __future__ import annotations

import json
import os
from dataclasses import replace

import pytest

from csk import agent_cli, cli, config, global_install, installer
from csk.agent_profiles_store import ProfileError


# An empty hardened allowlist refuses before project registration, Git work or store creation.
@pytest.mark.parametrize("argv", [
    ("install",), ("update",), ("upgrade",), ("global", "install"), ("global", "update"),
    ("profile", "install", "/missing-role"), ("profile", "update"),
])
def test_source_allowlist_precedes_mutation(tmp_path, monkeypatch, capsys, argv):
    home = tmp_path / "manager"
    home.mkdir(mode=0o700)
    path = home / "config.json"
    path.write_text(json.dumps({"schema_version": 3, "skills_root": str(home / "skills"),
                               "projects": {}, "security_posture": "hardened", "allowed_sources": []}))
    before = path.read_bytes()
    monkeypatch.setenv("CSK_CONFIG", str(path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.chdir(tmp_path)
    if argv[0] == "profile":
        # The profile handler enforces posture before its first filesystem operation on every host.
        args = agent_cli.command_parser("profile").parse_args(argv[1:])
        with pytest.raises(ProfileError) as refusal:
            args.agent_handler(args)
        assert refusal.value.code == "source_allowlist_empty"

    result = cli.main(list(argv))
    message = capsys.readouterr().err
    if argv[0] == "profile" and os.name != "posix":
        # Public dispatch refuses unsupported managed profiles before invoking the handler.
        assert result == 2
        assert message.strip() == "environment_platform_unsupported"
    else:
        assert result != 0
        assert "source_allowlist_empty" in message
    assert tuple(home.iterdir()) == (path,)
    assert path.read_bytes() == before


# An explicit allowed source enables the same API, and permissive first-run defaults stay usable.
def test_source_allowlist_controls(tmp_path):
    cfg = config.default_config(tmp_path / "manager" / "config.json")
    assert installer.install(cfg) == []
    hardened = replace(cfg, security_posture="hardened")
    with pytest.raises(installer.InstallError, match="source_allowlist_empty"):
        installer.install(hardened)
    with pytest.raises(installer.InstallError, match="source_allowlist_empty"):
        global_install.install(hardened)
    assert global_install.update(hardened).failed
    admitted = replace(hardened, allowed_sources=("example.test/team",))
    assert installer.install(admitted) == []
    assert not cfg.path.parent.exists()
