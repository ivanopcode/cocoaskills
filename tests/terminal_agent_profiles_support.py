"""Operation-level terminal fixtures for profile management and managed launches."""
from __future__ import annotations

import hashlib
import json
import os
from functools import partial

from csk import cli
from test_agent_profiles import package


def _home(tmp_path, monkeypatch, name="manager"):
    home = tmp_path / name
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "native-home"))
    monkeypatch.chdir(tmp_path)
    return home


def _refusal(argv, capsys, code, *, exit_code=2):
    assert cli.main(argv) == exit_code
    result = capsys.readouterr()
    assert (result.out, result.err) == ("", f"{code}\n")


def _arguments(path, source, value):
    fixed = {
        ("profile", "list"): [],
        ("profile", "migrate-global"): [],
        ("profile", "generations", "inspect-draft"): ["--pair", value],
        ("profile", "tools", "stage"): ["--archive", str(source), "--platform", "darwin-arm64"],
        ("profile", "install"): [str(source), "--as", value],
        ("profile", "import"): ["--as", value],
        ("profile", "exec"): [value, "--", "demo"],
        ("profile", "prepare"): [value, "--non-interactive"],
        ("profile", "use"): [value, "--target", "xcode-coding-assistant"],
        ("profile", "compose", "add"): [value, str(source)],
        ("profile", "compose", "remove"): [value, str(source)],
        ("profile", "generations", "inspect"): [value, "a" * 64],
        ("profile", "generations", "activate"): [value, "a" * 64],
    }
    if path[0] == "run":
        return ["run", "--harness", "claude", "--profile", value, "--check"]
    return [*path, *fixed.get(path, [value])]


def _operation(path, tmp_path, monkeypatch, capsys, field, value):
    source = tmp_path / "source"
    args = _arguments(path, source, value)
    if path == ("profile", "generations", "inspect-draft"):
        # Pair selection rejects arbitrary names without echoing them as a diagnosis.
        home = _home(tmp_path, monkeypatch)
        _refusal([*path, "--pair", value], capsys, "generation_pair_unknown")
        return not list(home.iterdir())

    if os.name != "posix":
        # This closed platform refuses before using paths, opening a runtime or applying a profile.
        home = _home(tmp_path, monkeypatch)
        assert cli.main(args) == 2
        result = capsys.readouterr()
        assert not result.out and result.err == "environment_platform_unsupported\n"
        return not list(home.iterdir())

    if path == ("profile", "tools", "stage"):
        # The archive output carries the real verified destination, even with control characters in its parent.
        from csk import agent_tool_catalog as catalog
        home = _home(tmp_path, monkeypatch, name=value)
        archive = tmp_path / "verified-archive"
        archive.write_bytes(b"archive fixture")
        sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        monkeypatch.setitem(catalog.UV_ASSETS, "darwin-arm64", ("fixture", sha))
        assert cli.main([*path, "--platform", "darwin-arm64", "--archive", str(archive)]) == 0
        result = capsys.readouterr()
        assert not result.err
        destination = home / "tools/downloads" / (sha + ".tar.gz")
        return json.loads(result.out) == {"archive": str(destination), "sha256": sha} and destination.read_bytes() == archive.read_bytes()

    home = _home(tmp_path, monkeypatch)
    if path == ("profile", "migrate-global"):
        # A foreign global install name refuses before a default profile is recorded.
        from csk.global_install import global_skills_root
        assert cli.main(list(path)) == 0
        assert capsys.readouterr().out == ""
        (global_skills_root(home) / value).mkdir(parents=True, mode=0o700)
        _refusal(list(path), capsys, "profile_name_invalid")
        return not (home / "environments/profiles/default.json").exists()


    from csk import agent_profiles
    registry, _, _ = agent_profiles._locations(home, create=True)
    if path == ("profile", "list"):
        # Registration filenames are untrusted input to the listing.
        assert cli.main(list(path)) == 0 and json.loads(capsys.readouterr().out) == []
        suspect = registry / (value + ".json")
        suspect.write_bytes(b"{}")
        _refusal(list(path), capsys, "profile_name_invalid")
        return suspect.read_bytes() == b"{}"

    if path[0] == "run":
        # The supplied profile name reaches the resolver before the native adapter may run.
        _refusal(args, capsys, "profile_name_invalid")
        return not list(registry.iterdir())

    code = "profile_source_invalid" if path == ("profile", "prepare") else "profile_name_invalid"
    if path == ("profile", "install"):
        package(source)
        file = source / "agent-context.json"
        manifest = json.loads(file.read_bytes())
        manifest["context"]["modules"] = [{"path": "root.md"}]
        file.write_text(json.dumps(manifest))
    # None of the rejected operands may become an active registration or silently change machine settings.
    _refusal(args, capsys, code)
    return not list(registry.iterdir()) and not (home / "config.json").exists()


_PROFILE_FIELDS = {
    ("profile", "install"): "alias",
    ("profile", "import"): "alias",
    ("profile", "list"): "registration_filename",
    ("profile", "status"): "profile",
    ("profile", "rollback"): "profile",
    ("profile", "use"): "profile",
    ("profile", "update"): "profile",
    ("profile", "remove"): "profile",
    ("profile", "exec"): "profile",
    ("profile", "prepare"): "operand",
    ("profile", "migrate-global"): "installed_name",
    ("profile", "tools", "stage"): "archive_destination",
    ("profile", "generations", "inspect-draft"): "pair",
    **{("profile", "compose", op): "profile" for op in ("add", "remove", "list")},
    **{("profile", "generations", op): "profile" for op in ("list", "inspect", "activate", "rollback")},
    ("run",): "profile",
}
PROFILE_COVERAGE = {path: (partial(_operation, path), (field,)) for path, field in _PROFILE_FIELDS.items()}
