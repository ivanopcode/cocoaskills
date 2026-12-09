from __future__ import annotations

import errno
import json
from pathlib import Path

import pytest

from csk import config as csk_config


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _user_config(tmp_path: Path, extra: dict) -> Path:
    path = tmp_path / "user" / "config.json"
    base = {"schema_version": 1, "skills_root": str(tmp_path / "skills"), "projects": {}}
    base.update(extra)
    _write(path, base)
    return path


def test_locked_key_overrides_user_value(tmp_path, monkeypatch):
    system_path = tmp_path / "system.json"
    _write(
        system_path,
        {
            "schema_version": 1,
            "locked": ["allowed_sources"],
            "allowed_sources": ["gitlab.corp/skills/"],
        },
    )
    user_path = _user_config(tmp_path, {"allowed_sources": ["evil.example/"]})
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system_path))

    cfg = csk_config.load_config(user_path)
    assert cfg.allowed_sources == ("gitlab.corp/skills/",)


def test_locked_override_attempt_warns(tmp_path, monkeypatch, capsys):
    system_path = tmp_path / "system.json"
    _write(
        system_path,
        {"schema_version": 1, "locked": ["disable_builtin_registries"], "disable_builtin_registries": True},
    )
    user_path = _user_config(tmp_path, {"disable_builtin_registries": False})
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system_path))

    cfg = csk_config.load_config(user_path)
    assert cfg.disable_builtin_registries is True
    assert "locked" in capsys.readouterr().err


def test_unlocked_system_key_is_a_default(tmp_path, monkeypatch):
    system_path = tmp_path / "system.json"
    _write(
        system_path,
        {"schema_version": 1, "audit_registries": [{"name": "corp", "url": "https://corp.example"}]},
    )
    # User does not set audit_registries, so the system default applies.
    user_path = _user_config(tmp_path, {})
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system_path))

    cfg = csk_config.load_config(user_path)
    assert [r.name for r in cfg.audit_registries] == ["corp"]


def test_unlocked_system_key_yields_to_user(tmp_path, monkeypatch):
    system_path = tmp_path / "system.json"
    _write(
        system_path,
        {"schema_version": 1, "audit_registries": [{"name": "corp", "url": "https://corp.example"}]},
    )
    user_path = _user_config(
        tmp_path, {"audit_registries": [{"name": "mine", "url": "https://mine.example"}]}
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system_path))

    cfg = csk_config.load_config(user_path)
    assert [r.name for r in cfg.audit_registries] == ["mine"]


def test_locked_key_must_be_set_in_system_config(tmp_path, monkeypatch):
    system_path = tmp_path / "system.json"
    _write(system_path, {"schema_version": 1, "locked": ["allowed_sources"]})
    user_path = _user_config(tmp_path, {})
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system_path))

    with pytest.raises(csk_config.ConfigError, match="locks 'allowed_sources' but does not set it"):
        csk_config.load_config(user_path)


@pytest.mark.parametrize(
    "system_data",
    [
        {"locked": []},
        {"schema_version": 999, "locked": []},
        {"schema_version": 1, "locked": ["projects"]},
        {"schema_version": 1, "locked": ["audit", "audit"], "audit": {}},
        {"schema_version": 1, "typo": True},
    ],
)
def test_malformed_system_configuration_fails_closed(tmp_path, monkeypatch, system_data):
    system_path = tmp_path / "system.json"
    _write(system_path, system_data)
    user_path = _user_config(tmp_path, {})
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system_path))
    with pytest.raises(csk_config.ConfigError):
        csk_config.load_config(user_path)


def test_no_system_config_is_transparent(tmp_path, monkeypatch):
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    user_path = _user_config(tmp_path, {"allowed_sources": ["mine.example/"]})
    # Point the system path at a nonexistent file via env to avoid reading /etc.
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent.json"))
    cfg = csk_config.load_config(user_path)
    assert cfg.allowed_sources == ("mine.example/",)


def test_registry_policy_parsing_and_roundtrip(tmp_path):
    cfg = csk_config.parse_config(
        {
            "schema_version": 1,
            "skills_root": str(tmp_path / "skills"),
            "projects": {},
            "audit": {"registry_policy": "strict"},
        },
        tmp_path / "config.json",
    )
    assert cfg.audit.registry_policy == "strict"
    csk_config.save_config(cfg)
    reloaded = csk_config.load_config(tmp_path / "config.json")
    assert reloaded.audit.registry_policy == "strict"


def test_registry_policy_rejects_unknown(tmp_path):
    with pytest.raises(csk_config.ConfigError, match="registry_policy"):
        csk_config.parse_config(
            {
                "schema_version": 1,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "audit": {"registry_policy": "loose"},
            },
            tmp_path / "config.json",
        )


def test_absent_user_inherits_system_defaults_and_locks_without_writing(tmp_path, monkeypatch):
    # Built-in defaults fill holes only, while all system policy still applies on first use.
    user = tmp_path / "machine" / "settings.json"
    system = tmp_path / "system.json"
    monkeypatch.setenv("CSK_CONFIG", str(user))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    initial = csk_config.load_config()
    assert initial.skills_root == user.parent / "skills"
    assert initial.projects == {} and initial.default_agents == ["codex_cli"]
    assert initial.preferred_locale is None and initial.adapter_mode == "auto"
    _write(system, {
        "schema_version": 1,
        "skills_root": str(tmp_path / "company-skills"),
        "preferred_locale": "ru",
        "locked": ["allowed_sources"],
        "allowed_sources": ["example.test/company"],
    })
    effective = csk_config.load_config()
    assert effective.skills_root == tmp_path / "company-skills"
    assert effective.preferred_locale == "ru" and effective.allowed_sources == ("example.test/company",)
    assert not user.parent.exists()


@pytest.mark.parametrize("invalid", ["null", "[false]", "{bad", '{"schema_version":1,"locked":["allowed_sources"]}'])
def test_present_invalid_system_refuses_without_user_config(tmp_path, monkeypatch, invalid):
    # A damaged administrative policy cannot turn into default access, even on a fresh machine.
    system = tmp_path / "system.json"
    system.write_text(invalid, encoding="utf-8")
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    user = tmp_path / "fresh" / "config.json"
    with pytest.raises(csk_config.ConfigError, match="(must be a JSON object|Malformed JSON|does not set)"):
        csk_config.load_config(user)
    assert not user.parent.exists()
    assert system.read_text(encoding="utf-8") == invalid


@pytest.mark.parametrize("payload,reason", [
    ("{bad", "Malformed JSON"),
    ("[]", "must be a JSON object"),
    ('{"schema_version":1,"projects":{}}', "skills_root"),
])
def test_present_invalid_user_never_enters_first_run(tmp_path, monkeypatch, payload, reason):
    # A default from the system cannot repair a broken user file or supply its required skills_root.
    user = tmp_path / "config.json"
    system = tmp_path / "system.json"
    _write(system, {"schema_version": 1, "skills_root": str(tmp_path / "system-skills")})
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    user.write_text(payload, encoding="utf-8")
    with pytest.raises(csk_config.ConfigError, match=reason):
        csk_config.load_config(user)
    assert user.read_text(encoding="utf-8") == payload


# B6: a schema-1 user file without skills_root is refused even when the system config sets it
# (0.24.1 accepted that). The exact error names the user file and the system file and says which
# value to add to the user file; the CLI exits 2 with it and leaves both files unchanged. Controls:
# the same system file with skills_root in the user file loads, and without a system value the
# generic required-field error stays. An invalid system value is not offered as the value to copy.
@pytest.mark.parametrize("system_root", ["valid", "empty"])
def test_missing_user_skills_root_names_both_files(tmp_path, monkeypatch, capsys, system_root):
    from csk import cli

    user = tmp_path / "user" / "config.json"
    system = tmp_path / "system.json"
    root = str(tmp_path / "system-skills") if system_root == "valid" else ""
    _write(system, {"schema_version": 1, "skills_root": root})
    _write(user, {"schema_version": 1, "projects": {}})
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    monkeypatch.setenv("CSK_CONFIG", str(user))
    before = (user.read_bytes(), system.read_bytes())
    value = json.dumps(root) if system_root == "valid" else "a non-empty string path"
    expected = (
        f"Global config {user} is missing required field 'skills_root'. "
        f"The system config {system} sets skills_root, but schema_version 1 "
        f"also requires it in the user config file. Add \"skills_root\": {value} to {user}."
    )
    with pytest.raises(csk_config.ConfigError) as refused:
        csk_config.load_config(user)
    assert str(refused.value) == expected
    assert cli.main(["status"]) == cli.EXIT_POLICY
    assert expected in capsys.readouterr().err
    assert (user.read_bytes(), system.read_bytes()) == before
    if system_root == "valid":
        _write(user, {"schema_version": 1, "projects": {}, "skills_root": str(tmp_path / "skills")})
        assert csk_config.load_config(user).skills_root == tmp_path / "skills"
        _write(user, {"schema_version": 1, "projects": {}})
        _write(system, {"schema_version": 1})
        with pytest.raises(csk_config.ConfigError) as generic:
            csk_config.load_config(user)
        assert str(generic.value) == "Global config requires non-empty string field 'skills_root'"


def test_unreadable_user_file_never_enters_first_run(tmp_path, monkeypatch):
    # Read permission failures remain observable and leave the original record untouched.
    user = _user_config(tmp_path, {})
    original = user.read_bytes()
    real_read = csk_config.protocol_json.read_bytes

    def deny_user(path):
        if path == user:
            raise PermissionError("injected read denial")
        return real_read(path)

    with monkeypatch.context() as patch:
        patch.setattr(csk_config.protocol_json, "read_bytes", deny_user)
        with pytest.raises(csk_config.ConfigError, match="Cannot read global config.*injected read denial") as caught:
            csk_config.load_config(user)
        assert isinstance(caught.value.__cause__, PermissionError)
    assert csk_config.load_config(user).skills_root == tmp_path / "skills"
    assert user.read_bytes() == original


def test_dangling_leaf_or_ancestor_is_not_an_absent_config(tmp_path, monkeypatch):
    # A working linked home keeps its existing semantics, but a broken link must survive a refusal.
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "no-system"))
    home = tmp_path / "machine"
    link = tmp_path / "home-alias"
    user = link / "sub" / "config.json"
    try:
        link.symlink_to(home, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable: {exc}")
    with pytest.raises(csk_config.ConfigError, match="dangling ancestor"):
        csk_config.load_config(user)
    assert link.is_symlink() and not home.exists()
    (home / "sub").mkdir(parents=True)
    cfg = csk_config.load_config(user)
    assert cfg.skills_root == user.parent / "skills" and not user.exists()
    target = home / "missing"
    user.symlink_to(target)
    with pytest.raises(csk_config.ConfigError, match="dangling link"):
        csk_config.load_config(user)
    assert user.is_symlink() and not target.exists()


def test_failed_first_config_publication_is_atomic(tmp_path, monkeypatch):
    # A rejected publication leaves no partial canonical file or temp file, and retry succeeds.
    user = tmp_path / "machine" / "config.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "no-system"))
    cfg = csk_config.load_config(user)

    def refuse_publication(source, destination):
        assert destination == user
        assert csk_config.parse_config(json.loads(source.read_bytes()), user) == cfg
        raise PermissionError("injected publication refusal")

    with monkeypatch.context() as patch:
        patch.setattr(csk_config.os, "link", refuse_publication)
        with pytest.raises(csk_config.ConfigError, match="Cannot create global config.*injected publication refusal"):
            csk_config.ensure_config_file(cfg)
    assert list(user.parent.iterdir()) == []
    csk_config.ensure_config_file(cfg)
    assert list(user.parent.iterdir()) == [user]
    assert json.loads(user.read_text(encoding="utf-8")) == csk_config.validate_config(cfg)


def test_first_registration_preserves_competing_config(tmp_path, monkeypatch):
    # If another creator wins between the absence check and publication, keep that valid file intact.
    user = tmp_path / "machine" / "config.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "no-system"))
    expected = {"schema_version": 1, "projects": {}, "skills_root": str(tmp_path / "winner")}
    cfg = csk_config.load_config(user)
    link = csk_config.os.link

    def competing_create(source, destination):
        _write(destination, expected)
        link(source, destination)

    monkeypatch.setattr(csk_config.os, "link", competing_create)
    csk_config.ensure_config_file(cfg)
    assert json.loads(user.read_text(encoding="utf-8")) == expected
    assert list(user.parent.iterdir()) == [user]


def test_first_install_provisions_home_before_default_skills_root(tmp_path, monkeypatch):
    # First-run repository creation gives the manager home its normal private permissions.
    from csk import locking

    user = tmp_path / "new-home" / "config.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "no-system"))
    cfg = csk_config.load_config(user)
    observed = []
    provision = locking.provision_new_manager_home

    def observe(home):
        observed.append((home, home.exists()))
        provision(home)

    monkeypatch.setattr(locking, "provision_new_manager_home", observe)
    csk_config.validate_skills_root_for_work(cfg)
    assert observed == [(user.parent, False)]
    assert cfg.skills_root.is_dir() and not user.exists()


def test_registration_refuses_invalid_competing_file(tmp_path, monkeypatch):
    # An invalid competitor at the config destination causes refusal without rewriting its record.
    user = tmp_path / "machine" / "config.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "no-system"))
    cfg = csk_config.load_config(user)
    user.parent.mkdir()
    user.write_bytes(b"{")
    with pytest.raises(csk_config.ConfigError, match="Malformed JSON"):
        csk_config.ensure_config_file(cfg)
    assert user.read_bytes() == b"{" and list(user.parent.iterdir()) == [user]


@pytest.mark.parametrize("write", [csk_config.save_config, csk_config.ensure_config_file])
def test_first_write_keeps_system_only_values_in_system_file(tmp_path, monkeypatch, write):
    # First writes persist operator changes while future system policy and unlocked defaults remain live.
    from dataclasses import replace

    user = tmp_path / "new" / "config.json"
    system = tmp_path / "managed.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    _write(system, {
        "schema_version": 1, "preferred_locale": "en", "adapter_mode": "symlink",
        "allowed_sources": ["old.example.test"], "locked": ["allowed_sources"],
    })
    write(replace(csk_config.load_config(user), preferred_locale="ru"))
    raw = json.loads(user.read_bytes())
    assert raw["preferred_locale"] == "ru" and raw["skills_root"] == str(user.parent / "skills")
    assert "adapter_mode" not in raw and "allowed_sources" not in raw
    _write(system, {"schema_version": 1, "preferred_locale": "pl", "adapter_mode": "copy"})
    loaded = csk_config.load_config(user)
    assert loaded.preferred_locale == "ru" and loaded.adapter_mode == "copy" and loaded.allowed_sources == ()


def test_explicit_bootstrap_value_equal_to_system_default_persists(tmp_path, monkeypatch):
    # An explicit operator choice remains explicit even when the system currently selects the same value.
    user = tmp_path / "new" / "config.json"
    system = tmp_path / "system.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    _write(system, {"schema_version": 1, "preferred_locale": "ru"})
    csk_config.save_config(csk_config.default_config(user, explicit_fields=frozenset({"preferred_locale"})))
    assert json.loads(user.read_bytes())["preferred_locale"] == "ru"
    _write(system, {"schema_version": 1, "preferred_locale": "en"})
    assert csk_config.load_config(user).preferred_locale == "ru"


def test_competing_first_mutations_preserve_the_winning_registration(tmp_path, monkeypatch):
    # Only the first writer publishes. A retry loads that winner before adding its own project.
    path = tmp_path / "machine" / "config.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "no-system"))
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    left = csk_config.add_project(csk_config.load_config(path), "first", first)
    right = csk_config.add_project(csk_config.load_config(path), "second", second)
    csk_config.save_config(left)
    winner = path.read_bytes()
    with pytest.raises(csk_config.ConfigError, match="retry with the current configuration"):
        csk_config.save_config(right)
    assert path.read_bytes() == winner and list(path.parent.iterdir()) == [path]
    csk_config.save_config(csk_config.add_project(csk_config.load_config(path), "second", second))
    assert set(csk_config.load_config(path).projects) == {"first", "second"}


@pytest.mark.parametrize("side", ["global", "system"])
@pytest.mark.parametrize("error", [errno.EACCES, errno.ENOTDIR, errno.EISDIR, errno.ELOOP, errno.EIO])
def test_config_read_errors_are_typed_and_leave_both_files_intact(tmp_path, monkeypatch, capsys, side, error):
    # Each fault is an exit-2 config refusal; the same valid files load once the fault clears.
    from csk import cli

    user = _user_config(tmp_path, {})
    system = tmp_path / "managed.json"
    _write(system, {"schema_version": 1, "preferred_locale": "ru"})
    monkeypatch.setenv("CSK_CONFIG", str(user))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    fault_path = user if side == "global" else system
    before = (user.read_bytes(), system.read_bytes())
    read = csk_config.protocol_json.read_bytes

    def fail(path):
        if path == fault_path:
            raise OSError(error, "injected read failure", str(path))
        return read(path)

    with monkeypatch.context() as patch:
        patch.setattr(csk_config.protocol_json, "read_bytes", fail)
        assert cli.main(["list"]) == cli.EXIT_POLICY
        err = capsys.readouterr().err
        assert f"Cannot read {side} config {fault_path}" in err and "injected read failure" in err
        assert "Traceback" not in err
    assert cli.main(["list"]) == cli.EXIT_OK and csk_config.load_config().preferred_locale == "ru"
    assert (user.read_bytes(), system.read_bytes()) == before


def test_default_probe_refuses_unknown_ancestor_after_enoent(tmp_path, monkeypatch):
    # ENOENT followed by an uninspectable ancestor is not proof of a missing optional file.
    user = tmp_path / "unreadable" / "config.json"
    system = tmp_path / "system.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    lstat = Path.lstat

    def deny_parent(path):
        if path == user.parent:
            raise PermissionError("cannot examine parent")
        return lstat(path)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", deny_parent)
        with pytest.raises(csk_config.ConfigError, match="Cannot inspect config path.*cannot examine parent"):
            csk_config.load_config(user)
    assert csk_config.load_config(user).skills_root == user.parent / "skills"
    assert not user.parent.exists()


@pytest.mark.parametrize("first_write", ["bootstrap", "registration"])
def test_required_root_and_optional_system_defaults_after_multiple_writes(tmp_path, monkeypatch, first_write):
    # Required root is materialized once; optional system defaults still follow policy after a second write.
    from csk import cli

    user = tmp_path / "new" / "config.json"
    system = tmp_path / "managed.json"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setenv("CSK_CONFIG", str(user))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))

    def system_config(version):
        return {
            "schema_version": 1,
            "skills_root": str(tmp_path / f"skills-{version}"),
            "preferred_locale": version,
            "allowed_sources": [f"{version}.example.test"],
        }

    _write(system, system_config("en"))
    if first_write == "bootstrap":
        assert cli.main(["bootstrap"]) == cli.EXIT_OK
    else:
        assert cli.main(["project", "add", "app", str(project)]) == cli.EXIT_OK
    raw = json.loads(user.read_bytes())
    assert csk_config.parse_config(raw, user).skills_root == tmp_path / "skills-en"
    assert "preferred_locale" not in raw and "allowed_sources" not in raw

    _write(system, system_config("ru"))
    assert cli.main(["config", "build-ssh", "add", "example.test/team", "--agent", "auto"]) == cli.EXIT_OK
    raw = json.loads(user.read_bytes())
    assert "build_ssh" in raw and "preferred_locale" not in raw and "allowed_sources" not in raw
    _write(system, system_config("pl"))
    reloaded = csk_config.load_config(user)
    assert reloaded.skills_root == tmp_path / "skills-en"
    assert reloaded.preferred_locale == "pl" and reloaded.allowed_sources == ("pl.example.test",)


def test_published_config_flushes_parent_after_removing_staging_name(tmp_path, monkeypatch):
    # Both exclusive create and replace expose only a complete file before syncing its parent.
    from dataclasses import replace
    from csk import locking, transactions

    user = tmp_path / "new" / "config.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    seen = []

    lock_file = user.parent / ".lock"

    def flush(directory):
        assert directory == user.parent
        held = locking.held_manager_home_lock(directory)
        if seen:
            # A replacement serializes against profile upgrades through the stable home lock.
            assert held is not None and held.path.samefile(lock_file)
            held.assert_held()
            assert set(directory.iterdir()) == {user, lock_file}
        else:
            # Lazy creation uses exclusive publication and leaves only the config.
            assert held is None and list(directory.iterdir()) == [user]
        seen.append(csk_config.load_config(user).preferred_locale)
        if seen[-1] == "ru":
            raise OSError("injected sync failure")

    with monkeypatch.context() as patch:
        patch.setattr(transactions, "_sync_directory", flush)
        csk_config.save_config(csk_config.load_config(user))
        with pytest.raises(csk_config.ConfigError, match="Config published.*directory sync failed"):
            csk_config.save_config(replace(csk_config.load_config(user), preferred_locale="ru"))
    assert seen == [None, "ru"] and csk_config.load_config(user).preferred_locale == "ru"
    assert locking.held_manager_home_lock(user.parent) is None
    assert set(user.parent.iterdir()) == {user, lock_file}
