"""Regression controls for wire settings, migration, and native provider config."""
import hashlib
import json
import tomllib
from pathlib import Path

import pytest

from csk import agent_models, cli

FIXTURES = Path(__file__).parent / "fixtures" / "agent_config"
VECTORS = sorted(p for p in FIXTURES.glob("*/*.json"))


# Every refusal must originate at wire validation through the public command.
@pytest.mark.parametrize("fixture", VECTORS, ids=lambda p: p.parent.name + "/" + p.name)
def test_machine_wire(fixture, capsys):
    relative = "conformance/v1/schema-cases/" + fixture.parent.name + "/" + fixture.name
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == json.loads((FIXTURES / "SHA256.json").read_bytes())[relative]
    code = cli.main(["env", "config", "validate", fixture.parent.name, str(fixture)])
    if fixture.name.startswith("invalid"):
        assert code == cli.EXIT_POLICY
        assert fixture.parent.name + "_invalid" in capsys.readouterr().err
    else:
        assert code == 0


# An invalid knob cannot migrate the file. The first valid migration preserves original bytes.
def test_machine_migration(tmp_path, monkeypatch):
    path = tmp_path / "manager" / "config.json"
    path.parent.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system"))
    raw = b'{"projects":{}, "skills_root":"/tmp/skills","schema_version":1, "git":{}}\n'
    path.write_bytes(raw)
    assert cli.main(["env", "config", "set", "forms", 'false']) == cli.EXIT_POLICY
    assert path.read_bytes() == raw and not path.with_suffix(".json.schema-1.bak").exists()
    assert cli.main(["env", "config", "set", "backup_retention", "0"]) == 0
    assert path.with_suffix(".json.schema-1.bak").read_bytes() == raw
    migrated = json.loads(path.read_bytes())
    assert migrated == {**json.loads(raw), "schema_version": 2, "environments": {"backup_retention": 0}}


# Native config references an environment key; user-supplied literal and credential URLs fail before output.
@pytest.mark.parametrize("environment", ["codex_cli", "opencode", "pi"])
def test_native_provider_files(environment):
    entry = {"endpoint": "https://example.test/v1", "env_name": "EXAMPLE_KEY", "models": ["test-model"]}
    doc = {"schema_version": 1, "providers": {environment: {"lab": entry}}}
    rendered = agent_models.provider_files(agent_models.validate(doc), environment, {})
    raw = next(iter(rendered.values())).decode()
    assert "EXAMPLE_KEY" in raw
    assert (tomllib.loads(raw) if environment == "codex_cli" else json.loads(raw))
    entry["endpoint"] = "https://placeholder@example.test/"
    with pytest.raises(ValueError, match="profile_provider_endpoint_invalid"):
        agent_models.validate(doc)
    entry["endpoint"] = "https://example.test/v1"
    entry["api_key"] = "fixture-literal"
    with pytest.raises(ValueError, match="profile_providers_invalid"):
        agent_models.validate(doc)


# System policy must not migrate a schema-1 file during an unrelated project edit, or be copied into that file.
def test_system_overrides_leave_raw_config(tmp_path, monkeypatch):
    from csk import config
    from dataclasses import replace
    mgr = tmp_path / "manager"
    mgr.mkdir(mode=0o700)
    path = mgr / "config.json"
    path.write_text(json.dumps({"schema_version": 1, "skills_root": str(mgr / "skills"), "projects": {}}))
    system = tmp_path / "system"
    system.write_text(json.dumps({"schema_version": 2, "locked": ["environments.permissions"],
                                  "environments": {"permissions": {"role": "native"}}}))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    monkeypatch.setenv("CSK_CONFIG", str(path))
    loaded = config.load_config(path)
    assert loaded.environments["permissions"] == {"role": "native"}
    config.save_config(replace(loaded, preferred_locale="en"))
    assert "environments" not in json.loads(path.read_bytes())
    assert json.loads(path.read_bytes())["schema_version"] == 1
    assert cli.main(["env", "config", "set", "current_profile", '"role"']) == 0
    config.save_config(replace(loaded, preferred_locale="ru"))
    assert json.loads(path.read_bytes())["environments"] == {"current_profile": "role"}
    assert json.loads(path.read_bytes())["schema_version"] == 2


# A machine asking for shared credentials cannot weaken a system-isolated home, even before it exists.
def test_locked_isolation_conflict(tmp_path, monkeypatch):
    cfg, system = tmp_path / "config", tmp_path / "system"
    original = {"schema_version": 2, "projects": {}, "skills_root": str(tmp_path / "skills"),
                "environments": {"isolation": {"dev": {"codex_cli": "shared"}}}}
    cfg.write_text(json.dumps(original))
    system.write_text(json.dumps({"schema_version": 2, "locked": ["environments.isolation"],
                                  "environments": {"isolation": {"dev": {"codex_cli": "isolated"}}}}))
    monkeypatch.setenv("CSK_CONFIG", str(cfg))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    from csk import config
    with pytest.raises(config.ConfigError, match="environment_isolation_lock_conflict"):
        config.load_config()
    assert json.loads(cfg.read_bytes()) == original
    assert not (tmp_path / "environments").exists()
