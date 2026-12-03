"""Machine configuration shared by project operations and managed profiles."""

import json
from dataclasses import replace

import pytest

from csk import config


@pytest.fixture
def paths(tmp_path, monkeypatch):
    user = tmp_path / "home" / "config.json"
    system = tmp_path / "system.json"
    user.parent.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(user))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system))
    return user, system


# A locked profile applies before first use and survives a lazy schema-1 write without being copied.
def test_profile_lock_on_first_run(paths):
    user, system = paths
    policy = {"schema_version": 2, "security_posture": "hardened",
              "environments": {"require_source_signers": True},
              "locked": ["security_posture", "environments.require_source_signers"]}
    system.write_text(json.dumps(policy))
    cfg = config.load_config()
    assert not user.exists()
    assert cfg.security_posture == "hardened"
    assert (cfg.audit.mode, cfg.audit.registry_policy) == ("strict", "strict")
    assert cfg.posture_sources == {"security_posture": "lock", "source-signers": "lock"}
    config.save_config(replace(cfg, preferred_locale="en"))
    stored = json.loads(user.read_bytes())
    assert stored["schema_version"] == 1 and stored["skills_root"] == str(user.parent / "skills")
    assert not {"security_posture", "environments", "audit"}.intersection(stored)
    system.unlink()
    restored = config.load_config()
    assert restored.security_posture == "permissive" and restored.audit.mode == "advisory"
    assert restored.preferred_locale == "en"


# Explicit opt-outs survive unrelated writes, while absent gates keep following the selected posture.
def test_project_write_preserves_profile_defaults_and_explicit_gates(paths):
    user, _ = paths
    document = {"schema_version": 3, "skills_root": str(user.parent / "skills"), "projects": {},
                "security_posture": "hardened", "audit": {"mode": "advisory"},
                "allowed_sources": [], "environments": {"transitive_system_modules": "drop"}}
    user.write_text(json.dumps(document))
    cfg = config.load_config()
    assert cfg.schema_version == 3
    assert cfg.audit.mode == "advisory" and cfg.audit.registry_policy == "strict"
    assert cfg.agent_policy()["transitive_system_modules"] == "drop"
    assert cfg.agent_policy()["require_source_signers"] is True
    assert cfg.posture_sources == {"security_posture": "explicit", "audit-mode": "explicit",
                                  "source-allowlist": "explicit", "transitive-system-modules": "explicit"}
    config.save_config(replace(cfg, preferred_locale="ru"))
    saved = json.loads(user.read_bytes())
    assert all(saved[k] == v for k, v in document.items())
    assert config.load_config().posture_sources == cfg.posture_sources


# A newer system config cannot legalize a user field forbidden by the user's frozen revision.
@pytest.mark.parametrize("invalid", [{"security_posture": "permissive"}, {"environments": {}}])
def test_overlay_respects_user_file_revision(paths, invalid):
    user, system = paths
    document = {"schema_version": 1, "skills_root": str(user.parent / "skills"), "projects": {}, **invalid}
    system.write_text('{"schema_version":2,"security_posture":"hardened"}')
    user.write_text(json.dumps(document))
    before = user.read_bytes()
    diagnostic = "requires configuration schema 2" if "security_posture" in invalid else "unsupported field"
    with pytest.raises(config.ConfigError, match=diagnostic):
        config.load_config()
    assert user.read_bytes() == before
    user.write_text(json.dumps({**document, "schema_version": 3}))
    assert config.load_config().schema_version == 3



# Unlocked system defaults stay profile-derived alongside explicit and locked knobs in the same object.
def test_mixed_profile_sources_survive_unrelated_write(paths):
    user, system = paths
    document = {"schema_version": 3, "skills_root": str(user.parent / "skills"), "projects": {},
                "environments": {"transitive_system_modules": "drop"}}
    policy = {"schema_version": 2, "security_posture": "hardened",
              "environments": {"mcp_package_allowlist": [], "require_source_signers": True},
              "locked": ["environments.require_source_signers"]}
    user.write_text(json.dumps(document))
    system.write_text(json.dumps(policy))
    effective = config.load_config()
    assert effective.security_posture == "hardened"
    assert effective.posture_sources == {"transitive-system-modules": "explicit", "source-signers": "lock"}
    config.save_config(replace(effective, preferred_locale="ru"))
    saved = json.loads(user.read_bytes())
    assert "security_posture" not in saved and saved["environments"] == document["environments"]
    assert config.load_config().posture_sources == effective.posture_sources
