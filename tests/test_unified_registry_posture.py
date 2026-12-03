"""Availability and provenance are independent inputs to the registry gate."""

from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from csk import audit_registry, config, installer
from test_audit_registry import _make_key, _record_body, _sign_record, _snapshot_body


@pytest.fixture
def registry_operation(tmp_path, monkeypatch):
    machine = tmp_path / "machine" / "config.json"
    signed_by, pinned = _make_key()
    registries = tuple(config.RegistryConfig(name, f"https://{name}.example", (pinned,))
                       for name in ("central", "mirror"))
    cfg = replace(config.default_config(machine), audit_registries=registries)
    snapshot = _sign_record(signed_by, _snapshot_body(created_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")))
    files = tmp_path / "snapshot"
    files.mkdir()
    plans = []
    for name, commit in (("covered", "a" * 40), ("unknown", "b" * 40)):
        plans.append(SimpleNamespace(decl=SimpleNamespace(name=name, git=f"https://example.test/skills/{name}.git"),
                                     resolved=SimpleNamespace(commit=commit), snapshot=files))
    def arrange(*, down_snapshot=False, mirror_records="live", status="audited"):
        def fetch_snapshot(url):
            if down_snapshot and url == registries[1].url:
                raise audit_registry.RegistryError("offline")
            return snapshot

        def records(url, source, commit, content):
            if url == registries[1].url and mirror_records == "offline":
                raise audit_registry.RegistryError("offline")
            if commit != plans[0].resolved.commit:
                return []
            return [_sign_record(signed_by, _record_body(status, name="covered", source_identity=source,
                                                        commit=commit, content_sha256=content))]

        records.stale_urls = {registries[1].url} if mirror_records == "stale" else set()
        monkeypatch.setattr(audit_registry, "http_get_snapshot", fetch_snapshot)
        monkeypatch.setattr(audit_registry, "make_http_fetch", lambda *args, **kwargs: records)

    return cfg, plans, arrange


# A partial outage blocks hardened even with a signed attestation and explicit advisory policy.
# Permissive retains the attestation and names only the uncovered artifact, once across both queries.
@pytest.mark.parametrize(("down_snapshot", "mirror_records"), [(True, "live"), (False, "offline"), (False, "stale")])
@pytest.mark.parametrize("posture", ["permissive", "hardened"])
def test_partial_registry_outage(registry_operation, down_snapshot, mirror_records, posture):
    cfg, plans, arrange = registry_operation
    cfg = replace(cfg, security_posture=posture)
    plans.append(SimpleNamespace(decl=SimpleNamespace(name="local", git=None),
                                 resolved=SimpleNamespace(commit="c" * 40)))
    arrange(down_snapshot=down_snapshot, mirror_records=mirror_records)
    result = SimpleNamespace(messages=[])
    if posture == "hardened":
        with pytest.raises(installer.InstallError) as error:
            installer._check_audit_registries(plans, cfg, result, alias="demo", read_only=True)
        reports = [str(error.value)]
    else:
        evidence = installer._check_audit_registries(plans, cfg, result, alias="demo", read_only=True)
        assert set(evidence) == {"covered"}
        reports = result.messages
    notices = [line for line in reports if "registry_unreachable_during_install" in line]
    assert len(notices) == 1
    assert "mirror (https://mirror.example)" in notices[0]
    assert "unknown@" + plans[1].resolved.commit in notices[0] and "covered@" not in notices[0]
    assert "local@" + plans[2].resolved.commit in notices[0]
    assert not cfg.path.parent.exists()


# A signed revocation remains decisive even if another registry is down.
# With reachable registries, a hardened operation accepts positive evidence without any outage notice.
def test_registry_outage_preserves_revocation(registry_operation):
    cfg, plans, arrange = registry_operation
    cfg = replace(cfg, security_posture="hardened")
    result = SimpleNamespace(messages=[])
    arrange(mirror_records="offline", status="revoked")
    with pytest.raises(installer.InstallError) as error:
        installer._check_audit_registries(plans, cfg, result, alias="demo", read_only=True)
    assert "covered is revoked by central" in str(error.value)
    assert str(error.value).count("registry_unreachable_during_install") == 1
    arrange()
    records = installer._check_audit_registries(plans[:1], cfg, result, alias="demo", read_only=True)
    assert records["covered"]["status"] == "audited"
    assert not cfg.path.parent.exists()


# A fetch-only update reads snapshots without creating rollback or cache state on success or refusal.
@pytest.mark.parametrize("posture", ["permissive", "hardened"])
def test_fetch_only_update_registry_posture(registry_operation, posture):
    cfg, plans, arrange = registry_operation
    cfg = replace(cfg, security_posture=posture)
    names = [plan.decl.name for plan in plans]
    arrange(down_snapshot=True)
    if posture == "hardened":
        with pytest.raises(installer.InstallError) as error:
            installer.update_registry_posture(cfg, names)
        reports = [str(error.value)]
    else:
        reports = installer.update_registry_posture(cfg, names)
    notices = [line for line in reports if "registry_unreachable_during_install" in line]
    assert len(notices) == 1
    assert "mirror" in notices[0] and "covered, unknown" in notices[0]
    assert not cfg.path.parent.exists()
    arrange()
    assert installer.update_registry_posture(cfg, names) == []
    assert not cfg.path.parent.exists()


# An unavailable second registry blocks publication in a real install, even with verified evidence.
# Once both endpoints answer, the same prepared project publishes its verified attestation.
def test_install_refuses_before_publishing_marker(tmp_path, skills_root, csk_home, monkeypatch, registry_operation):
    from conftest import make_config, make_project, make_skill_repo, run, write_skillfile
    import json

    base, _, _ = registry_operation
    key, pinned = _make_key()
    project = make_project(tmp_path)
    repo, _ = make_skill_repo(skills_root, "skill-tracker", tag="v1")
    origin = "git@gitlab.example.com:skills/skill-tracker.git"
    run(["git", "remote", "add", "origin", origin], repo)
    write_skillfile(project, {"schema_version": 1, "agents": ["claude_code"],
                              "skills": [{"name": "skill-tracker", "git": origin, "tag": "v1"}]})
    registries = tuple(replace(reg, public_keys=(pinned,)) for reg in base.audit_registries)
    cfg = replace(make_config(csk_home, skills_root, project, agents=["claude_code"]),
                  allowed_sources=("gitlab.example.com/skills",), security_posture="hardened",
                  audit_registries=registries)
    snapshot = _sign_record(key, _snapshot_body(created_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")))
    monkeypatch.setattr(audit_registry, "http_get_snapshot", lambda _: snapshot)
    down = {registries[1].url}

    def records(url, identity, commit, content):
        if url in down:
            raise audit_registry.RegistryError("unavailable")
        return [_sign_record(key, _record_body("audited", source_identity=identity, commit=commit,
                                              content_sha256=content))]

    monkeypatch.setattr(audit_registry, "make_http_fetch", lambda *args, **kwargs: records)
    refused = installer.install(cfg)[0]
    marker = project / ".agents" / "skills" / "skill-tracker" / ".csk-install.json"
    assert len(refused.errors) == 1 and refused.errors[0].count("registry_unreachable_during_install") == 1
    assert "artifacts without registry evidence: none" in refused.errors[0] and not marker.exists()
    down.clear()
    accepted = installer.install(cfg)[0]
    assert not accepted.errors
    assert json.loads(marker.read_bytes())["attestation"]["registry"] == "central"



# A local-only update has no network artifacts and never queries even a configured trusted registry.
def test_empty_update_skips_registry_endpoints(registry_operation, monkeypatch):
    config, _, _ = registry_operation
    monkeypatch.setattr(audit_registry, "http_get_snapshot", lambda *_: pytest.fail("unexpected network request"))
    assert installer.update_registry_posture(replace(config, security_posture="hardened"), iter(())) == []
    assert not config.path.parent.exists()


# Profile installation distinguishes unavailable registry evidence from an invalid snapshot.
@pytest.mark.parametrize("outage", [True, False])
def test_profile_registry_refusals_keep_their_cause(tmp_path, monkeypatch, outage):
    from csk import agent_profiles

    home = tmp_path / "manager"
    cfg = config.default_config(home / "config.json")
    commit = "a" * 40
    member = SimpleNamespace(member={"name": "sample", "commit": commit})
    monkeypatch.setattr(agent_profiles, "graph", lambda *args: ([member], {}))

    def refuse(_cfg, artifacts):
        assert artifacts == [f"sample@{commit}"]
        if outage:
            raise installer.InstallPostureError("registry_unreachable_during_install", "catalog offline")
        raise installer.InstallError("every trusted audit registry served a tampered snapshot")

    monkeypatch.setattr(installer, "update_registry_posture", refuse)
    code = "registry_unreachable_during_install" if outage else "profile_audit_blocked"
    with pytest.raises(agent_profiles.ProfileError) as failure:
        agent_profiles._publish(home, cfg, {}, None, None, held=None)
    assert failure.value.code == code and str(failure.value).count(code) == 1
    assert not home.exists()
