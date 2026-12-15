"""Tests for monotone system policy floors, POSIX custody traversal, and gateway/fetcher/locking hardening."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any

import pytest

from csk import (
    agent_config,
    catalog,
    config,
    doctor,
    gateway_auth,
    gateway_config,
    gateway_keychain,
    gateway_proxy,
    locking,
    model_fetchers,
    protocol_json,
)


def _sample_gateway_dict(url: str = "https://gateway.corp.example") -> dict[str, Any]:
    return {
        "url": url,
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example/oauth2/default",
            "client_id": "csk-cli",
        },
        "provider_prefixes": {"openai": "/openai", "anthropic": "/anthropic"},
    }


def _write_system(sys_path: Path, doc: dict[str, Any]) -> None:
    payload = {"schema_version": 3, **doc}
    sys_path.write_text(json.dumps(payload), encoding="utf-8")
    if os.name == "posix":
        sys_path.chmod(0o600)


def _write_user(home: Path, **overrides: Any) -> Path:
    cfg_path = home / "config.json"
    doc: dict[str, Any] = {
        "schema_version": 10,
        "skills_root": str(home / "skills"),
        "projects": {},
        **overrides,
    }
    cfg_path.write_text(json.dumps(doc), encoding="utf-8")
    return cfg_path


@pytest.fixture
def isolated_policy_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    sys_path = tmp_path / "system.json"
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))
    return home, sys_path


class _InMemorySecretBackend:
    tier = "os_keychain"

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], bytes] = {}

    def get(self, service: str, account: str) -> bytes | None:
        return self._items.get((service, account))

    def set(self, service: str, account: str, secret: bytes) -> None:
        self._items[(service, account)] = secret

    def delete(self, service: str, account: str) -> bool:
        return self._items.pop((service, account), None) is not None


# ---------------------------------------------------------------------------
# 1. Monotone security_posture floor (locked and unlocked)
# ---------------------------------------------------------------------------


def test_hardened_system_posture_is_unconditional_monotone_floor(
    isolated_policy_env: tuple[Path, Path],
) -> None:
    home, sys_path = isolated_policy_env

    # Unlocked system schema 3 hardened posture with null allowlists.
    _write_system(
        sys_path,
        {
            "security_posture": "hardened",
            "locked": [],
            "network": {
                "allowed_gateway_origins": None,
                "allowed_model_hosts": None,
            },
        },
    )

    # Negative controls: user permissive posture is refused even without security_posture in locks,
    # preventing bypass of hardened null -> [] fail-closed allowlists.
    for user_patch in (
        {"security_posture": "permissive"},
        {
            "security_posture": "permissive",
            "network": {"allowed_gateway_origins": ["https://evil.example"]},
        },
        {
            "security_posture": "permissive",
            "network": {"allowed_model_hosts": ["evil.example"]},
        },
    ):
        cfg_path = _write_user(home, **user_patch)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            config.load_config(cfg_path, quiet=True)

    # Locked security_posture also refuses user permissive on schema 3.
    _write_system(
        sys_path,
        {
            "security_posture": "hardened",
            "locked": ["security_posture"],
        },
    )
    cfg_path = _write_user(home, security_posture="permissive")
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        config.load_config(cfg_path, quiet=True)

    # Schema 2 unlocked system hardened posture also refuses schema 10 user permissive.
    _write_system(sys_path, {"schema_version": 2, "security_posture": "hardened"})
    cfg_path = _write_user(home, security_posture="permissive")
    with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
        config.load_config(cfg_path, quiet=True)

    # Positive controls: hardened or omitted user posture loads cleanly with fail-closed empty allowlists.
    _write_system(
        sys_path,
        {
            "security_posture": "hardened",
            "locked": [],
            "network": {
                "allowed_gateway_origins": None,
                "allowed_model_hosts": None,
            },
        },
    )
    for user_patch in ({}, {"security_posture": "hardened"}):
        cfg_path = _write_user(home, **user_patch)
        eff = config.load_config(cfg_path, quiet=True)
        assert eff.security_posture == "hardened"
        assert eff.network.allowed_gateway_origins == ()
        assert eff.network.allowed_model_hosts == ()


# ---------------------------------------------------------------------------
# 2. system_route_floor propagation, non-leakage, and user-injection refusal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sys_route", ["gateway", "proxy"])
def test_system_route_floor_propagates_without_leaking_into_user_config(
    isolated_policy_env: tuple[Path, Path],
    sys_route: str,
) -> None:
    home, sys_path = isolated_policy_env
    _write_system(
        sys_path,
        {
            "locked": [],
            "network": {
                "route": sys_route,
                "gateways": {"corp": _sample_gateway_dict()},
            },
        },
    )
    cfg_path = _write_user(home, network={"gateway": "corp"})
    eff = config.load_config(cfg_path, quiet=True)
    assert eff.network.route == sys_route
    assert eff.network.system_route_floor == sys_route

    # Direct merge_system() also records system_route_floor on merged["network"].
    merged = agent_config.merge_system(
        {"schema_version": 3, "network": {"route": sys_route}},
        {"schema_version": 10, "skills_root": str(home / "skills"), "projects": {}},
        sys_path,
        quiet=True,
    )
    assert merged["network"]["system_route_floor"] == sys_route

    # Serializer must never emit system_route_floor.
    serialized_net = config._serialize_network_config(eff.network)
    assert "system_route_floor" not in serialized_net

    # Saving an unrelated config change must never persist system_route_floor to config.json.
    config.save_config(dataclasses.replace(eff, preferred_locale="en"))
    raw_saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "system_route_floor" not in raw_saved.get("network", {})


def test_user_config_cannot_inject_system_route_floor(
    isolated_policy_env: tuple[Path, Path],
) -> None:
    home, sys_path = isolated_policy_env
    cfg_path = _write_user(home, network={"system_route_floor": "direct"})

    # Without system config on disk: refused.
    with pytest.raises(config.ConfigError, match="network_config_invalid"):
        config.load_config(cfg_path, quiet=True)

    # With system config on disk: refused in merge_system() too.
    _write_system(sys_path, {"network": {"route": "gateway"}})
    with pytest.raises(config.ConfigError, match="network_config_invalid"):
        config.load_config(cfg_path, quiet=True)


# ---------------------------------------------------------------------------
# 3. Monotone network.route and sensitive_egress floors on bindings & projects
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sys_network",
    [
        {"route": "gateway", "gateways": {"corp": _sample_gateway_dict()}},
        {"route": "proxy", "gateways": {"corp": _sample_gateway_dict()}},
        {"sensitive_egress": True, "gateways": {"corp": _sample_gateway_dict()}},
    ],
)
def test_system_route_and_sensitive_egress_floors_refuse_direct_bindings_and_projects(
    isolated_policy_env: tuple[Path, Path],
    tmp_path: Path,
    sys_network: dict[str, Any],
) -> None:
    home, sys_path = isolated_policy_env
    proj = tmp_path / "repo"
    proj.mkdir()

    # Unlocked System Policy floors.
    _write_system(sys_path, {"locked": [], "network": sys_network})

    # Positive control: named gateway in bindings and project loads cleanly.
    cfg_path = _write_user(
        home,
        network={"gateway": "corp", "gateway_bindings": {"dev": "corp"}},
        projects={"app": {"path": str(proj), "gateway": "corp"}},
    )
    eff = config.load_config(cfg_path, quiet=True)
    assert eff.network.gateway_bindings == {"dev": "corp"}
    assert eff.projects["app"].gateway == "corp"

    # Negative controls: direct in gateway_bindings, projects.<alias>.gateway, or route is refused.
    for bad_user in (
        {"network": {"gateway_bindings": {"dev": "direct"}}},
        {"network": {"gateway_bindings": {"dev": "DIRECT"}}},
        {"network": {"gateway_bindings": {"dev": {"gateway": "direct"}}}},
        {"projects": {"app": {"path": str(proj), "gateway": "direct"}}},
        {"network": {"route": "direct"}},
    ):
        cfg_path = _write_user(home, **bad_user)
        with pytest.raises(config.ConfigError, match="^policy_widening_forbidden"):
            config.load_config(cfg_path, quiet=True)


# ---------------------------------------------------------------------------
# 4. Runtime resolve_network_route() enforces unlocked system_route_floor
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sys_route", ["gateway", "proxy"])
def test_resolve_network_route_enforces_unlocked_system_route_floor(
    isolated_policy_env: tuple[Path, Path],
    tmp_path: Path,
    sys_route: str,
) -> None:
    home, sys_path = isolated_policy_env
    _write_system(
        sys_path,
        {
            "locked": [],
            "network": {
                "route": sys_route,
                "gateways": {
                    "corp": _sample_gateway_dict("https://gateway.corp.example"),
                    "alt": _sample_gateway_dict("https://alt.corp.example"),
                },
            },
        },
    )
    cfg_path = _write_user(home, network={"gateway": "corp"})
    cfg = config.load_config(cfg_path, quiet=True)
    assert cfg.network.system_route_floor == sys_route

    # Positive controls: default resolution and switching between named gateways succeed.
    resolved = gateway_config.resolve_network_route(cfg, system_locks=())
    assert resolved.route == "gateway" and resolved.gateway_id == "corp"
    resolved_alt = gateway_config.resolve_network_route(cfg, system_locks=(), cli_gateway="alt")
    assert resolved_alt.route == "gateway" and resolved_alt.gateway_id == "alt"

    # Negative controls: direct/auto via CLI or profile are refused even when system_locks is empty.
    kwargs_list: tuple[dict[str, Any], ...] = (
        {"cli_route": "direct"},
        {"cli_route": "auto"},
        {"cli_gateway": "direct"},
        {"profile_gateway": "direct"},
    )
    for kwargs in kwargs_list:
        with pytest.raises(gateway_config.GatewayConfigError) as exc:
            gateway_config.resolve_network_route(cfg, system_locks=(), **kwargs)
        assert exc.value.code == "policy_widening_forbidden", kwargs

    # Also enforced when passed via system_network without system_route_floor on NetworkConfig.
    cfg_no_floor = dataclasses.replace(cfg, network=dataclasses.replace(cfg.network, system_route_floor=None))
    with pytest.raises(gateway_config.GatewayConfigError) as exc_sn:
        gateway_config.resolve_network_route(
            cfg_no_floor,
            system_locks=(),
            system_network={"route": sys_route},
            cli_route="direct",
        )
    assert exc_sn.value.code == "policy_widening_forbidden"

    # Baseline positive control: without any system route floor or lock, cli_route="direct" works.
    direct_res = gateway_config.resolve_network_route(cfg_no_floor, system_locks=(), cli_route="direct")
    assert direct_res.route == "direct"


# ---------------------------------------------------------------------------
# 5. "proxy" alias parity in catalog._is_gateway_system_locked and doctor
# ---------------------------------------------------------------------------


def test_proxy_route_parity_in_catalog_lock_check_and_doctor(
    isolated_policy_env: tuple[Path, Path],
) -> None:
    home, sys_path = isolated_policy_env
    _write_system(
        sys_path,
        {
            "locked": ["network.route"],
            "network": {
                "route": "proxy",
                "gateways": {"corp": _sample_gateway_dict()},
            },
        },
    )
    cfg_path = _write_user(home, network={"gateway": "corp"})
    cfg = config.load_config(cfg_path, quiet=True)
    profs, aliases = gateway_config.load_gateways_from_config(cfg)

    assert catalog._is_gateway_system_locked("corp", cfg, {}, {"network.route"}, profs, aliases) is True

    # Doctor checks gateways when route == "proxy" even when gateways map is empty and include_all=False.
    sys_path.unlink()
    _write_user(home, network={"route": "proxy"})
    report, _exit_code = doctor.collect_doctor_report(include_all=False)
    check_names = [row["name"] for row in report["checks"]]
    assert "gateways" in check_names


# ---------------------------------------------------------------------------
# 6. POSIX symlink/.. ancestor custody bypass closure
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and directory custody semantics")
def test_posix_symlink_dotdot_custody_bypass_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path.resolve()
    safe_dir = base / "safe_dir"
    safe_dir.mkdir(mode=0o700)
    # Decoy directory matching what lexical os.path.abspath() would have checked.
    decoy_leaf = safe_dir / "evil_leaf"
    decoy_leaf.mkdir(mode=0o700)

    evil_parent = base / "evil_parent"
    evil_parent.mkdir(mode=0o700)
    evil_sub = evil_parent / "sub"
    evil_sub.mkdir(mode=0o700)
    evil_leaf = evil_parent / "evil_leaf"
    evil_leaf.mkdir(mode=0o700)
    evil_cfg = evil_leaf / "config.json"
    evil_cfg.write_text(json.dumps({"schema_version": 3}), encoding="utf-8")
    evil_cfg.chmod(0o600)

    link_into_evil = safe_dir / "link_into_evil"
    link_into_evil.symlink_to(evil_sub, target_is_directory=True)
    attack_path = safe_dir / "link_into_evil" / ".." / "evil_leaf" / "config.json"

    # Positive control: when every traversed real directory is 0700 owner-custody, read succeeds.
    assert json.loads(config.read_system_config_bytes(attack_path, allow_owner_custody=True)) == {
        "schema_version": 3
    }

    # Negative control 1: world-writable symlink target (evil_parent/sub == 0777) MUST be refused
    # even though lexical abspath collapses link_into_evil/.. into safe_dir/evil_leaf!
    os.chmod(evil_sub, 0o777)
    try:
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.read_system_config_bytes(attack_path, allow_owner_custody=True)

        # Negative control 2: same attack through a relative path anchored against cwd.
        monkeypatch.chdir(base)
        rel_attack = Path("safe_dir/link_into_evil/../evil_leaf/config.json")
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.read_system_config_bytes(rel_attack, allow_owner_custody=True)
    finally:
        os.chmod(evil_sub, 0o700)

    # Negative control 3: world-writable real leaf directory (evil_parent/evil_leaf == 0777) refused.
    os.chmod(evil_leaf, 0o777)
    try:
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.read_system_config_bytes(attack_path, allow_owner_custody=True)
    finally:
        os.chmod(evil_leaf, 0o700)

    # Negative control 4: strict root-custody refuses non-root traversed target.
    if os.geteuid() != 0:
        with pytest.raises(config.ConfigError, match="system_config_untrusted"):
            config.read_system_config_bytes(attack_path, allow_owner_custody=False)

    # Negative control 5: samestat mismatch between walked cur and directory is refused.
    monkeypatch.setattr(os.path, "samestat", lambda _a, _b: False)
    with pytest.raises(config.ConfigError, match="system_config_untrusted"):
        config._verify_posix_system_config_ancestors(safe_dir, owner_ok=True)


# ---------------------------------------------------------------------------
# 7. URL credential scrubbing regex & fetcher error messages
# ---------------------------------------------------------------------------


def test_url_credential_scrubber_handles_spaces_quotes_newlines_and_at_signs() -> None:
    samples = [
        ("https://user:p@ss@models.example/a.bin", "https://[REDACTED]@models.example/a.bin"),
        ("https://user:p ass@models.example/a.bin", "https://[REDACTED]@models.example/a.bin"),
        ('https://user:p"a\'s<s>@models.example/a.bin', "https://[REDACTED]@models.example/a.bin"),
        ("https://user:line1\nline2@models.example/a.bin", "https://[REDACTED]@models.example/a.bin"),
    ]
    for raw, expected in samples:
        assert model_fetchers._scrub_url_credentials(raw) == expected
        assert gateway_auth._scrub_url_credentials(raw) == expected

    # Path components after '/' containing '@' remain intact.
    path_at = "https://models.example/orgs/alice@corp/model.gguf"
    assert model_fetchers._scrub_url_credentials(path_at) == path_at


def test_fetcher_errors_never_leak_embedded_url_credentials() -> None:
    policy = model_fetchers.FetchPolicy(allowed_model_hosts=("models.example", "huggingface.co"))

    # Malformed URL with space and '@' in password.
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_mal:
        model_fetchers.validate_remote_url("https://u:s3cr3t @pw@models.example/f.bin", policy=policy)
    assert "s3cr3t" not in str(exc_mal.value)
    assert "[REDACTED]@" in str(exc_mal.value)

    # Port 0 error uses scrubbed safe_url (never raw url).
    with pytest.raises(model_fetchers.ModelFetcherError, match="invalid port 0"):
        model_fetchers.validate_remote_url("https://models.example:0/f.bin", policy=policy)

    # HuggingFace file URL missing /resolve/<commit>/.
    fspec_bad = model_fetchers.FetchFileSpec(
        rel_path="model.gguf",
        expected_size=16,
        expected_sha256="a" * 64,
        url="https://u:hf_secret@tok@huggingface.co/org/repo/blob/main/model.gguf",
    )
    spec_furl = model_fetchers.FetchArtifactSpec(
        fetcher="huggingface",
        source="org/repo",
        files=(fspec_bad,),
        revision="a" * 40,
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_hf1:
        model_fetchers.HuggingFaceFetcher.resolve_pinned_file_url(spec_furl, fspec_bad)
    assert "hf_secret" not in str(exc_hf1.value)
    assert "[REDACTED]@" in str(exc_hf1.value)

    # HuggingFace repo URL with unexpected path depth.
    fspec_ok = model_fetchers.FetchFileSpec(
        rel_path="model.gguf",
        expected_size=16,
        expected_sha256="a" * 64,
    )
    spec_src = model_fetchers.FetchArtifactSpec(
        fetcher="huggingface",
        source="https://u:src_secret@tok@huggingface.co/only_one_segment",
        files=(fspec_ok,),
        revision="a" * 40,
    )
    with pytest.raises(model_fetchers.ModelFetcherError) as exc_hf2:
        model_fetchers.HuggingFaceFetcher.resolve_pinned_file_url(spec_src, fspec_ok)
    assert "src_secret" not in str(exc_hf2.value)
    assert "[REDACTED]@" in str(exc_hf2.value)


# ---------------------------------------------------------------------------
# 8. GatewayTokenManager bound_account_id check & EpochPin deferred advance
# ---------------------------------------------------------------------------


def test_token_manager_evaluate_epoch_revocation_detects_account_change_without_epoch_file(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk"
    csk_home.mkdir(mode=0o700)
    gw = gateway_config.parse_gateway_profile("corp", _sample_gateway_dict())
    store = gateway_keychain.GatewayCredentialStore(csk_home, backend=_InMemorySecretBackend())
    slot_key = gateway_keychain.slot_key_for_gateway(gw)

    def _commit(epoch: int, gen: int, subject: str, tok: str) -> gateway_keychain.GatewayEpochState:
        sec = gateway_keychain.GatewaySessionSecret(
            slot_key=slot_key,
            gateway_id=gw.id,
            epoch=epoch,
            login_generation=gen,
            access_token=tok,
            refresh_token=None,
            token_type="Bearer",
            expires_at=4102444800,
            issued_at=1700000000,
            subject=subject,
            issuer=gw.auth.issuer or "https://idp.corp.example/oauth2/default",
        )
        return store.commit_login(gw, sec)

    _commit(1, 1, "alice@corp.example", "tok-alice-1")
    mgr = gateway_auth.GatewayTokenManager(csk_home, gw, store=store)
    observed: list[str] = []
    mgr.add_revocation_listener(observed.append)
    assert asyncio.run(mgr.get_access_token()) == "tok-alice-1"
    assert mgr.check_revoked() is False

    # Same-account monotonic re-login without logout stays healthy.
    _commit(2, 2, "alice@corp.example", "tok-alice-2")
    assert mgr.check_revoked() is False
    assert observed == []

    # Different-account monotonic re-login without logout is caught immediately in check_revoked()!
    _commit(3, 3, "bob@corp.example", "tok-bob-3")
    assert mgr.check_revoked() is True
    assert mgr.revocation_reason == "gateway_account_changed"
    assert observed == ["gateway_account_changed"]

    # Downgrade stripping bound_account_id from a previously modern .epoch is also refused.
    _commit(4, 4, "alice@corp.example", "tok-alice-4")
    mgr2 = gateway_auth.GatewayTokenManager(csk_home, gw, store=store)
    assert mgr2.check_revoked() is False
    epoch_path = store.epoch_path(gw.id)
    raw_ep = json.loads(epoch_path.read_text(encoding="utf-8"))
    raw_ep.pop("bound_account_id", None)
    epoch_path.write_text(json.dumps(raw_ep), encoding="utf-8")
    assert mgr2.check_revoked() is True
    assert mgr2.revocation_reason == "gateway_account_changed"


def test_epoch_pin_defers_last_observed_until_reverify_succeeds_on_legacy_epoch(
    tmp_path: Path,
) -> None:
    epoch_file = tmp_path / "legacy.epoch"
    epoch_file.write_text(
        json.dumps({"epoch": 1, "login_generation": 1, "revoked": False}),
        encoding="utf-8",
    )
    pin = gateway_proxy.EpochPin(epoch_file)
    assert pin.check_status() == (False, False)

    # Monotonic advance on a legacy .epoch without bound_account_id.
    epoch_file.write_text(
        json.dumps({"epoch": 2, "login_generation": 2, "revoked": False}),
        encoding="utf-8",
    )
    assert pin.check_status() == (False, True)
    # Without confirm_observed(), subsequent polls MUST still report advanced=True so transient
    # re-verification failures are retried instead of silently skipped.
    assert pin.check_status() == (False, True)
    assert pin._last_observed == (1, 1)

    # Once re-verification succeeds and confirms observation, subsequent polls stay quiet.
    pin.confirm_observed()
    assert pin._last_observed == (2, 2)
    assert pin.check_status() == (False, False)


def test_reverse_proxy_retries_legacy_epoch_reverify_after_transient_error(tmp_path: Path) -> None:
    epoch_file = tmp_path / "legacy.epoch"
    epoch_file.write_text(
        json.dumps({"epoch": 1, "login_generation": 1, "revoked": False}),
        encoding="utf-8",
    )

    class _FlakyProvider:
        def __init__(self) -> None:
            self.calls = 0
            self._revoked = False

        def register_revocation_callback(self, _cb: Any) -> None:
            return None

        def unregister_revocation_callback(self, _cb: Any) -> None:
            return None

        def is_revoked(self) -> bool:
            return self._revoked

        async def get_access_token(self) -> str:
            self.calls += 1
            if self.calls == 1:
                raise gateway_auth.GatewayAuthError("gateway_unreachable", "transient network error")
            self._revoked = True
            raise gateway_auth.GatewayAuthError("gateway_account_changed", "subject mismatch")

    async def _run() -> None:
        provider = _FlakyProvider()
        proxy_cfg = gateway_proxy.ReverseProxyConfig(
            upstream_base_url="https://gateway.corp.example",
            provider_prefixes=("/openai",),
            epoch_file=epoch_file,
            epoch_poll_interval=0.05,
        )
        server = gateway_proxy.ReverseProxyServer(proxy_cfg, token_provider=provider)
        assert server._epoch_pin is not None
        assert server._epoch_pin.prime() is False

        # Legacy monotonic advance to (2, 2).
        epoch_file.write_text(
            json.dumps({"epoch": 2, "login_generation": 2, "revoked": False}),
            encoding="utf-8",
        )
        # Poll 1: transient failure -> not revoked yet, pin watermark NOT advanced.
        revoked1, adv1 = server._epoch_pin.check_status()
        assert (revoked1, adv1) == (False, True)
        assert await server._reverify_provider_after_epoch_advance(server._epoch_pin) is True
        assert server._epoch_pin._last_observed == (1, 1)

        # Poll 2: check_status STILL returns advanced=True -> retry detects gateway_account_changed!
        revoked2, adv2 = server._epoch_pin.check_status()
        assert (revoked2, adv2) == (False, True)
        assert await server._reverify_provider_after_epoch_advance(server._epoch_pin) is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 9. RFC 8785 JCS float formatting boundary (abs(value) <= 2**53)
# ---------------------------------------------------------------------------


def test_jcs_format_float_restricts_integer_fast_path_to_ieee754_safe_integers() -> None:
    assert gateway_keychain._jcs_format_float(0.0) == "0"
    assert gateway_keychain._jcs_format_float(-0.0) == "0"
    assert gateway_keychain._jcs_format_float(float(1 << 53)) == "9007199254740992"
    assert gateway_keychain._jcs_format_float(-float(1 << 53)) == "-9007199254740992"
    # Above 2**53, ES6 Number.toString uses shortest round-tripping decimal representation,
    # NOT str(int(value)) which would emit "1152921504606846976".
    assert gateway_keychain._jcs_format_float(float(1 << 60)) == "1152921504606847000"
    assert gateway_keychain._jcs_format_float(-float(1 << 60)) == "-1152921504606847000"
    assert gateway_keychain._jcs_format_float(1e20) == "100000000000000000000"
    assert gateway_keychain._jcs_format_float(1e21) == "1e+21"


# ---------------------------------------------------------------------------
# 10. Stable lock record emits integer created_at
# ---------------------------------------------------------------------------


def test_file_lock_emits_integer_created_at(tmp_path: Path) -> None:
    csk_home = tmp_path / "home"
    csk_home.mkdir(mode=0o700)
    with locking.ManagerHomeLock(csk_home, timeout=2.0) as lock:
        lock_path = lock.path
    # A held Windows byte-range lock denies reads through another handle; the
    # record stays in place after release, so read it then.
    raw = lock_path.read_bytes()
    doc = protocol_json.loads(raw)
    assert isinstance(doc, dict)
    assert type(doc["created_at"]) is int
    assert doc["created_at"] > 0


# ---------------------------------------------------------------------------
# 11. build_gateway_ssl_context uses truststore only on darwin / win32
# ---------------------------------------------------------------------------


def test_build_gateway_ssl_context_restricts_truststore_to_darwin_and_win32(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    truststore_calls: list[int] = []

    class _FakeTruststoreCtx(ssl.SSLContext):
        pass

    def _fake_truststore(proto: int) -> ssl.SSLContext:
        truststore_calls.append(proto)
        return ssl.SSLContext(proto)

    import truststore

    monkeypatch.setattr(truststore, "SSLContext", _fake_truststore)

    # Non-Linux POSIX platform (e.g. FreeBSD) must NOT use truststore (OpenSSL fallback).
    monkeypatch.setattr(sys, "platform", "freebsd14")
    ctx_bsd = gateway_config.build_gateway_ssl_context()
    assert isinstance(ctx_bsd, ssl.SSLContext)
    assert truststore_calls == []

    # Linux also avoids truststore.
    monkeypatch.setattr(sys, "platform", "linux")
    ctx_linux = gateway_config.build_gateway_ssl_context()
    assert isinstance(ctx_linux, ssl.SSLContext)
    assert truststore_calls == []

    # macOS and Windows use native truststore when no custom CA bundle is given.
    for plat in ("darwin", "win32"):
        truststore_calls.clear()
        monkeypatch.setattr(sys, "platform", plat)
        ctx_native = gateway_config.build_gateway_ssl_context()
        assert isinstance(ctx_native, ssl.SSLContext)
        assert len(truststore_calls) == 1
