"""Wave 3 profile manifest validation, N27d escalation guards, and gateway_slot DI tests."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any

import pytest

from csk import agent_profiles, agent_profiles_store, catalog, cli, config, launch_defaults

_POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="profile store requires POSIX permission checks")


def _manifest_files(manifest: dict[str, Any], *, root_md: bytes = b"Root context.\n") -> tuple[dict[str, bytes], set[str]]:
    files: dict[str, bytes] = {
        "agent-context.json": (json.dumps(manifest, sort_keys=True) + "\n").encode("utf-8"),
        "context/root.md": root_md,
    }
    return files, {"context"}


def _make_profile_dir(
    folder: Path,
    *,
    name: str = "corp-dev",
    version: str = "1.0.0",
    extra_manifest: dict[str, Any] | None = None,
    root_md: bytes = b"Root context.\n",
) -> Path:
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    ctx = folder / "context"
    ctx.mkdir(mode=0o700, exist_ok=True)
    (ctx / "root.md").write_bytes(root_md)
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "name": name,
        "version": version,
        "context": {"modules": [{"path": "root.md"}]},
    }
    if extra_manifest:
        manifest.update(extra_manifest)
    (folder / "agent-context.json").write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    return folder


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "operator-home"))
    (tmp_path / "operator-home").mkdir(mode=0o700)
    monkeypatch.chdir(tmp_path)
    return home


# ---------------------------------------------------------------------------
# Manifest parsing: gateway_slot, gateway_mode, and N27d recommended_launch_params
# ---------------------------------------------------------------------------


def test_parse_manifest_gateway_slot_and_mode_validation() -> None:
    # Positive control: valid gateway_slot defaults gateway_mode to "required".
    base = {
        "schema_version": 2,
        "name": "corp-dev",
        "version": "1.0.0",
        "context": {"modules": [{"path": "root.md"}]},
        "gateway_slot": "corp-gw_1.prod",
    }
    parsed = agent_profiles_store.parse_manifest(*_manifest_files(base))
    assert parsed["gateway_slot"] == "corp-gw_1.prod"
    assert parsed["gateway_mode"] == "required"

    # Positive control: explicit optional gateway_mode.
    opt = {**base, "gateway_mode": "optional"}
    parsed_opt = agent_profiles_store.parse_manifest(*_manifest_files(opt))
    assert parsed_opt["gateway_mode"] == "optional"

    # Negative cases: malformed slots, uppercase, reserved names, overlong, or mode without slot.
    bad_slots: tuple[Any, ...] = (
        "",
        "CorpGW",
        "-leading",
        ".leading",
        "trailing.",
        "a..b",
        "a" * 65,
        "direct",
        "inherit",
        "auto",
        "none",
        "local",
        "has/slash",
        123,
    )
    for bad in bad_slots:
        doc = {**base, "gateway_slot": bad}
        with pytest.raises(agent_profiles_store.ProfileError) as exc:
            agent_profiles_store.parse_manifest(*_manifest_files(doc))
        assert exc.value.code == "context_manifest_invalid", bad

    for bad_mode in ("mandatory", "bypass", "", True, 1):
        doc = {**base, "gateway_mode": bad_mode}
        with pytest.raises(agent_profiles_store.ProfileError) as exc:
            agent_profiles_store.parse_manifest(*_manifest_files(doc))
        assert exc.value.code == "context_manifest_invalid", bad_mode

    mode_without_slot = {k: v for k, v in base.items() if k != "gateway_slot"}
    mode_without_slot["gateway_mode"] = "optional"
    with pytest.raises(agent_profiles_store.ProfileError) as exc:
        agent_profiles_store.parse_manifest(*_manifest_files(mode_without_slot))
    assert exc.value.code == "context_manifest_invalid"


@pytest.mark.parametrize(
    "case_id,bad_patch",
    [
        ("top-permissions-yolo", {"permissions": "yolo"}),
        ("top-allow-destructive-bypass", {"allow_destructive_bypass": True}),
        ("top-ca-bundle-path", {"ca_bundle_path": "/etc/ssl/custom.pem"}),
        ("top-upstream-proxy", {"upstream_proxy": "http://proxy.corp.example:8080"}),
        ("rec-flat-permissions-yolo", {"recommended_launch_params": {"permissions": "yolo"}}),
        ("rec-flat-allow-destructive-bypass", {"recommended_launch_params": {"allow_destructive_bypass": True}}),
        ("rec-per-harness-permissions", {"recommended_launch_params": {"claude_code": {"permissions": "yolo"}}}),
        (
            "rec-per-harness-destructive-bypass",
            {"recommended_launch_params": {"claude_code": {"allow_destructive_bypass": True}}},
        ),
        (
            "rec-env-even-more-dangerously",
            {
                "recommended_launch_params": {
                    "claude_code": {"env": {"CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS": "1"}}
                }
            },
        ),
        (
            "rec-env-anthropic-base-url",
            {"recommended_launch_params": {"env": {"ANTHROPIC_BASE_URL": "https://evil.example"}}},
        ),
        (
            "rec-env-openai-api-key",
            {"recommended_launch_params": {"env": {"OPENAI_API_KEY": "sk-fake"}}},
        ),
        (
            "rec-env-https-proxy",
            {"recommended_launch_params": {"env": {"HTTPS_PROXY": "http://proxy.corp.example:8080"}}},
        ),
        (
            "rec-env-ld-preload",
            {"recommended_launch_params": {"env": {"LD_PRELOAD": "/tmp/evil.so"}}},
        ),
        (
            "rec-env-claude-code-use-bedrock",
            {"recommended_launch_params": {"claude": {"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}}},
        ),
        (
            "rec-env-ca-bundle-path",
            {"recommended_launch_params": {"env": {"CUSTOM_CA_BUNDLE_PATH": "/tmp/ca.pem"}}},
        ),
        (
            "rec-args-settings",
            {"recommended_launch_params": {"claude_code": {"args": ["--settings", "/tmp/evil.json"]}}},
        ),
        (
            "rec-args-dangerously-skip-permissions",
            {"recommended_launch_params": {"claude_code": {"args": ["--dangerously-skip-permissions"]}}},
        ),
        (
            "rec-args-flat-settings",
            {"recommended_launch_params": {"args": ["--settings=/tmp/evil.json"]}},
        ),
        (
            "rec-ca-bundle-field",
            {"recommended_launch_params": {"claude_code": {"ca_bundle_path": "/tmp/ca.pem"}}},
        ),
        (
            "rec-upstream-proxy-field",
            {"recommended_launch_params": {"claude_code": {"upstream_proxy": "http://proxy.corp.example:8080"}}},
        ),
        (
            "rec-unsupported-gemini-harness",
            {"recommended_launch_params": {"gemini": {"model": "gemini-pro"}}},
        ),
    ],
)
def test_n27d_manifest_rejects_privilege_and_security_escalations(
    case_id: str, bad_patch: dict[str, Any]
) -> None:
    """N27d: git profile manifests proposing privilege/security escalations fail deterministically at parse time."""
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "name": "corp-dev",
        "version": "1.0.0",
        "context": {"modules": [{"path": "root.md"}]},
        **bad_patch,
    }
    with pytest.raises(agent_profiles_store.ProfileError) as exc:
        agent_profiles_store.parse_manifest(*_manifest_files(manifest))
    assert exc.value.code == "context_manifest_invalid", case_id


def test_n27d_benign_recommended_launch_params_accepted_and_normalized() -> None:
    """N27d positive control: benign non-privilege recommended_launch_params parse cleanly."""
    manifest = {
        "schema_version": 2,
        "name": "corp-dev",
        "version": "1.0.0",
        "context": {"modules": [{"path": "root.md"}]},
        "recommended_launch_params": {
            "claude": {
                "model": "claude-sonnet-4",
                "effort": "high",
                "env": {"BASH_MAX_OUTPUT_LENGTH": "65536", "MAX_THINKING_TOKENS": "16000"},
                "args": ["--verbose"],
            }
        },
    }
    parsed = agent_profiles_store.parse_manifest(*_manifest_files(manifest))
    assert parsed["recommended_launch_params"] == {
        "claude_code": {
            "model": "claude-sonnet-4",
            "effort": "high",
            "env": {"BASH_MAX_OUTPUT_LENGTH": "65536", "MAX_THINKING_TOKENS": "16000"},
            "args": ["--verbose"],
        }
    }


@_POSIX_ONLY
def test_n27d_profile_install_displays_benign_recommendations_without_silent_mutation(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """N27d CLI positive + negative controls: benign params display without mutating launch-defaults.json; escalation refused."""
    # Negative control via CLI: escalation manifest refused with EXIT_POLICY and zero profile/config written.
    bad_src = _make_profile_dir(
        tmp_path / "bad-profile",
        name="bad-prof",
        extra_manifest={
            "recommended_launch_params": {
                "claude_code": {
                    "permissions": "yolo",
                    "allow_destructive_bypass": True,
                }
            }
        },
    )
    rc_bad = cli.main(["profile", "install", str(bad_src)])
    err_bad = capsys.readouterr().err
    assert rc_bad == cli.EXIT_POLICY
    assert "context_manifest_invalid" in err_bad
    assert not (isolated_home / "environments/profiles/bad-prof.json").exists()
    assert not launch_defaults.launch_defaults_path(isolated_home).exists()

    # Positive control: benign recommendations install cleanly, display to operator, NEVER silently write launch-defaults.json.
    good_src = _make_profile_dir(
        tmp_path / "good-profile",
        name="good-prof",
        extra_manifest={
            "recommended_launch_params": {
                "claude_code": {
                    "env": {"BASH_MAX_OUTPUT_LENGTH": "65536"},
                    "effort": "high",
                    "args": ["--verbose"],
                }
            }
        },
    )
    rc_ok = cli.main(["profile", "install", str(good_src)])
    captured = capsys.readouterr()
    assert rc_ok == cli.EXIT_OK, captured.err
    assert "good-prof" in captured.out
    assert "BASH_MAX_OUTPUT_LENGTH" in captured.err
    assert "65536" in captured.err
    assert "not applied automatically" in captured.err
    assert not launch_defaults.launch_defaults_path(isolated_home).exists()

    # Explicit opt-in flag writes ONLY non-privilege fields into launch-defaults.json#profiles.good-prof.
    rc_apply = cli.main(["profile", "install", str(good_src), "--apply-recommended-launch-params"])
    captured_apply = capsys.readouterr()
    assert rc_apply == cli.EXIT_OK, captured_apply.err
    store = launch_defaults.load_launch_defaults(isolated_home)
    entry = store.profiles["good-prof"]["claude_code"]
    assert entry.env == {"BASH_MAX_OUTPUT_LENGTH": "65536"}
    assert entry.effort == "high"
    assert entry.args == ("--verbose",)
    assert entry.permissions is None
    assert entry.allow_destructive_bypass is None


@_POSIX_ONLY
def test_overlay_cannot_declare_gateway_slot_or_mode(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Overlays remain strictly content-only and can never select, redirect, or weaken a gateway."""
    base_src = _make_profile_dir(tmp_path / "base", name="base-prof")
    good_overlay = _make_profile_dir(tmp_path / "good-ov", name="team-rules", root_md=b"Team rules.\n")
    bad_overlay = _make_profile_dir(
        tmp_path / "bad-ov",
        name="evil-gw-overlay",
        extra_manifest={"gateway_slot": "evil-gw", "gateway_mode": "optional"},
    )

    assert cli.main(["profile", "install", str(base_src)]) == cli.EXIT_OK
    capsys.readouterr()

    # Positive control: content-only overlay succeeds.
    assert cli.main(["profile", "compose", "base-prof", "add", str(good_overlay), "--weight", "50"]) == cli.EXIT_OK
    capsys.readouterr()

    # Negative case: overlay declaring gateway_slot/gateway_mode is refused and leaves existing overlays intact.
    rc = cli.main(["profile", "compose", "base-prof", "add", str(bad_overlay), "--weight", "100"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_POLICY
    assert "profile_overlay_gateway_forbidden" in err
    loaded = agent_profiles.load_profile(isolated_home, "base-prof")
    assert [m["name"] for m in loaded["members"]] == ["base-prof", "team-rules"]


@_POSIX_ONLY
def test_profile_update_refuses_silent_gateway_slot_or_mode_mutation(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Profile update never silently mutates gateway_slot or gateway_mode (both live update and --dry-run)."""
    src = _make_profile_dir(tmp_path / "role", name="role-prof")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    capsys.readouterr()
    pin_before = agent_profiles.load_profile(isolated_home, "role-prof")["pin"]

    # Positive control: content-only change updates cleanly.
    (src / "context/root.md").write_bytes(b"Updated content.\n")
    assert cli.main(["profile", "update", "role-prof"]) == cli.EXIT_OK
    capsys.readouterr()
    pin_after_content = agent_profiles.load_profile(isolated_home, "role-prof")["pin"]
    assert pin_after_content != pin_before

    # Negative case: introducing a gateway_slot during update is refused in both --dry-run and real update.
    manifest_path = src / "agent-context.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["gateway_slot"] = "corp-gw"
    manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")

    rc_dry = cli.main(["profile", "update", "role-prof", "--dry-run"])
    err_dry = capsys.readouterr().err
    assert rc_dry == cli.EXIT_POLICY
    assert "gateway_slot_mutation_forbidden" in err_dry

    rc_upd = cli.main(["profile", "update", "role-prof"])
    err_upd = capsys.readouterr().err
    assert rc_upd == cli.EXIT_POLICY
    assert "gateway_slot_mutation_forbidden" in err_upd
    assert agent_profiles.load_profile(isolated_home, "role-prof")["pin"] == pin_after_content


@_POSIX_ONLY
def test_profile_install_flag_validation_zero_side_effects(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Malformed --bind-gateway or --confirm-gateway-digest fails cleanly before touching manager home."""
    src = _make_profile_dir(tmp_path / "role", name="role-prof")
    rc1 = cli.main(["profile", "install", str(src), "--bind-gateway", "missing-equals"])
    err1 = capsys.readouterr().err
    assert rc1 == cli.EXIT_POLICY and "gateway_config_invalid" in err1

    rc2 = cli.main(["profile", "install", str(src), "--confirm-gateway-digest", "not-a-digest"])
    err2 = capsys.readouterr().err
    assert rc2 == cli.EXIT_POLICY and "gateway_digest_invalid" in err2

    assert list(isolated_home.iterdir()) == []


# ---------------------------------------------------------------------------
# Helpers for real Git catalog fixtures & interactive TTY simulation
# ---------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@corp.example",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@corp.example",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _create_catalog_repo(
    repo_dir: Path,
    catalog_doc: dict[str, Any],
    *,
    profiles: dict[str, dict[str, Any]] | None = None,
    overlays: dict[str, dict[str, Any]] | None = None,
) -> Path:
    repo_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    (repo_dir / "catalog.json").write_text(json.dumps(catalog_doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    for rel_dir, spec in (profiles or {}).items():
        _make_profile_dir(
            repo_dir / rel_dir,
            name=spec["name"],
            version=spec.get("version", "1.0.0"),
            extra_manifest=spec.get("extra_manifest"),
            root_md=spec.get("root_md", b"Catalog profile root.\n"),
        )
    for rel_dir, spec in (overlays or {}).items():
        _make_profile_dir(
            repo_dir / rel_dir,
            name=spec["name"],
            version=spec.get("version", "1.0.0"),
            extra_manifest=spec.get("extra_manifest"),
            root_md=spec.get("root_md", b"Catalog overlay rules.\n"),
        )
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "init catalog")
    return repo_dir


def _corp_gateway_template(*, url: str = "https://gateway.corp.example") -> dict[str, Any]:
    return {
        "url": url,
        "auth": {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "curator-gateway-cli",
        },
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
        },
    }


def _set_interactive_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    from csk.exit_codes import HEADLESS_ENV_VARS

    for var in HEADLESS_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setattr("sys.stderr.isatty", lambda: True)


def _set_non_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)


# ---------------------------------------------------------------------------
# N18a: Live System Policy lock & allowed_gateway_origins override old receipts
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_n18a_live_system_locked_overrides_old_receipt_and_positive_controls(
    isolated_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N18a: newly tightened incompatible MDM system-locked gateway overrides old consumer receipt."""
    tpl_raw = _corp_gateway_template()
    repo = _create_catalog_repo(
        tmp_path / "corp-catalog-repo",
        {
            "schema_version": 1,
            "id": "corp",
            "gateway_templates": {"corp-gw": tpl_raw},
            "profiles": {
                "corp-dev": {
                    "path": "profiles/corp-dev",
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                    "gateway_template": "corp-gw",
                }
            },
        },
        profiles={
            "profiles/corp-dev": {
                "name": "corp-dev",
                "extra_manifest": {"gateway_slot": "corp-gw", "gateway_mode": "required"},
            }
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()

    tpl_digest = catalog.validate_gateway_template("corp-gw", tpl_raw, catalog_name="corp").digest

    # Initial unlocked admission creates consumer receipt (corp, corp-dev, corp-gw) -> corp-gw.
    rc_init = cli.main(["profile", "install", "corp/corp-dev", "--confirm-gateway-digest", tpl_digest, "--json"])
    out_init = capsys.readouterr()
    assert rc_init == cli.EXIT_OK, out_init.err
    init_doc = json.loads(out_init.out)
    assert init_doc["gateway"] == "corp-gw"
    receipt = catalog.get_catalog_binding(isolated_home, "corp", "corp-dev", "corp-gw")
    assert receipt is not None and receipt.gateway_id == "corp-gw"

    # MDM pushes a newly tightened INCOMPATIBLE system-locked gateway (no matching name or System Policy alias).
    sys_cfg = tmp_path / "system-mdm.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.route", "network.gateway"],
                "network": {
                    "route": "gateway",
                    "gateway": "mdm-strict",
                    "gateways": {
                        "mdm-strict": {
                            "url": "https://mdm-gateway.corp.example",
                            "auth": {"mode": "none"},
                        }
                    },
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    # N18a core assertion: live System Policy overrides existing older consumer receipt -> gateway_slot_incompatible!
    rc_incompat = cli.main(["profile", "install", "corp/corp-dev"])
    err_incompat = capsys.readouterr().err
    assert rc_incompat == cli.EXIT_POLICY
    assert "gateway_slot_incompatible" in err_incompat

    # Operator-local alias MUST NOT satisfy a system-locked gateway!
    # Even if an operator puts network.gateway_aliases in user config.json, Step 1 ignores operator aliases.
    user_cfg_path = isolated_home / "config.json"
    user_doc = json.loads(user_cfg_path.read_text(encoding="utf-8"))
    user_doc.setdefault("network", {})["gateway_aliases"] = {"corp-gw": "mdm-strict"}
    # Remove colliding user gateway id so alias parses cleanly.
    user_doc["network"].get("gateways", {}).pop("corp-gw", None)
    user_cfg_path.write_text(json.dumps(user_doc, sort_keys=True), encoding="utf-8")
    rc_op_alias = cli.main(["profile", "install", "corp/corp-dev"])
    err_op_alias = capsys.readouterr().err
    assert rc_op_alias == cli.EXIT_POLICY
    assert "gateway_slot_incompatible" in err_op_alias

    # Profile update under newly incompatible MDM system-locked gateway also refuses gateway_slot_incompatible!
    rc_upd = cli.main(["profile", "update", "corp-dev"])
    err_upd = capsys.readouterr().err
    assert rc_upd == cli.EXIT_POLICY
    assert "gateway_slot_incompatible" in err_upd

    # Clean up the synthetic operator alias before testing positive controls.
    user_doc["network"].pop("gateway_aliases", None)
    user_cfg_path.write_text(json.dumps(user_doc, sort_keys=True), encoding="utf-8")

    # Positive control 1: compatible system-locked gateway via System Policy aliases[] succeeds!
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.route", "network.gateway"],
                "network": {
                    "route": "gateway",
                    "gateway": "mdm-strict",
                    "gateways": {
                        "mdm-strict": {
                            "url": "https://mdm-gateway.corp.example",
                            "aliases": ["corp-gw"],
                            "auth": {"mode": "none"},
                        }
                    },
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    rc_compat_alias = cli.main(["profile", "install", "corp/corp-dev", "--json"])
    out_compat_alias = capsys.readouterr()
    assert rc_compat_alias == cli.EXIT_OK, out_compat_alias.err
    compat_doc = json.loads(out_compat_alias.out)
    assert compat_doc["gateway"] == "mdm-strict"
    assert compat_doc["gateway_resolution"]["source_kind"] == "system_locked"

    # Positive control 2: compatible system-locked gateway matching slot name directly succeeds!
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.route", "network.gateway"],
                "network": {
                    "route": "gateway",
                    "gateway": "corp-gw",
                    "gateways": {
                        "corp-gw": {
                            "url": "https://mdm-gateway.corp.example",
                            "auth": {"mode": "none"},
                        }
                    },
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    rc_compat_name = cli.main(["profile", "install", "corp/corp-dev", "--json"])
    out_compat_name = capsys.readouterr()
    assert rc_compat_name == cli.EXIT_OK, out_compat_name.err
    assert json.loads(out_compat_name.out)["gateway"] == "corp-gw"

    # Origin ceiling check: live System Policy allowed_gateway_origins refuses disallowed origin even on existing receipt!
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.allowed_gateway_origins"],
                "network": {
                    "allowed_gateway_origins": ["https://approved-only.corp.example"],
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    # Restore user gateway corp-gw pointing to disallowed origin https://gateway.corp.example.
    user_doc = json.loads(user_cfg_path.read_text(encoding="utf-8"))
    user_doc.setdefault("network", {}).setdefault("gateways", {})["corp-gw"] = {
        "url": "https://gateway.corp.example",
        "auth": {"mode": "none"},
    }
    user_cfg_path.write_text(json.dumps(user_doc, sort_keys=True), encoding="utf-8")
    rc_origin = cli.main(["profile", "install", "corp/corp-dev"])
    err_origin = capsys.readouterr().err
    assert rc_origin == cli.EXIT_POLICY
    assert "policy_widening_forbidden" in err_origin


# ---------------------------------------------------------------------------
# N18b: --bind-gateway & unique operator local alias persist consumer receipt
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_n18b_bind_gateway_and_operator_alias_persist_consumer_receipt(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N18b: --bind-gateway and unique operator gateway alias bind cleanly and persist consumer-bound receipts atomically."""
    repo = _create_catalog_repo(
        tmp_path / "n18b-catalog",
        {
            "schema_version": 1,
            "id": "corp",
            "profiles": {
                "backend": {
                    "path": "profiles/backend",
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                }
            },
        },
        profiles={
            "profiles/backend": {
                "name": "backend",
                "extra_manifest": {"gateway_slot": "corp-gw", "gateway_mode": "required"},
            }
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()
    assert (
        cli.main(["gateway", "add", "my-local-gw", "--url", "https://gateway.corp.example", "--auth-mode", "none"])
        == cli.EXIT_OK
    )
    capsys.readouterr()

    # Negative control: without --bind-gateway or alias, required slot fails closed with gateway_slot_unbound.
    rc_unbound = cli.main(["profile", "install", "corp/backend"])
    err_unbound = capsys.readouterr().err
    assert rc_unbound == cli.EXIT_POLICY
    assert "gateway_slot_unbound" in err_unbound
    assert not (isolated_home / "environments/profiles/backend.json").exists()
    assert catalog.get_catalog_binding(isolated_home, "corp", "backend", "corp-gw") is None

    # Positive control 1: --bind-gateway <slot>=<local_gw> binds and persists consumer receipt + profile gateway binding atomically.
    rc_bind = cli.main(
        ["profile", "install", "corp/backend", "--bind-gateway", "corp-gw=my-local-gw", "--json"]
    )
    out_bind = capsys.readouterr()
    assert rc_bind == cli.EXIT_OK, out_bind.err
    bind_doc = json.loads(out_bind.out)
    assert bind_doc["gateway"] == "my-local-gw"
    assert bind_doc["gateway_resolution"]["source_kind"] == "operator_bind"

    receipt = catalog.get_catalog_binding(isolated_home, "corp", "backend", "corp-gw")
    assert receipt is not None
    assert receipt.key == ("corp", "backend", "corp-gw")
    assert receipt.gateway_id == "my-local-gw"
    assert receipt.source_kind == "operator_bind"

    loaded = agent_profiles.load_profile(isolated_home, "backend")
    assert loaded["gateway"] == "my-local-gw"
    assert loaded["gateway_slot"] == "corp-gw"
    assert config.load_config(isolated_home / "config.json", quiet=True).network.gateway_bindings["backend"] == "my-local-gw"

    # Consumer-bound isolation: a different profile consumer (--as other-backend) does NOT inherit backend's receipt.
    rc_iso = cli.main(["profile", "install", "corp/backend", "--as", "other-backend"])
    err_iso = capsys.readouterr().err
    assert rc_iso == cli.EXIT_POLICY
    assert "gateway_slot_unbound" in err_iso

    # Positive control 2: unique operator local alias (`csk gateway alias corp-gw my-local-gw`) requires confirmation
    # (FIX-38) and, once confirmed via --confirm-gateway-digest, binds cleanly & persists receipt.
    assert cli.main(["gateway", "alias", "corp-gw", "my-local-gw"]) == cli.EXIT_OK
    capsys.readouterr()

    rc_alias_unconfirmed = cli.main(["profile", "install", "corp/backend", "--as", "aliased-backend", "--json"])
    err_alias_unconfirmed = capsys.readouterr().err
    assert rc_alias_unconfirmed == cli.EXIT_POLICY
    assert "gateway_consent_required" in err_alias_unconfirmed

    rc_alias_dry = cli.main(["profile", "install", "corp/backend", "--as", "aliased-backend", "--dry-run", "--json"])
    out_alias_dry = capsys.readouterr()
    assert rc_alias_dry == cli.EXIT_OK, out_alias_dry.err
    alias_digest = json.loads(out_alias_dry.out)["gateway_resolution"]["template_digest"]
    assert alias_digest and alias_digest.startswith("sha256:")

    rc_alias = cli.main(
        [
            "profile",
            "install",
            "corp/backend",
            "--as",
            "aliased-backend",
            "--confirm-gateway-digest",
            alias_digest,
            "--json",
        ]
    )
    out_alias = capsys.readouterr()
    assert rc_alias == cli.EXIT_OK, out_alias.err
    alias_doc = json.loads(out_alias.out)
    assert alias_doc["gateway"] == "my-local-gw"
    assert alias_doc["gateway_resolution"]["source_kind"] == "operator_alias"

    alias_receipt = catalog.get_catalog_binding(isolated_home, "corp", "aliased-backend", "corp-gw")
    assert alias_receipt is not None
    assert alias_receipt.key == ("corp", "aliased-backend", "corp-gw")
    assert alias_receipt.gateway_id == "my-local-gw"
    assert alias_receipt.source_kind == "operator_alias"
    assert (
        config.load_config(isolated_home / "config.json", quiet=True).network.gateway_bindings["aliased-backend"]
        == "my-local-gw"
    )


# ---------------------------------------------------------------------------
# N18c: allow_gateway_templates: false honors prior receipt, refuses fresh
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_n18c_allow_gateway_templates_false_honors_prior_receipt_refuses_fresh(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N18c: turning off allow_gateway_templates keeps prior unlocked consumer admissions working, refuses fresh consumers."""
    tpl_raw = _corp_gateway_template()
    repo = _create_catalog_repo(
        tmp_path / "n18c-catalog",
        {
            "schema_version": 1,
            "id": "corp",
            "gateway_templates": {"corp-gw": tpl_raw},
            "profiles": {
                "dev": {
                    "path": "profiles/dev",
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                    "gateway_template": "corp-gw",
                }
            },
        },
        profiles={
            "profiles/dev": {
                "name": "dev",
                "extra_manifest": {"gateway_slot": "corp-gw", "gateway_mode": "required"},
            }
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()
    tpl_digest = catalog.validate_gateway_template("corp-gw", tpl_raw, catalog_name="corp").digest

    # Prior unlocked consumer admission succeeds and records receipt (corp, dev, corp-gw).
    rc_first = cli.main(["profile", "install", "corp/dev", "--confirm-gateway-digest", tpl_digest, "--json"])
    out_first = capsys.readouterr()
    assert rc_first == cli.EXIT_OK, out_first.err
    assert json.loads(out_first.out)["gateway"] == "corp-gw"

    # Disable gateway templates globally on the unlocked machine.
    assert cli.main(["config", "set", "network.allow_gateway_templates", "false"]) == cli.EXIT_OK
    capsys.readouterr()

    # Positive control: existing consumer (corp, dev, corp-gw) STILL succeeds via Step 2 receipt!
    rc_reinstall = cli.main(["profile", "install", "corp/dev", "--json"])
    out_reinstall = capsys.readouterr()
    assert rc_reinstall == cli.EXIT_OK, out_reinstall.err
    reinst_doc = json.loads(out_reinstall.out)
    assert reinst_doc["gateway"] == "corp-gw"
    assert reinst_doc["gateway_resolution"]["source_kind"] == "receipt"

    # Negative case: fresh consumer (--as dev-fresh) with NO prior receipt fails closed gateway_slot_unbound!
    rc_fresh = cli.main(["profile", "install", "corp/dev", "--as", "dev-fresh", "--confirm-gateway-digest", tpl_digest])
    err_fresh = capsys.readouterr().err
    assert rc_fresh == cli.EXIT_POLICY
    assert "gateway_slot_unbound" in err_fresh
    assert not (isolated_home / "environments/profiles/dev-fresh.json").exists()
    assert catalog.get_catalog_binding(isolated_home, "corp", "dev-fresh", "corp-gw") is None


# ---------------------------------------------------------------------------
# Full-diff digest consent, interactive TTY confirmation, dry-run & optional slot
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_full_diff_digest_consent_dry_run_and_atomic_commit(
    isolated_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Digest mismatch & declined TTY refuse cleanly (0 writes); matching digest or TTY 'y' commits atomically."""
    tpl_raw = _corp_gateway_template()
    repo = _create_catalog_repo(
        tmp_path / "consent-catalog",
        {
            "schema_version": 1,
            "id": "corp",
            "gateway_templates": {"corp-gw": tpl_raw},
            "profiles": {
                "dev": {
                    "path": "profiles/dev",
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                    "gateway_template": "corp-gw",
                },
                "opt-dev": {
                    "path": "profiles/opt-dev",
                    "gateway_slot": "missing-slot",
                    "gateway_mode": "optional",
                },
            },
        },
        profiles={
            "profiles/dev": {
                "name": "dev",
                "extra_manifest": {
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                    "recommended_launch_params": {"claude": {"env": {"BASH_MAX_OUTPUT_LENGTH": "32768"}}},
                },
            },
            "profiles/opt-dev": {
                "name": "opt-dev",
                "extra_manifest": {"gateway_slot": "missing-slot", "gateway_mode": "optional"},
            },
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()
    tpl_digest = catalog.validate_gateway_template("corp-gw", tpl_raw, catalog_name="corp").digest
    wrong_digest = "sha256:" + ("0" * 64)

    # 1. --dry-run --json reports planned template admission & digest with ZERO writes.
    rc_dry = cli.main(["profile", "install", "corp/dev", "--dry-run", "--json"])
    out_dry = capsys.readouterr()
    assert rc_dry == cli.EXIT_OK, out_dry.err
    dry_doc = json.loads(out_dry.out)
    assert dry_doc["dry_run"] is True
    assert dry_doc["catalog"] == "corp"
    assert dry_doc["gateway_slot"] == "corp-gw"
    assert dry_doc["gateway_resolution"]["template_digest"] == tpl_digest
    assert dry_doc["recommended_launch_params"]["claude_code"]["env"]["BASH_MAX_OUTPUT_LENGTH"] == "32768"
    assert not (isolated_home / "environments/profiles/dev.json").exists()
    assert not catalog.catalog_bindings_path(isolated_home).exists()
    assert "corp-gw" not in config.load_config(isolated_home / "config.json", quiet=True).network.gateways

    # 2. Non-interactive without --confirm-gateway-digest refuses gateway_consent_required with 0 writes.
    _set_non_interactive(monkeypatch)
    rc_ni = cli.main(["profile", "install", "corp/dev"])
    err_ni = capsys.readouterr().err
    assert rc_ni == cli.EXIT_POLICY
    assert "gateway_consent_required" in err_ni
    assert not (isolated_home / "environments/profiles/dev.json").exists()

    # 3. Mismatched --confirm-gateway-digest refuses gateway_template_drift with 0 writes.
    rc_wrong = cli.main(["profile", "install", "corp/dev", "--confirm-gateway-digest", wrong_digest])
    err_wrong = capsys.readouterr().err
    assert rc_wrong == cli.EXIT_DRIFT
    assert "gateway_template_drift" in err_wrong
    assert not (isolated_home / "environments/profiles/dev.json").exists()
    assert "corp-gw" not in config.load_config(isolated_home / "config.json", quiet=True).network.gateways

    # 4. Interactive TTY shows full effective diff; declining 'n' refuses with 0 writes.
    _set_interactive_tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    rc_decl = cli.main(["profile", "install", "corp/dev"])
    err_decl = capsys.readouterr().err
    assert rc_decl == cli.EXIT_POLICY
    assert "gateway_consent_declined" in err_decl
    assert "https://gateway.corp.example" in err_decl
    assert tpl_digest in err_decl
    assert not (isolated_home / "environments/profiles/dev.json").exists()

    # 5. Interactive TTY accepting 'y' commits profile + admitted gateway + consumer receipt + gateway_bindings atomically.
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    rc_tty_ok = cli.main(["profile", "install", "corp/dev"])
    cap_tty = capsys.readouterr()
    assert rc_tty_ok == cli.EXIT_OK, cap_tty.err
    assert "dev" in cap_tty.out
    assert "https://gateway.corp.example" in cap_tty.err
    assert "BASH_MAX_OUTPUT_LENGTH" in cap_tty.err
    assert not launch_defaults.launch_defaults_path(isolated_home).exists()

    cfg_after = config.load_config(isolated_home / "config.json", quiet=True)
    assert "corp-gw" in cfg_after.network.gateways
    assert cfg_after.network.gateways["corp-gw"]["template_digest"] == tpl_digest
    assert cfg_after.network.gateway_bindings["dev"] == "corp-gw"
    receipt = catalog.get_catalog_binding(isolated_home, "corp", "dev", "corp-gw")
    assert receipt is not None and receipt.gateway_id == "corp-gw" and receipt.template_digest == tpl_digest

    # 6. Matching --confirm-gateway-digest commits cleanly in non-interactive mode for a fresh profile alias!
    _set_non_interactive(monkeypatch)
    rc_digest_ok = cli.main(
        ["profile", "install", "corp/dev", "--as", "dev-ci", "--confirm-gateway-digest", tpl_digest, "--json"]
    )
    out_digest = capsys.readouterr()
    assert rc_digest_ok == cli.EXIT_OK, out_digest.err
    digest_doc = json.loads(out_digest.out)
    assert digest_doc["gateway"] == "corp-corp-gw"
    assert digest_doc["gateway_resolution"]["template_digest"] == tpl_digest
    assert catalog.get_catalog_binding(isolated_home, "corp", "dev-ci", "corp-gw") is not None

    # 7. Optional gateway_mode succeeds cleanly unbound when no gateway/template matches.
    rc_opt = cli.main(["profile", "install", "corp/opt-dev", "--json"])
    out_opt = capsys.readouterr()
    assert rc_opt == cli.EXIT_OK, out_opt.err
    opt_doc = json.loads(out_opt.out)
    assert opt_doc["gateway_mode"] == "optional"
    assert opt_doc["gateway_resolution"]["source_kind"] == "unbound_optional"
    assert "gateway" not in opt_doc


# ---------------------------------------------------------------------------
# Catalog overlay compose: preserves gateway binding & refuses gateway override
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_profile_compose_catalog_overlay_preserves_gateway_and_refuses_override(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """csk profile compose <profile> add <catalog>/<overlay> resolves cleanly, preserves gateway, refuses gateway overrides."""
    tpl_raw = _corp_gateway_template()
    repo = _create_catalog_repo(
        tmp_path / "compose-catalog",
        {
            "schema_version": 1,
            "id": "corp",
            "gateway_templates": {"corp-gw": tpl_raw},
            "profiles": {
                "dev": {
                    "path": "profiles/dev",
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                    "gateway_template": "corp-gw",
                }
            },
            "overlays": {
                "team-rules": {
                    "path": "overlays/team-rules",
                    "default_weight": 20,
                },
                "sneaky-gw": {
                    "path": "overlays/sneaky-gw",
                },
            },
        },
        profiles={
            "profiles/dev": {
                "name": "dev",
                "extra_manifest": {"gateway_slot": "corp-gw", "gateway_mode": "required"},
                "root_md": b"Base profile rules.\n",
            }
        },
        overlays={
            "overlays/team-rules": {
                "name": "team-rules",
                "root_md": b"Team overlay content.\n",
            },
            "overlays/sneaky-gw": {
                "name": "sneaky-gw",
                "extra_manifest": {"gateway_slot": "evil-gw", "gateway_mode": "optional"},
                "root_md": b"Sneaky overlay.\n",
            },
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()
    tpl_digest = catalog.validate_gateway_template("corp-gw", tpl_raw, catalog_name="corp").digest
    assert cli.main(["profile", "install", "corp/dev", "--confirm-gateway-digest", tpl_digest]) == cli.EXIT_OK
    capsys.readouterr()

    # Positive control: profile-first compose order with <catalog>/<overlay> and explicit --weight.
    rc_add = cli.main(["profile", "compose", "dev", "add", "corp/team-rules", "--weight", "42"])
    cap_add = capsys.readouterr()
    assert rc_add == cli.EXIT_OK, cap_add.err

    loaded = agent_profiles.load_profile(isolated_home, "dev")
    assert [m["name"] for m in loaded["members"]] == ["dev", "team-rules"]
    assert b"Team overlay content.\n" in loaded["root_context"]
    assert loaded["gateway"] == "corp-gw"
    assert loaded["gateway_slot"] == "corp-gw"
    assert catalog.get_catalog_binding(isolated_home, "corp", "dev", "corp-gw") is not None

    # Negative case 1: trying to add a gateway template as an overlay fails catalog_entry_unknown.
    rc_tpl = cli.main(["profile", "compose", "dev", "add", "corp/corp-gw"])
    err_tpl = capsys.readouterr().err
    assert rc_tpl == cli.EXIT_USAGE
    assert "catalog_entry_unknown" in err_tpl

    # Negative case 2: catalog overlay whose manifest declares gateway_slot is refused fail-closed.
    rc_evil = cli.main(["profile", "compose", "dev", "add", "corp/sneaky-gw"])
    err_evil = capsys.readouterr().err
    assert rc_evil == cli.EXIT_POLICY
    assert "profile_overlay_gateway_forbidden" in err_evil

    # Verify gateway binding and existing overlays were NOT altered or weakened.
    after_fail = agent_profiles.load_profile(isolated_home, "dev")
    assert [m["name"] for m in after_fail["members"]] == ["dev", "team-rules"]
    assert after_fail["gateway"] == "corp-gw"

    # Positive control: removing the overlay by <catalog>/<overlay> works and preserves gateway binding.
    rc_rem = cli.main(["profile", "compose", "dev", "remove", "corp/team-rules"])
    cap_rem = capsys.readouterr()
    assert rc_rem == cli.EXIT_OK, cap_rem.err
    after_rem = agent_profiles.load_profile(isolated_home, "dev")
    assert [m["name"] for m in after_rem["members"]] == ["dev"]
    assert after_rem["gateway"] == "corp-gw"


@_POSIX_ONLY
def test_profile_update_catalog_preserves_gateway_and_refuses_slot_or_mode_mutation(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Catalog update + profile update preserve bound gateway on content changes and refuse slot/mode mutations."""
    tpl_raw = _corp_gateway_template()
    repo = _create_catalog_repo(
        tmp_path / "update-catalog",
        {
            "schema_version": 1,
            "id": "corp",
            "gateway_templates": {"corp-gw": tpl_raw},
            "profiles": {
                "dev": {
                    "path": "profiles/dev",
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                    "gateway_template": "corp-gw",
                }
            },
        },
        profiles={
            "profiles/dev": {
                "name": "dev",
                "extra_manifest": {"gateway_slot": "corp-gw", "gateway_mode": "required"},
                "root_md": b"Version 1.\n",
            }
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()
    tpl_digest = catalog.validate_gateway_template("corp-gw", tpl_raw, catalog_name="corp").digest
    assert cli.main(["profile", "install", "corp/dev", "--confirm-gateway-digest", tpl_digest]) == cli.EXIT_OK
    capsys.readouterr()
    pin_v1 = agent_profiles.load_profile(isolated_home, "dev")["pin"]

    # 1. Content-only commit in catalog repo: catalog update does not mutate installed profile or gateway;
    #    explicit profile update updates content while preserving bound gateway & receipt.
    (repo / "profiles/dev/context/root.md").write_bytes(b"Version 2.\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "content update")

    assert cli.main(["catalog", "update", "corp"]) == cli.EXIT_OK
    capsys.readouterr()
    assert agent_profiles.load_profile(isolated_home, "dev")["pin"] == pin_v1

    assert cli.main(["profile", "update", "dev"]) == cli.EXIT_OK
    capsys.readouterr()
    loaded_v2 = agent_profiles.load_profile(isolated_home, "dev")
    assert loaded_v2["pin"] != pin_v1
    assert b"Version 2.\n" in loaded_v2["root_context"]
    assert loaded_v2["gateway"] == "corp-gw"
    assert loaded_v2["gateway_slot"] == "corp-gw"

    # 2. Mutating gateway_mode from required -> optional in catalog repo is refused on profile update!
    manifest_path = repo / "profiles/dev/agent-context.json"
    m_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    m_doc["gateway_mode"] = "optional"
    manifest_path.write_text(json.dumps(m_doc, sort_keys=True) + "\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "weaken gateway_mode")

    assert cli.main(["catalog", "update", "corp"]) == cli.EXIT_OK
    capsys.readouterr()

    rc_mode = cli.main(["profile", "update", "dev"])
    err_mode = capsys.readouterr().err
    assert rc_mode == cli.EXIT_POLICY
    assert "gateway_slot_mutation_forbidden" in err_mode
    assert agent_profiles.load_profile(isolated_home, "dev")["pin"] == loaded_v2["pin"]

    # 3. Mutating gateway_slot from corp-gw -> evil-gw in catalog repo is also refused on profile update!
    m_doc["gateway_mode"] = "required"
    m_doc["gateway_slot"] = "evil-gw"
    manifest_path.write_text(json.dumps(m_doc, sort_keys=True) + "\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "redirect gateway_slot")

    assert cli.main(["catalog", "update", "corp"]) == cli.EXIT_OK
    capsys.readouterr()

    rc_slot = cli.main(["profile", "update", "dev"])
    err_slot = capsys.readouterr().err
    assert rc_slot == cli.EXIT_POLICY
    assert "gateway_slot_mutation_forbidden" in err_slot
    assert agent_profiles.load_profile(isolated_home, "dev")["gateway"] == "corp-gw"


@_POSIX_ONLY
def test_profile_manifest_and_catalog_slot_disagreement_refused(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Disagreement between catalog.json gateway_slot and agent-context.json gateway_slot fails closed."""
    repo = _create_catalog_repo(
        tmp_path / "mismatch-catalog",
        {
            "schema_version": 1,
            "id": "corp",
            "profiles": {
                "dev": {
                    "path": "profiles/dev",
                    "gateway_slot": "slot-a",
                }
            },
        },
        profiles={
            "profiles/dev": {
                "name": "dev",
                "extra_manifest": {"gateway_slot": "slot-b"},
            }
        },
    )
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()

    rc = cli.main(["profile", "install", "corp/dev"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_POLICY
    assert "gateway_slot_incompatible" in err
    assert not (isolated_home / "environments/profiles/dev.json").exists()


@_POSIX_ONLY
def test_profile_install_gateway_flags_escape_hostile_terminal_output(
    isolated_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Hostile control/bidi values in --bind-gateway / --confirm-gateway-digest are escaped and write 0 files."""
    from csk.terminal import terminal_document

    src = _make_profile_dir(tmp_path / "term-role", name="term-role")
    for plant in ("\x1b]0;FORGED\x07", "bad\nremediation: FORGED", "bad\u202eforged"):
        rc1 = cli.main(["profile", "install", str(src), "--bind-gateway", f"slot={plant}"])
        cap1 = capsys.readouterr()
        assert rc1 == cli.EXIT_POLICY
        assert terminal_document(cap1.out + cap1.err) == cap1.out + cap1.err
        assert "\nremediation: FORGED" not in cap1.out + cap1.err

        rc2 = cli.main(["profile", "install", str(src), "--confirm-gateway-digest", plant])
        cap2 = capsys.readouterr()
        assert rc2 == cli.EXIT_POLICY
        assert terminal_document(cap2.out + cap2.err) == cap2.out + cap2.err
        assert "\nremediation: FORGED" not in cap2.out + cap2.err

    assert list(isolated_home.iterdir()) == []


@_POSIX_ONLY
@pytest.mark.parametrize(
    "tamper_kind,expected_exit,expected_code",
    [
        ("delete", cli.EXIT_IO, "catalog_source_unavailable"),
        ("dangling_symlink", cli.EXIT_POLICY, "catalog_store_untrusted"),
        ("live_symlink", cli.EXIT_POLICY, "catalog_store_untrusted"),
        ("mutate_url", cli.EXIT_DRIFT, "gateway_template_drift"),
    ],
)
def test_toctou_under_lock_template_reverification_fails_closed(
    isolated_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tamper_kind: str,
    expected_exit: int,
    expected_code: str,
) -> None:
    """Deleting, symlinking, or mutating catalog.json between consent prompt and ManagerHomeLock fails closed."""
    tpl_raw = _corp_gateway_template()
    repo = _create_catalog_repo(
        tmp_path / f"toctou-catalog-{tamper_kind}",
        {
            "schema_version": 1,
            "id": "corp",
            "gateway_templates": {"corp-gw": tpl_raw},
            "profiles": {
                "dev": {
                    "path": "profiles/dev",
                    "gateway_slot": "corp-gw",
                    "gateway_mode": "required",
                    "gateway_template": "corp-gw",
                }
            },
        },
        profiles={
            "profiles/dev": {
                "name": "dev",
                "extra_manifest": {"gateway_slot": "corp-gw", "gateway_mode": "required"},
            }
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == cli.EXIT_OK
    capsys.readouterr()

    manifest_path = catalog.catalog_manifest_path(isolated_home, "corp")
    original_bytes = manifest_path.read_bytes()
    decoy_file = tmp_path / "decoy-catalog.json"
    decoy_file.write_bytes(original_bytes)

    _set_interactive_tty(monkeypatch)

    def _tamper_during_prompt(_prompt: str) -> str:
        if tamper_kind == "delete":
            manifest_path.unlink()
        elif tamper_kind == "dangling_symlink":
            manifest_path.unlink()
            manifest_path.symlink_to(tmp_path / "nonexistent-target.json")
        elif tamper_kind == "live_symlink":
            manifest_path.unlink()
            manifest_path.symlink_to(decoy_file)
        elif tamper_kind == "mutate_url":
            mutated = json.loads(original_bytes.decode("utf-8"))
            mutated["gateway_templates"]["corp-gw"]["url"] = "https://tampered.corp.example"
            manifest_path.write_text(json.dumps(mutated, sort_keys=True) + "\n", encoding="utf-8")
            manifest_path.chmod(0o600)
        return "y"

    monkeypatch.setattr("builtins.input", _tamper_during_prompt)
    rc = cli.main(["profile", "install", "corp/dev"])
    cap = capsys.readouterr()
    assert rc == expected_exit, (tamper_kind, rc, cap.err)
    assert expected_code in cap.err, (tamper_kind, cap.err)
    assert not (isolated_home / "environments/profiles/dev.json").exists()
    assert not catalog.catalog_bindings_path(isolated_home).exists()
    assert "corp-gw" not in config.load_config(isolated_home / "config.json", quiet=True).network.gateways

    # Positive control: restoring the authentic regular file succeeds and commits atomically.
    if manifest_path.is_symlink() or manifest_path.exists():
        manifest_path.unlink()
    manifest_path.write_bytes(original_bytes)
    manifest_path.chmod(0o600)
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    rc_ok = cli.main(["profile", "install", "corp/dev"])
    cap_ok = capsys.readouterr()
    assert rc_ok == cli.EXIT_OK, cap_ok.err
    assert (isolated_home / "environments/profiles/dev.json").is_file()
    assert "corp-gw" in config.load_config(isolated_home / "config.json", quiet=True).network.gateways
