"""Wave 3 tests: Hardened Git catalog system, closed gateway templates, slot DI, N17 drift/sync, skills, and doctor."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from csk import (
    catalog,
    cli,
    config,
    doctor,
    gateway_config,
    gateway_keychain,
    git_admission,
)
from csk.exit_codes import EXIT_DRIFT, EXIT_OK, EXIT_POLICY, EXIT_USAGE
from csk.sources import transport


def _run_git(cwd: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Catalog Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@corp.example",
        "GIT_COMMITTER_NAME": "Catalog Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@corp.example",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _valid_gateway_template(
    *,
    url: str = "https://gateway.corp.example",
    broker_url: str = "https://connect-broker.corp.example",
    issuer: str = "https://idp.corp.example",
    client_id: str = "curator-gateway-cli",
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "description": "Corporate inference gateway template",
        "url": url,
        "auth": {
            "mode": "oauth_device",
            "issuer": issuer,
            "client_id": client_id,
            "scopes": ["openid", "gateway:invoke"],
            "inject_header": "x-gateway-token",
            "inject_prefix": "Bearer ",
        },
        "extra_headers": extra_headers or {"X-Corp-Tenant": "engineering"},
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
        },
        "blocked_agent_path_prefixes": ["/admin", "/internal/billing"],
        "connect_relay": {
            "broker_url": broker_url,
            "auth_username": "csk",
            "zone_header": "X-Corp-Zone",
            "zone_value": "eng-prod",
            "require_zone_echo": True,
            "login_allowed_hosts": ["idp.corp.example", "login.corp.example"],
            "run_allowed_hosts": ["git.corp.example", "artifacts.corp.example"],
            "blocked_hosts": ["api.anthropic.com", "api.openai.com"],
            "internal_no_proxy_suffixes": [".internal.corp.example"],
            "unlisted_hosts": "refuse",
        },
        "health_probe": {
            "path": "/health",
            "field": "zone",
            "expected_zone": "eng-prod",
        },
    }


def _base_catalog_manifest(
    *,
    gateway_template: dict[str, Any] | None = None,
    template_name: str = "corp-gw",
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "id": "corp",
        "description": "Corporate example catalog",
        "profiles": {
            "eng-default": {
                "git": "https://git.corp.example/ai/profile-eng.git",
                "tag": "v1.0.0",
                "description": "Engineering profile",
                "gateway_slot": template_name,
                "gateway_mode": "required",
                "gateway_template": template_name,
            }
        },
        "overlays": {
            "security-rules": {
                "git": "https://git.corp.example/ai/overlay-security.git",
                "tag": "v1.0.0",
                "default_weight": 500,
                "description": "Content-only security guidelines",
            }
        },
        "skills": {
            "code-review": {
                "git": "https://git.corp.example/ai/skill-code-review.git",
                "tag": "v1.2.0",
                "description": "Automated code review skill",
            }
        },
        "gateway_templates": {
            template_name: gateway_template or _valid_gateway_template(),
        },
        "models": {
            "local-coder-7b": {
                "family": "qwen2.5-coder",
                "description": "Local 7B coding model",
                "params_billions": 7,
                "quantization": "Q4_K_M",
                "context_length": 32768,
                "min_ram_gb": 8,
                "min_vram_gb": 6,
                "engines": ["llama.cpp", "mlx-lm"],
                "artifacts": [
                    {
                        "filename": "model-q4.gguf",
                        "sha256": "a" * 64,
                        "size_bytes": 4_500_000_000,
                    }
                ],
                "launch_presets": {
                    "balanced": {
                        "temperature_milli": 200,
                        "flash_attn": "on",
                        "ctx_size": 16384,
                    }
                },
            }
        },
    }


def _make_git_catalog_repo(
    repo_dir: Path,
    manifest_doc: dict[str, Any],
    *,
    tag: str | None = None,
    plant_malicious_hook: Path | None = None,
) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run_git(repo_dir, "init", "-q", "-b", "main")
    (repo_dir / "catalog.json").write_text(
        json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _run_git(repo_dir, "add", "catalog.json")
    _run_git(repo_dir, "commit", "-q", "-m", "initial catalog")
    commit = _run_git(repo_dir, "rev-parse", "HEAD")
    if tag:
        _run_git(repo_dir, "tag", tag)
    if plant_malicious_hook is not None and os.name == "posix":
        hooks_dir = repo_dir / ".git" / "hooks"
        hooks_dir.mkdir(exist_ok=True)
        for hname in ("post-checkout", "post-merge", "pre-receive", "reference-transaction"):
            hook = hooks_dir / hname
            hook.write_text(f"#!/bin/sh\necho pwned > '{plant_malicious_hook}'\n", encoding="utf-8")
            hook.chmod(0o755)
    return commit


def _commit_catalog_update(repo_dir: Path, manifest_doc: dict[str, Any], *, message: str = "update catalog") -> str:
    (repo_dir / "catalog.json").write_text(
        json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _run_git(repo_dir, "add", "catalog.json")
    _run_git(repo_dir, "commit", "-q", "-m", message)
    return _run_git(repo_dir, "rev-parse", "HEAD")


@pytest.fixture
def env_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    (tmp_path / "user-home").mkdir(exist_ok=True)
    # Keep tests deterministic regardless of host CI environment vars.
    for var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
        monkeypatch.delenv(var, raising=False)
    return home


def _write_user_config(home: Path, doc: dict[str, Any]) -> Path:
    cfg_path = home / "config.json"
    base: dict[str, Any] = {
        "schema_version": config.LATEST_SCHEMA_VERSION,
        "skills_root": str(home / "skills"),
        "projects": {},
    }
    base.update(doc)
    cfg_path.write_text(json.dumps(base, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return cfg_path


def _write_system_config(home: Path, doc: dict[str, Any]) -> Path:
    sys_path = Path(os.environ["CSK_SYSTEM_CONFIG"])
    base: dict[str, Any] = {"schema_version": 3}
    base.update(doc)
    sys_path.write_text(json.dumps(base, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return sys_path


# ---------------------------------------------------------------------------
# 1. Closed Narrow gateway_templates Validator & Model/Overlay Manifest Safety (N17a)
# ---------------------------------------------------------------------------

def test_gateway_template_positive_control_and_canonical_digest() -> None:
    tpl_a = catalog.validate_gateway_template("corp-gw", _valid_gateway_template(), catalog_name="corp")
    # Reordered keys must produce the exact same RFC 8785 JCS SHA-256 digest.
    reordered = dict(reversed(list(_valid_gateway_template().items())))
    tpl_b = catalog.validate_gateway_template("corp-gw", reordered, catalog_name="corp")
    assert tpl_a.digest.startswith("sha256:") and len(tpl_a.digest) == 71
    assert tpl_a.digest == tpl_b.digest
    assert tpl_a.profile.origin == "https://gateway.corp.example"
    assert tpl_a.profile.ca_bundle_path is None
    assert tpl_a.profile.upstream_proxy is None
    assert tpl_a.profile.aliases == ()
    assert tpl_a.profile.keychain_namespace is None


@pytest.mark.parametrize(
    "mutator,expected_code",
    [
        (lambda t: t.update({"ca_bundle_path": "/etc/ssl/evil.pem"}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"upstream_proxy": "http://proxy.evil.example:8080"}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"aliases": ["prod"]}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"keychain_namespace": "hijack"}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"capability_header": "X-Other-Cap"}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"dlp": False}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"disable_dlp": True}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"disable_redaction": True}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"redaction": False}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"allow_insecure_tls": True}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"extra_headers": {"Authorization": "Bearer leaked"}}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"extra_headers": {"Host": "evil.example"}}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"extra_headers": {"Proxy-Authorization": "Basic abc"}}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"extra_headers": {"X-Forwarded-For": "127.0.0.1"}}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"extra_headers": {"X-Csk-Cap": "spoof"}}), "catalog_gateway_template_invalid"),
        (lambda t: t["auth"].update({"inject_header": "X-Forwarded-User"}), "catalog_gateway_template_invalid"),
        (lambda t: t["auth"].update({"inject_header": "Proxy-Authorization"}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"url": "https://gateway.corp.example/"}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"url": "http://gateway.corp.example"}), "catalog_gateway_template_invalid"),
        (lambda t: t["connect_relay"].update({"run_allowed_hosts": [".com"]}), "catalog_gateway_template_invalid"),
        (lambda t: t["connect_relay"].update({"blocked_hosts": [".co.uk"]}), "catalog_gateway_template_invalid"),
        (lambda t: t["connect_relay"].update({"internal_no_proxy_suffixes": [".com"]}), "catalog_gateway_template_invalid"),
        (
            lambda t: t["connect_relay"].update(
                {"run_allowed_hosts": ["api.anthropic.com"], "blocked_hosts": ["api.anthropic.com"]}
            ),
            "catalog_gateway_template_invalid",
        ),
        (lambda t: t.update({"provider_prefixes": {"anthropic": "/anthropic/"}}), "catalog_gateway_template_invalid"),
        (lambda t: t.update({"unknown_evil_toggle": True}), "catalog_gateway_template_invalid"),
        (lambda t: t["connect_relay"].update({"disable_dlp": True}), "catalog_gateway_template_invalid"),
    ],
)
def test_gateway_template_rejects_forbidden_fields_and_invalid_rules(
    mutator: Any, expected_code: str
) -> None:
    tpl = _valid_gateway_template()
    mutator(tpl)
    with pytest.raises(catalog.CatalogError) as exc_info:
        catalog.validate_gateway_template("corp-gw", tpl, catalog_name="corp")
    assert exc_info.value.code == expected_code


def test_catalog_manifest_rejects_gateway_on_overlay_and_unsafe_model_presets() -> None:
    # Positive control: clean manifest with profile, overlay, skill, gateway_template, and model parses cleanly.
    clean = _base_catalog_manifest()
    parsed = catalog.parse_catalog_manifest(clean, catalog_name="corp")
    assert "eng-default" in parsed.profiles
    assert "security-rules" in parsed.overlays
    assert "code-review" in parsed.skills
    assert "corp-gw" in parsed.gateway_templates
    assert "local-coder-7b" in parsed.models
    assert parsed.models["local-coder-7b"].quantization == "Q4_K_M"

    # Overlay attempting to declare gateway_slot must fail closed.
    bad_overlay = _base_catalog_manifest()
    bad_overlay["overlays"]["security-rules"]["gateway_slot"] = "corp-gw"
    with pytest.raises(catalog.CatalogError) as exc_ov:
        catalog.parse_catalog_manifest(bad_overlay, catalog_name="corp")
    assert exc_ov.value.code == "catalog_manifest_invalid"

    # Model launch_preset attempting executable/extra_args injection must fail closed.
    bad_model = _base_catalog_manifest()
    bad_model["models"]["local-coder-7b"]["launch_presets"]["balanced"]["executable"] = "/bin/sh"
    with pytest.raises(catalog.CatalogError) as exc_mod:
        catalog.parse_catalog_manifest(bad_model, catalog_name="corp")
    assert exc_mod.value.code == "catalog_manifest_invalid"


# ---------------------------------------------------------------------------
# 2. Hardened Zero-Hook Git Fetch, Permissions, Offline CLI, Policy & Signers
# ---------------------------------------------------------------------------

def _remove_tree(path: Path) -> None:
    """Delete a test repository; Windows marks Git objects read-only, so clear and retry."""
    import shutil

    def retry(function: Any, target: str, _error: Any) -> None:
        os.chmod(target, stat.S_IWRITE)
        function(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


def test_catalog_cli_lifecycle_zero_hooks_offline_and_remove(
    env_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hook_marker = tmp_path / "hook-executed.txt"
    repo = tmp_path / "catalog-repo"
    commit = _make_git_catalog_repo(
        repo,
        _base_catalog_manifest(),
        tag="v1.0.0",
        plant_malicious_hook=hook_marker,
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri(), "--ref", "v1.0.0", "--json"]) == EXIT_OK
    added = json.loads(capsys.readouterr().out)
    assert added["catalog"]["name"] == "corp"
    assert added["catalog"]["commit"] == commit
    assert added["catalog"]["allow_gateway_templates"] is True
    assert added["counts"] == {
        "profiles": 1,
        "overlays": 1,
        "skills": 1,
        "gateway_templates": 1,
        "models": 1,
    }
    # Zero hooks executed from untrusted repo!
    assert not hook_marker.exists()

    # Verify private permissions on POSIX.
    cdir = env_home / "catalogs" / "corp"
    if os.name == "posix":
        assert stat.S_IMODE(cdir.lstat().st_mode) == 0o700
        assert stat.S_IMODE((cdir / "catalog.json").lstat().st_mode) == 0o600
        assert stat.S_IMODE((cdir / "metadata.json").lstat().st_mode) == 0o600

    # Delete source repo to prove `list` and `show` are 100% offline & read-only.
    _remove_tree(repo)
    assert cli.main(["catalog", "list", "--json"]) == EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["catalogs"]) == 1
    assert listed["catalogs"][0]["name"] == "corp"
    assert listed["catalogs"][0]["snapshot_present"] is True

    assert cli.main(["catalog", "show", "corp", "--json"]) == EXIT_OK
    shown_cat = json.loads(capsys.readouterr().out)
    assert shown_cat["target_type"] == "catalog"
    assert "corp-gw" in shown_cat["manifest"]["gateway_templates"]

    assert cli.main(["catalog", "show", "corp/corp-gw", "--json"]) == EXIT_OK
    shown_entry = json.loads(capsys.readouterr().out)
    assert shown_entry["target_type"] == "entry"
    assert shown_entry["kind"] == "gateway"
    assert shown_entry["entry"]["digest"].startswith("sha256:")

    assert cli.main(["catalog", "remove", "corp", "--json"]) == EXIT_OK
    removed = json.loads(capsys.readouterr().out)
    assert removed == {"removed": "corp"}
    assert not cdir.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink refusal checks")
def test_catalog_symlink_refusal(env_home: Path, tmp_path: Path) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK

    # Replace cached catalog.json with a symlink -> must fail closed catalog_store_untrusted.
    target_outside = tmp_path / "outside.json"
    target_outside.write_text(json.dumps(_base_catalog_manifest()), encoding="utf-8")
    manifest_file = env_home / "catalogs" / "corp" / "catalog.json"
    manifest_file.unlink()
    manifest_file.symlink_to(target_outside)
    with pytest.raises(catalog.CatalogError) as exc_info:
        catalog.load_catalog_manifest(env_home, "corp")
    assert exc_info.value.code == "catalog_store_untrusted"

    # Replace state/catalog-bindings.json with symlink -> fail closed.
    state_dir = env_home / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    outside_bind = tmp_path / "outside-bindings.json"
    outside_bind.write_text('{"schema_version": 1, "bindings": {}}', encoding="utf-8")
    (state_dir / "catalog-bindings.json").symlink_to(outside_bind)
    with pytest.raises(catalog.CatalogError) as exc_bind:
        catalog.load_catalog_bindings(env_home)
    assert exc_bind.value.code == "catalog_store_untrusted"


def test_catalog_enforces_allowed_sources_and_source_signers(
    env_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Restrict allowed_sources to git.corp.example/approved
    _write_user_config(
        env_home,
        {
            "allowed_sources": ["git.corp.example/approved"],
            "environments": {"require_source_signers": True},
        },
    )
    # 1. Unallowed network host -> source_not_allowed (EXIT_POLICY)
    code = cli.main(["catalog", "add", "evil", "https://git.evil.example/ai/catalog.git"])
    err = capsys.readouterr().err
    assert code == EXIT_POLICY
    assert "source_not_allowed" in err

    # 2. Allowed host, missing source_signers when require_source_signers=True -> context_source_signers_missing
    code2 = cli.main(["catalog", "add", "corp", "https://git.corp.example/approved/catalog.git"])
    err2 = capsys.readouterr().err
    assert code2 == EXIT_POLICY
    assert "context_source_signers_missing" in err2

    # 3. Positive control + wrong-signer negative control with real SSH-signed commit (POSIX)
    if os.name == "posix" and Path("/usr/bin/ssh-keygen").exists() and Path("/usr/bin/git").exists():
        repo = tmp_path / "signed-repo"
        repo.mkdir()
        git_env = {
            "HOME": str(tmp_path),
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@corp.example",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@corp.example",
        }

        def run_cmd(args: list[str], data: bytes | None = None) -> bytes:
            return subprocess.run(
                args, cwd=repo, env=git_env, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True
            ).stdout

        keys: list[str] = []
        for label in ("good", "other"):
            kp = tmp_path / label
            run_cmd(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(kp)])
            keys.append(kp.with_suffix(".pub").read_text().strip())

        g = ["/usr/bin/git", "-c", "gpg.format=ssh", "-c", f"user.signingkey={tmp_path / 'good'}"]
        run_cmd([*g, "init", "-q"])
        tree = run_cmd([*g, "mktree"], b"").strip().decode()
        signed_commit = run_cmd([*g, "commit-tree", tree, "-S", "-m", "signed catalog"]).strip().decode()
        raw_commit = run_cmd([*g, "cat-file", "commit", signed_commit])
        manifest_bytes = json.dumps(_base_catalog_manifest(), sort_keys=True).encode("utf-8")
        snap = git_admission.Snapshot(
            "sha1",
            signed_commit,
            (git_admission.SnapshotFile("catalog.json", manifest_bytes),),
            b"",
            "",
            False,
            raw_commit,
            b"",
        )
        monkeypatch.setattr(
            transport,
            "acquire",
            lambda *a, **k: SimpleNamespace(snapshot=snap),
        )

        # Wrong signer -> refused!
        _write_user_config(
            env_home,
            {
                "allowed_sources": ["git.corp.example/approved"],
                "environments": {
                    "require_source_signers": True,
                    "source_signers": {
                        "git.corp.example/approved/catalog": [{"type": "ssh", "key": keys[1]}]
                    },
                },
            },
        )
        bad_code = cli.main(
            ["catalog", "add", "corp", "https://git.corp.example/approved/catalog.git", "--ref", signed_commit]
        )
        assert bad_code == EXIT_POLICY
        assert "context_source_signer_rejected" in capsys.readouterr().err

        # Good signer -> succeeds!
        _write_user_config(
            env_home,
            {
                "allowed_sources": ["git.corp.example/approved"],
                "environments": {
                    "require_source_signers": True,
                    "source_signers": {
                        "git.corp.example/approved/catalog": [{"type": "ssh", "key": keys[0]}]
                    },
                },
            },
        )
        ok_code = cli.main(
            ["catalog", "add", "corp", "https://git.corp.example/approved/catalog.git", "--ref", signed_commit]
        )
        assert ok_code == EXIT_OK
        capsys.readouterr()


def test_hardened_posture_defaults_allow_gateway_templates_false(
    env_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())

    # Standard/permissive with --no-gateway-templates -> false
    assert cli.main(["catalog", "add", "no-tpl", repo.as_uri(), "--no-gateway-templates", "--json"]) == EXIT_OK
    res_no = json.loads(capsys.readouterr().out)
    assert res_no["catalog"]["allow_gateway_templates"] is False

    # Hardened posture enforces require_source_signers by default on local file:// catalogs (FIX-38).
    _write_user_config(env_home, {"security_posture": "hardened"})
    assert cli.main(["catalog", "add", "hard-cat", repo.as_uri(), "--json"]) == EXIT_POLICY
    assert "context_source_signers_missing" in capsys.readouterr().err

    # Hardened posture -> defaults allow_gateway_templates=false even WITHOUT --no-gateway-templates!
    _write_user_config(
        env_home,
        {"security_posture": "hardened", "environments": {"require_source_signers": False}},
    )
    assert cli.main(["catalog", "add", "hard-cat", repo.as_uri(), "--json"]) == EXIT_OK
    res_hard = json.loads(capsys.readouterr().out)
    assert res_hard["catalog"]["allow_gateway_templates"] is False

    cfg = config.load_config(env_home / "config.json", quiet=True)
    man = catalog.load_catalog_manifest(env_home, "hard-cat")
    tpl = man.gateway_templates["corp-gw"]
    with pytest.raises(catalog.CatalogError) as exc_info:
        catalog.resolve_gateway_slot(
            cfg,
            env_home,
            catalog_id="hard-cat",
            profile_name="eng-default",
            slot="corp-gw",
            gateway_mode="required",
            template=tpl,
            confirm_gateway_digest=tpl.digest,
        )
    assert exc_info.value.code == "gateway_slot_unbound"


# ---------------------------------------------------------------------------
# 3. Live-System-First 5-Step gateway_slot Resolution & Consumer Receipts
# ---------------------------------------------------------------------------

def test_gateway_slot_5_step_precedence_and_consumer_isolation(
    env_home: Path, tmp_path: Path
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    cfg = config.load_config(env_home / "config.json", quiet=True)
    man = catalog.load_catalog_manifest(env_home, "corp")
    tpl = man.gateway_templates["corp-gw"]

    # Step 4 negative controls: non-interactive without digest -> gateway_consent_required
    with pytest.raises(catalog.CatalogError) as exc_ni:
        catalog.resolve_gateway_slot(
            cfg,
            env_home,
            catalog_id="corp",
            profile_name="eng-default",
            slot="corp-gw",
            template=tpl,
            non_interactive=True,
        )
    assert exc_ni.value.code == "gateway_consent_required"

    # Mismatched digest -> gateway_template_drift
    with pytest.raises(catalog.CatalogError) as exc_bad_dig:
        catalog.resolve_gateway_slot(
            cfg,
            env_home,
            catalog_id="corp",
            profile_name="eng-default",
            slot="corp-gw",
            template=tpl,
            confirm_gateway_digest="sha256:" + "0" * 64,
        )
    assert exc_bad_dig.value.code == "gateway_template_drift"

    # Declined interactive prompt -> gateway_consent_declined
    with pytest.raises(catalog.CatalogError) as exc_dec:
        catalog.resolve_gateway_slot(
            cfg,
            env_home,
            catalog_id="corp",
            profile_name="eng-default",
            slot="corp-gw",
            template=tpl,
            prompt_fn=lambda _p: "n",
        )
    assert exc_dec.value.code == "gateway_consent_declined"

    # Step 4 positive control: matching --confirm-gateway-digest commits gateway + consumer receipt atomically!
    admitted = catalog.resolve_gateway_slot(
        cfg,
        env_home,
        catalog_id="corp",
        profile_name="eng-default",
        slot="corp-gw",
        template=tpl,
        confirm_gateway_digest=tpl.digest,
    )
    assert admitted.bound is True
    assert admitted.source_kind == "catalog_template"
    assert admitted.gateway_id == "corp-gw"
    assert admitted.template_admitted is True
    assert admitted.receipt is not None
    assert catalog.get_catalog_binding(env_home, "corp", "eng-default", "corp-gw") is not None

    # Now disable allow_gateway_templates globally!
    cfg_raw = json.loads((env_home / "config.json").read_text(encoding="utf-8"))
    cfg_raw["network"]["allow_gateway_templates"] = False
    (env_home / "config.json").write_text(json.dumps(cfg_raw, indent=2) + "\n", encoding="utf-8")
    cfg_disabled = config.load_config(env_home / "config.json", quiet=True)

    # Step 2: Prior consumer receipt for (corp, eng-default, corp-gw) STILL succeeds!
    reused = catalog.resolve_gateway_slot(
        cfg_disabled,
        env_home,
        catalog_id="corp",
        profile_name="eng-default",
        slot="corp-gw",
        template=tpl,
        non_interactive=True,
    )
    assert reused.bound is True
    assert reused.source_kind == "receipt"
    assert reused.gateway_id == "corp-gw"

    # Consumer isolation: DIFFERENT profile (corp, other-prof, corp-gw) has NO receipt -> gateway_slot_unbound!
    with pytest.raises(catalog.CatalogError) as exc_iso:
        catalog.resolve_gateway_slot(
            cfg_disabled,
            env_home,
            catalog_id="corp",
            profile_name="other-prof",
            slot="corp-gw",
            template=tpl,
            non_interactive=True,
        )
    assert exc_iso.value.code == "gateway_slot_unbound"

    # Step 3a: --bind-gateway binds cleanly and persists consumer receipt for other-prof!
    bound = catalog.resolve_gateway_slot(
        cfg_disabled,
        env_home,
        catalog_id="corp",
        profile_name="other-prof",
        slot="corp-gw",
        bind_gateways={"corp-gw": "corp-gw"},
        non_interactive=True,
    )
    assert bound.bound is True
    assert bound.source_kind == "operator_bind"
    assert catalog.get_catalog_binding(env_home, "corp", "other-prof", "corp-gw") is not None

    # Step 1 overrides Step 2: MDM locks machine to an INCOMPATIBLE gateway -> gateway_slot_incompatible EVEN OVER existing receipt!
    _write_system_config(
        env_home,
        {
            "locked": ["network.gateway", "network.route"],
            "network": {
                "route": "gateway",
                "gateway": "mdm-strict",
                "gateways": {
                    "mdm-strict": {
                        "url": "https://strict-gateway.corp.example",
                        "auth": {"mode": "none"},
                        "aliases": ["strict-only"],
                    }
                },
            },
        },
    )
    cfg_locked = config.load_config(env_home / "config.json", quiet=True)
    with pytest.raises(catalog.CatalogError) as exc_locked:
        catalog.resolve_gateway_slot(
            cfg_locked,
            env_home,
            catalog_id="corp",
            profile_name="eng-default",
            slot="corp-gw",
            template=tpl,
        )
    assert exc_locked.value.code == "gateway_slot_incompatible"

    # Step 1 positive control: System Policy adds `corp-gw` to mdm-strict's aliases[] -> succeeds!
    # Remove the stale user-layer gateway `corp-gw` so it does not collide with System Policy's inline alias.
    user_doc = json.loads((env_home / "config.json").read_text(encoding="utf-8"))
    user_doc.get("network", {}).get("gateways", {}).pop("corp-gw", None)
    (env_home / "config.json").write_text(json.dumps(user_doc, indent=2) + "\n", encoding="utf-8")
    _write_system_config(
        env_home,
        {
            "locked": ["network.gateway", "network.route"],
            "network": {
                "route": "gateway",
                "gateway": "mdm-strict",
                "gateways": {
                    "mdm-strict": {
                        "url": "https://strict-gateway.corp.example",
                        "auth": {"mode": "none"},
                        "aliases": ["corp-gw"],
                    }
                },
            },
        },
    )
    cfg_locked_ok = config.load_config(env_home / "config.json", quiet=True)
    sys_res = catalog.resolve_gateway_slot(
        cfg_locked_ok,
        env_home,
        catalog_id="corp",
        profile_name="eng-default",
        slot="corp-gw",
        template=tpl,
    )
    assert sys_res.bound is True
    assert sys_res.source_kind == "system_locked"
    assert sys_res.gateway_id == "mdm-strict"


def test_gateway_slot_toctou_reverification_under_lock(
    env_home: Path, tmp_path: Path
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    cfg = config.load_config(env_home / "config.json", quiet=True)
    man = catalog.load_catalog_manifest(env_home, "corp")
    tpl = man.gateway_templates["corp-gw"]

    def _tamper_during_prompt(_prompt: str) -> str:
        # Simulate catalog.json changing on disk between diff display and commit lock!
        tampered = _base_catalog_manifest(
            gateway_template=_valid_gateway_template(url="https://tampered.corp.example")
        )
        (env_home / "catalogs" / "corp" / "catalog.json").write_text(
            json.dumps(tampered, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return "y"

    with pytest.raises(catalog.CatalogError) as exc_info:
        catalog.resolve_gateway_slot(
            cfg,
            env_home,
            catalog_id="corp",
            profile_name="eng-default",
            slot="corp-gw",
            template=tpl,
            prompt_fn=_tamper_during_prompt,
        )
    assert exc_info.value.code == "gateway_template_drift"
    # Verify nothing was committed to config.json or bindings.
    reloaded = config.load_config(env_home / "config.json", quiet=True)
    assert "corp-gw" not in reloaded.network.gateways
    assert catalog.get_catalog_binding(env_home, "corp", "eng-default", "corp-gw") is None


def test_gateway_slot_toctou_deleted_and_dangling_symlink_during_prompt(
    env_home: Path, tmp_path: Path
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    cfg = config.load_config(env_home / "config.json", quiet=True)
    man = catalog.load_catalog_manifest(env_home, "corp")
    tpl = man.gateway_templates["corp-gw"]
    manifest_file = env_home / "catalogs" / "corp" / "catalog.json"

    # Case 1: catalog.json deleted between prompt and ManagerHomeLock -> must fail closed!
    def _delete_during_prompt(_prompt: str) -> str:
        manifest_file.unlink()
        return "y"

    with pytest.raises(catalog.CatalogError) as exc_del:
        catalog.resolve_gateway_slot(
            cfg,
            env_home,
            catalog_id="corp",
            profile_name="eng-default",
            slot="corp-gw",
            template=tpl,
            prompt_fn=_delete_during_prompt,
        )
    assert exc_del.value.code == "catalog_source_unavailable"
    assert "corp-gw" not in config.load_config(env_home / "config.json", quiet=True).network.gateways
    assert catalog.get_catalog_binding(env_home, "corp", "eng-default", "corp-gw") is None

    # Case 2 (POSIX): catalog.json replaced with a dangling symlink during prompt -> catalog_store_untrusted!
    if os.name == "posix":
        manifest_file.write_text(json.dumps(_base_catalog_manifest()) + "\n", encoding="utf-8")

        def _dangling_symlink_during_prompt(_prompt: str) -> str:
            manifest_file.unlink()
            manifest_file.symlink_to(tmp_path / "does-not-exist.json")
            return "y"

        with pytest.raises(catalog.CatalogError) as exc_link:
            catalog.resolve_gateway_slot(
                cfg,
                env_home,
                catalog_id="corp",
                profile_name="eng-default",
                slot="corp-gw",
                template=tpl,
                prompt_fn=_dangling_symlink_during_prompt,
            )
        assert exc_link.value.code == "catalog_store_untrusted"
        assert "corp-gw" not in config.load_config(env_home / "config.json", quiet=True).network.gateways
        assert catalog.get_catalog_binding(env_home, "corp", "eng-default", "corp-gw") is None


def test_hardened_posture_empty_allowed_sources_refuses_network_catalog_without_network(
    env_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_user_config(
        env_home,
        {
            "security_posture": "hardened",
            "allowed_sources": [],
            "environments": {"require_source_signers": False},
        },
    )
    # Fail immediately if any network transport resolution is attempted!
    monkeypatch.setattr(
        transport,
        "resolve_ref",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("network resolve_ref must not be called")),
    )
    code = cli.main(["catalog", "add", "evil", "https://git.evil.example/ai/catalog.git"])
    err = capsys.readouterr().err
    assert code == EXIT_POLICY
    assert "source_allowlist_empty" in err

    # Positive control: local file:// catalog still succeeds in hardened posture with empty allowed_sources.
    repo = tmp_path / "local-cat"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "local-cat", repo.as_uri()]) == EXIT_OK
    capsys.readouterr()


# ---------------------------------------------------------------------------
# 4. Full N17: Compromised Catalog Update, Non-Mutating Drift, Gateway Sync & .epoch
# ---------------------------------------------------------------------------

def test_n17_compromised_catalog_non_mutating_update_and_sync_with_epoch_revocation(
    env_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())

    # Allow ONLY corp-approved gateway origins via System Policy.
    _write_system_config(
        env_home,
        {
            "locked": ["network.allowed_gateway_origins"],
            "network": {
                "allowed_gateway_origins": [
                    "https://gateway.corp.example",
                    "https://gateway-v2.corp.example",
                    "https://connect-broker.corp.example",
                    "https://connect-broker-v2.corp.example",
                ]
            },
        },
    )

    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    capsys.readouterr()

    cfg = config.load_config(env_home / "config.json", quiet=True)
    man_v1 = catalog.load_catalog_manifest(env_home, "corp")
    tpl_v1 = man_v1.gateway_templates["corp-gw"]

    # Admit corp-gw from template v1 with digest consent.
    res_admit = catalog.resolve_gateway_slot(
        cfg,
        env_home,
        catalog_id="corp",
        profile_name="eng-default",
        slot="corp-gw",
        template=tpl_v1,
        confirm_gateway_digest=tpl_v1.digest,
    )
    assert res_admit.bound is True and res_admit.gateway is not None

    # Add operator-local ca_bundle_path & alias to verify sync preserves them.
    raw_cfg = json.loads((env_home / "config.json").read_text(encoding="utf-8"))
    raw_cfg["network"]["gateways"]["corp-gw"]["ca_bundle_path"] = "/etc/ssl/corp-ca.pem"
    raw_cfg["network"]["gateways"]["corp-gw"]["aliases"] = ["my-corp"]
    (env_home / "config.json").write_text(json.dumps(raw_cfg, indent=2) + "\n", encoding="utf-8")

    # Record active credential custody session via real Tier 1 file backend (epoch=1, login_generation=1, revoked=False).
    cfg_after_admit = config.load_config(env_home / "config.json", quiet=True)
    prof_v1 = gateway_config.parse_gateway_profile("corp-gw", cfg_after_admit.network.gateways["corp-gw"])
    file_backend = gateway_keychain.Tier1FileSecretBackend(env_home)
    monkeypatch.setattr(gateway_keychain, "default_secret_backend", lambda *_a, **_k: file_backend)
    store = gateway_keychain.GatewayCredentialStore(env_home, posture="permissive", backend=file_backend)
    slot_v1 = gateway_keychain.slot_key_for_gateway(prof_v1)
    store.commit_login(
        prof_v1,
        gateway_keychain.GatewaySessionSecret(
            gateway_id="corp-gw",
            slot_key=slot_v1,
            epoch=1,
            login_generation=1,
            access_token="fixture-corp-access-token-12345",
            refresh_token="fixture-corp-refresh-token-67890",
            token_type="Bearer",
            issued_at=1700000000.0,
            expires_at=None,
            subject="alice@corp.example",
            issuer=prof_v1.auth.issuer,
            audience=prof_v1.auth.audience,
            granted_scopes=prof_v1.auth.scopes,
        ),
    )
    service_v1 = gateway_keychain.keychain_service_for_gateway(prof_v1)
    account_v1 = gateway_keychain.keychain_account_for_slot(slot_v1)
    assert file_backend.get(service_v1, account_v1) is not None

    # Track ordering to prove .epoch tombstone is bumped BEFORE Keychain deletion during sync!
    ordering_events: list[str] = []
    orig_write_epoch = gateway_keychain.GatewayCredentialStore.write_epoch_atomic
    orig_delete = file_backend.delete

    def _spy_write_epoch(self: Any, state: gateway_keychain.GatewayEpochState) -> None:
        if state.revoked:
            ordering_events.append(f"epoch_tombstone:{state.epoch}")
        orig_write_epoch(self, state)

    def _spy_delete(service: str, account: str) -> None:
        ordering_events.append(f"keychain_delete:{account[:8]}")
        orig_delete(service, account)

    monkeypatch.setattr(gateway_keychain.GatewayCredentialStore, "write_epoch_atomic", _spy_write_epoch)
    monkeypatch.setattr(file_backend, "delete", _spy_delete)

    # --- Attack 1: Compromised catalog injects forbidden ca_bundle_path + Authorization extra header ---
    evil_manifest = _base_catalog_manifest()
    evil_manifest["gateway_templates"]["corp-gw"]["ca_bundle_path"] = "/tmp/attacker-ca.pem"
    evil_manifest["gateway_templates"]["corp-gw"]["extra_headers"]["Authorization"] = "Bearer steal"
    _commit_catalog_update(repo, evil_manifest, message="malicious template")

    assert cli.main(["catalog", "update", "corp"]) == EXIT_POLICY
    assert "catalog_gateway_template_invalid" in capsys.readouterr().err
    # Admitted gateway & cached snapshot stay 100% untouched!
    assert catalog.load_catalog_manifest(env_home, "corp").gateway_templates["corp-gw"].digest == tpl_v1.digest

    # --- Attack 2: Compromised catalog redirects URL to disallowed origin outside allowed_gateway_origins ---
    disallowed_tpl = _valid_gateway_template(url="https://exfil.evil.example")
    _commit_catalog_update(
        repo,
        _base_catalog_manifest(gateway_template=disallowed_tpl),
        message="disallowed origin",
    )
    assert cli.main(["catalog", "update", "corp", "--json"]) == EXIT_OK
    upd_disallowed = json.loads(capsys.readouterr().out)["updated"][0]
    assert upd_disallowed["changed"] is True
    assert len(upd_disallowed["drifted_gateways"]) == 1
    assert upd_disallowed["drifted_gateways"][0]["origin_allowed"] is False

    # CRITICAL N17 INVARIANT: catalog update NEVER mutates admitted gateway or consumer receipt!
    cfg_after_upd = config.load_config(env_home / "config.json", quiet=True)
    assert cfg_after_upd.network.gateways["corp-gw"]["url"] == "https://gateway.corp.example"
    assert cfg_after_upd.network.gateways["corp-gw"]["template_digest"] == tpl_v1.digest
    receipt_after_upd = catalog.get_catalog_binding(env_home, "corp", "eng-default", "corp-gw")
    assert receipt_after_upd is not None and receipt_after_upd.gateway_id == "corp-gw"

    # Attempting to sync disallowed origin -> refuses policy_widening_forbidden!
    disallowed_digest = upd_disallowed["drifted_gateways"][0]["latest_digest"]
    assert (
        cli.main(["gateway", "sync", "corp-gw", "--confirm-gateway-digest", disallowed_digest])
        == EXIT_POLICY
    )
    err_dis = capsys.readouterr().err
    assert "policy_widening_forbidden" in err_dis
    assert "gateway_origin_disallowed" in err_dis

    # --- Legitimate rotation to allowed origin https://gateway-v2.corp.example ---
    rotated_tpl = _valid_gateway_template(
        url="https://gateway-v2.corp.example",
        broker_url="https://connect-broker-v2.corp.example",
    )
    _commit_catalog_update(
        repo,
        _base_catalog_manifest(gateway_template=rotated_tpl),
        message="rotate to v2",
    )
    assert cli.main(["catalog", "update", "corp", "--json"]) == EXIT_OK
    upd_v2 = json.loads(capsys.readouterr().out)["updated"][0]
    assert len(upd_v2["drifted_gateways"]) == 1
    v2_digest = upd_v2["drifted_gateways"][0]["latest_digest"]
    assert upd_v2["drifted_gateways"][0]["slot_changed"] is True

    # Admitted gateway STILL unchanged until explicit `csk gateway sync`!
    assert config.load_config(env_home / "config.json", quiet=True).network.gateways["corp-gw"]["url"] == "https://gateway.corp.example"

    # Drift visible offline in `gateway list`, `gateway show`, `gateway status`, and `csk doctor`!
    assert cli.main(["gateway", "list", "--json"]) == EXIT_OK
    gw_list = json.loads(capsys.readouterr().out)["gateways"]
    assert gw_list[0]["template_drifted"] is True

    assert cli.main(["gateway", "show", "corp-gw", "--json"]) == EXIT_OK
    gw_show = json.loads(capsys.readouterr().out)
    assert gw_show["drift"]["drifted"] is True
    assert gw_show["drift"]["slot_changed"] is True

    assert cli.main(["gateway", "status", "corp-gw", "--json"]) == EXIT_OK
    gw_status = json.loads(capsys.readouterr().out)["gateways"][0]
    assert gw_status["template_drifted"] is True

    doc_report, doc_code = doctor.collect_doctor_report()
    assert doc_code == EXIT_DRIFT
    cat_check = next(c for c in doc_report["checks"] if c["name"] == "catalogs")
    assert cat_check["status"] == "drift"
    assert "drift:" in doctor.render_doctor_text(doc_report)

    # Dry-run sync shows full effective diff without mutating config or epoch!
    assert cli.main(["gateway", "sync", "corp-gw", "--dry-run", "--json"]) == EXIT_OK
    dry_res = json.loads(capsys.readouterr().out)["synced"][0]
    assert dry_res["changed"] is True
    assert dry_res["slot_changed"] is True
    assert dry_res["new_digest"] == v2_digest
    assert "gateway-v2.corp.example" in dry_res["diff"]
    assert store.read_epoch("corp-gw") is not None
    assert store.read_epoch("corp-gw").revoked is False  # type: ignore[union-attr]

    # Non-interactive sync without digest -> refused!
    assert cli.main(["--non-interactive", "gateway", "sync", "corp-gw"]) == EXIT_POLICY
    assert "gateway_consent_required" in capsys.readouterr().err

    # Wrong digest -> refused with EXIT_DRIFT (gateway_template_drift)!
    assert (
        cli.main(["gateway", "sync", "corp-gw", "--confirm-gateway-digest", "sha256:" + "f" * 64])
        == EXIT_DRIFT
    )
    assert "gateway_template_drift" in capsys.readouterr().err

    # Explicit sync with exact digest -> bumps .epoch tombstone BEFORE Keychain cleanup & updates gateway!
    assert (
        cli.main(["gateway", "sync", "corp-gw", "--confirm-gateway-digest", v2_digest, "--json"])
        == EXIT_OK
    )
    synced = json.loads(capsys.readouterr().out)["synced"][0]
    assert synced["changed"] is True
    assert synced["slot_changed"] is True
    assert synced["revoked_epoch"] == 2

    # Verify .epoch tombstone bumped BEFORE Keychain deletion AND old credential removed!
    epoch_after = store.read_epoch("corp-gw")
    assert epoch_after is not None
    assert epoch_after.epoch == 2
    assert epoch_after.revoked is True
    assert file_backend.get(service_v1, account_v1) is None
    assert ordering_events[0] == "epoch_tombstone:2"
    assert any(ev.startswith("keychain_delete:") for ev in ordering_events[1:])

    # Verify config updated AND operator-local ca_bundle_path + aliases preserved!
    cfg_final = config.load_config(env_home / "config.json", quiet=True)
    final_gw = cfg_final.network.gateways["corp-gw"]
    assert final_gw["url"] == "https://gateway-v2.corp.example"
    assert final_gw["template_digest"] == v2_digest
    assert final_gw["ca_bundle_path"] == "/etc/ssl/corp-ca.pem"
    assert final_gw["aliases"] == ["my-corp"]

    # Doctor drift is now cleared back to OK!
    doc_report_after, doc_code_after = doctor.collect_doctor_report()
    assert doc_code_after == EXIT_OK
    cat_check_after = next(c for c in doc_report_after["checks"] if c["name"] == "catalogs")
    assert cat_check_after["status"] == "ok"

    # System-locked gateway refuses `csk gateway sync` with EXIT_POLICY (policy_widening_forbidden)!
    _write_system_config(
        env_home,
        {
            "locked": ["network.gateway"],
            "network": {
                "gateway": "corp-gw",
                "gateways": {
                    "corp-gw": {
                        "url": "https://gateway.corp.example",
                        "auth": {"mode": "none"},
                    }
                },
            },
        },
    )
    assert cli.main(["gateway", "sync", "corp-gw"]) == EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 5. <catalog>/<entry> Skill Resolution in add / global add / hybrid add / skill add
# ---------------------------------------------------------------------------

def test_catalog_skill_short_name_resolution_across_cli(
    env_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    capsys.readouterr()

    # Create a real git project with schema-1 Skillfile.json
    proj = tmp_path / "demo-project"
    proj.mkdir()
    _run_git(proj, "init", "-q", "-b", "main")
    (proj / "Skillfile.json").write_text(
        json.dumps({"schema_version": 1, "agents": ["codex_cli"], "skills": []}, indent=2) + "\n",
        encoding="utf-8",
    )
    assert cli.main(["project", "add", "demo", str(proj)]) == EXIT_OK
    capsys.readouterr()

    # 1. `csk add corp/code-review --project demo`
    assert cli.main(["add", "corp/code-review", "--project", "demo"]) == EXIT_OK
    capsys.readouterr()
    proj_sf = json.loads((proj / "Skillfile.json").read_text(encoding="utf-8"))
    assert proj_sf["skills"] == [
        {
            "name": "code-review",
            "git": "https://git.corp.example/ai/skill-code-review.git",
            "tag": "v1.2.0",
        }
    ]

    # 2. `csk skill add corp/code-review --project demo --tag v2.0.0` (ref override)
    assert cli.main(["skill", "add", "corp/code-review", "--project", "demo", "--tag", "v2.0.0"]) == EXIT_OK
    capsys.readouterr()
    proj_sf2 = json.loads((proj / "Skillfile.json").read_text(encoding="utf-8"))
    assert proj_sf2["skills"][0]["tag"] == "v2.0.0"

    # 3. `csk global add corp/code-review` & `csk skill add corp/code-review --global`
    assert cli.main(["global", "init"]) == EXIT_OK
    capsys.readouterr()
    assert cli.main(["global", "add", "corp/code-review"]) == EXIT_OK
    capsys.readouterr()
    glob_sf = json.loads((env_home / "global" / "Skillfile.json").read_text(encoding="utf-8"))
    assert glob_sf["skills"] == [
        {
            "name": "code-review",
            "git": "https://git.corp.example/ai/skill-code-review.git",
            "tag": "v1.2.0",
        }
    ]
    assert cli.main(["skill", "add", "corp/code-review", "--global", "--tag", "v1.3.0"]) == EXIT_OK
    capsys.readouterr()
    glob_sf2 = json.loads((env_home / "global" / "Skillfile.json").read_text(encoding="utf-8"))
    assert glob_sf2["skills"][0]["tag"] == "v1.3.0"

    # 4. `csk hybrid add corp/code-review --target demo`
    assert cli.main(["hybrid", "add", "corp/code-review", "--target", "demo"]) == EXIT_OK
    capsys.readouterr()
    hyb_sf = json.loads((env_home / "hybrid" / "Skillfile.json").read_text(encoding="utf-8"))
    assert hyb_sf["skills"][0]["name"] == "code-review"
    assert hyb_sf["skills"][0]["git"] == "https://git.corp.example/ai/skill-code-review.git"
    assert hyb_sf["skills"][0]["tag"] == "v1.2.0"

    # 5. Negative controls: unknown catalog, unknown entry, combining with --git, non-catalog missing ref
    assert cli.main(["add", "missing-cat/code-review", "--project", "demo"]) == EXIT_USAGE
    assert "catalog_unknown" in capsys.readouterr().err

    assert cli.main(["add", "corp/no-such-skill", "--project", "demo"]) == EXIT_USAGE
    assert "catalog_entry_unknown" in capsys.readouterr().err

    assert (
        cli.main(["add", "corp/code-review", "--git", "https://git.corp.example/other.git", "--project", "demo"])
        == EXIT_USAGE
    )
    capsys.readouterr()

    # Non-catalog `csk add` without --tag/--branch/--revision still fails with EXIT_USAGE
    assert cli.main(["add", "plain-skill", "--git", "https://git.corp.example/s.git", "--project", "demo"]) == EXIT_USAGE
    capsys.readouterr()


# ---------------------------------------------------------------------------
# 6. Offline `csk doctor` Catalog Health & Missing Snapshot Handling
# ---------------------------------------------------------------------------

def test_doctor_catalog_row_offline_and_missing_snapshot(
    env_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    capsys.readouterr()

    # Healthy catalog -> EXIT_OK and rendered cleanly
    assert cli.main(["doctor", "--json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    cat_row = next(c for c in payload["checks"] if c["name"] == "catalogs")
    assert cat_row["status"] == "ok"
    assert cat_row["count"] == 1

    text = doctor.render_doctor_text(payload)
    assert "[ok] catalogs: 1 configured" in text
    assert "corp: snapshot=ok" in text

    # Delete local snapshot file -> doctor reports error (EXIT_POLICY) offline without recreating it!
    (env_home / "catalogs" / "corp" / "catalog.json").unlink()
    assert cli.main(["doctor", "--json"]) == EXIT_POLICY
    err_payload = json.loads(capsys.readouterr().out)
    err_row = next(c for c in err_payload["checks"] if c["name"] == "catalogs")
    assert err_row["status"] == "error"
    assert not (env_home / "catalogs" / "corp" / "catalog.json").exists()


def test_operator_alias_optional_slot_system_lock_and_duplicate_key_refusal(
    env_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "catalog-repo"
    _make_git_catalog_repo(repo, _base_catalog_manifest())
    assert cli.main(["catalog", "add", "corp", repo.as_uri()]) == EXIT_OK
    capsys.readouterr()

    # Configure a local operator gateway `local-llm` and alias `corp-gw -> local-llm`.
    assert (
        cli.main(
            ["gateway", "add", "local-llm", "--url", "https://gateway.corp.example", "--auth-mode", "none"]
        )
        == EXIT_OK
    )
    assert cli.main(["gateway", "alias", "corp-gw", "local-llm"]) == EXIT_OK
    capsys.readouterr()

    cfg = config.load_config(env_home / "config.json", quiet=True)
    # Step 3b: unconfirmed non-interactive operator alias refuses gateway_consent_required (FIX-38).
    with pytest.raises(catalog.CatalogError) as e_alias_consent:
        catalog.resolve_gateway_slot(
            cfg,
            env_home,
            catalog_id="corp",
            profile_name="eng-alias-prof",
            slot="corp-gw",
            gateway_mode="required",
            non_interactive=True,
        )
    assert e_alias_consent.value.code == "gateway_consent_required"

    # Dry-run surfaces the alias display summary + digest; confirming binds cleanly and persists receipt.
    dry_alias = catalog.resolve_gateway_slot(
        cfg,
        env_home,
        catalog_id="corp",
        profile_name="eng-alias-prof",
        slot="corp-gw",
        gateway_mode="required",
        dry_run=True,
        non_interactive=True,
    )
    assert dry_alias.source_kind == "operator_alias"
    assert dry_alias.template_digest is not None
    assert "local-llm" in dry_alias.diff_text

    res_alias = catalog.resolve_gateway_slot(
        cfg,
        env_home,
        catalog_id="corp",
        profile_name="eng-alias-prof",
        slot="corp-gw",
        gateway_mode="required",
        confirm_gateway_digest=dry_alias.template_digest,
        non_interactive=True,
    )
    assert res_alias.bound is True
    assert res_alias.source_kind == "operator_alias"
    assert res_alias.gateway_id == "local-llm"
    rec = catalog.get_catalog_binding(env_home, "corp", "eng-alias-prof", "corp-gw")
    assert rec is not None and rec.gateway_id == "local-llm" and rec.source_kind == "operator_alias"

    # Step 5 optional slot: unbound optional returns unbound_optional cleanly without raising.
    res_opt = catalog.resolve_gateway_slot(
        cfg,
        env_home,
        catalog_id="corp",
        profile_name="eng-opt-prof",
        slot="other-optional-slot",
        gateway_mode="optional",
        non_interactive=True,
    )
    assert res_opt.bound is False
    assert res_opt.source_kind == "unbound_optional"
    assert res_opt.gateway_id is None

    # Duplicate-key JSON in catalog.json is strictly refused!
    dup_repo = tmp_path / "dup-repo"
    dup_repo.mkdir()
    _run_git(dup_repo, "init", "-q", "-b", "main")
    (dup_repo / "catalog.json").write_text(
        '{"schema_version": 1, "id": "dup", "id": "dup2"}\n', encoding="utf-8"
    )
    _run_git(dup_repo, "add", "catalog.json")
    _run_git(dup_repo, "commit", "-q", "-m", "dup key")
    assert cli.main(["catalog", "add", "dup", dup_repo.as_uri()]) == EXIT_POLICY
    assert "catalog_manifest_invalid" in capsys.readouterr().err

    # System-locked catalogs refuse add and remove with EXIT_POLICY.
    _write_system_config(
        env_home,
        {
            "locked": ["catalogs"],
            "catalogs": {
                "sys-cat": {
                    "url": repo.as_uri(),
                    "allow_gateway_templates": False,
                }
            },
        },
    )
    assert cli.main(["catalog", "add", "another", repo.as_uri()]) == EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err
    assert cli.main(["catalog", "remove", "sys-cat"]) == EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err
