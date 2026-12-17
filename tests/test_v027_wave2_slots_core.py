"""Profile slots core, 4-mode slot auth, multi-slot managed homes, GC pruning, and GUI slot refusal tests."""
from __future__ import annotations

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any

import pytest

from csk import agent_env, config, exit_codes, gc, profile_slots, station_gui
from csk.station_store import StationError

_POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="POSIX flock and 0600/0700 permission semantics")


def _make_private_parents(root: Path, target: Path) -> None:
    # Each newly created ancestor must be private under both 0002 and 0022.
    for part in target.relative_to(root).parts:
        root = root / part
        root.mkdir(mode=0o700, exist_ok=True)


@pytest.fixture()
def slot_env_layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, dict[str, Any]]:
    """Isolated operator home and csk_home with deterministic local profile fixture."""
    native = tmp_path / "operator"
    native.mkdir(mode=0o700)
    csk_home = native / ".cocoaskills"
    csk_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(native))
    monkeypatch.setenv("CSK_CONFIG", str(csk_home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(native / "absent-system.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(native / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(native / ".local" / "share"))
    monkeypatch.chdir(native)
    data: dict[str, Any] = {
        "name": "dev",
        "pin": "sha256:" + "a" * 64,
        "marker_profile": {
            "name": "dev",
            "root": "dev",
            "kind": "local",
            "lock_sha256": "a" * 64,
        },
        "precedence": {"winner": "higher-weight", "placement": "winner-last"},
        "members": [
            {
                "name": "dev",
                "version": "1.0.0",
                "weight": 0,
                "overlay": False,
                "state_sha256": "b" * 64,
            }
        ],
        "skills": {},
        "mcp": {},
        "system_prompt": None,
        "root_context": b"Root profile context.\n",
    }
    monkeypatch.setattr(agent_env, "_profile", lambda *_args, **_kwargs: data)
    monkeypatch.setattr(
        agent_env,
        "_settings",
        lambda *_args, **_kwargs: {
            "isolation": {"dev": {e: "shared" for e in agent_env.ADAPTERS if e != "claude_code" or sys.platform != "darwin"}}
        },
    )
    return csk_home, native, data


# ---------------------------------------------------------------------------
# 1. parse_profile_ref & SafeName slot tag validation
# ---------------------------------------------------------------------------


def test_parse_profile_ref_valid_forms() -> None:
    assert profile_slots.parse_profile_ref("dev") == ("dev", None)
    assert profile_slots.parse_profile_ref("dev@w1") == ("dev", "w1")
    assert profile_slots.parse_profile_ref("dev@tmp-0123456789ab") == ("dev", "tmp-0123456789ab")
    assert profile_slots.parse_profile_ref("dev@work_1.alpha-2") == ("dev", "work_1.alpha-2")
    assert profile_slots.parse_profile_ref("dev", explicit_slot="w1") == ("dev", "w1")
    assert profile_slots.parse_profile_ref("dev@w1", explicit_slot="w1") == ("dev", "w1")

    generated = profile_slots.generate_ephemeral_slot_tag()
    assert profile_slots.is_ephemeral_slot_tag(generated)
    assert profile_slots.is_valid_slot_tag(generated)
    assert profile_slots.parse_profile_ref(f"dev@{generated}") == ("dev", generated)


@pytest.mark.parametrize(
    ("raw", "explicit_slot", "expected_code"),
    [
        ("", None, "profile_name_invalid"),
        ("@w1", None, "profile_name_invalid"),
        ("dev@", None, "slot_tag_invalid"),
        ("dev@w1@w2", None, "slot_ref_invalid"),
        ("dev@~bad", None, "slot_tag_invalid"),
        ("dev@../x", None, "slot_tag_invalid"),
        ("dev@a/b", None, "slot_tag_invalid"),
        ("dev@a\\b", None, "slot_tag_invalid"),
        ("dev@a..b", None, "slot_tag_invalid"),
        ("dev@UPPER", None, "slot_tag_invalid"),
        ("dev@-leading", None, "slot_tag_invalid"),
        ("dev@trailing.", None, "slot_tag_invalid"),
        ("dev@con", None, "slot_tag_invalid"),
        ("dev@" + "a" * 49, None, "slot_tag_invalid"),
        ("../dev@w1", None, "profile_name_invalid"),
        ("~dev@w1", None, "profile_name_invalid"),
        ("dev@w1", "w2", "slot_ref_conflict"),
        ("dev", "", "slot_tag_invalid"),
        ("dev", "../escape", "slot_tag_invalid"),
    ],
)
def test_parse_profile_ref_rejects_malformed_and_conflicting_refs(
    raw: str,
    explicit_slot: str | None,
    expected_code: str,
) -> None:
    with pytest.raises(profile_slots.ProfileSlotError) as exc_info:
        profile_slots.parse_profile_ref(raw, explicit_slot=explicit_slot)
    assert exc_info.value.code == expected_code


# ---------------------------------------------------------------------------
# 2. 4-Mode slot_auth_mode validation matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("harness", ["codex_cli", "codex", "codex-cli", "opencode", "pi"])
def test_slot_auth_mode_symlink_subscription_qualified_harnesses(harness: str) -> None:
    assert profile_slots.validate_slot_auth_mode("symlink_subscription", harness) == "symlink_subscription"


@pytest.mark.parametrize("harness", ["claude_code", "claude", "claude-code", "muse", "antigravity", "agy", "unknown"])
def test_slot_auth_mode_symlink_subscription_refused_unqualified_and_claude(harness: str) -> None:
    with pytest.raises(profile_slots.ProfileSlotError) as exc_info:
        profile_slots.validate_slot_auth_mode("symlink_subscription", harness)
    assert exc_info.value.code == "slot_auth_mode_unsupported"
    rc, code = exit_codes.classify_exception(exc_info.value)
    assert rc == exit_codes.EXIT_POLICY
    assert code == "slot_auth_mode_unsupported"


@pytest.mark.parametrize("harness", [None, "codex_cli", "opencode", "pi", "claude_code"])
def test_slot_auth_mode_copy_api_token_refused_under_sandboxed_bypass(harness: str | None) -> None:
    with pytest.raises(profile_slots.ProfileSlotError) as exc_info:
        profile_slots.validate_slot_auth_mode("copy_api_token", harness, sandboxed_bypass=True)
    assert exc_info.value.code == "slot_auth_mode_unsupported"
    rc, code = exit_codes.classify_exception(exc_info.value)
    assert rc == exit_codes.EXIT_POLICY
    assert code == "slot_auth_mode_unsupported"


@pytest.mark.parametrize("harness", ["claude_code", "claude", "claude-code"])
def test_slot_auth_mode_copy_api_token_refused_for_claude_code(harness: str) -> None:
    with pytest.raises(profile_slots.ProfileSlotError) as exc_info:
        profile_slots.validate_slot_auth_mode("copy_api_token", harness, sandboxed_bypass=False)
    assert exc_info.value.code == "slot_auth_mode_unsupported"
    rc, code = exit_codes.classify_exception(exc_info.value)
    assert rc == exit_codes.EXIT_POLICY
    assert code == "slot_auth_mode_unsupported"


@pytest.mark.parametrize("mode", ["brokered_placeholder", "none"])
@pytest.mark.parametrize("harness", [None, "claude_code", "codex_cli", "opencode", "pi", "muse", "antigravity"])
@pytest.mark.parametrize("sandboxed_bypass", [False, True])
def test_slot_auth_mode_safe_modes_allowed_everywhere(
    mode: str,
    harness: str | None,
    sandboxed_bypass: bool,
) -> None:
    assert profile_slots.validate_slot_auth_mode(mode, harness, sandboxed_bypass=sandboxed_bypass) == mode


def test_slot_auth_mode_rejects_unknown_mode() -> None:
    with pytest.raises(profile_slots.ProfileSlotError) as exc_info:
        profile_slots.validate_slot_auth_mode("raw_plaintext_env", "codex_cli")
    assert exc_info.value.code == "slot_auth_mode_unsupported"
    assert exit_codes.classify_exception(exc_info.value)[0] == exit_codes.EXIT_POLICY


# ---------------------------------------------------------------------------
# 3. Canonical zero-@/zero-~ layout, 0600 slot.json, O_NOFOLLOW, and fork_slot auth
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_slot_storage_layout_zero_at_tilde_and_0600_metadata(
    slot_env_layout: tuple[Path, Path, dict[str, Any]],
) -> None:
    csk_home, _native, _data = slot_env_layout

    info = profile_slots.fork_slot(
        csk_home,
        "dev",
        slot_tag="w1",
        auth_mode="brokered_placeholder",
        ephemeral=False,
        track_parent=True,
    )
    assert info.ref == "dev@w1"
    assert info.root_profile == "dev"
    assert info.slot_tag == "w1"
    assert info.slot_auth_mode == "brokered_placeholder"
    assert info.ephemeral is False
    assert info.track_parent is True
    assert info.leased is False

    # Verify canonical paths contain zero '@' and zero '~' relative to csk_home.
    expected_dir = csk_home / "environments" / "slots" / "dev" / "w1"
    expected_meta = expected_dir / "slot.json"
    expected_claude_home = expected_dir / "claude_code"
    expected_opencode_home = expected_dir / "opencode" / "opencode"
    expected_lease = csk_home / "environments" / "slot-ownership" / "dev" / "w1" / "claude_code" / "lease"

    assert profile_slots.slot_dir(csk_home, "dev", "w1") == expected_dir
    assert profile_slots.slot_metadata_path(csk_home, "dev", "w1") == expected_meta
    assert profile_slots.slot_managed_home(csk_home, "dev", "w1", "claude_code") == expected_claude_home
    assert profile_slots.slot_managed_home(csk_home, "dev", "w1", "opencode") == expected_opencode_home
    assert profile_slots.slot_lease_path(csk_home, "dev", "w1", "claude_code") == expected_lease

    for path in (expected_dir, expected_meta, expected_claude_home, expected_opencode_home, expected_lease):
        rel = path.relative_to(csk_home).as_posix()
        assert "@" not in rel and "~" not in rel

    # Verify strict 0600 permissions and exact slot.json schema.
    meta_stat = expected_meta.lstat()
    assert stat.S_ISREG(meta_stat.st_mode)
    assert stat.S_IMODE(meta_stat.st_mode) == 0o600
    assert stat.S_IMODE(expected_dir.lstat().st_mode) == 0o700

    doc = json.loads(expected_meta.read_text(encoding="utf-8"))
    assert set(doc.keys()) == {
        "schema_version",
        "root_profile",
        "slot_tag",
        "track_parent",
        "ephemeral",
        "slot_auth_mode",
        "created_at_utc",
    }
    assert doc["schema_version"] == 1
    assert doc["root_profile"] == "dev"
    assert doc["slot_tag"] == "w1"
    assert doc["track_parent"] is True
    assert doc["ephemeral"] is False
    assert doc["slot_auth_mode"] == "brokered_placeholder"

    # O_NOFOLLOW symlink refusal on slot.json read & write.
    decoy = csk_home / "decoy.json"
    decoy.write_text(expected_meta.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(decoy, 0o600)
    expected_meta.unlink()
    expected_meta.symlink_to(decoy)
    with pytest.raises(profile_slots.ProfileSlotError) as read_exc:
        profile_slots.read_slot_metadata(csk_home, "dev", "w1")
    assert read_exc.value.code == "slot_store_untrusted"

    with pytest.raises(profile_slots.ProfileSlotError) as write_exc:
        profile_slots.write_slot_metadata(
            csk_home,
            profile_slots.SlotMetadata(
                schema_version=1,
                root_profile="dev",
                slot_tag="w1",
                track_parent=True,
                ephemeral=False,
                slot_auth_mode="none",
                created_at_utc="2026-12-14T00:00:00.000Z",
            ),
        )
    assert write_exc.value.code == "slot_store_untrusted"


@_POSIX_ONLY
def test_fork_slot_refuses_when_cloning_disabled_and_prepares_auth_safely(
    slot_env_layout: tuple[Path, Path, dict[str, Any]],
) -> None:
    csk_home, native, _data = slot_env_layout

    # Refused fail-closed when allow_slot_cloning=False.
    with pytest.raises(profile_slots.ProfileSlotError) as exc_info:
        profile_slots.fork_slot(csk_home, "dev", slot_tag="blocked", allow_slot_cloning=False)
    assert exc_info.value.code == "policy_widening_forbidden"
    assert exc_info.value.reason_code == "slot_cloning_disabled"
    assert exit_codes.classify_exception(exc_info.value)[0] == exit_codes.EXIT_POLICY

    # Prepare parent auth files for codex_cli, pi, opencode, and claude_code.
    parent_codex_auth = csk_home / "environments" / "homes" / "dev" / "codex_cli" / "auth.json"
    _make_private_parents(csk_home, parent_codex_auth.parent)
    parent_codex_auth.write_text('{"token":"parent-codex-secret"}\n', encoding="utf-8")
    os.chmod(parent_codex_auth, 0o600)

    parent_pi_auth = csk_home / "environments" / "homes" / "dev" / "pi" / "auth.json"
    _make_private_parents(csk_home, parent_pi_auth.parent)
    parent_pi_auth.write_text('{"token":"parent-pi-secret"}\n', encoding="utf-8")
    os.chmod(parent_pi_auth, 0o600)

    parent_oc_auth = (
        csk_home / "environments" / "ownership" / "dev" / "opencode" / "xdg-data" / "opencode" / "auth.json"
    )
    _make_private_parents(csk_home, parent_oc_auth.parent)
    parent_oc_auth.write_text('{"token":"parent-opencode-secret"}\n', encoding="utf-8")
    os.chmod(parent_oc_auth, 0o600)

    parent_claude_auth = csk_home / "environments" / "homes" / "dev" / "claude_code" / ".credentials.json"
    _make_private_parents(csk_home, parent_claude_auth.parent)
    parent_claude_auth.write_text('{"oauth":"parent-claude-secret"}\n', encoding="utf-8")
    os.chmod(parent_claude_auth, 0o600)

    # Also create native host codex auth to prove none/brokered_placeholder never leak it.
    native_codex_auth = native / ".codex" / "auth.json"
    native_codex_auth.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    native_codex_auth.write_text('{"token":"native-host-secret"}\n', encoding="utf-8")
    os.chmod(native_codex_auth, 0o600)

    # 1. none & brokered_placeholder: zero credentials copied or symlinked.
    for tag, mode in (("s-none", "none"), ("s-broker", "brokered_placeholder")):
        profile_slots.fork_slot(csk_home, "dev", slot_tag=tag, auth_mode=mode)
        assert not (profile_slots.slot_managed_home(csk_home, "dev", tag, "codex_cli") / "auth.json").exists()
        assert not (profile_slots.slot_managed_home(csk_home, "dev", tag, "pi") / "auth.json").exists()
        assert not (profile_slots.slot_managed_home(csk_home, "dev", tag, "claude_code") / ".credentials.json").exists()

    # 2. copy_api_token: copies 0600 regular file for codex_cli/pi/opencode, never claude_code.
    profile_slots.fork_slot(csk_home, "dev", slot_tag="s-copy", auth_mode="copy_api_token")
    copied_codex = profile_slots.slot_managed_home(csk_home, "dev", "s-copy", "codex_cli") / "auth.json"
    assert copied_codex.exists() and not copied_codex.is_symlink()
    assert stat.S_IMODE(copied_codex.lstat().st_mode) == 0o600
    assert json.loads(copied_codex.read_text(encoding="utf-8")) == {"token": "parent-codex-secret"}
    copied_oc = (
        profile_slots.slot_opencode_xdg_data_dir(csk_home, "dev", "s-copy") / "opencode" / "auth.json"
    )
    assert copied_oc.exists() and not copied_oc.is_symlink()
    assert stat.S_IMODE(copied_oc.lstat().st_mode) == 0o600
    assert not (profile_slots.slot_managed_home(csk_home, "dev", "s-copy", "claude_code") / ".credentials.json").exists()

    # 3. symlink_subscription: symlinks verified auth for codex_cli/pi/opencode, never claude_code.
    profile_slots.fork_slot(csk_home, "dev", slot_tag="s-sym", auth_mode="symlink_subscription")
    sym_codex = profile_slots.slot_managed_home(csk_home, "dev", "s-sym", "codex_cli") / "auth.json"
    sym_pi = profile_slots.slot_managed_home(csk_home, "dev", "s-sym", "pi") / "auth.json"
    sym_oc = (
        profile_slots.slot_opencode_xdg_data_dir(csk_home, "dev", "s-sym") / "opencode" / "auth.json"
    )
    assert sym_codex.is_symlink() and Path(os.readlink(sym_codex)) == parent_codex_auth
    assert sym_pi.is_symlink() and Path(os.readlink(sym_pi)) == parent_pi_auth
    assert sym_oc.is_symlink() and Path(os.readlink(sym_oc)) == parent_oc_auth
    assert not (profile_slots.slot_managed_home(csk_home, "dev", "s-sym", "claude_code") / ".credentials.json").exists()


# ---------------------------------------------------------------------------
# 4. agent_env multi-slot projection, auth isolation, and ensure_profile_idle()
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_agent_env_multi_slot_prepare_isolation_and_concurrent_leases(
    slot_env_layout: tuple[Path, Path, dict[str, Any]],
) -> None:
    csk_home, native, _data = slot_env_layout

    # Place native host codex auth.json so shared isolation would normally link it.
    native_codex = native / ".codex" / "auth.json"
    native_codex.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    native_codex.write_text('{"token":"host-native-token"}\n', encoding="utf-8")
    os.chmod(native_codex, 0o600)

    # Prepare root profile first and hold its lease!
    root_frag = agent_env.prepare(csk_home, "codex_cli", "dev")
    assert root_frag["profile"]["name"] == "dev"
    assert root_frag["env"]["CODEX_HOME"] == str(agent_env.managed_home(csk_home, "codex_cli", "dev"))

    # Fork two slots: w1 (brokered_placeholder) and w2 (symlink_subscription).
    profile_slots.fork_slot(csk_home, "dev", slot_tag="w1", auth_mode="brokered_placeholder")
    profile_slots.fork_slot(csk_home, "dev", slot_tag="w2", auth_mode="symlink_subscription")

    with agent_env.home_lease(csk_home, "codex_cli", "dev"):
        # While root is leased, slots w1 and w2 can still be prepared and leased concurrently!
        frag_w1 = agent_env.ensure_home(csk_home, "codex_cli", "dev", slot_tag="w1")
        frag_w2 = agent_env.prepare(csk_home, "codex_cli", "dev", slot_tag="w2")

        home_w1 = agent_env.managed_home(csk_home, "codex_cli", "dev", slot_tag="w1")
        home_w2 = agent_env.managed_home(csk_home, "codex_cli", "dev", slot_tag="w2")
        assert frag_w1["profile"]["name"] == "dev"
        assert frag_w2["profile"]["name"] == "dev"
        assert frag_w1["env"]["CODEX_HOME"] == str(home_w1)
        assert frag_w2["env"]["CODEX_HOME"] == str(home_w2)
        assert (home_w1 / "AGENTS.md").read_bytes() == b"Root profile context.\n"
        assert (home_w2 / "AGENTS.md").read_bytes() == b"Root profile context.\n"

        # brokered_placeholder slot MUST NOT link native host auth.json!
        assert not (home_w1 / "auth.json").exists() and not (home_w1 / "auth.json").is_symlink()
        # symlink_subscription slot links the verified subscription auth.json!
        assert (home_w2 / "auth.json").is_symlink()

        # Profile-level symlink_subscription slot MUST refuse claude_code on prepare!
        with pytest.raises(profile_slots.ProfileSlotError) as claude_exc:
            agent_env.prepare(csk_home, "claude_code", "dev", slot_tag="w2")
        assert claude_exc.value.code == "slot_auth_mode_unsupported"
        assert exit_codes.classify_exception(claude_exc.value)[0] == exit_codes.EXIT_POLICY

        # Both slots can acquire simultaneous leases while root is also leased.
        with (
            agent_env.home_lease(csk_home, "codex_cli", "dev", slot_tag="w1"),
            agent_env.home_lease(csk_home, "codex_cli", "dev", slot_tag="w2"),
        ):
            assert profile_slots.is_slot_leased(csk_home, "dev", "w1") is True
            assert profile_slots.is_slot_leased(csk_home, "dev", "w2") is True
            # Competing acquisition on the SAME slot fails closed with environment_home_leased.
            with pytest.raises(ValueError, match="^environment_home_leased$"):
                with agent_env.home_lease(csk_home, "codex_cli", "dev", slot_tag="w1"):
                    pass


@_POSIX_ONLY
def test_ensure_profile_idle_refuses_while_slot_holds_lease_and_succeeds_after_release(
    slot_env_layout: tuple[Path, Path, dict[str, Any]],
) -> None:
    csk_home, _native, _data = slot_env_layout

    profile_slots.fork_slot(csk_home, "dev", slot_tag="w1", auth_mode="none")
    agent_env.prepare(csk_home, "pi", "dev", slot_tag="w1")

    # Root profile is completely idle; only slot w1 holds a lease.
    agent_env.ensure_profile_idle(csk_home, "dev")

    with agent_env.home_lease(csk_home, "pi", "dev", slot_tag="w1") as fd:
        # In-process check: ensure_profile_idle refuses while slot w1 holds its lease.
        with pytest.raises(ValueError, match="^environment_home_leased$"):
            agent_env.ensure_profile_idle(csk_home, "dev")

        # Also verify cross-process custody via child inheriting the lease FD.
        child = subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdin.read()"],
            stdin=subprocess.PIPE,
            pass_fds=(fd,),
        )

    # Parent closed its fd, but child still retains the flock on slot w1!
    try:
        with pytest.raises(ValueError, match="^environment_home_leased$"):
            agent_env.ensure_profile_idle(csk_home, "dev")
        assert profile_slots.is_slot_leased(csk_home, "dev", "w1") is True
    finally:
        child.communicate(timeout=8)

    # Once slot w1 releases its lease, ensure_profile_idle succeeds!
    assert profile_slots.is_slot_leased(csk_home, "dev", "w1") is False
    agent_env.ensure_profile_idle(csk_home, "dev")


@_POSIX_ONLY
def test_iter_profile_slot_lease_paths_and_ensure_profile_idle_raw_flock(
    slot_env_layout: tuple[Path, Path, dict[str, Any]],
) -> None:
    csk_home, _native, _data = slot_env_layout
    lease_path = profile_slots.slot_lease_path(csk_home, "dev", "raw-slot", "codex_cli")
    _make_private_parents(csk_home, lease_path.parent)
    fd = os.open(lease_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert profile_slots.iter_profile_slot_lease_paths(csk_home, "dev") == [lease_path]
        with pytest.raises(ValueError, match="^environment_home_leased$"):
            agent_env.ensure_profile_idle(csk_home, "dev")
    finally:
        os.close(fd)
    agent_env.ensure_profile_idle(csk_home, "dev")


# ---------------------------------------------------------------------------
# 5. prune_slots, prune_idle_ephemeral_slots, and csk gc integration
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_prune_slots_and_gc_remove_idle_ephemeral_preserve_live_and_persistent(
    slot_env_layout: tuple[Path, Path, dict[str, Any]],
) -> None:
    csk_home, _native, _data = slot_env_layout

    persistent = profile_slots.fork_slot(csk_home, "dev", slot_tag="persist-1", auth_mode="none", ephemeral=False)
    live_ephem = profile_slots.fork_slot(csk_home, "dev", auth_mode="none", ephemeral=True)
    dead_ephem = profile_slots.fork_slot(csk_home, "dev", auth_mode="none", ephemeral=True)

    assert profile_slots.is_ephemeral_slot_tag(live_ephem.slot_tag)
    assert profile_slots.is_ephemeral_slot_tag(dead_ephem.slot_tag)

    agent_env.prepare(csk_home, "pi", "dev", slot_tag=live_ephem.slot_tag)
    agent_env.prepare(csk_home, "pi", "dev", slot_tag=dead_ephem.slot_tag)
    agent_env.prepare(csk_home, "pi", "dev", slot_tag=persistent.slot_tag)

    # Hold live lease on live_ephem; dead_ephem and persistent are idle.
    with agent_env.home_lease(csk_home, "pi", "dev", slot_tag=live_ephem.slot_tag):
        listed = {item.slot_tag: item for item in profile_slots.list_slots(csk_home, "dev")}
        assert listed[live_ephem.slot_tag].leased is True
        assert listed[live_ephem.slot_tag].leased_harnesses == ("pi",)
        assert listed[dead_ephem.slot_tag].leased is False
        assert listed[persistent.slot_tag].leased is False

        # Dry-run GC sees 1 idle ephemeral slot without deleting it.
        cfg = config.GlobalConfig(
            path=csk_home / "config.json",
            skills_root=csk_home / "skills",
            preferred_locale=None,
            default_agents=["pi"],
            adapter_mode="auto",
            worktree_alias_pattern="[A-Z]+-[0-9]+",
            projects={},
        )
        dry_stats = gc.collect_runtime_dry_run(cfg, csk_home)
        assert dry_stats.ephemeral_slots_pruned == 1
        assert dead_ephem.path.exists()

        # Real GC prunes dead_ephem while keeping live_ephem and persistent intact!
        real_stats = gc.collect_runtime(cfg, csk_home)
        assert real_stats.ephemeral_slots_pruned == 1
        assert not dead_ephem.path.exists()
        assert live_ephem.path.exists()
        assert persistent.path.exists()

        # prune_slots(all_idle=True) removes idle persistent slot while STILL keeping live_ephem!
        res_all = profile_slots.prune_slots(csk_home, "dev", all_idle=True)
        assert res_all["pruned_count"] == 1
        assert [item["slot_tag"] for item in res_all["pruned"]] == ["persist-1"]
        assert [item["slot_tag"] for item in res_all["skipped_leased"]] == [live_ephem.slot_tag]
        assert not persistent.path.exists()
        assert live_ephem.path.exists()

    # Once live_ephem releases its lease, prune_idle_ephemeral_slots cleans it up!
    pruned = profile_slots.prune_idle_ephemeral_slots(csk_home)
    assert len(pruned) == 1
    assert pruned[0]["slot_tag"] == live_ephem.slot_tag
    assert not live_ephem.path.exists()
    assert profile_slots.list_slots(csk_home) == []


# ---------------------------------------------------------------------------
# 6. station_gui.py explicit slotted profile refusal
# ---------------------------------------------------------------------------


def test_station_gui_refuses_slotted_profile_refs(tmp_path: Path) -> None:
    station_dir = tmp_path / "stations" / "s1"
    station_dir.mkdir(parents=True, exist_ok=True)
    base_fragment: dict[str, Any] = {
        "fragment": "launch-env-fragment-v4",
        "environment": "claude_code",
        "profile": {"name": "dev", "lock_sha256": "a" * 64},
        "env": {"CLAUDE_CONFIG_DIR": str(tmp_path / "environments" / "homes" / "dev" / "claude_code")},
    }
    base_record: dict[str, Any] = {
        "id": "st-1",
        "kind": "gui",
        "runtime": "gui",
        "profile": "dev@w1",
        "agent": {"env_id": "claude_code", "model": None, "effort": None},
    }

    # Direct GUI() constructor refuses profile="dev@w1".
    with pytest.raises(StationError, match="^gui_profile_slot_unsupported$"):
        station_gui.GUI(base_record, base_fragment, station_dir, -1)

    # open_runtime() refuses profile="dev@w1".
    with pytest.raises(StationError, match="^gui_profile_slot_unsupported$"):
        station_gui.open_runtime(base_record, base_fragment, station_dir, lease_fd=-1)

    # open_runtime() refuses explicit slot_tag="w1" even when record profile is unslotted.
    unslotted_record = {**base_record, "profile": "dev"}
    with pytest.raises(StationError, match="^gui_profile_slot_unsupported$"):
        station_gui.open_runtime(unslotted_record, base_fragment, station_dir, lease_fd=-1, slot_tag="w1")

    # GUI() refuses record carrying slot_tag="w1" metadata.
    record_with_slot = {**unslotted_record, "slot_tag": "w1"}
    with pytest.raises(StationError, match="^gui_profile_slot_unsupported$"):
        station_gui.GUI(record_with_slot, base_fragment, station_dir, -1)

    # GUI() refuses fragment carrying slotted profile name.
    slotted_fragment = {**base_fragment, "profile": {"name": "dev@w1", "lock_sha256": "a" * 64}}
    with pytest.raises(StationError, match="^gui_profile_slot_unsupported$"):
        station_gui.GUI(unslotted_record, slotted_fragment, station_dir, -1)

    # Helper accepts clean unslotted profile and refuses slotted ones.
    station_gui.ensure_unslotted_gui_profile("dev", slot_tag=None, record=unslotted_record, fragment=base_fragment)
    with pytest.raises(StationError, match="^gui_profile_slot_unsupported$"):
        station_gui.ensure_unslotted_gui_profile("dev@w1")
    with pytest.raises(StationError, match="^gui_profile_slot_unsupported$"):
        station_gui.ensure_unslotted_gui_profile("dev", slot_tag="w1")
