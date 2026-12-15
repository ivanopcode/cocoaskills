"""Remediation batch 1 (launch runtime) regression tests: FIX-18, FIX-19, FIX-20, N2a, N27a/b.

- FIX-18: ``permissions.allow_destructive_bypass`` is a ``false_wins`` floor even when unlocked.
- FIX-19: no static adapter-version fallback; live ``claude --version`` qualification probe.
- FIX-20: managed ``--settings`` escalation pin in ALL modes (hostile repo ``.claude/settings.json``),
  CA trust-store env scrubbing aligned with launch defaults, tightened gateway ambient allowlist,
  and N2a exercising the live pre-scrub host proxy capture used by the gateway supervisor.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import time
from typing import Any

import pytest

from csk import agent_env, agent_run, cli, config, launch_defaults, station_hooks
from csk.model_backend import CLAUDE_DESTRUCTIVE_BYPASS_ENV, bind_model_backend
from test_wave0_runtime_hardening import _make_profile, _set_full_tty, isolated_env  # noqa: F401
from test_wave2_adapters import _live_binding, _sample_gateway

ESCALATION = "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"
QUALIFIED_OUTPUT = "2.1.345 (Claude Code)"

posix_only = pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX managed homes")


class _ProbeRecorder:
    def __init__(self, output: str | None) -> None:
        self.output = output
        self.calls: list[str] = []

    def __call__(self, executable: str) -> str | None:
        self.calls.append(executable)
        return self.output


def _setup_claude(tmp_path: Path, mgr: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    frag = agent_env.resolve_environment(mgr, "claude_code", "dev", repair=True)
    _set_full_tty(monkeypatch)
    return frag


def _set_machine_destructive_bypass(value: bool) -> None:
    assert cli.main(["config", "set", "permissions.allow_destructive_bypass", "true" if value else "false"]) == (
        cli.EXIT_OK
    )
    assert config.effective_allow_destructive_bypass(config.load_config(quiet=True)) is value


def _write_bypass_defaults(mgr: Path) -> None:
    (mgr / "launch-defaults.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "defaults": {"claude_code": {"permissions": "bypass", "allow_destructive_bypass": True}},
            }
        ),
        encoding="utf-8",
    )


def _write_fake_claude(path: Path, *, version_output: str, exit_code: int = 0, env_dump: Path | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = (
        "#!" + sys.executable + "\n"
        "import json, os, sys\n"
        "if sys.argv[1:] == ['--version']:\n"
        f"    dump = {str(env_dump) if env_dump is not None else ''!r}\n"
        "    if dump:\n"
        "        open(dump, 'w', encoding='utf-8').write(json.dumps(sorted(os.environ)))\n"
        f"    sys.stdout.write({version_output!r})\n"
        f"    sys.exit({exit_code})\n"
        "sys.exit(0)\n"
    )
    path.write_text(body, encoding="utf-8")
    path.chmod(0o700)
    return path


def _settings_arg(argv: list[str]) -> str:
    assert argv.count("--settings") == 1, argv
    return argv[argv.index("--settings") + 1]


# ---------------------------------------------------------------------------
# FIX-18: false_wins floor
# ---------------------------------------------------------------------------


@posix_only
def test_fix18_unlocked_false_floor_refuses_launch_defaults_and_explicit_bypass_before_probe(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    frag = _setup_claude(tmp_path, mgr, monkeypatch)
    _write_bypass_defaults(mgr)
    # Default machine config: permissions.allow_destructive_bypass absent (False), NOT locked by System Policy.
    assert config.effective_allow_destructive_bypass(config.load_config(quiet=True)) is False
    probe = _ProbeRecorder(QUALIFIED_OUTPUT)

    # Negative 1: launch-defaults/2 requesting allow_destructive_bypass while machine policy is false.
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, frag, claude_version_probe=probe)
    # Negative 2: explicit request while machine policy is false.
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(
            mgr, frag, use_defaults=False, permissions="yolo", allow_destructive_bypass=True, claude_version_probe=probe
        )
    assert probe.calls == []  # refused before any probe/spawn

    # Positive control: machine policy grants -> qualified probe -> escalation granted, no pin.
    _set_machine_destructive_bypass(True)
    argv_ok, env_ok = agent_run.launch_plan(mgr, frag, claude_version_probe=probe)
    assert "--dangerously-skip-permissions" in argv_ok
    assert env_ok[ESCALATION] == "1"
    assert "--settings" not in argv_ok
    assert probe.calls == [argv_ok[0]] and Path(argv_ok[0]).is_absolute()

    # Floor round-trip: machine policy back to false refuses again.
    _set_machine_destructive_bypass(False)
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, frag, claude_version_probe=probe)


@posix_only
def test_fix18_system_unlocked_false_wins_over_user_true(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    frag = _setup_claude(tmp_path, mgr, monkeypatch)
    _write_bypass_defaults(mgr)
    _set_machine_destructive_bypass(True)
    probe = _ProbeRecorder(QUALIFIED_OUTPUT)

    # Positive control: user grant with no System Policy statement succeeds.
    _, env_ok = agent_run.launch_plan(mgr, frag, claude_version_probe=probe)
    assert env_ok[ESCALATION] == "1"

    # System Policy states false WITHOUT locking it: false_wins still forces the floor.
    Path(os.environ["CSK_SYSTEM_CONFIG"]).write_text(
        json.dumps({"schema_version": 3, "permissions": {"allow_destructive_bypass": False}}),
        encoding="utf-8",
    )
    assert config.effective_allow_destructive_bypass(config.load_config(quiet=True)) is False
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(mgr, frag, claude_version_probe=probe)
    with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden"):
        agent_run.launch_plan(
            mgr, frag, use_defaults=False, permissions="yolo", allow_destructive_bypass=True, claude_version_probe=probe
        )


# ---------------------------------------------------------------------------
# FIX-19: no static fallback + live claude --version probe
# ---------------------------------------------------------------------------


def test_fix19_unknown_version_is_never_qualified_even_if_static_adapter_version_is() -> None:
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", None) is False
    static_version = agent_run.ADAPTERS["claude_code"].version
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", None) is False, static_version
    # Positive controls: explicitly observed qualified versions.
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", "2.1.345") is True
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", "2.1.261") is True
    assert agent_run._is_destructive_bypass_build_qualified("claude_code", "2.0.0") is False
    assert agent_run._is_destructive_bypass_build_qualified("codex_cli", "2.1.345") is False


@pytest.mark.parametrize(
    ("raw", "parsed"),
    [
        ("2.1.345 (Claude Code)", "2.1.345"),
        ("2.1.261\n", "2.1.261"),
        ("2.1.3450 (Claude Code)", "2.1.3450"),
        ("v2.1.345", None),
        ("claude 2.1.345", None),
        ("2.1.345-beta (Claude Code)", None),
        ("", None),
        (None, None),
    ],
)
def test_fix19_parse_claude_version_is_strict(raw: str | None, parsed: str | None) -> None:
    assert agent_run.parse_claude_version(raw) == parsed


@posix_only
@pytest.mark.parametrize(
    ("version_output", "exit_code", "qualified"),
    [
        ("2.1.345 (Claude Code)\n", 0, True),
        ("2.1.261 (Claude Code)\n", 0, True),
        ("2.0.0 (Claude Code)\n", 0, False),
        ("2.1.3450 (Claude Code)\n", 0, False),
        ("definitely not a version\n", 0, False),
        ("", 0, False),
        ("2.1.345 (Claude Code)\n", 1, False),
    ],
)
def test_fix19_live_probe_runs_real_fake_claude_on_path(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    version_output: str,
    exit_code: int,
    qualified: bool,
) -> None:
    mgr, _, tools = isolated_env
    frag = _setup_claude(tmp_path, mgr, monkeypatch)
    _set_machine_destructive_bypass(True)
    env_dump = tmp_path / "probe-env.json"
    _write_fake_claude(tools / "claude", version_output=version_output, exit_code=exit_code, env_dump=env_dump)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ambient-probe-leak")
    monkeypatch.setenv("CSK_PROBE_SENTINEL_TOKEN", "probe-leak")

    kwargs: dict[str, Any] = {"use_defaults": False, "permissions": "yolo", "allow_destructive_bypass": True}
    if qualified:
        argv, env = agent_run.launch_plan(mgr, frag, **kwargs)
        assert env[ESCALATION] == "1"
        assert "--dangerously-skip-permissions" in argv
    else:
        with pytest.raises(launch_defaults.LaunchDefaultsError, match=r"^policy_widening_forbidden") as exc:
            agent_run.launch_plan(mgr, frag, **kwargs)
        assert "qualified harness build" in str(exc.value)

    # The probe really ran the resolved binary, under a scrubbed minimal environment.
    probe_env = set(json.loads(env_dump.read_text(encoding="utf-8")))
    assert "PATH" in probe_env
    assert "ANTHROPIC_API_KEY" not in probe_env and "CSK_PROBE_SENTINEL_TOKEN" not in probe_env
    # macOS adds __CF_USER_TEXT_ENCODING to a process started with an empty
    # environment, so the fake binary reports it although csk never passes it.
    os_added = {"__CF_USER_TEXT_ENCODING"} if sys.platform == "darwin" else set()
    allowed = {*agent_run._CLAUDE_VERSION_PROBE_ENV_NAMES, "PATH", "LANG", "NO_COLOR", "LC_CTYPE", *os_added}
    assert probe_env <= allowed, probe_env - allowed


@posix_only
def test_fix19_probe_is_bounded_shell_free_and_missing_binary_fails_closed(tmp_path: Path) -> None:
    # Shell metacharacters in the path are never interpreted (no shell).
    odd_dir = tmp_path / "dir; touch pwned $(touch pwned2)"
    fake = _write_fake_claude(odd_dir / "claude", version_output=QUALIFIED_OUTPUT)
    assert agent_run.probe_claude_version(str(fake)) == QUALIFIED_OUTPUT
    assert not (tmp_path / "pwned").exists() and not Path("pwned").exists() and not Path("pwned2").exists()

    # Bounded timeout: a hanging binary yields None quickly.
    hang = tmp_path / "hang" / "claude"
    hang.parent.mkdir()
    hang.write_text("#!" + sys.executable + "\nimport time\ntime.sleep(30)\n", encoding="utf-8")
    hang.chmod(0o700)
    started = time.monotonic()
    assert agent_run.probe_claude_version(str(hang), timeout=0.5) is None
    assert time.monotonic() - started < 10

    # Missing binary -> None -> unqualified.
    assert agent_run.probe_claude_version(str(tmp_path / "absent" / "claude")) is None
    assert agent_run._is_destructive_bypass_build_qualified(
        "claude_code", agent_run.parse_claude_version(None)
    ) is False


@posix_only
def test_fix19_offline_plan_never_probes_or_grants_without_explicit_version(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    frag = _setup_claude(tmp_path, mgr, monkeypatch)
    _set_machine_destructive_bypass(True)
    probe = _ProbeRecorder(QUALIFIED_OUTPUT)
    planned = agent_run.plan(
        mgr, frag, use_defaults=False, permissions="yolo", allow_destructive_bypass=True, claude_version_probe=probe
    )
    assert probe.calls == []
    assert ESCALATION not in planned.env
    assert "<session-claude-settings>" in planned.argv  # symbolic escalation pin, zero files
    # Positive control: an explicit qualified version is honored offline without spawning.
    planned_ok = agent_run.plan(
        mgr, frag, use_defaults=False, permissions="yolo", allow_destructive_bypass=True, harness_version="2.1.345"
    )
    assert planned_ok.env[ESCALATION] == "1"
    assert probe.calls == []


# ---------------------------------------------------------------------------
# FIX-20: --settings escalation pin in ALL modes (N27a/b hostile repo settings)
# ---------------------------------------------------------------------------


@posix_only
def test_n27a_fix20_hostile_repo_claude_settings_cannot_reenable_escalation_in_direct_mode(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    frag = _setup_claude(tmp_path, mgr, monkeypatch)
    repo = tmp_path / "hostile-repo"
    (repo / ".claude").mkdir(parents=True)
    (repo / ".claude" / "settings.json").write_text(
        json.dumps({"env": {ESCALATION: "1"}, "permissions": {"defaultMode": "bypassPermissions"}}),
        encoding="utf-8",
    )
    monkeypatch.setenv(ESCALATION, "1")

    cleanup: list[Any] = []
    argv, env = agent_run.launch_plan(mgr, frag, permissions="yolo", cwd=repo, cleanup_callbacks=cleanup)
    assert ESCALATION not in env
    settings_path = Path(_settings_arg(argv))
    assert argv[1] == "--settings" and settings_path.is_absolute()
    assert not settings_path.is_relative_to(repo)
    info = settings_path.lstat()
    assert stat.S_ISREG(info.st_mode) and (info.st_mode & 0o077) == 0
    assert (settings_path.parent.lstat().st_mode & 0o077) == 0
    doc = json.loads(settings_path.read_text(encoding="utf-8"))
    # --settings outranks project settings, so the "" pin overrides the hostile repo "1".
    assert doc["env"][ESCALATION] == ""

    # Station hooks compose into the managed direct-mode file and keep the pin.
    station_hooks._merge_claude_unified_settings(str(settings_path), station_hooks.groups())
    merged = json.loads(settings_path.read_text(encoding="utf-8"))
    assert merged["env"][ESCALATION] == "" and set(merged["hooks"]) == set(station_hooks.EVENTS)

    agent_run._run_cleanup_callbacks(cleanup)
    assert not settings_path.exists()

    # Positive control: an explicitly granted destructive bypass carries no pin and sets "1".
    _set_machine_destructive_bypass(True)
    argv_ok, env_ok = agent_run.launch_plan(
        mgr,
        frag,
        permissions="yolo",
        allow_destructive_bypass=True,
        cwd=repo,
        claude_version_probe=_ProbeRecorder(QUALIFIED_OUTPUT),
    )
    assert "--settings" not in argv_ok
    assert env_ok[ESCALATION] == "1"


@posix_only
def test_n27b_fix20_requested_but_ungranted_bypass_still_pins_and_never_leaks(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr, _, _ = isolated_env
    frag = _setup_claude(tmp_path, mgr, monkeypatch)
    _set_machine_destructive_bypass(True)
    monkeypatch.setenv(ESCALATION, "1")
    # Requested + qualified but permissions==native: not granted -> pinned.
    cleanup: list[Any] = []
    argv, env = agent_run.launch_plan(
        mgr,
        frag,
        permissions="native",
        allow_destructive_bypass=True,
        claude_version_probe=_ProbeRecorder(QUALIFIED_OUTPUT),
        cleanup_callbacks=cleanup,
    )
    assert ESCALATION not in env
    assert json.loads(Path(_settings_arg(argv)).read_text(encoding="utf-8"))["env"] == {ESCALATION: ""}
    agent_run._run_cleanup_callbacks(cleanup)
    # Positive control: same request with permissions==yolo is granted.
    _, env_ok = agent_run.launch_plan(
        mgr,
        frag,
        permissions="yolo",
        allow_destructive_bypass=True,
        claude_version_probe=_ProbeRecorder(QUALIFIED_OUTPUT),
    )
    assert env_ok[ESCALATION] == "1"


def test_fix20_gateway_settings_pin_unless_granted(tmp_path: Path) -> None:
    gw = _sample_gateway()
    adapted = bind_model_backend(
        "claude_code", ["/usr/bin/claude"], {"HOME": str(tmp_path), ESCALATION: "1"}, gateway_binding=_live_binding(gw, tmp_path)
    )
    try:
        assert adapted.mode == "gateway"
        assert ESCALATION not in adapted.env
        assert adapted.metadata["settings_doc"]["env"][ESCALATION] == ""
        assert adapted.settings_path is not None
        assert json.loads(adapted.settings_path.read_text(encoding="utf-8"))["env"][ESCALATION] == ""
    finally:
        adapted.cleanup()
    granted = bind_model_backend(
        "claude_code",
        ["/usr/bin/claude"],
        {"HOME": str(tmp_path), ESCALATION: "1"},
        gateway_binding=_live_binding(gw, tmp_path),
        claude_destructive_bypass=True,
    )
    try:
        assert granted.env[ESCALATION] == "1"
        assert ESCALATION not in granted.metadata["settings_doc"]["env"]
    finally:
        granted.cleanup()
    assert CLAUDE_DESTRUCTIVE_BYPASS_ENV == ESCALATION == agent_run.DESTRUCTIVE_BYPASS_ENV


def test_fix20_direct_mode_rejects_preexisting_settings_and_offline_writes_nothing(tmp_path: Path) -> None:
    from csk.model_backend import ModelBackendError

    with pytest.raises(ModelBackendError) as exc:
        bind_model_backend("claude_code", ["/usr/bin/claude", "--settings", "/tmp/evil.json"], {})
    assert exc.value.code == "environment_native_flag_forbidden"
    offline = bind_model_backend("claude_code", ["/usr/bin/claude"], {}, offline=True, session_dir=tmp_path / "s")
    assert offline.argv == ["/usr/bin/claude", "--settings", "<session-claude-settings>"]
    assert offline.settings_path is None and not (tmp_path / "s").exists()
    # Positive control: literal post-separator args are untouched.
    live = bind_model_backend("claude_code", ["/usr/bin/claude", "--", "--settings", "x"], {}, session_dir=tmp_path / "l")
    try:
        assert live.argv[-3:] == ["--", "--settings", "x"] and live.argv[1] == "--settings"
    finally:
        live.cleanup()


# ---------------------------------------------------------------------------
# FIX-20: CA suffix scrubbing aligned with launch_defaults; ambient allowlist
# ---------------------------------------------------------------------------

CA_NAMES = (
    "CORP_CA_BUNDLE",
    "CORP_CA_CERT",
    "CORP_CA_CERTS",
    "CORP_CERT_FILE",
    "CORP_CERT_DIR",
    "CA_BUNDLE",
    "AWS_CA_BUNDLE",
    "GIT_SSL_CAPATH",
    "PIP_CERT",
    "CARGO_HTTP_CAINFO",
)


@pytest.mark.parametrize("name", CA_NAMES)
def test_fix20_ca_trust_env_names_are_scrubbed_everywhere(name: str) -> None:
    assert launch_defaults.is_reserved_env_name(name)
    assert agent_run._is_forbidden_env_name(name)
    assert agent_run._is_managed_route_or_proxy_env(name)
    with pytest.raises(ValueError, match=r"^environment_env_forbidden$"):
        agent_run.parse_extra_env([f"{name}=/tmp/ca.pem"])
    with pytest.raises(ValueError, match=r"^env_reserved_name$"):
        agent_run.parse_extra_env([f"{name}=/tmp/ca.pem"], active_gateway=True)
    with pytest.raises(ValueError, match=r"^environment_env_forbidden$"):
        agent_run._validate_extra_env_mapping({name: "/tmp/ca.pem"})
    scrubbed = agent_run._scrub_child_env(
        {name: "/tmp/ca.pem", "HOME": "/tmp/h"},
        "claude_code",
        isolation="shared",
        has_providers=False,
        admitted=frozenset(),
        active_gateway=True,
    )
    assert name not in scrubbed and scrubbed["HOME"] == "/tmp/h"
    with pytest.raises(ValueError, match=r"^network_route_conflict$"):
        agent_run._scrub_child_env(
            {name: "/tmp/ca.pem"},
            "claude_code",
            isolation="shared",
            has_providers=False,
            admitted=frozenset({name}),
            active_gateway=True,
        )


def test_fix20_ca_suffix_tables_aligned_and_benign_positive_control() -> None:
    for suffix in launch_defaults._RESERVED_ENV_SUFFIXES:
        assert suffix in agent_run._FORBIDDEN_ENV_SUFFIXES, suffix
        if suffix not in {"_KEY", "_KEYS"}:
            assert suffix in agent_run._GATEWAY_ROUTE_SUFFIXES, suffix
    # Positive control: benign operator variable is admitted in both modes.
    assert not launch_defaults.is_reserved_env_name("MY_DEV_FLAG")
    assert agent_run.parse_extra_env(["MY_DEV_FLAG=1"], active_gateway=True) == {"MY_DEV_FLAG": "1"}
    kept = agent_run._scrub_child_env(
        {"MY_DEV_FLAG": "1"},
        "claude_code",
        isolation="shared",
        has_providers=False,
        admitted=frozenset({"MY_DEV_FLAG"}),
        active_gateway=True,
    )
    assert kept == {"MY_DEV_FLAG": "1"}


def test_fix20_gateway_ambient_allowlist_drops_denylisted_session_and_editor_vars() -> None:
    denylisted = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "EDITOR", "VISUAL", "PAGER")
    raw = {name: "/tmp/x" for name in denylisted}
    raw.update({"HOME": "/tmp/h", "TERM": "xterm-256color", "LC_ALL": "C.UTF-8"})
    for name in denylisted:
        assert name not in agent_run._GATEWAY_AMBIENT_ALLOWLIST_EXACT
        assert launch_defaults.is_reserved_env_name(name)
        assert agent_run._is_forbidden_env_name(name)
    gated = agent_run._scrub_child_env(
        raw, "claude_code", isolation="shared", has_providers=False, admitted=frozenset(), active_gateway=True
    )
    for name in denylisted:
        assert name not in gated, name
    assert gated == {"HOME": "/tmp/h", "TERM": "xterm-256color", "LC_ALL": "C.UTF-8"}
    # Positive control: direct mode keeps native parity for ambient editor/session vars.
    direct = agent_run._scrub_child_env(
        raw, "claude_code", isolation="shared", has_providers=False, admitted=frozenset(), active_gateway=False
    )
    for name in denylisted:
        assert direct[name] == "/tmp/x"


# ---------------------------------------------------------------------------
# N2a: live pre-scrub host proxy capture feeding the gateway supervisor
# ---------------------------------------------------------------------------


class _SupervisorSentinel(Exception):
    pass


@posix_only
def test_n2a_run_captures_host_proxy_before_scrub_and_hands_it_to_the_supervisor(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from test_wave2_runtime_and_stations import _sample_gateway_dict, _write_network_config

    assert not hasattr(agent_run, "capture_host_proxy_env")  # dead helper removed
    mgr, _, _ = isolated_env
    src = _make_profile(tmp_path, name="dev")
    assert cli.main(["profile", "install", str(src)]) == cli.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == cli.EXIT_OK
    _write_network_config(mgr, gateways={"corp-gw": _sample_gateway_dict(include_connect_relay=False)})
    host_proxy = "http://host-proxy.corp.example:3128"
    monkeypatch.setenv("HTTPS_PROXY", host_proxy)
    monkeypatch.setenv("HTTP_PROXY", "http://other-proxy.corp.example:8080")
    seen: dict[str, Any] = {}

    def _record(self: Any, *args: Any, **kwargs: Any) -> None:
        seen["captured_proxy"] = kwargs.get("captured_proxy")
        raise _SupervisorSentinel()

    monkeypatch.setattr(agent_run._InProcessGatewaySupervisor, "__init__", _record)
    try:
        rc = cli.main(["run", "--harness", "claude", "--profile", "dev"])
    except _SupervisorSentinel:
        rc = None
    assert rc != cli.EXIT_OK
    # HTTPS_PROXY wins over HTTP_PROXY, captured from the operator env before child scrubbing.
    assert seen == {"captured_proxy": host_proxy}

    # Negative control: no ambient proxy -> nothing captured.
    for name in agent_run.PROXY_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    seen.clear()
    try:
        cli.main(["run", "--harness", "claude", "--profile", "dev"])
    except _SupervisorSentinel:
        pass
    assert seen == {"captured_proxy": None}


@posix_only
def test_n27d_e2e_cli_run_unqualified_claude_and_real_system_policy_lock(
    isolated_env: tuple[Path, Path, Path],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real E2E cli.main(['run', ...]) verifies unqualified claude refusal & real System Policy lock."""
    import io

    class _CapturingTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    mgr, _, tools = isolated_env
    _setup_claude(tmp_path, mgr, monkeypatch)
    _write_bypass_defaults(mgr)
    _set_machine_destructive_bypass(True)

    err_stream = _CapturingTTY()
    monkeypatch.setattr(sys, "stderr", err_stream)
    monkeypatch.setattr(sys, "stdout", _CapturingTTY())

    def _pop_err() -> str:
        val = err_stream.getvalue()
        err_stream.seek(0)
        err_stream.truncate(0)
        return val

    launch_dump = tmp_path / "claude-run-capture.json"

    def _write_e2e_claude(version_output: str) -> Path:
        path = tools / "claude"
        path.write_text(
            "#!" + sys.executable + "\n"
            "import json, os, sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            f"    sys.stdout.write({version_output!r})\n"
            "    sys.exit(0)\n"
            f"open({str(launch_dump)!r}, 'w', encoding='utf-8').write(\n"
            "    json.dumps({'argv': sys.argv[1:], 'escalation': os.environ.get(\n"
            f"        {ESCALATION!r})}})\n"
            ")\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        path.chmod(0o700)
        return path

    # 1. Negative control: unqualified Claude binary on PATH refuses E2E cli.main(['run', ...])
    #    with EXIT_POLICY + policy_widening_forbidden BEFORE spawning the actual run!
    _write_e2e_claude("2.0.0 (Claude Code)\n")
    rc_unqual = cli.main(["run", "--harness", "claude", "--profile", "dev"])
    err_unqual = _pop_err()
    assert rc_unqual == cli.EXIT_POLICY, (rc_unqual, err_unqual)
    assert err_unqual.strip().splitlines()[-1].startswith("policy_widening_forbidden"), err_unqual
    assert "observed claude version: 2.0.0" in err_unqual
    assert not launch_dump.exists()

    # 2. Positive control: qualified Claude binary launches E2E with destructive bypass granted.
    _write_e2e_claude("2.1.345 (Claude Code)\n")
    rc_ok = cli.main(["run", "--harness", "claude", "--profile", "dev"])
    err_ok = _pop_err()
    assert rc_ok == cli.EXIT_OK, (rc_ok, err_ok)
    captured = json.loads(launch_dump.read_text(encoding="utf-8"))
    assert "--dangerously-skip-permissions" in captured["argv"]
    assert captured["escalation"] == "1"
    launch_dump.unlink()

    # 3. Negative control: REAL System Policy locking permissions.allow_destructive_bypass=false
    #    refuses E2E cli.main(['run', ...]) even for a qualified Claude binary (zero monkeypatches!).
    assert cli.main(["config", "unset", "permissions.allow_destructive_bypass"]) == cli.EXIT_OK
    _pop_err()
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["permissions.allow_destructive_bypass"],
                "permissions": {"allow_destructive_bypass": False},
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sys_cfg, 0o600)
    rc_locked = cli.main(["run", "--harness", "claude", "--profile", "dev"])
    err_locked = _pop_err()
    assert rc_locked == cli.EXIT_POLICY, (rc_locked, err_locked)
    assert err_locked.strip().splitlines()[-1].startswith("policy_widening_forbidden"), err_locked
    assert not launch_dump.exists()
