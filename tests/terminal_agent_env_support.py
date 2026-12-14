"""Operational terminal fields of the agent environment CLI, including its closed JSON responses."""
import json
import os
import sys
import zipfile
from functools import partial
from pathlib import Path

from csk import cli, protocol_json
from csk.terminal import shell_word, terminal_document, terminal_text

from test_agent_project_context import DIR, get
from test_agent_posture import OBSERVED, pinned


def _call(capsys, argv, *, code=0):
    actual = cli.main(["env", *argv])
    report = capsys.readouterr()
    assert actual == code, (argv, actual, report)
    for stream in (report.out, report.err):
        assert terminal_document(stream) == stream
        assert "\nremediation: FORGED" not in stream
    return report


def _error(capsys, argv, reason, *, code=2):
    report = _call(capsys, argv, code=code)
    assert not report.out and report.err == f"{reason}\n"


def _json(capsys, argv, *, code=0):
    report = _call(capsys, argv, code=code)
    return json.loads(report.out)


def _file(tmp, obj):
    path = tmp / "input.json"
    path.write_text(json.dumps(obj), encoding="utf8")
    return path


def _machine(tmp, patch, *, provision=False):
    root = tmp / "fixture-machine"
    if provision:
        from csk.locking import provision_new_manager_home
        provision_new_manager_home(root)
    else:
        root.mkdir(mode=0o700)
    patch.setenv("CSK_CONFIG", str(root / "config.json"))
    patch.setenv("CSK_SYSTEM_CONFIG", str(tmp / "absent-system"))
    return root


def config_case(cmd, tmp, patch, cap, field, value):
    from csk import config
    root = _machine(tmp, patch)
    if cmd == ("config", "get"):
        # The settings reader supplies the data; this is the real settings JSON renderer.
        from types import SimpleNamespace
        patch.setattr(config, "load_config", lambda *, quiet: SimpleNamespace(environments={"settings": value}))
        assert _json(cap, cmd) == {"settings": value}
    elif cmd == ("config", "set"):
        _error(cap, [*cmd, "unsafe." + value, "true"], "environment_knob_invalid")
        assert not (root / "config.json").exists()
        assert not _call(cap, [*cmd, "backup_retention", "0"]).out
    else:
        schema = cmd[-1]
        if schema in ("manager-config-v10", "system-config-v3", "launch-defaults-v2"):
            version = {"manager-config-v10": 10, "system-config-v3": 3, "launch-defaults-v2": 2}[schema]
            path = _file(tmp, {"schema_version": version, value: True})
            expected_kind = "required" if schema == "manager-config-v10" else "additionalProperties"
            _error(cap, [*cmd, str(path)], f"{schema}_invalid ({expected_kind})", code=3)
            valid_doc = (
                {"schema_version": 10, "skills_root": str(tmp / "skills"), "projects": {}}
                if schema == "manager-config-v10"
                else {"schema_version": 3}
                if schema == "system-config-v3"
                else {"schema_version": 2, "defaults": {}}
            )
            positive = _file(tmp, valid_doc)
            assert not _call(cap, [*cmd, str(positive)]).out
        else:
            path = _file(tmp, {"schema_version": 2, value: True})
            _error(cap, [*cmd, str(path)], f"{schema}_invalid (additionalProperties)" if schema == "system-config-v2"
                   else f"{schema}_invalid (required)", code=3)
            positive = next((Path(__file__).parent / "fixtures" / "agent_config" / schema).glob("valid*.json"))
            assert not _call(cap, [*cmd, str(positive)]).out
    return True


def record_case(cmd, tmp, patch, cap, field, value):
    _machine(tmp, patch)
    if cmd[:2] == ("project-context", "verify"):
        kind = cmd[-1]
        path = _file(tmp, {"unexpected": value})
        _error(cap, [*cmd, str(path)], "project_context_invalid: schema", code=3)
        with zipfile.ZipFile(DIR / "corpus.zip") as archive:
            rows = json.loads(get(archive, "manifest.json"))["cases"]
            good = next(case for case in rows if case["record"] == kind and not case["expected"])
            path.write_bytes(get(archive, good["file"]))
        assert _json(cap, [*cmd, str(path)]) == {"record_sha256": good["record_sha256"], "launch_admitted": False}
    elif cmd == ("project-context", "project"):
        with zipfile.ZipFile(DIR / "corpus.zip") as archive:
            rows = json.loads(get(archive, "mode-cases.json"))["cases"]
        facts = next(row["facts"] for row in rows if row["name"] == "mode-strict-admitted")
        path = _file(tmp, {**facts, "profile_root": value, "item_types": ["skill"]})
        assert _json(cap, [*cmd, str(path)])["managed_root"] == value
    elif cmd == ("verify-policy",):
        facts = {"local_evidence": ["pass"], "centre": "confirmed", "profile_minimums": []}
        path = _file(tmp, {**facts, "centre": value})
        _error(cap, [*cmd, str(path)], "startup_verification_invalid", code=3)
        _file(tmp, facts)
        assert _json(cap, [*cmd, str(path)])["launch_authorized"] is False
    elif cmd == ("validate",):
        path = _file(tmp, {"unknown": value})
        _error(cap, [*cmd, "v1/manager-config-v2.schema.json", str(path)], "environment_document_invalid", code=3)
        _error(cap, [*cmd, value, str(path)], "environment_schema_unknown", code=2)
    elif cmd[0] == "posture":
        evidence = dict(OBSERVED["default-yolo"]["context"])
        path = _file(tmp, evidence)
        if cmd[-1] == "verify":
            body = tmp / "record"
            body.write_bytes(pinned("default-yolo.ccj"))
            argv = [*cmd, str(body), "--evidence", str(path)]
            _error(cap, [*argv, "--sha256", value], "posture_digest_mismatch", code=3)
            assert _json(cap, argv)["relations_verified"] is True
        else:
            evidence["qualification"] = {**evidence["qualification"], "policy_free_suffixes": [[value]]}
            _file(tmp, evidence)
            argv = [*cmd, "--evidence", str(path), "--route", "native", "--suffix-json", json.dumps([value])]
            if field == "terminal":
                patch.setattr(sys.stdout, "isatty", lambda: True)
            if any(ord(ch) < 32 or 0x7f <= ord(ch) <= 0x9f for ch in value):
                # The closed record grammar refuses C0/C1 before either output path.
                _error(cap, argv, "posture_invalid", code=3)
            elif field == "terminal":
                assert _json(cap, argv)["native_suffix"]["argv"] == [value]
            else:
                # The pipe is a digest-bearing canonical byte stream, including literal Unicode.
                assert cli.main(["env", *argv]) == 0
                raw = cap.readouterr().out.encode()
                data = json.loads(raw)
                assert raw == protocol_json.canonical_bytes(data) and data["native_suffix"]["argv"] == [value]
    return True


def claude_case(cmd, tmp, patch, cap, field, value):
    root = _machine(tmp, patch, provision=cmd[-1] == "set")
    if cmd[-1] == "status":
        assert _json(cap, [*cmd, value]) == {"source": "machine", "environment": value, "state": "absent"}
    else:
        path = _file(tmp, {"BASH_MAX_OUTPUT_LENGTH": value})
        _error(cap, [*cmd, str(path)], "claude_env_value_not_integer: extensions.claude_env", code=3)
        assert not (root / "config.json").exists()
        _file(tmp, {"BASH_MAX_OUTPUT_LENGTH": "256"})
        assert not _call(cap, [*cmd, str(path)]).out
        if cmd[-1] == "set":
            settings = json.loads((root / "config.json").read_bytes())
            assert settings["extensions"]["claude_env"] == {"BASH_MAX_OUTPUT_LENGTH": "256"}
        else:
            assert not list(root.iterdir())
    return True


def custody_case(cmd, tmp, patch, cap, field, value):
    root = _machine(tmp, patch)
    if cmd[0] == "login":
        # Successful interactive login intentionally inherits the vendor terminal. Noninteractive
        # admission returns before profile selectors, token stores, executables or accounts are touched.
        patch.setattr(sys.stdin, "isatty", lambda: False)
        report = _call(cap, [*cmd, "--profile", value], code=2)
        assert report.err == "environment_login_interactive_required\n" and not report.out
        bp_report = _call(cap, [*cmd, "--profile", value, "--browser-proxy", "--gateway", value], code=2)
        assert bp_report.err == "environment_login_interactive_required\n" and not bp_report.out
        # Interactive unknown --gateway value must escape terminal controls and leave home untouched.
        from csk.exit_codes import HEADLESS_ENV_VARS
        for var in HEADLESS_ENV_VARS:
            patch.delenv(var, raising=False)
        patch.setattr(sys.stdin, "isatty", lambda: True)
        patch.setattr(sys.stdout, "isatty", lambda: True)
        patch.setattr(sys.stderr, "isatty", lambda: True)
        gw_report = _call(cap, [*cmd, "--browser-proxy", "--gateway", value], code=2)
        assert not gw_report.out and "gateway_unknown" in gw_report.err
    else:
        extra = ["--token-stdin"] if cmd[1] == "enrol" else []
        _error(cap, [*cmd, "--node", value, *extra], "usage")
        _error(cap, [*cmd, "--node", "fixture", *extra], "credential_node_custody_stub")
    assert not list(root.iterdir())
    return True


def lease_case(cmd, tmp, patch, cap, field, value):
    root = _machine(tmp, patch)
    op = cmd[-1]
    extra = {"acquire": ["--env", "pi", "--profile", value, "--holder", "{}", "--request-id", "x",
                         "--lock-sha256", "0" * 64],
             "bind": ["--lease", value, "--holder", "{}", "--if-revision", "1"],
             "release": ["--lease", value], "break": ["--lease", value, "--if-revision", "1"],
             "list": ["--profile", value]}[op]
    response = _json(cap, [*cmd, *extra], code=2)
    assert (response["operation"], response["code"], response["reason"]) == (op, "usage", "invalid_selector")
    assert not list(root.iterdir())
    argv = ["lease", "list", "--profile", "fixture"]
    if os.name == "posix":
        assert _json(cap, argv)["result"] == {"leases": []}
    else:
        assert _json(cap, argv, code=1) == {
            "schema_version": 1, "operation": "list", "ok": False, "exit": 1,
            "code": "environment_lease_authority_refused", "reason": "authority_unavailable",
            "result": None, "details": {"lease_id": None, "revision": None, "holders": [], "count": 0},
        }
        assert not list(root.iterdir())
    return True


def origin_case(cmd, tmp, patch, cap, field, value):
    from csk import agent_env
    root = _machine(tmp, patch)
    extra = ["--profile", "fixture"]
    if cmd[1] == "adopt":
        extra += ["--operator-home", str(tmp), "--managed-target", str(root / "managed"),
                  "--native-root", str(tmp / "native"), "--lock-sha256", "0" * 64,
                  "--selector-state", "absent"]
    # The resolved profile is an external store read shared by inspect and adopt. Its actual
    # error route includes native filesystem details, and neither command can adopt after failure.
    def unreadable(actual, profile, env):
        assert (actual, profile, env) == (root, "fixture", cmd[-1])
        raise OSError(value)
    patch.setattr(agent_env, "_profile", unreadable)
    if os.name == "posix":
        _error(cap, [*cmd, *extra], f"io_error: {terminal_text(value)}", code=1)
    else:
        _error(cap, [*cmd, *extra], "environment_provisioning_origin_invalid", code=3)
    assert not list(root.iterdir())
    return True


def environment_case(cmd, tmp, patch, cap, field, value):
    from csk import agent_env, agent_env_snapshot
    root = _machine(tmp, patch)
    json_output = field in {"json-pipe", "json-tty"}
    if json_output:
        patch.setattr(sys.stdout, "isatty", lambda: field == "json-tty")
    if cmd[0] == "resolve":
        argv = [*cmd, "pi", "--format", "json" if json_output else field]
    elif cmd[0] == "materialize":
        argv = [*cmd, "pi", "--into", str(tmp / value)]
        if json_output:
            argv += ["--format", "json"]
    elif cmd[0] == "status":
        argv = [*cmd, "pi", "--profile", value, "--json"]
    elif cmd[0] == "repair":
        argv = [*cmd, "--harness", "pi", "--profile", "fixture"]
    else:
        argv = [*cmd, "pi", "--profile", "fixture"]
    if os.name != "posix":
        _error(cap, argv, "environment_platform_unsupported")
        return True
    # A C1 character and ordinary Unicode distinguish exact wire bytes from escaped terminal JSON.
    fragment = {"env": {"FIXTURE": value + ("\x85" if json_output else "")}}
    payload = protocol_json.canonical_bytes(fragment) + b"\n"
    if cmd[0] == "resolve":
        patch.setattr(agent_env, "resolve_environment", lambda *args, **kwargs: fragment)
        if field == "env" and terminal_text(value) != value:
            _error(cap, argv, "environment_value_not_representable")
        elif not json_output:
            text = ("export FIXTURE=" + shell_word(value)) if field == "shell" else "FIXTURE=" + value
            assert _call(cap, argv).out == text + "\n"
    elif cmd[0] == "materialize":
        def snapshot(actual, env, profile, target):
            assert (actual, env, target) == (root, "pi", tmp / value)
            return payload
        patch.setattr(agent_env_snapshot, "snapshot", snapshot)
        if not json_output:
            assert _call(cap, argv).out == terminal_text(tmp / value) + "\n"
    elif cmd[0] == "status":
        rows = _json(cap, argv)
        assert rows[0]["environment"] == "pi" and rows[0]["current"] is False
    elif cmd[0] == "repair":
        def unreadable_repair(actual, env, profile, **kwargs):
            assert (actual, env, profile) == (root, "pi", "fixture")
            raise OSError(value)
        patch.setattr(agent_env, "resolve_environment", unreadable_repair)
        _error(cap, argv, f"io_error: {terminal_text(value)}", code=1)
    else:
        def unreadable(actual, profile, env):
            assert (actual, profile, env) == (root, "fixture", "pi")
            raise OSError(value)
        patch.setattr(agent_env, "_profile", unreadable)
        _error(cap, argv, f"io_error: {terminal_text(value)}", code=1)
    if field == "json-tty":
        assert _json(cap, argv) == fragment
    elif field == "json-pipe":
        assert cli.main(["env", *argv]) == 0
        assert cap.readouterr().out.encode() == payload
    return True


def trust_case(cmd, tmp, patch, cap, field, value):
    root = _machine(tmp, patch)
    if cmd[1:] == ("policy", "enroll"):
        # This fixed refusal has no operands and no data-bearing output.
        _error(cap, cmd, "workspace_trust_policy_enrollment_stub")
    elif cmd[1:] == ("policy", "verify"):
        path = _file(tmp, {"untrusted": value})
        report = _json(cap, [*cmd, "--record", str(path), "--evidence", str(path)], code=1)
        assert report["launch_authorized"] is False and report["evaluation"]["admitted"] is False
    else:
        op = cmd[-1]
        workspace = tmp / "project"
        workspace.mkdir()
        if op == "unbind":
            argv = [*cmd, value]
        elif op == "list":
            argv = [*cmd, "pi"]
        elif op == "add":
            argv = [*cmd, "pi", str(workspace), "--reason", value]
        else:
            argv = [*cmd, "pi", value]
        if os.name != "posix":
            _error(cap, argv, "environment_platform_unsupported")
        elif op == "unbind":
            _error(cap, argv, "workspace_trust_binding_invalid")
        elif op == "remove":
            _error(cap, argv, "workspace_trust_path_invalid")
        else:
            create = ["trust", "add", "pi", str(workspace), "--reason", value]
            if any(ord(ch) < 32 for ch in value):
                # The ledger rejects control-bearing reasons before grant publication.
                _error(cap, create, "workspace_trust_path_invalid")
                assert _json(cap, ["trust", "list", "pi"]) == []
            else:
                if op == "list":
                    _json(cap, create)
                row = _json(cap, argv)
                assert (row[0] if op == "list" else row)["reason"] == value
    return True


# Freeze operands as well as subcommands: a new provider or record type must acquire its own review.
_RECORDS = ("adapter", "approval", "command-environment", "composition", "control-receipt", "fragment-members",
            "generation", "item", "lease", "project-context", "registration", "root-binding", "snapshot-manifest")
_ORIGINS = ("claude_code", "codex_cli", "muse", "opencode", "pi")


def _cases(worker, paths, fields):
    return {("env", *cmd): (partial(worker, cmd), fields) for cmd in paths}


ENV_COVERAGE = {
    **_cases(config_case, [("config", "get"), ("config", "set"),
                           *(("config", "validate", s) for s in (
                               "manager-config-v2", "manager-config-v3", "manager-config-v10",
                               "system-config-v2", "system-config-v3", "launch-defaults-v2",
                           ))], ("setting",)),
    **_cases(record_case, [*(("project-context", "verify", r) for r in _RECORDS), ("project-context", "project"),
                           ("validate",), ("verify-policy",), ("posture", "verify")], ("document",)),
    **_cases(record_case, [("posture", "resolve")], ("terminal", "pipe")),
    **_cases(claude_case, [("claude-env", op) for op in ("set", "inspect", "status")], ("setting",)),
    **_cases(custody_case, [*(("login", e) for e in (*_ORIGINS, "antigravity")), ("credential", "enrol", "claude_code"),
                            ("credential", "status"), ("credential", "revoke")], ("selector",)),
    **_cases(lease_case, [("lease", op) for op in ("acquire", "bind", "break", "release", "list")], ("selector",)),
    **_cases(origin_case, [("origin", op, e) for op in ("inspect", "adopt") for e in _ORIGINS], ("store-error",)),
    **_cases(environment_case, [("resolve",)], ("shell", "env", "json-tty", "json-pipe")),
    **_cases(environment_case, [("materialize",)], ("data", "json-tty", "json-pipe")),
    **_cases(environment_case, [("status",), ("repair",), ("unmanage",), ("backups", "scrub")], ("data",)),
    **_cases(trust_case, [("trust", op) for op in ("add", "list", "remove", "unbind")] +
             [("trust", "policy", op) for op in ("verify", "enroll")], ("policy",)),
}
