import argparse
import io
import itertools
import json
import subprocess
import sys

import pytest

from csk import cli, snapshot_retention
from csk.terminal import TerminalWriter, shell_word, terminal_document, terminal_text
from test_terminal_build_ssh import doctor_operation, FIELDS, VALUES
from terminal_agent_env_support import ENV_COVERAGE, custody_case
from terminal_agent_profiles_support import PROFILE_COVERAGE
from terminal_station_support import STATION_COVERAGE


def command_paths(parser, prefix=()):
    subs = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]
    if subs:
        for action in subs:
            for name, child in action.choices.items():
                yield from command_paths(child, (*prefix, name))
    else:
        choices = [action.choices for action in parser._actions if not action.option_strings and action.choices]
        for values in itertools.product(*choices):
            yield (*prefix, *values)


def commands():
    return sorted(set(path for name, factory in cli.entry_parser_factories().items()
                      for path in command_paths(factory(), (name,) if name else ())))


# Frozen admission-only baseline, not a claim of operational coverage for these
# commands. Every added operation must gain an explicit fixture/review decision;
# parser enumeration alone cannot silently admit a new raw-output branch.
ADMISSION_BASELINE = {
    ('add',),
    ('audit',),
    ('bootstrap',),
    ('check',),
    ('config', 'build-https', 'add'),
    ('config', 'build-https', 'list'),
    ('config', 'build-https', 'login'),
    ('config', 'build-https', 'remove'),
    ('config', 'build-ssh', 'add'),
    ('config', 'build-ssh', 'list'),
    ('config', 'build-ssh', 'remove'),
    ('config', 'show'),
    ('dispatch', 'recover'),
    ('dispatch', 'setup'),
    ('gc',),
    ('global', 'add'),
    ('global', 'init'),
    ('global', 'install'),
    ('global', 'list'),
    ('global', 'remove'),
    ('global', 'status'),
    ('global', 'update'),
    ('global', 'upgrade'),
    ('hybrid', 'add'),
    ('hybrid', 'list'),
    ('hybrid', 'remove'),
    ('hybrid', 'status'),
    ('ignore-mode', 'set', 'exclude'),
    ('ignore-mode', 'set', 'gitignore'),
    ('ignore-mode', 'show', 'exclude'),
    ('ignore-mode', 'show', 'gitignore'),
    ('init',),
    ('install',),
    ('list',),
    ('mcp', 'local-target', 'add'),
    ('mcp', 'local-target', 'list'),
    ('mcp', 'local-target', 'remove'),
    ('mcp', 'migrate'),
    ('project', 'add'),
    ('project', 'resolve'),
    ('recover',),
    ('remove',),
    ('shell-init', 'auto'),
    ('shell-init', 'bash'),
    ('shell-init', 'powershell'),
    ('shell-init', 'zsh'),
    ('skill', 'check'),
    ('status',),
    ('update',),
    ('upgrade',),
}


# Each new operation registers executable coverage, not an admission exemption.
# The parametrized test below runs every registered scenario with all plants.
def prune_operation(tmp_path, monkeypatch, capsys, field, value):
    marker = "data-" + value
    error = field == "warning"
    report = snapshot_retention.Report(True, {})
    if error:
        report.warnings.append(marker)
    else:
        report.entries.append({"source": marker, "commit": "a" * 40,
                               "action": "retain", "reason": "grace"})
    def read_only(config, policy, *, dry_run):
        assert dry_run
        return report, not error
    monkeypatch.setenv("CSK_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.setattr(cli.gc, "prune_snapshots", read_only)
    assert cli.main(["cache", "prune", "--dry-run"]) == int(error)
    captured = capsys.readouterr()
    if error:
        assert captured.err == f"cache prune: {terminal_text(marker)}\n" and not captured.out
    else:
        assert captured.out == f"retain {terminal_text(marker)}@{'a' * 40} (grace)\n" and not captured.err
    assert cli.main(["cache", "prune", "--dry-run", "--json"]) == int(error)
    wire = json.loads(capsys.readouterr().out)
    received = wire["warnings"][0] if error else wire["entries"][0]["source"]
    return received == marker and not (tmp_path / "config.json").exists()


def hook_operation(tmp_path, monkeypatch, capsys, field, marker):
    home = tmp_path / "home"
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    # Keep arbitrary terminal bytes in the record data, including Windows-illegal path characters.
    from csk import hook_trust
    path = tmp_path / marker / ".agents" / "env.sh"
    record = hook_trust.Record(str(path), "a" * 64, "operator", "2026-12-01T12:00:00Z")
    monkeypatch.setattr(hook_trust, "records", lambda home: {str(path): record})
    monkeypatch.setattr(hook_trust, "mutate", lambda home, candidate, revoke: record)
    args = ["hook", field] if field == "approvals" else ["hook", field, str(path)]
    assert cli.main(args) == 0
    captured = capsys.readouterr()
    return terminal_text(path) in captured.out and not captured.err


def _v0250_cli_operation(cmd, tmp_path, monkeypatch, capsys, field, value):
    home = tmp_path / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    if cmd[0] == "completion":
        assert cli.main(["completion", cmd[1]]) == 0
        out = capsys.readouterr()
        return bool(out.out) and not out.err and terminal_document(out.out) == out.out and not (home / "config.json").exists()
    if cmd == ("doctor",):
        (home / "config.json").write_text(json.dumps({
            "schema_version": 1,
            "skills_root": str(tmp_path / "skills"),
            "projects": {"demo": {"path": str(tmp_path / ("proj-" + value))}},
        }), encoding="utf-8")
        assert cli.main(["doctor"]) in (0, 3, 5)
        captured = capsys.readouterr()
        assert terminal_document(captured.out + captured.err) == captured.out + captured.err
        assert "\nremediation: FORGED" not in captured.out + captured.err
        assert cli.main(["doctor", "--json"]) in (0, 3, 5)
        wire = json.loads(capsys.readouterr().out)
        return "checks" in wire
    if cmd[0] == "schema":
        if cmd[1] == "list":
            assert cli.main(["schema", "list"]) == 0
            out = capsys.readouterr()
            return "Commands:" in out.out and not out.err and terminal_document(out.out) == out.out
        assert cli.main(["schema", "show", value]) == 2
        refused = capsys.readouterr()
        assert refused.err == "schema_unknown\n" and not refused.out
        assert cli.main(["schema", "show", "command:project"]) == 0
        return json.loads(capsys.readouterr().out)["prog"] == "csk project"
    if cmd[0] == "config":
        op = cmd[1]
        if op == "effective":
            (home / "config.json").write_text(json.dumps({
                "schema_version": 1,
                "skills_root": str(tmp_path / ("skills-" + value)),
                "projects": {},
            }), encoding="utf-8")
            assert cli.main(["config", "effective"]) == 0
            captured = capsys.readouterr()
            assert terminal_text(value) in captured.out and not captured.err
            assert terminal_document(captured.out) == captured.out
            assert cli.main(["config", "effective", "--json"]) == 0
            return value in json.loads(capsys.readouterr().out)["values"]["skills_root"]
        if op == "get":
            (home / "config.json").write_text(json.dumps({
                "schema_version": 1,
                "skills_root": str(tmp_path / ("skills-" + value)),
                "projects": {},
            }), encoding="utf-8")
            assert cli.main(["config", "get", "skills_root"]) == 0
            captured = capsys.readouterr()
            return terminal_text(value) in captured.out and not captured.err and terminal_document(captured.out) == captured.out
        if op == "set":
            assert cli.main(["config", "set", "unknown." + value, "1"]) == 2
            refused = capsys.readouterr()
            return refused.err == "config_key_unknown\n" and not (home / "config.json").exists()
        assert cli.main(["config", "unset", "unknown." + value]) == 2
        refused = capsys.readouterr()
        return refused.err == "config_key_unknown\n" and not (home / "config.json").exists()
    if cmd[:2] == ("project", "trust"):
        from terminal_agent_env_support import _json, _error, _call
        op = cmd[-1]
        workspace = tmp_path / "project-ws"
        workspace.mkdir(exist_ok=True)
        if op == "unbind":
            argv = ["project", "trust", "unbind", value]
        elif op == "list":
            argv = ["project", "trust", "list", "pi"]
        elif op == "add":
            argv = ["project", "trust", "add", "pi", str(workspace), "--reason", value]
        else:
            argv = ["project", "trust", "remove", "pi", value]
        code = cli.main(argv)
        captured = capsys.readouterr()
        assert terminal_document(captured.out + captured.err) == captured.out + captured.err
        assert "\nremediation: FORGED" not in captured.out + captured.err
        return code in (0, 2)
    if cmd[0] == "project":
        op = cmd[1]
        if op == "remove":
            assert cli.main(["project", "remove", value]) == 2
            captured = capsys.readouterr()
            assert terminal_text(value) in captured.err and not captured.out
            return terminal_document(captured.err) == captured.err
        if op == "set":
            assert cli.main(["project", "set", value, "--profile", "dev"]) == 2
            captured = capsys.readouterr()
            assert terminal_text(value) in captured.err and not captured.out
            assert "\nremediation: FORGED" not in captured.err
            return terminal_document(captured.err) == captured.err
        target = tmp_path / ("proj-" + value)
        argv = ["project", op] if op == "update" else ["project", op, str(target)]
        if op == "update":
            (home / "config.json").write_text(json.dumps({
                "schema_version": 1,
                "skills_root": str(tmp_path / ("skills-" + value)),
                "projects": {},
            }), encoding="utf-8")
        code = cli.main(argv)
        captured = capsys.readouterr()
        assert terminal_document(captured.out + captured.err) == captured.out + captured.err
        assert "\nremediation: FORGED" not in captured.out + captured.err
        return code in (0, 1, 2, 3, 5)
    if cmd[0] == "gateway":
        op = cmd[1]
        if op == "add":
            argv = ["gateway", "add", value, "--url", "https://gateway.corp.example", "--auth-mode", "none"]
        elif op == "list":
            (home / "config.json").write_text(json.dumps({
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {
                    "gateways": {
                        "corp": {
                            "url": "https://gateway.corp.example",
                            "auth": {"mode": "none"},
                        }
                    }
                },
            }), encoding="utf-8")
            epoch_dir = home / "state" / "gateways"
            epoch_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            (epoch_dir / "corp.epoch").write_text(json.dumps({
                "schema_version": 1,
                "gateway_id": "corp",
                "slot_key": "a" * 64,
                "epoch": 1,
                "login_generation": 1,
                "revoked": False,
                "updated_at": "2026-12-11T00:00:00Z",
                "logged_in_at": "2026-12-11T00:00:00Z",
                "expires_at": None,
                "storage_tier": "tier-" + value,
            }), encoding="utf-8")
            (epoch_dir / "corp.epoch").chmod(0o600)
            argv = ["gateway", "list"]
        elif op == "alias":
            argv = ["gateway", "alias", value, "corp"]
        elif op in {"show", "sync", "remove", "login", "logout", "set-secret", "start", "status", "stop"}:
            argv = ["gateway", op, value]
        elif op == "usage":
            argv = ["gateway", "usage", "--gateway", value]
        else:
            return False
        code = cli.main(argv)
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert terminal_document(combined) == combined
        assert "\nremediation: FORGED" not in combined
        return code in (0, 2, 3)
    if cmd[0] == "catalog":
        op = cmd[1]
        if op == "add":
            argv = ["catalog", "add", value, str(tmp_path / "missing-catalog-repo")]
        elif op == "list":
            (home / "config.json").write_text(json.dumps({
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "catalogs": {
                    "corp": {
                        "url": "https://git.corp.example/catalog.git",
                        "allow_gateway_templates": False,
                        "commit": "a" * 40,
                    }
                },
            }), encoding="utf-8")
            cdir = home / "catalogs" / "corp"
            cdir.mkdir(parents=True, mode=0o700, exist_ok=True)
            (cdir / "catalog.json").write_text(json.dumps({
                "schema_version": 1,
                "id": "corp",
                "description": "Catalog " + value,
                "profiles": {},
            }), encoding="utf-8")
            (cdir / "catalog.json").chmod(0o600)
            argv = ["catalog", "list"]
        elif op in {"show", "update", "remove"}:
            argv = ["catalog", op, value]
        else:
            return False
        code = cli.main(argv)
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert terminal_document(combined) == combined
        assert "\nremediation: FORGED" not in combined
        return code in (0, 1, 2, 3)
    if cmd[0] == "local-model":
        op = cmd[1]
        if op == "search":
            (home / "config.json").write_text(json.dumps({
                "schema_version": 10,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "catalogs": {
                    "corp": {
                        "url": "https://git.corp.example/catalog.git",
                        "allow_gateway_templates": False,
                        "commit": "a" * 40,
                    }
                },
            }), encoding="utf-8")
            cdir = home / "catalogs" / "corp"
            cdir.mkdir(parents=True, mode=0o700, exist_ok=True)
            (cdir / "catalog.json").write_text(json.dumps({
                "schema_version": 1,
                "id": "corp",
                "models": {
                    "qwen-coder": {
                        "family": "qwen",
                        "description": "Model " + value,
                        "engines": ["llama.cpp"],
                    }
                },
            }), encoding="utf-8")
            (cdir / "catalog.json").chmod(0o600)
            argv = ["local-model", "search", "qwen"]
        elif op == "recommend":
            argv = ["local-model", "recommend", "corp/" + value]
        elif op == "install":
            argv = ["local-model", "install", "corp/" + value]
        elif op == "add":
            argv = ["local-model", "add", value, "--engine", "llama.cpp", "--attached-url", "http://127.0.0.1:18080"]
        elif op == "list":
            lm_path = home / "local-models.json"
            lm_path.write_text(json.dumps({
                "schema_version": 1,
                "models": {
                    "m-" + value: {
                        "engine": "llama.cpp",
                        "lifecycle": "attached",
                        "attached_endpoint": "http://127.0.0.1:18080",
                    }
                },
            }), encoding="utf-8")
            lm_path.chmod(0o600)
            argv = ["local-model", "list"]
        elif op in {"show", "start", "stop", "status", "remove"}:
            argv = ["local-model", op, value]
        else:
            return False
        code = cli.main(argv)
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert terminal_document(combined) == combined
        assert "\nremediation: FORGED" not in combined
        return code in (0, 1, 2, 3)
    if cmd == ("skill", "add"):
        argv = ["skill", "add", value, "--git", "https://git.corp.example/skill.git", "--tag", "v1.0.0"]
        code = cli.main(argv)
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert terminal_document(combined) == combined
        assert "\nremediation: FORGED" not in combined
        return code in (0, 2, 3)
    if cmd[0] == "profile" and cmd[1] in {"fork", "slots", "prune-slots"}:
        op = cmd[1]
        if op == "fork":
            argv = ["profile", "fork", value, "--tag", "w1"]
        else:
            argv = ["profile", op, value]
        code = cli.main(argv)
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert terminal_document(combined) == combined
        assert "\nremediation: FORGED" not in combined
        assert not (home / "config.json").exists()
        if op == "fork":
            # Also exercise untrusted --tag escaping without mutating disk.
            tag_code = cli.main(["profile", "fork", "dev", "--tag", value])
            tag_cap = capsys.readouterr()
            tag_combined = tag_cap.out + tag_cap.err
            assert terminal_document(tag_combined) == tag_combined
            assert "\nremediation: FORGED" not in tag_combined
            assert tag_code in (2, 3)
        return code in (2, 3)
    if cmd[:3] == ("env", "config", "validate") and len(cmd) == 4:
        schema = cmd[3]
        version = {"manager-config-v11": 11, "system-config-v4": 4}.get(schema)
        if version is None:
            return False
        bad_path = tmp_path / f"bad-{schema}.json"
        bad_path.write_text(json.dumps({"schema_version": version, value: True}), encoding="utf-8")
        bad_code = cli.main(["env", "config", "validate", schema, str(bad_path)])
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert terminal_document(combined) == combined
        assert "\nremediation: FORGED" not in combined
        assert bad_code == 3
        good_doc = (
            {"schema_version": 11, "skills_root": str(tmp_path / "skills"), "projects": {}}
            if schema == "manager-config-v11"
            else {"schema_version": 4}
        )
        good_path = tmp_path / f"good-{schema}.json"
        good_path.write_text(json.dumps(good_doc), encoding="utf-8")
        good_code = cli.main(["env", "config", "validate", schema, str(good_path)])
        captured_good = capsys.readouterr()
        assert good_code == 0 and not captured_good.out and not captured_good.err
        return True
    return False


from functools import partial as _partial

_V0250_COMMANDS = {
    **{("completion", sh): (_partial(_v0250_cli_operation, ("completion", sh)), ("shell",)) for sh in ("bash", "zsh", "fish", "powershell")},
    ("doctor",): (_partial(_v0250_cli_operation, ("doctor",)), ("project",)),
    ("schema", "list"): (_partial(_v0250_cli_operation, ("schema", "list")), ("schema",)),
    ("schema", "show"): (_partial(_v0250_cli_operation, ("schema", "show")), ("schema",)),
    **{("config", op): (_partial(_v0250_cli_operation, ("config", op)), ("key",)) for op in ("get", "set", "unset", "effective")},
    **{("project", op): (_partial(_v0250_cli_operation, ("project", op)), ("target",)) for op in ("init", "install", "update", "status", "remove", "set")},
    **{("project", "trust", op): (_partial(_v0250_cli_operation, ("project", "trust", op)), ("policy",)) for op in ("add", "list", "remove", "unbind")},
    **{("gateway", op): (_partial(_v0250_cli_operation, ("gateway", op)), ("gateway",)) for op in ("add", "alias", "list", "login", "logout", "remove", "set-secret", "show", "start", "status", "stop", "sync", "usage")},
    **{("env", "login", alias): (_partial(custody_case, ("login", alias)), ("selector",)) for alias in ("agy", "claude", "claude-code", "codex", "codex-cli")},
    **{("env", "config", "validate", schema): (_partial(_v0250_cli_operation, ("env", "config", "validate", schema)), ("schema",)) for schema in ("manager-config-v11", "system-config-v4")},
    **{("catalog", op): (_partial(_v0250_cli_operation, ("catalog", op)), ("catalog",)) for op in ("add", "list", "remove", "show", "update")},
    **{("local-model", op): (_partial(_v0250_cli_operation, ("local-model", op)), ("local-model",)) for op in ("add", "install", "list", "recommend", "remove", "search", "show", "start", "status", "stop")},
    ("skill", "add"): (_partial(_v0250_cli_operation, ("skill", "add")), ("skill",)),
    **{("profile", op): (_partial(_v0250_cli_operation, ("profile", op)), ("profile",)) for op in ("fork", "slots", "prune-slots")},
}

OPERATIONAL_COVERAGE = {
    **ENV_COVERAGE,
    **PROFILE_COVERAGE,
    **STATION_COVERAGE,
    **_V0250_COMMANDS,
    **{("hook", command): (hook_operation, (command,)) for command in ("approve", "approvals", "revoke")},
    ('config', 'build-ssh', 'doctor'): (doctor_operation, FIELDS),
    ('cache', 'prune'): (prune_operation, ('source', 'warning')),
}


def require_operation_coverage():
    unreviewed = set(commands()) - ADMISSION_BASELINE - OPERATIONAL_COVERAGE.keys()
    assert not unreviewed, f"Operational output coverage required for new commands: {sorted(unreviewed)}"


# Real dispatch/config and metadata-boundary inputs prove this new operation
# escapes data before layout; each field has a nearby unchanged ordinary control.
@pytest.mark.parametrize(("command", "field"), [
    (command, field) for command, (_, fields) in OPERATIONAL_COVERAGE.items() for field in fields
])
@pytest.mark.parametrize("value", VALUES)
def test_reviewed_operational_output(tmp_path, monkeypatch, capsys, command, field, value):
    assert OPERATIONAL_COVERAGE[command][0](tmp_path, monkeypatch, capsys, field, value)


# A command added to any parser must fail closed until its operation is reviewed.
def test_no_unreviewed_operations():
    require_operation_coverage()


# The control plant is a real parser/dispatch branch with forged operational output.
# It is enumerated, executes, and is then rejected by the coverage gate itself.
def test_coverage_gate_catches_unsafe_operation(monkeypatch, capsys):
    original_parser, original_dispatch = cli.build_parser, cli._dispatch
    def parser():
        result = original_parser()
        sub = next(action for action in result._actions if isinstance(action, argparse._SubParsersAction))
        sub.add_parser('unsafe-operation')
        return result
    def dispatch(args):
        if args.command == 'unsafe-operation':
            print('result\nremediation: FORGED\x1b')
            return 0
        return original_dispatch(args)
    monkeypatch.setattr(cli, 'build_parser', parser)
    monkeypatch.setattr(cli, '_dispatch', dispatch)
    assert cli.main(['unsafe-operation']) == 0
    assert '\nremediation: FORGED' in capsys.readouterr().out
    assert ('unsafe-operation',) in commands()
    with pytest.raises(AssertionError, match='Operational output coverage required.*unsafe-operation'):
        require_operation_coverage()


# Every parser-defined command/action gets real CLI admission and help coverage.
# This does not claim every operation's business behavior; specialized tests cover
# remote, manifest, validation, JSON and shell-command output after admission.
@pytest.mark.parametrize('command', commands())
def test_every_command_admission(command, capsys):
    assert cli.main([*command, '--help']) == 0
    positive = capsys.readouterr()
    assert 'usage:' in positive.out
    for plant in ['\x1b]0;FORGED\x07', '\rFORGED', '\nFORGED', '\u061c\u200e\u200f\u202eFORGED']:
        assert cli.main([*command, '--unknown-' + plant]) == 2
        output = capsys.readouterr()
        assert 'error:' in output.err
        assert terminal_document(output.out + output.err) == output.out + output.err
        assert '\nFORGED' not in output.out + output.err


# Unknown future text writers are covered at main's stdout/stderr boundary;
# preserved layout and copyable shell words are byte-identical through the guard.
def test_main_guard_covers_writes(monkeypatch, capsys):
    word = shell_word("hostile\n'\x1b\u202e")
    def raw_writer(argv):
        for stream in (sys.stdout, sys.stderr):
            stream.write('heading\n\t')
            stream.writelines(['raw\x1b\r\u061c\u200e\u200f\u200b', word])
        return 0
    monkeypatch.setattr(cli, '_main', raw_writer)
    assert cli.main(['list']) == 0
    captured = capsys.readouterr()
    for output in (captured.out, captured.err):
        assert output.startswith('heading\n\t')
        assert 'raw\\x1b\\r\\u061c\\u200e\\u200f\\u200b' in output
        assert output.endswith(word)


# JSON exemption is semantic, including bidi; current dumps uses ASCII escapes.
# Text stderr remains guarded, and a failed parse with --json never opts out.
def test_json_guard_policy(monkeypatch, capsys):
    raw = 'value\n\x1b\u202e\u200d'
    def output(args):
        print(json.dumps({'value': raw}))
        sys.stderr.write('error\u202e')
        return 0
    monkeypatch.setattr(cli, '_dispatch', output)
    assert cli.main(['status', '--json']) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)['value'] == raw
    assert '\u202e' not in captured.out
    assert captured.err == 'error\\u202e'
    stream = io.StringIO()
    guard = TerminalWriter(stream)
    guard.machine_json = True
    guard.write(json.dumps({'value': raw}, ensure_ascii=False))
    assert json.loads(stream.getvalue())['value'] == raw
    assert '\u202e' in stream.getvalue()  # Opted-out JSON is deliberately not display data.
    assert cli.main(['status', '--json', '--bad-\u202e']) == 2
    captured = capsys.readouterr()
    assert '\u202e' not in captured.err


# The sink deliberately preserves newlines; the validation source must escape them.
def test_validation_reason_newline_boundary():
    from types import SimpleNamespace
    from csk import installer, skillcheck
    plan = SimpleNamespace(decl=SimpleNamespace(name='demo'))
    issue = skillcheck.ValidationIssue('error', 'missing', 'path', 'missing\nFORGED\x1b')
    with pytest.raises(installer.InstallError) as error:
        installer._check_skill_validation_errors([(plan, issue)])
    assert str(error.value) == 'demo: missing\\nFORGED\\x1b'
    assert terminal_document(str(error.value)) == str(error.value)


# Skill-check intentionally emits non-ASCII JSON; raw bidi remains semantic data,
# unlike its guarded text display. C0 bytes are JSON-escaped by the serializer.
def test_real_skill_json_bidi(tmp_path, capsys):
    root = tmp_path / 'repo-\u202e'
    root.mkdir()
    assert cli.main(['skill', 'check', str(root), '--json']) == 1
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert '\u202e' in output
    assert any(str(root) in issue['message'] for issue in payload)
    assert cli.main(['skill', 'check', str(root)]) == 1
    output = capsys.readouterr()
    assert '\u202e' not in output.out + output.err


# External verb names are discovered at runtime. A PATH-only match reaches the diagnostic renderer,
# while a provider in a configured directory receives the operator's arguments unmodified.
@pytest.mark.parametrize("value", VALUES)
def test_external_provider_path_is_one_terminal_field(tmp_path, monkeypatch, capsys, value):
    from csk import agent_discovery

    config_path = tmp_path / "machine.json"
    monkeypatch.setenv("HOME", str(tmp_path / "operator"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "operator"))
    allowed = tmp_path / "providers"
    allowed.mkdir()
    config_path.write_text(json.dumps({
        "schema_version": 2, "skills_root": str(tmp_path / "skills"), "projects": {},
        "environments": {"provider_directories": [str(allowed)]},
    }))
    monkeypatch.setenv("CSK_CONFIG", str(config_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    hint = str(tmp_path / ("data-" + value))
    which = agent_discovery.shutil.which
    filename = "csk-custom-output" + (".exe" if sys.platform == "win32" else "")
    def search(name, **options):
        return hint if name == filename else which(name, **options)
    monkeypatch.setattr(agent_discovery.shutil, "which", search)
    assert cli.main(["custom-output", value]) == 3
    refused = capsys.readouterr()
    assert not refused.out and refused.err.count("\n") == 1
    assert f"subcommand_provider_untrusted {terminal_text(hint)}" in refused.err

    selected = allowed / filename
    selected.touch(mode=0o700)
    observed = []
    def child(argv):
        observed.append(argv)
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(agent_discovery.subprocess, "run", child)
    assert cli.main(["custom-output", value]) == 0
    output = capsys.readouterr()
    assert observed == [[str(selected), value]]
    assert not output.out and output.err == f"{terminal_text(selected)}\n"
