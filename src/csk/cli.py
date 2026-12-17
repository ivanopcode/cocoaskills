from __future__ import annotations

from . import protocol_json
from .terminal import TerminalWriter, exception_text, terminal_document, terminal_text

from contextlib import redirect_stdout, redirect_stderr

import argparse
import errno
import getpass
import json
import re
import stat
import sys
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, NoReturn
from collections.abc import Callable
from urllib.parse import urlsplit

from . import (
    __version__,
    adapters,
    attest,
    audit_registry,
    build_https,
    build_ssh,
    catalog,
    config,
    closure,
    completion,
    config_cmd,
    deprecation,
    dev_substitutions,
    dispatch,
    doctor,
    gateway_cli,
    gc,
    git_admission,
    git_ops,
    gitignore_gate,
    global_install,
    hybrid,
    hook_trust,
    identifiers,
    installer,
    local_models,
    mcp_declarations,
    mcp_command_resolution,
    mcp_project,
    manifest,
    project_resolver,
    schema_cmd,
    shell_init,
    skillcheck,
    skillspec,
    source_update,
    snapshot_retention,
    transactions,
    status,
    usage_errors,
)
from .agent_env_adapters import HARNESS_ALIASES
from .audit import pipeline as audit_pipeline
from .audit import runner as audit_runner
from .audit import trust as audit_trust
from .audit.backends import AuditBackendError
from .audit.model import Decision
from .exit_codes import (
    EXIT_CONFIG,
    EXIT_DRIFT,
    EXIT_IO,
    EXIT_LOCK,
    EXIT_OK,
    EXIT_PARTIAL_FAIL,
    EXIT_POLICY,
    EXIT_USAGE,
    classify_exception,
    format_error_line,
    is_non_interactive,
)
from .locking import GlobalLock, LockError, ProjectLock
from .registry_token import registry_token
from .tool_paths import resolve_tool
from .sources import diagnostics as source_diagnostics
from .sources import errors as source_errors
from .sources import lock as source_lock
from .sources import publish as source_publish
from .sources import repository_policy, skillfile_v2
from .sources import transport as source_transport

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_RESERVED_PROJECT_ALIASES = frozenset(
    {
        "add",
        "agents",
        "audit",
        "bootstrap",
        "cache",
        "catalog",
        "check",
        "completion",
        "config",
        "dispatch",
        "doctor",
        "env",
        "gateway",
        "gc",
        "global",
        "hook",
        "hybrid",
        "ignore-mode",
        "init",
        "install",
        "list",
        "local-model",
        "mail-mcp",
        "mcp",
        "profile",
        "project",
        "recover",
        "remove",
        "run",
        "schema",
        "shell-init",
        "skill",
        "station",
        "status",
        "update",
        "upgrade",
        "cursor",
        "gemini",
        "windsurf",
        *HARNESS_ALIASES.keys(),
    }
)


_TOKEN_REFUSED_MESSAGE = (
    "--token is refused; use CSK_REGISTRY_TOKEN or --token-file for registry authorization"
)
_TOKEN_REFUSED_HTTPS_MESSAGE = (
    "--token is refused; select an HTTPS credential source with --token-source or --token-env; "
    "for audit --publish use CSK_REGISTRY_TOKEN or --token-file"
)
_TOKEN_SOURCE_MESSAGE = "must be one of " + ", ".join(build_https.TOKEN_SOURCES)
_TOKEN_ENV_MESSAGE = "must be an environment variable name ([A-Za-z_][A-Za-z0-9_]{0,127})"
_TOKEN_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")

# Exact argv-free texts the CLI itself raises through parser.error or from a
# type= callable; every other usage error is rebuilt by usage_errors.
_STATIC_USAGE_MESSAGES = frozenset(
    {
        _TOKEN_REFUSED_MESSAGE,
        _TOKEN_REFUSED_HTTPS_MESSAGE,
        _TOKEN_SOURCE_MESSAGE,
        _TOKEN_ENV_MESSAGE,
        gateway_cli.GATEWAY_SECRET_FLAG_REFUSED_MESSAGE,
    }
)


class _CskArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        # argparse uses this class for all descendants, including nested ones.
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        # The one usage-error path for every parser and subparser.  argparse's
        # own text echoes argv bytes (unrecognized arguments, invalid choice,
        # typed values, typo'd options), so it is never printed: the message is
        # classified and rebuilt from parser-defined parts only.
        text = usage_errors.closed_message(self, message, _STATIC_USAGE_MESSAGES)
        self.print_usage(sys.stderr)
        self.exit(EXIT_CONFIG, f"{self.prog}: error: {text}\n")


class _RefuseTokenAction(argparse.Action):
    def __call__(
        self, parser: argparse.ArgumentParser, namespace: argparse.Namespace,
        values: object, option_string: str | None = None,
    ) -> None:
        message = _TOKEN_REFUSED_MESSAGE
        if parser.prog.endswith("config build-https add"):
            message = _TOKEN_REFUSED_HTTPS_MESSAGE
        parser.error(message)


def _token_source_type(value: str) -> str:
    # Shaped selector validation: argparse `choices` would echo a mistakenly
    # supplied literal token verbatim ("invalid choice: '<value>'"). The type
    # callable names only the allowed enum members, never the supplied value.
    if value not in build_https.TOKEN_SOURCES:
        raise argparse.ArgumentTypeError(_TOKEN_SOURCE_MESSAGE)
    return value


def _token_env_type(value: str) -> str:
    # Conservative environment-variable-name shape: a pasted secret that is
    # not a plausible NAME is refused at parse time without echoing it.
    # fullmatch: '$' would accept a trailing newline.
    if _TOKEN_ENV_NAME_RE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(_TOKEN_ENV_MESSAGE)
    return value


def _attach_non_interactive(
    parser: argparse.ArgumentParser,
    *,
    is_root: bool = False,
    _seen: set[int] | None = None,
) -> None:
    """Register hidden ``--non-interactive`` on every subparser except REMAINDER commands."""
    seen = set() if _seen is None else _seen
    if id(parser) in seen:
        return
    seen.add(id(parser))
    has_remainder = any(action.nargs == argparse.REMAINDER for action in parser._actions)
    if not has_remainder:
        existing = [
            action for action in parser._actions
            if "--non-interactive" in action.option_strings
        ]
        if existing:
            if not is_root:
                for action in existing:
                    action.default = argparse.SUPPRESS
        else:
            parser.add_argument(
                "--non-interactive",
                action="store_true",
                default=False if is_root else argparse.SUPPRESS,
                help=argparse.SUPPRESS,
            )
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                _attach_non_interactive(child, is_root=False, _seen=seen)


def _build_hook_parser() -> argparse.ArgumentParser:
    parser = _CskArgumentParser(prog="csk hook", description="Manage approvals for project shell fragments.")
    operations = parser.add_subparsers(dest="hook_command", required=True)
    for verb, help_text in (("approve", "Approve the current bytes."), ("revoke", "Revoke an approval.")):
        operations.add_parser(verb, help=help_text).add_argument("path", type=Path)
    operations.add_parser("approvals", help="List recorded approvals.")
    parser.set_defaults(command="hook", version=False)
    _attach_non_interactive(parser, is_root=True)
    return parser


def _configure_recover_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument(
        "--rollback",
        metavar="TRANSACTION_ID",
        help="Explicitly roll back one unfinished installation by transaction ID",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect pending recovery journals without writing to disk",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    return parser


def _build_recover_parser() -> argparse.ArgumentParser:
    parser = _CskArgumentParser(
        prog="csk recover",
        description="Inspect or roll back unfinished installations using recorded journals.",
    )
    _configure_recover_parser(parser)
    _attach_non_interactive(parser, is_root=True)
    return parser


def entry_parser_factories() -> dict[str, Callable[[], argparse.ArgumentParser]]:
    """Parser entry points, including commands kept outside the legacy root help."""
    from functools import partial
    from . import agent_cli, mcp_settings

    return {"": build_parser, "check": _build_check_parser,
            "dispatch": _build_dispatch_parser,
            "mcp": mcp_settings.parser, "hook": _build_hook_parser,
            **{name: partial(agent_cli.command_parser, name) for name in agent_cli.STANDALONE_COMMANDS}}


def main(argv: list[str] | None = None) -> int:
    # The worker protocol is not human terminal output.
    if argv is None and sys.argv[1:] == ["__csk-go-worker-v1"]:
        return _main(argv)
    with redirect_stdout(TerminalWriter(sys.stdout)), redirect_stderr(TerminalWriter(sys.stderr)):
        try:
            return _main(argv)
        except Exception as exc:
            from .gateway_connect import ConnectRelayError
            from .gateway_proxy import GatewayProxyError
            from .gateway_sidecar import GatewaySidecarError
            from .sandbox_runtime import SandboxRuntimeError

            if isinstance(exc, (GatewaySidecarError, ConnectRelayError, GatewayProxyError, SandboxRuntimeError)):
                exit_code, default_code = classify_exception(exc)
                print(format_error_line(exc, default_code), file=sys.stderr)
                return exit_code
            # Report before redirect_stdout/stderr restore the original streams.
            # Source-controlled newlines belong to exception data, not layout.
            print(exception_text(exc), file=sys.stderr)
            return EXIT_PARTIAL_FAIL


def _main(argv: list[str] | None = None) -> int:
    # This is an implementation-only re-execution boundary.  It is reachable
    # only from the actual installed entry point with the one fixed argument;
    # programmatic argv, manifests, environment, PATH, and the public parser
    # cannot select it.
    if argv is None and sys.argv[1:] == ["__csk-go-worker-v1"]:
        from .builds import go_v1

        try:
            launch_context = go_v1._consume_worker_launch_context()
        except go_v1.GoV1Error:
            pass
        else:
            return go_v1.run_worker(_launch_context=launch_context)
    from .builds import toolchain as build_toolchain

    build_toolchain.reset_go_future_warning_state()
    arguments = list(sys.argv[1:] if argv is None else argv)
    leading_non_interactive = False
    while arguments and arguments[0] == "--non-interactive":
        leading_non_interactive = True
        arguments = arguments[1:]
    from . import agent_cli
    if arguments and arguments[0] in agent_cli.STANDALONE_COMMANDS:
        return agent_cli.main(arguments, non_interactive=leading_non_interactive)
    if arguments and arguments[0] == "mcp":
        from . import mcp_settings
        return mcp_settings.main(arguments[1:], non_interactive=leading_non_interactive)
    parser: argparse.ArgumentParser
    factory = entry_parser_factories().get(arguments[0] if arguments else "", build_parser)
    parser = factory()
    if (arguments and not arguments[0].startswith("-") and factory is build_parser
            and identifiers.is_valid_identifier(arguments[0])
            and not any(isinstance(action, argparse._SubParsersAction) and arguments[0] in action.choices
                        for action in parser._actions)):
        return _dispatch(argparse.Namespace(command="external", external_argv=arguments))
    run_suffix: list[str] = []
    if arguments and arguments[0] == "run" and "--" in arguments:
        index = arguments.index("--")
        arguments, run_suffix = arguments[:index], arguments[index + 1:]
    if arguments and arguments[0] == "profile" and len(arguments) >= 4:
        arguments = agent_cli._normalize_argv("profile", arguments)
    is_check = bool(arguments and arguments[0] == "check")
    is_dispatch = bool(arguments and arguments[0] == "dispatch")
    if is_check or is_dispatch or arguments[:1] == ["hook"]:
        arguments = arguments[1:]
    try:
        args = parser.parse_args(arguments)
    except SystemExit as exc:
        if (
            exc.code == 2
            and arguments[:2] == ["env", "lease"]
            and arguments[2:3]
            and arguments[2] in {"acquire", "bind", "release", "break", "list"}
        ):
            from .agent_leases import usage
            usage(arguments)
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    if leading_non_interactive:
        args.non_interactive = True
    if getattr(args, "command", None) == "run":
        args.native_args = run_suffix
    if is_check:
        args.command = "check"
        args.version = False
    if is_dispatch:
        args.command = "dispatch"
        args.version = False
    if isinstance(sys.stdout, TerminalWriter):
        cmd_name = getattr(args, "command", None)
        if cmd_name == "run":
            sys.stdout.machine_json = bool(getattr(args, "check", False) and getattr(args, "json", False))
        elif cmd_name not in agent_cli.ROOT_COMMANDS:
            sys.stdout.machine_json = bool(
                getattr(args, "json", False) or getattr(args, "json_output", False)
                or (args.command == "audit" and getattr(args, "publish", False))
                or (args.command == "schema" and getattr(args, "schema_command", None) == "show")
            )
    if getattr(args, "version", False):
        print(f"csk {__version__}")
        return EXIT_OK
    if not args.command:
        parser.print_help()
        return EXIT_OK
    from .gateway_connect import ConnectRelayError
    from .gateway_proxy import GatewayProxyError
    from .gateway_sidecar import GatewaySidecarError
    from .sandbox_runtime import SandboxRuntimeError

    try:
        from .skillfile_deprecations import command_warnings
        with command_warnings():
            return _dispatch(args)
    except gitignore_gate.GitignoreError as exc:
        print(f"{terminal_text(exc.code)}: {terminal_text(exc)}", file=sys.stderr)
        return EXIT_POLICY
    except (global_install.GlobalInstallError, installer.InstallError) as exc:
        install_failure = installer.failure_text(exc) if isinstance(exc, installer.InstallError) else str(exc)
        exit_code, default_code = classify_exception(exc)
        print(format_error_line(exc, default_code, message=install_failure, preserve_newlines=True), file=sys.stderr)
        return exit_code
    except (
        config.ConfigError,
        manifest.ManifestError,
        project_resolver.ProjectResolutionError,
        hybrid.HybridError,
        audit_runner.AuditError,
        AuditBackendError,
        git_ops.GitError,
        transactions.TransactionError,
        GatewaySidecarError,
        ConnectRelayError,
        GatewayProxyError,
        SandboxRuntimeError,
        FileNotFoundError,
        OSError,
        ValueError,
    ) as exc:
        exit_code, default_code = classify_exception(exc)
        rendered = source_diagnostics.format_exception(exc)
        if rendered is not None:
            print(rendered, file=sys.stderr)
            return exit_code
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    except source_transport.TransportError as exc:
        exit_code, default_code = classify_exception(exc)
        rendered = source_diagnostics.format_transport_exception(exc)
        if rendered is not None:
            print(rendered, file=sys.stderr)
        else:
            print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    except LockError as exc:
        print(format_error_line(exc, "lock_conflict"), file=sys.stderr)
        return EXIT_LOCK


def build_parser(*, draft: bool | None = None) -> argparse.ArgumentParser:
    """Build the root CLI parser.

    ``draft`` is a compatibility parameter from the former opt-in parser and
    is ignored. The schema-2 ``check`` command uses its own parser so the root
    help output stays byte-identical to the released schema-1 CLI.
    """

    del draft
    epilog = (
        "Primary commands:\n"
        "  csk project <cmd>      init, add, set, install, update, status, remove, trust, resolve\n"
        "  csk profile <cmd>      install, update, rollback, list, status, remove, exec, compose\n"
        "  csk config <cmd>       get, set, unset, effective, show, build-ssh, build-https\n"
        "  csk env <cmd>          status, materialize, repair\n"
        "  csk run [target]       launch a managed harness (--harness claude|codex|...)\n"
        "  csk gateway <cmd>      add, list, show, alias, sync, remove, login, logout, status\n"
        "  csk catalog <cmd>      add, list, show, update, remove\n"
        "  csk local-model <cmd>  search, recommend, install, add, list, show, start, stop, status, remove\n"
        "  csk skill check <dir>  validate one skill directory\n"
        "  csk audit [target]     run deterministic security audit\n"
        "  csk doctor             read-only machine health summary\n"
        "  csk gc                 collect unreferenced store entries (--dry-run, --json)\n"
        "  csk recover            inspect or roll back unfinished transactions\n"
        "  csk completion <sh>    generate shell completion script (bash|zsh|fish|powershell)\n"
        "  csk schema [list|show] inspect registered CLI commands and supported schemas\n\n"
        "Compatibility aliases: csk init, install, update, upgrade, status, list, global, hybrid,\n"
        "  cache, bootstrap, shell-init, ignore-mode, agents.\n\n"
        "Run 'csk <command> --help' for command-specific documentation."
    )
    parser: argparse.ArgumentParser = _CskArgumentParser(
        prog="csk",
        description="CocoaSkill local skill and managed environment manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog,
    )
    parser.add_argument("--version", action="store_true", help="print csk version and exit")
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="refuse interactive prompts immediately",
    )
    sub = parser.add_subparsers(dest="command")

    _add_bootstrap(sub)
    _add_init(sub)
    ignore_parser = sub.add_parser("ignore-mode", help="Show or migrate project-local ignore placement.")
    ignore_parser.add_argument("action", nargs="?", choices=["show", "set"], default="show")
    ignore_parser.add_argument("mode", nargs="?", choices=["exclude", "gitignore"])
    ignore_parser.add_argument("--project", default=".", metavar="PATH")
    ignore_parser.add_argument("--json", action="store_true")
    _add_skill(sub)
    _add_install(
        sub,
        "install",
        "Apply Skillfile.json using local refs (alias for 'csk project install').",
    )
    _add_update(
        sub,
        "update",
        "Fetch all local skill repositories under skills_root (alias for 'csk project update').",
    )
    _add_install(
        sub,
        "upgrade",
        "Fetch the selected project dependency closure, then install.",
    )
    _add_global(sub)
    _add_audit(sub)
    _add_status(
        sub,
        "status",
        "Show manifest vs installed state (alias for 'csk project status').",
    )
    gc_parser = sub.add_parser(
        "gc",
        help=(
            "Remove unreferenced runtime, snapshot, and protected build-cache "
            "entries plus dead consumer registry entries."
        ),
    )
    gc_parser.add_argument("--dry-run", action="store_true", help="show what would be collected without writing")
    gc_parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    recover_parser = sub.add_parser(
        "recover",
        help="Inspect or roll back unfinished installations using recorded journals.",
    )
    _configure_recover_parser(recover_parser)
    doctor_parser = sub.add_parser(
        "doctor",
        help="Run read-only health checks for config, store, harnesses, shims, and recovery.",
    )
    doctor_parser.add_argument(
        "--all",
        action="store_true",
        help="include all registered projects, SSH checks, and live Tier 2 sandbox kernel probe",
    )
    doctor_parser.add_argument(
        "--probe-sandbox",
        action="store_true",
        help="run the live kernel probe for Tier 2 OS sandbox availability",
    )
    doctor_parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    completion_parser = sub.add_parser(
        "completion",
        help="Generate shell completion script for bash, zsh, fish, or powershell.",
    )
    completion_parser.add_argument(
        "shell",
        choices=list(completion.COMPLETION_SHELLS),
        help="target shell syntax",
    )
    schema_parser = sub.add_parser(
        "schema",
        help="Inspect registered CLI commands and supported manifest/wire schemas.",
    )
    schema_parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    schema_sub = schema_parser.add_subparsers(dest="schema_command")
    schema_list = schema_sub.add_parser("list", help="list registered commands and schemas")
    schema_list.add_argument("--json", action="store_true", help="print machine-readable JSON")
    schema_show = schema_sub.add_parser("show", help="print one JSON schema or command descriptor")
    schema_show.add_argument("name", help="schema name or command:<name>")
    schema_show.add_argument("--json", action="store_true", help="print machine-readable JSON")
    from .agent_env import register_env
    from .agent_profiles import register_profile
    from .agent_run import register_run
    register_profile(sub)
    register_env(sub)
    register_run(sub)
    gateway_cli.register_gateway(sub)
    catalog.register_catalog(sub)
    local_models.register_local_model(sub)
    sub.add_parser(
        "agents",
        help="Show overview of managed agent commands (compatibility alias).",
        add_help=False,
    ).add_argument("-h", "--help", action="store_true", help="Show the managed agent commands.")
    cache = sub.add_parser("cache", help="Manage cached snapshots.")
    prune = cache.add_subparsers(dest="cache_action", required=True).add_parser(
        "prune", help="Remove unreachable snapshots outside retention windows.",
        epilog="An uncertain reference set or an incomplete removal exits 1. csk gc also reports an incomplete snapshot sweep.",
    )
    prune.add_argument("--keep-last", metavar="N",
                       help="retain the newest N snapshots of each source")
    prune.add_argument("--older-than", metavar="D",
                       help="remove snapshots older than a duration or whole days")
    prune.add_argument("--dry-run", action="store_true", help="show the plan without deleting state")
    prune.add_argument("--json", action="store_true", help="print a machine-readable retention report")
    add_parser = sub.add_parser("add", help="Add or replace a skill declaration in the project Skillfile.")
    add_parser.add_argument("name")
    add_parser.add_argument("--git", help="git clone URL")
    add_parser.add_argument("--source", help="local source directory under skills_root")
    add_refs = add_parser.add_mutually_exclusive_group(required=False)
    add_refs.add_argument("--tag")
    add_refs.add_argument("--branch")
    add_refs.add_argument("--revision")
    add_parser.add_argument("--project", help="project alias, '.', or path (default: current project)")
    remove_parser = sub.add_parser("remove", help="Remove a skill declaration from the project Skillfile.")
    remove_parser.add_argument("name")
    remove_parser.add_argument("--project", help="project alias, '.', or path (default: current project)")

    hybrid_parser = sub.add_parser(
        "hybrid",
        help="Manage machine-level hybrid skills activated for selected projects.",
    )
    hybrid_sub = hybrid_parser.add_subparsers(dest="hybrid_command", required=True)
    hybrid_add = hybrid_sub.add_parser("add", help="add or replace a hybrid skill declaration")
    hybrid_add.add_argument("name")
    hybrid_add.add_argument("--git", help="git clone URL")
    hybrid_refs = hybrid_add.add_mutually_exclusive_group(required=False)
    hybrid_refs.add_argument("--tag")
    hybrid_refs.add_argument("--branch")
    hybrid_refs.add_argument("--revision")
    hybrid_add.add_argument(
        "--target",
        action="append",
        required=True,
        help="project alias, absolute path, or path glob (repeatable)",
    )
    hybrid_remove = hybrid_sub.add_parser("remove", help="remove a hybrid skill declaration")
    hybrid_remove.add_argument("name")
    hybrid_sub.add_parser("list", help="list hybrid skill declarations")
    hybrid_sub.add_parser("status", help="show hybrid declarations and installed store state")
    list_parser = sub.add_parser(
        "list",
        help="List configured projects and declared skills.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Files read:\n  ~/.cocoaskills/config.json and project Skillfile.json files when present.\n\n"
            "Examples:\n  csk list\n  csk list --paths"
        ),
    )
    list_parser.add_argument("--paths", action="store_true", help="include project_alias, checkout_alias, and paths")

    project = sub.add_parser("project", help="Manage configured projects.")
    project_sub = project.add_subparsers(dest="project_command", required=True)
    _add_init(project_sub, name="init")
    add = project_sub.add_parser(
        "add",
        help="Add project to global config and create Skillfile.json if missing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Side effects:\n"
            "  Updates ~/.cocoaskills/config.json and creates <project>/Skillfile.json if missing.\n\n"
            "Example:\n  csk project add demo-app-ios /path/to/project"
        ),
    )
    add.add_argument("alias")
    add.add_argument("path")
    _add_install(
        project_sub,
        "install",
        "Apply Skillfile.json using local refs. Missing git URL sources are cloned.",
    )
    _add_update(
        project_sub,
        "update",
        "Fetch all local skill repositories under skills_root.",
    )
    _add_status(
        project_sub,
        "status",
        "Show manifest vs installed state.",
    )
    project_remove = project_sub.add_parser(
        "remove",
        help="Remove a registered project from global config without deleting checkout files.",
    )
    project_remove.add_argument("alias", help="registered project alias")
    project_set = project_sub.add_parser(
        "set",
        help="Update machine-local profile, harness, or model-route bindings for a registered project.",
    )
    project_set.add_argument("alias", help="registered project alias")
    project_set.add_argument(
        "--profile",
        default=None,
        help="default profile name for this project, or 'inherit' to clear",
    )
    project_set.add_argument(
        "--harness",
        default=None,
        help="default harness for this project, or 'inherit' to clear",
    )
    project_route = project_set.add_mutually_exclusive_group()
    project_route.add_argument(
        "--gateway",
        default=None,
        help="gateway name, 'direct', or 'inherit' to clear",
    )
    project_route.add_argument(
        "--backend",
        default=None,
        help="local model backend 'local:<id>', or 'inherit' to clear",
    )
    project_trust = project_sub.add_parser(
        "trust",
        help="Manage workspace trust grants for project paths.",
    )
    trust_ops = project_trust.add_subparsers(dest="trust_operation", required=True)
    trust_unbind = trust_ops.add_parser("unbind", help="Revoke a workspace binding by ID.")
    trust_unbind.add_argument("binding_id")
    for op in ("add", "list", "remove"):
        t_sub = trust_ops.add_parser(op, help=f"{op.capitalize()} project workspace trust grants.")
        t_sub.add_argument("env_id", metavar="HARNESS")
        if op != "list":
            t_sub.add_argument("path")
        if op == "add":
            t_sub.add_argument("--reason", required=True)
    resolve = project_sub.add_parser(
        "resolve",
        help="Resolve a project alias/path without installing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Shows which Skillfile.json is used, which alias is selected, and where generated files land.\n\n"
            "Examples:\n  csk project resolve .\n  csk project resolve /path/to/worktree"
        ),
    )
    resolve.add_argument("target", nargs="?", default=".", help="project alias, '.', or project path")

    config_parser = sub.add_parser("config", help="Inspect and update csk configuration.")
    config_sub = config_parser.add_subparsers(dest="config_command", required=True)
    cfg_get = config_sub.add_parser("get", help="Read one effective configuration value (read-only).")
    cfg_get.add_argument("key", help="dotted config key (e.g. skills_root, security_posture, current_profile)")
    cfg_get.add_argument("--json", action="store_true", help="print machine-readable JSON")
    cfg_set = config_sub.add_parser("set", help="Set one configuration value.")
    cfg_set.add_argument("key", help="dotted config key")
    cfg_set.add_argument("value", help="value (JSON or scalar string)")
    cfg_unset = config_sub.add_parser("unset", help="Remove one user configuration value.")
    cfg_unset.add_argument("key", help="dotted config key")
    cfg_eff = config_sub.add_parser("effective", help="Show effective configuration values and their provenance (read-only).")
    cfg_eff.add_argument("--json", action="store_true", help="print machine-readable JSON")
    config_sub.add_parser(
        "show",
        help="Print resolved config path and content.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  csk config show",
    )
    build_ssh_parser = config_sub.add_parser(
        "build-ssh",
        help="Manage operator SSH credential scopes for external build repositories.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "A scope is a canonical-identity prefix (host or host/namespace);\n"
            "the longest matching scope selects the credentials for a build\n"
            "repository. Flags and CSK_BUILD_SSH_* still win over every scope.\n\n"
            "Examples:\n"
            "  csk config build-ssh add gitlab.example.com/portals/infra \\\n"
            "      --agent auto --identity ~/.ssh/work\n"
            "  csk config build-ssh list\n"
            "  csk config build-ssh remove gitlab.example.com/portals/infra"
        ),
    )
    build_ssh_sub = build_ssh_parser.add_subparsers(
        dest="build_ssh_command", required=True
    )
    build_ssh_add = build_ssh_sub.add_parser(
        "add", help="Add or replace one credential scope."
    )
    build_ssh_add.add_argument("scope", help="canonical-identity prefix, e.g. gitlab.example.com/group")
    build_ssh_add.add_argument(
        "--agent",
        nargs="?",
        const="auto",
        default=None,
        metavar="SOCKET",
        help=("use the operator ssh-agent; bare flag or 'auto' selects the standard Windows agent pipe"
              if sys.platform == "win32" else "use the operator ssh-agent; bare flag or 'auto' adopts SSH_AUTH_SOCK"),
    )
    build_ssh_add.add_argument(
        "--identity", default=None, metavar="PATH",
        help="identity file; a .pub pins which agent key is offered",
    )
    build_ssh_add.add_argument(
        "--known-hosts", default=None, metavar="PATH",
        help="known_hosts override for this scope",
    )
    build_ssh_doctor = build_ssh_sub.add_parser(
        "doctor", help="Inspect local SSH metadata and print operator setup steps (read-only)."
    )
    build_ssh_doctor.add_argument("scope", nargs="?", help="scope or canonical repository identity")
    build_ssh_doctor.add_argument("--all-os", action="store_true", help="include macOS, Linux and Windows steps")
    build_ssh_doctor.add_argument("--identity", metavar="PATH", help="inspect this identity instead of the configured selection")
    build_ssh_doctor.add_argument("--agent", metavar="SOCKET", help="inspect this agent socket (or auto)")
    build_ssh_sub.add_parser("list", help="List configured credential scopes.")
    build_ssh_remove = build_ssh_sub.add_parser(
        "remove", help="Remove one credential scope."
    )
    build_ssh_remove.add_argument("scope")

    build_https_parser = config_sub.add_parser(
        "build-https",
        help="Manage operator HTTPS token scopes for external build repositories.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Scopes use the same canonical-identity grammar as build-ssh.\n"
            "The config stores the token SOURCE, never a token:\n"
            "  --token-source git-credentials  reuse the Git HTTPS entry your OS\n"
            "                           secret store already holds for the host\n"
            "  --token-source keyring          use the token 'build-https login' saved\n"
            "  --token-env NAME         read the token from an environment variable\n\n"
            "CSK_BUILD_HTTPS_TOKEN overrides every scope for one run; it is\n"
            "sent to every HTTPS build repository host in the closure unless\n"
            "CSK_BUILD_HTTPS_HOST pins it to one host.\n\n"
            "Examples:\n"
            "  csk config build-https add gitlab.example.com/group --token-source git-credentials\n"
            "  csk config build-https login gitlab.example.com/group\n"
            "  csk config build-https list"
        ),
    )
    build_https_sub = build_https_parser.add_subparsers(
        dest="build_https_command", required=True
    )
    build_https_add = build_https_sub.add_parser(
        "add", help="Add or replace one token scope."
    )
    build_https_add.add_argument("scope")
    build_https_add.add_argument(
        "--token",
        action=_RefuseTokenAction, nargs="?", help=argparse.SUPPRESS,
    )
    build_https_add.add_argument(
        "--token-source",
        type=_token_source_type,
        metavar="{" + ",".join(build_https.TOKEN_SOURCES) + "}",
        default=None,
        help="token source: git-credentials or keyring",
    )
    build_https_add.add_argument(
        "--token-env", type=_token_env_type, default=None, metavar="NAME",
        help="environment variable holding the token",
    )
    build_https_add.add_argument(
        "--username", default=None, metavar="NAME",
        help="HTTPS username to present (default: token, or the stored account)",
    )
    build_https_login = build_https_sub.add_parser(
        "login",
        help="Save a token through your Git credential helper and select it.",
    )
    build_https_login.add_argument("scope")
    build_https_login.add_argument(
        "--username", default=None, metavar="NAME",
        help="HTTPS username to present (default: token)",
    )
    build_https_sub.add_parser("list", help="List configured token scopes.")
    build_https_remove = build_https_sub.add_parser(
        "remove", help="Remove one token scope (and its keyring entry)."
    )
    build_https_remove.add_argument("scope")

    shell = sub.add_parser(
        "shell-init",
        help="Print or install shell hook code for PATH activation.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Purpose:\n  Prints shell code that activates nearest .agents/env.sh or .agents/env.ps1.\n\n"
            "Shell profiles are optional: agent skills resolve project and global shims directly.\n\n"
            "Examples:\n  csk shell-init --install\n"
            "  csk shell-init zsh --install\n  csk shell-init powershell --install"
        ),
    )
    shell.add_argument(
        "shell",
        nargs="?",
        default="auto",
        choices=["auto", "zsh", "bash", "powershell"],
        help="shell syntax to generate; auto detects zsh/bash from SHELL and PowerShell on Windows",
    )
    shell.add_argument("--no-global", action="store_true", help="do not activate global CocoaSkills bin")
    shell.add_argument(
        "--install",
        action="store_true",
        help="atomically cache the hook under the CocoaSkills home and print the profile source command",
    )
    _attach_non_interactive(parser, is_root=True)
    return parser


def _add_bootstrap(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = sub.add_parser(
        "bootstrap",
        help="Create the optional machine config.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "csk runs with in-memory defaults until a command writes machine settings. "
            "Use bootstrap to save them explicitly. The default skills root is the "
            "skills directory beside config.json."
        ),
        epilog=(
            "Files written:\n  ~/.cocoaskills/config.json.\n\n"
            "Examples:\n  csk bootstrap\n"
            "  csk bootstrap --non-interactive --skills-root ~/skills --default-agents codex_cli,claude_code\n"
            "  csk bootstrap --if-missing --non-interactive --skills-root ~/skills"
        ),
    )
    parser.add_argument("--skills-root", help="directory containing skill git repositories")
    parser.add_argument("--preferred-locale", help="preferred install locale, e.g. ru")
    parser.add_argument(
        "--default-agents",
        help=(
            "comma-separated agent ids, e.g. codex_cli,claude_code "
            "(known: claude_code, codex_cli, cursor, gemini, opencode, windsurf)"
        ),
    )
    parser.add_argument("--non-interactive", action="store_true", help="accepted for compatibility; bootstrap never prompts")
    existing = parser.add_mutually_exclusive_group()
    existing.add_argument("--force", action="store_true", help="overwrite an existing config without asking")
    existing.add_argument(
        "--if-missing",
        action="store_true",
        help="create config only when absent; keep an existing config unchanged",
    )


def _add_init(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str = "init",
) -> None:
    help_text = (
        "Create project Skillfile.json and local Git exclude block."
        if name == "init"
        else "Create project Skillfile.json and local Git exclude block."
    )
    parser = sub.add_parser(
        name,
        help=help_text,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Initializes CocoaSkill files in one project without installing skills.",
        epilog=(
            "Files written:\n  <project>/Skillfile.json and Git common info/exclude.\n\n"
            "Examples:\n"
            "  csk project init\n"
            "  csk init --alias demo-ios --agents codex_cli,cursor\n"
            "  csk init /path/to/project\n"
        ),
    )
    parser.add_argument("path", nargs="?", default=".", help="project directory to initialize")
    parser.add_argument("--alias", help="project.alias to write into Skillfile.json")
    parser.add_argument(
        "--agents",
        help=(
            "comma-separated agents list for Skillfile.json "
            "(known: claude_code, codex_cli, cursor, gemini, opencode, windsurf; "
            "opencode and windsurf read .agents/skills natively, no mirror is created)"
        ),
    )
    parser.add_argument("--no-interactive", action="store_true", help="accepted for scripting; prompts are not used")
    parser.add_argument("--non-interactive", action="store_true", help=argparse.SUPPRESS)


def _add_update(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    help_text: str,
) -> None:
    sub.add_parser(
        name,
        help=help_text,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Purpose:\n  Runs git fetch --all --tags --prune for every git repo under skills_root.\n\n"
            "Side effects:\n  Mutates local skill repositories only. Projects are not modified.\n\n"
            "Exit codes:\n  0 all repos fetched, 1 one or more fetches failed, 2 usage error, 3 policy/config error, 4 lock contention, 5 state drift.\n\n"
            f"Example:\n  csk {name}"
        ),
    )


def _add_status(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    help_text: str,
) -> None:
    status_epilog = (
        "Labels:\n  up-to-date, missing, update-available, content-drift, error\n\n"
        "Files read:\n  ~/.cocoaskills/config.json, Skillfile.json, .agents/skills/*/.csk-install.json\n\n"
        "Examples:\n  csk status\n  csk status --all\n  csk status demo-app-ios\n  csk status ."
    )
    status_parser = sub.add_parser(
        name,
        help=help_text,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=status_epilog,
    )
    status_parser.add_argument("target", nargs="?", help="project alias, '.', or project path")
    status_parser.add_argument("--all", action="store_true", help="show all registered projects")
    status_parser.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero unless every skill is up-to-date",
    )
    status_parser.add_argument(
        "--attest",
        action="store_true",
        help="re-check installed skills against trusted audit registries (incompatible with --json and --check)",
    )
    status_parser.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON instead of the table",
    )


def _add_skill(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = sub.add_parser("skill", help="Inspect and validate skill repositories.")
    skill_sub = parser.add_subparsers(dest="skill_command", required=True)
    check = skill_sub.add_parser(
        "check",
        help="Validate one skill directory without requiring csk config.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Validates intrinsic skill requirements in a working tree directory.",
        epilog=(
            "Files read:\n"
            "  <skill>/SKILL.md, <skill>/agent-skill.json, <skill>/csk-skill.json (legacy),\n"
            "  <skill>/agents/runtime.json,\n"
            "  <skill>/locales/metadata.json, <skill>/.skill_triggers.\n\n"
            "Notes:\n"
            "  This command reads the working tree as-is. csk install validates the committed\n"
            "  git snapshot resolved from Skillfile.json.\n"
            "  Offline checks validate declared dependency and build repository URLs and\n"
            "  spelling consistency within the manifest. --network adds one discovery request\n"
            "  per declared HTTP(S) URL (two HTTP requests if ~/.netrc answers a challenge)\n"
            "  and reports redirects as errors and unverified URLs as warnings.\n\n"
            "Exit codes:\n"
            "  0 no errors, 1 one or more strict errors.\n\n"
            "Examples:\n"
            "  csk skill check .\n"
            "  csk skill check --network .\n"
            "  csk skill check /path/to/skill --locale ru\n"
            "  csk skill check . --json"
        ),
    )
    check.add_argument("path", help="skill directory to validate")
    check.add_argument("--locale", help="selected locale to validate")
    check.add_argument(
        "--network",
        action="store_true",
        help=(
            "probe declared HTTP(S) dependency URLs for redirects "
            "(one discovery request per URL without credential helpers, prompts, extra headers or cookies)"
        ),
    )
    check.add_argument("--json", action="store_true", dest="json_output", help="print machine-readable issues")
    skill_add = skill_sub.add_parser(
        "add",
        help="Add a skill declaration (supporting <catalog>/<skill> short names).",
    )
    skill_add.add_argument("name", help="skill name or <catalog>/<skill> short name")
    skill_add.add_argument("--git", help="git clone URL")
    skill_add.add_argument("--source", help="local source directory under skills_root")
    skill_refs = skill_add.add_mutually_exclusive_group(required=False)
    skill_refs.add_argument("--tag")
    skill_refs.add_argument("--branch")
    skill_refs.add_argument("--revision")
    skill_scope = skill_add.add_mutually_exclusive_group(required=False)
    skill_scope.add_argument("--project", help="project alias, '.', or path (default: current project)")
    skill_scope.add_argument(
        "--global",
        dest="global_scope",
        action="store_true",
        help="add to ~/.cocoaskills/global/Skillfile.json instead of the current project",
    )


def _add_install(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    description: str,
) -> None:
    epilog = (
        "Files read:\n"
        "  ~/.cocoaskills/config.json, <project>/Skillfile.json, local skill git repositories.\n"
        "  Missing repositories declared with `git` may be cloned into skills_root.\n\n"
        "Files written:\n"
        "  <project>/.agents/skills, <project>/.agents/bin, .agents/env.sh, .agents/env.ps1,\n"
        "  agent adapter directories, ~/.cocoaskills/runtime, ~/.cocoaskills/cache.\n\n"
        "Exit codes:\n"
        "  0 success, 1 one or more projects/skills failed, 2 usage/config error, 3 policy/audit refusal, 4 lock contention, 5 state drift.\n\n"
        "Examples:\n"
        f"  csk {name}\n"
        f"  csk {name} --all\n"
        f"  csk {name} demo-app-ios\n"
        f"  csk {name} .\n"
        f"  csk {name} /path/to/project\n"
        f"  csk {name} --fix-gitignore\n"
    )
    parser = sub.add_parser(
        name,
        help=description,
        description=description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog,
    )
    parser.add_argument("target", nargs="?", help="project alias, '.', or project path")
    parser.add_argument("--all", action="store_true", help="operate on all registered projects")
    parser.add_argument("--dry-run", action="store_true", help="plan work without modifying files")
    parser.add_argument("--verbose", action="store_true", help="print detailed progress")
    parser.add_argument("--fix-gitignore", action="store_true", help="deprecated; prefer csk init")
    parser.add_argument("--strict-tags", action="store_true", help="fail if an installed tag moved to another commit")
    parser.add_argument(
        "--audit",
        nargs="?",
        const="advisory",
        choices=["advisory", "strict"],
        help="run audit gate for this install (default mode: advisory)",
    )
    _add_build_ssh_arguments(parser)


def _build_check_parser() -> argparse.ArgumentParser:
    parser: argparse.ArgumentParser = _CskArgumentParser(
        prog="csk check",
        description="Validate a schema-2 Skillfile without installing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Validates the Skillfile structurally, plans every network source\n"
            "against source-policy.json without network I/O, and verifies\n"
            "Skillfile.lock.json consistency when a lock is present.\n"
            "No traversal, no acquisition, nothing is written. Check plans\n"
            "network sources but never acquires them.\n\n"
            "Files read:\n"
            "  ~/.cocoaskills/config.json, <project>/Skillfile.json,\n"
            "  <project>/Skillfile.lock.json when present, ~/.cocoaskills/source-policy.json\n"
            "  when present.\n\n"
            "Canonical source URLs (--canonical-urls):\n"
            "  One repository must be declared with exactly one URL spelling in every\n"
            "  project, branch, global or hybrid declaration and dependency spec. The\n"
            "  check compares the target Skillfile (or, with --all, every registered\n"
            "  project) with the registry and the dependency specs cached under\n"
            "  skills_root, and exits 1 on any disagreement. --network adds one\n"
            "  discovery request per declared HTTP(S) URL and reports URLs that\n"
            "  redirect. The request uses no credential helper, prompt, extra header or\n"
            "  cookie; libcurl may still answer an authentication challenge from the\n"
            "  same host with ~/.netrc credentials, as it does for a fetch, which makes\n"
            "  it two HTTP requests.\n\n"
            "Exit codes:\n"
            "  0 every checked Skillfile is valid, 1 one or more are invalid,\n"
            "  2 usage/config error, 3 policy/schema error, 4 lock contention, 5 state drift.\n\n"
            "Examples:\n"
            "  csk check\n"
            "  csk check --all\n"
            "  csk check demo-app-ios\n"
            "  csk check .\n"
            "  csk check --canonical-urls .\n"
            "  csk check --canonical-urls --network --all"
        ),
    )
    parser.add_argument("target", nargs="?", help="project alias, '.', or project path")
    parser.add_argument("--all", action="store_true", help="check all registered projects")
    parser.add_argument(
        "--canonical-urls",
        action="store_true",
        help=(
            "check that every repository is declared with exactly one URL spelling across the "
            "Skillfile, its cached dependency specs and the registry (schema 1); no network"
        ),
    )
    parser.add_argument(
        "--network",
        action="store_true",
        help="with --canonical-urls: also report declared HTTP(S) URLs that answer with a redirect "
        "(one discovery request per URL without credential helpers, prompts, extra headers or cookies; "
        "~/.netrc may still answer an authentication challenge from the same host, with a second request)",
    )
    _attach_non_interactive(parser, is_root=True)
    return parser


def _build_dispatch_parser() -> argparse.ArgumentParser:
    parser: argparse.ArgumentParser = _CskArgumentParser(
        prog="csk dispatch",
        description="Project-aware bare command dispatch (POSIX slice).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Installs publish dispatch records automatically; 'dispatch setup'\n"
            "only ensures the shims directory exists and shows how to put it\n"
            "on PATH. Bare dispatched names resolve per directory: the deepest\n"
            "registered project wins, then the global fallback. 'dispatch\n"
            "recover' explicitly restores the last readable generation after\n"
            "registry damage; publication itself never heals silently.\n\n"
            "Files read:\n"
            "  <manager>/dispatch/current and the active generation registry.\n\n"
            "Exit codes:\n"
            "  0 setup shown or installed, 2 config error.\n\n"
            "Examples:\n"
            "  csk dispatch setup\n"
            "  csk dispatch setup --install\n"
            "  csk dispatch recover"
        ),
    )
    sub = parser.add_subparsers(dest="dispatch_command", required=True)
    setup = sub.add_parser(
        "setup",
        help="ensure dispatch shims exist and show the PATH snippet",
    )
    setup.add_argument(
        "--install",
        action="store_true",
        help="append the PATH snippet to the shell rc file once",
    )
    setup.add_argument(
        "--shell",
        default="auto",
        choices=["auto", "bash", "zsh", "sh", "powershell"],
        help="shell grammar for the snippet (default: auto)",
    )
    setup.add_argument(
        "--rc-path",
        default=None,
        help="rc file for --install (default: shell rc in $HOME)",
    )
    recover = sub.add_parser(
        "recover",
        help="restore the last readable dispatch generation explicitly",
    )
    recover.add_argument(
        "--reset",
        action="store_true",
        help="archive the corrupt pointer and start fresh when no "
        "readable generation remains",
    )
    _attach_non_interactive(parser, is_root=True)
    return parser


def _add_global_only_argument(parser: argparse.ArgumentParser) -> None:
    """Selector that narrows a global operation to the named declared skills."""

    parser.add_argument(
        "--only",
        action="append",
        metavar="NAME",
        dest="only",
        help=(
            "restrict the operation to this declared global skill (repeatable); "
            "its required skills still join the closure, every other installed "
            "skill is left untouched. A present unreadable retained marker stops the operation"
        ),
    )


def _add_build_ssh_arguments(parser: argparse.ArgumentParser) -> None:
    """Operator SSH surface for private external build repositories."""

    parser.add_argument(
        "--build-ssh-identity",
        metavar="PATH",
        help=(
            "SSH identity for private build repositories; a private key, or the "
            "matching public key when combined with --build-ssh-agent "
            f"(env: {git_admission.OPERATOR_SSH_IDENTITY_ENV})"
        ),
    )
    parser.add_argument(
        "--build-ssh-agent",
        nargs="?",
        const=git_admission.OPERATOR_SSH_AGENT_AUTO,
        metavar="SOCKET",
        help=(
            "SSH agent socket for private build repositories; bare flag or " +
            ("'auto' selects the standard Windows agent pipe " if sys.platform == "win32" else "'auto' adopts SSH_AUTH_SOCK ") +
            f"(env: {git_admission.OPERATOR_SSH_AGENT_ENV})"
        ),
    )
    parser.add_argument(
        "--build-ssh-known-hosts",
        metavar="PATH",
        help=(
            "known_hosts file pinning build repository host keys "
            f"(default: operator home .ssh/known_hosts; env: "
            f"{git_admission.OPERATOR_SSH_KNOWN_HOSTS_ENV})"
        ),
    )


def _add_global(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = sub.add_parser(
        "global",
        help="Manage user-wide global skills.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Global scope:\n"
            "  Uses ~/.cocoaskills/global/Skillfile.json and installs adapters into user-level agent dirs.\n\n"
            "Examples:\n"
            "  csk global init\n"
            "  csk global add skill-metrics --git git@example.com:skills/skill-metrics.git --tag v1.0.0\n"
            "  csk global install\n"
            "  csk global install --only skill-metrics\n"
            "  csk global upgrade\n"
        ),
    )
    global_sub = parser.add_subparsers(dest="global_command", required=True)
    global_sub.add_parser("init", help="create ~/.cocoaskills/global/Skillfile.json")
    add = global_sub.add_parser("add", help="add or replace a global skill declaration")
    add.add_argument("name")
    add.add_argument("--git", help="git clone URL")
    add.add_argument("--source", help="local source directory name under skills_root")
    refs = add.add_mutually_exclusive_group(required=False)
    refs.add_argument("--tag")
    refs.add_argument("--branch")
    refs.add_argument("--revision")
    remove = global_sub.add_parser("remove", help="remove a global skill declaration")
    remove.add_argument("name")
    global_sub.add_parser("list", help="list declared global skills")
    global_status = global_sub.add_parser(
        "status",
        help="show global installed state",
    )
    global_status.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero unless every global skill and build is current",
    )
    global_status.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON instead of the table",
    )
    go_help = (
        "Go builds use CSK_GO or GOROOT, then a verified manager toolchain. "
        "Set CSK_NO_AUTO_TOOLCHAIN=1 to disable downloading the pinned Go release."
    )
    install = global_sub.add_parser("install", help="install global skills", epilog=go_help)
    install.add_argument("--dry-run", action="store_true", help="validate without modifying files")
    install.add_argument("--verbose", action="store_true", help="print detailed progress")
    install.add_argument("--strict-tags", action="store_true", help="fail if a tag was locally moved to another commit")
    install.add_argument(
        "--audit",
        nargs="?",
        const="advisory",
        choices=["advisory", "strict"],
        help="run audit gate for this install (default mode: advisory)",
    )
    _add_global_only_argument(install)
    _add_build_ssh_arguments(install)
    update = global_sub.add_parser("update", help="fetch global skill source repositories")
    _add_global_only_argument(update)
    upgrade = global_sub.add_parser(
        "upgrade", help="fetch global skill sources, then install", epilog=go_help,
    )
    upgrade.add_argument("--dry-run", action="store_true", help="validate install without modifying installed files")
    upgrade.add_argument("--verbose", action="store_true", help="print detailed progress")
    upgrade.add_argument("--strict-tags", action="store_true", help="fail if a tag was locally moved to another commit")
    upgrade.add_argument(
        "--audit",
        nargs="?",
        const="advisory",
        choices=["advisory", "strict"],
        help="run audit gate for this install (default mode: advisory)",
    )
    _add_global_only_argument(upgrade)
    _add_build_ssh_arguments(upgrade)


def _add_audit(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = sub.add_parser(
        "audit",
        help="Run deterministic static security audit for declared skills.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Scope:\n"
            "  By default audits the current project. Use a target, --all, or --global for other scopes.\n"
            "  --all audits registered projects and global skills.\n\n"
            "Side effects:\n"
            "  Read-only. Missing git URL sources may be cloned into temporary directories only.\n\n"
            "Examples:\n"
            "  csk audit\n"
            "  csk audit . --json\n"
            "  csk audit --all\n"
            "  csk audit --global\n"
        ),
    )
    parser.add_argument("target", nargs="?", help="project alias, '.', or project path")
    parser.add_argument("--all", action="store_true", help="audit all registered projects and global skills")
    parser.add_argument("--global", dest="global_scope", action="store_true", help="audit global skills")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument(
        "--allow",
        metavar="CONTENT_SHA256",
        help="pin a legacy content hash to satisfy strict schema v1/v2 capability declaration checks",
    )
    parser.add_argument("--reason", help="required reason for --allow")
    parser.add_argument(
        "--publish",
        metavar="RECORD",
        help="submit a signed audit record (JSON file) to a registry",
    )
    parser.add_argument("--registry", help="registry base URL for --publish")
    parser.add_argument(
        "--token",
        action=_RefuseTokenAction, nargs="?", help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--token-file", metavar="PATH",
        help="read the registry token from a regular UTF-8 file, private on POSIX (or set CSK_REGISTRY_TOKEN)",
    )


def _cmd_hook(args: argparse.Namespace) -> int:
    home = config.config_path().parent
    try:
        if args.hook_command == "approvals":
            for record in sorted(hook_trust.records(home).values(), key=lambda item: item.path):
                print(f"{terminal_text(record.path)}  {record.sha256}  {record.approved_by}  {record.approved_at}")
        else:
            updated = hook_trust.mutate(home, args.path, revoke=args.hook_command == "revoke")
            if updated is None:
                print(f"No approval to revoke for {terminal_text(args.path)}")
            else:
                action = "Approved" if args.hook_command == "approve" else "Revoked"
                print(f"{action} {terminal_text(updated.path)}")
    except (OSError, ValueError, transactions.TransactionError, LockError) as exc:
        exit_code, default_code = classify_exception(exc)
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    return EXIT_OK


def _cmd_cache_prune(args: argparse.Namespace) -> int:
    try:
        keep_last = None if args.keep_last is None else snapshot_retention.keep_count(args.keep_last)
    except ValueError:
        print("invalid_argument: cache prune: --keep-last requires a non-negative whole number", file=sys.stderr)
        return EXIT_USAGE
    try:
        older_than = None if args.older_than is None else snapshot_retention.duration_ns(args.older_than)
    except ValueError:
        print("invalid_argument: cache prune: --older-than requires a non-negative duration or whole days within range", file=sys.stderr)
        return EXIT_USAGE
    policy = snapshot_retention.Policy(keep_last, older_than)
    cfg = config.load_config()
    try:
        report, ok = gc.prune_snapshots(cfg, policy, dry_run=args.dry_run)
    except (OSError, ValueError, transactions.TransactionError, LockError) as exc:
        exit_code, default_code = classify_exception(exc)
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    if args.json:
        print(json.dumps(asdict(report), ensure_ascii=False))
    else:
        for row in report.entries:
            print(terminal_text(f"{row['action']} {row['source']}@{row['commit']} ({row['reason']})"))
        for warning in report.warnings:
            print(f"cache prune: {terminal_text(warning)}", file=sys.stderr)
    return EXIT_OK if ok else EXIT_PARTIAL_FAIL


def _dispatch(args: argparse.Namespace) -> int:
    from . import skillfile_deprecations
    if args.command == "external":
        from .agent_discovery import dispatch as dispatch_provider
        try:
            return dispatch_provider(args.external_argv)
        except (OSError, ValueError, config.ConfigError) as exc:
            exit_code, default_code = classify_exception(exc)
            print(format_error_line(exc, default_code), file=sys.stderr)
            return exit_code
    if args.command in {"agents", "profile", "env", "run"}:
        from . import agent_cli
        return agent_cli.dispatch_parsed(args)
    if args.command == "gateway":
        return gateway_cli.dispatch_gateway(args)
    if args.command == "catalog":
        return catalog.dispatch_catalog(args)
    if args.command == "local-model":
        return local_models.dispatch_local_model(args)
    if args.command == "doctor":
        report, exit_code = doctor.collect_doctor_report(
            include_all=bool(getattr(args, "all", False)),
            probe_sandbox=bool(getattr(args, "probe_sandbox", False)),
        )
        if getattr(args, "json", False):
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(doctor.render_doctor_text(report))
        return exit_code
    if args.command == "completion":
        print(completion.generate_completion(args.shell), end="")
        return EXIT_OK
    if args.command == "schema":
        root_parser = build_parser()
        sub_action = getattr(args, "schema_command", None) or "list"
        if sub_action == "show":
            schema_doc = schema_cmd.show_schema(args.name, root_parser)
            print(json.dumps(schema_doc, indent=2, sort_keys=True))
            return EXIT_OK
        schema_listing = schema_cmd.list_schemas(root_parser)
        if getattr(args, "json", False):
            print(json.dumps(schema_listing, indent=2, sort_keys=True))
        else:
            print(schema_cmd.render_schema_list_text(schema_listing))
        return EXIT_OK
    if args.command == "recover":
        return _cmd_recover(args)
    if args.command == "ignore-mode":
        from . import ignore_policy
        root = Path(args.project).expanduser().resolve()
        if args.action == "set":
            if args.mode is None:
                raise ValueError("csk ignore-mode set requires exclude or gitignore")
            from .transactions import TransactionError
            try:
                ignore_policy.set_mode(root, config.config_path().parent, args.mode)
            except TransactionError as exc:
                raise gitignore_gate.GitignoreError(str(exc)) from exc
        elif args.mode is not None:
            raise ValueError("csk ignore-mode show takes no mode")
        result = ignore_policy.show(root)
        if args.json:
            print(json.dumps(result))
        else:
            print("Ignore mode: " + result["mode"] + " (" + result["source"].replace("_", " ") + ")")
            if result["deprecated_ignore_mode"] is not None:
                print("Deprecated ignore_mode: " + result["deprecated_ignore_mode"])
        return EXIT_OK
    if args.command == "hook":
        return _cmd_hook(args)
    if args.command == "cache":
        return _cmd_cache_prune(args)
    if args.command == "bootstrap":
        return _cmd_bootstrap(args)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "config" and args.config_command == "get":
        key, val, src = config_cmd.get_value(args.key)
        if getattr(args, "json", False):
            print(json.dumps({"key": key, "value": val, "source": src}, sort_keys=True))
        elif isinstance(val, (dict, list, bool)) or val is None:
            print(json.dumps(val, sort_keys=True))
        else:
            print(terminal_text(val))
        return EXIT_OK
    if args.command == "config" and args.config_command == "set":
        key, val = config_cmd.set_value(args.key, args.value)
        print(f"Set {terminal_text(key)} = {terminal_text(json.dumps(val, sort_keys=True) if isinstance(val, (dict, list, bool)) or val is None else val)}")
        return EXIT_OK
    if args.command == "config" and args.config_command == "unset":
        key = config_cmd.unset_value(args.key)
        print(f"Unset {terminal_text(key)}")
        return EXIT_OK
    if args.command == "config" and args.config_command == "effective":
        report = config_cmd.effective_report()
        if getattr(args, "json", False):
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(config_cmd.render_effective_text(report))
        return EXIT_OK
    if args.command == "config" and args.config_command == "show":
        return _cmd_config_show()
    if args.command == "config" and args.config_command == "build-ssh":
        return _cmd_config_build_ssh(args)
    if args.command == "config" and args.config_command == "build-https":
        return _cmd_config_build_https(args)
    if args.command == "project" and args.project_command == "init":
        return _cmd_init(args)
    if args.command == "project" and args.project_command == "add":
        return _cmd_project_add(args.alias, Path(args.path))
    if args.command == "project" and args.project_command == "remove":
        return _cmd_project_remove(args.alias)
    if args.command == "project" and args.project_command == "set":
        return _cmd_project_set(args)
    if args.command == "project" and args.project_command == "trust":
        from . import agent_env
        args.env_action = "trust"
        return agent_env._action(args)
    if args.command == "project" and args.project_command == "resolve":
        cfg = config.load_config()
        print(_render_project_resolution(cfg, args))
        return EXIT_OK
    if args.command == "project" and args.project_command in {"install", "update", "status"}:
        args.command = args.project_command
    if args.command == "shell-init":
        selected_shell = shell_init.detect_shell() if args.shell == "auto" else args.shell
        if args.install:
            hook_path = shell_init.install_shell_hook(
                selected_shell,
                config.config_path().parent,
                include_global=not args.no_global,
            )
            print(f"Wrote {terminal_text(hook_path)}")
            print(f"Add this to your shell profile: {shell_init.source_command(selected_shell, hook_path)}")
        else:
            print(shell_init.shell_init(selected_shell, include_global=not args.no_global))
        return EXIT_OK
    if args.command == "dispatch":
        return _cmd_dispatch(args)
    if args.command == "global":
        return _dispatch_global(args)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "skill" and args.skill_command == "check":
        return _cmd_skill_check(args)
    if args.command == "skill" and args.skill_command == "add":
        cfg = config.load_config()
        skill_name, ref_kind, ref, git_url, source_dir = _resolve_skill_add_inputs(cfg, args, allow_source=True)
        if getattr(args, "global_scope", False):
            csk_home = cfg.path.parent
            with GlobalLock(csk_home):
                config.ensure_config_file(cfg)
                global_install.add_decl(
                    csk_home,
                    name=skill_name,
                    ref_kind=ref_kind,
                    ref=ref,
                    git=git_url,
                    source=source_dir,
                    default_agents=cfg.default_agents,
                )
            print(f"Added global skill {terminal_text(skill_name)}: {terminal_text(ref_kind)} {terminal_text(ref)}")
            return EXIT_OK
        project_root = _resolve_project_root(cfg, getattr(args, "project", None))
        with ProjectLock(cfg.path.parent, project_root):
            manifest.add_skill_decl(
                project_root,
                name=skill_name,
                ref_kind=ref_kind,
                ref=ref,
                git=git_url,
                source=source_dir,
            )
            print(
                f"Added skill {terminal_text(skill_name)}: {terminal_text(ref_kind)} {terminal_text(ref)} "
                f"({terminal_text(project_root / 'Skillfile.json')})"
            )
        print("Run 'csk install' to apply.")
        return EXIT_OK

    cfg = config.load_config()
    if args.command in {"install", "update", "upgrade"}:
        installer.require_install_posture(cfg)
    if args.command in {"update", "upgrade"}:
        roots = ([p.path for p in cfg.projects.values()] if args.command == "update" or getattr(args, "all", False)
                 else [_resolve_project_root(cfg, getattr(args, "target", None))])
        for root in roots:
            skillfile_deprecations.check_path(root / "Skillfile.json")
    if args.command == "list":
        print(_render_list(cfg, show_paths=args.paths))
        return EXIT_OK
    if args.command == "status":
        if args.attest and (args.json or args.check):
            raise ValueError("--attest cannot be combined with --json or --check")
        status.warn_permissive_posture(cfg)
        rows = status.security_posture_rows(cfg)
        if not args.json:
            print(status.render_posture(rows))
        cfg, alias = _cfg_and_alias_for_target(cfg, args)
        if getattr(args, "attest", False):
            results = attest.attest_projects(cfg, alias=alias)
            print(attest.render(results))
            return EXIT_PARTIAL_FAIL if attest.has_revocation(results) else EXIT_OK
        statuses = status.collect_status(cfg, alias=alias)
        if args.json:
            projects = status.statuses_to_payload(statuses)
            for project_payload in projects:
                project_payload["security_posture_rows"] = rows
            print(json.dumps(projects, indent=2, sort_keys=True))
        else:
            print(status.render_collected(statuses))
        digest_problems: list[str] = []
        if args.check:
            digest_problems = dispatch.verify_project_digests(
                cfg.path.parent,
                [
                    dispatch.canonical_root_for_project(project.path)
                    for project in statuses
                ],
            )
            digest_problems.extend(status.posture_check_errors(cfg))
            for problem in digest_problems:
                print(problem, file=sys.stderr)
            for note in dispatch.stale_scope_notes(cfg.path.parent):
                print(note)
        if args.check and (
            not all(project.clean for project in statuses) or digest_problems
        ):
            return EXIT_PARTIAL_FAIL
        return EXIT_OK

    if args.command == "check":
        return _cmd_check(cfg, args)

    if args.command in {"add", "remove"}:
        project_root = _resolve_project_root(cfg, args.project)
        apply_command = "install"
        with ProjectLock(cfg.path.parent, project_root):
            if args.command == "add":
                skill_name, ref_kind, ref, git_url, source_dir = _resolve_skill_add_inputs(
                    cfg, args, allow_source=True
                )
                manifest.add_skill_decl(
                    project_root,
                    name=skill_name,
                    ref_kind=ref_kind,
                    ref=ref,
                    git=git_url,
                    source=source_dir,
                )
                print(f"Added skill {terminal_text(skill_name)}: {terminal_text(ref_kind)} {terminal_text(ref)} ({terminal_text(project_root / 'Skillfile.json')})")
            else:
                updated_manifest = manifest.remove_skill_decl(project_root, args.name)
                if updated_manifest.schema_version in (2, 3):
                    apply_command = "upgrade"
                print(f"Removed skill {terminal_text(args.name)} ({terminal_text(project_root / 'Skillfile.json')})")
        print(f"Run 'csk {apply_command}' to apply.")
        return EXIT_OK

    if args.command == "hybrid":
        return _cmd_hybrid(cfg, args)

    if args.command == "gc":
        if getattr(args, "dry_run", False):
            stats = gc.collect_runtime_dry_run(cfg, cfg.path.parent)
            if getattr(args, "json", False):
                payload = asdict(stats)
                payload["dry_run"] = True
                print(json.dumps(payload, sort_keys=True))
            else:
                slots_suffix = (
                    f", {terminal_text(stats.ephemeral_slots_pruned)} ephemeral slot(s)"
                    if stats.ephemeral_slots_pruned
                    else ""
                )
                print(
                    f"gc (dry-run): would remove {terminal_text(stats.runtime_removed)} runtime dir(s), "
                    f"{terminal_text(stats.snapshots_removed)} snapshot(s), "
                    f"{terminal_text(stats.builds_removed)} build(s), "
                    f"would prune {terminal_text(stats.consumers_pruned)} consumer(s){slots_suffix}"
                )
                for warning in stats.warnings:
                    print(f"gc: warning: {terminal_text(warning)}", file=sys.stderr)
            return EXIT_PARTIAL_FAIL if stats.cleanup_failed else EXIT_OK
        with GlobalLock(cfg.path.parent) as home_lock:
            try:
                gc.recover_for_collection(cfg.path.parent, home_lock, dry_run=False)
            except (OSError, ValueError, transactions.TransactionError) as exc:
                exit_code, default_code = classify_exception(exc)
                print(format_error_line(exc, default_code), file=sys.stderr)
                return exit_code
            stats = gc.collect_runtime(
                cfg,
                cfg.path.parent,
                guard=home_lock,
            )
        if getattr(args, "json", False):
            payload = asdict(stats)
            payload["dry_run"] = False
            print(json.dumps(payload, sort_keys=True))
        else:
            slots_suffix = (
                f", {terminal_text(stats.ephemeral_slots_pruned)} ephemeral slot(s)"
                if stats.ephemeral_slots_pruned
                else ""
            )
            print(
                f"gc: removed {terminal_text(stats.runtime_removed)} runtime dir(s), "
                f"{terminal_text(stats.snapshots_removed)} snapshot(s), "
                f"{terminal_text(stats.builds_removed)} build(s), "
                f"pruned {terminal_text(stats.consumers_pruned)} consumer(s){slots_suffix}"
            )
            for warning in stats.warnings:
                print(f"gc: warning: {terminal_text(warning)}", file=sys.stderr)
        return EXIT_PARTIAL_FAIL if stats.cleanup_failed else EXIT_OK

    if args.command in {"install", "update", "upgrade"}:
        dry_run_operation = (
            args.command in {"install", "upgrade"}
            and getattr(args, "dry_run", False)
        )
        if dry_run_operation:
            cfg, args = _prepare_install_target(cfg, args)
            return _cmd_install(cfg, args)
        config.validate_skills_root_for_work(cfg)
        if args.command == "update":
            with GlobalLock(cfg.path.parent):
                return _cmd_update(cfg)
        if args.command == "upgrade":
            cfg, args = _prepare_install_target(cfg, args)
            return _cmd_install(cfg, args)
        cfg, args = _prepare_install_target(cfg, args)
        return _cmd_install(cfg, args)

    raise ValueError(f"Unknown command: {args.command}")


def _dispatch_global(args: argparse.Namespace) -> int:
    cfg = config.load_config()
    if args.global_command in {"install", "update", "upgrade"}:
        installer.require_install_posture(cfg)
    csk_home = cfg.path.parent
    if args.global_command == "init":
        with GlobalLock(csk_home):
            config.ensure_config_file(cfg)
            default_agents = cfg.default_agents
            path = global_install.init(csk_home, default_agents=default_agents)
        print(f"Initialized global CocoaSkills at {terminal_text(path.parent)}")
        return EXIT_OK
    if args.global_command == "add":
        skill_name, ref_kind, ref, git_url, source_dir = _resolve_skill_add_inputs(
            cfg, args, allow_source=True
        )
        with GlobalLock(csk_home):
            config.ensure_config_file(cfg)
            global_install.add_decl(
                csk_home,
                name=skill_name,
                ref_kind=ref_kind,
                ref=ref,
                git=git_url,
                source=source_dir,
                default_agents=cfg.default_agents,
            )
        print(f"Added global skill {terminal_text(skill_name)}: {terminal_text(ref_kind)} {terminal_text(ref)}")
        return EXIT_OK
    if args.global_command == "remove":
        with GlobalLock(csk_home):
            global_install.remove_decl(csk_home, args.name)
            config.ensure_config_file(cfg)
        print(f"Removed global skill {terminal_text(args.name)}")
        return EXIT_OK
    if args.global_command == "list":
        print(global_install.list_declared(csk_home))
        return EXIT_OK

    if args.global_command == "status":
        collected = status.collect_global_status(cfg)
        if args.json:
            print(
                json.dumps(
                    status.global_status_to_payload(collected),
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(status.render_global_collected(collected))
        digest_problems: list[str] = []
        if args.check:
            digest_problems = dispatch.verify_global_digests(csk_home)
            for problem in digest_problems:
                print(problem, file=sys.stderr)
            for note in dispatch.stale_scope_notes(csk_home):
                print(note)
        if args.check and (not collected.clean or digest_problems):
            return EXIT_PARTIAL_FAIL
        return EXIT_OK
    dry_run_operation = args.global_command in {"install", "upgrade"} and getattr(args, "dry_run", False)
    if dry_run_operation:
        return _cmd_global_install(cfg, args)
    config.validate_skills_root_for_work(cfg)
    if args.global_command == "update":
        with GlobalLock(cfg.path.parent):
            return _cmd_global_update(cfg, args)
    if args.global_command == "install":
        return _cmd_global_install(cfg, args)
    if args.global_command == "upgrade":
        with GlobalLock(cfg.path.parent):
            update_code = _cmd_global_update(cfg, args)
        install_code = _cmd_global_install(cfg, args)
        return install_code if install_code != EXIT_OK else update_code
    raise ValueError(f"Unknown global command: {args.global_command}")


def _global_ref_from_args(args: argparse.Namespace) -> tuple[str, str]:
    for ref_kind in ("tag", "branch", "revision"):
        value = getattr(args, ref_kind, None)
        if value:
            return ref_kind, value
    raise ValueError("usage: one of --tag, --branch, or --revision is required")


def _optional_ref_from_args(args: argparse.Namespace) -> tuple[str, str] | None:
    for ref_kind in ("tag", "branch", "revision"):
        value = getattr(args, ref_kind, None)
        if value:
            return ref_kind, value
    return None


def _resolve_skill_add_inputs(
    cfg: config.GlobalConfig,
    args: argparse.Namespace,
    *,
    allow_source: bool,
) -> tuple[str, str, str, str | None, str | None]:
    raw_name = args.name
    raw_git = getattr(args, "git", None)
    raw_source = getattr(args, "source", None) if allow_source else None
    if catalog.looks_like_catalog_ref(raw_name, cfg):
        if raw_git is not None or raw_source is not None:
            raise ValueError(
                "invalid_argument: cannot combine a <catalog>/<entry> skill reference with --git or --source"
            )
        resolved = catalog.resolve_catalog_entry(cfg, cfg.path.parent, raw_name, kind="skill")
        entry = resolved.entry
        assert isinstance(entry, catalog.CatalogSkillEntry)
        if entry.directory is not None and entry.directory != ".":
            raise catalog.CatalogError(
                "catalog_entry_unsupported",
                f"catalog skill {resolved.ref!r} declares subdirectory {entry.directory!r}, "
                "which Skillfile schema 1 add commands cannot preserve; reference it via a profile or Skillfile v2+",
            )
        override_ref = _optional_ref_from_args(args)
        if override_ref is not None:
            ref_kind, ref_val = override_ref
        else:
            ref_kind, ref_val = entry.default_ref()
        if not allow_source and entry.git is None:
            raise ValueError(
                f"invalid_argument: catalog skill {resolved.ref!r} has no git URL for hybrid add"
            )
        return entry.name, ref_kind, ref_val, entry.git, (entry.source if allow_source else None)

    ref_kind, ref_val = _global_ref_from_args(args)
    return raw_name, ref_kind, ref_val, raw_git, raw_source


def _cmd_hybrid(cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    csk_home = cfg.path.parent
    if args.hybrid_command == "add":
        skill_name, ref_kind, ref, git_url, _ = _resolve_skill_add_inputs(
            cfg, args, allow_source=False
        )
        with GlobalLock(csk_home):
            config.ensure_config_file(cfg)
            hybrid.add_hybrid_decl(
                csk_home,
                name=skill_name,
                ref_kind=ref_kind,
                ref=ref,
                git=git_url,
                targets=list(args.target),
            )
        print(f"Added hybrid skill {terminal_text(skill_name)}: {terminal_text(ref_kind)} {terminal_text(ref)} -> {terminal_text(', '.join(args.target))}")
        print("Apply with 'csk install' in a targeted project.")
        return EXIT_OK
    if args.hybrid_command == "remove":
        with GlobalLock(csk_home):
            hybrid.remove_hybrid_decl(csk_home, args.name)
            config.ensure_config_file(cfg)
        print(f"Removed hybrid skill {terminal_text(args.name)}")
        print("Run 'csk install' in previously targeted projects to clean up.")
        return EXIT_OK
    decls = hybrid.load_hybrid_decls(csk_home)
    if not decls:
        print("no hybrid skills declared")
        return EXIT_OK
    store = hybrid.hybrid_skills_root(csk_home)
    for item in decls:
        line = f"{terminal_text(item.decl.name):<24} {terminal_text(item.decl.ref.kind):<8} {terminal_text(item.decl.ref.value):<12} targets: {terminal_text(', '.join(item.targets))}"
        if args.hybrid_command == "status":
            marker_path = store / item.decl.name / ".csk-install.json"
            try:
                marker_text = protocol_json.read_bytes(marker_path)
            except (FileNotFoundError, NotADirectoryError):
                state = "missing"
            except OSError:
                state = "unreadable marker"
            else:
                try:
                    marker = protocol_json.loads_compatible(marker_text)
                except ValueError:
                    state = "unreadable marker"
                else:
                    if not isinstance(marker, dict):
                        state = "unreadable marker"
                    else:
                        commit = marker.get("commit")
                        state = f"installed {str(commit)[:7]}" if isinstance(commit, str) else "installed"
            line += f"  [{state}]"
        print(terminal_text(line))
    return EXIT_OK


def _cmd_bootstrap(args: argparse.Namespace) -> int:
    path = config.config_path()
    try:
        path.stat()
    except FileNotFoundError:
        config_present = False
    except OSError as exc:
        print(f"config_io_error: cannot inspect config at {terminal_text(path)}: {terminal_text(exc)}", file=sys.stderr)
        return EXIT_CONFIG
    else:
        config_present = True
    if config_present and getattr(args, "if_missing", False):
        print(f"Kept existing config: {terminal_text(path)}")
        return EXIT_OK
    if config_present and not args.force:
        print(f"config_exists: config exists at {terminal_text(path)}; pass --force to overwrite", file=sys.stderr)
        return EXIT_CONFIG
    if not config_present:
        config.config_file_missing(path)
    requested_fields = frozenset(
        key for key in ("skills_root", "preferred_locale", "default_agents")
        if getattr(args, key) is not None
    )
    cfg = config.default_config(path, explicit_fields=requested_fields)
    if args.skills_root is not None:
        if not args.skills_root.strip():
            raise ValueError("config_value_invalid: skills_root must not be empty")
        cfg = replace(cfg, skills_root=Path(args.skills_root.strip()).expanduser())
    if args.preferred_locale is not None:
        cfg = replace(cfg, preferred_locale=args.preferred_locale)
    if args.default_agents is not None:
        agents = [item.strip() for item in args.default_agents.split(",") if item.strip()]
        cfg = replace(cfg, default_agents=agents or list(config.DEFAULT_AGENTS))
    if args.force:
        config.save_config(cfg, replace_existing=True)
    else:
        try:
            config.create_config_file(cfg)
        except FileExistsError:
            if args.if_missing:
                print(f"Kept existing config: {terminal_text(path)}")
                return EXIT_OK
            raise config.ConfigError(f"Another command created {terminal_text(path)}; inspect it with csk config show") from None
    print(f"Wrote {terminal_text(path)}")
    print("Shell profile changes are not required: agent skills resolve project and global command shims directly.")
    print("Optional bare project commands for humans: csk shell-init --install")
    return EXIT_OK


def _cmd_init(args: argparse.Namespace) -> int:
    from . import skillfile_deprecations
    target = Path(args.path).expanduser()
    if not target.is_absolute():
        target = Path.cwd() / target
    try:
        root = target.resolve()
    except FileNotFoundError as exc:
        raise manifest.ManifestError(f"target path does not exist: {terminal_text(target)}") from exc
    except (OSError, RuntimeError) as exc:
        raise manifest.ManifestError(f"cannot access target path {terminal_text(target)}: {terminal_text(exc)}") from exc
    try:
        mode = root.stat().st_mode
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise manifest.ManifestError(f"target path does not exist: {terminal_text(root)}") from exc
    except OSError as exc:
        raise manifest.ManifestError(f"cannot access target path {terminal_text(root)}: {terminal_text(exc)}") from exc
    if not stat.S_ISDIR(mode):
        raise manifest.ManifestError(f"target path does not exist: {terminal_text(root)}")

    parent = _nearest_parent_manifest(root)
    if parent is not None:
        raise manifest.ManifestError(f"already inside project at {terminal_text(parent)}; nested projects unsupported")

    agents = _init_agents(args)
    raw_alias = args.alias or root.name
    alias = project_resolver.clean_alias(raw_alias)
    if args.alias is not None:
        if not alias:
            raise manifest.ManifestError("--alias must contain at least one alphanumeric character")
        alias_err = _project_alias_error(alias)
        if alias_err is not None:
            code, detail = alias_err
            raise ValueError(f"{code}: {detail}")
    else:
        alias = _derive_safe_project_alias(alias)

    if not _is_inside_git_worktree(root):
        raise manifest.ManifestError("A git repository is required for csk init")
    with ProjectLock(config.config_path().parent, root):
        loaded = manifest.load_manifest(root)
        if loaded is not None:
            skillfile_deprecations.require_writable({
                "mcp_servers": loaded.mcp_servers,
                **({"ignore_mode": loaded.ignore_mode} if loaded.ignore_mode is not None else {}),
            })
        ignore_mode = gitignore_gate.effective_mode(root, loaded.ignore_mode if loaded else None)
        entries = adapters.all_gitignore_entries() + [dev_substitutions.DEV_MANIFEST_NAME]
        if ignore_mode == "gitignore":
            gitignore_gate.append_entries(root / ".gitignore", entries)
        else:
            gitignore_gate.ensure_ignored(root, entries, fix=True, mode=ignore_mode)
        manifest.ensure_project_manifest(root, alias=alias, agents=agents)
    print(f"Initialized CocoaSkill project at {terminal_text(root)}")
    return EXIT_OK


def _cmd_config_show() -> int:
    path = config.config_path()
    print(f"Config path: {terminal_text(path)}")
    try:
        config_cmd._check_parent_safe(path)
    except config.ConfigError:
        print(
            f"config_path_unsafe: config directory must not be a symlink: {terminal_text(path.parent)}",
            file=sys.stderr,
        )
        return EXIT_POLICY
    try:
        content = protocol_json.read_bytes(path, follow_symlinks=False).decode("utf-8")
        content = content.replace("\r\n", "\n").replace("\r", "\n")
    except FileNotFoundError:
        try:
            missing = config.config_file_missing(path)
        except config.ConfigError as exc:
            if "dangling" in str(exc):
                print(f"config_path_unsafe: {terminal_text(exc)}", file=sys.stderr)
                return EXIT_POLICY
            print(f"error: {terminal_text(exc)}", file=sys.stderr)
            return EXIT_CONFIG
        if not missing:
            raise config.ConfigError(f"Global config changed during read: {terminal_text(path)}")
        cfg = config.default_config(path)
        status.warn_permissive_posture(cfg)
        print("Config does not exist; using in-memory defaults")
        print(terminal_document(json.dumps(config.validate_config(cfg), indent=2)))
    except (OSError, UnicodeDecodeError) as exc:
        if isinstance(exc, OSError) and exc.errno == errno.ELOOP and exc.strerror == "linked file refused":
            print(
                f"config_path_unsafe: config path must not be a symlink: {terminal_text(path)}",
                file=sys.stderr,
            )
            return EXIT_POLICY
        print(f"error: cannot read config at {terminal_text(path)}: {terminal_text(exc)}", file=sys.stderr)
        return EXIT_CONFIG
    else:
        print(terminal_document(content), end="")
        try:
            document = protocol_json.loads(content)
        except protocol_json.ProtocolJSONError:
            return EXIT_OK
        if isinstance(document, dict):
            try:
                cfg = config.validate_effective_config(document, path, quiet=True)
            except config.ConfigError as error:
                # The user can inspect a damaged machine file. A valid machine
                # file still exposes a failure in the system policy.
                try:
                    config.parse_config(document, path)
                except config.ConfigError:
                    return EXIT_OK
                raise error
            status.warn_permissive_posture(cfg)
    return EXIT_OK


def _cmd_config_build_ssh(args: argparse.Namespace) -> int:
    if args.build_ssh_command == "doctor":
        config_status = None
        try:
            cfg = config.load_config(quiet=True)
            rules = cfg.build_ssh
            if cfg.user_file_was_missing:
                config_status = "Config: using effective defaults (optional machine config is absent)"
        except (config.ConfigError, OSError, RuntimeError):
            rules = ()
            config_status = "Config: unavailable or invalid; inspecting explicit options and environment only"
        print(build_ssh.doctor(
            rules, args.scope, identity=args.identity, agent=args.agent,
            all_os=args.all_os, config_status=config_status,
        ))
        return EXIT_OK
    if args.build_ssh_command == "remove":
        try:
            cfg = config.load_config()
        except config.ConfigError as load_exc:
            repaired, remaining_warning = config.repair_remove_build_scope(
                "build_ssh", args.scope
            )
            if not repaired:
                raise load_exc
            print(f"Removed build-ssh scope {terminal_text(args.scope)}")
            if remaining_warning:
                print(f"warning: {terminal_text(remaining_warning)}", file=sys.stderr)
            return EXIT_OK
        remaining = tuple(
            rule for rule in cfg.build_ssh if rule.scope != args.scope
        )
        if len(remaining) == len(cfg.build_ssh):
            print(f"invalid_argument: No build-ssh scope {terminal_text(args.scope)!r}", file=sys.stderr)
            return EXIT_CONFIG
        config.save_config(replace(cfg, build_ssh=remaining))
        print(f"Removed build-ssh scope {terminal_text(args.scope)}")
        return EXIT_OK
    cfg = config.load_config()
    if args.build_ssh_command == "list":
        if not cfg.build_ssh:
            print("No build-ssh scopes configured")
            return EXIT_OK
        for rule in sorted(cfg.build_ssh, key=lambda item: item.scope):
            parts = []
            if rule.agent is not None:
                parts.append(f"agent={rule.agent}")
            if rule.identity is not None:
                parts.append(f"identity={rule.identity}")
            if rule.known_hosts is not None:
                parts.append(f"known_hosts={rule.known_hosts}")
            print(f"{terminal_text(rule.scope)}: " + terminal_text(" ".join(parts)))
        return EXIT_OK
    # add
    if args.agent is None and args.identity is None:
        print(
            "invalid_argument: build-ssh add requires at least one of --agent or --identity",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    try:
        build_ssh.validate_scope(args.scope)
        rule = build_ssh.BuildSSHRule(
            scope=args.scope,
            agent=args.agent,
            identity=args.identity,
            known_hosts=args.known_hosts,
        )
        build_ssh.parse_rules(build_ssh.serialize_rules((rule,)))
        others = tuple(r for r in cfg.build_ssh if r.scope != args.scope)
        config.save_config(replace(cfg, build_ssh=others + (rule,)))
    except (build_ssh.BuildSSHError, config.ConfigError) as exc:
        print(format_error_line(exc, "config_invalid"), file=sys.stderr)
        return EXIT_CONFIG
    print(f"Configured build-ssh scope {terminal_text(args.scope)}")
    return EXIT_OK


def _remove_build_https_scope_token(scope: str) -> bool:
    # "git credential reject" exits 0 whether or not an entry existed, so
    # callers only claim a token removal after a read proved one.
    try:
        build_ssh.validate_scope(scope)
    except build_ssh.BuildSSHError:
        return False
    host = build_https.scope_host(scope)
    home = build_https.resolve_operator_home()
    had_token = (
        build_https.read_namespaced_token(scope, host, git=resolve_tool("git"), home=home)
        is not None
    )
    build_https.delete_namespaced_token(scope, host, git=resolve_tool("git"), home=home)
    return had_token


def _cmd_config_build_https(args: argparse.Namespace) -> int:
    if args.build_https_command == "remove":
        try:
            cfg = config.load_config()
        except config.ConfigError as load_exc:
            repaired, remaining_warning = config.repair_remove_build_scope(
                "build_https", args.scope
            )
            if not repaired:
                raise load_exc
            had_token = _remove_build_https_scope_token(args.scope)
            if had_token:
                print(f"Removed build-https scope {terminal_text(args.scope)} and its stored token")
            else:
                print(f"Removed build-https scope {terminal_text(args.scope)}")
            if remaining_warning:
                print(f"warning: {terminal_text(remaining_warning)}", file=sys.stderr)
            return EXIT_OK
        remaining = tuple(
            rule for rule in cfg.build_https if rule.scope != args.scope
        )
        if len(remaining) == len(cfg.build_https):
            print(f"invalid_argument: No build-https scope {terminal_text(args.scope)!r}", file=sys.stderr)
            return EXIT_CONFIG
        config.save_config(replace(cfg, build_https=remaining))
        had_token = _remove_build_https_scope_token(args.scope)
        if had_token:
            print(f"Removed build-https scope {terminal_text(args.scope)} and its stored token")
        else:
            print(f"Removed build-https scope {terminal_text(args.scope)}")
        return EXIT_OK
    cfg = config.load_config()
    if args.build_https_command == "list":
        if not cfg.build_https:
            print("No build-https scopes configured")
            return EXIT_OK
        for rule in sorted(cfg.build_https, key=lambda item: item.scope):
            parts = []
            if rule.token is not None:
                parts.append(f"token={rule.token}")
            if rule.token_env is not None:
                parts.append(f"token_env={rule.token_env}")
            parts.append(f"username={rule.username}")
            if rule.token == "keyring":
                stored = build_https.read_namespaced_token(
                    rule.scope,
                    build_https.scope_host(rule.scope),
                    git=resolve_tool("git"),
                    home=build_https.resolve_operator_home(),
                )
                parts.append("stored=yes" if stored else "stored=NO")
            print(f"{terminal_text(rule.scope)}: " + terminal_text(" ".join(parts)))
        return EXIT_OK
    if args.build_https_command == "login":
        import getpass

        try:
            build_ssh.validate_scope(args.scope)
            rule = build_https.BuildHTTPSRule(
                scope=args.scope,
                token="keyring",
                username=args.username or "token",
            )
            others = tuple(r for r in cfg.build_https if r.scope != args.scope)
            updated = replace(cfg, build_https=others + (rule,))
            config.validate_config(updated)
        except (build_ssh.BuildSSHError, build_https.BuildHTTPSError, config.ConfigError) as exc:
            print(format_error_line(exc, "config_invalid"), file=sys.stderr)
            return EXIT_CONFIG
        if sys.stdin.isatty():
            if is_non_interactive(args, stdin=sys.stdin, stdout=sys.stdout):
                print(
                    "non_interactive_required: supply token via stdin or use --token-env/--token-source",
                    file=sys.stderr,
                )
                return EXIT_USAGE
            token = getpass.getpass("Personal access token (hidden): ").strip()
        else:
            token = sys.stdin.readline().strip()
        if not token:
            print("invalid_argument: No token supplied", file=sys.stderr)
            return EXIT_CONFIG
        try:
            build_https.store_namespaced_token(
                args.scope,
                build_https.scope_host(args.scope),
                token,
                git=resolve_tool("git"),
                home=build_https.resolve_operator_home(),
            )
            config.save_config(updated)
        except (build_https.BuildHTTPSError, config.ConfigError) as exc:
            print(format_error_line(exc, "config_invalid"), file=sys.stderr)
            return EXIT_CONFIG
        print(f"Stored a token for {terminal_text(args.scope)} through your Git credential helper")
        return EXIT_OK
    # add
    if (args.token_source is None) == (args.token_env is None):
        print(
            "invalid_argument: build-https add requires exactly one of --token-source or --token-env",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    try:
        build_ssh.validate_scope(args.scope)
        rule = build_https.BuildHTTPSRule(
            scope=args.scope,
            token=args.token_source,
            token_env=args.token_env,
            username=args.username or "token",
        )
        build_https.parse_rules(build_https.serialize_rules((rule,)))
        others = tuple(r for r in cfg.build_https if r.scope != args.scope)
        config.save_config(replace(cfg, build_https=others + (rule,)))
    except (build_ssh.BuildSSHError, build_https.BuildHTTPSError, config.ConfigError) as exc:
        print(format_error_line(exc, "config_invalid"), file=sys.stderr)
        return EXIT_CONFIG
    print(f"Configured build-https scope {terminal_text(args.scope)}")
    return EXIT_OK


def _cmd_recover(args: argparse.Namespace) -> int:
    from .locking import ManagerHomeLock

    home = config.config_path().parent
    rollback_id: str | None = getattr(args, "rollback", None)
    dry_run = bool(getattr(args, "dry_run", False))
    json_out = bool(getattr(args, "json", False))

    if rollback_id is not None and (not identifiers.is_valid_identifier(rollback_id) or ".." in rollback_id):
        print(f"transaction_unknown: no pending transaction {terminal_text(rollback_id)}", file=sys.stderr)
        return EXIT_USAGE

    if dry_run:
        engine = transactions.TransactionEngine(home)
        pending = engine.pending_transaction_ids()
        if rollback_id is not None and rollback_id not in pending:
            print(f"transaction_unknown: no pending transaction {terminal_text(rollback_id)}", file=sys.stderr)
            return EXIT_USAGE
        payload = {
            "dry_run": True,
            "rollback": rollback_id,
            "pending_transactions": pending,
            "action": (
                f"would-rollback:{rollback_id}"
                if rollback_id is not None
                else ("would-recover" if pending else "none")
            ),
        }
        if json_out:
            print(json.dumps(payload, sort_keys=True))
        elif rollback_id is not None:
            print(f"dry-run: would roll back transaction {terminal_text(rollback_id)}")
        elif pending:
            print(f"dry-run: pending transaction(s): {terminal_text(', '.join(pending))}")
        else:
            print("dry-run: no pending recovery journals.")
        return EXIT_OK

    if rollback_id is None:
        engine = transactions.TransactionEngine(
            home,
            pre_commit_hook=mcp_project.recheck_commit,
            pre_write_hook=source_publish.make_publication_hook(),
        )
        pending = engine.pending_transaction_ids()
        if not pending:
            if json_out:
                print(json.dumps({"recovered": [], "pending_transactions": []}, sort_keys=True))
            else:
                print("No pending recovery journals.")
            return EXIT_OK
        try:
            with ManagerHomeLock(home) as lock:
                engine.recover(lock)
        except transactions.TransactionError as exc:
            exit_code, default_code = classify_exception(exc)
            print(format_error_line(exc, default_code), file=sys.stderr)
            return exit_code
        if json_out:
            print(json.dumps({"recovered": pending, "pending_transactions": []}, sort_keys=True))
        else:
            print(f"Recovered {len(pending)} transaction(s): {terminal_text(', '.join(pending))}")
        return EXIT_OK

    try:
        pending = transactions.TransactionEngine(home).pending_transaction_ids()
    except transactions.TransactionError as exc:
        exit_code, default_code = classify_exception(exc)
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    if rollback_id not in pending:
        print(f"transaction_unknown: no pending transaction {terminal_text(rollback_id)}", file=sys.stderr)
        return EXIT_USAGE

    try:
        with ManagerHomeLock(home) as lock:
            engine = transactions.TransactionEngine(home, pre_write_hook=source_publish.make_publication_hook())
            if rollback_id not in engine.pending_transaction_ids():
                print(f"transaction_unknown: no pending transaction {terminal_text(rollback_id)}", file=sys.stderr)
                return EXIT_USAGE
            outcome = engine.rollback(lock, rollback_id)
    except transactions.TransactionError as exc:
        exit_code, default_code = classify_exception(exc)
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    for project, common in outcome.missing_projects:
        print(terminal_text(
            f"warning: transaction {rollback_id}: discarded the journal part for missing project "
            f"{project} (Git common directory {common}) without inspecting or changing it. "
            "If the project still exists elsewhere, its files may hold published or partial bytes and "
            f"{transactions.sidecar_pattern(rollback_id)} sidecars with its original bytes may remain there."
        ), file=sys.stderr)
    if json_out:
        print(json.dumps({
            "rollback": rollback_id,
            "committed": outcome.committed,
            "missing_projects": [[str(p), str(c)] for p, c in outcome.missing_projects],
        }, sort_keys=True))
        return EXIT_OK
    if outcome.committed:
        print("Installation was already committed; cleanup finished.")
        return EXIT_OK
    print("Unfinished installation rolled back; rerun csk install to review a fresh plan.")
    print("Empty directories may remain; previous directory modes are not restored "
          "and may remain more restrictive. Rollback does not widen directory permissions.")
    return EXIT_OK


def _project_alias_error(alias: str) -> tuple[str, str] | None:
    if not identifiers.is_valid_identifier(alias):
        return (
            "project_alias_invalid",
            f"refusing to add project {terminal_text(alias)!r}: alias must be a portable identifier",
        )
    lower = alias.lower()
    if (
        lower in _RESERVED_PROJECT_ALIASES
        or lower.startswith(("proj-", "ses-"))
        or _UUID_RE.fullmatch(alias) is not None
    ):
        return (
            "project_alias_reserved",
            f"refusing to add project {terminal_text(alias)!r}: alias is reserved",
        )
    return None


def _derive_safe_project_alias(alias: str) -> str:
    if not alias:
        return "repo"
    if _project_alias_error(alias) is None:
        return alias
    trimmed = alias[:123].rstrip(".-")
    for candidate in (
        f"{alias}-repo",
        f"repo-{alias}",
        f"{trimmed}-repo" if trimmed else "",
        f"repo-{trimmed}" if trimmed else "",
        "repo",
    ):
        if candidate and _project_alias_error(candidate) is None:
            return candidate
    return "repo"


def _cmd_project_remove(alias: str) -> int:
    cfg = config.load_config()
    updated = config.remove_project(cfg, alias)
    with GlobalLock(cfg.path.parent):
        config.save_config(updated)
    print(f"Removed project {terminal_text(alias)}")
    return EXIT_OK


def _cmd_project_set(args: argparse.Namespace) -> int:
    from copy import deepcopy
    from . import agent_config, launch_defaults

    alias: str = args.alias
    profile_arg: str | None = args.profile
    harness_arg: str | None = args.harness
    gateway_arg: str | None = args.gateway
    backend_arg: str | None = args.backend
    if profile_arg is None and harness_arg is None and gateway_arg is None and backend_arg is None:
        raise ValueError(
            "usage: project set requires at least one of --profile, --harness, --gateway, or --backend"
        )

    new_profile: str | None = None
    if profile_arg is not None and profile_arg != "inherit":
        if not identifiers.is_valid_identifier(profile_arg):
            raise ValueError("project_binding_invalid: --profile must be a portable identifier or 'inherit'")
        new_profile = profile_arg

    new_harness: str | None = None
    if harness_arg is not None and harness_arg != "inherit":
        new_harness = launch_defaults.normalize_harness_id(harness_arg)

    new_gateway: str | None = None
    if gateway_arg is not None and gateway_arg != "inherit":
        if gateway_arg != "direct" and not identifiers.is_valid_identifier(gateway_arg):
            raise ValueError("project_binding_invalid: --gateway must be a portable identifier, 'direct', or 'inherit'")
        new_gateway = gateway_arg

    new_backend: str | None = None
    if backend_arg is not None and backend_arg != "inherit":
        if (
            not backend_arg.startswith("local:")
            or not identifiers.is_valid_identifier(backend_arg.removeprefix("local:"))
        ):
            raise ValueError("project_binding_invalid: --backend must match 'local:<id>' or 'inherit'")
        new_backend = backend_arg

    path = config.config_path()
    config_cmd._check_path_safe(path)

    def _build_project_set_doc() -> tuple[bytes, int, dict[str, Any]]:
        existing_raw = config_cmd._read_raw_bytes(path)
        if existing_raw is None:
            raise ValueError(f"project_unknown: Unknown project alias: {terminal_text(alias)}")
        existing = protocol_json.loads(existing_raw)
        if not isinstance(existing, dict):
            raise config.ConfigError(f"Global config must be a JSON object: {terminal_text(path)}")
        document = deepcopy(existing)
        projects_raw = document.get("projects")
        if not isinstance(projects_raw, dict) or alias not in projects_raw:
            raise ValueError(f"project_unknown: Unknown project alias: {terminal_text(alias)}")
        entry = projects_raw[alias]
        if not isinstance(entry, dict):
            raise config.ConfigError(f"Project {terminal_text(alias)!r} config must be an object")
        previous_schema = int(document.get("schema_version", 1))
        if profile_arg is not None:
            if new_profile is None:
                entry.pop("default_profile", None)
            else:
                entry["default_profile"] = new_profile
        if harness_arg is not None:
            if new_harness is None:
                entry.pop("default_harness", None)
            else:
                entry["default_harness"] = new_harness
        if gateway_arg is not None:
            if new_gateway is None:
                entry.pop("gateway", None)
            else:
                entry["gateway"] = new_gateway
                entry.pop("backend", None)
        if backend_arg is not None:
            if new_backend is None:
                entry.pop("backend", None)
            else:
                entry["backend"] = new_backend
                entry.pop("gateway", None)
        has_v10_binding = any(
            k in entry for k in ("default_profile", "default_harness", "gateway", "backend")
        )
        if has_v10_binding:
            document["schema_version"] = max(previous_schema, 10)
        config.parse_config(document, path)
        config.validate_effective_config(document, path, quiet=True)
        return existing_raw, previous_schema, document

    # Pre-validate before taking GlobalLock so refused calls create no .lock.
    _build_project_set_doc()
    with GlobalLock(path.parent):
        config_cmd._check_path_safe(path)
        existing_raw, previous_schema, document = _build_project_set_doc()
        new_schema = int(document.get("schema_version", 1))
        if new_schema > previous_schema:
            agent_config._backup(path, existing_raw, previous_schema=previous_schema)
        config._write_json_atomic(path, document)
    print(f"Updated project {terminal_text(alias)}")
    return EXIT_OK


def _cmd_project_add(alias: str, path: Path) -> int:
    from . import skillfile_deprecations

    alias_problem = _project_alias_error(alias)
    if alias_problem is not None:
        err_code, err_msg = alias_problem
        print(f"{err_code}: {err_msg}", file=sys.stderr)
        return EXIT_USAGE
    cfg = config.load_config()
    home = cfg.path.parent
    try:
        project_root = path.expanduser().resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise manifest.ManifestError(f"project path does not exist: {terminal_text(path)}") from exc
    except (OSError, RuntimeError) as exc:
        raise manifest.ManifestError(f"Cannot access project path {terminal_text(path)}: {terminal_text(exc)}") from exc
    if dispatch.manager_home_inside_root(home, project_root):
        print(
            f"project_path_unsafe: cannot register project {terminal_text(alias)}: the manager home "
            f"{terminal_text(home)} is inside {terminal_text(path)}; use a manager home outside every "
            f"checkout",
            file=sys.stderr,
        )
        return EXIT_POLICY
    updated = config.add_project(cfg, alias, project_root)
    config.validate_config(updated)
    skillfile_deprecations.check_path(project_root / "Skillfile.json")
    manifest.ensure_project_manifest(project_root, alias=alias, agents=cfg.default_agents)
    config.save_config(updated)
    registered = updated.projects[alias]
    # POSIX-only slice: Windows registers config without a dispatch scope
    # (Windows launchers are a separate task).
    if dispatch.publish_supported():
        with GlobalLock(home):
            try:
                _scope_generation, scope_warnings = dispatch.publish_empty_scope(
                    home,
                    canonical_root=dispatch.canonical_root_for_project(
                        registered.path
                    ),
                    project_alias=registered.project_alias or alias,
                    checkout_alias=registered.checkout_alias,
                )
            except (dispatch.DispatchPublishError, OSError) as exc:
                print(
                    f"dispatch_scope_failed: project {terminal_text(alias)} was registered but its dispatch "
                    f"scope failed: {terminal_text(exc)}",
                    file=sys.stderr,
                )
                return EXIT_IO
            for warning in scope_warnings:
                print(f"warning: {terminal_text(warning)}", file=sys.stderr)
    print(f"Added project {terminal_text(alias)}: {terminal_text(path)}")
    return EXIT_OK


def _cmd_skill_check(args: argparse.Namespace) -> int:
    skill_dir = Path(args.path).expanduser()
    if not skill_dir.is_absolute():
        skill_dir = Path.cwd() / skill_dir
    skill_dir = skill_dir.resolve()
    issues = skillcheck.validate_skill(
        skill_dir,
        locale_value=args.locale,
        network=bool(getattr(args, "network", False)),
        check_contacts=True,
    )
    if args.json_output:
        print(json.dumps([skillcheck.issue_to_dict(issue) for issue in issues], ensure_ascii=False, indent=2))
    else:
        if not issues:
            print(f"{terminal_text(skill_dir)}: ok")
        for issue in issues:
            print(skillcheck.format_issue(issue))
        if not getattr(args, "network", False) and skillcheck.has_http_repository_urls(skill_dir):
            print(
                "note: HTTP(S) dependency URLs were not probed for redirects; "
                "run 'csk skill check --network' to verify them against their servers"
            )
    return EXIT_PARTIAL_FAIL if skillcheck.has_errors(issues) else EXIT_OK


def _cmd_dispatch(args: argparse.Namespace) -> int:
    """Dispatch setup and recovery, both under the manager lock."""
    if args.dispatch_command == "recover":
        return _cmd_dispatch_recover(args)
    if args.dispatch_command != "setup":
        print("invalid_argument: unknown dispatch command", file=sys.stderr)
        return EXIT_USAGE
    csk_home = config.config_path().parent
    try:
        with GlobalLock(csk_home):
            dispatch.recover_launchers(csk_home)
    except (dispatch.DispatchPublishError, OSError, LockError, transactions.TransactionError) as exc:
        exit_code, default_code = classify_exception(exc)
        if isinstance(exc, dispatch.DispatchPublishError):
            exit_code, default_code = EXIT_POLICY, "dispatch_publish_failed"
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    shims = dispatch.shims_dir(csk_home)
    shell = shell_init.detect_shell() if args.shell == "auto" else args.shell
    try:
        snippet = dispatch.setup_snippet(shims, shell=shell)
    except dispatch.DispatchPublishError as exc:
        print(format_error_line(exc, "dispatch_publish_failed"), file=sys.stderr)
        return EXIT_POLICY
    print(f"Dispatch shims: {terminal_text(shims)}")
    if not args.install:
        print("Append this directory to your PATH (idempotent):")
        print(snippet, end="")
        return EXIT_OK
    rc_path = (
        Path(args.rc_path).expanduser()
        if args.rc_path
        else dispatch.default_rc_path(shell)
    )
    if rc_path is None:
        print(
            "invalid_argument: dispatch setup --install needs --rc-path for this shell",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        changed = dispatch.install_setup_snippet(rc_path, snippet)
    except (dispatch.DispatchPublishError, OSError) as exc:
        exit_code, default_code = classify_exception(exc)
        if isinstance(exc, dispatch.DispatchPublishError):
            exit_code, default_code = EXIT_POLICY, "dispatch_publish_failed"
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    if changed:
        print(f"Installed dispatch PATH entry in {terminal_text(rc_path)}")
    else:
        print(f"Dispatch PATH entry already present in {terminal_text(rc_path)}")
    return EXIT_OK


def _cmd_dispatch_recover(args: argparse.Namespace) -> int:
    """Restore the last readable dispatch generation explicitly."""
    csk_home = config.config_path().parent
    try:
        with GlobalLock(csk_home):
            message = dispatch.recover_registry(
                csk_home, reset=bool(getattr(args, "reset", False))
            )
    except (dispatch.DispatchPublishError, OSError, LockError, transactions.TransactionError) as exc:
        exit_code, default_code = classify_exception(exc)
        if isinstance(exc, dispatch.DispatchPublishError):
            exit_code, default_code = EXIT_POLICY, "dispatch_publish_failed"
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
    print(message)
    return EXIT_OK


def _cmd_check(cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    """Validate Skillfiles without installing."""

    if getattr(args, "network", False) and not getattr(args, "canonical_urls", False):
        print("invalid_argument: --network requires --canonical-urls", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "canonical_urls", False):
        return _cmd_check_canonical_urls(cfg, args)
    cfg, alias = _cfg_and_alias_for_target(cfg, args)
    projects = _select_check_projects(cfg, alias)
    # Pass 1 validates structure only: a malformed Skillfile refuses
    # before the machine policy is even read, let alone planned.
    loaded_manifests: list[
        tuple[config.ProjectConfig, manifest.ProjectManifest | None]
    ] = []
    failed = False
    for project in projects:
        try:
            loaded = manifest.load_manifest(project.path)
            if loaded is not None and loaded.schema_version == 3:
                parsed_mcp = mcp_declarations.parse_mcp_servers(
                    loaded.mcp_servers,
                    invocation_scope="project",
                    allow_deprecated=True,
                    target_agents=loaded.agents or project.agents or cfg.default_agents,
                )
                mcp_command_resolution.validate_windows_batch_commands(parsed_mcp, windows=sys.platform == "win32")
                mcp_command_resolution.validate_host_commands(parsed_mcp, cwd=project.path)
                mcp_declarations.resolve_launchers(parsed_mcp)
        except (
            source_errors.SourceError,
            manifest.ManifestError,
            mcp_declarations.McpDeclarationError,
            OSError,
        ) as exc:
            _print_check_failure(exc)
            failed = True
            continue
        loaded_manifests.append((project, loaded))
    needs_policy = any(
        item is not None and item.schema_version in (2, 3)
        for _, item in loaded_manifests
    )
    policy: repository_policy.RepositoryPolicy | None = None
    if needs_policy:
        try:
            policy = config.load_source_policy(
                config.source_policy_path(cfg.path), reader_revision=2
            )
        except repository_policy.RepositoryPolicyError as exc:
            _print_check_failure(exc)
            return EXIT_PARTIAL_FAIL
    # Pass 2 plans network sources and verifies locks. Everything here
    # is read-only and network-free; traversal and acquisition stay
    # install's job.
    for project, item in loaded_manifests:
        if item is None:
            print(f"{terminal_text(project.alias)}: Skillfile.json missing")
            failed = True
            continue
        if item.schema_version == 1:
            print(
                f"{terminal_text(project.alias)}: schema_version 1 valid "
                f"({terminal_text(len(item.skills))} skills)"
            )
            continue
        try:
            _verify_schema2_project(project, item, policy)
        except (
            source_errors.SourceError,
            repository_policy.RepositoryPolicyError,
        ) as exc:
            _print_check_failure(exc)
            failed = True
            continue
    return EXIT_PARTIAL_FAIL if failed else EXIT_OK


def _cmd_check_canonical_urls(cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    """CI lint for the canonical-URL rule; see 'Canonical source URLs' in the docs."""

    from . import canonical_urls

    # With no registered project, --all still checks the global Skillfile.
    global_only = bool(
        getattr(args, "all", False) and getattr(args, "target", None) is None and not cfg.projects
    )
    alias: str | None = None
    if not global_only:
        cfg, alias = _cfg_and_alias_for_target(cfg, args)
    root = None if alias is None else canonical_urls.project_root_id(cfg.projects[alias].path)
    if alias is not None:
        target = manifest.load_manifest(cfg.projects[alias].path)
        if target is not None and target.schema_version != 1:
            print(
                f"note: {terminal_text(alias)} uses schema_version {target.schema_version}: its sources are "
                "acquired per project, not as shared skills_root clones; the canonical-URL rule covers schema 1 "
                "declarations"
            )
    report = source_update.canonical_url_report(cfg, root=root)
    if global_only and not report.roots and not report.unreadable:
        # No global Skillfile either: the usual "no registered projects" error.
        _cfg_and_alias_for_target(cfg, args)
    if global_only:
        scope = "the global Skillfile"
    else:
        scope = "all registered projects" if alias is None else f"project {alias}"
    print(
        f"canonical URLs: {len(report.spellings)} declared spelling(s) of {report.repositories} "
        f"repository(ies) checked for {terminal_text(scope)}"
    )
    failed = False
    for text in report.unreadable:
        failed = True
        print(f"error: cannot read declarations: {terminal_text(text)}", file=sys.stderr)
    for text in report.invalid:
        failed = True
        print(f"error: {terminal_text(text)}", file=sys.stderr)
    for message in report.conflicts:
        failed = True
        print(f"error: {terminal_text(message)}", file=sys.stderr)
    for text in report.not_checked:
        print(f"note: not checked: {terminal_text(text)}")
    if args.network:
        for spelling in sorted(report.spellings):
            if urlsplit(spelling).scheme.lower() not in {"http", "https"}:
                continue
            shown = terminal_text(git_ops.display_url(spelling))
            try:
                probe = git_ops.probe_declared_url(spelling)
            except git_ops.GitError as exc:
                if exc.code is not None:
                    raise
                print(f"warning: not verified {shown!r}: {terminal_text(exc)}")
                continue
            if probe.outcome == "redirect":
                failed = True
                places = "; ".join(report.spellings[spelling])
                print(
                    f"error: {terminal_text(git_ops.redirect_refusal(spelling, probe.canonical))} "
                    f"(declared in: {terminal_text(places)})",
                    file=sys.stderr,
                )
            elif probe.outcome == "unverified":
                print(f"warning: not verified {shown!r}: {terminal_text(probe.detail or 'unknown failure')}")
            else:
                print(f"ok: {shown!r} answers without a redirect")
    return EXIT_PARTIAL_FAIL if failed else EXIT_OK


def _print_check_failure(exc: Exception) -> None:
    rendered = source_diagnostics.format_exception(exc)
    if rendered is None:
        rendered = f"error: {terminal_text(exc)}"
    print(rendered, file=sys.stderr)


def _select_check_projects(
    cfg: config.GlobalConfig, alias: str | None
) -> list[config.ProjectConfig]:
    if alias is None:
        return list(cfg.projects.values())
    project = cfg.projects.get(alias)
    if project is None:
        raise ValueError(f"Unknown project alias: {alias}")
    return [project]


def _verify_schema2_project(
    project: config.ProjectConfig,
    loaded: manifest.ProjectManifest,
    policy: repository_policy.RepositoryPolicy | None,
) -> None:
    """Verify plans and lock for one parsed schema-2 manifest.

    Network plans come from the transport planner (pure: it performs
    no I/O) and lock consistency from the lock reader and validator.
    """

    digest = loaded.manifest_sha256
    if digest is None:
        raise source_errors.SourceError(
            source_errors.CODE_SELECTION_INVALID,
            f"Skillfile {terminal_text(loaded.path)} schema-2 manifest digest is missing",
        )
    has_network_sources = False
    for acquisition in loaded.sources.values():
        if isinstance(acquisition, skillfile_v2.GitSource):
            has_network_sources = True
            source_transport.plan_attempts(
                acquisition.identity, None, policy, declared_url=acquisition.git
            )
        elif isinstance(acquisition, skillfile_v2.RepositorySource):
            has_network_sources = True
            source_transport.plan_attempts(acquisition.repository, None, policy)
    lock = source_publish.read_schema2_lock(project.path)
    if lock is None:
        lock_note = "lock absent"
    else:
        source_lock.validate_lock(lock, current_manifest_sha256=digest)
        lock_note = "lock current"
    if policy is None:
        policy_note = "policy absent"
    else:
        policy_note = f"policy schema {policy.schema_version}"
    acquisition_note = (
        ", network sources planned, not acquired" if has_network_sources else ""
    )
    print(
        f"{terminal_text(project.alias)}: schema_version {terminal_text(loaded.schema_version)} valid "
        f"({terminal_text(len(loaded.sources))} sources, {terminal_text(len(loaded.selectors))} selectors, "
        f"{terminal_text(lock_note)}, {terminal_text(policy_note)}{terminal_text(acquisition_note)})"
    )


def _cmd_update(cfg: config.GlobalConfig) -> int:
    # Planning is local and fails the whole run only when the declarations
    # themselves cannot be read; per-clone refusals never block other clones.
    try:
        plan = source_update.plan_update(cfg)
    except (git_ops.GitError, manifest.ManifestError, hybrid.HybridError, ValueError,
            closure.ClosureError, skillspec.SkillSpecError, source_errors.SourceError, OSError) as exc:
        print(f"update refused: {terminal_document(installer.failure_text(exc))}", file=sys.stderr)
        return EXIT_PARTIAL_FAIL
    sources = [item.source for item in plan if item.action not in {"skipped", "refused"}]
    if sources:
        for warning in installer.update_registry_posture(cfg, sources):
            print(terminal_text(warning), file=sys.stderr)
    failed = False
    for item in plan:
        name = terminal_text(item.source)
        if item.action == "skipped":
            print(f"skipped {name}: {terminal_text(item.detail)}")
            continue
        if item.action == "refused" or item.repo is None:
            failed = True
            print(f"update refused {name}: {terminal_text(item.detail)}", file=sys.stderr)
            continue
        try:
            git_ops.fetch_repo(item.repo, item.endpoint)
        except git_ops.GitError as exc:
            failed = True
            declared = f" (declared in: {'; '.join(item.places)})" if item.places else ""
            print(f"fetch failed {name}: {terminal_text(str(exc) + declared)}", file=sys.stderr)
        else:
            print(f"fetched {name}")
    return EXIT_PARTIAL_FAIL if failed else EXIT_OK


def _cmd_install(cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    if args.fix_gitignore:
        deprecation.warn_once("fix-gitignore")
    options = installer.InstallOptions(
        dry_run=args.dry_run,
        fix_gitignore=args.fix_gitignore,
        strict_tags=args.strict_tags,
        verbose=args.verbose,
        fetch=args.command == "upgrade" and not args.dry_run,
        ssh_identity=getattr(args, "build_ssh_identity", None),
        ssh_agent=getattr(args, "build_ssh_agent", None),
        ssh_known_hosts=getattr(args, "build_ssh_known_hosts", None),
        interactive=not is_non_interactive(args, stdin=sys.stdin, stdout=sys.stdout),
    )
    cfg = _cfg_with_audit_override(cfg, args)
    results = installer.install(cfg, alias=args.alias, options=options)
    failed = False
    for result in results:
        for message in result.messages:
            print(message)
        for row in result.mcp_refusal_rows:
            failed = True
            print(row, file=sys.stderr)
        for error in result.errors:
            failed = True
            print(f"{terminal_text(result.alias)}: {terminal_document(error)}", file=sys.stderr)
        if args.alias is not None and result.status == "skipped":
            # An explicitly requested project that was refused must not look
            # like a successful install to scripts and CI.
            failed = True
            print(f"{terminal_text(result.alias)}: skipped; nothing installed", file=sys.stderr)
    return EXIT_PARTIAL_FAIL if failed else EXIT_OK


def _global_only(args: argparse.Namespace | None) -> list[str] | None:
    selected = getattr(args, "only", None) if args is not None else None
    return list(selected) if selected else None


def _cmd_global_update(
    cfg: config.GlobalConfig,
    args: argparse.Namespace | None = None,
) -> int:
    result = global_install.update(cfg, only=_global_only(args))
    for message in result.messages:
        print(message)
    for error in result.errors:
        print(terminal_document(error), file=sys.stderr)
    return EXIT_PARTIAL_FAIL if result.failed else EXIT_OK


def _cmd_global_install(cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    options = installer.InstallOptions(
        dry_run=getattr(args, "dry_run", False),
        strict_tags=getattr(args, "strict_tags", False),
        verbose=getattr(args, "verbose", False),
        fetch=(
            getattr(args, "global_command", None) == "upgrade"
            and not getattr(args, "dry_run", False)
        ),
        ssh_identity=getattr(args, "build_ssh_identity", None),
        ssh_agent=getattr(args, "build_ssh_agent", None),
        ssh_known_hosts=getattr(args, "build_ssh_known_hosts", None),
        interactive=not is_non_interactive(args, stdin=sys.stdin, stdout=sys.stdout),
    )
    cfg = _cfg_with_audit_override(cfg, args)
    result = global_install.install(cfg, options=options, only=_global_only(args))
    for message in result.messages:
        print(message)
    for error in result.errors:
        print(f"global: {terminal_document(error)}", file=sys.stderr)
    return EXIT_PARTIAL_FAIL if result.failed else EXIT_OK


def _cmd_audit(args: argparse.Namespace) -> int:
    cfg = config.load_config()
    if args.publish:
        return _cmd_audit_publish(cfg, args)
    if args.allow:
        if args.target is not None or args.all or args.global_scope or args.json:
            raise ValueError("--allow cannot be combined with targets, --all, --global, or --json")
        path = audit_trust.pin_content_hash(
            cfg.path.parent,
            args.allow,
            reason=args.reason or "",
            pinned_by=getpass.getuser(),
        )
        status.warn_permissive_posture(cfg)
        print(f"Pinned audit trust for {terminal_text(args.allow.lower())}: {terminal_text(path)}")
        return EXIT_OK
    errors: list[str] = []
    if args.all:
        if args.target is not None or args.global_scope:
            raise ValueError("--all cannot be combined with a project target or --global")
        reports = audit_runner.audit_all(cfg, errors=errors)
    elif args.global_scope:
        if getattr(args, "target", None) is not None or getattr(args, "all", False):
            raise ValueError("--global cannot be combined with a project target or --all")
        reports = audit_runner.audit_global(cfg, errors=errors)
    else:
        cfg, alias = _cfg_and_alias_for_target(cfg, args)
        reports = audit_runner.audit_projects(cfg, alias=alias, errors=errors)

    status.warn_permissive_posture(cfg)
    if args.json:
        payload = audit_pipeline.reports_to_payload(reports)
        if errors:
            payload["errors"] = errors
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(audit_pipeline.render_reports(reports))
    for error in errors:
        print(f"audit_refused: {terminal_document(error)}", file=sys.stderr)
    if errors:
        return EXIT_POLICY
    return EXIT_PARTIAL_FAIL if any(report.decision in {Decision.BLOCK, Decision.REQUIRE_PIN} for report in reports) else EXIT_OK


def _cmd_audit_publish(cfg: config.GlobalConfig, args: argparse.Namespace) -> int:
    if not args.registry:
        raise ValueError("--publish requires --registry")
    token = registry_token(args.token_file)
    try:
        record_json = protocol_json.read_bytes(Path(args.publish))
    except OSError as exc:
        raise OSError(f"cannot read audit record file {terminal_text(args.publish)}: {terminal_text(exc)}") from exc
    registry_url = config.canonical_registry_url(args.registry, field="--registry")
    status.warn_permissive_posture(cfg)
    try:
        response = audit_registry.http_publish_record(registry_url, token, record_json)
    except Exception:
        # HTTP exceptions may embed Authorization headers, even for valid tokens.
        raise OSError("cannot publish audit record: registry request failed") from None
    print(json.dumps(response, sort_keys=True))
    return EXIT_OK


def _cfg_with_audit_override(cfg: config.GlobalConfig, args: argparse.Namespace) -> config.GlobalConfig:
    audit_mode = getattr(args, "audit", None)
    if audit_mode is None:
        return cfg
    return replace(cfg, audit=replace(cfg.audit, enabled=True, mode=audit_mode))


def _project_path_suffix(path: Path) -> str:
    """Render the list-row state of one project path.

    Only a missing path reports " (missing)". An entry that cannot
    be inspected reports " (unreadable)" instead of escaping raw.
    """

    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return " (missing)"
    except OSError:
        return " (unreadable)"
    return ""


def _render_list(cfg: config.GlobalConfig, *, show_paths: bool = False) -> str:
    lines = [f"Config: {terminal_text(cfg.path)}", f"Skills root: {terminal_text(cfg.skills_root)}"]
    for alias, project in cfg.projects.items():
        if show_paths:
            suffix = _project_path_suffix(project.path)
            lines.append(
                f"Project {terminal_text(alias)}: path={terminal_text(project.path)}{terminal_text(suffix)} "
                f"project_alias={terminal_text(project.project_alias or alias)} checkout_alias={terminal_text(project.checkout_alias or alias)}"
            )
        else:
            lines.append(f"Project {terminal_text(alias)}: {terminal_text(project.path)}")
        project_manifest = manifest.load_manifest(project.path)
        if project_manifest is None:
            lines.append("  Skillfile.json missing")
            continue
        if not project_manifest.skills:
            lines.append("  no skills declared")
            continue
        for decl in project_manifest.skills:
            lines.append(f"  {terminal_text(decl.name)} ({terminal_text(decl.ref.kind)} {terminal_text(decl.ref.value)})")
    return "\n".join(lines)


def _prepare_install_target(
    cfg: config.GlobalConfig, args: argparse.Namespace
) -> tuple[config.GlobalConfig, argparse.Namespace]:
    cfg, alias = _cfg_and_alias_for_target(cfg, args)
    args.alias = alias
    return cfg, args


def _cfg_and_alias_for_target(
    cfg: config.GlobalConfig,
    args: argparse.Namespace,
) -> tuple[config.GlobalConfig, str | None]:
    target = getattr(args, "target", None)
    if getattr(args, "all", False):
        if target is not None:
            raise ValueError("--all cannot be combined with a project target")
        if not cfg.projects:
            raise ValueError("no registered projects; use 'csk project add' or run 'csk install' inside a project")
        return cfg, None

    path_target = _path_target_from_args(args)
    if target is not None and path_target is None:
        return cfg, target

    path_target = path_target or Path.cwd()
    try:
        resolved = project_resolver.resolve(
            path_target,
            worktree_alias_pattern=cfg.worktree_alias_pattern,
        )
    except project_resolver.ProjectResolutionError as exc:
        if target is not None:
            raise
        raise project_resolver.ProjectResolutionError(_missing_current_project_message(args.command, path_target, cfg)) from exc
    project_manifest = manifest.load_manifest(resolved.root)
    agents = project_manifest.agents if project_manifest and project_manifest.agents else cfg.default_agents
    updated = config.add_project(
        cfg,
        resolved.checkout_alias,
        resolved.root,
        agents,
        project_alias=resolved.project_alias,
        checkout_alias=resolved.checkout_alias,
    )
    return updated, resolved.checkout_alias


def _resolve_project_root(cfg: config.GlobalConfig, target: str | None) -> Path:
    if target and not _looks_like_path(target) and target in cfg.projects:
        return cfg.projects[target].path
    start = Path(target).expanduser() if target else Path.cwd()
    resolved = project_resolver.resolve(
        start,
        worktree_alias_pattern=cfg.worktree_alias_pattern,
    )
    return resolved.root


def _path_target_from_args(args: argparse.Namespace) -> Path | None:
    target = getattr(args, "target", None)
    if target and _looks_like_path(target):
        return Path(target).expanduser()
    return None


def _looks_like_path(value: str) -> bool:
    return (
        value in {".", "..", "~"}
        or value.startswith(("./", "../", "~/"))
        or Path(value).is_absolute()
    )


def _missing_current_project_message(command: str, start: Path, cfg: config.GlobalConfig) -> str:
    lines = [
        f"no Skillfile.json found at or above {terminal_text(start.resolve())}",
        "  hint: cd to a project root",
        f"  hint: or run 'csk {command} /abs/path/to/project'",
    ]
    if cfg.projects:
        lines.append(f"  hint: or run 'csk {command} --all' for multi-project sync ({len(cfg.projects)} projects configured)")
    return "\n".join(lines)


def _init_agents(args: argparse.Namespace) -> list[str]:
    cfg = config.load_config()
    if args.agents is not None:
        agents = [item.strip() for item in args.agents.split(",") if item.strip()]
        if not agents:
            raise manifest.ManifestError("--agents must contain at least one agent")
        return agents
    return list(cfg.default_agents or config.DEFAULT_AGENTS)


def _nearest_parent_manifest(root: Path) -> Path | None:
    for parent in root.parents:
        try:
            (parent / manifest.MANIFEST_NAME).stat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise manifest.ManifestError(f"Cannot inspect {terminal_text(parent)} for a parent Skillfile: {terminal_text(exc)}") from exc
        return parent
    return None


def _is_inside_git_worktree(root: Path) -> bool:
    proc = git_ops.run_git(
        [resolve_tool("git"), "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        text=True,
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def _render_project_resolution(cfg: config.GlobalConfig, args: argparse.Namespace) -> str:
    path_target = _path_target_from_args(args)
    target = getattr(args, "target", None)
    if path_target is None and target and target in cfg.projects:
        project = cfg.projects[target]
        return _render_configured_project_resolution(project, cfg.worktree_alias_pattern)
    if path_target is None and target and target not in {".", ""}:
        raise ValueError(f"Unknown project alias: {target}")
    resolved = project_resolver.resolve(
        path_target or Path.cwd(),
        worktree_alias_pattern=cfg.worktree_alias_pattern,
    )
    agents: list[str] = []
    project_manifest = manifest.load_manifest(resolved.root)
    if project_manifest:
        agents = project_manifest.agents
    lines = [
        f"project_alias: {terminal_text(resolved.project_alias)}",
        f"checkout_alias: {terminal_text(resolved.checkout_alias)}",
        f"path: {terminal_text(resolved.root)}",
        f"skillfile: {terminal_text(resolved.skillfile)}",
        f"branch: {terminal_text(resolved.branch or '')}",
        f"task_id: {terminal_text(resolved.task_id or '')}",
        f"path_hash: {terminal_text(resolved.path_hash)}",
        "install_paths:",
        f"  skills: {terminal_text(resolved.root / '.agents' / 'skills')}",
        f"  bin: {terminal_text(resolved.root / '.agents' / 'bin')}",
        f"  claude_code: {terminal_text(resolved.root / '.claude' / 'skills')}",
        f"  codex_cli: {terminal_text(resolved.root / '.codex' / 'skills')}",
        f"  cursor: {terminal_text(resolved.root / '.cursor' / 'rules')}",
        f"  gemini: {terminal_text(resolved.root / '.gemini' / 'skills')}",
        f"  opencode: {terminal_text(resolved.root / '.agents' / 'skills')} (native discovery)",
        f"  windsurf: {terminal_text(resolved.root / '.agents' / 'skills')} (native discovery)",
        f"agents: {terminal_text(', '.join(agents or cfg.default_agents))}",
    ]
    return "\n".join(lines)


def _render_configured_project_resolution(project: config.ProjectConfig, worktree_alias_pattern: str) -> str:
    root = project.path
    branch = project_resolver.git_branch(root)
    task_id = project_resolver.task_id_from_branch(branch, worktree_alias_pattern)
    try:
        root.stat()
    except (FileNotFoundError, NotADirectoryError):
        path_hash = ""
    except OSError as exc:
        raise manifest.ManifestError(f"Cannot access project path {terminal_text(root)}: {terminal_text(exc)}") from exc
    else:
        path_hash = project_resolver.stable_path_hash(root)
    return "\n".join(
        [
            f"project_alias: {terminal_text(project.project_alias or project.alias)}",
            f"checkout_alias: {terminal_text(project.checkout_alias or project.alias)}",
            f"path: {terminal_text(root)}",
            f"skillfile: {terminal_text(root / manifest.MANIFEST_NAME)}",
            f"branch: {terminal_text(branch or '')}",
            f"task_id: {terminal_text(task_id or '')}",
            f"path_hash: {terminal_text(path_hash)}",
            "install_paths:",
            f"  skills: {terminal_text(root / '.agents' / 'skills')}",
            f"  bin: {terminal_text(root / '.agents' / 'bin')}",
            f"  claude_code: {terminal_text(root / '.claude' / 'skills')}",
            f"  codex_cli: {terminal_text(root / '.codex' / 'skills')}",
            f"  cursor: {terminal_text(root / '.cursor' / 'rules')}",
            f"  gemini: {terminal_text(root / '.gemini' / 'skills')}",
            f"  opencode: {terminal_text(root / '.agents' / 'skills')} (native discovery)",
            f"  windsurf: {terminal_text(root / '.agents' / 'skills')} (native discovery)",
            f"agents: {terminal_text(', '.join(project.agents))}",
        ]
    )


if __name__ == "__main__":
    raise SystemExit(main())
