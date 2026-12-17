"""Managed agent commands share the native CLI while preserving legacy overview."""
from __future__ import annotations

import argparse
import os
import sys

from . import config
from .exit_codes import EXIT_USAGE, classify_exception, format_error_line
from .gateway_connect import ConnectRelayError
from .gateway_proxy import GatewayProxyError
from .gateway_sidecar import GatewaySidecarError
from .locking import LockError
from .sandbox_runtime import SandboxRuntimeError
from .transactions import TransactionError

ROOT_COMMANDS = ("agents", "profile", "env", "run")
STANDALONE_COMMANDS = ("station", "mail-mcp")
COMMANDS = (*ROOT_COMMANDS, *STANDALONE_COMMANDS)


def _registered_parser(name: str | None) -> argparse.ArgumentParser:
    from .cli import _CskArgumentParser, _attach_non_interactive
    parser = _CskArgumentParser(prog="csk")
    commands = parser.add_subparsers(dest="command", required=True)
    if name in {"profile", None}:
        from .agent_profiles import register_profile
        register_profile(commands)
    if name in {"env", None}:
        from .agent_env import register_env
        register_env(commands)
    if name in {"run", None}:
        from .agent_run import register_run
        register_run(commands)
    if name in {"station", "mail-mcp"} or (name is None and os.name == "posix"):
        from .station import register_station
        register_station(commands)
    if name is None:
        _attach_non_interactive(parser, is_root=True)
        return parser
    child = commands.choices[name]
    child.set_defaults(command=name)
    _attach_non_interactive(child, is_root=True)
    return child


def command_parser(name: str) -> argparse.ArgumentParser:
    if name == "agents":
        from .cli import _CskArgumentParser, _attach_non_interactive
        parser = _CskArgumentParser(prog="csk agents", add_help=False)
        parser.add_argument("-h", "--help", action="store_true", help="Show the managed agent commands.")
        _attach_non_interactive(parser, is_root=True)
        return parser
    return _registered_parser(name)


def _normalize_argv(name: str, argv: list[str]) -> list[str]:
    if name == "profile" and len(argv) >= 4:
        idx = 1
        while idx < len(argv) and argv[idx] == "--non-interactive":
            idx += 1
        if idx < len(argv) and argv[idx] == "compose":
            from .agent_profiles import normalize_compose_args
            return [*argv[: idx + 1], *normalize_compose_args(argv[idx + 1 :])]
    return argv


def dispatch_parsed(args: argparse.Namespace) -> int:
    name = args.command
    if name == "agents":
        _registered_parser(None).print_help()
        return 0
    inspection = name == "profile" and getattr(args, "generation_action", None) == "inspect-draft"
    if os.name != "posix" and not inspection and name in {"profile", "run", "station", "mail-mcp"}:
        code = "station_named_pipe_unsupported" if name in {"station", "mail-mcp"} else "environment_platform_unsupported"
        print(code, file=sys.stderr)
        return EXIT_USAGE
    return int(args.agent_handler(args) or 0)


def main(argv: list[str], *, non_interactive: bool = False) -> int:
    argv = list(argv)
    name = argv[0]
    parser = command_parser(name)
    suffix: list[str] = []
    if name == "run" and "--" in argv:
        index = argv.index("--")
        argv, suffix = argv[:index], argv[index + 1:]
    argv = _normalize_argv(name, argv)
    try:
        args = parser.parse_args(argv[1:])
        if non_interactive:
            args.non_interactive = True
        if name == "run":
            args.native_args = suffix
        return dispatch_parsed(args)
    except SystemExit as exc:
        if exc.code == 2 and argv[:2] == ["env", "lease"] and argv[2:3] and argv[2] in {"acquire", "bind", "release", "break", "list"}:
            from .agent_leases import usage
            usage(argv)
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE
    except (
        ValueError,
        OSError,
        config.ConfigError,
        LockError,
        TransactionError,
        GatewaySidecarError,
        ConnectRelayError,
        GatewayProxyError,
        SandboxRuntimeError,
    ) as exc:
        exit_code, default_code = classify_exception(exc)
        print(format_error_line(exc, default_code), file=sys.stderr)
        return exit_code
