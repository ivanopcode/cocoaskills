"""Managed agent commands share the native CLI while preserving legacy root help."""
from __future__ import annotations

import argparse
import os
import sys

from . import config
from .locking import LockError
from .terminal import terminal_text

COMMANDS = ("agents", "profile", "env", "run", "station", "mail-mcp")


def _registered_parser(name: str | None) -> argparse.ArgumentParser:
    from .cli import _CskArgumentParser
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
        return parser
    child = commands.choices[name]
    child.set_defaults(command=name)
    return child


def command_parser(name: str) -> argparse.ArgumentParser:
    if name == "agents":
        from .cli import _CskArgumentParser
        parser = _CskArgumentParser(prog="csk agents", add_help=False)
        parser.add_argument("-h", "--help", action="store_true", help="Show the managed agent commands.")
        return parser
    return _registered_parser(name)


def main(argv: list[str]) -> int:
    name = argv[0]
    parser = command_parser(name)
    suffix = []
    if name == "run" and "--" in argv:
        index = argv.index("--")
        argv, suffix = argv[:index], argv[index+1:]
    try:
        args = parser.parse_args(argv[1:])
        if name == "agents":
            _registered_parser(None).print_help()
            return 0
        inspection = name == "profile" and getattr(args, "generation_action", None) == "inspect-draft"
        if os.name != "posix" and not inspection and name in {"profile", "run", "station", "mail-mcp"}:
            code = "station_named_pipe_unsupported" if name in {"station", "mail-mcp"} else "environment_platform_unsupported"
            print(code, file=sys.stderr)
            return 2
        if name == "run":
            args.native_args = suffix
        return int(args.agent_handler(args) or 0)
    except SystemExit as exc:
        if exc.code == 2 and argv[:2] == ["env", "lease"] and argv[2:3] and argv[2] in {"acquire", "bind", "release", "break", "list"}:
            from .agent_leases import usage
            usage(argv)
        return exc.code if isinstance(exc.code, int) else 2
    except (ValueError, OSError, config.ConfigError, LockError) as exc:
        print("error: " + terminal_text(exc), file=sys.stderr)
        return 2
