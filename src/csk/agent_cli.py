"""Managed agent commands share the native CLI while preserving legacy root help."""
from __future__ import annotations

import argparse
import os
import sys

from . import config
from .locking import LockError
from .terminal import terminal_text


def main(argv: list[str]) -> int:
    name = argv[0]
    if os.name != "posix" and name in {"run", "profile"} and "--help" not in argv:
        print("environment_platform_unsupported", file=sys.stderr)
        return 2
    from .cli import _CskArgumentParser
    parser = _CskArgumentParser(prog="csk")
    commands = parser.add_subparsers(dest="command", required=True)
    if name in {"profile", "agents"}:
        from .agent_profiles import register_profile
        register_profile(commands)
    if name in {"env", "agents"}:
        from .agent_env import register_env
        register_env(commands)
    if name in {"run", "agents"}:
        from .agent_run import register_run
        register_run(commands)
    if name in {"station", "mail-mcp", "agents"}:
        if os.name != "posix":
            if name != "agents":
                print("station_named_pipe_unsupported", file=sys.stderr)
                return 2
        else:
            from .station import register_station
            register_station(commands)
    if name == "agents":
        parser.print_help()
        return 0
    suffix = []
    if name == "run" and "--" in argv:
        index = argv.index("--")
        argv, suffix = argv[:index], argv[index+1:]
    try:
        args = parser.parse_args(argv)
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
