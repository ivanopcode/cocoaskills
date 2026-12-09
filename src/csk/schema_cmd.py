"""Read-only CLI and manifest schema introspection for ``csk schema``."""
from __future__ import annotations

import argparse
from typing import Any

from . import agent_config, manifest, skillspec
from .terminal import terminal_text


def _command_tree(parser: argparse.ArgumentParser) -> dict[str, Any]:
    subcommands: dict[str, Any] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, child in sorted(action.choices.items()):
                subcommands[name] = _command_tree(child)
    return {
        "prog": parser.prog,
        "subcommands": subcommands,
    }


def list_schemas(root_parser: argparse.ArgumentParser) -> dict[str, Any]:
    """Return all registered CLI commands and supported manifest/wire schemas."""
    wire_schemas, _ = agent_config._schemas()
    commands: dict[str, list[str]] = {}
    for action in root_parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, child in sorted(action.choices.items()):
                nested: list[str] = []
                for child_action in child._actions:
                    if isinstance(child_action, argparse._SubParsersAction):
                        nested.extend(sorted(child_action.choices.keys()))
                commands[name] = nested
    return {
        "commands": commands,
        "manifests": {
            "skillfile": sorted(manifest.SUPPORTED_SCHEMA_VERSIONS) if hasattr(manifest, "SUPPORTED_SCHEMA_VERSIONS") else [1, 2, 3],
            "agent-skill": sorted(skillspec.SUPPORTED_SCHEMA_VERSIONS),
            "config": [1, 2, 3, 5, 6, 9],
        },
        "wire_schemas": sorted(wire_schemas.keys()),
    }


def show_schema(name: str, root_parser: argparse.ArgumentParser) -> dict[str, Any]:
    """Return one shipped JSON schema or CLI command schema by exact name."""
    wire_schemas, _ = agent_config._schemas()
    if name in wire_schemas:
        return dict(wire_schemas[name])
    if name.startswith("command:"):
        cmd_name = name.removeprefix("command:")
        for action in root_parser._actions:
            if isinstance(action, argparse._SubParsersAction) and cmd_name in action.choices:
                return _command_tree(action.choices[cmd_name])
    raise ValueError("schema_unknown")


def render_schema_list_text(payload: dict[str, Any]) -> str:
    lines = ["Commands:"]
    for cmd, subs in payload["commands"].items():
        if subs:
            lines.append(f"  {terminal_text(cmd)}: {terminal_text(', '.join(subs))}")
        else:
            lines.append(f"  {terminal_text(cmd)}")
    lines.append("Manifest schemas:")
    for kind, versions in payload["manifests"].items():
        lines.append(f"  {terminal_text(kind)}: {', '.join(str(v) for v in versions)}")
    lines.append("Wire schemas:")
    for schema_name in payload["wire_schemas"]:
        lines.append(f"  {terminal_text(schema_name)}")
    return "\n".join(lines)
