"""Read-only CLI and manifest schema introspection for ``csk schema``."""
from __future__ import annotations

import argparse
from typing import Any

from . import agent_cli, agent_config, agent_env_validation, config, manifest, mcp_settings, skillspec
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


def _all_wire_schemas() -> dict[str, Any]:
    """Collect loose agent_schemas JSON files and packaged environment-wire.zip schemas."""
    loose, _ = agent_config._schemas()
    zipped, _ = agent_env_validation._contracts()
    combined: dict[str, Any] = dict(loose)
    # Index every zipped contract by its canonical family-qualified path (without `.schema.json`
    # and with it) and also expose unambiguous short stems (e.g., manager-config-v5/v6/v9).
    by_stem: dict[str, list[str]] = {}
    for rel in sorted(zipped):
        stem = rel.rsplit("/", 1)[-1].removesuffix(".schema.json")
        by_stem.setdefault(stem, []).append(rel)
    for stem, paths in by_stem.items():
        if stem not in combined and len(paths) == 1:
            combined[stem] = zipped[paths[0]]
    for rel, schema in sorted(zipped.items()):
        short_rel = rel.removesuffix(".schema.json")
        combined.setdefault(short_rel, schema)
    return combined


def _external_command_parsers() -> dict[str, argparse.ArgumentParser]:
    from . import cli

    parsers: dict[str, argparse.ArgumentParser] = {}
    for name, factory in cli.entry_parser_factories().items():
        if not name:
            continue
        parsers[name] = factory()
    parsers["mcp"] = mcp_settings.parser()
    for name in agent_cli.STANDALONE_COMMANDS:
        parsers[name] = agent_cli.command_parser(name)
    return parsers


def _subcommand_names(parser: argparse.ArgumentParser) -> list[str]:
    nested: list[str] = []
    for child_action in parser._actions:
        if isinstance(child_action, argparse._SubParsersAction):
            nested.extend(sorted(child_action.choices.keys()))
    return nested


def list_schemas(root_parser: argparse.ArgumentParser) -> dict[str, Any]:
    """Return all registered CLI commands and supported manifest/wire schemas."""
    wire_schemas = _all_wire_schemas()
    commands: dict[str, list[str]] = {}
    for action in root_parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, child in sorted(action.choices.items()):
                commands[name] = _subcommand_names(child)
    for name, ext_parser in sorted(_external_command_parsers().items()):
        commands.setdefault(name, _subcommand_names(ext_parser))
    return {
        "commands": dict(sorted(commands.items())),
        "manifests": {
            "skillfile": sorted(manifest.SUPPORTED_SCHEMA_VERSIONS) if hasattr(manifest, "SUPPORTED_SCHEMA_VERSIONS") else [1, 2, 3],
            "agent-skill": sorted(skillspec.SUPPORTED_SCHEMA_VERSIONS),
            "config": sorted(config.SUPPORTED_CONFIG_SCHEMA_VERSIONS),
        },
        "wire_schemas": sorted(wire_schemas.keys()),
    }


def show_schema(name: str, root_parser: argparse.ArgumentParser) -> dict[str, Any]:
    """Return one shipped JSON schema or CLI command schema by exact name."""
    wire_schemas = _all_wire_schemas()
    if name in wire_schemas:
        return dict(wire_schemas[name])
    normalized = name.removesuffix(".schema.json")
    if normalized in wire_schemas:
        return dict(wire_schemas[normalized])
    if name.startswith("command:"):
        cmd_name = name.removeprefix("command:")
        for action in root_parser._actions:
            if isinstance(action, argparse._SubParsersAction) and cmd_name in action.choices:
                return _command_tree(action.choices[cmd_name])
        externals = _external_command_parsers()
        if cmd_name in externals:
            return _command_tree(externals[cmd_name])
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
