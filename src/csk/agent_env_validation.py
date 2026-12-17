"""Inspect a pinned environment wire contract by family and schema name."""
from __future__ import annotations

import argparse
import json
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import protocol_json


@lru_cache
def _contracts() -> tuple[dict[str, Any], Any]:
    from referencing import Registry, Resource
    contracts = {}
    by_id = {}
    with zipfile.ZipFile(Path(__file__).with_name("agent_schemas") / "environment-wire.zip") as archive:
        for path in archive.namelist():
            schema = json.loads(archive.read(path))
            contracts[path] = schema
            by_id[schema["$id"]] = Resource.from_contents(schema)
    return contracts, Registry().with_resources(by_id.items())


@lru_cache
def _validator(schema: str) -> Any:
    from jsonschema import Draft202012Validator  # type: ignore[import-untyped]  # No upstream stubs.
    contracts, registry = _contracts()
    if schema not in contracts:
        raise ValueError("environment_schema_unknown")
    return Draft202012Validator(contracts[schema], registry=registry)


def validate(args: argparse.Namespace) -> int:
    if args.schema.startswith("project-context-leaf1-v1/"):
        from .agent_project_context import verify
        verify(args.schema.partition("/")[2].removesuffix(".schema.json"), args.file)
        return 0
    validator = _validator(args.schema)
    try:
        value = protocol_json.loads(protocol_json.read_bytes(args.file, follow_symlinks=False))
    except (ValueError, protocol_json.ProtocolJSONError) as exc:
        raise ValueError("environment_document_invalid") from exc
    if not validator.is_valid(value):
        raise ValueError("environment_document_invalid")
    try:
        _semantic(args.schema, value)
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
        raise ValueError("environment_document_invalid") from exc
    return 0


def register_validate(actions: Any) -> None:
    cmd = actions.add_parser("validate", help="Check a JSON wire document against one pinned wire schema")
    cmd.add_argument("schema", help="Family-qualified schema, for example v1/launch-env-fragment-v4.schema.json")
    cmd.add_argument("file", type=Path)
    cmd.set_defaults(agent_handler=validate)


def _require(test: object) -> None:
    if not test:
        raise ValueError("environment_document_invalid")


def _normalized(path: str) -> bool:
    from pathlib import PureWindowsPath
    if path.startswith("/"):
        return all(part not in ("", ".", "..") for part in path[1:].split("/"))
    windows = PureWindowsPath(path)
    return windows.is_absolute() and str(windows) == path and ".." not in windows.parts


def _trust_document(row: dict[str, Any]) -> None:
    from datetime import datetime
    from urllib.parse import urlsplit
    path = row["path"]
    _require(_normalized(path) and not any(c in path for c in "*?[]"))
    repo = row.get("repository")
    if repo:
        root = repo["root"]
        _require(_normalized(root) and Path(path).is_relative_to(root))
        source = row.get("binding", {}).get("source_path")
        if source:
            _require(_normalized(source) and Path(source).is_relative_to(root))
        if repo["primary_remote"]:
            url = urlsplit(repo["primary_remote"])
            _require(not url.query and not url.fragment and not url.password and
                     (not url.username or url.username == "git" and url.scheme == "ssh"))
    times = [datetime.fromisoformat(t["time"].replace("Z", "+00:00")) for t in row["state_history"] + [row["state"]]]
    states = [s["status"] for s in row["state_history"] + [row["state"]]]
    _require(times == sorted(times) and states[0] == "active" and "active" not in states[1:])


def _fragment(document: dict[str, Any]) -> None:
    from .agent_env_adapters import PROMPT_CHANNELS, mcp_file
    env = document["environment"]
    if "system_prompt" in document:
        _require(document["system_prompt"]["channels"] == PROMPT_CHANNELS.get(env, []))
    if "mcp" in document:
        section = document["mcp"]
        channel = mcp_file(env, {})[2]
        if env == "codex_cli":
            layer = section["channels"][0]["name"]
            _require(layer in {channel["name"], "curator-mcp"})
            home = document["env"]["CODEX_HOME"].rstrip("/")
            _require(section["path"] == f"{home}/{layer}.config.toml")
            channel = {**channel, "name": layer}
        _require(section["channels"] == [channel] and section["env_names"] == sorted(set(section["env_names"])))
    if env == "muse":
        homes = {s: Path(document["env"]["XDG_" + s.upper() + "_HOME"]) for s in ("config", "data", "state", "cache")}
        _require(len({p.parent for p in homes.values()}) == 1 and all(p.name == s for s, p in homes.items()))
    if env == "antigravity":
        _require(Path(document["home"]["path"]).name != ".gemini")
    if document["fragment"] == "launch-env-fragment-v1" and "path_prepend" in document:
        _require(any(Path(document["path_prepend"]).is_relative_to(Path(p).parent.parent) for p in document["env"].values()))


def _semantic(schema: str, doc: Any) -> None:
    import re
    from .identifiers import is_valid_identifier
    key = Path(schema).name
    if key.startswith("launch-env-fragment-"):
        _fragment(doc)
    elif key.startswith("agent-context-v"):
        mods = [m["path"] for m in doc.get("context", {}).get("modules", [])]
        _require(len(mods) == len(set(mods)))
    elif key.startswith("context-lock-v"):
        if any("state_sha256" in m and not re.fullmatch("[0-9a-f]{64}", m["state_sha256"]) for m in doc["members"]):
            raise ValueError("environment_document_invalid")
        members = [(m["kind"], m["name"]) for m in doc["members"]]
        _require(members == sorted(set(members)))
        names = {name for _, name in members}
        _require(("context", doc["root"]) in members)
        for m in doc["members"]:
            parents = m["required_by"]
            _require(parents == sorted(set(parents)) and not set(parents) - names and m["name"] not in parents)
            if m["name"] == doc["root"]:
                _require(not m["overlay"] and not parents)
    elif key.startswith("agent-environment-marker"):
        labels = [m["name"] for m in doc["members"]]
        _require(len(labels) == len(set(labels)) and doc["profile"]["root"] in labels)
        _require(list(doc["surfaces"]) == sorted(doc["surfaces"]))
        _require(doc.get("seeded_projects", []) == sorted(set(doc.get("seeded_projects", []))))
        for surface in doc["surfaces"].values():
            _require(all(c["path"] in surface["paths"] for c in surface.get("copies", [])))
    elif key == "workspace-trust-record-v1.schema.json":
        _trust_document(doc)
    elif key == "provisioning-origin-v1.schema.json":
        _require(all(_normalized(doc[k]) for k in ("operator_home", "native_root")))
        _require(is_valid_identifier(doc["binding"]["profile"]))
        expected = {"codex_cli":"CODEX_HOME", "claude_code":"CLAUDE_CONFIG_DIR", "pi":"PI_CODING_AGENT_DIR"}.get(doc["adapter"])
        if expected:
            _require(doc["selector"]["name"] == expected)
    elif key == "profile-skill-plan-v1.schema.json":
        _require(all(re.fullmatch(r"[0-9a-f]{64}", node["content_sha256"]) for node in doc["nodes"]))
    elif key.startswith("manager-config-"):
        _require(type(doc["schema_version"]) is int)
        knobs = doc.get("environments", {})
        raw_cred_store = knobs.get("credential_store") if isinstance(knobs, dict) else None
        raw_iso = knobs.get("isolation") if isinstance(knobs, dict) else None
        raw_cred_source = knobs.get("credential_source") if isinstance(knobs, dict) else None
        cred_store_map = raw_cred_store if isinstance(raw_cred_store, dict) else {}
        iso_map = raw_iso if isinstance(raw_iso, dict) else {}
        cred_source_map = raw_cred_source if isinstance(raw_cred_source, dict) else {}
        store_by_fold: dict[str, dict[str, Any]] = {}
        for k, v in cred_store_map.items():
            if isinstance(k, str) and isinstance(v, dict):
                folded_k = k.casefold()
                _require(folded_k not in store_by_fold)
                store_by_fold[folded_k] = v
        iso_by_fold: dict[str, dict[str, Any]] = {}
        for k, v in iso_map.items():
            if isinstance(k, str) and isinstance(v, dict):
                folded_k = k.casefold()
                _require(folded_k not in iso_by_fold)
                iso_by_fold[folded_k] = v
        seen_source_folds: set[str] = set()
        for profile, selectors in cred_source_map.items():
            folded = profile.casefold() if isinstance(profile, str) else ""
            if isinstance(profile, str):
                _require(folded not in seen_source_folds)
                seen_source_folds.add(folded)
            if not isinstance(selectors, dict):
                continue
            for env, selector in selectors.items():
                if isinstance(selector, str) and selector.startswith("node:"):
                    _require(store_by_fold.get(folded, {}).get(env, "native") == "native")
                    _require(iso_by_fold.get(folded, {}).get(env, "isolated") != "shared")
