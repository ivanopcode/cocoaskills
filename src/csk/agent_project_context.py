"""Closed project-context leaf-1 grammar and static mode projection."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any
import unicodedata
from urllib.parse import urlsplit

from . import protocol_json
from .agent_env_validation import _contracts

FAMILY = "project-context-leaf1-v1"
RECORDS = {"registration","item","approval","generation","composition","lease","project-context","command-environment",
           "fragment-members","root-binding","snapshot-manifest","control-receipt","adapter"}
LIMIT = 1024 * 1024


class Invalid(ValueError):
    def __init__(self, gate: str):
        super().__init__("project_context_invalid: " + gate)


def check(condition: object, gate: str) -> None:
    if not condition:
        raise Invalid(gate)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    check(len(pairs) == len(obj), "duplicate-member")
    return obj


def _number(text: str) -> int:
    check(re.fullmatch(r"-?(?:0|[1-9][0-9]{0,15})", text) and text != "-0", "ccj1")
    value = int(text)
    check(abs(value) <= 2**53 - 1, "ccj1")
    return value


def _depth(value: Any, n: int = 0) -> None:
    if isinstance(value, (list, dict)):
        check(n < 16, "record-depth")
        for child in value.values() if isinstance(value, dict) else value:
            _depth(child, n + 1)


def _decode(raw: bytes) -> Any:
    check(len(raw) <= LIMIT, "record-size")
    try:
        val = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_int=_number, parse_float=_number,
                         parse_constant=_number)
        _depth(val)
        protocol_json.canonical_bytes(val)
    except (UnicodeError, json.JSONDecodeError, RecursionError, protocol_json.ProtocolJSONError) as exc:
        raise Invalid("encoding") from exc
    return val


def _anchor(schema: Any) -> Any:
    if isinstance(schema, list):
        return [_anchor(s) for s in schema]
    if not isinstance(schema, dict):
        return schema
    output = {k:_anchor(v) for k,v in schema.items()}
    rx = schema.get("pattern","")
    if isinstance(rx, str) and rx.startswith("^") and rx.endswith("$"):
        output["pattern"] = rx + r"(?![\s\S])"
    return output


@lru_cache
def _registry() -> Any:
    from referencing import Resource
    records, registry = _contracts()
    inherited = [(doc["$id"],Resource.from_contents(_anchor(doc))) for path, doc in records.items()
                 if path.startswith(("v1/","workspace-trust-v1/"))]
    return registry.with_resources(inherited)


@lru_cache
def _schema(kind: str) -> Any:
    from importlib import import_module
    return import_module("jsonschema").Draft202012Validator(_contracts()[0][f"{FAMILY}/{kind}.schema.json"], registry=_registry())


def _strings(value: Any, path: tuple[str,...] = ()) -> None:
    if isinstance(value, str):
        if "server" in path and ("args" in path or path[-1] in ("command","url")):
            return
        max_bytes = 4096 if path[-1:] in (("root",), ("project_root",)) else 240 if path[-1:] == ("path",) else 256
        check(len(value.encode()) <= max_bytes, "string-bytes")
    elif isinstance(value, dict):
        for key, child in value.items():
            _strings(child, (*path, key))
    elif isinstance(value, list):
        for child in value:
            _strings(child, (*path, "[]"))


def _root(raw: str) -> None:
    p = PurePosixPath(raw)
    check(p.is_absolute() and str(p) == raw and ".." not in p.parts and
          re.search(r"[\x00-\x1f\x7f]", raw) is None, "root-path")


def _inventory(files: list[dict[str, Any]]) -> None:
    paths = [e["path"] for e in files]
    check(paths == sorted(paths), "file-order")
    check(all(len(p.split("/")) <= 32 for p in paths), "path-depth")
    check(all(not c.endswith((".", " ")) for p in paths for c in p.split("/")), "path-component")
    normalized = {unicodedata.normalize("NFC", p).casefold() for p in paths}
    check(len(normalized) == len(paths), "file-alias")
    check(not any(str(parent) in normalized for p in normalized for parent in PurePosixPath(p).parents), "file-ancestor")
    check(sum(e["size"] for e in files) <= 64 * 1024**2, "inventory-size")


def _remote(raw: str | None) -> bool:
    if raw is None:
        return True
    if not raw or re.search(r"[\s\x00-\x1f?#]",raw):
        return False
    if "://" not in raw:
        return bool(re.fullmatch(r"(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9.-]+:[^:@\s?#]+",raw))
    try:
        url = urlsplit(raw)
        return bool(url.hostname and url.path and url.password is None and (url.username is None or url.scheme=="ssh"))
    except ValueError:
        return False


def _semantic(kind: str, rec: dict[str, Any]) -> None:
    _strings(rec)
    if kind in ("project-context", "registration"):
        _root(rec["project_root"])
    elif kind == "root-binding":
        _root(rec["repository"]["root"])
        check(_remote(rec["repository"]["primary_remote"]), "repository-remote")
        check(all(int(x) < 2**64 for x in rec["filesystem"].values()), "filesystem-u64")
    elif kind in ("snapshot-manifest","control-receipt"):
        _inventory(rec["files"])
    elif kind == "generation":
        check(len({r["item_id"] for r in rec["items"]}) == len(rec["items"]), "generation-ids")
    elif kind == "adapter":
        for field, gate in (("modes","mode-order"), ("surfaces","surface-order")):
            check(rec[field] == sorted(rec[field]), gate)
    elif kind == "fragment-members":
        ctx = rec["project_context"]
        _semantic("project-context",ctx)
        if "command_environment" in rec:
            check(all(rec["command_environment"][f] == ctx[f] for f in ("context_ref","context_sha256")), "fragment-context")
    elif kind == "item" and rec["type"] == "mcp":
        server = rec["payload"]["server"]
        if server["transport"] == "http":
            url = server["url"]
            check(9 <= len(url) <= 4096 and not any(c.isspace() or unicodedata.category(c) in {"Cc","Cf"}
                  or c in "${}\\" for c in url) and re.fullmatch(r"https://[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:/[^\s?#@]*)?", url), "schema")
        for f in ("env_names","environments"):
            check(server.get(f,[]) == sorted(set(server.get(f,[]))), "server-normalization")
        check(set(server.get("environments",[])) <= {"claude_code","codex_cli","muse","opencode","pi"}, "server-environments")
        check(rec["payload"]["server_sha256"] == "sha256:" + hashlib.sha256(protocol_json.canonical_bytes(server)).hexdigest(), "server-digest")


def verify(kind: str, path: Path) -> str:
    check(kind in RECORDS, "schema")
    try:
        value = _decode(protocol_json.read_bytes(path, maximum=LIMIT, follow_symlinks=False))
    except protocol_json.ProtocolJSONSizeError as exc:
        raise Invalid("record-size") from exc
    check(_schema(kind).is_valid(value), "schema")
    _semantic(kind, value)
    return hashlib.sha256(protocol_json.canonical_bytes(value)).hexdigest()


def project(facts: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(facts, dict) or set(facts) != {"mode","admission","registration_mode","composition_mode",
            "item_types","advertised_modes","surfaces","profile_root","project_roots"}:
        raise ValueError("project_context_invalid")
    if any(not isinstance(facts[k],list) or any(not isinstance(x,str) for x in facts[k])
           for k in ("item_types","advertised_modes","surfaces","project_roots")) or not isinstance(facts["profile_root"], str):
        raise ValueError("project_context_invalid")
    mode, admission = facts["mode"], facts["admission"]
    kinds = {"context":"context", "skill":"skills","mcp":"mcp"}
    types = set(facts["item_types"])
    if (mode not in ("strict","native-project") or mode != facts["registration_mode"] or mode != facts["composition_mode"]
            or admission not in ("off","admitted") or (admission == "off" and types) or types - kinds.keys()):
        raise ValueError("project_context_invalid")
    required = {"memory-off","permissions", *(kinds[k] for k in types)}
    if mode == "strict":
        required.add("native-source-exclusion")
    if (mode not in facts["advertised_modes"] or not required.issubset(facts["surfaces"])
            or (mode == "native-project" and "context" in types)):
        raise ValueError("project_context_unsupported")
    text = facts["profile_root"]
    if mode == "strict" and admission == "admitted" and "context" in types:
        text = "\n".join(s for s in (text,*facts["project_roots"]) if s)
    return {"code":None, "managed_root":text, "notice":"project sources not isolated" if mode=="native-project" else None}


def action(args: argparse.Namespace) -> int:
    if args.leaf_action == "verify":
        print(json.dumps({"record_sha256":verify(args.kind,args.file), "launch_admitted":False}))
    else:
        try:
            facts = _decode(protocol_json.read_bytes(args.file, maximum=LIMIT, follow_symlinks=False))
            result = project(facts)
        except (KeyError,TypeError) as exc:
            raise ValueError("project_context_invalid") from exc
        print(json.dumps(result))
    return 0


def register(actions: Any) -> None:
    parser = actions.add_parser("project-context", help="Check project-context leaf-1 records and render mode evidence")
    ops = parser.add_subparsers(dest="leaf_action", required=True)
    cmd = ops.add_parser("verify")
    cmd.add_argument("kind", choices=sorted(RECORDS))
    cmd.add_argument("file",type=Path)
    ops.add_parser("project").add_argument("file",type=Path)
    parser.set_defaults(agent_handler=action)
