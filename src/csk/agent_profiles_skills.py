"""Re-derive portable profile skill selection from admitted package and global declaration bytes."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from . import config, global_install, protocol_json, skillspec
from .agent_profiles_store import Package, ProfileError, digest, protected
from .source_identity import canonical_source_identity


def hash_value(data: Any) -> str:
    return "sha256:" + hashlib.sha256(protocol_json.canonical_bytes(data)).hexdigest()


def skill_requirements(spec: skillspec.SkillSpec) -> dict[str, dict[str, Any]]:
    return {n: {"git": r.git, r.ref_kind: r.ref_value, "mode": r.mode,
                **({"commands": list(r.commands)} if r.commands else {})} for n, r in spec.requirements.items()}


def _overlap(home: Path, providers: dict[str, Package]) -> list[dict[str, Any]]:
    file = global_install.global_skillfile(home)
    if not os.path.lexists(file):
        return []
    protected(file.parent, True)
    protected(file, False)
    data = protocol_json.loads(protocol_json.read_bytes(file, follow_symlinks=False))
    if not isinstance(data,dict) or not isinstance(data.get("skills",[]),list):
        raise ProfileError("profile_skill_plan_invalid")
    constraints = []
    seen = set()
    for decl in data.get("skills", []):
        if not isinstance(decl,dict) or not isinstance(decl.get("name"),str):
            raise ProfileError("profile_skill_plan_invalid")
        name = decl["name"]
        if name not in providers:
            continue
        p = providers[name]
        m = p.member
        refs = [k for k in ("revision","tag","branch") if k in decl]
        if (name in seen or len(refs)!=1 or refs[0]=="branch" or not isinstance(decl.get("git"),str) or
            canonical_source_identity(decl["git"]) != m["source"] or m.get("directory",".") != "." or decl.get("directory",".") != "."):
            raise ProfileError("profile_skill_pin_conflict")
        ref = {"kind":refs[0],"value":decl[refs[0]]}
        if (refs[0]=="revision" and ref["value"] != m["commit"]) or (refs[0]=="tag" and p.source.get("tag") != ref["value"]):
            raise ProfileError("profile_skill_pin_conflict")
        seen.add(name)
        constraints.append({"name":name, "source":m["source"], "commit":m["commit"], "directory":".",
                            "ref":ref,"declaration_sha256":hash_value(decl)})
    return sorted(constraints,key=lambda r:r["name"])


def derive(home: Path, packages: list[Package], *, store: Path | None = None) -> tuple[dict[str, Any] | None,set[str]]:
    providers = {p.member["name"]:p for p in packages if p.member["kind"]=="skill"}
    if not providers:
        return None,set()
    nodes = []
    edges = []
    active: set[str] = set()
    complete = True
    requires_plan = False
    for name,p in sorted(providers.items()):
        m = p.member
        for manifest_file in ("agent-skill.json","csk-skill.json"):
            if manifest_file in p.files:
                config_data = protocol_json.loads(p.files[manifest_file])
                if isinstance(config_data,dict) and (config_data.get("dependencies",{}).get("tools") or any(c.get("type") in ("build","script") for c in config_data.get("commands",{}).values())):
                    requires_plan = True
                break
        nodes.append({"kind":"skill","name":name,"source":m["source"],"commit":m["commit"],"directory":m.get("directory","."),
                      "hash_version":2,"content_sha256":digest(p.files)})
    for p in packages:
        kind, consumer = p.member["kind"],p.member["name"]
        declarations = p.manifest.get("requires",{}).get("skills",{})
        if kind=="skill" and store is not None:
            declarations = skill_requirements(skillspec.load_skill_spec(store/digest(p.files), profile=True))
        if "local" in p.source:
            declarations = p.source["skills"]
        for provider,decl in declarations.items():
            if provider not in providers:
                raise ProfileError("profile_skill_plan_invalid")
            m = providers[provider].member
            mode = decl.get("mode","full")
            requires_plan |= "mode" in decl or "commands" in decl
            if mode == "runtime" and not {"agent-skill.json","csk-skill.json"}.intersection(providers[provider].files):
                raise ProfileError("manifest_invalid")
            if mode in ("context","full"):
                active.add(provider)
            if "range" in decl or "local" in p.source:
                # The proposed v5 edge has exact refs only. Preserve the frozen v4 carrier.
                complete = False
                continue
            ref = next((k for k in ("revision","tag") if k in decl), None)
            if not ref or (ref=="revision" and decl[ref] != m["commit"]):
                raise ProfileError("profile_skill_plan_invalid")
            edge = {"consumer":{"name":consumer,"kind":kind}, "provider":provider,
                    "ref":{"kind":ref,"value":decl[ref]}, "mode":mode}
            if "commands" in decl:
                edge["commands"] = sorted(decl["commands"])
            edges.append(edge)
    direct = _overlap(home,providers)
    for entry in direct:
        name = entry["name"]
        active.add(name)
        edges.append({"consumer":{"kind":"machine","name":name},"provider":name,"ref":entry["ref"],"mode":"full"})
    edges.sort(key=lambda row:(row["consumer"]["kind"],row["consumer"]["name"],row["provider"]))
    plan = {"schema_version":1,"nodes":nodes,"edges":edges,"direct_constraints":direct}
    return (plan if complete and (requires_plan or direct) else None),active


def verify_edges(lock: dict[str, Any]) -> None:
    """Validate portable plan relationships before consulting machine-local storage."""
    plan = lock["skill_plan"]
    nodes = {node["name"]:node for node in plan["nodes"]}
    members = {(m["kind"],m["name"]):m for m in lock["members"]}
    if list(nodes)!=sorted(nodes) or len(nodes)!=len(plan["nodes"]) or len(members)!=len(lock["members"]):
        raise ProfileError("profile_skill_plan_invalid")
    contexts = {name for kind,name in members if kind=="context"}
    parents: dict[str,set[str]] = {name:set() for name in nodes}
    reachable: set[str] = set()
    links: dict[str,set[str]] = {}
    keys = []
    direct = {d["name"] for d in plan["direct_constraints"]}
    direct_edges = set()
    for edge in plan["edges"]:
        kind = edge["consumer"]["kind"]
        consumer = edge["consumer"]["name"]
        provider = edge["provider"]
        keys.append((kind,consumer,provider))
        if provider not in nodes or (edge["ref"]["kind"]=="revision" and edge["ref"]["value"]!=nodes[provider]["commit"]):
            raise ProfileError("profile_skill_plan_invalid")
        if edge.get("commands",[]) != sorted(set(edge.get("commands",[]))):
            raise ProfileError("profile_skill_plan_invalid")
        if kind == "machine":
            if consumer!=provider or provider not in direct or edge["mode"]!="full":
                raise ProfileError("profile_skill_plan_invalid")
            direct_edges.add(provider)
            continue
        if (kind=="context" and consumer not in contexts) or (kind=="skill" and consumer not in nodes):
            raise ProfileError("profile_skill_plan_invalid")
        parents[provider].add(consumer)
        if kind=="context":
            reachable.add(provider)
        else:
            links.setdefault(consumer,set()).add(provider)
    if keys!=sorted(set(keys)) or direct_edges!=direct:
        raise ProfileError("profile_skill_plan_invalid")
    pending=list(reachable)
    while pending:
        for child in links.get(pending.pop(),set()) - reachable:
            reachable.add(child)
            pending.append(child)
    if reachable != nodes.keys():
        raise ProfileError("profile_skill_plan_invalid")
    for name,node in nodes.items():
        member=members.get(("skill",name))
        if (member is None or member["required_by"]!=sorted(parents[name]) or
            any(member.get(k)!=node[k] for k in ("directory","source","commit"))):
            raise ProfileError("profile_skill_plan_invalid")
