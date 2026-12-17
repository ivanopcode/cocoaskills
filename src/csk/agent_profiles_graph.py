"""Admission and exact-pin acquisition for a profile closure."""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import closure, config, protocol_json, skillspec
from .agent_profiles_store import Package, ProfileError, VERSION, digest, fields, ident, parse_manifest, scan, weight, write_tree
from .audit import canary, detectors
from .audit.capabilities import CapabilityManifest
from .audit.model import Severity
from .identifiers import is_valid_identifier, is_valid_portable_path
from .source_identity import is_allowed
from .sources import modes, skillfile_v2, transport
from .sources.errors import CODE_MEMBER_MISSING
from . import git_admission
from .build_repository import RepositorySource
from .agent_profiles_versions import comparator_sets, satisfies, version_key

PACKAGE_KINDS = {"contexts": "context", "mcp": "mcp", "skills": "skill"}


def declaration(source: Any, req: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(source, str) or not source:
        raise ProfileError("profile_source_invalid")
    if Path(source).is_absolute() or source.startswith(("./", "../")):
        if req:
            raise ProfileError("profile_install_ref_conflict")
        return {"path": str(Path(source).absolute())}
    if not {"range", "revision", "tag"} & req.keys():
        req = {**req, "range": "latest"}
    if len(req.keys() & {"range", "revision", "tag"}) != 1:
        raise ProfileError("profile_install_ref_conflict")
    return {"git": source, **req}


def git_package(mode: modes.ResolvingSources, source: dict[str, Any], kind: str, cfg: config.GlobalConfig, *, ranges: tuple[str, ...] = (), ceiling: str | None = None) -> tuple[dict[str, bytes], set[str], dict[str, Any]]:
    from .sources.errors import SourceError

    req = {k: v for k, v in source.items() if k != "directory"}
    expression = req.pop("range", None)
    if expression is not None:
        comparator_sets(expression)
        req["tag"] = "v0.0.0"  # Only validates the endpoint with the exact-ref parser.
    selected_tag = ""
    no_version = False

    try:
        parsed = skillfile_v2._parse_acquisition("profile", req, scope="transitive")
        if not isinstance(parsed, skillfile_v2.GitSource):
            raise ProfileError("profile_source_invalid")
        if not is_allowed(parsed.identity, cfg.allowed_sources):
            raise ProfileError("source_not_allowed")
        policy = cfg.agent_policy()
        if kind == "mcp" and cfg.security_posture == "hardened" and not policy.get("mcp_package_allowlist"):
            raise ProfileError("mcp_package_allowlist_empty")
        signers = policy.get("source_signers", {}).get(parsed.identity)
        if signers is None and policy.get("require_source_signers"):
            raise ProfileError("context_source_signers_missing")
        if kind == "mcp" and not is_allowed(parsed.identity, tuple(policy.get("mcp_package_allowlist", []))):
            raise ProfileError("mcp_package_not_allowed")
        if expression is None:
            resolved = modes.resolve_git_alias(mode, "profile", parsed)
        else:
            def select(tags: tuple[str, ...]) -> str:
                nonlocal selected_tag, no_version
                groups = [comparator_sets(r) for r in (expression, *ranges)]
                versions = [tag for tag in tags if tag.startswith("v") and VERSION.fullmatch(tag[1:])
                            and (ceiling is None or version_key(tag[1:]) <= version_key(ceiling))
                            and all(satisfies(tag[1:], group) for group in groups)]
                if not versions:
                    no_version = True
                    raise ProfileError("context_range_conflict")
                selected_tag = max(versions, key=lambda tag: version_key(tag[1:]))
                return selected_tag

            def attempt(*, endpoint: Any, tool: Any, limits: Any, **_: Any) -> Any:
                if tool is None:
                    raise ProfileError("profile_source_invalid")
                source_identity = RepositorySource(git=endpoint.url, identity=endpoint.identity, transport=endpoint.transport)
                return git_admission.resolve_network_ref(
                    source_identity, "tag", "v0.0.0", tool, limits=limits,
                    connection=transport._connection_target(endpoint), select_version_tag=select,
                )
            result = transport.resolve_ref(parsed.identity, "tag", "v0.0.0", declaration=parsed.git,
                declared_url=parsed.git, policy_path=mode.policy_path, tool_for_endpoint=mode.tool_for_endpoint,
                attempt=attempt)
            resolved = modes.AliasResolution(parsed.identity, result.lock.hex, result.lock.object_format)
        if signers is None:
            snap = modes.acquire_git_commit(mode, identity=resolved.identity, commit=resolved.commit, object_format=resolved.object_format, declared_url=parsed.git, label="profile")
            signer = None
        else:
            from .agent_profiles_signers import verify
            from .build_repository import LockedCommit
            acquired = transport.acquire(parsed.identity, LockedCommit(resolved.object_format, resolved.commit), declaration=parsed.git,
                declared_url=parsed.git, policy_path=mode.policy_path, tool_for_endpoint=mode.tool_for_endpoint,
                tag=selected_tag or source.get("tag"))
            snap = acquired.snapshot
            signer = verify(snap, signers, mode.home)
    except git_admission.GitAdmissionError as exc:
        if no_version:
            raise ProfileError("context_range_conflict") from exc
        raise ProfileError(getattr(exc, "code", "profile_source_invalid")) from exc
    except SourceError as exc:
        raise ProfileError("profile_source_invalid") from exc
    directory = source.get("directory", "")
    if "directory" in source and (not isinstance(directory, str) or not is_valid_portable_path(directory)):
        raise ProfileError("profile_source_invalid")
    prefix = directory + "/" if directory else ""
    files = {f.path[len(prefix):]: f.content for f in snap.files if f.path.startswith(prefix)}
    if not files:
        raise ProfileError("profile_source_invalid")
    dirs = {str(d) for f in files for d in Path(f).parents if str(d) != "."}
    member: dict[str, Any] = {"source": parsed.identity, "commit": resolved.commit}
    if kind == "skill":
        member["_executables"] = tuple(sorted(f.path[len(prefix):] for f in snap.files if f.executable and f.path.startswith(prefix)))
    if signer:
        member["_signer"] = signer
    if selected_tag:
        member["version"] = selected_tag[1:]
    if directory:
        member["directory"] = directory
    return files, dirs, member


def read_manifest(kind: str, files: dict[str, bytes], dirs: set[str], *, path: bool) -> dict[str, Any]:
    if kind == "context":
        if path and "agent-mcp.json" in files:
            raise ProfileError("mcp_declaration_path_source_refused")
        return parse_manifest(files, dirs)
    if kind == "skill":
        if not files.get("SKILL.md"):
            raise ProfileError("manifest_invalid")
        return {}
    code = "mcp_declaration_invalid"
    try:
        data = protocol_json.loads_canonical(files["agent-mcp.json"])
    except (KeyError, protocol_json.ProtocolJSONError) as exc:
        raise ProfileError(code) from exc
    fields(data, {"schema_version", "name", "version", "server"}, set(), code)
    if type(data["schema_version"]) is not int or data["schema_version"] != 1 or not isinstance(data["version"], str) or not VERSION.fullmatch(data["version"]):
        raise ProfileError(code)
    ident(data["name"], code)
    server = fields(data["server"], {"transport"}, {"url", "args", "command", "env_names", "environments"}, code)
    if server["transport"] == "stdio":
        fields(server, {"transport", "args", "command"}, {"env_names", "environments"}, code)
        ident(server["command"], code)
        if not isinstance(server["args"], list) or any(not isinstance(a, str) or "\0" in a for a in server["args"]):
            raise ProfileError(code)
    elif server["transport"] == "http":
        fields(server, {"transport", "url"}, {"env_names", "environments"}, code)
        if not isinstance(server["url"], str):
            raise ProfileError(code)
        u = urlsplit(server["url"])
        if u.scheme != "https" or not u.hostname or not u.hostname.isascii() or u.username is not None or u.query or u.fragment:
            raise ProfileError(code)
    else:
        raise ProfileError(code)
    for key in ("env_names", "environments"):
        names = server.get(key, [])
        if not isinstance(names, list) or any(not isinstance(n, str) or not is_valid_identifier(n) for n in names) or len(names) != len(set(names)):
            raise ProfileError(code)
    for name in server.get("env_names", []):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name) or name.upper().startswith(("LD_", "DYLD_", "PYTHON", "NODE_", "NPM_", "CSK_", "GIT_", "XDG_")) or name.upper() in {"HOME", "PATH", "SHELL", "ENV", "BASH_ENV", "COMSPEC", "PATHEXT", "SYSTEMROOT", "TMP", "TEMP", "TMPDIR"}:
            raise ProfileError(code)
    return dict(data)


def audit_package(p: Package, cfg: config.GlobalConfig) -> skillspec.SkillSpec | None:
    spec = None
    kind = p.member["kind"]
    if any(row in (p.member.get("commit"), digest(p.files), "sha256:" + digest(p.files)) for row in cfg.audit.revocations):
        raise ProfileError("profile_audit_blocked", "revoked")
    audit_files = dict(p.files)
    scoped: set[str] = set()
    pin = p.member.get("commit", p.member.get("state_sha256"))
    waivers = cfg.agent_policy().get("secret_material_waivers", [])
    for name, raw in p.files.items():
        if kind == "skill" or not (name.startswith("context/") or name in ("agent-context.json", "agent-mcp.json", "CONTEXT.md", "config/muse/settings.json", "config/muse/trust.json")):
            continue
        if name in ("config/muse/settings.json", "config/muse/trust.json"):
            from .agent_env_seeds import _no_literal_credentials
            _no_literal_credentials(protocol_json.loads(raw))
        scoped.add(name)
        safe = bytearray(raw)
        for match in re.finditer(rb'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|(?i:bearer) +[A-Za-z0-9_.+/-]{20,}', raw):
            start, end = match.span()
            placeholder = match[0] in (b"AKIAIOSFODNN7EXAMPLE", b"AKIAXXXXXXXXXXXXXXXX")
            waived = any(row["pin"] == pin and row["file"] == name and row["span"] == [start, end] and
                         (row.get("hash_version") == 2 if "state_sha256" in p.member else "hash_version" not in row) for row in waivers)
            if not placeholder and not waived:
                raise ProfileError("profile_audit_blocked", f"context-secret-material {name} bytes {start}..{end}")
            if waived:
                print("context-secret-material waived", name, start, end, file=sys.stderr)
            safe[start:end] = b" " * (end - start)
        audit_files[name] = bytes(safe)
    with tempfile.TemporaryDirectory(prefix="csk-member-") as temp:
        root = Path(temp)
        write_tree(root, audit_files, p.dirs)
        caps = CapabilityManifest.implicit_none()
        if kind == "skill":
            try:
                spec = skillspec.load_skill_spec(root, profile=True)
            except skillspec.SkillSpecError as exc:
                raise ProfileError("manifest_invalid") from exc
            caps = spec.capabilities
            from .agent_contacts import strict_skill_contacts
            strict_skill_contacts(
                p.files,
                caps,
                p.member["name"],
                spec=spec,
                executables=p.executables or (),
            )
            if spec.build_repositories or any(dep.type != "system" for dep in spec.dependencies.values()):
                raise ProfileError("profile_skill_runtime_unavailable")
        findings = detectors.detect_snapshot(root, caps)
        for f in findings:
            if kind != "skill" and f.id.startswith("static.secret.") and f.location and f.location.file not in scoped:
                continue
            if f.severity in (Severity.HIGH, Severity.CRITICAL) and f.verifiable:
                raise ProfileError("profile_audit_blocked", f.id)
    if kind == "context":
        for mod in p.manifest.get("context", {}).get("modules", []):
            if mod.get("class") == "system":
                print("context-system-module-present", p.member["name"], file=sys.stderr)

    return spec


def require_profile_install_posture(cfg: config.GlobalConfig) -> None:
    from .installer import InstallPostureError, require_install_posture

    try:
        require_install_posture(cfg)
    except InstallPostureError as exc:
        raise ProfileError(exc.code, exc.detail) from exc


def graph(home: Path, root_decl: dict[str, Any], overlays: list[dict[str, Any]] | None, cfg: config.GlobalConfig) -> tuple[list[Package], dict[str, Any]]:
    from .audit.runner import _source_tools

    require_profile_install_posture(cfg)
    if not canary.run_static_canary():
        raise ProfileError("profile_audit_blocked", "static_canary")
    mode = modes.ResolvingSources(home, Path.cwd(), _source_tools(cfg), config.source_policy_path(cfg.path))
    cache: dict[tuple[bytes, str, tuple[str, ...], str | None], Package] = {}
    def capture(src: dict[str, Any], kind: str, requested: str | None = None,
                ranges: tuple[str, ...] = (), ceiling: str | None = None) -> Package:
        key = (protocol_json.canonical_bytes(src), kind, ranges, ceiling)
        if key in cache:
            candidate = cache[key]
            if requested and candidate.member["name"] != requested:
                raise ProfileError("context_manifest_invalid")
            return candidate
        dirs: set[str]
        if "local" in src:
            from .agent_legacy_profile import local_tree
            if kind != "context" or src["local"] != "default" or set(src) != {"local", "skills"}:
                raise ProfileError("environment_store_untrusted")
            files, dirs = local_tree(), set()
            identity: dict[str, Any] = {"state_sha256":digest(files)}
        elif "path" in src:
            path = Path(src["path"])
            if not path.is_symlink() and path.is_dir() and not (path / "agent-context.json").is_file():
                raise ProfileError("context_manifest_invalid")
            files, dirs = scan(path, source=True)
            identity = {"state_sha256": digest(files)}
        else:
            files, dirs, identity = git_package(mode, src, kind, cfg, ranges=ranges, ceiling=ceiling)
        manifest = read_manifest(kind, files, dirs, path="path" in src)
        if "local" in src:
            manifest["requires"] = {"skills":src["skills"]}
        name = ident(manifest.get("name", requested), "context_manifest_invalid")
        if requested is not None and requested != name:
            raise ProfileError("context_manifest_invalid")
        tag = src.get("tag", "")
        expected = tag[1:] if tag.startswith("v") and VERSION.fullmatch(tag[1:]) else identity.get("version")
        if expected and manifest.get("version", expected) != expected:
            raise ProfileError("context_version_mismatch")
        signer = identity.pop("_signer", None)
        executables = identity.pop("_executables", None)
        member: dict[str, Any] = dict(identity, kind=kind, name=name, weight=manifest.get("weight", 0), overlay=False, required_by=[])
        if "version" in manifest or expected:
            member["version"] = manifest.get("version", expected)
        if kind == "skill":
            # Skill-to-skill exact requirements join the same resolver and scope rules.
            with tempfile.TemporaryDirectory(prefix="csk-skill-read-") as tmp:
                write_tree(Path(tmp), files, dirs)
                try:
                    spec = skillspec.load_skill_spec(Path(tmp), profile=True)
                except skillspec.SkillSpecError as exc:
                    raise ProfileError("manifest_invalid") from exc
            manifest["requires"] = {"skills": {n: {"git": r.git, r.ref_kind: r.ref_value, "mode": r.mode,
                **({"commands": list(r.commands)} if r.commands else {})} for n, r in spec.requirements.items()}}
        pkg = Package(manifest, files, dirs, src, member, signer, executables)
        cache[key] = pkg
        return pkg

    policy = cfg.agent_policy()
    root = capture(root_decl, "context")
    root_name = root.member["name"]
    if overlays is None:
        overlays = cfg.environments.get("overlays", {}).get(root_name, [])
    if overlays and not policy.get("overlays_allowed", True):
        raise ProfileError("environment_composition_invalid")
    machine = {root_name: root_decl}
    overlay_weights: dict[str, int] = {}
    for row in overlays:
        src = declaration(row["source"], {k: v for k, v in row.items() if k not in ("weight", "source")})
        name = capture(src, "context").member["name"]
        if name in machine:
            raise ProfileError("environment_composition_invalid")
        machine[name] = src
        overlay_weights[name] = weight(row.get("weight", policy.get("overlay_default_weight", 1000)))

    # Parents contribute an edge only while their selected version remains in the graph.
    # Replacing the outgoing edge map drops its old constraints, and ceilings never increase.
    edges: dict[str, dict[str, tuple[str, dict[str, Any]]]] = {
        "": {n: ("context", src) for n, src in machine.items()}}
    pending = set(machine)
    ceilings: dict[str, str] = {}
    packages: dict[str, Package] = {}
    for _round in range(16384):
        if not pending:
            break
        name = min(pending)
        pending.remove(name)
        incoming = [(parent, outgoing[name]) for parent, outgoing in edges.items() if name in outgoing]
        if not incoming:
            pending.update(edges.pop(name, {}))
            packages.pop(name, None)
            continue
        declarations = []
        bases = set()
        for parent, (kind, entry) in incoming:
            src = {k: v for k,v in entry.items() if k not in ("mode","commands","weight")}
            if "git" in src:
                _, identity = skillfile_v2._parse_git_declaration(name, src["git"])
            elif "local" in src:
                identity = "local:default"
            else:
                identity = src["path"]
            bases.add((kind, identity, src.get("directory")))
            declarations.append(src)
        if len(bases) != 1:
            raise ProfileError("context_range_conflict", name)
        kind = next(iter(bases))[0]
        fixed = [s for s in declarations if "range" not in s]
        ranges = tuple(sorted({s["range"] for s in declarations if "range" in s}))
        if fixed:
            chosen = capture(fixed[0], kind, name)
            for src in fixed[1:]:
                other = capture(src, kind, name)
                if other.member.get("commit") != chosen.member.get("commit"):
                    raise ProfileError("context_range_conflict", name)
            version = chosen.member.get("version")
            if ranges and (version is None or not all(satisfies(version, comparator_sets(r)) for r in ranges)):
                raise ProfileError("context_range_conflict", name)
            if name in ceilings and version and version_key(version) > version_key(ceilings[name]):
                raise ProfileError("context_range_conflict", name)
        else:
            chosen = capture(declarations[0], kind, name, ranges, ceilings.get(name))
        if name in machine:
            chosen = Package(chosen.manifest, chosen.files, chosen.dirs, machine[name], dict(chosen.member), chosen.signer, chosen.executables)
        version = chosen.member.get("version")
        if version:
            ceilings[name] = version
        packages[name] = chosen
        chosen.member["required_by"] = sorted(parent for parent, _ in incoming if parent)
        chosen.member["overlay"] = name in overlay_weights
        outgoing = {}
        for group, requirements in chosen.manifest.get("requires", {}).items():
            for dep, req in requirements.items():
                if dep in outgoing:
                    raise ProfileError("context_range_conflict", dep)
                outgoing[dep] = (PACKAGE_KINDS[group], req)
        previous = edges.get(name, {})
        pending.update(dep for dep in previous.keys() | outgoing.keys() if previous.get(dep) != outgoing.get(dep))
        edges[name] = outgoing
    else:
        raise ProfileError("profile_closure_limit")
    if len(packages) > 2048:
        raise ProfileError("profile_closure_limit")
    root = packages[root_name]
    edge_weights: dict[str, dict[str, int]] = {}
    remaining = {n: set(edges[n]) for n in packages}
    ordered: dict[str, Package] = {}
    skill_specs = []
    while remaining:
        ready = sorted(n for n, deps in remaining.items() if not deps)
        if not ready:
            raise ProfileError("dependency_cycle")
        name = ready[0]
        p = packages[name]
        if name != root_name and p.manifest.get("weights"):
            raise ProfileError("context_weights_not_root")
        if name != root_name and "agent-models.json" in p.files:
            raise ProfileError("profile_model_scope_invalid")
        if "agent-models.json" in p.files:
            from .agent_models import validate
            validate(protocol_json.loads_canonical(p.files["agent-models.json"]))
        for dep, (_, req) in edges[name].items():
            if "weight" in req:
                edge_weights.setdefault(dep, {})[name] = req["weight"]
        ordered[name] = p
        del remaining[name]
        for deps in remaining.values():
            deps.discard(name)
        audited_spec = audit_package(p, cfg)
        if audited_spec is not None:
            skill_specs.append((name, audited_spec))
    missing = closure.collect_missing_system_commands(skill_specs)
    if missing:
        raise ProfileError(CODE_MEMBER_MISSING, closure.format_missing_system_commands(missing))
    packages = ordered
    weights = root.manifest.get("weights", {})
    if weights.keys() - packages.keys():
        raise ProfileError("context_weight_unknown")
    for name, p in packages.items():
        votes = edge_weights.get(name, {})
        root_name = root.member["name"]
        if root_name in votes and name in weights:
            raise ProfileError("context_weights_duplicate")
        if len(set(votes.values())) > 1 and name not in weights and root_name not in votes:
            raise ProfileError("context_weight_conflict")
        base = votes.get(root_name, next(iter(votes.values()), p.member["weight"]))
        p.member["weight"] = overlay_weights.get(name, weights.get(name, base))
        p.member["required_by"].sort()
    precedence = {"winner": "higher-weight", "placement": "winner-last", **policy.get("precedence", {})}
    lock = {"schema_version": 4, "hash_version": 2, "root": root.member["name"], "members": sorted((p.member for p in packages.values()), key=lambda m: (m["kind"], m["name"])), "precedence": precedence, "codex_settings": {}, "codex_settings_contributions": []}
    if policy.get("transitive_system_modules") == "error":
        direct = {root_name, *overlay_weights}
        waived = {row["package"] for row in policy.get("system_module_waivers", [])}
        from .agent_env_adapters import ADAPTERS
        for pkg in packages.values():
            if pkg.member["name"] in direct | waived or direct.intersection(pkg.member["required_by"]):
                continue
            for row in pkg.manifest.get("context", {}).get("modules", []):
                if row.get("class") == "system" and ADAPTERS.keys() & set(row.get("environments", ADAPTERS)):
                    raise ProfileError("context_system_module_transitive", pkg.member["name"])
    return list(packages.values()), lock
