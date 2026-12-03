"""Build and verify per-profile POSIX native command generations."""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import os
import platform
import re
import secrets
import shutil
import shlex
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import build_repository_pipeline, config, hashing, protocol_json, skillspec
from .agent_profiles_store import Package, ProfileError, checked_dir, digest, ident, record, save
from .builds import cache, go_v1, metadata, source, toolchain
from .command_names import require_unreserved_command_name
from .locking import ManagerHomeLock

CODE = "profile_command_root_invalid"
RECEIPT = ".curator-profile-command-root.json"
HEX = re.compile(r"[a-f0-9]{64}")


def _hash(obj: Any) -> str:
    return hashlib.sha256(protocol_json.canonical_bytes(obj)).hexdigest()


def platform_id() -> str:
    cpu = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "AMD64": "amd64"}.get(platform.machine())
    if sys.platform not in ("darwin", "linux") or not cpu:
        raise ProfileError(CODE)
    return f"{sys.platform}-{cpu}"


def _object(path: Path, mode: int, *, directory: bool = False) -> dict[str, Any]:
    info = path.lstat()
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not valid or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
        raise ProfileError(CODE)
    return {"platform": "posix", "owner": f"uid:{info.st_uid}", "filesystem_id": f"device:{info.st_dev}",
            "object_id": f"inode:{info.st_ino}", "mode": mode}


def exports(packages: list[Package], store: Path, *, plan: dict[str, Any] | None = None) -> dict[str, tuple[Package, skillspec.SkillSpec, skillspec.CommandSpec]]:
    selection: dict[str, list[dict[str, Any]]] = {}
    for package in packages:
        requirements = package.manifest.get("requires", {}).get("skills", {})
        if package.member["kind"] == "skill":
            from .agent_profiles_skills import skill_requirements
            requirements = skill_requirements(skillspec.load_skill_spec(store/digest(package.files),profile=True))
        elif "local" in package.source:
            requirements = package.source["skills"]
        for name, requirement in requirements.items():
            selection.setdefault(name, []).append(requirement)
    result = {}
    from .agent_profiles_skills import derive
    if plan is None:
        plan, _ = derive(store.parent.parent, packages, store=store)
    for constraint in plan["direct_constraints"] if plan else []:
        selection.setdefault(constraint["name"], []).append({"mode":"full"})
    for pkg in packages:
        if pkg.member["kind"] != "skill":
            continue
        spec = skillspec.load_skill_spec(store / digest(pkg.files), profile=True)
        active: set[str] = set()
        for r in selection.get(pkg.member["name"], []):
            if r.get("mode", "full") != "context":
                active.update(r.get("commands", spec.commands.keys() | spec.tools.keys()))
        for name in sorted(active):
            command = spec.commands.get(name)
            if command is not None and command.type == "system":
                if any(name in requirement.get("commands", []) for requirement in selection.get(pkg.member["name"], [])):
                    raise ProfileError("profile_skill_command_invalid", name)
                continue
            if not (name == "uv" and spec.tools.get(name, {}).get("id") == "aqua/astral-sh/uv"):
                require_unreserved_command_name(name)
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name) or name.startswith("curator-"):
                raise ProfileError("environment_reserved_command_name")
            if name in result:
                raise ProfileError("profile_skill_command_conflict", name)
            if name in spec.tools:
                tool_command = skillspec.CommandSpec(name=name, type="tool", driver=spec.tools[name]["id"])
                result[name] = (pkg, spec, tool_command)
                continue
            if command is None:
                raise ProfileError("profile_skill_command_invalid", name)
            if command.type != "build" or command.driver != "go-v1":
                raise ProfileError("profile_command_driver_unsupported", name)
            result[name] = (pkg, spec, command)
    return result


def _build_proof(home: Path, sha: str, *, create: bool = False) -> Path:
    if not HEX.fullmatch(sha):
        raise ProfileError(CODE)
    return checked_dir(checked_dir(home/"environments")/"command-build-receipts",create=create) / sha


def _forwarder(executable: Path) -> bytes:
    # A Python console script is independent of staging paths and the caller's module search path.
    return ("#!/bin/sh\nexec "+shlex.quote(str(executable.with_name("python")))+" -I -B "
            +shlex.quote(str(executable))+' "$@"\n').encode()


def _built(home: Path, cfg: config.GlobalConfig, store: Path, entries: dict[str, Any],
           dest: Path, stack: ExitStack, lock: ManagerHomeLock,
           source_roots: tuple[Path, ...]) -> list[dict[str, Any]]:
    tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="csk-profile-build-")))
    # A profile may be installed from anywhere, including the parent of the sealed Go store.
    # Exclude every actual package input when admitting its compiler.
    protected_roots = (store, *source_roots)
    if cfg.skills_root.exists():
        protected_roots += (cfg.skills_root,)
    selection = toolchain.ToolchainConfig(
        private_base=tmp,
        operator_search_path=toolchain.capture_operator_search_path(),
        forbidden_roots=protected_roots,
        go_future_families=config.resolve_go_future_families(cfg.builds),
        provisioning_home=home,
        allow_toolchain_download=True,
    )
    session = stack.enter_context(toolchain.establish_toolchain(selection))
    backend = cache.cache_for_manager_home(home)
    receipts = []
    for name, (pkg, spec, cmd) in sorted(entries.items()):
        frozen = stack.enter_context(source.freeze_snapshot(store / digest(pkg.files)))
        roots = [r for r in spec.build_roots if Path(cmd.source_dir).is_relative_to(r)]
        if len(roots) != 1:
            raise ProfileError(CODE)
        source_root = roots[0]
        inputs = metadata.GoBuildInput(build_source=frozen.identity, build_root=source_root, command=name,
            source_dir=cmd.source_dir, target=session.target, toolchain=session.toolchain)
        expect = cache.CacheExpectation(input=inputs)
        hit = backend.inspect(expect)
        if not hit.reusable:
            command_object: dict[str, Any] = {"type": "build", "driver": cmd.driver, "source_dir": cmd.source_dir}
            if cmd.modules:
                command_object["modules"] = list(cmd.modules)
            result = build_repository_pipeline.build_go_v1(go_v1.BuildRequest(
                toolchain_session=session, source_snapshot=frozen, command_object=command_object,
                build_root=source_root, source_dir=cmd.source_dir, command=name, modules=cmd.modules,
                build_roots=spec.build_roots, runtime_roots=spec.runtime_roots))
            artifact = result.artifact
            frozen.recheck()
            cache.make_publication_source_private(artifact.staged_path)
            info = artifact.metadata
            logical = metadata.build_receipt(inputs, metadata.BuildArtifact(info.path, info.sha256, info.size))
            backend.publish(cache.CachePublication(inputs, metadata.canonical_receipt_bytes(logical), artifact.staged_path), guard=lock)
            hit = backend.inspect(expect)
        if not hit.reusable or not hit.artifact_path or not hit.receipt or not hit.receipt_sha256:
            raise ProfileError(CODE)
        target = dest / name
        shutil.copyfile(hit.artifact_path, target)
        target.chmod(0o500)
        with target.open("rb") as verified:
            executable = hashlib.file_digest(verified, "sha256").hexdigest()
        if executable != hit.receipt.artifact.sha256.removeprefix("sha256:"):
            raise ProfileError(CODE)
        proof_sha = hit.receipt_sha256.removeprefix("sha256:")
        if not hit.receipt_bytes or hashlib.sha256(hit.receipt_bytes).hexdigest()!=proof_sha:
            raise ProfileError(CODE)
        proof = _build_proof(home,proof_sha,create=True)
        if not os.path.lexists(proof):
            save(proof,protocol_json.loads_canonical(hit.receipt_bytes))
        if _hash(record(proof))!=proof_sha:
            raise ProfileError(CODE)
        receipts.append({"name": name, "source": pkg.member["source"], "commit": pkg.member["commit"],
            "directory": pkg.member.get("directory", "."), "driver": cmd.driver,
            "artifact_receipt_sha256": hit.receipt_sha256.removeprefix("sha256:"), "executable_sha256": executable})
    return receipts


def _base(home: Path, profile: str, *, create: bool) -> Path:
    ident(profile, CODE)
    if len(profile) > 64 or profile.casefold() in {"homes", "profiles", "store", "locks", "ownership", "imports", "history", "git-attestations", "acquisitions"}:
        raise ProfileError(CODE)
    base = checked_dir(home)
    for component in ("environments", profile, "commands"):
        base = checked_dir(base / component, create=create)
    return base


def _inventory(path: Path, receipts: list[dict[str, Any]], *, full: bool) -> dict[str, Any]:
    names = {r["name"] for r in receipts}
    if len(names) != len(receipts) or set(os.listdir(path)).difference({RECEIPT}) != names:
        raise ProfileError(CODE)
    commands = []
    for row in receipts:
        name = ident(row["name"], CODE)
        target = path / name
        obj = _object(target, 0o500)
        expected = row["executable_sha256"]
        if full:
            with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise ProfileError(CODE)
        commands.append({"name": name, "chain": [{"kind": "executable", "path": str(target), "metadata": obj,
                                                  "sha256": "sha256:" + expected, "target": None}]})
    return {"record": "profile-command-inventory/1", "commands": commands,
            "root": {"path": str(path), "metadata": _object(path, 0o700, directory=True)}}


def provision(home: Path, profile: str, lock_hash: str, packages: list[Package], store: Path,
              cfg: config.GlobalConfig, held: ManagerHomeLock) -> dict[str, Any]:
    entries = exports(packages, store)
    if not entries:
        return {}
    if len(entries) > 256:
        raise ProfileError(CODE)
    base = _base(home, profile, create=True)
    generation = secrets.token_hex(32)
    directory = base / generation
    directory.mkdir(mode=0o700)
    try:
        destination = directory / platform_id()
        destination.mkdir(mode=0o700)
        binary = destination / "bin"
        binary.mkdir(mode=0o700)
        builds = {n: entry for n,entry in entries.items() if entry[2].type != "tool"}
        source_roots = tuple(Path(pkg.source["path"]) for pkg in packages if "path" in pkg.source)
        with ExitStack() as stack:
            try:
                receipts = _built(home, cfg, store, builds, binary, stack, held, source_roots) if builds else []
            except (toolchain.ToolchainError, go_v1.GoV1Error) as exc:
                raise ProfileError(exc.code, exc.detail) from exc
        from . import agent_tool_catalog as catalog
        for name,(pkg,spec,command) in sorted(entries.items()):
            if command.type != "tool":
                continue
            requirement = spec.tools[name]
            exe, proof, version = catalog.obtain(home,requirement["id"],requirement["version"],platform_id(),executable=name)
            target = binary/name
            if requirement["id"] == catalog.COLAB:
                target.write_bytes(_forwarder(exe))
            else:
                shutil.copyfile(exe,target)
            target.chmod(0o500)
            with target.open("rb") as data:
                checksum=hashlib.file_digest(data,"sha256").hexdigest()
            receipts.append({"name":name,"source":pkg.member["source"],"commit":pkg.member["commit"],
                "directory":pkg.member.get("directory","."),"driver":"tool:"+requirement["id"]+"@"+version,
                "artifact_receipt_sha256":proof,"executable_sha256":checksum})
        receipts.sort(key=lambda row:row["name"])
        plan = [{"name": n, "skill": entries[n][0].member["name"]} for n in sorted(entries)]
        inventory = _inventory(binary, receipts, full=True)
        binding = {"lock_sha256": lock_hash, "generation": generation, "platform": platform_id(),
                   "plan_sha256": _hash(plan), "inventory_sha256": _hash(inventory)}
        receipt = {"record": "profile-command-root/2", "binding": binding, "profile": profile, "commands": receipts}
        marker = {"record": "profile-command-generation/1", "binding": binding, "profile": profile, "receipt_sha256": _hash(receipt)}
        for filename, obj in (("inventory.json", inventory), ("bin/" + RECEIPT, receipt), ("generation.json", marker)):
            save(destination / filename, obj)
        return {"path_prepend": str(binary), "command_root": {**binding, "receipt_sha256": _hash(receipt), "marker_sha256": _hash(marker)}}
    except BaseException:
        # This generation was exclusively created here, before publication of any reference.
        shutil.rmtree(directory)
        raise


def verify(home: Path, profile: str, lock_hash: str, decision: dict[str, Any], *, full: bool, expected: dict[str, Any] | None = None) -> Path:
    try:
        from .agent_env_validation import _validator
        if set(decision) != {"command_root","path_prepend"}:
            raise ProfileError(CODE)
        root = decision["command_root"]
        if set(root) != {"generation","lock_sha256","platform","plan_sha256","inventory_sha256","receipt_sha256","marker_sha256"}:
            raise ProfileError(CODE)
        gen = root["generation"]
        if not HEX.fullmatch(gen) or root["platform"] != platform_id() or root["lock_sha256"] != lock_hash:
            raise ProfileError(CODE)
        path = checked_dir(checked_dir(_base(home, profile, create=False) / gen) / platform_id())
        binary = checked_dir(path / "bin")
        if str(binary) != decision["path_prepend"]:
            raise ProfileError(CODE)
        receipt = record(binary / RECEIPT)
        marker = record(path / "generation.json")
        inventory = record(path / "inventory.json")
        for schema, value in (("root-receipt",receipt),("generation-marker",marker),("inventory",inventory)):
            if not _validator(f"profile-command-roots-v1/{schema}.schema.json").is_valid(value):
                raise ProfileError(CODE)
        if expected is not None:
            plan = [{"name":n, "skill":expected[n][0].member["name"]} for n in sorted(expected)]
            if (_hash(plan)!=root["plan_sha256"] or [r["name"] for r in receipt["commands"]] != sorted(expected)):
                raise ProfileError(CODE)
            for row in receipt["commands"]:
                pkg,spec,command = expected[row["name"]]
                member = pkg.member
                if (row["source"],row["commit"],row["directory"]) != (member["source"],member["commit"],member.get("directory",".")):
                    raise ProfileError(CODE)
                if command.type == "tool":
                    from . import agent_tool_catalog as catalog
                    tool_id = spec.tools[command.name]["id"]
                    version = catalog.UV_VERSION if tool_id == catalog.UV else catalog.COLAB_VERSION
                    if row["driver"] != "tool:"+tool_id+"@"+version:
                        raise ProfileError(CODE)
                elif row["driver"] == command.driver == "go-v1":
                    proof = record(_build_proof(home,row["artifact_receipt_sha256"]))
                    if _hash(proof)!=row["artifact_receipt_sha256"]:
                        raise ProfileError(CODE)
                    original = metadata.parse_receipt(proof)
                    inputs = original.input
                    if (original.artifact.sha256!="sha256:"+row["executable_sha256"] or
                        inputs.build_source.content_sha256!=hashing.build_source_sha256(pkg.files.items()) or
                        inputs.source_dir!=command.source_dir or inputs.build_root not in spec.build_roots or
                        inputs.command!=command.name or inputs.driver!=command.driver or
                        inputs.target.goos+"-"+inputs.target.goarch!=platform_id()):
                        raise ProfileError(CODE)
                else:
                    raise ProfileError(CODE)
        binding = {k: root[k] for k in ("generation", "lock_sha256", "platform", "plan_sha256", "inventory_sha256")}
        if (receipt["binding"] != binding or marker["binding"] != binding or marker["profile"] != profile or
            receipt["profile"] != profile or _hash(marker) != root["marker_sha256"] or
            _hash(receipt) != root["receipt_sha256"] or _hash(inventory) != binding["inventory_sha256"] or
            inventory != _inventory(binary, receipt["commands"], full=full)):
            raise ProfileError(CODE)
        if full:
            from . import agent_tool_catalog as catalog
            for row in receipt["commands"]:
                driver=row["driver"]
                if not driver.startswith("tool:"):
                    continue
                identity,sep,version=driver[5:].partition("@")
                if not sep or identity not in (catalog.UV,catalog.COLAB):
                    raise ProfileError(CODE)
                exe, proof, _=catalog.selected(home,identity,version,platform_id(),executable=row["name"])
                trusted = (_forwarder(exe) if identity==catalog.COLAB else None)
                expected_digest = hashlib.sha256(trusted).hexdigest() if trusted is not None else catalog._sha(exe)
                if row["artifact_receipt_sha256"] != proof or row["executable_sha256"] != expected_digest:
                    raise ProfileError(CODE)
        return binary
    except (KeyError, TypeError, ValueError, OSError, metadata.BuildMetadataError) as exc:
        raise ProfileError(CODE) from exc
