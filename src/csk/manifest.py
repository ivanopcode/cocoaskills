from __future__ import annotations

import json
import os
import stat
import tempfile
import uuid
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import protocol_json, skillfile_deprecations, transactions
from .identifiers import IDENTIFIER_RULE, is_valid_identifier, is_valid_locale, is_valid_portable_path
from .sources import skillfile_v2
from .sources.errors import (
    CODE_NAME_CONFLICT,
    SourceError,
)


SCHEMA_VERSION = 1
SCHEMA_VERSION_2 = 2
SCHEMA_VERSION_3 = 3
MANIFEST_NAME = "Skillfile.json"

class ManifestError(Exception):
    pass


@dataclass(frozen=True)
class SkillRef:
    kind: str
    value: str


@dataclass(frozen=True)
class SkillDecl:
    name: str
    source: str
    ref: SkillRef
    git: str | None = None


@dataclass(frozen=True)
class ProjectManifest:
    path: Path
    project_alias: str | None = None
    agents: list[str] = field(default_factory=list)
    locale: str | None = None
    skills: list[SkillDecl] = field(default_factory=list)
    # Schema 2 additions. Schema 1 manifests keep schema_version 1 with empty
    # sources/selectors and no hash.
    schema_version: int = SCHEMA_VERSION
    sources: dict[str, skillfile_v2.SourceAcquisition] = field(default_factory=dict)
    selectors: list[skillfile_v2.SkillSelector] = field(default_factory=list)
    manifest_sha256: str | None = None
    mcp_servers: object = field(default_factory=dict)
    ignore_mode: str | None = None


def manifest_path(project_root: Path) -> Path:
    return project_root / MANIFEST_NAME


def _require_project_dir(project_root: Path) -> None:
    """Refuse unless ``project_root`` is a usable project directory.

    Only a missing path (or one blocked by a non-directory) reports
    "does not exist". Any other I/O failure refuses with the errno, so
    an unreadable project is never mistaken for a missing one.
    """

    try:
        mode = project_root.stat().st_mode
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ManifestError(f"project path does not exist: {project_root}") from exc
    except OSError as exc:
        raise ManifestError(f"Cannot access project path {project_root}: {exc}") from exc
    if not stat.S_ISDIR(mode):
        raise ManifestError(f"project path does not exist: {project_root}")


def _skillfile_present(path: Path) -> bool:
    """Return whether a Skillfile entry exists at ``path``.

    Only a missing entry reports absence. Any other I/O failure
    refuses, so an unreadable Skillfile is never mistaken for a
    missing one and silently recreated.
    """

    try:
        try:
            info = path.stat(follow_symlinks=False)
        except FileNotFoundError:
            protocol_json.require_missing_file_parent(path)
            return False
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ManifestError(f"Cannot read Skillfile at {path}: expected a regular file without links")
    except OSError as exc:
        raise ManifestError(f"Cannot read Skillfile at {path}: {exc}") from exc
    return True


def _write_skillfile_text(path: Path, text: str, *, expected: bytes | None) -> None:
    """Publish a validated declaration only if its original bytes still match."""
    skillfile_deprecations.require_writable(protocol_json.loads(text.encode()))
    if expected is not None:
        skillfile_deprecations.require_writable(protocol_json.loads(expected))
    temporary: Path | None = None
    try:
        # A new project declaration keeps ordinary file permissions under the process umask.
        # An edit remains private until the admitted file's original mode is restored.
        with (
            path.with_name(f".{path.name}.{uuid.uuid4().hex}").open("xb")
            if expected is None else
            tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False)
        ) as stream:
            temporary = Path(stream.name)
            stream.write(text.encode("utf-8"))
            stream.flush()
            if expected is not None:
                info = path.stat(follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise ManifestError(f"Cannot write Skillfile at {path}: linked or non-regular file")
                revision = transactions.FileRevision.from_stat(info)
                transactions.preserve_replacement_owner(stream.fileno(), info.st_uid, info.st_gid)
                temporary.chmod(stat.S_IMODE(info.st_mode))
            os.fsync(stream.fileno())
        if expected is None:
            # Concurrent initializers must not overwrite a populated Skillfile.
            os.link(temporary, path)
        else:
            current = protocol_json.read_bytes(path, follow_symlinks=False)
            if current != expected or not revision.still_at(path):
                raise ManifestError(f"Cannot write Skillfile at {path}: file changed during editing")
            os.replace(temporary, path)
            temporary = None
    except OSError as exc:
        raise ManifestError(f"Cannot write Skillfile at {path}: {exc}") from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError as exc:
                raise ManifestError(f"Cannot clean temporary Skillfile at {temporary}: {exc}") from exc

    try:
        transactions._sync_directory(path.parent)
    except OSError as exc:
        raise ManifestError(f"Skillfile published at {path}, but directory sync failed: {exc}") from exc


def ensure_empty_manifest(project_root: Path) -> Path:
    _require_project_dir(project_root)
    path = manifest_path(project_root)
    if not _skillfile_present(path):
        _write_skillfile_text(
            path,
            json.dumps({"schema_version": SCHEMA_VERSION, "agents": [], "skills": []}, indent=2) + "\n",
            expected=None,
        )
    return path


def ensure_project_manifest(project_root: Path, *, alias: str, agents: list[str]) -> Path:
    _require_project_dir(project_root)
    path = manifest_path(project_root)
    if not _skillfile_present(path):
        _write_skillfile_text(
            path,
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "project": {"alias": alias},
                    "agents": agents,
                    "skills": [],
                },
                indent=2,
            )
            + "\n",
            expected=None,
        )
    return path


def add_skill_decl(
    project_root: Path,
    *,
    name: str,
    ref_kind: str,
    ref: str,
    git: str | None = None,
    source: str | None = None,
) -> Path:
    path = manifest_path(project_root)
    original, data = _read_payload(path)
    skillfile_deprecations.require_writable(data)
    if data.get("schema_version") in (2, 3):
        raise ManifestError("csk add requires Skillfile schema 1; edit the source selectors and run csk upgrade")
    skills = data.setdefault("skills", [])
    if not isinstance(skills, list):
        raise ManifestError("Skillfile field 'skills' must be a list")
    decl: dict[str, str] = {"name": name, ref_kind: ref}
    if git:
        decl["git"] = git
    if source:
        decl["source"] = source
    replaced = False
    for index, existing in enumerate(skills):
        if isinstance(existing, dict) and existing.get("name") == name:
            skills[index] = decl
            replaced = True
            break
    if not replaced:
        skills.append(decl)
    parse_manifest(data, path)
    _write_payload(path, data, original)
    return path


def remove_skill_decl(project_root: Path, name: str) -> ProjectManifest:
    """Remove a declaration and return the manifest validated for that write."""
    path = manifest_path(project_root)
    original, data = _read_payload(path)
    skillfile_deprecations.require_writable(data)
    skills = data.get("skills")
    if not isinstance(skills, list):
        raise ManifestError("Skillfile field 'skills' must be a list")
    kept = [entry for entry in skills if not (isinstance(entry, dict) and entry.get("name") == name)]
    if len(kept) == len(skills):
        raise ManifestError(f"Skill not declared in Skillfile: {name}")
    data["skills"] = kept
    updated = parse_manifest(data, path)
    _write_payload(path, data, original)
    return updated


def _read_payload(path: Path) -> tuple[bytes, dict[str, Any]]:
    try:
        raw = protocol_json.read_bytes(path, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ManifestError(f"Skillfile.json not found at {path}; run 'csk init' first") from exc
    except OSError as exc:
        raise ManifestError(f"Cannot read Skillfile at {path}: {exc}") from exc
    try:
        data = protocol_json.loads(raw)
    except protocol_json.ProtocolJSONError as exc:
        raise ManifestError(f"Malformed JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError(f"{path} must contain a JSON object")
    return raw, data


def _write_payload(path: Path, data: dict[str, Any], expected: bytes) -> None:
    _write_skillfile_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", expected=expected)


def load_manifest(
    project_root: Path,
    *,
    allow_schema_2: bool | None = None,
    scope: skillfile_v2.SkillfileScope = "project",
) -> ProjectManifest | None:
    """Load the project manifest, distinguishing absence from failure.

    Only a missing Skillfile reports ``None``. Any other I/O failure
    refuses, so an unreadable Skillfile is never mistaken for a
    missing one.
    """

    path = manifest_path(project_root)
    try:
        raw = protocol_json.read_bytes(path, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise ManifestError(f"Cannot read Skillfile at {path}: {exc}") from exc
    try:
        data = protocol_json.loads(raw)
    except protocol_json.ProtocolJSONError as exc:
        raise ManifestError(f"Malformed JSON in {path}: {exc}") from exc
    return parse_manifest(data, path, allow_schema_2=allow_schema_2, scope=scope)


def parse_manifest(
    data: dict[str, Any],
    path: Path,
    *,
    skill_extension_fields: set[str] | None = None,
    allow_schema_2: bool | None = None,
    scope: skillfile_v2.SkillfileScope = "project",
) -> ProjectManifest:
    resolved_scope = skillfile_v2.check_scope(scope)
    if not isinstance(data, dict):
        raise ManifestError(f"{path} must contain a JSON object")
    skillfile_deprecations.warn(data)
    schema = data.get("schema_version")
    if "ignore_mode" in data and (
        resolved_scope != "project" or schema not in (2, 3)
        or not isinstance(data["ignore_mode"], str)
        or data["ignore_mode"] not in ("exclude", "gitignore")
    ):
        raise SourceError(
            "ignore_mode_invalid",
            "ignore_mode requires a project Skillfile schema 2 or 3 and either 'exclude' or 'gitignore'",
        )
    if (
        isinstance(schema, int)
        and not isinstance(schema, bool)
        and schema in (SCHEMA_VERSION_2, SCHEMA_VERSION_3)
    ):
        if schema == SCHEMA_VERSION_3 and resolved_scope != "project":
            raise ManifestError(
                "Unsupported Skillfile schema_version 3; this Skillfile requires a newer csk"
            )
        # ``allow_schema_2`` remains in the signature for source compatibility.
        # Schema 2 is now supported independently of legacy opt-in settings.
        return _parse_v2(
            data,
            path,
            skill_extension_fields=skill_extension_fields,
            scope=resolved_scope,
            schema_version=schema,
        )
    unknown_top = sorted(set(data) - {"schema_version", "project", "agents", "locale", "skills"})
    if unknown_top:
        raise ManifestError(f"Skillfile has unsupported field(s): {', '.join(unknown_top)}")
    if schema is None:
        raise ManifestError(f"{path} is missing required field 'schema_version'")
    if not isinstance(schema, int) or isinstance(schema, bool):
        raise ManifestError(f"{path} field 'schema_version' must be an integer, got {schema!r}")
    if schema != SCHEMA_VERSION:
        raise ManifestError(
            f"Unsupported Skillfile schema_version {schema}; this Skillfile requires a newer csk"
        )

    project_alias = _parse_project_alias(data, path)
    agents = _parse_agents(data)
    locale = _parse_locale(data)

    raw_skills = data.get("skills")
    if not isinstance(raw_skills, list):
        raise ManifestError("Skillfile requires field 'skills' as a list")

    skills: list[SkillDecl] = []
    seen_names: set[str] = set()
    for index, raw in enumerate(raw_skills):
        if not isinstance(raw, dict):
            raise ManifestError(f"Skill declaration at index {index} must be an object")
        # Legacy precedence (byte-identical to schema 1): the duplicate-name
        # check runs immediately after the name grammar, before source/git/ref
        # validation. A duplicate entry with an invalid source still reports
        # the duplicate, not the source error.
        name = _legacy_skill_name(raw, index, skill_extension_fields=skill_extension_fields)
        if name in seen_names:
            raise ManifestError(f"Duplicate skill name in Skillfile: {name}")
        seen_names.add(name)
        skills.append(_finish_legacy_skill(raw, name))

    return ProjectManifest(
        path=path,
        project_alias=project_alias,
        agents=list(agents),
        locale=locale,
        skills=skills,
    )


def _parse_v2(
    data: dict[str, Any],
    path: Path,
    *,
    skill_extension_fields: set[str] | None,
    scope: skillfile_v2.SkillfileScope,
    schema_version: int = SCHEMA_VERSION_2,
) -> ProjectManifest:
    allowed = {"schema_version", "project", "agents", "locale", "skills", "sources", "ignore_mode"}
    if schema_version == SCHEMA_VERSION_3:
        allowed.add("mcp_servers")
    unknown_top = sorted(set(data) - allowed)
    if unknown_top:
        raise ManifestError(f"Skillfile has unsupported field(s): {', '.join(unknown_top)}")

    project_alias = _parse_project_alias(data, path)
    agents = _parse_agents(data)
    locale = _parse_locale(data)
    if "sources" not in data:
        sources: dict[str, skillfile_v2.SourceAcquisition] = {}
    else:
        sources = skillfile_v2.parse_sources(data["sources"], scope=scope)

    raw_skills = data.get("skills")
    if not isinstance(raw_skills, list):
        raise ManifestError("Skillfile requires field 'skills' as a list")

    skills: list[SkillDecl] = []
    selectors: list[skillfile_v2.SkillSelector] = []
    seen_names: dict[str, str] = {}
    for index, raw in enumerate(raw_skills):
        if not isinstance(raw, dict):
            raise ManifestError(f"Skill declaration at index {index} must be an object")
        if "from" in raw:
            selector = skillfile_v2.parse_selector(raw, index, sources=sources)
            if isinstance(selector, skillfile_v2.IndividualSelector):
                if selector.name in seen_names:
                    raise SourceError(
                        CODE_NAME_CONFLICT,
                        f"Duplicate skill name in Skillfile: {selector.name}",
                    )
                seen_names[selector.name] = "selector"
            selectors.append(selector)
            continue
        name = _legacy_skill_name(raw, index, skill_extension_fields=skill_extension_fields)
        if name in seen_names:
            if seen_names[name] == "legacy":
                raise ManifestError(f"Duplicate skill name in Skillfile: {name}")
            raise SourceError(
                CODE_NAME_CONFLICT,
                f"Duplicate skill name in Skillfile: {name}",
            )
        seen_names[name] = "legacy"
        skills.append(_finish_legacy_skill(raw, name))

    return ProjectManifest(
        path=path,
        project_alias=project_alias,
        agents=list(agents),
        locale=locale,
        skills=skills,
        schema_version=schema_version,
        sources=sources,
        selectors=selectors,
        manifest_sha256=skillfile_v2.manifest_sha256(data),
        mcp_servers=data.get("mcp_servers", {}),
        ignore_mode=data.get("ignore_mode"),
    )


def _legacy_skill_name(
    raw: dict[str, Any], index: int, *, skill_extension_fields: set[str] | None
) -> str:
    """Validate unknown fields and the skill name; the caller checks duplicates next."""
    allowed_skill_fields = {
        "name",
        "source",
        "git",
        "tag",
        "branch",
        "revision",
        *(skill_extension_fields or set()),
    }
    unknown = sorted(set(raw) - allowed_skill_fields)
    if unknown:
        raise ManifestError(f"Skill declaration at index {index} has unsupported field(s): {', '.join(unknown)}")
    name = raw.get("name")
    if not isinstance(name, str) or not name:
        raise ManifestError(f"Skill declaration at index {index} requires non-empty string 'name'")
    if not is_valid_identifier(name):
        raise ManifestError(f"Skill name {name!r} {IDENTIFIER_RULE}")
    return name


def _finish_legacy_skill(raw: dict[str, Any], name: str) -> SkillDecl:
    """Validate source/git/ref after the duplicate-name check (legacy order)."""
    source = raw.get("source", name)
    if not isinstance(source, str) or not source:
        raise ManifestError(f"Skill {name!r} field 'source' must be a non-empty string")
    if not is_valid_portable_path(source):
        raise ManifestError(f"Skill {name!r} field 'source' must be a portable relative path")

    git_url = raw.get("git")
    if git_url is not None and (not isinstance(git_url, str) or not git_url):
        raise ManifestError(f"Skill {name!r} field 'git' must be a non-empty string when present")

    if git_url is not None and any(unicodedata.category(char) == "Cc" for char in git_url):
        raise ManifestError(f"Skill {name!r} field 'git' must not contain control characters")

    ref_keys = [key for key in ("tag", "branch", "revision") if key in raw]
    if len(ref_keys) != 1:
        raise ManifestError(f"Skill {name!r} must specify exactly one of tag, branch, or revision")
    ref_kind = ref_keys[0]
    ref_value = raw[ref_kind]
    if not isinstance(ref_value, str) or not ref_value:
        raise ManifestError(f"Skill {name!r} field '{ref_kind}' must be a non-empty string")

    return SkillDecl(name=name, source=source, ref=SkillRef(ref_kind, ref_value), git=git_url)


def _parse_agents(data: dict[str, Any]) -> list[str]:
    agents = data.get("agents", [])
    if not _is_str_list(agents):
        raise ManifestError("Skillfile field 'agents' must be a list of strings")
    if len(set(agents)) != len(agents) or any(not is_valid_identifier(agent) for agent in agents):
        raise ManifestError("Skillfile field 'agents' must contain unique portable identifiers")
    return list(agents)


def _parse_locale(data: dict[str, Any]) -> str | None:
    locale = data.get("locale")
    if locale is not None and (not isinstance(locale, str) or not is_valid_locale(locale)):
        raise ManifestError("Skillfile field 'locale' must be a 1-64 character ASCII locale selector")
    return locale


def _parse_project_alias(data: dict[str, Any], path: Path) -> str | None:
    project = data.get("project")
    if project is None:
        return None
    if not isinstance(project, dict):
        raise ManifestError("Skillfile field 'project' must be an object when present")
    unknown = sorted(set(project) - {"alias"})
    if unknown:
        raise ManifestError(f"Skillfile field 'project' has unsupported field(s): {', '.join(unknown)}")
    alias = project.get("alias")
    if alias is None:
        return None
    if (
        not isinstance(alias, str)
        or not alias
        or len(alias) > 128
        or any(unicodedata.category(character) == "Cc" for character in alias)
    ):
        raise ManifestError(
            f"{path} field 'project.alias' must be a non-empty control-free string of at most 128 characters"
        )
    return alias


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)
