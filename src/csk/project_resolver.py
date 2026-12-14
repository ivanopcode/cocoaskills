from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from . import config, git_ops, identifiers, locking, manifest
from .config import DEFAULT_WORKTREE_ALIAS_PATTERN
from .tool_paths import resolve_tool


class ProjectResolutionError(Exception):
    pass


SHARED_BRANCHES = {"main", "master", "develop", "development", "dev", "trunk"}
ALIAS_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")


@dataclass(frozen=True)
class ResolvedProject:
    project_alias: str
    checkout_alias: str
    root: Path
    skillfile: Path
    branch: str | None
    task_id: str | None
    path_hash: str


def resolve(
    start: Path,
    *,
    worktree_alias_pattern: str = DEFAULT_WORKTREE_ALIAS_PATTERN,
    allow_schema_2: bool | None = None,
) -> ResolvedProject:
    root = find_project_root(start)
    project_manifest = manifest.load_manifest(root, allow_schema_2=allow_schema_2)
    if project_manifest is None:
        raise ProjectResolutionError(f"Skillfile.json not found at project root: {root}")

    project_alias = clean_alias(project_manifest.project_alias or root.name)
    if not project_alias:
        raise ProjectResolutionError(f"Cannot derive project alias for {root}")

    branch = git_branch(root)
    task_id = task_id_from_branch(branch, worktree_alias_pattern)
    path_hash = stable_path_hash(root)
    if branch and branch not in SHARED_BRANCHES:
        checkout_alias = f"{project_alias}-{task_id}-{path_hash}" if task_id else f"{project_alias}-worktree-{path_hash}"
    else:
        checkout_alias = project_alias

    return ResolvedProject(
        project_alias=project_alias,
        checkout_alias=checkout_alias,
        root=root,
        skillfile=root / manifest.MANIFEST_NAME,
        branch=branch,
        task_id=task_id,
        path_hash=path_hash,
    )


def find_project_root(start: Path) -> Path:
    current = start.expanduser()
    if not current.is_absolute():
        current = Path.cwd() / current
    if current.is_file():
        current = current.parent
    try:
        current = current.resolve()
    except FileNotFoundError as exc:
        raise ProjectResolutionError(f"project path does not exist: {start}") from exc

    for candidate in (current, *current.parents):
        if (candidate / manifest.MANIFEST_NAME).exists():
            return candidate
    raise ProjectResolutionError(f"Skillfile.json not found at or above: {current}")


def git_branch(project_root: Path) -> str | None:
    for args in (["branch", "--show-current"], ["rev-parse", "--abbrev-ref", "HEAD"]):
        proc = git_ops.run_git(
            [resolve_tool("git"), "-C", str(project_root), *args],
            text=True,
            capture_output=True,
            check=False,
        )
        branch = proc.stdout.strip()
        if proc.returncode == 0 and branch and branch != "HEAD":
            return branch
    return None


def task_id_from_branch(branch: str | None, pattern: str) -> str | None:
    if not branch:
        return None
    match = re.search(pattern, branch, re.IGNORECASE)
    if not match:
        return None
    value = match.group(1) if match.groups() else match.group(0)
    return value.lower()


def stable_path_hash(path: Path) -> str:
    return hashlib.sha1(str(path.resolve()).encode("utf-8")).hexdigest()[:4]


def clean_alias(value: str) -> str:
    cleaned = ALIAS_CLEAN_RE.sub("-", value.strip().lower()).strip("-")
    return re.sub(r"-{2,}", "-", cleaned)


def _looks_like_path_target(value: str) -> bool:
    return (
        value in {".", "..", "~"}
        or value.startswith(("./", "../", "~/"))
        or "/" in value
        or "\\" in value
        or Path(value).is_absolute()
    )


def match_registered_project(
    cfg: config.GlobalConfig,
    target: str | Path | None = None,
    *,
    cwd: Path | None = None,
) -> config.ProjectConfig | None:
    """Match an alias, '.', or filesystem path to a registered ProjectConfig via canonical physical identity."""
    if isinstance(target, str) and not _looks_like_path_target(target):
        return cfg.projects.get(target)
    base_dir = cwd if cwd is not None else Path.cwd()
    if target is None:
        candidate = base_dir
    else:
        candidate = Path(target).expanduser()
        if not candidate.is_absolute():
            candidate = base_dir / candidate
    try:
        target_identity = locking.canonical_project_identity(candidate)
    except locking.LockError:
        return None
    target_path = Path(target_identity)
    best_ancestor: tuple[int, config.ProjectConfig] | None = None
    for alias in sorted(cfg.projects):
        project = cfg.projects[alias]
        try:
            proj_identity = locking.canonical_project_identity(project.path)
        except locking.LockError:
            continue
        if proj_identity == target_identity:
            return project
        proj_path = Path(proj_identity)
        if target_path.is_relative_to(proj_path):
            depth = len(proj_path.parts)
            if best_ancestor is None or depth > best_ancestor[0]:
                best_ancestor = (depth, project)
    return best_ancestor[1] if best_ancestor is not None else None


def resolve_project_binding(
    cfg: config.GlobalConfig,
    target: str | Path | None = None,
    *,
    cwd: Path | None = None,
) -> tuple[Path, config.ProjectConfig | None]:
    """Resolve a target alias or path to ``(physical_dir, matched_project)`` for ``csk run``."""
    base_dir = cwd if cwd is not None else Path.cwd()
    if isinstance(target, str) and not _looks_like_path_target(target):
        project = cfg.projects.get(target)
        if project is None:
            if identifiers.is_valid_identifier(target):
                raise ValueError(f"project_unknown: Unknown project alias: {target}")
            raise ValueError("project_unknown: Unknown project alias")
        try:
            resolved = project.path.expanduser().resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError("environment_cwd_invalid") from exc
        if not resolved.is_dir():
            raise ValueError("environment_cwd_invalid")
        return resolved, project

    if target is None:
        candidate = base_dir
    else:
        candidate = Path(target).expanduser()
        if not candidate.is_absolute():
            candidate = base_dir / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("environment_cwd_invalid") from exc
    if not resolved.is_dir():
        raise ValueError("environment_cwd_invalid")
    return resolved, match_registered_project(cfg, resolved, cwd=base_dir)
