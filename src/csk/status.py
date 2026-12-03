from __future__ import annotations

from . import protocol_json
from .terminal import terminal_text

import json
import sys
from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import (
    closure,
    build_repository_pipeline,
    config as config_module,
    dev_substitutions,
    git_ops,
    gitignore_gate,
    hashing,
    hook_trust,
    hybrid,
    install_marker,
    installer,
    manifest,
    mcp_project,
    published_trees,
    snapshot,
    shims,
)
from .builds import cache as build_cache
from .builds import currentness as build_currentness
from .builds import go_v1
from .builds import metadata as build_metadata
from .builds import planner as build_planner
from .builds import source as build_source
from .builds import toolchain as build_toolchain
from .config import GlobalConfig, ProjectConfig
from .sources import diagnostics as source_diagnostics
from .sources import errors as source_errors
from .sources import publish as source_publish


@dataclass(frozen=True)
class SkillStatus:
    name: str
    ref_kind: str
    ref: str
    installed_commit: str | None
    resolved_commit: str | None
    label: str
    detail: str | None = None


@dataclass(frozen=True)
class ProjectStatus:
    alias: str
    path: Path
    skillfile_present: bool
    skills: list[SkillStatus]
    substitutions: tuple[str, ...] = ()
    builds: tuple[build_currentness.BuildStatus, ...] = ()
    errors: tuple[str, ...] = ()
    capability_evidence: Mapping[str, object] | None = None
    capability_evidence_error: str | None = None
    mcp: tuple[mcp_project.ReportRow, ...] | None = None
    legacy_ignore: bool = False
    shell_hook_files: tuple[dict[str, str], ...] = ()

    @property
    def clean(self) -> bool:
        return (
            self.skillfile_present
            and not self.errors
            and all(row["state"] != "shell_hook_env_changed" for row in self.shell_hook_files)
            and all(skill.label == "up-to-date" for skill in self.skills)
            and all(build.current for build in self.builds)
            and all(row.action in {"current", "skipped: unsupported", "updated (informational)"} for row in self.mcp or ())
        )


@dataclass(frozen=True)
class _MarkerInspection:
    status: SkillStatus
    marker: install_marker.InstallMarker | None
    raw: bytes | None
    build_boundary_error: tuple[str, str] | None = None


def collect_status(
    config: GlobalConfig,
    *,
    alias: str | None = None,
) -> list[ProjectStatus]:
    statuses = [
        _collect_project_status(config, project)
        for project in _selected_projects(config, alias)
    ]
    unavailable: str | None = None
    try:
        approvals = hook_trust.status_records(config.path.parent)
    except (OSError, ValueError) as exc:
        # Untrusted approval state grants nothing; every fragment is reported
        # as unapproved with the reason instead of aborting status (8.5, 8.6).
        approvals, unavailable = {}, str(exc)
    return _attach_capability_evidence([
        replace(project, shell_hook_files=hook_trust.status_files(
            config.path.parent, project.path, approvals, unavailable))
        for project in statuses
    ])


def collect_global_status(config: GlobalConfig) -> ProjectStatus:
    csk_home = config.path.parent
    root = csk_home / "global"
    global_manifest = manifest.load_manifest(root)
    if global_manifest is None:
        return ProjectStatus("global", root, False, [])
    if global_manifest.schema_version == 2:
        return ProjectStatus(
            "global",
            root,
            True,
            [],
            (),
            (),
            (
                "Global Skillfile schema_version 2 is unsupported; "
                "global installs require schema_version 1",
            ),
        )
    status = _collect_scope(
        config,
        alias="global",
        path=root,
        scope_manifest=global_manifest,
        effective_manifest=global_manifest,
        substitutions={},
        substitution_lines=(),
        skills_root=root / "skills",
        bin_dir=root / "bin",
        hybrid_store_names=frozenset(),
        effective_locale=global_manifest.locale or config.preferred_locale,
        agents=global_manifest.agents or config.default_agents,
        generation_paths=(root / manifest.MANIFEST_NAME, root / "skills", root / "bin"),
    )
    return _attach_capability_evidence([status])[0]


def _schema2_status_error_row(item: str, *, terminal: bool = False) -> str:
    """Render one evaluated status error for the operator.

    Items carrying a stable table code (the ``code: detail`` shape of
    a source or policy diagnostic) render through the one renderer,
    exactly like check and install, so every class reaches the
    operator with its remediation line on every surface. Anything else
    is sanitized prose without a remediation claim.
    """

    code, separator, reason = item.partition(": ")
    if separator and code in source_diagnostics.REMEDIATION_BY_CODE:
        # Collection retains the historical JSON text. Display reconstructs only
        # the table-owned layout; all remaining reason text is untrusted data.
        suffix = "\nremediation: " + source_diagnostics.REMEDIATION_BY_CODE[code]
        if terminal:
            reason = reason.removesuffix(suffix)
        return source_diagnostics.format_diagnostic(code, reason, terminal=terminal)
    return terminal_text(item) if terminal else source_errors.sanitize_detail(item)


def _collect_schema2_project_status(
    config: GlobalConfig,
    project: ProjectConfig,
    project_manifest: manifest.ProjectManifest,
    substitution_lines: tuple[str, ...],
) -> ProjectStatus:
    """Collect read-only currentness for one schema-2 project.

    Verdicts come from the atomic source publisher: lock members are
    revalidated against their locked sources and installed markers,
    live outputs are compared against the locked desired state, and
    anything but up-to-date is reported without writing anything.
    """

    evaluated = source_publish.evaluate_schema2_installation(
        home=config.path.parent,
        project_path=project.path,
        manifest_value=project_manifest,
        agents=tuple(
            project_manifest.agents or project.agents or config.default_agents
        ),
        locale_value=project_manifest.locale or config.preferred_locale,
        alias=project.alias,
        adapter_mode=config.adapter_mode,
        config=config,
    )
    lock_ref = evaluated.lock_sha256[:16] if evaluated.lock_sha256 else "no-lock"
    skills = [
        SkillStatus(
            name=verdict.name,
            ref_kind="lock",
            ref=lock_ref,
            installed_commit=verdict.marker_snapshot,
            resolved_commit=verdict.locked_snapshot,
            label=verdict.label,
            detail=source_errors.sanitize_detail(verdict.detail),
        )
        for verdict in evaluated.members
    ]
    return ProjectStatus(
        project.alias,
        project.path,
        True,
        skills,
        substitution_lines,
        (),
        tuple(_schema2_status_error_row(item) for item in evaluated.errors),
    )


def _collect_project_status(
    config: GlobalConfig,
    project: ProjectConfig,
) -> ProjectStatus:
    try:
        substitutions = dev_substitutions.load_substitutions(project.path)
        substitution_lines = tuple(
            f"{item.name} -> {item.describe()}"
            for item in substitutions.values()
        )
    except dev_substitutions.DevSubstitutionError as exc:
        substitutions = {}
        substitution_lines = (f"error: {exc}",)

    project_manifest = manifest.load_manifest(project.path)
    if project_manifest is None:
        return ProjectStatus(
            project.alias,
            project.path,
            False,
            [],
            substitution_lines,
        )
    ignore_mode = gitignore_gate.effective_mode(project.path, project_manifest.ignore_mode)
    legacy_ignore = project_manifest.ignore_mode is None and ignore_mode == "gitignore"
    if project_manifest.schema_version in (2, 3):
        result = _collect_schema2_project_status(
            config, project, project_manifest, substitution_lines
        )
        if project_manifest.schema_version == 3:
            try:
                rows = mcp_project.status_project(
                    project.path,
                    project_manifest.agents or project.agents or config.default_agents,
                    project_manifest.mcp_servers,
                    config.path.parent,
                )
                result = replace(result, mcp=rows)
            except (mcp_project.McpProjectError, OSError) as exc:
                unsupported = tuple(row for row in mcp_project.declaration_refusal_rows(
                    project_manifest.mcp_servers, (), "mcp_declaration_invalid"
                ) if row.path is None)
                result = replace(result, mcp=unsupported, errors=(*result.errors, str(exc)))
        return replace(result, legacy_ignore=legacy_ignore)

    errors: list[str] = []
    csk_home = config.path.parent
    try:
        hybrid_decls = hybrid.load_hybrid_decls(csk_home)
    except hybrid.HybridError as exc:
        hybrid_decls = []
        errors.append(str(exc))
    aliases = tuple(
        value
        for value in (
            project.alias,
            project.project_alias,
            project_manifest.project_alias,
        )
        if value
    )
    applicable = [
        item
        for item in hybrid_decls
        if hybrid.applies_to_project(
            item,
            aliases=aliases,
            project_path=project.path,
        )
    ]
    declared = {item.name for item in project_manifest.skills}
    hybrid_direct = [
        item.decl for item in applicable if item.decl.name not in declared
    ]
    effective_manifest = (
        replace(
            project_manifest,
            skills=[*project_manifest.skills, *hybrid_direct],
        )
        if hybrid_direct
        else project_manifest
    )

    # Determine the shared hybrid-store boundary with the same graph rule the
    # installer uses.  The actual set is recomputed after closure expansion.
    result = _collect_scope(
        config,
        alias=project.alias,
        path=project.path,
        scope_manifest=project_manifest,
        effective_manifest=effective_manifest,
        substitutions=substitutions,
        substitution_lines=substitution_lines,
        skills_root=project.path / ".agents" / "skills",
        bin_dir=project.path / ".agents" / "bin",
        hybrid_store_names=None,
        effective_locale=project_manifest.locale or config.preferred_locale,
        agents=project_manifest.agents or project.agents or config.default_agents,
        generation_paths=(
            project.path / manifest.MANIFEST_NAME,
            project.path / dev_substitutions.DEV_MANIFEST_NAME,
            project.path / ".agents" / "skills",
            project.path / ".agents" / "bin",
            csk_home / "hybrid" / manifest.MANIFEST_NAME,
            csk_home / "hybrid" / "skills",
        ),
        project_declared=declared,
        declaration_bases={decl.name: hybrid.hybrid_root(csk_home) for decl in hybrid_direct},
    )
    if errors:
        result = replace(result, errors=(*result.errors, *errors))
    return replace(result, legacy_ignore=legacy_ignore)


def _collect_scope(
    config: GlobalConfig,
    *,
    alias: str,
    path: Path,
    scope_manifest: manifest.ProjectManifest,
    effective_manifest: manifest.ProjectManifest,
    substitutions: dict[str, dev_substitutions.Substitution],
    substitution_lines: tuple[str, ...],
    skills_root: Path,
    bin_dir: Path,
    hybrid_store_names: frozenset[str] | None,
    effective_locale: str | None,
    agents: list[str],
    generation_paths: tuple[Path, ...],
    project_declared: set[str] | None = None,
    declaration_bases: Mapping[str, Path] | None = None,
) -> ProjectStatus:
    csk_home = config.path.parent
    try:
        with ExitStack() as stack:
            nodes = closure.build_closure(
                config,
                effective_manifest,
                substitutions,
                use_cache=True,
                fetch_existing=False,
                stack=stack,
                read_only=True,
                declaration_bases=declaration_bases,
            )
            if hybrid_store_names is None:
                hybrid_store_names = frozenset(
                    installer._hybrid_store_names(
                        nodes,
                        project_declared or set(),
                    )
                )
            return _collect_resolved_scope(
                config,
                alias=alias,
                path=path,
                scope_manifest=scope_manifest,
                nodes=nodes,
                skills_root=skills_root,
                bin_dir=bin_dir,
                hybrid_store_names=hybrid_store_names,
                effective_locale=effective_locale,
                agents=agents,
                substitution_lines=substitution_lines,
                generation_paths=generation_paths,
                stack=stack,
            )
    except Exception as exc:  # noqa: BLE001 - status must preserve per-scope diagnostics
        skills = [
            _basic_skill_status(config, skills_root, decl)
            for decl in scope_manifest.skills
        ]
        builds = _unavailable_recorded_builds(
            skills_root,
            scope_manifest.skills,
            detail="Build currentness unknown because scope closure resolution failed",
        )
        return ProjectStatus(
            alias=alias,
            path=path,
            skillfile_present=True,
            skills=skills,
            substitutions=substitution_lines,
            builds=builds,
            errors=(str(exc),),
        )


def _collect_resolved_scope(
    config: GlobalConfig,
    *,
    alias: str,
    path: Path,
    scope_manifest: manifest.ProjectManifest,
    nodes: list[closure.ClosureNode],
    skills_root: Path,
    bin_dir: Path,
    hybrid_store_names: frozenset[str],
    effective_locale: str | None,
    agents: list[str],
    substitution_lines: tuple[str, ...],
    generation_paths: tuple[Path, ...],
    stack: ExitStack,
) -> ProjectStatus:
    csk_home = config.path.parent
    cache_backend = build_cache.cache_for_manager_home(csk_home)
    providers: list[build_planner.BuildProvider] = []
    provider_identities: dict[str, build_source.BuildSourceIdentity] = {}
    provider_errors: dict[str, tuple[str, str]] = {}
    for node in nodes:
        active = installer._active_local_build_command_names(node)
        if not active:
            continue
        persistent_snapshot = snapshot.snapshot_dir(
            csk_home,
            node.decl.source,
            node.resolved.commit,
        )
        if node.snapshot != persistent_snapshot:
            provider_errors[node.name] = (
                "build-source-unavailable",
                f"required raw snapshot is missing: {persistent_snapshot}",
            )
            continue
        try:
            frozen = stack.enter_context(
                build_source.freeze_snapshot(node.snapshot)
            )
            provider = build_planner.provider_from_spec(
                node.name,
                frozen,
                node.spec,
                active_commands=active,
            )
        except build_planner.BuildPlanningError as exc:
            provider_errors[node.name] = (_planning_label(exc.code), str(exc))
        except Exception as exc:  # noqa: BLE001 - raw snapshot failures are status rows
            provider_errors[node.name] = (
                "build-source-unavailable",
                str(exc),
            )
        else:
            providers.append(provider)
            provider_identities[node.name] = frozen.identity

    marker_inspections: dict[str, _MarkerInspection] = {}
    for node in nodes:
        is_hybrid = node.name in hybrid_store_names
        node_skills_root = (
            csk_home / "hybrid" / "skills"
            if is_hybrid
            else skills_root
        )
        marker_inspections[node.name] = _inspect_node_marker(
            node,
            node_skills_root / node.name,
            runtime_dir=csk_home / "runtime" / node.name / node.resolved.commit,
            effective_locale=(
                config.preferred_locale
                if is_hybrid and node.context_active
                else effective_locale
                if node.context_active
                else None
            ),
            agents=(
                []
                if is_hybrid or not node.context_active
                else agents
            ),
            expected_build_source=provider_identities.get(node.name),
            is_hybrid=is_hybrid,
        )

    planned: dict[tuple[str, str], build_planner.BuildPlan] = {}
    plannable_providers = [
        provider
        for provider in providers
        if marker_inspections[provider.name].build_boundary_error is None
    ]
    if plannable_providers:
        try:
            operator_path = build_toolchain.capture_operator_search_path()
            probe = build_planner.FilesystemGenerationProbe(
                (
                    config.path,
                    csk_home / "builds",
                    *generation_paths,
                    *(node.snapshot for node in nodes),
                )
            )
            plans = build_planner.plan_builds(
                plannable_providers,
                manager_home=csk_home,
                operator_search_path=operator_path,
                go_future_families=config_module.resolve_go_future_families(
                    config.builds
                ),
                forbidden_roots=(
                    path,
                    config.skills_root,
                    *(node.repo for node in nodes),
                ),
                cache_backend=cache_backend,
                generation_probe=probe,
                expected_generation=probe.capture(),
                max_generation_attempts=1,
                read_only_preflight=True,
            )
            planned = {(plan.provider, plan.command): plan for plan in plans}
        except build_planner.BuildPlanningError as exc:
            for provider in plannable_providers:
                provider_errors[provider.name] = (
                    _planning_label(exc.code),
                    str(exc),
                )
        except Exception as exc:  # noqa: BLE001 - toolchain status is non-current
            for provider in plannable_providers:
                provider_errors[provider.name] = (
                    "unusable-build-toolchain",
                    str(exc),
                )

    statuses: list[SkillStatus] = []
    build_statuses: list[build_currentness.BuildStatus] = []
    direct_names = {decl.name for decl in scope_manifest.skills}
    for node in nodes:
        node_skills_root = (
            csk_home / "hybrid" / "skills"
            if node.name in hybrid_store_names
            else skills_root
        )
        installed_dir = node_skills_root / node.name
        marker_inspection = marker_inspections[node.name]
        node_builds = _node_build_statuses(
            config,
            node,
            marker_inspection,
            planned,
            provider_errors,
            cache_backend,
            bin_dir,
        )
        if (
            marker_inspection.raw is not None
            and any(build.current for build in node_builds)
            and not _marker_bytes_unchanged(
                installed_dir / ".csk-install.json",
                marker_inspection.raw,
            )
        ):
            node_builds = tuple(
                replace(
                    build,
                    label="build-state-changed",
                    detail="install marker changed during read-only status",
                )
                if build.current
                else build
                for build in node_builds
            )
        skill_status = marker_inspection.status
        if any(not build.current for build in node_builds) and skill_status.label == "up-to-date":
            first = next(build for build in node_builds if not build.current)
            skill_status = replace(
                skill_status,
                label="build-drift",
                detail=f"{first.command}: {first.label}: {first.detail}",
            )
        # Direct declarations retain their familiar order; closure-only
        # providers follow and remain visible because their builds and markers
        # are equally capable of making the installed closure non-current.
        statuses.append(skill_status)
        build_statuses.extend(node_builds)

    statuses.sort(
        key=lambda item: (
            0 if item.name in direct_names else 1,
            item.name.encode("utf-8"),
        )
    )
    build_statuses.sort(
        key=lambda item: (
            item.provider.encode("utf-8"),
            item.command.encode("utf-8"),
        )
    )
    return ProjectStatus(
        alias=alias,
        path=path,
        skillfile_present=True,
        skills=statuses,
        substitutions=substitution_lines,
        builds=tuple(build_statuses),
    )


def _inspect_node_marker(
    node: closure.ClosureNode,
    installed_dir: Path,
    *,
    runtime_dir: Path,
    effective_locale: str | None,
    agents: list[str],
    expected_build_source: build_source.BuildSourceIdentity | None,
    is_hybrid: bool = False,
) -> _MarkerInspection:
    marker_path = installed_dir / ".csk-install.json"
    try:
        raw = protocol_json.read_bytes(marker_path)
    except FileNotFoundError:
        return _MarkerInspection(
            SkillStatus(
                node.name,
                node.resolved.kind,
                node.resolved.ref,
                None,
                node.resolved.commit,
                "missing",
            ),
            None,
            None,
            ("missing-build-marker", f"install marker is missing: {marker_path}"),
        )
    except OSError as exc:
        detail = f"unreadable install marker {marker_path}: {exc}"
        return _MarkerInspection(
            SkillStatus(
                node.name,
                node.resolved.kind,
                node.resolved.ref,
                None,
                node.resolved.commit,
                "error",
                detail,
            ),
            None,
            None,
            ("build-marker-drift", detail),
        )
    try:
        marker = install_marker.read_install_marker(raw)
    except install_marker.InstallMarkerError as exc:
        detail = f"invalid install marker {marker_path}: {exc}"
        return _MarkerInspection(
            SkillStatus(
                node.name,
                node.resolved.kind,
                node.resolved.ref,
                None,
                node.resolved.commit,
                "error",
                detail,
            ),
            None,
            raw,
            ("build-marker-drift", detail),
        )

    # A schema-2 marker carries a typed package instead of a legacy commit, so
    # it can never match a legacy closure node: it falls through to
    # manifest-drift below without touching legacy-only members.
    legacy_marker = (
        marker
        if isinstance(
            marker,
            (
                install_marker.InstallMarkerV1,
                install_marker.InstallMarkerV2,
                install_marker.InstallMarkerV3,
                install_marker.InstallMarkerV4,
            ),
        )
        else None
    )
    base = SkillStatus(
        node.name,
        node.resolved.kind,
        node.resolved.ref,
        legacy_marker.commit if legacy_marker is not None else None,
        node.resolved.commit,
        "up-to-date",
    )
    if legacy_marker is not None and legacy_marker.commit != node.resolved.commit:
        return _MarkerInspection(
            replace(base, label="update-available"),
            marker,
            raw,
            ("build-input-drift", "installed commit differs from the selected ref"),
        )
    expected_activation = install_marker.MarkerActivation(
        context=node.context_active,
        commands=tuple(
            sorted(
                node.active_commands()
                | installer._active_build_command_names(node)
            )
        ),
    )
    expected_closure = installer._expected_legacy_marker_closure(
        name=node.name,
        decl=node.decl,
        resolved=node.resolved,
        spec=node.spec,
        locale_value=effective_locale,
        agents=agents,
        activation=expected_activation,
        requirers=None if is_hybrid else node.consumers(),
        substituted=node.substituted,
    )
    common_current = (
        legacy_marker is not None
        and install_marker.legacy_marker_matches_closure(
            legacy_marker,
            expected_closure,
        )
    )
    if not common_current:
        return _MarkerInspection(
            replace(
                base,
                label="manifest-drift",
                detail="marker manifest or activation fields differ from the current closure",
            ),
            marker,
            raw,
            (
                "build-marker-drift",
                "marker manifest or activation fields differ from the current closure",
            ),
        )
    if installer._installed_context_exposes_build_roots(
        marker.to_json(),
        installed_dir,
        node.spec.build_roots,
    ):
        detail = "installed agent context exposes a declared build root"
        return _MarkerInspection(
            replace(base, label="build-drift", detail=detail),
            marker,
            raw,
            ("build-context-exposed", detail),
        )
    if _runtime_exposes_build_roots(runtime_dir, node.spec.build_roots):
        detail = "installed runtime exposes a declared build root"
        return _MarkerInspection(
            replace(base, label="build-drift", detail=detail),
            marker,
            raw,
            ("build-runtime-exposed", detail),
        )
    try:
        # A regenerable bytecode cache is tolerated, never drift.
        caches = published_trees.bytecode_cache_files(
            installed_dir, published_trees.context_inventory_from_files(marker.files)
        )
        actual_hash = installer.installed_context_sha256(installed_dir, caches)
        actual_files = tuple(name for name in _installed_files(installed_dir) if name not in caches)
    except Exception as exc:  # noqa: BLE001 - unsafe installed state is drift
        detail = f"could not validate installed content {installed_dir}: {exc}"
        return _MarkerInspection(
            replace(base, label="error", detail=detail),
            marker,
            raw,
            ("build-context-exposed", detail),
        )
    if marker.content_sha256 != actual_hash or marker.files != actual_files:
        return _MarkerInspection(
            replace(
                base,
                label="content-drift",
                detail="installed bytes or marker file references differ",
            ),
            marker,
            raw,
        )

    if isinstance(marker, install_marker.InstallMarkerV1):
        if node.spec.build_roots or installer._active_build_command_names(node):
            detail = "marker v1 cannot describe build-enabled state"
            return _MarkerInspection(
                replace(base, label="build-drift", detail=detail),
                marker,
                raw,
                ("build-marker-drift", detail),
            )
        return _MarkerInspection(base, marker, raw)

    if marker.build_roots != tuple(sorted(node.spec.build_roots)):
        detail = "marker build_roots differ from the current static descriptor"
        return _MarkerInspection(
            replace(base, label="build-drift", detail=detail),
            marker,
            raw,
            ("build-context-drift", detail),
        )
    active_builds = installer._active_build_command_names(node)
    active_local_builds = {
        name
        for name in active_builds
        if node.spec.commands[name].driver == "go-v1"
    }
    if active_local_builds:
        if expected_build_source is None:
            detail = "the selected raw snapshot could not be validated"
            return _MarkerInspection(
                replace(base, label="build-drift", detail=detail),
                marker,
                raw,
                ("build-source-unavailable", detail),
            )
        if marker.build_source != expected_build_source:
            detail = "marker build_source differs from the validated raw snapshot"
            return _MarkerInspection(
                replace(base, label="build-drift", detail=detail),
                marker,
                raw,
                ("build-source-drift", detail),
            )
    elif marker.build_source is not None:
        detail = "marker records a local build source with no active local build"
        return _MarkerInspection(
            replace(base, label="build-drift", detail=detail),
            marker,
            raw,
            ("build-command-drift", detail),
        )
    if not active_builds and marker.builds:
        detail = "marker records builds that are not active in the current closure"
        return _MarkerInspection(
            replace(base, label="build-drift", detail=detail),
            marker,
            raw,
            ("build-command-drift", detail),
        )
    return _MarkerInspection(base, marker, raw)


def _node_build_statuses(
    config: GlobalConfig,
    node: closure.ClosureNode,
    marker_inspection: _MarkerInspection,
    planned: Mapping[tuple[str, str], build_planner.BuildPlan],
    provider_errors: Mapping[str, tuple[str, str]],
    cache_backend: build_cache.BuildCacheBackend,
    bin_dir: Path,
) -> tuple[build_currentness.BuildStatus, ...]:
    marker_builds: Mapping[str, install_marker.MarkerBuild] = {}
    if isinstance(
        marker_inspection.marker,
        (
            install_marker.InstallMarkerV2,
            install_marker.InstallMarkerV3,
            install_marker.InstallMarkerV4,
        ),
    ):
        marker_builds = marker_inspection.marker.builds
    active = installer._active_build_command_names(node)
    commands = sorted(active | set(marker_builds))
    plan_wrapper = installer.SkillPlan(
        decl=node.decl,
        resolved=node.resolved,
        repo=node.repo,
        snapshot=node.snapshot,
        spec=node.spec,
    )
    path_entries = installer._runtime_path_entries(plan_wrapper, bin_dir)
    path_suffix = installer._runtime_path_suffix(plan_wrapper)
    result: list[build_currentness.BuildStatus] = []
    for name in commands:
        recorded = marker_builds.get(name)
        command = node.spec.commands.get(name)
        if command is None or command.type != "build":
            result.append(
                build_currentness.unavailable_status(
                    node.name,
                    name,
                    label="build-command-drift",
                    detail="marker records a command absent from the current build descriptor",
                    recorded=recorded,
                )
            )
            continue
        if isinstance(recorded, install_marker.InstallMarkerBuildV3) and recorded.driver == "go-repository-v1":
            result.append(
                _classify_external_build(
                    config=config,
                    node=node,
                    name=name,
                    command=command,
                    recorded=recorded,
                    bin_dir=bin_dir,
                    path_entries=path_entries,
                    path_suffix=path_suffix,
                    boundary_error=marker_inspection.build_boundary_error,
                )
            )
            continue
        provider_error = provider_errors.get(node.name)
        if provider_error is not None:
            label, detail = provider_error
            result.append(
                build_currentness.unavailable_status(
                    node.name,
                    name,
                    label=label,
                    detail=detail,
                    recorded=recorded,
                )
            )
            continue
        result.append(
            build_currentness.classify_build(
                csk_home=config.path.parent,
                bin_dir=bin_dir,
                provider=node.name,
                command=command,
                plan=planned.get((node.name, name)),
                recorded=recorded,
                cache_backend=cache_backend,
                path_entries=path_entries,
                path_suffix=path_suffix,
                boundary_error=marker_inspection.build_boundary_error,
            )
        )
    return tuple(result)


def _classify_external_build(
    *,
    config: GlobalConfig,
    node: closure.ClosureNode,
    name: str,
    command: Any,
    recorded: install_marker.InstallMarkerBuildV3,
    bin_dir: Path,
    path_entries: tuple[Path, ...],
    path_suffix: tuple[Path, ...],
    boundary_error: tuple[str, str] | None,
) -> build_currentness.BuildStatus:
    def result(label: str, detail: str) -> build_currentness.BuildStatus:
        return build_currentness.BuildStatus(
            provider=node.name,
            command=name,
            label=label,
            detail=detail,
            expected_cache_key=recorded.cache_key,
            recorded_cache_key=recorded.cache_key,
        )

    if boundary_error is not None:
        return result(*boundary_error)
    if command.driver != "go-repository-v1" or command.repository is None:
        return result("unsupported-build-driver", "descriptor and marker drivers differ")
    repository = node.spec.build_repositories.get(command.repository)
    if repository is None:
        return result("build-command-drift", "external repository declaration is missing")
    if (
        recorded.repository != repository.name
        or recorded.descriptor_target != command.target
        or recorded.declared_identity is None
        or recorded.declared_identity.kind != "network-git"
        or recorded.declared_identity.value != repository.identity
        or recorded.declared_locked_commit is None
        or recorded.declared_locked_commit.object_format
        != repository.locked_commit.object_format
        or recorded.declared_locked_commit.hex != repository.locked_commit.hex
        or recorded.declared_tag != repository.tag
    ):
        return result(
            "build-input-drift",
            "marker repository identity, lock, tag, or descriptor target differs",
        )
    store = build_repository_pipeline.DiskProtectedStore(
        config.path.parent / "external-builds"
    )
    try:
        hit = store.inspect_artifact(recorded.cache_key)
    except build_repository_pipeline.ExternalBuildError as exc:
        label = (
            "untrusted-build-cache"
            if exc.code == build_repository_pipeline.PROTECTED_BOUNDARY_UNTRUSTED
            else "corrupt-build-cache"
        )
        return result(label, str(exc))
    if hit is None:
        return result("missing-build-artifact", "protected external artifact is missing")
    artifact_path = (
        store.root
        / "artifacts"
        / recorded.cache_key.removeprefix("sha256:")
        / build_metadata.derived_cache_artifact_name(recorded.artifact_path)
    )
    try:
        activation = shims.select_external_build_activation(
            csk_home=config.path.parent,
            command=command,
            marker_build=recorded,
            receipt_bytes=hit.receipt,
            artifact_path=artifact_path,
        )
    except shims.ShimError as exc:
        return result("build-marker-drift", str(exc))
    shim_error = shims.inspect_bin_shim(
        bin_dir,
        name,
        activation.artifact_path,
        path_entries=path_entries,
        path_suffix=path_suffix,
    )
    if shim_error is not None:
        return result("build-shim-drift", shim_error)
    try:
        current = store.inspect_artifact(recorded.cache_key)
    except build_repository_pipeline.ExternalBuildError as exc:
        return result("build-state-changed", str(exc))
    if current != hit:
        return result(
            "build-state-changed",
            "protected external receipt or artifact changed during read-only status",
        )
    return result(
        "current",
        "marker, protected receipt-v2/artifact, and managed shim agree",
    )


def _installed_files(installed_dir: Path) -> tuple[str, ...]:
    return installer._installed_context_files(installed_dir)


def _runtime_exposes_build_roots(
    runtime_dir: Path,
    build_roots: tuple[str, ...],
) -> bool:
    """Fail closed when excluded build input appears in installed runtime."""

    for build_root in build_roots:
        installed_root = runtime_dir.joinpath(*build_root.split("/"))
        try:
            installed_root.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False


def _marker_bytes_unchanged(path: Path, expected: bytes) -> bool:
    try:
        return protocol_json.read_bytes(path) == expected
    except OSError:
        return False


def _planning_label(code: str) -> str:
    if code == "unsupported_build_driver":
        return "unsupported-build-driver"
    if code in {"concurrent_state_change", "snapshot_mutated"}:
        return "build-state-changed"
    if "toolchain" in code:
        return "unusable-build-toolchain"
    return "build-planning-error"


def _attach_capability_evidence(
    statuses: list[ProjectStatus],
) -> list[ProjectStatus]:
    index = next(
        (position for position, item in enumerate(statuses) if item.builds),
        None,
    )
    if index is None:
        return statuses
    evidence, error = _capability_evidence()
    updated = list(statuses)
    updated[index] = replace(
        updated[index],
        capability_evidence=evidence,
        capability_evidence_error=error,
    )
    return updated


def _capability_evidence() -> tuple[Mapping[str, object] | None, str | None]:
    try:
        platform, probes = go_v1.probe_native_controls(go_v1.ResourceLimits())
        record = go_v1.evidence_from_applied(
            platform,
            probes,
            [
                probe.name
                for probe in probes
                if probe.availability == go_v1.AVAILABILITY_AVAILABLE
            ],
        )
        go_v1.validate_capability_evidence(record, platform, probes)
        return record.to_dict(), None
    except Exception as exc:  # noqa: BLE001 - evidence never changes currentness
        return None, str(exc)


def _basic_skill_status(
    config: GlobalConfig,
    skills_root: Path,
    decl: manifest.SkillDecl,
) -> SkillStatus:
    try:
        resolved = git_ops.resolve_ref(
            config.skills_root / decl.source,
            decl.ref.kind,
            decl.ref.value,
        )
    except Exception as exc:  # noqa: BLE001 - preserve resolution diagnostics
        return SkillStatus(
            decl.name,
            decl.ref.kind,
            decl.ref.value,
            None,
            None,
            "error",
            str(exc),
        )
    marker_path = skills_root / decl.name / ".csk-install.json"
    try:
        marker = install_marker.read_install_marker(protocol_json.read_bytes(marker_path))
    except FileNotFoundError:
        return SkillStatus(
            decl.name,
            decl.ref.kind,
            decl.ref.value,
            None,
            resolved.commit,
            "missing",
        )
    except Exception as exc:  # noqa: BLE001 - preserve marker diagnostics
        return SkillStatus(
            decl.name,
            decl.ref.kind,
            decl.ref.value,
            None,
            resolved.commit,
            "error",
            str(exc),
        )
    # A schema-2 marker carries a typed package instead of a legacy commit and
    # can never match a legacy declaration: it reports update-available.
    if isinstance(
        marker,
        (
            install_marker.InstallMarkerV1,
            install_marker.InstallMarkerV2,
            install_marker.InstallMarkerV3,
            install_marker.InstallMarkerV4,
        ),
    ):
        installed_commit: str | None = marker.commit
    else:
        installed_commit = None
    if installed_commit != resolved.commit:
        return SkillStatus(
            decl.name,
            decl.ref.kind,
            decl.ref.value,
            installed_commit,
            resolved.commit,
            "update-available",
        )
    try:
        caches = published_trees.bytecode_cache_files(
            marker_path.parent, published_trees.context_inventory_from_files(marker.files)
        )
        actual_hash = installer.installed_context_sha256(marker_path.parent, caches)
    except Exception as exc:  # noqa: BLE001 - unsafe installed state is drift
        return SkillStatus(
            decl.name,
            decl.ref.kind,
            decl.ref.value,
            installed_commit,
            resolved.commit,
            "error",
            str(exc),
        )
    label = "up-to-date" if marker.content_sha256 == actual_hash else "content-drift"
    return SkillStatus(
        decl.name,
        decl.ref.kind,
        decl.ref.value,
        installed_commit,
        resolved.commit,
        label,
    )


def _unavailable_recorded_builds(
    skills_root: Path,
    declarations: list[manifest.SkillDecl],
    *,
    detail: str,
) -> tuple[build_currentness.BuildStatus, ...]:
    result: list[build_currentness.BuildStatus] = []
    for decl in declarations:
        marker_path = skills_root / decl.name / ".csk-install.json"
        try:
            marker = install_marker.read_install_marker(protocol_json.read_bytes(marker_path))
        except Exception:  # noqa: BLE001 - the scope error is already reported
            continue
        if not isinstance(
            marker,
            (
                install_marker.InstallMarkerV2,
                install_marker.InstallMarkerV3,
                install_marker.InstallMarkerV4,
            ),
        ):
            continue
        for name, recorded in marker.builds.items():
            result.append(
                build_currentness.unavailable_status(
                    decl.name,
                    name,
                    label="build-source-unavailable",
                    detail=detail,
                    recorded=recorded,
                )
            )
    return tuple(result)


def security_posture_rows(cfg: GlobalConfig) -> list[dict[str, str | int]]:
    """Report effective policy and the shipped revisions in manager-profile order."""
    gates: list[tuple[str, str | int, str]] = [
        ("security_posture", cfg.security_posture, "profile"),
        ("hook-trust", hook_trust.REVISION, "shipped"),
        ("registry-policy", cfg.audit.registry_policy, "profile"),
        ("audit-mode", cfg.audit.mode, "profile"),
        ("source-allowlist", len(cfg.allowed_sources), "profile"),
    ]
    if cfg.schema_version >= 2:
        hardened = cfg.security_posture == "hardened"
        policy = cfg.environments
        gates.extend([
            ("env-passthrough", "s4-enforce", "shipped"),
            ("transitive-system-modules", policy.get("transitive_system_modules", "error" if hardened else "drop"), "profile"),
            ("provider-trust-roots", "revision-B", "shipped"),
            ("source-signers", "true" if policy.get("require_source_signers", hardened) else "false", "profile"),
            ("update-confirmation", "A-warning", "shipped"),
            ("codex-seed", "C", "shipped"),
            ("store-boundary", "enforced", "shipped"),
            ("write-discipline", "enforced", "shipped"),
            ("mcp-package-allowlist", len(policy.get("mcp_package_allowlist", [])), "profile"),
        ])
    return [
        {"gate": gate, "value": value, "source": cfg.posture_sources.get(gate, source)}
        for gate, value, source in gates
    ]


def warn_permissive_posture(cfg: GlobalConfig) -> None:
    if cfg.security_posture == "permissive":
        hint = "set security_posture: hardened in the machine configuration to adopt the hardened defaults"
        if cfg.schema_version == 1:
            hint += (
                " after upgrading to configuration schema 2 or newer. Schema 1 rejects that field. "
                "You can set audit.mode and audit.registry_policy to strict and list allowed_sources"
            )
        print(f"warning: security_posture_permissive: {hint}.", file=sys.stderr)


def posture_check_errors(cfg: GlobalConfig) -> list[str]:
    """The three hardened constraints which affect status currency."""
    if cfg.security_posture != "hardened":
        return []
    errors = []
    if not cfg.allowed_sources:
        errors.append("source_allowlist_empty")
    if cfg.environments.get("passable_env_names", []) is None:
        errors.append("passable_env_names_unbounded_refused")
    if not cfg.environments.get("mcp_package_allowlist"):
        from .agent_profiles import installed_profile_has_mcp
        if installed_profile_has_mcp(cfg.path.parent):
            errors.append("mcp_package_allowlist_empty")
    return errors


def render_posture(rows: list[dict[str, str | int]]) -> str:
    return "\n".join(f"{row['gate']}: {row['value']} ({row['source']})" for row in rows)


def statuses_to_payload(statuses: list[ProjectStatus]) -> list[dict[str, Any]]:
    return [_project_to_payload(project) for project in statuses]


def global_status_to_payload(project: ProjectStatus) -> dict[str, Any]:
    return _project_to_payload(project)


def _project_to_payload(project: ProjectStatus) -> dict[str, Any]:
    payload = {
        "alias": project.alias,
        "builds": [build.to_json() for build in project.builds],
        "capability_evidence": (
            dict(project.capability_evidence)
            if project.capability_evidence is not None
            else None
        ),
        "capability_evidence_error": project.capability_evidence_error,
        "clean": project.clean,
        "errors": list(project.errors),
        "path": str(project.path),
        "skillfile_present": project.skillfile_present,
        "substitutions": list(project.substitutions),
        "skills": [
            {
                "detail": skill.detail,
                "installed_commit": skill.installed_commit,
                "label": skill.label,
                "name": skill.name,
                "ref": skill.ref,
                "ref_kind": skill.ref_kind,
                "resolved_commit": skill.resolved_commit,
            }
            for skill in project.skills
        ],
    }
    if project.shell_hook_files:
        payload["shell_hook_files"] = list(project.shell_hook_files)
    if project.mcp is not None:
        payload["mcp"] = [
            {"server": row.server, "agent": row.agent, "path": row.path, "state": row.action, **({"local": True} if row.local else {}), **({"outcome": row.action, "code": None} if row.path is None else {})}
            for row in project.mcp
        ]
    return payload


def render_status(config: GlobalConfig, *, alias: str | None = None) -> str:
    return render_collected(collect_status(config, alias=alias))


def render_global_status(config: GlobalConfig) -> str:
    return render_global_collected(collect_global_status(config))


def render_global_collected(project: ProjectStatus) -> str:
    return _render_project_status(project, global_scope=True)


def render_collected(statuses: list[ProjectStatus]) -> str:
    return "\n".join(_render_project_status(project) for project in statuses)


def _render_project_status(
    project: ProjectStatus,
    *,
    global_scope: bool = False,
) -> str:
    lines = (
        [f"Global skills ({terminal_text(project.path)})"]
        if global_scope
        else [f"Project {terminal_text(project.alias)} ({terminal_text(project.path)})"]
    )
    for row in project.shell_hook_files:
        approver = f" ({row['approved_by']})" if "approved_by" in row else ""
        reason = f"; {terminal_text(row['reason'])}" if "reason" in row else ""
        lines.append(f"  {terminal_text(row['path'])}: {row['state']}{approver}{reason}")
    for substitution in project.substitutions:
        lines.append(f"  SUBSTITUTION {terminal_text(substitution)}")
    if not project.skillfile_present:
        lines.append("  Skillfile.json missing")
        return "\n".join(lines)
    if project.legacy_ignore and not global_scope:
        lines.append('  Managed .gitignore block: use csk ignore-mode set exclude to move it to local exclude.')
    if not project.skills:
        lines.append("  no skills declared")
    for skill in project.skills:
        commit = (skill.installed_commit or "")[:7]
        suffix = ""
        if skill.label == "update-available" and skill.resolved_commit:
            suffix = f" -> {terminal_text(skill.resolved_commit[:7])}"
        if skill.detail:
            suffix += f" ({terminal_text(skill.detail)})"
        lines.append(
            f"  {terminal_text(skill.name):<20} {terminal_text(skill.ref_kind):<8} {terminal_text(skill.ref):<12} "
            f"{terminal_text(commit):<7}  {terminal_text(skill.label)}{terminal_text(suffix)}"
        )
    for build in project.builds:
        key = build.recorded_cache_key or build.expected_cache_key or ""
        lines.append(
            f"  BUILD {terminal_text(build.provider)}/{terminal_text(build.command):<20} {terminal_text(key)}  "
            f"{terminal_text(build.label)} ({terminal_text(build.detail)})"
        )
    if project.capability_evidence is not None:
        lines.append(
            "  CAPABILITY "
            + json.dumps(
                dict(project.capability_evidence),
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    elif project.capability_evidence_error is not None:
        lines.append(
            "  CAPABILITY unavailable (result-only; currentness unchanged): "
            + terminal_text(project.capability_evidence_error)
        )
    if project.mcp is not None:
        lines.extend(row.render() for row in project.mcp)
        lines.append("MCP authentication and connectivity: not checked.")
    for error in project.errors:
        lines.append(f"  ERROR {_schema2_status_error_row(error, terminal=True)}")
    return "\n".join(lines)


def _selected_projects(
    config: GlobalConfig,
    alias: str | None,
) -> list[ProjectConfig]:
    if alias is None:
        return list(config.projects.values())
    project = config.projects.get(alias)
    if project is None:
        raise ValueError(f"Unknown project alias: {alias}")
    return [project]
